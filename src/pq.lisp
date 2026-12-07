(in-package #:crypto-backend-openssl)

;;; Post-quantum through OpenSSL 3.5 (cl-stack-ssl): ML-KEM (FIPS 203) and the
;;; X25519MLKEM768 hybrid as KEMs; ML-DSA (FIPS 204) and SLH-DSA (FIPS 205)
;;; signatures, plus Ed25519 / Ed448 on the same one-shot EVP path.

(defun %pq-algorithm-p (algorithm)
  (or (cp:kem-algorithm-p algorithm) (cp:pq-signature-algorithm-p algorithm)))

(defun %raw-key-algorithm-p (algorithm)
  "Algorithms OpenSSL has no PKCS#8 / SPKI encoder for: keys travel raw."
  (eq algorithm :x25519-ml-kem-768))

(defun %openssl-algorithm-name (algorithm)
  "OpenSSL key type name for a crypto-protocol ALGORITHM keyword."
  (let ((name (string-upcase (string algorithm))))
    (cond ((eq algorithm :x25519-ml-kem-768) "X25519MLKEM768")
          ;; SLH-DSA-SHA2-128s: the s / f suffix is lower case
          ((cp:pq-signature-algorithm-p algorithm)
           (if (member algorithm cp:+slh-dsa-algorithms+)
               (concatenate 'string (subseq name 0 (1- (length name)))
                            (string-downcase (subseq name (1- (length name)))))
               name))
          (t name))))

(defun %raw-param (pkey name)
  "Octet-string key parameter NAME (\"pub\" / \"priv\") of PKEY, through
EVP_PKEY_todata (the hybrid KEM exports them there, not in get_params)."
  (cffi:with-foreign-objects ((params :pointer) (val :pointer) (len :size))
    (unless (= 1 (%evp-pkey-todata pkey +selection-keypair+ params))
      (%fail 'cp:crypto-unsupported (format nil "export of ~a key"
                                            (%evp-pkey-get0-type-name pkey))))
    (let ((ps (cffi:mem-ref params :pointer)))
      (unwind-protect
           (let ((p (%ossl-param-locate ps name)))
             (unless (and (not (cffi:null-pointer-p p))
                          (= 1 (%ossl-param-get-octet-string-ptr p val len)))
               (%fail 'cp:crypto-unsupported
                      (format nil "raw ~a key of ~a" name (%evp-pkey-get0-type-name pkey))))
             (%octets-from-pointer (cffi:mem-ref val :pointer) (cffi:mem-ref len :size)))
        (%ossl-param-free ps)))))

(defun %raw-pkey (key param selection)
  "Fresh EVP_PKEY from the raw octets of KEY (KEY-DER of a :raw key) as PARAM."
  (let ((ctx (%evp-pkey-ctx-new-from-name (cffi:null-pointer)
                                          (%openssl-algorithm-name (cp:key-algorithm key))
                                          (cffi:null-pointer)))
        (bld (%ossl-param-bld-new))
        (params (cffi:null-pointer)))
    (unwind-protect
         (cffi:with-foreign-string (name param)
          (with-foreign-octets (buf (cp:key-der key) len)
           (when (or (cffi:null-pointer-p ctx) (cffi:null-pointer-p bld)
                     (/= 1 (%ossl-param-bld-push-octet-string bld name buf len)))
             (%fail 'cp:crypto-key-error "raw key import"))
           (setf params (%ossl-param-bld-to-param bld))
           (cffi:with-foreign-object (pp :pointer)
             (setf (cffi:mem-ref pp :pointer) (cffi:null-pointer))
             (unless (and (= 1 (%evp-pkey-fromdata-init ctx))
                          (= 1 (%evp-pkey-fromdata ctx pp selection params)))
               (%fail 'cp:crypto-key-error
                      (format nil "~s raw key does not import" (cp:key-algorithm key))))
             (cffi:mem-ref pp :pointer))))
      (unless (cffi:null-pointer-p params) (%ossl-param-free params))
      (unless (cffi:null-pointer-p bld) (%ossl-param-bld-free bld))
      (unless (cffi:null-pointer-p ctx) (%evp-pkey-ctx-free ctx)))))

(defun %check-key-algorithm (key algorithm)
  (unless (eq (cp:key-algorithm key) algorithm)
    (error 'cp:crypto-key-error
           :message (format nil "~s needs a ~s key, got ~s"
                            algorithm algorithm (cp:key-algorithm key)))))

;;; ---------------------------------------------------------------------------
;;; KEM
;;; ---------------------------------------------------------------------------

(defmethod cp:backend-generate-kem-key-pair ((b openssl-crypto-backend) algorithm &key)
  (%generate-pkey-pair algorithm))

(defun %kem-public-key (key algorithm)
  "KEY as a PUBLIC-KEY: a PRIVATE-KEY's public half, or raw public octets."
  (etypecase key
    (cp:private-key (cp:private-key-public-key key))
    (cp:public-key key)
    ((vector (unsigned-byte 8))
     (make-instance 'cp:public-key :der (coerce key 'octets) :encoding :raw
                                   :algorithm algorithm))))

(defmethod cp:backend-kem-encapsulate ((b openssl-crypto-backend) algorithm public-key &key)
  (%ensure-openssl)
  (%err-clear-error)
  (let ((key (%kem-public-key public-key algorithm)))
    (%check-key-algorithm key algorithm)
    (with-pkey (pkey (%public-pkey key))
      (let ((ctx (%evp-pkey-ctx-new-from-pkey (cffi:null-pointer) pkey (cffi:null-pointer))))
        (unwind-protect
             (cffi:with-foreign-objects ((ct-len :size) (secret-len :size))
               (unless (and (= 1 (%evp-pkey-encapsulate-init ctx (cffi:null-pointer)))
                            (= 1 (%evp-pkey-encapsulate ctx (cffi:null-pointer) ct-len
                                                        (cffi:null-pointer) secret-len)))
                 (%fail 'cp:crypto-error (format nil "~s encapsulate" algorithm)))
               (cffi:with-foreign-pointer (ct (cffi:mem-ref ct-len :size))
                 (cffi:with-foreign-pointer (secret (cffi:mem-ref secret-len :size))
                   (unless (= 1 (%evp-pkey-encapsulate ctx ct ct-len secret secret-len))
                     (%fail 'cp:crypto-error (format nil "~s encapsulate" algorithm)))
                   (values (%octets-from-pointer secret (cffi:mem-ref secret-len :size))
                           (%octets-from-pointer ct (cffi:mem-ref ct-len :size))))))
          (%evp-pkey-ctx-free ctx))))))

(defmethod cp:backend-kem-decapsulate ((b openssl-crypto-backend) algorithm private-key
                                       ciphertext &key)
  (%ensure-openssl)
  (%err-clear-error)
  (unless (typep private-key 'cp:private-key)
    (error 'cp:crypto-key-error
           :message (format nil "~s decapsulate needs a private-key object" algorithm)))
  (%check-key-algorithm private-key algorithm)
  (with-pkey (pkey (%private-pkey private-key))
    (let ((ctx (%evp-pkey-ctx-new-from-pkey (cffi:null-pointer) pkey (cffi:null-pointer))))
      (unwind-protect
           (with-foreign-octets (ct ciphertext ct-len)
             (cffi:with-foreign-object (secret-len :size)
               (unless (and (= 1 (%evp-pkey-decapsulate-init ctx (cffi:null-pointer)))
                            (= 1 (%evp-pkey-decapsulate ctx (cffi:null-pointer) secret-len
                                                        ct ct-len)))
                 (%fail 'cp:crypto-error (format nil "~s decapsulate" algorithm)))
               (cffi:with-foreign-pointer (secret (cffi:mem-ref secret-len :size))
                 (unless (= 1 (%evp-pkey-decapsulate ctx secret secret-len ct ct-len))
                   ;; ML-KEM rejects implicitly; this is a malformed ciphertext
                   (%fail 'cp:crypto-format-error
                          (format nil "~s ciphertext (~d octets)" algorithm
                                  (length ciphertext))))
                 (%octets-from-pointer secret (cffi:mem-ref secret-len :size)))))
        (%evp-pkey-ctx-free ctx)))))

;;; ---------------------------------------------------------------------------
;;; One-shot signatures: ML-DSA, SLH-DSA, Ed25519, Ed448 with key objects.
;;; Other algorithms / raw keys go to the next method (e.g. Ironclad mixed in).
;;; ---------------------------------------------------------------------------

(defun %one-shot-signature-p (algorithm key)
  (and (typep key 'cp:crypto-key)
       (or (cp:pq-signature-algorithm-p algorithm)
           (member algorithm '(:ed25519 :ed448)))))

(defmacro with-md-ctx ((var) &body body)
  `(let ((,var (%evp-md-ctx-new)))
     (when (cffi:null-pointer-p ,var) (%fail 'cp:crypto-error "EVP_MD_CTX_new failed"))
     (unwind-protect (progn ,@body) (%evp-md-ctx-free ,var))))

(defmethod cp:backend-sign ((b openssl-crypto-backend) algorithm key message &key)
  (when (%classical-signature-p algorithm key)
    (return-from cp:backend-sign (%classical-sign algorithm key message)))
  (unless (%one-shot-signature-p algorithm key)
    (return-from cp:backend-sign (call-next-method)))
  (unless (typep key 'cp:private-key)
    (error 'cp:crypto-key-error :message (format nil "~s sign needs a private key" algorithm)))
  (%check-key-algorithm key algorithm)
  (%ensure-openssl)
  (%err-clear-error)
  (with-pkey (pkey (%private-pkey key))
    (with-md-ctx (md)
      (with-foreign-octets (tbs message tbs-len)
        (cffi:with-foreign-object (sig-len :size)
          (unless (and (= 1 (%evp-digest-sign-init-ex md (cffi:null-pointer) (cffi:null-pointer)
                                                      (cffi:null-pointer) (cffi:null-pointer)
                                                      pkey (cffi:null-pointer)))
                       (= 1 (%evp-digest-sign md (cffi:null-pointer) sig-len tbs tbs-len)))
            (%fail 'cp:crypto-error (format nil "~s sign" algorithm)))
          (cffi:with-foreign-pointer (sig (cffi:mem-ref sig-len :size))
            (unless (= 1 (%evp-digest-sign md sig sig-len tbs tbs-len))
              (%fail 'cp:crypto-error (format nil "~s sign" algorithm)))
            (%octets-from-pointer sig (cffi:mem-ref sig-len :size))))))))

(defmethod cp:backend-verify ((b openssl-crypto-backend) algorithm key message signature &key)
  (when (%classical-signature-p algorithm key)
    (return-from cp:backend-verify (%classical-verify algorithm key message signature)))
  (unless (%one-shot-signature-p algorithm key)
    (return-from cp:backend-verify (call-next-method)))
  (let ((key (if (typep key 'cp:private-key) (cp:private-key-public-key key) key)))
    (%check-key-algorithm key algorithm)
    (%ensure-openssl)
    (%err-clear-error)
    (with-pkey (pkey (%public-pkey key))
      (with-md-ctx (md)
        (with-foreign-octets (tbs message tbs-len)
          (with-foreign-octets (sig signature sig-len)
            (unless (= 1 (%evp-digest-verify-init-ex md (cffi:null-pointer) (cffi:null-pointer)
                                                     (cffi:null-pointer) (cffi:null-pointer)
                                                     pkey (cffi:null-pointer)))
              (%fail 'cp:crypto-error (format nil "~s verify" algorithm)))
            (unless (= 1 (%evp-digest-verify md sig sig-len tbs tbs-len))
              (%err-clear-error)
              (error 'cp:crypto-authentication-error
                     :message (format nil "~s signature verification failed" algorithm)))
            t))))))
