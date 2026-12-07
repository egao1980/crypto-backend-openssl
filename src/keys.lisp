(in-package #:crypto-backend-openssl)

;;; Keys: OpenSSL EVP_PKEY <-> crypto-protocol PRIVATE-KEY / PUBLIC-KEY
;;; (plain data: PKCS#8 / SubjectPublicKeyInfo DER + metadata).

(defun %pkey-algorithm (pkey)
  (intern (string-upcase (%evp-pkey-get0-type-name pkey)) :keyword))

(defun %pkey-curve (pkey)
  (cffi:with-foreign-pointer (buf 80)
    (cffi:with-foreign-object (out-len :size)
      (when (= 1 (%evp-pkey-get-group-name pkey buf 80 out-len))
        (let* ((group (cffi:foreign-string-to-lisp buf))
               (nist (%ec-curve-nid2nist (%obj-sn2nid group))))
          (intern (string-upcase (if (cffi:null-pointer-p nist)
                                     group
                                     (cffi:foreign-string-to-lisp nist)))
                  :keyword))))))

(defun %pkey-size (pkey algorithm)
  ;; Edwards / Montgomery keys have no meaningful size (PyCA: no key_size).
  (unless (member algorithm '(:ed25519 :ed448 :x25519 :x448))
    (%evp-pkey-get-bits pkey)))

(defun %pkey-metadata (pkey)
  (let ((alg (%pkey-algorithm pkey)))
    (list :algorithm alg
          :size (%pkey-size pkey alg)
          :curve (when (eq alg :ec) (%pkey-curve pkey)))))

(defun %write-pkey (pkey encoding format password)
  "Private key as PKCS#8 (encrypted with PASSWORD: AES-256-CBC, PBKDF2) or
traditional (PKCS#1 / SEC1) octets. ENCODING :pem or :der."
  (with-mem-bio (bio)
    (with-password (pass n password)
      (let* ((cipher (if password (%evp-aes-256-cbc) (cffi:null-pointer)))
             (null (cffi:null-pointer))
             (rc (ecase format
                   (:pkcs8
                    (funcall (ecase encoding
                               (:pem #'%pem-write-bio-pkcs8-private-key)
                               (:der #'%i2d-pkcs8-private-key-bio))
                             bio pkey cipher pass n null null))
                   (:traditional
                    (%pem-write-bio-private-key-traditional bio pkey null null 0
                                                            null null)))))
        (unless (= 1 rc)
          (%fail 'cp:crypto-unsupported
                 (format nil "cannot write ~a ~a key as ~a"
                         (%evp-pkey-get0-type-name pkey) format encoding)))))
    (let ((out (%bio-octets bio)))
      (if (and (eq format :traditional) (eq encoding :der))
          (cdr (first (%decode-pem out)))
          out))))

(defun %spki-der (pkey)
  (with-i2d (der) (%i2d-pubkey pkey pp) der))

(defun %public-key-from-pkey (pkey)
  (apply #'make-instance 'cp:public-key :der (%spki-der pkey) (%pkey-metadata pkey)))

(defun %private-key-from-pkey (pkey)
  (apply #'make-instance 'cp:private-key
         :der (%write-pkey pkey :der :pkcs8 nil)
         :public-key (%public-key-from-pkey pkey)
         (%pkey-metadata pkey)))

(defmacro with-pkey ((var form) &body body)
  `(let ((,var ,form))
     (unwind-protect (progn ,@body)
       (unless (cffi:null-pointer-p ,var) (%evp-pkey-free ,var)))))

(defun %private-pkey (key)
  "Fresh EVP_PKEY for a PRIVATE-KEY. Caller frees."
  (%ensure-openssl)
  (let ((pkey (%d2i #'%d2i-auto-private-key (cp:key-der key))))
    (when (cffi:null-pointer-p pkey)
      (%fail 'cp:crypto-key-error "private key DER does not parse"))
    pkey))

(defun %public-pkey (key)
  "Fresh EVP_PKEY for a PUBLIC-KEY. Caller frees."
  (%ensure-openssl)
  (let ((pkey (%d2i #'%d2i-pubkey (cp:key-der key))))
    (when (cffi:null-pointer-p pkey)
      (%fail 'cp:crypto-key-error "public key DER does not parse"))
    pkey))

;;; Decoding

(defun %encrypted-key-p (octets)
  (if (%pem-p octets)
      (let ((text (%ascii-string octets)))
        (or (search "-----BEGIN ENCRYPTED PRIVATE KEY-----" text)
            (search "Proc-Type: 4,ENCRYPTED" text)))
      (%d2i-complete-p #'%d2i-x509-sig #'%x509-sig-free octets)))

(defun %decode-pkey (octets format selection password)
  "OSSL_DECODER → EVP_PKEY or NIL."
  (let ((input-type (ecase format
                      (:auto (cffi:null-pointer))
                      (:pem (cffi:foreign-string-alloc "PEM"))
                      (:der (cffi:foreign-string-alloc "DER")))))
    (unwind-protect
         (cffi:with-foreign-object (pkey :pointer)
           (setf (cffi:mem-ref pkey :pointer) (cffi:null-pointer))
           (let ((ctx (%decoder-ctx-new-for-pkey pkey input-type (cffi:null-pointer)
                                                 (cffi:null-pointer) selection
                                                 (cffi:null-pointer) (cffi:null-pointer))))
             (when (cffi:null-pointer-p ctx)
               (%fail 'cp:crypto-error "OSSL_DECODER_CTX_new_for_pkey failed"))
             (unwind-protect
                  (with-password (p n (or password ""))
                    (%decoder-ctx-set-passphrase ctx p n)
                    (with-foreign-octets (buf octets len)
                      (cffi:with-foreign-objects ((pdata :pointer) (plen :size))
                        (setf (cffi:mem-ref pdata :pointer) buf
                              (cffi:mem-ref plen :size) len)
                        (when (= 1 (%decoder-from-data ctx pdata plen))
                          (cffi:mem-ref pkey :pointer)))))
               (%decoder-ctx-free ctx))))
      (unless (cffi:null-pointer-p input-type)
        (cffi:foreign-string-free input-type)))))

(defmethod cp:backend-load-private-key ((b openssl-crypto-backend) octets format password)
  (%ensure-openssl)
  (%err-clear-error)
  (let ((encrypted (%encrypted-key-p octets)))
    (when (and encrypted (null password))
      (error 'cp:crypto-password-required :message "the private key is encrypted"))
    (let ((pkey (%decode-pkey octets format +selection-keypair+ password)))
      (cond (pkey
             (%err-clear-error)
             (with-pkey (pkey pkey) (%private-key-from-pkey pkey)))
            (encrypted
             (%fail 'cp:crypto-bad-password "the private key did not decrypt"))
            (t
             (%fail 'cp:crypto-format-error "no private key found"))))))

(defmethod cp:backend-load-public-key ((b openssl-crypto-backend) octets format)
  (%ensure-openssl)
  (%err-clear-error)
  (let ((pkey (%decode-pkey octets format +selection-public-key+ nil)))
    (unless pkey
      (%fail 'cp:crypto-format-error "no public key found"))
    (%err-clear-error)
    (with-pkey (pkey pkey) (%public-key-from-pkey pkey))))

;;; Encoding

(defun %maybe-string (octets encoding)
  (if (eq encoding :pem) (%ascii-string octets) octets))

(defmethod cp:backend-encode-private-key ((b openssl-crypto-backend) key encoding format
                                          password)
  (with-pkey (pkey (%private-pkey key))
    (%maybe-string (%write-pkey pkey encoding format password)
     encoding)))

(defmethod cp:backend-encode-public-key ((b openssl-crypto-backend) key encoding)
  (ecase encoding
    (:der (cp:key-der key))
    (:pem (%encode-pem "PUBLIC KEY" (cp:key-der key)))))

;;; Generation

(defun %keygen-spec (algorithm curve)
  "→ (values openssl-name ec-group) for ALGORITHM, a key type or a signature
algorithm name from crypto-protocol (:rsa-pss-sha256, :ecdsa-p256-sha256, ...)."
  (case algorithm
    ((:rsa :rsa-pss-sha256 :rsa-pkcs1-sha256) (values "RSA" nil))
    ((:ec :ecdsa) (values "EC" (string-upcase (string (or curve :p-256)))))
    (:ecdsa-p256-sha256 (values "EC" "P-256"))
    (:ed25519 (values "ED25519" nil))
    (:ed448 (values "ED448" nil))
    (:x25519 (values "X25519" nil))
    (:x448 (values "X448" nil))
    (t (error 'cp:crypto-unsupported
              :message (format nil "key generation for ~s" algorithm)))))

(defmethod cp:backend-generate-key-pair ((b openssl-crypto-backend) algorithm
                                         &key (bits 2048) curve)
  (%ensure-openssl)
  (multiple-value-bind (name group) (%keygen-spec algorithm curve)
    (let ((ctx (%evp-pkey-ctx-new-from-name (cffi:null-pointer) name (cffi:null-pointer))))
      (when (cffi:null-pointer-p ctx)
        (%fail 'cp:crypto-unsupported (format nil "key type ~a" name)))
      (unwind-protect
           (cffi:with-foreign-object (pp :pointer)
             (setf (cffi:mem-ref pp :pointer) (cffi:null-pointer))
             (unless (and (= 1 (%evp-pkey-keygen-init ctx))
                          (or (string/= name "RSA")
                              (= 1 (%evp-pkey-ctx-set-rsa-keygen-bits ctx bits)))
                          (or (null group)
                              (= 1 (%evp-pkey-ctx-set-group-name ctx group)))
                          (= 1 (%evp-pkey-generate ctx pp)))
               (%fail 'cp:crypto-error (format nil "~a key generation failed" name)))
             (with-pkey (pkey (cffi:mem-ref pp :pointer))
               (let ((private (%private-key-from-pkey pkey)))
                 (values private (cp:private-key-public-key private)))))
        (%evp-pkey-ctx-free ctx)))))
