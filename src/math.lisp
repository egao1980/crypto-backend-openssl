(in-package #:crypto-backend-openssl)

;;; Math for crypto-protocol's own certificate / key file / PKCS#12 code, and
;;; RSA / ECDSA signatures with crypto-protocol key objects (crypto-protocol#18).

(defmethod cp:backend-random-bytes ((b openssl-crypto-backend) n)
  (%ensure-openssl)
  (cffi:with-foreign-pointer (buf (max 1 n))
    (unless (= 1 (%rand-bytes buf n))
      (%fail 'cp:crypto-error "RAND_bytes"))
    (%octets-from-pointer buf n)))

(defmethod cp:backend-pbkdf2 ((b openssl-crypto-backend) hash password salt iterations length)
  (%ensure-openssl)
  (let ((md (%evp-get-digestbyname (%digest-name hash))))
    (when (cffi:null-pointer-p md)
      (%fail 'cp:crypto-unsupported (format nil "PBKDF2 with ~s" hash)))
    (with-foreign-octets (pass password plen)
      (with-foreign-octets (s salt slen)
        (cffi:with-foreign-pointer (out (max 1 length))
          (unless (= 1 (%pkcs5-pbkdf2-hmac pass plen s slen iterations md length out))
            (%fail 'cp:crypto-error "PKCS5_PBKDF2_HMAC"))
          (%octets-from-pointer out length))))))

(defparameter +cbc-ciphers+
  '((:aes-128-cbc "AES-128-CBC" 16 16) (:aes-192-cbc "AES-192-CBC" 24 16)
    (:aes-256-cbc "AES-256-CBC" 32 16) (:des-ede3-cbc "DES-EDE3-CBC" 24 8)))

(defun %cbc (cipher key iv data encrypt)
  (%ensure-openssl)
  (destructuring-bind (name key-octets iv-octets)
      (or (rest (assoc cipher +cbc-ciphers+))
          (error 'cp:crypto-unsupported
                 :message (format nil "~s is not in the OpenSSL backend" cipher)))
    (unless (and (= (length key) key-octets) (= (length iv) iv-octets))
      (error 'cp:crypto-key-error :message (format nil "~s key or IV size" cipher)))
    (let ((evp (%evp-get-cipherbyname name))
          (ctx (%evp-cipher-ctx-new)))
      (when (or (cffi:null-pointer-p evp) (cffi:null-pointer-p ctx))
        (unless (cffi:null-pointer-p ctx) (%evp-cipher-ctx-free ctx))
        (%fail 'cp:crypto-unsupported (format nil "cipher ~a" name)))
      (unwind-protect
           (with-foreign-octets (key-ptr key)
             (with-foreign-octets (iv-ptr iv)
               (with-foreign-octets (in data inl)
                 (cffi:with-foreign-pointer (out (+ inl 32))
                   (cffi:with-foreign-objects ((l1 :int) (l2 :int))
                     (setf (cffi:mem-ref l1 :int) 0 (cffi:mem-ref l2 :int) 0)
                     (let ((ok (and (= 1 (%evp-cipher-init-ex ctx evp (cffi:null-pointer) key-ptr iv-ptr
                                                              (if encrypt 1 0)))
                                    (= 1 (%evp-cipher-update ctx out l1 in inl))
                                    (= 1 (%evp-cipher-final-ex
                                          ctx (cffi:inc-pointer out (cffi:mem-ref l1 :int)) l2)))))
                       (unless ok
                         (%err-clear-error)
                         (error 'cp:crypto-authentication-error
                                :message (format nil "~s ~:[decryption~;encryption~] failed"
                                                 cipher encrypt)))
                       (%octets-from-pointer out (+ (cffi:mem-ref l1 :int)
                                                    (cffi:mem-ref l2 :int)))))))))
        (%evp-cipher-ctx-free ctx)))))

(defmethod cp:backend-cbc-encrypt ((b openssl-crypto-backend) cipher key iv plaintext)
  (%cbc cipher key iv plaintext t))

(defmethod cp:backend-cbc-decrypt ((b openssl-crypto-backend) cipher key iv ciphertext)
  (%cbc cipher key iv ciphertext nil))

(defmethod cp:backend-derive-public-key ((b openssl-crypto-backend) key)
  (with-pkey (pkey (%private-pkey key))
    (%public-key-from-pkey pkey)))

;;; RSA / ECDSA with key objects

(defparameter +classical-signatures+
  ;; name padding digest ecdsa-octets curve. ECDSA: every curve / SHA pair.
  `((:rsa-pkcs1-sha1 :pkcs1 "SHA1") (:rsa-pkcs1-sha224 :pkcs1 "SHA224")
    (:rsa-pkcs1-sha256 :pkcs1 "SHA256") (:rsa-pkcs1-sha384 :pkcs1 "SHA384")
    (:rsa-pkcs1-sha512 :pkcs1 "SHA512")
    (:rsa-pss-sha256 :pss "SHA256") (:rsa-pss-sha384 :pss "SHA384")
    (:rsa-pss-sha512 :pss "SHA512")
    ,@(loop for (curve tag octets) in '((:p-256 "P256" 32) (:p-384 "P384" 48) (:p-521 "P521" 66))
            nconc (loop for hash in '("SHA1" "SHA224" "SHA256" "SHA384" "SHA512")
                        collect (list (intern (format nil "ECDSA-~a-~a" tag hash) :keyword)
                                      :ecdsa hash octets curve)))))

(defparameter +classical-aliases+
  '((:rs256 . :rsa-pkcs1-sha256) (:rs384 . :rsa-pkcs1-sha384) (:rs512 . :rsa-pkcs1-sha512)
    (:ps256 . :rsa-pss-sha256) (:ps384 . :rsa-pss-sha384) (:ps512 . :rsa-pss-sha512)
    (:es256 . :ecdsa-p256-sha256) (:es384 . :ecdsa-p384-sha384) (:es512 . :ecdsa-p521-sha512)))

(defun %classical-spec (algorithm)
  (assoc (or (cdr (assoc algorithm +classical-aliases+)) algorithm) +classical-signatures+))

(defun %classical-signature-p (algorithm key)
  (and (typep key 'cp:crypto-key) (%classical-spec algorithm)))

(defun %check-classical-key (spec key)
  (destructuring-bind (name padding digest &optional octets curve) spec
    (declare (ignore digest octets))
    (unless (if (eq padding :ecdsa)
                (and (eq (cp:key-algorithm key) :ec) (eq (cp:key-curve key) curve))
                (member (cp:key-algorithm key) '(:rsa :rsa-pss)))
      (error 'cp:crypto-key-error
             :message (format nil "~s cannot use a ~s~@[ ~s~] key"
                              name (cp:key-algorithm key) (cp:key-curve key))))))

(defun %setup-padding (pctx padding)
  (when (eq padding :pss)
    (unless (and (plusp (%evp-pkey-ctx-set-rsa-padding pctx 6))            ; RSA_PKCS1_PSS_PADDING
                 (plusp (%evp-pkey-ctx-set-rsa-pss-saltlen pctx -1)))      ; salt = digest length
      (%fail 'cp:crypto-error "RSA-PSS parameters"))))

(defun %classical-sign (algorithm key message)
  (let ((spec (%classical-spec algorithm)))
    (unless (typep key 'cp:private-key)
      (error 'cp:crypto-key-error :message (format nil "~s sign needs a private key" algorithm)))
    (%check-classical-key spec key)
    (destructuring-bind (name padding digest &optional octets curve) spec
      (declare (ignore curve))
      (%ensure-openssl)
      (%err-clear-error)
      (with-pkey (pkey (%private-pkey key))
        (with-md-ctx (md)
          (cffi:with-foreign-objects ((pctx :pointer) (sig-len :size))
            (cffi:with-foreign-string (mdname digest)
              (with-foreign-octets (tbs message tbs-len)
                (unless (= 1 (%evp-digest-sign-init-ex md pctx mdname (cffi:null-pointer)
                                                       (cffi:null-pointer) pkey
                                                       (cffi:null-pointer)))
                  (%fail 'cp:crypto-error (format nil "~s sign" name)))
                (%setup-padding (cffi:mem-ref pctx :pointer) padding)
                (unless (= 1 (%evp-digest-sign md (cffi:null-pointer) sig-len tbs tbs-len))
                  (%fail 'cp:crypto-error (format nil "~s sign" name)))
                (cffi:with-foreign-pointer (sig (cffi:mem-ref sig-len :size))
                  (unless (= 1 (%evp-digest-sign md sig sig-len tbs tbs-len))
                    (%fail 'cp:crypto-error (format nil "~s sign" name)))
                  (let ((out (%octets-from-pointer sig (cffi:mem-ref sig-len :size))))
                    (if (eq padding :ecdsa)
                        (cp:ecdsa-der-to-raw out octets)
                        out)))))))))))

(defun %classical-verify (algorithm key message signature)
  (let* ((spec (%classical-spec algorithm))
         (key (if (typep key 'cp:private-key) (cp:private-key-public-key key) key)))
    (%check-classical-key spec key)
    (destructuring-bind (name padding digest &optional octets curve) spec
      (declare (ignore curve))
      (flet ((bad ()
               (%err-clear-error)
               (error 'cp:crypto-authentication-error
                      :message (format nil "~s signature verification failed" name))))
        (let ((signature (if (eq padding :ecdsa)
                             (if (= (length signature) (* 2 octets))
                                 (cp:ecdsa-raw-to-der signature)
                                 (bad))
                             signature)))
          (%ensure-openssl)
          (%err-clear-error)
          (with-pkey (pkey (%public-pkey key))
            (with-md-ctx (md)
              (cffi:with-foreign-objects ((pctx :pointer))
                (cffi:with-foreign-string (mdname digest)
                  (with-foreign-octets (tbs message tbs-len)
                    (with-foreign-octets (sig signature sig-len)
                      (unless (= 1 (%evp-digest-verify-init-ex md pctx mdname (cffi:null-pointer)
                                                               (cffi:null-pointer) pkey
                                                               (cffi:null-pointer)))
                        (%fail 'cp:crypto-error (format nil "~s verify" name)))
                      (%setup-padding (cffi:mem-ref pctx :pointer) padding)
                      (unless (= 1 (%evp-digest-verify md sig sig-len tbs tbs-len))
                        (bad))
                      t)))))))))))
