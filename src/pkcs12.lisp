(in-package #:crypto-backend-openssl)

;;; PKCS#12 bundles (OpenSSL 3 defaults: AES-256-CBC, PBKDF2, SHA-256 MAC).

(defun %x509-der (x)
  (with-i2d (der) (%i2d-x509 x pp) der))

(defmethod cp:backend-load-pkcs12 ((b openssl-crypto-backend) octets password)
  (unless *use-openssl-x509* (return-from cp:backend-load-pkcs12 (call-next-method)))
  (%ensure-openssl)
  (%err-clear-error)
  (let ((p12 (%d2i #'%d2i-pkcs12 octets)))
    (when (cffi:null-pointer-p p12)
      (%fail 'cp:crypto-format-error "PKCS#12 DER does not parse"))
    (unwind-protect
         (with-password (pass n password)
           (when (= 1 (%pkcs12-mac-present p12))
             (unless (or (= 1 (%pkcs12-verify-mac p12 pass n))
                         (and (null password)
                              (cffi:with-foreign-string (empty "")
                                (= 1 (%pkcs12-verify-mac p12 empty 0)))))
               (if password
                   (%fail 'cp:crypto-bad-password "PKCS#12 MAC does not verify")
                   (error 'cp:crypto-password-required
                          :message "the PKCS#12 bundle needs a password"))))
           (cffi:with-foreign-objects ((pkey :pointer) (cert :pointer) (ca :pointer))
             (setf (cffi:mem-ref pkey :pointer) (cffi:null-pointer)
                   (cffi:mem-ref cert :pointer) (cffi:null-pointer)
                   (cffi:mem-ref ca :pointer) (cffi:null-pointer))
             (unless (= 1 (%pkcs12-parse p12 pass pkey cert ca))
               (%fail 'cp:crypto-format-error "PKCS12_parse failed"))
             (%err-clear-error)
             (let ((k (cffi:mem-ref pkey :pointer))
                   (c (cffi:mem-ref cert :pointer))
                   (sk (cffi:mem-ref ca :pointer)))
               (unwind-protect
                    (values (unless (cffi:null-pointer-p k) (%private-key-from-pkey k))
                            (unless (cffi:null-pointer-p c)
                              (%certificate-from-der (%x509-der c)))
                            (unless (cffi:null-pointer-p sk)
                              (loop for i below (%sk-num sk)
                                    collect (%certificate-from-der
                                             (%x509-der (%sk-value sk i))))))
                 (unless (cffi:null-pointer-p k) (%evp-pkey-free k))
                 (unless (cffi:null-pointer-p c) (%x509-free c))
                 (unless (cffi:null-pointer-p sk)
                   (%sk-pop-free sk (cffi:foreign-symbol-pointer
                                     "X509_free" :library 'cl+ssl::libcrypto)))))))
      (%pkcs12-free p12))))

(defmethod cp:backend-encode-pkcs12 ((b openssl-crypto-backend) private-key certificate
                                     ca-certificates password name)
  (unless *use-openssl-x509* (return-from cp:backend-encode-pkcs12 (call-next-method)))
  (%ensure-openssl)
  (%err-clear-error)
  (let ((pkey (if private-key (%private-pkey private-key) (cffi:null-pointer)))
        (x (if certificate
               (%d2i #'%d2i-x509 (cp:certificate-der certificate))
               (cffi:null-pointer)))
        (sk (%sk-new-null)))
    (unwind-protect
         (progn
           (dolist (c ca-certificates)
             (%sk-push sk (%d2i #'%d2i-x509 (cp:certificate-der c))))
           (with-password (pass n password)
             (let ((cname (if name (cffi:foreign-string-alloc name) (cffi:null-pointer))))
               (unwind-protect
                    (let ((p12 (%pkcs12-create pass cname pkey x sk 0 0 0 0 0)))
                      (when (cffi:null-pointer-p p12)
                        (%fail 'cp:crypto-error "PKCS12_create failed"))
                      (unwind-protect (with-i2d (der) (%i2d-pkcs12 p12 pp) der)
                        (%pkcs12-free p12)))
                 (unless (cffi:null-pointer-p cname)
                   (cffi:foreign-string-free cname))))))
      (unless (cffi:null-pointer-p pkey) (%evp-pkey-free pkey))
      (unless (cffi:null-pointer-p x) (%x509-free x))
      (%sk-pop-free sk (cffi:foreign-symbol-pointer "X509_free"
                                                    :library 'cl+ssl::libcrypto)))))

(unless cp:*crypto-backend*
  (use-openssl-crypto-backend))
