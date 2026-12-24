(defsystem "crypto-backend-openssl"
  :version "0.3.0"
  :description "OpenSSL backend for crypto-protocol: signatures, digests, PBKDF2, CBC; native X.509, PKCS#8, PKCS#12; ML-KEM, ML-DSA, SLH-DSA"
  :author "egao1980"
  :license "MIT"
  ;; cl-stack-ssl loads its overlay libcrypto through cl+ssl.
  :depends-on ((:version "crypto-protocol" "0.5.1") "cl-stack-ssl" "cffi" "babel"
               (:version "ip-protocol" "0.1.1"))
  :serial t
  :pathname "src"
  :components ((:file "package")
               (:file "ffi")
               (:file "backend")
               (:file "keys")
               (:file "pq")
               (:file "math")
               (:file "x509")
               (:file "pkcs12"))
  :in-order-to ((test-op (test-op "crypto-backend-openssl/tests"))))

(defsystem "crypto-backend-openssl/tests"
  :depends-on ("crypto-backend-openssl" (:version "rove" "0.15.1") (:version "rove-fixtures" "0.1.2") (:version "ip-protocol" "0.1.1"))
  :pathname "tests"
  :serial t
  :components ((:file "package")
               (:file "keys-test")
               (:file "x509-test")
               (:file "pkcs12-test")
               (:file "pq-test")
               (:file "lisp-made-test")
               (:file "java-test"))
  ;; Twice: OpenSSL's native X.509 / key file / PKCS#12 code, then
  ;; crypto-protocol's Lisp code on this backend's math. Both must pass.
  :perform (test-op (o c)
             (let ((toggle (find-symbol "*USE-OPENSSL-X509*" "CRYPTO-BACKEND-OPENSSL")))
               (dolist (native '(t nil))
                 (format t "~&;;; *use-openssl-x509* ~s~%" native)
                 (unless (progv (list toggle) (list native) (symbol-call :rove :run c))
                   (error "tests failed for ~A (*use-openssl-x509* ~S)"
                          (component-name c) native))))))
