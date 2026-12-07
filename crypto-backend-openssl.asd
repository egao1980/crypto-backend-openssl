(defsystem "crypto-backend-openssl"
  :version "0.2.0"
  :description "OpenSSL backend for crypto-protocol: X.509, PEM, PKCS#8, PKCS#12, digests, ML-KEM, ML-DSA, SLH-DSA"
  :author "egao1980"
  :license "MIT"
  ;; cl-stack-ssl loads its overlay libcrypto through cl+ssl.
  :depends-on ((:version "crypto-protocol" "0.4.0") "cl-stack-ssl" "cffi" "babel"
               (:version "ip-protocol" "0.1.1"))
  :serial t
  :pathname "src"
  :components ((:file "package")
               (:file "ffi")
               (:file "backend")
               (:file "keys")
               (:file "pq")
               (:file "x509")
               (:file "pkcs12"))
  :in-order-to ((test-op (test-op "crypto-backend-openssl/tests"))))

(defsystem "crypto-backend-openssl/tests"
  :depends-on ("crypto-backend-openssl" "rove")
  :pathname "tests"
  :serial t
  :components ((:file "package")
               (:file "keys-test")
               (:file "x509-test")
               (:file "pkcs12-test")
               (:file "pq-test")
               (:file "lisp-made-test"))
  :perform (test-op (o c)
             (unless (symbol-call :rove :run c)
               (error "tests failed for ~A" (component-name c)))))
