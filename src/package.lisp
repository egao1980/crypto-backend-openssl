(defpackage #:crypto-backend-openssl
  (:use #:cl)
  (:local-nicknames (#:cp #:crypto-protocol))
  (:export #:openssl-crypto-backend
           #:make-openssl-crypto-backend
           #:use-openssl-crypto-backend
           #:*use-openssl-x509*))

(in-package #:crypto-backend-openssl)
