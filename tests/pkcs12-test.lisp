(in-package #:crypto-backend-openssl/tests)

(deftest load-pkcs12-from-pyca
  (with-backend
    (multiple-value-bind (key cert extra)
        (cp:load-pkcs12 (fixture "leaf.p12") :password "secret")
      (ok (eq :ec (cp:key-algorithm key)))
      (ok (equal (getf (gold :keys "ec-key.pem") :pkcs8-der) (hex (cp:key-der key))))
      (ok (equal (getf (gold :certificates "leaf-cert.pem") :sha256)
                 (hex (cp:certificate-fingerprint cert))))
      (ok (= 1 (length extra)))
      (ok (equal "CN=Test Root CA,OU=Lisp,O=Test CA,C=DE"
                 (cp:certificate-subject-string (first extra)))))
    (ok (signals (cp:load-pkcs12 (fixture "leaf.p12")) 'cp:crypto-password-required))
    (ok (signals (cp:load-pkcs12 (fixture "leaf.p12") :password "nope")
                 'cp:crypto-bad-password))
    (ok (signals (cp:load-pkcs12 (fixture "rsa-cert.der")) 'cp:crypto-format-error))))

(deftest pkcs12-round-trip
  (with-backend
    (let* ((key (cp:load-private-key (fixture "ec-key.pem")))
           (cert (cp:load-certificate (fixture "leaf-cert.pem")))
           (ca (cp:load-certificate (fixture "ca-cert.pem")))
           (p12 (cp:encode-pkcs12 :private-key key :certificate cert
                                  :ca-certificates (list ca)
                                  :password "pw" :name "leaf")))
      (multiple-value-bind (k c extra) (cp:load-pkcs12 p12 :password "pw")
        (ok (equalp (cp:key-der key) (cp:key-der k)))
        (ok (equalp (cp:certificate-der cert) (cp:certificate-der c)))
        (ok (equalp (cp:certificate-der ca) (cp:certificate-der (first extra))))))))
