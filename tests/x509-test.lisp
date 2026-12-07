(in-package #:crypto-backend-openssl/tests)

;;; Certificates vs PyCA cryptography (tests/fixtures/gold.sexp).

(defun same-sans-p (gold got)
  (and (= (length gold) (length got))
       (every (lambda (g c)
                (and (eq (first g) (first c))
                     (if (eq (first g) :ip)
                         (ip-protocol:ip-equal (ip-protocol:parse-ip (second g))
                                               (ip-protocol:parse-ip (second c)))
                         (equal (second g) (second c)))))
              gold got)))

(deftest certificates-match-pyca
  (with-backend
    (dolist (g (getf *gold* :certificates))
      (let* ((file (getf g :file))
             (c (cp:load-certificate (fixture file))))
        (testing file
          (ok (= (getf g :version) (cp:certificate-version c)))
          (ok (= (getf g :serial-number) (cp:certificate-serial-number c)))
          (ok (equal (getf g :subject) (cp:certificate-subject c)))
          (ok (equal (getf g :subject-string) (cp:certificate-subject-string c)))
          (ok (equal (getf g :issuer) (cp:certificate-issuer c)))
          (ok (equal (getf g :issuer-string) (cp:certificate-issuer-string c)))
          (ok (= (getf g :not-before) (cp:certificate-not-before c)))
          (ok (= (getf g :not-after) (cp:certificate-not-after c)))
          (ok (same-sans-p (getf g :subject-alt-names) (cp:certificate-subject-alt-names c)))
          (ok (equal (getf g :key-usage) (cp:certificate-key-usage c)))
          (ok (equal (getf g :extended-key-usage) (cp:certificate-extended-key-usage c)))
          (ok (eq (getf g :ca) (and (cp:certificate-ca-p c) t)))
          (ok (eql (getf g :path-length) (cp:certificate-path-length c)))
          (ok (equal (getf g :signature-algorithm-oid)
                     (cp:certificate-signature-algorithm-oid c)))
          (let ((pub (cp:certificate-public-key c)))
            (ok (eq (getf g :public-key-algorithm) (cp:key-algorithm pub)))
            (ok (eql (getf g :public-key-size) (cp:key-size pub)))
            (ok (eq (getf g :public-key-curve) (cp:key-curve pub))))
          (ok (equal (getf g :sha256) (hex (cp:certificate-fingerprint c))))
          (ok (equal (getf g :sha1) (hex (cp:certificate-fingerprint c :algorithm :sha1)))))))))

(deftest certificate-der-and-pem-round-trip
  (with-backend
    (let ((pem (cp:load-certificate (fixture "rsa-cert.pem")))
          (der (cp:load-certificate (fixture "rsa-cert.der"))))
      (ok (equalp (cp:certificate-der pem) (cp:certificate-der der)))
      (ok (equal '("example.com" "www.example.com") (cp:certificate-dns-names der)))
      (ok (string= (uiop:read-file-string (fixture "rsa-cert.pem"))
                   (cp:encode-certificate der)))
      (ok (equalp (cp:certificate-der der)
                  (cp:encode-certificate pem :encoding :der)))
      (ok (eq :rsa-sha256 (cp:certificate-signature-algorithm der))))))

(deftest pem-bundle
  (with-backend
    (let ((certs (cp:load-certificates (fixture "chain.pem"))))
      (ok (= 2 (length certs)))
      (ok (equal "CN=leaf.example.org" (cp:certificate-subject-string (first certs))))
      (ok (cp:certificate-ca-p (second certs))))
    (let ((blocks (cp:decode-pem (fixture "chain.pem"))))
      (ok (equal '("CERTIFICATE" "CERTIFICATE") (mapcar #'car blocks))))
    (ok (signals (cp:load-certificate "-----BEGIN CERTIFICATE-----
!!!!
-----END CERTIFICATE-----
")
                 'cp:crypto-format-error))
    (ok (signals (cp:load-certificate (fixture "rsa-key.pem"))
                 'cp:crypto-format-error))))

(deftest signature-checks
  (with-backend
    (let ((ca (cp:load-certificate (fixture "ca-cert.pem")))
          (leaf (cp:load-certificate (fixture "leaf-cert.pem")))
          (self (cp:load-certificate (fixture "rsa-cert.pem"))))
      (ok (cp:verify-certificate-signature leaf ca))
      (ok (cp:verify-certificate-signature ca ca))
      (ok (cp:verify-certificate-signature self self))
      (ok (cp:certificate-self-issued-p ca))
      (ok (not (cp:certificate-self-issued-p leaf)))
      (ok (signals (cp:verify-certificate-signature leaf self)
                   'cp:crypto-authentication-error)))))

(deftest build-self-signed
  (with-backend
    (dolist (alg '(:rsa :ec :ed25519))
      (testing (string alg)
        (let* ((key (cp:generate-key-pair alg))
               (nb (encode-universal-time 0 0 0 1 6 2026 0))
               (cert (cp:make-self-signed-certificate
                      key
                      :subject '(("C" . "NL") ("O" . "Lisp Ünïcode") ("CN" . "self.test"))
                      :not-before nb :days 30
                      :serial-number 99
                      :subject-alt-names '((:dns "self.test") (:ip "10.0.0.1")
                                           (:ip "2001:db8::1"))
                      :key-usage '(:digital-signature)
                      :extended-key-usage '(:server-auth))))
          (ok (= 99 (cp:certificate-serial-number cert)))
          (ok (= nb (cp:certificate-not-before cert)))
          (ok (= (+ nb (* 30 86400)) (cp:certificate-not-after cert)))
          (ok (equal "CN=self.test,O=Lisp Ünïcode,C=NL" (cp:certificate-subject-string cert)))
          (ok (equal (cp:certificate-subject cert) (cp:certificate-issuer cert)))
          (ok (same-sans-p '((:dns "self.test") (:ip "10.0.0.1") (:ip "2001:db8::1"))
                           (cp:certificate-subject-alt-names cert)))
          (ok (equal '(:digital-signature) (cp:certificate-key-usage cert)))
          (ok (equal '(:server-auth) (cp:certificate-extended-key-usage cert)))
          (ok (not (cp:certificate-ca-p cert)))
          (ok (equalp (cp:key-der (cp:private-key-public-key key))
                      (cp:key-der (cp:certificate-public-key cert))))
          (ok (cp:verify-certificate-signature cert cert))
          ;; PEM out, parse back: same bytes.
          (ok (equalp (cp:certificate-der cert)
                      (cp:certificate-der
                       (cp:load-certificate (cp:encode-certificate cert))))))))))

(deftest build-ca-signed
  (with-backend
    (let* ((ca-key (cp:generate-key-pair :ec :curve :p-384))
           (ca (cp:make-self-signed-certificate
                ca-key :subject '(("CN" . "Lisp CA")) :ca t :path-length 0
                       :key-usage '(:key-cert-sign :crl-sign) :hash :sha384))
           (leaf-key (cp:generate-key-pair :ec))
           (leaf (cp:make-certificate
                  :subject '(("CN" . "leaf.test")) :issuer ca
                  :public-key (cp:private-key-public-key leaf-key)
                  :signing-key ca-key :days 1)))
      (ok (cp:certificate-ca-p ca))
      (ok (eql 0 (cp:certificate-path-length ca)))
      (ok (eq :ecdsa-with-sha384 (cp:certificate-signature-algorithm ca)))
      (ok (equal "CN=Lisp CA" (cp:certificate-issuer-string leaf)))
      (ok (plusp (cp:certificate-serial-number leaf)))
      (ok (cp:verify-certificate-signature leaf ca))
      (ok (signals (cp:verify-certificate-signature leaf leaf)
                   'cp:crypto-authentication-error))
      (ok (cp:certificate-valid-at-p leaf))
      (ok (not (cp:certificate-valid-at-p leaf (+ (get-universal-time) (* 2 86400))))))))
