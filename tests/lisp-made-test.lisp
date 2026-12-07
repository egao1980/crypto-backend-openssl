(in-package #:crypto-backend-openssl/tests)

;;; Files made here are read back by PyCA cryptography:
;;;   CRYPTO_OPENSSL_WRITE_FIXTURES=1 cl-repo test
;;;   uv run --with cryptography python tests/fixtures/check-lisp-made.py
;;; The committed copies under tests/fixtures/lisp-made/ are re-read below.

(defun lisp-made (name)
  (fixture (concatenate 'string "lisp-made/" name)))

(defun write-octets (path octets)
  (ensure-directories-exist path)
  (with-open-file (out path :direction :output :if-exists :supersede
                            :element-type '(unsigned-byte 8))
    (write-sequence octets out)))

(defun write-lisp-made ()
  (with-backend
    (let* ((ca-key (cp:generate-key-pair :ec :curve :p-384))
           (ca (cp:make-self-signed-certificate
                ca-key :subject '(("C" . "NL") ("O" . "Lisp, Inc.") ("CN" . "Lisp CA"))
                       :ca t :path-length 0 :key-usage '(:key-cert-sign :crl-sign)
                       :hash :sha384 :serial-number 1
                       :not-before (encode-universal-time 0 0 0 1 1 2026 0) :days 3650))
           (key (cp:generate-key-pair :rsa :bits 2048))
           (leaf (cp:make-certificate
                  :subject '(("CN" . "lisp.example")) :issuer ca
                  :public-key (cp:private-key-public-key key) :signing-key ca-key
                  :serial-number #xABCDEF0123456789
                  :not-before (encode-universal-time 0 0 0 1 1 2026 0) :days 365
                  :subject-alt-names '((:dns "lisp.example") (:ip "192.0.2.1")
                                       (:email "ops@lisp.example"))
                  :key-usage '(:digital-signature :key-encipherment)
                  :extended-key-usage '(:server-auth))))
      (write-octets (lisp-made "ca-cert.pem")
                    (map '(vector (unsigned-byte 8)) #'char-code
                         (cp:encode-certificate ca)))
      (write-octets (lisp-made "leaf-cert.der") (cp:encode-certificate leaf :encoding :der))
      (write-octets (lisp-made "leaf-key-enc.pem")
                    (map '(vector (unsigned-byte 8)) #'char-code
                         (cp:encode-private-key key :password "secret")))
      (write-octets (lisp-made "leaf.p12")
                    (cp:encode-pkcs12 :private-key key :certificate leaf
                                      :ca-certificates (list ca)
                                      :password "secret" :name "lisp")))))

(when (uiop:getenv "CRYPTO_OPENSSL_WRITE_FIXTURES")
  (write-lisp-made))

(deftest lisp-made-files-read-back
  (with-backend
    (let ((ca (cp:load-certificate (lisp-made "ca-cert.pem")))
          (leaf (cp:load-certificate (lisp-made "leaf-cert.der")))
          (key (cp:load-private-key (lisp-made "leaf-key-enc.pem") :password "secret")))
      (ok (cp:verify-certificate-signature leaf ca))
      (ok (equal "CN=lisp.example" (cp:certificate-subject-string leaf)))
      (ok (equal "CN=Lisp CA,O=Lisp\\, Inc.,C=NL" (cp:certificate-issuer-string leaf)))
      (ok (equalp (cp:key-der (cp:private-key-public-key key))
                  (cp:key-der (cp:certificate-public-key leaf))))
      (multiple-value-bind (k c extra)
          (cp:load-pkcs12 (lisp-made "leaf.p12") :password "secret")
        (ok (equalp (cp:key-der key) (cp:key-der k)))
        (ok (equalp (cp:certificate-der leaf) (cp:certificate-der c)))
        (ok (equalp (cp:certificate-der ca) (cp:certificate-der (first extra))))))))

;;; Post-quantum files for check-lisp-made.py (PyCA) and the openssl CLI:
;;; an ML-DSA-65 self-signed certificate + key, and an ML-KEM-768 ciphertext
;;; for the PyCA key in tests/fixtures/pq/.

(defun write-lisp-made-pq ()
  (with-backend
    (let* ((key (cp:generate-key-pair :ml-dsa-65))
           (cert (cp:make-self-signed-certificate
                  key :subject '(("CN" . "Lisp ML-DSA CA")) :ca t
                      :key-usage '(:key-cert-sign :digital-signature)
                      :serial-number 65
                      :not-before (encode-universal-time 0 0 0 1 1 2026 0) :days 3650)))
      (write-octets (lisp-made "mldsa65-cert.pem") (octets (cp:encode-certificate cert)))
      (write-octets (lisp-made "mldsa65-key.pem") (octets (cp:encode-private-key key)))
      (write-octets (lisp-made "mldsa65-msg.sig")
                    (cp:sign (read-octets (pq "msg.bin")) :key key)))
    (multiple-value-bind (secret ct)
        (cp:kem-encapsulate (cp:load-public-key (pq "mlkem768-pub.pem")))
      (write-octets (lisp-made "mlkem768.ct") ct)
      (write-octets (lisp-made "mlkem768.secret") secret))))

(when (uiop:getenv "CRYPTO_OPENSSL_WRITE_FIXTURES")
  (write-lisp-made-pq))

(deftest lisp-made-pq-files-read-back
  (with-backend
    (let ((cert (cp:load-certificate (lisp-made "mldsa65-cert.pem")))
          (key (cp:load-private-key (lisp-made "mldsa65-key.pem"))))
      (ok (cp:verify-certificate-signature cert cert))
      (ok (equalp (cp:key-der (cp:private-key-public-key key))
                  (cp:key-der (cp:certificate-public-key cert))))
      (ok (cp:verify (read-octets (pq "msg.bin")) (read-octets (lisp-made "mldsa65-msg.sig"))
                     :key (cp:certificate-public-key cert))))
    (ok (equalp (read-octets (lisp-made "mlkem768.secret"))
                (cp:kem-decapsulate (cp:load-private-key (pq "mlkem768-key.pem"))
                                    (read-octets (lisp-made "mlkem768.ct")))))))
