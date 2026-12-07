(in-package #:crypto-backend-openssl/tests)

;;; Post-quantum (OpenSSL 3.5 in cl-stack-ssl) and the 2026-12 key defaults.
;;; Gold files: tests/fixtures/gen-pq-fixtures.py (PyCA cryptography + openssl CLI).
;;; Lisp-made PQ files are checked by tests/fixtures/check-lisp-made.py.

(defun pq (name)
  (fixture (concatenate 'string "pq/" name)))

(defun read-octets (path)
  (with-open-file (in path :element-type '(unsigned-byte 8))
    (let ((out (make-array (file-length in) :element-type '(unsigned-byte 8))))
      (read-sequence out in)
      out)))

(defvar *pq-gold*
  (with-open-file (in (pq "gold.sexp"))
    (with-standard-io-syntax
      (let ((*read-eval* nil)) (read in)))))

(defun octets (string)
  (map '(simple-array (unsigned-byte 8) (*)) #'char-code string))

(deftest new-key-defaults
  (with-backend
    (let ((ec (cp:generate-key-pair :ec))
          (rsa (cp:generate-key-pair :rsa)))
      (ok (eq :p-384 (cp:key-curve ec)) ":ec → P-384")
      (ok (= 3072 (cp:key-size rsa)) ":rsa → 3072 bits")
      (ok (eq :ecdsa-p384-sha384 (cp:signature-algorithm-for-key ec)))
      (let ((cert (cp:make-self-signed-certificate ec :subject '(("CN" . "p384")))))
        (ok (eq :ecdsa-with-sha384 (cp:certificate-signature-algorithm cert))
            "certificate hash follows the P-384 key")))
    (ok (signals (cp:generate-key-pair :rsa :bits 1024) 'cp:crypto-weak-key))
    (let ((weak (handler-bind ((cp:crypto-weak-key #'continue))
                  (cp:generate-key-pair :rsa :bits 1024))))
      (ok (= 1024 (cp:key-size weak)) "CONTINUE makes the weak key"))))

(deftest ml-kem-round-trips
  (with-backend
    (loop for (alg ct-size) in '((:ml-kem-512 768) (:ml-kem-768 1088) (:ml-kem-1024 1568)
                                 (:x25519-ml-kem-768 1120))
          do (testing (string alg)
               (multiple-value-bind (sk pk) (cp:generate-kem-key-pair alg)
                 (ok (eq alg (cp:key-algorithm sk)))
                 (ok (eq alg (cp:key-algorithm pk)))
                 (multiple-value-bind (secret ct) (cp:kem-encapsulate pk)
                   (ok (= (if (eq alg :x25519-ml-kem-768) 64 32) (length secret)))
                   (ok (= ct-size (length ct)))
                   (ok (equalp secret (cp:kem-decapsulate sk ct)) "same secret")
                   (let ((bad (copy-seq ct)))
                     (setf (aref bad 0) (logxor 1 (aref bad 0)))
                     (ok (not (equalp secret (cp:kem-decapsulate sk bad)))
                         "tampered ciphertext → other secret"))))))))

(deftest ml-kem-key-files
  (with-backend
    (multiple-value-bind (sk pk) (cp:generate-kem-key-pair :ml-kem-768)
      (ok (eq :der (cp:key-encoding sk)))
      (let ((back (cp:load-private-key (cp:encode-private-key sk))))
        (ok (eq :ml-kem-768 (cp:key-algorithm back)))
        (ok (equalp (cp:key-der pk) (cp:key-der (cp:private-key-public-key back)))))
      (ok (search "BEGIN PUBLIC KEY" (cp:encode-public-key pk))))
    (multiple-value-bind (sk pk) (cp:generate-kem-key-pair :x25519-ml-kem-768)
      (ok (eq :raw (cp:key-encoding sk)))
      (ok (= 1216 (length (cp:key-der pk))) "raw hybrid public key")
      (ok (signals (cp:encode-private-key sk) 'cp:crypto-unsupported))
      (multiple-value-bind (secret ct) (cp:kem-encapsulate (cp:key-der pk)
                                                           :algorithm :x25519-ml-kem-768)
        (ok (equalp secret (cp:kem-decapsulate sk ct)) "raw public octets work")))
    (ok (signals (cp:generate-key-pair :ml-kem-768) 'cp:crypto-unsupported)
        "KEMs come from generate-kem-key-pair")))

(deftest ml-kem-pyca-gold
  (with-backend
    (let* ((sk (cp:load-private-key (pq "mlkem768-key.pem")))
           (pk (cp:load-public-key (pq "mlkem768-pub.pem")))
           (g (first *pq-gold*)))
      (ok (eq :ml-kem-768 (cp:key-algorithm sk)))
      (ok (equalp (cp:key-der pk) (cp:key-der (cp:private-key-public-key sk))))
      (ok (equal (getf g :secret)
                 (hex (cp:kem-decapsulate sk (read-octets (pq "mlkem768.ct")))))
          "Lisp decapsulates the PyCA ciphertext"))))

(deftest pq-signatures
  (with-backend
    (let ((msg (octets "sign me")))
      (loop for (alg sig-size) in '((:ml-dsa-44 2420) (:ml-dsa-65 3309) (:ml-dsa-87 4627)
                                    (:slh-dsa-sha2-128f 17088) (:slh-dsa-shake-128s 7856)
                                    (:ed25519 64))
            do (testing (string alg)
                 (multiple-value-bind (sk pk) (cp:generate-key-pair alg)
                   (ok (eq alg (cp:key-algorithm sk)))
                   (let ((sig (cp:sign msg :key sk)))
                     (ok (= sig-size (length sig)))
                     (ok (cp:verify msg sig :key pk))
                     (ok (cp:verify msg sig :key pk :algorithm alg))
                     (ok (signals (cp:verify (octets "other") sig :key pk)
                                  'cp:crypto-authentication-error))))))
      (multiple-value-bind (sk pk) (cp:generate-key-pair :ml-dsa-65)
        (declare (ignore pk))
        (ok (signals (cp:sign msg :key sk :algorithm :ml-dsa-87) 'cp:crypto-key-error)
            "algorithm and key must agree")
        (ok (signals (cp:sign msg :key sk :algorithm :ecdsa-p256-sha256)
                     'cp:crypto-key-error)
            "an ML-DSA key cannot make ECDSA signatures")))))

(deftest classical-signatures-with-key-objects
  "crypto-protocol#18: RSA / ECDSA with OpenSSL-made and loaded key objects."
  (with-backend
    (let ((msg (octets "sign me")))
      (loop for (gen alg size) in '(((:ec :curve :p-256) :ecdsa-p256-sha256 64)
                                    ((:ec) :ecdsa-p384-sha384 96)
                                    ((:ec :curve :p-521) :ecdsa-p521-sha512 132)
                                    ((:rsa :bits 2048) :rsa-pss-sha256 256)
                                    ((:rsa :bits 2048) :rsa-pss-sha512 256)
                                    ((:rsa :bits 2048) :rsa-pkcs1-sha256 256)
                                    ((:rsa :bits 2048) :rsa-pkcs1-sha384 256)
                                    ((:ec) :ecdsa-p384-sha256 96)
                                    ((:ec :curve :p-256) :ecdsa-p256-sha512 64))
            do (testing (string alg)
                 (multiple-value-bind (sk pk) (apply #'cp:generate-key-pair gen)
                   (let ((sig (cp:sign msg :key sk :algorithm alg)))
                     (ok (= size (length sig)) "ECDSA raw r || s; RSA modulus size")
                     (ok (cp:verify msg sig :key pk :algorithm alg))
                     (ok (cp:verify msg sig :key sk :algorithm alg) "private key verifies too")
                     (ok (signals (cp:verify (octets "other") sig :key pk :algorithm alg)
                                  'cp:crypto-authentication-error))
                     (ok (signals (cp:verify msg (subseq sig 1) :key pk :algorithm alg)
                                  'cp:crypto-authentication-error))))))
      (let ((ec (cp:load-private-key (fixture "ec-key.pem"))))
        (ok (signals (cp:sign msg :key ec :algorithm :ecdsa-p384-sha384) 'cp:crypto-key-error)
            "P-256 key, P-384 algorithm")
        (ok (cp:verify msg (cp:sign msg :key ec) :key ec) "algorithm from the key")))))

(deftest pq-signature-gold
  (with-backend
    (let ((msg (read-octets (pq "msg.bin"))))
      (let ((sk (cp:load-private-key (pq "mldsa65-key.pem")))
            (pk (cp:load-public-key (pq "mldsa65-pub.pem"))))
        (ok (eq :ml-dsa-65 (cp:key-algorithm sk)))
        (ok (cp:verify msg (read-octets (pq "mldsa65.sig")) :key pk)
            "PyCA ML-DSA-65 signature verifies")
        (ok (cp:verify msg (cp:sign msg :key sk) :key pk) "PyCA seed key signs"))
      (let ((sk (cp:load-private-key (pq "slhdsa-sha2-128f-key.pem"))))
        (ok (eq :slh-dsa-sha2-128f (cp:key-algorithm sk)))
        (ok (cp:verify msg (read-octets (pq "slhdsa-sha2-128f.sig"))
                       :key (cp:private-key-public-key sk))
            "openssl CLI SLH-DSA signature verifies")))))

(deftest ml-dsa-keys-and-certificates
  (with-backend
    (multiple-value-bind (sk pk) (cp:generate-key-pair :ml-dsa-65)
      (let* ((pem (cp:encode-private-key sk))
             (back (cp:load-private-key pem)))
        (ok (search "BEGIN PRIVATE KEY" pem))
        (ok (= 54 (length (cp:key-der sk))) "seed-only PKCS#8 (what PyCA reads)")
        (ok (equalp (cp:key-der sk) (cp:key-der back)) "PKCS#8 round trip")
        (ok (equalp (cp:key-der pk) (cp:key-der (cp:load-public-key (cp:encode-public-key pk)))))
        (let ((enc (cp:encode-private-key sk :password "pw")))
          (ok (equalp (cp:key-der sk) (cp:key-der (cp:load-private-key enc :password "pw"))))))
      (let ((cert (cp:make-self-signed-certificate
                   sk :subject '(("CN" . "ml-dsa.example"))
                      :subject-alt-names '((:dns "ml-dsa.example")))))
        (ok (eq :ml-dsa-65 (cp:certificate-signature-algorithm cert)))
        (ok (equal "2.16.840.1.101.3.4.3.18" (cp:certificate-signature-algorithm-oid cert)))
        (ok (cp:verify-certificate-signature cert cert))
        (ok (eq :ml-dsa-65 (cp:key-algorithm (cp:certificate-public-key cert))))
        (let ((again (cp:load-certificate (cp:encode-certificate cert))))
          (ok (equalp (cp:certificate-der cert) (cp:certificate-der again))))))))
