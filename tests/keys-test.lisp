(in-package #:crypto-backend-openssl/tests)

;;; Key files vs PyCA cryptography (tests/fixtures/gold.sexp).

(deftest load-private-keys-match-pyca
  (with-backend
    (dolist (g (getf *gold* :keys))
      (let* ((file (getf g :file))
             (key (cp:load-private-key (fixture file) :password (getf g :password))))
        (testing file
          (ok (eq (getf g :algorithm) (cp:key-algorithm key)))
          (ok (eql (getf g :size) (cp:key-size key)))
          (ok (eq (getf g :curve) (cp:key-curve key)))
          (ok (equal (getf g :pkcs8-der) (hex (cp:key-der key))))
          (ok (equal (getf g :spki-der)
                     (hex (cp:key-der (cp:private-key-public-key key))))))))))

(deftest load-public-key-pem
  (with-backend
    (let ((pub (cp:load-public-key (fixture "rsa-pub.pem")))
          (g (gold :keys "rsa-key.pem")))
      (ok (typep pub 'cp:public-key))
      (ok (eq :rsa (cp:key-algorithm pub)))
      (ok (equal (getf g :spki-der) (hex (cp:key-der pub)))))))

(deftest encrypted-key-password-errors
  (with-backend
    (ok (signals (cp:load-private-key (fixture "rsa-key-enc.pem"))
                 'cp:crypto-password-required))
    (ok (signals (cp:load-private-key (fixture "rsa-key-enc.der"))
                 'cp:crypto-password-required))
    (ok (signals (cp:load-private-key (fixture "rsa-key-enc.pem") :password "wrong")
                 'cp:crypto-bad-password))
    (let ((key (handler-bind ((cp:crypto-password-required
                                (lambda (c) (cp:use-password "secret" c))))
                 (cp:load-private-key (fixture "rsa-key-enc.pem")))))
      (ok (eq :rsa (cp:key-algorithm key))))))

(deftest garbage-is-format-error
  (with-backend
    (ok (signals (cp:load-private-key "not a key") 'cp:crypto-format-error))
    (ok (signals (cp:load-public-key (make-array 3 :element-type '(unsigned-byte 8)
                                                   :initial-contents '(48 1 0)))
                 'cp:crypto-format-error))))

(deftest private-key-round-trips
  (with-backend
    (let ((key (cp:load-private-key (fixture "ec-key.pem"))))
      (ok (string= (uiop:read-file-string (fixture "ec-key.pem"))
                   (cp:encode-private-key key)))
      (ok (equalp (cp:key-der key) (cp:encode-private-key key :encoding :der)))
      (let ((enc (cp:encode-private-key key :password "pw")))
        (ok (search "BEGIN ENCRYPTED PRIVATE KEY" enc))
        (ok (equalp (cp:key-der key)
                    (cp:key-der (cp:load-private-key enc :password "pw")))))
      (let ((trad (cp:encode-private-key key :format :traditional)))
        (ok (search "BEGIN EC PRIVATE KEY" trad))
        (ok (equalp (cp:key-der key) (cp:key-der (cp:load-private-key trad))))))
    (let ((rsa (cp:load-private-key (fixture "rsa-key.pem"))))
      (ok (string= (uiop:read-file-string (fixture "rsa-key-traditional.pem"))
                   (cp:encode-private-key rsa :format :traditional)))
      (ok (string= (uiop:read-file-string (fixture "rsa-pub.pem"))
                   (cp:encode-public-key rsa))))))

(deftest generate-key-pairs
  (with-backend
    (loop for (alg args size curve) in '((:rsa (:bits 2048) 2048 nil)
                                         (:ec (:curve :p-384) 384 :p-384)
                                         (:ecdsa-p256-sha256 () 256 :p-256)
                                         (:ed25519 () nil nil))
          do (multiple-value-bind (sk pk) (apply #'cp:generate-key-pair alg args)
               (testing (string alg)
                 (ok (typep sk 'cp:private-key))
                 (ok (typep pk 'cp:public-key))
                 (ok (eql size (cp:key-size sk)))
                 (ok (eq curve (cp:key-curve sk)))
                 (ok (equalp (cp:key-der pk)
                             (cp:key-der (cp:load-public-key (cp:encode-public-key pk))))))))))

(deftest digest-and-hmac
  (with-backend
    (let ((abc (map '(vector (unsigned-byte 8)) #'char-code "abc")))
      (ok (equal "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
                 (hex (cp:digest abc))))
      (ok (equal "a9993e364706816aba3e25717850c26c9cd0d89d"
                 (hex (cp:digest abc :algorithm :sha1))))
      (ok (equal "2d93cbc1be167bcb1637a4a23cbff01a7878f0c50ee833954ea5221bb1b8c628"
                 (hex (cp:hmac (map '(vector (unsigned-byte 8)) #'char-code "key")
                               (map '(vector (unsigned-byte 8)) #'char-code "msg")))))
      (ok (signals (cp:digest abc :algorithm :no-such-hash) 'cp:crypto-unsupported)))))
