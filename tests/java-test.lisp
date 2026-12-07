(in-package #:crypto-backend-openssl/tests)

;;; Java (JDK + Bouncy Castle) is the main reference, PyCA the second. The
;;; suite runs twice (asd): *use-openssl-x509* T (OpenSSL's own X.509 / PKCS#8
;;; / PKCS#12 code) and NIL (crypto-protocol's Lisp code, OpenSSL math).

(defun read-gold (file)
  (with-open-file (in (fixture file) :external-format :utf-8)
    (with-standard-io-syntax
      (let ((*read-eval* nil)
            (*package* (find-package :crypto-backend-openssl/tests)))
        (read in)))))

(defun hexint (string) (parse-integer string :radix 16))

(defun %ip= (a b)
  (= (ip-protocol:ip-integer (ip-protocol:parse-ip a)) (ip-protocol:ip-integer (ip-protocol:parse-ip b))))

(defun %san= (java lisp)
  (and (= (length java) (length lisp))
       (every (lambda (j l)
                (and (eq (first j) (first l))
                     (if (eq (first j) :ip) (%ip= (second j) (second l)) (equal (second j) (second l)))))
              java lisp)))

(defun check-key-against (g key)
  (ok (eq (getf g :algorithm) (cp:key-algorithm key)) "key algorithm")
  (unless (cp:pq-signature-algorithm-p (getf g :algorithm))
    (let ((c (cp:key-components key)))
      (case (getf g :algorithm)
        (:rsa (ok (= (hexint (getf g :n)) (getf c :n)) "n")
              (ok (= (hexint (getf g :d)) (getf c :d)) "d"))
        (:ec (ok (= (hexint (getf g :d)) (getf c :d)) "d")
             (ok (equal (getf g :point)
                        (hex (getf (cp:key-components (cp:private-key-public-key key)) :point)))
                 "public point"))
        ((:ed25519 :ed448) (ok (equal (getf g :seed) (hex (getf c :seed))) "seed"))))))

(defun check-certificate-against (g c pool)
  (ok (equal (getf g :subject-string) (cp:certificate-subject-string c)))
  (ok (equal (getf g :issuer-string) (cp:certificate-issuer-string c)))
  (ok (= (getf g :serial-number) (cp:certificate-serial-number c)))
  (ok (= (getf g :not-after) (cp:certificate-not-after c)))
  (ok (%san= (getf g :subject-alt-names) (cp:certificate-subject-alt-names c)))
  (ok (equal (getf g :key-usage) (cp:certificate-key-usage c)))
  (ok (equal (getf g :extended-key-usage) (cp:certificate-extended-key-usage c)))
  (ok (eq (getf g :ca) (cp:certificate-ca-p c)))
  (ok (equal (getf g :signature-algorithm-oid) (cp:certificate-signature-algorithm-oid c)))
  (ok (equal (getf g :spki-der) (hex (cp:key-der (cp:certificate-public-key c)))))
  (ok (equal (getf g :sha256) (hex (cp:certificate-fingerprint c))) "SHA-256 fingerprint")
  (let ((issuer (find (cp:certificate-issuer-string c) pool
                      :key #'cp:certificate-subject-string :test #'equal)))
    (if (getf g :signature-valid)
        (ok (cp:verify-certificate-signature c issuer) "signature, as the JDK")
        (ok (signals (cp:verify-certificate-signature c issuer) 'cp:crypto-error)
            "bad signature, as the JDK"))))

(defun check-against-java (dir gold-file)
  (with-backend
    (let* ((gold (read-gold gold-file))
           (path (lambda (g) (fixture (format nil "~a/~a" dir (getf g :file)))))
           (pool (loop for g in gold when (eq (getf g :kind) :certificate)
                       collect (cp:load-certificate (funcall path g)))))
      (dolist (g gold)
        (testing (getf g :file)
          (ok (null (getf g :error)) "the JDK read it")
          (ecase (getf g :kind)
            (:certificate (check-certificate-against g (cp:load-certificate (funcall path g)) pool))
            ((:private-key :encrypted-private-key)
             (check-key-against g (cp:load-private-key (funcall path g) :password (getf g :password))))
            (:csr (let ((csr (cp:load-csr (funcall path g))))
                    (ok (equal (getf g :subject-string) (cp:csr-subject-string csr)))
                    (ok (%san= (getf g :subject-alt-names) (cp:csr-subject-alt-names csr)))
                    (ok (eq (getf g :signature-valid)
                            (handler-case (cp:verify-csr-signature csr)
                              (cp:crypto-error () nil))))))
            (:pkcs12
             (let ((entry (first (getf g :entries))))
               (multiple-value-bind (k c extra)
                   (cp:load-pkcs12 (funcall path g) :password (getf g :password))
                 (check-key-against entry k)
                 (ok (equal (getf entry :chain)
                            (mapcar (lambda (x) (hex (cp:certificate-fingerprint x))) (cons c extra)))
                     "certificate chain, in order"))))))))))

(deftest java-made-files
  (check-against-java "java" "java/java-gold.sexp"))

(defparameter +java-signatures+
  '(("sig-ecdsa-p384-sha384.der" :ecdsa-p384-sha384 "ca-cert.der" :der)
    ("sig-ecdsa-p256-sha256.raw" :ecdsa-p256-sha256 "leaf-cert.der" :raw)
    ("sig-rsa-pkcs1-sha256.bin" :rsa-pkcs1-sha256 "rsa-cert.der" :raw)
    ("sig-rsa-pss-sha256.bin" :rsa-pss-sha256 "rsa-cert.der" :raw)
    ("sig-ed25519.bin" :ed25519 "ed25519-cert.der" :raw)
    ("sig-ml-dsa-65.bin" :ml-dsa-65 "ml-dsa-65-cert.der" :raw)))

(deftest java-signatures-verify
  (with-backend
    (let ((msg (read-octets (fixture "java/msg.txt"))))
      (loop for (file algorithm cert form) in +java-signatures+
            do (let* ((pub (cp:certificate-public-key
                            (cp:load-certificate (fixture (concatenate 'string "java/" cert)))))
                      (sig (read-octets (fixture (concatenate 'string "java/" file))))
                      (sig (if (eq form :der)
                               (cp:ecdsa-der-to-raw sig (ceiling (cp:key-size pub) 8))
                               sig)))
                 (testing file
                   (ok (cp:verify msg sig :algorithm algorithm :key pub))
                   (ok (signals (cp:verify (subseq msg 1) sig :algorithm algorithm :key pub)
                                'cp:crypto-authentication-error))))))))

;;; Made here, read and verified by the JDK

(defparameter +made-message+
  (map '(simple-array (unsigned-byte 8) (*)) #'char-code (format nil "hello from lisp~%")))

(defun write-made (dir native)
  "Fresh files in tests/fixtures/DIR/ with *USE-OPENSSL-X509* = NATIVE; then
tests/java/check.sh --update records what the JDK sees."
  (let ((dir (fixture (format nil "~a/" dir)))
        (crypto-backend-openssl:*use-openssl-x509* native))
    (ensure-directories-exist dir)
    (flet ((out (name octets)
             (with-open-file (s (merge-pathnames name dir) :direction :output
                                :element-type '(unsigned-byte 8) :if-exists :supersede)
               (write-sequence octets s))))
      (with-backend
        (let* ((ca-key (cp:generate-key-pair :ec))
               (leaf-key (cp:generate-key-pair :ec :curve :p-256))
               (rsa-key (cp:generate-key-pair :rsa))
               (ml-key (cp:generate-key-pair :ml-dsa-65))
               (nb (encode-universal-time 0 0 0 1 1 2026 0))
               (ca (cp:make-self-signed-certificate
                    ca-key :subject '(("C" . "NL") ("O" . "Lisp") ("CN" . "Lisp OpenSSL CA"))
                           :ca t :path-length 0 :key-usage '(:key-cert-sign :crl-sign)
                           :not-before nb :days 3650))
               (leaf (cp:make-certificate
                      :subject '(("CN" . "leaf.lisp.test")) :issuer ca
                      :public-key (cp:private-key-public-key leaf-key) :signing-key ca-key
                      :not-before nb :days 365
                      :subject-alt-names '((:dns "leaf.lisp.test") (:ip "2001:db8::9"))
                      :key-usage '(:digital-signature) :extended-key-usage '(:server-auth)))
               (rsa (cp:make-self-signed-certificate
                     rsa-key :subject '(("CN" . "rsa.lisp.test")) :not-before nb :days 365))
               (ml (cp:make-self-signed-certificate
                    ml-key :subject '(("CN" . "ml-dsa.lisp.test")) :not-before nb :days 365))
               (csr (cp:make-csr leaf-key :subject '(("CN" . "csr.lisp.test"))
                                          :subject-alt-names '((:dns "csr.lisp.test")))))
          (out "ca-cert.der" (cp:certificate-der ca))
          (out "leaf-cert.der" (cp:certificate-der leaf))
          (out "rsa-cert.der" (cp:certificate-der rsa))
          (out "ml-dsa-65-cert.der" (cp:certificate-der ml))
          (out "csr.der" (cp:csr-der csr))
          (out "leaf-key-enc.der" (cp:encode-private-key leaf-key :encoding :der :password "secret"))
          (out "ml-dsa-65-key.der" (cp:encode-private-key ml-key :encoding :der))
          (out "leaf.p12" (cp:encode-pkcs12 :private-key leaf-key :certificate leaf
                                            :ca-certificates (list ca)
                                            :password "secret" :name "leaf"))
          (out "msg.txt" +made-message+)
          (loop for (file algorithm key) in
                (list (list "sig-ecdsa-p384-sha384.raw" :ecdsa-p384-sha384 ca-key)
                      (list "sig-ecdsa-p256-sha256.raw" :ecdsa-p256-sha256 leaf-key)
                      (list "sig-rsa-pkcs1-sha256.bin" :rsa-pkcs1-sha256 rsa-key)
                      (list "sig-rsa-pss-sha256.bin" :rsa-pss-sha256 rsa-key)
                      (list "sig-ml-dsa-65.bin" :ml-dsa-65 ml-key))
                do (out file (cp:sign +made-message+ :algorithm algorithm :key key))))))))

(defun check-made (dir)
  (check-against-java dir (format nil "~a/java-gold.sexp" dir))
  (dolist (g (read-gold (format nil "~a/java-gold.sexp" dir)))
    (when (member (getf g :kind) '(:certificate :csr))
      (ok (eq t (getf g :signature-valid)) (format nil "the JDK verifies ~a" (getf g :file)))))
  (let ((verdicts (read-gold (format nil "~a/java-verify.sexp" dir))))
    (ok (= 5 (length verdicts)))
    (dolist (v verdicts)
      (ok (eq t (getf v :valid)) (format nil "the JDK verifies ~a" (getf v :signature))))))

(deftest openssl-made-files-in-java
  (check-made "made-native"))

(deftest lisp-made-files-in-java
  (check-made "made-lisp"))
