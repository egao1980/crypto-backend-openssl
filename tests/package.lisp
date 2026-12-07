(defpackage #:crypto-backend-openssl/tests
  (:use #:cl #:rove)
  (:local-nicknames (#:cp #:crypto-protocol)))

(in-package #:crypto-backend-openssl/tests)

(defvar *backend* (crypto-backend-openssl:make-openssl-crypto-backend))

(defun fixture (name)
  (asdf:system-relative-pathname "crypto-backend-openssl"
                                 (concatenate 'string "tests/fixtures/" name)))

(defvar *gold*
  (with-open-file (in (fixture "gold.sexp"))
    (with-standard-io-syntax
      (let ((*read-eval* nil)) (read in)))))

(defun gold (kind file)
  (find file (getf *gold* kind) :key (lambda (p) (getf p :file)) :test #'string=))

(defun hex (octets)
  (format nil "~(~{~2,'0x~}~)" (coerce octets 'list)))

(defun unhex (string)
  (let ((out (make-array (/ (length string) 2) :element-type '(unsigned-byte 8))))
    (dotimes (i (length out) out)
      (setf (aref out i) (parse-integer string :start (* 2 i) :end (+ 2 (* 2 i))
                                               :radix 16)))))

(defmacro with-backend (&body body)
  `(let ((cp:*crypto-backend* *backend*)) ,@body))
