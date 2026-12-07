(in-package #:crypto-backend-openssl)

(defclass openssl-crypto-backend (cp:crypto-backend) ()
  (:documentation "OpenSSL (libcrypto via cl-stack-ssl) backend: X.509, key files,
PKCS#12, digests and HMAC. Mix with crypto-backend-ironclad for AEAD and
signatures: (defclass both (openssl-crypto-backend ironclad-crypto-backend) ())."))

(defvar *use-openssl-x509* t
  "T: certificates, key files and PKCS#12 go through OpenSSL (X509_sign,
OSSL_DECODER, PKCS12_create ...). NIL: crypto-protocol's own Lisp code with
this backend's math. Certificate parsing is always crypto-protocol's.")

(defun make-openssl-crypto-backend ()
  (make-instance 'openssl-crypto-backend))

(defun use-openssl-crypto-backend ()
  "Bind *CRYPTO-BACKEND* to a fresh OpenSSL backend."
  (setf cp:*crypto-backend* (make-openssl-crypto-backend)))

;;; ---------------------------------------------------------------------------
;;; Helpers
;;; ---------------------------------------------------------------------------

(deftype octets () '(simple-array (unsigned-byte 8) (*)))

(defvar *pq-key-output-formats* "seed-only,priv-only"
  "How ML-DSA / ML-KEM private keys are written in PKCS#8, most preferred first.
The seed-only form is what PyCA cryptography, Go and BoringSSL read; OpenSSL 3.5
writes seed + expanded key by default. NIL keeps OpenSSL's choice. Applied to
the default provider once per process (process-wide).")

(defvar *pq-formats-applied* nil)

(defun %apply-pq-key-output-formats ()
  (unless *pq-formats-applied*
    (setf *pq-formats-applied* t)
    (when *pq-key-output-formats*
      (let ((prov (%ossl-provider-load (cffi:null-pointer) "default")))
        (unless (cffi:null-pointer-p prov)
          (dolist (name '("ml-dsa.output_formats" "ml-kem.output_formats"))
            (%ossl-provider-add-conf-parameter prov name *pq-key-output-formats*)))))))

(defun %forget-pq-formats () (setf *pq-formats-applied* nil))
(uiop:register-image-dump-hook '%forget-pq-formats)

(defun %ensure-openssl ()
  (cl+ssl::ensure-initialized)
  (%apply-pq-key-output-formats))

(defun %openssl-errors ()
  "Drain the OpenSSL error queue into one string (or NIL)."
  (cffi:with-foreign-pointer (buf 256)
    (loop for e = (%err-get-error)
          until (zerop e)
          collect (progn (%err-error-string-n e buf 256)
                         (cffi:foreign-string-to-lisp buf))
            into msgs
          finally (return (when msgs (format nil "~{~a~^; ~}" msgs))))))

(defun %fail (condition-type what)
  (let ((detail (%openssl-errors)))
    (error condition-type
           :message (format nil "~a~@[ (~a)~]" what detail))))

(defun %octets-from-pointer (ptr len)
  (let ((out (make-array len :element-type '(unsigned-byte 8))))
    (dotimes (i len out)
      (setf (aref out i) (cffi:mem-aref ptr :uint8 i)))))

(defmacro with-foreign-octets ((ptr octets &optional len) &body body)
  "Copy OCTETS into foreign memory bound to PTR (+ LEN) for BODY."
  (let ((v (gensym "V")) (n (gensym "N")))
    `(let* ((,v ,octets)
            (,n (length ,v)))
       (cffi:with-foreign-pointer (,ptr (max 1 ,n))
         (dotimes (i ,n) (setf (cffi:mem-aref ,ptr :uint8 i) (aref ,v i)))
         (let (,@(when len `((,len ,n))))
           ,@body)))))

(defmacro with-password ((ptr len password) &body body)
  "PASSWORD (string → UTF-8, octets, or NIL) as a NUL-terminated buffer."
  (let ((p (gensym "P")) (bytes (gensym "BYTES")))
    `(let* ((,p ,password)
            (,bytes (etypecase ,p
                      (null nil)
                      (string (%utf-8-octets ,p))
                      (vector (coerce ,p 'octets)))))
       (if (null ,bytes)
           (let ((,ptr (cffi:null-pointer)) (,len 0))
             (declare (ignorable ,len))
             ,@body)
           (cffi:with-foreign-pointer (,ptr (1+ (length ,bytes)))
             (dotimes (i (length ,bytes))
               (setf (cffi:mem-aref ,ptr :uint8 i) (aref ,bytes i)))
             (setf (cffi:mem-aref ,ptr :uint8 (length ,bytes)) 0)
             (let ((,len (length ,bytes)))
               (declare (ignorable ,len))
               ,@body))))))

(defun %utf-8-octets (string)
  (coerce (babel:string-to-octets string :encoding :utf-8) 'octets))

(defun %utf-8-string (octets)
  (babel:octets-to-string octets :encoding :utf-8))

(defun %free (ptr)
  (unless (cffi:null-pointer-p ptr)
    (%crypto-free ptr (cffi:null-pointer) 0)))

(defmacro with-i2d ((octets) form-with-pp &body body)
  "Run an i2d_* call: FORM-WITH-PP gets a pointer-to-pointer `pp`; bind OCTETS."
  `(cffi:with-foreign-object (pp :pointer)
     (setf (cffi:mem-ref pp :pointer) (cffi:null-pointer))
     (let ((n ,form-with-pp))
       (when (<= n 0) (%fail 'cp:crypto-error "DER encoding failed"))
       (let* ((buf (cffi:mem-ref pp :pointer))
              (,octets (unwind-protect (%octets-from-pointer buf n) (%free buf))))
         ,@body))))

(defun %d2i (fn octets)
  "Call d2i-style FN (a pp len) on OCTETS. → pointer or null."
  (with-foreign-octets (buf octets len)
    (cffi:with-foreign-object (pp :pointer)
      (setf (cffi:mem-ref pp :pointer) buf)
      (funcall fn (cffi:null-pointer) pp len))))

(defun %d2i-complete-p (fn free octets)
  "True when d2i-style FN parses all of OCTETS."
  (with-foreign-octets (buf octets len)
    (cffi:with-foreign-object (pp :pointer)
      (setf (cffi:mem-ref pp :pointer) buf)
      (let ((obj (funcall fn (cffi:null-pointer) pp len)))
        (prog1 (and (not (cffi:null-pointer-p obj))
                    (= len (- (cffi:pointer-address (cffi:mem-ref pp :pointer))
                              (cffi:pointer-address buf))))
          (unless (cffi:null-pointer-p obj) (funcall free obj))
          (%err-clear-error))))))

(defun %bio-octets (bio)
  (cffi:with-foreign-object (p :pointer)
    (let ((n (%bio-ctrl bio +bio-ctrl-info+ 0 p)))
      (%octets-from-pointer (cffi:mem-ref p :pointer) n))))

(defmacro with-mem-bio ((bio) &body body)
  `(let ((,bio (%bio-new (%bio-s-mem))))
     (when (cffi:null-pointer-p ,bio) (%fail 'cp:crypto-error "BIO_new failed"))
     (unwind-protect (progn ,@body) (%bio-free ,bio))))

(defun %ascii-string (octets)
  (map 'string #'code-char octets))

(defun %pem-p (octets)
  "PEM text, as opposed to DER (which starts with a SEQUENCE tag)."
  (let ((first (find-if-not (lambda (b) (member b '(9 10 13 32))) octets)))
    (and first (/= first #x30))))

;;; ---------------------------------------------------------------------------
;;; PEM
;;; ---------------------------------------------------------------------------

(defun %decode-pem (octets)
  (%ensure-openssl)
  (%err-clear-error)
  (with-foreign-octets (buf octets len)
    (let ((bio (%bio-new-mem-buf buf len)))
      (unwind-protect
           (cffi:with-foreign-objects ((name :pointer) (header :pointer)
                                       (data :pointer) (dlen :long))
             (prog1
                 (loop while (= 1 (%pem-read-bio bio name header data dlen))
                       collect (let ((n (cffi:mem-ref name :pointer))
                                     (h (cffi:mem-ref header :pointer))
                                     (d (cffi:mem-ref data :pointer)))
                                 (unwind-protect
                                      (cons (cffi:foreign-string-to-lisp n)
                                            (%octets-from-pointer
                                             d (cffi:mem-ref dlen :long)))
                                   (%free n) (%free h) (%free d))))
               (let ((e (%err-peek-last-error)))
                 (if (or (zerop e) (= (logand e #x7FFFFF) +pem-r-no-start-line+))
                     (%err-clear-error)
                     (%fail 'cp:crypto-format-error "bad PEM block")))))
        (%bio-free bio)))))

(defun %encode-pem (label der)
  (%ensure-openssl)
  (with-mem-bio (bio)
    (with-foreign-octets (buf der len)
      (when (<= (%pem-write-bio bio label "" buf len) 0)
        (%fail 'cp:crypto-error "PEM_write_bio failed")))
    (%ascii-string (%bio-octets bio))))

;;; ---------------------------------------------------------------------------
;;; Digest / HMAC
;;; ---------------------------------------------------------------------------

(defun %digest-name (algorithm)
  (case algorithm
    (:blake2 "BLAKE2B-512")
    (:blake2s "BLAKE2S-256")
    (t (string-upcase (string algorithm)))))

(defmethod cp:backend-digest ((b openssl-crypto-backend) algorithm data
                              &key (start 0) end)
  (%ensure-openssl)
  (let ((data (subseq data start (or end (length data)))))
    (with-foreign-octets (buf data len)
      (cffi:with-foreign-objects ((md :uint8 64) (md-len :size))
        (unless (= 1 (%evp-q-digest (cffi:null-pointer) (%digest-name algorithm)
                                    (cffi:null-pointer) buf len md md-len))
          (%fail 'cp:crypto-unsupported
                 (format nil "digest ~s" algorithm)))
        (%octets-from-pointer md (cffi:mem-ref md-len :size))))))

(defmethod cp:backend-hmac ((b openssl-crypto-backend) algorithm key data
                            &key (start 0) end)
  (%ensure-openssl)
  (let ((data (subseq data start (or end (length data)))))
    (with-foreign-octets (kbuf key klen)
      (with-foreign-octets (dbuf data dlen)
        (cffi:with-foreign-objects ((out :uint8 64) (out-len :size))
          (when (cffi:null-pointer-p
                 (%evp-q-mac (cffi:null-pointer) "HMAC" (cffi:null-pointer)
                             (%digest-name algorithm) (cffi:null-pointer)
                             kbuf klen dbuf dlen out 64 out-len))
            (%fail 'cp:crypto-unsupported (format nil "HMAC ~s" algorithm)))
          (%octets-from-pointer out (cffi:mem-ref out-len :size)))))))
