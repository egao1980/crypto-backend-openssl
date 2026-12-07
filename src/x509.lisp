(in-package #:crypto-backend-openssl)

;;; X.509: DER <-> crypto-protocol CERTIFICATE via libcrypto.

;;; Extension vocabularies (keyword <-> OpenSSL name / bit).

(defparameter *key-usage-bits*
  '((:digital-signature "digitalSignature" #x80)
    (:content-commitment "nonRepudiation" #x40)
    (:key-encipherment "keyEncipherment" #x20)
    (:data-encipherment "dataEncipherment" #x10)
    (:key-agreement "keyAgreement" #x08)
    (:key-cert-sign "keyCertSign" #x04)
    (:crl-sign "cRLSign" #x02)
    (:encipher-only "encipherOnly" #x01)
    (:decipher-only "decipherOnly" #x8000)))

(defparameter *extended-key-usages*
  '((:server-auth "serverAuth")
    (:client-auth "clientAuth")
    (:code-signing "codeSigning")
    (:email-protection "emailProtection")
    (:time-stamping "timeStamping")
    (:ocsp-signing "OCSPSigning")
    (:any-extended-key-usage "anyExtendedKeyUsage")))

(defmacro with-x509 ((var form) &body body)
  `(let ((,var ,form))
     (unwind-protect (progn ,@body)
       (unless (cffi:null-pointer-p ,var) (%x509-free ,var)))))

;;; ---------------------------------------------------------------------------
;;; Reading fields
;;; ---------------------------------------------------------------------------

(defun %asn1-string-utf8 (str)
  (cffi:with-foreign-object (out :pointer)
    (let ((n (%asn1-string-to-utf8 out str)))
      (when (< n 0) (%fail 'cp:crypto-format-error "bad ASN.1 string"))
      (let ((p (cffi:mem-ref out :pointer)))
        (unwind-protect (%utf-8-string (%octets-from-pointer p n))
          (%free p))))))

(defun %asn1-string-octets (str)
  (%octets-from-pointer (%asn1-string-get0-data str) (%asn1-string-length str)))

(defun %obj-txt (obj)
  "Dotted OID string for an ASN1_OBJECT."
  (cffi:with-foreign-pointer (buf 128)
    (%obj-obj2txt buf 128 obj 1)
    (cffi:foreign-string-to-lisp buf)))

(defun %name-alist (name)
  (loop for i below (%x509-name-entry-count name)
        for e = (%x509-name-get-entry name i)
        for obj = (%x509-name-entry-get-object e)
        for nid = (%obj-obj2nid obj)
        collect (cons (if (zerop nid) (%obj-txt obj) (%obj-nid2sn nid))
                      (%asn1-string-utf8 (%x509-name-entry-get-data e)))))

(defun %name-string (name)
  (with-mem-bio (bio)
    (when (< (%x509-name-print-ex bio name 0 +xn-flag-rfc4514+) 0)
      (%fail 'cp:crypto-format-error "cannot print name"))
    (%utf-8-string (%bio-octets bio))))

(defun %asn1-time-universal (time)
  ;; struct tm: nine ints first (sec min hour mday mon year ...), then
  ;; platform extras; 64 bytes covers every libc.
  (cffi:with-foreign-pointer (tm 64)
    (unless (= 1 (%asn1-time-to-tm time tm))
      (%fail 'cp:crypto-format-error "bad certificate time"))
    (flet ((field (i) (cffi:mem-aref tm :int i)))
      (encode-universal-time (field 0) (field 1) (field 2) (field 3)
                             (1+ (field 4)) (+ 1900 (field 5)) 0))))

(defun %serial-number (x)
  (let ((bn (%asn1-integer-to-bn (%x509-get0-serial-number x) (cffi:null-pointer))))
    (unwind-protect
         (let ((hex (%bn-bn2hex bn)))
           (unwind-protect
                (let ((s (cffi:foreign-string-to-lisp hex)))
                  (if (and (plusp (length s)) (char= (char s 0) #\-))
                      (- (parse-integer s :start 1 :radix 16))
                      (parse-integer s :radix 16)))
             (%free hex)))
      (%bn-free bn))))

(defun %ip-string (octets)
  (ip-protocol:ip-string
   (make-instance (if (= 4 (length octets))
                      'ip-protocol:ipv4-address
                      'ip-protocol:ipv6-address)
                  :value (reduce (lambda (acc b) (+ (ash acc 8) b)) octets
                                 :initial-value 0))))

(defun %subject-alt-names (x)
  (let ((gens (%x509-get-ext-d2i x +nid-subject-alt-name+
                                 (cffi:null-pointer) (cffi:null-pointer))))
    (unless (cffi:null-pointer-p gens)
      (unwind-protect
           (loop for i below (%sk-num gens)
                 for g = (%sk-value gens i)
                 for type = (cffi:foreign-slot-value g '(:struct general-name) 'type)
                 for d = (cffi:foreign-slot-value g '(:struct general-name) 'd)
                 collect (cond ((= type +gen-dns+) (list :dns (%asn1-string-utf8 d)))
                               ((= type +gen-email+) (list :email (%asn1-string-utf8 d)))
                               ((= type +gen-uri+) (list :uri (%asn1-string-utf8 d)))
                               ((= type +gen-ipadd+)
                                (list :ip (%ip-string (%asn1-string-octets d))))
                               (t (list :other type))))
        (%general-names-free gens)))))

(defun %key-usage (x)
  (let ((bits (%x509-get-key-usage x)))
    (unless (= bits #xFFFFFFFF)
      (loop for (kw nil bit) in *key-usage-bits*
            when (logtest bits bit) collect kw))))

(defun %extended-key-usage (x)
  (let ((sk (%x509-get-ext-d2i x +nid-ext-key-usage+
                               (cffi:null-pointer) (cffi:null-pointer))))
    (unless (cffi:null-pointer-p sk)
      (unwind-protect
           (loop for i below (%sk-num sk)
                 for obj = (%sk-value sk i)
                 for nid = (%obj-obj2nid obj)
                 for sn = (unless (zerop nid) (%obj-nid2sn nid))
                 collect (or (first (find sn *extended-key-usages*
                                          :key #'second :test #'equal))
                             (%obj-txt obj)))
        (%extended-key-usage-free sk)))))

(defun %certificate-from-x509 (x der)
  (let* ((flags (%x509-get-extension-flags x))
         (sig-nid (%x509-get-signature-nid x))
         (pathlen (%x509-get-pathlen x)))
    (when (logtest flags +exflag-invalid+)
      (%fail 'cp:crypto-format-error "invalid certificate extensions"))
    (make-instance 'cp:certificate
                   :der der
                   :version (1+ (%x509-get-version x))
                   :serial-number (%serial-number x)
                   :subject (%name-alist (%x509-get-subject-name x))
                   :subject-string (%name-string (%x509-get-subject-name x))
                   :issuer (%name-alist (%x509-get-issuer-name x))
                   :issuer-string (%name-string (%x509-get-issuer-name x))
                   :not-before (%asn1-time-universal (%x509-get0-not-before x))
                   :not-after (%asn1-time-universal (%x509-get0-not-after x))
                   :subject-alt-names (%subject-alt-names x)
                   :key-usage (%key-usage x)
                   :extended-key-usage (%extended-key-usage x)
                   :ca (and (logtest flags +exflag-bcons+)
                            (logtest flags +exflag-ca+))
                   :path-length (when (>= pathlen 0) pathlen)
                   :signature-algorithm (intern (string-upcase (%obj-nid2sn sig-nid))
                                                :keyword)
                   :signature-algorithm-oid (%obj-txt (%obj-nid2obj sig-nid))
                   :public-key (%public-key-from-pkey (%x509-get0-pubkey x)))))

(defun %certificate-from-der (der)
  (%ensure-openssl)
  (%err-clear-error)
  (with-x509 (x (%d2i #'%d2i-x509 der))
    (when (cffi:null-pointer-p x)
      (%fail 'cp:crypto-format-error "certificate DER does not parse"))
    (%certificate-from-x509 x der)))

(defmethod cp:backend-load-certificates ((b openssl-crypto-backend) octets format)
  (let ((format (if (eq format :auto) (if (%pem-p octets) :pem :der) format)))
    (ecase format
      (:der (list (%certificate-from-der octets)))
      (:pem (loop for (label . der) in (%decode-pem octets)
                  when (member label '("CERTIFICATE" "X509 CERTIFICATE") :test #'string=)
                    collect (%certificate-from-der der))))))

(defmethod cp:backend-verify-certificate-signature ((b openssl-crypto-backend)
                                                    certificate public-key)
  (%ensure-openssl)
  (with-x509 (x (%d2i #'%d2i-x509 (cp:certificate-der certificate)))
    (with-pkey (pkey (%public-pkey public-key))
      (if (= 1 (%x509-verify x pkey))
          t
          (%fail 'cp:crypto-authentication-error
                 "certificate signature does not verify")))))

;;; ---------------------------------------------------------------------------
;;; Building
;;; ---------------------------------------------------------------------------

(defun %x509-name (alist)
  (let ((name (%x509-name-new)))
    (loop for (field . value) in alist
          for bytes = (%utf-8-octets value)
          do (with-foreign-octets (buf bytes len)
               (unless (= 1 (%x509-name-add-entry-by-txt
                             name (if (symbolp field) (symbol-name field) field)
                             +mbstring-utf8+ buf len -1 0))
                 (%x509-name-free name)
                 (%fail 'cp:crypto-error (format nil "bad name field ~a=~a" field value)))))
    name))

(defun %random-serial ()
  (cffi:with-foreign-pointer (buf 20)
    (unless (= 1 (%rand-bytes buf 20))
      (%fail 'cp:crypto-error "RAND_bytes failed"))
    ;; 159 bits, positive and non-zero (RFC 5280 4.1.2.2).
    (let ((n (reduce (lambda (acc b) (+ (ash acc 8) b))
                     (%octets-from-pointer buf 20) :initial-value 0)))
      (max 1 (ldb (byte 159 0) n)))))

(defun %set-serial (x serial)
  (cffi:with-foreign-object (bnp :pointer)
    (setf (cffi:mem-ref bnp :pointer) (cffi:null-pointer))
    (when (zerop (%bn-hex2bn bnp (format nil "~x" serial)))
      (%fail 'cp:crypto-error "bad serial number"))
    (let ((bn (cffi:mem-ref bnp :pointer)))
      (unwind-protect
           (let ((ai (%bn-to-asn1-integer bn (cffi:null-pointer))))
             (unwind-protect (%x509-set-serial-number x ai)
               (%asn1-integer-free ai)))
        (%bn-free bn)))))

(defun %unix-time (universal-time)
  (- universal-time #.(encode-universal-time 0 0 0 1 1 1970 0)))

(defun %conf-value (string)
  (when (find #\, string)
    (error 'cp:crypto-error
           :message (format nil "comma in certificate field value ~s" string)))
  string)

(defun %san-conf (sans)
  (format nil "~{~a~^,~}"
          (loop for (type value) in sans
                collect (concatenate 'string
                                     (ecase type
                                       (:dns "DNS:") (:ip "IP:")
                                       (:email "email:") (:uri "URI:"))
                                     (%conf-value
                                      (if (typep value 'ip-protocol:ip-address)
                                          (ip-protocol:ip-string value)
                                          value))))))

(defun %key-usage-conf (usages)
  (format nil "critical,~{~a~^,~}"
          (loop for u in usages
                collect (or (second (assoc u *key-usage-bits*))
                            (error 'cp:crypto-error
                                   :message (format nil "unknown key usage ~s" u))))))

(defun %eku-conf (usages)
  (format nil "~{~a~^,~}"
          (loop for u in usages
                collect (if (stringp u)
                            (%conf-value u)
                            (or (second (assoc u *extended-key-usages*))
                                (error 'cp:crypto-error
                                       :message (format nil "unknown extended key usage ~s"
                                                        u)))))))

(defun %add-extension (x ctx nid value)
  (let ((ext (%x509v3-ext-conf-nid (cffi:null-pointer) ctx nid value)))
    (when (cffi:null-pointer-p ext)
      (%fail 'cp:crypto-error (format nil "bad extension ~a" value)))
    (unwind-protect
         (unless (= 1 (%x509-add-ext x ext -1))
           (%fail 'cp:crypto-error "X509_add_ext failed"))
      (%x509-extension-free ext))))

(defun %signing-digest (pkey hash)
  (if (let ((alg (%pkey-algorithm pkey)))
        (or (member alg '(:ed25519 :ed448)) (cp:pq-signature-algorithm-p alg)))
      (cffi:null-pointer)
      (let ((md (%evp-get-digestbyname (%digest-name hash))))
        (when (cffi:null-pointer-p md)
          (error 'cp:crypto-unsupported
                 :message (format nil "signature hash ~s" hash)))
        md)))

(defmethod cp:backend-make-certificate ((b openssl-crypto-backend)
                                        &key subject issuer public-key signing-key
                                          serial-number not-before not-after
                                          subject-alt-names key-usage
                                          extended-key-usage ca path-length
                                          (hash :sha256) (key-identifiers t)
                                          issuer-certificate)
  "HASH: crypto-protocol passes one matching SIGNING-KEY; ignored for EdDSA, ML-DSA, SLH-DSA."
  (%ensure-openssl)
  (%err-clear-error)
  (with-x509 (x (%x509-new))
    (with-pkey (pub (%public-pkey public-key))
      (with-pkey (signer (%private-pkey signing-key))
        (%x509-set-version x 2)
        (%set-serial x (or serial-number (%random-serial)))
        (%asn1-time-set (%x509-getm-not-before x) (%unix-time not-before))
        (%asn1-time-set (%x509-getm-not-after x) (%unix-time not-after))
        (let ((sn (%x509-name subject)) (in (%x509-name issuer)))
          (unwind-protect (progn (%x509-set-subject-name x sn)
                                 (%x509-set-issuer-name x in))
            (%x509-name-free sn) (%x509-name-free in)))
        (%x509-set-pubkey x pub)
        ;; X509V3_CTX is ~64 bytes; X509V3_set_ctx zeroes it. The authority key
        ;; id comes from the issuer certificate: X itself when self-issued.
        (with-x509 (issuer-x (if issuer-certificate
                                 (%d2i #'%d2i-x509 (cp:certificate-der issuer-certificate))
                                 (cffi:null-pointer)))
         (cffi:with-foreign-pointer (ctx 256)
          (%x509v3-set-ctx ctx (cond (issuer-certificate issuer-x)
                                     ((equal subject issuer) x)
                                     (t (cffi:null-pointer)))
                           x (cffi:null-pointer) (cffi:null-pointer) 0)
          (%x509v3-set-issuer-pkey ctx signer)
          (%add-extension x ctx +nid-basic-constraints+
                          (format nil "critical,CA:~:[FALSE~;TRUE~]~@[,pathlen:~d~]"
                                  ca (and ca path-length)))
          (when key-usage
            (%add-extension x ctx +nid-key-usage+ (%key-usage-conf key-usage)))
          (when extended-key-usage
            (%add-extension x ctx +nid-ext-key-usage+ (%eku-conf extended-key-usage)))
          (when subject-alt-names
            (%add-extension x ctx +nid-subject-alt-name+ (%san-conf subject-alt-names)))
          (when key-identifiers
            (%add-extension x ctx +nid-subject-key-identifier+ "hash")
            (when (or issuer-certificate (equal subject issuer))
              (%add-extension x ctx +nid-authority-key-identifier+ "keyid:always")))))
        (when (<= (%x509-sign x signer (%signing-digest signer hash)) 0)
          (%fail 'cp:crypto-error "X509_sign failed"))
        (with-i2d (der) (%i2d-x509 x pp)
          (%certificate-from-der der))))))
