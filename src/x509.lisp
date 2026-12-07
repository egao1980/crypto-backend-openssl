(in-package #:crypto-backend-openssl)

;;; X.509 via libcrypto: building (X509_sign) and signature checks (X509_verify),
;;; used while *USE-OPENSSL-X509* is T. Parsing is crypto-protocol's.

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

(defun %certificate-from-der (der)
  "Parsed by crypto-protocol (since backend 0.3.0), as with any backend."
  (cp:load-certificate der :format :der))

(defmethod cp:backend-verify-certificate-signature ((b openssl-crypto-backend)
                                                    certificate public-key)
  (unless *use-openssl-x509* (return-from cp:backend-verify-certificate-signature (call-next-method)))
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
  (unless *use-openssl-x509* (return-from cp:backend-make-certificate (call-next-method)))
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
