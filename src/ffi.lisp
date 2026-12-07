(in-package #:crypto-backend-openssl)

;;; libcrypto (OpenSSL 3) entry points. cl-stack-ssl / cl+ssl load the library;
;;; these bind against it by name.

(defmacro defcrypto (name-and-c-name return &body args)
  `(cffi:defcfun (,(second name-and-c-name) ,(first name-and-c-name)
                  :library cl+ssl::libcrypto)
       ,return
     ,@args))

;;; Memory, errors

(defcrypto (%crypto-free "CRYPTO_free") :void (ptr :pointer) (file :pointer) (line :int))
(defcrypto (%err-get-error "ERR_get_error") :unsigned-long)
(defcrypto (%err-peek-last-error "ERR_peek_last_error") :unsigned-long)
(defcrypto (%err-clear-error "ERR_clear_error") :void)
(defcrypto (%err-error-string-n "ERR_error_string_n") :void
  (e :unsigned-long) (buf :pointer) (len :size))
(defcrypto (%rand-bytes "RAND_bytes") :int (buf :pointer) (num :int))

;;; BIO

(defcrypto (%bio-s-mem "BIO_s_mem") :pointer)
(defcrypto (%bio-new "BIO_new") :pointer (method :pointer))
(defcrypto (%bio-new-mem-buf "BIO_new_mem_buf") :pointer (buf :pointer) (len :int))
(defcrypto (%bio-free "BIO_free") :int (bio :pointer))
(defcrypto (%bio-ctrl "BIO_ctrl") :long (bio :pointer) (cmd :int) (larg :long) (parg :pointer))

;;; PEM

(defcrypto (%pem-read-bio "PEM_read_bio") :int
  (bio :pointer) (name :pointer) (header :pointer) (data :pointer) (len :pointer))
(defcrypto (%pem-write-bio "PEM_write_bio") :int
  (bio :pointer) (name :string) (header :string) (data :pointer) (len :long))

;;; Objects, ASN.1 strings, numbers

(defcrypto (%obj-obj2nid "OBJ_obj2nid") :int (obj :pointer))
(defcrypto (%obj-nid2sn "OBJ_nid2sn") :string (nid :int))
(defcrypto (%obj-nid2obj "OBJ_nid2obj") :pointer (nid :int))
(defcrypto (%obj-sn2nid "OBJ_sn2nid") :int (sn :string))
(defcrypto (%obj-obj2txt "OBJ_obj2txt") :int
  (buf :pointer) (len :int) (obj :pointer) (no-name :int))
(defcrypto (%ec-curve-nid2nist "EC_curve_nid2nist") :pointer (nid :int))
(defcrypto (%asn1-string-to-utf8 "ASN1_STRING_to_UTF8") :int (out :pointer) (str :pointer))
(defcrypto (%asn1-string-get0-data "ASN1_STRING_get0_data") :pointer (str :pointer))
(defcrypto (%asn1-string-length "ASN1_STRING_length") :int (str :pointer))
(defcrypto (%asn1-integer-to-bn "ASN1_INTEGER_to_BN") :pointer (ai :pointer) (bn :pointer))
(defcrypto (%asn1-integer-free "ASN1_INTEGER_free") :void (ai :pointer))
(defcrypto (%asn1-time-to-tm "ASN1_TIME_to_tm") :int (time :pointer) (tm :pointer))
(defcrypto (%asn1-time-set "ASN1_TIME_set") :pointer (time :pointer) (unix :int64))
(defcrypto (%bn-bn2hex "BN_bn2hex") :pointer (bn :pointer))
(defcrypto (%bn-hex2bn "BN_hex2bn") :int (bn :pointer) (hex :string))
(defcrypto (%bn-to-asn1-integer "BN_to_ASN1_INTEGER") :pointer (bn :pointer) (ai :pointer))
(defcrypto (%bn-free "BN_free") :void (bn :pointer))

;;; Stacks

(defcrypto (%sk-num "OPENSSL_sk_num") :int (sk :pointer))
(defcrypto (%sk-value "OPENSSL_sk_value") :pointer (sk :pointer) (i :int))
(defcrypto (%sk-new-null "OPENSSL_sk_new_null") :pointer)
(defcrypto (%sk-push "OPENSSL_sk_push") :int (sk :pointer) (item :pointer))
(defcrypto (%sk-free "OPENSSL_sk_free") :void (sk :pointer))
(defcrypto (%sk-pop-free "OPENSSL_sk_pop_free") :void (sk :pointer) (fn :pointer))

;;; Keys

(defcrypto (%evp-pkey-free "EVP_PKEY_free") :void (pkey :pointer))
(defcrypto (%evp-pkey-get0-type-name "EVP_PKEY_get0_type_name") :string (pkey :pointer))
(defcrypto (%evp-pkey-get-bits "EVP_PKEY_get_bits") :int (pkey :pointer))
(defcrypto (%evp-pkey-get-group-name "EVP_PKEY_get_group_name") :int
  (pkey :pointer) (buf :pointer) (len :size) (out-len :pointer))
(defcrypto (%d2i-pubkey "d2i_PUBKEY") :pointer (a :pointer) (pp :pointer) (len :long))
(defcrypto (%i2d-pubkey "i2d_PUBKEY") :int (pkey :pointer) (pp :pointer))
(defcrypto (%d2i-auto-private-key "d2i_AutoPrivateKey") :pointer
  (a :pointer) (pp :pointer) (len :long))
(defcrypto (%d2i-x509-sig "d2i_X509_SIG") :pointer (a :pointer) (pp :pointer) (len :long))
(defcrypto (%x509-sig-free "X509_SIG_free") :void (sig :pointer))

(defcrypto (%evp-pkey-ctx-new-from-name "EVP_PKEY_CTX_new_from_name") :pointer
  (libctx :pointer) (name :string) (propq :pointer))
(defcrypto (%evp-pkey-ctx-free "EVP_PKEY_CTX_free") :void (ctx :pointer))
(defcrypto (%evp-pkey-keygen-init "EVP_PKEY_keygen_init") :int (ctx :pointer))
(defcrypto (%evp-pkey-ctx-set-rsa-keygen-bits "EVP_PKEY_CTX_set_rsa_keygen_bits") :int
  (ctx :pointer) (bits :int))
(defcrypto (%evp-pkey-ctx-set-group-name "EVP_PKEY_CTX_set_group_name") :int
  (ctx :pointer) (name :string))
(defcrypto (%evp-pkey-generate "EVP_PKEY_generate") :int (ctx :pointer) (pkey :pointer))

(defcrypto (%decoder-ctx-new-for-pkey "OSSL_DECODER_CTX_new_for_pkey") :pointer
  (pkey :pointer) (input-type :pointer) (input-struct :pointer) (keytype :pointer)
  (selection :int) (libctx :pointer) (propq :pointer))
(defcrypto (%decoder-ctx-set-passphrase "OSSL_DECODER_CTX_set_passphrase") :int
  (ctx :pointer) (pass :pointer) (len :size))
(defcrypto (%decoder-from-data "OSSL_DECODER_from_data") :int
  (ctx :pointer) (pdata :pointer) (plen :pointer))
(defcrypto (%decoder-ctx-free "OSSL_DECODER_CTX_free") :void (ctx :pointer))

(defcrypto (%evp-aes-256-cbc "EVP_aes_256_cbc") :pointer)
(defcrypto (%i2d-pkcs8-private-key-bio "i2d_PKCS8PrivateKey_bio") :int
  (bio :pointer) (pkey :pointer) (cipher :pointer) (kstr :pointer) (klen :int)
  (cb :pointer) (u :pointer))
(defcrypto (%pem-write-bio-pkcs8-private-key "PEM_write_bio_PKCS8PrivateKey") :int
  (bio :pointer) (pkey :pointer) (cipher :pointer) (kstr :pointer) (klen :int)
  (cb :pointer) (u :pointer))
(defcrypto (%pem-write-bio-private-key-traditional "PEM_write_bio_PrivateKey_traditional")
    :int
  (bio :pointer) (pkey :pointer) (cipher :pointer) (kstr :pointer) (klen :int)
  (cb :pointer) (u :pointer))

;;; Digests

(defcrypto (%evp-q-digest "EVP_Q_digest") :int
  (libctx :pointer) (name :string) (propq :pointer) (data :pointer) (len :size)
  (md :pointer) (md-len :pointer))
(defcrypto (%evp-q-mac "EVP_Q_mac") :pointer
  (libctx :pointer) (name :string) (propq :pointer) (subalg :string) (params :pointer)
  (key :pointer) (key-len :size) (data :pointer) (data-len :size)
  (out :pointer) (out-size :size) (out-len :pointer))
(defcrypto (%evp-get-digestbyname "EVP_get_digestbyname") :pointer (name :string))

;;; X.509

(defcrypto (%d2i-x509 "d2i_X509") :pointer (a :pointer) (pp :pointer) (len :long))
(defcrypto (%i2d-x509 "i2d_X509") :int (x :pointer) (pp :pointer))
(defcrypto (%x509-new "X509_new") :pointer)
(defcrypto (%x509-free "X509_free") :void (x :pointer))
(defcrypto (%x509-get-version "X509_get_version") :long (x :pointer))
(defcrypto (%x509-set-version "X509_set_version") :int (x :pointer) (v :long))
(defcrypto (%x509-get0-serial-number "X509_get0_serialNumber") :pointer (x :pointer))
(defcrypto (%x509-set-serial-number "X509_set_serialNumber") :int (x :pointer) (ai :pointer))
(defcrypto (%x509-get-subject-name "X509_get_subject_name") :pointer (x :pointer))
(defcrypto (%x509-get-issuer-name "X509_get_issuer_name") :pointer (x :pointer))
(defcrypto (%x509-set-subject-name "X509_set_subject_name") :int (x :pointer) (name :pointer))
(defcrypto (%x509-set-issuer-name "X509_set_issuer_name") :int (x :pointer) (name :pointer))
(defcrypto (%x509-get0-not-before "X509_get0_notBefore") :pointer (x :pointer))
(defcrypto (%x509-get0-not-after "X509_get0_notAfter") :pointer (x :pointer))
(defcrypto (%x509-getm-not-before "X509_getm_notBefore") :pointer (x :pointer))
(defcrypto (%x509-getm-not-after "X509_getm_notAfter") :pointer (x :pointer))
(defcrypto (%x509-get0-pubkey "X509_get0_pubkey") :pointer (x :pointer))
(defcrypto (%x509-set-pubkey "X509_set_pubkey") :int (x :pointer) (pkey :pointer))
(defcrypto (%x509-get-ext-d2i "X509_get_ext_d2i") :pointer
  (x :pointer) (nid :int) (crit :pointer) (idx :pointer))
(defcrypto (%x509-get-key-usage "X509_get_key_usage") :uint32 (x :pointer))
(defcrypto (%x509-get-extension-flags "X509_get_extension_flags") :uint32 (x :pointer))
(defcrypto (%x509-get-pathlen "X509_get_pathlen") :long (x :pointer))
(defcrypto (%x509-get-signature-nid "X509_get_signature_nid") :int (x :pointer))
(defcrypto (%x509-add-ext "X509_add_ext") :int (x :pointer) (ext :pointer) (loc :int))
(defcrypto (%x509-sign "X509_sign") :int (x :pointer) (pkey :pointer) (md :pointer))
(defcrypto (%x509-verify "X509_verify") :int (x :pointer) (pkey :pointer))

(defcrypto (%x509-name-new "X509_NAME_new") :pointer)
(defcrypto (%x509-name-free "X509_NAME_free") :void (name :pointer))
(defcrypto (%x509-name-entry-count "X509_NAME_entry_count") :int (name :pointer))
(defcrypto (%x509-name-get-entry "X509_NAME_get_entry") :pointer (name :pointer) (i :int))
(defcrypto (%x509-name-entry-get-object "X509_NAME_ENTRY_get_object") :pointer (e :pointer))
(defcrypto (%x509-name-entry-get-data "X509_NAME_ENTRY_get_data") :pointer (e :pointer))
(defcrypto (%x509-name-add-entry-by-txt "X509_NAME_add_entry_by_txt") :int
  (name :pointer) (field :string) (type :int) (bytes :pointer) (len :int)
  (loc :int) (set :int))
(defcrypto (%x509-name-print-ex "X509_NAME_print_ex") :int
  (bio :pointer) (name :pointer) (indent :int) (flags :unsigned-long))

(defcrypto (%x509v3-set-ctx "X509V3_set_ctx") :void
  (ctx :pointer) (issuer :pointer) (subject :pointer) (req :pointer) (crl :pointer)
  (flags :int))
(defcrypto (%x509v3-set-issuer-pkey "X509V3_set_issuer_pkey") :int
  (ctx :pointer) (pkey :pointer))
(defcrypto (%x509v3-ext-conf-nid "X509V3_EXT_conf_nid") :pointer
  (conf :pointer) (ctx :pointer) (nid :int) (value :string))
(defcrypto (%x509-extension-free "X509_EXTENSION_free") :void (ext :pointer))
(defcrypto (%general-names-free "GENERAL_NAMES_free") :void (gens :pointer))
(defcrypto (%extended-key-usage-free "EXTENDED_KEY_USAGE_free") :void (eku :pointer))

(cffi:defcstruct general-name
  (type :int)
  (d :pointer))

;;; PKCS#12

(defcrypto (%d2i-pkcs12 "d2i_PKCS12") :pointer (a :pointer) (pp :pointer) (len :long))
(defcrypto (%i2d-pkcs12 "i2d_PKCS12") :int (p12 :pointer) (pp :pointer))
(defcrypto (%pkcs12-free "PKCS12_free") :void (p12 :pointer))
(defcrypto (%pkcs12-mac-present "PKCS12_mac_present") :int (p12 :pointer))
(defcrypto (%pkcs12-verify-mac "PKCS12_verify_mac") :int
  (p12 :pointer) (pass :pointer) (len :int))
(defcrypto (%pkcs12-parse "PKCS12_parse") :int
  (p12 :pointer) (pass :pointer) (pkey :pointer) (cert :pointer) (ca :pointer))
(defcrypto (%pkcs12-create "PKCS12_create") :pointer
  (pass :pointer) (name :pointer) (pkey :pointer) (cert :pointer) (ca :pointer)
  (nid-key :int) (nid-cert :int) (iter :int) (mac-iter :int) (keytype :int))

;;; Constants

(defconstant +bio-ctrl-info+ 3)
(defconstant +mbstring-utf8+ #x1000)
(defconstant +selection-keypair+ #x87)
(defconstant +selection-public-key+ #x86)
(defconstant +pem-r-no-start-line+ 108)
(defconstant +nid-key-usage+ 83)
(defconstant +nid-subject-alt-name+ 85)
(defconstant +nid-basic-constraints+ 87)
(defconstant +nid-ext-key-usage+ 126)
(defconstant +nid-subject-key-identifier+ 82)
(defconstant +nid-authority-key-identifier+ 90)
(defconstant +exflag-bcons+ #x1)
(defconstant +exflag-ca+ #x10)
(defconstant +exflag-invalid+ #x80)
(defconstant +gen-email+ 1)
(defconstant +gen-dns+ 2)
(defconstant +gen-uri+ 6)
(defconstant +gen-ipadd+ 7)
;; XN_FLAG_RFC2253 without ASN1_STRFLGS_ESC_MSB: UTF-8 stays UTF-8 (as RFC 4514).
(defconstant +xn-flag-rfc4514+ #x1110313)

;;; Post-quantum and one-shot signatures (OpenSSL 3.5: ML-KEM, ML-DSA, SLH-DSA)

(defcrypto (%evp-pkey-ctx-new-from-pkey "EVP_PKEY_CTX_new_from_pkey") :pointer
  (libctx :pointer) (pkey :pointer) (propq :pointer))
(defcrypto (%evp-pkey-encapsulate-init "EVP_PKEY_encapsulate_init") :int
  (ctx :pointer) (params :pointer))
(defcrypto (%evp-pkey-encapsulate "EVP_PKEY_encapsulate") :int
  (ctx :pointer) (wrapped :pointer) (wrapped-len :pointer)
  (secret :pointer) (secret-len :pointer))
(defcrypto (%evp-pkey-decapsulate-init "EVP_PKEY_decapsulate_init") :int
  (ctx :pointer) (params :pointer))
(defcrypto (%evp-pkey-decapsulate "EVP_PKEY_decapsulate") :int
  (ctx :pointer) (secret :pointer) (secret-len :pointer)
  (wrapped :pointer) (wrapped-len :size))

(defcrypto (%evp-md-ctx-new "EVP_MD_CTX_new") :pointer)
(defcrypto (%evp-md-ctx-free "EVP_MD_CTX_free") :void (ctx :pointer))
(defcrypto (%evp-digest-sign-init-ex "EVP_DigestSignInit_ex") :int
  (ctx :pointer) (pctx :pointer) (mdname :pointer) (libctx :pointer) (props :pointer)
  (pkey :pointer) (params :pointer))
(defcrypto (%evp-digest-sign "EVP_DigestSign") :int
  (ctx :pointer) (sig :pointer) (sig-len :pointer) (tbs :pointer) (tbs-len :size))
(defcrypto (%evp-digest-verify-init-ex "EVP_DigestVerifyInit_ex") :int
  (ctx :pointer) (pctx :pointer) (mdname :pointer) (libctx :pointer) (props :pointer)
  (pkey :pointer) (params :pointer))
(defcrypto (%evp-digest-verify "EVP_DigestVerify") :int
  (ctx :pointer) (sig :pointer) (sig-len :size) (tbs :pointer) (tbs-len :size))

(defcrypto (%evp-pkey-get-octet-string-param "EVP_PKEY_get_octet_string_param") :int
  (pkey :pointer) (name :string) (buf :pointer) (max :size) (out-len :pointer))
(defcrypto (%evp-pkey-fromdata-init "EVP_PKEY_fromdata_init") :int (ctx :pointer))
(defcrypto (%evp-pkey-fromdata "EVP_PKEY_fromdata") :int
  (ctx :pointer) (ppkey :pointer) (selection :int) (params :pointer))
(defcrypto (%ossl-param-bld-new "OSSL_PARAM_BLD_new") :pointer)
(defcrypto (%ossl-param-bld-free "OSSL_PARAM_BLD_free") :void (bld :pointer))
(defcrypto (%ossl-param-bld-push-octet-string "OSSL_PARAM_BLD_push_octet_string") :int
  (bld :pointer) (key :pointer) (buf :pointer) (len :size))
;; OSSL_PARAM_BLD keeps the KEY pointer (no copy): pass memory that outlives
;; OSSL_PARAM_BLD_to_param.
(defcrypto (%ossl-param-bld-to-param "OSSL_PARAM_BLD_to_param") :pointer (bld :pointer))
(defcrypto (%ossl-param-free "OSSL_PARAM_free") :void (params :pointer))
(defcrypto (%evp-pkey-todata "EVP_PKEY_todata") :int
  (pkey :pointer) (selection :int) (params :pointer))
(defcrypto (%ossl-param-locate "OSSL_PARAM_locate") :pointer (params :pointer) (key :string))
(defcrypto (%ossl-param-get-octet-string-ptr "OSSL_PARAM_get_octet_string_ptr") :int
  (param :pointer) (val :pointer) (used-len :pointer))
(defcrypto (%ossl-provider-load "OSSL_PROVIDER_load") :pointer (libctx :pointer) (name :string))
(defcrypto (%ossl-provider-add-conf-parameter "OSSL_PROVIDER_add_conf_parameter") :int
  (prov :pointer) (name :string) (value :string))

;;; Math for crypto-protocol's own X.509 / PKCS#8 / PKCS#12 code

(defcrypto (%pkcs5-pbkdf2-hmac "PKCS5_PBKDF2_HMAC") :int
  (pass :pointer) (passlen :int) (salt :pointer) (saltlen :int) (iter :int)
  (md :pointer) (keylen :int) (out :pointer))
(defcrypto (%evp-get-cipherbyname "EVP_get_cipherbyname") :pointer (name :string))
(defcrypto (%evp-cipher-ctx-new "EVP_CIPHER_CTX_new") :pointer)
(defcrypto (%evp-cipher-ctx-free "EVP_CIPHER_CTX_free") :void (ctx :pointer))
(defcrypto (%evp-cipher-init-ex "EVP_CipherInit_ex") :int
  (ctx :pointer) (cipher :pointer) (engine :pointer) (key :pointer) (iv :pointer) (enc :int))
(defcrypto (%evp-cipher-update "EVP_CipherUpdate") :int
  (ctx :pointer) (out :pointer) (outl :pointer) (in :pointer) (inl :int))
(defcrypto (%evp-cipher-final-ex "EVP_CipherFinal_ex") :int
  (ctx :pointer) (out :pointer) (outl :pointer))
(defcrypto (%evp-pkey-ctx-set-rsa-padding "EVP_PKEY_CTX_set_rsa_padding") :int
  (ctx :pointer) (pad :int))
(defcrypto (%evp-pkey-ctx-set-rsa-pss-saltlen "EVP_PKEY_CTX_set_rsa_pss_saltlen") :int
  (ctx :pointer) (len :int))
