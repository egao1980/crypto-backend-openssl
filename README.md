# crypto-backend-openssl

OpenSSL backend for [`crypto-protocol`](https://github.com/egao1980/crypto-protocol):
signatures (RSA, ECDSA, EdDSA, ML-DSA, SLH-DSA), ML-KEM, digests, HMAC, PBKDF2,
CBC, and native X.509 / PKCS#8 / PKCS#12 building. libcrypto comes
from [`cl-stack-ssl`](https://github.com/egao1980/cl-stack-ssl) (OpenSSL 3.5).

```lisp
(asdf:load-system "crypto-backend-openssl")   ; sets *crypto-backend* if unset
(crypto-backend-openssl:use-openssl-crypto-backend)

(let ((cert (stack-crypto:load-certificate #p"cert.pem")))
  (values (stack-crypto:certificate-subject-string cert)
          (stack-crypto:certificate-subject-alt-names cert)
          (stack-crypto:certificate-not-after cert)))

(multiple-value-bind (key cert extra)
    (stack-crypto:load-pkcs12 #p"bundle.p12" :password "secret")
  …)
```

| Covered | Notes |
|---------|-------|
| Certificates | subject / issuer (alist + RFC 4514), serial, validity, SANs, key usage, EKU, basic constraints, signature algorithm, public key, fingerprint, signature check |
| Build | X.509 v3, self-signed or CA-signed; SKI / AKI; RSA, EC, Ed25519, Ed448, ML-DSA, SLH-DSA |
| Keys | load PKCS#8 (plain / encrypted), PKCS#1, SEC1, SPKI; PEM or DER; write PKCS#8 (AES-256-CBC + PBKDF2 when encrypted) or traditional; generate RSA / EC / Ed25519 / Ed448 |
| PKCS#12 | read and write (AES-256-CBC, PBKDF2) |
| Digest / HMAC | `digest`, `hmac` through OpenSSL |

AEAD stays in `crypto-backend-ironclad`. To have both in one backend:

```lisp
(defclass my-backend (crypto-backend-openssl:openssl-crypto-backend
                      crypto-backend-ironclad:ironclad-crypto-backend) ())
(setf stack-crypto:*crypto-backend* (make-instance 'my-backend))
```

## Post-quantum and new-key defaults (0.2.0)

OpenSSL 3.5 (bundled by cl-stack-ssl) has ML-KEM, ML-DSA and SLH-DSA natively.

```lisp
;; KEM: :ml-kem-512/768/1024, hybrid :x25519-ml-kem-768 (what TLS uses)
(multiple-value-bind (sk pk) (stack-crypto:generate-kem-key-pair :ml-kem-768)
  (multiple-value-bind (secret ciphertext) (stack-crypto:kem-encapsulate pk)
    (equalp secret (stack-crypto:kem-decapsulate sk ciphertext))))       ; → T

;; Signatures: :ml-dsa-44/65/87, :slh-dsa-sha2-128s … :slh-dsa-shake-256f
(let ((key (stack-crypto:generate-key-pair :ml-dsa-65)))
  (stack-crypto:sign msg :key key)                                       ; algorithm from the key
  (stack-crypto:make-self-signed-certificate key :subject '(("CN" . "pq.example"))))
```

| | |
|--|--|
| ML-KEM keys | PKCS#8 / SPKI, PEM or DER; seed-only private keys (`*pq-key-output-formats*`) so PyCA, Go and BoringSSL read them |
| Hybrid `:x25519-ml-kem-768` | raw keys (`key-encoding` `:raw`): no standard key file format yet |
| ML-DSA / SLH-DSA | keys (PKCS#8, encrypted too), `sign` / `verify`, X.509 certificates |
| Ed25519 / Ed448 | `sign` / `verify` with key objects too |
| New keys | `:ec` → P-384, `:rsa` → 3072 bits, cert hash matches the key |

RSA (PKCS#1 v1.5, PSS) and ECDSA `sign` / `verify` with key objects: since
0.3.0 (below). Ironclad key objects go to the next backend in a mixed class.

Cross-checks: `tests/fixtures/gen-pq-fixtures.py` (PyCA ML-KEM / ML-DSA, openssl
CLI SLH-DSA) and `check-lisp-made.py` (PyCA + `openssl verify` on the Lisp-made
ML-DSA certificate, key, signature and ML-KEM ciphertext).

## Native and shared code (0.3.0)

crypto-protocol 0.5 parses and builds certificates, CSRs, PKCS#8 and PKCS#12
in Lisp. This backend gives it the math: RSA / ECDSA / EdDSA / ML-DSA /
SLH-DSA signatures with key objects (crypto-protocol#18; ECDSA as raw r || s,
DER inside certificates), PBKDF2, AES / 3DES CBC, `RAND_bytes`.

- Certificate parsing is always crypto-protocol's, so fields read the same
  with every backend. `certificate-signature-algorithm` is the OID name now:
  `:sha256-with-rsa-encryption` (was `:rsa-sha256`), `:ml-dsa-65` (was
  `:id-ml-dsa-65`).
- `*use-openssl-x509*` (default T) keeps OpenSSL's own code for building
  certificates, key files and PKCS#12; NIL uses crypto-protocol's. The test
  suite runs in both modes.
- `backend-decode-pem` / `backend-encode-pem` are gone (PEM is in the protocol).

## Tests

Java (JDK + Bouncy Castle 1.87, `tests/java/`) is the main reference, PyCA
the second. Java-made certificates, CSR, PKCS#8, KeyStore / keytool PKCS#12 and
signatures (ECDSA, RSA PKCS#1 / PSS, Ed25519, ML-DSA-65) load and verify here;
files made here in both modes (`made-native/`, `made-lisp/`) are read and
verified by the JDK. `tests/java/check.sh` re-runs the JDK side in CI.


Parity with PyCA `cryptography`: `tests/fixtures/gen-fixtures.py` makes the
keys, certificates and PKCS#12 bundle plus `gold.sexp` (the fields PyCA
parses); the Rove tests compare. The other way round, Lisp writes
`tests/fixtures/lisp-made/` and `check-lisp-made.py` reads it with PyCA:

```sh
uv run --with cryptography python tests/fixtures/gen-fixtures.py
CRYPTO_OPENSSL_WRITE_FIXTURES=1 cl-repo test
uv run --with cryptography python tests/fixtures/check-lisp-made.py
```

OCI: `ghcr.io/egao1980/cl-systems/crypto-backend-openssl:0.3.0`

## Changes

- 0.3.0: crypto-protocol 0.5.1; RSA / ECDSA sign / verify with key objects (crypto-protocol#18); math for the shared X.509 / PKCS#8 / PKCS#12 code; `*use-openssl-x509*`; shared certificate parsing (signature algorithm keywords changed); Java gold tests.
- 0.2.0: ML-KEM, hybrid X25519MLKEM768, ML-DSA, SLH-DSA (keys, sign / verify, certificates); Ed25519 / Ed448 sign with key objects; new keys P-384 / RSA 3072 (crypto-protocol 0.4.0).
- 0.1.1: IP SANs read back in RFC 5952 form (`::1`), through ip-protocol 0.1.1 (ip-protocol#3); tests compare SANs with `equal`.

## License

MIT
