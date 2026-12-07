# crypto-backend-openssl

OpenSSL backend for [`crypto-protocol`](https://github.com/egao1980/crypto-protocol):
X.509 certificates, PEM, PKCS#8, PKCS#12, digests and HMAC. libcrypto comes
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
| Build | X.509 v3, self-signed or CA-signed; SKI / AKI; RSA, EC, Ed25519, Ed448 |
| Keys | load PKCS#8 (plain / encrypted), PKCS#1, SEC1, SPKI; PEM or DER; write PKCS#8 (AES-256-CBC + PBKDF2 when encrypted) or traditional; generate RSA / EC / Ed25519 / Ed448 |
| PKCS#12 | read and write (AES-256-CBC, PBKDF2) |
| Digest / HMAC | `digest`, `hmac` through OpenSSL |

AEAD and signatures stay in `crypto-backend-ironclad`. To have both in one
backend:

```lisp
(defclass my-backend (crypto-backend-openssl:openssl-crypto-backend
                      crypto-backend-ironclad:ironclad-crypto-backend) ())
(setf stack-crypto:*crypto-backend* (make-instance 'my-backend))
```

## Tests

Parity with PyCA `cryptography`: `tests/fixtures/gen-fixtures.py` makes the
keys, certificates and PKCS#12 bundle plus `gold.sexp` (the fields PyCA
parses); the Rove tests compare. The other way round, Lisp writes
`tests/fixtures/lisp-made/` and `check-lisp-made.py` reads it with PyCA:

```sh
uv run --with cryptography python tests/fixtures/gen-fixtures.py
CRYPTO_OPENSSL_WRITE_FIXTURES=1 cl-repo test
uv run --with cryptography python tests/fixtures/check-lisp-made.py
```

OCI: `ghcr.io/egao1980/cl-systems/crypto-backend-openssl:0.1.1`

## Changes

- 0.1.1: IP SANs read back in RFC 5952 form (`::1`), through ip-protocol 0.1.1 (ip-protocol#3); tests compare SANs with `equal`.

## License

MIT
