"""Read the files crypto-backend-openssl wrote (tests/fixtures/lisp-made/)
with PyCA cryptography and check them.

  uv run --with cryptography python tests/fixtures/check-lisp-made.py
"""

import ipaddress
import pathlib

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import ExtendedKeyUsageOID

D = pathlib.Path(__file__).resolve().parent / "lisp-made"

ca = x509.load_pem_x509_certificate((D / "ca-cert.pem").read_bytes())
leaf = x509.load_der_x509_certificate((D / "leaf-cert.der").read_bytes())
key = serialization.load_pem_private_key((D / "leaf-key-enc.pem").read_bytes(),
                                         b"secret")
p12 = pkcs12.load_pkcs12((D / "leaf.p12").read_bytes(), b"secret")

leaf.verify_directly_issued_by(ca)
ca.verify_directly_issued_by(ca)
assert ca.subject.rfc4514_string() == "CN=Lisp CA,O=Lisp\\, Inc.,C=NL"
assert leaf.issuer == ca.subject
assert leaf.serial_number == 0xABCDEF0123456789
assert ca.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
assert ca.extensions.get_extension_for_class(x509.BasicConstraints).value.path_length == 0
san = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
assert san.get_values_for_type(x509.DNSName) == ["lisp.example"]
assert san.get_values_for_type(x509.IPAddress) == [ipaddress.ip_address("192.0.2.1")]
assert san.get_values_for_type(x509.RFC822Name) == ["ops@lisp.example"]
ku = leaf.extensions.get_extension_for_class(x509.KeyUsage).value
assert ku.digital_signature and ku.key_encipherment and not ku.key_cert_sign
eku = leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
assert list(eku) == [ExtendedKeyUsageOID.SERVER_AUTH]
aki = leaf.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier).value
ski = ca.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value
assert aki.key_identifier == ski.digest
assert key.public_key() == leaf.public_key()
assert p12.key.private_numbers() == key.private_numbers()
assert p12.cert.certificate == leaf
assert p12.cert.friendly_name == b"lisp"
assert [c.certificate for c in p12.additional_certs] == [ca]
print("lisp-made files: OK")

# Post-quantum: ML-DSA-65 certificate / key / signature and an ML-KEM-768
# ciphertext for the PyCA key in pq/. PyCA checks ML-DSA and ML-KEM; the
# openssl CLI (>= 3.5) checks the certificate chain and the signature too.
import subprocess

from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem

P = D.parent / "pq"
msg = (P / "msg.bin").read_bytes()
pq_cert = x509.load_pem_x509_certificate((D / "mldsa65-cert.pem").read_bytes())
pq_key = serialization.load_pem_private_key((D / "mldsa65-key.pem").read_bytes(), None)
assert isinstance(pq_key, mldsa.MLDSA65PrivateKey)
assert isinstance(pq_cert.public_key(), mldsa.MLDSA65PublicKey)
assert pq_key.public_key() == pq_cert.public_key()
pq_cert.public_key().verify((D / "mldsa65-msg.sig").read_bytes(), msg)
assert pq_cert.signature_algorithm_oid.dotted_string == "2.16.840.1.101.3.4.3.18"
pq_cert.public_key().verify(pq_cert.signature, pq_cert.tbs_certificate_bytes)

kem = serialization.load_pem_private_key((P / "mlkem768-key.pem").read_bytes(), None)
assert isinstance(kem, mlkem.MLKEM768PrivateKey)
assert kem.decapsulate((D / "mlkem768.ct").read_bytes()) == (D / "mlkem768.secret").read_bytes()

out = subprocess.run(["openssl", "verify", "-CAfile", D / "mldsa65-cert.pem",
                      D / "mldsa65-cert.pem"], check=True, capture_output=True, text=True)
assert out.stdout.strip().endswith("OK"), out.stdout
print("lisp-made PQ files: OK")
