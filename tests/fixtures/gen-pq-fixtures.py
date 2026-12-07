"""Post-quantum gold files made by PyCA cryptography (ML-KEM, ML-DSA) and
the openssl CLI (SLH-DSA; PyCA has none yet). Lisp reads them back in
tests/pq-test.lisp.

  uv run --with cryptography python tests/fixtures/gen-pq-fixtures.py

Needs an openssl CLI >= 3.5 on PATH.
"""

import pathlib
import subprocess

from cryptography.hazmat.primitives import serialization as S
from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem

D = pathlib.Path(__file__).resolve().parent / "pq"
D.mkdir(exist_ok=True)
MSG = b"cl-stack post-quantum fixture"


def pem(key):
    return key.private_bytes(S.Encoding.PEM, S.PrivateFormat.PKCS8, S.NoEncryption())


def pub_pem(key):
    return key.public_key().public_bytes(S.Encoding.PEM,
                                         S.PublicFormat.SubjectPublicKeyInfo)


gold = []

sk = mldsa.MLDSA65PrivateKey.generate()
(D / "mldsa65-key.pem").write_bytes(pem(sk))
(D / "mldsa65-pub.pem").write_bytes(pub_pem(sk))
(D / "mldsa65.sig").write_bytes(sk.sign(MSG))

kem = mlkem.MLKEM768PrivateKey.generate()
(D / "mlkem768-key.pem").write_bytes(pem(kem))
(D / "mlkem768-pub.pem").write_bytes(pub_pem(kem))
secret, ct = kem.public_key().encapsulate()
(D / "mlkem768.ct").write_bytes(ct)
gold.append(f'(:file "mlkem768.ct" :secret "{secret.hex()}")')

subprocess.run(["openssl", "genpkey", "-algorithm", "SLH-DSA-SHA2-128f",
                "-out", D / "slhdsa-sha2-128f-key.pem"], check=True)
(D / "msg.bin").write_bytes(MSG)
subprocess.run(["openssl", "pkeyutl", "-sign", "-rawin", "-inkey",
                D / "slhdsa-sha2-128f-key.pem", "-in", D / "msg.bin",
                "-out", D / "slhdsa-sha2-128f.sig"], check=True)

(D / "gold.sexp").write_text("(" + "\n ".join(gold) + ")\n")
print("pq fixtures written to", D)
