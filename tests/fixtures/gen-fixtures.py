"""Make the X.509 / key fixtures and the gold file with PyCA cryptography.

  uv run --with cryptography python tests/fixtures/gen-fixtures.py

Writes the keys, certificates and PKCS#12 bundles in this directory and
gold.sexp, the parsed fields the Lisp tests compare against.
"""

import datetime
import ipaddress
import pathlib
import re

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

HERE = pathlib.Path(__file__).resolve().parent
PASSWORD = b"secret"
UNIX_TO_UT = 2208988800  # seconds 1900-01-01 .. 1970-01-01

SHORT = {
    NameOID.COMMON_NAME: "CN",
    NameOID.ORGANIZATION_NAME: "O",
    NameOID.ORGANIZATIONAL_UNIT_NAME: "OU",
    NameOID.COUNTRY_NAME: "C",
    NameOID.STATE_OR_PROVINCE_NAME: "ST",
    NameOID.LOCALITY_NAME: "L",
}


def kebab(name):
    return re.sub(r"(?<=[a-z0-9])([A-Z])", r"-\1", name).lower()


def write(name, data):
    (HERE / name).write_bytes(data)


def pem_key(key, password=None):
    enc = (serialization.BestAvailableEncryption(password)
           if password else serialization.NoEncryption())
    return key.private_bytes(serialization.Encoding.PEM,
                             serialization.PrivateFormat.PKCS8, enc)


def name(pairs):
    return x509.Name([x509.NameAttribute(oid, v) for oid, v in pairs])


def build(subject, issuer, pub, signer, serial, sans, ku, eku, ca, pathlen,
          algorithm=hashes.SHA256(), days=3650):
    nb = datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)
    b = (x509.CertificateBuilder()
         .subject_name(subject).issuer_name(issuer)
         .public_key(pub).serial_number(serial)
         .not_valid_before(nb)
         .not_valid_after(nb + datetime.timedelta(days=days))
         .add_extension(x509.BasicConstraints(ca=ca, path_length=pathlen),
                        critical=True))
    if sans:
        b = b.add_extension(x509.SubjectAlternativeName(sans), critical=False)
    if ku:
        b = b.add_extension(x509.KeyUsage(**ku), critical=True)
    if eku:
        b = b.add_extension(x509.ExtendedKeyUsage(eku), critical=False)
    return b.sign(signer, algorithm)


KU_NAMES = ["digital_signature", "content_commitment", "key_encipherment",
            "data_encipherment", "key_agreement", "key_cert_sign",
            "crl_sign", "encipher_only", "decipher_only"]


def ku(**on):
    out = {k: on.get(k, False) for k in KU_NAMES}
    return out


def lisp_str(s):
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


def lisp_name(n):
    return "(" + " ".join(
        f"({lisp_str(SHORT[a.oid])} . {lisp_str(a.value)})" for a in n) + ")"


def key_alg(pub):
    if isinstance(pub, rsa.RSAPublicKey):
        return ":rsa", pub.key_size, "nil"
    if isinstance(pub, ec.EllipticCurvePublicKey):
        curve = {"secp256r1": ":p-256", "secp384r1": ":p-384"}[pub.curve.name]
        return ":ec", pub.key_size, curve
    if isinstance(pub, ed25519.Ed25519PublicKey):
        return ":ed25519", "nil", "nil"
    raise ValueError(pub)


def gold_cert(fname, cert):
    ext = cert.extensions
    def get(cls):
        try:
            return ext.get_extension_for_class(cls).value
        except x509.ExtensionNotFound:
            return None
    san = get(x509.SubjectAlternativeName)
    sans = []
    for g in (san or []):
        if isinstance(g, x509.DNSName):
            sans.append(f"(:dns {lisp_str(g.value)})")
        elif isinstance(g, x509.IPAddress):
            sans.append(f"(:ip {lisp_str(str(g.value))})")
        elif isinstance(g, x509.RFC822Name):
            sans.append(f"(:email {lisp_str(g.value)})")
        elif isinstance(g, x509.UniformResourceIdentifier):
            sans.append(f"(:uri {lisp_str(g.value)})")
    k = get(x509.KeyUsage)
    kus = []
    if k is not None:
        for f in KU_NAMES:
            try:
                if getattr(k, f):
                    kus.append(":" + f.replace("_", "-"))
            except ValueError:
                pass
    e = get(x509.ExtendedKeyUsage)
    ekus = [":" + kebab(o._name) for o in (e or [])]
    bc = get(x509.BasicConstraints)
    alg, size, curve = key_alg(cert.public_key())
    nb = int(cert.not_valid_before_utc.timestamp()) + UNIX_TO_UT
    na = int(cert.not_valid_after_utc.timestamp()) + UNIX_TO_UT
    return (f"(:file {lisp_str(fname)}\n"
            f" :version 3 :serial-number {cert.serial_number}\n"
            f" :subject {lisp_name(cert.subject)}\n"
            f" :subject-string {lisp_str(cert.subject.rfc4514_string())}\n"
            f" :issuer {lisp_name(cert.issuer)}\n"
            f" :issuer-string {lisp_str(cert.issuer.rfc4514_string())}\n"
            f" :not-before {nb} :not-after {na}\n"
            f" :subject-alt-names ({' '.join(sans)})\n"
            f" :key-usage ({' '.join(kus)})\n"
            f" :extended-key-usage ({' '.join(ekus)})\n"
            f" :ca {'t' if bc and bc.ca else 'nil'}"
            f" :path-length {bc.path_length if bc and bc.path_length is not None else 'nil'}\n"
            f" :signature-algorithm-oid {lisp_str(cert.signature_algorithm_oid.dotted_string)}\n"
            f" :public-key-algorithm {alg} :public-key-size {size} :public-key-curve {curve}\n"
            f" :sha256 {lisp_str(cert.fingerprint(hashes.SHA256()).hex())}\n"
            f" :sha1 {lisp_str(cert.fingerprint(hashes.SHA1()).hex())})")


def gold_key(fname, key, password=None):
    alg, size, curve = key_alg(key.public_key())
    der = key.private_bytes(serialization.Encoding.DER,
                            serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption())
    spki = key.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo)
    return (f"(:file {lisp_str(fname)}"
            f" :password {lisp_str(password.decode()) if password else 'nil'}\n"
            f" :algorithm {alg} :size {size} :curve {curve}\n"
            f" :pkcs8-der {lisp_str(der.hex())}\n"
            f" :spki-der {lisp_str(spki.hex())})")


def main():
    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ec_key = ec.generate_private_key(ec.SECP256R1())
    ca_key = ec.generate_private_key(ec.SECP384R1())
    ed_key = ed25519.Ed25519PrivateKey.generate()

    # Keys
    write("rsa-key.pem", pem_key(rsa_key))
    write("rsa-key-enc.pem", pem_key(rsa_key, PASSWORD))
    write("rsa-key.der", rsa_key.private_bytes(
        serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    write("rsa-key-enc.der", rsa_key.private_bytes(
        serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(PASSWORD)))
    write("rsa-key-traditional.pem", rsa_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption()))
    write("rsa-pub.pem", rsa_key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo))
    write("ec-key.pem", pem_key(ec_key))
    write("ca-key.pem", pem_key(ca_key))
    write("ed25519-key.pem", pem_key(ed_key))

    # Certificates
    leaf_subject = name([(NameOID.COUNTRY_NAME, "US"),
                         (NameOID.ORGANIZATION_NAME, "Acme, Inc."),
                         (NameOID.COMMON_NAME, "example.com")])
    rsa_cert = build(
        leaf_subject, leaf_subject, rsa_key.public_key(), rsa_key, 0x1234,
        [x509.DNSName("example.com"), x509.DNSName("www.example.com"),
         x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
         x509.IPAddress(ipaddress.ip_address("::1")),
         x509.RFC822Name("admin@example.com"),
         x509.UniformResourceIdentifier("https://example.com/")],
        ku(digital_signature=True, key_encipherment=True),
        [ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH],
        False, None)
    write("rsa-cert.pem", rsa_cert.public_bytes(serialization.Encoding.PEM))
    write("rsa-cert.der", rsa_cert.public_bytes(serialization.Encoding.DER))

    ca_name = name([(NameOID.COUNTRY_NAME, "DE"),
                    (NameOID.ORGANIZATION_NAME, "Test CA"),
                    (NameOID.ORGANIZATIONAL_UNIT_NAME, "Lisp"),
                    (NameOID.COMMON_NAME, "Test Root CA")])
    ca_cert = build(ca_name, ca_name, ca_key.public_key(), ca_key, 1,
                    None, ku(key_cert_sign=True, crl_sign=True), None,
                    True, 1, hashes.SHA384())
    write("ca-cert.pem", ca_cert.public_bytes(serialization.Encoding.PEM))

    leaf_name = name([(NameOID.COMMON_NAME, "leaf.example.org")])
    leaf_cert = build(leaf_name, ca_name, ec_key.public_key(), ca_key,
                      0xC0FFEE1234567890ABCDEF,
                      [x509.DNSName("leaf.example.org")],
                      ku(digital_signature=True),
                      [ExtendedKeyUsageOID.SERVER_AUTH], False, None,
                      hashes.SHA384(), 365)
    write("leaf-cert.pem", leaf_cert.public_bytes(serialization.Encoding.PEM))
    write("chain.pem", leaf_cert.public_bytes(serialization.Encoding.PEM)
          + ca_cert.public_bytes(serialization.Encoding.PEM))

    ed_name = name([(NameOID.COMMON_NAME, "ed25519.test")])
    ed_cert = build(ed_name, ed_name, ed_key.public_key(), ed_key, 7,
                    None, None, None, False, None, None)
    write("ed25519-cert.pem", ed_cert.public_bytes(serialization.Encoding.PEM))

    # PKCS#12
    write("leaf.p12", pkcs12.serialize_key_and_certificates(
        b"leaf", ec_key, leaf_cert, [ca_cert],
        serialization.BestAvailableEncryption(PASSWORD)))

    gold = [";;; Generated by gen-fixtures.py (PyCA cryptography). Do not edit.",
            "(:certificates", " ("]
    for f, c in [("rsa-cert.pem", rsa_cert), ("ca-cert.pem", ca_cert),
                 ("leaf-cert.pem", leaf_cert), ("ed25519-cert.pem", ed_cert)]:
        gold.append(gold_cert(f, c))
    gold.append(" )\n :keys\n (")
    for f, k, p in [("rsa-key.pem", rsa_key, None),
                    ("rsa-key-enc.pem", rsa_key, PASSWORD),
                    ("rsa-key.der", rsa_key, None),
                    ("rsa-key-enc.der", rsa_key, PASSWORD),
                    ("rsa-key-traditional.pem", rsa_key, None),
                    ("ec-key.pem", ec_key, None),
                    ("ca-key.pem", ca_key, None),
                    ("ed25519-key.pem", ed_key, None)]:
        gold.append(gold_key(f, k, p))
    gold.append(" ))")
    (HERE / "gold.sexp").write_text("\n".join(gold) + "\n")


if __name__ == "__main__":
    main()
