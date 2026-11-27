"""Mini certificate authority for the Secure Shared Drive (X.509 / PKI, LP Ch.5).

    root CA (self-signed, pathlen 0)  ->  server certificate (SAN localhost, 127.0.0.1)
                                      ->  optional client certificates (mutual TLS)
    revocation: signed CRL (crl.pem) + serial list (revoked.json) checked by the gateway

All keys are ECDSA P-256 / SHA-256. CLI:  python -m netsec.pki init|client NAME|revoke NAME|show
"""
import datetime as dt
import ipaddress
import json
import os
import sys
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

DEFAULT_DIR = Path(os.environ.get("SDRIVE_INSTANCE", Path(__file__).resolve().parent.parent / "instance")) / "pki"


def _now():
    return dt.datetime.now(dt.timezone.utc)


def _name(cn, org="Secure Shared Drive"):
    return x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, org),
                      x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _write_key(path, key):
    path.write_bytes(key.private_bytes(serialization.Encoding.PEM,
                                       serialization.PrivateFormat.PKCS8,
                                       serialization.NoEncryption()))
    try:
        path.chmod(0o600)
    except OSError:
        pass


def _write_cert(path, cert):
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))


def _load_key(path):
    return serialization.load_pem_private_key(Path(path).read_bytes(), None)


def _load_cert(path):
    return x509.load_pem_x509_certificate(Path(path).read_bytes())


def _builder(subject, issuer, pub, days):
    return (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer)
            .public_key(pub).serial_number(x509.random_serial_number())
            .not_valid_before(_now() - dt.timedelta(minutes=5))
            .not_valid_after(_now() + dt.timedelta(days=days)))


def init_ca(pki_dir):
    d = Path(pki_dir)
    d.mkdir(parents=True, exist_ok=True)
    key = ec.generate_private_key(ec.SECP256R1())
    name = _name("Secure Shared Drive Root CA")
    cert = (_builder(name, name, key.public_key(), 3650)
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True,
                                         content_commitment=False, key_encipherment=False,
                                         data_encipherment=False, key_agreement=False,
                                         encipher_only=False, decipher_only=False), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .sign(key, hashes.SHA256()))
    _write_key(d / "ca.key", key)
    _write_cert(d / "ca.pem", cert)
    (d / "revoked.json").write_text("[]")
    _write_crl(d)
    return cert


def _ca(d):
    return _load_key(d / "ca.key"), _load_cert(d / "ca.pem")


def issue_server(pki_dir, hosts=("localhost", "127.0.0.1")):
    d = Path(pki_dir)
    ca_key, ca_cert = _ca(d)
    key = ec.generate_private_key(ec.SECP256R1())
    sans = []
    for h in hosts:
        try:
            sans.append(x509.IPAddress(ipaddress.ip_address(h)))
        except ValueError:
            sans.append(x509.DNSName(h))
    cert = (_builder(_name(hosts[0]), ca_cert.subject, key.public_key(), 397)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=True, key_encipherment=False,
                                         content_commitment=False, data_encipherment=False,
                                         key_agreement=True, key_cert_sign=False, crl_sign=False,
                                         encipher_only=False, decipher_only=False), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(x509.SubjectAlternativeName(sans), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
            .sign(ca_key, hashes.SHA256()))
    _write_key(d / "server.key", key)
    _write_cert(d / "server.pem", cert)
    return cert


def issue_client(pki_dir, name):
    d = Path(pki_dir)
    ca_key, ca_cert = _ca(d)
    key = ec.generate_private_key(ec.SECP256R1())
    cert = (_builder(_name(name, "Secure Shared Drive Users"), ca_cert.subject, key.public_key(), 365)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
            .sign(ca_key, hashes.SHA256()))
    (d / "clients").mkdir(exist_ok=True)
    _write_key(d / "clients" / f"{name}.key", key)
    _write_cert(d / "clients" / f"{name}.pem", cert)
    return cert


def _revoked(d):
    try:
        return json.loads((Path(d) / "revoked.json").read_text())
    except (OSError, ValueError):
        return []


def _write_crl(d):
    ca_key, ca_cert = _ca(d)
    b = (x509.CertificateRevocationListBuilder().issuer_name(ca_cert.subject)
         .last_update(_now()).next_update(_now() + dt.timedelta(days=7)))
    for r in _revoked(d):
        b = b.add_revoked_certificate(
            x509.RevokedCertificateBuilder().serial_number(int(r["serial"], 16))
            .revocation_date(_now()).build())
    crl = b.sign(ca_key, hashes.SHA256())
    (d / "crl.pem").write_bytes(crl.public_bytes(serialization.Encoding.PEM))


def revoke_client(pki_dir, name):
    d = Path(pki_dir)
    cert = _load_cert(d / "clients" / f"{name}.pem")
    lst = _revoked(d)
    serial = format(cert.serial_number, "x")
    if not any(r["serial"] == serial for r in lst):
        lst.append({"serial": serial, "name": name, "at": _now().isoformat(timespec="seconds")})
        (d / "revoked.json").write_text(json.dumps(lst, indent=1))
        _write_crl(d)
    return serial


def is_revoked(pki_dir, serial_int):
    s = format(serial_int, "x")
    return any(r["serial"] == s for r in _revoked(Path(pki_dir)))


def ensure_pki(pki_dir=None, hosts=("localhost", "127.0.0.1")):
    d = Path(pki_dir or DEFAULT_DIR)
    if not (d / "ca.pem").exists():
        init_ca(d)
    if not (d / "server.pem").exists():
        issue_server(d, hosts)
    return d


def describe(path):
    c = _load_cert(path)
    return {"subject": c.subject.rfc4514_string(), "issuer": c.issuer.rfc4514_string(),
            "serial": format(c.serial_number, "x"), "not_after": c.not_valid_after_utc.isoformat(),
            "sig": c.signature_hash_algorithm.name}


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else "init"
    d = ensure_pki()
    if cmd == "client":
        issue_client(d, sys.argv[2]); print("issued", d / "clients" / f"{sys.argv[2]}.pem")
    elif cmd == "revoke":
        print("revoked serial", revoke_client(d, sys.argv[2]))
    elif cmd == "show":
        for f in ("ca.pem", "server.pem"):
            print(f, json.dumps(describe(d / f), indent=1))
    else:
        print("PKI ready in", d)
