"""Local certificate authority for TLS 1.3 and mutual TLS (SEC-02).

Creates, once, under data/tls/:
  ca.crt / ca.key           local CA (ECDSA P-256), trusted only by this install
  server.crt / server.key   for localhost and 127.0.0.1
  client.crt / client.key   client identity for API / MCP clients under mutual TLS

Private keys are written unencrypted with owner-only intent; they never leave the machine.
"""

import datetime
import ipaddress
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


def _name(cn):
    return x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, 'X-QSO local'),
                      x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _write(path, key, cert):
    path.with_suffix('.key').write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    path.with_suffix('.crt').write_bytes(cert.public_bytes(serialization.Encoding.PEM))


def _issue(cn, ca_key, ca_name, usage, san=None, days=825):
    # Key identifiers are required by strict X.509 checking (Python 3.13 default).
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.datetime.now(datetime.timezone.utc)
    b = (x509.CertificateBuilder().subject_name(_name(cn)).issuer_name(ca_name).public_key(key.public_key())
         .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(minutes=5))
         .not_valid_after(now + datetime.timedelta(days=days))
         .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
         .add_extension(x509.ExtendedKeyUsage([usage]), critical=False)
         .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
         .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False))
    if san:
        b = b.add_extension(x509.SubjectAlternativeName(san), critical=False)
    return key, b.sign(ca_key, hashes.SHA256())


def _current(d):
    """Certificates exist and carry key identifiers (older ones from this tool did not)."""
    try:
        cert = x509.load_pem_x509_certificate((d / 'server.crt').read_bytes())
        cert.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier)
        return (d / 'client.crt').exists()
    except (FileNotFoundError, x509.ExtensionNotFound):
        return False


def ensure(data_dir) -> Path:
    d = Path(data_dir) / 'tls'
    if _current(d):
        return d
    d.mkdir(parents=True, exist_ok=True)
    now = datetime.datetime.now(datetime.timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = _name('X-QSO local CA')
    ca = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name).public_key(ca_key.public_key())
          .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(minutes=5))
          .not_valid_after(now + datetime.timedelta(days=3650))
          .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
          .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
          .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True,
                                       content_commitment=False, key_encipherment=False, data_encipherment=False,
                                       key_agreement=False, encipher_only=False, decipher_only=False), critical=True)
          .sign(ca_key, hashes.SHA256()))
    _write(d / 'ca', ca_key, ca)
    san = [x509.DNSName('localhost'), x509.IPAddress(ipaddress.ip_address('127.0.0.1'))]
    _write(d / 'server', *_issue('localhost', ca_key, ca_name, ExtendedKeyUsageOID.SERVER_AUTH, san))
    _write(d / 'client', *_issue('xqso-mcp', ca_key, ca_name, ExtendedKeyUsageOID.CLIENT_AUTH))
    return d
