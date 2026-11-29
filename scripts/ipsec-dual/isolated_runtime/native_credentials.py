"""Preflight the private credentials consumed by isolated AA mTLS and IKE."""
from datetime import datetime, timezone
from hashlib import sha256
import ssl
import subprocess

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.x509.oid import ExtendedKeyUsageOID, ObjectIdentifier

from native_control_v2 import private_read

IKE = ObjectIdentifier('1.3.6.1.5.5.8.2.2')


def _leaf(cert, key, ca, purpose):
    leaf = x509.load_pem_x509_certificate(private_read(cert))
    private = serialization.load_pem_private_key(private_read(key), password=None)
    if private.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo) != (
            leaf.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)):
        raise ValueError('native certificate does not match its private key')
    now = datetime.now(timezone.utc)
    try:
        start, end = leaf.not_valid_before_utc, leaf.not_valid_after_utc
    except AttributeError:  # Older cryptography in the supported isolated guest.
        start = leaf.not_valid_before.replace(tzinfo=timezone.utc)
        end = leaf.not_valid_after.replace(tzinfo=timezone.utc)
    if not start <= now < end:
        raise ValueError('native certificate is outside its validity period')
    constraints = leaf.extensions.get_extension_for_class(x509.BasicConstraints).value
    usage = leaf.extensions.get_extension_for_class(x509.KeyUsage).value
    if constraints.ca or not usage.digital_signature:
        raise ValueError('native credential must be an end-entity signing certificate')
    private_read(ca)
    checked = subprocess.run(['/usr/bin/openssl', 'verify', '-no-CApath', '-no-CAstore',
                              '-purpose', purpose, '-CAfile', str(ca),
                              '-untrusted', str(cert), str(cert)], timeout=3,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if checked.returncode:
        raise ValueError('native certificate chain verification failed')
    return leaf


def check_aa(cert, key, client_ca, node_id, fingerprint):
    leaf = _leaf(cert, key, client_ca, 'sslclient')
    public = leaf.public_key()
    extended = leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    if (not isinstance(public, Ed25519PublicKey)
            or public.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex() != node_id
            or ExtendedKeyUsageOID.CLIENT_AUTH not in extended
            or sha256(leaf.public_bytes(serialization.Encoding.DER)).hexdigest() != fingerprint):
        raise ValueError('AA certificate must match the Ed25519 node identity and authority pin')
    ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).load_cert_chain(cert, key)


def check_ike(cert, key, ca, identity):
    leaf = _leaf(cert, key, ca, 'any')
    names = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    if list(names) != [x509.DNSName(identity)]:
        raise ValueError('IKE certificate must contain the exact configured DNS identity')
    try:
        extended = leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    except x509.ExtensionNotFound:
        return
    if IKE not in extended:
        raise ValueError('IKE certificate EKU does not permit IKE authentication')
