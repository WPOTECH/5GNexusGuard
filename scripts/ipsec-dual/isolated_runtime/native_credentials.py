"""Preflight the private credentials consumed by isolated AA mTLS and IKE."""
import base64
from datetime import datetime, timezone
from hashlib import sha256
import http.client
import json
import secrets
import ssl
import subprocess
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.x509.oid import ExtendedKeyUsageOID, ObjectIdentifier

from authorization_aa_v2 import credential_check_message
from native_control_v2 import atomic_private_write, private_read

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
    allowed = {fingerprint} if isinstance(fingerprint, str) else (fingerprint or ())
    if (not isinstance(public, Ed25519PublicKey)
            or public.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex() != node_id
            or ExtendedKeyUsageOID.CLIENT_AUTH not in extended
            or sha256(leaf.public_bytes(serialization.Encoding.DER)).hexdigest() not in allowed):
        raise ValueError('AA certificate must match the Ed25519 node identity and authority pin')
    ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).load_cert_chain(cert, key)



def activate_aa_leaf(active, candidate, key, issuer_ca, server_ca, attest_url, aa_key, node_id, fingerprints):
    """Activate a pinned replacement while retaining the existing node TLS key."""
    original = private_read(active)
    replacement = private_read(candidate)
    check_aa(candidate, key, issuer_ca, node_id, fingerprints)
    leaf = x509.load_pem_x509_certificate(replacement)
    fingerprint = sha256(leaf.public_bytes(serialization.Encoding.DER)).hexdigest()
    endpoint = urlsplit(attest_url)
    if (endpoint.scheme != 'https' or endpoint.hostname != '127.0.0.1'
            or endpoint.path != '/v2/authorization/attest' or endpoint.username
            or endpoint.password or endpoint.query or endpoint.fragment):
        raise ValueError('explicit isolated AA endpoint required')

    def verify(path):
        context = ssl.create_default_context(cafile=server_ca)
        context.load_cert_chain(path, key)
        connection = http.client.HTTPSConnection(endpoint.hostname, endpoint.port, timeout=3, context=context)
        try:
            challenge = secrets.token_hex(16)
            connection.request('POST', '/v2/authorization/credential-check',
                               json.dumps({'nodeId': node_id, 'challenge': challenge}),
                               {'Content-Type': 'application/json'})
            response = connection.getresponse()
            if response.status != 200:
                raise ValueError('AA did not authenticate the replacement certificate')
            result = json.loads(response.read(1024))
            if set(result) != {'fingerprint', 'signature'} or result['fingerprint'] != fingerprint:
                raise ValueError('AA returned an invalid credential receipt')
            try:
                Ed25519PublicKey.from_public_bytes(aa_key).verify(
                    base64.b64decode(result['signature'], validate=True),
                    credential_check_message(node_id, fingerprint, challenge))
            except (ValueError, InvalidSignature) as refused:
                raise ValueError('AA credential receipt signature did not match the authority pin') from refused
        finally:
            connection.close()

    verify(candidate)
    atomic_private_write(active, replacement)
    try:
        verify(active)
    except Exception:
        atomic_private_write(active, original)
        raise
    return fingerprint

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
