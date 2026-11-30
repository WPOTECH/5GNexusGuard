import base64
import json
import tempfile
import unittest
from unittest.mock import Mock, patch
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from config import _local_ike_identity, profile
from native import IkeRotationRejected, Topology, start_local_ike
from authorization_aa_v2 import credential_check_message
from native_credentials import IKE, activate_aa_leaf, check_aa, check_ike


class NativeCredentialsTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.ca_key = Ed25519PrivateKey.generate()
        self.node = Ed25519PrivateKey.generate()
        self.ca = self.certificate('CA', self.ca_key, ca=True)
        self.ca_file = self.write('ca.pem', self.ca.public_bytes(Encoding.PEM))

    def write(self, name, contents):
        path = self.root / name
        path.write_bytes(contents)
        path.chmod(0o600)
        return path

    def certificate(self, identity, key, *, ca=False, eku=None, expired=False):
        start = datetime.now(timezone.utc) - timedelta(days=1)
        issuer = 'CA' if not ca else identity
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, identity)])
        builder = (x509.CertificateBuilder().subject_name(name)
                   .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer)]))
                   .public_key(key.public_key()).serial_number(x509.random_serial_number())
                   .not_valid_before(start).not_valid_after(start + timedelta(hours=12 if expired else 48))
                   .add_extension(x509.BasicConstraints(ca, None), critical=True)
                   .add_extension(x509.KeyUsage(True, False, False, False, False, ca, ca, False, False),
                                  critical=True))
        if not ca:
            builder = builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(identity)]), critical=False)
        if eku:
            builder = builder.add_extension(x509.ExtendedKeyUsage([eku]), critical=False)
        return builder.sign(key if ca else self.ca_key, algorithm=None)

    def pair(self, identity, eku=None, expired=False):
        leaf = self.certificate(identity, self.node, eku=eku, expired=expired)
        cert = self.write('leaf.pem', leaf.public_bytes(Encoding.PEM))
        key = self.write('key.pem', self.node.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
        return cert, key, sha256(leaf.public_bytes(Encoding.DER)).hexdigest()

    def test_ike_profile_uses_the_staged_certificate_and_local_identity(self):
        self.assertEqual('endpoint.test', _local_ike_identity(profile()))
        with self.assertRaisesRegex(ValueError, 'staged certificate'):
            _local_ike_identity(profile().replace('certs = identity.pem', 'certs = other.pem'))

    def test_aa_requires_node_key_and_pinned_client_certificate(self):
        cert, key, fingerprint = self.pair('node.example', ExtendedKeyUsageOID.CLIENT_AUTH)
        node_id = self.node.public_key().public_bytes_raw().hex()
        check_aa(cert, key, self.ca_file, node_id, fingerprint)
        with self.assertRaisesRegex(ValueError, 'identity and authority pin'):
            check_aa(cert, key, self.ca_file, node_id, '0' * 64)
        with self.assertRaisesRegex(ValueError, 'identity and authority pin'):
            check_aa(cert, key, self.ca_file, '0' * 64, fingerprint)

    def test_aa_restores_old_leaf_when_post_install_authentication_fails(self):
        candidate, key, fingerprint = self.pair('node.example', ExtendedKeyUsageOID.CLIENT_AUTH)
        original = self.certificate('node.example', self.node, eku=ExtendedKeyUsageOID.CLIENT_AUTH)
        active = self.write('active.pem', original.public_bytes(Encoding.PEM))
        signer = Ed25519PrivateKey.generate()
        node_id = self.node.public_key().public_bytes_raw().hex()
        first, second = Mock(), Mock()

        def receipt():
            request = json.loads(first.request.call_args.args[2])
            message = credential_check_message(node_id, fingerprint, request['challenge'])
            signature = base64.b64encode(signer.sign(message)).decode('ascii')
            return Mock(status=200, read=Mock(return_value=json.dumps(
                {'fingerprint': fingerprint, 'signature': signature}).encode()))

        first.getresponse.side_effect = receipt
        second.getresponse.return_value = Mock(status=403)
        with patch('native_credentials.http.client.HTTPSConnection', side_effect=[first, second]):
            with self.assertRaisesRegex(ValueError, 'did not authenticate'):
                activate_aa_leaf(active, candidate, key, self.ca_file, self.ca_file,
                                 'https://127.0.0.1/v2/authorization/attest',
                                 signer.public_key().public_bytes_raw(), node_id, {fingerprint})
        self.assertEqual(original.public_bytes(Encoding.PEM), active.read_bytes())

    def test_ike_requires_exact_dns_and_correct_usage(self):
        cert, key, _ = self.pair('endpoint.test', IKE)
        check_ike(cert, key, self.ca_file, 'endpoint.test')
        with self.assertRaisesRegex(ValueError, 'exact configured DNS identity'):
            check_ike(cert, key, self.ca_file, 'gateway.test')
        cert, key, _ = self.pair('endpoint.test', ExtendedKeyUsageOID.SERVER_AUTH)
        with self.assertRaisesRegex(ValueError, 'does not permit IKE'):
            check_ike(cert, key, self.ca_file, 'endpoint.test')

    def test_vici_readback_must_match_the_single_staged_leaf(self):
        cert, _, fingerprint = self.pair('endpoint.test', IKE)
        topology = Topology(self.root)
        expected = cert.read_text()
        with patch.object(topology, 'swan', return_value=expected) as swan:
            self.assertEqual(fingerprint, topology.verify_loaded_ike_certificate('e', cert))
            swan.assert_called_once_with('e', '--list-certs', '--type', 'x509', '--flag', 'none', '--pem')
        with patch.object(topology, 'swan', return_value=self.ca_file.read_text()):
            with self.assertRaisesRegex(RuntimeError, 'different IKE certificate'):
                topology.verify_loaded_ike_certificate('e', cert)
        with patch.object(topology, 'swan', return_value=expected + expected):
            with self.assertRaisesRegex(RuntimeError, 'did not report'):
                topology.verify_loaded_ike_certificate('e', cert)

    def test_local_ike_failure_kills_only_the_started_child(self):
        child = Mock()
        child.poll.return_value = None
        register, swan, verify = Mock(), Mock(), Mock()
        verify.side_effect = RuntimeError('leaf mismatch')
        with patch('native.subprocess.Popen', return_value=child) as launch, patch('native.time.sleep'):
            with self.assertRaisesRegex(RuntimeError, 'readiness timed out'):
                start_local_ike(self.root, 'local-node', swan, 'o', register, verify)
        self.assertEqual(['ip', 'netns', 'exec', 'local-node'], launch.call_args.args[0][:4])
        register.assert_called_once_with(child)
        child.kill.assert_called_once_with()
        child.wait.assert_called_once_with(timeout=3)

    def test_ike_activation_failure_reauthenticates_old_credentials_under_closed_gate(self):
        state = self.root / 'live'
        state.mkdir()
        topology = Topology(state, self.root / 'original')
        revoke = Mock()

        def create(bundle, content):
            for role in ('e', 'o'):
                directory = bundle / role
                (directory / 'x509ca').mkdir(parents=True)
                (directory / 'swanctl.conf').write_text('same profile')
                (directory / 'strongswan.conf').write_text(str(directory / 'vici'))
                (directory / 'x509ca/ca.pem').write_text('same issuer')
                (directory / 'credential').write_text(content)

        create(state, 'old')
        with patch('config.provision_operator', side_effect=lambda destination, _: create(destination, 'new')), \
             patch.object(topology, 'start_daemon'), \
             patch.object(topology, 'swan', side_effect=[RuntimeError('reauth rejected'), 'connected']) as swan, \
             patch.object(topology, 'ipsec_ready', return_value=True):
            with self.assertRaises(IkeRotationRejected):
                topology.rotate_ipsec(self.root / 'candidate', revoke)
        revoke.assert_called_once()
        self.assertEqual(2, swan.call_count)
        for role in ('e', 'o'):
            self.assertEqual('old', (state / role / 'credential').read_text())

    def test_rejects_expiry_wrong_key_and_untrusted_chain(self):
        cert, key, _ = self.pair('endpoint.test', expired=True)
        with self.assertRaisesRegex(ValueError, 'validity period'):
            check_ike(cert, key, self.ca_file, 'endpoint.test')
        cert, key, _ = self.pair('endpoint.test')
        other = Ed25519PrivateKey.generate()
        other_ca = self.certificate('Other CA', other, ca=True)
        trust = self.write('other.pem', other_ca.public_bytes(Encoding.PEM))
        with self.assertRaisesRegex(ValueError, 'chain verification failed'):
            check_ike(cert, key, trust, 'endpoint.test')
        self.write('key.pem', other.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
        with self.assertRaisesRegex(ValueError, 'does not match its private key'):
            check_ike(cert, key, self.ca_file, 'endpoint.test')
