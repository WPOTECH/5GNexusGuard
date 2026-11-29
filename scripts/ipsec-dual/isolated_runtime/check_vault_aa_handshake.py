"""Loopback acceptance using a Vault leaf and an ephemeral packaged test identity."""
import base64
import json
import os
from pathlib import Path
import secrets
import sys
import threading
import time

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from admission_v2 import CHALLENGE_FIELDS, operation_bytes
from issuance_v2 import canonical, node_message
from authorization_aa_v2 import Authority, AuthorityServer
from native_control_v2 import Controller, atomic_private_write, private_read
from native_credentials import check_aa


def main(args):
    directory, seed, leaf, client_ca, server_cert, server_key, server_ca = map(Path, args[:7])
    pin = args[7].replace(':', '')
    os.umask(0o077)
    directory.mkdir(mode=0o700)
    node = Ed25519PrivateKey.from_private_bytes(seed.read_bytes())
    node_id = node.public_key().public_bytes_raw().hex()
    key = directory / 'test-node.pem'
    key.write_bytes(node.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                       serialization.NoEncryption()))
    signer = Ed25519PrivateKey.generate()
    supervisor = Ed25519PrivateKey.generate()
    operator = Ed25519PrivateKey.generate()
    operator_pin = operator.public_key().public_bytes_raw()
    preflight = directory / 'aa-issuer.pem'
    preflight.write_bytes(client_ca.read_bytes())
    check_aa(leaf, key, preflight, node_id, pin)
    authority = Authority(directory / 'aa.sqlite', signer, {node_id: pin}, secrets.token_hex(32))
    server = AuthorityServer(('127.0.0.1', 0), authority, str(server_cert), str(server_key), str(client_ca))
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    try:
        controller = Controller(str(directory), dict(serviceId='echo', clientNodeId='b' * 64,
                                ownerNodeId=node_id, resource='tcp:10.80.0.2:8080'), operator_pin, bytes.fromhex(node_id),
                                supervisor, f'https://127.0.0.1:{server.server_port}/v2/authorization/attest',
                                str(server_ca), str(leaf), str(key), signer.public_key().public_bytes_raw())
        authority.transition(dict(version=2, nodeId=node_id, scope=controller.aa_scope, generation=1,
                                  revocation=0, epoch=1, action='authorize'))
        challenge_file = directory / 'challenge.json'
        inbox = directory / 'inbox.json'
        challenge = json.loads(private_read(challenge_file))
        recovery = {name: challenge[name] for name in CHALLENGE_FIELDS}
        recovery.update(action='RECOVER', generation=1)
        def b64(data):
            return base64.b64encode(data).decode('ascii')

        atomic_private_write(inbox, json.dumps(dict(operation=recovery,
            signature=b64(operator.sign(operation_bytes(recovery))))).encode())
        assert controller.step() == 'DENIED'
        challenge = json.loads(private_read(challenge_file))
        now = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
        payload = dict(controller.scope, version=2, transport='IKEV2_ESP_WIREGUARD',
                       nonce=challenge['nonce'], generation=2, issuedBoottimeNs=now,
                       deadlineBoottimeNs=now + 3_000_000_000, issuanceId=secrets.token_hex(16),
                       issuerId=operator_pin.hex())
        message = canonical(payload)
        signature = operator.sign(message)
        atomic_private_write(inbox, json.dumps(dict(envelope=dict(payload=payload,
            operatorSignature=b64(signature), nodeSignature=b64(node.sign(node_message(message, signature)))))).encode())
        assert controller.step() == 'ATTESTED'
        assert controller.until_ns == payload['deadlineBoottimeNs']
        assert controller.floors == (1, 0, 1)
        assert controller.until_ms > 0
    finally:
        server.shutdown()
        server.server_close()
        worker.join(timeout=3)
        authority.close()


if __name__ == '__main__':
    main(sys.argv[1:])
