"""Exercise installed Controller admission with a Java-produced private inbox."""
import base64
import json
from pathlib import Path
import sys

from cryptography.hazmat.primitives import serialization

from admission_v2 import CHALLENGE_FIELDS, operation_bytes
from native_control_v2 import Controller, atomic_private_write, private_read

directory = Path(sys.argv[1])
params = json.loads(sys.stdin.readline())
operator = serialization.load_der_private_key(base64.b64decode(params["operator"]), None)
supervisor = serialization.load_der_private_key(base64.b64decode(params["supervisor"]), None)
node = bytes.fromhex(params["owner"])
scope = dict(serviceId="echo", clientNodeId=params["peer"], ownerNodeId=params["owner"],
             resource="tcp:10.80.0.2:8080")
inbox = directory / "inbox.json"


def controller():
    return Controller(directory, scope, operator.public_key().public_bytes_raw(), node,
                      supervisor, "https://127.0.0.1", "unused", "unused", "unused",
                      bytes(32), request_attestation=lambda *args: None)


def operate(receiver, action, generation):
    challenge = json.loads(private_read(directory / "challenge.json"))
    operation = {key: challenge[key] for key in CHALLENGE_FIELDS}
    operation.update(action=action, generation=generation)
    signature = base64.b64encode(operator.sign(operation_bytes(operation))).decode()
    atomic_private_write(inbox, json.dumps(dict(operation=operation, signature=signature)).encode())
    assert receiver.step() == "DENIED"
    inbox.unlink()


receiver = controller()
operate(receiver, "RECOVER", 1)
assert receiver.admission.status == "PENDING_FRESH_APPROVAL"
print("READY", flush=True)
assert sys.stdin.readline().strip() == "PUBLISHED"
envelope = json.loads(private_read(inbox))["envelope"]
assert receiver.step() == "DENIED"  # There is deliberately no AA attestation.
assert receiver.admission.status == "AUTHORIZED"
assert receiver.admission.deadline == envelope["payload"]["deadlineBoottimeNs"]
assert receiver.admission.generation == 2
inbox.unlink()
operate(receiver, "REVOKE", 3)
assert receiver.admission.status == "REVOKED"
atomic_private_write(inbox, json.dumps(dict(envelope=envelope)).encode())
restarted = controller()
assert restarted.step() == "DENIED"
assert restarted.admission.generation == 3
assert restarted.admission.deadline is None
