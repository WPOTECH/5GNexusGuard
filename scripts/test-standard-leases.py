#!/usr/bin/env python3
"""Traffic acceptance for two real packaged STANDARD nodes inside one isolated container."""
import contextlib
import json
import os
from pathlib import Path
import runpy
import socket
import subprocess
import tempfile
import time
from datetime import datetime

helpers = runpy.run_path("/lab/scripts/test-pki-lifecycle.py")
OWNER = "172.29.77.2"
CLIENT = "172.29.77.3"
ROOT_ADDR = "172.29.77.1"
ADMIN_PORT = 9443
HEADERS = {"X-5GNexusGuard-Mesh": "1"}


def run(*args):
    subprocess.run(args, check=True, capture_output=True)


def ns(pid, *args):
    return ["nsenter", "-t", str(pid), "-n", *args]


@contextlib.contextmanager
def namespace():
    with subprocess.Popen(["unshare", "--net", "sleep", "210"]) as process:
        try:
            path = Path("/proc") / str(process.pid) / "ns/net"
            helpers["wait"](lambda: path.exists() and path.readlink() != Path("/proc/self/ns/net").readlink(),
                            "private network namespace")
            yield process.pid
        finally:
            process.terminate()


def network(owner, client):
    run("ip", "link", "add", "br-standard", "type", "bridge")
    run("ip", "addr", "add", ROOT_ADDR + "/24", "dev", "br-standard")
    run("ip", "link", "set", "br-standard", "up")
    for index, (pid, address) in enumerate(((owner, OWNER), (client, CLIENT))):
        root, guest = f"link{index}", f"peer{index}"
        run("ip", "link", "add", root, "type", "veth", "peer", "name", guest)
        run("ip", "link", "set", root, "master", "br-standard")
        run("ip", "link", "set", root, "up")
        run("ip", "link", "set", guest, "netns", str(pid))
        run(*ns(pid, "ip", "link", "set", "lo", "up"))
        run(*ns(pid, "ip", "addr", "add", address + "/24", "dev", guest))
        run(*ns(pid, "ip", "link", "set", guest, "up"))
        run(*ns(pid, "ip", "route", "add", "broadcast", "255.255.255.255/32", "dev", guest))


echo_resource = """
import socketserver
class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        while data := self.request.recv(1024):
            self.request.sendall(data)
class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True
with Server(('127.0.0.1', 45871), Echo) as server:
    print('ready', flush=True)
    server.serve_forever()
"""
probe = """
import secrets, socket, sys
def echo(sock):
    data = secrets.token_bytes(32)
    sock.sendall(data)
    return sock.recv(len(data), socket.MSG_WAITALL) == data
try:
    with socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=1) as conn:
        if not echo(conn): sys.exit(1)
except OSError:
    sys.exit(1)
"""
persistent = """
import socket, sys
with socket.create_connection(('127.0.0.1', int(sys.argv[1])), timeout=2) as conn:
    for line in sys.stdin:
        data = line.encode()
        try:
            conn.sendall(data)
            print('echo' if conn.recv(len(data), socket.MSG_WAITALL) == data else 'denied', flush=True)
        except OSError:
            print('denied', flush=True)
"""


def echo(pid, address, port):
    argv = ["python3", "-c", probe, address, str(port)]
    return subprocess.run(ns(pid, *argv) if pid else argv, check=False).returncode == 0


def test(root, owner_pid, client_pid):
    network(owner_pid, client_pid)
    ca = helpers["root_ca"](root, "standard-test-ca")
    server_key, server_cert = helpers["leaf"](root, "server", ca,
        f"extendedKeyUsage=serverAuth\nsubjectAltName=IP:{OWNER},IP:{CLIENT}\n")
    admin = helpers["leaf"](root, "mesh-test-admin", ca, "extendedKeyUsage=clientAuth\n")
    roles = root / "roles.properties"
    roles.write_text("mesh-test-admin=mesh-admin\n")
    admin_tls = helpers["client_tls"](ca[1], admin)
    progress = helpers["wait"]

    def call(address, path, method="GET", data=None, expected=200, authenticated=True):
        context = admin_tls if authenticated else helpers["client_tls"](ca[1])
        return json.loads(helpers["call"](f"https://{address}:{ADMIN_PORT}", context,
                          "/api" + path, method, data, HEADERS, expected))

    def command(address, name):
        config = {
            "quarkus.http.host": address, "quarkus.http.port": "8443", "quarkus.http.ssl-port": str(ADMIN_PORT),
            "quarkus.http.insecure-requests": "enabled", "quarkus.http.ssl.client-auth": "request",
            "quarkus.http.auth.certificate-role-properties": str(roles),
            "quarkus.http.tls-configuration-name": "pki-managed",
            "quarkus.tls.pki-managed.trust-store.pem.certs": str(ca[1]),
            "mesh.pki.bootstrap-cert": str(server_cert), "mesh.pki.bootstrap-key": str(server_key),
            "mesh.data-dir": str(root / name), "mesh.node.public-endpoint": address + ":51820",
            "mesh.gossip.broadcast-interval-ms": "500",
        }
        return ["java", "-Xmx192m", "-XX:ActiveProcessorCount=2",
                *(f"-D{k}={v}" for k, v in config.items()), "-jar", "/lab/app/quarkus-run.jar"]

    def service(address):
        return next((row for row in call(address, "/services") if row["serviceId"] == "echo"), None)

    def issue(peer, minutes=1):
        draft = {"serviceId": "echo", "protocol": "tcp", "localBind": "127.0.0.1:45871",
                 "allowedNodes": [peer], "leaseMinutes": minutes}
        accepted = call(OWNER, "/services/expose", "POST", draft, 202)
        expiry = accepted["expiresAt"]
        for address in (OWNER, CLIENT):
            progress(lambda: (row := service(address)) and row["active"]
                     and row["policy"]["expiresAt"] == expiry, f"signed lease on {address}")
        return accepted

    def activate():
        return int(call(CLIENT, "/connect/echo", "POST")["connectTo"].split(":")[1])

    with helpers["process"](ns(owner_pid, *command(OWNER, "owner")), root / "owner.log"):
        owner_id = progress(lambda: call(OWNER, "/identity"), "owner startup")["nodeId"]
        progress(lambda: call(OWNER, "/status")["raftState"] == "LEADER", "isolated ledger leader")
        with helpers["process"](ns(client_pid, *command(CLIENT, "client")), root / "client.log"):
            peer_id = progress(lambda: call(CLIENT, "/identity"), "connector startup")["nodeId"]
            progress(lambda: call(CLIENT, "/status")["leader"] == owner_id[:16], "leader discovery")
            for address in (OWNER, CLIENT):
                call(address, "/node/register", "POST", {"endpoints": [address + ":51820"]}, 202)
            for address in (OWNER, CLIENT):
                progress(lambda: {owner_id, peer_id}.issubset({
                    row["nodeId"] for row in call(address, "/nodes") if row["registered"]
                }), "committed peer registration")

            with helpers["process"](ns(owner_pid, "python3", "-u", "-c", echo_resource), root / "echo.log"):
                progress(lambda: "ready" in (root / "echo.log").read_text(), "loopback echo resource")
                first = issue(peer_id)
                assert not echo(None, OWNER, first["assignedPort"])
                call(OWNER, "/connect/echo", "POST", expected=403)
                local_port = activate()
                assert echo(client_pid, "127.0.0.1", local_port)
                observed = progress(lambda: next((row for row in call(CLIENT, "/security/tunnel-observations")
                    if row["wireGuard"]["status"] == "HANDSHAKE_OBSERVED"), None), "kernel handshake")
                assert observed["ledgerAccess"] == "LISTED"
                assert int(observed["wireGuard"]["receivedBytes"]) > 0
                owner_observation = call(OWNER, "/security/tunnel-observations")[0]
                assert owner_observation["kernelGuard"] == "OBSERVED"
                owner_wire = owner_observation["localAddress"].split("/")[0]
                run("ip", "route", "add", owner_wire + "/32", "via", OWNER)
                assert not echo(None, owner_wire, first["assignedPort"])
                print("PASS authorized STANDARD TCP echo and kernel handshake; unauthorized underlay and wildcard access denied", flush=True)

                cutoff = datetime.fromisoformat(first["expiresAt"]).timestamp()
                time.sleep(max(0, cutoff - time.time()) + .1)
                assert not echo(client_pid, "127.0.0.1", local_port)
                call(CLIENT, "/connect/echo", "POST", expected=403)
                assert call(CLIENT, "/security/tunnel-observations")[0]["ledgerAccess"] == "EXPIRED"
                print("PASS signed expiry denies existing transport and new activation", flush=True)

                issue(peer_id)
                local_port = activate()
                assert echo(client_pid, "127.0.0.1", local_port)
                with subprocess.Popen(ns(client_pid, "python3", "-u", "-c", persistent, str(local_port)),
                                      stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as session:
                    try:
                        session.stdin.write("before revoke\n")
                        session.stdin.flush()
                        assert session.stdout.readline().strip() == "echo"
                        call(OWNER, "/services/echo/revoke", "POST", {"reason": "fixture signed revocation"}, 202)
                        for address in (OWNER, CLIENT):
                            progress(lambda: not service(address)["active"], "committed signed revocation")
                        session.stdin.write("after revoke\n")
                        session.stdin.flush()
                        assert session.stdout.readline().strip() == "denied"
                    finally:
                        session.terminate()
                assert not echo(client_pid, "127.0.0.1", local_port)
                call(CLIENT, "/connect/echo", "POST", expected=403)
                assert call(CLIENT, "/security/tunnel-observations")[0]["ledgerAccess"] == "REVOKED"
                print("PASS signed revocation denies both established and new TCP sessions", flush=True)

                issue(peer_id)
                local_port = activate()
                assert echo(client_pid, "127.0.0.1", local_port)
                assert not echo(None, OWNER, first["assignedPort"])
                print("PASS a fresh signed lease restores protected TCP", flush=True)


if __name__ == "__main__":
    os.umask(0o077)
    assert set(os.listdir("/sys/class/net")) == {"lo"}, "expected a disposable network namespace"
    with tempfile.TemporaryDirectory(prefix="standard-leases-") as folder, namespace() as owner, namespace() as client:
        test(Path(folder), owner, client)
