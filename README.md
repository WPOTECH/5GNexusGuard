# 5GNexusGuard

**Decentralized Zero Trust Access (ZTA) Overlay Network**

[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Java](https://img.shields.io/badge/Java-24-orange.svg)](https://openjdk.org/)
[![Quarkus](https://img.shields.io/badge/Quarkus-3.x-blue.svg)](https://quarkus.io/)
[![WireGuard](https://img.shields.io/badge/WireGuard-✓-88171A.svg)](https://www.wireguard.com/)
[![Docker Pulls](https://img.shields.io/docker/pulls/wpospace/defenderlink-mesh)](https://hub.docker.com/r/wpospace/defenderlink-mesh)
[![Docker Image](https://img.shields.io/docker/v/wpospace/defenderlink-mesh?label=docker)](https://hub.docker.com/r/wpospace/defenderlink-mesh)

5GNexusGuard is an open-source, fully decentralized Zero Trust Access overlay network. No controller. No single point of failure. No cloud dependency. Every node is sovereign.

https://5gnexus.com/

![5GNexusGuard node console — Raft leader status, mesh node list and ledger chain height](docs/dashboard.png)

---

## How It Works

```
    Node A                                   Node B
────────────────                          ────────────
App → 127.0.0.1:14000                    Keycloak → 127.0.0.1:8080
       ↓                                        ↑
  InterceptProxy                          EgressProxy
       ↓                                        ↑
  WireGuard dl-c-keycloak ══════════ WireGuard dl-o-keycloak
  10.200.1.1/30            ChaCha20  10.200.1.2/30
       ↓                  Poly1305         ↑
  Ledger (RocksDB)  ←── Raft ───→  Ledger (RocksDB)
```

### Core Principles

- **No controller** — nodes discover each other via UDP gossip broadcast on the LAN
- **No PKI** — Ed25519 public key IS the node identity. No certificates, no CA, no tokens
- **Per-service tunnel isolation** — each service gets its own WireGuard interface and keypair
- **Blockchain-enforced access control** — service authorization is signed and written to a Merkle-chained ledger replicated across all nodes
- **Raft consensus** — distributed leader election ensures ledger consistency with no master node

---

## Architecture

### Identity Layer
Each node generates an Ed25519 keypair on first boot. The hex-encoded public key is the node ID. No registration with any authority required.

### Ledger Layer
A Merkle-chained blockchain stored in RocksDB. Every node holds a full replica. Entries include:
- `NODE_REGISTER` — node joins the mesh with its endpoints and WireGuard pubkey
- `SERVICE_EXPOSE` — node exposes a local service to specific authorized peers
- `SERVICE_REVOKE` — access revocation, recorded immutably

### Consensus Layer
Simplified Raft protocol over UDP gossip. Leader election, heartbeats, and block proposals. The leader batches pending ledger entries into blocks every 5 seconds.

### Tunnel Layer
When Node A wants to reach a service on Node B:
1. Node A queries its **local ledger** — no network call needed
2. Node A calls `/internal/tunnel/negotiate` on Node B
3. Node B verifies the Ed25519 signature, checks the ledger, creates its WireGuard interface and egress proxy
4. Node A creates its WireGuard interface and intercept proxy
5. The WireGuard Noise IK handshake completes — tunnel is live

---

## Features

| Feature | Status |
|---|---|
| Ed25519 self-sovereign identity | ✅ |
| WireGuard encrypted tunnels (ChaCha20-Poly1305) | ✅ |
| Per-service tunnel isolation | ✅ |
| Merkle-chained blockchain ledger | ✅ |
| Raft consensus (no master) | ✅ |
| UDP gossip peer discovery | ✅ |
| RocksDB persistent ledger | ✅ |
| React dashboard UI | ✅ |
| REST API | ✅ |
| .deb package with systemd service | ✅ |
| Docker / Docker Compose | ✅ |
| K3s + Multus (Kubernetes) | ✅ |
| Multi-node mesh | ✅ |
| Service access revocation | ✅ |

---

## Requirements

- Ubuntu 22.04+ / Debian 11+
- Java 24+
- WireGuard kernel module (`apt install wireguard-tools`)
- Root or `CAP_NET_ADMIN` capability

---

## Installation

See **[INSTALL.md](INSTALL.md)** for the full installation guide covering all methods.

### One-liner (recommended)

```bash
curl -fsSL https://raw.githubusercontent.com/flyingwest/defenderlink-mesh/main/install.sh | sudo bash
```

### Docker

```bash
docker pull wpospace/defenderlink-mesh:latest

docker run -d \
  --name defenderlink-mesh \
  --network host \
  --cap-add NET_ADMIN \
  --cap-add NET_RAW \
  --sysctl net.ipv4.ip_forward=1 \
  --restart unless-stopped \
  -v defenderlink-data:/var/lib/defenderlink \
  -e "JAVA_TOOL_OPTIONS=-Dmesh.node.public-endpoint=YOUR_IP:51820" \
  wpospace/defenderlink-mesh:latest
```

### Manual .deb

```bash
wget https://github.com/flyingwest/defenderlink-mesh/releases/latest/download/defenderlink-mesh_1.0.0_amd64.deb
sudo apt install -y ./defenderlink-mesh_1.0.0_amd64.deb
```

### Kubernetes (K3s + Multus)

```bash
kubectl apply -k k8s/overlays/polaris
```

See [k8s/README.md](k8s/README.md) for full Kubernetes deployment guide.

### From source

```bash
git clone https://github.com/flyingwest/defenderlink-mesh.git
cd defenderlink-mesh

# Build frontend
cd frontend && npm install && npm run build && cd ..
cp -r frontend/dist/* src/main/resources/META-INF/resources/

# Build uber-jar
mvn package -DskipTests -Dquarkus.package.jar.type=uber-jar

# Run
sudo java -Dmesh.node.public-endpoint=YOUR_IP:51820 \
          -Dmesh.data-dir=/var/lib/defenderlink \
          -jar target/defenderlink-mesh-*-runner.jar
```

### Security dashboard

Open **Security** to view the local node ID and Ed25519 public key. To monitor
X.509 expiry, configure comma-separated labels and absolute paths to PEM or DER
certificate files readable by the application, for example:

```properties
mesh.security.certificate-files=Gateway=/etc/5gnexusguard/gateway.pem,Enrollment CA=/etc/5gnexusguard/enrollment-ca.pem
```

Use one certificate per entry. Only the certificate label, validity dates and
status are returned. Keep labels appropriate for readers of the management API.
The dashboard flags certificates expiring within 30 days and detects renewed
files on refresh. The validity display uses the certificate dates and does not
perform trust-chain or revocation checks.

Deployments using HTTPS client-certificate administration can also configure
Vault PKI enrollment and automatic renewal for the mesh HTTPS listener. See
[Managed HTTPS certificates](docs/managed-https-certificates.md) for setup and
validation.

### Peer and tunnel administration

**Peers** shows ledger registration, service associations and the last gossip
observation separately. Exchange the node ID and Ed25519 public key from the
peer's Security dashboard through a trusted channel. A client certificate
mapped to the `mesh-admin` role can save that identity as a persistent local
contact. Contacts are stored independently of the replicated ledger and do
not register a node or grant access. Local self-registration is available in
**Nodes**.

**Tunnels** uses the same administrator role to read live WireGuard peer
endpoints, allowed IPs, handshake timestamps and transfer counters for
interfaces tracked by this application. Local disconnect checks the interface's
public key before deleting it and preserves the signed service policy.
Gossip observations and WireGuard handshakes do not prove authorization or
protected application delivery.

The application does not expose DUAL_TUNNEL activation or certificate
configuration from this view. There is no application-connected native
supervisor for that mode on this branch.

---

## Quick Start — two STANDARD nodes

Provide each node its reachable `mesh.node.public-endpoint` and access to
WireGuard, `ip`, and `nft` in its own network namespace. The peer negotiation
listener is HTTP port 8443 on the trusted mesh network. To administer the nodes,
configure a separate HTTPS port and map the operator's client certificate to
`mesh-admin` using the [HTTPS setup guide](docs/managed-https-certificates.md).
For this setup, keep HTTP negotiation enabled with
`quarkus.http.insecure-requests=enabled`; administration mutations still require
the mTLS role. WireGuard transport uses separate negotiated keys.

1. On each node, open the HTTPS dashboard and select **Register Node**. Submit
   that node's reachable host and WireGuard port.
2. Wait for both registrations in **Peers**. On the owner open **Services → Expose
   Service**, select the registered connector, and issue a timed lease for the
   service's loopback TCP address.
3. On the connector, choose **Activate STANDARD** on the service card. Use the
   local proxy address shown in **Tunnels**. Check the actual handshake and ledger
   expiry there. The owner can inspect its local scoped nftables guard.
4. To withdraw access, select **Revoke** on the owner's service card and wait for
   the signed entry to commit. To restore access, choose **Issue new lease** and
   activate again from the connector.

Each owner-side listener is created only after authenticated negotiation. Its
kernel input guard restricts the incoming interface, source address, and signed
destination address and port. The proxy rechecks the current lease and closes
sessions when it expires, changes, or is revoked. Disconnection of a local
tunnel is separate from revocation.

For an upgrade, reissue any legacy service authorizations. The prior service
record signatures did not cover the complete lease scope and are not accepted
for forwarding. Current STANDARD leases support IPv4 loopback TCP resources,
registered peers, and durations from 1 minute to 24 hours.

Run `mvn package` and `bash scripts/run-standard-leases-test.sh` to exercise
two packaged nodes, real WireGuard TCP, expiry, signed revocation and recovery
inside disposable network namespaces.

---

## Configuration

`/etc/defenderlink/defenderlink.conf`

```bash
# HTTP port
QUARKUS_HTTP_PORT=8443

# Data directory (ledger, keys, WireGuard configs)
MESH_DATA_DIR=/var/lib/defenderlink

# This node's public WireGuard endpoint — REQUIRED
JAVA_OPTS=-Dmesh.node.public-endpoint=192.168.1.100:51820
```

---

## API Reference

| Method | Endpoint | Description |
|---|---|---|
| GET | `/api/status` | Node status, Raft state, chain height |
| GET | `/api/nodes` | All mesh nodes (ledger + gossip-discovered) |
| POST | `/api/node/register` | Register this node to the mesh |
| GET | `/api/services` | All services in the mesh |
| POST | `/api/services/expose` | Expose a local service |
| POST | `/api/services/{id}/revoke` | Revoke a service |
| POST | `/api/connect/{serviceId}` | Connect to a remote service |
| GET | `/api/tunnels` | Active WireGuard tunnels |
| DELETE | `/api/tunnels/{serviceId}` | Disconnect a tunnel |
| GET | `/api/ledger/block/{index}` | Get a ledger block by index |

---

## Cryptographic Stack

| Layer | Algorithm |
|---|---|
| Node identity | Ed25519 (BouncyCastle) |
| Tunnel encryption | WireGuard — Noise IK, ChaCha20-Poly1305 |
| Key exchange | Curve25519 (via WireGuard) |
| Ledger integrity | SHA-256 Merkle chain |
| Ledger signing | Ed25519 per-entry signatures |

---

## Roadmap

- [ ] UDP service support
- [ ] Relay node for NAT traversal
- [ ] Multi-hop routing
- [ ] RBAC for service access policies
- [ ] Audit log export
- [ ] Android client
- [ ] ARM64 / Raspberry Pi / Jetson support
- [ ] 5GMedLink integration (private 5G + ZTA)
- [ ] Web-based node enrollment QR code

---

## Contributing

5GNexusGuard is open source and welcomes contributions.
```bash
# Run in dev mode (no WireGuard required for control plane testing)
mvn quarkus:dev
```

---

## License

MIT License — see [LICENSE](LICENSE)

---

## Built With

- [Quarkus](https://quarkus.io/) — supersonic Java framework
- [WireGuard](https://www.wireguard.com/) — modern VPN kernel module
- [RocksDB](https://rocksdb.org/) — embedded persistent key-value store
- [BouncyCastle](https://www.bouncycastle.org/) — cryptography library
- [React](https://react.dev/) + [Vite](https://vitejs.dev/) — dashboard UI

---

*No controller. No cloud. No trust by default.*

### Isolated DUAL_TUNNEL authorization exporter

The application can sign a V2 supervisor envelope for the existing isolated
TCP resource at `10.80.0.2:8080`. Create a DUAL_TUNNEL service lease for a
registered peer in the dashboard. The mode and resource are covered by the
owner signature. Existing STANDARD lease signatures retain their format.

The exporter is disabled by default. For an isolated deployment configure
`mesh.native.v2.directory` (absolute private directory, mode 0700),
`mesh.native.v2.operator-key` and `mesh.native.v2.supervisor-key` (distinct raw
Ed25519 public keys in hex), `mesh.native.service-id`, and
`mesh.native.client-node-id`. The application reads the signed
`challenge.json` and `approval.json` files as its own Unix user and publishes
the node-countersigned envelope to an empty `inbox.json` slot. It checks the
live ledger lease again before export and retains the operator's original
boot-time deadline. A pending inbox operation takes precedence. Exporter
status is visible in Tunnels with a mesh administrator client certificate.

The optional isolated native add-on pairs the historical supervisor with its
matching atomic BPF program and publisher. Build it using
`bash packaging/build-native-deb.sh /absolute/new/output` with the reviewed
compiler image already present. Build output includes the package SHA-256.
Installation is intended for a disposable KVM guest with no NIC, armed for
its current boot only. Services require explicit operator provisioning.
Before startup, the supervisor verifies that the AA client chain is trusted by
the configured AA client CA and that the leaf matches both the node's Ed25519
identity and the authority's pinned certificate fingerprint. The staged IKE
key and chain must match their exact local DNS identity and permit digital
signatures. IKE certificates may omit EKU or explicitly allow IKE. Roles
that issue a TLS-only EKU require reissuance before IKE activation.

Native Vault issuance uses the existing TLS-pinned Vault connection with
separate role, mount, DNS and issuer settings under `mesh.pki.native.aa`
and `mesh.pki.native.ike`. Each prefix accepts `.role`, `.mount`, `.dns`
and `.issuer-ca-file`. Grant the Vault token access to the corresponding
sign endpoints and configure native roles to emit end-entity Basic Constraints
with `basic_constraints_valid_for_non_ca`. An authenticated PKI administrator can submit a same-origin
POST to `/api/security/pki/native/aa/issue` with an empty JSON object or to
`/api/security/pki/native/ike/issue` with a locally generated PEM CSR in
`csr`. The AA CSR uses the current node identity. Both responses contain
the validated public chain and fingerprint. IKE installation and restart
remain operator-managed.

For an AA leaf replacement, the isolated guest administrator can update the
root-private AA pin file atomically with the old and new fingerprints as a
two-element array for the existing node ID. The AA rereads this file for
each authentication and permits pin changes only for the originally
configured node IDs. The original single-fingerprint format remains valid.
Run `/usr/bin/python3 /opt/defenderlink/native/installed_runtime.py rotate-aa
--candidate /absolute/private/replacement.pem` inside the armed guest. It
checks the replacement against the existing node key and issuer, verifies
a signed credential receipt over mTLS before and after atomic installation,
and restores the old file on a failed post-install check. Once the new
credential is active, reduce the node's pin entry to the new fingerprint.
Credential receipts carry no service authorization.

For IKE replacement in an armed guest, stage two Vault-issued credential
sets under `/var/lib/defenderlink-native/ike-candidates/<32-lowercase-hex-id>`
using the same layout as the original credentials. The connection profiles
and trust anchors must match the active deployment. Atomically place a
private `ike-rotation.json` containing `{"candidate":"<id>"}` in the
supervisor control directory. The supervisor closes the packet gate, restarts
its owned daemons, reads back the intended leaves and verifies fresh IKE and
CHILD_SAs. It writes `ike-rotation-result.json` and remembers a successful
candidate for restart in the same armed boot. Replacement failure restores
the previous credential directories and requires fresh IKE authentication
before reporting rollback. Any previously published epoch remains closed.
The operator provisions the candidate and configures it as the deployment
credential source when arming a new boot.

The add-on invokes its pinned, unattached `health_control` through
`BPF_PROG_TEST_RUN` and attaches only `wg_ingress` and `resource_ingress` to
the owned tunnel topology. The original reconstruction harness and its
artifacts stay separate.

Audit a signed revocation archive with
`python3 scripts/ipsec-dual/isolated_runtime/audit_atomic_revocation.py /path/to/evidence.tar.gz`.
The audit requires live atomic health readback, the unchanged signed deadline,
matching TC program identities, closed maps after revoke and denied post-event
TCP probes for both established and new connections. It reads the original
archive in place and preserves the harness error in its output. Use
`--pregrant` for the functional fixture archive with atomic TC counters.
The guest completion helper reads `packet/p1.json` and writes
`before-ready.json` only after checking the report, packet evidence and
guest cleanup.

On Linux with Python `cryptography` installed, run the unprivileged
Java-to-native inbox regression with
`mvn -Dmesh.test.native-ipc=true -Dtest=NativeV2InboxTest test` from a clean build
directory. The test exercises the native receiver's acceptance, signed revoke,
and replay denial across restart with ephemeral keys. AA attestation is
unavailable in this test, so the controller must keep access denied.

The opt-in `NODE_LOCAL` profile runs one IKE daemon and one inner WireGuard
interface in a dedicated, already provisioned namespace inside an armed
disposable guest. Set `profile` to `NODE_LOCAL` and add a `node` object with
`role` (`owner` or `client`), `namespace`, `underlay`, `underlay_mac`,
`local_ike`, `peer_ike`, `local_identity`, `peer_identity`, `wg_key`,
`wg_peer`, and `resource` (the owner-side resource interface, or `null`
on the client). Supply the existing protected credential directory layout
with the local role's files and a matching reciprocal IKE profile.

Provision the underlay address and the route to the remote IKE endpoint
inside the namespace. Put `10.77.0.1/32` on client loopback and
`10.78.0.2/32` on owner loopback. Route each remote selector via the local
underlay with the local selector as source. Start with IPv4 forwarding
disabled on both nodes. The owner profile attaches the existing atomic
classifier before enabling forwarding. It is scoped to `10.80.0.2:8080`
behind the owner resource interface. The client profile supplies the
encrypted transport and the owner applies signed admission. Stop the
service before changing its namespace or local credentials. A forced stop
can leave owned resources in place, and startup refuses to adopt them.

The dashboard exposes authorization preparation, exporter status and
read-only supervisor observations. The native runtime report is visible to
mesh administrators with an authenticated client certificate. It expires
old observations and shows native authorization separately from the
application's signed ledger lease. The tunnel observations come from the
supervisor's health probe, so they can be absent when no grant is eligible.
Two-node packet acceptance, interactive tunnel lifecycle, and Vault activation
of AA and strongSwan credentials are separate from HTTPS PKI support.
