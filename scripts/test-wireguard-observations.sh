#!/usr/bin/env bash
# Exercise WireGuard kernel observations in disposable network namespaces only.
set -euo pipefail
repo=$(cd "$(dirname "$0")/.." && pwd)
image=sha256:3792f1d4b72536f631ce972bd7b7a869eaa7ff924d828fa9b7e710f68f0688e9
test -f "$repo/target/classes/com/defenderlink/mesh/tunnel/WireGuardProbe.class"
probe=$(mktemp -d "$repo/target/wg-observation-probe.XXXXXX")
cat >"$probe/Probe.java" <<'JAVA'
import com.defenderlink.mesh.tunnel.WireGuardProbe;
import com.defenderlink.mesh.tunnel.TunnelManager;
import com.defenderlink.mesh.tunnel.TunnelManager.ActiveTunnel;
import com.defenderlink.mesh.tunnel.TunnelManager.TunnelRole;
import com.defenderlink.mesh.proxy.InterceptProxy;
import java.util.Map;
class Probe {
    public static void main(String[] args) throws Exception {
        if ("DISCONNECT".equals(args[1])) {
            disconnectFixture(args[0], args[2]);
            return;
        }
        var empty = WireGuardProbe.observe("wg-left", args[2]);
        if (!"UNAVAILABLE".equals(empty.status())) throw new AssertionError("accepted wrong interface identity");
        var observed = WireGuardProbe.observe("wg-left", args[0]);
        if (!args[1].equals(observed.status())) throw new AssertionError(observed);
        if ("HANDSHAKE_OBSERVED".equals(observed.status())
                && (observed.lastHandshake() == null || Long.parseLong(observed.receivedBytes()) <= 0
                    || Long.parseLong(observed.sentBytes()) <= 0
                    || !observed.endpoint().equals("127.0.0.1:45102")
                    || !observed.allowedIps().equals("10.88.0.2/32"))) throw new AssertionError(observed);
        System.out.println(observed.status() + " rx=" + observed.receivedBytes() + " tx=" + observed.sentBytes());
    }

    @SuppressWarnings("unchecked")
    private static void disconnectFixture(String localKey, String otherKey) throws Exception {
        var manager = new TunnelManager();
        var proxy = TunnelManager.class.getDeclaredField("interceptProxy");
        proxy.setAccessible(true);
        proxy.set(manager, new InterceptProxy());
        var registry = TunnelManager.class.getDeclaredField("tunnels");
        registry.setAccessible(true);
        var tunnels = (Map<String, ActiveTunnel>) registry.get(manager);
        tunnels.put("conn:fixture", new ActiveTunnel("fixture", "wg-left", "10.88.0.1/30",
                otherKey, 45101, "fixture-peer", TunnelRole.CONNECTOR, 45871));
        try {
            manager.disconnectOwnedTunnel("conn:fixture");
            throw new AssertionError("Disconnected an interface with a different public key");
        } catch (IllegalStateException expected) {
            if (!"HANDSHAKE_OBSERVED".equals(WireGuardProbe.observe("wg-left", localKey).status())) {
                throw new AssertionError("Fixture interface was altered by the rejected request");
            }
        }
        tunnels.put("conn:fixture", new ActiveTunnel("fixture", "wg-left", "10.88.0.1/30",
                localKey, 45101, "fixture-peer", TunnelRole.CONNECTOR, 45871));
        if (!manager.disconnectOwnedTunnel("conn:fixture") || !tunnels.isEmpty()) {
            throw new AssertionError("Tracked interface was not disconnected");
        }
        if (new ProcessBuilder("ip", "link", "show", "dev", "wg-left").start().waitFor() == 0) {
            throw new AssertionError("Disconnected interface remains in the kernel");
        }
        System.out.println("WireGuard fixture guarded disconnect passed");
    }
}
JAVA
javac --release 24 -cp "$repo/target/classes:$repo/target/quarkus-app/lib/main/*" -d "$probe" "$probe/Probe.java"
chmod 755 "$probe"
docker run --rm -i --network none --cap-drop ALL --cap-add NET_ADMIN --cap-add SYS_ADMIN \
  --security-opt no-new-privileges \
  --mount "type=bind,src=$repo/target/classes,dst=/lab/classes,readonly" \
  --mount "type=bind,src=$repo/target/quarkus-app/lib/main,dst=/lab/lib,readonly" \
  --mount "type=bind,src=$probe,dst=/lab/probe,readonly" "$image" bash -se <<'GUEST'
umask 077
test "$(ls /sys/class/net)" = lo
work=$(mktemp -d)
unshare --net sleep 90 & left=$!
unshare --net sleep 90 & right=$!
trap 'kill "$left" "$right" 2>/dev/null || true; wait "$left" "$right" 2>/dev/null || true' EXIT
for pid in "$left" "$right"; do
    for attempt in {1..20}; do
        if test "$(readlink /proc/"$pid"/ns/net)" != "$(readlink /proc/self/ns/net)"; then break; fi
        sleep .1
    done
    test -e /proc/"$pid"/ns/net
    test "$(readlink /proc/"$pid"/ns/net)" != "$(readlink /proc/self/ns/net)"
done
test "$(readlink /proc/"$left"/ns/net)" != "$(readlink /proc/"$right"/ns/net)"
wg genkey >"$work/left.key"
wg genkey >"$work/right.key"
left_key=$(wg pubkey <"$work/left.key")
right_key=$(wg pubkey <"$work/right.key")
ip link add wg-left type wireguard
ip link add wg-right type wireguard
wg set wg-left listen-port 45101 private-key "$work/left.key" peer "$right_key" allowed-ips 10.88.0.2/32 endpoint 127.0.0.1:45102
wg set wg-right listen-port 45102 private-key "$work/right.key" peer "$left_key" allowed-ips 10.88.0.1/32 endpoint 127.0.0.1:45101
ip link set wg-left netns "$left"
ip link set wg-right netns "$right"
nsenter -t "$left" -n ip address add 10.88.0.1/30 dev wg-left
nsenter -t "$right" -n ip address add 10.88.0.2/30 dev wg-right
nsenter -t "$left" -n ip link set wg-left up
nsenter -t "$right" -n ip link set wg-right up
nsenter -t "$left" -n java --class-path /lab/classes:/lab/probe Probe "$left_key" NO_HANDSHAKE "$right_key"
nsenter -t "$right" -n python3 -c '
import socket
with socket.socket() as listener:
    listener.settimeout(10)
    listener.bind(("10.88.0.2", 45871))
    listener.listen(1)
    with listener.accept()[0] as peer:
        payload = peer.recv(1024)
        peer.sendall(payload)
' & echo_pid=$!
nsenter -t "$left" -n python3 -c '
import secrets, socket, time
payload = secrets.token_bytes(32)
for _ in range(20):
    try:
        with socket.create_connection(("10.88.0.2", 45871), timeout=1) as conn:
            conn.sendall(payload)
            assert conn.recv(len(payload), socket.MSG_WAITALL) == payload
            break
    except OSError:
        time.sleep(.1)
else:
    raise SystemExit("WireGuard fixture TCP echo failed")
print("WireGuard fixture TCP echo passed")
'
wait "$echo_pid"
nsenter -t "$left" -n java --class-path /lab/classes:/lab/probe Probe "$left_key" HANDSHAKE_OBSERVED "$right_key"
nsenter -t "$left" -n java --class-path '/lab/classes:/lab/probe:/lab/lib/*' Probe "$left_key" DISCONNECT "$right_key"
GUEST
