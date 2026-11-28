package com.defenderlink.mesh.tunnel;

import com.defenderlink.mesh.identity.NodeIdentity;
import com.defenderlink.mesh.ledger.store.LedgerStore;
import com.defenderlink.mesh.ledger.model.ServiceLease;
import com.defenderlink.mesh.ledger.store.LedgerStore.ServiceRecord;
import com.defenderlink.mesh.proxy.EgressProxy;
import com.defenderlink.mesh.proxy.InterceptProxy;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import org.eclipse.microprofile.config.inject.ConfigProperty;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.HexFormat;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import io.quarkus.runtime.ShutdownEvent;
import jakarta.enterprise.event.Observes;
import java.time.Instant;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

/** Owns the interfaces and proxies created for each negotiated STANDARD service. */
@ApplicationScoped
public class TunnelManager {

    private static final Logger log = LoggerFactory.getLogger(TunnelManager.class);

    @ConfigProperty(name = "mesh.tunnel.interface-prefix", defaultValue = "dl")
    String ifPrefix;

    @ConfigProperty(name = "mesh.tunnel.subnet-prefix", defaultValue = "10.200")
    String subnetPrefix;

    @ConfigProperty(name = "mesh.tunnel.listen-port-start", defaultValue = "51820")
    int listenPortStart;

    @ConfigProperty(name = "mesh.tunnel.mtu", defaultValue = "1420")
    int mtu;

    @ConfigProperty(name = "mesh.tunnel.keepalive", defaultValue = "25")
    int keepalive;

    @Inject
    NodeIdentity identity;

    @Inject
    LedgerStore ledger;

    @Inject
    EgressProxy egressProxy;

    @Inject
    InterceptProxy interceptProxy;

    @Inject
    com.fasterxml.jackson.databind.ObjectMapper objectMapper;

    @ConfigProperty(name = "mesh.node.public-endpoint", defaultValue = "127.0.0.1:51820")
    String publicEndpoint;

    private final Map<String, ActiveTunnel> tunnels = new ConcurrentHashMap<>();
    private final AtomicInteger subnetCounter = new AtomicInteger(1);
    private final AtomicInteger portCounter = new AtomicInteger(0);

    private final Object connectorLock = new Object();
    private final java.net.http.HttpClient httpClient = java.net.http.HttpClient.newBuilder()
            .connectTimeout(java.time.Duration.ofSeconds(5)).build();

    public ActiveTunnel ensureTunnel(String serviceId) throws Exception {
        synchronized (connectorLock) {
            var service = ledger.getService(serviceId).orElse(null);
            String self = identity.getNodeId();
            if (service == null || self.equals(service.ownerNodeId())
                    || !ServiceLease.permits(service, service.ownerNodeId(), self, Instant.now())
                    || ledger.getNode(self).filter(LedgerStore.NodeRecord::active).isEmpty()) {
                throw new IllegalArgumentException("No current service lease authorizes this registered node.");
            }
            String key = "conn:" + serviceId;
            var existing = tunnels.get(key);
            if (existing != null && service.equals(existing.lease)
                    && WireGuardProbe.matchesInterface(existing.ifName, existing.localPublicKey)) return existing;
            if (existing != null) disconnectOwnedTunnel(key);
            var owner = ledger.getNode(service.ownerNodeId()).filter(LedgerStore.NodeRecord::active)
                    .orElseThrow(() -> new IllegalArgumentException("Service owner is not registered."));
            if (owner.endpoints().isEmpty() || !validEndpoint(owner.endpoints().getFirst())) {
                throw new IllegalArgumentException("Service owner has no valid registered endpoint.");
            }

            String[] keys = generateWgKeyPair();
            int subnet = subnetCounter.getAndIncrement();
            if (subnet > 255) throw new IllegalStateException("Local STANDARD subnet capacity exhausted.");
            String local = subnetPrefix + "." + subnet + ".1/30";
            if (!validInitiatorAddress(local)) throw new IllegalArgumentException("Invalid STANDARD subnet configuration.");
            int listen = nextPort();
            String nonce = UUID.randomUUID().toString();
            String now = Instant.now().toString();
            String endpoint = localEndpoint(listen);
            String version = service.exposedAt().toString();
            var draft = new TunnelNegotiationResource.NegotiateRequest(serviceId, self, keys[1], local, endpoint,
                    owner.nodeId(), version, nonce, now, null);
            var request = new TunnelNegotiationResource.NegotiateRequest(serviceId, self, keys[1], local, endpoint,
                    owner.nodeId(), version, nonce, now, TunnelNegotiationResource.sign(identity, draft.signable()));
            var response = negotiate(owner.endpoints().getFirst().split(":")[0], request);
            if (!wgKey(response.ownerWgPubkey()) || !ownerAddress(local).equals(response.ownerTunnelIp())
                    || !validEndpoint(response.ownerEndpoint()) || response.egressPort() != service.assignedPort()
                    || Integer.parseInt(response.ownerEndpoint().split(":")[1]) != response.listenPort()
                    || !TunnelNegotiationResource.verify(owner.nodeId(), response.signable(request), response.signature())) {
                throw new IllegalStateException("The owner response failed signature or tunnel scope verification.");
            }
            return installConnector(key, service, keys, local, listen, response);
        }
    }

    private synchronized ActiveTunnel installConnector(String key, ServiceRecord service, String[] keys, String local,
                                      int listen, TunnelNegotiationResource.NegotiateResponse response) throws Exception {
        if (!service.equals(ledger.getService(service.serviceId()).orElse(null))
                || !ServiceLease.permits(service, service.ownerNodeId(), identity.getNodeId(), Instant.now())) {
            throw new IllegalStateException("The service lease changed during activation.");
        }
        String iface = interfaceName("c", key);
        String peerAddress = response.ownerTunnelIp().split("/")[0];
        configureInterface(iface, local, keys[0], listen, response.ownerWgPubkey(), response.ownerEndpoint(), peerAddress);
        boolean installed = false;
        try {
            int intercept = interceptProxy.startIntercept(service.serviceId(), peerAddress, service.assignedPort());
            var tunnel = new ActiveTunnel(service.serviceId(), iface, local, keys[1], listen, service.ownerNodeId(),
                    TunnelRole.CONNECTOR, service.assignedPort());
            tunnel.setPeerTunnelIp(peerAddress);
            tunnel.setInterceptLocalPort(intercept);
            tunnel.lease = service;
            tunnels.put(key, tunnel);
            installed = true;
            return tunnel;
        } finally {
            if (!installed) deleteCreatedInterface(iface);
        }
    }

    synchronized ReciprocatedTunnel createOwnerSideTunnel(ServiceRecord service, String peerId, String peerKey,
                                                          String initiatorIp, String endpoint) throws Exception {
        if (!ServiceLease.permits(service, identity.getNodeId(), peerId, Instant.now())
                || !service.equals(ledger.getService(service.serviceId()).orElse(null))) {
            throw new IllegalStateException("Service authorization changed.");
        }
        String key = "owner:" + service.serviceId() + ":" + peerId;
        var existing = tunnels.get(key);
        if (existing != null) {
            if (service.equals(existing.lease) && peerKey.equals(existing.peerWgKey)
                    && ownerAddress(initiatorIp).equals(existing.localIp) && endpoint.equals(existing.peerEndpoint)
                    && egressProxy.hasEgress(service.serviceId(), existing.localIp.split("/")[0])
                    && WireGuardProbe.matchesInterface(existing.ifName, existing.localPublicKey)) {
                return reciprocate(existing);
            }
            disconnectOwnedTunnel(key);
        }
        String address = ownerAddress(initiatorIp);
        String local = address.split("/")[0];
        if (tunnels.values().stream().anyMatch(tunnel -> tunnel.localIp.equals(address))) {
            throw new IllegalArgumentException("STANDARD tunnel address is already allocated.");
        }
        String peer = initiatorIp.split("/")[0];
        String[] keys = generateWgKeyPair();
        String iface = interfaceName("o", key);
        int listen = nextPort();
        configureInterface(iface, address, keys[0], listen, peerKey, endpoint, peer);
        boolean installed = false;
        try {
            egressProxy.startEgressOnInterface(iface, local, peer, peerId, service);
            var tunnel = new ActiveTunnel(service.serviceId(), iface, address, keys[1], listen, peerId, TunnelRole.OWNER,
                    service.assignedPort());
            tunnel.setPeerTunnelIp(peer);
            tunnel.lease = service;
            tunnel.peerWgKey = peerKey;
            tunnel.peerEndpoint = endpoint;
            tunnels.put(key, tunnel);
            installed = true;
            return reciprocate(tunnel);
        } finally {
            if (!installed) deleteCreatedInterface(iface);
        }
    }

    private static ReciprocatedTunnel reciprocate(ActiveTunnel tunnel) {
        return new ReciprocatedTunnel(tunnel.ifName, tunnel.localPublicKey, tunnel.localIp, tunnel.listenPort,
                tunnel.egressPort());
    }

    public Optional<ActiveTunnel> getActiveTunnel(String serviceId) {
        return Optional.ofNullable(tunnels.get("conn:" + serviceId)).filter(ActiveTunnel::isUp);
    }

    public void destroyTunnel(String serviceId) {
        String id = serviceId.startsWith("conn:") ? serviceId : "conn:" + serviceId;
        try {
            disconnectOwnedTunnel(id);
        } catch (Exception failed) {
            log.warn("Could not disconnect the tracked STANDARD connector.");
        }
    }

    void onStop(@Observes ShutdownEvent ignored) {
        for (String key : tunnels.keySet()) {
            try { disconnectOwnedTunnel(key); }
            catch (Exception failed) { log.warn("Could not clean up a tracked STANDARD tunnel."); }
        }
    }

    private int nextPort() {
        int port = listenPortStart + portCounter.getAndIncrement();
        if (!ServiceLease.port(port)) throw new IllegalStateException("Local WireGuard port capacity exhausted.");
        return port;
    }

    String localEndpoint(int port) {
        if (!validEndpoint(publicEndpoint)) throw new IllegalArgumentException("Invalid local WireGuard endpoint.");
        return publicEndpoint.split(":")[0] + ":" + port;
    }

    public static boolean validEndpoint(String endpoint) {
        if (endpoint == null || !endpoint.matches("[A-Za-z0-9][A-Za-z0-9.-]{0,252}:[1-9][0-9]{0,4}")) return false;
        return ServiceLease.port(Integer.parseInt(endpoint.split(":")[1]));
    }

    static boolean wgKey(String key) {
        return key != null && key.matches("[A-Za-z0-9+/]{43}=") && Base64.getDecoder().decode(key).length == 32;
    }

    boolean validInitiatorAddress(String cidr) {
        if (cidr == null || subnetPrefix == null || !subnetPrefix.matches("10\\.[0-9]{1,3}")) return false;
        if (Integer.parseInt(subnetPrefix.substring(3)) > 255) return false;
        if (!cidr.matches(java.util.regex.Pattern.quote(subnetPrefix) + "\\.(0|[1-9][0-9]{0,2})\\.1/30")) return false;
        return Integer.parseInt(cidr.split("\\.")[2]) <= 255;
    }

    private static String ownerAddress(String connector) {
        return connector.substring(0, connector.length() - 4) + "2/30";
    }

    private String interfaceName(String role, String key) throws Exception {
        if (ifPrefix == null || !ifPrefix.matches("[a-zA-Z][a-zA-Z0-9]{0,3}")) {
            throw new IllegalArgumentException("Invalid owned WireGuard interface prefix.");
        }
        return ifPrefix + role + HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                .digest(key.getBytes(StandardCharsets.UTF_8))).substring(0, 10);
    }

    private TunnelNegotiationResource.NegotiateResponse negotiate(String host,
            TunnelNegotiationResource.NegotiateRequest request) throws Exception {
        var outgoing = java.net.http.HttpRequest.newBuilder()
                .uri(java.net.URI.create("http://" + host + ":8443/internal/tunnel/negotiate"))
                .header("Content-Type", "application/json")
                .timeout(java.time.Duration.ofSeconds(10))
                .POST(java.net.http.HttpRequest.BodyPublishers.ofString(objectMapper.writeValueAsString(request))).build();
        var response = httpClient.send(outgoing, java.net.http.HttpResponse.BodyHandlers.ofString());
        if (response.statusCode() != 200) throw new IllegalStateException("Service owner denied or could not activate the tunnel.");
        return objectMapper.readValue(response.body(), TunnelNegotiationResource.NegotiateResponse.class);
    }

    /** Get all active tunnels */
    public Map<String, ActiveTunnel> getActiveTunnels() {
        return Map.copyOf(tunnels);
    }

    /** Disconnect an exact local tunnel without changing its signed service policy. */
    public synchronized boolean disconnectOwnedTunnel(String id) throws Exception {
        ActiveTunnel tunnel = tunnels.get(id);
        if (tunnel == null) return false;
        if (!WireGuardProbe.matchesInterface(tunnel.ifName, tunnel.localPublicKey)) {
            throw new IllegalStateException("WireGuard interface no longer matches the tracked local key.");
        }
        exec("ip", "link", "delete", "dev", tunnel.ifName);
        tunnels.remove(id, tunnel);
        if (tunnel.role == TunnelRole.CONNECTOR) {
            interceptProxy.stopIntercept(tunnel.serviceId);
        } else {
            egressProxy.stopEgressOnInterface(tunnel.serviceId, tunnel.localIp.split("/")[0]);
        }
        log.info("Disconnected tracked WireGuard interface {}", tunnel.ifName);
        return true;
    }

    private void configureInterface(String iface, String local, String privateKey, int listen, String peerKey,
                                    String endpoint, String peerAddress) throws Exception {
        var permissions = PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------"));
        var config = Files.createTempFile("nexus-wireguard-", ".conf", permissions);
        boolean created = false;
        boolean configured = false;
        try {
            Files.writeString(config, """
                    [Interface]
                    PrivateKey = %s
                    ListenPort = %d

                    [Peer]
                    PublicKey = %s
                    Endpoint = %s
                    AllowedIPs = %s/32
                    PersistentKeepalive = %d
                    """.formatted(privateKey, listen, peerKey, endpoint, peerAddress, keepalive));
            exec("ip", "link", "add", "dev", iface, "type", "wireguard");
            created = true;
            exec("wg", "setconf", iface, config.toString());
            exec("ip", "addr", "add", local, "dev", iface);
            exec("ip", "link", "set", "mtu", String.valueOf(mtu), "dev", iface);
            exec("ip", "link", "set", "up", "dev", iface);
            configured = true;
        } finally {
            try {
                Files.deleteIfExists(config);
            } finally {
                if (created && !configured) deleteCreatedInterface(iface);
            }
        }
    }

    private void deleteCreatedInterface(String iface) {
        try { exec("ip", "link", "delete", "dev", iface); }
        catch (Exception failed) { log.warn("Could not roll back an owned STANDARD interface."); }
    }

    private String[] generateWgKeyPair() throws Exception {
        String privateKey = command(null, "wg", "genkey");
        String publicKey = command(privateKey + "\n", "wg", "pubkey");
        if (!wgKey(privateKey) || !wgKey(publicKey)) throw new IOException("WireGuard key generation failed.");
        return new String[] { privateKey, publicKey };
    }

    private void exec(String... command) throws Exception { command(null, command); }

    private static String command(String input, String... command) throws Exception {
        var process = new ProcessBuilder(command).redirectError(ProcessBuilder.Redirect.DISCARD).start();
        try {
            try (var stream = process.getOutputStream()) {
                if (input != null) stream.write(input.getBytes(StandardCharsets.US_ASCII));
            }
            if (!process.waitFor(5, TimeUnit.SECONDS) || process.exitValue() != 0) {
                throw new IOException("Could not apply the scoped WireGuard configuration.");
            }
            try (var stream = process.getInputStream()) {
                return new String(stream.readNBytes(1024), StandardCharsets.US_ASCII).strip();
            }
        } finally {
            if (process.isAlive()) process.destroyForcibly();
        }
    }

    public enum TunnelState { ACTIVE, PAUSED, FAILED }
    public enum TunnelRole  { CONNECTOR, OWNER }

    public record ReciprocatedTunnel(
            String ifName,
            String wgPubkey,
            String tunnelIp,
            int    listenPort,
            int    egressPort
    ) {}

    @com.fasterxml.jackson.annotation.JsonAutoDetect(fieldVisibility = com.fasterxml.jackson.annotation.JsonAutoDetect.Visibility.ANY)
    public static class ActiveTunnel {
        public final String     serviceId;
        public final String     ifName;
        public final String     localIp;          // this node's /30 tunnel IP
        public final String     localPublicKey;
        public final int        listenPort;
        public final String     peerNodeId;
        public final TunnelRole role;

        // Set after negotiate response / after intercept proxy starts
        private String  peerTunnelIp       = "";
        private int     egressPort         = 0;
        private int     interceptLocalPort = 0;
        private TunnelState state          = TunnelState.ACTIVE;
        private String  error              = null;
        private ServiceRecord lease;
        private String peerWgKey;
        private String peerEndpoint;

        public ActiveTunnel(String serviceId, String ifName, String localIp,
                            String localPublicKey, int listenPort,
                            String peerNodeId, TunnelRole role, int egressPort) {
            this.serviceId      = serviceId;
            this.ifName         = ifName;
            this.localIp        = localIp;
            this.localPublicKey = localPublicKey;
            this.listenPort     = listenPort;
            this.peerNodeId     = peerNodeId;
            this.role           = role;
            this.egressPort     = egressPort;
        }

        public String      peerTunnelIp()                     { return peerTunnelIp; }
        public void        setPeerTunnelIp(String ip)         { this.peerTunnelIp = ip; }
        public int         egressPort()                       { return egressPort; }
        public int         interceptLocalPort()               { return interceptLocalPort; }
        public void        setInterceptLocalPort(int p)       { this.interceptLocalPort = p; }
        public TunnelState state()                            { return state; }
        public void        setState(TunnelState s)            { this.state = s; }
        public String      error()                            { return error; }
        public void        setError(String e)                 { this.error = e; }
        public boolean     isUp()  { return state == TunnelState.ACTIVE; }
    }
}
