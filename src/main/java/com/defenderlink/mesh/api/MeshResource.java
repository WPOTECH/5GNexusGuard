package com.defenderlink.mesh.api;

import com.defenderlink.mesh.gossip.GossipService;
import com.defenderlink.mesh.identity.NodeIdentity;
import com.defenderlink.mesh.ledger.consensus.RaftConsensus;
import com.defenderlink.mesh.ledger.model.LedgerEntry;
import com.defenderlink.mesh.ledger.model.LedgerEntry.*;
import com.defenderlink.mesh.ledger.store.LedgerStore;
import com.defenderlink.mesh.ledger.store.LedgerStore.*;
import com.defenderlink.mesh.proxy.InterceptProxy;
import com.defenderlink.mesh.service.ServiceRegistry;
import com.defenderlink.mesh.tunnel.TunnelManager;
import com.defenderlink.mesh.tunnel.TunnelManager.ActiveTunnel;
import io.quarkus.security.credential.CertificateCredential;
import io.quarkus.security.identity.SecurityIdentity;
import jakarta.annotation.security.RolesAllowed;
import jakarta.inject.Inject;
import jakarta.ws.rs.*;
import jakarta.ws.rs.core.Context;
import jakarta.ws.rs.core.HttpHeaders;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.UriInfo;
import jakarta.ws.rs.core.Response;

import java.time.Instant;
import java.util.*;

@Path("/api")
@Produces(MediaType.APPLICATION_JSON)
@Consumes(MediaType.APPLICATION_JSON)
public class MeshResource {

    @Inject NodeIdentity identity;
    @Inject LedgerStore ledger;
    @Inject RaftConsensus raft;
    @Inject GossipService gossip;
    @Inject ServiceRegistry registry;
    @Inject TunnelManager tunnelManager;
    @Inject InterceptProxy interceptProxy;
    @Inject SecurityIdentity caller;
    @Context HttpHeaders headers;
    @Context UriInfo uri;


    // =========================================================================
    // Node Identity & Status
    // =========================================================================

    @GET @Path("/status")
    public Map<String, Object> status() {
        return Map.of(
                "nodeId", identity.getNodeId(),
                "shortId", identity.shortId(),
                "raftState", raft.getState().name(),
                "raftTerm", raft.getCurrentTerm(),
                "leader", raft.getCurrentLeader() != null
                        ? raft.getCurrentLeader().substring(0, 16) : "none",
                "chainHeight", ledger.getChainHeight(),
                "knownPeers", gossip.getKnownPeers().size(),
                "registeredNodes", ledger.getNodes().size(),
                "activeServices", ledger.getServices().stream()
                        .filter(ServiceRecord::active).count(),
                "activeTunnels", tunnelManager.getActiveTunnels().size()
        );
    }

    @GET @Path("/identity")
    public Map<String, String> getIdentity() {
        return Map.of(
                "nodeId", identity.getNodeId(),
                "publicKey", identity.getPublicKeyBase64()
        );
    }

    // =========================================================================
    // Node Registration
    // =========================================================================

    /** Register this node in the mesh ledger */
    @RolesAllowed("mesh-admin")
    @POST @Path("/node/register")
    public Response registerNode(RegisterRequest req) {
        var denied = requireMeshMutation();
        if (denied != null) return denied;
        if (req == null || req.endpoints() == null || req.endpoints().isEmpty() || req.endpoints().size() > 8
                || req.endpoints().stream().anyMatch(endpoint -> !TunnelManager.validEndpoint(endpoint))
                || (req.displayName() != null && req.displayName().length() > 80)) {
            return error(400, "Provide at least one WireGuard host:port endpoint and a display name of at most 80 characters.");
        }
        try {
            NodeRegister entry = new NodeRegister(
                    identity.getNodeId(), identity.getPublicKeyBase64(), List.copyOf(req.endpoints()),
                    List.of("tunnel"), req.displayName(), Instant.now(),
                    identity.sign((identity.getNodeId() + "register").getBytes(java.nio.charset.StandardCharsets.UTF_8))
            );
            raft.submitEntry(entry).join();
            return Response.accepted(Map.of("status", "submitted", "nodeId", identity.getNodeId())).build();
        } catch (java.util.concurrent.CompletionException failed) {
            return error(503, "The mesh leader is not available to submit registration.");
        }
    }

    /** Deregister this node from the mesh */
    @RolesAllowed("mesh-admin")
    @POST @Path("/node/deregister")
    public Response deregisterNode() {
        var denied = requireMeshMutation();
        if (denied != null) return denied;
        NodeDeregister entry = new NodeDeregister(
                identity.getNodeId(), "voluntary",
                Instant.now(),
                identity.sign((identity.getNodeId() + "deregister").getBytes())
        );
        try {
            raft.submitEntry(entry).join();
            return Response.accepted(Map.of("status", "submitted")).build();
        } catch (java.util.concurrent.CompletionException failed) {
            return error(503, "The mesh leader is unavailable.");
        }
    }

    // =========================================================================
    // Service Management
    // =========================================================================

    /** Expose a local service to specific peers */
    @RolesAllowed("mesh-admin")
    @POST @Path("/services/expose")
    public Response exposeService(ExposeRequest req) {
        var denied = requireMeshMutation();
        if (denied != null) return denied;
        try {
            if (req == null) return error(400, "Service configuration is required.");
            ServiceRecord svc = registry.exposeService(
                    req.serviceId(), req.protocol(), req.localBind(), req.allowedNodes(), req.leaseMinutes(), req.accessMode());
            return Response.accepted(Map.of("status", "submitted", "serviceId", svc.serviceId(),
                    "assignedPort", svc.assignedPort(), "expiresAt", svc.policy().expiresAt())).build();
        } catch (IllegalArgumentException invalid) {
            return error(400, invalid.getMessage());
        } catch (IllegalStateException | java.util.concurrent.CompletionException unavailable) {
            return error(503, "The signing node could not submit the service lease.");
        }
    }

    /** Submit a signed revocation for a service owned by this node. */
    @RolesAllowed("mesh-admin")
    @POST @Path("/services/{serviceId}/revoke")
    public Response revokeService(@PathParam("serviceId") String serviceId, RevokeRequest req) {
        var denied = requireMeshMutation();
        if (denied != null) return denied;
        try {
            registry.revokeService(serviceId, req == null ? null : req.reason());
            return Response.accepted(Map.of("status", "submitted")).build();
        } catch (IllegalArgumentException invalid) {
            return error(400, invalid.getMessage());
        } catch (java.util.concurrent.CompletionException unavailable) {
            return error(503, "The mesh leader is not available to submit revocation.");
        }
    }

    /** List all services in the mesh */
    @GET @Path("/services")
    public Collection<ServiceRecord> listServices() {
        return ledger.getServices();
    }

    /** List services accessible by this node */
    @GET @Path("/services/accessible")
    public List<ServiceRecord> accessibleServices() {
        return registry.getAccessibleServices();
    }

    /** List services exposed by this node */
    @GET @Path("/services/exposed")
    public List<ServiceRecord> exposedServices() {
        return registry.getExposedServices();
    }

    // =========================================================================
    // Tunnel Management
    // =========================================================================

    /** Connect to a remote service (creates tunnel + intercept proxy) */
    @RolesAllowed("mesh-admin")
    @POST @Path("/connect/{serviceId}")
    public Response connectToService(@PathParam("serviceId") String serviceId) {
        var denied = requireMeshMutation();
        if (denied != null) return denied;
        try {
            ActiveTunnel tunnel = tunnelManager.ensureTunnel(serviceId);
            // interceptProxy.startIntercept() is now called inside ensureTunnel()
            return Response.ok(Map.of(
                    "status",        tunnel.state().name(),
                    "serviceId",     serviceId,
                    "connectTo",     "127.0.0.1:" + tunnel.interceptLocalPort(),
                    "tunnelIf",      tunnel.ifName != null ? tunnel.ifName : "",
                    "peerTunnelIp",  tunnel.peerTunnelIp() != null ? tunnel.peerTunnelIp() : ""
            )).build();
        } catch (IllegalArgumentException unauthorized) {
            return error(403, unauthorized.getMessage());
        } catch (Exception unavailable) {
            return error(409, "The scoped STANDARD tunnel could not be established.");
        }
    }

    /** Disconnect from a service (destroys tunnel + stops proxy) */
    @RolesAllowed("mesh-admin")
    @POST @Path("/disconnect/{serviceId}")
    public Response disconnectService(@PathParam("serviceId") String serviceId) {
        var denied = requireMeshMutation();
        if (denied != null) return denied;
        interceptProxy.stopIntercept(serviceId);
        tunnelManager.destroyTunnel(serviceId);
        return Response.ok(Map.of("status", "disconnected", "serviceId", serviceId)).build();
    }

    /** List active tunnels */
    @GET @Path("/tunnels")
    public Map<String, ActiveTunnel> listTunnels() {
        return tunnelManager.getActiveTunnels();
    }

    // =========================================================================
    // Ledger & Mesh Queries
    // =========================================================================

    public record NodeWithStatus(
            String nodeId, String wireguardPubkey, java.util.List<String> endpoints,
            java.util.List<String> capabilities, String displayName,
            java.time.Instant registeredAt, boolean active, boolean online, boolean registered
    ) {}

    /** List all registered nodes */
    @GET @Path("/nodes")
    public java.util.List<NodeWithStatus> listNodes(@QueryParam("includeInactive") boolean includeInactive) {
        boolean includeHistory = includeInactive && caller.hasRole("mesh-admin")
                && caller.getCredential(CertificateCredential.class) != null;
        // Ledger-registered nodes
        java.util.Map<String, LedgerStore.NodeRecord> ledgerNodes = ledger.getNodes().stream()
                .filter(n -> includeHistory || n.active())
                .collect(java.util.stream.Collectors.toMap(n -> n.nodeId(), n -> n));

        // Gossip-discovered peers (may include unregistered nodes)
        java.util.Set<String> onlinePeers = gossip.getKnownPeers().stream()
                .map(p -> p.nodeId())
                .collect(java.util.stream.Collectors.toSet());

        // Always include self
        onlinePeers.add(identity.getNodeId());

        java.util.List<NodeWithStatus> result = new java.util.ArrayList<>();

        // Add all ledger-registered nodes with online status
        ledgerNodes.values().stream()
                .forEach(n -> result.add(new NodeWithStatus(
                        n.nodeId(), n.wireguardPubkey(), n.endpoints(),
                        n.capabilities(), n.displayName(), n.registeredAt(),
                        n.active(), onlinePeers.contains(n.nodeId()), true
                )));

        // Add gossip-discovered peers not yet in ledger
        gossip.getKnownPeers().stream()
                .filter(p -> !ledgerNodes.containsKey(p.nodeId()))
                .forEach(p -> result.add(new NodeWithStatus(
                        p.nodeId(), p.pubkey(),
                        java.util.List.of(p.address().getHostAddress() + ":" + p.port()),
                        java.util.List.of(), "Unknown",
                        java.time.Instant.ofEpochMilli(p.lastSeen()),
                        true, true, false  // active=true, online=true, registered=false
                )));

        // Add self if not already in ledger
        if (!ledgerNodes.containsKey(identity.getNodeId())) {
            result.add(new NodeWithStatus(
                    identity.getNodeId(), identity.getPublicKeyBase64(),
                    java.util.List.of(), java.util.List.of(), "This node",
                    java.time.Instant.now(), true, true, false
            ));
        }

        return result;
    }

    /** List known peers (gossip layer, may include unregistered) */
    @GET @Path("/peers")
    public Collection<GossipService.PeerInfo> listPeers() {
        return gossip.getKnownPeers();
    }

    /** Get ledger block by index */
    @GET @Path("/ledger/block/{index}")
    public Response getBlock(@PathParam("index") long index) {
        return ledger.getBlock(index)
                .map(b -> Response.ok(b).build())
                .orElse(Response.status(404).build());
    }

    /** Get chain info */
    @GET @Path("/ledger/info")
    public Map<String, Object> ledgerInfo() {
        return Map.of(
                "height", ledger.getChainHeight(),
                "lastBlockHash", ledger.getLastBlock() != null
                        ? ledger.getLastBlock().hash().substring(0, 32) : "genesis"
        );
    }

// =========================================================================
// Delete / Remove actions
// =========================================================================

    /** Force-deregister any node by ID (admin action) */
    @RolesAllowed("mesh-admin")
    @DELETE @Path("/nodes/{nodeId}")
    public Response removeNode(@PathParam("nodeId") String nodeId) {
        var denied = requireMeshMutation();
        if (denied != null) return denied;
        if (!identity.getNodeId().equals(nodeId)) return error(403, "Deregister a peer on the node that owns its identity.");
        return deregisterNode();
    }

    /** Delete/revoke a tunnel (connector side) */
    @RolesAllowed("mesh-admin")
    @DELETE @Path("/tunnels/{serviceId}")
    public Response deleteTunnel(@PathParam("serviceId") String serviceId) {
        return disconnectService(serviceId);
    }

    private Response requireMeshMutation() {
        if (caller.isAnonymous() || caller.getCredential(CertificateCredential.class) == null) {
            return error(401, "Use a mesh administrator client certificate.");
        }
        if (!caller.hasRole("mesh-admin")) return error(403, "The client certificate has no mesh administrator role.");
        var origin = headers.getHeaderString("Origin");
        var base = uri.getBaseUri();
        if (!"1".equals(headers.getHeaderString("X-5GNexusGuard-Mesh"))
                || (origin != null && !origin.equalsIgnoreCase(base.getScheme() + "://" + base.getRawAuthority()))) {
            return error(403, "Submit changes from the same-origin dashboard.");
        }
        return null;
    }

    private static Response error(int status, String message) {
        return Response.status(status).entity(Map.of("error", message)).build();
    }

    // =========================================================================
    // Request DTOs
    // =========================================================================

    public record RegisterRequest(List<String> endpoints, List<String> capabilities,
                                   String displayName) {}
    public record ExposeRequest(String serviceId, String protocol, String localBind,
                                 List<String> allowedNodes, Integer leaseMinutes, String accessMode) {}
    public record RevokeRequest(String reason) {}


}
