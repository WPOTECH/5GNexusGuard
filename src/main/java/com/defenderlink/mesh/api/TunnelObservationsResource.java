package com.defenderlink.mesh.api;

import com.defenderlink.mesh.identity.NodeIdentity;
import com.defenderlink.mesh.ledger.store.LedgerStore;
import com.defenderlink.mesh.proxy.EgressProxy;
import com.defenderlink.mesh.tunnel.TunnelManager;
import com.defenderlink.mesh.tunnel.TunnelManager.ActiveTunnel;
import com.defenderlink.mesh.tunnel.WireGuardProbe;
import com.defenderlink.mesh.tunnel.nativeaccess.NativePolicyExporter;
import com.defenderlink.mesh.tunnel.nativeaccess.NativeRuntimeObservation;
import io.quarkus.security.credential.CertificateCredential;
import io.quarkus.security.identity.SecurityIdentity;
import jakarta.annotation.security.RolesAllowed;
import jakarta.inject.Inject;
import jakarta.ws.rs.Consumes;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.core.Context;
import jakarta.ws.rs.core.HttpHeaders;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.core.UriInfo;

import java.time.Instant;
import java.util.Map;

@Path("/api/security/tunnel-observations")
@Produces(MediaType.APPLICATION_JSON)
@RolesAllowed("mesh-admin")
public class TunnelObservationsResource {
    @Inject TunnelManager tunnels;
    @Inject NativePolicyExporter nativeExporter;
    @Inject NativeRuntimeObservation nativeRuntime;
    @Inject LedgerStore ledger;
    @Inject EgressProxy egress;
    @Inject NodeIdentity local;
    @Inject SecurityIdentity identity;
    @Context HttpHeaders headers;
    @Context UriInfo uri;

    @GET
    public Response list() {
        Response denied = requireAdministrator();
        if (denied != null) return denied;
        var rows = tunnels.getActiveTunnels().entrySet().stream().sorted(Map.Entry.comparingByKey())
                .map(entry -> inspect(entry.getKey(), entry.getValue())).toList();
        return Response.ok(rows).header("Cache-Control", "no-store").build();
    }

    @GET
    @Path("/native-exporter")
    public Response nativeExporterStatus() {
        Response denied = requireAdministrator();
        if (denied != null) return denied;
        return Response.ok(nativeExporter.status()).header("Cache-Control", "no-store").build();
    }

    @GET
    @Path("/native-runtime")
    public Response nativeRuntimeStatus() {
        Response denied = requireAdministrator();
        if (denied != null) return denied;
        return Response.ok(nativeRuntime.read()).header("Cache-Control", "no-store").build();
    }

    @POST
    @Path("/disconnect")
    @Consumes(MediaType.APPLICATION_JSON)
    public Response disconnect(DisconnectRequest request) {
        Response denied = requireAdministrator();
        if (denied != null) return denied;
        var origin = headers.getHeaderString("Origin");
        var base = uri.getBaseUri();
        if (!"1".equals(headers.getHeaderString("X-5GNexusGuard-Mesh"))
                || (origin != null && !origin.equalsIgnoreCase(base.getScheme() + "://" + base.getRawAuthority()))) {
            return Response.status(403).entity(Map.of("error", "Use the same-origin Tunnels dashboard.")).build();
        }
        if (request == null || request.id() == null || request.id().isBlank()) {
            return Response.status(400).entity(Map.of("error", "Select a tracked local tunnel.")).build();
        }
        try {
            if (tunnels.disconnectOwnedTunnel(request.id())) return Response.noContent().build();
            return Response.status(404).entity(Map.of("error", "The local tunnel is no longer tracked.")).build();
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            return Response.status(503).entity(Map.of("error", "The local disconnect operation was interrupted.")).build();
        } catch (Exception failed) {
            return Response.status(409).entity(Map.of("error", "Could not verify or remove the tracked WireGuard interface.")).build();
        }
    }

    private Response requireAdministrator() {
        if (identity.isAnonymous() || identity.getCredential(CertificateCredential.class) == null) {
            return Response.status(401).entity(Map.of("error", "Use a mesh administrator client certificate.")).build();
        }
        if (!identity.hasRole("mesh-admin")) return Response.status(403).build();
        return null;
    }

    private TunnelObservation inspect(String id, ActiveTunnel tunnel) {
        Instant now = Instant.now();
        boolean connector = tunnel.role == TunnelManager.TunnelRole.CONNECTOR;
        String consumer = connector ? local.getNodeId() : tunnel.peerNodeId;
        String owner = connector ? tunnel.peerNodeId : local.getNodeId();
        var service = ledger.getService(tunnel.serviceId).orElse(null);
        Instant expiry = service == null || service.policy() == null ? null : service.policy().expiresAt();
        String guard = connector ? "REMOTE_OWNER" :
                egress.guardObserved(tunnel.serviceId, tunnel.localIp.split("/")[0]) ? "OBSERVED" : "UNAVAILABLE";
        return new TunnelObservation(id, tunnel.serviceId, tunnel.peerNodeId, tunnel.ifName, tunnel.role.name(),
                tunnel.localIp, tunnel.peerTunnelIp(), tunnel.interceptLocalPort(), tunnel.state().name(),
                ledgerStatus(service, owner, consumer, now), expiry, guard,
                WireGuardProbe.observe(tunnel.ifName, tunnel.localPublicKey));
    }

    static String ledgerStatus(LedgerStore.ServiceRecord service, String owner, String consumer, Instant now) {
        if (service == null || !owner.equals(service.ownerNodeId())) return "UNKNOWN";
        if (!service.active()) return "REVOKED";
        if (service.policy() != null && service.policy().expiresAt() != null
                && !now.isBefore(service.policy().expiresAt())) return "EXPIRED";
        return service.allowedNodes().contains(consumer) ? "LISTED" : "NOT_LISTED";
    }

    public record TunnelObservation(String id, String serviceId, String peerNodeId, String interfaceName,
                                    String role, String localAddress, String peerAddress, int localPort,
                                    String configuredState, String ledgerAccess, Instant expiresAt, String kernelGuard,
                                    WireGuardProbe.Observation wireGuard) {}
    public record DisconnectRequest(String id) {}
}
