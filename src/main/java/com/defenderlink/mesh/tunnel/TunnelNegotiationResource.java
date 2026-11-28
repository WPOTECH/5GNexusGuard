package com.defenderlink.mesh.tunnel;

import com.defenderlink.mesh.identity.NodeIdentity;
import com.defenderlink.mesh.ledger.model.ServiceLease;
import com.defenderlink.mesh.ledger.store.LedgerStore;
import jakarta.inject.Inject;
import jakarta.ws.rs.*;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import java.time.Instant;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Map;

@Path("/internal/tunnel/negotiate")
@Produces(MediaType.APPLICATION_JSON)
@Consumes(MediaType.APPLICATION_JSON)
public class TunnelNegotiationResource {
    @Inject TunnelManager tunnels;
    @Inject NodeIdentity identity;
    @Inject LedgerStore ledger;

    public record NegotiateRequest(String serviceId, String initiatorNodeId,
                                   String initiatorWgPubkey, String initiatorTunnelIp, String initiatorEndpoint,
                                   String ownerNodeId, String leaseVersion, String nonce, String createdAt,
                                   String signature) {
        byte[] signable() {
            return ServiceLease.fields("5gnexusguard/wireguard/request/v1", serviceId, initiatorNodeId, initiatorWgPubkey,
                    initiatorTunnelIp, initiatorEndpoint, ownerNodeId, leaseVersion, nonce, createdAt);
        }
    }

    public record NegotiateResponse(String ownerWgPubkey, String ownerTunnelIp, String ownerEndpoint, int listenPort,
                                    int egressPort, String signature) {
        byte[] signable(NegotiateRequest request) {
            return ServiceLease.fields("5gnexusguard/wireguard/response/v1", request.signable(), ownerWgPubkey,
                    ownerTunnelIp, ownerEndpoint, listenPort, egressPort);
        }
    }

    @POST
    public Response negotiate(NegotiateRequest request) {
        Instant now = Instant.now();
        if (request == null || !ServiceLease.serviceId(request.serviceId()) || !ServiceLease.nodeId(request.initiatorNodeId())
                || !identity.getNodeId().equals(request.ownerNodeId()) || request.ownerNodeId().equals(request.initiatorNodeId())
                || !TunnelManager.wgKey(request.initiatorWgPubkey()) || !TunnelManager.validEndpoint(request.initiatorEndpoint())
                || !tunnels.validInitiatorAddress(request.initiatorTunnelIp())
                || request.nonce() == null || !request.nonce().matches("[0-9a-f-]{36}")
                || !fresh(request.createdAt(), now) || !verify(request.initiatorNodeId(), request.signable(), request.signature())) {
            return error(403, "Negotiation signature or endpoint scope is invalid.");
        }
        String peer = request.initiatorNodeId();
        var svc = ledger.getService(request.serviceId()).orElse(null);
        if (!ServiceLease.permits(svc, identity.getNodeId(), peer, now)
                || !svc.exposedAt().toString().equals(request.leaseVersion())
                || ledger.getNode(peer).filter(LedgerStore.NodeRecord::active).isEmpty()) {
            return error(403, "No current service lease authorizes this registered peer.");
        }
        try {
            var owner = tunnels.createOwnerSideTunnel(svc, peer, request.initiatorWgPubkey(),
                    request.initiatorTunnelIp(), request.initiatorEndpoint());
            var result = new NegotiateResponse(owner.wgPubkey(), owner.tunnelIp(),
                    tunnels.localEndpoint(owner.listenPort()), owner.listenPort(), owner.egressPort(), null);
            return Response.ok(new NegotiateResponse(result.ownerWgPubkey(), result.ownerTunnelIp(), result.ownerEndpoint(),
                    result.listenPort(), result.egressPort(), sign(identity, result.signable(request)))).build();
        } catch (Exception failed) {
            return error(409, "Could not activate the scoped WireGuard listener.");
        }
    }

    static String sign(NodeIdentity identity, byte[] message) {
        return Base64.getEncoder().encodeToString(identity.sign(message));
    }

    static boolean verify(String node, byte[] message, String signature) {
        try {
            return signature != null && signature.length() == 88
                    && NodeIdentity.verify(message, Base64.getDecoder().decode(signature), HexFormat.of().parseHex(node));
        } catch (IllegalArgumentException invalid) {
            return false;
        }
    }

    private static boolean fresh(String text, Instant now) {
        try {
            if (text == null || text.length() > 40) return false;
            var issued = Instant.parse(text);
            return !issued.isBefore(now.minusSeconds(30)) && !issued.isAfter(now.plusSeconds(5));
        } catch (java.time.format.DateTimeParseException invalid) {
            return false;
        }
    }

    private static Response error(int status, String text) {
        return Response.status(status).entity(Map.of("error", text)).build();
    }
}
