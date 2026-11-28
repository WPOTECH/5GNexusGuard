package com.defenderlink.mesh.api;

import com.defenderlink.mesh.identity.NodeIdentity;
import com.defenderlink.mesh.ledger.store.LedgerStore;
import com.defenderlink.mesh.ledger.store.LedgerStore.PeerContact;
import io.quarkus.security.credential.CertificateCredential;
import io.quarkus.security.identity.SecurityIdentity;
import jakarta.annotation.security.RolesAllowed;
import jakarta.inject.Inject;
import jakarta.ws.rs.*;
import jakarta.ws.rs.core.*;
import org.bouncycastle.math.ec.rfc8032.Ed25519;
import org.jboss.logging.Logger;

import java.time.Instant;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Map;

@Path("/api/security/peer-contacts")
@RolesAllowed("mesh-admin")
@Consumes(MediaType.APPLICATION_JSON)
@Produces(MediaType.APPLICATION_JSON)
public class PeerContactsResource {
    private static final Logger LOG = Logger.getLogger(PeerContactsResource.class);
    @Inject LedgerStore ledger;
    @Inject NodeIdentity local;
    @Inject SecurityIdentity identity;
    @Context HttpHeaders headers;
    @Context UriInfo uri;

    @GET
    public Response list() {
        return run(false, () -> response(200, ledger.getPeerContacts()));
    }

    @POST
    public Response add(ContactInput input) {
        return run(true, () -> {
            if (input == null || !validIdentity(input.nodeId(), input.publicKey()) || input.nodeId().equals(local.getNodeId())) {
                return error(400, "Provide another node's Ed25519 identity from its Security dashboard.");
            }
            String label = input.label() == null ? "" : input.label().strip();
            if (label.length() > 80 || label.codePoints().anyMatch(Character::isISOControl)) {
                return error(400, "Use a label of at most 80 printable characters.");
            }
            var record = new PeerContact(input.nodeId(), input.publicKey(), label, Instant.now());
            if (!ledger.addPeerContact(record)) {
                return error(409, "That identity is already saved or the 128-contact limit has been reached.");
            }
            LOG.infof("Saved local peer contact %.12s", record.nodeId());
            return response(201, record);
        });
    }

    @DELETE
    @Path("/{nodeId}")
    public Response remove(@PathParam("nodeId") String nodeId) {
        return run(true, () -> {
            if (!ledger.removePeerContact(nodeId)) return error(404, "Saved contact not found.");
            LOG.infof("Removed local peer contact %.12s", nodeId);
            return response(200, Map.of("status", "removed"));
        });
    }

    static boolean validIdentity(String id, String publicKey) {
        if (id == null || !id.matches("[0-9a-f]{64}") || publicKey == null || publicKey.length() != 44) return false;
        try {
            byte[] key = Base64.getDecoder().decode(publicKey);
            return key.length == 32 && Base64.getEncoder().encodeToString(key).equals(publicKey)
                    && HexFormat.of().formatHex(key).equals(id) && Ed25519.validatePublicKeyFull(key, 0);
        } catch (IllegalArgumentException invalid) {
            return false;
        }
    }

    private Response run(boolean write, Work action) {
        if (identity.isAnonymous() || identity.getCredential(CertificateCredential.class) == null) {
            return error(401, "Use a mesh administrator client certificate.");
        }
        if (!identity.hasRole("mesh-admin")) return error(403, "The client certificate has no mesh administrator role.");
        if (write) {
            var origin = headers.getHeaderString("Origin");
            var base = uri.getBaseUri();
            if (!"1".equals(headers.getHeaderString("X-5GNexusGuard-Mesh"))
                    || (origin != null && !origin.equalsIgnoreCase(base.getScheme() + "://" + base.getRawAuthority()))) {
                return error(403, "Use the same-origin Peers dashboard to change contacts.");
            }
        }
        try {
            return action.run();
        } catch (Exception failed) {
            return error(500, "Local peer contact storage is unavailable.");
        }
    }

    private static Response error(int code, String text) {
        return response(code, Map.of("error", text));
    }

    private static Response response(int code, Object data) {
        return Response.status(code).header("Cache-Control", "no-store").entity(data).build();
    }

    @FunctionalInterface private interface Work { Response run() throws Exception; }
    public record ContactInput(String nodeId, String publicKey, String label) {}
}
