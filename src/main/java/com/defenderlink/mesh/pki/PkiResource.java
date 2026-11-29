package com.defenderlink.mesh.pki;

import io.quarkus.security.credential.CertificateCredential;
import io.quarkus.security.identity.SecurityIdentity;
import jakarta.annotation.security.RolesAllowed;
import jakarta.inject.Inject;
import jakarta.ws.rs.*;
import jakarta.ws.rs.core.Context;
import jakarta.ws.rs.core.HttpHeaders;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.core.UriInfo;

import java.net.URI;
import java.util.Map;

@Path("/api/security/pki")
@Produces(MediaType.APPLICATION_JSON)
@Consumes(MediaType.APPLICATION_JSON)
@RolesAllowed("pki-admin")
public class PkiResource {
    @Inject PkiService pki;
    @Inject NativePkiIssuer nativeIssuer;
    @Inject SecurityIdentity identity;
    @Context HttpHeaders headers;
    @Context UriInfo uri;

    @GET public Response view() { return run(pki::view); }
    @PUT @Path("/ca") public Response configure(PkiStore.Config request) { return mutate(() -> pki.configure(request)); }
    @POST @Path("/check") public Response check() { return mutate(pki::check); }
    @POST @Path("/enroll") public Response enroll() { return mutate(() -> pki.enroll(false)); }
    @POST @Path("/renew") public Response renew() { return mutate(() -> pki.enroll(true)); }
    @POST @Path("/csr") public Response csr() { return mutate(pki::createRequest); }
    @POST @Path("/import") public Response importChain(ImportRequest request) {
        return mutate(() -> pki.importChain(request == null ? null : request.chain()));
    }
    @POST @Path("/revoke") public Response revoke(RevocationRequest request) {
        return mutate(() -> {
            if (request == null || request.reason() == null) throw new PkiService.Rejected("Provide a revocation reason.");
            return pki.revoke(request.fingerprint(), request.reason());
        });
    }
    @POST @Path("/verify") public Response verify() { return mutate(pki::verifyStatus); }

    @POST @Path("/native/{profile}/issue")
    public Response issueNative(@PathParam("profile") String profile, NativeRequest request) {
        return mutate(() -> nativeIssuer.issue(profile, request == null ? null : request.csr()));
    }

    private Response mutate(Work work) {
        var origin = headers.getHeaderString("Origin");
        URI base = uri.getBaseUri();
        String localOrigin = base.getScheme() + "://" + base.getRawAuthority();
        if (!"1".equals(headers.getHeaderString("X-5GNexusGuard-PKI"))
                || (origin != null && !localOrigin.equalsIgnoreCase(origin))) {
            return response(403, Map.of("error", "Use the same-origin Security dashboard for PKI operations."));
        }
        return run(work);
    }

    private Response run(Work work) {
        if (identity.isAnonymous() || identity.getCredential(CertificateCredential.class) == null) {
            return response(401, Map.of("error", "An administrator client certificate is required."));
        }
        if (!identity.hasRole("pki-admin")) {
            return response(403, Map.of("error", "The client certificate has no PKI administrator role."));
        }
        if (!pki.available()) return response(404, Map.of("error", "Managed HTTPS PKI is not configured on this node."));
        try {
            return response(200, work.run());
        } catch (PkiService.Rejected error) {
            return response(400, Map.of("error", error.getMessage()));
        } catch (java.security.cert.CertificateException error) {
            return response(400, Map.of("error", "Provide valid PEM CA certificates."));
        } catch (Exception error) {
            return response(500, Map.of("error", "Unable to access managed PKI state. Check the local PKI configuration and directory permissions."));
        }
    }

    private Response response(int status, Object body) {
        return Response.status(status).entity(body).header("Cache-Control", "no-store").build();
    }

    @FunctionalInterface interface Work { Object run() throws Exception; }
    public record NativeRequest(String csr) {}
    public record ImportRequest(String chain) {}
    public record RevocationRequest(String fingerprint, String reason) {}
}
