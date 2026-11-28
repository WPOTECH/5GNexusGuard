package com.defenderlink.mesh.api;

import jakarta.ws.rs.GET;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import org.eclipse.microprofile.config.inject.ConfigProperty;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;

@Path("/api/security/certificates")
@Produces(MediaType.APPLICATION_JSON)
public class CertificateResource {
    private static final int MAX_CERTIFICATE_BYTES = 64 * 1024;
    private static final Duration RENEWAL_WINDOW = Duration.ofDays(30);

    @ConfigProperty(name = "mesh.security.certificate-files")
    Optional<List<String>> certificateFiles;

    @GET
    public Response list() {
        Instant now = Instant.now();
        var certificates = certificateFiles.orElseGet(List::of).stream()
                .map(entry -> inspect(entry, now))
                .toList();
        return Response.ok(certificates).header("Cache-Control", "no-store").build();
    }

    static CertificateStatus inspect(String entry, Instant now) {
        int separator = entry.indexOf('=');
        String label = separator < 0 ? "" : entry.substring(0, separator).strip();
        if (!label.matches("[A-Za-z0-9][A-Za-z0-9 _.-]{0,63}")) {
            return unavailable("Invalid certificate configuration");
        }
        try {
            var path = java.nio.file.Path.of(entry.substring(separator + 1).strip());
            if (!path.isAbsolute() || !Files.isRegularFile(path)) {
                return unavailable(label);
            }
            try (var input = Files.newInputStream(path)) {
                byte[] data = input.readNBytes(MAX_CERTIFICATE_BYTES + 1);
                if (data.length > MAX_CERTIFICATE_BYTES) {
                    return unavailable(label);
                }
                var certificate = (X509Certificate) CertificateFactory.getInstance("X.509")
                        .generateCertificate(new ByteArrayInputStream(data));
                Instant starts = certificate.getNotBefore().toInstant();
                Instant expires = certificate.getNotAfter().toInstant();
                String state = "VALID";
                if (now.isBefore(starts)) {
                    state = "NOT_YET_VALID";
                } else if (!now.isBefore(expires)) {
                    state = "EXPIRED";
                } else if (!expires.isAfter(now.plus(RENEWAL_WINDOW))) {
                    state = "RENEWAL_DUE";
                }
                return new CertificateStatus(label, state, starts, expires);
            }
        } catch (IOException | CertificateException | InvalidPathException e) {
            return unavailable(label);
        }
    }

    private static CertificateStatus unavailable(String label) {
        return new CertificateStatus(label, "UNAVAILABLE", null, null);
    }

    public record CertificateStatus(String label, String state, Instant notBefore, Instant notAfter) {}
}
