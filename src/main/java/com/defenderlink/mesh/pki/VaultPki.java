package com.defenderlink.mesh.pki;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.ByteBuffer;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.nio.file.Path;
import java.security.KeyStore;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.Flow;

final class VaultPki {
    private final URI origin;
    private final ObjectMapper json;
    private final Path tokenFile;
    private final HttpClient http;

    VaultPki(URI origin, Path tokenFile, Path transportCa, ObjectMapper json) throws Exception {
        this.origin = origin;
        this.json = json;
        this.tokenFile = tokenFile;
        var keys = KeyStore.getInstance("PKCS12");
        keys.load(null);
        try (var input = Files.newInputStream(transportCa)) {
            var chain = java.security.cert.CertificateFactory.getInstance("X.509").generateCertificates(input);
            int i = 0;
            for (var certificate : chain) keys.setCertificateEntry("transport-" + i++, certificate);
            if (i == 0) throw new IOException("Vault transport trust is empty");
        }
        var factory = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        factory.init(keys);
        var tls = SSLContext.getInstance("TLS");
        tls.init(null, factory.getTrustManagers(), null);
        http = HttpClient.newBuilder().sslContext(tls).connectTimeout(Duration.ofSeconds(5))
                .followRedirects(HttpClient.Redirect.NEVER).build();
    }

    String sign(PkiStore.Config config, String csr, String dns) throws Exception {
        var result = request(config.mount() + "/sign/" + config.role(), Map.of(
                "csr", csr, "common_name", dns, "format", "pem", "exclude_cn_from_sans", true));
        var chain = new StringBuilder(result.path("certificate").asText()).append('\n');
        if (result.path("ca_chain").isArray()) {
            for (var certificate : result.path("ca_chain")) chain.append(certificate.asText()).append('\n');
        } else {
            chain.append(result.path("issuing_ca").asText());
        }
        return chain.toString();
    }

    Instant revoke(PkiStore.Config config, String serial) throws Exception {
        var result = request(config.mount() + "/revoke", Map.of("serial_number", serial));
        var revoked = revocationTime(result);
        if (revoked == null) throw new IOException("Vault did not confirm revocation");
        return revoked;
    }

    JsonNode read(PkiStore.Config config, String serial) throws Exception {
        return request(config.mount() + "/cert/" + serial, null);
    }

    static Instant revocationTime(JsonNode data) {
        long value = data.path("revocation_time").asLong(0);
        return value > 0 ? Instant.ofEpochSecond(value) : null;
    }

    private JsonNode request(String path, Map<String, ?> body) throws Exception {
        String token;
        if (!Files.isRegularFile(tokenFile, LinkOption.NOFOLLOW_LINKS)
                || !Files.getPosixFilePermissions(tokenFile, LinkOption.NOFOLLOW_LINKS)
                    .equals(PosixFilePermissions.fromString("rw-------"))) {
            throw new IOException("Vault token file must be private");
        }
        try (var input = Files.newInputStream(tokenFile, LinkOption.NOFOLLOW_LINKS)) {
            token = new String(input.readNBytes(4097), java.nio.charset.StandardCharsets.US_ASCII).strip();
        }
        if (!token.matches("[!-~]{1,4096}")) throw new IOException("Vault token file is invalid");
        // The exact HTTPS origin is deployment-pinned and redirects are disabled.
        var request = HttpRequest.newBuilder(origin.resolve("/v1/" + path))
                .timeout(Duration.ofSeconds(15))
                .header("X-Vault-Token", token).header("Accept", "application/json");
        if (body == null) request.GET();
        else request.header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofByteArray(json.writeValueAsBytes(body)));
        var response = http.send(request.build(), ignored -> new BoundedBody());
        if (response.statusCode() != 200) throw new ApiFailure(response.statusCode());
        var data = json.readTree(response.body()).path("data");
        if (!data.isObject()) throw new IOException("Vault returned no certificate response data");
        return data;
    }

    static final class ApiFailure extends IOException {
        ApiFailure(int status) {
            super("Vault returned HTTP " + status + ". Check the issuing mount, role policy and token permissions.");
        }
    }

    private static final class BoundedBody implements HttpResponse.BodySubscriber<byte[]> {
        private final HttpResponse.BodySubscriber<byte[]> body = HttpResponse.BodySubscribers.ofByteArray();
        private Flow.Subscription subscription;
        private long remaining = 256 * 1024;

        @Override public CompletionStage<byte[]> getBody() { return body.getBody(); }

        @Override public void onSubscribe(Flow.Subscription subscription) {
            this.subscription = subscription;
            body.onSubscribe(subscription);
        }

        @Override public void onNext(List<ByteBuffer> buffers) {
            for (var buffer : buffers) remaining -= buffer.remaining();
            if (remaining < 0) {
                subscription.cancel();
                body.onError(new IOException("Vault response exceeds the allowed size"));
            } else {
                body.onNext(buffers);
            }
        }

        @Override public void onError(Throwable failure) { body.onError(failure); }
        @Override public void onComplete() { body.onComplete(); }
    }
}
