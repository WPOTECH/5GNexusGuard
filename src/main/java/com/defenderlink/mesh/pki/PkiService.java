package com.defenderlink.mesh.pki;

import com.defenderlink.mesh.identity.NodeIdentity;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.quarkus.scheduler.Scheduled;
import io.quarkus.tls.CertificateUpdatedEvent;
import io.quarkus.tls.TlsConfigurationRegistry;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.event.Event;
import jakarta.inject.Inject;
import org.eclipse.microprofile.config.inject.ConfigProperty;
import org.jboss.logging.Logger;

import java.io.IOException;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.*;

import static com.defenderlink.mesh.pki.PkiStore.*;

@ApplicationScoped
public class PkiService {
    private static final Logger LOG = Logger.getLogger(PkiService.class);
    @Inject PkiStore store;
    @Inject ObjectMapper json;
    @Inject NodeIdentity node;
    @Inject TlsConfigurationRegistry registry;
    @Inject Event<CertificateUpdatedEvent> updates;
    @ConfigProperty(name = "mesh.pki.service-dns") Optional<String> serviceDns;
    @ConfigProperty(name = "mesh.pki.vault-origin") Optional<String> vaultOrigin;
    @ConfigProperty(name = "mesh.pki.vault-token-file") Optional<String> tokenFile;
    @ConfigProperty(name = "mesh.pki.vault-tls-ca") Optional<String> vaultTlsCa;
    @ConfigProperty(name = "quarkus.http.tls-configuration-name") Optional<String> listener;
    private VaultPki vault;
    private String fallbackRequestedFor;

    boolean available() {
        return serviceDns.isPresent() && listener.filter(ManagedKeyStore.NAME::equals).isPresent();
    }

    synchronized View view() throws Exception {
        return view(store.load());
    }

    synchronized View configure(Config input) throws Exception {
        if (input == null || input.renewalHours() < 1 || input.renewalHours() > 24 * 90) {
            throw new Rejected("Choose a renewal threshold of 1 to 2160 hours.");
        }
        var anchors = Certificates.parse(input.anchors());
        var now = Instant.now();
        for (var anchor : anchors) {
            anchor.checkValidity(Date.from(now));
            if (anchor.getBasicConstraints() < 0) throw new Rejected("Every trust anchor must be a current CA certificate.");
        }
        String publicAnchors = Certificates.pemChain(anchors);
        Config configured;
        if (input.endpoint() == null || input.endpoint().isBlank()) {
            if (input.autoRenew()) throw new Rejected("Automatic renewal requires a Vault endpoint.");
            configured = new Config("", "", "", publicAnchors, false, input.renewalHours());
        } else {
            if (!origin(input.endpoint()).equals(origin(vaultOrigin.orElseThrow(
                    () -> new Rejected("Vault origin must first be pinned in application settings."))))) {
                throw new Rejected("Vault endpoint does not match the deployment-pinned HTTPS origin.");
            }
            if (!segment(input.mount()) || !segment(input.role())) throw new Rejected("Use a Vault mount and role with letters, digits, underscores or hyphens.");
            configured = new Config(origin(input.endpoint()).toString(), input.mount(), input.role(),
                    publicAnchors, input.autoRenew(), input.renewalHours());
        }
        var state = store.load();
        if (state.credential() != null && !"REVOKED".equals(state.credential().state())) {
            var old = state.config();
            if (!old.endpoint().equals(configured.endpoint()) || !old.mount().equals(configured.mount())
                    || !old.role().equals(configured.role()) || !old.anchors().equals(configured.anchors())) {
                throw new Rejected("Issuer settings are bound to the current certificate. Only renewal settings may change while it is installed.");
            }
        }
        var next = new State(configured, state.credential(), state.pending(), state.history(), 0, null)
                .record(now, "Configure CA", "SUCCESS", "Certificate authority settings saved.");
        store.save(next);
        return view(next);
    }

    synchronized View check() throws Exception {
        var state = store.load();
        var config = config(state);
        if (config.endpoint().isEmpty()) throw new Rejected("Configure Vault before checking connectivity.");
        try {
            var data = vault().read(config, "ca");
            Certificates.parse(data.path("certificate").asText());
            return saveView(state.record(Instant.now(), "Check CA", "SUCCESS", "Vault TLS and CA certificate endpoint reached."));
        } catch (Exception error) {
            return fail(state, "Check CA", error, false);
        }
    }

    synchronized View enroll(boolean renew) throws Exception {
        return issue(store.load(), renew);
    }

    private View issue(State state, boolean renew) throws Exception {
        var operation = renew ? "Renew certificate" : "Enroll certificate";
        var config = config(state);
        if (config.endpoint().isEmpty()) throw new Rejected("Configure Vault to enroll or renew automatically.");
        var current = state.credential();
        if (renew && !renewable(current)) {
            throw new Rejected("Only an installed Vault certificate can be renewed.");
        }
        if (!renew && current != null && !"REVOKED".equals(current.state())) {
            throw new Rejected("Use Renew now or import a replacement for the installed certificate.");
        }
        try {
            var keys = keys();
            String dns = dns();
            String pem = vault().sign(config, Certificates.csr(dns, keys), dns);
            return install(state, pem, keys, "VAULT", operation, renew);
        } catch (Exception error) {
            return fail(state, operation, error, renew);
        }
    }

    synchronized View createRequest() throws Exception {
        var state = store.load();
        config(state);
        if (pendingRevocation(state)) throw new Rejected("Resolve the pending revocation before replacing this credential.");
        var keys = keys();
        var pending = new Pending(privatePem(keys), Base64.getEncoder().encodeToString(keys.getPublic().getEncoded()),
                Certificates.csr(dns(), keys));
        return saveView(new State(state.config(), state.credential(), pending, state.history(),
                state.renewalFailures(), state.retryAt()).record(Instant.now(), "Create CSR", "SUCCESS",
                "Submit this CSR to your external CA, then import the resulting PEM chain."));
    }

    synchronized View importChain(String pem) throws Exception {
        var state = store.load();
        if (state.pending() == null) throw new Rejected("Generate a local CSR before importing its signed certificate.");
        if (pendingRevocation(state)) throw new Rejected("Resolve the pending revocation before replacing this credential.");
        try {
            var pending = state.pending();
            var factory = KeyFactory.getInstance("EC");
            var key = new KeyPair(factory.generatePublic(new X509EncodedKeySpec(Base64.getDecoder().decode(pending.publicKey()))),
                    factory.generatePrivate(new PKCS8EncodedKeySpec(Base64.getMimeDecoder().decode(
                            pending.key().replace("-----BEGIN PRIVATE KEY-----", "").replace("-----END PRIVATE KEY-----", "")))));
            return install(state, pem, key, "EXTERNAL", "Import certificate", false);
        } catch (Exception error) {
            return fail(state, "Import certificate", error, false);
        }
    }

    private View install(State state, String pem, KeyPair keys, String source, String operation, boolean renew) throws Exception {
        var now = Instant.now();
        var chain = Certificates.validate(Certificates.parse(pem), Certificates.parse(config(state).anchors()),
                dns(), keys.getPublic(), keys.getPrivate(), now);
        var leaf = chain.getFirst();
        if (renew && !leaf.getNotAfter().after(leaf(state.credential()).getNotAfter())) {
            throw new Rejected("Renewal did not produce a later certificate expiry.");
        }
        var replacement = new Credential(privatePem(keys), Certificates.pemChain(chain), source, "ACTIVE", null, null);
        var next = new State(state.config(), replacement, null, state.history(), 0, renew ? now.plusSeconds(60) : null)
                .record(now, operation, "SUCCESS", "Validated certificate installed and HTTPS reload requested.");
        store.save(next);
        try {
            reload();
            fallbackRequestedFor = null;
        } catch (Exception error) {
            store.save(state);
            try {
                reload();
            } catch (Exception failedRestore) {
                throw new Rejected("HTTPS reload failed. The previous credential was restored on disk. Check the listener's TLS configuration.");
            }
            throw new Rejected("HTTPS reload failed. The previous certificate was restored.");
        }
        return view(next);
    }

    synchronized View revoke(String fingerprint, String reason) throws Exception {
        var state = store.load();
        var current = vaultCredential(state);
        if ("REVOKED".equals(current.state())) throw new Rejected("Vault revocation is already confirmed.");
        if (!Certificates.fingerprint(leaf(current)).equals(fingerprint)) throw new Rejected("Certificate changed. Refresh the inventory.");
        if (!Set.of("key compromise", "superseded", "cessation of operation", "unspecified").contains(reason)) {
            throw new Rejected("Choose a revocation reason.");
        }
        // Persist local deactivation before contacting the CA. A crash cannot reactivate this credential.
        var pending = new Credential(null, current.chain(), current.source(), "REVOCATION_PENDING", reason, null);
        state = new State(state.config(), pending, null, state.history(), 0, null)
                .record(Instant.now(), "Revoke certificate", "PENDING", reason + " (local audit reason)");
        store.save(state);
        try {
            reloadFallback(pending);
            Instant confirmed = vault().revoke(config(state), Certificates.vaultSerial(leaf(pending)));
            return confirmedRevocation(state, pending, confirmed, "Revoke certificate");
        } catch (Exception error) {
            return fail(store.load(), "Revoke certificate", error, false);
        }
    }

    synchronized View verifyStatus() throws Exception {
        var state = store.load();
        var current = vaultCredential(state);
        try {
            if (pendingRevocation(state)) reloadFallback(current);
            var data = vault().read(config(state), Certificates.vaultSerial(leaf(current)));
            var returned = Certificates.parse(data.path("certificate").asText()).getFirst();
            if (!returned.equals(leaf(current))) throw new Rejected("Vault returned a different certificate for the stored serial.");
            var revoked = VaultPki.revocationTime(data);
            if (revoked != null) return confirmedRevocation(state, current, revoked, "Verify CA status");
            if ("REVOKED".equals(current.state())) throw new Rejected("Vault status conflicts with a prior revocation confirmation.");
            return saveView(state.record(Instant.now(), "Verify CA status", "SUCCESS",
                    "Vault reports no revocation. Local deactivation remains in force if requested."));
        } catch (Exception error) {
            return fail(store.load(), "Verify CA status", error, false);
        }
    }

    private View confirmedRevocation(State state, Credential current, Instant confirmed, String operation) throws Exception {
        var revoked = new Credential(null, current.chain(), current.source(), "REVOKED",
                current.reason(), confirmed);
        var next = new State(state.config(), revoked, null, state.history(), 0, null);
        next = next.record(Instant.now(), operation, "SUCCESS", "Vault confirmed certificate revocation.");
        store.save(next);
        reloadFallback(revoked);
        return view(next);
    }

    @Scheduled(every = "${mesh.pki.poll-interval:1m}", concurrentExecution = Scheduled.ConcurrentExecution.SKIP)
    void renewDue() {
        if (!available()) return;
        try {
            renewDueAt(Instant.now());
        } catch (Exception ignored) {
            LOG.warn("PKI scheduler could not reconcile certificate state.");
        }
    }

    synchronized void renewDueAt(Instant now) throws Exception {
        var state = store.load();
        var current = state.credential();
        if (current == null) return;
        if (pendingRevocation(state)) {
            reloadFallback(current);
            return;
        }
        var expiry = leaf(current).getNotAfter().toInstant();
        if ("ACTIVE".equals(current.state()) && !now.isBefore(expiry)) {
            current = new Credential(null, current.chain(), current.source(), "EXPIRED", null, null);
            state = new State(state.config(), current, state.pending(), state.history(), state.renewalFailures(), state.retryAt())
                    .record(now, "Certificate expired", "DEACTIVATED", "The deployment certificate replaces the expired HTTPS credential.");
            store.save(state);
        }
        if ("EXPIRED".equals(current.state())) reloadFallback(current);
        if (state.config() == null || !state.config().autoRenew() || !renewable(current)
                || (state.retryAt() != null && now.isBefore(state.retryAt()))) return;
        if (!expiry.isAfter(now.plus(Duration.ofHours(state.config().renewalHours())))) {
            issue(state, true);
        }
    }

    private static boolean renewable(Credential credential) {
        return credential != null && "VAULT".equals(credential.source())
                && ("ACTIVE".equals(credential.state()) || "EXPIRED".equals(credential.state()));
    }

    private View fail(State state, String operation, Exception error, boolean retry) throws Exception {
        String description = switch (error) {
            case Rejected rejected -> rejected.getMessage();
            case java.security.cert.CertificateException ignored -> "The certificate is invalid, expired, or does not match the local CSR and service.";
            case java.security.cert.CertPathBuilderException ignored -> "The issued chain does not lead to a configured trust anchor.";
            case java.net.http.HttpTimeoutException ignored -> "Vault did not respond before the timeout.";
            case VaultPki.ApiFailure failure -> failure.getMessage();
            default -> "The operation failed. Verify Vault connectivity, role policy, token permissions and HTTPS configuration.";
        };
        if (error instanceof InterruptedException) Thread.currentThread().interrupt();
        Instant now = Instant.now();
        if (retry) {
            int failures = Math.min(state.renewalFailures() + 1, 7);
            Instant next = now.plusSeconds(Math.min(3600, 60L << (failures - 1)));
            state = new State(state.config(), state.credential(), state.pending(), state.history(), failures, next);
        }
        return saveView(state.record(now, operation, "FAILED", description));
    }

    private View saveView(State state) throws Exception {
        store.save(state);
        return view(state);
    }

    private View view(State state) throws Exception {
        Inventory current = null;
        if (state.credential() != null) {
            var material = state.credential();
            var cert = leaf(material);
            String status = material.state();
            if ("ACTIVE".equals(status) && !Instant.now().isBefore(cert.getNotAfter().toInstant())) status = "EXPIRED";
            else if ("ACTIVE".equals(status) && !cert.getNotAfter().toInstant()
                    .isAfter(Instant.now().plus(Duration.ofHours(config(state).renewalHours())))) status = "RENEWAL_DUE";
            current = new Inventory(cert.getSubjectX500Principal().getName(), cert.getIssuerX500Principal().getName(),
                    Certificates.vaultSerial(cert), Certificates.fingerprint(cert), cert.getNotBefore().toInstant(),
                    cert.getNotAfter().toInstant(), status, material.source(), material.chain(), material.reason(), material.revokedAt());
        }
        return new View(node.getNodeId(), dns(), state.config(), current,
                state.pending() == null ? null : state.pending().csr(), state.history(), state.retryAt());
    }

    private void reload() throws Exception {
        var configuration = registry.get(ManagedKeyStore.NAME).orElseThrow();
        if (!configuration.reload()) throw new Rejected("Could not reload the managed HTTPS certificate.");
        updates.fire(new CertificateUpdatedEvent(ManagedKeyStore.NAME, configuration));
    }

    private void reloadFallback(Credential credential) throws Exception {
        String fingerprint = Certificates.fingerprint(leaf(credential));
        if (!fingerprint.equals(fallbackRequestedFor)) {
            reload();
            fallbackRequestedFor = fingerprint;
        }
    }

    synchronized VaultPki vault() throws Exception {
        if (vault == null) {
            var file = Path.of(tokenFile.orElseThrow());
            if (!Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS)
                    || !Files.getPosixFilePermissions(file).equals(PosixFilePermissions.fromString("rw-------"))) {
                throw new Rejected("Vault token file must be an owner-only regular file with mode 0600.");
            }
            vault = new VaultPki(origin(vaultOrigin.orElseThrow()), file, Path.of(vaultTlsCa.orElseThrow()), json);
        }
        return vault;
    }

    private static URI origin(String text) throws Rejected {
        try {
            var uri = URI.create(text);
            if ("https".equalsIgnoreCase(uri.getScheme()) && uri.getHost() != null && uri.getUserInfo() == null
                    && uri.getRawQuery() == null && uri.getRawFragment() == null
                    && (uri.getPath().isEmpty() || "/".equals(uri.getPath()))) {
                return URI.create("https://" + uri.getRawAuthority());
            }
        } catch (IllegalArgumentException ignored) {
            // Do not echo a possibly credential-bearing URI.
        }
        throw new Rejected("Vault endpoint must be an HTTPS origin without a path or credentials.");
    }

    private String dns() throws Rejected {
        String name = serviceDns.orElse("");
        if (name.length() > 253 || !name.matches("(?i)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+")) {
            throw new Rejected("Set a fully qualified DNS name for the HTTPS listener in application settings.");
        }
        return name.toLowerCase(Locale.ROOT);
    }

    private static boolean segment(String text) {
        return text != null && text.matches("[A-Za-z0-9][A-Za-z0-9_-]{0,63}");
    }

    private static Config config(State state) throws Rejected {
        if (state.config() == null) throw new Rejected("Configure the CA and its certificate trust anchors first.");
        return state.config();
    }

    private static boolean pendingRevocation(State state) {
        return state.credential() != null && "REVOCATION_PENDING".equals(state.credential().state());
    }

    private static Credential vaultCredential(State state) throws Rejected {
        if (state.credential() == null || !"VAULT".equals(state.credential().source())) {
            throw new Rejected("This operation requires a Vault-issued certificate.");
        }
        return state.credential();
    }

    private static KeyPair keys() throws Exception {
        var generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        return generator.generateKeyPair();
    }

    private static String privatePem(KeyPair keys) {
        return Certificates.pem("PRIVATE KEY", keys.getPrivate().getEncoded());
    }

    private static X509Certificate leaf(Credential material) throws Exception {
        return Certificates.parse(material.chain()).getFirst();
    }

    static class Rejected extends Exception {
        Rejected(String message) { super(message); }
    }

    public record Inventory(String subject, String issuer, String serial, String fingerprint, Instant notBefore,
                            Instant notAfter, String state, String source, String chain, String reason, Instant revokedAt) {}
    public record View(String nodeId, String serviceDns, Config configuration, Inventory certificate,
                       String csr, List<Entry> history, Instant retryAt) {}
}
