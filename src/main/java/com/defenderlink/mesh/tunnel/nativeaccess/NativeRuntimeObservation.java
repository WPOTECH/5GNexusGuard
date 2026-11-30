package com.defenderlink.mesh.tunnel.nativeaccess;

import com.defenderlink.mesh.identity.NodeIdentity;
import com.defenderlink.mesh.ledger.model.ServiceLease;
import com.defenderlink.mesh.ledger.store.LedgerStore;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import org.eclipse.microprofile.config.inject.ConfigProperty;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.Optional;
import java.util.Set;

@ApplicationScoped
public class NativeRuntimeObservation {
    @Inject ObjectMapper json;
    @Inject LedgerStore ledger;
    @Inject NodeIdentity local;
    @ConfigProperty(name = "mesh.native.v2.directory") Optional<String> directory;
    @ConfigProperty(name = "mesh.native.service-id") Optional<String> service;
    @ConfigProperty(name = "mesh.native.client-node-id") Optional<String> client;

    public record Observation(String supervisor, String outerIpsec, String innerWireGuard,
                              String authorization, String kernelGrant, String ledgerLease, Instant leaseExpiresAt) {}

    public Observation read() {
        var now = Instant.now();
        var record = service.flatMap(ledger::getService).orElse(null);
        var expiry = record == null || record.policy() == null ? null : record.policy().expiresAt();
        var lease = ServiceLease.permitsNative(record, local.getNodeId(), client.orElse(""), now)
                ? "CURRENT" : "UNAVAILABLE";
        if (directory.isEmpty()) return unavailable("DISABLED", lease, expiry);
        try {
            var root = Path.of(directory.orElseThrow());
            NativeV2Inbox.directory(root);
            var sample = json.reader().with(DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
                    .readTree(NativeV2Inbox.read(root.resolve("status.json")));
            if (sample.path("stopped").isBoolean() && sample.path("stopped").booleanValue()) {
                return unavailable("STOPPED", lease, expiry);
            }
            var pid = sample.path("supervisor_pid").longValue();
            if (pid <= 1 || ProcessHandle.of(pid).filter(ProcessHandle::isAlive).isEmpty()) {
                return unavailable("UNAVAILABLE", lease, expiry);
            }
            String boot = Files.readString(Path.of("/proc/sys/kernel/random/boot_id")).trim();
            return interpret(sample, boot, NativeV2Inbox.boottime(), lease, expiry);
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            return unavailable("UNAVAILABLE", lease, expiry);
        } catch (Exception invalid) {
            return unavailable("UNAVAILABLE", lease, expiry);
        }
    }

    static Observation interpret(JsonNode sample, String boot, long now, String lease, Instant expiry) {
        var observed = sample.path("observed_boottime_ns");
        if (!boot.equals(sample.path("boot_id").asText()) || !observed.isIntegralNumber()
                || observed.longValue() <= 0 || observed.longValue() > now
                || now - observed.longValue() >= 1_000_000_000L) {
            return unavailable("STALE", lease, expiry);
        }
        var authorization = sample.path("authorization").asText();
        if (!Set.of("DENIED", "EXPIRED", "AUTHORIZED", "PENDING_FRESH_APPROVAL", "REVOKED").contains(authorization)) {
            authorization = "UNKNOWN";
        }
        long deadline = sample.path("deadline_boottime_ns").longValue();
        long health = sample.path("health_deadline_boottime_ns").longValue();
        var grant = sample.path("kernel_permitted").isBoolean() && sample.path("kernel_permitted").booleanValue()
                && "AUTHORIZED".equals(authorization) && now < health && health <= deadline ? "OBSERVED" : "UNCONFIRMED";
        return new Observation("OBSERVED", link(sample.path("ipsec_observed")),
                link(sample.path("wireguard_observed")), authorization, grant, lease, expiry);
    }

    private static String link(JsonNode evidence) {
        return evidence.isBoolean() ? evidence.booleanValue() ? "OBSERVED" : "CHECK_FAILED" : "UNOBSERVED";
    }

    private static Observation unavailable(String state, String lease, Instant expiry) {
        return new Observation(state, "UNOBSERVED", "UNOBSERVED", "UNKNOWN", "UNCONFIRMED", lease, expiry);
    }
}
