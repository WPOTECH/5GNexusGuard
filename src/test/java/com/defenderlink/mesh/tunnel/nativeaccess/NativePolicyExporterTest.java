package com.defenderlink.mesh.tunnel.nativeaccess;

import com.defenderlink.mesh.ledger.model.LedgerEntry.ServicePolicy;
import com.defenderlink.mesh.ledger.model.ServiceLease;
import com.defenderlink.mesh.ledger.store.LedgerStore.ServiceRecord;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class NativePolicyExporterTest {
    private static final Instant NOW = Instant.parse("2030-01-01T00:00:00Z");
    private static final String OWNER = "a".repeat(64);
    private static final String PEER = "b".repeat(64);
    private static final long BOOTTIME = 10_000_000_000L;

    @Test
    void requiresCurrentNativeLeaseAndRegisteredNodes() {
        var lease = lease(ServiceLease.DUAL_TUNNEL, NOW.plusSeconds(2));
        assertTrue(NativePolicyExporter.withinLease(lease, payload(PEER), BOOTTIME, NOW, true, true));
        assertFalse(NativePolicyExporter.withinLease(lease, payload(PEER), BOOTTIME, NOW, true, false));
        assertFalse(NativePolicyExporter.withinLease(lease, payload("c".repeat(64)), BOOTTIME, NOW, true, true));
        assertFalse(NativePolicyExporter.withinLease(lease.withActive(false), payload(PEER), BOOTTIME, NOW, true, true));
        assertFalse(NativePolicyExporter.withinLease(lease(null, NOW.plusSeconds(2)), payload(PEER), BOOTTIME, NOW, true, true));
        assertFalse(ServiceLease.permits(lease, OWNER, PEER, NOW));
    }

    @Test
    void rejectsDeadlinesPastLeaseAndExpiredApprovals() {
        assertFalse(NativePolicyExporter.withinLease(lease(ServiceLease.DUAL_TUNNEL, NOW.plusMillis(999)),
                payload(PEER), BOOTTIME, NOW, true, true));
        assertFalse(NativePolicyExporter.withinLease(lease(ServiceLease.DUAL_TUNNEL, NOW),
                payload(PEER), BOOTTIME, NOW, true, true));
        assertFalse(NativePolicyExporter.withinLease(lease(ServiceLease.DUAL_TUNNEL, NOW.plusSeconds(2)),
                payload(PEER), BOOTTIME + 1_000_000_000L, NOW, true, true));
    }

    private ServiceRecord lease(String mode, Instant expiry) {
        return new ServiceRecord("echo", OWNER, "tcp", ServiceLease.NATIVE_BIND, 8080, List.of(PEER),
                new ServicePolicy(true, null, null, expiry, mode), NOW.minusSeconds(1), true);
    }

    private NativeIssuanceV2.Payload payload(String peer) {
        return new NativeIssuanceV2.Payload(2, "IKEV2_ESP_WIREGUARD", "echo", peer, OWNER,
                "00000000-0000-0000-0000-000000000000", "0".repeat(32), 1, BOOTTIME - 1,
                BOOTTIME + 1_000_000_000L, ServiceLease.NATIVE_RESOURCE, "1".repeat(32), "c".repeat(64));
    }
}
