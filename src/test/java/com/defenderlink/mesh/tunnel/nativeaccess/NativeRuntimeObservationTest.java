package com.defenderlink.mesh.tunnel.nativeaccess;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

class NativeRuntimeObservationTest {
    private static final long NOW = 10_000_000_000L;

    @Test
    void reportsOnlyTheGrantAndTransportEvidencePresentInTheSample() {
        var status = NativeRuntimeObservation.interpret(sample(), "boot", NOW, "CURRENT", null);
        assertEquals("OBSERVED", status.supervisor());
        assertEquals("OBSERVED", status.kernelGrant());
        assertEquals("OBSERVED", status.outerIpsec());
        assertEquals("CHECK_FAILED", status.innerWireGuard());
    }

    @Test
    void rejectsOldBootStaleSampleAndExpiredKernelDeadline() {
        assertEquals("STALE", NativeRuntimeObservation.interpret(sample(), "different", NOW, "CURRENT", null)
                .supervisor());
        assertEquals("STALE", NativeRuntimeObservation.interpret(sample(), "boot", NOW + 1_000_000_000L,
                "CURRENT", null).supervisor());
        var expired = sample().put("health_deadline_boottime_ns", NOW);
        assertEquals("UNCONFIRMED", NativeRuntimeObservation.interpret(expired, "boot", NOW, "CURRENT", null)
                .kernelGrant());
        var denied = sample().put("authorization", "REVOKED");
        assertEquals("UNCONFIRMED", NativeRuntimeObservation.interpret(denied, "boot", NOW, "CURRENT", null)
                .kernelGrant());
    }

    private ObjectNode sample() {
        return new ObjectMapper().createObjectNode()
                .put("boot_id", "boot").put("observed_boottime_ns", NOW - 1)
                .put("authorization", "AUTHORIZED").put("kernel_permitted", true)
                .put("deadline_boottime_ns", NOW + 100).put("health_deadline_boottime_ns", NOW + 10)
                .put("ipsec_observed", true).put("wireguard_observed", false);
    }
}
