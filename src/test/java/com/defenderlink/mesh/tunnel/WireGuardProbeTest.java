package com.defenderlink.mesh.tunnel;

import org.junit.jupiter.api.Test;

import java.time.Instant;

import static org.junit.jupiter.api.Assertions.*;

class WireGuardProbeTest {
    private static final String PEER = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    private static final Instant NOW = Instant.ofEpochSecond(500);

    @Test
    void reportsAnObservedHandshakeEndpointRouteAndUnsignedCounters() {
        var observation = WireGuardProbe.parse(PEER + "\t499", PEER + "\t18446744073709551615\t31",
                PEER + "\t[2001:db8::1]:51820", PEER + "\t10.0.0.1/32 2001:db8::/64", NOW);
        assertEquals("HANDSHAKE_OBSERVED", observation.status());
        assertEquals(Instant.ofEpochSecond(499), observation.lastHandshake());
        assertEquals("[2001:db8::1]:51820", observation.endpoint());
        assertEquals("10.0.0.1/32 2001:db8::/64", observation.allowedIps());
        assertEquals("18446744073709551615", observation.receivedBytes());
        assertEquals("31", observation.sentBytes());
    }

    @Test
    void configuredPeerWithNoHandshakeHasNoConnectivityEvidence() {
        var observation = WireGuardProbe.parse(PEER + "\t0", PEER + "\t0\t0",
                PEER + "\t(none)", PEER + "\t(none)", NOW);
        assertEquals("NO_HANDSHAKE", observation.status());
        assertNull(observation.lastHandshake());
    }

    @Test
    void rejectsInconsistentMultiPeerAndInvalidKernelSamples() {
        var endpoint = PEER + "\t127.0.0.1:51820";
        var allowed = PEER + "\t10.0.0.1/32";
        assertEquals("UNAVAILABLE", WireGuardProbe.parse(PEER + "\t501", PEER + "\t0\t0", endpoint, allowed, NOW).status());
        assertEquals("UNAVAILABLE", WireGuardProbe.parse(PEER + "\t499",
                "BAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\t0\t0", endpoint, allowed, NOW).status());
        assertEquals("UNAVAILABLE", WireGuardProbe.parse(PEER + "\t499\n" + PEER + "\t500",
                PEER + "\t0\t0", endpoint, allowed, NOW).status());
    }
}
