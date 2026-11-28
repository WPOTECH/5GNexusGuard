package com.defenderlink.mesh.api;

import com.defenderlink.mesh.ledger.model.LedgerEntry.ServicePolicy;
import com.defenderlink.mesh.ledger.store.LedgerStore.ServiceRecord;
import org.junit.jupiter.api.Test;
import java.security.KeyPairGenerator;
import java.time.Instant;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import static org.junit.jupiter.api.Assertions.*;

class PeerAdministrationTest {
    @Test
    void contactPublicKeyMustBeAValidMatchingEd25519Identity() throws Exception {
        var encoded = KeyPairGenerator.getInstance("Ed25519").generateKeyPair().getPublic().getEncoded();
        var raw = Arrays.copyOfRange(encoded, encoded.length - 32, encoded.length);
        var nodeId = HexFormat.of().formatHex(raw);
        var publicKey = Base64.getEncoder().encodeToString(raw);
        assertTrue(PeerContactsResource.validIdentity(nodeId, publicKey));
        assertFalse(PeerContactsResource.validIdentity("0".repeat(64), publicKey));
        assertFalse(PeerContactsResource.validIdentity("0".repeat(64), Base64.getEncoder().encodeToString(new byte[32])));
        assertFalse(PeerContactsResource.validIdentity(nodeId, publicKey.substring(0, 43)));
    }

    @Test
    void ledgerAdmissionIsReportedIndependentlyOfTunnelState() {
        Instant expiry = Instant.parse("2030-02-01T00:00:00Z");
        var policy = new ServicePolicy(true, null, null, expiry);
        var service = new ServiceRecord("echo", "owner", "tcp", "127.0.0.1:8080",
                15000, List.of("peer"), policy, expiry.minusSeconds(60), true);
        assertEquals("LISTED", TunnelObservationsResource.ledgerStatus(service, "owner", "peer", expiry.minusNanos(1)));
        assertEquals("EXPIRED", TunnelObservationsResource.ledgerStatus(service, "owner", "peer", expiry));
        assertEquals("NOT_LISTED", TunnelObservationsResource.ledgerStatus(service, "owner", "other", expiry.minusNanos(1)));
        assertEquals("REVOKED", TunnelObservationsResource.ledgerStatus(service.withActive(false), "owner", "peer", expiry.minusNanos(1)));
        assertEquals("UNKNOWN", TunnelObservationsResource.ledgerStatus(service, "wrong-owner", "peer", expiry));
    }
}
