package com.defenderlink.mesh.ledger.model;

import com.defenderlink.mesh.ledger.model.LedgerEntry.ServiceExpose;
import com.defenderlink.mesh.ledger.model.LedgerEntry.ServicePolicy;
import com.defenderlink.mesh.ledger.model.LedgerEntry.ServiceRevoke;
import org.junit.jupiter.api.Test;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.time.Instant;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class ServiceLeaseTest {
    @Test
    void signatureBindsServicePeerResourcePortAndExpiry() throws Exception {
        var owner = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        String id = nodeId(owner);
        var peers = List.of("b".repeat(64));
        var at = Instant.parse("2030-01-01T00:00:00Z");
        var policy = new ServicePolicy(true, null, null, at.plusSeconds(60));
        var draft = new ServiceExpose(id, "echo", "tcp", "127.0.0.1:8080", 15000, peers, policy, at, null);
        byte[] sign = sign(owner, draft);
        assertTrue(ServiceLease.verified(new ServiceExpose(id, "echo", "tcp", draft.localBind(), 15000, peers, policy, at, sign)));
        assertFalse(ServiceLease.verified(new ServiceExpose(id, "other", "tcp", draft.localBind(), 15000, peers, policy, at, sign)));
        assertFalse(ServiceLease.verified(new ServiceExpose(id, "echo", "tcp", "127.0.0.1:8081", 15000, peers, policy, at, sign)));
        assertFalse(ServiceLease.verified(new ServiceExpose(id, "echo", "tcp", draft.localBind(), 15001, peers, policy, at, sign)));
        assertFalse(ServiceLease.verified(new ServiceExpose(id, "echo", "tcp", draft.localBind(), 15000,
                List.of("c".repeat(64)), policy, at, sign)));
        var changed = new ServicePolicy(true, null, null, at.plusSeconds(120));
        assertFalse(ServiceLease.verified(new ServiceExpose(id, "echo", "tcp", draft.localBind(), 15000, peers, changed, at, sign)));
    }

    @Test
    void rejectsLegacySignaturesAndBindsRevocationToTheNamedService() throws Exception {
        var owner = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        String id = nodeId(owner);
        var at = Instant.parse("2030-01-01T00:00:00Z");
        var revoke = new ServiceRevoke(id, "echo", "operator", at, null);
        var signature = sign(owner, revoke);
        assertTrue(ServiceLease.verified(new ServiceRevoke(id, "echo", "operator", at, signature)));
        assertFalse(ServiceLease.verified(new ServiceRevoke(id, "other", "operator", at, signature)));
        assertFalse(ServiceLease.verified(new ServiceRevoke(id, "echo", "operator", at.plusSeconds(1), signature)));
        var legacy = Signature.getInstance("Ed25519");
        legacy.initSign(owner.getPrivate());
        legacy.update("echooperator".getBytes(java.nio.charset.StandardCharsets.UTF_8));
        assertFalse(ServiceLease.verified(new ServiceRevoke(id, "echo", "operator", at, legacy.sign())));
    }

    @Test
    void dualTransportModeAndDestinationPortAreSigned() throws Exception {
        var owner = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        String id = nodeId(owner);
        var peers = List.of("b".repeat(64));
        var at = Instant.parse("2030-01-01T00:00:00Z");
        var policy = new ServicePolicy(true, null, null, at.plusSeconds(60), ServiceLease.DUAL_TUNNEL);
        var draft = new ServiceExpose(id, "echo", "tcp", ServiceLease.NATIVE_BIND, 8080, peers, policy, at, null);
        byte[] signature = sign(owner, draft);
        assertTrue(ServiceLease.verified(new ServiceExpose(id, "echo", "tcp", draft.localBind(), 8080,
                peers, policy, at, signature)));
        var changed = new ServicePolicy(true, null, null, at.plusSeconds(60), ServiceLease.STANDARD);
        var standard = new ServiceExpose(id, "echo", "tcp", "127.0.0.1:8080", 8080, peers, changed, at, signature);
        assertFalse(ServiceLease.verified(standard));
        assertFalse(ServiceLease.verified(new ServiceExpose(id, "echo", "tcp", draft.localBind(), 8081,
                peers, policy, at, signature)));
    }

    private static byte[] sign(KeyPair keys, LedgerEntry entry) throws Exception {
        var signature = Signature.getInstance("Ed25519");
        signature.initSign(keys.getPrivate());
        signature.update(ServiceLease.signingBytes(entry));
        return signature.sign();
    }

    private static String nodeId(KeyPair keys) {
        byte[] encoded = keys.getPublic().getEncoded();
        return HexFormat.of().formatHex(Arrays.copyOfRange(encoded, encoded.length - 32, encoded.length));
    }
}
