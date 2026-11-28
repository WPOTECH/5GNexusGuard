package com.defenderlink.mesh.tunnel.nativeaccess;

import com.defenderlink.mesh.identity.NodeIdentity;
import com.defenderlink.mesh.ledger.model.ServiceLease;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;

class NativeV2InboxTest {
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final String PEER = "b".repeat(64);
    @TempDir Path temporary;

    @Test
    void publishesBothSignaturesAndPreservesTheOriginalDeadline() throws Exception {
        var fixture = setup();
        var inbox = fixture.inbox((payload, now) -> true);
        assertTrue(inbox.poll(temporary));
        var published = JSON.readTree(NativeV2Inbox.read(temporary.resolve("inbox.json")));
        var envelope = JSON.treeToValue(published.required("envelope"), NativeIssuanceV2.Envelope.class);
        assertEquals(fixture.payload(), envelope.payload());
        var canonical = NativeIssuanceV2.canonical(envelope.payload());
        var approval = Base64.getDecoder().decode(envelope.operatorSignature());
        assertTrue(NodeIdentity.verify(canonical, approval, raw(fixture.operator())));
        assertTrue(NodeIdentity.verify(NativeIssuanceV2.nodeMessage(canonical, approval),
                Base64.getDecoder().decode(envelope.nodeSignature()), raw(fixture.node())));
        assertFalse(inbox.poll(temporary));
    }

    @Test
    void preservesPendingOperatorAction() throws Exception {
        var fixture = setup();
        privateFile("inbox.json", Map.of("operation", "revoke"));
        var existing = Files.readAllBytes(temporary.resolve("inbox.json"));
        assertThrows(FileAlreadyExistsException.class, () -> fixture.inbox((payload, now) -> true).poll(temporary));
        assertArrayEquals(existing, Files.readAllBytes(temporary.resolve("inbox.json")));
    }

    @Test
    void consumesNoOutputWhenLeaseWasRevokedDuringSigning() throws Exception {
        var fixture = setup();
        var calls = new AtomicInteger();
        assertThrows(SecurityException.class, () -> fixture.inbox((payload, now) -> calls.getAndIncrement() == 0).poll(temporary));
        assertEquals(2, calls.get());
        assertFalse(Files.exists(temporary.resolve("inbox.json")));
    }

    private Fixture setup() throws Exception {
        Files.setPosixFilePermissions(temporary, PosixFilePermissions.fromString("rwx------"));
        var generator = KeyPairGenerator.getInstance("Ed25519");
        var node = generator.generateKeyPair();
        var operator = generator.generateKeyPair();
        var supervisor = generator.generateKeyPair();
        String owner = HexFormat.of().formatHex(raw(node));
        String boot = Files.readString(Path.of("/proc/sys/kernel/random/boot_id")).trim();
        String nonce = "1".repeat(32);
        String resource = ServiceLease.NATIVE_RESOURCE;
        var challenge = NativeIssuanceV2.challengeBytes(boot, "fixture", nonce, "echo", PEER, owner, resource);
        privateFile("challenge.json", Map.of("bootId", boot, "sessionId", "fixture", "nonce", nonce,
                "serviceId", "echo", "clientNodeId", PEER, "ownerNodeId", owner, "resource", resource,
                "supervisorSignature", Base64.getEncoder().encodeToString(sign(supervisor, challenge))));
        long now = NativeV2Inbox.boottime();
        var payload = new NativeIssuanceV2.Payload(2, "IKEV2_ESP_WIREGUARD", "echo", PEER, owner, boot,
                nonce, 2, now, now + 3_000_000_000L, resource, "2".repeat(32), HexFormat.of().formatHex(raw(operator)));
        privateFile("approval.json", Map.of("payload", payload, "operatorSignature",
                Base64.getEncoder().encodeToString(sign(operator, NativeIssuanceV2.canonical(payload)))));
        return new Fixture(node, operator, supervisor, payload);
    }

    private void privateFile(String name, Object value) throws Exception {
        Path path = Files.createFile(temporary.resolve(name),
                PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
        Files.write(path, JSON.writeValueAsBytes(value));
    }

    private static byte[] raw(KeyPair keys) {
        byte[] encoded = keys.getPublic().getEncoded();
        return Arrays.copyOfRange(encoded, encoded.length - 32, encoded.length);
    }

    private static byte[] sign(KeyPair keys, byte[] message) {
        try {
            var signer = Signature.getInstance("Ed25519");
            signer.initSign(keys.getPrivate());
            signer.update(message);
            return signer.sign();
        } catch (java.security.GeneralSecurityException error) {
            throw new IllegalStateException(error);
        }
    }

    private record Fixture(KeyPair node, KeyPair operator, KeyPair supervisor, NativeIssuanceV2.Payload payload) {
        NativeV2Inbox inbox(NativeV2Inbox.LeaseCheck check) {
            return new NativeV2Inbox(raw(operator), raw(supervisor), "echo", PEER, raw(node),
                    msg -> sign(node, msg), check);
        }
    }
}
