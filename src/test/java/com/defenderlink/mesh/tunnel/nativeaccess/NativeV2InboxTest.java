package com.defenderlink.mesh.tunnel.nativeaccess;

import com.defenderlink.mesh.identity.NodeIdentity;
import com.defenderlink.mesh.ledger.model.LedgerEntry.ServicePolicy;
import com.defenderlink.mesh.ledger.model.ServiceLease;
import com.defenderlink.mesh.ledger.store.LedgerStore.ServiceRecord;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.time.Instant;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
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

    @Test
    @Timeout(15)
    @EnabledIfSystemProperty(named = "mesh.test.native-ipc", matches = "true")
    void nativeControllerConsumesJavaInboxAndRejectsReplayAfterRevocation() throws Exception {
        Files.setPosixFilePermissions(temporary, PosixFilePermissions.fromString("rwx------"));
        var generator = KeyPairGenerator.getInstance("Ed25519");
        var node = generator.generateKeyPair();
        var operator = generator.generateKeyPair();
        var supervisor = generator.generateKeyPair();
        String owner = HexFormat.of().formatHex(raw(node));
        var processBuilder = new ProcessBuilder("/usr/bin/python3", "-B",
                "src/test/resources/native/inbox_consumer.py", temporary.toString());
        processBuilder.environment().put("PYTHONPATH", Path.of("scripts/ipsec-dual/isolated_runtime")
                .toAbsolutePath().toString());
        var process = processBuilder.redirectError(ProcessBuilder.Redirect.INHERIT).start();
        try (var input = process.outputWriter(); var output = process.inputReader()) {
            input.write(JSON.writeValueAsString(Map.of("owner", owner, "peer", PEER,
                    "operator", Base64.getEncoder().encodeToString(operator.getPrivate().getEncoded()),
                    "supervisor", Base64.getEncoder().encodeToString(supervisor.getPrivate().getEncoded()))));
            input.newLine();
            input.flush();
            assertEquals("READY", output.readLine());
            var challenge = JSON.readTree(NativeV2Inbox.read(temporary.resolve("challenge.json")));
            long now = NativeV2Inbox.boottime();
            var payload = new NativeIssuanceV2.Payload(2, "IKEV2_ESP_WIREGUARD", "echo", PEER, owner,
                    challenge.required("bootId").asText(), challenge.required("nonce").asText(), 2,
                    now, now + 3_000_000_000L, ServiceLease.NATIVE_RESOURCE, "2".repeat(32),
                    HexFormat.of().formatHex(raw(operator)));
            privateFile("approval.json", Map.of("payload", payload, "operatorSignature",
                    Base64.getEncoder().encodeToString(sign(operator, NativeIssuanceV2.canonical(payload)))));
            var fixture = new Fixture(node, operator, supervisor, payload);
            var wall = Instant.now();
            var policy = new ServicePolicy(
                    true, null, null, wall.plusSeconds(30), ServiceLease.DUAL_TUNNEL);
            var lease = new ServiceRecord(
                    "echo", owner, "tcp", ServiceLease.NATIVE_BIND, 8080, List.of(PEER), policy, wall, true);
            assertTrue(fixture.inbox((approval, sample) -> NativePolicyExporter.withinLease(
                    lease, approval, sample, Instant.now(), true, true)).poll(temporary));
            input.write("PUBLISHED");
            input.newLine();
            input.flush();
            assertTrue(process.waitFor(5, TimeUnit.SECONDS), "native controller did not finish");
            assertEquals(0, process.exitValue());
        } finally {
            if (process.isAlive()) process.destroyForcibly();
        }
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
