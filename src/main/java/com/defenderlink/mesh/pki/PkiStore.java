package com.defenderlink.mesh.pki;

import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import org.eclipse.microprofile.config.inject.ConfigProperty;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.*;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

@ApplicationScoped
public class PkiStore {
    private static final java.util.Set<java.nio.file.attribute.PosixFilePermission> PERMISSIONS = PosixFilePermissions.fromString("rw-------");
    private static final java.util.Set<java.nio.file.attribute.PosixFilePermission> DIRECTORY_PERMISSIONS = PosixFilePermissions.fromString("rwx------");
    @Inject ObjectMapper json;
    @ConfigProperty(name = "mesh.data-dir") String dataDirectory;

    State load() throws IOException {
        var root = root();
        if (!Files.exists(root, LinkOption.NOFOLLOW_LINKS)) return State.empty();
        checkDirectory(root);
        var file = root.resolve("state.json");
        if (!Files.exists(file, LinkOption.NOFOLLOW_LINKS)) return State.empty();
        if (!Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS)
                || !Files.getPosixFilePermissions(file, LinkOption.NOFOLLOW_LINKS).equals(PERMISSIONS)) {
            throw new IOException("PKI state requires an owned private regular file");
        }
        return json.readValue(Files.readAllBytes(file), State.class);
    }

    void save(State state) throws IOException {
        var root = root();
        if (!Files.exists(root, LinkOption.NOFOLLOW_LINKS)) {
            Files.createDirectory(root, PosixFilePermissions.asFileAttribute(DIRECTORY_PERMISSIONS));
        }
        checkDirectory(root);
        var temp = Files.createTempFile(root, ".state-", ".tmp", PosixFilePermissions.asFileAttribute(PERMISSIONS));
        try {
            try (var channel = FileChannel.open(temp, StandardOpenOption.WRITE)) {
                var bytes = ByteBuffer.wrap(json.writeValueAsBytes(state));
                while (bytes.hasRemaining()) channel.write(bytes);
                channel.force(true);
            }
            Files.move(temp, root.resolve("state.json"), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            try (var directory = FileChannel.open(root, StandardOpenOption.READ)) {
                directory.force(true);
            }
        } finally {
            Files.deleteIfExists(temp);
        }
    }

    private Path root() {
        return Path.of(dataDirectory).resolve("pki");
    }

    private static void checkDirectory(Path root) throws IOException {
        if (!Files.isDirectory(root, LinkOption.NOFOLLOW_LINKS)
                || !Files.getPosixFilePermissions(root, LinkOption.NOFOLLOW_LINKS).equals(DIRECTORY_PERMISSIONS)) {
            throw new IOException("PKI state requires a private directory");
        }
    }

    public record Config(String endpoint, String mount, String role, String anchors, boolean autoRenew, int renewalHours) {}
    record Credential(String key, String chain, String source, String state, String reason, Instant revokedAt) {}
    record Pending(String key, String publicKey, String csr) {}
    public record Entry(Instant at, String operation, String outcome, String detail) {}
    record State(Config config, Credential credential, Pending pending, List<Entry> history,
                 int renewalFailures, Instant retryAt) {
        static State empty() { return new State(null, null, null, List.of(), 0, null); }

        State record(Instant now, String operation, String outcome, String detail) {
            var entries = new ArrayList<Entry>();
            entries.add(new Entry(now, operation, outcome, detail));
            entries.addAll(history.stream().limit(49).toList());
            return new State(config, credential, pending, List.copyOf(entries), renewalFailures, retryAt);
        }
    }
}
