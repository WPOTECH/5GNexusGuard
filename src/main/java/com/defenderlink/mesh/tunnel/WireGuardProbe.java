package com.defenderlink.mesh.tunnel;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.concurrent.TimeUnit;

/** Collects only public, per-peer kernel evidence for an app-owned WireGuard interface. */
public final class WireGuardProbe {
    private WireGuardProbe() {}

    public record Observation(String status, String peerPublicKey, String endpoint, String allowedIps,
                              Instant lastHandshake, String receivedBytes, String sentBytes, Instant observedAt) {}

    public static Observation observe(String name, String localKey) {
        try {
            if (!matchesInterface(name, localKey)) return unavailable();
            var observation = parse(read(name, "latest-handshakes"), read(name, "transfer"),
                    read(name, "endpoints"), read(name, "allowed-ips"), Instant.now());
            return localKey.equals(read(name, "public-key")) ? observation : unavailable();
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            return unavailable();
        } catch (IOException | IllegalArgumentException unavailable) {
            return unavailable();
        }
    }

    static boolean matchesInterface(String name, String localKey) throws IOException, InterruptedException {
        return name != null && name.matches("[A-Za-z0-9_-]{1,15}")
                && localKey != null && localKey.matches("[A-Za-z0-9+/]{43}=")
                && localKey.equals(read(name, "public-key"));
    }

    static Observation parse(String handshake, String transfer, String endpoints, String allowed, Instant at) {
        try {
            String[] h = row(handshake, 2);
            String[] t = row(transfer, 3);
            String[] e = row(endpoints, 2);
            String[] a = row(allowed, 2);
            if (!h[0].matches("[A-Za-z0-9+/]{43}=") || !h[0].equals(t[0])
                    || !h[0].equals(e[0]) || !h[0].equals(a[0])) return unavailable();
            long seconds = Long.parseLong(h[1]);
            if (seconds < 0 || seconds > at.getEpochSecond()) return unavailable();
            Instant last = seconds == 0 ? null : Instant.ofEpochSecond(seconds);
            return new Observation(last == null ? "NO_HANDSHAKE" : "HANDSHAKE_OBSERVED", h[0], e[1], a[1], last,
                    Long.toUnsignedString(Long.parseUnsignedLong(t[1])),
                    Long.toUnsignedString(Long.parseUnsignedLong(t[2])), at);
        } catch (IllegalArgumentException malformed) {
            return unavailable();
        }
    }

    private static Observation unavailable() {
        return new Observation("UNAVAILABLE", null, null, null, null, null, null, Instant.now());
    }

    private static String[] row(String value, int fields) {
        if (value.contains("\n")) throw new IllegalArgumentException("Expected one WireGuard peer");
        var parts = value.strip().split("\\s+", fields);
        if (parts.length != fields) throw new IllegalArgumentException("Missing WireGuard fields");
        return parts;
    }

    private static String read(String name, String field) throws IOException, InterruptedException {
        // Do not use 'wg show dump', which contains the interface private key.
        var child = new ProcessBuilder("wg", "show", name, field)
                .redirectError(ProcessBuilder.Redirect.DISCARD).start();
        try {
            if (!child.waitFor(500, TimeUnit.MILLISECONDS) || child.exitValue() != 0) {
                throw new IOException("Could not inspect WireGuard interface");
            }
            try (var stream = child.getInputStream()) {
                byte[] bytes = stream.readNBytes(4097);
                if (bytes.length > 4096) throw new IOException("Unexpected WireGuard output");
                return new String(bytes, StandardCharsets.US_ASCII).strip();
            }
        } finally {
            if (child.isAlive()) child.destroyForcibly();
        }
    }
}
