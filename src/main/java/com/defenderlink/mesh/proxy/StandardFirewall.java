package com.defenderlink.mesh.proxy;

import com.defenderlink.mesh.ledger.model.ServiceLease;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.UUID;
import java.util.concurrent.TimeUnit;

/** A disposable input guard for a single owned STANDARD listener. */
final class StandardFirewall {
    private StandardFirewall() {}

    static String install(String iface, String local, String peer, int port, long milliseconds) throws Exception {
        if (iface == null || !iface.matches("[a-zA-Z0-9_-]{1,15}") || !ipv4(local) || !ipv4(peer)
                || !ServiceLease.port(port) || milliseconds <= 0 || milliseconds > 86_400_000) {
            throw new IllegalArgumentException("Invalid STANDARD kernel scope.");
        }
        String table = "nexus_std_" + UUID.randomUUID().toString().replace("-", "");
        run("""
                add table inet %s
                add set inet %s permit { type ipv4_addr; flags timeout; }
                add element inet %s permit { %s timeout %dms }
                add chain inet %s egress_input { type filter hook input priority -10; policy accept; }
                add rule inet %s egress_input ip daddr %s tcp dport %d iif != "%s" drop
                add rule inet %s egress_input ip daddr %s tcp dport %d ip saddr != @permit drop
                """.formatted(table, table, table, peer, milliseconds, table, table, local, port, iface,
                table, local, port));
        return table;
    }

    static void remove(String table) throws Exception {
        if (table != null && table.matches("nexus_std_[0-9a-f]{32}")) run("delete table inet " + table + "\n");
    }

    static boolean present(String table) {
        if (table == null || !table.matches("nexus_std_[0-9a-f]{32}")) return false;
        try {
            run("list table inet " + table + "\n");
            return true;
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            return false;
        } catch (Exception unavailable) {
            return false;
        }
    }

    static boolean ipv4(String address) {
        if (address == null || !address.matches("(0|[1-9][0-9]{0,2})(\\.(0|[1-9][0-9]{0,2})){3}")) return false;
        for (String part : address.split("\\.")) if (Integer.parseInt(part) > 255) return false;
        return true;
    }

    private static void run(String batch) throws Exception {
        var process = new ProcessBuilder("nft", "-f", "-").redirectOutput(ProcessBuilder.Redirect.DISCARD)
                .redirectError(ProcessBuilder.Redirect.DISCARD).start();
        try {
            try (var input = process.getOutputStream()) { input.write(batch.getBytes(StandardCharsets.US_ASCII)); }
            if (!process.waitFor(5, TimeUnit.SECONDS) || process.exitValue() != 0) {
                throw new IOException("The scoped STANDARD nftables guard could not be applied.");
            }
        } finally {
            if (process.isAlive()) process.destroyForcibly();
        }
    }
}
