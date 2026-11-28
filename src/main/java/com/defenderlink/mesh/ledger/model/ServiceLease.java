package com.defenderlink.mesh.ledger.model;

import com.defenderlink.mesh.identity.NodeIdentity;
import com.defenderlink.mesh.ledger.model.LedgerEntry.*;
import com.defenderlink.mesh.ledger.store.LedgerStore.ServiceRecord;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.time.Instant;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;

/** Canonical owner-signed service scope carried in the existing ledger entries. */
public final class ServiceLease {
    public static final String STANDARD = "STANDARD";
    public static final String DUAL_TUNNEL = "DUAL_TUNNEL";
    public static final String NATIVE_BIND = "10.80.0.2:8080";
    public static final String NATIVE_RESOURCE = "tcp:" + NATIVE_BIND;

    private ServiceLease() {}

    public static byte[] signingBytes(LedgerEntry entry) {
        return fields("5gnexusguard/service/v1", entry.type(), entry.authorNodeId(), entry.timestamp().toString(),
                switch (entry) {
                    case ServiceExpose expose -> fields(expose.serviceId(), expose.protocol(), expose.localBind(),
                            expose.assignedPort(), expose.allowedNodes(), policy(expose.policy()));
                    case ServiceUpdate update -> fields(update.serviceId(), update.allowedNodes(), policy(update.policy()));
                    case ServiceRevoke revoke -> fields(revoke.serviceId(), revoke.reason());
                    default -> throw new IllegalArgumentException("Expected a service entry");
                });
    }

    public static boolean verified(LedgerEntry entry) {
        try {
            if (!nodeId(entry.authorNodeId()) || entry.signature() == null || entry.signature().length != 64) return false;
            boolean valid = switch (entry) {
                case ServiceExpose e -> serviceId(e.serviceId()) && "tcp".equals(e.protocol())
                        && validResource(e.localBind(), e.assignedPort(), e.policy()) && peers(e.allowedNodes())
                        && validWindow(e.policy(), e.timestamp());
                case ServiceUpdate e -> serviceId(e.serviceId()) && peers(e.allowedNodes()) && validWindow(e.policy(), e.timestamp())
                        && STANDARD.equals(mode(e.policy()));
                case ServiceRevoke e -> serviceId(e.serviceId()) && e.reason() != null && e.reason().length() <= 160;
                default -> false;
            };
            return valid && NodeIdentity.verify(signingBytes(entry), entry.signature(),
                    HexFormat.of().parseHex(entry.authorNodeId()));
        } catch (RuntimeException malformed) {
            return false;
        }
    }

    public static boolean permits(ServiceRecord service, String owner, String peer, Instant now) {
        return permitsMode(service, owner, peer, now, STANDARD);
    }

    public static boolean permitsNative(ServiceRecord service, String owner, String peer, Instant now) {
        return permitsMode(service, owner, peer, now, DUAL_TUNNEL);
    }

    public static String mode(ServicePolicy policy) {
        return policy == null || policy.accessMode() == null ? STANDARD : policy.accessMode();
    }

    private static boolean permitsMode(ServiceRecord service, String owner, String peer, Instant now, String requiredMode) {
        return service != null && service.active() && owner.equals(service.ownerNodeId())
                && "tcp".equals(service.protocol()) && boundedPolicy(service.policy())
                && requiredMode.equals(mode(service.policy()))
                && validResource(service.localBind(), service.assignedPort(), service.policy())
                && now.isBefore(service.policy().expiresAt()) && service.allowedNodes().contains(peer);
    }

    private static boolean validResource(String bind, int port, ServicePolicy policy) {
        return switch (mode(policy)) {
            case STANDARD -> localResource(bind) && port(port);
            case DUAL_TUNNEL -> NATIVE_BIND.equals(bind) && port == 8080;
            default -> false;
        };
    }

    public static boolean serviceId(String value) { return value != null && value.matches("[a-zA-Z0-9._-]{1,64}"); }
    public static boolean nodeId(String value) { return value != null && value.matches("[0-9a-f]{64}"); }
    public static boolean port(int value) { return value > 0 && value <= 65535; }
    public static boolean localResource(String value) {
        return value != null && value.matches("127\\.0\\.0\\.1:[1-9][0-9]{0,4}")
                && port(Integer.parseInt(value.substring("127.0.0.1:".length())));
    }

    public static boolean peers(List<String> peers) {
        return peers != null && peers.size() <= 128 && peers.stream().allMatch(ServiceLease::nodeId)
                && new HashSet<>(peers).size() == peers.size();
    }

    private static boolean boundedPolicy(ServicePolicy policy) {
        return policy != null && policy.encrypted() && policy.expiresAt() != null
                && policy.maxBandwidth() == null && policy.maxConcurrentConns() == null;
    }

    private static boolean validWindow(ServicePolicy policy, Instant issued) {
        return issued != null && boundedPolicy(policy) && policy.expiresAt().isAfter(issued)
                && !policy.expiresAt().isAfter(issued.plusSeconds(86400));
    }

    private static byte[] policy(ServicePolicy policy) {
        if (policy.accessMode() == null) {
            // Keep the canonical bytes of already authenticated STANDARD records.
            return fields(policy.encrypted(), policy.maxBandwidth(), policy.maxConcurrentConns(), policy.expiresAt().toString());
        }
        return fields(policy.encrypted(), policy.maxBandwidth(), policy.maxConcurrentConns(),
                policy.expiresAt().toString(), policy.accessMode());
    }

    public static byte[] fields(Object... values) {
        var bytes = new ByteArrayOutputStream();
        try (var data = new DataOutputStream(bytes)) {
            for (Object value : values) {
                switch (value) {
                    case null -> data.writeByte(0);
                    case String field -> { data.writeByte(1); data.writeUTF(field); }
                    case Integer field -> { data.writeByte(2); data.writeInt(field); }
                    case Boolean field -> { data.writeByte(3); data.writeBoolean(field); }
                    case List<?> field -> {
                        data.writeByte(4); data.writeInt(field.size());
                        for (var member : field) data.writeUTF((String) member);
                    }
                    case byte[] field -> { data.writeByte(5); data.writeInt(field.length); data.write(field); }
                    default -> throw new IllegalArgumentException("Unsupported signature field");
                }
            }
        } catch (IOException e) {
            throw new IllegalArgumentException("Could not encode signature data", e);
        }
        return bytes.toByteArray();
    }
}
