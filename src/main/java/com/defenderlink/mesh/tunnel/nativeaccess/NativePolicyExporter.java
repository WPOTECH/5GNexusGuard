package com.defenderlink.mesh.tunnel.nativeaccess;

import com.defenderlink.mesh.identity.NodeIdentity;
import com.defenderlink.mesh.ledger.model.ServiceLease;
import com.defenderlink.mesh.ledger.store.LedgerStore;
import com.defenderlink.mesh.ledger.store.LedgerStore.ServiceRecord;
import io.quarkus.scheduler.Scheduled;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import org.eclipse.microprofile.config.inject.ConfigProperty;

import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.HexFormat;
import java.util.Optional;

@ApplicationScoped
public class NativePolicyExporter {
    @Inject LedgerStore ledger;
    @Inject NodeIdentity identity;

    @ConfigProperty(name = "mesh.native.v2.directory") Optional<String> directory;
    @ConfigProperty(name = "mesh.native.v2.operator-key") Optional<String> operatorKey;
    @ConfigProperty(name = "mesh.native.v2.supervisor-key") Optional<String> supervisorKey;
    @ConfigProperty(name = "mesh.native.service-id") Optional<String> service;
    @ConfigProperty(name = "mesh.native.client-node-id") Optional<String> client;

    private NativeV2Inbox inbox;
    private volatile String lastResult = "WAITING_FOR_APPROVAL";

    public record ExporterStatus(String state, String serviceId, String peerNodeId) {}

    public ExporterStatus status() {
        return new ExporterStatus(directory.isEmpty() ? "DISABLED" : lastResult,
                service.orElse(null), client.orElse(null));
    }

    @Scheduled(every = "PT1S", concurrentExecution = Scheduled.ConcurrentExecution.SKIP)
    void poll() {
        if (directory.isEmpty()) return;
        try {
            if (inbox == null) inbox = new NativeV2Inbox(
                    HexFormat.of().parseHex(operatorKey.orElseThrow()),
                    HexFormat.of().parseHex(supervisorKey.orElseThrow()),
                    service.orElseThrow(), client.orElseThrow(), identity, this::currentLease);
            if (inbox.poll(Path.of(directory.orElseThrow()))) lastResult = "APPROVAL_EXPORTED";
        } catch (InterruptedException stopped) {
            Thread.currentThread().interrupt();
            lastResult = "UNAVAILABLE";
        } catch (SecurityException denied) {
            lastResult = "APPROVAL_DENIED";
        } catch (Exception unavailable) {
            // IPC paths, signature contents, and pins stay out of application status and logs.
            lastResult = "UNAVAILABLE";
        }
    }

    private boolean currentLease(NativeIssuanceV2.Payload payload, long nowBoottimeNs) {
        var record = ledger.getService(payload.serviceId()).orElse(null);
        return service.filter(payload.serviceId()::equals).isPresent()
                && client.filter(payload.clientNodeId()::equals).isPresent()
                && identity.getNodeId().equals(payload.ownerNodeId())
                && withinLease(record, payload, nowBoottimeNs, Instant.now(),
                    registered(payload.ownerNodeId()), registered(payload.clientNodeId()));
    }

    private boolean registered(String id) {
        return ledger.getNode(id).filter(LedgerStore.NodeRecord::active).isPresent();
    }

    static boolean withinLease(ServiceRecord record, NativeIssuanceV2.Payload payload, long nowBoottimeNs,
                               Instant wall, boolean ownerRegistered, boolean clientRegistered) {
        if (!ownerRegistered || !clientRegistered || record == null || !record.serviceId().equals(payload.serviceId())
                || !ServiceLease.NATIVE_RESOURCE.equals(payload.resource())
                || !"IKEV2_ESP_WIREGUARD".equals(payload.transport())
                || !ServiceLease.permitsNative(record, payload.ownerNodeId(), payload.clientNodeId(), wall)
                || nowBoottimeNs <= 0 || nowBoottimeNs < payload.issuedBoottimeNs()
                || nowBoottimeNs >= payload.deadlineBoottimeNs()) return false;
        var approvalRemaining = Duration.ofNanos(payload.deadlineBoottimeNs() - nowBoottimeNs);
        return approvalRemaining.compareTo(Duration.between(wall, record.policy().expiresAt())) <= 0;
    }
}
