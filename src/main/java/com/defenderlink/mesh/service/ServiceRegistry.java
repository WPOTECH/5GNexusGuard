package com.defenderlink.mesh.service;

import com.defenderlink.mesh.identity.NodeIdentity;
import com.defenderlink.mesh.ledger.consensus.RaftConsensus;
import com.defenderlink.mesh.ledger.model.LedgerEntry.*;
import com.defenderlink.mesh.ledger.model.ServiceLease;
import com.defenderlink.mesh.ledger.store.LedgerStore;
import com.defenderlink.mesh.ledger.store.LedgerStore.ServiceRecord;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;

import java.time.Instant;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

@ApplicationScoped
public class ServiceRegistry {
    @Inject NodeIdentity identity;
    @Inject LedgerStore ledger;
    @Inject RaftConsensus raft;

    private final AtomicInteger nextProxyPort = new AtomicInteger(15000);

    public synchronized ServiceRecord exposeService(String id, String protocol, String bind,
                                                      List<String> peers, Integer leaseMinutes, String requestedMode) {
        boolean nativeAccess = ServiceLease.DUAL_TUNNEL.equals(requestedMode);
        if (requestedMode != null && !nativeAccess && !ServiceLease.STANDARD.equals(requestedMode)) {
            throw new IllegalArgumentException("Choose STANDARD or DUAL_TUNNEL.");
        }
        boolean validResource = nativeAccess ? ServiceLease.NATIVE_BIND.equals(bind) : ServiceLease.localResource(bind);
        if (!ServiceLease.serviceId(id) || !"tcp".equals(protocol) || !validResource
                || !ServiceLease.peers(peers) || peers.isEmpty()) {
            throw new IllegalArgumentException("Choose a service ID, the resource address supported by this mode, and registered peers.");
        }
        if (leaseMinutes == null || leaseMinutes < 1 || leaseMinutes > 1440) {
            throw new IllegalArgumentException("Choose a lease of 1 to 1440 minutes.");
        }
        if (peers.stream().anyMatch(peer -> ledger.getNode(peer).filter(LedgerStore.NodeRecord::active).isEmpty())) {
            throw new IllegalArgumentException("All selected peers must be registered and active.");
        }
        String owner = identity.getNodeId();
        var previous = ledger.getService(id).orElse(null);
        if (previous != null && !owner.equals(previous.ownerNodeId())) {
            throw new IllegalArgumentException("This service ID belongs to another node.");
        }
        String mode = nativeAccess ? ServiceLease.DUAL_TUNNEL : ServiceLease.STANDARD;
        if (previous != null && !mode.equals(ServiceLease.mode(previous.policy()))) {
            throw new IllegalArgumentException("A service ID cannot be republished in another mode.");
        }
        var now = Instant.now();
        int port = nativeAccess ? 8080 : previous == null ? nextProxyPort.getAndIncrement() : previous.assignedPort();
        if (!ServiceLease.port(port)) throw new IllegalStateException("Service port capacity exhausted.");
        var policy = new ServicePolicy(true, null, null, now.plusSeconds(60L * leaseMinutes), nativeAccess ? mode : null);
        peers = List.copyOf(peers);
        var draft = new ServiceExpose(owner, id, protocol, bind, port, peers, policy, now, null);
        var entry = new ServiceExpose(owner, id, protocol, bind, port, peers, policy, now,
                identity.sign(ServiceLease.signingBytes(draft)));
        raft.submitEntry(entry).join();
        return new ServiceRecord(id, owner, protocol, bind, port, peers, policy, now, true);
    }

    public void revokeService(String id, String reason) {
        var service = ledger.getService(id).orElseThrow(() -> new IllegalArgumentException("Service not found."));
        String owner = identity.getNodeId();
        if (!owner.equals(service.ownerNodeId()) || reason == null || reason.length() > 160) {
            throw new IllegalArgumentException("Only the service owner can revoke access with a valid reason.");
        }
        var now = Instant.now();
        var draft = new ServiceRevoke(owner, id, reason, now, null);
        raft.submitEntry(new ServiceRevoke(owner, id, reason, now, identity.sign(ServiceLease.signingBytes(draft)))).join();
    }

    public List<ServiceRecord> getAccessibleServices() {
        return ledger.getServicesForNode(identity.getNodeId()).stream()
                .filter(service -> ServiceLease.permits(service, service.ownerNodeId(), identity.getNodeId(), Instant.now()))
                .toList();
    }

    public List<ServiceRecord> getExposedServices() {
        return ledger.getServicesByOwner(identity.getNodeId());
    }

    public ServiceRecord getService(String serviceId) {
        return ledger.getService(serviceId).filter(ServiceRecord::active).orElse(null);
    }
}
