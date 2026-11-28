package com.defenderlink.mesh.proxy;

import com.defenderlink.mesh.identity.NodeIdentity;
import com.defenderlink.mesh.ledger.model.ServiceLease;
import com.defenderlink.mesh.ledger.store.LedgerStore;
import com.defenderlink.mesh.ledger.store.LedgerStore.ServiceRecord;
import io.quarkus.runtime.ShutdownEvent;
import io.quarkus.scheduler.Scheduled;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.event.Observes;
import jakarta.inject.Inject;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.net.*;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/** Service-side proxy for a negotiated WireGuard peer. */
@ApplicationScoped
public class EgressProxy {
    private static final Logger log = LoggerFactory.getLogger(EgressProxy.class);
    private static final int BUFFER_SIZE = 8192;
    private static final long GUARD_INSTALL_BUDGET_MS = 1_000;

    @Inject NodeIdentity identity;
    @Inject LedgerStore ledger;
    private final Map<String, Binding> bindings = new ConcurrentHashMap<>();

    @Scheduled(every = "1s", concurrentExecution = Scheduled.ConcurrentExecution.SKIP)
    void reconcile() {
        for (var binding : bindings.values()) {
            if (!permitted(binding)) stop(binding);
        }
    }

    void onStop(@Observes ShutdownEvent ignored) {
        for (var binding : bindings.values()) stop(binding);
    }

    public synchronized void startEgressOnInterface(String iface, String local, String peerAddress,
                                                     String peerId, ServiceRecord service) throws Exception {
        if (!authorized(service, peerId, Instant.now())) throw new IllegalStateException("Service lease is not authorized.");
        if (bindings.values().stream().anyMatch(binding -> binding.local.equals(local))) {
            throw new IllegalStateException("Tunnel address is already in use.");
        }
        var listener = new ServerSocket();
        String table = null;
        boolean installed = false;
        try {
            int port = service.assignedPort();
            long started = System.nanoTime();
            long remaining = Duration.between(Instant.now(), service.policy().expiresAt()).toMillis();
            table = StandardFirewall.install(iface, local, peerAddress, port, remaining - GUARD_INSTALL_BUDGET_MS);
            if (Duration.ofNanos(System.nanoTime() - started).toMillis() >= GUARD_INSTALL_BUDGET_MS) {
                throw new IllegalStateException("Kernel guard installation exceeded its reserved lease margin.");
            }
            listener.setReuseAddress(true);
            listener.bind(new InetSocketAddress(local, port));
            var binding = new Binding(listener, service, local, peerAddress, peerId, table);
            if (!permitted(binding)) throw new IllegalStateException("The service lease changed during activation.");
            bindings.put(key(service.serviceId(), local), binding);
            Thread.ofVirtual().name("standard-egress").start(() -> accept(binding));
            installed = true;
        } finally {
            if (!installed) {
                close(listener);
                removeGuard(table);
            }
        }
    }

    public synchronized void stopEgressOnInterface(String serviceId, String local) {
        var binding = bindings.get(key(serviceId, local));
        if (binding != null) stop(binding);
    }

    private synchronized void stop(Binding binding) {
        if (!bindings.remove(key(binding.service.serviceId(), binding.local), binding)) return;
        binding.active = false;
        close(binding.listener);
        binding.sockets.forEach(EgressProxy::close);
        removeGuard(binding.table);
    }

    public boolean hasEgress(String serviceId, String local) {
        var binding = bindings.get(key(serviceId, local));
        return binding != null && permitted(binding);
    }

    public boolean guardObserved(String serviceId, String local) {
        var binding = bindings.get(key(serviceId, local));
        return binding != null && permitted(binding) && StandardFirewall.present(binding.table);
    }

    private static String key(String serviceId, String local) { return serviceId + ":" + local; }

    private boolean authorized(ServiceRecord service, String peer, Instant now) {
        return ServiceLease.permits(service, identity.getNodeId(), peer, now)
                && ledger.getNode(peer).filter(LedgerStore.NodeRecord::active).isPresent();
    }

    private boolean permitted(Binding binding) {
        var current = ledger.getService(binding.service.serviceId()).orElse(null);
        return binding.active && authorized(current, binding.peerId, Instant.now())
                && current.equals(binding.service);
    }

    private void accept(Binding binding) {
        while (binding.active) {
            try {
                var inbound = binding.listener.accept();
                if (!binding.peerAddress.equals(inbound.getInetAddress().getHostAddress()) || !permitted(binding)) {
                    close(inbound);
                    continue;
                }
                binding.sockets.add(inbound);
                Thread.ofVirtual().name("standard-egress-session").start(() -> forward(inbound, binding));
            } catch (IOException error) {
                if (binding.active) {
                    log.warn("STANDARD listener failed for service {}", binding.service.serviceId());
                    stop(binding);
                }
                return;
            }
        }
    }

    private void forward(Socket inbound, Binding binding) {
        try (inbound; var resource = new Socket()) {
            binding.sockets.add(resource);
            try {
                if (!permitted(binding)) return;
                int port = Integer.parseInt(binding.service.localBind().split(":")[1]);
                resource.connect(new InetSocketAddress("127.0.0.1", port), 2000);
                var up = Thread.ofVirtual().start(() -> pipe(inbound, resource, binding));
                var down = Thread.ofVirtual().start(() -> pipe(resource, inbound, binding));
                up.join();
                down.join();
            } finally {
                binding.sockets.remove(resource);
            }
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
        } catch (IOException ignored) {
        } finally {
            binding.sockets.remove(inbound);
        }
    }

    private void pipe(Socket from, Socket to, Binding binding) {
        try {
            var input = from.getInputStream();
            var output = to.getOutputStream();
            var data = new byte[BUFFER_SIZE];
            int length;
            while (permitted(binding) && (length = input.read(data)) != -1) {
                if (!permitted(binding)) break;
                output.write(data, 0, length);
            }
        } catch (IOException ignored) {
        } finally {
            try { to.shutdownOutput(); } catch (IOException ignored) {}
        }
    }

    private static void close(AutoCloseable opened) {
        try { opened.close(); } catch (Exception ignored) {}
    }

    private static void removeGuard(String table) {
        try {
            StandardFirewall.remove(table);
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
        } catch (Exception error) {
            log.warn("Could not remove an owned STANDARD guard. Its expired permit remains closed.");
        }
    }

    private static final class Binding {
        final ServerSocket listener;
        final ServiceRecord service;
        final String local;
        final String peerAddress;
        final String peerId;
        final String table;
        final Set<Socket> sockets = ConcurrentHashMap.newKeySet();
        volatile boolean active = true;

        Binding(ServerSocket listener, ServiceRecord service, String local, String peerAddress, String peerId, String table) {
            this.listener = listener;
            this.service = service;
            this.local = local;
            this.peerAddress = peerAddress;
            this.peerId = peerId;
            this.table = table;
        }
    }
}
