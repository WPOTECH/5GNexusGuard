package com.defenderlink.mesh.pki;

import io.quarkus.tls.runtime.KeyStoreAndKeyCertOptions;
import io.quarkus.tls.runtime.KeyStoreProvider;
import io.smallrye.common.annotation.Identifier;
import io.vertx.core.Vertx;
import io.vertx.core.buffer.Buffer;
import io.vertx.core.net.PemKeyCertOptions;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import org.eclipse.microprofile.config.inject.ConfigProperty;

import java.time.Instant;
import java.util.Optional;

@ApplicationScoped
@Identifier(ManagedKeyStore.NAME)
public class ManagedKeyStore implements KeyStoreProvider {
    static final String NAME = "pki-managed";

    @Inject PkiStore store;
    @ConfigProperty(name = "mesh.pki.bootstrap-cert") Optional<String> bootstrapCert;
    @ConfigProperty(name = "mesh.pki.bootstrap-key") Optional<String> bootstrapKey;
    @ConfigProperty(name = "quarkus.http.tls-configuration-name") Optional<String> listener;

    @Override
    public KeyStoreAndKeyCertOptions getKeyStore(Vertx vertx) {
        // Quarkus initializes named providers even if the HTTPS listener does not use them.
        if (listener.filter(NAME::equals).isEmpty()) return null;
        try {
            var credential = store.load().credential();
            var options = new PemKeyCertOptions();
            if (credential != null && "ACTIVE".equals(credential.state()) &&
                    Instant.now().isBefore(Certificates.parse(credential.chain()).getFirst().getNotAfter().toInstant())) {
                options.addCertValue(Buffer.buffer(credential.chain()));
                options.addKeyValue(Buffer.buffer(credential.key()));
            } else {
                options.addCertPath(bootstrapCert.orElseThrow());
                options.addKeyPath(bootstrapKey.orElseThrow());
            }
            return new KeyStoreAndKeyCertOptions(options.loadKeyStore(vertx), options);
        } catch (Exception error) {
            throw new IllegalStateException("Could not load the managed HTTPS credential", error);
        }
    }
}
