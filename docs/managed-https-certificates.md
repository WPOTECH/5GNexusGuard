# Managed HTTPS certificates

Open **Security → Certificate administration** to manage the certificate presented
by the 5GNexusGuard application HTTPS listener. The managed certificate is
associated with the deployment DNS name and displayed alongside the existing
Ed25519 node identity. Existing certificate-file monitoring still supports other
services.

## Deployment setup

Provide a valid deployment certificate and matching private key for the application
DNS name. This certificate serves the initial HTTPS connection and remains
available as a fallback when the managed certificate is deactivated. Keep its key
readable only by the application service. Use a dedicated CA for administrator
client certificates and issue a distinct identity to each administrator. Supply a
role mapping file such as `alice=pki-admin`. The Quarkus default maps the client
certificate CN. Every trusted client CA must be authorized to assert the mapped
administrator identities.

```properties
quarkus.http.tls-configuration-name=pki-managed
quarkus.http.ssl.client-auth=request
quarkus.http.insecure-requests=disabled
quarkus.http.auth.certificate-role-properties=/etc/5gnexusguard/admin-roles.properties
quarkus.tls.pki-managed.trust-store.pem.certs=/etc/5gnexusguard/admin-ca.pem

mesh.pki.service-dns=mesh.example.net
mesh.pki.bootstrap-cert=/etc/5gnexusguard/bootstrap-chain.pem
mesh.pki.bootstrap-key=/etc/5gnexusguard/bootstrap.key
mesh.pki.vault-origin=https://vault.example.net:8200
mesh.pki.vault-tls-ca=/etc/5gnexusguard/vault-transport-ca.pem
mesh.pki.vault-token-file=/etc/5gnexusguard/vault.token
```

Provide the Vault token through a private regular file with mode `0600`, owned
by the application service. The application rereads it for every CA request,
so a secret manager can replace it before expiration. Use a token limited to
`update` on the chosen `<mount>/sign/<role>` path and, to enable revocation,
`update` on `<mount>/revoke`. Scope the mount to this deployment as appropriate
because serial-based revocation is privileged across the mount. The Vault role
must permit the exact application DNS SAN, P-256 CSR keys, TLS server
authentication and digital signature. Keep certificate storage enabled so
serial status is available.

The pinned deployment origin and transport CA control where the server token is
sent. In the Security dashboard, save that same HTTPS origin, PKI mount, signing
role and issuing CA trust anchors. The issuing anchors validate issued service
certificates and are separate from both Vault transport trust and administrator
client trust. Use **Check Vault connectivity** to verify that the application
can reach the TLS-protected CA endpoint. The enrollment operation tests signing
permissions and verifies the returned chain against the configured issuing anchors.

## Operations

- **Enroll with Vault** creates a P-256 private key and CSR locally, then calls
  Vault's sign endpoint. The response must chain to configured trust, match
  the local public key and exact service DNS SAN, and have a current TLS
  server-auth validity period.
- **Automatically renew Vault certificates** uses the configured renewal
  threshold. Each renewal generates a new key. A failed attempt keeps the
  current credential and records the error and next eligible attempt. Retry
  delays start at one minute and cap at one hour. **Renew now** requests a
  fresh certificate immediately. If the credential expires, the next poll
  deactivates it and reloads the deployment certificate. TLS clients also
  enforce the certificate's signed expiry during connection setup.
- **Revoke certificate** requires a matching certificate fingerprint and an
  administrator-confirmed reason. The application deactivates the managed
  credential before calling Vault and reloads the deployment certificate.
  A failed CA call leaves revocation pending and keeps that credential
  deactivated. A positive CA revocation response records the CA timestamp.
  **Check CA status** reads the original certificate back from the issuing
  mount and can reconcile a confirmed revocation. The reason is retained in
  local history because Vault's serial-based revoke API does not accept it.
- **Generate local CSR** and **Validate and install chain** support external
  issuers. Leave the Vault origin blank for an import-only deployment.
  Submit the displayed public CSR through your issuer's workflow and import
  the returned PEM chain with the leaf first. The private key remains local.
  Automatic renewal and CA revocation are available only for certificates
  enrolled through the configured Vault engine.

State is stored under `mesh.data-dir/pki` in a private directory. Maintain
a single process per data directory and protect its backups as private key
material. The application replaces the state file atomically. Quarkus updates
the TLS configuration for new HTTPS connections, so certificate installation
does not require restarting the application. Established connections can
continue with their existing TLS session. A deployment using external
certificates may continue to use its own provisioning workflow and file
monitoring.

This integration manages the application HTTPS certificate. IPsec/strongSwan
credentials and any separate native AA mTLS services require their own
consumer-specific update workflow. CA revocation and local issuer trust
configuration do not change signed mesh authorization, peers, tunnels, or BPF
state. Issuer settings are bound to an installed certificate. During an active
installation, the dashboard allows changes to renewal settings only.

## Validation

Build the frontend and bundle its output into the application's static
resources as described in the README. Run `mvn package`, then run:

```bash
python3 scripts/test-pki-lifecycle.py --vault /path/to/vault
```

The test starts an isolated Vault PKI engine and the packaged application on
loopback. Add `--browser` when Python Playwright and Chromium are installed to
exercise the graphical CA setup, enrollment and inventory.

References: [Vault PKI HTTP API](https://developer.hashicorp.com/vault/api-docs/secret/pki)
and [Quarkus TLS registry](https://quarkus.io/guides/tls-registry-reference/).
