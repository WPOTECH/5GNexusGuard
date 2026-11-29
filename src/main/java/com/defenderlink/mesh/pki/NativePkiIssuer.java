package com.defenderlink.mesh.pki;

import com.defenderlink.mesh.identity.NodeIdentity;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import org.bouncycastle.asn1.edec.EdECObjectIdentifiers;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.openssl.PEMParser;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.eclipse.microprofile.config.ConfigProvider;

import java.io.ByteArrayOutputStream;
import java.io.OutputStream;
import java.io.StringReader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.List;

@ApplicationScoped
public class NativePkiIssuer {
    private static final String CLIENT_AUTH = "1.3.6.1.5.5.7.3.2";
    private static final String IKE_AUTH = "1.3.6.1.5.5.8.2.2";

    @Inject PkiService pki;
    @Inject NodeIdentity node;

    public record Issued(String profile, String identity, String chain, String fingerprint, Instant expiresAt) {}

    synchronized Issued issue(String profile, String suppliedCsr) throws Exception {
        if (!List.of("aa", "ike").contains(profile)) throw new PkiService.Rejected("Unknown native PKI profile.");
        var config = ConfigProvider.getConfig();
        var prefix = "mesh.pki.native." + profile + ".";
        String dns = config.getOptionalValue(prefix + "dns", String.class).orElse("");
        String mount = config.getOptionalValue(prefix + "mount", String.class).orElse("");
        String role = config.getOptionalValue(prefix + "role", String.class).orElse("");
        var trust = config.getOptionalValue(prefix + "issuer-ca-file", String.class);
        if (dns.length() > 253 || !dns.matches("(?i)[a-z0-9-]+(?:\\.[a-z0-9-]+)+")
                || !mount.matches("[A-Za-z0-9][A-Za-z0-9_-]{0,63}")
                || !role.matches("[A-Za-z0-9][A-Za-z0-9_-]{0,63}") || trust.isEmpty()) {
            throw new PkiService.Rejected("Configure the native Vault role, exact DNS identity and issuer CA.");
        }
        String csr;
        SubjectPublicKeyInfo key;
        if ("aa".equals(profile)) {
            if (suppliedCsr != null) throw new PkiService.Rejected("AA requests must use the local mesh identity.");
            key = new SubjectPublicKeyInfo(new AlgorithmIdentifier(EdECObjectIdentifiers.id_Ed25519),
                    node.getPublicKeyBytes());
            csr = Certificates.csr(dns, key, nodeSigner());
        } else {
            var request = ikeRequest(dns, suppliedCsr);
            key = request.getSubjectPublicKeyInfo();
            csr = Certificates.pem("CERTIFICATE REQUEST", request.getEncoded());
        }
        var anchors = Certificates.parse(Files.readString(Path.of(trust.orElseThrow())));
        var response = pki.vault().sign(new PkiStore.Config("", mount, role, "", false, 1), csr, dns);
        var chain = Certificates.trustedChain(Certificates.parse(response), anchors, Instant.now());
        var leaf = chain.getFirst();
        validateLeaf(profile, dns, key.getEncoded(), leaf);
        return new Issued(profile, dns, Certificates.pemChain(chain), Certificates.fingerprint(leaf),
                leaf.getNotAfter().toInstant());
    }

    private ContentSigner nodeSigner() {
        return new ContentSigner() {
            private final ByteArrayOutputStream message = new ByteArrayOutputStream();
            public AlgorithmIdentifier getAlgorithmIdentifier() { return new AlgorithmIdentifier(EdECObjectIdentifiers.id_Ed25519); }
            public OutputStream getOutputStream() { return message; }
            public byte[] getSignature() { return node.sign(message.toByteArray()); }
        };
    }

    static PKCS10CertificationRequest ikeRequest(String dns, String pem) throws Exception {
        if (pem == null || pem.length() > 16_384) throw new PkiService.Rejected("Provide a bounded IKE CSR.");
        try (var parser = new PEMParser(new StringReader(pem))) {
            if (parser.readObject() instanceof PKCS10CertificationRequest request && parser.readObject() == null
                    && request.getSubject().equals(new X500Name("CN=" + dns))
                    && exactRequestedDns(request, dns)
                    && request.isSignatureValid(new JcaContentVerifierProviderBuilder().build(request.getSubjectPublicKeyInfo()))) {
                return request;
            }
        }
        throw new PkiService.Rejected("IKE CSR must be signed by its key and request the configured DNS identity.");
    }

    private static boolean exactRequestedDns(PKCS10CertificationRequest request, String dns) {
        var extensions = request.getRequestedExtensions();
        var name = extensions == null ? null : GeneralNames.fromExtensions(extensions,
                org.bouncycastle.asn1.x509.Extension.subjectAlternativeName);
        return name != null && name.getNames().length == 1 && name.getNames()[0].getTagNo() == GeneralName.dNSName
                && dns.equalsIgnoreCase(name.getNames()[0].getName().toString());
    }

    static void validateLeaf(String profile, String dns, byte[] key, X509Certificate leaf) throws Exception {
        var usage = leaf.getKeyUsage();
        var extended = leaf.getExtendedKeyUsage();
        var names = leaf.getSubjectAlternativeNames();
        boolean purpose = "aa".equals(profile) ? extended != null && extended.contains(CLIENT_AUTH)
                : extended == null || extended.contains(IKE_AUTH);
        if (!purpose || leaf.getExtensionValue("2.5.29.19") == null || leaf.getBasicConstraints() != -1 || usage == null || usage.length == 0 || !usage[0]
                || names == null || names.size() != 1 || names.stream().noneMatch(
                name -> Integer.valueOf(2).equals(name.get(0)) && dns.equalsIgnoreCase(String.valueOf(name.get(1))))
                || !MessageDigest.isEqual(key, leaf.getPublicKey().getEncoded())) {
            throw new CertificateException("Vault leaf violates the native identity or usage profile");
        }
    }
}
