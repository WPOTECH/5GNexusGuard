package com.defenderlink.mesh.pki;

import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.ExtensionsGenerator;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.operator.ContentSigner;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.cert.*;
import java.time.Instant;
import java.util.*;

final class Certificates {
    private Certificates() {}

    static List<X509Certificate> parse(String pem) throws CertificateException {
        if (pem == null || pem.length() > 128 * 1024) throw new CertificateException("Certificate input is missing or too large");
        var certificates = CertificateFactory.getInstance("X.509")
                .generateCertificates(new ByteArrayInputStream(pem.getBytes(StandardCharsets.US_ASCII)));
        if (certificates.isEmpty() || certificates.size() > 10) throw new CertificateException("Expected a PEM certificate chain");
        return certificates.stream().map(X509Certificate.class::cast).toList();
    }

    static String pem(String type, byte[] bytes) {
        return "-----BEGIN " + type + "-----\n" +
                Base64.getMimeEncoder(64, new byte[]{'\n'}).encodeToString(bytes) +
                "\n-----END " + type + "-----\n";
    }

    static String pemChain(List<X509Certificate> certificates) throws CertificateEncodingException {
        var chain = new StringBuilder();
        for (var certificate : certificates) chain.append(pem("CERTIFICATE", certificate.getEncoded()));
        return chain.toString();
    }

    static String csr(String dns, KeyPair keys) throws Exception {
        return csr(dns, SubjectPublicKeyInfo.getInstance(keys.getPublic().getEncoded()),
                new JcaContentSignerBuilder("SHA256withECDSA").build(keys.getPrivate()));
    }

    static String csr(String dns, SubjectPublicKeyInfo publicKey,
                      ContentSigner signer) throws Exception {
        var extensions = new ExtensionsGenerator();
        extensions.addExtension(Extension.subjectAlternativeName, false,
                new GeneralNames(new GeneralName(GeneralName.dNSName, dns)));
        var builder = new org.bouncycastle.pkcs.PKCS10CertificationRequestBuilder(new X500Name("CN=" + dns), publicKey);
        builder.addAttribute(PKCSObjectIdentifiers.pkcs_9_at_extensionRequest, extensions.generate());
        return pem("CERTIFICATE REQUEST", builder.build(signer).getEncoded());
    }

    static List<X509Certificate> validate(List<X509Certificate> chain, List<X509Certificate> anchors,
                                         String dns, PublicKey publicKey, PrivateKey privateKey, Instant now)
            throws Exception {
        var leaf = chain.getFirst();
        leaf.checkValidity(Date.from(now));
        // Require exact deployment DNS and a TLS leaf with no extra SAN identities.
        var names = leaf.getSubjectAlternativeNames();
        var usage = leaf.getKeyUsage();
        var extended = leaf.getExtendedKeyUsage();
        if (leaf.getBasicConstraints() != -1 || usage == null || usage.length == 0 || !usage[0]
                || extended == null || !extended.contains("1.3.6.1.5.5.7.3.1")
                || names == null || names.size() != 1 || names.stream().noneMatch(
                        name -> Integer.valueOf(2).equals(name.get(0)) && dns.equalsIgnoreCase(String.valueOf(name.get(1))))) {
            throw new CertificateException("Expected a server-auth leaf for " + dns);
        }
        if (!MessageDigest.isEqual(leaf.getPublicKey().getEncoded(), publicKey.getEncoded())) {
            throw new CertificateException("Certificate public key differs from the local CSR");
        }
        var signature = Signature.getInstance("SHA256withECDSA");
        byte[] probe = "5GNexusGuard TLS key pair check".getBytes(StandardCharsets.US_ASCII);
        signature.initSign(privateKey);
        signature.update(probe);
        var signed = signature.sign();
        signature.initVerify(leaf.getPublicKey());
        signature.update(probe);
        if (!signature.verify(signed)) throw new CertificateException("Certificate does not match the local private key");

        return trustedChain(chain, anchors, now);
    }

    static List<X509Certificate> trustedChain(List<X509Certificate> chain, List<X509Certificate> anchors,
                                              Instant now) throws Exception {
        var leaf = chain.getFirst();
        leaf.checkValidity(Date.from(now));
        var trusted = new HashSet<TrustAnchor>();
        for (var anchor : anchors) {
            anchor.checkValidity(Date.from(now));
            if (anchor.getBasicConstraints() < 0) throw new CertificateException("Trust anchor must be a CA certificate");
            trusted.add(new TrustAnchor(anchor, null));
        }
        var selector = new X509CertSelector();
        selector.setCertificate(leaf);
        var params = new PKIXBuilderParameters(trusted, selector);
        params.setDate(Date.from(now));
        // Status for Vault-issued credentials is queried separately using the issuing mount.
        params.setRevocationEnabled(false);
        params.addCertStore(CertStore.getInstance("Collection", new CollectionCertStoreParameters(chain)));
        var path = (PKIXCertPathBuilderResult) CertPathBuilder.getInstance("PKIX").build(params);
        var result = new ArrayList<>(path.getCertPath().getCertificates().stream().map(X509Certificate.class::cast).toList());
        result.add(path.getTrustAnchor().getTrustedCert());
        return List.copyOf(result);
    }

    static String fingerprint(X509Certificate cert) throws Exception {
        return HexFormat.ofDelimiter(":").formatHex(MessageDigest.getInstance("SHA-256").digest(cert.getEncoded()));
    }

    static String vaultSerial(X509Certificate cert) {
        var serial = cert.getSerialNumber().toString(16);
        if ((serial.length() & 1) != 0) serial = "0" + serial;
        return serial.replaceAll("(..)(?!$)", "$1:");
    }
}
