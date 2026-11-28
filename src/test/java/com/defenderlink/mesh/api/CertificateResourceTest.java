package com.defenderlink.mesh.api;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.cert.CertificateFactory;
import java.time.Instant;
import java.time.temporal.ChronoUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

class CertificateResourceTest {
    private static final String INITIAL_CERTIFICATE = """
            -----BEGIN CERTIFICATE-----
            MIIBIzCB1qADAgECAgkA0u2BrUIUk+kwBQYDK2VwMCYxJDAiBgNVBAMTG0NlcnRp
            ZmljYXRlIE1vbml0b3IgRml4dHVyZTAeFw0zMDAxMDEwMDAwMDBaFw0zMDAzMDIw
            MDAwMDBaMCYxJDAiBgNVBAMTG0NlcnRpZmljYXRlIE1vbml0b3IgRml4dHVyZTAq
            MAUGAytlcAMhAH7LtLHveMgikz8BfI9mFJr4q60bDLnYSNpVHRPWLEBPoyEwHzAd
            BgNVHQ4EFgQU3MQSvb8QSsaZhBo/Vep4gU/qn9cwBQYDK2VwA0EAnlatJmUJAnBQ
            5ktEDEzggFHzpjGWkdfrcYHZ+LEvMCr1ZBeAZaqCcP8N31aR12fyiqiaUpVsyILf
            Yxz0WJQtCA==
            -----END CERTIFICATE-----
            """;
    private static final String RENEWED_CERTIFICATE = """
            -----BEGIN CERTIFICATE-----
            MIIBIjCB1aADAgECAghyW8texeROUTAFBgMrZXAwJjEkMCIGA1UEAxMbQ2VydGlm
            aWNhdGUgTW9uaXRvciBGaXh0dXJlMB4XDTMwMDEwMTAwMDAwMFoXDTMwMDUzMTAw
            MDAwMFowJjEkMCIGA1UEAxMbQ2VydGlmaWNhdGUgTW9uaXRvciBGaXh0dXJlMCow
            BQYDK2VwAyEAd5g1YSskX7sB/ovf/qleR3UcQ0aJZz4Bwf3Myp4njVGjITAfMB0G
            A1UdDgQWBBSeg/5IDB+L9qsyCfZJHCDcqq6STTAFBgMrZXADQQD0jZnIVLa7Ip/+
            b6SNSiZBOmHdgH/Bg2pU4wSMHcf1cMcbt+SyWR8+X0/3WwsJFhijWVPPGjmnlESM
            RAaw/LsB
            -----END CERTIFICATE-----
            """;

    @TempDir Path directory;

    @Test
    void reportsValidityBoundariesAndDetectsReplacement() throws Exception {
        var path = directory.resolve("gateway.crt");
        var entry = "Gateway=" + path;
        Instant now = Instant.parse("2030-01-01T00:00:00Z");
        Instant expiry = now.plus(60, ChronoUnit.DAYS);
        Files.writeString(path, INITIAL_CERTIFICATE);

        assertEquals("NOT_YET_VALID", CertificateResource.inspect(entry, now.minusSeconds(1)).state());
        assertEquals("VALID", CertificateResource.inspect(entry, now).state());
        assertEquals("RENEWAL_DUE", CertificateResource.inspect(entry, expiry.minus(30, ChronoUnit.DAYS)).state());
        assertEquals("EXPIRED", CertificateResource.inspect(entry, expiry).state());

        var renewedExpiry = expiry.plus(90, ChronoUnit.DAYS);
        var renewed = CertificateFactory.getInstance("X.509").generateCertificate(
                new ByteArrayInputStream(RENEWED_CERTIFICATE.getBytes(StandardCharsets.US_ASCII)));
        Files.write(path, renewed.getEncoded());
        var state = CertificateResource.inspect(entry, expiry);
        assertEquals("VALID", state.state());
        assertEquals(renewedExpiry, state.notAfter());
    }

    @Test
    void reportsMissingOrUnreadableCertificateWithoutReturningItsPath() throws Exception {
        var path = directory.resolve("gateway.der");
        var missing = CertificateResource.inspect("Gateway=" + path, Instant.EPOCH);
        assertEquals("Gateway", missing.label());
        assertEquals("UNAVAILABLE", missing.state());
        assertNull(missing.notAfter());
        Files.writeString(path, "not a certificate");
        assertEquals(missing, CertificateResource.inspect("Gateway=" + path, Instant.EPOCH));
        assertEquals("UNAVAILABLE", CertificateResource.inspect("Gateway=relative.pem", Instant.EPOCH).state());
    }

}
