// SPDX-License-Identifier: Apache-2.0
package seckey;

import static java.nio.charset.StandardCharsets.US_ASCII;
import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.IOException;
import java.io.StringWriter;
import java.math.BigInteger;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.InvalidKeyException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collection;
import java.util.Date;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.cms.CMSAttributes;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.cms.CMSProcessableByteArray;
import org.bouncycastle.cms.CMSSignedData;
import org.bouncycastle.cms.CMSSignerDigestMismatchException;
import org.bouncycastle.cms.SignerInformation;
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoVerifierBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.openssl.jcajce.JcaPEMWriter;
import org.bouncycastle.openssl.jcajce.JcaPKCS8Generator;
import org.bouncycastle.openssl.jcajce.JcePEMEncryptorBuilder;
import org.bouncycastle.operator.DefaultDigestAlgorithmIdentifierFinder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

class SecKeySignerTest {

    private static final String BASE = "https://archive.example.com:8090/archive";
    private static final String DOC = "361A524A3ECB5459E0000800099245EC";
    private static final Duration TEN_MINUTES = Duration.ofMinutes(10);

    /** The parameters marked "Sign" in SAP's table for each command, besides accessMode, authId and expiration. */
    private static final Map<String, List<String>> SIGNED = new HashMap<>();
    static {
        for (String c : new String[] {"info", "get", "docGet", "search", "attrSearch"}) SIGNED.put(c, Arrays.asList("contRep", "docId"));
        SIGNED.put("create", Arrays.asList("contRep", "compId", "docId", "docProt", "scanPerformed"));
        SIGNED.put("mCreate", Arrays.asList("contRep", "docId", "docProt", "scanPerformed"));
        SIGNED.put("update", Arrays.asList("contRep", "compId", "docId", "scanPerformed"));
        SIGNED.put("append", Arrays.asList("contRep", "docId", "compId", "scanPerformed"));
        SIGNED.put("delete", Arrays.asList("contRep", "docId", "compId"));
    }

    private static KeyPair rsa;
    private static KeyPair dsa;
    private static X509Certificate rsaCert;
    private static X509Certificate dsaCert;
    private static SecKeySigner signer;

    @BeforeAll
    static void createKeys() throws Exception {
        rsa = keyPair("RSA", 2048);
        dsa = keyPair("DSA", 1024);
        rsaCert = certificate(rsa, "SHA256withRSA");
        dsaCert = certificate(dsa, "SHA1withDSA");
        signer = new SecKeySigner(rsa.getPrivate(), rsaCert, "MYAPP_PROD", "SHA256");
    }

    // What is signed

    @Test
    void signsTheTextFromSapsExample() throws Exception {
        SecKeySigner sap = new SecKeySigner(rsa.getPrivate(), rsaCert, "pawdf054_BCE_26", "SHA256");
        String url = sap.url(BASE, "get", params("contRep", "K1", "docId", DOC), utc("19981104091537"));

        assertTrue(url.startsWith(BASE + "?get&pVersion=0045&contRep=K1&docId=" + DOC
                + "&accessMode=r&authId=pawdf054_BCE_26&expiration=19981104091537&secKey="), url);
        assertTrue(verifies("K1" + DOC + "rpawdf054_BCE_2619981104091537", secKeyOf(url), rsaCert));
    }

    @ParameterizedTest
    @CsvSource({"info,r", "get,r", "docGet,r", "search,r", "attrSearch,r", "create,c", "mCreate,c", "append,u", "update,u", "delete,d"})
    void everyCommandIsAccepted(String command, String accessMode) throws Exception {
        Map<String, String> p = new LinkedHashMap<>();
        for (String name : SIGNED.get(command)) {
            if (!name.equals("scanPerformed")) p.put(name, "a_" + name);
        }
        if (command.equals("search")) p.put("compId", "data");
        if (command.equals("search") || command.equals("attrSearch")) p.put("pattern", "text");
        p.put("fromOffset", "0");   // a parameter that is never signed
        String url = signer.url(BASE, command, p, TEN_MINUTES);

        assertTrue(url.contains("&accessMode=" + accessMode + "&"), url);
        assertTrue(accepts(url, rsaCert), url);
    }

    @ParameterizedTest
    @CsvSource({"create,c", "mCreate,c", "append,u", "update,u"})
    void signsScanPerformedInUrlOrderForInterface47(String command, String mode) throws Exception {
        Map<String, String> p = params("docId", DOC, "scanPerformed", "false", "pVersion", "0047", "contRep", "A1");
        if (command.equals("append")) p.put("compId", "data");
        String url = signer.url(BASE, command, p, utc("20300101000000"));

        assertTrue(url.startsWith(BASE + "?" + command + "&pVersion=0047&docId=" + DOC + "&scanPerformed=false&contRep=A1&"));
        String expected = DOC + "falseA1" + (command.equals("append") ? "data" : "") + mode + "MYAPP_PROD20300101000000";
        assertTrue(verifies(expected, secKeyOf(url), rsaCert));
        assertFalse(accepts(url.replace("scanPerformed=false", "scanPerformed=true"), rsaCert));
    }

    @Test
    void preservesAnExplicitEmptyDocProtAndOmitsBodyFields() throws Exception {
        String url = signer.url(BASE, "create", params("contRep", "A1", "docId", DOC, "docProt", ""), TEN_MINUTES);
        assertTrue(url.contains("&docProt=&"));
        assertFalse(url.contains("&compId="));
        assertTrue(accepts(url, rsaCert));
    }

    @ParameterizedTest
    @ValueSource(strings = {"contRep=A1", "docId=" + DOC, "compId=data", "docProt=rud", "accessMode=c", "authId=MYAPP_PROD"})
    void changingASignedValueBreaksTheSecKey(String parameter) throws Exception {
        String url = signer.url(BASE, "create",
                params("contRep", "A1", "compId", "data", "docId", DOC, "docProt", "rud"), TEN_MINUTES);
        assertTrue(accepts(url, rsaCert));
        assertTrue(url.contains("&" + parameter + "&"), url);
        assertFalse(accepts(url.replace("&" + parameter + "&", "&" + parameter + "X&"), rsaCert));
    }

    @Test
    void changingTheExpiryBreaksTheSecKey() throws Exception {
        String url = signer.url(BASE, "info", params("contRep", "A1", "docId", DOC), utc("20300101000000"));
        assertTrue(accepts(url, rsaCert));
        assertFalse(accepts(url.replace("expiration=2030", "expiration=2031"), rsaCert));
    }

    @Test
    void componentAndVersionAreNotSignedWhenReading() throws Exception {
        String url = signer.url(BASE, "get", params("contRep", "A1", "docId", DOC, "compId", "data"), TEN_MINUTES);
        assertTrue(accepts(url.replace("compId=data", "compId=other").replace("pVersion=0045", "pVersion=0046"), rsaCert));
    }

    @Test
    void callerCanSetTheInterfaceVersion() throws Exception {
        String url = signer.url(BASE, "info", params("contRep", "A1", "docId", DOC, "pVersion", "0046"), TEN_MINUTES);
        assertTrue(url.startsWith(BASE + "?info&pVersion=0046&contRep=A1&docId="), url);
        assertTrue(accepts(url, rsaCert));
    }

    @Test
    void percentEncodedValuesAreSignedAsTheyStandInTheUrl() throws Exception {
        SecKeySigner dn = new SecKeySigner(rsa.getPrivate(), rsaCert, "CN=MyApp,OU=IT Dept", "SHA256");
        String url = dn.url(BASE, "info", params("contRep", "A1", "docId", DOC), utc("20300101000000"));

        assertTrue(url.contains("&authId=CN%3DMyApp,OU%3DIT%20Dept&"), url);
        assertTrue(verifies("A1" + DOC + "rCN%3DMyApp,OU%3DIT%20Dept20300101000000", secKeyOf(url), rsaCert));
    }

    @Test
    void signsUtf8AndLiteralPercentEscapesExactlyOnce() throws Exception {
        String url = signer.url(BASE, "get", params("docId", "Ž ~%20,*&#=+/", "contRep", "A1",
                "Content-Length", "42"), utc("20300101000000"));
        String encoded = "%C5%BD%20%7E%2520,%2A%26%23%3D%2B%2F";
        assertTrue(url.contains("&docId=" + encoded + "&contRep=A1&Content-Length=42&"));
        assertTrue(verifies(encoded + "A1rMYAPP_PROD20300101000000", secKeyOf(url), rsaCert));
    }

    @Test
    void neverSignsReplacementCharacters() {
        assertThrows(IllegalArgumentException.class, () -> signer.secKey("Ž"));
        assertThrows(IllegalArgumentException.class, () ->
                signer.url(BASE, "info", params("contRep", "A1", "docId", "\uD800"), TEN_MINUTES));
    }

    @Test
    void expiryIsUtcAndCountsFromNow() {
        Instant before = Instant.now();
        String url = signer.url(BASE, "info", params("contRep", "A1", "docId", DOC), TEN_MINUTES);
        Instant expires = utc(parameters(url).get("expiration"));

        assertFalse(expires.isBefore(before.plus(TEN_MINUTES).minusSeconds(1)), url);
        assertFalse(expires.isAfter(Instant.now().plus(TEN_MINUTES)), url);
    }

    @Test
    void commandsWithoutASecKeyAreRejected() {
        assertThrows(IllegalArgumentException.class, () -> signer.url(BASE, "serverInfo", params(), TEN_MINUTES));
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "/relative", "https:///archive", "file:///archive", BASE + "?x=1", BASE + "?",
            BASE + "#fragment", BASE + " path", "https://user:pass@archive.example.com", "http://localhost:65536"})
    void rejectsInvalidBaseUrls(String base) {
        assertThrows(IllegalArgumentException.class, () ->
                signer.url(base, "info", params("contRep", "A1", "docId", DOC), TEN_MINUTES));
    }

    @ParameterizedTest
    @ValueSource(strings = {"accessMode", "authId", "expiration", "secKey", "SECKEY", "AuthID", "PVersion", "DocId",
            "CompID", "scanperformed", "", "a&b", "x=y", "x%26y", "x#y", "x?y", "x y", "x\ny"})
    void rejectsReservedAmbiguousAndMalformedNames(String name) {
        assertThrows(IllegalArgumentException.class, () ->
                signer.url(BASE, "info", params("contRep", "A1", "docId", DOC, name, "extra"), TEN_MINUTES));
    }

    @Test
    void rejectsMissingOrInvalidParameters() {
        assertThrows(IllegalArgumentException.class, () -> signer.url(BASE, "info", params("docId", DOC), TEN_MINUTES));
        for (String id : Arrays.asList(null, "", "   ")) {
            assertThrows(IllegalArgumentException.class, () ->
                    signer.url(BASE, "info", params("contRep", "A1", "docId", id), TEN_MINUTES));
            assertThrows(IllegalArgumentException.class, () -> new SecKeySigner(rsa.getPrivate(), rsaCert, id, "SHA256"));
        }
        Map<String, String> p = params("contRep", "A1", "docId", DOC);
        for (String command : Arrays.asList("append", "search", "attrSearch")) {
            assertThrows(IllegalArgumentException.class, () -> signer.url(BASE, command, p, TEN_MINUTES));
        }
        p.put("compId", "data");
        assertThrows(IllegalArgumentException.class, () -> signer.url(BASE, "mCreate", p, TEN_MINUTES));
        p.put("docProt", "rud");
        assertThrows(IllegalArgumentException.class, () -> signer.url(BASE, "update", p, TEN_MINUTES));
    }

    @Test
    void allowsExtensionsButRejectsAmbiguousNames() {
        Map<String, String> p = params("contRep", "A1", "docId", DOC, "X-Custom", "a", "x-custom", "b");
        assertThrows(IllegalArgumentException.class, () -> signer.url(BASE, "info", p, TEN_MINUTES));
        p.remove("x-custom");
        assertTrue(signer.url(BASE, "info", p, TEN_MINUTES).contains("&X-Custom=a&"));
    }

    @Test
    void rejectsUnrepresentableExpirationsAndTooShortLifetimes() {
        Map<String, String> p = params("contRep", "A1", "docId", DOC);
        for (Duration lifetime : Arrays.asList(Duration.ofSeconds(-1), Duration.ZERO, Duration.ofMillis(999))) {
            assertThrows(IllegalArgumentException.class, () -> signer.url(BASE, "get", p, lifetime));
        }
        for (Instant expires : Arrays.asList(Instant.parse("0000-12-31T23:59:59Z"), Instant.parse("+10000-01-01T00:00:00Z"))) {
            assertThrows(IllegalArgumentException.class, () -> signer.url(BASE, "get", p, expires));
        }
    }

    // What the SecKey looks like

    @Test
    void concurrentCallsKeepTheirOwnMessagesAndSignatures() throws Exception {
        ExecutorService pool = Executors.newFixedThreadPool(4);
        try {
            List<Future<String>> urls = new ArrayList<>();
            for (int i = 0; i < 12; i++) {
                String doc = "document-" + i;
                urls.add(pool.submit(() -> signer.url(BASE, "get", params("contRep", "A1", "docId", doc), TEN_MINUTES)));
            }
            for (int i = 0; i < urls.size(); i++) {
                String url = urls.get(i).get(30, TimeUnit.SECONDS);
                assertEquals("document-" + i, parameters(url).get("docId"));
                assertTrue(accepts(url, rsaCert));
            }
        } finally {
            pool.shutdownNow();
        }
    }

    @Test
    void secKeyIsADetachedSignatureWithoutTheCertificate() throws Exception {
        String secKey = signer.secKey("message");
        assertTrue(secKey.startsWith("MII"), "not DER: " + secKey);

        CMSSignedData data = new CMSSignedData(Base64.getDecoder().decode(secKey));
        assertNull(data.getSignedContent());
        assertTrue(data.getCertificates().getMatches(null).isEmpty());

        SignerInformation info = data.getSignerInfos().getSigners().iterator().next();
        assertEquals(rsaCert.getSerialNumber(), info.getSID().getSerialNumber());
        assertEquals(PKCSObjectIdentifiers.rsaEncryption.getId(), info.getEncryptionAlgOID());
        assertEquals(3, info.getSignedAttributes().size());
        for (ASN1ObjectIdentifier id : Arrays.asList(
                CMSAttributes.contentType, CMSAttributes.signingTime, CMSAttributes.messageDigest)) {
            assertEquals(1, info.getSignedAttributes().getAll(id).size(), id.getId());
        }
    }

    @Test
    void base64IsSafeInsideTheUrl() {
        // Base64 of a 256-byte signature almost always contains "+" or "/", so a few tries are enough.
        for (int i = 0; i < 5; i++) {
            String url = signer.url(BASE, "info", params("contRep", "A" + i, "docId", DOC), TEN_MINUTES);
            assertTrue(url.substring(url.indexOf("&secKey=") + 8).matches("[A-Za-z0-9%]+"), url);
        }
    }

    // Keys and certificates

    @ParameterizedTest
    @ValueSource(strings = {"SHA1", "SHA224", "SHA256", "sha-256", "SHA384", "SHA512"})
    void rsaKeysWorkWithEveryDigest(String digest) throws Exception {
        SecKeySigner s = new SecKeySigner(rsa.getPrivate(), rsaCert, "MYAPP_PROD", digest);
        String url = s.url(BASE, "info", params("contRep", "A1", "docId", DOC), TEN_MINUTES);
        assertDigest(url, digest);
        assertTrue(accepts(url, rsaCert));
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "NONE", "MD5", "SHA-25-6"})
    void rejectsUnsupportedDigests(String digest) {
        assertThrows(IllegalArgumentException.class, () -> new SecKeySigner(rsa.getPrivate(), rsaCert, "app", digest));
    }

    @Test
    void dsaKeysWork() throws Exception {
        SecKeySigner s = new SecKeySigner(dsa.getPrivate(), dsaCert, "MYAPP_PROD", "SHA1");
        assertTrue(accepts(s.url(BASE, "info", params("contRep", "A1", "docId", DOC), TEN_MINUTES), dsaCert));
    }

    @Test
    void anotherKeyIsNotAccepted() throws Exception {
        KeyPair other = keyPair("RSA", 2048);
        SecKeySigner s = new SecKeySigner(other.getPrivate(), certificate(other, "SHA256withRSA"), "MYAPP_PROD", "SHA256");
        assertFalse(accepts(s.url(BASE, "info", params("contRep", "A1", "docId", DOC), TEN_MINUTES), rsaCert));
    }

    @ParameterizedTest
    @ValueSource(ints = {2048, 3072})
    void keyAndCertificateMustBelongTogether(int bits) throws Exception {
        KeyPair other = keyPair("RSA", bits);
        InvalidKeyException e = assertThrows(InvalidKeyException.class,
                () -> new SecKeySigner(other.getPrivate(), rsaCert, "MYAPP_PROD", "SHA256"));
        assertEquals("The private key does not belong to this certificate", e.getMessage());
    }

    @Test
    void readsPemFiles(@TempDir Path dir) throws Exception {
        Path cert = write(dir, "cert.pem", pem(rsa.getPublic()) + pem(rsaCert));   // the public key first, then the certificate
        for (String key : Arrays.asList(pem(rsa.getPrivate()), pem(new JcaPKCS8Generator(rsa.getPrivate(), null)))) {
            SecKeySigner s = SecKeySigner.fromPem(write(dir, "key.pem", key), cert, "MYAPP_PROD", "SHA256");
            assertTrue(accepts(s.url(BASE, "info", params("contRep", "A1", "docId", DOC), TEN_MINUTES), rsaCert));
        }
    }

    @Test
    void readsCombinedPemWithUtf8MarkerAndWindowsLineEndings(@TempDir Path dir) throws Exception {
        String text = "\uFEFF" + pem(rsa.getPrivate()) + pem(rsaCert).replace("CERTIFICATE", "X509 CERTIFICATE");
        Path bundle = Files.write(dir.resolve("bundle.pem"), text.replace("\r\n", "\n").replace("\n", "\r\n").getBytes(UTF_8));
        SecKeySigner loaded = SecKeySigner.fromPem(bundle, bundle, "app", "SHA-256");
        assertTrue(accepts(loaded.url(BASE, "info", params("contRep", "A1", "docId", DOC), TEN_MINUTES), rsaCert));
    }

    @ParameterizedTest
    @ValueSource(strings = {"MAA=\n", "?\n-----END PRIVATE KEY-----\n"})
    void reportsTruncatedOrMalformedKeysAsReadErrors(String contents, @TempDir Path dir) throws Exception {
        Path key = write(dir, "bad.pem", "-----BEGIN PRIVATE KEY-----\n" + contents);
        Path cert = write(dir, "cert.pem", pem(rsaCert));
        assertThrows(IOException.class, () -> SecKeySigner.fromPem(key, cert, "app", "SHA256"));
    }

    @Test
    void reportsAnUnsupportedKeyType() throws Exception {
        KeyPair other = keyPair("EC", 256);
        InvalidKeyException e = assertThrows(InvalidKeyException.class,
                () -> new SecKeySigner(other.getPrivate(), rsaCert, "app", "SHA256"));
        assertEquals("Expected an RSA or DSA private key", e.getMessage());
    }

    @Test
    void skipsDsaParametersInFrontOfTheKey(@TempDir Path dir) throws Exception {
        String parameters = "-----BEGIN DSA PARAMETERS-----\nMAA=\n-----END DSA PARAMETERS-----\n";
        SecKeySigner s = SecKeySigner.fromPem(write(dir, "key.pem", parameters + pem(dsa.getPrivate())),
                write(dir, "cert.pem", pem(dsaCert)), "MYAPP_PROD", "SHA1");
        assertTrue(accepts(s.url(BASE, "info", params("contRep", "A1", "docId", DOC), TEN_MINUTES), dsaCert));
    }

    @Test
    void explainsUnusablePemFiles(@TempDir Path dir) throws Exception {
        Path key = write(dir, "key.pem", pem(rsa.getPrivate()));
        Path cert = write(dir, "cert.pem", pem(rsaCert));
        StringWriter encrypted = new StringWriter();
        try (JcaPEMWriter w = new JcaPEMWriter(encrypted)) {
            w.writeObject(rsa.getPrivate(), new JcePEMEncryptorBuilder("AES-128-CBC")
                    .setProvider(new BouncyCastleProvider()).build("secret".toCharArray()));
        }
        Path locked = write(dir, "locked.pem", encrypted.toString());

        assertEquals("The private key in " + locked + " is encrypted", assertThrows(InvalidKeyException.class,
                () -> SecKeySigner.fromPem(locked, cert, "MYAPP_PROD", "SHA256")).getMessage());
        assertEquals("No private key in " + cert, assertThrows(IOException.class,
                () -> SecKeySigner.fromPem(cert, cert, "MYAPP_PROD", "SHA256")).getMessage());
        assertEquals("No certificate in " + key, assertThrows(IOException.class,
                () -> SecKeySigner.fromPem(key, key, "MYAPP_PROD", "SHA256")).getMessage());
    }

    // Cross-checks with OpenSSL. Skipped where bash or openssl is missing.

    @Test
    void opensslAcceptsTheSecKey(@TempDir Path dir) throws Exception {
        assumeTrue(hasBashAndOpenssl());
        Path message = write(dir, "message.txt", "A1" + DOC + "rMYAPP_PROD20300101000000");
        Path secKey = dir.resolve("seckey.der");
        Files.write(secKey, Base64.getDecoder().decode(signer.secKey("A1" + DOC + "rMYAPP_PROD20300101000000")));
        Path cert = write(dir, "cert.pem", pem(rsaCert));

        String[] verify = {"openssl", "cms", "-verify", "-binary", "-inform", "DER", "-in", secKey.toString(),
            "-content", message.toString(), "-certfile", cert.toString(), "-nointern", "-noverify"};
        Result good = run(verify);
        assertEquals(0, good.exitCode, good.errors);
        write(dir, "message.txt", "A1" + DOC + "rMYAPP_PROD20310101000000");
        assertNotEquals(0, run(verify).exitCode);
    }

    @ParameterizedTest
    @CsvSource({"sha256,MYAPP_PROD", "sha1,MYAPP_PROD", "sha256,'CN=MyApp,OU=IT Dept'"})
    void scriptBuildsAUrlThatIsAccepted(String digest, String authId, @TempDir Path dir) throws Exception {
        assumeTrue(hasBashAndOpenssl());
        Result r = run("bash", Paths.get("scripts", "seckey-url.sh").toString(),
                write(dir, "key.pem", pem(rsa.getPrivate())).toString(), write(dir, "cert.pem", pem(rsaCert)).toString(),
                authId, BASE, "A1", DOC, digest);

        assertEquals(0, r.exitCode, r.errors);
        assertEquals("", r.errors);
        String url = r.output.trim();
        assertTrue(url.startsWith(BASE + "?info&pVersion=0045&contRep=A1&docId=" + DOC + "&accessMode=r&authId="), url);
        assertDigest(url, digest);
        assertTrue(accepts(url, rsaCert), url);
        assertFalse(accepts(url.replace("contRep=A1", "contRep=A2"), rsaCert));
    }

    @Test
    void scriptAndJavaProduceTheSameEncodedQuery(@TempDir Path dir) throws Exception {
        assumeTrue(hasBashAndOpenssl());
        String auth = "CN=Žluťoučký,OU=Test";
        String doc = "file ~+/*#&=%20";
        Result r = run("bash", "scripts/seckey-url.sh", write(dir, "test key.pem", pem(rsa.getPrivate())).toString(),
                write(dir, "test cert.pem", pem(rsaCert)).toString(), auth, BASE, "A1", doc);
        assertEquals(0, r.exitCode, r.errors);
        assertEquals("", r.errors);
        String url = r.output.trim();
        assertDigest(url, "SHA256");
        Instant expiry = utc(parameters(url).get("expiration"));
        SecKeySigner java = new SecKeySigner(rsa.getPrivate(), rsaCert, auth, "SHA256");
        String expected = java.url(BASE, "info", params("contRep", "A1", "docId", doc), expiry);
        assertEquals(expected.substring(0, expected.indexOf("&secKey=")), url.substring(0, url.indexOf("&secKey=")));
        assertTrue(accepts(url, rsaCert));
    }

    @Test
    void scriptRejectsBadArgumentsBeforeOpeningKeyFiles() throws Exception {
        assumeTrue(hasBashAndOpenssl());
        for (String[] args : Arrays.asList(
                new String[] {"app", BASE, "A1"},
                new String[] {"app", BASE, "A1", DOC, "sha256", "unexpected"},
                new String[] {"app", BASE, "A1", DOC, "md5"},
                new String[] {" ", BASE, "A1", DOC},
                new String[] {"app", BASE, "", DOC},
                new String[] {"app", BASE, "A1", ""},
                new String[] {"app", BASE + "?x=1", "A1", DOC},
                new String[] {"app", BASE + "#fragment", "A1", DOC},
                new String[] {"app", "https://user@host/archive", "A1", DOC},
                new String[] {"app", "http://host:65536/archive", "A1", DOC})) {
            List<String> command = new ArrayList<>(Arrays.asList("bash", "scripts/seckey-url.sh", "missing.key", "missing.pem"));
            command.addAll(Arrays.asList(args));
            Result r = run(command.toArray(new String[0]));
            assertEquals(2, r.exitCode, Arrays.toString(args));
            assertEquals("", r.output);
            assertFalse(r.errors.trim().isEmpty());
        }
    }

    @Test
    void scriptDoesNotPrintAUrlWhenOpenSslFails(@TempDir Path dir) throws Exception {
        assumeTrue(hasBashAndOpenssl());
        Result r = run("bash", "scripts/seckey-url.sh", dir.resolve("missing.key").toString(),
                write(dir, "cert.pem", pem(rsaCert)).toString(), "app", BASE, "A1", DOC);
        assertNotEquals(0, r.exitCode);
        assertEquals("", r.output);
    }

    // Helpers

    private static void assertDigest(String url, String digest) throws Exception {
        CMSSignedData data = new CMSSignedData(Base64.getDecoder().decode(secKeyOf(url)));
        SignerInformation info = data.getSignerInfos().getSigners().iterator().next();
        assertEquals(new DefaultDigestAlgorithmIdentifierFinder().find(digest).getAlgorithm().getId(), info.getDigestAlgOID());
    }

    /** Checks a URL as an ArchiveLink server does: the raw values of the signed parameters, joined in URL order. */
    private static boolean accepts(String url, X509Certificate cert) throws Exception {
        List<String> signed = SIGNED.get(URI.create(url).getRawQuery().split("&")[0]);
        StringBuilder message = new StringBuilder();
        for (Map.Entry<String, String> p : parameters(url).entrySet()) {
            if (signed.contains(p.getKey()) || Arrays.asList("accessMode", "authId", "expiration").contains(p.getKey())) {
                message.append(p.getValue());
            }
        }
        return verifies(message.toString(), secKeyOf(url), cert);
    }

    private static boolean verifies(String message, String secKey, X509Certificate cert) throws Exception {
        CMSSignedData data = new CMSSignedData(new CMSProcessableByteArray(message.getBytes(US_ASCII)), Base64.getDecoder().decode(secKey));
        Collection<SignerInformation> signers = data.getSignerInfos().getSigners();
        assertEquals(1, signers.size());
        try {
            return signers.iterator().next().verify(new JcaSimpleSignerInfoVerifierBuilder().build(cert.getPublicKey()));
        } catch (CMSSignerDigestMismatchException e) {
            return false;
        }
    }

    /** The parameters in URL order, still percent-encoded. */
    private static Map<String, String> parameters(String url) {
        Map<String, String> result = new LinkedHashMap<>();
        for (String pair : URI.create(url).getRawQuery().split("&")) {
            int eq = pair.indexOf('=');
            if (eq > 0) result.put(pair.substring(0, eq), pair.substring(eq + 1));
        }
        return result;
    }

    private static String secKeyOf(String url) throws Exception {
        return URLDecoder.decode(parameters(url).get("secKey"), "UTF-8");
    }

    private static Map<String, String> params(String... namesAndValues) {
        Map<String, String> result = new LinkedHashMap<>();
        for (int i = 0; i < namesAndValues.length; i += 2) result.put(namesAndValues[i], namesAndValues[i + 1]);
        return result;
    }

    private static Instant utc(String stamp) {
        return LocalDateTime.parse(stamp, DateTimeFormatter.ofPattern("yyyyMMddHHmmss")).toInstant(ZoneOffset.UTC);
    }

    private static KeyPair keyPair(String algorithm, int bits) throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance(algorithm);
        g.initialize(bits);
        return g.generateKeyPair();
    }

    private static X509Certificate certificate(KeyPair keys, String algorithm) throws Exception {
        X500Name name = new X500Name("CN=MYAPP_PROD,O=Example");
        Date now = new Date();
        return new JcaX509CertificateConverter().getCertificate(new JcaX509v3CertificateBuilder(
                name, BigInteger.valueOf(now.getTime()), now, new Date(now.getTime() + 86_400_000L), name, keys.getPublic())
                .build(new JcaContentSignerBuilder(algorithm).build(keys.getPrivate())));
    }

    private static String pem(Object o) throws IOException {
        StringWriter s = new StringWriter();
        try (JcaPEMWriter w = new JcaPEMWriter(s)) {
            w.writeObject(o);
        }
        return s.toString();
    }

    private static Path write(Path dir, String name, String text) throws IOException {
        return Files.write(dir.resolve(name), text.getBytes(US_ASCII));
    }

    private static final class Result {
        int exitCode;
        String output;
        String errors;
    }

    private static Result run(String... command) throws Exception {
        Path out = Files.createTempFile("seckey", ".out");
        Path err = Files.createTempFile("seckey", ".err");
        try {
            Process p = new ProcessBuilder(command).redirectOutput(out.toFile()).redirectError(err.toFile()).start();
            p.getOutputStream().close();
            if (!p.waitFor(30, TimeUnit.SECONDS)) {
                p.destroyForcibly().waitFor();
                throw new AssertionError("timed out: " + command[0]);
            }
            Result r = new Result();
            r.exitCode = p.exitValue();
            r.output = new String(Files.readAllBytes(out), US_ASCII);
            r.errors = new String(Files.readAllBytes(err), US_ASCII);
            return r;
        } finally {
            Files.delete(out);
            Files.delete(err);
        }
    }

    private static boolean hasBashAndOpenssl() {
        try {
            return run("bash", "-c", "openssl version").exitCode == 0;
        } catch (Exception e) {
            return false;
        }
    }
}
