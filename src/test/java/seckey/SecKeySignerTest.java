// SPDX-License-Identifier: Apache-2.0
package seckey;

import static java.nio.charset.StandardCharsets.US_ASCII;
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
import java.util.Arrays;
import java.util.Base64;
import java.util.Collection;
import java.util.Date;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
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
        SIGNED.put("create", Arrays.asList("contRep", "compId", "docId", "docProt"));
        SIGNED.put("mCreate", Arrays.asList("contRep", "docId", "docProt"));
        SIGNED.put("update", Arrays.asList("contRep", "compId", "docId"));
        SIGNED.put("append", Arrays.asList("contRep", "docId", "compId"));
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
        for (String name : SIGNED.get(command)) p.put(name, "a_" + name);
        p.put("fromOffset", "0");   // a parameter that is never signed
        String url = signer.url(BASE, command, p, TEN_MINUTES);

        assertTrue(url.contains("&accessMode=" + accessMode + "&"), url);
        assertTrue(accepts(url, rsaCert), url);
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

    // What the SecKey looks like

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
    @ValueSource(strings = {"SHA1", "SHA256", "SHA512"})
    void rsaKeysWorkWithEveryDigest(String digest) throws Exception {
        SecKeySigner s = new SecKeySigner(rsa.getPrivate(), rsaCert, "MYAPP_PROD", digest);
        assertTrue(accepts(s.url(BASE, "info", params("contRep", "A1", "docId", DOC), TEN_MINUTES), rsaCert));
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

    @Test
    void keyAndCertificateMustBelongTogether() throws Exception {
        KeyPair other = keyPair("RSA", 2048);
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
        String url = r.output.trim();
        assertTrue(url.startsWith(BASE + "?info&pVersion=0045&contRep=A1&docId=" + DOC + "&accessMode=r&authId="), url);
        assertTrue(accepts(url, rsaCert), url);
        assertFalse(accepts(url.replace("contRep=A1", "contRep=A2"), rsaCert));
    }

    // Helpers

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
            assertTrue(p.waitFor(30, TimeUnit.SECONDS), "timed out: " + command[0]);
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
