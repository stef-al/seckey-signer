// SPDX-License-Identifier: Apache-2.0
package seckey;

import java.io.IOException;
import java.io.StringReader;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.InvalidKeyException;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.Base64;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.DERNull;
import org.bouncycastle.asn1.cms.CMSAttributes;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cms.CMSException;
import org.bouncycastle.cms.CMSProcessableByteArray;
import org.bouncycastle.cms.CMSSignatureEncryptionAlgorithmFinder;
import org.bouncycastle.cms.CMSSignedDataGenerator;
import org.bouncycastle.cms.DefaultSignedAttributeTableGenerator;
import org.bouncycastle.cms.jcajce.JcaSignerInfoGeneratorBuilder;
import org.bouncycastle.openssl.PEMKeyPair;
import org.bouncycastle.openssl.PEMParser;
import org.bouncycastle.openssl.jcajce.JcaPEMKeyConverter;
import org.bouncycastle.operator.OperatorCreationException;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;

/**
 * Builds signed URLs (SecKeys) for OpenText Archive Center and other servers that speak SAP ArchiveLink.
 *
 * <pre>
 * SecKeySigner signer = SecKeySigner.fromPem(keyPem, certPem, "MYAPP_PROD", "SHA256");
 *
 * Map&lt;String, String&gt; p = new LinkedHashMap&lt;&gt;();
 * p.put("contRep", "A1");
 * p.put("docId", "361A524A3ECB5459E0000800099245EC");
 * p.put("compId", "data");
 * String url = signer.url("https://archive.example.com:8090/archive", "get", p, Duration.ofMinutes(10));
 * </pre>
 *
 * The class is immutable, so threads can share one instance.
 */
public final class SecKeySigner {

    /** Interface version sent unless the parameters contain a pVersion. It is not part of the signature. */
    private static final String DEFAULT_P_VERSION = "0045";

    private static final DateTimeFormatter UTC_STAMP =
            DateTimeFormatter.ofPattern("yyyyMMddHHmmss").withZone(ZoneOffset.UTC);

    /** Commands that carry a SecKey, and the access mode that each one needs. */
    private static final Map<String, String> ACCESS_MODE = new HashMap<>();
    static {
        for (String c : new String[] {"info", "get", "docGet", "search", "attrSearch"}) ACCESS_MODE.put(c, "r");
        for (String c : new String[] {"create", "mCreate"}) ACCESS_MODE.put(c, "c");
        for (String c : new String[] {"append", "update"}) ACCESS_MODE.put(c, "u");
        ACCESS_MODE.put("delete", "d");
    }

    private final PrivateKey key;
    private final X509Certificate cert;
    private final String authId;
    private final String algorithm;

    /**
     * @param key    private key that belongs to the certificate stored on the server (RSA or DSA)
     * @param cert   that certificate; only its issuer and serial number go into the SecKey
     * @param authId ID under which the certificate is stored on the server
     * @param digest "SHA256", or "SHA1" if the server does not accept SHA-256
     * @throws InvalidKeyException if the key and the certificate are not a pair
     */
    public SecKeySigner(PrivateKey key, X509Certificate cert, String authId, String digest)
            throws GeneralSecurityException {
        this.key = key;
        this.cert = cert;
        this.authId = authId;
        this.algorithm = digest + "with" + key.getAlgorithm();

        // Fail here rather than with a 401 later if the key and the certificate are not a pair.
        byte[] probe = {1, 2, 3};
        Signature s = Signature.getInstance(algorithm);
        s.initSign(key);
        s.update(probe);
        byte[] signature = s.sign();
        s.initVerify(cert.getPublicKey());
        s.update(probe);
        if (!s.verify(signature)) {
            throw new InvalidKeyException("The private key does not belong to this certificate");
        }
    }

    /** Reads an unencrypted private key and a certificate from PEM files. Other blocks in the files are skipped. */
    public static SecKeySigner fromPem(Path keyPem, Path certPem, String authId, String digest)
            throws IOException, GeneralSecurityException {
        Object k = readPem(keyPem, "(?:[A-Z]+ )?PRIVATE KEY");
        PrivateKeyInfo info;
        if (k instanceof PEMKeyPair) {
            info = ((PEMKeyPair) k).getPrivateKeyInfo();
        } else if (k instanceof PrivateKeyInfo) {
            info = (PrivateKeyInfo) k;
        } else {
            throw new InvalidKeyException("The private key in " + keyPem + " is encrypted");
        }
        X509CertificateHolder c = (X509CertificateHolder) readPem(certPem, "CERTIFICATE");
        return new SecKeySigner(
                new JcaPEMKeyConverter().getPrivateKey(info),
                new JcaX509CertificateConverter().getCertificate(c),
                authId, digest);
    }

    /** Parses the first PEM block whose type matches. */
    private static Object readPem(Path file, String type) throws IOException {
        String text = new String(Files.readAllBytes(file), StandardCharsets.US_ASCII);
        Matcher block = Pattern.compile("-----BEGIN (" + type + ")-----.*?-----END \\1-----", Pattern.DOTALL).matcher(text);
        if (!block.find()) {
            throw new IOException("No " + (type.endsWith("KEY") ? "private key" : "certificate") + " in " + file);
        }
        try (PEMParser parser = new PEMParser(new StringReader(block.group()))) {
            return parser.readObject();
        }
    }

    /** Same as {@link #url(String, String, Map, Instant)}, with the expiry given as a time from now. */
    public String url(String baseUrl, String command, Map<String, String> params, Duration validFor) {
        return url(baseUrl, command, params, Instant.now().plus(validFor));
    }

    /**
     * Returns the complete signed URL.
     *
     * @param baseUrl everything before the "?"
     * @param command ArchiveLink command, for example "get" or "create"
     * @param params  contRep, docId and any other parameters of the command, not URL-encoded. They are sent and
     *                signed in the order of this map, so pass a LinkedHashMap. The README lists SAP's order.
     * @param expires time after which the server refuses the URL
     */
    public String url(String baseUrl, String command, Map<String, String> params, Instant expires) {
        String accessMode = ACCESS_MODE.get(command);
        if (accessMode == null) {
            throw new IllegalArgumentException("Not a command with a SecKey: " + command);
        }
        Map<String, String> all = new LinkedHashMap<>();
        all.put("pVersion", DEFAULT_P_VERSION);
        all.putAll(params);
        all.put("accessMode", accessMode);
        all.put("authId", authId);
        all.put("expiration", UTC_STAMP.format(expires));

        StringBuilder url = new StringBuilder(baseUrl).append('?').append(command);
        StringBuilder message = new StringBuilder();
        for (Map.Entry<String, String> p : all.entrySet()) {
            String value = encode(p.getValue());
            url.append('&').append(p.getKey()).append('=').append(value);
            if (isSigned(p.getKey(), accessMode)) {
                message.append(value);   // the value exactly as it stands in the URL, with no separator
            }
        }
        return url.append("&secKey=").append(encode(secKey(message.toString()))).toString();
    }

    private static boolean isSigned(String name, String accessMode) {
        switch (name) {
            case "contRep":
            case "docId":
            case "docProt":
            case "accessMode":
            case "authId":
            case "expiration":
                return true;
            case "compId":
                return !accessMode.equals("r");   // signed when writing or deleting, not when reading
            default:
                return false;                     // pVersion, fromOffset, resultAs and so on
        }
    }

    /** The SecKey for a message, before URL encoding: detached PKCS#7 signature, DER, Base64. */
    public String secKey(String message) {
        try {
            // PKCS#7 names the plain RSA algorithm here, as OpenSSL and .NET do. Bouncy Castle would write sha256WithRSA.
            CMSSignatureEncryptionAlgorithmFinder pkcs7Name = alg -> key.getAlgorithm().equals("RSA")
                    ? new AlgorithmIdentifier(PKCSObjectIdentifiers.rsaEncryption, DERNull.INSTANCE) : alg;

            JcaSignerInfoGeneratorBuilder signerInfo =
                    new JcaSignerInfoGeneratorBuilder(new JcaDigestCalculatorProviderBuilder().build(), pkcs7Name);
            // Keep contentType, signingTime and messageDigest. Drop the newer attribute that Bouncy Castle adds.
            signerInfo.setSignedAttributeGenerator(p ->
                    new DefaultSignedAttributeTableGenerator().getAttributes(p).remove(CMSAttributes.cmsAlgorithmProtect));

            CMSSignedDataGenerator generator = new CMSSignedDataGenerator();
            generator.addSignerInfoGenerator(signerInfo.build(new JcaContentSignerBuilder(algorithm).build(key), cert));
            // No addCertificates(): the server already holds the certificate, and it would make the URL much longer.

            byte[] der = generator
                    .generate(new CMSProcessableByteArray(message.getBytes(StandardCharsets.US_ASCII)), false)
                    .toASN1Structure()
                    .getEncoded(ASN1Encoding.DER);
            return Base64.getEncoder().encodeToString(der);
        } catch (OperatorCreationException | GeneralSecurityException | CMSException | IOException e) {
            throw new IllegalStateException("Could not create the SecKey", e);
        }
    }

    /** Percent-encoding as SAP uses it: a space is %20, "=" is %3D and a comma stays as it is. */
    private static String encode(String s) {
        try {
            return URLEncoder.encode(s, "UTF-8")
                    .replace("+", "%20").replace("*", "%2A").replace("%7E", "~").replace("%2C", ",");
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }
}
