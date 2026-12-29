// SPDX-License-Identifier: Apache-2.0
package seckey;

import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.InvalidKeyException;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.SignatureException;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.HashSet;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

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
import org.bouncycastle.util.encoders.DecoderException;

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

    private final PrivateKey key;
    private final X509Certificate cert;
    private final String authId;
    private final String algorithm;

    /**
     * Creates a signer and checks that the private key matches the certificate.
     * The caller is responsible for certificate validity and trust.
     *
     * @param key    private key that belongs to the certificate stored on the server (RSA or DSA)
     * @param cert   that certificate. Only its issuer and serial number go into the SecKey
     * @param authId ID under which the certificate is stored on the server
     * @param digest SHA256 (recommended), SHA224, SHA384, SHA512 or legacy SHA1, optionally hyphenated
     * @throws IllegalArgumentException if authId is blank or the digest is unsupported
     * @throws InvalidKeyException if the key type is unsupported or the key and certificate do not match
     * @throws GeneralSecurityException if the provider cannot sign or verify with this configuration
     */
    public SecKeySigner(PrivateKey key, X509Certificate cert, String authId, String digest)
            throws GeneralSecurityException {
        this.key = Objects.requireNonNull(key, "key");
        this.cert = Objects.requireNonNull(cert, "cert");
        if (authId == null || authId.trim().isEmpty()) throw new IllegalArgumentException("Missing or blank authId");
        this.authId = authId;
        if (digest == null || !digest.matches("(?i)SHA-?(1|224|256|384|512)")) {
            throw new IllegalArgumentException("Expected SHA256, SHA224, SHA384, SHA512 or legacy SHA1");
        }
        if (!"RSA".equalsIgnoreCase(key.getAlgorithm()) && !"DSA".equalsIgnoreCase(key.getAlgorithm())) {
            throw new InvalidKeyException("Expected an RSA or DSA private key");
        }
        this.algorithm = digest.toUpperCase(Locale.ROOT).replace("-", "") + "with" + key.getAlgorithm();

        // Fail here rather than with a 401 later if the key and the certificate are not a pair.
        byte[] probe = {1, 2, 3};
        Signature s = Signature.getInstance(algorithm);
        s.initSign(key);
        s.update(probe);
        byte[] signature = s.sign();
        s.initVerify(cert.getPublicKey());
        s.update(probe);
        String mismatch = "The private key does not belong to this certificate";
        try {
            if (!s.verify(signature)) throw new InvalidKeyException(mismatch);
        } catch (SignatureException e) {
            // Some providers throw on a different RSA key size instead of returning false.
            throw new InvalidKeyException(mismatch, e);
        }
    }

    /**
     * Reads the first private key and first certificate from PEM files, skipping unrelated blocks.
     * Both paths may refer to the same file.
     *
     * @param keyPem file containing the unencrypted RSA or DSA private key
     * @param certPem file containing the matching certificate, before any other certificates in the chain
     * @param authId certificate ID registered on the server
     * @param digest signing digest, for example {@code SHA256}
     * @return a signer configured with the loaded key pair
     * @throws IOException if a file cannot be read or a required PEM block is missing or malformed
     * @throws GeneralSecurityException if the key is encrypted or the signing configuration cannot be used
     * @throws IllegalArgumentException if authId is blank or the digest is unsupported
     */
    public static SecKeySigner fromPem(Path keyPem, Path certPem, String authId, String digest)
            throws IOException, GeneralSecurityException {
        Object k = readPem(keyPem, "private key", PEMParser.TYPE_PRIVATE_KEY, PEMParser.TYPE_RSA_PRIVATE_KEY,
                PEMParser.TYPE_DSA_PRIVATE_KEY, PEMParser.TYPE_EC_PRIVATE_KEY, PEMParser.TYPE_ENCRYPTED_PRIVATE_KEY);
        PrivateKeyInfo info;
        if (k instanceof PEMKeyPair) {
            info = ((PEMKeyPair) k).getPrivateKeyInfo();
        } else if (k instanceof PrivateKeyInfo) {
            info = (PrivateKeyInfo) k;
        } else {
            throw new InvalidKeyException("The private key in " + keyPem + " is encrypted");
        }
        X509CertificateHolder c = (X509CertificateHolder) readPem(certPem, "certificate",
                PEMParser.TYPE_CERTIFICATE, PEMParser.TYPE_X509_CERTIFICATE);
        return new SecKeySigner(
                new JcaPEMKeyConverter().getPrivateKey(info),
                new JcaX509CertificateConverter().getCertificate(c),
                authId, digest);
    }

    /** Skip unrelated blocks, including types PEMParser does not recognize, without retaining the whole file. */
    private static Object readPem(Path file, String kind, String... types) throws IOException {
        Set<String> headers = new HashSet<>();
        for (String type : types) headers.add("-----BEGIN " + type + "-----");
        try (PEMParser parser = new PEMParser(new InputStreamReader(Files.newInputStream(file), StandardCharsets.UTF_8))) {
            parser.mark(2);
            if (parser.read() != '\uFEFF') parser.reset();  // Optional UTF-8 byte order mark.
            while (true) {
                parser.mark(80);  // Only reset on a recognized, short BEGIN line.
                String line = parser.readLine();
                if (line == null) throw new IOException("No " + kind + " in " + file);
                if (!headers.contains(line)) continue;
                parser.reset();
                return parser.readObject();
            }
        } catch (DecoderException | IllegalArgumentException e) {
            throw new IOException("Malformed " + kind + " PEM block in " + file, e);
        }
    }

    /**
     * Builds a URL as in {@link #url(String, String, Map, Instant)}, with the expiry relative to now.
     *
     * @param baseUrl absolute HTTP(S) URL without credentials, query or fragment
     * @param command ArchiveLink command
     * @param params raw command parameters in URL order
     * @param validFor lifetime of at least one second
     * @return the complete signed URL, with expiry truncated to whole seconds
     * @throws IllegalArgumentException for invalid input or a lifetime shorter than one second
     * @throws IllegalStateException if signing fails
     */
    public String url(String baseUrl, String command, Map<String, String> params, Duration validFor) {
        if (validFor.getSeconds() < 1) throw new IllegalArgumentException("Lifetime must be at least one second");
        return url(baseUrl, command, params, Instant.now().plus(validFor));
    }

    /**
     * Returns the complete signed URL.
     *
     * @param baseUrl absolute HTTP(S) URL without credentials, query or fragment
     * @param command ArchiveLink command, for example "get" or "create"
     * @param params  contRep, docId and other raw command parameters in URL order. Use a LinkedHashMap
     *                for predictable ordering. pVersion comes first and defaults to 0045.
     * @param expires expiration time, with a UTC year from 0001 through 9999
     * @return the complete signed URL, with expiry truncated to whole seconds
     * @throws IllegalArgumentException for invalid input, including caller-supplied accessMode, authId,
     *                                  expiration or secKey
     * @throws IllegalStateException if signing fails
     */
    public String url(String baseUrl, String command, Map<String, String> params, Instant expires) {
        return ArchiveLinkCommand.named(command).url(baseUrl, params, authId, expires, this::secKey);
    }

    /**
     * Signs a prepared ArchiveLink message. Prefer {@link #url(String, String, Map, Duration)}
     * when the signer should select and encode the fields.
     *
     * @param message already percent-encoded ASCII values, concatenated in URL order without separators
     * @return Base64 of the detached DER-encoded PKCS#7 signature, before URL encoding
     * @throws IllegalArgumentException if the message contains non-ASCII characters
     * @throws IllegalStateException if signing fails
     */
    public String secKey(String message) {
        if (!StandardCharsets.US_ASCII.newEncoder().canEncode(message)) {
            throw new IllegalArgumentException("Percent-encode non-ASCII values before calling secKey");
        }
        try {
            // PKCS#7 names the plain RSA algorithm here, as OpenSSL and .NET do. Bouncy Castle would write sha256WithRSA.
            CMSSignatureEncryptionAlgorithmFinder pkcs7Name = alg -> "RSA".equalsIgnoreCase(key.getAlgorithm())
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
}
