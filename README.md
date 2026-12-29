# seckey-signer

Builds signed URLs (SecKeys) for OpenText Archive Center and other servers that speak SAP's ArchiveLink protocol. Use `SecKeySigner` from Java or test a read request with Bash and OpenSSL.

Tests verify the signatures with Bouncy Castle and OpenSSL. **Live Archive Center compatibility is unconfirmed.** Start with a test certificate and a document you have permission to read.

## What you need

- The RSA or DSA private key that matches the certificate registered on the server. Java accepts a `PrivateKey` or unencrypted PEM. The script takes PEM files. Keep the private key local.
- The ID under which the certificate is registered. It becomes `authId` in the URL.
- An HTTP or HTTPS endpoint with no credentials, query string or fragment. Use HTTPS in production.

## Test it from the command line

```bash
url=$(./scripts/seckey-url.sh key.pem cert.pem MYAPP_PROD \
      https://archive.example.com:8090/archive A1 361A524A3ECB5459E0000800099245EC)

curl -i -- "$url"   # should return the document's details
```

The script produces one `info` URL valid for ten minutes. It uses SHA-256 by default. Only use the optional final argument `sha1` for a legacy server that requires it. A successful read alone doesn't establish that the server enforces signed URLs. Check the repository's read protection setting.

## Use it from Java

```java
import java.nio.file.Paths;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;
import seckey.SecKeySigner;

// Inside a method that handles IOException and GeneralSecurityException
SecKeySigner signer = SecKeySigner.fromPem(
        Paths.get("key.pem"), Paths.get("cert.pem"), "MYAPP_PROD", "SHA256");

Map<String, String> p = new LinkedHashMap<>();
p.put("contRep", "A1");
p.put("docId", "361A524A3ECB5459E0000800099245EC");
p.put("compId", "data");
String url = signer.url("https://archive.example.com:8090/archive", "get", p, Duration.ofMinutes(10));
```

Java 8 and later are supported. For a keystore, pass the `PrivateKey` and `X509Certificate` to the constructor. The PEM loader reads the first matching block of each kind. Put the signing certificate first if the file contains a chain. A signer can be shared across threads.

### Input rules

- Supply raw values. The signer escapes UTF-8 bytes once, so a literal `%20` becomes `%2520`. Use a `LinkedHashMap` for predictable order.
- Supply nonblank `contRep` and `docId` for every command. Both search commands need `pattern`. `search` and `append` also need `compId`.
- Use the parameter names below with the exact spelling shown. Names may contain ASCII letters, digits, `.`, `_`, `~` and `-`. Duplicate names ignoring case and null values are rejected.
- The signer supplies `accessMode`, `authId`, `expiration` and `secKey`. Leave them out of the map. You can override `pVersion`, which defaults to `0045` and always appears first.
- Pass a `Duration` of at least one second or an explicit `Instant`. The wire format uses whole UTC seconds. The `Instant` overload also accepts historical timestamps for reproducing examples.
- Choose `SHA256` for new installations. Java also recognizes SHA-224, SHA-384, SHA-512 and legacy SHA-1, subject to key and provider support. Digest names can include a hyphen.

If you build the query yourself, `secKey(message)` takes the already percent-encoded ASCII message and returns the signature as Base64. Percent-encode that result before putting it into a URL.

## How a SecKey is built

1. Take the values of the signed parameters exactly as they stand in the URL, percent-encoding included.
2. Join them in URL order, without names, separators or a line break. SAP's own sample is `K1361A524A3ECB5459E0000800099245ECrpawdf054_BCE_2619981104091537`.
3. Sign that text as a detached PKCS#7 signature in DER form, and leave the certificate out.
4. Base64-encode the signature, percent-encode the result and append it as `secKey`.

Every signature covers `accessMode`, `authId` and `expiration` (UTC, `yyyyMMddHHmmss`). The following fields are also signed when present.

| Command | accessMode | Additional signed URL parameters |
|---|---|---|
| `info`, `get`, `docGet`, `search`, `attrSearch` | `r` | `contRep`, `docId` |
| `create` | `c` | `contRep`, `compId`, `docId`, `docProt`, `scanPerformed` |
| `mCreate` | `c` | `contRep`, `docId`, `docProt`, `scanPerformed` |
| `update` | `u` | `contRep`, `compId`, `docId`, `scanPerformed` |
| `append` | `u` | `contRep`, `docId`, `compId`, `scanPerformed` |
| `delete` | `d` | `contRep`, `docId`, `compId` |

For multipart `create` and `update`, leave `compId` in the body. For `mCreate`, put the first document's `docId` in the URL and the component IDs in the body. Send `scanPerformed` only with a server and protocol version supporting it (SAP interface `0047`). The signer never adds this flag on its own.

Omitting `docProt` uses the server default. An explicit empty `docProt=` requests **no access restrictions**. The signer preserves that distinction.

See [SAP Content Server HTTP Interface](https://help.sap.com/doc/b743f868cdf249cfb829a5a121cc9436/7.0/en-US/SAPHTTPInterfaceOct.pdf) for message construction (pages 8 and 11) and the write command tables (pages 22, 25, 27 and 28).

## If the server answers 401

- Check that the registered certificate matches the signing key, is enabled and has rights for the operation.
- Match `authId` to the registered ID exactly.
- Check both clocks and the UTC expiry.
- Confirm the digest supported by the server and check that the client sends the URL without reordering or re-encoding it.

## Security

Treat a signed URL as a bearer credential until it expires. Use a short lifetime, keep URLs out of logs and store the private key on the server.

Authorize the operation and choose the endpoint and allowed parameters in trusted application code. The signature covers only the fields listed above. The command name, `pVersion`, request body and extra parameters are outside the signature. For example, a read signature does not restrict access to a single `compId`.

## Build

```bash
mvn verify
```

This needs JDK 8 or later and Maven 3.9 or later. The tests that use OpenSSL are skipped if `bash` or `openssl` is missing.

## License

[Apache License 2.0](LICENSE). Bouncy Castle, the only runtime dependency, is under the MIT License.

OpenText, Archive Center, SAP and ArchiveLink are trademarks of their owners. This project is not affiliated with OpenText or SAP.
