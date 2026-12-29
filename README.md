# seckey-signer

Builds signed URLs (SecKeys) for OpenText Archive Center and other servers that speak SAP's ArchiveLink protocol. There is a Java class for your application and a shell script for testing, which needs only OpenSSL.

**Status:** the tests check the signatures with Bouncy Castle and OpenSSL, but the code has not yet run against a real Archive Center. Try the script against yours before you build on it.

## What you need

- The private key that belongs to the certificate on the server, as an unencrypted PEM file or a Java `PrivateKey`. Without that key you can't sign, so create a new pair and upload its certificate.
- The ID under which the certificate is stored on the server. It becomes `authId` in the URL.

## Test it from the command line

```bash
url=$(./scripts/seckey-url.sh key.pem cert.pem MYAPP_PROD \
      https://archive.example.com:8090/archive A1 361A524A3ECB5459E0000800099245EC)

curl -i "$url"                                # should return the document's details
curl -i "${url/accessMode=r/accessMode=rd}"   # should fail with a 401
```

The second request changes a signed value, so the signature no longer matches. If it succeeds too, the archive does not check SecKeys for reading, and the first result proves nothing.

The script signs with SHA-256. If the server refuses that, add `sha1` as the last argument.

## Use it from Java

```java
SecKeySigner signer = SecKeySigner.fromPem(
        Paths.get("key.pem"), Paths.get("cert.pem"), "MYAPP_PROD", "SHA256");

Map<String, String> p = new LinkedHashMap<>();
p.put("contRep", "A1");
p.put("docId", "361A524A3ECB5459E0000800099245EC");
p.put("compId", "data");
String url = signer.url("https://archive.example.com:8090/archive", "get", p, Duration.ofMinutes(10));
```

It runs on Java 8 and later and depends only on Bouncy Castle. If the key is in a keystore, pass the `PrivateKey` and `X509Certificate` to the constructor instead.

## How a SecKey is built

1. Take the values of the signed parameters exactly as they stand in the URL, percent-encoding included.
2. Join them in URL order, without names, separators or a line break. SAP's own sample is `K1361A524A3ECB5459E0000800099245ECrpawdf054_BCE_2619981104091537`.
3. Sign that text as a detached PKCS#7 signature in DER form, and leave the certificate out.
4. Base64-encode the signature, percent-encode the result and append it as `secKey`.

Every signature covers `accessMode`, `authId` and `expiration` (UTC, `yyyyMMddHHmmss`), plus these parameters:

| Command | accessMode | Signed parameters, in the order of SAP's tables |
|---|---|---|
| `info`, `get`, `docGet`, `search`, `attrSearch` | `r` | `contRep`, `docId` |
| `create` | `c` | `contRep`, `compId`, `docId`, `docProt` |
| `mCreate` | `c` | `contRep`, `docId`, `docProt` |
| `update` | `u` | `contRep`, `compId`, `docId` |
| `append` | `u` | `contRep`, `docId`, `compId` |
| `delete` | `d` | `contRep`, `docId`, `compId` |

Leave out what you don't send, such as `docProt`, or `compId` when it goes in the body of a POST. `pVersion` is never signed.

SAP describes the protocol in [SAP Content Server HTTP Interface](https://help.sap.com/doc/b743f868cdf249cfb829a5a121cc9436/7.0/en-US/SAPHTTPInterfaceOct.pdf). Other languages need only a PKCS#7 (CMS) library. In .NET, `SignedCms` with `detached: true` and `X509IncludeOption.None` gives the same result.

## If the server answers 401

- **Certificate:** the one on the server must belong to your private key, be enabled, and have rights for the operation.
- **ID:** `authId` must match the ID on the server exactly. Letters, digits, `_` and `-` avoid encoding problems.
- **Clock:** `expiration` is in UTC, and the server refuses the URL once that time has passed.
- **Digest:** try `sha1` in the script or `"SHA1"` in Java.

## Security

A signed URL works for anyone who has it until it expires. Keep the lifetime short, and keep full URLs out of logs. The private key belongs on your server, never in a browser or a mobile app.

## Build

```bash
mvn verify
```

This needs JDK 8 or later and Maven 3.9 or later. The tests that use OpenSSL are skipped if `bash` or `openssl` is missing.

## License

[Apache License 2.0](LICENSE). Bouncy Castle, the only runtime dependency, is under the MIT License.

OpenText, Archive Center, SAP and ArchiveLink are trademarks of their owners. This project is not affiliated with OpenText or SAP.
