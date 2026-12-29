// SPDX-License-Identifier: Apache-2.0
package seckey;

import java.io.UnsupportedEncodingException;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.function.Function;
import java.util.regex.Pattern;

/** URL fields marked "Sign" in the SAP Content Server HTTP Interface, in addition to the common fields. */
enum ArchiveLinkCommand {
    INFO("info", "r"),
    GET("get", "r"),
    DOC_GET("docGet", "r"),
    SEARCH("search", "r"),
    ATTR_SEARCH("attrSearch", "r"),
    CREATE("create", "c", "compId", "docProt", "scanPerformed"),
    M_CREATE("mCreate", "c", "docProt", "scanPerformed"),
    UPDATE("update", "u", "compId", "scanPerformed"),
    APPEND("append", "u", "compId", "scanPerformed"),
    DELETE("delete", "d", "compId");

    private static final DateTimeFormatter UTC_STAMP =
            DateTimeFormatter.ofPattern("uuuuMMddHHmmss", Locale.ROOT).withZone(ZoneOffset.UTC);
    private static final Instant FIRST_YEAR = Instant.parse("0001-01-01T00:00:00Z");
    private static final Instant YEAR_10000 = Instant.parse("+10000-01-01T00:00:00Z");
    private static final Pattern PARAMETER_NAME = Pattern.compile("[A-Za-z0-9._~-]+");
    private static final List<String> GENERATED = Arrays.asList("accessMode", "authId", "expiration", "secKey");
    private static final List<String> COMMON_SIGNED = Arrays.asList("contRep", "docId", "accessMode", "authId", "expiration");
    private static final List<String> STANDARD = Arrays.asList(
            "pVersion", "contRep", "docId", "compId", "docProt", "scanPerformed", "pattern");

    private final String wireName;
    private final String accessMode;
    private final List<String> extraSigned;

    ArchiveLinkCommand(String wireName, String accessMode, String... extraSigned) {
        this.wireName = wireName;
        this.accessMode = accessMode;
        this.extraSigned = Arrays.asList(extraSigned);
    }

    static ArchiveLinkCommand named(String command) {
        for (ArchiveLinkCommand candidate : values()) {
            if (candidate.wireName.equals(command)) return candidate;
        }
        throw new IllegalArgumentException("Not a command with a SecKey: " + command);
    }

    String url(String baseUrl, Map<String, String> params, String authId, Instant expires,
               Function<String, String> sign) {
        checkBaseUrl(baseUrl);
        if (expires.isBefore(FIRST_YEAR) || !expires.isBefore(YEAR_10000)) {
            throw new IllegalArgumentException("Expiration must have a UTC year between 0001 and 9999");
        }
        Map<String, String> fields = parameters(params);
        fields.put("accessMode", accessMode);
        fields.put("authId", authId);
        fields.put("expiration", UTC_STAMP.format(expires));

        // Use the very same encoded values, in the very same order, for the URL and the signature.
        StringBuilder url = new StringBuilder(baseUrl).append('?').append(wireName);
        StringBuilder message = new StringBuilder();
        for (Map.Entry<String, String> field : fields.entrySet()) {
            String name = field.getKey();
            String value = encode(field.getValue());
            url.append('&').append(name).append('=').append(value);
            if (COMMON_SIGNED.contains(name) || extraSigned.contains(name)) {
                message.append(value);
            }
        }
        return url.append("&secKey=").append(encode(sign.apply(message.toString()))).toString();
    }

    private Map<String, String> parameters(Map<String, String> params) {
        Map<String, String> fields = new LinkedHashMap<>();
        fields.put("pVersion", "0045");  // A caller override retains the first position.
        Set<String> names = new TreeSet<>(String.CASE_INSENSITIVE_ORDER);
        names.addAll(GENERATED);
        for (Map.Entry<String, String> p : params.entrySet()) {
            String name = p.getKey();
            if (name == null || !PARAMETER_NAME.matcher(name).matches()) {
                throw new IllegalArgumentException("Invalid ArchiveLink parameter name");
            }
            if (!names.add(name)) {
                throw new IllegalArgumentException("Reserved or duplicate parameter: " + name);
            }
            for (String standard : STANDARD) {
                if (standard.equalsIgnoreCase(name) && !standard.equals(name)) {
                    throw new IllegalArgumentException("Use the parameter spelling " + standard);
                }
            }
            String value = p.getValue();
            if (value == null) throw new IllegalArgumentException("Null value for " + name);
            fields.put(name, value);
        }

        require(fields, "pVersion");
        require(fields, "contRep");
        require(fields, "docId");
        if (this == APPEND || this == SEARCH) require(fields, "compId");
        if (this == SEARCH || this == ATTR_SEARCH) require(fields, "pattern");
        if (this == M_CREATE && fields.containsKey("compId")) {
            throw new IllegalArgumentException("mCreate takes compId in the multipart body");
        }
        for (String name : Arrays.asList("docProt", "scanPerformed")) {
            if (fields.containsKey(name) && !extraSigned.contains(name)) {
                throw new IllegalArgumentException(name + " is not a parameter of " + wireName);
            }
        }
        return fields;
    }

    private static void require(Map<String, String> fields, String name) {
        String value = fields.get(name);
        if (value == null || value.trim().isEmpty()) {
            throw new IllegalArgumentException("Missing or blank parameter: " + name);
        }
    }

    private static void checkBaseUrl(String baseUrl) {
        try {
            URI uri = new URI(baseUrl);
            if (("https".equalsIgnoreCase(uri.getScheme()) || "http".equalsIgnoreCase(uri.getScheme()))
                    && uri.getHost() != null && uri.getPort() <= 65535 && uri.getRawUserInfo() == null
                    && uri.getRawQuery() == null && uri.getRawFragment() == null) return;
        } catch (URISyntaxException ignored) {
            // Do not echo a potentially sensitive URL in the exception.
        }
        throw new IllegalArgumentException("Expected an HTTP(S) base URL without credentials, query or fragment");
    }

    private static String encode(String value) {
        if (!StandardCharsets.UTF_8.newEncoder().canEncode(value)) {
            throw new IllegalArgumentException("Malformed Unicode in URL parameter");
        }
        try {
            return URLEncoder.encode(value, "UTF-8").replace("+", "%20").replace("*", "%2A").replace("%2C", ",");
        } catch (UnsupportedEncodingException impossible) {
            throw new AssertionError(impossible);
        }
    }
}
