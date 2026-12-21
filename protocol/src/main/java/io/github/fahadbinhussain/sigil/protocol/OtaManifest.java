package io.github.fahadbinhussain.sigil.protocol;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Parser for sigil's OTA manifest (ota/manifest.json in the public repo).
 * Pure Java on purpose: no org.json, so it unit-tests on the JVM and the
 * manual toolchain build needs no extra dependency.
 *
 * Shape:
 * {
 *   "apps": {
 *     "<packageName>": {
 *       "versionName": "0.1.1-spike",
 *       "versionCode": 2,
 *       "minSupportedVersionCode": 1,
 *       "sizeBytes": 12345,
 *       "sha256": "<hex>",
 *       "downloadUrl": "https://..."
 *     }
 *   }
 * }
 */
public final class OtaManifest {

    public static final class Entry {
        public final String versionName;
        public final long versionCode;
        public final long minSupportedVersionCode;
        public final long sizeBytes;
        public final String sha256;
        public final String downloadUrl;

        Entry(String versionName, long versionCode, long minSupportedVersionCode,
              long sizeBytes, String sha256, String downloadUrl) {
            this.versionName = versionName;
            this.versionCode = versionCode;
            this.minSupportedVersionCode = minSupportedVersionCode;
            this.sizeBytes = sizeBytes;
            this.sha256 = sha256;
            this.downloadUrl = downloadUrl;
        }

        public boolean isUpdateFor(long currentVersionCode) {
            return versionCode > currentVersionCode;
        }

        /** True when the running build is below the server-enforced floor. */
        public boolean isBelowFloor(long currentVersionCode) {
            return currentVersionCode < minSupportedVersionCode;
        }
    }

    private OtaManifest() {
    }

    /** Parse the manifest and return the entry for {@code packageName}. Throws loudly on any defect. */
    public static Entry parse(String json, String packageName) {
        Object root = new Parser(json).parseValue();
        Map<String, Object> rootMap = asObject(root, "manifest root");
        Map<String, Object> apps = asObject(rootMap.get("apps"), "manifest.apps");
        Object raw = apps.get(packageName);
        if (raw == null) {
            throw new IllegalArgumentException("manifest has no entry for " + packageName);
        }
        Map<String, Object> app = asObject(raw, "manifest.apps." + packageName);
        String versionName = asString(app.get("versionName"), "versionName");
        long versionCode = asLong(app.get("versionCode"), "versionCode");
        long floor = asLong(app.get("minSupportedVersionCode"), "minSupportedVersionCode");
        long sizeBytes = asLong(app.get("sizeBytes"), "sizeBytes");
        String sha256 = asString(app.get("sha256"), "sha256");
        String downloadUrl = asString(app.get("downloadUrl"), "downloadUrl");
        if (versionCode <= 0) {
            throw new IllegalArgumentException("manifest versionCode must be > 0, got " + versionCode);
        }
        if (sizeBytes <= 0) {
            throw new IllegalArgumentException("manifest sizeBytes must be > 0, got " + sizeBytes);
        }
        if (!sha256.matches("[0-9a-fA-F]{64}")) {
            throw new IllegalArgumentException("manifest sha256 is not 64 hex chars");
        }
        if (!downloadUrl.startsWith("https://")) {
            throw new IllegalArgumentException("manifest downloadUrl must be https: " + downloadUrl);
        }
        // Clamp the floor to the published build so a typo can never brick every client.
        floor = Math.max(1, Math.min(floor, versionCode));
        return new Entry(versionName, versionCode, floor, sizeBytes, sha256.toLowerCase(), downloadUrl);
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> asObject(Object value, String what) {
        if (!(value instanceof Map)) {
            throw new IllegalArgumentException(what + " is missing or not a JSON object");
        }
        return (Map<String, Object>) value;
    }

    private static String asString(Object value, String what) {
        if (!(value instanceof String) || ((String) value).isEmpty()) {
            throw new IllegalArgumentException(what + " is missing or not a non-empty string");
        }
        return (String) value;
    }

    private static long asLong(Object value, String what) {
        if (!(value instanceof Number)) {
            throw new IllegalArgumentException(what + " is missing or not a number");
        }
        return ((Number) value).longValue();
    }

    /** Minimal strict JSON parser: objects, arrays, strings, numbers, true/false/null. */
    private static final class Parser {
        private final String s;
        private int pos;

        Parser(String s) {
            if (s == null) {
                throw new IllegalArgumentException("manifest json is null");
            }
            this.s = s;
        }

        Object parseValue() {
            Object value = value();
            skipWhitespace();
            if (pos != s.length()) {
                throw error("trailing characters");
            }
            return value;
        }

        private IllegalArgumentException error(String msg) {
            return new IllegalArgumentException("manifest json: " + msg + " at offset " + pos);
        }

        private void skipWhitespace() {
            while (pos < s.length()) {
                char c = s.charAt(pos);
                if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
                    pos++;
                } else {
                    break;
                }
            }
        }

        private char peek() {
            skipWhitespace();
            if (pos >= s.length()) {
                throw error("unexpected end");
            }
            return s.charAt(pos);
        }

        private Object value() {
            char c = peek();
            switch (c) {
                case '{':
                    return object();
                case '[':
                    return array();
                case '"':
                    return string();
                case 't':
                    expect("true");
                    return Boolean.TRUE;
                case 'f':
                    expect("false");
                    return Boolean.FALSE;
                case 'n':
                    expect("null");
                    return null;
                default:
                    return number();
            }
        }

        private void expect(String literal) {
            if (!s.startsWith(literal, pos)) {
                throw error("expected " + literal);
            }
            pos += literal.length();
        }

        private Map<String, Object> object() {
            Map<String, Object> map = new LinkedHashMap<>();
            pos++; // {
            if (peek() == '}') {
                pos++;
                return map;
            }
            while (true) {
                if (peek() != '"') {
                    throw error("object key must be a string");
                }
                String key = string();
                if (peek() != ':') {
                    throw error("expected ':'");
                }
                pos++;
                map.put(key, value());
                char next = peek();
                if (next == ',') {
                    pos++;
                } else if (next == '}') {
                    pos++;
                    return map;
                } else {
                    throw error("expected ',' or '}'");
                }
            }
        }

        private java.util.List<Object> array() {
            java.util.List<Object> list = new java.util.ArrayList<>();
            pos++; // [
            if (peek() == ']') {
                pos++;
                return list;
            }
            while (true) {
                list.add(value());
                char next = peek();
                if (next == ',') {
                    pos++;
                } else if (next == ']') {
                    pos++;
                    return list;
                } else {
                    throw error("expected ',' or ']'");
                }
            }
        }

        private String string() {
            StringBuilder sb = new StringBuilder();
            pos++; // opening quote
            while (true) {
                if (pos >= s.length()) {
                    throw error("unterminated string");
                }
                char c = s.charAt(pos++);
                if (c == '"') {
                    return sb.toString();
                }
                if (c == '\\') {
                    if (pos >= s.length()) {
                        throw error("unterminated escape");
                    }
                    char e = s.charAt(pos++);
                    switch (e) {
                        case '"': sb.append('"'); break;
                        case '\\': sb.append('\\'); break;
                        case '/': sb.append('/'); break;
                        case 'b': sb.append('\b'); break;
                        case 'f': sb.append('\f'); break;
                        case 'n': sb.append('\n'); break;
                        case 'r': sb.append('\r'); break;
                        case 't': sb.append('\t'); break;
                        case 'u':
                            if (pos + 4 > s.length()) {
                                throw error("bad \\u escape");
                            }
                            sb.append((char) Integer.parseInt(s.substring(pos, pos + 4), 16));
                            pos += 4;
                            break;
                        default:
                            throw error("bad escape \\" + e);
                    }
                } else {
                    sb.append(c);
                }
            }
        }

        private Number number() {
            int start = pos;
            while (pos < s.length() && "-+0123456789.eE".indexOf(s.charAt(pos)) >= 0) {
                pos++;
            }
            if (start == pos) {
                throw error("expected a value");
            }
            String text = s.substring(start, pos);
            try {
                return Long.parseLong(text);
            } catch (NumberFormatException notLong) {
                try {
                    return Double.parseDouble(text);
                } catch (NumberFormatException bad) {
                    throw error("bad number " + text);
                }
            }
        }
    }
}
