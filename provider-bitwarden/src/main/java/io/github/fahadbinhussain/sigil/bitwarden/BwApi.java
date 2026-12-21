package io.github.fahadbinhussain.sigil.bitwarden;

import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * Bitwarden/Vaultwarden API client (docs/provider-bitwarden.md).
 * Master password and tokens are never logged. Failures are loud with the
 * HTTP status and server error text (which contains no secrets).
 */
public final class BwApi {
    private final String identityBase;
    private final String apiBase;
    private final boolean allowLocalhostHttp;

    public BwApi(String serverUrl, boolean allowLocalhostHttp) {
        String base = serverUrl.trim();
        while (base.endsWith("/")) base = base.substring(0, base.length() - 1);
        this.allowLocalhostHttp = allowLocalhostHttp;
        // Bitwarden cloud split hosts; self-hosted/Vaultwarden use path shape.
        if (base.equals("https://vault.bitwarden.com") || base.equals("https://bitwarden.com")) {
            identityBase = "https://identity.bitwarden.com";
            apiBase = "https://api.bitwarden.com";
        } else if (base.equals("https://vault.bitwarden.eu")) {
            identityBase = "https://identity.bitwarden.eu";
            apiBase = "https://api.bitwarden.eu";
        } else {
            identityBase = base + "/identity";
            apiBase = base + "/api";
        }
        checkUrl(identityBase);
        checkUrl(apiBase);
    }

    private void checkUrl(String url) {
        if (url.startsWith("https://")) return;
        if (allowLocalhostHttp
                && (url.startsWith("http://localhost") || url.startsWith("http://127.0.0.1"))) {
            return;
        }
        throw new IllegalArgumentException(
                "refusing non-HTTPS vault server URL: " + url
                        + " (localhost HTTP only with the labelled test toggle on)");
    }

    public static final class TwoFactorRequired extends Exception {
        public final List<Integer> providers;

        TwoFactorRequired(List<Integer> providers) {
            super("two factor required, providers=" + providers);
            this.providers = providers;
        }
    }

    public static final class TokenResult {
        public String accessToken;
        public String refreshToken;
        public String encryptedUserKey;
        public String twoFactorRememberToken;
    }

    public BwCrypto.KdfSettings prelogin(String email) throws Exception {
        JSONObject body = new JSONObject().put("email", email.trim().toLowerCase());
        Response r = postJson(identityBase + "/accounts/prelogin/password", body, null);
        if (r.status == 404) {
            // Vaultwarden < 1.36 shape; labelled second method, not silent.
            r = postJson(identityBase + "/accounts/prelogin", body, null);
        }
        if (r.status != 200) throw httpError("prelogin", r);
        return parseKdf(new JSONObject(r.body));
    }

    static BwCrypto.KdfSettings parseKdf(JSONObject json) throws Exception {
        JSONObject settings = optObjectIgnoreCase(json, "kdfSettings");
        if (settings != null) {
            String type = settings.optString("kdfType", "");
            int kdfType;
            if (type.equalsIgnoreCase("PBKDF2_SHA256") || type.equals("0")) {
                kdfType = BwCrypto.KDF_PBKDF2;
            } else if (type.equalsIgnoreCase("Argon2id") || type.equals("1")) {
                kdfType = BwCrypto.KDF_ARGON2ID;
            } else {
                throw new IllegalArgumentException("unknown kdfType in prelogin: " + type);
            }
            return new BwCrypto.KdfSettings(kdfType,
                    settings.getInt("iterations"),
                    settings.optInt("memory", 0),
                    settings.optInt("parallelism", 0));
        }
        int kdfType = getIntIgnoreCase(json, "kdf");
        return new BwCrypto.KdfSettings(kdfType,
                getIntIgnoreCase(json, "kdfIterations"),
                optIntIgnoreCase(json, "kdfMemory", 0),
                optIntIgnoreCase(json, "kdfParallelism", 0));
    }

    public TokenResult login(String email, String masterPasswordHash, String deviceIdentifier,
            Integer twoFactorProvider, String twoFactorToken, boolean twoFactorRemember)
            throws Exception {
        StringBuilder form = new StringBuilder();
        form.append("grant_type=password");
        form.append("&username=").append(enc(email.trim().toLowerCase()));
        form.append("&password=").append(enc(masterPasswordHash));
        form.append("&scope=").append(enc("api offline_access"));
        form.append("&client_id=mobile");
        form.append("&deviceType=0");
        form.append("&deviceIdentifier=").append(enc(deviceIdentifier));
        form.append("&deviceName=").append(enc("sigil bitwarden provider"));
        if (twoFactorProvider != null) {
            form.append("&twoFactorProvider=").append(twoFactorProvider);
            form.append("&twoFactorToken=").append(enc(twoFactorToken == null ? "" : twoFactorToken));
            form.append("&twoFactorRemember=").append(twoFactorRemember ? "1" : "0");
        }
        Response r = postForm(identityBase + "/connect/token", form.toString());
        if (r.status == 400 && r.body.contains("Two factor required")) {
            throw new TwoFactorRequired(parseTwoFactorProviders(new JSONObject(r.body)));
        }
        if (r.status != 200) throw httpError("login", r);
        return parseToken(new JSONObject(r.body));
    }

    static List<Integer> parseTwoFactorProviders(JSONObject json) throws Exception {
        List<Integer> out = new ArrayList<>();
        JSONArray arr = optArrayIgnoreCase(json, "TwoFactorProviders");
        if (arr != null) {
            for (int i = 0; i < arr.length(); i++) {
                out.add(Integer.parseInt(arr.getString(i)));
            }
        }
        return out;
    }

    public TokenResult refresh(String refreshToken) throws Exception {
        String form = "grant_type=refresh_token&client_id=mobile&refresh_token="
                + enc(refreshToken);
        Response r = postForm(identityBase + "/connect/token", form);
        if (r.status != 200) throw httpError("refresh", r);
        return parseToken(new JSONObject(r.body));
    }

    static TokenResult parseToken(JSONObject json) throws Exception {
        TokenResult t = new TokenResult();
        t.accessToken = json.getString("access_token");
        t.refreshToken = json.optString("refresh_token", null);
        t.encryptedUserKey = optStringIgnoreCase(json, "Key");
        t.twoFactorRememberToken = optStringIgnoreCase(json, "TwoFactorToken");
        return t;
    }

    public JSONObject sync(String accessToken) throws Exception {
        Response r = request("GET", apiBase + "/sync", null, null, accessToken);
        if (r.status != 200) throw httpError("sync", r);
        return new JSONObject(r.body);
    }

    public JSONObject createCipher(String accessToken, JSONObject payload) throws Exception {
        Response r = postJson(apiBase + "/ciphers", payload, accessToken);
        if (r.status != 200 && r.status != 201) throw httpError("create cipher", r);
        return new JSONObject(r.body);
    }

    public JSONObject updateCipher(String accessToken, String cipherId, JSONObject payload)
            throws Exception {
        Response r = request("PUT", apiBase + "/ciphers/" + cipherId,
                payload.toString(), "application/json", accessToken);
        if (r.status != 200) throw httpError("update cipher", r);
        return new JSONObject(r.body);
    }

    // --- transport --------------------------------------------------------

    private static final class Response {
        final int status;
        final String body;

        Response(int status, String body) {
            this.status = status;
            this.body = body;
        }
    }

    private Response postJson(String url, JSONObject body, String accessToken) throws Exception {
        return request("POST", url, body.toString(), "application/json", accessToken);
    }

    private Response postForm(String url, String form) throws Exception {
        return request("POST", url, form, "application/x-www-form-urlencoded", null);
    }

    private Response request(String method, String url, String body, String contentType,
            String accessToken) throws Exception {
        HttpURLConnection conn = (HttpURLConnection) new URL(url).openConnection();
        conn.setRequestMethod(method);
        conn.setConnectTimeout(15000);
        conn.setReadTimeout(30000);
        conn.setRequestProperty("Accept", "application/json");
        if (accessToken != null) {
            conn.setRequestProperty("Authorization", "Bearer " + accessToken);
        }
        if (body != null) {
            conn.setDoOutput(true);
            conn.setRequestProperty("Content-Type", contentType);
            try (OutputStream out = conn.getOutputStream()) {
                out.write(body.getBytes(StandardCharsets.UTF_8));
            }
        }
        int status = conn.getResponseCode();
        InputStream in = status >= 400 ? conn.getErrorStream() : conn.getInputStream();
        String text = "";
        if (in != null) {
            StringBuilder sb = new StringBuilder();
            try (BufferedReader reader = new BufferedReader(
                    new InputStreamReader(in, StandardCharsets.UTF_8))) {
                String line;
                while ((line = reader.readLine()) != null) sb.append(line);
            }
            text = sb.toString();
        }
        conn.disconnect();
        return new Response(status, text);
    }

    private static Exception httpError(String what, Response r) {
        String detail = r.body.length() > 300 ? r.body.substring(0, 300) : r.body;
        return new Exception(what + " failed: HTTP " + r.status + " " + detail);
    }

    private static String enc(String value) throws Exception {
        return URLEncoder.encode(value, "UTF-8");
    }

    // --- case-insensitive JSON helpers (server casing varies) -------------

    static JSONObject optObjectIgnoreCase(JSONObject json, String key) throws Exception {
        for (java.util.Iterator<String> it = json.keys(); it.hasNext(); ) {
            String k = it.next();
            if (k.equalsIgnoreCase(key) && !json.isNull(k)) return json.getJSONObject(k);
        }
        return null;
    }

    static JSONArray optArrayIgnoreCase(JSONObject json, String key) throws Exception {
        for (java.util.Iterator<String> it = json.keys(); it.hasNext(); ) {
            String k = it.next();
            if (k.equalsIgnoreCase(key) && !json.isNull(k)) return json.getJSONArray(k);
        }
        return null;
    }

    static String optStringIgnoreCase(JSONObject json, String key) throws Exception {
        for (java.util.Iterator<String> it = json.keys(); it.hasNext(); ) {
            String k = it.next();
            if (k.equalsIgnoreCase(key) && !json.isNull(k)) return json.getString(k);
        }
        return null;
    }

    static int getIntIgnoreCase(JSONObject json, String key) throws Exception {
        for (java.util.Iterator<String> it = json.keys(); it.hasNext(); ) {
            String k = it.next();
            if (k.equalsIgnoreCase(key)) return json.getInt(k);
        }
        throw new IllegalArgumentException("missing field " + key + " in server response");
    }

    static int optIntIgnoreCase(JSONObject json, String key, int fallback) throws Exception {
        for (java.util.Iterator<String> it = json.keys(); it.hasNext(); ) {
            String k = it.next();
            if (k.equalsIgnoreCase(key) && !json.isNull(k)) return json.getInt(k);
        }
        return fallback;
    }
}
