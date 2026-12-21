package io.github.fahadbinhussain.sigil;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

/**
 * Pure-Java parsing/normalization of androidx.credentials requestJson
 * (WebAuthn creation/request options as JSON) into the fields the sigil
 * picker/protocol bundle carries, plus native origin derivation and
 * response-JSON construction. No Android imports: unit-tested on the JVM
 * (org.json from the framework at runtime, json.jar in tests).
 *
 * Parsing is strict where signing safety depends on it (challenge, rpId)
 * and loud everywhere: every failure names the offending field. Unknown
 * fields are ignored, matching WebAuthn JSON extensibility.
 */
public final class NativeRequest {
    private NativeRequest() {}

    public static final class Parsed {
        public String rpId;
        public String rpName;
        public byte[] challenge;
        public byte[] userId;
        public String userName;
        public String userDisplayName;
        public int[] algorithms = new int[0];
        public final List<byte[]> allowCredentialIds = new ArrayList<>();
        public final List<byte[]> excludeCredentialIds = new ArrayList<>();
        public String userVerification = "preferred";
        public String residentKey;
        public String attestation;
    }

    public static Parsed parseCreate(String requestJson) {
        JSONObject root = parseObject(requestJson, "create");
        Parsed out = new Parsed();
        out.challenge = requiredBase64Url(root, "challenge");
        JSONObject rp = root.optJSONObject("rp");
        if (rp == null) throw new IllegalArgumentException("create requestJson missing rp");
        out.rpId = validRpId(requiredString(rp, "id", "rp.id"));
        out.rpName = rp.optString("name", out.rpId);
        JSONObject user = root.optJSONObject("user");
        if (user == null) throw new IllegalArgumentException("create requestJson missing user");
        out.userId = requiredBase64Url(user, "id");
        out.userName = user.optString("name", "");
        out.userDisplayName = user.optString("displayName", out.userName);
        JSONArray params = root.optJSONArray("pubKeyCredParams");
        if (params != null) {
            List<Integer> algs = new ArrayList<>();
            for (int i = 0; i < params.length(); i++) {
                JSONObject p = params.optJSONObject(i);
                if (p != null && p.has("alg")) algs.add(p.optInt("alg"));
            }
            out.algorithms = new int[algs.size()];
            for (int i = 0; i < algs.size(); i++) out.algorithms[i] = algs.get(i);
        }
        credentialIds(root.optJSONArray("excludeCredentials"), out.excludeCredentialIds,
                "excludeCredentials");
        JSONObject selection = root.optJSONObject("authenticatorSelection");
        if (selection != null) {
            out.userVerification = selection.optString("userVerification", out.userVerification);
            out.residentKey = selection.optString("residentKey", null);
            if (out.residentKey == null && selection.has("requireResidentKey")) {
                out.residentKey = selection.optBoolean("requireResidentKey")
                        ? "required" : "discouraged";
            }
        }
        out.attestation = root.optString("attestation", "none");
        return out;
    }

    public static Parsed parseGet(String requestJson) {
        JSONObject root = parseObject(requestJson, "get");
        Parsed out = new Parsed();
        out.challenge = requiredBase64Url(root, "challenge");
        // rpId is optional in WebAuthn JSON (defaults to the origin host),
        // but a native app has no https origin to default from: GMS requires
        // it, and sigil cannot run the assetlinks check without it.
        out.rpId = validRpId(requiredString(root, "rpId", "rpId"));
        credentialIds(root.optJSONArray("allowCredentials"), out.allowCredentialIds,
                "allowCredentials");
        out.userVerification = root.optString("userVerification", out.userVerification);
        return out;
    }

    /**
     * rpId must be a bare hostname: it becomes the assetlinks URL host and
     * the authenticatorData rpIdHash input, so ports/paths/userinfo in it
     * are rejected loudly instead of being normalized away.
     */
    static String validRpId(String rpId) {
        String value = rpId.trim().toLowerCase();
        if (!value.matches("[a-z0-9]([a-z0-9-]*[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+")) {
            throw new IllegalArgumentException(
                    "requestJson rpId is not a bare hostname: " + rpId);
        }
        return value;
    }

    private static JSONObject parseObject(String requestJson, String op) {
        if (requestJson == null || requestJson.trim().isEmpty()) {
            throw new IllegalArgumentException(op + " requestJson is empty");
        }
        try {
            return new JSONObject(requestJson);
        } catch (JSONException e) {
            throw new IllegalArgumentException(op + " requestJson is not valid JSON: "
                    + e.getMessage(), e);
        }
    }

    private static String requiredString(JSONObject obj, String key, String label) {
        String value = obj.optString(key, null);
        if (value == null || value.trim().isEmpty()) {
            throw new IllegalArgumentException("requestJson missing " + label);
        }
        return value.trim();
    }

    private static byte[] requiredBase64Url(JSONObject obj, String key) {
        String value = obj.optString(key, null);
        if (value == null || value.isEmpty()) {
            throw new IllegalArgumentException("requestJson missing " + key);
        }
        return decodeBase64Url(value, key);
    }

    private static void credentialIds(JSONArray array, List<byte[]> out, String label) {
        if (array == null) return;
        for (int i = 0; i < array.length(); i++) {
            JSONObject entry = array.optJSONObject(i);
            if (entry == null) {
                throw new IllegalArgumentException(label + "[" + i + "] is not an object");
            }
            String id = entry.optString("id", null);
            if (id == null || id.isEmpty()) {
                throw new IllegalArgumentException(label + "[" + i + "] missing id");
            }
            out.add(decodeBase64Url(id, label + "[" + i + "].id"));
        }
    }

    /** Base64url decode tolerating missing padding (WebAuthn JSON style). */
    public static byte[] decodeBase64Url(String value, String label) {
        String v = value.trim();
        int rem = v.length() % 4;
        if (rem == 1) {
            throw new IllegalArgumentException(label + " is not valid base64url (length)");
        }
        if (rem > 0) v = v + "====".substring(rem);
        try {
            return Base64.getUrlDecoder().decode(v);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException(label + " is not valid base64url: "
                    + e.getMessage(), e);
        }
    }

    public static String base64Url(byte[] bytes) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    public static byte[] sha256(byte[] data) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(data);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    /** Native clientDataJSON origin for an app signing certificate. */
    public static String originForCert(byte[] certBytes) {
        return "android:apk-key-hash:" + base64Url(sha256(certBytes));
    }

    /** Assetlinks-style fingerprint: uppercase hex, colon-separated. */
    public static String certSha256Hex(byte[] certBytes) {
        return fingerprintHex(sha256(certBytes));
    }

    public static String fingerprintHex(byte[] hash) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < hash.length; i++) {
            if (i > 0) sb.append(':');
            sb.append(String.format("%02X", hash[i] & 0xff));
        }
        return sb.toString();
    }

    /** Normalize a fingerprint for comparison: strip colons/spaces, uppercase. */
    public static String normalizeFingerprint(String fingerprint) {
        if (fingerprint == null) return "";
        return fingerprint.replace(":", "").replace(" ", "").trim().toUpperCase();
    }

    /** registrationResponseJson for CreatePublicKeyCredentialResponse. */
    public static String registrationResponseJson(byte[] credentialId, byte[] clientDataJson,
            byte[] attestationObject) {
        try {
            JSONObject response = new JSONObject();
            response.put("clientDataJSON", base64Url(clientDataJson));
            response.put("attestationObject", base64Url(attestationObject));
            response.put("transports", new JSONArray().put("internal"));
            return credentialJson(credentialId, response);
        } catch (JSONException e) {
            throw new IllegalStateException(e);
        }
    }

    /** authenticationResponseJson for PublicKeyCredential. */
    public static String authenticationResponseJson(byte[] credentialId, byte[] clientDataJson,
            byte[] authenticatorData, byte[] signature, byte[] userHandle) {
        try {
            JSONObject response = new JSONObject();
            response.put("clientDataJSON", base64Url(clientDataJson));
            response.put("authenticatorData", base64Url(authenticatorData));
            response.put("signature", base64Url(signature));
            response.put("userHandle",
                    userHandle == null ? JSONObject.NULL : base64Url(userHandle));
            return credentialJson(credentialId, response);
        } catch (JSONException e) {
            throw new IllegalStateException(e);
        }
    }

    private static String credentialJson(byte[] credentialId, JSONObject response)
            throws JSONException {
        JSONObject root = new JSONObject();
        root.put("id", base64Url(credentialId));
        root.put("rawId", base64Url(credentialId));
        root.put("type", "public-key");
        root.put("authenticatorAttachment", "platform");
        root.put("clientExtensionResults", new JSONObject());
        root.put("response", response);
        return root.toString();
    }

    static byte[] utf8(String s) {
        return s.getBytes(StandardCharsets.UTF_8);
    }
}
