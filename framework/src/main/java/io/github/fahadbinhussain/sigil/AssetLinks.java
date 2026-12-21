package io.github.fahadbinhussain.sigil;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

/**
 * Digital Asset Links verification for the native surface — the check GMS
 * normally performs before letting an app use passkeys for an rpId, moved
 * into sigil because sigil bypasses GMS. Pure parsing/verification here;
 * fetching lives in the picker (network, no redirects, fail closed).
 *
 * A statement authorizes the app only when ALL of these hold:
 * relation contains delegate_permission/common.get_login_creds, target
 * namespace is android_app, package_name matches exactly, and
 * sha256_cert_fingerprints contains the calling app's signing-cert hash.
 */
public final class AssetLinks {
    private AssetLinks() {}

    public static final String RELATION_GET_LOGIN_CREDS =
            "delegate_permission/common.get_login_creds";
    public static final String RELATION_HANDLE_ALL_URLS =
            "delegate_permission/common.handle_all_urls";

    /**
     * @return null when authorized, otherwise a loud human-readable reason
     *         naming exactly what failed (shown in the picker + log).
     */
    public static String verify(String assetLinksJson, String packageName,
            String certSha256Hex) {
        if (assetLinksJson == null || assetLinksJson.trim().isEmpty()) {
            return "assetlinks.json is empty";
        }
        JSONArray statements;
        try {
            statements = new JSONArray(assetLinksJson);
        } catch (JSONException e) {
            return "assetlinks.json is not a JSON array: " + e.getMessage();
        }
        String wantedFingerprint = NativeRequest.normalizeFingerprint(certSha256Hex);
        boolean sawPackage = false;
        boolean sawRelation = false;
        for (int i = 0; i < statements.length(); i++) {
            JSONObject statement = statements.optJSONObject(i);
            if (statement == null) continue;
            JSONObject target = statement.optJSONObject("target");
            if (target == null) continue;
            if (!"android_app".equals(target.optString("namespace"))) continue;
            if (!packageName.equals(target.optString("package_name"))) continue;
            sawPackage = true;
            if (!hasRelation(statement, RELATION_GET_LOGIN_CREDS)) continue;
            sawRelation = true;
            JSONArray fingerprints = target.optJSONArray("sha256_cert_fingerprints");
            if (fingerprints == null) continue;
            for (int j = 0; j < fingerprints.length(); j++) {
                String candidate = NativeRequest.normalizeFingerprint(
                        fingerprints.optString(j, ""));
                if (!candidate.isEmpty() && candidate.equals(wantedFingerprint)) {
                    return null;
                }
            }
        }
        if (!sawPackage) {
            return "assetlinks.json has no android_app statement for package " + packageName;
        }
        if (!sawRelation) {
            return "assetlinks.json statement for " + packageName + " lacks relation "
                    + RELATION_GET_LOGIN_CREDS;
        }
        return "assetlinks.json fingerprints for " + packageName
                + " do not include this app's signing cert " + certSha256Hex;
    }

    private static boolean hasRelation(JSONObject statement, String relation) {
        JSONArray relations = statement.optJSONArray("relation");
        if (relations == null) return false;
        for (int i = 0; i < relations.length(); i++) {
            if (relation.equals(relations.optString(i))) return true;
        }
        return false;
    }
}
