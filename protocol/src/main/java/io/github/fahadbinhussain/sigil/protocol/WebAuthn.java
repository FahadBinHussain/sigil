package io.github.fahadbinhussain.sigil.protocol;

import java.io.ByteArrayOutputStream;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;

/** Pure-Java WebAuthn building blocks shared by providers and tests. */
public final class WebAuthn {
    private WebAuthn() {}

    public static final int FLAG_UP = 0x01;
    public static final int FLAG_UV = 0x04;
    public static final int FLAG_AT = 0x40;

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

    /** clientDataJSON for webauthn.get / webauthn.create. */
    public static byte[] clientDataJson(String type, byte[] challenge, String origin) {
        String json = "{\"type\":\"" + type + "\",\"challenge\":\"" + base64Url(challenge)
                + "\",\"origin\":\"" + origin + "\",\"crossOrigin\":false}";
        return json.getBytes(StandardCharsets.UTF_8);
    }

    /** authenticatorData for an assertion (no attested credential data). */
    public static byte[] authenticatorData(String rpId, int flags, long signCount) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] rpHash = sha256(rpId.getBytes(StandardCharsets.UTF_8));
        out.write(rpHash, 0, rpHash.length);
        out.write(flags);
        writeUint32(out, signCount);
        return out.toByteArray();
    }

    /** authenticatorData for registration, with attested credential data. */
    public static byte[] authenticatorDataWithAttested(String rpId, int flags, long signCount,
            byte[] aaguid, byte[] credentialId, byte[] cosePublicKey) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] base = authenticatorData(rpId, flags | FLAG_AT, signCount);
        out.write(base, 0, base.length);
        out.write(aaguid, 0, 16);
        out.write((credentialId.length >> 8) & 0xff);
        out.write(credentialId.length & 0xff);
        out.write(credentialId, 0, credentialId.length);
        out.write(cosePublicKey, 0, cosePublicKey.length);
        return out.toByteArray();
    }

    /** COSE_Key for an ES256 (P-256) public key from affine coordinates. */
    public static byte[] coseEs256PublicKey(byte[] x, byte[] y) {
        Map<Object, Object> key = new LinkedHashMap<>();
        key.put(1, 2);    // kty: EC2
        key.put(3, -7);   // alg: ES256
        key.put(-1, 1);   // crv: P-256
        key.put(-2, pad32(x));
        key.put(-3, pad32(y));
        return Cbor.encode(key);
    }

    /** fmt=none attestation object: {fmt, attStmt:{}, authData}. */
    public static byte[] attestationObjectNone(byte[] authenticatorData) {
        Map<Object, Object> att = new LinkedHashMap<>();
        att.put("fmt", "none");
        att.put("attStmt", new LinkedHashMap<>());
        att.put("authData", authenticatorData);
        return Cbor.encode(att);
    }

    /**
     * Registrable-domain-suffix check a provider must run before signing:
     * the origin host must equal the RP ID or be a subdomain of it.
     * (Public-suffix list handling is out of scope for the spike; Chrome has
     * already validated origin against RP ID before the hook point, this is
     * the provider's second, independent check.)
     */
    public static boolean originMatchesRpId(String origin, String rpId) {
        if (origin == null || rpId == null || rpId.isEmpty()) return false;
        String host;
        try {
            host = URI.create(origin).getHost();
        } catch (IllegalArgumentException e) {
            return false;
        }
        if (host == null) return false;
        host = host.toLowerCase();
        String rp = rpId.toLowerCase();
        return host.equals(rp) || host.endsWith("." + rp);
    }

    public static final String NATIVE_ORIGIN_PREFIX = "android:apk-key-hash:";

    /**
     * The one origin check a provider runs before signing, for every surface.
     *
     * Chrome (surface absent or "chrome"): the https origin host must match
     * the RP ID, as in originMatchesRpId.
     *
     * Native (surface exactly "native"): the origin must be the native
     * android:apk-key-hash origin of the calling app, accepted ONLY when
     * dalStatus is exactly "verified" (framework checked assetlinks for
     * rpId + calling package + cert) or exactly "test-bypass" (labelled
     * test RP, bannered in the picker), AND the origin hash equals the
     * unpadded base64url of the callingCertSha256 fingerprint bytes.
     * callingCertSha256 is itself SHA-256(calling cert) in colon-hex, so
     * the expected origin is prefix + base64url(those 32 bytes) — the same
     * value the framework builds as base64url(SHA-256(cert)).
     *
     * Anything else — unknown surface, missing/failed DAL, malformed or
     * mismatched cert fingerprint, padded/extra origin characters, an
     * https origin on the native surface, a native origin off it — fails
     * closed: false, and the provider refuses with origin_mismatch.
     * The origin string that passes here is used verbatim as the
     * clientDataJSON origin; it is never rewritten.
     */
    public static boolean originAllowed(String origin, String rpId, String surface,
            String dalStatus, String callingCertSha256) {
        if (rpId == null || rpId.isEmpty() || origin == null) return false;
        if (SigilProtocol.SURFACE_NATIVE.equals(surface)) {
            if (!SigilProtocol.DAL_VERIFIED.equals(dalStatus)
                    && !SigilProtocol.DAL_TEST_BYPASS.equals(dalStatus)) {
                return false;
            }
            String expected = nativeOriginForCertSha256(callingCertSha256);
            return expected != null && expected.equals(origin);
        }
        if (surface == null || SigilProtocol.SURFACE_CHROME.equals(surface)) {
            return originMatchesRpId(origin, rpId);
        }
        return false;
    }

    /**
     * Expected native origin for a callingCertSha256 fingerprint
     * (colon-separated hex, case-insensitive, exactly 32 bytes), or null
     * when the fingerprint is missing/malformed.
     */
    public static String nativeOriginForCertSha256(String callingCertSha256) {
        byte[] fingerprint = parseFingerprint(callingCertSha256);
        if (fingerprint == null) return null;
        return NATIVE_ORIGIN_PREFIX + base64Url(fingerprint);
    }

    private static byte[] parseFingerprint(String fingerprint) {
        if (fingerprint == null) return null;
        String hex = fingerprint;
        if (hex.length() == 95) {
            // canonical colon-separated form: XX:XX:...:XX
            for (int i = 2; i < 95; i += 3) {
                if (hex.charAt(i) != ':') return null;
            }
            hex = hex.replace(":", "");
        }
        if (hex.length() != 64) return null;
        byte[] out = new byte[32];
        for (int i = 0; i < 32; i++) {
            int hi = Character.digit(hex.charAt(i * 2), 16);
            int lo = Character.digit(hex.charAt(i * 2 + 1), 16);
            if (hi < 0 || lo < 0) return null;
            out[i] = (byte) ((hi << 4) | lo);
        }
        return out;
    }

    private static byte[] pad32(byte[] v) {
        if (v.length == 32) return v;
        byte[] out = new byte[32];
        int srcPos = Math.max(0, v.length - 32);
        int len = Math.min(32, v.length);
        System.arraycopy(v, srcPos, out, 32 - len, len);
        return out;
    }

    private static void writeUint32(ByteArrayOutputStream out, long v) {
        out.write((int) (v >> 24) & 0xff);
        out.write((int) (v >> 16) & 0xff);
        out.write((int) (v >> 8) & 0xff);
        out.write((int) v & 0xff);
    }
}
