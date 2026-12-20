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
