package io.github.fahadbinhussain.sigil.protocol;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.util.Arrays;
import org.junit.Test;

public class WebAuthnTest {

    @Test
    public void clientDataJsonShape() {
        byte[] challenge = {0, 1, 2, 3};
        String json = new String(WebAuthn.clientDataJson(
                "webauthn.get", challenge, "https://example.com"), StandardCharsets.UTF_8);
        assertEquals("{\"type\":\"webauthn.get\",\"challenge\":\"AAECAw\","
                + "\"origin\":\"https://example.com\",\"crossOrigin\":false}", json);
    }

    @Test
    public void authenticatorDataLayout() {
        byte[] authData = WebAuthn.authenticatorData("example.com",
                WebAuthn.FLAG_UP | WebAuthn.FLAG_UV, 0x01020304L);
        assertEquals(37, authData.length);
        assertArrayEquals(WebAuthn.sha256("example.com".getBytes(StandardCharsets.UTF_8)),
                Arrays.copyOfRange(authData, 0, 32));
        assertEquals(0x05, authData[32]);
        assertEquals(0x01, authData[33]);
        assertEquals(0x04, authData[36]);
    }

    @Test
    public void attestedDataLayout() throws Exception {
        KeyPair kp = es256();
        ECPublicKey pub = (ECPublicKey) kp.getPublic();
        byte[] cose = WebAuthn.coseEs256PublicKey(
                pub.getW().getAffineX().toByteArray(), pub.getW().getAffineY().toByteArray());
        byte[] credId = new byte[32];
        byte[] authData = WebAuthn.authenticatorDataWithAttested("example.com",
                WebAuthn.FLAG_UP | WebAuthn.FLAG_UV, 0, new byte[16], credId, cose);
        assertEquals(37 + 16 + 2 + 32 + cose.length, authData.length);
        assertEquals(WebAuthn.FLAG_UP | WebAuthn.FLAG_UV | WebAuthn.FLAG_AT, authData[32]);
        // COSE map header: 5 entries
        assertEquals(0xa5, cose[0] & 0xff);
    }

    @Test
    public void attestationObjectIsCborMap() {
        byte[] att = WebAuthn.attestationObjectNone(new byte[37]);
        assertEquals(0xa3, att[0] & 0xff); // map(3)
        String asText = new String(att, StandardCharsets.ISO_8859_1);
        assertTrue(asText.contains("fmt"));
        assertTrue(asText.contains("none"));
        assertTrue(asText.contains("attStmt"));
        assertTrue(asText.contains("authData"));
    }

    @Test
    public void assertionSignatureVerifies() throws Exception {
        KeyPair kp = es256();
        byte[] authData = WebAuthn.authenticatorData("example.com",
                WebAuthn.FLAG_UP | WebAuthn.FLAG_UV, 1);
        byte[] cdj = WebAuthn.clientDataJson("webauthn.get", new byte[32],
                "https://example.com");
        byte[] signed = concat(authData, WebAuthn.sha256(cdj));
        Signature signer = Signature.getInstance("SHA256withECDSA");
        signer.initSign(kp.getPrivate());
        signer.update(signed);
        byte[] sig = signer.sign();
        Signature verifier = Signature.getInstance("SHA256withECDSA");
        verifier.initVerify(kp.getPublic());
        verifier.update(signed);
        assertTrue(verifier.verify(sig));
    }

    @Test
    public void originCheck() {
        assertTrue(WebAuthn.originMatchesRpId("https://example.com", "example.com"));
        assertTrue(WebAuthn.originMatchesRpId("https://login.example.com", "example.com"));
        assertFalse(WebAuthn.originMatchesRpId("https://example.com.evil.com", "example.com"));
        assertFalse(WebAuthn.originMatchesRpId("https://notexample.com", "example.com"));
        assertFalse(WebAuthn.originMatchesRpId(null, "example.com"));
        assertFalse(WebAuthn.originMatchesRpId("https://example.com", null));
    }

    // callingCertSha256 fixture: SHA-256 fingerprint bytes 0x00..0x1f in
    // canonical colon-hex; its base64url is the native origin hash part.
    private static final String CERT_SHA256 =
            "00:01:02:03:04:05:06:07:08:09:0A:0B:0C:0D:0E:0F"
            + ":10:11:12:13:14:15:16:17:18:19:1A:1B:1C:1D:1E:1F";
    private static final String NATIVE_ORIGIN =
            "android:apk-key-hash:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";

    @Test
    public void nativeOriginDerivation() {
        assertEquals(NATIVE_ORIGIN, WebAuthn.nativeOriginForCertSha256(CERT_SHA256));
        // no-colon and lowercase hex spellings of the same fingerprint bytes
        assertEquals(NATIVE_ORIGIN, WebAuthn.nativeOriginForCertSha256(
                CERT_SHA256.replace(":", "").toLowerCase()));
        assertEquals(null, WebAuthn.nativeOriginForCertSha256(null));
        assertEquals(null, WebAuthn.nativeOriginForCertSha256(""));
        assertEquals(null, WebAuthn.nativeOriginForCertSha256("00:01:02"));
        assertEquals(null, WebAuthn.nativeOriginForCertSha256(
                CERT_SHA256.replace("0A", "ZZ")));
        // colons in the wrong places are not a fingerprint
        assertEquals(null, WebAuthn.nativeOriginForCertSha256(
                ":" + CERT_SHA256.replace(":", "")));
    }

    @Test
    public void originAllowedChromeSurface() {
        // absent surface (Chrome bundle) and explicit chrome: https rule
        assertTrue(WebAuthn.originAllowed(
                "https://example.com", "example.com", null, null, null));
        assertTrue(WebAuthn.originAllowed(
                "https://login.example.com", "example.com", "chrome", null, null));
        assertFalse(WebAuthn.originAllowed(
                "https://example.com.evil.com", "example.com", null, null, null));
        assertFalse(WebAuthn.originAllowed(
                "https://notexample.com", "example.com", "chrome", null, null));
        // a native origin is never accepted off the native surface, even
        // with a verified dalStatus and a matching cert
        assertFalse(WebAuthn.originAllowed(
                NATIVE_ORIGIN, "example.com", null, "verified", CERT_SHA256));
        assertFalse(WebAuthn.originAllowed(
                NATIVE_ORIGIN, "example.com", "chrome", "verified", CERT_SHA256));
        // unknown surface fails closed even for a matching https origin
        assertFalse(WebAuthn.originAllowed(
                "https://example.com", "example.com", "webview", null, null));
        assertFalse(WebAuthn.originAllowed(null, "example.com", null, null, null));
        assertFalse(WebAuthn.originAllowed(
                "https://example.com", null, null, null, null));
        assertFalse(WebAuthn.originAllowed(
                "https://example.com", "", null, null, null));
    }

    @Test
    public void originAllowedNativeSurface() {
        // the two accepted dalStatus values, exact strings only
        assertTrue(WebAuthn.originAllowed(NATIVE_ORIGIN, "sigil-test.invalid",
                "native", "verified", CERT_SHA256));
        assertTrue(WebAuthn.originAllowed(NATIVE_ORIGIN, "sigil-test.invalid",
                "native", "test-bypass", CERT_SHA256));
        assertFalse(WebAuthn.originAllowed(NATIVE_ORIGIN, "sigil-test.invalid",
                "native", null, CERT_SHA256));
        assertFalse(WebAuthn.originAllowed(NATIVE_ORIGIN, "sigil-test.invalid",
                "native", "", CERT_SHA256));
        assertFalse(WebAuthn.originAllowed(NATIVE_ORIGIN, "sigil-test.invalid",
                "native", "failed", CERT_SHA256));
        assertFalse(WebAuthn.originAllowed(NATIVE_ORIGIN, "sigil-test.invalid",
                "native", "VERIFIED", CERT_SHA256));
        assertFalse(WebAuthn.originAllowed(NATIVE_ORIGIN, "sigil-test.invalid",
                "native", "test_bypass", CERT_SHA256));
        // surface must be exactly "native"
        assertFalse(WebAuthn.originAllowed(NATIVE_ORIGIN, "sigil-test.invalid",
                "Native", "verified", CERT_SHA256));
        // cert fingerprint must be present, well-formed, and match the origin
        assertFalse(WebAuthn.originAllowed(NATIVE_ORIGIN, "sigil-test.invalid",
                "native", "verified", null));
        assertFalse(WebAuthn.originAllowed(NATIVE_ORIGIN, "sigil-test.invalid",
                "native", "verified", ""));
        assertFalse(WebAuthn.originAllowed(NATIVE_ORIGIN, "sigil-test.invalid",
                "native", "verified", "00:01:02"));
        String otherCert = "FF" + CERT_SHA256.substring(2);
        assertFalse(WebAuthn.originAllowed(NATIVE_ORIGIN, "sigil-test.invalid",
                "native", "verified", otherCert));
        // origin must be the exact native origin string: no padding, no
        // suffix, no case drift, no https origin on the native surface
        assertFalse(WebAuthn.originAllowed(NATIVE_ORIGIN + "=", "sigil-test.invalid",
                "native", "verified", CERT_SHA256));
        assertFalse(WebAuthn.originAllowed(NATIVE_ORIGIN + "x", "sigil-test.invalid",
                "native", "verified", CERT_SHA256));
        assertFalse(WebAuthn.originAllowed(
                "android:apk-key-hash:aaecAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
                "sigil-test.invalid", "native", "verified", CERT_SHA256));
        assertFalse(WebAuthn.originAllowed("https://sigil-test.invalid",
                "sigil-test.invalid", "native", "verified", CERT_SHA256));
        assertFalse(WebAuthn.originAllowed(null, "sigil-test.invalid",
                "native", "verified", CERT_SHA256));
        assertFalse(WebAuthn.originAllowed(NATIVE_ORIGIN, null,
                "native", "verified", CERT_SHA256));
        assertFalse(WebAuthn.originAllowed(NATIVE_ORIGIN, "",
                "native", "verified", CERT_SHA256));
    }

    @Test
    public void nativeOriginVerbatimInClientDataJson() {
        // providers pass the accepted origin string through untouched
        String json = new String(WebAuthn.clientDataJson(
                "webauthn.create", new byte[32], NATIVE_ORIGIN),
                StandardCharsets.UTF_8);
        assertTrue(json.contains("\"origin\":\"" + NATIVE_ORIGIN + "\""));
    }

    @Test
    public void cborNegativeInt() {
        // -7 encodes as 0x26
        assertArrayEquals(new byte[] {0x26}, Cbor.encode(-7));
        // -1 -> 0x20, -2 -> 0x21, -3 -> 0x22
        assertArrayEquals(new byte[] {0x20}, Cbor.encode(-1));
        assertArrayEquals(new byte[] {0x21}, Cbor.encode(-2));
    }

    private static KeyPair es256() throws Exception {
        KeyPairGenerator gen = KeyPairGenerator.getInstance("EC");
        gen.initialize(new ECGenParameterSpec("secp256r1"));
        return gen.generateKeyPair();
    }

    private static byte[] concat(byte[] a, byte[] b) {
        byte[] out = new byte[a.length + b.length];
        System.arraycopy(a, 0, out, 0, a.length);
        System.arraycopy(b, 0, out, a.length, b.length);
        return out;
    }
}
