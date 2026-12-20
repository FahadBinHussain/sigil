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
