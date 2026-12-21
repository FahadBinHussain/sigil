package io.github.fahadbinhussain.sigil;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import org.json.JSONObject;
import org.junit.Test;

/** Pure-Java tests: requestJson parse, origin hash, assetlinks, allowlist. */
public class NativeAdapterTest {
    private static final String CHALLENGE = NativeRequest.base64Url(
            "0123456789abcdef0123456789abcdef".getBytes(StandardCharsets.UTF_8));

    @Test
    public void parseCreateExtractsFields() {
        String json = "{"
                + "\"challenge\":\"" + CHALLENGE + "\","
                + "\"rp\":{\"id\":\"example.com\",\"name\":\"Example\"},"
                + "\"user\":{\"id\":\"" + NativeRequest.base64Url(new byte[] {1, 2, 3})
                + "\",\"name\":\"alice\",\"displayName\":\"Alice\"},"
                + "\"pubKeyCredParams\":[{\"type\":\"public-key\",\"alg\":-7},"
                + "{\"type\":\"public-key\",\"alg\":-257}],"
                + "\"attestation\":\"none\","
                + "\"authenticatorSelection\":{\"residentKey\":\"preferred\","
                + "\"userVerification\":\"required\"},"
                + "\"excludeCredentials\":[{\"type\":\"public-key\",\"id\":\""
                + NativeRequest.base64Url(new byte[] {9, 9}) + "\"}]"
                + "}";
        NativeRequest.Parsed parsed = NativeRequest.parseCreate(json);
        assertEquals("example.com", parsed.rpId);
        assertEquals("Example", parsed.rpName);
        assertEquals(32, parsed.challenge.length);
        assertEquals("alice", parsed.userName);
        assertTrue(Arrays.equals(new int[] {-7, -257}, parsed.algorithms));
        assertEquals(1, parsed.excludeCredentialIds.size());
        assertEquals("required", parsed.userVerification);
        assertEquals("preferred", parsed.residentKey);
    }

    @Test
    public void parseGetExtractsFields() {
        String json = "{\"challenge\":\"" + CHALLENGE + "\",\"rpId\":\"login.example.com\","
                + "\"allowCredentials\":[],\"userVerification\":\"preferred\"}";
        NativeRequest.Parsed parsed = NativeRequest.parseGet(json);
        assertEquals("login.example.com", parsed.rpId);
        assertEquals(0, parsed.allowCredentialIds.size());
    }

    @Test
    public void parseRejectsMissingRpIdAndBadJsonLoudly() {
        try {
            NativeRequest.parseGet("{\"challenge\":\"" + CHALLENGE + "\"}");
            fail("missing rpId must throw");
        } catch (IllegalArgumentException e) {
            assertTrue(e.getMessage().contains("rpId"));
        }
        try {
            NativeRequest.parseCreate("not json");
            fail("bad json must throw");
        } catch (IllegalArgumentException e) {
            assertTrue(e.getMessage().contains("not valid JSON"));
        }
        try {
            NativeRequest.parseGet("{\"challenge\":\"!!!\",\"rpId\":\"example.com\"}");
            fail("bad challenge must throw");
        } catch (IllegalArgumentException e) {
            assertTrue(e.getMessage().contains("challenge"));
        }
    }

    @Test
    public void rpIdMustBeBareHostname() {
        for (String bad : new String[] {"example.com:8443", "example.com/path",
                "user@example.com", "https://example.com", "localhost"}) {
            try {
                NativeRequest.parseGet("{\"challenge\":\"" + CHALLENGE
                        + "\",\"rpId\":\"" + bad + "\"}");
                fail("rpId " + bad + " must throw");
            } catch (IllegalArgumentException e) {
                assertTrue(e.getMessage().contains("rpId"));
            }
        }
    }

    @Test
    public void originIsApkKeyHashOfCert() {
        byte[] cert = "fake-cert-bytes".getBytes(StandardCharsets.UTF_8);
        String origin = NativeRequest.originForCert(cert);
        assertTrue(origin.startsWith("android:apk-key-hash:"));
        String hashPart = origin.substring("android:apk-key-hash:".length());
        assertTrue(Arrays.equals(NativeRequest.sha256(cert),
                NativeRequest.decodeBase64Url(hashPart, "origin")));
        assertTrue(!hashPart.contains("="));
        String hex = NativeRequest.certSha256Hex(cert);
        assertEquals(32 * 3 - 1, hex.length());
        assertEquals(hex.replace(":", ""), NativeRequest.normalizeFingerprint(
                hex.toLowerCase()));
    }

    @Test
    public void assetLinksVerifyAcceptsAndRejects() {
        byte[] cert = "fake-cert-bytes".getBytes(StandardCharsets.UTF_8);
        String fingerprint = NativeRequest.certSha256Hex(cert);
        String good = "[{\"relation\":[\"delegate_permission/common.handle_all_urls\","
                + "\"delegate_permission/common.get_login_creds\"],"
                + "\"target\":{\"namespace\":\"android_app\","
                + "\"package_name\":\"com.example.app\","
                + "\"sha256_cert_fingerprints\":[\"" + fingerprint + "\"]}}]";
        assertNull(AssetLinks.verify(good, "com.example.app", fingerprint));
        // lowercase, colon-less fingerprint in the file still matches
        assertNull(AssetLinks.verify(
                good.replace(fingerprint, fingerprint.replace(":", "").toLowerCase()),
                "com.example.app", fingerprint));
        assertTrue(AssetLinks.verify(good, "com.other.app", fingerprint)
                .contains("no android_app statement"));
        String noRelation = good.replace("get_login_creds", "handle_all_urls");
        assertTrue(AssetLinks.verify(noRelation, "com.example.app", fingerprint)
                .contains("lacks relation"));
        String wrongCert = NativeRequest.certSha256Hex(
                "other".getBytes(StandardCharsets.UTF_8));
        assertTrue(AssetLinks.verify(good, "com.example.app", wrongCert)
                .contains("do not include"));
        assertTrue(AssetLinks.verify("{}", "com.example.app", fingerprint)
                .contains("not a JSON array"));
        assertTrue(AssetLinks.verify("", "com.example.app", fingerprint)
                .contains("empty"));
    }

    @Test
    public void allowlistParseIgnoresCommentsAndBlanks() {
        assertEquals(new java.util.LinkedHashSet<>(Arrays.asList("a.b", "c.d")),
                NativeAllowlist.parse("a.b\n\n# comment\nc.d # trailing\n"));
        assertTrue(NativeAllowlist.parse(null).isEmpty());
    }

    @Test
    public void responseJsonShapes() throws Exception {
        byte[] credId = {1, 2, 3, 4};
        JSONObject reg = new JSONObject(NativeRequest.registrationResponseJson(
                credId, "{}".getBytes(StandardCharsets.UTF_8), new byte[] {5, 6}));
        assertEquals(NativeRequest.base64Url(credId), reg.getString("id"));
        assertEquals("public-key", reg.getString("type"));
        assertTrue(reg.getJSONObject("response").has("attestationObject"));
        JSONObject auth = new JSONObject(NativeRequest.authenticationResponseJson(
                credId, "{}".getBytes(StandardCharsets.UTF_8),
                new byte[] {7}, new byte[] {8}, null));
        assertTrue(auth.getJSONObject("response").has("signature"));
        assertTrue(auth.getJSONObject("response").isNull("userHandle"));
    }
}
