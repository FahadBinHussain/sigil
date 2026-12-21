package io.github.fahadbinhussain.sigil.bitwarden;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

import java.security.Signature;
import java.util.Arrays;
import org.json.JSONArray;
import org.json.JSONObject;
import org.junit.Test;

public class BwVaultTest {

    private BwCrypto.SymmetricKey userKey() {
        byte[] raw = new byte[64];
        Arrays.fill(raw, (byte) 3);
        return BwCrypto.SymmetricKey.from64(raw);
    }

    @Test
    public void credentialIdBothForms() {
        byte[] raw = new byte[16];
        for (int i = 0; i < 16; i++) raw[i] = (byte) i;
        assertArrayEquals(raw, BwVault.parseCredentialId(BwVault.formatCredentialId(raw)));
        byte[] guid = BwVault.parseCredentialId("00112233-4455-6677-8899-aabbccddeeff");
        assertEquals(16, guid.length);
        assertEquals(0x00, guid[0]);
        assertEquals((byte) 0xff, guid[15]);
    }

    @Test
    public void createThenSyncParseRoundTripAndSign() throws Exception {
        BwCrypto.SymmetricKey userKey = userKey();
        BwVault.NewCredential created = BwVault.buildCreateCipher(userKey, "user-uuid",
                "webauthn.io", "WebAuthn.io", "alice", "Alice", new byte[]{1, 2, 3});
        JSONObject cipher = new JSONObject(created.cipherPayload.toString());
        cipher.put("id", "cipher-uuid");
        cipher.put("revisionDate", "2026-12-21T00:00:00Z");
        JSONObject sync = new JSONObject()
                .put("profile", new JSONObject().put("id", "user-uuid"))
                .put("ciphers", new JSONArray().put(cipher));

        BwVault.SyncResult result = BwVault.parseSync(sync, userKey);
        assertEquals(1, result.credentials.size());
        BwVault.Credential cred = result.credentials.get(0);
        assertEquals("webauthn.io", cred.rpId);
        assertEquals("alice", cred.userName);
        assertArrayEquals(created.credentialId, cred.credentialId);
        assertArrayEquals(new byte[]{1, 2, 3}, cred.userHandle);
        assertEquals(0, cred.counter);
        assertTrue(cred.discoverable);

        // Private key decrypts from keyValue and signature verifies.
        byte[] message = "authData||clientDataHash".getBytes("UTF-8");
        Signature signer = Signature.getInstance("SHA256withECDSA");
        signer.initSign(BwVault.privateKey(cred));
        signer.update(message);
        byte[] sig = signer.sign();
        Signature verifier = Signature.getInstance("SHA256withECDSA");
        verifier.initVerify(created.publicKey);
        verifier.update(message);
        assertTrue(verifier.verify(sig));
    }

    @Test
    public void legacyUnkeyedCipherParses() throws Exception {
        BwCrypto.SymmetricKey userKey = userKey();
        JSONObject cred = new JSONObject()
                .put("credentialId", BwCrypto.encryptString(userKey, "b64.AQID"))
                .put("keyValue", BwCrypto.encryptString(userKey, "AAAA"))
                .put("rpId", BwCrypto.encryptString(userKey, "example.com"))
                .put("counter", BwCrypto.encryptString(userKey, "5"));
        JSONObject cipher = new JSONObject()
                .put("id", "c1").put("type", 1)
                .put("name", BwCrypto.encryptString(userKey, "Example"))
                .put("login", new JSONObject()
                        .put("fido2Credentials", new JSONArray().put(cred)));
        JSONObject sync = new JSONObject()
                .put("profile", new JSONObject().put("id", "u"))
                .put("ciphers", new JSONArray().put(cipher));
        BwVault.SyncResult result = BwVault.parseSync(sync, userKey);
        assertEquals(1, result.credentials.size());
        assertEquals(5, result.credentials.get(0).counter);
        assertEquals("Example", result.credentials.get(0).cipherName);
    }

    @Test
    public void counterUpdatePayload() throws Exception {
        BwCrypto.SymmetricKey userKey = userKey();
        BwVault.NewCredential created = BwVault.buildCreateCipher(userKey, "u",
                "example.com", null, "bob", null, null);
        JSONObject cipher = new JSONObject(created.cipherPayload.toString());
        cipher.put("id", "c1");
        cipher.put("revisionDate", "2026-12-21T00:00:00Z");
        JSONObject sync = new JSONObject()
                .put("profile", new JSONObject().put("id", "u"))
                .put("ciphers", new JSONArray().put(cipher));
        BwVault.Credential cred = BwVault.parseSync(sync, userKey).credentials.get(0);
        JSONObject update = BwVault.buildCounterUpdate(cred, 6);
        assertEquals("2026-12-21T00:00:00Z", update.getString("lastKnownRevisionDate"));
        String encCounter = update.getJSONObject("login")
                .getJSONArray("fido2Credentials").getJSONObject(0).getString("counter");
        assertEquals("6", BwCrypto.decryptString(cred.fieldKey, encCounter));
    }

    @Test
    public void preloginShapesParse() throws Exception {
        BwCrypto.KdfSettings a = BwApi.parseKdf(new JSONObject(
                "{\"kdfSettings\":{\"kdfType\":\"Argon2id\",\"iterations\":3,"
                        + "\"memory\":64,\"parallelism\":4}}"));
        assertEquals(BwCrypto.KDF_ARGON2ID, a.type);
        assertEquals(64, a.memoryMiB);
        BwCrypto.KdfSettings b = BwApi.parseKdf(new JSONObject(
                "{\"kdf\":0,\"kdfIterations\":600000,\"kdfMemory\":null}"));
        assertEquals(BwCrypto.KDF_PBKDF2, b.type);
        assertEquals(600000, b.iterations);
    }

    @Test
    public void twoFactorProvidersParse() throws Exception {
        assertEquals(Arrays.asList(0, 1), BwApi.parseTwoFactorProviders(new JSONObject(
                "{\"TwoFactorProviders\":[\"0\",\"1\"]}")));
    }
}
