package io.github.fahadbinhussain.sigil.bitwarden;

import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.UUID;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * Vault sync parsing + Fido2Credentials mapping. Decrypted credential
 * metadata lives in memory in the provider process only; the on-disk cache
 * keeps the server's encrypted sync payload as-is.
 */
public final class BwVault {
    private BwVault() {}

    public static final class Credential {
        public String cipherId;
        public String cipherName;
        public String revisionDate;
        public boolean reprompt;
        public byte[] credentialId;
        public String rpId;
        public String rpName;
        public String userName;
        public String userDisplayName;
        public byte[] userHandle;
        public long counter;
        public boolean discoverable;
        // Encrypted keyValue EncString + key to decrypt it, kept so the
        // private key is only decrypted at signing time, in-process.
        public String encryptedKeyValue;
        public BwCrypto.SymmetricKey fieldKey;
        // Raw cipher JSON for counter write-back preserving other fields.
        public JSONObject rawCipher;
    }

    public static final class SyncResult {
        public String userId;
        public String encryptedUserKey;
        public final List<Credential> credentials = new ArrayList<>();
        public int cipherCount;
        public int skippedNonLogin;
        public int skippedNoFido2;
    }

    public static SyncResult parseSync(JSONObject sync, BwCrypto.SymmetricKey userKey)
            throws Exception {
        SyncResult result = new SyncResult();
        JSONObject profile = BwApi.optObjectIgnoreCase(sync, "profile");
        if (profile == null) throw new IllegalArgumentException("sync response missing profile");
        result.userId = BwApi.optStringIgnoreCase(profile, "id");
        result.encryptedUserKey = BwApi.optStringIgnoreCase(profile, "key");
        JSONArray ciphers = BwApi.optArrayIgnoreCase(sync, "ciphers");
        if (ciphers == null) return result;
        result.cipherCount = ciphers.length();
        for (int i = 0; i < ciphers.length(); i++) {
            JSONObject cipher = ciphers.getJSONObject(i);
            int type = BwApi.optIntIgnoreCase(cipher, "type", -1);
            if (type != 1) {
                result.skippedNonLogin++;
                continue;
            }
            JSONObject login = BwApi.optObjectIgnoreCase(cipher, "login");
            JSONArray fido2 = login == null
                    ? null : BwApi.optArrayIgnoreCase(login, "fido2Credentials");
            if (fido2 == null || fido2.length() == 0) {
                result.skippedNoFido2++;
                continue;
            }
            if (fido2.length() > 1) {
                // One passkey per item in practice; read [0], never silently.
                System.err.println("sigil-bitwarden: cipher has " + fido2.length()
                        + " fido2Credentials, using first only");
            }
            BwCrypto.SymmetricKey fieldKey = fieldKey(cipher, userKey);
            JSONObject cred = fido2.getJSONObject(0);
            Credential c = new Credential();
            c.cipherId = BwApi.optStringIgnoreCase(cipher, "id");
            c.revisionDate = BwApi.optStringIgnoreCase(cipher, "revisionDate");
            c.reprompt = BwApi.optIntIgnoreCase(cipher, "reprompt", 0) == 1;
            String encName = BwApi.optStringIgnoreCase(cipher, "name");
            c.cipherName = encName == null ? "" : BwCrypto.decryptString(fieldKey, encName);
            c.credentialId = parseCredentialId(
                    decryptField(fieldKey, cred, "credentialId", true));
            c.rpId = decryptField(fieldKey, cred, "rpId", true);
            c.rpName = decryptField(fieldKey, cred, "rpName", false);
            c.userName = decryptField(fieldKey, cred, "userName", false);
            c.userDisplayName = decryptField(fieldKey, cred, "userDisplayName", false);
            String userHandle = decryptField(fieldKey, cred, "userHandle", false);
            c.userHandle = userHandle == null ? null : base64UrlDecode(userHandle);
            String counter = decryptField(fieldKey, cred, "counter", false);
            c.counter = counter == null ? 0 : Long.parseLong(counter);
            c.discoverable = "true".equals(decryptField(fieldKey, cred, "discoverable", false));
            c.encryptedKeyValue = BwApi.optStringIgnoreCase(cred, "keyValue");
            if (c.encryptedKeyValue == null) {
                throw new IllegalArgumentException("fido2 credential missing keyValue");
            }
            c.fieldKey = fieldKey;
            c.rawCipher = cipher;
            result.credentials.add(c);
        }
        return result;
    }

    static BwCrypto.SymmetricKey fieldKey(JSONObject cipher, BwCrypto.SymmetricKey userKey)
            throws Exception {
        String wrapped = BwApi.optStringIgnoreCase(cipher, "key");
        if (wrapped == null) return userKey; // legacy unkeyed cipher
        return BwCrypto.SymmetricKey.from64(BwCrypto.decrypt(userKey, wrapped));
    }

    private static String decryptField(BwCrypto.SymmetricKey key, JSONObject cred,
            String field, boolean required) throws Exception {
        String enc = BwApi.optStringIgnoreCase(cred, field);
        if (enc == null) {
            if (required) {
                throw new IllegalArgumentException("fido2 credential missing " + field);
            }
            return null;
        }
        return BwCrypto.decryptString(key, enc);
    }

    /** credentialId: "b64."+base64url-no-pad, or UUID GUID (Bitwarden-created). */
    public static byte[] parseCredentialId(String value) {
        if (value.startsWith("b64.")) {
            return base64UrlDecode(value.substring(4));
        }
        UUID uuid = UUID.fromString(value);
        byte[] out = new byte[16];
        long msb = uuid.getMostSignificantBits();
        long lsb = uuid.getLeastSignificantBits();
        for (int i = 0; i < 8; i++) {
            out[i] = (byte) (msb >>> (56 - i * 8));
            out[8 + i] = (byte) (lsb >>> (56 - i * 8));
        }
        return out;
    }

    public static String formatCredentialId(byte[] rawId) {
        return "b64." + base64UrlEncode(rawId);
    }

    public static String base64UrlEncode(byte[] bytes) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    public static byte[] base64UrlDecode(String value) {
        return Base64.getUrlDecoder().decode(value);
    }

    /** Decrypt keyValue (PKCS#8 DER, base64url-no-pad) at signing time only. */
    public static ECPrivateKey privateKey(Credential cred) throws Exception {
        String keyValue = BwCrypto.decryptString(cred.fieldKey, cred.encryptedKeyValue);
        byte[] pkcs8 = base64UrlDecode(keyValue);
        return (ECPrivateKey) KeyFactory.getInstance("EC")
                .generatePrivate(new PKCS8EncodedKeySpec(pkcs8));
    }

    public static final class NewCredential {
        public byte[] credentialId;
        public ECPublicKey publicKey;
        public JSONObject cipherPayload;
    }

    /**
     * Build a create-cipher payload holding a fresh ES256 passkey.
     * Fresh 64-byte cipher key wrapped with the user key; every field
     * encrypted with the cipher key; counter "0", discoverable true.
     */
    public static NewCredential buildCreateCipher(BwCrypto.SymmetricKey userKey, String userId,
            String rpId, String rpName, String userName, String userDisplayName,
            byte[] userHandle) throws Exception {
        KeyPairGenerator gen = KeyPairGenerator.getInstance("EC");
        gen.initialize(new ECGenParameterSpec("secp256r1"), new SecureRandom());
        KeyPair pair = gen.generateKeyPair();
        byte[] credentialId = new byte[16];
        new SecureRandom().nextBytes(credentialId);

        byte[] cipherKeyRaw = new byte[64];
        new SecureRandom().nextBytes(cipherKeyRaw);
        BwCrypto.SymmetricKey cipherKey = BwCrypto.SymmetricKey.from64(cipherKeyRaw);

        JSONObject cred = new JSONObject();
        cred.put("credentialId", enc(cipherKey, formatCredentialId(credentialId)));
        cred.put("keyType", enc(cipherKey, "public-key"));
        cred.put("keyAlgorithm", enc(cipherKey, "ECDSA"));
        cred.put("keyCurve", enc(cipherKey, "P-256"));
        cred.put("keyValue", enc(cipherKey, base64UrlEncode(pair.getPrivate().getEncoded())));
        cred.put("rpId", enc(cipherKey, rpId));
        if (rpName != null) cred.put("rpName", enc(cipherKey, rpName));
        if (userHandle != null) cred.put("userHandle", enc(cipherKey, base64UrlEncode(userHandle)));
        if (userName != null) cred.put("userName", enc(cipherKey, userName));
        if (userDisplayName != null) {
            cred.put("userDisplayName", enc(cipherKey, userDisplayName));
        }
        cred.put("counter", enc(cipherKey, "0"));
        cred.put("discoverable", enc(cipherKey, "true"));
        cred.put("creationDate", Instant.now().toString());

        JSONObject login = new JSONObject();
        login.put("fido2Credentials", new JSONArray().put(cred));
        if (userName != null) login.put("username", enc(cipherKey, userName));
        JSONArray uris = new JSONArray().put(new JSONObject()
                .put("uri", enc(cipherKey, "https://" + rpId))
                .put("match", JSONObject.NULL));
        login.put("uris", uris);

        JSONObject payload = new JSONObject();
        payload.put("type", 1);
        payload.put("encryptedFor", userId);
        payload.put("key", BwCrypto.encrypt(userKey, cipherKeyRaw));
        payload.put("name", enc(cipherKey, rpName != null ? rpName : rpId));
        payload.put("login", login);
        payload.put("favorite", false);
        payload.put("reprompt", 0);

        NewCredential out = new NewCredential();
        out.credentialId = credentialId;
        out.publicKey = (ECPublicKey) pair.getPublic();
        out.cipherPayload = payload;
        return out;
    }

    /**
     * Counter write-back payload: clone raw cipher, re-encrypt only counter,
     * carry lastKnownRevisionDate for stale-write protection.
     */
    public static JSONObject buildCounterUpdate(Credential cred, long newCounter)
            throws Exception {
        JSONObject payload = new JSONObject(cred.rawCipher.toString());
        JSONObject login = BwApi.optObjectIgnoreCase(payload, "login");
        JSONArray fido2 = BwApi.optArrayIgnoreCase(login, "fido2Credentials");
        fido2.getJSONObject(0).put("counter",
                enc(cred.fieldKey, String.valueOf(newCounter)));
        if (cred.revisionDate != null) {
            payload.put("lastKnownRevisionDate", cred.revisionDate);
        }
        return payload;
    }

    private static String enc(BwCrypto.SymmetricKey key, String value) throws Exception {
        return BwCrypto.encryptString(key, value);
    }

    static byte[] utf8(String s) {
        return s.getBytes(StandardCharsets.UTF_8);
    }
}
