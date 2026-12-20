package io.github.fahadbinhussain.sigil.dummy;

import android.content.Context;
import android.content.SharedPreferences;
import android.util.Base64;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.ArrayList;
import java.util.List;
import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

/**
 * Throwaway ES256 credential store for the spike. Plain SharedPreferences on
 * purpose: these are dummy keys for test RPs, never real passkeys. A real
 * provider keeps keys in its encrypted vault.
 */
public final class DummyStore {
    public static final class Credential {
        public byte[] id;
        public String rpId;
        public String userName;
        public byte[] userHandle;
        public PrivateKey privateKey;
        public ECPublicKey publicKey;
        public long signCount;
    }

    private final SharedPreferences prefs;

    public DummyStore(Context context) {
        prefs = context.getSharedPreferences("dummy_credentials", Context.MODE_PRIVATE);
    }

    public synchronized List<Credential> all() {
        List<Credential> out = new ArrayList<>();
        try {
            JSONArray array = new JSONArray(prefs.getString("credentials", "[]"));
            for (int i = 0; i < array.length(); i++) {
                out.add(fromJson(array.getJSONObject(i)));
            }
        } catch (Exception e) {
            throw new IllegalStateException("dummy store unreadable", e);
        }
        return out;
    }

    public synchronized Credential create(String rpId, String userName, byte[] userHandle)
            throws Exception {
        KeyPairGenerator gen = KeyPairGenerator.getInstance("EC");
        gen.initialize(new ECGenParameterSpec("secp256r1"), new SecureRandom());
        KeyPair pair = gen.generateKeyPair();
        Credential cred = new Credential();
        cred.id = new byte[32];
        new SecureRandom().nextBytes(cred.id);
        cred.rpId = rpId;
        cred.userName = userName;
        cred.userHandle = userHandle;
        cred.privateKey = pair.getPrivate();
        cred.publicKey = (ECPublicKey) pair.getPublic();
        cred.signCount = 0;
        List<Credential> all = all();
        all.add(cred);
        save(all);
        return cred;
    }

    public synchronized void bumpSignCount(byte[] credentialId) {
        List<Credential> all = all();
        for (Credential cred : all) {
            if (java.util.Arrays.equals(cred.id, credentialId)) cred.signCount++;
        }
        save(all);
    }

    private void save(List<Credential> credentials) {
        try {
            JSONArray array = new JSONArray();
            for (Credential cred : credentials) array.put(toJson(cred));
            prefs.edit().putString("credentials", array.toString()).apply();
        } catch (JSONException e) {
            throw new IllegalStateException(e);
        }
    }

    private JSONObject toJson(Credential cred) throws JSONException {
        JSONObject obj = new JSONObject();
        obj.put("id", b64(cred.id));
        obj.put("rpId", cred.rpId);
        obj.put("userName", cred.userName);
        obj.put("userHandle", cred.userHandle == null ? "" : b64(cred.userHandle));
        obj.put("privateKey", b64(cred.privateKey.getEncoded()));
        obj.put("publicKey", b64(cred.publicKey.getEncoded()));
        obj.put("signCount", cred.signCount);
        return obj;
    }

    private Credential fromJson(JSONObject obj) throws Exception {
        Credential cred = new Credential();
        cred.id = unb64(obj.getString("id"));
        cred.rpId = obj.getString("rpId");
        cred.userName = obj.optString("userName", "");
        String handle = obj.optString("userHandle", "");
        cred.userHandle = handle.isEmpty() ? null : unb64(handle);
        KeyFactory factory = KeyFactory.getInstance("EC");
        cred.privateKey = factory.generatePrivate(
                new PKCS8EncodedKeySpec(unb64(obj.getString("privateKey"))));
        PublicKey pub = factory.generatePublic(
                new X509EncodedKeySpec(unb64(obj.getString("publicKey"))));
        cred.publicKey = (ECPublicKey) pub;
        cred.signCount = obj.optLong("signCount", 0);
        return cred;
    }

    private static String b64(byte[] bytes) {
        return Base64.encodeToString(bytes, Base64.NO_WRAP);
    }

    private static byte[] unb64(String text) {
        return Base64.decode(text, Base64.NO_WRAP);
    }
}
