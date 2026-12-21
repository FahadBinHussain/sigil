package io.github.fahadbinhussain.sigil.bitwarden;

import android.content.Context;
import android.content.SharedPreferences;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/**
 * Provider settings. Server URL + email are plain preferences (not secrets).
 * Tokens are encrypted with an Android Keystore AES-GCM key that never leaves
 * the device. The master password is never stored anywhere.
 */
public final class ProviderSettings {
    private static final String PREFS = "sigil-bitwarden";
    private static final String KEY_SERVER_URL = "serverUrl";
    private static final String KEY_EMAIL = "email";
    private static final String KEY_ACCESS_TOKEN = "accessTokenEnc";
    private static final String KEY_REFRESH_TOKEN = "refreshTokenEnc";
    private static final String KEY_ALLOW_LOCALHOST_HTTP = "allowLocalhostHttp";
    private static final String KEYSTORE_ALIAS = "sigil-bitwarden-token-key";

    private final SharedPreferences prefs;

    public ProviderSettings(Context context) {
        prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }

    public String serverUrl() {
        return prefs.getString(KEY_SERVER_URL, "");
    }

    public String email() {
        return prefs.getString(KEY_EMAIL, "");
    }

    public boolean isConfigured() {
        return !serverUrl().isEmpty() && !email().isEmpty();
    }

    public void saveAccount(String serverUrl, String email) {
        prefs.edit()
                .putString(KEY_SERVER_URL, serverUrl.trim())
                .putString(KEY_EMAIL, email.trim().toLowerCase())
                .apply();
    }

    public void saveTokens(String accessToken, String refreshToken) throws Exception {
        prefs.edit()
                .putString(KEY_ACCESS_TOKEN, encrypt(accessToken))
                .putString(KEY_REFRESH_TOKEN, encrypt(refreshToken))
                .apply();
    }

    public String accessToken() throws Exception {
        String enc = prefs.getString(KEY_ACCESS_TOKEN, null);
        return enc == null ? null : decrypt(enc);
    }

    public String refreshToken() throws Exception {
        String enc = prefs.getString(KEY_REFRESH_TOKEN, null);
        return enc == null ? null : decrypt(enc);
    }

    /** Labelled test toggle: plain HTTP to localhost only (adb reverse). */
    public boolean allowLocalhostHttp() {
        return prefs.getBoolean(KEY_ALLOW_LOCALHOST_HTTP, false);
    }

    public void setAllowLocalhostHttp(boolean allow) {
        prefs.edit().putBoolean(KEY_ALLOW_LOCALHOST_HTTP, allow).apply();
    }

    public void clearTokens() {
        prefs.edit().remove(KEY_ACCESS_TOKEN).remove(KEY_REFRESH_TOKEN).apply();
    }

    private SecretKey key() throws Exception {
        KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
        if (ks.containsAlias(KEYSTORE_ALIAS)) {
            return ((KeyStore.SecretKeyEntry) ks.getEntry(KEYSTORE_ALIAS, null)).getSecretKey();
        }
        KeyGenerator gen = KeyGenerator.getInstance(
                KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
        gen.init(new KeyGenParameterSpec.Builder(KEYSTORE_ALIAS,
                KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .build());
        return gen.generateKey();
    }

    private String encrypt(String plain) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, key());
        byte[] iv = cipher.getIV();
        byte[] ct = cipher.doFinal(plain.getBytes(StandardCharsets.UTF_8));
        byte[] out = new byte[iv.length + ct.length];
        System.arraycopy(iv, 0, out, 0, iv.length);
        System.arraycopy(ct, 0, out, iv.length, ct.length);
        return Base64.encodeToString(out, Base64.NO_WRAP);
    }

    private String decrypt(String encoded) throws Exception {
        byte[] raw = Base64.decode(encoded, Base64.NO_WRAP);
        byte[] iv = new byte[12];
        System.arraycopy(raw, 0, iv, 0, 12);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, key(), new GCMParameterSpec(128, iv));
        return new String(cipher.doFinal(raw, 12, raw.length - 12), StandardCharsets.UTF_8);
    }
}
