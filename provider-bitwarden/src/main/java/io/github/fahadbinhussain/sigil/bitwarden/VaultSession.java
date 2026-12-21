package io.github.fahadbinhussain.sigil.bitwarden;

import android.content.Context;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.UUID;
import org.json.JSONObject;

/**
 * In-process vault session. User key lives in memory only, with a TTL;
 * the on-disk cache is the server's own encrypted sync payload.
 * Master password is used to derive keys and then dropped by callers.
 */
public final class VaultSession {
    private static final long TTL_MS = 15 * 60 * 1000;
    private static VaultSession instance;

    private BwCrypto.SymmetricKey userKey;
    private BwVault.SyncResult sync;
    private String accessToken;
    private long unlockedAtMs;

    private VaultSession() {}

    public static synchronized VaultSession get() {
        if (instance == null) instance = new VaultSession();
        return instance;
    }

    public synchronized boolean isUnlocked() {
        if (userKey == null || sync == null) return false;
        if (System.currentTimeMillis() - unlockedAtMs > TTL_MS) {
            lock();
            return false;
        }
        return true;
    }

    public synchronized void lock() {
        userKey = null;
        sync = null;
        accessToken = null;
        unlockedAtMs = 0;
    }

    public synchronized BwVault.SyncResult sync() {
        return isUnlocked() ? sync : null;
    }

    public synchronized BwCrypto.SymmetricKey userKey() {
        return isUnlocked() ? userKey : null;
    }

    public synchronized String accessToken() {
        return accessToken;
    }

    public synchronized void setUnlocked(BwCrypto.SymmetricKey userKey,
            BwVault.SyncResult sync, String accessToken) {
        this.userKey = userKey;
        this.sync = sync;
        this.accessToken = accessToken;
        this.unlockedAtMs = System.currentTimeMillis();
    }

    /** Full login: prelogin -> master key -> token -> sync -> unwrap -> parse. */
    public BwVault.SyncResult login(Context context, String serverUrl, String email,
            char[] password, Integer twoFactorProvider, String twoFactorToken,
            boolean allowLocalhostHttp) throws Exception {
        ProviderSettings settings = new ProviderSettings(context);
        BwApi api = new BwApi(serverUrl, allowLocalhostHttp);
        BwCrypto.KdfSettings kdf = api.prelogin(email);
        byte[] masterKey = BwCrypto.masterKey(email, password, kdf);
        String hash = BwCrypto.masterPasswordHash(masterKey, password);
        BwApi.TokenResult token = api.login(email, hash, deviceIdentifier(context),
                twoFactorProvider, twoFactorToken, true);
        if (token.refreshToken != null) {
            settings.saveTokens(token.accessToken, token.refreshToken);
        }
        JSONObject syncJson = api.sync(token.accessToken);
        String encryptedUserKey = token.encryptedUserKey;
        JSONObject profile = BwApi.optObjectIgnoreCase(syncJson, "profile");
        if (profile != null) {
            String fromSync = BwApi.optStringIgnoreCase(profile, "key");
            if (fromSync != null) encryptedUserKey = fromSync;
        }
        if (encryptedUserKey == null) {
            throw new IllegalStateException(
                    "server returned no encrypted user key in token or sync profile");
        }
        BwCrypto.SymmetricKey userKey = BwCrypto.unwrapUserKey(masterKey, encryptedUserKey);
        BwVault.SyncResult parsed = BwVault.parseSync(syncJson, userKey);
        settings.saveAccount(serverUrl, email);
        writeCache(context, syncJson);
        setUnlocked(userKey, parsed, token.accessToken);
        return parsed;
    }

    /** Re-sync with the current access token (after create/counter update). */
    public BwVault.SyncResult resync(Context context, boolean allowLocalhostHttp)
            throws Exception {
        ProviderSettings settings = new ProviderSettings(context);
        BwApi api = new BwApi(settings.serverUrl(), allowLocalhostHttp);
        JSONObject syncJson = api.sync(accessToken);
        BwVault.SyncResult parsed = BwVault.parseSync(syncJson, userKey);
        writeCache(context, syncJson);
        setUnlocked(userKey, parsed, accessToken);
        return parsed;
    }

    public BwApi api(Context context, boolean allowLocalhostHttp) {
        return new BwApi(new ProviderSettings(context).serverUrl(), allowLocalhostHttp);
    }

    private String deviceIdentifier(Context context) {
        android.content.SharedPreferences prefs =
                context.getSharedPreferences("sigil-bitwarden", Context.MODE_PRIVATE);
        String id = prefs.getString("deviceIdentifier", null);
        if (id == null) {
            id = UUID.randomUUID().toString();
            prefs.edit().putString("deviceIdentifier", id).apply();
        }
        return id;
    }

    private void writeCache(Context context, JSONObject syncJson) throws Exception {
        File file = new File(context.getFilesDir(), "sync-cache.json");
        Files.write(file.toPath(), syncJson.toString().getBytes(StandardCharsets.UTF_8));
    }
}
