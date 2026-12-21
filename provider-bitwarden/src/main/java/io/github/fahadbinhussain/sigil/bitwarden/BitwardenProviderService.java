package io.github.fahadbinhussain.sigil.bitwarden;

import android.app.Service;
import android.content.Intent;
import android.os.Bundle;
import android.os.IBinder;
import android.util.Log;
import io.github.fahadbinhussain.sigil.protocol.ISigilProvider;
import io.github.fahadbinhussain.sigil.protocol.SigilProtocol;
import io.github.fahadbinhussain.sigil.protocol.WebAuthn;
import java.util.ArrayList;
import java.util.Arrays;

/**
 * Query phase: metadata only. Unlocked session returns matching entries;
 * locked but configured returns one unlock entry so the finish phase can
 * unlock and choose inside the provider. Not configured = no entries.
 */
public class BitwardenProviderService extends Service {
    private static final String TAG = "SigilBitwarden";

    private final ISigilProvider.Stub binder = new ISigilProvider.Stub() {
        @Override
        public Bundle beginGetCredential(Bundle request) {
            String rpId = request.getString(SigilProtocol.KEY_RP_ID);
            ArrayList<Bundle> entries = new ArrayList<>();
            VaultSession session = VaultSession.get();
            if (session.isUnlocked()) {
                ArrayList<byte[]> allow = (ArrayList<byte[]>) request.getSerializable(
                        SigilProtocol.KEY_ALLOW_CREDENTIAL_IDS);
                for (BwVault.Credential cred : session.sync().credentials) {
                    if (!cred.rpId.equals(rpId)) continue;
                    if (allow != null && !allow.isEmpty()
                            && allow.stream().noneMatch(id -> Arrays.equals(id, cred.credentialId))) {
                        continue;
                    }
                    Bundle entry = new Bundle();
                    entry.putString(SigilProtocol.KEY_ENTRY_ID,
                            WebAuthn.base64Url(cred.credentialId));
                    entry.putString(SigilProtocol.KEY_ENTRY_TYPE, "public-key");
                    entry.putString(SigilProtocol.KEY_ENTRY_TITLE,
                            cred.userName != null ? cred.userName : rpId);
                    entry.putString(SigilProtocol.KEY_ENTRY_SUBTITLE,
                            "bitwarden provider · " + rpId);
                    entries.add(entry);
                }
            } else if (new ProviderSettings(BitwardenProviderService.this).isConfigured()) {
                entries.add(unlockEntry(rpId));
            }
            Log.i(TAG, "beginGet rpId=" + rpId + " entries=" + entries.size()
                    + " unlocked=" + session.isUnlocked());
            Bundle response = new Bundle();
            response.putParcelableArrayList(SigilProtocol.KEY_ENTRIES, entries);
            return response;
        }

        @Override
        public Bundle beginCreateCredential(Bundle request) {
            String rpId = request.getString(SigilProtocol.KEY_RP_ID);
            ArrayList<Bundle> entries = new ArrayList<>();
            if (new ProviderSettings(BitwardenProviderService.this).isConfigured()) {
                Bundle entry = new Bundle();
                entry.putString(SigilProtocol.KEY_ENTRY_ID, "bitwarden-vault");
                entry.putString(SigilProtocol.KEY_ENTRY_TYPE, "public-key");
                entry.putString(SigilProtocol.KEY_ENTRY_TITLE, "create in bitwarden vault");
                entry.putString(SigilProtocol.KEY_ENTRY_SUBTITLE,
                        "bitwarden provider · " + rpId);
                entries.add(entry);
            }
            Log.i(TAG, "beginCreate rpId=" + rpId + " entries=" + entries.size());
            Bundle response = new Bundle();
            response.putParcelableArrayList(SigilProtocol.KEY_ENTRIES, entries);
            return response;
        }

        private Bundle unlockEntry(String rpId) {
            Bundle entry = new Bundle();
            entry.putString(SigilProtocol.KEY_ENTRY_ID, "bitwarden-unlock");
            entry.putString(SigilProtocol.KEY_ENTRY_TYPE, "public-key");
            entry.putString(SigilProtocol.KEY_ENTRY_TITLE, "unlock bitwarden provider");
            entry.putString(SigilProtocol.KEY_ENTRY_SUBTITLE,
                    "bitwarden provider · " + rpId);
            return entry;
        }
    };

    @Override
    public IBinder onBind(Intent intent) {
        return binder;
    }
}
