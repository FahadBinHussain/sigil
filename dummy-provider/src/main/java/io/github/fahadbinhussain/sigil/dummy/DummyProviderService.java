package io.github.fahadbinhussain.sigil.dummy;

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

/** Query phase: metadata only, no UI, no unlock. */
public class DummyProviderService extends Service {
    private static final String TAG = "SigilDummy";

    private final ISigilProvider.Stub binder = new ISigilProvider.Stub() {
        @Override
        public Bundle beginGetCredential(Bundle request) {
            String rpId = request.getString(SigilProtocol.KEY_RP_ID);
            ArrayList<byte[]> allow =
                    (ArrayList<byte[]>) request.getSerializable(SigilProtocol.KEY_ALLOW_CREDENTIAL_IDS);
            ArrayList<Bundle> entries = new ArrayList<>();
            for (DummyStore.Credential cred : new DummyStore(DummyProviderService.this).all()) {
                if (!cred.rpId.equals(rpId)) continue;
                if (allow != null && !allow.isEmpty()
                        && allow.stream().noneMatch(id -> Arrays.equals(id, cred.id))) {
                    continue;
                }
                Bundle entry = new Bundle();
                entry.putString(SigilProtocol.KEY_ENTRY_ID, WebAuthn.base64Url(cred.id));
                entry.putString(SigilProtocol.KEY_ENTRY_TYPE, "public-key");
                entry.putString(SigilProtocol.KEY_ENTRY_TITLE,
                        cred.userName.isEmpty() ? rpId : cred.userName);
                entry.putString(SigilProtocol.KEY_ENTRY_SUBTITLE, "dummy provider · " + rpId);
                entries.add(entry);
            }
            Log.i(TAG, "beginGet rpId=" + rpId + " entries=" + entries.size());
            Bundle response = new Bundle();
            response.putParcelableArrayList(SigilProtocol.KEY_ENTRIES, entries);
            return response;
        }

        @Override
        public Bundle beginCreateCredential(Bundle request) {
            String rpId = request.getString(SigilProtocol.KEY_RP_ID);
            ArrayList<Bundle> entries = new ArrayList<>();
            Bundle entry = new Bundle();
            entry.putString(SigilProtocol.KEY_ENTRY_ID, "dummy-vault");
            entry.putString(SigilProtocol.KEY_ENTRY_TYPE, "public-key");
            entry.putString(SigilProtocol.KEY_ENTRY_TITLE, "create in dummy vault");
            entry.putString(SigilProtocol.KEY_ENTRY_SUBTITLE, "dummy provider · " + rpId);
            entries.add(entry);
            Log.i(TAG, "beginCreate rpId=" + rpId);
            Bundle response = new Bundle();
            response.putParcelableArrayList(SigilProtocol.KEY_ENTRIES, entries);
            return response;
        }
    };

    @Override
    public IBinder onBind(Intent intent) {
        return binder;
    }
}
