package io.github.fahadbinhussain.sigil;

import android.app.Activity;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.IntentSender;
import android.content.ServiceConnection;
import android.content.pm.ResolveInfo;
import android.os.Bundle;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import android.os.RemoteException;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import io.github.fahadbinhussain.sigil.protocol.ISigilProvider;
import io.github.fahadbinhussain.sigil.protocol.SafeParcel;
import io.github.fahadbinhussain.sigil.protocol.SigilProtocol;
import java.util.ArrayList;
import java.util.List;

/**
 * The switchboard picker. Chrome launches this activity (via the swapped
 * PendingIntent) expecting an activity result carrying FIDO2_CREDENTIAL_EXTRA.
 * Providers are queried over AIDL; the chosen provider finishes in its own
 * activity; Google fallthrough launches the original Play services
 * PendingIntent and forwards its result untouched.
 */
public class PickerActivity extends Activity {
    public static final String EXTRA_REQUEST = "io.github.fahadbinhussain.sigil.REQUEST";
    public static final String EXTRA_ORIGINAL_PENDING_INTENT =
            "io.github.fahadbinhussain.sigil.ORIGINAL_PI";
    private static final String FIDO2_CREDENTIAL_EXTRA = "FIDO2_CREDENTIAL_EXTRA";
    private static final int REQ_PROVIDER = 42;
    private static final int REQ_GOOGLE = 43;
    private static final long QUERY_TIMEOUT_MS = 4000;

    private Bundle request;
    private android.app.PendingIntent originalPi;
    private LinearLayout entriesBox;
    private TextView status;
    private int pendingQueries;
    private boolean rendered;

    private static final class Entry {
        String providerPackage;
        String providerLabel;
        Bundle entry;
    }

    private final List<Entry> entries = new ArrayList<>();
    private final List<ServiceConnection> connections = new ArrayList<>();

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        request = getIntent().getBundleExtra(EXTRA_REQUEST);
        originalPi = getIntent().getParcelableExtra(EXTRA_ORIGINAL_PENDING_INTENT);
        if (request == null) {
            SigilLog.e(this, "picker launched without request bundle — cancelling");
            setResult(RESULT_CANCELED);
            finish();
            return;
        }
        SigilLog.i(this, "picker open op=" + request.getString(SigilProtocol.KEY_OPERATION)
                + " rpId=" + request.getString(SigilProtocol.KEY_RP_ID)
                + " origin=" + request.getString(SigilProtocol.KEY_ORIGIN));

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(48, 48, 48, 48);
        TextView title = new TextView(this);
        title.setText("sigil — choose a passkey provider");
        title.setTextSize(20);
        root.addView(title);
        TextView detail = new TextView(this);
        detail.setText(request.getString(SigilProtocol.KEY_OPERATION) + " for "
                + request.getString(SigilProtocol.KEY_RP_ID) + "\n"
                + request.getString(SigilProtocol.KEY_ORIGIN));
        root.addView(detail);
        status = new TextView(this);
        status.setText("asking providers…");
        root.addView(status);
        entriesBox = new LinearLayout(this);
        entriesBox.setOrientation(LinearLayout.VERTICAL);
        ScrollView scroll = new ScrollView(this);
        scroll.addView(entriesBox);
        root.addView(scroll);
        setContentView(root);

        queryProviders();
        new Handler(Looper.getMainLooper()).postDelayed(this::render, QUERY_TIMEOUT_MS);
    }

    private void queryProviders() {
        List<ResolveInfo> providers = getPackageManager().queryIntentServices(
                new Intent(SigilProtocol.ACTION_PROVIDER_SERVICE), 0);
        SigilLog.i(this, "providers discovered: " + providers.size());
        if (providers.isEmpty()) {
            render();
            return;
        }
        pendingQueries = providers.size();
        for (ResolveInfo info : providers) {
            String pkg = info.serviceInfo.packageName;
            String label = String.valueOf(info.loadLabel(getPackageManager()));
            Intent bind = new Intent(SigilProtocol.ACTION_PROVIDER_SERVICE);
            bind.setComponent(new ComponentName(pkg, info.serviceInfo.name));
            ServiceConnection conn = new ServiceConnection() {
                @Override
                public void onServiceConnected(ComponentName name, IBinder binder) {
                    new Thread(() -> {
                        try {
                            ISigilProvider provider = ISigilProvider.Stub.asInterface(binder);
                            Bundle response = SigilProtocol.OP_CREATE.equals(
                                    request.getString(SigilProtocol.KEY_OPERATION))
                                    ? provider.beginCreateCredential(request)
                                    : provider.beginGetCredential(request);
                            ArrayList<Bundle> list = response == null ? null
                                    : response.getParcelableArrayList(SigilProtocol.KEY_ENTRIES);
                            SigilLog.i(PickerActivity.this, "provider " + pkg + " entries="
                                    + (list == null ? "null" : list.size()));
                            if (list != null) {
                                synchronized (entries) {
                                    for (Bundle b : list) {
                                        Entry e = new Entry();
                                        e.providerPackage = pkg;
                                        e.providerLabel = label;
                                        e.entry = b;
                                        entries.add(e);
                                    }
                                }
                            }
                        } catch (RemoteException | RuntimeException ex) {
                            SigilLog.e(PickerActivity.this,
                                    "provider " + pkg + " query failed: " + ex);
                        }
                        runOnUiThread(() -> {
                            if (--pendingQueries <= 0) render();
                        });
                    }).start();
                }

                @Override
                public void onServiceDisconnected(ComponentName name) {}
            };
            connections.add(conn);
            boolean bound = bindService(bind, conn, Context.BIND_AUTO_CREATE);
            SigilLog.i(this, "bind " + pkg + " -> " + bound);
            if (!bound && --pendingQueries <= 0) render();
        }
    }

    private synchronized void render() {
        if (rendered || isFinishing()) return;
        rendered = true;
        status.setText(entries.isEmpty()
                ? "no third-party provider matched — Google fallthrough below"
                : entries.size() + " provider entr" + (entries.size() == 1 ? "y" : "ies"));
        synchronized (entries) {
            for (Entry e : entries) {
                Button b = new Button(this);
                b.setText(e.providerLabel + ": "
                        + e.entry.getString(SigilProtocol.KEY_ENTRY_TITLE, "(entry)")
                        + "\n" + e.entry.getString(SigilProtocol.KEY_ENTRY_SUBTITLE, ""));
                b.setOnClickListener(v -> launchProvider(e));
                entriesBox.addView(b);
            }
        }
        Button google = new Button(this);
        google.setText("Google Password Manager");
        google.setEnabled(originalPi != null);
        google.setOnClickListener(v -> launchGoogle());
        entriesBox.addView(google);
        Button cancel = new Button(this);
        cancel.setText("cancel");
        cancel.setOnClickListener(v -> {
            SigilLog.i(this, "picker cancelled by user");
            setResult(RESULT_CANCELED);
            finish();
        });
        entriesBox.addView(cancel);
    }

    private void launchProvider(Entry e) {
        boolean create = SigilProtocol.OP_CREATE.equals(
                request.getString(SigilProtocol.KEY_OPERATION));
        Intent finish = new Intent(create
                ? SigilProtocol.ACTION_FINISH_CREATE : SigilProtocol.ACTION_FINISH_GET);
        finish.setPackage(e.providerPackage);
        finish.putExtras(request);
        finish.putExtra(SigilProtocol.KEY_ENTRY_ID,
                e.entry.getString(SigilProtocol.KEY_ENTRY_ID));
        SigilLog.i(this, "launching provider finish " + e.providerPackage
                + " entry=" + e.entry.getString(SigilProtocol.KEY_ENTRY_ID));
        startActivityForResult(finish, REQ_PROVIDER);
    }

    private void launchGoogle() {
        if (originalPi == null) {
            SigilLog.e(this, "google fallthrough requested but original PI missing");
            return;
        }
        SigilLog.i(this, "google fallthrough: launching original Play services intent");
        try {
            startIntentSenderForResult(originalPi.getIntentSender(), REQ_GOOGLE,
                    null, 0, 0, 0);
        } catch (IntentSender.SendIntentException ex) {
            SigilLog.e(this, "google fallthrough launch failed: " + ex);
            setResult(RESULT_CANCELED);
            finish();
        }
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == REQ_GOOGLE) {
            SigilLog.i(this, "google result forwarded resultCode=" + resultCode);
            setResult(resultCode, data);
            finish();
            return;
        }
        if (requestCode != REQ_PROVIDER) return;
        if (resultCode != RESULT_OK || data == null) {
            SigilLog.i(this, "provider finish cancelled/failed resultCode=" + resultCode
                    + " — back to picker");
            return;
        }
        String error = data.getStringExtra(SigilProtocol.KEY_ERROR_CODE);
        Intent result = new Intent();
        if (error != null) {
            String message = data.getStringExtra(SigilProtocol.KEY_ERROR_MESSAGE);
            SigilLog.e(this, "provider error " + error + ": " + message);
            result.putExtra(FIDO2_CREDENTIAL_EXTRA,
                    SafeParcel.errorResponse(35, error + ": " + message));
            setResult(RESULT_OK, result);
            finish();
            return;
        }
        boolean create = SigilProtocol.OP_CREATE.equals(
                request.getString(SigilProtocol.KEY_OPERATION));
        byte[] credentialId = data.getByteArrayExtra(SigilProtocol.KEY_CREDENTIAL_ID);
        byte[] clientDataJson = data.getByteArrayExtra(SigilProtocol.KEY_CLIENT_DATA_JSON);
        if (create) {
            byte[] attestation = data.getByteArrayExtra(SigilProtocol.KEY_ATTESTATION_OBJECT);
            SigilLog.i(this, "provider attestation bytes="
                    + (attestation == null ? -1 : attestation.length)
                    + " credId bytes=" + (credentialId == null ? -1 : credentialId.length));
            result.putExtra(FIDO2_CREDENTIAL_EXTRA, SafeParcel.attestationResponse(
                    credentialId, clientDataJson, attestation, new String[] {"internal"}));
        } else {
            byte[] authData = data.getByteArrayExtra(SigilProtocol.KEY_AUTHENTICATOR_DATA);
            byte[] signature = data.getByteArrayExtra(SigilProtocol.KEY_SIGNATURE);
            byte[] userHandle = data.getByteArrayExtra(SigilProtocol.KEY_USER_HANDLE);
            SigilLog.i(this, "provider assertion sig bytes="
                    + (signature == null ? -1 : signature.length)
                    + " authData bytes=" + (authData == null ? -1 : authData.length));
            result.putExtra(FIDO2_CREDENTIAL_EXTRA, SafeParcel.assertionResponse(
                    credentialId, clientDataJson, authData, signature, userHandle));
        }
        setResult(RESULT_OK, result);
        finish();
    }

    @Override
    protected void onDestroy() {
        for (ServiceConnection conn : connections) {
            try {
                unbindService(conn);
            } catch (IllegalArgumentException ignored) {}
        }
        super.onDestroy();
    }
}
