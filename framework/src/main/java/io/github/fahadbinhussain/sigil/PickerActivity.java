package io.github.fahadbinhussain.sigil;

import android.app.Activity;
import android.content.BroadcastReceiver;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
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
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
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
    private boolean nativeSurface;
    private String nativeToken;
    private String dalStatus;
    private BroadcastReceiver nativeCancelReceiver;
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
        nativeToken = getIntent().getStringExtra(NativeProtocol.EXTRA_NATIVE_TOKEN);
        nativeSurface = request != null && NativeProtocol.SURFACE_NATIVE.equals(
                request.getString(NativeProtocol.KEY_SURFACE));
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
                + request.getString(SigilProtocol.KEY_ORIGIN)
                + (nativeSurface
                        ? "\napp: " + request.getString(NativeProtocol.KEY_CALLING_PACKAGE)
                        : ""));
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

        if (nativeSurface) {
            registerNativeCancelReceiver();
            runNativeDalGate();
        } else {
            startQuery();
        }
    }

    private void startQuery() {
        queryProviders();
        new Handler(Looper.getMainLooper()).postDelayed(this::render, QUERY_TIMEOUT_MS);
    }

    /**
     * Native rpId binding: GMS normally verifies the calling app against
     * https://<rpId>/.well-known/assetlinks.json; bypassing GMS moves
     * that duty here. Fail closed: no provider is queried until the
     * statement verifies, except an rpId on the explicit, labelled
     * test-RP bypass list in framework settings (banner + log, always).
     */
    private void runNativeDalGate() {
        String rpId = request.getString(SigilProtocol.KEY_RP_ID);
        String callingPackage = request.getString(NativeProtocol.KEY_CALLING_PACKAGE);
        String certSha256 = request.getString(NativeProtocol.KEY_CALLING_CERT_SHA256);
        if (NativeConfig.testRps(this).contains(rpId)) {
            dalStatus = NativeProtocol.DAL_TEST_BYPASS;
            request.putString(NativeProtocol.KEY_DAL_STATUS, dalStatus);
            SigilLog.e(this, "TEST RP BYPASS: assetlinks NOT verified for rpId=" + rpId
                    + " package=" + callingPackage
                    + " (explicit test-rp entry in framework settings)");
            status.setText("TEST RP BYPASS — assetlinks not verified for " + rpId
                    + "\nasking providers…");
            startQuery();
            return;
        }
        status.setText("verifying " + callingPackage + " for " + rpId
                + " via assetlinks.json…");
        new Thread(() -> {
            String failure = fetchAndVerifyAssetLinks(rpId, callingPackage, certSha256);
            runOnUiThread(() -> {
                if (isFinishing()) return;
                if (failure == null) {
                    dalStatus = NativeProtocol.DAL_VERIFIED;
                    request.putString(NativeProtocol.KEY_DAL_STATUS, dalStatus);
                    SigilLog.i(this, "assetlinks verified rpId=" + rpId
                            + " package=" + callingPackage);
                    status.setText("assetlinks verified — asking providers…");
                    startQuery();
                } else {
                    SigilLog.e(this, "assetlinks verification FAILED rpId=" + rpId
                            + " package=" + callingPackage + ": " + failure);
                    renderDalFailure(failure);
                }
            });
        }).start();
    }

    private String fetchAndVerifyAssetLinks(String rpId, String callingPackage,
            String certSha256) {
        if (rpId == null || callingPackage == null || certSha256 == null) {
            return "missing rpId/calling package/cert in native request";
        }
        HttpURLConnection conn = null;
        try {
            URL url = new URL("https://" + rpId + "/.well-known/assetlinks.json");
            conn = (HttpURLConnection) url.openConnection();
            conn.setInstanceFollowRedirects(false);
            conn.setConnectTimeout(5000);
            conn.setReadTimeout(5000);
            conn.setRequestProperty("Accept", "application/json");
            int code = conn.getResponseCode();
            if (code != 200) {
                return "assetlinks fetch HTTP " + code + " from " + url
                        + " (redirects are not followed)";
            }
            String contentType = conn.getContentType();
            if (contentType == null || !contentType.toLowerCase().contains("json")) {
                return "assetlinks content-type is " + contentType
                        + ", expected application/json";
            }
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            try (InputStream in = conn.getInputStream()) {
                byte[] buffer = new byte[8192];
                int read;
                while ((read = in.read(buffer)) > 0) {
                    out.write(buffer, 0, read);
                    if (out.size() > 256 * 1024) return "assetlinks.json too large";
                }
            }
            return AssetLinks.verify(out.toString(StandardCharsets.UTF_8.name()),
                    callingPackage, certSha256);
        } catch (Exception e) {
            return "assetlinks fetch failed: " + e;
        } finally {
            if (conn != null) conn.disconnect();
        }
    }

    private void renderDalFailure(String failure) {
        if (rendered || isFinishing()) return;
        rendered = true;
        status.setText("ASSETLINKS VERIFICATION FAILED — sigil will not sign for this app/rpId."
                + "\n" + failure);
        Button error = new Button(this);
        error.setText("return error to app");
        error.setOnClickListener(v -> {
            sendNativeOutcome(NativeProtocol.OUTCOME_ERROR, null,
                    "dal_failed", failure);
            finish();
        });
        entriesBox.addView(error);
        Button google = new Button(this);
        google.setText("use Google Password Manager instead");
        google.setOnClickListener(v -> {
            SigilLog.i(this, "dal failure: user chose Google fallthrough explicitly");
            sendNativeOutcome(NativeProtocol.OUTCOME_GOOGLE, null, null, null);
            finish();
        });
        entriesBox.addView(google);
    }

    private void registerNativeCancelReceiver() {
        nativeCancelReceiver = new BroadcastReceiver() {
            @Override
            public void onReceive(Context context, Intent intent) {
                if (nativeToken != null && nativeToken.equals(
                        intent.getStringExtra(NativeProtocol.EXTRA_NATIVE_TOKEN))) {
                    SigilLog.i(PickerActivity.this,
                            "native request cancelled by calling app — closing picker");
                    finish();
                }
            }
        };
        registerReceiver(nativeCancelReceiver,
                new IntentFilter(NativeProtocol.ACTION_NATIVE_CANCEL));
    }

    private void sendNativeOutcome(String outcome, String responseJson,
            String errorType, String errorMessage) {
        Intent result = new Intent(NativeProtocol.ACTION_NATIVE_RESULT + nativeToken);
        result.setPackage(request.getString(NativeProtocol.KEY_CALLING_PACKAGE));
        result.putExtra(NativeProtocol.EXTRA_NATIVE_TOKEN, nativeToken);
        result.putExtra(NativeProtocol.EXTRA_NATIVE_OUTCOME, outcome);
        result.putExtra(NativeProtocol.EXTRA_RESPONSE_JSON, responseJson);
        result.putExtra(NativeProtocol.EXTRA_ERROR_TYPE, errorType);
        result.putExtra(NativeProtocol.EXTRA_ERROR_MESSAGE, errorMessage);
        SigilLog.i(this, "native outcome -> app: " + outcome
                + (errorType == null ? "" : " (" + errorType + ": " + errorMessage + ")"));
        sendBroadcast(result);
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
        if (nativeSurface && entries.isEmpty()) {
            SigilLog.i(this, "native: no provider matched — Google fallthrough"
                    + " (original invoked exactly once by the module)");
            sendNativeOutcome(NativeProtocol.OUTCOME_GOOGLE, null, null, null);
            finish();
            return;
        }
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
        google.setEnabled(nativeSurface || originalPi != null);
        google.setOnClickListener(v -> {
            if (nativeSurface) {
                SigilLog.i(this, "native: user chose Google fallthrough");
                sendNativeOutcome(NativeProtocol.OUTCOME_GOOGLE, null, null, null);
                finish();
            } else {
                launchGoogle();
            }
        });
        entriesBox.addView(google);
        Button cancel = new Button(this);
        boolean cancelToGoogle = nativeSurface && NativeProtocol.CANCEL_TO_GOOGLE.equals(
                request.getString(NativeProtocol.KEY_CANCEL_BEHAVIOR));
        cancel.setText(cancelToGoogle ? "cancel (falls through to Google)" : "cancel");
        cancel.setOnClickListener(v -> {
            SigilLog.i(this, "picker cancelled by user"
                    + (cancelToGoogle ? " — cancel-behavior=google" : ""));
            if (nativeSurface) {
                sendNativeOutcome(cancelToGoogle
                        ? NativeProtocol.OUTCOME_GOOGLE
                        : NativeProtocol.OUTCOME_CANCELLED, null, null, null);
            } else {
                setResult(RESULT_CANCELED);
            }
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
        if (nativeSurface) {
            if (error != null) {
                String message = data.getStringExtra(SigilProtocol.KEY_ERROR_MESSAGE);
                SigilLog.e(this, "native provider error " + error + ": " + message);
                sendNativeOutcome(NativeProtocol.OUTCOME_ERROR, null, error, message);
                finish();
                return;
            }
            boolean create = SigilProtocol.OP_CREATE.equals(
                    request.getString(SigilProtocol.KEY_OPERATION));
            byte[] credentialId = data.getByteArrayExtra(SigilProtocol.KEY_CREDENTIAL_ID);
            byte[] clientDataJson = data.getByteArrayExtra(SigilProtocol.KEY_CLIENT_DATA_JSON);
            String responseJson;
            if (create) {
                byte[] attestation = data.getByteArrayExtra(
                        SigilProtocol.KEY_ATTESTATION_OBJECT);
                if (credentialId == null || clientDataJson == null || attestation == null) {
                    SigilLog.e(this, "native provider create result missing fields");
                    sendNativeOutcome(NativeProtocol.OUTCOME_ERROR, null,
                            SigilProtocol.ERR_INTERNAL, "provider result missing fields");
                    finish();
                    return;
                }
                responseJson = NativeRequest.registrationResponseJson(
                        credentialId, clientDataJson, attestation);
            } else {
                byte[] authData = data.getByteArrayExtra(
                        SigilProtocol.KEY_AUTHENTICATOR_DATA);
                byte[] signature = data.getByteArrayExtra(SigilProtocol.KEY_SIGNATURE);
                byte[] userHandle = data.getByteArrayExtra(SigilProtocol.KEY_USER_HANDLE);
                if (credentialId == null || clientDataJson == null
                        || authData == null || signature == null) {
                    SigilLog.e(this, "native provider get result missing fields");
                    sendNativeOutcome(NativeProtocol.OUTCOME_ERROR, null,
                            SigilProtocol.ERR_INTERNAL, "provider result missing fields");
                    finish();
                    return;
                }
                responseJson = NativeRequest.authenticationResponseJson(
                        credentialId, clientDataJson, authData, signature, userHandle);
            }
            SigilLog.i(this, "native responseJson built (" + responseJson.length()
                    + " chars, dalStatus=" + dalStatus + ")");
            sendNativeOutcome(NativeProtocol.OUTCOME_RESPONSE, responseJson, null, null);
            finish();
            return;
        }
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
        if (nativeCancelReceiver != null) {
            try {
                unregisterReceiver(nativeCancelReceiver);
            } catch (IllegalArgumentException ignored) {}
        }
        for (ServiceConnection conn : connections) {
            try {
                unbindService(conn);
            } catch (IllegalArgumentException ignored) {}
        }
        super.onDestroy();
    }
}
