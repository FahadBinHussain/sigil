package io.github.fahadbinhussain.sigil.sample;

import android.app.Activity;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.os.Build;
import android.os.Bundle;
import android.os.CancellationSignal;
import android.util.Base64;
import android.util.Log;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;
import androidx.credentials.CreateCredentialResponse;
import androidx.credentials.CreatePublicKeyCredentialRequest;
import androidx.credentials.CreatePublicKeyCredentialResponse;
import androidx.credentials.CredentialManager;
import androidx.credentials.CredentialManagerCallback;
import androidx.credentials.GetCredentialRequest;
import androidx.credentials.GetCredentialResponse;
import androidx.credentials.GetPasswordOption;
import androidx.credentials.GetPublicKeyCredentialOption;
import androidx.credentials.PublicKeyCredential;
import androidx.credentials.exceptions.CreateCredentialException;
import androidx.credentials.exceptions.GetCredentialException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * Sample native app: stands in for a third-party Android app using Jetpack
 * Credential Manager passkeys. It knows nothing about sigil — no protocol
 * dependency, only androidx.credentials + credentials-play-services-auth.
 * On Android 13 the unhooked path answers via Google Password Manager;
 * with the sigil module scoped to this package, the framework picker
 * intercepts first (see docs/native-adapter.md).
 *
 * The default rpId is a placeholder test RP on the reserved .invalid TLD:
 * it can never resolve, so Digital Asset Links verification must fail
 * closed for it unless the framework's labelled test-rp bypass is on.
 * Point it at a real test RP (assetlinks.json listing this package +
 * signing cert) for the full verified path.
 */
public class MainActivity extends Activity {
    private static final String TAG = "SigilSample";
    static final String PLACEHOLDER_TEST_RP_ID = "sigil-test.invalid";

    private EditText rpIdInput;
    private EditText userNameInput;
    private TextView output;
    private int versionTaps;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(48, 48, 48, 48);

        TextView title = new TextView(this);
        title.setText("sigil sample app — native passkey test");
        title.setTextSize(20);
        root.addView(title);

        TextView version = new TextView(this);
        version.setText("version " + versionLabel() + "  package " + getPackageName());
        version.setOnClickListener(v -> {
            if (++versionTaps >= 5) {
                versionTaps = 0;
                Toast.makeText(this, "★ sigil sample", Toast.LENGTH_SHORT).show();
            }
        });
        root.addView(version);

        TextView identity = new TextView(this);
        identity.setText(identityText());
        identity.setTextSize(12);
        root.addView(identity);

        TextView rpLabel = new TextView(this);
        rpLabel.setText("rpId (default = placeholder test RP, .invalid never resolves):");
        root.addView(rpLabel);
        rpIdInput = new EditText(this);
        rpIdInput.setText(PLACEHOLDER_TEST_RP_ID);
        rpIdInput.setSingleLine(true);
        root.addView(rpIdInput);

        TextView userLabel = new TextView(this);
        userLabel.setText("user name:");
        root.addView(userLabel);
        userNameInput = new EditText(this);
        userNameInput.setText("sample-user");
        userNameInput.setSingleLine(true);
        root.addView(userNameInput);

        root.addView(button("create passkey", v -> createPasskey()));
        root.addView(button("get passkey", v -> getPasskey(false, false)));
        root.addView(button("get mixed (password + passkey)", v -> getPasskey(true, false)));
        root.addView(button("get immediate (preferImmediatelyAvailable)",
                v -> getPasskey(false, true)));

        output = new TextView(this);
        output.setTextSize(13);
        output.setTextIsSelectable(true);
        ScrollView scroll = new ScrollView(this);
        scroll.addView(output);
        root.addView(scroll);
        setContentView(root);
        show("ready. create/get use the androidx.credentials async callback API "
                + "(the Kotlin suspend API delegates to the same async entry points).");
    }

    private Button button(String text, android.view.View.OnClickListener listener) {
        Button b = new Button(this);
        b.setText(text);
        b.setOnClickListener(listener);
        return b;
    }

    private String rpId() {
        return rpIdInput.getText().toString().trim();
    }

    private void createPasskey() {
        String requestJson;
        try {
            requestJson = buildCreateRequestJson(rpId(), userNameInput.getText().toString());
        } catch (Exception e) {
            show("ERROR building create requestJson: " + e);
            return;
        }
        show("createCredentialAsync rpId=" + rpId() + "\nrequestJson=" + requestJson);
        CredentialManager manager = CredentialManager.create(this);
        manager.createCredentialAsync(this, new CreatePublicKeyCredentialRequest(requestJson),
                new CancellationSignal(), Runnable::run,
                new CredentialManagerCallback<CreateCredentialResponse, CreateCredentialException>() {
                    @Override
                    public void onResult(CreateCredentialResponse response) {
                        if (response instanceof CreatePublicKeyCredentialResponse) {
                            show("CREATE RESULT (passkey):\n"
                                    + ((CreatePublicKeyCredentialResponse) response)
                                            .getRegistrationResponseJson());
                        } else {
                            show("CREATE RESULT (unexpected type "
                                    + response.getClass().getName() + "): " + response);
                        }
                    }

                    @Override
                    public void onError(CreateCredentialException e) {
                        show("CREATE ERROR " + e.getClass().getName()
                                + " type=" + e.getType() + "\n" + e.getMessage());
                    }
                });
    }

    private void getPasskey(boolean mixed, boolean immediate) {
        String requestJson;
        try {
            requestJson = buildGetRequestJson(rpId());
        } catch (Exception e) {
            show("ERROR building get requestJson: " + e);
            return;
        }
        List<androidx.credentials.CredentialOption> options = new ArrayList<>();
        if (mixed) options.add(new GetPasswordOption());
        options.add(new GetPublicKeyCredentialOption(requestJson));
        GetCredentialRequest request = new GetCredentialRequest(options, null, immediate);
        show("getCredentialAsync rpId=" + rpId() + " mixed=" + mixed
                + " immediate=" + immediate + "\nrequestJson=" + requestJson);
        CredentialManager manager = CredentialManager.create(this);
        manager.getCredentialAsync(this, request, new CancellationSignal(), Runnable::run,
                new CredentialManagerCallback<GetCredentialResponse, GetCredentialException>() {
                    @Override
                    public void onResult(GetCredentialResponse response) {
                        if (response.getCredential() instanceof PublicKeyCredential) {
                            show("GET RESULT (passkey):\n"
                                    + ((PublicKeyCredential) response.getCredential())
                                            .getAuthenticationResponseJson());
                        } else {
                            show("GET RESULT (other credential "
                                    + response.getCredential().getClass().getName() + "): "
                                    + response.getCredential());
                        }
                    }

                    @Override
                    public void onError(GetCredentialException e) {
                        show("GET ERROR " + e.getClass().getName()
                                + " type=" + e.getType() + "\n" + e.getMessage());
                    }
                });
    }

    static String buildCreateRequestJson(String rpId, String userName) throws Exception {
        JSONObject rp = new JSONObject();
        rp.put("id", rpId);
        rp.put("name", rpId);
        JSONObject user = new JSONObject();
        user.put("id", base64Url(sha256(("sigil-sample:" + userName)
                .getBytes(StandardCharsets.UTF_8))));
        user.put("name", userName);
        user.put("displayName", userName);
        JSONArray params = new JSONArray();
        params.put(new JSONObject().put("type", "public-key").put("alg", -7));
        params.put(new JSONObject().put("type", "public-key").put("alg", -257));
        JSONObject authSelection = new JSONObject();
        authSelection.put("residentKey", "preferred");
        authSelection.put("userVerification", "preferred");
        JSONObject root = new JSONObject();
        root.put("challenge", base64Url(randomBytes(32)));
        root.put("rp", rp);
        root.put("user", user);
        root.put("pubKeyCredParams", params);
        root.put("timeout", 120000);
        root.put("attestation", "none");
        root.put("authenticatorSelection", authSelection);
        root.put("excludeCredentials", new JSONArray());
        return root.toString();
    }

    static String buildGetRequestJson(String rpId) throws Exception {
        JSONObject root = new JSONObject();
        root.put("challenge", base64Url(randomBytes(32)));
        root.put("rpId", rpId);
        root.put("allowCredentials", new JSONArray());
        root.put("userVerification", "preferred");
        root.put("timeout", 120000);
        return root.toString();
    }

    /** Signing-cert identity a test RP must allowlist in assetlinks.json. */
    private String identityText() {
        try {
            byte[] cert = signingCertBytes();
            byte[] hash = sha256(cert);
            StringBuilder hex = new StringBuilder();
            for (int i = 0; i < hash.length; i++) {
                if (i > 0) hex.append(':');
                hex.append(String.format("%02X", hash[i]));
            }
            return "cert sha256 (assetlinks fingerprint): " + hex
                    + "\norigin: android:apk-key-hash:" + base64Url(hash);
        } catch (Exception e) {
            return "cert identity unavailable: " + e;
        }
    }

    private byte[] signingCertBytes() throws Exception {
        PackageManager pm = getPackageManager();
        if (Build.VERSION.SDK_INT >= 28) {
            PackageInfo info = pm.getPackageInfo(getPackageName(),
                    PackageManager.GET_SIGNING_CERTIFICATES);
            Signature[] sigs = info.signingInfo.getApkContentsSigners();
            return sigs[0].toByteArray();
        }
        PackageInfo info = pm.getPackageInfo(getPackageName(),
                PackageManager.GET_SIGNATURES);
        return info.signatures[0].toByteArray();
    }

    private String versionLabel() {
        try {
            PackageInfo info = getPackageManager().getPackageInfo(getPackageName(), 0);
            long code = Build.VERSION.SDK_INT >= 28
                    ? info.getLongVersionCode() : info.versionCode;
            return info.versionName + " (code " + code + ")";
        } catch (Exception e) {
            return "unknown — " + e.getMessage();
        }
    }

    private void show(String line) {
        Log.i(TAG, line);
        runOnUiThread(() -> output.setText(line));
    }

    private static byte[] randomBytes(int n) {
        byte[] out = new byte[n];
        new SecureRandom().nextBytes(out);
        return out;
    }

    private static byte[] sha256(byte[] data) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(data);
    }

    private static String base64Url(byte[] bytes) {
        return Base64.encodeToString(bytes, Base64.URL_SAFE | Base64.NO_PADDING | Base64.NO_WRAP);
    }
}
