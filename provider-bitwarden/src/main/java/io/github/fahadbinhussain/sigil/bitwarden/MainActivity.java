package io.github.fahadbinhussain.sigil.bitwarden;

import android.app.Activity;
import android.content.pm.PackageInfo;
import android.os.Bundle;
import android.text.InputType;
import android.util.Log;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.TextView;
import android.widget.Toast;
import io.github.fahadbinhussain.sigil.protocol.OtaUpdater;
import java.util.Arrays;
import java.util.List;

/** Settings + login + sync status for the bitwarden reference provider. */
public class MainActivity extends Activity {
    private static final String TAG = "SigilBitwarden";

    private EditText serverField;
    private EditText emailField;
    private EditText passwordField;
    private EditText twoFactorField;
    private TextView status;
    private List<Integer> twoFactorProviders;
    private int versionTaps;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        ProviderSettings settings = new ProviderSettings(this);

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(48, 48, 48, 48);

        TextView title = new TextView(this);
        title.setText("sigil bitwarden provider " + versionLabel());
        title.setTextSize(20);
        title.setOnClickListener(v -> {
            if (++versionTaps >= 5) {
                versionTaps = 0;
                Toast.makeText(this, "★ sigil", Toast.LENGTH_SHORT).show();
            }
        });
        root.addView(title);

        serverField = new EditText(this);
        serverField.setHint("server URL (https://vault.example.com)");
        serverField.setText(settings.serverUrl());
        root.addView(serverField);

        emailField = new EditText(this);
        emailField.setHint("email");
        emailField.setText(settings.email());
        root.addView(emailField);

        passwordField = new EditText(this);
        passwordField.setHint("master password (never stored)");
        passwordField.setInputType(
                InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        root.addView(passwordField);

        twoFactorField = new EditText(this);
        twoFactorField.setHint("two-factor code (only if asked)");
        twoFactorField.setVisibility(android.view.View.GONE);
        root.addView(twoFactorField);

        CheckBox localhostToggle = new CheckBox(this);
        localhostToggle.setText("TEST ONLY: allow plain HTTP to localhost (adb reverse)");
        localhostToggle.setChecked(new ProviderSettings(this).allowLocalhostHttp());
        localhostToggle.setOnCheckedChangeListener(
                (v, checked) -> settings.setAllowLocalhostHttp(checked));
        root.addView(localhostToggle);

        status = new TextView(this);
        status.setText(VaultSession.get().isUnlocked()
                ? "unlocked, " + VaultSession.get().sync().credentials.size()
                        + " passkey credential(s) synced"
                : "locked");
        root.addView(status);

        Button login = new Button(this);
        login.setText("login and sync");
        login.setOnClickListener(v -> login());
        root.addView(login);

        Button lock = new Button(this);
        lock.setText("lock now");
        lock.setOnClickListener(v -> {
            VaultSession.get().lock();
            status.setText("locked");
        });
        root.addView(lock);

        setContentView(root);
        OtaUpdater.check(this);
    }

    private void login() {
        String server = serverField.getText().toString().trim();
        String email = emailField.getText().toString().trim();
        char[] password = passwordField.getText().toString().toCharArray();
        Integer provider = null;
        String code = null;
        if (twoFactorProviders != null && !twoFactorProviders.isEmpty()) {
            if (twoFactorProviders.contains(0)) provider = 0;
            else if (twoFactorProviders.contains(1)) provider = 1;
            else {
                status.setText("unsupported two-factor providers " + twoFactorProviders
                        + " — sigil v1 supports authenticator (0) and email (1)");
                return;
            }
            code = twoFactorField.getText().toString().trim();
        }
        status.setText("logging in…");
        final Integer providerFinal = provider;
        final String codeFinal = code;
        new Thread(() -> {
            try {
                BwVault.SyncResult sync = VaultSession.get().login(
                        this, server, email, password, providerFinal, codeFinal, new ProviderSettings(this).allowLocalhostHttp());
                Arrays.fill(password, '\0');
                runOnUiThread(() -> status.setText("unlocked, " + sync.credentials.size()
                        + " passkey credential(s), " + sync.cipherCount + " cipher(s) synced"));
            } catch (BwApi.TwoFactorRequired e) {
                Arrays.fill(password, '\0');
                twoFactorProviders = e.providers;
                runOnUiThread(() -> {
                    twoFactorField.setVisibility(android.view.View.VISIBLE);
                    status.setText("two-factor required (providers " + e.providers
                            + "): enter code, keep password filled, tap login again");
                });
            } catch (Exception e) {
                Arrays.fill(password, '\0');
                Log.e(TAG, "login failed", e);
                runOnUiThread(() -> status.setText("login FAILED: " + e.getMessage()));
            }
        }).start();
    }

    private String versionLabel() {
        try {
            PackageInfo info = getPackageManager().getPackageInfo(getPackageName(), 0);
            long code = android.os.Build.VERSION.SDK_INT >= 28
                    ? info.getLongVersionCode() : info.versionCode;
            return info.versionName + " (code " + code + ")";
        } catch (Exception e) {
            return "(version unknown)";
        }
    }
}
