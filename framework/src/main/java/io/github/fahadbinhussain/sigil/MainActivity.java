package io.github.fahadbinhussain.sigil;

import android.app.Activity;
import android.content.Intent;
import android.content.pm.ResolveInfo;
import android.os.Bundle;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;
import io.github.fahadbinhussain.sigil.protocol.OtaUpdater;
import io.github.fahadbinhussain.sigil.protocol.SigilProtocol;
import java.util.List;

public class MainActivity extends Activity {
    private TextView body;
    private int versionTaps;
    private EditText allowlistInput;
    private EditText testRpsInput;
    private Button cancelBehaviorButton;
    private String cancelBehavior;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(48, 48, 48, 48);

        TextView title = new TextView(this);
        title.setText("sigil — passkey provider switchboard (spike)");
        title.setTextSize(20);
        root.addView(title);

        TextView version = new TextView(this);
        version.setText("version " + versionLabel());
        version.setOnClickListener(v -> {
            if (++versionTaps >= 5) {
                versionTaps = 0;
                Toast.makeText(this, "★ sigil", Toast.LENGTH_SHORT).show();
            }
        });
        root.addView(version);

        LinearLayout buttons = new LinearLayout(this);
        Button refresh = new Button(this);
        refresh.setText("refresh");
        refresh.setOnClickListener(v -> render());
        buttons.addView(refresh);
        Button clear = new Button(this);
        clear.setText("clear log");
        clear.setOnClickListener(v -> {
            SigilLog.clear(this);
            render();
        });
        buttons.addView(clear);
        root.addView(buttons);

        root.addView(nativeSettings());
        body = new TextView(this);
        body.setTextSize(13);
        ScrollView scroll = new ScrollView(this);
        scroll.setLayoutParams(new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, 700));
        scroll.addView(body);
        root.addView(scroll);
        setContentView(root);
        render();
        OtaUpdater.check(this);
    }

    /**
     * Native-surface settings: per-app opt-in allowlist (Vector scope is
     * the outer gate), labelled test-RP assetlinks bypass list, and what
     * picker cancel does. Defaults are test-only (sample app + placeholder
     * .invalid RP) and shown here so they can be removed.
     */
    private LinearLayout nativeSettings() {
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        TextView heading = new TextView(this);
        heading.setText("native apps (androidx.credentials) — opt-in only");
        heading.setTextSize(16);
        box.addView(heading);
        TextView allowLabel = new TextView(this);
        allowLabel.setText("allowlisted packages (one per line; also scope each in Vector):");
        box.addView(allowLabel);
        allowlistInput = new EditText(this);
        allowlistInput.setText(NativeAllowlist.join(NativeConfig.allowlist(this)));
        box.addView(allowlistInput);
        TextView testLabel = new TextView(this);
        testLabel.setText("TEST rpIds bypassing assetlinks verification (one per line,"
                + " loudly bannered in the picker — test only):");
        box.addView(testLabel);
        testRpsInput = new EditText(this);
        testRpsInput.setText(NativeAllowlist.join(NativeConfig.testRps(this)));
        box.addView(testRpsInput);
        cancelBehavior = NativeConfig.cancelBehavior(this);
        cancelBehaviorButton = new Button(this);
        cancelBehaviorButton.setOnClickListener(v -> {
            cancelBehavior = NativeProtocol.CANCEL_TO_GOOGLE.equals(cancelBehavior)
                    ? NativeProtocol.CANCEL_TO_APP : NativeProtocol.CANCEL_TO_GOOGLE;
            renderCancelBehavior();
        });
        renderCancelBehavior();
        box.addView(cancelBehaviorButton);
        Button save = new Button(this);
        save.setText("save native settings");
        save.setOnClickListener(v -> {
            NativeConfig.save(this, allowlistInput.getText().toString(),
                    testRpsInput.getText().toString(), cancelBehavior);
            SigilLog.i(this, "native settings saved allowlist="
                    + NativeConfig.allowlist(this) + " testRps=" + NativeConfig.testRps(this)
                    + " cancelBehavior=" + cancelBehavior
                    + " (scoped apps pick this up on next process start)");
            Toast.makeText(this, "saved — restart scoped apps to apply",
                    Toast.LENGTH_SHORT).show();
            render();
        });
        box.addView(save);
        return box;
    }

    private void renderCancelBehavior() {
        cancelBehaviorButton.setText("picker cancel: "
                + (NativeProtocol.CANCEL_TO_GOOGLE.equals(cancelBehavior)
                        ? "fall through to Google" : "return cancellation to app"));
    }

    private String versionLabel() {
        try {
            android.content.pm.PackageInfo info =
                    getPackageManager().getPackageInfo(getPackageName(), 0);
            long code = android.os.Build.VERSION.SDK_INT >= 28
                    ? info.getLongVersionCode() : info.versionCode;
            return info.versionName + " (code " + code + ")";
        } catch (Exception e) {
            return "unknown — " + e.getMessage();
        }
    }

    @Override
    protected void onResume() {
        super.onResume();
        render();
    }

    private void render() {
        StringBuilder sb = new StringBuilder();
        sb.append("providers discovered:\n");
        List<ResolveInfo> providers = getPackageManager().queryIntentServices(
                new Intent(SigilProtocol.ACTION_PROVIDER_SERVICE), 0);
        if (providers.isEmpty()) {
            sb.append("  (none — install a provider app)\n");
        }
        for (ResolveInfo info : providers) {
            sb.append("  - ").append(info.serviceInfo.packageName)
                    .append(" / ").append(info.serviceInfo.name).append('\n');
        }
        sb.append("\nmodule: enable sigil in Vector, scope = Chrome + allowlisted native apps, then force-stop them.\n");
        sb.append("hook install lines appear in the log below when Chrome starts.\n\n");
        sb.append("log:\n").append(SigilLog.read(this));
        body.setText(sb.toString());
    }
}
