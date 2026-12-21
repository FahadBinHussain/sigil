package io.github.fahadbinhussain.sigil.dummy;

import android.app.Activity;
import android.os.Bundle;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import io.github.fahadbinhussain.sigil.protocol.OtaUpdater;
import io.github.fahadbinhussain.sigil.protocol.WebAuthn;

public class MainActivity extends Activity {
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(48, 48, 48, 48);
        TextView title = new TextView(this);
        title.setText("sigil dummy provider (spike) " + versionLabel());
        title.setTextSize(20);
        root.addView(title);
        TextView body = new TextView(this);
        StringBuilder sb = new StringBuilder(
                "throwaway ES256 keys for test sites only. never real passkeys.\n\n"
                        + "stored dummy credentials:\n");
        for (DummyStore.Credential cred : new DummyStore(this).all()) {
            sb.append("- ").append(cred.rpId).append(" / ").append(cred.userName)
                    .append("\n  id=").append(WebAuthn.base64Url(cred.id))
                    .append(" signCount=").append(cred.signCount).append('\n');
        }
        body.setText(sb.toString());
        ScrollView scroll = new ScrollView(this);
        scroll.addView(body);
        root.addView(scroll);
        setContentView(root);
        OtaUpdater.check(this);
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
}
