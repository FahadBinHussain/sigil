package io.github.fahadbinhussain.sigil;

import android.app.Activity;
import android.content.Intent;
import android.content.pm.ResolveInfo;
import android.os.Bundle;
import android.widget.Button;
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

        body = new TextView(this);
        body.setTextSize(13);
        ScrollView scroll = new ScrollView(this);
        scroll.addView(body);
        root.addView(scroll);
        setContentView(root);
        render();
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
        sb.append("\nmodule: enable sigil in Vector, scope = Chrome, then force-stop Chrome.\n");
        sb.append("hook install lines appear in the log below when Chrome starts.\n\n");
        sb.append("log:\n").append(SigilLog.read(this));
        body.setText(sb.toString());
    }
}
