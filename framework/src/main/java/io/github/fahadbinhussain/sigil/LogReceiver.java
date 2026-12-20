package io.github.fahadbinhussain.sigil;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;

/**
 * Receives log lines from the module running inside Chrome's process.
 * Log-only surface: a spoofed broadcast can add fake log lines, nothing else.
 */
public class LogReceiver extends BroadcastReceiver {
    @Override
    public void onReceive(Context context, Intent intent) {
        String line = intent.getStringExtra(SigilLog.EXTRA_LINE);
        if (line != null) SigilLog.i(context, "[module] " + line);
    }
}
