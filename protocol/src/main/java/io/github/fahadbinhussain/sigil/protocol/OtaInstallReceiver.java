package io.github.fahadbinhussain.sigil.protocol;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageInstaller;
import android.util.Log;
import android.widget.Toast;

/**
 * Receives PackageInstaller session status for sigil OTA updates.
 * Declared in each app's manifest (exported=false); the PendingIntent we
 * hand to session.commit() is what lets the system deliver here.
 */
public class OtaInstallReceiver extends BroadcastReceiver {

    public static final String ACTION_INSTALL_STATUS =
            "io.github.fahadbinhussain.sigil.OTA_INSTALL_STATUS";
    private static final String TAG = "sigil-ota";

    @Override
    public void onReceive(Context context, Intent intent) {
        int status = intent.getIntExtra(PackageInstaller.EXTRA_STATUS, -999);
        String message = intent.getStringExtra(PackageInstaller.EXTRA_STATUS_MESSAGE);
        Log.i(TAG, "install status=" + status + " message=" + message);
        switch (status) {
            case PackageInstaller.STATUS_PENDING_USER_ACTION: {
                Intent confirm = intent.getParcelableExtra(Intent.EXTRA_INTENT);
                if (confirm == null) {
                    fail(context, "system asked for user action but sent no confirm intent");
                    return;
                }
                confirm.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                context.startActivity(confirm);
                break;
            }
            case PackageInstaller.STATUS_SUCCESS:
                Toast.makeText(context, "sigil updated — reopen the app",
                        Toast.LENGTH_LONG).show();
                break;
            default:
                fail(context, "install status " + status
                        + (message == null ? "" : ": " + message));
                break;
        }
    }

    private void fail(Context context, String what) {
        Log.e(TAG, "update install FAILED: " + what);
        Toast.makeText(context, "sigil update install FAILED: " + what,
                Toast.LENGTH_LONG).show();
    }
}
