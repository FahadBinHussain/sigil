package io.github.fahadbinhussain.sigil;

import android.app.Activity;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.os.Bundle;

/**
 * Config channel for the module running inside a scoped app (different
 * uid, cannot read framework prefs; package-visibility rules also block
 * content-provider resolution from arbitrary apps). The module sends an
 * ordered broadcast addressed to the framework package and reads the
 * allowlist / test-RP list / cancel behavior from the result extras.
 * No secrets cross this channel. If the broadcast goes unanswered the
 * module installs no native hooks and Google stays untouched (loud log).
 */
public class NativeConfigReceiver extends BroadcastReceiver {
    public static final String ACTION_QUERY_CONFIG =
            "io.github.fahadbinhussain.sigil.QUERY_NATIVE_CONFIG";

    @Override
    public void onReceive(Context context, Intent intent) {
        Bundle extras = new Bundle();
        extras.putString(NativeConfig.KEY_ALLOWLIST,
                NativeAllowlist.join(NativeConfig.allowlist(context)));
        extras.putString(NativeConfig.KEY_TEST_RPS,
                NativeAllowlist.join(NativeConfig.testRps(context)));
        extras.putString(NativeConfig.KEY_CANCEL_BEHAVIOR,
                NativeConfig.cancelBehavior(context));
        setResultCode(Activity.RESULT_OK);
        setResultExtras(extras);
        SigilLog.i(context, "native config served to module (allowlist="
                + NativeConfig.allowlist(context) + ")");
    }
}
