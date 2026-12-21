package io.github.fahadbinhussain.sigil;

import android.content.Context;
import android.content.SharedPreferences;
import java.util.Set;

/**
 * Framework-side native-surface settings: per-app opt-in allowlist,
 * labelled test-RP assetlinks bypass list, and picker cancel behavior.
 * Edited in MainActivity, served read-only to the module inside scoped
 * apps via NativeConfigReceiver (the module runs under the app's uid and
 * cannot read these private prefs directly).
 *
 * Defaults exist so the sample app works before any settings edit, and
 * they are test-only: the sample package and its placeholder .invalid
 * test RP. Both are shown in settings and can be removed there; the
 * picker banners every test-bypass use.
 */
public final class NativeConfig {
    private NativeConfig() {}

    public static final String PREFS = "native_config";
    public static final String KEY_ALLOWLIST = "allowlist";
    public static final String KEY_TEST_RPS = "test_rps";
    public static final String KEY_CANCEL_BEHAVIOR = "cancel_behavior";

    public static SharedPreferences prefs(Context context) {
        return context.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }

    public static Set<String> allowlist(Context context) {
        String text = prefs(context).getString(KEY_ALLOWLIST, null);
        if (text == null) text = NativeAllowlist.TEST_SAMPLE_PACKAGE;
        return NativeAllowlist.parse(text);
    }

    public static Set<String> testRps(Context context) {
        String text = prefs(context).getString(KEY_TEST_RPS, null);
        if (text == null) text = NativeAllowlist.TEST_PLACEHOLDER_RP_ID;
        return NativeAllowlist.parse(text);
    }

    /** NativeProtocol.CANCEL_TO_APP (default) or CANCEL_TO_GOOGLE. */
    public static String cancelBehavior(Context context) {
        String value = prefs(context).getString(KEY_CANCEL_BEHAVIOR,
                NativeProtocol.CANCEL_TO_APP);
        return NativeProtocol.CANCEL_TO_GOOGLE.equals(value)
                ? NativeProtocol.CANCEL_TO_GOOGLE : NativeProtocol.CANCEL_TO_APP;
    }

    public static void save(Context context, String allowlistText, String testRpsText,
            String cancelBehavior) {
        prefs(context).edit()
                .putString(KEY_ALLOWLIST, allowlistText)
                .putString(KEY_TEST_RPS, testRpsText)
                .putString(KEY_CANCEL_BEHAVIOR, cancelBehavior)
                .apply();
    }
}
