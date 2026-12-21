package io.github.fahadbinhussain.sigil;

import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.os.Bundle;
import android.util.Log;
import de.robv.android.xposed.IXposedHookLoadPackage;
import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.callbacks.XC_LoadPackage;
import io.github.fahadbinhussain.sigil.protocol.SigilProtocol;
import java.lang.reflect.Array;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;

/**
 * Vector interception module (spike). Hooks Chrome's pre-Android-14 WebAuthn
 * Java layer, captures the request (RP ID, origin, challenge, credential ids),
 * and swaps the Play services PendingIntent for the sigil picker, keeping the
 * original as an extra for Google fallthrough. Multiple hook candidates are
 * tried and each install is logged loudly — release Chrome may rename or
 * inline private methods, and the log is the spike evidence.
 */
public class SigilModule implements IXposedHookLoadPackage {
    private static final String TAG = "Sigil";
    private static final String FRAMEWORK_PACKAGE = "io.github.fahadbinhussain.sigil";
    private static final Set<String> CHROME_PACKAGES = new HashSet<>(Arrays.asList(
            "com.android.chrome", "com.chrome.beta", "com.chrome.dev", "com.chrome.canary"));
    private static final long CAPTURE_TTL_MS = 180_000;

    private static volatile Bundle capturedRequest;
    private static volatile long capturedAtMs;
    private static volatile boolean capturedConditional;
    private static volatile boolean hooksInstalled;

    @Override
    public void handleLoadPackage(XC_LoadPackage.LoadPackageParam lpparam) {
        if (!CHROME_PACKAGES.contains(lpparam.packageName)) return;
        if (!lpparam.packageName.equals(lpparam.processName)) return;
        log("module loaded in " + lpparam.packageName + " process=" + lpparam.processName);
        // Chrome 151 ships WebAuthn in isolated split_chrome.apk, which is loaded
        // via SplitChromeApplication#c("chrome") — not in lpparam.classLoader yet.
        Class<?> splitApp;
        try {
            splitApp = Class.forName(
                    "org.chromium.chrome.browser.base.SplitChromeApplication",
                    false, lpparam.classLoader);
        } catch (Throwable t) {
            log("SplitChromeApplication not found (" + t + ") — trying base classLoader directly");
            installWebAuthnHooks(lpparam.classLoader, "base");
            return;
        }
        try {
            Method createSplit = splitApp.getDeclaredMethod("c", String.class);
            XposedBridge.hookMethod(createSplit, new XC_MethodHook() {
                @Override
                protected void afterHookedMethod(MethodHookParam param) {
                    if (hooksInstalled) return;
                    if (!"chrome".equals(param.args[0])) return;
                    Object result = param.getResult();
                    if (!(result instanceof Context)) {
                        log("ERROR: SplitChromeApplication#c(\"chrome\") returned " + result);
                        return;
                    }
                    ClassLoader splitCl = ((Context) result).getClassLoader();
                    log("split_chrome ClassLoader acquired: " + splitCl);
                    installWebAuthnHooks(splitCl, "split_chrome");
                }
            });
            log("hooked SplitChromeApplication#c waiting for split_chrome ClassLoader");
        } catch (Throwable t) {
            log("ERROR: failed to hook SplitChromeApplication#c (" + t + ")");
        }
    }

    private void installWebAuthnHooks(ClassLoader cl, String source) {
        if (hooksInstalled) return;
        int installed = 0;
        // Chrome 151.0.7922.108 (chromium-TrichromeChromeGoogle6432.aab-stable-792210833)
        // verified map: see docs/chrome-151-map.md.
        installed += hookExact(cl, "mz9", "k",
                new String[] {"i4b", "java.lang.String", "[B", "[B", "int"},
                "maybeDispatchGetAssertionRequest");
        installed += hookExact(cl, "wy9", "b",
                new String[] {"jm1", "z5l", "android.net.Uri", "[B", "android.os.Bundle",
                        "android.os.ResultReceiver", "s8i", "y7i"},
                "invokeFido2MakeCredential");
        installed += hookExact(cl, "mz9", "m",
                new String[] {"android.app.PendingIntent", "int"},
                "onGotPendingIntent");
        if (installed > 0) hooksInstalled = true;
        log("hook candidates installed (" + source + "): " + installed
                + (installed == 0 ? " — SPIKE KILL SIGNAL: no hook point reachable" : ""));
    }

    private int hookExact(ClassLoader cl, String className, String methodName,
            String[] paramTypeNames, String label) {
        Class<?> clazz;
        try {
            clazz = Class.forName(className, false, cl);
        } catch (Throwable t) {
            log("class not found: " + className + " [" + label + "] (" + t + ")");
            return 0;
        }
        Class<?>[] paramTypes = new Class<?>[paramTypeNames.length];
        for (int i = 0; i < paramTypeNames.length; i++) {
            try {
                paramTypes[i] = "int".equals(paramTypeNames[i])
                        ? int.class
                        : Class.forName(paramTypeNames[i], false, cl);
            } catch (Throwable t) {
                log("param type not found: " + paramTypeNames[i] + " for "
                        + className + "#" + methodName + " [" + label + "] (" + t + ")");
                return 0;
            }
        }
        try {
            Method method = clazz.getDeclaredMethod(methodName, paramTypes);
            XposedBridge.hookMethod(method, new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) {
                    onHooked(label, param);
                }
            });
            log("hook installed: " + className + "#" + methodName
                    + " [" + label + "] params=" + Arrays.toString(paramTypes));
            return 1;
        } catch (Throwable t) {
            log("hook FAILED: " + className + "#" + methodName
                    + " [" + label + "] (" + t + ")");
            return 0;
        }
    }

    private void onHooked(String label, XC_MethodHook.MethodHookParam param) {
        try {
            log("fired: " + label + " args=" + describeArgs(param.args));
            if ("onGotPendingIntent".equals(label)) {
                maybeSwapPendingIntent(label, param);
                return;
            }
            Bundle request;
            if ("maybeDispatchGetAssertionRequest".equals(label)) {
                request = extractGetRequest(param.args);
            } else if ("invokeFido2MakeCredential".equals(label)) {
                request = extractCreateRequest(param.args);
            } else {
                log("unknown hook label: " + label);
                return;
            }
            if (request != null) {
                capturedRequest = request;
                capturedAtMs = System.currentTimeMillis();
                log("captured request op=" + request.getString(SigilProtocol.KEY_OPERATION)
                        + " rpId=" + request.getString(SigilProtocol.KEY_RP_ID)
                        + " origin=" + request.getString(SigilProtocol.KEY_ORIGIN)
                        + " challengeBytes=" + length(request.getByteArray(
                                SigilProtocol.KEY_CHALLENGE))
                        + " allowIds=" + size((ArrayList<?>) request.getSerializable(
                                SigilProtocol.KEY_ALLOW_CREDENTIAL_IDS))
                        + " excludeIds=" + size((ArrayList<?>) request.getSerializable(
                                SigilProtocol.KEY_EXCLUDE_CREDENTIAL_IDS))
                        + " uv=" + request.getString(SigilProtocol.KEY_USER_VERIFICATION)
                        + " conditional=" + capturedConditional);
            } else {
                log("ERROR: failed to extract request from " + label);
            }
        } catch (Throwable t) {
            log("ERROR in hook " + label + ": " + t);
        }
    }

    private void maybeSwapPendingIntent(String methodName,
            XC_MethodHook.MethodHookParam param) {
        for (int i = 0; i < param.args.length; i++) {
            if (!(param.args[i] instanceof PendingIntent)) continue;
            PendingIntent original = (PendingIntent) param.args[i];
            long age = System.currentTimeMillis() - capturedAtMs;
            if (capturedRequest == null || age > CAPTURE_TTL_MS) {
                log(methodName + ": PendingIntent seen but no fresh capture (ageMs=" + age
                        + ") — Google path untouched");
                return;
            }
            if (capturedConditional) {
                log(methodName + ": conditional mediation — passing through untouched");
                return;
            }
            Context context = currentApplication();
            if (context == null) {
                log("ERROR: no application context — cannot build picker intent, "
                        + "Google path untouched");
                return;
            }
            Intent picker = new Intent();
            picker.setClassName(FRAMEWORK_PACKAGE,
                    FRAMEWORK_PACKAGE + ".PickerActivity");
            picker.putExtra(PickerActivity.EXTRA_REQUEST, capturedRequest);
            picker.putExtra(PickerActivity.EXTRA_ORIGINAL_PENDING_INTENT, original);
            PendingIntent swapped = PendingIntent.getActivity(context,
                    (int) (System.currentTimeMillis() & 0xffff), picker,
                    PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
            param.args[i] = swapped;
            log(methodName + ": PendingIntent swapped to sigil picker (original kept "
                    + "for Google fallthrough)");
            capturedRequest = null;
            return;
        }
        log(methodName + ": no PendingIntent argument found");
    }

    // ---- request extraction for Chrome 151.0.7922.108 obfuscated mojom objects ----
    // Field mapping verified in docs/chrome-151-map.md.

    private Bundle extractGetRequest(Object[] args) {
        // mz9#k(i4b i4bVar, String origin, byte[] clientDataHash, byte[] credId, int reqType)
        Object i4b = args[0];
        String origin = args[1] instanceof String ? (String) args[1] : null;
        if (i4b == null) return null;
        Object mediation = fieldValue(i4b, "b");
        Object d6l = fieldValue(i4b, "c"); // PublicKeyCredentialRequestOptions
        if (d6l == null) return null;

        capturedConditional = mediation instanceof Number && ((Number) mediation).intValue() == 1;

        Bundle request = new Bundle();
        request.putString(SigilProtocol.KEY_OPERATION, SigilProtocol.OP_GET);
        request.putByteArray(SigilProtocol.KEY_CHALLENGE, (byte[]) fieldValue(d6l, "b"));
        if (args[2] instanceof byte[]) {
            request.putByteArray(SigilProtocol.KEY_CLIENT_DATA_HASH, (byte[]) args[2]);
        }
        request.putString(SigilProtocol.KEY_ORIGIN, origin);
        request.putString(SigilProtocol.KEY_RP_ID, (String) fieldValue(d6l, "d"));
        request.putSerializable(SigilProtocol.KEY_ALLOW_CREDENTIAL_IDS,
                credentialIds(fieldValue(d6l, "e")));
        request.putString(SigilProtocol.KEY_USER_VERIFICATION, uvToString(fieldValue(d6l, "g")));
        request.putString(SigilProtocol.KEY_MEDIATION,
                capturedConditional ? "conditional" : "required");
        log("options dump (get): " + dumpObject(d6l, 0));
        return request;
    }

    private Bundle extractCreateRequest(Object[] args) {
        // wy9#b(jm1, z5l, Uri origin, byte[] clientDataHash, Bundle, ResultReceiver, s8i, y7i)
        Object z5l = args[1]; // PublicKeyCredentialCreationOptions
        String origin = args[2] == null ? null : args[2].toString();
        if (z5l == null) return null;

        Object isCond = fieldValue(z5l, "y");
        capturedConditional = isCond instanceof Boolean && (Boolean) isCond;

        Bundle request = new Bundle();
        request.putString(SigilProtocol.KEY_OPERATION, SigilProtocol.OP_CREATE);
        request.putByteArray(SigilProtocol.KEY_CHALLENGE, (byte[]) fieldValue(z5l, "d"));
        if (args[3] instanceof byte[]) {
            request.putByteArray(SigilProtocol.KEY_CLIENT_DATA_HASH, (byte[]) args[3]);
        }
        request.putString(SigilProtocol.KEY_ORIGIN, origin);

        Object rp = fieldValue(z5l, "b"); // e6l
        request.putString(SigilProtocol.KEY_RP_ID,
                rp == null ? null : (String) fieldValue(rp, "b"));
        request.putString(SigilProtocol.KEY_RP_NAME,
                rp == null ? null : (String) fieldValue(rp, "c"));

        Object user = fieldValue(z5l, "c"); // f6l
        if (user != null) {
            request.putByteArray(SigilProtocol.KEY_USER_ID, (byte[]) fieldValue(user, "b"));
            request.putString(SigilProtocol.KEY_USER_NAME, (String) fieldValue(user, "c"));
            request.putString(SigilProtocol.KEY_USER_DISPLAY_NAME, (String) fieldValue(user, "d"));
        }

        request.putIntArray(SigilProtocol.KEY_ALGORITHMS, algorithms(fieldValue(z5l, "e")));
        request.putSerializable(SigilProtocol.KEY_EXCLUDE_CREDENTIAL_IDS,
                credentialIds(fieldValue(z5l, "g")));

        Object authSel = fieldValue(z5l, "h"); // xm1
        request.putString(SigilProtocol.KEY_USER_VERIFICATION,
                uvToString(authSel == null ? null : fieldValue(authSel, "d")));
        request.putString(SigilProtocol.KEY_MEDIATION,
                capturedConditional ? "conditional" : "required");
        log("options dump (create): " + dumpObject(z5l, 0));
        return request;
    }

    private ArrayList<byte[]> credentialIds(Object descriptors) {
        ArrayList<byte[]> ids = new ArrayList<>();
        if (descriptors != null && descriptors.getClass().isArray()) {
            int n = Array.getLength(descriptors);
            for (int i = 0; i < n; i++) {
                // a6l.c = byte[] id
                Object id = fieldValue(Array.get(descriptors, i), "c");
                if (id instanceof byte[]) ids.add((byte[]) id);
            }
        }
        return ids;
    }

    private int[] algorithms(Object params) {
        if (params == null || !params.getClass().isArray()) return new int[0];
        int n = Array.getLength(params);
        int[] out = new int[n];
        for (int i = 0; i < n; i++) {
            // b6l.c = int algorithmIdentifier
            Object alg = fieldValue(Array.get(params, i), "c");
            out[i] = alg instanceof Number ? ((Number) alg).intValue() : 0;
        }
        return out;
    }

    private String uvToString(Object uv) {
        if (uv == null) return "preferred";
        if (uv instanceof Number) {
            switch (((Number) uv).intValue()) {
                case 0: return "required";
                case 2: return "discouraged";
                default: return "preferred";
            }
        }
        return String.valueOf(uv).toLowerCase();
    }

    private String originFromObject(Object arg) {
        // url.mojom.Origin: scheme/host/port fields; or a Uri.
        Object scheme = fieldValue(arg, "scheme");
        Object host = fieldValue(arg, "host");
        if (scheme instanceof String && host instanceof String) {
            Object port = fieldValue(arg, "port");
            String origin = scheme + "://" + host;
            if (port instanceof Number && ((Number) port).intValue() > 0) {
                origin += ":" + port;
            }
            return origin;
        }
        if (arg instanceof android.net.Uri) return arg.toString();
        return null;
    }

    private boolean hasField(Object obj, String name) {
        if (obj == null) return false;
        Class<?> c = obj.getClass();
        while (c != null) {
            try {
                c.getDeclaredField(name);
                return true;
            } catch (NoSuchFieldException e) {
                c = c.getSuperclass();
            }
        }
        return false;
    }

    private Object fieldValue(Object obj, String name) {
        if (obj == null) return null;
        Class<?> c = obj.getClass();
        while (c != null) {
            try {
                Field f = c.getDeclaredField(name);
                f.setAccessible(true);
                return f.get(obj);
            } catch (NoSuchFieldException e) {
                c = c.getSuperclass();
            } catch (Throwable t) {
                return null;
            }
        }
        return null;
    }

    private String dumpObject(Object obj, int depth) {
        if (obj == null) return "null";
        if (obj instanceof byte[]) return "byte[" + ((byte[]) obj).length + "]";
        if (obj instanceof String || obj instanceof Number || obj instanceof Boolean) {
            return String.valueOf(obj);
        }
        if (obj.getClass().isArray()) {
            int n = Array.getLength(obj);
            StringBuilder sb = new StringBuilder("array[" + n + "]");
            if (depth < 2) {
                for (int i = 0; i < Math.min(n, 4); i++) {
                    sb.append(' ').append(dumpObject(Array.get(obj, i), depth + 1));
                }
            }
            return sb.toString();
        }
        if (depth >= 2) return obj.getClass().getSimpleName();
        StringBuilder sb = new StringBuilder(obj.getClass().getSimpleName()).append('{');
        Class<?> c = obj.getClass();
        while (c != null && c != Object.class) {
            for (Field f : c.getDeclaredFields()) {
                if (Modifier.isStatic(f.getModifiers())) continue;
                try {
                    f.setAccessible(true);
                    sb.append(f.getName()).append('=')
                            .append(dumpObject(f.get(obj), depth + 1)).append(' ');
                } catch (Throwable ignored) {}
            }
            c = c.getSuperclass();
        }
        return sb.append('}').toString();
    }

    private String describeArgs(Object[] args) {
        StringBuilder sb = new StringBuilder();
        for (Object arg : args) {
            if (sb.length() > 0) sb.append(", ");
            sb.append(arg == null ? "null" : arg.getClass().getName());
        }
        return sb.toString();
    }

    private static int length(byte[] b) {
        return b == null ? -1 : b.length;
    }

    private static int size(ArrayList<?> list) {
        return list == null ? -1 : list.size();
    }

    private Context currentApplication() {
        try {
            Class<?> activityThread = Class.forName("android.app.ActivityThread");
            Method m = activityThread.getMethod("currentApplication");
            return (Context) m.invoke(null);
        } catch (Throwable t) {
            log("currentApplication failed: " + t);
            return null;
        }
    }

    private void log(String line) {
        Log.i(TAG, line);
        XposedBridge.log(TAG + ": " + line);
        try {
            Context context = currentApplication();
            if (context != null) {
                Intent intent = new Intent(SigilLog.ACTION_LOG);
                intent.setPackage(FRAMEWORK_PACKAGE);
                intent.putExtra(SigilLog.EXTRA_LINE, line);
                context.sendBroadcast(intent);
            }
        } catch (Throwable ignored) {
            // logcat + Xposed log already carry the line
        }
    }
}
