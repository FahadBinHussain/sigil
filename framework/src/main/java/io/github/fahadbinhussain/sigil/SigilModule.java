package io.github.fahadbinhussain.sigil;

import android.app.Activity;
import android.app.PendingIntent;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.os.Build;
import android.os.Bundle;
import android.os.CancellationSignal;
import android.os.Handler;
import android.os.Looper;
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
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.Executor;
import java.util.concurrent.atomic.AtomicBoolean;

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
    private static volatile boolean nativeConfigRequested;
    private static volatile boolean nativeHooksInstalled;
    private static volatile String nativeCancelBehavior = NativeProtocol.CANCEL_TO_APP;

    @Override
    public void handleLoadPackage(XC_LoadPackage.LoadPackageParam lpparam) {
        if (!lpparam.packageName.equals(lpparam.processName)) return;
        if (!CHROME_PACKAGES.contains(lpparam.packageName)) {
            // Native surface: Vector scope already opted this app in; the
            // framework allowlist is the second gate, checked before any
            // hook is installed. Never inject everywhere.
            hookApplicationAttachForNative(lpparam);
            return;
        }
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

    // ---- native app adapter (androidx.credentials in scoped apps) ----
    // Anchors verified against the sample-app dex (docs/native-adapter.md):
    // CredentialManagerImpl#createCredentialAsync / #getCredentialAsync.
    // The Kotlin suspend API is an interface default method that delegates
    // to these async entry points, so one hook covers suspend + callback
    // callers. Google fallthrough = invoke the original method exactly
    // once, untouched, when the picker reports no match / user picks
    // Google / cancel-behavior says so. Mixed get options (password +
    // passkey), immediate/conditional requests, and non-passkey creates
    // are never swallowed: they pass through to the original untouched.

    private void hookApplicationAttachForNative(XC_LoadPackage.LoadPackageParam lpparam) {
        try {
            Class<?> application = Class.forName(
                    "android.app.Application", false, lpparam.classLoader);
            Method attach = application.getDeclaredMethod("attach", Context.class);
            XposedBridge.hookMethod(attach, new XC_MethodHook() {
                @Override
                protected void afterHookedMethod(MethodHookParam param) {
                    if (nativeConfigRequested) return;
                    nativeConfigRequested = true;
                    Context context = (Context) param.args[0];
                    log("native: module in scoped app " + lpparam.packageName
                            + " — querying framework allowlist before hooking anything");
                    queryNativeConfig(context, lpparam);
                }
            });
        } catch (Throwable t) {
            log("ERROR native: cannot hook Application#attach in "
                    + lpparam.packageName + " (" + t + ") — no native hooks");
        }
    }

    private void queryNativeConfig(Context context, XC_LoadPackage.LoadPackageParam lpparam) {
        Intent query = new Intent(NativeConfigReceiver.ACTION_QUERY_CONFIG);
        query.setPackage(FRAMEWORK_PACKAGE);
        Handler handler = new Handler(Looper.getMainLooper());
        AtomicBoolean answered = new AtomicBoolean(false);
        BroadcastReceiver resultReceiver = new BroadcastReceiver() {
            @Override
            public void onReceive(Context ctx, Intent intent) {
                if (!answered.compareAndSet(false, true)) return;
                if (getResultCode() != Activity.RESULT_OK || getResultExtras(false) == null) {
                    log("ERROR native: framework config query unanswered in "
                            + lpparam.packageName + " — no native hooks, Google untouched");
                    return;
                }
                Bundle config = getResultExtras(false);
                Set<String> allowlist = NativeAllowlist.parse(
                        config.getString(NativeConfig.KEY_ALLOWLIST));
                nativeCancelBehavior = config.getString(NativeConfig.KEY_CANCEL_BEHAVIOR,
                        NativeProtocol.CANCEL_TO_APP);
                if (!allowlist.contains(lpparam.packageName)) {
                    log("native: " + lpparam.packageName
                            + " not in framework allowlist " + allowlist
                            + " — no native hooks installed");
                    return;
                }
                log("native: " + lpparam.packageName
                        + " allowlisted, cancelBehavior=" + nativeCancelBehavior);
                installNativeHooks(lpparam.classLoader, lpparam.packageName);
            }
        };
        handler.postDelayed(() -> {
            if (answered.compareAndSet(false, true)) {
                log("ERROR native: framework config query timed out in "
                        + lpparam.packageName + " — no native hooks, Google untouched");
            }
        }, 3000);
        try {
            context.sendOrderedBroadcast(query, null, resultReceiver, handler,
                    Activity.RESULT_CANCELED, null, null);
        } catch (Throwable t) {
            answered.set(true);
            log("ERROR native: config broadcast failed in " + lpparam.packageName
                    + " (" + t + ") — no native hooks");
        }
    }

    private void installNativeHooks(ClassLoader cl, String packageName) {
        if (nativeHooksInstalled) return;
        int installed = 0;
        installed += hookNativeAsync(cl, "createCredentialAsync",
                new String[] {"android.content.Context",
                        "androidx.credentials.CreateCredentialRequest",
                        "android.os.CancellationSignal", "java.util.concurrent.Executor",
                        "androidx.credentials.CredentialManagerCallback"},
                "nativeCreate");
        installed += hookNativeAsync(cl, "getCredentialAsync",
                new String[] {"android.content.Context",
                        "androidx.credentials.GetCredentialRequest",
                        "android.os.CancellationSignal", "java.util.concurrent.Executor",
                        "androidx.credentials.CredentialManagerCallback"},
                "nativeGet");
        // Prepare/pending-handle flows are conditional-style: log + pass
        // through untouched, never pop the picker for them.
        installed += hookNativeAsync(cl, "prepareGetCredentialAsync",
                new String[] {"androidx.credentials.GetCredentialRequest",
                        "android.os.CancellationSignal", "java.util.concurrent.Executor",
                        "androidx.credentials.CredentialManagerCallback"},
                "nativePreparePassthrough");
        installed += hookNativeAsync(cl, "getCredentialAsync",
                new String[] {"android.content.Context",
                        "androidx.credentials.PrepareGetCredentialResponse$PendingGetCredentialHandle",
                        "android.os.CancellationSignal", "java.util.concurrent.Executor",
                        "androidx.credentials.CredentialManagerCallback"},
                "nativePendingPassthrough");
        if (installed >= 2) nativeHooksInstalled = true;
        log("native hook candidates installed in " + packageName + ": " + installed
                + (installed < 2
                        ? " — ERROR: androidx.credentials anchors absent (R8-renamed app?)"
                                + " native interception unavailable, Google untouched"
                        : ""));
    }

    private int hookNativeAsync(ClassLoader cl, String methodName,
            String[] paramTypeNames, String label) {
        Class<?> impl;
        try {
            impl = Class.forName("androidx.credentials.CredentialManagerImpl", false, cl);
        } catch (Throwable t) {
            log("native class not found: androidx.credentials.CredentialManagerImpl ["
                    + label + "] (" + t + ")");
            return 0;
        }
        Class<?>[] paramTypes = new Class<?>[paramTypeNames.length];
        for (int i = 0; i < paramTypeNames.length; i++) {
            try {
                paramTypes[i] = Class.forName(paramTypeNames[i], false, cl);
            } catch (Throwable t) {
                log("native param type not found: " + paramTypeNames[i] + " [" + label
                        + "] (" + t + ")");
                return 0;
            }
        }
        try {
            Method method = impl.getDeclaredMethod(methodName, paramTypes);
            XposedBridge.hookMethod(method, new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) {
                    onNativeHooked(label, method, param);
                }
            });
            log("native hook installed: CredentialManagerImpl#" + methodName
                    + " [" + label + "]");
            return 1;
        } catch (Throwable t) {
            log("native hook FAILED: CredentialManagerImpl#" + methodName
                    + " [" + label + "] (" + t + ")");
            return 0;
        }
    }

    private void onNativeHooked(String label, Method method,
            XC_MethodHook.MethodHookParam param) {
        try {
            if ("nativePreparePassthrough".equals(label)
                    || "nativePendingPassthrough".equals(label)) {
                log("native: " + label + " — conditional/prepare flow, passing through"
                        + " to Google untouched");
                return;
            }
            Context context = (Context) param.args[0];
            CancellationSignal signal = (CancellationSignal) param.args[2];
            Executor executor = (Executor) param.args[3];
            Object callback = param.args[4];
            if (signal != null && signal.isCanceled()) {
                log("native: request already cancelled — passing through to original");
                return;
            }
            if ("nativeCreate".equals(label)) {
                onNativeCreate(method, param, context, signal, executor, callback);
            } else {
                onNativeGet(method, param, context, signal, executor, callback);
            }
        } catch (Throwable t) {
            // Never break the app's login on a sigil bug: original runs.
            log("ERROR native hook " + label + ": " + t
                    + " — passing through to original untouched");
        }
    }

    private void onNativeCreate(Method method, XC_MethodHook.MethodHookParam param,
            Context context, CancellationSignal signal, Executor executor, Object callback) {
        Object request = param.args[1];
        if (!"androidx.credentials.CreatePublicKeyCredentialRequest"
                .equals(request.getClass().getName())) {
            log("native create: non-passkey request " + request.getClass().getName()
                    + " — passing through untouched");
            return;
        }
        if (Boolean.TRUE.equals(callNoArg(request, "preferImmediatelyAvailableCredentials"))) {
            log("native create: preferImmediatelyAvailableCredentials — passing through"
                    + " untouched, picker never pops for immediate requests");
            return;
        }
        String requestJson = (String) callNoArg(request, "getRequestJson");
        byte[] clientDataHash = (byte[]) callNoArg(request, "getClientDataHash");
        NativeRequest.Parsed parsed;
        try {
            parsed = NativeRequest.parseCreate(requestJson);
        } catch (IllegalArgumentException e) {
            log("ERROR native create: " + e.getMessage());
            param.setResult(null);
            deliverNativeError(context, executor, callback, true,
                    SigilProtocol.ERR_INTERNAL, e.getMessage());
            return;
        }
        Bundle bundle = nativeBundle(context, SigilProtocol.OP_CREATE, parsed,
                requestJson, clientDataHash);
        bundle.putString(SigilProtocol.KEY_RP_NAME, parsed.rpName);
        bundle.putByteArray(SigilProtocol.KEY_USER_ID, parsed.userId);
        bundle.putString(SigilProtocol.KEY_USER_NAME, parsed.userName);
        bundle.putString(SigilProtocol.KEY_USER_DISPLAY_NAME, parsed.userDisplayName);
        bundle.putIntArray(SigilProtocol.KEY_ALGORITHMS, parsed.algorithms);
        bundle.putSerializable(SigilProtocol.KEY_EXCLUDE_CREDENTIAL_IDS,
                new ArrayList<>(parsed.excludeCredentialIds));
        interceptNative(method, param, context, signal, executor, callback, bundle, true);
    }

    private void onNativeGet(Method method, XC_MethodHook.MethodHookParam param,
            Context context, CancellationSignal signal, Executor executor, Object callback) {
        Object request = param.args[1];
        if (Boolean.TRUE.equals(callNoArg(request, "preferImmediatelyAvailableCredentials"))) {
            log("native get: preferImmediatelyAvailableCredentials — passing through"
                    + " untouched, picker never pops for immediate requests");
            return;
        }
        Object optionsObj = callNoArg(request, "getCredentialOptions");
        if (!(optionsObj instanceof List)) {
            log("ERROR native get: credentialOptions unreadable — passing through untouched");
            return;
        }
        List<?> options = (List<?>) optionsObj;
        Object passkeyOption = null;
        int passkeyCount = 0;
        for (Object option : options) {
            if ("androidx.credentials.GetPublicKeyCredentialOption"
                    .equals(option.getClass().getName())) {
                passkeyOption = option;
                passkeyCount++;
            }
        }
        if (passkeyCount == 0) {
            log("native get: no passkey option in " + options.size()
                    + " option(s) — passing through untouched");
            return;
        }
        if (options.size() != 1 || passkeyCount != 1) {
            log("native get: mixed options (" + options.size()
                    + " options, " + passkeyCount + " passkey) — not swallowing,"
                    + " passing whole request through untouched");
            return;
        }
        if (Boolean.TRUE.equals(callNoArg(passkeyOption, "isConditional"))) {
            log("native get: conditional option — passing through untouched");
            return;
        }
        String requestJson = (String) callNoArg(passkeyOption, "getRequestJson");
        byte[] clientDataHash = (byte[]) callNoArg(passkeyOption, "getClientDataHash");
        NativeRequest.Parsed parsed;
        try {
            parsed = NativeRequest.parseGet(requestJson);
        } catch (IllegalArgumentException e) {
            log("ERROR native get: " + e.getMessage());
            param.setResult(null);
            deliverNativeError(context, executor, callback, false,
                    SigilProtocol.ERR_INTERNAL, e.getMessage());
            return;
        }
        Bundle bundle = nativeBundle(context, SigilProtocol.OP_GET, parsed,
                requestJson, clientDataHash);
        bundle.putSerializable(SigilProtocol.KEY_ALLOW_CREDENTIAL_IDS,
                new ArrayList<>(parsed.allowCredentialIds));
        interceptNative(method, param, context, signal, executor, callback, bundle, false);
    }

    private Bundle nativeBundle(Context context, String op, NativeRequest.Parsed parsed,
            String requestJson, byte[] clientDataHash) {
        String callingPackage = context.getPackageName();
        byte[] cert = signingCertBytes(context, callingPackage);
        Bundle bundle = new Bundle();
        bundle.putString(SigilProtocol.KEY_OPERATION, op);
        bundle.putString(SigilProtocol.KEY_RP_ID, parsed.rpId);
        bundle.putByteArray(SigilProtocol.KEY_CHALLENGE, parsed.challenge);
        if (clientDataHash != null) {
            bundle.putByteArray(SigilProtocol.KEY_CLIENT_DATA_HASH, clientDataHash);
            log("native: app supplied clientDataHash — provider signs that hash;"
                    + " response clientDataJSON match is unproven for this shape");
        }
        bundle.putString(SigilProtocol.KEY_ORIGIN,
                cert == null ? null : NativeRequest.originForCert(cert));
        bundle.putString(SigilProtocol.KEY_USER_VERIFICATION, parsed.userVerification);
        bundle.putString(SigilProtocol.KEY_MEDIATION, "required");
        bundle.putString(NativeProtocol.KEY_SURFACE, NativeProtocol.SURFACE_NATIVE);
        bundle.putString(NativeProtocol.KEY_CALLING_PACKAGE, callingPackage);
        bundle.putString(NativeProtocol.KEY_CALLING_CERT_SHA256,
                cert == null ? null : NativeRequest.certSha256Hex(cert));
        bundle.putString(NativeProtocol.KEY_REQUEST_JSON, requestJson);
        bundle.putString(NativeProtocol.KEY_CANCEL_BEHAVIOR, nativeCancelBehavior);
        log("native captured op=" + op + " rpId=" + parsed.rpId
                + " origin=" + bundle.getString(SigilProtocol.KEY_ORIGIN)
                + " callingPackage=" + callingPackage);
        return bundle;
    }

    private void interceptNative(Method method, XC_MethodHook.MethodHookParam param,
            Context context, CancellationSignal signal, Executor executor, Object callback,
            Bundle bundle, boolean create) {
        String token = UUID.randomUUID().toString();
        AtomicBoolean decided = new AtomicBoolean(false);
        BroadcastReceiver receiver = new BroadcastReceiver() {
            @Override
            public void onReceive(Context ctx, Intent intent) {
                if (!token.equals(intent.getStringExtra(NativeProtocol.EXTRA_NATIVE_TOKEN))) {
                    log("native: result with wrong token ignored");
                    return;
                }
                if (!decided.compareAndSet(false, true)) {
                    log("native: duplicate/late picker result ignored");
                    return;
                }
                unregisterQuietly(context, this);
                String outcome = intent.getStringExtra(NativeProtocol.EXTRA_NATIVE_OUTCOME);
                log("native picker outcome=" + outcome);
                if (NativeProtocol.OUTCOME_GOOGLE.equals(outcome)) {
                    invokeOriginalOnce(method, param);
                } else if (NativeProtocol.OUTCOME_RESPONSE.equals(outcome)) {
                    deliverNativeResponse(context, executor, callback, create,
                            intent.getStringExtra(NativeProtocol.EXTRA_RESPONSE_JSON));
                } else if (NativeProtocol.OUTCOME_CANCELLED.equals(outcome)) {
                    deliverNativeError(context, executor, callback, create,
                            SigilProtocol.ERR_USER_CANCELLED, "cancelled in sigil picker");
                } else {
                    deliverNativeError(context, executor, callback, create,
                            intent.getStringExtra(NativeProtocol.EXTRA_ERROR_TYPE),
                            intent.getStringExtra(NativeProtocol.EXTRA_ERROR_MESSAGE));
                }
            }
        };
        IntentFilter filter = new IntentFilter(NativeProtocol.ACTION_NATIVE_RESULT + token);
        if (Build.VERSION.SDK_INT >= 33) {
            context.registerReceiver(receiver, filter, Context.RECEIVER_EXPORTED);
        } else {
            context.registerReceiver(receiver, filter);
        }
        if (signal != null) {
            signal.setOnCancelListener(() -> {
                if (!decided.compareAndSet(false, true)) return;
                unregisterQuietly(context, receiver);
                log("native: app cancelled the request — closing picker, callbacking"
                        + " cancellation");
                Intent cancel = new Intent(NativeProtocol.ACTION_NATIVE_CANCEL);
                cancel.setPackage(FRAMEWORK_PACKAGE);
                cancel.putExtra(NativeProtocol.EXTRA_NATIVE_TOKEN, token);
                context.sendBroadcast(cancel);
                deliverNativeError(context, executor, callback, create,
                        SigilProtocol.ERR_USER_CANCELLED, "cancelled by calling app");
            });
        }
        Intent picker = new Intent();
        picker.setClassName(FRAMEWORK_PACKAGE, FRAMEWORK_PACKAGE + ".PickerActivity");
        picker.putExtra(PickerActivity.EXTRA_REQUEST, bundle);
        picker.putExtra(NativeProtocol.EXTRA_NATIVE_TOKEN, token);
        if (!(context instanceof Activity)) {
            picker.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
        }
        // Hold the original call un-invoked until the picker decides.
        param.setResult(null);
        try {
            context.startActivity(picker);
            log("native: picker launched, original held for Google fallthrough");
        } catch (Throwable t) {
            if (decided.compareAndSet(false, true)) {
                unregisterQuietly(context, receiver);
                log("ERROR native: picker launch failed (" + t + ")");
                deliverNativeError(context, executor, callback, create,
                        SigilProtocol.ERR_INTERNAL, "sigil picker launch failed: " + t);
            }
        }
    }

    private void invokeOriginalOnce(Method method, XC_MethodHook.MethodHookParam param) {
        try {
            log("native: Google fallthrough — invoking original exactly once");
            XposedBridge.invokeOriginalMethod(method, param.thisObject, param.args);
        } catch (Throwable t) {
            log("ERROR native: original invocation failed: " + t);
        }
    }

    private void deliverNativeResponse(Context context, Executor executor, Object callback,
            boolean create, String responseJson) {
        ClassLoader cl = callback.getClass().getClassLoader();
        Object response;
        try {
            if (create) {
                Class<?> clazz = Class.forName(
                        "androidx.credentials.CreatePublicKeyCredentialResponse", false, cl);
                response = clazz.getConstructor(String.class).newInstance(responseJson);
            } else {
                Class<?> credentialClass = Class.forName(
                        "androidx.credentials.PublicKeyCredential", false, cl);
                Object credential = credentialClass.getConstructor(String.class)
                        .newInstance(responseJson);
                Class<?> responseClass = Class.forName(
                        "androidx.credentials.GetCredentialResponse", false, cl);
                Class<?> baseCredential = Class.forName(
                        "androidx.credentials.Credential", false, cl);
                response = responseClass.getConstructor(baseCredential).newInstance(credential);
            }
        } catch (Throwable t) {
            log("ERROR native: cannot construct androidx response (" + t + ")");
            deliverNativeError(context, executor, callback, create,
                    SigilProtocol.ERR_INTERNAL, "cannot construct response: " + t);
            return;
        }
        runOnExecutor(executor, () -> invokeCallback(callback, "onResult", response));
    }

    private void deliverNativeError(Context context, Executor executor, Object callback,
            boolean create, String errorType, String message) {
        ClassLoader cl = callback.getClass().getClassLoader();
        String className;
        if (SigilProtocol.ERR_USER_CANCELLED.equals(errorType)) {
            className = create
                    ? "androidx.credentials.exceptions.CreateCredentialCancellationException"
                    : "androidx.credentials.exceptions.GetCredentialCancellationException";
        } else if (SigilProtocol.ERR_NO_CREDENTIAL.equals(errorType) && !create) {
            className = "androidx.credentials.exceptions.NoCredentialException";
        } else {
            className = create
                    ? "androidx.credentials.exceptions.CreateCredentialInterruptedException"
                    : "androidx.credentials.exceptions.GetCredentialInterruptedException";
        }
        Object error;
        try {
            Class<?> clazz = Class.forName(className, false, cl);
            String text = "sigil: " + errorType + ": " + message;
            try {
                error = clazz.getConstructor(CharSequence.class).newInstance(text);
            } catch (NoSuchMethodException e) {
                error = clazz.getConstructor().newInstance();
            }
        } catch (Throwable t) {
            log("ERROR native: cannot construct androidx exception " + className
                    + " (" + t + ") — app callback never fires, this is a sigil bug");
            return;
        }
        log("native error to app: " + className + " (" + errorType + ": " + message + ")");
        Object deliverable = error;
        runOnExecutor(executor, () -> invokeCallback(callback, "onError", deliverable));
    }

    private void runOnExecutor(Executor executor, Runnable runnable) {
        if (executor == null) {
            runnable.run();
            return;
        }
        try {
            executor.execute(runnable);
        } catch (Throwable t) {
            log("ERROR native: app executor rejected callback (" + t
                    + ") — delivering directly");
            runnable.run();
        }
    }

    private void invokeCallback(Object callback, String methodName, Object arg) {
        try {
            for (Method m : callback.getClass().getMethods()) {
                if (m.getName().equals(methodName) && m.getParameterCount() == 1) {
                    m.setAccessible(true);
                    m.invoke(callback, arg);
                    return;
                }
            }
            // Callback may be a package-private/anonymous impl: walk declared.
            Class<?> c = callback.getClass();
            while (c != null) {
                for (Method m : c.getDeclaredMethods()) {
                    if (m.getName().equals(methodName) && m.getParameterCount() == 1
                            && !m.isBridge()) {
                        m.setAccessible(true);
                        m.invoke(callback, arg);
                        return;
                    }
                }
                c = c.getSuperclass();
            }
            log("ERROR native: callback method " + methodName + " not found on "
                    + callback.getClass().getName());
        } catch (Throwable t) {
            log("ERROR native: callback " + methodName + " threw: " + t);
        }
    }

    private Object callNoArg(Object target, String methodName) {
        if (target == null) return null;
        try {
            Method m = target.getClass().getMethod(methodName);
            m.setAccessible(true);
            return m.invoke(target);
        } catch (Throwable t) {
            log("native: " + target.getClass().getName() + "#" + methodName
                    + " unavailable (" + t + ")");
            return null;
        }
    }

    private byte[] signingCertBytes(Context context, String packageName) {
        try {
            PackageManager pm = context.getPackageManager();
            if (Build.VERSION.SDK_INT >= 28) {
                PackageInfo info = pm.getPackageInfo(packageName,
                        PackageManager.GET_SIGNING_CERTIFICATES);
                Signature[] sigs = info.signingInfo.getApkContentsSigners();
                return sigs.length == 0 ? null : sigs[0].toByteArray();
            }
            PackageInfo info = pm.getPackageInfo(packageName,
                    PackageManager.GET_SIGNATURES);
            return info.signatures.length == 0 ? null : info.signatures[0].toByteArray();
        } catch (Throwable t) {
            log("ERROR native: signing cert unreadable for " + packageName + " (" + t + ")");
            return null;
        }
    }

    private void unregisterQuietly(Context context, BroadcastReceiver receiver) {
        try {
            context.unregisterReceiver(receiver);
        } catch (Throwable ignored) {
            // already unregistered; the decided-guard prevents double delivery
        }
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
