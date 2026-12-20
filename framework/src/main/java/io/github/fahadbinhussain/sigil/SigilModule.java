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

    @Override
    public void handleLoadPackage(XC_LoadPackage.LoadPackageParam lpparam) {
        if (!CHROME_PACKAGES.contains(lpparam.packageName)) return;
        log("module loaded in " + lpparam.packageName + " process=" + lpparam.processName);
        ClassLoader cl = lpparam.classLoader;
        int installed = 0;
        installed += hookClass(cl, "org.chromium.components.webauthn.Fido2CredentialRequest",
                new String[] {"handleGetCredentialRequest", "handleMakeCredentialRequest",
                        "onGotPendingIntent", "showIntent"});
        installed += hookClass(cl, "org.chromium.components.webauthn.Fido2Api",
                new String[] {"appendBrowserGetAssertionOptionsToParcel",
                        "appendBrowserMakeCredentialOptionsToParcel",
                        "appendBrowserGetCredentialOptionsToParcel"});
        installed += hookClass(cl, "org.chromium.components.webauthn.Fido2ApiCallHelper",
                new String[] {"invokeFido2GetAssertion", "invokeFido2MakeCredential"});
        log("hook candidates installed: " + installed
                + (installed == 0 ? " — SPIKE KILL SIGNAL: no hook point reachable" : ""));
    }

    private int hookClass(ClassLoader cl, String className, String[] methodNames) {
        Class<?> clazz;
        try {
            clazz = Class.forName(className, false, cl);
        } catch (Throwable t) {
            log("class not found: " + className + " (" + t + ")");
            return 0;
        }
        Set<String> wanted = new HashSet<>(Arrays.asList(methodNames));
        int installed = 0;
        for (Method method : clazz.getDeclaredMethods()) {
            if (!wanted.contains(method.getName())) continue;
            try {
                XposedBridge.hookMethod(method, new XC_MethodHook() {
                    @Override
                    protected void beforeHookedMethod(MethodHookParam param) {
                        onHooked(param.method.getName(), param);
                    }
                });
                installed++;
                log("hook installed: " + className + "#" + method.getName()
                        + " params=" + Arrays.toString(method.getParameterTypes()));
            } catch (Throwable t) {
                log("hook FAILED: " + className + "#" + method.getName() + " (" + t + ")");
            }
        }
        for (String name : methodNames) {
            boolean found = false;
            for (Method m : clazz.getDeclaredMethods()) {
                if (m.getName().equals(name)) { found = true; break; }
            }
            if (!found) log("method absent: " + className + "#" + name);
        }
        return installed;
    }

    private void onHooked(String methodName, XC_MethodHook.MethodHookParam param) {
        try {
            log("fired: " + methodName + " args=" + describeArgs(param.args));
            if ("onGotPendingIntent".equals(methodName) || "showIntent".equals(methodName)) {
                maybeSwapPendingIntent(methodName, param);
                return;
            }
            Bundle request = extractRequest(param.args, methodName);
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
                log("no options object recognized in " + methodName + " args");
            }
        } catch (Throwable t) {
            log("ERROR in hook " + methodName + ": " + t);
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

    // ---- request extraction by reflection over mojom option objects ----

    private Bundle extractRequest(Object[] args, String methodName) {
        Object options = null;
        String origin = null;
        boolean conditional = false;
        for (Object arg : args) {
            if (arg == null) continue;
            if (arg instanceof String && ((String) arg).startsWith("http")) {
                origin = (String) arg;
                continue;
            }
            if (hasField(arg, "challenge")
                    && (hasField(arg, "relyingPartyId") || hasField(arg, "relyingParty"))) {
                options = arg;
                continue;
            }
            String maybeOrigin = originFromObject(arg);
            if (maybeOrigin != null) origin = maybeOrigin;
            String text = String.valueOf(arg);
            if (text.toUpperCase().contains("CONDITIONAL")) conditional = true;
        }
        if (options == null) return null;
        capturedConditional = conditional
                || String.valueOf(fieldValue(options, "mediation"))
                        .toUpperCase().contains("CONDITIONAL");

        Bundle request = new Bundle();
        boolean create = hasField(options, "relyingParty");
        request.putString(SigilProtocol.KEY_OPERATION,
                create ? SigilProtocol.OP_CREATE : SigilProtocol.OP_GET);
        request.putByteArray(SigilProtocol.KEY_CHALLENGE,
                (byte[]) fieldValue(options, "challenge"));
        request.putString(SigilProtocol.KEY_ORIGIN, origin);
        Object uv = fieldValue(options, "userVerification");
        if (uv == null) {
            Object authSel = fieldValue(options, "authenticatorSelection");
            if (authSel != null) uv = fieldValue(authSel, "userVerification");
        }
        request.putString(SigilProtocol.KEY_USER_VERIFICATION, uvToString(uv));
        request.putString(SigilProtocol.KEY_MEDIATION,
                capturedConditional ? "conditional" : "required");

        if (create) {
            Object rp = fieldValue(options, "relyingParty");
            request.putString(SigilProtocol.KEY_RP_ID,
                    rp == null ? null : (String) fieldValue(rp, "id"));
            request.putString(SigilProtocol.KEY_RP_NAME,
                    rp == null ? null : (String) fieldValue(rp, "name"));
            Object user = fieldValue(options, "user");
            if (user != null) {
                request.putByteArray(SigilProtocol.KEY_USER_ID,
                        (byte[]) fieldValue(user, "id"));
                request.putString(SigilProtocol.KEY_USER_NAME,
                        (String) fieldValue(user, "name"));
                request.putString(SigilProtocol.KEY_USER_DISPLAY_NAME,
                        (String) fieldValue(user, "displayName"));
            }
            request.putSerializable(SigilProtocol.KEY_EXCLUDE_CREDENTIAL_IDS,
                    credentialIds(fieldValue(options, "excludeCredentials")));
            request.putIntArray(SigilProtocol.KEY_ALGORITHMS,
                    algorithms(fieldValue(options, "publicKeyParameters")));
        } else {
            request.putString(SigilProtocol.KEY_RP_ID,
                    (String) fieldValue(options, "relyingPartyId"));
            request.putSerializable(SigilProtocol.KEY_ALLOW_CREDENTIAL_IDS,
                    credentialIds(fieldValue(options, "allowCredentials")));
        }
        log("options dump (" + methodName + "): " + dumpObject(options, 0));
        return request;
    }

    private ArrayList<byte[]> credentialIds(Object descriptors) {
        ArrayList<byte[]> ids = new ArrayList<>();
        if (descriptors != null && descriptors.getClass().isArray()) {
            int n = Array.getLength(descriptors);
            for (int i = 0; i < n; i++) {
                Object id = fieldValue(Array.get(descriptors, i), "id");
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
            Object alg = fieldValue(Array.get(params, i), "algorithmIdentifier");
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
