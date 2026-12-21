package io.github.fahadbinhussain.sigil.protocol;

import android.app.Activity;
import android.app.AlertDialog;
import android.app.PendingIntent;
import android.content.Intent;
import android.content.pm.PackageInfo;
import android.content.pm.PackageInstaller;
import android.net.Uri;
import android.os.Build;
import android.provider.Settings;
import android.util.Log;
import android.widget.Toast;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;

/**
 * Self-hosted in-app OTA for sigil's own apps.
 *
 * Manifest: ota/manifest.json on main of the public sigil repo, fetched via
 * raw.githubusercontent. APKs: GitHub Release assets of the same repo.
 * Flow: check on launch -> prompt -> download -> size + SHA-256 verify ->
 * PackageInstaller.Session with user action REQUIRED. Every failure is
 * shown to the user naming what failed; nothing degrades silently.
 */
public final class OtaUpdater {

    private static final String TAG = "sigil-ota";
    private static final String MANIFEST_URL =
            "https://raw.githubusercontent.com/FahadBinHussain/sigil/main/ota/manifest.json";

    private OtaUpdater() {
    }

    /** Call from the launcher activity's onCreate. Safe to call every launch. */
    public static void check(Activity activity) {
        new Thread(() -> {
            try {
                long current = currentVersionCode(activity);
                String json = fetch(MANIFEST_URL + "?ts=" + System.currentTimeMillis(), current);
                OtaManifest.Entry entry = OtaManifest.parse(json, activity.getPackageName());
                Log.i(TAG, "manifest: latest=" + entry.versionName + " (" + entry.versionCode
                        + ") floor=" + entry.minSupportedVersionCode + " current=" + current);
                if (entry.isUpdateFor(current)) {
                    activity.runOnUiThread(() -> prompt(activity, entry, current));
                }
            } catch (Exception e) {
                Log.e(TAG, "update check failed", e);
                activity.runOnUiThread(() -> Toast.makeText(activity,
                        "sigil update check FAILED: " + describe(e), Toast.LENGTH_LONG).show());
            }
        }, "sigil-ota-check").start();
    }

    private static long currentVersionCode(Activity activity) throws Exception {
        PackageInfo info = activity.getPackageManager().getPackageInfo(activity.getPackageName(), 0);
        return Build.VERSION.SDK_INT >= 28 ? info.getLongVersionCode() : info.versionCode;
    }

    private static String fetch(String url, long currentVersionCode) throws Exception {
        HttpURLConnection conn = (HttpURLConnection) new URL(url).openConnection();
        conn.setConnectTimeout(15000);
        conn.setReadTimeout(15000);
        conn.setRequestProperty("Cache-Control", "no-cache");
        conn.setRequestProperty("X-App-Client", "sigil-android");
        conn.setRequestProperty("X-App-Version", Long.toString(currentVersionCode));
        int code = conn.getResponseCode();
        if (code != 200) {
            throw new IllegalStateException("manifest fetch HTTP " + code + " from " + MANIFEST_URL);
        }
        try (InputStream in = conn.getInputStream()) {
            return new String(readAll(in), StandardCharsets.UTF_8);
        } finally {
            conn.disconnect();
        }
    }

    private static byte[] readAll(InputStream in) throws Exception {
        java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int n;
        while ((n = in.read(buf)) != -1) {
            out.write(buf, 0, n);
        }
        return out.toByteArray();
    }

    private static void prompt(Activity activity, OtaManifest.Entry entry, long current) {
        boolean forced = entry.isBelowFloor(current);
        AlertDialog.Builder builder = new AlertDialog.Builder(activity)
                .setTitle("sigil update available")
                .setMessage("version " + entry.versionName + " (code " + entry.versionCode
                        + ") is out; you are on code " + current + "."
                        + (forced ? "\n\nThis build is below the minimum supported version "
                                + entry.minSupportedVersionCode + " — update is required." : ""))
                .setCancelable(!forced)
                .setPositiveButton("update now", (d, w) -> downloadAndInstall(activity, entry));
        if (!forced) {
            builder.setNegativeButton("later", null);
        }
        builder.show();
    }

    private static void downloadAndInstall(Activity activity, OtaManifest.Entry entry) {
        if (Build.VERSION.SDK_INT >= 26
                && !activity.getPackageManager().canRequestPackageInstalls()) {
            new AlertDialog.Builder(activity)
                    .setTitle("allow installs first")
                    .setMessage("Android needs your permission for sigil to install its own "
                            + "update. Allow \"install unknown apps\" for this app, then tap "
                            + "update again.")
                    .setPositiveButton("open settings", (d, w) -> activity.startActivity(
                            new Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                                    Uri.parse("package:" + activity.getPackageName()))))
                    .setNegativeButton("cancel", null)
                    .show();
            return;
        }
        Toast.makeText(activity, "downloading sigil " + entry.versionName + "…",
                Toast.LENGTH_LONG).show();
        new Thread(() -> {
            try {
                File apk = download(activity, entry);
                verify(apk, entry);
                install(activity, apk);
            } catch (Exception e) {
                Log.e(TAG, "update download/install failed", e);
                activity.runOnUiThread(() -> new AlertDialog.Builder(activity)
                        .setTitle("sigil update FAILED")
                        .setMessage(describe(e) + "\n\nNothing was installed.")
                        .setPositiveButton("ok", null)
                        .show());
            }
        }, "sigil-ota-download").start();
    }

    private static File download(Activity activity, OtaManifest.Entry entry) throws Exception {
        File dir = new File(activity.getCacheDir(), "ota");
        if (!dir.exists() && !dir.mkdirs()) {
            throw new IllegalStateException("cannot create " + dir);
        }
        File apk = new File(dir, "update-" + entry.versionCode + ".apk");
        HttpURLConnection conn = (HttpURLConnection) new URL(entry.downloadUrl).openConnection();
        conn.setConnectTimeout(15000);
        conn.setReadTimeout(60000);
        conn.setInstanceFollowRedirects(true);
        conn.setRequestProperty("X-App-Client", "sigil-android");
        int code = conn.getResponseCode();
        if (code != 200) {
            conn.disconnect();
            throw new IllegalStateException("APK download HTTP " + code + " from " + entry.downloadUrl);
        }
        try (InputStream in = conn.getInputStream();
             OutputStream out = new FileOutputStream(apk)) {
            byte[] buf = new byte[65536];
            int n;
            while ((n = in.read(buf)) != -1) {
                out.write(buf, 0, n);
            }
        } finally {
            conn.disconnect();
        }
        return apk;
    }

    private static void verify(File apk, OtaManifest.Entry entry) throws Exception {
        if (apk.length() != entry.sizeBytes) {
            throw new IllegalStateException("downloaded APK size " + apk.length()
                    + " != manifest sizeBytes " + entry.sizeBytes);
        }
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        try (InputStream in = new FileInputStream(apk)) {
            byte[] buf = new byte[65536];
            int n;
            while ((n = in.read(buf)) != -1) {
                digest.update(buf, 0, n);
            }
        }
        StringBuilder hex = new StringBuilder();
        for (byte b : digest.digest()) {
            hex.append(String.format("%02x", b));
        }
        if (!hex.toString().equals(entry.sha256)) {
            throw new IllegalStateException("downloaded APK SHA-256 " + hex
                    + " != manifest sha256 " + entry.sha256 + " — refusing to install");
        }
        Log.i(TAG, "APK verified: size=" + apk.length() + " sha256=" + hex);
    }

    private static void install(Activity activity, File apk) throws Exception {
        PackageInstaller installer = activity.getPackageManager().getPackageInstaller();
        PackageInstaller.SessionParams params = new PackageInstaller.SessionParams(
                PackageInstaller.SessionParams.MODE_FULL_INSTALL);
        params.setAppPackageName(activity.getPackageName());
        if (Build.VERSION.SDK_INT >= 31) {
            // Sideloaded app: silent install is impossible; user action is required.
            params.setRequireUserAction(PackageInstaller.SessionParams.USER_ACTION_REQUIRED);
        }
        int sessionId = installer.createSession(params);
        try (PackageInstaller.Session session = installer.openSession(sessionId)) {
            try (OutputStream out = session.openWrite("sigil-update", 0, apk.length());
                 InputStream in = new FileInputStream(apk)) {
                byte[] buf = new byte[65536];
                int n;
                while ((n = in.read(buf)) != -1) {
                    out.write(buf, 0, n);
                }
                session.fsync(out);
            }
            Intent statusIntent = new Intent(activity, OtaInstallReceiver.class)
                    .setAction(OtaInstallReceiver.ACTION_INSTALL_STATUS);
            int flags = PendingIntent.FLAG_UPDATE_CURRENT;
            if (Build.VERSION.SDK_INT >= 31) {
                flags |= PendingIntent.FLAG_MUTABLE; // system fills in status extras
            }
            PendingIntent pending = PendingIntent.getBroadcast(
                    activity, sessionId, statusIntent, flags);
            session.commit(pending.getIntentSender());
            Log.i(TAG, "install session " + sessionId + " committed, awaiting user action");
        }
    }

    private static String describe(Exception e) {
        String msg = e.getMessage();
        return e.getClass().getSimpleName() + (msg == null ? "" : ": " + msg);
    }
}
