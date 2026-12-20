package io.github.fahadbinhussain.sigil;

import android.content.Context;
import android.util.Log;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Locale;

/** Loud structured logging: logcat tag "Sigil" plus an in-app log file. */
public final class SigilLog {
    public static final String TAG = "Sigil";
    public static final String ACTION_LOG = "io.github.fahadbinhussain.sigil.LOG";
    public static final String EXTRA_LINE = "line";

    private SigilLog() {}

    public static void i(Context context, String line) {
        Log.i(TAG, line);
        append(context, line);
    }

    public static void e(Context context, String line) {
        Log.e(TAG, line);
        append(context, "ERROR " + line);
    }

    private static synchronized void append(Context context, String line) {
        if (context == null) return;
        try {
            File file = new File(context.getFilesDir(), "sigil.log");
            String stamp = new SimpleDateFormat("MM-dd HH:mm:ss", Locale.US).format(new Date());
            try (FileOutputStream out = new FileOutputStream(file, true)) {
                out.write((stamp + " " + line + "\n").getBytes(StandardCharsets.UTF_8));
            }
            if (file.length() > 256 * 1024) {
                byte[] all = Files.readAllBytes(file.toPath());
                Files.write(file.toPath(),
                        java.util.Arrays.copyOfRange(all, all.length / 2, all.length));
            }
        } catch (IOException ignored) {
            // logcat already has the line; never crash the flow for logging
        }
    }

    public static String read(Context context) {
        try {
            File file = new File(context.getFilesDir(), "sigil.log");
            if (!file.exists()) return "(no log yet)";
            return new String(Files.readAllBytes(file.toPath()), StandardCharsets.UTF_8);
        } catch (IOException e) {
            return "(log read failed: " + e + ")";
        }
    }

    public static void clear(Context context) {
        new File(context.getFilesDir(), "sigil.log").delete();
    }
}
