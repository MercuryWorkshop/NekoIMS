package org.nekoims.android;

import android.app.Activity;
import android.content.ContentProvider;
import android.content.ContentValues;
import android.content.Context;
import android.content.Intent;
import android.database.Cursor;
import android.database.MatrixCursor;
import android.net.Uri;
import android.os.Build;
import android.os.ParcelFileDescriptor;
import android.provider.OpenableColumns;
import android.widget.Toast;

import org.json.JSONObject;

import java.io.File;
import java.io.FileNotFoundException;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.List;

/**
 * "Share log": what's needed to debug a phone you can't plug in. The device
 * and kernel, the service's status lines, and logcat: all of it as root, so
 * a crash's tombstone and the radio's side are in it, else this process's.
 * The SIM's identifiers are replaced before it leaves the phone.
 */
final class LogShare {
    private static final String FILE = "nekoims-log.txt";

    static void share(Activity a) {
        Toast.makeText(a, R.string.log_collecting, Toast.LENGTH_SHORT).show();
        Context app = a.getApplicationContext();
        new Thread(() -> {
            String text;
            try {
                text = collect(app);
                File dir = new File(app.getCacheDir(), "logs");
                dir.mkdirs();
                try (FileOutputStream out = new FileOutputStream(new File(dir, FILE))) {
                    out.write(text.getBytes(StandardCharsets.UTF_8));
                }
            } catch (Exception e) {
                a.runOnUiThread(() -> Toast.makeText(a, "No log: " + e.getMessage(),
                        Toast.LENGTH_LONG).show());
                return;
            }
            Uri uri = Uri.parse("content://" + app.getPackageName() + ".logs/" + FILE);
            Intent send = new Intent(Intent.ACTION_SEND)
                    .setType("text/plain")
                    .putExtra(Intent.EXTRA_STREAM, uri)
                    .putExtra(Intent.EXTRA_SUBJECT, "NekoIMS log")
                    .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
            a.runOnUiThread(() -> a.startActivity(Intent.createChooser(send,
                    a.getString(R.string.log_share))));
        }, "nekoims-log").start();
    }

    private static String collect(Context ctx) {
        StringBuilder b = new StringBuilder();
        b.append("NekoIMS ").append(BuildConfig.APPLICATION_ID).append(' ')
                .append(BuildConfig.VERSION_NAME).append(", built ")
                .append(BuildConfig.BUILD_TIME).append('\n');
        b.append(Build.MANUFACTURER).append(' ').append(Build.MODEL).append(" (")
                .append(Build.DEVICE).append("), Android ").append(Build.VERSION.RELEASE)
                .append(" API ").append(Build.VERSION.SDK_INT).append(", ")
                .append(Build.DISPLAY).append('\n');
        b.append("ABIs ").append(String.join(",", Build.SUPPORTED_ABIS))
                .append(", kernel ").append(System.getProperty("os.version")).append('\n');
        Privilege p = Privilege.get();
        b.append("privilege ").append(p).append(", service ")
                .append(ImsService.summary()).append("\n\n== status ==\n");
        for (String l : ImsService.log()) b.append(l).append('\n');

        // NekoIMS's own log of its last run (logcat may drop info lines).
        b.append("\n== native.log ==\n");
        b.append(tail(new File(ctx.getFilesDir(), "native.log"), 6000));

        Shell sh = p.shell();
        Shell.Result r;
        if (sh.isRoot()) {
            b.append("\n== ip ==\n");
            r = sh.run("sh", "-c", "ip -o addr; ip rule; ip -6 rule; ip -6 route show table all"
                    + " | grep -v '^local\\|^multicast'; echo; echo '== xfrm =='"
                    + "; ip xfrm state count 2>&1; ip xfrm policy 2>&1 | head -60"
                    + "; cat /proc/net/xfrm_stat 2>&1");
            b.append(r.out);
            b.append("\n== logcat (all, root) ==\n");
            r = sh.run(20, "logcat", "-d", "-v", "time", "-b", "main,system,crash,radio",
                    "-t", "8000");
        } else {
            b.append("\n== logcat (this process) ==\n");
            r = sh.run(20, "logcat", "-d", "-v", "time", "--pid",
                    String.valueOf(android.os.Process.myPid()));
        }
        b.append(r.out);
        if (!r.ok()) b.append("(logcat ").append(r).append(")\n");
        return redact(ctx, b.toString());
    }

    /** The last n lines of f, or a note that there's none. */
    private static String tail(File f, int n) {
        if (!f.exists()) return "(none yet)\n";
        try {
            List<String> lines = Files.readAllLines(f.toPath(), StandardCharsets.UTF_8);
            int from = Math.max(0, lines.size() - n);
            StringBuilder b = new StringBuilder();
            if (from > 0) b.append("(").append(from).append(" earlier lines)\n");
            for (String l : lines.subList(from, lines.size())) b.append(l).append('\n');
            return b.toString();
        } catch (Exception e) {
            return "(unreadable: " + e.getMessage() + ")\n";
        }
    }

    /** The IMSI, IMEI and number from the last config, as placeholders. */
    private static String redact(Context ctx, String s) {
        List<String[]> subs = new ArrayList<>();
        try {
            JSONObject j = new JSONObject(new String(Files.readAllBytes(
                    new File(ctx.getFilesDir(), "nekoims.json").toPath()),
                    StandardCharsets.UTF_8));
            String impi = j.optString("impi");
            int at = impi.indexOf('@');
            if (at > 0) subs.add(new String[] {impi.substring(0, at), "<IMSI>"});
            String imei = j.optString("imei");
            if (imei.length() == 15) {
                subs.add(new String[] {imei, "<IMEI>"});
                subs.add(new String[] {imei.substring(0, 8) + "-" + imei.substring(8, 14),
                        "<IMEI>"});  // the instance id's urn:gsma:imei form
            }
            String msisdn = j.optString("msisdn");
            if (msisdn.startsWith("+") && msisdn.length() > 8) {
                subs.add(new String[] {msisdn, "<MSISDN>"});
                String n = msisdn.substring(1);
                subs.add(new String[] {n, "<MSISDN>"});
                if (n.startsWith("1") && n.length() == 11)
                    subs.add(new String[] {n.substring(1), "<MSISDN>"});
            }
        } catch (Exception ignored) {
            // no config yet: nothing of the SIM's in the log either
        }
        for (String[] r : subs) s = s.replace(r[0], r[1]);
        return s;
    }

    /** Serves the collected file to whoever the user shares it with. */
    public static final class Provider extends ContentProvider {
        @Override
        public boolean onCreate() { return true; }

        private File file(Uri uri) throws FileNotFoundException {
            if (!FILE.equals(uri.getLastPathSegment())) throw new FileNotFoundException();
            return new File(new File(getContext().getCacheDir(), "logs"), FILE);
        }

        @Override
        public ParcelFileDescriptor openFile(Uri uri, String mode)
                throws FileNotFoundException {
            return ParcelFileDescriptor.open(file(uri), ParcelFileDescriptor.MODE_READ_ONLY);
        }

        @Override
        public Cursor query(Uri uri, String[] projection, String sel, String[] args,
                String order) {
            MatrixCursor c = new MatrixCursor(
                    new String[] {OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE});
            try {
                c.addRow(new Object[] {FILE, file(uri).length()});
            } catch (FileNotFoundException ignored) { }
            return c;
        }

        @Override
        public String getType(Uri uri) { return "text/plain"; }

        @Override
        public Uri insert(Uri uri, ContentValues v) { return null; }

        @Override
        public int delete(Uri uri, String s, String[] a) { return 0; }

        @Override
        public int update(Uri uri, ContentValues v, String s, String[] a) { return 0; }
    }
}
