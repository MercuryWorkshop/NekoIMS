package org.nekoims.android;

import android.util.Log;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;

/**
 * Runs the device's own tools (mmcli, ndc, ip): directly in the system
 * flavor (uid 1000 may use ModemManager's D-Bus API and netd), through su
 * in root mode.
 */
final class Shell {
    private static final String TAG = "NekoIMS.Shell";

    // GloDroid's dbus-daemon listens here instead of /var/run/dbus.
    private static final String GLODROID_DBUS = "/mnt/var/run/dbus/system_bus_socket";

    static final class Result {
        final int exit;
        final String out, err;

        Result(int exit, String out, String err) {
            this.exit = exit;
            this.out = out;
            this.err = err;
        }

        boolean ok() { return exit == 0; }

        @Override
        public String toString() {
            return "exit " + exit + (err.isEmpty() ? "" : ": " + err.trim());
        }
    }

    private final boolean root;

    Shell(boolean root) { this.root = root; }

    boolean isRoot() { return root; }

    Result run(String... argv) { return run(30, argv); }

    Result run(int timeoutSec, String... argv) {
        List<String> cmd = new ArrayList<>();
        if (root) {
            cmd.add("su");
            cmd.add("-c");
            cmd.add(envPrefix() + join(argv));
        } else {
            cmd.addAll(Arrays.asList(argv));
        }
        ProcessBuilder pb = new ProcessBuilder(cmd);
        if (!root && new File(GLODROID_DBUS).exists()) {
            Map<String, String> env = pb.environment();
            if (!env.containsKey("DBUS_SYSTEM_BUS_ADDRESS"))
                env.put("DBUS_SYSTEM_BUS_ADDRESS", "unix:path=" + GLODROID_DBUS);
        }
        try {
            Process p = pb.start();
            p.getOutputStream().close();
            Drain out = new Drain(p.getInputStream()), err = new Drain(p.getErrorStream());
            out.start();
            err.start();
            if (!p.waitFor(timeoutSec, TimeUnit.SECONDS)) {
                p.destroyForcibly();
                Log.w(TAG, "timed out: " + join(argv));
                return new Result(-1, out.text(), "timed out");
            }
            out.join(1000);
            err.join(1000);
            return new Result(p.exitValue(), out.text(), err.text());
        } catch (IOException | InterruptedException e) {
            return new Result(-1, "", e.toString());
        }
    }

    private static String envPrefix() {
        return new File(GLODROID_DBUS).exists()
                ? "DBUS_SYSTEM_BUS_ADDRESS=unix:path=" + GLODROID_DBUS + " "
                : "";
    }

    /** argv as one sh command line, each word single-quoted. */
    static String join(String... argv) {
        StringBuilder b = new StringBuilder();
        for (String a : argv) {
            if (b.length() > 0) b.append(' ');
            b.append('\'').append(a.replace("'", "'\\''")).append('\'');
        }
        return b.toString();
    }

    private static final class Drain extends Thread {
        private final InputStream in;
        private final ByteArrayOutputStream buf = new ByteArrayOutputStream();

        Drain(InputStream in) { this.in = in; }

        @Override
        public void run() {
            byte[] b = new byte[4096];
            int n;
            try {
                while ((n = in.read(b)) > 0) {
                    synchronized (buf) { buf.write(b, 0, n); }
                }
            } catch (IOException ignored) {
            }
        }

        String text() {
            synchronized (buf) { return buf.toString(); }
        }
    }
}
