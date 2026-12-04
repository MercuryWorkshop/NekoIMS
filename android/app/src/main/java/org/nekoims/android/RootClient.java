package org.nekoims.android;

import android.content.Context;
import android.util.Log;

import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.io.Writer;
import java.nio.charset.StandardCharsets;

/**
 * The app's end of RootHelper: starts it through su with our own APK as its
 * class path and keeps it for the session. One request at a time.
 */
final class RootClient implements AutoCloseable {
    private static final String TAG = "NekoIMS.Root";

    private final Process proc;
    private final BufferedReader in;
    private final Writer out;

    RootClient(Context ctx) throws Exception {
        String apk = ctx.getApplicationInfo().sourceDir;
        String cmd = "CLASSPATH='" + apk + "' exec app_process /system/bin"
                + " --nice-name=nekoims-root " + RootHelper.class.getName();
        proc = new ProcessBuilder("su", "-c", cmd).redirectErrorStream(false).start();
        in = new BufferedReader(new InputStreamReader(proc.getInputStream(),
                StandardCharsets.UTF_8));
        out = new OutputStreamWriter(proc.getOutputStream(), StandardCharsets.UTF_8);
        // Its stderr is the framework's chatter: to logcat.
        Thread err = new Thread(() -> {
            try (BufferedReader e = new BufferedReader(new InputStreamReader(
                    proc.getErrorStream(), StandardCharsets.UTF_8))) {
                String l;
                while ((l = e.readLine()) != null) Log.d(TAG, "helper: " + l);
            } catch (IOException ignored) { }
        }, "nekoims-root-err");
        err.setDaemon(true);
        err.start();
        JSONObject hello = read();
        if (hello == null || !hello.optBoolean("ready"))
            throw new Exception("the root helper did not start (su denied?)");
        Log.i(TAG, "root helper up");
    }

    private JSONObject read() throws Exception {
        String l = in.readLine();
        return l == null ? null : new JSONObject(l);
    }

    /** One command; its reply, or an exception with the helper's error. */
    synchronized JSONObject request(String cmd) throws Exception {
        out.write(cmd + "\n");
        out.flush();
        JSONObject r = read();
        if (r == null) throw new Exception("the root helper exited");
        if (!r.optBoolean("ok")) throw new Exception(r.optString("error", "failed"));
        return r;
    }

    @Override
    public void close() {
        try {
            synchronized (this) {
                out.write("quit\n");
                out.flush();
            }
        } catch (IOException ignored) { }
        proc.destroy();
    }
}
