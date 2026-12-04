package org.nekoims.android;

import android.app.Activity;
import android.app.AlertDialog;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.widget.EditText;
import android.widget.TextView;
import android.widget.Toast;

import org.json.JSONException;
import org.json.JSONObject;
import org.json.JSONTokener;

import java.io.File;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;

/**
 * Edits files/overrides.json: keys that replace the generated nekoims.json's
 * values at the next start (CarrierConfig.build applies them last). The last
 * generated config is shown below for reference.
 */
public final class ConfigActivity extends Activity {
    private EditText edit;
    private TextView generated;

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        setContentView(R.layout.config);
        setTitle(R.string.config_title);
        edit = findViewById(R.id.overrides);
        generated = findViewById(R.id.generated);
        findViewById(R.id.save).setOnClickListener(v -> save());
        findViewById(R.id.revert).setOnClickListener(v -> load());
        findViewById(R.id.clear).setOnClickListener(v -> new AlertDialog.Builder(this)
                .setMessage(R.string.config_clear_confirm)
                .setPositiveButton(R.string.config_clear, (d, w) -> {
                    overridesFile().delete();
                    load();
                    applied(getString(R.string.config_cleared));
                })
                .setNegativeButton(android.R.string.cancel, null)
                .show());
        if (b == null) load();
        showGenerated();
    }

    private File overridesFile() { return new File(getFilesDir(), "overrides.json"); }

    private void load() {
        String text = read(overridesFile());
        edit.setText(text != null ? text : "{\n  \n}\n");
    }

    private void showGenerated() {
        String text = read(new File(getFilesDir(), "nekoims.json"));
        generated.setText(text != null ? text : getString(R.string.config_none_yet));
    }

    private void save() {
        String text = edit.getText().toString().trim();
        JSONObject j;
        try {
            Object v = new JSONTokener(text.isEmpty() ? "{}" : text).nextValue();
            if (!(v instanceof JSONObject)) throw new JSONException("not a JSON object { ... }");
            j = (JSONObject) v;
        } catch (JSONException e) {
            new AlertDialog.Builder(this)
                    .setTitle(R.string.config_invalid)
                    .setMessage(e.getMessage())
                    .setPositiveButton(android.R.string.ok, null)
                    .show();
            return;
        }
        try {
            // Atomically: the service may read it at any moment.
            File f = overridesFile(), tmp = new File(getFilesDir(), "overrides.json.tmp");
            try (FileOutputStream out = new FileOutputStream(tmp)) {
                out.write((j.toString(2) + "\n").getBytes(StandardCharsets.UTF_8));
            }
            if (!tmp.renameTo(f)) throw new Exception("rename failed");
        } catch (Exception e) {
            Toast.makeText(this, "Could not save: " + e.getMessage(), Toast.LENGTH_LONG).show();
            return;
        }
        load();
        applied(getString(R.string.config_saved, j.length()));
    }

    /** Overrides apply at start: offer a restart if NekoIMS is running. */
    private void applied(String what) {
        if (!ImsService.running()) {
            Toast.makeText(this, what, Toast.LENGTH_SHORT).show();
            return;
        }
        new AlertDialog.Builder(this)
                .setMessage(what + "\n\n" + getString(R.string.config_restart_ask))
                .setPositiveButton(R.string.config_restart, (d, w) -> restart())
                .setNegativeButton(R.string.config_later, null)
                .show();
    }

    private void restart() {
        ImsService.stop(this);
        Handler h = new Handler(Looper.getMainLooper());
        long until = System.currentTimeMillis() + 20000;
        h.post(new Runnable() {
            @Override
            public void run() {
                if (ImsService.running() && System.currentTimeMillis() < until) {
                    h.postDelayed(this, 300);
                } else {
                    ImsService.start(getApplicationContext());
                    h.postDelayed(ConfigActivity.this::showGenerated, 5000);
                }
            }
        });
        Toast.makeText(this, R.string.config_restarting, Toast.LENGTH_SHORT).show();
    }

    private static String read(File f) {
        try {
            return f.exists()
                    ? new String(Files.readAllBytes(f.toPath()), StandardCharsets.UTF_8) : null;
        } catch (Exception e) {
            return null;
        }
    }
}
