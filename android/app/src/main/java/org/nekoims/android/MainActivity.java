package org.nekoims.android;

import android.Manifest;
import android.app.Activity;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.os.Bundle;
import android.telecom.TelecomManager;
import android.view.Menu;
import android.view.MenuItem;
import android.view.View;
import android.widget.Button;
import android.widget.ScrollView;
import android.widget.TextView;

import java.util.ArrayList;
import java.util.List;

/** Start/stop, the registration state and the service's log. */
public final class MainActivity extends Activity implements ImsService.Listener {
    private TextView state, log;
    private ScrollView scroll;
    private Button toggle;

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        setContentView(R.layout.main);
        state = findViewById(R.id.state);
        log = findViewById(R.id.log);
        scroll = findViewById(R.id.scroll);
        toggle = findViewById(R.id.toggle);
        toggle.setOnClickListener(v -> {
            if (ImsService.running()) ImsService.stop(this);
            else ImsService.start(this);
        });
        findViewById(R.id.accounts).setOnClickListener(v -> startActivity(
                new Intent(TelecomManager.ACTION_CHANGE_PHONE_ACCOUNTS)));
        askPermissions();
    }

    private void askPermissions() {
        List<String> want = new ArrayList<>();
        for (String p : new String[] {Manifest.permission.RECORD_AUDIO,
                Manifest.permission.READ_PHONE_STATE, Manifest.permission.READ_PHONE_NUMBERS,
                Manifest.permission.POST_NOTIFICATIONS}) {
            if (checkSelfPermission(p) != PackageManager.PERMISSION_GRANTED) want.add(p);
        }
        if (!want.isEmpty()) requestPermissions(want.toArray(new String[0]), 1);
    }

    @Override
    public boolean onCreateOptionsMenu(Menu menu) {
        menu.add(Menu.NONE, 1, Menu.NONE, R.string.config_menu);
        menu.add(Menu.NONE, 2, Menu.NONE, R.string.log_menu);
        return true;
    }

    @Override
    public boolean onOptionsItemSelected(MenuItem item) {
        if (item.getItemId() == 1) {
            startActivity(new Intent(this, ConfigActivity.class));
            return true;
        }
        if (item.getItemId() == 2) {
            LogShare.share(this);
            return true;
        }
        return super.onOptionsItemSelected(item);
    }

    @Override
    protected void onResume() {
        super.onResume();
        ImsService.listen(this, true);
        refresh();
    }

    @Override
    protected void onPause() {
        ImsService.listen(this, false);
        super.onPause();
    }

    @Override
    public void onStatus() { runOnUiThread(this::refresh); }

    private void refresh() {
        Privilege p = Privilege.peek();
        state.setText(ImsService.summary() + (p != null ? "  ·  " + p : ""));
        setTitle(getString(R.string.app_name) + "  " + BuildConfig.BUILD_TIME);
        toggle.setText(ImsService.running() ? R.string.stop : R.string.start);
        log.setText(String.join("\n", ImsService.log()));
        scroll.post(() -> scroll.fullScroll(View.FOCUS_DOWN));
    }
}
