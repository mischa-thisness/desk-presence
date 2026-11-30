package us.thisness.deskbeacon;

import android.app.Activity;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.os.Bundle;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;

public class MainActivity extends Activity {
    private TextView statusView;
    private Button sleepToggleBtn;

    private final BroadcastReceiver updateReceiver = new BroadcastReceiver() {
        @Override
        public void onReceive(Context context, Intent intent) {
            refreshStatusText();
        }
    };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        ScrollView scroll = new ScrollView(this);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        float density = getResources().getDisplayMetrics().density;
        int pad = (int) (20 * density);
        root.setPadding(pad, pad * 2, pad, pad);

        TextView title = new TextView(this);
        title.setText("DeskBeacon — Sovereign BLE Presence");
        title.setTextSize(19);
        title.setTypeface(null, Typeface.BOLD);
        root.addView(title);

        // Prominent Bedtime / Sleep Toggle button
        sleepToggleBtn = new Button(this);
        LinearLayout.LayoutParams sleepLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        sleepLp.topMargin = (int) (14 * density);
        sleepLp.bottomMargin = (int) (6 * density);
        sleepToggleBtn.setLayoutParams(sleepLp);
        sleepToggleBtn.setAllCaps(false);
        sleepToggleBtn.setTextSize(15);
        sleepToggleBtn.setTypeface(null, Typeface.BOLD);
        int btnPadV = (int) (14 * density);
        sleepToggleBtn.setPadding(pad, btnPadV, pad, btnPadV);
        sleepToggleBtn.setOnClickListener(v -> DeskBeaconService.toggleSleepMode(this));
        root.addView(sleepToggleBtn);

        LinearLayout btnRow = new LinearLayout(this);
        btnRow.setOrientation(LinearLayout.HORIZONTAL);
        btnRow.setPadding(0, pad / 4, 0, pad / 2);

        Button toggleBtn = new Button(this);
        toggleBtn.setText("Pause / Resume");
        toggleBtn.setOnClickListener(v -> {
            Intent i = new Intent(this, DeskBeaconService.class);
            i.setAction(DeskBeaconService.ACTION_TOGGLE_PAUSE);
            startForegroundService(i);
        });
        btnRow.addView(toggleBtn);

        Button reloadBtn = new Button(this);
        reloadBtn.setText("Reload");
        reloadBtn.setOnClickListener(v -> {
            Intent i = new Intent(this, DeskBeaconService.class);
            i.setAction(DeskBeaconService.ACTION_RELOAD_CONFIG);
            startForegroundService(i);
        });
        btnRow.addView(reloadBtn);

        root.addView(btnRow);

        statusView = new TextView(this);
        statusView.setTypeface(Typeface.MONOSPACE);
        statusView.setTextSize(12);
        statusView.setLayoutParams(new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        root.addView(statusView);

        scroll.addView(root);
        setContentView(scroll);

        DeskBeaconService.start(this);
        refreshStatusText();
    }

    @Override
    protected void onResume() {
        super.onResume();
        registerReceiver(updateReceiver,
                new IntentFilter(DeskBeaconService.ACTION_STATUS_UPDATED),
                Context.RECEIVER_NOT_EXPORTED);
        refreshStatusText();
    }

    @Override
    protected void onPause() {
        try { unregisterReceiver(updateReceiver); } catch (Exception ignored) {}
        super.onPause();
    }

    private void updateSleepButtonUi() {
        boolean sleepOn = DeskBeaconService.isSleepModeActive(this);
        float density = getResources().getDisplayMetrics().density;
        GradientDrawable bg = new GradientDrawable();
        bg.setCornerRadius(16 * density);
        if (sleepOn) {
            bg.setColor(0xFF312E81);
            bg.setStroke((int) (2 * density), 0xFF818CF8);
            sleepToggleBtn.setText("SLEEP MODE ON — Tap to Wake & Unmute Desk");
            sleepToggleBtn.setTextColor(0xFFFEF3C7);
        } else {
            bg.setColor(0xFF1E2430);
            bg.setStroke((int) (1.5f * density), 0xFF475569);
            sleepToggleBtn.setText("Sleep Desk — Displays Off & Full Mute");
            sleepToggleBtn.setTextColor(0xFFF1F5F9);
        }
        sleepToggleBtn.setBackground(bg);
    }

    private void refreshStatusText() {
        updateSleepButtonUi();
        File extDir = getExternalFilesDir(null);
        if (extDir == null) return;
        File f = new File(extDir, "status.json");
        if (!f.exists()) {
            statusView.setText("Starting DeskBeaconService...");
            return;
        }
        try {
            statusView.setText(new String(Files.readAllBytes(f.toPath()), StandardCharsets.UTF_8));
        } catch (Exception e) {
            statusView.setText("Read error: " + e.getMessage());
        }
    }
}
