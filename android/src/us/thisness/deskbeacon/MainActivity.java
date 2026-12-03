package us.thisness.deskbeacon;

import android.Manifest;
import android.app.Activity;
import android.app.AlertDialog;
import android.app.admin.DevicePolicyManager;
import android.content.BroadcastReceiver;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.pm.PackageManager;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.os.Bundle;
import android.text.InputType;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

public class MainActivity extends Activity {
    private static final int REQ_PERMISSIONS = 1;
    private static final String[] RUNTIME_PERMISSIONS = {
            Manifest.permission.BLUETOOTH_ADVERTISE,
            Manifest.permission.BLUETOOTH_SCAN,
            Manifest.permission.BLUETOOTH_CONNECT,
            Manifest.permission.POST_NOTIFICATIONS,
    };

    private TextView statusView;
    private Button sleepToggleBtn;
    private Button adminBtn;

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

        // Which build this phone runs, for bug reports and spotting a phone that lags the desktops.
        TextView versionLine = new TextView(this);
        versionLine.setText("Version " + DeskBeaconService.appVersionName(this)
                + " · beacon protocol v" + Protocol.VERSION);
        versionLine.setTextSize(12);
        versionLine.setAlpha(0.7f);
        root.addView(versionLine);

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

        // Pairing: the shared key comes from a workstation's --pair / --rotate-secret code (adb seeding
        // remains the advanced path, see README).
        Button pairBtn = new Button(this);
        pairBtn.setAllCaps(false);
        pairBtn.setText("Pair with desk (enter pairing code)");
        pairBtn.setOnClickListener(v -> showPairDialog());
        root.addView(pairBtn);

        // Device admin (force-lock policy only) lets the service lock the phone when it leaves the dock
        // after its screen went off while the extended lock timeout was applied. Without it the phone
        // can wake unlocked away from the desk; see README "Android" for details.
        adminBtn = new Button(this);
        adminBtn.setAllCaps(false);
        adminBtn.setText("Enable re-lock when lifted off the dock (device admin)");
        adminBtn.setOnClickListener(v -> {
            Intent i = new Intent(DevicePolicyManager.ACTION_ADD_DEVICE_ADMIN);
            i.putExtra(DevicePolicyManager.EXTRA_DEVICE_ADMIN, new ComponentName(this, DeskAdminReceiver.class));
            i.putExtra(DevicePolicyManager.EXTRA_ADD_EXPLANATION,
                    "Only the lock-screen policy is used: DeskBeacon locks the phone when it leaves the desk "
                            + "after its screen went off while it was kept unlocked on the dock.");
            startActivity(i);
        });
        root.addView(adminBtn);

        statusView = new TextView(this);
        statusView.setTypeface(Typeface.MONOSPACE);
        statusView.setTextSize(12);
        statusView.setLayoutParams(new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        root.addView(statusView);

        scroll.addView(root);
        setContentView(scroll);

        // The connectedDevice foreground service needs the Nearby-devices permissions on Android 14+;
        // ask for them first. onResume starts the beacon once they are granted (here, after the
        // dialog, or after the user grants them in Settings and returns).
        requestMissingPermissions();
        refreshStatusText();
    }

    private void requestMissingPermissions() {
        List<String> missing = new ArrayList<>();
        for (String p : RUNTIME_PERMISSIONS) {
            if (checkSelfPermission(p) != PackageManager.PERMISSION_GRANTED) missing.add(p);
        }
        if (!missing.isEmpty()) {
            requestPermissions(missing.toArray(new String[0]), REQ_PERMISSIONS);
        }
    }

    @Override
    protected void onResume() {
        super.onResume();
        if (DeskBeaconService.hasBluetoothPermissions(this)) {
            DeskBeaconService.start(this);
        }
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

    /**
     * "Pair with desk": the user types the DPK1-... code a workstation shows for --pair, or scans its QR code
     * with the system camera / Lens, copies the text and pastes it. The window is FLAG_SECURE (no screenshots
     * or recents thumbnail of the key), and the clipboard is cleared after a successful import.
     */
    private void showPairDialog() {
        float density = getResources().getDisplayMetrics().density;
        int pad = (int) (20 * density);
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(pad, pad / 2, pad, 0);

        TextView hint = new TextView(this);
        hint.setText("On a workstation run DeskPresence --pair and type the DPK1-... code it shows, or scan its QR "
                + "code with the camera, copy the text and paste it here."
                + (DeskBeaconService.hasPairedSecret(this) ? " This replaces the phone's current key." : ""));
        box.addView(hint);

        EditText input = new EditText(this);
        input.setHint("DPK1-XXXX-XXXX-...");
        input.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD
                | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS | InputType.TYPE_TEXT_FLAG_CAP_CHARACTERS);
        input.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);
        input.setTypeface(Typeface.MONOSPACE);
        box.addView(input);

        Button paste = new Button(this);
        paste.setAllCaps(false);
        paste.setText("Paste from clipboard");
        paste.setOnClickListener(v -> {
            CharSequence clip = readClipboardText();
            if (clip != null) input.setText(clip);
        });
        box.addView(paste);

        AlertDialog dialog = new AlertDialog.Builder(this)
                .setTitle("Pair with desk")
                .setView(box)
                .setPositiveButton("Pair", null)
                .setNegativeButton("Cancel", null)
                .create();
        dialog.setOnShowListener(d -> dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v -> {
            byte[] key = Protocol.decodePairingCode(input.getText().toString());
            if (key == null) {
                input.setError("Not a valid pairing code (check for typos)");
                return;
            }
            try {
                DeskBeaconService.installPairedSecret(this, key);
            } catch (IOException e) {
                input.setError("Could not save the key: " + e.getMessage());
                return;
            } finally {
                Arrays.fill(key, (byte) 0);
            }
            clearClipboardIfPairingCode();
            input.setText("");
            dialog.dismiss();
            Toast.makeText(this, "Paired: DeskBeacon now uses the new key.", Toast.LENGTH_LONG).show();
            refreshStatusText();
        }));
        if (dialog.getWindow() != null) {
            dialog.getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        }
        dialog.show();
    }

    private CharSequence readClipboardText() {
        ClipboardManager cm = (ClipboardManager) getSystemService(CLIPBOARD_SERVICE);
        if (cm == null || !cm.hasPrimaryClip()) return null;
        ClipData clip = cm.getPrimaryClip();
        if (clip == null || clip.getItemCount() == 0) return null;
        return clip.getItemAt(0).coerceToText(this);
    }

    /** The key must not linger on the clipboard once it is stored. */
    private void clearClipboardIfPairingCode() {
        CharSequence text = readClipboardText();
        if (text == null) return;
        byte[] key = Protocol.decodePairingCode(text.toString());
        if (key == null) return;
        Arrays.fill(key, (byte) 0);
        ClipboardManager cm = (ClipboardManager) getSystemService(CLIPBOARD_SERVICE);
        if (cm != null) cm.clearPrimaryClip();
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

    private void updateAdminButtonUi() {
        DevicePolicyManager dpm = (DevicePolicyManager) getSystemService(DEVICE_POLICY_SERVICE);
        boolean active = dpm != null && dpm.isAdminActive(new ComponentName(this, DeskAdminReceiver.class));
        adminBtn.setVisibility(active ? View.GONE : View.VISIBLE);
    }

    private void refreshStatusText() {
        updateSleepButtonUi();
        updateAdminButtonUi();
        if (!DeskBeaconService.hasBluetoothPermissions(this)) {
            statusView.setText("DeskBeacon needs the Nearby devices permission to advertise.\n"
                    + "Allow it when asked, or in Settings > Apps > DeskBeacon > Permissions.");
            return;
        }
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
