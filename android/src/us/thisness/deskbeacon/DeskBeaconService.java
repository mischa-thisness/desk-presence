package us.thisness.deskbeacon;

import android.app.AlarmManager;
import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.app.KeyguardManager;
import android.app.admin.DevicePolicyManager;
import android.bluetooth.BluetoothAdapter;
import android.bluetooth.BluetoothManager;
import android.bluetooth.le.AdvertiseData;
import android.bluetooth.le.AdvertisingSet;
import android.bluetooth.le.AdvertisingSetCallback;
import android.bluetooth.le.AdvertisingSetParameters;
import android.bluetooth.le.BluetoothLeAdvertiser;
import android.bluetooth.le.BluetoothLeScanner;
import android.bluetooth.le.ScanCallback;
import android.bluetooth.le.ScanFilter;
import android.bluetooth.le.ScanRecord;
import android.bluetooth.le.ScanResult;
import android.bluetooth.le.ScanSettings;
import android.content.BroadcastReceiver;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.content.pm.ServiceInfo;
import android.graphics.drawable.Icon;
import android.hardware.Sensor;
import android.hardware.SensorManager;
import android.hardware.TriggerEvent;
import android.hardware.TriggerEventListener;
import android.os.BatteryManager;
import android.os.FileObserver;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import android.os.PowerManager;
import android.os.SystemClock;
import android.provider.Settings;
import android.util.Log;

import org.json.JSONObject;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.Arrays;
import java.util.Locale;

public class DeskBeaconService extends Service {
    private static final String TAG = "DeskBeacon";
    private static final String CHANNEL_ID = "deskbeacon_status";
    private static final int NOTIF_ID = 4301;
    private static final String SETUP_CHANNEL_ID = "deskbeacon_setup";
    private static final int SETUP_NOTIF_ID = 4302;

    private static final String PREFS_NAME = "deskbeacon_prefs";
    private static final String KEY_SLEEP_MODE = "sleep_mode";
    private static final String KEY_SLEEP_MODE_CHANGED_MS = "sleep_mode_changed_ms";
    private static final String KEY_PROXIMAL_PEERS = "proximal_peers";
    // Dock-unlock bookkeeping, kept in device-protected storage so a restart, crash, reinstall or
    // reboot while the extended lock timeout is applied can still put the user's own values back.
    private static final String KEY_EXT_ACTIVE = "lock_ext_active";
    private static final String KEY_EXT_ORIG_TIMEOUT = "lock_ext_orig_timeout_ms";   // -1 = unknown
    private static final String KEY_EXT_ORIG_STAY_ON = "lock_ext_orig_stay_on";      // -1 = not changed by us
    // The screen went off while extended and the phone was unlocked: keyguard has armed its delayed
    // lock with the extended value, and writing the short timeout back does not re-arm it.
    private static final String KEY_EXT_SLEPT_UNLOCKED = "lock_ext_slept_unlocked";
    private static final int MIN_EXTENDED_TIMEOUT_MS = 60_000;

    // Files in app-specific external storage can be written by anyone with adb/MTP access: bound them.
    private static final String SEED_FILE_NAME = ".seed_secret.hex";
    private static final int MAX_CONFIG_BYTES = 64 * 1024;
    private static final int MAX_SEED_BYTES = 256;
    private static final int MAX_NODE_NAME_CHARS = 64;
    private static final long DEFAULT_NEAR_DESK_WINDOW_MS = 900_000L;  // 15 min

    private static final String SETTING_LOCK_AFTER_TIMEOUT = "lock_screen_lock_after_timeout";
    private static final int DEFAULT_EXTENDED_TIMEOUT_MS = 86_400_000;
    private static final int MAX_NORMAL_TIMEOUT_MS = 1_800_000;  // longest value Android's own picker offers (30 min)

    public static final String ACTION_TOGGLE_PAUSE = "us.thisness.deskbeacon.TOGGLE_PAUSE";
    public static final String ACTION_RELOAD_CONFIG = "us.thisness.deskbeacon.RELOAD_CONFIG";
    public static final String ACTION_TOGGLE_SLEEP_MODE = "us.thisness.deskbeacon.TOGGLE_SLEEP_MODE";
    public static final String ACTION_SET_SLEEP_MODE = "us.thisness.deskbeacon.SET_SLEEP_MODE";
    public static final String EXTRA_SLEEP_MODE = "sleep_mode";
    public static final String ACTION_STATUS_UPDATED = "us.thisness.deskbeacon.STATUS_UPDATED";
    // Private, package-scoped broadcast fired by AlarmManager at each 30 s time-bucket boundary.
    private static final String ACTION_BUCKET_ALARM = "us.thisness.deskbeacon.BUCKET_ALARM";
    private static final long BUCKET_MS = 30_000L;
    private static final long BUCKET_ALARM_OFFSET_MS = 500L;   // fire just after the boundary, never just before

    public static void start(Context ctx) {
        Intent i = new Intent(ctx, DeskBeaconService.class);
        try {
            ctx.startForegroundService(i);
        } catch (Exception e) {
            Log.e(TAG, "Failed to start foreground service", e);
        }
    }

    /** The Nearby-devices permissions the connectedDevice foreground service and BLE calls need. */
    public static boolean hasBluetoothPermissions(Context ctx) {
        return ctx.checkSelfPermission(android.Manifest.permission.BLUETOOTH_ADVERTISE) == PackageManager.PERMISSION_GRANTED
                && ctx.checkSelfPermission(android.Manifest.permission.BLUETOOTH_SCAN) == PackageManager.PERMISSION_GRANTED
                && ctx.checkSelfPermission(android.Manifest.permission.BLUETOOTH_CONNECT) == PackageManager.PERMISSION_GRANTED;
    }

    public static void toggleSleepMode(Context ctx) {
        Intent i = new Intent(ctx, DeskBeaconService.class);
        i.setAction(ACTION_TOGGLE_SLEEP_MODE);
        try {
            ctx.startForegroundService(i);
        } catch (Exception e) {
            Log.e(TAG, "Failed to send toggle sleep mode", e);
        }
    }

    public static void setSleepMode(Context ctx, boolean active) {
        Intent i = new Intent(ctx, DeskBeaconService.class);
        i.setAction(ACTION_SET_SLEEP_MODE);
        i.putExtra(EXTRA_SLEEP_MODE, active);
        try {
            ctx.startForegroundService(i);
        } catch (Exception e) {
            Log.e(TAG, "Failed to send set sleep mode", e);
        }
    }

    private static SharedPreferences dpPrefs(Context ctx) {
        return ctx.createDeviceProtectedStorageContext()
                .getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE);
    }

    public static boolean isSleepModeActive(Context ctx) {
        return dpPrefs(ctx).getBoolean(KEY_SLEEP_MODE, false);
    }

    public static int getProximalPeerCount(Context ctx) {
        return dpPrefs(ctx).getInt(KEY_PROXIMAL_PEERS, 0);
    }

    private static final class PeerState {
        long lastSeenElapsedMs = 0L;
        int lastRssi = -127;
        double emaRssi = -127.0;
        boolean hasRssi = false;
        int flags = 0;
        long verifiedPackets = 0L;

        void record(int rssi, int pktFlags, long nowElapsed) {
            boolean stale = lastSeenElapsedMs == 0L || (nowElapsed - lastSeenElapsedMs) >= 8_000L;
            lastSeenElapsedMs = nowElapsed;
            lastRssi = rssi;
            if (!hasRssi || stale) {
                emaRssi = rssi;
                hasRssi = true;
            } else {
                emaRssi = 0.45 * rssi + 0.55 * emaRssi;
            }
            flags = pktFlags;
            verifiedPackets++;
        }

        boolean isProximal(long nowElapsed, long staleMs, int thresholdDbm) {
            return hasRssi
                    && lastSeenElapsedMs > 0
                    && (nowElapsed - lastSeenElapsedMs) <= staleMs
                    && emaRssi >= thresholdDbm;
        }
    }

    private final Handler handler = new Handler(Looper.getMainLooper());
    private boolean startupFailed = false;   // startForeground was refused; the service stops without running
    private byte[] secretKey;

    // Config (overridable via external config.json)
    private boolean enabled = true;
    private int dockUnlockRssiDbm = -78;
    private long peerStaleMs = 20_000L;
    private int extendedTimeoutMs = DEFAULT_EXTENDED_TIMEOUT_MS; // 24 hours
    private int normalTimeoutMs = 5_000;        // fallback only: used when the phone's own value is unknown
    private long trickleHysteresisMs = 300_000L; // 5 min when >= 98% & stationary
    private boolean keepScreenAwakeFallback = false;
    private boolean forceLockOnUndock = false;   // Opt-in only: dpm.lockNow() enforces PIN & disables biometrics/Extend Unlock
    // With device admin active: lockNow() when the extension ends while the screen is off, the phone is
    // still unlocked and the screen went off during the extension (the only case where it would otherwise
    // wake unlocked away from the desk).
    private boolean relockAfterDockedSleep = true;
    private String macNodeName = "mac-workstation";
    private String windowsNodeName = "win-workstation";
    // Opt-in privacy mode: advertise only while a verified workstation beacon was heard within
    // nearDeskWindowMs, so the phone is not broadcasting a recognisable beacon away from the desk.
    // Off by default because the first frames after walking back then wait for the phone's own
    // (screen-off, low-power) scan to hear a workstation, which can delay walk-back by a few seconds.
    private boolean advertiseOnlyNearDesk = false;
    private long nearDeskWindowMs = DEFAULT_NEAR_DESK_WINDOW_MS;

    // Live device state
    private boolean sleepMode = false;
    private long sleepModeChangedMs = 0L;
    private int lastWidgetPeerCount = -1;
    private boolean rawWirelessNow = false;
    private boolean wirelessDocked = false;
    private long trickleHoldUntilElapsedMs = 0L;
    private int batteryLevel = -1;
    private boolean deviceUnlocked = false;
    private boolean screenOn = false;
    private boolean dockUnlockActive = false;
    private boolean relockNeedsDeviceAdmin = false;  // an undock left an armed long timeout we could not cancel (sticky until admin is active)
    private boolean advertisingActive = false;
    private boolean advertisingStarting = false;
    private boolean scanningActive = false;
    private int currentScanMode = -1;
    private int lastFlagsSent = -1;
    private long lastBucketSent = -1L;
    private String lastError = "";

    private final PeerState peerMac = new PeerState();
    private final PeerState peerWin = new PeerState();

    private BluetoothManager btManager;
    private BluetoothAdapter btAdapter;
    private BluetoothLeAdvertiser advertiser;
    private BluetoothLeScanner scanner;
    private AdvertisingSet currentAdvSet;
    private KeyguardManager keyguardManager;
    private PowerManager powerManager;
    private DevicePolicyManager dpm;
    private ComponentName adminComponent;
    private SensorManager sensorManager;
    private AlarmManager alarmManager;
    private PendingIntent bucketAlarmIntent;
    private boolean bucketAlarmsExact = false;
    private Sensor sigMotionSensor;
    private FileObserver seedObserver;

    private final TriggerEventListener sigMotionListener = new TriggerEventListener() {
        @Override
        public void onTrigger(TriggerEvent event) {
            Log.i(TAG, "Significant motion detected during trickle-full hold -> undocking");
            handler.post(() -> {
                if (!rawWirelessNow && wirelessDocked) {
                    trickleHoldUntilElapsedMs = 0L;
                    wirelessDocked = false;
                    evaluateState("motion_undock");
                }
            });
        }
    };

    private final AdvertisingSetCallback advSetCallback = new AdvertisingSetCallback() {
        @Override
        public void onAdvertisingSetStarted(AdvertisingSet advertisingSet, int txPower, int status) {
            advertisingStarting = false;
            if (status == ADVERTISE_SUCCESS) {
                currentAdvSet = advertisingSet;
                advertisingActive = true;
                lastError = "";
                Log.i(TAG, "BLE advertising started (txPower=" + txPower + ")");
                // Immediately flush if sleepMode or any flag changed while advertising was starting
                refreshAdvertisement(false);
            } else {
                advertisingActive = false;
                lastError = "adv_start_failed:" + status;
                Log.e(TAG, "BLE advertising start failed: " + status);
            }
            writeStatusJson();
            updateNotification();
        }

        @Override
        public void onAdvertisingSetStopped(AdvertisingSet advertisingSet) {
            advertisingStarting = false;
            advertisingActive = false;
            currentAdvSet = null;
            writeStatusJson();
        }
    };

    private final ScanCallback scanCallback = new ScanCallback() {
        @Override
        public void onScanResult(int callbackType, ScanResult result) {
            handleScanResult(result);
        }

        @Override
        public void onBatchScanResults(java.util.List<ScanResult> results) {
            for (ScanResult r : results) handleScanResult(r);
        }

        @Override
        public void onScanFailed(int errorCode) {
            scanningActive = false;
            lastError = "scan_failed:" + errorCode;
            Log.e(TAG, "BLE scan failed: " + errorCode);
            writeStatusJson();
        }
    };

    private final BroadcastReceiver systemReceiver = new BroadcastReceiver() {
        @Override
        public void onReceive(Context context, Intent intent) {
            if (intent == null || intent.getAction() == null) return;
            String action = intent.getAction();
            switch (action) {
                case Intent.ACTION_BATTERY_CHANGED:
                    updateBatteryFromIntent(intent);
                    break;
                case Intent.ACTION_POWER_CONNECTED:
                case Intent.ACTION_POWER_DISCONNECTED:
                    pollBatterySticky();
                    break;
                case Intent.ACTION_SCREEN_ON:
                case Intent.ACTION_SCREEN_OFF:
                case Intent.ACTION_USER_PRESENT:
                    updateScreenAndLockState();
                    trackScreenOffWhileExtended(action);
                    evaluateState("screen_or_lock");
                    if (Intent.ACTION_SCREEN_ON.equals(action)) {
                        refreshAdvertisement(true);
                    }
                    break;
                case BluetoothAdapter.ACTION_STATE_CHANGED:
                    int st = intent.getIntExtra(BluetoothAdapter.EXTRA_STATE, BluetoothAdapter.ERROR);
                    if (st == BluetoothAdapter.STATE_ON) {
                        handler.postDelayed(() -> {
                            startAdvertising();
                            ensureScanning(true);
                        }, 800);
                    } else if (st == BluetoothAdapter.STATE_OFF || st == BluetoothAdapter.STATE_TURNING_OFF) {
                        stopAdvertising();
                        stopScanning();
                    }
                    break;
                case ACTION_BUCKET_ALARM:
                    // AlarmManager holds a wakelock until onReceive returns, so the advertisement is rotated
                    // even while the CPU would otherwise be suspended (the Handler tick does not run then).
                    runTick();
                    scheduleBucketAlarm();
                    break;
            }
        }
    };

    private final Runnable periodicTick = new Runnable() {
        @Override
        public void run() {
            runTick();
            handler.postDelayed(this, 5_000L);
        }
    };

    private void runTick() {
        try {
            ingestSeedSecretIfPresent();
            loadConfig();
            pollBatterySticky();
            updateScreenAndLockState();
            evaluateState("tick");
            refreshAdvertisement(false);
            writeStatusJson();
        } catch (Exception e) {
            Log.e(TAG, "Tick error", e);
        }
    }

    /**
     * The 5 s Handler tick uses uptime and stops while the CPU is suspended (screen off, no scan results), so the
     * advertised time bucket would go stale and workstations would reject the beacon after two buckets. A wake-up
     * alarm just after every 30 s bucket boundary rotates it regardless. Exact while-idle alarms are used when the
     * user granted "Alarms &amp; reminders" (SCHEDULE_EXACT_ALARM); otherwise an inexact while-idle alarm, which
     * Android may deliver up to about 20 s late, still lands inside the bucket that keeps the beacon valid.
     */
    private void scheduleBucketAlarm() {
        if (alarmManager == null || bucketAlarmIntent == null) return;
        long nowMs = System.currentTimeMillis();
        long delayMs = (nowMs / BUCKET_MS + 1) * BUCKET_MS + BUCKET_ALARM_OFFSET_MS - nowMs;
        long triggerAt = SystemClock.elapsedRealtime() + delayMs;
        boolean exact = alarmManager.canScheduleExactAlarms();
        try {
            if (exact) {
                alarmManager.setExactAndAllowWhileIdle(AlarmManager.ELAPSED_REALTIME_WAKEUP, triggerAt, bucketAlarmIntent);
            } else {
                alarmManager.setAndAllowWhileIdle(AlarmManager.ELAPSED_REALTIME_WAKEUP, triggerAt, bucketAlarmIntent);
            }
        } catch (SecurityException e) {
            // The exact-alarm grant was revoked between the check and the call.
            exact = false;
            try {
                alarmManager.setAndAllowWhileIdle(AlarmManager.ELAPSED_REALTIME_WAKEUP, triggerAt, bucketAlarmIntent);
            } catch (RuntimeException e2) {
                Log.e(TAG, "Bucket alarm could not be scheduled", e2);
            }
        }
        bucketAlarmsExact = exact;
    }

    private void cancelBucketAlarm() {
        if (alarmManager != null && bucketAlarmIntent != null) {
            try { alarmManager.cancel(bucketAlarmIntent); } catch (RuntimeException ignored) {}
        }
    }

    @Override
    public void onCreate() {
        super.onCreate();
        btManager = (BluetoothManager) getSystemService(BLUETOOTH_SERVICE);
        btAdapter = btManager != null ? btManager.getAdapter() : null;
        keyguardManager = (KeyguardManager) getSystemService(KEYGUARD_SERVICE);
        powerManager = (PowerManager) getSystemService(POWER_SERVICE);
        dpm = (DevicePolicyManager) getSystemService(DEVICE_POLICY_SERVICE);
        adminComponent = new ComponentName(this, DeskAdminReceiver.class);
        sensorManager = (SensorManager) getSystemService(SENSOR_SERVICE);
        if (sensorManager != null) {
            sigMotionSensor = sensorManager.getDefaultSensor(Sensor.TYPE_SIGNIFICANT_MOTION);
        }

        SharedPreferences prefs = dpPrefs(this);
        sleepMode = prefs.getBoolean(KEY_SLEEP_MODE, false);
        sleepModeChangedMs = prefs.getLong(KEY_SLEEP_MODE_CHANGED_MS, 0L);

        createNotificationChannel();
        try {
            startForeground(NOTIF_ID, buildNotification("Starting DeskBeacon..."),
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE);
        } catch (SecurityException | IllegalStateException e) {
            // Android 14+ refuses a connectedDevice foreground service until Nearby devices is granted
            // (SecurityException); a start from the background can also be refused (IllegalStateException).
            // Stop cleanly instead of crash-looping through START_STICKY and BootReceiver.
            Log.e(TAG, "startForeground refused; Nearby devices permission missing?", e);
            // Still put back a lock timeout an earlier run left extended: WRITE_SECURE_SETTINGS does not depend
            // on Nearby devices, and this may be the only start after a revoke, auto-reset or reboot.
            loadConfig();
            recoverLeftoverDockUnlock();
            startupFailed = true;
            postPermissionNeededNotification();
            stopSelf();
            return;
        }

        ingestSeedSecretIfPresent();
        migrateSecretFromDeviceProtectedStorage();
        loadSecret();
        loadConfig();
        startSeedObserver();
        recoverLeftoverDockUnlock();
        registerReceivers();
        pollBatterySticky();
        updateScreenAndLockState();
        startAdvertising();
        ensureScanning(true);
        evaluateState("startup");
        writeStatusJson();
        updateNotification();
        SleepToggleWidgetProvider.updateAllWidgets(this);
        SleepModeTileService.requestSync(this);

        handler.postDelayed(periodicTick, 5_000L);

        alarmManager = (AlarmManager) getSystemService(ALARM_SERVICE);
        bucketAlarmIntent = PendingIntent.getBroadcast(this, 0,
                new Intent(ACTION_BUCKET_ALARM).setPackage(getPackageName()),
                PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
        scheduleBucketAlarm();
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        if (startupFailed) {
            stopSelf(startId);
            return START_NOT_STICKY;
        }
        if (intent != null && intent.getAction() != null) {
            String action = intent.getAction();
            if (ACTION_TOGGLE_PAUSE.equals(action)) {
                enabled = !enabled;
                saveConfigOverride("enabled", enabled);
                evaluateState("toggle_pause");
                writeStatusJson();
                updateNotification();
            } else if (ACTION_TOGGLE_SLEEP_MODE.equals(action)) {
                requestSleepModeChange(!sleepMode, "toggle");
            } else if (ACTION_SET_SLEEP_MODE.equals(action)) {
                boolean target = intent.getBooleanExtra(EXTRA_SLEEP_MODE, false);
                requestSleepModeChange(target, "set");
            } else if (ACTION_RELOAD_CONFIG.equals(action)) {
                ingestSeedSecretIfPresent();
                migrateSecretFromDeviceProtectedStorage();
                loadSecret();
                loadConfig();
                if (!advertisingActive) startAdvertising();
                if (!scanningActive) ensureScanning(true);
                refreshAdvertisement(true);
                evaluateState("reload");
                writeStatusJson();
                updateNotification();
                SleepToggleWidgetProvider.updateAllWidgets(this);
                SleepModeTileService.requestSync(this);
            }
        }
        return START_STICKY;
    }

    /**
     * Clearing Sleep Mode wakes the desks and, with the phone unlocked at the desk, can lead to an
     * automatic unlock. It is therefore refused while the phone itself is locked (widget, notification
     * action or any other start request from the lock screen); entering Sleep Mode is always allowed.
     */
    private void requestSleepModeChange(boolean active, String reason) {
        if (!active && sleepMode && keyguardManager != null && keyguardManager.isDeviceLocked()) {
            Log.w(TAG, "Sleep Mode off refused while the phone is locked (reason=" + reason + ")");
            lastError = "sleep_off_requires_phone_unlock";
            writeStatusJson();
            updateNotification();
            SleepToggleWidgetProvider.updateAllWidgets(this);
            SleepModeTileService.requestSync(this);
            return;
        }
        applySleepModeChange(active, reason);
    }

    private void applySleepModeChange(boolean active, String reason) {
        sleepMode = active;
        sleepModeChangedMs = System.currentTimeMillis();
        dpPrefs(this).edit()
                .putBoolean(KEY_SLEEP_MODE, sleepMode)
                .putLong(KEY_SLEEP_MODE_CHANGED_MS, sleepModeChangedMs)
                .apply();
        saveConfigOverride("sleepMode", sleepMode);
        Log.i(TAG, "Sleep Mode -> " + sleepMode + " (reason=" + reason + ")");

        // Push updated FLAG_SLEEP_MODE over BLE immediately (0 restart gap on AdvertisingSet)
        refreshAdvertisement(true);
        writeStatusJson();
        updateNotification();
        SleepToggleWidgetProvider.updateAllWidgets(this);
        SleepModeTileService.requestSync(this);
    }

    @Override
    public void onDestroy() {
        handler.removeCallbacks(periodicTick);
        cancelBucketAlarm();
        if (seedObserver != null) {
            seedObserver.stopWatching();
            seedObserver = null;
        }
        if (startupFailed) {
            super.onDestroy();
            return;
        }
        try { unregisterReceiver(systemReceiver); } catch (Exception ignored) {}
        stopAdvertising();
        stopScanning();
        if (dockUnlockActive || isDockUnlockRecorded()) {
            applyDockUnlock(false, false);
        }
        super.onDestroy();
    }

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }

    private void registerReceivers() {
        IntentFilter f = new IntentFilter();
        f.addAction(Intent.ACTION_BATTERY_CHANGED);
        f.addAction(Intent.ACTION_POWER_CONNECTED);
        f.addAction(Intent.ACTION_POWER_DISCONNECTED);
        f.addAction(Intent.ACTION_SCREEN_ON);
        f.addAction(Intent.ACTION_SCREEN_OFF);
        f.addAction(Intent.ACTION_USER_PRESENT);
        f.addAction(BluetoothAdapter.ACTION_STATE_CHANGED);
        f.addAction(ACTION_BUCKET_ALARM);
        registerReceiver(systemReceiver, f, Context.RECEIVER_NOT_EXPORTED);
    }

    /** Credential-encrypted app storage: unreadable until the user unlocks the phone after boot. */
    private File privateSecretFile() {
        return new File(getFilesDir(), "secret.hex");
    }

    /** Earlier builds kept the key in device-protected storage (readable before the first unlock). */
    private File legacyDeviceProtectedSecretFile() {
        Context dpCtx = createDeviceProtectedStorageContext();
        return new File(dpCtx.getFilesDir(), "secret.hex");
    }

    private static void restrictToOwner(File f) {
        f.setReadable(false, false);
        f.setReadable(true, true);
        f.setWritable(false, false);
        f.setWritable(true, true);
    }

    /** One-time upgrade: move a key left in device-protected storage into credential-encrypted storage. */
    private void migrateSecretFromDeviceProtectedStorage() {
        File legacy = legacyDeviceProtectedSecretFile();
        if (!legacy.exists()) return;
        File dest = privateSecretFile();
        try {
            if (!dest.exists()) {
                String content = new String(Files.readAllBytes(legacy.toPath()), StandardCharsets.UTF_8).trim();
                if (Protocol.hexToBytes(content) == null) {
                    Log.w(TAG, "Legacy device-protected secret is malformed; not migrated");
                } else {
                    try (FileOutputStream fos = new FileOutputStream(dest)) {
                        fos.write((content + "\n").getBytes(StandardCharsets.UTF_8));
                    }
                    restrictToOwner(dest);
                    Log.i(TAG, "Moved shared HMAC secret to credential-encrypted storage");
                }
            }
        } catch (Exception e) {
            Log.e(TAG, "Failed to migrate legacy secret", e);
            return;
        }
        if (dest.exists() && !legacy.delete()) {
            Log.w(TAG, "Could not delete legacy device-protected secret");
        }
    }

    /**
     * The staged seed is ingested as soon as it is written (instead of on the next 5 s tick) so the key
     * spends as little time as possible in external storage. The tick still ingests it as a fallback.
     */
    private void startSeedObserver() {
        File extDir = getExternalFilesDir(null);
        if (extDir == null || seedObserver != null) return;
        seedObserver = new FileObserver(extDir, FileObserver.CLOSE_WRITE | FileObserver.MOVED_TO) {
            @Override
            public void onEvent(int event, String path) {
                if (!SEED_FILE_NAME.equals(path)) return;
                handler.post(() -> {
                    if (startupFailed) return;
                    byte[] before = secretKey;
                    ingestSeedSecretIfPresent();
                    if (secretKey != null && secretKey != before) {
                        if ("missing_secret".equals(lastError) || "invalid_secret_length".equals(lastError)) lastError = "";
                        if (!advertisingActive) startAdvertising();
                        ensureScanning(true);
                        refreshAdvertisement(true);
                        writeStatusJson();
                        updateNotification();
                    }
                });
            }
        };
        seedObserver.startWatching();
    }

    /** Reads a small file, refusing anything larger than maxBytes (files here may be attacker-sized). */
    private static byte[] readBounded(File f, int maxBytes) throws IOException {
        if (f.length() > maxBytes) {
            throw new IOException(f.getName() + " larger than " + maxBytes + " bytes");
        }
        byte[] data = Files.readAllBytes(f.toPath());
        if (data.length > maxBytes) {
            throw new IOException(f.getName() + " larger than " + maxBytes + " bytes");
        }
        return data;
    }

    private void ingestSeedSecretIfPresent() {
        File extDir = getExternalFilesDir(null);
        if (extDir == null) return;
        File seed = new File(extDir, SEED_FILE_NAME);
        if (!seed.exists()) return;
        try {
            String content = new String(readBounded(seed, MAX_SEED_BYTES), StandardCharsets.UTF_8).trim();
            byte[] parsed = Protocol.hexToBytes(content);
            if (parsed != null) {
                writePrivateSecret(this, parsed);
                secretKey = parsed;
                Log.i(TAG, "Ingested shared HMAC secret into credential-encrypted storage");
            }
        } catch (Exception e) {
            Log.e(TAG, "Failed to ingest seed secret", e);
        } finally {
            // Always wipe temporary staged seed file (overwrite first, best effort, then delete)
            try (FileOutputStream fos = new FileOutputStream(seed)) {
                fos.write(new byte[64]);
                fos.getFD().sync();
            } catch (Exception ignored) {}
            if (!seed.delete()) {
                Log.w(TAG, "Could not delete seed file");
            }
        }
    }

    /**
     * Writes the shared key into credential-encrypted app storage (owner-only, replaced atomically). Used by
     * the adb seed file and by "Pair with desk".
     */
    static void writePrivateSecret(Context ctx, byte[] key) throws IOException {
        File dest = new File(ctx.getFilesDir(), "secret.hex");
        File tmp = new File(ctx.getFilesDir(), "secret.hex.tmp");
        byte[] text = (Protocol.bytesToHex(key) + "\n").getBytes(StandardCharsets.US_ASCII);
        try (FileOutputStream fos = new FileOutputStream(tmp)) {
            fos.write(text);
            fos.getFD().sync();
        } finally {
            Arrays.fill(text, (byte) 0);
        }
        restrictToOwner(tmp);
        if (!tmp.renameTo(dest)) {
            tmp.delete();
            throw new IOException("could not replace " + dest.getName());
        }
    }

    static boolean hasPairedSecret(Context ctx) {
        return new File(ctx.getFilesDir(), "secret.hex").exists();
    }

    /** Stores a key entered through "Pair with desk" and makes a running service load it right away. */
    static void installPairedSecret(Context ctx, byte[] key) throws IOException {
        writePrivateSecret(ctx, key);
        Log.i(TAG, "Installed shared HMAC secret from a pairing code");
        if (hasBluetoothPermissions(ctx)) {
            Intent i = new Intent(ctx, DeskBeaconService.class);
            i.setAction(ACTION_RELOAD_CONFIG);
            ctx.startForegroundService(i);
        }
    }

    private void loadSecret() {
        File f = privateSecretFile();
        if (!f.exists()) {
            lastError = "missing_secret";
            return;
        }
        try {
            String hex = new String(Files.readAllBytes(f.toPath()), StandardCharsets.UTF_8).trim();
            secretKey = Protocol.hexToBytes(hex);
            if (secretKey == null) {
                lastError = "invalid_secret_length";
            } else if ("missing_secret".equals(lastError)) {
                lastError = "";
            }
        } catch (Exception e) {
            lastError = "secret_read_err:" + e.getMessage();
        }
    }

    private void loadConfig() {
        File extDir = getExternalFilesDir(null);
        if (extDir == null) return;
        File cfg = new File(extDir, "config.json");
        if (!cfg.exists()) return;
        try {
            String txt = new String(readBounded(cfg, MAX_CONFIG_BYTES), StandardCharsets.UTF_8);
            JSONObject obj = new JSONObject(txt);
            // Every value is clamped: config.json sits in app-specific external storage (adb/MTP writable),
            // so it must not be able to keep the phone unlocked for arbitrarily long or loosen proximity.
            if (obj.has("enabled")) enabled = obj.getBoolean("enabled");
            if (obj.has("dockUnlockRssiDbm")) dockUnlockRssiDbm = clamp(obj.getInt("dockUnlockRssiDbm"), -100, -30);
            if (obj.has("peerStaleMs")) peerStaleMs = clampLong(obj.getLong("peerStaleMs"), 2_000L, 120_000L);
            if (obj.has("extendedTimeoutMs")) extendedTimeoutMs = clamp(obj.getInt("extendedTimeoutMs"),
                    MIN_EXTENDED_TIMEOUT_MS, DEFAULT_EXTENDED_TIMEOUT_MS);
            if (obj.has("normalTimeoutMs")) normalTimeoutMs = clamp(obj.getInt("normalTimeoutMs"),
                    0, MAX_NORMAL_TIMEOUT_MS);
            if (obj.has("trickleHysteresisMs")) trickleHysteresisMs = clampLong(obj.getLong("trickleHysteresisMs"), 0L, 1_800_000L);
            if (obj.has("keepScreenAwakeFallback")) keepScreenAwakeFallback = obj.getBoolean("keepScreenAwakeFallback");
            if (obj.has("forceLockOnUndock")) forceLockOnUndock = obj.getBoolean("forceLockOnUndock");
            if (obj.has("relockAfterDockedSleep")) relockAfterDockedSleep = obj.getBoolean("relockAfterDockedSleep");
            if (obj.has("macNodeName")) macNodeName = boundedName(obj.optString("macNodeName", macNodeName));
            if (obj.has("windowsNodeName")) windowsNodeName = boundedName(obj.optString("windowsNodeName", windowsNodeName));
            if (obj.has("advertiseOnlyNearDesk")) advertiseOnlyNearDesk = obj.getBoolean("advertiseOnlyNearDesk");
            if (obj.has("nearDeskWindowMs")) nearDeskWindowMs = clampLong(obj.getLong("nearDeskWindowMs"), 60_000L, 86_400_000L);
        } catch (Exception e) {
            Log.w(TAG, "Invalid config.json: " + e.getMessage());
        }
    }

    private static int clamp(int v, int lo, int hi) {
        return Math.max(lo, Math.min(hi, v));
    }

    private static long clampLong(long v, long lo, long hi) {
        return Math.max(lo, Math.min(hi, v));
    }

    private static String boundedName(String name) {
        return name.length() > MAX_NODE_NAME_CHARS ? name.substring(0, MAX_NODE_NAME_CHARS) : name;
    }

    private void saveConfigOverride(String key, boolean val) {
        File extDir = getExternalFilesDir(null);
        if (extDir == null) return;
        File cfg = new File(extDir, "config.json");
        try {
            // readBounded throws for an oversized file, so it is left alone rather than rewritten.
            JSONObject obj = cfg.exists()
                    ? new JSONObject(new String(readBounded(cfg, MAX_CONFIG_BYTES), StandardCharsets.UTF_8))
                    : new JSONObject();
            obj.put(key, val);
            try (FileOutputStream fos = new FileOutputStream(cfg)) {
                fos.write(obj.toString(2).getBytes(StandardCharsets.UTF_8));
            }
        } catch (Exception e) {
            Log.w(TAG, "Failed saving config.json", e);
        }
    }

    private void pollBatterySticky() {
        Intent bat = registerReceiver(null, new IntentFilter(Intent.ACTION_BATTERY_CHANGED));
        if (bat != null) updateBatteryFromIntent(bat);
    }

    private void updateBatteryFromIntent(Intent intent) {
        int plugged = intent.getIntExtra(BatteryManager.EXTRA_PLUGGED, 0);
        int level = intent.getIntExtra(BatteryManager.EXTRA_LEVEL, -1);
        int scale = intent.getIntExtra(BatteryManager.EXTRA_SCALE, 100);
        if (level >= 0 && scale > 0) {
            batteryLevel = (level * 100) / scale;
        }

        boolean newRawWireless = (plugged & BatteryManager.BATTERY_PLUGGED_WIRELESS) != 0;
        long now = SystemClock.elapsedRealtime();

        if (newRawWireless) {
            rawWirelessNow = true;
            wirelessDocked = true;
            trickleHoldUntilElapsedMs = 0L;
            if (sensorManager != null && sigMotionSensor != null) {
                sensorManager.cancelTriggerSensor(sigMotionListener, sigMotionSensor);
            }
        } else {
            boolean wasRaw = rawWirelessNow;
            rawWirelessNow = false;
            if (wasRaw && batteryLevel >= 98 && trickleHysteresisMs > 0) {
                // Full battery Qi trickle cutoff hysteresis — canceled immediately if phone moves
                trickleHoldUntilElapsedMs = now + trickleHysteresisMs;
                wirelessDocked = true;
                if (sensorManager != null && sigMotionSensor != null) {
                    sensorManager.requestTriggerSensor(sigMotionListener, sigMotionSensor);
                }
                Log.i(TAG, "Full-battery trickle hold armed (" + (trickleHysteresisMs / 1000) + "s)");
            } else if (wirelessDocked && trickleHoldUntilElapsedMs > 0 && now < trickleHoldUntilElapsedMs) {
                // Still holding stationary at 100%
            } else {
                trickleHoldUntilElapsedMs = 0L;
                wirelessDocked = false;
            }
        }

        evaluateState("battery");
    }

    private void updateScreenAndLockState() {
        if (powerManager != null) {
            screenOn = powerManager.isInteractive();
        }
        if (keyguardManager != null) {
            deviceUnlocked = !keyguardManager.isDeviceLocked();
        }
    }

    private int currentFlags() {
        int f = 0;
        if (wirelessDocked) f |= Protocol.FLAG_WIRELESS_DOCKED;
        if (deviceUnlocked) f |= Protocol.FLAG_DEVICE_UNLOCKED;
        if (screenOn) f |= Protocol.FLAG_SCREEN_ON;
        if (rawWirelessNow) f |= Protocol.FLAG_RAW_WIRELESS;
        if (sleepMode) f |= Protocol.FLAG_SLEEP_MODE;
        return f;
    }

    private AdvertiseData buildAdvertiseData(int flags, long epochSec) {
        byte[] payload = Protocol.buildPayload(secretKey, Protocol.NODE_PHONE, flags, epochSec);
        return new AdvertiseData.Builder()
                .setIncludeDeviceName(false)
                .setIncludeTxPowerLevel(false)
                .addServiceUuid(Protocol.SERVICE_UUID)
                .addManufacturerData(Protocol.COMPANY_ID, payload)
                .build();
    }

    /** False only in the opt-in advertiseOnlyNearDesk mode while no workstation was heard recently. */
    private boolean advertisingAllowed() {
        if (!advertiseOnlyNearDesk) return true;
        long now = SystemClock.elapsedRealtime();
        return heardWithin(peerMac, now) || heardWithin(peerWin, now);
    }

    private boolean heardWithin(PeerState peer, long nowElapsed) {
        return peer.lastSeenElapsedMs > 0 && (nowElapsed - peer.lastSeenElapsedMs) <= nearDeskWindowMs;
    }

    private void startAdvertising() {
        if (secretKey == null || btAdapter == null || !btAdapter.isEnabled()) return;
        if (advertisingStarting) return;
        if (!advertisingAllowed()) {
            if (advertisingActive || currentAdvSet != null) {
                stopAdvertising();
                Log.i(TAG, "No workstation heard recently -> advertising paused (advertiseOnlyNearDesk)");
            }
            return;
        }
        if (checkSelfPermission(android.Manifest.permission.BLUETOOTH_ADVERTISE)
                != PackageManager.PERMISSION_GRANTED) {
            lastError = "missing_bt_advertise_perm";
            return;
        }
        advertiser = btAdapter.getBluetoothLeAdvertiser();
        if (advertiser == null) {
            lastError = "no_ble_advertiser";
            return;
        }
        stopAdvertising();
        advertisingStarting = true;
        long epochSec = System.currentTimeMillis() / 1000L;
        int flags = currentFlags();
        lastFlagsSent = flags;
        lastBucketSent = Protocol.currentBucket(epochSec);

        AdvertisingSetParameters params = new AdvertisingSetParameters.Builder()
                .setLegacyMode(true)
                .setConnectable(false)
                .setScannable(false)
                .setInterval(400) // 250ms (units of 0.625ms)
                .setTxPowerLevel(AdvertisingSetParameters.TX_POWER_MEDIUM)
                .build();

        try {
            advertiser.startAdvertisingSet(params, buildAdvertiseData(flags, epochSec),
                    null, null, null, advSetCallback);
        } catch (Exception e) {
            advertisingStarting = false;
            lastError = "adv_exception:" + e.getMessage();
            Log.e(TAG, "startAdvertisingSet failed", e);
        }
    }

    private void refreshAdvertisement(boolean force) {
        if (secretKey == null || advertisingStarting) return;
        if (!advertisingAllowed()) {
            if (advertisingActive || currentAdvSet != null) {
                stopAdvertising();
                Log.i(TAG, "No workstation heard recently -> advertising paused (advertiseOnlyNearDesk)");
                writeStatusJson();
                updateNotification();
            }
            return;
        }
        if (!advertisingActive || currentAdvSet == null) {
            if (btAdapter != null && btAdapter.isEnabled()) startAdvertising();
            return;
        }
        long epochSec = System.currentTimeMillis() / 1000L;
        long bucket = Protocol.currentBucket(epochSec);
        int flags = currentFlags();
        if (!force && flags == lastFlagsSent && bucket == lastBucketSent) {
            return;
        }
        lastFlagsSent = flags;
        lastBucketSent = bucket;
        try {
            currentAdvSet.setAdvertisingData(buildAdvertiseData(flags, epochSec));
        } catch (Exception e) {
            Log.w(TAG, "setAdvertisingData failed, restarting", e);
            startAdvertising();
        }
    }

    private void stopAdvertising() {
        if (advertiser != null && currentAdvSet != null) {
            try {
                advertiser.stopAdvertisingSet(advSetCallback);
            } catch (Exception ignored) {}
        }
        currentAdvSet = null;
        advertisingActive = false;
    }

    private void ensureScanning(boolean forceRestart) {
        if (secretKey == null || btAdapter == null || !btAdapter.isEnabled()) return;
        if (checkSelfPermission(android.Manifest.permission.BLUETOOTH_SCAN)
                != PackageManager.PERMISSION_GRANTED) {
            lastError = "missing_bt_scan_perm";
            return;
        }
        int desiredMode = wirelessDocked
                ? ScanSettings.SCAN_MODE_BALANCED
                : ScanSettings.SCAN_MODE_LOW_POWER;
        if (!forceRestart && scanningActive && currentScanMode == desiredMode) return;

        scanner = btAdapter.getBluetoothLeScanner();
        if (scanner == null) return;
        stopScanning();

        ScanFilter filterUuid = new ScanFilter.Builder()
                .setServiceUuid(Protocol.SERVICE_UUID)
                .build();
        ScanFilter filterMfg = new ScanFilter.Builder()
                .setManufacturerData(Protocol.COMPANY_ID, new byte[0])
                .build();
        ScanSettings settings = new ScanSettings.Builder()
                .setScanMode(desiredMode)
                .setReportDelay(0)
                .build();
        try {
            scanner.startScan(java.util.Arrays.asList(filterUuid, filterMfg), settings, scanCallback);
            scanningActive = true;
            currentScanMode = desiredMode;
        } catch (Exception e) {
            scanningActive = false;
            lastError = "scan_exception:" + e.getMessage();
            Log.e(TAG, "startScan failed", e);
        }
    }

    private void stopScanning() {
        if (scanner != null && scanningActive) {
            try {
                scanner.stopScan(scanCallback);
            } catch (Exception ignored) {}
        }
        scanningActive = false;
        currentScanMode = -1;
    }

    private void handleScanResult(ScanResult result) {
        if (secretKey == null || result == null) return;
        ScanRecord rec = result.getScanRecord();
        if (rec == null) return;

        byte[] payload = rec.getManufacturerSpecificData(Protocol.COMPANY_ID);
        if (payload == null) {
            String devName = rec.getDeviceName();
            if (devName == null && result.getDevice() != null) {
                try { devName = result.getDevice().getName(); } catch (SecurityException ignored) {}
            }
            payload = Protocol.decodeLocalName(devName);
        }
        if (payload == null) return;

        long nowEpoch = System.currentTimeMillis() / 1000L;
        Protocol.DecodedPacket pkt = Protocol.verifyPayload(secretKey, payload, nowEpoch);
        if (pkt == null) return;

        long nowElapsed = SystemClock.elapsedRealtime();
        int rssi = result.getRssi();
        if (pkt.nodeId == Protocol.NODE_MAC) {
            peerMac.record(rssi, pkt.flags, nowElapsed);
        } else if (pkt.nodeId == Protocol.NODE_WINDOWS) {
            peerWin.record(rssi, pkt.flags, nowElapsed);
        } else {
            return;
        }

        evaluateState("ble_peer_" + Protocol.nodeName(pkt.nodeId));
    }

    private boolean hasWriteSecureSettings() {
        return checkSelfPermission(android.Manifest.permission.WRITE_SECURE_SETTINGS)
                == PackageManager.PERMISSION_GRANTED;
    }

    private boolean isAdminActive() {
        return dpm != null && dpm.isAdminActive(adminComponent);
    }

    private void evaluateState(String reason) {
        long nowElapsed = SystemClock.elapsedRealtime();

        // Check trickle hold expiry
        if (!rawWirelessNow && wirelessDocked && trickleHoldUntilElapsedMs > 0
                && nowElapsed >= trickleHoldUntilElapsedMs) {
            trickleHoldUntilElapsedMs = 0L;
            wirelessDocked = false;
        }

        ensureScanning(false);

        boolean macProx = peerMac.isProximal(nowElapsed, peerStaleMs, dockUnlockRssiDbm);
        boolean winProx = peerWin.isProximal(nowElapsed, peerStaleMs, dockUnlockRssiDbm);
        boolean anyLaptopProx = macProx || winProx;

        int peerCount = (macProx ? 1 : 0) + (winProx ? 1 : 0);
        if (peerCount != lastWidgetPeerCount) {
            lastWidgetPeerCount = peerCount;
            dpPrefs(this).edit().putInt(KEY_PROXIMAL_PEERS, peerCount).apply();
            SleepToggleWidgetProvider.updateAllWidgets(this);
        }

        boolean shouldKeepUnlocked = enabled && wirelessDocked && anyLaptopProx;

        if (shouldKeepUnlocked != dockUnlockActive) {
            applyDockUnlock(shouldKeepUnlocked, !shouldKeepUnlocked);
            updateNotification();
            writeStatusJson();
            Log.i(TAG, "DockUnlock -> " + shouldKeepUnlocked
                    + " (reason=" + reason + ", docked=" + wirelessDocked
                    + ", mac=" + macProx + ", win=" + winProx + ")");
        } else if (shouldKeepUnlocked) {
            // Re-assert if external actor reset lock_screen_lock_after_timeout
            ensureExtendedSettingApplied();
        } else if (isDockUnlockRecorded()) {
            // An earlier extend was recorded but never undone (for example it failed half-way): restore now.
            Log.i(TAG, "Recorded dock unlock no longer warranted (reason=" + reason + ") -> restoring lock settings");
            applyDockUnlock(false, true);
            writeStatusJson();
        }

        refreshAdvertisement(false);
    }

    private void ensureExtendedSettingApplied() {
        if (!hasWriteSecureSettings()) return;
        try {
            int cur = Settings.Secure.getInt(getContentResolver(), SETTING_LOCK_AFTER_TIMEOUT, -1);
            if (cur != extendedTimeoutMs) {
                Settings.Secure.putInt(getContentResolver(), SETTING_LOCK_AFTER_TIMEOUT, extendedTimeoutMs);
            }
            if (keepScreenAwakeFallback) {
                rememberOriginalStayOn();
                int stay = Settings.Global.getInt(getContentResolver(), Settings.Global.STAY_ON_WHILE_PLUGGED_IN, 0);
                if (stay != 4) {
                    Settings.Global.putInt(getContentResolver(), Settings.Global.STAY_ON_WHILE_PLUGGED_IN, 4);
                }
            }
        } catch (Exception e) {
            lastError = "settings_write_err:" + e.getMessage();
        }
    }

    /**
     * Keyguard arms its delayed lock at screen-off using the timeout in force at that moment. Remember
     * (persistently, so a restart still knows) when that happened during an extension with the phone
     * unlocked; waking the screen cancels the armed lock, so it clears the mark.
     */
    private void trackScreenOffWhileExtended(String action) {
        if (Intent.ACTION_SCREEN_OFF.equals(action)) {
            if (dockUnlockActive && deviceUnlocked) {
                dpPrefs(this).edit().putBoolean(KEY_EXT_SLEPT_UNLOCKED, true).commit();
            }
        } else {
            SharedPreferences p = dpPrefs(this);
            if (p.getBoolean(KEY_EXT_SLEPT_UNLOCKED, false)) {
                p.edit().putBoolean(KEY_EXT_SLEPT_UNLOCKED, false).apply();
            }
        }
    }

    /** True while an extend is recorded on disk, i.e. the user's own lock settings still have to be put back. */
    private boolean isDockUnlockRecorded() {
        return dpPrefs(this).getBoolean(KEY_EXT_ACTIVE, false);
    }

    /** A value only this app writes: never treat it as the user's own setting. */
    private boolean isOurExtendedValue(int timeoutMs) {
        return timeoutMs == extendedTimeoutMs || timeoutMs == DEFAULT_EXTENDED_TIMEOUT_MS
                || timeoutMs > MAX_NORMAL_TIMEOUT_MS;
    }

    /**
     * Records the user's own lock-after-timeout (and stay-awake value, if we are about to change it)
     * before the first extend. Written synchronously so a crash right after the settings write can
     * never lose the original.
     */
    private void rememberOriginalLockSettings() {
        SharedPreferences p = dpPrefs(this);
        if (p.getBoolean(KEY_EXT_ACTIVE, false)) return;  // already recorded by an earlier extend
        int cur = Settings.Secure.getInt(getContentResolver(), SETTING_LOCK_AFTER_TIMEOUT, -1);
        // A missing value, or one left behind by a build that did not record originals, is "unknown".
        int orig = (cur < 0 || isOurExtendedValue(cur)) ? -1 : cur;
        int origStay = keepScreenAwakeFallback
                ? Settings.Global.getInt(getContentResolver(), Settings.Global.STAY_ON_WHILE_PLUGGED_IN, 0)
                : -1;
        p.edit()
                .putInt(KEY_EXT_ORIG_TIMEOUT, orig)
                .putInt(KEY_EXT_ORIG_STAY_ON, origStay)
                .putBoolean(KEY_EXT_ACTIVE, true)
                .commit();
    }

    /** keepScreenAwakeFallback may be switched on while already extended: record STAY_ON before the first write. */
    private void rememberOriginalStayOn() {
        SharedPreferences p = dpPrefs(this);
        if (!p.getBoolean(KEY_EXT_ACTIVE, false) || p.getInt(KEY_EXT_ORIG_STAY_ON, -1) >= 0) return;
        int stay = Settings.Global.getInt(getContentResolver(), Settings.Global.STAY_ON_WHILE_PLUGGED_IN, 0);
        if (stay == 4) return;  // already ours; nothing trustworthy to record
        p.edit().putInt(KEY_EXT_ORIG_STAY_ON, stay).commit();
    }

    /** Puts back the values recorded before the extend (normalTimeoutMs only if the original is unknown). */
    private void restoreOriginalLockSettings() {
        SharedPreferences p = dpPrefs(this);
        int orig = p.getInt(KEY_EXT_ORIG_TIMEOUT, -1);
        int restore = orig >= 0 ? orig : normalTimeoutMs;
        Settings.Secure.putInt(getContentResolver(), SETTING_LOCK_AFTER_TIMEOUT, restore);
        int origStay = p.getInt(KEY_EXT_ORIG_STAY_ON, -1);
        if (origStay >= 0) {
            Settings.Global.putInt(getContentResolver(), Settings.Global.STAY_ON_WHILE_PLUGGED_IN, origStay);
        }
        p.edit()
                .remove(KEY_EXT_ORIG_TIMEOUT)
                .remove(KEY_EXT_ORIG_STAY_ON)
                .remove(KEY_EXT_SLEPT_UNLOCKED)
                .putBoolean(KEY_EXT_ACTIVE, false)
                .commit();
        Log.i(TAG, "Lock settings restored (lock_after_timeout=" + restore + "ms"
                + (origStay >= 0 ? ", stay_on=" + origStay : "") + ")");
    }

    /**
     * Runs once on service start. dockUnlockActive is in-memory only, so after a process kill, crash,
     * reinstall or reboot while extended the new process would otherwise never undo the 24 h timeout.
     * Restore first; evaluateState re-extends right away if the phone is still docked near a desk.
     */
    private void recoverLeftoverDockUnlock() {
        if (!hasWriteSecureSettings()) return;
        try {
            if (isDockUnlockRecorded()) {
                Log.i(TAG, "Dock unlock was still recorded at start-up -> restoring lock settings");
                applyDockUnlock(false, true);
                return;
            }
            int cur = Settings.Secure.getInt(getContentResolver(), SETTING_LOCK_AFTER_TIMEOUT, -1);
            if (cur >= 0 && isOurExtendedValue(cur)) {
                // Left by a build that did not record the original value; it is not the user's own.
                Settings.Secure.putInt(getContentResolver(), SETTING_LOCK_AFTER_TIMEOUT, normalTimeoutMs);
                Log.i(TAG, "Unrecorded extended lock timeout found at start-up -> reset to " + normalTimeoutMs + "ms");
            }
        } catch (Exception e) {
            lastError = "settings_restore_err:" + e.getMessage();
            Log.e(TAG, "recoverLeftoverDockUnlock failed", e);
        }
    }

    private void applyDockUnlock(boolean active, boolean lockIfScreenOff) {
        if (!hasWriteSecureSettings()) {
            lastError = "missing_write_secure_settings";
            dockUnlockActive = false;
            return;
        }
        try {
            if (active) {
                rememberOriginalLockSettings();
                Settings.Secure.putInt(getContentResolver(),
                        SETTING_LOCK_AFTER_TIMEOUT, extendedTimeoutMs);
                if (keepScreenAwakeFallback) {
                    Settings.Global.putInt(getContentResolver(),
                            Settings.Global.STAY_ON_WHILE_PLUGGED_IN, 4);
                }
                dockUnlockActive = true;
            } else {
                boolean sleptUnlocked = dpPrefs(this).getBoolean(KEY_EXT_SLEPT_UNLOCKED, false);
                restoreOriginalLockSettings();
                dockUnlockActive = false;
                boolean screenOff = powerManager != null && !powerManager.isInteractive();
                boolean stillUnlocked = keyguardManager != null && !keyguardManager.isDeviceLocked();
                // Do NOT call dpm.lockNow() in general: on Android 13-17 it sets
                // STRONG_AUTH_REQUIRED_AFTER_DPM_LOCK_NOW, killing Extend Unlock (TrustAgents)
                // and disabling Face Unlock / Fingerprint (forcing manual PIN entry) for the next unlock.
                // Restoring lock_screen_lock_after_timeout keeps both, and is enough whenever the screen
                // is on (keyguard reads the value at the next screen-off). It is NOT enough when the screen
                // went off during the extension: keyguard has already armed its delayed lock with the
                // extended value and the restored setting does not re-arm it, so the phone would wake
                // unlocked away from the desk. Only that case is locked by default (device admin needed).
                boolean armedLongLock = sleptUnlocked && screenOff && stillUnlocked;
                if (forceLockOnUndock && lockIfScreenOff && screenOff && isAdminActive()) {
                    Log.i(TAG, "Screen is off on undock/departure (forceLockOnUndock=true) -> dpm.lockNow()");
                    dpm.lockNow();
                    relockNeedsDeviceAdmin = false;
                } else if (armedLongLock && relockAfterDockedSleep) {
                    if (isAdminActive()) {
                        Log.i(TAG, "Extension ended after the screen went off unlocked -> dpm.lockNow()");
                        dpm.lockNow();
                        relockNeedsDeviceAdmin = false;
                    } else {
                        // Cannot cancel keyguard's armed delayed lock without device admin; surface it.
                        Log.w(TAG, "Extension ended after the screen went off unlocked; device admin inactive, "
                                + "so a wake before the extended timeout runs out finds the phone unlocked");
                        relockNeedsDeviceAdmin = true;
                        lastError = "relock_needs_device_admin";
                    }
                }
            }
        } catch (Exception e) {
            lastError = "apply_err:" + e.getMessage();
            Log.e(TAG, "applyDockUnlock failed", e);
        }
    }

    private void createNotificationChannel() {
        NotificationManager nm = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
        if (nm == null) return;
        NotificationChannel ch = new NotificationChannel(
                CHANNEL_ID, "DeskBeacon Status", NotificationManager.IMPORTANCE_MIN);
        ch.setShowBadge(false);
        ch.setSound(null, null);
        nm.createNotificationChannel(ch);
    }

    /** Shown when the service could not enter the foreground; tapping it opens the app to ask again. */
    private void postPermissionNeededNotification() {
        NotificationManager nm = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
        if (nm == null) return;
        NotificationChannel ch = new NotificationChannel(
                SETUP_CHANNEL_ID, "DeskBeacon Setup", NotificationManager.IMPORTANCE_DEFAULT);
        nm.createNotificationChannel(ch);
        Intent open = new Intent(this, MainActivity.class);
        PendingIntent pi = PendingIntent.getActivity(
                this, 2, open, PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
        Notification n = new Notification.Builder(this, SETUP_CHANNEL_ID)
                .setContentTitle("DeskBeacon is not running")
                .setContentText("Grant the Nearby devices permission, then open DeskBeacon again.")
                .setSmallIcon(android.R.drawable.stat_sys_data_bluetooth)
                .setContentIntent(pi)
                .setAutoCancel(true)
                .build();
        try {
            nm.notify(SETUP_NOTIF_ID, n);
        } catch (SecurityException ignored) {
            // POST_NOTIFICATIONS not granted either; the app explains it on next launch.
        }
    }

    private Notification buildNotification(String text) {
        Intent open = new Intent(this, MainActivity.class);
        PendingIntent pi = PendingIntent.getActivity(
                this, 0, open, PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);

        Intent sleepIntent = new Intent(this, DeskBeaconService.class);
        sleepIntent.setAction(ACTION_TOGGLE_SLEEP_MODE);
        PendingIntent sleepPi = PendingIntent.getForegroundService(
                this, 1, sleepIntent, PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);

        // "Wake Desk" from the lock screen first asks for the phone's credential.
        Notification.Action sleepAction = new Notification.Action.Builder(
                Icon.createWithResource(this, sleepMode ? R.drawable.ic_sleep_active : R.drawable.ic_sleep_moon),
                sleepMode ? "Wake Desk" : "Sleep Desk",
                sleepPi)
                .setAuthenticationRequired(sleepMode)
                .build();

        return new Notification.Builder(this, CHANNEL_ID)
                .setContentTitle(sleepMode ? "DeskBeacon · SLEEP MODE ON" : "DeskBeacon")
                .setContentText(text)
                .setSmallIcon(sleepMode ? R.drawable.ic_sleep_active : android.R.drawable.stat_sys_data_bluetooth)
                .setOngoing(true)
                .setContentIntent(pi)
                .addAction(sleepAction)
                .build();
    }

    private void updateNotification() {
        NotificationManager nm = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
        if (nm == null) return;
        long now = SystemClock.elapsedRealtime();
        StringBuilder sb = new StringBuilder();
        if (sleepMode) {
            sb.append("Screens off & muted · Tap Wake Desk to resume");
        } else if (!enabled) {
            sb.append("Paused");
        } else if (dockUnlockActive) {
            sb.append("Docked · Stay Unlocked");
        } else if (wirelessDocked) {
            sb.append("Docked · Waiting for laptop BLE");
        } else if (!advertisingAllowed()) {
            sb.append("Beacon Idle · No desk nearby");
        } else {
            sb.append("Beacon Active");
        }
        if (peerMac.isProximal(now, peerStaleMs, dockUnlockRssiDbm)) {
            sb.append(String.format(Locale.US, " · %s %.0f dBm", macNodeName, peerMac.emaRssi));
        }
        if (peerWin.isProximal(now, peerStaleMs, dockUnlockRssiDbm)) {
            sb.append(String.format(Locale.US, " · %s %.0f dBm", windowsNodeName, peerWin.emaRssi));
        }
        nm.notify(NOTIF_ID, buildNotification(sb.toString()));
    }

    /** versionName from AndroidManifest.xml (kept equal to the repository's VERSION file), or "unknown". */
    static String appVersionName(Context ctx) {
        try {
            String name = ctx.getPackageManager()
                    .getPackageInfo(ctx.getPackageName(), PackageManager.PackageInfoFlags.of(0)).versionName;
            return name != null ? name : "unknown";
        } catch (PackageManager.NameNotFoundException e) {
            return "unknown";
        }
    }

    private void writeStatusJson() {
        File extDir = getExternalFilesDir(null);
        if (extDir == null) return;
        long nowElapsed = SystemClock.elapsedRealtime();
        try {
            JSONObject obj = new JSONObject();
            obj.put("timestamp_ms", System.currentTimeMillis());
            obj.put("version", appVersionName(this));
            obj.put("protocol_version", (int) Protocol.VERSION);
            obj.put("enabled", enabled);
            obj.put("sleep_mode", sleepMode);
            obj.put("sleep_mode_changed_ms", sleepModeChangedMs);
            obj.put("secret_loaded", secretKey != null);
            obj.put("advertising", advertisingActive);
            obj.put("advertise_only_near_desk", advertiseOnlyNearDesk);
            obj.put("near_desk_window_ms", nearDeskWindowMs);
            obj.put("advertising_paused_no_desk", !advertisingAllowed());
            obj.put("scanning", scanningActive);
            obj.put("bucket_alarms_exact", bucketAlarmsExact);
            obj.put("has_write_secure_settings", hasWriteSecureSettings());
            obj.put("device_admin_active", isAdminActive());
            obj.put("battery_level", batteryLevel);
            obj.put("raw_wireless_now", rawWirelessNow);
            obj.put("wireless_docked", wirelessDocked);
            obj.put("trickle_hold_active", trickleHoldUntilElapsedMs > nowElapsed);
            obj.put("device_unlocked", deviceUnlocked);
            obj.put("screen_on", screenOn);
            obj.put("dock_unlock_active", dockUnlockActive);
            obj.put("dock_unlock_rssi_threshold", dockUnlockRssiDbm);
            obj.put("extended_timeout_ms", extendedTimeoutMs);
            obj.put("normal_timeout_ms", normalTimeoutMs);
            obj.put("keep_screen_awake_fallback", keepScreenAwakeFallback);
            obj.put("force_lock_on_undock", forceLockOnUndock);
            obj.put("relock_after_docked_sleep", relockAfterDockedSleep);
            obj.put("relock_needs_device_admin", relockNeedsDeviceAdmin && !isAdminActive());
            obj.put("current_lock_after_timeout_ms",
                    Settings.Secure.getInt(getContentResolver(), "lock_screen_lock_after_timeout", -1));
            obj.put("last_error", lastError);

            JSONObject macObj = new JSONObject();
            macObj.put("name", macNodeName);
            macObj.put("proximal", peerMac.isProximal(nowElapsed, peerStaleMs, dockUnlockRssiDbm));
            macObj.put("last_rssi", peerMac.lastRssi);
            macObj.put("ema_rssi", Math.round(peerMac.emaRssi * 10.0) / 10.0);
            macObj.put("age_ms", peerMac.lastSeenElapsedMs > 0 ? (nowElapsed - peerMac.lastSeenElapsedMs) : -1);
            macObj.put("sleep_mode_flag", (peerMac.flags & Protocol.FLAG_SLEEP_MODE) != 0);
            macObj.put("packets", peerMac.verifiedPackets);
            obj.put("mac", macObj);

            JSONObject winObj = new JSONObject();
            winObj.put("name", windowsNodeName);
            winObj.put("proximal", peerWin.isProximal(nowElapsed, peerStaleMs, dockUnlockRssiDbm));
            winObj.put("last_rssi", peerWin.lastRssi);
            winObj.put("ema_rssi", Math.round(peerWin.emaRssi * 10.0) / 10.0);
            winObj.put("age_ms", peerWin.lastSeenElapsedMs > 0 ? (nowElapsed - peerWin.lastSeenElapsedMs) : -1);
            winObj.put("sleep_mode_flag", (peerWin.flags & Protocol.FLAG_SLEEP_MODE) != 0);
            winObj.put("packets", peerWin.verifiedPackets);
            obj.put("windows", winObj);

            File f = new File(extDir, "status.json");
            try (FileOutputStream fos = new FileOutputStream(f)) {
                fos.write(obj.toString(2).getBytes(StandardCharsets.UTF_8));
            }
            sendBroadcast(new Intent(ACTION_STATUS_UPDATED).setPackage(getPackageName()));
        } catch (Exception e) {
            Log.w(TAG, "writeStatusJson error", e);
        }
    }
}
