package us.thisness.deskbeacon;

import android.app.NotificationManager;
import android.bluetooth.BluetoothAdapter;
import android.bluetooth.BluetoothDevice;
import android.bluetooth.BluetoothProfile;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.graphics.PixelFormat;
import android.media.AudioManager;
import android.net.nsd.NsdManager;
import android.net.nsd.NsdServiceInfo;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import android.provider.Settings;
import android.util.Log;
import android.view.Gravity;
import android.view.KeyEvent;
import android.view.View;
import android.view.WindowManager;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.lang.reflect.Method;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.NetworkInterface;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Sovereign Tailscale-only HTTP bridge embedded inside DeskBeaconService (default port 1822).
 *
 * Replaces external automation apps (e.g., Tasker HTTP Request Event server) with a zero-dependency,
 * constant-time Bearer-authenticated pure-Java daemon bound strictly to the Tailscale CGNAT IPv4
 * address (100.64.0.0/10) by default (leaving port 1821 free for Termux mobile mesh status probes).
 *
 * Supported endpoints:
 *   GET  /ping
 *   GET  /status
 *   GET  /clipboard/get  (alias: /clipboard)
 *   POST /clipboard/set  {"text": "..."}
 *   GET  /bt/devices
 *   POST /airpods/connect | /bt/connect       {"mac": "...", "name": "..."}
 *   POST /airpods/disconnect | /bt/disconnect {"mac": "...", "name": "..."}
 *   POST /sleep/toggle
 *   POST /sleep/set      {"active": true|false}
 *   POST /system/media   {"action": "play_pause|next|prev"}
 *   POST /system/brightness {"value": 0..255}
 *   POST /system/dnd     {"mode": "off|priority|alarms|none"}
 *   GET  /adb/status
 *   POST /adb/enable     {"restart": false}
 */
public final class DeskBridgeServer {
    private static final String TAG = "DeskBridge";
    private static final String VERSION = "1.4.0";
    private static final String ADB_WIFI_ENABLED_KEY = "adb_wifi_enabled";
    private static final String ADB_TLS_SERVICE_TYPE = "_adb-tls-connect._tcp.";
    private static final int MAX_BODY_BYTES = 65_536;
    private static final int SOCKET_TIMEOUT_MS = 5_000;

    public interface ServiceCallbacks {
        JSONObject buildBridgeStatus();
        void setSleepModeFromBridge(boolean active, String reason);
        void toggleSleepModeFromBridge(String reason);
        boolean isSleepModeActive();
        boolean hasWriteSecureSettings();
        String getConfiguredAirpodsMac();
        String getConfiguredAirpodsName();
    }

    private final Context ctx;
    private final Handler mainHandler = new Handler(Looper.getMainLooper());
    private final ServiceCallbacks callbacks;
    private final BluetoothAdapter btAdapter;

    private volatile byte[] authTokenBytes = null;
    private volatile int port = 1822;
    private volatile boolean bindLanFallback = false;
    private volatile String boundIp = "";
    private volatile String lastError = "";
    private volatile boolean running = false;
    private volatile int cachedAdbTlsPort = -1;

    private ServerSocket serverSocket;
    private Thread acceptThread;
    private ExecutorService workerPool;
    private final ExecutorService lifecycleExec = Executors.newSingleThreadExecutor();

    private volatile BluetoothProfile a2dpProxy;
    private volatile BluetoothProfile headsetProxy;
    private final BluetoothProfile.ServiceListener profileListener = new BluetoothProfile.ServiceListener() {
        @Override
        public void onServiceConnected(int profile, BluetoothProfile proxy) {
            if (profile == BluetoothProfile.A2DP) a2dpProxy = proxy;
            else if (profile == BluetoothProfile.HEADSET) headsetProxy = proxy;
        }

        @Override
        public void onServiceDisconnected(int profile) {
            if (profile == BluetoothProfile.A2DP) a2dpProxy = null;
            else if (profile == BluetoothProfile.HEADSET) headsetProxy = null;
        }
    };

    private ClipboardManager clipboardManager;
    private final AtomicReference<String> cachedClipboard = new AtomicReference<>("");
    private volatile long cachedClipboardMs = 0L;
    private final ClipboardManager.OnPrimaryClipChangedListener clipListener = () -> {
        try {
            String txt = readClipDirect();
            if (txt != null && !txt.isEmpty()) {
                cachedClipboard.set(txt);
                cachedClipboardMs = System.currentTimeMillis();
            }
        } catch (Exception ignored) {}
    };

    public DeskBridgeServer(Context ctx, BluetoothAdapter btAdapter, ServiceCallbacks callbacks) {
        this.ctx = ctx.getApplicationContext();
        this.btAdapter = btAdapter;
        this.callbacks = callbacks;
        initSystemHooks();
    }

    private void initSystemHooks() {
        mainHandler.post(() -> {
            try {
                clipboardManager = (ClipboardManager) ctx.getSystemService(Context.CLIPBOARD_SERVICE);
                if (clipboardManager != null) {
                    clipboardManager.addPrimaryClipChangedListener(clipListener);
                }
            } catch (Exception e) {
                Log.w(TAG, "ClipboardManager init warning: " + e.getMessage());
            }
            if (btAdapter != null) {
                try {
                    btAdapter.getProfileProxy(ctx, profileListener, BluetoothProfile.A2DP);
                    btAdapter.getProfileProxy(ctx, profileListener, BluetoothProfile.HEADSET);
                } catch (Exception e) {
                    Log.w(TAG, "Bluetooth profile proxy init warning: " + e.getMessage());
                }
            }
        });
    }

    public void configure(String token, int port, boolean bindLanFallback) {
        this.authTokenBytes = (token != null && !token.trim().isEmpty())
                ? token.trim().getBytes(StandardCharsets.UTF_8)
                : null;
        this.port = (port >= 1024 && port <= 65535) ? port : 1822;
        this.bindLanFallback = bindLanFallback;
    }

    public boolean isRunning() {
        return running && serverSocket != null && !serverSocket.isClosed();
    }

    public boolean isTokenLoaded() {
        return authTokenBytes != null && authTokenBytes.length >= 16;
    }

    public String getBoundIp() {
        return boundIp;
    }

    public int getPort() {
        return port;
    }

    public String getLastError() {
        return lastError;
    }

    public boolean hasOverlayPermission() {
        try {
            return Settings.canDrawOverlays(ctx);
        } catch (Exception e) {
            return false;
        }
    }

    public void ensureRunningAsync(boolean enabled) {
        if (!lifecycleExec.isShutdown()) {
            lifecycleExec.execute(() -> ensureRunning(enabled));
        }
    }

    /**
     * Ensures the HTTP listener is bound to the current Tailscale IPv4 address (100.64.0.0/10).
     * Fail-closed: never starts without a provisioned bearer token (>= 16 chars).
     * Safe to invoke periodically (every 5s) to pick up late Tailscale interface bring-up.
     */
    public synchronized void ensureRunning(boolean enabled) {
        if (!enabled) {
            stop();
            lastError = "disabled";
            return;
        }
        if (!isTokenLoaded()) {
            stop();
            lastError = "missing_bridge_token";
            return;
        }

        InetAddress targetAddr = findBindAddress();
        if (targetAddr == null) {
            stop();
            lastError = "waiting_for_tailscale_ip";
            return;
        }
        String targetIp = targetAddr.getHostAddress();
        if (isRunning() && targetIp != null && targetIp.equals(boundIp)
                && serverSocket.getLocalPort() == port) {
            lastError = "";
            return;
        }

        stop();
        try {
            ServerSocket ss = new ServerSocket(port, 16, targetAddr);
            ss.setReuseAddress(true);
            serverSocket = ss;
            boundIp = targetIp != null ? targetIp : "";
            running = true;
            lastError = "";
            workerPool = Executors.newFixedThreadPool(4);
            acceptThread = new Thread(this::acceptLoop, "DeskBridgeAccept");
            acceptThread.setDaemon(true);
            acceptThread.start();
            Log.i(TAG, "DeskBridge HTTP listening on http://" + boundIp + ":" + port);
        } catch (Exception e) {
            running = false;
            boundIp = "";
            lastError = "bind_failed:" + e.getMessage();
            Log.w(TAG, "Bind failed on " + targetIp + ":" + port + ": " + e.getMessage());
        }
    }

    public synchronized void stop() {
        running = false;
        boundIp = "";
        if (serverSocket != null) {
            try { serverSocket.close(); } catch (Exception ignored) {}
            serverSocket = null;
        }
        if (workerPool != null) {
            workerPool.shutdownNow();
            workerPool = null;
        }
        acceptThread = null;
    }

    public void destroy() {
        lifecycleExec.shutdownNow();
        stop();
        mainHandler.post(() -> {
            if (clipboardManager != null) {
                try { clipboardManager.removePrimaryClipChangedListener(clipListener); } catch (Exception ignored) {}
            }
            if (btAdapter != null) {
                try {
                    if (a2dpProxy != null) btAdapter.closeProfileProxy(BluetoothProfile.A2DP, a2dpProxy);
                    if (headsetProxy != null) btAdapter.closeProfileProxy(BluetoothProfile.HEADSET, headsetProxy);
                } catch (Exception ignored) {}
            }
        });
    }

    private InetAddress findBindAddress() {
        InetAddress lanCandidate = null;
        try {
            Enumeration<NetworkInterface> ifaces = NetworkInterface.getNetworkInterfaces();
            if (ifaces == null) return null;
            while (ifaces.hasMoreElements()) {
                NetworkInterface nif = ifaces.nextElement();
                if (!nif.isUp() || nif.isLoopback()) continue;
                Enumeration<InetAddress> addrs = nif.getInetAddresses();
                while (addrs.hasMoreElements()) {
                    InetAddress addr = addrs.nextElement();
                    if (!(addr instanceof Inet4Address)) continue;
                    byte[] b = addr.getAddress();
                    int b0 = b[0] & 0xFF;
                    int b1 = b[1] & 0xFF;
                    // RFC 6598 Tailscale CGNAT 100.64.0.0/10
                    if (b0 == 100 && (b1 & 0xC0) == 64) {
                        return addr;
                    }
                    if (bindLanFallback && lanCandidate == null && addr.isSiteLocalAddress()) {
                        lanCandidate = addr;
                    }
                }
            }
        } catch (Exception e) {
            Log.w(TAG, "Interface scan error: " + e.getMessage());
        }
        return lanCandidate;
    }

    private void acceptLoop() {
        while (running) {
            try {
                ServerSocket ss = serverSocket;
                if (ss == null || ss.isClosed()) break;
                Socket sock = ss.accept();
                ExecutorService pool = workerPool;
                if (pool != null && !pool.isShutdown()) {
                    pool.execute(() -> handleClient(sock));
                } else {
                    sock.close();
                }
            } catch (IOException e) {
                if (running) {
                    Log.w(TAG, "Accept error: " + e.getMessage());
                }
            }
        }
    }

    private void handleClient(Socket sock) {
        try {
            sock.setSoTimeout(SOCKET_TIMEOUT_MS);
            InputStream in = new BufferedInputStream(sock.getInputStream());
            OutputStream out = sock.getOutputStream();

            String requestLine = readLine(in);
            if (requestLine == null || requestLine.isEmpty()) return;
            String[] parts = requestLine.split(" ");
            if (parts.length < 2) {
                writeJson(out, 400, errorJson("bad_request"));
                return;
            }
            String method = parts[0].trim().toUpperCase(Locale.US);
            String rawTarget = parts[1].trim();
            int qIdx = rawTarget.indexOf('?');
            String path = qIdx >= 0 ? rawTarget.substring(0, qIdx) : rawTarget;

            Map<String, String> headers = new HashMap<>();
            int contentLength = 0;
            String line;
            int headerCount = 0;
            while ((line = readLine(in)) != null && !line.isEmpty()) {
                if (++headerCount > 64) {
                    writeJson(out, 431, errorJson("too_many_headers"));
                    return;
                }
                int colon = line.indexOf(':');
                if (colon > 0) {
                    String k = line.substring(0, colon).trim().toLowerCase(Locale.US);
                    String v = line.substring(colon + 1).trim();
                    headers.put(k, v);
                    if ("content-length".equals(k)) {
                        try { contentLength = Integer.parseInt(v); } catch (NumberFormatException ignored) {}
                    }
                }
            }

            if (contentLength < 0 || contentLength > MAX_BODY_BYTES) {
                writeJson(out, 413, errorJson("payload_too_large"));
                return;
            }

            // Constant-time authentication check (Authorization: Bearer <tok> OR X-Token: <tok>)
            if (!isAuthorized(headers)) {
                writeJson(out, 401, errorJson("unauthorized"));
                return;
            }

            String bodyStr = "";
            if (contentLength > 0) {
                byte[] buf = new byte[contentLength];
                int read = 0;
                while (read < contentLength) {
                    int n = in.read(buf, read, contentLength - read);
                    if (n < 0) break;
                    read += n;
                }
                bodyStr = new String(buf, 0, read, StandardCharsets.UTF_8);
            }

            JSONObject bodyJson = new JSONObject();
            if (!bodyStr.trim().isEmpty() && bodyStr.trim().startsWith("{")) {
                try {
                    bodyJson = new JSONObject(bodyStr);
                } catch (Exception e) {
                    writeJson(out, 400, errorJson("invalid_json"));
                    return;
                }
            }

            dispatch(method, path, bodyJson, bodyStr, out);
        } catch (Exception e) {
            Log.w(TAG, "Client handler error: " + e.getMessage());
        } finally {
            try { sock.close(); } catch (Exception ignored) {}
        }
    }

    private boolean isAuthorized(Map<String, String> headers) {
        byte[] expected = authTokenBytes;
        if (expected == null || expected.length < 16) return false;
        String presented = null;
        String auth = headers.get("authorization");
        if (auth != null && auth.regionMatches(true, 0, "Bearer ", 0, 7)) {
            presented = auth.substring(7).trim();
        }
        if ((presented == null || presented.isEmpty()) && headers.containsKey("x-token")) {
            presented = headers.get("x-token");
        }
        if (presented == null || presented.isEmpty()) return false;
        return MessageDigest.isEqual(expected, presented.getBytes(StandardCharsets.UTF_8));
    }

    private void dispatch(String method, String path, JSONObject body, String rawBody, OutputStream out) throws Exception {
        if ("GET".equals(method) && ("/ping".equals(path) || "/health".equals(path))) {
            JSONObject resp = new JSONObject();
            resp.put("ok", true);
            resp.put("app", "DeskBeacon");
            resp.put("version", VERSION);
            resp.put("bind_ip", boundIp);
            resp.put("port", port);
            resp.put("overlay_granted", hasOverlayPermission());
            resp.put("bluetooth_granted", btAdapter != null);
            resp.put("sleep_mode", callbacks.isSleepModeActive());
            writeJson(out, 200, resp);
            return;
        }

        if ("GET".equals(method) && "/status".equals(path)) {
            JSONObject resp = callbacks.buildBridgeStatus();
            resp.put("ok", true);
            resp.put("app", "DeskBeacon");
            resp.put("version", VERSION);
            resp.put("bind_ip", boundIp);
            resp.put("lan_ip", findSiteLocalIpv4());
            resp.put("port", port);
            resp.put("overlay_granted", hasOverlayPermission());
            resp.put("a2dp_proxy_ready", a2dpProxy != null);
            resp.put("hfp_proxy_ready", headsetProxy != null);
            resp.put("adb_wifi_enabled", isAdbWifiEnabled());
            resp.put("adb_tls_port", getQuickAdbTlsPort());
            writeJson(out, 200, resp);
            return;
        }

        if ("GET".equals(method) && "/adb/status".equals(path)) {
            writeJson(out, 200, handleAdbStatus());
            return;
        }

        if ("POST".equals(method) && "/adb/enable".equals(path)) {
            boolean restart = body.optBoolean("restart", false);
            JSONObject resp = handleAdbEnable(restart);
            writeJson(out, resp.optBoolean("ok") ? 200 : 400, resp);
            return;
        }

        if ("GET".equals(method) && ("/clipboard/get".equals(path) || "/clipboard".equals(path))) {
            JSONObject resp = handleClipboardGet();
            writeJson(out, 200, resp);
            return;
        }

        if ("POST".equals(method) && ("/clipboard/set".equals(path) || "/clipboard".equals(path))) {
            String text = body.has("text") ? body.optString("text", "")
                    : (body.has("clipboard") ? body.optString("clipboard", "") : rawBody);
            JSONObject resp = handleClipboardSet(text);
            writeJson(out, resp.optBoolean("ok") ? 200 : 500, resp);
            return;
        }

        if ("GET".equals(method) && "/bt/devices".equals(path)) {
            writeJson(out, 200, handleBtDevices());
            return;
        }

        if ("POST".equals(method) && ("/airpods/connect".equals(path) || "/bt/connect".equals(path))) {
            String mac = body.optString("mac", "").trim();
            String name = body.optString("name", "").trim();
            JSONObject resp = handleBtConnect(true, mac, name, "/airpods/connect".equals(path));
            writeJson(out, resp.optBoolean("ok") ? 200 : 400, resp);
            return;
        }

        if ("POST".equals(method) && ("/airpods/disconnect".equals(path) || "/bt/disconnect".equals(path))) {
            String mac = body.optString("mac", "").trim();
            String name = body.optString("name", "").trim();
            JSONObject resp = handleBtConnect(false, mac, name, "/airpods/disconnect".equals(path));
            writeJson(out, resp.optBoolean("ok") ? 200 : 400, resp);
            return;
        }

        if ("POST".equals(method) && "/sleep/toggle".equals(path)) {
            callbacks.toggleSleepModeFromBridge("bridge_api");
            JSONObject resp = new JSONObject();
            resp.put("ok", true);
            resp.put("sleep_mode", !callbacks.isSleepModeActive());
            writeJson(out, 200, resp);
            return;
        }

        if ("POST".equals(method) && "/sleep/set".equals(path)) {
            boolean active = body.optBoolean("active", false);
            callbacks.setSleepModeFromBridge(active, "bridge_api");
            JSONObject resp = new JSONObject();
            resp.put("ok", true);
            resp.put("sleep_mode", active);
            writeJson(out, 200, resp);
            return;
        }

        if ("POST".equals(method) && "/system/media".equals(path)) {
            String act = body.optString("action", "play_pause").toLowerCase(Locale.US);
            JSONObject resp = handleMediaKey(act);
            writeJson(out, resp.optBoolean("ok") ? 200 : 400, resp);
            return;
        }

        if ("POST".equals(method) && "/system/brightness".equals(path)) {
            int val = body.optInt("value", -1);
            JSONObject resp = handleBrightness(val);
            writeJson(out, resp.optBoolean("ok") ? 200 : 400, resp);
            return;
        }

        if ("POST".equals(method) && "/system/dnd".equals(path)) {
            String mode = body.optString("mode", "off").toLowerCase(Locale.US);
            JSONObject resp = handleDnd(mode);
            writeJson(out, resp.optBoolean("ok") ? 200 : 400, resp);
            return;
        }

        writeJson(out, 404, errorJson("not_found:" + path));
    }

    // -------------------------------------------------------------------------
    // Clipboard (Android 10-17 background-safe: direct -> 1x1 overlay focus -> cache)
    // -------------------------------------------------------------------------

    private String readClipDirect() {
        ClipboardManager cm = clipboardManager;
        if (cm == null) {
            cm = (ClipboardManager) ctx.getSystemService(Context.CLIPBOARD_SERVICE);
        }
        if (cm == null || !cm.hasPrimaryClip()) return null;
        ClipData clip = cm.getPrimaryClip();
        if (clip == null || clip.getItemCount() == 0) return null;
        CharSequence cs = clip.getItemAt(0).coerceToText(ctx);
        return cs != null ? cs.toString() : null;
    }

    private JSONObject handleClipboardGet() throws Exception {
        JSONObject resp = new JSONObject();

        // 1. Try direct read on main looper first (works when foreground or already permitted)
        AtomicReference<String> directRef = new AtomicReference<>(null);
        CountDownLatch directLatch = new CountDownLatch(1);
        mainHandler.post(() -> {
            try {
                directRef.set(readClipDirect());
            } catch (Exception ignored) {
            } finally {
                directLatch.countDown();
            }
        });
        directLatch.await(1200, TimeUnit.MILLISECONDS);
        String direct = directRef.get();
        if (direct != null && !direct.isEmpty()) {
            cachedClipboard.set(direct);
            cachedClipboardMs = System.currentTimeMillis();
            resp.put("ok", true);
            resp.put("text", direct);
            resp.put("clipboard", direct);
            resp.put("method", "direct");
            return resp;
        }

        // 2. Invisible 1x1 TYPE_APPLICATION_OVERLAY focus pulse (zero visual flicker)
        if (hasOverlayPermission()) {
            String overlayText = readClipViaOverlayPulse();
            if (overlayText != null && !overlayText.isEmpty()) {
                cachedClipboard.set(overlayText);
                cachedClipboardMs = System.currentTimeMillis();
                resp.put("ok", true);
                resp.put("text", overlayText);
                resp.put("clipboard", overlayText);
                resp.put("method", "overlay");
                return resp;
            }
        }

        // 3. Cached fallback (when screen is completely asleep and Android blocks window focus)
        String cached = cachedClipboard.get();
        resp.put("ok", true);
        resp.put("text", cached != null ? cached : "");
        resp.put("clipboard", cached != null ? cached : "");
        resp.put("method", (cached != null && !cached.isEmpty()) ? "cached" : "empty");
        resp.put("overlay_granted", hasOverlayPermission());
        if (cachedClipboardMs > 0) {
            resp.put("cached_age_ms", System.currentTimeMillis() - cachedClipboardMs);
        }
        return resp;
    }

    private String readClipViaOverlayPulse() {
        AtomicReference<String> result = new AtomicReference<>(null);
        CountDownLatch latch = new CountDownLatch(1);

        mainHandler.post(() -> {
            WindowManager wm = (WindowManager) ctx.getSystemService(Context.WINDOW_SERVICE);
            if (wm == null) {
                latch.countDown();
                return;
            }
            AtomicBoolean done = new AtomicBoolean(false);
            View[] holder = new View[1];

            Runnable finish = () -> {
                if (done.compareAndSet(false, true)) {
                    try {
                        String txt = readClipDirect();
                        if (txt != null) result.set(txt);
                    } catch (Exception ignored) {}
                    try {
                        if (holder[0] != null) wm.removeViewImmediate(holder[0]);
                    } catch (Exception ignored) {}
                    latch.countDown();
                }
            };

            View v = new View(ctx) {
                @Override
                public void onWindowFocusChanged(boolean hasWindowFocus) {
                    super.onWindowFocusChanged(hasWindowFocus);
                    if (hasWindowFocus) {
                        mainHandler.post(finish);
                    }
                }
            };
            v.setAlpha(0f);
            v.setFocusable(true);
            v.setFocusableInTouchMode(true);
            holder[0] = v;

            WindowManager.LayoutParams lp = new WindowManager.LayoutParams(
                    1, 1,
                    WindowManager.LayoutParams.TYPE_APPLICATION_OVERLAY,
                    WindowManager.LayoutParams.FLAG_NOT_TOUCH_MODAL
                            | WindowManager.LayoutParams.FLAG_LAYOUT_IN_SCREEN,
                    PixelFormat.TRANSLUCENT);
            lp.gravity = Gravity.TOP | Gravity.START;
            lp.x = 0;
            lp.y = 0;

            try {
                wm.addView(v, lp);
                v.requestFocus();
                // Safety timeout: guarantee view is always torn down even if screen is locked/off
                mainHandler.postDelayed(finish, 260);
            } catch (Exception e) {
                Log.w(TAG, "Overlay clipboard pulse failed: " + e.getMessage());
                finish.run();
            }
        });

        try {
            latch.await(600, TimeUnit.MILLISECONDS);
        } catch (InterruptedException ignored) {}
        return result.get();
    }

    private JSONObject handleClipboardSet(String text) throws Exception {
        JSONObject resp = new JSONObject();
        AtomicReference<String> errRef = new AtomicReference<>(null);
        CountDownLatch latch = new CountDownLatch(1);
        mainHandler.post(() -> {
            try {
                ClipboardManager cm = clipboardManager != null
                        ? clipboardManager
                        : (ClipboardManager) ctx.getSystemService(Context.CLIPBOARD_SERVICE);
                if (cm == null) {
                    errRef.set("clipboard_service_unavailable");
                } else {
                    cm.setPrimaryClip(ClipData.newPlainText("DeskBeacon", text));
                    cachedClipboard.set(text);
                    cachedClipboardMs = System.currentTimeMillis();
                }
            } catch (Exception e) {
                errRef.set(e.getMessage());
            } finally {
                latch.countDown();
            }
        });
        latch.await(1500, TimeUnit.MILLISECONDS);
        String err = errRef.get();
        if (err != null) {
            resp.put("ok", false);
            resp.put("error", err);
        } else {
            resp.put("ok", true);
            resp.put("length", text.length());
        }
        return resp;
    }

    // -------------------------------------------------------------------------
    // Bluetooth / AirPods A2DP + HFP Native Control
    // -------------------------------------------------------------------------

    private JSONObject handleBtDevices() throws Exception {
        JSONObject resp = new JSONObject();
        JSONArray arr = new JSONArray();
        if (btAdapter == null) {
            resp.put("ok", false);
            resp.put("error", "bluetooth_adapter_unavailable");
            return resp;
        }
        List<BluetoothDevice> a2dpConn = null;
        List<BluetoothDevice> hfpConn = null;
        try {
            if (a2dpProxy != null) a2dpConn = a2dpProxy.getConnectedDevices();
            if (headsetProxy != null) hfpConn = headsetProxy.getConnectedDevices();
        } catch (Exception ignored) {}

        Set<BluetoothDevice> bonded = btAdapter.getBondedDevices();
        if (bonded != null) {
            for (BluetoothDevice d : bonded) {
                JSONObject item = new JSONObject();
                String name = d.getName();
                String addr = d.getAddress();
                item.put("name", name != null ? name : "");
                item.put("address", addr != null ? addr : "");
                item.put("a2dp_connected", a2dpConn != null && a2dpConn.contains(d));
                item.put("hfp_connected", hfpConn != null && hfpConn.contains(d));
                arr.put(item);
            }
        }
        resp.put("ok", true);
        resp.put("count", arr.length());
        resp.put("devices", arr);
        return resp;
    }

    private JSONObject handleBtConnect(boolean connect, String macReq, String nameReq, boolean isAirpodsAlias) throws Exception {
        JSONObject resp = new JSONObject();
        if (btAdapter == null || !btAdapter.isEnabled()) {
            resp.put("ok", false);
            resp.put("error", "bluetooth_disabled");
            return resp;
        }
        String targetMac = !macReq.isEmpty() ? macReq : (isAirpodsAlias ? callbacks.getConfiguredAirpodsMac() : "");
        String targetName = !nameReq.isEmpty() ? nameReq : (isAirpodsAlias ? callbacks.getConfiguredAirpodsName() : "");
        if (targetMac.isEmpty() && targetName.isEmpty()) {
            targetName = "AirPods";
        }

        BluetoothDevice target = null;
        Set<BluetoothDevice> bonded = btAdapter.getBondedDevices();
        if (bonded != null) {
            for (BluetoothDevice d : bonded) {
                if (!targetMac.isEmpty() && targetMac.equalsIgnoreCase(d.getAddress())) {
                    target = d;
                    break;
                }
            }
            if (target == null && !targetName.isEmpty()) {
                String needle = targetName.toLowerCase(Locale.US);
                for (BluetoothDevice d : bonded) {
                    String dn = d.getName();
                    if (dn != null && dn.toLowerCase(Locale.US).contains(needle)) {
                        target = d;
                        break;
                    }
                }
            }
        }

        if (target == null) {
            resp.put("ok", false);
            resp.put("error", "bonded_device_not_found");
            resp.put("searched_mac", targetMac);
            resp.put("searched_name", targetName);
            return resp;
        }

        String methodName = connect ? "connect" : "disconnect";
        JSONObject a2dpRes = invokeProfileMethod(a2dpProxy, methodName, target);
        JSONObject hfpRes = invokeProfileMethod(headsetProxy, methodName, target);
        boolean ok = a2dpRes.optBoolean("invoked_ok") || hfpRes.optBoolean("invoked_ok");

        resp.put("ok", ok);
        resp.put("action", methodName);
        resp.put("device_name", target.getName() != null ? target.getName() : "");
        resp.put("device_address", target.getAddress());
        resp.put("a2dp", a2dpRes);
        resp.put("hfp", hfpRes);
        return resp;
    }

    private JSONObject invokeProfileMethod(BluetoothProfile proxy, String methodName, BluetoothDevice device) throws Exception {
        JSONObject res = new JSONObject();
        if (proxy == null) {
            res.put("invoked_ok", false);
            res.put("error", "profile_proxy_not_ready");
            return res;
        }
        try {
            Method m = proxy.getClass().getMethod(methodName, BluetoothDevice.class);
            Object ret = m.invoke(proxy, device);
            boolean val = (ret instanceof Boolean) ? (Boolean) ret : true;
            res.put("invoked_ok", val);
            return res;
        } catch (Exception e) {
            Throwable cause = e.getCause() != null ? e.getCause() : e;
            res.put("invoked_ok", false);
            res.put("error", cause.getClass().getSimpleName() + ": " + cause.getMessage());
            return res;
        }
    }

    // -------------------------------------------------------------------------
    // Native System Toggles (Media, Brightness, DND)
    // -------------------------------------------------------------------------

    private JSONObject handleMediaKey(String action) throws Exception {
        JSONObject resp = new JSONObject();
        AudioManager am = (AudioManager) ctx.getSystemService(Context.AUDIO_SERVICE);
        if (am == null) {
            resp.put("ok", false);
            resp.put("error", "audio_manager_unavailable");
            return resp;
        }
        int keyCode;
        switch (action) {
            case "next": keyCode = KeyEvent.KEYCODE_MEDIA_NEXT; break;
            case "prev":
            case "previous": keyCode = KeyEvent.KEYCODE_MEDIA_PREVIOUS; break;
            case "play": keyCode = KeyEvent.KEYCODE_MEDIA_PLAY; break;
            case "pause": keyCode = KeyEvent.KEYCODE_MEDIA_PAUSE; break;
            default: keyCode = KeyEvent.KEYCODE_MEDIA_PLAY_PAUSE; break;
        }
        long now = SystemClock.uptimeMillis();
        am.dispatchMediaKeyEvent(new KeyEvent(now, now, KeyEvent.ACTION_DOWN, keyCode, 0));
        am.dispatchMediaKeyEvent(new KeyEvent(now, now, KeyEvent.ACTION_UP, keyCode, 0));
        resp.put("ok", true);
        resp.put("action", action);
        return resp;
    }

    private JSONObject handleBrightness(int value) throws Exception {
        JSONObject resp = new JSONObject();
        if (value < 0 || value > 255) {
            resp.put("ok", false);
            resp.put("error", "value_must_be_0_to_255");
            return resp;
        }
        try {
            Settings.System.putInt(ctx.getContentResolver(), Settings.System.SCREEN_BRIGHTNESS, value);
            resp.put("ok", true);
            resp.put("value", value);
        } catch (Exception e) {
            resp.put("ok", false);
            resp.put("error", e.getMessage());
        }
        return resp;
    }

    private JSONObject handleDnd(String mode) throws Exception {
        JSONObject resp = new JSONObject();
        NotificationManager nm = (NotificationManager) ctx.getSystemService(Context.NOTIFICATION_SERVICE);
        if (nm == null) {
            resp.put("ok", false);
            resp.put("error", "notification_manager_unavailable");
            return resp;
        }
        if (!nm.isNotificationPolicyAccessGranted()) {
            resp.put("ok", false);
            resp.put("error", "missing_notification_policy_access");
            return resp;
        }
        int filter;
        switch (mode) {
            case "priority": filter = NotificationManager.INTERRUPTION_FILTER_PRIORITY; break;
            case "alarms":
            case "on": filter = NotificationManager.INTERRUPTION_FILTER_ALARMS; break;
            case "none": filter = NotificationManager.INTERRUPTION_FILTER_NONE; break;
            default: filter = NotificationManager.INTERRUPTION_FILTER_ALL; break;
        }
        nm.setInterruptionFilter(filter);
        resp.put("ok", true);
        resp.put("mode", mode);
        return resp;
    }

    // -------------------------------------------------------------------------
    // Wireless ADB Self-Heal & Local NSD TLS Port Discovery
    // -------------------------------------------------------------------------

    public static String findSiteLocalIpv4() {
        String fallback = "";
        try {
            Enumeration<NetworkInterface> ifaces = NetworkInterface.getNetworkInterfaces();
            if (ifaces == null) return "";
            while (ifaces.hasMoreElements()) {
                NetworkInterface nif = ifaces.nextElement();
                if (!nif.isUp() || nif.isLoopback()) continue;
                String name = nif.getName() != null ? nif.getName().toLowerCase(Locale.US) : "";
                if (name.startsWith("tun") || name.startsWith("tailscale")
                        || name.startsWith("rmnet") || name.startsWith("ccmni")) {
                    continue;
                }
                Enumeration<InetAddress> addrs = nif.getInetAddresses();
                while (addrs.hasMoreElements()) {
                    InetAddress addr = addrs.nextElement();
                    if (!(addr instanceof Inet4Address) || !addr.isSiteLocalAddress()) continue;
                    String ip = addr.getHostAddress();
                    if (ip == null || ip.isEmpty()) continue;
                    if (name.startsWith("wlan")) return ip;
                    if (fallback.isEmpty()) fallback = ip;
                }
            }
        } catch (Exception ignored) {}
        return fallback;
    }

    private boolean isAdbWifiEnabled() {
        try {
            return Settings.Global.getInt(ctx.getContentResolver(), ADB_WIFI_ENABLED_KEY, 0) == 1;
        } catch (Exception e) {
            return false;
        }
    }

    private static int readSysPropInt(String key) {
        try {
            Class<?> sp = Class.forName("android.os.SystemProperties");
            Method m = sp.getMethod("getInt", String.class, int.class);
            Object v = m.invoke(null, key, -1);
            if (v instanceof Integer) return (Integer) v;
        } catch (Exception ignored) {}
        return -1;
    }

    private static boolean isLocalTcpPortOpen(int checkPort, int timeoutMs) {
        if (checkPort <= 0 || checkPort > 65535) return false;
        try (Socket s = new Socket()) {
            s.connect(new InetSocketAddress("127.0.0.1", checkPort), timeoutMs);
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    public int getQuickAdbTlsPort() {
        int propPort = readSysPropInt("service.adb.tls.port");
        if (propPort > 0 && isLocalTcpPortOpen(propPort, 80)) {
            cachedAdbTlsPort = propPort;
            return propPort;
        }
        int cached = cachedAdbTlsPort;
        if (cached > 0 && isLocalTcpPortOpen(cached, 80)) {
            return cached;
        }
        return -1;
    }

    public int discoverAdbTlsPort(int waitMs) {
        int quick = getQuickAdbTlsPort();
        if (quick > 0) return quick;

        NsdManager nsd = (NsdManager) ctx.getSystemService(Context.NSD_SERVICE);
        if (nsd == null) return -1;

        final AtomicReference<Integer> foundPort = new AtomicReference<>(-1);
        final CountDownLatch latch = new CountDownLatch(1);
        final AtomicBoolean resolving = new AtomicBoolean(false);

        NsdManager.DiscoveryListener listener = new NsdManager.DiscoveryListener() {
            @Override public void onStartDiscoveryFailed(String serviceType, int errorCode) { latch.countDown(); }
            @Override public void onStopDiscoveryFailed(String serviceType, int errorCode) {}
            @Override public void onDiscoveryStarted(String serviceType) {}
            @Override public void onDiscoveryStopped(String serviceType) {}
            @Override public void onServiceLost(NsdServiceInfo serviceInfo) {}

            @Override
            public void onServiceFound(NsdServiceInfo serviceInfo) {
                if (foundPort.get() > 0) return;
                if (!resolving.compareAndSet(false, true)) return;
                try {
                    nsd.resolveService(serviceInfo, new NsdManager.ResolveListener() {
                        @Override
                        public void onResolveFailed(NsdServiceInfo si, int errorCode) {
                            resolving.set(false);
                        }

                        @Override
                        public void onServiceResolved(NsdServiceInfo resolved) {
                            resolving.set(false);
                            int p = resolved != null ? resolved.getPort() : -1;
                            if (p > 0 && isLocalTcpPortOpen(p, 120)) {
                                cachedAdbTlsPort = p;
                                foundPort.set(p);
                                latch.countDown();
                            }
                        }
                    });
                } catch (Exception e) {
                    resolving.set(false);
                }
            }
        };

        try {
            nsd.discoverServices(ADB_TLS_SERVICE_TYPE, NsdManager.PROTOCOL_DNS_SD, listener);
            latch.await(Math.max(250, waitMs), TimeUnit.MILLISECONDS);
        } catch (Exception ignored) {
        } finally {
            try { nsd.stopServiceDiscovery(listener); } catch (Exception ignored) {}
        }

        int p = foundPort.get();
        return p > 0 ? p : getQuickAdbTlsPort();
    }

    private JSONObject handleAdbStatus() throws Exception {
        JSONObject resp = new JSONObject();
        boolean enabled = isAdbWifiEnabled();
        int tlsPort = enabled ? discoverAdbTlsPort(1200) : getQuickAdbTlsPort();
        int tcpPort = readSysPropInt("service.adb.tcp.port");
        resp.put("ok", true);
        resp.put("adb_wifi_enabled", enabled);
        resp.put("tls_port", tlsPort);
        resp.put("tcp_port", tcpPort > 0 ? tcpPort : -1);
        resp.put("lan_ip", findSiteLocalIpv4());
        resp.put("tailscale_ip", boundIp);
        resp.put("has_write_secure_settings", callbacks.hasWriteSecureSettings());
        return resp;
    }

    private JSONObject handleAdbEnable(boolean forceRestart) throws Exception {
        JSONObject resp = new JSONObject();
        if (!callbacks.hasWriteSecureSettings()) {
            resp.put("ok", false);
            resp.put("error", "missing_write_secure_settings");
            return resp;
        }

        String lanIp = findSiteLocalIpv4();
        if (lanIp.isEmpty()) {
            resp.put("ok", false);
            resp.put("error", "wifi_not_connected");
            resp.put("tailscale_ip", boundIp);
            return resp;
        }

        try {
            boolean wasEnabled = isAdbWifiEnabled();
            int existingPort = wasEnabled ? getQuickAdbTlsPort() : -1;
            if (forceRestart || (wasEnabled && existingPort <= 0)) {
                Settings.Global.putInt(ctx.getContentResolver(), ADB_WIFI_ENABLED_KEY, 0);
                cachedAdbTlsPort = -1;
                try { Thread.sleep(250); } catch (InterruptedException ignored) {}
            }
            if (!isAdbWifiEnabled()) {
                Settings.Global.putInt(ctx.getContentResolver(), ADB_WIFI_ENABLED_KEY, 1);
            }
        } catch (Exception e) {
            resp.put("ok", false);
            resp.put("error", "settings_put_failed:" + e.getMessage());
            return resp;
        }

        // Wait once with a continuous NsdManager listener so we catch adbd's mDNS announcement immediately
        int tlsPort = discoverAdbTlsPort(3800);
        if (tlsPort <= 0 && isAdbWifiEnabled()) {
            tlsPort = discoverAdbTlsPort(1500);
        }

        boolean enabledNow = isAdbWifiEnabled();
        resp.put("ok", tlsPort > 0 || enabledNow);
        resp.put("adb_wifi_enabled", enabledNow);
        resp.put("tls_port", tlsPort);
        resp.put("lan_ip", findSiteLocalIpv4());
        resp.put("tailscale_ip", boundIp);
        if (tlsPort <= 0 && !enabledNow) {
            resp.put("hint", "Android rejected adb_wifi_enabled on current SSID (mark network 'Always allow' once in Wireless Debugging or switch to trusted desk SSID).");
        }
        return resp;
    }

    // -------------------------------------------------------------------------
    // Minimal HTTP/1.1 Wire Helpers
    // -------------------------------------------------------------------------

    private static String readLine(InputStream in) throws IOException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream(128);
        int prev = -1;
        int ch;
        while ((ch = in.read()) != -1) {
            if (ch == '\n') {
                byte[] b = baos.toByteArray();
                int len = (prev == '\r' && b.length > 0) ? b.length - 1 : b.length;
                return new String(b, 0, len, StandardCharsets.UTF_8);
            }
            baos.write(ch);
            if (baos.size() > 8192) throw new IOException("header_line_too_long");
            prev = ch;
        }
        if (baos.size() == 0) return null;
        return new String(baos.toByteArray(), StandardCharsets.UTF_8);
    }

    private static JSONObject errorJson(String msg) {
        JSONObject o = new JSONObject();
        try {
            o.put("ok", false);
            o.put("error", msg);
        } catch (Exception ignored) {}
        return o;
    }

    private static void writeJson(OutputStream out, int code, JSONObject body) throws IOException {
        String reason;
        switch (code) {
            case 200: reason = "OK"; break;
            case 400: reason = "Bad Request"; break;
            case 401: reason = "Unauthorized"; break;
            case 404: reason = "Not Found"; break;
            case 413: reason = "Payload Too Large"; break;
            case 431: reason = "Request Header Fields Too Large"; break;
            default: reason = "Internal Server Error"; break;
        }
        byte[] payload = (body.toString() + "\n").getBytes(StandardCharsets.UTF_8);
        String hdr = "HTTP/1.1 " + code + " " + reason + "\r\n"
                + "Content-Type: application/json; charset=utf-8\r\n"
                + "Cache-Control: no-store\r\n"
                + "Connection: close\r\n"
                + "Content-Length: " + payload.length + "\r\n\r\n";
        out.write(hdr.getBytes(StandardCharsets.US_ASCII));
        out.write(payload);
        out.flush();
    }
}
