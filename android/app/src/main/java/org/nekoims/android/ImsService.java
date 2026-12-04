package org.nekoims.android;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.net.ConnectivityManager;
import android.os.IBinder;
import android.os.PowerManager;
import android.telephony.TelephonyManager;
import android.util.Log;

import org.json.JSONObject;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.List;

/**
 * Brings NekoIMS up: the SIM and IMS network backends for this device, the
 * config, and libnekoims on a thread of its own; down again on stop.
 */
public final class ImsService extends Service implements Native.Host {
    private static final String TAG = "NekoIMS";
    static final String ACTION_STOP = "org.nekoims.STOP";
    private static final String CHANNEL = "ims";

    // Status for the UI.
    interface Listener { void onStatus(); }

    private static final List<String> log = new ArrayList<>();
    private static final List<Listener> listeners = new ArrayList<>();
    private static volatile boolean registered, running;
    private static volatile String summary = "stopped";

    private Thread worker;
    private ImsNetwork net;
    private SimAuth sim;
    private RootClient root;
    private PowerManager.WakeLock wake;
    private volatile boolean stopping;

    static boolean registered() { return registered; }
    static boolean running() { return running; }
    static String summary() { return summary; }

    static synchronized List<String> log() { return new ArrayList<>(log); }

    static synchronized void listen(Listener l, boolean on) {
        if (on) listeners.add(l); else listeners.remove(l);
    }

    private static void status(String line) {
        Log.i(TAG, line);
        List<Listener> ls;
        synchronized (ImsService.class) {
            log.add(line);
            while (log.size() > 200) log.remove(0);
            ls = new ArrayList<>(listeners);
        }
        for (Listener l : ls) l.onStatus();
    }

    static void start(Context ctx) {
        ctx.startForegroundService(new Intent(ctx, ImsService.class));
    }

    static void stop(Context ctx) {
        ctx.startService(new Intent(ctx, ImsService.class).setAction(ACTION_STOP));
    }

    @Override
    public IBinder onBind(Intent intent) { return null; }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        instance = this;
        foreground(notification("Starting"));
        if (intent != null && ACTION_STOP.equals(intent.getAction())) {
            shutdown();
            return START_NOT_STICKY;
        }
        if (worker == null) {
            stopping = false;
            worker = new Thread(this::runIms, "nekoims");
            worker.start();
        }
        return START_STICKY;
    }

    @Override
    public void onDestroy() {
        if (instance == this) instance = null;
        shutdown();
        super.onDestroy();
    }

    private void shutdown() {
        if (stopping) return;
        stopping = true;
        status("stopping");
        if (running) Native.stop();
        else if (worker == null) stopSelf();
    }

    // --- the worker ----------------------------------------------------------

    private void runIms() {
        running = true;
        summary = "starting";
        wake = getSystemService(PowerManager.class)
                .newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "nekoims:ims");
        wake.acquire();
        Ipsec.init(this);
        ConnectivityManager cm = getSystemService(ConnectivityManager.class);
        boolean bound = false;
        try {
            Privilege priv = Privilege.get();
            status("privilege: " + priv);

            // The radio HAL's own APIs where it has them; ModemManager where
            // the device runs it (GloDroid's mm-radio fakes the SIM and
            // stubs data calls, so the platform's answers would be wrong).
            ModemManager mm = priv != Privilege.NONE ? new ModemManager(priv.shell()) : null;
            CarrierConfig.Identity id = new CarrierConfig.Identity();
            if (mm != null && mm.available()) {
                net = new ImsNetwork.ViaModemManager(this, priv, mm);
                sim = new SimAuth.ViaModemManager(mm);
                id.imei = mm.imei();
                id.pani = mm.eutranPani();
                List<String> nums = mm.ownNumbers();
                id.msisdn = nums.isEmpty() ? null : nums.get(0);
            } else if (priv == Privilege.ROOT) {
                // A stock ROM: the phone's own radio stack, reached as root.
                root = new RootClient(this);
                net = new ImsNetwork.ViaRoot(root, priv.shell());
                sim = new SimAuth.ViaRoot(root);
                org.json.JSONObject info = root.request("info");
                id.imei = info.optString("imei", null);
                id.msisdn = info.optString("msisdn", null);
                id.pani = info.optString("pani", null);
                if (info.has("pani_error")) status("no P-ANI: " + info.optString("pani_error"));
            } else {
                net = new ImsNetwork.Telephony(this, 20);
                sim = new SimAuth.ViaTelephony(this);
                TelephonyManager tm = getSystemService(TelephonyManager.class);
                try {
                    id.imei = tm.getImei();
                    id.msisdn = tm.getLine1Number();
                } catch (SecurityException e) {
                    status("no IMEI/number from telephony: " + e.getMessage());
                }
            }
            status("IMS network: " + net.describe() + "; SIM: " + sim.describe());

            id.imsi = sim.imsi();
            if (id.imsi == null) throw new Exception("no IMSI from " + sim.describe());

            summary = "bringing up the IMS network";
            status(summary);
            ImsNetwork.Lease lease = net.acquire();
            status("IMS network up: " + lease);
            if (lease.pcscf.isEmpty()) throw new Exception("the network gave no P-CSCF");

            // Everything NekoIMS opens goes over the IMS network.
            if (lease.network != null) {
                bound = cm.bindProcessToNetwork(lease.network);
                if (!bound) throw new Exception("cannot bind to the IMS network");
            }

            // Over Wi-Fi calling (an ePDG tunnel: IWLAN's ipsecN) the cell
            // isn't the access network: keep the bundle's Wi-Fi P-ANI.
            if (lease.iface != null && lease.iface.startsWith("ipsec")) id.pani = null;
            CarrierConfig cfg = CarrierConfig.build(this, id, lease, overrides());
            File f = cfg.write(this);
            Calls.domain = cfg.domain();
            status("carrier: " + cfg.carrier + ", P-CSCF " + lease.pcscf.get(0)
                    + ", config " + f);

            Calls.registerAccount(this, cfg.json.optString("msisdn", null), "NekoIMS");

            summary = "registering";
            Native.host = this;
            List<String> args = new ArrayList<>();
            args.add("-c");
            args.add(f.getPath());
            if (new File(getFilesDir(), "debug").exists()) args.add("-v");
            if (new File(getFilesDir(), "sip_trace").exists()) args.add("-t");
            // NekoIMS's own log, whatever the ROM's logcat keeps.
            android.system.Os.setenv("NEKOIMS_LOG",
                    new File(getFilesDir(), "native.log").getPath(), true);
            int rc = Native.run(args.toArray(new String[0]));
            status("NekoIMS exited (" + rc + ")");
        } catch (Throwable e) {
            Log.e(TAG, "IMS start failed", e);
            status("failed: " + e.getMessage());
            summary = "failed: " + e.getMessage();
        } finally {
            Native.host = null;
            registered = false;
            Ipsec.removeAll();
            if (bound) cm.bindProcessToNetwork(null);
            if (net != null) {
                try { net.release(); } catch (Throwable e) { Log.w(TAG, "release", e); }
            }
            if (root != null) {
                root.close();
                root = null;
            }
            running = false;
            if (!summary.startsWith("failed")) summary = "stopped";
            status(summary);
            if (wake.isHeld()) wake.release();
            worker = null;
            stopForeground(STOP_FOREGROUND_REMOVE);
            stopSelf();
        }
    }

    /** files/overrides.json: config keys that win over the bundle's. */
    private JSONObject overrides() {
        File f = new File(getFilesDir(), "overrides.json");
        if (!f.exists()) return null;
        try {
            return new JSONObject(new String(Files.readAllBytes(f.toPath()),
                    StandardCharsets.UTF_8));
        } catch (Exception e) {
            status("ignoring overrides.json: " + e.getMessage());
            return null;
        }
    }

    // --- Native.Host ---------------------------------------------------------

    @Override
    public String[] simQuery(String query) { return sim.query(query); }

    @Override
    public void onRegistration(boolean up, String why) {
        registered = up;
        summary = up ? "registered" : "not registered: " + why;
        status(summary);
        Notification n = notification(up ? "Registered" : "Not registered (" + why + ")");
        current = n;
        getSystemService(NotificationManager.class).notify(1, n);
    }

    @Override
    public void onCall(int ev, String id, String peer, String name, String text) {
        Calls.onEvent(this, ev, id, peer, name, text);
    }

    @Override
    public String[] rootShell(String cmd) {
        RootClient r = root;
        if (r == null) return null;
        try {
            JSONObject j = r.request("sh " + android.util.Base64.encodeToString(
                    cmd.getBytes(StandardCharsets.UTF_8), android.util.Base64.NO_WRAP));
            return new String[] {String.valueOf(j.optInt("exit", -1)), j.optString("out")};
        } catch (Exception e) {
            Log.w(TAG, "root shell: " + e.getMessage());
            return new String[] {"-1", String.valueOf(e.getMessage())};
        }
    }

    @Override
    public void onStarted() { status("NekoIMS started"); }

    @Override
    public void onStopped() { status("NekoIMS stopping"); }

    // --- foreground and the microphone --------------------------------------

    private static volatile ImsService instance;
    private Notification current;

    /**
     * The mic is a while-in-use permission: a foreground service only keeps
     * it if it's of type microphone, and Android grants that type only while
     * the app may use the mic (in the foreground, or in a Telecom call). So
     * ask for it at start and again when a call starts; without it, AAudio
     * records silence.
     */
    private void foreground(Notification n) {
        current = n;
        try {
            startForeground(1, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
                    | ServiceInfo.FOREGROUND_SERVICE_TYPE_MICROPHONE);
        } catch (RuntimeException e) {
            Log.w(TAG, "no microphone service type yet: " + e.getMessage());
            startForeground(1, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);
        }
    }

    /** A call is starting: make sure the mic is ours. Main thread. */
    static void callStarting() {
        ImsService s = instance;
        if (s != null && s.current != null) s.foreground(s.current);
    }

    // --- notification --------------------------------------------------------

    private Notification notification(String text) {
        NotificationManager nm = getSystemService(NotificationManager.class);
        nm.createNotificationChannel(new NotificationChannel(CHANNEL, "IMS registration",
                NotificationManager.IMPORTANCE_LOW));
        PendingIntent open = PendingIntent.getActivity(this, 0,
                new Intent(this, MainActivity.class), PendingIntent.FLAG_IMMUTABLE);
        return new Notification.Builder(this, CHANNEL)
                .setSmallIcon(android.R.drawable.stat_sys_phone_call)
                .setContentTitle("NekoIMS")
                .setContentText(text)
                .setContentIntent(open)
                .setOngoing(true)
                .build();
    }
}
