package org.nekoims.android;

import android.net.LinkAddress;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.os.IBinder;
import android.os.Looper;
import android.util.Base64;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.io.PrintStream;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.net.InetAddress;
import java.util.ArrayList;
import java.util.List;

/**
 * Root mode on a stock ROM: what an ordinary app may not do, done by this
 * class running as root in a process of its own,
 *
 *   su -c 'CLASSPATH=<our apk> app_process /system/bin \
 *          org.nekoims.android.RootHelper'
 *
 * and spoken to over the su pipe: one command per line in, one JSON line
 * out ({"ok":true,...} or {"ok":false,"error":...}). Root passes the phone
 * service's privileged checks (SIM AKA, IMSI, IMEI) and sees the restricted
 * IMS network. There is no app Context here: it calls the services' binder
 * interfaces directly, found by name (no hidden-API limits outside apps).
 *
 * Commands: info, aka <isim|usim> <rand hex> <autn hex>, ims, hold, unhold,
 * cc-set, cc-clear, sh <base64 script> (IPsec by ip xfrm), methods <class>
 * and res (debugging), quit.
 */
public final class RootHelper {
    // As AppOps resolves it for uid 0.
    private static final String PKG = "root";

    private static PrintStream out;

    public static void main(String[] args) throws Exception {
        if (Looper.myLooper() == null) Looper.prepare();
        out = new PrintStream(new java.io.FileOutputStream(java.io.FileDescriptor.out), true);
        // Anything else the framework prints mustn't break the protocol.
        System.setOut(System.err);
        BufferedReader in = new BufferedReader(new InputStreamReader(System.in));
        reply(new JSONObject().put("ok", true).put("ready", true));
        String line;
        while ((line = in.readLine()) != null) {
            String[] a = line.trim().split("\\s+");
            if (a.length == 0 || a[0].isEmpty()) continue;
            JSONObject r;
            try {
                switch (a[0]) {
                    case "info": r = info(); break;
                    case "aka": r = aka(a[1], a[2], a[3]); break;
                    case "ims": r = ims(); break;
                    case "hold": r = hold(); break;
                    case "unhold": r = unhold(); break;
                    case "cc-set": r = ccSet(a); break;
                    case "cc-clear": r = ccOverride(null); break;
                    case "sh": r = sh(a[1]); break;
                    case "methods": r = methods(a[1]); break;
                    case "res": r = res(a[1], a[2]); break;
                    case "quit": System.exit(0); return;
                    default: throw new Exception("unknown command " + a[0]);
                }
                r.put("ok", true);
            } catch (Throwable e) {
                Throwable c = e instanceof java.lang.reflect.InvocationTargetException
                        && e.getCause() != null ? e.getCause() : e;
                r = new JSONObject().put("ok", false).put("error", String.valueOf(c));
            }
            reply(r);
        }
        // The app is gone (pipe closed): don't linger on the callback thread.
        System.exit(0);
    }

    private static void reply(JSONObject j) { out.println(j.toString()); }

    /** A script for /system/bin/sh: its exit status and output (2>&1). */
    private static JSONObject sh(String b64) throws Exception {
        String script = new String(Base64.decode(b64, Base64.DEFAULT),
                java.nio.charset.StandardCharsets.UTF_8);
        Process p = new ProcessBuilder("/system/bin/sh", "-c", script)
                .redirectErrorStream(true).start();
        p.getOutputStream().close();
        java.io.ByteArrayOutputStream b = new java.io.ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int n;
        try (java.io.InputStream i = p.getInputStream()) {
            while ((n = i.read(buf)) > 0) b.write(buf, 0, n);
        }
        if (!p.waitFor(15, java.util.concurrent.TimeUnit.SECONDS)) {
            p.destroyForcibly();
            throw new Exception("timed out");
        }
        return new JSONObject().put("exit", p.exitValue())
                .put("out", b.toString("UTF-8"));
    }

    // --- binder interfaces by name ------------------------------------------

    private static Object service(String name, String iface) throws Exception {
        IBinder b = (IBinder) Class.forName("android.os.ServiceManager")
                .getMethod("getService", String.class).invoke(null, name);
        if (b == null) throw new Exception("no service " + name);
        return Class.forName(iface + "$Stub").getMethod("asInterface", IBinder.class)
                .invoke(null, b);
    }

    /** The interface method called name whose parameters are types. */
    private static Method method(Object o, String name, Class<?>... types) throws Exception {
        for (Class<?> c = o.getClass(); c != null; c = c.getSuperclass())
            for (Class<?> i : c.getInterfaces())
                try {
                    return i.getMethod(name, types);
                } catch (NoSuchMethodException ignored) { }
        return o.getClass().getMethod(name, types);
    }

    interface Call { Object run(String pkg) throws Exception; }

    /**
     * Some checks want the calling package to belong to the caller's uid,
     * and root has none: then the call is made again as the shell user
     * (binder sends the effective uid), whose com.android.shell holds the
     * privileged phone permissions, and root is taken back.
     */
    private static Object call(Call c) throws Exception {
        try {
            return c.run(PKG);
        } catch (java.lang.reflect.InvocationTargetException e) {
            if (!(e.getCause() instanceof SecurityException)) throw e;
            android.system.Os.seteuid(2000);
            try {
                return c.run("com.android.shell");
            } finally {
                android.system.Os.seteuid(0);
            }
        }
    }

    private static Object phoneSubInfo() throws Exception {
        return service("iphonesubinfo", "com.android.internal.telephony.IPhoneSubInfo");
    }

    private static Object telephony() throws Exception {
        return service("phone", "com.android.internal.telephony.ITelephony");
    }

    private static int subId() throws Exception {
        Object isub = service("isub", "com.android.internal.telephony.ISub");
        for (String m : new String[] {"getDefaultVoiceSubId", "getDefaultSubId"}) {
            try {
                int s = (Integer) method(isub, m).invoke(isub);
                if (s >= 0) return s;
            } catch (NoSuchMethodException ignored) { }
        }
        throw new Exception("no active subscription");
    }

    // --- info ----------------------------------------------------------------

    private static JSONObject info() throws Exception {
        final int sub = subId();
        final Object psi = phoneSubInfo();
        JSONObject r = new JSONObject().put("sub", sub);
        r.put("imsi", call(pkg -> method(psi, "getSubscriberIdForSubscriber", int.class,
                String.class, String.class).invoke(psi, sub, pkg, null)));
        r.put("msisdn", call(pkg -> method(psi, "getLine1NumberForSubscriber", int.class,
                String.class, String.class).invoke(psi, sub, pkg, null)));
        final Object tel = telephony();
        int slot0 = 0;
        try {
            Object isub = service("isub", "com.android.internal.telephony.ISub");
            slot0 = (Integer) method(isub, "getSlotIndex", int.class).invoke(isub, sub);
        } catch (Exception ignored) { }
        final int slot = slot0;
        r.put("imei", call(pkg -> method(tel, "getImeiForSlot", int.class, String.class,
                String.class).invoke(tel, slot, pkg, null)));
        try {
            String pani = pani(tel);
            if (pani != null) r.put("pani", pani);
        } catch (Exception e) {
            r.put("pani_error", String.valueOf(e));
        }
        return r;
    }

    /** P-Access-Network-Info for the serving cell (TS 24.229 7.2A.4). */
    private static String pani(final Object tel) throws Exception {
        @SuppressWarnings("unchecked")
        List<Object> cells = (List<Object>) call(pkg -> method(tel, "getAllCellInfo",
                String.class, String.class).invoke(tel, pkg, null));
        if (cells == null) return null;
        for (Object ci : cells) {
            if (!(Boolean) ci.getClass().getMethod("isRegistered").invoke(ci)) continue;
            Object id = ci.getClass().getMethod("getCellIdentity").invoke(ci);
            String cls = id.getClass().getSimpleName();
            String mcc = (String) id.getClass().getMethod("getMccString").invoke(id);
            String mnc = (String) id.getClass().getMethod("getMncString").invoke(id);
            if (mcc == null || mnc == null) continue;
            if (cls.equals("CellIdentityNr")) {
                int tac = (Integer) id.getClass().getMethod("getTac").invoke(id);
                long nci = (Long) id.getClass().getMethod("getNci").invoke(id);
                int[] bands = (int[]) id.getClass().getMethod("getBands").invoke(id);
                String dup = bands.length > 0 && isTddNr(bands[0]) ? "TDD" : "FDD";
                return String.format("3GPP-NR-%s;utran-cell-id-3gpp=%s%s%06X%09X", dup, mcc,
                        mnc, tac, nci);
            }
            if (cls.equals("CellIdentityLte")) {
                int tac = (Integer) id.getClass().getMethod("getTac").invoke(id);
                int ci2 = (Integer) id.getClass().getMethod("getCi").invoke(id);
                return String.format("3GPP-E-UTRAN-FDD;utran-cell-id-3gpp=%s%s%04X%07X", mcc,
                        mnc, tac, ci2);
            }
        }
        return null;
    }

    private static boolean isTddNr(int band) {
        switch (band) {
            case 34: case 38: case 39: case 40: case 41: case 46: case 47: case 48:
            case 50: case 51: case 53: case 77: case 78: case 79: case 90: case 96:
            case 101: case 102: case 104:
            case 257: case 258: case 259: case 260: case 261: case 262: case 263:
                return true;
            default:
                return false;
        }
    }

    // --- SIM AKA -------------------------------------------------------------

    private static final int APPTYPE_USIM = 2, APPTYPE_ISIM = 5;  // PhoneConstants
    private static final int AUTHTYPE_EAP_AKA = 129;  // TelephonyManager

    private static JSONObject aka(String app, String rand, String autn) throws Exception {
        byte[] r = ModemManager.hexBytes(rand), a = ModemManager.hexBytes(autn);
        byte[] q = new byte[2 + r.length + a.length];
        q[0] = (byte) r.length;
        System.arraycopy(r, 0, q, 1, r.length);
        q[1 + r.length] = (byte) a.length;
        System.arraycopy(a, 0, q, 2 + r.length, a.length);
        final String data = Base64.encodeToString(q, Base64.NO_WRAP);

        final int sub = subId();
        final Object psi = phoneSubInfo();
        final Method m = method(psi, "getIccSimChallengeResponse", int.class, int.class, int.class,
                String.class, String.class, String.class);
        final int type = "isim".equals(app) ? APPTYPE_ISIM : APPTYPE_USIM;
        String resp = (String) call(pkg -> m.invoke(psi, sub, type, AUTHTYPE_EAP_AKA, data,
                pkg, null));
        if (resp == null) throw new Exception("no AKA response from the " + app);
        return new JSONObject(SimAuth.akaJson(Base64.decode(resp, Base64.DEFAULT)));
    }

    // --- the IMS network -----------------------------------------------------

    private static JSONObject ims() throws Exception {
        Object cm = service("connectivity", "android.net.IConnectivityManager");
        Network[] nets = (Network[]) method(cm, "getAllNetworks").invoke(cm);
        Method caps = null;
        for (Method m : cm.getClass().getMethods())
            if (m.getName().equals("getNetworkCapabilities")) caps = m;
        String pending = null;
        for (Network n : nets) {
            NetworkCapabilities nc = (NetworkCapabilities) (caps.getParameterCount() == 3
                    ? caps.invoke(cm, n, PKG, null) : caps.invoke(cm, n));
            if (nc == null || !nc.hasCapability(NetworkCapabilities.NET_CAPABILITY_IMS)
                    || !nc.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR))
                continue;
            LinkProperties lp = (LinkProperties) method(cm, "getLinkProperties",
                    Network.class).invoke(cm, n);
            // Still connecting, or on its way out (a restart's old one): not
            // usable yet, the caller polls.
            if (lp == null || lp.getInterfaceName() == null
                    || lp.getLinkAddresses().isEmpty()) {
                pending = n + " has no interface or address yet";
                continue;
            }
            JSONObject r = new JSONObject();
            r.put("net", n.toString());
            r.put("iface", lp.getInterfaceName());
            r.put("mtu", lp.getMtu());
            JSONArray addrs = new JSONArray();
            for (LinkAddress la : lp.getLinkAddresses())
                addrs.put(la.getAddress().getHostAddress());
            r.put("addrs", addrs);
            JSONArray pcscf = new JSONArray();
            try {
                @SuppressWarnings("unchecked")
                java.util.Collection<InetAddress> ps = (java.util.Collection<InetAddress>)
                        LinkProperties.class.getMethod("getPcscfServers").invoke(lp);
                for (InetAddress p : ps) pcscf.put(p.getHostAddress());
            } catch (Exception ignored) { }
            r.put("pcscf", pcscf);
            return r;
        }
        throw new Exception(pending != null ? "IMS network: " + pending
                : "no IMS network is up");
    }

    /*
     * With the phone's own IMS off nobody asks for the IMS PDN, and
     * telephony tears it down: we ask for it, as the system uid (root can
     * take it and give it back; binder sends the effective uid) with a
     * system Context, and keep the request for the session.
     */
    private static Object cmHeld;
    private static Object cbHeld;
    private static android.os.HandlerThread cbThread;

    private static android.content.Context systemContext() throws Exception {
        Class<?> at = Class.forName("android.app.ActivityThread");
        Object thread = at.getMethod("currentActivityThread").invoke(null);
        if (thread == null) {
            java.lang.reflect.Constructor<?> c = at.getDeclaredConstructor();
            c.setAccessible(true);
            thread = c.newInstance();
            java.lang.reflect.Field f = at.getDeclaredField("sCurrentActivityThread");
            f.setAccessible(true);
            f.set(null, thread);
        }
        java.lang.reflect.Method m = at.getDeclaredMethod("getSystemContext");
        m.setAccessible(true);
        return (android.content.Context) m.invoke(thread);
    }

    private static JSONObject hold() throws Exception {
        if (cbHeld != null) return new JSONObject().put("held", true);
        if (cbThread == null) {
            cbThread = new android.os.HandlerThread("ims-request");
            cbThread.start();
        }
        android.system.Os.seteuid(1000);
        try {
            android.net.ConnectivityManager cm = systemContext()
                    .getSystemService(android.net.ConnectivityManager.class);
            android.net.NetworkRequest req = new android.net.NetworkRequest.Builder()
                    .addTransportType(NetworkCapabilities.TRANSPORT_CELLULAR)
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_IMS)
                    .removeCapability(NetworkCapabilities.NET_CAPABILITY_NOT_RESTRICTED)
                    .removeCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                    .build();
            android.net.ConnectivityManager.NetworkCallback cb =
                    new android.net.ConnectivityManager.NetworkCallback() {
                        @Override
                        public void onAvailable(Network n) {
                            System.err.println("IMS network available: " + n);
                        }

                        @Override
                        public void onLost(Network n) {
                            System.err.println("IMS network lost: " + n);
                        }
                    };
            cm.requestNetwork(req, cb, new android.os.Handler(cbThread.getLooper()));
            cmHeld = cm;
            cbHeld = cb;
        } finally {
            android.system.Os.seteuid(0);
        }
        return new JSONObject().put("held", true);
    }

    private static JSONObject unhold() throws Exception {
        if (cbHeld != null) {
            android.system.Os.seteuid(1000);
            try {
                ((android.net.ConnectivityManager) cmHeld).unregisterNetworkCallback(
                        (android.net.ConnectivityManager.NetworkCallback) cbHeld);
            } finally {
                android.system.Os.seteuid(0);
            }
            cbHeld = null;
        }
        return new JSONObject().put("held", false);
    }

    // --- carrier config (switching the phone's own IMS off for a test) -------

    /** cc-set key=true|false|<int> ...: a non-persistent override (gone on reboot). */
    private static JSONObject ccSet(String[] a) throws Exception {
        android.os.PersistableBundle b = new android.os.PersistableBundle();
        for (int i = 1; i < a.length; ++i) {
            String[] kv = a[i].split("=", 2);
            if (kv.length != 2) throw new Exception("want key=value: " + a[i]);
            if (kv[1].equals("true") || kv[1].equals("false"))
                b.putBoolean(kv[0], Boolean.parseBoolean(kv[1]));
            else
                b.putInt(kv[0], Integer.parseInt(kv[1]));
        }
        return ccOverride(b);
    }

    private static JSONObject ccOverride(android.os.PersistableBundle b) throws Exception {
        final int sub = subId();
        final Object ccl = service("carrier_config",
                "com.android.internal.telephony.ICarrierConfigLoader");
        final Method m = method(ccl, "overrideConfig", int.class,
                android.os.PersistableBundle.class, boolean.class);
        try {
            m.invoke(ccl, sub, b, false);
        } catch (java.lang.reflect.InvocationTargetException e) {
            if (!(e.getCause() instanceof SecurityException)) throw e;
            android.system.Os.seteuid(1000);
            try {
                m.invoke(ccl, sub, b, false);
            } finally {
                android.system.Os.seteuid(0);
            }
        }
        return new JSONObject().put("sub", sub).put("overrides", b == null ? 0 : b.size());
    }

    // --- debugging -----------------------------------------------------------

    /** res <array|bool|int> <name>: a framework resource (android package). */
    private static JSONObject res(String type, String name) throws Exception {
        android.content.res.Resources r = android.content.res.Resources.getSystem();
        int id = r.getIdentifier(name, type.equals("array") ? "array" : type, "android");
        if (id == 0) throw new Exception("no resource " + type + "/" + name);
        JSONObject j = new JSONObject();
        switch (type) {
            case "array": j.put("value", new JSONArray(r.getIntArray(id))); break;
            case "bool": j.put("value", r.getBoolean(id)); break;
            default: j.put("value", r.getInteger(id)); break;
        }
        return j;
    }

    private static JSONObject methods(String cls) throws Exception {
        List<String> ms = new ArrayList<>();
        for (Method m : Class.forName(cls).getMethods())
            if (!Modifier.isStatic(m.getModifiers())) ms.add(m.toString());
        return new JSONObject().put("methods", new JSONArray(ms));
    }
}
