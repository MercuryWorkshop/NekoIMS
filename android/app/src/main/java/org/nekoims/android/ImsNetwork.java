package org.nekoims.android;

import android.content.Context;
import android.net.ConnectivityManager;
import android.net.IpPrefix;
import android.net.LinkAddress;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;
import android.net.RouteInfo;
import android.os.Handler;
import android.os.Looper;
import android.util.Log;

import org.json.JSONArray;
import org.json.JSONObject;

import java.lang.reflect.Method;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.NetworkInterface;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

/** The IMS PDN NekoIMS registers over. */
abstract class ImsNetwork {
    private static final String TAG = "NekoIMS.Net";

    /** What NekoIMS needs from it. */
    static final class Lease {
        Network network;  // null in root mode on ModemManager: routed by rules
        String iface;
        InetAddress local;
        final List<String> pcscf = new ArrayList<>();
        int mtu;

        @Override
        public String toString() {
            return iface + " " + (local == null ? "?" : local.getHostAddress())
                    + (network != null ? " (" + network + ")" : "") + ", P-CSCF " + pcscf;
        }
    }

    abstract Lease acquire() throws Exception;

    abstract void release();

    abstract String describe();

    // --- Android's own IMS network (a radio HAL that does IMS data calls) ---

    static final class Telephony extends ImsNetwork {
        private final ConnectivityManager cm;
        private ConnectivityManager.NetworkCallback cb;
        private final int timeoutSec;

        Telephony(Context ctx, int timeoutSec) {
            cm = ctx.getSystemService(ConnectivityManager.class);
            this.timeoutSec = timeoutSec;
        }

        @Override
        Lease acquire() throws Exception {
            // IMS networks are restricted; requesting one needs
            // CONNECTIVITY_USE_RESTRICTED_NETWORKS (system).
            NetworkRequest req = new NetworkRequest.Builder()
                    .addTransportType(NetworkCapabilities.TRANSPORT_CELLULAR)
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_IMS)
                    .removeCapability(NetworkCapabilities.NET_CAPABILITY_NOT_RESTRICTED)
                    .build();
            final Lease lease = new Lease();
            final CountDownLatch up = new CountDownLatch(1);
            cb = new ConnectivityManager.NetworkCallback() {
                @Override
                public void onLinkPropertiesChanged(Network n, LinkProperties lp) {
                    synchronized (lease) {
                        lease.network = n;
                        lease.iface = lp.getInterfaceName();
                        lease.mtu = lp.getMtu();
                        lease.local = pickAddress(lp.getLinkAddresses());
                        lease.pcscf.clear();
                        for (InetAddress a : pcscfServers(lp)) lease.pcscf.add(a.getHostAddress());
                    }
                    if (lease.local != null) up.countDown();
                }
            };
            cm.requestNetwork(req, cb, new Handler(Looper.getMainLooper()));
            if (!up.await(timeoutSec, TimeUnit.SECONDS)) {
                release();
                throw new Exception("no IMS network from telephony in " + timeoutSec + " s");
            }
            synchronized (lease) { return lease; }
        }

        @Override
        void release() {
            if (cb != null) {
                try { cm.unregisterNetworkCallback(cb); } catch (RuntimeException ignored) { }
                cb = null;
            }
        }

        @Override
        String describe() { return "Android telephony (NET_CAPABILITY_IMS)"; }
    }

    // --- ModemManager (a radio HAL without IMS data calls) -------------------

    static final class ViaModemManager extends ImsNetwork {
        static final String APN = "ims";

        private final Context ctx;
        private final Privilege priv;
        private final ModemManager mm;
        private ImsNetworkAgent agent;
        private Lease lease;

        ViaModemManager(Context ctx, Privilege priv, ModemManager mm) {
            this.ctx = ctx;
            this.priv = priv;
            this.mm = mm;
        }

        @Override
        Lease acquire() throws Exception {
            if (mm.modemIms() == 1)
                Log.w(TAG, "the modem's own IMS stack is on (AT+QCFG=\"ims\"): it may hold the"
                        + " IMS PDN and register this SIM itself");
            ModemManager.Pdn pdn = mm.pdnUp(APN);
            Shell sh = priv.shell();

            // netd brings the link up (setcfg reports EINVAL for the empty
            // IPv4 address, but does) and keeps IPv6 on; the address comes
            // from the network's router advertisement, as on a handset.
            // A new PDN gets a new prefix, but the old addresses stay on the
            // interface; NekoIMS must not pick one the network no longer
            // routes. Cycling IPv6 also sends a fresh router solicitation.
            sh.run("ndc", "interface", "clearaddrs", pdn.iface);
            sh.run("ndc", "interface", "ipv6", pdn.iface, "disable");
            sh.run("ndc", "interface", "ipv6", pdn.iface, "enable");
            sh.run("ndc", "interface", "setcfg", pdn.iface, "up");

            Lease l = new Lease();
            l.iface = pdn.iface;
            l.pcscf.addAll(pdn.pcscf);
            for (int i = 0; i < 40 && l.local == null; ++i) {
                l.local = globalAddress(pdn.iface);
                if (l.local == null) Thread.sleep(250);
            }
            if (l.local == null) throw new Exception(pdn.iface + " got no address from the network");
            NetworkInterface ni = NetworkInterface.getByName(pdn.iface);
            // The network's MTU, which is what it carries: 1430 on AT&T,
            // and it drops anything bigger, whole or fragmented. So big SIP
            // messages go over TCP (main.cpp), whose MSS fits ESP in it.
            l.mtu = pdn.mtu > 0 ? pdn.mtu : ni != null ? ni.getMTU() : 0;
            if (priv != Privilege.SYSTEM && l.mtu > 0)  // else netd sets it from the LinkProperties
                sh.run("ip", "link", "set", pdn.iface, "mtu", String.valueOf(l.mtu));

            if (priv == Privilege.SYSTEM) {
                agent = ImsNetworkAgent.register(ctx, l);
                l.network = agent.network();
            } else {
                route(sh, l);
            }
            lease = l;
            Log.i(TAG, "IMS network: " + l);
            return l;
        }

        @Override
        void release() {
            if (agent != null) {
                agent.close();
                agent = null;
            }
            Shell sh = priv.shell();
            if (priv != Privilege.SYSTEM) {
                unroute(sh);
                sh.run("ip", "-6", "route", "flush", "table", String.valueOf(TABLE));
            }
            mm.pdnDown(APN);
            if (lease != null) sh.run("ndc", "interface", "clearaddrs", lease.iface);
            lease = null;
        }

        @Override
        String describe() { return "ModemManager bearer (" + priv + ")"; }
    }

    // Root mode's routes and rules (no NetworkAgent there, and the app may
    // not use a restricted network): our IMS address, and the P-CSCFs,
    // through the PDN's interface, ahead of netd's rules (10000 and up).
    static final int TABLE = 1777, PRIO = 9000;

    /**
     * Root mode: every global address of the PDN's interface, and the
     * P-CSCFs, through that interface. One su call, so it's quick to redo
     * when the network moves (Wi-Fi calling <-> cellular).
     */
    static void route(Shell sh, Lease l) throws Exception {
        String fam = l.local instanceof Inet6Address ? "-6" : "-4";
        String t = String.valueOf(TABLE), pr = String.valueOf(PRIO);
        StringBuilder sc = new StringBuilder();
        sc.append("ip ").append(fam).append(" route replace default dev ").append(l.iface)
                .append(" table ").append(t).append(" || exit 1\n");
        sc.append(unrouteScript());
        sc.append("for a in $(ip ").append(fam).append(" -o addr show dev ").append(l.iface)
                .append(" scope global | awk '{print $4}' | cut -d/ -f1) ")
                .append(l.local.getHostAddress()).append("; do ip ").append(fam)
                .append(" rule add from $a lookup ").append(t).append(" prio ").append(pr)
                .append(" 2>/dev/null; done\n");
        for (String p : l.pcscf)
            if (p.contains(":") == fam.equals("-6"))
                sc.append("ip ").append(fam).append(" rule add to ").append(p)
                        .append(" lookup ").append(t).append(" prio ").append(pr).append("\n");
        Shell.Result r = sh.run("sh", "-c", sc.toString());
        if (!r.ok()) throw new Exception("routing onto " + l.iface + ": " + r);
    }

    private static String unrouteScript() {
        return "for f in -6 -4; do i=0; while [ $i -lt 64 ] && ip $f rule del prio " + PRIO
                + " 2>/dev/null; do i=$((i+1)); done; done\n";
    }

    static void unroute(Shell sh) {
        sh.run("sh", "-c", unrouteScript());
    }

    // --- root on a stock ROM -------------------------------------------------

    /**
     * The phone's own IMS PDN (telephony brings it up), found by RootHelper;
     * the app's IMS traffic is routed onto it with ip rules.
     */
    static final class ViaRoot extends ImsNetwork {
        private final RootClient root;
        private final Shell sh;
        private volatile Lease lease;
        private Thread watcher;

        ViaRoot(RootClient root, Shell sh) {
            this.root = root;
            this.sh = sh;
        }

        @Override
        Lease acquire() throws Exception {
            // With the phone's own IMS off, nothing else keeps the PDN up.
            root.request("hold");
            JSONObject r = null;
            Exception last = null;
            for (int i = 0; i < 30 && r == null; ++i) {
                try {
                    r = root.request("ims");
                } catch (Exception e) {
                    last = e;
                    Thread.sleep(1000);
                }
            }
            if (r == null) throw new Exception(last.getMessage() + " (after 30 s)");
            Lease l = new Lease();
            l.iface = r.getString("iface");
            l.mtu = r.optInt("mtu");
            List<InetAddress> addrs = new ArrayList<>();
            JSONArray a = r.getJSONArray("addrs");
            for (int i = 0; i < a.length(); ++i) addrs.add(InetAddress.getByName(a.getString(i)));
            for (InetAddress x : addrs)
                if (x instanceof Inet6Address && !x.isLinkLocalAddress()) { l.local = x; break; }
            if (l.local == null && !addrs.isEmpty()) l.local = addrs.get(0);
            if (l.local == null) throw new Exception(l.iface + " has no address");
            JSONArray p = r.getJSONArray("pcscf");
            for (int i = 0; i < p.length(); ++i) l.pcscf.add(p.getString(i));
            route(sh, l);
            lease = l;
            watcher = new Thread(this::watch, "nekoims-ims-watch");
            watcher.setDaemon(true);
            watcher.start();
            return l;
        }

        /**
         * Telephony moves the IMS PDN between Wi-Fi calling (an ePDG tunnel,
         * ipsecN) and cellular (rmnetN), keeping its address: follow it, or
         * our routes point at an interface that is gone.
         */
        private void watch() {
            while (true) {
                try {
                    Thread.sleep(3000);
                } catch (InterruptedException e) {
                    return;
                }
                Lease l = lease;
                if (l == null) return;
                try {
                    JSONObject r = root.request("ims");
                    String iface = r.getString("iface");
                    if (iface.equals(l.iface)) continue;
                    Log.i(TAG, "IMS network moved: " + l.iface + " -> " + iface);
                    l.iface = iface;
                    route(sh, l);
                } catch (Exception e) {
                    Log.d(TAG, "IMS network check: " + e.getMessage());
                }
            }
        }

        @Override
        void release() {
            if (watcher != null) {
                watcher.interrupt();
                watcher = null;
            }
            try { root.request("unhold"); } catch (Exception ignored) { }
            if (lease == null) return;
            unroute(sh);
            sh.run("ip", "-6", "route", "flush", "table", String.valueOf(TABLE));
            sh.run("ip", "-4", "route", "flush", "table", String.valueOf(TABLE));
            lease = null;
        }

        @Override
        String describe() { return "the phone's IMS PDN, routed as root"; }
    }

    // --- helpers -------------------------------------------------------------

    static InetAddress globalAddress(String iface) {
        try {
            NetworkInterface ni = NetworkInterface.getByName(iface);
            if (ni == null) return null;
            List<InetAddress> addrs = new ArrayList<>();
            for (InetAddress a : Collections.list(ni.getInetAddresses())) addrs.add(a);
            List<LinkAddress> none = new ArrayList<>();
            InetAddress best = null;
            for (InetAddress a : addrs) {
                if (a.isLinkLocalAddress() || a.isLoopbackAddress()) continue;
                if (best == null || (a instanceof Inet6Address && !(best instanceof Inet6Address)))
                    best = a;
            }
            return best;
        } catch (Exception e) {
            return null;
        }
    }

    static InetAddress pickAddress(List<LinkAddress> las) {
        InetAddress best = null;
        for (LinkAddress la : las) {
            InetAddress a = la.getAddress();
            if (a.isLinkLocalAddress()) continue;
            if (best == null || (a instanceof Inet6Address && !(best instanceof Inet6Address)))
                best = a;
        }
        return best;
    }

    @SuppressWarnings("unchecked")
    static List<InetAddress> pcscfServers(LinkProperties lp) {
        try {
            Method m = LinkProperties.class.getMethod("getPcscfServers");
            return (List<InetAddress>) m.invoke(lp);
        } catch (Exception e) {
            return new ArrayList<>();
        }
    }
}
