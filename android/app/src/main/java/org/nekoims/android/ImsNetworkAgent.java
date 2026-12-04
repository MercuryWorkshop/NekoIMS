package org.nekoims.android;

import android.content.Context;
import android.net.IpPrefix;
import android.net.ConnectivityManager;
import android.net.LinkAddress;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkAgent;
import android.net.NetworkAgentConfig;
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;
import android.net.NetworkScore;
import android.net.RouteInfo;
import android.os.Looper;
import android.util.Log;

import java.lang.reflect.Constructor;
import java.lang.reflect.Method;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

/**
 * The ModemManager IMS PDN as an Android network (system flavor only:
 * NETWORK_FACTORY). Like the platform's own IMS network: cellular, IMS,
 * restricted, no internet, so it's never anyone's default and only
 * privileged apps (us) can use it. ConnectivityService and netd then do
 * the routing, and NekoIMS binds to it like to any other network.
 */
final class ImsNetworkAgent extends NetworkAgent {
    private static final String TAG = "NekoIMS.Agent";
    private static final int TYPE_MOBILE_IMS = 11;  // ConnectivityManager's legacy type

    private Network network;
    private ConnectivityManager cm;
    private ConnectivityManager.NetworkCallback hold;

    private ImsNetworkAgent(Context ctx, NetworkCapabilities nc, LinkProperties lp,
            NetworkScore score, NetworkAgentConfig config) {
        super(ctx, Looper.getMainLooper(), TAG, nc, lp, score, config, null);
    }

    static ImsNetworkAgent register(Context ctx, ImsNetwork.Lease l) throws Exception {
        LinkProperties lp = linkProperties(l);
        NetworkCapabilities nc = capabilities();
        NetworkAgentConfig config = new NetworkAgentConfig.Builder()
                .setLegacyType(TYPE_MOBILE_IMS)
                .setLegacyTypeName("MOBILE_IMS")
                .build();
        ImsNetworkAgent a = new ImsNetworkAgent(ctx, nc, lp,
                new NetworkScore.Builder().build(), config);
        a.network = a.register();
        a.markConnected();
        Log.i(TAG, "registered " + a.network + ": " + lp);
        try {
            a.holdAndWait(ctx, nc);
        } catch (Exception e) {
            a.close();
            throw e;
        }
        return a;
    }

    /**
     * A request this network satisfies keeps it wanted (else
     * ConnectivityService tears it down), and its onAvailable says the
     * network is connected in netd, so processes can bind to it.
     */
    private void holdAndWait(Context ctx, NetworkCapabilities nc) throws Exception {
        cm = ctx.getSystemService(ConnectivityManager.class);
        NetworkRequest req = new NetworkRequest.Builder()
                .addTransportType(NetworkCapabilities.TRANSPORT_CELLULAR)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_IMS)
                .removeCapability(NetworkCapabilities.NET_CAPABILITY_NOT_RESTRICTED)
                .removeCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .removeCapability(NetworkCapabilities.NET_CAPABILITY_TRUSTED)
                .removeCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                .build();
        CountDownLatch up = new CountDownLatch(1);
        hold = new ConnectivityManager.NetworkCallback() {
            @Override
            public void onAvailable(Network n) {
                Log.i(TAG, "request satisfied by " + n);
                if (n.equals(network)) up.countDown();
            }
        };
        cm.requestNetwork(req, hold);
        if (!up.await(15, TimeUnit.SECONDS))
            throw new Exception("ConnectivityService did not bring up " + network);
    }

    Network network() { return network; }

    void close() {
        if (hold != null) {
            try { cm.unregisterNetworkCallback(hold); } catch (RuntimeException ignored) {}
            hold = null;
        }
        try {
            unregister();
        } catch (RuntimeException e) {
            Log.w(TAG, "unregister", e);
        }
    }

    @Override
    public void onNetworkUnwanted() {
        // Our own request keeps it wanted; if that goes, so does NekoIMS.
        Log.i(TAG, "network unwanted");
    }

    private static NetworkCapabilities capabilities() throws Exception {
        // NetworkCapabilities.Builder is a system API (reflection: the SDK's
        // android.jar doesn't have it, and a stub can't add a nested class
        // to a public one).
        Class<?> b = Class.forName("android.net.NetworkCapabilities$Builder");
        Object nb = b.getConstructor().newInstance();
        Method addT = b.getMethod("addTransportType", int.class);
        Method addC = b.getMethod("addCapability", int.class);
        Method rmC = b.getMethod("removeCapability", int.class);
        addT.invoke(nb, NetworkCapabilities.TRANSPORT_CELLULAR);
        int[] caps = {
            NetworkCapabilities.NET_CAPABILITY_IMS,
            NetworkCapabilities.NET_CAPABILITY_NOT_ROAMING,
            NetworkCapabilities.NET_CAPABILITY_NOT_CONGESTED,
            NetworkCapabilities.NET_CAPABILITY_NOT_SUSPENDED,
            28,  // NET_CAPABILITY_NOT_VCN_MANAGED (SystemApi)
            NetworkCapabilities.NET_CAPABILITY_TRUSTED,
            NetworkCapabilities.NET_CAPABILITY_NOT_VPN,
        };
        for (int c : caps) addC.invoke(nb, c);
        rmC.invoke(nb, NetworkCapabilities.NET_CAPABILITY_NOT_RESTRICTED);
        rmC.invoke(nb, NetworkCapabilities.NET_CAPABILITY_INTERNET);
        return (NetworkCapabilities) b.getMethod("build").invoke(nb);
    }

    private static LinkProperties linkProperties(ImsNetwork.Lease l) throws Exception {
        LinkProperties lp = new LinkProperties();
        lp.setInterfaceName(l.iface);
        int prefix = l.local instanceof Inet6Address ? 64 : 32;
        Constructor<LinkAddress> lac =
                LinkAddress.class.getConstructor(InetAddress.class, int.class);
        List<LinkAddress> addrs = new ArrayList<>();
        addrs.add(lac.newInstance(l.local, prefix));
        lp.setLinkAddresses(addrs);
        // Point-to-point: a default route through the interface, no gateway.
        String any = l.local instanceof Inet6Address ? "::" : "0.0.0.0";
        // RouteInfo(IpPrefix, InetAddress, String, int) is a SystemApi.
        Object prefix0 = IpPrefix.class.getConstructor(InetAddress.class, int.class)
                .newInstance(InetAddress.getByName(any), 0);
        lp.addRoute(RouteInfo.class.getConstructor(IpPrefix.class, InetAddress.class,
                String.class, int.class).newInstance(prefix0, null, l.iface,
                RouteInfo.RTN_UNICAST));
        if (l.mtu > 0) lp.setMtu(l.mtu);
        try {
            List<InetAddress> pcscf = new ArrayList<>();
            for (String p : l.pcscf) pcscf.add(InetAddress.getByName(p));
            LinkProperties.class.getMethod("setPcscfServers", java.util.Collection.class)
                    .invoke(lp, pcscf);
        } catch (Exception e) {
            Log.d(TAG, "no setPcscfServers", e);
        }
        return lp;
    }
}
