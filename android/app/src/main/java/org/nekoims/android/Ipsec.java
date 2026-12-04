package org.nekoims.android;

import android.content.Context;
import android.net.IpSecAlgorithm;
import android.net.IpSecManager;
import android.net.IpSecTransform;
import android.os.ParcelFileDescriptor;
import android.util.Log;
import android.util.SparseArray;

import java.io.Closeable;
import java.io.IOException;
import java.net.InetAddress;
import java.util.ArrayList;
import java.util.List;

/**
 * IMS IPsec (TS 33.203 7) with IpSecManager: transport-mode transforms on
 * NekoIMS's own SIP sockets, which needs no privilege. Per registration:
 *
 *   our client port: out to the P-CSCF's port-s (its spi-s),
 *                    in  from its port-s (our spi-c)
 *   our server port: out to the P-CSCF's port-c (its spi-c),
 *                    in  from its port-c (our spi-s)
 *
 * Keys (Annex I): hmac-md5-96 IK, hmac-sha-1-96 IK || 32 zero bits,
 * aes-cbc CK.
 */
final class Ipsec {
    private static final String TAG = "NekoIMS.IPsec";
    // The kernel's name; IpSecAlgorithm keeps it hidden on most releases.
    private static final String CRYPT_NULL = "ecb(cipher_null)";

    private static Context ctx;
    private static final SparseArray<Set> sets = new SparseArray<>();
    private static int next = 1;

    static void init(Context c) { ctx = c.getApplicationContext(); }

    /** Whether this platform builds transforms with ealg=null. */
    static boolean nullSupported() {
        try {
            new IpSecAlgorithm(CRYPT_NULL, new byte[0]);
            return true;
        } catch (RuntimeException e) {
            return false;
        }
    }

    private static final class Set implements Closeable {
        final List<IpSecManager.SecurityParameterIndex> spis = new ArrayList<>();
        final List<IpSecTransform> transforms = new ArrayList<>();
        final List<ParcelFileDescriptor> sockets = new ArrayList<>();
        IpSecTransform[] client, server;  // {out, in} for each of our ports

        @Override
        public void close() {
            IpSecManager ipsec = ctx.getSystemService(IpSecManager.class);
            for (ParcelFileDescriptor p : sockets) {
                try {
                    ipsec.removeTransportModeTransforms(p.getFileDescriptor());
                } catch (IOException e) {
                    Log.w(TAG, "removing transforms", e);
                }
                try { p.close(); } catch (IOException ignored) { }
            }
            for (IpSecTransform t : transforms) t.close();
            for (IpSecManager.SecurityParameterIndex s : spis) s.close();
        }
    }

    static synchronized int install(String local, String remote, int portC, int portS,
            int serverPortC, int serverPortS, int spiC, int spiS, int serverSpiC,
            int serverSpiS, String alg, String ealg, byte[] ck, byte[] ik,
            int[] fdsC, int[] fdsS, String[] why) {
        Set set = new Set();
        try {
            IpSecManager ipsec = ctx.getSystemService(IpSecManager.class);
            InetAddress l = InetAddress.getByName(local), r = InetAddress.getByName(remote);

            IpSecAlgorithm auth;
            if ("hmac-sha-1-96".equals(alg)) {
                byte[] k = new byte[20];
                System.arraycopy(ik, 0, k, 0, ik.length);
                auth = new IpSecAlgorithm(IpSecAlgorithm.AUTH_HMAC_SHA1, k, 96);
            } else {
                auth = new IpSecAlgorithm(IpSecAlgorithm.AUTH_HMAC_MD5, ik, 96);
            }
            IpSecAlgorithm crypt = "aes-cbc".equals(ealg)
                    ? new IpSecAlgorithm(IpSecAlgorithm.CRYPT_AES_CBC, ck)
                    : new IpSecAlgorithm(CRYPT_NULL, new byte[0]);

            // Client port: out with the P-CSCF's spi-s, in with our spi-c.
            IpSecTransform outC = transform(ipsec, set, auth, crypt, l, r, serverSpiS);
            IpSecTransform inC = transform(ipsec, set, auth, crypt, r, l, spiC);
            // Server port: out with its spi-c, in with our spi-s.
            IpSecTransform outS = transform(ipsec, set, auth, crypt, l, r, serverSpiC);
            IpSecTransform inS = transform(ipsec, set, auth, crypt, r, l, spiS);

            set.client = new IpSecTransform[] {outC, inC};
            set.server = new IpSecTransform[] {outS, inS};
            apply(ipsec, set, fdsC, outC, inC);
            apply(ipsec, set, fdsS, outS, inS);

            // Debug builds only, with files/debug: to check ESP offline.
            if (BuildConfig.DEBUG && new java.io.File(ctx.getFilesDir(), "debug").exists())
                Log.d(TAG, "keys ck=" + SimAuth.hex(ck, 0, ck.length) + " ik="
                        + SimAuth.hex(ik, 0, ik.length));
            int h = next++;
            sets.put(h, set);
            Log.i(TAG, String.format("set %d: %s/%s, %s:%d/%d <-> %s:%d/%d, %d+%d sockets",
                    h, alg, ealg, local, portC, portS, remote, serverPortS, serverPortC,
                    fdsC.length, fdsS.length));
            return h;
        } catch (Exception e) {
            Log.w(TAG, "install failed", e);
            why[0] = e.toString();
            set.close();
            return 0;
        }
    }

    /** One SA: src -> dst with spi (allocated at dst, ours or the P-CSCF's). */
    private static IpSecTransform transform(IpSecManager ipsec, Set set,
            IpSecAlgorithm auth, IpSecAlgorithm crypt, InetAddress src, InetAddress dst,
            int spi) throws Exception {
        IpSecManager.SecurityParameterIndex s = ipsec.allocateSecurityParameterIndex(dst, spi);
        set.spis.add(s);
        IpSecTransform t = new IpSecTransform.Builder(ctx)
                .setAuthentication(auth)
                .setEncryption(crypt)
                .buildTransportModeTransform(src, s);
        set.transforms.add(t);
        return t;
    }

    private static void apply(IpSecManager ipsec, Set set, int[] fds,
            IpSecTransform out, IpSecTransform in) throws IOException {
        for (int fd : fds) {
            // A dup of NekoIMS's socket: the transforms are the socket's,
            // and the dup lets us remove them later.
            ParcelFileDescriptor p = ParcelFileDescriptor.fromFd(fd);
            set.sockets.add(p);
            ipsec.applyTransportModeTransform(p.getFileDescriptor(),
                    IpSecManager.DIRECTION_OUT, out);
            ipsec.applyTransportModeTransform(p.getFileDescriptor(),
                    IpSecManager.DIRECTION_IN, in);
        }
    }

    /**
     * A new outgoing TCP socket from one of the protected ports, before it
     * connects (so the SYN is covered). The transforms stay on the socket
     * for its life; it isn't kept, so it closes when NekoIMS closes it.
     */
    static synchronized boolean apply(int handle, int fd, boolean clientPort) {
        Set set = sets.get(handle);
        if (set == null) return false;
        IpSecTransform[] t = clientPort ? set.client : set.server;
        IpSecManager ipsec = ctx.getSystemService(IpSecManager.class);
        try (ParcelFileDescriptor p = ParcelFileDescriptor.fromFd(fd)) {
            ipsec.applyTransportModeTransform(p.getFileDescriptor(),
                    IpSecManager.DIRECTION_OUT, t[0]);
            ipsec.applyTransportModeTransform(p.getFileDescriptor(),
                    IpSecManager.DIRECTION_IN, t[1]);
            Log.i(TAG, "set " + handle + ": TCP socket from the " + (clientPort ? "client" : "server")
                    + " port protected");
            return true;
        } catch (IOException e) {
            Log.w(TAG, "protecting a TCP socket", e);
            return false;
        }
    }

    static synchronized void remove(int handle) {
        Set set = sets.get(handle);
        if (set == null) return;
        sets.remove(handle);
        set.close();
        Log.i(TAG, "set " + handle + " removed");
    }

    static synchronized void removeAll() {
        for (int i = 0; i < sets.size(); ++i) sets.valueAt(i).close();
        sets.clear();
    }
}
