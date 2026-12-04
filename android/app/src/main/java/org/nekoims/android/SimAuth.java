package org.nekoims.android;

import android.content.Context;
import android.telephony.TelephonyManager;
import android.util.Base64;
import android.util.Log;

import org.json.JSONException;
import org.json.JSONObject;

/**
 * The SIM for NekoIMS: answers simcard-server queries (type=imsi,
 * type=rand-autn) with the same JSON the HTTP server sends.
 *
 * Android's own API (TelephonyManager.getIccAuthentication) on devices
 * whose radio HAL implements it, ModemManager where it doesn't.
 */
abstract class SimAuth {
    private static final String TAG = "NekoIMS.SIM";

    abstract String imsi() throws Exception;

    /** simcard-server JSON for AUTHENTICATE with RAND/AUTN (hex). */
    abstract String aka(String app, String rand, String autn) throws Exception;

    abstract String describe();

    /** {"ok"|"err", body or error} for Native.simQuery. */
    String[] query(String q) {
        try {
            String type = param(q, "type");
            if ("imsi".equals(type)) {
                String imsi = imsi();
                if (imsi == null) return err("no IMSI");
                return new String[] {"ok", new JSONObject().put("imsi", imsi).toString()};
            }
            if ("rand-autn".equals(type)) {
                String app = param(q, "app");
                return new String[] {"ok", aka(app == null ? "isim" : app,
                        param(q, "rand"), param(q, "autn"))};
            }
            return err("unsupported query " + q);
        } catch (Exception e) {
            Log.w(TAG, q.startsWith("type=rand") ? "AKA failed" : q, e);
            return err(String.valueOf(e.getMessage()));
        }
    }

    private static String[] err(String why) { return new String[] {"err", why}; }

    private static String param(String q, String name) {
        for (String kv : q.split("&")) {
            int eq = kv.indexOf('=');
            if (eq > 0 && kv.substring(0, eq).equals(name)) return kv.substring(eq + 1);
        }
        return null;
    }

    /**
     * The AUTHENTICATE response (TS 31.102 7.1.2): DB, RES, CK, IK on
     * success; DC, AUTS on a resync.
     */
    static String akaJson(byte[] d) throws Exception {
        if (d.length < 2) throw new Exception("empty AUTHENTICATE response");
        JSONObject j = new JSONObject();
        int o = 1;
        if ((d[0] & 0xff) == 0xDB) {
            String[] names = {"res", "ck", "ik"};
            for (String n : names) {
                int len = d[o] & 0xff;
                j.put(n, hex(d, o + 1, len));
                o += 1 + len;
            }
        } else if ((d[0] & 0xff) == 0xDC) {
            String auts = hex(d, 2, d[1] & 0xff);
            j.put("res", auts).put("ck", JSONObject.NULL).put("ik", JSONObject.NULL)
                    .put("auts", auts);
        } else {
            throw new Exception("unexpected AUTHENTICATE response " + hex(d, 0, Math.min(d.length, 8))
                    + (d.length > 8 ? "..." : ""));
        }
        return j.toString();
    }

    static String hex(byte[] b, int off, int len) {
        if (off + len > b.length) throw new IllegalArgumentException("short response");
        StringBuilder s = new StringBuilder();
        for (int i = off; i < off + len; ++i) s.append(String.format("%02x", b[i] & 0xff));
        return s.toString();
    }

    // --- backends ------------------------------------------------------------

    static final class ViaModemManager extends SimAuth {
        private final ModemManager mm;

        ViaModemManager(ModemManager mm) { this.mm = mm; }

        @Override String imsi() { return mm.imsi(); }

        @Override String aka(String app, String rand, String autn) throws Exception {
            return mm.aka(app, rand, autn);
        }

        @Override String describe() { return "ModemManager (AT+CCHO/CGLA)"; }
    }

    /** The platform's API; needs READ_PRIVILEGED_PHONE_STATE (system). */
    static final class ViaTelephony extends SimAuth {
        private final TelephonyManager tm;

        ViaTelephony(Context ctx) {
            tm = ctx.getSystemService(TelephonyManager.class);
        }

        @Override String imsi() { return tm.getSubscriberId(); }

        @Override String aka(String app, String rand, String autn) throws Exception {
            byte[] r = ModemManager.hexBytes(rand), a = ModemManager.hexBytes(autn);
            byte[] in = new byte[2 + r.length + a.length];
            in[0] = (byte) r.length;
            System.arraycopy(r, 0, in, 1, r.length);
            in[1 + r.length] = (byte) a.length;
            System.arraycopy(a, 0, in, 2 + r.length, a.length);
            int appType = "usim".equals(app) ? TelephonyManager.APPTYPE_USIM
                    : TelephonyManager.APPTYPE_ISIM;
            String out = tm.getIccAuthentication(appType, TelephonyManager.AUTHTYPE_EAP_AKA,
                    Base64.encodeToString(in, Base64.NO_WRAP));
            if (out == null && appType == TelephonyManager.APPTYPE_ISIM)
                out = tm.getIccAuthentication(TelephonyManager.APPTYPE_USIM,
                        TelephonyManager.AUTHTYPE_EAP_AKA,
                        Base64.encodeToString(in, Base64.NO_WRAP));
            if (out == null) throw new Exception("getIccAuthentication failed");
            return akaJson(Base64.decode(out, Base64.DEFAULT));
        }

        @Override String describe() { return "TelephonyManager.getIccAuthentication"; }
    }

    /** Root on a stock ROM: the phone service, through RootHelper. */
    static final class ViaRoot extends SimAuth {
        private final RootClient root;
        private String imsi;

        ViaRoot(RootClient root) { this.root = root; }

        @Override String imsi() throws Exception {
            if (imsi == null) imsi = root.request("info").optString("imsi", null);
            return imsi;
        }

        @Override String aka(String app, String rand, String autn) throws Exception {
            JSONObject r = root.request("aka " + app + " " + rand + " " + autn);
            r.remove("ok");
            return r.toString();
        }

        @Override String describe() { return "phone service as root (getIccSimChallengeResponse)"; }
    }

    static JSONObject parse(String json) throws JSONException { return new JSONObject(json); }
}
