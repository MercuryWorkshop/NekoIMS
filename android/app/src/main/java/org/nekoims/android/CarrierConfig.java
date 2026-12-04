package org.nekoims.android;

import android.content.Context;
import android.util.Log;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.Iterator;
import java.util.List;

/**
 * NekoIMS's config from the SIM and the carrier bundle (carrier-bundles/,
 * packaged as assets), as tools/mkconfig.py does on Linux: a bundle by
 * IMSI prefix, else the 3GPP-derived home domain.
 */
final class CarrierConfig {
    private static final String TAG = "NekoIMS.Config";
    // Bundle keys copied into the config as they are (mkconfig CONFIG_KEYS).
    private static final String[] CONFIG_KEYS = {"domain", "transport", "pcscf_port",
        "p_access_network_info", "contact_features", "expires", "user_agent", "sms",
        "sec_agree", "aka_app", "audio_codecs"};
    private static final String[] NANP_MCCS = {"302", "310", "311", "312", "313", "314",
        "315", "316"};

    final JSONObject json = new JSONObject();
    String carrier = "?";

    static final class Identity {
        String imsi, imei, msisdn;
        String pani;  // P-Access-Network-Info of the access in use, if known
    }

    static CarrierConfig build(Context ctx, Identity id, ImsNetwork.Lease lease,
            JSONObject overrides) throws Exception {
        if (id.imsi == null || id.imsi.length() < 6) throw new Exception("no IMSI");
        CarrierConfig c = new CarrierConfig();
        String mcc = id.imsi.substring(0, 3);
        JSONObject bundle = bundle(ctx, id.imsi);
        String domain;
        if (bundle != null) {
            c.carrier = bundle.optString("name", id.imsi.substring(0, 6));
            domain = bundle.getString("domain");
        } else {
            String mnc = id.imsi.substring(3, isNanp(mcc) ? 6 : 5);
            c.carrier = "MCC " + mcc + " / MNC " + mnc + " (3GPP)";
            domain = "ims.mnc" + pad3(mnc) + ".mcc" + mcc + ".3gppnetwork.org";
            bundle = new JSONObject();
        }
        JSONObject j = c.json;
        j.put("domain", domain);
        String msisdn = e164(id.msisdn, mcc);
        if (msisdn != null) j.put("msisdn", msisdn);

        // "identity": "isim" operators provision IMSI@impi_domain and an
        // IMSI-based IMPU on the ISIM (AT&T); "usim" ones use the MSISDN.
        j.put("impi", id.imsi + "@" + bundle.optString("impi_domain", domain));
        if ("isim".equals(bundle.optString("identity")))
            j.put("impu", "sip:" + id.imsi + "@" + domain);

        for (String k : CONFIG_KEYS)
            if (bundle.has(k) && !j.has(k)) j.put(k, bundle.get(k));

        // Over LTE the network wants the cell, not the bundle's Wi-Fi
        // (ePDG) value.
        if (id.pani != null) j.put("p_access_network_info", id.pani);
        if (id.imei != null && id.imei.matches("\\d{15}")) j.put("imei", id.imei);

        j.put("simcard_server", "android:");
        j.put("pcscf", lease.pcscf.get(0));
        if (lease.iface != null) j.put("interface", lease.iface);
        j.put("sip_port", 5060);
        j.put("sip_port_s", 5062);

        if (overrides != null) {
            for (Iterator<String> it = overrides.keys(); it.hasNext(); ) {
                String k = it.next();
                j.put(k, overrides.get(k));
            }
        }
        return c;
    }

    File write(Context ctx) throws Exception {
        File f = new File(ctx.getFilesDir(), "nekoims.json");
        try (FileOutputStream out = new FileOutputStream(f)) {
            out.write(json.toString(2).getBytes(StandardCharsets.UTF_8));
        }
        return f;
    }

    /** The bundle for this IMSI's MCC+MNC (6 digits, then 5), or null. */
    private static JSONObject bundle(Context ctx, String imsi) {
        for (int n : new int[] {6, 5}) {
            try (InputStream in = ctx.getAssets().open(imsi.substring(0, n) + ".json")) {
                ByteArrayOutputStream b = new ByteArrayOutputStream();
                byte[] buf = new byte[4096];
                int r;
                while ((r = in.read(buf)) > 0) b.write(buf, 0, r);
                return new JSONObject(b.toString("UTF-8"));
            } catch (java.io.FileNotFoundException e) {
                // try the next length
            } catch (Exception e) {
                Log.w(TAG, "bad bundle for " + imsi.substring(0, n), e);
            }
        }
        return null;
    }

    private static boolean isNanp(String mcc) {
        for (String m : NANP_MCCS) if (m.equals(mcc)) return true;
        return false;
    }

    private static String pad3(String mnc) { return mnc.length() == 2 ? "0" + mnc : mnc; }

    static String e164(String number, String mcc) {
        if (number == null) return null;
        String d = number.replaceAll("[^\\d+]", "");
        if (d.matches("\\+\\d{6,15}")) return d;
        if (d.startsWith("+")) return null;
        if (isNanp(mcc)) {
            if (d.length() == 10) return "+1" + d;
            if (d.length() == 11 && d.startsWith("1")) return "+" + d;
        }
        return null;
    }

    static String firstNumber(List<String> numbers, String mcc) {
        for (String n : numbers) {
            String e = e164(n, mcc);
            if (e != null) return e;
        }
        return null;
    }

    String domain() { return json.optString("domain"); }

    String describeCodecs() {
        return json.optString("audio_codecs", "default");
    }

    static JSONArray strings(String... s) {
        JSONArray a = new JSONArray();
        for (String x : s) a.put(x);
        return a;
    }
}
