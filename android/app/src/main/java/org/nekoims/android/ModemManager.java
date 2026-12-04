package org.nekoims.android;

import android.util.Log;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The modem through ModemManager, for devices whose radio HAL doesn't do
 * IMS data calls or SIM authentication (GloDroid's mm-radio stubs both).
 * Bearers over MM's D-Bus API, AT through its Command API (MM must run
 * with --debug); nothing here talks QMI. Same logic as
 * android/modem/nekoims-modem.sh, which can test it from a shell.
 */
final class ModemManager {
    private static final String TAG = "NekoIMS.MM";

    private final Shell sh;
    private final String mmcli;

    ModemManager(Shell sh) {
        this.sh = sh;
        this.mmcli = new java.io.File("/vendor/bin/mmcli").exists()
                ? "/vendor/bin/mmcli" : "mmcli";
    }

    /** Whether ModemManager is there and has a modem. */
    boolean available() {
        Shell.Result r = sh.run(10, mmcli, "-L");
        return r.ok() && r.out.contains("/Modem/");
    }

    // --- mmcli -K ------------------------------------------------------------

    private Map<String, String> keys(String... what) {
        String[] argv = new String[what.length + 2];
        argv[0] = mmcli;
        System.arraycopy(what, 0, argv, 1, what.length);
        argv[argv.length - 1] = "-K";
        Shell.Result r = sh.run(argv);
        Map<String, String> m = new HashMap<>();
        if (!r.ok()) return m;
        for (String line : r.out.split("\n")) {
            int c = line.indexOf(':');
            if (c < 0) continue;
            String v = line.substring(c + 1).trim();
            if (!v.equals("--")) m.put(line.substring(0, c).trim(), v);
        }
        return m;
    }

    private Map<String, String> modem() { return keys("-m", "any"); }

    /** Values of a list key: "x.value[1]", "x.value[2]", ... */
    private static List<String> values(Map<String, String> m, String key) {
        List<String> out = new ArrayList<>();
        for (int i = 1; m.containsKey(key + ".value[" + i + "]"); ++i)
            out.add(m.get(key + ".value[" + i + "]"));
        if (out.isEmpty() && m.containsKey(key)) out.add(m.get(key));
        return out;
    }

    String imsi() { return keys("-i", "any").get("sim.properties.imsi"); }

    String imei() {
        Map<String, String> m = modem();
        String imei = m.get("modem.3gpp.imei");
        return imei != null ? imei : m.get("modem.generic.equipment-identifier");
    }

    List<String> ownNumbers() { return values(modem(), "modem.generic.own-numbers"); }

    /**
     * P-Access-Network-Info for the serving LTE cell (TS 24.229 7.2A.4),
     * from the 3GPP location (TAC, cell id), or null.
     */
    String eutranPani() {
        Map<String, String> m = keys("-m", "any", "--location-get");
        String op = m.get("modem.location.3gpp.mcc");
        String mnc = m.get("modem.location.3gpp.mnc");
        String tac = m.get("modem.location.3gpp.tac");
        String ci = m.get("modem.location.3gpp.cid");
        if (op == null || mnc == null || tac == null || ci == null) return null;
        try {
            int mcc = Integer.parseInt(op);
            // North American MNCs are three digits; elsewhere as reported.
            int mncLen = mcc >= 310 && mcc <= 316 ? 3 : Math.max(2, mnc.length());
            String mncs = String.format(Locale.US, "%0" + mncLen + "d", Integer.parseInt(mnc));
            long t = Long.parseLong(tac, 16), c = Long.parseLong(ci, 16);
            return String.format(Locale.US,
                    "3GPP-E-UTRAN-FDD;utran-cell-id-3gpp=%s%s%04X%07X",
                    op, mncs, t, c);
        } catch (NumberFormatException e) {
            return null;
        }
    }

    // --- AT ------------------------------------------------------------------

    /** An AT command's response body, or null on error. */
    String at(String cmd) {
        Shell.Result r = sh.run(mmcli, "-m", "any", "--command=" + cmd);
        if (!r.ok()) {
            Log.d(TAG, cmd + ": " + r);
            return null;
        }
        String s = r.out.trim();
        if (s.startsWith("response: '")) s = s.substring(11);
        if (s.endsWith("'")) s = s.substring(0, s.length() - 1);
        return s;
    }

    /** The modem's own IMS stack: 2 when forced off (Quectel AT+QCFG). */
    int modemIms() {
        String r = at("AT+QCFG=\"ims\"");
        Matcher m = r == null ? null : Pattern.compile("\"ims\",(\\d)").matcher(r);
        return m != null && m.find() ? Integer.parseInt(m.group(1)) : -1;
    }

    // --- IMS PDN -------------------------------------------------------------

    static final class Pdn {
        String iface;
        int cid;
        String bearer;
        int mtu;  // the network's (PCO), or 0
        final List<String> pcscf = new ArrayList<>();
    }

    /** The PDP context (cid) the modem has for apn, or -1. */
    private int cidFor(String apn) {
        String r = at("AT+CGDCONT?");
        if (r == null) return -1;
        Matcher m = Pattern.compile("\\+CGDCONT: *(\\d+),\"[A-Z0-9]*\",\"([^\"]*)\"")
                .matcher(r);
        while (m.find())
            if (m.group(2).equalsIgnoreCase(apn)) return Integer.parseInt(m.group(1));
        return -1;
    }

    private String bearerFor(String apn) {
        for (String path : values(modem(), "modem.generic.bearers")) {
            String b = path.substring(path.lastIndexOf('/') + 1);
            if (apn.equals(keys("-b", b).get("bearer.properties.apn"))) return b;
        }
        return null;
    }

    /**
     * Connects the IMS PDN; the interface is left to the caller (its
     * address comes from the network's router advertisement).
     */
    Pdn pdnUp(String apn) throws Exception {
        Pdn pdn = new Pdn();
        // The bearer must use the modem's own context for the APN: on any
        // other, +CGCONTRDP (the P-CSCFs) doesn't report it.
        pdn.cid = cidFor(apn);
        if (pdn.cid < 0) throw new Exception("no PDP context for APN " + apn);

        String b = bearerFor(apn);
        if (b != null && !String.valueOf(pdn.cid).equals(
                keys("-b", b).get("bearer.properties.profile-id"))) {
            sh.run(mmcli, "-b", b, "--disconnect");
            sh.run(mmcli, "-m", "any", "--delete-bearer=" + b);
            b = null;
        }
        if (b == null) {
            Shell.Result r = sh.run(mmcli, "-m", "any", "--create-bearer=apn=" + apn
                    + ",ip-type=ipv4v6,apn-type=ims,profile-id=" + pdn.cid
                    + ",multiplex=none");
            if (!r.ok()) throw new Exception("creating the " + apn + " bearer: " + r);
            b = bearerFor(apn);
            if (b == null) throw new Exception("no bearer for " + apn);
        }
        Map<String, String> k = keys("-b", b);
        if (!"yes".equals(k.get("bearer.status.connected"))) {
            Shell.Result r = sh.run(90, mmcli, "-b", b, "--connect");
            if (!r.ok()) throw new Exception("connecting the " + apn + " bearer: " + r);
            k = keys("-b", b);
        }
        pdn.bearer = b;
        pdn.iface = k.get("bearer.status.interface");
        if (pdn.iface == null) throw new Exception("bearer " + b + " has no interface");
        for (String key : new String[] {"bearer.ipv6-config.mtu", "bearer.ipv4-config.mtu"}) {
            String v = k.get(key);
            if (pdn.mtu == 0 && v != null && v.matches("\\d+")) pdn.mtu = Integer.parseInt(v);
        }

        // +CGCONTRDP: cid,bearer,apn,addr,gw,dns1,dns2,pcscf1,pcscf2
        String r = at("AT+CGCONTRDP=" + pdn.cid);
        if (r != null) {
            for (String line : r.split("\n")) {
                if (!line.startsWith("+CGCONTRDP:")) continue;
                String[] f = line.split(",", -1);
                for (int i = 7; i < Math.min(f.length, 9); ++i) {
                    String a = dottedIp(f[i].trim());
                    if (a != null && !pdn.pcscf.contains(a)) pdn.pcscf.add(a);
                }
            }
        }
        Log.i(TAG, "IMS PDN up: " + pdn.iface + " cid " + pdn.cid + ", P-CSCF " + pdn.pcscf);
        return pdn;
    }

    void pdnDown(String apn) {
        String b = bearerFor(apn);
        if (b == null) return;
        sh.run(mmcli, "-b", b, "--disconnect");
        sh.run(mmcli, "-m", "any", "--delete-bearer=" + b);
    }

    /** A 27.007 dotted address (4 or 16 bytes) as text, or null. */
    static String dottedIp(String d) {
        String[] p = d.split("\\.");
        if (p.length == 4 && !d.isEmpty()) return d;
        if (p.length != 16) return null;
        StringBuilder b = new StringBuilder();
        for (int i = 0; i < 16; i += 2) {
            if (i > 0) b.append(':');
            b.append(Integer.toHexString((Integer.parseInt(p[i]) << 8) | Integer.parseInt(p[i + 1])));
        }
        return b.toString();
    }

    // --- IMS AKA -------------------------------------------------------------

    private static final String USIM = "A0000000871002", ISIM = "A0000000871004";

    /** The full AID of the card's first ISIM or USIM (EF_DIR via +CUAD). */
    private String aid(String prefix) {
        String r = at("AT+CUAD");
        if (r == null) return null;
        Matcher m = Pattern.compile("61[0-9A-Fa-f]{2}4F([0-9A-Fa-f]{2})").matcher(r);
        while (m.find()) {
            int len = Integer.parseInt(m.group(1), 16) * 2;
            if (m.end() + len > r.length()) break;
            String aid = r.substring(m.end(), m.end() + len).toUpperCase(Locale.US);
            if (aid.startsWith(prefix)) return aid;
        }
        return null;
    }

    /** +CGLA on a logical channel; response hex (data and SW), or null. */
    private String cgla(int ch, String apdu) {
        String r = at("AT+CGLA=" + ch + "," + apdu.length() + ",\"" + apdu + "\"");
        if (r == null) return null;
        Matcher m = Pattern.compile("\\+CGLA: *\\d+,\"([0-9A-Fa-f]*)\"").matcher(r);
        return m.find() ? m.group(1).toUpperCase(Locale.US) : null;
    }

    /**
     * AUTHENTICATE (3G context) on the ISIM, or the USIM when the card has no
     * ISIM or app is "usim", on a logical channel of its own (27.007
     * +CCHO/+CGLA/+CCHC), so ModemManager's basic-channel use is left alone.
     * Returns the simcard-server JSON: res/ck/ik, or auts on a resync.
     */
    String aka(String app, String rand, String autn) throws Exception {
        rand = rand.toUpperCase(Locale.US);
        autn = autn.toUpperCase(Locale.US);
        if (rand.length() != 32 || autn.length() != 32)
            throw new Exception("RAND and AUTN must be 16 bytes");
        String aid = "usim".equals(app) ? null : aid(ISIM);
        if (aid == null) aid = aid(USIM);
        if (aid == null) throw new Exception("no ISIM or USIM on the card");

        String r = at("AT+CCHO=\"" + aid + "\"");
        Matcher m = r == null ? null : Pattern.compile("\\+CCHO: *(\\d+)").matcher(r);
        if (m == null || !m.find()) throw new Exception("cannot open a logical channel");
        int ch = Integer.parseInt(m.group(1));
        String resp;
        try {
            String cla = String.format(Locale.US, "%02X", ch < 4 ? ch : 0x40 + ch - 4);
            resp = cgla(ch, cla + "88008122" + "10" + rand + "10" + autn + "00");
            if (resp != null && resp.length() == 4 && resp.startsWith("61"))
                resp = cgla(ch, cla + "C00000" + resp.substring(2));
        } finally {
            at("AT+CCHC=" + ch);
        }
        if (resp == null || resp.length() < 4) throw new Exception("AUTHENTICATE failed");

        String sw = resp.substring(resp.length() - 4);
        String data = resp.substring(0, resp.length() - 4);
        if (sw.equals("9862")) throw new Exception("MAC failure: the network's AUTN was rejected");
        if (!sw.equals("9000")) throw new Exception("AUTHENTICATE SW " + sw);
        return SimAuth.akaJson(hexBytes(data));
    }

    static byte[] hexBytes(String h) {
        byte[] b = new byte[h.length() / 2];
        for (int i = 0; i < b.length; ++i)
            b[i] = (byte) Integer.parseInt(h.substring(2 * i, 2 * i + 2), 16);
        return b;
    }
}
