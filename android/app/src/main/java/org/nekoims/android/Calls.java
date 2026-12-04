package org.nekoims.android;

import android.content.ComponentName;
import android.content.Context;
import android.net.Uri;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.Process;
import android.telecom.DisconnectCause;
import android.telecom.PhoneAccount;
import android.telecom.PhoneAccountHandle;
import android.telecom.TelecomManager;
import android.util.Log;

import java.util.HashMap;
import java.util.Map;

/**
 * NekoIMS as a Telecom calling account (a call provider the system dialer
 * places calls through), and its calls by NekoIMS call id. Main thread.
 */
final class Calls {
    private static final String TAG = "NekoIMS.Calls";
    static final String ACCOUNT_ID = "ims";
    static final String EXTRA_CALL_ID = "org.nekoims.CALL_ID";
    static final String EXTRA_PEER = "org.nekoims.PEER";

    private static final Handler main = new Handler(Looper.getMainLooper());
    private static final Map<String, NekoConnection> byId = new HashMap<>();
    static volatile String domain;  // for sip:<number>@domain

    static PhoneAccountHandle handle(Context ctx) {
        return new PhoneAccountHandle(new ComponentName(ctx, NekoConnectionService.class),
                ACCOUNT_ID);
    }

    /** Registers the account; enables it where the app may (system, root). */
    static void registerAccount(Context ctx, String msisdn, String label) {
        TelecomManager tm = ctx.getSystemService(TelecomManager.class);
        PhoneAccountHandle h = handle(ctx);
        PhoneAccount.Builder b = PhoneAccount.builder(h, label)
                .setCapabilities(PhoneAccount.CAPABILITY_CALL_PROVIDER)
                .setShortDescription("NekoIMS")
                .addSupportedUriScheme(PhoneAccount.SCHEME_TEL)
                .addSupportedUriScheme(PhoneAccount.SCHEME_SIP);
        if (msisdn != null) b.setAddress(Uri.fromParts(PhoneAccount.SCHEME_TEL, msisdn, null));
        tm.registerPhoneAccount(b.build());

        Privilege p = Privilege.get();
        if (p == Privilege.SYSTEM) {
            try {
                TelecomManager.class.getMethod("enablePhoneAccount", PhoneAccountHandle.class,
                        boolean.class).invoke(tm, h, true);
            } catch (Exception e) {
                Log.w(TAG, "enablePhoneAccount", e);
            }
        } else if (p == Privilege.ROOT) {
            ComponentName c = h.getComponentName();
            p.shell().run("telecom", "set-phone-account-enabled", c.flattenToString(),
                    ACCOUNT_ID, String.valueOf(Process.myUserHandle().hashCode()));
        }
    }

    static void unregisterAccount(Context ctx) {
        ctx.getSystemService(TelecomManager.class).unregisterPhoneAccount(handle(ctx));
    }

    /** A dialed number or address as the SIP URI NekoIMS calls. */
    static String sipUri(Uri address) {
        String s = address.getSchemeSpecificPart();
        if (PhoneAccount.SCHEME_SIP.equals(address.getScheme()))
            return s.contains("@") ? "sip:" + s : "sip:" + s + "@" + domain;
        String n = s.replaceAll("[^\\d+*#]", "");
        if (n.matches("\\d{10}")) n = "+1" + n;  // NANP, as dialed locally
        else if (n.matches("1\\d{10}")) n = "+" + n;
        return "sip:" + n + "@" + domain + ";user=phone";
    }

    static void put(String id, NekoConnection c) { byId.put(id, c); }

    static void remove(String id) { byId.remove(id); }

    /** From Native.Host.onCall (a native thread): onto the main thread. */
    static void onEvent(Context ctx, int ev, String id, String peer, String name, String text) {
        main.post(() -> dispatch(ctx, ev, id, peer, name, text));
    }

    private static void dispatch(Context ctx, int ev, String id, String peer, String name,
            String text) {
        NekoConnection c = byId.get(id);
        switch (ev) {
            case Native.CALL_INCOMING: {
                if (c != null) return;
                Bundle extras = new Bundle();
                extras.putString(EXTRA_CALL_ID, id);
                extras.putString(EXTRA_PEER, peer);
                extras.putString("name", name);
                try {
                    ctx.getSystemService(TelecomManager.class)
                            .addNewIncomingCall(handle(ctx), extras);
                } catch (SecurityException e) {
                    // Account not enabled: nothing can ring.
                    Log.w(TAG, "incoming call " + peer + " but the calling account is off", e);
                    Native.hangup(id, 480);
                }
                return;
            }
            default:
                if (c != null) c.onNativeEvent(ev, text);
        }
    }

    static DisconnectCause cause(String text, boolean local, boolean answered, boolean incoming) {
        String t = text == null ? "" : text.trim();
        if (local) return new DisconnectCause(DisconnectCause.LOCAL);
        // baresip's close text starts with the SIP status, e.g. "486 Busy Here"
        int code = t.matches("^[1-6]\\d\\d\\b.*") ? Integer.parseInt(t.substring(0, 3)) : 0;
        if (code == 486 || code == 600) return new DisconnectCause(DisconnectCause.BUSY, t);
        if (incoming && !answered) return new DisconnectCause(DisconnectCause.MISSED);
        if (!answered && code >= 400) return new DisconnectCause(DisconnectCause.ERROR, t);
        return new DisconnectCause(DisconnectCause.REMOTE);
    }
}
