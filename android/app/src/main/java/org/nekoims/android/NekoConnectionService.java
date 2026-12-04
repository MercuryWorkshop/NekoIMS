package org.nekoims.android;

import android.net.Uri;
import android.os.Bundle;
import android.telecom.Connection;
import android.telecom.ConnectionRequest;
import android.telecom.ConnectionService;
import android.telecom.DisconnectCause;
import android.telecom.PhoneAccountHandle;
import android.telecom.TelecomManager;
import android.util.Log;

/** Telecom's view of NekoIMS calls: the system dialer drives them. */
public final class NekoConnectionService extends ConnectionService {
    private static final String TAG = "NekoIMS.CS";

    @Override
    public Connection onCreateOutgoingConnection(PhoneAccountHandle account,
            ConnectionRequest request) {
        Uri address = request.getAddress();
        if (!ImsService.registered()) {
            Log.w(TAG, "outgoing call while not registered");
            return Connection.createFailedConnection(new DisconnectCause(
                    DisconnectCause.ERROR, "NekoIMS is not registered"));
        }
        ImsService.callStarting();
        String uri = Calls.sipUri(address);
        NekoConnection c = new NekoConnection(false);
        c.setAddress(address, TelecomManager.PRESENTATION_ALLOWED);
        c.setDialing();
        String id = Native.dial(uri);
        if (id == null) {
            c.setDisconnected(new DisconnectCause(DisconnectCause.ERROR, "dial failed"));
            c.destroy();
            return c;
        }
        Log.i(TAG, "outgoing " + uri + " as " + id);
        c.attach(id);
        return c;
    }

    @Override
    public Connection onCreateIncomingConnection(PhoneAccountHandle account,
            ConnectionRequest request) {
        Bundle x = request.getExtras();
        String id = x.getString(Calls.EXTRA_CALL_ID);
        String peer = x.getString(Calls.EXTRA_PEER, "");
        ImsService.callStarting();
        NekoConnection c = new NekoConnection(true);
        c.setAddress(peerAddress(peer), TelecomManager.PRESENTATION_ALLOWED);
        String name = x.getString("name");
        if (name != null && !name.isEmpty())
            c.setCallerDisplayName(name, TelecomManager.PRESENTATION_ALLOWED);
        c.setRinging();
        c.attach(id);
        Log.i(TAG, "incoming " + peer + " as " + id);
        return c;
    }

    @Override
    public void onCreateIncomingConnectionFailed(PhoneAccountHandle account,
            ConnectionRequest request) {
        String id = request.getExtras().getString(Calls.EXTRA_CALL_ID);
        Log.w(TAG, "Telecom refused incoming call " + id);
        if (id != null) Native.hangup(id, 486);
    }

    /** tel:+1555... for a sip:+1555...@host (the dialer shows numbers). */
    static Uri peerAddress(String peer) {
        String s = peer.replaceFirst("^sips?:", "").replaceFirst("^tel:", "");
        int at = s.indexOf('@');
        String user = at >= 0 ? s.substring(0, at) : s;
        int semi = user.indexOf(';');
        if (semi >= 0) user = user.substring(0, semi);
        if (user.matches("\\+?[\\d*#]+")) return Uri.fromParts("tel", user, null);
        return Uri.parse(peer);
    }
}
