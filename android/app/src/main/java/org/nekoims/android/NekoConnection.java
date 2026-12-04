package org.nekoims.android;

import android.telecom.CallAudioState;
import android.telecom.Connection;
import android.telecom.DisconnectCause;
import android.util.Log;

/** One NekoIMS call as a Telecom Connection. Main thread. */
final class NekoConnection extends Connection {
    private static final String TAG = "NekoIMS.Call";

    private final boolean incoming;
    private String id;
    private boolean answered, localHangup, closed;

    NekoConnection(boolean incoming) {
        this.incoming = incoming;
        // Our own audio (AAudio, voice communication), not the modem's.
        setAudioModeIsVoip(true);
        setConnectionCapabilities(CAPABILITY_SUPPORT_HOLD | CAPABILITY_HOLD | CAPABILITY_MUTE);
        setInitializing();
    }

    void attach(String callId) {
        id = callId;
        Calls.put(id, this);
    }

    /** NekoIMS's call events (Native.CALL_*). */
    void onNativeEvent(int ev, String text) {
        switch (ev) {
            case Native.CALL_RINGING:  // 180: no early media, the dialer rings back
                setRingbackRequested(true);
                break;
            case Native.CALL_PROGRESS:  // 183: the network plays it
                setRingbackRequested(false);
                break;
            case Native.CALL_ESTABLISHED:
                answered = true;
                setRingbackRequested(false);
                setActive();
                break;
            case Native.CALL_HOLD:
                break;
            case Native.CALL_RESUME:
                break;
            case Native.CALL_CLOSED:
                close(Calls.cause(text, localHangup, answered, incoming));
                break;
            default:
                break;
        }
    }

    private void close(DisconnectCause cause) {
        if (closed) return;
        closed = true;
        Log.i(TAG, id + " closed: " + cause);
        if (id != null) Calls.remove(id);
        setDisconnected(cause);
        destroy();
    }

    @Override
    public void onAnswer() {
        ImsService.callStarting();
        if (id != null && Native.answer(id)) {
            answered = true;
            setActive();
        }
    }

    @Override
    public void onAnswer(int videoState) { onAnswer(); }

    @Override
    public void onReject() {
        localHangup = true;
        if (id != null) Native.hangup(id, 486);
        close(new DisconnectCause(DisconnectCause.REJECTED));
    }

    @Override
    public void onDisconnect() {
        localHangup = true;
        if (id != null) Native.hangup(id, 0);
        close(new DisconnectCause(DisconnectCause.LOCAL));
    }

    @Override
    public void onAbort() { onDisconnect(); }

    @Override
    public void onHold() {
        if (id != null && Native.hold(id, true)) setOnHold();
    }

    @Override
    public void onUnhold() {
        if (id != null && Native.hold(id, false)) setActive();
    }

    @Override
    public void onPlayDtmfTone(char c) {
        if (id != null) Native.dtmf(id, c);
    }

    @SuppressWarnings("deprecation")
    @Override
    public void onCallAudioStateChanged(CallAudioState state) {
        if (id != null) Native.mute(id, state.isMuted());
    }
}
