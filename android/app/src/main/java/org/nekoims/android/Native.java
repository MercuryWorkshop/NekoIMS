package org.nekoims.android;

import android.util.Log;

/**
 * libnekoims.so (src/android/jni.cpp). The natives are registered by
 * JNI_OnLoad; the static callbacks below are called from native threads
 * (the libre thread or an AKA worker) and must not call back into native
 * code synchronously.
 */
public final class Native {
    private static final String TAG = "NekoIMS.Native";

    static { System.loadLibrary("nekoims"); }

    // onCall event codes (jni.cpp call_event_code)
    static final int CALL_INCOMING = 0, CALL_OUTGOING = 1, CALL_RINGING = 2,
            CALL_PROGRESS = 3, CALL_ESTABLISHED = 4, CALL_CLOSED = 5, CALL_HOLD = 6,
            CALL_RESUME = 7;

    /** Runs nekoims_main() with args on this thread until it stops. */
    static native int run(String[] args);
    /** Deregisters and makes run() return. */
    static native void stop();
    /** An outgoing call to a SIP URI; its call id, or null. */
    static native String dial(String uri);
    static native boolean answer(String callId);
    /** scode 0: a normal hangup (BYE/CANCEL); else that rejection. */
    static native void hangup(String callId, int scode);
    static native boolean hold(String callId, boolean hold);
    static native void mute(String callId, boolean mute);
    static native void dtmf(String callId, char key);

    /** What the running service provides and wants to hear. */
    interface Host {
        String[] simQuery(String query);
        void onRegistration(boolean registered, String why);
        void onCall(int event, String callId, String peerUri, String peerName, String text);
        void onStarted();
        void onStopped();
        /** {exit status, output} of a root shell command, or null if no root. */
        String[] rootShell(String cmd);
    }

    static volatile Host host;

    private Native() {}

    // --- called from native code ---------------------------------------------

    static String[] simQuery(String query) {
        Host h = host;
        return h != null ? h.simQuery(query) : new String[] {"err", "not running"};
    }

    static int ipsecInstall(String local, String remote, int portC, int portS,
            int serverPortC, int serverPortS, int spiC, int spiS, int serverSpiC,
            int serverSpiS, String alg, String ealg, byte[] ck, byte[] ik, int[] fdsC,
            int[] fdsS, String[] why) {
        return Ipsec.install(local, remote, portC, portS, serverPortC, serverPortS, spiC, spiS,
                serverSpiC, serverSpiS, alg, ealg, ck, ik, fdsC, fdsS, why);
    }

    static void ipsecRemove(int handle) { Ipsec.remove(handle); }

    static boolean ipsecApply(int handle, int fd, boolean clientPort) {
        return Ipsec.apply(handle, fd, clientPort);
    }

    static boolean ipsecNullSupported() { return Ipsec.nullSupported(); }

    static String[] rootShell(String cmd) {
        Host h = host;
        return h != null ? h.rootShell(cmd) : null;
    }

    static void onRegistration(boolean registered, String why) {
        Host h = host;
        if (h != null) h.onRegistration(registered, why);
    }

    static void onCall(int event, String callId, String peerUri, String peerName, String text) {
        Log.d(TAG, "call " + callId + " event " + event + " " + peerUri + " " + text);
        Host h = host;
        if (h != null) h.onCall(event, callId, peerUri, peerName, text);
    }

    static void onStarted() {
        Host h = host;
        if (h != null) h.onStarted();
    }

    static void onStopped() {
        Host h = host;
        if (h != null) h.onStopped();
    }
}
