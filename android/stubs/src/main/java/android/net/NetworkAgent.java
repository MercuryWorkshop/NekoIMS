package android.net;

import android.content.Context;
import android.os.Looper;

/** Signature stub of the @SystemApi class (API 31+). */
public abstract class NetworkAgent {
    public NetworkAgent(Context context, Looper looper, String logTag,
            NetworkCapabilities nc, LinkProperties lp, NetworkScore score,
            NetworkAgentConfig config, NetworkProvider provider) {
        throw new RuntimeException("stub");
    }

    public Network register() { throw new RuntimeException("stub"); }
    public void markConnected() { throw new RuntimeException("stub"); }
    public void unregister() { throw new RuntimeException("stub"); }
    public Network getNetwork() { throw new RuntimeException("stub"); }
    public void sendLinkProperties(LinkProperties lp) { throw new RuntimeException("stub"); }
    public void sendNetworkCapabilities(NetworkCapabilities nc) { throw new RuntimeException("stub"); }
    public void onNetworkUnwanted() {}
}
