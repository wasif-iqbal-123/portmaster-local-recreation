package com.portmaster.local;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.VpnService;
import android.util.Log;

public final class StartOnBoot extends BroadcastReceiver {
    @Override public void onReceive(Context context, Intent intent) {
        String action = intent.getAction();
        if ((!Intent.ACTION_BOOT_COMPLETED.equals(action) && !Intent.ACTION_MY_PACKAGE_REPLACED.equals(action))
            || !DnsVpn.requested(context) || DnsVpn.running) return;

        // Respect a VPN that's already active. Android may start its Always-on
        // VPN independently of this receiver.
        ConnectivityManager connectivity = context.getSystemService(ConnectivityManager.class);
        Network network = connectivity.getActiveNetwork();
        NetworkCapabilities caps = network == null ? null : connectivity.getNetworkCapabilities(network);
        if (caps != null && caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return;

        try {
            if (VpnService.prepare(context) == null) {
                context.startForegroundService(new Intent(context, DnsVpn.class));
            }
        } catch (IllegalStateException | SecurityException error) {
            Log.w("PortmasterLocal", "Android denied automatic VPN startup", error);
        }
    }
}
