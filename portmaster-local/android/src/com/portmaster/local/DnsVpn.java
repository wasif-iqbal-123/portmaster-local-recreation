package com.portmaster.local;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Intent;
import android.net.ConnectivityManager;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkRequest;
import android.net.NetworkCapabilities;
import android.net.VpnService;
import android.os.ParcelFileDescriptor;
import android.system.OsConstants;

import java.io.IOException;
import java.net.InetAddress;
import java.util.LinkedHashMap;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

public final class DnsVpn extends VpnService {
    static final String STOP = "com.portmaster.local.STOP";
    static volatile boolean running;
    static volatile String status = "Stopped";
    private final ScheduledExecutorService checks = Executors.newSingleThreadScheduledExecutor();
    private ConnectivityManager networks;
    private Network current;
    private String servers = "";
    private long revision;
    private boolean tunnel, closed, initialized;
    private int failures;

    private final LinkedHashMap<Network, LinkProperties> physical = new LinkedHashMap<>();
    private final ConnectivityManager.NetworkCallback callback = new ConnectivityManager.NetworkCallback() {
        @Override public void onLinkPropertiesChanged(Network n, LinkProperties props) {
            synchronized (DnsVpn.this) {
                physical.put(n, props);
                selectNetwork();
            }
        }
        @Override public void onCapabilitiesChanged(Network n, NetworkCapabilities caps) {
            synchronized (DnsVpn.this) { selectNetwork(); }
        }
        @Override public void onLost(Network n) {
            synchronized (DnsVpn.this) {
                physical.remove(n);
                selectNetwork();
            }
        }
    };

    // The VPN itself can become the default callback's network during setup.
    // Watch physical networks so establishing the tunnel cannot tear it down.
    private void selectNetwork() {
        if (closed) return;
        Network selected = null;
        int best = -1;
        Network systemDefault = networks.getActiveNetwork();
        for (Network network : physical.keySet()) {
            NetworkCapabilities caps = networks.getNetworkCapabilities(network);
            if (caps == null) continue;
            int score = network.equals(systemDefault) ? 8 : 0;
            if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)) score += 4;
            if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)) score += 2;
            if (network.equals(current)) score++;
            if (score > best) { best = score; selected = network; }
        }
        StringBuilder addresses = new StringBuilder();
        if (selected != null) {
            for (InetAddress address : physical.get(selected).getDnsServers()) {
                addresses.append(address.getHostAddress()).append(' ');
            }
        }
        if (java.util.Objects.equals(current, selected) && servers.contentEquals(addresses)) return;
        release();
        revision++;
        current = selected;
        servers = addresses.toString();
        networks.bindProcessToNetwork(current);
        status = current == null ? "Waiting for a network" : "Checking network DNS";
        if (current != null) checks.execute(this::check);
    }

    @Override public void onCreate() {
        super.onCreate();
        running = true;
        status = "Checking network DNS";
        NotificationManager manager = getSystemService(NotificationManager.class);
        manager.createNotificationChannel(new NotificationChannel("dns", "Local DNS filter", NotificationManager.IMPORTANCE_LOW));
        PendingIntent dashboard = PendingIntent.getActivity(this, 0, new Intent(this, Dashboard.class), PendingIntent.FLAG_IMMUTABLE);
        startForeground(1, new Notification.Builder(this, "dns")
            .setSmallIcon(android.R.drawable.ic_lock_lock).setContentTitle("Portmaster-Local")
            .setContentText("Open to view DNS filtering status").setContentIntent(dashboard).build());
        networks = getSystemService(ConnectivityManager.class);
        NetworkRequest physicalNetworks = new NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN).build();
        networks.registerNetworkCallback(physicalNetworks, callback);
        checks.scheduleWithFixedDelay(this::check, 0, 10, TimeUnit.SECONDS);
    }

    private void check() {
        final long version;
        final String upstream;
        synchronized (this) {
            if (closed || current == null) return;
            version = revision;
            upstream = servers;
        }
        try {
            if (!initialized) initialized = Mobile.init(getFilesDir().getAbsolutePath());
            boolean healthy = initialized && Mobile.healthy(upstream);
            synchronized (this) {
                if (closed || version != revision) return;
                if (!healthy) {
                    if (++failures >= 2 || !tunnel) {
                        release();
                        status = "Using network DNS; retrying automatically";
                    }
                    return;
                }
                failures = 0;
                if (tunnel) return;
                Builder builder = new Builder().setSession("Portmaster-Local DNS").setMtu(1500)
                    .addAddress("198.18.0.1", 32).addDnsServer("198.18.0.2").addRoute("198.18.0.2", 32)
                    .allowFamily(OsConstants.AF_INET6).setBlocking(false).setUnderlyingNetworks(new Network[]{current});
                builder.addDisallowedApplication(getPackageName());
                ParcelFileDescriptor vpn = builder.establish();
                if (vpn == null) { stopSelf(); return; }
                long epoch = Mobile.epoch();
                tunnel = true;
                status = "DNS filter active";
                Thread worker = new Thread(() -> {
                    try (ParcelFileDescriptor descriptor = vpn) { Mobile.serve(descriptor.detachFd(), epoch); }
                    catch (IOException ignored) { }
                    synchronized (DnsVpn.this) {
                        if (version == revision && !closed && tunnel && epoch == activeEpoch) {
                            tunnel = false;
                            status = "Using network DNS; restarting filter";
                        }
                    }
                }, "vpn-tunnel");
                activeEpoch = epoch;
                worker.start();
            }
        } catch (Exception e) {
            synchronized (this) {
                if (!closed && version == revision) {
                    release();
                    status = "Using network DNS; " + e.getMessage();
                }
            }
        }
    }

    private long activeEpoch;
    private void release() {
        if (tunnel) Mobile.epoch();
        tunnel = false;
    }
    private synchronized void stopFiltering() {
        closed = true;
        revision++;
        release();
        status = "Stopped";
        stopForeground(STOP_FOREGROUND_REMOVE);
        stopSelf();
    }

    @Override public int onStartCommand(Intent intent, int flags, int id) {
        if (intent != null && STOP.equals(intent.getAction())) {
            // Android itself holds a binding to an established VPN. Close the
            // tunnel before stopping so that binding can be released.
            stopFiltering();
            return START_NOT_STICKY;
        }
        return START_STICKY;
    }
    @Override public void onRevoke() { stopFiltering(); }
    @Override public void onDestroy() {
        synchronized (this) {
            closed = true;
            revision++;
            release();
        }
        networks.unregisterNetworkCallback(callback);
        networks.bindProcessToNetwork(null);
        checks.shutdownNow();
        running = false;
        status = "Stopped";
        super.onDestroy();
    }
}
