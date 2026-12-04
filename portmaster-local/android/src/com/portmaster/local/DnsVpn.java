package com.portmaster.local;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Intent;
import android.net.ConnectivityManager;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;
import android.net.VpnService;
import android.os.Build;
import android.os.ParcelFileDescriptor;
import android.util.Log;

import java.io.IOException;
import java.net.InetAddress;
import java.util.LinkedHashMap;
import java.util.Objects;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

public final class DnsVpn extends VpnService {
    static final String STOP = "com.portmaster.local.STOP";
    private static final String CHANNEL = "dns";
    private static final int NOTIFICATION = 1;
    static volatile boolean running;
    static volatile boolean active;
    static volatile String status = "Protection off";

    private final ScheduledExecutorService checks = Executors.newSingleThreadScheduledExecutor();
    private final LinkedHashMap<Network, LinkProperties> physical = new LinkedHashMap<>();
    private ConnectivityManager networks;
    private Network current;
    private String servers = "";
    private boolean strictPrivateDns;
    private long revision;
    private long activeEpoch;
    private volatile boolean closed;
    private int failures;
    private ParcelFileDescriptor tunnel;

    private final ConnectivityManager.NetworkCallback callback = new ConnectivityManager.NetworkCallback() {
        @Override public void onLinkPropertiesChanged(Network network, LinkProperties links) {
            synchronized (DnsVpn.this) {
                physical.put(network, links);
                selectNetwork();
            }
        }
        @Override public void onCapabilitiesChanged(Network network, NetworkCapabilities caps) {
            synchronized (DnsVpn.this) { selectNetwork(); }
        }
        @Override public void onLost(Network network) {
            synchronized (DnsVpn.this) {
                physical.remove(network);
                selectNetwork();
            }
        }
    };

    @Override public void onCreate() {
        super.onCreate();
        networks = getSystemService(ConnectivityManager.class);
        NotificationManager manager = getSystemService(NotificationManager.class);
        manager.createNotificationChannel(new NotificationChannel(CHANNEL, "Local DNS filter", NotificationManager.IMPORTANCE_LOW));
        running = true;
        status = "Checking network DNS";
        startForeground(NOTIFICATION, notification());
        NetworkRequest request = new NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build();
        networks.registerNetworkCallback(request, callback);
        checks.scheduleWithFixedDelay(this::check, 0, 8, TimeUnit.SECONDS);
    }

    private Notification notification() {
        PendingIntent dashboard = PendingIntent.getActivity(this, 0, new Intent(this, Dashboard.class), PendingIntent.FLAG_IMMUTABLE);
        return new Notification.Builder(this, CHANNEL)
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentTitle("Portmaster-Local")
            .setContentText(status)
            .setContentIntent(dashboard)
            .setOnlyAlertOnce(true)
            .setOngoing(true)
            .build();
    }

    private void showStatus(String message) {
        if (!message.equals(status)) {
            status = message;
            getSystemService(NotificationManager.class).notify(NOTIFICATION, notification());
        }
    }

    // Watch the physical networks. Once the VPN is running, Android's default
    // network callback can refer to the tunnel it has just created.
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
        boolean strict = false;
        if (selected != null) {
            LinkProperties links = physical.get(selected);
            for (InetAddress dns : links.getDnsServers()) addresses.append(dns.getHostAddress()).append(' ');
            strict = Build.VERSION.SDK_INT >= 28 && links.getPrivateDnsServerName() != null;
        }
        if (Objects.equals(current, selected) && servers.contentEquals(addresses) && strictPrivateDns == strict) return;
        release();
        revision++;
        failures = 0;
        current = selected;
        servers = addresses.toString();
        strictPrivateDns = strict;
        if (current == null) {
            networks.bindProcessToNetwork(null);
            showStatus("Waiting for internet");
        } else if (strictPrivateDns) {
            networks.bindProcessToNetwork(null);
            showStatus("Paused while Android uses a custom Private DNS provider");
        } else {
            showStatus("Checking network DNS");
            checks.execute(this::check);
        }
    }

    private void check() {
        final long version;
        final String upstream;
        synchronized (this) {
            if (closed || current == null || strictPrivateDns) return;
            if (VpnService.prepare(this) != null) {
                stopFiltering("VPN disconnected. Check Karma Firewall or Android VPN settings.");
                return;
            }
            if (!networks.bindProcessToNetwork(current)) {
                release();
                showStatus("Waiting for network access");
                return;
            }
            version = revision;
            upstream = servers;
        }
        try {
            String initError = Mobile.init(getFilesDir().getAbsolutePath());
            boolean healthy = initError == null && Mobile.healthy(upstream);
            synchronized (this) {
                if (closed || version != revision) return;
                if (!healthy) {
                    if (++failures >= 2 || tunnel == null) {
                        release();
                        showStatus(initError == null ? "Using network DNS. Portmaster will retry." : initError);
                    }
                    return;
                }
                failures = 0;
                if (tunnel == null) openTunnel();
            }
        } catch (Exception err) {
            Log.w("PortmasterLocal", "VPN setup failed", err);
            synchronized (this) {
                if (!closed && version == revision) {
                    release();
                    showStatus("Using network DNS. Portmaster will retry.");
                }
            }
        }
    }

    private void openTunnel() throws Exception {
        Builder builder = new Builder().setSession("Portmaster-Local").setMtu(1500)
            .addAddress("198.18.0.1", 32).addDnsServer("198.18.0.2").addRoute("0.0.0.0", 0)
            .addAddress("fd42:5d:95::1", 128).addDnsServer("fd42:5d:95::2").addRoute("::", 0)
            .setBlocking(false).setUnderlyingNetworks(new Network[]{current});
        builder.addDisallowedApplication(getPackageName());
        tunnel = builder.establish();
        if (tunnel == null) {
            stopFiltering("VPN unavailable. Check Karma Firewall or Android VPN settings.");
            return;
        }
        ParcelFileDescriptor workerFd = tunnel.dup();
        long epoch = Mobile.epoch();
        activeEpoch = epoch;
        showStatus("Opening Android VPN");
        new Thread(() -> {
            try (ParcelFileDescriptor descriptor = workerFd) {
                Mobile.serve(descriptor.detachFd(), epoch, this);
            } catch (IOException | RuntimeException err) {
                Log.w("PortmasterLocal", "VPN transport stopped", err);
            } finally {
                synchronized (DnsVpn.this) {
                    if (!closed && activeEpoch == epoch) {
                        release();
                        showStatus("Using network DNS. Portmaster will retry.");
                    }
                }
            }
        }, "portmaster-vpn").start();
    }

    // Called from the native worker once its packet loop is initialized.
    @SuppressWarnings("unused")
    private synchronized void onTunnelReady(long epoch) {
        if (!closed && tunnel != null && activeEpoch == epoch) {
            active = true;
            showStatus("DNS filtering and connection monitoring active");
        }
    }

    private void release() {
        active = false;
        activeEpoch = 0;
        if (tunnel == null) return;
        Mobile.epoch();
        try {
            tunnel.close();
        } catch (IOException err) {
            Log.w("PortmasterLocal", "Could not close VPN descriptor", err);
        } finally {
            tunnel = null;
        }
    }

    private synchronized void stopFiltering(String reason) {
        closed = true;
        revision++;
        release();
        status = reason;
        stopForeground(STOP_FOREGROUND_REMOVE);
        stopSelf();
    }

    @Override public int onStartCommand(Intent intent, int flags, int id) {
        if (intent != null && STOP.equals(intent.getAction())) {
            stopFiltering("Protection off");
            return START_NOT_STICKY;
        }
        return START_STICKY;
    }

    @Override public void onRevoke() {
        stopFiltering("VPN disconnected. Check Karma Firewall or Android VPN settings.");
    }

    @Override public void onDestroy() {
        synchronized (this) {
            if (!closed) status = "Protection off";
            closed = true;
            revision++;
            release();
        }
        networks.unregisterNetworkCallback(callback);
        networks.bindProcessToNetwork(null);
        checks.shutdownNow();
        running = false;
        super.onDestroy();
    }
}
