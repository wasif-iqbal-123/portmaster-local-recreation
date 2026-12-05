package com.portmaster.local;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.net.ConnectivityManager;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;
import android.net.RouteInfo;
import android.net.VpnService;
import android.os.Build;
import android.os.ParcelFileDescriptor;
import android.os.SystemClock;
import android.util.Log;

import java.io.IOException;
import java.net.InetAddress;
import java.net.Inet6Address;
import java.util.LinkedHashMap;
import java.util.Objects;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;

public final class DnsVpn extends VpnService {
    static final String START = "com.portmaster.local.START";
    static final String STOP = "com.portmaster.local.STOP";
    private static final String PREFS = "vpn";
    private static final String REQUESTED = "requested";
    private static final String CHANNEL = "dns";
    private static final int NOTIFICATION = 1;
    private static final long HEALTHY_CHECK_MS = TimeUnit.MINUTES.toMillis(3);
    private static final long CONFIRM_FAILURE_MS = 3_000;
    private static final long RETRY_MS = 15_000;
    private static final long FAILURE_PROBE_SPACING_MS = 5_000;

    static volatile boolean running;
    static volatile boolean active;
    static volatile boolean alwaysOn;
    static volatile String status = "Protection off";

    private final ScheduledExecutorService checks = Executors.newSingleThreadScheduledExecutor();
    private final LinkedHashMap<Network, LinkProperties> physical = new LinkedHashMap<>();
    private ConnectivityManager networks;
    private Network current;
    private String servers = "";
    private boolean strictPrivateDns;
    private boolean upstreamIpv6;
    private boolean tunnelIpv6;
    private boolean forwarding;
    private boolean registered;
    private boolean closed;
    private boolean checking;
    private long revision;
    private long activeEpoch;
    private long lastProbe;
    private long checkDue;
    private int failures;
    private ParcelFileDescriptor tunnel;
    private ScheduledFuture<?> nextCheck;

    static boolean requested(Context context) {
        return context.getSharedPreferences(PREFS, MODE_PRIVATE).getBoolean(REQUESTED, false);
    }

    private void remember(boolean enabled) {
        getSharedPreferences(PREFS, MODE_PRIVATE).edit().putBoolean(REQUESTED, enabled).apply();
    }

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
        status = "Starting protection";
        startForeground(NOTIFICATION, notification());
    }

    @Override public synchronized int onStartCommand(Intent intent, int flags, int id) {
        alwaysOn = Build.VERSION.SDK_INT >= 29 && isAlwaysOn();
        String action = intent == null ? null : intent.getAction();
        if (STOP.equals(action) && !alwaysOn) {
            remember(false);
            stopFiltering("Protection off");
            return START_NOT_STICKY;
        }
        if (START.equals(action)) remember(true);
        if (!registered && !closed) {
            NetworkRequest request = new NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                .build();
            networks.registerNetworkCallback(request, callback);
            registered = true;
            scheduleCheck(0);
        }
        return START_STICKY;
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

    // Watch the physical networks. A default-network callback could select
    // the VPN itself once Android adds its routes.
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
            if (score > best) {
                best = score;
                selected = network;
            }
        }
        StringBuilder addresses = new StringBuilder();
        boolean strict = false;
        // Keep the existing tunnel and its local DNS addresses while offline.
        boolean ipv6 = tunnel != null && tunnelIpv6;
        if (selected != null) {
            LinkProperties links = physical.get(selected);
            ipv6 = false;
            for (RouteInfo route : links.getRoutes()) {
                if (route.isDefaultRoute() && route.getDestination().getAddress() instanceof Inet6Address) {
                    ipv6 = true;
                    break;
                }
            }
            for (InetAddress dns : links.getDnsServers()) addresses.append(dns.getHostAddress()).append(' ');
            strict = Build.VERSION.SDK_INT >= 28 && links.getPrivateDnsServerName() != null;
        }
        boolean switched = !Objects.equals(current, selected);
        if (!switched && servers.contentEquals(addresses) && strict == strictPrivateDns && ipv6 == upstreamIpv6) return;

        revision++;
        failures = 0;
        current = selected;
        servers = addresses.toString();
        strictPrivateDns = strict;
        upstreamIpv6 = ipv6;
        if (switched) setForwarding(false);
        if (strict) {
            release();
            networks.bindProcessToNetwork(null);
            cancelCheck();
            showStatus("Paused while Android uses a custom Private DNS provider");
            return;
        }
        if (tunnel != null) setUnderlyingNetworks(underlying());
        if (current == null) {
            networks.bindProcessToNetwork(null);
            if (tunnel != null) {
                cancelCheck();
                showStatus("Offline · protection is still on");
                return;
            }
        } else {
            showStatus("Checking network DNS");
        }
        scheduleCheck(0);
    }

    private Network[] underlying() {
        return current == null ? new Network[0] : new Network[]{current};
    }

    private void setForwarding(boolean online) {
        if (forwarding != online) {
            forwarding = online;
            if (tunnel != null) Mobile.setRoute(activeEpoch, online);
        }
    }

    private void cancelCheck() {
        if (nextCheck != null) nextCheck.cancel(false);
        nextCheck = null;
        checkDue = Long.MAX_VALUE;
    }

    // Called with this service's monitor held. Link changes replace a delayed
    // probe; cancelled checks cannot apply results for the previous network.
    private void scheduleCheck(long delay) {
        if (closed) return;
        cancelCheck();
        final long version = revision;
        checkDue = SystemClock.elapsedRealtime() + delay;
        nextCheck = checks.schedule(() -> check(version), delay, TimeUnit.MILLISECONDS);
    }

    private void check(long version) {
        final Network network;
        final String upstream;
        final boolean bound;
        synchronized (this) {
            if (closed || version != revision || strictPrivateDns) return;
            nextCheck = null;
            checkDue = Long.MAX_VALUE;
            checking = true;
            alwaysOn = Build.VERSION.SDK_INT >= 29 && isAlwaysOn();
            network = current;
            upstream = servers;
            bound = network == null || networks.bindProcessToNetwork(network);
            if (network != null) lastProbe = SystemClock.elapsedRealtime();
        }

        try {
            String initError = Mobile.init(getFilesDir().getAbsolutePath());
            boolean healthy = network != null && bound && initError == null && Mobile.healthy(upstream);
            synchronized (this) {
                if (closed || version != revision) return;
                if (initError != null) {
                    release();
                    showStatus(initError);
                    scheduleCheck(RETRY_MS);
                } else if (network == null) {
                    setForwarding(false);
                    if (tunnel == null) openTunnel();
                    else if (active) showStatus("Offline · protection is still on");
                } else if (healthy) {
                    failures = 0;
                    setForwarding(true);
                    if (tunnel == null || tunnelIpv6 != upstreamIpv6) openTunnel();
                    else if (active) showStatus("DNS filtering and connection monitoring active");
                    if (!closed) scheduleCheck(HEALTHY_CHECK_MS);
                } else if (tunnel != null && ++failures == 1) {
                    showStatus("Checking network DNS");
                    scheduleCheck(CONFIRM_FAILURE_MS);
                } else {
                    release();
                    showStatus("Using network DNS. Portmaster will retry.");
                    scheduleCheck(RETRY_MS);
                }
            }
        } catch (Exception err) {
            Log.w("PortmasterLocal", "VPN setup failed", err);
            synchronized (this) {
                if (!closed && version == revision) {
                    release();
                    showStatus("Portmaster is retrying VPN setup");
                    scheduleCheck(RETRY_MS);
                }
            }
        } finally {
            synchronized (this) { checking = false; }
        }
    }

    private void openTunnel() throws Exception {
        Builder builder = new Builder().setSession("Portmaster-Local").setMtu(1500)
            .addAddress("198.18.0.1", 32).addDnsServer("198.18.0.2").addRoute("0.0.0.0", 0)
            .setBlocking(false).setUnderlyingNetworks(underlying());
        if (upstreamIpv6) {
            builder.addAddress("fd42:5d:95::1", 128).addDnsServer("fd42:5d:95::2").addRoute("::", 0);
        }
        builder.addDisallowedApplication(getPackageName());
        ParcelFileDescriptor next = builder.establish();
        if (next == null) {
            remember(false);
            stopFiltering("VPN unavailable. Check Karma Firewall or Android VPN settings.");
            return;
        }
        // Android switches routing at establish(). Retire the old worker only
        // after its replacement exists, including on an in-place family change.
        ParcelFileDescriptor previous = tunnel;
        tunnel = next;
        tunnelIpv6 = upstreamIpv6;
        active = false;
        if (previous != null) previous.close();
        ParcelFileDescriptor workerFd = tunnel.dup();
        long epoch = Mobile.openRoute(forwarding);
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
                        showStatus("Portmaster is reconnecting");
                        scheduleCheck(CONFIRM_FAILURE_MS);
                    }
                }
            }
        }, "portmaster-vpn").start();
    }

    // These callbacks run on the native tunnel thread.
    @SuppressWarnings("unused")
    private synchronized void onTunnelReady(long epoch) {
        if (!closed && tunnel != null && activeEpoch == epoch) {
            active = true;
            if (current == null) showStatus("Offline · protection is still on");
            else if (forwarding) showStatus("DNS filtering and connection monitoring active");
            else showStatus("Checking network DNS");
        }
    }

    @SuppressWarnings("unused")
    private synchronized void onDnsFailure(long epoch) {
        if (closed || checking || !forwarding || activeEpoch != epoch) return;
        long now = SystemClock.elapsedRealtime();
        long delay = Math.max(0, lastProbe + FAILURE_PROBE_SPACING_MS - now);
        if (now + delay < checkDue) scheduleCheck(delay);
    }

    private void release() {
        active = false;
        forwarding = false;
        if (activeEpoch != 0) Mobile.closeRoute(activeEpoch);
        activeEpoch = 0;
        if (tunnel == null) return;
        try {
            tunnel.close();
        } catch (IOException err) {
            Log.w("PortmasterLocal", "Could not close VPN descriptor", err);
        } finally {
            tunnel = null;
        }
    }

    private void stopFiltering(String reason) {
        closed = true;
        revision++;
        cancelCheck();
        release();
        status = reason;
        stopForeground(STOP_FOREGROUND_REMOVE);
        stopSelf();
    }

    @Override public synchronized void onRevoke() {
        remember(false);
        stopFiltering("VPN disconnected. Check Karma Firewall or Android VPN settings.");
    }

    @Override public void onDestroy() {
        synchronized (this) {
            if (!closed) status = "Protection off";
            closed = true;
            revision++;
            cancelCheck();
            release();
        }
        if (registered) networks.unregisterNetworkCallback(callback);
        networks.bindProcessToNetwork(null);
        checks.shutdownNow();
        alwaysOn = false;
        running = false;
        super.onDestroy();
    }
}
