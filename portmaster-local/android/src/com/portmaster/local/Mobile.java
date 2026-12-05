package com.portmaster.local;

final class Mobile {
    static { System.loadLibrary("portmaster_android"); }

    static native String init(String appDirectory);
    static native boolean healthy(String servers);
    static native long openRoute(boolean online);
    static native void setRoute(long epoch, boolean online);
    static native void closeRoute(long epoch);
    static native boolean serve(int fd, long epoch, DnsVpn service);
    static native String state(boolean canDownload);
    static native String connections();
    static native String requestUpdate();
    static native String setFilter(String id, boolean category, boolean enabled);
    static native String setDomainBlocked(String domain, boolean blocked);

    private Mobile() {}
}
