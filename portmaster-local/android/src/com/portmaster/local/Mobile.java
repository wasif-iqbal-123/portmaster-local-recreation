package com.portmaster.local;

final class Mobile {
    static { System.loadLibrary("portmaster_android"); }
    static native boolean init(String appDirectory);
    static native boolean healthy(String servers);
    static native long epoch();
    static native void serve(int fd, long epoch);
    static native String counts();
    private Mobile() {}
}
