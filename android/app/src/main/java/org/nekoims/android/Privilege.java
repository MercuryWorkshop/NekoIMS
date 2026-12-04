package org.nekoims.android;

import android.os.Process;

/**
 * How the app gets past what an ordinary app may do. SYSTEM: the system
 * flavor, running as android.uid.system (platform-signed). ROOT: an
 * ordinary install on a rooted device, through su. NONE: neither, so only
 * what needs no privilege works (IpSecManager does).
 */
enum Privilege {
    SYSTEM, ROOT, NONE;

    private static volatile Privilege cached;

    static Privilege get() {
        Privilege p = cached;
        if (p != null) return p;
        if (Process.myUid() == Process.SYSTEM_UID) {
            p = SYSTEM;
        } else {
            Shell.Result r = new Shell(true).run(10, "id", "-u");
            p = r.ok() && r.out.trim().equals("0") ? ROOT : NONE;
        }
        // Not NONE: su may be granted later (KernelSU/Magisk allow-lists).
        if (p != NONE) cached = p;
        return p;
    }

    /** What get() found, or null before anything asked (never blocks). */
    static Privilege peek() { return cached; }

    /** A shell for privileged tools: direct as system, su as root. */
    Shell shell() { return new Shell(this == ROOT); }
}
