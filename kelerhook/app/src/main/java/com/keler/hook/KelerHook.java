package com.keler.hook;

import android.os.SystemClock;

import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.List;

import de.robv.android.xposed.IXposedHookLoadPackage;
import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;
import de.robv.android.xposed.callbacks.XC_LoadPackage.LoadPackageParam;

public class KelerHook implements IXposedHookLoadPackage {
    private static final String[] HIDE = {"lineagelivedisplay", "lineagehardware"};
    private static final String PROP = "persist.keler.uptime_offset";
    private static final long TTL_NS = 5_000_000_000L;

    private static long sOffsetMs = -1L;
    private static long sStampNs = 0L;

    private static long offsetMs() {
        long now = System.nanoTime();
        if (sOffsetMs >= 0L && now - sStampNs < TTL_NS) return sOffsetMs;
        long v = 0L;
        try {
            Class<?> sp = Class.forName("android.os.SystemProperties");
            Method g = sp.getMethod("get", String.class);
            Object o = g.invoke(null, PROP);
            if (o != null) {
                String s = o.toString().trim();
                if (!s.isEmpty()) v = Long.parseLong(s) * 1000L;
            }
        } catch (Throwable ignored) {
        }
        sOffsetMs = v;
        sStampNs = now;
        return v;
    }

    private static void hookListServices(ClassLoader cl) {
        try {
            Class<?> sm = XposedHelpers.findClass("android.os.ServiceManager", cl);
            XposedBridge.hookAllMethods(sm, "listServices", new XC_MethodHook() {
                @Override protected void afterHookedMethod(MethodHookParam p) {
                    Object r = p.getResult();
                    if (!(r instanceof String[])) return;
                    String[] in = (String[]) r;
                    List<String> out = new ArrayList<>(in.length);
                    for (String s : in) {
                        boolean hide = false;
                        for (String h : HIDE) {
                            if (h.equals(s)) { hide = true; break; }
                        }
                        if (!hide) out.add(s);
                    }
                    if (out.size() != in.length) p.setResult(out.toArray(new String[0]));
                }
            });
        } catch (Throwable t) {
            XposedBridge.log("KelerHook svc: " + t);
        }
    }

    private static void hookClock() {
        try {
            XposedBridge.hookAllMethods(SystemClock.class, "elapsedRealtime", new XC_MethodHook() {
                @Override protected void afterHookedMethod(MethodHookParam p) {
                    long off = offsetMs();
                    if (off > 0L) p.setResult(((Long) p.getResult()) + off);
                }
            });
        } catch (Throwable t) {
            XposedBridge.log("KelerHook clock.elapsedRealtime: " + t);
        }
        try {
            XposedBridge.hookAllMethods(SystemClock.class, "elapsedRealtimeNanos", new XC_MethodHook() {
                @Override protected void afterHookedMethod(MethodHookParam p) {
                    long off = offsetMs();
                    if (off > 0L) p.setResult(((Long) p.getResult()) + off * 1000000L);
                }
            });
        } catch (Throwable t) {
            XposedBridge.log("KelerHook clock.elapsedRealtimeNanos: " + t);
        }
        try {
            XposedBridge.hookAllMethods(SystemClock.class, "uptimeMillis", new XC_MethodHook() {
                @Override protected void afterHookedMethod(MethodHookParam p) {
                    long off = offsetMs();
                    if (off > 0L) p.setResult(((Long) p.getResult()) + off);
                }
            });
        } catch (Throwable t) {
            XposedBridge.log("KelerHook clock.uptimeMillis: " + t);
        }
    }

    @Override public void handleLoadPackage(LoadPackageParam lp) {
        hookListServices(lp.classLoader);
        hookClock();
        XposedBridge.log("KelerHook loaded in " + lp.processName + " offset=" + offsetMs());
    }
}
