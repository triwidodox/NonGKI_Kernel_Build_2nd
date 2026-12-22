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

    private static long offsetMs() {
        try {
            Class<?> sp = Class.forName("android.os.SystemProperties");
            Method g = sp.getMethod("get", String.class);
            String v = (String) g.invoke(null, "persist.keler.uptime_offset");
            if (v == null || v.isEmpty()) return 0L;
            return Long.parseLong(v.trim()) * 1000L;
        } catch (Throwable t) { return 0L; }
    }

    @Override public void handleLoadPackage(LoadPackageParam lp) {
        if (!"android".equals(lp.packageName)) return;
        try {
            Class<?> sm = XposedHelpers.findClass("android.os.ServiceManager", lp.classLoader);
            XposedBridge.hookAllMethods(sm, "listServices", new XC_MethodHook() {
                @Override protected void afterHookedMethod(MethodHookParam p) {
                    Object r = p.getResult();
                    if (!(r instanceof String[])) return;
                    List<String> out = new ArrayList<>();
                    for (String s : (String[]) r) {
                        boolean hide = false;
                        for (String h : HIDE) if (h.equals(s)) { hide = true; break; }
                        if (!hide) out.add(s);
                    }
                    p.setResult(out.toArray(new String[0]));
                }
            });
        } catch (Throwable t) { XposedBridge.log("KelerHook svc: " + t); }

        try {
            XposedBridge.hookAllMethods(SystemClock.class, "elapsedRealtime", new XC_MethodHook() {
                @Override protected void afterHookedMethod(MethodHookParam p) {
                    long off = offsetMs();
                    if (off > 0) p.setResult(((Long) p.getResult()) + off);
                }
            });
            XposedBridge.hookAllMethods(SystemClock.class, "elapsedRealtimeNanos", new XC_MethodHook() {
                @Override protected void afterHookedMethod(MethodHookParam p) {
                    long off = offsetMs();
                    if (off > 0) p.setResult(((Long) p.getResult()) + off * 1000000L);
                }
            });
        } catch (Throwable t) { XposedBridge.log("KelerHook clock: " + t); }
    }
}
