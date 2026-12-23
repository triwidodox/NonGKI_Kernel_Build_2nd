package com.keler.hook;

import android.os.Build;
import android.os.SystemClock;

import java.io.BufferedReader;
import java.io.FileInputStream;
import java.io.InputStreamReader;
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
    private static final String PROP_OFFSET = "persist.keler.uptime_offset";
    private static final String PROP_SERIAL = "persist.keler.serial";
    private static final String PROP_FIRSTBOOT = "persist.keler.firstboot";
    private static final String SOC_BOARD = "msmnile";
    private static final String SOC_PLATFORM = "msmnile";
    private static final String SOC_CHIPNAME = "SM8150";
    private static final String SOC_MODEL = "SM8150";
    private static final String SOC_MANUFACTURER = "Qualcomm";
    private static final long TTL_NS = 5_000_000_000L;

    private static Method sGetMethod;
    private static long sOffsetMs = -1L;
    private static long sOffsetStamp = 0L;
    private static String sSerial = "";
    private static long sSerialStamp = 0L;
    private static long sFirstboot = -1L;
    private static long sFirstbootStamp = 0L;

    private static synchronized Method getMethod() {
        if (sGetMethod == null) {
            try {
                Class<?> sp = Class.forName("android.os.SystemProperties");
                sGetMethod = sp.getMethod("get", String.class);
            } catch (Throwable ignored) {
            }
        }
        return sGetMethod;
    }

    /**
     * Read a property through the original SystemProperties.get(), bypassing
     * our own hook so there is no recursion.
     */
    private static String rawGet(String key) {
        try {
            Method m = getMethod();
            if (m == null) return "";
            Object v = XposedBridge.invokeOriginalMethod(m, null, new Object[]{key});
            return v == null ? "" : v.toString();
        } catch (Throwable ignored) {
            return "";
        }
    }

    private static long parseLong(String s, long def) {
        try {
            s = s == null ? "" : s.trim();
            if (s.isEmpty()) return def;
            return Long.parseLong(s);
        } catch (Throwable ignored) {
            return def;
        }
    }

    private static long offsetMs() {
        long now = System.nanoTime();
        if (sOffsetMs >= 0L && now - sOffsetStamp < TTL_NS) return sOffsetMs;
        long v = parseLong(rawGet(PROP_OFFSET), 0L) * 1000L;
        sOffsetMs = v;
        sOffsetStamp = now;
        return v;
    }

    private static String cmdlineSerial() {
        BufferedReader r = null;
        try {
            r = new BufferedReader(new InputStreamReader(new FileInputStream("/proc/cmdline")));
            String line = r.readLine();
            if (line == null) return "";
            int i = line.indexOf("androidboot.serialno=");
            if (i < 0) return "";
            String v = line.substring(i + "androidboot.serialno=".length());
            int j = v.indexOf(' ');
            if (j >= 0) v = v.substring(0, j);
            return v.trim();
        } catch (Throwable ignored) {
            return "";
        } finally {
            try { if (r != null) r.close(); } catch (Throwable ignored) {}
        }
    }

    private static String serial() {
        long now = System.nanoTime();
        if (!sSerial.isEmpty() && now - sSerialStamp < TTL_NS) return sSerial;
        String v = rawGet(PROP_SERIAL).trim();
        if (v.isEmpty()) v = cmdlineSerial();
        if (v.isEmpty()) v = rawGet("ro.serialno").trim();
        if (v.isEmpty()) {
            try { v = Build.SERIAL; } catch (Throwable ignored) {}
        }
        if (v == null) v = "";
        if ("unknown".equalsIgnoreCase(v)) v = "";
        sSerial = v;
        sSerialStamp = now;
        return v;
    }

    private static double uptimeSeconds() {
        BufferedReader r = null;
        try {
            r = new BufferedReader(new InputStreamReader(new FileInputStream("/proc/uptime")));
            String line = r.readLine();
            if (line == null) return -1;
            int sp = line.indexOf(' ');
            String sec = sp > 0 ? line.substring(0, sp) : line;
            return Double.parseDouble(sec.trim());
        } catch (Throwable ignored) {
            return -1;
        } finally {
            try { if (r != null) r.close(); } catch (Throwable ignored) {}
        }
    }

    private static long firstboot() {
        long now = System.nanoTime();
        if (sFirstboot > 0 && now - sFirstbootStamp < TTL_NS) return sFirstboot;
        long v = parseLong(rawGet(PROP_FIRSTBOOT), 0L);
        if (v <= 0) {
            double up = uptimeSeconds();
            if (up > 0) v = System.currentTimeMillis() - (long) (up * 1000.0);
        }
        if (v <= 0) v = parseLong(rawGet("ro.runtime.firstboot"), 0L);
        sFirstboot = v;
        sFirstbootStamp = now;
        return v;
    }

    private static String overrideProp(String key) {
        if (key == null) return null;
        if ("ro.serialno".equals(key) || "ro.boot.serialno".equals(key)
                || "gsm.serial".equals(key) || "ril.serialnumber".equals(key)
                || "persist.sys.serialno".equals(key)) {
            String s = serial();
            return s.isEmpty() ? null : s;
        }
        if ("ro.runtime.firstboot".equals(key)) {
            long v = firstboot();
            return v > 0 ? String.valueOf(v) : null;
        }
        if ("ro.product.board".equals(key) || "ro.boot.product.board".equals(key))
            return SOC_BOARD;
        if ("ro.board.platform".equals(key))
            return SOC_PLATFORM;
        if ("ro.chipname".equals(key))
            return SOC_CHIPNAME;
        if ("ro.soc.model".equals(key))
            return SOC_MODEL;
        if ("ro.soc.manufacturer".equals(key))
            return SOC_MANUFACTURER;
        return null;
    }

    private static void hookProperties(ClassLoader cl) {
        try {
            Class<?> sp = XposedHelpers.findClass("android.os.SystemProperties", cl);
            XposedBridge.hookAllMethods(sp, "get", new XC_MethodHook() {
                @Override protected void afterHookedMethod(MethodHookParam p) {
                    if (p.args == null || p.args.length < 1 || !(p.args[0] instanceof String)) return;
                    String v = overrideProp((String) p.args[0]);
                    if (v != null) p.setResult(v);
                }
            });
            XposedBridge.hookAllMethods(sp, "getLong", new XC_MethodHook() {
                @Override protected void afterHookedMethod(MethodHookParam p) {
                    if (p.args == null || p.args.length < 1 || !(p.args[0] instanceof String)) return;
                    String v = overrideProp((String) p.args[0]);
                    if (v != null) {
                        try { p.setResult(Long.parseLong(v)); } catch (Throwable ignored) {}
                    }
                }
            });
        } catch (Throwable t) {
            XposedBridge.log("KelerHook props: " + t);
        }
    }

    private static void hookBuild() {
        try {
            XposedBridge.hookAllMethods(Build.class, "getSerial", new XC_MethodHook() {
                @Override protected void afterHookedMethod(MethodHookParam p) {
                    String s = serial();
                    if (!s.isEmpty()) p.setResult(s);
                }
            });
        } catch (Throwable t) {
            XposedBridge.log("KelerHook Build.getSerial: " + t);
        }
        try {
            String s = serial();
            if (!s.isEmpty()) XposedHelpers.setStaticObjectField(Build.class, "SERIAL", s);
        } catch (Throwable t) {
            XposedBridge.log("KelerHook Build.SERIAL: " + t);
        }
        try {
            XposedHelpers.setStaticObjectField(Build.class, "BOARD", SOC_BOARD);
            XposedHelpers.setStaticObjectField(Build.class, "SOC_MODEL", SOC_MODEL);
            XposedHelpers.setStaticObjectField(Build.class, "SOC_MANUFACTURER", SOC_MANUFACTURER);
        } catch (Throwable t) {
            XposedBridge.log("KelerHook Build.SOC: " + t);
        }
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
        // r32: uptimeMillis sengaja TIDAK ditambah offset.
        // Forter (Blibli) menghitung deviceSleepTime = elapsedRealtime - uptimeMillis.
        // Kalau keduanya ditambah offset yang sama, sleep time tetap kecil dan
        // tidak masuk akal untuk device yang uptime-nya 9 hari. elapsedRealtime
        // yang di-offset, uptimeMillis tetap active-time asli -> sleep time
        // menjadi ~9 hari (realistis untuk device standby).
    }

    private static boolean isNativeTarget(String pkg) {
        return "blibli.mobile.commerce".equals(pkg)
                || "com.tokopedia.tkpd".equals(pkg)
                || "com.ss.android.ugc.trill".equals(pkg)
                || "com.kelprobe".equals(pkg);
    }

    @Override public void handleLoadPackage(LoadPackageParam lp) {
        if (isNativeTarget(lp.packageName)) {
            NativeHook.hookAttach();
        }
        hookProperties(lp.classLoader);
        hookBuild();
        hookListServices(lp.classLoader);
        hookClock();
        XposedBridge.log("KelerHook loaded in " + lp.processName
                + " offset=" + offsetMs()
                + " serial=" + serial()
                + " firstboot=" + firstboot()
                + " soc=" + SOC_BOARD + "/" + SOC_PLATFORM + "/" + SOC_CHIPNAME);
    }
}
