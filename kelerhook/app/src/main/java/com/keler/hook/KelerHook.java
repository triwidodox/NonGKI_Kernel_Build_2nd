package com.keler.hook;

import android.content.pm.PackageManager;
import android.hardware.Camera;
import android.media.MediaDrm;
import android.os.Build;
import android.os.SystemClock;
import android.provider.Settings;
import android.util.Base64;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.InputStreamReader;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.security.MessageDigest;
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

    // r40: root / module paths that must look absent to scoped apps.
    private static final String[] ROOT_PATHS = {
            "/system/bin/su", "/system/xbin/su", "/sbin/su", "/su/bin/su",
            "/debug_ramdisk/su", "/system/sbin/su", "/vendor/bin/su",
            "/system/xbin/daemonsu", "/data/adb", "/data/adb/ksu",
            "/data/adb/magisk", "/data/adb/modules", "/data/adb/lspd",
            "/data/local/tmp/.ksys", "/data/local/tmp/keler_wd"
    };

    // r40: Galaxy S10 Lite / Snapdragon 855 feature surface vs whyred.
    private static final String[] FEATURES_ADD = {
            "android.hardware.nfc",
            "android.hardware.nfc.hce",
            "android.hardware.nfc.hcef",
            "android.hardware.strongbox_keystore"
    };
    private static final String[] FEATURES_REMOVE = {
            "android.hardware.consumerir"
    };
    private static final int FAKE_CAMERA_COUNT = 5;

    private static Method sGetMethod;
    private static long sOffsetMs = -1L;
    private static long sOffsetStamp = 0L;
    private static String sSerial = "";
    private static long sSerialStamp = 0L;
    private static long sFirstboot = -1L;
    private static long sFirstbootStamp = 0L;
    private static String sWidevineId = null;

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
        if (v < 0L) v = 0L;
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
        // r40: module bookkeeping props must not be visible to apps.
        if (key.startsWith("persist.keler.") || key.startsWith("ro.keler."))
            return "";
        // r40: bootloader unlock indicator (S10 Lite user build is locked).
        if ("sys.oem_unlock_allowed".equals(key)
                || "sys.oem_unlock_supported".equals(key)
                || "ro.oem_unlock_supported".equals(key))
            return "0";
        // r40: USB state should not advertise adb to scoped apps.
        if ("persist.sys.usb.config".equals(key) || "sys.usb.config".equals(key)
                || "sys.usb.state".equals(key))
            return "mtp";
        // r40: keep system_server start markers on the same offset timeline.
        if ("sys.system_server.start_elapsed".equals(key)
                || "sys.system_server.start_uptime".equals(key)) {
            long base = parseLong(rawGet(key), 0L);
            long off = offsetMs();
            if (base > 0L) return String.valueOf(base + off);
            return null;
        }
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

    private static void setStaticIfExists(Class<?> cls, String name, Object value) {
        try {
            cls.getDeclaredField(name);
        } catch (NoSuchFieldException ignored) {
            // Field does not exist on this framework (e.g. SOC_MODEL on SDK 29).
            return;
        } catch (Throwable t) {
            return;
        }
        try {
            XposedHelpers.setStaticObjectField(cls, name, value);
        } catch (Throwable t) {
            XposedBridge.log("KelerHook Build." + name + ": " + t);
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
        String s = serial();
        if (!s.isEmpty()) setStaticIfExists(Build.class, "SERIAL", s);
        setStaticIfExists(Build.class, "BOARD", SOC_BOARD);
        setStaticIfExists(Build.class, "SOC_MODEL", SOC_MODEL);
        setStaticIfExists(Build.class, "SOC_MANUFACTURER", SOC_MANUFACTURER);
    }

    private static boolean isHiddenPath(String p) {
        if (p == null || p.isEmpty()) return false;
        for (String h : ROOT_PATHS) {
            if (p.equals(h) || p.startsWith(h + "/")) return true;
        }
        return false;
    }

    private static void hookFile() {
        XC_MethodHook h = new XC_MethodHook() {
            @Override protected void afterHookedMethod(MethodHookParam p) {
                if (!(p.thisObject instanceof File)) return;
                if (isHiddenPath(((File) p.thisObject).getPath())) p.setResult(false);
            }
        };
        try {
            XposedBridge.hookAllMethods(File.class, "exists", h);
            XposedBridge.hookAllMethods(File.class, "isFile", h);
            XposedBridge.hookAllMethods(File.class, "isDirectory", h);
            XposedBridge.hookAllMethods(File.class, "canExecute", h);
            XposedBridge.hookAllMethods(File.class, "canRead", h);
            XposedBridge.hookAllMethods(File.class, "canWrite", h);
        } catch (Throwable t) {
            XposedBridge.log("KelerHook file: " + t);
        }
    }

    private static boolean isMaskedSetting(Object keyObj) {
        if (!(keyObj instanceof String)) return false;
        String k = (String) keyObj;
        return Settings.Global.ADB_ENABLED.equals(k)
                || Settings.Global.DEVELOPMENT_SETTINGS_ENABLED.equals(k)
                || "adb_enabled".equals(k)
                || "development_settings_enabled".equals(k);
    }

    private static void hookSettings(ClassLoader cl) {
        String[] classes = {"android.provider.Settings$Global", "android.provider.Settings$Secure"};
        for (String cn : classes) {
            try {
                Class<?> c = XposedHelpers.findClass(cn, cl);
                XposedBridge.hookAllMethods(c, "getInt", new XC_MethodHook() {
                    @Override protected void beforeHookedMethod(MethodHookParam p) {
                        if (p.args != null && p.args.length >= 2 && isMaskedSetting(p.args[1])) {
                            p.setResult(0);
                        }
                    }
                });
                XposedBridge.hookAllMethods(c, "getString", new XC_MethodHook() {
                    @Override protected void beforeHookedMethod(MethodHookParam p) {
                        if (p.args != null && p.args.length >= 2 && isMaskedSetting(p.args[1])) {
                            p.setResult("0");
                        }
                    }
                });
            } catch (Throwable t) {
                XposedBridge.log("KelerHook settings " + cn + ": " + t);
            }
        }
    }

    private static void hookFeatures(ClassLoader cl) {
        try {
            Class<?> apm = XposedHelpers.findClass("android.app.ApplicationPackageManager", cl);
            XposedBridge.hookAllMethods(apm, "hasSystemFeature", new XC_MethodHook() {
                @Override protected void beforeHookedMethod(MethodHookParam p) {
                    if (p.args == null || p.args.length < 1 || !(p.args[0] instanceof String)) return;
                    String f = (String) p.args[0];
                    for (String a : FEATURES_ADD) {
                        if (a.equals(f)) { p.setResult(true); return; }
                    }
                    for (String r : FEATURES_REMOVE) {
                        if (r.equals(f)) { p.setResult(false); return; }
                    }
                }
            });
        } catch (Throwable t) {
            XposedBridge.log("KelerHook features: " + t);
        }
    }

    private static void hookCamera(ClassLoader cl) {
        try {
            Class<?> cam = XposedHelpers.findClass("android.hardware.Camera", cl);
            XposedBridge.hookAllMethods(cam, "getNumberOfCameras", new XC_MethodHook() {
                @Override protected void afterHookedMethod(MethodHookParam p) {
                    Object r = p.getResult();
                    if (!(r instanceof Integer) || ((Integer) r) < FAKE_CAMERA_COUNT) {
                        p.setResult(FAKE_CAMERA_COUNT);
                    }
                }
            });
        } catch (Throwable t) {
            XposedBridge.log("KelerHook camera: " + t);
        }
    }

    private static synchronized String fakeWidevineId() {
        if (sWidevineId != null) return sWidevineId;
        try {
            String seed = "keler-wv1|" + serial();
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] dig = md.digest(seed.getBytes("UTF-8"));
            byte[] raw = new byte[16];
            System.arraycopy(dig, 0, raw, 0, 16);
            sWidevineId = Base64.encodeToString(raw, Base64.NO_WRAP);
        } catch (Throwable t) {
            sWidevineId = "a2VsZXItd2lkZXZpbmUx";
        }
        return sWidevineId;
    }

    private static void hookDrm(ClassLoader cl) {
        try {
            Class<?> md = XposedHelpers.findClass("android.media.MediaDrm", cl);
            XposedBridge.hookAllMethods(md, "getPropertyString", new XC_MethodHook() {
                @Override protected void afterHookedMethod(MethodHookParam p) {
                    if (p.args != null && p.args.length == 1
                            && "deviceUniqueId".equals(p.args[0])) {
                        p.setResult(fakeWidevineId());
                    }
                }
            });
        } catch (Throwable t) {
            XposedBridge.log("KelerHook drm: " + t);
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
        // r40: uptimeMillis ikut offset yang sama dengan elapsedRealtime supaya
        // elapsedRealtime - uptimeMillis = sleep time wajar (bukan 9 hari) dan
        // cocok dengan /proc/uptime yang sudah di-spoof. Blibli (Forter) sudah
        // di-uninstall, jadi batasan r32 tidak berlaku lagi.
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

    private static boolean isNativeTarget(String pkg) {
        return "com.tokopedia.tkpd".equals(pkg)
                || "com.kelprobe".equals(pkg);
    }

    @Override public void handleLoadPackage(LoadPackageParam lp) {
        boolean sys = "android".equals(lp.packageName);
        hookProperties(lp.classLoader);
        hookBuild();
        hookListServices(lp.classLoader);
        hookClock();
        if (!sys) {
            hookFile();
            hookSettings(lp.classLoader);
            hookFeatures(lp.classLoader);
            hookCamera(lp.classLoader);
            hookDrm(lp.classLoader);
        }
        if (isNativeTarget(lp.packageName)) {
            NativeHook.hookAttach();
        }
        XposedBridge.log("KelerHook loaded in " + lp.processName
                + " offset=" + offsetMs()
                + " serial=" + serial()
                + " firstboot=" + firstboot()
                + " soc=" + SOC_BOARD + "/" + SOC_PLATFORM + "/" + SOC_CHIPNAME
                + " r40");
    }
}
