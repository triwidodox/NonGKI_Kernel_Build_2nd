package com.keler.hook;

import android.app.Application;
import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.os.Process;
import android.system.Os;
import android.system.StructStat;

import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.lang.reflect.Method;
import java.net.URL;
import java.net.URLDecoder;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;

public final class NativeHook {
    private static final String MODULE_PKG = "com.keler.hook";
    private static boolean sAttachHooked = false;
    private static boolean sLoaded = false;

    private static native void nativeInstall();
    private static native void nativeRefresh();

    private static void refreshLoop() {
        Thread t = new Thread(new Runnable() {
            @Override public void run() {
                for (int i = 0; i < 24; i++) {
                    try { Thread.sleep(500); } catch (Throwable ignored) {}
                    try { nativeRefresh(); } catch (Throwable ignored) {}
                }
            }
        }, "KelerNativeRefresh");
        t.setDaemon(true);
        t.start();
    }

    private static String moduleApkPath() {
        try {
            URL url = NativeHook.class.getProtectionDomain().getCodeSource().getLocation();
            if (url == null) return null;
            String p = URLDecoder.decode(url.getPath(), "UTF-8");
            if (p.startsWith("file:")) p = p.substring(5);
            if (p.endsWith(".apk") && new File(p).isFile()) return p;
        } catch (Throwable ignored) {
        }
        return null;
    }

    private static void copy(InputStream in, File out) throws Exception {
        OutputStream os = new FileOutputStream(out);
        try {
            byte[] buf = new byte[16384];
            int n;
            while ((n = in.read(buf)) > 0) os.write(buf, 0, n);
        } finally {
            try { os.close(); } catch (Throwable ignored) {}
            try { in.close(); } catch (Throwable ignored) {}
        }
        out.setReadable(true, false);
        out.setExecutable(true, false);
    }

    private static boolean extractFromApk(String apk, String entry, File out) {
        ZipFile z = null;
        try {
            z = new ZipFile(apk);
            ZipEntry e = z.getEntry(entry);
            if (e == null) return false;
            copy(z.getInputStream(e), out);
            return out.length() > 0;
        } catch (Throwable t) {
            XposedBridge.log("KelerHook native extract: " + t);
            return false;
        } finally {
            try { if (z != null) z.close(); } catch (Throwable ignored) {}
        }
    }

    /**
     * r40: our own File.isFile() hook hides /data/local/tmp/.ksys from scoped
     * apps, so stage lookup must bypass java.io.File and use Os.stat directly.
     */
    private static boolean stageOk(String path) {
        try {
            StructStat st = Os.stat(path);
            return st != null && st.st_size > 0;
        } catch (Throwable t) {
            return false;
        }
    }

    /** r40: read the .so from the module APK through the module ClassLoader. */
    private static boolean extractFromClassLoader(String entry, File out) {
        InputStream in = null;
        try {
            ClassLoader cl = NativeHook.class.getClassLoader();
            if (cl == null) return false;
            in = cl.getResourceAsStream(entry);
            if (in == null) return false;
            copy(in, out);
            return out.length() > 0;
        } catch (Throwable t) {
            XposedBridge.log("KelerHook native resource extract: " + t);
            return false;
        } finally {
            try { if (in != null) in.close(); } catch (Throwable ignored) {}
        }
    }

    public static synchronized void install(Context ctx) {
        if (sLoaded) return;
        String abi = Process.is64Bit() ? "arm64-v8a" : "armeabi-v7a";
        String entry = "lib/" + abi + "/libkelerhook.so";
        File stage = new File("/data/local/tmp/.ksys/libkelerhook"
                + (Process.is64Bit() ? "64" : "32") + ".so");
        if (stageOk(stage.getAbsolutePath())) {
            try {
                System.load(stage.getAbsolutePath());
                nativeInstall();
                sLoaded = true;
                refreshLoop();
                XposedBridge.log("KelerHook native loaded stage=" + stage);
                return;
            } catch (Throwable t) {
                XposedBridge.log("KelerHook native stage load: " + t);
            }
        }
        if (ctx == null) return;
        File out = new File(ctx.getCacheDir(), "libkelerhook-" + abi + ".so");
        try {
            if (!out.exists() || out.length() == 0) {
                boolean got = extractFromClassLoader(entry, out);
                if (!got) {
                    String apk = moduleApkPath();
                    if (apk == null) {
                        try {
                            ApplicationInfo ai = ctx.getPackageManager()
                                    .getApplicationInfo(MODULE_PKG, 0);
                            if (ai.nativeLibraryDir != null) {
                                File direct = new File(ai.nativeLibraryDir, "libkelerhook.so");
                                if (direct.isFile()) {
                                    System.load(direct.getAbsolutePath());
                                    nativeInstall();
                                    sLoaded = true;
                                    refreshLoop();
                                    XposedBridge.log("KelerHook native loaded direct=" + direct);
                                    return;
                                }
                            }
                            apk = ai.sourceDir;
                        } catch (Throwable ignored) {
                        }
                    }
                    if (apk != null) extractFromApk(apk, entry, out);
                }
            }
            if (out.isFile() && out.length() > 0) {
                System.load(out.getAbsolutePath());
                nativeInstall();
                sLoaded = true;
                refreshLoop();
                XposedBridge.log("KelerHook native loaded abi=" + abi + " path=" + out);
            } else {
                XposedBridge.log("KelerHook native missing " + entry);
            }
        } catch (Throwable t) {
            XposedBridge.log("KelerHook native load: " + t);
        }
    }

    public static synchronized void hookAttach() {
        if (sAttachHooked) return;
        sAttachHooked = true;
        try {
            XposedHelpers.findAndHookMethod(Application.class, "attach",
                    Context.class, new XC_MethodHook() {
                        @Override protected void afterHookedMethod(MethodHookParam p) {
                            try {
                                install((Context) p.args[0]);
                            } catch (Throwable t) {
                                XposedBridge.log("KelerHook native attach: " + t);
                            }
                        }
                    });
        } catch (Throwable t) {
            XposedBridge.log("KelerHook native attach hook: " + t);
        }
        try {
            Object app = XposedHelpers.callStaticMethod(
                    Class.forName("android.app.ActivityThread"), "currentApplication");
            if (app instanceof Context) install((Context) app);
        } catch (Throwable ignored) {
        }
    }
}
