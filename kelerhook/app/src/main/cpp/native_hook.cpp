#include <jni.h>
#include <cstring>
#include <sys/system_properties.h>
#include <android/log.h>

#include "xhook.h"

#define LOG_TAG "KelerNative"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, LOG_TAG, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, __VA_ARGS__)

static int (*orig_system_property_get)(const char *, char *) = nullptr;
static bool registered = false;
static bool logged_board = false;

static const char *override_value(const char *name) {
    if (!name) return nullptr;
    // r40: hide module bookkeeping props + unlock/USB indicators from native readers
    if (!strncmp(name, "persist.keler.", 14) || !strncmp(name, "ro.keler.", 9)) return "";
    if (!strcmp(name, "sys.oem_unlock_allowed") ||
        !strcmp(name, "sys.oem_unlock_supported") ||
        !strcmp(name, "ro.oem_unlock_supported")) return "0";
    if (!strcmp(name, "persist.sys.usb.config") ||
        !strcmp(name, "sys.usb.config") ||
        !strcmp(name, "sys.usb.state")) return "mtp";
    // r41: JANGAN override ro.product.board / ro.board.platform / ro.boot.product.board.
    // hw_get_module("gralloc") memilih gralloc.<ro.product.board>.so; nilai msmnile
    // membuat 32-bit Adreno-GLES jatuh ke gralloc.default -> "Failed to open the
    // Gralloc device, error: -22" -> eglInitialize EGL_BAD_ALLOC -> RenderThread
    // SIGABRT EGL_NOT_INITIALIZED. Build.BOARD tetap di-spoof di sisi Java.
    // r43: realme 2 Pro (RMX1801) - SDM660 (matches realme stock ro.soc.model)
    if (!strcmp(name, "ro.chipname")) return "SDM660";
    if (!strcmp(name, "ro.hardware.chipname")) return "SDM660";
    if (!strcmp(name, "ro.soc.model")) return "SDM660";
    if (!strcmp(name, "ro.soc.manufacturer")) return "Qualcomm";
    return nullptr;
}

static int keler_system_property_get(const char *name, char *value) {
    const char *v = override_value(name);
    if (v != nullptr && value != nullptr) {
        if (!logged_board && !strcmp(name, "ro.product.board")) {
            logged_board = true;
            LOGI("native override %s=%s", name, v);
        }
        size_t n = strlen(v);
        if (n >= PROP_VALUE_MAX) n = PROP_VALUE_MAX - 1;
        memcpy(value, v, n);
        value[n] = '\0';
        return (int) n;
    }
    if (orig_system_property_get != nullptr) {
        return orig_system_property_get(name, value);
    }
    if (value != nullptr) value[0] = '\0';
    return 0;
}

extern "C" JNIEXPORT void JNICALL
Java_com_keler_hook_NativeHook_nativeInstall(JNIEnv *, jclass) {
    if (registered) return;
    int rc = xhook_register(".*\\.so$", "__system_property_get",
                            (void *) keler_system_property_get,
                            (void **) &orig_system_property_get);
    int rr = xhook_refresh(0);
    registered = (rc == 0);
    LOGI("xhook register rc=%d refresh=%d orig=%p", rc, rr, orig_system_property_get);
    if (!registered) {
        LOGE("xhook register failed");
    }
}

extern "C" JNIEXPORT void JNICALL
Java_com_keler_hook_NativeHook_nativeRefresh(JNIEnv *, jclass) {
    if (registered) xhook_refresh(0);
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_keler_hook_NativeHook_nativeProbe(JNIEnv *env, jclass) {
    char buf[PROP_VALUE_MAX];
    buf[0] = '\0';
    __system_property_get("ro.product.board", buf);
    return env->NewStringUTF(buf);
}
