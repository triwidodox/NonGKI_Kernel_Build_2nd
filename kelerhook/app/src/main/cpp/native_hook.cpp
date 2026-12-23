#include <jni.h>
#include <cstring>
#include <dlfcn.h>
#include <sys/system_properties.h>
#include <android/log.h>

#include "dobby.h"

#define LOG_TAG "KelerNative"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, LOG_TAG, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, __VA_ARGS__)

static int (*orig_system_property_get)(const char *, char *) = nullptr;
static bool installed = false;

static const char *override_value(const char *name) {
    if (!name) return nullptr;
    if (!strcmp(name, "ro.product.board")) return "msmnile";
    if (!strcmp(name, "ro.boot.product.board")) return "msmnile";
    if (!strcmp(name, "ro.board.platform")) return "msmnile";
    if (!strcmp(name, "ro.chipname")) return "SM8150";
    if (!strcmp(name, "ro.hardware.chipname")) return "SM8150";
    if (!strcmp(name, "ro.soc.model")) return "SM8150";
    if (!strcmp(name, "ro.soc.manufacturer")) return "Qualcomm";
    return nullptr;
}

static int keler_system_property_get(const char *name, char *value) {
    const char *v = override_value(name);
    if (v != nullptr && value != nullptr) {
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
    if (installed) return;
    void *sym = dlsym(RTLD_DEFAULT, "__system_property_get");
    if (sym == nullptr) sym = dlsym(RTLD_NEXT, "__system_property_get");
    if (sym == nullptr) {
        LOGE("__system_property_get not found");
        return;
    }
    int rc = DobbyHook(sym, (void *) keler_system_property_get,
                       (void **) &orig_system_property_get);
    installed = (rc == 0);
    LOGI("DobbyHook __system_property_get rc=%d orig=%p", rc, orig_system_property_get);
}
