#!/usr/bin/env python3
"""
whyred_fix.py -- post-patch fixups for San-Kernel 4.4 + BakaSU + SUSFS v2.4.0 (whyred)

Run INSIDE the kernel tree AFTER, in this order:
  1. kernel/setup.sh                 (BakaSU -> KernelSU/ + drivers/kernelsu)
  2. patch -p1 < susfs_patch_to_4.4.patch   (upstream SUSFS patch; 3 hunks reject on San-Kernel)
  3. bash susfs_inline_hook_patches.sh .    (inline hook call sites)
  4. THIS SCRIPT

What it repairs:
  * fs/proc/cmdline.c   -- SUSFS /proc/cmdline spoof (hunk rejected: San-Kernel custom file)
  * fs/notify/fdinfo.c  -- SUS_KSTAT / SUS_MOUNT spoof in inotify_fdinfo (hunk #4 rejected)
  * fs/read_write.c     -- ksu_handle_sys_read takes 3 args in BakaSU (+jump_label.h)
  * fs/exec.c           -- post-execve su-fd hook call (inline sed was a no-op on 4.4) (+jump_label.h)
  * fs/stat.c           -- +jump_label.h
  * fs/open.c           -- +jump_label.h
  * drivers/input/input.c -- +jump_label.h
  * kernel/sys.c        -- literal "\\n" -> "\n" in pr_info
  * fs/proc/version.c   -- hardcode stock Nusantara banner
  * init/version.c      -- linux_banner (dmesg) = stock Nusantara banner
  * Makefile            -- CLANG_FLAGS += $(CLANG_PREFIX) so clang -no-integrated-as
                           finds <gcc-prefix>as in CI (San-Kernel dropped the flag)
  * localversion-st     -- removed so UTS_RELEASE is 4.4.302-perf (not 4.4.302-st80-perf)
  * whyred_defconfig    -- LOCALVERSION, SPOOF_KERNEL_VERSION_STRING, KSU/SUSFS switches

Idempotent. Exits non-zero if any anchor is missing.
"""
import glob
import os
import re
import sys

TREE = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else ".")
DEFCONFIG = "arch/arm64/configs/whyred_defconfig"


def log(msg):
    print(msg)


def read(rel):
    with open(os.path.join(TREE, rel), "r", encoding="utf-8", errors="surrogateescape") as f:
        return f.read()


def write(rel, data):
    with open(os.path.join(TREE, rel), "w", encoding="utf-8", errors="surrogateescape", newline="") as f:
        f.write(data)


def fail(msg):
    print("[-] FAIL: " + msg)
    sys.exit(1)


def require_once(data, needle, rel):
    n = data.count(needle)
    if n != 1:
        fail("%s: anchor count %d (expected 1) for: %r" % (rel, n, needle[:90]))
    return n


# --------------------------------------------------------------------------
# 1. fs/proc/cmdline.c
# --------------------------------------------------------------------------
def fix_cmdline():
    rel = "fs/proc/cmdline.c"
    data = read(rel)
    if "susfs_spoof_cmdline_or_bootconfig" in data:
        log("[=] %s already fixed" % rel)
        return
    old = (
        "#include <linux/seq_file.h>\n"
        "#include <asm/setup.h>\n"
        "\n"
        "static char new_command_line[COMMAND_LINE_SIZE];\n"
        "\n"
        "static int cmdline_proc_show(struct seq_file *m, void *v)\n"
        "{\n"
        "\tseq_printf(m, \"%s\\n\", new_command_line);\n"
        "\treturn 0;\n"
        "}\n"
    )
    new = (
        "#include <linux/seq_file.h>\n"
        "#include <linux/jump_label.h>\n"
        "#include <asm/setup.h>\n"
        "\n"
        "#ifdef CONFIG_KSU_SUSFS_SPOOF_CMDLINE_OR_BOOTCONFIG\n"
        "extern struct static_key_false susfs_is_fake_cmdline_or_bootconfig_buffer_set;\n"
        "extern void susfs_spoof_cmdline_or_bootconfig(struct seq_file *m);\n"
        "#endif\n"
        "\n"
        "static char new_command_line[COMMAND_LINE_SIZE];\n"
        "\n"
        "static int cmdline_proc_show(struct seq_file *m, void *v)\n"
        "{\n"
        "#ifdef CONFIG_KSU_SUSFS_SPOOF_CMDLINE_OR_BOOTCONFIG\n"
        "\tif (static_branch_likely(&susfs_is_fake_cmdline_or_bootconfig_buffer_set)) {\n"
        "\t\tsusfs_spoof_cmdline_or_bootconfig(m);\n"
        "\t\tseq_putc(m, '\\n');\n"
        "\t\treturn 0;\n"
        "\t}\n"
        "#endif\n"
        "\tseq_printf(m, \"%s\\n\", new_command_line);\n"
        "\treturn 0;\n"
        "}\n"
    )
    require_once(data, old, rel)
    write(rel, data.replace(old, new, 1))
    log("[+] %s patched (SUSFS /proc/cmdline spoof)" % rel)


# --------------------------------------------------------------------------
# 2. fs/notify/fdinfo.c
# --------------------------------------------------------------------------
def fix_fdinfo():
    rel = "fs/notify/fdinfo.c"
    data = read(rel)
    if "susfs_sus_kstat_spoof_inotify_fdinfo(&ino" in data:
        log("[=] %s already fixed" % rel)
        return
    old = (
        "\tinode_mark = container_of(mark, struct inotify_inode_mark, fsn_mark);\n"
        "\tinode = igrab(mark->inode);\n"
        "\tif (inode) {\n"
        "\t\tseq_printf(m, \"inotify wd:%x ino:%lx sdev:%x mask:%x ignored_mask:0 \",\n"
        "\t\t\t   inode_mark->wd, inode->i_ino, inode->i_sb->s_dev,\n"
        "\t\t\t   inotify_mark_user_mask(mark));\n"
    )
    new = (
        "\tinode_mark = container_of(mark, struct inotify_inode_mark, fsn_mark);\n"
        "\tinode = igrab(mark->inode);\n"
        "\tif (inode) {\n"
        "#ifdef CONFIG_KSU_SUSFS_SUS_KSTAT\n"
        "\t\tif (susfs_is_current_app_uid()) {\n"
        "\t\t\tbool is_fuse = false;\n"
        "\t\t\tif (susfs_is_inode_sus_kstat(inode, &is_fuse)) {\n"
        "\t\t\t\tunsigned long ino = inode->i_ino;\n"
        "\t\t\t\tdev_t dev = inode->i_sb->s_dev;\n"
        "\t\t\t\tsusfs_sus_kstat_spoof_inotify_fdinfo(&ino, &dev);\n"
        "\t\t\t\tseq_printf(m, \"inotify wd:%x ino:%lx sdev:%x mask:%x ignored_mask:0 \",\n"
        "\t\t\t\t\t   inode_mark->wd, ino, dev,\n"
        "\t\t\t\t\t   inotify_mark_user_mask(mark));\n"
        "\t\t\t\tshow_mark_fhandle(m, inode);\n"
        "\t\t\t\tseq_putc(m, '\\n');\n"
        "\t\t\t\tiput(inode);\n"
        "\t\t\t\treturn;\n"
        "\t\t\t}\n"
        "\t\t}\n"
        "#endif /* CONFIG_KSU_SUSFS_SUS_KSTAT */\n"
        "#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n"
        "\t\tif (likely(susfs_is_current_proc_umounted())) {\n"
        "\t\t\tstruct mount *mnt = real_mount(file->f_path.mnt);\n"
        "\t\t\tif (mnt->mnt_id >= DEFAULT_KSU_MNT_ID) {\n"
        "\t\t\t\tstruct path path;\n"
        "\t\t\t\tchar *pathname = kmalloc(PAGE_SIZE, GFP_KERNEL);\n"
        "\t\t\t\tchar *dpath;\n"
        "\n"
        "\t\t\t\tif (!pathname)\n"
        "\t\t\t\t\tgoto orig_flow;\n"
        "\t\t\t\tdpath = d_path(&file->f_path, pathname, PAGE_SIZE);\n"
        "\t\t\t\tif (IS_ERR_OR_NULL(dpath))\n"
        "\t\t\t\t\tgoto out_kfree;\n"
        "\t\t\t\tif (kern_path(dpath, 0, &path))\n"
        "\t\t\t\t\tgoto out_kfree;\n"
        "\t\t\t\tif (!d_backing_inode(path.dentry))\n"
        "\t\t\t\t\tgoto out_path_put;\n"
        "\t\t\t\tseq_printf(m, \"inotify wd:%x ino:%lx sdev:%x mask:%x ignored_mask:0 \",\n"
        "\t\t\t\t\t   inode_mark->wd,\n"
        "\t\t\t\t\t   d_backing_inode(path.dentry)->i_ino,\n"
        "\t\t\t\t\t   d_backing_inode(path.dentry)->i_sb->s_dev,\n"
        "\t\t\t\t\t   inotify_mark_user_mask(mark));\n"
        "\t\t\t\tshow_mark_fhandle(m, d_backing_inode(path.dentry));\n"
        "\t\t\t\tseq_putc(m, '\\n');\n"
        "\t\t\t\tpath_put(&path);\n"
        "\t\t\t\tkfree(pathname);\n"
        "\t\t\t\tiput(inode);\n"
        "\t\t\t\treturn;\n"
        "out_path_put:\n"
        "\t\t\t\tpath_put(&path);\n"
        "out_kfree:\n"
        "\t\t\t\tkfree(pathname);\n"
        "\t\t\t}\n"
        "\t\t}\n"
        "orig_flow:\n"
        "#endif /* CONFIG_KSU_SUSFS_SUS_MOUNT */\n"
        "\t\tseq_printf(m, \"inotify wd:%x ino:%lx sdev:%x mask:%x ignored_mask:0 \",\n"
        "\t\t\t   inode_mark->wd, inode->i_ino, inode->i_sb->s_dev,\n"
        "\t\t\t   inotify_mark_user_mask(mark));\n"
    )
    require_once(data, old, rel)
    data = data.replace(old, new, 1)
    for inc in ("linux/slab.h", "linux/dcache.h", "linux/mm.h"):
        line = "#include <%s>\n" % inc
        if line not in data:
            a = "#include <linux/fs.h>\n"
            require_once(data, a, rel)
            data = data.replace(a, a + line, 1)
    write(rel, data)
    log("[+] %s patched (inotify fdinfo SUS_KSTAT/SUS_MOUNT)" % rel)


# --------------------------------------------------------------------------
# 2b. fs/proc/base.c susfs_def.h include (upstream hunk #1 rejected)
# --------------------------------------------------------------------------
def fix_proc_base_include():
    rel = "fs/proc/base.c"
    data = read(rel)
    if "linux/susfs_def.h" in data:
        log("[=] %s already has susfs_def.h" % rel)
        return
    old = "#include <linux/posix-timers.h>\n"
    new = (
        "#include <linux/posix-timers.h>\n"
        "#if defined(CONFIG_KSU_SUSFS_SUS_MAP) || defined(CONFIG_KSU_SUSFS_OPEN_REDIRECT)\n"
        "#include <linux/susfs_def.h>\n"
        "#endif\n"
    )
    require_once(data, old, rel)
    write(rel, data.replace(old, new, 1))
    log("[+] %s: susfs_def.h include restored (rejected hunk #1)" % rel)


# --------------------------------------------------------------------------
# 3. fs/read_write.c
# --------------------------------------------------------------------------
def fix_read_write():
    rel = "fs/read_write.c"
    data = read(rel)
    if "ksu_handle_sys_read(fd, &buf, &count);" in data:
        log("[=] %s already fixed" % rel)
        return
    old_decl = "extern __attribute__((cold)) int ksu_handle_sys_read(unsigned int fd);"
    new_decl = "extern int ksu_handle_sys_read(unsigned int fd, char __user **buf_ptr, size_t *count_ptr);"
    require_once(data, old_decl, rel)
    data = data.replace(old_decl, new_decl, 1)
    old_call = "\t\tksu_handle_sys_read(fd);"
    new_call = "\t\tksu_handle_sys_read(fd, &buf, &count);"
    require_once(data, old_call, rel)
    data = data.replace(old_call, new_call, 1)
    if "#include <linux/jump_label.h>" not in data:
        m = re.search(r"^#include <linux/slab\.h>[ \t]*$", data, re.M)
        if not m:
            fail("%s: slab.h include anchor not found" % rel)
        data = data[:m.end()] + "\n#include <linux/jump_label.h>" + data[m.end():]
    write(rel, data)
    log("[+] %s patched (ksu_handle_sys_read 3-arg + jump_label.h)" % rel)


# --------------------------------------------------------------------------
# 4. fs/exec.c
# --------------------------------------------------------------------------
def fix_exec():
    rel = "fs/exec.c"
    data = read(rel)
    if "ksu_handle_post_execveat_sucompat(&fd, &filename, &argv" in data:
        log("[=] %s already fixed" % rel)
        return
    old = "\tretval = exec_binprm(bprm);\n\tif (retval < 0)\n\t\tgoto out;\n"
    new = (
        "\tretval = exec_binprm(bprm);\n"
        "\tif (retval < 0)\n"
        "\t\tgoto out;\n"
        "#ifdef CONFIG_KSU_SUSFS\n"
        "\tif (unlikely(is_su_session))\n"
        "\t\t(void)ksu_handle_post_execveat_sucompat(&fd, &filename, &argv, &envp, &flags, &retval);\n"
        "#endif\n"
    )
    require_once(data, old, rel)
    data = data.replace(old, new, 1)
    if "#include <linux/jump_label.h>" not in data:
        a = "#ifdef CONFIG_KSU_SUSFS\n#include <linux/susfs_def.h>\n#endif\n"
        require_once(data, a, rel)
        data = data.replace(a, a.rstrip("\n") + "\n#include <linux/jump_label.h>\n", 1)
    write(rel, data)
    log("[+] %s patched (post-execve su-fd hook + jump_label.h)" % rel)


# --------------------------------------------------------------------------
# 5. jump_label.h for files that rely on module.h only
# --------------------------------------------------------------------------
def fix_jump_label():
    for rel, anchor in (
        ("fs/open.c", "#include <linux/susfs_def.h>"),
        ("fs/stat.c", "#include <asm/uaccess.h>"),
        ("drivers/input/input.c", "#include <linux/module.h>"),
        ("fs/proc/base.c", "#include <linux/susfs_def.h>"),
    ):
        data = read(rel)
        if "#include <linux/jump_label.h>" in data:
            log("[=] %s already has jump_label.h" % rel)
            continue
        require_once(data, anchor, rel)
        data = data.replace(anchor, "#include <linux/jump_label.h>\n" + anchor, 1)
        write(rel, data)
        log("[+] %s: +jump_label.h" % rel)


# --------------------------------------------------------------------------
# 6. kernel/sys.c literal "\\n"
# --------------------------------------------------------------------------
def fix_sys_newline():
    rel = "kernel/sys.c"
    data = read(rel)
    old = 'ksu_handle_setresuid()\\\\n'
    if old not in data:
        log("[=] %s: newline escape ok" % rel)
        return
    data = data.replace(old, 'ksu_handle_setresuid()\\n')
    write(rel, data)
    log("[+] %s: fixed escaped newline in pr_info" % rel)


# --------------------------------------------------------------------------
# 7. fs/proc/version.c hardcoded stock Nusantara banner
# --------------------------------------------------------------------------
def fix_proc_version():
    rel = "fs/proc/version.c"
    data = read(rel)
    if "zacky@android-build" in data:
        log("[=] %s already fixed" % rel)
        return
    old = (
        "static int version_proc_show(struct seq_file *m, void *v)\n"
        "{\n"
        "\tseq_printf(m, linux_proc_banner,\n"
        "\t\tutsname()->sysname,\n"
        "\t\tutsname()->release,\n"
        "\t\tutsname()->version);\n"
        "\treturn 0;\n"
        "}\n"
    )
    new = (
        "static int version_proc_show(struct seq_file *m, void *v)\n"
        "{\n"
        "\t/* spoofed to match stock Nusantara boot.img banner */\n"
        "\tseq_printf(m, \"Linux version %s (zacky@android-build) \"\n"
        "\t\t\"(Proton clang version 12.0.0 (https://github.com/llvm/llvm-project \"\n"
        "\t\t\"52586c46b0883600a332fd64731dc5287981f980)) %s\\n\",\n"
        "\t\tutsname()->release, utsname()->version);\n"
        "\treturn 0;\n"
        "}\n"
    )
    require_once(data, old, rel)
    write(rel, data.replace(old, new, 1))
    log("[+] %s patched (stock Nusantara banner)" % rel)


# --------------------------------------------------------------------------
# 7b. init/version.c linux_banner (dmesg) = stock Nusantara banner
# --------------------------------------------------------------------------
def fix_init_banner():
    rel = "init/version.c"
    data = read(rel)
    if "(zacky@android-build)" in data:
        log("[=] %s already fixed" % rel)
        return
    old = (
        "#ifdef CONFIG_SPOOF_KERNEL_VERSION\n"
        "const char linux_banner[] = FIXED_LINUX_BANNER;\n"
        "#else\n"
    )
    new = (
        "#ifdef CONFIG_SPOOF_KERNEL_VERSION\n"
        "const char linux_banner[] =\n"
        "\t\"Linux version \" UTS_RELEASE \" (zacky@android-build) \"\n"
        "\t\"(Proton clang version 12.0.0 (https://github.com/llvm/llvm-project \"\n"
        "\t\"52586c46b0883600a332fd64731dc5287981f980)) \" FIXED_UTS_VERSION \"\\n\";\n"
        "#else\n"
    )
    require_once(data, old, rel)
    write(rel, data.replace(old, new, 1))
    log("[+] %s patched (stock Nusantara linux_banner)" % rel)


# --------------------------------------------------------------------------
# 7c. Makefile: pass --prefix=<gcc-prefix> to clang (-no-integrated-as)
# --------------------------------------------------------------------------
def fix_makefile_clang_prefix():
    rel = "Makefile"
    data = read(rel)
    if "CLANG_FLAGS\t+= $(CLANG_PREFIX)" in data:
        log("[=] %s already passes $(CLANG_PREFIX) to clang" % rel)
        return
    old = "CLANG_PREFIX\t:= --prefix=$(GCC_TOOLCHAIN_DIR)$(notdir $(CROSS_COMPILE))\n"
    require_once(data, old, rel)
    new = old + "CLANG_FLAGS\t+= $(CLANG_PREFIX)\n"
    write(rel, data.replace(old, new, 1))
    log("[+] Makefile patched (CLANG_FLAGS += $(CLANG_PREFIX))")


# --------------------------------------------------------------------------
# 7d. localversion-st: keep UTS_RELEASE == 4.4.302-perf
# --------------------------------------------------------------------------
def fix_localversion():
    rel = "localversion-st"
    p = os.path.join(TREE, rel)
    if not os.path.exists(p):
        log("[=] %s absent" % rel)
        return
    with open(p, "r", encoding="utf-8", errors="surrogateescape") as f:
        val = f.read().strip()
    os.remove(p)
    log("[+] removed %s (was %r) -> UTS_RELEASE = 4.4.302-perf" % (rel, val))


# --------------------------------------------------------------------------
# 8. defconfig
# --------------------------------------------------------------------------
WANT_ON = [
    "CONFIG_KSU",
    "CONFIG_KSU_SUSFS",
    "CONFIG_KSU_MULTI_MANAGER_SUPPORT",
    "CONFIG_KALLSYMS",
    "CONFIG_KALLSYMS_ALL",
    "CONFIG_THREAD_INFO_IN_TASK",
    "CONFIG_KSU_SUSFS_SUS_PATH",
    "CONFIG_KSU_SUSFS_SUS_MOUNT",
    "CONFIG_KSU_SUSFS_SUS_KSTAT",
    "CONFIG_KSU_SUSFS_SPOOF_UNAME",
    "CONFIG_KSU_SUSFS_ENABLE_LOG",
    "CONFIG_KSU_SUSFS_HIDE_KSU_SUSFS_SYMBOLS",
    "CONFIG_KSU_SUSFS_SPOOF_CMDLINE_OR_BOOTCONFIG",
    "CONFIG_KSU_SUSFS_OPEN_REDIRECT",
    "CONFIG_KSU_SUSFS_SUS_MAP",
    "CONFIG_KSU_SUSFS_PRIORITY_UID_FILTER",
]
WANT_OFF = [
    "CONFIG_IKCONFIG_PROC",
    "CONFIG_KSU_MANUAL_HOOK",
    "CONFIG_KSU_TRACEPOINT_HOOK",
    "CONFIG_KSU_KPROBES_KSUD",
    "CONFIG_KSU_DEBUG",
    "CONFIG_LTO_CLANG",
]
WANT_STR = {
    "CONFIG_LOCALVERSION": 'CONFIG_LOCALVERSION="-perf"',
    "CONFIG_SPOOF_KERNEL_VERSION_STRING": 'CONFIG_SPOOF_KERNEL_VERSION_STRING="#1 SMP PREEMPT Thu Dec 22 16:35:51 WIB 2022"',
}


def fix_defconfig():
    rel = DEFCONFIG
    p = os.path.join(TREE, rel)
    if not os.path.exists(p):
        fail("defconfig %s missing" % rel)
    with open(p, "r", encoding="utf-8", errors="surrogateescape") as f:
        lines = f.read().splitlines()

    out = []
    seen_on, seen_off, seen_str = set(), set(), set()
    for ln in lines:
        s = ln.strip()
        if s == "CONFIG_KSU_SUSFS_PRIORITY_UID_FILTER":
            # bare line written by patch-susfs action (invalid kconfig line)
            continue
        if s.startswith("# CONFIG_") and s.endswith(" is not set"):
            name = s[2:].split(" ")[0]
            if name in WANT_ON:
                continue
            if name in WANT_OFF:
                if name in seen_off:
                    continue
                seen_off.add(name)
                out.append("# %s is not set" % name)
                continue
        if s.startswith("CONFIG_") and "=" in s:
            name = s.split("=", 1)[0]
            if name in WANT_ON:
                if name not in seen_on:
                    seen_on.add(name)
                    out.append("%s=y" % name)
                continue
            if name in WANT_OFF:
                continue
            if name in WANT_STR:
                if name not in seen_str:
                    seen_str.add(name)
                    out.append(WANT_STR[name])
                continue
        out.append(ln)

    for name in WANT_OFF:
        if name not in seen_off:
            out.append("# %s is not set" % name)
    for name in WANT_ON:
        if name not in seen_on:
            out.append("%s=y" % name)
    for name, line in WANT_STR.items():
        if name not in seen_str:
            out.append(line)

    write(rel, "\n".join(out) + "\n")
    log("[+] %s normalised (%d ON, %d OFF, %d STR)" % (rel, len(WANT_ON), len(WANT_OFF), len(WANT_STR)))


# --------------------------------------------------------------------------
# 9. cleanup rejects
# --------------------------------------------------------------------------
def cleanup_rejects():
    n = 0
    for pat in ("**/*.rej", "**/*.orig"):
        for p in glob.glob(os.path.join(TREE, pat), recursive=True):
            try:
                os.remove(p)
                n += 1
            except OSError as e:
                log("[!] could not remove %s: %s" % (p, e))
    log("[+] removed %d .rej/.orig files" % n)


# --------------------------------------------------------------------------
# 10. final self-check
# --------------------------------------------------------------------------
def verify():
    d = read(DEFCONFIG)
    checks = [
        ("fs/proc/cmdline.c", "susfs_spoof_cmdline_or_bootconfig(m);"),
        ("fs/proc/cmdline.c", "susfs_is_fake_cmdline_or_bootconfig_buffer_set"),
        ("fs/notify/fdinfo.c", "susfs_sus_kstat_spoof_inotify_fdinfo(&ino"),
        ("fs/notify/fdinfo.c", "orig_flow:"),
        ("fs/read_write.c", "ksu_handle_sys_read(fd, &buf, &count);"),
        ("fs/exec.c", "ksu_handle_post_execveat_sucompat(&fd, &filename, &argv"),
        ("fs/exec.c", "ksu_handle_execveat(&fd, &filename, &argv"),
        ("fs/open.c", "ksu_handle_faccessat(&dfd, &fname, &mode, NULL);"),
        ("fs/stat.c", "ksu_handle_vfs_fstat(fd, &stat->size);"),
        ("fs/stat.c", "ksu_handle_stat(&dfd, &fname, &flag);"),
        ("drivers/input/input.c", "ksu_handle_input_handle_event(&type, &code, &value);"),
        ("kernel/reboot.c", "ksu_handle_sys_reboot(magic1, magic2, cmd, &arg);"),
        ("kernel/sys.c", "ksu_handle_setresuid(ruid, euid, suid)"),
        ("fs/proc/base.c", "#include <linux/susfs_def.h>"),
        ("fs/proc/version.c", "zacky@android-build"),
        ("init/version.c", "(zacky@android-build)"),
        ("init/version.c", "const char linux_banner[] =\n"),
        ("Makefile", "CLANG_FLAGS\t+= $(CLANG_PREFIX)"),
        ("fs/namei.c", "\nint filename_lookup(int dfd, struct filename *name, unsigned flags,"),
        ("fs/open.c", "#include <linux/jump_label.h>"),
        ("fs/stat.c", "#include <linux/jump_label.h>"),
        ("fs/read_write.c", "#include <linux/jump_label.h>"),
        ("fs/proc/cmdline.c", "#include <linux/jump_label.h>"),
    ]
    bad = 0
    for rel, needle in checks:
        data = read(rel)
        if needle not in data:
            print("[-] MISSING %s :: %s" % (rel, needle))
            bad += 1
        else:
            print("[ok] %s :: %s" % (rel, needle[:70]))
    if bad:
        fail("%d file checks failed" % bad)

    need = [
        "CONFIG_KSU=y",
        "CONFIG_KSU_SUSFS=y",
        "CONFIG_KALLSYMS_ALL=y",
        "# CONFIG_IKCONFIG_PROC is not set",
        'CONFIG_LOCALVERSION="-perf"',
        "CONFIG_KSU_SUSFS_HIDE_KSU_SUSFS_SYMBOLS=y",
        "CONFIG_KSU_SUSFS_PRIORITY_UID_FILTER=y",
        "CONFIG_KSU_MULTI_MANAGER_SUPPORT=y",
        'CONFIG_SPOOF_KERNEL_VERSION_STRING="#1 SMP PREEMPT Thu Dec 22 16:35:51 WIB 2022"',
    ]
    for n in need:
        if n not in d:
            fail("defconfig missing: " + n)
    for n in ["CONFIG_KSU_MANUAL_HOOK=y", "CONFIG_KSU_TRACEPOINT_HOOK=y", "CONFIG_SPOOF_KERNEL_VERSION_STRING=y"]:
        if n in d:
            fail("defconfig has forbidden: " + n)
    if os.path.exists(os.path.join(TREE, "localversion-st")):
        fail("localversion-st still present -> UTS_RELEASE would be 4.4.302-st80-perf")
    log("[+] defconfig verified")


def main():
    fix_cmdline()
    fix_fdinfo()
    fix_proc_base_include()
    fix_read_write()
    fix_exec()
    fix_jump_label()
    fix_sys_newline()
    fix_proc_version()
    fix_init_banner()
    fix_makefile_clang_prefix()
    fix_localversion()
    fix_defconfig()
    cleanup_rejects()
    verify()
    log("[+] WHYRED FIX COMPLETE")


if __name__ == "__main__":
    main()
