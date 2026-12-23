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
# 7. fs/proc/version.c -- stock Nusantara banner, but release/version follow
#    the SUSFS uname spoof (set_uname) so /proc/version == uname -a
# --------------------------------------------------------------------------
VERSION_C = (
    "#include <linux/fs.h>\n"
    "#include <linux/init.h>\n"
    "#include <linux/jump_label.h>\n"
    "#include <linux/kernel.h>\n"
    "#include <linux/proc_fs.h>\n"
    "#include <linux/seq_file.h>\n"
    "#include <linux/string.h>\n"
    "#include <linux/uaccess.h>\n"
    "#include <linux/utsname.h>\n"
    "\n"
    "#ifdef CONFIG_KSU_SUSFS_SPOOF_UNAME\n"
    "extern struct static_key_false susfs_is_uname_spoof_buffer_set;\n"
    "extern void susfs_spoof_uname(struct new_utsname *tmp);\n"
    "#endif\n"
    "\n"
    "/* KelerSpoof: banner runtime, ditulis root lewat /proc/keler_version_banner.\n"
    " * Fallback selalu netral (tanpa nama builder/compiler ROM). */\n"
    "char keler_version_banner[256];\n"
    "\n"
    "static ssize_t keler_version_banner_write(struct file *file,\n"
    "\t\t\t\t\t const char __user *ubuf, size_t count, loff_t *ppos)\n"
    "{\n"
    "\tchar buf[256];\n"
    "\tsize_t n;\n"
    "\n"
    "\tif (*ppos != 0)\n"
    "\t\treturn -EINVAL;\n"
    "\tn = count;\n"
    "\tif (n >= sizeof(buf))\n"
    "\t\tn = sizeof(buf) - 1;\n"
    "\tif (copy_from_user(buf, ubuf, n))\n"
    "\t\treturn -EFAULT;\n"
    "\tbuf[n] = '\\0';\n"
    "\twhile (n > 0 && (buf[n - 1] == '\\n' || buf[n - 1] == '\\r'))\n"
    "\t\tbuf[--n] = '\\0';\n"
    "\tif (n == 1 && buf[0] == '-')\n"
    "\t\tbuf[0] = '\\0';\n"
    "\tstrlcpy(keler_version_banner, buf, sizeof(keler_version_banner));\n"
    "\treturn count;\n"
    "}\n"
    "\n"
    "static const struct file_operations keler_version_banner_fops = {\n"
    "\t.write\t\t= keler_version_banner_write,\n"
    "\t.llseek\t\t= no_llseek,\n"
    "};\n"
    "\n"
    "static int version_proc_show(struct seq_file *m, void *v)\n"
    "{\n"
    "\tstruct new_utsname tmp;\n"
    "\n"
    "\tif (keler_version_banner[0]) {\n"
    "\t\tseq_printf(m, \"%s\\n\", keler_version_banner);\n"
    "\t\treturn 0;\n"
    "\t}\n"
    "\tmemcpy(&tmp, utsname(), sizeof(tmp));\n"
    "#ifdef CONFIG_KSU_SUSFS_SPOOF_UNAME\n"
    "\tif (static_branch_likely(&susfs_is_uname_spoof_buffer_set))\n"
    "\t\tsusfs_spoof_uname(&tmp);\n"
    "#endif\n"
    "\tseq_printf(m, \"Linux version %s (android-build@android-build) \"\n"
    "\t\t\"(clang version 8.0.12 for Android NDK) %s\\n\",\n"
    "\t\ttmp.release, tmp.version);\n"
    "\treturn 0;\n"
    "}\n"
    "\n"
    "static int version_proc_open(struct inode *inode, struct file *file)\n"
    "{\n"
    "\treturn single_open(file, version_proc_show, NULL);\n"
    "}\n"
    "\n"
    "static const struct file_operations version_proc_fops = {\n"
    "\t.open\t\t= version_proc_open,\n"
    "\t.read\t\t= seq_read,\n"
    "\t.llseek\t\t= seq_lseek,\n"
    "\t.release\t= single_release,\n"
    "};\n"
    "\n"
    "static int __init proc_version_init(void)\n"
    "{\n"
    "\tproc_create(\"version\", 0, NULL, &version_proc_fops);\n"
    "\tproc_create(\"keler_version_banner\", 0200, NULL,\n"
    "\t\t    &keler_version_banner_fops);\n"
    "\treturn 0;\n"
    "}\n"
    "fs_initcall(proc_version_init);\n"
)


def fix_proc_version():
    rel = "fs/proc/version.c"
    data = read(rel)
    if "keler_version_banner" in data:
        log("[=] %s already fixed (runtime banner + clean fallback)" % rel)
        return
    write(rel, VERSION_C)
    log("[+] %s patched (runtime banner + clean fallback)" % rel)


# --------------------------------------------------------------------------
# 7a. fs/proc/cpuinfo.c -- runtime /proc/cpuinfo spoof buffer
#     write fake cpuinfo to /proc/cpuinfo_spoof (root only); "-" clears
# --------------------------------------------------------------------------
CPUINFO_C = (
    "#include <linux/fs.h>\n"
    "#include <linux/init.h>\n"
    "#include <linux/proc_fs.h>\n"
    "#include <linux/seq_file.h>\n"
    "#include <linux/uaccess.h>\n"
    "\n"
    "extern const struct seq_operations cpuinfo_op;\n"
    "\n"
    "/* KelerSpoof: runtime /proc/cpuinfo spoof buffer (write to /proc/cpuinfo_spoof) */\n"
    "#define KELER_CPUINFO_MAX 8191\n"
    "static char keler_cpuinfo_buf[KELER_CPUINFO_MAX + 1];\n"
    "static size_t keler_cpuinfo_len;\n"
    "\n"
    "static int keler_cpuinfo_show(struct seq_file *m, void *v)\n"
    "{\n"
    "\tif (keler_cpuinfo_len) {\n"
    "\t\tseq_puts(m, keler_cpuinfo_buf);\n"
    "\t\treturn 0;\n"
    "\t}\n"
    "\treturn cpuinfo_op.show(m, v);\n"
    "}\n"
    "\n"
    "static struct seq_operations keler_cpuinfo_op;\n"
    "\n"
    "static int cpuinfo_open(struct inode *inode, struct file *file)\n"
    "{\n"
    "\treturn seq_open(file, &keler_cpuinfo_op);\n"
    "}\n"
    "\n"
    "static const struct file_operations proc_cpuinfo_operations = {\n"
    "\t.open\t\t= cpuinfo_open,\n"
    "\t.read\t\t= seq_read,\n"
    "\t.llseek\t\t= seq_lseek,\n"
    "\t.release\t= seq_release,\n"
    "};\n"
    "\n"
    "static ssize_t keler_cpuinfo_spoof_write(struct file *file,\n"
    "\t\t\t\t\t const char __user *ubuf,\n"
    "\t\t\t\t\t size_t count, loff_t *ppos)\n"
    "{\n"
    "\tif (count > KELER_CPUINFO_MAX)\n"
    "\t\treturn -EINVAL;\n"
    "\tif (count == 0) {\n"
    "\t\tkeler_cpuinfo_len = 0;\n"
    "\t\tkeler_cpuinfo_buf[0] = '\\0';\n"
    "\t\treturn 0;\n"
    "\t}\n"
    "\tif (copy_from_user(keler_cpuinfo_buf, ubuf, count))\n"
    "\t\treturn -EFAULT;\n"
    "\tkeler_cpuinfo_buf[count] = '\\0';\n"
    "\tif (count == 1 && keler_cpuinfo_buf[0] == '-') {\n"
    "\t\tkeler_cpuinfo_len = 0;\n"
    "\t\tkeler_cpuinfo_buf[0] = '\\0';\n"
    "\t\treturn count;\n"
    "\t}\n"
    "\tkeler_cpuinfo_len = count;\n"
    "\treturn count;\n"
    "}\n"
    "\n"
    "static const struct file_operations proc_cpuinfo_spoof_operations = {\n"
    "\t.write\t\t= keler_cpuinfo_spoof_write,\n"
    "\t.llseek\t\t= no_llseek,\n"
    "};\n"
    "\n"
    "static int __init proc_cpuinfo_init(void)\n"
    "{\n"
    "\tkeler_cpuinfo_op = cpuinfo_op;\n"
    "\tkeler_cpuinfo_op.show = keler_cpuinfo_show;\n"
    "\tproc_create(\"cpuinfo\", 0, NULL, &proc_cpuinfo_operations);\n"
    "\tproc_create(\"cpuinfo_spoof\", 0200, NULL, &proc_cpuinfo_spoof_operations);\n"
    "\treturn 0;\n"
    "}\n"
    "fs_initcall(proc_cpuinfo_init);\n"
)


def fix_cpuinfo_spoof():
    rel = "fs/proc/cpuinfo.c"
    data = read(rel)
    if "keler_cpuinfo_buf" in data:
        log("[=] %s already fixed (cpuinfo spoof buffer)" % rel)
        return
    write(rel, CPUINFO_C)
    log("[+] %s patched (/proc/cpuinfo_spoof write buffer)" % rel)


# --------------------------------------------------------------------------
# 7a2. hideproc: comm-name filter for /proc/<pid> lookups/readdir + kill
#      write comma/newline separated comm substrings to /proc/hideproc_names
#      (empty by default -> zero behaviour change until userspace writes it)
# --------------------------------------------------------------------------
HIDEPROC_BLOCK = (
    "/*\n"
    " * KelerSpoof hideproc: comma/newline separated comm substrings that are\n"
    " * hidden from /proc lookups & readdir, and shielded from kill() by apps.\n"
    " */\n"
    "static char keler_hideproc_names[256];\n"
    "\n"
    "static ssize_t keler_hideproc_write(struct file *file,\n"
    "\t\t\t\t    const char __user *ubuf,\n"
    "\t\t\t\t    size_t count, loff_t *ppos)\n"
    "{\n"
    "\tif (count >= sizeof(keler_hideproc_names))\n"
    "\t\treturn -EINVAL;\n"
    "\tif (count == 0) {\n"
    "\t\tkeler_hideproc_names[0] = '\\0';\n"
    "\t\treturn 0;\n"
    "\t}\n"
    "\tif (copy_from_user(keler_hideproc_names, ubuf, count))\n"
    "\t\treturn -EFAULT;\n"
    "\tkeler_hideproc_names[count] = '\\0';\n"
    "\tif (count == 1 && keler_hideproc_names[0] == '-')\n"
    "\t\tkeler_hideproc_names[0] = '\\0';\n"
    "\treturn count;\n"
    "}\n"
    "\n"
    "static const struct file_operations proc_hideproc_names_operations = {\n"
    "\t.write\t\t= keler_hideproc_write,\n"
    "\t.llseek\t\t= no_llseek,\n"
    "};\n"
    "\n"
    "bool keler_hideproc_hidden(struct task_struct *task)\n"
    "{\n"
    "\tchar *name = keler_hideproc_names;\n"
    "\tchar comm[TASK_COMM_LEN];\n"
    "\tsize_t clen;\n"
    "\n"
    "\tif (!name[0] || !task)\n"
    "\t\treturn false;\n"
    "\tget_task_comm(comm, task);\n"
    "\tcomm[TASK_COMM_LEN - 1] = '\\0';\n"
    "\tclen = strlen(comm);\n"
    "\twhile (*name) {\n"
    "\t\tchar *p = name;\n"
    "\t\tsize_t nlen, i;\n"
    "\n"
    "\t\twhile (*p && *p != ',' && *p != '\\n')\n"
    "\t\t\tp++;\n"
    "\t\tnlen = (size_t)(p - name);\n"
    "\t\tif (nlen > 0 && nlen <= clen) {\n"
    "\t\t\tfor (i = 0; i + nlen <= clen; i++) {\n"
    "\t\t\t\tif (!strncmp(comm + i, name, nlen))\n"
    "\t\t\t\t\treturn true;\n"
    "\t\t\t}\n"
    "\t\t}\n"
    "\t\tname = *p ? p + 1 : p;\n"
    "\t}\n"
    "\treturn false;\n"
    "}\n"
    "\n"
    "static int __init keler_hideproc_init(void)\n"
    "{\n"
    "\tproc_create(\"hideproc_names\", 0200, NULL,\n"
    "\t\t    &proc_hideproc_names_operations);\n"
    "\treturn 0;\n"
    "}\n"
    "late_initcall(keler_hideproc_init);\n"
    "\n"
)


def fix_hideproc():
    # --- fs/proc/base.c -----------------------------------------------------
    rel = "fs/proc/base.c"
    data = read(rel)
    if "keler_hideproc_hidden" in data:
        log("[=] %s already fixed (hideproc)" % rel)
    else:
        if "#include <linux/cred.h>" not in data:
            inc_a = "#include <linux/jump_label.h>\n"
            require_once(data, inc_a, rel)
            data = data.replace(inc_a, inc_a + "#include <linux/cred.h>\n", 1)
        anchor = "struct dentry *proc_pid_lookup(struct inode *dir, struct dentry * dentry, unsigned int flags)\n"
        require_once(data, anchor, rel)
        data = data.replace(anchor, HIDEPROC_BLOCK + anchor, 1)
        old = (
            "\tif (!task)\n"
            "\t\tgoto out;\n"
            "\n"
            "\tresult = proc_pid_instantiate(dir, dentry, task, NULL);\n"
        )
        new = (
            "\tif (!task)\n"
            "\t\tgoto out;\n"
            "\tif (current_uid().val >= 10000 && keler_hideproc_hidden(task)) {\n"
            "\t\tput_task_struct(task);\n"
            "\t\tgoto out;\n"
            "\t}\n"
            "\n"
            "\tresult = proc_pid_instantiate(dir, dentry, task, NULL);\n"
        )
        require_once(data, old, rel)
        data = data.replace(old, new, 1)
        old2 = (
            "\t\tif (!has_pid_permissions(ns, iter.task, 2))\n"
            "\t\t\tcontinue;\n"
            "\n"
            "\t\tlen = snprintf(name, sizeof(name), \"%d\", iter.tgid);\n"
        )
        new2 = (
            "\t\tif (!has_pid_permissions(ns, iter.task, 2))\n"
            "\t\t\tcontinue;\n"
            "\t\tif (current_uid().val >= 10000 && keler_hideproc_hidden(iter.task))\n"
            "\t\t\tcontinue;\n"
            "\n"
            "\t\tlen = snprintf(name, sizeof(name), \"%d\", iter.tgid);\n"
        )
        require_once(data, old2, rel)
        data = data.replace(old2, new2, 1)
        write(rel, data)
        log("[+] %s patched (hideproc lookup + readdir)" % rel)

    # --- kernel/signal.c ----------------------------------------------------
    rel = "kernel/signal.c"
    data = read(rel)
    if "keler_hideproc_hidden" in data:
        log("[=] %s already fixed (hideproc kill guard)" % rel)
        return
    if "#include <linux/cred.h>" not in data:
        a = "#include <linux/capability.h>\n"
        require_once(data, a, rel)
        data = data.replace(a, a + "#include <linux/cred.h>\n", 1)
    old = (
        "\tif (pid > 0) {\n"
        "\t\trcu_read_lock();\n"
        "\t\tret = kill_pid_info(sig, info, find_vpid(pid));\n"
        "\t\trcu_read_unlock();\n"
        "\t\treturn ret;\n"
        "\t}\n"
    )
    new = (
        "\tif (pid > 0) {\n"
        "\t\tstruct task_struct *kp;\n"
        "\n"
        "\t\trcu_read_lock();\n"
        "\t\tkp = pid_task(find_vpid(pid), PIDTYPE_PID);\n"
        "\t\tif (kp && current_uid().val >= 10000 && keler_hideproc_hidden(kp)) {\n"
        "\t\t\trcu_read_unlock();\n"
        "\t\t\treturn -ESRCH;\n"
        "\t\t}\n"
        "\t\trcu_read_unlock();\n"
        "\t\trcu_read_lock();\n"
        "\t\tret = kill_pid_info(sig, info, find_vpid(pid));\n"
        "\t\trcu_read_unlock();\n"
        "\t\treturn ret;\n"
        "\t}\n"
    )
    require_once(data, old, rel)
    data = data.replace(old, new, 1)
    old_inc = "static int kill_something_info(int sig, struct siginfo *info, pid_t pid)\n"
    require_once(data, old_inc, rel)
    data = data.replace(
        old_inc,
        "extern bool keler_hideproc_hidden(struct task_struct *task);\n\n" + old_inc,
        1,
    )
    write(rel, data)
    log("[+] %s patched (hideproc kill guard)" % rel)


# --------------------------------------------------------------------------
# 7b. init/version.c linux_banner (dmesg) = stock Nusantara banner
# --------------------------------------------------------------------------
def fix_init_banner():
    rel = "init/version.c"
    data = read(rel)
    if "(android-build@android-build)" in data:
        log("[=] %s already fixed (clean generic banner)" % rel)
        return
    old = (
        "#ifdef CONFIG_SPOOF_KERNEL_VERSION\n"
        "const char linux_banner[] = FIXED_LINUX_BANNER;\n"
        "#else\n"
    )
    new = (
        "#ifdef CONFIG_SPOOF_KERNEL_VERSION\n"
        "const char linux_banner[] =\n"
        "\t\"Linux version \" UTS_RELEASE \" (android-build@android-build) \"\n"
        "\t\"(clang version 8.0.12 for Android NDK) \" FIXED_UTS_VERSION \"\\n\";\n"
        "#else\n"
    )
    require_once(data, old, rel)
    write(rel, data.replace(old, new, 1))
    log("[+] %s patched (clean generic linux_banner)" % rel)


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
# 7a3. r19: /proc root readdir hides keler control nodes from apps (uid>=10000)
#      (/proc/cpuinfo_spoof, /proc/hideproc_names tetap bisa ditulis root)
# --------------------------------------------------------------------------
def fix_proc_nodes_hidden():
    rel = "fs/proc/generic.c"
    data = read(rel)
    if "keler_proc_node_hidden" in data:
        log("[=] %s already fixed (r19 proc control nodes readdir)" % rel)
        return
    inc_anchor = "#include <asm/uaccess.h>\n"
    require_once(data, inc_anchor, rel)
    data = data.replace(inc_anchor, inc_anchor + "#include <linux/cred.h>\n", 1)
    helper = (
        "/* KelerSpoof r19: control nodes below are hidden from /proc readdir\n"
        " * for apps (uid >= 10000); root/ksu masih lihat & bisa tulis. */\n"
        "static bool keler_proc_node_hidden(const char *name,\n"
        "\t\t\t\t     struct proc_dir_entry *parent)\n"
        "{\n"
        "\tconst char *pn;\n"
        "\n"
        "\tif (!name)\n"
        "\t\treturn false;\n"
        "\tif (!strcmp(name, \"cpuinfo_spoof\") ||\n"
        "\t    !strcmp(name, \"hideproc_names\") ||\n"
        "\t    !strcmp(name, \"keler_version_banner\") ||\n"
        "\t    !strcmp(name, \"uptime_offset\"))\n"
        "\t\treturn true;\n"
        "\t/* /proc/fs/ext4/<dev> & /proc/fs/jbd2/<dev>-8: sembunyikan */\n"
        "\tif (!parent || !parent->parent)\n"
        "\t\treturn false;\n"
        "\tpn = parent->parent->name;\n"
        "\tif (!pn || strcmp(pn, \"fs\"))\n"
        "\t\treturn false;\n"
        "\treturn !strcmp(parent->name, \"ext4\") ||\n"
        "\t       !strcmp(parent->name, \"jbd2\");\n"
        "}\n"
        "\n"
    )
    anchor = "int proc_readdir_de(struct proc_dir_entry *de, struct file *file,\n"
    require_once(data, anchor, rel)
    data = data.replace(anchor, helper + anchor, 1)
    old = (
        "\t\tpde_get(de);\n"
        "\t\tread_unlock(&proc_subdir_lock);\n"
        "\t\tif (!dir_emit(ctx, de->name, de->namelen,\n"
    )
    new = (
        "\t\tpde_get(de);\n"
        "\t\tread_unlock(&proc_subdir_lock);\n"
        "\t\tif (current_uid().val >= 10000 &&\n"
        "\t\t    keler_proc_node_hidden(de->name, de->parent)) {\n"
        "\t\t\tread_lock(&proc_subdir_lock);\n"
        "\t\t\tctx->pos++;\n"
        "\t\t\tnext = pde_subdir_next(de);\n"
        "\t\t\tpde_put(de);\n"
        "\t\t\tde = next;\n"
        "\t\t\tcontinue;\n"
        "\t\t}\n"
        "\t\tif (!dir_emit(ctx, de->name, de->namelen,\n"
    )
    require_once(data, old, rel)
    write(rel, data.replace(old, new, 1))
    log("[+] %s patched (hide control nodes from app readdir)" % rel)


# --------------------------------------------------------------------------
# 7a4. r19: kallsyms build-time filter -- tambahkan simbol keler_* kita ke
#      daftar ksu_susfs_prefixes (dibuang saat link kalau
#      CONFIG_KSU_SUSFS_HIDE_KSU_SUSFS_SYMBOLS=y)
# --------------------------------------------------------------------------
KALLSYMS_EXTRA_HIDDEN = [
    "keler_cpuinfo_buf",
    "keler_cpuinfo_len",
    "keler_cpuinfo_show",
    "keler_cpuinfo_op",
    "keler_cpuinfo_spoof_write",
    "proc_cpuinfo_spoof_operations",
    "keler_hideproc_names",
    "keler_hideproc_write",
    "keler_hideproc_hidden",
    "proc_hideproc_names_operations",
    "keler_hideproc_init",
    "keler_proc_node_hidden",
    "keler_uptime_offset",
    "keler_uptime_offset_write",
    "keler_uptime_offset_ops",
    "keler_version_banner",
    "keler_version_banner_write",
    "keler_version_banner_fops",
]



def fix_kallsyms_prefix_hide():
    rel = "scripts/kallsyms.c"
    data = read(rel)
    if "keler_kallsyms_prefix_hide" in data:
        log("[=] %s already fixed (prefix hide)" % rel)
        return
    old = ("\t\tfor (p = ksu_susfs_prefixes; *p; p++)\n"
           "\t\t\tif (!strcmp(sym_name, *p))\n"
           "\t\t\t\treturn 0;\n"
           "\t}\n")
    new = ("\t\tfor (p = ksu_susfs_prefixes; *p; p++)\n"
           "\t\t\tif (!strcmp(sym_name, *p))\n"
           "\t\t\t\treturn 0;\n"
           "\t\t/* keler_kallsyms_prefix_hide: sembunyikan sisa prefix ROM/root */\n"
            "\t\tif (strstr(sym_name, \"susfs\") ||\n"
            "\t\t    strstr(sym_name, \"ksu\") ||\n"
            "\t\t    strstr(sym_name, \"keler\"))\n"
           "\t\t\treturn 0;\n"
           "\t}\n")
    require_once(data, old, rel)
    write(rel, data.replace(old, new, 1))
    log("[+] %s patched (prefix hide susfs_/ksu_/keler_)" % rel)

def fix_kallsyms_hide_symbols():
    rel = "scripts/kallsyms.c"
    data = read(rel)
    if '"keler_cpuinfo_buf"' in data:
        log("[=] %s already fixed (keler symbols hidden at build time)" % rel)
        return
    anchor = "static const char * const ksu_susfs_prefixes[] = {\n"
    require_once(data, anchor, rel)
    ins = anchor + "".join('\t\t"%s",\n' % n for n in KALLSYMS_EXTRA_HIDDEN)
    write(rel, data.replace(anchor, ins, 1))
    log("[+] %s patched (+%d keler symbols hidden)" % (rel, len(KALLSYMS_EXTRA_HIDDEN)))


# --------------------------------------------------------------------------
# 7a5. r19: uptime spoof node (J) -- /proc/uptime_offset + /proc/uptime,
#      sysinfo().uptime, /proc/stat btime konsisten
# --------------------------------------------------------------------------
KELER_UPTIME_VAR = (
    "/* KelerSpoof: offset uptime (detik) di-set userspace via /proc/uptime_offset */\n"
    "u64 keler_uptime_offset;\n"
    "\n"
)

KELER_UPTIME_WRITER = (
    "static ssize_t keler_uptime_offset_write(struct file *file,\n"
    "\t\t\t\t\t const char __user *ubuf,\n"
    "\t\t\t\t\t size_t count, loff_t *ppos)\n"
    "{\n"
    "\tchar buf[24];\n"
    "\tunsigned long long v = 0;\n"
    "\n"
    "\tif (count == 0 || count >= sizeof(buf))\n"
    "\t\treturn -EINVAL;\n"
    "\tif (copy_from_user(buf, ubuf, count))\n"
    "\t\treturn -EFAULT;\n"
    "\tbuf[count] = '\\0';\n"
    "\tif (buf[0] == '-') {\n"
    "\t\tkeler_uptime_offset = 0;\n"
    "\t\treturn count;\n"
    "\t}\n"
    "\tif (kstrtoull(buf, 10, &v))\n"
    "\t\treturn -EINVAL;\n"
    "\tif (v > 31536000ULL)\n"
    "\t\treturn -EINVAL;\n"
    "\tkeler_uptime_offset = v;\n"
    "\treturn count;\n"
    "}\n"
    "\n"
    "static const struct file_operations keler_uptime_offset_ops = {\n"
    "\t.write\t\t= keler_uptime_offset_write,\n"
    "\t.llseek\t\t= no_llseek,\n"
    "};\n"
    "\n"
)


def fix_uptime_spoof():
    rel = "fs/proc/uptime.c"
    data = read(rel)
    if "keler_uptime_offset" in data:
        log("[=] %s already fixed (uptime spoof)" % rel)
    else:
        anchor = "#include <linux/kernel_stat.h>\n"
        require_once(data, anchor, rel)
        data = data.replace(anchor, anchor + "#include <linux/kernel.h>\n#include <linux/uaccess.h>\n", 1)
        a2 = "static int uptime_proc_show(struct seq_file *m, void *v)\n"
        require_once(data, a2, rel)
        data = data.replace(a2, KELER_UPTIME_VAR + KELER_UPTIME_WRITER + a2, 1)
        old = '\tseq_printf(m, "%lu.%02lu %lu.%02lu\\n",\n'
        new = ("\tif (keler_uptime_offset && uptime.tv_sec > 0) {\n"
               "\t\tu64 real = (u64)uptime.tv_sec;\n"
               "\n"
               "\t\tuptime.tv_sec += (long)keler_uptime_offset;\n"
               "\t\tidle.tv_sec = div_u64((u64)idle.tv_sec * (u64)uptime.tv_sec, real);\n"
               "\t}\n" + old)
        require_once(data, old, rel)
        data = data.replace(old, new, 1)
        old2 = '\tproc_create("uptime", 0, NULL, &uptime_proc_fops);\n'
        new2 = old2 + '\tproc_create("uptime_offset", 0200, NULL, &keler_uptime_offset_ops);\n'
        require_once(data, old2, rel)
        data = data.replace(old2, new2, 1)
        write(rel, data)
        log("[+] %s patched (/proc/uptime_offset)" % rel)

    rel = "fs/proc/stat.c"
    data = read(rel)
    if "keler_uptime_offset" in data:
        log("[=] %s already fixed (btime)" % rel)
    else:
        old = "\tjif = boottime.tv_sec;\n"
        new = ("\tjif = (unsigned long)(boottime.tv_sec > (long)keler_uptime_offset ?\n"
               "\t\t\t\t  boottime.tv_sec - (long)keler_uptime_offset : 0);\n")
        require_once(data, old, rel)
        data = data.replace(old, new, 1)
        a = "static int show_stat(struct seq_file *p, void *v)\n"
        require_once(data, a, rel)
        data = data.replace(a, "extern u64 keler_uptime_offset;\n\n" + a, 1)
        write(rel, data)
        log("[+] %s patched (btime offset)" % rel)

    rel = "kernel/sys.c"
    data = read(rel)
    if "keler_uptime_offset" in data:
        log("[=] %s already fixed (sysinfo uptime)" % rel)
    else:
        old = "\tinfo->uptime = tp.tv_sec + (tp.tv_nsec ? 1 : 0);\n"
        new = "\tinfo->uptime = tp.tv_sec + (tp.tv_nsec ? 1 : 0) + (long)keler_uptime_offset;\n"
        require_once(data, old, rel)
        data = data.replace(old, new, 1)
        a = "static int do_sysinfo(struct sysinfo *info)\n"
        require_once(data, a, rel)
        data = data.replace(a, "extern u64 keler_uptime_offset;\n\n" + a, 1)
        write(rel, data)
        log("[+] %s patched (sysinfo uptime offset)" % rel)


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
        ("fs/proc/version.c", "android-build@android-build"),
        ("fs/proc/version.c", "keler_version_banner"),
        ("fs/proc/version.c", "susfs_spoof_uname(&tmp)"),
        ("fs/proc/cpuinfo.c", "keler_cpuinfo_buf"),
        ("fs/proc/base.c", "keler_hideproc_hidden"),
        ("kernel/signal.c", "keler_hideproc_hidden"),
        ("fs/proc/generic.c", "keler_proc_node_hidden"),
        ("scripts/kallsyms.c", '"keler_cpuinfo_buf"'),
        ("scripts/kallsyms.c", "keler_kallsyms_prefix_hide"),
        ("fs/proc/uptime.c", "keler_uptime_offset"),
        ("fs/proc/stat.c", "keler_uptime_offset"),
        ("kernel/sys.c", "keler_uptime_offset"),
        ("init/version.c", "(android-build@android-build)"),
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
    fix_cpuinfo_spoof()
    fix_hideproc()
    fix_proc_nodes_hidden()
    fix_kallsyms_hide_symbols()
    fix_kallsyms_prefix_hide()
    fix_uptime_spoof()
    fix_init_banner()
    fix_makefile_clang_prefix()
    fix_localversion()
    fix_defconfig()
    cleanup_rejects()
    verify()
    log("[+] WHYRED FIX COMPLETE")


if __name__ == "__main__":
    main()
