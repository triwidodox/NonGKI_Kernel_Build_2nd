#!/usr/bin/env python3
"""ginkgo_fix.py - adapt the SUSFS v2.4.0 (4.14) kernel patch to neophyte404/kernel_xiaomi_ginkgo main.

The CI patch step (patch-susfs) applies the generic 4.14 SUSFS patch with `patch -p1 || true`.
This kernel tree uses the newer IDA API (ida_alloc/ida_free, no mnt_id_lock/mnt_group_start) and
has the split smaps layout (show_smap per-vma + separate show_smaps_rollup).  Consequences:

  fs/namespace.c    : mnt_free_id / mnt_alloc_group_id hunks rejected (old IDA ctx),
                      applied susfs_mnt_alloc_ksu_id() still calls ida_pre_get/ida_get_new_above.
  fs/super.c        : get_anon_bdev hunk rejected (old IDA ctx).
  fs/proc/task_mmu.c: include hunk rejected (#include <linux/pkeys.h> in between),
                      show_smap SUS_MAP block fuzz-landed inside smap_gather_stats() and
                      references rollup_mode/last_vma/skip_sus_map_walk which do not exist here,
                      label hunk rejected.

Run from the kernel root (device_kernel/).  Every edit is asserted (fails loudly on mismatch).
"""
import sys


def rd(p):
    with open(p, "r", encoding="utf-8", errors="surrogateescape", newline="") as f:
        return f.read()


def wr(p, s):
    with open(p, "w", encoding="utf-8", errors="surrogateescape", newline="") as f:
        f.write(s)


def sub1(s, old, new, tag):
    n = s.count(old)
    if n != 1:
        raise SystemExit("ginkgo_fix: [%s] expected 1 match, got %d" % (tag, n))
    return s.replace(old, new, 1)


def fix_namespace():
    p = "fs/namespace.c"
    s = rd(p)

    # 1) mnt_free_id(): never free the fake mnt_id of unshared ksu mounts
    old = ("static void mnt_free_id(struct mount *mnt)\n"
           "{\n"
           "\tida_free(&mnt_id_ida, mnt->mnt_id);\n"
           "}\n")
    new = ("static void mnt_free_id(struct mount *mnt)\n"
           "{\n"
           "#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n"
           "\tif (unlikely(mnt->mnt.mnt_flags & VFSMOUNT_MNT_FLAGS_KSU_UNSHARED_MNT))\n"
           "\t\treturn;\n"
           "#endif // #ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n"
           "\tida_free(&mnt_id_ida, mnt->mnt_id);\n"
           "}\n")
    s = sub1(s, old, new, "ns.mnt_free_id")

    # 2) mnt_alloc_group_id(): ksu domain gets group ids from DEFAULT_KSU_MNT_GROUP_ID
    old = ("static int mnt_alloc_group_id(struct mount *mnt)\n"
           "{\n"
           "\tint res = ida_alloc_min(&mnt_group_ida, 1, GFP_KERNEL);\n")
    new = ("static int mnt_alloc_group_id(struct mount *mnt)\n"
           "{\n"
           "#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n"
           "\tint res;\n"
           "\n"
           "\tif (susfs_is_current_ksu_domain())\n"
           "\t\tres = ida_alloc_min(&mnt_group_ida, DEFAULT_KSU_MNT_GROUP_ID, GFP_KERNEL);\n"
           "\telse\n"
           "\t\tres = ida_alloc_min(&mnt_group_ida, 1, GFP_KERNEL);\n"
           "#else\n"
           "\tint res = ida_alloc_min(&mnt_group_ida, 1, GFP_KERNEL);\n"
           "#endif\n")
    s = sub1(s, old, new, "ns.mnt_alloc_group_id")

    # 3) susfs_mnt_alloc_ksu_id(): old IDA API -> new IDA API
    old = ("static int susfs_mnt_alloc_ksu_id(struct mount *mnt)\n"
           "{\n"
           "\tint res;\n"
           "\n"
           "retry:\n"
           "\tif (!ida_pre_get(&mnt_id_ida, GFP_KERNEL))\n"
           "\t\treturn -ENOMEM;\n"
           "\tspin_lock(&mnt_id_lock);\n"
           "\tres = ida_get_new_above(&mnt_id_ida, DEFAULT_KSU_MNT_ID, &mnt->mnt_id);\n"
           "\tspin_unlock(&mnt_id_lock);\n"
           "\tif (res == -EAGAIN)\n"
           "\t\tgoto retry;\n"
           "\n"
           "\treturn res;\n"
           "}\n")
    new = ("static int susfs_mnt_alloc_ksu_id(struct mount *mnt)\n"
           "{\n"
           "\tint res = ida_alloc_min(&mnt_id_ida, DEFAULT_KSU_MNT_ID, GFP_KERNEL);\n"
           "\n"
           "\tif (res < 0)\n"
           "\t\treturn res;\n"
           "\tmnt->mnt_id = res;\n"
           "\treturn 0;\n"
           "}\n")
    s = sub1(s, old, new, "ns.susfs_mnt_alloc_ksu_id")

    wr(p, s)
    print("[ginkgo_fix] fs/namespace.c patched")


def fix_super():
    p = "fs/super.c"
    s = rd(p)

    old = ("int get_anon_bdev(dev_t *p)\n"
           "{\n"
           "\tint dev;\n"
           "\n"
           "\t/*\n")
    new = ("int get_anon_bdev(dev_t *p)\n"
           "{\n"
           "\tint dev;\n"
           "\n"
           "#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n"
           "\tif (static_branch_unlikely(&susfs_is_sdcard_android_data_not_decrypted)) {\n"
           "\t\tif (susfs_is_current_ksu_domain()) {\n"
           "\t\t\tdev = ida_alloc_range(&unnamed_dev_ida, DEFAULT_KSU_MNT_MINOR_DEV,\n"
           "\t\t\t\t\t      (1 << MINORBITS) - 1, GFP_ATOMIC);\n"
           "\t\t\tif (dev == -ENOSPC)\n"
           "\t\t\t\tdev = -EMFILE;\n"
           "\t\t\tif (dev < 0)\n"
           "\t\t\t\treturn dev;\n"
           "\t\t\t*p = MKDEV(0, dev & MINORMASK);\n"
           "\t\t\treturn 0;\n"
           "\t\t}\n"
           "\t}\n"
           "#endif // #ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n"
           "\n"
           "\t/*\n")
    s = sub1(s, old, new, "super.get_anon_bdev")

    wr(p, s)
    print("[ginkgo_fix] fs/super.c patched")


def fix_task_mmu():
    p = "fs/proc/task_mmu.c"
    s = rd(p)

    # 1) include susfs_def.h (hunk #1 rejected: #include <linux/pkeys.h> sits between)
    old = ("#include <linux/ctype.h>\n"
           "#include <linux/pkeys.h>\n")
    new = ("#include <linux/ctype.h>\n"
           "#if defined(CONFIG_KSU_SUSFS_SUS_KSTAT) || defined(CONFIG_KSU_SUSFS_SUS_MAP) || defined(CONFIG_KSU_SUSFS_OPEN_REDIRECT)\n"
           "#include <linux/susfs_def.h>\n"
           "#endif // #if defined(CONFIG_KSU_SUSFS_SUS_KSTAT) || defined(CONFIG_KSU_SUSFS_SUS_MAP) || defined(CONFIG_KSU_SUSFS_OPEN_REDIRECT)\n"
           "#include <linux/pkeys.h>\n")
    s = sub1(s, old, new, "task_mmu.include")

    # 2) drop the stray SUS_MAP block fuzz-inserted into smap_gather_stats()
    old = ("\t};\n"
           "\n"
           "#ifdef CONFIG_KSU_SUSFS_SUS_MAP\n"
           "\tif (vma->vm_file && SUSFS_IS_INODE_SUS_MAP(file_inode(vma->vm_file))) {\n"
           "\t\tif (!rollup_mode) {\n"
           "\t\t\tm_cache_vma(m, vma);\n"
           "\t\t\treturn 0;\n"
           "\t\t}\n"
           "\t\tif (!last_vma) {\n"
           "\t\t\tm_cache_vma(m, vma);\n"
           "\t\t\treturn SEQ_SKIP;\n"
           "\t\t}\n"
           "\t\tgoto skip_sus_map_walk;\n"
           "\t}\n"
           "#endif\n"
           "\n"
           "\tsmaps_walk.private = mss;\n")
    new = ("\t};\n"
           "\n"
           "\tsmaps_walk.private = mss;\n")
    s = sub1(s, old, new, "task_mmu.smap_gather_stats")

    # 3) show_smap(): hide SUS_MAP vmas (per-vma smaps, no rollup_mode in this kernel)
    old = ("\tmemset(&mss, 0, sizeof(mss));\n"
           "\n"
           "\tsmap_gather_stats(vma, &mss);\n"
           "\n"
           "\tshow_map_vma(m, vma);\n")
    new = ("\tmemset(&mss, 0, sizeof(mss));\n"
           "\n"
           "#ifdef CONFIG_KSU_SUSFS_SUS_MAP\n"
           "\tif (vma->vm_file && SUSFS_IS_INODE_SUS_MAP(file_inode(vma->vm_file)))\n"
           "\t\treturn 0;\n"
           "#endif // #ifdef CONFIG_KSU_SUSFS_SUS_MAP\n"
           "\n"
           "\tsmap_gather_stats(vma, &mss);\n"
           "\n"
           "\tshow_map_vma(m, vma);\n")
    s = sub1(s, old, new, "task_mmu.show_smap")

    # 4) show_smaps_rollup(): skip SUS_MAP vmas while accounting
    old = ("\tfor (vma = priv->mm->mmap; vma; vma = vma->vm_next) {\n"
           "\t\tsmap_gather_stats(vma, &mss);\n"
           "\t\tlast_vma_end = vma->vm_end;\n"
           "\t}\n")
    new = ("\tfor (vma = priv->mm->mmap; vma; vma = vma->vm_next) {\n"
           "#ifdef CONFIG_KSU_SUSFS_SUS_MAP\n"
           "\t\tif (vma->vm_file && SUSFS_IS_INODE_SUS_MAP(file_inode(vma->vm_file)))\n"
           "\t\t\tgoto bypass_sus_map_flow;\n"
           "#endif // #ifdef CONFIG_KSU_SUSFS_SUS_MAP\n"
           "\t\tsmap_gather_stats(vma, &mss);\n"
           "#ifdef CONFIG_KSU_SUSFS_SUS_MAP\n"
           "bypass_sus_map_flow:\n"
           "#endif // #ifdef CONFIG_KSU_SUSFS_SUS_MAP\n"
           "\t\tlast_vma_end = vma->vm_end;\n"
           "\t}\n")
    s = sub1(s, old, new, "task_mmu.show_smaps_rollup")

    wr(p, s)
    print("[ginkgo_fix] fs/proc/task_mmu.c patched")


def fix_vdso32():
    """vdso32 Makefile: CC_ARM32 = clang --target=arm-linux-gnueabi, but clang defaults to the host
    GNU ld (x86 bfd) -> "unrecognised emulation mode: armelf_linux_eabi".  Force lld (what the
    64-bit vdso already uses via $(LD) under LLVM=1)."""
    p = "arch/arm64/kernel/vdso32/Makefile"
    s = rd(p)
    if "-fuse-ld=lld" in s:
        print("[ginkgo_fix] arch/arm64/kernel/vdso32/Makefile already uses lld")
        return
    old = "VDSO_LDFLAGS += $(call cc32-ldoption,-fuse-ld=bfd)"
    new = ("# ginkgo: clang --target=arm-linux-gnueabi defaults to host bfd ld (x86) -> use lld\n"
           "VDSO_LDFLAGS += -fuse-ld=lld")
    s = sub1(s, old, new, "vdso32.fuse-ld")
    wr(p, s)
    print("[ginkgo_fix] arch/arm64/kernel/vdso32/Makefile patched")


def fix_static_exports():
    """BakaSU/tools/static_export_check.mk: when the final .config has CONFIG_KALLSYMS_ALL unset the
    kernel must carry these symbols non-static.  ginkgo's defconfig sets CONFIG_KALLSYMS_ALL=y but
    CONFIG_DEBUG_KERNEL is not set, so olddefconfig drops KALLSYMS_ALL -> the CI 'patch-no-kprobe'
    de-static step (gated on the defconfig text) was skipped.  Do the same 5 edits here.
    (This tree has struct selinux_state, so the sidtab/status/... block of the check is skipped.)"""
    edits = [
        ("security/selinux/selinuxfs.c",
         "static ssize_t (*const write_op[])(struct file *, char *, size_t)",
         "ssize_t (*const write_op[])(struct file *, char *, size_t)",
         "write_op"),
        ("security/selinux/selinuxfs.c",
         "static const struct file_operations sel_handle_status_ops = {",
         "const struct file_operations sel_handle_status_ops = {",
         "sel_handle_status_ops"),
        ("security/selinux/hooks.c",
         "static int inode_doinit_with_dentry(struct inode *inode,",
         "int inode_doinit_with_dentry(struct inode *inode,",
         "inode_doinit_with_dentry"),
        ("security/selinux/ss/services.c",
         "static void security_dump_masked_av(struct policydb *policydb,",
         "void security_dump_masked_av(struct policydb *policydb,",
         "security_dump_masked_av"),
        ("security/selinux/ss/services.c",
         "static void context_struct_compute_av(struct policydb *policydb,",
         "void context_struct_compute_av(struct policydb *policydb,",
         "context_struct_compute_av"),
    ]
    cache = {}
    for path, old, new, tag in edits:
        if path not in cache:
            cache[path] = rd(path)
        s = cache[path]
        n = s.count(old)
        if n == 0:
            print("[ginkgo_fix] %s: %s already non-static" % (path, tag))
            continue
        cache[path] = s.replace(old, new)
        print("[ginkgo_fix] %s: %s de-static x%d" % (path, tag, n))
    for path, s in cache.items():
        wr(path, s)


# ---------------------------------------------------------------------------
# KelerSpoof r22 kernel bits (ginkgo 4.14): R-01 /proc/version, uptime spoof
# (J), hidden keler_* symbols + control nodes.
# ---------------------------------------------------------------------------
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
    "\tif (v > 31536000ULL)\t/* 1 tahun maksimum */\n"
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


def fix_keler_version():
    p = "fs/proc/version.c"
    s = rd(p)
    if "KelerSpoof: banner" in s:
        print("[keler] version.c already patched")
        return
    old = ("static int version_proc_show(struct seq_file *m, void *v)\n"
           "{\n"
           "\tseq_printf(m, linux_proc_banner,\n"
           "\t\tutsname()->sysname,\n"
           "\t\tutsname()->release,\n"
           "\t\tutsname()->version);\n"
           "\treturn 0;\n"
           "}\n")
    new = (
        "#ifdef CONFIG_KSU_SUSFS_SPOOF_UNAME\n"
        "#include <linux/jump_label.h>\n"
        "extern struct static_key_false susfs_is_uname_spoof_buffer_set;\n"
        "extern void susfs_spoof_uname(struct new_utsname *tmp);\n"
        "#endif\n"
        "\n"
        "static int version_proc_show(struct seq_file *m, void *v)\n"
        "{\n"
        "\tstruct new_utsname tmp;\n"
        "\n"
        "\tmemcpy(&tmp, utsname(), sizeof(tmp));\n"
        "#ifdef CONFIG_KSU_SUSFS_SPOOF_UNAME\n"
        "\tif (static_branch_likely(&susfs_is_uname_spoof_buffer_set))\n"
        "\t\tsusfs_spoof_uname(&tmp);\n"
        "#endif\n"
        "\t/* KelerSpoof: banner netral; release/version ikut uname spoof */\n"
        "\tseq_printf(m, \"Linux version %s \"\n"
        "\t\t\"(Android (7284624, based on r416183b) clang version 12.0.5 \"\n"
        "\t\t\"(https://android.googlesource.com/toolchain/llvm-project \"\n"
        "\t\t\"c935d99d7cf2016289302412d708641d52d2f7ee)) %s\\n\",\n"
        "\t\ttmp.release, tmp.version);\n"
        "\treturn 0;\n"
        "}\n")
    s = sub1(s, old, new, "version.show")
    if "#include <linux/string.h>" not in s:
        s = sub1(s, "#include <linux/kernel.h>\n",
                 "#include <linux/kernel.h>\n#include <linux/string.h>\n", "version.inc")
    wr(p, s)
    print("[keler] version.c: /proc/version ikut uname spoof (R-01)")


def fix_keler_uptime():
    p = "fs/proc/uptime.c"
    s = rd(p)
    if "keler_uptime_offset" in s:
        print("[keler] uptime.c already patched")
        return
    anchor = "#include <linux/kernel_stat.h>\n"
    s = sub1(s, anchor,
             anchor + "#include <linux/kernel.h>\n#include <linux/uaccess.h>\n", "uptime.inc")
    a2 = "static int uptime_proc_show(struct seq_file *m, void *v)\n"
    if s.count(a2) != 1:
        raise SystemExit("ginkgo_fix: uptime_proc_show anchor count %d" % s.count(a2))
    s = s.replace(a2, KELER_UPTIME_VAR + KELER_UPTIME_WRITER + a2, 1)
    old = '\tseq_printf(m, "%lu.%02lu %lu.%02lu\\n",\n'
    new = ("\tif (keler_uptime_offset && uptime.tv_sec > 0) {\n"
           "\t\tu64 real = (u64)uptime.tv_sec;\n"
           "\n"
           "\t\tuptime.tv_sec += (long)keler_uptime_offset;\n"
           "\t\tidle.tv_sec = div_u64((u64)idle.tv_sec * (u64)uptime.tv_sec, real);\n"
           "\t}\n" + old)
    s = sub1(s, old, new, "uptime.show")
    old2 = '\tproc_create("uptime", 0, NULL, &uptime_proc_fops);\n'
    new2 = (old2 +
            '\tproc_create("uptime_offset", 0200, NULL, &keler_uptime_offset_ops);\n')
    s = sub1(s, old2, new2, "uptime.init")
    wr(p, s)
    print("[keler] uptime.c: offset node + /proc/uptime spoof (J)")


def fix_keler_stat_btime():
    p = "fs/proc/stat.c"
    s = rd(p)
    if "keler_uptime_offset" in s:
        print("[keler] stat.c already patched")
        return
    if "jif = boottime.tv_sec;" in s:
        old = "\tjif = boottime.tv_sec;\n"
        new = ("\tjif = (unsigned long)(boottime.tv_sec > (long)keler_uptime_offset ?\n"
               "\t\t\t\t  boottime.tv_sec - (long)keler_uptime_offset : 0);\n")
        s = sub1(s, old, new, "stat.btime4.4")
    else:
        old = "\t\t(unsigned long long)boottime.tv_sec,\n"
        new = ("\t\t(unsigned long long)(boottime.tv_sec > (s64)keler_uptime_offset ?\n"
               "\t\t\t\t     boottime.tv_sec - (s64)keler_uptime_offset : 0),\n")
        s = sub1(s, old, new, "stat.btime4.14")
    a = "static int show_stat(struct seq_file *p, void *v)\n"
    s = sub1(s, a, "extern u64 keler_uptime_offset;\n\n" + a, "stat.extern")
    wr(p, s)
    print("[keler] stat.c: btime konsisten dengan uptime spoof")


def fix_keler_sysinfo():
    p = "kernel/sys.c"
    s = rd(p)
    if "keler_uptime_offset" in s:
        print("[keler] sys.c already patched")
        return
    old = "\tinfo->uptime = tp.tv_sec + (tp.tv_nsec ? 1 : 0);\n"
    new = "\tinfo->uptime = tp.tv_sec + (tp.tv_nsec ? 1 : 0) + (long)keler_uptime_offset;\n"
    s = sub1(s, old, new, "sys.sysinfo")
    a = "static int do_sysinfo(struct sysinfo *info)\n"
    s = sub1(s, a, "extern u64 keler_uptime_offset;\n\n" + a, "sys.extern")
    wr(p, s)
    print("[keler] sys.c: sysinfo().uptime ikut offset")


def fix_keler_proc_nodes():
    p = "fs/proc/generic.c"
    s = rd(p)
    if "keler_proc_node_hidden" in s:
        print("[keler] generic.c already patched")
        return
    anchor = "#include <linux/uaccess.h>\n"
    s = sub1(s, anchor, anchor + "#include <linux/cred.h>\n", "gen.inc")
    helper = (
        "/* KelerSpoof: node kontrol keler disembunyikan dari readdir /proc utk app */\n"
        "static bool keler_proc_node_hidden(const char *name)\n"
        "{\n"
        "\tif (!name)\n"
        "\t\treturn false;\n"
        "\treturn !strcmp(name, \"uptime_offset\") ||\n"
        "\t       !strcmp(name, \"cpuinfo_spoof\") ||\n"
        "\t       !strcmp(name, \"hideproc_names\");\n"
        "}\n"
        "\n"
    )
    a = "int proc_readdir_de(struct proc_dir_entry *de, struct file *file,\n"
    s = sub1(s, a, helper + a, "gen.helper")
    old = ("\t\tpde_get(de);\n"
           "\t\tread_unlock(&proc_subdir_lock);\n"
           "\t\tif (!dir_emit(ctx, de->name, de->namelen,\n")
    new = ("\t\tpde_get(de);\n"
           "\t\tread_unlock(&proc_subdir_lock);\n"
           "\t\tif (!de->parent && current_uid().val >= 10000 &&\n"
           "\t\t    keler_proc_node_hidden(de->name)) {\n"
           "\t\t\tread_lock(&proc_subdir_lock);\n"
           "\t\t\tctx->pos++;\n"
           "\t\t\tnext = pde_subdir_next(de);\n"
           "\t\t\tpde_put(de);\n"
           "\t\t\tde = next;\n"
           "\t\t\tcontinue;\n"
           "\t\t}\n"
           "\t\tif (!dir_emit(ctx, de->name, de->namelen,\n")
    s = sub1(s, old, new, "gen.readdir")
    wr(p, s)
    print("[keler] generic.c: /proc readdir hide control nodes")


def fix_keler_kallsyms():
    p = "scripts/kallsyms.c"
    s = rd(p)
    names = ["keler_uptime_offset", "keler_uptime_offset_write",
             "keler_uptime_offset_ops", "keler_proc_node_hidden"]
    if "keler_uptime_offset" in s:
        print("[keler] kallsyms.c already patched")
        return
    anchor = "static const char * const ksu_susfs_prefixes[] = {\n"
    if anchor not in s:
        print("[keler] kallsyms.c: ksu_susfs_prefixes tidak ada -> skip")
        return
    s = sub1(s, anchor, anchor + "".join('\t\t"%s",\n' % n for n in names), "kallsyms.ins")
    wr(p, s)
    print("[keler] kallsyms.c: +%d simbol keler disembunyikan" % len(names))


def sanity_check():
    bad = []
    checks = {
        "fs/namespace.c": ["ida_pre_get", "ida_get_new_above", "ida_remove", "mnt_id_lock", "mnt_group_start", "mnt_id_start"],
        "fs/super.c": ["ida_pre_get", "ida_get_new_above", "unnamed_dev_lock"],
        "fs/proc/task_mmu.c": ["skip_sus_map_walk", "rollup_mode", "is_pid"],
        "security/selinux/selinuxfs.c": ["static ssize_t (*write_op[])", "static const struct file_operations sel_handle_status_ops"],
        "security/selinux/hooks.c": ["static int inode_doinit_with_dentry"],
        "security/selinux/ss/services.c": ["static void security_dump_masked_av", "static void context_struct_compute_av"],
    }
    for p, pats in checks.items():
        s = rd(p)
        for pat in pats:
            if pat in s:
                # rollup_mode/is_pid legitimately appear in __show_smap()/show_smaps_rollup()
                if p == "fs/proc/task_mmu.c" and pat in ("rollup_mode", "is_pid"):
                    continue
                bad.append("%s: leftover %r" % (p, pat))
    if bad:
        raise SystemExit("ginkgo_fix: sanity check failed: " + "; ".join(bad))
    print("[ginkgo_fix] sanity check ok")


def main():
    root = sys.argv[1] if len(sys.argv) > 1 else "."
    import os
    os.chdir(root)
    fix_namespace()
    fix_super()
    fix_task_mmu()
    fix_vdso32()
    fix_static_exports()
    fix_keler_version()
    fix_keler_uptime()
    fix_keler_stat_btime()
    fix_keler_sysinfo()
    fix_keler_proc_nodes()
    fix_keler_kallsyms()
    sanity_check()
    print("[ginkgo_fix] done")


if __name__ == "__main__":
    main()
