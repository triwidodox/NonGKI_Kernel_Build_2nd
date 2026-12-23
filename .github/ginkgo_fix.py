#!/usr/bin/env python3
"""ginkgo_fix.py - ginkgo 4.14 kernel preparation for KelerSpoof + BakaSU + SUSFS.

Runs inside device_kernel/ BEFORE the build-process action reads the defconfig.

It does four groups of work, with every edit asserted (fails loudly on drift):

  1. SUSFS v2.4.0 adaptation for neophyte404/kernel_xiaomi_ginkgo main
     (new IDA API, split smaps layout, BakaSU static export check, vdso32 lld).
  2. KelerSpoof kernel surface (ginkgo):
       - /proc/ksys_ctrl: runtime V/R/K banner + U uptime offset
       - /proc/uptime_offset: legacy alias for the same uptime offset
       - /proc/version + /proc/sys/kernel/{osrelease,version}: spoof aware
       - CLOCK_BOOTTIME / /proc/uptime idle / /proc/stat btime / sysinfo uptime:
         all follow the single constant offset (kernel-level syscall spoof)
       - /proc/cpuinfo_spoof: runtime cpuinfo buffer
       - /proc/hideproc_names: hide matching comms from /proc lookup/readdir/kill
       - control nodes hidden from app readdir + keler_*/ksys_* symbols filtered
         from /proc/kallsyms together with the KSU/SUSFS symbols.
  3. Force the final defconfig so KSU/SUSFS options and diagnostics are really
     present after olddefconfig (the old image embedded a stale/minimal config).
  4. Sanity checks for leftovers.
"""
import glob
import os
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


# ===========================================================================
# 1. SUSFS v2.4.0 adaptation for this tree
# ===========================================================================
def fix_namespace():
    p = "fs/namespace.c"
    s = rd(p)
    if "if (unlikely(mnt->mnt.mnt_flags & VFSMOUNT_MNT_FLAGS_KSU_UNSHARED_MNT))" in s:
        print("[ginkgo_fix] fs/namespace.c already patched")
        return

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
    if "dev = ida_alloc_range(&unnamed_dev_ida, DEFAULT_KSU_MNT_MINOR_DEV," in s:
        print("[ginkgo_fix] fs/super.c already patched")
        return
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
    if "bypass_sus_map_flow" in s:
        print("[ginkgo_fix] fs/proc/task_mmu.c already patched")
        return

    old = ("#include <linux/ctype.h>\n"
           "#include <linux/pkeys.h>\n")
    new = ("#include <linux/ctype.h>\n"
           "#if defined(CONFIG_KSU_SUSFS_SUS_KSTAT) || defined(CONFIG_KSU_SUSFS_SUS_MAP) || defined(CONFIG_KSU_SUSFS_OPEN_REDIRECT)\n"
           "#include <linux/susfs_def.h>\n"
           "#endif // #if defined(CONFIG_KSU_SUSFS_SUS_KSTAT) || defined(CONFIG_KSU_SUSFS_SUS_MAP) || defined(CONFIG_KSU_SUSFS_OPEN_REDIRECT)\n"
           "#include <linux/pkeys.h>\n")
    s = sub1(s, old, new, "task_mmu.include")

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
    p = "arch/arm64/kernel/vdso32/Makefile"
    s = rd(p)
    if "-fuse-ld=lld" in s:
        print("[ginkgo_fix] arch/arm64/kernel/vdso32/Makefile already uses lld")
        return
    old = "VDSO_LDFLAGS += $(call cc32-ldoption,-fuse-ld=bfd)"
    new = "VDSO_LDFLAGS += -fuse-ld=lld"
    s = sub1(s, old, new, "vdso32.fuse-ld")
    wr(p, s)
    print("[ginkgo_fix] arch/arm64/kernel/vdso32/Makefile patched")


def fix_vidc_makefile():
    """ginkgo 4.14 vidc Makefile uses ':=' for msm-vidc.o, which clobbers the earlier
    obj-y += msm_vidc_debug.o once CONFIG_DEBUG_KERNEL=y is enabled -> link errors for
    msm_vidc_debug / msm_vidc_debug_out.  Use '+=' so both land in vmlinux."""
    p = "drivers/media/platform/msm/vidc/Makefile"
    if not os.path.exists(p):
        print("[ginkgo_fix] vidc Makefile not present - skipped")
        return
    s = rd(p)
    old = "obj-$(CONFIG_MSM_VIDC_V4L2) := msm-vidc.o"
    new = "obj-$(CONFIG_MSM_VIDC_V4L2) += msm-vidc.o"
    if old in s:
        s = sub1(s, old, new, "vidc.makefile")
        wr(p, s)
        print("[ginkgo_fix] vidc Makefile: msm_vidc_debug.o preserved")
    elif new in s:
        print("[ginkgo_fix] vidc Makefile already uses +=")
    else:
        raise SystemExit("ginkgo_fix: vidc Makefile anchor missing")


def fix_ikconfig_source():
    """ginkgo kernel/Makefile embeds arch/arm64/configs/vendor/ginkgo-stock_defconfig
    into IKCONFIG instead of the real build .config (so /proc/config.gz and the
    embedded blob always show the stock config).  Make IKCONFIG follow KCONFIG_CONFIG."""
    p = "kernel/Makefile"
    s = rd(p)
    old = ("ifdef CONFIG_MACH_XIAOMI_GINKGO\n"
           "STOCK_DEFCONFIG := arch/arm64/configs/vendor/ginkgo-stock_defconfig\n"
           "else\n"
           "STOCK_DEFCONFIG := $(KCONFIG_CONFIG)\n"
           "endif")
    new = ("# ginkgo_fix: IKCONFIG must embed the real build .config, not stock defconfig\n"
           "STOCK_DEFCONFIG := $(KCONFIG_CONFIG)")
    if old in s:
        s = sub1(s, old, new, "ikconfig.makefile")
    elif old.replace("\n", "\r\n") in s:
        s = sub1(s, old.replace("\n", "\r\n"), new.replace("\n", "\r\n"), "ikconfig.makefile")
    elif new in s or new.replace("\n", "\r\n") in s:
        print("[ginkgo_fix] IKCONFIG source already follows .config")
        return
    else:
        raise SystemExit("ginkgo_fix: kernel/Makefile IKCONFIG anchor missing")
    wr(p, s)
    print("[ginkgo_fix] IKCONFIG source: $(KCONFIG_CONFIG) instead of ginkgo-stock_defconfig")


def fix_static_exports():
    edits = [
        ("security/selinux/selinuxfs.c",
         "static ssize_t (*const write_op[])(struct file *, char *, size_t)",
         "ssize_t (*const write_op[])(struct file *, char *, size_t)", "write_op"),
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
            continue
        cache[path] = s.replace(old, new)
        print("[ginkgo_fix] %s: %s de-static x%d" % (path, tag, n))
    for path, s in cache.items():
        wr(path, s)


# ===========================================================================
# 2. KelerSpoof kernel surface
# ===========================================================================
KSYS_CTRL_C = r'''// SPDX-License-Identifier: GPL-2.0
/*
 * KelerSpoof kernel control surface (ginkgo 4.14).
 *
 * Write-only control file for the KelerSpoof userspace engine:
 *   V<banner>   full text served by /proc/version
 *   R<release>  served by /proc/sys/kernel/osrelease and uname() via SUSFS
 *   K<kver>     served by /proc/sys/kernel/version and uname() via SUSFS
 *   U<seconds>  constant offset added to CLOCK_BOOTTIME / /proc/uptime /
 *               sysinfo().uptime / /proc/stat btime
 */
#include <linux/fs.h>
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/ktime.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/string.h>
#include <linux/time.h>
#include <linux/uaccess.h>

char ksys_fake_banner[256];
char ksys_fake_release[64];
char ksys_fake_kver[64];
u64 ksys_uptime_offset_ns;

static int ksys_ctrl_show(struct seq_file *m, void *v)
{
	seq_printf(m, "banner=%s\nrelease=%s\nkver=%s\noffset_sec=%llu\n",
		   ksys_fake_banner, ksys_fake_release, ksys_fake_kver,
		   (unsigned long long)(ksys_uptime_offset_ns / NSEC_PER_SEC));
	return 0;
}

static ssize_t ksys_ctrl_write(struct file *file, const char __user *ubuf,
			       size_t count, loff_t *ppos)
{
	char buf[320];
	size_t n;
	int i;

	if (*ppos != 0)
		return -EINVAL;
	n = count;
	if (n >= sizeof(buf))
		n = sizeof(buf) - 1;
	if (copy_from_user(buf, ubuf, n))
		return -EFAULT;
	buf[n] = '\0';
	for (i = (int)n - 1; i >= 0; i--) {
		if (buf[i] == '\n' || buf[i] == '\r')
			buf[i] = '\0';
		else
			break;
	}

	switch (buf[0]) {
	case 'V':
		strlcpy(ksys_fake_banner, buf + 1, sizeof(ksys_fake_banner));
		break;
	case 'R':
		strlcpy(ksys_fake_release, buf + 1, sizeof(ksys_fake_release));
		break;
	case 'K':
		strlcpy(ksys_fake_kver, buf + 1, sizeof(ksys_fake_kver));
		break;
	case 'U': {
		unsigned long long sec = 0;

		if (kstrtoull(buf + 1, 10, &sec) == 0)
			WRITE_ONCE(ksys_uptime_offset_ns, sec * NSEC_PER_SEC);
		break;
	}
	default:
		break;
	}
	return count;
}

static int ksys_ctrl_open(struct inode *inode, struct file *file)
{
	return single_open(file, ksys_ctrl_show, NULL);
}

static const struct file_operations ksys_ctrl_fops = {
	.open		= ksys_ctrl_open,
	.read		= seq_read,
	.write		= ksys_ctrl_write,
	.llseek		= seq_lseek,
	.release	= single_release,
};

static int __init ksys_ctrl_init(void)
{
	proc_create("ksys_ctrl", 0600, NULL, &ksys_ctrl_fops);
	return 0;
}
fs_initcall(ksys_ctrl_init);
'''


def fix_ksys_ctrl():
    p = "fs/proc/ksys_ctrl.c"
    if not os.path.exists(p) or "ksys_ctrl_write" not in rd(p):
        wr(p, KSYS_CTRL_C)
        print("[ksys] wrote fs/proc/ksys_ctrl.c")
    mk = rd("fs/proc/Makefile")
    if "ksys_ctrl.o" not in mk:
        anchor = "proc-y\t+= version.o\n"
        mk = sub1(mk, anchor, anchor + "proc-y\t+= ksys_ctrl.o\n", "proc.Makefile")
        wr("fs/proc/Makefile", mk)
        print("[ksys] fs/proc/Makefile: + ksys_ctrl.o")


def fix_keler_version():
    p = "fs/proc/version.c"
    s = rd(p)
    if "ksys_fake_banner" in s:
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
        "extern char ksys_fake_banner[];\n"
        "\n"
        "static int version_proc_show(struct seq_file *m, void *v)\n"
        "{\n"
        "\tstruct new_utsname tmp;\n"
        "\n"
        "\tif (ksys_fake_banner[0]) {\n"
        "\t\tseq_printf(m, \"%s\\n\", ksys_fake_banner);\n"
        "\t\treturn 0;\n"
        "\t}\n"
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
    print("[keler] version.c: ksys banner + SUSFS uname fallback")


def fix_ksys_release():
    p = "kernel/utsname_sysctl.c"
    u = rd(p)
    if "ksys_fake_release" in u:
        print("[ksys] utsname_sysctl.c already patched")
        return
    anchor = "#include <linux/rwsem.h>\n"
    u = sub1(u, anchor, anchor +
             "\nextern char ksys_fake_release[];\nextern char ksys_fake_kver[];\n",
             "utsname.inc")
    needle = "\tmemcpy(&uts_table, table, sizeof(uts_table));\n\tuts_table.data = tmp_data;\n"
    inject = (
        "\tif (!write) {\n"
        "\t\tchar *fake = NULL;\n"
        "\n"
        "\t\tif (!strcmp(table->procname, \"osrelease\") && ksys_fake_release[0])\n"
        "\t\t\tfake = ksys_fake_release;\n"
        "\t\telse if (!strcmp(table->procname, \"version\") && ksys_fake_kver[0])\n"
        "\t\t\tfake = ksys_fake_kver;\n"
        "\t\tif (fake) {\n"
        "\t\t\tmemcpy(&uts_table, table, sizeof(uts_table));\n"
        "\t\t\tuts_table.data = fake;\n"
        "\t\t\tuts_table.maxlen = strlen(fake) + 1;\n"
        "\t\t\treturn proc_dostring(&uts_table, write, buffer, lenp, ppos);\n"
        "\t\t}\n"
        "\t}\n"
    )
    u = sub1(u, needle, inject + needle, "utsname.inject")
    wr(p, u)
    print("[ksys] kernel/utsname_sysctl.c: osrelease/version override installed")


def fix_uptime_offset():
    # --- kernel/time/timekeeping.c: one offset feeds CLOCK_BOOTTIME + btime ---
    p = "kernel/time/timekeeping.c"
    t = rd(p)
    if "ksys_uptime_offset_ns" not in t:
        anchor = "static ktime_t *offsets[TK_OFFS_MAX] = {\n"
        t = sub1(t, anchor, "extern u64 ksys_uptime_offset_ns;\n\n" + anchor,
                 "timekeeping.extern")

        a1 = "\t\tbase = ktime_add(tk->tkr_mono.base, *offset);\n"
        if t.count(a1) < 1:
            raise SystemExit("ginkgo_fix: [timekeeping.get_with_offset] anchor not found")
        t = t.replace(a1, a1 +
                      "\t\tif (offs == TK_OFFS_BOOT)\n"
                      "\t\t\tbase = ktime_add_ns(base, READ_ONCE(ksys_uptime_offset_ns));\n")

        a2 = "\t\ttconv = ktime_add(tmono, *offset);\n"
        if t.count(a2) != 1:
            raise SystemExit("ginkgo_fix: [timekeeping.mono_to_any] expected 1 match, got %d" % t.count(a2))
        t = t.replace(a2, a2 +
                      "\t\tif (offs == TK_OFFS_BOOT)\n"
                      "\t\t\ttconv = ktime_add_ns(tconv, READ_ONCE(ksys_uptime_offset_ns));\n", 1)

        gb_old = ("void getboottime64(struct timespec64 *ts)\n"
                  "{\n"
                  "\tstruct timekeeper *tk = &tk_core.timekeeper;\n"
                  "\tktime_t t = ktime_sub(tk->offs_real, tk->offs_boot);\n"
                  "\n"
                  "\t*ts = ktime_to_timespec64(t);\n"
                  "}\n")
        gb_new = ("void getboottime64(struct timespec64 *ts)\n"
                  "{\n"
                  "\tstruct timekeeper *tk = &tk_core.timekeeper;\n"
                  "\tktime_t t = ktime_sub(tk->offs_real, tk->offs_boot);\n"
                  "\n"
                  "\t*ts = ktime_to_timespec64(t);\n"
                  "\t/* KelerSpoof: btime = now - spoofed uptime */\n"
                  "\tts->tv_sec -= (s64)(READ_ONCE(ksys_uptime_offset_ns) / NSEC_PER_SEC);\n"
                  "}\n")
        t = sub1(t, gb_old, gb_new, "timekeeping.getboottime64")
        wr(p, t)
        print("[ksys] timekeeping.c: TK_OFFS_BOOT offset + btime installed")

    # --- fs/proc/uptime.c: idle scaled with the same offset + alias node -----
    p = "fs/proc/uptime.c"
    up = rd(p)
    if "ksys_uptime_offset_ns" not in up:
        anchor = "#include <linux/kernel_stat.h>\n"
        up = sub1(up, anchor, anchor +
                  "#include <linux/smp.h>\n#include <linux/uaccess.h>\n"
                  "#include <linux/time.h>\n", "uptime.inc")

        writer = (
            "/* KelerSpoof: offset uptime (detik) untuk /proc/uptime, CLOCK_BOOTTIME, "
            "btime, sysinfo */\n"
            "extern u64 ksys_uptime_offset_ns;\n"
            "\n"
            "static ssize_t keler_uptime_offset_write(struct file *file,\n"
            "\t\t\t\t\t const char __user *ubuf,\n"
            "\t\t\t\t\t size_t count, loff_t *ppos)\n"
            "{\n"
            "\tchar buf[24];\n"
            "\tunsigned long long sec = 0;\n"
            "\n"
            "\tif (count == 0 || count >= sizeof(buf))\n"
            "\t\treturn -EINVAL;\n"
            "\tif (copy_from_user(buf, ubuf, count))\n"
            "\t\treturn -EFAULT;\n"
            "\tbuf[count] = '\\0';\n"
            "\tif (buf[0] == '-') {\n"
            "\t\tWRITE_ONCE(ksys_uptime_offset_ns, 0);\n"
            "\t\treturn count;\n"
            "\t}\n"
            "\tif (kstrtoull(buf, 10, &sec))\n"
            "\t\treturn -EINVAL;\n"
            "\tif (sec > 31536000ULL)\n"
            "\t\treturn -EINVAL;\n"
            "\tWRITE_ONCE(ksys_uptime_offset_ns, sec * NSEC_PER_SEC);\n"
            "\treturn count;\n"
            "}\n"
            "\n"
            "static const struct file_operations keler_uptime_offset_ops = {\n"
            "\t.write\t\t= keler_uptime_offset_write,\n"
            "\t.llseek\t\t= no_llseek,\n"
            "};\n"
            "\n"
        )
        a2 = "static int uptime_proc_show(struct seq_file *m, void *v)\n"
        up = sub1(up, a2, writer + a2, "uptime.writer")

        anchor2 = "\tget_monotonic_boottime(&uptime);\n"
        up = sub1(up, anchor2, anchor2 +
                  "\t/* KelerSpoof: idle ikut offset (deep-sleep realism) */\n"
                  "\tnsec += (__force u64)READ_ONCE(ksys_uptime_offset_ns) * num_possible_cpus();\n",
                  "uptime.idle")
        old2 = '\tproc_create("uptime", 0, NULL, &uptime_proc_fops);\n'
        up = sub1(up, old2, old2 +
                  '\tproc_create("uptime_offset", 0200, NULL, &keler_uptime_offset_ops);\n',
                  "uptime.node")
        wr(p, up)
        print("[keler] uptime.c: uptime_offset node + idle scaling")


def fix_keler_proc_nodes():
    p = "fs/proc/generic.c"
    s = rd(p)
    if "keler_proc_node_hidden" in s:
        print("[keler] generic.c already patched")
        return
    anchor = "#include <linux/uaccess.h>\n"
    s = sub1(s, anchor, anchor + "#include <linux/cred.h>\n", "gen.inc")
    helper = (
        "/* KelerSpoof: control nodes hidden from app readdir /proc */\n"
        "static bool keler_proc_node_hidden(const char *name)\n"
        "{\n"
        "\tif (!name)\n"
        "\t\treturn false;\n"
        "\treturn !strcmp(name, \"uptime_offset\") ||\n"
        "\t       !strcmp(name, \"cpuinfo_spoof\") ||\n"
        "\t       !strcmp(name, \"hideproc_names\") ||\n"
        "\t       !strcmp(name, \"ksys_ctrl\");\n"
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


CPUINFO_C = r'''// SPDX-License-Identifier: GPL-2.0
#include <linux/cpufreq.h>
#include <linux/fs.h>
#include <linux/init.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/uaccess.h>

__weak void arch_freq_prepare_all(void)
{
}

extern const struct seq_operations cpuinfo_op;

/* KelerSpoof: runtime /proc/cpuinfo spoof buffer (root writes cpuinfo_spoof) */
#define KELER_CPUINFO_MAX 8191
static char keler_cpuinfo_buf[KELER_CPUINFO_MAX + 1];
static size_t keler_cpuinfo_len;

static int keler_cpuinfo_show(struct seq_file *m, void *v)
{
	if (keler_cpuinfo_len) {
		seq_puts(m, keler_cpuinfo_buf);
		return 0;
	}
	return cpuinfo_op.show(m, v);
}

static struct seq_operations keler_cpuinfo_op;

static int cpuinfo_open(struct inode *inode, struct file *file)
{
	arch_freq_prepare_all();
	return seq_open(file, &keler_cpuinfo_op);
}

static const struct file_operations proc_cpuinfo_operations = {
	.open		= cpuinfo_open,
	.read		= seq_read,
	.llseek		= seq_lseek,
	.release	= seq_release,
};

static ssize_t keler_cpuinfo_spoof_write(struct file *file,
					 const char __user *ubuf,
					 size_t count, loff_t *ppos)
{
	if (count > KELER_CPUINFO_MAX)
		return -EINVAL;
	if (count == 0) {
		keler_cpuinfo_len = 0;
		keler_cpuinfo_buf[0] = '\0';
		return 0;
	}
	if (copy_from_user(keler_cpuinfo_buf, ubuf, count))
		return -EFAULT;
	keler_cpuinfo_buf[count] = '\0';
	if (count == 1 && keler_cpuinfo_buf[0] == '-') {
		keler_cpuinfo_len = 0;
		keler_cpuinfo_buf[0] = '\0';
		return count;
	}
	keler_cpuinfo_len = count;
	return count;
}

static const struct file_operations proc_cpuinfo_spoof_operations = {
	.write		= keler_cpuinfo_spoof_write,
	.llseek		= no_llseek,
};

static int __init proc_cpuinfo_init(void)
{
	keler_cpuinfo_op = cpuinfo_op;
	keler_cpuinfo_op.show = keler_cpuinfo_show;
	proc_create("cpuinfo", 0, NULL, &proc_cpuinfo_operations);
	proc_create("cpuinfo_spoof", 0200, NULL, &proc_cpuinfo_spoof_operations);
	return 0;
}
fs_initcall(proc_cpuinfo_init);
'''


def fix_cpuinfo_spoof():
    p = "fs/proc/cpuinfo.c"
    s = rd(p)
    if "keler_cpuinfo_buf" in s:
        print("[keler] cpuinfo.c already patched")
        return
    wr(p, CPUINFO_C)
    print("[keler] cpuinfo.c: /proc/cpuinfo_spoof write buffer")


HIDEPROC_BLOCK = r'''/*
 * KelerSpoof hideproc: comma/newline separated comm substrings that are
 * hidden from /proc lookups & readdir, and shielded from kill() by apps.
 * Empty by default -> zero behaviour change until userspace writes the node.
 */
static char keler_hideproc_names[256];

static ssize_t keler_hideproc_write(struct file *file,
				    const char __user *ubuf,
				    size_t count, loff_t *ppos)
{
	if (count >= sizeof(keler_hideproc_names))
		return -EINVAL;
	if (count == 0) {
		keler_hideproc_names[0] = '\0';
		return 0;
	}
	if (copy_from_user(keler_hideproc_names, ubuf, count))
		return -EFAULT;
	keler_hideproc_names[count] = '\0';
	if (count == 1 && keler_hideproc_names[0] == '-')
		keler_hideproc_names[0] = '\0';
	return count;
}

static const struct file_operations proc_hideproc_names_operations = {
	.write		= keler_hideproc_write,
	.llseek		= no_llseek,
};

bool keler_hideproc_hidden(struct task_struct *task)
{
	char *name = keler_hideproc_names;
	char comm[TASK_COMM_LEN];
	size_t clen;

	if (!name[0] || !task)
		return false;
	get_task_comm(comm, task);
	comm[TASK_COMM_LEN - 1] = '\0';
	clen = strlen(comm);
	while (*name) {
		char *p = name;
		size_t nlen, i;

		while (*p && *p != ',' && *p != '\n')
			p++;
		nlen = (size_t)(p - name);
		if (nlen > 0 && nlen <= clen) {
			for (i = 0; i + nlen <= clen; i++) {
				if (!strncmp(comm + i, name, nlen))
					return true;
			}
		}
		name = *p ? p + 1 : p;
	}
	return false;
}

static int __init keler_hideproc_init(void)
{
	proc_create("hideproc_names", 0200, NULL,
		    &proc_hideproc_names_operations);
	return 0;
}
late_initcall(keler_hideproc_init);

'''


def fix_hideproc():
    # --- fs/proc/base.c -----------------------------------------------------
    p = "fs/proc/base.c"
    s = rd(p)
    if "keler_hideproc_hidden" not in s:
        if "#include <linux/cred.h>" not in s:
            s = sub1(s, "#include <linux/capability.h>\n",
                     "#include <linux/capability.h>\n#include <linux/cred.h>\n",
                     "base.cred")
        anchor = "struct dentry *proc_pid_lookup(struct inode *dir, struct dentry * dentry, unsigned int flags)\n"
        s = sub1(s, anchor, HIDEPROC_BLOCK + anchor, "base.block")
        old = ("\tif (!task)\n"
               "\t\tgoto out;\n"
               "\n"
               "\tresult = proc_pid_instantiate(dir, dentry, task, NULL);\n")
        new = ("\tif (!task)\n"
               "\t\tgoto out;\n"
               "\tif (current_uid().val >= 10000 && keler_hideproc_hidden(task)) {\n"
               "\t\tput_task_struct(task);\n"
               "\t\tgoto out;\n"
               "\t}\n"
               "\n"
               "\tresult = proc_pid_instantiate(dir, dentry, task, NULL);\n")
        s = sub1(s, old, new, "base.lookup")
        old2 = ("\t\tif (!has_pid_permissions(ns, iter.task, HIDEPID_INVISIBLE))\n"
                "\t\t\tcontinue;\n"
                "\n"
                "\t\tlen = snprintf(name, sizeof(name), \"%d\", iter.tgid);\n")
        new2 = ("\t\tif (!has_pid_permissions(ns, iter.task, HIDEPID_INVISIBLE))\n"
                "\t\t\tcontinue;\n"
                "\t\tif (current_uid().val >= 10000 && keler_hideproc_hidden(iter.task))\n"
                "\t\t\tcontinue;\n"
                "\n"
                "\t\tlen = snprintf(name, sizeof(name), \"%d\", iter.tgid);\n")
        s = sub1(s, old2, new2, "base.readdir")
        wr(p, s)
        print("[keler] base.c: hideproc lookup + readdir")

    # --- kernel/signal.c: shield hidden pids from kill() by apps ------------
    p = "kernel/signal.c"
    s = rd(p)
    if "keler_hideproc_hidden" in s:
        print("[keler] signal.c already patched")
        return
    if "#include <linux/cred.h>" not in s:
        s = s.replace("#include <linux/capability.h>\n",
                      "#include <linux/capability.h>\n#include <linux/cred.h>\n", 1)
    old = ("\tif (pid > 0) {\n"
           "\t\trcu_read_lock();\n"
           "\t\tret = kill_pid_info(sig, info, find_vpid(pid));\n"
           "\t\trcu_read_unlock();\n"
           "\t\treturn ret;\n"
           "\t}\n")
    new = ("\tif (pid > 0) {\n"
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
           "\t}\n")
    s = sub1(s, old, new, "signal.kill")
    old_inc = "static int kill_something_info(int sig, struct siginfo *info, pid_t pid)\n"
    s = sub1(s, old_inc,
             "extern bool keler_hideproc_hidden(struct task_struct *task);\n\n" + old_inc,
             "signal.extern")
    wr(p, s)
    print("[keler] signal.c: hideproc kill guard")


def fix_keler_kallsyms():
    p = "scripts/kallsyms.c"
    s = rd(p)
    names = [
        "ksys_fake_banner", "ksys_fake_release", "ksys_fake_kver",
        "ksys_uptime_offset_ns", "ksys_ctrl_show", "ksys_ctrl_write",
        "ksys_ctrl_open", "ksys_ctrl_fops", "ksys_ctrl_init",
        "keler_uptime_offset_write", "keler_uptime_offset_ops",
        "keler_cpuinfo_buf", "keler_cpuinfo_len", "keler_cpuinfo_show",
        "keler_cpuinfo_op", "keler_cpuinfo_spoof_write",
        "proc_cpuinfo_spoof_operations",
        "keler_hideproc_names", "keler_hideproc_write", "keler_hideproc_hidden",
        "keler_hideproc_init", "proc_hideproc_names_operations",
        "keler_proc_node_hidden",
    ]
    anchor = "static const char * const ksu_susfs_prefixes[] = {\n"
    if anchor not in s:
        print("[keler] kallsyms.c: ksu_susfs_prefixes not present -> skip")
        return
    missing = [n for n in names if ('"%s"' % n) not in s]
    if not missing:
        print("[keler] kallsyms.c already lists all keler/ksys symbols")
        return
    s = sub1(s, anchor, anchor + "".join('\t\t"%s",\n' % n for n in missing),
             "kallsyms.ins")
    wr(p, s)
    print("[keler] kallsyms.c: +%d symbols hidden" % len(missing))


# ===========================================================================
# 3. Defconfig forcing (olddefconfig must keep KSU/SUSFS + diagnostics)
# ===========================================================================
FORCE_KEYS = {
    "CONFIG_64BIT": "CONFIG_64BIT=y",
    "CONFIG_THREAD_INFO_IN_TASK": "CONFIG_THREAD_INFO_IN_TASK=y",
    "CONFIG_DEBUG_KERNEL": "CONFIG_DEBUG_KERNEL=y",
    "CONFIG_KALLSYMS": "CONFIG_KALLSYMS=y",
    "CONFIG_KALLSYMS_ALL": "CONFIG_KALLSYMS_ALL=y",
    "CONFIG_KSU": "CONFIG_KSU=y",
    "CONFIG_KSU_MULTI_MANAGER_SUPPORT": "CONFIG_KSU_MULTI_MANAGER_SUPPORT=y",
    "CONFIG_KSU_SUSFS": "CONFIG_KSU_SUSFS=y",
    "CONFIG_KSU_SUSFS_SUS_PATH": "CONFIG_KSU_SUSFS_SUS_PATH=y",
    "CONFIG_KSU_SUSFS_SUS_MOUNT": "CONFIG_KSU_SUSFS_SUS_MOUNT=y",
    "CONFIG_KSU_SUSFS_SUS_KSTAT": "CONFIG_KSU_SUSFS_SUS_KSTAT=y",
    "CONFIG_KSU_SUSFS_SPOOF_UNAME": "CONFIG_KSU_SUSFS_SPOOF_UNAME=y",
    "CONFIG_KSU_SUSFS_ENABLE_LOG": "CONFIG_KSU_SUSFS_ENABLE_LOG=y",
    "CONFIG_KSU_SUSFS_HIDE_KSU_SUSFS_SYMBOLS": "CONFIG_KSU_SUSFS_HIDE_KSU_SUSFS_SYMBOLS=y",
    "CONFIG_KSU_SUSFS_SPOOF_CMDLINE_OR_BOOTCONFIG": "CONFIG_KSU_SUSFS_SPOOF_CMDLINE_OR_BOOTCONFIG=y",
    "CONFIG_KSU_SUSFS_OPEN_REDIRECT": "CONFIG_KSU_SUSFS_OPEN_REDIRECT=y",
    "CONFIG_KSU_SUSFS_SUS_MAP": "CONFIG_KSU_SUSFS_SUS_MAP=y",
    "CONFIG_OVERLAY_FS": "CONFIG_OVERLAY_FS=y",
    "CONFIG_BPF_JIT": "CONFIG_BPF_JIT=y",
    "CONFIG_MAGIC_SYSRQ": "CONFIG_MAGIC_SYSRQ=y",
    "CONFIG_MAGIC_SYSRQ_DEFAULT_ENABLE": "CONFIG_MAGIC_SYSRQ_DEFAULT_ENABLE=0x1",
    "CONFIG_SOFTLOCKUP_DETECTOR": "CONFIG_SOFTLOCKUP_DETECTOR=y",
    "CONFIG_DETECT_HUNG_TASK": "CONFIG_DETECT_HUNG_TASK=y",
    "CONFIG_DEFAULT_HUNG_TASK_TIMEOUT": "CONFIG_DEFAULT_HUNG_TASK_TIMEOUT=120",
    "CONFIG_WQ_WATCHDOG": "CONFIG_WQ_WATCHDOG=y",
    "CONFIG_PANIC_ON_OOPS": "CONFIG_PANIC_ON_OOPS=n",
    "CONFIG_PANIC_ON_OOPS_VALUE": "CONFIG_PANIC_ON_OOPS_VALUE=0",
}
HZ_KEYS = ["CONFIG_HZ_100", "CONFIG_HZ_250", "CONFIG_HZ_300",
           "CONFIG_HZ_500", "CONFIG_HZ_1000"]


def fix_defconfig():
    name = os.environ.get("DEFCONFIG_NAME", "vendor/ginkgo_defconfig")
    p = os.path.join("arch", "arm64", "configs", name)
    if not os.path.exists(p):
        cands = glob.glob("arch/arm64/configs/**/*ginkgo*defconfig", recursive=True)
        if not cands:
            raise SystemExit("ginkgo_fix: defconfig not found: %s" % p)
        p = cands[0]
    s = rd(p)
    # strip CRLF if any
    s = s.replace("\r\n", "\n").replace("\r", "\n")
    managed = set(FORCE_KEYS.keys()) | set(HZ_KEYS) | {"CONFIG_HZ"}
    out = []
    for line in s.splitlines():
        key = line.split("=", 1)[0].strip()
        if key.startswith("# "):
            key = key[2:].split(" ", 1)[0].strip()
        if key in managed:
            continue
        out.append(line)
    out.append("")
    out.append("# --- KelerSpoof ginkgo forced config (must survive olddefconfig) ---")
    for key in sorted(FORCE_KEYS):
        val = FORCE_KEYS[key]
        if val == "CONFIG_PANIC_ON_OOPS=n":
            out.append("# CONFIG_PANIC_ON_OOPS is not set")
        else:
            out.append(val)
    out.append("CONFIG_HZ_300=y")
    out.append("")
    wr(p, "\n".join(out))
    print("[ginkgo_fix] defconfig forced: %s (%d options)" % (p, len(FORCE_KEYS) + 1))


def sanity_check():
    bad = []
    checks = {
        "fs/namespace.c": ["ida_pre_get", "ida_get_new_above", "ida_remove",
                           "mnt_id_lock", "mnt_group_start", "mnt_id_start"],
        "fs/super.c": ["ida_pre_get", "ida_get_new_above", "unnamed_dev_lock"],
        "fs/proc/task_mmu.c": ["skip_sus_map_walk", "rollup_mode", "is_pid"],
        "security/selinux/selinuxfs.c": ["static ssize_t (*write_op[])",
                                         "static const struct file_operations sel_handle_status_ops"],
        "security/selinux/hooks.c": ["static int inode_doinit_with_dentry"],
        "security/selinux/ss/services.c": ["static void security_dump_masked_av",
                                           "static void context_struct_compute_av"],
    }
    for p, pats in checks.items():
        s = rd(p)
        for pat in pats:
            if pat in s:
                if p == "fs/proc/task_mmu.c" and pat in ("rollup_mode", "is_pid"):
                    continue
                bad.append("%s: leftover %r" % (p, pat))
    if "obj-$(CONFIG_MSM_VIDC_V4L2) := msm-vidc.o" in rd("drivers/media/platform/msm/vidc/Makefile"):
        bad.append("vidc Makefile still clobbers msm_vidc_debug.o")
    if "ginkgo-stock_defconfig" in rd("kernel/Makefile"):
        bad.append("kernel/Makefile IKCONFIG still points at ginkgo-stock_defconfig")
    for p, needles in {
        "fs/proc/version.c": ["ksys_fake_banner", "version_proc_show"],
        "fs/proc/ksys_ctrl.c": ["ksys_ctrl_write", "ksys_uptime_offset_ns"],
        "fs/proc/uptime.c": ["keler_uptime_offset_write", "uptime_offset"],
        "fs/proc/cpuinfo.c": ["keler_cpuinfo_buf", "cpuinfo_spoof"],
        "fs/proc/base.c": ["keler_hideproc_hidden"],
        "kernel/signal.c": ["keler_hideproc_hidden"],
        "kernel/time/timekeeping.c": ["ksys_uptime_offset_ns", "TK_OFFS_BOOT"],
        "kernel/utsname_sysctl.c": ["ksys_fake_release"],
    }.items():
        s = rd(p)
        for n in needles:
            if n not in s:
                bad.append("%s: missing %r" % (p, n))
    if bad:
        raise SystemExit("ginkgo_fix: sanity check failed: " + "; ".join(bad))
    print("[ginkgo_fix] sanity check ok")


def main():
    root = sys.argv[1] if len(sys.argv) > 1 else "."
    os.chdir(root)
    fix_namespace()
    fix_super()
    fix_task_mmu()
    fix_vdso32()
    fix_static_exports()
    fix_vidc_makefile()
    fix_ikconfig_source()
    fix_ksys_ctrl()
    fix_keler_version()
    fix_ksys_release()
    fix_uptime_offset()
    fix_keler_proc_nodes()
    fix_cpuinfo_spoof()
    fix_hideproc()
    fix_keler_kallsyms()
    fix_defconfig()
    sanity_check()
    print("[ginkgo_fix] done")


if __name__ == "__main__":
    main()
