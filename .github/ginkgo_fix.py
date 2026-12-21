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


def sanity_check():
    bad = []
    checks = {
        "fs/namespace.c": ["ida_pre_get", "ida_get_new_above", "ida_remove", "mnt_id_lock", "mnt_group_start", "mnt_id_start"],
        "fs/super.c": ["ida_pre_get", "ida_get_new_above", "unnamed_dev_lock"],
        "fs/proc/task_mmu.c": ["skip_sus_map_walk", "rollup_mode", "is_pid"],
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
    sanity_check()
    print("[ginkgo_fix] done")


if __name__ == "__main__":
    main()
