#!/usr/bin/env bash
# Manual, reviewed SUSFS v2.4.0 reject fixups for kernel_xiaomi_ginkgo branch zenith-vanilla (4.14.356).
# Applied AFTER the generic susfs_patch_to_4.14.patch (patch-susfs action, SUSFS_ALLOW_REJ=true).
# Only two hunks rejected, both reviewed from the rej artifact of run 50757227536:
#   #1 fs/proc/task_mmu.c  - include hunk (context drift: duplicated mm_inline include line)
#   #2 fs/proc/cmdline.c   - cmdline spoof hook (kernel carries a safety-net cmdline patcher, different body)
# Fails hard if anchors are missing or the expected SUSFS symbols are not present afterwards.
set -euo pipefail

cd "${GITHUB_WORKSPACE:-.}/device_kernel"

python3 - <<'PY'
import io, sys

def rd(p):
    return io.open(p, 'r', encoding='utf-8', errors='surrogateescape').read()

def wr(p, s):
    io.open(p, 'w', encoding='utf-8', errors='surrogateescape', newline='').write(s)

# ---- reject #1: fs/proc/task_mmu.c : susfs_def.h include ----
p = 'fs/proc/task_mmu.c'
s = rd(p)
if '#include <linux/susfs_def.h>' in s:
    print('[fixup] task_mmu.c: susfs_def.h include already present')
else:
    anchor = '#include <linux/ctype.h>\n'
    if anchor not in s:
        sys.exit('[fixup] FATAL: task_mmu.c anchor not found')
    ins = ('#include <linux/ctype.h>\n'
           '#if defined(CONFIG_KSU_SUSFS_SUS_KSTAT) || defined(CONFIG_KSU_SUSFS_SUS_MAP) || defined(CONFIG_KSU_SUSFS_OPEN_REDIRECT)\n'
           '#include <linux/susfs_def.h>\n'
           '#endif // #if defined(CONFIG_KSU_SUSFS_SUS_KSTAT) || defined(CONFIG_KSU_SUSFS_SUS_MAP) || defined(CONFIG_KSU_SUSFS_OPEN_REDIRECT)\n')
    s = s.replace(anchor, ins, 1)
    wr(p, s)
    print('[fixup] task_mmu.c: susfs_def.h include inserted')
for sym in ('SUSFS_IS_INODE_OPEN_REDIRECT', 'SUSFS_IS_INODE_SUS_MAP',
            'susfs_open_redirect_spoof_show_map_vma_srcu', 'susfs_sus_kstat_spoof_show_map_vma'):
    if sym not in s:
        sys.exit('[fixup] FATAL: task_mmu.c missing ' + sym)

# ---- reject #2: fs/proc/cmdline.c : SUSFS fake cmdline hook ----
p = 'fs/proc/cmdline.c'
s = rd(p)
if 'susfs_is_fake_cmdline_or_bootconfig_buffer_set' in s:
    print('[fixup] cmdline.c: SUSFS hook already present')
else:
    anchor = '#include <asm/setup.h>\n'
    if anchor not in s:
        sys.exit('[fixup] FATAL: cmdline.c anchor not found')
    decl = ('#include <asm/setup.h>\n'
            '#ifdef CONFIG_KSU_SUSFS_SPOOF_CMDLINE_OR_BOOTCONFIG\n'
            '#include <linux/jump_label.h>\n'
            'extern struct static_key_false susfs_is_fake_cmdline_or_bootconfig_buffer_set;\n'
            'extern void susfs_spoof_cmdline_or_bootconfig(struct seq_file *m);\n'
            '#endif\n')
    s = s.replace(anchor, decl, 1)
    fn = 'static int cmdline_proc_show(struct seq_file *m, void *v)\n{\n'
    if fn not in s:
        sys.exit('[fixup] FATAL: cmdline_proc_show not found')
    hook = fn + ('#ifdef CONFIG_KSU_SUSFS_SPOOF_CMDLINE_OR_BOOTCONFIG\n'
                 '\tif (static_branch_likely(&susfs_is_fake_cmdline_or_bootconfig_buffer_set)) {\n'
                 '\t\tsusfs_spoof_cmdline_or_bootconfig(m);\n'
                 "\t\tseq_putc(m, '\\n');\n"
                 '\t\treturn 0;\n'
                 '\t}\n'
                 '#endif\n')
    s = s.replace(fn, hook, 1)
    wr(p, s)
    print('[fixup] cmdline.c: SUSFS cmdline hook inserted')
if 'susfs_spoof_cmdline_or_bootconfig(m);' not in s:
    sys.exit('[fixup] FATAL: cmdline.c hook not in place')

# ---- sanity: core SUSFS 2.4.0 symbols must exist ----
checks = {
    'fs/susfs.c': ['susfs_spoof_cmdline_or_bootconfig',
                   'ADD_OPEN_REDIRECT', 'susfs_add_open_redirect'],
    'include/linux/susfs.h': ['SUSFS_VERSION'],
}
for path, syms in checks.items():
    try:
        t = rd(path)
    except Exception as e:
        sys.exit('[fixup] FATAL: cannot read %s (%s)' % (path, e))
    for sym in syms:
        if sym not in t:
            sys.exit('[fixup] FATAL: %s missing %s' % (path, sym))
print('[fixup] all assertions passed')
PY

echo "[fixup] remaining .rej/.orig files:"
find . -type f \( -name '*.rej' -o -name '*.orig' \) -print || true

# ---- BakaSU selinux_hide on 4.14 ----
# selinux_hide_auto.c resolves security_dump_masked_av / context_struct_compute_av at runtime via
# kallsyms; that path needs CONFIG_KALLSYMS_ALL=y, which Kconfig gates behind DEBUG_KERNEL
# (KALLSYMS_ALL depends on DEBUG_KERNEL && KALLSYMS in 4.14 init/Kconfig).  zenith-vanilla ships
# "# CONFIG_DEBUG_KERNEL is not set", so a bare KALLSYMS_ALL=y append was silently dropped by
# olddefconfig (run 50762741092).  Live Zenith 4.14.356 kernel config has both set - mirror it.
DEFCONFIG="arch/${KERNEL_ARCH:-arm64}/configs/${DEFCONFIG_NAME:-vendor/ginkgo_defconfig}"
[ -f "$DEFCONFIG" ] || { echo "[fixup] FATAL: defconfig not found: $DEFCONFIG"; exit 1; }
sed -i 's/^# CONFIG_DEBUG_KERNEL is not set$/CONFIG_DEBUG_KERNEL=y/' "$DEFCONFIG"
grep -q '^CONFIG_DEBUG_KERNEL=y' "$DEFCONFIG" || printf '\nCONFIG_DEBUG_KERNEL=y\n' >> "$DEFCONFIG"
grep -q '^CONFIG_KALLSYMS=y' "$DEFCONFIG" || { echo "[fixup] FATAL: CONFIG_KALLSYMS missing"; exit 1; }
sed -i '/^# CONFIG_KALLSYMS_ALL is not set$/d' "$DEFCONFIG"
grep -q '^CONFIG_KALLSYMS_ALL=y$' "$DEFCONFIG" || printf 'CONFIG_KALLSYMS_ALL=y\n' >> "$DEFCONFIG"
grep -q '^CONFIG_DEBUG_KERNEL=y$' "$DEFCONFIG" || { echo "[fixup] FATAL: DEBUG_KERNEL not set"; exit 1; }
grep -q '^CONFIG_KALLSYMS_ALL=y$' "$DEFCONFIG" || { echo "[fixup] FATAL: KALLSYMS_ALL not set"; exit 1; }
echo "[fixup] $DEFCONFIG: DEBUG_KERNEL=y KALLSYMS=y KALLSYMS_ALL=y"
echo "[fixup] BakaSU link stage prerequisites OK"
