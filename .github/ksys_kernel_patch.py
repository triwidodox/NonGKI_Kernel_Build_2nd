#!/usr/bin/env python3
# KelerSpoof kernel patch for ginkgo 4.14 (zenith-vanilla):
#  1. /proc/version prints a module-supplied fake banner (kills R-01 procfs leak).
#  2. /proc/sys/kernel/{osrelease,version} serve the same spoofed values.
#  3. CLOCK_BOOTTIME / /proc/uptime / sysinfo() gain a module-supplied constant
#     offset  -> requirement #4 (kernel uptime spoof) implemented in-kernel.
# Control surface: /proc/ksys_ctrl (0600, hidden from app UIDs by SUSFS sus_path).
# Fails hard when an anchor is missing so a broken tree never builds silently.
import io, os, re, sys

ROOT = sys.argv[1] if len(sys.argv) > 1 else '.'

def rd(p):
    with io.open(os.path.join(ROOT, p), 'r', encoding='utf-8', errors='surrogateescape') as f:
        return f.read()

def wr(p, s):
    with io.open(os.path.join(ROOT, p), 'w', encoding='utf-8', errors='surrogateescape', newline='') as f:
        f.write(s)

def die(msg):
    sys.stderr.write('[ksys] FATAL: %s\n' % msg)
    sys.exit(1)

def must(cond, msg):
    if not cond:
        die(msg)

CTRL_C = r'''// SPDX-License-Identifier: GPL-2.0
/*
 * KelerSpoof kernel control surface (ginkgo 4.14).
 *
 * Write-only control file for the KelerSpoof userspace engine:
 *   V<banner>   full text served by /proc/version
 *   R<release>  served by /proc/sys/kernel/osrelease
 *   K<kver>     served by /proc/sys/kernel/version
 *   U<seconds>  constant offset added to CLOCK_BOOTTIME / /proc/uptime /
 *               sysinfo().uptime (boot-time uptime spoof)
 *
 * The file is mode 0600 and the engine hides it from app UIDs through the
 * SUSFS sus_path list, so it is invisible to non-su processes.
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

# ---------------------------------------------------------------- fs/proc/ksys_ctrl.c
wr('fs/proc/ksys_ctrl.c', CTRL_C)
print('[ksys] wrote fs/proc/ksys_ctrl.c')

# ---------------------------------------------------------------- fs/proc/Makefile
mk = rd('fs/proc/Makefile')
anchor = 'proc-y\t+= version.o\n'
must(anchor in mk, 'fs/proc/Makefile: version.o anchor not found')
if 'ksys_ctrl.o' not in mk:
    mk = mk.replace(anchor, anchor + 'proc-y\t+= ksys_ctrl.o\n', 1)
    wr('fs/proc/Makefile', mk)
    print('[ksys] fs/proc/Makefile: + ksys_ctrl.o')
else:
    print('[ksys] fs/proc/Makefile: already patched')

# ---------------------------------------------------------------- fs/proc/version.c
v = rd('fs/proc/version.c')
m = re.search(r'static int version_proc_show\(struct seq_file \*m, void \*v\)\n\{.*?\n\}\n', v, re.S)
must(m, 'fs/proc/version.c: version_proc_show not found')
old = m.group(0)
fallback = 'linux_proc_banner,\n\t\tutsname()->sysname,\n\t\tutsname()->release,\n\t\tutsname()->version'
if 'linux_proc_banner' in old:
    tail = '\tseq_printf(m, linux_proc_banner,\n\t\tutsname()->sysname,\n\t\tutsname()->release,\n\t\tutsname()->version);\n'
elif 'linux_banner' in old:
    tail = '\tseq_printf(m, "%s", linux_banner);\n'
else:
    die('fs/proc/version.c: unknown banner source')
new = ('static int version_proc_show(struct seq_file *m, void *v)\n'
       '{\n'
       '\tif (ksys_fake_banner[0]) {\n'
       '\t\tseq_printf(m, "%s\\n", ksys_fake_banner);\n'
       '\t\treturn 0;\n'
       '\t}\n'
       + tail +
       '\treturn 0;\n'
       '}\n')
v = v.replace(old, new, 1)
if 'extern char ksys_fake_banner[];' not in v:
    anchor = '#include <linux/utsname.h>\n'
    must(anchor in v, 'fs/proc/version.c: utsname.h include not found')
    v = v.replace(anchor, anchor + '\nextern char ksys_fake_banner[];\n', 1)
wr('fs/proc/version.c', v)
print('[ksys] fs/proc/version.c: fake banner hook installed')

# ---------------------------------------------------------------- kernel/utsname_sysctl.c
u = rd('kernel/utsname_sysctl.c')
if 'extern char ksys_fake_release[];' not in u:
    anchor = '#include <linux/rwsem.h>\n'
    must(anchor in u, 'kernel/utsname_sysctl.c: rwsem.h include not found')
    u = u.replace(anchor, anchor +
                  '\nextern char ksys_fake_release[];\nextern char ksys_fake_kver[];\n', 1)
needle = '\tmemcpy(&uts_table, table, sizeof(uts_table));\n\tuts_table.data = tmp_data;\n'
must(needle in u, 'kernel/utsname_sysctl.c: tmp_data anchor not found')
inject = (
    '\tif (!write) {\n'
    '\t\tchar *fake = NULL;\n'
    '\n'
    '\t\tif (!strcmp(table->procname, "osrelease") && ksys_fake_release[0])\n'
    '\t\t\tfake = ksys_fake_release;\n'
    '\t\telse if (!strcmp(table->procname, "version") && ksys_fake_kver[0])\n'
    '\t\t\tfake = ksys_fake_kver;\n'
    '\t\tif (fake) {\n'
    '\t\t\tmemcpy(&uts_table, table, sizeof(uts_table));\n'
    '\t\t\tuts_table.data = fake;\n'
    '\t\t\tuts_table.maxlen = strlen(fake) + 1;\n'
    '\t\t\treturn proc_dostring(&uts_table, write, buffer, lenp, ppos);\n'
    '\t\t}\n'
    '\t}\n'
)
if inject not in u:
    u = u.replace(needle, inject + needle, 1)
    wr('kernel/utsname_sysctl.c', u)
    print('[ksys] kernel/utsname_sysctl.c: osrelease/version override installed')
else:
    print('[ksys] kernel/utsname_sysctl.c: already patched')

# ---------------------------------------------------------------- kernel/time/timekeeping.c
t = rd('kernel/time/timekeeping.c')
if 'extern u64 ksys_uptime_offset_ns;' not in t:
    anchor = 'static ktime_t *offsets[TK_OFFS_MAX] = {\n'
    must(anchor in t, 'kernel/time/timekeeping.c: offsets table anchor not found')
    t = t.replace(anchor, 'extern u64 ksys_uptime_offset_ns;\n\n' + anchor, 1)

a1 = '\t\tbase = ktime_add(tk->tkr_mono.base, *offset);\n'
must(a1 in t, 'kernel/time/timekeeping.c: ktime_get_with_offset anchor not found')
if 'ksys_uptime_offset_ns))' not in t.split('ktime_get_with_offset', 1)[1][:2000]:
    t = t.replace(a1, a1 +
                  '\t\tif (offs == TK_OFFS_BOOT)\n'
                  '\t\t\tbase = ktime_add_ns(base, READ_ONCE(ksys_uptime_offset_ns));\n', 1)

a2 = '\t\ttconv = ktime_add(tmono, *offset);\n'
must(a2 in t, 'kernel/time/timekeeping.c: ktime_mono_to_any anchor not found')
t = t.replace(a2, a2 +
              '\t\tif (offs == TK_OFFS_BOOT)\n'
              '\t\t\ttconv = ktime_add_ns(tconv, READ_ONCE(ksys_uptime_offset_ns));\n', 1)

# /proc/stat btime must follow the spoofed uptime (wall clock - uptime)
gb_old = ('void getboottime64(struct timespec64 *ts)\n'
          '{\n'
          '\tstruct timekeeper *tk = &tk_core.timekeeper;\n'
          '\tktime_t t = ktime_sub(tk->offs_real, tk->offs_boot);\n'
          '\n'
          '\t*ts = ktime_to_timespec64(t);\n'
          '}\n')
must(gb_old in t, 'kernel/time/timekeeping.c: getboottime64 body anchor not found')
gb_new = ('void getboottime64(struct timespec64 *ts)\n'
          '{\n'
          '\tstruct timekeeper *tk = &tk_core.timekeeper;\n'
          '\tktime_t t = ktime_sub(tk->offs_real, tk->offs_boot);\n'
          '\n'
          '\t*ts = ktime_to_timespec64(t);\n'
          '\t/* KelerSpoof: btime = now - spoofed uptime */\n'
          '\tts->tv_sec -= (s64)(READ_ONCE(ksys_uptime_offset_ns) / NSEC_PER_SEC);\n'
          '}\n')
if gb_new not in t:
    t = t.replace(gb_old, gb_new, 1)
wr('kernel/time/timekeeping.c', t)
print('[ksys] kernel/time/timekeeping.c: TK_OFFS_BOOT offset + btime installed')

# ---------------------------------------------------------------- fs/proc/uptime.c
up = rd('fs/proc/uptime.c')
if 'ksys_uptime_offset_ns' not in up:
    anchor = '#include <linux/kernel_stat.h>\n'
    must(anchor in up, 'fs/proc/uptime.c: kernel_stat.h include not found')
    up = up.replace(anchor, anchor + '#include <linux/smp.h>\n\nextern u64 ksys_uptime_offset_ns;\n', 1)
anchor2 = '\tget_monotonic_boottime(&uptime);\n'
must(anchor2 in up, 'fs/proc/uptime.c: get_monotonic_boottime anchor not found')
if 'num_possible_cpus()' not in up:
    up = up.replace(anchor2,
                    '\tget_monotonic_boottime(&uptime);\n'
                    '\t/* KelerSpoof: idle ikut offset (deep-sleep realism) */\n'
                    '\tnsec += (__force u64)READ_ONCE(ksys_uptime_offset_ns) * num_possible_cpus();\n', 1)
wr('fs/proc/uptime.c', up)
print('[ksys] fs/proc/uptime.c: idle scaled with uptime offset')

# ---------------------------------------------------------------- verify
checks = [
    ('fs/proc/ksys_ctrl.c', ['ksys_fake_banner', 'ksys_uptime_offset_ns', 'proc_create("ksys_ctrl"']),
    ('fs/proc/version.c', ['ksys_fake_banner[0]']),
    ('kernel/utsname_sysctl.c', ['ksys_fake_release', 'proc_dostring(&uts_table, write']),
    ('kernel/time/timekeeping.c', ['ksys_uptime_offset_ns', 'TK_OFFS_BOOT']),
]
for path, needles in checks:
    body = rd(path)
    for n in needles:
        must(n in body, '%s: missing %r after patch' % (path, n))
print('[ksys] all patches verified')
