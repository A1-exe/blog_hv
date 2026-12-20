// SPDX-License-Identifier: GPL-2.0
/*
 * tools/linux_kernel_fuzz_target/bloghv_kfuzz_demo.c
 *
 * Out-of-tree Linux kernel module (Ring 0) demonstrating two blog_hv workflows:
 *
 *   1. Architecture B Static-Snapshot Capture (`echo arm > /proc/bloghv_kfuzz`, or
 *      `arm-full` for a snapshot of all RAM):
 *      Prints Ring-0 kernel virtual addresses for `g_kinput` and `g_kinput_len`,
 *      disables preemption and local IRQs, and pauses in Ring 0 (`CPL=0`) so
 *      `capture-snapshot --from-qemu --working-set-only` can dump a compact
 *      `.bhs` snapshot. Under `blog_hv`'s bare-metal fuzzer, each core injects
 *      mutated bytes into `g_kinput` + `g_kinput_len`, runs `bloghv_kparse_packet`,
 *      triggers Ring-0 crashes (`#PF`, `#UD`, `#DE`), and exits via `VMMCALL(FUZZ_DONE)`.
 *
 *   2. Live Pass-Through Ring-0 Snapshot Probe (`echo live > /proc/bloghv_kfuzz`):
 *      Runs directly inside a booted Ubuntu guest under `uefi-loader`, proving
 *      live Ring-0 NPT Copy-on-Write capture, 15x multi-page kernel RAM rollback,
 *      and zero scratch-frame leaks via `BLOGHV` `VMMCALL` hypercalls.
 *
 *   3. Replay (`tee /proc/bloghv_kfuzz_replay < input.bin`): Parses the written bytes
 *      once, without any hypercall, so you can debug a crash in a normal guest. The
 *      entry is separate from the commands above, so no input can act as a command.
 *      Reading it returns the addresses that a debugger needs.
 */

#include <linux/delay.h>
#include <linux/gfp.h>
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/preempt.h>
#include <linux/printk.h>
#include <linux/proc_fs.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <asm/processor.h>
#include <trace/events/printk.h>

#define BLOGHV_NO_FLOAT
#include "bloghv_coverage.h"

MODULE_LICENSE("GPL");
MODULE_AUTHOR("blog_hv");
MODULE_DESCRIPTION("blog_hv Ring-0 Linux kernel snapshot and fuzzing demo");
MODULE_VERSION("1.0");

#define HYPERCALL_MAGIC      0x424C4F4748560000ULL
#define HYPERCALL_PING_REPLY 0x424C4F4748564F4BULL

#define HC_PING              0x0001ULL
#define HC_SNAPSHOT_CAPTURE  0x0002ULL
#define HC_SNAPSHOT_RESTORE  0x0003ULL
#define HC_SNAPSHOT_STATS    0x0004ULL
#define HC_SNAPSHOT_RELEASE  0x0005ULL
#define HC_FUZZ_DONE         0x0007ULL

/* Page-aligned kernel-mode fuzz input buffer and length slot (non-swappable). */
static volatile u8 g_kinput[4096] __aligned(4096);
static volatile u64 g_kinput_len __aligned(64);
static volatile u64 g_ksink __aligned(64);

static struct proc_dir_entry *g_proc_entry;
static struct proc_dir_entry *g_replay_entry;

static inline u64 bloghv_vmmcall_ping(u64 *flags_out, u64 *cpuid_out, u64 *efer_out)
{
	u64 rax = HYPERCALL_MAGIC | HC_PING;
	u64 rbx = 0, rcx = 0, rdx = 0;

	asm volatile("vmmcall"
		     : "+a"(rax), "=b"(rbx), "=c"(rcx), "=d"(rdx)
		     :
		     : "memory");
	if (flags_out)
		*flags_out = rbx;
	if (cpuid_out)
		*cpuid_out = rcx;
	if (efer_out)
		*efer_out = rdx;
	return rax;
}

static inline u64 bloghv_vmmcall_simple(u64 op)
{
	u64 rax = HYPERCALL_MAGIC | op;

	asm volatile("vmmcall" : "+a"(rax) : : "memory");
	return rax;
}

static inline void bloghv_vmmcall_stats(u64 *resets, u64 *cow_faults, u64 *dirty_cnt,
					u64 *scratch_free, u64 *io_bailouts, u64 *peak_dirty)
{
	u64 rax = HYPERCALL_MAGIC | HC_SNAPSHOT_STATS;
	u64 rbx = 0, rcx = 0, rdx = 0, rsi = 0, rdi = 0;

	asm volatile("vmmcall"
		     : "+a"(rax), "=b"(rbx), "=c"(rcx), "=d"(rdx), "=S"(rsi), "=D"(rdi)
		     :
		     : "memory");
	*resets = rax;
	*cow_faults = rbx;
	*dirty_cnt = rcx;
	*scratch_free = rdx;
	*io_bailouts = rsi;
	*peak_dirty = rdi;
}

/*
 * Text that the kernel prints during a run, such as a KASAN report. The fuzzer reads it
 * from guest memory, because no console exists in a snapshot.
 */
static char g_report[4096] __aligned(4096);
static size_t g_report_len;

static void bloghv_on_console(void *unused, const char *text, size_t len)
{
	size_t room = sizeof(g_report) - 2 - g_report_len;

	len = min(len, room);
	memcpy(g_report + g_report_len, text, len);
	g_report_len += len;
	/* The kernel leaves out the end of the line. */
	if (len && text[len - 1] != '\n' && len < room)
		g_report[g_report_len++] = '\n';
}

/* Write to a fixed bad address. KASAN would stop before the write, so it skips this. */
static noinline __no_sanitize_address void bloghv_planted_write(u64 value)
{
	*(volatile u64 *)0xFFFF8000DEADC0DEUL = value;
}

/* The bug of test case 4. The fuzzer tells crashes apart by their address, so it needs a
 * function of its own.
 */
static noinline __no_sanitize_address void bloghv_hidden_write(u64 value)
{
	*(volatile u64 *)0xFFFF8000FEEDF00DUL = value;
}

/* Number of bytes that `count` records of 16 bytes take. */
static noinline s32 bloghv_records_size(s32 count)
{
	return count * 16;
}

/*
 * ==================== REPLACE THIS FUNCTION WITH YOUR PARSER ====================
 * The fuzzer calls it once per run with the input. A reset follows each run, so nothing
 * has to be freed. The guide, docs/VMWARE_AND_TESTING_GUIDE.md, shows how to call a function inside the
 * kernel.
 *
 * In a snapshot of a working set, it must not call the kernel (no printk, locks, or
 * allocators). A full snapshot has no such limit.
 */
static noinline void bloghv_kparse_packet(const volatile u8 *buf, u64 len)
{
	u64 acc = 0x9E3779B97F4A7C15ULL;
	u64 n = len > 64 ? 64 : len;
	u64 i;

	if (len < 6)
		return;

	for (i = 0; i < n; i++)
		acc = (acc * 33ULL) ^ buf[i];

	/* Dirty a kernel .bss page to exercise Ring-0 NPT Copy-on-Write. */
	WRITE_ONCE(g_ksink, acc);

	/* Bug 1: "KLIN\x7f" -> Ring-0 invalid kernel write (#PF, ERR=0x2, CR2=0xffff8000deadc0de). */
	if (buf[0] == 'K' && buf[1] == 'L' && buf[2] == 'I' && buf[3] == 'N' && buf[4] == 0x7F) {
		bloghv_planted_write(acc);
	}

	/* Bug 2: "BUG!\x00" -> Ring-0 BUG_ON() / undefined instruction (#UD, vec #6). */
	if (buf[0] == 'B' && buf[1] == 'U' && buf[2] == 'G' && buf[3] == '!' && buf[4] == 0x00) {
		asm volatile("ud2" ::: "memory");
		unreachable();
	}

	/* Bug 3: "!\x00" -> Ring-0 divide-by-zero (#DE, vec #0). */
	if (buf[0] == '!' && buf[1] == 0x00) {
		volatile u64 zero = 0;
		WRITE_ONCE(g_ksink, acc / zero);
	}

	/* Test case 1: "OKAYA" and "OKAYB" -> page faults that the kernel itself handles. */
	if (buf[0] == 'O' && buf[1] == 'K' && buf[2] == 'A' && buf[3] == 'Y') {
		u64 value;

		if (buf[4] == 'A' && copy_from_user(&value, (void __user *)0x10, sizeof(value)) == 0)
			panic("bloghv: copy_from_user accepted a bad pointer");
		if (buf[4] == 'B' &&
		    copy_from_kernel_nofault(&value, (void *)0xFFFF8000DEAD0000ULL, sizeof(value)) == 0)
			panic("bloghv: copy_from_kernel_nofault accepted a bad pointer");
	}

	/* Test case 2: "FAILA" and "FAILB" -> panic() from two places, without an exception. */
	if (buf[0] == 'F' && buf[1] == 'A' && buf[2] == 'I' && buf[3] == 'L') {
		if (buf[4] == 'A')
			panic("bloghv test failure A");
		if (buf[4] == 'B')
			panic("bloghv test failure B");
	}

	/* Test case 3: "HEAP" -> read one byte behind the input. Only KASAN sees it. */
	if (buf[0] == 'H' && buf[1] == 'E' && buf[2] == 'A' && buf[3] == 'P')
		WRITE_ONCE(g_ksink, buf[len]);

	/* Test case 5: "OVFL" and a record count -> the size of the records can overflow. */
	if (buf[0] == 'O' && buf[1] == 'V' && buf[2] == 'F' && buf[3] == 'L' && len >= 8) {
		s32 count;

		memcpy(&count, (const void *)(buf + 4), sizeof(count));
		WRITE_ONCE(g_ksink, (u64)bloghv_records_size(count));
	}

	/* Test case 4: a bug behind a magic value and two more checks. Random changes would need
	 * years to pass them at once. With coverage feedback, each step counts as progress.
	 */
	if (len >= 16) {
		u32 magic;
		u16 version;

		memcpy(&magic, (const void *)(buf + 8), sizeof(magic));
		memcpy(&version, (const void *)(buf + 14), sizeof(version));
		if (magic == 0x31474D49 && buf[12] == 0xC3 && version == 0x1234)
			bloghv_hidden_write(acc);
	}
}

/*
 * Parse a copy of the input in a heap block of its exact size, so that KASAN sees every
 * access past its end.
 */
static noinline void bloghv_run_input(void)
{
	u64 len = min_t(u64, READ_ONCE(g_kinput_len), sizeof(g_kinput));
	u8 *block = kmalloc(len, GFP_KERNEL);

	if (!block)
		return;
	memcpy(block, (const void *)g_kinput, len);
	bloghv_kparse_packet(block, len);
	kfree(block);
}

/*
 * Arm the Ring-0 target for Architecture B static-snapshot capture.
 *
 * Prints kernel virtual addresses, pauses interrupts/preemption on this CPU,
 * and spins on `g_kinput_len == 0` until `capture-snapshot` freezes the VM. `full` tells
 * that the snapshot will hold all RAM. Otherwise, it lacks the kernel's allocator, and the
 * parser reads the input buffer itself.
 */
BLOGHV_NO_COVERAGE static void bloghv_arm_kernel_capture(bool full)
{
	memset((void *)g_kinput, 0, sizeof(g_kinput));
	if (full) {
		/* Run once on harmless input, so the code and the heap are ready. */
		WRITE_ONCE(g_kinput_len, 64);
		bloghv_run_input();
		pr_emerg("TARGET_REPORT 0x%lx:%zu\n", (unsigned long)g_report, sizeof(g_report));
	}
	WRITE_ONCE(g_kinput_len, 0);
	WRITE_ONCE(g_ksink, 1);

	/* Functions with arrays on the stack read the stack protector's value from this CPU's
	 * data. A small snapshot holds that page only if the tool knows its address. The kernel
	 * keeps the preemption counter next to the value.
	 */
	pr_emerg("TARGET_EXTRA 0x%lx\n", (unsigned long)raw_cpu_ptr(&__preempt_count));

	if (BLOGHV_COVERAGE_MAP)
		pr_emerg("TARGET_COVERAGE 0x%llx:%d\n", BLOGHV_COVERAGE_MAP, BLOGHV_COVERAGE_SIZE);
	pr_emerg("KTARGET_READY INPUT_GVA=0x%lx INPUT_LEN_GVA=0x%lx KPARSE_RIP=0x%lx\n",
		 (unsigned long)g_kinput,
		 (unsigned long)&g_kinput_len,
		 (unsigned long)bloghv_kparse_packet);

	/* Allow serial/console output to flush before disabling local IRQs. */
	msleep(150);

	/* A message on the console would end a run, because no serial port exists there. */
	console_loglevel = CONSOLE_LOGLEVEL_SILENT;
	if (full && register_trace_console(bloghv_on_console, NULL))
		pr_warn("bloghv: the fuzzer will see no kernel messages\n");

	cond_resched();
	preempt_disable();
	local_irq_disable();
	bloghv_coverage_reset();

	/* Wait in Ring 0 (CPL=0) until Architecture B fuzzer injects input + non-zero length. */
	while (READ_ONCE(g_kinput_len) == 0)
		cpu_relax();

	if (full) {
		/* No interrupt reaches a snapshot. Parse in the state that a driver's callers
		 * have, because the kernel refuses to handle some page faults without it.
		 */
		local_irq_enable();
		preempt_enable();
		bloghv_run_input();
	} else {
		/* The per-CPU data behind those two calls is not in a small snapshot. */
		bloghv_kparse_packet(g_kinput, READ_ONCE(g_kinput_len));
	}

	/* Signal clean fuzz iteration completion back to blog_hv Architecture B. The code
	 * continues only if someone sets g_kinput_len by hand.
	 */
	(void)bloghv_vmmcall_simple(HC_FUZZ_DONE);
}

/*
 * Live Ring-0 NPT Copy-on-Write verification probe for `uefi-loader` guests.
 */
static int bloghv_run_live_kernel_probe(void)
{
	const unsigned int order = 2; /* 4 contiguous non-swappable 4 KiB pages */
	const unsigned int num_pages = 1U << order;
	const u64 target_resets = 15;
	struct page *pages;
	u8 *kbuf;
	u64 flags = 0, cpuid_cnt = 0, efer_cnt = 0;
	u64 reply, cap_ret;
	u64 resets = 0, cow = 0, dirty = 0, scratch_free = 0, io_bail = 0, peak_dirty = 0;
	unsigned int p;
	volatile u64 kstack_golden = 0xCAFE0000B0071234ULL;

	reply = bloghv_vmmcall_ping(&flags, &cpuid_cnt, &efer_cnt);
	pr_info("[BLOGHV-KPROBE] VMMCALL PING=0x%016llx flags=0x%llx cpuid=%llu efer_wr=%llu\n",
		reply, flags, cpuid_cnt, efer_cnt);
	if (reply != HYPERCALL_PING_REPLY) {
		pr_err("[BLOGHV-KPROBE] blog_hv hypervisor not detected.\n");
		return -ENODEV;
	}

	pages = alloc_pages(GFP_KERNEL, order);
	if (!pages)
		return -ENOMEM;
	kbuf = page_address(pages);

	for (p = 0; p < num_pages; p++) {
		u64 *slot = (u64 *)(kbuf + p * PAGE_SIZE);
		slot[0] = 0x4B45524E00000000ULL | p;
		slot[1] = 0xA5A55A5A11223344ULL ^ ((u64)p * 0x101010101ULL);
	}

	preempt_disable();
	local_irq_disable();

	cap_ret = bloghv_vmmcall_simple(HC_SNAPSHOT_CAPTURE);
	if (cap_ret > 0) {
		/* Verify every kernel page and kernel stack variable reverted cleanly. */
		for (p = 0; p < num_pages; p++) {
			u64 *slot = (u64 *)(kbuf + p * PAGE_SIZE);
			u64 exp0 = 0x4B45524E00000000ULL | p;
			u64 exp1 = 0xA5A55A5A11223344ULL ^ ((u64)p * 0x101010101ULL);

			if (slot[0] != exp0 || slot[1] != exp1) {
				bloghv_vmmcall_simple(HC_SNAPSHOT_RELEASE);
				local_irq_enable();
				preempt_enable();
				__free_pages(pages, order);
				pr_err("[BLOGHV-KPROBE] FAIL: kernel page %u mismatch after restore #%llu\n",
				       p, cap_ret);
				return -EIO;
			}
		}
		if (kstack_golden != 0xCAFE0000B0071234ULL) {
			bloghv_vmmcall_simple(HC_SNAPSHOT_RELEASE);
			local_irq_enable();
			preempt_enable();
			__free_pages(pages, order);
			pr_err("[BLOGHV-KPROBE] FAIL: kernel stack mismatch after restore #%llu\n",
			       cap_ret);
			return -EIO;
		}
	}

	if (cap_ret < target_resets) {
		/* Mutate every allocated kernel page and stack variable, then roll back. */
		for (p = 0; p < num_pages; p++) {
			u64 *slot = (u64 *)(kbuf + p * PAGE_SIZE);
			slot[0] ^= 0xDEAD000000000000ULL | (cap_ret + 1);
			slot[1] = ~slot[1];
		}
		kstack_golden ^= 0x5555555555555555ULL;
		(void)bloghv_vmmcall_simple(HC_SNAPSHOT_RESTORE);
	}

	bloghv_vmmcall_stats(&resets, &cow, &dirty, &scratch_free, &io_bail, &peak_dirty);
	(void)bloghv_vmmcall_simple(HC_SNAPSHOT_RELEASE);

	local_irq_enable();
	preempt_enable();
	__free_pages(pages, order);

	/* A refused capture or restore returns U64_MAX and leaves old counters behind. */
	if (cap_ret != target_resets || resets != target_resets) {
		pr_err("[BLOGHV-KPROBE] FAIL: capture returned %lld, resets=%llu\n",
		       (s64)cap_ret, resets);
		return -EIO;
	}
	pr_info("[BLOGHV-KPROBE] PASS: resets=%llu cow=%llu dirty=%llu scratch_free=%llu peak_dirty=%llu\n",
		resets, cow, dirty, scratch_free, peak_dirty);
	return 0;
}

static ssize_t bloghv_proc_write(struct file *file, const char __user *ubuf,
				 size_t count, loff_t *ppos)
{
	char cmd[32];
	size_t n = min(count, sizeof(cmd) - 1);

	if (copy_from_user(cmd, ubuf, n))
		return -EFAULT;
	cmd[n] = '\0';

	if (strncmp(cmd, "arm", 3) == 0) {
		bloghv_arm_kernel_capture(strncmp(cmd, "arm-full", 8) == 0);
		return count;
	}
	if (strncmp(cmd, "live", 4) == 0) {
		int err = bloghv_run_live_kernel_probe();
		return err ? err : (ssize_t)count;
	}
	pr_info("[BLOGHV-KPROBE] Write 'arm' (Architecture B capture) or 'live' (in-guest Ring-0 probe).\n");
	return count;
}

static const struct proc_ops bloghv_proc_ops = {
	.proc_write = bloghv_proc_write,
};

/* Parse exactly the bytes of one write. */
static ssize_t bloghv_replay_write(struct file *file, const char __user *ubuf,
				   size_t count, loff_t *ppos)
{
	/* A second write would mean that the input arrived in pieces. */
	if (count == 0 || count > sizeof(g_kinput) || *ppos != 0)
		return -EINVAL;
	memset((void *)g_kinput, 0, sizeof(g_kinput));
	if (copy_from_user((void *)g_kinput, ubuf, count))
		return -EFAULT;
	*ppos = count;

	pr_info("REPLAY_START len=%zu\n", count);
	WRITE_ONCE(g_kinput_len, count);
	bloghv_run_input();
	pr_info("REPLAY_DONE: the parser returned\n");
	return count;
}

static ssize_t bloghv_replay_read(struct file *file, char __user *ubuf,
				  size_t count, loff_t *ppos)
{
	char text[160];
	int len = scnprintf(text, sizeof(text),
			    "REPLAY_READY INPUT_GVA=0x%lx INPUT_LEN_GVA=0x%lx PARSE_RIP=0x%lx\n",
			    (unsigned long)g_kinput, (unsigned long)&g_kinput_len,
			    (unsigned long)bloghv_kparse_packet);

	return simple_read_from_buffer(ubuf, count, ppos, text, len);
}

static const struct proc_ops bloghv_replay_ops = {
	.proc_read = bloghv_replay_read,
	.proc_write = bloghv_replay_write,
};

static int __init bloghv_kfuzz_init(void)
{
	g_proc_entry = proc_create("bloghv_kfuzz", 0200, NULL, &bloghv_proc_ops);
	if (!g_proc_entry)
		return -ENOMEM;
	g_replay_entry = proc_create("bloghv_kfuzz_replay", 0600, NULL, &bloghv_replay_ops);
	if (!g_replay_entry) {
		proc_remove(g_proc_entry);
		return -ENOMEM;
	}

	pr_info("[BLOGHV-KPROBE] Loaded. Write 'arm' or 'live' to /proc/bloghv_kfuzz.\n");
	return 0;
}

static void __exit bloghv_kfuzz_exit(void)
{
	proc_remove(g_replay_entry);
	proc_remove(g_proc_entry);
	unregister_trace_console(bloghv_on_console, NULL);
	tracepoint_synchronize_unregister();
	pr_info("[BLOGHV-KPROBE] Unloaded.\n");
}

module_init(bloghv_kfuzz_init);
module_exit(bloghv_kfuzz_exit);
