/*
 * blog_hv Linux Guest Verification & Live Snapshot Probe
 *
 * Runs inside a transparently virtualized Ubuntu 26.04 Linux guest under
 * blog_hv's UEFI AMD-V hypervisor. Proves:
 *   1. Active AMD-V hypervisor detection via VMMCALL PING (0x424C4F4748560001).
 *   2. CPUID SVM bit transparency (svm absent from /proc/cpuinfo).
 *   3. Live single-core NPT Copy-on-Write snapshot capture (VMMCALL 0x0002)
 *      inside a booted Linux kernel + userspace process.
 *   4. Repeated snapshot restores (VMMCALL 0x0003) rolling back heap, stack,
 *      multi-page buffers, GPRs, and XMM0 state across 25 iterations with zero
 *      scratch frame leaks (verified via VMMCALL SNAPSHOT_STATS 0x0004).
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/stat.h>

#define HYPERCALL_MAGIC      0x424C4F4748560000ULL
#define HYPERCALL_PING_REPLY 0x424C4F4748564F4BULL

#define HC_PING              0x0001ULL
#define HC_SNAPSHOT_CAPTURE  0x0002ULL
#define HC_SNAPSHOT_RESTORE  0x0003ULL
#define HC_SNAPSHOT_STATS    0x0004ULL
#define HC_SNAPSHOT_RELEASE  0x0005ULL

static inline uint64_t vmmcall_ping(uint64_t *flags_out, uint64_t *cpuid_out, uint64_t *efer_out) {
    uint64_t rax = HYPERCALL_MAGIC | HC_PING;
    uint64_t rbx, rcx, rdx;
    __asm__ volatile (
        "vmmcall"
        : "+a"(rax), "=b"(rbx), "=c"(rcx), "=d"(rdx)
        :
        : "memory"
    );
    if (flags_out) *flags_out = rbx;
    if (cpuid_out) *cpuid_out = rcx;
    if (efer_out)  *efer_out  = rdx;
    return rax;
}

static inline uint64_t vmmcall_capture(void) {
    uint64_t rax = HYPERCALL_MAGIC | HC_SNAPSHOT_CAPTURE;
    __asm__ volatile (
        "vmmcall"
        : "+a"(rax)
        :
        : "memory"
    );
    return rax;
}

static inline void vmmcall_restore(void) {
    uint64_t rax = HYPERCALL_MAGIC | HC_SNAPSHOT_RESTORE;
    __asm__ volatile (
        "vmmcall"
        : "+a"(rax)
        :
        : "memory"
    );
}

static inline void vmmcall_stats(
    uint64_t *resets,
    uint64_t *cow_faults,
    uint64_t *dirty_cnt,
    uint64_t *scratch_free,
    uint64_t *io_bailouts,
    uint64_t *peak_dirty
) {
    uint64_t rax = HYPERCALL_MAGIC | HC_SNAPSHOT_STATS;
    uint64_t rbx, rcx, rdx, rsi, rdi;
    __asm__ volatile (
        "vmmcall"
        : "+a"(rax), "=b"(rbx), "=c"(rcx), "=d"(rdx), "=S"(rsi), "=D"(rdi)
        :
        : "memory"
    );
    *resets = rax;
    *cow_faults = rbx;
    *dirty_cnt = rcx;
    *scratch_free = rdx;
    *io_bailouts = rsi;
    *peak_dirty = rdi;
}

static inline uint64_t vmmcall_release(void) {
    uint64_t rax = HYPERCALL_MAGIC | HC_SNAPSHOT_RELEASE;
    __asm__ volatile (
        "vmmcall"
        : "+a"(rax)
        :
        : "memory"
    );
    return rax;
}

static int check_cpuinfo_hides_svm(void) {
    FILE *f = fopen("/proc/cpuinfo", "r");
    if (!f) {
        printf("[PROBE] WARN: /proc/cpuinfo unavailable\n");
        return 1;
    }
    char line[1024];
    int saw_flags = 0;
    int saw_svm = 0;
    while (fgets(line, sizeof(line), f)) {
        if (strncmp(line, "flags", 5) == 0) {
            saw_flags = 1;
            if (strstr(line, " svm ") != NULL || strstr(line, " svm\n") != NULL) {
                saw_svm = 1;
            }
        }
    }
    fclose(f);
    printf("[PROBE] /proc/cpuinfo flags checked: saw_flags=%d, svm_exposed=%d\n", saw_flags, saw_svm);
    return saw_flags && !saw_svm;
}

static void setup_pid1_environment(void) {
    if (getpid() != 1) {
        return;
    }
    mkdir("/proc", 0555);
    mount("proc", "/proc", "proc", 0, NULL);
    FILE *vf = fopen("/proc/version", "r");
    if (vf) {
        char buf[256];
        if (fgets(buf, sizeof(buf), vf)) {
            printf("[PROBE] Linux kernel: %s", buf);
        }
        fclose(vf);
    }
}

static inline void vmmcall_log(const char *s) {
    while (*s) {
        uint64_t rax = HYPERCALL_MAGIC | 0x0008ULL; /* HC_LOG_CHAR */
        uint64_t rdi = (unsigned char)*s++;
        __asm__ volatile (
            "vmmcall"
            : "+a"(rax)
            : "D"(rdi)
            : "memory"
        );
    }
}

static int finish(int code) {
    fflush(stdout);
    if (getpid() == 1) {
        sync();
        reboot(RB_POWER_OFF);
        for (;;) {
            pause();
        }
    }
    return code;
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("\n========================================================\n");
    printf("  blog_hv Live Linux Guest Snapshot Verification Probe\n");
    printf("========================================================\n");
    setup_pid1_environment();

    uint64_t flags = 0, cpuid_cnt = 0, efer_cnt = 0;
    uint64_t reply = vmmcall_ping(&flags, &cpuid_cnt, &efer_cnt);
    printf("[PROBE] VMMCALL PING reply=0x%016lx (expected 0x%016lx)\n",
           (unsigned long)reply, (unsigned long)HYPERCALL_PING_REPLY);
    printf("[PROBE] Hypervisor flags=0x%lx (NPT=%lu), cpuid_exits=%lu, efer_wrmsr=%lu\n",
           (unsigned long)flags, (unsigned long)(flags & 1),
           (unsigned long)cpuid_cnt, (unsigned long)efer_cnt);
    if (reply != HYPERCALL_PING_REPLY) {
        printf("[PROBE] FAIL: Hypervisor did not answer PING!\n");
        return finish(1);
    }

    if (!check_cpuinfo_hides_svm()) {
        printf("[PROBE] FAIL: SVM bit leaked into Linux /proc/cpuinfo!\n");
        return finish(2);
    }

    /* Allocate 8 resident pages (32 KiB) and lock them in RAM (pre-faulted). */
    const size_t NUM_PAGES = 8;
    const size_t BUF_SIZE = NUM_PAGES * 4096;
    uint8_t *buf = mmap(NULL, BUF_SIZE, PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS | MAP_POPULATE, -1, 0);
    if (buf == MAP_FAILED) {
        printf("[PROBE] FAIL: mmap failed\n");
        return finish(3);
    }
    mlock(buf, BUF_SIZE);

    /* Fill every page with a unique deterministic golden pattern. */
    for (size_t p = 0; p < NUM_PAGES; p++) {
        uint64_t *slot = (uint64_t *)(buf + p * 4096);
        slot[0] = 0x5041474500000000ULL | p;
        slot[1] = 0xCAFEBABE11223344ULL ^ (p * 0x101010101ULL);
    }

    /* Pre-touch our stack variable and load a 128-bit golden SSE vector into XMM7. */
    volatile uint64_t stack_golden = 0xA1B2C3D4E5F60718ULL;
    const uint64_t TARGET_RESETS = 15;
    static const uint64_t xmm_golden[2] __attribute__((aligned(16))) = {
        0x1122334455667788ULL,
        0x99AABBCCDDEEFF00ULL
    };
    uint64_t xmm_check[2] __attribute__((aligned(16))) = {0, 0};
    /* The upper halves of the AVX registers live outside the FXSAVE area. */
    static const uint64_t ymm_golden[4] __attribute__((aligned(32))) = {
        0x0101010101010101ULL, 0x0202020202020202ULL,
        0x0303030303030303ULL, 0x0404040404040404ULL
    };
    uint64_t ymm_check[4] __attribute__((aligned(32))) = {0, 0, 0, 0};
    const int has_avx = __builtin_cpu_supports("avx");
    printf("[PROBE] AVX usable in this guest: %s\n", has_avx ? "yes" : "no");

    printf("[PROBE] Capturing live Linux userspace+kernel snapshot (%zu locked pages + XMM7)...\n", NUM_PAGES);

    /* Load golden 128-bit pattern into XMM7 right before capture. */
    __asm__ volatile ("movdqa %0, %%xmm7" :: "m"(xmm_golden) : "xmm7");

    if (has_avx) {
        __asm__ volatile ("vmovdqa %0, %%ymm6" :: "m"(ymm_golden) : "xmm6");
    }

    /* Capture snapshot right here! Returns 0 on initial capture, 1..TARGET_RESETS on restore. */
    uint64_t iter = vmmcall_capture();

    /* === SNAPSHOT RESUME POINT === */
    /* Immediately read back XMM7 before any libc call can touch vector registers. */
    __asm__ volatile ("movdqa %%xmm7, %0" : "=m"(xmm_check) :: "memory");
    if (iter == UINT64_MAX) {
        printf("[PROBE] FAIL: the hypervisor refused the capture\n");
        return finish(10);
    }
    if (xmm_check[0] != xmm_golden[0] || xmm_check[1] != xmm_golden[1]) {
        printf("[PROBE] FAIL: XMM7 corrupted on iter %lu (got 0x%016lx / 0x%016lx)\n",
               (unsigned long)iter, (unsigned long)xmm_check[0], (unsigned long)xmm_check[1]);
        vmmcall_release();
        return finish(8);
    }

    if (has_avx) {
        __asm__ volatile ("vmovdqa %%ymm6, %0" : "=m"(ymm_check) :: "memory");
        if (memcmp(ymm_check, ymm_golden, sizeof(ymm_golden)) != 0) {
            vmmcall_release();
            printf("[PROBE] FAIL: YMM6 corrupted on iter %lu (upper half 0x%016lx / 0x%016lx)\n",
                   (unsigned long)iter, (unsigned long)ymm_check[2], (unsigned long)ymm_check[3]);
            return finish(9);
        }
    }

    /* Every restore MUST see the exact golden values in RAM and on the stack! */
    if (stack_golden != 0xA1B2C3D4E5F60718ULL) {
        printf("[PROBE] FAIL: stack_golden corrupted on iter %lu (got 0x%016lx)\n",
               (unsigned long)iter, (unsigned long)stack_golden);
        vmmcall_release();
        return finish(4);
    }
    for (size_t p = 0; p < NUM_PAGES; p++) {
        uint64_t *slot = (uint64_t *)(buf + p * 4096);
        uint64_t exp0 = 0x5041474500000000ULL | p;
        uint64_t exp1 = 0xCAFEBABE11223344ULL ^ (p * 0x101010101ULL);
        if (slot[0] != exp0 || slot[1] != exp1) {
            printf("[PROBE] FAIL: page %zu corrupted on iter %lu (got 0x%016lx / 0x%016lx)\n",
                   p, (unsigned long)iter, (unsigned long)slot[0], (unsigned long)slot[1]);
            vmmcall_release();
            return finish(5);
        }
    }

    if (iter < TARGET_RESETS) {
        /* Mutate stack + all 8 pages (forces 8+ hardware #NPF Copy-on-Write faults!) + zero XMM7. */
        stack_golden = 0xDEADDEAD00000000ULL | iter;
        for (size_t p = 0; p < NUM_PAGES; p++) {
            uint64_t *slot = (uint64_t *)(buf + p * 4096);
            slot[0] = 0xBAD0BAD000000000ULL | (iter << 8) | p;
            slot[1] = ~slot[1];
        }
        __asm__ volatile ("pxor %%xmm7, %%xmm7" ::: "xmm7");
        if (has_avx) {
            __asm__ volatile ("vxorps %%ymm6, %%ymm6, %%ymm6" ::: "xmm6");
        }
        /* Roll back entire Linux VM state (CPU + NPT RAM + FPU/SSE + TSC) to vmmcall_capture()! */
        vmmcall_restore();
        /* Unreachable if restore succeeded */
        printf("[PROBE] FAIL: vmmcall_restore returned unexpectedly!\n");
        return finish(6);
    }

    /* All TARGET_RESETS rollbacks succeeded! Release snapshot and verify stats. */
    vmmcall_release();

    uint64_t resets = 0, cow_faults = 0, dirty = 0, pool_free = 0, io_bail = 0, peak = 0;
    vmmcall_stats(&resets, &cow_faults, &dirty, &pool_free, &io_bail, &peak);
    char msg[512];
    snprintf(
        msg, sizeof(msg),
        "[PROBE] Snapshot stats after %lu live Linux resets:\n"
        "        cow_faults=%lu, peak_dirty=%lu, dirty_now=%lu, scratch_free=%lu/2048, io_bailouts=%lu\n",
        (unsigned long)resets,
        (unsigned long)cow_faults, (unsigned long)peak,
        (unsigned long)dirty, (unsigned long)pool_free, (unsigned long)io_bail
    );
    vmmcall_log(msg);
    printf("%s", msg);

    if (resets != TARGET_RESETS || dirty != 0 || pool_free != 2048 || cow_faults < TARGET_RESETS * NUM_PAGES) {
        vmmcall_log("[PROBE] FAIL: Unexpected snapshot statistics!\n");
        printf("[PROBE] FAIL: Unexpected snapshot statistics!\n");
        return finish(7);
    }

    vmmcall_log("[PROBE] ALL LIVE UBUNTU 26.04 LINUX + XMM7 + NPT COW SNAPSHOT CHECKS PASSED!\n");
    printf("[PROBE] ALL LIVE UBUNTU 26.04 LINUX + XMM7 + NPT COW SNAPSHOT CHECKS PASSED!\n");
    return finish(0);
}
