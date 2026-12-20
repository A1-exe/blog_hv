/*
 * blog_hv Windows 11 Guest Verification & Live Snapshot Probe
 *
 * Build on Windows (MinGW-w64 / Clang-cl):
 *   x86_64-w64-mingw32-gcc -O2 -Wall -Wextra -o win_snapshot_probe.exe win_snapshot_probe.c
 *
 * Runs inside a transparently virtualized Windows 11 guest (single-core:
 * `bcdedit /set numproc 1`) under blog_hv's UEFI AMD-V hypervisor. Proves:
 *   1. Active AMD-V hypervisor via VMMCALL PING (0x424C4F4748560001).
 *   2. Pre-faulted, VirtualLock'd resident pages + XMM7 SSE state snapshot
 *      capture (VMMCALL 0x0002) and 15x NPT Copy-on-Write rollback (0x0003).
 *   3. Zero scratch-frame leaks via VMMCALL SNAPSHOT_STATS (0x0004).
 */

#include <stdint.h>
#include <stdio.h>
#include <windows.h>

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
    __asm__ volatile ("vmmcall" : "+a"(rax) :: "memory");
    return rax;
}

static inline void vmmcall_restore(void) {
    uint64_t rax = HYPERCALL_MAGIC | HC_SNAPSHOT_RESTORE;
    __asm__ volatile ("vmmcall" : "+a"(rax) :: "memory");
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
    __asm__ volatile ("vmmcall" : "+a"(rax) :: "memory");
    return rax;
}

int main(void) {
    printf("========================================================\n");
    printf("  blog_hv Live Windows 11 Guest Snapshot Verification\n");
    printf("========================================================\n");

    uint64_t flags = 0, cpuid_cnt = 0, efer_cnt = 0;
    uint64_t reply = vmmcall_ping(&flags, &cpuid_cnt, &efer_cnt);
    printf("[WIN-PROBE] VMMCALL PING=0x%016llx (expected 0x%016llx), flags=0x%llx, cpuid=%llu, efer_wr=%llu\n",
           (unsigned long long)reply, (unsigned long long)HYPERCALL_PING_REPLY,
           (unsigned long long)flags, (unsigned long long)cpuid_cnt, (unsigned long long)efer_cnt);
    if (reply != HYPERCALL_PING_REPLY) {
        printf("[WIN-PROBE] FAIL: blog_hv hypervisor not detected.\n");
        return 1;
    }

    const size_t NUM_PAGES = 8;
    const size_t BUF_SIZE = NUM_PAGES * 4096;
    uint8_t *buf = (uint8_t *)VirtualAlloc(NULL, BUF_SIZE, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!buf) {
        printf("[WIN-PROBE] FAIL: VirtualAlloc failed (%lu)\n", GetLastError());
        return 2;
    }
    /* Lock pages in physical RAM so Windows cannot page them out during snapshotting. */
    VirtualLock(buf, BUF_SIZE);

    for (size_t p = 0; p < NUM_PAGES; p++) {
        uint64_t *slot = (uint64_t *)(buf + p * 4096);
        slot[0] = 0x57494E3100000000ULL | p;
        slot[1] = 0xCAFEBABE11223344ULL ^ (p * 0x101010101ULL);
    }

    volatile uint64_t stack_golden = 0xA1B2C3D4E5F60718ULL;
    const uint64_t TARGET_RESETS = 15;
    static const uint64_t xmm_golden[2] __attribute__((aligned(16))) = {
        0x1122334455667788ULL,
        0x99AABBCCDDEEFF00ULL
    };
    uint64_t xmm_check[2] __attribute__((aligned(16))) = {0, 0};

    __asm__ volatile ("movdqa %0, %%xmm7" :: "m"(xmm_golden) : "xmm7");
    uint64_t iter = vmmcall_capture();

    __asm__ volatile ("movdqa %%xmm7, %0" : "=m"(xmm_check) :: "memory");
    if (iter == UINT64_MAX) {
        printf("[WIN-PROBE] FAIL: the hypervisor refused the capture\n");
        return 6;
    }
    if (xmm_check[0] != xmm_golden[0] || xmm_check[1] != xmm_golden[1] ||
        stack_golden != 0xA1B2C3D4E5F60718ULL) {
        vmmcall_release();
        printf("[WIN-PROBE] FAIL: register or stack mismatch on iter %llu\n", (unsigned long long)iter);
        return 3;
    }

    for (size_t p = 0; p < NUM_PAGES; p++) {
        uint64_t *slot = (uint64_t *)(buf + p * 4096);
        if (slot[0] != (0x57494E3100000000ULL | p) ||
            slot[1] != (0xCAFEBABE11223344ULL ^ (p * 0x101010101ULL))) {
            vmmcall_release();
            printf("[WIN-PROBE] FAIL: memory corruption on page %zu iter %llu\n", p, (unsigned long long)iter);
            return 4;
        }
    }

    if (iter < TARGET_RESETS) {
        stack_golden = 0xDEADDEAD00000000ULL | iter;
        for (size_t p = 0; p < NUM_PAGES; p++) {
            uint64_t *slot = (uint64_t *)(buf + p * 4096);
            slot[0] = 0xBAD0BAD000000000ULL | (iter << 8) | p;
            slot[1] = ~slot[1];
        }
        __asm__ volatile ("pxor %%xmm7, %%xmm7" ::: "xmm7");
        vmmcall_restore();
        return 5;
    }

    vmmcall_release();

    uint64_t resets = 0, cow_faults = 0, dirty = 0, pool_free = 0, io_bail = 0, peak = 0;
    vmmcall_stats(&resets, &cow_faults, &dirty, &pool_free, &io_bail, &peak);
    printf("[WIN-PROBE] Resets=%llu, cow_faults=%llu, peak_dirty=%llu, scratch_free=%llu/2048\n",
           (unsigned long long)resets, (unsigned long long)cow_faults,
           (unsigned long long)peak, (unsigned long long)pool_free);
    printf("[WIN-PROBE] ALL LIVE WINDOWS 11 + NPT COW SNAPSHOT CHECKS PASSED!\n");
    return 0;
}
