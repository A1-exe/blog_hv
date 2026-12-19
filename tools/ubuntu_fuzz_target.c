/*
 * tools/ubuntu_fuzz_target.c
 *
 * Real Ubuntu 26.04 Linux userland parser harness for Architecture B static
 * snapshot capture (`capture-snapshot --from-qemu --working-set-only`).
 *
 * 1. Locks its entire working set into RAM (`mlockall`) so no paged-out #PF
 *    occurs during bare-metal fuzzing.
 * 2. Prints `INPUT_GVA`, `INPUT_LEN_GVA`, and pauses in Ring 3 waiting for
 *    `g_input[0] != 0` so `capture-snapshot` can dump a clean static snapshot.
 * 3. Under `blog_hv`'s Architecture B bare-metal fuzzer, each worker injects a
 *    mutated input (`g_input[0] != 0`), runs `parse_target()`, triggers real
 *    memory/arithmetic crashes on buggy inputs, and signals clean completion
 *    via `VMMCALL(FUZZ_DONE)`.
 */

#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>

#define HC_FUZZ_DONE 0x424C4F4748560007ULL

__attribute__((aligned(4096)))
static volatile uint8_t g_input[4096];

__attribute__((aligned(64)))
static volatile uint64_t g_input_len = 0;

static volatile uint64_t g_sink = 0;

__attribute__((noinline))
static void parse_target(const volatile uint8_t *buf, uint64_t len) {
    if (len < 6) {
        return;
    }

    uint64_t acc = 0;
    uint64_t n = len > 64 ? 64 : len;
    for (uint64_t i = 0; i < n; i++) {
        acc = (acc * 33) ^ buf[i];
    }
    g_sink = acc;

    /* Bug 1: magic header "UBNT" + 0x7F -> OOB/invalid write crash (#PF at 0xDEADC0DE) */
    if (buf[0] == 'U' && buf[1] == 'B' && buf[2] == 'N' && buf[3] == 'T' && buf[4] == 0x7F) {
        volatile uint64_t *bad = (volatile uint64_t *)0x00000000DEADC0DEULL;
        *bad = acc;
    }

    /* Bug 2: '!' + 0x00 -> divide-by-zero (#DE) */
    if (buf[0] == '!' && buf[1] == 0x00) {
        volatile uint64_t zero = 0;
        g_sink = acc / zero;
    }
}

int main(void) {
    /* Pre-fault and lock all code, data, stack, and heap pages into RAM. */
    (void)mlockall(MCL_CURRENT | MCL_FUTURE);
    memset((void *)g_input, 0, sizeof(g_input));

    /* Touch g_sink and stack pages before capture. */
    g_sink = 1;

    printf("TARGET_READY INPUT_GVA=0x%lx INPUT_LEN_GVA=0x%lx\n",
           (unsigned long)(uintptr_t)g_input,
           (unsigned long)(uintptr_t)&g_input_len);
    fflush(stdout);

    /* Wait cleanly in Ring 3 until Architecture B fuzzer injects input + non-zero length. */
    while (g_input_len == 0) {
        __asm__ volatile("pause" ::: "memory");
    }

    parse_target(g_input, g_input_len);

    /* Signal clean fuzz iteration completion back to Architecture B bare-metal OS. */
    uint64_t rax = HC_FUZZ_DONE;
    __asm__ volatile("vmmcall" : "+a"(rax) : : "memory");
    return 0;
}
