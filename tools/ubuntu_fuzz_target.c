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
 *
 * `ubuntu_fuzz_target --replay <file>` parses one saved input instead, without any
 * hypercall, so you can debug a crash in a normal guest. It prints the exception or
 * signal that ends the program.
 */

#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <ucontext.h>
#include <unistd.h>

#include "bloghv_coverage.h"
#include "bloghv_sanitizer.h"

#define HC_FUZZ_DONE 0x424C4F4748560007ULL

__attribute__((aligned(4096)))
static volatile uint8_t g_input[4096];

__attribute__((aligned(64)))
static volatile uint64_t g_input_len = 0;

static volatile uint64_t g_sink = 0;

/* Pages that the program has not used yet, so the OS handles the first access to each. */
static volatile uint8_t *g_fresh;
static volatile sig_atomic_t g_traps;

static void on_trap(int signal) {
    (void)signal;
    g_traps++;
}

/* Reserve fresh pages. `main` locked all memory, which would bring them into RAM. ASan
 * replaces `munlock` with a function that does nothing. */
static void reserve_fresh_pages(void) {
    void *pages = mmap(NULL, 4 * 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (pages == MAP_FAILED || syscall(SYS_munlock, pages, 4 * 4096) || madvise(pages, 4 * 4096, MADV_DONTNEED)) {
        perror("fresh pages");
        exit(1);
    }
    g_fresh = pages;
}

/* Cause an exception that Linux handles. A wrong result ends the program. */
__attribute__((noinline))
static void handled_exception(uint8_t which) {
    int good = 1;
    switch (which) {
    case 'A': /* first use of a page */
        g_fresh[8] = 1;
        good = g_fresh[8] == 1 && g_fresh[9] == 0;
        break;
    case 'B': /* copy-on-write: the read maps the shared zero page, and the write copies it */
        good = g_fresh[4096] == 0;
        g_fresh[4096] = 2;
        good = good && g_fresh[4096] == 2;
        break;
    case 'C': /* the kernel itself faults on a bad pointer and returns an error */
        good = syscall(SYS_rt_sigprocmask, SIG_BLOCK, (void *)0x10, NULL, 8) == -1 && errno == EFAULT;
        break;
    case 'D': /* a breakpoint with a handler, which returns behind the instruction */
        signal(SIGTRAP, on_trap);
        g_traps = 0;
        __asm__ volatile("int3; int3" ::: "memory");
        good = g_traps == 2;
        signal(SIGTRAP, SIG_DFL);
        break;
    }
    if (!good) {
        abort();
    }
}

/* Write to a fixed bad address. A sanitizer would stop before the write and name an address
 * of its own, so this function has none. */
__attribute__((noinline, no_sanitize("address"), no_sanitize("undefined")))
static void planted_write(uint64_t value) {
    *(volatile uint64_t *)(uintptr_t)0xDEADC0DE = value;
}

/* The bug of test case 4. The fuzzer tells crashes apart by their address, so it needs a
 * function of its own. */
__attribute__((noinline, no_sanitize("address"), no_sanitize("undefined")))
static void hidden_write(uint64_t value) {
    *(volatile uint64_t *)(uintptr_t)0xFEEDF00D = value;
}

/* Number of bytes that `count` records of 16 bytes take. */
__attribute__((noinline))
static int32_t records_size(int32_t count) {
    return count * 16;
}

/* Two callers share this function, so the test shows whether the fuzzer tells them apart. */
__attribute__((noinline, noreturn))
static void give_up(void) {
    abort();
}

/* ==================== REPLACE THIS FUNCTION WITH YOUR PARSER ====================
 * The fuzzer calls it once per run. `buf` holds the input, in a heap block of exactly `len`
 * bytes, and the function may keep state or leak memory, because a reset follows each run.
 * The guide, docs/VMWARE_AND_TESTING_GUIDE.md, shows how to link a library. */
__attribute__((noinline))
static void parse_target(const volatile uint8_t *buf, uint64_t len) {
    if (len < 6) {
        return;
    }

    uint64_t acc = 0;
    uint64_t n = len > 64 ? 64 : len;
    for (uint64_t i = 0; i < n; i++) {
        /* The mask keeps the product in range, for Clang's check of unsigned numbers. */
        acc = ((acc & (UINT64_MAX >> 6)) * 33) ^ buf[i];
    }
    g_sink = acc;

    /* Bug 1: magic header "UBNT" + 0x7F -> OOB/invalid write crash (#PF at 0xDEADC0DE) */
    if (buf[0] == 'U' && buf[1] == 'B' && buf[2] == 'N' && buf[3] == 'T' && buf[4] == 0x7F) {
        planted_write(acc);
    }

    /* Bug 2: '!' + 0x00 -> divide-by-zero (#DE) */
    if (buf[0] == '!' && buf[1] == 0x00) {
        volatile uint64_t zero = 0;
        g_sink = acc / zero;
    }

    /* Test case 1: "OKAYA" to "OKAYD" -> exceptions that Linux handles */
    if (buf[0] == 'O' && buf[1] == 'K' && buf[2] == 'A' && buf[3] == 'Y') {
        handled_exception(buf[4]);
    }

    /* Test case 2: "FAILA" and "FAILB" -> abort() from two places, without an exception */
    if (buf[0] == 'F' && buf[1] == 'A' && buf[2] == 'I' && buf[3] == 'L') {
        if (buf[4] == 'A') {
            give_up();
        }
        if (buf[4] == 'B') {
            g_sink = acc + 1;
            give_up();
        }
    }

    /* Test case 3: "HEAP" -> read one byte behind the input. Only a sanitizer sees it. */
    if (buf[0] == 'H' && buf[1] == 'E' && buf[2] == 'A' && buf[3] == 'P') {
        g_sink = buf[len];
    }

    /* Test case 5: "OVFL" and a record count -> the size of the records can overflow */
    if (buf[0] == 'O' && buf[1] == 'V' && buf[2] == 'F' && buf[3] == 'L' && len >= 8) {
        int32_t count;
        memcpy(&count, (const void *)(buf + 4), sizeof(count));
        g_sink = (uint64_t)records_size(count);
    }

    /* Test case 4: a bug behind a magic value and two more checks. Random changes would need
     * years to pass them at once. With coverage feedback, each step counts as progress. */
    if (len >= 16) {
        uint32_t magic;
        uint16_t version;
        memcpy(&magic, (const void *)(buf + 8), sizeof(magic));
        memcpy(&version, (const void *)(buf + 14), sizeof(version));
        if (magic == 0x31474D49 && buf[12] == 0xC3 && version == 0x1234) {
            hidden_write(acc);
        }
    }
}

/* Parse a copy of the input in a heap block of its exact size, so that a sanitizer sees
 * every access past its end. */
__attribute__((noinline))
static void run_input(void) {
    uint64_t len = g_input_len < sizeof(g_input) ? g_input_len : sizeof(g_input);
    uint8_t *block = malloc(len);
    if (!block) {
        return;
    }
    memcpy(block, (const void *)g_input, len);
    parse_target(block, len);
    free(block);
}

/* Print what the fuzzer would report, then let Linux end the program. */
static void report_crash(int signal, siginfo_t *info, void *context) {
    const greg_t *r = ((const ucontext_t *)context)->uc_mcontext.gregs;
    char text[160];
    int len;
    if (info->si_code > 0) {
        /* The kernel sent this signal, so a CPU exception caused it. */
        len = snprintf(text, sizeof(text),
                       "REPLAY_CRASH signal=%d vec=%lld RIP=0x%llx CR2=0x%llx ERR=0x%llx\n", signal,
                       r[REG_TRAPNO], r[REG_RIP], r[REG_CR2], r[REG_ERR]);
    } else {
        len = snprintf(text, sizeof(text), "REPLAY_CRASH signal=%d\n", signal);
    }
    (void)!write(STDOUT_FILENO, text, (size_t)len);
    /* SA_RESETHAND restored the default action. Most faults would repeat by themselves,
     * but a breakpoint or abort() would not. */
    raise(signal);
}

static void catch_crashes(void) {
    static const int signals[] = {SIGSEGV, SIGBUS, SIGFPE, SIGILL, SIGTRAP, SIGABRT, SIGSYS};
    /* A stack overflow leaves no room for the handler on the normal stack. */
    static char stack[65536];
    stack_t alternate = {.ss_sp = stack, .ss_size = sizeof(stack)};
    struct sigaction action = {
        .sa_sigaction = report_crash,
        .sa_flags = (int)(SA_SIGINFO | SA_RESETHAND | SA_ONSTACK),
    };
    sigaltstack(&alternate, NULL);
    for (size_t i = 0; i < sizeof(signals) / sizeof(signals[0]); i++) {
        sigaction(signals[i], &action, NULL);
    }
}

/* Load `path` into the input buffer, as the fuzzer does, and parse it once. */
static int replay(const char *path) {
    FILE *file = fopen(path, "rb");
    if (!file) {
        perror(path);
        return 2;
    }
    uint64_t len = fread((void *)g_input, 1, sizeof(g_input), file);
    int too_long = fgetc(file) != EOF;
    fclose(file);
    if (len == 0 || too_long) {
        fprintf(stderr, "%s must hold 1 to %zu bytes\n", path, sizeof(g_input));
        return 2;
    }
    printf("REPLAY_START len=%lu INPUT_GVA=0x%lx PARSE_RIP=0x%lx\n", (unsigned long)len,
           (unsigned long)(uintptr_t)g_input, (unsigned long)(uintptr_t)parse_target);
    fflush(stdout);
    reserve_fresh_pages();
    catch_crashes();
    g_input_len = len;
    run_input();
    printf("REPLAY_DONE: the parser returned\n");
    return 0;
}

/* Keep all memory in RAM, because no disk exists in a snapshot. */
static void lock_memory(void) {
#if BLOGHV_ASAN
    /* ASan replaces `mlockall` with a function that does nothing, because its shadow spans
     * terabytes. MCL_ONFAULT locks each page when the program first uses it. */
    long failed = syscall(SYS_mlockall, MCL_CURRENT | MCL_FUTURE | MCL_ONFAULT);
#else
    long failed = mlockall(MCL_CURRENT | MCL_FUTURE);
#endif
    char line[128];
    FILE *status = fopen("/proc/self/status", "r");
    if (failed || !status) {
        perror("cannot lock memory");
        exit(1);
    }
    while (fgets(line, sizeof(line), status)) {
        if (strncmp(line, "VmLck:", 6) == 0) {
            printf("TARGET_LOCKED %s", line);
        }
    }
    fclose(status);
}

#if BLOGHV_ASAN
/* Address of the byte with which ASan describes the 8 bytes at `address`. */
static uintptr_t shadow_of(uintptr_t address) {
    size_t scale, offset;
    __asan_get_shadow_mapping(&scale, &offset);
    return (address >> scale) + offset;
}

/* Bring a range of memory into RAM, ready for writing if `write` is set. */
static void populate(uintptr_t start, uintptr_t end, int write) {
    start &= ~(uintptr_t)4095;
    end = (end + 4095) & ~(uintptr_t)4095;
    madvise((void *)start, end - start, write ? MADV_POPULATE_WRITE : MADV_POPULATE_READ);
}

/* MCL_ONFAULT leaves out what the program has not used yet, such as the code that reports a
 * finding. Each such page would cost a page fault in every run. */
static void populate_all(void) {
    /* The list of mappings must not change while this reads it. */
    static char maps[1 << 20];
    size_t len = 0;
    ssize_t n;
    int file = open("/proc/self/maps", O_RDONLY);
    while ((n = read(file, maps + len, sizeof(maps) - 1 - len)) > 0) {
        len += (size_t)n;
    }
    close(file);
    for (char *line = strtok(maps, "\n"); line; line = strtok(NULL, "\n")) {
        uintptr_t start, end;
        char access[5];
        /* The larger mappings are address space that ASan reserves. */
        if (sscanf(line, "%lx-%lx %4s", &start, &end, access) == 3 && access[0] == 'r' &&
            end - start <= (64UL << 20) && !strstr(line, "[v")) {
            populate(start, end, access[1] == 'w');
            populate(shadow_of(start), shadow_of(end), 1);
        }
    }
}
#endif

/* The C library calls this if it finds a damaged heap or stack, and prints a message before
 * it aborts. Only a static program can name the function. */
extern void __libc_message_impl(const char *format, ...) __attribute__((weak));

/* No terminal exists in a snapshot, and writing to one would end the run as a gap. Discard
 * what the parser and the C library print. */
static void discard_output(void) {
    int null = open("/dev/null", O_WRONLY);
    if (null < 0 || dup2(null, STDOUT_FILENO) < 0 || dup2(null, STDERR_FILENO) < 0) {
        perror("/dev/null");
        exit(1);
    }
    close(null);
}

/* First byte of this program in memory. The linker defines it. */
extern const char __executable_start[];

BLOGHV_NO_COVERAGE
int main(int argc, char **argv) {
    if (argc == 3 && strcmp(argv[1], "--replay") == 0) {
        return replay(argv[2]);
    }
    if (argc != 1) {
        fprintf(stderr, "Usage: %s [--replay <file>]\n", argv[0]);
        return 2;
    }

    lock_memory();
    memset((void *)g_input, 0, sizeof(g_input));
    /* Run once on harmless input of each length, so the code and the heap are ready.
     * Allocators keep separate memory for each size, and to set it up takes long. */
    for (uint64_t len = 1; len <= sizeof(g_input); len++) {
        g_input_len = len;
        run_input();
    }
    g_input_len = 0;
#if BLOGHV_ASAN
    populate_all();
#endif

    reserve_fresh_pages();

    /* Touch g_sink and stack pages before capture. */
    g_sink = 1;

    /* Reaching these counts as a crash. `qemu-capture` passes them on. */
    printf("TARGET_FATAL abort=0x%lx\n", (unsigned long)(uintptr_t)abort);
    printf("TARGET_FATAL abort=0x%lx\n", (unsigned long)(uintptr_t)__assert_fail);
    if (__libc_message_impl) {
        printf("TARGET_FATAL abort=0x%lx\n", (unsigned long)(uintptr_t)__libc_message_impl);
    }
    printf("TARGET_MODULE base=0x%lx\n", (unsigned long)(uintptr_t)__executable_start);
    bloghv_announce_sanitizer();
    if (BLOGHV_COVERAGE_MAP) {
        printf("TARGET_COVERAGE 0x%llx:%d\n", BLOGHV_COVERAGE_MAP, BLOGHV_COVERAGE_SIZE);
    }
    printf("TARGET_READY INPUT_GVA=0x%lx INPUT_LEN_GVA=0x%lx\n",
           (unsigned long)(uintptr_t)g_input,
           (unsigned long)(uintptr_t)&g_input_len);
    fflush(stdout);
    discard_output();
    bloghv_coverage_reset();

    /* Wait cleanly in Ring 3 until Architecture B fuzzer injects input + non-zero length. */
    while (g_input_len == 0) {
        __asm__ volatile("pause" ::: "memory");
    }

    run_input();

    /* Signal clean fuzz iteration completion back to Architecture B bare-metal OS. */
    uint64_t rax = HC_FUZZ_DONE;
    __asm__ volatile("vmmcall" : "+a"(rax) : : "memory");
    return 0;
}
