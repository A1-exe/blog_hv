/*
 * tools/bloghv_sanitizer.h
 *
 * Turns a finding of AddressSanitizer (ASan) or UndefinedBehaviorSanitizer (UBSan) into
 * a crash that the fuzzer sees. Include it once in a user-mode harness. Without
 * `-fsanitize=...`, it defines only `BLOGHV_ASAN` and `BLOGHV_UBSAN` as 0.
 *
 * Both runtimes call a hook before they print their own report. The hook writes a short
 * report to `g_report` and calls `bloghv_sanitizer_stop`, where the fuzzer ends the run and
 * reads the text from guest memory. The text therefore needs no system call and no device.
 * In a replay, the hook prints nothing and returns, and the runtime prints its full
 * report.
 */

#ifndef BLOGHV_SANITIZER_H
#define BLOGHV_SANITIZER_H

#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#ifndef __has_feature
#define __has_feature(name) 0
#endif

#if defined(__SANITIZE_ADDRESS__) || __has_feature(address_sanitizer)
#define BLOGHV_ASAN 1
#else
#define BLOGHV_ASAN 0
#endif

/* GCC defines no macro for UBSan, so the build passes -DBLOGHV_UBSAN=1. */
#ifndef BLOGHV_UBSAN
#define BLOGHV_UBSAN 0
#endif

#if BLOGHV_ASAN || BLOGHV_UBSAN

#define BLOGHV_REPORT_SIZE 2048

__attribute__((aligned(4096)))
static char g_report[BLOGHV_REPORT_SIZE];

/* Set before the capture. A replay leaves it at 0. */
static volatile int g_stop_at_finding;

/* The fuzzer ends the run at this address and reads RCX, which holds the fourth argument
 * on Linux and the first one on Windows. `pc` is the code that failed, or 0. */
#ifdef __clang__
__attribute__((noinline, optnone, noreturn))
#else
__attribute__((noipa, noreturn))
#endif
static void bloghv_sanitizer_stop(uint64_t pc, uint64_t b, uint64_t c, uint64_t pc_again) {
    __asm__ volatile("" : : "r"(pc), "r"(b), "r"(c), "r"(pc_again) : "memory");
    abort();
}

#if BLOGHV_ASAN
#include <sanitizer/asan_interface.h>

const char *__asan_default_options(void);
__attribute__((no_sanitize_address, visibility("default")))
const char *__asan_default_options(void) {
    /* For a plain wild access, the OS names the original exception and ASan does not.
     * The short quarantine makes ASan reuse memory that the warm-up already touched. A
     * use after free still shows, because each run ends long before the memory returns. */
    return "quarantine_size_mb=1:thread_local_quarantine_size_kb=64:handle_segv=0:handle_sigbus=0:handle_sigfpe=0:handle_sigill=0:handle_abort=0:"
           "detect_leaks=0:abort_on_error=1";
}

void __asan_on_error(void);
__attribute__((no_sanitize_address, visibility("default")))
void __asan_on_error(void) {
    if (!g_stop_at_finding) {
        return;
    }
    void *address = __asan_get_report_address();
    uint64_t pc = (uint64_t)(uintptr_t)__asan_get_report_pc();
    const char *kind = __asan_get_report_description();
    size_t size = __asan_get_report_access_size();
    int len = snprintf(g_report, sizeof(g_report),
                       "AddressSanitizer: %s on address 0x%llx at pc 0x%llx\n", kind,
                       (unsigned long long)(uintptr_t)address, (unsigned long long)pc);
    if (size > 0) {
        len += snprintf(g_report + len, sizeof(g_report) - (size_t)len, "%s of size %llu\n",
                        __asan_get_report_access_type() ? "WRITE" : "READ",
                        (unsigned long long)size);
    }
    /* ASan holds a lock now that it needs to look up any other kind of address. */
    if (strncmp(kind, "heap-", 5) == 0) {
        char name[64];
        void *block = NULL;
        size_t block_size = 0;
        __asan_locate_address(address, name, sizeof(name), &block, &block_size);
        snprintf(g_report + len, sizeof(g_report) - (size_t)len,
                 "The heap block is at [0x%llx,0x%llx), %llu bytes\n",
                 (unsigned long long)(uintptr_t)block,
                 (unsigned long long)((uintptr_t)block + block_size),
                 (unsigned long long)block_size);
    }
    bloghv_sanitizer_stop(pc, 0, 0, pc);
}
#endif

#if BLOGHV_UBSAN
const char *__ubsan_default_options(void);
__attribute__((visibility("default")))
const char *__ubsan_default_options(void) {
    return "print_stacktrace=1:abort_on_error=1";
}

void __ubsan_get_current_report_data(const char **kind, const char **message, const char **file,
                                     unsigned *line, unsigned *column, char **address);

void __ubsan_on_report(void);
__attribute__((visibility("default")))
void __ubsan_on_report(void) {
    if (!g_stop_at_finding) {
        return;
    }
    const char *kind, *message, *file;
    unsigned line, column;
    char *address;
    __ubsan_get_current_report_data(&kind, &message, &file, &line, &column, &address);
    snprintf(g_report, sizeof(g_report),
             "UndefinedBehaviorSanitizer: %s\n"
             "%s:%u:%u: %s\n",
             kind, file, line, column, message);
    bloghv_sanitizer_stop(0, 0, 0, 0);
}
#endif

/* Tell `qemu-capture` where the report and the stop address are. */
static inline void bloghv_announce_sanitizer(void) {
    /* ASan prints a line before it calls the hook. No terminal exists in a snapshot. */
    int null = open("/dev/null", O_WRONLY);
    if (null < 0 || dup2(null, STDERR_FILENO) < 0) {
        perror("/dev/null");
        exit(1);
    }
    g_stop_at_finding = 1;
    printf("TARGET_FATAL sanitizer=0x%llx\n",
           (unsigned long long)(uintptr_t)bloghv_sanitizer_stop);
    printf("TARGET_REPORT 0x%llx:%u\n", (unsigned long long)(uintptr_t)g_report,
           (unsigned)sizeof(g_report));
}

#else

static inline void bloghv_announce_sanitizer(void) {}

#endif

#endif /* BLOGHV_SANITIZER_H */
