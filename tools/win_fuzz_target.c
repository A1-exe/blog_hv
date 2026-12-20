/*
 * tools/win_fuzz_target.c
 *
 * Windows 11 userland parser harness for Architecture B static snapshot capture.
 * It mirrors tools/ubuntu_fuzz_target.c.
 *
 * `cargo run --bin qemu-capture -- --target windows-user` builds it, runs it in
 * the golden image, and captures it. To build it by hand:
 *   x86_64-w64-mingw32-gcc -O2 -Wall -Wextra -g -o win_fuzz_target.exe win_fuzz_target.c
 *
 * 1. Touches its data and stack pages, and locks the data pages in RAM.
 * 2. Prints `WINTARGET_READY INPUT_GVA=... INPUT_LEN_GVA=...` and waits in Ring 3
 *    until `g_input_len` is nonzero.
 * 3. Under blog_hv's bare-metal fuzzer, each run parses one mutated input and
 *    reports completion through `VMMCALL(FUZZ_DONE)`.
 *
 * `win_fuzz_target.exe --replay <file>` parses one saved input instead, without any
 * hypercall, so you can debug a crash in a normal guest. It prints the exception that
 * ends the program.
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>

#include "bloghv_coverage.h"

#define HC_FUZZ_DONE 0x424C4F4748560007ULL

__attribute__((aligned(4096)))
static volatile uint8_t g_input[4096];

__attribute__((aligned(64)))
static volatile uint64_t g_input_len = 0;

static volatile uint64_t g_sink = 0;

/* Read 8 bytes inside a `__try` block. Returns 0 if the read raised an exception. GCC has
 * no such statement, so this spells out the tables that it stands for. */
int try_read(const volatile void *from, uint64_t *to);
__asm__(
    ".text\n"
    ".globl try_read\n"
    ".def try_read; .scl 2; .type 32; .endef\n"
    ".seh_proc try_read\n"
    "try_read:\n"
    "  subq $40, %rsp\n"
    "  .seh_stackalloc 40\n"
    "  .seh_endprologue\n"
    ".Ltry_begin:\n"
    "  movq (%rcx), %rax\n"
    "  movq %rax, (%rdx)\n"
    "  movl $1, %eax\n"
    ".Ltry_end:\n"
    "  jmp .Ltry_done\n"
    ".Ltry_except:\n"
    "  xorl %eax, %eax\n"
    ".Ltry_done:\n"
    "  addq $40, %rsp\n"
    "  ret\n"
    "  .seh_handler __C_specific_handler, @except\n"
    "  .seh_handlerdata\n"
    "  .long 1\n"
    "  .rva .Ltry_begin, .Ltry_end\n"
    "  .long 1\n" /* EXCEPTION_EXECUTE_HANDLER, instead of a filter function */
    "  .rva .Ltry_except\n"
    "  .text\n"
    ".seh_endproc\n");

/* Pages that the program has not used yet, so Windows handles the first access to each. */
static volatile uint8_t *g_fresh;

static LONG CALLBACK skip_breakpoint(EXCEPTION_POINTERS *info) {
    if (info->ExceptionRecord->ExceptionCode != EXCEPTION_BREAKPOINT) {
        return EXCEPTION_CONTINUE_SEARCH;
    }
    /* Windows reports the address of the instruction itself. */
    info->ContextRecord->Rip++;
    g_sink++;
    return EXCEPTION_CONTINUE_EXECUTION;
}

/* Cause an exception that Windows or the program handles. A wrong result ends the program. */
__attribute__((noinline))
static void handled_exception(uint8_t which) {
    int good = 1;
    uint64_t value = 0;
    switch (which) {
    case 'A': /* first use of a page */
        g_fresh[8] = 1;
        good = g_fresh[8] == 1 && g_fresh[9] == 0;
        break;
    case 'B': /* __try around a bad pointer */
        good = !try_read((void *)(uintptr_t)0x10, &value) && try_read((void *)&g_sink, &value);
        break;
    case 'C': /* a system call that fails on a bad pointer */
        good = !ReadProcessMemory(GetCurrentProcess(), (void *)(uintptr_t)0x10, &value, 8, NULL);
        break;
    case 'D': { /* a breakpoint with a handler */
        void *handler = AddVectoredExceptionHandler(1, skip_breakpoint);
        g_sink = 0;
        __asm__ volatile("int3; int3" ::: "memory");
        good = g_sink == 2;
        RemoveVectoredExceptionHandler(handler);
        break;
    }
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

/* End the program the way that Windows' own checks do. No exception handler runs. */
__attribute__((noinline))
static void fast_fail(unsigned code) {
    __asm__ volatile("int $0x29" : : "c"(code) : "memory");
    __builtin_unreachable();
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
        acc = (acc * 33) ^ buf[i];
    }
    g_sink = acc;

    /* Bug 1: magic header "WINU" + 0x7F -> invalid write (#PF at 0xDEADC0DE) */
    if (buf[0] == 'W' && buf[1] == 'I' && buf[2] == 'N' && buf[3] == 'U' && buf[4] == 0x7F) {
        planted_write(acc);
    }

    /* Bug 2: '!' + 0x00 -> divide-by-zero (#DE) */
    if (buf[0] == '!' && buf[1] == 0x00) {
        volatile uint64_t zero = 0;
        g_sink = acc / zero;
    }

    /* Test case 1: "OKAYA" to "OKAYD" -> exceptions that Windows or the program handles */
    if (buf[0] == 'O' && buf[1] == 'K' && buf[2] == 'A' && buf[3] == 'Y') {
        handled_exception(buf[4]);
    }

    /* Test case 2: failures without a CPU exception. "FAILA" -> __fastfail,
     * "FAILB" -> an exception that the program raises itself, "FAILC" -> abort() */
    if (buf[0] == 'F' && buf[1] == 'A' && buf[2] == 'I' && buf[3] == 'L') {
        if (buf[4] == 'A') {
            fast_fail(7); /* FAST_FAIL_FATAL_APP_EXIT */
        }
        if (buf[4] == 'B') {
            RaiseException(0xE0424C47, EXCEPTION_NONCONTINUABLE, 0, NULL);
        }
        if (buf[4] == 'C') {
            abort();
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

/* Print what the fuzzer would report, then let Windows handle the crash. */
static LONG WINAPI report_crash(EXCEPTION_POINTERS *info) {
    const EXCEPTION_RECORD *e = info->ExceptionRecord;
    int has_address = e->ExceptionCode == EXCEPTION_ACCESS_VIOLATION && e->NumberParameters >= 2;
    printf("REPLAY_CRASH code=0x%08lx RIP=0x%llx address=0x%llx\n", e->ExceptionCode,
           (unsigned long long)info->ContextRecord->Rip,
           has_address ? (unsigned long long)e->ExceptionInformation[1] : 0ULL);
    fflush(stdout);
    return EXCEPTION_CONTINUE_SEARCH;
}

/* Load `path` into the input buffer, as the fuzzer does, and parse it once. */
static int replay(const char *path) {
    FILE *file = fopen(path, "rb");
    if (!file) {
        printf("REPLAY_ERROR cannot open %s\n", path);
        return 2;
    }
    uint64_t len = fread((void *)g_input, 1, sizeof(g_input), file);
    int too_long = fgetc(file) != EOF;
    fclose(file);
    if (len == 0 || too_long) {
        printf("REPLAY_ERROR the input must hold 1 to %u bytes\n", (unsigned)sizeof(g_input));
        return 2;
    }
    g_fresh = VirtualAlloc(NULL, 4 * 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    /* No dialog: it would hide the result until someone closes it. */
    SetErrorMode(SEM_NOGPFAULTERRORBOX);
    SetUnhandledExceptionFilter(report_crash);
    printf("REPLAY_START len=%llu INPUT_GVA=0x%llx PARSE_RIP=0x%llx\n", (unsigned long long)len,
           (unsigned long long)(uintptr_t)g_input, (unsigned long long)(uintptr_t)parse_target);
    fflush(stdout);
    g_input_len = len;
    run_input();
    printf("REPLAY_DONE: the parser returned\n");
    return 0;
}

/* Print the address of a function that runs only when a program fails. The read brings
 * its code into RAM, and the lock keeps it there for the capture. */
static void announce_fatal(const char *kind, const char *module, const char *function) {
    HMODULE library = GetModuleHandleA(module);
    const volatile uint8_t *code =
        library ? (const volatile uint8_t *)(uintptr_t)GetProcAddress(library, function) : NULL;
    if (code) {
        g_sink = *code;
        VirtualLock((void *)code, 64);
        printf("TARGET_FATAL %s=0x%llx\n", kind, (unsigned long long)(uintptr_t)code);
    }
}

/* Read every page of the program and its libraries. Windows brings a page into RAM when a
 * program first needs it, and no disk exists in a snapshot. The code that handles a fatal
 * exception is such a case. */
static void load_all_pages(void) {
    MEMORY_BASIC_INFORMATION region;
    uint8_t *at = NULL;

    SetProcessWorkingSetSize(GetCurrentProcess(), 64 << 20, 256 << 20);
    while (VirtualQuery(at, &region, sizeof(region)) == sizeof(region)) {
        DWORD access = region.Protect & 0xFF;
        at = (uint8_t *)region.BaseAddress;
        if (region.State == MEM_COMMIT && access != PAGE_NOACCESS && access != PAGE_EXECUTE &&
            !(region.Protect & PAGE_GUARD)) {
            for (size_t i = 0; i < region.RegionSize; i += 4096) {
                g_sink = ((const volatile uint8_t *)at)[i];
            }
        }
        at += region.RegionSize;
    }
}

/* No serial port exists in a snapshot, and writing to one would end the run as a gap.
 * Discard what the parser and the C library print. */
static void discard_output(void) {
    HANDLE null = CreateFileA("NUL", GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                              OPEN_EXISTING, 0, NULL);
    freopen("NUL", "w", stdout);
    freopen("NUL", "w", stderr);
    SetStdHandle(STD_OUTPUT_HANDLE, null);
    SetStdHandle(STD_ERROR_HANDLE, null);
}

BLOGHV_NO_COVERAGE
int main(int argc, char **argv) {
    if (argc == 3 && strcmp(argv[1], "--replay") == 0) {
        return replay(argv[2]);
    }
    if (argc != 1) {
        printf("Usage: %s [--replay <file>]\n", argv[0]);
        return 2;
    }

    /* The snapshot must catch this thread, not another one. */
    SetPriorityClass(GetCurrentProcess(), HIGH_PRIORITY_CLASS);
    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_TIME_CRITICAL);

    memset((void *)g_input, 0, sizeof(g_input));
    g_sink = 1;
    VirtualLock((void *)g_input, sizeof(g_input));
    VirtualLock((void *)&g_input_len, sizeof(g_input_len));
    VirtualLock((void *)&g_sink, sizeof(g_sink));

    load_all_pages();
    g_fresh = VirtualAlloc(NULL, 4 * 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);

    /* Run once on harmless input of each length, so the code and the heap are ready.
     * Allocators keep separate memory for each size, and to set it up takes long. */
    for (uint64_t len = 1; len <= sizeof(g_input); len++) {
        g_input_len = len;
        run_input();
    }
    g_input_len = 0;
    handled_exception('B');
    handled_exception('D');

    /* Reaching these counts as a crash. `qemu-capture` passes them on. */
    announce_fatal("unhandled", "kernelbase.dll", "UnhandledExceptionFilter");
    announce_fatal("abort", "kernelbase.dll", "RaiseFailFastException");
    announce_fatal("abort", "ucrtbase.dll", "abort");
    announce_fatal("abort", "msvcrt.dll", "abort");
    printf("TARGET_MODULE base=0x%llx \n",
           (unsigned long long)(uintptr_t)GetModuleHandleA(NULL));
    if (BLOGHV_COVERAGE_MAP) {
        printf("TARGET_COVERAGE 0x%llx:%d \n", BLOGHV_COVERAGE_MAP, BLOGHV_COVERAGE_SIZE);
    }
    printf("WINTARGET_READY INPUT_GVA=0x%llx INPUT_LEN_GVA=0x%llx \n",
           (unsigned long long)(uintptr_t)g_input,
           (unsigned long long)(uintptr_t)&g_input_len);
    fflush(stdout);
    discard_output();
    bloghv_coverage_reset();

    while (g_input_len == 0) {
        __asm__ volatile("pause" ::: "memory");
    }

    run_input();

    uint64_t rax = HC_FUZZ_DONE;
    __asm__ volatile("vmmcall" : "+a"(rax) : : "memory");
    return 0;
}
