/*
 * tools/win_kernel_fuzz_target/bloghv_wkfuzz.c
 *
 * Windows 11 x64 WDM kernel-mode driver (Ring 0) demonstrating two blog_hv workflows:
 *
 *   1. Architecture B Static-Snapshot Capture (IOCTL_BLOGHV_GET_INFO + IOCTL_BLOGHV_ARM_FUZZ):
 *      Exposes Ring-0 non-paged kernel virtual addresses for `g_kinput` and
 *      `g_kinput_len`, raises IRQL to HIGH_LEVEL + disables interrupts so the
 *      Windows scheduler cannot preempt this core, and pauses in Ring 0 (CPL=0)
 *      for `capture-snapshot --from-qemu --working-set-only`. Under `blog_hv`'s
 *      bare-metal fuzzer, each core injects mutated bytes, runs `BlogHvWinKParse`,
 *      triggers Ring-0 crashes (#PF, #BP, #DE), and exits via `VMMCALL(FUZZ_DONE)`.
 *
 *   2. Live Pass-Through Ring-0 Snapshot Probe (IOCTL_BLOGHV_LIVE_PROBE):
 *      Runs directly inside a booted Windows 11 guest under `uefi-loader`,
 *      allocating 4 non-paged kernel pages and verifying 15x NPT Copy-on-Write
 *      rollbacks with zero scratch-frame leaks via `BLOGHV` `VMMCALL` hypercalls.
 *
 *   3. Replay (IOCTL_BLOGHV_REPLAY):
 *      Parses one saved input without any hypercall, so you can debug a crash in a
 *      normal guest. If Windows stops, the driver prints the bug check on COM1.
 *
 * Builds with both Microsoft WDK (`build_wdk.cmd`) and MinGW-w64 (`Makefile`).
 */

#include <ntddk.h>
#include "bloghv_wkfuzz_ioctl.h"
#define BLOGHV_NO_FLOAT
#include "bloghv_coverage.h"

#define HYPERCALL_MAGIC      0x424C4F4748560000ULL
#define HYPERCALL_PING_REPLY 0x424C4F4748564F4BULL

#define HC_PING              0x0001ULL
#define HC_SNAPSHOT_CAPTURE  0x0002ULL
#define HC_SNAPSHOT_RESTORE  0x0003ULL
#define HC_SNAPSHOT_STATS    0x0004ULL
#define HC_SNAPSHOT_RELEASE  0x0005ULL
#define HC_FUZZ_DONE         0x0007ULL

#define BLOGHV_POOL_TAG      'fKHB'

/*
 * Non-paged, page-aligned kernel-mode fuzz input buffer and length slot.
 * Standard driver .bss/.data sections stay non-paged in Windows kernel memory.
 */
#ifdef _MSC_VER
__declspec(align(4096)) static volatile unsigned char g_kinput[BLOGHV_INPUT_MAX];
__declspec(align(64))   static volatile unsigned long long g_kinput_len = 0;
__declspec(align(64))   static volatile unsigned long long g_ksink = 0;
#define BLOGHV_NOINLINE __declspec(noinline)
#else
static volatile unsigned char g_kinput[BLOGHV_INPUT_MAX] __attribute__((aligned(4096)));
static volatile unsigned long long g_kinput_len __attribute__((aligned(64))) = 0;
static volatile unsigned long long g_ksink __attribute__((aligned(64))) = 0;
#define BLOGHV_NOINLINE __attribute__((noinline))
#endif

#ifdef _MSC_VER
/* Provided by vmmcall_msvc.asm for MSVC x64 builds. */
extern unsigned long long BlogHvVmmcallPing(
    unsigned long long *FlagsOut,
    unsigned long long *CpuidOut,
    unsigned long long *EferOut);
extern unsigned long long BlogHvVmmcallSimple(unsigned long long Op);
extern void BlogHvVmmcallStats(
    unsigned long long *Resets,
    unsigned long long *CowFaults,
    unsigned long long *DirtyCount,
    unsigned long long *ScratchFree,
    unsigned long long *IoBailouts,
    unsigned long long *PeakDirty);
#else
static inline unsigned long long BlogHvVmmcallPing(
    unsigned long long *FlagsOut,
    unsigned long long *CpuidOut,
    unsigned long long *EferOut)
{
    unsigned long long rax = HYPERCALL_MAGIC | HC_PING;
    unsigned long long rbx = 0, rcx = 0, rdx = 0;
    __asm__ volatile(
        "vmmcall"
        : "+a"(rax), "=b"(rbx), "=c"(rcx), "=d"(rdx)
        :
        : "memory");
    if (FlagsOut) *FlagsOut = rbx;
    if (CpuidOut) *CpuidOut = rcx;
    if (EferOut)  *EferOut  = rdx;
    return rax;
}

static inline unsigned long long BlogHvVmmcallSimple(unsigned long long Op)
{
    unsigned long long rax = HYPERCALL_MAGIC | Op;
    __asm__ volatile("vmmcall" : "+a"(rax) : : "memory");
    return rax;
}

static inline void BlogHvVmmcallStats(
    unsigned long long *Resets,
    unsigned long long *CowFaults,
    unsigned long long *DirtyCount,
    unsigned long long *ScratchFree,
    unsigned long long *IoBailouts,
    unsigned long long *PeakDirty)
{
    unsigned long long rax = HYPERCALL_MAGIC | HC_SNAPSHOT_STATS;
    unsigned long long rbx = 0, rcx = 0, rdx = 0, rsi = 0, rdi = 0;
    __asm__ volatile(
        "vmmcall"
        : "+a"(rax), "=b"(rbx), "=c"(rcx), "=d"(rdx), "=S"(rsi), "=D"(rdi)
        :
        : "memory");
    *Resets = rax;
    *CowFaults = rbx;
    *DirtyCount = rcx;
    *ScratchFree = rdx;
    *IoBailouts = rsi;
    *PeakDirty = rdi;
}
#endif

static inline void BlogHvCpuPause(void)
{
#ifdef _MSC_VER
    _mm_pause();
#else
    __asm__ volatile("pause" ::: "memory");
#endif
}

static inline void BlogHvDisableInterrupts(void)
{
#ifdef _MSC_VER
    _disable();
#else
    __asm__ volatile("cli" ::: "memory");
#endif
}

static inline void BlogHvEnableInterrupts(void)
{
#ifdef _MSC_VER
    _enable();
#else
    __asm__ volatile("sti" ::: "memory");
#endif
}

static inline void BlogHvDebugBreak(void)
{
#ifdef _MSC_VER
    __debugbreak();
#else
    __asm__ volatile("int3" ::: "memory");
#endif
}

#ifdef _MSC_VER
static int BlogHvTryRead(const volatile void *from, unsigned long long *to)
{
    __try {
        *to = *(const volatile unsigned long long *)from;
        return 1;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return 0;
    }
}
#else
/* Read 8 bytes inside a `__try` block. Returns 0 if the read raised an exception. GCC has
 * no such statement, so this spells out the tables that it stands for. */
int BlogHvTryRead(const volatile void *from, unsigned long long *to);
__asm__(
    ".text\n"
    ".globl BlogHvTryRead\n"
    ".def BlogHvTryRead; .scl 2; .type 32; .endef\n"
    ".seh_proc BlogHvTryRead\n"
    "BlogHvTryRead:\n"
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
#endif

/* A user-mode page that nothing has used yet, so Windows handles the first access. */
static volatile unsigned char *g_fresh;

/* Cause an exception that Windows handles. A wrong result stops Windows. */
static BLOGHV_NOINLINE void BlogHvHandledException(unsigned char Which)
{
    unsigned long long value = 0;
    int good = 1;

    if (Which == 'A') { /* __try around a bad user-mode pointer */
        good = !BlogHvTryRead((const void *)(ULONG_PTR)0x10, &value)
            && BlogHvTryRead((const void *)&g_ksink, &value);
    } else if (Which == 'B' && g_fresh) { /* first use of a page */
        g_fresh[8] = 1;
        good = g_fresh[8] == 1 && g_fresh[9] == 0;
    }
    if (!good) {
        KeBugCheckEx(0xB10C0002, Which, value, 0, 0);
    }
}

/* Give `BlogHvHandledException` a fresh page in the current process. */
static BLOGHV_NOINLINE void BlogHvReserveFreshPage(void)
{
    PVOID base = NULL;
    SIZE_T size = 4096;

    g_fresh = NULL;
    if (NT_SUCCESS(ZwAllocateVirtualMemory(ZwCurrentProcess(), &base, 0, &size,
                                           MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE))) {
        g_fresh = (volatile unsigned char *)base;
    }
}

/* Stop Windows the way that its own checks do. No exception handler runs. */
static BLOGHV_NOINLINE void BlogHvFastFail(unsigned Code)
{
#ifdef _MSC_VER
    __fastfail(Code);
#else
    __asm__ volatile("int $0x29" : : "c"(Code) : "memory");
    __builtin_unreachable();
#endif
}

/* Write to a fixed bad address. UBSan would stop before the write, so it skips this. */
#ifndef _MSC_VER
__attribute__((no_sanitize("undefined")))
#endif
static BLOGHV_NOINLINE void BlogHvPlantedWrite(unsigned long long Value)
{
    *(volatile unsigned long long *)(ULONG_PTR)0xDEADC0DE = Value;
}

/* The bug of test case 4. The fuzzer tells crashes apart by their address, so it needs a
 * function of its own. */
#ifndef _MSC_VER
__attribute__((no_sanitize("undefined")))
#endif
static BLOGHV_NOINLINE void BlogHvHiddenWrite(unsigned long long Value)
{
    *(volatile unsigned long long *)(ULONG_PTR)0xFEEDF00D = Value;
}

/* Number of bytes that `Count` records of 16 bytes take. */
static BLOGHV_NOINLINE int BlogHvRecordsSize(int Count)
{
    return Count * 16;
}

/*
 * ==================== REPLACE THIS FUNCTION WITH YOUR PARSER ====================
 * The fuzzer calls it once per run with the input. A reset follows each run, so nothing
 * has to be freed. The guide, docs/VMWARE_AND_TESTING_GUIDE.md, shows how to call a routine of another
 * driver.
 *
 * In a snapshot of a working set, it must not call Windows. A full snapshot has no such
 * limit.
 */
static BLOGHV_NOINLINE void BlogHvWinKParse(
    const volatile unsigned char *Buf,
    unsigned long long Len)
{
    unsigned long long acc = 0x517CC1B727220A95ULL;
    unsigned long long n = Len > 64 ? 64 : Len;
    unsigned long long i;

    if (Len < 6) {
        return;
    }

    for (i = 0; i < n; i++) {
        acc = (acc * 33ULL) ^ Buf[i];
    }

    /* Dirty non-paged driver .bss to exercise Ring-0 NPT Copy-on-Write. */
    g_ksink = acc;

    /* Bug 1: "WINK\x7f" -> Ring-0 invalid NULL+offset write (#PF, ERR=0x2, CR2=0xdeadc0de). */
    if (Buf[0] == 'W' && Buf[1] == 'I' && Buf[2] == 'N' && Buf[3] == 'K' && Buf[4] == 0x7F) {
        BlogHvPlantedWrite(acc);
    }

    /* Bug 2: "BRK!\x00" -> Ring-0 DbgBreakPoint / int3 (#BP, vec #3). */
    if (Buf[0] == 'B' && Buf[1] == 'R' && Buf[2] == 'K' && Buf[3] == '!' && Buf[4] == 0x00) {
        BlogHvDebugBreak();
    }

    /* Bug 3: "!\x00" -> Ring-0 divide-by-zero (#DE, vec #0). */
    if (Buf[0] == '!' && Buf[1] == 0x00) {
        volatile unsigned long long zero = 0;
        g_ksink = acc / zero;
    }

    /* Test case 1: "OKAYA" and "OKAYB" -> page faults that Windows handles. */
    if (Buf[0] == 'O' && Buf[1] == 'K' && Buf[2] == 'A' && Buf[3] == 'Y') {
        BlogHvHandledException(Buf[4]);
    }

    /* Test case 2: failures without a CPU exception. "FAILA" -> KeBugCheckEx,
     * "FAILB" -> __fastfail. */
    if (Buf[0] == 'F' && Buf[1] == 'A' && Buf[2] == 'I' && Buf[3] == 'L') {
        if (Buf[4] == 'A') {
            KeBugCheckEx(0xB10C0001, 1, 2, 3, 4);
        }
        if (Buf[4] == 'B') {
            BlogHvFastFail(7); /* FAST_FAIL_FATAL_APP_EXIT */
        }
    }

    /* Test case 3: "HEAP" -> read one byte behind the input. Only special pool sees it, and
     * only if the input's length is a multiple of 16. */
    if (Buf[0] == 'H' && Buf[1] == 'E' && Buf[2] == 'A' && Buf[3] == 'P') {
        g_ksink = Buf[Len];
    }

    /* Test case 5: "OVFL" and a record count -> the size of the records can overflow */
    if (Buf[0] == 'O' && Buf[1] == 'V' && Buf[2] == 'F' && Buf[3] == 'L' && Len >= 8) {
        unsigned count = Buf[4] | Buf[5] << 8 | Buf[6] << 16 | (unsigned)Buf[7] << 24;
        g_ksink = (unsigned long long)BlogHvRecordsSize((int)count);
    }

    /* Test case 4: a bug behind a magic value and two more checks. Random changes would need
     * years to pass them at once. With coverage feedback, each step counts as progress. */
    if (Len >= 16) {
        unsigned magic = Buf[8] | Buf[9] << 8 | Buf[10] << 16 | (unsigned)Buf[11] << 24;
        unsigned version = Buf[14] | Buf[15] << 8;
        if (magic == 0x31474D49 && Buf[12] == 0xC3 && version == 0x1234) {
            BlogHvHiddenWrite(acc);
        }
    }
}

/*
 * Parse a copy of the input in a pool block of its exact size, so that special pool sees
 * an access past its end.
 */
static BLOGHV_NOINLINE void BlogHvRunInput(void)
{
    SIZE_T len = g_kinput_len < sizeof(g_kinput) ? (SIZE_T)g_kinput_len : sizeof(g_kinput);
    SIZE_T i;
    unsigned char *block;

#ifdef POOL_FLAG_NON_PAGED
    block = (unsigned char *)ExAllocatePool2(POOL_FLAG_NON_PAGED, len, BLOGHV_POOL_TAG);
#else
    block = (unsigned char *)ExAllocatePoolWithTag(NonPagedPoolNx, len, BLOGHV_POOL_TAG);
#endif
    if (!block) {
        return;
    }
    for (i = 0; i < len; i++) {
        block[i] = g_kinput[i];
    }
    BlogHvWinKParse(block, len);
    ExFreePoolWithTag(block, BLOGHV_POOL_TAG);
}

/*
 * Arm the Windows 11 Ring-0 target for Architecture B static-snapshot capture. `Full` tells
 * that the snapshot will hold all RAM. Otherwise, it lacks Windows' allocator, and the
 * parser reads the input buffer itself.
 */
BLOGHV_NO_COVERAGE static BLOGHV_NOINLINE void BlogHvArmKernelCapture(BOOLEAN Full)
{
    KIRQL oldIrql;
    SIZE_T i;

    for (i = 0; i < sizeof(g_kinput); i++) {
        g_kinput[i] = 0;
    }
    g_kinput_len = 0;
    g_ksink = 1;

    DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL,
               "WINTARGET_READY INPUT_GVA=0x%llx INPUT_LEN_GVA=0x%llx KPARSE_RIP=0x%llx\n",
               (unsigned long long)(ULONG_PTR)g_kinput,
               (unsigned long long)(ULONG_PTR)&g_kinput_len,
               (unsigned long long)(ULONG_PTR)BlogHvWinKParse);

    if (Full) {
        /* Run once on harmless input, so the allocator is ready. */
        g_kinput_len = 64;
        BlogHvRunInput();
        g_kinput_len = 0;
    }
    BlogHvReserveFreshPage();
    /* Bring the code that handles exceptions into RAM. */
    BlogHvHandledException('A');

    /* Raise IRQL to HIGH_LEVEL and mask interrupts so Windows never preempts this core. */
    KeRaiseIrql(HIGH_LEVEL, &oldIrql);
    BlogHvDisableInterrupts();
    bloghv_coverage_reset();

    /* Wait in Ring 0 (CPL=0) until Architecture B fuzzer injects input + non-zero length. */
    while (g_kinput_len == 0) {
        BlogHvCpuPause();
    }

    /* No interrupt reaches a snapshot. Parse at the caller's IRQL, because Windows
     * handles no page fault at a raised one. */
    BlogHvEnableInterrupts();
    KeLowerIrql(oldIrql);
    if (Full) {
        BlogHvRunInput();
    } else {
        BlogHvWinKParse(g_kinput, g_kinput_len);
    }

    /* Signal clean fuzz iteration completion back to blog_hv Architecture B. The code
     * continues only if someone sets g_kinput_len by hand. */
    (void)BlogHvVmmcallSimple(HC_FUZZ_DONE);
}

/* Values of a bug check. Windows exports them without declaring them in a header. */
extern __declspec(dllimport) ULONG_PTR KiBugCheckData[5];

/* Windows runs this kind of callback before it writes a memory dump. Older headers lack
 * its name, KbCallbackTriageDumpData. */
#define BLOGHV_BEFORE_DUMP ((KBUGCHECK_CALLBACK_REASON)7)

static KBUGCHECK_REASON_CALLBACK_RECORD g_before_dump_record;
static KBUGCHECK_CALLBACK_RECORD g_bugcheck_record;
static UCHAR g_component[] = "BlogHvKFuzz";

static void BlogHvSerialChar(char c)
{
    PUCHAR com1 = (PUCHAR)(ULONG_PTR)0x3F8;
    ULONG tries;

    for (tries = 0; tries < 100000 && !(READ_PORT_UCHAR(com1 + 5) & 0x20); tries++) {
        BlogHvCpuPause();
    }
    WRITE_PORT_UCHAR(com1, (UCHAR)c);
}

static void BlogHvSerialText(const char *Text)
{
    while (*Text) {
        BlogHvSerialChar(*Text++);
    }
}

static void BlogHvSerialHex(const char *Name, unsigned long long Value)
{
    int shift;

    BlogHvSerialText(Name);
    for (shift = 60; shift >= 0; shift -= 4) {
        BlogHvSerialChar("0123456789abcdef"[(Value >> shift) & 0xF]);
    }
}

/* Print the bug check once. No other output works at this point. */
static void BlogHvReportBugCheck(void)
{
    static BOOLEAN reported;

    if (reported) {
        return;
    }
    reported = TRUE;
    BlogHvSerialHex("\r\nREPLAY_BUGCHECK code=0x", KiBugCheckData[0]);
    BlogHvSerialHex(" p1=0x", KiBugCheckData[1]);
    BlogHvSerialHex(" p2=0x", KiBugCheckData[2]);
    BlogHvSerialHex(" p3=0x", KiBugCheckData[3]);
    BlogHvSerialHex(" p4=0x", KiBugCheckData[4]);
    BlogHvSerialHex(" CR2=0x", __readcr2());
    BlogHvSerialText("\r\n");
}

/* The dump can take minutes or never end, so the report must not wait for it. */
static VOID NTAPI BlogHvBeforeDump(KBUGCHECK_CALLBACK_REASON Reason,
                                   PKBUGCHECK_REASON_CALLBACK_RECORD Record,
                                   PVOID Data, ULONG Length)
{
    UNREFERENCED_PARAMETER(Reason);
    UNREFERENCED_PARAMETER(Record);
    UNREFERENCED_PARAMETER(Data);
    UNREFERENCED_PARAMETER(Length);
    BlogHvReportBugCheck();
}

/* Windows calls this after the dump. It matters only where Windows lacks the other kind. */
static VOID NTAPI BlogHvBugCheckCallback(PVOID Buffer, ULONG Length)
{
    UNREFERENCED_PARAMETER(Buffer);
    UNREFERENCED_PARAMETER(Length);
    BlogHvReportBugCheck();
}

/* Parse one saved input. `Len` is 1 to BLOGHV_INPUT_MAX. */
static void BlogHvReplay(const unsigned char *Input, ULONG Len)
{
    ULONG i;

    for (i = 0; i < BLOGHV_INPUT_MAX; i++) {
        g_kinput[i] = i < Len ? Input[i] : 0;
    }
    g_kinput_len = Len;
    BlogHvReserveFreshPage();
    BlogHvRunInput();
}

/*
 * Live Ring-0 NPT Copy-on-Write verification probe for Windows 11 under `uefi-loader`.
 */
static NTSTATUS BlogHvRunLiveKernelProbe(BLOGHV_LIVE_RESULT *Out)
{
    const SIZE_T numPages = 4;
    const SIZE_T bufBytes = numPages * 4096;
    const unsigned long long targetResets = 15;
    unsigned char *kbuf;
    KIRQL oldIrql;
    unsigned long long flags = 0, cpuidCnt = 0, eferCnt = 0;
    unsigned long long reply, capRet;
    unsigned long long resets = 0, cow = 0, dirty = 0, scratchFree = 0, ioBail = 0, peakDirty = 0;
    volatile unsigned long long kstackGolden = 0x57494E4B00001234ULL;
    SIZE_T p;

    RtlZeroMemory(Out, sizeof(*Out));

    reply = BlogHvVmmcallPing(&flags, &cpuidCnt, &eferCnt);
    Out->PingReply = reply;
    if (reply != HYPERCALL_PING_REPLY) {
        return STATUS_DEVICE_NOT_READY;
    }

#ifdef POOL_FLAG_NON_PAGED
    kbuf = (unsigned char *)ExAllocatePool2(POOL_FLAG_NON_PAGED, bufBytes, BLOGHV_POOL_TAG);
#else
    kbuf = (unsigned char *)ExAllocatePoolWithTag(NonPagedPool, bufBytes, BLOGHV_POOL_TAG);
#endif
    if (!kbuf) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    for (p = 0; p < numPages; p++) {
        unsigned long long *slot = (unsigned long long *)(kbuf + p * 4096);
        slot[0] = 0x574B455200000000ULL | p;
        slot[1] = 0xCAFEBABE55667788ULL ^ ((unsigned long long)p * 0x101010101ULL);
    }

    KeRaiseIrql(HIGH_LEVEL, &oldIrql);
    BlogHvDisableInterrupts();

    capRet = BlogHvVmmcallSimple(HC_SNAPSHOT_CAPTURE);
    if (capRet > 0) {
        for (p = 0; p < numPages; p++) {
            unsigned long long *slot = (unsigned long long *)(kbuf + p * 4096);
            unsigned long long exp0 = 0x574B455200000000ULL | p;
            unsigned long long exp1 =
                0xCAFEBABE55667788ULL ^ ((unsigned long long)p * 0x101010101ULL);
            if (slot[0] != exp0 || slot[1] != exp1) {
                (void)BlogHvVmmcallSimple(HC_SNAPSHOT_RELEASE);
                BlogHvEnableInterrupts();
                KeLowerIrql(oldIrql);
                ExFreePoolWithTag(kbuf, BLOGHV_POOL_TAG);
                return STATUS_DATA_ERROR;
            }
        }
        if (kstackGolden != 0x57494E4B00001234ULL) {
            (void)BlogHvVmmcallSimple(HC_SNAPSHOT_RELEASE);
            BlogHvEnableInterrupts();
            KeLowerIrql(oldIrql);
            ExFreePoolWithTag(kbuf, BLOGHV_POOL_TAG);
            return STATUS_DATA_ERROR;
        }
    }

    if (capRet < targetResets) {
        for (p = 0; p < numPages; p++) {
            unsigned long long *slot = (unsigned long long *)(kbuf + p * 4096);
            slot[0] ^= 0xDEAD000000000000ULL | (capRet + 1);
            slot[1] = ~slot[1];
        }
        kstackGolden ^= 0xAAAAAAAAAAAAAAAAULL;
        (void)BlogHvVmmcallSimple(HC_SNAPSHOT_RESTORE);
    }

    /* Read the counters after the release: until then, this stack page counts as dirty. */
    (void)BlogHvVmmcallSimple(HC_SNAPSHOT_RELEASE);
    BlogHvVmmcallStats(&resets, &cow, &dirty, &scratchFree, &ioBail, &peakDirty);

    BlogHvEnableInterrupts();
    KeLowerIrql(oldIrql);
    ExFreePoolWithTag(kbuf, BLOGHV_POOL_TAG);

    /* A refused capture or restore returns all ones and leaves old counters behind. */
    Out->Passed = (capRet == targetResets && resets == targetResets && dirty == 0) ? 1 : 0;
    Out->Resets = resets;
    Out->CowFaults = cow;
    Out->DirtyCount = dirty;
    Out->ScratchFree = scratchFree;
    Out->PeakDirty = peakDirty;
    /* Windows copies `Out` to the caller only for a successful request. */
    return STATUS_SUCCESS;
}

static NTSTATUS NTAPI BlogHvDispatchCreateClose(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    UNREFERENCED_PARAMETER(DeviceObject);
    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

static NTSTATUS NTAPI BlogHvDispatchIoctl(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    PIO_STACK_LOCATION irpSp = IoGetCurrentIrpStackLocation(Irp);
    ULONG code = irpSp->Parameters.DeviceIoControl.IoControlCode;
    ULONG outLen = irpSp->Parameters.DeviceIoControl.OutputBufferLength;
    ULONG inLen = irpSp->Parameters.DeviceIoControl.InputBufferLength;
    NTSTATUS status = STATUS_INVALID_DEVICE_REQUEST;
    ULONG_PTR info = 0;

    switch (code) {
    case IOCTL_BLOGHV_GET_INFO:
        if (outLen < sizeof(BLOGHV_KINFO)) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            BLOGHV_KINFO *out = (BLOGHV_KINFO *)Irp->AssociatedIrp.SystemBuffer;
            out->InputGva = (unsigned long long)(ULONG_PTR)g_kinput;
            out->InputLenGva = (unsigned long long)(ULONG_PTR)&g_kinput_len;
            out->ParseRip = (unsigned long long)(ULONG_PTR)BlogHvWinKParse;
            out->InputMaxLen = sizeof(g_kinput);
            out->CoverageMap = BLOGHV_COVERAGE_MAP;
            out->CoverageSize = BLOGHV_COVERAGE_SIZE;
            out->ImageBase = (unsigned long long)(ULONG_PTR)DeviceObject->DriverObject->DriverStart;
            info = sizeof(BLOGHV_KINFO);
            status = STATUS_SUCCESS;
        }
        break;

    case IOCTL_BLOGHV_ARM_FUZZ:
        BlogHvArmKernelCapture(inLen == sizeof(ULONG)
            && *(const ULONG *)Irp->AssociatedIrp.SystemBuffer != 0);
        status = STATUS_SUCCESS;
        break;

    case IOCTL_BLOGHV_LIVE_PROBE:
        if (outLen < sizeof(BLOGHV_LIVE_RESULT)) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            BLOGHV_LIVE_RESULT *out = (BLOGHV_LIVE_RESULT *)Irp->AssociatedIrp.SystemBuffer;
            status = BlogHvRunLiveKernelProbe(out);
            info = sizeof(BLOGHV_LIVE_RESULT);
        }
        break;

    case IOCTL_BLOGHV_REPLAY:
        if (inLen == 0 || inLen > BLOGHV_INPUT_MAX) {
            status = STATUS_INVALID_BUFFER_SIZE;
        } else {
            BlogHvReplay((const unsigned char *)Irp->AssociatedIrp.SystemBuffer, inLen);
            status = STATUS_SUCCESS;
        }
        break;

    default:
        break;
    }

    Irp->IoStatus.Status = status;
    Irp->IoStatus.Information = info;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return status;
}

static VOID NTAPI BlogHvDriverUnload(PDRIVER_OBJECT DriverObject)
{
    UNICODE_STRING symLink;
    KeDeregisterBugCheckReasonCallback(&g_before_dump_record);
    KeDeregisterBugCheckCallback(&g_bugcheck_record);
    RtlInitUnicodeString(&symLink, BLOGHV_DOS_DEVICE_NAME);
    IoDeleteSymbolicLink(&symLink);
    if (DriverObject->DeviceObject) {
        IoDeleteDevice(DriverObject->DeviceObject);
    }
}

NTSTATUS NTAPI DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath)
{
    UNICODE_STRING devName;
    UNICODE_STRING symLink;
    PDEVICE_OBJECT devObj = NULL;
    NTSTATUS status;

    UNREFERENCED_PARAMETER(RegistryPath);

    RtlInitUnicodeString(&devName, BLOGHV_NT_DEVICE_NAME);
    RtlInitUnicodeString(&symLink, BLOGHV_DOS_DEVICE_NAME);

    status = IoCreateDevice(
        DriverObject,
        0,
        &devName,
        FILE_DEVICE_UNKNOWN,
        FILE_DEVICE_SECURE_OPEN,
        FALSE,
        &devObj);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    status = IoCreateSymbolicLink(&symLink, &devName);
    if (!NT_SUCCESS(status)) {
        IoDeleteDevice(devObj);
        return status;
    }

    DriverObject->MajorFunction[IRP_MJ_CREATE] = BlogHvDispatchCreateClose;
    DriverObject->MajorFunction[IRP_MJ_CLOSE] = BlogHvDispatchCreateClose;
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = BlogHvDispatchIoctl;
    DriverObject->DriverUnload = BlogHvDriverUnload;

    /* MinGW-w64 defines this macro without parentheses around its argument. */
    KeInitializeCallbackRecord((&g_before_dump_record));
    KeRegisterBugCheckReasonCallback(&g_before_dump_record, BlogHvBeforeDump,
                                     BLOGHV_BEFORE_DUMP, g_component);
    KeInitializeCallbackRecord((&g_bugcheck_record));
    KeRegisterBugCheckCallback(&g_bugcheck_record, BlogHvBugCheckCallback, NULL, 0, g_component);

    DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL,
               "[BLOGHV-WKFUZZ] Loaded. INPUT_GVA=0x%llx INPUT_LEN_GVA=0x%llx\n",
               (unsigned long long)(ULONG_PTR)g_kinput,
               (unsigned long long)(ULONG_PTR)&g_kinput_len);
    return STATUS_SUCCESS;
}
