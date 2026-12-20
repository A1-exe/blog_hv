/*
 * tools/win_kernel_fuzz_target/bloghv_wkfuzz_ioctl.h
 *
 * Shared IOCTL definitions between bloghv_wkfuzz.sys (Ring 0) and
 * trigger_wkfuzz.exe (Ring 3).
 */

#ifndef BLOGHV_WKFUZZ_IOCTL_H
#define BLOGHV_WKFUZZ_IOCTL_H

#define BLOGHV_NT_DEVICE_NAME   L"\\Device\\BlogHvKFuzz"
#define BLOGHV_DOS_DEVICE_NAME  L"\\??\\BlogHvKFuzz"
#define BLOGHV_USER_DEVICE_PATH "\\\\.\\BlogHvKFuzz"

#ifndef FILE_DEVICE_UNKNOWN
#define FILE_DEVICE_UNKNOWN 0x00000022
#endif
#ifndef METHOD_BUFFERED
#define METHOD_BUFFERED 0
#endif
#ifndef FILE_ANY_ACCESS
#define FILE_ANY_ACCESS 0
#endif
#ifndef CTL_CODE
#define CTL_CODE(DeviceType, Function, Method, Access) \
    (((DeviceType) << 16) | ((Access) << 14) | ((Function) << 2) | (Method))
#endif

#define IOCTL_BLOGHV_GET_INFO \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS)
/* Input: nothing, or a ULONG that is not 0 if the snapshot will hold all RAM. */
#define IOCTL_BLOGHV_ARM_FUZZ \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x802, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_BLOGHV_LIVE_PROBE \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x803, METHOD_BUFFERED, FILE_ANY_ACCESS)
/* Input: 1 to BLOGHV_INPUT_MAX bytes, which the driver parses once. */
#define IOCTL_BLOGHV_REPLAY \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x804, METHOD_BUFFERED, FILE_ANY_ACCESS)

#define BLOGHV_INPUT_MAX 4096

typedef struct _BLOGHV_KINFO {
    unsigned long long InputGva;
    unsigned long long InputLenGva;
    unsigned long long ParseRip;
    unsigned long long InputMaxLen;
    unsigned long long ImageBase;
    unsigned long long CoverageMap;
    unsigned long long CoverageSize;
} BLOGHV_KINFO;

typedef struct _BLOGHV_LIVE_RESULT {
    unsigned long long Passed;
    unsigned long long PingReply;
    unsigned long long Resets;
    unsigned long long CowFaults;
    unsigned long long DirtyCount;
    unsigned long long ScratchFree;
    unsigned long long PeakDirty;
} BLOGHV_LIVE_RESULT;

#endif /* BLOGHV_WKFUZZ_IOCTL_H */
