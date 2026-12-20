/*
 * tools/win_kernel_fuzz_target/trigger_wkfuzz.c
 *
 * Companion Windows usermode controller for bloghv_wkfuzz.sys:
 *   trigger_wkfuzz.exe --info   Query Ring-0 kernel virtual addresses.
 *   trigger_wkfuzz.exe --arm    Print addresses and arm Ring-0 capture wait loop.
 *   trigger_wkfuzz.exe --arm-full  The same, for a snapshot of all RAM.
 *   trigger_wkfuzz.exe --live   Run live Ring-0 NPT CoW rollback verification.
 *   trigger_wkfuzz.exe --replay <file>   Let the driver parse one saved input.
 */

#include <stdio.h>
#include <string.h>
#include <windows.h>
#include "bloghv_wkfuzz_ioctl.h"

int main(int argc, char **argv)
{
    const char *mode = (argc >= 2) ? argv[1] : "--info";
    HANDLE hDev = CreateFileA(
        BLOGHV_USER_DEVICE_PATH,
        GENERIC_READ | GENERIC_WRITE,
        0,
        NULL,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        NULL);
    if (hDev == INVALID_HANDLE_VALUE) {
        fprintf(stderr, "Failed to open %s (err=%lu). Load bloghv_wkfuzz.sys first.\n",
                BLOGHV_USER_DEVICE_PATH, GetLastError());
        return 1;
    }

    if (strcmp(mode, "--info") == 0 || strncmp(mode, "--arm", 5) == 0) {
        BLOGHV_KINFO info;
        DWORD returned = 0;
        if (!DeviceIoControl(
                hDev,
                IOCTL_BLOGHV_GET_INFO,
                NULL, 0,
                &info, sizeof(info),
                &returned,
                NULL)) {
            fprintf(stderr, "IOCTL_BLOGHV_GET_INFO failed (err=%lu)\n", GetLastError());
            CloseHandle(hDev);
            return 2;
        }
        printf("TARGET_MODULE base=0x%llx \n", info.ImageBase);
        if (info.CoverageMap) {
            printf("TARGET_COVERAGE 0x%llx:%llu \n", info.CoverageMap, info.CoverageSize);
        }
        printf("WINTARGET_READY INPUT_GVA=0x%llx INPUT_LEN_GVA=0x%llx KPARSE_RIP=0x%llx\n",
               info.InputGva, info.InputLenGva, info.ParseRip);
        fflush(stdout);

        if (strncmp(mode, "--arm", 5) == 0) {
            ULONG full = strcmp(mode, "--arm-full") == 0;
            /* Enters Ring 0 HIGH_LEVEL wait loop for Architecture B snapshot capture. */
            DeviceIoControl(
                hDev,
                IOCTL_BLOGHV_ARM_FUZZ,
                &full, sizeof(full),
                NULL, 0,
                &returned,
                NULL);
        }
        CloseHandle(hDev);
        return 0;
    }

    if (strcmp(mode, "--live") == 0) {
        BLOGHV_LIVE_RESULT res = {0};
        DWORD returned = 0;
        BOOL ok = DeviceIoControl(
            hDev,
            IOCTL_BLOGHV_LIVE_PROBE,
            NULL, 0,
            &res, sizeof(res),
            &returned,
            NULL);
        printf("[WIN-KPROBE] ok=%d passed=%llu ping=0x%016llx resets=%llu cow=%llu dirty=%llu scratch_free=%llu peak_dirty=%llu\n",
               ok ? 1 : 0,
               res.Passed,
               res.PingReply,
               res.Resets,
               res.CowFaults,
               res.DirtyCount,
               res.ScratchFree,
               res.PeakDirty);
        CloseHandle(hDev);
        return (ok && res.Passed) ? 0 : 3;
    }

    if (strcmp(mode, "--replay") == 0 && argc == 3) {
        static unsigned char input[BLOGHV_INPUT_MAX];
        FILE *file = fopen(argv[2], "rb");
        DWORD returned = 0;
        size_t len = file ? fread(input, 1, sizeof(input), file) : 0;
        int tooLong = file && fgetc(file) != EOF;
        if (file) {
            fclose(file);
        }
        if (len == 0 || tooLong) {
            printf("REPLAY_ERROR %s must hold 1 to %d bytes\n", argv[2], BLOGHV_INPUT_MAX);
            CloseHandle(hDev);
            return 2;
        }
        printf("REPLAY_START len=%u\n", (unsigned)len);
        fflush(stdout);
        if (DeviceIoControl(hDev, IOCTL_BLOGHV_REPLAY, input, (DWORD)len, NULL, 0, &returned, NULL)) {
            printf("REPLAY_DONE: the parser returned\n");
        } else {
            printf("REPLAY_ERROR IOCTL_BLOGHV_REPLAY failed (err=%lu)\n", GetLastError());
        }
        CloseHandle(hDev);
        return 0;
    }

    fprintf(stderr, "Usage: %s [--info | --arm | --arm-full | --live | --replay <file>]\n", argv[0]);
    CloseHandle(hDev);
    return 1;
}
