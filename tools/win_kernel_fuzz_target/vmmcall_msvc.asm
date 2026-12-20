; tools/win_kernel_fuzz_target/vmmcall_msvc.asm
;
; MASM64 hypercall helpers for native Microsoft WDK builds (`ml64 /c`).
; Microsoft x64 ABI: RCX, RDX, R8, R9, [RSP+40], [RSP+48].

.code

HYPERCALL_MAGIC EQU 424C4F4748560000h

; ULONGLONG BlogHvVmmcallPing(ULONGLONG *FlagsOut, ULONGLONG *CpuidOut, ULONGLONG *EferOut)
BlogHvVmmcallPing PROC
    push rbx
    push r10
    push r11
    push r12

    mov r10, rcx
    mov r11, rdx
    mov r12, r8

    mov rax, HYPERCALL_MAGIC OR 1
    vmmcall

    test r10, r10
    jz skip_flags
    mov [r10], rbx
skip_flags:
    test r11, r11
    jz skip_cpuid
    mov [r11], rcx
skip_cpuid:
    test r12, r12
    jz skip_efer
    mov [r12], rdx
skip_efer:

    pop r12
    pop r11
    pop r10
    pop rbx
    ret
BlogHvVmmcallPing ENDP

; ULONGLONG BlogHvVmmcallSimple(ULONGLONG Op)
BlogHvVmmcallSimple PROC
    mov rax, HYPERCALL_MAGIC
    or  rax, rcx
    vmmcall
    ret
BlogHvVmmcallSimple ENDP

; VOID BlogHvVmmcallStats(Resets, CowFaults, DirtyCount, ScratchFree, IoBailouts, PeakDirty)
BlogHvVmmcallStats PROC
    push rbx
    push rsi
    push rdi
    push r10
    push r11
    push r12
    push r13
    push r14
    push r15

    ; After 9 pushes (72 bytes) + return address (8 bytes) = +80 bytes from original RSP
    mov r10, rcx          ; Resets
    mov r11, rdx          ; CowFaults
    mov r12, r8           ; DirtyCount
    mov r13, r9           ; ScratchFree
    mov r14, [rsp + 112]  ; IoBailouts (original [rsp+40] + 72)
    mov r15, [rsp + 120]  ; PeakDirty  (original [rsp+48] + 72)

    mov rax, HYPERCALL_MAGIC OR 4
    vmmcall

    mov [r10], rax
    mov [r11], rbx
    mov [r12], rcx
    mov [r13], rdx
    mov [r14], rsi
    mov [r15], rdi

    pop r15
    pop r14
    pop r13
    pop r12
    pop r11
    pop r10
    pop rdi
    pop rsi
    pop rbx
    ret
BlogHvVmmcallStats ENDP

END
