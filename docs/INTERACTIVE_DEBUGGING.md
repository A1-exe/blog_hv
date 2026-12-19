# Interactive Hypervisor Debugging Feature Specification

This document defines the functional requirements and user workflows for live, GDB-style kernel and userland debugging in `blog_hv`.

## Prerequisites and Sequencing

Interactive debugging sits **after** Phase 4 of [GUEST_OS_IMPLEMENTATION.md](GUEST_OS_IMPLEMENTATION.md). Complete and verify transparent guest booting and single-core snapshotting before starting this feature.

Rather than prescribing low-level structures now, this specification describes expected capabilities. The concrete implementation will build directly on the facilities introduced during snapshotting:

- Guest virtual-to-physical memory translation across guest `CR3` and Nested Page Tables (NPT).
- NPT permission toggling, Copy-on-Write (CoW), and page-level trapping (`#NPF`).
- Complete single-core CPU state management (`Vmcb`, `GuestRegisters`, `XSAVE`, and MSR state).
- `TSC` offset management (`vmcb.control.tsc_offset`).
- Breakpoint, exception, and `VMMCALL` interception.

---

## Core Concept

Under transparent pass-through virtualization, the guest OS drives the display, GPU, mouse, keyboard, and desktop environment at native speed. Interactive debugging lets an operator attach an external debugger over an out-of-band host channel (such as a reserved serial port or dedicated NIC) and inspect, pause, modify, and test the live system from ring `-1`.

The guest OS requires no kernel debugging mode (`bcdedit /debug`), no in-guest agent (`kgdb` or `gdbserver`), and no software modification. From the guest's perspective, it runs on ordinary hardware; from the operator's perspective, the hypervisor behaves like a hardware JTAG probe with full visibility into both kernel and userland state.

---

## Functional Capabilities

### 1. Standard Debugger Connectivity

- Expose a **GDB Remote Serial Protocol (RSP)** interface over a host-only transport hidden from the guest OS.
- Support standard RSP clients—including `gdb`, `lldb`, `pwndbg`, IDA, and Binary Ninja—through normal remote attachment (for example, `target remote :1234`).
- Support custom hypervisor operations through GDB `monitor` commands (`qRcmd`) without breaking compatibility with standard clients.

### 2. Live Execution and On-Demand Interruption

- Run the guest OS interactively at native speed while continued, keeping the graphical display, input devices, and applications responsive.
- Break into a running target at any moment when the operator sends an interrupt (`Ctrl-C`) from the debugger client.
- Freeze guest execution cleanly on the current frame while paused in the debugger prompt, then resume normal display and OS activity upon stepping or continuing.

### 3. Real-Time State Inspection and Mutation

- **Registers**: Read and modify general-purpose registers, instruction and stack pointers, `RFLAGS`, control registers (`CR0`, `CR2`, `CR3`, `CR4`), `EFER`, segment descriptors, model-specific registers (MSRs), and FPU/SSE/AVX registers (`XMM`/`YMM`).
- **Virtual and physical memory**: Read and write arbitrary guest virtual addresses (in either kernel space or the active userland process) as well as raw guest physical addresses.
- **Unrestricted patching**: Modify read-only kernel code, page tables, or userland binaries directly through host physical memory without tripping guest write-protection (`CR0.WP`) faults.

### 4. Execution Control and Exception Interception

- **Instruction single-stepping**: Step one instruction at a time across both userland and kernel code, including stepping directly across privilege transitions (`SYSCALL`/`SYSRET`, `INT`/`IRET`, and exception entry).
- **Hidden step state**: Keep single-step mechanics invisible to guest code that inspects flags (`PUSHF`/`POPF`) or debug registers.
- **Selective exception trapping**: Allow the operator to trap guest exceptions (`#PF`, `#GP`, `#UD`, `#DB`, `#BP`) before the guest OS handles them. From the debugger prompt, the operator can inspect the fault, edit registers or memory to test a fix, and either forward the exception to the guest OS or suppress it and continue.

### 5. Stealth Breakpoints and Scalable Watchpoints

- **Hardware breakpoints**: Set execution and data access breakpoints using debug registers while hiding those registers from guest reads and writes.
- **Software breakpoints**: Place software breakpoints (`INT 3`) at arbitrary virtual addresses without leaking breakpoint traps to guest debuggers or crash handlers. When NPT is active, optional split read/execute views allow guest integrity checks to read original unpatched bytes while instruction fetch executes the breakpoint.
- **Unlimited page watchpoints**: Trap reads, writes, or instruction fetches on any memory page via NPT permissions, removing the four-register ceiling of hardware debug registers.

### 6. Kernel and Userland Process Scoping

- **Kernel-wide mode**: Trigger breakpoints and inspect memory across kernel virtual addresses regardless of which user process currently holds the CPU.
- **Process-scoped userland mode**: Filter breakpoints, watchpoints, and single-stepping by target `CR3` (process address space). When a breakpoint hits under an unrelated `CR3`, the hypervisor steps past it and resumes silently so background OS processes stay undisturbed.
- **Process discovery**: Provide optional `monitor` helpers to inspect active `CR3` values and (with OS-specific offsets for Linux or Windows) map between process names/PIDs and their `CR3` values.

### 7. Live Snapshot Integration (Interactive Experimentation)

Because this feature reuses the snapshotting subsystem, interactive debugging gains capabilities that traditional debuggers lack:

- **Checkpoint before risky edits**: Save a live snapshot from the debugger prompt (`monitor snapshot save`) before patching kernel code, mutating structures, or triggering an exploit path.
- **Instant rollback without rebooting**: If a live test triggers a kernel panic, BSOD, or corrupted state, roll the guest back to the saved checkpoint (`monitor snapshot restore`) in milliseconds instead of waiting for a full OS reboot.
- **Interactive snapshot authoring for fuzzing**: Boot and use the guest UI normally, navigate directly to the target parsing state with breakpoints and single-stepping, verify memory and register layout interactively, and export that exact paused point as a fuzzing snapshot.

---

## Operational Caveats and Boundaries

Interactive debugging on a live OS inherits several real-world constraints that the feature must surface clearly to the operator:

- **Clock drift across pauses**: Pausing a live guest for tens of seconds while host time advances causes guest `RDTSC` to leap forward on resume, which can trip OS watchdog bugchecks (such as Windows `CLOCK_WATCHDOG_TIMEOUT`). The debugger must compensate `vmcb.control.tsc_offset` for paused intervals before resuming execution.
- **External hardware and network timeouts**: Compensating `TSC` hides pauses from the guest CPU, not from external network peers or physical bus controllers. Brief pauses behave transparently; prolonged pauses can drop active TCP sessions or reset physical USB and storage links.
- **Live rollback safety**: Rolling back CPU and RAM via `monitor snapshot restore` restores memory state, not sectors already flushed to a physical disk or packets already sent on a physical NIC. Interactive rollback works cleanly only when the test window avoids persistent disk writes or runs against snapshot-isolated storage.
- **Single-core scope**: Like the initial snapshotting engine, the first version of interactive debugging targets single-core guests (`maxcpus=1` / `numproc 1`). Multi-core support later requires pausing and synchronizing all vCPUs on every break and step.
