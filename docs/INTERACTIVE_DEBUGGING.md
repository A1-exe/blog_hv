# Interactive Hypervisor Debugging Feature Specification

This document defines the functional requirements and operator workflows for live, GDB-style ring `-1` kernel and userland debugging in `blog_hv`.

## Prerequisites and Sequencing

Interactive hypervisor debugging sits **after** Phase 4 of [GUEST_OS_IMPLEMENTATION.md](GUEST_OS_IMPLEMENTATION.md). Phase 4 is complete, while work on this feature has not started.

To debug a crashing input today, use `qemu-debug`. It replays the input inside a guest without `blog_hv` and exposes QEMU's GDB server, as [the testing guide](VMWARE_AND_TESTING_GUIDE.md#4-replay-a-crash-in-an-interactive-guest) documents. The planned ring `-1` debugger extends that workflow to physical AMD hardware where no QEMU exists.

Rather than prescribing internal data structures up front, this specification states the expected capabilities. The implementation builds directly on primitives that `blog_hv` already provides for snapshotting:

- Guest virtual-to-physical memory translation across guest `CR3` and Nested Page Tables (NPT).
- NPT permission toggling, Copy-on-Write (CoW), and page-level trapping (`#NPF`).
- Complete CPU state management (`Vmcb`, `GuestRegisters`, `XSaveArea`, and non-VMCB MSRs).
- `TSC` offset compensation (`vmcb.control.tsc_offset`).
- Breakpoint, exception, and `VMMCALL` interception, plus sibling-CPU parking (`uefi-loader/src/hold.rs`).

---

## Core Concept

Under transparent pass-through virtualization, the guest OS drives the display, GPU, mouse, keyboard, and desktop environment at native speed. Interactive debugging lets an operator attach an external debugger over an out-of-band host channel (such as a reserved serial port or a dedicated NIC) to inspect, pause, patch, and test the live system from ring `-1`.

The guest OS requires no kernel debugging mode (`bcdedit /debug`), no in-guest agent (`kgdb` or `gdbserver`), and no software modification. The guest runs on ordinary hardware, while the operator controls the hypervisor like a hardware JTAG probe with full visibility into both kernel and userland state.

---

## Functional Capabilities

### 1. Standard Debugger Connectivity

- Expose a **GDB Remote Serial Protocol (RSP)** server over a host-only transport hidden from the guest OS.
- Support standard RSP clients—including `gdb`, `lldb`, `pwndbg`, IDA, and Binary Ninja—through ordinary remote attachment (for example, `target remote :1234`).
- Expose hypervisor-specific actions through GDB `monitor` commands (`qRcmd`) without breaking standard RSP client compatibility.

### 2. Live Execution and On-Demand Interruption

- Run the guest OS interactively at native speed while continued, keeping the display, input devices, and applications responsive.
- Break into a running guest immediately when the operator sends an interrupt (`Ctrl-C`) from the debugger client.
- Freeze guest execution cleanly on the current instruction at the debugger prompt, then resume normal display and OS activity on stepping or continuing.

### 3. Real-Time State Inspection and Mutation

- **Registers**: Read and write general-purpose registers, instruction and stack pointers, `RFLAGS`, control registers (`CR0`, `CR2`, `CR3`, `CR4`), `EFER`, segment descriptors, model-specific registers (MSRs), and FPU/SSE/AVX registers (`XMM`/`YMM`).
- **Virtual and physical memory**: Read and write arbitrary guest virtual addresses (in kernel space or the active userland process) as well as raw guest physical addresses.
- **Unrestricted patching**: Patch read-only kernel code, page tables, or userland binaries directly through host physical memory without tripping guest write-protection (`CR0.WP`) faults.

### 4. Execution Control and Exception Interception

- **Instruction single-stepping**: Step one instruction at a time across userland and kernel code, including across privilege transitions (`SYSCALL`/`SYSRET`, `INT`/`IRET`, and exception entry).
- **Hidden step state**: Keep single-step mechanics invisible to guest code that inspects flags (`PUSHF`/`POPF`) or debug registers.
- **Selective exception trapping**: Let the operator trap guest exceptions (`#PF`, `#GP`, `#UD`, `#DB`, `#BP`) before the guest OS handles them. From the debugger prompt, the operator can inspect the fault, edit registers or memory to test a fix, and either forward the exception to the guest OS or suppress it and continue.

### 5. Stealth Breakpoints and Scalable Watchpoints

- **Hardware breakpoints**: Set execution and data access breakpoints through debug registers while hiding those registers from guest reads and writes.
- **Software breakpoints**: Insert software breakpoints (`INT 3`) at arbitrary virtual addresses without leaking breakpoint traps to guest debuggers or crash handlers. When NPT is active, optional split read/execute views let guest integrity checks read the original bytes while instruction fetch hits the breakpoint.
- **Unlimited page watchpoints**: Trap reads, writes, or instruction fetches on any memory page through NPT permissions, lifting the four-register ceiling of hardware debug registers.

### 6. Kernel and Userland Process Scoping

- **Kernel-wide mode**: Trigger breakpoints and inspect kernel virtual memory regardless of which user process holds the CPU.
- **Process-scoped userland mode**: Filter breakpoints, watchpoints, and single-stepping by target `CR3`. When an unrelated `CR3` hits a breakpoint, the hypervisor steps past it and resumes silently so background OS processes stay undisturbed.
- **Process discovery**: Offer optional `monitor` helpers to inspect active `CR3` values and, using OS-specific offsets for Linux or Windows, map between process names or PIDs and their `CR3` values.

### 7. Live Snapshot Integration (Interactive Experimentation)

Reusing the snapshotting subsystem gives interactive debugging capabilities that conventional debuggers lack:

- **Checkpoint before risky edits**: Save a live snapshot from the debugger prompt (`monitor snapshot save`) before patching kernel code, mutating kernel structures, or exercising a crash path.
- **Instant rollback without rebooting**: If a test triggers a kernel panic, BSOD, or corrupted state, roll the guest back to the saved checkpoint (`monitor snapshot restore`) in milliseconds instead of waiting for a full OS reboot.
- **Interactive snapshot authoring for fuzzing**: Boot and drive the guest UI normally, reach the exact parser entry point with breakpoints and single-stepping, inspect registers and memory interactively, and export that paused state as a `.bhs` fuzzing snapshot.

---

## Operational Caveats and Boundaries

Debugging a live OS introduces constraints that the feature must surface clearly to the operator:

- **Clock drift across pauses**: Pausing a live guest for tens of seconds while host time advances causes guest `RDTSC` to jump forward on resume, which can trigger OS watchdog bugchecks (such as Windows `CLOCK_WATCHDOG_TIMEOUT`). The debugger must adjust `vmcb.control.tsc_offset` for paused intervals before resuming execution.
- **External hardware and network timeouts**: Adjusting `TSC` hides pauses from the guest CPU, not from network peers or physical bus controllers. Brief pauses behave transparently, while prolonged pauses can drop TCP sessions or reset physical USB and storage links.
- **Live rollback safety**: Rolling back CPU and RAM via `monitor snapshot restore` reverts memory state, not sectors already flushed to a physical disk or packets already transmitted on a physical NIC. Interactive rollback works cleanly only when the test window avoids persistent disk writes or runs against snapshot-isolated storage.
- **Core coordination scope**: The first version of interactive debugging targets single-core guests (`maxcpus=1` / `numproc 1`). Multi-core support builds on the sibling-CPU parking mechanism in `uefi-loader/src/hold.rs` to pause and synchronize all vCPUs on every break and step.
