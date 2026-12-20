# Windows and Linux Guest Support Implementation Plan

This document specifies how to evolve `blog_hv` from its current single-core 64-bit guest demo into an AMD-V hypervisor capable of booting Windows and Linux guests and running fast single-core snapshot fuzzing.

## Project Baseline and Vision

Today, `blog_hv` boots a Rust kernel (`kernel/`) under BIOS or UEFI in QEMU, enables AMD-V (`EFER.SVME` and `MSR VM_HSAVE_PA`), and runs a position-independent 64-bit guest payload through the `hypervisor/` crate. The hypervisor intercepts `CPUID`, `VMMCALL`, and `HLT`, modifies guest registers, resumes execution, and verifies guest memory outputs upon completion.

Rather than emulating a complete virtual motherboard like QEMU or KVM, `blog_hv` targets the **transparent pass-through Type-1 model** popularized by thin hypervisors and research fuzzers (`orange_slice`, `falkervisor_grilled_cheese`, `SimpleSvm`, and `SimpleVisor`). Under this model:

1. The hypervisor starts early on a single core (or all cores), protects its own memory, and exposes real motherboard hardware directly to one guest OS.
2. Windows and Linux boot through genuine firmware and hardware without synthetic ACPI, PCI, disk, GPU, or timer emulators.
3. For security research and fuzzing, the hypervisor freezes the booted OS right before a target parser runs, disconnects external devices, and executes high-speed CPU and Copy-on-Write (CoW) RAM resets.

---

## Architectural Strategy: Transparent Pass-Through

AMD-V defaults to hardware pass-through for every operation that software does not explicitly intercept in the Virtual Machine Control Block (VMCB). Clearing intercept bits lets the guest communicate directly with physical devices (or, during development, with QEMU's existing emulated motherboard):

| Subsystem | Synthetic VMM (QEMU/Firecracker) | Transparent Pass-Through (`blog_hv` target) |
| --- | --- | --- |
| Firmware | Emulates SeaBIOS or OVMF inside guest RAM | Chainloads the platform's existing UEFI or BIOS boot path |
| Storage & PCI | Emulates IDE, AHCI, NVMe, or VirtIO-blk | Passes physical PCIe BARs and I/O ports directly to the guest |
| Interrupts & Timers | Emulates PIC, Local APIC, I/O APIC, HPET, RTC | Clears `INTERCEPT_INTR` so the guest owns physical interrupt controllers |
| Guest RAM | Maps isolated virtual RAM with MMIO holes | Identity-maps physical memory 1:1, hiding only hypervisor RAM |
| Multi-tenancy | Runs many isolated VMs on one host | Runs one OS on the hardware (or offline snapshots during fuzzing) |

You introduce device stubs or intercepts only when you explicitly want to control, observe, or isolate a specific resource.

---

## Core Hypervisor Changes Required

Before booting either Linux or Windows, `blog_hv` requires six targeted changes across `hypervisor/` and `kernel/`.

### 1. Preserve Firmware Handoff Instead of Exiting Boot Services

The `bootloader` 0.11 crate currently exits UEFI boot services (or leaves BIOS real mode) before jumping to `kernel_main` in `kernel/src/main.rs`. Once `bootloader` tears down firmware state, the kernel cannot chainload `\EFI\Microsoft\Boot\bootmgfw.efi` or BIOS `INT 19h`.

Two boot paths preserve firmware handoff:

- **UEFI chainload (preferred for modern hardware and `qemu-uefi`)**: Build a thin UEFI application (using `r-efi`, already present in `Cargo.lock`) that runs before `ExitBootServices`. The application allocates `EfiReservedMemoryType` (or `EfiRuntimeServicesData`) pages for the hypervisor binary, host stack, `HSAVE`, `VMCB`, and Nested Page Tables (NPT). It enables AMD-V, loads the current CPU state into the VMCB, executes `VMRUN` so UEFI itself continues running inside guest mode, and launches the target OS loader (`bootmgfw.efi` or GRUB).
- **BIOS / PXE stage0 chainload**: Replace `bootloader` 0.11 with a small real-mode stage0 loader that hooks `INT 15h E820` to hide hypervisor memory, enables AMD-V, initializes a 16-bit real-mode VMCB (`CR0.PE = 0`, `CR0.PG = 0`, `CS = 0x0000`, `RIP = 0x7C00`), and executes the disk MBR or `INT 19h` inside the guest.

### 2. Release Host Device Ownership

In `kernel/src/lib.rs`, `kernel::init()` currently configures the 8259 PIC (`PICS`) and enables host hardware interrupts for the PIT timer and PS/2 keyboard (`kernel/src/interrupts.rs`). A transparently virtualized guest OS must own those controllers.

Remove host PIC, PIT, and keyboard initialization from the hypervisor bring-up path. Because the hypervisor runs only inside `#VMEXIT` handlers with `GIF = 0`, it does not need host timer interrupts. Reserve only a single out-of-band debug channel (such as COM1 serial or a dedicated NIC) for hypervisor logs.

### 3. Switch VMCB Intercepts to Pass-Through Mode

Update `init_long_mode_vmcb` (and add a real-mode / live-state initializer) in `hypervisor/src/svm/mod.rs`:

- **Clear** `intercept_exceptions`, `intercept1::INTR`, `intercept1::HLT`, and `intercept1::IOIO_PROT`. The guest handles its own exceptions, hardware IRQs, power halts, and legacy port I/O directly.
- **Keep** `intercept2::VMRUN` (mandatory in AMD-V) and `intercept2::VMMCALL` (hypercall channel for snapshot triggers and host telemetry).
- **Forward `CPUID` with minimal masking**: Pass host `__cpuid_count(leaf, subleaf)` outputs directly to the guest, clearing `CPUID Fn8000_0001_ECX[SVM]` (bit 2). Hiding SVM stops Windows (Hyper-V/VBS) and Linux (KVM) from attempting nested virtualization inside the guest.

### 4. Shadow `IA32_EFER.SVME` Through `MSRPM`

AMD-V requires guest `EFER.SVME` (bit 12) to remain `1` on every `VMRUN`; otherwise the CPU rejects entry with `VMEXIT_INVALID` (`-1`). Both Linux and Windows overwrite `IA32_EFER` during boot (`LME | NXE | SCE`) with bit 12 cleared.

Allocate an 8 KiB `MSRPM` frame, write its physical address to `vmcb.control.msrpm_base_pa`, and set `intercept1::MSR_PROT`. Leave every bit in `MSRPM` at `0` (pass-through) **except** the read and write intercept bits for `MSR 0xC000_0080` (`IA32_EFER`):

- On `WRMSR` to `IA32_EFER`: validate reserved bits, force bit 12 (`SVME`) to `1` in `vmcb.save.efer`, and advance `RIP`.
- On `RDMSR` from `IA32_EFER`: return `vmcb.save.efer` with bit 12 masked out so the guest sees the value it wrote.

### 5. Protect Hypervisor Physical Memory

Guard hypervisor code, stacks, `HSAVE`, `VMCB`, and `MSRPM` frames from guest corruption using either of two layers:

- **Firmware memory-map reservation (`NP_ENABLE = 0`)**: Mark hypervisor physical frames as `Reserved` in the UEFI memory map or BIOS E820 table. Standard operating systems respect reserved ranges, allowing both Linux and Windows to boot even without Nested Paging.
- **1:1 Nested Paging (`NP_ENABLE = 1`)**: Extend `hypervisor/src/svm/paging.rs` to support 2 MiB and 1 GiB pages, identity-map all physical memory and MMIO ranges (`PTE_PRESENT | PTE_WRITABLE | PTE_USER`), and unmap only hypervisor-owned frames. Hardware then enforces hypervisor isolation against guest bugs or malicious code.

### 6. Preserve Guest FPU, SSE, and AVX State

Both Windows and Linux use `XMM`/`YMM` registers across kernel and user code. The assembly trampoline in `hypervisor/src/svm/vmrun.rs` currently saves only general-purpose registers and `VMSAVE`/`VMLOAD` segment state.

Two clean options prevent the hypervisor from clobbering guest vector registers:

- Disable SSE and AVX code generation (soft-float) on `x86_64-unknown-none` for the hypervisor exit path so the host never touches FPU or `XMM`/`YMM` registers during a `#VMEXIT`.
- Save and restore guest `FXSAVE`/`XSAVE` buffers explicitly across `VMRUN` (snapshot capture and restoration require explicit saving anyway).

---

## Booting Linux Guests

Linux offers two straightforward bring-up milestones.

### Option A: Transparent UEFI or BIOS Chainload

With the six core changes above in place, chainloading GRUB (`grubx64.efi`) or a Linux EFI stub kernel requires no Linux-specific emulation. Pass `maxcpus=1` on the kernel command line during initial bring-up to stay in single-core mode.

### Option B: Direct 64-Bit Linux Boot (Without Firmware)

If you want to boot Linux directly from the existing `blog_hv` kernel without building a UEFI chainloader first:

1. Enable mandatory NPT (`NP_ENABLE = 1`) and back a contiguous guest physical memory region (for example, 256 MiB) with a real physical frame allocator replacing the linear `BootInfoFrameAllocator` in `kernel/src/memory.rs`.
2. Load a Linux `bzImage` (or `vmlinux`) and an `initramfs` image into guest physical memory.
3. Build a 4 KiB Linux `boot_params` ("zero page") structure containing an E820 memory map, `initramfs` bounds, and a command line (`console=ttyS0 earlyprintk=serial nokaslr maxcpus=1`).
4. Set `RSI` to the `boot_params` physical address and `RIP` to the 64-bit entry point (`kernel_load_addr + 0x200` for `bzImage`).
5. Add minimal `IOIO` emulation for a 16550 UART (`0x3F8..0x3FF`) plus one timer/interrupt source (Local APIC + VMCB `event_inj`) so Linux boots straight to a serial shell with no disk controller or firmware.

---

## Booting Windows Guests

Windows enforces strict firmware, ACPI, and storage expectations and does not support a minimal direct-boot protocol. Two practical approaches avoid writing a full synthetic motherboard:

### Approach 1: Transparent UEFI Chainload (Recommended Cold Boot)

1. Boot Windows once normally to verify single-core stability and set `bcdedit /set numproc 1` (single-core mode simplifies initial bring-up by avoiding AP startup and cross-core synchronization).
2. Launch `blog_hv`'s UEFI loader before `ExitBootServices`, reserve hypervisor memory, configure the pass-through VMCB (`EFER.SVME` shadowing via `MSRPM`, `CPUID` SVM bit masked, optional 1:1 NPT), and enter guest mode via `VMRUN`.
3. Chainload `\EFI\Microsoft\Boot\bootmgfw.efi` inside the guest. Windows uses the platform's real UEFI tables, ACPI tables, storage controller, framebuffer, and interrupt controllers directly.

### Approach 2: Offline Snapshot Capture (Recommended for Fuzzing)

For high-speed fuzzing workloads, separate OS booting from fuzzing execution:

1. Boot single-core Windows once in QEMU, Bochs, or a transparent capture boot until execution reaches the exact target entry point (for example, via a `VMMCALL` or software breakpoint right before a parser executes).
2. Export full physical RAM, the VMCB, `GuestRegisters`, `XSAVE` state, and live non-VMCB MSRs (`IA32_TSC`, `IA32_APIC_BASE`, `IA32_MTRR_*`) into a static snapshot image.
3. Load that static snapshot directly into `blog_hv`'s NPT without attaching any physical peripherals during fuzzing.

---

## Single-Core Snapshot Fuzzing Architecture

On a single vCPU (`maxcpus=1` / `numproc 1`), snapshot capture and reset require no multi-core locking or IPI coordination. Targeting in-memory parsing logic—snapshotting immediately before parsing begins—keeps the fuzzing loop confined to CPU and RAM state.

### Snapshot Capture

1. Save one `Vmcb` (4 KiB), one `GuestRegisters` struct (112 bytes), one `XSAVE` buffer, and the snapshot's baseline `IA32_TSC` value.
2. Walk the guest's NPT root (`N_CR3`) and clear `PTE_WRITABLE` on every guest RAM leaf page. All guest RAM now acts as a read-only golden snapshot with zero upfront memory duplication.

### Copy-on-Write Execution (`#NPF`)

1. Inject the mutated test input into the target's guest memory buffer (translating the target virtual address through the guest's `CR3` and NPT).
2. Run the guest via `VMRUN`.
3. When the guest writes to any read-only NPT page, AMD-V raises `#NPF` (`exit_code::NPF = 0x400`) with the write bit set in `exit_info_1` and the faulting guest physical address in `exit_info_2`.
4. Pop a 4 KiB scratch frame from a pre-allocated host pool, copy the original 4 KiB golden page into it, remap that single NPT entry to `(scratch_hpa, PTE_PRESENT | PTE_WRITABLE | PTE_USER)`, push `(gpa, original_hpa, scratch_hpa)` onto a flat dirty list, and resume `VMRUN`.

### Fast Reset Loop

When the fuzz case reaches a stop condition (return breakpoint, `#PF`/`#GP`/`#UD` crash, Windows bugcheck entry point, timeout, or unexpected hardware access):

1. Walk the dirty list, restore every modified NPT entry back to `(original_hpa, read-only)`, and return scratch frames to the pool.
2. Set `vmcb.control.tlb_control` to flush guest ASID translations (`3` when `FlushByAsid` is available, `1` otherwise).
3. Restore the saved `Vmcb`, `GuestRegisters`, and `XSAVE` buffers, and recompute `vmcb.control.tsc_offset` so guest `RDTSC` restarts at the snapshot timestamp.
4. Load the next mutated input and resume `VMRUN`.

---

## Critical Caveats and Failure Modes

Combining transparent hardware pass-through with snapshotting introduces specific edge cases that the hypervisor must bound explicitly.

### 1. Live PCIe DMA Corrupts Golden Snapshots

NPT guards CPU memory accesses, not bus-mastering PCIe DMA. If a live NIC, NVMe/SATA controller, USB controller, or GPU writes to physical RAM after you mark guest pages read-only in NPT, the device silently overwrites your golden snapshot.

- **Mitigation**: Separate snapshot capture from fuzzing (load a static RAM dump with no live pass-through devices attached), or quiesce DMA before freezing memory by disabling PCI bus mastering and blocking DMA through the AMD-Vi IOMMU.

### 2. Disk and Filesystem State Divergence

Rolling back RAM does not undo sectors already written to a physical drive. If a fuzz case flushes pagefile blocks, registry hives, or log files to a passed-through disk, subsequent resets leave the OS with stale filesystem metadata against mutated disk contents.

- **Mitigation**: Enable `IOIO_PROT` and unmap MMIO ranges in NPT as soon as a fuzzing loop begins. Abort and reset any fuzz case that attempts hardware I/O. If the target parser reads input chunks through an OS file API, hook that API with a breakpoint and serve bytes directly from the fuzzer's in-memory buffer.

### 3. External Interrupts and OS Watchdog Timers

Live hardware IRQs break fuzzing determinism and invoke OS interrupt handlers whose device state no longer matches the snapshot. Meanwhile, unchecked wall-clock jumps across thousands of resets trigger Windows watchdog bugchecks (`CLOCK_WATCHDOG_TIMEOUT`, `DPC_WATCHDOG_VIOLATION`).

- **Mitigation**: Keep fuzzing windows short (microseconds to a few milliseconds around the target parser), suppress or intercept external interrupts during the fuzz slice, enforce an instruction or cycle timeout, and reset `vmcb.control.tsc_offset` before each iteration.

### 4. Non-Resident (Paged-Out) Guest Memory

Windows aggressively trims user-mode code and data pages to the pagefile. Once you cut off disk access inside the fuzz loop, a guest `#PF` on a paged-out virtual address cannot complete.

- **Mitigation**: Pre-fault the target's working set before snapshotting—run one valid corpus input through the parser and lock critical allocations (`VirtualLock`) right before invoking the snapshot `VMMCALL`. Treat remaining not-present `#PF` exits during fuzzing as either case aborts or signals to fault those addresses into an updated snapshot.

### 5. QEMU TCG vs. Bare-Metal AMD Hardware

Testing under QEMU's software emulator (TCG) introduces two constraints that appeared during baseline bring-up:

- Default `qemu64` in QEMU TCG advertises `SVM=true`, `NPT=false`, and `NRIP_SAVE=false`. Testing NPT paths under QEMU requires `-cpu qemu64,+npt` (or KVM nested virtualization / bare-metal AMD hardware).
- Because QEMU TCG lacks `NRIP_SAVE`, every instruction intercept handler must retain an explicit instruction-length fallback in `Vm::advance_rip` (`hypervisor/src/svm/mod.rs`).

### 6. Multi-Core (SMP) Support

`blog_hv` boots multi-core guests natively up to 16 logical CPUs (`MAX_VCPUS = 16`):

- **CPU Topology Discovery**: `uefi-loader` queries `EFI_MP_SERVICES_PROTOCOL` before `ExitBootServices` to enumerate logical processors and initial APIC IDs, allocating per-vCPU `HSAVE`, host/guest `VMCB`, 64 KiB host stacks, and `VcpuRuntime` slots inside a 48 MiB `<4 GiB` `EfiReservedMemoryType` arena.
- **Cold & Warm AP Bring-Up**: `uefi-loader` installs a position-independent 16/32/64-bit trampoline in a `<1 MiB` reserved page (`hypervisor/src/svm/ap_trampoline.rs`) and unmaps xAPIC `0xFEE0_0000` in NPT (while intercepting `MSR_X2APIC_ICR` `0x830` in `MSRPM`). Cold APs redirect their first `SIPI` to the trampoline and enter AMD-V guest mode at the OS's real-mode vector (`VV:0000`). Already-virtualized APs (such as after OVMF `ExitBootServices`) receive a virtual `INIT` delivered over an edge-triggered NMI (avoiding AMD-V's latched hardware `INIT` loop), retire the physical NMI via `HostDescriptorTables.idt[2]` (`ack_host_nmi`), and re-initialize their VMCB on the OS's `SIPI`. Once every post-`ExitBootServices` AP enables `EFER.LME`, `blog_hv` restores 1:1 xAPIC pass-through at `0xFEE0_0000`.
- **Live Snapshots with Several CPUs** (`uefi-loader/src/hold.rs`): From `CAPTURE` to `RELEASE`, only the capturing CPU runs. The hypervisor stops every other CPU with an NMI and keeps it waiting, while interrupts stay pending in the local APIC. A device access, an `HLT` or `MWAIT`, or an iteration longer than about two seconds ends the snapshot early; the guest then keeps its current memory, and its next `RESTORE` returns `u64::MAX`. After each `RESTORE`, the hypervisor programs the local APIC timer again if the guest had changed it.

### 7. Architecture B: Dedicated Bare-Metal Static-Snapshot Fuzzing OS

Live transparent OS pass-through (`uefi-loader/`) lets you boot full Ubuntu and Windows guests on real or nested AMD hardware, yet running a continuous fuzzing rig underneath a live Windows or Linux host still carries bare-metal constraints (Secure Boot/BitLocker, live PCIe DMA corruption without an AMD-Vi IOMMU, disk state divergence, and cross-core synchronization).

Architecture B eliminates every one of those bare-metal constraints by splitting snapshot capture from bare-metal execution:

1. **Capture Once (`src/bin/capture-snapshot.rs`)**: Boot the golden Ubuntu 26.04 or Windows 11 image inside QEMU or VMware, lock the target working set in RAM, pause at target entry, and export CPU state (`RIP`, `RSP`, `GPRs`, `CR0..CR4`, `EFER`, segments, `GDTR`/`IDTR`, `XSAVE`) plus sparse guest physical RAM into a portable `.bhs` (`BLOGSNAP`) file (`hypervisor/src/svm/static_snapshot.rs`).
2. **Bundle Once (`src/bin/mk-fuzz-disk.rs`)**: Place the `.bhs` snapshot on a raw partition of a self-contained UEFI disk, or embed it as a `bootloader` 0.11 ramdisk in a BIOS disk when it is small (`blog_hv-fuzz-uefi.img`, `blog_hv-fuzz-bios.img`, `blog_hv-fuzz-uefi.vmdk`). On UEFI machines, `snapshot-loader.efi` reads the snapshot into RAM through the firmware's disk drivers before the kernel starts, so the kernel needs no NVMe, SATA, or filesystem driver.
3. **Fuzz Lock-Free Across Every Bare-Metal Core (`kernel/src/fuzz_os.rs` & `hypervisor/src/svm/fuzzer.rs`)**:
   - The bare-metal kernel boots directly on the AMD fuzzing machine (no live Windows or Linux OS, no active PCIe bus masters except the network card if you turn on reports, no IOMMU required, and safe COM1 probing on UART-less boards in `kernel/src/serial.rs`).
   - `kernel/src/acpi.rs` parses `RSDP -> RSDT/XSDT -> MADT` to discover all bare-metal logical CPUs and Local APIC IDs.
   - `fuzz_os.rs` maps golden guest RAM as shared read-only frames, directly where `snapshot-loader.efi` (UEFI) or the bootloader (BIOS) placed it. One zeroed frame backs every zero-filled page.
   - Each physical core owns a private `FuzzWorker<2048, 2048>` with its own read-only NPT mapped to the shared golden frames, a private 8 MiB `ScratchFramePool`, a private `VMCB`/`HSAVE`/`MSRPM`/`IOPM`, a private `XorShift64Star` mutator, and a dedicated ASID. The workers share one corpus and one record of reached code, both without locks.
   - `fuzz_os.rs` wakes Application Processors through `ap_trampoline.rs` + `INIT-SIPI-SIPI` using a `<4 GiB` `ap_boot_cr3` and runs lock-free parallel `VMRUN` fuzz loops across every core with zero spinlocks on the hot path.
   - Every worker intercepts crash exceptions (`#DE`, `#BP`, `#OF`, `#UD`, `#DF`, `#SS`, `#GP`, `#PF`), `IOIO_PROT`, `MSR_PROT`, `CPUID`, `HLT`, `SHUTDOWN`, and `VMMCALL(FUZZ_DONE)`, reports each distinct crash with its registers and full input, and resets CoW dirty pages back to golden in microseconds.

---

## Phased Implementation Roadmap

1. **Phase 1 — Host Memory & NPT Upgrades** *(Implemented & Verified)*
   - Replaced linear `BootInfoFrameAllocator` in `kernel/src/memory.rs` with a free-capable physical frame allocator supporting `FrameDeallocator`, contiguous multi-frame allocations, and `ScratchFramePool` in `hypervisor/src/utils/mod.rs`.
   - Added 2 MiB and 1 GiB page support, `identity_map_range` / `identity_map_range_2m`, on-demand huge-page splitting (`1 GiB -> 2 MiB -> 4 KiB`), `set_writable`, `remap_4k`, `unmap_4k`, `unmap_range`, `write_protect_all_leaves`, and `translate_gva_to_gpa` in `hypervisor/src/svm/paging.rs`.
2. **Phase 2 — Pass-Through VMCB & `EFER.SVME` Shadowing** *(Implemented & Verified)*
   - Added 8 KiB `Msrpm`, 12 KiB `Iopm`, and 4 KiB `XSaveArea` in `hypervisor/src/svm/vmcb.rs` plus `IA32_EFER` read/write shadowing, filtered host `CPUID` pass-through (masking `SVM`, `CPUID.1.ECX[31]`, and outer paravirtual leaves `0x4000_0000..=0x4000_FFFF`), and `ack_host_nmi` in `hypervisor/src/svm/passthrough.rs`.
   - Added `FXSAVE64`/`XSAVE64`-preserving `svm_vmrun_xsave` and live-state `svm_capture_and_launch` in `hypervisor/src/svm/vmrun.rs` using `extern "sysv64"`.
   - Added `kernel::init_hypervisor_only()` in `kernel/src/lib.rs` to release host PIC/PIT/keyboard ownership when running pass-through guests.
3. **Phase 3 — Multicore (SMP) UEFI Chainloader & Transparent OS Boot** *(Implemented & Verified)*
   - Built `uefi-loader/` (`x86_64-unknown-uefi`, using `r-efi`) with full SMP AP bring-up (`ap_trampoline.rs`, `lapic.rs`), a 48 MiB `<4 GiB` `EfiReservedMemoryType` arena, private host `CR3`/`GDT`/`IDT`/`RSP`, `GetMemoryMap` and `ExitBootServices` hooks, and 1:1 NPT isolation.
   - Verified 4-vCPU boots under nested KVM for Ubuntu 26.04.1 LTS Server, Ubuntu 26.04.1 LTS Desktop (GNOME), and Windows 11 Enterprise 25H2 (`bootmgfw.efi` -> `winload.efi` -> `ntoskrnl.exe` with all 4 vCPUs active inside AMD-V).
   - Added `src/bin/mk-uefi-disk.rs` to emit raw GPT FAT32 (`target/boot_media/blog_hv-uefi.img`) and VMware Workstation VMDK (`target/boot_media/blog_hv-uefi.vmdk`) boot media. See [VMWARE_AND_TESTING_GUIDE.md](VMWARE_AND_TESTING_GUIDE.md).
4. **Phase 4 — Multicore Snapshot Fuzzing & Architecture B Bare-Metal Fuzzer** *(Implemented & Verified)*
   - Implemented `SnapshotEngine` in `hypervisor/src/svm/snapshot.rs` with zero-copy NPT write-protection, on-demand huge-page splitting, `#NPF` Copy-on-Write page faulting, dirty-list tracking, CoW-safe `inject_guest_bytes`, `tsc_offset` restoration, ASID TLB flushing, commit-on-release, `IOIO_PROT` hardware I/O bailout, and `arm_static` for pre-mapped static snapshots.
   - Added live snapshots for multicore guests in `uefi-loader/src/runtime.rs` and `uefi-loader/src/hold.rs`, which runs only the capturing CPU until the release.
   - Implemented Architecture B: portable `.bhs` (`BLOGSNAP`) static snapshot format (`hypervisor/src/svm/static_snapshot.rs`), lock-free per-core `FuzzWorker` (`hypervisor/src/svm/fuzzer.rs`), `no_std` ACPI `MADT` SMP discovery (`kernel/src/acpi.rs`), dedicated bare-metal fuzzing OS (`kernel/src/fuzz_os.rs`), and host capture/bundling/runner CLI tools (`capture-snapshot`, `mk-fuzz-disk`, `qemu-fuzz`, `tools/ubuntu_fuzz_target.c`).
   - Verified end-to-end across all three execution tiers: `kernel/src/svm.rs` single-core snapshot demo, live 4-vCPU Ubuntu 26.04 Linux 7.0 guests (`tools/guest_snapshot_probe.c`), and Architecture B 4-core bare-metal static-snapshot fuzzing on both the synthetic parser target and a real Ring-3 Ubuntu 26.04 Linux 7.0 userland ELF snapshot (`snapshots/ubuntu_target.bhs`).
   - Extended the fuzzer for real targets: exact replay of a saved input (`qemu-fuzz --replay`, `qemu-debug`), crashes without a CPU exception (`fatal.rs`), exceptions that the guest OS handles (`--pass-exceptions`), sanitizer builds of all four targets, seeds, dictionaries, and coverage feedback (`corpus.rs`, `mutator.rs`), and reports and boot over a network (`hypervisor/src/net/`, `kernel/src/e1000e.rs`, `fuzz-collect`). The [testing guide](VMWARE_AND_TESTING_GUIDE.md#architecture-b-bare-metal-static-snapshot-fuzzing-workflow) explains each of them.
5. **Phase 5 — Interactive Hypervisor Debugging** *(Planned)*
   - Build live GDB-style kernel and userland debugging on top of the verified snapshotting facilities; see [INTERACTIVE_DEBUGGING.md](INTERACTIVE_DEBUGGING.md).
