# Windows and Linux Guest Support Architecture and Implementation

This document explains how `blog_hv` runs multicore Windows 11 and Ubuntu Linux guests under AMD-V (SVM), how it executes live and static Nested Page Table (NPT) Copy-on-Write (CoW) snapshot fuzzing, and which architectural constraints bound each mode.

## Architectural Overview

Rather than emulating a complete virtual motherboard like QEMU or KVM, `blog_hv` follows the **transparent pass-through Type-1 model** used by thin research hypervisors (`orange_slice`, `falkervisor_grilled_cheese`, `SimpleSvm`, and `SimpleVisor`). The project pairs that live OS mode with a dedicated offline fuzzing mode (Architecture B):

1. **Transparent multicore OS boot (`uefi-loader/`)**: The UEFI loader starts before `ExitBootServices`, reserves private hypervisor memory, brings all logical CPUs into AMD-V, and exposes physical motherboard hardware (or QEMU's hardware) directly to one guest OS. Windows 11 and Ubuntu Linux boot through real firmware and hardware without synthetic ACPI, PCI, disk, GPU, or timer emulators.
2. **Live NPT Copy-on-Write snapshotting (`hypervisor/src/svm/snapshot.rs`, `uefi-loader/src/hold.rs`)**: Inside a running guest, a `VMMCALL` hypercall parks sibling CPUs, write-protects guest NPT leaf pages, and executes microsecond-scale CPU and CoW RAM rollbacks before releasing the guest back to normal execution.
3. **Architecture B bare-metal static-snapshot fuzzing (`kernel/src/fuzz_os.rs`, `hypervisor/src/svm/fuzzer.rs`)**: For continuous high-speed fuzzing on physical AMD rigs, you capture a portable `.bhs` (`BLOGSNAP`) snapshot once inside QEMU or VMware and boot `blog_hv`'s bare-metal fuzzing OS directly across all physical cores—with no live guest OS, no IOMMU requirement, and lock-free per-core NPT CoW workers.

---

## Transparent Pass-Through Strategy

AMD-V passes every operation through to physical hardware unless software sets an explicit intercept bit in the Virtual Machine Control Block (VMCB). Clearing unnecessary intercepts lets the guest drive real peripherals (or QEMU's existing emulated devices) at native speed:

| Subsystem | Synthetic VMM (QEMU/Firecracker) | Transparent Pass-Through (`blog_hv`) |
| --- | --- | --- |
| Firmware | Emulates SeaBIOS or OVMF inside guest RAM | Chainloads the platform's existing UEFI boot path (`uefi-loader/`) |
| Storage and PCI | Emulates IDE, AHCI, NVMe, or VirtIO-blk | Passes physical PCIe BARs and I/O ports directly to the guest |
| Interrupts and Timers | Emulates PIC, Local APIC, I/O APIC, HPET, RTC | Clears `INTERCEPT_INTR` so the guest owns physical interrupt controllers |
| Guest RAM | Maps isolated virtual RAM with MMIO holes | Identity-maps physical memory 1:1 while unmapping hypervisor frames |
| Multi-tenancy | Runs many isolated VMs on one host | Runs one OS on the hardware (or offline `.bhs` snapshots during fuzzing) |

The hypervisor introduces intercepts only where isolation, AP bring-up, or snapshotting demands control.

---

## Six Core Hypervisor Design Pillars

Booting unmodified Windows and Linux kernels underneath AMD-V relies on six design choices implemented across `hypervisor/`, `uefi-loader/`, and `kernel/`.

### 1. Preserve Firmware Handoff Before `ExitBootServices`

The `bootloader` 0.11 crate exits UEFI boot services before jumping to `kernel_main` in `kernel/src/main.rs`, which prevents the bare-metal kernel from chainloading `\EFI\Microsoft\Boot\bootmgfw.efi` or GRUB.

`blog_hv` solves this with a dedicated UEFI application in `uefi-loader/` (`x86_64-unknown-uefi`, using `r-efi`) that runs prior to `ExitBootServices`:

- It allocates a 48 MiB `EfiReservedMemoryType` arena below 4 GiB plus a 4 KiB `<1 MiB` AP trampoline page.
- It builds private host page tables (`host_cr3`), GDT, and IDT (including an IDT vector-2 `iretq` handler for `ack_host_nmi`).
- It captures live CPU state into the VMCB, enters AMD-V guest mode through `svm_capture_and_launch`, hooks `GetMemoryMap` and `ExitBootServices`, and chainloads Ubuntu Linux or Windows 11 inside guest mode.

### 2. Release Host Device Ownership

In `kernel/src/lib.rs`, `kernel::init()` initializes the 8259 PIC (`PICS`) and enables host PIT timer and PS/2 keyboard interrupts (`kernel/src/interrupts.rs`) for standalone kernel demos. Transparently virtualized guests must own those controllers themselves.

`kernel::init_hypervisor_only()` skips host PIC, PIT, and keyboard setup, while `uefi-loader/` never takes ownership of guest interrupt controllers. Because `#VMEXIT` handlers run with `GIF = 0`, the hypervisor needs no host timer interrupts and reserves only COM1 serial for out-of-band telemetry.

### 3. Configure VMCB Intercepts for Pass-Through

In `hypervisor/src/svm/passthrough.rs`, pass-through VMCB initialization keeps intercepts minimal:

- It clears `intercept_exceptions`, `intercept1::INTR`, `intercept1::HLT`, and `intercept1::IOIO_PROT`, so the guest handles exceptions, hardware IRQs, idle halts, and port I/O directly.
- It keeps `intercept2::VMRUN` (mandatory under AMD-V) and `intercept2::VMMCALL` (the `BLOGHV` hypercall channel).
- It intercepts `CPUID`, forwards host `__cpuid_count(leaf, subleaf)` results to the guest, and clears `CPUID Fn8000_0001_ECX[SVM]` (bit 2), `CPUID.1.ECX[31]` (hypervisor present), the TSC-deadline timer bit, and outer paravirtual leaves (`0x4000_0000..=0x4000_FFFF`). Hiding SVM prevents Windows (Hyper-V/VBS) and Linux (KVM) from enabling nested virtualization inside the guest.

### 4. Shadow `IA32_EFER.SVME` Through `MSRPM`

AMD-V requires guest `EFER.SVME` (bit 12) to stay `1` on every `VMRUN`; clearing it causes `VMEXIT_INVALID` (`-1`). Both Linux and Windows rewrite `IA32_EFER` during boot (`LME | NXE | SCE`) with bit 12 cleared.

`hypervisor/src/svm/vmcb.rs` provides an 8 KiB `Msrpm` structure that `vmcb.control.msrpm_base_pa` points to with `intercept1::MSR_PROT` enabled. Pass-through mode leaves every MSR unintercepted except `IA32_EFER` (`0xC000_0080`) and x2APIC ICR (`0x830`) during AP bring-up:

- On `WRMSR` to `IA32_EFER`: the handler validates reserved bits, forces bit 12 (`SVME`) to `1` in `vmcb.save.efer`, and advances `RIP`.
- On `RDMSR` from `IA32_EFER`: the handler masks bit 12 out so the guest observes the exact value it wrote.

### 5. Isolate Hypervisor Physical Memory

Two layers protect hypervisor code, stacks, `HSAVE`, `VMCB`, `MSRPM`, and NPT frames from guest corruption:

- **Firmware memory-map reservation**: `uefi-loader/src/memmap.rs` hooks `GetMemoryMap` and reports the 48 MiB hypervisor arena and `<1 MiB` trampoline page as `EfiReservedMemoryType` so the guest OS never allocates them.
- **1:1 Nested Paging (`NP_ENABLE = 1`)**: `hypervisor/src/svm/paging.rs` supports 4 KiB, 2 MiB, and 1 GiB pages, identity-maps physical RAM and MMIO ranges (`PTE_PRESENT | PTE_WRITABLE | PTE_USER`), splits huge pages on demand (`1 GiB -> 2 MiB -> 4 KiB`), and unmaps every hypervisor-owned frame. Hardware enforces isolation even against buggy or hostile guest code.

### 6. Preserve Guest FPU, SSE, and AVX State

Windows and Linux use `XMM`/`YMM` registers across both kernel and user code. In `hypervisor/src/svm/vmrun.rs`, `svm_vmrun_xsave` and `svm_capture_and_launch` (using `extern "sysv64"`) save and restore a 4 KiB-aligned `XSaveArea` (`FXSAVE64`/`XSAVE64`) alongside general-purpose registers and `VMSAVE`/`VMLOAD` segment state across every `VMRUN`. Live snapshots in `uefi-loader/src/hold.rs` and static snapshots in `hypervisor/src/svm/static_snapshot.rs` also preserve extended vector state, protection keys, and hardware debug registers.

---

## Multi-Core (SMP) Bring-Up and Live Snapshotting

`uefi-loader/` boots multi-core Ubuntu and Windows guests natively up to 16 logical CPUs (`MAX_VCPUS = 16`):

- **Topology discovery**: Before `ExitBootServices`, `uefi-loader` queries `EFI_MP_SERVICES_PROTOCOL` to enumerate logical processors and APIC IDs, allocating per-vCPU `HSAVE`, host/guest `VMCB`, 64 KiB host stacks, and `VcpuRuntime` slots inside the 48 MiB reserved arena.
- **Cold and warm AP bring-up**: `uefi-loader` installs a position-independent 16/32/64-bit trampoline in the `<1 MiB` reserved page (`hypervisor/src/svm/ap_trampoline.rs`), unmaps xAPIC `0xFEE0_0000` in NPT, and traps `MSR_X2APIC_ICR` (`0x830`) in `MSRPM`. Cold APs redirect their first `SIPI` to the trampoline and enter AMD-V guest mode at the OS's real-mode vector (`VV:0000`). Already-virtualized APs receive a virtual `INIT` delivered over an edge-triggered NMI (avoiding AMD-V's latched hardware `INIT` loop), retire the physical NMI through `HostDescriptorTables.idt[2]` (`ack_host_nmi`), and re-initialize their VMCB on the OS's `SIPI`. Once every post-`ExitBootServices` AP enables `EFER.LME`, `blog_hv` restores 1:1 xAPIC pass-through at `0xFEE0_0000`.
- **Sibling-CPU parking during live snapshots (`uefi-loader/src/hold.rs`)**: From `SNAPSHOT_CAPTURE` to `SNAPSHOT_RELEASE`, only the capturing CPU executes guest code. The hypervisor parks every sibling CPU with a host-internal NMI while external interrupts stay pending in the local APIC. If the guest touches a device, executes `HLT` or `MWAIT`, exceeds about two seconds in one iteration, or holds the snapshot longer than about ten seconds total, the hypervisor ends the snapshot early; the guest keeps its current memory, all CPUs resume, and the next `SNAPSHOT_RESTORE` returns `u64::MAX`.

---

## NPT Copy-on-Write Snapshot Engine

`SnapshotEngine` (`hypervisor/src/svm/snapshot.rs`) drives both live pass-through snapshots (`uefi-loader/`) and static bare-metal fuzzing (`kernel/src/fuzz_os.rs`):

### Snapshot Capture

1. Save `Vmcb` (4 KiB), `GuestRegisters` (112 bytes), `XSaveArea`, non-VMCB live registers, and baseline `IA32_TSC`.
2. Walk the guest's NPT root (`N_CR3`) and clear `PTE_WRITABLE` on every guest RAM leaf page. All guest RAM now serves as a read-only golden image with zero upfront page duplication.

### Copy-on-Write Execution (`#NPF`)

1. Inject the mutated input into the target's guest virtual buffer by walking guest `CR3` and NPT (`translate_gva_to_gpa`).
2. Enter the guest via `VMRUN`.
3. When the guest writes to a read-only NPT page, AMD-V raises `#NPF` (`exit_code::NPF = 0x400`) with the write bit set in `exit_info_1` and the faulting GPA in `exit_info_2`.
4. Split 1 GiB or 2 MiB leaf entries down to 4 KiB on demand, pop a 4 KiB scratch frame from `ScratchFramePool`, copy the golden page into it, remap that single NPT entry to `(scratch_hpa, PTE_PRESENT | PTE_WRITABLE | PTE_USER)`, push `(gpa, original_hpa, scratch_hpa)` onto the dirty list, and resume `VMRUN`.

### Microsecond Reset Loop

When an iteration hits a stop condition (`VMMCALL(FUZZ_DONE)`, crash exception, fatal address, timeout, or gap):

1. Walk the dirty list, revert modified NPT entries back to `(original_hpa, read-only)`, and return scratch frames to the pool. In Architecture B fuzzing, hot pages dirtied across consecutive runs stay mapped and copy golden bytes back in place.
2. Set `vmcb.control.tlb_control` to flush guest ASID translations (`3` when the CPU supports `FlushByAsid`, `1` otherwise).
3. Restore `Vmcb`, `GuestRegisters`, and `XSaveArea`, and recompute `vmcb.control.tsc_offset` so guest `RDTSC` restarts at the captured timestamp.
4. Inject the next mutated input and resume `VMRUN`.

---

## Architecture B: Dedicated Bare-Metal Static-Snapshot Fuzzing OS

Live pass-through snapshotting verifies real guests on real hardware, yet running a continuous fuzzing rig underneath a live Windows or Linux host still carries bare-metal hazards: Secure Boot and BitLocker conflicts, live PCIe DMA without an AMD-Vi IOMMU, disk state divergence, and cross-core synchronization overhead.

Architecture B eliminates those hazards by separating snapshot capture from bare-metal fuzzing:

1. **Capture once (`src/bin/capture-snapshot.rs` and `src/bin/qemu-capture.rs`)**: Boot a prepared Ubuntu 26.04 or Windows 11 guest in QEMU (or attach to any QEMU monitor socket), lock the target working set in RAM, pause at target entry, and export CPU state (`RIP`, `RSP`, GPRs, `CR0..CR4`, `EFER`, segments, `GDTR`/`IDTR`, `XSAVE`, and non-VMCB MSRs from QEMU's migration stream) plus sparse guest physical RAM into a portable `.bhs` (`BLOGSNAP` v2) file (`hypervisor/src/svm/static_snapshot.rs`).
2. **Bundle or serve once (`src/bin/mk-fuzz-disk.rs`)**: Write the `.bhs` file to a raw partition on a self-contained UEFI disk (supporting snapshots larger than 4 GiB), embed small snapshots (`<= 512 MiB`) into a legacy BIOS disk, emit a VMware VMDK, or stage HTTP network-boot files for `fuzz-collect --serve`. On UEFI systems, `snapshot-loader.efi` reads the snapshot into RAM through firmware disk or HTTP drivers before handing off to the kernel, so the kernel needs no NVMe, SATA, or filesystem driver.
3. **Fuzz lock-free across every physical core (`kernel/src/fuzz_os.rs` and `hypervisor/src/svm/fuzzer.rs`)**:
   - The bare-metal kernel boots directly on the AMD machine with no live guest OS, no IOMMU requirement, safe COM1 probing on UART-less boards (`kernel/src/serial.rs`), and no active PCIe bus masters except the Intel 82574L (`e1000e`) NIC when you enable UDP reporting.
   - `kernel/src/acpi.rs` parses `RSDP -> RSDT/XSDT -> MADT` to discover all physical cores and Local APIC IDs.
   - `fuzz_os.rs` maps golden RAM directly from the preloaded chunks into shared read-only frames and backs every zero-filled page with one shared zero frame.
   - Each core owns a private `FuzzWorker<2048, 2048>` with its own NPT pointing to the shared golden frames, a private 8 MiB `ScratchFramePool`, private `VMCB`/`HSAVE`/`MSRPM`/`IOPM`, a private `XorShift64Star` mutator, and a dedicated ASID. Workers share a lock-free corpus and coverage table (`corpus.rs`, `mutator.rs`).
   - `fuzz_os.rs` wakes Application Processors through `ap_trampoline.rs` and `INIT-SIPI-SIPI` using a `<4 GiB` `ap_boot_cr3`, then runs parallel `VMRUN` fuzz loops with zero spinlocks on the hot path.
   - Workers detect CPU crash exceptions (`#DE`, `#BP`, `#OF`, `#UD`, `#DF`, `#SS`, `#GP`, `#PF`), optional guest-OS-handled exceptions (`--pass-exceptions`, `exceptions.rs`), non-exception fatal routines (`fatal.rs`: `abort`, `panic`, `oops`, `KeBugCheckEx`, `__fastfail`, `UnhandledExceptionFilter`, `vfs_coredump`), sanitizer reports, and execution gaps (`mmio_bail`, `io_bail`, `idle`, `timeouts`, `dirty_limit`, `exit_limit`, `unsupported`).

---

## Critical Caveats and Failure Modes

Combining transparent pass-through virtualization with snapshotting creates specific boundaries that `blog_hv` addresses directly:

1. **Live PCIe DMA corrupts golden RAM**: NPT guards CPU accesses, not bus-mastering PCIe DMA. Architecture B removes all live pass-through devices during fuzzing; in live pass-through mode (`uefi-loader/src/hold.rs`), `SNAPSHOT_RELEASE` writes back only bytes the guest changed so concurrent disk completions survive beside them.
2. **Disk and filesystem state divergence**: Rolling back RAM does not undo sectors already written to a disk. Both fuzzing modes enable `IOIO_PROT` and bail out on device I/O; live mode ends the snapshot early if the guest accesses hardware before release.
3. **External interrupts and watchdog timers**: Live IRQs break determinism, and abrupt wall-clock leaps trigger watchdogs (`CLOCK_WATCHDOG_TIMEOUT`, `DPC_WATCHDOG_VIOLATION`). Live snapshots mask external interrupts until release, hide the TSC-deadline timer in `CPUID`, enforce per-iteration (~2 s) and total (~10 s) limits, and adjust `vmcb.control.tsc_offset` on every restore.
4. **Paged-out guest memory**: Windows and Linux trim cold pages to swap or pagefiles. Target harnesses run a warm-up pass and lock memory (`mlockall` / `VirtualLock`) before capture; full-RAM captures (`--full` / `--sanitize`) keep OS pages resident so `--pass-exceptions` can resolve benign faults inside the snapshot.
5. **QEMU TCG vs. nested KVM and bare-metal AMD hardware**: QEMU TCG's default `qemu64` CPU advertises `SVM=true`, `NPT=false`, and `NRIP_SAVE=false`. Running NPT paths under TCG requires `-cpu qemu64,+npt`, and `Vm::advance_rip` (`hypervisor/src/svm/mod.rs`) keeps explicit instruction-length fallbacks whenever `NRIP_SAVE` is absent.

---

## Phased Implementation Status

1. **Phase 1 — Host Memory and NPT Upgrades** *(Implemented and Verified)*
   - Replaced linear `BootInfoFrameAllocator` in `kernel/src/memory.rs` with a free-capable physical frame allocator supporting `FrameDeallocator`, contiguous multi-frame allocations, and `ScratchFramePool` (`hypervisor/src/utils/mod.rs`).
   - Added 2 MiB and 1 GiB page support, `identity_map_range` / `identity_map_range_2m`, on-demand huge-page splitting (`1 GiB -> 2 MiB -> 4 KiB`), `set_writable`, `remap_4k`, `unmap_4k`, `unmap_range`, `write_protect_all_leaves`, and `translate_gva_to_gpa` (`hypervisor/src/svm/paging.rs`).
2. **Phase 2 — Pass-Through VMCB and `EFER.SVME` Shadowing** *(Implemented and Verified)*
   - Added 8 KiB `Msrpm`, 12 KiB `Iopm`, and 4 KiB `XSaveArea` (`hypervisor/src/svm/vmcb.rs`), plus `IA32_EFER` read/write shadowing, filtered host `CPUID` pass-through, and `ack_host_nmi` (`hypervisor/src/svm/passthrough.rs`).
   - Added `FXSAVE64`/`XSAVE64`-preserving `svm_vmrun_xsave` and live-state `svm_capture_and_launch` (`hypervisor/src/svm/vmrun.rs`).
   - Added `kernel::init_hypervisor_only()` (`kernel/src/lib.rs`) to release host PIC/PIT/keyboard ownership.
3. **Phase 3 — Multicore (SMP) UEFI Chainloader and Transparent OS Boot** *(Implemented and Verified)*
   - Built `uefi-loader/` (`x86_64-unknown-uefi`, using `r-efi`) with SMP AP bring-up (`ap_trampoline.rs`, `lapic.rs`), a 48 MiB `<4 GiB` `EfiReservedMemoryType` arena, private host `CR3`/`GDT`/`IDT`/`RSP`, `GetMemoryMap` and `ExitBootServices` hooks, and 1:1 NPT isolation.
   - Verified 4-vCPU boots under nested KVM for Ubuntu 26.04.1 LTS Server, Ubuntu 26.04.1 LTS Desktop (GNOME), and Windows 11 Enterprise 25H2 (`bootmgfw.efi` -> `winload.efi` -> `ntoskrnl.exe`).
   - Added `src/bin/mk-uefi-disk.rs` to generate raw GPT FAT32 (`target/boot_media/blog_hv-uefi.img`) and VMware VMDK (`target/boot_media/blog_hv-uefi.vmdk`) boot media.
4. **Phase 4 — Multicore Snapshot Fuzzing and Architecture B Bare-Metal Fuzzer** *(Implemented and Verified)*
   - Implemented `SnapshotEngine` (`hypervisor/src/svm/snapshot.rs`) and live multicore CPU parking (`uefi-loader/src/hold.rs`, `uefi-loader/src/runtime.rs`).
   - Built Architecture B: `.bhs` v2 format (`static_snapshot.rs`), `snapshot-loader.efi` disk and HTTP loader, ACPI `MADT` core discovery (`kernel/src/acpi.rs`), bare-metal `fuzz_os.rs`, and lock-free `FuzzWorker` (`fuzzer.rs`).
   - Added full parser-fuzzing workflows across all four targets (`linux-user`, `linux-kernel`, `windows-user`, `windows-kernel`): automated capture (`qemu-capture`), live rollback testing (`qemu-live-test`), exact crash replay (`qemu-fuzz --replay`), interactive GDB replay (`qemu-debug`), non-exception fatal crash detection (`fatal.rs`), guest OS exception forwarding (`exceptions.rs`), sanitizers (`--sanitize`, `build-kasan-kernel`), seeds, dictionaries, and coverage feedback (`corpus.rs`, `mutator.rs`), plus UDP reporting and HTTP network boot (`hypervisor/src/net/`, `kernel/src/e1000e.rs`, `fuzz-collect`). See [VMWARE_AND_TESTING_GUIDE.md](VMWARE_AND_TESTING_GUIDE.md#architecture-b-bare-metal-static-snapshot-fuzzing-workflow).
5. **Phase 5 — Interactive Hypervisor Debugging** *(Planned)*
   - Implement live ring `-1` GDB debugging on top of the snapshotting primitives; see [INTERACTIVE_DEBUGGING.md](INTERACTIVE_DEBUGGING.md).
