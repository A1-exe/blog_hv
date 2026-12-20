# blog_hv

`blog_hv` implements an AMD-V (SVM) hypervisor from scratch in Rust on top of a bare-metal x86-64 kernel based on [blog_os](https://os.phil-opp.com/).

## Repository Layout

- **`hypervisor/`** ([blog_hv_vmm](https://github.com/A1-exe/blog_hv_vmm)): Standalone `no_std` AMD-V library providing SVM capability detection, 4 KiB-aligned VMCB structures, 8 KiB `MSRPM` (`IA32_EFER.SVME` shadowing and x2APIC ICR trapping), 12 KiB `IOPM`, 4-level guest and nested page tables (4 KiB, 2 MiB, and 1 GiB pages with on-demand huge-page splitting), `FXSAVE`/`XSAVE`-preserving `VMRUN` routines, transparent pass-through VMCB setup, a `<1 MiB` 16/32/64-bit AP startup trampoline (`ap_trampoline.rs`), xAPIC/x2APIC decoding and host NMI helpers (`lapic.rs`), an NPT Copy-on-Write snapshot engine (`snapshot.rs`), the `.bhs` (`BLOGSNAP`) static snapshot format (`static_snapshot.rs`), and the lock-free per-core fuzzing worker (`fuzzer.rs`).
- **`kernel/`** ([blog_hv_kernel](https://github.com/A1-exe/blog_hv_kernel)): Bare-metal x86-64 host OS and Architecture B static-snapshot fuzzer. When a `.bhs` (`BLOGSNAP`) ramdisk accompanies the kernel, `fuzz_os.rs` discovers physical cores through ACPI `MADT` (`acpi.rs`), loads sparse golden RAM once into shared immutable frames, boots all Application Processors through `ap_trampoline.rs`, and runs independent lock-free NPT Copy-on-Write fuzz loops across every core. Without a ramdisk, the kernel runs the single-core AMD-V verification demos (`CPUID`, `VMMCALL`, `HLT`, and live NPT CoW snapshotting). The driver in `e1000e.rs` sends reports over an Intel 82574L network card.
- **`uefi-loader/`**: Transparent multicore (SMP) Type-1 AMD-V UEFI chainloader (`x86_64-unknown-uefi`, using `r-efi`) that discovers logical CPUs via `EFI_MP_SERVICES_PROTOCOL`, reserves a 48 MiB `EfiReservedMemoryType` arena below 4 GiB plus a `<1 MiB` AP trampoline page, builds isolated private host page tables (`host_cr3`) and GDT/IDT (including an IDT vector-2 `iretq` handler for `ack_host_nmi`), hooks `GetMemoryMap` and `ExitBootServices`, traps `INIT-SIPI-SIPI` so every Application Processor boots inside AMD-V, stops every other CPU while a live snapshot is active, and chainloads Ubuntu Linux or Windows 11. A second program, `snapshot-loader.efi`, loads a snapshot of any size from a disk or over HTTP and starts the fuzzing OS.
- **`src/bin/`**: Host CLI tools covering both hypervisor modes:
  - Architecture B bare-metal fuzzing tools: `capture-snapshot` (captures `.bhs` static snapshots from a running QEMU guest or generates the synthetic demo target), `mk-fuzz-disk` (bundles `kernel` + `.bhs` ramdisk into bootable UEFI/BIOS disk images and VMware VMDK, or into files for a network boot), `qemu-fuzz` (boots the bare-metal fuzzing OS across multiple cores with zero guest OS disks), and `fuzz-collect` (receives crashes and statistics from fuzzing machines over the network and serves their network boot).
  - Automated guest tests: `qemu-capture` (boots a guest, starts a bundled target, and captures it), `qemu-live-test` (runs the live rollback probe under the hypervisor), `qemu-debug` (replays one input in an interactive guest with a GDB server), and `build-kasan-kernel` (builds the Linux kernel for sanitized `linux-kernel` captures).
  - Live OS runners and UEFI boot media builders: `qemu-bios`, `qemu-uefi`, `qemu-win11`, `qemu-ubuntu`, `mk-uefi-disk`, and `mk-fat-img`.
- **`tools/`**: Userland and Ring-0 kernel fuzzing targets and snapshot probes:
  - Architecture B userland targets: `tools/ubuntu_fuzz_target.c` and `tools/win_fuzz_target.c`. `tools/start_target.cmd` starts the Windows one, with page heap if asked.
  - Headers that all targets share: `tools/bloghv_coverage.h` (tells the fuzzer which code an input reached) and `tools/bloghv_sanitizer.h` (hands a sanitizer's report to the fuzzer). `tools/test_inputs/` holds one input per test case.
  - Architecture B + live Ring-0 Linux kernel module demo: `tools/linux_kernel_fuzz_target/` (`bloghv_kfuzz_demo.c`, `Makefile`).
  - Architecture B + live Ring-0 Windows 11 WDM kernel driver demo: `tools/win_kernel_fuzz_target/` (`bloghv_wkfuzz.c`, `bloghv_wkfuzz_ioctl.h`, `vmmcall_msvc.asm`, `trigger_wkfuzz.c`, `start_driver.cmd`, `Makefile`, `build_wdk.cmd`).
  - Live pass-through userland snapshot probes (`tools/guest_snapshot_probe.c`, `tools/win_snapshot_probe.c`), unattended install templates (`tools/unattend/`), and `tools/build_boot_media.sh`.
- **`images/`** *(gitignored)*: Pre-installed golden `.qcow2` base images (`ubuntu-26.04-server-golden.qcow2`, `ubuntu-26.04-desktop-golden.qcow2`, and `windows-11-eval-golden.qcow2`), each tagged with an internal `golden` snapshot. `images/overlays/` holds the guest disks of `qemu-capture` and `qemu-live-test`.
- **`snapshots/`** *(gitignored)*: Portable `.bhs` (`BLOGSNAP`) static snapshot files captured for Architecture B bare-metal fuzzing.
- **`docs/GUEST_OS_IMPLEMENTATION.md`**: Architecture and implementation status for multicore Windows and Linux booting and NPT Copy-on-Write snapshotting.
- **`docs/VMWARE_AND_TESTING_GUIDE.md`**: Step-by-step guide for building UEFI boot media, booting golden images or ISOs in QEMU (nested KVM or TCG) and VMware Workstation, and running live snapshot probes.
- **`docs/INTERACTIVE_DEBUGGING.md`**: Functional specification for live, GDB-style kernel and userland debugging (planned after snapshotting).

## Prerequisites

Install the following host tools before building `blog_hv`:

- **Rust via `rustup`**: [rust-toolchain.toml](rust-toolchain.toml) selects the `nightly` channel along with the `x86_64-unknown-none` and `x86_64-unknown-uefi` targets, `rust-src`, and `llvm-tools-preview`. When you invoke Cargo, `rustup` installs these components automatically, while [.cargo/config.toml](.cargo/config.toml) enables the unstable `bindeps` feature (`-Z bindeps`).
- **Host C toolchain (`cc`)**: Cargo build scripts need a native C compiler and linker. Install `build-essential` on Debian or Ubuntu (`sudo apt update && sudo apt install -y build-essential`).
- **QEMU (`qemu-system-x86_64` and `qemu-img`)**: The runner binaries boot disk images inside QEMU, and `mk-uefi-disk` converts raw GPT images to VMware VMDK format. Debian and Ubuntu provide these tools in `qemu-system-x86` and `qemu-utils`.
- **OVMF (`ovmf`)**: Every UEFI runner loads this firmware from `/usr/share/OVMF`. Install all three packages with `sudo apt install -y qemu-system-x86 qemu-utils ovmf`.
- **Git submodules**: Clone the repository with `git clone --recursive`, or populate `kernel/` and `hypervisor/` afterward using `git submodule update --init --recursive`.

## Running and Testing

Run the hypervisor unit test suite (paging, `MSRPM`/`IOPM`, `EFER.SVME` shadowing, `CPUID` filtering, and NPT Copy-on-Write snapshotting):

```sh
cargo test --manifest-path hypervisor/Cargo.toml
```

Run the Architecture B bare-metal static-snapshot fuzzer across 4 cores in QEMU (zero guest OS disks, lock-free per-core NPT CoW execution):

```sh
# Built-in buggy parser demo target
cargo run --bin qemu-fuzz -- --demo --smp 4

# Any captured .bhs static snapshot (such as an Ubuntu 26.04 or Windows 11 userland target)
cargo run --bin qemu-fuzz -- --snapshot snapshots/ubuntu_target.bhs --smp 4
```

Capture the bundled targets (`linux-user`, `linux-kernel`, `windows-user`, `windows-kernel`), check a fuzzing run, and test live rollback under the hypervisor:

```sh
cargo run --bin qemu-capture -- --target windows-user
cargo run --bin qemu-fuzz -- --snapshot snapshots/win11_user_target.bhs --check
cargo run --bin qemu-live-test -- --target windows-user
```

Build a target with sanitizers, so that silent memory errors and integer overflows count as crashes (`build-kasan-kernel` first, for `linux-kernel` only):

```sh
cargo run --bin qemu-capture -- --target linux-user --sanitize
cargo run --bin qemu-fuzz -- --snapshot snapshots/ubuntu_target_3g_sanitized.bhs --check
```

Fuzz your own parser: put a call to it into the marked function of a harness, build its files in with `--with`, and start from sample files and a dictionary. The target reports which code each input reached, and the fuzzer builds on the inputs that reached something new:

```sh
cargo run --bin qemu-capture -- --target linux-user --sanitize --max-input 1024 --with mylib/parser.c --with mylib/parser.h --out snapshots/mylib.bhs
cargo run --bin qemu-fuzz -- --snapshot snapshots/mylib.bhs --seeds mylib/samples --dict mylib/format.dict
```

Replay a crash that the fuzzer saved, first in the fuzzer and then in an interactive guest with a GDB server on port 1234:

```sh
cargo run --bin qemu-fuzz -- --snapshot snapshots/win11_user_target.bhs --replay target/crashes/win11_user_target/<crash>.bin
cargo run --bin qemu-debug -- --target windows-user --input target/crashes/win11_user_target/<crash>.bin
```

`qemu-capture` and `qemu-live-test` need guest disks that a fresh clone lacks. [Guest Disks for the Automated Tools](docs/VMWARE_AND_TESTING_GUIDE.md#guest-disks-for-the-automated-tools) explains how to create them.

Build flashable bare-metal USB (`target/boot_media/blog_hv-fuzz-uefi.img` and `blog_hv-fuzz-bios.img`) and VMware (`blog_hv-fuzz-uefi.vmdk`) fuzzing images for a dedicated AMD rig:

```sh
cargo run --bin mk-fuzz-disk -- --snapshot snapshots/ubuntu_target.bhs
```

Send crashes and statistics to another computer as well. The traffic has neither encryption nor a login, so use it on an isolated network only:

```sh
cargo run --bin fuzz-collect -- --bind 127.0.0.1:8437 --snapshot snapshots/ubuntu_target.bhs
cargo run --bin qemu-fuzz -- --snapshot snapshots/ubuntu_target.bhs --report-port 8437
```

Boot a fuzzing machine over the network, without any disk. The guide explains the DHCP server that a real machine needs; QEMU brings its own:

```sh
cargo run --bin mk-fuzz-disk -- --snapshot snapshots/ubuntu_target.bhs --netboot 10.0.2.2:8437
cargo run --bin fuzz-collect -- --bind 127.0.0.1:8437 --serve target/netboot
cargo run --bin qemu-fuzz -- --snapshot snapshots/ubuntu_target.bhs --netboot target/netboot
```

Build and boot the bare-metal kernel demo without a ramdisk (runs basic AMD-V execution and live NPT CoW snapshot verification). Both runners use QEMU's software emulator (TCG) with nested paging enabled, so they need neither KVM nor an AMD processor:

```sh
cargo run --bin qemu-bios
# or
cargo run --bin qemu-uefi
```

Boot the pre-installed golden Windows 11 or Ubuntu 26.04 Desktop image underneath `blog_hv`'s multicore Type-1 UEFI hypervisor in QEMU (uses 4 vCPUs on KVM and attaches `-snapshot` by default, so QEMU discards every change):

```sh
cargo run --bin qemu-win11 -- --golden
cargo run --bin qemu-ubuntu -- --golden
# Or boot the Ubuntu 26.04 Server golden image directly:
cargo run --bin qemu-ubuntu -- --no-iso --disk images/ubuntu-26.04-server-golden.qcow2 -- -snapshot
```

To keep your changes, write them to an overlay of your own:

```sh
qemu-img create -f qcow2 -F qcow2 -b "$(pwd)/images/windows-11-eval-golden.qcow2" work-win11.qcow2
cargo run --bin qemu-win11 -- --no-iso --disk work-win11.qcow2
```

`--golden --writable` changes the golden image itself. That corrupts every overlay on top of it, so the runner refuses if `images/overlays/` contains one.

Boot the raw installation ISOs directly underneath `blog_hv`:

```sh
cargo run --bin qemu-win11
cargo run --bin qemu-ubuntu
```

Build only the UEFI boot disk (`target/boot_media/blog_hv-uefi.img` and `target/boot_media/blog_hv-uefi.vmdk`) for VMware Workstation:

```sh
cargo run --bin mk-uefi-disk
```

See [docs/VMWARE_AND_TESTING_GUIDE.md](docs/VMWARE_AND_TESTING_GUIDE.md) for full QEMU and VMware Workstation instructions plus live in-guest snapshotting probes.

## Roadmap and Vision

`blog_hv` combines two complementary AMD-V execution modes inspired by `orange_slice`, `falkervisor_grilled_cheese`, `SimpleSvm`, and `SimpleVisor`:

- **Transparent Type-1 OS Booting (`uefi-loader/`)**: Chainloads multi-core Linux and Windows directly on real platform hardware (or QEMU's existing hardware) with minimal VMCB intercepts, avoiding full motherboard and device emulation.
- **Architecture B Dedicated Bare-Metal Snapshot Fuzzing (`kernel/src/fuzz_os.rs`)**: Separates target capture from bare-metal fuzzing. You capture a portable `.bhs` static snapshot once inside QEMU or VMware, bundle it into `blog_hv`'s bare-metal kernel, and boot directly on an AMD fuzzing rig with zero live guest OS, zero PCIe DMA, zero IOMMU requirement, and lock-free per-core NPT Copy-on-Write fuzz loops.
- **Interactive Hypervisor Debugging** *(next milestone)*: Attaches a standard GDB client over a host-only transport to inspect, patch, step, and checkpoint a live running guest without in-guest agents.

See [docs/GUEST_OS_IMPLEMENTATION.md](docs/GUEST_OS_IMPLEMENTATION.md) for the OS bring-up and snapshotting roadmap, and [docs/INTERACTIVE_DEBUGGING.md](docs/INTERACTIVE_DEBUGGING.md) for the interactive debugging specification.
