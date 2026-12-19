# blog_hv

`blog_hv` implements an AMD-V (SVM) hypervisor from scratch in Rust on top of a bare-metal x86-64 kernel based on [blog_os](https://os.phil-opp.com/).

## Repository Layout

- **`hypervisor/`** ([blog_hv_vmm](https://github.com/A1-exe/blog_hv_vmm)): Standalone `no_std` AMD-V library providing SVM capability detection, 4 KiB-aligned VMCB structures, 8 KiB `MSRPM` (`IA32_EFER.SVME` shadowing and x2APIC ICR trapping), 12 KiB `IOPM`, 4-level guest and nested page tables (4 KiB, 2 MiB, and 1 GiB pages with on-demand huge-page splitting), `FXSAVE`/`XSAVE`-preserving `VMRUN` routines, transparent pass-through VMCB setup, a `<1 MiB` 16/32/64-bit AP startup trampoline (`ap_trampoline.rs`), xAPIC/x2APIC decoding and host NMI helpers (`lapic.rs`), an NPT Copy-on-Write snapshot engine (`snapshot.rs`), the `.bhs` (`BLOGSNAP`) static snapshot format (`static_snapshot.rs`), and the lock-free per-core fuzzing worker (`fuzzer.rs`).
- **`kernel/`** ([blog_hv_kernel](https://github.com/A1-exe/blog_hv_kernel)): Bare-metal x86-64 host OS and Architecture B static-snapshot fuzzer. When a `.bhs` (`BLOGSNAP`) ramdisk accompanies the kernel, `fuzz_os.rs` discovers physical cores through ACPI `MADT` (`acpi.rs`), loads sparse golden RAM once into shared immutable frames, boots all Application Processors through `ap_trampoline.rs`, and runs independent lock-free NPT Copy-on-Write fuzz loops across every core. Without a ramdisk, the kernel runs the single-core AMD-V verification demos (`CPUID`, `VMMCALL`, `HLT`, and live NPT CoW snapshotting).
- **`uefi-loader/`**: Transparent multicore (SMP) Type-1 AMD-V UEFI chainloader (`x86_64-unknown-uefi`, using `r-efi`) that discovers logical CPUs via `EFI_MP_SERVICES_PROTOCOL`, reserves a 48 MiB `EfiReservedMemoryType` arena below 4 GiB plus a `<1 MiB` AP trampoline page, builds isolated private host page tables (`host_cr3`) and GDT/IDT (including an IDT vector-2 `iretq` handler for `ack_host_nmi`), hooks `GetMemoryMap` and `ExitBootServices`, traps `INIT-SIPI-SIPI` so every Application Processor boots inside AMD-V, coordinates NMI-rendezvous SMP snapshots, and chainloads Ubuntu Linux or Windows 11.
- **`src/bin/`**: Host CLI tools covering both hypervisor modes:
  - Architecture B bare-metal fuzzing tools: `capture-snapshot` (captures `.bhs` static snapshots from a running QEMU guest or generates the synthetic demo target), `mk-fuzz-disk` (bundles `kernel` + `.bhs` ramdisk into bootable UEFI/BIOS disk images and VMware VMDK), and `qemu-fuzz` (boots the bare-metal fuzzing OS across multiple cores with zero guest OS disks).
  - Live OS runners and UEFI boot media builders: `qemu-bios`, `qemu-uefi`, `qemu-win11`, `qemu-ubuntu`, `mk-uefi-disk`, and `mk-fat-img`.
- **`tools/`**: In-guest live snapshot verification probes for Linux (`tools/guest_snapshot_probe.c`) and Windows 11 (`tools/win_snapshot_probe.c`), a real Linux userland Architecture B fuzz target (`tools/ubuntu_fuzz_target.c`), unattended install templates (`tools/unattend/`), and `tools/build_boot_media.sh`.
- **`images/`** *(gitignored)*: Pre-installed golden `.qcow2` base images (`ubuntu-26.04-server-golden.qcow2`, `ubuntu-26.04-desktop-golden.qcow2`, and `windows-11-eval-golden.qcow2`), each tagged with an internal `golden` snapshot.
- **`snapshots/`** *(gitignored)*: Portable `.bhs` (`BLOGSNAP`) static snapshot files captured for Architecture B bare-metal fuzzing.
- **`docs/GUEST_OS_IMPLEMENTATION.md`**: Architecture and implementation status for multicore Windows and Linux booting and NPT Copy-on-Write snapshotting.
- **`docs/VMWARE_AND_TESTING_GUIDE.md`**: Step-by-step guide for building UEFI boot media, booting golden images or ISOs in QEMU (nested KVM or TCG) and VMware Workstation, and running live snapshot probes.
- **`docs/INTERACTIVE_DEBUGGING.md`**: Functional specification for live, GDB-style kernel and userland debugging (planned after snapshotting).

## Prerequisites

Install the following host tools before building `blog_hv`:

- **Rust via `rustup`**: [rust-toolchain.toml](rust-toolchain.toml) selects the `nightly` channel along with the `x86_64-unknown-none` and `x86_64-unknown-uefi` targets, `rust-src`, and `llvm-tools-preview`. When you invoke Cargo, `rustup` installs these components automatically, while [.cargo/config.toml](.cargo/config.toml) enables the unstable `bindeps` feature (`-Z bindeps`).
- **Host C toolchain (`cc`)**: Cargo build scripts need a native C compiler and linker. Install `build-essential` on Debian or Ubuntu (`sudo apt update && sudo apt install -y build-essential`).
- **QEMU (`qemu-system-x86_64` and `qemu-img`)**: The runner binaries boot disk images inside QEMU, and `mk-uefi-disk` converts raw GPT images to VMware VMDK format. Debian and Ubuntu provide these tools in `qemu-system-x86` and `qemu-utils`.
- **Git submodules**: Clone the repository with `git clone --recursive`, or populate `kernel/` and `hypervisor/` afterward using `git submodule update --init --recursive`.

## Running and Testing

Run the hypervisor unit test suite (paging, `MSRPM`/`IOPM`, `EFER.SVME` shadowing, `CPUID` filtering, and NPT Copy-on-Write snapshotting):

```sh
cargo test --manifest-path hypervisor/Cargo.toml
```

Run the Architecture B bare-metal static-snapshot fuzzer across 4 cores in QEMU (zero guest OS disks, zero NIC, lock-free per-core NPT CoW execution):

```sh
# Built-in buggy parser demo target
cargo run --bin qemu-fuzz -- --demo --smp 4

# Any captured .bhs static snapshot (such as an Ubuntu 26.04 or Windows 11 userland target)
cargo run --bin qemu-fuzz -- --snapshot snapshots/ubuntu_target.bhs --smp 4
```

Build flashable bare-metal USB (`target/boot_media/blog_hv-fuzz-uefi.img` and `blog_hv-fuzz-bios.img`) and VMware (`blog_hv-fuzz-uefi.vmdk`) fuzzing images for a dedicated AMD rig:

```sh
cargo run --bin mk-fuzz-disk -- --snapshot snapshots/ubuntu_target.bhs
```

Build and boot the bare-metal kernel demo without a ramdisk (runs basic AMD-V execution and live NPT CoW snapshot verification):

```sh
cargo run --bin qemu-bios
# or
cargo run --bin qemu-uefi
```

Boot the pre-installed golden Windows 11 or Ubuntu 26.04 Desktop image underneath `blog_hv`'s multicore Type-1 UEFI hypervisor in QEMU (uses 4 vCPUs on KVM and attaches `-snapshot` by default to keep golden disks clean; pass `--writable` to persist changes):

```sh
cargo run --bin qemu-win11 -- --golden
cargo run --bin qemu-ubuntu -- --golden
# Or boot the Ubuntu 26.04 Server golden image directly:
cargo run --bin qemu-ubuntu -- --no-iso --disk images/ubuntu-26.04-server-golden.qcow2 -- -snapshot
```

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
