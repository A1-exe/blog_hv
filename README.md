# blog_hv

`blog_hv` is a bare-metal AMD-V (SVM) hypervisor written in Rust on top of an x86-64 kernel derived from [blog_os](https://os.phil-opp.com/). It supports two execution modes: transparent multicore OS booting through a UEFI chainloader, and dedicated bare-metal static-snapshot fuzzing across physical cores.

## Repository Layout

- **`hypervisor/`** ([blog_hv_vmm](https://github.com/A1-exe/blog_hv_vmm)): Standalone `no_std` AMD-V library. It implements SVM capability detection, 4 KiB-aligned VMCB structures, an 8 KiB `MSRPM` (`IA32_EFER.SVME` shadowing and x2APIC ICR trapping), a 12 KiB `IOPM`, and 4-level guest and nested page tables with 4 KiB, 2 MiB, and 1 GiB pages plus on-demand huge-page splitting. It also supplies `FXSAVE`/`XSAVE`-preserving `VMRUN` routines, transparent pass-through VMCB setup, a `<1 MiB` 16/32/64-bit AP startup trampoline (`ap_trampoline.rs`), xAPIC/x2APIC decoding and host NMI helpers (`lapic.rs`), an NPT Copy-on-Write snapshot engine (`snapshot.rs`), the `.bhs` (`BLOGSNAP`) snapshot format (`static_snapshot.rs`), and a lock-free per-core fuzzing worker (`fuzzer.rs`). Supporting modules handle input selection and coverage feedback (`corpus.rs`, `mutator.rs`), non-exception fatal crashes (`fatal.rs`), guest OS exception forwarding (`exceptions.rs`), and UDP network reporting (`net/`).
- **`kernel/`** ([blog_hv_kernel](https://github.com/A1-exe/blog_hv_kernel)): Bare-metal x86-64 host OS and Architecture B static-snapshot fuzzer. When a `.bhs` snapshot accompanies the kernel, `fuzz_os.rs` enumerates physical cores through ACPI `MADT` (`acpi.rs`), maps sparse golden RAM once into shared read-only frames, wakes all Application Processors through `ap_trampoline.rs`, and runs independent lock-free NPT Copy-on-Write fuzz loops on every core. Without a snapshot, the kernel runs single-core AMD-V verification demos (`CPUID`, `VMMCALL`, `HLT`, and live NPT CoW snapshotting). The polling driver in `e1000e.rs` sends crash reports and statistics over an Intel 82574L network card.
- **`uefi-loader/`**: Transparent multicore (SMP) Type-1 AMD-V UEFI chainloader (`x86_64-unknown-uefi`, using `r-efi`). It discovers logical CPUs through `EFI_MP_SERVICES_PROTOCOL`, reserves a 48 MiB `EfiReservedMemoryType` arena below 4 GiB plus a `<1 MiB` AP trampoline page, builds isolated host page tables (`host_cr3`) and GDT/IDT tables (with an IDT vector-2 `iretq` handler for `ack_host_nmi`), hooks `GetMemoryMap` and `ExitBootServices`, traps `INIT-SIPI-SIPI` so every Application Processor enters AMD-V, parks sibling CPUs during live snapshots (`hold.rs`), and chainloads Ubuntu Linux or Windows 11. A companion binary, `snapshot-loader.efi`, loads snapshots of any size from a raw disk partition or over HTTP before starting the fuzzing OS.
- **`src/bin/`**: Host CLI tools for both hypervisor modes:
  - **Architecture B bare-metal fuzzing**: `capture-snapshot` captures `.bhs` static snapshots from a running QEMU guest or generates synthetic demo and self-test targets; `mk-fuzz-disk` bundles `kernel` and a `.bhs` snapshot into bootable UEFI/BIOS disk images, a VMware VMDK, or network-boot files; `qemu-fuzz` boots the bare-metal fuzzing OS across multiple cores with no guest OS disks; `fuzz-collect` receives crashes and statistics over UDP and serves network-boot files over HTTP.
  - **Automated guest workflows**: `qemu-capture` boots a guest, builds and starts a bundled target or your own parser, and captures a `.bhs` snapshot; `qemu-live-test` runs the live rollback probe under `uefi-loader`; `qemu-debug` replays one input inside an interactive guest with QEMU's GDB server; `build-kasan-kernel` downloads and builds a KASAN/UBSAN Linux kernel for sanitized `linux-kernel` captures.
  - **Live OS runners and boot media builders**: `qemu-bios`, `qemu-uefi`, `qemu-win11`, `qemu-ubuntu`, `mk-uefi-disk`, and `mk-fat-img`.
- **`tools/`**: Userland and Ring-0 kernel fuzzing targets, probes, and helper scripts:
  - Userland fuzzing targets: `tools/ubuntu_fuzz_target.c`, `tools/win_fuzz_target.c`, and `tools/start_target.cmd` (which also enables Windows page heap when requested).
  - Shared headers and fixtures: `tools/bloghv_coverage.h` (records block coverage and comparison values), `tools/bloghv_sanitizer.h` (forwards sanitizer findings to the fuzzer), and `tools/test_inputs/` (one sample file per test case).
  - Ring-0 Linux kernel module: `tools/linux_kernel_fuzz_target/` (`bloghv_kfuzz_demo.c`, `Makefile`).
  - Ring-0 Windows 11 WDM driver: `tools/win_kernel_fuzz_target/` (`bloghv_wkfuzz.c`, `bloghv_wkfuzz_ioctl.h`, `vmmcall_msvc.asm`, `trigger_wkfuzz.c`, `start_driver.cmd`, `Makefile`, `build_wdk.cmd`).
  - Live pass-through snapshot probes (`tools/guest_snapshot_probe.c`, `tools/win_snapshot_probe.c`), unattended install templates (`tools/unattend/`), and `tools/build_boot_media.sh`.
- **`images/`** *(gitignored)*: Pre-installed golden `.qcow2` base images (`ubuntu-26.04-server-golden.qcow2`, `ubuntu-26.04-desktop-golden.qcow2`, and `windows-11-eval-golden.qcow2`), each holding an internal `golden` snapshot. `images/overlays/` stores the prepared guest disks for `qemu-capture`, `qemu-live-test`, and `qemu-debug`.
- **`snapshots/`** *(gitignored)*: Portable `.bhs` (`BLOGSNAP`) static snapshot files for Architecture B bare-metal fuzzing.
- **`docs/GUEST_OS_IMPLEMENTATION.md`**: Architecture, implementation status, and caveats for multicore Windows and Linux booting, live NPT Copy-on-Write snapshotting, and Architecture B fuzzing.
- **`docs/VMWARE_AND_TESTING_GUIDE.md`**: Operational guide for building UEFI boot media, booting golden images or ISOs in QEMU and VMware Workstation, capturing and fuzzing targets, replaying crashes, and using network reporting and network boot.
- **`docs/INTERACTIVE_DEBUGGING.md`**: Functional specification for live, GDB-style ring `-1` kernel and userland debugging (planned; `qemu-debug` uses QEMU's GDB server today).

## Prerequisites

Install these host tools before building `blog_hv`:

- **Rust via `rustup`**: [rust-toolchain.toml](rust-toolchain.toml) selects the `nightly` channel with the `x86_64-unknown-none` and `x86_64-unknown-uefi` targets, `rust-src`, and `llvm-tools-preview`. Cargo installs those components automatically through `rustup`, and [.cargo/config.toml](.cargo/config.toml) enables `-Z bindeps`.
- **Host C toolchain (`cc`)**: Cargo build scripts require a native C compiler and linker. On Debian or Ubuntu, run `sudo apt update && sudo apt install -y build-essential`.
- **QEMU (`qemu-system-x86_64` and `qemu-img`)**: The runner binaries launch VMs in QEMU, while `mk-uefi-disk` and `mk-fuzz-disk` convert raw GPT images to VMware VMDK format. Debian and Ubuntu ship these binaries in `qemu-system-x86` and `qemu-utils`.
- **OVMF (`ovmf`)**: Every UEFI runner loads firmware from `/usr/share/OVMF`. Install QEMU and OVMF together with `sudo apt install -y qemu-system-x86 qemu-utils ovmf`.
- **Git submodules**: Clone with `git clone --recursive`, or initialize `kernel/` and `hypervisor/` afterward with `git submodule update --init --recursive`.

## Running and Testing

Run the hypervisor unit and integration tests (paging, `MSRPM`/`IOPM`, `EFER.SVME` shadowing, `CPUID` filtering, NPT CoW snapshotting, corpus, mutator, and UDP reporting). These tests require neither a VM nor an AMD processor:

```sh
cargo test --manifest-path hypervisor/Cargo.toml
```

Run the host tool unit tests, which also require no VM:

```sh
cargo test --lib --bins
```

Run the Architecture B bare-metal static-snapshot fuzzer across 4 cores in QEMU (no guest OS disks, lock-free per-core NPT CoW execution):

```sh
# Built-in buggy parser demo target
cargo run --bin qemu-fuzz -- --demo --smp 4

# Any captured .bhs static snapshot (such as Ubuntu 26.04 or Windows 11)
cargo run --bin qemu-fuzz -- --snapshot snapshots/ubuntu_target.bhs --smp 4
```

Capture any bundled target (`linux-user`, `linux-kernel`, `windows-user`, `windows-kernel`), verify a fuzzing run, and test live rollback under `uefi-loader`:

```sh
cargo run --bin qemu-capture -- --target windows-user
cargo run --bin qemu-fuzz -- --snapshot snapshots/win11_user_target.bhs --check
cargo run --bin qemu-live-test -- --target windows-user
```

By default, every intercepted CPU exception counts as a crash. If your target relies on the guest OS to handle benign faults, capture all guest RAM and forward exceptions to the guest OS:

```sh
cargo run --bin qemu-capture -- --target windows-user --full
cargo run --bin qemu-fuzz -- --snapshot snapshots/win11_user_target_3g_full.bhs --pass-exceptions
```

Build a target with sanitizers so silent memory errors and integer overflows report as crashes (run `build-kasan-kernel` once beforehand for `linux-kernel`):

```sh
cargo run --bin qemu-capture -- --target linux-user --sanitize
cargo run --bin qemu-fuzz -- --snapshot snapshots/ubuntu_target_3g_sanitized.bhs --check
```

To fuzz your own parser, replace the marked parse function in one of the harnesses, pass extra source files or compiler flags with `--with`, and provide seed files plus a dictionary. The harness records block coverage and comparison values so the fuzzer keeps and mutates inputs that reach new code:

```sh
cargo run --bin qemu-capture -- --target linux-user --sanitize --max-input 1024 --with mylib/parser.c --with mylib/parser.h --out snapshots/mylib.bhs
cargo run --bin qemu-fuzz -- --snapshot snapshots/mylib.bhs --seeds mylib/samples --dict mylib/format.dict
```

Replay a saved crash deterministically inside the fuzzer, then reproduce it in an interactive guest with QEMU's GDB server on port 1234:

```sh
cargo run --bin qemu-fuzz -- --snapshot snapshots/win11_user_target.bhs --replay target/crashes/win11_user_target/<crash>.bin
cargo run --bin qemu-debug -- --target windows-user --input target/crashes/win11_user_target/<crash>.bin
```

`qemu-capture`, `qemu-live-test`, and `qemu-debug` require prepared guest disks absent from a fresh clone. [Guest Disks for the Automated Tools](docs/VMWARE_AND_TESTING_GUIDE.md#guest-disks-for-the-automated-tools) shows how to build them.

Build flashable bare-metal USB images (`target/boot_media/blog_hv-fuzz-uefi.img`, `blog_hv-fuzz-bios.img`) and a VMware disk (`blog_hv-fuzz-uefi.vmdk`) for a dedicated AMD machine:

```sh
cargo run --bin mk-fuzz-disk -- --snapshot snapshots/ubuntu_target.bhs
```

Send crashes and live statistics to a collector over UDP. This protocol uses no encryption or authentication, so run it only on an isolated network:

```sh
cargo run --bin fuzz-collect -- --bind 127.0.0.1:8437 --snapshot snapshots/ubuntu_target.bhs
cargo run --bin qemu-fuzz -- --snapshot snapshots/ubuntu_target.bhs --report-port 8437
```

Boot a diskless fuzzing machine over the network. The testing guide documents the DHCP configuration for physical hardware; QEMU supplies its own DHCP and TFTP server:

```sh
cargo run --bin mk-fuzz-disk -- --snapshot snapshots/ubuntu_target.bhs --netboot 10.0.2.2:8437
cargo run --bin fuzz-collect -- --bind 127.0.0.1:8437 --serve target/netboot
cargo run --bin qemu-fuzz -- --snapshot snapshots/ubuntu_target.bhs --netboot target/netboot
```

Build and boot the bare-metal kernel demo without a snapshot (runs single-core AMD-V execution and live NPT CoW snapshot verification). Both commands run under QEMU TCG with nested paging enabled, requiring neither KVM nor an AMD CPU:

```sh
cargo run --bin qemu-bios
# or
cargo run --bin qemu-uefi
```

Boot a golden Windows 11 or Ubuntu 26.04 image underneath `blog_hv`'s multicore Type-1 UEFI hypervisor in QEMU. Each command allocates 4 vCPUs on KVM and attaches `-snapshot` by default so QEMU discards disk writes on exit:

```sh
cargo run --bin qemu-win11 -- --golden
cargo run --bin qemu-ubuntu -- --golden
# Boot the Ubuntu 26.04 Server golden image directly:
cargo run --bin qemu-ubuntu -- --golden --server
```

To persist changes without altering a golden base image, create a backing-file overlay:

```sh
qemu-img create -f qcow2 -F qcow2 -b "$(pwd)/images/windows-11-eval-golden.qcow2" work-win11.qcow2
cargo run --bin qemu-win11 -- --no-iso --disk work-win11.qcow2
```

Passing `--golden --writable` mutates the golden image directly and corrupts any overlay stacked on top of it. The runner refuses to write when an overlay in `images/overlays/` references that base image.

Boot installation ISOs directly underneath `blog_hv`:

```sh
cargo run --bin qemu-win11
cargo run --bin qemu-ubuntu
```

Build only the UEFI boot disk (`target/boot_media/blog_hv-uefi.img` and `target/boot_media/blog_hv-uefi.vmdk`) for VMware Workstation or raw USB flashing:

```sh
cargo run --bin mk-uefi-disk
```

See [docs/VMWARE_AND_TESTING_GUIDE.md](docs/VMWARE_AND_TESTING_GUIDE.md) for complete QEMU, VMware Workstation, live snapshot probe, and Architecture B instructions.

## Architecture and Roadmap

`blog_hv` combines two AMD-V execution modes inspired by `orange_slice`, `falkervisor_grilled_cheese`, `SimpleSvm`, and `SimpleVisor`:

- **Transparent Type-1 OS Booting (`uefi-loader/`)**: Chainloads multicore Linux and Windows directly on physical hardware (or QEMU's motherboard) with minimal VMCB intercepts, avoiding full device emulation.
- **Architecture B Bare-Metal Snapshot Fuzzing (`kernel/src/fuzz_os.rs`)**: Separates target capture from bare-metal fuzzing. Capture a portable `.bhs` static snapshot once in QEMU or VMware, bundle it with `blog_hv`'s bare-metal kernel, and boot an AMD fuzzing machine with no live guest OS, no IOMMU requirement, and lock-free per-core NPT Copy-on-Write fuzz loops. During a fuzzing run, no external device touches guest RAM except the e1000e network card when you enable UDP reporting.
- **Interactive Hypervisor Debugging** *(planned)*: Today, `qemu-debug` replays a crashing input inside a guest with QEMU's GDB server (without `blog_hv` underneath). The planned ring `-1` debugger attaches a standard GDB client over a host-only transport to inspect, patch, single-step, and checkpoint a live guest on QEMU or physical hardware without in-guest agents.

Read [docs/GUEST_OS_IMPLEMENTATION.md](docs/GUEST_OS_IMPLEMENTATION.md) for the implementation architecture and roadmap, and [docs/INTERACTIVE_DEBUGGING.md](docs/INTERACTIVE_DEBUGGING.md) for the interactive debugging specification.
