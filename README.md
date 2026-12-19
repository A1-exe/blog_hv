# blog_hv

`blog_hv` implements an AMD-V (SVM) hypervisor from scratch in Rust on top of a bare-metal x86-64 kernel based on [blog_os](https://os.phil-opp.com/).

## Repository Layout

- **`hypervisor/`** ([blog_hv_vmm](https://github.com/A1-exe/blog_hv_vmm)): Standalone `no_std` AMD-V library implementing SVM capability detection, 4 KiB-aligned VMCB structures, 4-level guest and nested page tables (NPT), the `VMRUN` world-switch assembly routine, and the VM-Exit dispatch loop.
- **`kernel/`** ([blog_hv_kernel](https://github.com/A1-exe/blog_hv_kernel)): Bare-metal x86-64 host kernel that initializes memory management, enables AMD-V, launches a 64-bit guest demo, handles `CPUID`, `VMMCALL`, and `HLT` VM-Exits, and verifies guest execution results.
- **`src/bin/`**: QEMU runner binaries (`qemu-bios` and `qemu-uefi`) for testing the built BIOS and UEFI disk images.
- **`docs/GUEST_OS_IMPLEMENTATION.md`**: Implementation plan for booting Windows and Linux guests and adding single-core snapshot fuzzing.
- **`docs/INTERACTIVE_DEBUGGING.md`**: Functional specification for live, GDB-style kernel and userland debugging (planned after snapshotting).

## Prerequisites

Install the following host tools before building `blog_hv`:

- **Rust via `rustup`**: [rust-toolchain.toml](rust-toolchain.toml) selects the `nightly` channel along with the `x86_64-unknown-none` target, `rust-src`, and `llvm-tools-preview`. When you invoke Cargo, `rustup` installs these components automatically, while [.cargo/config.toml](.cargo/config.toml) enables the unstable `bindeps` feature (`-Z bindeps`).
- **Host C toolchain (`cc`)**: Cargo build scripts need a native C compiler and linker. Install `build-essential` on Debian or Ubuntu (`sudo apt update && sudo apt install -y build-essential`).
- **QEMU (`qemu-system-x86_64`)**: The `qemu-bios` and `qemu-uefi` runners boot the BIOS and UEFI disk images inside QEMU. Debian and Ubuntu provide this binary in the `qemu-system-x86` package (`sudo apt install -y qemu-system-x86`).
- **Git submodules**: Clone the repository with `git clone --recursive`, or populate `kernel/` and `hypervisor/` afterward using `git submodule update --init --recursive`.

## Running the Current Demo

Build and boot the kernel with the AMD-V guest demo under QEMU:

```sh
cargo run --bin qemu-bios
# or
cargo run --bin qemu-uefi
```

The kernel outputs hypervisor initialization, VM-Exit handling (`CPUID`, `VMMCALL`, `HLT`), and guest verification checks to both the framebuffer and serial console (`-serial stdio`).

> Note: QEMU's default `qemu64` CPU model enables SVM (`NPT=false`, `NRIP_SAVE=false`). To exercise the Nested Paging code path under QEMU, pass `-cpu qemu64,+npt` or run on AMD hardware with SVM and NPT enabled.

## Roadmap and Vision

`blog_hv` targets a **transparent pass-through Type-1 hypervisor** architecture inspired by `orange_slice`, `falkervisor_grilled_cheese`, `SimpleSvm`, and `SimpleVisor`:

- **Transparent OS Booting**: Chainload Linux and Windows directly on real platform hardware (or QEMU's existing hardware) with minimal VMCB intercepts, avoiding full motherboard and device emulation.
- **Single-Core Snapshot Fuzzing**: Freeze a booted guest immediately before a target parser executes, isolate guest RAM into read-only NPT Copy-on-Write pages, and run fast CPU-and-memory reset loops free of live device side effects.
- **Interactive Hypervisor Debugging** *(post-snapshotting)*: Attach a standard GDB client over a host-only transport to inspect, patch, step, and checkpoint a live running guest without in-guest agents.

See [docs/GUEST_OS_IMPLEMENTATION.md](docs/GUEST_OS_IMPLEMENTATION.md) for the OS bring-up and snapshotting roadmap, and [docs/INTERACTIVE_DEBUGGING.md](docs/INTERACTIVE_DEBUGGING.md) for the interactive debugging specification.
