# Booting Ubuntu 26.04 and Windows 11 Under `blog_hv` (QEMU and VMware Workstation)

This guide explains how to build `blog_hv`'s transparent Type-1 AMD-V UEFI hypervisor, boot Ubuntu 26.04 LTS and Windows 11 Enterprise Evaluation guests underneath it in QEMU or VMware Workstation, and run the live NPT Copy-on-Write snapshotting probes.

## Downloaded Target ISOs

Place both target OS images in `isos/` (excluded from Git via `.gitignore`):

| Target | Filename | Size | SHA-256 |
| --- | --- | --- | --- |
| Ubuntu 26.04.1 LTS Server (amd64) | `isos/ubuntu-26.04.1-live-server-amd64.iso` | 2.72 GiB | `cc8a95cde20f6ced61a322420de00f10cc3c90ced545daa46cb9c1a117f1d927` |
| Windows 11 Enterprise 25H2 Evaluation (x64 en-US) | `isos/windows-11-enterprise-25h2-eval-x64.iso` | 6.60 GiB | `a61adeab895ef5a4db436e0a7011c92a2ff17bb0357f58b13bbc4062e535e7b9` |

## Building the UEFI Boot Media

Run `mk-uefi-disk` to compile [uefi-loader](../uefi-loader) (`x86_64-unknown-uefi`) and generate both a 64 MiB GPT FAT32 EFI System Partition image and a VMware Workstation virtual disk:

```sh
cargo run --bin mk-uefi-disk
```

This command writes two artifacts under `target/boot_media/`:

- `target/boot_media/blog_hv-uefi.img`: Raw 64 MiB GPT disk with `\EFI\BOOT\BOOTX64.EFI` inside an EFI System Partition (for QEMU OVMF or raw USB flashing).
- `target/boot_media/blog_hv-uefi.vmdk`: Monolithic sparse VMDK converted from the GPT image (for VMware Workstation).

To override automatic bootloader discovery with a specific EFI executable and kernel command line, pass `--target` and `--opts`:

```sh
cargo run --bin mk-uefi-disk -- \
  --target '\casper\vmlinuz' \
  --opts 'initrd=\casper\initrd console=ttyS0,115200n8 maxcpus=1'
```

## Golden Base Images (`images/`)

Pre-installed `.qcow2` base images live in `images/` (excluded from Git via `.gitignore`). Each image carries an internal `golden` snapshot (`qemu-img snapshot -l <image>`) and auto-logs into user `ava` (password `ava`, passwordless `sudo` on Ubuntu, local Administrator on Windows 11):

| Image | OS | Virtual Size | Contents in Home Directory |
| --- | --- | --- | --- |
| `images/ubuntu-26.04-server-golden.qcow2` | Ubuntu 26.04.1 LTS Server (Linux 7.0) | 25 GiB | `/home/ava/guest_snapshot_probe` (static binary) and `guest_snapshot_probe.c`; autologin on `tty1` and `ttyS0` |
| `images/ubuntu-26.04-desktop-golden.qcow2` | Ubuntu 26.04.1 LTS Desktop (GNOME) | 35 GiB | `/home/ava/guest_snapshot_probe`, `guest_snapshot_probe.c`, `open_demo_terminal.sh`; GDM3 autologin opening a terminal in `/home/ava` |
| `images/windows-11-eval-golden.qcow2` | Windows 11 Enterprise 25H2 Eval (Build 26100) | 50 GiB | `C:\Users\ava\win_snapshot_probe.c` and `open_terminal.cmd`; AutoLogon opening Windows Terminal in `C:\Users\ava` |

Boot any golden image underneath `blog_hv`'s multicore (4-vCPU) hypervisor without modifying the base file (`--golden` enables QEMU `-snapshot` automatically unless you also pass `--writable`):

```sh
# Windows 11 Enterprise 25H2 Desktop (4 vCPUs, 6 GiB RAM)
cargo run --bin qemu-win11 -- --golden

# Ubuntu 26.04.1 LTS Desktop (4 vCPUs, 4 GiB RAM)
cargo run --bin qemu-ubuntu -- --golden

# Ubuntu 26.04.1 LTS Server (4 vCPUs, 4 GiB RAM)
cargo run --bin qemu-ubuntu -- --no-iso --disk images/ubuntu-26.04-server-golden.qcow2 -- -snapshot
```

To create a persistent working overlay backed by a golden image:

```sh
qemu-img create -f qcow2 -b "$(pwd)/images/windows-11-eval-golden.qcow2" -F qcow2 work-win11.qcow2
cargo run --bin qemu-win11 -- --no-iso --disk work-win11.qcow2
```

## Booting Targets in VMware Workstation

Both ISOs and `target/boot_media/blog_hv-uefi.vmdk` work directly in VMware Workstation on an AMD-V host:

1. Create a new VM in VMware Workstation and choose **UEFI** firmware (disable Secure Boot in **VM Settings > Options > Advanced**).
2. Enable nested AMD-V in **VM Settings > Processors > Virtualize AMD-V/RVI**. Allocate 1–4 vCPUs (`blog_hv` supports up to 16 logical CPUs via SMP `INIT-SIPI-SIPI` virtualization).
3. Attach `target/boot_media/blog_hv-uefi.vmdk` as the primary boot disk (SATA 0:0) and attach either an OS `.iso` or an installed OS virtual disk as a secondary SATA/CD-ROM device.
4. Optionally add a virtual Serial Port (COM1) redirected to a file or named pipe to capture `[HV]` and `[GUEST]` telemetry.
5. Power on the VM. Firmware launches `blog_hv`'s `BOOTX64.EFI`, which initializes multicore AMD-V pass-through virtualization, hides its 48 MiB reserved arena in NPT and `GetMemoryMap`, and chainloads the attached Ubuntu or Windows bootloader automatically (including auto-confirming the Windows CD boot prompt).

## Booting Targets in QEMU (OVMF + Nested KVM or TCG)

Run either target directly with Cargo (each runner refreshes `blog_hv-uefi.img` automatically, defaults to 4 vCPUs when `/dev/kvm` is present or 1 vCPU under TCG, and accepts `--golden`, `--writable`, `--install`, `--smp <n>`, `--iso <path>`, `--no-iso`, `--disk <path>`, `--mem <size>`, `--headless`, and extra QEMU arguments after `--`):

```sh
# 1. One-time native multi-core install onto a new qcow2 disk (no blog_hv overhead)
qemu-img create -f qcow2 win11.qcow2 50G
cargo run --bin qemu-win11 -- --install --disk win11.qcow2

# 2. Boot the installed disk underneath multicore blog_hv (no ISO needed)
cargo run --bin qemu-win11 -- --no-iso --disk win11.qcow2

# Or boot the ISO directly underneath blog_hv
cargo run --bin qemu-win11
cargo run --bin qemu-ubuntu
```

`uefi-loader` automatically confirms the Windows `Press any key to boot from CD or DVD...` prompt and hands off to `winload.efi` and `ntoskrnl.exe`. The serial log prints `[HV] EFER WRMSR #1` (`winload.efi`) and `[HV] EFER WRMSR #2` (`ntoskrnl.exe` at `0xfffff8...`).

For manual QEMU invocations without Cargo:

### Ubuntu 26.04.1 LTS ISO

```sh
cp /usr/share/OVMF/OVMF_VARS_4M.fd /tmp/ovmf_vars_ubuntu.fd
qemu-system-x86_64 \
  -cpu qemu64,+npt -m 2G -serial stdio \
  -drive if=pflash,format=raw,unit=0,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd \
  -drive if=pflash,format=raw,unit=1,file=/tmp/ovmf_vars_ubuntu.fd \
  -drive id=hv_esp,if=none,format=raw,file=target/boot_media/blog_hv-uefi.img \
  -device ide-hd,drive=hv_esp,bootindex=1 \
  -drive id=os_iso,if=none,format=raw,readonly=on,media=cdrom,file=isos/ubuntu-26.04.1-live-server-amd64.iso \
  -device ide-cd,drive=os_iso,bootindex=2
```

### Windows 11 Enterprise 25H2 Evaluation ISO

Windows 11 25H2 requires `x86-64-v2` instructions (`+cx16,+ssse3,+sse4.1,+sse4.2,+popcnt`) in addition to `+npt`:

```sh
cp /usr/share/OVMF/OVMF_VARS_4M.fd /tmp/ovmf_vars_win11.fd
qemu-system-x86_64 \
  -machine q35 \
  -cpu qemu64,+npt,+cx16,+ssse3,+sse4.1,+sse4.2,+popcnt -m 4G -serial stdio \
  -drive if=pflash,format=raw,unit=0,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd \
  -drive if=pflash,format=raw,unit=1,file=/tmp/ovmf_vars_win11.fd \
  -drive id=hv_esp,if=none,format=raw,file=target/boot_media/blog_hv-uefi.img \
  -device ide-hd,bus=ide.0,drive=hv_esp,bootindex=1 \
  -drive id=os_iso,if=none,format=raw,readonly=on,media=cdrom,file=isos/windows-11-enterprise-25h2-eval-x64.iso \
  -device ide-cd,bus=ide.1,drive=os_iso,bootindex=2
```

`uefi-loader` automatically confirms the Windows `Press any key to boot from CD or DVD...` prompt and hands off to `winload.efi` and `ntoskrnl.exe`. The serial log prints `[HV] EFER WRMSR #1` (`winload.efi`) and `[HV] EFER WRMSR #2` (`ntoskrnl.exe` at `0xfffff8...`).

## Live Guest Snapshot Probes

Both guests share the `BLOGHV` `VMMCALL` hypercall ABI (`RAX = 0x424C4F4748560000 | op`):

| Op | Constant | Purpose |
| --- | --- | --- |
| `0x0001` | `HC_PING` | Returns `0x424C4F4748564F4B`, capability flags (`NPT`, snapshot active, fuzz mode), `CPUID` exit count, and `EFER` write count |
| `0x0002` | `HC_SNAPSHOT_CAPTURE` | Saves `Vmcb`, `GuestRegisters`, `XSaveArea`, and `TSC`, then write-protects guest NPT leaves; returns `0` on capture and `1..N` on restore |
| `0x0003` | `HC_SNAPSHOT_RESTORE` | Reverts CoW dirty pages in NPT, flushes guest ASID TLB, restores CPU/SSE state, and recomputes `tsc_offset` |
| `0x0004` | `HC_SNAPSHOT_STATS` | Returns resets, CoW faults, current dirty count, free scratch frames, I/O bailouts, and peak dirty count |
| `0x0005` | `HC_SNAPSHOT_RELEASE` | Commits live dirty pages, restores writable NPT mappings, and returns all scratch frames to the pool |
| `0x0006` | `HC_FUZZ_START` | Captures a snapshot and activates `IOIO_PROT` hardware I/O bailout |
| `0x0007` | `HC_FUZZ_DONE` | Resets to the active fuzzing snapshot |
| `0x0008` | `HC_LOG_CHAR` | Writes `RDI as u8` directly to the hypervisor COM1 log |

Build and run the Linux probe (`tools/guest_snapshot_probe.c`) inside a booted Ubuntu 26.04 guest:

```sh
gcc -O2 -static -Wall -Wextra -o guest_snapshot_probe tools/guest_snapshot_probe.c
```

Build the Windows 11 probe (`tools/win_snapshot_probe.c`) with MinGW-w64:

```sh
x86_64-w64-mingw32-gcc -O2 -Wall -Wextra -o win_snapshot_probe.exe tools/win_snapshot_probe.c
```

## Architecture B: Bare-Metal Static-Snapshot Fuzzing Workflow

Architecture B runs `blog_hv`'s dedicated bare-metal fuzzing OS (`kernel/src/fuzz_os.rs`) directly on an AMD fuzzing rig (or multi-core QEMU/VMware) with zero live guest OS, zero PCIe DMA, and lock-free per-core NPT Copy-on-Write fuzz loops.

### 1. Run the Built-In Multi-Core Demo Target

Generate the self-contained 64-bit buggy parser snapshot (`snapshots/demo_parser.bhs`), bundle it into a bare-metal UEFI image, and launch 4 lock-free AMD-V workers in QEMU:

```sh
cargo run --bin qemu-fuzz -- --demo --smp 4
```

Pass `--headless` to omit the QEMU display window and stream telemetry over `stdio`.

### 2. Capture a Real Target Snapshot (`.bhs`) from QEMU

Start a golden image overlay with a Unix HMP monitor socket (`-monitor unix:/tmp/cap_mon.sock,server,nowait`), run a target binary that locks its working set in RAM (`mlockall` on Linux or `VirtualLock` on Windows) such as [tools/ubuntu_fuzz_target.c](../tools/ubuntu_fuzz_target.c), and pause at target entry. Then capture a compact `.bhs` (`BLOGSNAP`) static snapshot:

```sh
cargo run --bin capture-snapshot -- \
  --from-qemu \
  --monitor /tmp/cap_mon.sock \
  --ram-mib 2048 \
  --input-gva 0x4b4000 \
  --input-max-len 64 \
  --input-len-gva 0x4b0100 \
  --seed seed.bin \
  --working-set-only \
  --out snapshots/ubuntu_target.bhs

# Inspect header, registers, and sparse physical RAM regions:
cargo run --bin capture-snapshot -- --inspect snapshots/ubuntu_target.bhs
```

`--working-set-only` walks the guest's active `CR3` page tables and stores only mapped userland working-set pages plus page tables (typically ~1 MiB instead of a multi-gigabyte raw dump). Omit `--working-set-only` to capture every non-zero physical page across full guest RAM.

### 3. Bundle for Bare-Metal AMD Hardware or Run in QEMU

Run the captured `.bhs` snapshot across 4 lock-free cores in QEMU (zero guest OS disks, `-nic none`):

```sh
cargo run --bin qemu-fuzz -- --snapshot snapshots/ubuntu_target.bhs --smp 4
```

Build standalone bootable media for a dedicated bare-metal AMD machine or VMware Workstation:

```sh
cargo run --bin mk-fuzz-disk -- --snapshot snapshots/ubuntu_target.bhs
```

`mk-fuzz-disk` writes three artifacts under `target/boot_media/`:

- `target/boot_media/blog_hv-fuzz-uefi.img`: Flash directly to a USB stick (`sudo dd if=target/boot_media/blog_hv-fuzz-uefi.img of=/dev/sdX bs=4M status=progress && sync`) and boot any AMD-V/NPT bare-metal UEFI board (with Secure Boot disabled).
- `target/boot_media/blog_hv-fuzz-bios.img`: Legacy BIOS boot disk image for older boards or BIOS QEMU runs.
- `target/boot_media/blog_hv-fuzz-uefi.vmdk`: Monolithic sparse VMware Workstation disk image (enable **Virtualize AMD-V/RVI**, allocate multiple vCPUs, and attach no guest OS disk).
