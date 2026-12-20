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
- `target/boot_media/blog_hv-uefi.vmdk`: Monolithic sparse VMDK converted from the GPT image (for VMware Workstation). Without `qemu-img`, the command prints a warning and writes only the raw image.

To override automatic bootloader discovery with a specific EFI executable and kernel command line, pass `--target` and `--opts`:

```sh
cargo run --bin mk-uefi-disk -- \
  --target '\casper\vmlinuz' \
  --opts 'initrd=\casper\initrd console=ttyS0,115200n8 maxcpus=1'
```

`--opts` needs `--target`. The override applies only to VMs you start by hand, in VMware or with the manual QEMU commands below. Every Cargo runner builds a boot disk of its own, without the override.

## Golden Base Images (`images/`)

Pre-installed `.qcow2` base images live in `images/` (excluded from Git via `.gitignore`). Each image carries an internal `golden` snapshot (`qemu-img snapshot -l <image>`) and auto-logs into user `ava` (password `ava`, passwordless `sudo` on Ubuntu, local Administrator on Windows 11):

| Image | OS | Virtual Size | Contents in Home Directory |
| --- | --- | --- | --- |
| `images/ubuntu-26.04-server-golden.qcow2` | Ubuntu 26.04.1 LTS Server (Linux 7.0) | 25 GiB | `/home/ava/guest_snapshot_probe` (static binary) and `guest_snapshot_probe.c`; autologin on `tty1` and `ttyS0` |
| `images/ubuntu-26.04-desktop-golden.qcow2` | Ubuntu 26.04.1 LTS Desktop (GNOME) | 35 GiB | `/home/ava/guest_snapshot_probe`, `guest_snapshot_probe.c`, `open_demo_terminal.sh`; GDM3 autologin opening a terminal in `/home/ava` |
| `images/windows-11-eval-golden.qcow2` | Windows 11 Enterprise 25H2 Eval (Build 26100) | 50 GiB | `C:\Users\ava\win_snapshot_probe.c` and `open_terminal.cmd`; AutoLogon opening Windows Terminal in `C:\Users\ava` |

Boot any golden image underneath `blog_hv`'s multicore (4-vCPU) hypervisor without modifying the base file (`--golden` enables QEMU `-snapshot` automatically, so QEMU discards every change):

```sh
# Windows 11 Enterprise 25H2 Desktop (4 vCPUs, 6 GiB RAM)
cargo run --bin qemu-win11 -- --golden

# Ubuntu 26.04.1 LTS Desktop (4 vCPUs, 4 GiB RAM)
cargo run --bin qemu-ubuntu -- --golden

# Ubuntu 26.04.1 LTS Server (4 vCPUs, 4 GiB RAM)
cargo run --bin qemu-ubuntu -- --golden --server
```

To create a persistent working overlay backed by a golden image:

```sh
qemu-img create -f qcow2 -b "$(pwd)/images/windows-11-eval-golden.qcow2" -F qcow2 work-win11.qcow2
cargo run --bin qemu-win11 -- --no-iso --disk work-win11.qcow2
```

`--golden --writable` changes the golden image itself. An overlay stores only its differences from the image below it, so such a change corrupts the overlay. The runner therefore refuses to write to an image that an overlay in `images/overlays/` uses.

## Guest Disks for the Automated Tools

`qemu-capture` and `qemu-live-test` boot two prepared disks. Git ignores both, so a fresh clone lacks them, and the tools stop with the name of the missing file. Create each disk once, as an overlay on a golden image from the table above:

| Guest disk | Golden image below it | Targets |
| --- | --- | --- |
| `images/overlays/cap_kub.qcow2` | `images/ubuntu-26.04-server-golden.qcow2` | `linux-user`, `linux-kernel` |
| `images/overlays/cap_win.qcow2` | `images/windows-11-eval-golden.qcow2` | `windows-user`, `windows-kernel` |

The tools never change these disks. They need `/dev/kvm` with nested AMD-V, and they start guests without a network card, so install every package beforehand. `--disk` selects another image that meets the same requirements. The answer files in [tools/unattend/](../tools/unattend/) create the account, the automatic logon, and the consoles of the golden images.

### Linux Guest Disk

Create the overlay and boot it natively. `--install` leaves `blog_hv` out and keeps the changes:

```sh
mkdir -p images/overlays
qemu-img create -f qcow2 -F qcow2 -b "$(pwd)/images/ubuntu-26.04-server-golden.qcow2" images/overlays/cap_kub.qcow2
cargo run --bin qemu-ubuntu -- --install --no-iso --headless --disk images/overlays/cap_kub.qcow2
```

Your terminal shows the guest's serial console. Install the build tools there, then shut the guest down:

```sh
sudo apt update
sudo apt install -y gcc make linux-headers-$(uname -r) gcc-mingw-w64-x86-64
sudo poweroff
```

The tools type commands into that serial console. They rely on the following settings, and the server golden image provides all but the last two:

- **Automatic login on `ttyS0`:** the console must end its boot at a `bash` prompt in the home directory (`:~$ `).
- **Kernel messages on `ttyS0`:** the `linux-kernel` target prints its addresses with `printk`, so the kernel command line needs `console=ttyS0`.
- **`sudo` without a password.**
- **Build tools:** `gcc` with the static C library, `make`, and the headers of the running kernel. Install the headers again after a kernel update.
- **MinGW-w64:** the tools compile Windows programs in this guest if the host has no `x86_64-w64-mingw32-gcc`.

### Windows Guest Disk

Create the overlay and boot it natively with its changes kept:

```sh
mkdir -p images/overlays
qemu-img create -f qcow2 -F qcow2 -b "$(pwd)/images/windows-11-eval-golden.qcow2" images/overlays/cap_win.qcow2
cargo run --bin qemu-win11 -- --install --no-iso --disk images/overlays/cap_win.qcow2
```

The `windows-user` target needs no further preparation. For `windows-kernel`, run these commands in a terminal that you start as administrator, then shut the guest down:

```bat
bcdedit /set testsigning on
reg add HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System /v EnableLUA /t REG_DWORD /d 0 /f
shutdown /s /t 0
```

The first command lets Windows load a driver that carries a test signature. The second turns UAC off, so the terminal that opens at logon has administrator rights. Both weaken Windows, so use them only in this disposable guest.

The disk holds no driver. Before each run, the tools build the driver from `tools/win_kernel_fuzz_target/` and attach it on an extra drive, where [start_driver.cmd](../tools/win_kernel_fuzz_target/start_driver.cmd) signs and loads it. Your changes to the driver therefore take effect on the next run.

Every Windows target depends on two settings that the golden image provides:

- **Automatic logon into a `cmd.exe` terminal:** the tools type commands on an emulated US keyboard, and the commands send their output to `COM1`.
- **Screen layout:** the tools recognise the terminal in a screenshot of at least 1280x720 pixels. They expect a dark window with light text in the upper left and a light desktop to its right, as on the golden image's 1280x800 screen.

Leave Hyper-V, VBS, and WSL2 off, because a capture fails while the guest runs a hypervisor of its own.

## Booting Targets in VMware Workstation

Both ISOs and `target/boot_media/blog_hv-uefi.vmdk` work directly in VMware Workstation on an AMD-V host:

1. Create a new VM in VMware Workstation and choose **UEFI** firmware (disable Secure Boot in **VM Settings > Options > Advanced**).
2. Enable nested AMD-V in **VM Settings > Processors > Virtualize AMD-V/RVI**. Allocate 1–4 vCPUs (`blog_hv` supports up to 16 logical CPUs via SMP `INIT-SIPI-SIPI` virtualization).
3. Attach `target/boot_media/blog_hv-uefi.vmdk` as the primary boot disk (SATA 0:0) and attach either an OS `.iso` or an installed OS virtual disk as a secondary SATA/CD-ROM device.
4. Optionally add a virtual Serial Port (COM1) redirected to a file or named pipe to capture `[HV]` and `[GUEST]` telemetry.
5. Power on the VM. Firmware launches `blog_hv`'s `BOOTX64.EFI`, which initializes multicore AMD-V pass-through virtualization, hides its 48 MiB reserved arena in NPT and `GetMemoryMap`, and chainloads the attached Ubuntu or Windows bootloader automatically (including auto-confirming the Windows CD boot prompt).

## Booting Targets in QEMU (OVMF + Nested KVM or TCG)

Run either target directly with Cargo. Each runner builds its own boot disk in `target/guest-vm/` and deletes it at the end, so several runners can work at once. It refuses to start if the host would keep less than 3 GiB of memory. A runner defaults to 4 vCPUs when `/dev/kvm` is present or 1 vCPU under TCG, and accepts `--golden`, `--writable`, `--install`, `--smp <n>`, `--iso <path>`, `--no-iso`, `--disk <path>`, `--mem <size>`, `--headless`, and extra QEMU arguments after `--`:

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
mkdir -p target/vm && cp /usr/share/OVMF/OVMF_VARS_4M.fd target/vm/ovmf_vars_ubuntu.fd
qemu-system-x86_64 \
  -cpu qemu64,+npt -m 2G -serial stdio \
  -drive if=pflash,format=raw,unit=0,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd \
  -drive if=pflash,format=raw,unit=1,file=target/vm/ovmf_vars_ubuntu.fd \
  -drive id=hv_esp,if=none,format=raw,file=target/boot_media/blog_hv-uefi.img \
  -device ide-hd,drive=hv_esp,bootindex=1 \
  -drive id=os_iso,if=none,format=raw,readonly=on,media=cdrom,file=isos/ubuntu-26.04.1-live-server-amd64.iso \
  -device ide-cd,drive=os_iso,bootindex=2
```

### Windows 11 Enterprise 25H2 Evaluation ISO

Windows 11 25H2 requires `x86-64-v2` instructions (`+cx16,+ssse3,+sse4.1,+sse4.2,+popcnt`) in addition to `+npt`:

```sh
mkdir -p target/vm && cp /usr/share/OVMF/OVMF_VARS_4M.fd target/vm/ovmf_vars_win11.fd
qemu-system-x86_64 \
  -machine q35 \
  -cpu qemu64,+npt,+cx16,+ssse3,+sse4.1,+sse4.2,+popcnt -m 4G -serial stdio \
  -drive if=pflash,format=raw,unit=0,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd \
  -drive if=pflash,format=raw,unit=1,file=target/vm/ovmf_vars_win11.fd \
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
| `0x0002` | `HC_SNAPSHOT_CAPTURE` | Stops every other CPU, saves `Vmcb`, `GuestRegisters`, `XSaveArea`, and `TSC`, then write-protects guest NPT leaves; returns `0` on capture, `1..N` after a restore, and `u64::MAX` on failure |
| `0x0003` | `HC_SNAPSHOT_RESTORE` | Reverts CoW dirty pages in NPT, flushes guest ASID TLB, restores CPU/SSE state, and recomputes `tsc_offset`; without an active snapshot, it returns `u64::MAX` and changes nothing else |
| `0x0004` | `HC_SNAPSHOT_STATS` | Returns resets, CoW faults, current dirty count, free scratch frames, I/O bailouts, and peak dirty count |
| `0x0005` | `HC_SNAPSHOT_RELEASE` | Commits live dirty pages, restores writable NPT mappings, returns all scratch frames to the pool, and lets every CPU continue |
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

Generate the self-contained 64-bit buggy parser snapshot, attach it to the bare-metal fuzzing OS as a second disk, and launch 4 lock-free AMD-V workers in QEMU:

```sh
cargo run --bin qemu-fuzz -- --demo --smp 4
```

Pass `--headless` to omit the QEMU display window and stream telemetry over `stdio`. With `--check`, the tool judges the run itself.

After you change the hypervisor or the fuzzing OS, run the self-test snapshot as well:

```sh
cargo run --bin qemu-fuzz -- --selftest --check
```

Its guest code checks that registers, MSRs, vector state, and memory hold their captured values, then corrupts them all. A crash therefore means that a reset leaked state between runs; `CR2` holds the number of the failed check. The other inputs trigger an endless loop, a missing page, port I/O, an unsupported MSR, and the dirty-page limit. Expect `crashes=0`, `reset_fail=0`, and `[FUZZ-AUDIT] golden RAM intact`; `--check` verifies all of this.

### 2. Capture a Real Target Snapshot (`.bhs`) from QEMU

`qemu-capture` boots a guest, builds and starts one of the bundled targets, and captures it. You type nothing inside the guest, and the tool discards the guest's disk changes:

```sh
cargo run --bin qemu-capture -- --target linux-user       # snapshots/ubuntu_target.bhs
cargo run --bin qemu-capture -- --target linux-kernel     # snapshots/linux_kernel_target.bhs
cargo run --bin qemu-capture -- --target windows-user     # snapshots/win11_user_target.bhs
cargo run --bin qemu-capture -- --target windows-kernel   # snapshots/win11_kernel_target.bhs

# Capture all RAM of an 8 GiB guest: snapshots/linux_kernel_target_8g_full.bhs
cargo run --bin qemu-capture -- --target linux-kernel --full --mem 8G
```

The tool writes to a temporary directory beside the output and moves the file once the capture passes every check, so a failed attempt never costs you an earlier snapshot. It also deletes files that interrupted captures left in the output directory.

Then fuzz the result and let the tool judge the run:

```sh
cargo run --bin qemu-fuzz -- --snapshot snapshots/win11_user_target.bhs --check
```

`--check` waits 45 seconds after the first statistics (`--seconds` changes that) and judges the next ones the fuzzer prints. A fuzzer that dies in the meantime thus fails the check. The run passes only if all of the following hold:

- Every core finds a crash, no run hits a capture gap, every reset succeeds, and golden RAM stays intact. With a small snapshot, up to 5% of all runs may end at a missing page, because the target may call an OS that the snapshot lacks.
- At most 5% of all runs end as `timeouts`, `idle`, or `exit_limit`. The verdict prints these three counters.
- A bundled target crashes at the address of its planted bug. The tool recognises these snapshots by the start of their file names, such as `win11_user_target`. For any other name, it accepts every crash.

[Guest Disks for the Automated Tools](#guest-disks-for-the-automated-tools) describes the images that these targets boot. On a host without MinGW-w64, the tool compiles Windows programs in the Linux guest and keeps them in `target/windows-tools/`.

#### Capture your own target

Start a golden image overlay with a Unix HMP monitor socket (`-monitor unix:target/vm/cap_mon.sock,server,nowait`), run a target binary that locks its memory in RAM (`mlockall` on Linux or `VirtualLock` on Windows) such as [tools/ubuntu_fuzz_target.c](../tools/ubuntu_fuzz_target.c), and pause at target entry. Give the guest one vCPU (`-smp 1`), since a snapshot runs only one. Then capture a `.bhs` (`BLOGSNAP`) static snapshot:

```sh
cargo run --bin capture-snapshot -- \
  --from-qemu \
  --monitor target/vm/cap_mon.sock \
  --input-gva 0x4b4000 \
  --input-max-len 64 \
  --input-len-gva 0x4b0100 \
  --seed seed.bin \
  --out snapshots/ubuntu_target.bhs

# Inspect header, registers, and sparse physical RAM regions:
cargo run --bin capture-snapshot -- --inspect snapshots/ubuntu_target.bhs
```

By default, the tool captures all guest RAM. Use this mode for real targets: the target may follow any pointer, and only device memory remains out of reach. Zero-filled pages take no file space. An 8 GiB Windows 11 guest, captured soon after boot, produced a 3.6 GB file.

`--working-set-only` suits small demos. It guesses which pages the target needs, so a target that strays from that set ends its run early as `mmio_bail`:

- For Ring-3 snapshots (`CPL = 3`), it stores the process's mapped user pages and page tables (~1 MiB). It omits kernel pages.
- For Ring-0 snapshots (`CPL = 0`, or when you pass `--kernel-working-set`), it stores pages around `RIP`, `RSP`, the input addresses, the descriptor tables, `GS.base`, and nearby direct `call`/`jmp` targets. It does not follow heap pointers or indirect calls. Add missing ranges with `--extra-gva <va>[:<len>]`.

#### What a capture contains

- **RAM:** `capture-snapshot` reads the RAM layout from QEMU and dumps every segment, including RAM that `q35` places above 4 GiB. `--ram-mib` is an optional check against the detected size. Guests with several memory backends (NUMA) remain unsupported.
- **Disk space:** the tool dumps RAM into a hidden directory next to the output file, so it needs up to twice the guest's RAM in free space there. Write the output to a real disk, not to `/tmp`, which many distributions keep in RAM.
- **CPU state:** `info registers` omits the system-call MSRs, `KERNEL_GS_BASE`, `PAT`, `CR8`, `XCR0`, and the upper vector registers. The tool reads them from QEMU's migration stream.

QEMU exports that state once per pause. To capture again, enter `cont` in the monitor and let the guest reach the target a second time. The tool stops with an error if the guest uses 5-level paging, if the vCPU is running a nested guest (Hyper-V, VBS, or WSL2), or if `RIP`, the stack, or an input address falls outside the captured pages. `--cpu <n>` selects a vCPU other than 0.

Recapture any `.bhs` file you made before format version 2. Those files lack the CPU state above, and they store zero in `R8` and `R9`.

The Windows demo plants a write to `0xDEADC0DE`. Add `--extra-gva 0xdeadc0de` when you capture it with `--working-set-only`, so the snapshot holds the page tables for that address. Otherwise the fuzzer may count the crash as `mmio_bail`.

### 2b. Ring-0 Kernel Fuzzing Demos (Linux and Windows 11)

`blog_hv` includes Ring-0 kernel targets for both operating systems that support both Architecture B static-snapshot capture and live in-guest NPT CoW verification underneath `uefi-loader`:

- **Linux Kernel Module ([tools/linux_kernel_fuzz_target/](../tools/linux_kernel_fuzz_target/))**:
  Build and load `bloghv_kfuzz_demo.ko` inside Ubuntu 26.04 (`make && sudo insmod bloghv_kfuzz_demo.ko`). Write `arm` to `/proc/bloghv_kfuzz` (`echo arm | sudo tee /proc/bloghv_kfuzz`) to print `KTARGET_READY INPUT_GVA=... INPUT_LEN_GVA=...`, disable local IRQs and preemption, and wait in Ring 0 (`CPL = 0`) for `capture-snapshot --from-qemu --working-set-only`. Write `live` to `/proc/bloghv_kfuzz` under `uefi-loader` to verify 15 live Ring-0 NPT CoW rollbacks across 4 non-swappable kernel pages.
- **Windows 11 WDM Driver ([tools/win_kernel_fuzz_target/](../tools/win_kernel_fuzz_target/))**:
  Cross-compile `bloghv_wkfuzz.sys` and `trigger_wkfuzz.exe` from Linux via MinGW-w64 (`make`), or compile natively with the Microsoft WDK (`build_wdk.cmd`, which links `vmmcall_msvc.asm`). Enable test-signing (`bcdedit /set testsigning on`), copy the two files and `start_driver.cmd` into one directory, and run `start_driver.cmd --arm` as administrator. The script signs and loads the driver, then starts the controller, which prints `WINTARGET_READY` and enters the Ring-0 `HIGH_LEVEL` wait loop for `capture-snapshot --from-qemu --working-set-only`. Run `start_driver.cmd --live` inside Windows 11 under `uefi-loader` to verify 15 live Ring-0 non-paged pool CoW rollbacks.

### 2c. Live Rollback Test under the Hypervisor

`qemu-live-test` boots a guest on four cores under `uefi-loader` and runs its live probe. In each round, the guest captures itself, changes its memory, and rolls back 15 times:

```sh
cargo run --bin qemu-live-test -- --target linux-user
cargo run --bin qemu-live-test -- --target linux-kernel
cargo run --bin qemu-live-test -- --target windows-user
cargo run --bin qemu-live-test -- --target windows-kernel
```

For `linux-kernel`, each round reads the kernel log and stops the test at a warning before it clears the log.

The test then waits 30 seconds and checks that the guest still works, because a rollback that loses an interrupt passes the probe and hangs the guest later. The hypervisor prevents that by holding the guest still ([hold.rs](../uefi-loader/src/hold.rs)):

- **Other CPUs:** from the capture to the release, only the capturing CPU runs. Every other CPU waits inside the hypervisor.
- **Interrupts:** they stay pending until the release, so no rollback can undo the work of an interrupt handler.
- **Timer:** the hypervisor hides the TSC-deadline timer from `CPUID`. The hardware compares deadlines with the real clock, so a guest whose clock went back would receive timer interrupts without end.
- **Device data:** a disk may finish a request during the snapshot. The release writes back only the bytes that the guest changed, so the disk's data survives next to them.
- **Registers outside the VMCB:** the snapshot also covers the AVX state, the protection keys, and the hardware breakpoints.
- **Interrupted events:** when a copy-on-write fault interrupts the delivery of an interrupt or exception, the hypervisor delivers it again.

A snapshot ends early if the guest accesses a device, waits for an interrupt (`HLT` or `MWAIT`), spends more than about two seconds on one iteration, or keeps the snapshot for more than about ten seconds in total. The guest then keeps its current memory and continues with all CPUs, and its next restore returns `u64::MAX`. Look for `[HV] Live snapshot ended early` in the serial log, which names the reason. A guest with one CPU has a weaker time limit: nothing interrupts an endless loop that contains no `PAUSE` instruction.

A Windows guest sometimes hangs before the Windows logo appears. `qemu-capture` and `qemu-live-test` notice this after 45 seconds and boot the guest again, up to three times. With any other runner, restart the VM yourself.

### 3. Bundle for Bare-Metal AMD Hardware or Run in QEMU

Run the captured `.bhs` snapshot across 4 lock-free cores in QEMU (zero guest OS disks, `-nic none`):

```sh
cargo run --bin qemu-fuzz -- --snapshot snapshots/ubuntu_target.bhs --smp 4
```

`qemu-fuzz` attaches the `.bhs` file as a read-only second disk, so it never copies the snapshot. It sizes the machine's memory to fit and refuses to start if the host would keep less than 3 GiB; `--mem` overrides both.

#### Reading the output

`[FUZZ-STATS]` counts how runs end. Any counter in this table marks runs that stopped before the target finished, and a `[GAP]` line names the cause once:

| Counter | Meaning | Remedy |
|---|---|---|
| `mmio_bail` | The target touched a page the snapshot lacks. | Capture all RAM. If you already did, the address belongs to a device; move the snapshot point. |
| `dirty_limit` | One run wrote to more than 2048 pages. | Raise `WORKER_MAX_DIRTY` and `WORKER_POOL_CAP` in `kernel/src/fuzz_os.rs`. |
| `timeouts` | The run used up its cycle budget. | Look for a loop or a wait on another CPU at the reported `RIP`. |
| `exit_limit` | The run caused more than 4096 VM exits. | Look for a loop around `CPUID` or another intercepted instruction at the reported `RIP`. |
| `idle` | The target executed `HLT` or `MWAIT`, so it waits for an interrupt or another CPU. | Move the snapshot point past the wait. |
| `unsupported` | The target used an MSR or instruction that no reset can undo. | Move the snapshot point past it. |
| `io_bail` | The target used port I/O. | Move the snapshot point past it. |
| `inject_fail` | The fuzzer could not write the input. | Check `--input-gva` and `--input-len-gva`. |
| `reset_fail` | A reset failed, so later results are unreliable. | Report a fuzzer bug. |

Each distinct crash produces several `[CRASH]` lines: the exception, the registers, the callers if no exception came first, and the input. `crash_cores` counts the cores that have found any crash.

A reset returns every page that a run changed to its golden content. Pages that the same core changes in run after run stay mapped, and the reset copies their content back instead. `[FUZZ-AUDIT]` confirms that shared golden RAM has not changed and that no page stays writable after a reset. For large snapshots, it checks an even sample of about 16,000 pages.

Build standalone bootable media for a dedicated bare-metal AMD machine or VMware Workstation:

```sh
cargo run --bin mk-fuzz-disk -- --snapshot snapshots/ubuntu_target.bhs
```

`mk-fuzz-disk` writes three artifacts under `target/boot_media/`:

- `target/boot_media/blog_hv-fuzz-uefi.img`: Flash directly to a USB stick (`sudo dd if=target/boot_media/blog_hv-fuzz-uefi.img of=/dev/sdX bs=4M status=progress && sync`) and boot any AMD-V/NPT bare-metal UEFI board (with Secure Boot disabled).
- `target/boot_media/blog_hv-fuzz-bios.img`: Legacy BIOS boot disk image for older boards or BIOS QEMU runs. The tool skips it when the snapshot exceeds 512 MiB, because the BIOS loader must place the snapshot below 4 GiB.
- `target/boot_media/blog_hv-fuzz-uefi.vmdk`: Monolithic sparse VMware Workstation disk image (enable **Virtualize AMD-V/RVI**, allocate multiple vCPUs, and attach no guest OS disk).

For snapshots above 512 MiB, pass `--vmdk` to build the VMDK as well.

#### What counts as a crash

By default, every CPU exception in this list ends the run as a crash: `#DE`, `#BP`, `#OF`, `#UD`, `#DF`, `#SS`, `#GP`, and `#PF`. Programs and kernels can also give up without any exception. The capture therefore records addresses that the guest reaches only after a fatal failure, and the fuzzer stops there:

| Name | Address | Failure |
|---|---|---|
| `abort` | `abort`, `__assert_fail`, and the failure message of the C library, `RaiseFailFastException` | The program ends itself, or the C library finds a damaged heap or stack. |
| `signal` | Linux `vfs_coredump` or `do_coredump` | A signal ends the process. |
| `panic` | Linux `panic` and `vpanic` | The kernel stops. |
| `oops` | Linux `oops_begin` | The kernel cannot handle its own exception. |
| `unhandled` | Windows `UnhandledExceptionFilter` | No handler took an exception. |
| `fastfail` | Windows handler of `int 0x29` | `__fastfail` ends the program or Windows. |
| `bugcheck` | Windows `KeBugCheckEx` and `KeBugCheck` | Windows stops with a blue screen. |

`qemu-capture` looks these addresses up during the boot that it captures, because they change every time, and checks that each one is executable code. For your own target, pass them to `capture-snapshot`: `--fatal <name>=<address>` adds one, and `--windows` finds those of the Windows kernel. `capture-snapshot --inspect` lists what a snapshot contains.

A `[CRASH]` line shows the original exception. If none came first, it shows `vec=none`, and `RIP` names the code that gave up. `FAILED=` adds the fatal address, and `CODE=` the signal, bug check, fast-fail, or exception code:

```
[CRASH] Worker #0 (iter #17) vec=none RIP=0x4011c8 CR2=0x0 ERR=0x0 MODE=user FAILED=abort@0x4011ec CODE=0x0
[CRASH] callers 0x4011c8 0x4011cd 0x401ae1
```

The fuzzer tells crashes apart by exception vector and `RIP`. Two bugs that fault inside the same helper, such as `memcpy`, therefore count as one: after you fix the first, fuzz again. Without an exception, it compares the chain of callers, so two failed assertions stay two crashes. Callers are return addresses: subtract 1 before you look one up with `addr2line`. Optimized code keeps no frame pointers, so the fuzzer searches the stack for return addresses. A chain can end early or contain a wrong entry after a call through a pointer.

#### Letting the guest OS handle exceptions

An operating system handles many exceptions as part of its normal work: the first use of a page, copy-on-write, a bad pointer in `copy_from_user`, or code in a `__try` block. By default, each of them counts as a crash. `--pass-exceptions` delivers them to the guest OS instead, and the fuzzer reports only what the OS cannot handle:

```sh
cargo run --bin qemu-capture -- --target windows-user --full
cargo run --bin qemu-fuzz -- --snapshot snapshots/win11_user_target_3g_full.bhs --pass-exceptions
```

This mode needs the OS's own code and data, so `qemu-fuzz` refuses it for a working-set capture. The crash line then shows both the original exception and the fatal address. `os_faults=` in the statistics counts the exceptions that the guest received.

No device or interrupt exists in a snapshot. If the OS has to read a page from disk, or waits for another CPU, the run ends as a gap (`idle`, `io_bail`, or `timeouts`), and its `[GAP]` line includes the input.

#### Sanitizers

A read one byte past a heap block, or an integer that overflows, usually raises no exception, so the fuzzer sees a normal run. A sanitizer build turns such errors into crashes:

```sh
cargo run --bin build-kasan-kernel                                  # once, for linux-kernel
cargo run --bin qemu-capture -- --target linux-user     --sanitize  # snapshots/ubuntu_target_3g_sanitized.bhs
cargo run --bin qemu-capture -- --target linux-kernel   --sanitize
cargo run --bin qemu-capture -- --target windows-user   --sanitize
cargo run --bin qemu-capture -- --target windows-kernel --sanitize
cargo run --bin qemu-fuzz -- --snapshot snapshots/ubuntu_target_3g_sanitized.bhs --check
```

`--sanitize` implies `--full`, and the snapshot switches `--pass-exceptions` on by itself: ASan and KASAN use memory that the OS maps on first use. Each target gets what its compiler supports:

| Target | Memory errors | Undefined behavior | Report |
|---|---|---|---|
| `linux-user` | ASan (GCC) | UBSan, with signed overflow | Text of the finding |
| `linux-kernel` | KASAN | UBSan in the kernel, and signed overflow in the module | KASAN's text. An overflow raises `#UD`. |
| `windows-user` | Windows' page heap | UBSan in trap mode, with signed overflow | Page fault or `#UD`, and the source line |
| `windows-kernel` | Driver Verifier's special pool | UBSan in trap mode, with signed overflow | Page fault or `#UD`, and the source line |

The text comes out of guest memory, not from a device. `[SOURCE]` lines follow with the place of the crash and its callers, because the snapshot carries the program's symbols. The `.txt` file of a saved crash holds both:

```
[REPLAY] report | AddressSanitizer: heap-buffer-overflow on address 0x6fd0435e0200 at pc 0x591ca2a194cb
[REPLAY] report | READ of size 1
[REPLAY] report | The heap block is at [0x6fd0435e01f0,0x6fd0435e0200), 16 bytes
[SOURCE] 0x591ca2a194cb parse_target at /home/ava/ufuzz/ubuntu_fuzz_target.c:156
```

An overflow in `windows-user`, `windows-kernel`, or the Linux module prints no text of its own. The vector is `#UD`, and the `[SOURCE]` line names the calculation.

**Speed.** On the development host, with four virtual cores under nested KVM, one sanitized run took about 720,000 cycles for `linux-user`, 450,000 for `linux-kernel`, 2,400,000 for `windows-user`, and 640,000 for `windows-kernel`. Page heap makes Windows map fresh pages in each run, which explains the third number.

**What each run parses.** A sanitizer knows the bounds of a heap block, not those of the fuzzer's input buffer. The harness therefore copies the input into a block of its exact size first. Keep that copy when you put your own parser into a harness. Small snapshots of a kernel target skip it, since they lack the kernel's allocator.

**Memory in RAM.** ASan turns `mlockall` into an empty function, so the harness locks memory through the system call itself and then fills every page it has mapped, including ASan's shadow memory and report code. Before the capture, the harness prints how much the kernel locked (`TARGET_LOCKED`).

**Replay.** `qemu-debug --sanitize` builds the target the same way and shows the sanitizer's full report, with the allocation's stack trace:

```sh
cargo run --bin qemu-debug -- --target linux-user --sanitize --input tools/test_inputs/heap_read.bin
```

**Unsigned overflow.** C defines what happens when an unsigned number wraps around, so UBSan ignores it. Clang can report it anyway, which exposes wrong length calculations but also flags code that wraps on purpose, such as hash functions. `--sanitize-unsigned` adds this check to `--sanitize` for `linux-user`. GCC has no such check, so the guest needs Clang: boot its disk as in [Linux Guest Disk](#linux-guest-disk) and run `sudo apt install clang`. Nobody has tested this option yet, because neither the guest image nor the host used for development had Clang.

**The KASAN kernel.** `build-kasan-kernel` downloads Linux 6.18, checks its SHA-256 sum, and builds it in `target/kasan-kernel/`, which takes about 15 minutes and 6 GB of disk space. QEMU boots that kernel directly, so the guest image stays unchanged. The bundled module and your own module both need this build: `make KDIR=target/kasan-kernel/linux SANITIZE=1`.

**Windows compilers.** GCC from MinGW-w64, which the tools use, ships no sanitizer runtime. It supports UBSan in trap mode only, and no ASan, so `windows-user` gets [page heap](#programs-and-drivers-without-source) for heap errors. Page heap misses errors on the stack and in global variables, which ASan would find. Two compilers support ASan for Windows programs: Microsoft's (Visual Studio Build Tools, `cl /fsanitize=address`) and Clang, for example from the `llvm-mingw` package. Neither is installed, and the tools do not use them yet. For drivers, no compiler offers more than special pool does.

#### Programs and drivers without source

Windows can catch heap errors in a program that you cannot recompile. With page heap, each allocation ends at the edge of a page, and the next page is inaccessible. A read or write past the end faults at once, and the fuzzer reports an ordinary `#PF` at the exact instruction. [start_target.cmd](../tools/start_target.cmd) switches it on for the bundled program. For another one, use an administrator terminal, and then restart the program:

```bat
set KEY=HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\parser.exe
reg add "%KEY%" /v GlobalFlag /t REG_DWORD /d 0x02000000 /f
reg add "%KEY%" /v PageHeapFlags /t REG_DWORD /d 3 /f
rem Undo: reg delete "%KEY%" /f
```

`gflags /p /enable parser.exe /full` sets the same values, but it belongs to the Debugging Tools for Windows, which the guest lacks. Blocks start at multiples of 16 bytes, so an overrun into the gap behind an odd-sized block goes unnoticed until the program frees the block.

For a driver, Driver Verifier's special pool does the same with pool memory. `start_driver.cmd --special-pool` uses it for the bundled driver:

```bat
sc start other
verifier /dif 1 /now /driver other.sys
```

Windows 11 accepts `/dif /now` only for a driver that already runs, and the setting ends with the next restart. Look at the output: a line with `0xC000…` beside the driver's name means that Windows refused, although the exit code stays 0. Windows 10 lacks `/dif`; there, run `verifier /volatile /flags 0x1` and then `verifier /volatile /adddriver other.sys` before the driver starts. `verifier /query` shows how many allocations special pool took. On Linux, KASAN covers the whole kernel, including a binary module's calls into it, but it checks the module's own accesses only if you can build the module for that kernel.

Capture both kinds of target with `--full` RAM and fuzz them with `--pass-exceptions`.

#### Saved crashes and exact replay

`qemu-fuzz` saves each distinct crash under `target/crashes/<snapshot>/`. The `.bin` file holds the input. Beside it, a `.txt` file records the snapshot, the vector, `RIP`, `CR2`, the error code, the registers, and the command that replays the input.

Replay runs the exact bytes several times, with a reset before each run and no mutation:

```sh
cargo run --bin qemu-fuzz -- --snapshot snapshots/ubuntu_target.bhs \
    --replay target/crashes/ubuntu_target/<crash>.bin --runs 5
```

Each run prints its result: a crash with its registers, a completed run, or the gap that ended it. The exit code sums up all runs:

| Exit code | Meaning |
|---|---|
| 0 | Every run ended in the same crash. |
| 3 | No run crashed. |
| 4 | The runs ended differently. |
| 1 | The tool failed. |
| 2 | The tool rejected the input: it is empty or longer than the snapshot accepts. |

#### Seeds and dictionaries

The fuzzer starts from the seed in the snapshot. Real formats need better material, so pass a directory with valid sample files, and a list of the words and magic values that the format uses:

```sh
cargo run --bin qemu-fuzz -- --snapshot snapshots/ubuntu_target.bhs --seeds samples/ --dict png.dict
```

Each file in the directory is one seed. The tool skips hidden files, subdirectories, empty files, and files longer than the snapshot accepts, and it tells you how many it skipped. The dictionary uses the format of AFL and libFuzzer, with one token per line:

```
# Comments start with a hash sign.
header="\x89PNG"
"IHDR"
```

A snapshot accepts inputs of up to 64 bytes unless you capture it with `--max-input <bytes>`, which allows up to 4096.

#### Coverage feedback

A bug behind a four-byte magic value stays out of reach of random changes: one input in four billion passes the check. Coverage feedback solves this. The tools compile each target with `-fsanitize-coverage=trace-pc,trace-cmp`, so the target itself notes in a map of 132 KiB which blocks ran, how closely the two sides of each comparison matched, and what the latest comparisons compared. After each run, the fuzzer reads that map and uses it in two ways:

- An input that reaches new code, or comes closer to a match, joins the corpus and serves as the start of further mutations.
- If a comparison failed, the fuzzer looks for one side of it in the input and puts the other side there. Most checks of magic values, types, and lengths fall within a few runs this way.

`[FUZZ-STATS]` shows `covered=` for the map entries seen so far and `corpus=` for the inputs kept. `qemu-fuzz` saves the corpus in `target/corpus/<snapshot>/`; pass that directory to `--seeds` to continue in a later session. `--no-coverage` switches the feedback off.

Five techniques can tell the fuzzer what a target runs. This table records why the tools use the first:

| Option | Speed | Reliability | Decision |
|---|---|---|---|
| Compiler instrumentation | A few instructions per block | Exact, and it sees the values in comparisons | Chosen |
| One-shot breakpoints (`int3`) | Nearly free once the known code has run | Exact for new blocks, but it needs a list of all blocks, and it sees no comparisons or loop counts | Rejected |
| Single steps (`RFLAGS.TF`) | One VM exit per instruction, hundreds of times slower | Exact | Rejected |
| Branch records (LBR) | Cheap | Holds only the last few branches, and nested virtualization often hides it | Rejected |
| Instruction sampling (IBS) | Cheap | Samples at random, so it misses new code | Rejected |

**Measured cost.** On the small `linux-user` and `linux-kernel` snapshots, a run took 226,000 to 231,000 cycles without instrumentation and 261,000 to 270,000 with feedback, which makes 13% to 19%. The instrumentation alone adds 1% to 3%; the rest goes into reading the map and resetting its pages. These numbers come from four cores under nested KVM, where other load on the host can double them.

Instrumentation needs source code. A library without these flags still runs, but the fuzzer learns nothing about it, and Microsoft's compiler does not support them. Breakpoints remain the best choice for a future mode that fuzzes programs without source.

#### Fuzzing your own parser

Each harness has one function under the line `REPLACE THIS FUNCTION WITH YOUR PARSER`:

| Target | File | Function |
|---|---|---|
| `linux-user` | [tools/ubuntu_fuzz_target.c](../tools/ubuntu_fuzz_target.c) | `parse_target` |
| `windows-user` | [tools/win_fuzz_target.c](../tools/win_fuzz_target.c) | `parse_target` |
| `linux-kernel` | [bloghv_kfuzz_demo.c](../tools/linux_kernel_fuzz_target/bloghv_kfuzz_demo.c) | `bloghv_kparse_packet` |
| `windows-kernel` | [bloghv_wkfuzz.c](../tools/win_kernel_fuzz_target/bloghv_wkfuzz.c) | `BlogHvWinKParse` |

Replace its body with a call to your parser, and leave the rest of the harness alone. The function gets a pointer to the input and its length. It may leak memory or change global state, because a reset follows each run. Then capture a full snapshot under a name of your own, so that the planted-bug check does not apply:

```sh
cargo run --bin qemu-capture -- --target linux-user --sanitize --max-input 1024 \
    --with mylib/parser.c --with mylib/parser.h --out snapshots/mylib.bhs
cargo run --bin qemu-fuzz -- --snapshot snapshots/mylib.bhs --seeds mylib/samples
```

**A library for a user-mode target.** `--with` adds a file or a compiler option to the build; repeat it as often as you need. It takes `.c` and `.h` files, objects, and static libraries (`.a`), and options such as `-lm` or `-DNDEBUG`. The build happens inside the Linux guest, so a static library must suit that guest, or MinGW-w64 for `windows-user`. Prefer source files: the tools compile them with the sanitizers and the coverage flags, whereas a finished library runs without either. Build a large library yourself with `-fsanitize-coverage=trace-pc,trace-cmp` and pass the `.a` file. Use the same `--with` options with `qemu-debug`.

**A function inside the Linux kernel.** The module can call any function that the kernel exports (`EXPORT_SYMBOL`). Include its header and call it with the input. Other functions need an export first: `build-kasan-kernel` leaves its source tree in `target/kasan-kernel/linux`, where you can add one and build again. Copy the input into a `kmalloc` block of its exact size, as the harness does, or KASAN cannot see an access past its end.

**A routine of a Windows driver.** If you have the driver's source, add the file with the parse routine to the `bloghv_wkfuzz.sys` rule in the [Makefile](../tools/win_kernel_fuzz_target/Makefile) and to `sources` of `WINDOWS_DRIVER` in `src/guest_vm.rs`, and call the routine from `BlogHvWinKParse`. If you only have the `.sys` file, let its own dispatch routine run: load the driver, open its device with `IoGetDeviceObjectPointer`, and send a request from `BlogHvWinKParse` with `IoBuildDeviceIoControlRequest` and `IoCallDriver`. The request must finish without waiting for hardware or another thread. Coverage feedback then sees the harness alone.

**Output.** A snapshot has no terminal, so the user-mode harnesses send standard output and standard error to `/dev/null` or `NUL` right before the capture. Your parser may print. If you write a harness of your own, do the same, or each message ends a run with `io_bail`.

**Choose a useful warm-up.** The harness parses a harmless input once before the capture, which loads code and fills allocator caches. A real sample does this better, because the OS loads pages on first use, and a snapshot has no disk to load them from. If a run stops with `io_bail` or `idle` at such a page, parse a typical sample during the warm-up.

#### Saved hangs and large runs

`qemu-fuzz` also keeps the input of each distinct hang (`timeouts`, `idle`, `exit_limit`) and of each run that writes to too much memory (`dirty_limit`). The files are `target/crashes/<snapshot>/hang-<RIP>.bin` and `memory-<RIP>.bin`. Replay them like a crash; `qemu-fuzz --replay` then prints how the run ended and exits with code 3.

### 4. Replay a Crash in an Interactive Guest

`qemu-debug` boots the same guest disk without `blog_hv`, opens a window, and feeds one input to the parse function that the fuzzer runs:

```sh
cargo run --bin qemu-debug -- --target linux-user     --input target/crashes/ubuntu_target/<crash>.bin
cargo run --bin qemu-debug -- --target linux-kernel   --input target/crashes/linux_kernel_target/<crash>.bin
cargo run --bin qemu-debug -- --target windows-user   --input target/crashes/win11_user_target/<crash>.bin
cargo run --bin qemu-debug -- --target windows-kernel --input target/crashes/win11_kernel_target/<crash>.bin
```

The tool prints the crash that the guest OS reported and compares it with the fuzzer's `.txt` file. The guest then stays open until you close its window or press Ctrl+C, and QEMU discards every disk change. After a Windows bug check, QEMU pauses the guest instead of restarting it, so you can still inspect its memory. The driver reports a bug check before Windows writes its memory dump, because the dump sometimes hangs at 0% in the Windows guest. The report and the GDB server work in either case. `--check` skips the window and the pause, and exits with code 3 if the crash differs.

For the kernel targets, the tool loads the module or driver, prints its addresses, and waits for Enter before it sends the input. Attach GDB during that pause. The tool prints the full command; it has this form:

```sh
gdb -ex 'target remote 127.0.0.1:1234' -ex 'hbreak *<PARSE_RIP>' -ex continue
```

Use `hbreak`, since a hardware breakpoint leaves guest memory unchanged. `--gdb-port` selects another port. QEMU accepts GDB connections from this computer only.

Neither image contains a debugger. The Ubuntu guest has GCC, and `sudo apt install gdb` adds GDB for that session only, because `qemu-debug` discards disk changes. The Windows guest has Driver Verifier (`verifier.exe`) but no WinDbg, `cdb`, or `kd`. GDB on the host needs no change to either guest: `qemu-debug` prints the command that attaches it.

The test tools start Windows from `images/overlays/cap_win.qcow2`, which reports an expired evaluation license. The golden image below it still reports a valid one. Windows runs the tests in either case, but an expired evaluation can shut itself down after about an hour, so keep debugging sessions short.

#### Large guests

The UEFI disk has two partitions: a small FAT32 one with the programs, and a raw one with the snapshot. `snapshot-loader.efi` starts first. It reads the snapshot through the firmware's own disk drivers into as many memory chunks as it needs, then starts the regular bootloader. Neither FAT32's 4 GiB file limit nor the need for one unbroken run of memory applies.

The fuzzing machine's RAM now sets the limit. It must hold the stored (non-zero) pages, plus 2 MiB of page tables per GiB of guest RAM for each core, plus about 1 GiB. For example, a snapshot with 32 GiB of stored pages on 16 cores needs about 34 GiB.

Test a size before you rely on it. `--bulk-mib` adds stored RAM to the self-test snapshot and checks that every sampled page arrived at the right address:

```sh
cargo run --bin capture-snapshot -- --selftest-target --bulk-mib 10240 --out snapshots/selftest_10g.bhs
cargo run --bin qemu-fuzz -- --selftest --snapshot snapshots/selftest_10g.bhs --check
```

`--selftest` makes `--check` apply the rules of the self-test to the given file.

### 5. Report over the Network

The serial port stays the default output. A machine without one, or a room full of them, can also report to a collector over UDP. `fuzz-collect` receives the reports, shows live statistics for each machine, and saves crashes in the format that `--replay` reads.

**Use an isolated network.** The traffic has no encryption and no login. Anyone on that network can read your crashes, send false ones, or, with network boot, replace the program that a machine starts. Connect the fuzzing machines and the collector through a switch of their own, and bind the collector to the address on that network.

Test it in QEMU first:

```sh
# Terminal 1
cargo run --bin fuzz-collect -- --bind 127.0.0.1:8437 --snapshot snapshots/ubuntu_target.bhs
# Terminal 2
cargo run --bin qemu-fuzz -- --snapshot snapshots/ubuntu_target.bhs --report-port 8437
```

For a real machine, give its boot disk both addresses:

```sh
cargo run --bin mk-fuzz-disk -- --snapshot snapshots/ubuntu_target.bhs \
    --report-to 192.168.7.1:8437 --own-address 192.168.7.20
cargo run --bin fuzz-collect -- --bind 192.168.7.1:8437
```

Give every machine an address of its own. All must sit in the same network segment as the collector, because the fuzzing OS knows no router.

Workers never wait for the network. They record a crash in their own memory and go on, while the first core sends reports between two of its runs. The fuzzing OS numbers each report and repeats it until the collector confirms it, so a lost packet or a collector that starts late costs nothing. Statistics go out once every few seconds without confirmation. A report that the collector cannot write to disk stays unconfirmed and arrives again.

In QEMU, a run took about 266,000 cycles without reporting and 273,000 with it, so reporting costs about 3%. A network boot of a 3 GB Windows snapshot took two and a half minutes, including 20 seconds of fuzzing.

**Network cards.** The driver (`kernel/src/e1000e.rs`) supports the Intel 82574L, which QEMU emulates as `e1000e`. It polls the card and uses no interrupts. Nobody has tried it on a physical card, and other models need a driver of their own. Without a supported card, the fuzzing OS prints `[NET] Found no Intel 82574L network card` and reports on the serial port only.

### 6. Boot over the Network

A machine can also load everything from the collector: the loader, the kernel, and the snapshot. `mk-fuzz-disk --netboot` takes the collector's address and writes the files to `target/netboot/`:

```sh
cargo run --bin mk-fuzz-disk -- --snapshot snapshots/ubuntu_target.bhs --netboot 192.168.7.1:8437
cargo run --bin fuzz-collect -- --bind 192.168.7.1:8437 --serve target/netboot
```

`fuzz-collect` serves that directory over HTTP on the same port number and receives the reports there too. The boot runs in two steps:

1. The firmware fetches `snapshot-loader.efi`. UEFI HTTP boot takes it from `http://192.168.7.1:8437/snapshot-loader.efi`. For PXE, put this small file on a TFTP server.
2. `snapshot-loader.efi` downloads the rest over HTTP, since TFTP is too slow for a snapshot of several gigabytes. It compares the SHA-256 sum of each file with the one in `files.txt` and refuses to start if they differ.

The sums catch damaged downloads, not an attacker, who could replace `files.txt` as well.

Your DHCP server must give each machine an address and name the first file. With dnsmasq on the isolated network, for example:

```
interface=enp5s0
dhcp-range=192.168.7.20,192.168.7.99,12h
# UEFI HTTP boot
dhcp-vendorclass=set:http,HTTPClient
dhcp-option-force=tag:http,option:vendor-class,HTTPClient
dhcp-boot=tag:http,http://192.168.7.1:8437/snapshot-loader.efi
# PXE
enable-tftp
tftp-root=/srv/tftp
dhcp-boot=tag:!http,snapshot-loader.efi
```

The fuzzing OS keeps the address that the firmware received and does not renew it. Use a long lease, or reserve the addresses.

Test the whole path in QEMU, whose built-in DHCP and TFTP servers stand in for your own:

```sh
cargo run --bin mk-fuzz-disk -- --snapshot snapshots/ubuntu_target.bhs --netboot 10.0.2.2:8437
cargo run --bin fuzz-collect -- --bind 127.0.0.1:8437 --serve target/netboot
cargo run --bin qemu-fuzz -- --snapshot snapshots/ubuntu_target.bhs --netboot target/netboot
```

The firmware must support HTTP and RAM disks (`EFI_HTTP_PROTOCOL`, `EFI_RAM_DISK_PROTOCOL`). OVMF does. Switch Secure Boot off.
