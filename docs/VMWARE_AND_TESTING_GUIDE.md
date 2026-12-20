# Booting Ubuntu 26.04 and Windows 11 Under `blog_hv` (QEMU and VMware Workstation)

This guide covers building `blog_hv`'s transparent Type-1 AMD-V UEFI hypervisor, booting Ubuntu 26.04 LTS and Windows 11 Enterprise Evaluation guests underneath it in QEMU or VMware Workstation, running live NPT Copy-on-Write snapshot probes, and operating the Architecture B bare-metal fuzzer.

## Target ISOs

Place both installation ISOs in `isos/` (`.gitignore` excludes this directory):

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

- `target/boot_media/blog_hv-uefi.img`: Raw 64 MiB GPT disk containing `\EFI\BOOT\BOOTX64.EFI` inside an EFI System Partition (for QEMU OVMF or raw USB flashing).
- `target/boot_media/blog_hv-uefi.vmdk`: Monolithic sparse VMDK that `qemu-img` converts from the raw GPT image for VMware Workstation. If `qemu-img` is absent, `mk-uefi-disk` prints a warning and writes only the raw image.

To override automatic bootloader discovery with a specific EFI binary and kernel command line, pass `--target` and `--opts`:

```sh
cargo run --bin mk-uefi-disk -- \
  --target '\casper\vmlinuz' \
  --opts 'initrd=\casper\initrd console=ttyS0,115200n8 maxcpus=1'
```

`--opts` requires `--target`. This override applies only to VMs you launch manually in VMware or with the standalone QEMU commands below; every Cargo runner builds its own boot disk without the override.

## Golden Base Images (`images/`)

Pre-installed `.qcow2` base images live in `images/` (`.gitignore` excludes this directory). Each image stores an internal `golden` snapshot (`qemu-img snapshot -l <image>`) and logs automatically into user `ava` (password `ava`, passwordless `sudo` on Ubuntu, local Administrator on Windows 11):

| Image | OS | Virtual Size | Home Directory Contents |
| --- | --- | --- | --- |
| `images/ubuntu-26.04-server-golden.qcow2` | Ubuntu 26.04.1 LTS Server (Linux 7.0) | 25 GiB | `/home/ava/guest_snapshot_probe` (static binary) and `guest_snapshot_probe.c`; autologin on `tty1` and `ttyS0` |
| `images/ubuntu-26.04-desktop-golden.qcow2` | Ubuntu 26.04.1 LTS Desktop (GNOME) | 35 GiB | `/home/ava/guest_snapshot_probe`, `guest_snapshot_probe.c`, `open_demo_terminal.sh`; GDM3 autologin opening a terminal in `/home/ava` |
| `images/windows-11-eval-golden.qcow2` | Windows 11 Enterprise 25H2 Eval (Build 26100) | 50 GiB | `C:\Users\ava\win_snapshot_probe.c` and `open_terminal.cmd`; AutoLogon opening Windows Terminal in `C:\Users\ava` |

Boot any golden image underneath `blog_hv`'s multicore (4-vCPU) hypervisor without changing the base image (`--golden` enables QEMU `-snapshot` automatically so QEMU discards every write on exit):

```sh
# Windows 11 Enterprise 25H2 Desktop (4 vCPUs, 6 GiB RAM)
cargo run --bin qemu-win11 -- --golden

# Ubuntu 26.04.1 LTS Desktop (4 vCPUs, 4 GiB RAM)
cargo run --bin qemu-ubuntu -- --golden

# Ubuntu 26.04.1 LTS Server (4 vCPUs, 4 GiB RAM)
cargo run --bin qemu-ubuntu -- --golden --server
```

To keep changes in a separate working disk backed by a golden image, create an overlay:

```sh
qemu-img create -f qcow2 -b "$(pwd)/images/windows-11-eval-golden.qcow2" -F qcow2 work-win11.qcow2
cargo run --bin qemu-win11 -- --no-iso --disk work-win11.qcow2
```

Passing `--golden --writable` modifies the golden base image directly. Because an overlay stores only deltas against its backing file, changing the base image corrupts every overlay stacked on top of it. The runner therefore refuses `--golden --writable` whenever an overlay in `images/overlays/` points to that base image.

## Guest Disks for the Automated Tools

`qemu-capture`, `qemu-live-test`, and `qemu-debug` boot two prepared overlay disks. Git ignores both files, so a fresh clone lacks them and the tools exit with the missing file path. Create each disk once on top of its matching golden image:

| Guest disk | Golden backing image | Targets |
| --- | --- | --- |
| `images/overlays/cap_kub.qcow2` | `images/ubuntu-26.04-server-golden.qcow2` | `linux-user`, `linux-kernel` |
| `images/overlays/cap_win.qcow2` | `images/windows-11-eval-golden.qcow2` | `windows-user`, `windows-kernel` |

None of the automated tools modify these disks. They require `/dev/kvm` with nested AMD-V and launch guests without a network card, so install every package before capturing. Pass `--disk` to select another image that satisfies the same requirements. The unattended answer files in [tools/unattend/](../tools/unattend/) configure the user account, automatic login, and consoles for the golden images.

### Linux Guest Disk

Create the overlay and boot it natively (`--install` omits `blog_hv` and persists disk writes):

```sh
mkdir -p images/overlays
qemu-img create -f qcow2 -F qcow2 -b "$(pwd)/images/ubuntu-26.04-server-golden.qcow2" images/overlays/cap_kub.qcow2
cargo run --bin qemu-ubuntu -- --install --no-iso --headless --disk images/overlays/cap_kub.qcow2
```

Your terminal attaches to the guest's serial console. Install the build tools inside the guest, then power it off:

```sh
sudo apt update
sudo apt install -y gcc make linux-headers-$(uname -r) gcc-mingw-w64-x86-64
sudo poweroff
```

The automated tools drive the guest over that serial console and depend on five settings (the server golden image already provides the first three):

- **Automatic login on `ttyS0`**: Boot must land at a `bash` prompt in the home directory (`:~$ `).
- **Kernel logs on `ttyS0`**: The `linux-kernel` module prints its addresses with `printk`, so the kernel command line must include `console=ttyS0`.
- **Passwordless `sudo`**.
- **Native build tools**: `gcc` with static C libraries, `make`, and headers matching the running kernel (reinstall headers after any kernel upgrade).
- **MinGW-w64**: When the host lacks `x86_64-w64-mingw32-gcc`, the tools cross-compile Windows targets inside this Linux guest.

### Windows Guest Disk

Create the overlay and boot it natively with writes enabled:

```sh
mkdir -p images/overlays
qemu-img create -f qcow2 -F qcow2 -b "$(pwd)/images/windows-11-eval-golden.qcow2" images/overlays/cap_win.qcow2
cargo run --bin qemu-win11 -- --install --no-iso --disk images/overlays/cap_win.qcow2
```

`windows-user` needs no further guest setup. For `windows-kernel`, run these commands in an elevated terminal and shut the guest down:

```bat
bcdedit /set testsigning on
reg add HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System /v EnableLUA /t REG_DWORD /d 0 /f
shutdown /s /t 0
```

The first command lets Windows load a test-signed driver. The second disables UAC so the logon terminal runs with administrator privileges. Both weaken Windows security; apply them only to this disposable guest disk.

This disk stores no driver. Before each run, the tools compile the driver from `tools/win_kernel_fuzz_target/` and attach it on a secondary drive, where [start_driver.cmd](../tools/win_kernel_fuzz_target/start_driver.cmd) signs and loads it. Source edits therefore take effect on the very next run.

Every Windows target relies on two settings that the golden image provides:

- **Automatic logon into `cmd.exe`**: The tools type commands over an emulated US keyboard and redirect command output to `COM1`.
- **Predictable screen layout**: The tools detect the terminal in a screenshot of at least 1280x720 pixels by looking for a dark window with light text in the upper left and a light desktop to its right (matching the golden image's 1280x800 screen).

Keep Hyper-V, VBS, and WSL2 disabled; snapshot capture fails if the guest runs its own hypervisor.

## Booting Targets in VMware Workstation

Both ISOs and `target/boot_media/blog_hv-uefi.vmdk` run directly in VMware Workstation on an AMD-V host:

1. Create a new VM in VMware Workstation with **UEFI** firmware and disable Secure Boot (**VM Settings > Options > Advanced**).
2. Enable nested AMD-V in **VM Settings > Processors > Virtualize AMD-V/RVI**. Allocate 1–4 vCPUs (`blog_hv` supports up to 16 logical CPUs via SMP `INIT-SIPI-SIPI` virtualization).
3. Attach `target/boot_media/blog_hv-uefi.vmdk` as the primary boot disk (SATA 0:0) and attach either an OS `.iso` or an installed OS virtual disk as a secondary SATA or CD-ROM device.
4. Optionally add a virtual Serial Port (COM1) redirected to a file or named pipe to capture `[HV]` and `[GUEST]` logs.
5. Power on the VM. Firmware starts `blog_hv`'s `BOOTX64.EFI`, which initializes multicore AMD-V pass-through virtualization, hides its 48 MiB reserved arena in NPT and `GetMemoryMap`, and chainloads the attached Ubuntu or Windows bootloader automatically (including confirming the Windows CD boot prompt).

## Booting Targets in QEMU (OVMF + Nested KVM or TCG)

Launch either OS runner with Cargo. Each runner builds its own boot disk under `target/guest-vm/<pid>` and deletes it on exit, allowing concurrent runs. Runners refuse to start if the host would have less than 3 GiB of free RAM remaining. Each runner defaults to 4 vCPUs when `/dev/kvm` is available (1 vCPU under TCG) and accepts `--golden`, `--server` (`qemu-ubuntu` only), `--writable`, `--install`, `--smp <n>`, `--iso <path>`, `--no-iso`, `--disk <path>`, `--mem <size>`, `--headless`, and extra QEMU flags after `--`:

```sh
# 1. One-time native multi-core install onto a new qcow2 disk (no blog_hv overhead)
qemu-img create -f qcow2 win11.qcow2 50G
cargo run --bin qemu-win11 -- --install --disk win11.qcow2

# 2. Boot the installed disk underneath multicore blog_hv (no ISO needed)
cargo run --bin qemu-win11 -- --no-iso --disk win11.qcow2

# Or boot either ISO directly underneath blog_hv
cargo run --bin qemu-win11
cargo run --bin qemu-ubuntu
```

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

Windows 11 25H2 requires `x86-64-v2` instructions (`+cx16,+ssse3,+sse4.1,+sse4.2,+popcnt`) alongside `+npt`:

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

`uefi-loader` automatically confirms the Windows `Press any key to boot from CD or DVD...` prompt and hands control to `winload.efi` and `ntoskrnl.exe`. The serial log reports `[HV] vCPU #0 EFER WRMSR #1` (`winload.efi`) followed by `[HV] vCPU #0 EFER WRMSR #2` (`ntoskrnl.exe` at `0xfffff8...`).

## Live Guest Snapshot Probes

Both guests invoke the `BLOGHV` `VMMCALL` hypercall ABI (`RAX = 0x424C4F4748560000 | op`, defined as `HC_*` in the C probes and `hypervisor::svm::snapshot::hypercall::*` in Rust):

| Op | C Probe Constant | Purpose |
| --- | --- | --- |
| `0x0001` | `HC_PING` | Returns `0x424C4F4748564F4B`, capability flags (`NPT`, snapshot active, fuzz mode), `CPUID` exit count, and `EFER` write count |
| `0x0002` | `HC_SNAPSHOT_CAPTURE` | Parks sibling CPUs, saves `Vmcb`, `GuestRegisters`, `XSaveArea`, and `TSC`, then write-protects guest NPT leaves; returns `0` on capture, `1..N` after restore, and `u64::MAX` on failure |
| `0x0003` | `HC_SNAPSHOT_RESTORE` | Reverts CoW dirty pages in NPT, flushes guest ASID TLB, restores CPU/SSE state, and recomputes `tsc_offset`; returns `u64::MAX` without changes if no snapshot is active |
| `0x0004` | `HC_SNAPSHOT_STATS` | Returns reset count, CoW faults, current dirty count, free scratch frames, I/O bailouts, and peak dirty count |
| `0x0005` | `HC_SNAPSHOT_RELEASE` | Commits modified bytes, restores writable NPT mappings, returns scratch frames to the pool, and unparks sibling CPUs |
| `0x0006` | `HC_FUZZ_START` | Captures a snapshot and enables `IOIO_PROT` hardware I/O bailout |
| `0x0007` | `HC_FUZZ_DONE` | Resets execution to the active fuzzing snapshot |
| `0x0008` | `HC_LOG_CHAR` | Writes `RDI as u8` directly to the hypervisor COM1 log |

Compile the Linux probe (`tools/guest_snapshot_probe.c`) inside a booted Ubuntu 26.04 guest:

```sh
gcc -O2 -static -Wall -Wextra -o guest_snapshot_probe tools/guest_snapshot_probe.c
```

Cross-compile the Windows 11 probe (`tools/win_snapshot_probe.c`) with MinGW-w64:

```sh
x86_64-w64-mingw32-gcc -O2 -Wall -Wextra -o win_snapshot_probe.exe tools/win_snapshot_probe.c
```

## Architecture B: Bare-Metal Static-Snapshot Fuzzing Workflow

Architecture B runs `blog_hv`'s dedicated bare-metal fuzzing OS (`kernel/src/fuzz_os.rs`) directly on an AMD machine (or multi-core QEMU/VMware) with zero live guest OS, zero PCIe DMA, and lock-free per-core NPT Copy-on-Write fuzz loops.

### 1. Run the Built-In Multi-Core Demo and Self-Test Targets

Generate the built-in 64-bit buggy parser snapshot, attach it to the bare-metal fuzzing OS as a second disk, and launch 4 lock-free AMD-V workers in QEMU:

```sh
cargo run --bin qemu-fuzz -- --demo --smp 4
```

Pass `--headless` to omit the QEMU display window and stream logs to `stdio`. Pass `--check` to have `qemu-fuzz` validate the run automatically.

After modifying the hypervisor or fuzzing OS, run the self-test snapshot:

```sh
cargo run --bin qemu-fuzz -- --selftest --check
```

The self-test guest verifies that general-purpose registers, MSRs, vector state, and RAM still hold their captured values, then scrambles them all. Any crash signals a state leak across resets, with `CR2` holding the failed check number. Dedicated inputs also exercise an endless loop, a missing page, port I/O, an unsupported MSR, and the dirty-page limit. A healthy build prints `crashes=0`, `reset_fail=0`, and `[FUZZ-AUDIT] golden RAM intact`; `--check` enforces every criterion.

### 2. Capture a Real Target Snapshot (`.bhs`) from QEMU

`qemu-capture` boots a guest, compiles and launches a bundled target, and captures a `.bhs` snapshot with no manual interaction while discarding all guest disk writes:

```sh
cargo run --bin qemu-capture -- --target linux-user       # snapshots/ubuntu_target.bhs
cargo run --bin qemu-capture -- --target linux-kernel     # snapshots/linux_kernel_target.bhs
cargo run --bin qemu-capture -- --target windows-user     # snapshots/win11_user_target.bhs
cargo run --bin qemu-capture -- --target windows-kernel   # snapshots/win11_kernel_target.bhs

# Capture all RAM of an 8 GiB guest: snapshots/linux_kernel_target_8g_full.bhs
cargo run --bin qemu-capture -- --target linux-kernel --full --mem 8G
```

The tool writes into a temporary directory beside the output path and moves the snapshot into place only after every verification passes, so a failed capture never overwrites an existing `.bhs` file. It also cleans up leftover directories from interrupted runs.

Fuzz the captured snapshot and validate the results:

```sh
cargo run --bin qemu-fuzz -- --snapshot snapshots/win11_user_target.bhs --check
```

`--check` waits 45 seconds after the first `[FUZZ-STATS]` line (`--seconds` overrides this window) and evaluates the next statistics line the fuzzer emits. If the fuzzer exits or hangs before that line arrives, the check fails. A run passes only when every condition below holds:

- Every worker core triggers a crash, zero runs hit capture gaps, every reset succeeds, and golden RAM stays intact. Working-set snapshots permit up to 5% missing-page exits because the target may reach uncaptured OS pages.
- At most 5% of all executions terminate as `timeouts`, `idle`, or `exit_limit`. The verdict prints all three counters.
- Bundled targets crash at the exact address of their planted bug (`qemu-fuzz` identifies bundled snapshots by filename prefix, such as `win11_user_target`). Any other snapshot filename accepts any crash address.

See [Guest Disks for the Automated Tools](#guest-disks-for-the-automated-tools) for guest disk setup. When the host lacks MinGW-w64, the tools build Windows binaries inside the Linux guest and cache them under `target/windows-tools/`.

#### Capturing your own target manually

Boot a golden image overlay with a Unix HMP monitor socket (`-monitor unix:target/vm/cap_mon.sock,server,nowait`) and one vCPU (`-smp 1`), launch a target that locks its pages in RAM (`mlockall` on Linux or `VirtualLock` on Windows, as in [tools/ubuntu_fuzz_target.c](../tools/ubuntu_fuzz_target.c)), and pause at target entry. Then run `capture-snapshot`:

```sh
cargo run --bin capture-snapshot -- \
  --from-qemu \
  --monitor target/vm/cap_mon.sock \
  --input-gva 0x4b4000 \
  --input-max-len 64 \
  --input-len-gva 0x4b0100 \
  --seed seed.bin \
  --out snapshots/ubuntu_target.bhs

# Inspect header, registers, fatal hooks, and sparse physical RAM regions:
cargo run --bin capture-snapshot -- --inspect snapshots/ubuntu_target.bhs
```

By default, `capture-snapshot` stores all non-zero guest RAM. Use this full-RAM mode for real parsers so the target can follow arbitrary heap or OS pointers; only device MMIO remains unmapped. Zero-filled pages consume no file space (an 8 GiB Windows 11 guest captured shortly after boot produces roughly a 3.6 GB file).

`--working-set-only` fits small demos by storing a heuristic subset of pages, so any stray access ends early as `mmio_bail`:

- For Ring-3 snapshots (`CPL = 3`), it saves the process's mapped user pages and page tables (~1 MiB) and omits kernel pages.
- For Ring-0 snapshots (`CPL = 0`, or with `--kernel-working-set`), it saves pages around `RIP`, `RSP`, the input addresses, descriptor tables, `GS.base`, and nearby direct `call`/`jmp` targets, without chasing heap pointers or indirect calls. Pass `--extra-gva <va>[:<len>]` to add missing ranges.

#### What a capture records

- **RAM**: `capture-snapshot` queries QEMU's memory layout and dumps every RAM segment, including memory that `q35` places above 4 GiB. `--ram-mib` checks the detected total against an expected value. Multi-backend NUMA guests remain unsupported.
- **Disk space**: The tool stages RAM dumps in a hidden directory next to the output path, requiring up to twice the guest's RAM in free disk space there. Write outputs to a physical disk rather than a RAM-backed `/tmp`.
- **CPU state**: Because QEMU's `info registers` omits syscall MSRs, `KERNEL_GS_BASE`, `PAT`, `CR8`, `XCR0`, and upper vector registers, `capture-snapshot` extracts them from QEMU's migration stream.

QEMU emits migration state once per pause; to capture a second time, type `cont` in the monitor and let the guest reach target entry again. The tool rejects 5-level paging, active nested hypervisors (Hyper-V, VBS, or WSL2), or missing pages for `RIP`, `RSP`, or input buffers. Pass `--cpu <n>` to capture a vCPU other than 0.

Recapture any `.bhs` file built with format version 1: those files lack the migration-stream MSRs and store zero in `R8` and `R9`.

When capturing the Windows demo with `--working-set-only`, pass `--extra-gva 0xdeadc0de` so the snapshot includes the page tables covering its planted fault address; otherwise the fuzzer may report `mmio_bail` instead of `#PF`.

### 2b. Ring-0 Kernel Fuzzing Demos (Linux and Windows 11)

`blog_hv` ships Ring-0 kernel targets for both operating systems covering both Architecture B static snapshots and live NPT CoW testing under `uefi-loader`:

- **Linux Kernel Module ([tools/linux_kernel_fuzz_target/](../tools/linux_kernel_fuzz_target/))**: Build and load `bloghv_kfuzz_demo.ko` inside Ubuntu 26.04 (`make && sudo insmod bloghv_kfuzz_demo.ko`). Writing `arm` to `/proc/bloghv_kfuzz` (`echo arm | sudo tee /proc/bloghv_kfuzz`) logs `KTARGET_READY INPUT_GVA=... INPUT_LEN_GVA=...`, disables local IRQs and preemption, and waits in Ring 0 (`CPL = 0`) for `capture-snapshot --from-qemu --working-set-only`. Writing `live` to `/proc/bloghv_kfuzz` under `uefi-loader` runs 15 live Ring-0 NPT CoW rollbacks across 4 non-swappable kernel pages.
- **Windows 11 WDM Driver ([tools/win_kernel_fuzz_target/](../tools/win_kernel_fuzz_target/))**: Cross-compile `bloghv_wkfuzz.sys` and `trigger_wkfuzz.exe` from Linux with MinGW-w64 (`make`), or build natively with the Microsoft WDK (`build_wdk.cmd`, which links `vmmcall_msvc.asm`). After enabling test-signing (`bcdedit /set testsigning on`), place both binaries alongside `start_driver.cmd` and run `start_driver.cmd --arm` as administrator. The script signs and loads the driver, then starts the controller, which prints `WINTARGET_READY` and enters a Ring-0 `HIGH_LEVEL` wait loop for `capture-snapshot --from-qemu --working-set-only`. Running `start_driver.cmd --live` under `uefi-loader` verifies 15 live Ring-0 non-paged pool CoW rollbacks.

### 2c. Live Rollback Test under the Hypervisor

`qemu-live-test` boots a 4-vCPU guest underneath `uefi-loader` and runs its live rollback probe across multiple rounds (5 by default, 15 rollbacks per round):

```sh
cargo run --bin qemu-live-test -- --target linux-user
cargo run --bin qemu-live-test -- --target linux-kernel
cargo run --bin qemu-live-test -- --target windows-user
cargo run --bin qemu-live-test -- --target windows-kernel
```

For `linux-kernel`, each round inspects the kernel log and aborts on any warning before clearing the ring buffer.

After the probe finishes, the test waits 30 seconds and checks guest responsiveness, catching lost interrupts that pass the probe yet freeze the OS seconds later. The hypervisor prevents lost state by holding the guest still ([hold.rs](../uefi-loader/src/hold.rs)):

- **Sibling CPUs**: From capture to release, only the capturing CPU executes guest code while every other CPU waits inside the hypervisor.
- **Interrupts**: External interrupts stay pending in the local APIC until release, preventing a rollback from undoing an interrupt handler.
- **Timers**: The hypervisor masks the TSC-deadline timer in `CPUID` because hardware compares deadlines against the real host clock; a guest with a rewound `TSC` would otherwise receive continuous timer interrupts.
- **DMA completions**: On release, the hypervisor commits only bytes the guest changed so concurrent disk DMA writes survive beside them.
- **Non-VMCB state**: Snapshots save and restore AVX registers, protection keys, and hardware breakpoints.
- **Event redelivery**: If a CoW `#NPF` interrupts delivery of an exception or interrupt, the hypervisor redelivers that event.

A live snapshot ends early if the guest accesses a device, executes `HLT` or `MWAIT`, exceeds about two seconds on a single iteration, or stays active longer than about ten seconds total. The guest keeps its current memory, all CPUs resume, and the next restore returns `u64::MAX`. The serial log prints `[HV] Live snapshot ended early` with the exact reason. Single-CPU guests have a weaker timeout guard because nothing interrupts an infinite loop that contains no `PAUSE` instruction.

Windows occasionally hangs before showing the boot logo. `qemu-capture` and `qemu-live-test` detect this after 45 seconds and retry up to three times; with manual runners, restart the VM yourself.

### 3. Bundle for Bare-Metal AMD Hardware or Run in QEMU

Run any `.bhs` snapshot across 4 lock-free cores in QEMU (no guest OS disks, `-nic none`):

```sh
cargo run --bin qemu-fuzz -- --snapshot snapshots/ubuntu_target.bhs --smp 4
```

`qemu-fuzz` attaches the `.bhs` file directly as a read-only second disk without copying it, sizes guest RAM automatically, and refuses to start if the host would keep less than 3 GiB of free RAM (`--mem` overrides both).

#### Reading the output

`[FUZZ-STATS]` tracks how iterations finish. Any non-zero gap counter indicates runs that ended before target completion, and `[GAP]` prints the first occurrence with its cause:

| Counter | Meaning | Remedy |
| --- | --- | --- |
| `mmio_bail` | The target touched a page missing from the snapshot. | Capture full RAM (`--full`). If you already did, the address belongs to a device; move the snapshot point. |
| `dirty_limit` | One run modified more than 2048 pages. | Raise `WORKER_MAX_DIRTY` and `WORKER_POOL_CAP` in `kernel/src/fuzz_os.rs`. |
| `timeouts` | The run exhausted its cycle budget. | Inspect the reported `RIP` for an infinite loop or spin-wait on another CPU. |
| `exit_limit` | The run triggered more than 4096 VM exits. | Inspect the reported `RIP` for a loop around `CPUID` or another intercepted instruction. |
| `idle` | The target executed `HLT` or `MWAIT` while waiting for an interrupt or sibling CPU. | Move the snapshot point past the wait. |
| `unsupported` | The target used an MSR or instruction that resets cannot undo. | Move the snapshot point past it. |
| `io_bail` | The target executed port I/O. | Move the snapshot point past it. |
| `inject_fail` | The fuzzer could not write the input buffer. | Verify `--input-gva` and `--input-len-gva`. |
| `reset_fail` | A reset failed, invalidating subsequent runs. | File a fuzzer bug. |

Each distinct crash prints `[CRASH]` lines with the exception vector, register state, call chain (for non-exception failures), sanitizer text if present, and input bytes. `crash_cores` counts how many worker cores have discovered at least one crash.

Each reset reverts modified pages to golden memory; hot pages dirtied repeatedly by the same core stay mapped and receive a direct memcpy from golden RAM. `[FUZZ-AUDIT]` verifies that shared golden RAM remains intact and that zero pages remain writable after a reset (sampling about 16,000 evenly spaced pages on large snapshots).

#### Building boot media and handling large snapshots

Build standalone bootable media for a dedicated bare-metal AMD rig or VMware Workstation:

```sh
cargo run --bin mk-fuzz-disk -- --snapshot snapshots/ubuntu_target.bhs
```

`mk-fuzz-disk` writes up to three artifacts under `target/boot_media/`:

- `target/boot_media/blog_hv-fuzz-uefi.img`: Flash directly to USB (`sudo dd if=target/boot_media/blog_hv-fuzz-uefi.img of=/dev/sdX bs=4M status=progress && sync`) and boot any AMD-V/NPT UEFI board with Secure Boot disabled.
- `target/boot_media/blog_hv-fuzz-bios.img`: Legacy BIOS image for older boards or BIOS QEMU runs. `mk-fuzz-disk` skips BIOS output when the snapshot exceeds 512 MiB because the 32-bit BIOS loader must map its ramdisk below 4 GiB.
- `target/boot_media/blog_hv-fuzz-uefi.vmdk`: Monolithic sparse VMware Workstation disk (enable **Virtualize AMD-V/RVI**, allocate multiple vCPUs, and attach no guest OS disk). For snapshots over 512 MiB, pass `--vmdk` to opt into generating the VMDK.

The UEFI disk uses two partitions: a small FAT32 EFI System Partition holding the binaries and a raw GPT partition holding the `.bhs` snapshot. `snapshot-loader.efi` runs first, reads the snapshot through UEFI disk drivers into multiple memory chunks, and chains into the regular bootloader. That layout removes both FAT32's 4 GiB file limit and any requirement for one contiguous physical RAM block.

Physical RAM on the fuzzing machine sets the snapshot ceiling: budget enough memory for all stored (non-zero) pages, plus 2 MiB of page tables per GiB of guest RAM per core, plus roughly 1 GiB for firmware, the kernel, and scratch pools. For example, a snapshot with 32 GiB of stored pages across 16 cores needs about 34 GiB of host RAM.

Verify large-snapshot loading before relying on a given size by padding the self-test snapshot with `--bulk-mib`:

```sh
cargo run --bin capture-snapshot -- --selftest-target --bulk-mib 10240 --out snapshots/selftest_10g.bhs
cargo run --bin qemu-fuzz -- --selftest --snapshot snapshots/selftest_10g.bhs --check
```

`--selftest` tells `--check` to apply the self-test verification rules to the custom snapshot file.

#### What counts as a crash

By default, every intercepted CPU exception in this set ends a run as a crash: `#DE`, `#BP`, `#OF`, `#UD`, `#DF`, `#SS`, `#GP`, and `#PF`. Programs and kernels also terminate without raising an exception. During capture, `blog_hv` records guest addresses reached only on fatal failure and stops execution whenever a worker hits them:

| Name | Guest Address | Triggering Condition |
| --- | --- | --- |
| `abort` | `abort`, `__assert_fail`, libc abort path, `RaiseFailFastException` | Program aborts or libc detects heap/stack corruption |
| `signal` | Linux `vfs_coredump` or `do_coredump` | Fatal signal terminates the process |
| `panic` | Linux `panic` and `vpanic` | Kernel panic |
| `oops` | Linux `oops_begin` | Unhandled kernel exception |
| `unhandled` | Windows `UnhandledExceptionFilter` | Unhandled user exception |
| `fastfail` | Windows `int 0x29` handler | `__fastfail` terminates process or kernel |
| `bugcheck` | Windows `KeBugCheckEx` and `KeBugCheck` | Windows blue screen (bug check) |

`qemu-capture` resolves these addresses during the captured boot (since ASLR shifts them across boots) and confirms that each address lies in executable code. For manual captures, pass `--fatal <name>=<address>` to `capture-snapshot`, or `--windows` to resolve Windows kernel fatal hooks automatically. Run `capture-snapshot --inspect` to view recorded fatal addresses.

A `[CRASH]` line reports the triggering exception first. When no exception occurred, it prints `vec=none` with `RIP` at the abort site, `FAILED=` naming the fatal hook, and `CODE=` holding the signal, bug check, fast-fail, or exception code:

```
[CRASH] Worker #0 (iter #17) vec=none RIP=0x4011c8 CR2=0x0 ERR=0x0 MODE=user FAILED=abort@0x4011ec CODE=0x0
[CRASH] callers 0x4011c8 0x4011cd 0x401ae1
```

The fuzzer deduplicates crashes by exception vector and `RIP`. Two distinct bugs that fault inside the same helper (such as `memcpy`) collapse into one entry until you fix the first and resume fuzzing. Without a prior exception, the fuzzer deduplicates by caller chain so distinct assertion failures remain separate. Caller entries are return addresses: subtract 1 before resolving them with `addr2line`. Because optimized builds omit frame pointers, the fuzzer scans the stack for plausible return addresses, so a chain can truncate or include noise after an indirect call.

#### Letting the guest OS handle exceptions

Operating systems handle many exceptions routinely: demand-paged memory, copy-on-write, invalid user pointers inside `copy_from_user`, and Windows `__try` blocks. By default, every one of those counts as a crash. Passing `--pass-exceptions` delivers exceptions to the guest OS and reports only unhandled or fatal failures:

```sh
cargo run --bin qemu-capture -- --target windows-user --full
cargo run --bin qemu-fuzz -- --snapshot snapshots/win11_user_target_3g_full.bhs --pass-exceptions
```

Because exception handling requires guest OS code and data, `qemu-fuzz` rejects `--pass-exceptions` on working-set captures. In this mode, crash lines record both the originating exception and the fatal hook, while `os_faults=` tracks how many exceptions the guest OS received.

If handling an exception requires disk I/O or a sibling CPU, the run stops as a gap (`idle`, `io_bail`, or `timeouts`) and logs the input on its `[GAP]` line.

#### Sanitizers

An out-of-bounds heap read or a signed integer overflow rarely triggers a hardware exception on its own. Building a target with `--sanitize` converts silent memory errors and undefined behavior into deterministic crashes:

```sh
cargo run --bin build-kasan-kernel                                  # once, for linux-kernel
cargo run --bin qemu-capture -- --target linux-user     --sanitize  # snapshots/ubuntu_target_3g_sanitized.bhs
cargo run --bin qemu-capture -- --target linux-kernel   --sanitize
cargo run --bin qemu-capture -- --target windows-user   --sanitize
cargo run --bin qemu-capture -- --target windows-kernel --sanitize
cargo run --bin qemu-fuzz -- --snapshot snapshots/ubuntu_target_3g_sanitized.bhs --check
```

`--sanitize` implies `--full` and enables `--pass-exceptions` automatically in the snapshot because ASan and KASAN fault shadow memory on first touch. Each target enables the checks its toolchain supports:

| Target | Memory Errors | Undefined Behavior | Report Format |
| --- | --- | --- | --- |
| `linux-user` | ASan (GCC) | UBSan including signed overflow | Sanitizer report text |
| `linux-kernel` | KASAN | Kernel UBSan + module signed overflow | KASAN report text; module overflow raises `#UD` |
| `windows-user` | Windows page heap | UBSan trap mode including signed overflow | `#PF` or `#UD` plus source line |
| `windows-kernel` | Driver Verifier special pool | UBSan trap mode including signed overflow | `#PF` or `#UD` plus source line |

The fuzzer reads report text directly from guest memory rather than any virtual device. Because the snapshot embeds symbol records, `[SOURCE]` lines print file names and line numbers for both the crash and its callers, and the saved `.txt` crash record stores both sections:

```
[REPLAY] report | AddressSanitizer: heap-buffer-overflow on address 0x6fd0435e0200 at pc 0x591ca2a194cb
[REPLAY] report | READ of size 1
[REPLAY] report | The heap block is at [0x6fd0435e01f0,0x6fd0435e0200), 16 bytes
[SOURCE] 0x591ca2a194cb parse_target at /home/ava/ufuzz/ubuntu_fuzz_target.c:156
```

Trap-mode overflows in `windows-user`, `windows-kernel`, and the Linux module print no text report; instead they raise `#UD` and print the faulting calculation on the `[SOURCE]` line.

**Measured overhead.** Across four virtual cores under nested KVM on the development host, one sanitized execution took roughly 720,000 cycles for `linux-user`, 450,000 for `linux-kernel`, 2,400,000 for `windows-user`, and 640,000 for `windows-kernel`. Page heap forces Windows to map fresh pages per run, explaining the higher `windows-user` figure.

**Heap sizing.** Sanitizers enforce bounds on heap allocations rather than static input buffers, so each harness copies the input into a right-sized heap allocation before invoking the parser. Keep that allocation copy when integrating your own parser. Working-set kernel snapshots skip it because they omit the kernel allocator.

**Memory locking under ASan.** ASan intercepts `mlockall` as a no-op, so the Linux user harness issues the raw `mlockall` syscall directly and pre-faults every mapped page—including ASan shadow memory and reporting paths—printing the locked byte count (`TARGET_LOCKED`) before capture.

**Interactive replay.** `qemu-debug --sanitize` builds the target with identical flags and prints the full sanitizer report including allocation stack traces:

```sh
cargo run --bin qemu-debug -- --target linux-user --sanitize --input tools/test_inputs/heap_read.bin
```

**Unsigned integer overflow.** C defines unsigned wrap-around, so UBSan skips it by default. Passing `--sanitize-unsigned` (for `linux-user` only) adds Clang's `-fsanitize=unsigned-integer-overflow` check, which catches bad length arithmetic but also flags intentional wrap-around such as hash functions. GCC lacks this check, so install Clang in the Linux guest (`sudo apt install clang` after booting the disk as in [Linux Guest Disk](#linux-guest-disk)). This option remains untested because neither the development host nor the guest image had Clang installed.

**The KASAN kernel.** `build-kasan-kernel` downloads Linux 6.18.69, verifies its SHA-256 digest, and builds a KASAN/UBSAN kernel under `target/kasan-kernel/` (about 15 minutes on 8 cores and 6 GB of disk space). QEMU boots that kernel directly without modifying the guest disk. Build custom modules against it with `make KDIR=target/kasan-kernel/linux SANITIZE=1`.

**Windows compiler limits.** MinGW-w64 GCC ships no sanitizer runtime; it supports UBSan trap mode only and lacks ASan, so `windows-user` uses [page heap](#programs-and-drivers-without-source) for heap bugs (which catches heap overruns but misses stack and global bounds errors). MSVC (`cl /fsanitize=address`) and `llvm-mingw` Clang both support Windows ASan, though the automated tools do not invoke them yet. For Windows drivers, special pool provides the strongest available memory checking.

#### Programs and drivers without source

Windows catches heap overruns even in closed-source binaries. Page heap aligns every allocation to the end of a page and marks the following page inaccessible, turning an overrun into an immediate `#PF` at the faulting instruction. [start_target.cmd](../tools/start_target.cmd) enables page heap for the bundled target; for any other executable, run these commands in an elevated terminal and restart the program:

```bat
set KEY=HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\parser.exe
reg add "%KEY%" /v GlobalFlag /t REG_DWORD /d 0x02000000 /f
reg add "%KEY%" /v PageHeapFlags /t REG_DWORD /d 3 /f
rem Undo: reg delete "%KEY%" /f
```

`gflags /p /enable parser.exe /full` writes identical registry keys, though the guest omits Debugging Tools for Windows. Because allocations start on 16-byte boundaries, small overruns into the trailing padding of an odd-sized allocation fault only when the program frees that block.

For drivers, Driver Verifier's special pool enforces the same guard-page layout on pool allocations. `start_driver.cmd --special-pool` enables it for the bundled driver; for another driver, run:

```bat
sc start other
verifier /dif 1 /now /driver other.sys
```

Windows 11 accepts `/dif /now` only for an already-running driver and clears the setting on reboot. Inspect stdout carefully: a `0xC000...` error next to the driver name signals refusal even when `verifier.exe` exits with code 0. On Windows 10 (which lacks `/dif`), run `verifier /volatile /flags 0x1` followed by `verifier /volatile /adddriver other.sys` before starting the driver. Run `verifier /query` to check how many allocations special pool intercepted. On Linux, KASAN validates all kernel calls made by a binary module, while checking the module's own memory accesses requires compiling it against the KASAN kernel.

Capture closed-source targets with `--full` RAM and fuzz them with `--pass-exceptions`.

#### Saved crashes and exact replay

`qemu-fuzz` writes each distinct crash under `target/crashes/<snapshot>/`: a `.bin` file containing the raw input bytes and a `.txt` companion recording the snapshot name, exception vector, `RIP`, `CR2`, error code, register dump, and exact replay command.

Replay executes the exact bytes multiple times with a full reset between iterations and no mutation:

```sh
cargo run --bin qemu-fuzz -- --snapshot snapshots/ubuntu_target.bhs \
    --replay target/crashes/ubuntu_target/<crash>.bin --runs 5
```

Each iteration reports a crash with registers, a normal completion, or a gap. Exit codes summarize all runs:

| Exit code | Meaning |
| --- | --- |
| `0` | Every run produced the same crash. |
| `3` | Zero runs crashed. |
| `4` | Runs produced conflicting outcomes. |
| `1` | The tool hit a runtime error. |
| `2` | The tool rejected the input (empty or longer than the snapshot's input limit). |

#### Seeds and dictionaries

By default, the fuzzer mutates the single seed embedded in the snapshot. For structured formats, supply a directory of valid samples and an optional AFL/libFuzzer-style dictionary:

```sh
cargo run --bin qemu-fuzz -- --snapshot snapshots/ubuntu_target.bhs --seeds samples/ --dict png.dict
```

`qemu-fuzz` loads every regular file in the directory, skips hidden files, subdirectories, empty files, and oversized inputs, and prints how many it skipped. Dictionary files list one token per line:

```
# Comments start with a hash sign.
header="\x89PNG"
"IHDR"
```

Snapshots default to a 64-byte input limit; capture with `--max-input <bytes>` to raise the limit up to 4096 bytes.

#### Coverage feedback

Random mutation rarely passes a 4-byte magic comparison (a 1-in-4-billion chance). Coverage feedback breaks through those checks. The tools compile every target with `-fsanitize-coverage=trace-pc,trace-cmp` (`tools/bloghv_coverage.h`), so the target writes executed blocks, comparison closeness, and recent comparison operands into a 132 KiB map. After each iteration, the worker inspects that map and applies two rules:

- Any input that hits new blocks or improves a comparison match joins the shared corpus for further mutation.
- Whenever a comparison fails, the mutator looks for one operand inside the input buffer and substitutes the other operand, solving most magic values, tags, and length checks within a handful of runs.

`[FUZZ-STATS]` reports `covered=` (seen map entries) and `corpus=` (retained inputs). `qemu-fuzz` saves discovered corpus entries under `target/corpus/<snapshot>/`, which you can feed back into `--seeds` on later runs. Pass `--no-coverage` to disable feedback.

Five coverage mechanisms exist on x86-64; this table records why `blog_hv` uses compiler instrumentation:

| Option | Speed | Reliability | Decision |
| --- | --- | --- | --- |
| Compiler instrumentation | A few instructions per block | Exact blocks and comparison operands | Chosen |
| One-shot breakpoints (`int3`) | Near-zero cost once known blocks run | Exact for new blocks, but requires full disassembly and sees no comparisons or hit counts | Rejected |
| Single-stepping (`RFLAGS.TF`) | One VM exit per instruction (hundreds of times slower) | Exact | Rejected |
| Last Branch Record (LBR) | Low overhead | Holds only a short branch window; nested virtualization often hides it | Rejected |
| Instruction-Based Sampling (IBS) | Low overhead | Probabilistic sampling misses new blocks | Rejected |

**Measured cost.** On the working-set `linux-user` and `linux-kernel` snapshots across four nested KVM cores, one run took 226,000–231,000 cycles without instrumentation and 261,000–270,000 cycles with feedback (a 13%–19% increase; instrumentation adds 1%–3% while map inspection and page resets account for the rest). Host load can double these figures under nested KVM.

Instrumentation requires source code. Prebuilt libraries still execute normally without providing coverage, and MSVC lacks `-fsanitize-coverage=trace-pc,trace-cmp`. One-shot breakpoints remain the primary option for a future binary-only coverage mode.

#### Fuzzing your own parser

Each harness marks one entry point with `REPLACE THIS FUNCTION WITH YOUR PARSER`:

| Target | File | Function |
| --- | --- | --- |
| `linux-user` | [tools/ubuntu_fuzz_target.c](../tools/ubuntu_fuzz_target.c) | `parse_target` |
| `windows-user` | [tools/win_fuzz_target.c](../tools/win_fuzz_target.c) | `parse_target` |
| `linux-kernel` | [bloghv_kfuzz_demo.c](../tools/linux_kernel_fuzz_target/bloghv_kfuzz_demo.c) | `bloghv_kparse_packet` |
| `windows-kernel` | [bloghv_wkfuzz.c](../tools/win_kernel_fuzz_target/bloghv_wkfuzz.c) | `BlogHvWinKParse` |

Replace that function's body with a call to your parser and keep the rest of the harness unchanged. Because each iteration ends with a full CoW reset, memory leaks and global state mutations inside the parser carry no cross-run impact. Capture a full snapshot under your own output name so `--check` does not expect a bundled planted-bug address:

```sh
cargo run --bin qemu-capture -- --target linux-user --sanitize --max-input 1024 \
    --with mylib/parser.c --with mylib/parser.h --out snapshots/mylib.bhs
cargo run --bin qemu-fuzz -- --snapshot snapshots/mylib.bhs --seeds mylib/samples
```

**Linking user-mode libraries.** Repeat `--with` to pass `.c`/`.h` source files, object files, `.a` static libraries, or compiler flags (`-lm`, `-DNDEBUG`). Because builds run inside the Linux guest, static libraries must target Linux (`linux-user`) or MinGW-w64 (`windows-user`). Prefer source files so the tools compile them with sanitizers and coverage flags; for large prebuilt libraries, compile them yourself with `-fsanitize-coverage=trace-pc,trace-cmp` and pass the `.a` archive. Pass the same `--with` flags to `qemu-debug`.

**Calling a Linux kernel function.** The module can call any symbol exported via `EXPORT_SYMBOL`. To target an unexported kernel routine, export it inside `target/kasan-kernel/linux` (left behind by `build-kasan-kernel`) and rebuild. Copy the input into a right-sized `kmalloc` buffer just like the bundled harness so KASAN catches out-of-bounds accesses.

**Calling a Windows driver routine.** With source access, add your parse file to the `bloghv_wkfuzz.sys` rule in [Makefile](../tools/win_kernel_fuzz_target/Makefile) and to `WINDOWS_DRIVER.sources` in `src/guest_vm.rs`, then invoke it from `BlogHvWinKParse`. With only a `.sys` binary, load the driver, open its device object via `IoGetDeviceObjectPointer`, and dispatch a synchronous request from `BlogHvWinKParse` using `IoBuildDeviceIoControlRequest` and `IoCallDriver` (without blocking on hardware or worker threads); coverage feedback then tracks only the harness.

**Suppressing stdout/stderr.** Snapshots have no console device, so the user-mode harnesses redirect `stdout` and `stderr` to `/dev/null` or `NUL` just before capture. Your parser can print freely; custom harnesses must add the same redirection or console writes will abort iterations with `io_bail`.

**Warm-up inputs.** Each harness parses one benign input before capture to load shared code and warm allocator caches. Parsing a representative valid sample during warm-up prevents demand-paging gaps (`io_bail` or `idle`) during fuzzing.

#### Saved hangs and excessive-memory runs

`qemu-fuzz` saves the triggering input for each distinct hang (`timeouts`, `idle`, `exit_limit`) and dirty-limit run (`dirty_limit`) under `target/crashes/<snapshot>/hang-<RIP>.bin` and `memory-<RIP>.bin`. Replay them like crashes; `qemu-fuzz --replay` reports how the run ended and exits with code `3`.

### 4. Replay a Crash in an Interactive Guest

`qemu-debug` boots the matching guest disk without `blog_hv`, opens a display window, and feeds one input into the exact parse function the fuzzer exercises:

```sh
cargo run --bin qemu-debug -- --target linux-user     --input target/crashes/ubuntu_target/<crash>.bin
cargo run --bin qemu-debug -- --target linux-kernel   --input target/crashes/linux_kernel_target/<crash>.bin
cargo run --bin qemu-debug -- --target windows-user   --input target/crashes/win11_user_target/<crash>.bin
cargo run --bin qemu-debug -- --target windows-kernel --input target/crashes/win11_kernel_target/<crash>.bin
```

The tool prints the guest OS crash details, compares them against the fuzzer's `.txt` record, and leaves the guest open until you close the window or press Ctrl+C (discarding all disk writes on exit). On a Windows bug check, QEMU pauses the guest instead of rebooting so you can inspect memory immediately; the driver also prints bug-check details before Windows writes a crash dump because dump creation occasionally stalls at 0%. Pass `--check` to run headlessly without pausing and exit with code `3` if the crash differs from the fuzzer's record.

For kernel targets, `qemu-debug` loads the module or driver, prints its base addresses, and waits for Enter before delivering the input so you can attach GDB in another terminal. It prints the exact command to run:

```sh
gdb -ex 'target remote 127.0.0.1:1234' -ex 'hbreak *<PARSE_RIP>' -ex continue
```

Use `hbreak` so the breakpoint leaves guest code pages untouched. Pass `--gdb-port` to change the port; QEMU binds its GDB stub strictly to `127.0.0.1`.

Neither guest image ships with a local debugger. On Ubuntu, you can run `sudo apt install gdb` inside a session (discarded when QEMU exits). The Windows image includes `verifier.exe` but no WinDbg, `cdb`, or `kd`. Attaching host GDB over QEMU's GDB server requires zero changes inside either guest.

Note that `images/overlays/cap_win.qcow2` reports an expired Windows evaluation license (while the underlying golden image stays valid). Windows still executes tests normally, though an expired evaluation can shut down after roughly an hour, so keep interactive debugging sessions concise.

### 5. Report over the Network

Serial output remains the default. Headless machines or multi-node clusters can also stream crashes and statistics over UDP to `fuzz-collect`, which displays live per-node statistics and saves crashes in `--replay`-compatible format.

**Use an isolated network.** This UDP/HTTP protocol includes neither encryption nor authentication. Anyone on the same network can read crashes, inject forged reports, or—under network boot—replace the boot image. Place fuzzing machines and the collector on a dedicated switch and bind `fuzz-collect` strictly to that interface.

Verify reporting locally in QEMU:

```sh
# Terminal 1
cargo run --bin fuzz-collect -- --bind 127.0.0.1:8437 --snapshot snapshots/ubuntu_target.bhs
# Terminal 2
cargo run --bin qemu-fuzz -- --snapshot snapshots/ubuntu_target.bhs --report-port 8437
```

For physical hardware, embed the collector and machine IPv4 addresses into the boot disk:

```sh
cargo run --bin mk-fuzz-disk -- --snapshot snapshots/ubuntu_target.bhs \
    --report-to 192.168.7.1:8437 --own-address 192.168.7.20
cargo run --bin fuzz-collect -- --bind 192.168.7.1:8437
```

Assign each fuzzing node a distinct IPv4 address on the same Layer-2 subnet as the collector; the fuzzing OS does not route across gateways.

Workers never block on the network: each worker queues crash records in memory and resumes fuzzing immediately while core 0 transmits pending reports between runs. Every crash report carries a sequence number and retransmits until the collector acknowledges it, so dropped packets or a late-starting collector lose no crashes. Statistics packets transmit every few seconds without acknowledgement. If the collector cannot write a crash to disk, it withholds acknowledgement so the node retries later.

In QEMU, a fuzzing run took roughly 266,000 cycles without network reporting and 273,000 cycles with reporting (~3% overhead). Network-booting a 3 GB Windows snapshot and fuzzing for 20 seconds completed in about two and a half minutes.

**Supported network cards.** `kernel/src/e1000e.rs` implements a polling, interrupt-free driver for the Intel 82574L (`e1000e` in QEMU). Physical 82574L hardware remains untested, and other NIC chipsets require their own drivers. Without a matching card, the fuzzing OS logs `[NET] Found no Intel 82574L network card (e1000e), so reports go to the serial port only.` and continues on serial alone.

### 6. Boot over the Network

Diskless fuzzing machines can download the loader, kernel, and snapshot directly from `fuzz-collect`. `mk-fuzz-disk --netboot` stages the files under `target/netboot/`:

```sh
cargo run --bin mk-fuzz-disk -- --snapshot snapshots/ubuntu_target.bhs --netboot 192.168.7.1:8437
cargo run --bin fuzz-collect -- --bind 192.168.7.1:8437 --serve target/netboot
```

`fuzz-collect` serves `target/netboot/` over HTTP on the same port number used for UDP reports. Boot proceeds in two stages:

1. Firmware fetches `snapshot-loader.efi`—directly via UEFI HTTP boot (`http://192.168.7.1:8437/snapshot-loader.efi`) or from a TFTP server under PXE.
2. `snapshot-loader.efi` fetches the bootloader, kernel, and `.bhs` snapshot over HTTP (avoiding slow TFTP transfers for multi-gigabyte snapshots), checks every file's SHA-256 digest against `files.txt`, and halts if any digest mismatches.

Those SHA-256 digests catch corrupted transfers, not an active attacker who controls the network and can modify `files.txt`.

Configure your DHCP server on the isolated network to assign addresses and point clients at `snapshot-loader.efi`. With `dnsmasq`:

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

Because the fuzzing OS reuses the IPv4 address firmware receives without renewing its lease, configure long leases or static DHCP reservations.

Test the complete network-boot flow in QEMU using its built-in DHCP and TFTP servers:

```sh
cargo run --bin mk-fuzz-disk -- --snapshot snapshots/ubuntu_target.bhs --netboot 10.0.2.2:8437
cargo run --bin fuzz-collect -- --bind 127.0.0.1:8437 --serve target/netboot
cargo run --bin qemu-fuzz -- --snapshot snapshots/ubuntu_target.bhs --netboot target/netboot
```

Target firmware must expose `EFI_HTTP_PROTOCOL` and `EFI_RAM_DISK_PROTOCOL` (OVMF provides both) with Secure Boot disabled.
