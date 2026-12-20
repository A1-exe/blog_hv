//! Boots a guest OS in QEMU and drives it, so the `qemu-capture` and
//! `qemu-live-test` binaries need no manual steps inside the guest.
//!
//! Linux guests are driven through a serial console that logs in on its own.
//! Windows guests are driven by typing into the terminal that opens at logon;
//! commands there send their output to `COM1`.

use std::{
    fmt, fs,
    io::{self, Read, Write},
    os::unix::net::UnixStream,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread::sleep,
    time::{Duration, Instant},
};

use crate::{
    RunDir, build_uefi_boot_disk, check_host_memory, parse_mem_mib, qemu_command,
    system_ovmf_paths,
};

/// A fuzzing target that runs inside a guest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Target {
    /// `tools/ubuntu_fuzz_target.c` and `tools/guest_snapshot_probe.c`.
    LinuxUser,
    /// `tools/linux_kernel_fuzz_target/`.
    LinuxKernel,
    /// `tools/win_fuzz_target.c` and `tools/win_snapshot_probe.c`.
    WindowsUser,
    /// `tools/win_kernel_fuzz_target/`.
    WindowsKernel,
}

impl Target {
    pub const NAMES: &'static str = "linux-user|linux-kernel|windows-user|windows-kernel";
    const ALL: [Self; 4] =
        [Self::LinuxUser, Self::LinuxKernel, Self::WindowsUser, Self::WindowsKernel];

    pub fn parse(name: &str) -> Result<Self, String> {
        match name {
            "linux-user" => Ok(Self::LinuxUser),
            "linux-kernel" => Ok(Self::LinuxKernel),
            "windows-user" => Ok(Self::WindowsUser),
            "windows-kernel" => Ok(Self::WindowsKernel),
            _ => Err(format!("unknown target {name:?}; use {}", Self::NAMES)),
        }
    }

    pub fn is_windows(self) -> bool {
        matches!(self, Self::WindowsUser | Self::WindowsKernel)
    }

    /// Whether the target runs in Ring 3.
    pub fn is_user(self) -> bool {
        matches!(self, Self::LinuxUser | Self::WindowsUser)
    }

    /// Guest disk with the target's build tools or its installed driver.
    pub fn default_disk(self) -> &'static str {
        if self.is_windows() {
            "images/overlays/cap_win.qcow2"
        } else {
            "images/overlays/cap_kub.qcow2"
        }
    }

    /// Return the bundled target that a snapshot holds, going by its file name.
    pub fn of_snapshot(path: &Path) -> Option<Self> {
        let name = path.file_name()?.to_str()?;
        Self::ALL.into_iter().find(|target| name.starts_with(target.snapshot_name()))
    }

    /// Start of the file name of the target's snapshots.
    pub fn snapshot_name(self) -> &'static str {
        match self {
            Self::LinuxUser => "ubuntu_target",
            Self::LinuxKernel => "linux_kernel_target",
            Self::WindowsUser => "win11_user_target",
            Self::WindowsKernel => "win11_kernel_target",
        }
    }

    /// Fuzzer seed: one bit away from the input that triggers the planted write.
    pub fn seed(self) -> &'static [u8] {
        match self {
            Self::LinuxUser => b"UBNU\x7f_real_ubuntu26_seed_input!",
            Self::LinuxKernel => b"KLIO\x7f_real_linux7_ring0_kernel_seed!",
            Self::WindowsUser => b"WINT\x7f_real_win11_user_seed_input!",
            Self::WindowsKernel => b"WINJ\x7f_real_win11_ring0_driver_seed!",
        }
    }

    /// Address that the target's planted bug writes to.
    pub fn planted_write(self) -> &'static str {
        match self {
            Self::LinuxKernel => "0xffff8000deadc0de",
            _ => "0xdeadc0de",
        }
    }
}

const BOOT_HANG: &str = "The VM hung before Windows started";

/// Entry of [`GuestConfig::with`] that reports unsigned numbers which wrap around. Only
/// Clang has this check.
pub const UNSIGNED_CHECK: &str = "-fsanitize=unsigned-integer-overflow";

/// Make the compiler record which code runs. See `tools/bloghv_coverage.h`.
const COVERAGE_FLAGS: &str = "-DBLOGHV_COVERAGE -fsanitize-coverage=trace-pc,trace-cmp";

/// Linux kernel with KASAN and UBSAN from `build-kasan-kernel`, relative to the project.
pub const KASAN_KERNEL_DIR: &str = "target/kasan-kernel/linux";

/// A Windows program that the tools build with MinGW-w64 and place on an extra drive.
pub struct WindowsProgram {
    /// Directory that the paths in `sources` start from, relative to the project.
    dir: &'static str,
    sources: &'static [&'static str],
    /// Shell command that builds `files` in a copy of `sources`.
    build: &'static str,
    /// The same with sanitizers.
    sanitized_build: &'static str,
    /// What the extra drive holds. The first one is the target itself, and the last one
    /// starts it.
    files: &'static [&'static str],
}

/// Where built Windows programs stay. A build with the user's library gets its own place.
fn windows_tools_dir(root: &Path, sanitize: bool, with: &[String]) -> PathBuf {
    root.join("target/windows-tools").join(match (with, sanitize) {
        ([], true) => "sanitized",
        ([], false) => "plain",
        _ => "custom",
    })
}

/// Copy the files in `with` to `dir`, and return the arguments that link them. Entries
/// that start with `-` are compiler options.
fn stage_library(with: &[String], dir: &Path) -> Result<String, String> {
    let mut args = String::new();
    for item in with {
        let option = item.starts_with('-');
        let name = match Path::new(item).file_name().and_then(|name| name.to_str()) {
            Some(name) if !option => name,
            _ => item,
        };
        // These end up in a shell command.
        if !name.chars().all(|c| c.is_ascii_alphanumeric() || "-_.+=/,:".contains(c)) {
            return Err(format!("{item}: use only letters, digits, and -_.+=/,: in this name"));
        }
        if !option {
            fs::copy(item, dir.join(name)).map_err(|e| format!("{item}: {e}"))?;
        }
        if !name.ends_with(".h") {
            args += " ";
            args += name;
        }
    }
    Ok(args)
}

/// User-mode target for `qemu-capture`.
pub const WINDOWS_FUZZ_TARGET: WindowsProgram = WindowsProgram {
    dir: "tools",
    sources: &["win_fuzz_target.c", "start_target.cmd", "bloghv_coverage.h"],
    // `build_windows_program` adds the files and options of a library at the end.
    build: "x86_64-w64-mingw32-gcc -O2 -g -Wall -Wextra \
            -DBLOGHV_COVERAGE -fsanitize-coverage=trace-pc,trace-cmp \
            -o win_fuzz_target.exe win_fuzz_target.c",
    // MinGW-w64 has no sanitizer runtime, so a finding raises an exception.
    sanitized_build: "x86_64-w64-mingw32-gcc -O2 -g -Wall -Wextra \
                      -DBLOGHV_COVERAGE -fsanitize-coverage=trace-pc,trace-cmp \
                      -fsanitize=undefined -fsanitize-undefined-trap-on-error \
                      -o win_fuzz_target.exe win_fuzz_target.c",
    files: &["win_fuzz_target.exe", "start_target.cmd"],
};

const PROBE_BUILD: &str =
    "x86_64-w64-mingw32-gcc -O2 -Wall -Wextra -s -o win_snapshot_probe.exe win_snapshot_probe.c";

/// User-mode probe for `qemu-live-test`.
pub const WINDOWS_PROBE: WindowsProgram = WindowsProgram {
    dir: "tools",
    sources: &["win_snapshot_probe.c"],
    build: PROBE_BUILD,
    sanitized_build: PROBE_BUILD,
    files: &["win_snapshot_probe.exe"],
};

/// Kernel driver with its controller, for both tools.
pub const WINDOWS_DRIVER: WindowsProgram = WindowsProgram {
    dir: "tools/win_kernel_fuzz_target",
    sources: &[
        "Makefile",
        "bloghv_wkfuzz.c",
        "bloghv_wkfuzz_ioctl.h",
        "../bloghv_coverage.h",
        "trigger_wkfuzz.c",
        "start_driver.cmd",
    ],
    build: "make",
    sanitized_build: "make SANITIZE=1",
    files: &["bloghv_wkfuzz.sys", "trigger_wkfuzz.exe", "start_driver.cmd"],
};

impl WindowsProgram {
    /// Return the command that starts the program. It searches for the extra drive,
    /// whose letter depends on the other drives.
    fn start_command(&self, args: &str) -> String {
        let file = self.files[self.files.len() - 1];
        format!(r"for %d in (D E F G) do if exist %d:\{file} %d:\{file} {args} > COM1")
    }
}

/// Addresses a target prints when it waits for capture.
pub struct ArmedTarget {
    pub input_gva: String,
    pub input_len_gva: String,
    /// Arguments of `capture-snapshot --fatal`, such as `panic=0x1234`.
    pub fatal: Vec<String>,
    /// Argument of `capture-snapshot --report`, if the target writes reports.
    pub report: Option<String>,
    /// Address of data that a small snapshot needs besides the target's own.
    pub extra: Option<String>,
    /// Argument of `capture-snapshot --coverage`, if the target has a coverage map.
    pub coverage: Option<String>,
    /// Where the guest loaded the target, and its file on this computer.
    pub module: (String, PathBuf),
}

pub struct GuestConfig<'a> {
    pub target: Target,
    pub disk: &'a Path,
    pub mem: &'a str,
    pub smp: u32,
    /// Whether the guest runs under `blog_hv`.
    pub under_hypervisor: bool,
    /// Whether to build the target with sanitizers. `LinuxKernel` then runs on the
    /// kernel in [`KASAN_KERNEL_DIR`].
    pub sanitize: bool,
    /// Source files, libraries, and compiler options to build into a user-mode target.
    pub with: &'a [String],
    /// Windows program to place on an extra drive, for [`GuestVm::start_program`].
    pub program: Option<&'a WindowsProgram>,
    /// Settings for a person who debugs the guest.
    pub debug: Option<DebugConfig<'a>>,
}

pub struct DebugConfig<'a> {
    /// Port of QEMU's GDB server on 127.0.0.1.
    pub gdb_port: u16,
    /// Whether to open a window with the guest's screen.
    pub display: bool,
    /// File to place next to the Windows program as [`INPUT_FILE`].
    pub input: &'a Path,
}

/// Name of the input to replay inside a guest.
pub const INPUT_FILE: &str = "input.bin";

/// A running guest. Dropping it stops QEMU and deletes the guest's disk changes.
pub struct GuestVm {
    target: Target,
    sanitize: bool,
    with: Vec<String>,
    process: Child,
    serial: UnixStream,
    dir: RunDir,
    log: Vec<u8>,
}

impl GuestVm {
    /// Boot the guest on a throwaway overlay of `cfg.disk` and wait for its shell.
    ///
    /// A Windows boot sometimes hangs before the OS starts. This function then boots
    /// again.
    pub fn boot(root: &Path, cfg: &GuestConfig) -> Result<Self, String> {
        const ATTEMPTS: u32 = 4;
        // This may boot a Linux guest, which must be gone before this guest starts.
        if let Some(program) = cfg.program {
            build_windows_program(root, program, cfg.sanitize, cfg.with)?;
        }
        for _ in 1..ATTEMPTS {
            match Self::boot_once(root, cfg) {
                Err(e) if e == BOOT_HANG => println!("{e}. Booting again..."),
                result => return result,
            }
        }
        Self::boot_once(root, cfg)
    }

    fn boot_once(root: &Path, cfg: &GuestConfig) -> Result<Self, String> {
        check_host_memory(parse_mem_mib(cfg.mem)?)?;
        let disk = cfg.disk.canonicalize().map_err(|e| {
            format!(
                "guest disk {}: {e}\nThe section \"Guest Disks for the Automated Tools\" in \
                 docs/VMWARE_AND_TESTING_GUIDE.md explains how to create it.",
                cfg.disk.display()
            )
        })?;
        let dir = RunDir::create(root)?;
        let (process, serial) = start_qemu(root, cfg, &disk, dir.path())?;
        let mut vm = Self {
            target: cfg.target,
            sanitize: cfg.sanitize,
            with: cfg.with.to_vec(),
            process,
            serial,
            dir,
            log: Vec::new(),
        };
        if cfg.target.is_windows() {
            vm.wait_for_windows_terminal(Duration::from_secs(400))?;
        } else {
            vm.wait_for(0, ":~$ ", Duration::from_secs(240))?;
            // Keep kernel messages out of command output.
            vm.run("stty cols 500; unset PROMPT_COMMAND PS0; sudo dmesg -n 1", 30)?;
        }
        if cfg.under_hypervisor && !vm.output_since(0).contains("[HV] ") {
            return Err("the guest booted without the hypervisor".into());
        }
        Ok(vm)
    }

    /// Path of QEMU's monitor socket. It accepts one client at a time.
    pub fn monitor_path(&self) -> PathBuf {
        self.dir().join("monitor.sock")
    }

    /// Directory for temporary files, deleted with the guest.
    pub fn dir(&self) -> &Path {
        self.dir.path()
    }

    /// Number of serial output bytes so far, for use with [`Self::output_since`].
    pub fn mark(&self) -> usize {
        self.log.len()
    }

    pub fn output_since(&self, mark: usize) -> String {
        String::from_utf8_lossy(&self.log[mark..]).replace('\r', "")
    }

    /// Wait until the serial output after `mark` contains `text`.
    /// Return the output after that text.
    pub fn wait_for(
        &mut self,
        mark: usize,
        text: &str,
        timeout: Duration,
    ) -> Result<String, String> {
        self.wait_for_any(mark, &[text], timeout)
    }

    /// Wait until the serial output after `mark` contains one of `texts`.
    /// Return the output after the first of them.
    pub fn wait_for_any(
        &mut self,
        mark: usize,
        texts: &[&str],
        timeout: Duration,
    ) -> Result<String, String> {
        let deadline = Instant::now() + timeout;
        let mut chunk = [0u8; 65536];
        loop {
            let output = self.output_since(mark);
            let found = texts.iter().filter_map(|text| Some((output.find(text)?, text.len())));
            if let Some((at, len)) = found.min() {
                return Ok(output[at + len..].to_string());
            }
            let exited = self.process.try_wait().ok().flatten();
            if exited.is_some() || Instant::now() > deadline {
                let why = match exited {
                    Some(status) => format!("QEMU exited ({status})"),
                    None => format!("no {} within {} s", texts.join(" or "), timeout.as_secs()),
                };
                let log = self.save_log();
                let tail: Vec<&str> = output.lines().rev().take(15).collect();
                let tail: Vec<&str> = tail.into_iter().rev().collect();
                return Err(format!(
                    "{why}; full guest output: {log}\n{}",
                    tail.join("\n")
                ));
            }
            match self.serial.read(&mut chunk) {
                Ok(n) => self.log.extend_from_slice(&chunk[..n]),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(format!("guest serial port: {e}")),
            }
        }
    }

    /// Save all serial output to `target/guest-vm/last-guest.log`.
    pub fn save_log(&self) -> String {
        let path = self.dir().with_file_name("last-guest.log");
        match fs::write(&path, &self.log) {
            Ok(()) => path.display().to_string(),
            Err(e) => format!("not saved ({e})"),
        }
    }

    /// Start a command without waiting for it.
    pub fn send(&mut self, command: &str) -> Result<(), String> {
        if self.target.is_windows() {
            self.type_line(command)
        } else {
            self.serial
                .write_all(format!("{command}\n").as_bytes())
                .map_err(|e| format!("guest serial port: {e}"))
        }
    }

    /// Run a Linux shell command and return its output. A nonzero exit is an error.
    pub fn run(&mut self, command: &str, timeout_secs: u64) -> Result<String, String> {
        let mark = self.mark();
        // The quotes keep the echoed command line from matching the marker.
        self.send(&format!("{command}; echo GUEST_'RC'=$?_'END'"))?;
        self.wait_for(mark, "_END", Duration::from_secs(timeout_secs))?;
        let output = self.output_since(mark);
        let (output, status) = output.split_once("GUEST_RC=").unwrap_or((&output, "?"));
        let status = status.split("_END").next().unwrap_or_default();
        if status != "0" {
            return Err(format!(
                "guest command failed ({status}): {command}\n{output}"
            ));
        }
        Ok(output.to_string())
    }

    /// Copy files into a fresh directory in the Linux guest's home directory.
    pub fn copy_files(&mut self, from: &Path, files: &[&str], to: &str) -> Result<(), String> {
        let packed = Command::new("sh")
            .args(["-c", r#"dir=$1; shift; tar cz -C "$dir" "$@" | base64 -w0"#, "sh"])
            .arg(from)
            .args(files)
            .output()
            .map_err(|e| format!("cannot pack files: {e}"))?;
        if !packed.status.success() || packed.stdout.is_empty() {
            return Err(format!("cannot pack files from {}", from.display()));
        }
        self.run(&format!("rm -rf ~/{to}; mkdir ~/{to}"), 30)?;
        // Stay below the terminal's line limit.
        for part in packed.stdout.chunks(1024) {
            let part = String::from_utf8_lossy(part);
            self.run(&format!("echo {part} >> ~/{to}/files.b64"), 30)?;
        }
        self.run(&format!("base64 -d ~/{to}/files.b64 | tar xz -C ~/{to}"), 30)?;
        Ok(())
    }

    /// Copy `files` from a directory in the Linux guest to `to` on the host.
    pub fn fetch_files(&mut self, dir: &str, files: &[&str], to: &Path) -> Result<(), String> {
        let files = files.join(" ");
        let pack = format!("echo; echo BEGIN_'B64'; tar cz -C {dir} {files} | base64 -w0; echo");
        let output = self.run(&pack, 120)?;
        let encoded = output
            .split("BEGIN_B64")
            .nth(1)
            .and_then(|rest| rest.split_whitespace().next())
            .ok_or("the guest sent no files")?;
        let packed = self.dir().join("files.b64");
        fs::write(&packed, encoded).map_err(|e| format!("{}: {e}", packed.display()))?;
        fs::create_dir_all(to).map_err(|e| format!("{}: {e}", to.display()))?;
        // The gzip checksum reveals damage in transit. `m` keeps the guest's clock out of
        // the file times.
        shell(r#"base64 -d "$1" | tar xzm"#, &[&packed], to)
    }

    /// Build the user-mode target in the Linux guest, as `~/ufuzz/target`.
    pub fn build_linux_target(&mut self, root: &Path) -> Result<(), String> {
        let dir = self.dir().join("ufuzz");
        fs::create_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        for file in ["ubuntu_fuzz_target.c", "bloghv_sanitizer.h", "bloghv_coverage.h"] {
            fs::copy(root.join("tools").join(file), dir.join(file))
                .map_err(|e| format!("{file}: {e}"))?;
        }
        let library = stage_library(&self.with, &dir)?;
        self.copy_files(&dir, &["."], "ufuzz")?;
        // The runtime of ASan exists only as a shared library.
        let flags = if self.sanitize {
            "-O1 -fno-omit-frame-pointer -fsanitize=address,undefined \
             -fno-sanitize-recover=all -DBLOGHV_UBSAN=1"
        } else {
            "-O2 -static"
        };
        let compiler = if self.with.iter().any(|item| item == UNSIGNED_CHECK) {
            self.run("command -v clang", 10).map_err(|_| {
                "The check for unsigned overflow needs Clang, which the Linux guest lacks. Boot \
                 its disk with `qemu-ubuntu --install` and run `sudo apt install clang` there."
            })?;
            "clang"
        } else {
            "gcc"
        };
        let build = format!(
            "cd ~/ufuzz && {compiler} {flags} -g -Wall -Wextra {COVERAGE_FLAGS} -o target ubuntu_fuzz_target.c{library}"
        );
        self.run(&format!("({build})"), 240)?;
        Ok(())
    }

    /// Build and load the kernel module in the Linux guest. Returns the address of its
    /// `.text` section.
    pub fn install_linux_module(&mut self, root: &Path) -> Result<String, String> {
        let source = root.join("tools/linux_kernel_fuzz_target");
        let dir = self.dir().join("kfuzz");
        fs::create_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        for file in ["Makefile", "bloghv_kfuzz_demo.c", "../bloghv_coverage.h"] {
            let to = dir.join(file.trim_start_matches("../"));
            fs::copy(source.join(file), to).map_err(|e| format!("{file}: {e}"))?;
        }
        if self.sanitize {
            // The guest image has no files to build modules for this kernel.
            let kernel = root.join(KASAN_KERNEL_DIR);
            shell(r#"make -s KDIR="$1" SANITIZE=1"#, &[&kernel], &dir)?;
            self.copy_files(&dir, &["bloghv_kfuzz_demo.ko"], "kfuzz")?;
        } else {
            self.copy_files(&dir, &["."], "kfuzz")?;
            self.run("make -C ~/kfuzz", 240)?;
        }
        self.run("sudo insmod ~/kfuzz/bloghv_kfuzz_demo.ko", 30)?;
        let text = self.run("sudo cat /sys/module/bloghv_kfuzz_demo/sections/.text", 30)?;
        let address = text.split_whitespace().rfind(|word| word.starts_with("0x"));
        address.map(str::to_string).ok_or_else(|| format!("bad module address:\n{text}"))
    }

    /// Fetch a file that the Linux guest built, and return its path on this computer.
    fn fetch_module(&mut self, dir: &str, file: &str) -> Result<PathBuf, String> {
        let to = self.dir().join("symbols");
        self.fetch_files(dir, &[file], &to)?;
        Ok(to.join(file))
    }

    /// Start a Windows program from the extra drive. Its output goes to the serial port.
    pub fn start_program(&mut self, program: &WindowsProgram, args: &str) -> Result<(), String> {
        self.send(&program.start_command(args))
    }

    /// Let the guest run again after a capture paused it.
    pub fn resume(&self) -> Result<(), String> {
        let mut monitor = self.open_monitor()?;
        self.monitor(&mut monitor, "cont", 500).map(drop)
    }

    /// Start the target and wait until it is ready for capture. `full` tells whether the
    /// capture will hold all RAM.
    pub fn arm(&mut self, root: &Path, full: bool) -> Result<ArmedTarget, String> {
        let mode = if full { "arm-full" } else { "arm" };
        let built = windows_tools_dir(root, self.sanitize, &self.with);
        let mut base = None;
        let (command, file) = match self.target {
            Target::LinuxUser => {
                self.build_linux_target(root)?;
                // ASan needs terabytes of address space, and the limit applies to that.
                let raise = "sudo prlimit --memlock=unlimited:unlimited --pid $$; ";
                let raise = if self.sanitize { raise } else { "" };
                (format!("{raise}~/ufuzz/target"), self.fetch_module("~/ufuzz", "target")?)
            }
            Target::LinuxKernel => {
                base = Some(self.install_linux_module(root)?);
                (
                    format!("sudo dmesg -n 7; echo {mode} | sudo tee /proc/bloghv_kfuzz"),
                    self.fetch_module("~/kfuzz", "bloghv_kfuzz_demo.ko")?,
                )
            }
            Target::WindowsUser => {
                let heap = if self.sanitize { "--page-heap" } else { "" };
                (WINDOWS_FUZZ_TARGET.start_command(heap), built.join(WINDOWS_FUZZ_TARGET.files[0]))
            }
            Target::WindowsKernel => {
                let pool = if self.sanitize { "--special-pool " } else { "" };
                let command = WINDOWS_DRIVER.start_command(&format!("{pool}--{mode}"));
                (command, built.join(WINDOWS_DRIVER.files[0]))
            }
        };
        let mut fatal = if self.target.is_windows() {
            Vec::new() // `capture-snapshot --windows` finds them
        } else {
            self.linux_fatal_addresses()?
        };
        let mark = self.mark();
        self.send(&command)?;
        let timeout = Duration::from_secs(180);
        self.wait_for(mark, "TARGET_READY INPUT_GVA=", timeout)?;
        // The target enters its wait loop shortly after it prints the addresses.
        self.drain(Duration::from_secs(4))?;
        let output = self.output_since(mark);
        let address_after = |label: &str| {
            let rest = output.split(label).nth(1).unwrap_or_default();
            rest.split_whitespace().next().unwrap_or_default().to_string()
        };
        if let Some(locked) = output.lines().find(|line| line.contains("TARGET_LOCKED ")) {
            println!("{}", locked.trim());
        }
        let lines = output.split("TARGET_FATAL ").skip(1).filter_map(|rest| rest.lines().next());
        fatal.extend(lines.flat_map(str::split_whitespace).map(str::to_string));
        let optional = |label| Some(address_after(label)).filter(|value| !value.is_empty());
        let armed = ArmedTarget {
            input_gva: address_after("TARGET_READY INPUT_GVA="),
            input_len_gva: address_after(" INPUT_LEN_GVA="),
            fatal,
            report: optional("TARGET_REPORT "),
            coverage: optional("TARGET_COVERAGE "),
            extra: Some(address_after("TARGET_EXTRA ")).filter(|extra| !extra.is_empty()),
            module: (base.unwrap_or_else(|| address_after("TARGET_MODULE base=")), file),
        };
        for address in [&armed.input_gva, &armed.input_len_gva, &armed.module.0] {
            if !address.starts_with("0x") {
                return Err(format!("the target printed a bad address: {address:?}"));
            }
        }
        Ok(armed)
    }

    /// Look up the functions that the running Linux kernel calls only after a fatal
    /// failure. Their addresses change with every boot.
    fn linux_fatal_addresses(&mut self) -> Result<Vec<String>, String> {
        // The names depend on the kernel version, and `panic` is a thin wrapper.
        const FUNCTIONS: [(&str, &[&str]); 3] = [
            ("panic", &["panic", "vpanic"]),
            ("oops", &["oops_begin"]),
            ("signal", &["vfs_coredump", "do_coredump"]),
        ];
        let names = FUNCTIONS.map(|(_, names)| names.join("|")).join("|");
        let symbols = self.run(&format!("sudo grep -E ' [tT] ({names})$' /proc/kallsyms"), 30)?;
        let mut found = Vec::new();
        for (kind, names) in FUNCTIONS {
            let known = found.len();
            for line in symbols.lines() {
                let words: Vec<&str> = line.split_whitespace().collect();
                match words[..] {
                    [address, _, name] if names.contains(&name) => {
                        found.push(format!("{kind}=0x{address}"));
                    }
                    _ => {}
                }
            }
            if found.len() == known {
                return Err(format!("the guest's kernel has none of {}", names.join(", ")));
            }
        }
        Ok(found)
    }

    /// Send one command to QEMU's monitor and return its reply.
    fn monitor(
        &self,
        stream: &mut UnixStream,
        command: &str,
        wait_ms: u64,
    ) -> Result<String, String> {
        let fail = |e: io::Error| format!("QEMU monitor: {e}");
        stream.write_all(format!("{command}\n").as_bytes()).map_err(fail)?;
        sleep(Duration::from_millis(wait_ms));
        let mut reply = Vec::new();
        let mut chunk = [0u8; 65536];
        while let Ok(n @ 1..) = stream.read(&mut chunk) {
            reply.extend_from_slice(&chunk[..n]);
        }
        Ok(String::from_utf8_lossy(&reply).into_owned())
    }

    /// Return whether the OS has read so little from its disk that it cannot have started.
    fn stuck_in_firmware(&self) -> Result<bool, String> {
        const WINDOWS_LOADED: u64 = 64 << 20;
        let mut monitor = self.open_monitor()?;
        let stats = self.monitor(&mut monitor, "info blockstats", 300)?;
        let line = stats.lines().find(|l| l.starts_with("os"));
        let read = line
            .and_then(|l| l.split_once("rd_bytes="))
            .and_then(|(_, rest)| rest.split(' ').next()?.parse::<u64>().ok())
            .ok_or("QEMU reported no disk statistics")?;
        Ok(read < WINDOWS_LOADED)
    }

    fn open_monitor(&self) -> Result<UnixStream, String> {
        let stream = connect(&self.monitor_path()).map_err(|e| format!("QEMU monitor: {e}"))?;
        stream
            .set_read_timeout(Some(Duration::from_millis(20)))
            .map_err(|e| format!("QEMU monitor: {e}"))?;
        Ok(stream)
    }

    /// Type a line on the guest's keyboard.
    fn type_line(&mut self, line: &str) -> Result<(), String> {
        let mut monitor = self.open_monitor()?;
        for c in line.chars().chain(['\n']) {
            let key = key_name(c)?;
            self.monitor(&mut monitor, &format!("sendkey {key}"), 60)?;
        }
        Ok(())
    }

    /// Wait until the terminal that opens at logon shows its prompt.
    fn wait_for_windows_terminal(&mut self, timeout: Duration) -> Result<(), String> {
        let start = Instant::now();
        let mut os_started = false;
        let shot = self.dir().join("screen.ppm");
        loop {
            if let Some(status) = self.process.try_wait().ok().flatten() {
                return Err(format!("QEMU exited ({status})"));
            }
            let mut monitor = self.open_monitor()?;
            self.monitor(&mut monitor, &format!("screendump {}", shot.display()), 500)?;
            drop(monitor);
            if fs::read(&shot).is_ok_and(|image| shows_terminal(&image)) {
                sleep(Duration::from_secs(5));
                return Ok(());
            }
            if !os_started && start.elapsed() > Duration::from_secs(45) {
                if self.stuck_in_firmware()? {
                    return Err(BOOT_HANG.into());
                }
                os_started = true;
            }
            if start.elapsed() > timeout {
                let kept = self.dir().with_file_name("last-screen.ppm");
                let _ = fs::copy(&shot, &kept);
                return Err(format!(
                    "Windows showed no terminal within {} s; last screen: {}",
                    timeout.as_secs(),
                    kept.display()
                ));
            }
            // Keep reading, so the hypervisor's log does not fill the serial socket.
            let _ = self.drain(Duration::from_secs(4));
        }
    }

    /// Show the guest's serial output until QEMU exits. The Linux guest also takes the
    /// lines that the user types, because its shell runs on that port.
    pub fn hand_over(mut self) -> Result<(), String> {
        let fail = |e: io::Error| format!("guest serial port: {e}");
        if !self.target.is_windows() {
            let mut shell = self.serial.try_clone().map_err(fail)?;
            // This thread ends with the program.
            std::thread::spawn(move || {
                let mut line = String::new();
                while io::stdin().read_line(&mut line).is_ok_and(|n| n > 0)
                    && shell.write_all(line.as_bytes()).is_ok()
                {
                    line.clear();
                }
            });
        }
        let mut chunk = [0u8; 65536];
        loop {
            match self.serial.read(&mut chunk) {
                Ok(0) => return Ok(()),
                Ok(n) => {
                    let mut out = io::stdout().lock();
                    let _ = out.write_all(&chunk[..n]).and_then(|()| out.flush());
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(fail(e)),
            }
        }
    }

    /// Collect serial output for `time`.
    pub fn drain(&mut self, time: Duration) -> Result<(), String> {
        let deadline = Instant::now() + time;
        let mut chunk = [0u8; 65536];
        while Instant::now() < deadline {
            match self.serial.read(&mut chunk) {
                Ok(0) => return Err("QEMU closed the guest's serial port".into()),
                Ok(n) => self.log.extend_from_slice(&chunk[..n]),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(format!("guest serial port: {e}")),
            }
        }
        Ok(())
    }
}

impl Drop for GuestVm {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

impl fmt::Debug for GuestVm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GuestVm").field("dir", &self.dir()).finish()
    }
}

/// Return QEMU's name for the key that types `c` on a US keyboard.
fn key_name(c: char) -> Result<String, String> {
    Ok(match c {
        ' ' => "spc".to_string(),
        '-' => "minus".to_string(),
        '.' => "dot".to_string(),
        '_' => "shift-minus".to_string(),
        '\\' => "backslash".to_string(),
        ':' => "shift-semicolon".to_string(),
        '=' => "equal".to_string(),
        '&' => "shift-7".to_string(),
        '%' => "shift-5".to_string(),
        '^' => "shift-6".to_string(),
        '(' => "shift-9".to_string(),
        ')' => "shift-0".to_string(),
        '>' => "shift-dot".to_string(),
        '\n' => "ret".to_string(),
        'A'..='Z' => format!("shift-{}", c.to_ascii_lowercase()),
        'a'..='z' | '0'..='9' => c.to_string(),
        _ => return Err(format!("cannot type {c:?}")),
    })
}

/// Connect to a Unix socket that QEMU may still be creating.
fn connect(path: &Path) -> io::Result<UnixStream> {
    let mut tries = 0;
    loop {
        match UnixStream::connect(path) {
            Err(_) if tries < 50 => tries += 1,
            result => return result,
        }
        sleep(Duration::from_millis(100));
    }
}

fn start_qemu(
    root: &Path,
    cfg: &GuestConfig,
    disk: &Path,
    dir: &Path,
) -> Result<(Child, UnixStream), String> {
    let overlay = dir.join("disk.qcow2");
    let created = Command::new("qemu-img")
        .args(["create", "-q", "-f", "qcow2", "-F", "qcow2", "-b"])
        .arg(disk)
        .arg(&overlay)
        .status()
        .map_err(|e| format!("cannot run qemu-img: {e}"))?;
    if !created.success() {
        return Err("qemu-img could not create the guest's overlay disk".into());
    }
    let (ovmf_code, ovmf_vars) = system_ovmf_paths();
    let vars = dir.join("vars.fd");
    fs::copy(&ovmf_vars, &vars).map_err(|e| format!("OVMF variables: {e}"))?;

    // Windows includes no virtio driver. QEMU cannot export CPU state, which a
    // capture needs, while an NVMe disk is present.
    let disk_device = if cfg.target.is_windows() {
        "ide-hd,bus=ide.2,drive=os,bootindex=2"
    } else {
        "virtio-blk-pci,drive=os,bootindex=2"
    };
    let mut qemu = qemu_command();
    qemu.args(["-machine", "q35", "-enable-kvm", "-cpu", "host"])
        .args(["-smp", &cfg.smp.to_string(), "-m", cfg.mem])
        .args(["-vga", "std", "-nic", "none"])
        .args(["-device", "qemu-xhci", "-device", "usb-kbd"])
        .arg("-monitor")
        .arg(format!("unix:{}/monitor.sock,server,nowait", dir.display()))
        .arg("-serial")
        .arg(format!("unix:{}/serial.sock,server,nowait", dir.display()))
        .arg("-drive")
        .arg(format!(
            "if=pflash,format=raw,unit=0,readonly=on,file={}",
            ovmf_code.display()
        ))
        .arg("-drive")
        .arg(format!("if=pflash,format=raw,unit=1,file={}", vars.display()))
        .arg("-drive")
        .arg(format!("id=os,if=none,format=qcow2,file={}", overlay.display()))
        .args(["-device", disk_device]);
    if !cfg.debug.as_ref().is_some_and(|debug| debug.display) {
        qemu.args(["-display", "none"]);
    }
    if let Some(debug) = &cfg.debug {
        qemu.arg("-gdb")
            .arg(format!("tcp:127.0.0.1:{}", debug.gdb_port))
            // Windows restarts after a bug check. Stop there, so it stays inspectable.
            .args(["-action", "reboot=shutdown,shutdown=pause"]);
    }
    if cfg.sanitize && cfg.target == Target::LinuxKernel {
        let kernel = root.join(KASAN_KERNEL_DIR).join("arch/x86/boot/bzImage");
        if !kernel.exists() {
            return Err("there is no kernel with KASAN yet. Build it once with:\n  \
                 cargo run --bin build-kasan-kernel".into());
        }
        // Every finding has to stop the kernel, because the fuzzer waits for that.
        qemu.arg("-kernel").arg(kernel).args([
            "-append",
            "root=/dev/vda2 ro console=ttyS0,115200n8 kasan.fault=panic panic_on_warn=1",
        ]);
    }
    if cfg.under_hypervisor {
        let hv = build_uefi_boot_disk(root, dir)?;
        qemu.arg("-drive")
            .arg(format!("id=hv,if=none,format=raw,readonly=on,file={}", hv.display()))
            .args(["-device", "virtio-blk-pci,drive=hv,bootindex=1"]);
    }
    if let Some(program) = cfg.program {
        let input = cfg.debug.as_ref().map(|debug| debug.input);
        let image = make_program_drive(program, &windows_tools_dir(root, cfg.sanitize, cfg.with), input, dir)?;
        qemu.arg("-drive")
            .arg(format!("id=program,if=none,format=raw,file={}", image.display()))
            .args(["-device", "usb-storage,removable=on,drive=program"]);
    }
    let mut process = qemu
        .stdin(Stdio::null())
        .spawn()
        .map_err(|e| format!("cannot start qemu-system-x86_64: {e}"))?;
    let serial = connect(&dir.join("serial.sock")).and_then(|s| {
        s.set_read_timeout(Some(Duration::from_millis(200)))?;
        Ok(s)
    });
    match serial {
        Ok(serial) => Ok((process, serial)),
        Err(e) => {
            let _ = process.kill();
            let _ = process.wait();
            Err(format!("guest serial port: {e}"))
        }
    }
}

/// Build a FAT32 drive that holds the files of `program`. It has no partition table,
/// so Windows gives it a letter only if QEMU marks it as removable.
fn make_program_drive(
    program: &WindowsProgram,
    built: &Path,
    input: Option<&Path>,
    dir: &Path,
) -> Result<PathBuf, String> {
    let files = dir.join("drive");
    let image = dir.join("program.img");
    fs::create_dir(&files).map_err(|e| format!("{}: {e}", files.display()))?;
    for file in program.files {
        fs::copy(built.join(file), files.join(file)).map_err(|e| format!("{file}: {e}"))?;
    }
    if let Some(input) = input {
        fs::copy(input, files.join(INPUT_FILE)).map_err(|e| format!("{}: {e}", input.display()))?;
    }
    let status = Command::new("cargo")
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["run", "--quiet", "--bin", "mk-fat-img", "--"])
        .args(["--label", "PROGRAM", "--size-mb", "64", "--src"])
        .arg(&files)
        .arg("--out")
        .arg(&image)
        .stdout(Stdio::null())
        .status()
        .map_err(|e| format!("cannot run mk-fat-img: {e}"))?;
    if status.success() {
        Ok(image)
    } else {
        Err(format!("mk-fat-img failed ({status})"))
    }
}

/// Build the files of `program` in [`windows_tools_dir`], unless they are up to date.
///
/// Uses MinGW-w64 from the host. Without it, the Linux guest image builds the program,
/// because that image includes MinGW-w64.
fn build_windows_program(
    root: &Path,
    program: &WindowsProgram,
    sanitize: bool,
    with: &[String],
) -> Result<(), String> {
    let source = root.join(program.dir);
    let dir = windows_tools_dir(root, sanitize, with);
    let build = if sanitize { program.sanitized_build } else { program.build };
    let modified = |path: PathBuf| fs::metadata(path).and_then(|m| m.modified()).ok();
    let newest_source = program.sources.iter().map(|file| modified(source.join(file))).max();
    let oldest_file = program.files.iter().map(|file| modified(dir.join(file))).min();
    if with.is_empty() && oldest_file > newest_source {
        return Ok(());
    }
    fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;

    let mut files = Vec::new();
    for file in program.sources {
        let name = file.trim_start_matches("../");
        fs::copy(source.join(file), dir.join(name)).map_err(|e| format!("{file}: {e}"))?;
        files.push(name);
    }
    let build = &(build.to_string() + &stage_library(with, &dir)?);
    let compiler = Command::new("x86_64-w64-mingw32-gcc").arg("--version").output();
    if compiler.is_ok() {
        return shell(build, &[], &dir);
    }
    let names = with.iter().filter(|item| !item.starts_with('-'));
    files.extend(names.filter_map(|item| Path::new(item).file_name()?.to_str()));

    println!("This host has no MinGW-w64. Building {} in the Linux guest...", program.files.join(" and "));
    let target = Target::LinuxUser;
    let mut vm = GuestVm::boot(
        root,
        &GuestConfig {
            target,
            disk: &root.join(target.default_disk()),
            mem: "2G",
            smp: 2,
            under_hypervisor: false,
            sanitize: false,
            with: &[],
            program: None,
            debug: None,
        },
    )?;
    vm.copy_files(&dir, &files, "build")?;
    vm.run(&format!("cd ~/build && {build}"), 120)?;
    vm.fetch_files("~/build", program.files, &dir)
}

/// Run a shell command in `dir` with `args` as `$1`, `$2`, and so on.
fn shell(command: &str, args: &[&Path], dir: &Path) -> Result<(), String> {
    let status = Command::new("sh")
        .args(["-c", command, "sh"])
        .args(args)
        .current_dir(dir)
        .status()
        .map_err(|e| format!("cannot run sh: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("command failed ({status}): {command}"))
    }
}

/// Return whether a PPM screenshot shows the golden image's terminal with text in it:
/// a dark window on the light desktop.
fn shows_terminal(ppm: &[u8]) -> bool {
    let mut lines = ppm.splitn(4, |&b| b == b'\n');
    let (_, size, _, Some(pixels)) = (lines.next(), lines.next(), lines.next(), lines.next())
    else {
        return false;
    };
    let size = String::from_utf8_lossy(size.unwrap_or_default()).into_owned();
    let mut size = size.split(' ').filter_map(|n| n.parse::<usize>().ok());
    let (Some(width), Some(height)) = (size.next(), size.next()) else {
        return false;
    };
    if width < 1280 || height < 720 || pixels.len() < width * height * 3 {
        return false;
    }
    let pixel = |x: usize, y: usize| &pixels[(y * width + x) * 3..][..3];
    let dark_window = pixel(640, 400).iter().all(|&c| c < 25);
    let light_desktop = pixel(1200, 100)[2] > 150;
    let text = (180..360)
        .step_by(2)
        .flat_map(|y| (100..340).step_by(2).map(move |x| (x, y)))
        .filter(|&(x, y)| pixel(x, y).iter().all(|&c| c > 150))
        .count();
    dark_window && light_desktop && text >= 60
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_names_identify_the_target() {
        let target = |path: &str| Target::of_snapshot(Path::new(path));
        assert_eq!(target("snapshots/ubuntu_target.bhs"), Some(Target::LinuxUser));
        assert_eq!(target("/x/linux_kernel_target_8g_full.bhs"), Some(Target::LinuxKernel));
        assert_eq!(target("win11_user_target.bhs"), Some(Target::WindowsUser));
        assert_eq!(target("win11_kernel_target_3g_full.bhs"), Some(Target::WindowsKernel));
        assert_eq!(target("ubuntu_target/parser.bhs"), None);
    }

    #[test]
    fn every_windows_command_can_be_typed() {
        for program in [WINDOWS_FUZZ_TARGET, WINDOWS_PROBE, WINDOWS_DRIVER] {
            for c in program.start_command("--live").chars() {
                key_name(c).unwrap();
            }
        }
        assert_eq!(key_name('&').unwrap(), "shift-7");
        assert!(key_name('~').is_err());
    }

    #[test]
    fn terminal_detection_needs_window_desktop_and_text() {
        let (width, height) = (1280usize, 800usize);
        let image = |text: bool| {
            let mut ppm = format!("P6\n{width} {height}\n255\n").into_bytes();
            for y in 0..height {
                for x in 0..width {
                    let window = (52..1165).contains(&x) && (53..680).contains(&y);
                    let glyph = text && window && x < 340 && x % 8 == 0 && y % 4 == 0;
                    ppm.extend(match (window, glyph) {
                        (_, true) => [204; 3],
                        (true, _) => [12; 3],
                        _ => [140, 180, 210],
                    });
                }
            }
            ppm
        };
        assert!(shows_terminal(&image(true)));
        assert!(!shows_terminal(&image(false)));
        assert!(!shows_terminal(b"P6\n1280 800\n255\n"));
        assert!(!shows_terminal(b""));
    }
}
