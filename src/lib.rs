//! Shared helpers for building `blog_hv`'s UEFI hypervisor boot disk and
//! launching Windows 11 or Ubuntu Linux guests under QEMU OVMF.

pub mod collect;
pub mod crash;
pub mod guest_vm;
pub mod inputs;
pub mod mapped;
pub mod qemu_cpu_state;
pub mod symbols;
pub mod web;

use std::{
    env, fs, io,
    os::unix::process::CommandExt,
    path::{Path, PathBuf},
    process::{self, Command, ExitCode, Stdio},
};

/// Configuration for launching a guest OS ISO/disk underneath `blog_hv`'s
/// Type-1 transparent AMD-V UEFI hypervisor in QEMU.
pub struct GuestQemuConfig<'a> {
    pub name: &'a str,
    pub default_iso_rel: &'a str,
    pub default_golden_rel: &'a str,
    /// Golden image that `--golden --server` boots, if this guest has one.
    pub server_golden_rel: Option<&'a str>,
    pub machine: Option<&'a str>,
    pub tcg_cpu: &'a str,
    pub default_mem: &'a str,
    pub use_q35_ide_buses: bool,
    /// QEMU device for the OS disk on `q35`. The OS needs a driver for it.
    pub disk_device: &'a str,
}

fn first_existing(candidates: &[&str]) -> Option<PathBuf> {
    candidates
        .iter()
        .map(Path::new)
        .find(|p| p.exists())
        .map(PathBuf::from)
}

pub fn system_ovmf_paths() -> (PathBuf, PathBuf) {
    let code = first_existing(&[
        "/usr/share/OVMF/OVMF_CODE_4M.fd",
        "/usr/share/OVMF/OVMF_CODE.fd",
    ])
    .expect("OVMF CODE not found in /usr/share/OVMF (install ovmf package)");

    let vars_tmpl = first_existing(&[
        "/usr/share/OVMF/OVMF_VARS_4M.fd",
        "/usr/share/OVMF/OVMF_VARS.fd",
    ])
    .expect("OVMF VARS not found in /usr/share/OVMF (install ovmf package)");

    (code, vars_tmpl)
}

/// Return a command that starts QEMU. Start it from the main thread: the kernel
/// kills QEMU when the thread that started it ends.
pub fn qemu_command() -> Command {
    let mut qemu = Command::new("qemu-system-x86_64");
    kill_with_parent(&mut qemu);
    qemu
}

/// Make the kernel kill `command`'s process when the thread that starts it ends.
/// A runner that dies without cleaning up then leaves no VM behind.
fn kill_with_parent(command: &mut Command) {
    let set_signal = || match unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) } {
        0 => Ok(()),
        _ => Err(io::Error::last_os_error()),
    };
    // SAFETY: between `fork` and `exec`, the closure makes only one system call.
    unsafe { command.pre_exec(set_signal) };
}

/// A private directory for one run of a tool, so that tools can run side by side.
/// Dropping it deletes it.
pub struct RunDir(PathBuf);

impl RunDir {
    /// Create `target/guest-vm/<pid>` and delete directories that dead runs left behind.
    pub fn create(root: &Path) -> Result<Self, String> {
        let parent = root.join("target/guest-vm");
        let dir = parent.join(process::id().to_string());
        remove_dead_dirs(&parent, "");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        Ok(Self(dir))
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for RunDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Delete directories in `parent` whose name is `prefix` plus the ID of a process
/// that no longer exists.
pub fn remove_dead_dirs(parent: &Path, prefix: &str) {
    for entry in fs::read_dir(parent).into_iter().flatten().flatten() {
        let name = entry.file_name();
        let pid = name.to_str().and_then(|n| n.strip_prefix(prefix)?.parse::<u32>().ok());
        if pid.is_some_and(|pid| !Path::new(&format!("/proc/{pid}")).exists()) {
            let _ = fs::remove_dir_all(entry.path());
        }
    }
}

/// MiB to leave for the host, so it does not start killing programs.
pub const HOST_RESERVE_MIB: u64 = 3072;

/// Parse a QEMU memory size such as `3G` or `4096M` into MiB.
pub fn parse_mem_mib(size: &str) -> Result<u64, String> {
    let (digits, unit) = match size.trim_end_matches(['G', 'g']) {
        rest if rest.len() < size.len() => (rest, 1024),
        rest => (rest.trim_end_matches(['M', 'm']), 1),
    };
    digits
        .parse::<u64>()
        .map(|n| n * unit)
        .map_err(|_| format!("bad memory size {size:?}; use a form such as 3G or 4096M"))
}

/// Return an error if a VM with `need` MiB would leave the host short of memory.
pub fn check_host_memory(need: u64) -> Result<(), String> {
    let available = fs::read_to_string("/proc/meminfo").ok().and_then(|text| {
        let line = text.lines().find_map(|l| l.strip_prefix("MemAvailable:"))?;
        line.trim().strip_suffix("kB")?.trim().parse::<u64>().ok()
    });
    match available.map(|kib| kib / 1024) {
        Some(have) if have < need + HOST_RESERVE_MIB => Err(format!(
            "this needs a {need} MiB machine, but the host has {have} MiB available and should keep {HOST_RESERVE_MIB} MiB for itself"
        )),
        _ => Ok(()),
    }
}

/// Build the UEFI hypervisor boot disk in `dir` and return its path.
pub fn build_uefi_boot_disk(root: &Path, dir: &Path) -> Result<PathBuf, String> {
    let status = Command::new("cargo")
        .current_dir(root)
        .args(["run", "--quiet", "--bin", "mk-uefi-disk", "--", "--out-dir"])
        .arg(dir)
        .stdout(Stdio::null())
        .status()
        .map_err(|e| format!("cannot run mk-uefi-disk: {e}"))?;
    if !status.success() {
        return Err(format!("mk-uefi-disk failed ({status})"));
    }
    Ok(dir.join("blog_hv-uefi.img"))
}

/// Return an error if an overlay in `images/overlays` uses `disk` as its backing file.
/// Such an overlay stores only its differences, so a write to `disk` corrupts it.
fn check_no_overlays(root: &Path, disk: &Path) -> Result<(), String> {
    let real_disk = disk.canonicalize().map_err(|e| format!("{}: {e}", disk.display()))?;
    let mut overlays = Vec::new();
    for entry in fs::read_dir(root.join("images/overlays")).into_iter().flatten().flatten() {
        let path = entry.path();
        if path.extension().is_none_or(|e| e != "qcow2") {
            continue;
        }
        // `-U` also reads an overlay that a running VM has locked.
        let info = Command::new("qemu-img")
            .args(["info", "-U", "--output=json"])
            .arg(&path)
            .output()
            .map_err(|e| format!("cannot run qemu-img: {e}"))?;
        let json: serde_json::Value = serde_json::from_slice(&info.stdout).map_err(|_| {
            let error = String::from_utf8_lossy(&info.stderr).into_owned();
            format!("qemu-img cannot read {}: {}", path.display(), error.trim())
        })?;
        let backing = json["full-backing-filename"].as_str().map(fs::canonicalize);
        if matches!(backing, Some(Ok(backing)) if backing == real_disk) {
            overlays.push(path.display().to_string());
        }
    }
    if overlays.is_empty() {
        return Ok(());
    }
    let disk = disk.display();
    Err(format!(
        "{disk} is the backing file of {}. Writing to it would corrupt that overlay.\n\
         Write to a new overlay instead:\n  \
         qemu-img create -f qcow2 -F qcow2 -b {disk} work.qcow2\n\
         Then pass --no-iso --disk work.qcow2.",
        overlays.join(" and ")
    ))
}

/// Check that the VM may start, and build its boot disk unless `native` is set.
fn prepare_run(
    root: &Path,
    written_disk: Option<&Path>,
    mem: &str,
    native: bool,
) -> Result<(RunDir, Option<PathBuf>), String> {
    if let Some(disk) = written_disk {
        check_no_overlays(root, disk)?;
    }
    check_host_memory(parse_mem_mib(mem)?)?;
    let run = RunDir::create(root)?;
    let boot_disk = match native {
        true => None,
        false => Some(build_uefi_boot_disk(root, run.path())?),
    };
    Ok((run, boot_disk))
}

/// Parse common CLI flags (`--iso`, `--disk`, `--mem`, `--headless`, `-- ...`)
/// and boot the configured guest underneath `blog_hv`'s UEFI hypervisor.
pub fn run_guest_in_qemu(cfg: &GuestQemuConfig<'_>) -> ExitCode {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let args: Vec<String> = env::args().collect();

    let mut iso_path = Some(root.join(cfg.default_iso_rel));
    let mut extra_disk: Option<PathBuf> = None;
    let mut mem = cfg.default_mem.to_string();
    let mut smp: Option<u32> = None;
    let mut install_mode = false;
    let mut golden_mode = false;
    let mut server = false;
    let mut writable_golden = false;
    let mut headless = false;
    let mut extra_qemu_args: Vec<String> = Vec::new();

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--golden" => {
                golden_mode = true;
                iso_path = None;
                i += 1;
            }
            "--server" if cfg.server_golden_rel.is_some() => {
                server = true;
                i += 1;
            }
            "--writable" => {
                writable_golden = true;
                i += 1;
            }
            "--iso" if i + 1 < args.len() => {
                iso_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--no-iso" => {
                iso_path = None;
                i += 1;
            }
            "--disk" if i + 1 < args.len() => {
                extra_disk = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--mem" if i + 1 < args.len() => {
                mem = args[i + 1].clone();
                i += 2;
            }
            "--smp" if i + 1 < args.len() => {
                smp = Some(args[i + 1].parse::<u32>().expect("--smp requires an integer"));
                i += 2;
            }
            "--install" => {
                install_mode = true;
                i += 1;
            }
            "--headless" => {
                headless = true;
                i += 1;
            }
            "--help" | "-h" => {
                println!(
                    "Usage: {} [--golden {}[--writable]] [--install] [--smp <n>] [--iso <path> | --no-iso] [--disk <path>] [--mem <size>] [--headless] [-- <extra qemu args>]",
                    args[0],
                    cfg.server_golden_rel.map_or("", |_| "[--server] ")
                );
                return ExitCode::SUCCESS;
            }
            "--" => {
                extra_qemu_args.extend_from_slice(&args[i + 1..]);
                break;
            }
            other => {
                extra_qemu_args.push(other.to_string());
                i += 1;
            }
        }
    }

    if server && !golden_mode {
        eprintln!("--server selects a golden image, so pass it together with --golden.");
        return ExitCode::from(2);
    }
    if golden_mode {
        let image = cfg.server_golden_rel.filter(|_| server).unwrap_or(cfg.default_golden_rel);
        // An explicit `--disk` wins.
        extra_disk.get_or_insert_with(|| root.join(image));
    }

    if let Some(ref iso) = iso_path {
        if !iso.exists() {
            eprintln!("{} ISO not found at {}", cfg.name, iso.display());
            eprintln!("Pass --iso <path>, --no-iso, --golden, or download the ISO into isos/ first.");
            return ExitCode::from(2);
        }
    }
    if let Some(ref disk) = extra_disk {
        if !disk.exists() {
            eprintln!("{} disk image not found at {}", cfg.name, disk.display());
            return ExitCode::from(2);
        }
    }

    let discards_writes =
        (golden_mode && !writable_golden) || extra_qemu_args.iter().any(|a| a == "-snapshot");
    let written_disk = extra_disk.as_deref().filter(|_| !discards_writes);
    let (run, hv_img) = match prepare_run(&root, written_disk, &mem, install_mode) {
        Ok(prepared) => prepared,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::FAILURE;
        }
    };

    let (ovmf_code, ovmf_vars_tmpl) = system_ovmf_paths();
    let vars_rw = run.path().join("vars.fd");
    fs::copy(&ovmf_vars_tmpl, &vars_rw).expect("failed to copy OVMF VARS template");

    let mut qemu = qemu_command();
    if let Some(machine) = cfg.machine {
        qemu.args(["-machine", machine]);
    }

    let has_kvm = Path::new("/dev/kvm").exists();
    if has_kvm {
        qemu.args(["-enable-kvm", "-cpu", "host"]);
    } else {
        qemu.args(["-cpu", cfg.tcg_cpu]);
    }

    // Default to 4 vCPUs when KVM hardware virtualization is available (both
    // native `--install` and multicore SMP `blog_hv`), or 1 vCPU under TCG.
    let vcpus = smp.unwrap_or(if has_kvm || install_mode { 4 } else { 1 });
    qemu.args([
        "-smp",
        &vcpus.to_string(),
        "-m",
        &mem,
        "-vga",
        "std",
        "-serial",
        "stdio",
    ]);
    if golden_mode && !writable_golden {
        qemu.arg("-snapshot");
    }
    if headless {
        qemu.args(["-display", "none"]);
    }

    qemu.args([
        "-drive",
        &format!(
            "if=pflash,format=raw,unit=0,readonly=on,file={}",
            ovmf_code.display()
        ),
        "-drive",
        &format!("if=pflash,format=raw,unit=1,file={}", vars_rw.display()),
    ]);

    if let Some(ref img) = hv_img {
        qemu.args([
            "-drive",
            &format!("id=hv_esp,if=none,format=raw,file={}", img.display()),
        ]);
    }

    if cfg.use_q35_ide_buses {
        if hv_img.is_some() {
            // Boots from q35's emulated AHCI controller sometimes hang before the
            // OS starts, so use virtio where possible.
            qemu.args(["-device", "virtio-blk-pci,drive=hv_esp,bootindex=1"]);
        }
        if let Some(ref iso) = iso_path {
            qemu.args([
                "-drive",
                &format!(
                    "id=os_iso,if=none,format=raw,readonly=on,media=cdrom,file={}",
                    iso.display()
                ),
                "-device",
                &format!(
                    "ide-cd,bus=ide.1,drive=os_iso,bootindex={}",
                    if hv_img.is_some() { 2 } else { 1 }
                ),
            ]);
        }
        if let Some(ref disk) = extra_disk {
            qemu.args([
                "-drive",
                &format!("id=os_disk,if=none,file={}", disk.display()),
                "-device",
                &format!(
                    "{},drive=os_disk,bootindex={}",
                    cfg.disk_device,
                    if hv_img.is_some() { 3 } else { 2 }
                ),
            ]);
        }
    } else {
        if hv_img.is_some() {
            qemu.args(["-device", "ide-hd,drive=hv_esp,bootindex=1"]);
        }
        if let Some(ref iso) = iso_path {
            qemu.args([
                "-drive",
                &format!(
                    "id=os_iso,if=none,format=raw,readonly=on,media=cdrom,file={}",
                    iso.display()
                ),
                "-device",
                &format!(
                    "ide-cd,drive=os_iso,bootindex={}",
                    if hv_img.is_some() { 2 } else { 1 }
                ),
            ]);
        }
        if let Some(ref disk) = extra_disk {
            qemu.args([
                "-drive",
                &format!("id=os_disk,if=none,file={}", disk.display()),
                "-device",
                &format!(
                    "ide-hd,drive=os_disk,bootindex={}",
                    if hv_img.is_some() { 3 } else { 2 }
                ),
            ]);
        }
    }

    qemu.args(&extra_qemu_args);

    let media_desc = iso_path
        .as_ref()
        .or(extra_disk.as_ref())
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "no guest media".to_string());
    if install_mode {
        println!(
            "Launching native {} installer ({} vCPUs, no blog_hv, media={})...",
            cfg.name, vcpus, media_desc
        );
    } else {
        println!(
            "Launching {} underneath blog_hv UEFI hypervisor ({} vCPU, media={})...",
            cfg.name, vcpus, media_desc
        );
    }

    match qemu.status() {
        Ok(status) => ExitCode::from(status.code().unwrap_or(1) as u8),
        Err(e) => {
            eprintln!("Failed to start qemu-system-x86_64: {e}");
            ExitCode::from(1)
        }
    }
}

/// Build one program of the `uefi-loader` package and return its `.efi` path.
pub fn build_uefi_program(name: &str) -> Result<PathBuf, String> {
    const TARGET: &str = "x86_64-unknown-uefi";
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("uefi-loader");
    let status = Command::new("cargo")
        .args(["build", "--quiet", "--release", "--target", TARGET, "--bin", name])
        .arg("--manifest-path")
        .arg(dir.join("Cargo.toml"))
        .status()
        .map_err(|e| format!("cannot run cargo: {e}"))?;
    if !status.success() {
        return Err(format!("building {name}.efi failed ({status})"));
    }
    Ok(dir
        .join("target")
        .join(TARGET)
        .join("release")
        .join(format!("{name}.efi")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{os::unix::process::ExitStatusExt, thread};

    #[test]
    fn child_dies_with_the_thread_that_started_it() {
        let start = || {
            let mut command = Command::new("sleep");
            kill_with_parent(&mut command);
            command.arg("20").spawn().unwrap()
        };
        let status = thread::spawn(start).join().unwrap().wait().unwrap();
        assert_eq!(status.signal(), Some(libc::SIGKILL));
    }

    #[test]
    fn only_directories_of_dead_processes_disappear() {
        let parent = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join(format!("target/dead_dirs_test_{}", process::id()));
        // No process can have this ID, because Linux process IDs stay below 2^22.
        let dead = parent.join(".capture-4294967295");
        let live = parent.join(format!(".capture-{}", process::id()));
        let other = parent.join("4294967295");
        for dir in [&dead, &live, &other] {
            fs::create_dir_all(dir).unwrap();
        }
        remove_dead_dirs(&parent, ".capture-");
        let left = [&dead, &live, &other].map(|dir| dir.exists());
        fs::remove_dir_all(&parent).unwrap();
        assert_eq!(left, [false, true, true]);
    }

    #[test]
    fn memory_sizes() {
        assert_eq!(parse_mem_mib("3G"), Ok(3072));
        assert_eq!(parse_mem_mib("4096M"), Ok(4096));
        assert_eq!(parse_mem_mib("512"), Ok(512));
        assert!(parse_mem_mib("lots").is_err());
        assert!(parse_mem_mib("").is_err());
    }
}
