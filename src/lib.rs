//! Shared helpers for building `blog_hv`'s UEFI hypervisor boot disk and
//! launching Windows 11 or Ubuntu Linux guests under QEMU OVMF.

use std::{
    env, fs,
    path::{Path, PathBuf},
    process::{Command, ExitCode},
};

/// Configuration for launching a guest OS ISO/disk underneath `blog_hv`'s
/// Type-1 transparent AMD-V UEFI hypervisor in QEMU.
pub struct GuestQemuConfig<'a> {
    pub name: &'a str,
    pub default_iso_rel: &'a str,
    pub default_golden_rel: &'a str,
    pub machine: Option<&'a str>,
    pub tcg_cpu: &'a str,
    pub default_mem: &'a str,
    pub use_q35_ide_buses: bool,
    pub vars_filename: &'a str,
}

fn first_existing(candidates: &[&str]) -> Option<PathBuf> {
    candidates
        .iter()
        .map(Path::new)
        .find(|p| p.exists())
        .map(PathBuf::from)
}

fn system_ovmf_paths() -> (PathBuf, PathBuf) {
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

fn ensure_uefi_boot_disk(root: &Path) -> Result<PathBuf, ExitCode> {
    let raw_img = root.join("target").join("boot_media").join("blog_hv-uefi.img");
    let status = Command::new("cargo")
        .current_dir(root)
        .args(["run", "--quiet", "--bin", "mk-uefi-disk"])
        .status()
        .map_err(|e| {
            eprintln!("Failed to run mk-uefi-disk: {e}");
            ExitCode::from(1)
        })?;
    if !status.success() || !raw_img.exists() {
        eprintln!("Failed to generate {}", raw_img.display());
        return Err(ExitCode::from(1));
    }
    Ok(raw_img)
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
    let mut writable_golden = false;
    let mut headless = false;
    let mut extra_qemu_args: Vec<String> = Vec::new();

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--golden" => {
                golden_mode = true;
                iso_path = None;
                extra_disk = Some(root.join(cfg.default_golden_rel));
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
                    "Usage: {} [--golden [--writable]] [--install] [--smp <n>] [--iso <path> | --no-iso] [--disk <path>] [--mem <size>] [--headless] [-- <extra qemu args>]",
                    args[0]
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

    let hv_img = if install_mode {
        None
    } else {
        match ensure_uefi_boot_disk(&root) {
            Ok(p) => Some(p),
            Err(code) => return code,
        }
    };

    let (ovmf_code, ovmf_vars_tmpl) = system_ovmf_paths();
    let ovmf_dir = root.join("target").join("ovmf");
    fs::create_dir_all(&ovmf_dir).expect("failed to create target/ovmf");
    let vars_rw = ovmf_dir.join(cfg.vars_filename);
    fs::copy(&ovmf_vars_tmpl, &vars_rw).expect("failed to copy OVMF VARS template");

    let mut qemu = Command::new("qemu-system-x86_64");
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
            qemu.args(["-device", "ide-hd,bus=ide.0,drive=hv_esp,bootindex=1"]);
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
                    "ide-hd,bus=ide.2,drive=os_disk,bootindex={}",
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
