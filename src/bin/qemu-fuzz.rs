//! Launch the Architecture B dedicated bare-metal static-snapshot fuzzing OS
//! in QEMU (simulating a multi-core bare-metal AMD fuzzing rig with NO guest OS
//! disk, NO PCIe NIC/USB/NVMe devices, and lock-free per-core NPT fuzzing).

use std::{
    env, fs,
    path::{Path, PathBuf},
    process::{Command, ExitCode},
};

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
    .expect("OVMF CODE not found in /usr/share/OVMF");
    let vars = first_existing(&[
        "/usr/share/OVMF/OVMF_VARS_4M.fd",
        "/usr/share/OVMF/OVMF_VARS.fd",
    ])
    .expect("OVMF VARS not found in /usr/share/OVMF");
    (code, vars)
}

fn main() -> ExitCode {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let args: Vec<String> = env::args().collect();

    let mut demo = false;
    let mut snapshot_path: Option<PathBuf> = None;
    let mut smp: Option<u32> = None;
    let mut mem = "2G".to_string();
    let mut headless = false;
    let mut extra_qemu_args: Vec<String> = Vec::new();

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--demo" => {
                demo = true;
                i += 1;
            }
            "--snapshot" if i + 1 < args.len() => {
                snapshot_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--smp" if i + 1 < args.len() => {
                smp = Some(args[i + 1].parse::<u32>().expect("--smp requires integer"));
                i += 2;
            }
            "--mem" if i + 1 < args.len() => {
                mem = args[i + 1].clone();
                i += 2;
            }
            "--headless" => {
                headless = true;
                i += 1;
            }
            "--help" | "-h" => {
                println!(
                    "Usage: {} [--demo | --snapshot <path.bhs>] [--smp <n>] [--mem <size>] [--headless] [-- <extra qemu args>]",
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

    let snap_path = if let Some(p) = snapshot_path {
        p
    } else if demo || args.len() == 1 {
        let p = root.join("snapshots").join("demo_parser.bhs");
        let st = Command::new("cargo")
            .current_dir(&root)
            .args([
                "run",
                "--quiet",
                "--bin",
                "capture-snapshot",
                "--",
                "--demo-target",
                "--out",
                p.to_str().unwrap(),
            ])
            .status()
            .expect("failed to invoke capture-snapshot");
        if !st.success() {
            return ExitCode::from(1);
        }
        p
    } else {
        eprintln!("Pass --demo or --snapshot <path.bhs>");
        return ExitCode::from(2);
    };

    // Bundle kernel + .bhs static snapshot ramdisk into blog_hv-fuzz-uefi.img.
    let st = Command::new("cargo")
        .current_dir(&root)
        .args([
            "run",
            "--quiet",
            "--bin",
            "mk-fuzz-disk",
            "--",
            "--snapshot",
            snap_path.to_str().unwrap(),
        ])
        .status()
        .expect("failed to invoke mk-fuzz-disk");
    if !st.success() {
        return ExitCode::from(1);
    }

    let fuzz_uefi_img = root
        .join("target")
        .join("boot_media")
        .join("blog_hv-fuzz-uefi.img");
    let (ovmf_code, ovmf_vars_tmpl) = system_ovmf_paths();
    let ovmf_dir = root.join("target").join("ovmf");
    fs::create_dir_all(&ovmf_dir).expect("failed to create target/ovmf");
    let vars_rw = ovmf_dir.join("OVMF_VARS_4M.fuzz.fd");
    fs::copy(&ovmf_vars_tmpl, &vars_rw).expect("failed to copy OVMF VARS");

    let has_kvm = Path::new("/dev/kvm").exists();
    let vcpus = smp.unwrap_or(if has_kvm { 4 } else { 1 });

    let mut qemu = Command::new("qemu-system-x86_64");
    qemu.args(["-machine", "q35"]);
    if has_kvm {
        qemu.args(["-enable-kvm", "-cpu", "host"]);
    } else {
        qemu.args(["-cpu", "qemu64,+npt"]);
    }
    qemu.args([
        "-smp",
        &vcpus.to_string(),
        "-m",
        &mem,
        "-nic",
        "none",
        "-serial",
        "stdio",
    ]);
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
        "-drive",
        &format!("format=raw,file={}", fuzz_uefi_img.display()),
    ]);
    qemu.args(&extra_qemu_args);

    println!(
        "Launching Architecture B bare-metal fuzzing OS ({} vCPUs, snapshot={}, zero guest OS disks)...",
        vcpus,
        snap_path.display()
    );

    match qemu.status() {
        Ok(s) => ExitCode::from(s.code().unwrap_or(1) as u8),
        Err(e) => {
            eprintln!("Failed to start qemu-system-x86_64: {e}");
            ExitCode::from(1)
        }
    }
}
