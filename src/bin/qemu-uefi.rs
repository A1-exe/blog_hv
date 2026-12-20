use std::{
    fs,
    path::{Path, PathBuf},
    process::ExitCode,
};

use blog_hv::{RunDir, qemu_command, system_ovmf_paths};

fn main() -> ExitCode {
    // Resolve firmware files from the system
    let (code_path, vars_template) = system_ovmf_paths();

    // Prepare cargo-cleanable outputs
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let run = RunDir::create(&root).expect("failed to create target/guest-vm");
    let vars_rw = run.path().join("vars.fd");
    fs::copy(&vars_template, &vars_rw).expect("failed to copy OVMF VARS template");
    let ovmf_dir = root.join("target").join("ovmf");
    fs::create_dir_all(&ovmf_dir).expect("failed to create target/ovmf");
    let ovmf_log = ovmf_dir.join("ovmf.log");

    // UEFI ESP image produced by your build script
    let uefi_img = env!("UEFI_IMAGE");
    if !Path::new(uefi_img).exists() {
        eprintln!("UEFI_IMAGE does not exist: {uefi_img}");
        return ExitCode::from(2);
    }

    // Launch QEMU (reliable, debug-friendly defaults)
    let mut qemu = qemu_command();
    qemu.args([
        // QEMU's default CPU lacks nested paging, which the snapshot demo needs.
        "-cpu", "qemu64,+npt",
        "-serial", "stdio",

        // Firmware: unit=0 = CODE (readonly), unit=1 = VARS (writable copy)
        "-drive", &format!("if=pflash,format=raw,unit=0,readonly=on,file={}", code_path.display()),
        "-drive", &format!("if=pflash,format=raw,unit=1,file={}", vars_rw.display()),
        
        // UEFI ESP image (must contain /EFI/BOOT/BOOTX64.EFI)
        "-drive", &format!("format=raw,file={}", uefi_img),
        
        // Firmware debug console → target/ovmf/ovmf.log
        "-global", "isa-debugcon.iobase=0x402",
        "-debugcon", &format!("file:{}", ovmf_log.display()),
    ]);

    match qemu.status() {
        Ok(status) => ExitCode::from(status.code().unwrap_or(1) as u8),
        Err(e) => {
            eprintln!("failed to start qemu-system-x86_64: {e}");
            ExitCode::from(1)
        }
    }
}
