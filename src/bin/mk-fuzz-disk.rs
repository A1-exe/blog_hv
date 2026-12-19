//! Build standalone Architecture B bare-metal bootable fuzzing media
//! (`blog_hv-fuzz-uefi.img`, `blog_hv-fuzz-bios.img`, `blog_hv-fuzz-uefi.vmdk`)
//! bundling the bare-metal Rust fuzzing OS (`kernel`) together with a portable
//! `.bhs` (`BLOGSNAP`) static snapshot as its bootloader ramdisk.
//!
//! Flash `blog_hv-fuzz-uefi.img` directly onto a USB drive or NVMe disk to boot
//! a bare-metal AMD fuzzing rig with zero Windows/Linux OS, zero PCIe DMA, and
//! linear lock-free multi-core scaling.

use std::{
    env, fs,
    path::{Path, PathBuf},
    process::{Command, ExitCode},
};

use bootloader::DiskImageBuilder;
use hypervisor::svm::static_snapshot::StaticSnapshotView;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    let mut snapshot_path: Option<PathBuf> = None;
    let mut out_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("target")
        .join("boot_media");

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--snapshot" if i + 1 < args.len() => {
                snapshot_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--out-dir" if i + 1 < args.len() => {
                out_dir = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--help" | "-h" => {
                println!(
                    "Usage: {} --snapshot <path.bhs> [--out-dir <dir>]",
                    args[0]
                );
                return ExitCode::SUCCESS;
            }
            other => {
                eprintln!("Unknown argument: {other}");
                return ExitCode::from(2);
            }
        }
    }

    let Some(snap_path) = snapshot_path else {
        eprintln!("Missing required --snapshot <path.bhs>");
        return ExitCode::from(2);
    };

    // Validate the .bhs snapshot before bundling.
    let snap_bytes = match fs::read(&snap_path) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("Failed to read snapshot {}: {e}", snap_path.display());
            return ExitCode::from(2);
        }
    };
    let view = match StaticSnapshotView::parse(&snap_bytes) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("Invalid .bhs snapshot {}: {e:?}", snap_path.display());
            return ExitCode::from(2);
        }
    };

    println!(
        "[1/3] Validated .bhs snapshot {} ({} sparse region(s), {} KiB stored RAM, RIP={:#x})",
        snap_path.display(),
        view.region_count(),
        view.total_stored_ram_bytes() / 1024,
        view.header().rip
    );

    fs::create_dir_all(&out_dir).expect("failed to create output directory");
    let uefi_img = out_dir.join("blog_hv-fuzz-uefi.img");
    let bios_img = out_dir.join("blog_hv-fuzz-bios.img");
    let vmdk_img = out_dir.join("blog_hv-fuzz-uefi.vmdk");

    let kernel_bin = Path::new(env!("KERNEL_BIN"));
    println!(
        "[2/3] Bundling bare-metal kernel ({}) + snapshot ramdisk into UEFI/BIOS disk images...",
        kernel_bin.display()
    );
    let mut builder = DiskImageBuilder::new(kernel_bin.to_path_buf());
    builder.set_ramdisk(snap_path.clone());
    builder
        .create_uefi_image(&uefi_img)
        .expect("failed to build Architecture B UEFI fuzz disk");
    builder
        .create_bios_image(&bios_img)
        .expect("failed to build Architecture B BIOS fuzz disk");

    println!(
        "[3/3] Converting UEFI fuzz image to VMware VMDK at {}...",
        vmdk_img.display()
    );
    let conv = Command::new("qemu-img")
        .args([
            "convert",
            "-f",
            "raw",
            "-O",
            "vmdk",
            uefi_img.to_str().unwrap(),
            vmdk_img.to_str().unwrap(),
        ])
        .status();
    if let Ok(st) = conv {
        if !st.success() {
            eprintln!("Warning: qemu-img vmdk conversion exited with {st}");
        }
    }

    println!("Created Architecture B bare-metal fuzzing boot media:");
    println!("  Bare-metal UEFI disk: {}", uefi_img.display());
    println!("  Bare-metal BIOS disk: {}", bios_img.display());
    println!("  VMware VMDK:          {}", vmdk_img.display());
    ExitCode::SUCCESS
}
