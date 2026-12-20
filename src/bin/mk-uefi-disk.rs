//! Build a bootable 64 MiB GPT + FAT32 UEFI System Partition disk image
//! (`target/boot_media/blog_hv-uefi.img`) and VMware Workstation VMDK
//! (`target/boot_media/blog_hv-uefi.vmdk`) containing `blog_hv`'s transparent
//! Type-1 AMD-V UEFI hypervisor at `\EFI\BOOT\BOOTX64.EFI`.
//!
//! Optional CLI arguments:
//! - `--target <path>`: write `\EFI\blog_hv\target.txt` line 1
//! - `--opts <cmdline>`: write `\EFI\blog_hv\target.txt` line 2; needs `--target`
//! - `--out-dir <dir>`: write the images there instead of `target/boot_media`

use std::{
    env,
    fs::{self, OpenOptions},
    io::{self, Cursor, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    process::{Command, ExitCode},
};

const SECTOR_SIZE: u64 = 512;
const DISK_SIZE_MIB: u64 = 64;
const ESP_START_LBA: u64 = 2048; // 1 MiB aligned
const ESP_SIZE_MIB: u64 = 60;

const USAGE: &str =
    "Usage: mk-uefi-disk [--target <efi_path> [--opts <cmdline>]] [--out-dir <dir>]";

fn main() -> ExitCode {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let args: Vec<String> = env::args().collect();
    let mut target_override: Option<String> = None;
    let mut opts_override: Option<String> = None;
    let mut out_dir = root.join("target").join("boot_media");
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--target" if i + 1 < args.len() => {
                target_override = Some(args[i + 1].clone());
                i += 2;
            }
            "--opts" if i + 1 < args.len() => {
                opts_override = Some(args[i + 1].clone());
                i += 2;
            }
            "--out-dir" if i + 1 < args.len() => {
                out_dir = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            other => {
                eprintln!("Unknown argument: {other}\n{USAGE}");
                return ExitCode::from(2);
            }
        }
    }
    if opts_override.is_some() && target_override.is_none() {
        eprintln!("--opts has no effect without --target\n{USAGE}");
        return ExitCode::from(2);
    }

    let uefi_manifest = root.join("uefi-loader").join("Cargo.toml");

    println!("[1/4] Building uefi-loader (x86_64-unknown-uefi, release)...");
    let status = Command::new("cargo")
        .args([
            "build",
            "--manifest-path",
            uefi_manifest.to_str().unwrap(),
            "--target",
            "x86_64-unknown-uefi",
            "--release",
        ])
        .status()
        .expect("failed to invoke cargo");
    if !status.success() {
        eprintln!("Failed to build uefi-loader");
        return ExitCode::from(1);
    }

    let efi_bin = root
        .join("uefi-loader")
        .join("target")
        .join("x86_64-unknown-uefi")
        .join("release")
        .join("uefi-loader.efi");
    let efi_bytes = fs::read(&efi_bin).expect("failed to read uefi-loader.efi");

    fs::create_dir_all(&out_dir).expect("failed to create the output directory");
    let raw_img = out_dir.join("blog_hv-uefi.img");
    let vmdk_img = out_dir.join("blog_hv-uefi.vmdk");

    println!("[2/4] Formatting {ESP_SIZE_MIB} MiB FAT32 EFI System Partition...");
    let esp_bytes_len = (ESP_SIZE_MIB * 1024 * 1024) as usize;
    let mut esp_buf = vec![0u8; esp_bytes_len];
    {
        let mut cursor = Cursor::new(&mut esp_buf[..]);
        let opts = fatfs::FormatVolumeOptions::new()
            .fat_type(fatfs::FatType::Fat32)
            .volume_label(*b"BLOG_HV_EFI");
        fatfs::format_volume(&mut cursor, opts).expect("failed to format FAT32 ESP");
        cursor.seek(SeekFrom::Start(0)).unwrap();

        let fs = fatfs::FileSystem::new(cursor, fatfs::FsOptions::new())
            .expect("failed to open formatted FAT32 ESP");
        let root_dir = fs.root_dir();
        let efi_dir = root_dir.create_dir("EFI").unwrap();
        let boot_dir = efi_dir.create_dir("BOOT").unwrap();
        let mut bootx64 = boot_dir.create_file("BOOTX64.EFI").unwrap();
        bootx64.write_all(&efi_bytes).unwrap();
        bootx64.flush().unwrap();

        if let Some(ref target) = target_override {
            let cfg_dir = efi_dir.create_dir("blog_hv").unwrap();
            let mut cfg = cfg_dir.create_file("target.txt").unwrap();
            writeln!(cfg, "{target}").unwrap();
            if let Some(ref cmdline) = opts_override {
                writeln!(cfg, "{cmdline}").unwrap();
            }
            cfg.flush().unwrap();
        }
    }

    println!(
        "[3/4] Writing {DISK_SIZE_MIB} MiB GPT disk image to {}...",
        raw_img.display()
    );
    write_gpt_image(&raw_img, &esp_buf);

    println!(
        "[4/4] Converting GPT image to VMware Workstation VMDK at {}...",
        vmdk_img.display()
    );
    // A failed conversion must not leave an older hypervisor in the VMDK.
    let _ = fs::remove_file(&vmdk_img);
    let conv = Command::new("qemu-img")
        .args([
            "convert",
            "-f",
            "raw",
            "-O",
            "vmdk",
            raw_img.to_str().unwrap(),
            vmdk_img.to_str().unwrap(),
        ])
        .status();
    match conv {
        Ok(st) if st.success() => {
            println!("Created bootable UEFI images:");
            println!("  Raw GPT image: {}", raw_img.display());
            println!("  VMware VMDK:   {}", vmdk_img.display());
            ExitCode::SUCCESS
        }
        // QEMU boots the raw image, so only VMware users need `qemu-img`.
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            eprintln!(
                "Warning: qemu-img is not installed, so there is no VMDK for VMware. QEMU can boot {}.",
                raw_img.display()
            );
            ExitCode::SUCCESS
        }
        failed => {
            let _ = fs::remove_file(&vmdk_img);
            let why = failed.map_or_else(|e| e.to_string(), |status| status.to_string());
            eprintln!("qemu-img could not create {}: {why}", vmdk_img.display());
            ExitCode::FAILURE
        }
    }
}

fn write_gpt_image(path: &Path, esp_buf: &[u8]) {
    let total_bytes = DISK_SIZE_MIB * 1024 * 1024;
    let mut file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .read(true)
        .write(true)
        .open(path)
        .expect("failed to create raw GPT image");
    file.set_len(total_bytes).expect("failed to size raw image");

    // Write Protective MBR so both OVMF and VMware Workstation UEFI detect the GPT.
    let mbr = gpt::mbr::ProtectiveMBR::with_lb_size(
        u32::try_from((total_bytes / SECTOR_SIZE) - 1).unwrap_or(0xFFFF_FFFF),
    );
    mbr.overwrite_lba0(&mut file).expect("failed to write PMBR");

    let mut disk = gpt::GptConfig::new()
        .writable(true)
        .initialized(false)
        .logical_block_size(gpt::disk::LogicalBlockSize::Lb512)
        .create_from_device(Box::new(file), None)
        .expect("failed to initialize GPT");
    disk.update_partitions(std::collections::BTreeMap::new())
        .expect("failed to clear GPT partitions");

    let esp_bytes = esp_buf.len() as u64;
    let part_id = disk
        .add_partition("BLOG_HV_ESP", esp_bytes, gpt::partition_types::EFI, 0, None)
        .expect("failed to add EFI System Partition");
    let esp_offset = disk
        .partitions()
        .get(&part_id)
        .unwrap()
        .bytes_start(gpt::disk::LogicalBlockSize::Lb512)
        .unwrap();

    let mut file = disk.write().expect("failed to write GPT headers");
    file.seek(SeekFrom::Start(esp_offset)).unwrap();
    file.write_all(esp_buf).expect("failed to write ESP contents");
    file.flush().unwrap();
    let _ = ESP_START_LBA;
}
