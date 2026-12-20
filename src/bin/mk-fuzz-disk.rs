//! Build standalone Architecture B bare-metal bootable fuzzing media
//! (`blog_hv-fuzz-uefi.img`, `blog_hv-fuzz-bios.img`, `blog_hv-fuzz-uefi.vmdk`)
//! bundling the bare-metal Rust fuzzing OS (`kernel`) together with a portable
//! `.bhs` (`BLOGSNAP`) static snapshot as its bootloader ramdisk.
//!
//! Flash `blog_hv-fuzz-uefi.img` directly onto a USB drive or NVMe disk to boot
//! a bare-metal AMD fuzzing rig with zero Windows/Linux OS, zero PCIe DMA, and
//! linear lock-free multi-core scaling.

use std::{
    env,
    error::Error,
    fs,
    io::{self, Read, Seek, SeekFrom, Write},
    net::{Ipv4Addr, SocketAddrV4},
    path::{Path, PathBuf},
    process::{Command, ExitCode},
};

use blog_hv::{
    build_uefi_program,
    collect::add_addresses,
    mapped::{BoundedWriter, Mapped},
};
use bootloader::DiskImageBuilder;
use hypervisor::svm::{
    preload::{NETBOOT_LIST, NETBOOT_SERVER_MARKER, NetbootFile},
    records::{RECORDS_MAGIC, RUN_CONFIG_FILE},
    static_snapshot::StaticSnapshotView,
};
use sha2::{Digest, Sha256};

/// The 32-bit BIOS loader must place its ramdisk below 4 GiB, so large snapshots
/// get a UEFI image only.
const BIOS_MAX_SNAPSHOT: usize = 512 * 1024 * 1024;
/// Above this size, build a VMDK only on request; it doubles the disk usage.
const AUTO_VMDK_MAX: usize = 512 * 1024 * 1024;
/// RAM for firmware, the kernel, and scratch pages. `qemu-fuzz` allows the same.
const FUZZING_OS_MIB: u64 = 1024;

/// GPT type of the raw snapshot partition. No operating system mounts it.
const SNAPSHOT_PARTITION: gpt::partition_types::Type = gpt::partition_types::Type {
    guid: "8B485601-424C-4F47-534E-415053484F54",
    os: gpt::partition_types::OperatingSystem::None,
};

/// Files the bootloader crate places on its UEFI partition, besides the ramdisk.
const LOADER_FILE: &str = "efi/boot/bootx64.efi";
const KERNEL_FILE: &str = "kernel-x86_64";
/// Where `snapshot-loader.efi` expects the bootloader crate's own loader.
const NEXT_LOADER_FILE: &str = "efi/boot/bootloader.efi";

const SECTOR: gpt::disk::LogicalBlockSize = gpt::disk::LogicalBlockSize::Lb512;

/// One partition of a disk image file.
struct Partition {
    file: fs::File,
    start: u64,
    len: u64,
    pos: u64,
}

impl Partition {
    fn new(file: fs::File, start: u64, len: u64) -> Self {
        Self { file, start, len, pos: 0 }
    }

    /// Seek the file and limit `wanted` bytes to the partition's end.
    fn prepare(&mut self, wanted: usize) -> io::Result<usize> {
        self.file.seek(SeekFrom::Start(self.start + self.pos))?;
        Ok(self.len.saturating_sub(self.pos).min(wanted as u64) as usize)
    }
}

impl Read for Partition {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.prepare(buf.len())?;
        let n = self.file.read(&mut buf[..n])?;
        self.pos += n as u64;
        Ok(n)
    }
}

impl Write for Partition {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.prepare(buf.len())?;
        let n = self.file.write(&buf[..n])?;
        self.pos += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

impl Seek for Partition {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        let pos = match to {
            SeekFrom::Start(n) => Some(n),
            SeekFrom::End(n) => self.len.checked_add_signed(n),
            SeekFrom::Current(n) => self.pos.checked_add_signed(n),
        };
        self.pos = pos.ok_or(io::ErrorKind::InvalidInput)?;
        Ok(self.pos)
    }
}

/// Read the UEFI loader and kernel from an image the bootloader crate built.
fn read_boot_files(image: &Path) -> Result<Vec<(&'static str, Vec<u8>)>, Box<dyn Error>> {
    let disk = gpt::GptConfig::new()
        .writable(false)
        .logical_block_size(SECTOR)
        .open(image)?;
    let part = disk
        .partitions()
        .values()
        .find(|p| p.is_used())
        .ok_or("the bootloader image has no partition")?;
    let (start, len) = (part.bytes_start(SECTOR)?, part.bytes_len(SECTOR)?);
    let volume = Partition::new(fs::File::open(image)?, start, len);
    let fat = fatfs::FileSystem::new(volume, fatfs::FsOptions::new())?;
    let mut files = Vec::new();
    for name in [LOADER_FILE, KERNEL_FILE] {
        let mut data = Vec::new();
        fat.root_dir().open_file(name)?.read_to_end(&mut data)?;
        files.push((name, data));
    }
    Ok(files)
}

/// Build `out` in a `.partial` directory and move it into place once complete, so a
/// failed build never leaves a truncated image behind. The file already has its final
/// name in there, because a VMDK records its own name.
fn build_complete(
    out: &Path,
    build: impl FnOnce(&Path) -> Result<(), Box<dyn Error>>,
) -> Result<(), Box<dyn Error>> {
    let name = out.file_name().ok_or("the image path has no file name")?;
    let mut dir = out.as_os_str().to_owned();
    dir.push(".partial");
    let dir = PathBuf::from(dir);
    let _ = fs::remove_dir_all(&dir); // an interrupted build may have left one
    fs::create_dir(&dir)?;
    let partial = dir.join(name);
    let result = build(&partial).and_then(|()| Ok(fs::rename(&partial, out)?));
    let _ = fs::remove_dir_all(&dir);
    result
}

/// Build a UEFI disk: a small FAT32 partition with the programs and the run
/// configuration, and the snapshot on a raw partition of its own, which has no size limit.
fn create_uefi_image(
    builder: &DiskImageBuilder,
    snapshot: Option<&[u8]>,
    config: Option<&[u8]>,
    out: &Path,
) -> Result<(), Box<dyn Error>> {
    const MIB: u64 = 1024 * 1024;
    const ESP_LEN: u64 = 128 * MIB;

    let small = out.with_extension("boot.tmp");
    builder.create_uefi_image(&small)?;
    let files = read_boot_files(&small);
    fs::remove_file(&small)?;
    let files = files?;
    let first_loader = fs::read(build_uefi_program("snapshot-loader")?)?;

    let snapshot_len = snapshot.map_or(0, |s| s.len() as u64);
    // 1 MiB alignment before each partition, plus the backup GPT.
    let disk_len = ESP_LEN + snapshot_len.next_multiple_of(MIB) + 4 * MIB;
    let mut file = fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .read(true)
        .write(true)
        .open(out)?;
    file.set_len(disk_len)?;
    gpt::mbr::ProtectiveMBR::with_lb_size(u32::try_from(disk_len / 512 - 1).unwrap_or(u32::MAX))
        .overwrite_lba0(&mut file)?;
    let mut disk = gpt::GptConfig::new()
        .writable(true)
        .initialized(false)
        .logical_block_size(SECTOR)
        .create_from_device(Box::new(&mut file), None)?;
    disk.update_partitions(Default::default())?;
    let align = Some(MIB / 512);
    let esp = disk.add_partition("boot", ESP_LEN, gpt::partition_types::EFI, 0, align)?;
    let esp_start = disk.partitions()[&esp].bytes_start(SECTOR)?;
    let mut snapshot_start = None;
    if snapshot_len > 0 {
        let id = disk.add_partition("snapshot", snapshot_len, SNAPSHOT_PARTITION, 0, align)?;
        snapshot_start = Some(disk.partitions()[&id].bytes_start(SECTOR)?);
    }
    disk.write()?;

    if let (Some(start), Some(bytes)) = (snapshot_start, snapshot) {
        file.seek(SeekFrom::Start(start))?;
        let mut out = BoundedWriter::new(file.try_clone()?);
        out.write_all(bytes)?;
        out.flush()?;
    }

    let mut volume = Partition::new(file, esp_start, ESP_LEN);
    let options = fatfs::FormatVolumeOptions::new()
        .fat_type(fatfs::FatType::Fat32)
        .volume_label(*b"BLOGHV_FUZZ");
    fatfs::format_volume(&mut volume, options)?;
    volume.seek(SeekFrom::Start(0))?;
    let fat = fatfs::FileSystem::new(volume, fatfs::FsOptions::new())?;
    let root = fat.root_dir();
    root.create_dir("efi")?;
    root.create_dir("efi/boot")?;
    let renamed = files.iter().map(|(name, data)| match *name {
        LOADER_FILE => (NEXT_LOADER_FILE, data.as_slice()),
        other => (other, data.as_slice()),
    });
    let config = config.map(|bytes| (RUN_CONFIG_FILE, bytes));
    for (name, data) in renamed
        .chain([(LOADER_FILE, first_loader.as_slice())])
        .chain(config)
    {
        let mut dst = root.create_file(name)?;
        dst.write_all(data)?;
        dst.flush()?;
    }
    drop(root);
    fat.unmount()?;
    Ok(())
}

/// Names of the files that a network boot asks for.
const NETBOOT_DISK: &str = "boot.img";
const NETBOOT_SNAPSHOT: &str = "snapshot.bhs";
const NETBOOT_LOADER: &str = "snapshot-loader.efi";

/// Write everything that a network boot from `server` needs to `dir`. The snapshot stays
/// where it is, behind a symbolic link.
fn create_netboot_files(
    builder: &DiskImageBuilder,
    snapshot: &Path,
    config: &[u8],
    server: SocketAddrV4,
    dir: &Path,
) -> Result<(), Box<dyn Error>> {
    let link = dir.join(NETBOOT_SNAPSHOT);
    for old in [NETBOOT_LIST, NETBOOT_SNAPSHOT] {
        let _ = fs::remove_file(dir.join(old));
    }
    let disk = dir.join(NETBOOT_DISK);
    build_complete(&disk, |out| create_uefi_image(builder, None, Some(config), out))?;

    let mut loader = fs::read(build_uefi_program("snapshot-loader")?)?;
    let mut places = loader.windows(NETBOOT_SERVER_MARKER.len()).enumerate();
    let at = places.find(|(_, bytes)| bytes == NETBOOT_SERVER_MARKER).map(|(at, _)| at);
    if places.any(|(_, bytes)| bytes == NETBOOT_SERVER_MARKER) {
        return Err("the loader has two fields for the server's address".into());
    }
    let start = at.ok_or("the loader has no field for the server's address")?
        + NETBOOT_SERVER_MARKER.len();
    let address = server.to_string();
    loader[start..start + address.len()].copy_from_slice(address.as_bytes());
    fs::write(dir.join(NETBOOT_LOADER), loader)?;

    std::os::unix::fs::symlink(snapshot.canonicalize()?, &link)?;
    let mut list = String::new();
    for (name, path) in [(NETBOOT_DISK, &disk), (NETBOOT_SNAPSHOT, &link)] {
        let bytes = Mapped::open(path)?;
        let sha256 = Sha256::digest(&bytes[..]).into();
        list += &format!("{}\n", NetbootFile { name, len: bytes.len() as u64, sha256 });
    }
    if NetbootFile::parse_list(list.as_bytes()).is_none() {
        return Err("the size of the snapshot is no multiple of 4096 bytes".into());
    }
    fs::write(dir.join(NETBOOT_LIST), list)?;
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("Error: {e}");
            ExitCode::from(1)
        }
    }
}

fn run() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = env::args().collect();
    let mut snapshot_path: Option<PathBuf> = None;
    let mut config_path: Option<PathBuf> = None;
    let mut boot_only = false;
    let mut want_vmdk = false;
    let target = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target");
    let mut out_dir = None;
    let (mut report_to, mut own_address, mut netboot) = (None, None, None);

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--snapshot" if i + 1 < args.len() => {
                snapshot_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--config" if i + 1 < args.len() => {
                config_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--out-dir" if i + 1 < args.len() => {
                out_dir = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--report-to" | "--netboot" if i + 1 < args.len() => {
                let address: SocketAddrV4 = args[i + 1].parse().map_err(|_| {
                    format!("bad address {}. It must look like 192.168.7.1:8437", args[i + 1])
                })?;
                let option = if args[i] == "--netboot" { &mut netboot } else { &mut report_to };
                *option = Some(address);
                i += 2;
            }
            "--own-address" if i + 1 < args.len() => {
                let address: Ipv4Addr =
                    args[i + 1].parse().map_err(|_| format!("bad address {}", args[i + 1]))?;
                own_address = Some(address);
                i += 2;
            }
            "--boot-only" => {
                boot_only = true;
                i += 1;
            }
            "--vmdk" => {
                want_vmdk = true;
                i += 1;
            }
            "--help" | "-h" => {
                println!(
                    "Usage: {} (--snapshot <path.bhs> [--vmdk] | --boot-only) [--config <run.cfg>] [--out-dir <dir>]\n                    [--report-to <address:port> --own-address <address>] [--netboot <address:port>]",
                    args[0]
                );
                println!("  --report-to    also send crashes and statistics to `fuzz-collect` at this address");
                println!("  --own-address  IPv4 address of the fuzzing machine, for --report-to");
                println!("  --netboot      write the files for a network boot to target/netboot/ instead. The address is that of `fuzz-collect --serve`, which also gets the reports");
                println!("  --boot-only  build just the loader and kernel; attach the .bhs file as a second disk");
                println!("  --vmdk       convert snapshots above 512 MiB to VMDK as well");
                return Ok(());
            }
            other => return Err(format!("unknown argument: {other}").into()),
        }
    }

    if report_to.is_some() != own_address.is_some() || (netboot.is_some() && report_to.is_some()) {
        return Err("--report-to and --own-address need each other, and --netboot replaces both".into());
    }
    if boot_only && (netboot.is_some() || report_to.is_some()) {
        return Err("--boot-only takes no network options".into());
    }
    let media = if netboot.is_some() { "netboot" } else { "boot_media" };
    let out_dir = out_dir.unwrap_or_else(|| target.join(media));
    fs::create_dir_all(&out_dir)?;
    // The bootloader crate stages images in TMPDIR, which is often a RAM disk.
    env::set_var("TMPDIR", &out_dir);
    let mut builder = DiskImageBuilder::new(PathBuf::from(env!("KERNEL_BIN")));

    let mut config = config_path
        .map(|path| fs::read(&path).map_err(|e| format!("cannot read {}: {e}", path.display())))
        .transpose()?;
    if boot_only {
        let img = out_dir.join("blog_hv-fuzz-boot.img");
        build_complete(&img, |out| create_uefi_image(&builder, None, config.as_deref(), out))?;
        println!("Created UEFI boot disk without a snapshot: {}", img.display());
        return Ok(());
    }

    let snap_path = snapshot_path.ok_or("pass --snapshot <path.bhs> or --boot-only")?;
    let snap = Mapped::open(&snap_path)
        .map_err(|e| format!("cannot read snapshot {}: {e}", snap_path.display()))?;
    let view = StaticSnapshotView::parse(&snap)
        .map_err(|e| format!("invalid .bhs snapshot {}: {e:?}", snap_path.display()))?;
    println!(
        "[1/3] Validated .bhs snapshot {} ({} region(s), {} KiB stored RAM, {} KiB zero-filled, RIP={:#x})",
        snap_path.display(),
        view.region_count(),
        view.total_stored_ram_bytes() / 1024,
        view.total_zero_ram_bytes() / 1024,
        view.header().rip
    );

    // Every core needs its own nested page tables: 8 bytes for each 4 KiB guest page.
    let guest_ram = view.total_stored_ram_bytes() + view.total_zero_ram_bytes();
    println!(
        "      The fuzzing machine needs about {} MiB of RAM plus {} MiB per core",
        (snap.len() as u64).div_ceil(1 << 20) + FUZZING_OS_MIB,
        (guest_ram / 512).div_ceil(1 << 20)
    );

    if let Some(collector) = netboot.or(report_to) {
        let config = config.get_or_insert_with(|| RECORDS_MAGIC.to_vec());
        add_addresses(config, &snap_path, own_address, collector)?;
        if let Some(server) = netboot {
            create_netboot_files(&builder, &snap_path, config, server, &out_dir)?;
            println!("Created the files for a network boot in {}", out_dir.display());
            println!("  Serve them:       cargo run --bin fuzz-collect -- --bind {server} --serve {}", out_dir.display());
            println!("  First boot file:  {NETBOOT_LOADER} (from a TFTP server, or http://{server}/{NETBOOT_LOADER})");
            return Ok(());
        }
    }

    let uefi_img = out_dir.join("blog_hv-fuzz-uefi.img");
    let bios_img = out_dir.join("blog_hv-fuzz-bios.img");
    let vmdk_img = out_dir.join("blog_hv-fuzz-uefi.vmdk");
    // Never leave images of an earlier snapshot next to the new ones.
    for old in [&uefi_img, &bios_img, &vmdk_img] {
        let _ = fs::remove_file(old);
    }

    println!("[2/3] Writing boot disks...");
    build_complete(&uefi_img, |out| {
        create_uefi_image(&builder, Some(&snap), config.as_deref(), out)
    })
    .map_err(|e| format!("cannot build {}: {e}", uefi_img.display()))?;
    // The BIOS loader passes the snapshot only, so it would ignore the configuration.
    let build_bios = snap.len() <= BIOS_MAX_SNAPSHOT && config.is_none();
    if build_bios {
        builder.set_ramdisk(snap_path.clone());
        build_complete(&bios_img, |out| Ok(builder.create_bios_image(out)?))
            .map_err(|e| format!("cannot build {}: {e}", bios_img.display()))?;
    }

    let build_vmdk = want_vmdk || snap.len() <= AUTO_VMDK_MAX;
    let mut vmdk_note = "skipped (snapshot exceeds 512 MiB; pass --vmdk to build it)".to_string();
    if build_vmdk {
        println!("[3/3] Converting the UEFI disk to VMDK...");
        let converted = build_complete(&vmdk_img, |out| {
            let status = Command::new("qemu-img")
                .args(["convert", "-f", "raw", "-O", "vmdk"])
                .args([&uefi_img, out])
                .status()
                .map_err(|e| format!("cannot run qemu-img: {e}"))?;
            if !status.success() {
                return Err(format!("qemu-img: {status}").into());
            }
            Ok(())
        });
        vmdk_note = match converted {
            Ok(()) => vmdk_img.display().to_string(),
            Err(e) => format!("failed ({e})"),
        };
    }

    println!("Created Architecture B bare-metal fuzzing boot media:");
    println!("  Bare-metal UEFI disk: {}", uefi_img.display());
    if build_bios {
        println!("  Bare-metal BIOS disk: {}", bios_img.display());
    } else {
        println!("  Bare-metal BIOS disk: skipped (it takes neither a run configuration nor a snapshot above 512 MiB; boot with UEFI)");
    }
    println!("  VMware VMDK:          {vmdk_note}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failed_build_leaves_nothing_behind() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join(format!("build_complete_test_{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let out = dir.join("disk.img");
        let failed = build_complete(&out, |partial| {
            assert_eq!(partial.file_name(), out.file_name());
            fs::write(partial, b"half")?;
            Err("disk full".into())
        });
        let left = fs::read_dir(&dir).unwrap().count();
        let built = build_complete(&out, |partial| Ok(fs::write(partial, b"whole")?));
        let content = fs::read(&out);
        let files = fs::read_dir(&dir).unwrap().count();
        fs::remove_dir_all(&dir).unwrap();
        assert_eq!(failed.unwrap_err().to_string(), "disk full");
        assert_eq!(left, 0);
        assert!(built.is_ok());
        assert_eq!(content.unwrap(), b"whole");
        assert_eq!(files, 1);
    }
}
