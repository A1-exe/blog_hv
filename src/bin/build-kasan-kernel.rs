//! Build a Linux kernel with KASAN and UBSAN for `qemu-capture --target linux-kernel
//! --sanitize`. QEMU boots it directly, so the guest image keeps its own kernel.

use std::{
    env, fs,
    path::{Path, PathBuf},
    process::{Command, ExitCode},
};

use blog_hv::guest_vm::KASAN_KERNEL_DIR;

const VERSION: &str = "6.18.69";
/// From `sha256sums.asc` on cdn.kernel.org.
const SHA256: &str = "c69bc4aeda5eb41d8b150b2a019b9fdddffb6286c772ff6631a88c1f42c93a04";

const USAGE: &str = "Usage: build-kasan-kernel [--jobs <n>]

Downloads Linux 6.18 (a long-term release) and builds it with KASAN and UBSAN in
target/kasan-kernel/. This takes about 15 minutes on 8 cores and 6 GB of disk space.
A second run continues where the first one stopped.";

/// What the kernel needs on top of the default configuration. Everything that the guest
/// needs to boot is built in, so it needs no initial RAM disk.
const CONFIG: &str = "\
CONFIG_KASAN=y
CONFIG_KASAN_GENERIC=y
CONFIG_KASAN_INLINE=y
CONFIG_KASAN_STACK=y
CONFIG_KASAN_VMALLOC=y
CONFIG_UBSAN=y
CONFIG_UBSAN_BOUNDS=y
CONFIG_UBSAN_SHIFT=y
CONFIG_UBSAN_BOOL=y
CONFIG_UBSAN_ENUM=y
# CONFIG_UBSAN_TRAP is not set
CONFIG_KALLSYMS=y
CONFIG_KALLSYMS_ALL=y
CONFIG_MODULES=y
CONFIG_MODULE_UNLOAD=y
# CONFIG_MODULE_SIG is not set
# CONFIG_DEBUG_INFO_BTF is not set
CONFIG_DEBUG_INFO_NONE=y
CONFIG_FTRACE=y
CONFIG_EXT4_FS=y
CONFIG_VIRTIO_PCI=y
CONFIG_VIRTIO_BLK=y
CONFIG_SERIAL_8250=y
CONFIG_SERIAL_8250_CONSOLE=y
CONFIG_EFI=y
CONFIG_EFI_STUB=y
CONFIG_DEVTMPFS=y
CONFIG_DEVTMPFS_MOUNT=y
CONFIG_SQUASHFS=y
CONFIG_SQUASHFS_XZ=y
CONFIG_SQUASHFS_ZSTD=y
CONFIG_OVERLAY_FS=y
CONFIG_BLK_DEV_LOOP=y
CONFIG_BLK_DEV_DM=y
# CONFIG_WIRELESS is not set
# CONFIG_WLAN is not set
# CONFIG_SOUND is not set
";

fn run(command: &mut Command) -> Result<(), String> {
    let name = command.get_program().to_string_lossy().into_owned();
    let status = command.status().map_err(|e| format!("cannot run {name}: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("{name} failed ({status})"))
    }
}

/// Return the packages that the build needs and this host lacks.
fn missing_packages() -> Vec<&'static str> {
    let works = |command: &str| {
        let status = Command::new("sh").args(["-c", command]).output();
        status.is_ok_and(|out| out.status.success())
    };
    [
        ("gcc --version", "gcc"),
        ("make --version", "make"),
        ("bc --version", "bc"),
        ("flex --version", "flex"),
        ("bison --version", "bison"),
        ("echo '#include <gelf.h>' | gcc -E -", "libelf-dev"),
        ("echo '#include <openssl/bio.h>' | gcc -E -", "libssl-dev"),
    ]
    .into_iter()
    .filter(|(test, _)| !works(test))
    .map(|(_, package)| package)
    .collect()
}

fn download(dir: &Path) -> Result<PathBuf, String> {
    let archive = dir.join(format!("linux-{VERSION}.tar.xz"));
    if !archive.exists() {
        fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        let part = archive.with_extension("part");
        println!("Downloading Linux {VERSION} (150 MB)...");
        run(Command::new("curl").args(["--fail", "--location", "--output"]).arg(&part).arg(
            format!("https://cdn.kernel.org/pub/linux/kernel/v6.x/linux-{VERSION}.tar.xz"),
        ))?;
        fs::rename(&part, &archive).map_err(|e| format!("{}: {e}", archive.display()))?;
    }
    let sum = Command::new("sha256sum")
        .arg(&archive)
        .output()
        .map_err(|e| format!("cannot run sha256sum: {e}"))?;
    if !sum.stdout.starts_with(SHA256.as_bytes()) {
        return Err(format!("{} has the wrong checksum. Delete it and try again.", archive.display()));
    }
    Ok(archive)
}

fn build(root: &Path, jobs: usize) -> Result<PathBuf, String> {
    let missing = missing_packages();
    if !missing.is_empty() {
        return Err(format!("this host lacks some tools. Install them with:\n  sudo apt install {}", missing.join(" ")));
    }
    let dir = root.join(KASAN_KERNEL_DIR);
    let base = dir.parent().expect("the kernel directory has a parent");
    let archive = download(&base.join("download"))?;
    if !dir.join("Makefile").exists() {
        println!("Unpacking...");
        let new = base.join("unpack");
        let _ = fs::remove_dir_all(&new);
        fs::create_dir_all(&new).map_err(|e| format!("{}: {e}", new.display()))?;
        run(Command::new("tar").arg("xf").arg(&archive).arg("-C").arg(&new).arg("--strip-components=1"))?;
        fs::rename(&new, &dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }

    let make = |targets: &[&str]| run(Command::new("make").arg("-C").arg(&dir).args(targets));
    let fragment = dir.join("kernel/configs/bloghv.config");
    if fs::read_to_string(&fragment).ok().as_deref() != Some(CONFIG) {
        fs::write(&fragment, CONFIG).map_err(|e| format!("{}: {e}", fragment.display()))?;
        make(&["-s", "x86_64_defconfig", "kvm_guest.config", "bloghv.config"])?;
    }
    let config = fs::read_to_string(dir.join(".config")).map_err(|e| format!(".config: {e}"))?;
    for option in CONFIG.lines().filter(|line| !line.starts_with('#')) {
        if !config.lines().any(|line| line == option) {
            return Err(format!("this kernel's configuration rejected {option}"));
        }
    }
    println!("Building with {jobs} jobs...");
    make(&["-s", &format!("-j{jobs}"), "bzImage", "modules"])?;
    Ok(dir)
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let mut jobs = std::thread::available_parallelism().map_or(4, |n| n.get());
    match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        [] => {}
        ["--jobs", n] if n.parse::<usize>().is_ok_and(|n| n > 0) => jobs = n.parse().unwrap(),
        ["--help" | "-h"] => {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        _ => {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    }
    match build(Path::new(env!("CARGO_MANIFEST_DIR")), jobs) {
        Ok(dir) => {
            println!("The kernel is ready in {}. Use it with:", dir.display());
            println!("  cargo run --bin qemu-capture -- --target linux-kernel --sanitize");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("FAIL: {e}");
            ExitCode::FAILURE
        }
    }
}
