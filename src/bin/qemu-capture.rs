//! Boot a guest OS in QEMU, start a fuzzing target in it, and capture a `.bhs`
//! snapshot for `qemu-fuzz`.
//!
//! The guest's disk changes are discarded, so captures never alter an image.

use std::{
    env, fs,
    path::{Path, PathBuf},
    process::{Command, ExitCode},
};

use blog_hv::{
    guest_vm::{GuestConfig, GuestVm, Target, UNSIGNED_CHECK, WINDOWS_DRIVER, WINDOWS_FUZZ_TARGET},
    mapped::Mapped,
    remove_dead_dirs,
};
use hypervisor::svm::{fuzzer::MAX_MUTATION_LEN, static_snapshot::StaticSnapshotView};

const USAGE: &str = "Usage: qemu-capture --target <linux-user|linux-kernel|windows-user|windows-kernel> \
[--full] [--sanitize] [--sanitize-unsigned]
                    [--with <file or option>]... [--max-input <bytes>]
                    [--mem <size>] [--disk <qcow2>] [--out <file.bhs>]

  --full      Capture all guest RAM instead of a small working set.
  --sanitize  Build the target with sanitizers, so that silent memory errors and undefined
              behavior count as crashes. Captures all guest RAM, and lets the guest OS handle
              exceptions. linux-user: ASan and UBSan. linux-kernel: a kernel with KASAN and
              UBSAN from `cargo run --bin build-kasan-kernel`. windows-user: UBSan
              and page heap.
              windows-kernel: UBSan and Driver Verifier's special pool.
  --sanitize-unsigned
              Like --sanitize, and also report unsigned numbers that wrap around. Some code
              does that on purpose. Only for linux-user, and the guest needs Clang.
  --with      Build this into a user-mode target: a .c, .h, .o, or .a file, or a compiler
              option such as -lm. Repeat it for more. The target's parser function can then
              call the library.
  --max-input Longest input that the fuzzer tries (default 64, at most 4096).
  --mem       Guest RAM (default 3G).
  --out       Default: snapshots/<name>.bhs, or snapshots/<name>_<mem>_full.bhs with --full,
              or snapshots/<name>_<mem>_sanitized.bhs with --sanitize.";

/// Captures to try when the pause catches the OS instead of a Ring-3 target.
const USER_ATTEMPTS: u32 = 5;

struct Options {
    target: Target,
    full: bool,
    sanitize: bool,
    with: Vec<String>,
    max_input: usize,
    mem: String,
    disk: Option<PathBuf>,
    out: Option<PathBuf>,
}

fn parse_args(args: &[String]) -> Result<Options, String> {
    let mut target = None;
    let mut options = Options {
        target: Target::LinuxKernel,
        full: false,
        sanitize: false,
        with: Vec::new(),
        max_input: 64,
        mem: "3G".into(),
        disk: None,
        out: None,
    };
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        let mut value = || args.next().ok_or(format!("{arg} needs a value"));
        match arg.as_str() {
            "--target" => target = Some(Target::parse(value()?)?),
            "--full" => options.full = true,
            // The sanitizers' own data and the OS's fault handling need all RAM.
            "--sanitize" => (options.sanitize, options.full) = (true, true),
            "--with" => options.with.push(value()?.clone()),
            "--max-input" => {
                let size = value()?.parse().ok().filter(|size| (1..=MAX_MUTATION_LEN).contains(size));
                options.max_input = size.ok_or(format!("--max-input takes 1 to {MAX_MUTATION_LEN}"))?;
            }
            "--sanitize-unsigned" => {
                (options.sanitize, options.full) = (true, true);
                options.with.push(UNSIGNED_CHECK.into());
            }
            "--mem" => options.mem = value()?.clone(),
            "--disk" => options.disk = Some(value()?.into()),
            "--out" => options.out = Some(value()?.into()),
            _ => return Err(format!("unknown argument {arg}")),
        }
    }
    options.target = target.ok_or("pass --target")?;
    if options.with.iter().any(|item| item == UNSIGNED_CHECK) && options.target != Target::LinuxUser {
        return Err("--sanitize-unsigned works only for linux-user".into());
    }
    if !options.with.is_empty() && !options.target.is_user() {
        return Err("--with works for linux-user and windows-user. A kernel target calls code that the kernel or a driver already contains".into());
    }
    Ok(options)
}

fn capture(root: &Path, options: &Options) -> Result<PathBuf, String> {
    let target = options.target;
    let disk = options
        .disk
        .clone()
        .unwrap_or_else(|| root.join(target.default_disk()));
    let out = options.out.clone().unwrap_or_else(|| {
        let name = target.snapshot_name();
        root.join("snapshots").join(if options.full {
            let kind = if options.sanitize { "sanitized" } else { "full" };
            format!("{name}_{}_{kind}.bhs", options.mem.to_lowercase())
        } else {
            format!("{name}.bhs")
        })
    });

    let program = match target {
        Target::WindowsUser => Some(&WINDOWS_FUZZ_TARGET),
        Target::WindowsKernel => Some(&WINDOWS_DRIVER),
        Target::LinuxUser | Target::LinuxKernel => None,
    };
    let capture_tool = build_capture_tool(root)?;
    let out = std::path::absolute(&out).map_err(|e| e.to_string())?;
    if let Some(dir) = out.parent() {
        remove_leftovers(dir);
    }
    println!("Booting the guest ({} RAM)...", options.mem);
    let mut vm = GuestVm::boot(
        root,
        &GuestConfig {
            target,
            disk: &disk,
            mem: &options.mem,
            smp: 1, // a snapshot holds one CPU
            under_hypervisor: false,
            sanitize: options.sanitize,
            with: &options.with,
            program,
            debug: None,
        },
    )?;
    println!("Starting the target...");
    let armed = vm.arm(root, options.full)?;
    println!(
        "Target ready: input at {}, length at {}",
        armed.input_gva, armed.input_len_gva
    );

    let seed = vm.dir().join("seed.bin");
    fs::write(&seed, &target.seed()[..target.seed().len().min(options.max_input)]).map_err(|e| format!("{}: {e}", seed.display()))?;
    // A failed capture must not cost the user an earlier snapshot.
    // The next run deletes this directory if this one gets interrupted.
    let work = out.with_file_name(format!(".capture-{}", std::process::id()));
    fs::create_dir_all(&work).map_err(|e| format!("{}: {e}", work.display()))?;
    let new = work.join("new.bhs");
    let mut tool = Command::new(capture_tool);
    tool.arg("--from-qemu")
        .arg("--monitor")
        .arg(vm.monitor_path())
        .args(["--input-gva", &armed.input_gva])
        .args(["--input-len-gva", &armed.input_len_gva])
        .args(["--input-max-len", &options.max_input.to_string()])
        .arg("--seed")
        .arg(&seed)
        .arg("--out")
        .arg(&new);
    for address in &armed.fatal {
        tool.args(["--fatal", address]);
    }
    if target.is_windows() {
        tool.arg("--windows");
    }
    if let Some(report) = &armed.report {
        tool.args(["--report", report]);
    }
    if let Some(coverage) = &armed.coverage {
        tool.args(["--coverage", coverage]);
    }
    let (base, file) = &armed.module;
    tool.arg("--module").arg(format!("{base}={}", file.display()));
    if options.sanitize {
        tool.arg("--pass-exceptions");
        // A report takes long, above all if the fuzzer itself runs in a VM.
        tool.args(["--max-cycles", "2000000000"]);
    }
    if !options.full {
        // Without its page tables, the planted bug would look like a capture gap.
        tool.args(["--working-set-only", "--extra-gva", target.planted_write()]);
        if let Some(extra) = &armed.extra {
            tool.args(["--extra-gva", &format!("{extra}:8")]);
        }
    }
    let captured = capture_target(&vm, target, &mut tool, &new)
        .and_then(|()| fs::rename(&new, &out).map_err(|e| format!("{}: {e}", out.display())));
    let _ = fs::remove_dir_all(&work);
    captured.map(|()| out)
}

/// Run `tool` until `new` holds a snapshot of the target.
fn capture_target(
    vm: &GuestVm,
    target: Target,
    tool: &mut Command,
    new: &Path,
) -> Result<(), String> {
    // A pause can catch an interrupt handler or another process. A kernel target
    // cannot be interrupted, so a failure there is real.
    let attempts = if target.is_user() { USER_ATTEMPTS } else { 1 };
    for attempt in 1..=attempts {
        let status = tool
            .status()
            .map_err(|e| format!("cannot run capture-snapshot: {e}"))?;
        if status.success() && (!target.is_user() || captured_ring(new)? == 3) {
            return Ok(());
        }
        if attempt < attempts {
            if status.success() {
                println!("The pause caught the OS instead of the target. Trying again...");
            } else {
                println!("capture-snapshot failed. The pause may have caught the OS. Trying again...");
            }
            vm.resume()?;
        }
    }
    Err(format!("no usable snapshot after {attempts} attempt(s)"))
}

/// Build `capture-snapshot` and return its path.
fn build_capture_tool(root: &Path) -> Result<PathBuf, String> {
    let status = Command::new("cargo")
        .current_dir(root)
        .args(["build", "--quiet", "--bin", "capture-snapshot", "--target-dir", "target"])
        .status()
        .map_err(|e| format!("cannot run cargo: {e}"))?;
    if !status.success() {
        return Err(format!("building capture-snapshot failed ({status})"));
    }
    Ok(root.join("target/debug/capture-snapshot"))
}

/// Delete what interrupted captures left in `dir`. Captures that still run keep their files.
fn remove_leftovers(dir: &Path) {
    // `/proc` lists open files by their real path.
    let Ok(dir) = dir.canonicalize() else { return };
    remove_dead_dirs(&dir, ".capture-");
    for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
        let path = entry.path();
        if path.to_string_lossy().ends_with(".bhs.partial") && !is_open(&path) {
            let _ = fs::remove_file(&path);
        }
    }
}

/// Return whether one of this user's processes has the file open.
fn is_open(path: &Path) -> bool {
    let processes = fs::read_dir("/proc").into_iter().flatten().flatten();
    processes
        .filter_map(|process| fs::read_dir(process.path().join("fd")).ok())
        .flat_map(|files| files.flatten())
        .any(|file| fs::read_link(file.path()).is_ok_and(|target| target == path))
}

/// Return the privilege level of the code a snapshot resumes.
fn captured_ring(path: &Path) -> Result<u8, String> {
    let file = Mapped::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let view = StaticSnapshotView::parse(&file).map_err(|e| format!("bad snapshot: {e:?}"))?;
    Ok(view.header().cpl)
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    let options = match parse_args(&args) {
        Ok(options) => options,
        Err(e) => {
            eprintln!("{e}\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    match capture(&root, &options) {
        Ok(out) => {
            println!("Fuzz it with:");
            println!("  cargo run --bin qemu-fuzz -- --check --snapshot {}", out.display());
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("FAIL: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_dead_captures_lose_their_files() {
        let pid = std::process::id();
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("target/leftover_test_{pid}"));
        // No process can have this ID, because Linux process IDs stay below 2^22.
        let dead = dir.join(".capture-4294967295");
        let live = dir.join(format!(".capture-{pid}"));
        fs::create_dir_all(&dead).unwrap();
        fs::create_dir_all(&live).unwrap();
        let [stale, open, finished] =
            ["a.bhs.partial", "b.bhs.partial", "c.bhs"].map(|name| dir.join(name));
        for file in [&stale, &open, &finished] {
            fs::write(file, b"x").unwrap();
        }
        let writer = fs::File::open(&open).unwrap();
        remove_leftovers(&dir);
        let left = [&dead, &live, &stale, &open, &finished].map(|path| path.exists());
        drop(writer);
        fs::remove_dir_all(&dir).unwrap();
        assert_eq!(left, [false, true, false, true, true]);
    }
}
