//! Replay one input in an interactive guest, without `blog_hv`, and attach a debugger.
//!
//! The tool boots the target's guest disk with a window and QEMU's GDB server, feeds the
//! input to the same parse function that the fuzzer runs, and reports how the guest
//! crashed. The guest stays open afterwards. Its disk changes disappear on exit.

use std::{
    env, fs, io,
    path::{Path, PathBuf},
    process::ExitCode,
    time::Duration,
};

use hypervisor::svm::fatal::vector_of_status;

use blog_hv::{
    crash::{exception_name, field},
    guest_vm::{
        DebugConfig, GuestConfig, GuestVm, INPUT_FILE, Target, UNSIGNED_CHECK, WINDOWS_DRIVER,
        WINDOWS_FUZZ_TARGET,
    },
};

const USAGE: &str = "\
Usage: qemu-debug --target <linux-user|linux-kernel|windows-user|windows-kernel> --input <file>
                  [--sanitize | --sanitize-unsigned] [--with <file or option>]... [--gdb-port <n>] [--headless] [--check] [--smp <n>] [--mem <size>]
                  [--disk <qcow2>]

  --input      Input to replay, such as a .bin file below target/crashes/.
  --sanitize   Build the target as `qemu-capture --sanitize` does.
  --sanitize-unsigned, --with
               As for `qemu-capture`.
  --gdb-port   Port of QEMU's GDB server on 127.0.0.1 (default 1234).
  --headless   Open no window.
  --check      Exit after the replay. The exit code tells whether the crash matches the
               .txt file next to the input. Implies --headless and skips the pause.
  --smp        Guest CPUs (default 2).
  --mem        Guest RAM (default 3G, or 6G for Windows).";

/// Largest input that the harnesses accept.
const MAX_INPUT: u64 = 4096;
/// Where the kernel module goes, so that GDB on the host can read its symbols.
const SYMBOLS_DIR: &str = "target/debug-symbols";

struct Options {
    target: Target,
    input: PathBuf,
    sanitize: bool,
    with: Vec<String>,
    gdb_port: u16,
    headless: bool,
    check: bool,
    smp: u32,
    mem: String,
    disk: Option<PathBuf>,
}

fn parse_args(args: &[String]) -> Result<Options, String> {
    let (mut target, mut input, mut mem, mut disk) = (None, None, None, None);
    let (mut gdb_port, mut headless, mut check, mut smp) = (1234, false, false, 2);
    let (mut sanitize, mut with) = (false, Vec::new());
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        let mut value = || args.next().ok_or(format!("{arg} needs a value"));
        match arg.as_str() {
            "--target" => target = Some(Target::parse(value()?)?),
            "--input" => input = Some(PathBuf::from(value()?)),
            "--gdb-port" => gdb_port = value()?.parse().map_err(|_| "bad port number")?,
            "--headless" => headless = true,
            "--sanitize" => sanitize = true,
            "--sanitize-unsigned" => {
                sanitize = true;
                with.push(UNSIGNED_CHECK.into());
            }
            "--with" => with.push(value()?.clone()),
            "--check" => check = true,
            "--smp" => smp = value()?.parse().map_err(|_| "bad CPU number")?,
            "--mem" => mem = Some(value()?.clone()),
            "--disk" => disk = Some(value()?.into()),
            _ => return Err(format!("unknown argument {arg}")),
        }
    }
    let target = target.ok_or("pass --target")?;
    let default_mem = if target.is_windows() { "6G" } else { "3G" };
    Ok(Options {
        target,
        input: input.ok_or("pass --input")?,
        sanitize,
        with,
        gdb_port,
        headless: headless || check,
        check,
        smp,
        mem: mem.unwrap_or_else(|| default_mem.into()),
        disk,
    })
}

/// What the guest OS reported about a crash.
#[derive(Debug, Clone, PartialEq, Eq)]
struct GuestCrash {
    /// `None` if the program or OS gave up without an exception.
    vector: Option<u8>,
    /// Faulting address of a page fault, if the OS named it.
    address: Option<u64>,
    /// The line that the OS or harness printed.
    report: String,
}

fn hex(text: &str) -> Option<u64> {
    u64::from_str_radix(text.trim_start_matches("0x"), 16).ok()
}

/// Find the first crash report of any target's guest in its output.
fn find_crash(output: &str) -> Option<GuestCrash> {
    output.lines().find_map(|line| {
        let report = || line.trim().to_string();
        let found = |vector, address| {
            Some(GuestCrash { vector: Some(vector), address, report: report() })
        };
        let gave_up = || Some(GuestCrash { vector: None, address: None, report: report() });
        let after = |text: &str| line.split_once(text).map(|(_, rest)| rest);
        // Linux, kernel. A general protection fault names an address in a later line only.
        if let Some(rest) = after("BUG: unable to handle page fault for address: ") {
            return found(14, hex(rest.trim()));
        }
        if after("BUG: kernel NULL pointer dereference, address: ").is_some() {
            return found(14, after("address: ").and_then(|rest| hex(rest.trim())));
        }
        if line.contains("Oops: ") {
            for (text, vector) in [
                ("divide error", 0),
                ("int3", 3),
                ("overflow", 4),
                ("invalid opcode", 6),
                ("double fault", 8),
                ("stack segment", 12),
                ("general protection fault", 13),
            ] {
                if line.contains(text) {
                    return found(vector, None);
                }
            }
        }
        // Sanitizers. In the kernel, a panic follows.
        let findings = ["BUG: KASAN: ", "UBSAN: ", "ERROR: AddressSanitizer: ", ": runtime error: "];
        if line.contains("Kernel panic - not syncing") || findings.iter().any(|f| line.contains(f)) {
            return gave_up();
        }
        // Linux, user mode.
        if line.contains("REPLAY_CRASH signal=") {
            let Some(vector) = field(line, "vec").and_then(|v| v.parse().ok()) else {
                return gave_up();
            };
            return found(vector, field(line, "CR2").and_then(hex).filter(|_| vector == 14));
        }
        // Windows, user mode.
        if line.contains("REPLAY_CRASH ") {
            let Some(vector) = vector_of_status(hex(field(line, "code")?)? as u32) else {
                return gave_up();
            };
            return found(vector, field(line, "address").and_then(hex).filter(|_| vector == 14));
        }
        if let Some(code) = after("REPLAY_EXIT ") {
            // `__fastfail` ends a program before it can report anything.
            const ENDED_BY_ERROR: i64 = 0xC000_0000;
            let code = code.trim().parse::<i64>().ok()? as u32;
            return if code as i64 >= ENDED_BY_ERROR { gave_up() } else { None };
        }
        // Windows, kernel.
        if line.contains("REPLAY_BUGCHECK ") {
            let value = |name| field(line, name).and_then(hex);
            return match value("code")? {
                0x0A | 0x50 | 0xD1 => found(14, value("p1")),
                0x7F => found(value("p1")? as u8, None),
                _ => match vector_of_status(value("p1")? as u32) {
                    Some(vector) => found(vector, value("CR2").filter(|_| vector == 14)),
                    None => gave_up(),
                },
            };
        }
        None
    })
}

/// Compare the crash with the fuzzer's description in `saved`.
/// Returns whether it matches, and a sentence about it.
fn compare(crash: &GuestCrash, saved: &str, planted: &str) -> (bool, String) {
    let value = |name: &str| {
        let line = saved.lines().find_map(|line| line.strip_prefix(name))?;
        line.split_whitespace().next()
    };
    let Some(vector) = value("vector:") else {
        return (false, "MISMATCH: the fuzzer's description names no vector".into());
    };
    let vector = vector.parse::<u8>().ok();
    let cr2 = value("CR2:").and_then(hex);
    if vector != crash.vector {
        let text = vector.map_or("no exception".into(), |v| format!("vector {v}"));
        return (false, format!("MISMATCH: the fuzzer recorded {text}"));
    }
    if vector.is_none() {
        return (true, "MATCH: the fuzzer recorded a failure without an exception too".into());
    }
    if crash.vector != Some(14) || crash.address == cr2 {
        return (true, "MATCH: the fuzzer recorded the same vector and address".into());
    }
    // Other addresses may change with every boot.
    let fixed = cr2 == hex(planted);
    let note = if fixed { "MISMATCH" } else { "MATCH" };
    (!fixed, format!("{note}: the vector is the same, but the fuzzer recorded address {:#x}", cr2.unwrap_or(0)))
}

/// Let the user attach a debugger before the kernel sees the input.
fn pause(options: &Options, addresses: &str, gdb_symbols: &str) -> Result<(), String> {
    let parser = field(addresses, "PARSE_RIP").or(field(addresses, "KPARSE_RIP")).unwrap_or("?");
    println!(
        "\n{}\n\nAttach GDB from another terminal:\n  gdb -ex 'target remote 127.0.0.1:{}'{gdb_symbols} \\\n      -ex 'hbreak *{parser}' -ex continue\n",
        addresses.trim(),
        options.gdb_port
    );
    if options.check {
        return Ok(());
    }
    println!("Press Enter here to send the input.");
    let mut line = String::new();
    io::stdin().read_line(&mut line).map_err(|e| format!("stdin: {e}"))?;
    Ok(())
}

/// Return the line of `output` that starts with `label`, without what came before it.
fn line_with<'a>(output: &'a str, label: &str) -> Result<&'a str, String> {
    output
        .lines()
        .filter_map(|line| line.find(label).map(|at| &line[at..]))
        .next_back()
        .ok_or_else(|| format!("the harness printed no {label}:\n{output}"))
}

/// Feed the input to the target and return what the guest printed.
fn replay(vm: &mut GuestVm, root: &Path, options: &Options, input: &Path) -> Result<String, String> {
    // A breakpoint may hold the guest for any length of time.
    let limit = Duration::from_secs(if options.check { 120 } else { 7 * 24 * 3600 });
    let dir = input.parent().expect("the input is in the guest's directory");
    if !options.target.is_windows() {
        vm.copy_files(dir, &[INPUT_FILE], "input")?;
    }
    match options.target {
        Target::LinuxUser => {
            vm.build_linux_target(root)?;
            vm.run("~/ufuzz/target --replay ~/input/input.bin; true", limit.as_secs())
        }
        Target::LinuxKernel => {
            let text = vm.install_linux_module(root)?;
            vm.fetch_files("~/kfuzz", &["bloghv_kfuzz_demo.ko"], &root.join(SYMBOLS_DIR))?;
            let addresses = vm.run("sudo cat /proc/bloghv_kfuzz_replay", 30)?;
            let module = root.join(SYMBOLS_DIR).join("bloghv_kfuzz_demo.ko");
            let symbols = format!(" \\\n      -ex 'add-symbol-file {} {text}'", module.display());
            pause(options, line_with(&addresses, "REPLAY_READY")?, &symbols)?;
            vm.run("sudo dmesg -C; sudo dmesg -n 7", 30)?;
            let mark = vm.mark();
            // One write has to carry the whole input.
            vm.send("sudo tee /proc/bloghv_kfuzz_replay < ~/input/input.bin > /dev/null; echo REPLAY_'END'")?;
            vm.wait_for_any(mark, &["REPLAY_END", "Kernel panic - not syncing"], limit)?;
            vm.drain(Duration::from_secs(2))?;
            if !vm.output_since(mark).contains("Kernel panic") {
                // The console may have dropped lines.
                vm.run("sudo dmesg -n 1; sudo dmesg", 30)?;
            }
            Ok(vm.output_since(mark))
        }
        Target::WindowsUser | Target::WindowsKernel => {
            let program = match options.target {
                Target::WindowsUser => &WINDOWS_FUZZ_TARGET,
                _ => &WINDOWS_DRIVER,
            };
            if options.target == Target::WindowsKernel {
                let mark = vm.mark();
                let pool = if options.sanitize { "--special-pool " } else { "" };
                vm.start_program(program, &format!("{pool}--info"))?;
                vm.wait_for(mark, "KPARSE_RIP=", Duration::from_secs(120))?;
                vm.drain(Duration::from_secs(2))?;
                let output = vm.output_since(mark);
                pause(options, line_with(&output, "WINTARGET_READY")?, "")?;
            }
            let mark = vm.mark();
            let heap = match options.target {
                Target::WindowsUser if options.sanitize => "--page-heap ",
                _ => "",
            };
            vm.start_program(program, &format!(r"{heap}--replay %d:\{INPUT_FILE}"))?;
            let ends = ["REPLAY_DONE", "REPLAY_CRASH ", "REPLAY_ERROR", "REPLAY_EXIT ", " CR2=0x"];
            vm.wait_for_any(mark, &ends, limit)?;
            vm.drain(Duration::from_secs(2))?;
            Ok(vm.output_since(mark))
        }
    }
}

fn run(root: &Path, options: &Options) -> Result<bool, String> {
    let disk = match &options.disk {
        Some(disk) => disk.clone(),
        None => root.join(options.target.default_disk()),
    };
    println!(
        "Booting the guest without blog_hv ({} CPUs, {} RAM, GDB server on 127.0.0.1:{})...",
        options.smp, options.mem, options.gdb_port
    );
    let mut vm = GuestVm::boot(
        root,
        &GuestConfig {
            target: options.target,
            disk: &disk,
            mem: &options.mem,
            smp: options.smp,
            under_hypervisor: false,
            sanitize: options.sanitize,
            with: &options.with,
            program: match options.target {
                Target::WindowsUser => Some(&WINDOWS_FUZZ_TARGET),
                Target::WindowsKernel => Some(&WINDOWS_DRIVER),
                Target::LinuxUser | Target::LinuxKernel => None,
            },
            debug: Some(DebugConfig {
                gdb_port: options.gdb_port,
                display: !options.headless,
                input: &options.input,
            }),
        },
    )?;
    let input = vm.dir().join(INPUT_FILE);
    fs::copy(&options.input, &input).map_err(|e| format!("{}: {e}", input.display()))?;

    let output = replay(&mut vm, root, options, &input)?;
    if !output.contains("REPLAY_START ") {
        return Err(format!("the harness did not start the parser:\n{output}"));
    }
    println!("Guest output: {}", vm.save_log());
    let crash = find_crash(&output);
    let matches = match &crash {
        Some(crash) => {
            match crash.vector {
                Some(vector) => println!("CRASH: vec=#{vector} ({})", exception_name(vector)),
                None => println!("CRASH: vec=none (the guest gave up without an exception)"),
            }
            println!("  {}", crash.report);
            match fs::read_to_string(options.input.with_extension("txt")) {
                Ok(saved) => {
                    let (matches, text) = compare(crash, &saved, options.target.planted_write());
                    println!("{text}");
                    matches
                }
                // Nothing to compare with.
                Err(_) => true,
            }
        }
        None if output.contains("REPLAY_DONE") => {
            println!("NO CRASH: the parser returned");
            false
        }
        None => {
            println!("The guest reported no crash that this tool recognises:\n{output}");
            false
        }
    };
    if !options.check {
        println!("\nThe guest stays open. Close its window or press Ctrl+C to stop it.");
        if !options.target.is_windows() {
            println!("Type here to use its shell.");
        }
        vm.hand_over()?;
    }
    Ok(matches)
}

/// Check that the harness would accept the input, before a guest boots.
fn check_input(path: &Path) -> Result<(), String> {
    let len = fs::metadata(path).map_err(|e| format!("{}: {e}", path.display()))?.len();
    if len == 0 || len > MAX_INPUT {
        return Err(format!("{} holds {len} bytes, not 1 to {MAX_INPUT}", path.display()));
    }
    Ok(())
}

fn main() -> ExitCode {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let args: Vec<String> = env::args().skip(1).collect();
    if args.iter().any(|arg| arg == "--help" || arg == "-h") {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    let options = match parse_args(&args).and_then(|o| check_input(&o.input).map(|()| o)) {
        Ok(options) => options,
        Err(e) => {
            eprintln!("{e}\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    match run(&root, &options) {
        Ok(true) => ExitCode::SUCCESS,
        // Without --check, the result is for a person to read.
        Ok(false) if !options.check => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(3),
        Err(e) => {
            eprintln!("FAIL: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn crash_of(line: &str) -> Option<(u8, Option<u64>)> {
        let crash = find_crash(&format!("noise\n{line}\nmore noise"))?;
        Some((crash.vector?, crash.address))
    }

    #[test]
    fn reads_every_guest_s_crash_report() {
        for (line, expected) in [
            (
                "REPLAY_CRASH signal=11 vec=14 RIP=0x401a0e CR2=0xdeadc0de ERR=0x6",
                Some((14, Some(0xDEAD_C0DE))),
            ),
            ("REPLAY_CRASH signal=8 vec=0 RIP=0x401a2b CR2=0x0 ERR=0x0", Some((0, None))),
            (
                "[   40.1] BUG: unable to handle page fault for address: ffff8000deadc0de",
                Some((14, Some(0xFFFF_8000_DEAD_C0DE))),
            ),
            ("[   40.1] Oops: invalid opcode: 0000 [#1] SMP NOPTI", Some((6, None))),
            (
                "REPLAY_CRASH code=0xc0000005 RIP=0x140001600 address=0xdeadc0de",
                Some((14, Some(0xDEAD_C0DE))),
            ),
            ("REPLAY_CRASH code=0xc0000094 RIP=0x140001600 address=0x0", Some((0, None))),
            (
                "REPLAY_BUGCHECK code=0x3b p1=0xc0000005 p2=0xfffff807 p3=0x1 p4=0x0 CR2=0xdeadc0de",
                Some((14, Some(0xDEAD_C0DE))),
            ),
            ("REPLAY_BUGCHECK code=0xd1 p1=0x10 p2=0xff p3=0x1 p4=0x0 CR2=0x10", Some((14, Some(0x10)))),
            ("REPLAY_BUGCHECK code=0x1e p1=0x80000003 p2=0x1 p3=0x0 p4=0x0 CR2=0x0", Some((3, None))),
            ("REPLAY_DONE: the parser returned", None),
        ] {
            assert_eq!(crash_of(line), expected, "{line}");
        }
        for line in [
            "REPLAY_CRASH signal=6",
            "==12==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x1 at pc 0x2",
            "a.c:15:41: runtime error: signed integer overflow: 127 * 2139062143 cannot be",
            "[   40.1] BUG: KASAN: slab-out-of-bounds in bloghv_kparse_packet+0x1/0x2",
            "[   40.1] Kernel panic - not syncing: bloghv test failure A",
            "REPLAY_CRASH code=0xe0424c47 RIP=0x7ffa0 address=0x0",
            "REPLAY_EXIT -1073740791 ",
            "REPLAY_BUGCHECK code=0xb10c0001 p1=0x1 p2=0x2 p3=0x3 p4=0x4 CR2=0x0",
        ] {
            assert_eq!(find_crash(line).map(|c| c.vector), Some(None), "{line}");
        }
        assert_eq!(find_crash("REPLAY_EXIT 0"), None);
    }

    #[test]
    fn compares_with_the_fuzzer_s_record() {
        let saved = "snapshot:   x\nvector:     14 (page fault)\nCR2:        0xdeadc0de\n";
        let crash = |vector, address| GuestCrash {
            vector: Some(vector),
            address,
            report: String::new(),
        };
        let gave_up = GuestCrash { vector: None, address: None, report: String::new() };
        assert!(!compare(&gave_up, saved, "0x1").0);
        assert!(compare(&gave_up, "vector:     none\n", "0x1").0);
        let matches = |crash: &GuestCrash, planted| compare(crash, saved, planted).0;
        assert!(matches(&crash(14, Some(0xDEAD_C0DE)), "0xdeadc0de"));
        assert!(!matches(&crash(14, Some(0x1234)), "0xdeadc0de"));
        // An address that the harness did not plant may change with each boot.
        assert!(matches(&crash(14, Some(0x1234)), "0x5555"));
        assert!(!matches(&crash(0, None), "0xdeadc0de"));
        assert!(!compare(&crash(14, None), "", "0x1").0);
    }
}
