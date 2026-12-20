//! Launch the Architecture B dedicated bare-metal static-snapshot fuzzing OS
//! in QEMU (simulating a multi-core bare-metal AMD fuzzing rig with NO guest OS
//! disk, NO PCIe NIC/USB/NVMe devices, and lock-free per-core NPT fuzzing).
//!
//! With `--check`, the fuzzer stops after a fixed time, and the exit code tells
//! whether the run was sound.
//!
//! The tool saves each distinct crash below `target/crashes/`. `--replay <input>` runs
//! such an input again without mutation.

use std::{
    env, fs,
    io::{BufRead, BufReader},
    net::{Ipv4Addr, SocketAddrV4},
    path::{Path, PathBuf},
    process::{Child, Command, ExitCode, Stdio},
    sync::mpsc::{self, Receiver, RecvTimeoutError},
    thread,
    time::{Duration, Instant},
};

use blog_hv::{
    collect::add_addresses,
    RunDir, check_host_memory,
    crash::{Crash, CrashSaver, Saved, field, report_source, report_text, source_lines},
    guest_vm::Target,
    inputs::{MAX_SEEDS, read_dictionary, read_seeds},
    mapped::Mapped,
    qemu_command,
    symbols::Symbols,
    system_ovmf_paths,
};
use hypervisor::svm::{
    fuzzer::MAX_MUTATION_LEN,
    records::{RECORDS_MAGIC, RecordKind, write_record},
    static_snapshot::{SNAP_FLAG_FULL_RAM, StaticSnapshotHeader, StaticSnapshotView},
};

/// MiB of RAM the fuzzing OS needs: the stored snapshot, nested page tables for
/// each worker, and 1 GiB for firmware, the kernel, and scratch pages.
fn required_mem_mib(snapshot: &StaticSnapshotView, file_len: u64, workers: u64) -> u64 {
    let guest_ram = snapshot.total_stored_ram_bytes() + snapshot.total_zero_ram_bytes();
    let page_tables = guest_ram / 512 * workers;
    ((file_len + page_tables).div_ceil(1 << 20) + 1024).max(2048)
}

/// What a sound run of a snapshot looks like.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Expect {
    /// A captured guest: every core finds a crash, and no run hits a gap. A bundled
    /// target must also crash at its planted address.
    Target(Option<&'static str>),
    /// The same with a small snapshot. Its target may call an OS that the snapshot lacks,
    /// so a few runs may end at a missing page.
    SmallTarget(Option<&'static str>),
    /// The demo parser: the same, but one of its inputs uses port I/O.
    Demo,
    /// The self-test: no crash, and its inputs trigger every kind of gap.
    SelfTest,
}

/// Address that the demo parser's planted bug writes to.
const DEMO_PLANTED_WRITE: &str = "0xdeadbeef";
/// What the kernel prints about the demo snapshot, which comes from no real CPU.
const DEMO_WARNING: &str = "WARNING: snapshot lacks system-call MSRs";
/// Counters of runs that end early and say nothing about the target.
const WASTED: [&str; 3] = ["timeouts", "idle", "exit_limit"];
/// Largest share of wasted runs, in percent, that a sound run may have.
const MAX_WASTED_PERCENT: u64 = 5;

fn is_stats(line: &str) -> bool {
    line.contains("[FUZZ-STATS]")
}

/// Return every reason why the fuzzer's output does not match `expect`.
fn find_problems(log: &[String], expect: Expect, workers: u32) -> Vec<String> {
    let mut problems = Vec::new();
    let mut require = |ok: bool, problem: String| {
        if !ok {
            problems.push(problem);
        }
    };
    let bad = log.iter().find(|line| {
        let expected = expect == Expect::Demo && line.contains(DEMO_WARNING);
        // The guest's own report may contain these words.
        !expected
            && report_text(line).is_none()
            && ["panicked", "FATAL", "CORRUPTED", "WARNING"].iter().any(|bad| line.contains(bad))
    });
    require(bad.is_none(), bad.cloned().unwrap_or_default());

    let Some(stats) = log.iter().rev().find(|line| is_stats(line)) else {
        require(false, "the fuzzer printed no statistics".into());
        return problems;
    };
    let value = |name: &str| field(stats, name)?.parse::<u64>().ok();
    let all_workers = format!("{workers}/{workers}");

    require(
        field(stats, "workers") == Some(&all_workers),
        format!("fewer than {workers} cores are fuzzing"),
    );
    require(value("completed") > Some(0), "no run completed".into());
    for name in ["reset_fail", "inject_fail"] {
        require(value(name) == Some(0), format!("{name} is not 0"));
    }
    let small = matches!(expect, Expect::SmallTarget(_));
    for name in ["io_bail", "mmio_bail", "dirty_limit", "unsupported"] {
        if expect == Expect::SelfTest {
            require(value(name) > Some(0), format!("no run triggered {name}"));
        } else if !(expect == Expect::Demo && name == "io_bail" || small && name == "mmio_bail") {
            require(value(name) == Some(0), format!("{name} is not 0"));
        }
    }
    let planted = match expect {
        Expect::Target(planted) | Expect::SmallTarget(planted) => planted,
        Expect::Demo => Some(DEMO_PLANTED_WRITE),
        Expect::SelfTest => None,
    };
    if expect == Expect::SelfTest {
        require(value("timeouts") > Some(0), "no run triggered timeouts".into());
        require(value("crashes") == Some(0), "a reset leaked state (crashes is not 0)".into());
    } else {
        let cores = field(stats, "crash_cores").unwrap_or("?");
        require(cores == all_workers, format!("only {cores} cores found a crash"));
        let wasted: Option<u64> = WASTED.into_iter().map(value).sum();
        require(
            matches!((wasted, value("execs")), (Some(wasted), Some(execs))
                if wasted * 100 <= execs * MAX_WASTED_PERCENT),
            format!("{} must stay within {MAX_WASTED_PERCENT}% of all runs", WASTED.join(" + ")),
        );
        require(
            !small || matches!((value("mmio_bail"), value("execs")), (Some(missed), Some(execs))
                if missed * 100 <= execs * MAX_WASTED_PERCENT),
            format!("mmio_bail must stay within {MAX_WASTED_PERCENT}% of all runs"),
        );
    }
    if let Some(address) = planted {
        let mut crashes = log.iter().filter(|line| line.starts_with("[CRASH] "));
        require(
            crashes.any(|line| field(line, "CR2") == Some(address)),
            format!("no crash at the planted address {address}"),
        );
    }
    require(
        log.iter().any(|l| l.contains("golden RAM intact")),
        "the fuzzer did not confirm that golden RAM is intact".into(),
    );
    require(
        log.iter()
            .filter_map(|l| l.split_once("writable pages after reset="))
            .all(|(_, pages)| pages.trim() == "0"),
        "a reset left pages writable".into(),
    );
    problems
}

/// Return the latest counters of runs that ended early, for the verdict.
fn wasted_runs(log: &[String]) -> String {
    let stats = log.iter().rev().find(|line| is_stats(line));
    let show = |name| {
        let value = stats.and_then(|line| field(line, name)).unwrap_or("?");
        format!("{name}={value}")
    };
    format!("{} of {}", WASTED.map(show).join(" "), show("execs"))
}

/// Longest wait for the first statistics.
const BOOT_LIMIT: Duration = Duration::from_secs(300);
/// Longest wait for further statistics. After its fifth report, the kernel prints only
/// every twentieth, and a slow target makes each report take several billion cycles.
const STATS_LIMIT: Duration = Duration::from_secs(120);

/// Collect the fuzzer's output up to the first statistics that come `time` or more
/// after the earliest ones. The verdict thus judges a fuzzer that still runs.
/// Also return why the output ended sooner, if it did.
fn collect_log(
    lines: &Receiver<String>,
    time: Duration,
    stats_limit: Duration,
    mut on_line: impl FnMut(&str),
) -> (Vec<String>, Option<String>) {
    let mut log = Vec::new();
    let mut deadline = Instant::now() + BOOT_LIMIT;
    let mut first_stats = None;
    loop {
        match lines.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            Ok(line) => {
                on_line(&line);
                let mut done = false;
                if is_stats(&line) {
                    deadline = Instant::now() + stats_limit;
                    done = first_stats.get_or_insert_with(Instant::now).elapsed() >= time;
                }
                log.push(line);
                if done {
                    return (log, None);
                }
            }
            Err(RecvTimeoutError::Timeout) => {
                return (log, Some("the fuzzer fell silent".into()));
            }
            Err(RecvTimeoutError::Disconnected) => {
                return (log, Some("QEMU exited early".into()));
            }
        }
    }
}

/// Start QEMU and return its output line by line.
fn start(mut qemu: Command) -> Result<(Child, Receiver<String>), String> {
    let mut child = qemu
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|e| format!("Failed to start qemu-system-x86_64: {e}"))?;
    let output = child.stdout.take().expect("stdout is piped");
    let (sender, lines) = mpsc::channel();
    thread::spawn(move || {
        for line in BufReader::new(output).split(b'\n').map_while(Result::ok) {
            let line = String::from_utf8_lossy(&line).trim_end().to_string();
            if sender.send(line).is_err() {
                break;
            }
        }
    });
    Ok((child, lines))
}

/// Print a line of the fuzzer's output, and save the crash it completes.
fn show_and_save(saver: &mut CrashSaver, line: &str) {
    let saved = saver.line(line);
    if !matches!(saved, Ok(Some(Saved::Corpus))) {
        println!("{line}");
    }
    match saved {
        Ok(Some(Saved::Crash(saved))) => {
            for source in saved.source {
                println!("[SOURCE] {source}");
            }
            println!("Saved this crash to {}", saved.file.display());
        }
        Ok(Some(Saved::Waste(file))) => println!("Saved this input to {}", file.display()),
        Ok(Some(Saved::Corpus) | None) => {}
        Err(e) => eprintln!("{e}"),
    }
}

/// Say where the results of a session are.
fn print_saved(saver: &CrashSaver) {
    if saver.saved() > 0 {
        println!("Saved {} crash(es) in {}", saver.saved(), saver.dir().display());
    }
    if saver.corpus() > 0 {
        let dir = saver.corpus_dir().display();
        println!("Saved {} input(s) that reached new code. Continue from them with --seeds {dir}", saver.corpus());
    }
}

/// Run QEMU until it exits.
fn run_until_exit(qemu: Command, saver: &mut CrashSaver) -> Result<ExitCode, String> {
    let (mut child, lines) = start(qemu)?;
    for line in lines {
        show_and_save(saver, &line);
    }
    print_saved(saver);
    let status = child.wait().map_err(|e| format!("QEMU: {e}"))?;
    Ok(ExitCode::from(status.code().unwrap_or(1) as u8))
}

/// Run QEMU until `time` passes after the first statistics, then judge the output.
fn run_check(
    mut qemu: Command,
    expect: Expect,
    workers: u32,
    time: Duration,
    saver: &mut CrashSaver,
) -> Result<ExitCode, String> {
    qemu.stdin(Stdio::null());
    let (mut child, lines) = start(qemu)?;
    let (log, stopped) =
        collect_log(&lines, time, STATS_LIMIT, |line| show_and_save(saver, line));
    let _ = child.kill();
    let _ = child.wait();

    let problems: Vec<String> = stopped
        .into_iter()
        .chain(find_problems(&log, expect, workers))
        .collect();
    let wasted = wasted_runs(&log);
    print_saved(saver);
    if problems.is_empty() {
        println!("PASS ({wasted})");
        Ok(ExitCode::SUCCESS)
    } else {
        eprintln!("FAIL: {} ({wasted})", problems.join("; "));
        Ok(ExitCode::FAILURE)
    }
}

/// Exit codes of `--replay`, besides 1 for a failed tool and 2 for bad arguments.
const EXIT_SAME_CRASH: u8 = 0;
const EXIT_NO_CRASH: u8 = 3;
const EXIT_RESULTS_DIFFER: u8 = 4;

/// Longest wait for the next line of a replay. One run may use its whole cycle budget.
const REPLAY_LIMIT: Duration = Duration::from_secs(120);

/// Return the result of each run, in order, from a replay's output.
fn replay_results(log: &[String]) -> Vec<&str> {
    log.iter()
        .filter_map(|line| line.strip_prefix("[REPLAY] run ")?.split_once(": "))
        .map(|(_, result)| result)
        .collect()
}

/// Compare the runs of a replay. Returns the exit code and the verdict.
fn judge_replay(log: &[String], runs: u32) -> Result<(u8, String), String> {
    let results = replay_results(log);
    if results.len() != runs as usize {
        return Err(format!("only {} of {runs} runs finished", results.len()));
    }
    let first = results[0];
    Ok(if results.iter().any(|result| *result != first) {
        (EXIT_RESULTS_DIFFER, format!("RESULTS DIFFER across {runs} runs"))
    } else if let Some(crash) = first.strip_prefix("crash ") {
        let parsed = Crash::parse(crash);
        let name = parsed.as_ref().map_or("exception", Crash::name);
        (EXIT_SAME_CRASH, format!("SAME CRASH in all {runs} runs: {name}, {crash}"))
    } else {
        (EXIT_NO_CRASH, format!("NO CRASH in {runs} runs: {first}"))
    })
}

/// Run QEMU until the fuzzing OS has replayed the input `runs` times.
fn run_replay(mut qemu: Command, runs: u32, symbols: &Symbols) -> Result<ExitCode, String> {
    qemu.stdin(Stdio::null());
    let (mut child, lines) = start(qemu)?;
    let mut log = Vec::new();
    let mut limit = BOOT_LIMIT;
    let stopped = loop {
        match lines.recv_timeout(limit) {
            Ok(line) => {
                println!("{line}");
                if line.starts_with("[REPLAY] ") {
                    limit = REPLAY_LIMIT;
                }
                // Every message that ends a replay early names its reason.
                let fatal = ["[REPLAY] rejected", "Cannot", "cannot", "panicked", "FATAL"];
                if report_text(&line).is_none() && fatal.iter().any(|text| line.contains(text)) {
                    break Some(line);
                }
                if line == "[REPLAY] finished" {
                    break None;
                }
                log.push(line);
            }
            Err(RecvTimeoutError::Timeout) => break Some("the fuzzing OS fell silent".into()),
            Err(RecvTimeoutError::Disconnected) => break Some("QEMU exited early".into()),
        }
    };
    let _ = child.kill();
    let _ = child.wait();
    if let Some(reason) = stopped {
        return Err(format!("The replay stopped: {reason}"));
    }
    let (code, verdict) = judge_replay(&log, runs)?;
    if let Some(crash) = replay_results(&log).first().and_then(|result| Crash::parse(result)) {
        let callers = log.iter().find_map(|line| line.strip_prefix("[REPLAY] callers "));
        let reports = log.iter().filter_map(|line| report_text(line));
        let named = reports.filter_map(|report| report_source(symbols, report));
        for source in named.chain(source_lines(symbols, &crash, callers.unwrap_or_default())) {
            println!("[SOURCE] {source}");
        }
    }
    println!("{verdict}");
    Ok(ExitCode::from(code))
}

/// Read the input to replay and check that it fits the snapshot.
fn read_replay_input(path: &Path, header: &StaticSnapshotHeader) -> Result<Vec<u8>, String> {
    let input = fs::read(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let limit = (header.input_max_len as usize).min(MAX_MUTATION_LEN);
    if input.is_empty() || input.len() > limit {
        return Err(format!(
            "{} holds {} bytes, but this snapshot takes inputs of 1 to {limit} bytes",
            path.display(),
            input.len()
        ));
    }
    Ok(input)
}

/// Append the user's seeds and dictionary to the run configuration.
fn add_inputs(
    config: &mut Vec<u8>,
    seeds: Option<&Path>,
    dictionary: Option<&Path>,
    header: &StaticSnapshotHeader,
) -> Result<(), String> {
    let mut add = |kind, data: &[u8]| write_record(|b| config.extend_from_slice(b), kind, data);
    if let Some(dir) = seeds {
        let limit = (header.input_max_len as usize).min(MAX_MUTATION_LEN);
        let found = read_seeds(dir, limit)?;
        found.inputs.iter().for_each(|input| add(RecordKind::Seed, input));
        println!("Using {} seed(s) from {}", found.inputs.len(), dir.display());
        if found.unusable > 0 {
            println!("Skipping {} file(s) that are empty or exceed this snapshot's limit of {limit} bytes", found.unusable);
        }
        if found.surplus > 0 {
            println!("Skipping the {} longest file(s), because only {MAX_SEEDS} seeds fit", found.surplus);
        }
    }
    if let Some(path) = dictionary {
        let failed = |e: String| format!("{}: {e}", path.display());
        let text = fs::read_to_string(path).map_err(|e| failed(e.to_string()))?;
        let tokens = read_dictionary(&text).map_err(failed)?;
        if tokens.len() > MAX_TOKENS {
            return Err(failed(format!("more than {MAX_TOKENS} tokens")));
        }
        tokens.iter().for_each(|token| add(RecordKind::Token, token));
    }
    Ok(())
}

/// Dictionary tokens that fit in the fuzzing OS's heap.
const MAX_TOKENS: usize = 2048;

/// This computer, seen from a guest in QEMU's user network.
const QEMU_HOST: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 2);
/// Address that QEMU's user network gives to its guest.
const QEMU_GUEST: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 15);

/// Build one of `capture-snapshot`'s synthetic snapshots at `path`.
fn build_snapshot(root: &Path, mode: &str, path: &Path) -> Result<(), String> {
    let status = Command::new("cargo")
        .current_dir(root)
        .args(["run", "--quiet", "--bin", "capture-snapshot", "--", mode, "--out"])
        .arg(path)
        .status()
        .map_err(|e| format!("cannot run capture-snapshot: {e}"))?;
    if !status.success() {
        return Err(format!("capture-snapshot failed ({status})"));
    }
    Ok(())
}

fn main() -> ExitCode {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let args: Vec<String> = env::args().collect();

    let mut demo = false;
    let mut selftest = false;
    let mut check = false;
    let mut seconds = 45;
    let mut replay: Option<PathBuf> = None;
    let mut runs = 5u32;
    let mut pass_exceptions = false;
    let mut seeds: Option<PathBuf> = None;
    let mut dictionary: Option<PathBuf> = None;
    let mut no_coverage = false;
    let mut report_port: Option<u16> = None;
    let mut netboot: Option<PathBuf> = None;
    let mut snapshot_path: Option<PathBuf> = None;
    let mut smp: Option<u32> = None;
    let mut mem: Option<String> = None;
    let mut headless = false;
    let mut extra_qemu_args: Vec<String> = Vec::new();

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--demo" => {
                demo = true;
                i += 1;
            }
            "--selftest" => {
                selftest = true;
                i += 1;
            }
            "--check" => {
                check = true;
                i += 1;
            }
            "--seconds" if i + 1 < args.len() => {
                seconds = args[i + 1].parse().expect("--seconds requires integer");
                i += 2;
            }
            "--replay" if i + 1 < args.len() => {
                replay = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--runs" if i + 1 < args.len() => {
                runs = args[i + 1].parse().expect("--runs requires integer");
                i += 2;
            }
            "--pass-exceptions" => {
                pass_exceptions = true;
                i += 1;
            }
            "--seeds" if i + 1 < args.len() => {
                seeds = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--dict" if i + 1 < args.len() => {
                dictionary = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--report-port" if i + 1 < args.len() => {
                report_port = Some(args[i + 1].parse().expect("--report-port requires a port number"));
                i += 2;
            }
            "--netboot" if i + 1 < args.len() => {
                netboot = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--no-coverage" => {
                no_coverage = true;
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
                mem = Some(args[i + 1].clone());
                i += 2;
            }
            "--headless" => {
                headless = true;
                i += 1;
            }
            "--help" | "-h" => {
                println!(
                    "Usage: {} [--demo | --selftest] [--snapshot <path.bhs>] [--check [--seconds <n>] | --replay <input> [--runs <n>]] [--pass-exceptions] [--seeds <dir>] [--dict <file>] [--no-coverage] [--report-port <port> | --netboot <dir>] [--smp <n>] [--mem <size>] [--headless] [-- <extra qemu args>]",
                    args[0]
                );
                println!("  --seeds   directory with inputs to start from, instead of the snapshot's seed.");
                println!("  --dict    tokens of the input format, in AFL's dictionary format.");
                println!("  --no-coverage  mutate only the seeds, and ignore what the inputs reach.");
                println!("  --report-port  also send crashes and statistics to `fuzz-collect` on this computer, at 127.0.0.1 and this port.");
                println!("  --netboot  boot over an emulated network from this directory, which");
                println!("            `mk-fuzz-disk --netboot {QEMU_HOST}:<port>` wrote and `fuzz-collect --bind 127.0.0.1:<port> --serve` serves.");
                println!("            --snapshot must name the same snapshot.");
                println!("  --pass-exceptions  let the guest OS handle CPU exceptions, and report only those");
                println!("            it cannot handle. Needs a snapshot from `qemu-capture --full`.");
                println!("  --replay  run one input exactly. Exit code 0: the same crash every time,");
                println!("            3: no crash, 4: the runs differ, 1: the tool failed, 2: bad arguments.");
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

    // `--demo` and `--selftest` also name the rules for a given file.
    let expect = match &snapshot_path {
        _ if selftest => Expect::SelfTest,
        _ if demo || args.len() == 1 => Expect::Demo,
        Some(path) => Expect::Target(Target::of_snapshot(path).map(Target::planted_write)),
        None => {
            eprintln!("Pass --demo, --selftest, or --snapshot <path.bhs>");
            return ExitCode::from(2);
        }
    };
    if replay.is_some() && (seeds.is_some() || dictionary.is_some()) {
        eprintln!("--replay runs one input, so it takes neither --seeds nor --dict");
        return ExitCode::from(2);
    }
    if netboot.is_some()
        && (pass_exceptions || no_coverage || seeds.is_some() || dictionary.is_some() || replay.is_some() || report_port.is_some())
    {
        eprintln!("--netboot takes no options for the run. Pass them to mk-fuzz-disk with --config.");
        return ExitCode::from(2);
    }
    if replay.is_some() && (check || runs == 0) {
        eprintln!("--replay excludes --check and needs at least one run");
        return ExitCode::from(2);
    }
    let run = match RunDir::create(&root) {
        Ok(run) => run,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::FAILURE;
        }
    };
    let user_snapshot = snapshot_path.is_some();
    let snap_path = match snapshot_path {
        Some(path) => path,
        None => {
            let (mode, name) = match selftest {
                true => ("--selftest-target", "selftest.bhs"),
                false => ("--demo-target", "demo.bhs"),
            };
            let path = run.path().join(name);
            if let Err(e) = build_snapshot(&root, mode, &path) {
                eprintln!("{e}");
                return ExitCode::FAILURE;
            }
            path
        }
    };

    let snapshot = match Mapped::open(&snap_path) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("Cannot read {}: {e}", snap_path.display());
            return ExitCode::from(2);
        }
    };
    let view = match StaticSnapshotView::parse(&snapshot) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("Invalid .bhs snapshot {}: {e:?}", snap_path.display());
            return ExitCode::from(2);
        }
    };

    let expect = match expect {
        Expect::Target(planted) if view.header().flags & SNAP_FLAG_FULL_RAM == 0 => {
            Expect::SmallTarget(planted)
        }
        expect => expect,
    };

    let symbols = match Symbols::unpack(&view, run.path()) {
        Ok(symbols) => symbols,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::FAILURE;
        }
    };
    let mut config = None;
    if pass_exceptions {
        if view.header().flags & SNAP_FLAG_FULL_RAM == 0 {
            eprintln!(
                "--pass-exceptions needs all guest RAM, because the OS handles exceptions with its own code and data.\n\
                 {} holds only a working set. Capture it again with `qemu-capture --full`.",
                snap_path.display()
            );
            return ExitCode::from(2);
        }
        let file = config.get_or_insert_with(|| RECORDS_MAGIC.to_vec());
        write_record(|b| file.extend_from_slice(b), RecordKind::PassExceptions, &[]);
    }
    if no_coverage {
        let file = config.get_or_insert_with(|| RECORDS_MAGIC.to_vec());
        write_record(|b| file.extend_from_slice(b), RecordKind::NoCoverage, &[]);
    }
    if seeds.is_some() || dictionary.is_some() {
        let file = config.get_or_insert_with(|| RECORDS_MAGIC.to_vec());
        if let Err(e) = add_inputs(file, seeds.as_deref(), dictionary.as_deref(), view.header()) {
            eprintln!("{e}");
            return ExitCode::from(2);
        }
    }
    if let Some(path) = &replay {
        let input = match read_replay_input(path, view.header()) {
            Ok(input) => input,
            Err(e) => {
                eprintln!("{e}");
                return ExitCode::from(2);
            }
        };
        let file = config.get_or_insert_with(|| RECORDS_MAGIC.to_vec());
        write_record(|b| file.extend_from_slice(b), RecordKind::ReplayInput, &input);
        write_record(|b| file.extend_from_slice(b), RecordKind::ReplayRuns, &runs.to_le_bytes());
    }

    if let Some(port) = report_port {
        let file = config.get_or_insert_with(|| RECORDS_MAGIC.to_vec());
        let collector = SocketAddrV4::new(QEMU_HOST, port);
        if let Err(e) = add_addresses(file, &snap_path, Some(QEMU_GUEST), collector) {
            eprintln!("{e}");
            return ExitCode::from(2);
        }
    }

    // Build only the loader and kernel. QEMU reads the snapshot file itself.
    let mut builder = Command::new("cargo");
    builder
        .current_dir(&root)
        .args(["run", "--quiet", "--bin", "mk-fuzz-disk", "--", "--boot-only", "--out-dir"])
        .arg(run.path());
    if let Some(bytes) = config {
        let path = run.path().join("run.cfg");
        if let Err(e) = fs::write(&path, bytes) {
            eprintln!("{}: {e}", path.display());
            return ExitCode::FAILURE;
        }
        builder.arg("--config").arg(path);
    }
    if netboot.is_none() {
        let st = builder.status().expect("failed to invoke mk-fuzz-disk");
        if !st.success() {
            return ExitCode::from(1);
        }
    }

    let boot_img = run.path().join("blog_hv-fuzz-boot.img");
    let (ovmf_code, ovmf_vars_tmpl) = system_ovmf_paths();
    let vars_rw = run.path().join("vars.fd");
    fs::copy(&ovmf_vars_tmpl, &vars_rw).expect("failed to copy OVMF VARS");

    let has_kvm = Path::new("/dev/kvm").exists();
    // A replay runs on one core.
    let vcpus = smp.unwrap_or(if has_kvm && replay.is_none() { 4 } else { 1 });

    let mem = match mem {
        Some(m) => m,
        None => {
            let need = required_mem_mib(&view, snapshot.len() as u64, vcpus as u64);
            if let Err(e) = check_host_memory(need) {
                eprintln!("{e}. Free some memory, lower --smp, or override with --mem.");
                return ExitCode::FAILURE;
            }
            format!("{need}M")
        }
    };

    let mut qemu = qemu_command();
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
        "-serial",
        "stdio",
    ]);
    if headless || check || replay.is_some() {
        qemu.args(["-display", "none"]);
    }
    if check || replay.is_some() {
        // A triple fault must end the run, not start the fuzzer again.
        qemu.arg("-no-reboot");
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
    // QEMU reads a doubled comma as a literal one.
    let quoted = |path: &Path| path.display().to_string().replace(',', ",,");
    match (&netboot, report_port) {
        (None, None) => qemu.args(["-nic", "none"]),
        (None, Some(_)) => qemu.args(["-nic", "user,model=e1000e"]),
        (Some(dir), _) => qemu.args([
            "-nic",
            &format!("user,model=e1000e,tftp={},bootfile=snapshot-loader.efi", quoted(dir)),
        ]),
    };
    if netboot.is_none() {
        qemu.args([
            // OVMF hangs in roughly one boot out of three when the boot disk sits on
            // q35's emulated AHCI controller. Virtio boots every time.
            "-drive",
            &format!("if=virtio,format=raw,file={}", quoted(&boot_img)),
            // `cache=none` keeps a second copy of the snapshot out of host RAM.
            "-drive",
            &format!("if=virtio,format=raw,readonly=on,cache=none,file={}", quoted(&snap_path)),
        ]);
    }
    qemu.args(&extra_qemu_args);

    println!(
        "Launching Architecture B bare-metal fuzzing OS ({} vCPUs, snapshot={}, zero guest OS disks)...",
        vcpus,
        snap_path.display()
    );

    let mut snapshot_args = if user_snapshot {
        let path = snap_path.canonicalize().unwrap_or_else(|_| snap_path.clone());
        format!("--snapshot {}", path.display())
    } else if selftest {
        "--selftest".into()
    } else {
        "--demo".into()
    };
    if pass_exceptions {
        snapshot_args.push_str(" --pass-exceptions");
    }
    let mut saver = CrashSaver::new(&root, &snap_path, snapshot_args, symbols);
    let result = if replay.is_some() {
        run_replay(qemu, runs, saver.symbols())
    } else if check {
        run_check(qemu, expect, vcpus, Duration::from_secs(seconds), &mut saver)
    } else {
        run_until_exit(qemu, &mut saver)
    };
    result.unwrap_or_else(|e| {
        eprintln!("{e}");
        ExitCode::FAILURE
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const PLANTED: Expect = Expect::Target(Some("0xdeadc0de"));
    const STATS: &str = "[FUZZ-STATS] workers=2/2 execs=1000 (1 cyc/exec) crashes=2 cow=9 io_bail=0 mmio_bail=0 timeouts=20 dirty_limit=0 unsupported=0 inject_fail=0 reset_fail=0 completed=7 crash_cores=2/2 idle=20 exit_limit=10";

    /// A sound run of a bundled target on two cores.
    fn sound() -> Vec<String> {
        [
            "[FUZZ-OS] 2/2 bare-metal AMD-V worker(s) online",
            "[CRASH] Worker #0 (iter #12) vec=#14 RIP=0x401234 CR2=0xdeadc0de ERR=0x6",
            "[CRASH] input (5 bytes): 55424e547f",
            "[FUZZ-AUDIT] golden RAM intact (6 pages checked), writable pages after reset=0",
            STATS,
        ]
        .map(String::from)
        .to_vec()
    }

    /// The sound run with every `from` replaced by `to`.
    fn changed(from: &str, to: &str) -> Vec<String> {
        assert!(sound().iter().any(|line| line.contains(from)), "{from}");
        sound().iter().map(|line| line.replace(from, to)).collect()
    }

    /// Assert that the checker reports exactly one problem, which contains `problem`.
    fn assert_rejected(log: &[String], expect: Expect, problem: &str) {
        let found = find_problems(log, expect, 2);
        assert!(found.len() == 1 && found[0].contains(problem), "{problem}: {found:?}");
    }

    #[test]
    fn accepts_sound_runs() {
        assert_eq!(find_problems(&sound(), PLANTED, 2), [""; 0]);
        assert_eq!(find_problems(&sound(), Expect::Target(None), 2), [""; 0]);
        assert_eq!(wasted_runs(&sound()), "timeouts=20 idle=20 exit_limit=10 of execs=1000");
    }

    #[test]
    fn rejects_each_broken_counter() {
        for (from, to, problem) in [
            ("workers=2/2", "workers=1/2", "fewer than 2 cores"),
            ("completed=7", "completed=0", "no run completed"),
            ("crash_cores=2/2", "crash_cores=1/2", "only 1/2 cores"),
            (" crash_cores=2/2", "", "only ? cores"),
            ("reset_fail=0", "reset_fail=1", "reset_fail is not 0"),
            ("inject_fail=0", "inject_fail=1", "inject_fail is not 0"),
            ("io_bail=0 mmio", "io_bail=3 mmio", "io_bail is not 0"),
            ("mmio_bail=0", "mmio_bail=3", "mmio_bail is not 0"),
            ("dirty_limit=0", "dirty_limit=3", "dirty_limit is not 0"),
            ("unsupported=0", "unsupported=3", "unsupported is not 0"),
            ("timeouts=20", "timeouts=21", "within 5%"),
            ("idle=20", "idle=21", "within 5%"),
            ("exit_limit=10", "exit_limit=11", "within 5%"),
            (" idle=20", "", "within 5%"),
        ] {
            assert_rejected(&changed(from, to), PLANTED, problem);
        }
    }

    #[test]
    fn a_small_snapshot_may_miss_a_few_pages() {
        let small = Expect::SmallTarget(Some("0xdeadc0de"));
        assert_eq!(find_problems(&changed("mmio_bail=0", "mmio_bail=50"), small, 2), [""; 0]);
        assert_rejected(&changed("mmio_bail=0", "mmio_bail=51"), small, "mmio_bail must stay within 5%");
        assert_rejected(&changed("io_bail=0 mmio", "io_bail=3 mmio"), small, "io_bail is not 0");
    }

    #[test]
    fn replay_compares_whole_results() {
        let crash = |cr2: &str| format!("crash vec=#14 RIP=0x1 CR2={cr2} ERR=0x6 MODE=user");
        let judge = |results: &[String]| {
            let log: Vec<String> = (1..)
                .zip(results)
                .map(|(run, result)| format!("[REPLAY] run {run}/2: {result}"))
                .collect();
            judge_replay(&log, 2)
        };
        let code = |a: &str, b: &str| judge(&[a.into(), b.into()]).unwrap().0;
        assert_eq!(code(&crash("0x5"), &crash("0x5")), EXIT_SAME_CRASH);
        assert_eq!(code(&crash("0x5"), &crash("0x6")), EXIT_RESULTS_DIFFER);
        assert_eq!(code(&crash("0x5"), "completed"), EXIT_RESULTS_DIFFER);
        assert_eq!(code("completed", "gap: timeout"), EXIT_RESULTS_DIFFER);
        assert_eq!(code("completed", "completed"), EXIT_NO_CRASH);
        assert_eq!(code("gap: timeout", "gap: timeout"), EXIT_NO_CRASH);
        assert!(judge(&["completed".into()]).is_err());
        let verdict = judge(&[crash("0x5"), crash("0x5")]).unwrap().1;
        assert!(verdict.contains("page fault") && verdict.contains("MODE=user"), "{verdict}");
    }

    #[test]
    fn rejects_bad_lines() {
        for bad in [
            "panicked at kernel/src/fuzz_os.rs:800:9:",
            "[HV] FATAL VMEXIT_INVALID on vCPU #0!",
            "[FUZZ-OS] WARNING: guest XCR0=0x7, but this CPU can only provide 0x1",
            "[FUZZ-AUDIT] golden RAM CORRUPTED (6 pages checked)",
        ] {
            let mut log = sound();
            log.push(bad.into());
            assert_rejected(&log, PLANTED, bad);
        }
    }

    #[test]
    fn requires_the_planted_crash_and_the_audit() {
        let elsewhere = changed("CR2=0xdeadc0de", "CR2=0xdeadc0de0");
        assert_rejected(&elsewhere, PLANTED, "no crash at the planted address");
        assert_eq!(find_problems(&elsewhere, Expect::Target(None), 2), [""; 0]);
        assert_rejected(&changed("intact", "?"), PLANTED, "golden RAM");
        assert_rejected(&changed("after reset=0", "after reset=3"), PLANTED, "pages writable");
        assert_rejected(&[], PLANTED, "no statistics");
    }

    #[test]
    fn demo_allows_its_warning_and_port_io() {
        let mut log = changed("0xdeadc0de", DEMO_PLANTED_WRITE);
        log.push(format!("[FUZZ-OS] {DEMO_WARNING}, KERNEL_GS_BASE, CR8, and live FPU state"));
        assert_eq!(find_problems(&log, Expect::Demo, 2), [""; 0]);
        assert_rejected(&log, Expect::Target(None), DEMO_WARNING);
        let log: Vec<String> =
            log.iter().map(|line| line.replace("io_bail=0 mmio", "io_bail=3 mmio")).collect();
        assert_eq!(find_problems(&log, Expect::Demo, 2), [""; 0]);
        assert_rejected(&sound(), Expect::Demo, "0xdeadbeef");
    }

    #[test]
    fn self_test_needs_every_gap_and_no_crash() {
        let stats = "[FUZZ-STATS] workers=2/2 execs=80 (1 cyc/exec) crashes=0 cow=9 io_bail=9 mmio_bail=9 timeouts=9 dirty_limit=9 unsupported=9 inject_fail=0 reset_fail=0 completed=7 crash_cores=0/2 idle=0 exit_limit=0";
        let log = |stats: String| ["[FUZZ-AUDIT] golden RAM intact".into(), stats];
        assert_eq!(find_problems(&log(stats.into()), Expect::SelfTest, 2), [""; 0]);
        for name in ["io_bail", "mmio_bail", "timeouts", "dirty_limit", "unsupported"] {
            let stats = stats.replace(&format!(" {name}=9"), &format!(" {name}=0"));
            let problem = format!("no run triggered {name}");
            assert_rejected(&log(stats), Expect::SelfTest, &problem);
        }
        let leak = stats.replace("crashes=0", "crashes=1");
        assert_rejected(&log(leak), Expect::SelfTest, "leaked state");
    }

    #[test]
    fn collecting_ends_at_fresh_statistics_only() {
        const WAIT: Duration = Duration::from_millis(50);
        let (sender, lines) = mpsc::channel();
        let send = |line: &str| sender.send(line.to_string()).unwrap();
        let collect = |time| collect_log(&lines, time, WAIT, |_| ());

        send(STATS);
        send("not read");
        assert_eq!(collect(Duration::ZERO), (vec![STATS.into()], None));

        // The fuzzer dies after its first statistics.
        send(STATS);
        send("panicked");
        let (log, stopped) = collect(WAIT);
        assert_eq!((log.len(), stopped.as_deref()), (3, Some("the fuzzer fell silent")));

        send(STATS);
        drop(sender);
        let (_, stopped) = collect_log(&lines, WAIT, WAIT, |_| ());
        assert_eq!(stopped.as_deref(), Some("QEMU exited early"));
    }
}
