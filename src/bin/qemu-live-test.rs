//! Boot a guest OS under the `blog_hv` UEFI hypervisor and run its live rollback
//! probe: the guest captures itself, changes its memory, and rolls back 15 times.
//!
//! The test also checks that the guest still works afterwards. A rollback that
//! loses interrupts or timers passes the probe but hangs the guest seconds later.

use std::{
    env,
    path::{Path, PathBuf},
    process::ExitCode,
    time::Duration,
};

use blog_hv::guest_vm::{GuestConfig, GuestVm, Target, WINDOWS_DRIVER, WINDOWS_PROBE};

const USAGE: &str = "Usage: qemu-live-test --target <linux-user|linux-kernel|windows-user|windows-kernel> \
[--rounds <n>] [--smp <n>] [--mem <size>] [--disk <qcow2>]

  --rounds   Probe runs, each with 15 rollbacks (default 5).
  --smp      Guest CPUs (default 4).
  --mem      Guest RAM (default 4G, or 6G for Windows).";

/// Time for the guest's watchdogs to notice a lost interrupt.
const SETTLE: Duration = Duration::from_secs(30);

struct Options {
    target: Target,
    rounds: usize,
    smp: u32,
    mem: String,
    disk: Option<PathBuf>,
}

fn parse_args(args: &[String]) -> Result<Options, String> {
    let (mut target, mut rounds, mut smp, mut mem, mut disk) = (None, 5u32, 4, None, None);
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        let mut value = || args.next().ok_or(format!("{arg} needs a value"));
        let number = |v: &String| v.parse().map_err(|_| format!("bad number {v:?}"));
        match arg.as_str() {
            "--target" => target = Some(Target::parse(value()?)?),
            "--rounds" => rounds = number(value()?)?,
            "--smp" => smp = number(value()?)?,
            "--mem" => mem = Some(value()?.clone()),
            "--disk" => disk = Some(value()?.into()),
            _ => return Err(format!("unknown argument {arg}")),
        }
    }
    let target = target.ok_or("pass --target")?;
    if rounds == 0 {
        return Err("--rounds needs at least 1".into());
    }
    let default_mem = if target.is_windows() { "6G" } else { "4G" };
    Ok(Options {
        target,
        rounds: rounds as usize,
        smp,
        mem: mem.unwrap_or_else(|| default_mem.into()),
        disk,
    })
}

/// Run the probe once and return the line that reports its result.
fn run_probe(vm: &mut GuestVm, target: Target) -> Result<String, String> {
    let mark = vm.mark();
    let (output, pass) = match target {
        Target::LinuxUser => (
            vm.run("~/probe/probe", 60)?,
            "SNAPSHOT CHECKS PASSED",
        ),
        Target::LinuxKernel => {
            // `dmesg -c` clears the log, so judge what it held first.
            check_kernel_log(&vm.run("sudo dmesg -c", 30)?)?;
            vm.run("echo live | sudo tee /proc/bloghv_kfuzz", 60)?;
            (vm.run("sudo dmesg", 30)?, "PASS: resets=15 ")
        }
        Target::WindowsUser => {
            vm.start_program(&WINDOWS_PROBE, "")?;
            vm.wait_for(mark, "Resets=", Duration::from_secs(60))?;
            vm.wait_for(mark, "SNAPSHOT CHECKS PASSED", Duration::from_secs(10))?;
            (vm.output_since(mark), "Resets=15,")
        }
        Target::WindowsKernel => {
            vm.start_program(&WINDOWS_DRIVER, "--live")?;
            vm.wait_for(mark, "[WIN-KPROBE] ", Duration::from_secs(60))?;
            // The hypervisor's own report does not contain this word.
            vm.wait_for(mark, "scratch_free=", Duration::from_secs(10))?;
            (vm.output_since(mark), "passed=1 ")
        }
    };
    output
        .lines()
        // The hypervisor may print into the first copy of the line.
        .rfind(|line| line.contains(pass))
        .map(|line| line.trim().to_string())
        .ok_or_else(|| format!("the probe did not pass:\n{output}"))
}

fn check_linux(vm: &mut GuestVm) -> Result<(), String> {
    // Every CPU must still wake from sleep, and the disk must still work.
    vm.run(
        "for c in $(seq 0 $(($(nproc) - 1))); do taskset -c $c sleep 0.2 || exit 1; done",
        60,
    )?;
    vm.run("dd if=/dev/urandom of=~/io bs=1M count=64 conv=fsync && rm ~/io", 120)?;
    check_kernel_log(&vm.run("sudo dmesg", 30)?)
}

/// Return an error if the Linux kernel logged trouble.
fn check_kernel_log(log: &str) -> Result<(), String> {
    let trouble: Vec<&str> = log
        .lines()
        .filter(|line| {
            [
                "WARNING:", "BUG:", "Oops:", "*ERROR*", "soft lockup", "hard LOCKUP",
                "detected stall", "detected expedited stall", "blocked for more than",
            ]
                .iter()
                .any(|bad| line.contains(bad))
        })
        .take(10)
        .collect();
    if trouble.is_empty() {
        Ok(())
    } else {
        Err(format!("the guest kernel reported:\n{}", trouble.join("\n")))
    }
}

fn check_windows(vm: &mut GuestVm) -> Result<(), String> {
    // Listing a directory needs a live shell, scheduler, and disk.
    let mark = vm.mark();
    vm.send(r"dir C:\Windows > COM1")?;
    vm.wait_for(mark, "bytes free", Duration::from_secs(60))
        .map(drop)
        .map_err(|e| format!("Windows stopped responding: {e}"))
}

fn live_test(root: &Path, options: &Options) -> Result<(), String> {
    let target = options.target;
    let disk = options
        .disk
        .clone()
        .unwrap_or_else(|| root.join(target.default_disk()));
    let program = match target {
        Target::WindowsUser => Some(&WINDOWS_PROBE),
        Target::WindowsKernel => Some(&WINDOWS_DRIVER),
        Target::LinuxUser | Target::LinuxKernel => None,
    };
    println!(
        "Booting the guest under blog_hv ({} CPUs, {} RAM)...",
        options.smp, options.mem
    );
    let mut vm = GuestVm::boot(
        root,
        &GuestConfig {
            target,
            disk: &disk,
            mem: &options.mem,
            smp: options.smp,
            under_hypervisor: true,
            sanitize: false,
            with: &[],
            program,
            debug: None,
        },
    )?;
    match target {
        Target::LinuxUser => {
            vm.copy_files(&root.join("tools"), &["guest_snapshot_probe.c"], "probe")?;
            vm.run("gcc -O2 -o ~/probe/probe ~/probe/*.c", 120)?;
        }
        Target::LinuxKernel => vm.install_linux_module(root).map(drop)?,
        Target::WindowsUser | Target::WindowsKernel => {}
    }
    if !target.is_windows() {
        vm.run(&format!("test $(nproc) = {}", options.smp), 30)
            .map_err(|_| format!("the guest does not see {} CPUs", options.smp))?;
        // Ubuntu's kernel reports a stalled CPU after 60 seconds, which is later than
        // this test looks.
        vm.run("echo 15 | sudo tee /sys/module/rcupdate/parameters/rcu_cpu_stall_timeout", 30)?;
    }
    for round in 1..=options.rounds {
        match run_probe(&mut vm, target) {
            Ok(result) => println!("Round {round}/{}: {result}", options.rounds),
            Err(e) => return Err(format!("round {round}: {e}\nGuest output: {}", vm.save_log())),
        }
    }
    println!("Checking that the guest still works...");
    vm.drain(SETTLE)?;
    let health = if target.is_windows() {
        check_windows(&mut vm)
    } else {
        check_linux(&mut vm)
    };
    health.map_err(|e| format!("{e}\nGuest output: {}", vm.save_log()))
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
    match live_test(&root, &options) {
        Ok(()) => {
            println!("PASS");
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
    fn arguments() {
        let parse = |line: &str| {
            let args: Vec<String> = line.split(' ').map(String::from).collect();
            parse_args(&args).map(|o| (o.target, o.rounds, o.mem))
        };
        let defaults = (Target::LinuxUser, 5, "4G".to_string());
        assert_eq!(parse("--target linux-user"), Ok(defaults));
        assert!(parse("--target linux-user --rounds 1").is_ok());
        assert!(parse("--target linux-user --rounds 0").is_err());
        assert!(parse("--rounds 3").is_err());
    }

    #[test]
    fn kernel_log_trouble() {
        assert!(check_kernel_log("[    1.2] bloghv_kfuzz_demo: loading out-of-tree module\n").is_ok());
        assert!(check_kernel_log("[    0.1] ok\n[    9.1] WARNING: CPU: 0 PID: 7\n").is_err());
        assert!(check_kernel_log("[   30.0] rcu: INFO: rcu_sched detected stalls\n").is_err());
    }
}
