//! Receive crashes and statistics from fuzzing machines over the network, and serve the
//! files for their network boot.

use std::{
    env,
    net::{SocketAddr, TcpListener, UdpSocket},
    path::{Path, PathBuf},
    process::ExitCode,
    time::{Duration, Instant},
};

use blog_hv::{RunDir, collect::Collector, web};
use hypervisor::{net::report::MAX_PACKET, svm::preload::NETBOOT_LIST};

const USAGE: &str = "\
Usage: fuzz-collect --bind <address:port> [--snapshot <file.bhs>]... [--serve <dir>]
                    [--interval <seconds>] [--drop <percent>]

  --bind      Address and port to listen on. Choose one on an isolated network: the traffic
              has neither encryption nor a login.
  --snapshot  Snapshot that a machine fuzzes. Its symbols give the source lines of a crash.
              Default: the file of the same name in snapshots/.
  --serve     Also serve the files for a network boot from this directory over HTTP, on the
              same port. `mk-fuzz-disk --netboot` writes them.
  --interval  Seconds between two lists of all machines (default 10).
  --drop      For tests: lose this share of all packets in both directions.

Crashes go to target/crashes/<snapshot>/, in the format that `qemu-fuzz --replay` reads.";

struct Options {
    bind: SocketAddr,
    snapshots: Vec<PathBuf>,
    serve: Option<PathBuf>,
    interval: Duration,
    drop: u64,
}

fn parse_args(args: &[String]) -> Result<Options, String> {
    let (mut bind, mut snapshots, mut serve) = (None, Vec::new(), None);
    let (mut interval, mut drop) = (10, 0);
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        let mut value = || args.next().ok_or(format!("{arg} needs a value"));
        let number = |text: &String| text.parse::<u64>().map_err(|_| format!("bad number {text}"));
        match arg.as_str() {
            "--bind" => {
                let text = value()?;
                bind = Some(text.parse().map_err(|_| {
                    format!("bad address {text}. It must look like 192.168.7.1:8437")
                })?);
            }
            "--snapshot" => snapshots.push(PathBuf::from(value()?)),
            "--serve" => serve = Some(PathBuf::from(value()?)),
            "--interval" => interval = number(value()?)?.max(1),
            "--drop" => drop = number(value()?)?.min(100),
            _ => return Err(format!("unknown argument {arg}")),
        }
    }
    let bind = bind.ok_or("pass --bind with an address on an isolated network")?;
    Ok(Options { bind, snapshots, serve, interval: Duration::from_secs(interval), drop })
}

/// Decides which packets a test loses. The order is the same in every run.
struct Loss {
    percent: u64,
    state: u64,
}

impl Loss {
    fn hits(&mut self) -> bool {
        self.state = self.state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        (self.state >> 33) % 100 < self.percent
    }
}

fn run(root: &Path, options: Options) -> Result<(), String> {
    let failed = |what: &str, e: std::io::Error| format!("{what} {}: {e}", options.bind);
    let work = RunDir::create(root)?;
    let socket = UdpSocket::bind(options.bind).map_err(|e| failed("cannot listen on", e))?;
    println!("Waiting for reports on {} (UDP)", options.bind);
    if let Some(dir) = &options.serve {
        if !dir.join(NETBOOT_LIST).is_file() {
            return Err(format!(
                "{} holds no files for a network boot. Create them with `mk-fuzz-disk --netboot`.",
                dir.display()
            ));
        }
        let listener = TcpListener::bind(options.bind).map_err(|e| failed("cannot listen on", e))?;
        web::start(listener, dir.clone());
        println!("Serving {} on http://{}/", dir.display(), options.bind);
    }

    let mut collector = Collector::new(root, options.snapshots, work.path());
    let mut loss = Loss { percent: options.drop, state: 1 };
    let mut shown = Instant::now();
    let mut packet = [0; MAX_PACKET + 1];
    loop {
        let wait = options.interval.saturating_sub(shown.elapsed()).max(Duration::from_millis(1));
        socket.set_read_timeout(Some(wait)).map_err(|e| e.to_string())?;
        // Any error here concerns one packet, such as an answer that nobody took.
        let received = socket.recv_from(&mut packet).ok().filter(|_| !loss.hits());
        if let Some((len, from)) = received {
            let outcome = collector.receive(&packet[..len], from, Instant::now());
            outcome.messages.iter().for_each(|message| println!("{message}"));
            if let Some(answer) = outcome.answer.filter(|_| !loss.hits()) {
                let _ = socket.send_to(&answer, from);
            }
        }
        if shown.elapsed() >= options.interval {
            collector.status(Instant::now()).iter().for_each(|line| println!("{line}"));
            shown = Instant::now();
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.iter().any(|arg| arg == "--help" || arg == "-h") {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    let options = match parse_args(&args) {
        Ok(options) => options,
        Err(e) => {
            eprintln!("{e}\n\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    match run(Path::new(env!("CARGO_MANIFEST_DIR")), options) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::from(1)
        }
    }
}
