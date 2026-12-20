//! Receives what fuzzing machines report over the network. See `hypervisor::net::report`.
//!
//! Each report consists of the same lines that the fuzzing OS prints on its serial port,
//! behind a line with the snapshot's name.

use std::{
    collections::HashMap,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use hypervisor::{
    net::{
        report::{Body, MAX_PACKET, Origin, Packet, Part, SNAPSHOT_LABEL},
        uplink::Addresses,
    },
    svm::records::{RecordKind, write_record},
};

use crate::{
    crash::{CrashSaver, SaveError, Saved, field},
    symbols::Symbols,
};

/// Add to a run configuration what the fuzzing OS needs to send its reports. A network boot
/// finds out its `own` address by itself.
pub fn add_addresses(
    config: &mut Vec<u8>,
    snapshot: &Path,
    own: Option<Ipv4Addr>,
    collector: SocketAddrV4,
) -> Result<(), String> {
    let name = snapshot.file_stem().and_then(|name| name.to_str()).filter(|name| is_name(name));
    let name = name.ok_or_else(|| {
        format!("{}: rename this file. Use letters, digits, and ._- only", snapshot.display())
    })?;
    let addresses = Addresses {
        own: own.unwrap_or(Ipv4Addr::UNSPECIFIED).octets(),
        collector: collector.ip().octets(),
        port: collector.port(),
    };
    for (kind, data) in [
        (RecordKind::SnapshotName, name.as_bytes()),
        (RecordKind::Network, &addresses.encode()),
    ] {
        write_record(|bytes| config.extend_from_slice(bytes), kind, data);
    }
    Ok(())
}

/// Sessions to remember. Anyone on the network can invent one.
const MAX_SESSIONS: usize = 256;

/// One boot of one fuzzing machine.
struct Session {
    address: SocketAddr,
    /// Name of the machine in the output.
    name: String,
    /// Report that arrives now, and its parts so far.
    report: u32,
    parts: u16,
    text: Vec<u8>,
    snapshot: String,
    stats: String,
    /// When the machine last sent statistics, and how many runs it counted by then.
    last: Option<(Instant, u64)>,
    runs_per_second: Option<f64>,
}

/// What to do with a packet.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Outcome {
    /// Packet to send back.
    pub answer: Option<Vec<u8>>,
    /// Text for the user.
    pub messages: Vec<String>,
}

pub struct Collector {
    root: PathBuf,
    /// Snapshots that the user named on the command line.
    snapshots: Vec<PathBuf>,
    /// Holds the programs out of the snapshots, for the source lines.
    work: PathBuf,
    sessions: HashMap<Origin, Session>,
    savers: HashMap<String, CrashSaver>,
}

/// Whether the name of a snapshot can serve as the name of a directory.
fn is_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 100
        && !name.starts_with(['.', '-'])
        && name.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))
}

/// Replace everything that could control a terminal.
fn printable(text: &[u8]) -> String {
    let text = String::from_utf8_lossy(text);
    text.chars().map(|c| if c.is_control() && c != '\n' { '?' } else { c }).collect()
}

/// Split off the snapshot's name.
fn split_name(text: &str) -> Option<(&str, &str)> {
    let (first, rest) = text.split_once('\n')?;
    first.strip_prefix(SNAPSHOT_LABEL).filter(|name| is_name(name)).map(|name| (name, rest))
}

impl Collector {
    pub fn new(root: &Path, snapshots: Vec<PathBuf>, work: &Path) -> Self {
        Self {
            root: root.into(),
            snapshots,
            work: work.into(),
            sessions: HashMap::new(),
            savers: HashMap::new(),
        }
    }

    /// Take a packet that arrived at `now`.
    pub fn receive(&mut self, bytes: &[u8], from: SocketAddr, now: Instant) -> Outcome {
        let mut outcome = Outcome::default();
        let Some(Packet { origin, body }) = Packet::parse(bytes) else {
            return outcome;
        };
        if !matches!(body, Body::Stats(_) | Body::Part(_)) {
            return outcome;
        }
        if !self.sessions.contains_key(&origin) {
            if self.sessions.len() == MAX_SESSIONS {
                return outcome;
            }
            let name = origin.machine.map(|byte| format!("{byte:02x}")).join(":");
            outcome.messages.push(format!("[{name}] online at {}", from.ip()));
            let session = Session {
                address: from,
                name,
                // An earlier collector may have received the reports before this one.
                report: if let Body::Part(part) = body { part.report } else { 0 },
                parts: 0,
                text: Vec::new(),
                snapshot: String::new(),
                stats: String::new(),
                last: None,
                runs_per_second: None,
            };
            self.sessions.insert(origin, session);
        }
        let session = self.sessions.get_mut(&origin).expect("it exists now");
        session.address = from;
        let part = match body {
            Body::Part(part) => part,
            Body::Stats(text) => {
                session.take_stats(&printable(text), now);
                return outcome;
            }
            _ => return outcome,
        };
        let answer = match session.take_part(&part) {
            Progress::Known => Body::Ack { report: part.report, index: part.index },
            Progress::Missing => Body::Restart { report: part.report },
            Progress::Complete(text) => {
                // Confirm a report only once it is on disk.
                let name = session.name.clone();
                match self.save(&text, &name, &mut outcome.messages) {
                    Ok(()) => {
                        self.sessions.get_mut(&origin).expect("it still exists").finish_report();
                        Body::Ack { report: part.report, index: part.index }
                    }
                    Err(e) => {
                        outcome.messages.push(format!("[{name}] {e}. The machine will send this report again."));
                        return outcome;
                    }
                }
            }
        };
        let mut packet = [0; MAX_PACKET];
        let len = Packet { origin, body: answer }.write(&mut packet);
        outcome.answer = Some(packet[..len].to_vec());
        outcome
    }

    /// Save what a complete report describes. Fails only if the disk refuses it.
    fn save(&mut self, text: &str, machine: &str, messages: &mut Vec<String>) -> Result<(), String> {
        let Some((name, lines)) = split_name(text) else {
            messages.push(format!("[{machine}] sent a report without a snapshot's name; ignored"));
            return Ok(());
        };
        if !self.savers.contains_key(name) {
            let saver = self.open_saver(name, messages);
            self.savers.insert(name.into(), saver);
        }
        let saver = self.savers.get_mut(name).expect("it exists now");
        for line in lines.lines() {
            if line.starts_with("[GAP] ") && !line.starts_with("[GAP] input ") {
                messages.push(format!("[{machine}] {line}"));
            }
            match saver.line(line) {
                Err(SaveError::Disk(e)) => return Err(e),
                Err(SaveError::Damaged(e)) => messages.push(format!("[{machine}] {e}")),
                Ok(Some(Saved::Crash(saved))) => {
                    let mut message = format!("[{machine}] crash: {}", saved.file.display());
                    for source in saved.source {
                        message += &format!("\n  [SOURCE] {source}");
                    }
                    messages.push(message);
                }
                Ok(Some(Saved::Waste(file))) => {
                    messages.push(format!("[{machine}] hang or memory use: {}", file.display()));
                }
                Ok(Some(Saved::Corpus) | None) => {}
            }
        }
        Ok(())
    }

    /// Find the snapshot called `name` on this computer. Its symbols give the source lines.
    fn open_saver(&self, name: &str, messages: &mut Vec<String>) -> CrashSaver {
        let named = self.snapshots.iter().find(|path| path.file_stem().is_some_and(|s| s == name));
        let usual = self.root.join("snapshots").join(format!("{name}.bhs"));
        let path = named.cloned().unwrap_or(usual);
        let symbols = crate::mapped::Mapped::open(&path)
            .map_err(|e| e.to_string())
            .and_then(|file| {
                let view = hypervisor::svm::static_snapshot::StaticSnapshotView::parse(&file)
                    .map_err(|e| format!("{e:?}"))?;
                let dir = self.work.join(name);
                std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
                Symbols::unpack(&view, &dir)
            })
            .unwrap_or_else(|e| {
                messages.push(format!(
                    "No source lines for {name}: {}: {e}. Name the snapshot with --snapshot.",
                    path.display()
                ));
                Symbols::default()
            });
        let option = format!("--snapshot {}", path.display());
        CrashSaver::new(&self.root, Path::new(&format!("{name}.bhs")), option, symbols)
    }

    /// One line of statistics per machine.
    pub fn status(&self, now: Instant) -> Vec<String> {
        let mut lines: Vec<String> =
            self.sessions.values().filter_map(|session| session.status(now)).collect();
        lines.sort();
        lines
    }
}

enum Progress {
    /// This part is in, or it was before.
    Known,
    /// Earlier parts of this report never arrived here.
    Missing,
    /// This was the last part.
    Complete(String),
}

impl Session {
    fn take_part(&mut self, part: &Part) -> Progress {
        // The machine starts a report only after this collector, or an earlier one,
        // confirmed the one before.
        if part.report > self.report {
            (self.report, self.parts) = (part.report, 0);
            self.text.clear();
        }
        if part.report < self.report || part.index < self.parts {
            return Progress::Known;
        }
        if part.index > self.parts {
            return Progress::Missing;
        }
        // `parts` stays behind the last part until the report is on disk.
        if part.index + 1 == part.count {
            return Progress::Complete(printable(&[&self.text, part.data].concat()));
        }
        self.text.extend_from_slice(part.data);
        self.parts += 1;
        Progress::Known
    }

    fn finish_report(&mut self) {
        (self.report, self.parts) = (self.report + 1, 0);
        self.text.clear();
    }

    fn take_stats(&mut self, text: &str, now: Instant) {
        let Some((name, stats)) = split_name(text) else { return };
        let Some(runs) = field(stats, "execs").and_then(|runs| runs.parse::<u64>().ok()) else {
            return;
        };
        if let Some((then, before)) = self.last {
            let seconds = now.duration_since(then).as_secs_f64();
            if seconds > 0.0 && runs >= before {
                self.runs_per_second = Some((runs - before) as f64 / seconds);
            }
        }
        self.last = Some((now, runs));
        (self.snapshot, self.stats) = (name.into(), stats.trim().into());
    }

    fn status(&self, now: Instant) -> Option<String> {
        let (then, runs) = self.last?;
        let silent = now.duration_since(then);
        let rate = match self.runs_per_second {
            _ if silent > Duration::from_secs(60) => format!("silent for {} s", silent.as_secs()),
            Some(rate) => format!("{rate:.0}/s"),
            None => "-".into(),
        };
        let count = |name| field(&self.stats, name).unwrap_or("-");
        Some(format!(
            "[{} {}] {} runs={runs} ({rate}) crashes={} timeouts={} covered={} corpus={}",
            self.name,
            self.address.ip(),
            self.snapshot,
            count("crashes"),
            count("timeouts"),
            count("covered"),
            count("corpus"),
        ))
    }
}

#[cfg(test)]
mod tests {
    use hypervisor::net::report::PART_SIZE;

    use super::*;

    const CRASH: &str = "[SNAPSHOT] my_target\n\
        [CRASH] Worker #1 (iter #7) vec=#14 RIP=0x401a CR2=0xdeadc0de ERR=0x6 MODE=user\n\
        [CRASH] regs RAX=0x1 CR3=0x2\n\
        [CRASH] input (2 bytes): 5542\n";

    struct Setup {
        root: PathBuf,
        collector: Collector,
    }

    impl Setup {
        fn new(name: &str) -> Self {
            let root = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join(format!("target/collect_{name}_{}", std::process::id()));
            std::fs::create_dir_all(&root).unwrap();
            let collector = Collector::new(&root, Vec::new(), &root.join("work"));
            Self { root, collector }
        }

        fn restart(&mut self) {
            self.collector = Collector::new(&self.root, Vec::new(), &self.root.join("work"));
        }

        fn crash(&self) -> PathBuf {
            self.root.join("target/crashes/my_target/user-vec14-0x401a.bin")
        }

        /// Pass on a packet, and return the answer.
        fn send(&mut self, session: u64, body: Body, now: Instant) -> Option<Body<'static>> {
            let origin = Origin { machine: [2; 6], session };
            let mut packet = [0; MAX_PACKET];
            let len = Packet { origin, body }.write(&mut packet);
            let from = "10.0.0.5:8437".parse().unwrap();
            let answer = self.collector.receive(&packet[..len], from, now).answer?;
            match Packet::parse(&answer)? {
                Packet { origin: to, body: Body::Ack { report, index } } if to == origin => {
                    Some(Body::Ack { report, index })
                }
                Packet { origin: to, body: Body::Restart { report } } if to == origin => {
                    Some(Body::Restart { report })
                }
                other => panic!("{other:?}"),
            }
        }

        fn part(&mut self, report: u32, index: u16, count: u16, data: &[u8]) -> Option<Body<'static>> {
            self.send(1, Body::Part(Part { report, index, count, data }), Instant::now())
        }
    }

    impl Drop for Setup {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    #[test]
    fn saves_a_report_before_it_confirms_it() {
        let mut setup = Setup::new("save");
        assert_eq!(setup.part(0, 0, 1, CRASH.as_bytes()), Some(Body::Ack { report: 0, index: 0 }));
        assert_eq!(std::fs::read(setup.crash()).unwrap(), b"UB");
        // The confirmation got lost, so the same part comes again.
        std::fs::remove_file(setup.crash()).unwrap();
        assert_eq!(setup.part(0, 0, 1, CRASH.as_bytes()), Some(Body::Ack { report: 0, index: 0 }));
        assert!(!setup.crash().exists(), "a known report needs no second copy");

        // A file blocks the directory, so the machine must try again later.
        let dir = setup.root.join("target/crashes/my_target");
        std::fs::remove_dir_all(&dir).unwrap();
        std::fs::write(&dir, "").unwrap();
        assert_eq!(setup.part(1, 0, 1, CRASH.as_bytes()), None);
        std::fs::remove_file(&dir).unwrap();
        assert_eq!(setup.part(1, 0, 1, CRASH.as_bytes()), Some(Body::Ack { report: 1, index: 0 }));
        assert!(setup.crash().exists());
    }

    #[test]
    fn joins_parts_and_survives_a_restart() {
        let mut setup = Setup::new("parts");
        let text = format!("{CRASH}[CRASH] report | {}\n", "x".repeat(PART_SIZE));
        let (first, rest) = text.as_bytes().split_at(PART_SIZE);
        assert_eq!(setup.part(4, 0, 2, first), Some(Body::Ack { report: 4, index: 0 }));
        setup.restart();
        assert_eq!(setup.part(4, 1, 2, rest), Some(Body::Restart { report: 4 }));
        assert_eq!(setup.part(4, 0, 2, first), Some(Body::Ack { report: 4, index: 0 }));
        assert!(!setup.crash().exists());
        assert_eq!(setup.part(4, 1, 2, rest), Some(Body::Ack { report: 4, index: 1 }));
        assert!(setup.crash().exists());
        // A rebooted machine counts from zero again, in another session.
        std::fs::remove_file(setup.crash()).unwrap();
        let part = Part { report: 0, index: 0, count: 1, data: CRASH.as_bytes() };
        assert!(setup.send(2, Body::Part(part), Instant::now()).is_some());
        assert!(setup.crash().exists());
    }

    #[test]
    fn a_hostile_name_creates_no_directory() {
        let mut setup = Setup::new("name");
        for name in ["../evil", "", ".hidden", "a/b", "a\u{1b}[2Jb"] {
            let text = CRASH.replace("my_target", name);
            assert!(setup.part(0, 0, 1, text.as_bytes()).is_some());
            setup.restart();
        }
        assert!(!setup.root.join("target").exists());
        assert_eq!(printable(b"a\x1b[2J\xFF\n"), "a?[2J\u{FFFD}\n");
    }

    #[test]
    fn status_shows_the_speed_and_silent_machines() {
        let mut setup = Setup::new("status");
        let start = Instant::now();
        for (seconds, runs) in [(0, 100), (10, 600)] {
            let text = format!("[SNAPSHOT] my_target\n[FUZZ-STATS] workers=4/4 execs={runs} (9 cyc/exec) crashes=2 timeouts=1 covered=30 corpus=4");
            assert_eq!(setup.send(1, Body::Stats(text.as_bytes()), start + Duration::from_secs(seconds)), None);
        }
        let status = setup.collector.status(start + Duration::from_secs(11));
        assert_eq!(status, ["[02:02:02:02:02:02 10.0.0.5] my_target runs=600 (50/s) crashes=2 timeouts=1 covered=30 corpus=4"]);
        let status = setup.collector.status(start + Duration::from_secs(90));
        assert!(status[0].contains("(silent for 80 s)"), "{status:?}");
        for session in 0..2 * MAX_SESSIONS as u64 {
            setup.send(session, Body::Stats(b""), start);
        }
        assert_eq!(setup.collector.sessions.len(), MAX_SESSIONS);
    }
}
