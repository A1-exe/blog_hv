//! Crashes that the fuzzing OS reports: how to read them from its output, and how to
//! save them in the form that `qemu-fuzz --replay` takes.

use crate::symbols::Symbols;
use std::{
    fs,
    hash::{DefaultHasher, Hash, Hasher},
    path::{Path, PathBuf},
};

/// Return the value of `name=<value>` in a line of the fuzzing OS's output.
pub fn field<'a>(line: &'a str, name: &str) -> Option<&'a str> {
    line.split_whitespace()
        .find_map(|word| word.strip_prefix(name)?.strip_prefix('='))
}

/// What identifies a crash, as the fuzzing OS prints it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Crash {
    /// `None` if the program or OS gave up without an exception.
    pub vector: Option<u8>,
    pub rip: String,
    pub cr2: String,
    pub error_code: String,
    /// `user` or `kernel`.
    pub mode: String,
    /// The fatal failure, such as `abort@0x1234`, and its code.
    pub fatal: Option<(String, String)>,
}

impl Crash {
    /// Read `vec=#14 RIP=0x1 CR2=0x2 ERR=0x3 MODE=user` from anywhere in a line. A fatal
    /// failure adds `FAILED=abort@0x4 CODE=0x5`, and without an exception `vec` is `none`.
    pub fn parse(line: &str) -> Option<Self> {
        let text = |name| field(line, name).map(str::to_string);
        Some(Self {
            vector: match field(line, "vec")? {
                "none" => None,
                vector => Some(vector.strip_prefix('#')?.parse().ok()?),
            },
            rip: text("RIP")?,
            cr2: text("CR2")?,
            error_code: text("ERR")?,
            mode: text("MODE")?,
            fatal: text("FAILED").zip(text("CODE")),
        })
    }

    /// Name of the exception, such as `page fault`, or of the fatal failure.
    pub fn name(&self) -> &str {
        match (self.vector, &self.fatal) {
            (Some(vector), _) => exception_name(vector),
            (None, Some((fatal, _))) => fatal.split('@').next().unwrap_or(fatal),
            (None, None) => "unknown failure",
        }
    }
}

/// Return the name of an exception vector.
pub fn exception_name(vector: u8) -> &'static str {
    match vector {
        0 => "divide error",
        3 => "breakpoint",
        4 => "overflow",
        6 => "invalid instruction",
        8 => "double or triple fault",
        12 => "stack fault",
        13 => "general protection fault",
        14 => "page fault",
        _ => "exception",
    }
}

/// Read the bytes from `(<n> bytes): <hex>` at the end of a line.
/// Returns `None` if the line lost characters on its way.
pub fn parse_input(line: &str) -> Option<Vec<u8>> {
    let (head, hex) = line.rsplit_once(" bytes): ")?;
    let len: usize = head.rsplit_once('(')?.1.parse().ok()?;
    if hex.len() != len * 2 || !hex.is_ascii() {
        return None;
    }
    (0..len)
        .map(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok())
        .collect()
}

/// Find the source lines of a crash and its callers. Each result reads
/// `<address> <function> at <file>:<line>`.
pub fn source_lines(symbols: &Symbols, crash: &Crash, callers: &str) -> Vec<String> {
    // The report names the failed instruction itself for an exception or `__fastfail`.
    // Otherwise, it names the return address of a call.
    let exact = crash.vector.is_some() || crash.name() == "fastfail";
    let mut lines = Vec::new();
    let mut add = |address: &str, after_call| {
        let number = u64::from_str_radix(address.trim_start_matches("0x"), 16).ok();
        let source = number.and_then(|number| symbols.locate(number, after_call));
        lines.extend(source.map(|source| format!("{address} {source}")));
    };
    add(&crash.rip, !exact);
    for caller in callers.split_whitespace().filter(|caller| *caller != crash.rip) {
        add(caller, true);
    }
    lines
}

/// Find the source line that a kernel's report names, as in
/// `BUG: KASAN: slab-out-of-bounds in <function>+0x<offset>/0x<size> [<module>]`.
pub fn report_source(symbols: &Symbols, report: &str) -> Option<String> {
    let place = report.strip_prefix("BUG: ")?.split_once(" in ")?.1.split('/').next()?;
    Some(format!("{place} {}", symbols.locate_name(place)?))
}

/// Return the text of a report line. The guest wrote it, so it may contain anything.
pub fn report_text(line: &str) -> Option<&str> {
    let rest = line.strip_prefix("[CRASH] ").or_else(|| line.strip_prefix("[REPLAY] "))?;
    rest.strip_prefix("report | ")
}

/// Lines that describe a crash between its first line and its input.
#[derive(Default)]
struct Details {
    registers: String,
    callers: String,
    report: Vec<String>,
}

/// A crash that the saver wrote to disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SavedCrash {
    /// File with the input.
    pub file: PathBuf,
    pub source: Vec<String>,
}

/// Why a finding is not on disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SaveError {
    /// The line lost characters on its way, so another try with it makes no sense.
    Damaged(String),
    Disk(String),
}

impl std::fmt::Display for SaveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (Self::Damaged(text) | Self::Disk(text)) = self;
        f.write_str(text)
    }
}

/// What the fuzzing OS found, once it is on disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Saved {
    Crash(SavedCrash),
    /// File with the input of a run that hung or used too much memory.
    Waste(PathBuf),
    /// An input that reached new code.
    Corpus,
}

/// Saves each crash in the fuzzing OS's output to its own pair of files, and the other
/// inputs worth keeping.
pub struct CrashSaver {
    dir: PathBuf,
    corpus_dir: PathBuf,
    /// A hang or a run with too much memory, whose input line has yet to come.
    waste: Option<String>,
    corpus: usize,
    /// Arguments that make `qemu-fuzz` use the same snapshot.
    snapshot: String,
    symbols: Symbols,
    /// The crash whose input line has yet to come, with its registers and callers.
    pending: Option<(Crash, Details)>,
    saved: usize,
}

impl CrashSaver {
    /// Save crashes of the snapshot file `name` below `target/crashes/` in the project.
    /// `snapshot` holds the `qemu-fuzz` arguments that select it.
    pub fn new(root: &Path, name: &Path, snapshot: String, symbols: Symbols) -> Self {
        let name = name.file_stem().unwrap_or(name.as_os_str());
        Self {
            dir: root.join("target/crashes").join(name),
            corpus_dir: root.join("target/corpus").join(name),
            waste: None,
            corpus: 0,
            snapshot,
            symbols,
            pending: None,
            saved: 0,
        }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn symbols(&self) -> &Symbols {
        &self.symbols
    }

    pub fn saved(&self) -> usize {
        self.saved
    }

    pub fn corpus_dir(&self) -> &Path {
        &self.corpus_dir
    }

    /// Number of inputs that reached new code.
    pub fn corpus(&self) -> usize {
        self.corpus
    }

    /// Take the next output line. Returns what the line completes.
    pub fn line(&mut self, line: &str) -> Result<Option<Saved>, SaveError> {
        if let Some(report) = report_text(line) {
            if let Some((_, details)) = &mut self.pending {
                details.report.push(report.to_string());
            }
            return Ok(None);
        }
        if let Some(input) = line.strip_prefix("[CORPUS] input ") {
            return self.save_corpus(input).map(Some);
        }
        if let Some(gap) = line.strip_prefix("[GAP] ") {
            return self.gap(gap);
        }
        let Some(text) = line.split_once("[CRASH] ").map(|(_, text)| text) else {
            return Ok(None);
        };
        if let Some(crash) = Crash::parse(text) {
            self.pending = Some((crash, Details::default()));
        } else if let Some(registers) = text.strip_prefix("regs ") {
            if let Some((_, details)) = &mut self.pending {
                details.registers = registers.to_string();
            }
        } else if let Some(callers) = text.strip_prefix("callers ") {
            if let Some((_, details)) = &mut self.pending {
                details.callers = callers.to_string();
            }
        } else if text.starts_with("input ") {
            if let Some((crash, details)) = self.pending.take() {
                let input = parse_input(text)
                    .ok_or_else(|| SaveError::Damaged(format!("the input of this crash arrived damaged: {text}")))?;
                return self.save(&crash, &details, &input).map(Saved::Crash).map(Some);
            }
        }
        Ok(None)
    }

    fn save_corpus(&mut self, input: &str) -> Result<Saved, SaveError> {
        let input = parse_input(input).ok_or_else(|| SaveError::Damaged("an input for the corpus arrived damaged".into()))?;
        // The same input keeps its name in every session.
        let mut hasher = DefaultHasher::new();
        input.hash(&mut hasher);
        let file = self.corpus_dir.join(format!("{:016x}.bin", hasher.finish()));
        fs::create_dir_all(&self.corpus_dir)
            .and_then(|()| fs::write(&file, input))
            .map_err(|e| SaveError::Disk(format!("cannot save an input to {}: {e}", file.display())))?;
        self.corpus += 1;
        Ok(Saved::Corpus)
    }

    /// Take a line about a gap. Only hangs and memory use say something about the target.
    fn gap(&mut self, text: &str) -> Result<Option<Saved>, SaveError> {
        let Some(input) = text.strip_prefix("input ") else {
            let of_target = ["hang: ", "memory: "].iter().any(|kind| text.starts_with(kind));
            self.waste = of_target.then(|| text.to_string());
            return Ok(None);
        };
        let Some(waste) = self.waste.take() else {
            return Ok(None);
        };
        let input = parse_input(input)
            .ok_or_else(|| SaveError::Damaged(format!("the input of this run arrived damaged: {waste}")))?;
        let kind = waste.split(':').next().unwrap_or_default();
        let rip = field(&waste, "RIP").unwrap_or("0x0").trim_end_matches([':', ';']);
        let file = self.dir.join(format!("{kind}-{rip}.bin"));
        let text = format!(
            "snapshot:   {}\n{waste}\ninput:      {} ({} bytes)\n\ncargo run --bin qemu-fuzz -- {} --replay {}\n",
            self.snapshot,
            file.display(),
            input.len(),
            self.snapshot,
            file.display(),
        );
        fs::create_dir_all(&self.dir)
            .and_then(|()| fs::write(&file, input))
            .and_then(|()| fs::write(file.with_extension("txt"), text))
            .map_err(|e| SaveError::Disk(format!("cannot save an input to {}: {e}", file.display())))?;
        Ok(Some(Saved::Waste(file)))
    }

    /// Write `<name>.bin` with the input and `<name>.txt` with the description.
    fn save(&mut self, crash: &Crash, details: &Details, input: &[u8]) -> Result<SavedCrash, SaveError> {
        let mut source: Vec<String> =
            details.report.iter().filter_map(|line| report_source(&self.symbols, line)).collect();
        source.extend(source_lines(&self.symbols, crash, &details.callers));
        let block = |title: &str, lines: &[String]| match lines {
            [] => String::new(),
            lines => format!("{title}\n  {}\n", lines.join("\n  ")),
        };
        let name = match crash.vector {
            Some(vector) => format!("{}-vec{vector}-{}", crash.mode, crash.rip),
            // Different bugs can fail at one place, such as inside the C library.
            None => {
                let mut hasher = DefaultHasher::new();
                details.callers.hash(&mut hasher);
                let chain = hasher.finish() as u16;
                format!("{}-{}-{}-{chain:04x}", crash.mode, crash.name(), crash.rip)
            }
        };
        let vector = match crash.vector {
            Some(vector) => format!("{vector} ({})", crash.name()),
            None => "none".into(),
        };
        let fatal = match &crash.fatal {
            Some((fatal, code)) => format!(
                "fatal:      {fatal} (code {code})\n\
                 callers:    {}\n",
                details.callers
            ),
            None => String::new(),
        };
        let file = self.dir.join(format!("{name}.bin"));
        let text = format!(
            "snapshot:   {}\n\
             vector:     {}\n\
             mode:       {}\n\
             RIP:        {}\n\
             CR2:        {}\n\
             error code: {}\n\
             {}\
             registers:  {}\n\
             input:      {} ({} bytes)\n\
             {}{}\
             \n\
             cargo run --bin qemu-fuzz -- {} --replay {}\n",
            self.snapshot,
            vector,
            crash.mode,
            crash.rip,
            crash.cr2,
            crash.error_code,
            fatal,
            details.registers,
            file.display(),
            input.len(),
            block("source:", &source),
            block("report:", &details.report),
            self.snapshot,
            file.display(),
        );
        let failed = |e| SaveError::Disk(format!("cannot save a crash to {}: {e}", file.display()));
        fs::create_dir_all(&self.dir).map_err(failed)?;
        fs::write(&file, input).map_err(failed)?;
        fs::write(file.with_extension("txt"), text).map_err(failed)?;
        self.saved += 1;
        Ok(SavedCrash { file, source })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LINE: &str =
        "[CRASH] Worker #1 (iter #7) vec=#14 RIP=0x401a CR2=0xdeadc0de ERR=0x6 MODE=user";

    #[test]
    fn input_survives_only_if_complete() {
        assert_eq!(parse_input("input (3 bytes): 00ff7f"), Some(vec![0, 0xFF, 0x7F]));
        assert_eq!(parse_input("input (0 bytes): "), Some(vec![]));
        for damaged in ["input (3 bytes): 00ff7", "input (3 bytes): 00fg7f", "input", "input (2 bytes): é1"] {
            assert_eq!(parse_input(damaged), None, "{damaged}");
        }
    }

    /// Pass the line that completes a crash, and return the file with the input.
    fn crash_file(saver: &mut CrashSaver, line: &str) -> PathBuf {
        match saver.line(line).unwrap() {
            Some(Saved::Crash(saved)) => saved.file,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn saves_hangs_memory_use_and_new_inputs() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join(format!("target/waste_test_{}", std::process::id()));
        let mut saver =
            CrashSaver::new(&root, Path::new("t.bhs"), "--demo".into(), Symbols::default());
        for (gap, name) in [
            ("hang: the cycle budget ran out at RIP=0x1234: a loop", "hang-0x1234.bin"),
            ("hang: the guest went idle, RIP=0x99; it waits", "hang-0x99.bin"),
            ("memory: the run wrote to more than 2048 pages, RIP=0x5; raise", "memory-0x5.bin"),
        ] {
            assert_eq!(saver.line(&format!("[GAP] {gap}")), Ok(None));
            let file = saver.dir().join(name);
            assert_eq!(saver.line("[GAP] input (1 bytes): 41"), Ok(Some(Saved::Waste(file.clone()))));
            assert_eq!(fs::read(&file).unwrap(), b"A");
            assert!(fs::read_to_string(file.with_extension("txt")).unwrap().contains(gap));
        }
        // Other gaps come from the snapshot, not from the target.
        assert_eq!(saver.line("[GAP] missing page GPA=0x1000 first RIP=0x5: x"), Ok(None));
        assert_eq!(saver.line("[GAP] input (1 bytes): 41"), Ok(None));

        for input in ["(1 bytes): 41", "(1 bytes): 42", "(1 bytes): 41"] {
            assert_eq!(saver.line(&format!("[CORPUS] input {input}")), Ok(Some(Saved::Corpus)));
        }
        assert!(saver.line("[CORPUS] input (2 bytes): 41").is_err());
        assert_eq!(fs::read_dir(saver.corpus_dir()).unwrap().count(), 2);
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn saves_one_pair_of_files_per_crash() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join(format!("target/crash_test_{}", std::process::id()));
        let mut saver = CrashSaver::new(
            &root,
            Path::new("/snaps/my_target.bhs"),
            "--snapshot /snaps/my_target.bhs".into(),
            Symbols::default(),
        );
        assert_eq!(saver.line("[FUZZ-STATS] execs=1"), Ok(None));
        assert_eq!(saver.line(LINE), Ok(None));
        assert_eq!(saver.line("[CRASH] regs RAX=0x1 CR3=0x2"), Ok(None));
        // Nothing in a report may look like a line of the fuzzing OS.
        assert_eq!(saver.line("[CRASH] report | input (1 bytes): 00"), Ok(None));
        let file = crash_file(&mut saver, "[CRASH] input (2 bytes): 5542");
        // An input without a crash before it belongs to nothing.
        assert_eq!(saver.line("[CRASH] input (2 bytes): 5542"), Ok(None));
        let input = fs::read(&file).unwrap();
        let text = fs::read_to_string(file.with_extension("txt")).unwrap();
        let damaged = saver.line(LINE).and_then(|_| saver.line("[CRASH] input (2 bytes): 55"));
        fs::remove_dir_all(&root).unwrap();

        assert_eq!(input, b"UB");
        assert!(file.ends_with("target/crashes/my_target/user-vec14-0x401a.bin"));
        for expected in ["snapshot:   --snapshot /snaps/my_target.bhs", "14 (page fault)", "0xdeadc0de", "RAX=0x1", "0x6", "report:\n  input (1 bytes): 00\n"] {
            assert!(text.contains(expected), "{expected} is missing from:\n{text}");
        }
        assert!(damaged.is_err());
        assert_eq!(saver.saved(), 1);
    }

    #[test]
    fn keeps_failures_with_different_callers_apart() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join(format!("target/fatal_test_{}", std::process::id()));
        let mut saver = CrashSaver::new(&root, Path::new("t.bhs"), "--demo".into(), Symbols::default());
        let mut save = |callers: &str| {
            let crash = "[CRASH] Worker #0 (iter #1) vec=none RIP=0x10 CR2=0x0 ERR=0x0 \
                         MODE=user FAILED=abort@0x99 CODE=0x6";
            for line in [crash, callers] {
                assert_eq!(saver.line(line), Ok(None));
            }
            crash_file(&mut saver, "[CRASH] input (1 bytes): 00")
        };
        let [a, b, again] =
            ["[CRASH] callers 0x10 0x20", "[CRASH] callers 0x10 0x30", "[CRASH] callers 0x10 0x20"]
                .map(&mut save);
        let text = fs::read_to_string(a.with_extension("txt")).unwrap();
        fs::remove_dir_all(&root).unwrap();
        assert!(a.file_name().unwrap().to_string_lossy().starts_with("user-abort-0x10-"), "{a:?}");
        assert_ne!(a, b);
        assert_eq!(a, again);
        for expected in ["vector:     none", "abort@0x99 (code 0x6)", "callers:    0x10 0x20"] {
            assert!(text.contains(expected), "{expected} is missing from:\n{text}");
        }
    }
}
