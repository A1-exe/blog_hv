//! Finds the source lines behind guest addresses, with the programs that a snapshot
//! carries and `addr2line` on this computer.

use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

use hypervisor::svm::{records::RecordKind, static_snapshot::StaticSnapshotView};

/// Where a program or driver sits in memory, according to its file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Layout {
    /// Address that the file's own symbols start from.
    link_base: u64,
    size: u64,
    /// Whether the file is a Linux kernel module, whose symbols count from `.text`.
    relocatable: bool,
}

/// Number of `size` bytes at `at`.
fn number(file: &[u8], at: usize, size: usize) -> Option<u64> {
    let mut bytes = [0; 8];
    bytes[..size].copy_from_slice(file.get(at..at.checked_add(size)?)?);
    Some(u64::from_le_bytes(bytes))
}

/// Read the layout from an ELF or PE file.
fn read_layout(file: &[u8]) -> Option<Layout> {
    let n = |at: u64, size| number(file, usize::try_from(at).ok()?, size);
    if file.starts_with(b"MZ") {
        let optional = n(0x3C, 4)? + 24;
        return Some(Layout {
            link_base: n(optional + 24, 8)?,
            size: n(optional + 56, 4)?,
            relocatable: false,
        });
    }
    if !file.starts_with(b"\x7FELF\x02\x01") {
        return None;
    }
    const RELOCATABLE: u64 = 1;
    if n(0x10, 2)? == RELOCATABLE {
        let (headers, entry, count) = (n(0x28, 8)?, n(0x3A, 2)?, n(0x3C, 2)?);
        let names = n(headers + n(0x3E, 2)? * entry + 0x18, 8)?;
        let text = (0..count).map(|i| headers + i * entry).find(|&header| {
            let name = n(header, 4).and_then(|name| usize::try_from(names + name).ok());
            name.and_then(|at| file.get(at..)).is_some_and(|name| name.starts_with(b".text\0"))
        })?;
        return Some(Layout { link_base: 0, size: n(text + 0x20, 8)?, relocatable: true });
    }
    const LOAD: u64 = 1;
    let (headers, entry, count) = (n(0x20, 8)?, n(0x36, 2)?, n(0x38, 2)?);
    let segments = (0..count)
        .map(|i| headers + i * entry)
        .filter(|&header| n(header, 4) == Some(LOAD))
        .map(|header| Some((n(header + 0x10, 8)?, n(header + 0x28, 8)?)))
        .collect::<Option<Vec<_>>>()?;
    let start = segments.iter().map(|(va, _)| va & !0xFFF).min()?;
    let end = segments.iter().map(|(va, size)| va.saturating_add(*size)).max()?;
    Some(Layout { link_base: start, size: end - start, relocatable: false })
}

/// Encode a `RecordKind::Module` record. `base` is where the guest loaded `file`, or the
/// address of `.text` for a Linux kernel module.
pub fn encode_module(base: u64, file: &[u8]) -> Result<Vec<u8>, String> {
    read_layout(file).ok_or("it is neither a 64-bit ELF nor a PE file")?;
    Ok([&base.to_le_bytes(), file].concat())
}

struct Module {
    base: u64,
    layout: Layout,
    file: PathBuf,
}

/// The programs and drivers that a snapshot carries.
#[derive(Default)]
pub struct Symbols {
    modules: Vec<Module>,
}

impl Symbols {
    /// Unpack the snapshot's programs into `dir`.
    pub fn unpack(view: &StaticSnapshotView, dir: &Path) -> Result<Self, String> {
        let mut modules = Vec::new();
        for (i, record) in view.extra().all(RecordKind::Module).enumerate() {
            let Some((base, bytes)) = record.split_first_chunk::<8>() else { continue };
            let Some(layout) = read_layout(bytes) else { continue };
            let file = dir.join(format!("module-{i}"));
            fs::write(&file, bytes).map_err(|e| format!("{}: {e}", file.display()))?;
            modules.push(Module { base: u64::from_le_bytes(*base), layout, file });
        }
        Ok(Self { modules })
    }

    /// Return `<function> at <file>:<line>` for an address, if a program contains it.
    /// Inlined functions follow with their callers. `after_call` tells that the address
    /// is a return address.
    pub fn locate(&self, address: u64, after_call: bool) -> Option<String> {
        let address = address.wrapping_sub(u64::from(after_call));
        let module = self.modules.iter().find(|module| {
            (module.base..module.base + module.layout.size).contains(&address)
        })?;
        module.source(&format!("{:#x}", address - module.base + module.layout.link_base))
    }

    /// Like `locate`, for a place that a Linux kernel names as `<function>+0x<offset>`.
    /// Returns `None` for any other text.
    pub fn locate_name(&self, place: &str) -> Option<String> {
        // The guest wrote this text, and `addr2line` must not take it for an option.
        is_place(place).then_some(())?;
        self.modules.iter().filter(|m| m.layout.relocatable).find_map(|m| m.source(place))
    }
}

impl Module {
    /// Ask `addr2line` about a place in the file.
    fn source(&self, place: &str) -> Option<String> {
        let mut tool = Command::new("addr2line");
        tool.args(["-C", "-f", "-i", "-p", "-e"]).arg(&self.file);
        if self.layout.relocatable {
            tool.args(["-j", ".text"]);
        }
        let output = tool.arg(place).output().ok()?;
        let text = String::from_utf8_lossy(&output.stdout);
        let lines: Vec<&str> = text
            .lines()
            .map(|line| line.split(" (discriminator").next().unwrap_or(line).trim())
            .map(|line| line.trim_end_matches(" at ??:?").trim_end_matches(" at ??:0"))
            .filter(|line| !line.is_empty() && !line.starts_with("??"))
            .collect();
        (!lines.is_empty()).then(|| lines.join(" "))
    }
}

/// Whether `place` reads `<function>+0x<offset>`.
fn is_place(place: &str) -> bool {
    place.split_once("+0x").is_some_and(|(function, offset)| {
        !function.is_empty()
            && function.chars().all(|c| c.is_ascii_alphanumeric() || "_.".contains(c))
            && !offset.is_empty()
            && offset.chars().all(|c| c.is_ascii_hexdigit())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_only_a_function_with_an_offset() {
        assert!(is_place("parse_packet.cold+0x9e0"));
        for bad in ["", "parse", "+0x9", "parse+0x", "-e+0x9", "parse+0x9 -e", "a b+0x9"] {
            assert!(!is_place(bad), "{bad}");
        }
    }

    #[test]
    fn reads_layouts_of_programs_and_drivers() {
        let this = fs::read("/proc/self/exe").unwrap();
        let layout = read_layout(&this).unwrap();
        assert_eq!((layout.link_base, layout.relocatable), (0, false));
        assert!(layout.size > 4096);

        let mut pe = vec![0; 0x200];
        pe[..2].copy_from_slice(b"MZ");
        pe[0x3C] = 0x80;
        pe[0x80 + 24 + 24..][..8].copy_from_slice(&0x1_4000_0000u64.to_le_bytes());
        pe[0x80 + 24 + 56..][..4].copy_from_slice(&0x9000u32.to_le_bytes());
        let layout = Layout { link_base: 0x1_4000_0000, size: 0x9000, relocatable: false };
        assert_eq!(read_layout(&pe), Some(layout));

        for bad in [&b"MZ"[..], b"\x7FELF\x02\x01", b"text", b""] {
            assert_eq!(read_layout(bad), None);
            assert!(encode_module(0, bad).is_err());
        }
    }

    #[test]
    fn finds_this_function_s_source_line() {
        let file = PathBuf::from("/proc/self/exe");
        let layout = read_layout(&fs::read(&file).unwrap()).unwrap();
        // The kernel lists the program's own mapping first.
        let maps = fs::read_to_string("/proc/self/maps").unwrap();
        let base = u64::from_str_radix(maps.split('-').next().unwrap(), 16).unwrap();
        // `addr2line` runs as another process, so it needs a real path.
        let file = fs::read_link(file).unwrap();
        let symbols = Symbols { modules: vec![Module { base, layout, file }] };
        let here = read_layout as *const () as u64;
        let line = symbols.locate(here, false).unwrap();
        assert!(line.contains("read_layout at ") && line.contains("symbols.rs:"), "{line}");
        assert_eq!(symbols.locate(base + layout.size, false), None);
    }
}
