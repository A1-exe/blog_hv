//! Seed files and dictionaries for the fuzzer.

use std::{fs, path::Path};

use hypervisor::svm::corpus::MAX_CORPUS;

/// Seeds that the fuzzer takes. The rest of its corpus stays free for inputs it finds.
pub const MAX_SEEDS: usize = MAX_CORPUS / 2;

/// Seed files of a directory.
pub struct Seeds {
    pub inputs: Vec<Vec<u8>>,
    /// Files that are empty or longer than the limit.
    pub unusable: usize,
    /// Files beyond [`MAX_SEEDS`].
    pub surplus: usize,
}

/// Read every file in `dir` that holds 1 to `limit` bytes, the shortest first.
/// Subdirectories and hidden files do not count.
pub fn read_seeds(dir: &Path, limit: usize) -> Result<Seeds, String> {
    let failed = |e| format!("{}: {e}", dir.display());
    let mut found = Seeds { inputs: Vec::new(), unusable: 0, surplus: 0 };
    for entry in fs::read_dir(dir).map_err(failed)? {
        let path = entry.map_err(failed)?.path();
        let hidden = path.file_name().is_some_and(|name| name.as_encoded_bytes()[0] == b'.');
        let Some(size) = fs::metadata(&path).ok().filter(|m| m.is_file() && !hidden).map(|m| m.len())
        else {
            continue;
        };
        if size == 0 || size > limit as u64 {
            found.unusable += 1;
            continue;
        }
        found.inputs.push(fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?);
    }
    if found.inputs.is_empty() {
        return Err(format!("{} has no file of 1 to {limit} bytes", dir.display()));
    }
    found.inputs.sort_by(|a, b| (a.len(), a).cmp(&(b.len(), b)));
    found.inputs.dedup();
    found.surplus = found.inputs.len().saturating_sub(MAX_SEEDS);
    found.inputs.truncate(MAX_SEEDS);
    Ok(found)
}

/// Read a dictionary in the format that AFL and libFuzzer use. Each line holds a token,
/// such as `"IHDR"` or `magic="\x89PNG"`. Lines that start with `#` are comments.
pub fn read_dictionary(text: &str) -> Result<Vec<Vec<u8>>, String> {
    let mut tokens = Vec::new();
    for (number, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let token = quoted(line).and_then(unescape).filter(|token| !token.is_empty());
        tokens.push(token.ok_or_else(|| format!("line {}: expected \"token\" or name=\"token\"", number + 1))?);
    }
    Ok(tokens)
}

/// Return what stands between the quotes of `"token"` or `name="token"`.
fn quoted(line: &str) -> Option<&str> {
    let (name, rest) = line.split_once('"')?;
    (name.is_empty() || name.trim_end().ends_with('=')).then_some(rest)?.strip_suffix('"')
}

/// Replace `\\`, `\"`, and `\x41`.
fn unescape(text: &str) -> Option<Vec<u8>> {
    let mut bytes = Vec::new();
    let mut rest = text.as_bytes();
    while let [first, tail @ ..] = rest {
        let (byte, next) = match (first, tail) {
            (b'\\', [byte @ (b'\\' | b'"'), tail @ ..]) => (*byte, tail),
            (b'\\', [b'x', high, low, tail @ ..]) => {
                let digit = |b: &u8| (*b as char).to_digit(16);
                ((digit(high)? * 16 + digit(low)?) as u8, tail)
            }
            (b'\\' | b'"', _) => return None,
            _ => (*first, tail),
        };
        bytes.push(byte);
        rest = next;
    }
    Some(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dictionary_follows_the_common_format() {
        let text = "# PNG\n\nmagic=\"\\x89PNG\"\n \"IHDR\" \nquote@2 = \"a\\\"b\\\\\"\n";
        let tokens: [&[u8]; 3] = [b"\x89PNG", b"IHDR", b"a\"b\\"];
        assert_eq!(read_dictionary(text).unwrap(), tokens);
        for bad in ["IHDR", "\"", "\"\"", "\"a", "x\"a\"", "\"\\x4\"", "\"\\n\"", "\"a\"b\""] {
            let error = read_dictionary(&format!("#\n{bad}")).unwrap_err();
            assert!(error.starts_with("line 2:"), "{bad}: {error}");
        }
    }

    #[test]
    fn seeds_come_shortest_first_and_fit_the_snapshot() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join(format!("target/seed_test_{}", std::process::id()));
        fs::create_dir_all(dir.join("subdirectory")).unwrap();
        assert!(read_seeds(&dir, 4).is_err());
        for (name, data) in
            [("a", "4444"), ("b", "1"), ("c", "55555"), ("d", ""), (".e", "e"), ("f", "1")]
        {
            fs::write(dir.join(name), data).unwrap();
        }
        let found = read_seeds(&dir, 4).unwrap();
        assert_eq!(found.inputs, [&b"1"[..], b"4444"]);
        assert_eq!((found.unusable, found.surplus), (2, 0));
        for i in 0..MAX_SEEDS {
            fs::write(dir.join(i.to_string()), format!("{i:04}")).unwrap();
        }
        let found = read_seeds(&dir, 4).unwrap();
        assert_eq!((found.inputs.len(), found.surplus), (MAX_SEEDS, 2));
        fs::remove_dir_all(&dir).unwrap();
        assert!(read_seeds(&dir, 4).is_err());
    }
}
