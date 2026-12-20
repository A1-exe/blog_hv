//! A small web server for the files of a network boot.
//!
//! It serves the files in one directory, without subdirectories, to anyone who asks. It
//! has no login and no encryption, so it belongs on an isolated network.

use std::{
    fs::File,
    io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write},
    net::{TcpListener, TcpStream},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
    time::Duration,
};

/// Connections at one time. Firmware opens one.
const MAX_CONNECTIONS: usize = 32;
/// Longest request, with all its headers.
const MAX_REQUEST: u64 = 16 * 1024;

struct Request {
    file: String,
    /// `GET` wants the content, and `HEAD` only its size.
    content: bool,
    range: Option<(u64, Option<u64>)>,
    keep_open: bool,
}

/// Read a range like `bytes=0-99` or `bytes=100-`. A server may ignore any other kind.
fn parse_range(value: &str) -> Option<(u64, Option<u64>)> {
    let (first, last) = value.trim().strip_prefix("bytes=")?.split_once('-')?;
    let last = if last.is_empty() { None } else { Some(last.parse().ok()?) };
    Some((first.parse().ok()?, last))
}

/// Read one request. Returns `None` at the end of the connection.
fn read_request(stream: &mut impl BufRead) -> io::Result<Option<Request>> {
    let bad = |what| io::Error::new(io::ErrorKind::InvalidData, what);
    let mut lines = stream.take(MAX_REQUEST).lines();
    let Some(first) = lines.next().transpose()? else { return Ok(None) };
    let mut words = first.split(' ');
    let (method, target, version) = (words.next(), words.next(), words.next());
    let content = match method {
        Some("GET") => true,
        Some("HEAD") => false,
        _ => return Err(bad("unknown request")),
    };
    // Some firmware sends the whole address.
    let path = target.ok_or(bad("no file name"))?;
    let path = match path.strip_prefix("http://") {
        Some(rest) => rest.split_once('/').map_or("", |(_, path)| path),
        None => path.strip_prefix('/').ok_or(bad("bad file name"))?,
    };
    let mut request = Request {
        file: path.into(),
        content,
        range: None,
        keep_open: version == Some("HTTP/1.1"),
    };
    for line in lines {
        let line = line?;
        if line.is_empty() {
            return Ok(Some(request));
        }
        let Some((name, value)) = line.split_once(':') else { continue };
        if name.eq_ignore_ascii_case("range") {
            request.range = parse_range(value);
        } else if name.eq_ignore_ascii_case("connection") {
            request.keep_open = !value.trim().eq_ignore_ascii_case("close");
        }
    }
    Err(bad("incomplete request"))
}

/// Open a file in `dir`. The name must not lead to any other directory.
fn open(dir: &Path, name: &str) -> Option<(File, u64)> {
    let plain = name.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c));
    if !plain || name.is_empty() || name.starts_with('.') {
        return None;
    }
    let file = File::open(dir.join(name)).ok()?;
    let info = file.metadata().ok()?;
    info.is_file().then_some((file, info.len()))
}

fn answer(dir: &Path, request: &Request, out: &mut impl Write) -> io::Result<()> {
    let Some((mut file, size)) = open(dir, &request.file) else {
        return out.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n");
    };
    let (start, end) = match request.range {
        Some((first, _)) if first >= size => {
            return write!(
                out,
                "HTTP/1.1 416 Range Not Satisfiable\r\nContent-Range: bytes */{size}\r\n\
                 Content-Length: 0\r\n\r\n"
            );
        }
        Some((first, last)) => {
            let end = last.map_or(size, |last| last.saturating_add(1).min(size)).max(first);
            write!(
                out,
                "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {first}-{}/{size}\r\n",
                end.saturating_sub(1)
            )?;
            (first, end)
        }
        None => {
            out.write_all(b"HTTP/1.1 200 OK\r\n")?;
            (0, size)
        }
    };
    write!(
        out,
        "Content-Type: application/octet-stream\r\nAccept-Ranges: bytes\r\n\
         Content-Length: {}\r\n\r\n",
        end - start
    )?;
    if request.content {
        file.seek(SeekFrom::Start(start))?;
        let sent = io::copy(&mut file.take(end - start), out)?;
        if sent != end - start {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
    }
    out.flush()
}

fn serve_client(dir: &Path, stream: TcpStream) -> io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(120)))?;
    stream.set_write_timeout(Some(Duration::from_secs(60)))?;
    stream.set_nodelay(true)?;
    let mut input = BufReader::new(stream.try_clone()?);
    let mut output = stream;
    while let Some(request) = read_request(&mut input)? {
        answer(dir, &request, &mut output)?;
        if !request.keep_open {
            break;
        }
    }
    Ok(())
}

/// Serve the files in `dir` until the program ends.
pub fn start(listener: TcpListener, dir: PathBuf) {
    let open = Arc::new(AtomicUsize::new(0));
    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            if open.fetch_add(1, Ordering::Relaxed) >= MAX_CONNECTIONS {
                open.fetch_sub(1, Ordering::Relaxed);
                continue; // this closes the connection
            }
            let (dir, open) = (dir.clone(), Arc::clone(&open));
            thread::spawn(move || {
                // A machine that loses its connection asks again.
                let _ = serve_client(&dir, stream);
                open.fetch_sub(1, Ordering::Relaxed);
            });
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ask(dir: &Path, request: &str) -> String {
        let mut out = Vec::new();
        let mut input = request.as_bytes();
        while let Ok(Some(request)) = read_request(&mut input) {
            answer(dir, &request, &mut out).unwrap();
        }
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn serves_files_and_ranges_from_one_directory() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join(format!("target/web_test_{}", std::process::id()));
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(dir.join("a.bin"), "0123456789").unwrap();
        let get = |path: &str, header: &str| ask(&dir, &format!("GET {path} HTTP/1.1\r\n{header}\r\n"));

        let whole = get("/a.bin", "");
        assert!(whole.starts_with("HTTP/1.1 200 OK\r\n") && whole.ends_with("\r\n\r\n0123456789"), "{whole}");
        assert_eq!(get("http://10.0.2.2:80/a.bin", ""), whole);
        for (range, part, text) in [
            ("bytes=2-4", "bytes 2-4/10", "234"),
            ("bytes=8-", "bytes 8-9/10", "89"),
            ("bytes=8-99", "bytes 8-9/10", "89"),
        ] {
            let answer = get("/a.bin", &format!("range: {range}\r\n"));
            assert!(answer.starts_with("HTTP/1.1 206 "), "{answer}");
            assert!(answer.contains(&format!("Content-Range: {part}\r\n")), "{answer}");
            assert!(answer.contains(&format!("Content-Length: {}\r\n", text.len())), "{answer}");
            assert!(answer.ends_with(&format!("\r\n\r\n{text}")), "{answer}");
        }
        assert!(get("/a.bin", "Range: bytes=10-\r\n").starts_with("HTTP/1.1 416 "));
        assert!(get("/a.bin", "Range: lines=1-2\r\n").starts_with("HTTP/1.1 200 "));
        let head = ask(&dir, "HEAD /a.bin HTTP/1.1\r\n\r\n");
        assert!(head.contains("Content-Length: 10\r\n") && head.ends_with("\r\n\r\n"), "{head}");
        for path in ["/", "/sub", "/../Cargo.toml", "/.hidden", "/sub/../a.bin", "/%2e%2e/x", "//etc/passwd"] {
            assert!(get(path, "").starts_with("HTTP/1.1 404 "), "{path}");
        }
        // Two requests in one connection, and then garbage.
        let both = ask(&dir, "GET /a.bin HTTP/1.1\r\n\r\nGET /a.bin HTTP/1.1\r\n\r\nnoise\r\n\r\n");
        assert_eq!(both.matches("0123456789").count(), 2);
        assert_eq!(ask(&dir, "GET /a.bin HTTP/1.1\r\nHost: x"), "");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
