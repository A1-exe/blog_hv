//! Memory-mapped files, so tools can handle guests larger than host RAM.

use std::{
    fs::File,
    io::{self, Write},
    ops::Deref,
    os::fd::AsRawFd,
    path::Path,
};

/// Read-only bytes backed by one or more files on disk.
pub struct Mapped {
    base: *mut u8,
    len: usize,
}

// SAFETY: the mapping is private and read-only, and `Mapped` owns it.
unsafe impl Send for Mapped {}
unsafe impl Sync for Mapped {}

impl Mapped {
    /// Reserve `len` bytes of address space for `map_at` calls.
    pub fn reserve(len: usize) -> io::Result<Self> {
        // SAFETY: an anonymous mapping at an address the kernel picks.
        let base = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len.max(1),
                libc::PROT_READ,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE,
                -1,
                0,
            )
        };
        if base == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            base: base.cast(),
            len,
        })
    }

    /// Map all of `file`, which must hold exactly `len` bytes, at `offset`.
    /// `offset` must be a multiple of 4096.
    pub fn map_at(&mut self, offset: usize, file: &File, len: usize) -> io::Result<()> {
        let fits = offset.checked_add(len).is_some_and(|end| end <= self.len);
        if !fits || offset % 4096 != 0 || file.metadata()?.len() != len as u64 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        if len == 0 {
            return Ok(());
        }
        // SAFETY: the range lies inside the reservation this value owns.
        let at = unsafe {
            libc::mmap(
                self.base.add(offset).cast(),
                len,
                libc::PROT_READ,
                libc::MAP_PRIVATE | libc::MAP_FIXED,
                file.as_raw_fd(),
                0,
            )
        };
        if at == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Map one whole file.
    pub fn open(path: &Path) -> io::Result<Self> {
        let file = File::open(path)?;
        let len = usize::try_from(file.metadata()?.len()).map_err(io::Error::other)?;
        let mut map = Self::reserve(len)?;
        map.map_at(0, &file, len)?;
        Ok(map)
    }
}

impl Deref for Mapped {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        // SAFETY: the reservation covers `len` readable bytes for this lifetime.
        unsafe { std::slice::from_raw_parts(self.base, self.len) }
    }
}

impl Drop for Mapped {
    fn drop(&mut self) {
        // SAFETY: this value owns the whole reservation.
        unsafe { libc::munmap(self.base.cast(), self.len.max(1)) };
    }
}

/// Bytes a large copy may hold in the page cache before it waits for the disk.
const FLUSH_INTERVAL: usize = 64 << 20;

/// Write `file`'s data to disk and drop it from the page cache.
///
/// Without this, a multi-gigabyte write fills RAM with unwritten pages, and
/// `systemd-oomd` may kill the whole session.
pub fn flush_and_drop_cache(file: &File) -> io::Result<()> {
    file.sync_data()?;
    // SAFETY: plain system call on an open descriptor. It is only a hint.
    unsafe { libc::posix_fadvise(file.as_raw_fd(), 0, 0, libc::POSIX_FADV_DONTNEED) };
    Ok(())
}

/// Writes to a file while keeping little of it in memory.
pub struct BoundedWriter {
    file: File,
    pending: usize,
}

impl BoundedWriter {
    pub fn new(file: File) -> Self {
        Self { file, pending: 0 }
    }
}

impl Write for BoundedWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let n = self.file.write(&data[..data.len().min(FLUSH_INTERVAL)])?;
        release(&data[..n]);
        self.pending += n;
        if self.pending >= FLUSH_INTERVAL {
            self.flush()?;
        }
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.pending = 0;
        flush_and_drop_cache(&self.file)
    }
}

/// Tell the kernel that whole pages of `data` can leave memory soon. The
/// contents stay valid, whether `data` is a file mapping or heap memory.
pub fn release(data: &[u8]) {
    let start = (data.as_ptr() as usize).next_multiple_of(4096);
    let end = (data.as_ptr() as usize + data.len()) & !4095;
    if end - start.min(end) >= 1 << 20 {
        // SAFETY: `MADV_COLD` never changes contents, and errors are harmless.
        unsafe { libc::madvise(start as *mut _, end - start, libc::MADV_COLD) };
    }
}

/// Free bytes on the filesystem that holds `dir`.
pub fn free_space(dir: &Path) -> io::Result<u64> {
    use std::os::unix::ffi::OsStrExt;
    let path = std::ffi::CString::new(dir.as_os_str().as_bytes()).map_err(io::Error::other)?;
    // SAFETY: `stat` is plain data, and `path` is a valid C string.
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(path.as_ptr(), &mut stat) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(stat.f_bavail as u64 * stat.f_frsize as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_writer_keeps_every_byte() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        let path = dir.join(format!("bounded_test_{}", std::process::id()));
        let data: Vec<u8> = (0..FLUSH_INTERVAL + 12345).map(|i| (i / 777) as u8).collect();
        let mut out = BoundedWriter::new(File::create(&path).unwrap());
        out.write_all(&data).unwrap();
        out.flush().unwrap();
        let same = *Mapped::open(&path).unwrap() == *data;
        std::fs::remove_file(&path).unwrap();
        assert!(same);
    }

    #[test]
    fn joins_files_into_one_slice() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        let path = dir.join(format!("mapped_test_{}", std::process::id()));
        std::fs::write(&path, vec![7u8; 4096]).unwrap();
        let file = File::open(&path).unwrap();
        std::fs::remove_file(&path).unwrap();

        let mut map = Mapped::reserve(3 * 4096).unwrap();
        map.map_at(4096, &file, 4096).unwrap();
        assert_eq!((map[4095], map[4096], map[8191], map[8192]), (0, 7, 7, 0));
        assert!(map.map_at(8192, &file, 8192).is_err());
        assert!(map.map_at(3 * 4096, &file, 4096).is_err());
        assert!(free_space(&dir).unwrap() > 0);
    }
}
