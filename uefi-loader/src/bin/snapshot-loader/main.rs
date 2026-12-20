//! `snapshot-loader.efi`: read a raw `.bhs` snapshot of any size into RAM, then
//! start the regular bootloader, which loads the fuzzing OS.
//!
//! The snapshot sits directly on a GPT partition or a whole disk, without a
//! filesystem. This program reads it through the firmware's own block drivers,
//! so it supports every disk the firmware can boot from.
//!
//! In a network boot, it downloads the snapshot and an image of the boot disk from a web
//! server instead, and registers the image as a RAM disk.

#![no_std]
#![no_main]

mod http;

use core::{
    ffi::c_void,
    fmt::{self, Write},
    mem::size_of,
    panic::PanicInfo,
    ptr,
};

use hypervisor::svm::{
    preload::{
        NETBOOT_LIST, NETBOOT_SERVER_LEN, NETBOOT_SERVER_MARKER, NetbootFile, PRELOAD_DATA_TYPE,
        PRELOAD_MAGIC, PRELOAD_MANIFEST_PAGES, PRELOAD_MANIFEST_TYPE, PreloadManifest,
    },
    records::{RUN_CONFIG_FILE, RUN_CONFIG_MAX},
    static_snapshot::{
        STATIC_SNAPSHOT_MAGIC, STATIC_SNAPSHOT_MIN_VERSION, STATIC_SNAPSHOT_VERSION,
        StaticRamRegion, StaticSnapshotHeader,
    },
};
use r_efi::{
    efi::{self, BootServices, Handle, Status, SystemTable},
    protocols::{
        block_io, device_path, file, loaded_image, simple_file_system, simple_text_output,
    },
};

use http::Server;
use sha2::{Digest, Sha256};

/// The bootloader crate's original loader, renamed by `mk-fuzz-disk`.
const NEXT_LOADER: &str = "\\efi\\boot\\bootloader.efi";

const PAGE: u64 = 4096;
const MIB: u64 = 1024 * 1024;
/// Chunk sizes: start large, and halve when firmware has no such free run.
const MAX_CHUNK: u64 = 1024 * MIB;
const MIN_CHUNK: u64 = 2 * MIB;
/// Bytes per firmware read call.
const READ_SIZE: u64 = 16 * MIB;

/// The web server of a network boot. `mk-fuzz-disk --netboot` writes its address behind
/// the marker. Without an address, this program looks for a disk.
static NETBOOT_SERVER: [u8; NETBOOT_SERVER_MARKER.len() + NETBOOT_SERVER_LEN] = {
    let mut field = [0; NETBOOT_SERVER_MARKER.len() + NETBOOT_SERVER_LEN];
    let mut i = 0;
    while i < NETBOOT_SERVER_MARKER.len() {
        field[i] = NETBOOT_SERVER_MARKER[i];
        i += 1;
    }
    field
};

struct Console(*mut simple_text_output::Protocol);

impl Write for Console {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        if self.0.is_null() {
            return Ok(());
        }
        for c in s.bytes() {
            let mut text = [0u16; 3];
            if c == b'\n' {
                text[0] = b'\r' as u16;
                text[1] = b'\n' as u16;
            } else {
                text[0] = c as u16;
            }
            unsafe { ((*self.0).output_string)(self.0, text.as_mut_ptr()) };
        }
        Ok(())
    }
}

/// One line of text.
struct Line {
    bytes: [u8; Self::SIZE],
    len: usize,
}

impl Line {
    const SIZE: usize = 160;

    const fn new() -> Self {
        Self { bytes: [0; Self::SIZE], len: 0 }
    }

    fn bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

impl Write for Line {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let room = self.bytes.get_mut(self.len..self.len + s.len()).ok_or(fmt::Error)?;
        room.copy_from_slice(s.as_bytes());
        self.len += s.len();
        Ok(())
    }
}

/// Firmware state shared by every step.
struct Firmware {
    bs: *mut BootServices,
    out: Console,
}

/// One block device that holds a snapshot.
struct Disk {
    io: *mut block_io::Protocol,
    media_id: u32,
    block_size: u64,
    len: u64,
}

/// Where the snapshot comes from.
enum Source<'a> {
    Disk(Disk),
    Web(&'a Server<'a>, NetbootFile<'a>),
}

impl Source<'_> {
    /// Size of the snapshot or of the disk that holds it.
    fn len(&self) -> u64 {
        match self {
            Self::Disk(disk) => disk.len,
            Self::Web(_, file) => file.len,
        }
    }

    /// Read `len` bytes at `offset`. Both must be multiples of 4096.
    fn read(&self, offset: u64, len: u64, dst: *mut u8) -> Result<(), &'static str> {
        match self {
            Self::Disk(disk) => disk.read(offset, len, dst),
            Self::Web(server, file) => server.fetch(file.name, offset, dst as u64, len),
        }
    }
}

impl Disk {
    /// Read `len` bytes at `offset`. Both must be multiples of the block size.
    fn read(&self, offset: u64, len: u64, dst: *mut u8) -> Result<(), &'static str> {
        let status = unsafe {
            ((*self.io).read_blocks)(
                self.io,
                self.media_id,
                offset / self.block_size,
                len as usize,
                dst as *mut c_void,
            )
        };
        if status == Status::SUCCESS {
            Ok(())
        } else {
            Err("the disk reported a read error")
        }
    }
}

impl Firmware {
    fn protocol<T>(&self, handle: Handle, guid: &efi::Guid) -> Option<*mut T> {
        let mut found: *mut c_void = ptr::null_mut();
        let status = unsafe {
            ((*self.bs).handle_protocol)(handle, guid as *const _ as *mut _, &mut found)
        };
        (status == Status::SUCCESS && !found.is_null()).then_some(found as *mut T)
    }

    fn alloc(&self, memory_type: u32, bytes: u64) -> Option<u64> {
        let mut addr = 0u64;
        let status = unsafe {
            ((*self.bs).allocate_pages)(
                efi::ALLOCATE_ANY_PAGES,
                memory_type,
                bytes.div_ceil(PAGE) as usize,
                &mut addr,
            )
        };
        (status == Status::SUCCESS).then_some(addr)
    }

    fn free(&self, addr: u64, bytes: u64) {
        unsafe { ((*self.bs).free_pages)(addr, bytes.div_ceil(PAGE) as usize) };
    }

    /// Device path bytes of `handle`, without the end node.
    fn path(&self, handle: Handle) -> &'static [u8] {
        self.protocol::<u8>(handle, &device_path::PROTOCOL_GUID).map_or(&[], path_bytes)
    }

    /// Path of the whole disk behind `handle`: its path minus a partition node.
    fn disk_path(&self, handle: Handle) -> &'static [u8] {
        let path = self.path(handle);
        let mut at = 0usize;
        while at < path.len() {
            if path[at] == device_path::TYPE_MEDIA
                && path[at + 1] == device_path::Media::SUBTYPE_HARDDRIVE
            {
                return &path[..at];
            }
            at += u16::from_le_bytes([path[at + 2], path[at + 3]]) as usize;
        }
        path
    }

    /// All handles with a protocol.
    fn handles(&self, guid: &efi::Guid) -> &'static [Handle] {
        let (mut count, mut handles) = (0usize, ptr::null_mut());
        let status = unsafe {
            ((*self.bs).locate_handle_buffer)(
                efi::BY_PROTOCOL,
                guid as *const _ as *mut _,
                ptr::null_mut(),
                &mut count,
                &mut handles,
            )
        };
        if status != Status::SUCCESS {
            return &[];
        }
        unsafe { core::slice::from_raw_parts(handles, count) }
    }

    /// Find the snapshot. Prefer the boot disk, so a stale snapshot elsewhere in
    /// the machine never wins over the one shipped with this loader.
    fn find_snapshot(&mut self, boot_device: Handle) -> Result<Source<'static>, &'static str> {
        let probe = self.alloc(efi::LOADER_DATA, PAGE).ok_or("out of memory")?;
        let boot_disk = self.disk_path(boot_device);
        let mut best: Option<Disk> = None;
        let mut matches = 0usize;
        for &handle in self.handles(&block_io::PROTOCOL_GUID) {
            let Some(io) = self.protocol::<block_io::Protocol>(handle, &block_io::PROTOCOL_GUID)
            else {
                continue;
            };
            let media = unsafe { &*(*io).media };
            let block_size = media.block_size as u64;
            if !media.media_present || block_size == 0 || PAGE % block_size != 0 {
                continue;
            }
            let disk = Disk {
                io,
                media_id: media.media_id,
                block_size,
                len: media.last_block.saturating_add(1).saturating_mul(block_size),
            };
            if disk.len < PAGE || disk.read(0, PAGE, probe as *mut u8).is_err() {
                continue;
            }
            let magic = unsafe { core::slice::from_raw_parts(probe as *const u8, 8) };
            if magic != STATIC_SNAPSHOT_MAGIC {
                continue;
            }
            matches += 1;
            let on_boot_disk = self.disk_path(handle) == boot_disk;
            if best.is_none() || on_boot_disk {
                best = Some(disk);
            }
            if on_boot_disk {
                break;
            }
        }
        self.free(probe, PAGE);
        if matches > 1 {
            let _ = writeln!(self.out, "Several disks hold snapshots; using the preferred one.");
        }
        best.map(Source::Disk).ok_or("no disk or partition starts with a .bhs snapshot")
    }

    /// Read the region table. Returns `(prefix length, image length)`.
    fn measure(&self, source: &Source) -> Result<(u64, u64), &'static str> {
        let header_len = (size_of::<StaticSnapshotHeader>() as u64).next_multiple_of(PAGE);
        let probe = self.alloc(efi::LOADER_DATA, header_len).ok_or("out of memory")?;
        source.read(0, header_len, probe as *mut u8)?;
        let header = unsafe { &*(probe as *const StaticSnapshotHeader) };
        if !(STATIC_SNAPSHOT_MIN_VERSION..=STATIC_SNAPSHOT_VERSION).contains(&header.version) {
            return Err("the snapshot uses an unsupported format version");
        }
        let count = header.region_count as usize;
        let prefix = header.prefix_size();
        self.free(probe, header_len);
        let prefix = prefix
            .filter(|&prefix| prefix <= source.len())
            .ok_or("the snapshot header is corrupt")?;

        let table = self.alloc(efi::LOADER_DATA, prefix).ok_or("out of memory")?;
        read_range(source, 0, prefix, table)?;
        let mut total = prefix;
        for i in 0..count {
            let at = size_of::<StaticSnapshotHeader>() + i * size_of::<StaticRamRegion>();
            let region =
                unsafe { ptr::read_unaligned((table as *const u8).add(at) as *const StaticRamRegion) };
            if !region.is_zero_filled() {
                total = total.max(region.data_offset.saturating_add(region.size));
            }
        }
        self.free(table, prefix);
        if total > source.len() || total % PAGE != 0 {
            return Err("the disk holds only part of the snapshot");
        }
        Ok((prefix, total))
    }

    /// Read the run configuration from the volume this program came from, if it has one.
    /// Returns its address and length.
    fn load_config(&self, device: Handle) -> Result<Option<(u64, u64)>, &'static str> {
        const FAILED: &str = "cannot read the run configuration";
        let Some(volume) =
            self.protocol::<simple_file_system::Protocol>(device, &simple_file_system::PROTOCOL_GUID)
        else {
            return Ok(None);
        };
        let mut name = [0u16; RUN_CONFIG_FILE.len() + 1];
        for (wide, b) in name.iter_mut().zip(RUN_CONFIG_FILE.bytes()) {
            *wide = b as u16;
        }
        let mut root: *mut file::Protocol = ptr::null_mut();
        let mut cfg: *mut file::Protocol = ptr::null_mut();
        unsafe {
            if ((*volume).open_volume)(volume, &mut root) != Status::SUCCESS {
                return Err(FAILED);
            }
            let status = ((*root).open)(root, &mut cfg, name.as_mut_ptr(), file::MODE_READ, 0);
            ((*root).close)(root);
            if status == Status::NOT_FOUND {
                return Ok(None);
            }
            // Position `u64::MAX` means the end of the file.
            let mut len = 0u64;
            if status != Status::SUCCESS
                || ((*cfg).set_position)(cfg, u64::MAX) != Status::SUCCESS
                || ((*cfg).get_position)(cfg, &mut len) != Status::SUCCESS
                || ((*cfg).set_position)(cfg, 0) != Status::SUCCESS
            {
                return Err(FAILED);
            }
            if len == 0 || len > RUN_CONFIG_MAX as u64 {
                return Err("the run configuration is empty or too large");
            }
            let addr = self.alloc(PRELOAD_DATA_TYPE, len).ok_or("out of memory")?;
            let mut done = 0;
            while done < len {
                let mut n = (len - done) as usize;
                let status = ((*cfg).read)(cfg, &mut n, (addr + done) as *mut c_void);
                if status != Status::SUCCESS || n == 0 {
                    return Err(FAILED);
                }
                done += n as u64;
            }
            ((*cfg).close)(cfg);
            Ok(Some((addr, len)))
        }
    }

    /// Load the whole image into tagged chunks and publish the manifest.
    ///
    /// `device` holds the run configuration. `own_address` is this computer's IPv4 address,
    /// or zero if the firmware did not ask for one.
    fn load(
        &mut self,
        source: &Source,
        device: Handle,
        own_address: [u8; 4],
    ) -> Result<(), &'static str> {
        // The configuration is small but needs one unbroken run, so it goes first.
        let config = self.load_config(device)?;
        let (prefix, total) = self.measure(source)?;
        let _ = writeln!(self.out, "Loading a {} MiB snapshot...", total / MIB);
        let manifest_pa = self
            .alloc(PRELOAD_MANIFEST_TYPE, PRELOAD_MANIFEST_PAGES as u64 * PAGE)
            .ok_or("out of memory")?;
        unsafe { ptr::write_bytes(manifest_pa as *mut u8, 0, PRELOAD_MANIFEST_PAGES * 4096) };
        let manifest = unsafe { &mut *(manifest_pa as *mut PreloadManifest) };
        if let Some((hpa, len)) = config {
            (manifest.config_hpa, manifest.config_len) = (hpa, len);
        }
        manifest.own_address = own_address;

        // The kernel parses the header and region table as one slice.
        let min_first = prefix.max(MIN_CHUNK);
        let mut size = MAX_CHUNK.max(prefix.next_multiple_of(MIN_CHUNK));
        let mut reported = 0;
        let mut hasher = matches!(source, Source::Web(..)).then(Sha256::new);
        while manifest.total_len < total {
            let offset = manifest.total_len;
            let want = size.min(total - offset);
            let Some(addr) = self.alloc(PRELOAD_DATA_TYPE, want) else {
                let floor = if offset == 0 { min_first } else { MIN_CHUNK };
                if size / 2 < floor {
                    let _ = writeln!(
                        self.out,
                        "Only {} of {} MiB fit in RAM.",
                        offset / MIB,
                        total / MIB
                    );
                    return Err("this machine has too little RAM for the snapshot");
                }
                size /= 2;
                continue;
            };
            read_range(source, offset, want, addr)?;
            if let Some(hasher) = &mut hasher {
                // SAFETY: the firmware gave this memory to `addr`, and the line above filled it.
                hasher.update(unsafe { core::slice::from_raw_parts(addr as *const u8, want as usize) });
            }
            if !manifest.push(addr, want) {
                return Err("free memory is too fragmented");
            }
            if manifest.total_len / MAX_CHUNK > reported {
                reported = manifest.total_len / MAX_CHUNK;
                let _ = writeln!(self.out, "  {} / {} MiB", manifest.total_len / MIB, total / MIB);
            }
        }
        if let (Some(hasher), Source::Web(_, file)) = (hasher, source) {
            check_sum(hasher, file)?;
        }
        manifest.magic = PRELOAD_MAGIC;
        Ok(())
    }

    /// Download everything from `host`, and start it.
    fn boot_from_network(
        &mut self,
        host: &str,
        image: Handle,
        device: Handle,
    ) -> Result<(), &'static str> {
        let _ = writeln!(self.out, "Asking for a network address...");
        // The connection stays open until the bootloader ends the firmware's services.
        let fw = Firmware { bs: self.bs, out: Console(self.out.0) };
        let server = Server::connect(&fw, device, host)?;
        let [a, b, c, d] = server.own_address;
        let _ = writeln!(self.out, "Downloading from http://{host}/ as {a}.{b}.{c}.{d}...");

        let list = self.alloc(efi::LOADER_DATA, PAGE).ok_or("out of memory")?;
        let len = server.read(NETBOOT_LIST, 0, list, PAGE)?;
        let text = unsafe { core::slice::from_raw_parts(list as *const u8, len as usize) };
        let (disk, snapshot) =
            NetbootFile::parse_list(text).ok_or("the web server sent no list of files")?;

        let addr = self.alloc(efi::LOADER_DATA, disk.len).ok_or("out of memory")?;
        read_range(&Source::Web(&server, disk), 0, disk.len, addr)?;
        let bytes = unsafe { core::slice::from_raw_parts(addr as *const u8, disk.len as usize) };
        check_sum(Sha256::new_with_prefix(bytes), &disk)?;
        let volume = self.create_ram_disk(addr, disk.len)?;
        self.load(&Source::Web(&server, snapshot), volume, server.own_address)?;
        self.start_next(image, volume)
    }

    /// Register a disk image in memory. Returns its volume.
    fn create_ram_disk(&self, addr: u64, len: u64) -> Result<Handle, &'static str> {
        #[repr(C)]
        struct RamDisk {
            register: extern "efiapi" fn(
                u64,
                u64,
                *const efi::Guid,
                *mut device_path::Protocol,
                *mut *mut device_path::Protocol,
            ) -> Status,
            _unregister: usize,
        }
        const RAM_DISK_GUID: efi::Guid = efi::Guid::from_fields(
            0xAB38A0DF, 0x6873, 0x44A9, 0x87, 0xE6, &[0xD4, 0xEB, 0x56, 0x14, 0x84, 0x49],
        );
        const VIRTUAL_DISK: efi::Guid = efi::Guid::from_fields(
            0x77AB535A, 0x45FC, 0x624B, 0x55, 0x60, &[0xF7, 0xB2, 0x81, 0xD1, 0xF9, 0x6E],
        );
        let &owner = self
            .handles(&RAM_DISK_GUID)
            .first()
            .ok_or("the firmware does not support RAM disks")?;
        let driver = self.protocol::<RamDisk>(owner, &RAM_DISK_GUID).ok_or("no RAM disk driver")?;
        let mut path = ptr::null_mut();
        let status =
            unsafe { ((*driver).register)(addr, len, &VIRTUAL_DISK, ptr::null_mut(), &mut path) };
        if status != Status::SUCCESS {
            return Err("the firmware refused a RAM disk");
        }
        let path = path_bytes(path.cast());
        let volumes = self.handles(&simple_file_system::PROTOCOL_GUID);
        let found = volumes.iter().find(|&&volume| self.path(volume).starts_with(path));
        found.copied().ok_or("the firmware cannot read the RAM disk")
    }

    /// Start the bootloader from the volume this program came from.
    fn start_next(&mut self, image: Handle, device: Handle) -> Result<(), &'static str> {
        let mut path = [0u8; 1024];
        let prefix = self.path(device);
        let node_len = 4 + (NEXT_LOADER.len() + 1) * 2;
        if prefix.len() + node_len + 4 > path.len() {
            return Err("the boot device path is too long");
        }
        path[..prefix.len()].copy_from_slice(prefix);
        let node = &mut path[prefix.len()..];
        node[0] = device_path::TYPE_MEDIA;
        node[1] = device_path::Media::SUBTYPE_FILE_PATH;
        node[2..4].copy_from_slice(&(node_len as u16).to_le_bytes());
        for (i, b) in NEXT_LOADER.bytes().enumerate() {
            node[4 + i * 2] = b;
        }
        node[node_len] = device_path::TYPE_END;
        node[node_len + 1] = device_path::End::SUBTYPE_ENTIRE;
        node[node_len + 2] = 4;

        let mut next: Handle = ptr::null_mut();
        let status = unsafe {
            ((*self.bs).load_image)(
                efi::Boolean::FALSE,
                image,
                path.as_mut_ptr() as *mut device_path::Protocol,
                ptr::null_mut(),
                0,
                &mut next,
            )
        };
        if status != Status::SUCCESS {
            return Err("cannot load \\efi\\boot\\bootloader.efi");
        }
        unsafe { ((*self.bs).start_image)(next, ptr::null_mut(), ptr::null_mut()) };
        Err("the bootloader returned")
    }
}

/// Bytes of a device path, without the end node.
fn path_bytes(start: *mut u8) -> &'static [u8] {
    let mut len = 0usize;
    loop {
        // SAFETY: the firmware ends every device path with an end node.
        let node = unsafe { core::slice::from_raw_parts(start.add(len), 4) };
        let node_len = u16::from_le_bytes([node[2], node[3]]) as usize;
        if node[0] == device_path::TYPE_END || node_len < 4 {
            return unsafe { core::slice::from_raw_parts(start, len) };
        }
        len += node_len;
    }
}

/// Compare a file that arrived with the checksum in the server's list.
fn check_sum(hasher: Sha256, file: &NetbootFile) -> Result<(), &'static str> {
    if hasher.finalize()[..] != file.sha256 {
        return Err("a downloaded file is damaged: its checksum differs");
    }
    Ok(())
}

/// Address of the web server, if `mk-fuzz-disk --netboot` made this program.
fn netboot_server() -> Option<&'static str> {
    // The compiler must not assume that the field still holds zeros.
    let field: &'static [u8] = core::hint::black_box(&NETBOOT_SERVER);
    let name = &field[NETBOOT_SERVER_MARKER.len()..];
    let len = name.iter().position(|&b| b == 0)?;
    core::str::from_utf8(&name[..len]).ok().filter(|name| !name.is_empty())
}

/// Read `[offset, offset + len)` into physical memory at `dst`.
fn read_range(source: &Source, offset: u64, len: u64, dst: u64) -> Result<(), &'static str> {
    let mut done = 0;
    while done < len {
        let n = READ_SIZE.min(len - done);
        source.read(offset + done, n, (dst + done) as *mut u8)?;
        done += n;
    }
    Ok(())
}

#[unsafe(no_mangle)]
pub extern "efiapi" fn efi_main(image: Handle, st: *mut SystemTable) -> Status {
    let mut fw = unsafe {
        Firmware {
            bs: (*st).boot_services,
            out: Console((*st).con_out),
        }
    };
    let _ = writeln!(fw.out, "\nblog_hv snapshot loader");
    // Firmware resets the machine five minutes after it starts a boot option.
    // A large snapshot on a slow disk needs longer than that.
    unsafe { ((*fw.bs).set_watchdog_timer)(0, 0, 0, ptr::null_mut()) };

    let result = fw
        .protocol::<loaded_image::Protocol>(image, &loaded_image::PROTOCOL_GUID)
        .ok_or("the firmware does not describe this image")
        .and_then(|li| {
            let device = unsafe { (*li).device_handle };
            if let Some(host) = netboot_server() {
                return fw.boot_from_network(host, image, device);
            }
            let source = fw.find_snapshot(device)?;
            fw.load(&source, device, [0; 4])?;
            fw.start_next(image, device)
        });
    if let Err(reason) = result {
        let _ = writeln!(fw.out, "Cannot start the fuzzing OS: {reason}.");
        // Leave the message on screen before firmware tries the next boot option.
        unsafe { ((*fw.bs).stall)(30_000_000) };
    }
    Status::LOAD_ERROR
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    loop {
        x86_64::instructions::hlt();
    }
}
