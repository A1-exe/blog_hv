//! UEFI OS chainloader running *inside* the AMD-V guest after transparent
//! virtualization completes.
//!
//! Discovers and launches Windows (`\EFI\Microsoft\Boot\bootmgfw.efi`,
//! `\efi\microsoft\boot\cdboot_noprompt.efi`, or `\EFI\BOOT\BOOTX64.EFI` with
//! automatic CD-boot prompt handling), Ubuntu/Linux (`\EFI\ubuntu\grubx64.efi`,
//! `\EFI\BOOT\grubx64.efi`, or a configured Linux EFI stub from
//! `\EFI\blog_hv\target.txt`), or any secondary UEFI boot volume.

use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use r_efi::efi::{self, BootServices, Event, Handle, Status, SystemTable};
use r_efi::protocols::{
    device_path::{self, Protocol as DevicePathProtocol},
    file::{self, Protocol as FileProtocol},
    loaded_image::{self, Protocol as LoadedImageProtocol},
    simple_file_system::{self, Protocol as SimpleFileSystemProtocol},
    simple_text_input::{InputKey, Protocol as SimpleTextInputProtocol},
    simple_text_input_ex::{self, KeyData, Protocol as SimpleTextInputExProtocol},
};

use crate::hv_println;

/// Maximum UTF-16 path length for EFI executable paths.
const MAX_PATH_CHARS: usize = 128;
/// Maximum UTF-8 bytes read from `\EFI\blog_hv\target.txt`.
const MAX_CFG_BYTES: usize = 512;

/// Candidate OS bootloaders searched in priority order across other UEFI volumes.
const DEFAULT_TARGETS_OTHER_VOLUMES: &[&str] = &[
    "\\EFI\\Microsoft\\Boot\\bootmgfw.efi",
    "\\EFI\\ubuntu\\grubx64.efi",
    "\\EFI\\ubuntu\\shimx64.efi",
    "\\EFI\\BOOT\\grubx64.efi",
    "\\EFI\\BOOT\\BOOTX64.EFI",
];

const DEFAULT_TARGETS_SAME_VOLUME: &[&str] = &[
    "\\EFI\\Microsoft\\Boot\\bootmgfw.efi",
    "\\EFI\\ubuntu\\grubx64.efi",
    "\\EFI\\ubuntu\\shimx64.efi",
    "\\EFI\\BOOT\\BOOTX64_ORIG.EFI",
];

// One-shot synthetic Enter keystroke hook used when Windows ISO `cdboot.efi`
// prompts "Press any key to boot from CD or DVD...".
static SYNTHETIC_KEY_ARMED: AtomicBool = AtomicBool::new(false);
static ORIG_READ_KEY_STROKE: AtomicU64 = AtomicU64::new(0);
static ORIG_READ_KEY_STROKE_EX: AtomicU64 = AtomicU64::new(0);
static ORIG_WAIT_FOR_EVENT: AtomicU64 = AtomicU64::new(0);
static ORIG_CHECK_EVENT: AtomicU64 = AtomicU64::new(0);
static HOOKED_WAIT_FOR_KEY_EVENT: AtomicU64 = AtomicU64::new(0);
static HOOKED_WAIT_FOR_KEY_EX_EVENT: AtomicU64 = AtomicU64::new(0);

type ReadKeyStrokeFn = extern "efiapi" fn(*mut SimpleTextInputProtocol, *mut InputKey) -> Status;
type ReadKeyStrokeExFn = extern "efiapi" fn(*mut SimpleTextInputExProtocol, *mut KeyData) -> Status;
type WaitForEventFn = extern "efiapi" fn(usize, *mut Event, *mut usize) -> Status;
type CheckEventFn = extern "efiapi" fn(Event) -> Status;

#[inline]
fn is_hooked_key_event(ev: Event) -> bool {
    let e1 = HOOKED_WAIT_FOR_KEY_EVENT.load(Ordering::Acquire) as Event;
    let e2 = HOOKED_WAIT_FOR_KEY_EX_EVENT.load(Ordering::Acquire) as Event;
    (!e1.is_null() && ev == e1) || (!e2.is_null() && ev == e2)
}

extern "efiapi" fn hooked_read_key_stroke(
    this: *mut SimpleTextInputProtocol,
    key: *mut InputKey,
) -> Status {
    if SYNTHETIC_KEY_ARMED.swap(false, Ordering::AcqRel) && !key.is_null() {
        unsafe {
            (*key).scan_code = 0;
            (*key).unicode_char = '\r' as u16;
        }
        return Status::SUCCESS;
    }
    let orig: ReadKeyStrokeFn =
        unsafe { core::mem::transmute(ORIG_READ_KEY_STROKE.load(Ordering::Acquire)) };
    orig(this, key)
}

extern "efiapi" fn hooked_read_key_stroke_ex(
    this: *mut SimpleTextInputExProtocol,
    key_data: *mut KeyData,
) -> Status {
    if SYNTHETIC_KEY_ARMED.swap(false, Ordering::AcqRel) && !key_data.is_null() {
        unsafe {
            core::ptr::write_bytes(key_data as *mut u8, 0, core::mem::size_of::<KeyData>());
            (*key_data).key.scan_code = 0;
            (*key_data).key.unicode_char = '\r' as u16;
        }
        return Status::SUCCESS;
    }
    let orig: ReadKeyStrokeExFn =
        unsafe { core::mem::transmute(ORIG_READ_KEY_STROKE_EX.load(Ordering::Acquire)) };
    orig(this, key_data)
}

extern "efiapi" fn hooked_wait_for_event(
    number_of_events: usize,
    event: *mut Event,
    index: *mut usize,
) -> Status {
    if SYNTHETIC_KEY_ARMED.load(Ordering::Acquire) && !event.is_null() && !index.is_null() {
        for i in 0..number_of_events {
            if is_hooked_key_event(unsafe { *event.add(i) }) {
                unsafe { *index = i };
                return Status::SUCCESS;
            }
        }
    }
    let orig: WaitForEventFn =
        unsafe { core::mem::transmute(ORIG_WAIT_FOR_EVENT.load(Ordering::Acquire)) };
    orig(number_of_events, event, index)
}

extern "efiapi" fn hooked_check_event(event: Event) -> Status {
    if SYNTHETIC_KEY_ARMED.load(Ordering::Acquire) && is_hooked_key_event(event) {
        return Status::SUCCESS;
    }
    let orig: CheckEventFn =
        unsafe { core::mem::transmute(ORIG_CHECK_EVENT.load(Ordering::Acquire)) };
    orig(event)
}

struct AutoEnterGuard {
    con_in: *mut SimpleTextInputProtocol,
    con_in_ex: *mut SimpleTextInputExProtocol,
    bs: *mut BootServices,
    active: bool,
}

impl AutoEnterGuard {
    /// Arm a one-shot Enter keypress across `ConIn`, `SimpleTextInputEx`,
    /// `WaitForEvent`, and `CheckEvent` so Windows `cdboot.efi` proceeds
    /// straight into Windows Setup without timing out.
    fn arm(st: *mut SystemTable, bs: *mut BootServices) -> Self {
        let con_in = unsafe { (*st).con_in };
        if con_in.is_null() || bs.is_null() {
            return Self {
                con_in: ptr::null_mut(),
                con_in_ex: ptr::null_mut(),
                bs,
                active: false,
            };
        }

        // Also locate SimpleTextInputEx on ConsoleInHandle if present.
        let mut ex_ptr: *mut c_void = ptr::null_mut();
        let con_in_handle = unsafe { (*st).console_in_handle };
        if !con_in_handle.is_null() {
            let _ = unsafe {
                ((*bs).handle_protocol)(
                    con_in_handle,
                    &simple_text_input_ex::PROTOCOL_GUID as *const _ as *mut _,
                    &mut ex_ptr,
                )
            };
        }
        let con_in_ex = ex_ptr as *mut SimpleTextInputExProtocol;

        unsafe {
            ORIG_READ_KEY_STROKE.store((*con_in).read_key_stroke as usize as u64, Ordering::Release);
            ORIG_WAIT_FOR_EVENT.store((*bs).wait_for_event as usize as u64, Ordering::Release);
            ORIG_CHECK_EVENT.store((*bs).check_event as usize as u64, Ordering::Release);
            HOOKED_WAIT_FOR_KEY_EVENT.store((*con_in).wait_for_key as usize as u64, Ordering::Release);

            if !con_in_ex.is_null() {
                ORIG_READ_KEY_STROKE_EX.store(
                    (*con_in_ex).read_key_stroke_ex as usize as u64,
                    Ordering::Release,
                );
                HOOKED_WAIT_FOR_KEY_EX_EVENT.store(
                    (*con_in_ex).wait_for_key_ex as usize as u64,
                    Ordering::Release,
                );
                (*con_in_ex).read_key_stroke_ex = hooked_read_key_stroke_ex;
            } else {
                HOOKED_WAIT_FOR_KEY_EX_EVENT.store(0, Ordering::Release);
            }

            SYNTHETIC_KEY_ARMED.store(true, Ordering::Release);
            (*con_in).read_key_stroke = hooked_read_key_stroke;
            (*bs).wait_for_event = hooked_wait_for_event;
            (*bs).check_event = hooked_check_event;
        }
        Self {
            con_in,
            con_in_ex,
            bs,
            active: true,
        }
    }
}

impl Drop for AutoEnterGuard {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        SYNTHETIC_KEY_ARMED.store(false, Ordering::Release);
        unsafe {
            if !self.con_in.is_null() {
                let orig_read: ReadKeyStrokeFn =
                    core::mem::transmute(ORIG_READ_KEY_STROKE.load(Ordering::Acquire));
                (*self.con_in).read_key_stroke = orig_read;
            }
            if !self.con_in_ex.is_null() {
                let orig_read_ex: ReadKeyStrokeExFn =
                    core::mem::transmute(ORIG_READ_KEY_STROKE_EX.load(Ordering::Acquire));
                (*self.con_in_ex).read_key_stroke_ex = orig_read_ex;
            }
            if !self.bs.is_null() {
                let orig_wait: WaitForEventFn =
                    core::mem::transmute(ORIG_WAIT_FOR_EVENT.load(Ordering::Acquire));
                let orig_check: CheckEventFn =
                    core::mem::transmute(ORIG_CHECK_EVENT.load(Ordering::Acquire));
                (*self.bs).wait_for_event = orig_wait;
                (*self.bs).check_event = orig_check;
            }
        }
    }
}

/// Encode an ASCII path into a NUL-terminated UTF-16 buffer, returning the
/// slice length including the NUL terminator.
fn ascii_to_utf16(s: &str, out: &mut [u16]) -> usize {
    let mut i = 0usize;
    for b in s.bytes() {
        if i + 1 >= out.len() {
            break;
        }
        out[i] = b as u16;
        i += 1;
    }
    if i < out.len() {
        out[i] = 0;
        i + 1
    } else {
        out.len()
    }
}

/// Check if a file exists on `root` and optionally read up to `buf.len()` bytes.
fn read_file_from_root(
    root: *mut FileProtocol,
    path: &str,
    out_buf: Option<&mut [u8]>,
) -> Option<usize> {
    let mut utf16 = [0u16; MAX_PATH_CHARS];
    ascii_to_utf16(path, &mut utf16);

    let mut file_handle: *mut FileProtocol = ptr::null_mut();
    let status = unsafe {
        ((*root).open)(
            root,
            &mut file_handle,
            utf16.as_mut_ptr(),
            file::MODE_READ,
            0,
        )
    };
    if status != Status::SUCCESS || file_handle.is_null() {
        return None;
    }

    let read_len = if let Some(buf) = out_buf {
        let mut size = buf.len();
        let st =
            unsafe { ((*file_handle).read)(file_handle, &mut size, buf.as_mut_ptr() as *mut c_void) };
        if st == Status::SUCCESS { size } else { 0 }
    } else {
        0
    };

    let _ = unsafe { ((*file_handle).close)(file_handle) };
    Some(read_len)
}

/// Open the root directory of a `SimpleFileSystemProtocol` handle.
fn open_volume(bs: *mut BootServices, handle: Handle) -> Option<*mut FileProtocol> {
    let mut fs_ptr: *mut c_void = ptr::null_mut();
    let status = unsafe {
        ((*bs).handle_protocol)(
            handle,
            &simple_file_system::PROTOCOL_GUID as *const _ as *mut _,
            &mut fs_ptr,
        )
    };
    if status != Status::SUCCESS || fs_ptr.is_null() {
        return None;
    }

    let fs = fs_ptr as *mut SimpleFileSystemProtocol;
    let mut root: *mut FileProtocol = ptr::null_mut();
    let status = unsafe { ((*fs).open_volume)(fs, &mut root) };
    if status != Status::SUCCESS || root.is_null() {
        return None;
    }
    Some(root)
}

/// Compute the byte size of an EFI `DevicePathProtocol` up to (not including)
/// the End-of-Hardware-Device-Path node.
unsafe fn device_path_prefix_len(dp: *const DevicePathProtocol) -> usize {
    let mut cur = dp as *const u8;
    let mut total = 0usize;
    loop {
        let node = unsafe { &*(cur as *const DevicePathProtocol) };
        let node_len = u16::from_le_bytes(node.length) as usize;
        if node_len < 4 {
            break;
        }
        if node.r#type == device_path::TYPE_END
            && node.sub_type == device_path::End::SUBTYPE_ENTIRE
        {
            break;
        }
        total += node_len;
        cur = unsafe { cur.add(node_len) };
    }
    total
}

/// Build a combined UEFI DevicePath (`volume_dp + FilePathNode(path) + EndNode`)
/// in `buf` and return a pointer to the start of `buf`.
fn build_file_device_path(
    bs: *mut BootServices,
    volume_handle: Handle,
    path: &str,
    buf: &mut [u8; 1024],
) -> Option<*mut DevicePathProtocol> {
    let mut dp_ptr: *mut c_void = ptr::null_mut();
    let status = unsafe {
        ((*bs).handle_protocol)(
            volume_handle,
            &device_path::PROTOCOL_GUID as *const _ as *mut _,
            &mut dp_ptr,
        )
    };
    if status != Status::SUCCESS || dp_ptr.is_null() {
        return None;
    }

    let prefix_len = unsafe { device_path_prefix_len(dp_ptr as *const DevicePathProtocol) };
    let mut utf16 = [0u16; MAX_PATH_CHARS];
    let utf16_units = ascii_to_utf16(path, &mut utf16);
    let path_bytes = utf16_units * 2;
    let file_node_len = 4 + path_bytes;
    let end_node_len = 4;

    if prefix_len + file_node_len + end_node_len > buf.len() {
        return None;
    }

    unsafe {
        ptr::copy_nonoverlapping(dp_ptr as *const u8, buf.as_mut_ptr(), prefix_len);
    }

    let fnode_off = prefix_len;
    buf[fnode_off] = device_path::TYPE_MEDIA;
    buf[fnode_off + 1] = device_path::Media::SUBTYPE_FILE_PATH;
    let len_le = (file_node_len as u16).to_le_bytes();
    buf[fnode_off + 2] = len_le[0];
    buf[fnode_off + 3] = len_le[1];
    for (i, &unit) in utf16[..utf16_units].iter().enumerate() {
        let b = unit.to_le_bytes();
        buf[fnode_off + 4 + i * 2] = b[0];
        buf[fnode_off + 4 + i * 2 + 1] = b[1];
    }

    let end_off = fnode_off + file_node_len;
    buf[end_off] = device_path::TYPE_END;
    buf[end_off + 1] = device_path::End::SUBTYPE_ENTIRE;
    buf[end_off + 2] = 4;
    buf[end_off + 3] = 0;

    Some(buf.as_mut_ptr() as *mut DevicePathProtocol)
}

/// Load and start an EFI image at `path` on `volume_handle`, optionally passing
/// UTF-8 `load_options` (converted to UTF-16) such as a Linux EFI stub command line.
fn launch_efi_image(
    st: *mut SystemTable,
    bs: *mut BootServices,
    parent_image: Handle,
    volume_handle: Handle,
    path: &str,
    load_options: Option<&str>,
    auto_enter: bool,
) -> Status {
    let mut dp_buf = [0u8; 1024];
    let Some(dp) = build_file_device_path(bs, volume_handle, path, &mut dp_buf) else {
        hv_println!("[GUEST] Failed to construct DevicePath for {}", path);
        return Status::INVALID_PARAMETER;
    };

    hv_println!("[GUEST] Chainloading EFI image: {}", path);
    if let Some(opts) = load_options {
        hv_println!("[GUEST] LoadOptions: {}", opts);
    }

    let mut child_handle: Handle = ptr::null_mut();
    let status = unsafe {
        ((*bs).load_image)(
            efi::Boolean::FALSE,
            parent_image,
            dp,
            ptr::null_mut(),
            0,
            &mut child_handle,
        )
    };
    if status != Status::SUCCESS {
        hv_println!("[GUEST] LoadImage({}) failed: {:#x}", path, status.as_usize());
        return status;
    }

    let mut opts_utf16 = [0u16; 256];
    if let Some(opts) = load_options {
        let units = ascii_to_utf16(opts, &mut opts_utf16);
        let mut li_ptr: *mut c_void = ptr::null_mut();
        let st_li = unsafe {
            ((*bs).handle_protocol)(
                child_handle,
                &loaded_image::PROTOCOL_GUID as *const _ as *mut _,
                &mut li_ptr,
            )
        };
        if st_li == Status::SUCCESS && !li_ptr.is_null() {
            let li = unsafe { &mut *(li_ptr as *mut LoadedImageProtocol) };
            li.load_options = opts_utf16.as_mut_ptr() as *mut c_void;
            li.load_options_size = (units * 2) as u32;
        }
    }

    let _guard = if auto_enter {
        hv_println!("[GUEST] Auto-confirming CD/DVD boot prompt for {}", path);
        Some(AutoEnterGuard::arm(st, bs))
    } else {
        None
    };

    hv_println!("[GUEST] Invoking StartImage({}) inside AMD-V guest...", path);
    let mut exit_data_size = 0usize;
    let mut exit_data: *mut u16 = ptr::null_mut();
    let status = unsafe { ((*bs).start_image)(child_handle, &mut exit_data_size, &mut exit_data) };
    hv_println!(
        "[GUEST] StartImage({}) returned status {:#x}",
        path,
        status.as_usize()
    );
    status
}

/// Parse optional `\EFI\blog_hv\target.txt` on our boot volume.
fn read_target_override<'a>(
    bs: *mut BootServices,
    boot_device: Handle,
    cfg_buf: &'a mut [u8; MAX_CFG_BYTES],
) -> Option<(&'a str, Option<&'a str>)> {
    let root = open_volume(bs, boot_device)?;
    let n = read_file_from_root(root, "\\EFI\\blog_hv\\target.txt", Some(cfg_buf));
    let _ = unsafe { ((*root).close)(root) };
    let len = n?;
    if len == 0 {
        return None;
    }

    let text = core::str::from_utf8(&cfg_buf[..len]).ok()?;
    let mut lines = text
        .lines()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty() && !l.starts_with('#'));
    let path = lines.next()?;
    let opts = lines.next();
    Some((path, opts))
}

/// Discover and chainload the target OS bootloader across all UEFI filesystems.
pub fn discover_and_chainload(
    st: *mut SystemTable,
    bs: *mut BootServices,
    image_handle: Handle,
    boot_device: Handle,
) -> Status {
    let mut handle_count = 0usize;
    let mut handles: *mut Handle = ptr::null_mut();
    let status = unsafe {
        ((*bs).locate_handle_buffer)(
            efi::BY_PROTOCOL,
            &simple_file_system::PROTOCOL_GUID as *const _ as *mut _,
            ptr::null_mut(),
            &mut handle_count,
            &mut handles,
        )
    };
    if status != Status::SUCCESS || handles.is_null() || handle_count == 0 {
        hv_println!(
            "[GUEST] No UEFI SimpleFileSystem volumes found ({:#x})",
            status.as_usize()
        );
        return Status::NOT_FOUND;
    }

    let volumes = unsafe { core::slice::from_raw_parts(handles, handle_count) };
    hv_println!(
        "[GUEST] Scanning {} UEFI filesystem volume(s) for OS bootloaders...",
        volumes.len()
    );

    // 1. Check explicit `\EFI\blog_hv\target.txt` override first.
    let mut cfg_buf = [0u8; MAX_CFG_BYTES];
    if let Some((target_path, load_opts)) = read_target_override(bs, boot_device, &mut cfg_buf) {
        hv_println!("[GUEST] Found \\EFI\\blog_hv\\target.txt -> {}", target_path);
        for &vol in volumes.iter().filter(|&&v| v != boot_device) {
            if let Some(root) = open_volume(bs, vol) {
                let exists = read_file_from_root(root, target_path, None).is_some();
                let _ = unsafe { ((*root).close)(root) };
                if exists {
                    let res = launch_efi_image(st, bs, image_handle, vol, target_path, load_opts, false);
                    let _ = unsafe { ((*bs).free_pool)(handles as *mut c_void) };
                    return res;
                }
            }
        }
        if let Some(root) = open_volume(bs, boot_device) {
            let exists = read_file_from_root(root, target_path, None).is_some();
            let _ = unsafe { ((*root).close)(root) };
            if exists {
                let res = launch_efi_image(st, bs, image_handle, boot_device, target_path, load_opts, false);
                let _ = unsafe { ((*bs).free_pool)(handles as *mut c_void) };
                return res;
            }
        }
        hv_println!(
            "[GUEST] Override target {} not found on any volume; falling back to auto-discovery.",
            target_path
        );
    }

    // 2. Auto-discover OS bootloaders on OTHER volumes first (e.g., Ubuntu/Windows ISO or OS disk).
    for &candidate in DEFAULT_TARGETS_OTHER_VOLUMES {
        for &vol in volumes {
            if vol == boot_device {
                continue;
            }
            let Some(root) = open_volume(bs, vol) else {
                continue;
            };
            let found = read_file_from_root(root, candidate, None).is_some();
            let _ = unsafe { ((*root).close)(root) };
            if found {
                // Auto-confirm Windows `cdboot.efi` ("Press any key to boot from CD or DVD...")
                // when chainloading a secondary volume's `\EFI\BOOT\BOOTX64.EFI`.
                let auto_enter = candidate.eq_ignore_ascii_case("\\EFI\\BOOT\\BOOTX64.EFI");
                let res = launch_efi_image(st, bs, image_handle, vol, candidate, None, auto_enter);
                if res == Status::SUCCESS {
                    let _ = unsafe { ((*bs).free_pool)(handles as *mut c_void) };
                    return res;
                }
            }
        }
    }

    // 3. Auto-discover co-located OS bootloaders on our own boot volume.
    if let Some(root) = open_volume(bs, boot_device) {
        for &candidate in DEFAULT_TARGETS_SAME_VOLUME {
            if read_file_from_root(root, candidate, None).is_some() {
                let _ = unsafe { ((*root).close)(root) };
                let res = launch_efi_image(st, bs, image_handle, boot_device, candidate, None, false);
                let _ = unsafe { ((*bs).free_pool)(handles as *mut c_void) };
                return res;
            }
        }
        let _ = unsafe { ((*root).close)(root) };
    }

    let _ = unsafe { ((*bs).free_pool)(handles as *mut c_void) };
    hv_println!("[GUEST] No chainloadable OS bootloader found on any UEFI volume.");
    Status::NOT_FOUND
}
