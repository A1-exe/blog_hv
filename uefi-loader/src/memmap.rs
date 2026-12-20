//! Reserved physical memory arena (`EfiReservedMemoryType`) and UEFI
//! `GetMemoryMap` reservation hook.
//!
//! All private hypervisor tables (`HSAVE`, `VMCB`, `MSRPM`, `IOPM`, private
//! `host_cr3`, `host_gdt`, `host_idt`, `host_stack`, NPT tables, and CoW
//! scratch pool) live inside one `EfiReservedMemoryType` arena so Linux and
//! Windows never reclaim them after `ExitBootServices`.
//!
//! In addition, `install_get_memory_map_hook` wraps `BootServices->GetMemoryMap`
//! to reclassify `uefi-loader`'s own PE image (`EfiLoaderCode`/`EfiLoaderData`)
//! as `EfiReservedMemoryType` before the guest OS builds its physical memory map.

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use hypervisor::utils::{PAGE_SIZE, PhysMemory};
use r_efi::efi::{self, BootServices, Handle, MemoryDescriptor, PhysicalAddress, Status};
use x86_64::{PhysAddr, VirtAddr};

/// Contiguous physical memory arena allocated via UEFI `EfiReservedMemoryType`.
///
/// Both UEFI and our private `host_cr3` identity-map physical memory 1:1, so
/// `phys_to_virt(pa) == VirtAddr::new(pa)`.
pub struct ReservedArena {
    base: u64,
    end: u64,
    cursor: u64,
}

impl ReservedArena {
    /// Construct an arena over a zeroed contiguous reserved region `[base, base + pages * 4096)`.
    pub fn new(base: u64, pages: usize) -> Self {
        let len = (pages as u64) * (PAGE_SIZE as u64);
        unsafe {
            core::ptr::write_bytes(base as *mut u8, 0, len as usize);
        }
        Self {
            base,
            end: base + len,
            cursor: base,
        }
    }

    pub fn base(&self) -> u64 {
        self.base
    }

    pub fn end(&self) -> u64 {
        self.end
    }

    pub fn remaining_pages(&self) -> usize {
        ((self.end - self.cursor) / (PAGE_SIZE as u64)) as usize
    }

    /// Allocate `pages` contiguous 4 KiB frames aligned to `align_bytes` (power of 2).
    pub fn alloc_aligned_pages(&mut self, pages: usize, align_bytes: u64) -> Option<PhysAddr> {
        let align = align_bytes.max(PAGE_SIZE as u64);
        let aligned = (self.cursor + align - 1) & !(align - 1);
        let size = (pages as u64).checked_mul(PAGE_SIZE as u64)?;
        let next = aligned.checked_add(size)?;
        if next > self.end {
            return None;
        }
        self.cursor = next;
        Some(PhysAddr::new(aligned))
    }
}

impl PhysMemory for ReservedArena {
    fn allocate_zeroed_frame(&mut self) -> Option<PhysAddr> {
        self.alloc_aligned_pages(1, PAGE_SIZE as u64)
    }

    fn allocate_contiguous_zeroed_frames(&mut self, count: usize) -> Option<PhysAddr> {
        self.alloc_aligned_pages(count, PAGE_SIZE as u64)
    }

    fn phys_to_virt(&self, phys: PhysAddr) -> VirtAddr {
        VirtAddr::new(phys.as_u64())
    }
}

// Saved state for the `BootServices->GetMemoryMap` and `ExitBootServices` wrappers.
static ORIG_GET_MEMORY_MAP: AtomicU64 = AtomicU64::new(0);
static ORIG_EXIT_BOOT_SERVICES: AtomicU64 = AtomicU64::new(0);
static PROTECT_IMAGE_START: AtomicU64 = AtomicU64::new(0);
static PROTECT_IMAGE_END: AtomicU64 = AtomicU64::new(0);
static EXITED_BOOT_SERVICES: AtomicBool = AtomicBool::new(false);

/// Return `true` once the chainloaded OS has successfully called `ExitBootServices`.
pub fn has_exited_boot_services() -> bool {
    EXITED_BOOT_SERVICES.load(Ordering::Acquire)
}

type ExitBootServicesFn = extern "efiapi" fn(Handle, usize) -> Status;

extern "efiapi" fn hooked_exit_boot_services(image_handle: Handle, map_key: usize) -> Status {
    let orig_addr = ORIG_EXIT_BOOT_SERVICES.load(Ordering::Acquire);
    let orig: ExitBootServicesFn = unsafe { core::mem::transmute(orig_addr) };
    let status = orig(image_handle, map_key);
    if status == Status::SUCCESS {
        EXITED_BOOT_SERVICES.store(true, Ordering::Release);
    }
    status
}

type GetMemoryMapFn = extern "efiapi" fn(
    *mut usize,
    *mut MemoryDescriptor,
    *mut usize,
    *mut usize,
    *mut u32,
) -> Status;

extern "efiapi" fn hooked_get_memory_map(
    memory_map_size: *mut usize,
    memory_map: *mut MemoryDescriptor,
    map_key: *mut usize,
    descriptor_size: *mut usize,
    descriptor_version: *mut u32,
) -> Status {
    let orig_addr = ORIG_GET_MEMORY_MAP.load(Ordering::Acquire);
    let orig: GetMemoryMapFn = unsafe { core::mem::transmute(orig_addr) };
    let status = orig(
        memory_map_size,
        memory_map,
        map_key,
        descriptor_size,
        descriptor_version,
    );

    if status != Status::SUCCESS || memory_map.is_null() || memory_map_size.is_null() || descriptor_size.is_null() {
        return status;
    }

    let img_start = PROTECT_IMAGE_START.load(Ordering::Acquire);
    let img_end = PROTECT_IMAGE_END.load(Ordering::Acquire);
    if img_start >= img_end {
        return status;
    }

    let total_bytes = unsafe { *memory_map_size };
    let desc_size = unsafe { *descriptor_size };
    if desc_size < core::mem::size_of::<MemoryDescriptor>() {
        return status;
    }

    let mut offset = 0usize;
    let base_ptr = memory_map as *mut u8;
    while offset + desc_size <= total_bytes {
        let desc = unsafe { &mut *(base_ptr.add(offset) as *mut MemoryDescriptor) };
        let desc_start = desc.physical_start;
        let desc_end = desc_start.saturating_add(desc.number_of_pages.saturating_mul(4096));

        // Reclassify any loader descriptor overlapping our hypervisor PE image
        // into EfiReservedMemoryType so Linux/Windows never reclaim our code.
        if desc_start < img_end && desc_end > img_start {
            if desc.r#type == efi::LOADER_CODE || desc.r#type == efi::LOADER_DATA {
                desc.r#type = efi::RESERVED_MEMORY_TYPE;
            }
        }
        offset += desc_size;
    }

    status
}

/// Patch `BootServices->GetMemoryMap` so `[image_start, image_end)` is reported
/// as `EfiReservedMemoryType` to any chainloaded OS (Linux or Windows).
///
/// # Safety
/// Must be called before `ExitBootServices` with a valid `BootServices` table.
pub unsafe fn install_get_memory_map_hook(
    bs: *mut BootServices,
    image_start: u64,
    image_end: u64,
) {
    let aligned_start = image_start & !0xFFF;
    let aligned_end = (image_end + 0xFFF) & !0xFFF;

    PROTECT_IMAGE_START.store(aligned_start, Ordering::Release);
    PROTECT_IMAGE_END.store(aligned_end, Ordering::Release);

    let orig_fn = unsafe { (*bs).get_memory_map };
    ORIG_GET_MEMORY_MAP.store(orig_fn as usize as u64, Ordering::Release);
    let orig_ebs = unsafe { (*bs).exit_boot_services };
    ORIG_EXIT_BOOT_SERVICES.store(orig_ebs as usize as u64, Ordering::Release);

    unsafe {
        (*bs).get_memory_map = hooked_get_memory_map;
        (*bs).exit_boot_services = hooked_exit_boot_services;
        // Recompute BootServices table CRC32 per UEFI Specification 4.2.
        (*bs).hdr.crc32 = 0;
        let mut crc: u32 = 0;
        let _ = ((*bs).calculate_crc32)(
            bs as *mut core::ffi::c_void,
            (*bs).hdr.header_size as usize,
            &mut crc,
        );
        (*bs).hdr.crc32 = crc;
    }
}

/// Most separate RAM ranges that [`RamRanges`] can hold.
const MAX_RAM_RANGES: usize = 256;

/// Physical address ranges that firmware reports as RAM.
///
/// Every other address may belong to a device, whose registers a snapshot must not copy.
#[derive(Clone, Copy)]
pub struct RamRanges {
    ranges: [(u64, u64); MAX_RAM_RANGES],
    len: usize,
}

impl RamRanges {
    /// Read the RAM ranges from the UEFI memory map.
    pub fn from_firmware(bs: *mut BootServices) -> Option<Self> {
        let mut ram = Self {
            ranges: [(0, 0); MAX_RAM_RANGES],
            len: 0,
        };
        let mut complete = true;
        for_each_ram_descriptor(bs, |start, end| complete &= ram.add(start, end))?;
        complete.then_some(ram)
    }

    /// Add `[start, end)`, joining it with the ranges it touches.
    /// Return `false` if no slot is left.
    fn add(&mut self, mut start: u64, mut end: u64) -> bool {
        let mut i = 0;
        while i < self.len {
            let (s, e) = self.ranges[i];
            if start <= e && s <= end {
                start = start.min(s);
                end = end.max(e);
                self.len -= 1;
                self.ranges[i] = self.ranges[self.len];
                // The larger range may now touch one that was checked earlier.
                i = 0;
            } else {
                i += 1;
            }
        }
        if self.len == MAX_RAM_RANGES {
            return false;
        }
        self.ranges[self.len] = (start, end);
        self.len += 1;
        true
    }

    /// Return whether `address` lies in RAM.
    pub fn contains(&self, address: u64) -> bool {
        self.ranges[..self.len]
            .iter()
            .any(|&(start, end)| (start..end).contains(&address))
    }

    /// Return the end of the highest range.
    pub fn end(&self) -> u64 {
        self.ranges[..self.len].iter().map(|&(_, end)| end).max().unwrap_or(0)
    }
}

/// Call `f` with the start and end of every RAM descriptor in the UEFI memory map.
fn for_each_ram_descriptor(bs: *mut BootServices, mut f: impl FnMut(u64, u64)) -> Option<()> {
    let mut map_size = 0usize;
    let mut map_key = 0usize;
    let mut desc_size = 0usize;
    let mut desc_ver = 0u32;

    let _ = unsafe {
        ((*bs).get_memory_map)(
            &mut map_size,
            core::ptr::null_mut(),
            &mut map_key,
            &mut desc_size,
            &mut desc_ver,
        )
    };

    // Allocate a temporary buffer with generous slack for extra descriptors.
    let alloc_bytes = map_size.saturating_add(desc_size.saturating_mul(16)).max(16384);
    let pages = alloc_bytes.div_ceil(PAGE_SIZE);
    let mut buf_addr: PhysicalAddress = 0;
    let status = unsafe {
        ((*bs).allocate_pages)(efi::ALLOCATE_ANY_PAGES, efi::LOADER_DATA, pages, &mut buf_addr)
    };
    if status != Status::SUCCESS {
        return None;
    }

    map_size = pages * PAGE_SIZE;
    let status = unsafe {
        ((*bs).get_memory_map)(
            &mut map_size,
            buf_addr as *mut MemoryDescriptor,
            &mut map_key,
            &mut desc_size,
            &mut desc_ver,
        )
    };
    let ok = status == Status::SUCCESS && desc_size >= core::mem::size_of::<MemoryDescriptor>();
    if ok {
        for offset in (0..map_size / desc_size).map(|i| i * desc_size) {
            let desc = unsafe { &*((buf_addr as usize + offset) as *const MemoryDescriptor) };
            if matches!(
                desc.r#type,
                efi::CONVENTIONAL_MEMORY
                    | efi::BOOT_SERVICES_CODE
                    | efi::BOOT_SERVICES_DATA
                    | efi::LOADER_CODE
                    | efi::LOADER_DATA
                    | efi::RUNTIME_SERVICES_CODE
                    | efi::RUNTIME_SERVICES_DATA
                    | efi::ACPI_RECLAIM_MEMORY
                    | efi::ACPI_MEMORY_NVS
            ) {
                let bytes = desc.number_of_pages.saturating_mul(PAGE_SIZE as u64);
                f(desc.physical_start, desc.physical_start.saturating_add(bytes));
            }
        }
    }
    let _ = unsafe { ((*bs).free_pages)(buf_addr, pages) };
    ok.then_some(())
}
