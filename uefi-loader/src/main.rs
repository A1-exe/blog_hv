//! `uefi-loader`: Transparent Type-1 Multicore (SMP) AMD-V UEFI hypervisor.
//!
//! Runs before UEFI `ExitBootServices`, discovers all logical processors via
//! `EFI_MP_SERVICES_PROTOCOL`, allocates a 48 MiB `EfiReservedMemoryType` arena
//! plus a 4 KiB low-memory AP startup trampoline (`< 1 MiB`), constructs
//! isolated host page tables and GDT/IDT, enables AMD-V pass-through mode on
//! the BSP with `INIT-SIPI-SIPI` interception (both xAPIC MMIO and x2APIC MSR)
//! so every Application Processor boots transparently inside AMD-V, and
//! chainloads Ubuntu Linux or Windows 11.

#![no_std]
#![no_main]

mod chainload;
mod hold;
mod memmap;
mod runtime;
mod serial;

use core::arch::asm;
use core::ffi::c_void;
use core::panic::PanicInfo;
use core::ptr;
use core::sync::atomic::Ordering;

use hypervisor::svm::{
    ap_trampoline::{install_ap_trampoline, set_ap_trampoline_stack},
    check_svm_support, enable_svm,
    lapic::host_lapic_base,
    paging::{
        NPT_RW_FLAGS, PAGE_SIZE_1G, PTE_PRESENT, PTE_WRITABLE, identity_map_range_2m, map_4k,
        unmap_4k, unmap_range,
    },
    passthrough::{
        HostDescriptorTables, capture_live_cpu_state, init_efer_shadow_msrpm, init_passthrough_vmcb,
        init_smp_msrpm,
    },
    snapshot::{HYPERCALL_MAGIC, HYPERCALL_PING_REPLY, hypercall},
    vmcb::{Iopm, MSR_EFER, MSR_VM_HSAVE_PA, Msrpm, Vmcb},
    vmrun::{HostPivotParams, svm_capture_and_launch},
};
use hypervisor::utils::{PAGE_SIZE, PhysMemory, ScratchFramePool, phys_as_mut};
use r_efi::efi::{self, BootServices, Guid, Handle, PhysicalAddress, Status, SystemTable};
use r_efi::protocols::loaded_image::{self, Protocol as LoadedImageProtocol};
use x86_64::registers::{
    control::{Cr0, Cr0Flags, Cr4, Cr4Flags},
    model_specific::Msr,
};

use memmap::{RamRanges, ReservedArena, install_get_memory_map_hook};
use runtime::{
    MAX_VCPUS, SNAPSHOT_MAX_DIRTY, SNAPSHOT_POOL_CAP, SharedHvState, VcpuRuntime, ap_rust_entry, host_vmexit_loop,
};

/// Total reserved physical arena size: 48 MiB (12288 x 4 KiB pages).
const ARENA_PAGES: usize = 12288;
/// I/O ports of devices that a snapshot cannot rewind. Firmware places the ports of PCI
/// devices at `0x1000` and above. The ranges below that belong to QEMU's `fw_cfg`, which
/// reads guest memory, to the IDE controllers, and to PCI configuration.
const FIRST_PCI_IO_PORT: u16 = 0x1000;
const LEGACY_DEVICE_PORTS: [core::ops::RangeInclusive<u16>; 4] =
    [0x170..=0x177, 0x1F0..=0x1F7, 0x510..=0x51B, 0xCF8..=0xCFF];
/// Private host stack size per vCPU: 64 KiB (16 x 4 KiB pages).
const HOST_STACK_PAGES: usize = 16;

/// `EFI_MP_SERVICES_PROTOCOL_GUID` (PI Specification Vol. 2).
const MP_SERVICES_PROTOCOL_GUID: Guid = Guid::from_fields(
    0x3fdd_a605,
    0xa76e,
    0x4f46,
    0xad,
    0x29,
    &[0x12, 0xf4, 0x53, 0x1b, 0x3d, 0x08],
);

#[repr(C)]
struct EfiCpuPhysicalLocation {
    package: u32,
    core: u32,
    thread: u32,
}

#[repr(C)]
struct EfiProcessorInformation {
    processor_id: u64,
    status_flag: u32,
    location: EfiCpuPhysicalLocation,
}

#[repr(C)]
struct MpServicesProtocol {
    get_number_of_processors:
        extern "efiapi" fn(*mut MpServicesProtocol, *mut usize, *mut usize) -> Status,
    get_processor_info:
        extern "efiapi" fn(*mut MpServicesProtocol, usize, *mut EfiProcessorInformation) -> Status,
    // Remaining function pointers omitted (not needed).
}

/// Discover logical processor count and initial hardware APIC IDs using
/// `EFI_MP_SERVICES_PROTOCOL` (falling back to single-core BSP APIC ID).
fn discover_cpus(bs: *mut BootServices) -> (usize, [u32; MAX_VCPUS]) {
    let bsp_apic_id = (core::arch::x86_64::__cpuid_count(1, 0).ebx >> 24) & 0xFF;
    let mut apic_ids = [0u32; MAX_VCPUS];
    apic_ids[0] = bsp_apic_id;

    let mut mp_ptr: *mut c_void = ptr::null_mut();
    let status = unsafe {
        ((*bs).locate_protocol)(
            &MP_SERVICES_PROTOCOL_GUID as *const _ as *mut _,
            ptr::null_mut(),
            &mut mp_ptr,
        )
    };
    if status != Status::SUCCESS || mp_ptr.is_null() {
        return (1, apic_ids);
    }

    let mp = mp_ptr as *mut MpServicesProtocol;
    let mut total = 0usize;
    let mut enabled = 0usize;
    let st = unsafe { ((*mp).get_number_of_processors)(mp, &mut total, &mut enabled) };
    if st != Status::SUCCESS || total == 0 {
        return (1, apic_ids);
    }

    let capped = total.min(MAX_VCPUS);
    let mut slot = 1usize;
    for i in 0..total {
        let mut info = EfiProcessorInformation {
            processor_id: 0,
            status_flag: 0,
            location: EfiCpuPhysicalLocation {
                package: 0,
                core: 0,
                thread: 0,
            },
        };
        if unsafe { ((*mp).get_processor_info)(mp, i, &mut info) } == Status::SUCCESS {
            let id = (info.processor_id & 0xFF) as u32;
            if id == bsp_apic_id {
                apic_ids[0] = id;
            } else if slot < capped {
                apic_ids[slot] = id;
                slot += 1;
            }
        }
    }

    // Fill any remaining slots sequentially if GetProcessorInfo didn't return all APs.
    let mut next_id = 1u32;
    while slot < capped {
        if next_id == bsp_apic_id {
            next_id += 1;
        }
        apic_ids[slot] = next_id;
        slot += 1;
        next_id += 1;
    }

    (capped, apic_ids)
}

fn print_conout(st: *mut SystemTable, msg: &str) {
    let con_out = unsafe { (*st).con_out };
    if con_out.is_null() {
        return;
    }
    let mut buf = [0u16; 160];
    let mut idx = 0usize;
    for b in msg.bytes() {
        if b == b'\n' {
            if idx + 2 >= buf.len() {
                buf[idx] = 0;
                unsafe {
                    let _ = ((*con_out).output_string)(con_out, buf.as_mut_ptr());
                }
                idx = 0;
            }
            buf[idx] = b'\r' as u16;
            buf[idx + 1] = b'\n' as u16;
            idx += 2;
        } else {
            if idx + 1 >= buf.len() {
                buf[idx] = 0;
                unsafe {
                    let _ = ((*con_out).output_string)(con_out, buf.as_mut_ptr());
                }
                idx = 0;
            }
            buf[idx] = b as u16;
            idx += 1;
        }
    }
    if idx > 0 {
        buf[idx] = 0;
        unsafe {
            let _ = ((*con_out).output_string)(con_out, buf.as_mut_ptr());
        }
    }
}

fn ensure_fxsr_enabled() {
    unsafe {
        Cr0::update(|f| {
            f.remove(Cr0Flags::EMULATE_COPROCESSOR | Cr0Flags::TASK_SWITCHED);
            f.insert(Cr0Flags::MONITOR_COPROCESSOR);
        });
        Cr4::update(|f| {
            f.insert(Cr4Flags::OSFXSR | Cr4Flags::OSXMMEXCPT_ENABLE);
        });
    }
}

/// Issue a `VMMCALL` from guest mode to verify the hypervisor is active.
fn guest_vmmcall_ping() -> (u64, u64) {
    let mut rax: u64 = HYPERCALL_MAGIC | (hypercall::PING as u64);
    let flags: u64;
    unsafe {
        asm!(
            "push rbx",
            "vmmcall",
            "mov {flags}, rbx",
            "pop rbx",
            inout("rax") rax,
            flags = out(reg) flags,
            out("rcx") _,
            out("rdx") _,
        );
    }
    (rax, flags)
}

#[unsafe(no_mangle)]
pub extern "efiapi" fn efi_main(image_handle: Handle, system_table: *mut SystemTable) -> Status {
    serial::init();
    hv_println!();
    hv_println!("========================================================");
    hv_println!("  blog_hv Type-1 Transparent AMD-V UEFI Hypervisor (SMP)");
    hv_println!("========================================================");
    print_conout(
        system_table,
        "blog_hv: initializing transparent AMD-V SMP hypervisor...\n",
    );

    let bs = unsafe { (*system_table).boot_services };
    if bs.is_null() {
        hv_println!("[HV] BootServices is null");
        return Status::ABORTED;
    }

    // 1. Inspect LoadedImageProtocol for our PE image bounds and boot volume handle.
    let mut li_ptr: *mut c_void = ptr::null_mut();
    let status = unsafe {
        ((*bs).handle_protocol)(
            image_handle,
            &loaded_image::PROTOCOL_GUID as *const _ as *mut _,
            &mut li_ptr,
        )
    };
    if status != Status::SUCCESS || li_ptr.is_null() {
        hv_println!(
            "[HV] Failed to open LoadedImageProtocol: {:#x}",
            status.as_usize()
        );
        return status;
    }
    let li = unsafe { &*(li_ptr as *const LoadedImageProtocol) };
    let image_base = li.image_base as u64;
    let image_size = li.image_size;
    let boot_device = li.device_handle;
    hv_println!(
        "[HV] UEFI loader image: base={:#x}, size={:#x} bytes",
        image_base,
        image_size
    );

    // 2. Verify AMD-V SVM support and enable EFER.SVME on BSP.
    let caps = match check_svm_support() {
        Ok(c) => c,
        Err(e) => {
            hv_println!("[HV] AMD-V SVM unavailable ({:?}); chainloading natively.", e);
            print_conout(
                system_table,
                "blog_hv: AMD-V unavailable; chainloading natively.\n",
            );
            return chainload::discover_and_chainload(system_table, bs, image_handle, boot_device);
        }
    };
    hv_println!(
        "[HV] SVM capabilities: rev={}, NASID={}, NPT={}, NRIPS={}, FlushByAsid={}, DecodeAssists={}",
        caps.revision,
        caps.nasid,
        caps.npt,
        caps.nrip_save,
        caps.flush_by_asid,
        caps.decode_assists
    );

    ensure_fxsr_enabled();
    unsafe { enable_svm() };

    // 3. Discover logical CPU count and APIC IDs for multicore SMP bring-up.
    let (total_cpus, apic_ids) = discover_cpus(bs);
    let lapic_base = host_lapic_base();
    hv_println!(
        "[HV] Topology: {} logical CPU(s), BSP APIC ID={}, LAPIC base={:#x}",
        total_cpus,
        apic_ids[0],
        lapic_base
    );

    // 4. Determine physical memory ceiling before allocating reserved memory.
    let Some(ram) = RamRanges::from_firmware(bs) else {
        hv_println!("[HV] Cannot read the RAM ranges from the UEFI memory map");
        return Status::UNSUPPORTED;
    };
    // At least 4 GiB, which covers the local APIC, the I/O APIC, and the firmware flash.
    let max_phys = ram.end().max(4 * PAGE_SIZE_1G);
    let npt_limit = ((max_phys + PAGE_SIZE_1G - 1) & !(PAGE_SIZE_1G - 1)).max(4 * PAGE_SIZE_1G);
    let host_map_limit = npt_limit.max(16 * PAGE_SIZE_1G);
    hv_println!(
        "[HV] Physical ceiling={:#x} -> NPT 1:1 limit={:#x}, Host CR3 limit={:#x}",
        max_phys,
        npt_limit,
        host_map_limit
    );

    // 5. Allocate 48 MiB of EfiReservedMemoryType below 4 GiB for all private hypervisor state.
    //    Keeping the arena below 4 GiB guarantees `host_cr3` and `host_gdtr` fit in 32-bit
    //    registers during the AP startup trampoline's protected-to-long-mode transition.
    let mut arena_base: PhysicalAddress = 0xFFFF_FFFF;
    let status = unsafe {
        ((*bs).allocate_pages)(
            efi::ALLOCATE_MAX_ADDRESS,
            efi::RESERVED_MEMORY_TYPE,
            ARENA_PAGES,
            &mut arena_base,
        )
    };
    if status != Status::SUCCESS || arena_base == 0 {
        hv_println!(
            "[HV] AllocatePages(EfiReservedMemoryType, {} pages) failed: {:#x}",
            ARENA_PAGES,
            status.as_usize()
        );
        return Status::OUT_OF_RESOURCES;
    }

    let mut arena = ReservedArena::new(arena_base, ARENA_PAGES);
    let arena_start = arena.base();
    let arena_end = arena.end();
    hv_println!(
        "[HV] Reserved hypervisor arena: [{:#x} .. {:#x}) ({} MiB)",
        arena_start,
        arena_end,
        (ARENA_PAGES * PAGE_SIZE) / (1024 * 1024)
    );

    // 6. Allocate a 4 KiB low-memory page (< 1 MiB) for the AP SIPI startup trampoline.
    let mut tramp_pa: PhysicalAddress = 0x0009_F000;
    let mut tramp_vec: u8 = 0;
    if total_cpus > 1 {
        let st = unsafe {
            ((*bs).allocate_pages)(
                efi::ALLOCATE_MAX_ADDRESS,
                efi::RESERVED_MEMORY_TYPE,
                1,
                &mut tramp_pa,
            )
        };
        if st != Status::SUCCESS || tramp_pa == 0 || tramp_pa >= 0x0010_0000 {
            hv_println!(
                "[HV] Failed to allocate <1 MiB AP trampoline page ({:#x}); falling back to 1 CPU",
                st.as_usize()
            );
            tramp_pa = 0;
        } else {
            tramp_vec = (tramp_pa >> 12) as u8;
            hv_println!(
                "[HV] Allocated AP SIPI trampoline page at PA={:#x} (vector={:#x})",
                tramp_pa,
                tramp_vec
            );
        }
    }
    let smp_enabled = total_cpus > 1 && tramp_pa != 0;

    // 7. Allocate shared MSRPM, IOPM, HostDescriptorTables, and private Host CR3.
    let msrpm_pa = arena.allocate_contiguous_zeroed_frames(2).expect("MSRPM alloc");
    let iopm_pa = arena.allocate_contiguous_zeroed_frames(3).expect("IOPM alloc");
    let device_iopm_pa = arena.allocate_contiguous_zeroed_frames(3).expect("device IOPM alloc");
    let host_tables_pages =
        (core::mem::size_of::<HostDescriptorTables>() + PAGE_SIZE - 1) / PAGE_SIZE;
    let host_tables_pa = arena
        .allocate_contiguous_zeroed_frames(host_tables_pages)
        .expect("HostDescriptorTables alloc");

    unsafe {
        if smp_enabled {
            init_smp_msrpm(phys_as_mut::<Msrpm>(&arena, msrpm_pa));
        } else {
            init_efer_shadow_msrpm(phys_as_mut::<Msrpm>(&arena, msrpm_pa));
        }
        phys_as_mut::<Iopm>(&arena, iopm_pa).intercept_all();
        let device_iopm = phys_as_mut::<Iopm>(&arena, device_iopm_pa);
        device_iopm.intercept_from(FIRST_PCI_IO_PORT);
        for port in LEGACY_DEVICE_PORTS.into_iter().flatten() {
            device_iopm.set_intercept_port(port, true);
        }
        phys_as_mut::<HostDescriptorTables>(&arena, host_tables_pa).init_in_place();
    }

    let host_cr3 = arena.allocate_zeroed_frame().expect("host CR3 alloc");
    identity_map_range_2m(
        &mut arena,
        host_cr3,
        0,
        host_map_limit,
        PTE_PRESENT | PTE_WRITABLE,
        PTE_PRESENT | PTE_WRITABLE,
        |_| {},
    )
    .expect("host CR3 identity map");

    // 8. Build shared 1:1 Nested Page Table; hide hypervisor arena, trampoline, and
    //    (during SMP AP bring-up) the xAPIC MMIO page `0xFEE0_0000`.
    let npt_root = if caps.npt {
        let root = arena.allocate_zeroed_frame().expect("NPT root alloc");
        identity_map_range_2m(&mut arena, root, 0, npt_limit, NPT_RW_FLAGS, NPT_RW_FLAGS, |_| {})
            .expect("NPT 1:1 identity map");
        unmap_range(&mut arena, root, arena_start, arena_end, NPT_RW_FLAGS, |_| {})
            .expect("NPT unmap hypervisor arena");
        if smp_enabled {
            // Windows reads reserved low memory, so the guest needs a page here. Give it a
            // blank one in place of the trampoline.
            let decoy = arena.allocate_zeroed_frame().expect("trampoline decoy alloc");
            map_4k(&mut arena, root, tramp_pa, decoy, NPT_RW_FLAGS, NPT_RW_FLAGS, |_| {})
                .expect("NPT trampoline decoy map");
            let _ = unmap_4k(&mut arena, root, lapic_base, NPT_RW_FLAGS, |_| {});
        }
        Some(root)
    } else {
        None
    };

    // 9. Pre-allocate CoW scratch pool (8 MiB = 2048 frames), SharedHvState, and per-CPU VcpuRuntimes.
    let scratch_base = arena
        .allocate_contiguous_zeroed_frames(SNAPSHOT_POOL_CAP)
        .expect("scratch pool alloc");
    let scratch_pool =
        ScratchFramePool::<SNAPSHOT_POOL_CAP>::from_contiguous(scratch_base, SNAPSHOT_POOL_CAP);
    let pristine_base = arena
        .allocate_contiguous_zeroed_frames(SNAPSHOT_MAX_DIRTY)
        .expect("pristine page copies alloc");

    let shared_pages = (core::mem::size_of::<SharedHvState>() + PAGE_SIZE - 1) / PAGE_SIZE;
    let shared_pa = arena
        .allocate_contiguous_zeroed_frames(shared_pages)
        .expect("SharedHvState alloc");
    let shared_ptr = shared_pa.as_u64() as *mut SharedHvState;

    let vcpu_pages = (core::mem::size_of::<VcpuRuntime>() + PAGE_SIZE - 1) / PAGE_SIZE;
    let active_cpus = if smp_enabled { total_cpus } else { 1 };

    let mut vcpu_ptrs = [ptr::null_mut::<VcpuRuntime>(); MAX_VCPUS];
    let mut vcpu_stacks = [0u64; MAX_VCPUS];
    let mut bsp_hsave_pa = x86_64::PhysAddr::zero();
    let mut bsp_guest_vmcb_pa = x86_64::PhysAddr::zero();

    for slot in 0..active_cpus {
        let hsave = arena.allocate_zeroed_frame().expect("HSAVE alloc");
        let host_vmcb = arena.allocate_zeroed_frame().expect("host VMCB alloc");
        let guest_vmcb = arena.allocate_zeroed_frame().expect("guest VMCB alloc");
        let stack_base = arena
            .allocate_contiguous_zeroed_frames(HOST_STACK_PAGES)
            .expect("vCPU host stack alloc");
        let stack_top = stack_base.as_u64() + (HOST_STACK_PAGES * PAGE_SIZE) as u64;
        let vcpu_pa = arena
            .allocate_contiguous_zeroed_frames(vcpu_pages)
            .expect("VcpuRuntime alloc");
        let vcpu_ptr = vcpu_pa.as_u64() as *mut VcpuRuntime;
        let asid = ((slot as u32) % (caps.nasid - 1)) + 1;

        unsafe {
            VcpuRuntime::init_in_place(
                vcpu_ptr,
                slot,
                apic_ids[slot],
                asid,
                hsave,
                host_vmcb,
                guest_vmcb,
                shared_ptr,
            );
        }
        vcpu_ptrs[slot] = vcpu_ptr;
        vcpu_stacks[slot] = stack_top;
        if slot == 0 {
            bsp_hsave_pa = hsave;
            bsp_guest_vmcb_pa = guest_vmcb;
        }
    }

    hv_println!(
        "[HV] Tables ready: CPUs={}, HostCR3={:#x}, NPT={:#x?}, ArenaFree={} pages",
        active_cpus,
        host_cr3.as_u64(),
        npt_root.map(|p| p.as_u64()),
        arena.remaining_pages()
    );

    // Move remaining arena and scratch pool into SharedHvState.
    unsafe {
        SharedHvState::init_in_place(
            shared_ptr,
            caps,
            msrpm_pa,
            iopm_pa,
            device_iopm_pa,
            ram,
            npt_root,
            arena_start,
            arena_end,
            tramp_pa,
            tramp_vec,
            lapic_base,
            active_cpus,
            arena,
            scratch_pool,
            pristine_base,
        );
        for slot in 0..active_cpus {
            (*shared_ptr).vcpu_ptrs[slot].store(vcpu_ptrs[slot] as u64, Ordering::Release);
            let apic_byte = (apic_ids[slot] & 0xFF) as usize;
            (*shared_ptr).apic_to_slot[apic_byte].store(slot as u8, Ordering::Release);
        }
        // Mark BSP APIC ID as already started.
        (*shared_ptr).ap_started[(apic_ids[0] & 0xFF) as usize].store(true, Ordering::Release);
    }

    let host_tables = unsafe { &*(host_tables_pa.as_u64() as *const HostDescriptorTables) };

    // 10. Install the <1 MiB AP startup trampoline and populate per-AP host stack table.
    if smp_enabled {
        unsafe {
            let installed_vec = install_ap_trampoline(
                tramp_pa as *mut u8,
                tramp_pa,
                host_cr3.as_u64(),
                &host_tables.gdtr as *const _ as u64,
                &host_tables.idtr as *const _ as u64,
                ap_rust_entry as *const () as usize as u64,
                shared_ptr as u64,
            );
            debug_assert_eq!(installed_vec, tramp_vec);
            for slot in 1..active_cpus {
                set_ap_trampoline_stack(
                    tramp_pa as *mut u8,
                    (apic_ids[slot] & 0xFF) as u8,
                    vcpu_stacks[slot],
                );
            }
        }
    }

    // 11. Program BSP VM_HSAVE_PA and install GetMemoryMap hook for our PE image.
    unsafe {
        Msr::new(MSR_VM_HSAVE_PA).write(bsp_hsave_pa.as_u64());
        install_get_memory_map_hook(bs, image_base, image_base + image_size);
    }
    hv_println!(
        "[HV] Installed GetMemoryMap reservation hook for [{:#x} .. {:#x})",
        image_base,
        image_base + image_size
    );

    // 12. Capture live UEFI CPU state and populate BSP pass-through VMCB.
    let live = unsafe { capture_live_cpu_state() };
    let bsp_vmcb_va = bsp_guest_vmcb_pa.as_u64() as *mut Vmcb;
    unsafe {
        init_passthrough_vmcb(
            &mut *bsp_vmcb_va,
            1,
            &live,
            msrpm_pa,
            Some(iopm_pa),
            npt_root,
        );
    }

    let bsp_vcpu_ptr = vcpu_ptrs[0];
    let pivot = HostPivotParams {
        guest_vmcb_pa: bsp_guest_vmcb_pa.as_u64(),
        host_cr3: host_cr3.as_u64(),
        host_gdtr_ptr: &host_tables.gdtr as *const _ as u64,
        host_idtr_ptr: &host_tables.idtr as *const _ as u64,
        host_rsp: vcpu_stacks[0],
        host_entry: host_vmexit_loop as *const () as usize as u64,
        host_ctx: bsp_vcpu_ptr as u64,
        use_xsave: 0,
    };

    hv_println!("[HV] Launching transparent AMD-V SMP virtualization on BSP (VMRUN)...");

    // IMPORTANT: Once `svm_capture_and_launch` returns 0, this CPU is executing
    // inside AMD-V GUEST mode where `[arena_start..arena_end)` is unmapped in NPT!
    let launch_res = unsafe {
        svm_capture_and_launch(
            bsp_vmcb_va,
            core::ptr::addr_of_mut!((*bsp_vcpu_ptr).guest_regs),
            core::ptr::addr_of_mut!((*bsp_vcpu_ptr).guest_xsave),
            &pivot as *const HostPivotParams,
        )
    };
    if launch_res != 0 {
        hv_println!("[GUEST] Unexpected launch_res={}", launch_res);
        return Status::ABORTED;
    }

    // === NOW RUNNING TRANSPARENTLY INSIDE AMD-V GUEST MODE ===
    let (ping_reply, hv_flags) = guest_vmmcall_ping();
    let cpuid_ext = core::arch::x86_64::__cpuid_count(0x8000_0001, 0);
    let guest_efer = unsafe { Msr::new(MSR_EFER).read() };

    hv_println!(
        "[GUEST] Virtualization active! VMMCALL PING={:#x} (expected {:#x}), flags={:#x} (online_vcpus={})",
        ping_reply,
        HYPERCALL_PING_REPLY,
        hv_flags,
        (hv_flags >> 8) & 0xFF
    );
    hv_println!(
        "[GUEST] Transparency checks: CPUID_80000001_ECX[SVM]={}, RDMSR_EFER[SVME]={}",
        (cpuid_ext.ecx >> 2) & 1,
        (guest_efer >> 12) & 1
    );

    if ping_reply != HYPERCALL_PING_REPLY {
        hv_println!("[GUEST] ERROR: VMMCALL PING mismatch!");
        return Status::ABORTED;
    }
    print_conout(
        system_table,
        "blog_hv: AMD-V SMP pass-through active; chainloading guest OS...\n",
    );

    // 13. Chainload Ubuntu Linux or Windows 11 inside the virtualized UEFI environment.
    chainload::discover_and_chainload(system_table, bs, image_handle, boot_device)
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    hv_println!("[HV PANIC] {}", info);
    loop {
        x86_64::instructions::hlt();
    }
}
