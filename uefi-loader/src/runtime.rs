//! Multicore (SMP) hypervisor runtime, AP startup entry, xAPIC/x2APIC
//! `INIT-SIPI-SIPI` interception, NMI snapshot rendezvous, and `#VMEXIT` loop.

use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering};

use hypervisor::svm::{
    SvmCapabilities,
    lapic::{
        DecodedIcr, IcrDeliveryMode, IcrShorthand, LapicMmioOp, decode_lapic_mmio,
        send_nmi_all_excluding_self, send_nmi_to_apic, write_guest_gpr32, xapic_read, xapic_write,
    },
    paging::{
        NPT_RW_FLAGS, PAGE_SIZE_2M, make_gb_range_writable, map_2m, map_4k, translate_gpa_to_hpa,
        translate_gva_to_gpa,
    },
    passthrough::{
        CpuidFilter, MsrExitResult, ack_host_nmi, handle_efer_msr_exit, handle_passthrough_cpuid,
        init_real_mode_ap_vmcb, inject_ud,
    },
    snapshot::{HYPERCALL_PING_REPLY, SnapshotEngine, decode_hypercall, hypercall},
    vmcb::{
        GuestRegisters, LAPIC_ICR_HIGH_OFFSET, LAPIC_ICR_LOW_OFFSET, MSR_VM_HSAVE_PA,
        MSR_X2APIC_ICR, Vmcb, XSaveArea, event_inj, exit_code, npf_info1,
    },
    vmrun::{svm_vmrun_xsave, vmrun_flags},
};
use hypervisor::utils::ScratchFramePool;
use spin::Mutex;
use x86_64::{PhysAddr, registers::model_specific::Msr};

use crate::hv_println;
use crate::memmap::ReservedArena;
use crate::serial;

/// Maximum logical CPUs supported simultaneously under SMP AMD-V.
pub const MAX_VCPUS: usize = 16;
/// Maximum tracked dirty pages and scratch frames for live OS snapshotting (8 MiB).
pub const SNAPSHOT_MAX_DIRTY: usize = 2048;
pub const SNAPSHOT_POOL_CAP: usize = 2048;

/// Rendezvous operations broadcast across all online vCPUs via NMI.
const REND_CAPTURE: u8 = 1;
const REND_RESTORE: u8 = 2;
const REND_RELEASE: u8 = 3;

/// Virtual INIT/SIPI re-initialization state for already-virtualized APs.
const AP_REINIT_IDLE: u8 = 0;
const AP_REINIT_INIT: u8 = 1;
const AP_REINIT_SIPI: u8 = 2;

/// Spinlock-protected mutable state shared across all vCPUs.
pub struct SharedMutable {
    pub arena: ReservedArena,
    pub snapshot: SnapshotEngine<SNAPSHOT_MAX_DIRTY, SNAPSHOT_POOL_CAP>,
    pub dynamic_mmio_maps: u64,
    pub xapic_icr_hi_shadow: u32,
}

/// Global hypervisor state shared across BSP and all Application Processors.
#[repr(C, align(4096))]
pub struct SharedHvState {
    pub capabilities: SvmCapabilities,
    pub msrpm_pa: PhysAddr,
    pub iopm_pa: PhysAddr,
    pub npt_root: Option<PhysAddr>,
    pub arena_start: u64,
    pub arena_end: u64,
    pub tramp_pa: u64,
    pub tramp_vec: u8,
    pub lapic_base: u64,
    pub total_cpus: usize,
    pub cpuid_filter: CpuidFilter,
    pub online_vcpus: AtomicUsize,
    pub os_online_vcpus: AtomicUsize,
    pub lapic_passthrough_restored: AtomicBool,
    pub ap_sipi_vectors: [AtomicU8; 256],
    pub ap_started: [AtomicBool; 256],
    pub ap_reinit_state: [AtomicU8; 256],
    pub ap_os_counted: [AtomicBool; 256],
    pub apic_to_slot: [AtomicU8; 256],
    pub next_ap_slot: AtomicUsize,
    pub vcpu_ptrs: [AtomicU64; MAX_VCPUS],
    // SMP snapshot rendezvous coordination (2-phase barrier, migration-safe)
    pub rendezvous_lock: Mutex<()>,
    pub rendezvous_active: AtomicBool,
    pub rendezvous_op: AtomicU8,
    pub rendezvous_arrived: AtomicUsize,
    pub rendezvous_departed: AtomicUsize,
    pub rendezvous_epoch: AtomicUsize,
    pub rendezvous_tsc_offset: AtomicU64,
    pub rendezvous_reset_num: AtomicU64,
    pub snap_capture_vcpu: AtomicUsize,
    pub mutable: Mutex<SharedMutable>,
}

/// Per-core hypervisor runtime state allocated inside `ReservedArena`.
#[repr(C, align(4096))]
pub struct VcpuRuntime {
    pub vcpu_index: usize,
    pub apic_id: u32,
    pub asid: u32,
    pub hsave_pa: PhysAddr,
    pub host_vmcb_pa: PhysAddr,
    pub guest_vmcb_pa: PhysAddr,
    pub shared: *mut SharedHvState,
    pub guest_regs: GuestRegisters,
    pub guest_xsave: XSaveArea,
    pub host_xsave: XSaveArea,
    // Per-vCPU snapshot save buffers for SMP capture/restore
    pub snap_vmcb: Vmcb,
    pub snap_regs: GuestRegisters,
    pub snap_xsave: XSaveArea,
    pub snap_lapic_tmict: u32,
    pub snap_lapic_tmcct: u32,
    pub has_run: bool,
    pub pending_tlb_flush: AtomicBool,
    pub cpuid_exits: u64,
    pub efer_rd_exits: u64,
    pub efer_wr_exits: u64,
    pub vmmcall_exits: u64,
    pub npf_exits: u64,
    pub icr_exits: u64,
}

impl SharedHvState {
    /// Initialize `SharedHvState` in place inside reserved physical memory.
    ///
    /// # Safety
    /// `dst` must point to zeroed, 4 KiB-aligned, exclusively owned reserved memory.
    #[allow(clippy::too_many_arguments)]
    pub unsafe fn init_in_place(
        dst: *mut Self,
        capabilities: SvmCapabilities,
        msrpm_pa: PhysAddr,
        iopm_pa: PhysAddr,
        npt_root: Option<PhysAddr>,
        arena_start: u64,
        arena_end: u64,
        tramp_pa: u64,
        tramp_vec: u8,
        lapic_base: u64,
        total_cpus: usize,
        arena: ReservedArena,
        scratch_pool: ScratchFramePool<SNAPSHOT_POOL_CAP>,
    ) {
        unsafe {
            core::ptr::write_bytes(dst as *mut u8, 0, core::mem::size_of::<Self>());
            core::ptr::addr_of_mut!((*dst).capabilities).write(capabilities);
            core::ptr::addr_of_mut!((*dst).msrpm_pa).write(msrpm_pa);
            core::ptr::addr_of_mut!((*dst).iopm_pa).write(iopm_pa);
            core::ptr::addr_of_mut!((*dst).npt_root).write(npt_root);
            core::ptr::addr_of_mut!((*dst).arena_start).write(arena_start);
            core::ptr::addr_of_mut!((*dst).arena_end).write(arena_end);
            core::ptr::addr_of_mut!((*dst).tramp_pa).write(tramp_pa);
            core::ptr::addr_of_mut!((*dst).tramp_vec).write(tramp_vec);
            core::ptr::addr_of_mut!((*dst).lapic_base).write(lapic_base);
            core::ptr::addr_of_mut!((*dst).total_cpus).write(total_cpus);
            core::ptr::addr_of_mut!((*dst).cpuid_filter).write(CpuidFilter::default());
            core::ptr::addr_of_mut!((*dst).online_vcpus).write(AtomicUsize::new(1));
            core::ptr::addr_of_mut!((*dst).os_online_vcpus).write(AtomicUsize::new(1));
            core::ptr::addr_of_mut!((*dst).lapic_passthrough_restored)
                .write(AtomicBool::new(total_cpus <= 1));
            core::ptr::addr_of_mut!((*dst).next_ap_slot).write(AtomicUsize::new(1));
            core::ptr::addr_of_mut!((*dst).rendezvous_lock).write(Mutex::new(()));

            for i in 0..256 {
                (*dst).apic_to_slot[i].store(0xFF, Ordering::Relaxed);
            }

            let mut_ptr = core::ptr::addr_of_mut!((*dst).mutable);
            // Initialize Mutex<SharedMutable> in place without copying large SnapshotEngine on stack.
            let inner = Mutex::new(core::mem::MaybeUninit::<SharedMutable>::zeroed());
            core::ptr::write(mut_ptr as *mut Mutex<core::mem::MaybeUninit<SharedMutable>>, inner);
            {
                let mut guard = (*mut_ptr).lock();
                let sm = &mut *guard as *mut SharedMutable;
                core::ptr::addr_of_mut!((*sm).arena).write(arena);
                SnapshotEngine::init_in_place(core::ptr::addr_of_mut!((*sm).snapshot), scratch_pool);
                core::ptr::addr_of_mut!((*sm).dynamic_mmio_maps).write(0);
                core::ptr::addr_of_mut!((*sm).xapic_icr_hi_shadow).write(0);
            }
        }
    }

    /// Re-map the xAPIC MMIO page (`0xFEE0_0000`) back into NPT as 1:1 writable
    /// pass-through once all APs are running inside AMD-V.
    pub fn maybe_restore_lapic_passthrough(&self) {
        if !crate::memmap::has_exited_boot_services() {
            return;
        }
        if self.os_online_vcpus.load(Ordering::Acquire) < self.total_cpus {
            return;
        }
        if self.lapic_passthrough_restored.swap(true, Ordering::AcqRel) {
            return;
        }
        let Some(npt_root) = self.npt_root else {
            return;
        };
        {
            let mut guard = self.mutable.lock();
            let _ = map_4k(
                &mut guard.arena,
                npt_root,
                self.lapic_base,
                PhysAddr::new(self.lapic_base),
                NPT_RW_FLAGS,
                NPT_RW_FLAGS,
                |_| {},
            );
        }
        // Request a TLB flush on all active vCPUs so they immediately pick up the 1:1 LAPIC mapping.
        for i in 0..MAX_VCPUS {
            let ptr = self.vcpu_ptrs[i].load(Ordering::Acquire) as *mut VcpuRuntime;
            if !ptr.is_null() {
                unsafe { (*ptr).pending_tlb_flush.store(true, Ordering::Release) };
            }
        }
        hv_println!(
            "[HV] All {}/{} vCPUs online inside AMD-V; restored 1:1 xAPIC pass-through at {:#x}.",
            self.online_vcpus.load(Ordering::Acquire),
            self.total_cpus,
            self.lapic_base
        );
    }
}

impl VcpuRuntime {
    /// Initialize a per-core `VcpuRuntime` in place inside reserved physical memory.
    ///
    /// # Safety
    /// `dst` must point to zeroed, 4 KiB-aligned, exclusively owned reserved memory.
    #[allow(clippy::too_many_arguments)]
    pub unsafe fn init_in_place(
        dst: *mut Self,
        vcpu_index: usize,
        apic_id: u32,
        asid: u32,
        hsave_pa: PhysAddr,
        host_vmcb_pa: PhysAddr,
        guest_vmcb_pa: PhysAddr,
        shared: *mut SharedHvState,
    ) {
        unsafe {
            core::ptr::write_bytes(dst as *mut u8, 0, core::mem::size_of::<Self>());
            core::ptr::addr_of_mut!((*dst).vcpu_index).write(vcpu_index);
            core::ptr::addr_of_mut!((*dst).apic_id).write(apic_id);
            core::ptr::addr_of_mut!((*dst).asid).write(asid);
            core::ptr::addr_of_mut!((*dst).hsave_pa).write(hsave_pa);
            core::ptr::addr_of_mut!((*dst).host_vmcb_pa).write(host_vmcb_pa);
            core::ptr::addr_of_mut!((*dst).guest_vmcb_pa).write(guest_vmcb_pa);
            core::ptr::addr_of_mut!((*dst).shared).write(shared);
            core::ptr::addr_of_mut!((*dst).guest_regs).write(GuestRegisters::default());
            core::ptr::addr_of_mut!((*dst).guest_xsave).write(XSaveArea::new_initial());
            core::ptr::addr_of_mut!((*dst).host_xsave).write(XSaveArea::new_initial());
            core::ptr::addr_of_mut!((*dst).snap_xsave).write(XSaveArea::new_initial());
            core::ptr::addr_of_mut!((*dst).pending_tlb_flush).write(AtomicBool::new(false));
        }
    }

    #[inline]
    fn advance_rip(&self, shared: &SharedHvState, vmcb: &mut Vmcb, fallback_len: u64) {
        if shared.capabilities.nrip_save && vmcb.control.nrip != 0 {
            vmcb.save.rip = vmcb.control.nrip;
        } else {
            vmcb.save.rip = vmcb.save.rip.wrapping_add(fallback_len);
        }
    }
}

/// 64-bit host entry point jumped to by `ap_trampoline.rs` on every Application
/// Processor after the BSP redirects the OS's `SIPI`.
pub extern "sysv64" fn ap_rust_entry(shared_ctx: *mut u8, apic_id: u32) -> ! {
    let shared = unsafe { &mut *(shared_ctx as *mut SharedHvState) };

    // Locate or claim this AP's pre-allocated VcpuRuntime slot.
    let apic_byte = (apic_id & 0xFF) as usize;
    let mut slot = shared.apic_to_slot[apic_byte].load(Ordering::Acquire) as usize;
    if slot >= MAX_VCPUS {
        slot = shared.next_ap_slot.fetch_add(1, Ordering::AcqRel);
        if slot >= MAX_VCPUS {
            hv_println!("[HV] AP APIC ID={} exceeded MAX_VCPUS={}", apic_id, MAX_VCPUS);
            halt_forever();
        }
        shared.apic_to_slot[apic_byte].store(slot as u8, Ordering::Release);
    }

    let vcpu_ptr = shared.vcpu_ptrs[slot].load(Ordering::Acquire) as *mut VcpuRuntime;
    if vcpu_ptr.is_null() {
        hv_println!("[HV] AP slot {} has null VcpuRuntime", slot);
        halt_forever();
    }
    let vcpu = unsafe { &mut *vcpu_ptr };
    vcpu.apic_id = apic_id;

    // Program this AP's private VM_HSAVE_PA (EFER.SVME was enabled in the trampoline).
    unsafe {
        Msr::new(MSR_VM_HSAVE_PA).write(vcpu.hsave_pa.as_u64());
    }

    // Retrieve the OS's real-mode SIPI start vector recorded when the BSP sent SIPI.
    let sipi_vec = shared.ap_sipi_vectors[apic_byte].load(Ordering::Acquire);
    let vmcb = unsafe { &mut *(vcpu.guest_vmcb_pa.as_u64() as *mut Vmcb) };
    init_real_mode_ap_vmcb(
        vmcb,
        vcpu.asid,
        sipi_vec,
        shared.msrpm_pa,
        Some(shared.iopm_pa),
        shared.npt_root,
    );

    let now_online = shared.online_vcpus.fetch_add(1, Ordering::AcqRel) + 1;
    hv_println!(
        "[HV] AP #{} (APIC ID={}) online inside AMD-V -> guest real-mode SIPI {:#06x}:0000 ({}/{} online)",
        slot,
        apic_id,
        (sipi_vec as u16) << 8,
        now_online,
        shared.total_cpus
    );

    host_vmexit_loop(vcpu_ptr as *mut u8)
}

/// Permanent per-vCPU `#VMEXIT` dispatch loop running on each core's private
/// `host_stack` (and shared `host_cr3`/`host_gdt`/`host_idt`) with `GIF = 0`.
pub extern "sysv64" fn host_vmexit_loop(ctx: *mut u8) -> ! {
    let vcpu = unsafe { &mut *(ctx as *mut VcpuRuntime) };
    let shared = unsafe { &*vcpu.shared };
    let flush_by_asid = shared.capabilities.flush_by_asid;

    loop {
        let vmcb = unsafe { &mut *(vcpu.guest_vmcb_pa.as_u64() as *mut Vmcb) };
        vmcb.control.vmcb_clean = 0;
        vmcb.control.nrip = 0;
        if vcpu.pending_tlb_flush.swap(false, Ordering::AcqRel) {
            vmcb.control.tlb_control = if flush_by_asid { 3 } else { 1 };
        } else if !vcpu.has_run && vmcb.control.tlb_control == 0 {
            vmcb.control.tlb_control = 1;
        }

        unsafe {
            svm_vmrun_xsave(
                vcpu.guest_vmcb_pa.as_u64(),
                vcpu.host_vmcb_pa.as_u64(),
                &mut vcpu.guest_regs as *mut GuestRegisters,
                &mut vcpu.guest_xsave as *mut XSaveArea,
                &mut vcpu.host_xsave as *mut XSaveArea,
                vmrun_flags::KEEP_GIF_CLEAR,
            );
        }
        vcpu.has_run = true;

        let vmcb = unsafe { &mut *(vcpu.guest_vmcb_pa.as_u64() as *mut Vmcb) };
        vmcb.control.tlb_control = 0;

        let code = vmcb.control.exit_code;
        let info1 = vmcb.control.exit_info_1;
        let info2 = vmcb.control.exit_info_2;

        match code {
            exit_code::CPUID => {
                vcpu.cpuid_exits += 1;
                handle_passthrough_cpuid(vmcb, &mut vcpu.guest_regs, shared.cpuid_filter);
                vcpu.advance_rip(shared, vmcb, 2);
            }

            exit_code::MSR => {
                handle_msr_exit(vcpu, shared, vmcb, info1 != 0);
            }

            exit_code::VMMCALL => {
                vcpu.vmmcall_exits += 1;
                handle_vmmcall(vcpu, shared, vmcb, flush_by_asid);
            }

            exit_code::NPF => {
                vcpu.npf_exits += 1;
                handle_npf(vcpu, shared, vmcb, info1, info2, flush_by_asid);
            }

            exit_code::NMI => {
                // Consume the pending physical NMI on the host via `idt[2]` (`iretq`) so
                // it does not immediately re-trigger `VMEXIT_NMI` on the next `VMRUN`.
                unsafe { ack_host_nmi() };

                let apic_byte = (vcpu.apic_id & 0xFF) as usize;
                let reinit_st = shared.ap_reinit_state[apic_byte].load(Ordering::Acquire);
                if vcpu.vcpu_index != 0
                    && (reinit_st == AP_REINIT_INIT || reinit_st == AP_REINIT_SIPI)
                {
                    // Virtual INIT delivered via edge-triggered NMI (avoids AMD-V's
                    // latched hardware INIT loop). Wait for the OS's SIPI vector.
                    while shared.ap_reinit_state[apic_byte].load(Ordering::Acquire)
                        != AP_REINIT_SIPI
                    {
                        core::hint::spin_loop();
                    }
                    let new_vec = shared.ap_sipi_vectors[apic_byte].load(Ordering::Acquire);
                    shared.ap_reinit_state[apic_byte].store(AP_REINIT_IDLE, Ordering::Release);
                    vcpu.guest_regs = GuestRegisters::default();
                    vcpu.guest_xsave = XSaveArea::new_initial();
                    unsafe {
                        core::ptr::write_bytes(
                            vmcb as *mut Vmcb as *mut u8,
                            0,
                            core::mem::size_of::<Vmcb>(),
                        );
                    }
                    init_real_mode_ap_vmcb(
                        vmcb,
                        vcpu.asid,
                        new_vec,
                        shared.msrpm_pa,
                        Some(shared.iopm_pa),
                        shared.npt_root,
                    );
                    hv_println!(
                        "[HV] AP #{} (APIC ID={}) re-initialized via virtual INIT -> guest SIPI {:#06x}:0000",
                        vcpu.vcpu_index,
                        vcpu.apic_id,
                        (new_vec as u16) << 8,
                    );
                } else if shared.rendezvous_active.load(Ordering::Acquire) {
                    participate_in_rendezvous(vcpu, shared, vmcb, flush_by_asid);
                } else {
                    // Genuine guest/hardware NMI: re-inject into the guest transparently.
                    vmcb.control.event_inj = event_inj::NMI;
                }
            }

            exit_code::INIT => {
                hv_println!(
                    "[HV] Unexpected hardware VMEXIT_INIT on vCPU #{} (APIC ID={})",
                    vcpu.vcpu_index,
                    vcpu.apic_id
                );
            }

            exit_code::IOIO => {
                let mut guard = shared.mutable.lock();
                if guard.snapshot.is_fuzz_mode() {
                    if let Some(npt_root) = shared.npt_root {
                        let tsc = unsafe { core::arch::x86_64::_rdtsc() };
                        let sm = &mut *guard;
                        match sm.snapshot.handle_io_bailout(
                            vmcb,
                            &mut vcpu.guest_regs,
                            &mut vcpu.guest_xsave,
                            npt_root,
                            &sm.arena,
                            tsc,
                            flush_by_asid,
                        ) {
                            Ok(reset_num) => {
                                hv_println!(
                                    "[HV] Fuzz IOIO bailout (info1={:#x}) -> reset #{}",
                                    info1,
                                    reset_num
                                );
                            }
                            Err(e) => {
                                hv_println!("[HV] Fuzz IOIO bailout restore error: {:?}", e);
                            }
                        }
                    }
                } else {
                    vcpu.advance_rip(shared, vmcb, 1);
                }
            }

            exit_code::VMRUN
            | exit_code::VMLOAD
            | exit_code::VMSAVE
            | exit_code::STGI
            | exit_code::CLGI
            | exit_code::SKINIT => {
                inject_ud(vmcb);
            }

            exit_code::INVALID => {
                hv_println!("[HV] FATAL VMEXIT_INVALID on vCPU #{}!", vcpu.vcpu_index);
                dump_vmcb(vmcb);
                halt_forever();
            }

            exit_code::SHUTDOWN => {
                hv_println!(
                    "[HV] vCPU #{} triple-fault (VMEXIT_SHUTDOWN) after {} CPUID, {} EFER WRMSR, {} VMMCALL, {} NPF",
                    vcpu.vcpu_index,
                    vcpu.cpuid_exits,
                    vcpu.efer_wr_exits,
                    vcpu.vmmcall_exits,
                    vcpu.npf_exits
                );
                dump_vmcb(vmcb);
                halt_forever();
            }

            other => {
                hv_println!(
                    "[HV] FATAL unexpected VM-Exit on vCPU #{} code={:#x} info1={:#x} info2={:#x}",
                    vcpu.vcpu_index,
                    other,
                    info1,
                    info2
                );
                dump_vmcb(vmcb);
                halt_forever();
            }
        }
    }
}

/// Handle `RDMSR` / `WRMSR` exits (`IA32_EFER` shadowing and x2APIC ICR `0x830`).
fn handle_msr_exit(vcpu: &mut VcpuRuntime, shared: &SharedHvState, vmcb: &mut Vmcb, is_write: bool) {
    let msr = vcpu.guest_regs.rcx as u32;

    if is_write && msr == MSR_X2APIC_ICR {
        vcpu.icr_exits += 1;
        let icr = ((vcpu.guest_regs.rdx & 0xFFFF_FFFF) << 32) | (vmcb.save.rax & 0xFFFF_FFFF);
        let decoded = DecodedIcr::from_x2apic(icr);
        if let Some(rewritten_lo) = process_sipi_intercept(shared, icr as u32, decoded) {
            let final_icr = (icr & 0xFFFF_FFFF_0000_0000) | (rewritten_lo as u64);
            unsafe {
                Msr::new(MSR_X2APIC_ICR).write(final_icr);
            }
        }
        vcpu.advance_rip(shared, vmcb, 2);
        return;
    }

    if is_write {
        vcpu.efer_wr_exits += 1;
    } else {
        vcpu.efer_rd_exits += 1;
    }
    match handle_efer_msr_exit(vmcb, &mut vcpu.guest_regs, is_write) {
        MsrExitResult::Handled => {
            if is_write && vcpu.efer_wr_exits <= 8 {
                hv_println!(
                    "[HV] vCPU #{} EFER WRMSR #{} at RIP={:#x} -> guest EFER={:#x}",
                    vcpu.vcpu_index,
                    vcpu.efer_wr_exits,
                    vmcb.save.rip,
                    vmcb.save.efer
                );
            }
            // Once a post-ExitBootServices AP writes EFER.LME=1 (entering 64-bit OS kernel),
            // count it as fully booted by the OS and restore 1:1 xAPIC pass-through once all
            // APs reach 64-bit mode.
            if is_write
                && vcpu.vcpu_index != 0
                && (vmcb.save.efer & (1 << 8)) != 0
                && crate::memmap::has_exited_boot_services()
            {
                let apic_byte = (vcpu.apic_id & 0xFF) as usize;
                if !shared.ap_os_counted[apic_byte].swap(true, Ordering::AcqRel) {
                    let os_now = shared.os_online_vcpus.fetch_add(1, Ordering::AcqRel) + 1;
                    hv_println!(
                        "[HV] AP #{} (APIC ID={}) entered 64-bit guest OS ({}/{} OS online)",
                        vcpu.vcpu_index,
                        vcpu.apic_id,
                        os_now,
                        shared.total_cpus
                    );
                    shared.maybe_restore_lapic_passthrough();
                }
            }
            vcpu.advance_rip(shared, vmcb, 2);
        }
        MsrExitResult::InjectedGp => {
            hv_println!(
                "[HV] vCPU #{} EFER WRMSR reserved-bit fault at RIP={:#x} -> #GP(0)",
                vcpu.vcpu_index,
                vmcb.save.rip
            );
        }
        MsrExitResult::Unhandled(m) => {
            hv_println!(
                "[HV] vCPU #{} unhandled MSR {:#x} at RIP={:#x} -> #GP(0)",
                vcpu.vcpu_index,
                m,
                vmcb.save.rip
            );
            vmcb.control.event_inj = event_inj::exception_with_error(13, 0);
        }
    }
}

/// Inspect an ICR write (xAPIC or x2APIC). Returns `Some(icr_lo_to_send)` if
/// the IPI should be forwarded to hardware, or `None` to handle/drop in software.
fn process_sipi_intercept(shared: &SharedHvState, icr_lo: u32, decoded: DecodedIcr) -> Option<u32> {
    if decoded.delivery_mode == IcrDeliveryMode::Init {
        if !decoded.level_assert {
            // Drop legacy INIT Level De-assert for already-virtualized APs.
            match decoded.shorthand {
                IcrShorthand::NoShorthand => {
                    let apic = (decoded.dest_apic_id & 0xFF) as usize;
                    if shared.ap_started[apic].load(Ordering::Acquire) {
                        return None;
                    }
                }
                IcrShorthand::AllExcludingSelf => {
                    if shared.online_vcpus.load(Ordering::Acquire) > 1 {
                        return None;
                    }
                }
                _ => {}
            }
            return Some(icr_lo);
        }

        // INIT Level Assert: for cold (unvirtualized) APs, forward hardware INIT so they enter
        // hardware Wait-for-SIPI. For already-virtualized APs, NEVER forward hardware INIT
        // (AMD-V keeps INIT latched across VMEXIT_INIT); instead deliver a virtual INIT via
        // an edge-triggered NMI that parks the AP cleanly at VMEXIT_NMI until SIPI arrives.
        match decoded.shorthand {
            IcrShorthand::NoShorthand => {
                let apic = (decoded.dest_apic_id & 0xFF) as usize;
                if shared.ap_started[apic].load(Ordering::Acquire) {
                    if shared.ap_reinit_state[apic].swap(AP_REINIT_INIT, Ordering::AcqRel)
                        == AP_REINIT_IDLE
                    {
                        unsafe { send_nmi_to_apic(decoded.dest_apic_id) };
                    }
                    return None;
                }
            }
            IcrShorthand::AllExcludingSelf => {
                let mut any_virtualized = false;
                let mut any_cold = false;
                for slot in 1..shared.total_cpus {
                    let ptr = shared.vcpu_ptrs[slot].load(Ordering::Acquire) as *const VcpuRuntime;
                    if ptr.is_null() {
                        continue;
                    }
                    let apic = (unsafe { (*ptr).apic_id } & 0xFF) as usize;
                    if shared.ap_started[apic].load(Ordering::Acquire) {
                        shared.ap_reinit_state[apic].store(AP_REINIT_INIT, Ordering::Release);
                        any_virtualized = true;
                    } else {
                        any_cold = true;
                    }
                }
                if any_virtualized && !any_cold {
                    unsafe { send_nmi_all_excluding_self() };
                    return None;
                }
            }
            _ => {}
        }
        return Some(icr_lo);
    }

    if decoded.delivery_mode != IcrDeliveryMode::Sipi {
        return Some(icr_lo);
    }

    let guest_vec = decoded.vector;
    match decoded.shorthand {
        IcrShorthand::NoShorthand => {
            let apic = (decoded.dest_apic_id & 0xFF) as usize;
            if !shared.ap_started[apic].swap(true, Ordering::AcqRel) {
                shared.ap_sipi_vectors[apic].store(guest_vec, Ordering::Release);
                hv_println!(
                    "[HV] Redirecting SIPI for APIC ID={} (guest vec={:#x} -> trampoline vec={:#x})",
                    apic,
                    guest_vec,
                    shared.tramp_vec
                );
                Some((icr_lo & !0xFF) | (shared.tramp_vec as u32))
            } else if shared.ap_reinit_state[apic].load(Ordering::Acquire) == AP_REINIT_INIT {
                shared.ap_sipi_vectors[apic].store(guest_vec, Ordering::Release);
                shared.ap_reinit_state[apic].store(AP_REINIT_SIPI, Ordering::Release);
                None
            } else {
                // Drop duplicate second SIPI from INIT-SIPI-SIPI.
                None
            }
        }
        IcrShorthand::AllExcludingSelf => {
            let mut any_cold = false;
            for apic in 1..256 {
                if !shared.ap_started[apic].swap(true, Ordering::AcqRel) {
                    shared.ap_sipi_vectors[apic].store(guest_vec, Ordering::Release);
                    any_cold = true;
                } else if shared.ap_reinit_state[apic].load(Ordering::Acquire) == AP_REINIT_INIT {
                    shared.ap_sipi_vectors[apic].store(guest_vec, Ordering::Release);
                    shared.ap_reinit_state[apic].store(AP_REINIT_SIPI, Ordering::Release);
                }
            }
            if any_cold {
                hv_println!(
                    "[HV] Redirecting broadcast SIPI (guest vec={:#x} -> trampoline vec={:#x})",
                    guest_vec,
                    shared.tramp_vec
                );
                Some((icr_lo & !0xFF) | (shared.tramp_vec as u32))
            } else {
                None
            }
        }
        _ => Some(icr_lo),
    }
}

/// Local APIC Timer Initial Count (`0x380`) and Current Count (`0x390`) offsets.
const LAPIC_TMICT_OFFSET: u64 = 0x380;
const LAPIC_TMCCT_OFFSET: u64 = 0x390;

#[inline]
fn save_lapic_timer(vcpu: &mut VcpuRuntime, shared: &SharedHvState) {
    vcpu.snap_lapic_tmict = unsafe { xapic_read(shared.lapic_base, LAPIC_TMICT_OFFSET) };
    vcpu.snap_lapic_tmcct = unsafe { xapic_read(shared.lapic_base, LAPIC_TMCCT_OFFSET) };
}

#[inline]
fn restore_lapic_timer(vcpu: &VcpuRuntime, shared: &SharedHvState) {
    if vcpu.snap_lapic_tmict != 0 {
        let count = vcpu.snap_lapic_tmcct.max(10_000);
        unsafe { xapic_write(shared.lapic_base, LAPIC_TMICT_OFFSET, count) };
    }
}

/// Sibling vCPU barrier handler invoked on `VMEXIT_NMI` during SMP snapshot ops.
fn participate_in_rendezvous(
    vcpu: &mut VcpuRuntime,
    shared: &SharedHvState,
    vmcb: &mut Vmcb,
    flush_by_asid: bool,
) {
    let epoch_before = shared.rendezvous_epoch.load(Ordering::Acquire);
    let op = shared.rendezvous_op.load(Ordering::Acquire);

    if op == REND_CAPTURE {
        vcpu.snap_vmcb = *vmcb;
        vcpu.snap_regs = vcpu.guest_regs;
        vcpu.snap_xsave = vcpu.guest_xsave;
        save_lapic_timer(vcpu, shared);
    }

    // Signal arrival at the barrier.
    shared.rendezvous_arrived.fetch_add(1, Ordering::AcqRel);

    // Wait until initiator finishes NPT work and advances rendezvous_epoch.
    while shared.rendezvous_epoch.load(Ordering::Acquire) == epoch_before {
        core::hint::spin_loop();
    }

    if op == REND_RESTORE {
        *vmcb = vcpu.snap_vmcb;
        vcpu.guest_regs = vcpu.snap_regs;
        vcpu.guest_xsave = vcpu.snap_xsave;
        vmcb.control.tsc_offset = shared.rendezvous_tsc_offset.load(Ordering::Acquire);
        if vcpu.vcpu_index == shared.snap_capture_vcpu.load(Ordering::Acquire) {
            vmcb.save.rax = shared.rendezvous_reset_num.load(Ordering::Acquire);
        }
        restore_lapic_timer(vcpu, shared);
    } else if op == REND_RELEASE {
        if vcpu.snap_lapic_tmict != 0
            && unsafe { xapic_read(shared.lapic_base, LAPIC_TMCCT_OFFSET) } == 0
        {
            restore_lapic_timer(vcpu, shared);
        }
    }

    // Flush guest ASID TLB on every participating vCPU after capture/restore/release.
    vmcb.control.tlb_control = if flush_by_asid { 3 } else { 1 };
    vmcb.control.vmcb_clean = 0;

    // Phase 2: signal clean departure before initiator clears rendezvous_active or starts another op.
    shared.rendezvous_departed.fetch_add(1, Ordering::AcqRel);
}

/// Pause all other online vCPUs via NMI before mutating shared NPT for snapshots.
fn begin_smp_rendezvous(shared: &SharedHvState, op: u8) -> usize {
    let online = shared.online_vcpus.load(Ordering::Acquire);
    if online <= 1 {
        return 0;
    }
    let others = online - 1;
    shared.rendezvous_arrived.store(0, Ordering::Release);
    shared.rendezvous_departed.store(0, Ordering::Release);
    shared.rendezvous_op.store(op, Ordering::Release);
    shared.rendezvous_active.store(true, Ordering::Release);

    unsafe { send_nmi_all_excluding_self() };

    // Wait for all sibling cores to park at VMEXIT_NMI.
    for _ in 0..50_000_000u64 {
        if shared.rendezvous_arrived.load(Ordering::Acquire) >= others {
            break;
        }
        core::hint::spin_loop();
    }
    others
}

/// Release sibling vCPUs parked at `participate_in_rendezvous` and wait for
/// all of them to depart before clearing `rendezvous_active` (2-phase barrier).
fn end_smp_rendezvous(shared: &SharedHvState, others: usize, synced_tsc_offset: u64) {
    if others == 0 {
        return;
    }
    shared
        .rendezvous_tsc_offset
        .store(synced_tsc_offset, Ordering::Release);
    shared.rendezvous_epoch.fetch_add(1, Ordering::AcqRel);
    for _ in 0..50_000_000u64 {
        if shared.rendezvous_departed.load(Ordering::Acquire) >= others {
            break;
        }
        core::hint::spin_loop();
    }
    shared.rendezvous_active.store(false, Ordering::Release);
}

fn handle_vmmcall(
    vcpu: &mut VcpuRuntime,
    shared: &SharedHvState,
    vmcb: &mut Vmcb,
    flush_by_asid: bool,
) {
    let Some(op) = decode_hypercall(vmcb.save.rax) else {
        inject_ud(vmcb);
        return;
    };

    match op {
        hypercall::PING => {
            let guard = shared.mutable.lock();
            let mut flags = 0u64;
            if shared.npt_root.is_some() {
                flags |= 1 << 0;
            }
            if guard.snapshot.is_active() {
                flags |= 1 << 1;
            }
            if guard.snapshot.is_fuzz_mode() {
                flags |= 1 << 2;
            }
            // Encode online vCPU count in bits [15:8] of flags!
            let online = shared.online_vcpus.load(Ordering::Acquire) as u64;
            flags |= (online & 0xFF) << 8;

            vmcb.save.rax = HYPERCALL_PING_REPLY;
            vcpu.guest_regs.rbx = flags;
            vcpu.guest_regs.rcx = vcpu.cpuid_exits;
            vcpu.guest_regs.rdx = vcpu.efer_wr_exits;
            vcpu.advance_rip(shared, vmcb, 3);
        }

        hypercall::SNAPSHOT_CAPTURE => {
            vcpu.advance_rip(shared, vmcb, 3);
            let Some(npt_root) = shared.npt_root else {
                vmcb.save.rax = u64::MAX;
                return;
            };
            // Pause all sibling cores BEFORE locking `shared.mutable` so any core
            // currently servicing a CoW `#NPF` can finish and reach `VMEXIT_NMI`.
            let _rlock = shared.rendezvous_lock.lock();
            let others = begin_smp_rendezvous(shared, REND_CAPTURE);
            save_lapic_timer(vcpu, shared);
            let mut guard = shared.mutable.lock();
            let tsc = unsafe { core::arch::x86_64::_rdtsc() };
            vmcb.save.rax = 0;
            // Save the initiator's own per-vCPU snapshot state too so restore stays
            // exact even if the guest OS migrates the calling task to another core.
            vcpu.snap_vmcb = *vmcb;
            vcpu.snap_regs = vcpu.guest_regs;
            vcpu.snap_xsave = vcpu.guest_xsave;
            shared
                .snap_capture_vcpu
                .store(vcpu.vcpu_index, Ordering::Release);
            let sm = &mut *guard;
            match sm.snapshot.capture(
                vmcb,
                &vcpu.guest_regs,
                &vcpu.guest_xsave,
                npt_root,
                &sm.arena,
                tsc,
                flush_by_asid,
            ) {
                Ok(protected) => {
                    // Keep the 32-bit PCI/APIC/VGA/HPET MMIO hole [2 GiB .. 4 GiB) directly
                    // writable so hardware LAPIC EOI/timer/VGA writes are never CoW-redirected
                    // to RAM scratch frames or clobbered on snapshot release.
                    make_gb_range_writable(&sm.arena, npt_root, 2, 4);
                    hv_println!(
                        "[HV] Live snapshot captured on vCPU #{} ({} online vCPUs) at RIP={:#x} CR3={:#x} ({} NPT leaves, pool={})",
                        vcpu.vcpu_index,
                        others + 1,
                        vmcb.save.rip,
                        vmcb.save.cr3,
                        protected,
                        sm.snapshot.scratch_available()
                    );
                }
                Err(e) => {
                    hv_println!("[HV] Snapshot capture failed: {:?}", e);
                    vmcb.save.rax = u64::MAX;
                }
            }
            drop(guard);
            end_smp_rendezvous(shared, others, vmcb.control.tsc_offset);
        }

        hypercall::SNAPSHOT_RESTORE => {
            let Some(npt_root) = shared.npt_root else {
                vmcb.save.rax = u64::MAX;
                vcpu.advance_rip(shared, vmcb, 3);
                return;
            };
            let _rlock = shared.rendezvous_lock.lock();
            let others = begin_smp_rendezvous(shared, REND_RESTORE);
            restore_lapic_timer(vcpu, shared);
            let mut guard = shared.mutable.lock();
            let dirty_before = guard.snapshot.dirty_count();
            let tsc = unsafe { core::arch::x86_64::_rdtsc() };
            let sm = &mut *guard;
            match sm.snapshot.restore(
                vmcb,
                &mut vcpu.guest_regs,
                &mut vcpu.guest_xsave,
                npt_root,
                &sm.arena,
                tsc,
                flush_by_asid,
            ) {
                Ok(reset_num) => {
                    let synced_tsc = vmcb.control.tsc_offset;
                    shared
                        .rendezvous_reset_num
                        .store(reset_num, Ordering::Release);
                    // Always restore THIS physical core from its own per-vCPU capture
                    // state (preserving per-CPU GS_BASE, kernel stack, and ASID even if
                    // the caller migrated across cores before calling SNAPSHOT_RESTORE).
                    let cap_cpu = shared.snap_capture_vcpu.load(Ordering::Acquire);
                    if vcpu.vcpu_index != cap_cpu {
                        *vmcb = vcpu.snap_vmcb;
                        vcpu.guest_regs = vcpu.snap_regs;
                        vcpu.guest_xsave = vcpu.snap_xsave;
                        vmcb.control.tsc_offset = synced_tsc;
                        vmcb.control.tlb_control = if flush_by_asid { 3 } else { 1 };
                        vmcb.control.vmcb_clean = 0;
                    }
                    if reset_num <= 10 || reset_num % 100 == 0 {
                        hv_println!(
                            "[HV] Live snapshot restored (#{}, {} vCPUs): reverted {} dirty 4K pages -> RIP={:#x}, pool={}",
                            reset_num,
                            others + 1,
                            dirty_before,
                            vmcb.save.rip,
                            sm.snapshot.scratch_available()
                        );
                    }
                }
                Err(e) => {
                    hv_println!("[HV] Snapshot restore failed: {:?}", e);
                    vmcb.save.rax = u64::MAX;
                    vcpu.advance_rip(shared, vmcb, 3);
                }
            }
            drop(guard);
            end_smp_rendezvous(shared, others, vmcb.control.tsc_offset);
        }

        hypercall::SNAPSHOT_STATS => {
            let guard = shared.mutable.lock();
            let stats = guard.snapshot.stats();
            vmcb.save.rax = stats.resets;
            vcpu.guest_regs.rbx = stats.cow_faults;
            vcpu.guest_regs.rcx = guard.snapshot.dirty_count() as u64;
            vcpu.guest_regs.rdx = guard.snapshot.scratch_available() as u64;
            vcpu.guest_regs.rsi = stats.io_bailouts;
            vcpu.guest_regs.rdi = stats.peak_dirty_pages as u64;
            vcpu.advance_rip(shared, vmcb, 3);
        }

        hypercall::SNAPSHOT_RELEASE => {
            vcpu.advance_rip(shared, vmcb, 3);
            if let Some(npt_root) = shared.npt_root {
                let _rlock = shared.rendezvous_lock.lock();
                let others = begin_smp_rendezvous(shared, REND_RELEASE);
                if vcpu.snap_lapic_tmict != 0
                    && unsafe { xapic_read(shared.lapic_base, LAPIC_TMCCT_OFFSET) } == 0
                {
                    restore_lapic_timer(vcpu, shared);
                }
                let mut guard = shared.mutable.lock();
                let sm = &mut *guard;
                match sm.snapshot.release(vmcb, npt_root, &sm.arena, flush_by_asid) {
                    Ok(()) => {
                        let s = sm.snapshot.stats();
                        hv_println!(
                            "[HV] Snapshot released (resets={}, cow_faults={}, splits={}, io_bailouts={}, peak_dirty={}, pool={})",
                            s.resets,
                            s.cow_faults,
                            s.huge_page_splits,
                            s.io_bailouts,
                            s.peak_dirty_pages,
                            sm.snapshot.scratch_available()
                        );
                        vmcb.save.rax = 0;
                    }
                    Err(e) => {
                        hv_println!("[HV] Snapshot release error: {:?}", e);
                        vmcb.save.rax = u64::MAX;
                    }
                }
                drop(guard);
                end_smp_rendezvous(shared, others, vmcb.control.tsc_offset);
            } else {
                vmcb.save.rax = u64::MAX;
            }
        }

        hypercall::FUZZ_START => {
            vcpu.advance_rip(shared, vmcb, 3);
            let Some(npt_root) = shared.npt_root else {
                vmcb.save.rax = u64::MAX;
                return;
            };
            let _rlock = shared.rendezvous_lock.lock();
            let others = begin_smp_rendezvous(shared, REND_CAPTURE);
            save_lapic_timer(vcpu, shared);
            let mut guard = shared.mutable.lock();
            let tsc = unsafe { core::arch::x86_64::_rdtsc() };
            vmcb.save.rax = 0;
            let sm = &mut *guard;
            match sm.snapshot.capture(
                vmcb,
                &vcpu.guest_regs,
                &vcpu.guest_xsave,
                npt_root,
                &sm.arena,
                tsc,
                flush_by_asid,
            ) {
                Ok(protected) => {
                    sm.snapshot.enable_fuzz_isolation(vmcb, shared.iopm_pa);
                    hv_println!(
                        "[HV] Fuzz snapshot captured at RIP={:#x} ({} NPT leaves, IOIO_PROT enabled)",
                        vmcb.save.rip,
                        protected
                    );
                }
                Err(e) => {
                    hv_println!("[HV] Fuzz capture failed: {:?}", e);
                    vmcb.save.rax = u64::MAX;
                }
            }
            drop(guard);
            end_smp_rendezvous(shared, others, vmcb.control.tsc_offset);
        }

        hypercall::FUZZ_DONE => {
            let Some(npt_root) = shared.npt_root else {
                vmcb.save.rax = u64::MAX;
                vcpu.advance_rip(shared, vmcb, 3);
                return;
            };
            let _rlock = shared.rendezvous_lock.lock();
            let others = begin_smp_rendezvous(shared, REND_RESTORE);
            restore_lapic_timer(vcpu, shared);
            let mut guard = shared.mutable.lock();
            let tsc = unsafe { core::arch::x86_64::_rdtsc() };
            let sm = &mut *guard;
            let _ = sm.snapshot.restore(
                vmcb,
                &mut vcpu.guest_regs,
                &mut vcpu.guest_xsave,
                npt_root,
                &sm.arena,
                tsc,
                flush_by_asid,
            );
            drop(guard);
            end_smp_rendezvous(shared, others, vmcb.control.tsc_offset);
        }

        hypercall::LOG_CHAR => {
            serial::write_byte(vcpu.guest_regs.rdi as u8);
            vmcb.save.rax = 0;
            vcpu.advance_rip(shared, vmcb, 3);
        }

        _ => {
            inject_ud(vmcb);
        }
    }
}

/// Fetch up to 15 guest instruction bytes at `vmcb.save.rip` (using hardware
/// `DecodeAssists` when available, otherwise walking guest `CR3` + NPT).
fn fetch_guest_insn_bytes(
    shared: &SharedHvState,
    arena: &ReservedArena,
    vmcb: &Vmcb,
    out: &mut [u8; 15],
) -> usize {
    if shared.capabilities.decode_assists && vmcb.control.num_bytes_fetched > 0 {
        let n = (vmcb.control.num_bytes_fetched as usize).min(15);
        out[..n].copy_from_slice(&vmcb.control.guest_inst_bytes[..n]);
        return n;
    }

    let mut count = 0usize;
    let paging_on = (vmcb.save.cr0 & (1 << 31)) != 0;
    for i in 0..15 {
        let gva = vmcb.save.rip.wrapping_add(i as u64);
        let gpa = if paging_on {
            match translate_gva_to_gpa(arena, vmcb.save.cr3, shared.npt_root, gva) {
                Some(g) => g,
                None => break,
            }
        } else {
            gva
        };
        let Some(hpa) = translate_gpa_to_hpa(arena, shared.npt_root, gpa) else {
            break;
        };
        out[i] = unsafe { *(hpa.as_u64() as *const u8) };
        count += 1;
    }
    count
}

fn handle_npf(
    vcpu: &mut VcpuRuntime,
    shared: &SharedHvState,
    vmcb: &mut Vmcb,
    info1: u64,
    faulting_gpa: u64,
    flush_by_asid: bool,
) {
    let Some(npt_root) = shared.npt_root else {
        hv_println!("[HV] Unexpected NPF without NPT at GPA={:#x}", faulting_gpa);
        halt_forever();
    };

    let is_present = (info1 & npf_info1::PRESENT) != 0;
    let is_write = (info1 & npf_info1::WRITE) != 0;

    // 1. Trapped xAPIC MMIO page (`0xFEE0_0000..0xFEE0_0FFF`) during SMP AP bring-up.
    if !is_present && (faulting_gpa & !0xFFF) == shared.lapic_base {
        // If another core already restored 1:1 LAPIC pass-through, just flush TLB and retry!
        if shared.lapic_passthrough_restored.load(Ordering::Acquire) {
            vmcb.control.tlb_control = if flush_by_asid { 3 } else { 1 };
            return;
        }

        let offset = faulting_gpa & 0xFFF;
        let mut insn_bytes = [0u8; 15];
        let mut guard = shared.mutable.lock();
        let fetched = fetch_guest_insn_bytes(shared, &guard.arena, vmcb, &mut insn_bytes);
        if let Some(op) = decode_lapic_mmio(&insn_bytes[..fetched], vmcb, &vcpu.guest_regs) {
            match op {
                LapicMmioOp::Read { reg_idx, insn_len } => {
                    let val = unsafe { xapic_read(shared.lapic_base, offset) };
                    write_guest_gpr32(vmcb, &mut vcpu.guest_regs, reg_idx, val);
                    vmcb.save.rip = vmcb.save.rip.wrapping_add(insn_len as u64);
                }
                LapicMmioOp::Write { value, insn_len } => {
                    emulate_xapic_write(vcpu, shared, &mut guard, offset, value);
                    vmcb.save.rip = vmcb.save.rip.wrapping_add(insn_len as u64);
                }
                LapicMmioOp::Exchange {
                    reg_idx,
                    value,
                    insn_len,
                } => {
                    let old = unsafe { xapic_read(shared.lapic_base, offset) };
                    write_guest_gpr32(vmcb, &mut vcpu.guest_regs, reg_idx, old);
                    emulate_xapic_write(vcpu, shared, &mut guard, offset, value);
                    vmcb.save.rip = vmcb.save.rip.wrapping_add(insn_len as u64);
                }
            }
            return;
        }
        hv_println!(
            "[HV] Failed to decode xAPIC MMIO at RIP={:#x} off={:#x} bytes={:02x?}",
            vmcb.save.rip,
            offset,
            &insn_bytes[..fetched.min(8)]
        );
        halt_forever();
    }

    // 2. Copy-on-Write write fault on a read-only golden snapshot page.
    if is_present && is_write {
        let mut guard = shared.mutable.lock();
        if guard.snapshot.is_active() {
            let sm = &mut *guard;
            match sm
                .snapshot
                .handle_npf_cow(&mut sm.arena, npt_root, info1, faulting_gpa)
            {
                Ok(_scratch_hpa) => {
                    vmcb.control.tlb_control = if flush_by_asid { 3 } else { 1 };
                    return;
                }
                Err(e) => {
                    hv_println!(
                        "[HV] Snapshot CoW fault failed at GPA={:#x} info1={:#x}: {:?}",
                        faulting_gpa,
                        info1,
                        e
                    );
                    if sm.snapshot.is_fuzz_mode() {
                        let tsc = unsafe { core::arch::x86_64::_rdtsc() };
                        let _ = sm.snapshot.handle_io_bailout(
                            vmcb,
                            &mut vcpu.guest_regs,
                            &mut vcpu.guest_xsave,
                            npt_root,
                            &sm.arena,
                            tsc,
                            flush_by_asid,
                        );
                        return;
                    }
                    halt_forever();
                }
            }
        } else {
            // Another vCPU just released the snapshot (restoring NPT write permissions)
            // while this core had a stale read-only NPT TLB entry in flight. Flush and retry.
            vmcb.control.tlb_control = if flush_by_asid { 3 } else { 1 };
            return;
        }
    }

    // 3. Not-present fault outside our protected hypervisor arena:
    //    dynamically map 64-bit PCIe MMIO BARs on demand.
    if !is_present {
        let page_2m = faulting_gpa & !(PAGE_SIZE_2M - 1);
        let overlaps_arena = page_2m < shared.arena_end && (page_2m + PAGE_SIZE_2M) > shared.arena_start;
        let overlaps_tramp = page_2m <= shared.tramp_pa && (page_2m + PAGE_SIZE_2M) > shared.tramp_pa;
        let overlaps_lapic = page_2m <= shared.lapic_base && (page_2m + PAGE_SIZE_2M) > shared.lapic_base;
        if !overlaps_arena && !overlaps_tramp && !overlaps_lapic {
            let mut guard = shared.mutable.lock();
            if guard.snapshot.is_fuzz_mode() {
                let tsc = unsafe { core::arch::x86_64::_rdtsc() };
                let sm = &mut *guard;
                let _ = sm.snapshot.handle_io_bailout(
                    vmcb,
                    &mut vcpu.guest_regs,
                    &mut vcpu.guest_xsave,
                    npt_root,
                    &sm.arena,
                    tsc,
                    flush_by_asid,
                );
                return;
            }
            if map_2m(
                &mut guard.arena,
                npt_root,
                page_2m,
                PhysAddr::new(page_2m),
                NPT_RW_FLAGS,
                NPT_RW_FLAGS,
                |_| {},
            )
            .is_ok()
            {
                guard.dynamic_mmio_maps += 1;
                if guard.dynamic_mmio_maps <= 16 {
                    hv_println!(
                        "[HV] Dynamically identity-mapped 2 MiB MMIO/RAM region at GPA={:#x}",
                        page_2m
                    );
                }
                vmcb.control.tlb_control = if flush_by_asid { 3 } else { 1 };
                return;
            }
        } else if overlaps_arena {
            hv_println!(
                "[HV] BLOCKED vCPU #{} access to protected arena GPA={:#x} (RIP={:#x}) -> #GP(0)",
                vcpu.vcpu_index,
                faulting_gpa,
                vmcb.save.rip
            );
            vmcb.control.event_inj = event_inj::exception_with_error(13, 0);
            return;
        }
    }

    hv_println!(
        "[HV] Unhandled NPF on vCPU #{} GPA={:#x} info1={:#x} RIP={:#x}",
        vcpu.vcpu_index,
        faulting_gpa,
        info1,
        vmcb.save.rip
    );
    dump_vmcb(vmcb);
    halt_forever();
}

fn emulate_xapic_write(
    vcpu: &mut VcpuRuntime,
    shared: &SharedHvState,
    guard: &mut SharedMutable,
    offset: u64,
    value: u32,
) {
    if offset == LAPIC_ICR_HIGH_OFFSET {
        guard.xapic_icr_hi_shadow = value;
        unsafe { xapic_write(shared.lapic_base, offset, value) };
        return;
    }
    if offset == LAPIC_ICR_LOW_OFFSET {
        vcpu.icr_exits += 1;
        let decoded = DecodedIcr::from_xapic(value, guard.xapic_icr_hi_shadow);
        if let Some(rewritten_lo) = process_sipi_intercept(shared, value, decoded) {
            unsafe { xapic_write(shared.lapic_base, offset, rewritten_lo) };
        }
        return;
    }
    unsafe { xapic_write(shared.lapic_base, offset, value) };
}

fn dump_vmcb(vmcb: &Vmcb) {
    hv_println!(
        "  RIP={:#x} RSP={:#x} RAX={:#x} RFLAGS={:#x}",
        vmcb.save.rip,
        vmcb.save.rsp,
        vmcb.save.rax,
        vmcb.save.rflags
    );
    hv_println!(
        "  CR0={:#x} CR2={:#x} CR3={:#x} CR4={:#x} EFER={:#x}",
        vmcb.save.cr0,
        vmcb.save.cr2,
        vmcb.save.cr3,
        vmcb.save.cr4,
        vmcb.save.efer
    );
    hv_println!(
        "  CS={{sel={:#x}, attr={:#x}, lim={:#x}, base={:#x}}} CPL={}",
        vmcb.save.cs.selector,
        vmcb.save.cs.attrib,
        vmcb.save.cs.limit,
        vmcb.save.cs.base,
        vmcb.save.cpl
    );
    hv_println!(
        "  NP_ENABLE={} N_CR3={:#x} EXIT={:#x} INFO1={:#x} INFO2={:#x}",
        vmcb.control.np_enable,
        vmcb.control.n_cr3,
        vmcb.control.exit_code,
        vmcb.control.exit_info_1,
        vmcb.control.exit_info_2
    );
}

fn halt_forever() -> ! {
    loop {
        x86_64::instructions::hlt();
    }
}
