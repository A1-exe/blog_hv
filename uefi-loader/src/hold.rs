//! Exclusive execution while a live snapshot is active.
//!
//! A restore rewinds guest memory and one CPU. It cannot rewind a disk, a timer, or
//! another CPU that kept running. The capturing CPU therefore holds the whole guest
//! still from the capture until the release:
//!
//! * Every other CPU waits inside the hypervisor.
//! * Interrupts stay pending in the local APIC, so no handler runs and gets rewound.
//! * If the guest starts to use a device, the snapshot ends first. The device then sees
//!   complete memory, and the guest's next restore reports an error.
//!
//! The snapshot also ends when the guest halts, because the interrupt it waits for
//! cannot arrive, and when it exceeds a time limit, which happens if the guest spins on
//! a lock that a waiting CPU owns.
//!
//! Three gaps remain:
//!
//! * A driver may skip the write that tells a device about new work if the device was
//!   still busy at the capture. Capture while no I/O is in progress.
//! * With one CPU, nothing interrupts an endless loop that has no `PAUSE` instruction.
//! * A device's NMI disappears if it reaches a CPU together with the hypervisor's own.

use core::arch::asm;
use core::sync::atomic::Ordering;

use hypervisor::svm::{
    lapic::send_nmi_to_apic,
    vmcb::{Vmcb, intercept1, intercept2, v_intr},
};

use crate::hv_println;
use crate::runtime::{MAX_VCPUS, SharedHvState, SharedMutable, VcpuRuntime};

/// Value of `SharedHvState::holder` while no CPU holds the guest.
pub const NO_HOLDER: usize = 0;
/// Longest wait for the other CPUs to stop: about one second.
const PARK_LIMIT_CYCLES: u64 = 3_000_000_000;
/// Longest time between a capture or restore and the next one: about two seconds.
const ITERATION_LIMIT_CYCLES: u64 = 6_000_000_000;
/// Longest time from a capture to its release: about ten seconds. The guest's clock then
/// jumps by that much, and the Linux watchdog complains after twenty.
const TOTAL_LIMIT_CYCLES: u64 = 30_000_000_000;

/// VMCB fields that a hold changes, kept so the release can put them back.
#[derive(Clone, Copy, Default)]
pub struct SavedControls {
    tsc_offset: u64,
    v_intr_ctrl: u64,
    intercept_misc1: u32,
    intercept_misc2: u32,
    iopm_base_pa: u64,
    /// Host TSC when the hold began.
    started: u64,
}

/// Result of [`begin`].
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Begin {
    /// The calling CPU holds the guest.
    Held,
    /// Another CPU holds the guest. Run the guest's hypercall again later.
    Busy,
    /// Some CPU did not stop in time, so the guest keeps running.
    Failed,
}

fn rdtsc() -> u64 {
    unsafe { core::arch::x86_64::_rdtsc() }
}

fn read_cr8() -> u64 {
    let value: u64;
    unsafe { asm!("mov {}, cr8", out(reg) value, options(nomem, nostack, preserves_flags)) };
    value
}

fn write_cr8(value: u64) {
    unsafe { asm!("mov cr8, {}", in(reg) value, options(nomem, nostack, preserves_flags)) };
}

/// Send `vcpu` an NMI that its exit handler recognises as the hypervisor's own.
///
/// At most one such NMI is outstanding per CPU, so the guest never receives a stray one.
fn nudge(vcpu: &VcpuRuntime) {
    if !vcpu.own_nmi.swap(true, Ordering::SeqCst) {
        unsafe { send_nmi_to_apic(vcpu.apic_id) };
    }
}

/// Return the runtime state of CPU `slot` if it already runs guest code.
fn online_vcpu(shared: &SharedHvState, slot: usize) -> Option<&VcpuRuntime> {
    let vcpu = shared.vcpu_ptrs[slot].load(Ordering::Acquire) as *const VcpuRuntime;
    let vcpu = unsafe { vcpu.as_ref() }?;
    vcpu.online.load(Ordering::Acquire).then_some(vcpu)
}

/// Return whether `vcpu` holds the guest.
pub fn is_holder(shared: &SharedHvState, vcpu: &VcpuRuntime) -> bool {
    shared.holder.load(Ordering::SeqCst) == vcpu.vcpu_index + 1
}

/// Stop every other CPU and hold interrupts on this one.
pub fn begin(vcpu: &mut VcpuRuntime, shared: &SharedHvState, vmcb: &mut Vmcb) -> Begin {
    let me = vcpu.vcpu_index + 1;
    match shared.holder.compare_exchange(NO_HOLDER, me, Ordering::SeqCst, Ordering::SeqCst) {
        Ok(_) => {}
        Err(holder) if holder == me => {
            // A new capture replaces the old one, which may have trapped every port.
            vmcb.control.iopm_base_pa = shared.device_iopm_pa.as_u64();
            return Begin::Held;
        }
        Err(_) => return Begin::Busy,
    }

    let others = || {
        (0..MAX_VCPUS)
            .filter(|&slot| slot != vcpu.vcpu_index)
            .filter_map(|slot| online_vcpu(shared, slot))
    };
    others().for_each(nudge);
    let started = rdtsc();
    for other in others() {
        while !other.parked.load(Ordering::SeqCst) {
            if rdtsc().wrapping_sub(started) > PARK_LIMIT_CYCLES {
                shared.holder.store(NO_HOLDER, Ordering::SeqCst);
                hv_println!("[HV] Snapshot refused: vCPU #{} did not stop", other.vcpu_index);
                return Begin::Failed;
            }
            core::hint::spin_loop();
        }
    }
    let alone = others().next().is_none();

    let control = &mut vmcb.control;
    vcpu.hold_saved = SavedControls {
        tsc_offset: control.tsc_offset,
        v_intr_ctrl: control.v_intr_ctrl,
        intercept_misc1: control.intercept_misc1,
        intercept_misc2: control.intercept_misc2,
        iopm_base_pa: control.iopm_base_pa,
        started,
    };
    // The host runs with RFLAGS.IF clear, so this keeps physical interrupts pending. It
    // also gives the guest a virtual CR8, which must start with the current value.
    control.v_intr_ctrl = v_intr::INTR_MASKING | (read_cr8() & v_intr::TPR_MASK);
    control.intercept_misc1 |= intercept1::HLT | intercept1::IOIO_PROT;
    if alone {
        // No other CPU can watch the time, so check it whenever the guest spins.
        control.intercept_misc1 |= intercept1::PAUSE;
    }
    control.intercept_misc2 |= intercept2::MWAIT;
    control.iopm_base_pa = shared.device_iopm_pa.as_u64();
    extend_deadline(vcpu, shared);
    Begin::Held
}

/// Start the time limit for the guest's next iteration.
pub fn extend_deadline(vcpu: &VcpuRuntime, shared: &SharedHvState) {
    let end = vcpu.hold_saved.started.saturating_add(TOTAL_LIMIT_CYCLES);
    let deadline = rdtsc().saturating_add(ITERATION_LIMIT_CYCLES).min(end);
    shared.hold_deadline.store(deadline, Ordering::SeqCst);
    shared.hold_expired.store(false, Ordering::SeqCst);
}

/// Return whether the snapshot has reached a time limit.
pub fn expired(shared: &SharedHvState) -> bool {
    rdtsc() > shared.hold_deadline.load(Ordering::SeqCst)
}

/// End the snapshot, keep the guest's current memory, and let every CPU continue.
///
/// The guest's clock returns to real time, so it sees one pause rather than a clock
/// that runs behind the other CPUs and the hardware timers.
pub fn end(vcpu: &VcpuRuntime, shared: &SharedHvState, vmcb: &mut Vmcb, sm: &mut SharedMutable) -> bool {
    let mut ok = true;
    if let Some(npt_root) = shared.npt_root {
        let flush_by_asid = shared.capabilities.flush_by_asid;
        if let Err(e) = sm.snapshot.release(vmcb, npt_root, &sm.arena, flush_by_asid) {
            hv_println!("[HV] Snapshot release error: {:?}", e);
            ok = false;
        }
    }
    if is_holder(shared, vcpu) {
        write_cr8(vmcb.control.v_intr_ctrl & v_intr::TPR_MASK);
        let saved = vcpu.hold_saved;
        vmcb.control.tsc_offset = saved.tsc_offset;
        vmcb.control.v_intr_ctrl = saved.v_intr_ctrl;
        vmcb.control.intercept_misc1 = saved.intercept_misc1;
        vmcb.control.intercept_misc2 = saved.intercept_misc2;
        vmcb.control.iopm_base_pa = saved.iopm_base_pa;
        vmcb.control.vmcb_clean = 0;
        shared.hold_deadline.store(u64::MAX, Ordering::SeqCst);
        shared.holder.store(NO_HOLDER, Ordering::SeqCst);
    }
    ok
}

/// End the snapshot because the guest needs something that a hold prevents.
/// The guest then runs the interrupted instruction again.
pub fn end_early(
    vcpu: &VcpuRuntime,
    shared: &SharedHvState,
    vmcb: &mut Vmcb,
    sm: &mut SharedMutable,
    reason: core::fmt::Arguments,
) {
    hv_println!(
        "[HV] Live snapshot ended early at RIP={:#x}, after {} restores: {}",
        vmcb.save.rip,
        sm.snapshot.stats().resets,
        reason
    );
    end(vcpu, shared, vmcb, sm);
}

/// Wait while another CPU holds the guest. Return whether this CPU had to wait.
pub fn park_while_held(vcpu: &VcpuRuntime, shared: &SharedHvState) -> bool {
    let mut waited = false;
    loop {
        let holder = shared.holder.load(Ordering::SeqCst);
        if holder == NO_HOLDER || holder == vcpu.vcpu_index + 1 {
            return waited;
        }
        waited = true;
        vcpu.parked.store(true, Ordering::SeqCst);
        while shared.holder.load(Ordering::SeqCst) == holder {
            if expired(shared) && !shared.hold_expired.swap(true, Ordering::SeqCst) {
                if let Some(other) = online_vcpu(shared, holder - 1) {
                    nudge(other);
                }
            }
            core::hint::spin_loop();
        }
        // Check again after leaving: the next holder may already have seen this CPU parked.
        vcpu.parked.store(false, Ordering::SeqCst);
    }
}

/// Take this CPU out of service after an error that it cannot recover from.
/// The other CPUs continue. The caller must not hold `shared.mutable`.
pub fn stop_cpu(vcpu: &VcpuRuntime, shared: &SharedHvState, vmcb: &mut Vmcb) -> ! {
    vcpu.online.store(false, Ordering::SeqCst);
    if is_holder(shared, vcpu) {
        end(vcpu, shared, vmcb, &mut shared.mutable.lock());
    }
    loop {
        x86_64::instructions::hlt();
    }
}
