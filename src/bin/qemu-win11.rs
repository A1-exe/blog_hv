//! Launch the Windows 11 Enterprise 25H2 Evaluation ISO underneath `blog_hv`'s
//! transparent Type-1 AMD-V UEFI hypervisor in QEMU.

use std::process::ExitCode;

use blog_hv::{GuestQemuConfig, run_guest_in_qemu};

fn main() -> ExitCode {
    run_guest_in_qemu(&GuestQemuConfig {
        name: "Windows 11 Enterprise 25H2 Evaluation",
        default_iso_rel: "isos/windows-11-enterprise-25h2-eval-x64.iso",
        default_golden_rel: "images/windows-11-eval-golden.qcow2",
        server_golden_rel: None,
        machine: Some("q35"),
        tcg_cpu: "qemu64,+npt,+cx16,+ssse3,+sse4.1,+sse4.2,+popcnt",
        default_mem: "6G",
        use_q35_ide_buses: true,
        // Windows includes no virtio driver.
        disk_device: "ide-hd,bus=ide.2",
    })
}
