//! Launch the Ubuntu 26.04.1 LTS ISO underneath `blog_hv`'s transparent Type-1
//! AMD-V UEFI hypervisor in QEMU.

use std::process::ExitCode;

use blog_hv::{GuestQemuConfig, run_guest_in_qemu};

fn main() -> ExitCode {
    run_guest_in_qemu(&GuestQemuConfig {
        name: "Ubuntu 26.04.1 LTS",
        default_iso_rel: "isos/ubuntu-26.04.1-live-server-amd64.iso",
        default_golden_rel: "images/ubuntu-26.04-desktop-golden.qcow2",
        machine: Some("q35"),
        tcg_cpu: "qemu64,+npt",
        default_mem: "4G",
        use_q35_ide_buses: true,
        vars_filename: "OVMF_VARS_4M.ubuntu.fd",
    })
}
