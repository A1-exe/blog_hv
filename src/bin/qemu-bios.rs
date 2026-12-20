use std::process;

use blog_hv::qemu_command;

fn main() {
    let mut qemu = qemu_command();
    qemu.args([
        // QEMU's default CPU lacks nested paging, which the snapshot demo needs.
        "-cpu", "qemu64,+npt",
        "-serial", "stdio",
        "-drive", &format!("format=raw,file={}", env!("BIOS_IMAGE")),
        // "-s", "-S", // for gdb
    ]);
    let exit_status = qemu.status().unwrap();
    process::exit(exit_status.code().unwrap_or(-1));
}
