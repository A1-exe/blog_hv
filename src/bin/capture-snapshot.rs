//! Capture, synthesize, or inspect portable `.bhs` (`BLOGSNAP`) static
//! snapshots for Architecture B bare-metal fuzzing.
//!
//! Modes:
//! - `--demo-target --out <file.bhs>`: Build a self-contained 64-bit buggy
//!   parser static snapshot for immediate bare-metal 4-core fuzzing tests.
//! - `--from-qemu --monitor <unix-sock> --ram-mib <n> --input-gva <hex>
//!   --input-max-len <n> [--input-len-gva <hex>] [--stop-rip <hex>]
//!   [--seed <file>] [--working-set-only] --out <file.bhs>`:
//!   Pause a running QEMU VM (Ubuntu or Windows 11 golden image), capture CPU
//!   registers and sparse physical RAM, and write a portable `.bhs` snapshot.
//! - `--inspect <file.bhs>`: Validate and display metadata of an existing `.bhs`.

use std::{
    collections::BTreeSet,
    env, fs,
    io::{Read, Write},
    os::unix::net::UnixStream,
    path::{Path, PathBuf},
    process::ExitCode,
    thread,
    time::Duration,
};

use hypervisor::svm::{
    paging::{PTE_HUGE, PTE_PRESENT, PTE_USER, PTE_WRITABLE},
    snapshot::{HYPERCALL_MAGIC, hypercall},
    static_snapshot::{
        SNAP_FLAG_HAS_XSAVE, SNAP_FLAG_LONG_MODE, StaticSnapshotHeader, StaticSnapshotView,
        compute_serialized_size, write_static_snapshot,
    },
    vmcb::{DEFAULT_G_PAT, VmcbSeg, efer_bits},
};

fn parse_u64_hex_or_dec(s: &str) -> u64 {
    let trimmed = s.trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16).unwrap_or_else(|_| panic!("invalid hex value: {s}"))
    } else {
        trimmed
            .parse::<u64>()
            .unwrap_or_else(|_| panic!("invalid integer value: {s}"))
    }
}

/// Assemble the 64-bit self-contained buggy parser machine code placed at
/// guest virtual address `0x1000`.
///
/// Behavior on input buffer at `[0x2000]` (with length in `rcx` or `[0x2F00]`):
/// 1. If `buf[0] == 0xFF` -> executes `out 0x80, al` (triggers `IOIO_PROT` bailout).
/// 2. If `buf[0] == b'!' && buf[1] == 0x00` -> divides by zero (triggers `#DE` crash).
/// 3. If `buf[0..4] == b"BLOG" && buf[4] == 0x7F` -> writes to `0xDEAD_BEEF`
///    (triggers `#PF` crash at `CR2 = 0xDEAD_BEEF`).
/// 4. Otherwise -> writes a checksum byte to stack + `[0x2800]` (exercising CoW)
///    and executes `VMMCALL(FUZZ_DONE)` (`0x424C_4F47_4856_0007`).
fn build_demo_parser_code() -> Vec<u8> {
    let mut code = Vec::new();
    let fuzz_done_rax = HYPERCALL_MAGIC | (hypercall::FUZZ_DONE as u64);

    // mov rsi, 0x2000 (input buffer)
    code.extend_from_slice(&[0x48, 0xBE]);
    code.extend_from_slice(&0x2000u64.to_le_bytes());

    // Touch stack + scratch data page [0x2800] to exercise CoW on every iteration:
    // mov al, [rsi]
    // mov [0x2800], al  -> mov rdi, 0x2800; mov [rdi], al
    code.extend_from_slice(&[0x8A, 0x06]); // mov al, [rsi]
    code.extend_from_slice(&[0x48, 0xBF]);
    code.extend_from_slice(&0x2800u64.to_le_bytes());
    code.extend_from_slice(&[0x88, 0x07]); // mov [rdi], al
    code.extend_from_slice(&[0x50, 0x58]); // push rax; pop rax (dirties stack page 0x3000)

    // Path 1: if al == 0xFF -> out 0x80, al (IOIO bailout)
    // cmp al, 0xFF; jne +4; out 0x80, al; jmp done
    code.extend_from_slice(&[0x3C, 0xFF]); // cmp al, 0xFF
    code.extend_from_slice(&[0x75, 0x02]); // jne +2 (skip out 0x80, al)
    code.extend_from_slice(&[0xE6, 0x80]); // out 0x80, al

    // Path 2: if buf[0] == '!' (0x21) && buf[1] == 0x00 -> div ecx (zero -> #DE)
    code.extend_from_slice(&[0x3C, b'!']); // cmp al, '!'
    code.extend_from_slice(&[0x75, 0x0A]); // jne +10
    code.extend_from_slice(&[0x80, 0x7E, 0x01, 0x00]); // cmp byte ptr [rsi+1], 0
    code.extend_from_slice(&[0x75, 0x04]); // jne +4
    code.extend_from_slice(&[0x31, 0xC9]); // xor ecx, ecx
    code.extend_from_slice(&[0xF7, 0xF1]); // div ecx (#DE!)

    // Path 3: if dword ptr [rsi] == "BLOG" (0x474F4C42) && byte ptr [rsi+4] == 0x7F ->
    // mov rdx, 0xDEADBEEF; mov qword ptr [rdx], rax (#PF crash!)
    code.extend_from_slice(&[0x81, 0x3E, b'B', b'L', b'O', b'G']); // cmp dword [rsi], "BLOG"
    code.extend_from_slice(&[0x75, 0x13]); // jne +19 -> done
    code.extend_from_slice(&[0x80, 0x7E, 0x04, 0x7F]); // cmp byte [rsi+4], 0x7F
    code.extend_from_slice(&[0x75, 0x0D]); // jne +13 -> done
    code.extend_from_slice(&[0x48, 0xBA]); // mov rdx, 0x00000000DEADBEEF (10 bytes)
    code.extend_from_slice(&0x0000_0000_DEAD_BEEFu64.to_le_bytes());
    code.extend_from_slice(&[0x48, 0x89, 0x02]); // mov [rdx], rax (3 bytes -> #PF!)

    // Done: mov rax, FUZZ_DONE; vmmcall; hlt
    code.extend_from_slice(&[0x48, 0xB8]);
    code.extend_from_slice(&fuzz_done_rax.to_le_bytes());
    code.extend_from_slice(&[0x0F, 0x01, 0xD9]); // vmmcall
    code.extend_from_slice(&[0xF4]); // hlt

    code
}

/// Build a self-contained 64-bit static snapshot (`32 KiB` RAM) targeting the
/// demo buggy parser for immediate Architecture B bare-metal 4-core testing.
fn build_demo_snapshot(out_path: &Path) -> Result<(), String> {
    // Physical RAM layout [0x1000 .. 0x8000) (7 x 4 KiB pages = 28 KiB):
    //   0x1000: guest code page
    //   0x2000: guest input buffer (0x2000..0x2040) + scratch byte (0x2800)
    //   0x3000: guest stack page (RSP = 0x3FF0)
    //   0x4000: guest PML4
    //   0x5000: guest PDPT
    //   0x6000: guest PD
    //   0x7000: guest PT (identity-maps 0x1000, 0x2000, 0x3000)
    let mut ram = vec![0u8; 7 * 4096];

    let code = build_demo_parser_code();
    ram[0..code.len()].copy_from_slice(&code);

    // Seed input placed both in initial guest RAM and embedded as mutator seed.
    let seed = b"BLOA\x7f_architecture_b_seed_input!";
    ram[4096..4096 + seed.len()].copy_from_slice(seed);

    let flags = PTE_PRESENT | PTE_WRITABLE | PTE_USER;
    let write_pte = |buf: &mut [u8], page_idx: usize, entry_idx: usize, val: u64| {
        let off = page_idx * 4096 + entry_idx * 8;
        buf[off..off + 8].copy_from_slice(&val.to_le_bytes());
    };

    // PML4 (idx 3 = GPA 0x4000) -> PDPT (GPA 0x5000)
    write_pte(&mut ram, 3, 0, 0x5000 | flags);
    // PDPT (idx 4 = GPA 0x5000) -> PD (GPA 0x6000)
    write_pte(&mut ram, 4, 0, 0x6000 | flags);
    // PD (idx 5 = GPA 0x6000) -> PT (GPA 0x7000)
    write_pte(&mut ram, 5, 0, 0x7000 | flags);
    // PT (idx 6 = GPA 0x7000) -> identity map 0x1000, 0x2000, 0x3000
    write_pte(&mut ram, 6, 1, 0x1000 | flags);
    write_pte(&mut ram, 6, 2, 0x2000 | flags);
    write_pte(&mut ram, 6, 3, 0x3000 | flags);

    let mut hdr = StaticSnapshotHeader::new_empty();
    hdr.flags = SNAP_FLAG_HAS_XSAVE | SNAP_FLAG_LONG_MODE;
    hdr.ram_size = 0x8000;
    hdr.input_gva = 0x2000;
    hdr.input_max_len = 64;
    hdr.input_len_gva = 0;
    hdr.stop_rip = 0;
    hdr.max_cycles = 200_000_000;

    hdr.rip = 0x1000;
    hdr.rsp = 0x3FF0;
    hdr.rflags = 0x2;
    hdr.cr0 = 0x8005_0033;
    hdr.cr3 = 0x4000;
    hdr.cr4 = 0x0000_0620;
    hdr.efer = efer_bits::LME | efer_bits::LMA | efer_bits::SVME | efer_bits::SCE;
    hdr.g_pat = DEFAULT_G_PAT;
    hdr.cpl = 0;

    hdr.cs = VmcbSeg {
        selector: 0x08,
        attrib: 0x029B, // Present, DPL=0, Code/Read, L=1 (64-bit)
        limit: 0xFFFF_FFFF,
        base: 0,
    };
    let data_seg = VmcbSeg {
        selector: 0x10,
        attrib: 0x0093, // Present, DPL=0, Data/RW
        limit: 0xFFFF_FFFF,
        base: 0,
    };
    hdr.ds = data_seg;
    hdr.es = data_seg;
    hdr.ss = data_seg;
    hdr.fs = data_seg;
    hdr.gs = data_seg;
    hdr.ldtr = VmcbSeg {
        selector: 0,
        attrib: 0x0082,
        limit: 0xFFFF,
        base: 0,
    };
    hdr.tr = VmcbSeg {
        selector: 0,
        attrib: 0x008B,
        limit: 0xFFFF,
        base: 0,
    };

    let regions: [(u64, &[u8]); 1] = [(0x1000, &ram)];
    let needed = compute_serialized_size(&[ram.len() as u64], seed.len());
    let mut out = vec![0u8; needed];
    let written = write_static_snapshot(&mut out, &hdr, seed, &regions)
        .map_err(|e| format!("write_static_snapshot failed: {e:?}"))?;

    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| format!("create_dir_all: {e}"))?;
        }
    }
    fs::write(out_path, &out[..written]).map_err(|e| format!("write {}: {e}", out_path.display()))?;
    println!(
        "Wrote Architecture B demo static snapshot to {} ({} bytes, 1 region = {} KiB RAM, seed={} bytes)",
        out_path.display(),
        written,
        ram.len() / 1024,
        seed.len()
    );
    Ok(())
}

/// Send one HMP command to a QEMU monitor socket and return its output text.
fn hmp_cmd(stream: &mut UnixStream, cmd: &str, wait_ms: u64) -> Result<String, String> {
    stream
        .write_all(format!("{cmd}\n").as_bytes())
        .map_err(|e| format!("monitor write `{cmd}`: {e}"))?;
    thread::sleep(Duration::from_millis(wait_ms));
    let mut out = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => out.extend_from_slice(&chunk[..n]),
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                break;
            }
            Err(e) => return Err(format!("monitor read `{cmd}`: {e}")),
        }
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
}

/// Parse a `KEY=HEX` token from QEMU's `info registers` output.
fn find_reg(text: &str, key: &str) -> Option<u64> {
    let needle = format!("{key}=");
    for token in text.split_whitespace() {
        if let Some(val) = token.strip_prefix(&needle) {
            let clean = val.trim_end_matches(|c: char| !c.is_ascii_hexdigit());
            if let Ok(v) = u64::from_str_radix(clean, 16) {
                return Some(v);
            }
        }
    }
    None
}

/// Parse a QEMU `info registers` segment line such as:
/// `CS =0033 0000000000000000 ffffffff 00affb00 DPL=3 CS64 [-R-]`
fn parse_qemu_seg(text: &str, name: &str) -> Option<VmcbSeg> {
    let p1 = format!("{name} =");
    let p2 = format!("{name}=");
    for line in text.lines() {
        let trimmed = line.trim();
        let Some(rest) = trimmed
            .strip_prefix(&p1)
            .or_else(|| trimmed.strip_prefix(&p2))
        else {
            continue;
        };
        let parts: Vec<&str> = rest.split_whitespace().collect();
        if parts.len() >= 4 {
            let selector = u16::from_str_radix(parts[0], 16).ok()?;
            let base = u64::from_str_radix(parts[1], 16).ok()?;
            let limit = u32::from_str_radix(parts[2], 16).ok()?;
            let flags = u32::from_str_radix(parts[3], 16).ok()?;
            // Convert x86 descriptor dword (bits [23:8]) to AMD-V 12-bit VMCB attrib:
            //   attrib[7:0]  = flags[15:8]  (Type, S, DPL, P)
            //   attrib[11:8] = flags[23:20] (AVL, L, D/B, G)
            let attrib = (((flags >> 8) & 0xFF) | (((flags >> 20) & 0xF) << 8)) as u16;
            return Some(VmcbSeg {
                selector,
                attrib,
                limit,
                base,
            });
        }
    }
    None
}

/// Parse `GDT= 0000000012345000 0000007f` or `IDT= ...`.
fn parse_qemu_dtr(text: &str, name: &str) -> Option<VmcbSeg> {
    let p = format!("{name}=");
    for line in text.lines() {
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix(&p) else {
            continue;
        };
        let parts: Vec<&str> = rest.split_whitespace().collect();
        if parts.len() >= 2 {
            let base = u64::from_str_radix(parts[0], 16).ok()?;
            let limit = u32::from_str_radix(parts[1], 16).ok()?;
            return Some(VmcbSeg {
                selector: 0,
                attrib: 0,
                limit,
                base,
            });
        }
    }
    None
}

/// Walk guest 4-level page tables rooted at `cr3` inside `raw_ram` to collect
/// all mapped 4 KiB guest physical page addresses (compact working-set capture).
fn collect_mapped_gpas_from_cr3(raw_ram: &[u8], cr3: u64, out_pages: &mut BTreeSet<u64>) {
    let read_u64 = |pa: u64| -> Option<u64> {
        let off = pa as usize;
        if off + 8 <= raw_ram.len() {
            Some(u64::from_le_bytes(raw_ram[off..off + 8].try_into().ok()?))
        } else {
            None
        }
    };

    const ADDR_MASK_4K: u64 = 0x000F_FFFF_FFFF_F000;
    const ADDR_MASK_2M: u64 = 0x000F_FFFF_FFE0_0000;

    let pml4_pa = cr3 & ADDR_MASK_4K;
    if (pml4_pa as usize) + 4096 > raw_ram.len() {
        return;
    }
    out_pages.insert(pml4_pa);

    // Walk lower-half userland PML4 entries [0..256) so working-set capture stays
    // compact while including all user code, stack, libc, and heap pages plus
    // page tables themselves.
    for pml4_i in 0..256u64 {
        let Some(pml4_e) = read_u64(pml4_pa + pml4_i * 8) else {
            continue;
        };
        if (pml4_e & PTE_PRESENT) == 0 {
            continue;
        }
        let pdpt_pa = pml4_e & ADDR_MASK_4K;
        if (pdpt_pa as usize) + 4096 > raw_ram.len() {
            continue;
        }
        out_pages.insert(pdpt_pa);

        for pdpt_i in 0..512u64 {
            let Some(pdpt_e) = read_u64(pdpt_pa + pdpt_i * 8) else {
                continue;
            };
            if (pdpt_e & PTE_PRESENT) == 0 || (pdpt_e & PTE_HUGE) != 0 {
                continue;
            }
            let pd_pa = pdpt_e & ADDR_MASK_4K;
            if (pd_pa as usize) + 4096 > raw_ram.len() {
                continue;
            }
            out_pages.insert(pd_pa);

            for pd_i in 0..512u64 {
                let Some(pd_e) = read_u64(pd_pa + pd_i * 8) else {
                    continue;
                };
                if (pd_e & PTE_PRESENT) == 0 {
                    continue;
                }
                if (pd_e & PTE_HUGE) != 0 {
                    let base_2m = pd_e & ADDR_MASK_2M;
                    for p in 0..512u64 {
                        let gpa = base_2m + p * 4096;
                        if (gpa as usize) + 4096 <= raw_ram.len() {
                            out_pages.insert(gpa);
                        }
                    }
                    continue;
                }
                let pt_pa = pd_e & ADDR_MASK_4K;
                if (pt_pa as usize) + 4096 > raw_ram.len() {
                    continue;
                }
                out_pages.insert(pt_pa);

                for pt_i in 0..512u64 {
                    let Some(pt_e) = read_u64(pt_pa + pt_i * 8) else {
                        continue;
                    };
                    if (pt_e & PTE_PRESENT) == 0 {
                        continue;
                    }
                    let leaf_pa = pt_e & ADDR_MASK_4K;
                    if (leaf_pa as usize) + 4096 <= raw_ram.len() {
                        out_pages.insert(leaf_pa);
                    }
                }
            }
        }
    }
}

/// Capture a live static snapshot from a QEMU VM via its HMP Unix monitor socket.
#[allow(clippy::too_many_arguments)]
fn capture_from_qemu(
    monitor_sock: &Path,
    ram_mib: u64,
    input_gva: u64,
    input_max_len: u64,
    input_len_gva: u64,
    stop_rip: u64,
    seed_bytes: &[u8],
    working_set_only: bool,
    out_path: &Path,
) -> Result<(), String> {
    let mut stream = UnixStream::connect(monitor_sock)
        .map_err(|e| format!("failed to connect to QEMU monitor {}: {e}", monitor_sock.display()))?;
    stream
        .set_read_timeout(Some(Duration::from_millis(400)))
        .map_err(|e| format!("set_read_timeout: {e}"))?;

    // Drain banner and pause guest cleanly.
    let _ = hmp_cmd(&mut stream, "", 150);
    let _ = hmp_cmd(&mut stream, "stop", 200);
    let regs_txt = hmp_cmd(&mut stream, "info registers", 400)?;

    let mut hdr = StaticSnapshotHeader::new_empty();
    hdr.flags = SNAP_FLAG_HAS_XSAVE | SNAP_FLAG_LONG_MODE;
    hdr.input_gva = input_gva;
    hdr.input_max_len = input_max_len;
    hdr.input_len_gva = input_len_gva;
    hdr.stop_rip = stop_rip;
    hdr.max_cycles = 200_000_000;

    hdr.rax = find_reg(&regs_txt, "RAX").ok_or("failed to parse RAX from info registers")?;
    hdr.regs.rbx = find_reg(&regs_txt, "RBX").unwrap_or(0);
    hdr.regs.rcx = find_reg(&regs_txt, "RCX").unwrap_or(0);
    hdr.regs.rdx = find_reg(&regs_txt, "RDX").unwrap_or(0);
    hdr.regs.rsi = find_reg(&regs_txt, "RSI").unwrap_or(0);
    hdr.regs.rdi = find_reg(&regs_txt, "RDI").unwrap_or(0);
    hdr.regs.rbp = find_reg(&regs_txt, "RBP").unwrap_or(0);
    hdr.rsp = find_reg(&regs_txt, "RSP").unwrap_or(0);
    hdr.regs.r8 = find_reg(&regs_txt, "R8").unwrap_or(0);
    hdr.regs.r9 = find_reg(&regs_txt, "R9").unwrap_or(0);
    hdr.regs.r10 = find_reg(&regs_txt, "R10").unwrap_or(0);
    hdr.regs.r11 = find_reg(&regs_txt, "R11").unwrap_or(0);
    hdr.regs.r12 = find_reg(&regs_txt, "R12").unwrap_or(0);
    hdr.regs.r13 = find_reg(&regs_txt, "R13").unwrap_or(0);
    hdr.regs.r14 = find_reg(&regs_txt, "R14").unwrap_or(0);
    hdr.regs.r15 = find_reg(&regs_txt, "R15").unwrap_or(0);
    hdr.rip = find_reg(&regs_txt, "RIP").ok_or("failed to parse RIP from info registers")?;
    hdr.rflags = find_reg(&regs_txt, "RFL").unwrap_or(0x2);
    hdr.cr0 = find_reg(&regs_txt, "CR0").unwrap_or(0x8005_0033);
    hdr.cr2 = find_reg(&regs_txt, "CR2").unwrap_or(0);
    hdr.cr3 = find_reg(&regs_txt, "CR3").ok_or("failed to parse CR3 from info registers")?;
    hdr.cr4 = find_reg(&regs_txt, "CR4").unwrap_or(0x0000_0620);
    hdr.efer = find_reg(&regs_txt, "EFER").unwrap_or(efer_bits::LME | efer_bits::LMA);
    hdr.cpl = find_reg(&regs_txt, "CPL").unwrap_or(0) as u8;

    hdr.cs = parse_qemu_seg(&regs_txt, "CS").ok_or("failed to parse CS")?;
    hdr.ds = parse_qemu_seg(&regs_txt, "DS").unwrap_or_default();
    hdr.es = parse_qemu_seg(&regs_txt, "ES").unwrap_or_default();
    hdr.ss = parse_qemu_seg(&regs_txt, "SS").unwrap_or_default();
    hdr.fs = parse_qemu_seg(&regs_txt, "FS").unwrap_or_default();
    hdr.gs = parse_qemu_seg(&regs_txt, "GS").unwrap_or_default();
    hdr.ldtr = parse_qemu_seg(&regs_txt, "LDT").unwrap_or(VmcbSeg {
        selector: 0,
        attrib: 0x0082,
        limit: 0xFFFF,
        base: 0,
    });
    hdr.tr = parse_qemu_seg(&regs_txt, "TR").unwrap_or(VmcbSeg {
        selector: 0,
        attrib: 0x008B,
        limit: 0xFFFF,
        base: 0,
    });
    hdr.gdtr = parse_qemu_dtr(&regs_txt, "GDT").unwrap_or_default();
    hdr.idtr = parse_qemu_dtr(&regs_txt, "IDT").unwrap_or_default();

    let ram_bytes = ram_mib * 1024 * 1024;
    let tmp_ram = PathBuf::from("/tmp/bloghv_qemu_pmemsave.bin");
    let _ = fs::remove_file(&tmp_ram);
    println!(
        "Dumping {} MiB guest RAM from QEMU (RIP={:#x}, CR3={:#x}, CPL={})...",
        ram_mib, hdr.rip, hdr.cr3, hdr.cpl
    );
    let pmem_out = hmp_cmd(
        &mut stream,
        &format!("pmemsave 0 {ram_bytes:#x} \"{}\"", tmp_ram.display()),
        1500,
    )?;
    if pmem_out.contains("invalid") || pmem_out.contains("Error") || pmem_out.contains("Could not") {
        return Err(format!("QEMU pmemsave failed: {}", pmem_out.trim()));
    }

    // Wait until pmemsave finishes writing the full dump.
    for _ in 0..60 {
        if let Ok(meta) = fs::metadata(&tmp_ram) {
            if meta.len() >= ram_bytes {
                break;
            }
        }
        thread::sleep(Duration::from_millis(250));
    }
    let raw_ram = fs::read(&tmp_ram)
        .map_err(|e| format!("failed to read pmemsave file {}: {e}", tmp_ram.display()))?;
    let _ = fs::remove_file(&tmp_ram);

    // Select guest physical pages to include in sparse regions.
    let mut selected_pages: BTreeSet<u64> = BTreeSet::new();
    if working_set_only {
        collect_mapped_gpas_from_cr3(&raw_ram, hdr.cr3, &mut selected_pages);
        println!(
            "Working-set walk of CR3={:#x} selected {} mapped 4 KiB pages ({} KiB).",
            hdr.cr3,
            selected_pages.len(),
            selected_pages.len() * 4
        );
    } else {
        for (page_idx, chunk) in raw_ram.chunks_exact(4096).enumerate() {
            if chunk.iter().any(|&b| b != 0) {
                selected_pages.insert((page_idx as u64) * 4096);
            }
        }
        println!(
            "Sparse non-zero scan kept {} / {} pages ({} MiB).",
            selected_pages.len(),
            raw_ram.len() / 4096,
            (selected_pages.len() * 4096) / (1024 * 1024)
        );
    }

    // Coalesce adjacent 4 KiB pages into contiguous sparse regions.
    let mut runs: Vec<(u64, usize)> = Vec::new();
    for gpa in selected_pages {
        if let Some(last) = runs.last_mut() {
            if last.0 + (last.1 as u64) == gpa {
                last.1 += 4096;
                continue;
            }
        }
        runs.push((gpa, 4096));
    }

    let region_slices: Vec<(u64, &[u8])> = runs
        .iter()
        .map(|&(gpa, len)| (gpa, &raw_ram[gpa as usize..(gpa as usize) + len]))
        .collect();
    let region_sizes: Vec<u64> = runs.iter().map(|&(_, len)| len as u64).collect();

    hdr.ram_size = raw_ram.len() as u64;
    let needed = compute_serialized_size(&region_sizes, seed_bytes.len());
    let mut out = vec![0u8; needed];
    let written = write_static_snapshot(&mut out, &hdr, seed_bytes, &region_slices)
        .map_err(|e| format!("write_static_snapshot: {e:?}"))?;

    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| format!("create_dir_all: {e}"))?;
        }
    }
    fs::write(out_path, &out[..written])
        .map_err(|e| format!("write {}: {e}", out_path.display()))?;
    println!(
        "Captured QEMU static snapshot to {} ({} KiB, {} sparse region(s)).",
        out_path.display(),
        written / 1024,
        runs.len()
    );
    Ok(())
}

fn inspect_snapshot(path: &Path) -> Result<(), String> {
    let bytes = fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let view = StaticSnapshotView::parse(&bytes)
        .map_err(|e| format!("invalid .bhs snapshot {}: {e:?}", path.display()))?;
    let h = view.header();
    println!("Snapshot: {}", path.display());
    println!(
        "  Version={} Flags={:#x} Regions={} StoredRAM={} KiB RamSize={:#x}",
        h.version,
        h.flags,
        view.region_count(),
        view.total_stored_ram_bytes() / 1024,
        h.ram_size
    );
    println!(
        "  RIP={:#x} RSP={:#x} CR0={:#x} CR3={:#x} CR4={:#x} EFER={:#x} CPL={}",
        h.rip, h.rsp, h.cr0, h.cr3, h.cr4, h.efer, h.cpl
    );
    println!(
        "  InputGVA={:#x} MaxLen={} LenGVA={:#x} StopRIP={:#x} SeedLen={}",
        h.input_gva, h.input_max_len, h.input_len_gva, h.stop_rip, h.seed_len
    );
    for i in 0..view.region_count().min(10) {
        let r = view.region(i).unwrap();
        println!(
            "  Region[{}]: GPA={:#x}..{:#x} ({} KiB) @ file+{:#x}",
            i,
            r.gpa,
            r.gpa + r.size,
            r.size / 1024,
            r.data_offset
        );
    }
    if view.region_count() > 10 {
        println!("  ... ({} more regions)", view.region_count() - 10);
    }
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 || args.iter().any(|a| a == "--help" || a == "-h") {
        println!("Usage:");
        println!("  capture-snapshot --demo-target --out <file.bhs>");
        println!("  capture-snapshot --from-qemu --monitor <unix-sock> --ram-mib <n> --input-gva <hex> --input-max-len <n> [--input-len-gva <hex>] [--stop-rip <hex>] [--seed <file>] [--working-set-only] --out <file.bhs>");
        println!("  capture-snapshot --inspect <file.bhs>");
        return ExitCode::SUCCESS;
    }

    let mut demo = false;
    let mut from_qemu = false;
    let mut inspect_path: Option<PathBuf> = None;
    let mut monitor_sock: Option<PathBuf> = None;
    let mut out_path = PathBuf::from("snapshots/target.bhs");
    let mut ram_mib: u64 = 2048;
    let mut input_gva: u64 = 0;
    let mut input_max_len: u64 = 0;
    let mut input_len_gva: u64 = 0;
    let mut stop_rip: u64 = 0;
    let mut seed_path: Option<PathBuf> = None;
    let mut working_set_only = false;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--demo-target" => {
                demo = true;
                i += 1;
            }
            "--from-qemu" => {
                from_qemu = true;
                i += 1;
            }
            "--working-set-only" => {
                working_set_only = true;
                i += 1;
            }
            "--inspect" if i + 1 < args.len() => {
                inspect_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--monitor" if i + 1 < args.len() => {
                monitor_sock = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--out" if i + 1 < args.len() => {
                out_path = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--ram-mib" if i + 1 < args.len() => {
                ram_mib = parse_u64_hex_or_dec(&args[i + 1]);
                i += 2;
            }
            "--input-gva" if i + 1 < args.len() => {
                input_gva = parse_u64_hex_or_dec(&args[i + 1]);
                i += 2;
            }
            "--input-max-len" if i + 1 < args.len() => {
                input_max_len = parse_u64_hex_or_dec(&args[i + 1]);
                i += 2;
            }
            "--input-len-gva" if i + 1 < args.len() => {
                input_len_gva = parse_u64_hex_or_dec(&args[i + 1]);
                i += 2;
            }
            "--stop-rip" if i + 1 < args.len() => {
                stop_rip = parse_u64_hex_or_dec(&args[i + 1]);
                i += 2;
            }
            "--seed" if i + 1 < args.len() => {
                seed_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            other => {
                eprintln!("Unknown argument: {other}");
                return ExitCode::from(2);
            }
        }
    }

    let res = if let Some(p) = inspect_path {
        inspect_snapshot(&p)
    } else if demo {
        build_demo_snapshot(&out_path)
    } else if from_qemu {
        let Some(sock) = monitor_sock else {
            eprintln!("--from-qemu requires --monitor <unix-sock>");
            return ExitCode::from(2);
        };
        let seed_bytes = match seed_path {
            Some(ref sp) => match fs::read(sp) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("Failed to read seed file {}: {e}", sp.display());
                    return ExitCode::from(2);
                }
            },
            None => Vec::new(),
        };
        capture_from_qemu(
            &sock,
            ram_mib,
            input_gva,
            input_max_len,
            input_len_gva,
            stop_rip,
            &seed_bytes,
            working_set_only,
            &out_path,
        )
    } else {
        eprintln!("Specify --demo-target, --from-qemu, or --inspect.");
        return ExitCode::from(2);
    };

    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("Error: {e}");
            ExitCode::from(1)
        }
    }
}
