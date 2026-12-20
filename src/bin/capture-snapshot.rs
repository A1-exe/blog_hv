//! Capture, synthesize, or inspect portable `.bhs` (`BLOGSNAP`) static
//! snapshots for Architecture B bare-metal fuzzing.
//!
//! Modes:
//! - `--demo-target --out <file.bhs>`: Build a self-contained 64-bit buggy
//!   parser static snapshot for immediate bare-metal 4-core fuzzing tests.
//! - `--selftest-target [--bulk-mib <n>] --out <file.bhs>`: Build a snapshot that checks reset
//!   isolation and triggers every gap the fuzzer reports. It must never crash.
//! - `--from-qemu --monitor <unix-sock> [--ram-mib <n>] --input-gva <hex>
//!   --input-max-len <n> [--input-len-gva <hex>] [--input-len-size 4|8]
//!   [--stop-rip <hex>] [--seed <file>] [--cpu <n>] [--working-set-only] --out <file.bhs>`:
//!   Pause a running QEMU VM (Ubuntu or Windows 11 golden image), capture CPU
//!   state and all guest RAM, and write a portable `.bhs` snapshot. Zero-filled
//!   pages take no file space. `--working-set-only` keeps a small subset for
//!   demos; a target that leaves that subset ends its run early.
//!   The tool reads the RAM layout from QEMU, including RAM above 4 GiB.
//!   `--ram-mib` is an optional check against the detected size.
//!   `--input-len-size` gives the size of the length variable in bytes (default 8).
//! - `--inspect <file.bhs>`: Validate and display metadata of an existing `.bhs`.

use std::{
    collections::BTreeSet,
    env, fs,
    io::{Read, Write},
    ops::Deref,
    os::unix::{fs::DirBuilderExt, net::UnixStream},
    path::{Path, PathBuf},
    process::ExitCode,
    thread,
    time::{Duration, Instant},
};

use blog_hv::{
    mapped::{self, BoundedWriter, Mapped},
    qemu_cpu_state::{self, CpuState},
    symbols::encode_module,
};
use hypervisor::svm::{
    fatal::{FatalAddress, FatalKind, MAX_FATAL},
    fuzzer::MAX_MUTATION_LEN,
    paging::{PTE_HUGE, PTE_PRESENT, PTE_USER, PTE_WRITABLE},
    records::{RECORDS_MAGIC, RecordKind, write_record},
    snapshot::{HYPERCALL_MAGIC, hypercall},
    static_snapshot::{
        RegionLayout, SNAP_FLAG_FULL_CPU, SNAP_FLAG_FULL_RAM, SNAP_FLAG_HAS_XSAVE,
        SNAP_FLAG_LONG_MODE, StaticSnapshotHeader, StaticSnapshotView, compute_serialized_size,
        snapshot_prefix_size, write_snapshot_prefix, write_static_snapshot,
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

// Self-test guest, copied to GVA 0x1000. It first checks that registers, MSRs,
// and memory hold their captured values, then corrupts all of them. Any state
// that survives a reset therefore executes `ud2`, which the fuzzer reports as a
// crash with the failed check number in CR2. The low three input bits then pick
// one condition that the fuzzer must count and survive.
std::arch::global_asm!(
    r#"
    .pushsection .rodata
    .globl bhs_selftest_start
    .globl bhs_selftest_end
bhs_selftest_start:
    mov edi, 1
    mov rax, cr8
    cmp rax, 9
    jne 99f
    mov edi, 2
    mov ecx, 0xC0000082
    rdmsr
    cmp eax, 0x11112222
    jne 99f
    mov edi, 3
    mov ecx, 0xC0000102
    rdmsr
    cmp eax, 0x33334444
    jne 99f
    mov edi, 4
    mov ecx, 0x277
    rdmsr
    cmp eax, 0x00070406
    jne 99f
    mov edi, 5
    movq rax, xmm3
    cmp rax, 0x55556666
    jne 99f
    mov edi, 6
    test r15, r15
    jz 10f
    rdtscp
    cmp ecx, 0x77
    jne 99f
    vextractf128 xmm4, ymm3, 1
    movq rax, xmm4
    cmp rax, 0x77778888
    jne 99f
10:
    mov edi, 7
    mov rbx, 0x200000
    cmp qword ptr [rbx], 0
    jne 99f
    cmp qword ptr [rbx + 0x5000], 0
    jne 99f
    mov edi, 8                  // bulk RAM: each page holds its own address
    test r14, r14
    jz 12f
    mov r8, 0x100000000
    cmp [r8], r8                // first page
    jne 99f
    lea r9, [r14 - 1]
    shl r9, 12
    add r9, r8
    cmp [r9], r9                // last page
    jne 99f
    mov rax, [0x2001]           // one page the input picks
    xor edx, edx
    div r14
    shl rdx, 12
    add rdx, r8
    cmp [rdx], rdx
    jne 99f
    mov qword ptr [rdx], -1
12:

    mov eax, 15
    mov cr8, rax
    xor eax, eax
    xor edx, edx
    mov ecx, 0xC0000082
    wrmsr
    mov ecx, 0xC0000102
    wrmsr
    mov ecx, 0x277
    wrmsr
    test r15, r15
    jz 11f
    vpcmpeqb xmm3, xmm3, xmm3
    vinsertf128 ymm3, ymm3, xmm3, 1
11:
    pcmpeqb xmm3, xmm3
    mov qword ptr [rbx], -1

    movzx eax, byte ptr [0x2000]
    and eax, 7
    cmp eax, 1
    je 5f
    cmp eax, 2
    je 2f
    cmp eax, 3
    je 3f
    cmp eax, 4
    je 4f
    cmp eax, 5
    je 1f
    cmp eax, 6
    je 6f
    mov rax, {done}
    vmmcall
1:  jmp 1b                      // never exits: the watchdog must stop it
2:  mov ecx, 0x1D9              // DEBUGCTL: unsupported MSR
    wrmsr
3:  mov rax, [0x3000000]        // mapped by the guest, absent from the snapshot
    ud2
4:  out 0x80, al
5:  mov ecx, 4096               // dirty more pages than one run may
7:  mov byte ptr [rbx], 1
    add rbx, 4096
    dec ecx
    jnz 7b
    ud2
6:  invd                        // the fuzzer skips these
    wbinvd
    xor eax, eax
    mov dr0, rax                // unsupported debug register write
    ud2
99: mov cr2, rdi
    ud2
bhs_selftest_end:
    .popsection
    "#,
    done = const HYPERCALL_MAGIC | (hypercall::FUZZ_DONE as u64),
);

unsafe extern "C" {
    static bhs_selftest_start: u8;
    static bhs_selftest_end: u8;
}

/// Build the self-test snapshot: 28 KiB of stored RAM plus 32 MiB zero-filled.
/// `bulk_mib` adds that much stored RAM at 4 GiB, to test large snapshots.
fn build_selftest_snapshot(out_path: &Path, bulk_mib: u64) -> Result<(), String> {
    const BULK_BASE: u64 = 1 << 32;
    const MAX_BULK_MIB: u64 = 508 * 1024; // one page-directory-pointer table
    const ZERO_BASE: u64 = 0x20_0000;
    const ZERO_SIZE: u64 = 32 * 1024 * 1024;

    // SAFETY: the assembler block above defines both symbols around one range.
    let code = unsafe {
        let start = &raw const bhs_selftest_start;
        std::slice::from_raw_parts(start, (&raw const bhs_selftest_end).offset_from(start) as usize)
    };
    assert!(code.len() <= 4096);
    let mut ram = vec![0u8; 8 * 4096];
    ram[0x1000..0x1000 + code.len()].copy_from_slice(code);
    let flags = PTE_PRESENT | PTE_WRITABLE;
    let mut put = |gpa: usize, value: u64| ram[gpa..gpa + 8].copy_from_slice(&value.to_le_bytes());
    put(0x4000, 0x5000 | flags);
    put(0x5000, 0x6000 | flags);
    put(0x6000, 0x7000 | flags);
    for page in 1..4usize {
        put(0x7000 + page * 8, (page as u64 * 4096) | flags);
    }
    // 2 MiB pages map the zero-filled range and, past it, an absent one.
    for i in 1..32usize {
        put(0x6000 + i * 8, (i as u64 * 0x20_0000) | flags | PTE_HUGE);
    }
    if bulk_mib > MAX_BULK_MIB {
        return Err(format!("--bulk-mib accepts at most {MAX_BULK_MIB}"));
    }
    let bulk_len = bulk_mib << 20;
    for gib in 0..bulk_len.div_ceil(1 << 30) {
        let slot = 0x5000 + (4 + gib as usize) * 8;
        put(slot, (BULK_BASE + (gib << 30)) | flags | PTE_HUGE);
    }
    let mut ram = GuestRam {
        segments: vec![
            RamSegment { gpa: 0, data: RamBytes::Owned(ram) },
            RamSegment {
                gpa: ZERO_BASE,
                data: RamBytes::Owned(vec![0u8; ZERO_SIZE as usize]),
            },
        ],
    };
    if bulk_len > 0 {
        let scratch = ScratchDir::new(out_path)?;
        let path = scratch.0.join("bulk.bin");
        let stamp = || -> std::io::Result<Mapped> {
            let mut file = std::io::BufWriter::with_capacity(
                1 << 20,
                BoundedWriter::new(fs::File::create(&path)?),
            );
            let mut page = [0u8; 4096];
            for gpa in (BULK_BASE..BULK_BASE + bulk_len).step_by(4096) {
                page[..8].copy_from_slice(&gpa.to_le_bytes());
                file.write_all(&page)?;
            }
            file.flush()?;
            Mapped::open(&path)
        };
        let data = stamp().map_err(|e| format!("write {}: {e}", path.display()))?;
        ram.segments.push(RamSegment {
            gpa: BULK_BASE,
            data: RamBytes::Mapped(data),
        });
    }

    let has = |leaf: u32, reg: fn(std::arch::x86_64::CpuidResult) -> u32, bit: u32| {
        reg(std::arch::x86_64::__cpuid(leaf)) & (1 << bit) != 0
    };
    let avx = has(1, |r| r.ecx, 28) && has(0x8000_0001, |r| r.edx, 27);

    let mut hdr = StaticSnapshotHeader::new_empty();
    hdr.flags |= SNAP_FLAG_FULL_CPU;
    hdr.input_gva = 0x2000;
    hdr.input_max_len = 64;
    // One input must dirty more pages than a run may. Under nested KVM with four busy
    // cores, each of these 2048 copy-on-write faults can cost 2.5 million cycles.
    hdr.max_cycles = 10_000_000_000;
    hdr.rip = 0x1000;
    hdr.rsp = 0x3FF0;
    hdr.rflags = 0x2;
    hdr.cr0 = 0x8005_0033;
    hdr.cr3 = 0x4000;
    hdr.cr4 = 0x620 | if avx { 1 << 18 } else { 0 };
    hdr.efer = efer_bits::LME | efer_bits::LMA | efer_bits::SCE;
    hdr.regs.r15 = avx as u64;
    hdr.regs.r14 = bulk_len / 4096;
    hdr.cr8 = 9;
    hdr.lstar = 0x1111_2222;
    hdr.kernel_gs_base = 0x3333_4444;
    hdr.tsc_aux = 0x77;
    hdr.xcr0 = if avx { 7 } else { 1 };
    let xsave = &mut hdr.xsave.data;
    xsave[160 + 48..160 + 56].copy_from_slice(&0x5555_6666u64.to_le_bytes());
    xsave[576 + 48..576 + 56].copy_from_slice(&0x7777_8888u64.to_le_bytes());
    xsave[512] = if avx { 7 } else { 3 };

    let seg = |selector, attrib| VmcbSeg {
        selector,
        attrib,
        limit: 0xFFFF_FFFF,
        base: 0,
    };
    hdr.cs = seg(0x08, 0x029B);
    for s in [&mut hdr.ds, &mut hdr.es, &mut hdr.ss, &mut hdr.fs, &mut hdr.gs] {
        *s = seg(0x10, 0x0093);
    }
    hdr.ldtr = seg(0, 0x0082);
    hdr.tr = seg(0, 0x008B);

    let pages = (0x1000..0x8000u64)
        .chain(ZERO_BASE..ZERO_BASE + ZERO_SIZE)
        .chain(BULK_BASE..BULK_BASE + bulk_len)
        .step_by(4096);
    let regions = build_regions(&ram, pages)?;
    let written = write_snapshot_file(out_path, &hdr, b"\x00selftest", &[], &ram, &regions)?;
    println!("Wrote self-test snapshot to {} ({written} bytes)", out_path.display());
    Ok(())
}

/// Longest wait for one monitor command, including a multi-gigabyte `pmemsave`.
const MONITOR_TIMEOUT: Duration = Duration::from_secs(1800);

/// Read monitor output until QEMU prints its next prompt.
fn read_to_prompt(stream: &mut UnixStream, what: &str) -> Result<String, String> {
    let deadline = Instant::now() + MONITOR_TIMEOUT;
    let mut out = Vec::new();
    let mut chunk = [0u8; 4096];
    while !out.ends_with(b"(qemu) ") {
        match stream.read(&mut chunk) {
            Ok(0) => return Err(format!("QEMU closed the monitor during `{what}`")),
            Ok(n) => out.extend_from_slice(&chunk[..n]),
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                if Instant::now() > deadline {
                    return Err(format!("QEMU monitor timed out during `{what}`"));
                }
            }
            Err(e) => return Err(format!("monitor read `{what}`: {e}")),
        }
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
}

/// Send one HMP command to a QEMU monitor socket and return its output text.
fn hmp_cmd(stream: &mut UnixStream, cmd: &str) -> Result<String, String> {
    stream
        .write_all(format!("{cmd}\n").as_bytes())
        .map_err(|e| format!("monitor write `{cmd}`: {e}"))?;
    read_to_prompt(stream, cmd)
}

/// Private scratch directory next to the output file, which keeps large dumps on
/// the same disk. Dumps hold guest memory, so other users must not read them.
/// The directory disappears on every exit path.
struct ScratchDir(PathBuf);

impl ScratchDir {
    fn new(out_path: &Path) -> Result<Self, String> {
        let parent = match out_path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        fs::create_dir_all(parent).map_err(|e| format!("create_dir_all: {e}"))?;
        // QEMU writes the dumps, and its working directory may differ.
        let parent = fs::canonicalize(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
        let path = parent.join(format!(".capture-{}", std::process::id()));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .map_err(|e| format!("create {}: {e}", path.display()))?;
        Ok(Self(path))
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Read the complete state of vCPU `cpu` from a paused guest. Afterwards QEMU
/// reports the VM as `postmigrate`; it stays paused, and `cont` resumes it.
fn read_cpu_state(stream: &mut UnixStream, cpu: u64, dir: &Path) -> Result<CpuState, String> {
    /// Device state follows guest RAM in the stream, so the tail is enough.
    const TAIL_BYTES: u64 = 32 * 1024 * 1024;

    let tail = dir.join("cpu_state.bin");
    hmp_cmd(stream, "migrate_set_parameter max-bandwidth 100G")?;
    let out = hmp_cmd(
        stream,
        &format!("migrate -d \"exec:tail -c {TAIL_BYTES} > '{}'\"", tail.display()),
    )?;
    if out.contains("Error") {
        // QEMU exports state once per pause; `info migrate` would show the old result.
        let hint = if hmp_cmd(stream, "info status")?.contains("postmigrate") {
            " (an earlier capture already used this pause; enter `cont` in the QEMU monitor, let the guest reach the target again, then retry)"
        } else {
            ""
        };
        let reason = out.lines().find(|l| l.contains("Error")).unwrap_or("").trim();
        return Err(format!("QEMU refused to export CPU state: {reason}{hint}"));
    }
    let deadline = Instant::now() + MONITOR_TIMEOUT;
    loop {
        let info = hmp_cmd(stream, "info migrate")?;
        let status = info
            .lines()
            .find(|l| l.trim_start().to_ascii_lowercase().starts_with("status:"))
            .or_else(|| info.lines().find(|l| l.contains("Migration status:")))
            .unwrap_or("")
            .to_ascii_lowercase();
        if status.contains("completed") {
            break;
        }
        if status.is_empty() || status.contains("failed") || status.contains("cancelled") {
            return Err(format!(
                "QEMU could not export CPU state: {} {}",
                out.trim(),
                info.trim()
            ));
        }
        if Instant::now() > deadline {
            return Err("QEMU did not finish exporting CPU state".into());
        }
        thread::sleep(Duration::from_millis(100));
    }
    // `tail` may still be writing for a moment after QEMU closes the pipe.
    let mut result = Err(String::new());
    for _ in 0..20 {
        result = fs::read(&tail)
            .map_err(|e| format!("read {}: {e}", tail.display()))
            .and_then(|data| qemu_cpu_state::parse_migration_tail(&data, cpu));
        if result.is_ok() {
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }
    result
}

/// Copy everything `info registers` omits into the snapshot header.
fn apply_cpu_state(hdr: &mut StaticSnapshotHeader, s: &CpuState) -> Result<(), String> {
    const CR4_LA57: u64 = 1 << 12;
    const CR4_CET: u64 = 1 << 23;

    if (s.rip, s.cr3) != (hdr.rip, hdr.cr3) {
        return Err(format!(
            "QEMU reported two different CPU states (RIP {:#x} and {:#x}); is something else using the monitor?",
            hdr.rip, s.rip
        ));
    }
    if s.in_nested_guest {
        return Err("the vCPU is running a nested guest (Hyper-V, VBS, or WSL2); turn that off in the guest or capture outside it".into());
    }
    if hdr.cr4 & CR4_LA57 != 0 {
        return Err("the guest uses 5-level paging; boot it with `no5lvl` or `-cpu host,la57=off`".into());
    }
    if hdr.cr4 & CR4_CET != 0 {
        eprintln!("Warning: the guest enables CET, but the snapshot omits shadow-stack state. Start QEMU with `-cpu host,shstk=off,ibt=off`.");
    }
    if !s.undecoded.is_empty() {
        eprintln!("Warning: the snapshot omits this register state: {}", s.undecoded.join(", "));
    }

    hdr.star = s.star;
    hdr.lstar = s.lstar;
    hdr.cstar = s.cstar;
    hdr.sfmask = s.sfmask;
    hdr.kernel_gs_base = s.kernel_gs_base;
    hdr.sysenter_cs = s.sysenter_cs;
    hdr.sysenter_esp = s.sysenter_esp;
    hdr.sysenter_eip = s.sysenter_eip;
    hdr.g_pat = s.pat;
    hdr.dr6 = s.dr6;
    hdr.dr7 = s.dr7;
    hdr.cr8 = s.cr8;
    hdr.xcr0 = s.xcr0;
    hdr.tsc = s.tsc;
    hdr.tsc_aux = s.tsc_aux;
    let pkru = std::arch::x86_64::__cpuid_count(0xD, 9);
    s.write_xsave(
        &mut hdr.xsave.data,
        (pkru.eax != 0).then_some(pkru.ebx as usize),
    );
    hdr.flags |= SNAP_FLAG_HAS_XSAVE | SNAP_FLAG_FULL_CPU;
    Ok(())
}

/// Group sorted pages into runs that are contiguous and either all zero-filled
/// or all stored.
fn build_regions(ram: &GuestRam, pages: impl IntoIterator<Item = u64>) -> Result<Vec<RegionLayout>, String> {
    let mut runs: Vec<RegionLayout> = Vec::new();
    for gpa in pages {
        let page = ram
            .slice(gpa, 4096)
            .ok_or_else(|| format!("page {gpa:#x} falls outside guest RAM"))?;
        let zero_filled = page.iter().all(|&b| b == 0);
        match runs.last_mut() {
            Some(r) if r.gpa + r.size == gpa && r.zero_filled == zero_filled => r.size += 4096,
            _ => runs.push(RegionLayout {
                gpa,
                size: 4096,
                zero_filled,
            }),
        }
    }
    Ok(runs)
}

/// Cycles that one run of a captured guest may take.
const DEFAULT_MAX_CYCLES: u64 = 200_000_000;

/// Facts about the guest that the user passes along.
#[derive(Default)]
struct GuestFacts {
    fatal: Vec<FatalAddress>,
    /// Find the Windows kernel's own fatal addresses too.
    windows: bool,
    /// Cycles that one run may take.
    max_cycles: Option<u64>,
    /// Finished records for the snapshot.
    records: Vec<(RecordKind, Vec<u8>)>,
}

/// Encode what the snapshot records about the guest besides its state.
fn extra_section(fatal: &[FatalAddress], records: &[(RecordKind, Vec<u8>)]) -> Vec<u8> {
    let table: Vec<u8> = fatal.iter().flat_map(|address| address.encode()).collect();
    let mut extra = RECORDS_MAGIC.to_vec();
    let mut write = |kind, data: &[u8]| {
        write_record(|bytes| extra.extend_from_slice(bytes), kind, data);
    };
    if !table.is_empty() {
        write(RecordKind::FatalAddresses, &table);
    }
    for (kind, data) in records {
        write(*kind, data);
    }
    if extra.len() == RECORDS_MAGIC.len() { Vec::new() } else { extra }
}

/// Read `<first><separator><second>`, and parse the first part as a number.
fn split_argument<'a>(text: &'a str, separator: char, form: &str) -> Result<(u64, &'a str), String> {
    let parts = text.split_once(separator).filter(|(first, _)| first.starts_with("0x"));
    let (first, second) = parts.ok_or_else(|| format!("expected {form}, not {text}"))?;
    Ok((parse_u64_hex_or_dec(first), second))
}

/// Read `<address>:<size>`.
fn guest_range(text: &str) -> Result<(u64, u64), String> {
    let (address, size) = split_argument(text, ':', "<address>:<size>")?;
    Ok((address, size.parse().map_err(|_| format!("bad size {size}"))?))
}

fn range_record((address, size): (u64, u64)) -> Vec<u8> {
    [address.to_le_bytes(), size.to_le_bytes()].concat()
}

fn module_record(text: &str) -> Result<Vec<u8>, String> {
    let (base, path) = split_argument(text, '=', "<address>=<file>")?;
    let file = fs::read(path).map_err(|e| format!("{path}: {e}"))?;
    encode_module(base, &file).map_err(|e| format!("{path}: {e}"))
}

/// Stream the snapshot to disk. The file appears under its final name only once
/// complete, so a failed capture never leaves a truncated snapshot behind.
fn write_snapshot_file(
    out_path: &Path,
    hdr: &StaticSnapshotHeader,
    seed: &[u8],
    extra: &[u8],
    ram: &GuestRam,
    regions: &[RegionLayout],
) -> Result<u64, String> {
    if let Some(parent) = out_path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create_dir_all: {e}"))?;
    }
    let mut prefix = vec![0u8; snapshot_prefix_size(regions.len(), seed.len(), extra.len())];
    write_snapshot_prefix(&mut prefix, hdr, seed, extra, regions.iter().copied())
        .map_err(|e| format!("write_snapshot_prefix: {e:?}"))?;

    let partial = out_path.with_extension("bhs.partial");
    let write_all = || -> std::io::Result<u64> {
        let mut file = BoundedWriter::new(fs::File::create(&partial)?);
        file.write_all(&prefix)?;
        let mut written = prefix.len() as u64;
        for r in regions.iter().filter(|r| !r.zero_filled) {
            let bytes = ram
                .slice(r.gpa, r.size as usize)
                .ok_or(std::io::ErrorKind::InvalidData)?;
            file.write_all(bytes)?;
            written += r.size;
        }
        file.flush()?;
        fs::rename(&partial, out_path)?;
        Ok(written)
    };
    write_all().map_err(|e| {
        let _ = fs::remove_file(&partial);
        format!("write {}: {e}", out_path.display())
    })
}

/// Parse a `KEY=HEX` token from QEMU's `info registers` output. QEMU pads short
/// names, so `R8` and `R9` appear as `R8 =...`.
fn find_reg(text: &str, key: &str) -> Option<u64> {
    text.match_indices(key).find_map(|(at, _)| {
        if text[..at].ends_with(|c: char| c.is_ascii_alphanumeric()) {
            return None;
        }
        let value = text[at + key.len()..].trim_start_matches(' ').strip_prefix('=')?;
        let end = value
            .find(|c: char| !c.is_ascii_hexdigit())
            .unwrap_or(value.len());
        u64::from_str_radix(&value[..end], 16).ok()
    })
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

/// One contiguous run of guest RAM, addressed by guest physical address.
struct RamSegment {
    gpa: u64,
    data: RamBytes,
}

enum RamBytes {
    Owned(Vec<u8>),
    /// Dump files on disk, so guest RAM may exceed host RAM.
    Mapped(Mapped),
}

impl Deref for RamBytes {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        match self {
            Self::Owned(v) => v,
            Self::Mapped(m) => m,
        }
    }
}

/// Guest RAM as the guest sees it: sorted, non-adjacent segments separated by
/// holes. QEMU's `q35` places part of RAM above 4 GiB once the guest has more
/// than about 2 GiB, so an offset into RAM is not a guest physical address.
struct GuestRam {
    segments: Vec<RamSegment>,
}

impl GuestRam {
    /// Borrow `len` bytes at `gpa`, or `None` if any byte falls outside RAM.
    fn slice(&self, gpa: u64, len: usize) -> Option<&[u8]> {
        let idx = self.segments.partition_point(|s| s.gpa <= gpa).checked_sub(1)?;
        let seg = &self.segments[idx];
        let off = usize::try_from(gpa - seg.gpa).ok()?;
        seg.data.get(off..off.checked_add(len)?)
    }

    fn read_u64(&self, gpa: u64) -> Option<u64> {
        Some(u64::from_le_bytes(self.slice(gpa, 8)?.try_into().ok()?))
    }

    fn contains_page(&self, gpa: u64) -> bool {
        self.slice(gpa, 4096).is_some()
    }

    /// First guest physical address past the highest RAM segment.
    fn end_gpa(&self) -> u64 {
        self.segments
            .last()
            .map_or(0, |s| s.gpa + s.data.len() as u64)
    }
}

/// Extract guest RAM ranges as sorted `(gpa, len)` pairs from QEMU's
/// `info mtree -f` output.
///
/// The memory region mapped at address 0 identifies main RAM (`pc.ram`, or the
/// `id` of a custom memory backend). Matching on that name excludes video RAM
/// and firmware. Firmware-shadowed RAM appears as `rom` and still counts.
fn parse_ram_layout(mtree: &str) -> Vec<(u64, u64)> {
    let mut in_memory_view = false;
    let mut in_header = false;
    let mut rows: Vec<(u64, u64, &str)> = Vec::new();
    for line in mtree.lines().map(str::trim) {
        if line.starts_with("FlatView") {
            in_memory_view = false;
            in_header = true;
            continue;
        }
        if in_header && line.starts_with("AS \"memory\"") {
            in_memory_view = true;
            continue;
        }
        // Row format: `<start>-<end> (prio N, ram): <name> [@<offset>] [KVM]`
        let Some((range, rest)) = line.split_once(" (prio ") else {
            continue;
        };
        in_header = false;
        if !in_memory_view {
            continue;
        }
        let Some((attrs, name)) = rest.split_once("): ") else {
            continue;
        };
        if !(attrs.ends_with(", ram") || attrs.ends_with(", rom")) {
            continue;
        }
        let Some((start, end)) = range.split_once('-') else {
            continue;
        };
        let (Ok(start), Ok(end)) = (u64::from_str_radix(start, 16), u64::from_str_radix(end, 16))
        else {
            continue;
        };
        if end < start {
            continue;
        }
        let name = name.split(" @").next().unwrap_or(name);
        rows.push((start, end - start + 1, name.trim_end_matches(" KVM")));
    }

    let Some(main_ram) = rows.iter().find(|r| r.0 == 0).map(|r| r.2) else {
        return Vec::new();
    };
    let mut ranges: Vec<(u64, u64)> = rows
        .iter()
        .filter(|r| r.2 == main_ram)
        .map(|r| (r.0, r.1))
        .collect();
    ranges.sort_unstable();
    ranges.dedup();

    // Join touching ranges so a run of adjacent pages never spans two segments.
    let mut merged: Vec<(u64, u64)> = Vec::new();
    for (gpa, len) in ranges {
        match merged.last_mut() {
            Some(last) if last.0 + last.1 == gpa => last.1 += len,
            _ => merged.push((gpa, len)),
        }
    }
    merged
}

/// Parse total RAM in bytes from QEMU's `info memory_size_summary` output.
fn parse_base_memory(text: &str) -> Option<u64> {
    text.lines()
        .find_map(|l| l.trim().strip_prefix("base memory: "))
        .and_then(|v| v.trim().parse().ok())
}

/// Dump every guest RAM segment of a paused QEMU VM.
fn dump_guest_ram(
    stream: &mut UnixStream,
    expected_mib: Option<u64>,
    dir: &Path,
) -> Result<GuestRam, String> {
    /// RAM that legitimately hides behind the legacy VGA/BIOS window below 1 MiB.
    const LEGACY_HOLE_MAX: u64 = 1024 * 1024;

    let total = parse_base_memory(&hmp_cmd(stream, "info memory_size_summary")?)
        .ok_or("failed to parse guest RAM size from `info memory_size_summary`")?;
    if let Some(mib) = expected_mib {
        if mib.checked_mul(1024 * 1024) != Some(total) {
            return Err(format!(
                "--ram-mib {mib} does not match the guest's {} MiB; omit the flag to use the detected size",
                total / (1024 * 1024)
            ));
        }
    }

    let layout = parse_ram_layout(&hmp_cmd(stream, "info mtree -f")?);
    let mapped: u64 = layout.iter().map(|r| r.1).sum();
    if mapped + LEGACY_HOLE_MAX < total {
        return Err(format!(
            "QEMU's memory map exposes {mapped:#x} bytes of main RAM but the guest has {total:#x}; \
             refusing to write an incomplete snapshot (multiple memory backends are unsupported)"
        ));
    }

    // The snapshot itself may need as much space again as the dump.
    let free = mapped::free_space(dir).map_err(|e| format!("statvfs: {e}"))?;
    if free < total.saturating_mul(2) {
        return Err(format!(
            "capturing {} MiB of guest RAM needs up to {} MiB of disk space, but {} has {} MiB free",
            total >> 20,
            total >> 19,
            dir.display(),
            free >> 20
        ));
    }

    let mut segments = Vec::with_capacity(layout.len());
    for (gpa, len) in layout {
        println!(
            "  RAM segment GPA={:#x}..{:#x} ({} KiB)",
            gpa,
            gpa + len,
            len / 1024
        );
        let data = RamBytes::Mapped(dump_segment(stream, gpa, len, &dir.join("ram.bin"))?);
        segments.push(RamSegment { gpa, data });
    }
    Ok(GuestRam { segments })
}

/// Dump `[gpa .. gpa + len)` with `pmemsave` and map the result as one slice.
///
/// The monitor limits one `pmemsave` to 32-bit sizes, so this function dumps
/// pieces. It unlinks each file once mapped; Linux then frees the disk space as
/// soon as the mapping or the process ends.
fn dump_segment(
    stream: &mut UnixStream,
    gpa: u64,
    len: u64,
    tmp: &Path,
) -> Result<Mapped, String> {
    const PIECE: u64 = 1 << 30;

    let mut map = Mapped::reserve(len as usize).map_err(|e| format!("mmap: {e}"))?;
    let mut done = 0;
    while done < len {
        let at = gpa + done;
        let size = PIECE.min(len - done);
        let out = hmp_cmd(
            stream,
            &format!("pmemsave {at:#x} {size:#x} \"{}\"", tmp.display()),
        )?;
        let file = fs::File::open(tmp).map_err(|e| {
            format!("QEMU pmemsave at {at:#x} failed: {e}; QEMU said: {}", out.trim())
        })?;
        let _ = fs::remove_file(tmp);
        mapped::flush_and_drop_cache(&file).map_err(|e| format!("flush: {e}"))?;
        map.map_at(done as usize, &file, size as usize).map_err(|e| {
            format!("QEMU dumped an incomplete file for GPA {at:#x} ({e}): {}", out.trim())
        })?;
        done += size;
    }
    Ok(map)
}

/// Confirm that the addresses every fuzz iteration touches resolve to captured
/// pages. Without them, each iteration would bail out on an unmapped page.
fn verify_critical_pages(
    ram: &GuestRam,
    hdr: &StaticSnapshotHeader,
    selected: &BTreeSet<u64>,
) -> Result<(), String> {
    for (name, va) in [
        ("RIP", hdr.rip),
        // The next push or call writes just below RSP.
        ("RSP", hdr.rsp.wrapping_sub(8)),
        ("input_gva", hdr.input_gva),
        ("input_len_gva", hdr.input_len_gva),
    ] {
        if va == 0 {
            continue;
        }
        let gpa = translate_va_in_ram(ram, hdr.cr3, va)
            .ok_or_else(|| format!("{name} ({va:#x}) has no mapping in captured guest RAM"))?;
        if !selected.contains(&gpa) {
            return Err(format!(
                "{name} ({va:#x}) maps to GPA {gpa:#x}, which the snapshot does not include"
            ));
        }
    }
    Ok(())
}

/// Walk a specific canonical virtual address range `[start_va .. start_va + len)`
/// through guest 4-level page tables rooted at `cr3` (supporting 4 KiB, 2 MiB,
/// and 1 GiB pages) and collect every visited page-table frame plus every
/// backing 4 KiB leaf GPA. Works for both Ring-3 lower-half and Ring-0
/// upper-half (`0xFFFF...`) kernel virtual addresses.
fn collect_va_range_gpas(
    ram: &GuestRam,
    cr3: u64,
    start_va: u64,
    len: u64,
    out_pages: &mut BTreeSet<u64>,
) {
    if len == 0 {
        return;
    }
    let read_u64 = |pa: u64| ram.read_u64(pa);

    const ADDR_MASK_4K: u64 = 0x000F_FFFF_FFFF_F000;
    const ADDR_MASK_2M: u64 = 0x000F_FFFF_FFE0_0000;
    const ADDR_MASK_1G: u64 = 0x000F_FFFF_C000_0000;

    let pml4_pa = cr3 & ADDR_MASK_4K;
    if !ram.contains_page(pml4_pa) {
        return;
    }
    out_pages.insert(pml4_pa);

    let first_page = start_va & !0xFFF;
    let end_va = start_va.saturating_add(len);
    let mut va = first_page;

    while va < end_va {
        let pml4_i = (va >> 39) & 0x1FF;
        if let Some(pml4_e) = read_u64(pml4_pa + pml4_i * 8) {
            if (pml4_e & PTE_PRESENT) != 0 {
                let pdpt_pa = pml4_e & ADDR_MASK_4K;
                if ram.contains_page(pdpt_pa) {
                    out_pages.insert(pdpt_pa);
                    let pdpt_i = (va >> 30) & 0x1FF;
                    if let Some(pdpt_e) = read_u64(pdpt_pa + pdpt_i * 8) {
                        if (pdpt_e & PTE_PRESENT) != 0 {
                            if (pdpt_e & PTE_HUGE) != 0 {
                                let leaf_pa = (pdpt_e & ADDR_MASK_1G) | (va & 0x3FFF_F000);
                                if ram.contains_page(leaf_pa) {
                                    out_pages.insert(leaf_pa);
                                }
                            } else {
                                let pd_pa = pdpt_e & ADDR_MASK_4K;
                                if ram.contains_page(pd_pa) {
                                    out_pages.insert(pd_pa);
                                    let pd_i = (va >> 21) & 0x1FF;
                                    if let Some(pd_e) = read_u64(pd_pa + pd_i * 8) {
                                        if (pd_e & PTE_PRESENT) != 0 {
                                            if (pd_e & PTE_HUGE) != 0 {
                                                let leaf_pa =
                                                    (pd_e & ADDR_MASK_2M) | (va & 0x001F_F000);
                                                if ram.contains_page(leaf_pa) {
                                                    out_pages.insert(leaf_pa);
                                                }
                                            } else {
                                                let pt_pa = pd_e & ADDR_MASK_4K;
                                                if ram.contains_page(pt_pa) {
                                                    out_pages.insert(pt_pa);
                                                    let pt_i = (va >> 12) & 0x1FF;
                                                    if let Some(pt_e) = read_u64(pt_pa + pt_i * 8) {
                                                        if (pt_e & PTE_PRESENT) != 0 {
                                                            let leaf_pa = pt_e & ADDR_MASK_4K;
                                                            if ram.contains_page(leaf_pa)
                                                            {
                                                                out_pages.insert(leaf_pa);
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        let Some(next_va) = va.checked_add(4096) else {
            break;
        };
        va = next_va;
    }
}

/// Translate a single canonical VA to a 4 KiB-aligned GPA inside `ram`.
fn translate_va_in_ram(ram: &GuestRam, cr3: u64, va: u64) -> Option<u64> {
    walk_va(ram, cr3, va).map(|(gpa, _)| gpa)
}

/// Translate like `translate_va_in_ram`. Also tell whether the CPU may execute the page.
fn walk_va(ram: &GuestRam, cr3: u64, va: u64) -> Option<(u64, bool)> {
    const ADDR_MASK_4K: u64 = 0x000F_FFFF_FFFF_F000;
    const PTE_NO_EXECUTE: u64 = 1 << 63;
    let mut table = cr3 & ADDR_MASK_4K;
    let mut executable = true;
    for shift in [39, 30, 21, 12] {
        let entry = ram.read_u64(table + (va >> shift & 0x1FF) * 8)?;
        if entry & PTE_PRESENT == 0 {
            return None;
        }
        executable &= entry & PTE_NO_EXECUTE == 0;
        if shift == 12 || (shift < 39 && entry & PTE_HUGE != 0) {
            let offset_mask = (1u64 << shift) - 1;
            let page = entry & ADDR_MASK_4K & !offset_mask;
            return Some((page | (va & offset_mask & !0xFFF), executable));
        }
        table = entry & ADDR_MASK_4K;
    }
    None
}

/// Read `len` bytes of guest virtual memory.
fn read_va(ram: &GuestRam, cr3: u64, va: u64, len: usize) -> Option<Vec<u8>> {
    let mut bytes = Vec::with_capacity(len);
    while bytes.len() < len {
        let at = va.wrapping_add(bytes.len() as u64);
        let n = (4096 - (at & 0xFFF) as usize).min(len - bytes.len());
        let gpa = translate_va_in_ram(ram, cr3, at)? | (at & 0xFFF);
        bytes.extend_from_slice(ram.slice(gpa, n)?);
    }
    Some(bytes)
}

/// Find the addresses that the Windows kernel reaches only after a fatal failure: its
/// bug check functions and the handler of `int 0x29`, which `__fastfail` executes.
fn windows_fatal_addresses(
    ram: &GuestRam,
    cr3: u64,
    idt: u64,
) -> Result<Vec<FatalAddress>, String> {
    const FAST_FAIL_VECTOR: u64 = 0x29;
    let gate = read_va(ram, cr3, idt + FAST_FAIL_VECTOR * 16, 16)
        .ok_or("the interrupt descriptor table is not in guest RAM")?;
    let part = |range: std::ops::Range<usize>| {
        gate[range].iter().rev().fold(0u64, |value, &b| value << 8 | b as u64)
    };
    let handler = part(0..2) | part(6..8) << 16 | part(8..12) << 32;
    let mut found = vec![FatalAddress { rip: handler, kind: FatalKind::FastFail }];

    // The handler belongs to the kernel image, whose header lies at a lower address.
    const MAX_IMAGE: u64 = 64 << 20;
    let exports = (0..MAX_IMAGE / 4096)
        .filter_map(|page| (handler & !0xFFF).checked_sub(page * 4096))
        .find_map(|base| PeExports::read(ram, cr3, base).filter(|e| e.module == "ntoskrnl.exe"))
        .ok_or("cannot find the Windows kernel below its interrupt handler")?;
    for name in ["KeBugCheckEx", "KeBugCheck"] {
        let rip = exports.find(ram, cr3, name).ok_or_else(|| format!("{name} is not exported"))?;
        found.push(FatalAddress { rip, kind: FatalKind::BugCheck });
    }
    Ok(found)
}

/// Export table of a 64-bit Windows image in guest memory.
struct PeExports {
    base: u64,
    module: String,
    /// Addresses relative to `base`, as the image stores them.
    functions: u64,
    names: u64,
    ordinals: u64,
    name_count: u64,
}

impl PeExports {
    fn read(ram: &GuestRam, cr3: u64, base: u64) -> Option<Self> {
        let word = |at: u64, len: usize| -> Option<u64> {
            let bytes = read_va(ram, cr3, base + at, len)?;
            Some(bytes.iter().rev().fold(0, |value, &b| value << 8 | b as u64))
        };
        if word(0, 2)? != 0x5A4D {
            return None; // not "MZ"
        }
        let pe = word(0x3C, 4).filter(|&at| at < 0x1000)?;
        // "PE", and the magic number of a 64-bit optional header.
        if word(pe, 4)? != 0x4550 || word(pe + 24, 2)? != 0x20B {
            return None;
        }
        let table = word(pe + 24 + 112, 4).filter(|&at| at != 0)?;
        Some(Self {
            base,
            module: read_c_string(ram, cr3, base + word(table + 12, 4)?)?,
            name_count: word(table + 24, 4)?,
            functions: word(table + 28, 4)?,
            names: word(table + 32, 4)?,
            ordinals: word(table + 36, 4)?,
        })
    }

    fn find(&self, ram: &GuestRam, cr3: u64, name: &str) -> Option<u64> {
        let word = |at: u64, len: usize| -> Option<u64> {
            let bytes = read_va(ram, cr3, self.base + at, len)?;
            Some(bytes.iter().rev().fold(0, |value, &b| value << 8 | b as u64))
        };
        let index = (0..self.name_count).find(|i| {
            word(self.names + i * 4, 4)
                .and_then(|at| read_c_string(ram, cr3, self.base + at))
                .is_some_and(|found| found == name)
        })?;
        let ordinal = word(self.ordinals + index * 2, 2)?;
        Some(self.base + word(self.functions + ordinal * 4, 4)?)
    }
}

fn read_c_string(ram: &GuestRam, cr3: u64, va: u64) -> Option<String> {
    // Read only up to the end of a page at a time, because the next one may be absent.
    let mut text = Vec::new();
    while text.len() < 256 {
        let at = va + text.len() as u64;
        let part = read_va(ram, cr3, at, 4096 - (at & 0xFFF) as usize)?;
        match part.iter().position(|&b| b == 0) {
            Some(end) => {
                text.extend_from_slice(&part[..end]);
                return String::from_utf8(text).ok();
            }
            None => text.extend_from_slice(&part),
        }
    }
    None
}

/// Check that the guest can execute each address, so an `int3` there can stop it.
fn verify_fatal_addresses(ram: &GuestRam, cr3: u64, fatal: &[FatalAddress]) -> Result<(), String> {
    if fatal.len() > MAX_FATAL {
        return Err(format!("{} fatal addresses exceed the limit of {MAX_FATAL}", fatal.len()));
    }
    for FatalAddress { rip, kind } in fatal {
        match walk_va(ram, cr3, *rip) {
            Some((_, true)) => {}
            Some((_, false)) => return Err(format!("{}={rip:#x} is not code", kind.name())),
            None => return Err(format!("{}={rip:#x} has no mapping in guest RAM", kind.name())),
        }
    }
    Ok(())
}

/// Add what a user-mode working set needs to see `__fastfail`: the CPU delivers its
/// interrupt through the descriptor tables onto the kernel stack.
fn collect_interrupt_path(ram: &GuestRam, hdr: &StaticSnapshotHeader, pages: &mut BTreeSet<u64>) {
    const TSS_RSP0: u64 = 4;
    for table in [hdr.idtr.base, hdr.gdtr.base, hdr.tr.base] {
        collect_va_range_gpas(ram, hdr.cr3, table, 4096, pages);
    }
    if let Some(stack) = read_va(ram, hdr.cr3, hdr.tr.base + TSS_RSP0, 8) {
        let top = u64::from_le_bytes(stack.try_into().expect("read 8 bytes"));
        collect_va_range_gpas(ram, hdr.cr3, top.wrapping_sub(8192), 8192, pages);
    }
}

/// Collect a compact Ring-0 kernel working set around the captured kernel
/// instruction pointer, kernel stack, fuzz input buffers, descriptor tables,
/// per-CPU/KPCR `GS.base`, direct branch targets (`__x86_return_thunk`, etc.),
/// and any caller-supplied extra kernel VA ranges.
fn collect_kernel_working_set(
    ram: &GuestRam,
    hdr: &StaticSnapshotHeader,
    extra_gvas: &[(u64, u64)],
    out_pages: &mut BTreeSet<u64>,
) {
    // Kernel module / driver text, rodata, data, and bss window around RIP.
    let rip_start = (hdr.rip & !0xFFF).saturating_sub(64 * 1024);
    collect_va_range_gpas(ram, hdr.cr3, rip_start, 192 * 1024, out_pages);

    // Scan code pages immediately surrounding RIP for direct `call rel32` (0xE8)
    // and `jmp rel32` (0xE9) targets into core kernel text (e.g. Linux's
    // `__x86_return_thunk`) and map those target pages automatically.
    let scan_start = (hdr.rip & !0xFFF).saturating_sub(4 * 1024);
    for page_off in (0..(16 * 1024u64)).step_by(4096) {
        let va_page = scan_start.wrapping_add(page_off);
        let Some(gpa) = translate_va_in_ram(ram, hdr.cr3, va_page) else {
            continue;
        };
        let Some(code) = ram.slice(gpa, 4096) else {
            continue;
        };
        for i in 0..(4096 - 5) {
            if code[i] == 0xE8 || code[i] == 0xE9 {
                let rel = i32::from_le_bytes(code[i + 1..i + 5].try_into().unwrap()) as i64;
                let target_va = va_page
                    .wrapping_add((i + 5) as u64)
                    .wrapping_add(rel as u64);
                if target_va >= 0xFFFF_8000_0000_0000
                    && translate_va_in_ram(ram, hdr.cr3, target_va).is_some()
                {
                    collect_va_range_gpas(ram, hdr.cr3, target_va & !0xFFF, 8192, out_pages);
                }
            }
        }
    }

    // Kernel stack window around RSP.
    let rsp_start = (hdr.rsp & !0xFFF).saturating_sub(16 * 1024);
    collect_va_range_gpas(ram, hdr.cr3, rsp_start, 32 * 1024, out_pages);

    // Fuzz input buffer and input length buffer (include surrounding module .bss/.data).
    if hdr.input_gva != 0 {
        let base = (hdr.input_gva & !0xFFF).saturating_sub(16 * 1024);
        let len = hdr.input_max_len.max(4096) + 48 * 1024;
        collect_va_range_gpas(ram, hdr.cr3, base, len, out_pages);
    }
    if hdr.input_len_gva != 0 {
        let base = (hdr.input_len_gva & !0xFFF).saturating_sub(16 * 1024);
        collect_va_range_gpas(ram, hdr.cr3, base, 48 * 1024, out_pages);
    }

    // Kernel descriptor tables and per-CPU / KPCR structures.
    for &(base, len) in &[
        (hdr.gdtr.base, 4096u64),
        (hdr.idtr.base, 4096u64),
        (hdr.gs.base, 16 * 1024),
        (hdr.fs.base, 4096u64),
        (hdr.tr.base, 4096u64),
    ] {
        if base != 0 {
            collect_va_range_gpas(ram, hdr.cr3, base, len, out_pages);
        }
    }

    for &(va, len) in extra_gvas {
        collect_va_range_gpas(ram, hdr.cr3, va, len.max(4096), out_pages);
    }
}

/// Walk guest 4-level page tables rooted at `cr3` inside `ram` to collect
/// all mapped 4 KiB guest physical page addresses (compact working-set capture).
fn collect_mapped_gpas_from_cr3(ram: &GuestRam, cr3: u64, out_pages: &mut BTreeSet<u64>) {
    let read_u64 = |pa: u64| ram.read_u64(pa);

    const ADDR_MASK_4K: u64 = 0x000F_FFFF_FFFF_F000;
    const ADDR_MASK_2M: u64 = 0x000F_FFFF_FFE0_0000;

    let pml4_pa = cr3 & ADDR_MASK_4K;
    if !ram.contains_page(pml4_pa) {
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
        if !ram.contains_page(pdpt_pa) {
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
            if !ram.contains_page(pd_pa) {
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
                        if ram.contains_page(gpa) {
                            out_pages.insert(gpa);
                        }
                    }
                    continue;
                }
                let pt_pa = pd_e & ADDR_MASK_4K;
                if !ram.contains_page(pt_pa) {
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
                    if ram.contains_page(leaf_pa) {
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
    ram_mib: Option<u64>,
    input_gva: u64,
    input_max_len: u64,
    input_len_gva: u64,
    input_len_size: u32,
    stop_rip: u64,
    seed_bytes: &[u8],
    working_set_only: bool,
    kernel_working_set: bool,
    extra_gvas: &[(u64, u64)],
    facts: &GuestFacts,
    cpu: u64,
    out_path: &Path,
) -> Result<(), String> {
    let mut stream = UnixStream::connect(monitor_sock)
        .map_err(|e| format!("failed to connect to QEMU monitor {}: {e}", monitor_sock.display()))?;
    stream
        .set_read_timeout(Some(Duration::from_millis(400)))
        .map_err(|e| format!("set_read_timeout: {e}"))?;

    // Drain the banner, then pause the guest.
    read_to_prompt(&mut stream, "connect")?;
    hmp_cmd(&mut stream, "stop")?;
    let cpu_count = hmp_cmd(&mut stream, "info cpus")?
        .lines()
        .filter(|l| l.contains("CPU #"))
        .count() as u64;
    if cpu >= cpu_count {
        return Err(format!("--cpu {cpu} does not exist; the guest has {cpu_count} vCPU(s)"));
    }
    if cpu_count > 1 {
        eprintln!(
            "Warning: the guest has {cpu_count} vCPUs and the snapshot runs only vCPU {cpu}. \
             A target that waits for another vCPU (a held lock or an IPI) will time out. Prefer `-smp 1`."
        );
    }
    hmp_cmd(&mut stream, &format!("cpu {cpu}"))?;
    let regs_txt = hmp_cmd(&mut stream, "info registers")?;

    // A missing register would silently corrupt every run, so treat it as an error.
    let missing = |name: &str| format!("`info registers` output lacks {name}");
    let reg = |name: &str| find_reg(&regs_txt, name).ok_or_else(|| missing(name));
    let seg = |name: &str| parse_qemu_seg(&regs_txt, name).ok_or_else(|| missing(name));
    let dtr = |name: &str| parse_qemu_dtr(&regs_txt, name).ok_or_else(|| missing(name));

    let mut hdr = StaticSnapshotHeader::new_empty();
    hdr.flags = SNAP_FLAG_LONG_MODE;
    hdr.input_gva = input_gva;
    hdr.input_max_len = input_max_len;
    hdr.input_len_gva = input_len_gva;
    hdr.input_len_size = input_len_size;
    hdr.stop_rip = stop_rip;
    hdr.max_cycles = facts.max_cycles.unwrap_or(DEFAULT_MAX_CYCLES);

    hdr.rax = reg("RAX")?;
    hdr.regs.rbx = reg("RBX")?;
    hdr.regs.rcx = reg("RCX")?;
    hdr.regs.rdx = reg("RDX")?;
    hdr.regs.rsi = reg("RSI")?;
    hdr.regs.rdi = reg("RDI")?;
    hdr.regs.rbp = reg("RBP")?;
    hdr.rsp = reg("RSP")?;
    hdr.regs.r8 = reg("R8")?;
    hdr.regs.r9 = reg("R9")?;
    hdr.regs.r10 = reg("R10")?;
    hdr.regs.r11 = reg("R11")?;
    hdr.regs.r12 = reg("R12")?;
    hdr.regs.r13 = reg("R13")?;
    hdr.regs.r14 = reg("R14")?;
    hdr.regs.r15 = reg("R15")?;
    hdr.rip = reg("RIP")?;
    hdr.rflags = reg("RFL")?;
    hdr.cr0 = reg("CR0")?;
    hdr.cr2 = reg("CR2")?;
    hdr.cr3 = reg("CR3")?;
    hdr.cr4 = reg("CR4")?;
    hdr.efer = reg("EFER")?;
    hdr.cpl = reg("CPL")? as u8;

    hdr.cs = seg("CS")?;
    hdr.ds = seg("DS")?;
    hdr.es = seg("ES")?;
    hdr.ss = seg("SS")?;
    hdr.fs = seg("FS")?;
    hdr.gs = seg("GS")?;
    hdr.ldtr = seg("LDT")?;
    hdr.tr = seg("TR")?;
    hdr.gdtr = dtr("GDT")?;
    hdr.idtr = dtr("IDT")?;

    println!(
        "Dumping guest RAM from QEMU (RIP={:#x}, CR3={:#x}, CPL={})...",
        hdr.rip, hdr.cr3, hdr.cpl
    );
    let scratch = ScratchDir::new(out_path)?;
    let ram = dump_guest_ram(&mut stream, ram_mib, &scratch.0)?;

    let mut fatal = facts.fatal.clone();
    if facts.windows {
        fatal.extend(windows_fatal_addresses(&ram, hdr.cr3, hdr.idtr.base)?);
    }
    verify_fatal_addresses(&ram, hdr.cr3, &fatal)?;
    for FatalAddress { rip, kind } in &fatal {
        println!("Fatal address: {} at {rip:#x}", kind.name());
    }

    // Select guest physical pages to include in sparse regions.
    let mut selected_pages: BTreeSet<u64> = BTreeSet::new();
    if kernel_working_set || (working_set_only && hdr.cpl == 0) {
        collect_kernel_working_set(&ram, &hdr, extra_gvas, &mut selected_pages);
        println!(
            "Ring-0 kernel working-set walk of CR3={:#x} (RIP={:#x}, CPL={}) selected {} mapped 4 KiB pages ({} KiB).",
            hdr.cr3,
            hdr.rip,
            hdr.cpl,
            selected_pages.len(),
            selected_pages.len() * 4
        );
    } else if working_set_only {
        collect_mapped_gpas_from_cr3(&ram, hdr.cr3, &mut selected_pages);
        for &(va, len) in extra_gvas {
            collect_va_range_gpas(&ram, hdr.cr3, va, len.max(4096), &mut selected_pages);
        }
        println!(
            "Working-set walk of CR3={:#x} selected {} mapped 4 KiB pages ({} KiB).",
            hdr.cr3,
            selected_pages.len(),
            selected_pages.len() * 4
        );
    } else {
        hdr.flags |= SNAP_FLAG_FULL_RAM;
        for seg in &ram.segments {
            selected_pages.extend((seg.gpa..seg.gpa + seg.data.len() as u64).step_by(4096));
        }
        println!("Selected all {} pages of guest RAM.", selected_pages.len());
    }
    if hdr.flags & SNAP_FLAG_FULL_RAM == 0 {
        for address in &fatal {
            collect_va_range_gpas(&ram, hdr.cr3, address.rip, 1, &mut selected_pages);
        }
        if hdr.cpl == 3 && fatal.iter().any(|address| address.kind == FatalKind::FastFail) {
            collect_interrupt_path(&ram, &hdr, &mut selected_pages);
        }
    }

    verify_critical_pages(&ram, &hdr, &selected_pages)?;

    // QEMU allows this once per pause, so every check that can fail comes first.
    let cpu_state = read_cpu_state(&mut stream, cpu, &scratch.0)?;
    apply_cpu_state(&mut hdr, &cpu_state)?;
    drop(scratch);
    println!(
        "Captured full CPU state (LSTAR={:#x}, KERNEL_GS_BASE={:#x}, CR8={}, XCR0={:#x}).",
        hdr.lstar, hdr.kernel_gs_base, hdr.cr8, hdr.xcr0
    );

    let regions = build_regions(&ram, selected_pages)?;
    hdr.ram_size = ram.end_gpa();
    let written = write_snapshot_file(out_path, &hdr, seed_bytes, &extra_section(&fatal, &facts.records), &ram, &regions)?;
    let zero_bytes: u64 = regions.iter().filter(|r| r.zero_filled).map(|r| r.size).sum();
    println!(
        "Captured QEMU static snapshot to {} ({} KiB on disk, {} KiB zero-filled, {} region(s)).",
        out_path.display(),
        written / 1024,
        zero_bytes / 1024,
        regions.len()
    );
    Ok(())
}

fn inspect_snapshot(path: &Path) -> Result<(), String> {
    let bytes = Mapped::open(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let view = StaticSnapshotView::parse(&bytes)
        .map_err(|e| format!("invalid .bhs snapshot {}: {e:?}", path.display()))?;
    let h = view.header();
    println!("Snapshot: {}", path.display());
    println!(
        "  Version={} Flags={:#x} Regions={} StoredRAM={} KiB ZeroRAM={} KiB RamSize={:#x}",
        h.version,
        h.flags,
        view.region_count(),
        view.total_stored_ram_bytes() / 1024,
        view.total_zero_ram_bytes() / 1024,
        h.ram_size
    );
    println!(
        "  Full CPU state: {}  Full RAM: {}",
        h.flags & SNAP_FLAG_FULL_CPU != 0,
        h.flags & SNAP_FLAG_FULL_RAM != 0
    );
    let fatal = view.extra().get(RecordKind::FatalAddresses).unwrap_or_default();
    for FatalAddress { rip, kind } in FatalAddress::decode(fatal) {
        println!("  Fatal address: {} at {rip:#x}", kind.name());
    }
    for module in view.extra().all(RecordKind::Module) {
        if let Some((base, file)) = module.split_first_chunk::<8>() {
            let base = u64::from_le_bytes(*base);
            println!("  Program with symbols: {} KiB, loaded at {base:#x}", file.len() / 1024);
        }
    }
    if view.extra().get(RecordKind::CoverageMap).is_some() {
        println!("  The target records its coverage");
    }
    if view.extra().get(RecordKind::PassExceptions).is_some() {
        println!("  The guest OS handles its own exceptions");
    }
    if h.flags & SNAP_FLAG_FULL_CPU != 0 {
        println!(
            "  STAR={:#x} LSTAR={:#x} SFMASK={:#x} KERNEL_GS_BASE={:#x} PAT={:#x} CR8={} XCR0={:#x} TSC_AUX={:#x}",
            h.star, h.lstar, h.sfmask, h.kernel_gs_base, h.g_pat, h.cr8, h.xcr0, h.tsc_aux
        );
    }
    println!(
        "  RIP={:#x} RSP={:#x} CR0={:#x} CR3={:#x} CR4={:#x} EFER={:#x} CPL={}",
        h.rip, h.rsp, h.cr0, h.cr3, h.cr4, h.efer, h.cpl
    );
    println!(
        "  InputGVA={:#x} MaxLen={} LenGVA={:#x} LenSize={} StopRIP={:#x} SeedLen={}",
        h.input_gva,
        h.input_max_len,
        h.input_len_gva,
        h.input_len_bytes(),
        h.stop_rip,
        h.seed_len
    );
    for i in 0..view.region_count().min(10) {
        let r = view.region(i).unwrap();
        println!(
            "  Region[{}]: GPA={:#x}..{:#x} ({} KiB) {}",
            i,
            r.gpa,
            r.gpa + r.size,
            r.size / 1024,
            if r.is_zero_filled() {
                "zero-filled".to_string()
            } else {
                format!("@ file+{:#x}", r.data_offset)
            }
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
        println!("  capture-snapshot --selftest-target [--bulk-mib <n>] --out <file.bhs>");
        println!("  capture-snapshot --from-qemu --monitor <unix-sock> [--ram-mib <n>] --input-gva <hex> --input-max-len <n> [--input-len-gva <hex>] [--input-len-size 4|8] [--stop-rip <hex>] [--seed <file>] [--cpu <n>] [--working-set-only | --kernel-working-set] [--extra-gva <hex>[:<len>]] [--fatal <kind>=<hex>]... [--windows] [--module <hex>=<file>]... [--report <hex>:<size>] [--coverage <hex>:<size>] [--pass-exceptions] [--max-cycles <n>] --out <file.bhs>");
        println!("    --fatal    Address that the guest reaches only when it fails for good. Kinds: {}.", FatalKind::ALL.map(FatalKind::name).join(", "));
        println!("    --windows  Find the Windows kernel's own fatal addresses in guest RAM.");
        println!("    --module   Program or driver with symbols, and its address in the guest. For a Linux");
        println!("               kernel module, pass the address of its .text section.");
        println!("    --report   Buffer where the guest writes a zero-terminated report before it fails.");
        println!("    --max-cycles  CPU cycles that one run may take (default {DEFAULT_MAX_CYCLES}).");
        println!("    --coverage Coverage map that the target fills. See tools/bloghv_coverage.h.");
        println!("    --pass-exceptions  Let the guest OS handle CPU exceptions whenever this snapshot runs.");
        println!("  capture-snapshot --inspect <file.bhs>");
        return ExitCode::SUCCESS;
    }

    let mut demo = false;
    let mut selftest = false;
    let mut from_qemu = false;
    let mut inspect_path: Option<PathBuf> = None;
    let mut monitor_sock: Option<PathBuf> = None;
    let mut out_path = PathBuf::from("snapshots/target.bhs");
    let mut ram_mib: Option<u64> = None;
    let mut input_gva: u64 = 0;
    let mut input_max_len: u64 = 0;
    let mut input_len_gva: u64 = 0;
    let mut input_len_size: u32 = 8;
    let mut stop_rip: u64 = 0;
    let mut cpu: u64 = 0;
    let mut bulk_mib: u64 = 0;
    let mut seed_path: Option<PathBuf> = None;
    let mut working_set_only = false;
    let mut kernel_working_set = false;
    let mut extra_gvas: Vec<(u64, u64)> = Vec::new();
    let mut facts = GuestFacts::default();

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--demo-target" => {
                demo = true;
                i += 1;
            }
            "--selftest-target" => {
                selftest = true;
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
            "--kernel-working-set" => {
                kernel_working_set = true;
                i += 1;
            }
            "--windows" => {
                facts.windows = true;
                i += 1;
            }
            "--max-cycles" if i + 1 < args.len() => {
                facts.max_cycles = Some(parse_u64_hex_or_dec(&args[i + 1]));
                i += 2;
            }
            "--pass-exceptions" => {
                facts.records.push((RecordKind::PassExceptions, Vec::new()));
                i += 1;
            }
            "--report" | "--coverage" | "--module" if i + 1 < args.len() => {
                let (kind, record) = match args[i].as_str() {
                    "--report" => (RecordKind::ReportBuffer, guest_range(&args[i + 1]).map(range_record)),
                    "--coverage" => {
                        let range = guest_range(&args[i + 1]);
                        // Coverage feedback works with a working set too.
                        extra_gvas.extend(range.clone().ok());
                        (RecordKind::CoverageMap, range.map(range_record))
                    }
                    _ => (RecordKind::Module, module_record(&args[i + 1])),
                };
                match record {
                    Ok(record) => facts.records.push((kind, record)),
                    Err(e) => {
                        eprintln!("{}: {e}", args[i]);
                        return ExitCode::from(2);
                    }
                }
                i += 2;
            }
            "--fatal" if i + 1 < args.len() => {
                let parts = args[i + 1].split_once('=');
                let Some((kind, rip)) = parts.and_then(|(kind, rip)| Some((FatalKind::parse(kind)?, rip)))
                else {
                    eprintln!("--fatal takes <kind>=<address>, not {}", args[i + 1]);
                    return ExitCode::from(2);
                };
                facts.fatal.push(FatalAddress { rip: parse_u64_hex_or_dec(rip), kind });
                i += 2;
            }
            "--extra-gva" if i + 1 < args.len() => {
                let spec = &args[i + 1];
                if let Some((va_s, len_s)) = spec.split_once(':') {
                    extra_gvas.push((parse_u64_hex_or_dec(va_s), parse_u64_hex_or_dec(len_s)));
                } else {
                    extra_gvas.push((parse_u64_hex_or_dec(spec), 4096));
                }
                i += 2;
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
                ram_mib = Some(parse_u64_hex_or_dec(&args[i + 1]));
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
            "--input-len-size" if i + 1 < args.len() => {
                input_len_size = match args[i + 1].as_str() {
                    "4" => 4,
                    "8" => 8,
                    other => {
                        eprintln!("--input-len-size accepts 4 or 8, not {other}");
                        return ExitCode::from(2);
                    }
                };
                i += 2;
            }
            "--stop-rip" if i + 1 < args.len() => {
                stop_rip = parse_u64_hex_or_dec(&args[i + 1]);
                i += 2;
            }
            "--bulk-mib" if i + 1 < args.len() => {
                bulk_mib = parse_u64_hex_or_dec(&args[i + 1]);
                i += 2;
            }
            "--cpu" if i + 1 < args.len() => {
                cpu = parse_u64_hex_or_dec(&args[i + 1]);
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
    } else if selftest {
        build_selftest_snapshot(&out_path, bulk_mib)
    } else if from_qemu {
        let Some(sock) = monitor_sock else {
            eprintln!("--from-qemu requires --monitor <unix-sock>");
            return ExitCode::from(2);
        };
        // Without both, the fuzzer would run the same input forever.
        if input_gva == 0 || input_max_len == 0 {
            eprintln!("--from-qemu requires --input-gva and --input-max-len, and neither may be 0");
            return ExitCode::from(2);
        }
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
        if input_max_len > MAX_MUTATION_LEN as u64 {
            eprintln!("Warning: --input-max-len is {input_max_len}, but the fuzzer never writes more than {MAX_MUTATION_LEN} bytes.");
        }
        if seed_bytes.len() > MAX_MUTATION_LEN {
            eprintln!(
                "Warning: the seed holds {} bytes, but the fuzzer uses only the first {MAX_MUTATION_LEN}.",
                seed_bytes.len()
            );
        }
        capture_from_qemu(
            &sock,
            ram_mib,
            input_gva,
            input_max_len,
            input_len_gva,
            input_len_size,
            stop_rip,
            &seed_bytes,
            working_set_only,
            kernel_working_set,
            &extra_gvas,
            &facts,
            cpu,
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

#[cfg(test)]
mod tests {
    use super::*;

    /// Trimmed `info mtree -f` output from `-machine q35 -m 3G`.
    const MTREE_3G: &str = r#"
FlatView #0
 AS "I/O", root: io
 Root memory region: io
  0000000000000000-0000000000000007 (prio 0, i/o): dma-chan

FlatView #1
 AS "memory", root: system
 AS "cpu-memory-0", root: system
 Root memory region: system
  0000000000000000-000000000009ffff (prio 0, ram): pc.ram KVM
  00000000000a0000-00000000000bffff (prio 1, i/o): vga-lowmem
  00000000000c0000-00000000000dffff (prio 0, rom): pc.ram @00000000000c0000 KVM
  00000000000e0000-000000007fffffff (prio 0, ram): pc.ram @00000000000e0000 KVM
  0000000080000000-0000000080ffffff (prio 1, ram): vga.vram KVM
  00000000ffc84000-00000000ffffffff (prio 0, romd): system.flash0 KVM
  0000000100000000-000000013fffffff (prio 0, ram): pc.ram @0000000080000000 KVM

FlatView #2
 AS "cpu-smm-0", root: memory
 Root memory region: memory
  0000000000000000-000000007fffffff (prio 0, ram): pc.ram KVM
"#;

    #[test]
    fn layout_includes_ram_above_4g_and_skips_devices() {
        assert_eq!(
            parse_ram_layout(MTREE_3G),
            vec![
                (0, 0xA_0000),
                (0xC_0000, 0x8000_0000 - 0xC_0000),
                (0x1_0000_0000, 0x4000_0000),
            ]
        );
    }

    #[test]
    fn layout_is_empty_without_ram_at_zero() {
        assert!(parse_ram_layout("").is_empty());
    }

    #[test]
    fn registers_parse_with_and_without_padding() {
        let text = "RSI=0000000000000001 RSP=00000000000000f0\r\nR8 =00000000deadbeef R9 =0000000000000009 R10=0000000000000010\r\nRIP=0000000000001000 RFL=00000046 [---Z-P-] CPL=3 II=0\r\n";
        assert_eq!(find_reg(text, "R8"), Some(0xDEAD_BEEF));
        assert_eq!(find_reg(text, "R9"), Some(9));
        assert_eq!(find_reg(text, "R10"), Some(0x10));
        assert_eq!(find_reg(text, "RFL"), Some(0x46));
        assert_eq!(find_reg(text, "CPL"), Some(3));
        assert_eq!(find_reg(text, "R11"), None);
    }

    #[test]
    fn base_memory_parses() {
        let text = "base memory: 3221225472\r\nplugged memory: 0\r\n";
        assert_eq!(parse_base_memory(text), Some(3 << 30));
    }

    const HIGH: u64 = 0x1_0000_0000;
    const VA: u64 = 0xFFFF_F884_7A8D_6000;

    /// The PML4 sits in low RAM; every other table and the leaf sit above 4 GiB.
    fn ram_with_high_tables() -> GuestRam {
        let mut low = vec![0u8; 0x2000];
        let mut high = vec![0u8; 0x4000];
        let flags = PTE_PRESENT | PTE_WRITABLE;
        let put = |buf: &mut Vec<u8>, table: usize, shift: u32, target: u64| {
            let off = table + ((VA >> shift) & 0x1FF) as usize * 8;
            buf[off..off + 8].copy_from_slice(&(target | flags).to_le_bytes());
        };
        put(&mut low, 0x1000, 39, HIGH);
        put(&mut high, 0, 30, HIGH + 0x1000);
        put(&mut high, 0x1000, 21, HIGH + 0x2000);
        put(&mut high, 0x2000, 12, HIGH + 0x3000);
        GuestRam {
            segments: vec![
                RamSegment { gpa: 0, data: RamBytes::Owned(low) },
                RamSegment { gpa: HIGH, data: RamBytes::Owned(high) },
            ],
        }
    }

    #[test]
    fn walks_page_tables_above_4g() {
        let ram = ram_with_high_tables();
        assert_eq!(
            translate_va_in_ram(&ram, 0x1000, VA + 0x5E0),
            Some(HIGH + 0x3000)
        );
        let mut pages = BTreeSet::new();
        collect_va_range_gpas(&ram, 0x1000, VA, 4096, &mut pages);
        let want = [0x1000, HIGH, HIGH + 0x1000, HIGH + 0x2000, HIGH + 0x3000];
        assert_eq!(pages, BTreeSet::from(want));
    }

    #[test]
    fn slice_rejects_holes_and_overruns() {
        let ram = ram_with_high_tables();
        assert!(ram.contains_page(0x1000));
        assert!(!ram.contains_page(0x2000));
        assert!(ram.slice(0x1FF8, 16).is_none());
        assert!(ram.contains_page(HIGH + 0x3000));
        assert!(!ram.contains_page(HIGH + 0x4000));
        assert_eq!(ram.end_gpa(), HIGH + 0x4000);
    }

    #[test]
    fn critical_page_check_reports_missing_stack() {
        let mut ram = ram_with_high_tables();
        let mut hdr = StaticSnapshotHeader::new_empty();
        hdr.cr3 = 0x1000;
        hdr.rip = VA;
        hdr.rsp = VA + 0x800;
        let mut pages = BTreeSet::new();
        collect_va_range_gpas(&ram, hdr.cr3, VA, 4096, &mut pages);
        assert!(verify_critical_pages(&ram, &hdr, &pages).is_ok());

        // Reproduce the original defect: the dump stops below 4 GiB.
        ram.segments.pop();
        assert!(verify_critical_pages(&ram, &hdr, &pages).is_err());
    }

    #[test]
    fn regions_split_on_zero_content_and_gaps() {
        let mut low = vec![0u8; 0x4000];
        low[0x1000] = 1;
        low[0x2FFF] = 1;
        let ram = GuestRam {
            segments: vec![
                RamSegment { gpa: 0, data: RamBytes::Owned(low) },
                RamSegment { gpa: HIGH, data: RamBytes::Owned(vec![0u8; 0x1000]) },
            ],
        };
        let got: Vec<_> = build_regions(&ram, [0, 0x1000, 0x2000, 0x3000, HIGH])
            .unwrap()
            .iter()
            .map(|r| (r.gpa, r.size, r.zero_filled))
            .collect();
        assert_eq!(
            got,
            [
                (0, 0x1000, true),
                (0x1000, 0x2000, false),
                (0x3000, 0x1000, true),
                (HIGH, 0x1000, true),
            ]
        );
        assert!(build_regions(&ram, [0x8000]).is_err());
    }
}
