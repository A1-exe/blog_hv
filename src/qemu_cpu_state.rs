//! Read the complete CPU state of a paused QEMU guest.
//!
//! `info registers` omits the system-call MSRs, `KERNEL_GS_BASE`, `PAT`, `CR8`,
//! `XCR0`, `TSC_AUX`, and the upper halves of the vector registers. QEMU's
//! migration stream carries all of them and ends with a JSON description of
//! every device section, so this parser needs no hard-coded QEMU layout.

use serde_json::Value;
use std::collections::HashMap;

const SECTION_FULL: u8 = 0x04;
const SUBSECTION: u8 = 0x05;
const VMDESCRIPTION: u8 = 0x06;
const SECTION_FOOTER: u8 = 0x7E;
/// `env.hflags` bit set while the vCPU runs a nested guest.
const HF_GUEST_MASK: u64 = 1 << 21;

/// Guest CPU state that `info registers` does not provide.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CpuState {
    pub rip: u64,
    pub cr3: u64,
    pub star: u64,
    pub lstar: u64,
    pub cstar: u64,
    pub sfmask: u64,
    pub kernel_gs_base: u64,
    pub sysenter_cs: u64,
    pub sysenter_esp: u64,
    pub sysenter_eip: u64,
    pub pat: u64,
    pub dr6: u64,
    pub dr7: u64,
    pub cr8: u8,
    pub xcr0: u64,
    pub tsc: u64,
    pub tsc_aux: u64,
    pub pkru: Option<u32>,
    /// The vCPU currently executes a nested (L2) guest.
    pub in_nested_guest: bool,
    pub fcw: u16,
    pub fsw: u16,
    /// Abridged tag word, in `FXSAVE` format.
    pub ftw: u8,
    pub mxcsr: u32,
    pub st: [[u8; 10]; 8],
    pub xmm: [u128; 16],
    pub ymm_high: [u128; 16],
    /// Subsections that hold vector state this parser does not decode.
    pub undecoded: Vec<String>,
}

/// Raw big-endian field bytes of one device section, keyed by field name.
struct Section<'a> {
    fields: HashMap<String, &'a [u8]>,
    subsections: Vec<String>,
}

impl Section<'_> {
    fn bytes(&self, name: &str) -> Result<&[u8], String> {
        self.fields
            .get(name)
            .copied()
            .ok_or_else(|| format!("QEMU's CPU state has no `{name}` field"))
    }

    fn uint(&self, name: &str) -> Result<u64, String> {
        be_uint(self.bytes(name)?).ok_or_else(|| format!("`{name}` is wider than 64 bits"))
    }

    /// Sixteen 128-bit registers, each stored as two big-endian quadwords with
    /// the low quadword first.
    fn vectors(&self, name: &str) -> Result<[u128; 16], String> {
        let raw = self.bytes(name)?;
        if raw.len() != 256 {
            return Err(format!("`{name}` holds {} bytes, expected 256", raw.len()));
        }
        Ok(std::array::from_fn(|i| {
            let lo = be_uint(&raw[i * 16..i * 16 + 8]).unwrap() as u128;
            let hi = be_uint(&raw[i * 16 + 8..i * 16 + 16]).unwrap() as u128;
            lo | (hi << 64)
        }))
    }
}

fn be_uint(raw: &[u8]) -> Option<u64> {
    (raw.len() <= 8).then(|| raw.iter().fold(0, |v, &b| (v << 8) | b as u64))
}

/// Split the bytes at `pos` according to a JSON field list.
fn take_fields<'a>(
    data: &'a [u8],
    mut pos: usize,
    desc: &Value,
    out: &mut HashMap<String, &'a [u8]>,
) -> Option<usize> {
    for field in desc["fields"].as_array()? {
        let count = field["array_len"].as_u64().unwrap_or(1) as usize;
        let len = (field["size"].as_u64()? as usize).checked_mul(count)?;
        let end = pos.checked_add(len)?;
        out.insert(field["name"].as_str()?.to_string(), data.get(pos..end)?);
        pos = end;
    }
    Some(pos)
}

/// Parse a section body, its subsections, and its footer.
fn parse_body<'a>(data: &'a [u8], start: usize, id: &[u8], desc: &Value) -> Option<Section<'a>> {
    let mut fields = HashMap::new();
    let mut subsections = Vec::new();
    let mut pos = take_fields(data, start, desc, &mut fields)?;
    for sub in desc["subsections"].as_array().into_iter().flatten() {
        let name = sub["vmsd_name"].as_str()?;
        let mut header = vec![SUBSECTION, name.len() as u8];
        header.extend_from_slice(name.as_bytes());
        let body = pos + header.len() + 4; // a 4-byte version follows the name
        if data.get(pos..pos + header.len())? != header {
            return None;
        }
        pos = take_fields(data, body, sub, &mut fields)?;
        subsections.push(name.to_string());
    }
    (*data.get(pos)? == SECTION_FOOTER && data.get(pos + 1..pos + 5)? == id).then_some(Section {
        fields,
        subsections,
    })
}

/// Find device section `name` with `instance`, searching backward because guest
/// RAM precedes device state. The footer check rejects look-alikes in RAM.
fn find_section<'a>(
    data: &'a [u8],
    desc: &Value,
    name: &str,
    instance: u64,
) -> Result<Section<'a>, String> {
    let missing = || format!("QEMU's migration stream has no `{name}` section with ID {instance}");
    let dev = desc["devices"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|d| d["name"] == name && d["instance_id"].as_u64() == Some(instance))
        .ok_or_else(missing)?;
    let mut tag = vec![name.len() as u8];
    tag.extend_from_slice(name.as_bytes());
    tag.extend_from_slice(&(instance as u32).to_be_bytes());
    tag.extend_from_slice(&(dev["version"].as_u64().ok_or_else(missing)? as u32).to_be_bytes());

    (5..data.len().saturating_sub(tag.len()))
        .rev()
        .filter(|&i| data[i - 5] == SECTION_FULL && data[i..].starts_with(&tag))
        .find_map(|i| parse_body(data, i + tag.len(), &data[i - 4..i], dev))
        .ok_or_else(missing)
}

/// Instance ID of the `apic` section that belongs to vCPU `cpu`.
///
/// QEMU numbers `cpu` sections by index but `apic` sections by APIC ID. APIC IDs rise
/// with the index and may skip values, for example with three cores per socket.
fn apic_instance(desc: &Value, cpu: u64) -> Option<u64> {
    let mut ids: Vec<u64> = desc["devices"]
        .as_array()?
        .iter()
        .filter(|d| d["name"] == "apic")
        .filter_map(|d| d["instance_id"].as_u64())
        .collect();
    ids.sort_unstable();
    ids.get(cpu as usize).copied()
}

/// Decode vCPU `cpu` from the tail of a QEMU migration stream.
pub fn parse_migration_tail(data: &[u8], cpu: u64) -> Result<CpuState, String> {
    let json_at = (0..data.len().saturating_sub(6))
        .rev()
        .find(|&i| {
            data[i] == VMDESCRIPTION
                && data[i + 5] == b'{'
                && be_uint(&data[i + 1..i + 5]) == Some((data.len() - i - 5) as u64)
        })
        .ok_or("QEMU's migration stream ends without a device description")?;
    let desc: Value = serde_json::from_slice(&data[json_at + 5..])
        .map_err(|e| format!("cannot parse QEMU's device description: {e}"))?;
    let data = &data[..json_at];

    let s = find_section(data, &desc, "cpu", cpu)?;
    let apic_id = apic_instance(&desc, cpu)
        .ok_or_else(|| format!("QEMU's migration stream has no `apic` section for vCPU {cpu}"))?;
    let apic = find_section(data, &desc, "apic", apic_id)?;
    let dr = s.bytes("env.dr")?;
    let fpregs = s.bytes("env.fpregs")?;
    if dr.len() != 64 || fpregs.len() != 80 {
        return Err("unexpected debug or x87 register layout in QEMU's CPU state".into());
    }
    Ok(CpuState {
        rip: s.uint("env.eip")?,
        cr3: s.uint("env.cr[3]")?,
        star: s.uint("env.star")?,
        lstar: s.uint("env.lstar")?,
        cstar: s.uint("env.cstar")?,
        sfmask: s.uint("env.fmask")?,
        kernel_gs_base: s.uint("env.kernelgsbase")?,
        sysenter_cs: s.uint("env.sysenter_cs")?,
        sysenter_esp: s.uint("env.sysenter_esp")?,
        sysenter_eip: s.uint("env.sysenter_eip")?,
        pat: s.uint("env.pat")?,
        dr6: be_uint(&dr[48..56]).unwrap(),
        dr7: be_uint(&dr[56..64]).unwrap(),
        cr8: (apic.uint("tpr")? >> 4) as u8,
        xcr0: s.uint("env.xcr0")?,
        tsc: s.uint("env.tsc")?,
        tsc_aux: s.uint("env.tsc_aux")?,
        pkru: s.uint("env.pkru").ok().map(|v| v as u32),
        in_nested_guest: s.uint("env.hflags")? & HF_GUEST_MASK != 0,
        fcw: s.uint("env.fpuc")? as u16,
        fsw: s.uint("env.fpus_vmstate")? as u16,
        ftw: s.uint("env.fptag_vmstate")? as u8,
        mxcsr: s.uint("env.mxcsr")? as u32,
        // Each entry holds a 64-bit mantissa, then a 16-bit sign and exponent.
        // KVM keeps them in FXSAVE order (ST0 first).
        st: std::array::from_fn(|i| {
            let mut reg: [u8; 10] = fpregs[i * 10..i * 10 + 10].try_into().unwrap();
            reg[..8].reverse();
            reg[8..].reverse();
            reg
        }),
        xmm: s.vectors("env.xmm_regs[0]")?,
        ymm_high: s.vectors("env.xmm_regs[1]")?,
        undecoded: s
            .subsections
            .iter()
            .filter(|n| n.contains("avx512") || n.contains("xtile") || n.contains("cet"))
            .cloned()
            .collect(),
    })
}

impl CpuState {
    /// Build a standard-format `XSAVE64` image. `pkru_offset` comes from
    /// `CPUID(0xD, 9).EBX` on the machine that ran the guest.
    pub fn write_xsave(&self, area: &mut [u8; 4096], pkru_offset: Option<usize>) {
        area.fill(0);
        area[0..2].copy_from_slice(&self.fcw.to_le_bytes());
        area[2..4].copy_from_slice(&self.fsw.to_le_bytes());
        area[4] = self.ftw;
        area[24..28].copy_from_slice(&self.mxcsr.to_le_bytes());
        for (i, st) in self.st.iter().enumerate() {
            area[32 + i * 16..42 + i * 16].copy_from_slice(st);
        }
        for (i, xmm) in self.xmm.iter().enumerate() {
            area[160 + i * 16..176 + i * 16].copy_from_slice(&xmm.to_le_bytes());
        }
        let mut xstate_bv = 0b011u64;
        if self.xcr0 & (1 << 2) != 0 {
            xstate_bv |= 1 << 2;
            for (i, hi) in self.ymm_high.iter().enumerate() {
                area[576 + i * 16..592 + i * 16].copy_from_slice(&hi.to_le_bytes());
            }
        }
        if let (Some(pkru), Some(off)) = (self.pkru, pkru_offset) {
            if self.xcr0 & (1 << 9) != 0 && (576..=4092).contains(&off) {
                xstate_bv |= 1 << 9;
                area[off..off + 4].copy_from_slice(&pkru.to_le_bytes());
            }
        }
        area[512..520].copy_from_slice(&xstate_bv.to_le_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// Build a migration tail from `(name, bytes)` fields of a CPU and an APIC.
    fn stream(cpu: &[(&str, Vec<u8>)], pkru: Option<u32>) -> Vec<u8> {
        let section = |id: u32, name: &str, fields: &[(&str, Vec<u8>)], sub: &[u8]| {
            let mut s = vec![SECTION_FULL];
            s.extend(id.to_be_bytes());
            s.push(name.len() as u8);
            s.extend(name.as_bytes());
            s.extend(0u32.to_be_bytes());
            s.extend(3u32.to_be_bytes());
            fields.iter().for_each(|(_, b)| s.extend(b));
            s.extend(sub);
            s.push(SECTION_FOOTER);
            s.extend(id.to_be_bytes());
            s
        };
        let describe = |fields: &[(&str, Vec<u8>)]| -> Vec<Value> {
            fields
                .iter()
                .map(|(n, b)| json!({"name": n, "size": b.len()}))
                .collect()
        };
        let apic = [("tpr", vec![0xD0u8])];
        let mut sub = Vec::new();
        let mut subs = Vec::new();
        if let Some(v) = pkru {
            sub.extend([SUBSECTION, 8]);
            sub.extend(b"cpu/pkru");
            sub.extend(1u32.to_be_bytes());
            sub.extend(v.to_be_bytes());
            subs.push(json!({"vmsd_name": "cpu/pkru", "fields": [{"name": "env.pkru", "size": 4}]}));
        }
        // Guest RAM that imitates a section header must not confuse the parser.
        let mut out = section(9, "cpu", &[("x", vec![0xEE; 20])], &[]);
        out.extend(section(1, "apic", &apic, &[]));
        out.extend(section(2, "cpu", cpu, &sub));
        let desc = json!({"devices": [
            {"name": "apic", "instance_id": 0, "version": 3, "fields": describe(&apic)},
            {"name": "cpu", "instance_id": 0, "version": 3, "fields": describe(cpu), "subsections": subs},
        ]})
        .to_string();
        out.push(VMDESCRIPTION);
        out.extend((desc.len() as u32).to_be_bytes());
        out.extend(desc.as_bytes());
        out
    }

    fn cpu_fields() -> Vec<(&'static str, Vec<u8>)> {
        let q = |v: u64| v.to_be_bytes().to_vec();
        let vectors = |base: u64| -> Vec<u8> {
            (0..16u64)
                .flat_map(|i| [base + i, (base + i) << 32])
                .flat_map(u64::to_be_bytes)
                .collect()
        };
        let mut fpregs = vec![0u8; 80];
        fpregs[..10].copy_from_slice(&[0x80, 0, 0, 0, 0, 0, 0, 1, 0x3F, 0xFF]);
        vec![
            ("env.eip", q(0x1234)),
            ("env.hflags", vec![0, 0, 0, 1]),
            ("env.fpuc", vec![0x03, 0x7F]),
            ("env.fpus_vmstate", vec![0x38, 0x00]),
            ("env.fptag_vmstate", vec![0, 1]),
            ("env.fpregs", fpregs),
            ("env.sysenter_cs", vec![0, 0, 0, 0x10]),
            ("env.sysenter_esp", q(1)),
            ("env.sysenter_eip", q(2)),
            ("env.cr[3]", q(0x5000)),
            ("env.dr", (0..8u64).flat_map(|i| (0x100 + i).to_be_bytes()).collect()),
            ("env.mxcsr", vec![0, 0, 0x1F, 0x80]),
            ("env.xmm_regs[0]", vectors(0x10)),
            ("env.star", q(3)),
            ("env.lstar", q(0xFFFF_F800_0000_1000)),
            ("env.cstar", q(4)),
            ("env.fmask", q(5)),
            ("env.kernelgsbase", q(6)),
            ("env.pat", q(7)),
            ("env.tsc", q(8)),
            ("env.tsc_aux", q(9)),
            ("env.xcr0", q(0x207)),
            ("env.xmm_regs[1]", vectors(0x50)),
        ]
    }

    #[test]
    fn decodes_registers_and_subsections() {
        let s = parse_migration_tail(&stream(&cpu_fields(), Some(0x5555_5554)), 0).unwrap();
        assert_eq!(s.rip, 0x1234);
        assert_eq!(s.lstar, 0xFFFF_F800_0000_1000);
        assert_eq!((s.dr6, s.dr7), (0x106, 0x107));
        assert_eq!(s.cr8, 0xD);
        assert_eq!(s.pkru, Some(0x5555_5554));
        assert_eq!(s.xmm[1], 0x11 | (0x11u128 << 96));
        assert!(!s.in_nested_guest);

        let mut area = [0u8; 4096];
        s.write_xsave(&mut area, Some(832));
        assert_eq!(area[512], 0b111);
        assert_eq!(area[513], 0b10); // PKRU is component 9
        assert_eq!(area[32..42], [1, 0, 0, 0, 0, 0, 0, 0x80, 0xFF, 0x3F]);
        assert_eq!(area[160], 0x10);
        assert_eq!(area[576], 0x50);
        assert_eq!(area[832..836], 0x5555_5554u32.to_le_bytes());
    }

    #[test]
    fn finds_apic_by_position_not_by_index() {
        // Two sockets with three cores each.
        let apics = [4u64, 0, 6, 1, 5, 2].map(|id| json!({"name": "apic", "instance_id": id}));
        let mut devices = apics.to_vec();
        devices.push(json!({"name": "cpu", "instance_id": 3}));
        let desc = json!({ "devices": devices });
        let ids: Vec<_> = (0..7).map(|cpu| apic_instance(&desc, cpu)).collect();
        assert_eq!(ids, [Some(0), Some(1), Some(2), Some(4), Some(5), Some(6), None]);
    }

    #[test]
    fn reports_missing_vcpu_and_truncated_stream() {
        let data = stream(&cpu_fields(), None);
        assert!(parse_migration_tail(&data, 1).is_err());
        assert!(parse_migration_tail(&data[..data.len() - 1], 0).is_err());
    }
}
