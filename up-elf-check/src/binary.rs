// SPDX-License-Identifier: Apache-2.0

//! Pure safe-Rust static ELF binary auditor (`object` + `rustc-demangle`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::sync::LazyLock;

use object::elf;
use object::read::elf::{ElfFile, FileHeader, ProgramHeader, SectionHeader, Sym};
use object::{Endianness, Object, ObjectSection};
use regex::Regex;
use regex::bytes::{Regex as BytesRegex, RegexBuilder as BytesRegexBuilder};

use crate::targets::{DEFAULT_RAM_LEN, DEFAULT_ROM_LEN, TargetSpec, infer_target_for_elf};
use crate::{CliError, Failure};

const EXIDX_CANTUNWIND: u32 = 1;
const AUDIT_ALLOC: &str = ".text .rodata .srodata .bss .sbss .data .sdata";
const SMOKE_ALLOC: &str = ".text .rodata .srodata .bss .sbss .data .sdata .vector_table";
const BANNED_SECTIONS: &str = ".ARM.ex .eh_frame .gcc_except_table .ctors .dtors .init .fini .tdata .tbss .got .plt .dynamic .interp";

fn bytes_re(pattern: &str, case_insensitive: bool) -> BytesRegex {
    BytesRegexBuilder::new(pattern)
        .unicode(false)
        .case_insensitive(case_insensitive)
        .build()
        .expect("valid built-in byte regex")
}

static ALWAYS_BANNED_RE: LazyLock<BytesRegex> = LazyLock::new(|| {
    bytes_re(
        r"(?:^|[^A-Za-z0-9_:])(?:std|alloc|panic_unwind|panic_abort)::|_Unwind_|eh_personality|__aeabi_unwind\w*|__gnu_unwind\w*|__gcc_personality_v0|__rust_start_panic|__rust_drop_panic|__rust_foreign_exception|__rust_alloc|__rust_dealloc|__rust_realloc|__rust_oom|__rust_no_alloc_shim_is_unstable|__rg_(?:alloc|dealloc|realloc|oom)|__rdl_(?:alloc|dealloc|realloc|oom)|(?:^|[^A-Za-z0-9_:])(?:malloc|calloc|realloc|free|posix_memalign|aligned_alloc|sbrk|_sbrk)\b",
        false,
    )
});
static AUDIT_PANIC_RE: LazyLock<BytesRegex> = LazyLock::new(|| {
    bytes_re(
        r"(?:^|[^A-Za-z0-9_:])core::(?:panicking::|panic::|option::(?:unwrap|expect)_failed|result::unwrap_failed|slice::index::\w*fail|str::slice_error_fail|cell::panic_|(?:[^\s,]*::)?(?:panic\w*|\w+_panic|overflow_panic::\w+|len_mismatch_fail|slice_error_fail\w*|\w+_failed|\w*index_\w*fail)\b)|rust_begin_unwind|rust_panic|panic_bounds_check|panic_const_",
        false,
    )
});
static CORE_FMT_RE: LazyLock<BytesRegex> =
    LazyLock::new(|| bytes_re(r"(?:^|[^A-Za-z0-9_:])core::fmt::", false));
static SOFT_DIV_RE: LazyLock<BytesRegex> = LazyLock::new(|| {
    bytes_re(
        r"^(?:__aeabi_u?(?:l?divmod|idiv|idivmod)|__aeabi_[il]div0|__u?(?:div|mod)[sdt]i3|__u?divmod[sdt]i4|(?:<[^>]*as\s+)?compiler_builtins::int::(?:[su]div|specialized_div_rem|large_div_rem)::.*)$",
        false,
    )
});
static SOFT_FLOAT_RE: LazyLock<BytesRegex> = LazyLock::new(|| {
    bytes_re(
        r"^(?:__aeabi_(?:c?[fd]r?cmp(?:eq|lt|le|ge|gt|un)|[fd](?:add|sub|rsub|mul|div|neg|2u?[il]z|2[fdh](?:_alt)?)|h2[fd](?:_alt)?|[fd]2h(?:_alt)?|u?[il]2[fd])|__gnu_(?:h2f|f2h)_(?:ieee|alternative)|__(?:(?:add|sub|mul|div|neg|eq|ne|lt|le|gt|ge|unord|cmp|powi|fix(?:uns)?|extend|trunc)[shdt]f|float(?:un)?[sdt]i[shdt]f|powi[sdtx]f2|(?:mul|div)[sdtx]c3)[a-z0-9]*|(?:<[^>]*as\s+)?compiler_builtins::float::.*)$",
        false,
    )
});
static RV32_HW_FLOAT_RE: LazyLock<BytesRegex> = LazyLock::new(|| {
    bytes_re(
        r"^rv32[ie][^_]*[fdq]|_(?:f|d|q|zfinx|zdinx|zfh|zfhmin|zcf|zcd|zfa)[0-9p]*(?:_|$)",
        true,
    )
});
static SYM_OFF_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[+-](?:0[xX][0-9A-Fa-f]+|[0-9]+)$").expect("SYM_OFF_RE"));

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FunctionSym {
    pub addr: u64,
    pub size: u64,
    pub demangled: String,
    pub section: String,
}

#[derive(Debug, Clone)]
pub struct BinaryAudit {
    pub target: &'static TargetSpec,
    pub entry: u64,
    pub rom_bytes: u64,
    pub data_bytes: u64,
    pub bss_bytes: u64,
    pub functions: Vec<FunctionSym>,
    pub map_syms: BTreeMap<String, Vec<(u64, bool)>>,
    pub stack_sizes: BTreeMap<u64, u64>,
    pub stack_sizes_present: bool,
    pub errors: Vec<Failure>,
}

pub fn demangle_symbol(raw: &str) -> String {
    let s = raw.trim().split('@').next().unwrap_or(raw.trim());
    let clean = SYM_OFF_RE
        .find(s)
        .filter(|m| m.start() > 0)
        .map_or(s, |m| &s[..m.start()]);
    format!("{:#}", rustc_demangle::demangle(clean))
}

fn check_forbidden_symbol(raw: &str, dem: &str) -> Option<&'static str> {
    let (raw_b, dem_b) = (raw.as_bytes(), dem.as_bytes());
    for (cat, re) in [
        ("alloc_std_unwind", &*ALWAYS_BANNED_RE),
        ("panic", &*AUDIT_PANIC_RE),
        ("core_fmt", &*CORE_FMT_RE),
        ("soft_div", &*SOFT_DIV_RE),
        ("soft_float", &*SOFT_FLOAT_RE),
    ] {
        if re.is_match(raw_b) || re.is_match(dem_b) {
            return Some(cat);
        }
    }
    None
}

/// True when `demangled` names a symbol owned by `crate_ident` (`<crate>::...`,
/// `<<crate>::...`, or `<... as <crate>::...`), excluding spoofed inner modules such
/// as `up_elf_harness::probe::<crate>::...`.
pub fn is_subject_crate_symbol(demangled: &str, crate_ident: &str) -> bool {
    if crate_ident.is_empty() {
        return false;
    }
    if let Some(rest) = demangled.strip_prefix(crate_ident)
        && rest.starts_with("::")
    {
        return true;
    }
    if let Some(after_lt) = demangled.strip_prefix('<')
        && let Some(rest) = after_lt.strip_prefix(crate_ident)
        && rest.starts_with("::")
    {
        return true;
    }
    let trait_pat = format!(" as {crate_ident}::");
    demangled.contains(&trait_pat)
}

/// Fail closed if an audited ELF does not link at least one reachable `.text*` function
/// belonging to `package_name` (rejects empty `up_audit_entry() {}` and unlinked subjects).
pub fn check_subject_reachability(
    audit: &BinaryAudit,
    package_name: &str,
    loc: &str,
) -> Option<Failure> {
    let crate_ident = package_name.replace('-', "_");
    let reached = audit.functions.iter().any(|f| {
        (f.section == ".text" || f.section.starts_with(".text."))
            && is_subject_crate_symbol(&f.demangled, &crate_ident)
    });
    if reached {
        None
    } else {
        let msg = format!(
            "audit.elf links 0 reachable `{crate_ident}::*` functions in .text \
             (empty `up_audit_entry()` or unlinked subject crate `{package_name}`)"
        );
        Some(Failure::new("SUBJECT_UNREACHABLE", msg).at(loc))
    }
}

pub fn decode_uleb128(data: &[u8], pos: &mut usize) -> Result<u64, String> {
    let (mut val, mut shift) = (0u64, 0u32);
    loop {
        let &b = data.get(*pos).ok_or("truncated ULEB128")?;
        *pos += 1;
        if shift > 63 || (shift == 63 && b > 1) {
            return Err("ULEB128 overflow".into());
        }
        val |= u64::from(b & 0x7f) << shift;
        if (b & 0x80) == 0 {
            return Ok(val);
        }
        shift += 7;
    }
}

pub fn decode_stack_sizes_section(
    blob: &[u8],
    elf_class: u8,
    clear_thumb: bool,
) -> Result<BTreeMap<u64, u64>, String> {
    let ptr = match elf_class {
        32 => 4,
        64 => 8,
        c => return Err(format!("bad ELF class {c}")),
    };
    let (mut out, mut pos) = (BTreeMap::new(), 0usize);
    while pos < blob.len() {
        let s = blob
            .get(pos..pos + ptr)
            .ok_or("trailing bytes in .stack_sizes")?;
        let mut buf = [0u8; 8];
        buf[..ptr].copy_from_slice(s);
        let addr = u64::from_le_bytes(buf) & if clear_thumb { !1 } else { u64::MAX };
        pos += ptr;
        let frame = decode_uleb128(blob, &mut pos)?;
        let e = out.entry(addr).or_insert(0);
        *e = (*e).max(frame);
    }
    Ok(out)
}

pub fn audit_elf_file(
    path: &Path,
    spec: Option<&'static TargetSpec>,
    is_smoke: bool,
) -> Result<BinaryAudit, CliError> {
    let loc = path.display().to_string();
    audit_elf_bytes(&fs::read(path)?, spec, is_smoke, &loc)
}

pub fn audit_elf_bytes(
    bytes: &[u8],
    spec: Option<&'static TargetSpec>,
    is_smoke: bool,
    loc: &str,
) -> Result<BinaryAudit, CliError> {
    match object::File::parse(bytes) {
        Ok(object::File::Elf32(f)) => audit_inner(&f, 32, spec, is_smoke, loc),
        Ok(object::File::Elf64(f)) => audit_inner(&f, 64, spec, is_smoke, loc),
        Ok(_) => Err(CliError::config("ELF_NOT_ELF", format!("{loc}: not ELF32/ELF64")).at(loc)),
        Err(e) => Err(CliError::config("ELF_PARSE_ERROR", format!("{loc}: {e}")).at(loc)),
    }
}

fn extract_arm_attrs(data: &[u8]) -> (Option<char>, Option<u64>) {
    let Some(off) = data.windows(6).position(|w| w == b"aeabi\0") else {
        return (None, None);
    };
    if data.first() != Some(&b'A') {
        return (None, None);
    }
    let mut pos = off + 6;
    if pos + 5 > data.len() || data[pos] != 1 {
        return (None, None);
    }
    let Ok(len_bytes): Result<[u8; 4], _> = data[pos + 1..pos + 5].try_into() else {
        return (None, None);
    };
    let len = u32::from_le_bytes(len_bytes) as usize;
    let end = (pos + len).min(data.len());
    pos += 5;
    let mut profile = None;
    let mut cpu_arch = None;
    while pos < end {
        let Ok(tag) = decode_uleb128(data, &mut pos) else {
            break;
        };
        if matches!(tag, 4 | 5 | 32 | 67) || (tag >= 33 && tag % 2 == 1) {
            if tag == 32 && decode_uleb128(data, &mut pos).is_err() {
                break;
            }
            let z = data[pos..end].iter().position(|&b| b == 0);
            pos += z.map_or(end - pos, |z| z + 1);
        } else {
            let Ok(val) = decode_uleb128(data, &mut pos) else {
                break;
            };
            if tag == 6 {
                cpu_arch = Some(val);
            } else if tag == 7 {
                profile = u8::try_from(val).ok().map(char::from);
            }
        }
    }
    (profile, cpu_arch)
}

fn check_riscv_no_hw_float(data: &[u8]) -> Option<String> {
    let pos = data
        .windows(4)
        .position(|w| w.eq_ignore_ascii_case(b"rv32"))?;
    let tail = &data[pos..];
    let z = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
    let arch = std::str::from_utf8(&tail[..z]).ok()?;
    RV32_HW_FLOAT_RE
        .is_match(arch.as_bytes())
        .then(|| format!(".riscv.attributes HW float `{arch}`"))
}

fn sec_any(name: &str, list: &str) -> bool {
    list.split_whitespace()
        .any(|b| name == b || (name.starts_with(b) && name.as_bytes().get(b.len()) == Some(&b'.')))
}

fn audit_inner<E: FileHeader<Endian = Endianness>>(
    ef: &ElfFile<'_, E>,
    elf_class: u8,
    spec: Option<&'static TargetSpec>,
    is_smoke: bool,
    loc: &str,
) -> Result<BinaryAudit, CliError> {
    let (end, hdr, sh_tbl) = (ef.endian(), ef.elf_header(), ef.elf_section_table());
    let (e_machine, e_type) = (hdr.e_machine(end), hdr.e_type(end));
    let entry: u64 = hdr.e_entry(end).into();
    let mut errors: Vec<Failure> = Vec::new();
    let mut err = |c: &str, m: String| errors.push(Failure::new(c, m).at(loc));

    let target = if let Some(s) = spec {
        if elf_class != s.isa.elf_class() {
            let m = format!("class {elf_class} != {}", s.isa.elf_class());
            err("ELF_CLASS_MISMATCH", m);
        }
        if e_machine != s.isa.e_machine() {
            let m = format!("machine {e_machine} != {}", s.isa.e_machine());
            err("ELF_MACHINE_MISMATCH", m);
        }
        s
    } else {
        let arm_a = Some(b".ARM.attributes".as_slice());
        let (prof, cpu_arch) = sh_tbl
            .enumerate()
            .find(|(_, sh)| sh_tbl.section_name(end, *sh).ok() == arm_a)
            .and_then(|(_, sh)| sh.data(end, ef.data()).ok())
            .map(extract_arm_attrs)
            .unwrap_or((None, None));
        let Some(inf) = infer_target_for_elf(elf_class, e_machine, prof, cpu_arch) else {
            let m = format!("{loc}: class={elf_class} machine={e_machine}");
            return Err(CliError::config("ELF_UNSUPPORTED_ARCH", m).at(loc));
        };
        inf
    };
    let isa = target.isa;
    if end != Endianness::Little {
        err("ELF_ENDIAN_UNSUPPORTED", "ELF must be little-endian".into());
    }
    if e_type != elf::ET_EXEC {
        err("ELF_NOT_STATIC_EXEC", format!("e_type={e_type} != ET_EXEC"));
    }

    let (mut loads, mut rom_seg) = (0usize, 0u64);
    for ph in ef.elf_program_headers() {
        let (pt, pf) = (ph.p_type(end), ph.p_flags(end));
        if matches!(pt, elf::PT_INTERP | elf::PT_DYNAMIC | elf::PT_TLS) {
            err("ELF_FORBIDDEN_PHDR", format!("phdr type={pt}"));
            continue;
        }
        if pt == elf::PT_GNU_STACK && (pf & elf::PF_X) != 0 {
            err("ELF_WX_VIOLATION", "exec PT_GNU_STACK".into());
            continue;
        }
        if pt != elf::PT_LOAD {
            continue;
        }
        loads += 1;
        let (va, pa): (u64, u64) = (ph.p_vaddr(end).into(), ph.p_paddr(end).into());
        let (fsz, msz): (u64, u64) = (ph.p_filesz(end).into(), ph.p_memsz(end).into());
        let (w, x) = ((pf & elf::PF_W) != 0, (pf & elf::PF_X) != 0);
        if w && x {
            err("ELF_WX_VIOLATION", format!("W^X PT_LOAD 0x{va:x}"));
        }
        if fsz > msz {
            err("ELF_BAD_SEGMENT", format!("PT_LOAD 0x{va:x} filesz>memsz"));
        }
        let Some(s) = spec else {
            if w && fsz > 0 && !is_smoke {
                let m = format!("audit.elf RAM PT_LOAD filesz={fsz} B");
                err("NONZERO_DATA_SECTION", m);
            }
            continue;
        };
        let (re, me) = (
            s.rom_origin + DEFAULT_ROM_LEN,
            s.ram_origin + DEFAULT_RAM_LEN,
        );
        let se = va.saturating_add(msz);
        if va >= s.rom_origin && se <= re {
            if w {
                err("ELF_WX_VIOLATION", format!("writable ROM 0x{va:x}"));
            }
            rom_seg = rom_seg.saturating_add(msz);
        } else if va >= s.ram_origin && se <= me {
            if x {
                err("ELF_WX_VIOLATION", format!("exec RAM 0x{va:x}"));
            }
            if fsz > 0 {
                let le = pa.saturating_add(fsz);
                if pa < s.rom_origin || le > re {
                    let m = format!("RAM LMA [0x{pa:x}..0x{le:x}] outside ROM");
                    err("ELF_SEGMENT_BOUNDS", m);
                }
                if !is_smoke {
                    let m = format!("audit.elf RAM PT_LOAD filesz={fsz} B");
                    err("NONZERO_DATA_SECTION", m);
                }
            }
        } else {
            let m = format!("PT_LOAD [0x{va:x}..0x{se:x}] outside {}", s.triple);
            err("ELF_SEGMENT_BOUNDS", m);
        }
    }
    if loads == 0 {
        err("ELF_NO_PT_LOAD", "0 PT_LOAD segments".into());
    }

    let allowed = if is_smoke { SMOKE_ALLOC } else { AUDIT_ALLOC };
    let (mut rom_sec, mut data_bytes, mut bss_bytes) = (0u64, 0u64, 0u64);
    let (mut stack_sizes, mut stack_sizes_present) = (BTreeMap::new(), false);
    for (sidx, sh) in sh_tbl.enumerate() {
        let nm = sh_tbl
            .section_name(end, sh)
            .map(String::from_utf8_lossy)
            .unwrap_or_default();
        let st = sh.sh_type(end);
        let (sf, ss): (u64, u64) = (sh.sh_flags(end).into(), sh.sh_size(end).into());
        let f = |bit: u32| (sf & u64::from(bit)) != 0;
        let (w, a, x) = (f(elf::SHF_WRITE), f(elf::SHF_ALLOC), f(elf::SHF_EXECINSTR));
        let bad = matches!(
            st,
            elf::SHT_DYNAMIC | elf::SHT_INIT_ARRAY | elf::SHT_FINI_ARRAY | elf::SHT_PREINIT_ARRAY
        ) || f(elf::SHF_TLS)
            || (a && matches!(st, elf::SHT_REL | elf::SHT_RELA | elf::SHT_RELR));
        if bad {
            err("ELF_FORBIDDEN_SECTION", format!("section `{nm}` type={st}"));
        }
        if w && x {
            err("ELF_WX_VIOLATION", format!("W^X `{nm}`"));
        }
        if st == elf::SHT_ARM_EXIDX && isa.is_arm_family() {
            if w || x {
                err("ELF_FORBIDDEN_SECTION", format!("W/X EXIDX `{nm}`"));
            } else if end == Endianness::Little {
                let bytes = sh.data(end, ef.data()).unwrap_or_default();
                let sec = ef.section_by_index(sidx).ok();
                let bad_r = sec.is_some_and(|s| s.relocations().any(|(o, _)| o % 8 == 4));
                let (chunks, rem) = bytes.as_chunks::<8>();
                let bw = chunks
                    .iter()
                    .any(|c| u32::from_le_bytes([c[4], c[5], c[6], c[7]]) != EXIDX_CANTUNWIND);
                if bytes.is_empty() || !rem.is_empty() || bad_r || bw {
                    err("ELF_UNWIND_TABLE", format!("invalid ARM EXIDX `{nm}`"));
                }
            }
            continue;
        }
        if BANNED_SECTIONS
            .split_whitespace()
            .any(|p| nm.starts_with(p))
        {
            err("ELF_FORBIDDEN_SECTION", format!("forbidden `{nm}`"));
        }
        if a && !allowed.split_whitespace().any(|ok| ok == nm) {
            err("ELF_UNEXPECTED_ALLOC_SECTION", format!("unexpected `{nm}`"));
        }
        if sec_any(&nm, ".text .rodata .srodata") {
            rom_sec = rom_sec.saturating_add(ss);
        } else if sec_any(&nm, ".data .sdata") {
            data_bytes = data_bytes.saturating_add(ss);
            if !is_smoke && ss > 0 {
                let m = format!("audit.elf `{nm}` = {ss} B (must be 0 B)");
                err("NONZERO_DATA_SECTION", m);
            }
        } else if sec_any(&nm, ".bss .sbss") {
            bss_bytes = bss_bytes.saturating_add(ss);
        } else if nm == ".riscv.attributes" && !is_smoke {
            let rv = sh
                .data(end, ef.data())
                .ok()
                .and_then(check_riscv_no_hw_float);
            if let Some(m) = rv {
                err("ELF_HW_FLOAT_ABI", m);
            }
        } else if end == Endianness::Little && sec_any(&nm, ".stack_sizes") {
            stack_sizes_present = true;
            if ss > 0 {
                let d = sh.data(end, ef.data()).map_err(|e| e.to_string());
                match d.and_then(|d| decode_stack_sizes_section(d, elf_class, isa.is_arm_family()))
                {
                    Ok(dec) => {
                        for (a, sz) in dec {
                            let e = stack_sizes.entry(a).or_insert(0);
                            *e = (*e).max(sz);
                        }
                    }
                    Err(msg) => err("ELF_STACK_SIZES_CORRUPT", msg),
                }
            }
        }
    }

    let dtab = ef.elf_dynamic_symbol_table();
    if dtab.len() > 1 {
        let m = format!(".dynsym has {} symbol(s)", dtab.len() - 1);
        err("ELF_FORBIDDEN_DYNSYM", m);
    }
    let (mut functions, mut map_syms) = (Vec::new(), BTreeMap::<String, Vec<(u64, bool)>>::new());
    let (mut undef, mut seen) = (BTreeSet::new(), BTreeSet::new());
    let stab = ef.elf_symbol_table();
    let sec_of = |idx, sym: &E::Sym| -> String {
        let si = stab.symbol_section(end, sym, idx).ok().flatten();
        let sh = si.and_then(|i| sh_tbl.section(i).ok());
        let raw = sh.and_then(|s| sh_tbl.section_name(end, s).ok());
        raw.map(|b| String::from_utf8_lossy(b).into_owned())
            .unwrap_or_default()
    };
    for (idx, sym) in stab.enumerate().skip(1) {
        let Ok(rb) = stab.symbol_name(end, sym) else {
            continue;
        };
        if rb.is_empty() {
            continue;
        }
        let raw = String::from_utf8_lossy(rb);
        if sym.is_undefined(end) {
            undef.insert(demangle_symbol(&raw));
            continue;
        }
        let addr: u64 = sym.st_value(end).into();
        let addr = if isa.is_arm_family() { addr & !1 } else { addr };
        let head = raw.split('.').next().unwrap_or(&raw);
        if matches!(head, "$d" | "$t" | "$a" | "$x") || raw.starts_with("$xrv") {
            let e = map_syms.entry(sec_of(idx, sym)).or_default();
            e.push((addr, head == "$d"));
            continue;
        }
        let dem = demangle_symbol(&raw);
        if sym.st_type() == elf::STT_FUNC {
            let (size, section) = (sym.st_size(end).into(), sec_of(idx, sym));
            functions.push(FunctionSym {
                addr,
                size,
                demangled: dem.clone(),
                section,
            });
        }
        if let Some(cat) = check_forbidden_symbol(&raw, &dem)
            && (!is_smoke || cat == "alloc_std_unwind")
            && seen.insert(dem.clone())
        {
            err("FORBIDDEN_SYMBOL", format!("{cat}: `{dem}`"));
        }
    }
    for list in map_syms.values_mut() {
        list.sort_by_key(|&(a, is_d)| (a, u8::from(!is_d)));
    }
    if !undef.is_empty() {
        let p: Vec<_> = undef.iter().take(8).map(String::as_str).collect();
        let m = format!("{} undef: {}", undef.len(), p.join(", "));
        err("ELF_UNDEFINED_SYMBOL", m);
    }
    let rom_bytes = if rom_seg > 0 { rom_seg } else { rom_sec };
    Ok(BinaryAudit {
        target,
        entry,
        rom_bytes,
        data_bytes,
        bss_bytes,
        functions,
        map_syms,
        stack_sizes,
        stack_sizes_present,
        errors,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::targets::{EM_ARM, find_target};

    pub(crate) struct Elf32Opts<'a> {
        pub(crate) entry: u32,
        pub(crate) text_vaddr: u32,
        pub(crate) text_size: u32,
        pub(crate) wx: bool,
        pub(crate) interp: bool,
        pub(crate) dynamic: bool,
        pub(crate) data: &'a [u8],
        pub(crate) syms: &'a [(&'a str, u32, u32, u8, bool)],
        pub(crate) ss: &'a [u8],
    }

    pub(crate) fn build_elf32(o: &Elf32Opts<'_>) -> Vec<u8> {
        let add = |buf: &mut Vec<u8>, s: &str| -> u32 {
            let off = buf.len() as u32;
            buf.extend_from_slice(s.as_bytes());
            buf.push(0);
            off
        };
        let mut shstr = vec![0u8];
        let sn: Vec<u32> = [
            ".text",
            ".data",
            ".stack_sizes",
            ".symtab",
            ".strtab",
            ".shstrtab",
        ]
        .into_iter()
        .map(|s| add(&mut shstr, s))
        .collect();
        let (mut strtab, mut symtab) = (vec![0u8], vec![0u8; 16]);
        for &(name, val, size, stype, undef) in o.syms {
            for w in [add(&mut strtab, name), val, size] {
                symtab.extend_from_slice(&w.to_le_bytes());
            }
            symtab.extend_from_slice(&[(elf::STB_GLOBAL << 4) | (stype & 0xf), 0]);
            symtab.extend_from_slice(&if undef { 0u16 } else { 1 }.to_le_bytes());
        }
        let text_len = o.text_size.max(4);
        let mut text = vec![0u8; text_len as usize];
        text[..4].copy_from_slice(&[0x00, 0xbf, 0x70, 0x47]);
        let ph_n =
            1u16 + u16::from(!o.data.is_empty()) + u16::from(o.interp) + u16::from(o.dynamic);
        let text_off = 52 + u32::from(ph_n) * 32;
        let data_off = text_off + text_len;
        let ss_off = data_off + o.data.len() as u32;
        let sym_off = ss_off + o.ss.len() as u32;
        let str_off = sym_off + symtab.len() as u32;
        let shstr_off = str_off + strtab.len() as u32;
        let raw_end = shstr_off + shstr.len() as u32;
        let pad = (4 - (raw_end % 4)) % 4;
        let shoff = raw_end + pad;
        let mut out = vec![0x7f, b'E', b'L', b'F', 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        for w in [elf::ET_EXEC, EM_ARM] {
            out.extend_from_slice(&w.to_le_bytes());
        }
        for w in [1u32, o.entry, 52, shoff, 0x0500_0400] {
            out.extend_from_slice(&w.to_le_bytes());
        }
        for w in [52u16, 32, ph_n, 40, 7, 6] {
            out.extend_from_slice(&w.to_le_bytes());
        }
        let mut ph = |f: [u32; 8]| {
            for w in f {
                out.extend_from_slice(&w.to_le_bytes());
            }
        };
        ph([
            elf::PT_LOAD,
            text_off,
            o.text_vaddr,
            o.text_vaddr,
            text_len,
            text_len,
            elf::PF_R | elf::PF_X | if o.wx { elf::PF_W } else { 0 },
            4,
        ]);
        if !o.data.is_empty() {
            let n = o.data.len() as u32;
            ph([
                elf::PT_LOAD,
                data_off,
                0x2000_0000,
                0x200,
                n,
                n,
                elf::PF_R | elf::PF_W,
                4,
            ]);
        }
        if o.interp {
            ph([
                elf::PT_INTERP,
                text_off,
                o.text_vaddr,
                o.text_vaddr,
                4,
                4,
                elf::PF_R,
                4,
            ]);
        }
        if o.dynamic {
            ph([
                elf::PT_DYNAMIC,
                text_off,
                o.text_vaddr,
                o.text_vaddr,
                4,
                4,
                elf::PF_R,
                4,
            ]);
        }
        for c in [&text[..], o.data, o.ss, &symtab, &strtab, &shstr] {
            out.extend_from_slice(c);
        }
        out.resize(out.len() + pad as usize, 0);
        let shs: [[u32; 10]; 7] = [
            [0; 10],
            [
                sn[0],
                elf::SHT_PROGBITS,
                elf::SHF_ALLOC | elf::SHF_EXECINSTR,
                o.text_vaddr,
                text_off,
                text_len,
                0,
                0,
                4,
                0,
            ],
            [
                sn[1],
                elf::SHT_PROGBITS,
                elf::SHF_ALLOC | elf::SHF_WRITE,
                0x2000_0000,
                data_off,
                o.data.len() as u32,
                0,
                0,
                4,
                0,
            ],
            [
                sn[2],
                elf::SHT_PROGBITS,
                0,
                0,
                ss_off,
                o.ss.len() as u32,
                0,
                0,
                4,
                0,
            ],
            [
                sn[3],
                elf::SHT_SYMTAB,
                0,
                0,
                sym_off,
                symtab.len() as u32,
                5,
                1,
                4,
                16,
            ],
            [
                sn[4],
                elf::SHT_STRTAB,
                0,
                0,
                str_off,
                strtab.len() as u32,
                0,
                0,
                4,
                0,
            ],
            [
                sn[5],
                elf::SHT_STRTAB,
                0,
                0,
                shstr_off,
                shstr.len() as u32,
                0,
                0,
                4,
                0,
            ],
        ];
        for sh in shs {
            for w in sh {
                out.extend_from_slice(&w.to_le_bytes());
            }
        }
        out
    }

    #[test]
    fn uleb128_and_stack_sizes_decode_32_and_64_bit_and_reject_corrupt() {
        let mut b32 = 0x101u32.to_le_bytes().to_vec();
        b32.extend_from_slice(&[0x80, 0x02]);
        b32.extend_from_slice(&0x200u32.to_le_bytes());
        b32.push(0x20);
        let d32 = decode_stack_sizes_section(&b32, 32, true).unwrap();
        assert_eq!((d32.get(&0x100), d32.get(&0x200)), (Some(&256), Some(&32)));
        let mut b64 = 0x4000_0100u64.to_le_bytes().to_vec();
        b64.extend_from_slice(&[0x80, 0x20]);
        assert_eq!(
            decode_stack_sizes_section(&b64, 64, false)
                .unwrap()
                .get(&0x4000_0100),
            Some(&4096)
        );
        assert!(decode_stack_sizes_section(&[0, 1, 0, 0, 0x80], 32, false).is_err());
        assert!(decode_stack_sizes_section(&[0, 1], 32, false).is_err());
        assert!(decode_uleb128(&[0xff; 10], &mut 0).is_err());
    }

    #[test]
    fn clean_wx_nonzero_data_and_forbidden_symbols_work() {
        let tgt = find_target("thumbv7em-none-eabihf").unwrap();
        let mut ss = 0x101u32.to_le_bytes().to_vec();
        ss.push(16);
        let ok = build_elf32(&Elf32Opts {
            entry: 0x100,
            text_vaddr: 0x100,
            text_size: 4,
            wx: false,
            interp: false,
            dynamic: false,
            data: &[],
            syms: &[("_start", 0x101, 4, elf::STT_FUNC, false)],
            ss: &ss,
        });
        let a = audit_elf_bytes(&ok, Some(tgt), false, "audit.elf").unwrap();
        assert!(a.errors.is_empty(), "{:?}", a.errors);
        assert_eq!((a.data_bytes, a.stack_sizes.get(&0x100)), (0, Some(&16)));

        let bad = build_elf32(&Elf32Opts {
            entry: 0x100,
            text_vaddr: 0x100,
            text_size: 4,
            wx: true,
            interp: true,
            dynamic: true,
            data: &[1, 2, 3, 4],
            syms: &[("_start", 0x101, 4, elf::STT_FUNC, false)],
            ss: &[],
        });
        let bad_res = audit_elf_bytes(&bad, Some(tgt), false, "b.elf").unwrap();
        let codes: BTreeSet<&str> = bad_res.errors.iter().map(|f| f.code.as_str()).collect();
        assert!(
            codes.contains("ELF_WX_VIOLATION")
                && codes.contains("ELF_FORBIDDEN_PHDR")
                && codes.contains("NONZERO_DATA_SECTION")
        );
        let smoke_res = audit_elf_bytes(&bad, Some(tgt), true, "s.elf").unwrap();
        let sc: BTreeSet<&str> = smoke_res.errors.iter().map(|f| f.code.as_str()).collect();
        assert!(sc.contains("ELF_WX_VIOLATION") && !sc.contains("NONZERO_DATA_SECTION"));

        let syms = [
            ("_start", 0x101, 4, elf::STT_FUNC, false),
            (
                "_ZN4core9panicking5panic17h0123456789abcdefE",
                0x105,
                4,
                elf::STT_FUNC,
                false,
            ),
            (
                "_ZN4core3fmt5write17h0123456789abcdefE",
                0x109,
                4,
                elf::STT_FUNC,
                false,
            ),
            ("malloc", 0x10d, 4, elf::STT_FUNC, false),
        ];
        let fb = build_elf32(&Elf32Opts {
            entry: 0x100,
            text_vaddr: 0x100,
            text_size: 4,
            wx: false,
            interp: false,
            dynamic: false,
            data: &[],
            syms: &syms,
            ss: &[],
        });
        assert_eq!(
            audit_elf_bytes(&fb, Some(tgt), false, "a.elf")
                .unwrap()
                .errors
                .iter()
                .filter(|f| f.code == "FORBIDDEN_SYMBOL")
                .count(),
            3
        );
        let sf: Vec<_> = audit_elf_bytes(&fb, Some(tgt), true, "s.elf")
            .unwrap()
            .errors
            .into_iter()
            .filter(|f| f.code == "FORBIDDEN_SYMBOL")
            .collect();
        assert_eq!(sf.len(), 1);
        assert!(sf[0].message.contains("malloc"));
        assert_eq!(
            check_forbidden_symbol("__aeabi_uidiv", &demangle_symbol("__aeabi_uidiv")),
            Some("soft_div")
        );
        assert_eq!(
            check_forbidden_symbol("__aeabi_fadd", &demangle_symbol("__aeabi_fadd")),
            Some("soft_float")
        );
        assert!(check_riscv_no_hw_float(b"rv32i2p1_m2p0_a2p1_c2p0_zicsr2p0\0").is_none());
        assert!(check_riscv_no_hw_float(b"rv32i2p1_m2p0_a2p1_f2p2_c2p0\0").is_some());
        assert!(check_riscv_no_hw_float(b"rv32imafdc\0").is_some());
        assert!(check_riscv_no_hw_float(b"RV32IMAFDC\0").is_some());
    }

    #[test]
    fn subject_reachability_rejects_empty_entry_and_spoofed_modules() {
        let tgt = find_target("thumbv7em-none-eabihf").unwrap();
        let empty = build_elf32(&Elf32Opts {
            entry: 0x100,
            text_vaddr: 0x100,
            text_size: 4,
            wx: false,
            interp: false,
            dynamic: false,
            data: &[],
            syms: &[("_start", 0x101, 4, elf::STT_FUNC, false)],
            ss: &[],
        });
        let a_empty = audit_elf_bytes(&empty, Some(tgt), false, "empty.elf").unwrap();
        let err = check_subject_reachability(&a_empty, "up-core", "empty.elf").unwrap();
        assert_eq!(err.code, "SUBJECT_UNREACHABLE");

        let spoofed = build_elf32(&Elf32Opts {
            entry: 0x100,
            text_vaddr: 0x100,
            text_size: 8,
            wx: false,
            interp: false,
            dynamic: false,
            data: &[],
            syms: &[
                ("_start", 0x101, 4, elf::STT_FUNC, false),
                (
                    "_ZN14up_elf_harness5probe7up_core4fake17h0123456789abcdefE",
                    0x105,
                    4,
                    elf::STT_FUNC,
                    false,
                ),
            ],
            ss: &[],
        });
        let a_spoof = audit_elf_bytes(&spoofed, Some(tgt), false, "spoof.elf").unwrap();
        assert_eq!(
            check_subject_reachability(&a_spoof, "up-core", "spoof.elf")
                .unwrap()
                .code,
            "SUBJECT_UNREACHABLE"
        );

        let linked = build_elf32(&Elf32Opts {
            entry: 0x100,
            text_vaddr: 0x100,
            text_size: 8,
            wx: false,
            interp: false,
            dynamic: false,
            data: &[],
            syms: &[
                ("_start", 0x101, 4, elf::STT_FUNC, false),
                (
                    "_ZN7up_core3hex11decode_byte17h0123456789abcdefE",
                    0x105,
                    4,
                    elf::STT_FUNC,
                    false,
                ),
            ],
            ss: &[],
        });
        let a_linked = audit_elf_bytes(&linked, Some(tgt), false, "linked.elf").unwrap();
        assert!(check_subject_reachability(&a_linked, "up-core", "linked.elf").is_none());
        assert!(is_subject_crate_symbol(
            "<up_core::UUri as core::cmp::PartialEq>::eq",
            "up_core"
        ));
        assert!(is_subject_crate_symbol(
            "<local::Wrap as up_core::UTransportCore>::send",
            "up_core"
        ));
        assert!(!is_subject_crate_symbol(
            "up_elf_harness::probe::up_core::fake",
            "up_core"
        ));
    }
}
