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

use crate::stack::CallGraphReachability;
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

/// Default minimum number of distinct call-graph-reachable subject-crate `.text*`
/// functions required in `audit.elf` and `smoke.elf`.
pub const DEFAULT_MIN_SUBJECT_SYMBOLS: usize = 2;

/// Default minimum total non-nop decoded instructions across call-graph-reachable
/// subject-crate `.text*` functions (rejects trivial getters even with frame-pointer prologues).
pub const DEFAULT_MIN_SUBJECT_INSNS: usize = 16;

/// Minimum non-nop decoded instructions required in at least one call-graph-reachable
/// subject-crate function when `min_insns >= DEFAULT_MIN_NONTRIVIAL_FN_INSNS`
/// (rejects stacking many trivial 2–5-instruction getters).
pub const DEFAULT_MIN_NONTRIVIAL_FN_INSNS: usize = 8;

const HARNESS_CRATE_IDENTS: [&str; 3] = ["up_elf_harness", "audit", "smoke"];

/// Policy enforcing that an audited ELF (`audit.elf`, `smoke.elf`, or `scan.elf`)
/// reaches genuine, non-trivial subject-crate `.text*` functions from `_start` rather
/// than an empty stub, dead unreferenced symbol, harness dummy trait impl, or trivial getters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubjectReachabilityPolicy<'a> {
    pub min_symbols: usize,
    pub min_insns: usize,
    pub required_symbols: &'a [String],
}

impl SubjectReachabilityPolicy<'static> {
    pub const DEFAULT: Self = Self {
        min_symbols: DEFAULT_MIN_SUBJECT_SYMBOLS,
        min_insns: DEFAULT_MIN_SUBJECT_INSNS,
        required_symbols: &[],
    };
}

impl<'a> SubjectReachabilityPolicy<'a> {
    /// Resolve effective floor heuristics for CLI arguments. When the consumer names
    /// explicit `--required-symbol` entries without explicitly overriding the generic
    /// symbol/instruction floors, relax the floors to `1` symbol / `DEFAULT_MIN_NONTRIVIAL_FN_INSNS`
    /// (`8`) instructions so heavily-inlined crates do not false-fail while trivial getters
    /// and missing required symbols still fail closed.
    pub fn resolve(
        min_symbols: Option<usize>,
        min_insns: Option<usize>,
        required_symbols: &'a [String],
    ) -> Self {
        let default_syms = if required_symbols.is_empty() {
            DEFAULT_MIN_SUBJECT_SYMBOLS
        } else {
            1
        };
        let default_insns = if required_symbols.is_empty() {
            DEFAULT_MIN_SUBJECT_INSNS
        } else {
            DEFAULT_MIN_NONTRIVIAL_FN_INSNS
        };
        Self {
            min_symbols: min_symbols.unwrap_or(default_syms),
            min_insns: min_insns.unwrap_or(default_insns),
            required_symbols,
        }
    }
}

fn split_angle_impl_header(demangled: &str) -> Option<(&str, Option<&str>)> {
    let bytes = demangled.as_bytes();
    if bytes.first() != Some(&b'<') {
        return None;
    }
    let mut depth = 0usize;
    let mut as_pos: Option<usize> = None;
    let mut end_pos: Option<usize> = None;
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'-' if bytes.get(i + 1) == Some(&b'>') => {
                i += 2;
                continue;
            }
            b'<' => depth += 1,
            b'>' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    end_pos = Some(i);
                    break;
                }
            }
            b' ' if depth == 1 && as_pos.is_none() && demangled[i..].starts_with(" as ") => {
                as_pos = Some(i);
                i += 4;
                continue;
            }
            _ => {}
        }
        i += 1;
    }
    let end = end_pos?;
    if !demangled[end + 1..].starts_with("::") {
        return None;
    }
    let inner = &demangled[1..end];
    match as_pos {
        Some(pos) => Some((&demangled[1..pos], Some(&demangled[pos + 4..end]))),
        None => Some((inner, None)),
    }
}

fn contains_crate_path(text: &str, ident: &str) -> bool {
    let needle = format!("{ident}::");
    let mut start = 0usize;
    while let Some(rel) = text[start..].find(&needle) {
        let abs = start + rel;
        let boundary = abs == 0
            || (!text.as_bytes()[abs - 1].is_ascii_alphanumeric()
                && text.as_bytes()[abs - 1] != b'_');
        if boundary {
            return true;
        }
        start = abs + needle.len();
    }
    false
}

/// Heuristic identifying symbols owned by `crate_ident`:
/// - `<crate_ident>::...` (free function, inherent method, or monomorphized subject fn)
/// - `<<crate_ident>::...>::...` (inherent impl on a subject type)
/// - `<<crate_ident>::... as <Trait>>::...` where `<Trait>` does not reference
///   the three harness bin/package paths (`audit::`, `smoke::`, `up_elf_harness::`).
///
/// Explicitly rejects spoofed inner modules (`audit::probe::<crate_ident>::...`),
/// harness-owned dummy trait impls of subject traits (`<... as <crate_ident>::Trait>::...`),
/// and harness-defined or orphan-rule foreign traits parameterized by harness types.
/// Limitation: checking the three harness crate names in `<Trait>` is conservative and
/// can also exclude genuine blanket impls instantiated with harness adapter type arguments.
pub fn is_subject_crate_symbol(demangled: &str, crate_ident: &str) -> bool {
    if crate_ident.is_empty() || crate_ident == "up_elf_harness" {
        return false;
    }
    if let Some(rest) = demangled.strip_prefix(crate_ident)
        && rest.starts_with("::")
    {
        return true;
    }
    if let Some((self_ty, trait_ty)) = split_angle_impl_header(demangled) {
        let self_owned = self_ty
            .strip_prefix(crate_ident)
            .is_some_and(|rest| rest.starts_with("::"));
        if !self_owned {
            return false;
        }
        if let Some(tr) = trait_ty
            && HARNESS_CRATE_IDENTS
                .iter()
                .filter(|&&h| h != crate_ident)
                .any(|&h| contains_crate_path(tr, h))
        {
            return false;
        }
        return true;
    }
    false
}

/// True when a subject-crate `.text*` symbol `demangled` satisfies `required`
/// (exact path, shorthand relative to `crate_ident`, or generic monomorphization).
pub fn matches_required_symbol(demangled: &str, crate_ident: &str, required: &str) -> bool {
    let req = required.trim();
    if req.is_empty() || !is_subject_crate_symbol(demangled, crate_ident) {
        return false;
    }
    if req.starts_with('<') {
        return demangled == req
            || demangled.starts_with(&format!("{req}::<"))
            || demangled.starts_with(&format!("{req}<"));
    }
    let owned_prefix = format!("{crate_ident}::");
    let full = if req.starts_with(&owned_prefix) {
        req.to_string()
    } else {
        format!("{owned_prefix}{req}")
    };
    demangled == full
        || demangled.starts_with(&format!("{full}::<"))
        || demangled.starts_with(&format!("{full}<"))
}

/// Fail closed if an audited ELF (`audit.elf`, `smoke.elf`, or `scan.elf`) fails any
/// subject reachability invariant:
/// 0. ELF entry node does not resolve to `_start` (`SUBJECT_ENTRY_MISMATCH`)
/// 1. Zero call-graph-reachable subject `.text*` functions from `_start` (`SUBJECT_UNREACHABLE`)
/// 2. Fewer than `policy.min_symbols` distinct reachable functions, deduplicated by both
///    demangled name and address (`SUBJECT_UNDERCOVERED`)
/// 3. Trivial reachable subject code below `policy.min_insns` total non-nop instructions or
///    lacking any single function with at least `min(min_insns, 8)` non-nop instructions
///    (`SUBJECT_TRIVIAL_CODE`)
/// 4. Any symbol in `policy.required_symbols` missing from the reachable set
///    (`SUBJECT_REQUIRED_SYMBOL_MISSING`)
pub fn check_subject_reachability(
    audit: &BinaryAudit,
    reach: &CallGraphReachability,
    package_name: &str,
    loc: &str,
    artifact: &str,
    policy: &SubjectReachabilityPolicy<'_>,
) -> Vec<Failure> {
    if !reach.entry_matches_start {
        let got = match (reach.root_name.as_deref(), reach.root_addr) {
            (Some(name), Some(addr)) => format!("`{name}` @ 0x{addr:x}"),
            (None, Some(addr)) => format!("0x{addr:x}"),
            _ => "<unresolved>".to_string(),
        };
        return vec![
            Failure::new(
                "SUBJECT_ENTRY_MISMATCH",
                format!(
                    "{artifact} ELF entry ({got}, raw e_entry=0x{:x}) does not match `_start`",
                    audit.entry
                ),
            )
            .at(loc),
        ];
    }
    let crate_ident = package_name.replace('-', "_");
    let mut distinct_names: BTreeSet<&str> = BTreeSet::new();
    let mut distinct_addrs: BTreeSet<u64> = BTreeSet::new();
    let mut unreached_names: BTreeSet<&str> = BTreeSet::new();
    let mut total_insns: usize = 0;
    let mut max_fn_insns: usize = 0;

    for f in &audit.functions {
        if !(f.section == ".text" || f.section.starts_with(".text."))
            || !is_subject_crate_symbol(&f.demangled, &crate_ident)
        {
            continue;
        }
        if !reach.reachable_addrs.contains(&f.addr) {
            unreached_names.insert(f.demangled.as_str());
            continue;
        }
        distinct_names.insert(f.demangled.as_str());
        if distinct_addrs.insert(f.addr) {
            let insns = reach.func_insn_counts.get(&f.addr).copied().unwrap_or(0);
            total_insns = total_insns.saturating_add(insns);
            max_fn_insns = max_fn_insns.max(insns);
        }
    }

    let reached = distinct_names.len().min(distinct_addrs.len());
    let min_required = policy.min_symbols.max(1);
    let min_insns = policy.min_insns.max(1);
    let min_fn_insns = min_insns.min(DEFAULT_MIN_NONTRIVIAL_FN_INSNS);
    let mut failures = Vec::new();

    if reached == 0 {
        let msg = if unreached_names.is_empty() {
            format!(
                "{artifact} reaches 0 `{crate_ident}::*` functions in .text from entry `_start` \
                 (empty entry, harness-only dummy impl, or unlinked subject crate `{package_name}`)"
            )
        } else {
            let preview: Vec<&str> = unreached_names.iter().copied().take(6).collect();
            format!(
                "{artifact} reaches 0 `{crate_ident}::*` functions in .text from entry `_start` \
                 ({} unreferenced dead symbol(s) present: {})",
                unreached_names.len(),
                preview.join(", ")
            )
        };
        failures.push(Failure::new("SUBJECT_UNREACHABLE", msg).at(loc));
    } else {
        if reached < min_required {
            let preview: Vec<&str> = distinct_names.iter().copied().take(6).collect();
            let msg = format!(
                "{artifact} reaches only {reached} distinct `{crate_ident}::*` function(s) \
                 from entry `_start` (minimum required: {min_required}; found: {})",
                preview.join(", ")
            );
            failures.push(Failure::new("SUBJECT_UNDERCOVERED", msg).at(loc));
        }
        if total_insns < min_insns || max_fn_insns < min_fn_insns {
            let preview: Vec<&str> = distinct_names.iter().copied().take(6).collect();
            let msg = format!(
                "{artifact} reaches only trivial `{crate_ident}` code from `_start` \
                 (total={total_insns} insns < {min_insns} or max_fn={max_fn_insns} insns < {min_fn_insns}; \
                 found: {})",
                preview.join(", ")
            );
            failures.push(Failure::new("SUBJECT_TRIVIAL_CODE", msg).at(loc));
        }
    }

    let missing: Vec<&str> = policy
        .required_symbols
        .iter()
        .map(String::as_str)
        .filter(|req| {
            !distinct_names
                .iter()
                .any(|sym| matches_required_symbol(sym, &crate_ident, req))
        })
        .collect();
    if !missing.is_empty() {
        let msg = format!(
            "{artifact} is missing {} required reachable `{crate_ident}` symbol(s) from `_start`: {}",
            missing.len(),
            missing.join(", ")
        );
        failures.push(Failure::new("SUBJECT_REQUIRED_SYMBOL_MISSING", msg).at(loc));
    }
    failures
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
    fn subject_reachability_enforces_call_graph_ownership_nontriviality_and_required_syms() {
        let tgt = find_target("thumbv7em-none-eabihf").unwrap();
        let make_reach = |root: u64, pairs: &[(u64, usize)]| CallGraphReachability {
            root_addr: Some(root),
            root_name: Some("_start".to_string()),
            entry_matches_start: true,
            reachable_addrs: std::iter::once(root)
                .chain(pairs.iter().map(|&(a, _)| a))
                .collect(),
            func_insn_counts: std::iter::once((root, 4))
                .chain(pairs.iter().copied())
                .collect(),
        };

        // 1. Empty entry fails SUBJECT_UNREACHABLE.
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
        let errs_empty = check_subject_reachability(
            &a_empty,
            &make_reach(0x100, &[]),
            "up-core",
            "empty.elf",
            "audit.elf",
            &SubjectReachabilityPolicy::DEFAULT,
        );
        assert_eq!(errs_empty.len(), 1);
        assert_eq!(errs_empty[0].code, "SUBJECT_UNREACHABLE");

        // 2. Spoofed harness module + harness dummy trait impls fail SUBJECT_UNREACHABLE.
        let spoofed = build_elf32(&Elf32Opts {
            entry: 0x100,
            text_vaddr: 0x100,
            text_size: 16,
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
                (
                    "_ZN76_$LT$up_elf_harness..probe..Dummy$u20$as$u20$up_core..UTransportCore$GT$4send17h0123456789abcdefE",
                    0x109,
                    4,
                    elf::STT_FUNC,
                    false,
                ),
                (
                    "_ZN76_$LT$up_core..status..UCode$u20$as$u20$up_elf_harness..probe..DummyTrait$GT$4fake17h0123456789abcdefE",
                    0x10d,
                    4,
                    elf::STT_FUNC,
                    false,
                ),
            ],
            ss: &[],
        });
        let a_spoof = audit_elf_bytes(&spoofed, Some(tgt), false, "spoof.elf").unwrap();
        let errs_spoof = check_subject_reachability(
            &a_spoof,
            &make_reach(0x100, &[(0x104, 10), (0x108, 10), (0x10c, 10)]),
            "up-core",
            "spoof.elf",
            "audit.elf",
            &SubjectReachabilityPolicy::DEFAULT,
        );
        assert_eq!(errs_spoof.len(), 1);
        assert_eq!(errs_spoof[0].code, "SUBJECT_UNREACHABLE");

        // 3. Dead unreferenced subject symbols in .text (not reachable from _start) fail.
        let two_real = build_elf32(&Elf32Opts {
            entry: 0x100,
            text_vaddr: 0x100,
            text_size: 16,
            wx: false,
            interp: false,
            dynamic: false,
            data: &[],
            syms: &[
                ("_start", 0x101, 4, elf::STT_FUNC, false),
                (
                    "_ZN7up_core3hex11decode_byte17h0123456789abcdefE",
                    0x105,
                    16,
                    elf::STT_FUNC,
                    false,
                ),
                (
                    "_ZN7up_core3hex11encode_byte17h0123456789abcdefE",
                    0x115,
                    16,
                    elf::STT_FUNC,
                    false,
                ),
            ],
            ss: &[],
        });
        let a_two = audit_elf_bytes(&two_real, Some(tgt), false, "dead.elf").unwrap();
        let errs_dead = check_subject_reachability(
            &a_two,
            &make_reach(0x100, &[]),
            "up-core",
            "dead.elf",
            "audit.elf",
            &SubjectReachabilityPolicy::DEFAULT,
        );
        assert_eq!(errs_dead.len(), 1);
        assert_eq!(errs_dead[0].code, "SUBJECT_UNREACHABLE");
        assert!(errs_dead[0].message.contains("unreferenced dead symbol"));

        // 4. Two trivial frame-pointer getters (4+4=8 insns) fail SUBJECT_TRIVIAL_CODE.
        let errs_triv = check_subject_reachability(
            &a_two,
            &make_reach(0x100, &[(0x104, 4), (0x114, 4)]),
            "up-core",
            "trivial.elf",
            "audit.elf",
            &SubjectReachabilityPolicy::DEFAULT,
        );
        assert_eq!(errs_triv.len(), 1);
        assert_eq!(errs_triv[0].code, "SUBJECT_TRIVIAL_CODE");

        // 5. Stacking 5 trivial 4-instruction getters (total=20 >= 16, max_fn=4 < 8) STILL fails.
        let five_getters = build_elf32(&Elf32Opts {
            entry: 0x100,
            text_vaddr: 0x100,
            text_size: 32,
            wx: false,
            interp: false,
            dynamic: false,
            data: &[],
            syms: &[
                ("_start", 0x101, 4, elf::STT_FUNC, false),
                (
                    "_ZN7up_core2g117h0123456789abcdefE",
                    0x105,
                    4,
                    elf::STT_FUNC,
                    false,
                ),
                (
                    "_ZN7up_core2g217h0123456789abcdefE",
                    0x109,
                    4,
                    elf::STT_FUNC,
                    false,
                ),
                (
                    "_ZN7up_core2g317h0123456789abcdefE",
                    0x10d,
                    4,
                    elf::STT_FUNC,
                    false,
                ),
                (
                    "_ZN7up_core2g417h0123456789abcdefE",
                    0x111,
                    4,
                    elf::STT_FUNC,
                    false,
                ),
                (
                    "_ZN7up_core2g517h0123456789abcdefE",
                    0x115,
                    4,
                    elf::STT_FUNC,
                    false,
                ),
            ],
            ss: &[],
        });
        let a_five = audit_elf_bytes(&five_getters, Some(tgt), false, "five.elf").unwrap();
        let errs_five = check_subject_reachability(
            &a_five,
            &make_reach(
                0x100,
                &[(0x104, 4), (0x108, 4), (0x10c, 4), (0x110, 4), (0x114, 4)],
            ),
            "up-core",
            "five.elf",
            "audit.elf",
            &SubjectReachabilityPolicy::DEFAULT,
        );
        assert_eq!(errs_five.len(), 1);
        assert_eq!(errs_five[0].code, "SUBJECT_TRIVIAL_CODE");

        // 6. Symbol alias inflation (2 distinct names at the SAME address) fails SUBJECT_UNDERCOVERED.
        let aliased = build_elf32(&Elf32Opts {
            entry: 0x100,
            text_vaddr: 0x100,
            text_size: 16,
            wx: false,
            interp: false,
            dynamic: false,
            data: &[],
            syms: &[
                ("_start", 0x101, 4, elf::STT_FUNC, false),
                (
                    "_ZN7up_core3hex11decode_byte17h0123456789abcdefE",
                    0x105,
                    16,
                    elf::STT_FUNC,
                    false,
                ),
                (
                    "_ZN7up_core3hex11encode_byte17h0123456789abcdefE",
                    0x105,
                    16,
                    elf::STT_FUNC,
                    false,
                ),
            ],
            ss: &[],
        });
        let a_alias = audit_elf_bytes(&aliased, Some(tgt), false, "alias.elf").unwrap();
        let errs_alias = check_subject_reachability(
            &a_alias,
            &make_reach(0x100, &[(0x104, 20)]),
            "up-core",
            "alias.elf",
            "audit.elf",
            &SubjectReachabilityPolicy::DEFAULT,
        );
        assert_eq!(errs_alias.len(), 1);
        assert_eq!(errs_alias[0].code, "SUBJECT_UNDERCOVERED");

        // 7. Two distinct reachable non-trivial subject functions PASS default + matching required.
        let good_reach = make_reach(0x100, &[(0x104, 10), (0x114, 8)]);
        assert!(
            check_subject_reachability(
                &a_two,
                &good_reach,
                "up-core",
                "good.elf",
                "audit.elf",
                &SubjectReachabilityPolicy::DEFAULT,
            )
            .is_empty()
        );
        let req_ok = [
            "hex::decode_byte".to_string(),
            "up_core::hex::encode_byte".to_string(),
        ];
        let pol_ok = SubjectReachabilityPolicy {
            min_symbols: 2,
            min_insns: 16,
            required_symbols: &req_ok,
        };
        assert!(
            check_subject_reachability(
                &a_two,
                &good_reach,
                "up-core",
                "good.elf",
                "audit.elf",
                &pol_ok
            )
            .is_empty()
        );
        let req_miss = ["wire::encode_framed".to_string()];
        let pol_miss = SubjectReachabilityPolicy {
            min_symbols: 2,
            min_insns: 16,
            required_symbols: &req_miss,
        };
        let errs_miss = check_subject_reachability(
            &a_two,
            &good_reach,
            "up-core",
            "good.elf",
            "audit.elf",
            &pol_miss,
        );
        assert_eq!(errs_miss.len(), 1);
        assert_eq!(errs_miss[0].code, "SUBJECT_REQUIRED_SYMBOL_MISSING");

        // 8. Symbol ownership unit checks (positive + all red-team bypasses).
        assert!(is_subject_crate_symbol(
            "<up_core::UUri as core::cmp::PartialEq>::eq",
            "up_core"
        ));
        assert!(is_subject_crate_symbol(
            "<up_core::Foo<fn(u8) -> u8> as core::clone::Clone>::clone",
            "up_core"
        ));
        assert!(is_subject_crate_symbol(
            "up_core::wire::encode_framed::<up_elf_harness::probe::MyCodec>",
            "up_core"
        ));
        assert!(!is_subject_crate_symbol(
            "<local::Wrap as up_core::UTransportCore>::send",
            "up_core"
        ));
        assert!(!is_subject_crate_symbol(
            "<up_elf_harness::probe::Dummy as up_core::UTransportCore>::send",
            "up_core"
        ));
        assert!(!is_subject_crate_symbol(
            "<up_core::UCode as up_elf_harness::probe::DummyTrait>::fake",
            "up_core"
        ));
        assert!(!is_subject_crate_symbol(
            "<up_core::UCode as audit::probe::HarnessLocalTrait>::spoof",
            "up_core"
        ));
        assert!(!is_subject_crate_symbol(
            "<up_core::UCode as smoke::smoke::HarnessLocalTrait>::spoof",
            "up_core"
        ));
        assert!(!is_subject_crate_symbol(
            "<up_core::UCode as core::ops::Add<audit::probe::Dummy>>::add",
            "up_core"
        ));
        assert!(!is_subject_crate_symbol(
            "<up_core::UCode as core::ops::Add<up_elf_harness::probe::Dummy>>::add",
            "up_core"
        ));
        assert!(!is_subject_crate_symbol(
            "up_elf_harness::probe::up_core::fake",
            "up_core"
        ));

        // 9. Multi-arg generic required symbols and heavily-inlined single-symbol policy.
        assert!(matches_required_symbol(
            "up_core::codec::encode_pair::<u8, u16>",
            "up_core",
            "codec::encode_pair::<u8, u16>"
        ));
        assert!(matches_required_symbol(
            "<up_core::FixedBuf<u8, 16> as core::cmp::PartialEq>::eq",
            "up_core",
            "<up_core::FixedBuf<u8, 16> as core::cmp::PartialEq>::eq"
        ));
        let inlined_req = ["hex::decode_byte".to_string()];
        let inlined_pol = SubjectReachabilityPolicy::resolve(None, None, &inlined_req);
        assert_eq!(inlined_pol.min_symbols, 1);
        assert_eq!(inlined_pol.min_insns, DEFAULT_MIN_NONTRIVIAL_FN_INSNS);
        // Single non-trivial 10-insn inlined subject fn passes when explicitly required.
        assert!(
            check_subject_reachability(
                &a_two,
                &make_reach(0x100, &[(0x104, 10)]),
                "up-core",
                "inlined.elf",
                "audit.elf",
                &inlined_pol,
            )
            .is_empty()
        );
        // Trivial 4-insn getter still fails SUBJECT_TRIVIAL_CODE even when explicitly required.
        let triv_req_errs = check_subject_reachability(
            &a_two,
            &make_reach(0x100, &[(0x104, 4)]),
            "up-core",
            "triv_req.elf",
            "audit.elf",
            &inlined_pol,
        );
        assert_eq!(triv_req_errs.len(), 1);
        assert_eq!(triv_req_errs[0].code, "SUBJECT_TRIVIAL_CODE");

        // Non-_start entry fails closed with SUBJECT_ENTRY_MISMATCH.
        let non_start_reach = CallGraphReachability {
            root_addr: Some(0x104),
            root_name: Some("up_core::hex::decode_byte".to_string()),
            entry_matches_start: false,
            reachable_addrs: [0x104, 0x114].into_iter().collect(),
            func_insn_counts: [(0x104, 10), (0x114, 10)].into_iter().collect(),
        };
        let entry_errs = check_subject_reachability(
            &a_two,
            &non_start_reach,
            "up-core",
            "bad_entry.elf",
            "audit.elf",
            &SubjectReachabilityPolicy::DEFAULT,
        );
        assert_eq!(entry_errs.len(), 1);
        assert_eq!(entry_errs[0].code, "SUBJECT_ENTRY_MISMATCH");
    }
}
