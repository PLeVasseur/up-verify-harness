// SPDX-License-Identifier: Apache-2.0

//! Sound `.stack_sizes` + 4-ISA `llvm-objdump` call-graph + memoized DFS + IRQ stack bound analyzer.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::Path;
use std::process::Command;

use crate::binary::{BinaryAudit, demangle_symbol};
use crate::targets::{Isa, TargetSpec};
use crate::{CliError, Failure, format_cmd_failure, run_cmd_capture};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StackFrameStep {
    pub addr: u64,
    pub name: String,
    pub raw_frame: u64,
    pub aligned_frame: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CallGraphReachability {
    pub root_addr: Option<u64>,
    pub root_name: Option<String>,
    pub entry_matches_start: bool,
    pub reachable_addrs: BTreeSet<u64>,
    pub func_insn_counts: BTreeMap<u64, usize>,
}

#[derive(Debug, Clone)]
pub struct StackReport {
    pub ok: bool,
    pub call_bytes: u64,
    pub irq_reserve: u64,
    pub total_bytes: u64,
    pub budget: u64,
    pub worst_chain: Vec<StackFrameStep>,
    pub reachability: CallGraphReachability,
    pub errors: Vec<Failure>,
}

const ARM_STEMS: &str = "b bl bx blx bxj cbz cbnz tbb tbh push pop ldm ldmia ldmfd ldmdb \
    ldmib ldmda ldmed ldmfa ldmea stm stmia stmdb stmfd stmib stmda stmed stmfa stmea \
    ldr ldrb ldrh ldrd ldrexd str strb strh strd add adds addw adc adcs \
    sub subs subw sbc sbcs rsb mov movs movw movt mvn and ands orr eor bic bics bfc bfi \
    lsl lsls lsr lsrs asr asrs ror mul mla mls umull umulls smull smulls umlal umlals \
    smlal smlals umaal cmp cmn tst teq adr udf bkpt svc hlt hvc \
    smc eret wfi nop rfe rfeia rfedb rfefd";
const ARM_CONDS: &str = "eq ne cs hs cc lo mi pl vs vc hi ls ge lt gt le al";
const ARM_NO_DST: &str = "str strb strh strd stm stmia stmdb stmfd stmib stmda stmed stmfa stmea \
    cmp cmn tst teq push nop";
const A64_PURE_STORES: &str = "str strb strh stur sturb sturh sttr sttrb sttrh \
    stlr stlrb stlrh stlur stlurb stlurh stp stnp";
const A64_OP1_ATOMICS: [&str; 9] = [
    "swp", "ldadd", "ldclr", "ldeor", "ldset", "ldsmax", "ldsmin", "ldumax", "ldumin",
];
const A64_FP: &str = "scvtf ucvtf fmov fmla fmls fnmla fnmls fcmeq fcmge fcmgt fcmle fcmlt \
    fabs fneg fadd faddp fsub fmul fmulx fnmul fdiv fsqrt fmadd fmsub fnmadd fnmsub \
    fcmp fcmpe fccmp fccmpe fcsel";
const A64_IND: &str = "br blr braa brab braaz brabz blraa blrab blraaz blrabz retaa retab";
const RV32_FP: &str = "flw fsw fld fsd c.flw c.fsw c.flwsp c.fswsp c.fld c.fsd c.fldsp c.fsdsp \
    frcsr fscsr frrm fsrm fsrmi frflags fsflags fsflagsi";
const RV32_BR: &str =
    "beq bne blt bge bltu bgeu beqz bnez blez bgez bltz bgtz bgt ble bgtu bleu c.beqz c.bnez";
const RV_REGS: &str = "zero ra sp gp tp t0 t1 t2 s0 s1 a0 a1 a2 a3 a4 a5 a6 a7 \
    s2 s3 s4 s5 s6 s7 s8 s9 s10 s11 t3 t4 t5 t6";

fn has(list: &str, tok: &str) -> bool {
    list.split_whitespace().any(|w| w == tok)
}

pub fn align_up(v: u64, align: u64) -> u64 {
    if align <= 1 || v.is_multiple_of(align) {
        v
    } else {
        v.saturating_add(align - (v % align))
    }
}

pub fn format_chain(chain: &[StackFrameStep], irq: u64) -> String {
    let mut parts: Vec<String> = chain
        .iter()
        .map(|s| match (s.raw_frame, s.aligned_frame) {
            (r, a) if r == a => format!("{}({a}B)", s.name),
            (r, a) => format!("{}({r}B->{a}B)", s.name),
        })
        .collect();
    parts.push(format!("IRQ({irq}B)"));
    parts.join(" -> ")
}

pub fn run_llvm_objdump(objdump: &Path, elf: &Path) -> Result<String, CliError> {
    let args = ["-d", "--no-show-raw-insn", "-z", "--demangle"];
    let out = run_cmd_capture(Command::new(objdump).args(args).arg(elf))?;
    if out.success() {
        return Ok(out.stdout);
    }
    let loc = elf.display().to_string();
    let (_, diag) = format_cmd_failure(&out.stderr, &out.stdout, "llvm-objdump failed");
    Err(CliError::config(
        "OBJDUMP_FAILED",
        format!("llvm-objdump rc={} on {loc}: {diag}", out.exit_code),
    )
    .at(loc))
}

pub fn analyze_stack(
    elf: &Path,
    audit: &BinaryAudit,
    tgt: &TargetSpec,
    budget: u64,
    obj: &Path,
) -> Result<StackReport, CliError> {
    let (disasm, loc) = (run_llvm_objdump(obj, elf)?, elf.display().to_string());
    Ok(analyze_stack_from_disasm(audit, &disasm, tgt, budget, &loc))
}

/// Disassemble `elf` with `llvm-objdump` and compute the direct call-graph reachability
/// from the ELF entry point (`_start`) plus per-function non-nop decoded instruction counts.
/// Used by `smoke.elf` reachability enforcement without forbidding semihosting traps or
/// `dyn FnMut` test-callback indirect calls.
pub fn analyze_call_graph_reachability(
    elf: &Path,
    audit: &BinaryAudit,
    tgt: &TargetSpec,
    obj: &Path,
) -> Result<CallGraphReachability, CliError> {
    let (disasm, loc) = (run_llvm_objdump(obj, elf)?, elf.display().to_string());
    Ok(analyze_call_graph_reachability_from_disasm(
        audit, &disasm, tgt, &loc,
    ))
}

struct Insn<'a> {
    addr: u64,
    mn: String,
    rest: &'a str,
    annot: Option<String>,
    raw: &'a str,
}
type TextSec<'a> = (&'a str, Vec<(u64, String)>, Vec<Insn<'a>>);
type NodeMap = BTreeMap<u64, (u64, String, BTreeSet<u64>)>;

fn is_non_function_label(raw: &str) -> bool {
    let head = raw.split('.').next().unwrap_or(raw);
    matches!(head, "$d" | "$t" | "$a" | "$x") || raw.starts_with("$xrv") || raw.starts_with(".L")
}

/// Split a trailing `llvm-objdump` symbol annotation (` <sym>`) using balanced
/// angle brackets so nested demangled generics like `foo<u8, <A as B>::C>` or
/// `fn(u8) -> u8` never split inside the symbol name.
fn split_trailing_angle_annot(code: &str) -> (&str, Option<&str>) {
    let bytes = code.as_bytes();
    if bytes.last() != Some(&b'>') {
        return (code, None);
    }
    let mut depth = 0usize;
    let mut i = bytes.len();
    while i > 0 {
        i -= 1;
        if bytes[i] == b'>' && i > 0 && bytes[i - 1] == b'-' {
            i -= 1;
            continue;
        }
        match bytes[i] {
            b'>' => depth += 1,
            b'<' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    if i > 0 && bytes[i - 1].is_ascii_whitespace() {
                        return (code[..i].trim_end(), Some(&code[i + 1..bytes.len() - 1]));
                    }
                    return (code, None);
                }
            }
            _ => {}
        }
    }
    (code, None)
}

fn parse_text_disasm(text: &str, isa: Isa) -> Vec<TextSec<'_>> {
    let (mut secs, mut cur): (Vec<TextSec<'_>>, Option<TextSec<'_>>) = (Vec::new(), None);
    let cmt = match isa {
        Isa::Thumb2 | Isa::Arm => b'@',
        Isa::Rv32Imac => b'#',
        Isa::AArch64 => b';',
    };
    for line in text.lines() {
        if let Some(nm) = line.strip_prefix("Disassembly of section ") {
            secs.extend(cur.take());
            let n = nm.trim_end_matches(':').trim();
            cur = (n == ".text" || n.starts_with(".text.")).then(|| (n, Vec::new(), Vec::new()));
            continue;
        }
        let Some((_, labels, insns)) = cur.as_mut() else {
            continue;
        };
        let t = line.trim();
        if let Some((a_s, nm)) = t.strip_suffix(">:").and_then(|r| r.split_once(" <"))
            && let Ok(a) = u64::from_str_radix(a_s, 16)
        {
            if !is_non_function_label(nm) {
                let a = if isa.is_arm_family() { a & !1 } else { a };
                labels.push((a, demangle_symbol(nm)));
            }
            continue;
        }
        let Some((a_s, after)) = t.split_once(':') else {
            continue;
        };
        let Ok(addr) = u64::from_str_radix(a_s, 16) else {
            continue;
        };
        let raw = after.trim();
        if raw.is_empty() || raw == "..." {
            continue;
        }
        let b = raw.as_bytes();
        let is_c = |i: usize| {
            b[i - 1].is_ascii_whitespace()
                && (b[i] == b';' || b[i] == cmt || b.get(i..i + 2) == Some(b"//"))
        };
        let code = raw[..(1..b.len()).find(|&i| is_c(i)).unwrap_or(b.len())].trim();
        let (no_a, annot) = match split_trailing_angle_annot(code) {
            (l, Some(r)) => (l, Some(demangle_symbol(r))),
            (l, None) => (l, None),
        };
        let (mn, rest) = no_a.split_once(char::is_whitespace).unwrap_or((no_a, ""));
        if !mn.is_empty() {
            let (mn, rest) = (mn.to_ascii_lowercase(), rest.trim());
            insns.push(Insn {
                addr,
                mn,
                rest,
                annot,
                raw,
            });
        }
    }
    secs.extend(cur);
    secs
}

fn arm_stem(mn: &str) -> (&str, bool) {
    let h = mn.split('.').next().unwrap_or(mn);
    if !has(ARM_STEMS, h) && h.is_ascii() && h.len() >= 3 {
        let (p, s) = h.split_at(h.len() - 2);
        if has(ARM_CONDS, s) && has(ARM_STEMS, p) {
            return (p, s != "al");
        }
    }
    (h, false)
}

fn parse_reg(t: &str, pfx: char, max: u8, aliases: &str, off: u8) -> Option<u8> {
    if let Some(n) = t.strip_prefix(pfx).and_then(|d| d.parse::<u8>().ok())
        && n <= max
    {
        return Some(n);
    }
    aliases
        .split_whitespace()
        .position(|r| r == t)
        .map(|i| i as u8 + off)
}

fn arm_reg(tok: &str) -> Option<u8> {
    let t = tok.trim().trim_end_matches('!').to_ascii_lowercase();
    parse_reg(&t, 'r', 15, "sb sl fp ip sp lr pc", 9)
}

fn is_arm_pc_pop(rest: &str) -> bool {
    let mut it = rest.split(',').map(str::trim);
    let (Some(dst), Some(base), Some(off), None) = (it.next(), it.next(), it.next(), it.next())
    else {
        return false;
    };
    arm_reg(dst) == Some(15)
        && base
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .map(str::trim)
            .filter(|s| !s.ends_with('!'))
            .and_then(arm_reg)
            == Some(13)
        && signed_int(off) == Some(4)
}

fn rv_reg(tok: &str) -> Option<u8> {
    let t = tok.trim().to_ascii_lowercase();
    let t = if t == "fp" { "s0" } else { &t };
    parse_reg(t, 'x', 31, RV_REGS, 0)
}

fn strip_hex(s: &str) -> Option<&str> {
    s.strip_prefix("0x").or_else(|| s.strip_prefix("0X"))
}

fn signed_int(tok: &str) -> Option<i64> {
    let s = tok.trim().trim_start_matches('#').trim();
    let (neg, b) = s
        .strip_prefix('-')
        .map_or((false, s.trim_start_matches('+')), |r| (true, r));
    let (rad, d) = strip_hex(b).map_or((10, b), |h| (16, h));
    let mag = u64::from_str_radix(d.trim(), rad).ok()?;
    if neg {
        i64::try_from(mag).ok()?.checked_neg()
    } else {
        Some(mag as i64)
    }
}

fn branch_target(rest: &str, isa: Isa) -> Option<u64> {
    let last = rest.split(',').next_back()?.trim();
    let a = u64::from_str_radix(strip_hex(last).unwrap_or(last), 16).ok()?;
    Some(if isa.is_arm_family() { a & !1 } else { a })
}

fn is_undecoded_insn(mn: &str) -> bool {
    matches!(
        mn,
        ".word"
            | ".short"
            | ".byte"
            | ".hword"
            | ".long"
            | ".quad"
            | ".2byte"
            | ".4byte"
            | ".inst"
            | ".inst.n"
            | ".inst.w"
            | "<unknown>"
    ) || mn.starts_with("<unknown")
}

fn is_trap(isa: Isa, mn: &str) -> bool {
    match isa {
        Isa::Thumb2 | Isa::Arm => has("udf bkpt svc hlt hvc smc eret", arm_stem(mn).0),
        Isa::AArch64 => has("udf brk hlt svc hvc smc eret eretaa eretab", mn),
        Isa::Rv32Imac => has(
            "unimp c.unimp ebreak c.ebreak ecall mret sret uret dret",
            mn,
        ),
    }
}

fn is_a64_branch(m: &str) -> bool {
    has("b cbz cbnz tbz tbnz", m) || m.starts_with("b.") || m.starts_with("bc.")
}

fn is_direct_branch(isa: Isa, mn: &str) -> bool {
    match isa {
        Isa::Thumb2 | Isa::Arm => matches!(arm_stem(mn).0, "b" | "cbz" | "cbnz" | "bl" | "blx"),
        Isa::AArch64 => is_a64_branch(mn) || mn == "bl",
        Isa::Rv32Imac => {
            matches!(mn, "j" | "c.j" | "tail" | "jal" | "c.jal" | "call") || has(RV32_BR, mn)
        }
    }
}

fn is_hw_float(isa: Isa, mn: &str, rest: &str) -> bool {
    match isa {
        Isa::Thumb2 | Isa::Arm => mn.starts_with('v'),
        Isa::Rv32Imac => {
            let dot_f = mn.starts_with('f') && mn.contains('.');
            has(RV32_FP, mn) || (dot_f && !matches!(mn, "fence.i" | "fence.tso"))
        }
        Isa::AArch64 => {
            let pfx = ["fmax", "fmin", "frint", "fcvt"];
            if has(A64_FP, mn) || pfx.iter().any(|p| mn.starts_with(p)) {
                return true;
            }
            if is_a64_branch(mn) || matches!(mn, "bl" | "adr" | "adrp") {
                return false;
            }
            rest.split([' ', '\t', ',', '{', '}', '[', ']']).any(|tok| {
                let t = tok.trim().to_ascii_lowercase();
                let h = t.split(['.', '/']).next().unwrap_or("");
                let fp = matches!(
                    h.as_bytes().first(),
                    Some(b'v' | b'q' | b'd' | b's' | b'h' | b'b' | b'z')
                );
                matches!(h, "fpcr" | "fpsr") || (fp && h[1..].parse::<u32>().is_ok_and(|n| n <= 31))
            })
        }
    }
}

fn ops3(rest: &str) -> (&str, &str, &str) {
    let mut it = rest.split(',').map(str::trim);
    (
        it.next().unwrap_or(""),
        it.next().unwrap_or(""),
        it.next().unwrap_or(""),
    )
}

fn arm_reglist_has(rest: &str, reg: u8) -> bool {
    let Some((_, body)) = rest.split_once('{') else {
        return false;
    };
    let list = body.split('}').next().unwrap_or(body);
    list.split(',').any(|item| match item.split_once('-') {
        Some((lo, hi)) => match (arm_reg(lo), arm_reg(hi)) {
            (Some(a), Some(b)) => a <= reg && reg <= b,
            _ => false,
        },
        None => arm_reg(item) == Some(reg),
    })
}

fn mask_align(val: i64, is_bic: bool, bits32: bool) -> Option<u64> {
    let cleared = if is_bic {
        u64::try_from(val).ok()?
    } else if bits32 {
        if val < i64::from(i32::MIN) || val > i64::from(u32::MAX) {
            return None;
        }
        u64::from(!(val as u32))
    } else {
        !(val as u64)
    };
    let align = cleared.checked_add(1)?;
    ((2..=4096).contains(&align) && align.is_power_of_two()).then_some(align)
}

fn bfc_align(lsb: &str, width: &str) -> Option<u64> {
    if signed_int(lsb) != Some(0) {
        return None;
    }
    let w = signed_int(width)?;
    (1..=12).contains(&w).then_some(1u64 << w)
}

fn mem_writeback_base(rest: &str) -> Option<&str> {
    if !rest.contains("]!") && !rest.contains("],") {
        return None;
    }
    let (_, after) = rest.split_once('[')?;
    let inside = after.split(']').next()?;
    inside.split(',').next().map(str::trim)
}

fn arm_mov_sp_align(
    insns: &[Insn<'_>],
    idx: usize,
    fn_start: u64,
    reg: u8,
    branch_targets: &HashSet<u64>,
) -> Option<u64> {
    let mut align = 1u64;
    let mut next_addr = insns[idx].addr;
    for prev in insns[idx.saturating_sub(16)..idx].iter().rev() {
        if prev.addr < fn_start || branch_targets.contains(&next_addr) {
            return None;
        }
        next_addr = prev.addr;
        let (st, cond) = arm_stem(&prev.mn);
        let is_br = has("b bl bx blx bxj cbz cbnz tbb tbh", st) || st.starts_with("rfe");
        if cond || st.starts_with("it") || is_br {
            return None;
        }
        let (dst, op1, op2) = ops3(prev.rest);
        if (st == "pop" || st.starts_with("ldm")) && arm_reglist_has(prev.rest, reg) {
            return None;
        }
        if (st.starts_with("ldm") || st.starts_with("stm"))
            && dst.ends_with('!')
            && arm_reg(dst) == Some(reg)
        {
            return None;
        }
        if mem_writeback_base(prev.rest).and_then(arm_reg) == Some(reg) {
            return None;
        }
        let dual_dst = st.starts_with("ldrd")
            || st.starts_with("ldrexd")
            || st.starts_with("umaal")
            || st.starts_with("umull")
            || st.starts_with("smull")
            || st.starts_with("umlal")
            || st.starts_with("smlal");
        if dual_dst && (arm_reg(dst) == Some(reg) || arm_reg(op1) == Some(reg)) {
            return None;
        }
        if has(ARM_NO_DST, st) || arm_reg(dst) != Some(reg) {
            continue;
        }
        match st {
            "bfc" => {
                align = align.max(bfc_align(op1, op2)?);
            }
            "bic" | "bics" | "and" | "ands" => {
                let is_bic = matches!(st, "bic" | "bics");
                let imm = if op2.is_empty() { op1 } else { op2 };
                let a = mask_align(signed_int(imm)?, is_bic, true)?;
                align = align.max(a);
                if !op2.is_empty() {
                    if matches!(arm_reg(op1), Some(7 | 11 | 13)) {
                        return Some(align);
                    }
                    if arm_reg(op1) != Some(reg) {
                        return None;
                    }
                }
            }
            "mov" | "movs" => {
                if matches!(arm_reg(op1), Some(7 | 11 | 13)) {
                    return Some(align);
                }
                return None;
            }
            "sub" | "subs" | "subw" | "add" | "adds" | "addw" => {
                if op2.is_empty() {
                    signed_int(op1)?;
                } else {
                    signed_int(op2)?;
                    if matches!(arm_reg(op1), Some(7 | 11 | 13)) {
                        return Some(align);
                    }
                    if arm_reg(op1) != Some(reg) {
                        return None;
                    }
                }
            }
            _ => return None,
        }
    }
    None
}

fn a64_from_sp(
    insns: &[Insn<'_>],
    idx: usize,
    fn_start: u64,
    reg: &str,
    branch_targets: &HashSet<u64>,
) -> bool {
    let Some(num) = reg.strip_prefix('x') else {
        return false;
    };
    let w_alias = format!("w{num}");
    let mut next_addr = insns[idx].addr;
    for prev in insns[idx.saturating_sub(12)..idx].iter().rev() {
        if prev.addr < fn_start || branch_targets.contains(&next_addr) {
            return false;
        }
        next_addr = prev.addr;
        if is_a64_branch(&prev.mn)
            || matches!(prev.mn.as_str(), "bl" | "ret")
            || has(A64_IND, &prev.mn)
        {
            return false;
        }
        if mem_writeback_base(prev.rest).is_some_and(|b| b.eq_ignore_ascii_case(reg)) {
            return false;
        }
        // Only pure stores (no status/result register) and flag-only comparisons can be skipped;
        // store-exclusives (`stxr*`/`stlxr*`/`stxp`/`stlxp`) and `cas*` write their first operand.
        if has(A64_PURE_STORES, &prev.mn) || has("cmp cmn tst ccmp ccmn", &prev.mn) {
            continue;
        }
        let (dst, op1, op2) = ops3(prev.rest);
        let dst_lc = dst.to_ascii_lowercase();
        let op1_lc = op1.to_ascii_lowercase();
        let dual_dst = prev.mn.starts_with("ldp")
            || prev.mn.starts_with("ldxp")
            || prev.mn.starts_with("ldaxp")
            || prev.mn.starts_with("ldnp")
            || prev.mn.starts_with("casp");
        if dual_dst {
            if dst_lc == reg || dst_lc == w_alias || op1_lc == reg || op1_lc == w_alias {
                return false;
            }
            continue;
        }
        if A64_OP1_ATOMICS.iter().any(|p| prev.mn.starts_with(p)) {
            if op1_lc == reg || op1_lc == w_alias {
                return false;
            }
            continue;
        }
        if dst_lc == w_alias {
            return false;
        }
        if dst_lc != reg {
            continue;
        }
        match prev.mn.as_str() {
            "mov" if op1_lc == "sp" => return true,
            "sub" | "add" if signed_int(op2).is_some() => {
                if op1_lc == "sp" {
                    return true;
                }
                if op1_lc != reg {
                    return false;
                }
            }
            _ => return false,
        }
    }
    false
}

/// Verify static SP adjustment; returns `Some(realign_bytes)` (`1` if none) or `None` if dynamic.
fn check_sp_align(
    isa: Isa,
    insns: &[Insn<'_>],
    idx: usize,
    fn_start: u64,
    branch_targets: &HashSet<u64>,
) -> Option<u64> {
    let i = &insns[idx];
    let (dst, op1, op2) = ops3(i.rest);
    match isa {
        Isa::Thumb2 | Isa::Arm => {
            let st = arm_stem(&i.mn).0;
            if st == "pop" || st.starts_with("ldm") {
                return (!arm_reglist_has(i.rest, 13)).then_some(1);
            }
            if arm_reg(dst) != Some(13) || has(ARM_NO_DST, st) {
                return Some(1);
            }
            match st {
                "sub" | "subs" | "subw" | "add" | "adds" | "addw" => {
                    let ok = if op2.is_empty() {
                        signed_int(op1).is_some()
                    } else {
                        matches!(arm_reg(op1), Some(7 | 11 | 13)) && signed_int(op2).is_some()
                    };
                    ok.then_some(1)
                }
                "bic" | "bics" | "and" | "ands" => {
                    let is_bic = matches!(st, "bic" | "bics");
                    if op2.is_empty() {
                        mask_align(signed_int(op1)?, is_bic, true)
                    } else if arm_reg(op1) == Some(13) {
                        mask_align(signed_int(op2)?, is_bic, true)
                    } else {
                        None
                    }
                }
                "bfc" => bfc_align(op1, op2),
                "mov" | "movs" => match arm_reg(op1) {
                    Some(7 | 11 | 13) => Some(1),
                    Some(reg) => arm_mov_sp_align(insns, idx, fn_start, reg, branch_targets),
                    None => None,
                },
                _ => None,
            }
        }
        Isa::AArch64 => {
            if i.mn.starts_with("st")
                || i.mn.starts_with("ld")
                || has("cmp cmn tst ccmp ccmn", &i.mn)
            {
                return Some(1);
            }
            let d = dst.trim_end_matches('!').to_ascii_lowercase();
            if d == "wsp" {
                return None;
            }
            if d != "sp" {
                return Some(1);
            }
            let is_sp_fp = |s: &str| matches!(s.to_ascii_lowercase().as_str(), "sp" | "fp" | "x29");
            match i.mn.as_str() {
                "sub" | "add" => (is_sp_fp(op1) && signed_int(op2).is_some()).then_some(1),
                "and" => {
                    let align = mask_align(signed_int(op2)?, false, false)?;
                    let src = op1.to_ascii_lowercase();
                    let ok = src == "sp" || a64_from_sp(insns, idx, fn_start, &src, branch_targets);
                    ok.then_some(align)
                }
                "mov" => is_sp_fp(op1).then_some(1),
                _ => None,
            }
        }
        Isa::Rv32Imac => {
            if rv_reg(dst) != Some(2) || has("sw sh sb c.sw c.swsp", &i.mn) || has(RV32_BR, &i.mn) {
                return Some(1);
            }
            match i.mn.as_str() {
                "addi" => {
                    let ok = matches!(rv_reg(op1), Some(2 | 8)) && signed_int(op2).is_some();
                    ok.then_some(1)
                }
                "c.addi" | "c.addi16sp" => {
                    let ok = if op2.is_empty() {
                        signed_int(op1).is_some()
                    } else {
                        matches!(rv_reg(op1), Some(2 | 8)) && signed_int(op2).is_some()
                    };
                    ok.then_some(1)
                }
                "andi" => {
                    if rv_reg(op1) != Some(2) {
                        return None;
                    }
                    mask_align(signed_int(op2)?, false, true)
                }
                "mv" | "c.mv" => matches!(rv_reg(op1), Some(2 | 8)).then_some(1),
                _ => None,
            }
        }
    }
}

fn parse_rv_bo(t: &str) -> Option<(u8, i64)> {
    let par = t.trim().strip_suffix(')').and_then(|s| s.split_once('('));
    let (b, o) = t.split_once(',').or_else(|| par.map(|(o, b)| (b, o)))?;
    let lo = if o.trim().is_empty() {
        0
    } else {
        signed_int(o)?
    };
    Some((rv_reg(b)?, lo))
}

/// Resolve RV32 `jalr`/`jr`: `Some(None)` = `ret`, `Some(Some((addr, is_call)))` = `auipc`+`jalr`, `None` = indirect.
fn resolve_rv32_jalr(
    insns: &[Insn<'_>],
    idx: usize,
    nodes: &NodeMap,
) -> Option<Option<(u64, bool)>> {
    let i = &insns[idx];
    let (rd, base, lo) = match i.mn.as_str() {
        "c.jr" => (0, rv_reg(i.rest)?, 0),
        "c.jalr" => (1, rv_reg(i.rest)?, 0),
        "jr" => {
            let (b, o) = parse_rv_bo(i.rest).or_else(|| Some((rv_reg(i.rest)?, 0)))?;
            (0, b, o)
        }
        "jalr" => {
            let (rd, t) = match i.rest.split_once(',') {
                Some((d, t)) => (rv_reg(d)?, t),
                None => (1, i.rest),
            };
            let (b, o) = parse_rv_bo(t).or_else(|| Some((rv_reg(t)?, 0)))?;
            (rd, b, o)
        }
        _ => return None,
    };
    if rd == 0 && base == 1 && lo == 0 {
        return Some(None);
    }
    for p in insns[idx.saturating_sub(4)..idx].iter().rev() {
        if p.mn == "auipc" {
            if let Some((r, hi)) = p.rest.split_once(',')
                && rv_reg(r) == Some(base)
            {
                let hi_s = ((signed_int(hi)? as u32).wrapping_shl(12) as i32) as i64;
                let t = p.addr.wrapping_add(hi_s as u64).wrapping_add(lo as u64) & 0xFFFF_FFFF;
                return nodes.contains_key(&t).then_some(Some((t, rd != 0)));
            }
        } else if !has(RV32_BR, &p.mn)
            && !has("sw sh sb c.sw c.swsp", &p.mn)
            && p.rest.split(',').next().and_then(rv_reg) == Some(base)
        {
            break;
        }
    }
    None
}

fn owner_of(spans: &[(u64, u64)], addr: u64) -> Option<(u64, u64)> {
    let i = spans.partition_point(|&(s, _)| s <= addr);
    (i > 0)
        .then(|| spans[i - 1])
        .filter(|&(s, e)| addr >= s && addr < e)
}

#[derive(Clone, Copy)]
enum Visit {
    Visiting,
    Done(u64, Option<u64>),
}

struct DfsFrame {
    addr: u64,
    callees: Vec<u64>,
    next_idx: usize,
    best: Option<(u64, u64)>,
}

enum BranchDecode {
    Direct { target: Option<u64>, is_call: bool },
    IndirectCall(&'static str),
    IndirectTransfer(&'static str),
    Return,
    Other,
}

fn decode_branch(isa: Isa, insns: &[Insn<'_>], idx: usize, nodes: &NodeMap) -> BranchDecode {
    let i = &insns[idx];
    let t = branch_target(i.rest, isa);
    match isa {
        Isa::Thumb2 | Isa::Arm => {
            let (st, cond) = arm_stem(&i.mn);
            let f = i.rest.split(',').next().unwrap_or("").trim();
            match st {
                "tbb" | "tbh" | "bxj" => BranchDecode::IndirectTransfer("table branch"),
                s if s.starts_with("rfe") => BranchDecode::IndirectTransfer("rfe"),
                "bx" if arm_reg(f) != Some(14) => BranchDecode::IndirectTransfer("indirect bx"),
                "blx" if arm_reg(f).is_some() => BranchDecode::IndirectCall("indirect blx"),
                "bl" | "blx" => BranchDecode::Direct {
                    target: t,
                    is_call: true,
                },
                "b" | "cbz" | "cbnz" => BranchDecode::Direct {
                    target: t,
                    is_call: false,
                },
                "pop" | "bx" => BranchDecode::Return,
                s if s.starts_with("ldm") => {
                    let pop = !cond
                        && matches!(st, "ldm" | "ldmia" | "ldmfd")
                        && f.ends_with('!')
                        && arm_reg(f) == Some(13);
                    if arm_reglist_has(i.rest, 15) && !pop {
                        BranchDecode::IndirectTransfer("indirect PC load")
                    } else {
                        BranchDecode::Other
                    }
                }
                "ldr" if arm_reg(f) == Some(15) => {
                    if cond || !is_arm_pc_pop(i.rest) {
                        BranchDecode::IndirectTransfer("indirect PC ldr")
                    } else {
                        BranchDecode::Return
                    }
                }
                _ if !has(ARM_NO_DST, st) && arm_reg(f) == Some(15) => {
                    BranchDecode::IndirectTransfer("indirect PC write")
                }
                _ => BranchDecode::Other,
            }
        }
        Isa::AArch64 => match i.mn.as_str() {
            m if has(A64_IND, m) => BranchDecode::IndirectCall("indirect AArch64 call"),
            "ret" => {
                let op = i.rest.trim().to_ascii_lowercase();
                if !op.is_empty() && !matches!(op.as_str(), "lr" | "x30") {
                    BranchDecode::IndirectTransfer("non-LR ret")
                } else {
                    BranchDecode::Return
                }
            }
            "bl" => BranchDecode::Direct {
                target: t,
                is_call: true,
            },
            m if is_a64_branch(m) => BranchDecode::Direct {
                target: t,
                is_call: false,
            },
            _ => BranchDecode::Other,
        },
        Isa::Rv32Imac => match i.mn.as_str() {
            "ret" => BranchDecode::Return,
            "call" | "c.jal" => BranchDecode::Direct {
                target: t,
                is_call: true,
            },
            "jal" => {
                let j = i
                    .rest
                    .split_once(',')
                    .is_some_and(|(d, _)| rv_reg(d) == Some(0));
                BranchDecode::Direct {
                    target: t,
                    is_call: !j,
                }
            }
            m if matches!(m, "j" | "c.j" | "tail") || has(RV32_BR, m) => BranchDecode::Direct {
                target: t,
                is_call: false,
            },
            "jalr" | "c.jalr" | "jr" | "c.jr" => match resolve_rv32_jalr(insns, idx, nodes) {
                Some(None) => BranchDecode::Return,
                Some(Some((dt, is_call))) => BranchDecode::Direct {
                    target: Some(dt),
                    is_call,
                },
                None => BranchDecode::IndirectCall("indirect RV32"),
            },
            _ => BranchDecode::Other,
        },
    }
}

#[derive(Default)]
struct Graph<'a> {
    loc: &'a str,
    nodes: NodeMap,
    sized_nodes: BTreeSet<u64>,
    names: BTreeMap<String, u64>,
    spans: Vec<(u64, u64)>,
    realign: BTreeMap<u64, u64>,
    func_insn_counts: BTreeMap<u64, usize>,
    errors: Vec<Failure>,
}

impl Graph<'_> {
    fn err(&mut self, c: &str, m: String) {
        self.errors.push(Failure::new(c, m).at(self.loc));
    }
    fn ierr(&mut self, c: &str, w: &str, owner: u64, i: &Insn<'_>) {
        let fnm = &self.nodes[&owner].1;
        let m = format!("{w} in `{fnm}` @ 0x{:x}: {}", i.addr, i.raw);
        self.errors.push(Failure::new(c, m).at(self.loc));
    }
    fn add_node(&mut self, addr: u64, end: u64, name: &str, elf_sized: bool) {
        self.names.entry(name.into()).or_insert(addr);
        let already_sized = self.sized_nodes.contains(&addr);
        let e = self
            .nodes
            .entry(addr)
            .or_insert_with(|| (end, name.into(), BTreeSet::new()));
        if elf_sized {
            if !already_sized || end > e.0 {
                e.0 = end;
            }
            self.sized_nodes.insert(addr);
        } else if !already_sized && (e.0 <= addr || end > e.0) {
            e.0 = end;
        }
        if name == "_start" {
            e.1 = "_start".into();
        }
    }
    fn edge_inner(
        &mut self,
        tgt: Option<u64>,
        call: bool,
        span: (u64, u64),
        i: &Insn<'_>,
        strict: bool,
    ) {
        let annot = i.annot.as_deref().and_then(|a| self.names.get(a).copied());
        let Some(t) = tgt.or(annot) else {
            if strict && call {
                self.ierr("UNRESOLVED_CALL_TARGET", "unresolved call", span.0, i);
            }
            return;
        };
        if !call && t >= span.0 && t < span.1 {
            return;
        }
        let owned = owner_of(&self.spans, t).map(|(c, _)| c);
        if let Some(c) = self.nodes.contains_key(&t).then_some(t).or(owned) {
            if (c != span.0 || call)
                && let Some(n) = self.nodes.get_mut(&span.0)
            {
                n.2.insert(c);
            }
        } else if strict {
            let w = format!("unresolved 0x{t:x}");
            self.ierr("UNRESOLVED_CALL_TARGET", &w, span.0, i);
        }
    }
    fn edge(&mut self, tgt: Option<u64>, call: bool, span: (u64, u64), i: &Insn<'_>) {
        self.edge_inner(tgt, call, span, i, true);
    }
    fn count_insn(&mut self, owner: u64, mn: &str) {
        if !matches!(mn, "nop" | "nop.w" | "c.nop") {
            *self.func_insn_counts.entry(owner).or_insert(0) += 1;
        }
    }
    fn trace_insn_for_reachability(
        &mut self,
        isa: Isa,
        insns: &[Insn<'_>],
        idx: usize,
        span: (u64, u64),
    ) {
        let (i, o) = (&insns[idx], span.0);
        self.count_insn(o, &i.mn);
        if let BranchDecode::Direct { target, is_call } =
            decode_branch(isa, insns, idx, &self.nodes)
        {
            self.edge_inner(target, is_call, span, i, false);
        }
    }
    fn audit_insn(
        &mut self,
        isa: Isa,
        insns: &[Insn<'_>],
        idx: usize,
        span: (u64, u64),
        branch_targets: &HashSet<u64>,
    ) {
        let (i, o) = (&insns[idx], span.0);
        self.count_insn(o, &i.mn);
        if is_trap(isa, &i.mn) {
            self.ierr("FORBIDDEN_TRAP_INSN", "trap", o, i);
        }
        if is_hw_float(isa, &i.mn, i.rest) {
            self.ierr("FORBIDDEN_HW_FLOAT_INSN", "HW FP/NEON", o, i);
        }
        match check_sp_align(isa, insns, idx, o, branch_targets) {
            Some(align) if align > 1 => {
                let entry = self.realign.entry(o).or_insert(0);
                *entry = (*entry).max(align);
            }
            Some(_) => {}
            None => self.ierr("DYNAMIC_SP_ADJUSTMENT", "dynamic SP", o, i),
        }
        match decode_branch(isa, insns, idx, &self.nodes) {
            BranchDecode::Direct { target, is_call } => self.edge(target, is_call, span, i),
            BranchDecode::IndirectCall(w) => self.ierr("INDIRECT_CALL", w, o, i),
            BranchDecode::IndirectTransfer(w) => self.ierr("INDIRECT_CONTROL_TRANSFER", w, o, i),
            BranchDecode::Return | BranchDecode::Other => {}
        }
    }
}

struct EntryResolution {
    root: Option<u64>,
    root_name: Option<String>,
    entry_addr: u64,
    entry_matches_start: bool,
}

fn populate_graph_from_disasm<'a>(
    audit: &BinaryAudit,
    disasm: &str,
    tgt: &TargetSpec,
    loc: &'a str,
    strict: bool,
) -> (Graph<'a>, EntryResolution) {
    let isa = tgt.isa;
    let mut g = Graph {
        loc,
        ..Default::default()
    };
    if strict && !audit.stack_sizes_present {
        let m = format!("{} missing `.stack_sizes`", tgt.triple);
        g.err("MISSING_STACK_SIZES_SECTION", m);
    }
    for f in &audit.functions {
        if f.section == ".text" || f.section.starts_with(".text.") {
            g.add_node(
                f.addr,
                f.addr.saturating_add(f.size),
                &f.demangled,
                f.size > 0,
            );
        }
    }
    let text_secs = parse_text_disasm(disasm, isa);
    let total_insns: usize = text_secs.iter().map(|(_, _, insns)| insns.len()).sum();
    let expect_disasm = !audit.functions.is_empty()
        || !audit.stack_sizes.is_empty()
        || audit.rom_bytes > 0
        || audit
            .map_syms
            .keys()
            .any(|s| s == ".text" || s.starts_with(".text."));
    if strict && expect_disasm && (text_secs.is_empty() || total_insns == 0) {
        let m = format!(
            "{} llvm-objdump yielded {} `.text` section(s) and {} instruction(s)",
            tgt.triple,
            text_secs.len(),
            total_insns
        );
        g.err("OBJDUMP_EMPTY_DISASM", m);
    }
    for (_, labels, insns) in &text_secs {
        let sec_end = insns.last().map(|x| x.addr.saturating_add(4));
        for (i, (addr, name)) in labels.iter().enumerate() {
            let next = labels.get(i + 1).map(|(a, _)| *a).or(sec_end);
            g.add_node(*addr, next.unwrap_or(addr.saturating_add(4)), name, false);
        }
    }
    let sorted: Vec<u64> = g.nodes.keys().copied().collect();
    for (i, &a) in sorted.iter().enumerate() {
        if let Some(n) = g.nodes.get_mut(&a)
            && n.0 <= a
        {
            n.0 = sorted.get(i + 1).copied().unwrap_or(u64::MAX);
        }
    }
    g.spans = sorted.iter().map(|&s| (s, g.nodes[&s].0)).collect();

    for (sec_name, _, insns) in &text_secs {
        let maps = audit.map_syms.get(*sec_name);
        let is_data = |addr: u64| {
            maps.is_some_and(|m| {
                let p = m.partition_point(|(a, _)| *a <= addr);
                p > 0 && m[p - 1].1
            })
        };
        let mut fn_targets: BTreeMap<u64, HashSet<u64>> = BTreeMap::new();
        if strict {
            for i in insns {
                if is_data(i.addr) || is_undecoded_insn(&i.mn) || !is_direct_branch(isa, &i.mn) {
                    continue;
                }
                if let Some(span) = owner_of(&g.spans, i.addr)
                    && let Some(t) = branch_target(i.rest, isa)
                    && t >= span.0
                    && t < span.1
                {
                    fn_targets.entry(span.0).or_default().insert(t);
                }
            }
        }
        let empty_targets = HashSet::new();
        for (idx, i) in insns.iter().enumerate() {
            if is_data(i.addr) {
                continue;
            }
            if is_undecoded_insn(&i.mn) {
                if strict {
                    match owner_of(&g.spans, i.addr) {
                        Some(span) => g.ierr(
                            "UNDECODED_TEXT_INSN",
                            "undecoded insn outside $d",
                            span.0,
                            i,
                        ),
                        None => g.err(
                            "UNDECODED_TEXT_INSN",
                            format!("undecoded insn in `{sec_name}` @ 0x{:x}: {}", i.addr, i.raw),
                        ),
                    }
                }
                continue;
            }
            match owner_of(&g.spans, i.addr) {
                Some(span) => {
                    if strict {
                        let targets = fn_targets.get(&span.0).unwrap_or(&empty_targets);
                        g.audit_insn(isa, insns, idx, span, targets);
                    } else {
                        g.trace_insn_for_reachability(isa, insns, idx, span);
                    }
                }
                None if strict && !matches!(i.mn.as_str(), "nop" | "nop.w" | "c.nop") => {
                    g.err(
                        "UNMAPPED_TEXT_INSN",
                        format!("unmapped insn in `{sec_name}` @ 0x{:x}: {}", i.addr, i.raw),
                    );
                }
                None => {}
            }
        }
    }

    let entry_addr = if isa.is_arm_family() {
        audit.entry & !1
    } else {
        audit.entry
    };
    let root = if audit.entry != 0 {
        g.nodes.contains_key(&entry_addr).then_some(entry_addr)
    } else if g.nodes.contains_key(&0) {
        Some(0)
    } else {
        g.names.get("_start").copied()
    };
    let root_name = root.and_then(|a| g.nodes.get(&a).map(|n| n.1.clone()));
    let entry_matches_start = root.is_some_and(|a| {
        g.nodes.get(&a).is_some_and(|n| n.1 == "_start")
            && g.names.get("_start").copied() == Some(a)
    });
    (
        g,
        EntryResolution {
            root,
            root_name,
            entry_addr,
            entry_matches_start,
        },
    )
}

pub fn analyze_call_graph_reachability_from_disasm(
    audit: &BinaryAudit,
    disasm: &str,
    tgt: &TargetSpec,
    loc: &str,
) -> CallGraphReachability {
    let (g, entry) = populate_graph_from_disasm(audit, disasm, tgt, loc, false);
    let mut reachable_addrs = BTreeSet::new();
    if entry.entry_matches_start
        && let Some(root_addr) = entry.root
    {
        let mut work = vec![root_addr];
        while let Some(u) = work.pop() {
            if !reachable_addrs.insert(u) {
                continue;
            }
            if let Some((_, _, callees)) = g.nodes.get(&u) {
                for &v in callees {
                    if !reachable_addrs.contains(&v) {
                        work.push(v);
                    }
                }
            }
        }
    }
    CallGraphReachability {
        root_addr: entry.root,
        root_name: entry.root_name,
        entry_matches_start: entry.entry_matches_start,
        reachable_addrs,
        func_insn_counts: g.func_insn_counts,
    }
}

pub fn analyze_stack_from_disasm(
    audit: &BinaryAudit,
    disasm: &str,
    tgt: &TargetSpec,
    budget: u64,
    loc: &str,
) -> StackReport {
    let isa = tgt.isa;
    let (mut g, entry) = populate_graph_from_disasm(audit, disasm, tgt, loc, true);
    let root = entry.root;
    let entry_addr = entry.entry_addr;
    let (mut call_bytes, mut worst_chain, mut reachable_addrs) =
        (0u64, Vec::new(), BTreeSet::new());
    if let Some(root_addr) = root {
        let align = isa.abi_align();
        let realign = std::mem::take(&mut g.realign);
        let frame_of = |a: u64| {
            let raw = audit.stack_sizes.get(&a).copied().unwrap_or(0);
            let extra = realign.get(&a).copied().unwrap_or(0).saturating_sub(align);
            (raw, align_up(raw, align).saturating_add(extra))
        };
        let mut visit: BTreeMap<u64, Visit> = BTreeMap::new();
        let mut active: Vec<u64> = Vec::new();
        let mut stack: Vec<DfsFrame> = Vec::new();
        let mut cyclic = false;

        let enter = |u: u64,
                     g: &mut Graph<'_>,
                     visit: &mut BTreeMap<u64, Visit>,
                     active: &mut Vec<u64>,
                     stack: &mut Vec<DfsFrame>| {
            if !audit.stack_sizes.contains_key(&u) {
                let m = format!("`{}` @ 0x{u:x} missing `.stack_sizes`", g.nodes[&u].1);
                g.err("MISSING_STACK_SIZE", m);
            }
            visit.insert(u, Visit::Visiting);
            active.push(u);
            let callees = g.nodes[&u].2.iter().copied().collect();
            stack.push(DfsFrame {
                addr: u,
                callees,
                next_idx: 0,
                best: None,
            });
        };

        enter(root_addr, &mut g, &mut visit, &mut active, &mut stack);
        while let Some(next_callee) = stack
            .last()
            .map(|top| top.callees.get(top.next_idx).copied())
        {
            if let Some(v) = next_callee {
                match visit.get(&v).copied() {
                    Some(Visit::Done(v_peak, _)) => {
                        if let Some(top) = stack.last_mut() {
                            if top.best.is_none_or(|(_, bp)| v_peak >= bp) {
                                top.best = Some((v, v_peak));
                            }
                            top.next_idx += 1;
                        }
                    }
                    Some(Visit::Visiting) => {
                        let pos = active.iter().position(|&a| a == v).unwrap_or(0);
                        let mut ns: Vec<&str> = active[pos..]
                            .iter()
                            .map(|a| g.nodes[a].1.as_str())
                            .collect();
                        ns.push(g.nodes[&v].1.as_str());
                        let m = format!("recursion cycle: {}", ns.join(" -> "));
                        g.err("STACK_RECURSION_CYCLE", m);
                        cyclic = true;
                        if let Some(top) = stack.last_mut() {
                            top.next_idx += 1;
                        }
                    }
                    None => {
                        enter(v, &mut g, &mut visit, &mut active, &mut stack);
                    }
                }
            } else {
                let Some(done) = stack.pop() else {
                    break;
                };
                active.pop();
                let (_, frame) = frame_of(done.addr);
                let (best_child, best_peak) = match done.best {
                    Some((c, p)) => (Some(c), p),
                    None => (None, 0),
                };
                visit.insert(
                    done.addr,
                    Visit::Done(frame.saturating_add(best_peak), best_child),
                );
            }
        }
        reachable_addrs = visit.keys().copied().collect();

        if !cyclic {
            if let Some(Visit::Done(peak, _)) = visit.get(&root_addr).copied() {
                call_bytes = peak;
            }
            let mut cur = Some(root_addr);
            while let Some(addr) = cur {
                let (raw_frame, aligned_frame) = frame_of(addr);
                let name = g.nodes[&addr].1.clone();
                worst_chain.push(StackFrameStep {
                    addr,
                    name,
                    raw_frame,
                    aligned_frame,
                });
                cur = match visit.get(&addr).copied() {
                    Some(Visit::Done(_, next)) => next,
                    _ => None,
                };
            }
        }
    } else {
        let m = if audit.entry != 0 {
            format!(
                "ELF entry 0x{entry_addr:x} (raw 0x{:x}) missing in `.text`",
                audit.entry
            )
        } else {
            "ELF entry is 0x0 and neither 0x0 nor `_start` found in `.text`".to_string()
        };
        g.err("MISSING_ENTRY_ROOT", m);
    }
    let total_bytes = call_bytes.saturating_add(tgt.irq_reserve);
    if !worst_chain.is_empty() && total_bytes > budget {
        let (ex, cs) = (
            total_bytes - budget,
            format_chain(&worst_chain, tgt.irq_reserve),
        );
        let (tr, irq) = (tgt.triple, tgt.irq_reserve);
        let m = format!(
            "{tr} stack {total_bytes} B (call={call_bytes} B + IRQ={irq} B) exceeds {budget} B by +{ex} B: {cs}"
        );
        g.err("STACK_BUDGET_EXCEEDED", m);
    }
    let reachability = CallGraphReachability {
        root_addr: root,
        root_name: entry.root_name,
        entry_matches_start: entry.entry_matches_start,
        reachable_addrs,
        func_insn_counts: g.func_insn_counts,
    };
    StackReport {
        ok: g.errors.is_empty(),
        call_bytes,
        irq_reserve: tgt.irq_reserve,
        total_bytes,
        budget,
        worst_chain,
        reachability,
        errors: g.errors,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::binary::tests::{Elf32Opts, build_elf32};
    use crate::binary::{FunctionSym, audit_elf_bytes};
    use crate::targets::find_target;
    use object::elf;

    fn make_audit(
        target: &'static TargetSpec,
        entry: u64,
        funcs: &[(&str, u64, u64, Option<u64>)],
    ) -> BinaryAudit {
        let (mut functions, mut stack_sizes) = (Vec::new(), BTreeMap::new());
        for &(name, addr, size, frame) in funcs {
            functions.push(FunctionSym {
                addr,
                size,
                demangled: name.into(),
                section: ".text".into(),
            });
            if let Some(sz) = frame {
                stack_sizes.insert(addr, sz);
            }
        }
        BinaryAudit {
            target,
            entry,
            rom_bytes: 256,
            data_bytes: 0,
            bss_bytes: 0,
            functions,
            map_syms: BTreeMap::new(),
            stack_sizes,
            stack_sizes_present: true,
            errors: Vec::new(),
        }
    }

    #[test]
    fn dag_worst_case_stack_and_budget_exceeded_diagnostic_aarch64() {
        let t = find_target("aarch64-unknown-none-softfloat").unwrap();
        let a = make_audit(
            t,
            0x4000_0100,
            &[
                ("_start", 0x4000_0100, 0x10, Some(16)),
                ("heavy", 0x4000_0110, 0x10, Some(4048)),
                ("light", 0x4000_0120, 0x08, Some(128)),
                ("leaf", 0x4000_0130, 0x08, Some(0)),
            ],
        );
        let d = r#"Disassembly of section .text:
0000000040000100 <_start>:
40000100:	stp x29, x30, [sp, #-0x10]!
40000104:	bl 0x40000120 <light>
40000108:	bl 0x40000110 <heavy>
4000010c:	ret
0000000040000110 <heavy>:
40000110:	sub sp, sp, #0x1, lsl #0xc
40000114:	bl 0x40000130 <leaf>
40000118:	add sp, sp, #0x1, lsl #0xc
4000011c:	ret
0000000040000120 <light>:
40000120:	sub sp, sp, #0x80
40000124:	ret
0000000040000130 <leaf>:
40000130:	ret
"#;
        let r = analyze_stack_from_disasm(&a, d, t, 4096, "audit.elf");
        assert!(!r.ok && r.call_bytes == 4064 && r.irq_reserve == 272 && r.total_bytes == 4336);
        assert_eq!(r.errors[0].code, "STACK_BUDGET_EXCEEDED");
        assert!(r.errors[0].message.contains("+240 B"));
        assert!(
            r.errors[0]
                .message
                .contains("_start(16B) -> heavy(4048B) -> leaf(0B) -> IRQ(272B)")
        );
        assert!(analyze_stack_from_disasm(&a, d, t, 4400, "audit.elf").ok);
    }

    #[test]
    fn detects_mutual_recursion_and_forbidden_arm_instructions() {
        let t = find_target("thumbv7em-none-eabihf").unwrap();
        let a = make_audit(
            t,
            0x100,
            &[
                ("_start", 0x100, 8, Some(8)),
                ("alpha", 0x108, 8, Some(16)),
                ("beta", 0x110, 8, Some(16)),
            ],
        );
        let cyc = r#"Disassembly of section .text:
00000100 <_start>:
 100:	bl 0x108 <alpha> @ imm
 104:	bx lr
00000108 <alpha>:
 108:	bl 0x110 <beta>
 10c:	bx lr
00000110 <beta>:
 110:	b.w 0x108 <alpha>
"#;
        assert!(
            analyze_stack_from_disasm(&a, cyc, t, 4096, "a.elf")
                .errors
                .iter()
                .any(|e| e.code == "STACK_RECURSION_CYCLE")
        );

        let a2 = make_audit(t, 0x100, &[("_start", 0x100, 0x20, Some(16))]);
        let bad = r#"Disassembly of section .text:
00000100 <_start>:
 100:	blx r0
 104:	vadd.f32 s0, s0, s1
 108:	udf #0
 10c:	sub sp, sp, r1
 110:	bx lr
"#;
        let stack_res = analyze_stack_from_disasm(&a2, bad, t, 4096, "a.elf");
        let codes: BTreeSet<&str> = stack_res.errors.iter().map(|e| e.code.as_str()).collect();
        for c in [
            "INDIRECT_CALL",
            "FORBIDDEN_HW_FLOAT_INSN",
            "FORBIDDEN_TRAP_INSN",
            "DYNAMIC_SP_ADJUSTMENT",
        ] {
            assert!(codes.contains(c), "missing {c}");
        }
    }

    #[test]
    fn rejects_undecoded_text_outside_literal_pool_and_allows_mapped_data() {
        let t = find_target("thumbv7em-none-eabihf").unwrap();
        let a = make_audit(t, 0x100, &[("_start", 0x100, 0x10, Some(8))]);
        let bad_word = "Disassembly of section .text:\n00000100 <_start>:\n 100:\t.word 0xdeadbeef\n 104:\t<unknown>\n 108:\tbx lr\n";
        let r = analyze_stack_from_disasm(&a, bad_word, t, 4096, "a.elf");
        let undecoded_count = r
            .errors
            .iter()
            .filter(|e| e.code == "UNDECODED_TEXT_INSN")
            .count();
        assert_eq!(undecoded_count, 2);

        let mut mapped = make_audit(t, 0x100, &[("_start", 0x100, 0x10, Some(8))]);
        mapped
            .map_syms
            .insert(".text".into(), vec![(0x100, false), (0x104, true)]);
        let lit = "Disassembly of section .text:\n00000100 <_start>:\n 100:\tbx lr\n 104:\t.word 0x20000000\n";
        assert!(analyze_stack_from_disasm(&mapped, lit, t, 4096, "a.elf").ok);
    }

    #[test]
    fn rv32_direct_calls_far_auipc_and_indirect_jalr_work() {
        let t = find_target("riscv32imac-unknown-none-elf").unwrap();
        let a = make_audit(
            t,
            0x8000_0100,
            &[
                ("_start", 0x8000_0100, 0x10, Some(16)),
                ("callee", 0x8000_0110, 0x10, Some(32)),
            ],
        );
        let ok_d = r#"Disassembly of section .text:
80000100 <_start>:
80000100:	addi sp, sp, -16
80000104:	auipc ra, 0x0
80000108:	jalr 12(ra)
8000010c:	ret
80000110 <callee>:
80000110:	addi sp, sp, -32
80000114:	addi sp, sp, 32
80000118:	ret
"#;
        let ok = analyze_stack_from_disasm(&a, ok_d, t, 4096, "rv32.elf");
        assert!(ok.ok);
        assert_eq!(ok.call_bytes, 48);
        assert_eq!(ok.total_bytes, 192);
        let bad_d = r#"Disassembly of section .text:
80000100 <_start>:
80000100:	jalr ra, 0(a0)
80000104:	ret
"#;
        assert!(
            analyze_stack_from_disasm(&a, bad_d, t, 4096, "rv32.elf")
                .errors
                .iter()
                .any(|e| e.code == "INDIRECT_CALL")
        );
    }

    #[test]
    fn rv32_jalr_zero_offset_bare_register_and_ret_work() {
        let t = find_target("riscv32imac-unknown-none-elf").unwrap();
        let a = make_audit(
            t,
            0x8000_0100,
            &[
                ("_start", 0x8000_0100, 0x10, Some(16)),
                ("callee", 0x8000_1104, 0x10, Some(32)),
            ],
        );
        let ok_d = r#"Disassembly of section .text:
80000100 <_start>:
80000100:	addi sp, sp, -16
80000104:	auipc t1, 0x1
80000108:	jalr t1
8000010c:	jalr zero, ra
80001104 <callee>:
80001104:	addi sp, sp, -32
80001108:	addi sp, sp, 32
8000110c:	jalr zero, ra
"#;
        let ok = analyze_stack_from_disasm(&a, ok_d, t, 4096, "rv32.elf");
        assert!(ok.ok, "unexpected errors: {:?}", ok.errors);
        assert_eq!(ok.call_bytes, 48);
        assert_eq!(ok.total_bytes, 192);

        let bad_d = r#"Disassembly of section .text:
80000100 <_start>:
80000100:	jalr t1
80000104:	jalr zero, ra
"#;
        assert!(
            analyze_stack_from_disasm(&a, bad_d, t, 4096, "rv32.elf")
                .errors
                .iter()
                .any(|e| e.code == "INDIRECT_CALL")
        );
    }

    #[test]
    fn thumb2_static_realign_and_fp_epilogue_backwalk_add_slack() {
        let tgt = find_target("thumbv7em-none-eabihf").unwrap();
        let audit = make_audit(
            tgt,
            0x2400,
            &[
                ("_start", 0x2400, 0x0c, Some(8)),
                ("exercise_bus", 0x2410, 0x40, Some(2432)),
                ("audit_transports", 0x2f30, 0x60, Some(1400)),
            ],
        );
        let disasm = r#"Disassembly of section .text:
00002400 <_start>:
 2400:	bl 0x2410 <exercise_bus>
 2404:	bl 0x2f30 <audit_transports>
 2408:	bx lr
00002410 <exercise_bus>:
 2410:	push {r4, r5, r6, r7, lr}
 2412:	add r7, sp, #0xc
 2414:	subw sp, sp, #0x95c
 2418:	mov r4, sp
 241a:	bfc r4, #0, #6
 241e:	mov sp, r4
 2422:	sub.w r4, r7, #0x1c
 2426:	mov sp, r4
 2428:	pop {r4, r5, r6, r7, pc}
00002f30 <audit_transports>:
 2f30:	push {r4, r5, r6, r7, lr}
 2f32:	sub.w r4, r7, #0x1c
 2f36:	str.w r5, [sp, #0x51c]
 2f3a:	str r0, [sp, #0x3ec]
 2f3c:	str r0, [sp, #0x278]
 2f3e:	ldrb.w r0, [sp, #0x26c]
 2f42:	clz r0, r0
 2f46:	lsrs r0, r0, #0x5
 2f48:	str r0, [sp, #0x1fc]
 2f4a:	add r0, sp, #0x1fc
 2f4c:	mov sp, r4
 2f4e:	pop {r4, r5, r6, r7, pc}
"#;
        let rep = analyze_stack_from_disasm(&audit, disasm, tgt, 4096, "thumb.elf");
        assert!(rep.ok, "unexpected errors: {:?}", rep.errors);
        assert!(rep.errors.is_empty());
        assert_eq!(rep.call_bytes, 8 + 2488);
        assert_eq!(rep.worst_chain[1].raw_frame, 2432);
        assert_eq!(rep.worst_chain[1].aligned_frame, 2488);
    }

    #[test]
    fn arm32_ldm_stmib_bfc_and_cond_sub_pass_with_slack() {
        let tgt = find_target("armv7r-none-eabihf").unwrap();
        let audit = make_audit(
            tgt,
            0x3100,
            &[
                ("_start", 0x3100, 0x0c, Some(8)),
                ("exercise_bus", 0x3220, 0x40, Some(2496)),
            ],
        );
        let disasm = r#"Disassembly of section .text:
00003100 <_start>:
 3100:	bl 0x3220 <exercise_bus>
 3104:	bx lr
00003220 <exercise_bus>:
 3220:	add r11, sp, #28
 3224:	sub sp, sp, #2048
 3228:	bfc sp, #0, #6
 322c:	ldm sp, {r7, r10}
 3230:	stmib sp, {r6, r9}
 3234:	stmib sp, {r1, lr}
 3238:	subne sp, r11, #28
 323c:	mov sp, r11
 3240:	pop {r4, r5, r11, pc}
"#;
        let rep = analyze_stack_from_disasm(&audit, disasm, tgt, 4096, "arm.elf");
        assert!(rep.ok, "unexpected errors: {:?}", rep.errors);
        assert!(rep.errors.is_empty());
        assert_eq!(rep.call_bytes, 8 + 2552);
        assert_eq!(rep.worst_chain[1].raw_frame, 2496);
        assert_eq!(rep.worst_chain[1].aligned_frame, 2552);
    }

    #[test]
    fn aarch64_and_rv32_realign_add_48b_slack_and_allow_cmp_wsp() {
        let a64 = find_target("aarch64-unknown-none-softfloat").unwrap();
        let a64_audit = make_audit(
            a64,
            0x4000_2ba0,
            &[("_start", 0x4000_2ba0, 0x40, Some(2560))],
        );
        let a64_disasm = r#"Disassembly of section .text:
0000000040002ba0 <_start>:
40002ba0:	stp x29, x30, [sp, #-0x50]!
40002ba4:	sub x9, sp, #0x9b0
40002ba8:	str x28, [sp, #0x10]
40002bac:	mov x29, sp
40002bb0:	stp x24, x23, [sp, #0x20]
40002bb4:	stp x22, x21, [sp, #0x30]
40002bb8:	stp x20, x19, [sp, #0x40]
40002bbc:	and sp, x9, #0xffffffffffffffc0
40002bc0:	cmp wsp, #0
40002bc4:	mov sp, x29
40002bc8:	ret
"#;
        let a64_rep = analyze_stack_from_disasm(&a64_audit, a64_disasm, a64, 4096, "a64.elf");
        assert!(a64_rep.ok, "unexpected errors: {:?}", a64_rep.errors);
        assert_eq!(a64_rep.call_bytes, 2608);
        assert_eq!(a64_rep.worst_chain[0].raw_frame, 2560);
        assert_eq!(a64_rep.worst_chain[0].aligned_frame, 2608);

        let rv = find_target("riscv32imac-unknown-none-elf").unwrap();
        let rv_audit = make_audit(
            rv,
            0x8000_2a40,
            &[("_start", 0x8000_2a40, 0x30, Some(2432))],
        );
        let rv_disasm = r#"Disassembly of section .text:
80002a40 <_start>:
80002a40:	addi sp, sp, -0x7f0
80002a44:	addi sp, sp, -0x190
80002a48:	andi sp, sp, -0x40
80002a4c:	addi sp, s0, -0x7f0
80002a50:	ret
"#;
        let rv_rep = analyze_stack_from_disasm(&rv_audit, rv_disasm, rv, 4096, "rv.elf");
        assert!(rv_rep.ok, "unexpected errors: {:?}", rv_rep.errors);
        assert_eq!(rv_rep.call_bytes, 2480);
        assert_eq!(rv_rep.worst_chain[0].raw_frame, 2432);
        assert_eq!(rv_rep.worst_chain[0].aligned_frame, 2480);
    }

    #[test]
    fn four_isa_fail_closed_dynamic_sp_and_ldmib_pc_negatives() {
        let arm = find_target("armv7r-none-eabihf").unwrap();
        let arm_cases = [
            ("ldm sp, {sp}", "DYNAMIC_SP_ADJUSTMENT"),
            ("ldm r0, {r4, sp}", "DYNAMIC_SP_ADJUSTMENT"),
            ("pop {sp}", "DYNAMIC_SP_ADJUSTMENT"),
            ("ldmib sp, {r0, pc}", "INDIRECT_CONTROL_TRANSFER"),
            ("bfc sp, #1, #6", "DYNAMIC_SP_ADJUSTMENT"),
            ("sub sp, r0, #16", "DYNAMIC_SP_ADJUSTMENT"),
            ("mov sp, r4", "DYNAMIC_SP_ADJUSTMENT"),
        ];
        for (insn, expected_code) in arm_cases {
            let audit = make_audit(arm, 0x100, &[("_start", 0x100, 0x20, Some(16))]);
            let disasm = format!(
                "Disassembly of section .text:\n00000100 <_start>:\n 100:\t{insn}\n 104:\tbx lr\n"
            );
            let rep = analyze_stack_from_disasm(&audit, &disasm, arm, 4096, "arm.elf");
            assert!(
                rep.errors.iter().any(|e| e.code == expected_code),
                "ARM `{insn}` missed {expected_code}: {:?}",
                rep.errors
            );
        }

        let thumb = find_target("thumbv7em-none-eabihf").unwrap();
        let clobber_audit = make_audit(
            thumb,
            0x100,
            &[
                ("_start", 0x100, 0x20, Some(16)),
                ("f", 0x120, 0x08, Some(8)),
            ],
        );
        let clobbered = r#"Disassembly of section .text:
00000100 <_start>:
 100:	mov r4, sp
 102:	bfc r4, #0, #6
 106:	ldr r4, [r0]
 108:	mov sp, r4
 10a:	bx lr
"#;
        let rep_clobber =
            analyze_stack_from_disasm(&clobber_audit, clobbered, thumb, 4096, "thumb.elf");
        assert!(
            rep_clobber
                .errors
                .iter()
                .any(|e| e.code == "DYNAMIC_SP_ADJUSTMENT")
        );

        let post_call = r#"Disassembly of section .text:
00000100 <_start>:
 100:	sub.w r4, r7, #0x1c
 104:	bl 0x120 <f>
 108:	mov sp, r4
 10a:	bx lr
00000120 <f>:
 120:	bx lr
"#;
        let rep_call =
            analyze_stack_from_disasm(&clobber_audit, post_call, thumb, 4096, "thumb.elf");
        assert!(
            rep_call
                .errors
                .iter()
                .any(|e| e.code == "DYNAMIC_SP_ADJUSTMENT")
        );

        let a64 = find_target("aarch64-unknown-none-softfloat").unwrap();
        for insn in [
            "sub sp, x0, #0x10",
            "and sp, x0, #0xffffffffffffffc0",
            "and sp, sp, #0",
            "add wsp, wsp, #0x10",
        ] {
            let audit = make_audit(a64, 0x4000_0100, &[("_start", 0x4000_0100, 0x10, Some(16))]);
            let disasm = format!(
                "Disassembly of section .text:\n0000000040000100 <_start>:\n40000100:\t{insn}\n40000104:\tret\n"
            );
            let rep = analyze_stack_from_disasm(&audit, &disasm, a64, 4096, "a64.elf");
            assert!(
                rep.errors.iter().any(|e| e.code == "DYNAMIC_SP_ADJUSTMENT"),
                "AArch64 `{insn}` missed DYNAMIC_SP_ADJUSTMENT: {:?}",
                rep.errors
            );
        }

        let rv = find_target("riscv32imac-unknown-none-elf").unwrap();
        for insn in ["addi sp, a0, -16", "andi sp, sp, 0", "sub sp, sp, a1"] {
            let audit = make_audit(rv, 0x8000_0100, &[("_start", 0x8000_0100, 0x10, Some(16))]);
            let disasm = format!(
                "Disassembly of section .text:\n80000100 <_start>:\n80000100:\t{insn}\n80000104:\tret\n"
            );
            let rep = analyze_stack_from_disasm(&audit, &disasm, rv, 4096, "rv.elf");
            assert!(
                rep.errors.iter().any(|e| e.code == "DYNAMIC_SP_ADJUSTMENT"),
                "RV32 `{insn}` missed DYNAMIC_SP_ADJUSTMENT: {:?}",
                rep.errors
            );
        }
    }

    #[test]
    fn backwalk_rejects_a64_store_exclusive_arm_dual_dst_and_cfg_join_targets() {
        // 1. AArch64 store-exclusive and atomic instructions that write their tracked register.
        let a64 = find_target("aarch64-unknown-none-softfloat").unwrap();
        let a64_audit = make_audit(a64, 0x4000_0100, &[("_start", 0x4000_0100, 0x20, Some(64))]);
        for clobber in [
            "stxr w9, x0, [x1]",
            "stlxr w9, x0, [x1]",
            "stxp w9, x0, x1, [x2]",
            "stlxp w9, x0, x1, [x2]",
            "stxrb w9, w0, [x1]",
            "stlxrh w9, w0, [x1]",
            "cas x9, x0, [x1]",
            "casal w9, w0, [x1]",
            "casp x8, x9, x0, x1, [x2]",
            "ldadd x0, x9, [x1]",
        ] {
            let disasm = format!(
                "Disassembly of section .text:\n\
                 0000000040000100 <_start>:\n\
                 40000100:\tsub x9, sp, #0x40\n\
                 40000104:\t{clobber}\n\
                 40000108:\tand sp, x9, #0xffffffffffffffc0\n\
                 4000010c:\tret\n"
            );
            let rep = analyze_stack_from_disasm(&a64_audit, &disasm, a64, 4096, "a64.elf");
            assert!(
                rep.errors.iter().any(|e| e.code == "DYNAMIC_SP_ADJUSTMENT"),
                "AArch64 `{clobber}` must invalidate x9: {:?}",
                rep.errors
            );
        }
        // Store-exclusive targeting an unrelated status register preserves x9.
        let a64_unrelated_stxr = r#"Disassembly of section .text:
0000000040000100 <_start>:
40000100:	sub x9, sp, #0x40
40000104:	stxr w0, x9, [x1]
40000108:	and sp, x9, #0xffffffffffffffc0
4000010c:	ret
"#;
        let a64_ok =
            analyze_stack_from_disasm(&a64_audit, a64_unrelated_stxr, a64, 4096, "a64.elf");
        assert!(a64_ok.ok, "unexpected errors: {:?}", a64_ok.errors);

        // 2. ARM/Thumb2 dual-destination `umaal`/`ldrexd` and conditional `umullne` stems.
        assert_eq!(arm_stem("umullne"), ("umull", true));
        assert_eq!(arm_stem("smullne"), ("smull", true));
        assert_eq!(arm_stem("umlalne"), ("umlal", true));
        assert_eq!(arm_stem("smlalne"), ("smlal", true));
        assert_eq!(arm_stem("umaalne"), ("umaal", true));
        assert_eq!(arm_stem("ldrexdne"), ("ldrexd", true));

        let arm = find_target("armv7r-none-eabihf").unwrap();
        let arm_audit = make_audit(arm, 0x100, &[("_start", 0x100, 0x20, Some(32))]);
        for clobber in [
            "umaal r0, r4, r1, r2",
            "ldrexd r0, r4, [r1]",
            "umullne r0, r4, r1, r2",
            "umullne r0, r1, r2, r3",
        ] {
            let disasm = format!(
                "Disassembly of section .text:\n\
                 00000100 <_start>:\n\
                  100:\tmov r4, sp\n\
                  104:\t{clobber}\n\
                  108:\tmov sp, r4\n\
                  10c:\tbx lr\n"
            );
            let rep = analyze_stack_from_disasm(&arm_audit, &disasm, arm, 4096, "arm.elf");
            assert!(
                rep.errors.iter().any(|e| e.code == "DYNAMIC_SP_ADJUSTMENT"),
                "ARM `{clobber}` must invalidate r4: {:?}",
                rep.errors
            );
        }

        // 3. CFG join targets inside `(def..idx]` fail closed on both ARM/Thumb2 and AArch64.
        let thumb = find_target("thumbv7em-none-eabihf").unwrap();
        let thumb_audit = make_audit(thumb, 0x100, &[("_start", 0x100, 0x20, Some(32))]);
        let thumb_join_mid = r#"Disassembly of section .text:
00000100 <_start>:
 100:	cbz r0, 0x106
 102:	mov r4, sp
 104:	bfc r4, #0, #6
 106:	str r0, [sp]
 108:	mov sp, r4
 10a:	bx lr
"#;
        let rep_mid =
            analyze_stack_from_disasm(&thumb_audit, thumb_join_mid, thumb, 4096, "thumb.elf");
        assert!(
            rep_mid
                .errors
                .iter()
                .any(|e| e.code == "DYNAMIC_SP_ADJUSTMENT"),
            "Thumb2 join at intermediate insn must fail closed: {:?}",
            rep_mid.errors
        );

        let thumb_join_idx = r#"Disassembly of section .text:
00000100 <_start>:
 100:	cbz r0, 0x106
 102:	mov r4, sp
 104:	bfc r4, #0, #6
 106:	mov sp, r4
 108:	bx lr
"#;
        let rep_idx =
            analyze_stack_from_disasm(&thumb_audit, thumb_join_idx, thumb, 4096, "thumb.elf");
        assert!(
            rep_idx
                .errors
                .iter()
                .any(|e| e.code == "DYNAMIC_SP_ADJUSTMENT"),
            "Thumb2 join at idx must fail closed: {:?}",
            rep_idx.errors
        );

        let thumb_back_join = r#"Disassembly of section .text:
00000100 <_start>:
 100:	mov r4, sp
 102:	bfc r4, #0, #6
 106:	mov sp, r4
 108:	cmp r0, #0
 10a:	beq 0x102
 10c:	bx lr
"#;
        let rep_back =
            analyze_stack_from_disasm(&thumb_audit, thumb_back_join, thumb, 4096, "thumb.elf");
        assert!(
            rep_back
                .errors
                .iter()
                .any(|e| e.code == "DYNAMIC_SP_ADJUSTMENT"),
            "Thumb2 backward join inside (def..idx] must fail closed: {:?}",
            rep_back.errors
        );

        // Jumping to `def` itself is a legitimate epilogue join and stays accepted.
        let thumb_join_def = r#"Disassembly of section .text:
00000100 <_start>:
 100:	cbz r0, 0x104
 102:	nop
 104:	sub.w r4, r7, #0x1c
 108:	mov sp, r4
 10a:	bx lr
"#;
        let rep_def_ok =
            analyze_stack_from_disasm(&thumb_audit, thumb_join_def, thumb, 4096, "thumb.elf");
        assert!(rep_def_ok.ok, "unexpected errors: {:?}", rep_def_ok.errors);

        let a64_join_mid = r#"Disassembly of section .text:
0000000040000100 <_start>:
40000100:	b.eq 0x40000108
40000104:	sub x9, sp, #0x40
40000108:	str x28, [sp, #0x10]
4000010c:	and sp, x9, #0xffffffffffffffc0
40000110:	ret
"#;
        let rep_a64_mid = analyze_stack_from_disasm(&a64_audit, a64_join_mid, a64, 4096, "a64.elf");
        assert!(
            rep_a64_mid
                .errors
                .iter()
                .any(|e| e.code == "DYNAMIC_SP_ADJUSTMENT"),
            "AArch64 join at intermediate store must fail closed: {:?}",
            rep_a64_mid.errors
        );

        let a64_join_idx = r#"Disassembly of section .text:
0000000040000100 <_start>:
40000100:	cbz x0, 0x4000010c
40000104:	sub x9, sp, #0x40
40000108:	str x28, [sp, #0x10]
4000010c:	and sp, x9, #0xffffffffffffffc0
40000110:	ret
"#;
        let rep_a64_idx = analyze_stack_from_disasm(&a64_audit, a64_join_idx, a64, 4096, "a64.elf");
        assert!(
            rep_a64_idx
                .errors
                .iter()
                .any(|e| e.code == "DYNAMIC_SP_ADJUSTMENT"),
            "AArch64 join at idx must fail closed: {:?}",
            rep_a64_idx.errors
        );

        let a64_join_def = r#"Disassembly of section .text:
0000000040000100 <_start>:
40000100:	cbz x0, 0x40000104
40000104:	sub x9, sp, #0x40
40000108:	str x28, [sp, #0x10]
4000010c:	and sp, x9, #0xffffffffffffffc0
40000110:	ret
"#;
        let rep_a64_def = analyze_stack_from_disasm(&a64_audit, a64_join_def, a64, 4096, "a64.elf");
        assert!(
            rep_a64_def.ok,
            "unexpected errors: {:?}",
            rep_a64_def.errors
        );
    }

    #[test]
    fn fails_closed_on_empty_or_unrecognized_objdump_disasm() {
        let tgt = find_target("aarch64-unknown-none-softfloat").unwrap();
        let audit = make_audit(
            tgt,
            0x4000_0100,
            &[
                ("_start", 0x4000_0100, 0x10, Some(16)),
                ("heavy", 0x4000_0110, 0x10, Some(4048)),
            ],
        );

        let bad_inputs = [
            "",
            "Disassembly of section .rodata:\n40000200:\t.word 0xdeadbeef\n",
            "Disassembly of section .text:\n0000000040000100 <_start>:\n",
            "unrecognized objdump output\n_start -> ret\n",
        ];
        for disasm in bad_inputs {
            let rep = analyze_stack_from_disasm(&audit, disasm, tgt, 4096, "audit.elf");
            assert!(!rep.ok);
            assert!(
                rep.errors.iter().any(|e| e.code == "OBJDUMP_EMPTY_DISASM"),
                "missing OBJDUMP_EMPTY_DISASM for {disasm:?}: {:?}",
                rep.errors
            );
        }

        let valid = "Disassembly of section .text:\n\
            0000000040000100 <_start>:\n\
            40000100:\tret\n";
        let ok_rep = analyze_stack_from_disasm(&audit, valid, tgt, 4096, "audit.elf");
        assert!(ok_rep.ok, "unexpected errors: {:?}", ok_rep.errors);
    }

    #[test]
    fn elf_entry_takes_precedence_over_start_and_fails_closed_when_unresolved() {
        let a64 = find_target("aarch64-unknown-none-softfloat").unwrap();
        let disasm = r#"Disassembly of section .text:
0000000000210120 <_start>:
  210120:	ret
0000000000210128 <Reset>:
  210128:	sub sp, sp, #0x2, lsl #0xc
  21012c:	add sp, sp, #0x2, lsl #0xc
  210130:	ret
"#;
        // Real e_entry points to Reset (8208 B frame + 272 B IRQ = 8480 B > 4096 B),
        // while unused _start (0 B) sits at 0x210120.
        let overrun = make_audit(
            a64,
            0x21_0128,
            &[
                ("_start", 0x21_0120, 0x04, Some(0)),
                ("Reset", 0x21_0128, 0x0c, Some(8208)),
            ],
        );
        let rep = analyze_stack_from_disasm(&overrun, disasm, a64, 4096, "boot.elf");
        assert!(!rep.ok);
        assert_eq!(rep.call_bytes, 8208);
        assert_eq!(rep.total_bytes, 8480);
        assert_eq!(rep.worst_chain[0].name, "Reset");
        assert!(
            rep.errors
                .iter()
                .any(|e| e.code == "STACK_BUDGET_EXCEEDED" && e.message.contains("8480 B")),
            "expected STACK_BUDGET_EXCEEDED (8480 B): {:?}",
            rep.errors
        );

        // Passing control: real e_entry Reset fits within budget.
        let fits = make_audit(
            a64,
            0x21_0128,
            &[
                ("_start", 0x21_0120, 0x04, Some(0)),
                ("Reset", 0x21_0128, 0x0c, Some(64)),
            ],
        );
        let ok_rep = analyze_stack_from_disasm(&fits, disasm, a64, 4096, "boot.elf");
        assert!(ok_rep.ok, "unexpected errors: {:?}", ok_rep.errors);
        assert_eq!(ok_rep.worst_chain[0].name, "Reset");
        assert_eq!(ok_rep.call_bytes, 64);

        // Fail closed: non-zero e_entry not present in .text must NOT fall back to _start.
        let unresolved = make_audit(
            a64,
            0x21_0200,
            &[
                ("_start", 0x21_0120, 0x04, Some(0)),
                ("Reset", 0x21_0128, 0x0c, Some(64)),
            ],
        );
        let miss_rep = analyze_stack_from_disasm(&unresolved, disasm, a64, 4096, "boot.elf");
        assert!(!miss_rep.ok);
        assert!(
            miss_rep
                .errors
                .iter()
                .any(|e| e.code == "MISSING_ENTRY_ROOT"),
            "expected MISSING_ENTRY_ROOT: {:?}",
            miss_rep.errors
        );

        // Zero e_entry falls back to _start.
        let zero_entry = make_audit(
            a64,
            0,
            &[
                ("_start", 0x21_0120, 0x04, Some(0)),
                ("Reset", 0x21_0128, 0x0c, Some(8208)),
            ],
        );
        let fb_rep = analyze_stack_from_disasm(&zero_entry, disasm, a64, 4096, "boot.elf");
        assert!(fb_rep.ok, "unexpected errors: {:?}", fb_rep.errors);
        assert_eq!(fb_rep.worst_chain[0].name, "_start");

        // Thumb2 e_entry with Thumb bit (LSB=1) normalizes to Reset @ 0x210128.
        let thumb = find_target("thumbv7em-none-eabihf").unwrap();
        let thumb_disasm = r#"Disassembly of section .text:
00210120 <_start>:
  210120:	bx lr
00210128 <Reset>:
  210128:	bx lr
"#;
        let thumb_audit = make_audit(
            thumb,
            0x21_0129,
            &[
                ("_start", 0x21_0120, 0x04, Some(0)),
                ("Reset", 0x21_0128, 0x04, Some(8192)),
            ],
        );
        let thumb_rep = analyze_stack_from_disasm(&thumb_audit, thumb_disasm, thumb, 4096, "t.elf");
        assert!(!thumb_rep.ok);
        assert_eq!(thumb_rep.worst_chain[0].name, "Reset");
        assert_eq!(thumb_rep.call_bytes, 8192);
        assert!(
            thumb_rep
                .errors
                .iter()
                .any(|e| e.code == "STACK_BUDGET_EXCEEDED")
        );
    }

    fn encode_ss32(entries: &[(u32, u64)]) -> Vec<u8> {
        let mut out = Vec::new();
        for &(addr, mut frame) in entries {
            out.extend_from_slice(&addr.to_le_bytes());
            loop {
                let mut byte = (frame & 0x7f) as u8;
                frame >>= 7;
                if frame != 0 {
                    byte |= 0x80;
                }
                out.push(byte);
                if frame == 0 {
                    break;
                }
            }
        }
        out
    }

    #[test]
    fn rom_origin_zero_thumb_and_arm_entries_end_to_end() {
        let thumb = find_target("thumbv7em-none-eabihf").unwrap();
        let arm = find_target("armv7r-none-eabihf").unwrap();

        let disasm_both = r#"Disassembly of section .text:
00000000 <Reset>:
       0:	bx lr
00000010 <_start>:
      10:	bx lr
"#;
        let disasm_reset_only = r#"Disassembly of section .text:
00000000 <Reset>:
       0:	bx lr
"#;
        let disasm_start_only = r#"Disassembly of section .text:
00000010 <_start>:
      10:	bx lr
"#;
        let disasm_other_only = r#"Disassembly of section .text:
00000010 <other>:
      10:	bx lr
"#;

        // (a) Thumb raw e_entry = 1 at 0x0 with decoy _start at 0x10:
        // must preserve raw e_entry = 1, walk 0x0 (Reset), and fail budget.
        let thumb_overrun_ss = encode_ss32(&[(0x1, 8192), (0x11, 0)]);
        let thumb_overrun_elf = build_elf32(&Elf32Opts {
            entry: 1,
            text_vaddr: 0x0,
            text_size: 0x20,
            wx: false,
            interp: false,
            dynamic: false,
            data: &[],
            syms: &[
                ("Reset", 0x1, 4, elf::STT_FUNC, false),
                ("_start", 0x11, 4, elf::STT_FUNC, false),
            ],
            ss: &thumb_overrun_ss,
        });
        let thumb_overrun_audit =
            audit_elf_bytes(&thumb_overrun_elf, Some(thumb), false, "thumb_overrun.elf").unwrap();
        assert!(
            thumb_overrun_audit.errors.is_empty(),
            "{:?}",
            thumb_overrun_audit.errors
        );
        assert_eq!(thumb_overrun_audit.entry, 1);
        let thumb_overrun_rep = analyze_stack_from_disasm(
            &thumb_overrun_audit,
            disasm_both,
            thumb,
            4096,
            "thumb_overrun.elf",
        );
        assert!(!thumb_overrun_rep.ok);
        assert_eq!(thumb_overrun_rep.worst_chain[0].name, "Reset");
        assert_eq!(thumb_overrun_rep.worst_chain[0].addr, 0);
        assert_eq!(thumb_overrun_rep.call_bytes, 8192);
        assert_eq!(thumb_overrun_rep.total_bytes, 8192 + thumb.irq_reserve);
        assert!(
            thumb_overrun_rep
                .errors
                .iter()
                .any(|e| e.code == "STACK_BUDGET_EXCEEDED")
        );

        // Fail-closed companion to (a): Thumb raw e_entry = 1 with missing 0x0 must NOT fall back to _start.
        let thumb_miss_ss = encode_ss32(&[(0x11, 0)]);
        let thumb_miss_elf = build_elf32(&Elf32Opts {
            entry: 1,
            text_vaddr: 0x10,
            text_size: 0x10,
            wx: false,
            interp: false,
            dynamic: false,
            data: &[],
            syms: &[("_start", 0x11, 4, elf::STT_FUNC, false)],
            ss: &thumb_miss_ss,
        });
        let thumb_miss_audit =
            audit_elf_bytes(&thumb_miss_elf, Some(thumb), false, "thumb_miss.elf").unwrap();
        assert!(
            thumb_miss_audit.errors.is_empty(),
            "{:?}",
            thumb_miss_audit.errors
        );
        assert_eq!(thumb_miss_audit.entry, 1);
        let thumb_miss_rep = analyze_stack_from_disasm(
            &thumb_miss_audit,
            disasm_start_only,
            thumb,
            4096,
            "thumb_miss.elf",
        );
        assert!(!thumb_miss_rep.ok);
        assert!(thumb_miss_rep.errors.iter().any(|e| {
            e.code == "MISSING_ENTRY_ROOT" && e.message.contains("ELF entry 0x0 (raw 0x1) missing")
        }));

        // (b) Valid Thumb raw e_entry = 1 at 0x0 with no _start must PASS.
        let thumb_ok_ss = encode_ss32(&[(0x1, 64)]);
        let thumb_ok_elf = build_elf32(&Elf32Opts {
            entry: 1,
            text_vaddr: 0x0,
            text_size: 0x10,
            wx: false,
            interp: false,
            dynamic: false,
            data: &[],
            syms: &[("Reset", 0x1, 4, elf::STT_FUNC, false)],
            ss: &thumb_ok_ss,
        });
        let thumb_ok_audit =
            audit_elf_bytes(&thumb_ok_elf, Some(thumb), false, "thumb_ok.elf").unwrap();
        assert!(
            thumb_ok_audit.errors.is_empty(),
            "{:?}",
            thumb_ok_audit.errors
        );
        assert_eq!(thumb_ok_audit.entry, 1);
        let thumb_ok_rep = analyze_stack_from_disasm(
            &thumb_ok_audit,
            disasm_reset_only,
            thumb,
            4096,
            "thumb_ok.elf",
        );
        assert!(
            thumb_ok_rep.ok,
            "unexpected errors: {:?}",
            thumb_ok_rep.errors
        );
        assert_eq!(thumb_ok_rep.worst_chain[0].name, "Reset");
        assert_eq!(thumb_ok_rep.worst_chain[0].addr, 0);
        assert_eq!(thumb_ok_rep.call_bytes, 64);

        // (c) ARM raw e_entry = 0 with symbol at 0x0 and decoy _start at 0x10:
        // must prefer 0x0 (Reset) over _start.
        let arm_zero_ss = encode_ss32(&[(0x0, 8192), (0x10, 0)]);
        let arm_zero_elf = build_elf32(&Elf32Opts {
            entry: 0,
            text_vaddr: 0x0,
            text_size: 0x20,
            wx: false,
            interp: false,
            dynamic: false,
            data: &[],
            syms: &[
                ("Reset", 0x0, 4, elf::STT_FUNC, false),
                ("_start", 0x10, 4, elf::STT_FUNC, false),
            ],
            ss: &arm_zero_ss,
        });
        let arm_zero_audit =
            audit_elf_bytes(&arm_zero_elf, Some(arm), false, "arm_zero.elf").unwrap();
        assert!(
            arm_zero_audit.errors.is_empty(),
            "{:?}",
            arm_zero_audit.errors
        );
        assert_eq!(arm_zero_audit.entry, 0);
        let arm_zero_rep =
            analyze_stack_from_disasm(&arm_zero_audit, disasm_both, arm, 4096, "arm_zero.elf");
        assert!(!arm_zero_rep.ok);
        assert_eq!(arm_zero_rep.worst_chain[0].name, "Reset");
        assert_eq!(arm_zero_rep.worst_chain[0].addr, 0);
        assert_eq!(arm_zero_rep.call_bytes, 8192);
        assert!(
            arm_zero_rep
                .errors
                .iter()
                .any(|e| e.code == "STACK_BUDGET_EXCEEDED")
        );

        // (d) Raw e_entry = 0 with no symbol at 0x0 falls back to _start.
        let arm_fb_ss = encode_ss32(&[(0x10, 32)]);
        let arm_fb_elf = build_elf32(&Elf32Opts {
            entry: 0,
            text_vaddr: 0x10,
            text_size: 0x10,
            wx: false,
            interp: false,
            dynamic: false,
            data: &[],
            syms: &[("_start", 0x10, 4, elf::STT_FUNC, false)],
            ss: &arm_fb_ss,
        });
        let arm_fb_audit = audit_elf_bytes(&arm_fb_elf, Some(arm), false, "arm_fb.elf").unwrap();
        assert!(arm_fb_audit.errors.is_empty(), "{:?}", arm_fb_audit.errors);
        assert_eq!(arm_fb_audit.entry, 0);
        let arm_fb_rep =
            analyze_stack_from_disasm(&arm_fb_audit, disasm_start_only, arm, 4096, "arm_fb.elf");
        assert!(arm_fb_rep.ok, "unexpected errors: {:?}", arm_fb_rep.errors);
        assert_eq!(arm_fb_rep.worst_chain[0].name, "_start");
        assert_eq!(arm_fb_rep.worst_chain[0].addr, 0x10);
        assert_eq!(arm_fb_rep.call_bytes, 32);

        // Fail-closed companion to (d): raw e_entry = 0 with neither 0x0 nor _start reports updated diagnostic.
        let arm_miss_elf = build_elf32(&Elf32Opts {
            entry: 0,
            text_vaddr: 0x10,
            text_size: 0x10,
            wx: false,
            interp: false,
            dynamic: false,
            data: &[],
            syms: &[("other", 0x10, 4, elf::STT_FUNC, false)],
            ss: &arm_fb_ss,
        });
        let arm_miss_audit =
            audit_elf_bytes(&arm_miss_elf, Some(arm), false, "arm_miss.elf").unwrap();
        assert!(
            arm_miss_audit.errors.is_empty(),
            "{:?}",
            arm_miss_audit.errors
        );
        let arm_miss_rep = analyze_stack_from_disasm(
            &arm_miss_audit,
            disasm_other_only,
            arm,
            4096,
            "arm_miss.elf",
        );
        assert!(!arm_miss_rep.ok);
        assert!(arm_miss_rep.errors.iter().any(|e| {
            e.code == "MISSING_ENTRY_ROOT"
                && e.message
                    .contains("ELF entry is 0x0 and neither 0x0 nor `_start` found")
        }));
    }

    #[test]
    fn mapping_symbols_do_not_split_function_bodies_or_truncate_stack() {
        let thumb = find_target("thumbv7em-none-eabihf").unwrap();
        let ss = encode_ss32(&[(0x101, 8), (0x111, 32), (0x141, 4096)]);
        let elf_bytes = build_elf32(&Elf32Opts {
            entry: 0x101,
            text_vaddr: 0x100,
            text_size: 0x60,
            wx: false,
            interp: false,
            dynamic: false,
            data: &[],
            syms: &[
                ("$t", 0x100, 0, elf::STT_NOTYPE, false),
                ("_start", 0x101, 0x08, elf::STT_FUNC, false),
                ("worker", 0x111, 0x18, elf::STT_FUNC, false),
                ("$t.1", 0x118, 0, elf::STT_NOTYPE, false),
                ("$d.0", 0x120, 0, elf::STT_NOTYPE, false),
                ("$t.2", 0x140, 0, elf::STT_NOTYPE, false),
                ("heavy", 0x141, 0x08, elf::STT_FUNC, false),
            ],
            ss: &ss,
        });
        let audit = audit_elf_bytes(&elf_bytes, Some(thumb), false, "thumb_map.elf").unwrap();
        assert!(audit.errors.is_empty(), "{:?}", audit.errors);
        let thumb_disasm = r#"Disassembly of section .text:
00000100 <$t>:
00000100 <_start>:
 100:	bl 0x110 <worker>
 104:	bx lr
00000110 <worker>:
 110:	push {r7, lr}
 114:	ldr r0, [pc, #0x8]
00000118 <$t.1>:
 118:	bl 0x140 <heavy>
 11c:	pop {r7, pc}
00000120 <$d.0>:
 120:	.word 0xdeadbeef
00000140 <$t.2>:
00000140 <heavy>:
 140:	bx lr
"#;
        let overflow = analyze_stack_from_disasm(&audit, thumb_disasm, thumb, 4096, "thumb.elf");
        assert!(
            !overflow.ok
                && overflow
                    .errors
                    .iter()
                    .any(|e| e.code == "STACK_BUDGET_EXCEEDED"),
            "expected STACK_BUDGET_EXCEEDED, got ok={} call={} errs={:?}",
            overflow.ok,
            overflow.call_bytes,
            overflow.errors
        );
        assert_eq!(overflow.call_bytes, 8 + 32 + 4096);
        let ok = analyze_stack_from_disasm(&audit, thumb_disasm, thumb, 8192, "thumb.elf");
        assert!(ok.ok, "unexpected errors: {:?}", ok.errors);
        assert_eq!(ok.call_bytes, 4136);

        let arm = find_target("armv7r-none-eabihf").unwrap();
        let mut arm_audit = make_audit(
            arm,
            0x200,
            &[
                ("_start", 0x200, 0x18, Some(16)),
                ("callee", 0x220, 0x08, Some(512)),
            ],
        );
        arm_audit
            .map_syms
            .insert(".text".into(), vec![(0x200, false), (0x210, true)]);
        let arm_disasm = r#"Disassembly of section .text:
00000200 <_start>:
 200:	push {r4, lr}
00000204 <$a.0>:
 204:	bl 0x220 <callee>
 208:	pop {r4, pc}
00000210 <$d.0>:
 210:	.word 0x12345678
00000220 <callee>:
 220:	bx lr
"#;
        let arm_rep = analyze_stack_from_disasm(&arm_audit, arm_disasm, arm, 4096, "arm.elf");
        assert!(arm_rep.ok, "unexpected errors: {:?}", arm_rep.errors);
        assert_eq!(arm_rep.call_bytes, 528);

        let a64 = find_target("aarch64-unknown-none-softfloat").unwrap();
        let mut a64_audit = make_audit(
            a64,
            0x4000_0100,
            &[
                ("_start", 0x4000_0100, 0x18, Some(16)),
                ("callee", 0x4000_0120, 0x08, Some(256)),
            ],
        );
        a64_audit.map_syms.insert(
            ".text".into(),
            vec![(0x4000_0100, false), (0x4000_0110, true)],
        );
        let a64_disasm = r#"Disassembly of section .text:
0000000040000100 <_start>:
40000100:	stp x29, x30, [sp, #-0x10]!
0000000040000104 <$x.0>:
40000104:	bl 0x40000120 <callee>
40000108:	ldp x29, x30, [sp], #0x10
4000010c:	ret
0000000040000110 <$d.0>:
40000110:	.word 0xfeedface
0000000040000120 <callee>:
40000120:	ret
"#;
        let a64_rep = analyze_stack_from_disasm(&a64_audit, a64_disasm, a64, 4096, "a64.elf");
        assert!(a64_rep.ok, "unexpected errors: {:?}", a64_rep.errors);
        assert_eq!(a64_rep.call_bytes, 272);
    }

    #[test]
    fn thumb2_ldr_w_pc_sp_hex_immediate_epilogue_is_accepted() {
        let thumb = find_target("thumbv7em-none-eabihf").unwrap();
        let audit = make_audit(
            thumb,
            0x100,
            &[
                ("_start", 0x100, 0x08, Some(8)),
                ("epilogue_fn", 0x110, 0x10, Some(16)),
            ],
        );
        for ok_insn in [
            "ldr.w pc, [sp], #0x4",
            "ldr.w\tpc,\t[sp],\t#0x4",
            "ldr.w pc, [sp], #4",
        ] {
            let ok_disasm = format!(
                "Disassembly of section .text:\n00000100 <_start>:\n 100:\tbl 0x110 <epilogue_fn>\n 104:\tbx lr\n00000110 <epilogue_fn>:\n 110:\tpush.w {{lr}}\n 114:\tmovs r0, #0\n 116:\t{ok_insn}\n"
            );
            let rep = analyze_stack_from_disasm(&audit, &ok_disasm, thumb, 4096, "thumb_epi.elf");
            assert!(
                rep.ok,
                "unexpected errors for `{ok_insn}`: {:?}",
                rep.errors
            );
            assert_eq!(rep.call_bytes, 24);
        }

        for bad_insn in [
            "ldrne.w pc, [sp], #0x4",
            "ldr.w pc, [sp], #0x8",
            "ldr.w pc, [sp, #0x4]",
            "ldr.w pc, [r0], #0x4",
            "ldr.w pc, [sp!], #0x4",
        ] {
            let bad_disasm = format!(
                "Disassembly of section .text:\n00000100 <_start>:\n 100:\tbl 0x110 <epilogue_fn>\n 104:\tbx lr\n00000110 <epilogue_fn>:\n 110:\t{bad_insn}\n"
            );
            let bad_rep =
                analyze_stack_from_disasm(&audit, &bad_disasm, thumb, 4096, "thumb_bad.elf");
            assert!(
                bad_rep
                    .errors
                    .iter()
                    .any(|e| e.code == "INDIRECT_CONTROL_TRANSFER"),
                "expected INDIRECT_CONTROL_TRANSFER for `{bad_insn}`, got {:?}",
                bad_rep.errors
            );
        }
    }

    #[test]
    fn planted_bug_call_graph_reachability_rejects_dead_stubs_nop_padding_and_trivial_getters() {
        use crate::binary::{SubjectReachabilityPolicy, check_subject_reachability};

        let thumb = find_target("thumbv7em-none-eabihf").unwrap();
        let audit = make_audit(
            thumb,
            0x100,
            &[
                ("_start", 0x100, 0x10, Some(8)),
                ("up_core::hex::real_decode", 0x110, 0x14, Some(8)),
                ("up_core::hex::real_encode", 0x130, 0x14, Some(8)),
                ("up_core::hex::dead_unreferenced", 0x150, 0x14, Some(8)),
                ("up_core::hex::nop_padded_getter", 0x170, 0x18, Some(0)),
                ("up_core::hex::tiny_getter", 0x190, 0x04, Some(0)),
            ],
        );

        // Case A (planted bug): _start never calls any subject function; dead_unreferenced sits in .text.
        let disasm_dead = r#"Disassembly of section .text:
00000100 <_start>:
 100:	bx lr
00000150 <up_core::hex::dead_unreferenced>:
 150:	movs r0, #1
 152:	adds r0, #2
 154:	lsls r0, r0, #1
 156:	adds r0, #3
 158:	bx lr
"#;
        let rep_dead = analyze_stack_from_disasm(&audit, disasm_dead, thumb, 4096, "dead.elf");
        assert!(rep_dead.ok);
        assert!(!rep_dead.reachability.reachable_addrs.contains(&0x150));
        let errs_dead = check_subject_reachability(
            &audit,
            &rep_dead.reachability,
            "up-core",
            "dead.elf",
            "audit.elf",
            &SubjectReachabilityPolicy::DEFAULT,
        );
        assert_eq!(errs_dead.len(), 1);
        assert_eq!(errs_dead[0].code, "SUBJECT_UNREACHABLE");

        // Case B (planted bug): _start calls 2 trivial getters (one padded with NOPs).
        let disasm_getters = r#"Disassembly of section .text:
00000100 <_start>:
 100:	bl 0x170 <up_core::hex::nop_padded_getter>
 104:	bl 0x190 <up_core::hex::tiny_getter>
 108:	bx lr
00000170 <up_core::hex::nop_padded_getter>:
 170:	nop
 172:	nop
 174:	nop.w
 178:	nop
 17a:	movs r0, #1
 17c:	bx lr
00000190 <up_core::hex::tiny_getter>:
 190:	movs r0, #2
 192:	bx lr
"#;
        let rep_triv = analyze_stack_from_disasm(&audit, disasm_getters, thumb, 4096, "triv.elf");
        assert!(rep_triv.ok);
        assert_eq!(rep_triv.reachability.func_insn_counts.get(&0x170), Some(&2));
        assert_eq!(rep_triv.reachability.func_insn_counts.get(&0x190), Some(&2));
        let errs_triv = check_subject_reachability(
            &audit,
            &rep_triv.reachability,
            "up-core",
            "triv.elf",
            "audit.elf",
            &SubjectReachabilityPolicy::DEFAULT,
        );
        assert_eq!(errs_triv.len(), 1);
        assert_eq!(errs_triv[0].code, "SUBJECT_TRIVIAL_CODE");

        // Case C (real probe): _start calls 2 real non-trivial subject functions (>= 16 total, >= 8 max_fn).
        let disasm_real = r#"Disassembly of section .text:
00000100 <_start>:
 100:	bl 0x110 <up_core::hex::real_decode>
 104:	bl 0x130 <up_core::hex::real_encode>
 108:	bx lr
00000110 <up_core::hex::real_decode>:
 110:	movs r0, #1
 112:	adds r0, #2
 114:	lsls r0, r0, #1
 116:	adds r0, #3
 118:	eors r0, r1
 11a:	lsrs r0, r0, #1
 11c:	adds r0, #4
 11e:	bx lr
00000130 <up_core::hex::real_encode>:
 130:	movs r0, #4
 132:	adds r0, #5
 134:	lsls r0, r0, #2
 136:	adds r0, #6
 138:	eors r0, r1
 13a:	lsrs r0, r0, #1
 13c:	adds r0, #7
 13e:	bx lr
"#;
        let rep_real = analyze_stack_from_disasm(&audit, disasm_real, thumb, 4096, "real.elf");
        assert!(rep_real.ok);
        assert!(rep_real.reachability.reachable_addrs.contains(&0x110));
        assert!(rep_real.reachability.reachable_addrs.contains(&0x130));
        assert!(!rep_real.reachability.reachable_addrs.contains(&0x150));
        assert!(
            check_subject_reachability(
                &audit,
                &rep_real.reachability,
                "up-core",
                "real.elf",
                "audit.elf",
                &SubjectReachabilityPolicy::DEFAULT,
            )
            .is_empty()
        );

        // Case D (smoke.elf reachability): tolerates semihosting bkpt + indirect dyn FnMut call
        // while still tracing _start -> up_elf_entry -> smoke::up_smoke -> up_core::*.
        let smoke_audit = make_audit(
            thumb,
            0x100,
            &[
                ("_start", 0x100, 0x08, None),
                ("up_elf_entry", 0x108, 0x10, None),
                ("up_core::hex::real_decode", 0x120, 0x10, None),
                ("up_core::hex::real_encode", 0x130, 0x10, None),
            ],
        );
        let smoke_disasm = r#"Disassembly of section .text:
00000100 <_start>:
 100:	bl 0x108 <up_elf_entry>
 104:	b 0x104
00000108 <up_elf_entry>:
 108:	bl 0x120 <up_core::hex::real_decode>
 10c:	bl 0x130 <up_core::hex::real_encode>
 110:	blx r3
 112:	bkpt #0xab
 114:	b 0x114
00000120 <up_core::hex::real_decode>:
 120:	movs r0, #1
 122:	adds r0, #2
 124:	lsls r0, r0, #1
 126:	adds r0, #3
 128:	eors r0, r1
 12a:	lsrs r0, r0, #1
 12c:	adds r0, #4
 12e:	bx lr
00000130 <up_core::hex::real_encode>:
 130:	movs r0, #4
 132:	adds r0, #5
 134:	lsls r0, r0, #2
 136:	adds r0, #6
 138:	eors r0, r1
 13a:	lsrs r0, r0, #1
 13c:	adds r0, #7
 13e:	bx lr
"#;
        let smoke_reach = analyze_call_graph_reachability_from_disasm(
            &smoke_audit,
            smoke_disasm,
            thumb,
            "smoke.elf",
        );
        assert!(smoke_reach.reachable_addrs.contains(&0x120));
        assert!(smoke_reach.reachable_addrs.contains(&0x130));
        assert!(
            check_subject_reachability(
                &smoke_audit,
                &smoke_reach,
                "up-core",
                "smoke.elf",
                "smoke.elf",
                &SubjectReachabilityPolicy::DEFAULT,
            )
            .is_empty()
        );

        // Case E (RV32 smoke.elf): assembler-local `.Lpcrel_hi*` labels inside `_start` must not
        // split `_start` or sever the `_start -> up_elf_entry -> subject` call chain.
        let rv32 = find_target("riscv32imac-unknown-none-elf").unwrap();
        let rv32_audit = make_audit(
            rv32,
            0x8000_0000,
            &[
                ("_start", 0x8000_0000, 0x20, None),
                ("up_elf_entry", 0x8000_0100, 0x10, None),
                ("up_core::hex::real_decode", 0x8000_0200, 0x20, None),
                ("up_core::hex::real_encode", 0x8000_0220, 0x20, None),
            ],
        );
        let rv32_disasm = r#"Disassembly of section .text:
80000000 <_start>:
80000000:	csrw	mie, zero
80000008 <.Lpcrel_hi0>:
80000008:	auipc	sp, 0x500
8000000c:	addi	sp, sp, -0x8
80000010 <.Lpcrel_hi1>:
80000010:	auipc	ra, 0x0
80000014:	jalr	0xf0(ra) <up_elf_entry>
80000018:	j	0x80000018
80000100 <up_elf_entry>:
80000100:	jal	ra, 0x80000200 <up_core::hex::real_decode>
80000104:	jal	ra, 0x80000220 <up_core::hex::real_encode>
80000108:	ret
80000200 <up_core::hex::real_decode>:
80000200:	li	a0, 1
80000204:	addi	a0, a0, 2
80000208:	slli	a0, a0, 1
8000020c:	addi	a0, a0, 3
80000210:	xor	a0, a0, a1
80000214:	srli	a0, a0, 1
80000218:	addi	a0, a0, 4
8000021c:	ret
80000220 <up_core::hex::real_encode>:
80000220:	li	a0, 4
80000224:	addi	a0, a0, 5
80000228:	slli	a0, a0, 2
8000022c:	addi	a0, a0, 6
80000230:	xor	a0, a0, a1
80000234:	srli	a0, a0, 1
80000238:	addi	a0, a0, 7
8000023c:	ret
"#;
        let rv32_reach = analyze_call_graph_reachability_from_disasm(
            &rv32_audit,
            rv32_disasm,
            rv32,
            "smoke_rv32.elf",
        );
        assert!(rv32_reach.reachable_addrs.contains(&0x8000_0200));
        assert!(rv32_reach.reachable_addrs.contains(&0x8000_0220));
        assert!(
            check_subject_reachability(
                &rv32_audit,
                &rv32_reach,
                "up-core",
                "smoke_rv32.elf",
                "smoke.elf",
                &SubjectReachabilityPolicy::DEFAULT,
            )
            .is_empty()
        );
    }

    #[test]
    fn entry_identity_sized_spans_and_nested_demangled_annotations_enforced() {
        use crate::binary::{SubjectReachabilityPolicy, check_subject_reachability};

        let thumb = find_target("thumbv7em-none-eabihf").unwrap();
        let arm = find_target("armv7r-none-eabihf").unwrap();

        // 1. Valid _start at address 0x0 with Thumb bit (e_entry = 1) and ARM (e_entry = 0).
        let zero_thumb = make_audit(
            thumb,
            0x1,
            &[
                ("_start", 0x0, 0x0c, Some(8)),
                (
                    "up_core::codec::encode_pair<u8, <up_core::A as core::fmt::Debug>::B>",
                    0x10,
                    0x14,
                    Some(8),
                ),
            ],
        );
        let zero_disasm = r#"Disassembly of section .text:
00000000 <_start>:
   0:	bl 0x10 <up_core::codec::encode_pair<u8, <up_core::A as core::fmt::Debug>::B>>
   4:	bx lr
00000010 <up_core::codec::encode_pair<u8, <up_core::A as core::fmt::Debug>::B>>:
  10:	movs r0, #1
  12:	adds r0, #2
  14:	lsls r0, r0, #1
  16:	adds r0, #3
  18:	eors r0, r1
  1a:	lsrs r0, r0, #1
  1c:	adds r0, #4
  1e:	bx lr
"#;
        let rep_z = analyze_stack_from_disasm(&zero_thumb, zero_disasm, thumb, 4096, "z.elf");
        assert!(rep_z.ok, "unexpected errors: {:?}", rep_z.errors);
        assert!(rep_z.reachability.entry_matches_start);
        assert!(rep_z.reachability.reachable_addrs.contains(&0x10));
        let req =
            ["up_core::codec::encode_pair<u8, <up_core::A as core::fmt::Debug>::B>".to_string()];
        let pol = SubjectReachabilityPolicy::resolve(None, None, &req);
        assert!(
            check_subject_reachability(
                &zero_thumb,
                &rep_z.reachability,
                "up-core",
                "z.elf",
                "audit.elf",
                &pol
            )
            .is_empty()
        );

        let zero_arm = make_audit(
            arm,
            0x0,
            &[
                ("_start", 0x0, 0x0c, Some(8)),
                (
                    "up_core::codec::encode_pair<u8, <up_core::A as core::fmt::Debug>::B>",
                    0x10,
                    0x20,
                    Some(8),
                ),
            ],
        );
        let rep_arm_z = analyze_stack_from_disasm(&zero_arm, zero_disasm, arm, 4096, "z_arm.elf");
        assert!(rep_arm_z.ok, "unexpected errors: {:?}", rep_arm_z.errors);
        assert!(rep_arm_z.reachability.entry_matches_start);

        // 2. Non-_start ELF entry (e.g. e_entry pointing directly to a subject fn or Reset)
        // must fail SUBJECT_ENTRY_MISMATCH in both audit and smoke reachability.
        let fake_entry = make_audit(
            thumb,
            0x11,
            &[
                ("not_start", 0x10, 0x0c, Some(8)),
                ("up_core::hex::real_decode", 0x20, 0x14, Some(8)),
            ],
        );
        let fake_disasm = r#"Disassembly of section .text:
00000010 <not_start>:
  10:	bl 0x20 <up_core::hex::real_decode>
  14:	bx lr
00000020 <up_core::hex::real_decode>:
  20:	movs r0, #1
  22:	adds r0, #2
  24:	lsls r0, r0, #1
  26:	adds r0, #3
  28:	eors r0, r1
  2a:	lsrs r0, r0, #1
  2c:	adds r0, #4
  2e:	bx lr
"#;
        let fake_rep = analyze_stack_from_disasm(&fake_entry, fake_disasm, thumb, 4096, "fake.elf");
        assert!(!fake_rep.reachability.entry_matches_start);
        let fake_errs = check_subject_reachability(
            &fake_entry,
            &fake_rep.reachability,
            "up-core",
            "fake.elf",
            "audit.elf",
            &SubjectReachabilityPolicy::DEFAULT,
        );
        assert_eq!(fake_errs.len(), 1);
        assert_eq!(fake_errs[0].code, "SUBJECT_ENTRY_MISMATCH");

        let fake_smoke = analyze_call_graph_reachability_from_disasm(
            &fake_entry,
            fake_disasm,
            thumb,
            "fake.elf",
        );
        assert!(!fake_smoke.entry_matches_start);
        assert!(fake_smoke.reachable_addrs.is_empty());

        // 3. Respect ELF st_size bounds: sized function must not absorb trailing non-NOP
        // instructions before the next label (caught as UNMAPPED_TEXT_INSN & excluded from insn count),
        // while inter-function NOP padding outside st_size is cleanly ignored.
        let sized_audit = make_audit(
            thumb,
            0x101,
            &[
                ("_start", 0x100, 0x08, Some(8)),
                ("up_core::tiny", 0x110, 0x04, Some(0)),
                ("up_core::next_fn", 0x120, 0x04, Some(0)),
            ],
        );
        let padded_ok = r#"Disassembly of section .text:
00000100 <_start>:
 100:	bl 0x110 <up_core::tiny>
 104:	bx lr
 108:	nop
 10a:	nop
00000110 <up_core::tiny>:
 110:	movs r0, #1
 112:	bx lr
 114:	nop
 116:	nop
00000120 <up_core::next_fn>:
 120:	movs r0, #2
 122:	bx lr
"#;
        let pad_rep = analyze_stack_from_disasm(&sized_audit, padded_ok, thumb, 4096, "pad.elf");
        assert!(pad_rep.ok, "unexpected errors: {:?}", pad_rep.errors);
        assert_eq!(pad_rep.reachability.func_insn_counts.get(&0x110), Some(&2));

        let trailing_unmapped = r#"Disassembly of section .text:
00000100 <_start>:
 100:	bl 0x110 <up_core::tiny>
 104:	bx lr
00000110 <up_core::tiny>:
 110:	movs r0, #1
 112:	bx lr
 114:	adds r0, #9
 116:	adds r0, #9
00000120 <up_core::next_fn>:
 120:	movs r0, #2
 122:	bx lr
"#;
        let bad_span =
            analyze_stack_from_disasm(&sized_audit, trailing_unmapped, thumb, 4096, "span.elf");
        assert!(
            bad_span
                .errors
                .iter()
                .any(|e| e.code == "UNMAPPED_TEXT_INSN")
        );
        assert_eq!(bad_span.reachability.func_insn_counts.get(&0x110), Some(&2));
    }
}
