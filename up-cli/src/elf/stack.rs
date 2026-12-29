// SPDX-License-Identifier: Apache-2.0

//! Sound `.stack_sizes` + 4-ISA `llvm-objdump` call-graph + memoized DFS + IRQ stack bound analyzer.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::Command;

use crate::common::{CliError, Failure, run_cmd_capture};
use crate::elf::binary::{BinaryAudit, demangle_symbol};
use crate::elf::targets::{Isa, TargetSpec};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StackFrameStep {
    pub addr: u64,
    pub name: String,
    pub raw_frame: u64,
    pub aligned_frame: u64,
}

#[derive(Debug, Clone)]
pub struct StackReport {
    pub ok: bool,
    pub call_bytes: u64,
    pub irq_reserve: u64,
    pub total_bytes: u64,
    pub budget: u64,
    pub worst_chain: Vec<StackFrameStep>,
    pub errors: Vec<Failure>,
}

const ARM_STEMS: &str = "b bl bx blx bxj cbz cbnz tbb tbh push pop ldm ldmia ldmfd ldmdb \
    stm stmia stmdb stmfd ldr ldrb ldrh ldrd str strb strh strd add adds addw adc adcs \
    sub subs subw sbc sbcs rsb mov movs movw movt mvn and ands orr eor bic bics bfc bfi \
    lsl lsls lsr lsrs asr asrs ror mul mla mls cmp cmn tst teq adr udf bkpt svc hlt hvc \
    smc eret wfi nop rfe rfeia rfedb rfefd";
const ARM_CONDS: &str = "eq ne cs hs cc lo mi pl vs vc hi ls ge lt gt le al";
const ARM_NO_DST: &str = "str strb strh strd stm stmia stmdb stmfd cmp cmn tst teq push nop";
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
    let (loc, rc, e) = (elf.display().to_string(), out.exit_code, out.stderr.trim());
    Err(CliError::config(
        "OBJDUMP_FAILED",
        format!("llvm-objdump rc={rc} on {loc}: {e}"),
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

struct Insn<'a> {
    addr: u64,
    mn: String,
    rest: &'a str,
    annot: Option<String>,
    raw: &'a str,
}
type TextSec<'a> = (&'a str, Vec<(u64, String)>, Vec<Insn<'a>>);
type NodeMap = BTreeMap<u64, (u64, String, BTreeSet<u64>)>;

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
            let a = if isa.is_arm_family() { a & !1 } else { a };
            labels.push((a, demangle_symbol(nm)));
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
        let (no_a, annot) = match code.strip_suffix('>').and_then(|c| c.rsplit_once(" <")) {
            Some((l, r)) => (l.trim(), Some(demangle_symbol(r))),
            None => (code, None),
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

fn is_dynamic_sp(isa: Isa, i: &Insn<'_>) -> bool {
    let mut it = i.rest.split(',').map(str::trim);
    let (dst, op1, op2) = (
        it.next().unwrap_or(""),
        it.next().unwrap_or(""),
        it.next().unwrap_or(""),
    );
    let last = it
        .next_back()
        .unwrap_or(if op2.is_empty() { op1 } else { op2 });
    match isa {
        Isa::Thumb2 | Isa::Arm => {
            let st = arm_stem(&i.mn).0;
            if arm_reg(dst) != Some(13) || has(ARM_NO_DST, st) {
                return false;
            }
            if has("sub subs subw add adds addw bic bics and ands", st) {
                signed_int(last).is_none()
            } else {
                !matches!(st, "mov" | "movs") || !matches!(arm_reg(op1), Some(7 | 11 | 13))
            }
        }
        Isa::AArch64 => {
            let d = dst.trim_end_matches('!').to_ascii_lowercase();
            if d == "wsp" {
                return true;
            }
            if d != "sp" || has("stp ldp str strb strh stur cmp cmn tst", &i.mn) {
                return false;
            }
            match i.mn.as_str() {
                "sub" | "add" | "and" => signed_int(op2).is_none(),
                "mov" => !matches!(op1.to_ascii_lowercase().as_str(), "fp" | "x29" | "sp"),
                _ => true,
            }
        }
        Isa::Rv32Imac => {
            if rv_reg(dst) != Some(2) || has("sw sh sb c.sw c.swsp", &i.mn) || has(RV32_BR, &i.mn) {
                return false;
            }
            if matches!(i.mn.as_str(), "addi" | "c.addi" | "c.addi16sp" | "andi") {
                signed_int(last).is_none()
            } else {
                !matches!(i.mn.as_str(), "mv" | "c.mv") || !matches!(rv_reg(op1), Some(2 | 8))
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
        "jr" => {
            let (b, o) = parse_rv_bo(i.rest).or_else(|| Some((rv_reg(i.rest)?, 0)))?;
            (0, b, o)
        }
        "jalr" => {
            let (rd, t) = match i.rest.split_once(',') {
                Some((d, t)) => (rv_reg(d)?, t),
                None => (1, i.rest),
            };
            let (b, o) = parse_rv_bo(t)?;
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

#[derive(Default)]
struct Graph<'a> {
    loc: &'a str,
    nodes: NodeMap,
    names: BTreeMap<String, u64>,
    spans: Vec<(u64, u64)>,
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
    fn add_node(&mut self, addr: u64, end: u64, name: &str) {
        self.names.entry(name.into()).or_insert(addr);
        let e = self
            .nodes
            .entry(addr)
            .or_insert_with(|| (end, name.into(), BTreeSet::new()));
        if e.0 <= addr || end > e.0 {
            e.0 = end;
        }
        if name == "_start" {
            e.1 = "_start".into();
        }
    }
    fn edge(&mut self, tgt: Option<u64>, call: bool, span: (u64, u64), i: &Insn<'_>) {
        let annot = i.annot.as_deref().and_then(|a| self.names.get(a).copied());
        let Some(t) = tgt.or(annot) else {
            if call {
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
        } else {
            let w = format!("unresolved 0x{t:x}");
            self.ierr("UNRESOLVED_CALL_TARGET", &w, span.0, i);
        }
    }
    fn audit_insn(&mut self, isa: Isa, insns: &[Insn<'_>], idx: usize, span: (u64, u64)) {
        const ICT: &str = "INDIRECT_CONTROL_TRANSFER";
        const IC: &str = "INDIRECT_CALL";
        let (i, o) = (&insns[idx], span.0);
        if is_trap(isa, &i.mn) {
            self.ierr("FORBIDDEN_TRAP_INSN", "trap", o, i);
        }
        if is_hw_float(isa, &i.mn, i.rest) {
            self.ierr("FORBIDDEN_HW_FLOAT_INSN", "HW FP/NEON", o, i);
        }
        if is_dynamic_sp(isa, i) {
            self.ierr("DYNAMIC_SP_ADJUSTMENT", "dynamic SP", o, i);
        }
        let t = branch_target(i.rest, isa);
        match isa {
            Isa::Thumb2 | Isa::Arm => {
                let (st, cond) = arm_stem(&i.mn);
                let f = i.rest.split(',').next().unwrap_or("").trim();
                match st {
                    "tbb" | "tbh" | "bxj" => self.ierr(ICT, "table branch", o, i),
                    s if s.starts_with("rfe") => self.ierr(ICT, "rfe", o, i),
                    "bx" if arm_reg(f) != Some(14) => self.ierr(ICT, "indirect bx", o, i),
                    "blx" if arm_reg(f).is_some() => self.ierr(IC, "indirect blx", o, i),
                    "bl" | "blx" => self.edge(t, true, span, i),
                    "b" | "cbz" | "cbnz" => self.edge(t, false, span, i),
                    "pop" | "bx" => {}
                    "ldm" | "ldmia" | "ldmfd" | "ldmdb" => {
                        let regs = i.rest.split('{').nth(1).unwrap_or("");
                        let pc = regs
                            .split([',', '-', '}', ' '])
                            .any(|p| arm_reg(p) == Some(15));
                        let pop =
                            !cond && st != "ldmdb" && f.ends_with('!') && arm_reg(f) == Some(13);
                        if pc && !pop {
                            self.ierr(ICT, "indirect PC load", o, i);
                        }
                    }
                    "ldr" if arm_reg(f) == Some(15) => {
                        let s = i.rest.replace(' ', "").to_ascii_lowercase();
                        if cond || !s.ends_with("[sp],#4") {
                            self.ierr(ICT, "indirect PC ldr", o, i);
                        }
                    }
                    _ if !has(ARM_NO_DST, st) && arm_reg(f) == Some(15) => {
                        self.ierr(ICT, "indirect PC write", o, i);
                    }
                    _ => {}
                }
            }
            Isa::AArch64 => match i.mn.as_str() {
                m if has(A64_IND, m) => self.ierr(IC, "indirect AArch64 call", o, i),
                "ret" => {
                    let op = i.rest.trim().to_ascii_lowercase();
                    if !op.is_empty() && !matches!(op.as_str(), "lr" | "x30") {
                        self.ierr(ICT, "non-LR ret", o, i);
                    }
                }
                "bl" => self.edge(t, true, span, i),
                m if is_a64_branch(m) => self.edge(t, false, span, i),
                _ => {}
            },
            Isa::Rv32Imac => match i.mn.as_str() {
                "ret" => {}
                "call" | "c.jal" => self.edge(t, true, span, i),
                "jal" => {
                    let j = i
                        .rest
                        .split_once(',')
                        .is_some_and(|(d, _)| rv_reg(d) == Some(0));
                    self.edge(t, !j, span, i);
                }
                m if matches!(m, "j" | "c.j" | "tail") || has(RV32_BR, m) => {
                    self.edge(t, false, span, i);
                }
                "jalr" | "c.jalr" | "jr" | "c.jr" => {
                    match resolve_rv32_jalr(insns, idx, &self.nodes) {
                        Some(None) => {}
                        Some(Some((dt, call))) => self.edge(Some(dt), call, span, i),
                        None => self.ierr(IC, "indirect RV32", o, i),
                    }
                }
                _ => {}
            },
        }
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
    let mut g = Graph {
        loc,
        ..Default::default()
    };
    if !audit.stack_sizes_present {
        let m = format!("{} missing `.stack_sizes`", tgt.triple);
        g.err("MISSING_STACK_SIZES_SECTION", m);
    }
    for f in &audit.functions {
        if f.section == ".text" || f.section.starts_with(".text.") {
            g.add_node(f.addr, f.addr.saturating_add(f.size), &f.demangled);
        }
    }
    let text_secs = parse_text_disasm(disasm, isa);
    for (_, labels, insns) in &text_secs {
        let sec_end = insns.last().map(|x| x.addr.saturating_add(4));
        for (i, (addr, name)) in labels.iter().enumerate() {
            let next = labels.get(i + 1).map(|(a, _)| *a).or(sec_end);
            g.add_node(*addr, next.unwrap_or(addr.saturating_add(4)), name);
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
        for (idx, i) in insns.iter().enumerate() {
            let is_d = maps.is_some_and(|m| {
                let p = m.partition_point(|(a, _)| *a <= i.addr);
                p > 0 && m[p - 1].1
            });
            if is_d {
                continue;
            }
            if is_undecoded_insn(&i.mn) {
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
                continue;
            }
            match owner_of(&g.spans, i.addr) {
                Some(span) => g.audit_insn(isa, insns, idx, span),
                None if !matches!(i.mn.as_str(), "nop" | "nop.w" | "c.nop") => {
                    g.err(
                        "UNMAPPED_TEXT_INSN",
                        format!("unmapped insn in `{sec_name}` @ 0x{:x}: {}", i.addr, i.raw),
                    );
                }
                None => {}
            }
        }
    }

    let root = g
        .names
        .get("_start")
        .copied()
        .or_else(|| g.nodes.contains_key(&audit.entry).then_some(audit.entry));
    let (mut call_bytes, mut worst_chain) = (0u64, Vec::new());
    if let Some(root_addr) = root {
        let align = isa.abi_align();
        let raw_of = |a: u64| audit.stack_sizes.get(&a).copied().unwrap_or(0);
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
                let frame = align_up(raw_of(done.addr), align);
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

        if !cyclic {
            if let Some(Visit::Done(peak, _)) = visit.get(&root_addr).copied() {
                call_bytes = peak;
            }
            let mut cur = Some(root_addr);
            while let Some(addr) = cur {
                let raw_frame = raw_of(addr);
                let aligned_frame = align_up(raw_frame, align);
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
        let m = format!("`_start` (0x{:x}) missing in `.text`", audit.entry);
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
    StackReport {
        ok: g.errors.is_empty(),
        call_bytes,
        irq_reserve: tgt.irq_reserve,
        total_bytes,
        budget,
        worst_chain,
        errors: g.errors,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::elf::binary::FunctionSym;
    use crate::elf::targets::find_target;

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
            ram_bytes: 0,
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
        let d = "Disassembly of section .text:\n0000000040000100 <_start>:\n40000100:\tstp x29, x30, [sp, #-0x10]!\n40000104:\tbl 0x40000120 <light>\n40000108:\tbl 0x40000110 <heavy>\n4000010c:\tret\n0000000040000110 <heavy>:\n40000110:\tsub sp, sp, #0x1, lsl #0xc\n40000114:\tbl 0x40000130 <leaf>\n40000118:\tadd sp, sp, #0x1, lsl #0xc\n4000011c:\tret\n0000000040000120 <light>:\n40000120:\tsub sp, sp, #0x80\n40000124:\tret\n0000000040000130 <leaf>:\n40000130:\tret\n";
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
        let cyc = "Disassembly of section .text:\n00000100 <_start>:\n 100:\tbl 0x108 <alpha> @ imm\n 104:\tbx lr\n00000108 <alpha>:\n 108:\tbl 0x110 <beta>\n 10c:\tbx lr\n00000110 <beta>:\n 110:\tb.w 0x108 <alpha>\n";
        assert!(
            analyze_stack_from_disasm(&a, cyc, t, 4096, "a.elf")
                .errors
                .iter()
                .any(|e| e.code == "STACK_RECURSION_CYCLE")
        );

        let a2 = make_audit(t, 0x100, &[("_start", 0x100, 0x20, Some(16))]);
        let bad = "Disassembly of section .text:\n00000100 <_start>:\n 100:\tblx r0\n 104:\tvadd.f32 s0, s0, s1\n 108:\tudf #0\n 10c:\tsub sp, sp, r1\n 110:\tbx lr\n";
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
        let ok_d = "Disassembly of section .text:\n80000100 <_start>:\n80000100:\taddi sp, sp, -16\n80000104:\tauipc ra, 0x0\n80000108:\tjalr 12(ra)\n8000010c:\tret\n80000110 <callee>:\n80000110:\taddi sp, sp, -32\n80000114:\taddi sp, sp, 32\n80000118:\tret\n";
        let ok = analyze_stack_from_disasm(&a, ok_d, t, 4096, "rv32.elf");
        assert!(ok.ok && ok.call_bytes == 48 && ok.total_bytes == 192);
        let bad_d = "Disassembly of section .text:\n80000100 <_start>:\n80000100:\tjalr ra, 0(a0)\n80000104:\tret\n";
        assert!(
            analyze_stack_from_disasm(&a, bad_d, t, 4096, "rv32.elf")
                .errors
                .iter()
                .any(|e| e.code == "INDIRECT_CALL")
        );
    }
}
