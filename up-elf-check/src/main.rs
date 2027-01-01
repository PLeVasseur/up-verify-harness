// SPDX-License-Identifier: Apache-2.0

//! Thin CLI for `up-elf-check` (`audit` and `scan`).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::Instant;

use clap::{Args, Parser, Subcommand};

use up_elf_check::binary::{self, BinaryAudit, SubjectReachabilityPolicy};
use up_elf_check::build::{self, BuildCfg};
use up_elf_check::qemu;
use up_elf_check::stack;
use up_elf_check::targets::{self, TargetSpec};
use up_elf_check::{CliError, Failure, resolve_jobs};

#[derive(Debug, Parser)]
#[command(
    name = "up-elf-check",
    version,
    about = "Bare-metal 5-ISA ELF, call-graph stack bound, and QEMU smoke auditor"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Build bare-metal targets for a crate, audit ELF/stack invariants, and optionally run QEMU.
    Audit(AuditArgs),
    /// Statically inspect one or more linked bare-metal ELF binaries offline.
    Scan(ScanArgs),
}

#[derive(Debug, Args)]
struct AuditArgs {
    /// Subject crate directory containing `Cargo.toml`.
    #[arg(long, default_value = ".", value_name = "DIR")]
    crate_dir: PathBuf,
    /// Explicit path to bare-metal probe file (default: `<crate-dir>/verification/elf/probe.rs` or `elf_probe.rs`).
    #[arg(long, value_name = "FILE")]
    probe: Option<PathBuf>,
    /// Explicit path to QEMU smoke file (default: `<crate-dir>/verification/elf/smoke.rs` or `elf_smoke.rs`).
    #[arg(long, value_name = "FILE")]
    smoke: Option<PathBuf>,
    /// Bare-metal target triple(s) or `all` (CSV/repeatable, default: all).
    #[arg(long, value_name = "TRIPLE")]
    target: Vec<String>,
    /// Override Cargo target/harness cache directory for ELF builds.
    #[arg(long, value_name = "DIR")]
    target_dir: Option<PathBuf>,
    /// Worst-case stack + IRQ byte budget.
    #[arg(long, default_value_t = 4096, value_name = "BYTES")]
    stack_budget: u64,
    /// Minimum distinct call-graph-reachable subject `.text*` functions required in audit.elf and smoke.elf
    /// (default: 2, or 1 when `--required-symbol` is provided).
    #[arg(long, value_name = "N")]
    min_subject_symbols: Option<usize>,
    /// Minimum total non-nop decoded instructions across reachable subject `.text*` functions
    /// (default: 16, or 8 when `--required-symbol` is provided).
    #[arg(long, value_name = "N")]
    min_subject_insns: Option<usize>,
    /// Subject-crate symbol(s) that must be reachable from `_start` in audit.elf and smoke.elf
    /// (repeatable; intact generic names with `<...>` and commas are preserved).
    #[arg(long, value_name = "SYM")]
    required_symbol: Vec<String>,
    /// Execute QEMU semihosting smoke tests (QEMU_EMULATED_ONLY).
    #[arg(long)]
    qemu: bool,
    /// Parallel build/audit workers (clamped to available parallelism).
    #[arg(short = 'j', long, value_name = "N")]
    jobs: Option<usize>,
}

#[derive(Debug, Args)]
struct ScanArgs {
    /// Worst-case stack + IRQ byte budget.
    #[arg(long, default_value_t = 4096, value_name = "BYTES")]
    stack_budget: u64,
    /// Optional subject crate/package name to enforce `_start` call-graph reachability during `scan`.
    #[arg(long, value_name = "PKG")]
    subject_crate: Option<String>,
    /// Minimum distinct reachable subject `.text*` functions (requires `--subject-crate`).
    #[arg(long, value_name = "N")]
    min_subject_symbols: Option<usize>,
    /// Minimum total non-nop decoded subject instructions (requires `--subject-crate`).
    #[arg(long, value_name = "N")]
    min_subject_insns: Option<usize>,
    /// Subject-crate symbol(s) required to be reachable from `_start` (requires `--subject-crate`,
    /// repeatable; intact generic names with `<...>` and commas are preserved).
    #[arg(long, value_name = "SYM")]
    required_symbol: Vec<String>,
    /// One or more ELF binary paths to audit.
    #[arg(required = true, value_name = "ELF")]
    elfs: Vec<PathBuf>,
}

struct CheckLine {
    passed: bool,
    id: String,
    duration_ms: u64,
    detail: String,
}

type TargetOutcome = Result<(Vec<CheckLine>, Vec<Failure>), CliError>;

fn ms(t0: Instant) -> u64 {
    u64::try_from(t0.elapsed().as_millis()).unwrap_or(u64::MAX)
}

fn check_budget(budget: u64, sub: &str) -> Result<(), CliError> {
    if budget == 0 {
        return Err(CliError::usage(
            "`--stack-budget` must be > 0",
            format!("up-elf-check {sub} --help"),
        ));
    }
    Ok(())
}

fn parse_required_symbols(raw: &[String], sub: &str) -> Result<Vec<String>, CliError> {
    let mut out = Vec::with_capacity(raw.len());
    for entry in raw {
        if entry.contains('<') || entry.contains('>') {
            let trimmed = entry.trim();
            if trimmed.is_empty() {
                return Err(CliError::usage(
                    "`--required-symbol` entries must be non-empty",
                    format!("up-elf-check {sub} --help"),
                ));
            }
            out.push(trimmed.to_string());
        } else {
            for part in entry.split(',') {
                let trimmed = part.trim();
                if trimmed.is_empty() {
                    return Err(CliError::usage(
                        "`--required-symbol` entries must be non-empty",
                        format!("up-elf-check {sub} --help"),
                    ));
                }
                out.push(trimmed.to_string());
            }
        }
    }
    Ok(out)
}

fn check_reachability_args(
    min_symbols: Option<usize>,
    min_insns: Option<usize>,
    raw_required: &[String],
    sub: &str,
) -> Result<Vec<String>, CliError> {
    if min_symbols == Some(0) {
        return Err(CliError::usage(
            "`--min-subject-symbols` must be >= 1",
            format!("up-elf-check {sub} --help"),
        ));
    }
    if min_insns == Some(0) {
        return Err(CliError::usage(
            "`--min-subject-insns` must be >= 1",
            format!("up-elf-check {sub} --help"),
        ));
    }
    parse_required_symbols(raw_required, sub)
}

fn eval_static(
    elf: &Path,
    bin: &BinaryAudit,
    budget: u64,
    obj: &Path,
    base_ms: u64,
    id: String,
    subject_check: Option<(&str, &str, &SubjectReachabilityPolicy<'_>)>,
) -> Result<(CheckLine, Vec<Failure>), CliError> {
    let t0 = Instant::now();
    let stk = stack::analyze_stack(elf, bin, bin.target, budget, obj)?;
    let duration_ms = base_ms.saturating_add(ms(t0));
    let mut errs = bin.errors.clone();
    errs.extend(stk.errors.clone());
    if let Some((pkg, artifact, policy)) = subject_check {
        let loc = elf.display().to_string();
        errs.extend(binary::check_subject_reachability(
            bin,
            &stk.reachability,
            pkg,
            &loc,
            artifact,
            policy,
        ));
    }
    let (tot, call, irq) = (stk.total_bytes, stk.call_bytes, stk.irq_reserve);
    let (rom, data, bss) = (bin.rom_bytes, bin.data_bytes, bin.bss_bytes);
    let line = if errs.is_empty() {
        CheckLine {
            passed: true,
            id,
            duration_ms,
            detail: format!(
                "stack={tot}B/{budget}B (call={call}B+IRQ={irq}B), rom={rom}B, data={data}B, bss={bss}B"
            ),
        }
    } else {
        CheckLine {
            passed: false,
            id,
            duration_ms,
            detail: format!(
                "{} violation(s) (stack={tot}B/{budget}B, data={data}B)",
                errs.len()
            ),
        }
    };
    Ok((line, errs))
}

fn run_qemu(
    tgt: &'static TargetSpec,
    smoke: Option<&Path>,
    obj: &Path,
    subject_pkg: &str,
    policy: &SubjectReachabilityPolicy<'_>,
) -> Result<(CheckLine, Vec<Failure>), CliError> {
    let id = format!("qemu/{}", tgt.triple);
    let Some(elf) = smoke else {
        let msg = format!(
            "missing smoke.elf for `{}` while `--qemu` is active",
            tgt.triple
        );
        return Ok((
            CheckLine {
                passed: false,
                id,
                duration_ms: 0,
                detail: msg.clone(),
            },
            vec![Failure::new("QEMU_SMOKE_MISSING", msg).at(tgt.triple)],
        ));
    };
    let mut sa = binary::audit_elf_file(elf, Some(tgt), true)?;
    let reach = stack::analyze_call_graph_reachability(elf, &sa, tgt, obj)?;
    let smoke_loc = elf.display().to_string();
    sa.errors.extend(binary::check_subject_reachability(
        &sa,
        &reach,
        subject_pkg,
        &smoke_loc,
        "smoke.elf",
        policy,
    ));
    if !sa.errors.is_empty() {
        return Ok((
            CheckLine {
                passed: false,
                id,
                duration_ms: 0,
                detail: format!("smoke.elf failed {} check(s)", sa.errors.len()),
            },
            sa.errors,
        ));
    }
    match qemu::run_qemu_smoke(tgt, elf, qemu::QEMU_DEFAULT_TIMEOUT)? {
        Ok(q) => Ok((
            CheckLine {
                passed: true,
                id,
                duration_ms: q.duration_ms,
                detail: format!(
                    "passed={} failed=0 ({}, {})",
                    q.passed, q.qemu_bin, q.evidence
                ),
            },
            vec![],
        )),
        Err(f) => {
            let detail = f.message.lines().next().unwrap_or(&f.message).to_string();
            Ok((
                CheckLine {
                    passed: false,
                    id,
                    duration_ms: 0,
                    detail,
                },
                vec![f],
            ))
        }
    }
}

fn audit_one(
    cfg: &BuildCfg<'_>,
    tgt: &'static TargetSpec,
    policy: &SubjectReachabilityPolicy<'_>,
) -> TargetOutcome {
    let id = format!("elf/{}", tgt.triple);
    let built = match build::build_target(cfg, tgt)? {
        Ok(b) => b,
        Err(f) => {
            let detail = f.message.lines().next().unwrap_or(&f.message).to_string();
            return Ok((
                vec![CheckLine {
                    passed: false,
                    id,
                    duration_ms: 0,
                    detail,
                }],
                vec![f],
            ));
        }
    };
    let t0 = Instant::now();
    let bin = binary::audit_elf_file(&built.audit_elf, Some(tgt), false)?;
    let dur = built.build_ms.saturating_add(ms(t0));
    let (chk, mut errs) = eval_static(
        &built.audit_elf,
        &bin,
        cfg.stack_budget,
        &cfg.tc.llvm_objdump,
        dur,
        id,
        Some((&cfg.subject.package_name, "audit.elf", policy)),
    )?;
    let mut lines = vec![chk];
    if cfg.build_smoke {
        let (qc, qe) = run_qemu(
            tgt,
            built.smoke_elf.as_deref(),
            &cfg.tc.llvm_objdump,
            &cfg.subject.package_name,
            policy,
        )?;
        lines.push(qc);
        errs.extend(qe);
    }
    drop(built);
    Ok((lines, errs))
}

fn compute_worker_jobs(jobs: usize, target_count: usize) -> (usize, usize) {
    let workers = jobs.min(target_count).max(1);
    let cargo_jobs = (jobs / workers).max(1);
    (workers, cargo_jobs)
}

fn run_audit(args: &AuditArgs) -> Result<(Vec<CheckLine>, Vec<Failure>), CliError> {
    check_budget(args.stack_budget, "audit")?;
    let required_symbols = check_reachability_args(
        args.min_subject_symbols,
        args.min_subject_insns,
        &args.required_symbol,
        "audit",
    )?;
    let policy = SubjectReachabilityPolicy::resolve(
        args.min_subject_symbols,
        args.min_subject_insns,
        &required_symbols,
    );
    let selected = targets::resolve_targets(&args.target)?;
    let tc = build::discover_toolchain()?;
    let subject = build::load_subject(
        &args.crate_dir,
        args.probe.as_deref(),
        args.smoke.as_deref(),
        args.qemu,
    )?;
    let cache_root = build::resolve_cache_root(args.target_dir.as_deref(), &tc.rustc_key);
    let (workers, cargo_jobs) = compute_worker_jobs(resolve_jobs(args.jobs), selected.len());
    let next = AtomicUsize::new(0);
    let res = Mutex::new(BTreeMap::new());
    thread::scope(|s| {
        for _ in 0..workers {
            let policy_ref = &policy;
            s.spawn(|| {
                loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    let Some(&tgt) = selected.get(i) else {
                        break;
                    };
                    let cfg = BuildCfg {
                        tc: &tc,
                        subject: &subject,
                        cache_root: &cache_root,
                        stack_budget: args.stack_budget,
                        build_smoke: args.qemu,
                        cargo_jobs,
                    };
                    let out = audit_one(&cfg, tgt, policy_ref);
                    if let Ok(mut g) = res.lock() {
                        g.insert(i, out);
                    }
                }
            });
        }
    });
    let (mut lines, mut errors) = (Vec::new(), Vec::new());
    for (_, entry) in res.into_inner().unwrap_or_else(|p| p.into_inner()) {
        let (c, e) = entry?;
        lines.extend(c);
        errors.extend(e);
    }
    Ok((lines, errors))
}

#[derive(Debug)]
struct ScanSubjectCfg {
    package_name: String,
    min_symbols: Option<usize>,
    min_insns: Option<usize>,
    required_symbols: Vec<String>,
}

fn validate_scan_subject(args: &ScanArgs) -> Result<Option<ScanSubjectCfg>, CliError> {
    if let Some(pkg) = args.subject_crate.as_deref() {
        let trimmed = pkg.trim();
        if trimmed.is_empty() {
            return Err(CliError::usage(
                "`--subject-crate` must be non-empty",
                "up-elf-check scan --help",
            ));
        }
        let required_symbols = check_reachability_args(
            args.min_subject_symbols,
            args.min_subject_insns,
            &args.required_symbol,
            "scan",
        )?;
        return Ok(Some(ScanSubjectCfg {
            package_name: trimmed.to_string(),
            min_symbols: args.min_subject_symbols,
            min_insns: args.min_subject_insns,
            required_symbols,
        }));
    }
    if args.min_subject_symbols.is_some()
        || args.min_subject_insns.is_some()
        || !args.required_symbol.is_empty()
    {
        return Err(CliError::usage(
            "`--min-subject-symbols`, `--min-subject-insns`, and `--required-symbol` require `--subject-crate`",
            "up-elf-check scan --help",
        ));
    }
    Ok(None)
}

fn run_scan(args: &ScanArgs) -> Result<(Vec<CheckLine>, Vec<Failure>), CliError> {
    check_budget(args.stack_budget, "scan")?;
    let subject_cfg = validate_scan_subject(args)?;
    let obj = build::discover_llvm_objdump_only()?;
    let (mut lines, mut errors) = (Vec::new(), Vec::new());
    for path in &args.elfs {
        let t0 = Instant::now();
        let bin = binary::audit_elf_file(path, None, false)?;
        let id = format!("scan/{}", path.display());
        let policy = subject_cfg.as_ref().map(|cfg| {
            SubjectReachabilityPolicy::resolve(
                cfg.min_symbols,
                cfg.min_insns,
                &cfg.required_symbols,
            )
        });
        let check_arg = subject_cfg
            .as_ref()
            .zip(policy.as_ref())
            .map(|(cfg, pol)| (cfg.package_name.as_str(), "scan.elf", pol));
        let (chk, errs) = eval_static(path, &bin, args.stack_budget, &obj, ms(t0), id, check_arg)?;
        lines.push(chk);
        errors.extend(errs);
    }
    Ok((lines, errors))
}

fn exit_code_for_failures(errors: &[Failure]) -> u8 {
    if errors.is_empty() {
        return 0;
    }
    if errors.iter().any(|f| f.exit_code == Some(124)) {
        return 124;
    }
    1
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let res = match &cli.command {
        Command::Audit(a) => run_audit(a),
        Command::Scan(s) => run_scan(s),
    };
    match res {
        Ok((lines, errors)) => {
            for c in &lines {
                let tag = if c.passed { "PASS" } else { "FAIL" };
                println!("[{tag}] {} ({}ms) - {}", c.id, c.duration_ms, c.detail);
            }
            for (idx, f) in errors.iter().enumerate() {
                eprintln!("  {}. {f}", idx + 1);
                if let Some(cmd) = f.next_cmd.as_deref() {
                    eprintln!("     next: {cmd}");
                }
            }
            ExitCode::from(exit_code_for_failures(&errors))
        }
        Err(err) => {
            eprintln!("{err}");
            if let Some(cmd) = err.failure.next_cmd.as_deref() {
                eprintln!("next: {cmd}");
            }
            ExitCode::from(u8::try_from(err.exit_code).unwrap_or(2))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_stack_budget_is_rejected_with_rc2() {
        let e1 = check_budget(0, "audit").unwrap_err();
        assert_eq!((e1.exit_code, e1.failure.code.as_str()), (2, "CLI_USAGE"));
        let e2 = check_budget(0, "scan").unwrap_err();
        assert_eq!((e2.exit_code, e2.failure.code.as_str()), (2, "CLI_USAGE"));
    }

    #[test]
    fn qemu_timeout_maps_to_exit_124() {
        let f = Failure::new("QEMU_TIMEOUT", "QEMU timed out after 30s").with_exit_code(124);
        assert_eq!(exit_code_for_failures(&[f]), 124);
        assert_eq!(exit_code_for_failures(&[]), 0);
    }

    #[test]
    fn reachability_cli_validation_and_generic_required_symbols_work() {
        let e1 = check_reachability_args(Some(0), Some(8), &[], "audit").unwrap_err();
        assert_eq!((e1.exit_code, e1.failure.code.as_str()), (2, "CLI_USAGE"));
        let e2 = check_reachability_args(Some(2), Some(0), &[], "audit").unwrap_err();
        assert_eq!((e2.exit_code, e2.failure.code.as_str()), (2, "CLI_USAGE"));
        let e3 =
            check_reachability_args(Some(2), Some(8), &["  ".to_string()], "audit").unwrap_err();
        assert_eq!((e3.exit_code, e3.failure.code.as_str()), (2, "CLI_USAGE"));
        let e_csv =
            check_reachability_args(None, None, &["a,,b".to_string()], "audit").unwrap_err();
        assert_eq!(
            (e_csv.exit_code, e_csv.failure.code.as_str()),
            (2, "CLI_USAGE")
        );
        assert_eq!(
            check_reachability_args(None, None, &["hex::a,hex::b".to_string()], "audit").unwrap(),
            vec!["hex::a".to_string(), "hex::b".to_string()]
        );

        // Multi-argument generic method and trait impl names with commas stay intact via CLI.
        let cli = Cli::try_parse_from([
            "up-elf-check",
            "audit",
            "--required-symbol",
            "up_core::codec::encode_pair::<u8, u16>",
            "--required-symbol",
            "<up_core::FixedBuf<u8, 16> as core::cmp::PartialEq>::eq",
        ])
        .unwrap();
        let Command::Audit(audit_args) = cli.command else {
            panic!("expected Audit command");
        };
        let parsed = check_reachability_args(
            audit_args.min_subject_symbols,
            audit_args.min_subject_insns,
            &audit_args.required_symbol,
            "audit",
        )
        .unwrap();
        assert_eq!(
            parsed,
            vec![
                "up_core::codec::encode_pair::<u8, u16>".to_string(),
                "<up_core::FixedBuf<u8, 16> as core::cmp::PartialEq>::eq".to_string(),
            ]
        );

        let scan_missing_pkg = ScanArgs {
            stack_budget: 4096,
            subject_crate: None,
            min_subject_symbols: Some(2),
            min_subject_insns: None,
            required_symbol: vec![],
            elfs: vec![PathBuf::from("a.elf")],
        };
        let e4 = validate_scan_subject(&scan_missing_pkg).unwrap_err();
        assert_eq!((e4.exit_code, e4.failure.code.as_str()), (2, "CLI_USAGE"));

        let scan_with_pkg = ScanArgs {
            stack_budget: 4096,
            subject_crate: Some("up-core".into()),
            min_subject_symbols: None,
            min_subject_insns: None,
            required_symbol: vec!["codec::encode_pair::<u8, u16>".into()],
            elfs: vec![PathBuf::from("a.elf")],
        };
        let cfg = validate_scan_subject(&scan_with_pkg).unwrap().unwrap();
        let pol = SubjectReachabilityPolicy::resolve(
            cfg.min_symbols,
            cfg.min_insns,
            &cfg.required_symbols,
        );
        assert_eq!(cfg.package_name, "up-core");
        assert_eq!(pol.min_symbols, 1);
        assert_eq!(pol.min_insns, binary::DEFAULT_MIN_NONTRIVIAL_FN_INSNS);
        assert_eq!(
            pol.required_symbols,
            &["codec::encode_pair::<u8, u16>".to_string()]
        );
    }

    fn build_thumb_elf_with_code(
        text_bytes: &[u8],
        syms: &[(&str, u32, u32)],
        stack_sizes: &[(u32, u8)],
    ) -> Vec<u8> {
        use object::elf;
        let add = |buf: &mut Vec<u8>, s: &str| -> u32 {
            let off = buf.len() as u32;
            buf.extend_from_slice(s.as_bytes());
            buf.push(0);
            off
        };
        let mut shstr = vec![0u8];
        let sn: Vec<u32> = [".text", ".stack_sizes", ".symtab", ".strtab", ".shstrtab"]
            .into_iter()
            .map(|s| add(&mut shstr, s))
            .collect();
        let (mut strtab, mut symtab) = (vec![0u8], vec![0u8; 16]);
        // Emit Thumb mapping symbol `$t` at 0x100 (STB_LOCAL, STT_NOTYPE) so llvm-objdump
        // disassembles `.text` as Thumb-2 rather than A32.
        for w in [add(&mut strtab, "$t"), 0x100u32, 0u32] {
            symtab.extend_from_slice(&w.to_le_bytes());
        }
        symtab.extend_from_slice(&[(elf::STB_LOCAL << 4) | elf::STT_NOTYPE, 0]);
        symtab.extend_from_slice(&1u16.to_le_bytes());
        for &(name, val, size) in syms {
            for w in [add(&mut strtab, name), val, size] {
                symtab.extend_from_slice(&w.to_le_bytes());
            }
            symtab.extend_from_slice(&[(elf::STB_GLOBAL << 4) | elf::STT_FUNC, 0]);
            symtab.extend_from_slice(&1u16.to_le_bytes());
        }
        let mut ss = Vec::new();
        for &(addr, frame) in stack_sizes {
            ss.extend_from_slice(&addr.to_le_bytes());
            ss.push(frame);
        }
        let text_len = text_bytes.len() as u32;
        let text_off = 52u32 + 32u32;
        let ss_off = text_off + text_len;
        let sym_off = ss_off + ss.len() as u32;
        let str_off = sym_off + symtab.len() as u32;
        let shstr_off = str_off + strtab.len() as u32;
        let raw_end = shstr_off + shstr.len() as u32;
        let pad = (4 - (raw_end % 4)) % 4;
        let shoff = raw_end + pad;
        let mut out = vec![0x7f, b'E', b'L', b'F', 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        for w in [elf::ET_EXEC, targets::EM_ARM] {
            out.extend_from_slice(&w.to_le_bytes());
        }
        for w in [1u32, 0x101, 52, shoff, 0x0500_0400] {
            out.extend_from_slice(&w.to_le_bytes());
        }
        for w in [52u16, 32, 1, 40, 6, 5] {
            out.extend_from_slice(&w.to_le_bytes());
        }
        for w in [
            elf::PT_LOAD,
            text_off,
            0x100,
            0x100,
            text_len,
            text_len,
            elf::PF_R | elf::PF_X,
            4,
        ] {
            out.extend_from_slice(&w.to_le_bytes());
        }
        for chunk in [text_bytes, &ss, &symtab, &strtab, &shstr] {
            out.extend_from_slice(chunk);
        }
        out.resize(out.len() + pad as usize, 0);
        let shs: [[u32; 10]; 6] = [
            [0; 10],
            [
                sn[0],
                elf::SHT_PROGBITS,
                elf::SHF_ALLOC | elf::SHF_EXECINSTR,
                0x100,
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
                0,
                0,
                ss_off,
                ss.len() as u32,
                0,
                0,
                4,
                0,
            ],
            [
                sn[2],
                elf::SHT_SYMTAB,
                0,
                0,
                sym_off,
                symtab.len() as u32,
                4,
                2,
                4,
                16,
            ],
            [
                sn[3],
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
                sn[4],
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
    fn planted_bug_break_test_end_to_end_real_elf_disasm_in_scan_and_run_qemu() {
        let obj = build::discover_llvm_objdump_only()
            .expect("llvm-objdump required for planted-bug ELF break-test");
        let tgt = targets::find_target("thumbv7em-none-eabihf").unwrap();
        let td = tempfile::tempdir().unwrap();

        // Real Thumb machine code starting at 0x100 (42 bytes, zero padding):
        //   0x100 (10B): _start -> bl 0x10a; bl 0x11a; bx lr
        //   0x10a (16B): fn1 (8 non-nop insns)
        //   0x11a (16B): fn2 (8 non-nop insns)
        let fn1_body: [u8; 16] = [
            0x01, 0x20, // movs r0, #1
            0x02, 0x30, // adds r0, #2
            0x40, 0x00, // lsls r0, r0, #1
            0x03, 0x30, // adds r0, #3
            0x48, 0x40, // eors r0, r1
            0x40, 0x08, // lsrs r0, r0, #1
            0x04, 0x30, // adds r0, #4
            0x70, 0x47, // bx lr
        ];
        let fn2_body: [u8; 16] = [
            0x04, 0x20, // movs r0, #4
            0x05, 0x30, // adds r0, #5
            0x80, 0x00, // lsls r0, r0, #2
            0x06, 0x30, // adds r0, #6
            0x48, 0x40, // eors r0, r1
            0x40, 0x08, // lsrs r0, r0, #1
            0x07, 0x30, // adds r0, #7
            0x70, 0x47, // bx lr
        ];
        let mut real_code = Vec::new();
        real_code.extend_from_slice(&[
            0x00, 0xf0, 0x03, 0xf8, // bl 0x10a
            0x00, 0xf0, 0x09, 0xf8, // bl 0x11a
            0x70, 0x47, // bx lr
        ]);
        real_code.extend_from_slice(&fn1_body);
        real_code.extend_from_slice(&fn2_body);
        let real_syms = [
            ("_start", 0x101, 10),
            (
                "_ZN7up_core3hex11decode_byte17h0123456789abcdefE",
                0x10b,
                16,
            ),
            (
                "_ZN7up_core3hex11encode_byte17h0123456789abcdefE",
                0x11b,
                16,
            ),
        ];
        let real_ss = [(0x101, 8), (0x10b, 0), (0x11b, 0)];

        // Dummy trait impls (harness-owned) at the exact same call sites as real_code.
        let dummy_trait_syms = [
            ("_start", 0x101, 10),
            (
                "_ZN67_$LT$audit..probe..Dummy$u20$as$u20$up_core..UTransportCore$GT$4send17h0123456789abcdefE",
                0x10b,
                16,
            ),
            (
                "_ZN67_$LT$up_core..status..UCode$u20$as$u20$audit..probe..DummyTrait$GT$4fake17h0123456789abcdefE",
                0x11b,
                16,
            ),
        ];

        // Trivial-getter machine code: _start calls two 4-instruction frame-pointer getters (0x10a, 0x112).
        let trivial_code: Vec<u8> = vec![
            0x00, 0xf0, 0x03, 0xf8, // 0x100: bl 0x10a
            0x00, 0xf0, 0x05, 0xf8, // 0x104: bl 0x112
            0x70, 0x47, // 0x108: bx lr
            0x01, 0x20, 0x01, 0x30, 0x40, 0x00, 0x70, 0x47, // 0x10a: 4 insns
            0x02, 0x20, 0x01, 0x30, 0x40, 0x00, 0x70, 0x47, // 0x112: 4 insns
        ];
        let trivial_syms = [
            ("_start", 0x101, 10),
            ("_ZN7up_core3hex11decode_byte17h0123456789abcdefE", 0x10b, 8),
            ("_ZN7up_core3hex11encode_byte17h0123456789abcdefE", 0x113, 8),
        ];
        let trivial_ss = [(0x101, 8), (0x10b, 0), (0x113, 0)];

        // Dead-stub machine code: _start returns immediately; subject fns at 0x102 and 0x112 are unreferenced.
        let mut dead_code = vec![0x70, 0x47];
        dead_code.extend_from_slice(&fn1_body);
        dead_code.extend_from_slice(&fn2_body);
        let dead_syms = [
            ("_start", 0x101, 2),
            (
                "_ZN7up_core3hex11decode_byte17h0123456789abcdefE",
                0x103,
                16,
            ),
            (
                "_ZN7up_core3hex11encode_byte17h0123456789abcdefE",
                0x113,
                16,
            ),
        ];
        let dead_ss = [(0x101, 8), (0x103, 0), (0x113, 0)];

        // Break-test 1: dead unreferenced subject functions fail both scan and run_qemu.
        let dead_path = td.path().join("dead.elf");
        std::fs::write(
            &dead_path,
            build_thumb_elf_with_code(&dead_code, &dead_syms, &dead_ss),
        )
        .unwrap();
        let (dead_q, dead_qe) = run_qemu(
            tgt,
            Some(&dead_path),
            &obj,
            "up-core",
            &SubjectReachabilityPolicy::DEFAULT,
        )
        .unwrap();
        assert!(!dead_q.passed);
        assert_eq!(dead_qe[0].code, "SUBJECT_UNREACHABLE");

        let (_, dead_se) = run_scan(&ScanArgs {
            stack_budget: 4096,
            subject_crate: Some("up-core".into()),
            min_subject_symbols: None,
            min_subject_insns: None,
            required_symbol: vec![],
            elfs: vec![dead_path],
        })
        .unwrap();
        assert!(dead_se.iter().any(|f| f.code == "SUBJECT_UNREACHABLE"));

        // Break-test 2: harness-owned dummy trait impls fail SUBJECT_UNREACHABLE.
        let dummy_path = td.path().join("dummy_traits.elf");
        std::fs::write(
            &dummy_path,
            build_thumb_elf_with_code(&real_code, &dummy_trait_syms, &real_ss),
        )
        .unwrap();
        let (dum_q, dum_qe) = run_qemu(
            tgt,
            Some(&dummy_path),
            &obj,
            "up-core",
            &SubjectReachabilityPolicy::DEFAULT,
        )
        .unwrap();
        assert!(!dum_q.passed);
        assert_eq!(dum_qe[0].code, "SUBJECT_UNREACHABLE");

        let (_, dum_se) = run_scan(&ScanArgs {
            stack_budget: 4096,
            subject_crate: Some("up-core".into()),
            min_subject_symbols: None,
            min_subject_insns: None,
            required_symbol: vec![],
            elfs: vec![dummy_path],
        })
        .unwrap();
        assert!(dum_se.iter().any(|f| f.code == "SUBJECT_UNREACHABLE"));

        // Break-test 3: 2 trivial 2-instruction getters fail SUBJECT_TRIVIAL_CODE.
        let triv_path = td.path().join("trivial_getters.elf");
        std::fs::write(
            &triv_path,
            build_thumb_elf_with_code(&trivial_code, &trivial_syms, &trivial_ss),
        )
        .unwrap();
        let (triv_q, triv_qe) = run_qemu(
            tgt,
            Some(&triv_path),
            &obj,
            "up-core",
            &SubjectReachabilityPolicy::DEFAULT,
        )
        .unwrap();
        assert!(!triv_q.passed);
        assert_eq!(triv_qe[0].code, "SUBJECT_TRIVIAL_CODE");

        let (_, triv_se) = run_scan(&ScanArgs {
            stack_budget: 4096,
            subject_crate: Some("up-core".into()),
            min_subject_symbols: None,
            min_subject_insns: None,
            required_symbol: vec![],
            elfs: vec![triv_path],
        })
        .unwrap();
        assert!(triv_se.iter().any(|f| f.code == "SUBJECT_TRIVIAL_CODE"));

        // Positive control: real 2-function non-trivial subject call PASSES scan with required symbols.
        let real_path = td.path().join("real.elf");
        std::fs::write(
            &real_path,
            build_thumb_elf_with_code(&real_code, &real_syms, &real_ss),
        )
        .unwrap();
        let (ok_lines, ok_errs) = run_scan(&ScanArgs {
            stack_budget: 4096,
            subject_crate: Some("up-core".into()),
            min_subject_symbols: None,
            min_subject_insns: None,
            required_symbol: vec!["hex::decode_byte".into(), "hex::encode_byte".into()],
            elfs: vec![real_path.clone()],
        })
        .unwrap();
        assert!(ok_errs.is_empty(), "unexpected errors: {ok_errs:?}");
        assert!(ok_lines[0].passed);

        // Break-test 4: missing required symbol fails SUBJECT_REQUIRED_SYMBOL_MISSING.
        let (_, miss_errs) = run_scan(&ScanArgs {
            stack_budget: 4096,
            subject_crate: Some("up-core".into()),
            min_subject_symbols: None,
            min_subject_insns: None,
            required_symbol: vec!["wire::encode_framed".into()],
            elfs: vec![real_path],
        })
        .unwrap();
        assert_eq!(miss_errs.len(), 1);
        assert_eq!(miss_errs[0].code, "SUBJECT_REQUIRED_SYMBOL_MISSING");
    }

    #[test]
    fn cargo_jobs_scales_with_jobs_per_worker() {
        assert_eq!(compute_worker_jobs(1, 5), (1, 1));
        assert_eq!(compute_worker_jobs(2, 5), (2, 1));
        assert_eq!(compute_worker_jobs(5, 5), (5, 1));
        assert_eq!(compute_worker_jobs(10, 5), (5, 2));
        assert_eq!(compute_worker_jobs(16, 5), (5, 3));
        assert_eq!(compute_worker_jobs(8, 1), (1, 8));
        assert_eq!(compute_worker_jobs(4, 0), (1, 4));
    }
}
