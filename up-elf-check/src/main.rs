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

use up_elf_check::binary::{self, BinaryAudit};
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

fn eval_static(
    elf: &Path,
    bin: &BinaryAudit,
    budget: u64,
    obj: &Path,
    base_ms: u64,
    id: String,
) -> Result<(CheckLine, Vec<Failure>), CliError> {
    let t0 = Instant::now();
    let stk = stack::analyze_stack(elf, bin, bin.target, budget, obj)?;
    let duration_ms = base_ms.saturating_add(ms(t0));
    let mut errs = bin.errors.clone();
    errs.extend(stk.errors.clone());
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
    let sa = binary::audit_elf_file(elf, Some(tgt), true)?;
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

fn audit_one(cfg: &BuildCfg<'_>, tgt: &'static TargetSpec) -> TargetOutcome {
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
    let mut bin = binary::audit_elf_file(&built.audit_elf, Some(tgt), false)?;
    let audit_loc = built.audit_elf.display().to_string();
    if let Some(reach_err) =
        binary::check_subject_reachability(&bin, &cfg.subject.package_name, &audit_loc)
    {
        bin.errors.push(reach_err);
    }
    let dur = built.build_ms.saturating_add(ms(t0));
    let (chk, mut errs) = eval_static(
        &built.audit_elf,
        &bin,
        cfg.stack_budget,
        &cfg.tc.llvm_objdump,
        dur,
        id,
    )?;
    let mut lines = vec![chk];
    if cfg.build_smoke {
        let (qc, qe) = run_qemu(tgt, built.smoke_elf.as_deref())?;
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
                    let out = audit_one(&cfg, tgt);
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

fn run_scan(args: &ScanArgs) -> Result<(Vec<CheckLine>, Vec<Failure>), CliError> {
    check_budget(args.stack_budget, "scan")?;
    let obj = build::discover_llvm_objdump_only()?;
    let (mut lines, mut errors) = (Vec::new(), Vec::new());
    for path in &args.elfs {
        let t0 = Instant::now();
        let bin = binary::audit_elf_file(path, None, false)?;
        let id = format!("scan/{}", path.display());
        let (chk, errs) = eval_static(path, &bin, args.stack_budget, &obj, ms(t0), id)?;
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
