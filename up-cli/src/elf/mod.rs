// SPDX-License-Identifier: Apache-2.0

//! Bare-metal ELF audit, stack-bound analysis, and QEMU smoke runner (`up elf`).

pub mod binary;
pub mod build;
pub mod qemu;
pub mod stack;
pub mod targets;

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::Instant;

use serde_json::{Value, json};

use crate::cli::{ElfArgs, ElfAuditArgs, ElfCommand, ElfScanArgs};
use crate::common::{CheckResult, CliError, Ctx, Failure, RunOutcome, resolve_jobs};
use crate::elf::binary::BinaryAudit;
use crate::elf::build::BuildCfg;
use crate::elf::targets::TargetSpec;

type TargetRes = Result<(Vec<CheckResult>, Vec<Failure>, Value), CliError>;

pub fn run(args: &ElfArgs, ctx: &Ctx) -> Result<RunOutcome, CliError> {
    match &args.command {
        ElfCommand::Audit(a) => run_audit(a, ctx),
        ElfCommand::Scan(s) => run_scan(s, ctx),
    }
}

fn ms(t0: Instant) -> u64 {
    u64::try_from(t0.elapsed().as_millis()).unwrap_or(u64::MAX)
}

fn check_budget(budget: u64, sub: &str) -> Result<(), CliError> {
    if budget == 0 {
        let h = format!("up elf {sub} --help");
        return Err(CliError::usage("`--stack-budget` must be > 0", h));
    }
    Ok(())
}

fn rel_path_label(repo: &Path, path: &Path) -> String {
    let canon = fs::canonicalize(repo).unwrap_or_else(|_| repo.to_path_buf());
    if let Ok(rel) = path.strip_prefix(&canon) {
        return rel.display().to_string();
    }
    path.file_name()
        .and_then(|n| n.to_str())
        .map_or_else(|| path.display().to_string(), str::to_string)
}

fn finish(
    mode: &str,
    repo: &Path,
    c: Vec<CheckResult>,
    e: Vec<Failure>,
    t0: Instant,
    b: u64,
) -> RunOutcome {
    RunOutcome::from_checks("elf", repo, c, e, t0.elapsed())
        .with_meta("mode", json!(mode))
        .with_meta("stack_budget", json!(b))
        .with_meta("qemu_emulated_only", json!(true))
}

fn eval_static(
    elf: &Path,
    bin: &BinaryAudit,
    budget: u64,
    obj: &Path,
    base_ms: u64,
    id: String,
) -> Result<(CheckResult, Vec<Failure>, Value), CliError> {
    let (tgt, t0) = (bin.target, Instant::now());
    let stk = stack::analyze_stack(elf, bin, tgt, budget, obj)?;
    let dur = base_ms.saturating_add(ms(t0));
    let mut errs = bin.errors.clone();
    errs.extend(stk.errors.clone());
    let (tot, call, irq) = (stk.total_bytes, stk.call_bytes, stk.irq_reserve);
    let (rom, data, bss) = (bin.rom_bytes, bin.data_bytes, bin.bss_bytes);
    let chk = if errs.is_empty() {
        let m = format!(
            "stack={tot}B/{budget}B (call={call}B+IRQ={irq}B), rom={rom}B, data={data}B, bss={bss}B"
        );
        CheckResult::pass(id, dur, m)
    } else {
        let n = errs.len();
        CheckResult::fail(
            id,
            dur,
            format!("{n} violation(s) (stack={tot}B/{budget}B, data={data}B)"),
        )
    };
    let ch = stack::format_chain(&stk.worst_chain, irq);
    let meta = json!({
        "target": tgt.triple, "isa": tgt.isa.as_str(), "rom_bytes": rom, "ram_bytes": bin.ram_bytes,
        "data_bytes": data, "bss_bytes": bss, "stack_call_bytes": call, "stack_irq_reserve": irq,
        "stack_total_bytes": tot, "stack_budget": budget, "worst_case_chain": ch,
    });
    Ok((chk, errs, meta))
}

fn run_qemu(
    tgt: &'static TargetSpec,
    smoke: Option<&Path>,
) -> Result<(CheckResult, Vec<Failure>, Value), CliError> {
    let (id, ev) = (format!("qemu/{}", tgt.triple), qemu::QEMU_EVIDENCE_TAG);
    let Some(elf) = smoke else {
        let m = json!({"status": "SKIPPED_STATIC_ONLY"});
        return Ok((CheckResult::skip(id, 0, "static-only"), vec![], m));
    };
    let sa = binary::audit_elf_file(elf, Some(tgt), true)?;
    if !sa.errors.is_empty() {
        let msg = format!("smoke.elf failed {} check(s)", sa.errors.len());
        let m = json!({"status": "SMOKE_ELF_REJECTED", "evidence": ev});
        return Ok((CheckResult::fail(id, 0, msg), sa.errors, m));
    }
    match qemu::run_qemu_smoke(tgt, elf, qemu::QEMU_DEFAULT_TIMEOUT)? {
        Ok(q) => {
            let (p, b, e) = (q.passed, &q.qemu_bin, q.evidence);
            let msg = format!("passed={p} failed=0 ({b}, {e})");
            let m = json!({"status": "PASS", "qemu_bin": b, "passed": p, "failed": 0, "duration_ms": q.duration_ms, "evidence": e});
            Ok((CheckResult::pass(id, q.duration_ms, msg), vec![], m))
        }
        Err(f) => {
            let st = if f.code == "QEMU_TIMEOUT" {
                "TIMEOUT"
            } else {
                "FAIL"
            };
            let detail = f.message.lines().next().unwrap_or(&f.message);
            let c = CheckResult::fail(id, 0, detail);
            Ok((c, vec![f], json!({"status": st, "evidence": ev})))
        }
    }
}

fn audit_one(cfg: &BuildCfg<'_>, tgt: &'static TargetSpec) -> TargetRes {
    let id = format!("elf/{}", tgt.triple);
    let built = match build::build_target(cfg, tgt)? {
        Ok(b) => b,
        Err(f) => {
            let m =
                json!({"target": tgt.triple, "isa": tgt.isa.as_str(), "status": "BUILD_FAILED"});
            let detail = f.message.lines().next().unwrap_or(&f.message);
            let c = CheckResult::fail(id, 0, detail);
            return Ok((vec![c], vec![f], m));
        }
    };
    let t0 = Instant::now();
    let bin = binary::audit_elf_file(&built.audit_elf, Some(tgt), false)?;
    let dur = built.build_ms.saturating_add(ms(t0));
    let obj = &cfg.tc.llvm_objdump;
    let (chk, mut errs, mut meta) =
        eval_static(&built.audit_elf, &bin, cfg.stack_budget, obj, dur, id)?;
    let mut checks = vec![chk];
    let qm = if cfg.build_smoke {
        let (qc, qe, qm) = run_qemu(tgt, built.smoke_elf.as_deref())?;
        checks.push(qc);
        errs.extend(qe);
        Some(qm)
    } else {
        None
    };
    if let Some(o) = meta.as_object_mut() {
        o.insert("build_ms".into(), json!(built.build_ms));
        if let Some(q) = qm {
            o.insert("qemu".into(), q);
        }
    }
    Ok((checks, errs, meta))
}

fn compute_worker_jobs(jobs: usize, target_count: usize) -> (usize, usize) {
    let workers = jobs.min(target_count).max(1);
    let cargo_jobs = (jobs / workers).max(1);
    (workers, cargo_jobs)
}

fn run_audit(args: &ElfAuditArgs, ctx: &Ctx) -> Result<RunOutcome, CliError> {
    let t0 = Instant::now();
    check_budget(args.stack_budget, "audit")?;
    let selected = targets::resolve_targets(&args.target)?;
    let tc = build::discover_toolchain()?;
    let (subjects, skipped) =
        build::discover_subjects_with_skips(&ctx.repo, args.crate_dir.as_deref(), args.qemu)?;
    let cache_root = build::resolve_cache_root(args.target_dir.as_deref(), &tc.rustc_key);
    let jobs = resolve_jobs(args.jobs);
    let tasks: Vec<_> = subjects
        .iter()
        .flat_map(|subject| selected.iter().map(move |&target| (subject, target)))
        .collect();
    let (workers, cargo_jobs) = compute_worker_jobs(jobs, tasks.len());
    let next = AtomicUsize::new(0);
    let res = Mutex::new(BTreeMap::new());
    thread::scope(|s| {
        for _ in 0..workers {
            s.spawn(|| {
                loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    let Some(&(subject, tgt)) = tasks.get(i) else {
                        break;
                    };
                    let cfg = BuildCfg {
                        tc: &tc,
                        subject,
                        cache_root: &cache_root,
                        stack_budget: args.stack_budget,
                        build_smoke: args.qemu,
                        cargo_jobs,
                    };
                    let r = audit_one(&cfg, tgt);
                    if let Ok(mut g) = res.lock() {
                        g.insert(i, r);
                    }
                }
            });
        }
    });
    let (mut checks, mut errors, mut metas) = (Vec::new(), Vec::new(), Vec::new());
    for (i, entry) in res.into_inner().unwrap_or_else(|p| p.into_inner()) {
        let (mut c, mut e, mut m) = entry?;
        if subjects.len() > 1 {
            let (subject, target) = tasks[i];
            let name = &subject.package_name;
            for check in &mut c {
                if let Some((stage, _)) = check.id.split_once('/') {
                    check.id = format!("{stage}/{name}/{}", target.triple);
                }
            }
            for err in &mut e {
                err.message = format!("{name}: {}", err.message);
            }
            m["crate_name"] = json!(name);
            m["probe_path"] = json!(rel_path_label(&ctx.repo, &subject.probe_path));
            if let Some(path) = &subject.smoke_path {
                m["smoke_path"] = json!(rel_path_label(&ctx.repo, path));
            }
        }
        checks.extend(c);
        errors.extend(e);
        metas.push(m);
    }
    for name in skipped {
        checks.push(CheckResult::skip(
            format!("elf/{name}"),
            0,
            "no declared ELF probe",
        ));
    }
    let mut out = finish("audit", &ctx.repo, checks, errors, t0, args.stack_budget)
        .with_meta("toolchain", json!(tc.channel))
        .with_meta("qemu_enabled", json!(args.qemu))
        .with_meta("workers", json!(workers))
        .with_meta("targets", Value::Array(metas));
    if let [subject] = subjects.as_slice() {
        out = out
            .with_meta("crate_name", json!(subject.package_name))
            .with_meta(
                "probe_path",
                json!(rel_path_label(&ctx.repo, &subject.probe_path)),
            );
        if let Some(smoke_path) = &subject.smoke_path {
            out = out.with_meta("smoke_path", json!(rel_path_label(&ctx.repo, smoke_path)));
        }
    }
    Ok(out)
}

fn run_scan(args: &ElfScanArgs, ctx: &Ctx) -> Result<RunOutcome, CliError> {
    let t0 = Instant::now();
    check_budget(args.stack_budget, "scan")?;
    let obj = build::discover_llvm_objdump_only()?;
    let (mut checks, mut errors, mut metas) = (Vec::new(), Vec::new(), Vec::new());
    for raw in &args.elfs {
        let path = if raw.is_absolute() || raw.exists() {
            raw.clone()
        } else {
            ctx.repo.join(raw)
        };
        let one = Instant::now();
        let bin = binary::audit_elf_file(&path, None, false)?;
        let label = raw.display().to_string();
        let id = format!("scan/{label}");
        let (chk, errs, mut meta) = eval_static(&path, &bin, args.stack_budget, &obj, ms(one), id)?;
        if let Some(o) = meta.as_object_mut() {
            o.insert("path".into(), json!(label));
        }
        checks.push(chk);
        errors.extend(errs);
        metas.push(meta);
    }
    let out = finish("scan", &ctx.repo, checks, errors, t0, args.stack_budget);
    Ok(out.with_meta("elfs", Value::Array(metas)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn zero_stack_budget_is_rejected_with_rc2() {
        let tmp = tempfile::tempdir().unwrap();
        let ctx = Ctx::new(tmp.path().to_path_buf(), false);
        let audit = ElfArgs {
            command: ElfCommand::Audit(ElfAuditArgs {
                target: vec![],
                target_dir: None,
                stack_budget: 0,
                qemu: false,
                jobs: None,
                crate_dir: None,
            }),
        };
        let e1 = run(&audit, &ctx).unwrap_err();
        assert_eq!((e1.exit_code, e1.failure.code.as_str()), (2, "CLI_USAGE"));
        let scan = ElfArgs {
            command: ElfCommand::Scan(ElfScanArgs {
                stack_budget: 0,
                elfs: vec![PathBuf::from("x.elf")],
            }),
        };
        let e2 = run(&scan, &ctx).unwrap_err();
        assert_eq!((e2.exit_code, e2.failure.code.as_str()), (2, "CLI_USAGE"));
    }

    #[test]
    fn qemu_timeout_exits_124_and_omits_duplicate_qualification_meta() {
        let tmp = tempfile::tempdir().unwrap();
        let f = Failure::new("QEMU_TIMEOUT", "QEMU timed out after 30s")
            .at("thumbv7em-none-eabihf")
            .with_next("up elf audit --target thumbv7em-none-eabihf --qemu")
            .with_exit_code(124);
        let chk = CheckResult::fail("qemu/thumbv7em-none-eabihf", 0, f.message.clone());
        let out = finish(
            "audit",
            tmp.path(),
            vec![chk],
            vec![f],
            Instant::now(),
            4096,
        );
        assert_eq!(out.exit_code, 124);
        assert_eq!(out.verdict, "TIMEOUT");
        assert!(!out.ok);
        assert!(!out.meta.contains_key("product_qualification_pass"));
        assert!(
            out.disclosures
                .contains(&"PRODUCT_QUALIFICATION_PASS=false")
        );
    }

    #[test]
    fn cargo_jobs_scales_with_jobs_per_worker() {
        assert_eq!(compute_worker_jobs(1, 5), (1, 1));
        assert_eq!(compute_worker_jobs(2, 5), (2, 1));
        assert_eq!(compute_worker_jobs(5, 5), (5, 1));
        assert_eq!(compute_worker_jobs(10, 5), (5, 2));
        assert_eq!(compute_worker_jobs(16, 5), (5, 3));
        assert_eq!(compute_worker_jobs(64, 5), (5, 12));
        assert_eq!(compute_worker_jobs(8, 1), (1, 8));
        assert_eq!(compute_worker_jobs(4, 0), (1, 4));
    }
}
