// SPDX-License-Identifier: Apache-2.0
//! Parallel declarative verification pipeline (`up verify`).
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ffi::{OsStr, OsString};
use std::io;
#[cfg(unix)]
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Condvar, LazyLock, Mutex, OnceLock};
use std::time::Instant;
use std::{env, fs, thread};

use regex::Regex;
#[cfg(unix)]
use rustix::fs::{FlockOperation, flock};
#[cfg(unix)]
use rustix::io::retry_on_intr;
use serde_json::{Map, Value, json};
use toml::Value as TomlValue;
use walkdir::WalkDir;

use crate::cli::{Cli, Command as CliCommand, ElfArgs, ElfCommand, VerifyArgs};
use crate::common::{
    CheckResult, CliError, Ctx, Failure, RunOutcome, absolutize_path, canonical_or, config_dir_for,
    configure_warm_cargo, env_path, exe_dir, find_rust_tool, find_tool, find_tool_with, fnv1a_64,
    format_cmd_failure, is_executable_file, materialize_builtin_config_dir, os_env,
    path_with_cargo_bin, prepend_path, resolve_cargo_incremental, resolve_jobs,
    resolve_lean_threads, run_cmd_capture, strip_rust_comments_and_strings, warm_target_dir,
    write_file_atomic_if_missing,
};
use crate::proofs::{
    EnvFn, LEAN_ENV, LEAN_ENV_SCRUB, LeanCheckJson, TIER2_HINT, check_lake_symlinks,
    format_invalid_lean_check_msg, has_lakefile, parse_lean_check_json, project_dir,
    prune_orphan_lake_artifacts, reject_extract_only_in_ci_with, reject_lake_only_in_ci_with,
    reject_no_nanoda_in_ci_with, resolve_pinned_lake_and_sysroot, resolve_tool_with,
    run_nanoda_pipe, should_emit_run_banner, validate_lean_check_ok_json,
};
use crate::registry::{Registry, WorkspaceProfile};
use crate::verify_tools::{
    CAREFUL_HINT, CHECK32_TARGETS, Check32CompilePlan, PPC_TARGET, QEMU_PPC_HINT, QemuPpcPlan,
    build_check32_command, build_check32_qemu_ppc_command, plan_qemu_ppc, prepare_careful_run,
    resolve_check32_compile_plan,
};

const TC_SAFETY: &str = "+1.88.0";
pub(crate) const TC_HOST: &str = "+1.100.1";
pub(crate) const TC_NIGHTLY: &str = "+nightly-2026-12-01";
const TIER0_HINT: &str = "${UP_HARNESS_DIR:-../up-verify-harness}/scripts/bootstrap.sh --tier 0 && ${UP_HARNESS_DIR:-../up-verify-harness}/scripts/doctor.sh";
const TIER0_FULL_HINT: &str = "${UP_HARNESS_DIR:-../up-verify-harness}/scripts/bootstrap.sh --tier 0 && ${UP_HARNESS_DIR:-../up-verify-harness}/scripts/doctor.sh --full";
const TIER1_HINT: &str = "${UP_HARNESS_DIR:-../up-verify-harness}/scripts/bootstrap.sh --tier 1 && ${UP_HARNESS_DIR:-../up-verify-harness}/scripts/doctor.sh";
const TIER3_HINT: &str = "${UP_HARNESS_DIR:-../up-verify-harness}/scripts/bootstrap.sh --tier 3 && ${UP_HARNESS_DIR:-../up-verify-harness}/scripts/doctor.sh --with-kani";
const CLIPPY_SAFETY: &str = include_str!("../../config/clippy-safety.toml");
pub(crate) const CARGO_BASE: [&str; 3] = ["--offline", "--locked", "--workspace"];
const JOB_VARS: [&str; 4] = [
    "CARGO_BUILD_JOBS",
    "RUST_TEST_THREADS",
    "NEXTEST_TEST_THREADS",
    "RAYON_NUM_THREADS",
];
const MIRI_FLAGS: &str = "-Zmiri-strict-provenance -Zmiri-symbolic-alignment-check \
    -Zmiri-preemption-rate=0.1 -Zmiri-provenance-gc=1000 -Zmiri-disable-leak-backtraces";
const STAGES: [&str; 18] = [
    "proofs",
    "lean",
    "boundary",
    "elf",
    "kani",
    "fmt",
    "clippy",
    "doc",
    "nextest",
    "deny",
    "hack",
    "machete",
    "check32",
    "miri",
    "asan",
    "tsan",
    "careful",
    "diagnostics",
];

fn parse_stage(raw: &str) -> Result<&'static str, CliError> {
    let k = raw.trim();
    if let Some(&s) = STAGES.iter().find(|&&s| s == k) {
        return Ok(s);
    }
    Err(CliError::usage(
        format!("unknown stage `{k}`; valid: {}", STAGES.join(", ")),
        "up verify --help",
    ))
}

#[derive(Debug, Clone)]
struct Workspace {
    label: &'static str,
    dir: PathBuf,
}

impl Workspace {
    fn is_safety(&self) -> bool {
        matches!(self.label, "safety-core" | "safety-bindings")
    }
    fn lane(&self) -> &'static str {
        match self.label {
            "safety-core" => "p0-safety",
            "safety-bindings" => "p0-bindings",
            "qm" => "p0-qm",
            _ => "p0-root",
        }
    }
}

fn discover_workspaces(repo: &Path) -> Vec<Workspace> {
    let mut wss: Vec<_> = ["safety-core", "safety-bindings", "qm"]
        .into_iter()
        .filter_map(|l| {
            let dir = repo.join(l);
            dir.join("Cargo.toml")
                .is_file()
                .then_some(Workspace { label: l, dir })
        })
        .collect();
    if wss.is_empty()
        && let Some((label, dir)) = [
            ("root", repo.to_path_buf()),
            ("up-cli", repo.join("up-cli")),
        ]
        .into_iter()
        .find(|(_, d)| d.join("Cargo.toml").is_file())
    {
        wss.push(Workspace { label, dir });
    }
    wss
}

fn discover_diagnostic_lanes(repo: &Path) -> Vec<(String, PathBuf)> {
    let mut lanes: Vec<_> = fs::read_dir(repo.join("verification/diagnostics"))
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let dir = e.path();
            if dir.is_dir() && dir.join("Cargo.toml").is_file() {
                Some((e.file_name().to_str()?.to_string(), dir))
            } else {
                None
            }
        })
        .collect();
    lanes.sort_by(|a, b| a.0.cmp(&b.0));
    lanes
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DenyPolicy {
    Safety,
    Diagnostics,
    Default,
}

fn deny_file(p: DenyPolicy) -> &'static str {
    match p {
        DenyPolicy::Safety => "deny-safety.toml",
        DenyPolicy::Diagnostics => "deny-diagnostics.toml",
        DenyPolicy::Default => "deny.toml",
    }
}

fn config_dirs(repo: &Path, cfg: Option<&Path>) -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = cfg.into_iter().map(Path::to_path_buf).collect();
    if let Some(p) = repo.parent() {
        dirs.push(p.join("up-verify-harness/config"));
        if repo.file_name() == Some(OsStr::new("up-cli")) {
            dirs.push(p.join("config"));
        }
    }
    if repo.join("up-cli/Cargo.toml").is_file()
        || repo.file_name() == Some(OsStr::new("up-verify-harness"))
    {
        dirs.push(repo.join("config"));
    }
    dirs
}

/// Resolve authoritative `cargo-deny` policy (never falls back to repo-local `deny.toml`).
fn resolve_deny_config_with(repo: &Path, pol: DenyPolicy, cfg: Option<&Path>) -> Option<PathBuf> {
    let name = deny_file(pol);
    config_dirs(repo, cfg)
        .into_iter()
        .map(|d| d.join(name))
        .find(|p| p.is_file())
}

fn resolve_deny_config(repo: &Path, pol: DenyPolicy) -> Result<PathBuf, CliError> {
    if let Some(p) = resolve_deny_config_with(repo, pol, config_dir_for(deny_file(pol))?.as_deref())
    {
        return Ok(p);
    }
    Ok(materialize_builtin_config_dir()?.join(deny_file(pol)))
}

/// Workspace `clippy.toml` -> per-crate `crates/*/clippy.toml` (`None`) -> safety-core fallback.
fn resolve_clippy_conf_dir_with(
    repo: &Path,
    ws: &Workspace,
    cfg: Option<&Path>,
) -> Result<Option<PathBuf>, CliError> {
    if ws.dir.join("clippy.toml").is_file() {
        return Ok(Some(ws.dir.clone()));
    }
    let per_crate = fs::read_dir(ws.dir.join("crates"))
        .is_ok_and(|r| r.flatten().any(|e| e.path().join("clippy.toml").is_file()));
    if per_crate || ws.label != "safety-core" {
        return Ok(None);
    }
    let body = config_dirs(repo, cfg)
        .into_iter()
        .find_map(|d| fs::read_to_string(d.join("clippy-safety.toml")).ok())
        .unwrap_or_else(|| CLIPPY_SAFETY.to_string());
    let dir = cache_root()
        .join("clippy-conf")
        .join(format!("{:016x}", fnv1a_64(body.as_bytes())));
    let path = dir.join("clippy.toml");
    if !path.is_file() {
        fs::create_dir_all(&dir)?;
        write_file_atomic_if_missing(&path, &body)?;
    }
    Ok(Some(dir))
}

fn has_no_nanoda_flag(extra: &[String]) -> bool {
    extra
        .iter()
        .any(|a| a == "--no-nanoda" || a.starts_with("--no-nanoda="))
}

fn has_extract_only_flag(extra: &[String]) -> bool {
    extra
        .iter()
        .any(|a| a == "--extract-only" || a.starts_with("--extract-only="))
}

fn has_lake_only_flag(extra: &[String]) -> bool {
    extra
        .iter()
        .any(|a| a == "--lake-only" || a.starts_with("--lake-only="))
}

fn extract_spec_audit_failures(
    parsed: Option<&Value>,
    stderr: &str,
    stdout: &str,
) -> (String, Vec<Failure>) {
    let errs: Vec<String> = parsed
        .and_then(|v| v.get("errors")?.as_array())
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    if !errs.is_empty() {
        let detail = if errs.len() == 1 {
            format!("lean.spec-audit: {}", errs[0])
        } else {
            format!(
                "lean.spec-audit: {} error(s); first: {}",
                errs.len(),
                errs[0]
            )
        };
        let fs = errs
            .into_iter()
            .map(|e| Failure::new("SPEC_AUDIT_FAILED", e).with_next("up verify --stage lean"))
            .collect();
        return (detail, fs);
    }
    let clean: String = stdout
        .lines()
        .filter(|l| !l.starts_with("ROOTS_READY"))
        .collect::<Vec<_>>()
        .join("\n");
    let fb_out = if clean.trim().is_empty() {
        stdout
    } else {
        &clean
    };
    let (first, diag) = format_cmd_failure(stderr, fb_out, "non-zero exit");
    let detail = format!("lean.spec-audit: {first}");
    let sep = if diag.contains('\n') { "\n" } else { " " };
    let msg = format!("lean.spec-audit:{sep}{diag}");
    (
        detail,
        vec![Failure::new("SPEC_AUDIT_FAILED", msg).with_next("up verify --stage lean")],
    )
}

fn eval_spec_audit_output(
    success: bool,
    stdout: &str,
    stderr: &str,
) -> Result<Value, (Option<Value>, String, Vec<Failure>)> {
    if success {
        return match validate_lean_check_ok_json(stdout) {
            LeanCheckJson::Ok(v) => Ok(v),
            LeanCheckJson::Outdated { parsed, reason } => {
                let detail = format!(
                    "lean.spec-audit: {}",
                    reason.lines().next().unwrap_or(&reason)
                );
                let failure = Failure::new("UP_LEAN_CHECK_OUTDATED", reason).with_next(TIER2_HINT);
                Err((Some(parsed), detail, vec![failure]))
            }
            LeanCheckJson::Invalid { parsed, reason } => {
                let msg = format_invalid_lean_check_msg(parsed.as_ref(), reason, stdout, stderr);
                let detail = format!("lean.spec-audit: {}", msg.lines().next().unwrap_or(&msg));
                let failure = Failure::new("LEAN_CHECK_INVALID_JSON", msg)
                    .with_next("up verify --stage lean");
                Err((parsed, detail, vec![failure]))
            }
        };
    }
    let parsed = parse_lean_check_json(stdout);
    let (detail, failures) = extract_spec_audit_failures(parsed.as_ref(), stderr, stdout);
    Err((parsed, detail, failures))
}

// --- Entrypoint, Planning & Scoped Bounded Parallel Runner ---

#[derive(Default)]
struct StageOut {
    checks: Vec<CheckResult>,
    failures: Vec<Failure>,
    stage_meta: BTreeMap<String, Value>,
    deny_configs: BTreeMap<String, String>,
    qemu_executed: Option<bool>,
    elf_partial_hint: Option<String>,
    san_stats: BTreeMap<SanitizerKind, TestStats>,
    test_stats: BTreeMap<&'static str, TestStats>,
}

fn merge_stage_out(dst: &mut StageOut, src: StageOut) {
    dst.checks.extend(src.checks);
    for failure in src.failures {
        if !dst.failures.contains(&failure) {
            dst.failures.push(failure);
        }
    }
    dst.stage_meta.extend(src.stage_meta);
    dst.deny_configs.extend(src.deny_configs);
    dst.qemu_executed = src.qemu_executed.or(dst.qemu_executed);
    dst.elf_partial_hint = src.elf_partial_hint.or(dst.elf_partial_hint.take());
    for (kind, stats) in src.san_stats {
        dst.san_stats.entry(kind).or_default().merge(stats);
    }
    for (stage, stats) in src.test_stats {
        dst.test_stats.entry(stage).or_default().merge(stats);
    }
}

fn finalize_sanitizer_totals(out: &mut StageOut) {
    for (&kind, stats) in &out.san_stats {
        if stats.runs > 0 && !stats.failed && stats.passed == 0 {
            let name = kind.name();
            let msg = format!(
                "{name}: 0 tests executed across {} workspace(s) under {name}",
                stats.runs
            );
            out.checks.push(CheckResult::fail(name, 0, &msg));
            out.failures.push(
                Failure::new(
                    format!("{}_NO_TESTS_EXECUTED", name.to_ascii_uppercase()),
                    msg,
                )
                .with_next(format!("up verify --stage {name}")),
            );
        }
    }
}

fn finalize_test_totals(out: &mut StageOut) {
    for (&stage, stats) in &out.test_stats {
        if stats.runs > 0 && !stats.failed && stats.passed == 0 {
            let (code, unit) = match stage {
                "diagnostics" => ("ZERO_TESTS_EXECUTED", "diagnostic lane(s)"),
                "careful" => ("CAREFUL_NO_TESTS_EXECUTED", "target(s)"),
                _ => ("ZERO_TESTS_EXECUTED", "workspace(s)"),
            };
            let msg = format!("{stage}: 0 tests executed across {} {unit}", stats.runs);
            out.checks.push(CheckResult::fail(stage, 0, &msg));
            out.failures
                .push(Failure::new(code, msg).with_next(format!("up verify --stage {stage}")));
        }
    }
}

enum Job<'a> {
    InProc(&'static str),
    Core(&'a Workspace, Vec<&'static str>),
    Cargo(&'static str, &'a Workspace),
    Deny(&'a Path, String, PathBuf, String),
    Diag(&'a str, &'a Path),
    Kani(&'a Workspace, &'static str, &'static str),
    Miri(&'a Workspace, bool),
    San(&'a Workspace, SanitizerKind),
    Careful(&'a str, &'a Path, bool, bool),
}

impl Job<'_> {
    fn fail_id(&self) -> String {
        match self {
            Job::InProc(stage) => (*stage).into(),
            Job::Core(ws, stages) => match stages.as_slice() {
                [stage] => format!("{stage}.{}", ws.label),
                _ => format!("verify.{}", ws.label),
            },
            Job::Cargo(stage, ws) | Job::Kani(ws, stage, _) => format!("{stage}.{}", ws.label),
            Job::Deny(_, _, _, id) => id.clone(),
            Job::Diag(name, _) => format!("diagnostics.{name}"),
            Job::Miri(ws, tb) => format!("{}.{}", miri_lane(*tb), ws.label),
            Job::San(ws, kind) => format!("{}.{}", kind.name(), ws.label),
            Job::Careful(name, _, true, _) => format!("careful.diagnostics.{name}"),
            Job::Careful(label, _, false, _) => format!("careful.{label}"),
        }
    }

    fn schedule_key(&self) -> (u8, bool, bool) {
        let prio = match self {
            Job::InProc("elf") => 0,
            Job::InProc("proofs" | "lean") => 1,
            Job::Core(..) => 2,
            Job::Kani(..) => 3,
            Job::Miri(_, true) => 4,
            Job::Miri(_, false) => 5,
            Job::San(..) | Job::Careful(..) => 6,
            Job::Cargo("hack" | "check32", _) => 7,
            Job::InProc("boundary") => 8,
            Job::Cargo("fmt" | "machete", _) => 9,
            Job::Deny(..) => 10,
            _ => 11,
        };
        let light = matches!(
            self,
            Job::InProc("boundary") | Job::Cargo("fmt" | "machete", _) | Job::Deny(..)
        );
        (prio, light, matches!(self, Job::InProc("elf")))
    }
}

struct Runner<'a> {
    repo: &'a Path,
    ctx: &'a Ctx,
    fast: bool,
    explicit: bool,
    multi_ws: bool,
    multi_diag: bool,
    elf_targets: Option<String>,
    elf_targets_from_cli: bool,
    extra: &'a [String],
    single: bool,
    cli_jobs: Option<usize>,
    nightly_vv: OnceLock<Result<String, CliError>>,
    miri_sysroot: OnceLock<Result<PathBuf, CliError>>,
}

/// Main entrypoint dispatched by `crate::dispatch` for `up verify`.
pub fn run(args: &VerifyArgs, ctx: &Ctx) -> Result<RunOutcome, CliError> {
    let started = Instant::now();
    reject_no_nanoda_in_ci_with(
        has_no_nanoda_flag(&args.extra),
        &os_env,
        "up verify --stage proofs",
    )?;
    reject_extract_only_in_ci_with(
        has_extract_only_flag(&args.extra),
        &os_env,
        "up verify --stage proofs",
    )?;
    reject_lake_only_in_ci_with(
        has_lake_only_flag(&args.extra),
        &os_env,
        "up verify --stage proofs",
    )?;
    if !ctx.repo.is_dir() {
        let msg = format!(
            "repository directory `{}` does not exist",
            ctx.repo.display()
        );
        return Err(CliError::config("REPO_NOT_FOUND", msg)
            .with_next("up -C \"<existing-repo-dir>\" verify"));
    }
    let repo = ctx.canonical_repo();
    let (wss, lanes) = (discover_workspaces(&repo), discover_diagnostic_lanes(&repo));
    let stages = plan_stages(args, &repo, &wss)?;
    if let [stage] = stages.as_slice() {
        reject_noop_extra(stage, &args.extra)?;
    }
    let env_elf = env::var("UP_ELF_TARGETS").ok();
    let (elf_targets, elf_targets_from_cli) =
        if args.elf_targets.is_some() || stages.contains(&"elf") {
            resolve_elf_targets(args.elf_targets.as_deref(), env_elf.as_deref())?
        } else {
            (None, false)
        };
    let (explicit, jobs) = (!args.stage.is_empty(), resolve_jobs(args.jobs));
    let r = Runner {
        repo: &repo,
        ctx,
        fast: args.fast,
        explicit,
        multi_ws: wss.len() > 1,
        multi_diag: lanes.len() > 1,
        elf_targets: elf_targets.clone(),
        elf_targets_from_cli,
        extra: &args.extra,
        single: stages.len() == 1,
        cli_jobs: args.jobs,
        nightly_vv: OnceLock::new(),
        miri_sysroot: OnceLock::new(),
    };
    let mut acc = StageOut::default();
    let mut items = r.expand_jobs(&wss, &lanes, &stages, jobs, &mut acc)?;
    if args.fast
        && let Some(i) = items
            .iter()
            .position(|it| matches!(it, Job::InProc("boundary")))
    {
        merge_stage_out(&mut acc, r.exec_job(items.remove(i), jobs));
    }
    let scheduled = items
        .into_iter()
        .map(|it| {
            let (p, l, e) = it.schedule_key();
            (it, p, l, e)
        })
        .collect();
    for part in run_parallel_budget(jobs, scheduled, |it, share| r.exec_job(it, share)) {
        merge_stage_out(&mut acc, part);
    }
    finalize_sanitizer_totals(&mut acc);
    finalize_test_totals(&mut acc);

    let mut out =
        RunOutcome::from_checks("verify", &repo, acc.checks, acc.failures, started.elapsed())
            .with_meta("jobs", json!(jobs))
            .with_meta("fast", json!(args.fast))
            .with_meta("planned_stages", json!(stages))
            .with_meta(
                "stages",
                Value::Object(acc.stage_meta.into_iter().collect()),
            );
    if stages.contains(&"elf") {
        out = out.with_meta(
            "elf_targets",
            json!(elf_targets.as_deref().unwrap_or("all")),
        );
    }
    if let Some(hint) = acc.elf_partial_hint
        && !out.errors.is_empty()
        && !out
            .errors
            .iter()
            .any(|f| f.next_cmd.as_deref() == Some(hint.as_str()))
    {
        out.next_cmd = Some(hint);
    }
    if !wss.is_empty() {
        let m = wss
            .iter()
            .map(|w| (w.label.to_string(), json!(resolve_ws_toolchain(w))))
            .collect();
        out = out.with_meta("toolchains", Value::Object(m));
    }
    if !acc.deny_configs.is_empty() {
        let m = acc
            .deny_configs
            .into_iter()
            .map(|(k, v)| (k, json!(v)))
            .collect();
        out = out.with_meta("deny_configs", Value::Object(m));
    }
    if let Some(q) = acc.qemu_executed {
        out = out.with_meta("qemu_emulated_only", json!(q));
    }
    if let Some(dir) = &args.out {
        fs::create_dir_all(dir)?;
        let body = serde_json::to_string_pretty(&out)
            .map_err(|e| CliError::config("SUMMARY_SER", e.to_string()).with_next("up verify"))?;
        fs::write(dir.join("verify-summary.json"), body)?;
    }
    Ok(out)
}

fn heavy_share(
    jobs: usize,
    avail: usize,
    remaining_heavy: usize,
    in_flight_heavy: usize,
    is_elf: bool,
) -> usize {
    let avail = avail.max(1);
    if remaining_heavy == 0 {
        return avail;
    }
    let max_conc = if jobs <= 2 {
        jobs.max(1)
    } else {
        (jobs / 2).clamp(2, 6)
    };
    let active = (1 + remaining_heavy).min(max_conc.saturating_sub(in_flight_heavy).max(1));
    let base = avail.div_ceil(active).max(1);
    let want = if is_elf && jobs >= 4 {
        (jobs / 2).clamp(2, 5).max(base)
    } else {
        base
    };
    want.clamp(1, avail)
}

struct PoolState<T> {
    queue: VecDeque<(usize, T, bool, bool)>,
    avail: usize,
    remaining_heavy: usize,
    in_flight_heavy: usize,
}

struct TokenGuard<'a, T> {
    state: &'a Mutex<PoolState<T>>,
    cv: &'a Condvar,
    share: usize,
    is_heavy: bool,
}

impl<T> Drop for TokenGuard<'_, T> {
    fn drop(&mut self) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.avail += self.share;
        if self.is_heavy {
            st.in_flight_heavy = st.in_flight_heavy.saturating_sub(1);
        }
        self.cv.notify_all();
    }
}

fn run_parallel_budget<T: Send, R: Send>(
    jobs: usize,
    items: Vec<(T, u8, bool, bool)>,
    f: impl Fn(T, usize) -> R + Sync,
) -> Vec<R> {
    let budget = jobs.max(1);
    if budget <= 1 || items.len() <= 1 {
        return items
            .into_iter()
            .map(|(it, _, light, _)| f(it, if light { 1 } else { budget }))
            .collect();
    }
    let mut indexed: Vec<(usize, T, u8, bool, bool)> = items
        .into_iter()
        .enumerate()
        .map(|(i, (it, p, l, e))| (i, it, p, l, e))
        .collect();
    indexed.sort_by_key(|(idx, _, prio, _, _)| (*prio, *idx));
    let total = indexed.len();
    let remaining_heavy = indexed.iter().filter(|(_, _, _, light, _)| !*light).count();
    let queue: VecDeque<_> = indexed
        .into_iter()
        .map(|(i, it, _, l, e)| (i, it, l, e))
        .collect();
    let state = Mutex::new(PoolState {
        queue,
        avail: budget,
        remaining_heavy,
        in_flight_heavy: 0,
    });
    let (cv, res) = (Condvar::new(), Mutex::new(Vec::with_capacity(total)));
    thread::scope(|s| {
        for _ in 0..budget.min(total) {
            s.spawn(|| {
                loop {
                    let (idx, item, share, is_heavy) = {
                        let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
                        loop {
                            if st.queue.is_empty() {
                                return;
                            }
                            if st.avail >= 1 {
                                break;
                            }
                            st = cv.wait(st).unwrap_or_else(|e| e.into_inner());
                        }
                        let (idx, item, light, is_elf) =
                            st.queue.pop_front().expect("checked non-empty");
                        let is_heavy = !light;
                        if is_heavy {
                            st.remaining_heavy = st.remaining_heavy.saturating_sub(1);
                        }
                        let share = if is_heavy {
                            heavy_share(
                                budget,
                                st.avail,
                                st.remaining_heavy,
                                st.in_flight_heavy,
                                is_elf,
                            )
                        } else {
                            1
                        };
                        st.avail -= share;
                        if is_heavy {
                            st.in_flight_heavy += 1;
                        }
                        if st.queue.is_empty() {
                            cv.notify_all();
                        }
                        (idx, item, share, is_heavy)
                    };
                    let guard = TokenGuard {
                        state: &state,
                        cv: &cv,
                        share,
                        is_heavy,
                    };
                    let out = f(item, share);
                    drop(guard);
                    res.lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .push((idx, out));
                }
            });
        }
    });
    let mut rows = res.into_inner().unwrap_or_else(|e| e.into_inner());
    rows.sort_by_key(|(i, _)| *i);
    rows.into_iter().map(|(_, o)| o).collect()
}

fn plan_stages(
    args: &VerifyArgs,
    repo: &Path,
    wss: &[Workspace],
) -> Result<Vec<&'static str>, CliError> {
    let err = "extra args after `--` require a single `--stage`";
    if !args.stage.is_empty() {
        let mut list = Vec::with_capacity(args.stage.len());
        for s in &args.stage {
            list.push(parse_stage(s)?);
        }
        list.sort_by_key(|s| STAGES.iter().position(|k| k == s).unwrap_or(STAGES.len()));
        list.dedup();
        if list.len() > 1 && !args.extra.is_empty() {
            return Err(CliError::usage(err, "up verify --help"));
        }
        return Ok(list);
    }
    if !args.extra.is_empty() {
        return Err(CliError::usage(err, "up verify --help"));
    }
    if wss.is_empty() && has_lakefile(repo) {
        return Ok(vec!["lean", "boundary"]);
    }
    if args.fast {
        return Ok(vec!["boundary", "fmt", "clippy", "nextest", "machete"]);
    }
    let mut list = Vec::new();
    if has_lakefile(&project_dir(repo)) {
        list.push("proofs");
    }
    list.push("boundary");
    if wss.iter().any(Workspace::is_safety) {
        list.extend(["elf", "kani"]);
    }
    if !wss.is_empty() {
        list.extend(["fmt", "clippy", "doc", "nextest", "deny", "hack", "machete"]);
        if wss.iter().any(|w| w.label == "qm") {
            list.push("check32");
        }
        list.push("miri");
    }
    Ok(list)
}

fn parse_sub(head: &[&str], extra: &[String]) -> Result<CliCommand, CliError> {
    let argv = head.iter().copied().chain(extra.iter().map(String::as_str));
    Cli::try_parse_styled(argv)
        .map(|c| c.command)
        .map_err(|e| CliError::usage(e.to_string(), format!("{} --help", head.join(" "))))
}

fn resolve_elf_targets(
    cli_targets: Option<&str>,
    env_targets: Option<&str>,
) -> Result<(Option<String>, bool), CliError> {
    if let Some(trimmed) = cli_targets.map(str::trim) {
        crate::elf::targets::resolve_targets(&[trimmed.to_string()])
            .map_err(|e| e.with_next("up verify --help"))?;
        return Ok((Some(trimmed.to_string()), true));
    }
    if let Some(trimmed) = env_targets.map(str::trim).filter(|s| !s.is_empty()) {
        crate::elf::targets::resolve_targets(&[trimmed.to_string()])
            .map_err(|e| e.with_next("env -u UP_ELF_TARGETS up verify"))?;
        return Ok((Some(trimmed.to_string()), false));
    }
    Ok((None, false))
}

fn apply_elf_partial_failure_hint(
    checks: &[CheckResult],
    errors: &mut [Failure],
    explicit: bool,
) -> Option<String> {
    if errors.is_empty() {
        return None;
    }
    let (mut order, mut passed, mut failed) = (Vec::new(), BTreeSet::new(), BTreeSet::new());
    for chk in checks {
        let Some(triple) = chk
            .id
            .strip_prefix("elf/")
            .or_else(|| chk.id.strip_prefix("qemu/"))
        else {
            continue;
        };
        let triple = triple.rsplit('/').next().unwrap_or(triple);
        if !order.contains(&triple) {
            order.push(triple);
        }
        match chk.status {
            "PASS" => {
                passed.insert(triple);
            }
            "FAIL" => {
                failed.insert(triple);
            }
            _ => {}
        }
    }
    let passing: Vec<&str> = order
        .into_iter()
        .filter(|t| passed.contains(t) && !failed.contains(t))
        .collect();
    if passing.is_empty() || failed.is_empty() {
        return None;
    }
    let csv = passing.join(",");
    let hint = if explicit {
        format!("up verify --stage elf --elf-targets {csv}")
    } else {
        format!("up verify --elf-targets {csv}")
    };
    for err in errors.iter_mut() {
        err.next_cmd.get_or_insert_with(|| hint.clone());
    }
    Some(hint)
}

/// All verify plans that include ELF default to QEMU unless fast or explicitly disabled.
fn plan_elf_audit_args(
    fast: bool,
    elf_targets: Option<&str>,
    elf_targets_from_cli: bool,
    extra: &[String],
    jobs: usize,
) -> Result<ElfArgs, CliError> {
    let (q, no) = (
        extra.iter().any(|a| a == "--qemu"),
        extra.iter().any(|a| a == "--no-qemu"),
    );
    if q && no {
        return Err(CliError::usage(
            "`--qemu` and `--no-qemu` conflict",
            "up elf audit --help",
        ));
    }
    let fwd: Vec<String> = extra
        .iter()
        .filter(|a| a.as_str() != "--no-qemu")
        .cloned()
        .collect();
    let CliCommand::Elf(mut args) = parse_sub(&["up", "elf", "audit"], &fwd)? else {
        unreachable!()
    };
    if let ElfCommand::Audit(a) = &mut args.command {
        if let Some(csv) = elf_targets {
            if a.target.is_empty() {
                a.target.push(csv.to_string());
            } else if elf_targets_from_cli {
                return Err(CliError::usage(
                    "`--elf-targets` conflicts with `-- --target`",
                    "up verify --help",
                ));
            }
        }
        let _ = crate::elf::targets::resolve_targets(&a.target)?;
        a.jobs.get_or_insert(jobs);
        a.qemu = !no && (a.qemu || !fast);
    }
    Ok(args)
}

impl Runner<'_> {
    fn expand_jobs<'a>(
        &self,
        wss: &'a [Workspace],
        lanes: &'a [(String, PathBuf)],
        stages: &[&'static str],
        jobs: usize,
        out: &mut StageOut,
    ) -> Result<Vec<Job<'a>>, CliError> {
        let mut items = Vec::new();
        let mut core_done = false;
        let core: Vec<_> = stages
            .iter()
            .copied()
            .filter(|s| matches!(*s, "clippy" | "doc" | "nextest"))
            .collect();
        let has_elf = has_elf_target(wss, self.extra);
        for &s in stages {
            match s {
                "boundary" | "proofs" | "lean" | "elf" => {
                    if s == "boundary" && self.single {
                        let _ = parse_sub(&["up", "boundary"], self.extra)?;
                    } else if s == "proofs" && self.explicit {
                        let _ = parse_sub(&["up", "proofs"], self.extra)?;
                    } else if s == "lean" && self.explicit {
                        let _ = parse_lean_extra(self.extra)?;
                    } else if s == "elf" && self.explicit {
                        let _ = plan_elf_audit_args(
                            self.fast,
                            self.elf_targets.as_deref(),
                            self.elf_targets_from_cli,
                            self.extra,
                            jobs,
                        )?;
                    }
                    let ready = match s {
                        "proofs" => has_lakefile(&project_dir(self.repo)),
                        "lean" => has_lakefile(self.repo),
                        "elf" => has_elf,
                        _ => true,
                    };
                    if ready {
                        items.push(Job::InProc(s));
                    } else if s == "proofs" && self.explicit {
                        let msg = format!(
                            "missing proofs/lakefile.toml or proofs/lakefile.lean under `{}`",
                            self.repo.display()
                        );
                        out.checks.push(CheckResult::fail(s, 0, &msg));
                        out.failures.push(
                            Failure::new("PROOFS_MISSING_LAKEFILE", msg)
                                .at(self.repo.join("proofs").display().to_string())
                                .with_next("up -C \"<repo>\" verify --stage proofs"),
                        );
                    } else if s == "lean" && self.explicit {
                        let msg = format!(
                            "missing lakefile.toml or lakefile.lean under `{}`",
                            self.repo.display()
                        );
                        out.checks.push(CheckResult::fail(s, 0, &msg));
                        out.failures.push(
                            Failure::new("LEAN_MISSING_LAKEFILE", msg)
                                .at(self.repo.display().to_string())
                                .with_next("up -C \"<repo>\" verify --stage lean"),
                        );
                    } else if s == "elf" && self.explicit {
                        let msg = format!(
                            "missing safety-core/Cargo.toml, safety-bindings/Cargo.toml, or `-- --crate-dir` under `{}`",
                            self.repo.display()
                        );
                        out.checks.push(CheckResult::fail(s, 0, &msg));
                        out.failures.push(
                            Failure::new("ELF_TARGET_MISSING", msg)
                                .at(self.repo.display().to_string())
                                .with_next(
                                    "up -C \"<repo>\" verify --stage elf -- --crate-dir <path>",
                                ),
                        );
                    } else {
                        out.checks.push(CheckResult::skip(s, 0, "n/a"));
                    }
                }
                "fmt" | "hack" | "machete" => {
                    if wss.is_empty() {
                        out.checks
                            .push(CheckResult::skip(s, 0, "no Rust workspace"));
                    } else {
                        items.extend(wss.iter().map(|w| Job::Cargo(s, w)));
                    }
                }
                "clippy" | "doc" | "nextest" if !core_done => {
                    core_done = true;
                    if wss.is_empty() {
                        for &cs in &core {
                            out.checks
                                .push(CheckResult::skip(cs, 0, "no Rust workspace"));
                        }
                    } else {
                        items.extend(wss.iter().map(|w| Job::Core(w, core.clone())));
                    }
                }
                "check32" => {
                    let qm: Vec<_> = wss.iter().filter(|w| w.label == "qm").collect();
                    if qm.is_empty() {
                        out.checks
                            .push(CheckResult::skip("check32", 0, "no qm workspace"));
                    } else {
                        items.extend(qm.into_iter().map(|w| Job::Cargo("check32", w)));
                    }
                }
                "deny" => {
                    if wss.is_empty() && lanes.is_empty() {
                        out.checks.push(CheckResult::skip(
                            "deny",
                            0,
                            "no Rust workspace or diagnostic lane",
                        ));
                        continue;
                    }
                    let ws_targets = wss.iter().map(|w| {
                        let pol = if w.is_safety() {
                            DenyPolicy::Safety
                        } else {
                            DenyPolicy::Default
                        };
                        (
                            w.dir.as_path(),
                            resolve_ws_toolchain(w),
                            pol,
                            w.label.to_string(),
                        )
                    });
                    let lane_targets = lanes.iter().map(|(n, d)| {
                        (
                            d.as_path(),
                            TC_HOST.to_string(),
                            DenyPolicy::Diagnostics,
                            format!("diagnostics/{n}"),
                        )
                    });
                    for (dir, tc, pol, lbl) in ws_targets.chain(lane_targets) {
                        let p = resolve_deny_config(self.repo, pol)?;
                        out.deny_configs
                            .insert(lbl.clone(), p.display().to_string());
                        items.push(Job::Deny(dir, tc, p, format!("deny.{lbl}")));
                    }
                }
                "kani" => {
                    let safety: Vec<_> = wss.iter().filter(|w| w.is_safety()).collect();
                    let explicit_harness = has_kani_harness_arg(self.extra);
                    if safety.is_empty() {
                        if explicit_harness {
                            let msg = "kani: --harness requested but no safety workspace found";
                            out.checks.push(CheckResult::fail("kani", 0, msg));
                            out.failures.push(
                                Failure::new("KANI_NO_HARNESSES_VERIFIED", msg)
                                    .with_next("up verify --stage kani"),
                            );
                        } else {
                            out.checks
                                .push(CheckResult::skip("kani", 0, "no safety workspace"));
                        }
                    } else {
                        let detected: Vec<bool> =
                            safety.iter().map(|w| workspace_has_kani(w)).collect();
                        let force_all = explicit_harness && !detected.iter().any(|&has| has);
                        for (w, has) in safety.into_iter().zip(detected) {
                            if has || force_all {
                                items.push(Job::Kani(w, "kani-uninit", "uninit-checks"));
                                items.push(Job::Kani(w, "kani-valid", "valid-value-checks"));
                            } else {
                                out.checks.push(CheckResult::skip(
                                    format!("kani.{}", w.label),
                                    0,
                                    "no kani harnesses",
                                ));
                            }
                        }
                    }
                }
                "miri" => {
                    if wss.is_empty() {
                        out.checks
                            .push(CheckResult::skip("miri", 0, "no Rust workspace"));
                    } else {
                        for w in wss {
                            if let Some(why) = miri_skip_reason(self.repo, w, wss) {
                                out.checks.push(CheckResult::skip(
                                    format!("miri.{}", w.label),
                                    0,
                                    why,
                                ));
                            } else {
                                items.extend([Job::Miri(w, true), Job::Miri(w, false)]);
                            }
                        }
                    }
                }
                "asan" | "tsan" => {
                    if self.explicit {
                        validate_sanitizer_extra(s, self.extra)?;
                    }
                    if wss.is_empty() {
                        out.checks
                            .push(CheckResult::skip(s, 0, "no Rust workspace"));
                    } else {
                        let k = if s == "asan" {
                            SanitizerKind::Asan
                        } else {
                            SanitizerKind::Tsan
                        };
                        items.extend(wss.iter().map(|w| Job::San(w, k)));
                    }
                }
                "careful" => {
                    if wss.is_empty() && lanes.is_empty() {
                        out.checks.push(CheckResult::skip(
                            "careful",
                            0,
                            "no Rust workspace or diagnostic lane",
                        ));
                    } else {
                        let _ = need("cargo-careful", CAREFUL_HINT)?;
                        let targets = plan_careful_targets(wss, lanes, out);
                        let multi_target = targets.len() > 1;
                        for (label, dir, is_diag) in targets {
                            items.push(Job::Careful(label, dir, is_diag, multi_target));
                        }
                    }
                }
                "diagnostics" => {
                    out.stage_meta.insert(
                        "diagnostics".into(),
                        json!({"diagnostic_only": true, "qualification_credit": false}),
                    );
                    if lanes.is_empty() {
                        out.checks
                            .push(CheckResult::skip("diagnostics", 0, "no diagnostic lanes"));
                    } else {
                        items.extend(
                            lanes
                                .iter()
                                .map(|(n, d)| Job::Diag(n.as_str(), d.as_path())),
                        );
                    }
                }
                _ => {}
            }
        }
        Ok(items)
    }

    fn nightly_vv(&self) -> Result<String, CliError> {
        self.nightly_vv
            .get_or_init(|| nightly_rustc(&["-vV"]))
            .clone()
    }

    fn exec(&self, out: &mut StageOut, id: &str, code: &str, cmd: &mut Command) -> bool {
        let stage = match id.split('.').next().unwrap_or("verify") {
            "doctest" => "nextest",
            other => other,
        };
        self.exec_with_next(out, id, code, cmd, format!("up verify --stage {stage}"))
    }

    fn test_stage_for(&self, id: &str) -> Option<(&'static str, bool)> {
        if id.starts_with("nextest.") {
            Some(("nextest", self.multi_ws && !self.extra.is_empty()))
        } else if id.starts_with("diagnostics.") && id.ends_with(".test") {
            Some(("diagnostics", self.multi_diag && !self.extra.is_empty()))
        } else {
            None
        }
    }

    fn exec_with_next(
        &self,
        out: &mut StageOut,
        id: &str,
        code: &str,
        cmd: &mut Command,
        next: String,
    ) -> bool {
        let test_stage = self.test_stage_for(id);
        let mut passed_count = 0u64;
        let ok = self.exec_checked(out, id, code, cmd, next, |stdout, stderr| {
            if id.starts_with("doctest.") {
                Ok(summarize_test_pass(stdout, stderr))
            } else if let Some((_, allow_filtered)) = test_stage {
                let (summary, passed) =
                    check_executed_tests_counts(id, stdout, stderr, allow_filtered)?;
                passed_count = passed;
                Ok(summary)
            } else {
                Ok("ok".into())
            }
        });
        if let Some((stage, _)) = test_stage {
            out.test_stats
                .entry(stage)
                .or_default()
                .record(passed_count, ok);
        }
        ok
    }

    fn exec_checked(
        &self,
        out: &mut StageOut,
        id: &str,
        code: &str,
        cmd: &mut Command,
        next: String,
        check: impl FnOnce(&str, &str) -> Result<String, Failure>,
    ) -> bool {
        match run_cmd_capture(cmd) {
            Ok(cap) if cap.success() => match check(&cap.stdout, &cap.stderr) {
                Ok(detail) => {
                    out.checks
                        .push(CheckResult::pass(id, cap.duration_ms, detail));
                    true
                }
                Err(mut failure) => {
                    failure.next_cmd.get_or_insert(next);
                    out.checks
                        .push(CheckResult::fail(id, cap.duration_ms, &failure.message));
                    out.failures.push(failure);
                    false
                }
            },
            Ok(cap) => {
                let (first, diag) = format_cmd_failure(&cap.stderr, &cap.stdout, "non-zero exit");
                let detail = format!("{id}: {first}");
                let sep = if diag.contains('\n') { "\n" } else { " " };
                let msg = format!("{id}:{sep}{diag}");
                out.checks
                    .push(CheckResult::fail(id, cap.duration_ms, detail));
                out.failures.push(Failure::new(code, msg).with_next(next));
                false
            }
            Err(e) => {
                let msg = format!("{id}: {e}");
                out.checks.push(CheckResult::fail(id, 0, msg.as_str()));
                out.failures.push(
                    Failure::new("IO_ERROR", msg)
                        .with_next(next)
                        .with_exit_code(2),
                );
                false
            }
        }
    }

    fn exec_job(&self, item: Job<'_>, jobs: usize) -> StageOut {
        let (t0, mut out) = (Instant::now(), StageOut::default());
        let fail_id = item.fail_id();
        let san_kind = match item {
            Job::San(_, kind) => Some(kind),
            _ => None,
        };
        let test_stage = match &item {
            Job::Core(_, list) if list.contains(&"nextest") => Some("nextest"),
            Job::Diag(..) => Some("diagnostics"),
            Job::Careful(..) => Some("careful"),
            _ => None,
        };
        let res = match item {
            Job::InProc("lean") => self.run_lean(jobs, &mut out),
            Job::InProc(s) => self.run_inproc(s, jobs, &mut out),
            Job::Core(ws, list) => {
                let ex = if list.len() == 1 { self.extra } else { &[] };
                list.iter()
                    .try_for_each(|&s| self.run_cargo(ws, s, ex, jobs, &mut out))
            }
            Job::Cargo("check32", ws) => self.run_check32(ws, jobs, &mut out),
            Job::Cargo(s, ws) => self.run_cargo(ws, s, self.extra, jobs, &mut out),
            Job::Deny(dir, tc, path, id) => need("cargo-deny", TIER1_HINT).map(|b| {
                let mut c = cargo_cmd(
                    dir,
                    &tc,
                    None,
                    jobs,
                    false,
                    &["deny", "--offline", "--locked"],
                );
                prepend_path(&mut c, b.parent());
                c.arg("--config")
                    .arg(&path)
                    .args(["check", "bans", "licenses", "sources"])
                    .args(self.extra);
                self.exec(&mut out, &id, "DENY_FAILED", &mut c);
            }),
            Job::Diag(name, dir) => self.run_diag(name, dir, jobs, &mut out),
            Job::Kani(ws, lane, flag) => self.run_kani(ws, lane, flag, jobs, &mut out),
            Job::Miri(ws, tb) => self.run_miri(ws, tb, jobs, &mut out),
            Job::San(ws, kind) => self.run_san(ws, kind, jobs, &mut out),
            Job::Careful(label, dir, is_diag, multi_target) => {
                self.run_careful(label, dir, is_diag, multi_target, jobs, &mut out)
            }
        };
        if let Err(err) = res {
            if let Some(kind) = san_kind {
                out.san_stats.entry(kind).or_default().failed = true;
            }
            if let Some(stage) = test_stage {
                out.test_stats.entry(stage).or_default().failed = true;
            }
            let ms = u64::try_from(t0.elapsed().as_millis()).unwrap_or(u64::MAX);
            let detail = err
                .failure
                .message
                .lines()
                .next()
                .unwrap_or(&err.failure.message);
            out.checks.push(CheckResult::fail(fail_id, ms, detail));
            out.failures.push(err.into_failure());
        }
        out
    }

    fn run_inproc(&self, stage: &str, jobs: usize, out: &mut StageOut) -> Result<(), CliError> {
        let res = match stage {
            "boundary" => {
                let ex = if self.single { self.extra } else { &[] };
                let CliCommand::Boundary(mut a) = parse_sub(&["up", "boundary"], ex)? else {
                    unreachable!()
                };
                a.role = a.role.or_else(|| {
                    env::var("UP_REPO_ROLE")
                        .ok()
                        .filter(|v| !v.trim().is_empty())
                });
                crate::boundary::run(&a, self.ctx)?
            }
            "proofs" => {
                let CliCommand::Proofs(mut a) = parse_sub(&["up", "proofs"], self.extra)? else {
                    unreachable!()
                };
                a.jobs.get_or_insert(jobs);
                crate::proofs::run(&a, self.ctx)?
            }
            "elf" => {
                let a = plan_elf_audit_args(
                    self.fast,
                    self.elf_targets.as_deref(),
                    self.elf_targets_from_cli,
                    self.extra,
                    jobs,
                )?;
                let want = matches!(&a.command, ElfCommand::Audit(x) if x.qemu);
                let mut r = crate::elf::run(&a, self.ctx)?;
                let q = r
                    .meta
                    .get("qemu_enabled")
                    .and_then(Value::as_bool)
                    .unwrap_or(want);
                out.qemu_executed = Some(q);
                if !q
                    && !r
                        .checks
                        .iter()
                        .any(|c| c.id == "qemu" || c.id.starts_with("qemu/"))
                {
                    let reason = if self.fast {
                        "skipped (--fast)"
                    } else {
                        "skipped (--no-qemu)"
                    };
                    r.checks.push(CheckResult::skip("qemu", 0, reason));
                }
                out.elf_partial_hint =
                    apply_elf_partial_failure_hint(&r.checks, &mut r.errors, self.explicit);
                r
            }
            _ => unreachable!(),
        };
        let mut res_errors = res.errors;
        if res.exit_code > 1 && res_errors.iter().all(|f| f.exit_code.is_none()) {
            for f in &mut res_errors {
                f.exit_code = Some(res.exit_code);
            }
        }
        out.checks.extend(res.checks);
        out.failures.extend(res_errors);
        if !res.meta.is_empty() {
            out.stage_meta.insert(stage.into(), Value::Object(res.meta));
        }
        Ok(())
    }

    fn run_cargo(
        &self,
        ws: &Workspace,
        s: &str,
        ex: &[String],
        j: usize,
        out: &mut StageOut,
    ) -> Result<(), CliError> {
        let (tc, id) = (resolve_ws_toolchain(ws), format!("{s}.{}", ws.label));
        let core = matches!(s, "clippy" | "doc" | "nextest");
        let td = match s {
            "fmt" | "machete" => None,
            _ if core => Some(warm_target_dir(self.repo, ws.label, ws.lane())?),
            _ => Some(warm_target_dir(self.repo, ws.label, s)?),
        };
        let fi = self.fast && core;
        let (mut c, code) = match s {
            "fmt" => {
                let mut cmd = cargo_cmd(&ws.dir, &tc, None, j, false, &["fmt", "--all", "--check"]);
                cmd.args(ex);
                self.exec_with_next(out, &id, "FMT_FAILED", &mut cmd, fmt_fix_hint(ws, &tc));
                return Ok(());
            }
            "clippy" => {
                let conf = resolve_clippy_conf_dir_with(
                    self.repo,
                    ws,
                    config_dir_for("clippy-safety.toml")?.as_deref(),
                )?;
                let audited = is_audited_qm(ws);
                let mut cmd =
                    build_clippy_command(ws, &tc, td.as_deref(), conf.as_deref(), fi, audited, ex);
                set_job_vars(&mut cmd, j);
                if self.exec(out, &id, "CLIPPY_FAILED", &mut cmd) && ws.label == "qm" {
                    let mut tcmd = build_clippy_tests_command(
                        ws,
                        &tc,
                        td.as_deref(),
                        conf.as_deref(),
                        fi,
                        audited,
                        ex,
                    );
                    set_job_vars(&mut tcmd, j);
                    self.exec(
                        out,
                        &format!("clippy.{}.tests", ws.label),
                        "CLIPPY_FAILED",
                        &mut tcmd,
                    );
                }
                return Ok(());
            }
            "doc" => {
                let mut cmd = cargo_cmd(&ws.dir, &tc, td.as_deref(), j, fi, &["doc", "--no-deps"]);
                cmd.args(CARGO_BASE)
                    .arg("--all-features")
                    .env("RUSTDOCFLAGS", "-D warnings");
                (cmd, "DOC_FAILED")
            }
            "nextest" => {
                let bin = find_tool("cargo-nextest");
                let has_nextest = bin.is_some();
                let head: &[&str] = if has_nextest {
                    &["nextest", "run"]
                } else {
                    &["test"]
                };
                let mut cmd = cargo_cmd(&ws.dir, &tc, td.as_deref(), j, fi, head);
                cmd.args(CARGO_BASE)
                    .args(["--all-targets", "--all-features"]);
                if should_inject_nextest_no_tests_warn(has_nextest, self.multi_ws, ex) {
                    cmd.arg("--no-tests=warn");
                }
                cmd.args(ex);
                prepend_path(&mut cmd, bin.as_deref().and_then(Path::parent));
                if self.exec(out, &id, "NEXTEST_FAILED", &mut cmd) {
                    let doc_id = format!("doctest.{}", ws.label);
                    let zp_pkgs = zeroize_probe_packages(&ws.dir);
                    if let Some(reason) = doctest_skip_reason(self.fast, ex) {
                        out.checks.push(CheckResult::skip(doc_id, 0, reason));
                        for pkg in zp_pkgs {
                            out.checks.push(CheckResult::skip(
                                format!("zeroize_probe.{pkg}"),
                                0,
                                reason,
                            ));
                        }
                    } else {
                        let caller_tmp = env::var_os("TMPDIR");
                        let mut dc =
                            build_doctest_command(ws, &tc, td.as_deref(), j, caller_tmp.as_deref());
                        self.exec(out, &doc_id, "DOCTEST_FAILED", &mut dc);
                        for pkg in zp_pkgs {
                            let zp_id = format!("zeroize_probe.{pkg}");
                            let mut zc =
                                build_zeroize_probe_command(ws, &tc, td.as_deref(), &pkg, j);
                            self.exec_checked(
                                out,
                                &zp_id,
                                "ZEROIZE_PROBE_FAILED",
                                &mut zc,
                                "up verify --stage nextest".into(),
                                |s, _| check_libtest_summary(&zp_id, "zeroize_probe", s, false),
                            );
                        }
                    }
                }
                return Ok(());
            }
            "hack" => {
                let bin = need("cargo-hack", TIER1_HINT)?;
                let mut cmd = cargo_cmd(
                    &ws.dir,
                    &tc,
                    td.as_deref(),
                    j,
                    false,
                    &["hack", "check", "--feature-powerset", "--depth", "1"],
                );
                cmd.args(CARGO_BASE)
                    .arg("--all-targets")
                    .env("RUSTFLAGS", "-D warnings");
                prepend_path(&mut cmd, bin.parent());
                (cmd, "HACK_FAILED")
            }
            "machete" => {
                if ex.iter().any(|a| a == "--offline") {
                    out.checks.push(CheckResult::skip(
                        id,
                        0,
                        "WARN: cargo-machete skipped under --offline",
                    ));
                    return Ok(());
                }
                let Some(bin) = find_tool("cargo-machete") else {
                    out.checks.push(CheckResult::skip(
                        id,
                        0,
                        "WARN: cargo-machete not found in PATH (install Tier 1 tools)",
                    ));
                    return Ok(());
                };
                let mut cmd = build_machete_command(ws, &bin, j, ex);
                self.exec(out, &id, "MACHETE_FAILED", &mut cmd);
                return Ok(());
            }
            _ => return Ok(()),
        };
        c.args(ex);
        self.exec(out, &id, code, &mut c);
        Ok(())
    }

    fn run_diag(
        &self,
        name: &str,
        dir: &Path,
        j: usize,
        out: &mut StageOut,
    ) -> Result<(), CliError> {
        let td = warm_target_dir(self.repo, "diagnostics", name)?;
        if self.extra.is_empty() {
            let mut fmt_cmd = cargo_cmd(dir, TC_HOST, None, j, false, &["fmt", "--all", "--check"]);
            let fmt_next = diag_fmt_fix_hint(self.repo, dir, name);
            self.exec_with_next(
                out,
                &format!("diagnostics.{name}.fmt"),
                "FMT_FAILED",
                &mut fmt_cmd,
                fmt_next,
            );
            let mut clippy_cmd = cargo_cmd(
                dir,
                TC_HOST,
                Some(&td),
                j,
                false,
                &[
                    "clippy",
                    "--offline",
                    "--locked",
                    "--all-targets",
                    "--all-features",
                    "--",
                    "-D",
                    "warnings",
                    "-F",
                    "unsafe_code",
                ],
            );
            self.exec(
                out,
                &format!("diagnostics.{name}.clippy"),
                "CLIPPY_FAILED",
                &mut clippy_cmd,
            );
        } else {
            out.checks.push(CheckResult::skip(
                format!("diagnostics.{name}.fmt"),
                0,
                "skipped with extra args",
            ));
            out.checks.push(CheckResult::skip(
                format!("diagnostics.{name}.clippy"),
                0,
                "skipped with extra args",
            ));
        }
        let mut test_cmd = cargo_cmd(
            dir,
            TC_HOST,
            Some(&td),
            j,
            false,
            &[
                "test",
                "--offline",
                "--locked",
                "--all-targets",
                "--all-features",
            ],
        );
        test_cmd.args(self.extra);
        self.exec(
            out,
            &format!("diagnostics.{name}.test"),
            "DIAGNOSTICS_FAILED",
            &mut test_cmd,
        );
        Ok(())
    }

    fn run_check32(&self, ws: &Workspace, j: usize, out: &mut StageOut) -> Result<(), CliError> {
        let tc_dir = home_sub("RUSTUP_HOME", ".rustup").map(|h| h.join("toolchains"));
        let (compile_ok, ppc_tc) =
            match resolve_check32_compile_plan(tc_dir.as_deref(), TIER0_HINT)? {
                Check32CompilePlan::Combined(tc) => {
                    let td = warm_target_dir(self.repo, ws.label, "check32")?;
                    let mut c =
                        build_check32_command(&ws.dir, tc, &td, &CHECK32_TARGETS, j, self.extra);
                    let ok = self.exec(
                        out,
                        &format!("check32.{}", ws.label),
                        "CHECK32_FAILED",
                        &mut c,
                    );
                    (ok, Some(tc))
                }
                Check32CompilePlan::Split(split) => {
                    let mut all_ok = true;
                    let mut ppc_tc = None;
                    for (tgt, tc) in split {
                        if tgt == PPC_TARGET {
                            ppc_tc = Some(tc);
                        }
                        let td = warm_target_dir(self.repo, ws.label, &format!("check32-{tgt}"))?;
                        let mut c = build_check32_command(&ws.dir, tc, &td, &[tgt], j, self.extra);
                        all_ok &= self.exec(
                            out,
                            &format!("check32.{}.{tgt}", ws.label),
                            "CHECK32_FAILED",
                            &mut c,
                        );
                    }
                    (all_ok, ppc_tc)
                }
            };
        let Some(ppc_tc) = ppc_tc.filter(|_| compile_ok) else {
            return Ok(());
        };
        let ppc_id = format!("check32.{}.qemu-ppc", ws.label);
        match plan_qemu_ppc()? {
            QemuPpcPlan::Run(prereqs) => {
                let td = warm_target_dir(self.repo, ws.label, "check32-qemu-ppc")?;
                let mut c =
                    build_check32_qemu_ppc_command(&ws.dir, ppc_tc, &td, &prereqs, j, self.extra);
                let allow_filtered = !self.extra.is_empty();
                self.exec_checked(
                    out,
                    &ppc_id,
                    "CHECK32_QEMU_PPC_FAILED",
                    &mut c,
                    "up verify --stage check32".into(),
                    |stdout, _| {
                        check_libtest_summary(&ppc_id, "check32.qemu-ppc", stdout, allow_filtered)
                            .map(|d| format!("{d} (QEMU_EMULATED_ONLY)"))
                    },
                );
            }
            QemuPpcPlan::FailMissing(msg) => {
                out.checks.push(CheckResult::fail(&ppc_id, 0, &msg));
                out.failures.push(
                    Failure::new("CHECK32_QEMU_PPC_PREREQ_MISSING", msg).with_next(QEMU_PPC_HINT),
                );
            }
            QemuPpcPlan::Skip(msg) => out.checks.push(CheckResult::skip(ppc_id, 0, msg)),
        }
        Ok(())
    }

    fn run_careful(
        &self,
        label: &str,
        dir: &Path,
        is_diag: bool,
        multi_target: bool,
        j: usize,
        out: &mut StageOut,
    ) -> Result<(), CliError> {
        let (id, mut c) = prepare_careful_run(
            self.repo,
            &self.nightly_vv()?,
            label,
            dir,
            is_diag,
            j,
            self.extra,
        )?;
        let allow_filtered = !self.extra.is_empty() && multi_target;
        let mut passed_count = 0u64;
        let ok = self.exec_checked(
            out,
            &id,
            "CAREFUL_FAILED",
            &mut c,
            "up verify --stage careful".into(),
            |stdout, _| {
                let (detail, passed) =
                    check_libtest_summary_counts(&id, "careful", stdout, allow_filtered)?;
                passed_count = passed;
                Ok(detail)
            },
        );
        out.test_stats
            .entry("careful")
            .or_default()
            .record(passed_count, ok);
        Ok(())
    }

    fn ensure_miri_sysroot(&self) -> Result<PathBuf, CliError> {
        let key = miri_sysroot_key(&self.nightly_vv()?);
        let dir = resolve_miri_sysroot_dir_with(&key, os_env);
        ensure_miri_sysroot_at(dir, |staging| {
            let sysroot = nightly_rustc(&["--print", "sysroot"])?;
            let vendor = nightly_vendor_dir(Path::new(sysroot.trim()));
            let (mut cmd, _home) = build_miri_setup_command(staging, &vendor)?;
            let cap = run_cmd_capture(&mut cmd)?;
            if !cap.success() {
                let (_, diag) = format_cmd_failure(&cap.stderr, &cap.stdout, "miri setup failed");
                return Err(CliError::config("MIRI_SETUP_FAILED", diag).with_next(TIER0_FULL_HINT));
            }
            Ok(())
        })
    }

    fn run_miri(
        &self,
        ws: &Workspace,
        tb: bool,
        j: usize,
        out: &mut StageOut,
    ) -> Result<(), CliError> {
        let sr = self
            .miri_sysroot
            .get_or_init(|| self.ensure_miri_sysroot())
            .clone()?;
        let lane = miri_lane(tb);
        let td = warm_target_dir(self.repo, ws.label, lane)?;
        let flags = if tb {
            format!("{MIRI_FLAGS} -Zmiri-tree-borrows")
        } else {
            MIRI_FLAGS.into()
        };
        let mut c = build_miri_command(
            ws,
            &sr,
            &td,
            &flags,
            j,
            self.extra,
            env::vars_os().map(|(k, _)| k),
        );
        let id = format!("{lane}.{}", ws.label);
        self.exec_checked(
            out,
            &id,
            "MIRI_FAILED",
            &mut c,
            "up verify --stage miri".into(),
            |stdout, _| check_libtest_summary(&id, "Miri", stdout, false),
        );
        Ok(())
    }

    fn run_kani(
        &self,
        ws: &Workspace,
        lane: &str,
        flag: &str,
        j: usize,
        out: &mut StageOut,
    ) -> Result<(), CliError> {
        let Some(drv) = resolve_kani_driver_with(os_env, exe_dir().as_deref()) else {
            return Err(CliError::missing_tool("kani-driver", TIER3_HINT));
        };
        let (td, jobs) = (
            warm_target_dir(self.repo, ws.label, lane)?,
            j.max(1).to_string(),
        );
        let mut c = base_cmd(
            &drv,
            &[
                ("RUSTUP_AUTO_INSTALL", "0"),
                ("CARGO_NET_OFFLINE", "true"),
                ("CARGO_INCREMENTAL", "0"),
            ],
        );
        c.args(["--lib", "--output-format=terse", "-Z", "unstable-options"])
            .args(workspace_flag(self.extra))
            .current_dir(&ws.dir);
        #[cfg(unix)]
        c.arg0("cargo-kani");
        if let Some(path) = path_with_cargo_bin(drv.parent(), &os_env) {
            c.env("PATH", path);
        }
        if let Some(root) = drv.parent().and_then(Path::parent)
            && let Ok(tc) = fs::read_to_string(root.join("rust-toolchain-version"))
            && !tc.trim().is_empty()
        {
            c.env("RUSTUP_TOOLCHAIN", tc.trim());
        }
        if let Some(ld) = env::var_os("LD_LIBRARY_PATH") {
            let keep =
                env::split_paths(&ld).filter(|p| !p.to_string_lossy().contains("/toolchains/"));
            if let Ok(clean) = env::join_paths(keep) {
                c.env("LD_LIBRARY_PATH", clean);
            }
        }
        c.env("CARGO_TARGET_DIR", &td)
            .env("CARGO_BUILD_JOBS", &jobs)
            .env_remove("RUSTC_WRAPPER")
            .env_remove("RUSTC_WORKSPACE_WRAPPER")
            .arg("--target-dir")
            .arg(&td)
            .args(["-j", &jobs, "-Z", flag])
            .args(kani_extra_and_cbmc_args(self.extra));
        let id = format!("{lane}.{}", ws.label);
        self.exec_checked(
            out,
            &id,
            "KANI_FAILED",
            &mut c,
            "up verify --stage kani".into(),
            |stdout, stderr| check_kani_summary(&id, stdout, stderr),
        );
        Ok(())
    }

    fn run_san(
        &self,
        ws: &Workspace,
        kind: SanitizerKind,
        j: usize,
        out: &mut StageOut,
    ) -> Result<(), CliError> {
        let vv = self.nightly_vv()?;
        let host = vv
            .lines()
            .find_map(|l| l.strip_prefix("host:"))
            .map(str::trim)
            .unwrap_or("");
        if host.is_empty() {
            return Err(
                CliError::config("SANITIZER_HOST_UNKNOWN", "failed to parse host")
                    .with_next(TIER0_FULL_HINT),
            );
        }
        let name = kind.name();
        let td = warm_target_dir(self.repo, ws.label, &format!("san-{name}"))?;
        let sysroot = nightly_rustc(&["--print", "sysroot"])?;
        let (vendor, _scratch) = sanitizer_vendor(ws, Path::new(sysroot.trim()), j)?;
        let mut c = build_sanitizer_command(ws, kind, host, &vendor, &td, j, self.extra);
        let id = format!("{name}.{}", ws.label);
        let allow_filtered = self.multi_ws && !self.extra.is_empty();
        let mut passed_count = 0u64;
        let ok = self.exec_checked(
            out,
            &id,
            &format!("{}_FAILED", name.to_ascii_uppercase()),
            &mut c,
            format!("up verify --stage {name}"),
            |stdout, _| {
                let (detail, passed) =
                    check_libtest_summary_counts(&id, name, stdout, allow_filtered)?;
                passed_count = passed;
                Ok(detail)
            },
        );
        out.san_stats
            .entry(kind)
            .or_default()
            .record(passed_count, ok);
        Ok(())
    }

    fn run_lean(&self, jobs: usize, out: &mut StageOut) -> Result<(), CliError> {
        let (root, lake_args) = parse_lean_extra(self.extra)?;
        check_lake_symlinks(self.repo, "", "up verify --stage lean")?;
        if root.is_none() {
            clean_project_lean_build_outputs(self.repo)?;
        }
        prune_orphan_lake_artifacts(self.repo)?;
        let (lake, sr) = resolve_pinned_lake_and_sysroot()?;
        let (ulc, eb, nb) = resolve_lean_stage_tools_with(&os_env, exe_dir().as_deref())?;
        let lean_thr = if self.cli_jobs.is_some() {
            jobs.clamp(1, 6)
        } else {
            resolve_lean_threads(None).min(jobs.max(1)).clamp(1, 6)
        };
        let thr = lean_thr.to_string();
        let prep = |c: &mut Command| {
            for key in LEAN_ENV_SCRUB {
                c.env_remove(key);
            }
            c.env("LEAN_NUM_THREADS", &thr);
            if let Some(s) = &sr {
                c.env("LEAN_SYSROOT", s);
            }
            prepend_path(c, lake.parent());
        };

        let mut build = base_cmd(&lake, &LEAN_ENV);
        build
            .current_dir(self.repo)
            .args(["--no-cache", "--wfail", "build"]);
        if let Some(r) = &root {
            build.arg(r);
        }
        build.args(&lake_args);
        prep(&mut build);
        let root_label = root.as_deref().unwrap_or("auto");
        let banner = should_emit_run_banner(self.ctx);
        let mut meta = Map::from_iter([("root".to_string(), json!(root_label))]);
        if banner {
            eprintln!("[RUN] lean.build (root={root_label})");
        }
        let built = match run_cmd_capture(&mut build) {
            Ok(cap) if cap.success() => {
                out.checks
                    .push(CheckResult::pass("lean.build", cap.duration_ms, "ok"));
                true
            }
            Ok(cap) => {
                let (first, diag) =
                    format_cmd_failure(&cap.stderr, &cap.stdout, "lake build failed");
                out.checks.push(CheckResult::fail(
                    "lean.build",
                    cap.duration_ms,
                    format!("lean.build: {first}"),
                ));
                out.failures.push(
                    Failure::new("LAKE_BUILD_FAILED", diag).with_next("up verify --stage lean"),
                );
                false
            }
            Err(e) => {
                let msg = format!("lean.build: {e}");
                out.checks
                    .push(CheckResult::fail("lean.build", 0, msg.as_str()));
                out.failures.push(
                    Failure::new("IO_ERROR", msg)
                        .with_next("up verify --stage lean")
                        .with_exit_code(2),
                );
                false
            }
        };
        meta.insert("lake_build_ok".into(), json!(built));
        if !built {
            out.stage_meta.insert("lean".into(), Value::Object(meta));
            return Ok(());
        }

        let mut audit = build_lean_spec_audit_command(&ulc, self.repo, root.as_deref(), &thr);
        prep(&mut audit);
        if banner {
            eprintln!("[RUN] lean.spec-audit (root={root_label})");
        }
        let cap = run_cmd_capture(&mut audit)?;
        let roots: Vec<String> = cap
            .stdout
            .lines()
            .find_map(|l| l.strip_prefix("ROOTS_READY"))
            .unwrap_or("")
            .split_whitespace()
            .map(String::from)
            .collect();
        let (ok, parsed) = match eval_spec_audit_output(cap.success(), &cap.stdout, &cap.stderr) {
            Ok(v) => {
                out.checks
                    .push(CheckResult::pass("lean.spec-audit", cap.duration_ms, "ok"));
                (true, Some(v))
            }
            Err((parsed, detail, failures)) => {
                out.checks.push(CheckResult::fail(
                    "lean.spec-audit",
                    cap.duration_ms,
                    detail,
                ));
                out.failures.extend(failures);
                (false, parsed)
            }
        };
        let mut mods: Vec<String> = parsed
            .as_ref()
            .and_then(|v| v.get("roots")?.as_array())
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect();
        if mods.is_empty()
            && let Some(r) = &root
        {
            mods.push(r.clone());
        }
        if let Some(v) = parsed {
            meta.insert("spec_audit".into(), v);
        }
        if !roots.is_empty() || ok {
            let mut dirs = vec![self.repo.join(".lake/build/lib/lean")];
            for e in fs::read_dir(self.repo.join(".lake/packages"))
                .into_iter()
                .flatten()
                .flatten()
            {
                let p = e.path().join(".lake/build/lib/lean");
                if p.is_dir() {
                    dirs.push(p);
                }
            }
            if let Some(s) = &sr {
                dirs.push(s.join("lib/lean"));
            }
            let (lp, tmp) = (
                env::join_paths(dirs).unwrap_or_default(),
                tempfile::tempdir()?,
            );
            if banner {
                eprintln!("[RUN] lean.nanoda ({} roots)", roots.len());
            }
            match run_nanoda_pipe(
                &mods,
                &roots,
                &lp,
                &eb,
                &nb,
                sr.as_deref(),
                lean_thr,
                tmp.path(),
            ) {
                Ok(mut c) => {
                    c.id = "lean.nanoda".into();
                    meta.insert("nanoda_ok".into(), json!(true));
                    out.checks.push(c);
                }
                Err(f) => {
                    meta.insert("nanoda_ok".into(), json!(false));
                    let m = f.message.lines().next().unwrap_or("nanoda failed");
                    out.checks.push(CheckResult::fail("lean.nanoda", 0, m));
                    out.failures.push(f);
                }
            }
        }
        out.stage_meta.insert("lean".into(), Value::Object(meta));
        Ok(())
    }
}

// --- Cargo, Miri, Kani, Sanitizer & Lean Helpers ---

fn plan_careful_targets<'a>(
    wss: &'a [Workspace],
    lanes: &'a [(String, PathBuf)],
    out: &mut StageOut,
) -> Vec<(&'a str, &'a Path, bool)> {
    let mut targets = Vec::new();
    for w in wss {
        if w.is_safety() && workspace_forbids_unsafe(&w.dir) {
            out.checks.push(CheckResult::skip(
                format!("careful.{}", w.label),
                0,
                "SKIP: forbid_unsafe_zero_external_deps",
            ));
        } else {
            targets.push((w.label, w.dir.as_path(), false));
        }
    }
    for (name, dir) in lanes {
        targets.push((name.as_str(), dir.as_path(), true));
    }
    targets
}

/// Remove project-local `.lake/build/lib/lean` before a full default `lean` build so stale
/// `.olean` files from dropped imports cannot mask `ORPHAN_LEAN_FILE`. Never touches
/// `.lake/packages` or external read-only dependency stores.
fn clean_project_lean_build_outputs(repo: &Path) -> Result<(), CliError> {
    let lean_lib = repo.join(".lake/build/lib/lean");
    match fs::symlink_metadata(&lean_lib) {
        Ok(meta) if meta.file_type().is_symlink() || meta.is_file() => {
            fs::remove_file(&lean_lib)?;
        }
        Ok(_) => {
            fs::remove_dir_all(&lean_lib)?;
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(CliError::from(e)),
    }
    Ok(())
}

fn fmt_fix_hint(ws: &Workspace, tc: &str) -> String {
    if ws.label == "root" {
        format!("cargo {tc} fmt --all")
    } else {
        format!(
            "cargo {tc} fmt --manifest-path \"{}/Cargo.toml\" --all",
            ws.label
        )
    }
}

fn diag_fmt_fix_hint(repo: &Path, dir: &Path, name: &str) -> String {
    let rel = dir
        .strip_prefix(repo)
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| format!("verification/diagnostics/{name}"));
    format!("cargo {TC_HOST} fmt --manifest-path {rel}/Cargo.toml --all")
}

fn miri_lane(tree_borrows: bool) -> &'static str {
    if tree_borrows { "miri-tb" } else { "miri-sb" }
}

fn resolve_miri_sysroot_dir_with<F: Fn(&str) -> Option<OsString>>(
    key: &str,
    env_lookup: F,
) -> PathBuf {
    if let Some(p) = env_path(&env_lookup, "MIRI_SYSROOT") {
        return absolutize_path(p);
    }
    let base = env_path(&env_lookup, "UP_TARGET_DIR")
        .or_else(|| env_path(&env_lookup, "CARGO_TARGET_DIR"))
        .unwrap_or_else(|| {
            env_path(&env_lookup, "XDG_CACHE_HOME")
                .or_else(|| env_path(&env_lookup, "HOME").map(|h| h.join(".cache")))
                .unwrap_or_else(env::temp_dir)
                .join("up")
        });
    absolutize_path(base.join("miri-sysroot").join(key))
}

fn build_miri_command(
    ws: &Workspace,
    sr: &Path,
    td: &Path,
    flags: &str,
    jobs: usize,
    extra: &[String],
    env_keys: impl IntoIterator<Item = OsString>,
) -> Command {
    let mut c = cargo_cmd(
        &ws.dir,
        TC_NIGHTLY,
        Some(td),
        jobs,
        false,
        &["miri", "test", "--locked", "--offline", "--all-features"],
    );
    for key in env_keys {
        if key
            .to_str()
            .is_some_and(|k| k.starts_with("CARGO_TARGET_") && k.ends_with("_RUNNER"))
        {
            c.env_remove(key);
        }
    }
    c.env("RUST_TEST_THREADS", "1")
        .env("MIRI_SYSROOT", sr)
        .env("MIRIFLAGS", flags)
        .args(workspace_flag(extra))
        .args(extra);
    c
}

pub(crate) fn nightly_vendor_dir(sysroot: &Path) -> PathBuf {
    sysroot.join("lib/rustlib/src/rust/library/vendor")
}

fn build_miri_setup_command(
    staging: &Path,
    vendor: &Path,
) -> Result<(Command, Option<tempfile::TempDir>), CliError> {
    let mut cmd = base_cmd(
        rust_tool_bin("cargo"),
        &[("RUSTUP_AUTO_INSTALL", "0"), ("CARGO_NET_OFFLINE", "true")],
    );
    cmd.args([TC_NIGHTLY, "miri", "setup"])
        .env_remove("RUSTUP_TOOLCHAIN")
        .env("MIRI_SYSROOT", std::path::absolute(staging)?);
    if !vendor.is_dir() {
        return Ok((cmd, None));
    }
    // Miri starts a nested Cargo build that does not inherit outer --config arguments.
    let home = tempfile::tempdir()?;
    let config = format!(
        "[source.crates-io]\nreplace-with = \"vendored-sources\"\n\n\
         [source.vendored-sources]\ndirectory = {}\n",
        json!(vendor)
    );
    fs::write(home.path().join("config.toml"), config)?;
    cmd.current_dir(home.path()).env("CARGO_HOME", home.path());
    Ok((cmd, Some(home)))
}

fn ensure_miri_sysroot_at<F: FnOnce(&Path) -> Result<(), CliError>>(
    dir: PathBuf,
    setup: F,
) -> Result<PathBuf, CliError> {
    let dir = std::path::absolute(&dir)?;
    if dir.join("lib").is_dir() {
        return Ok(dir);
    }
    let name = dir
        .file_name()
        .and_then(OsStr::to_str)
        .unwrap_or("miri-sysroot");
    let parent = dir.parent().unwrap_or(Path::new("/tmp"));
    let lock = parent.join(format!("{name}.lock"));
    fs::create_dir_all(parent)?;
    let _f = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(&lock)?;
    #[cfg(unix)]
    retry_on_intr(|| flock(&_f, FlockOperation::LockExclusive))
        .map_err(|e| CliError::io(format!("flock {}", lock.display()), io::Error::from(e)))?;
    if dir.join("lib").is_dir() {
        return Ok(dir);
    }
    if dir.exists() && (!dir.is_dir() || fs::read_dir(&dir)?.next().is_some()) {
        return Err(CliError::config(
            "MIRI_SYSROOT_INVALID",
            format!(
                "refusing to replace non-empty MIRI_SYSROOT `{}` without `lib/`",
                dir.display()
            ),
        ));
    }
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let staging = parent.join(format!(
        ".{name}.tmp.{}.{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&staging);
    fs::create_dir_all(&staging)?;
    if let Err(err) = setup(&staging) {
        let _ = fs::remove_dir_all(&staging);
        return Err(err);
    }
    if dir.exists() {
        if dir.join("lib").is_dir() {
            let _ = fs::remove_dir_all(&dir);
        } else if let Err(err) = fs::remove_dir(&dir) {
            let _ = fs::remove_dir_all(&staging);
            return Err(err.into());
        }
    }
    fs::rename(&staging, &dir)?;
    Ok(dir)
}

fn build_lean_spec_audit_command(
    ulc: &Path,
    repo: &Path,
    root: Option<&str>,
    thr: &str,
) -> Command {
    let mut audit = base_cmd(ulc, &[("UV_USE_IO_URING", "0")]);
    audit.args(["spec-audit", "--project"]).arg(repo);
    if let Some(r) = root {
        audit.arg(r);
    }
    audit.args(["--emit-nanoda-roots", "--jobs", thr, "--json"]);
    audit
}

fn resolve_ws_toolchain(ws: &Workspace) -> String {
    if let Some(doc) = parse_toml(&ws.dir.join("rust-toolchain.toml"))
        && let Some(ch) = doc
            .get("toolchain")
            .and_then(|t| t.get("channel")?.as_str())
        && !ch.is_empty()
    {
        return format!("+{}", ch.trim_start_matches('+'));
    }
    if ws.is_safety() { TC_SAFETY } else { TC_HOST }.into()
}

fn set_job_vars(cmd: &mut Command, jobs: usize) {
    let j = jobs.max(1).to_string();
    for v in JOB_VARS {
        cmd.env(v, &j);
    }
}

pub(crate) fn cargo_cmd(
    dir: &Path,
    tc: &str,
    td: Option<&Path>,
    jobs: usize,
    fast_inc: bool,
    args: &[&str],
) -> Command {
    let mut c = base_cmd(rust_tool_bin("cargo"), &[("RUSTUP_AUTO_INSTALL", "0")]);
    if let Some(d) = td {
        configure_warm_cargo(&mut c, d, false, !fast_inc);
    } else {
        let env_inc = env::var("CARGO_INCREMENTAL").ok();
        let inc = resolve_cargo_incremental(!fast_inc, false, env_inc.as_deref());
        c.envs([("CARGO_NET_OFFLINE", "true"), ("CARGO_INCREMENTAL", inc)]);
    }
    c.arg(tc)
        .args(args)
        .current_dir(dir)
        .env_remove("RUSTUP_TOOLCHAIN");
    set_job_vars(&mut c, jobs);
    c
}

fn is_audited_qm(ws: &Workspace) -> bool {
    const AUDITED: [&str; 3] = [
        "up-transport-iceoryx2",
        "up-transport-lola",
        "up-transport-vsomeip",
    ];
    ws.label == "qm"
        && walk_files(&ws.dir, |p| p.file_name() == Some(OsStr::new("Cargo.toml")))
            .iter()
            .any(|p| {
                parse_toml(p)
                    .and_then(|d| d.get("package")?.get("name")?.as_str().map(String::from))
                    .as_deref()
                    .is_some_and(|n| AUDITED.contains(&n))
            })
}

/// Stock `cargo clippy` with safety lints after `--` (zero `RUSTFLAGS` fingerprint split).
fn build_clippy_command(
    ws: &Workspace,
    tc: &str,
    td: Option<&Path>,
    conf: Option<&Path>,
    fast_inc: bool,
    audited: bool,
    extra: &[String],
) -> Command {
    let targets: &[&str] = if ws.label == "qm" {
        &["--lib", "--bins"]
    } else {
        &["--all-targets"]
    };
    let lints: &[&str] = if ws.label == "safety-bindings" || audited {
        &["-D", "warnings", "-D", "unsafe_op_in_unsafe_fn"]
    } else {
        &["-D", "warnings", "-F", "unsafe_code"]
    };
    build_clippy_with(ws, tc, td, conf, fast_inc, targets, lints, extra)
}

/// Lint `qm/` test/example/bench targets cleanly while keeping strict determinism bans on `--lib --bins`.
fn build_clippy_tests_command(
    ws: &Workspace,
    tc: &str,
    td: Option<&Path>,
    conf: Option<&Path>,
    fast_inc: bool,
    audited: bool,
    extra: &[String],
) -> Command {
    let mut lints = vec![
        "-D",
        "warnings",
        "-A",
        "clippy::disallowed_types",
        "-A",
        "clippy::disallowed_methods",
        "-A",
        "clippy::disallowed_macros",
    ];
    lints.extend(if audited {
        ["-D", "unsafe_op_in_unsafe_fn"]
    } else {
        ["-F", "unsafe_code"]
    });
    build_clippy_with(
        ws,
        tc,
        td,
        conf,
        fast_inc,
        &["--tests", "--examples", "--benches"],
        &lints,
        extra,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_clippy_with(
    ws: &Workspace,
    tc: &str,
    td: Option<&Path>,
    conf: Option<&Path>,
    fast_inc: bool,
    targets: &[&str],
    lints: &[&str],
    extra: &[String],
) -> Command {
    let mut c = cargo_cmd(&ws.dir, tc, td, 1, fast_inc, &["clippy"]);
    if let Some(dir) = conf {
        c.env("CLIPPY_CONF_DIR", dir);
    }
    c.args(CARGO_BASE).args(targets).arg("--all-features");
    let (pre, post) = extra
        .iter()
        .position(|a| a == "--")
        .map_or((extra, &[][..]), |i| (&extra[..i], &extra[i + 1..]));
    c.args(pre).arg("--").args(lints).args(post);
    c
}

fn build_machete_command(ws: &Workspace, bin: &Path, jobs: usize, extra: &[String]) -> Command {
    let mut cmd = cargo_cmd(&ws.dir, TC_HOST, None, jobs, false, &["machete"]);
    prepend_path(&mut cmd, bin.parent());
    cmd.args(extra);
    if extra.is_empty() || extra.iter().all(|a| a.starts_with('-')) {
        cmd.arg(&ws.dir);
    }
    cmd
}

/// Build `cargo test --doc` without `RUSTFLAGS` (preserves shared `.rlib` cache and caller `TMPDIR`).
fn build_doctest_command(
    ws: &Workspace,
    tc: &str,
    td: Option<&Path>,
    jobs: usize,
    caller_tmpdir: Option<&OsStr>,
) -> Command {
    let mut c = cargo_cmd(&ws.dir, tc, td, jobs, false, &["test"]);
    c.args(CARGO_BASE)
        .args(["--doc", "--all-features"])
        .env("RUSTDOCFLAGS", "-C debuginfo=0 -C strip=debuginfo");
    if caller_tmpdir.is_none_or(OsStr::is_empty) {
        c.env("TMPDIR", env::temp_dir());
    }
    c
}

fn zeroize_probe_packages(ws_dir: &Path) -> Vec<String> {
    let mut pkgs: Vec<String> = walk_files(ws_dir, |p| {
        p.file_name() == Some(OsStr::new("zeroize_probe.rs"))
            && p.parent().and_then(Path::file_name) == Some(OsStr::new("tests"))
    })
    .into_iter()
    .filter_map(|p| {
        let doc = parse_toml(&p.parent()?.parent()?.join("Cargo.toml"))?;
        doc.get("package")?.get("name")?.as_str().map(String::from)
    })
    .collect();
    pkgs.sort();
    pkgs.dedup();
    pkgs
}

fn build_zeroize_probe_command(
    ws: &Workspace,
    tc: &str,
    td: Option<&Path>,
    pkg: &str,
    jobs: usize,
) -> Command {
    let mut c = cargo_cmd(&ws.dir, tc, td, jobs, false, &["test"]);
    c.args(["--offline", "--locked", "--release", "--package", pkg])
        .args(["--test", "zeroize_probe", "--all-features"])
        .env("RUST_TEST_THREADS", "1");
    c
}

fn miri_skip_reason(repo: &Path, ws: &Workspace, wss: &[Workspace]) -> Option<&'static str> {
    let is_harness = !wss
        .iter()
        .any(|w| matches!(w.label, "safety-core" | "safety-bindings" | "qm"))
        && (ws.label == "up-cli" || ws.dir.file_name() == Some(OsStr::new("up-cli")) || {
            let role = env::var("UP_REPO_ROLE")
                .ok()
                .filter(|v| !v.trim().is_empty());
            Registry::builtin()
                .resolve_repo(role.as_deref(), repo)
                .is_some_and(|e| e.profile() == WorkspaceProfile::HarnessToolbox)
        });
    if is_harness {
        return Some(
            "SKIP: harness_profile_unsupported_by_miri (host CLI tests spawn git/flock/POSIX signals)",
        );
    }
    (ws.is_safety() && workspace_forbids_unsafe(&ws.dir))
        .then_some("SKIP: forbid_unsafe_zero_external_deps")
}

/// Fail-closed Miri smart-skip: `true` iff every crate forbids `unsafe` and has zero external deps.
fn workspace_forbids_unsafe(ws_dir: &Path) -> bool {
    let forbids = |n: &TomlValue| {
        n.get("lints")
            .and_then(|l| l.get("rust")?.get("unsafe_code"))
            .is_some_and(|v| {
                v.as_str() == Some("forbid")
                    || v.get("level").and_then(TomlValue::as_str) == Some("forbid")
            })
    };
    let Some(root) = parse_toml(&ws_dir.join("Cargo.toml")) else {
        return false;
    };
    let ws_forbids = root.get("workspace").is_some_and(forbids);
    let (mut manifests, mut locals) = (Vec::new(), BTreeSet::new());
    for p in walk_files(ws_dir, |p| p.file_name() == Some(OsStr::new("Cargo.toml"))) {
        let Some(doc) = parse_toml(&p) else {
            return false;
        };
        locals.extend(
            doc.get("package")
                .and_then(|x| x.get("name")?.as_str())
                .map(str::to_string),
        );
        manifests.push((p, doc));
    }
    let canon = canonical_or(ws_dir);
    let all_ok = !locals.is_empty()
        && manifests.iter().all(|(mf, doc)| {
            let dir = mf.parent().unwrap_or(ws_dir);
            let owners = [Some(doc), doc.get("workspace")]
                .into_iter()
                .flatten()
                .chain(
                    doc.get("target")
                        .and_then(TomlValue::as_table)
                        .into_iter()
                        .flat_map(|t| t.values()),
                );
            let deps_local = owners
                .flat_map(|o| {
                    ["dependencies", "dev-dependencies", "build-dependencies"]
                        .into_iter()
                        .filter_map(move |s| o.get(s)?.as_table())
                        .flatten()
                })
                .all(|(k, v)| {
                    let Some(t) = v.as_table() else { return false };
                    let pkg = t.get("package").and_then(TomlValue::as_str).unwrap_or(k);
                    let in_ws = match t.get("path").and_then(TomlValue::as_str) {
                        Some(r) => {
                            fs::canonicalize(dir.join(r)).is_ok_and(|p| p.starts_with(&canon))
                        }
                        None => t.get("workspace") == Some(&TomlValue::Boolean(true)),
                    };
                    in_ws
                        && locals.contains(pkg)
                        && !["version", "git", "registry"]
                            .into_iter()
                            .any(|b| t.contains_key(b))
                });
            let inh = doc.get("lints").and_then(|l| l.get("workspace"))
                == Some(&TomlValue::Boolean(true));
            deps_local
                && (doc.get("package").is_none() || forbids(doc) || (ws_forbids && inh) || {
                    let has_custom_target = ["lib", "bin", "test", "example", "bench"]
                        .into_iter()
                        .any(|k| doc.get(k).is_some())
                        || doc
                            .get("package")
                            .and_then(|p| p.get("build"))
                            .is_some_and(|v| v != &TomlValue::Boolean(false));
                    if has_custom_target {
                        false
                    } else {
                        let rs = walk_files(dir, |p| p.extension() == Some(OsStr::new("rs")));
                        !rs.is_empty()
                            && rs.iter().all(|p| {
                                fs::read_to_string(p)
                                    .is_ok_and(|r| crate::boundary::has_forbid_unsafe_attr(&r))
                            })
                    }
                })
        });
    let lock = ws_dir.join("Cargo.lock");
    all_ok
        && (!lock.is_file()
            || parse_toml(&lock).is_some_and(|doc| {
                doc.get("package")
                    .and_then(TomlValue::as_array)
                    .is_none_or(|pkgs| {
                        pkgs.iter().all(|p| {
                            p.get("source").is_none()
                                && p.get("name")
                                    .and_then(TomlValue::as_str)
                                    .is_some_and(|n| locals.contains(n))
                        })
                    })
            }))
}

pub(crate) fn miri_sysroot_key(rustc_vv: &str) -> String {
    let hash = fnv1a_64(rustc_vv.trim().as_bytes());
    let commit = rustc_vv
        .lines()
        .find_map(|l| l.strip_prefix("commit-hash:"))
        .map(str::trim)
        .filter(|s| s.len() >= 8 && s.bytes().all(|b| b.is_ascii_hexdigit()));
    match commit {
        Some(c) => format!("{}-{hash:016x}", &c[..c.len().min(12)]),
        None => format!("{hash:016x}"),
    }
}

pub(crate) fn nightly_rustc(args: &[&str]) -> Result<String, CliError> {
    let mut c = base_cmd(rust_tool_bin("rustc"), &[("RUSTUP_AUTO_INSTALL", "0")]);
    c.arg(TC_NIGHTLY).args(args).env_remove("RUSTUP_TOOLCHAIN");
    let cap = run_cmd_capture(&mut c)?;
    if cap.success() {
        return Ok(cap.stdout);
    }
    let (_, diag) = format_cmd_failure(&cap.stderr, &cap.stdout, "non-zero exit");
    Err(CliError::config("NIGHTLY_TOOLCHAIN_MISSING", diag).with_next(TIER0_FULL_HINT))
}

pub(crate) fn workspace_flag(extra: &[String]) -> Option<&'static str> {
    let selected = extra
        .iter()
        .take_while(|a| !matches!(a.as_str(), "--" | "--cbmc-args"))
        .any(|a| {
            matches!(a.as_str(), "--workspace" | "--all" | "--package")
                || a.starts_with("--package=")
                || a.starts_with("-p")
        });
    (!selected).then_some("--workspace")
}

fn has_kani_harness_arg(extra: &[String]) -> bool {
    extra
        .iter()
        .any(|a| a == "--harness" || a.starts_with("--harness="))
}

fn workspace_has_kani(ws: &Workspace) -> bool {
    if ws.label == "safety-bindings" {
        return true;
    }
    walk_files(&ws.dir, |p| p.extension() == Some(OsStr::new("rs")))
        .into_iter()
        .any(|p| {
            fs::read_to_string(p).is_ok_and(|raw| {
                let clean = strip_rust_comments_and_strings(&raw);
                clean.contains("kani::proof")
                    || ((clean.contains("cfg(") || clean.contains("cfg_attr("))
                        && clean.contains("kani"))
            })
        })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum SanitizerKind {
    Asan,
    Tsan,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct TestStats {
    runs: usize,
    passed: u64,
    failed: bool,
}

impl TestStats {
    fn record(&mut self, passed: u64, ok: bool) {
        self.runs += 1;
        self.passed += passed;
        self.failed |= !ok;
    }
    fn merge(&mut self, other: Self) {
        self.runs += other.runs;
        self.passed += other.passed;
        self.failed |= other.failed;
    }
}

impl SanitizerKind {
    fn name(self) -> &'static str {
        match self {
            Self::Asan => "asan",
            Self::Tsan => "tsan",
        }
    }
}

fn validate_sanitizer_extra(stage: &str, extra: &[String]) -> Result<(), CliError> {
    if let Some(bad) = extra
        .iter()
        .find(|a| a.contains("vendor") || a.contains("replace-with"))
    {
        return Err(CliError::usage(
            format!("sanitizer rejects `{bad}` (breaks `-Zbuild-std=std,proc_macro`)"),
            format!("up verify --stage {stage}"),
        ));
    }
    Ok(())
}

// Source replacement applies to the whole dependency graph. Keep cached application crates
// available alongside rust-src, without writing a .cargo/config.toml in the workspace.
fn sanitizer_vendor(
    ws: &Workspace,
    sysroot: &Path,
    jobs: usize,
) -> Result<(PathBuf, Option<tempfile::TempDir>), CliError> {
    let vendor = nightly_vendor_dir(sysroot);
    if !vendor.is_dir() || !needs_workspace_vendor(&ws.dir, &vendor) {
        return Ok((vendor, None));
    }
    let scratch = tempfile::tempdir()?;
    let merged = scratch.path().join("vendor");
    let mut cmd = cargo_cmd(
        &ws.dir,
        TC_NIGHTLY,
        None,
        jobs,
        false,
        &["vendor", "--locked", "--offline", "--versioned-dirs"],
    );
    let result = run_cmd_capture(cmd.arg(&merged))?;
    if !result.success() {
        let (_, diag) = format_cmd_failure(&result.stderr, &result.stdout, "cargo vendor failed");
        return Err(CliError::config("SANITIZER_VENDOR_FAILED", diag));
    }
    for entry in fs::read_dir(vendor)? {
        let entry = entry?;
        let dest = merged.join(entry.file_name());
        if !dest.exists() && entry.path().is_dir() {
            #[cfg(unix)]
            std::os::unix::fs::symlink(entry.path(), dest)?;
            #[cfg(windows)]
            std::os::windows::fs::symlink_dir(entry.path(), dest)?;
        }
    }
    Ok((merged, Some(scratch)))
}

fn needs_workspace_vendor(dir: &Path, vendor: &Path) -> bool {
    let Some(lock) = parse_toml(&dir.join("Cargo.lock")) else {
        return false;
    };
    lock.get("package")
        .and_then(TomlValue::as_array)
        .is_some_and(|packages| {
            packages.iter().any(|package| {
                let field = |k: &str| {
                    package
                        .get(k)
                        .and_then(TomlValue::as_str)
                        .unwrap_or_default()
                };
                field("source").starts_with("registry+")
                    && !vendor
                        .join(format!("{}-{}", field("name"), field("version")))
                        .is_dir()
            })
        })
}

fn build_sanitizer_command(
    ws: &Workspace,
    kind: SanitizerKind,
    host: &str,
    vendor: &Path,
    td: &Path,
    jobs: usize,
    extra: &[String],
) -> Command {
    let base = [("CARGO_NET_OFFLINE", "true"), ("CARGO_INCREMENTAL", "0")];
    let cargo = rust_tool_bin("cargo");
    let mut c = if cfg!(target_os = "linux") && kind == SanitizerKind::Tsan {
        let mut s = base_cmd("setarch", &base);
        s.args([env::consts::ARCH, "-R"]).arg(&cargo);
        s
    } else {
        base_cmd(&cargo, &base)
    };
    let flag = if kind == SanitizerKind::Asan {
        "address"
    } else {
        "thread"
    };
    let host_env = host.replace('-', "_");
    let rf = format!("-Zsanitizer={flag} -Cforce-frame-pointers=yes -Copt-level=1 -Cdebuginfo=1");
    let cf = format!("-fsanitize={flag} -fno-omit-frame-pointer -g -O1");
    c.current_dir(&ws.dir)
        .env_remove("RUSTUP_TOOLCHAIN")
        .env_remove("CARGO_ENCODED_RUSTFLAGS")
        .envs([
            ("RUSTUP_AUTO_INSTALL", "0"),
            ("RUSTC_BOOTSTRAP", ""),
            ("CARGO_PROFILE_DEV_DEBUG", "1"),
            ("CARGO_PROFILE_TEST_DEBUG", "1"),
            ("RUSTFLAGS", rf.as_str()),
        ])
        .env("CARGO_TARGET_DIR", td)
        .env(format!("CFLAGS_{host_env}"), &cf)
        .env(format!("CXXFLAGS_{host_env}"), &cf);
    set_job_vars(&mut c, jobs);
    if kind == SanitizerKind::Asan {
        let leaks = if cfg!(target_os = "macos") { "0" } else { "1" };
        c.env(
            "ASAN_OPTIONS",
            format!(
                "detect_leaks={leaks}:detect_stack_use_after_return=1:strict_string_checks=1:\
             detect_invalid_pointer_pairs=2:halt_on_error=1:abort_on_error=1:exitcode=77"
            ),
        );
    } else {
        c.env(
            "TSAN_OPTIONS",
            "halt_on_error=1:abort_on_error=1:second_deadlock_stack=1:\
             report_atomic_races=1:history_size=4:exitcode=66",
        );
    }
    c.args([TC_NIGHTLY, "test"]).args(CARGO_BASE).args([
        "--target",
        host,
        "--lib",
        "--tests",
        "--all-features",
        "-Zbuild-std=std,proc_macro",
    ]);
    if vendor.is_dir() {
        c.args([
            "--config",
            "source.crates-io.replace-with=\"vendored-sources\"",
        ])
        .arg("--config")
        .arg(format!(
            "source.vendored-sources.directory={}",
            json!(vendor)
        ));
    }
    c.args(extra);
    c
}

fn reject_noop_extra(stage: &str, extra: &[String]) -> Result<(), CliError> {
    let flag = extra
        .iter()
        .map(String::as_str)
        .find(|arg| match (stage, *arg) {
            (_, "-h" | "--help" | "-V" | "--version" | "--print") => true,
            (_, s) if s.starts_with("--help=") || s.starts_with("--print=") => true,
            ("kani", "--only-codegen" | "--no-codegen" | "--only-instrument") => true,
            (
                "nextest" | "asan" | "tsan" | "careful" | "diagnostics" | "miri",
                "--no-run" | "--list",
            ) => true,
            _ => false,
        });
    let Some(flag) = flag else {
        return Ok(());
    };
    let next = match stage {
        "boundary" => "up boundary --help",
        "proofs" => "up proofs --help",
        "elf" => "up elf audit --help",
        "lean" => "up verify --stage lean -- --root <MOD>",
        _ => "up verify --help",
    };
    Err(CliError::usage(
        format!("stage `{stage}` rejects non-verifying arg `{flag}` after `--`"),
        next,
    ))
}

fn parse_lean_extra(extra: &[String]) -> Result<(Option<String>, Vec<String>), CliError> {
    const ALLOWED: [&str; 5] = ["-R", "--reconfigure", "-H", "--rehash", "--fail-fast"];
    let (mut root, mut out) = (None, Vec::new());
    let mut it = extra.iter();
    while let Some(a) = it.next() {
        let val = if a == "--root" {
            Some(
                it.next()
                    .ok_or_else(|| {
                        CliError::usage("`--root` requires a module", "up verify --stage lean")
                    })?
                    .as_str(),
            )
        } else {
            a.strip_prefix("--root=")
        };
        if let Some(v) = val {
            if v.trim().is_empty() || v.starts_with('-') {
                return Err(CliError::usage(
                    format!("invalid `--root` `{v}`"),
                    "up verify --stage lean",
                ));
            }
            if let Some(prev) = &root {
                return Err(CliError::config(
                    "INVALID_STAGE_ARG",
                    format!(
                        "duplicate `--root` `{v}` (already set to `{prev}`); `up verify --stage lean` accepts at most one `--root`"
                    ),
                )
                .with_next("up verify --stage lean -- --root <MOD>"));
            }
            root = Some(v.to_string());
        } else if ALLOWED.contains(&a.as_str()) {
            out.push(a.clone());
        } else if !a.starts_with('-') && a != "update" {
            return Err(CliError::usage(
                format!("bare positional lean module `{a}` is not allowed (use -- --root {a})"),
                format!("up verify --stage lean -- --root {a}"),
            ));
        } else {
            return Err(CliError::usage(
                format!("forbidden lean arg `{a}`"),
                "up verify --stage lean -- --root <MOD>",
            ));
        }
    }
    Ok((root, out))
}

fn has_elf_target(wss: &[Workspace], extra: &[String]) -> bool {
    wss.iter().any(Workspace::is_safety)
        || extra
            .iter()
            .any(|a| a == "--crate-dir" || a.starts_with("--crate-dir="))
}

fn doctest_skip_reason(fast: bool, extra: &[String]) -> Option<&'static str> {
    if fast {
        Some("skipped under --fast")
    } else if !extra.is_empty() {
        Some("skipped with extra args")
    } else {
        None
    }
}

fn should_inject_nextest_no_tests_warn(
    has_nextest: bool,
    multi_ws: bool,
    extra: &[String],
) -> bool {
    has_nextest
        && multi_ws
        && !extra.is_empty()
        && !extra
            .iter()
            .any(|a| a == "--no-tests" || a.starts_with("--no-tests="))
}

fn kani_extra_and_cbmc_args(extra: &[String]) -> Vec<&str> {
    if let Some(pos) = extra.iter().position(|a| a == "--cbmc-args") {
        let mut out: Vec<&str> = extra[..=pos].iter().map(String::as_str).collect();
        let tail = &extra[pos + 1..];
        if !tail.iter().any(|a| a == "--unwinding-assertions") {
            out.push("--unwinding-assertions");
        }
        out.extend(tail.iter().map(String::as_str));
        out
    } else {
        let mut out: Vec<&str> = extra.iter().map(String::as_str).collect();
        out.extend(["--cbmc-args", "--unwinding-assertions"]);
        out
    }
}

fn check_kani_summary(id: &str, stdout: &str, stderr: &str) -> Result<String, Failure> {
    static SUMMARY: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(concat!(
            r"^Complete - ([0-9]+) successfully verified (?:harnesses|functions), ",
            r"([0-9]+) failures?, ([0-9]+) total\.$"
        ))
        .expect("Kani summary pattern")
    });
    let mut verified = 0u64;
    for line in stdout.lines().chain(stderr.lines()) {
        let Some(counts) = SUMMARY.captures(line.trim()) else {
            continue;
        };
        let (_, [passed, failed, total]) = counts.extract();
        if failed != "0" || passed != total {
            return Err(Failure::new("KANI_FAILED", format!("{id}: {line}")));
        }
        verified += passed.parse::<u64>().unwrap_or_default();
    }
    match verified {
        0 => Err(Failure::new(
            "KANI_NO_HARNESSES_VERIFIED",
            format!("{id}: no proof harnesses verified"),
        )),
        1 => Ok("1 harness".into()),
        n => Ok(format!("{n} harnesses")),
    }
}

fn parse_libtest_summary(stdout: &str) -> Option<(u64, u64, u64)> {
    let mut seen = false;
    let mut passed = 0u64;
    let mut ignored = 0u64;
    let mut filtered = 0u64;
    for line in stdout.lines() {
        let Some((_, rest)) = line.split_once("test result: ok.") else {
            continue;
        };
        seen = true;
        for part in rest.split(';') {
            let mut toks = part.split_whitespace();
            let Some(n) = toks.next().and_then(|s| s.parse::<u64>().ok()) else {
                continue;
            };
            match toks.next() {
                Some("passed") => passed += n,
                Some("ignored") => ignored += n,
                Some("filtered") => filtered += n,
                _ => {}
            }
        }
    }
    seen.then_some((passed, ignored, filtered))
}

fn check_libtest_summary_counts(
    id: &str,
    tool: &str,
    stdout: &str,
    allow_filtered: bool,
) -> Result<(String, u64), Failure> {
    let (passed, ignored, filtered) = parse_libtest_summary(stdout).unwrap_or_default();
    let prefix: String = tool
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .collect();
    if ignored > 0 {
        return Err(Failure::new(
            format!("{prefix}_TESTS_IGNORED"),
            format!("{id}: {ignored} test(s) ignored under {tool} ({passed} passed)"),
        )
        .with_next(format!(
            "remove ignore attributes so {tool} executes every test"
        )));
    }
    if passed == 0 && !(allow_filtered && filtered > 0) {
        return Err(Failure::new(
            format!("{prefix}_NO_TESTS_EXECUTED"),
            format!("{id}: 0 tests executed under {tool}"),
        )
        .with_next(format!(
            "add {tool}-executed tests or verify workspace test selection"
        )));
    }
    Ok((format_libtest_summary(passed, ignored, filtered), passed))
}

fn check_libtest_summary(
    id: &str,
    tool: &str,
    stdout: &str,
    allow_filtered: bool,
) -> Result<String, Failure> {
    check_libtest_summary_counts(id, tool, stdout, allow_filtered).map(|(detail, _)| detail)
}

fn format_libtest_summary(passed: u64, ignored: u64, filtered: u64) -> String {
    let mut out = format!("{passed} passed");
    if ignored > 0 {
        out.push_str(&format!(", {ignored} ignored"));
    }
    if passed == 0 && filtered > 0 {
        out.push_str(&format!(" ({filtered} filtered)"));
    }
    out
}

fn parse_nextest_summary(stderr: &str) -> Option<(String, u64)> {
    let line = stderr.lines().rev().find(|l| l.contains("Summary ["))?;
    let (_, tail) = line.split_once(": ")?;
    let clean = tail.trim().trim_end_matches(", 0 skipped").trim();
    if clean.is_empty() {
        return None;
    }
    let passed = clean
        .split(',')
        .find_map(|part| {
            let mut toks = part.split_whitespace();
            let n = toks.next()?.parse::<u64>().ok()?;
            (toks.next() == Some("passed")).then_some(n)
        })
        .unwrap_or(0);
    Some((clean.to_string(), passed))
}

fn check_executed_tests_counts(
    id: &str,
    stdout: &str,
    stderr: &str,
    allow_filtered: bool,
) -> Result<(String, u64), Failure> {
    if let Some((summary, passed)) = parse_nextest_summary(stderr) {
        if passed == 0 && !allow_filtered {
            return Err(Failure::new(
                "ZERO_TESTS_EXECUTED",
                format!("{id}: 0 tests executed"),
            ));
        }
        return Ok((summary, passed));
    }
    if let Some((passed, ignored, filtered)) = parse_libtest_summary(stdout)
        && (passed > 0 || (allow_filtered && filtered > 0))
    {
        return Ok((format_libtest_summary(passed, ignored, filtered), passed));
    }
    Err(Failure::new(
        "ZERO_TESTS_EXECUTED",
        format!("{id}: 0 tests executed"),
    ))
}

fn summarize_test_pass(stdout: &str, stderr: &str) -> String {
    if let Some((clean, _)) = parse_nextest_summary(stderr) {
        return clean;
    }
    if let Some((passed, ignored, filtered)) = parse_libtest_summary(stdout) {
        return format_libtest_summary(passed, ignored, filtered);
    }
    "ok".to_string()
}

pub(crate) fn rust_tool_bin(name: &str) -> PathBuf {
    find_rust_tool(name).unwrap_or_else(|| PathBuf::from(name))
}

fn resolve_kani_driver_with<F: Fn(&str) -> Option<OsString>>(
    env_lookup: F,
    exe: Option<&Path>,
) -> Option<PathBuf> {
    let home = env_path(&env_lookup, "HOME");
    let up_bin = env_path(&env_lookup, "XDG_DATA_HOME")
        .or_else(|| home.as_ref().map(|h| h.join(".local/share")))
        .map(|d| d.join("up/bin/kani-driver"));
    let kani_home = env_path(&env_lookup, "KANI_HOME")
        .or_else(|| home.as_ref().map(|h| h.join(".kani")))
        .map(|b| b.join("kani-0.69.0/bin/kani-driver"));
    up_bin
        .into_iter()
        .chain(kani_home)
        .find(|p| is_executable_file(p))
        .or_else(|| find_tool_with("kani-driver", env_lookup, exe))
        .map(|p| canonical_or(&p))
}

fn resolve_lean_stage_tools_with(
    env: EnvFn<'_>,
    exe: Option<&Path>,
) -> Result<(PathBuf, PathBuf, PathBuf), CliError> {
    let req = |name: &str, lean: bool| {
        resolve_tool_with(name, lean, env, exe)
            .ok_or_else(|| CliError::missing_tool(name, TIER2_HINT))
    };
    Ok((
        req("up-lean-check", false)?,
        req("leanexport", true)?,
        req("nanoda_bin", true)?,
    ))
}

pub(crate) fn base_cmd(bin: impl AsRef<OsStr>, pairs: &[(&str, &str)]) -> Command {
    let mut c = Command::new(bin);
    c.env_remove("MIMALLOC_PURGE_DELAY")
        .env("CARGO_TERM_COLOR", "never")
        .env("NO_COLOR", "1")
        .envs(pairs.iter().copied());
    c
}

pub(crate) fn need(name: &str, hint: &str) -> Result<PathBuf, CliError> {
    find_tool(name).ok_or_else(|| CliError::missing_tool(name, hint))
}

fn home_sub(var: &str, sub: &str) -> Option<PathBuf> {
    env_path(&os_env, var).or_else(|| env_path(&os_env, "HOME").map(|h| h.join(sub)))
}

fn cache_root() -> PathBuf {
    home_sub("XDG_CACHE_HOME", ".cache")
        .unwrap_or_else(env::temp_dir)
        .join("up")
}

fn parse_toml(p: &Path) -> Option<TomlValue> {
    toml::from_str(&fs::read_to_string(p).ok()?).ok()
}

fn walk_files(root: &Path, keep: impl Fn(&Path) -> bool) -> Vec<PathBuf> {
    let ok = |e: &walkdir::DirEntry| {
        !(e.file_type().is_dir() && matches!(e.file_name().to_str(), Some("target" | ".git")))
    };
    WalkDir::new(root)
        .into_iter()
        .filter_entry(ok)
        .flatten()
        .filter(|e| e.file_type().is_file() && keep(e.path()))
        .map(walkdir::DirEntry::into_path)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsString;

    fn empty_args() -> VerifyArgs {
        VerifyArgs {
            stage: vec![],
            fast: false,
            elf_targets: None,
            jobs: None,
            out: None,
            extra: vec![],
        }
    }
    fn ws(label: &'static str, dir: PathBuf) -> Workspace {
        Workspace { label, dir }
    }
    fn wr(base: &Path, rel: &str, body: &str) {
        let p = base.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, body).unwrap();
    }
    fn env_str<'a>(map: &BTreeMap<&'a OsStr, Option<&'a OsStr>>, k: &str) -> Option<&'a str> {
        map.get(OsStr::new(k)).copied().flatten()?.to_str()
    }

    #[test]
    fn deny_policy_ci_nanoda_and_lean_extra_guards() {
        let tmp = tempfile::tempdir().unwrap();
        let (cfg, repo) = (tmp.path().join("cfg"), tmp.path().join("up-rust"));
        for f in ["deny.toml", "deny-safety.toml", "deny-diagnostics.toml"] {
            wr(&cfg, f, "[bans]\n");
        }
        for (f, b) in [
            ("deny.toml", "# rogue\n"),
            ("safety-core/Cargo.toml", "[workspace]\n"),
            ("safety-bindings/Cargo.toml", "[workspace]\n"),
            ("qm/Cargo.toml", "[workspace]\n"),
            (
                "verification/diagnostics/fuzz/Cargo.toml",
                "[package]\nname=\"fuzz\"\n",
            ),
        ] {
            wr(&repo, f, b);
        }
        let wss = discover_workspaces(&repo);
        assert!(wss[0].is_safety() && wss[1].is_safety() && !wss[2].is_safety());
        assert_eq!(discover_diagnostic_lanes(&repo)[0].0, "fuzz");
        assert_eq!(
            resolve_deny_config_with(&repo, DenyPolicy::Safety, Some(&cfg)),
            Some(cfg.join("deny-safety.toml"))
        );
        assert_eq!(
            resolve_deny_config_with(&repo, DenyPolicy::Diagnostics, Some(&cfg)),
            Some(cfg.join("deny-diagnostics.toml"))
        );
        assert_eq!(
            resolve_deny_config_with(&repo, DenyPolicy::Safety, None),
            None
        );
        assert!(
            resolve_deny_config(&repo, DenyPolicy::Safety)
                .unwrap()
                .is_file()
        );

        let flag = has_no_nanoda_flag(&["--no-nanoda".to_string()]);
        for (k, v) in [("CI", "true"), ("CI", "1"), ("GITHUB_ACTIONS", "true")] {
            let lk = |key: &str| (key == k).then(|| OsString::from(v));
            let err =
                reject_no_nanoda_in_ci_with(flag, &lk, "up verify --stage proofs").unwrap_err();
            assert_eq!(
                (err.exit_code, err.failure.code.as_str()),
                (2, "NANODA_REQUIRED_IN_CI")
            );
        }
        assert!(
            reject_no_nanoda_in_ci_with(flag, &|_: &str| None, "up verify --stage proofs").is_ok()
        );

        assert_eq!(
            parse_lean_extra(&["--root".into(), "UPProtocol.Core".into()])
                .unwrap()
                .0
                .as_deref(),
            Some("UPProtocol.Core")
        );
        assert_eq!(parse_lean_extra(&[]).unwrap().0, None);
        let auto_cmd =
            build_lean_spec_audit_command(Path::new("up-lean-check"), Path::new("spec"), None, "2");
        assert!(!auto_cmd.get_args().any(|a| a == OsStr::new("UPProtocol")));
        let exp_cmd = build_lean_spec_audit_command(
            Path::new("up-lean-check"),
            Path::new("spec"),
            Some("UPProtocol.Spec.Basics.Status"),
            "2",
        );
        assert!(
            exp_cmd
                .get_args()
                .any(|a| a == OsStr::new("UPProtocol.Spec.Basics.Status"))
        );
        for bad in [
            "-j",
            "-Dfoo=bar",
            "--no-nanoda",
            "update",
            "--old",
            "--update",
            "--try-cache",
            "--allow-empty",
            "--no-build",
            "--fail-level=error",
            "--packages=p.json",
            "-Kfoo=bar",
            "--dir=elsewhere",
            "--file=alt.toml",
            "--unknown",
            "--root",
            "--root=-h",
        ] {
            assert_eq!(parse_lean_extra(&[bad.into()]).unwrap_err().exit_code, 2);
        }
        for flag in ["-R", "--reconfigure", "-H", "--rehash", "--fail-fast"] {
            let (root, flags) = parse_lean_extra(&[flag.into(), "--root=Foo.Bar".into()]).unwrap();
            assert_eq!(root.as_deref(), Some("Foo.Bar"));
            assert_eq!(flags, [flag]);
        }
    }

    #[test]
    fn forwarded_noops_are_usage_errors_even_before_stage_skips() {
        let tmp = tempfile::tempdir().unwrap();
        let ctx = Ctx::new(tmp.path().into(), false);
        let reject = |stage: &str, flags: &[&str]| {
            let mut args = empty_args();
            args.stage.push(stage.into());
            args.extra = flags.iter().map(|s| s.to_string()).collect();
            let err = run(&args, &ctx).unwrap_err();
            assert_eq!(err.exit_code, 2, "{stage} {flags:?}");
            assert_eq!(err.failure.code, "CLI_USAGE");
            assert!(err.failure.message.contains(stage));
        };
        for stage in STAGES {
            for flag in ["-h", "--help", "--help=config", "-V", "--version"] {
                reject(stage, &[flag]);
            }
            reject(stage, &["--", "--help"]);
        }
        for stage in ["nextest", "miri", "asan", "tsan", "careful", "diagnostics"] {
            reject(stage, &["--no-run"]);
            reject(stage, &["--", "--list"]);
        }
        reject("clippy", &["--", "--print", "cfg"]);
        reject("clippy", &["--", "--print=cfg"]);
        for flag in ["--only-codegen", "--no-codegen", "--only-instrument"] {
            reject("kani", &[flag]);
        }
        reject("kani", &["--cbmc-args", "--help"]);
        assert!(reject_noop_extra("nextest", &["help".into()]).is_ok());
        assert!(reject_noop_extra("kani", &["--harness".into(), "foo".into()]).is_ok());
        assert!(reject_noop_extra("machete", &["./help".into()]).is_ok());
    }

    #[test]
    fn fast_doctest_tmpdir_and_clippy_no_rustflags_split() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let (s, b, q) = (
            root.join("safety-core"),
            root.join("safety-bindings"),
            root.join("qm"),
        );
        wr(&s, "clippy.toml", "too-many-arguments-threshold = 6\n");
        fs::create_dir_all(&b).unwrap();
        fs::create_dir_all(&q).unwrap();
        let (safety, bindings, qm) = (
            ws("safety-core", s.clone()),
            ws("safety-bindings", b),
            ws("qm", q),
        );

        let mut fast = empty_args();
        fast.fast = true;
        assert_eq!(
            plan_stages(&fast, root, std::slice::from_ref(&safety)).unwrap(),
            vec!["boundary", "fmt", "clippy", "nextest", "machete"]
        );

        let doc_unset = build_doctest_command(&safety, TC_SAFETY, Some(root), 2, None);
        let de: BTreeMap<_, _> = doc_unset.get_envs().collect();
        assert!(!de.contains_key(OsStr::new("RUSTFLAGS")));
        assert_eq!(
            env_str(&de, "RUSTDOCFLAGS"),
            Some("-C debuginfo=0 -C strip=debuginfo")
        );
        assert_eq!(
            de.get(OsStr::new("TMPDIR")).copied().flatten(),
            Some(env::temp_dir().as_os_str())
        );
        let doc_empty =
            build_doctest_command(&safety, TC_SAFETY, Some(root), 2, Some(OsStr::new("")));
        let de_empty: BTreeMap<_, _> = doc_empty.get_envs().collect();
        assert_eq!(
            de_empty.get(OsStr::new("TMPDIR")).copied().flatten(),
            Some(env::temp_dir().as_os_str())
        );
        let doc_caller = build_doctest_command(
            &safety,
            TC_SAFETY,
            Some(root),
            2,
            Some(OsStr::new("/var/tmp/custom")),
        );
        let de_caller: BTreeMap<_, _> = doc_caller.get_envs().collect();
        assert!(!de_caller.contains_key(OsStr::new("TMPDIR")));

        let conf = resolve_clippy_conf_dir_with(root, &safety, None).unwrap();
        assert_eq!(conf.as_deref(), Some(s.as_path()));
        let clippy = build_clippy_command(
            &safety,
            TC_SAFETY,
            Some(root),
            conf.as_deref(),
            true,
            false,
            &[],
        );
        let ce: BTreeMap<_, _> = clippy.get_envs().collect();
        assert!(
            !ce.contains_key(OsStr::new("RUSTFLAGS"))
                && ce[OsStr::new("CLIPPY_CONF_DIR")] == Some(s.as_os_str())
        );
        assert!(
            clippy.get_args().any(|a| a == "-F") && clippy.get_args().any(|a| a == "unsafe_code")
        );
        assert!(
            build_clippy_command(&bindings, TC_SAFETY, Some(root), None, false, false, &[])
                .get_args()
                .any(|a| a == "unsafe_op_in_unsafe_fn")
        );
        let q_t = build_clippy_tests_command(&qm, TC_HOST, Some(root), None, false, false, &[]);
        assert!(
            q_t.get_args().any(|a| a == "--tests")
                && q_t.get_args().any(|a| a == "unsafe_code")
                && q_t.get_args().any(|a| a == "clippy::disallowed_methods")
        );
        let ffi_t = build_clippy_tests_command(&qm, TC_HOST, Some(root), None, false, true, &[]);
        assert!(
            ffi_t.get_args().any(|a| a == "unsafe_op_in_unsafe_fn")
                && !ffi_t.get_args().any(|a| a == "unsafe_code")
        );

        let leg = ws("safety-core", root.join("leg"));
        wr(
            &leg.dir,
            "crates/up-core/clippy.toml",
            "max-struct-bools = 2\n",
        );
        assert_eq!(
            resolve_clippy_conf_dir_with(root, &leg, None).unwrap(),
            None
        );
        let fb = ws("safety-core", root.join("fb"));
        fs::create_dir_all(&fb.dir).unwrap();
        assert!(
            resolve_clippy_conf_dir_with(root, &fb, None)
                .unwrap()
                .unwrap()
                .join("clippy.toml")
                .is_file()
        );
    }

    #[test]
    fn elf_qemu_targets_partial_hint_and_stage_planning() {
        for name in STAGES {
            assert_eq!(parse_stage(name).unwrap(), name);
        }
        assert_eq!(parse_stage("unknown").unwrap_err().exit_code, 2);

        let tmp = tempfile::tempdir().unwrap();
        let miss = run(&empty_args(), &Ctx::new(tmp.path().join("missing"), false)).unwrap_err();
        assert_eq!(
            (miss.exit_code, miss.failure.code.as_str()),
            (2, "REPO_NOT_FOUND")
        );
        let mut multi = empty_args();
        multi.stage = vec!["fmt".into(), "clippy".into()];
        multi.extra = vec!["--quiet".into()];
        assert_eq!(
            plan_stages(&multi, tmp.path(), &[]).unwrap_err().exit_code,
            2
        );

        let qemu = |fast, extra: &[String]| {
            let plan = plan_elf_audit_args(fast, None, false, extra, 2).unwrap();
            matches!(plan.command, ElfCommand::Audit(a) if a.qemu)
        };
        assert!(qemu(false, &[]));
        assert!(!qemu(false, &["--no-qemu".into()]));
        assert!(!qemu(true, &[]));
        assert!(qemu(true, &["--qemu".into()]));
        assert_eq!(
            plan_elf_audit_args(
                false,
                None,
                false,
                &["--qemu".into(), "--no-qemu".into()],
                2
            )
            .unwrap_err()
            .exit_code,
            2
        );
        assert_eq!(
            plan_elf_audit_args(
                false,
                Some("thumbv7em-none-eabihf"),
                true,
                &["--target".into(), "riscv32imac-unknown-none-elf".into()],
                2
            )
            .unwrap_err()
            .exit_code,
            2
        );
        let ElfCommand::Audit(env_a) = plan_elf_audit_args(
            false,
            Some("thumbv7em-none-eabihf"),
            false,
            &["--target".into(), "riscv32imac-unknown-none-elf".into()],
            2,
        )
        .unwrap()
        .command
        else {
            panic!("expected audit")
        };
        assert_eq!(env_a.target, vec!["riscv32imac-unknown-none-elf"]);

        assert_eq!(resolve_elf_targets(None, None).unwrap(), (None, false));
        assert_eq!(
            resolve_elf_targets(None, Some("thumbv7em-none-eabihf,armv7r-none-eabihf")).unwrap(),
            (
                Some("thumbv7em-none-eabihf,armv7r-none-eabihf".into()),
                false
            )
        );
        assert_eq!(
            resolve_elf_targets(Some("all"), Some("thumbv7em-none-eabihf")).unwrap(),
            (Some("all".into()), true)
        );
        assert_eq!(
            resolve_elf_targets(Some("bogus-triple"), None)
                .unwrap_err()
                .exit_code,
            2
        );

        let checks = vec![
            CheckResult::pass("elf/thumbv7em-none-eabihf", 10, "ok"),
            CheckResult::pass("qemu/thumbv7em-none-eabihf", 10, "ok"),
            CheckResult::pass("elf/riscv32imac-unknown-none-elf", 10, "ok"),
            CheckResult::fail("elf/aarch64-unknown-none-softfloat", 10, "stack > 4096B"),
        ];
        let mut errs = vec![Failure::new("STACK_BUDGET_EXCEEDED", "stack > 4096")];
        let hint = apply_elf_partial_failure_hint(&checks, &mut errs, false).unwrap();
        assert_eq!(
            hint,
            "up verify --elf-targets thumbv7em-none-eabihf,riscv32imac-unknown-none-elf"
        );
        assert_eq!(errs[0].next_cmd.as_deref(), Some(hint.as_str()));
        let multi = [
            CheckResult::pass("elf/core/thumbv7em-none-eabihf", 1, "ok"),
            CheckResult::fail("qemu/bind/thumbv7em-none-eabihf", 1, "failed"),
            CheckResult::pass("elf/core/riscv32imac-unknown-none-elf", 1, "ok"),
        ];
        assert_eq!(
            apply_elf_partial_failure_hint(&multi, &mut errs, true).unwrap(),
            "up verify --stage elf --elf-targets riscv32imac-unknown-none-elf"
        );
        assert!(
            apply_elf_partial_failure_hint(
                &[checks[3].clone()],
                &mut [Failure::new("X", "fail")],
                true
            )
            .is_none()
        );
    }

    #[test]
    fn miri_setup_uses_an_ephemeral_cargo_home_only_with_nightly_vendor() {
        let tmp = tempfile::tempdir().unwrap();
        let staging = tmp.path().join("staging");
        let vendor = nightly_vendor_dir(tmp.path());
        let (cmd, home) = build_miri_setup_command(&staging, &vendor).unwrap();
        assert!(home.is_none());
        assert!(cmd.get_current_dir().is_none());
        assert_eq!(
            cmd.get_args().collect::<Vec<_>>(),
            [TC_NIGHTLY, "miri", "setup"]
        );
        let env = cmd.get_envs().collect();
        assert_eq!(env_str(&env, "CARGO_NET_OFFLINE"), Some("true"));
        assert_eq!(env_str(&env, "RUSTUP_AUTO_INSTALL"), Some("0"));
        assert_eq!(env_str(&env, "MIRI_SYSROOT"), staging.to_str());
        assert_eq!(env.get(OsStr::new("RUSTUP_TOOLCHAIN")), Some(&None));
        assert!(!env.contains_key(OsStr::new("CARGO_HOME")));

        fs::create_dir_all(&vendor).unwrap();
        let (cmd, home) = build_miri_setup_command(&staging, &vendor).unwrap();
        let path = home.as_ref().unwrap().path().to_owned();
        assert_eq!(cmd.get_current_dir(), Some(path.as_path()));
        assert_eq!(
            env_str(&cmd.get_envs().collect(), "CARGO_HOME"),
            path.to_str()
        );
        let cfg = parse_toml(&path.join("config.toml")).unwrap();
        assert_eq!(
            cfg["source"]["crates-io"]["replace-with"].as_str(),
            Some("vendored-sources")
        );
        assert_eq!(
            cfg["source"]["vendored-sources"]["directory"].as_str(),
            vendor.to_str()
        );
        drop(home);
        assert!(!path.exists());
    }

    #[test]
    fn sanitizers_use_only_existing_nightly_vendor() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let vendor = root.join("lib/rustlib/src/rust/library/vendor");
        let ws = ws("safety-core", root.to_owned());
        for exists in [false, true] {
            if exists {
                fs::create_dir_all(&vendor).unwrap();
            }
            for kind in [SanitizerKind::Asan, SanitizerKind::Tsan] {
                let (source, scratch) = sanitizer_vendor(&ws, root, 2).unwrap();
                assert!(scratch.is_none());
                let cmd = build_sanitizer_command(&ws, kind, "host", &source, root, 2, &[]);
                let args: Vec<_> = cmd.get_args().collect();
                assert_eq!(
                    args.iter().filter(|a| **a == "--config").count(),
                    if exists { 2 } else { 0 }
                );
                if exists {
                    assert!(args.contains(&OsStr::new(
                        "source.crates-io.replace-with=\"vendored-sources\""
                    )));
                    assert!(args.contains(&OsStr::new(&format!(
                        "source.vendored-sources.directory=\"{}\"",
                        vendor.display()
                    ))));
                }
            }
        }
    }

    #[test]
    fn rust_src_alone_cannot_replace_cached_application_dependencies() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let vendor = dir.join("vendor");
        wr(
            dir,
            "Cargo.lock",
            "[[package]]\nname='host'\nversion='1.0.0'\n",
        );
        assert!(!needs_workspace_vendor(dir, &vendor));
        wr(
            dir,
            "Cargo.lock",
            "[[package]]\nname='itoa'\nversion='1.0.19'\nsource='registry+https://github.com/rust-lang/crates.io-index'\n",
        );
        assert!(needs_workspace_vendor(dir, &vendor));
        fs::create_dir_all(vendor.join("itoa-1.0.19")).unwrap();
        assert!(!needs_workspace_vendor(dir, &vendor));
    }

    #[test]
    fn sanitizers_miri_smart_skip_ro_sysroot_and_budget() {
        let tmp = tempfile::tempdir().unwrap();
        let qm = ws("qm", tmp.path().to_path_buf());
        let host = "x86_64-unknown-linux-gnu";
        let asan = build_sanitizer_command(
            &qm,
            SanitizerKind::Asan,
            host,
            tmp.path(),
            tmp.path(),
            2,
            &[],
        );
        let ae: BTreeMap<_, _> = asan.get_envs().collect();
        assert!(
            env_str(&ae, "RUSTFLAGS")
                .unwrap()
                .contains("-Zsanitizer=address")
                && env_str(&ae, "ASAN_OPTIONS")
                    .unwrap()
                    .contains("abort_on_error=1")
        );
        let tsan = build_sanitizer_command(
            &qm,
            SanitizerKind::Tsan,
            host,
            tmp.path(),
            tmp.path(),
            2,
            &[],
        );
        let te: BTreeMap<_, _> = tsan.get_envs().collect();
        assert!(
            env_str(&te, "RUSTFLAGS")
                .unwrap()
                .contains("-Zsanitizer=thread")
                && env_str(&te, "TSAN_OPTIONS")
                    .unwrap()
                    .contains("abort_on_error=1")
        );
        if cfg!(target_os = "linux") {
            assert_eq!(tsan.get_program(), OsStr::new("setarch"));
        }
        assert_eq!(
            validate_sanitizer_extra("asan", &["replace-with=vendor".into()])
                .unwrap_err()
                .exit_code,
            2
        );

        let (safe, ext) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        wr(safe.path(), "Cargo.toml", "[package]\nname = \"a\"\n");
        wr(
            safe.path(),
            "src/lib.rs",
            "#![forbid(unsafe_code)]\npub fn ok() {}\n",
        );
        assert!(
            workspace_forbids_unsafe(safe.path())
                && !workspace_has_kani(&ws("safety-core", safe.path().into()))
        );
        for label in ["safety-core", "safety-bindings", "qm"] {
            let single = [ws(label, safe.path().into())];
            let reason = miri_skip_reason(safe.path(), &single[0], &single);
            assert_eq!(reason.is_some(), label != "qm", "{label}");
        }
        wr(
            ext.path(),
            "Cargo.toml",
            "[package]\nname = \"a\"\n[dependencies]\nserde = \"1\"\n",
        );
        wr(
            ext.path(),
            "src/lib.rs",
            "#![forbid(unsafe_code)]\npub fn ok() {}\n",
        );
        assert!(!workspace_forbids_unsafe(ext.path()));

        let ro_root = tmp.path().join("ro-store");
        let ro_miri = ro_root.join("miri-sysroot");
        fs::create_dir_all(ro_miri.join("lib")).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&ro_root, fs::Permissions::from_mode(0o555)).unwrap();
        }
        assert_eq!(
            ensure_miri_sysroot_at(ro_miri.clone(), |_| panic!("RO must skip setup")).unwrap(),
            ro_miri
        );
        assert!(!ro_root.join("miri-sysroot.lock").exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&ro_root, fs::Permissions::from_mode(0o755));
        }

        assert_eq!(
            (
                heavy_share(4, 4, 8, 0, true),
                heavy_share(8, 8, 8, 0, true),
                heavy_share(8, 8, 0, 0, false)
            ),
            (2, 4, 8)
        );
        let shares = run_parallel_budget(
            4,
            vec![
                ("fmt", 9, true, false),
                ("elf", 0, false, true),
                ("proofs", 1, false, false),
            ],
            |n, s| (n, s),
        );
        assert!(shares[0] == ("fmt", 1) && shares[1].1 >= 2 && shares[2].1 >= 2);
    }

    #[test]
    fn spec_audit_harness_miri_skip_machete_and_lean_failure() {
        let parsed = json!({"ok": false, "errors": ["SORRY_FORBIDDEN(UPProtocol.Foo.bar)", "AXIOM_FORBIDDEN(UPProtocol.Foo.baz)"]});
        let (detail, failures) =
            extract_spec_audit_failures(Some(&parsed), "", "ROOTS_READY Foo\n{}");
        assert!(
            detail.contains("2 error(s)")
                && failures.len() == 2
                && failures[0].message == "SORRY_FORBIDDEN(UPProtocol.Foo.bar)"
        );
        let (out_detail, out_failures) = extract_spec_audit_failures(
            None,
            "",
            "ROOTS_READY ModA\nfatal: bad olean\nmissing import\n",
        );
        assert!(
            out_detail.contains("fatal: bad olean")
                && !out_detail.contains("ROOTS_READY")
                && out_failures[0].message.contains("missing import")
        );

        let (ld, lm) = format_cmd_failure(
            "error: build failed\n",
            "✔ [1/8] Built A\nfile.lean:42:4: error: type mismatch\n⊢ x = 0\n",
            "lake build failed",
        );
        assert!(ld.contains("file.lean:42:4: error:"));
        assert!(lm.contains("⊢ x = 0"));

        let tmp = tempfile::tempdir().unwrap();
        let harness = tmp.path().join("up-verify-harness");
        wr(
            &harness,
            "up-cli/Cargo.toml",
            "[package]\nname = \"up-cli\"\nversion = \"2.0.0\"\n[dependencies]\nserde = \"1\"\n",
        );
        wr(&harness, "up-cli/src/lib.rs", "pub fn ok() {}\n");
        let wss = discover_workspaces(&harness);
        assert!(
            miri_skip_reason(&harness, &wss[0], &wss)
                .unwrap()
                .contains("harness_profile_unsupported_by_miri")
        );

        let mut miri_args = empty_args();
        miri_args.stage = vec!["miri".into()];
        let out = run(&miri_args, &Ctx::new(harness.clone(), false)).unwrap();
        assert!(out.ok && out.checks[0].id == "miri.up-cli" && out.checks[0].status == "SKIP");

        let m_cmd = build_machete_command(&wss[0], Path::new("/usr/bin/cargo-machete"), 2, &[]);
        let m_args: Vec<_> = m_cmd.get_args().collect();
        assert_eq!(
            (m_args[0], m_args[1], m_args[2]),
            (
                OsStr::new(TC_HOST),
                OsStr::new("machete"),
                wss[0].dir.as_os_str()
            )
        );

        let mut mach_offline = empty_args();
        mach_offline.stage = vec!["machete".into()];
        mach_offline.extra = vec!["--offline".into()];
        let mach_out = run(&mach_offline, &Ctx::new(harness, false)).unwrap();
        assert!(
            mach_out.ok
                && mach_out.checks[0].id == "machete.up-cli"
                && mach_out.checks[0].status == "SKIP"
                && mach_out.checks[0].detail.contains("WARN")
        );
    }

    #[test]
    fn absent_target_stages_emit_explicit_skips_and_diagnostics_is_opt_in() {
        let empty = tempfile::tempdir().unwrap();
        let all_absent = [
            "check32",
            "kani",
            "miri",
            "deny",
            "doc",
            "clippy",
            "nextest",
            "hack",
            "machete",
            "fmt",
            "asan",
            "tsan",
            "careful",
            "diagnostics",
        ];
        let mut args = empty_args();
        args.stage = all_absent.iter().map(|s| (*s).to_string()).collect();
        let out = run(&args, &Ctx::new(empty.path().to_path_buf(), false)).unwrap();
        assert!(out.ok);
        let skip_ids: BTreeSet<&str> = out
            .checks
            .iter()
            .filter(|c| c.status == "SKIP")
            .map(|c| c.id.as_str())
            .collect();
        for stage in all_absent {
            assert!(skip_ids.contains(stage), "missing SKIP check for `{stage}`");
        }
        let diag_meta = &out.meta["stages"]["diagnostics"];
        assert_eq!(diag_meta["diagnostic_only"], json!(true));
        assert_eq!(diag_meta["qualification_credit"], json!(false));

        let pure_core = tempfile::tempdir().unwrap();
        wr(pure_core.path(), "safety-core/Cargo.toml", "[workspace]\n");
        let pure_wss = discover_workspaces(pure_core.path());
        let planned_pure = plan_stages(&empty_args(), pure_core.path(), &pure_wss).unwrap();
        assert!(!planned_pure.contains(&"diagnostics"));
        let mut check32_args = empty_args();
        check32_args.stage = vec!["check32".into()];
        let pure_out = run(
            &check32_args,
            &Ctx::new(pure_core.path().to_path_buf(), false),
        )
        .unwrap();
        assert!(pure_out.ok);
        assert_eq!(pure_out.checks.len(), 1);
        assert_eq!(pure_out.checks[0].id, "check32");
        assert_eq!(pure_out.checks[0].status, "SKIP");

        let qm_only = tempfile::tempdir().unwrap();
        wr(qm_only.path(), "qm/Cargo.toml", "[workspace]\n");
        let qm_wss = discover_workspaces(qm_only.path());
        let mut fast = empty_args();
        fast.fast = true;
        assert!(
            !plan_stages(&fast, qm_only.path(), &qm_wss)
                .unwrap()
                .contains(&"diagnostics")
        );
        let mut kani_args = empty_args();
        kani_args.stage = vec!["kani".into()];
        let qm_out = run(&kani_args, &Ctx::new(qm_only.path().to_path_buf(), false)).unwrap();
        assert!(qm_out.ok);
        assert_eq!(qm_out.checks.len(), 1);
        assert_eq!(qm_out.checks[0].id, "kani");
        assert_eq!(qm_out.checks[0].status, "SKIP");
    }

    #[test]
    #[cfg(unix)]
    fn json_mode_preserves_multiline_failure_message_and_one_line_detail() {
        let tmp = tempfile::tempdir().unwrap();
        let ctx = Ctx::new(tmp.path().to_path_buf(), true);
        let runner = Runner {
            repo: tmp.path(),
            ctx: &ctx,
            fast: false,
            explicit: true,
            multi_ws: false,
            multi_diag: false,
            elf_targets: None,
            elf_targets_from_cli: false,
            extra: &[],
            single: true,
            cli_jobs: Some(1),
            nightly_vv: OnceLock::new(),
            miri_sysroot: OnceLock::new(),
        };
        let mut stage_out = StageOut::default();
        let mut cmd = Command::new("/bin/sh");
        cmd.args([
            "-c",
            "printf '   Compiling demo\\nerror: test failed\\n' >&2; \
             printf 'panicked at src/lib.rs:9:\\nassertion left != right\\n'; exit 1",
        ]);
        let ok = runner.exec(&mut stage_out, "nextest.qm", "NEXTEST_FAILED", &mut cmd);
        assert!(!ok);
        assert_eq!(stage_out.checks.len(), 1);
        assert!(!stage_out.checks[0].detail.contains('\n'));
        assert!(
            stage_out.checks[0]
                .detail
                .contains("panicked at src/lib.rs:9:")
        );
        assert_eq!(stage_out.failures.len(), 1);
        assert!(
            stage_out.failures[0]
                .message
                .contains("panicked at src/lib.rs:9:")
        );
        assert!(
            stage_out.failures[0]
                .message
                .contains("assertion left != right")
        );

        let outcome = RunOutcome::from_checks_no_git(
            "verify",
            tmp.path(),
            stage_out.checks,
            stage_out.failures,
            std::time::Duration::from_millis(5),
        );
        let ndjson = outcome.render_json();
        assert!(!ndjson.contains('\n'));
        let parsed: Value = serde_json::from_str(&ndjson).unwrap();
        let msg = parsed["errors"][0]["message"].as_str().unwrap();
        assert!(msg.contains("panicked at src/lib.rs:9:"));
        assert!(msg.contains("assertion left != right"));
        let detail = parsed["checks"][0]["detail"].as_str().unwrap();
        assert!(!detail.contains('\n'));
    }

    #[test]
    fn exec_missing_binary_names_program_and_exits_2() {
        let tmp = tempfile::tempdir().unwrap();
        let ctx = Ctx::new(tmp.path().to_path_buf(), false);
        let runner = Runner {
            repo: tmp.path(),
            ctx: &ctx,
            fast: false,
            explicit: true,
            multi_ws: false,
            multi_diag: false,
            elf_targets: None,
            elf_targets_from_cli: false,
            extra: &[],
            single: true,
            cli_jobs: Some(1),
            nightly_vv: OnceLock::new(),
            miri_sysroot: OnceLock::new(),
        };
        let mut stage_out = StageOut::default();
        let mut cmd = Command::new("up-nonexistent-verify-bin");
        let ok = runner.exec(&mut stage_out, "fmt.qm", "FMT_FAILED", &mut cmd);
        assert!(!ok);
        assert_eq!(stage_out.checks.len(), 1);
        assert_eq!(stage_out.checks[0].status, "FAIL");
        assert_eq!(stage_out.failures.len(), 1);
        assert_eq!(stage_out.failures[0].code, "IO_ERROR");
        assert_eq!(stage_out.failures[0].exit_code, Some(2));
        assert!(
            stage_out.failures[0]
                .message
                .contains("up-nonexistent-verify-bin")
        );
    }

    #[test]
    fn shared_miri_setup_failure_preserves_lane_checks_and_one_error() {
        let tmp = tempfile::tempdir().unwrap();
        let ctx = Ctx::new(tmp.path().into(), false);
        let qm = ws("qm", tmp.path().into());
        let err = CliError::config("MIRI_SETUP_FAILED", "missing rust-src\ndetail")
            .with_next(TIER0_FULL_HINT);
        let runner = Runner {
            repo: tmp.path(),
            ctx: &ctx,
            fast: false,
            explicit: true,
            multi_ws: false,
            multi_diag: false,
            elf_targets: None,
            elf_targets_from_cli: false,
            extra: &[],
            single: true,
            cli_jobs: Some(1),
            nightly_vv: OnceLock::new(),
            miri_sysroot: OnceLock::from(Err(err.clone())),
        };
        let mut out = StageOut::default();
        for tb in [true, false] {
            merge_stage_out(&mut out, runner.exec_job(Job::Miri(&qm, tb), 1));
        }
        assert_eq!(out.failures, [err.into_failure()]);
        assert_eq!(out.checks.len(), 2);
        assert_eq!(out.checks[0].id, "miri-tb.qm");
        assert_eq!(out.checks[1].id, "miri-sb.qm");
        for check in out.checks {
            assert_eq!(check.status, "FAIL");
            assert_eq!(check.detail, "missing rust-src");
        }
        assert_eq!(Job::San(&qm, SanitizerKind::Asan).fail_id(), "asan.qm");
        assert_eq!(Job::Cargo("check32", &qm).fail_id(), "check32.qm");
        assert_eq!(
            Job::Kani(&qm, "kani-valid", "valid-value-checks").fail_id(),
            "kani-valid.qm"
        );
    }

    #[test]
    fn verify_run_preserves_worker_cli_error_2_and_qemu_timeout_124() {
        let tmp = tempfile::tempdir().unwrap();
        let ctx = Ctx::new(tmp.path().to_path_buf(), false);
        let bad_extra = vec!["--bogus-boundary-flag".to_string()];
        let runner = Runner {
            repo: tmp.path(),
            ctx: &ctx,
            fast: false,
            explicit: true,
            multi_ws: false,
            multi_diag: false,
            elf_targets: None,
            elf_targets_from_cli: false,
            extra: &bad_extra,
            single: true,
            cli_jobs: Some(1),
            nightly_vv: OnceLock::new(),
            miri_sysroot: OnceLock::new(),
        };
        let worker_out = runner.exec_job(Job::InProc("boundary"), 1);
        assert_eq!(worker_out.checks[0].id, "boundary");
        assert_eq!(worker_out.failures.len(), 1);
        assert_eq!(worker_out.failures[0].code, "CLI_USAGE");
        assert_eq!(worker_out.failures[0].exit_code, Some(2));
        let folded_worker = RunOutcome::from_checks_no_git(
            "verify",
            tmp.path(),
            worker_out.checks,
            worker_out.failures,
            std::time::Duration::ZERO,
        );
        assert_eq!(folded_worker.exit_code, 2);
        assert_eq!(folded_worker.verdict, "ERROR");

        let cli_fail = CliError::missing_tool("kani-driver", TIER3_HINT).into_failure();
        let out_err = RunOutcome::from_checks_no_git(
            "verify",
            tmp.path(),
            vec![],
            vec![Failure::new("NEXTEST_FAILED", "test failed"), cli_fail],
            std::time::Duration::ZERO,
        );
        assert_eq!(out_err.exit_code, 2);
        assert_eq!(out_err.verdict, "ERROR");

        let qemu_timeout = Failure::new("QEMU_TIMEOUT", "timed out").with_exit_code(124);
        let out_timeout = RunOutcome::from_checks_no_git(
            "verify",
            tmp.path(),
            vec![],
            vec![
                Failure::new("NEXTEST_FAILED", "test failed"),
                qemu_timeout.clone(),
            ],
            std::time::Duration::ZERO,
        );
        assert_eq!(out_timeout.exit_code, 124);
        assert_eq!(out_timeout.verdict, "TIMEOUT");

        let out_err_over_timeout = RunOutcome::from_checks_no_git(
            "verify",
            tmp.path(),
            vec![],
            vec![
                qemu_timeout,
                CliError::config("CONFIG_BAD", "bad config").into_failure(),
            ],
            std::time::Duration::ZERO,
        );
        assert_eq!(out_err_over_timeout.exit_code, 2);
        assert_eq!(out_err_over_timeout.verdict, "ERROR");
    }

    #[test]
    fn extra_args_skip_companions_cbmc_elf_and_lean() {
        let empty: Vec<String> = vec![];
        let filter = vec!["my_test".to_string()];
        assert_eq!(doctest_skip_reason(false, &empty), None);
        assert_eq!(
            doctest_skip_reason(true, &empty),
            Some("skipped under --fast")
        );
        assert_eq!(
            doctest_skip_reason(false, &filter),
            Some("skipped with extra args")
        );
        assert_eq!(
            doctest_skip_reason(true, &filter),
            Some("skipped under --fast")
        );

        assert!(should_inject_nextest_no_tests_warn(true, true, &filter));
        assert!(!should_inject_nextest_no_tests_warn(true, false, &filter));
        assert!(!should_inject_nextest_no_tests_warn(false, true, &filter));
        assert!(!should_inject_nextest_no_tests_warn(true, true, &empty));
        let user_no_tests = vec!["--no-tests=pass".to_string(), "my_test".to_string()];
        assert!(!should_inject_nextest_no_tests_warn(
            true,
            true,
            &user_no_tests
        ));

        let kani_args_default = ["--harness".into(), "h1".into()];
        let kani_default = kani_extra_and_cbmc_args(&kani_args_default);
        assert_eq!(
            kani_default,
            vec!["--harness", "h1", "--cbmc-args", "--unwinding-assertions"]
        );
        let kani_args_cbmc = [
            "--harness".into(),
            "h1".into(),
            "--cbmc-args".into(),
            "--object-bits".into(),
            "12".into(),
        ];
        let kani_with_cbmc = kani_extra_and_cbmc_args(&kani_args_cbmc);
        assert_eq!(
            kani_with_cbmc
                .iter()
                .filter(|&&a| a == "--cbmc-args")
                .count(),
            1
        );
        assert_eq!(
            kani_with_cbmc,
            vec![
                "--harness",
                "h1",
                "--cbmc-args",
                "--unwinding-assertions",
                "--object-bits",
                "12"
            ]
        );

        assert!(has_elf_target(&[], &["--crate-dir=/x".into()]));
        assert!(has_elf_target(&[], &["--crate-dir".into(), "/x".into()]));
        assert!(!has_elf_target(&[], &["--qemu".into()]));

        let bare_err = parse_lean_extra(&["Foo.Bar".into()]).unwrap_err();
        assert_eq!(bare_err.exit_code, 2);
        assert_eq!(bare_err.failure.code, "CLI_USAGE");
        assert!(bare_err.failure.message.contains("use -- --root Foo.Bar"));
        let root_ok = parse_lean_extra(&["--root".into(), "Foo.Bar".into()]).unwrap();
        assert_eq!(root_ok.0.as_deref(), Some("Foo.Bar"));

        #[cfg(unix)]
        {
            let tmp = tempfile::tempdir().unwrap();
            let lane_dir = tmp.path().join("verification/diagnostics/fuzz");
            fs::create_dir_all(&lane_dir).unwrap();
            let ctx = Ctx::new(tmp.path().to_path_buf(), false);
            let extra = vec!["only_one".to_string()];
            let runner = Runner {
                repo: tmp.path(),
                ctx: &ctx,
                fast: false,
                explicit: true,
                multi_ws: false,
                multi_diag: false,
                elf_targets: None,
                elf_targets_from_cli: false,
                extra: &extra,
                single: true,
                cli_jobs: Some(1),
                nightly_vv: OnceLock::new(),
                miri_sysroot: OnceLock::new(),
            };
            let mut stage_out = StageOut::default();
            let _ = runner.run_diag("fuzz", &lane_dir, 1, &mut stage_out);
            let fmt_chk = stage_out
                .checks
                .iter()
                .find(|c| c.id == "diagnostics.fuzz.fmt")
                .unwrap();
            assert_eq!(fmt_chk.status, "SKIP");
            assert_eq!(fmt_chk.detail, "skipped with extra args");
            let clippy_chk = stage_out
                .checks
                .iter()
                .find(|c| c.id == "diagnostics.fuzz.clippy")
                .unwrap();
            assert_eq!(clippy_chk.status, "SKIP");
            assert_eq!(clippy_chk.detail, "skipped with extra args");

            assert_eq!(
                diag_fmt_fix_hint(tmp.path(), &lane_dir, "fuzz"),
                "cargo +1.100.1 fmt --manifest-path verification/diagnostics/fuzz/Cargo.toml --all"
            );
            assert_eq!(
                diag_fmt_fix_hint(Path::new("/other"), &lane_dir, "fuzz"),
                "cargo +1.100.1 fmt --manifest-path verification/diagnostics/fuzz/Cargo.toml --all"
            );

            let fmt_tmp = tempfile::tempdir().unwrap();
            let fmt_lane = fmt_tmp.path().join("verification/diagnostics/fuzz");
            wr(
                &fmt_lane,
                "Cargo.toml",
                "[workspace]\n[package]\nname = \"fuzz\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
            );
            wr(&fmt_lane, "src/lib.rs", "pub fn   bad_fmt(  ){}\n");
            let fmt_ctx = Ctx::new(fmt_tmp.path().to_path_buf(), false);
            let fmt_runner = Runner {
                repo: fmt_tmp.path(),
                ctx: &fmt_ctx,
                fast: false,
                explicit: true,
                multi_ws: false,
                multi_diag: false,
                elf_targets: None,
                elf_targets_from_cli: false,
                extra: &[],
                single: true,
                cli_jobs: Some(1),
                nightly_vv: OnceLock::new(),
                miri_sysroot: OnceLock::new(),
            };
            let mut fmt_out = StageOut::default();
            let _ = fmt_runner.run_diag("fuzz", &fmt_lane, 1, &mut fmt_out);
            let fmt_fail = fmt_out
                .failures
                .iter()
                .find(|f| f.code == "FMT_FAILED")
                .expect("expected diagnostics.fuzz.fmt to fail with FMT_FAILED");
            assert_eq!(
                fmt_fail.next_cmd.as_deref(),
                Some(
                    "cargo +1.100.1 fmt --manifest-path verification/diagnostics/fuzz/Cargo.toml --all"
                )
            );
        }
    }

    #[test]
    fn summarize_test_pass_formats_nextest_libtest_zero_and_fallback() {
        assert_eq!(
            summarize_test_pass(
                "",
                "     Summary [   0.012s] 1 test run: 1 passed, 0 skipped\n"
            ),
            "1 passed"
        );
        assert_eq!(
            summarize_test_pass(
                "",
                "     Summary [   1.234s] 223 tests run: 221 passed, 2 skipped\n"
            ),
            "221 passed, 2 skipped"
        );
        let multi = "test result: ok. 3 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out\n\
            test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n";
        assert_eq!(summarize_test_pass(multi, ""), "5 passed, 1 ignored");
        let zero = "test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 12 filtered out\n";
        assert_eq!(summarize_test_pass(zero, ""), "0 passed (12 filtered)");
        assert_eq!(summarize_test_pass("done\n", ""), "ok");
    }

    #[test]
    fn cargo_test_and_nextest_reject_zero_executed_tests() {
        let check_executed_tests = |id, stdout, stderr, allow| {
            check_executed_tests_counts(id, stdout, stderr, allow).map(|(s, _)| s)
        };
        let zero = "test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n";
        let one = "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n";
        let filtered =
            "test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 5 filtered out\n";
        let nextest_zero = "     Summary [   0.001s] 0 tests run: 0 passed, 0 skipped\n";
        let nextest_one = "     Summary [   0.012s] 1 test run: 1 passed, 0 skipped\n";

        for id in ["nextest.safety-core", "diagnostics.smoke.test"] {
            assert_eq!(
                check_executed_tests(id, zero, "", false).unwrap_err().code,
                "ZERO_TESTS_EXECUTED"
            );
            assert_eq!(
                check_executed_tests(id, "", nextest_zero, false)
                    .unwrap_err()
                    .code,
                "ZERO_TESTS_EXECUTED"
            );
            assert_eq!(
                check_executed_tests(id, "", "", false).unwrap_err().code,
                "ZERO_TESTS_EXECUTED"
            );
            assert_eq!(
                check_executed_tests(id, one, "", false).unwrap(),
                "1 passed"
            );
            assert_eq!(
                check_executed_tests(id, "", nextest_one, false).unwrap(),
                "1 passed"
            );
        }
        assert_eq!(
            check_executed_tests("nextest.qm", filtered, "", true).unwrap(),
            "0 passed (5 filtered)"
        );
        assert_eq!(
            check_executed_tests("nextest.qm", zero, "", true)
                .unwrap_err()
                .code,
            "ZERO_TESTS_EXECUTED"
        );
        assert_eq!(
            check_executed_tests(
                "nextest.safety-core",
                "",
                "     Summary [   0.012s] 2 tests run: 0 passed, 2 skipped\n",
                false
            )
            .unwrap_err()
            .code,
            "ZERO_TESTS_EXECUTED"
        );
    }

    #[test]
    fn miri_and_sanitizers_require_executed_tests_and_reject_ignored_tests() {
        let ok = "test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n\
            test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n";
        let ign = "test result: ok. 3 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out\n";
        let empty = "test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n";
        let filtered =
            "test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 12 filtered out\n";
        for (id, tool) in [
            ("miri-tb.qm", "Miri"),
            ("asan.qm", "asan"),
            ("tsan.qm", "tsan"),
        ] {
            let check = |output, allow| check_libtest_summary(id, tool, output, allow);
            assert_eq!(check(ok, false).unwrap(), "4 passed");
            let err = check(ign, true).unwrap_err();
            let prefix = tool.to_ascii_uppercase();
            assert_eq!(err.code, format!("{prefix}_TESTS_IGNORED"));
            assert!(err.message.contains("1 test(s) ignored"));
            for output in [empty, filtered, ""] {
                assert_eq!(
                    check(output, false).unwrap_err().code,
                    format!("{prefix}_NO_TESTS_EXECUTED")
                );
            }
            assert!(check(empty, true).is_err());
            if tool != "Miri" {
                assert_eq!(check(filtered, true).unwrap(), "0 passed (12 filtered)");
            }
        }
    }

    #[test]
    fn kani_requires_a_positive_complete_harness_summary() {
        let check =
            |out: &str, err: &str| check_kani_summary("kani-valid.safety-bindings", out, err);
        let one = "Complete - 1 successfully verified harnesses, 0 failures, 1 total.";
        assert_eq!(check("", one).unwrap(), "1 harness");
        assert_eq!(check(&format!("{one}\n{one}"), "").unwrap(), "2 harnesses");
        for output in [
            "No proof harnesses (functions with #[kani::proof]) were found to verify.",
            "Complete - 0 successfully verified harnesses, 0 failures, 0 total.",
            "",
        ] {
            assert_eq!(
                check(output, "").unwrap_err().code,
                "KANI_NO_HARNESSES_VERIFIED"
            );
        }
        let failed = "Complete - 2 successfully verified harnesses, 1 failures, 3 total.";
        assert_eq!(check(failed, "").unwrap_err().code, "KANI_FAILED");
    }

    #[test]
    #[cfg(unix)]
    fn kani_symlink_resolves_sibling_tools_and_toolchain() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let bin = root.join("kani-0.69.0/bin");
        fs::create_dir_all(&bin).unwrap();
        fs::create_dir_all(root.join("up/bin")).unwrap();
        use std::os::unix::fs::PermissionsExt;
        let driver = bin.join("kani-driver");
        fs::write(&driver, "").unwrap();
        fs::set_permissions(&driver, fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(bin.join("goto-cc"), "").unwrap();
        wr(root, "kani-0.69.0/rust-toolchain-version", "pinned");
        std::os::unix::fs::symlink(bin.join("kani-driver"), root.join("up/bin/kani-driver"))
            .unwrap();
        let driver =
            resolve_kani_driver_with(|key| (key == "XDG_DATA_HOME").then(|| root.into()), None)
                .unwrap();
        let tools = driver.parent().unwrap();
        assert!(tools.join("goto-cc").is_file());
        assert_eq!(
            fs::read_to_string(tools.parent().unwrap().join("rust-toolchain-version")).unwrap(),
            "pinned"
        );
    }

    #[test]
    fn kani_and_miri_include_non_default_members_unless_filtered() {
        assert_eq!(workspace_flag(&[]), Some("--workspace"));
        assert_eq!(
            workspace_flag(&["--".into(), "-p".into()]),
            Some("--workspace")
        );
        for arg in ["-p", "-pone", "--package", "--package=one", "--workspace"] {
            assert_eq!(workspace_flag(&[arg.into()]), None);
        }
    }

    #[test]
    #[cfg(unix)]
    fn resolve_lean_stage_tools_and_kani_pinning() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();
        let xdg = tmp.path().join("xdg");
        let elan = tmp.path().join("elan");
        let kani_home = tmp.path().join("kani");
        let stale_path = tmp.path().join("stale-path");
        let up_bin = xdg.join("up/bin");
        let nanoda_tc = xdg.join("up/toolchains/nanoda/bin");
        let v4360 = elan.join("toolchains/leanprover--lean4---v4.36.0/bin");
        let elan_shim = elan.join("bin");
        let kani_tc = kani_home.join("kani-0.69.0/bin");
        let mk_exec = |p: &Path| {
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, "#!/bin/sh\n").unwrap();
            fs::set_permissions(p, fs::Permissions::from_mode(0o755)).unwrap();
        };

        let ulc_pinned = up_bin.join("up-lean-check");
        let exp_pinned = v4360.join("leanexport");
        let nan_old = v4360.join("nanoda_bin");
        let nan_0431 = nanoda_tc.join("nanoda_bin");
        let shim_exp = elan_shim.join("leanexport");
        let kani_path_bin = stale_path.join("kani-driver");
        let kani_home_bin = kani_tc.join("kani-driver");
        let kani_up_bin = up_bin.join("kani-driver");
        for p in [
            &ulc_pinned,
            &exp_pinned,
            &nan_old,
            &nan_0431,
            &shim_exp,
            &kani_path_bin,
        ] {
            mk_exec(p);
        }

        let joined_path = env::join_paths([&elan_shim, &stale_path]).unwrap();
        let lk = |k: &str| match k {
            "XDG_DATA_HOME" => Some(xdg.as_os_str().to_os_string()),
            "ELAN_HOME" => Some(elan.as_os_str().to_os_string()),
            "KANI_HOME" => Some(kani_home.as_os_str().to_os_string()),
            "PATH" => Some(joined_path.clone()),
            _ => None,
        };
        let (ulc, eb, nb) = resolve_lean_stage_tools_with(&lk, None).unwrap();
        assert_eq!(ulc, ulc_pinned);
        assert_eq!(eb, exp_pinned);
        assert_eq!(nb, nan_0431);

        assert_eq!(resolve_kani_driver_with(lk, None), Some(kani_path_bin));
        mk_exec(&kani_home_bin);
        assert_eq!(resolve_kani_driver_with(lk, None), Some(kani_home_bin));
        mk_exec(&kani_up_bin);
        assert_eq!(resolve_kani_driver_with(lk, None), Some(kani_up_bin));
    }

    #[test]
    fn workspace_forbids_unsafe_walks_all_rs_and_fails_closed_on_custom_targets() {
        let missing_test_forbid = tempfile::tempdir().unwrap();
        wr(
            missing_test_forbid.path(),
            "Cargo.toml",
            "[package]\nname = \"a\"\n",
        );
        wr(
            missing_test_forbid.path(),
            "src/lib.rs",
            "#![forbid(unsafe_code)]\npub fn ok() {}\n",
        );
        wr(
            missing_test_forbid.path(),
            "tests/t.rs",
            "#[test]\nfn t() {}\n",
        );
        assert!(!workspace_forbids_unsafe(missing_test_forbid.path()));

        let custom_test_table = tempfile::tempdir().unwrap();
        wr(
            custom_test_table.path(),
            "Cargo.toml",
            "[package]\nname = \"a\"\n[[test]]\nname = \"ext\"\npath = \"custom/t.rs\"\n",
        );
        wr(
            custom_test_table.path(),
            "src/lib.rs",
            "#![forbid(unsafe_code)]\npub fn ok() {}\n",
        );
        assert!(!workspace_forbids_unsafe(custom_test_table.path()));

        let custom_build = tempfile::tempdir().unwrap();
        wr(
            custom_build.path(),
            "Cargo.toml",
            "[package]\nname = \"a\"\nbuild = \"build.rs\"\n",
        );
        wr(
            custom_build.path(),
            "src/lib.rs",
            "#![forbid(unsafe_code)]\npub fn ok() {}\n",
        );
        assert!(!workspace_forbids_unsafe(custom_build.path()));

        let manifest_forbid = tempfile::tempdir().unwrap();
        wr(
            manifest_forbid.path(),
            "Cargo.toml",
            "[package]\nname = \"a\"\n[lints.rust]\nunsafe_code = \"forbid\"\n",
        );
        wr(manifest_forbid.path(), "src/lib.rs", "pub fn ok() {}\n");
        wr(manifest_forbid.path(), "tests/t.rs", "#[test]\nfn t() {}\n");
        assert!(workspace_forbids_unsafe(manifest_forbid.path()));

        let kani_dir = tempfile::tempdir().unwrap();
        wr(
            kani_dir.path(),
            "src/lib.rs",
            "//! let _ = \"#[kani::proof]\";\nconst S: &str = \"#[kani::proof]\";\npub fn ok() {}\n",
        );
        assert!(!workspace_has_kani(&ws(
            "safety-core",
            kani_dir.path().into()
        )));
        assert!(workspace_has_kani(&ws(
            "safety-bindings",
            kani_dir.path().into()
        )));
        wr(
            kani_dir.path(),
            "src/proofs.rs",
            "#[cfg(kani)]\n#[kani::proof]\nfn real_harness() {}\n",
        );
        assert!(workspace_has_kani(&ws(
            "safety-core",
            kani_dir.path().into()
        )));
    }

    #[test]
    fn integration_proofs_are_scheduled() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("up-tck");
        wr(
            &repo,
            "proofs/integration/lakefile.toml",
            "name = \"integration\"",
        );
        assert!(
            plan_stages(&empty_args(), &repo, &[])
                .unwrap()
                .contains(&"proofs")
        );
    }

    #[test]
    fn explicit_stage_proofs_fails_closed_without_lakefile_while_implicit_skips() {
        let no_proofs = tempfile::tempdir().unwrap();
        let mut explicit_args = empty_args();
        explicit_args.stage = vec!["proofs".into()];
        let out = run(
            &explicit_args,
            &Ctx::new(no_proofs.path().to_path_buf(), false),
        )
        .unwrap();
        assert!(!out.ok);
        assert_ne!(out.exit_code, 0);
        assert_eq!(out.checks.len(), 1);
        assert_eq!(out.checks[0].id, "proofs");
        assert_eq!(out.checks[0].status, "FAIL");
        assert_eq!(out.errors.len(), 1);
        assert_eq!(out.errors[0].code, "PROOFS_MISSING_LAKEFILE");

        let empty_proofs_dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(empty_proofs_dir.path().join("proofs")).unwrap();
        let out_empty = run(
            &explicit_args,
            &Ctx::new(empty_proofs_dir.path().to_path_buf(), false),
        )
        .unwrap();
        assert!(!out_empty.ok);
        assert_eq!(out_empty.errors[0].code, "PROOFS_MISSING_LAKEFILE");

        let planned = plan_stages(&empty_args(), no_proofs.path(), &[]).unwrap();
        assert!(!planned.contains(&"proofs"));

        let ctx = Ctx::new(no_proofs.path().to_path_buf(), false);
        let implicit_runner = Runner {
            repo: no_proofs.path(),
            ctx: &ctx,
            fast: false,
            explicit: false,
            multi_ws: false,
            multi_diag: false,
            elf_targets: None,
            elf_targets_from_cli: false,
            extra: &[],
            single: false,
            cli_jobs: Some(1),
            nightly_vv: OnceLock::new(),
            miri_sysroot: OnceLock::new(),
        };
        let mut implicit_out = StageOut::default();
        let implicit_jobs = implicit_runner
            .expand_jobs(&[], &[], &["proofs"], 1, &mut implicit_out)
            .unwrap();
        assert!(implicit_jobs.is_empty());
        assert!(implicit_out.failures.is_empty());
        assert_eq!(implicit_out.checks.len(), 1);
        assert_eq!(implicit_out.checks[0].id, "proofs");
        assert_eq!(implicit_out.checks[0].status, "SKIP");

        for lakefile in ["proofs/lakefile.toml", "proofs/lakefile.lean"] {
            let with_lake = tempfile::tempdir().unwrap();
            wr(with_lake.path(), lakefile, "name = \"demo\"\n");
            let lctx = Ctx::new(with_lake.path().to_path_buf(), false);
            let runner = Runner {
                repo: with_lake.path(),
                ctx: &lctx,
                fast: false,
                explicit: true,
                multi_ws: false,
                multi_diag: false,
                elf_targets: None,
                elf_targets_from_cli: false,
                extra: &[],
                single: true,
                cli_jobs: Some(1),
                nightly_vv: OnceLock::new(),
                miri_sysroot: OnceLock::new(),
            };
            let mut stage_out = StageOut::default();
            let jobs = runner
                .expand_jobs(&[], &[], &["proofs"], 1, &mut stage_out)
                .unwrap();
            assert_eq!(jobs.len(), 1);
            assert!(stage_out.failures.is_empty());
        }
    }

    #[test]
    fn explicit_stage_lean_and_elf_fail_closed_when_missing_while_implicit_skip() {
        let empty = tempfile::tempdir().unwrap();
        wr(empty.path(), "lean-toolchain", "leanprover/lean4:v4.36.0\n");

        // Explicit --stage lean without root lakefile fails closed.
        let mut lean_args = empty_args();
        lean_args.stage = vec!["lean".into()];
        let lean_out = run(&lean_args, &Ctx::new(empty.path().to_path_buf(), false)).unwrap();
        assert!(!lean_out.ok);
        assert_ne!(lean_out.exit_code, 0);
        assert_eq!(lean_out.checks.len(), 1);
        assert_eq!(lean_out.checks[0].id, "lean");
        assert_eq!(lean_out.checks[0].status, "FAIL");
        assert_eq!(lean_out.errors.len(), 1);
        assert_eq!(lean_out.errors[0].code, "LEAN_MISSING_LAKEFILE");

        // Explicit --stage elf without safety manifest or --crate-dir fails closed.
        let empty_safety = tempfile::tempdir().unwrap();
        fs::create_dir_all(empty_safety.path().join("safety-core")).unwrap();
        let mut elf_args = empty_args();
        elf_args.stage = vec!["elf".into()];
        let elf_out = run(
            &elf_args,
            &Ctx::new(empty_safety.path().to_path_buf(), false),
        )
        .unwrap();
        assert!(!elf_out.ok);
        assert_ne!(elf_out.exit_code, 0);
        assert_eq!(elf_out.checks.len(), 1);
        assert_eq!(elf_out.checks[0].id, "elf");
        assert_eq!(elf_out.checks[0].status, "FAIL");
        assert_eq!(elf_out.errors.len(), 1);
        assert_eq!(elf_out.errors[0].code, "ELF_TARGET_MISSING");

        // Implicit expand_jobs preserves SKIP for both lean and elf.
        let ctx = Ctx::new(empty.path().to_path_buf(), false);
        let implicit_runner = Runner {
            repo: empty.path(),
            ctx: &ctx,
            fast: false,
            explicit: false,
            multi_ws: false,
            multi_diag: false,
            elf_targets: None,
            elf_targets_from_cli: false,
            extra: &[],
            single: false,
            cli_jobs: Some(1),
            nightly_vv: OnceLock::new(),
            miri_sysroot: OnceLock::new(),
        };
        let mut implicit_out = StageOut::default();
        let implicit_jobs = implicit_runner
            .expand_jobs(&[], &[], &["lean", "elf"], 1, &mut implicit_out)
            .unwrap();
        assert!(implicit_jobs.is_empty());
        assert!(implicit_out.failures.is_empty());
        assert_eq!(implicit_out.checks.len(), 2);
        assert_eq!(implicit_out.checks[0].id, "lean");
        assert_eq!(implicit_out.checks[0].status, "SKIP");
        assert_eq!(implicit_out.checks[1].id, "elf");
        assert_eq!(implicit_out.checks[1].status, "SKIP");

        // Passing controls: explicit --stage lean with lakefile schedules Job::InProc("lean").
        for lakefile in ["lakefile.toml", "lakefile.lean"] {
            let with_lake = tempfile::tempdir().unwrap();
            wr(with_lake.path(), lakefile, "name = \"demo\"\n");
            let lctx = Ctx::new(with_lake.path().to_path_buf(), false);
            let runner = Runner {
                repo: with_lake.path(),
                ctx: &lctx,
                fast: false,
                explicit: true,
                multi_ws: false,
                multi_diag: false,
                elf_targets: None,
                elf_targets_from_cli: false,
                extra: &[],
                single: true,
                cli_jobs: Some(1),
                nightly_vv: OnceLock::new(),
                miri_sysroot: OnceLock::new(),
            };
            let mut stage_out = StageOut::default();
            let jobs = runner
                .expand_jobs(&[], &[], &["lean"], 1, &mut stage_out)
                .unwrap();
            assert_eq!(jobs.len(), 1);
            assert!(stage_out.failures.is_empty());
        }

        // Passing controls: explicit --stage elf with safety-core/Cargo.toml or --crate-dir schedules Job::InProc("elf").
        let with_safety = tempfile::tempdir().unwrap();
        wr(
            with_safety.path(),
            "safety-core/Cargo.toml",
            "[workspace]\n",
        );
        let wss = discover_workspaces(with_safety.path());
        let sctx = Ctx::new(with_safety.path().to_path_buf(), false);
        let safety_runner = Runner {
            repo: with_safety.path(),
            ctx: &sctx,
            fast: false,
            explicit: true,
            multi_ws: false,
            multi_diag: false,
            elf_targets: None,
            elf_targets_from_cli: false,
            extra: &[],
            single: true,
            cli_jobs: Some(1),
            nightly_vv: OnceLock::new(),
            miri_sysroot: OnceLock::new(),
        };
        let mut safety_out = StageOut::default();
        let safety_jobs = safety_runner
            .expand_jobs(&wss, &[], &["elf"], 1, &mut safety_out)
            .unwrap();
        assert_eq!(safety_jobs.len(), 1);
        assert!(safety_out.failures.is_empty());

        let crate_extra = vec!["--crate-dir".into(), "custom".into()];
        let crate_runner = Runner {
            repo: empty.path(),
            ctx: &ctx,
            fast: false,
            explicit: true,
            multi_ws: false,
            multi_diag: false,
            elf_targets: None,
            elf_targets_from_cli: false,
            extra: &crate_extra,
            single: true,
            cli_jobs: Some(1),
            nightly_vv: OnceLock::new(),
            miri_sysroot: OnceLock::new(),
        };
        let mut crate_out = StageOut::default();
        let crate_jobs = crate_runner
            .expand_jobs(&[], &[], &["elf"], 1, &mut crate_out)
            .unwrap();
        assert_eq!(crate_jobs.len(), 1);
        assert!(crate_out.failures.is_empty());
    }

    #[test]
    fn spec_audit_output_fails_closed_on_missing_or_malformed_json() {
        let valid = "ROOTS_READY UPProtocol.Spec.ok\n\
            {\"ok\":true,\"roots\":[\"UPProtocol\"],\"checked_modules\":[\"UPProtocol\"],\"errors\":[]}\n";
        let ok_val = eval_spec_audit_output(true, valid, "").unwrap();
        assert_eq!(ok_val["ok"], json!(true));

        let (_, detail_outdated, fail_outdated) = eval_spec_audit_output(
            true,
            "ROOTS_READY UPProtocol.Spec.ok\n{\"ok\":true,\"version\":\"0.1.0-thin\",\"roots\":[\"UPProtocol\"],\"errors\":[]}\n",
            "",
        )
        .unwrap_err();
        assert!(!detail_outdated.contains('\n'));
        assert_eq!(fail_outdated.len(), 1);
        assert_eq!(fail_outdated[0].code, "UP_LEAN_CHECK_OUTDATED");
        assert!(fail_outdated[0].message.contains("checked_modules"));

        for raw in [
            "",
            "ROOTS_READY UPProtocol.Spec.ok\n",
            "not json\n",
            "{\"ok\":true,\"errors\":[]\n",
            "{\"ok\":true,\"checked_modules\":[],\"errors\":[]}\ntrailing\n",
            "{}\n",
            "{\"ok\":true}\n",
            "{\"ok\":\"true\",\"errors\":[]}\n",
            "{\"ok\":true,\"errors\":\"none\"}\n",
            "{\"ok\":true,\"checked_modules\":\"UPProtocol\",\"errors\":[]}\n",
            "{\"ok\":true,\"checked_modules\":[42],\"errors\":[]}\n",
        ] {
            let (_, detail, failures) = eval_spec_audit_output(true, raw, "").unwrap_err();
            assert!(!detail.contains('\n'));
            assert_eq!(failures.len(), 1);
            assert_eq!(failures[0].code, "LEAN_CHECK_INVALID_JSON");
        }

        let (parsed_false, detail_false, fail_false) = eval_spec_audit_output(
            true,
            "{\"ok\":false,\"roots\":[\"UPProtocol\"],\"errors\":[\"SORRY_FORBIDDEN(UPProtocol.A)\"]}\n",
            "",
        )
        .unwrap_err();
        assert!(parsed_false.is_some());
        assert!(!detail_false.contains('\n'));
        assert_eq!(fail_false.len(), 1);
        assert_eq!(fail_false[0].code, "LEAN_CHECK_INVALID_JSON");
        assert!(
            fail_false[0]
                .message
                .contains("SORRY_FORBIDDEN(UPProtocol.A)")
        );

        let (_, _, fail_contradict) = eval_spec_audit_output(
            true,
            "{\"ok\":true,\"errors\":[\"AXIOM_FORBIDDEN(UPProtocol.B)\"]}\n",
            "",
        )
        .unwrap_err();
        assert_eq!(fail_contradict.len(), 1);
        assert_eq!(fail_contradict[0].code, "LEAN_CHECK_INVALID_JSON");
        assert!(
            fail_contradict[0]
                .message
                .contains("AXIOM_FORBIDDEN(UPProtocol.B)")
        );

        let (_, _, fail_nonzero) = eval_spec_audit_output(
            false,
            "{\"ok\":false,\"errors\":[\"SORRY_FORBIDDEN(UPProtocol.C)\"]}\n",
            "",
        )
        .unwrap_err();
        assert_eq!(fail_nonzero.len(), 1);
        assert_eq!(fail_nonzero[0].code, "SPEC_AUDIT_FAILED");
        assert_eq!(fail_nonzero[0].message, "SORRY_FORBIDDEN(UPProtocol.C)");
    }

    #[test]
    fn lake_only_flag_detection_and_ci_guard_in_verify() {
        assert!(has_lake_only_flag(&["--lake-only".into()]));
        assert!(has_lake_only_flag(&["--lake-only=true".into()]));
        assert!(!has_lake_only_flag(&["--root".into(), "Foo".into()]));

        let flag = has_lake_only_flag(&["--lake-only".into()]);
        for (k, v) in [("CI", "true"), ("CI", "1"), ("GITHUB_ACTIONS", "true")] {
            let lk = |key: &str| (key == k).then(|| OsString::from(v));
            let err =
                reject_lake_only_in_ci_with(flag, &lk, "up verify --stage proofs").unwrap_err();
            assert_eq!(err.exit_code, 2);
            assert_eq!(err.failure.code, "LAKE_ONLY_FORBIDDEN_IN_CI");
        }
        assert!(
            reject_lake_only_in_ci_with(flag, &|_: &str| None, "up verify --stage proofs").is_ok()
        );
        assert!(
            reject_lake_only_in_ci_with(
                false,
                &|k: &str| (k == "CI").then(|| OsString::from("true")),
                "up verify --stage proofs"
            )
            .is_ok()
        );
    }

    #[test]
    fn kani_discovery_triggers_on_safety_bindings_cfg_kani_and_explicit_harness() {
        let bindings = tempfile::tempdir().unwrap();
        wr(
            bindings.path(),
            "safety-bindings/Cargo.toml",
            "[workspace]\n",
        );
        wr(
            bindings.path(),
            "safety-bindings/src/lib.rs",
            "pub fn no_inline_kani() {}\n",
        );
        let bwss = discover_workspaces(bindings.path());
        assert!(workspace_has_kani(&bwss[0]));

        let grouped = tempfile::tempdir().unwrap();
        wr(
            grouped.path(),
            "src/lib.rs",
            "#[cfg(kani)]\nmod harnesses {\n    use kani::{any, proof};\n    #[proof]\n    fn inc() { let _: u8 = any(); }\n}\n",
        );
        assert!(workspace_has_kani(&ws(
            "safety-core",
            grouped.path().into()
        )));

        let cfg_attr = tempfile::tempdir().unwrap();
        wr(
            cfg_attr.path(),
            "src/lib.rs",
            "#[cfg_attr(kani, proof)]\nfn inc() {}\n",
        );
        assert!(workspace_has_kani(&ws(
            "safety-core",
            cfg_attr.path().into()
        )));

        let clean = tempfile::tempdir().unwrap();
        wr(clean.path(), "safety-core/Cargo.toml", "[workspace]\n");
        wr(clean.path(), "safety-core/src/lib.rs", "pub fn ok() {}\n");
        let wss = discover_workspaces(clean.path());
        assert!(!workspace_has_kani(&wss[0]));

        let ctx = Ctx::new(clean.path().to_path_buf(), false);
        let no_extra: Vec<String> = vec![];
        let skip_runner = Runner {
            repo: clean.path(),
            ctx: &ctx,
            fast: false,
            explicit: true,
            multi_ws: false,
            multi_diag: false,
            elf_targets: None,
            elf_targets_from_cli: false,
            extra: &no_extra,
            single: true,
            cli_jobs: Some(1),
            nightly_vv: OnceLock::new(),
            miri_sysroot: OnceLock::new(),
        };
        let mut skip_out = StageOut::default();
        let skip_jobs = skip_runner
            .expand_jobs(&wss, &[], &["kani"], 1, &mut skip_out)
            .unwrap();
        assert!(skip_jobs.is_empty());
        assert_eq!(skip_out.checks[0].status, "SKIP");

        for extra in [
            vec!["--harness".into(), "harnesses::inc".into()],
            vec!["--harness=harnesses::inc".into()],
        ] {
            let runner = Runner {
                repo: clean.path(),
                ctx: &ctx,
                fast: false,
                explicit: true,
                multi_ws: false,
                multi_diag: false,
                elf_targets: None,
                elf_targets_from_cli: false,
                extra: &extra,
                single: true,
                cli_jobs: Some(1),
                nightly_vv: OnceLock::new(),
                miri_sysroot: OnceLock::new(),
            };
            let mut out = StageOut::default();
            let jobs = runner
                .expand_jobs(&wss, &[], &["kani"], 1, &mut out)
                .unwrap();
            assert_eq!(jobs.len(), 2);
            assert!(out.checks.is_empty());
        }
    }

    #[test]
    fn multi_workspace_sanitizer_aggregate_requires_positive_executions() {
        let one_pass =
            "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n";
        let one_filtered =
            "test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 1 filtered out\n";
        let one_ignored =
            "test result: ok. 1 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out\n";

        let run_pair = |kind: SanitizerKind, ws1_out: &str, ws2_out: &str| {
            let mut acc = StageOut::default();
            for (label, stdout) in [("safety-core", ws1_out), ("qm", ws2_out)] {
                let mut part = StageOut::default();
                let name = kind.name();
                let id = format!("{name}.{label}");
                let entry = part.san_stats.entry(kind).or_default();
                entry.runs += 1;
                match check_libtest_summary_counts(&id, name, stdout, true) {
                    Ok((detail, passed)) => {
                        entry.passed += passed;
                        part.checks.push(CheckResult::pass(id, 1, detail));
                    }
                    Err(failure) => {
                        entry.failed = true;
                        part.checks.push(CheckResult::fail(id, 1, &failure.message));
                        part.failures.push(failure);
                    }
                }
                merge_stage_out(&mut acc, part);
            }
            finalize_sanitizer_totals(&mut acc);
            acc
        };

        for kind in [SanitizerKind::Asan, SanitizerKind::Tsan] {
            let prefix = kind.name().to_ascii_uppercase();

            // (a) 2-workspace single match: 1 passed + 0 passed (1 filtered) -> PASS.
            let matched = run_pair(kind, one_pass, one_filtered);
            assert!(matched.failures.is_empty());
            assert_eq!(matched.checks.len(), 2);
            assert!(matched.checks.iter().all(|c| c.status == "PASS"));

            // (b) 2-workspace all-miss: 0 passed (1 filtered) in both -> FAIL (<SAN>_NO_TESTS_EXECUTED).
            let missed = run_pair(kind, one_filtered, one_filtered);
            assert_eq!(missed.failures.len(), 1);
            assert_eq!(
                missed.failures[0].code,
                format!("{prefix}_NO_TESTS_EXECUTED")
            );
            let agg_chk = missed
                .checks
                .iter()
                .find(|c| c.id == kind.name())
                .expect("expected aggregate sanitizer failure check");
            assert_eq!(agg_chk.status, "FAIL");

            // (c) ignored > 0 -> FAIL (<SAN>_TESTS_IGNORED) without duplicate NO_TESTS_EXECUTED.
            let ignored = run_pair(kind, one_ignored, one_filtered);
            assert_eq!(ignored.failures.len(), 1);
            assert_eq!(ignored.failures[0].code, format!("{prefix}_TESTS_IGNORED"));
        }
    }

    #[test]
    fn parse_lean_extra_rejects_duplicate_root_flags() {
        for args in [
            vec!["--root".into(), "A".into(), "--root".into(), "B".into()],
            vec!["--root=A".into(), "--root".into(), "B".into()],
            vec!["--root".into(), "A".into(), "--root=B".into()],
            vec!["--root=A".into(), "--root=B".into()],
        ] {
            let err = parse_lean_extra(&args).unwrap_err();
            assert_eq!(err.exit_code, 2, "{args:?}");
            assert_eq!(err.failure.code, "INVALID_STAGE_ARG", "{args:?}");
        }
        let ok = parse_lean_extra(&["--root=A".into(), "--fail-fast".into()]).unwrap();
        assert_eq!(ok.0.as_deref(), Some("A"));
        assert_eq!(ok.1, vec!["--fail-fast"]);
    }

    #[test]
    #[cfg(unix)]
    fn stage_wide_test_totals_gate_nextest_and_diagnostics() {
        let tmp = tempfile::tempdir().unwrap();
        let ctx = Ctx::new(tmp.path().to_path_buf(), false);
        let filter = vec!["only_one".to_string()];
        let mk_runner = |multi_ws, multi_diag| Runner {
            repo: tmp.path(),
            ctx: &ctx,
            fast: false,
            explicit: true,
            multi_ws,
            multi_diag,
            elf_targets: None,
            elf_targets_from_cli: false,
            extra: &filter,
            single: true,
            cli_jobs: Some(1),
            nightly_vv: OnceLock::new(),
            miri_sysroot: OnceLock::new(),
        };
        let run_checks = |runner: &Runner<'_>, runs: &[(&str, &str, &str, &str)]| {
            let mut acc = StageOut::default();
            for &(id, code, out_s, err_s) in runs {
                let mut part = StageOut::default();
                let mut cmd = Command::new("/bin/sh");
                cmd.args(["-c", "printf '%s' \"$1\"; printf '%s' \"$2\" >&2", "--"])
                    .args([out_s, err_s]);
                runner.exec(&mut part, id, code, &mut cmd);
                merge_stage_out(&mut acc, part);
            }
            finalize_test_totals(&mut acc);
            acc
        };

        let nxt_one = "     Summary [   0.012s] 1 test run: 1 passed, 0 skipped\n";
        let nxt_zero = "     Summary [   0.001s] 0 tests run: 0 passed, 5 skipped\n";
        let nxt_empty = "     Summary [   0.001s] 0 tests run: 0 passed, 0 skipped\n";
        let lib_one =
            "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n";
        let lib_filt =
            "test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 5 filtered out\n";

        // (a) Dual-workspace filter matching 1 workspace (nextest + cargo test fallback) -> PASS.
        let dual_ws = mk_runner(true, false);
        for (a_out, a_err, b_out, b_err) in
            [("", nxt_one, "", nxt_zero), (lib_one, "", lib_filt, "")]
        {
            let res = run_checks(
                &dual_ws,
                &[
                    ("nextest.safety-core", "NEXTEST_FAILED", a_out, a_err),
                    ("nextest.qm", "NEXTEST_FAILED", b_out, b_err),
                ],
            );
            assert!(res.failures.is_empty(), "{:?}", res.failures);
            assert_eq!(res.checks.len(), 2);
            assert!(res.checks.iter().all(|c| c.status == "PASS"));
        }

        // (b) Dual-workspace filter matching 0 workspaces (nextest + cargo test) -> FAIL.
        for (a_out, a_err, b_out, b_err) in [
            ("", nxt_zero, "", nxt_zero),
            ("", nxt_empty, "", nxt_empty),
            (lib_filt, "", lib_filt, ""),
        ] {
            let res = run_checks(
                &dual_ws,
                &[
                    ("nextest.safety-core", "NEXTEST_FAILED", a_out, a_err),
                    ("nextest.qm", "NEXTEST_FAILED", b_out, b_err),
                ],
            );
            assert_eq!(res.failures.len(), 1);
            assert_eq!(res.failures[0].code, "ZERO_TESTS_EXECUTED");
            assert!(
                res.checks
                    .iter()
                    .any(|c| c.id == "nextest" && c.status == "FAIL")
            );
        }

        // Real failure in one workspace suppresses duplicate aggregate ZERO_TESTS_EXECUTED.
        let mut fail_acc = StageOut::default();
        let mut bad_cmd = Command::new("/bin/sh");
        bad_cmd.args(["-c", "echo 'test boom FAILED' >&2; exit 1"]);
        dual_ws.exec(
            &mut fail_acc,
            "nextest.safety-core",
            "NEXTEST_FAILED",
            &mut bad_cmd,
        );
        let mut filt_part = StageOut::default();
        let mut filt_cmd = Command::new("/bin/sh");
        filt_cmd.args(["-c", "printf '%s' \"$1\" >&2", "--", nxt_zero]);
        dual_ws.exec(
            &mut filt_part,
            "nextest.qm",
            "NEXTEST_FAILED",
            &mut filt_cmd,
        );
        merge_stage_out(&mut fail_acc, filt_part);
        finalize_test_totals(&mut fail_acc);
        assert_eq!(fail_acc.failures.len(), 1);
        assert_eq!(fail_acc.failures[0].code, "NEXTEST_FAILED");

        // (c) 1-lane dual-workspace diagnostics filter miss -> FAIL immediately (not allowed).
        let diag_one_lane = run_checks(
            &dual_ws,
            &[("diagnostics.smoke.test", "DIAGNOSTICS_FAILED", lib_filt, "")],
        );
        assert_eq!(diag_one_lane.failures.len(), 1);
        assert_eq!(diag_one_lane.failures[0].code, "ZERO_TESTS_EXECUTED");
        assert_eq!(diag_one_lane.checks.len(), 1);
        assert_eq!(diag_one_lane.checks[0].id, "diagnostics.smoke.test");
        assert_eq!(diag_one_lane.checks[0].status, "FAIL");

        // (d) 2-lane qm-only diagnostics filter matching 1 lane -> PASS; matching 0 -> FAIL.
        let qm_two_lanes = mk_runner(false, true);
        let diag_hit = run_checks(
            &qm_two_lanes,
            &[
                ("diagnostics.lane_a.test", "DIAGNOSTICS_FAILED", lib_one, ""),
                (
                    "diagnostics.lane_b.test",
                    "DIAGNOSTICS_FAILED",
                    lib_filt,
                    "",
                ),
            ],
        );
        assert!(diag_hit.failures.is_empty(), "{:?}", diag_hit.failures);
        assert!(diag_hit.checks.iter().all(|c| c.status == "PASS"));

        let diag_miss = run_checks(
            &qm_two_lanes,
            &[
                (
                    "diagnostics.lane_a.test",
                    "DIAGNOSTICS_FAILED",
                    lib_filt,
                    "",
                ),
                (
                    "diagnostics.lane_b.test",
                    "DIAGNOSTICS_FAILED",
                    lib_filt,
                    "",
                ),
            ],
        );
        assert_eq!(diag_miss.failures.len(), 1);
        assert_eq!(diag_miss.failures[0].code, "ZERO_TESTS_EXECUTED");
        assert!(
            diag_miss
                .checks
                .iter()
                .any(|c| c.id == "diagnostics" && c.status == "FAIL")
        );
    }

    #[test]
    fn captured_test_runners_force_no_color_over_parent_env() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let cc = cargo_cmd(dir, TC_HOST, None, 1, false, &["test"]);
        let ce: BTreeMap<_, _> = cc.get_envs().collect();
        assert_eq!(env_str(&ce, "CARGO_TERM_COLOR"), Some("never"));
        assert_eq!(env_str(&ce, "NO_COLOR"), Some("1"));

        let san = build_sanitizer_command(
            &ws("qm", dir.to_path_buf()),
            SanitizerKind::Asan,
            "x86_64-unknown-linux-gnu",
            dir,
            dir,
            1,
            &[],
        );
        let se: BTreeMap<_, _> = san.get_envs().collect();
        assert_eq!(env_str(&se, "CARGO_TERM_COLOR"), Some("never"));
        assert_eq!(env_str(&se, "NO_COLOR"), Some("1"));

        #[cfg(unix)]
        {
            wr(
                dir,
                "Cargo.toml",
                "[package]\nname = \"color_probe\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            );
            wr(
                dir,
                "Cargo.lock",
                "version = 4\n\n[[package]]\nname = \"color_probe\"\nversion = \"0.1.0\"\n",
            );
            wr(dir, "src/lib.rs", "#[test]\nfn color_safe() {}\n");
            let td = dir.join("target");
            let ctx = Ctx::new(dir.to_path_buf(), false);
            let runner = Runner {
                repo: dir,
                ctx: &ctx,
                fast: false,
                explicit: true,
                multi_ws: false,
                multi_diag: false,
                elf_targets: None,
                elf_targets_from_cli: false,
                extra: &[],
                single: true,
                cli_jobs: Some(1),
                nightly_vv: OnceLock::new(),
                miri_sysroot: OnceLock::new(),
            };
            let mut cargo_test = cargo_cmd(dir, TC_HOST, Some(&td), 1, false, &["test"]);
            cargo_test.args(CARGO_BASE);
            let mut out = StageOut::default();
            assert!(runner.exec(&mut out, "nextest.root", "NEXTEST_FAILED", &mut cargo_test));
            assert_eq!(out.checks[0].detail, "1 passed");

            if let Some(bin) = find_tool("cargo-nextest") {
                let mut nxt = cargo_cmd(dir, TC_HOST, Some(&td), 1, false, &["nextest", "run"]);
                nxt.args(CARGO_BASE);
                prepend_path(&mut nxt, bin.parent());
                let mut nxt_out = StageOut::default();
                assert!(runner.exec(&mut nxt_out, "nextest.root", "NEXTEST_FAILED", &mut nxt));
                assert_eq!(nxt_out.checks[0].detail, "1 passed");
            }
        }
    }

    #[test]
    fn miri_sysroot_target_precedence_runner_scrub_and_sanitizer_proc_macro() {
        let tmp = tempfile::tempdir().unwrap();
        let miri_sr = tmp.path().join("explicit-miri");
        let up_tgt = tmp.path().join("up-target");
        let cargo_tgt = tmp.path().join("cargo-target");
        let xdg = tmp.path().join("xdg");
        assert_eq!(
            resolve_miri_sysroot_dir_with("key1", |k| match k {
                "MIRI_SYSROOT" => Some(miri_sr.as_os_str().to_os_string()),
                "UP_TARGET_DIR" => Some(up_tgt.as_os_str().to_os_string()),
                "CARGO_TARGET_DIR" => Some(cargo_tgt.as_os_str().to_os_string()),
                "XDG_CACHE_HOME" => Some(xdg.as_os_str().to_os_string()),
                _ => None,
            }),
            miri_sr
        );
        assert_eq!(
            resolve_miri_sysroot_dir_with("key1", |k| match k {
                "UP_TARGET_DIR" => Some(up_tgt.as_os_str().to_os_string()),
                "CARGO_TARGET_DIR" => Some(cargo_tgt.as_os_str().to_os_string()),
                "XDG_CACHE_HOME" => Some(xdg.as_os_str().to_os_string()),
                _ => None,
            }),
            up_tgt.join("miri-sysroot/key1")
        );
        assert_eq!(
            resolve_miri_sysroot_dir_with("key1", |k| match k {
                "CARGO_TARGET_DIR" => Some(cargo_tgt.as_os_str().to_os_string()),
                "XDG_CACHE_HOME" => Some(xdg.as_os_str().to_os_string()),
                _ => None,
            }),
            cargo_tgt.join("miri-sysroot/key1")
        );
        assert_eq!(
            resolve_miri_sysroot_dir_with("key1", |k| {
                (k == "XDG_CACHE_HOME").then(|| xdg.as_os_str().to_os_string())
            }),
            xdg.join("up/miri-sysroot/key1")
        );
        let rel_miri = resolve_miri_sysroot_dir_with("key1", |k| {
            (k == "MIRI_SYSROOT").then(|| OsString::from("rel-miri-sysroot"))
        });
        assert!(rel_miri.is_absolute());
        assert_eq!(rel_miri, std::path::absolute("rel-miri-sysroot").unwrap());
        let rel_tgt_miri = resolve_miri_sysroot_dir_with("key1", |k| {
            (k == "CARGO_TARGET_DIR").then(|| OsString::from("rel-target"))
        });
        assert!(rel_tgt_miri.is_absolute());
        assert_eq!(
            rel_tgt_miri,
            std::path::absolute("rel-target/miri-sysroot/key1").unwrap()
        );
        let miri_dest = tmp.path().join("rel-miri-populated");
        let cwd = env::current_dir().unwrap();
        let mut rel_dest = PathBuf::new();
        for _ in cwd.components().skip(1) {
            rel_dest.push("..");
        }
        for comp in miri_dest.components().skip(1) {
            rel_dest.push(comp);
        }
        assert!(!rel_dest.is_absolute());
        let got_miri = ensure_miri_sysroot_at(rel_dest, |staging| {
            assert!(staging.is_absolute());
            fs::create_dir_all(staging.join("lib"))?;
            Ok(())
        })
        .unwrap();
        assert!(got_miri.is_absolute());
        assert!(miri_dest.join("lib").is_dir());

        let w = ws("safety-bindings", tmp.path().to_path_buf());
        let miri_cmd = build_miri_command(
            &w,
            &miri_sr,
            &cargo_tgt,
            MIRI_FLAGS,
            2,
            &[],
            [
                OsString::from("CARGO_TARGET_POWERPC_UNKNOWN_LINUX_GNU_RUNNER"),
                OsString::from("CARGO_TARGET_S390X_UNKNOWN_LINUX_GNU_RUNNER"),
                OsString::from("CARGO_TARGET_POWERPC_UNKNOWN_LINUX_GNU_LINKER"),
                OsString::from("PATH"),
            ],
        );
        let me: BTreeMap<_, _> = miri_cmd.get_envs().collect();
        assert_eq!(
            me.get(OsStr::new("CARGO_TARGET_POWERPC_UNKNOWN_LINUX_GNU_RUNNER")),
            Some(&None)
        );
        assert_eq!(
            me.get(OsStr::new("CARGO_TARGET_S390X_UNKNOWN_LINUX_GNU_RUNNER")),
            Some(&None)
        );
        assert!(!me.contains_key(OsStr::new("CARGO_TARGET_POWERPC_UNKNOWN_LINUX_GNU_LINKER")));

        let san = build_sanitizer_command(
            &w,
            SanitizerKind::Asan,
            "x86_64-unknown-linux-gnu",
            tmp.path(),
            &cargo_tgt,
            2,
            &[],
        );
        let args: Vec<_> = san.get_args().collect();
        assert!(args.contains(&OsStr::new("-Zbuild-std=std,proc_macro")));
    }

    #[test]
    fn zeroize_probe_discovery_and_command_contract() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        wr(
            root,
            "crates/a/Cargo.toml",
            "[package]\nname = \"crate-a\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        );
        wr(
            root,
            "crates/a/tests/zeroize_probe.rs",
            "#[test] fn t() {}\n",
        );
        wr(
            root,
            "crates/b/Cargo.toml",
            "[package]\nname = \"crate-b\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        );
        wr(
            root,
            "crates/b/tests/fixtures/zeroize_probe.rs",
            "#[test] fn ignored_nested() {}\n",
        );
        assert_eq!(zeroize_probe_packages(root), vec!["crate-a".to_string()]);

        let w = ws("qm", root.to_path_buf());
        let cmd = build_zeroize_probe_command(&w, TC_HOST, Some(root), "crate-a", 2);
        let args: Vec<_> = cmd.get_args().collect();
        for want in [
            "--offline",
            "--locked",
            "--release",
            "--package",
            "crate-a",
            "--test",
            "zeroize_probe",
            "--all-features",
        ] {
            assert!(args.contains(&OsStr::new(want)), "missing arg {want}");
        }
        let envs: BTreeMap<_, _> = cmd.get_envs().collect();
        assert_eq!(env_str(&envs, "RUST_TEST_THREADS"), Some("1"));
        assert_eq!(env_str(&envs, "CARGO_NET_OFFLINE"), Some("true"));
        assert_eq!(env_str(&envs, "CARGO_TERM_COLOR"), Some("never"));
        assert_eq!(env_str(&envs, "NO_COLOR"), Some("1"));
    }

    #[cfg(unix)]
    #[test]
    fn zeroize_probe_release_executes_and_fails_closed_on_vacuous_probe() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        wr(
            dir,
            "Cargo.toml",
            "[package]\nname = \"zp_probe\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        );
        wr(
            dir,
            "Cargo.lock",
            "version = 4\n\n[[package]]\nname = \"zp_probe\"\nversion = \"0.1.0\"\n",
        );
        wr(dir, "src/lib.rs", "");
        let td = dir.join("target");
        let w = ws("qm", dir.to_path_buf());
        let ctx = Ctx::new(dir.to_path_buf(), false);
        let runner = Runner {
            repo: dir,
            ctx: &ctx,
            fast: false,
            explicit: true,
            multi_ws: false,
            multi_diag: false,
            elf_targets: None,
            elf_targets_from_cli: false,
            extra: &[],
            single: true,
            cli_jobs: Some(1),
            nightly_vv: OnceLock::new(),
            miri_sysroot: OnceLock::new(),
        };
        let run_probe = |body: &str| {
            wr(dir, "tests/zeroize_probe.rs", body);
            let mut zc = build_zeroize_probe_command(&w, TC_HOST, Some(&td), "zp_probe", 1);
            let mut out = StageOut::default();
            runner.exec_checked(
                &mut out,
                "zeroize_probe.zp_probe",
                "ZEROIZE_PROBE_FAILED",
                &mut zc,
                "up verify --stage nextest".into(),
                |s, _| check_libtest_summary("zeroize_probe.zp_probe", "zeroize_probe", s, false),
            );
            out
        };

        let ok = run_probe("#[cfg(not(debug_assertions))]\n#[test]\nfn release_only() {}\n");
        assert!(ok.failures.is_empty(), "{:?}", ok.failures);
        assert_eq!(ok.checks[0].status, "PASS");
        assert_eq!(ok.checks[0].detail, "1 passed");

        let zero = run_probe("#[cfg(debug_assertions)]\n#[test]\nfn debug_only() {}\n");
        assert_eq!(zero.failures.len(), 1);
        assert_eq!(zero.failures[0].code, "ZEROIZE_PROBE_NO_TESTS_EXECUTED");

        let ignored = run_probe("#[ignore]\n#[test]\nfn ignored_probe() {}\n");
        assert_eq!(ignored.failures.len(), 1);
        assert_eq!(ignored.failures[0].code, "ZEROIZE_PROBE_TESTS_IGNORED");
    }

    #[test]
    fn careful_stage_is_opt_in_in_stage_plan() {
        let tmp = tempfile::tempdir().unwrap();
        wr(tmp.path(), "safety-core/Cargo.toml", "[workspace]\n");
        wr(tmp.path(), "qm/Cargo.toml", "[workspace]\n");
        let wss = discover_workspaces(tmp.path());
        assert!(
            !plan_stages(&empty_args(), tmp.path(), &wss)
                .unwrap()
                .contains(&"careful")
        );
        let mut fast = empty_args();
        fast.fast = true;
        assert!(
            !plan_stages(&fast, tmp.path(), &wss)
                .unwrap()
                .contains(&"careful")
        );
        let mut explicit = empty_args();
        explicit.stage = vec!["careful".into()];
        assert_eq!(
            plan_stages(&explicit, tmp.path(), &wss).unwrap(),
            vec!["careful"]
        );
    }

    #[test]
    fn clean_project_lean_build_outputs_removes_stale_oleans_and_preserves_packages() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path();
        let stale_olean = repo.join(".lake/build/lib/lean/UPProtocol/Thm/Basics/OrphanWarm.olean");
        let pkg_file = repo.join(".lake/packages/dep/.lake/build/lib/lean/Dep.olean");
        wr(
            repo,
            "UPProtocol/Thm/Basics/OrphanWarm.lean",
            "theorem bad : 1 = 2 := rfl\n",
        );
        wr(
            repo,
            ".lake/build/lib/lean/UPProtocol/Thm/Basics/OrphanWarm.olean",
            "stale",
        );
        wr(
            repo,
            ".lake/packages/dep/.lake/build/lib/lean/Dep.olean",
            "keep",
        );

        clean_project_lean_build_outputs(repo).unwrap();
        assert!(!stale_olean.exists());
        assert!(!repo.join(".lake/build/lib/lean").exists());
        assert!(pkg_file.is_file());
        // Idempotent when `.lake/build/lib/lean` is already absent.
        clean_project_lean_build_outputs(repo).unwrap();
    }

    #[test]
    fn careful_filtered_anti_vacuity_and_check32_qemu_ppc_error_codes() {
        let lib_one =
            "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n";
        let lib_filt =
            "test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 4 filtered out\n";
        let lib_ign =
            "test result: ok. 1 passed; 0 failed; 2 ignored; 0 measured; 0 filtered out\n";

        // Normalized error code prefixes for non-alphanumeric tool names (`check32.qemu-ppc`).
        let ppc_zero = check_libtest_summary_counts(
            "check32.qm.qemu-ppc",
            "check32.qemu-ppc",
            lib_filt,
            false,
        )
        .unwrap_err();
        assert_eq!(ppc_zero.code, "CHECK32_QEMU_PPC_NO_TESTS_EXECUTED");
        let ppc_ign =
            check_libtest_summary_counts("check32.qm.qemu-ppc", "check32.qemu-ppc", lib_ign, true)
                .unwrap_err();
        assert_eq!(ppc_ign.code, "CHECK32_QEMU_PPC_TESTS_IGNORED");

        // Runnable careful target planning: 1 runnable ws + 1 diagnostic lane -> 2 targets (multi_target).
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        wr(
            root,
            "safety-core/Cargo.toml",
            "[workspace]\nmembers = [\"crates/c\"]\n[workspace.lints.rust]\nunsafe_code = \"forbid\"\n",
        );
        wr(
            root,
            "safety-core/crates/c/Cargo.toml",
            "[package]\nname = \"c\"\nversion = \"0.1.0\"\n[lints]\nworkspace = true\n",
        );
        wr(
            root,
            "safety-core/crates/c/src/lib.rs",
            "#![forbid(unsafe_code)]\n",
        );
        wr(root, "qm/Cargo.toml", "[workspace]\n");
        wr(
            root,
            "verification/diagnostics/smoke/Cargo.toml",
            "[workspace]\n[package]\nname = \"smoke\"\nversion = \"0.1.0\"\n",
        );

        let wss = discover_workspaces(root);
        let lanes = discover_diagnostic_lanes(root);
        let mut plan_out = StageOut::default();
        let targets = plan_careful_targets(&wss, &lanes, &mut plan_out);
        assert_eq!(targets.len(), 2);
        assert!(
            plan_out
                .checks
                .iter()
                .any(|c| { c.id == "careful.safety-core" && c.status == "SKIP" })
        );

        // All-skipped safety-core-only repo yields 0 runnable targets and clean PASS.
        let mut skip_out = StageOut::default();
        let skip_targets = plan_careful_targets(&wss[..1], &[], &mut skip_out);
        assert!(skip_targets.is_empty());
        finalize_test_totals(&mut skip_out);
        assert!(skip_out.failures.is_empty());

        let run_careful_pair = |out_a: &str, out_b: &str| {
            let mut acc = StageOut::default();
            for (id, stdout) in [("careful.qm", out_a), ("careful.diagnostics.smoke", out_b)] {
                let mut part = StageOut::default();
                match check_libtest_summary_counts(id, "careful", stdout, true) {
                    Ok((detail, passed)) => {
                        part.checks.push(CheckResult::pass(id, 1, detail));
                        part.test_stats
                            .entry("careful")
                            .or_default()
                            .record(passed, true);
                    }
                    Err(failure) => {
                        part.checks.push(CheckResult::fail(id, 1, &failure.message));
                        part.failures.push(failure);
                        part.test_stats
                            .entry("careful")
                            .or_default()
                            .record(0, false);
                    }
                }
                merge_stage_out(&mut acc, part);
            }
            finalize_test_totals(&mut acc);
            acc
        };

        // (a) Filtered zero-match across all runnable careful targets fails closed.
        let all_filtered = run_careful_pair(lib_filt, lib_filt);
        assert_eq!(all_filtered.failures.len(), 1);
        assert_eq!(all_filtered.failures[0].code, "CAREFUL_NO_TESTS_EXECUTED");
        assert!(
            all_filtered
                .checks
                .iter()
                .any(|c| c.id == "careful" && c.status == "FAIL")
        );

        // (b) Filtered match in 1 of 2 runnable targets passes cleanly.
        let one_hit = run_careful_pair(lib_one, lib_filt);
        assert!(one_hit.failures.is_empty(), "{:?}", one_hit.failures);
        assert!(one_hit.checks.iter().all(|c| c.status == "PASS"));
    }

    #[test]
    fn ensure_miri_sysroot_refuses_non_empty_unrecognized_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let dirty = tmp.path().join("user-dir");
        wr(&dirty, "keep.txt", "do not wipe\n");
        let err = ensure_miri_sysroot_at(dirty.clone(), |_| {
            panic!("setup must not run for unrecognized non-empty MIRI_SYSROOT")
        })
        .unwrap_err();
        assert_eq!(err.failure.code, "MIRI_SYSROOT_INVALID");
        assert_eq!(
            fs::read_to_string(dirty.join("keep.txt")).unwrap(),
            "do not wipe\n"
        );

        // An existing empty directory is still populated cleanly.
        let empty = tmp.path().join("empty-miri");
        fs::create_dir_all(&empty).unwrap();
        let populated = ensure_miri_sysroot_at(empty.clone(), |staging| {
            fs::create_dir_all(staging.join("lib"))?;
            Ok(())
        })
        .unwrap();
        assert_eq!(populated, empty);
        assert!(empty.join("lib").is_dir());
    }
}
