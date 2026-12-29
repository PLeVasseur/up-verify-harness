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
use std::sync::{Condvar, Mutex, OnceLock};
use std::time::Instant;
use std::{env, fs, thread};

#[cfg(unix)]
use rustix::fs::{FlockOperation, flock};
#[cfg(unix)]
use rustix::io::retry_on_intr;
use serde_json::{Map, Value, json};
use toml::Value as TomlValue;
use walkdir::WalkDir;

use crate::cli::{Cli, Command as CliCommand, ElfArgs, ElfCommand, VerifyArgs};
use crate::common::{
    CheckResult, CliError, Ctx, Failure, RunOutcome, canonical_or, configure_warm_cargo, env_path,
    exe_dir, find_rust_tool, find_tool, find_tool_with, fnv1a_64, format_cmd_failure,
    is_executable_file, materialize_builtin_config_dir, os_env, prepend_path,
    resolve_cargo_incremental, resolve_config_dir, resolve_jobs, resolve_lean_threads,
    run_cmd_capture, strip_rust_comments_and_strings, warm_target_dir,
    write_file_atomic_if_missing,
};
use crate::proofs::{
    EnvFn, LEAN_ENV, LEAN_ENV_SCRUB, LeanCheckJson, TIER2_HINT, check_lake_symlinks,
    format_invalid_lean_check_msg, parse_lean_check_json, reject_extract_only_in_ci_with,
    reject_lake_only_in_ci_with, reject_no_nanoda_in_ci_with, resolve_pinned_lake_and_sysroot,
    resolve_tool_with, run_nanoda_pipe, should_emit_run_banner, validate_lean_check_ok_json,
};
use crate::registry::{Registry, WorkspaceProfile};

const TC_SAFETY: &str = "+1.88.0";
const TC_HOST: &str = "+1.100.1";
const TC_NIGHTLY: &str = "+nightly-2026-12-01";
const TIER0_HINT: &str = "${UP_HARNESS_DIR:-../up-verify-harness}/scripts/bootstrap.sh --tier 0 && ${UP_HARNESS_DIR:-../up-verify-harness}/scripts/doctor.sh";
const TIER0_FULL_HINT: &str = "${UP_HARNESS_DIR:-../up-verify-harness}/scripts/bootstrap.sh --tier 0 && ${UP_HARNESS_DIR:-../up-verify-harness}/scripts/doctor.sh --full";
const TIER1_HINT: &str = "${UP_HARNESS_DIR:-../up-verify-harness}/scripts/bootstrap.sh --tier 1 && ${UP_HARNESS_DIR:-../up-verify-harness}/scripts/doctor.sh";
const TIER3_HINT: &str = "${UP_HARNESS_DIR:-../up-verify-harness}/scripts/bootstrap.sh --tier 3 && ${UP_HARNESS_DIR:-../up-verify-harness}/scripts/doctor.sh --with-kani";
const CHECK32_TARGETS: [&str; 2] = ["i686-unknown-linux-gnu", "powerpc-unknown-linux-gnu"];
const CLIPPY_SAFETY: &str = include_str!("../../config/clippy-safety.toml");
const CARGO_BASE: [&str; 3] = ["--offline", "--locked", "--workspace"];
const JOB_VARS: [&str; 4] = [
    "CARGO_BUILD_JOBS",
    "RUST_TEST_THREADS",
    "NEXTEST_TEST_THREADS",
    "RAYON_NUM_THREADS",
];
const MIRI_FLAGS: &str = "-Zmiri-strict-provenance -Zmiri-symbolic-alignment-check \
    -Zmiri-preemption-rate=0.1 -Zmiri-provenance-gc=1000 -Zmiri-disable-leak-backtraces";
const STAGES: [&str; 17] = [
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
    if let Some(p) = resolve_deny_config_with(repo, pol, resolve_config_dir()?.as_deref()) {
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
}

impl Job<'_> {
    fn schedule_key(&self) -> (u8, bool, bool) {
        let prio = match self {
            Job::InProc("elf") => 0,
            Job::InProc("proofs" | "lean") => 1,
            Job::Core(..) => 2,
            Job::Kani(..) => 3,
            Job::Miri(_, true) => 4,
            Job::Miri(_, false) => 5,
            Job::San(..) => 6,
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
    let env_elf = env::var("UP_ELF_TARGETS").ok();
    let (elf_targets, elf_targets_from_cli) =
        if args.elf_targets.is_some() || stages.contains(&"elf") {
            resolve_elf_targets(args.elf_targets.as_deref(), env_elf.as_deref())?
        } else {
            (None, false)
        };
    let (explicit, jobs) = (!args.stage.is_empty(), resolve_jobs(args.jobs));
    let extra: &[String] = if explicit { &args.extra } else { &[] };
    let r = Runner {
        repo: &repo,
        ctx,
        fast: args.fast,
        explicit,
        multi_ws: wss.len() > 1,
        elf_targets: elf_targets.clone(),
        elf_targets_from_cli,
        extra,
        single: stages.len() == 1,
        cli_jobs: args.jobs,
        nightly_vv: OnceLock::new(),
        miri_sysroot: OnceLock::new(),
    };
    let mut acc = StageOut::default();
    let mut items = r.expand_jobs(&wss, &lanes, &stages, jobs, &mut acc)?;
    let merge = |dst: &mut StageOut, src: StageOut| {
        dst.checks.extend(src.checks);
        dst.failures.extend(src.failures);
        dst.stage_meta.extend(src.stage_meta);
        dst.deny_configs.extend(src.deny_configs);
        dst.qemu_executed = src.qemu_executed.or(dst.qemu_executed);
        dst.elf_partial_hint = src.elf_partial_hint.or(dst.elf_partial_hint.take());
    };
    if args.fast
        && let Some(i) = items
            .iter()
            .position(|it| matches!(it, Job::InProc("boundary")))
    {
        merge(&mut acc, r.exec_job(items.remove(i), jobs));
    }
    let scheduled = items
        .into_iter()
        .map(|it| {
            let (p, l, e) = it.schedule_key();
            (it, p, l, e)
        })
        .collect();
    for part in run_parallel_budget(jobs, scheduled, |it, share| r.exec_job(it, share)) {
        merge(&mut acc, part);
    }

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
    if has_lakefile(&repo.join("proofs")) {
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

/// Full `up verify` defaults to `--qemu`; explicit `--stage elf` is static-only unless `--qemu`.
fn plan_elf_audit_args(
    explicit: bool,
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
        a.qemu = !no && (a.qemu || (!explicit && !fast));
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
                            true,
                            self.fast,
                            self.elf_targets.as_deref(),
                            self.elf_targets_from_cli,
                            self.extra,
                            jobs,
                        )?;
                    }
                    let ready = match s {
                        "proofs" => has_lakefile(&self.repo.join("proofs")),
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
                    if safety.is_empty() {
                        out.checks
                            .push(CheckResult::skip("kani", 0, "no safety workspace"));
                    } else {
                        for w in safety {
                            if workspace_has_kani(&w.dir) {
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
            .get_or_init(|| {
                let mut c = base_cmd(rust_tool_bin("rustc"), &[("RUSTUP_AUTO_INSTALL", "0")]);
                c.args([TC_NIGHTLY, "-vV"]).env_remove("RUSTUP_TOOLCHAIN");
                let cap = run_cmd_capture(&mut c)?;
                if cap.success() {
                    return Ok(cap.stdout);
                }
                let (_, diag) = format_cmd_failure(&cap.stderr, &cap.stdout, "non-zero exit");
                Err(CliError::config("NIGHTLY_TOOLCHAIN_MISSING", diag).with_next(TIER0_FULL_HINT))
            })
            .clone()
    }

    fn exec(&self, out: &mut StageOut, id: &str, code: &str, cmd: &mut Command) -> bool {
        let stage = match id.split('.').next().unwrap_or("verify") {
            "doctest" => "nextest",
            "miri-tb" | "miri-sb" => "miri",
            "kani-uninit" | "kani-valid" => "kani",
            other => other,
        };
        self.exec_with_next(out, id, code, cmd, format!("up verify --stage {stage}"))
    }

    fn exec_with_next(
        &self,
        out: &mut StageOut,
        id: &str,
        code: &str,
        cmd: &mut Command,
        next: String,
    ) -> bool {
        match run_cmd_capture(cmd) {
            Ok(cap) if cap.success() => {
                let detail = if is_test_check_id(id) {
                    summarize_test_pass(&cap.stdout, &cap.stderr)
                } else {
                    "ok".to_string()
                };
                out.checks
                    .push(CheckResult::pass(id, cap.duration_ms, detail));
                true
            }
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
        };
        if let Err(err) = res {
            let ms = u64::try_from(t0.elapsed().as_millis()).unwrap_or(u64::MAX);
            let detail = err
                .failure
                .message
                .lines()
                .next()
                .unwrap_or(&err.failure.message);
            out.checks.push(CheckResult::fail("verify", ms, detail));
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
                    self.explicit,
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
                let conf =
                    resolve_clippy_conf_dir_with(self.repo, ws, resolve_config_dir()?.as_deref())?;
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
                    if let Some(reason) = doctest_skip_reason(self.fast, ex) {
                        out.checks.push(CheckResult::skip(doc_id, 0, reason));
                    } else {
                        let caller_tmp = env::var_os("TMPDIR");
                        let mut dc =
                            build_doctest_command(ws, &tc, td.as_deref(), j, caller_tmp.as_deref());
                        self.exec(out, &doc_id, "DOCTEST_FAILED", &mut dc);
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
        if let Some(dir) = tc_dir.as_deref()
            && let Some(tc) = [TC_HOST, TC_NIGHTLY].into_iter().find(|&tc| {
                CHECK32_TARGETS
                    .iter()
                    .all(|t| has_rustup_target(dir, tc, t))
            })
        {
            let td = warm_target_dir(self.repo, ws.label, "check32")?;
            let mut c = build_check32_command(ws, tc, &td, &CHECK32_TARGETS, j, self.extra);
            self.exec(
                out,
                &format!("check32.{}", ws.label),
                "CHECK32_FAILED",
                &mut c,
            );
            return Ok(());
        }
        for tgt in CHECK32_TARGETS {
            let tc = tc_dir
                .as_deref()
                .and_then(|d| {
                    [TC_HOST, TC_NIGHTLY]
                        .into_iter()
                        .find(|&tc| has_rustup_target(d, tc, tgt))
                })
                .ok_or_else(|| {
                    CliError::config(
                        "CHECK32_TARGET_MISSING",
                        format!("missing 32-bit target `{tgt}`"),
                    )
                    .with_next(TIER0_HINT)
                })?;
            let td = warm_target_dir(self.repo, ws.label, &format!("check32-{tgt}"))?;
            let mut c = build_check32_command(ws, tc, &td, &[tgt], j, self.extra);
            self.exec(
                out,
                &format!("check32.{}.{tgt}", ws.label),
                "CHECK32_FAILED",
                &mut c,
            );
        }
        Ok(())
    }

    fn ensure_miri_sysroot(&self) -> Result<PathBuf, CliError> {
        let dir = match env_path(&os_env, "MIRI_SYSROOT") {
            Some(p) => p,
            None => cache_root()
                .join("miri-sysroot")
                .join(miri_sysroot_key(&self.nightly_vv()?)),
        };
        let hint_dir = dir.clone();
        ensure_miri_sysroot_at(dir, |staging| {
            let mut s = base_cmd(
                rust_tool_bin("cargo"),
                &[("RUSTUP_AUTO_INSTALL", "0"), ("CARGO_NET_OFFLINE", "true")],
            );
            s.args([TC_NIGHTLY, "miri", "setup"])
                .env_remove("RUSTUP_TOOLCHAIN")
                .env("MIRI_SYSROOT", staging);
            let cap = run_cmd_capture(&mut s)?;
            if !cap.success() {
                let next = format!(
                    "RUSTUP_AUTO_INSTALL=0 CARGO_NET_OFFLINE=true MIRI_SYSROOT=\"{}\" cargo {TC_NIGHTLY} miri setup",
                    hint_dir.display()
                );
                let (_, diag) = format_cmd_failure(&cap.stderr, &cap.stdout, "miri setup failed");
                return Err(CliError::config("MIRI_SETUP_FAILED", diag).with_next(next));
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
        let lane = if tb { "miri-tb" } else { "miri-sb" };
        let td = warm_target_dir(self.repo, ws.label, lane)?;
        let flags = if tb {
            format!("{MIRI_FLAGS} -Zmiri-tree-borrows")
        } else {
            MIRI_FLAGS.into()
        };
        let mut c = cargo_cmd(
            &ws.dir,
            TC_NIGHTLY,
            Some(&td),
            j,
            false,
            &["miri", "test", "--locked", "--offline", "--all-features"],
        );
        c.env("RUST_TEST_THREADS", "1")
            .env("MIRI_SYSROOT", &sr)
            .env("MIRIFLAGS", &flags)
            .args(self.extra);
        self.exec(out, &format!("{lane}.{}", ws.label), "MIRI_FAILED", &mut c);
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
            .current_dir(&ws.dir);
        #[cfg(unix)]
        c.arg0("cargo-kani");
        let mut path_prefix = Vec::new();
        if let Some(parent) = drv.parent() {
            path_prefix.push(parent.to_path_buf());
        }
        if let Some(cargo_bin) = home_sub("CARGO_HOME", ".cargo")
            .map(|d| d.join("bin"))
            .filter(|p| p.is_dir())
        {
            path_prefix.push(cargo_bin);
        }
        if let Ok(joined) = env::join_paths(
            path_prefix
                .into_iter()
                .chain(env::var_os("PATH").iter().flat_map(env::split_paths)),
        ) {
            c.env("PATH", joined);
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
        self.exec(out, &format!("{lane}.{}", ws.label), "KANI_FAILED", &mut c);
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
        let (name, code) = if kind == SanitizerKind::Asan {
            ("asan", "ASAN_FAILED")
        } else {
            ("tsan", "TSAN_FAILED")
        };
        let td = warm_target_dir(self.repo, ws.label, &format!("san-{name}"))?;
        let mut c = build_sanitizer_command(ws, kind, host, &td, j, self.extra);
        self.exec(out, &format!("{name}.{}", ws.label), code, &mut c);
        Ok(())
    }

    fn run_lean(&self, jobs: usize, out: &mut StageOut) -> Result<(), CliError> {
        let (root, lake_args) = parse_lean_extra(self.extra)?;
        check_lake_symlinks(self.repo, "", "up verify --stage lean")?;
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

fn ensure_miri_sysroot_at<F: FnOnce(&Path) -> Result<(), CliError>>(
    dir: PathBuf,
    setup: F,
) -> Result<PathBuf, CliError> {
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
        let _ = fs::remove_dir_all(&dir);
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

fn has_rustup_target(toolchains_dir: &Path, tc: &str, tgt: &str) -> bool {
    let pfx = tc.trim_start_matches('+');
    fs::read_dir(toolchains_dir).is_ok_and(|rd| {
        rd.flatten().any(|e| {
            e.file_name()
                .to_str()
                .is_some_and(|s| s == pfx || s.starts_with(&format!("{pfx}-")))
                && e.path().join("lib/rustlib").join(tgt).is_dir()
        })
    })
}

fn build_check32_command(
    ws: &Workspace,
    tc: &str,
    td: &Path,
    targets: &[&str],
    j: usize,
    extra: &[String],
) -> Command {
    let mut c = cargo_cmd(&ws.dir, tc, Some(td), j, false, &["check"]);
    c.args(CARGO_BASE).args(["--all-targets", "--all-features"]);
    for tgt in targets {
        c.args(["--target", tgt]);
    }
    c.args(extra);
    c
}

fn set_job_vars(cmd: &mut Command, jobs: usize) {
    let j = jobs.max(1).to_string();
    for v in JOB_VARS {
        cmd.env(v, &j);
    }
}

fn cargo_cmd(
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
    workspace_forbids_unsafe(&ws.dir).then_some("SKIP: forbid_unsafe_zero_external_deps")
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

fn miri_sysroot_key(rustc_vv: &str) -> String {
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

fn workspace_has_kani(ws_dir: &Path) -> bool {
    walk_files(ws_dir, |p| {
        p.extension() == Some(OsStr::new("rs"))
            && p.strip_prefix(ws_dir)
                .ok()
                .is_some_and(|rel| rel.components().any(|c| c.as_os_str() == OsStr::new("src")))
    })
    .into_iter()
    .any(|p| {
        fs::read_to_string(p).is_ok_and(|raw| {
            let clean = strip_rust_comments_and_strings(&raw);
            clean
                .lines()
                .any(|l| l.contains("kani::proof") || (l.contains("cfg(") && l.contains("kani")))
        })
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SanitizerKind {
    Asan,
    Tsan,
}

fn validate_sanitizer_extra(stage: &str, extra: &[String]) -> Result<(), CliError> {
    if let Some(bad) = extra
        .iter()
        .find(|a| a.contains("vendor") || a.contains("replace-with"))
    {
        return Err(CliError::usage(
            format!("sanitizer rejects `{bad}` (breaks `-Zbuild-std=std`)"),
            format!("up verify --stage {stage}"),
        ));
    }
    Ok(())
}

fn build_sanitizer_command(
    ws: &Workspace,
    kind: SanitizerKind,
    host: &str,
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
    c.args([TC_NIGHTLY, "test"])
        .args(CARGO_BASE)
        .args([
            "--target",
            host,
            "--lib",
            "--tests",
            "--all-features",
            "-Zbuild-std=std",
        ])
        .args(extra);
    c
}

fn parse_lean_extra(extra: &[String]) -> Result<(Option<String>, Vec<String>), CliError> {
    let (mut root, mut out) = (None, Vec::new());
    let mut it = extra.iter();
    while let Some(a) = it.next() {
        if matches!(a.as_str(), "--no-nanoda" | "update" | "--jobs")
            || ["--no-nanoda=", "-j", "-D", "--jobs="]
                .iter()
                .any(|p| a.starts_with(p))
        {
            return Err(CliError::usage(
                format!("forbidden lean arg `{a}`"),
                "up verify --stage lean",
            ));
        }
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
            root = Some(v.to_string());
        } else if !a.starts_with('-') {
            return Err(CliError::usage(
                format!("bare positional lean module `{a}` is not allowed (use -- --root {a})"),
                format!("up verify --stage lean -- --root {a}"),
            ));
        } else {
            out.push(a.clone());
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

fn is_test_check_id(id: &str) -> bool {
    id.starts_with("nextest.")
        || id.starts_with("doctest.")
        || (id.starts_with("diagnostics.") && id.ends_with(".test"))
        || id.starts_with("miri-tb.")
        || id.starts_with("miri-sb.")
        || id.starts_with("asan.")
        || id.starts_with("tsan.")
}

fn summarize_test_pass(stdout: &str, stderr: &str) -> String {
    if let Some(line) = stderr.lines().rev().find(|l| l.contains("Summary ["))
        && let Some((_, tail)) = line.split_once(": ")
    {
        let clean = tail.trim().trim_end_matches(", 0 skipped").trim();
        if !clean.is_empty() {
            return clean.to_string();
        }
    }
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
    if seen {
        let mut out = format!("{passed} passed");
        if ignored > 0 {
            out.push_str(&format!(", {ignored} ignored"));
        }
        if passed == 0 && filtered > 0 {
            out.push_str(&format!(" ({filtered} filtered)"));
        }
        return out;
    }
    "ok".to_string()
}

fn rust_tool_bin(name: &str) -> PathBuf {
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
    if let Some(p) = up_bin.filter(|p| is_executable_file(p)) {
        return Some(p);
    }
    let kani_home = env_path(&env_lookup, "KANI_HOME")
        .or_else(|| home.as_ref().map(|h| h.join(".kani")))
        .map(|b| b.join("kani-0.69.0/bin/kani-driver"));
    if let Some(p) = kani_home.filter(|p| is_executable_file(p)) {
        return Some(p);
    }
    find_tool_with("kani-driver", env_lookup, exe)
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

fn base_cmd(bin: impl AsRef<OsStr>, pairs: &[(&str, &str)]) -> Command {
    let mut c = Command::new(bin);
    c.env_remove("MIMALLOC_PURGE_DELAY")
        .envs(pairs.iter().copied());
    c
}

fn need(name: &str, hint: &str) -> Result<PathBuf, CliError> {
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

fn has_lakefile(dir: &Path) -> bool {
    dir.join("lakefile.toml").is_file() || dir.join("lakefile.lean").is_file()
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
        for bad in ["-j", "-Dfoo=bar", "--no-nanoda", "update"] {
            assert_eq!(parse_lean_extra(&[bad.into()]).unwrap_err().exit_code, 2);
        }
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

        assert!(
            matches!(plan_elf_audit_args(false, false, None, false, &[], 2).unwrap().command, ElfCommand::Audit(a) if a.qemu)
        );
        assert!(
            matches!(plan_elf_audit_args(true, false, None, false, &[], 2).unwrap().command, ElfCommand::Audit(a) if !a.qemu)
        );
        assert!(
            matches!(plan_elf_audit_args(true, false, None, false, &["--qemu".into()], 2).unwrap().command, ElfCommand::Audit(a) if a.qemu)
        );
        assert_eq!(
            plan_elf_audit_args(
                true,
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
                true,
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
            true,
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
    fn sanitizers_miri_smart_skip_ro_sysroot_and_budget() {
        let tmp = tempfile::tempdir().unwrap();
        let qm = ws("qm", tmp.path().to_path_buf());
        let host = "x86_64-unknown-linux-gnu";
        let asan = build_sanitizer_command(&qm, SanitizerKind::Asan, host, tmp.path(), 2, &[]);
        let ae: BTreeMap<_, _> = asan.get_envs().collect();
        assert!(
            env_str(&ae, "RUSTFLAGS")
                .unwrap()
                .contains("-Zsanitizer=address")
                && env_str(&ae, "ASAN_OPTIONS")
                    .unwrap()
                    .contains("abort_on_error=1")
        );
        let tsan = build_sanitizer_command(&qm, SanitizerKind::Tsan, host, tmp.path(), 2, &[]);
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
        assert!(workspace_forbids_unsafe(safe.path()) && !workspace_has_kani(safe.path()));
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
            elf_targets: None,
            elf_targets_from_cli: false,
            extra: &bad_extra,
            single: true,
            cli_jobs: Some(1),
            nightly_vv: OnceLock::new(),
            miri_sysroot: OnceLock::new(),
        };
        let worker_out = runner.exec_job(Job::InProc("boundary"), 1);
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
            "//! let _ = \"#[kani::proof]\";\nconst S: &str = \"#[cfg(kani)]\";\npub fn ok() {}\n",
        );
        wr(
            kani_dir.path(),
            "tests/only_test.rs",
            "#[kani::proof]\nfn ignored_in_tests() {}\n",
        );
        assert!(!workspace_has_kani(kani_dir.path()));
        wr(
            kani_dir.path(),
            "src/proofs.rs",
            "#[cfg(kani)]\n#[kani::proof]\nfn real_harness() {}\n",
        );
        assert!(workspace_has_kani(kani_dir.path()));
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
            {\"ok\":true,\"roots\":[\"UPProtocol\"],\"errors\":[]}\n";
        let ok_val = eval_spec_audit_output(true, valid, "").unwrap();
        assert_eq!(ok_val["ok"], json!(true));

        for raw in [
            "",
            "ROOTS_READY UPProtocol.Spec.ok\n",
            "not json\n",
            "{\"ok\":true,\"errors\":[]\n",
            "{\"ok\":true,\"errors\":[]}\ntrailing\n",
            "{}\n",
            "{\"ok\":true}\n",
            "{\"ok\":\"true\",\"errors\":[]}\n",
            "{\"ok\":true,\"errors\":\"none\"}\n",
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
}
