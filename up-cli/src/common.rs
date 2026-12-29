// SPDX-License-Identifier: Apache-2.0

//! Shared context, structured outcome rendering, CPU slot resolution, warm Cargo cache,
//! embedded config fallback, subprocess capture, and external tool discovery.

use std::env;
use std::ffi::OsString;
use std::fmt::{self, Write as _};
use std::fs;
use std::io;
use std::iter::once;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use serde::Serialize;
use serde_json::{Map, Value};

/// Canonical flat JSON schema identifier emitted by every `--json` run.
pub const FLAT_JSON_SCHEMA: &str = "flat-json-v1";

/// Mandatory standing release disclosures included in every `--json` outcome.
pub const DISCLOSURES: [&str; 5] = [
    "PRODUCTION=NO-GO",
    "SILICON_QUALIFICATION=NO-GO",
    "ASIL-B=NO-GO",
    "QEMU_EMULATED_ONLY",
    "PRODUCT_QUALIFICATION_PASS=false",
];

const MAX_HUMAN_ERRORS: usize = 50;

const BUILTIN_DENY_FILES: [(&str, &str); 3] = [
    ("deny.toml", include_str!("../../config/deny.toml")),
    (
        "deny-safety.toml",
        include_str!("../../config/deny-safety.toml"),
    ),
    (
        "deny-diagnostics.toml",
        include_str!("../../config/deny-diagnostics.toml"),
    ),
];

/// Shared execution context passed to every subcommand.
#[derive(Debug, Clone)]
pub struct Ctx {
    pub repo: PathBuf,
    pub json: bool,
    pub quiet: bool,
}

impl Ctx {
    pub fn new(repo: PathBuf, json: bool) -> Self {
        Self {
            repo,
            json,
            quiet: false,
        }
    }

    pub fn canonical_repo(&self) -> PathBuf {
        canonical_or(&self.repo)
    }
}

/// One actionable check, hook, configuration, or CLI usage failure.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Failure {
    pub code: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    #[serde(rename = "next", skip_serializing_if = "Option::is_none")]
    pub next_cmd: Option<String>,
}

impl Failure {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            location: None,
            next_cmd: None,
        }
    }

    pub fn at(mut self, location: impl Into<String>) -> Self {
        self.location = Some(location.into());
        self
    }

    pub fn with_next(mut self, next_cmd: impl Into<String>) -> Self {
        self.next_cmd = Some(next_cmd.into());
        self
    }
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "error[{}]: {}", self.code, self.message)?;
        if let Some(loc) = &self.location {
            write!(f, " ({loc})")?;
        }
        Ok(())
    }
}

/// Fatal CLI/config/IO/busy error aborting a subcommand early with an explicit exit code.
#[derive(Debug, Clone)]
pub struct CliError {
    pub exit_code: i32,
    pub failure: Failure,
}

impl CliError {
    pub fn usage(message: impl Into<String>, next_cmd: impl Into<String>) -> Self {
        Self {
            exit_code: 2,
            failure: Failure::new("CLI_USAGE", message).with_next(next_cmd),
        }
    }

    pub fn config(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            exit_code: 2,
            failure: Failure::new(code, message),
        }
    }

    pub fn missing_tool(tool: &str, hint: impl Into<String>) -> Self {
        let msg = format!("required tool `{tool}` was not found in PATH or known host locations");
        Self::config("MISSING_TOOL", msg).with_next(hint)
    }

    pub fn busy(
        code: impl Into<String>,
        message: impl Into<String>,
        next_cmd: impl Into<String>,
    ) -> Self {
        Self {
            exit_code: 75,
            failure: Failure::new(code, message).with_next(next_cmd),
        }
    }

    pub fn io(context: impl Into<String>, err: io::Error) -> Self {
        Self::config("IO_ERROR", format!("{}: {err}", context.into()))
    }

    pub fn at(mut self, location: impl Into<String>) -> Self {
        self.failure = self.failure.at(location);
        self
    }

    pub fn with_next(mut self, next_cmd: impl Into<String>) -> Self {
        self.failure = self.failure.with_next(next_cmd);
        self
    }
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.failure)
    }
}

impl std::error::Error for CliError {}

impl From<io::Error> for CliError {
    fn from(err: io::Error) -> Self {
        Self::config("IO_ERROR", err.to_string())
    }
}

/// Optional per-check trace entry for summary output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CheckResult {
    pub id: String,
    pub status: &'static str,
    pub duration_ms: u64,
    pub detail: String,
}

impl CheckResult {
    fn new(
        id: impl Into<String>,
        status: &'static str,
        duration_ms: u64,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            id: id.into(),
            status,
            duration_ms,
            detail: detail.into(),
        }
    }

    pub fn pass(id: impl Into<String>, duration_ms: u64, detail: impl Into<String>) -> Self {
        Self::new(id, "PASS", duration_ms, detail)
    }

    pub fn fail(id: impl Into<String>, duration_ms: u64, detail: impl Into<String>) -> Self {
        Self::new(id, "FAIL", duration_ms, detail)
    }

    pub fn skip(id: impl Into<String>, duration_ms: u64, detail: impl Into<String>) -> Self {
        Self::new(id, "SKIP", duration_ms, detail)
    }
}

/// Uniform outcome returned by every subcommand and rendered to human or `--json` output.
#[derive(Debug, Clone, Serialize)]
pub struct RunOutcome {
    pub schema: &'static str,
    pub tool: String,
    pub ok: bool,
    pub verdict: &'static str,
    pub exit_code: i32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub repo: Option<String>,
    pub head_sha: Option<String>,
    pub tree_sha: Option<String>,
    pub dirty: Option<bool>,
    pub duration_ms: u64,
    pub disclosures: &'static [&'static str],
    pub errors: Vec<Failure>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub checks: Vec<CheckResult>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_cmd: Option<String>,
    #[serde(skip_serializing_if = "Map::is_empty")]
    pub meta: Map<String, Value>,
    #[serde(skip)]
    pub passthrough_stdout: bool,
}

impl RunOutcome {
    fn base(
        tool: impl Into<String>,
        repo: &Path,
        verdict: &'static str,
        exit_code: i32,
        elapsed: Duration,
        query_git: bool,
    ) -> Self {
        let (head_sha, tree_sha, dirty) = if query_git {
            git_head_tree_sha_and_dirty(repo)
        } else {
            (None, None, None)
        };
        Self {
            schema: FLAT_JSON_SCHEMA,
            tool: tool.into(),
            ok: exit_code == 0,
            verdict,
            exit_code,
            repo: repo_label(repo),
            head_sha,
            tree_sha,
            dirty,
            duration_ms: duration_ms(elapsed),
            disclosures: &DISCLOSURES,
            errors: Vec::new(),
            checks: Vec::new(),
            next_cmd: None,
            meta: Map::new(),
            passthrough_stdout: false,
        }
    }

    fn checks_outcome(
        tool: impl Into<String>,
        repo: &Path,
        checks: Vec<CheckResult>,
        errors: Vec<Failure>,
        elapsed: Duration,
        query_git: bool,
    ) -> Self {
        let ok = errors.is_empty();
        let mut out = Self::base(
            tool,
            repo,
            if ok { "PASS" } else { "FAIL" },
            i32::from(!ok),
            elapsed,
            query_git,
        );
        out.next_cmd = errors.iter().find_map(|f| f.next_cmd.clone());
        out.checks = checks;
        out.errors = errors;
        out
    }

    pub fn from_checks(
        tool: impl Into<String>,
        repo: &Path,
        checks: Vec<CheckResult>,
        errors: Vec<Failure>,
        elapsed: Duration,
    ) -> Self {
        Self::checks_outcome(tool, repo, checks, errors, elapsed, true)
    }

    pub fn from_checks_no_git(
        tool: impl Into<String>,
        repo: &Path,
        checks: Vec<CheckResult>,
        errors: Vec<Failure>,
        elapsed: Duration,
    ) -> Self {
        Self::checks_outcome(tool, repo, checks, errors, elapsed, false)
    }

    pub fn from_cli_error(
        tool: impl Into<String>,
        repo: &Path,
        err: CliError,
        elapsed: Duration,
    ) -> Self {
        let query_git = !repo.as_os_str().is_empty() && err.failure.code != "CLI_USAGE";
        let verdict = match err.exit_code {
            0 => "PASS",
            1 => "FAIL",
            75 => "BUSY",
            124 => "TIMEOUT",
            _ => "ERROR",
        };
        let mut out = Self::base(tool, repo, verdict, err.exit_code, elapsed, query_git);
        out.next_cmd = err.failure.next_cmd.clone();
        out.errors = vec![err.failure];
        out
    }

    pub fn from_cli_error_no_git(
        tool: impl Into<String>,
        err: CliError,
        elapsed: Duration,
    ) -> Self {
        Self::from_cli_error(tool, Path::new(""), err, elapsed)
    }

    pub fn passthrough(
        tool: impl Into<String>,
        repo: &Path,
        exit_code: i32,
        elapsed: Duration,
    ) -> Self {
        let verdict = match exit_code {
            0 => "PASS",
            124 => "TIMEOUT",
            _ => "FAIL",
        };
        let mut out = Self::base(tool, repo, verdict, exit_code, elapsed, false);
        out.passthrough_stdout = true;
        out
    }

    pub fn with_meta(mut self, key: impl Into<String>, value: Value) -> Self {
        self.meta.insert(key.into(), value);
        self
    }

    pub fn render_json(&self) -> String {
        serde_json::to_string(self).expect("RunOutcome JSON serialization is infallible")
    }

    fn cli_label(&self) -> String {
        if self.tool.is_empty() || self.tool == "up" {
            "up".into()
        } else {
            format!("up {}", self.tool)
        }
    }

    pub fn render_human_stdout(&self, quiet: bool) -> String {
        if self.passthrough_stdout
            || (matches!(self.verdict, "ERROR" | "BUSY" | "TIMEOUT") && self.checks.is_empty())
        {
            return String::new();
        }
        let mut out = String::new();
        for c in &self.checks {
            if !(quiet && matches!(c.status, "PASS" | "SKIP")) {
                let _ = writeln!(
                    out,
                    "[{}] {} ({}ms) — {}",
                    c.status, c.id, c.duration_ms, c.detail
                );
            }
        }
        let sha = self
            .tree_sha
            .as_deref()
            .map_or("none", |s| &s[..s.len().min(12)]);
        let dirty = if self.dirty == Some(true) {
            " dirty"
        } else {
            ""
        };
        let _ = writeln!(
            out,
            "{}: {} ({}ms, tree={sha}{dirty})",
            self.cli_label(),
            self.verdict,
            self.duration_ms
        );
        out
    }

    pub fn render_human_stderr(&self) -> String {
        if self.errors.is_empty() {
            return String::new();
        }
        let s = if self.errors.len() == 1 { "" } else { "s" };
        let mut out = format!(
            "{} failed ({} error{s}):\n",
            self.cli_label(),
            self.errors.len()
        );
        let mut shown_next = false;
        for (idx, f) in self.errors.iter().take(MAX_HUMAN_ERRORS).enumerate() {
            let _ = writeln!(out, "  {}. {f}", idx + 1);
            if let Some(cmd) = f.next_cmd.as_deref() {
                let _ = writeln!(out, "     next: {cmd}");
                shown_next = true;
            }
        }
        if self.errors.len() > MAX_HUMAN_ERRORS {
            let _ = writeln!(
                out,
                "  ... and {} more error(s) omitted",
                self.errors.len() - MAX_HUMAN_ERRORS
            );
        }
        if let Some(cmd) = self.next_cmd.as_deref()
            && !self
                .errors
                .iter()
                .take(MAX_HUMAN_ERRORS)
                .any(|f| f.next_cmd.as_deref() == Some(cmd))
        {
            let _ = writeln!(out, "next: {cmd}");
            shown_next = true;
        }
        if !shown_next {
            let _ = writeln!(out, "next: {} --help", self.cli_label());
        }
        out
    }

    pub fn emit(&self, json: bool, quiet: bool) -> i32 {
        if json {
            println!("{}", self.render_json());
        } else {
            let (stdout, stderr) = (self.render_human_stdout(quiet), self.render_human_stderr());
            if !stdout.is_empty() {
                print!("{stdout}");
            }
            if !stderr.is_empty() {
                eprint!("{stderr}");
            }
        }
        self.exit_code
    }
}

pub(crate) fn canonical_or(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

pub(crate) fn os_env(key: &str) -> Option<OsString> {
    env::var_os(key)
}

pub(crate) fn env_path<F: Fn(&str) -> Option<OsString> + ?Sized>(
    env_lookup: &F,
    key: &str,
) -> Option<PathBuf> {
    env_lookup(key).filter(|v| !v.is_empty()).map(PathBuf::from)
}

pub(crate) fn exe_dir() -> Option<PathBuf> {
    env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf))
}

pub(crate) fn repo_label(repo: &Path) -> Option<String> {
    if repo.as_os_str().is_empty() {
        return None;
    }
    canonical_or(repo)
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

pub(crate) fn first_line(stderr: &str, stdout: &str, fallback: &str) -> String {
    stderr
        .lines()
        .chain(stdout.lines())
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or(fallback)
        .to_string()
}

pub(crate) fn prepend_path(cmd: &mut Command, dir: Option<&Path>) {
    let Some(d) = dir else { return };
    let cur = env::var_os("PATH");
    if let Ok(joined) =
        env::join_paths(once(d.to_path_buf()).chain(cur.iter().flat_map(env::split_paths)))
    {
        cmd.env("PATH", joined);
    }
}

fn duration_ms(elapsed: Duration) -> u64 {
    u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
}

fn is_hex_oid(s: &str) -> bool {
    matches!(s.len(), 40 | 64) && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Read `(HEAD SHA, HEAD^{tree} SHA, dirty)` via batched `git rev-parse` + `git status --porcelain`.
pub fn git_head_tree_sha_and_dirty(repo: &Path) -> (Option<String>, Option<String>, Option<bool>) {
    if !repo.exists() {
        return (None, None, None);
    }
    let git = |args: &[&str]| {
        let mut cmd = Command::new("git");
        cmd.args(["--no-optional-locks", "-C"])
            .arg(repo)
            .args(args)
            .env("GIT_TERMINAL_PROMPT", "0");
        run_cmd_capture(&mut cmd).ok().filter(CmdOutput::success)
    };
    let (head_sha, tree_sha) = match git(&["rev-parse", "HEAD", "HEAD^{tree}"]) {
        Some(out) => {
            let mut lines = out.stdout.lines().map(str::trim);
            (
                lines.next().filter(|s| is_hex_oid(s)).map(str::to_string),
                lines.next().filter(|s| is_hex_oid(s)).map(str::to_string),
            )
        }
        None => (None, None),
    };
    let dirty = git(&["status", "--porcelain"]).map(|out| !out.stdout.trim().is_empty());
    (head_sha, tree_sha, dirty)
}

/// Resolve the hard CPU slot cap via `available_parallelism()`.
pub fn resolve_slot_cap() -> usize {
    std::thread::available_parallelism()
        .map_or(1, usize::from)
        .max(1)
}

/// Resolve precedence `cli_jobs -> UP_JOBS -> CARGO_BUILD_JOBS -> available_parallelism()`.
pub fn resolve_jobs_with<F: Fn(&str) -> Option<String>>(
    cli_jobs: Option<usize>,
    env_lookup: F,
    slot_cap: usize,
) -> usize {
    let cap = slot_cap.max(1);
    let pos = |k: &str| {
        env_lookup(k)
            .and_then(|v| v.trim().parse::<usize>().ok())
            .filter(|&n| n > 0)
    };
    cli_jobs
        .filter(|&n| n > 0)
        .or_else(|| pos("UP_JOBS"))
        .or_else(|| pos("CARGO_BUILD_JOBS"))
        .unwrap_or(cap)
        .clamp(1, cap)
}

pub fn resolve_jobs(cli_jobs: Option<usize>) -> usize {
    resolve_jobs_with(cli_jobs, |k| env::var(k).ok(), resolve_slot_cap())
}

/// Resolve `LEAN_NUM_THREADS`, preserving a positive caller `LEAN_NUM_THREADS` when `--jobs` is omitted.
pub fn resolve_lean_threads_with<F: Fn(&str) -> Option<String>>(
    cli_jobs: Option<usize>,
    env_lookup: F,
    slot_cap: usize,
) -> usize {
    let cap = slot_cap.max(1);
    if let Some(j) = cli_jobs.filter(|&n| n > 0) {
        return j.clamp(1, cap);
    }
    if let Some(lean) = env_lookup("LEAN_NUM_THREADS")
        .and_then(|v| v.trim().parse::<usize>().ok())
        .filter(|&n| n > 0)
    {
        return lean;
    }
    resolve_jobs_with(None, env_lookup, cap)
}

pub fn resolve_lean_threads(cli_jobs: Option<usize>) -> usize {
    resolve_lean_threads_with(cli_jobs, |k| env::var(k).ok(), resolve_slot_cap())
}

/// 64-bit FNV-1a hash for keying warm Cargo target and builtin config cache directories.
pub fn fnv1a_64(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf29ce484222325u64, |h, &b| {
        (h ^ u64::from(b)).wrapping_mul(0x100000001b3)
    })
}

/// Compute and create a warm per-lane out-of-tree `CARGO_TARGET_DIR`.
pub fn warm_target_dir(repo: &Path, ws: &str, lane: &str) -> io::Result<PathBuf> {
    warm_target_dir_with(repo, ws, lane, os_env)
}

pub fn warm_target_dir_with<F: Fn(&str) -> Option<OsString>>(
    repo: &Path,
    ws: &str,
    lane: &str,
    env_lookup: F,
) -> io::Result<PathBuf> {
    let base = env_path(&env_lookup, "UP_TARGET_DIR").unwrap_or_else(|| {
        env_path(&env_lookup, "XDG_CACHE_HOME")
            .or_else(|| env_path(&env_lookup, "HOME").map(|h| h.join(".cache")))
            .unwrap_or_else(|| PathBuf::from("/var/tmp"))
            .join("up/target")
    });
    let key = fnv1a_64(canonical_or(repo).as_os_str().as_encoded_bytes());
    let dir = base.join(format!("{key:016x}")).join(ws).join(lane);
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

/// Resolve `CARGO_INCREMENTAL` without clobbering caller-supplied `CARGO_INCREMENTAL=0`.
pub fn resolve_cargo_incremental(
    strict: bool,
    is_elf: bool,
    env_val: Option<&str>,
) -> &'static str {
    if strict || is_elf || env_val.is_some_and(|v| v.trim() == "0") {
        "0"
    } else {
        "1"
    }
}

/// Configure a `cargo` command with warm cache settings and `MIMALLOC_PURGE_DELAY` scrubbing.
pub fn configure_warm_cargo(cmd: &mut Command, target_dir: &Path, is_elf: bool, strict: bool) {
    let env_inc = env::var("CARGO_INCREMENTAL").ok();
    let inc = resolve_cargo_incremental(strict, is_elf, env_inc.as_deref());
    cmd.env("CARGO_TARGET_DIR", target_dir)
        .env("CARGO_NET_OFFLINE", "true")
        .env("CARGO_INCREMENTAL", inc)
        .env_remove("MIMALLOC_PURGE_DELAY");
    if !is_elf {
        cmd.env("CARGO_PROFILE_DEV_DEBUG", "0")
            .env("CARGO_PROFILE_TEST_DEBUG", "0");
    }
}

pub(crate) fn write_file_atomic_if_missing(path: &Path, body: &str) -> io::Result<()> {
    if path.is_file() {
        return Ok(());
    }
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let fname = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("config");
    let tmp = parent.join(format!(
        ".{fname}.tmp.{}.{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    if let Err(err) = fs::write(&tmp, body) {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    match fs::rename(&tmp, path) {
        Ok(()) => Ok(()),
        Err(err) => {
            let _ = fs::remove_file(&tmp);
            if err.kind() == io::ErrorKind::AlreadyExists || path.is_file() {
                Ok(())
            } else {
                Err(err)
            }
        }
    }
}

/// Materialize embedded `deny*.toml` policies into a content-hashed cache dir atomically.
pub fn materialize_builtin_config_dir() -> io::Result<PathBuf> {
    let fp: String = BUILTIN_DENY_FILES
        .into_iter()
        .flat_map(|(n, b)| [n, b])
        .collect();
    let hash = format!("{:016x}", fnv1a_64(fp.as_bytes()));
    let root = env_path(&os_env, "XDG_CACHE_HOME")
        .or_else(|| env_path(&os_env, "HOME").map(|h| h.join(".cache")))
        .map(|b| b.join("up/builtin-config"))
        .unwrap_or_else(|| env::temp_dir().join("up-builtin-config"))
        .join(hash);
    fs::create_dir_all(&root)?;
    for (name, body) in BUILTIN_DENY_FILES {
        write_file_atomic_if_missing(&root.join(name), body)?;
    }
    Ok(root)
}

/// Resolve harness config dir (`UP_CONFIG_DIR` -> bundled `config/` -> XDG -> embedded `deny*.toml`).
pub fn resolve_config_dir() -> Result<Option<PathBuf>, CliError> {
    match resolve_config_dir_with(os_env, exe_dir().as_deref())? {
        Some(dir) => Ok(Some(dir)),
        None => Ok(materialize_builtin_config_dir().ok()),
    }
}

pub fn resolve_config_dir_with<F: Fn(&str) -> Option<OsString>>(
    env_lookup: F,
    exe_dir: Option<&Path>,
) -> Result<Option<PathBuf>, CliError> {
    if let Some(explicit) = env_path(&env_lookup, "UP_CONFIG_DIR") {
        fs::read_dir(&explicit).map_err(|err| {
            CliError::config(
                "CONFIG_DIR_MISSING",
                format!(
                    "UP_CONFIG_DIR `{}` is missing or unreadable: {err}",
                    explicit.display()
                ),
            )
            .at(explicit.display().to_string())
            .with_next("env -u UP_CONFIG_DIR up verify")
        })?;
        return Ok(Some(explicit));
    }
    if let Some(exe) = exe_dir {
        for (depth, dir) in exe.ancestors().take(4).enumerate() {
            let cand = dir.join("config");
            if cand.is_dir() && (depth < 2 || cand.join("deny.toml").is_file()) {
                return Ok(Some(cand));
            }
        }
    }
    let home = env_path(&env_lookup, "HOME");
    Ok([
        ("XDG_DATA_HOME", ".local/share", "up/config"),
        ("XDG_CONFIG_HOME", ".config", "up"),
    ]
    .into_iter()
    .find_map(|(var, fb, suffix)| {
        env_path(&env_lookup, var)
            .or_else(|| home.as_ref().map(|h| h.join(fb)))
            .map(|d| d.join(suffix))
            .filter(|p| p.is_dir())
    }))
}

/// Captured output and wall-clock duration of a subprocess run.
#[derive(Debug, Clone)]
pub struct CmdOutput {
    pub status: ExitStatus,
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub duration_ms: u64,
}

impl CmdOutput {
    pub fn success(&self) -> bool {
        self.status.success()
    }
}

/// Execute `cmd`, capturing stdout/stderr while scrubbing `MIMALLOC_PURGE_DELAY`.
pub fn run_cmd_capture(cmd: &mut Command) -> io::Result<CmdOutput> {
    cmd.env_remove("MIMALLOC_PURGE_DELAY");
    let started = Instant::now();
    let output = cmd.output()?;
    Ok(CmdOutput {
        status: output.status,
        exit_code: exit_status_code(output.status),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        duration_ms: duration_ms(started.elapsed()),
    })
}

fn exit_status_code(status: ExitStatus) -> i32 {
    if let Some(code) = status.code() {
        return code;
    }
    #[cfg(unix)]
    if let Some(sig) = std::os::unix::process::ExitStatusExt::signal(&status) {
        return 128 + sig;
    }
    1
}

/// Locate an external CLI tool in `PATH`, sibling `exe_dir`, or standard toolchain bin dirs.
pub fn find_tool(name: &str) -> Option<PathBuf> {
    find_tool_with(name, os_env, exe_dir().as_deref())
}

pub fn find_tool_with<F: Fn(&str) -> Option<OsString>>(
    name: &str,
    env_lookup: F,
    exe_dir: Option<&Path>,
) -> Option<PathBuf> {
    if name.is_empty() {
        return None;
    }
    let as_path = Path::new(name);
    if as_path.components().count() > 1 {
        return is_executable_file(as_path).then(|| as_path.to_path_buf());
    }
    let mut dirs: Vec<PathBuf> = env_lookup("PATH")
        .map(|p| env::split_paths(&p).collect())
        .unwrap_or_default();
    dirs.extend(exe_dir.map(Path::to_path_buf));
    let home = env_path(&env_lookup, "HOME");
    let hsub = |sub: &str| home.as_ref().map(|h| h.join(sub));
    let dsub = |v: &str, fb: &str, s: &str| {
        env_path(&env_lookup, v)
            .or_else(|| hsub(fb))
            .map(|d| d.join(s))
    };
    dirs.extend(
        [
            hsub(".local/bin"),
            dsub("XDG_DATA_HOME", ".local/share", "up/bin"),
            dsub("CARGO_HOME", ".cargo", "bin"),
            dsub("ELAN_HOME", ".elan", "bin"),
            Some(PathBuf::from("/usr/bin")),
        ]
        .into_iter()
        .flatten(),
    );
    dirs.into_iter()
        .map(|d| d.join(name))
        .find(|p| is_executable_file(p))
}

pub(crate) fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    #[cfg(unix)]
    let exec = std::os::unix::fs::PermissionsExt::mode(&meta.permissions()) & 0o111 != 0;
    #[cfg(not(unix))]
    let exec = true;
    meta.is_file() && exec
}

/// Run `git` against `dir` in an isolated test environment.
#[cfg(test)]
pub(crate) fn test_git(dir: &Path, args: &[&str]) -> CmdOutput {
    let mut cmd = Command::new("git");
    cmd.envs([
        ("GIT_CONFIG_NOSYSTEM", "1"),
        ("GIT_CONFIG_GLOBAL", "/dev/null"),
        ("GIT_TERMINAL_PROMPT", "0"),
    ])
    .args(["-c", "commit.gpgsign=false", "-C"])
    .arg(dir);
    if let Some((&"commit", rest)) = args.split_first() {
        cmd.arg("commit");
        if !rest.contains(&"--no-verify") {
            cmd.arg("--no-verify");
        }
        cmd.args(rest);
    } else {
        cmd.args(args);
    }
    let out = run_cmd_capture(&mut cmd).expect("test_git failed to spawn git");
    assert!(out.success(), "git {args:?} failed: {}", out.stderr);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn resolve_jobs_precedence_clamping_warm_target_and_incremental() {
        let empty = |_: &str| None;
        assert_eq!(
            (
                resolve_jobs_with(None, empty, 32),
                resolve_jobs_with(Some(0), empty, 4),
                resolve_jobs_with(Some(16), empty, 4)
            ),
            (32, 4, 4)
        );
        let map = HashMap::from([
            ("UP_JOBS", "6"),
            ("CARGO_BUILD_JOBS", "2"),
            ("LEAN_NUM_THREADS", "5"),
        ]);
        let lk = |k: &str| map.get(k).map(|v| (*v).to_string());
        assert_eq!(
            (
                resolve_jobs_with(None, lk, 8),
                resolve_jobs_with(None, lk, 4),
                resolve_jobs_with(Some(3), lk, 8)
            ),
            (6, 4, 3)
        );
        assert_eq!(
            (
                resolve_lean_threads_with(None, lk, 8),
                resolve_lean_threads_with(None, lk, 4),
                resolve_lean_threads_with(Some(3), lk, 8),
                resolve_lean_threads_with(None, empty, 8)
            ),
            (5, 5, 3, 8)
        );
        assert_eq!(
            (
                resolve_cargo_incremental(false, false, None),
                resolve_cargo_incremental(false, false, Some("0")),
                resolve_cargo_incremental(true, false, Some("1")),
                resolve_cargo_incremental(false, true, Some("1"))
            ),
            ("1", "0", "0", "0")
        );

        let tmp = tempfile::tempdir().unwrap();
        let (repo, cache) = (tmp.path().join("repo"), tmp.path().join("xdg-cache"));
        fs::create_dir_all(&repo).unwrap();
        let warm = warm_target_dir_with(&repo, "safety-core", "charon", |k| {
            (k == "XDG_CACHE_HOME").then(|| cache.as_os_str().to_os_string())
        })
        .unwrap();
        assert!(
            warm.starts_with(&cache)
                && !warm.starts_with(&repo)
                && warm.ends_with(Path::new("safety-core/charon"))
        );
    }

    #[test]
    fn run_outcome_schema_quiet_no_git_and_disclosures() {
        let tmp = tempfile::tempdir().unwrap();
        let errs = vec![
            Failure::new("WIRE_LEAK", "up-rust depends on up-wire-protobuf")
                .at("qm/Cargo.toml:12")
                .with_next("up boundary --role up-rust"),
        ];
        let outcome = RunOutcome::from_checks_no_git(
            "boundary",
            tmp.path(),
            vec![
                CheckResult::pass("layout", 2, "ok"),
                CheckResult::fail("wire-out", 14, "forbidden wire dep"),
            ],
            errs,
            Duration::from_millis(42),
        );
        let json_line = outcome.render_json();
        assert!(!json_line.contains('\n'));
        let parsed: Value = serde_json::from_str(&json_line).unwrap();
        assert_eq!(parsed["schema"], "flat-json-v1");
        assert_eq!(parsed["verdict"], "FAIL");
        assert_eq!(parsed["duration_ms"], 42);
        assert!(parsed.get("elapsed_ms").is_none());
        assert_eq!(parsed["errors"][0]["next"], "up boundary --role up-rust");
        assert_eq!(parsed["disclosures"].as_array().unwrap().len(), 5);
        let quiet = outcome.render_human_stdout(true);
        assert!(!quiet.contains("[PASS]") && quiet.contains("[FAIL] wire-out"));

        let timeout = RunOutcome::from_cli_error_no_git(
            "slot",
            CliError {
                exit_code: 124,
                failure: Failure::new("SLOT_TIMEOUT", "exceeded --timeout 5s"),
            },
            Duration::from_millis(9),
        );
        assert_eq!(
            (timeout.verdict, timeout.repo.as_deref()),
            ("TIMEOUT", None)
        );
        assert!(timeout.render_human_stdout(false).is_empty());
    }

    #[test]
    fn config_dir_lookup_and_builtin_deny_fallback_parse() {
        let tmp = tempfile::tempdir().unwrap();
        let (explicit, exe_bin, exe_cfg, xdg_data) = (
            tmp.path().join("explicit"),
            tmp.path().join("install/bin"),
            tmp.path().join("install/config"),
            tmp.path().join("xdg"),
        );
        let xdg_cfg = xdg_data.join("up/config");
        for d in [&explicit, &exe_bin, &exe_cfg, &xdg_cfg] {
            fs::create_dir_all(d).unwrap();
        }
        let one = |k: &'static str, p: &Path| {
            let v = p.as_os_str().to_os_string();
            move |key: &str| (key == k).then(|| v.clone())
        };
        assert_eq!(
            resolve_config_dir_with(one("UP_CONFIG_DIR", &explicit), Some(&exe_bin)).unwrap(),
            Some(explicit)
        );
        let not_dir = tmp.path().join("not-a-dir");
        fs::write(&not_dir, "x").unwrap();
        for bad in [tmp.path().join("missing"), not_dir] {
            let err =
                resolve_config_dir_with(one("UP_CONFIG_DIR", &bad), Some(&exe_bin)).unwrap_err();
            assert_eq!(
                (err.exit_code, err.failure.code.as_str()),
                (2, "CONFIG_DIR_MISSING")
            );
        }
        assert_eq!(
            resolve_config_dir_with(one("XDG_DATA_HOME", &xdg_data), Some(&exe_bin)).unwrap(),
            Some(exe_cfg)
        );
        assert_eq!(
            resolve_config_dir_with(one("XDG_DATA_HOME", &xdg_data), None).unwrap(),
            Some(xdg_cfg)
        );
        let atomic = tmp.path().join("atomic-deny.toml");
        write_file_atomic_if_missing(&atomic, "first = true\n").unwrap();
        write_file_atomic_if_missing(&atomic, "second = true\n").unwrap();
        assert_eq!(fs::read_to_string(&atomic).unwrap(), "first = true\n");
        for (_, body) in BUILTIN_DENY_FILES {
            assert!(
                toml::from_str::<toml::Value>(body)
                    .unwrap()
                    .get("bans")
                    .is_some()
            );
        }
    }

    #[test]
    fn find_tool_precedence_and_isolated_git_metadata() {
        let tmp = tempfile::tempdir().unwrap();
        let (path_a, path_b, cargo_bin) = (
            tmp.path().join("a"),
            tmp.path().join("b"),
            tmp.path().join("cargo/bin"),
        );
        for d in [&path_a, &path_b, &cargo_bin] {
            fs::create_dir_all(d).unwrap();
        }
        let (non_exec, exec_b, exec_cargo) = (
            path_a.join("toolx"),
            path_b.join("toolx"),
            cargo_bin.join("cargo-deny"),
        );
        for p in [&non_exec, &exec_b, &exec_cargo] {
            fs::write(p, "#!/bin/sh\n").unwrap();
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&non_exec, fs::Permissions::from_mode(0o644)).unwrap();
            fs::set_permissions(&exec_b, fs::Permissions::from_mode(0o755)).unwrap();
            fs::set_permissions(&exec_cargo, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let joined = env::join_paths([&path_a, &path_b]).unwrap();
        let lookup = |k: &str| match k {
            "PATH" => Some(joined.clone()),
            "CARGO_HOME" => Some(tmp.path().join("cargo").into_os_string()),
            _ => None,
        };
        #[cfg(unix)]
        assert_eq!(find_tool_with("toolx", lookup, None), Some(exec_b));
        assert_eq!(find_tool_with("cargo-deny", lookup, None), Some(exec_cargo));
        assert_eq!(find_tool_with("missing-tool-xyz", lookup, None), None);

        let repo = tempfile::tempdir().unwrap();
        assert_eq!(git_head_tree_sha_and_dirty(repo.path()), (None, None, None));
        test_git(repo.path(), &["init", "-q"]);
        test_git(repo.path(), &["config", "user.name", "Test Dev"]);
        test_git(repo.path(), &["config", "user.email", "dev@example.org"]);
        fs::write(repo.path().join("README.md"), "hello\n").unwrap();
        test_git(repo.path(), &["add", "README.md"]);
        test_git(repo.path(), &["commit", "-q", "-m", "chore: init"]);

        let (head, tree, dirty) = git_head_tree_sha_and_dirty(repo.path());
        assert_eq!(
            (head.as_deref().map(str::len), tree.as_deref().map(str::len)),
            (Some(40), Some(40))
        );
        assert!(head != tree && dirty == Some(false));
        fs::write(repo.path().join("README.md"), "changed\n").unwrap();
        assert_eq!(
            git_head_tree_sha_and_dirty(repo.path()),
            (head, tree, Some(true))
        );
    }
}
