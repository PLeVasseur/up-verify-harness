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
    #[serde(skip)]
    pub exit_code: Option<i32>,
}

impl Failure {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            location: None,
            next_cmd: None,
            exit_code: None,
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

    pub fn with_exit_code(mut self, exit_code: i32) -> Self {
        self.exit_code = Some(exit_code);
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

    pub fn into_failure(self) -> Failure {
        self.failure.with_exit_code(self.exit_code)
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
        let exit_code = if errors.is_empty() {
            0
        } else {
            errors
                .iter()
                .map(|f| f.exit_code.filter(|&c| c != 0).unwrap_or(1))
                .max_by_key(|&c| exit_code_rank(c))
                .unwrap_or(1)
        };
        let mut out = Self::base(
            tool,
            repo,
            verdict_for_exit_code(exit_code),
            exit_code,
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
        let verdict = verdict_for_exit_code(err.exit_code);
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
            2 => "ERROR",
            75 => "BUSY",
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
        let tree = match (self.tree_sha.as_deref(), self.dirty) {
            (_, Some(true)) => "dirty",
            (Some(s), _) => &s[..s.len().min(12)],
            _ => "none",
        };
        let _ = writeln!(
            out,
            "{}: {} ({}ms, tree={tree})",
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

pub(crate) fn verdict_for_exit_code(exit_code: i32) -> &'static str {
    match exit_code {
        0 => "PASS",
        1 => "FAIL",
        75 => "BUSY",
        124 => "TIMEOUT",
        _ => "ERROR",
    }
}

fn exit_code_rank(exit_code: i32) -> u8 {
    match exit_code {
        0 => 0,
        1 => 1,
        124 => 2,
        75 => 3,
        _ => 4,
    }
}

/// Strip Rust comments (`//`, nested `/* */`), quoted strings, raw strings, and quote char literals
/// while preserving every `\n` for exact 1-based line numbers.
pub(crate) fn strip_rust_comments_and_strings(src: &str) -> String {
    let b = src.strip_prefix('\u{feff}').unwrap_or(src).as_bytes();
    let mut clean = String::with_capacity(b.len());
    let mut i = 0usize;
    let mut depth = 0usize;
    while i < b.len() {
        let two = b.get(i..i + 2);
        if two == Some(b"/*") {
            if depth == 0 {
                clean.push(' ');
            }
            depth += 1;
            i += 2;
        } else if depth > 0 {
            if two == Some(b"*/") {
                depth -= 1;
                i += 2;
            } else {
                if b[i] == b'\n' {
                    clean.push('\n');
                }
                i += 1;
            }
        } else if two == Some(b"//") {
            while i < b.len() && b[i] != b'\n' {
                i += 1;
            }
        } else if b.get(i..i + 3) == Some(b"'\"'") {
            clean.push(' ');
            i += 3;
        } else if b.get(i..i + 4) == Some(b"'\\\"'") {
            clean.push(' ');
            i += 4;
        } else if b[i] == b'r' {
            let mut hashes = 0usize;
            while b.get(i + 1 + hashes) == Some(&b'#') {
                hashes += 1;
            }
            if b.get(i + 1 + hashes) == Some(&b'"') {
                i += 2 + hashes;
                while i < b.len() {
                    if b[i] == b'"'
                        && b.get(i + 1..i + 1 + hashes)
                            .is_some_and(|s| s.iter().all(|&c| c == b'#'))
                    {
                        i += 1 + hashes;
                        break;
                    }
                    if b[i] == b'\n' {
                        clean.push('\n');
                    }
                    i += 1;
                }
                clean.push(' ');
            } else {
                clean.push('r');
                i += 1;
            }
        } else if b[i] == b'"' {
            i += 1;
            while i < b.len() && b[i] != b'"' {
                if b[i] == b'\\' {
                    if b.get(i + 1) == Some(&b'\n') {
                        clean.push('\n');
                    }
                    i = (i + 2).min(b.len());
                } else {
                    if b[i] == b'\n' {
                        clean.push('\n');
                    }
                    i += 1;
                }
            }
            i = (i + 1).min(b.len());
            clean.push(' ');
        } else {
            clean.push(if b[i].is_ascii() { b[i] as char } else { ' ' });
            i += 1;
        }
    }
    clean
}

pub(crate) fn canonical_or(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

pub(crate) fn absolutize_path(path: PathBuf) -> PathBuf {
    std::path::absolute(&path).unwrap_or(path)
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

pub(crate) fn format_cmd_failure(stderr: &str, stdout: &str, fallback: &str) -> (String, String) {
    const NOISE_PREFIXES: [&str; 10] = [
        "✔",
        "Compiling ",
        "Checking ",
        "Fresh ",
        "Finished ",
        "Running ",
        "Blocking ",
        "Locking ",
        "Updating ",
        "PASS [",
    ];
    const ANCHORS: [&str; 18] = [
        "error[",
        "error:",
        ": error:",
        "Error:",
        "[Error]",
        "[Warn]",
        "Warning:",
        "FAIL [",
        "Diff in ",
        "panicked at",
        "overflowed its stack",
        "VERIFICATION:- FAILED",
        "Failed Checks:",
        "AddressSanitizer",
        "ThreadSanitizer",
        "Undefined Behavior",
        "uncaught exception:",
        "PANIC at ",
    ];

    let raw: Vec<&str> = stderr
        .lines()
        .chain(stdout.lines())
        .map(str::trim_end)
        .filter(|l| !l.trim().is_empty())
        .collect();
    if raw.is_empty() {
        return (fallback.to_string(), fallback.to_string());
    }

    let is_noise = |line: &str| {
        let trimmed = line.trim_start();
        NOISE_PREFIXES.iter().any(|p| trimmed.starts_with(p)) || line.ends_with("... ok")
    };
    let filtered: Vec<&str> = raw.iter().copied().filter(|l| !is_noise(l)).collect();
    let lines = if filtered.is_empty() { &raw } else { &filtered };

    let is_wrapper = |line: &str| {
        let trimmed = line.trim();
        matches!(trimmed, "error: build failed" | "error: test run failed")
            || trimmed.starts_with("error: test failed")
            || trimmed.starts_with("error: doctest failed")
            || trimmed.starts_with("error: process didn't exit successfully")
    };
    let slice = match lines
        .iter()
        .position(|l| !is_wrapper(l) && ANCHORS.iter().any(|tok| l.contains(tok)))
    {
        Some(idx) => &lines[idx..(idx + 40).min(lines.len())],
        None => &lines[lines.len().saturating_sub(40)..],
    };

    let joined = slice.join("\n");
    let diag = if joined.chars().count() <= 4_000 {
        joined
    } else {
        format!("{}...", joined.chars().take(3_997).collect::<String>())
    };
    let first = diag
        .lines()
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(fallback)
        .to_string();
    (first, diag)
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

pub(crate) fn path_with_cargo_bin(
    dir: Option<&Path>,
    env_lookup: &dyn Fn(&str) -> Option<OsString>,
) -> Option<OsString> {
    let cargo_bin = env_path(env_lookup, "CARGO_HOME")
        .or_else(|| env_path(env_lookup, "HOME").map(|h| h.join(".cargo")))
        .map(|d| d.join("bin"))
        .filter(|p| p.is_dir());
    env::join_paths(
        dir.map(Path::to_path_buf)
            .into_iter()
            .chain(cargo_bin)
            .chain(env_lookup("PATH").iter().flat_map(env::split_paths)),
    )
    .ok()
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
    let tree_sha = tree_sha.filter(|_| dirty == Some(false));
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
    let base = env_path(&env_lookup, "UP_TARGET_DIR")
        .or_else(|| env_path(&env_lookup, "CARGO_TARGET_DIR"))
        .unwrap_or_else(|| {
            env_path(&env_lookup, "XDG_CACHE_HOME")
                .or_else(|| env_path(&env_lookup, "HOME").map(|h| h.join(".cache")))
                .unwrap_or_else(|| PathBuf::from("/var/tmp"))
                .join("up/target")
        });
    let key = fnv1a_64(canonical_or(repo).as_os_str().as_encoded_bytes());
    let dir = std::path::absolute(base.join(format!("{key:016x}")).join(ws).join(lane))?;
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

/// Resolve the preferred config directory (explicit, user, installed, bundled, embedded).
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
    Ok(config_dirs_with(env_lookup, exe_dir)?.into_iter().next())
}

/// A user directory may override just one policy, leaving others at their installed defaults.
pub(crate) fn config_dir_for(name: &str) -> Result<Option<PathBuf>, CliError> {
    Ok(config_dirs_with(os_env, exe_dir().as_deref())?
        .into_iter()
        .find(|dir| dir.join(name).is_file()))
}

fn config_dirs_with<F: Fn(&str) -> Option<OsString>>(
    env_lookup: F,
    exe_dir: Option<&Path>,
) -> Result<Vec<PathBuf>, CliError> {
    let mut dirs = Vec::new();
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
        dirs.push(explicit);
    }
    let home = env_path(&env_lookup, "HOME");
    for (var, fallback, suffix) in [
        ("XDG_CONFIG_HOME", ".config", "up"),
        ("XDG_DATA_HOME", ".local/share", "up/config"),
    ] {
        if let Some(dir) = env_path(&env_lookup, var)
            .or_else(|| home.as_ref().map(|h| h.join(fallback)))
            .map(|d| d.join(suffix))
            .filter(|p| p.is_dir())
        {
            dirs.push(dir);
        }
    }
    if let Some(exe) = exe_dir {
        for (depth, dir) in exe.ancestors().take(4).enumerate() {
            let cand = dir.join("config");
            if cand.is_dir() && (depth < 2 || cand.join("deny.toml").is_file()) {
                dirs.push(cand);
            }
        }
    }
    Ok(dirs)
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

/// Attach the attempted program name to a subprocess spawn/output error while preserving `ErrorKind`.
pub(crate) fn spawn_io_err(cmd: &Command, err: io::Error) -> io::Error {
    io::Error::new(
        err.kind(),
        format!(
            "failed to spawn `{}`: {err}",
            cmd.get_program().to_string_lossy()
        ),
    )
}

/// Execute `cmd`, capturing stdout/stderr while scrubbing `MIMALLOC_PURGE_DELAY`.
pub fn run_cmd_capture(cmd: &mut Command) -> io::Result<CmdOutput> {
    cmd.env_remove("MIMALLOC_PURGE_DELAY");
    let started = Instant::now();
    let output = cmd.output().map_err(|err| spawn_io_err(cmd, err))?;
    Ok(CmdOutput {
        status: output.status,
        exit_code: exit_status_code(output.status),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        duration_ms: duration_ms(started.elapsed()),
    })
}

pub(crate) fn exit_status_code(status: ExitStatus) -> i32 {
    if let Some(code) = status.code() {
        return code;
    }
    #[cfg(unix)]
    if let Some(sig) = std::os::unix::process::ExitStatusExt::signal(&status) {
        return 128 + sig;
    }
    1
}

/// Locate an external CLI tool, preferring pinned `$XDG_DATA_HOME/up/*` dirs ahead of `PATH`.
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
    let home = env_path(&env_lookup, "HOME");
    let hsub = |sub: &str| home.as_ref().map(|h| h.join(sub));
    let dsub = |v: &str, fb: &str, s: &str| {
        env_path(&env_lookup, v)
            .or_else(|| hsub(fb))
            .map(|d| d.join(s))
    };
    let mut dirs: Vec<PathBuf> = [
        dsub("XDG_DATA_HOME", ".local/share", "up/toolchains/nanoda/bin"),
        dsub("XDG_DATA_HOME", ".local/share", "up/toolchains/nanoda"),
        dsub("XDG_DATA_HOME", ".local/share", "up/bin"),
        dsub("XDG_DATA_HOME", ".local/share", "up/toolchains/up/bin"),
        exe_dir.map(Path::to_path_buf),
    ]
    .into_iter()
    .flatten()
    .collect();
    if let Some(path) = env_lookup("PATH") {
        dirs.extend(env::split_paths(&path));
    }
    dirs.extend(
        [
            env_path(&env_lookup, "XDG_BIN_HOME").or_else(|| hsub(".local/bin")),
            dsub("CARGO_HOME", ".cargo", "bin"),
            Some(PathBuf::from("/usr/bin")),
        ]
        .into_iter()
        .flatten(),
    );
    dirs.into_iter()
        .map(|d| d.join(name))
        .find(|p| is_executable_file(p))
}

/// Locate `cargo` or `rustc`, preferring `$CARGO_HOME/bin` (or `$HOME/.cargo/bin`) ahead of `PATH`.
pub fn find_rust_tool(name: &str) -> Option<PathBuf> {
    find_rust_tool_with(name, os_env)
}

pub fn find_rust_tool_with<F: Fn(&str) -> Option<OsString>>(
    name: &str,
    env_lookup: F,
) -> Option<PathBuf> {
    if name.is_empty() {
        return None;
    }
    let as_path = Path::new(name);
    if as_path.components().count() > 1 {
        return is_executable_file(as_path).then(|| as_path.to_path_buf());
    }
    let home = env_path(&env_lookup, "HOME");
    let hsub = |sub: &str| home.as_ref().map(|h| h.join(sub));
    let dsub = |v: &str, fb: &str, s: &str| {
        env_path(&env_lookup, v)
            .or_else(|| hsub(fb))
            .map(|d| d.join(s))
    };
    let mut dirs: Vec<PathBuf> = [
        dsub("CARGO_HOME", ".cargo", "bin"),
        dsub("XDG_DATA_HOME", ".local/share", "up/bin"),
    ]
    .into_iter()
    .flatten()
    .collect();
    if let Some(path) = env_lookup("PATH") {
        dirs.extend(env::split_paths(&path));
    }
    dirs.extend(
        [
            env_path(&env_lookup, "XDG_BIN_HOME").or_else(|| hsub(".local/bin")),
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
        let (repo, cache, cargo_tgt, up_tgt) = (
            tmp.path().join("repo"),
            tmp.path().join("xdg-cache"),
            tmp.path().join("cargo-target"),
            tmp.path().join("up-target"),
        );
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
        let from_cargo = warm_target_dir_with(&repo, "qm", "nextest", |k| match k {
            "CARGO_TARGET_DIR" => Some(cargo_tgt.as_os_str().to_os_string()),
            "XDG_CACHE_HOME" => Some(cache.as_os_str().to_os_string()),
            _ => None,
        })
        .unwrap();
        assert!(
            from_cargo.starts_with(&cargo_tgt) && from_cargo.ends_with(Path::new("qm/nextest"))
        );
        let from_up = warm_target_dir_with(&repo, "qm", "nextest", |k| match k {
            "UP_TARGET_DIR" => Some(up_tgt.as_os_str().to_os_string()),
            "CARGO_TARGET_DIR" => Some(cargo_tgt.as_os_str().to_os_string()),
            "XDG_CACHE_HOME" => Some(cache.as_os_str().to_os_string()),
            _ => None,
        })
        .unwrap();
        assert!(from_up.starts_with(&up_tgt) && from_up.ends_with(Path::new("qm/nextest")));

        let cwd = env::current_dir().unwrap();
        let mut rel_to_tmp = PathBuf::new();
        for _ in cwd.components().skip(1) {
            rel_to_tmp.push("..");
        }
        for comp in tmp.path().components().skip(1) {
            rel_to_tmp.push(comp);
        }
        let rel_cargo_tgt = rel_to_tmp.join("rel-cargo-target");
        assert!(!rel_cargo_tgt.is_absolute());
        let from_rel = warm_target_dir_with(&repo, "qm", "nextest", |k| {
            (k == "CARGO_TARGET_DIR").then(|| rel_cargo_tgt.as_os_str().to_os_string())
        })
        .unwrap();
        assert!(from_rel.is_absolute());
        assert!(from_rel.is_dir());
        assert_eq!(
            fs::canonicalize(&from_rel).unwrap(),
            fs::canonicalize(tmp.path().join("rel-cargo-target"))
                .unwrap()
                .join(format!(
                    "{:016x}/qm/nextest",
                    fnv1a_64(canonical_or(&repo).as_os_str().as_encoded_bytes())
                ))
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
            Some(explicit.clone())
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
        let config = tmp.path().join("user");
        fs::create_dir_all(config.join("up")).unwrap();
        let xdg = |key: &str| match key {
            "XDG_CONFIG_HOME" => Some(config.clone().into_os_string()),
            "XDG_DATA_HOME" => Some(xdg_data.clone().into_os_string()),
            _ => None,
        };
        assert_eq!(
            resolve_config_dir_with(xdg, Some(&exe_bin)).unwrap(),
            Some(config.join("up"))
        );
        let all = |key: &str| match key {
            "UP_CONFIG_DIR" => Some(explicit.clone().into_os_string()),
            _ => xdg(key),
        };
        let dirs = config_dirs_with(all, Some(&exe_bin)).unwrap();
        assert_eq!(
            dirs,
            [
                explicit,
                config.join("up"),
                xdg_cfg.clone(),
                exe_cfg.clone()
            ]
        );
        let home = tmp.path().join("home");
        fs::create_dir_all(home.join(".config/up")).unwrap();
        fs::create_dir_all(home.join(".local/share/up/config")).unwrap();
        assert_eq!(
            resolve_config_dir_with(one("HOME", &home), None).unwrap(),
            Some(home.join(".config/up"))
        );
        assert_eq!(
            resolve_config_dir_with(one("XDG_DATA_HOME", &xdg_data), Some(&exe_bin)).unwrap(),
            Some(xdg_cfg.clone())
        );
        assert_eq!(
            resolve_config_dir_with(|_| None, Some(&exe_bin)).unwrap(),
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
            (head, None, Some(true))
        );
        let dirty_out = RunOutcome::from_checks(
            "verify",
            repo.path(),
            vec![],
            vec![],
            Duration::from_millis(1),
        );
        assert!(dirty_out.tree_sha.is_none());
        assert_eq!(dirty_out.dirty, Some(true));
        let human = dirty_out.render_human_stdout(false);
        assert!(human.contains("tree=dirty"));
        assert!(!human.contains("tree=none dirty"));
    }

    #[test]
    fn find_tool_prefers_xdg_up_bin_over_local_bin() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let xdg_up_bin = tmp.path().join("xdg/up/bin");
        let local_bin = home.join(".local/bin");
        fs::create_dir_all(&xdg_up_bin).unwrap();
        fs::create_dir_all(&local_bin).unwrap();

        let preferred = xdg_up_bin.join("up");
        let fallback = local_bin.join("up");
        fs::write(&preferred, "#!/bin/sh\n").unwrap();
        fs::write(&fallback, "#!/bin/sh\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&preferred, fs::Permissions::from_mode(0o755)).unwrap();
            fs::set_permissions(&fallback, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let lookup = |k: &str| match k {
            "HOME" => Some(home.as_os_str().to_os_string()),
            "XDG_DATA_HOME" => Some(tmp.path().join("xdg").into_os_string()),
            _ => None,
        };
        assert_eq!(find_tool_with("up", lookup, None), Some(preferred));
    }

    #[test]
    fn format_cmd_failure_merges_streams_anchors_diagnostics_and_caps() {
        let (first, diag) = format_cmd_failure(
            "   Compiling up-core v0.1.0\n    Finished dev\nerror: test failed, to rerun pass `--lib`\n",
            "test a ... ok\nthread 't' panicked at src/lib.rs:12:\nboom\n",
            "fallback",
        );
        assert_eq!(first, "thread 't' panicked at src/lib.rs:12:");
        assert!(diag.contains("panicked at src/lib.rs:12:"));
        assert!(diag.contains("boom"));
        assert!(!diag.contains("Compiling up-core"));

        let (kani_first, kani_diag) = format_cmd_failure(
            "Running kani\n",
            "Check 1: ok\nVERIFICATION:- FAILED\nFailed Checks: assertion failed\n",
            "fallback",
        );
        assert_eq!(kani_first, "VERIFICATION:- FAILED");
        assert!(kani_diag.contains("Failed Checks: assertion failed"));

        let (fmt_first, fmt_diag) = format_cmd_failure(
            "",
            "Diff in /repo/src/lib.rs at line 3:\n-let x=1;\n+let x = 1;\n",
            "fallback",
        );
        assert!(fmt_first.starts_with("Diff in "));
        assert!(fmt_diag.contains("+let x = 1;"));

        let (lake_first, lake_diag) = format_cmd_failure(
            "error: build failed\n",
            "✔ [1/8] Built A\nfile.lean:42:4: error: type mismatch\n⊢ x = 0\n",
            "lake build failed",
        );
        assert!(lake_first.contains("file.lean:42:4: error:"));
        assert!(lake_diag.contains("⊢ x = 0"));
        assert!(!lake_diag.contains("✔ [1/8] Built A"));

        let (ae_first, ae_diag) = format_cmd_failure(
            "",
            "[INFO] loading\n[Warn] unsupported trait\nbacktrace line 2\n",
            "aeneas failed",
        );
        assert_eq!(ae_first, "[Warn] unsupported trait");
        assert!(ae_diag.contains("backtrace line 2"));

        let mut huge = String::from("file.lean:1:1: error: overflow\n");
        for i in 0..60 {
            let _ = writeln!(huge, "line_{i}: {}", "x".repeat(120));
        }
        let (_, capped) = format_cmd_failure(&huge, "", "fallback");
        assert!(capped.lines().count() <= 40);
        assert!(capped.chars().count() <= 4_000);
        assert!(capped.ends_with("..."));
    }

    #[test]
    fn spawn_io_err_preserves_kind_and_names_program() {
        let mut cmd = Command::new("up-nonexistent-probe-bin");
        let err = run_cmd_capture(&mut cmd).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
        assert!(err.to_string().contains("up-nonexistent-probe-bin"));
    }

    #[test]
    fn checks_outcome_exit_code_precedence_and_schema() {
        let tmp = tempfile::tempdir().unwrap();
        let mk = |errs: Vec<Failure>| {
            RunOutcome::from_checks_no_git("verify", tmp.path(), vec![], errs, Duration::ZERO)
        };

        let pass = mk(vec![]);
        assert_eq!(pass.exit_code, 0);
        assert_eq!(pass.verdict, "PASS");
        assert!(pass.ok);

        let fail = mk(vec![Failure::new("F", "failed")]);
        assert_eq!(fail.exit_code, 1);
        assert_eq!(fail.verdict, "FAIL");
        assert!(!fail.ok);

        let timeout = mk(vec![
            Failure::new("F", "failed"),
            Failure::new("QEMU_TIMEOUT", "timed out").with_exit_code(124),
        ]);
        assert_eq!(timeout.exit_code, 124);
        assert_eq!(timeout.verdict, "TIMEOUT");
        assert!(!timeout.ok);

        let busy = mk(vec![
            Failure::new("F", "failed"),
            Failure::new("QEMU_TIMEOUT", "timed out").with_exit_code(124),
            CliError::busy("SLOT_BUSY", "busy", "up slot --wait").into_failure(),
        ]);
        assert_eq!(busy.exit_code, 75);
        assert_eq!(busy.verdict, "BUSY");
        assert!(!busy.ok);

        let error = mk(vec![
            Failure::new("F", "failed"),
            Failure::new("QEMU_TIMEOUT", "timed out").with_exit_code(124),
            CliError::busy("SLOT_BUSY", "busy", "up slot --wait").into_failure(),
            CliError::missing_tool("kani-driver", "install").into_failure(),
        ]);
        assert_eq!(error.exit_code, 2);
        assert_eq!(error.verdict, "ERROR");
        assert!(!error.ok);

        let parsed: Value = serde_json::from_str(&error.render_json()).unwrap();
        for item in parsed["errors"].as_array().unwrap() {
            assert!(item.get("exit_code").is_none());
        }

        let pt_ok = RunOutcome::passthrough("slot", tmp.path(), 0, Duration::ZERO);
        assert_eq!(pt_ok.verdict, "PASS");
        let pt_fail = RunOutcome::passthrough("slot", tmp.path(), 7, Duration::ZERO);
        assert_eq!(pt_fail.verdict, "FAIL");
        let pt_err = RunOutcome::passthrough("slot", tmp.path(), 2, Duration::ZERO);
        assert_eq!(pt_err.verdict, "ERROR");
        let pt_busy = RunOutcome::passthrough("slot", tmp.path(), 75, Duration::ZERO);
        assert_eq!(pt_busy.verdict, "BUSY");
        let pt_to = RunOutcome::passthrough("slot", tmp.path(), 124, Duration::ZERO);
        assert_eq!(pt_to.verdict, "TIMEOUT");
    }

    #[test]
    fn find_tool_and_rust_tool_pinning() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let xdg = tmp.path().join("xdg");
        let up_bin = xdg.join("up/bin");
        let nanoda_bin_dir = xdg.join("up/toolchains/nanoda/bin");
        let cargo_home = tmp.path().join("cargo-home");
        let cargo_bin = cargo_home.join("bin");
        let elan_home = tmp.path().join("elan-home");
        let elan_bin = elan_home.join("bin");
        let stale_path = home.join(".local/bin");
        for d in [&up_bin, &nanoda_bin_dir, &cargo_bin, &elan_bin, &stale_path] {
            fs::create_dir_all(d).unwrap();
        }
        let mk_exec = |p: &Path| {
            fs::write(p, "#!/bin/sh\n").unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(p, fs::Permissions::from_mode(0o755)).unwrap();
            }
        };
        let pinned_tool = up_bin.join("cargo-nextest");
        let stale_tool = stale_path.join("cargo-nextest");
        let pinned_nanoda = nanoda_bin_dir.join("nanoda_bin");
        let fallback_nanoda = up_bin.join("nanoda_bin");
        let pinned_cargo = cargo_bin.join("cargo");
        let stale_cargo = stale_path.join("cargo");
        let elan_lean = elan_bin.join("lean");
        for p in [
            &pinned_tool,
            &stale_tool,
            &pinned_nanoda,
            &fallback_nanoda,
            &pinned_cargo,
            &stale_cargo,
            &elan_lean,
        ] {
            mk_exec(p);
        }
        let lookup = |k: &str| match k {
            "HOME" => Some(home.as_os_str().to_os_string()),
            "XDG_DATA_HOME" => Some(xdg.as_os_str().to_os_string()),
            "CARGO_HOME" => Some(cargo_home.as_os_str().to_os_string()),
            "ELAN_HOME" => Some(elan_home.as_os_str().to_os_string()),
            "PATH" => Some(stale_path.as_os_str().to_os_string()),
            _ => None,
        };
        assert_eq!(
            find_tool_with("cargo-nextest", lookup, None),
            Some(pinned_tool)
        );
        assert_eq!(
            find_tool_with("nanoda_bin", lookup, None),
            Some(pinned_nanoda)
        );
        assert_eq!(find_tool_with("lean", lookup, None), None);
        assert_eq!(find_rust_tool_with("cargo", lookup), Some(pinned_cargo));

        let home_cargo_bin = home.join(".cargo/bin");
        fs::create_dir_all(&home_cargo_bin).unwrap();
        let home_rustc = home_cargo_bin.join("rustc");
        let stale_rustc = stale_path.join("rustc");
        mk_exec(&home_rustc);
        mk_exec(&stale_rustc);
        let fallback_lookup = |k: &str| match k {
            "HOME" => Some(home.as_os_str().to_os_string()),
            "PATH" => Some(stale_path.as_os_str().to_os_string()),
            _ => None,
        };
        assert_eq!(
            find_rust_tool_with("rustc", fallback_lookup),
            Some(home_rustc)
        );
    }

    #[test]
    fn strip_rust_comments_and_strings_preserves_lines_and_code() {
        let src = "\u{feff}//! let pattern: UUri = \"//*/FFFF/FFFF/FF/8001\".parse()?;\n\
            #[cfg(charon)]\n\
            pub/* nested /* inner */ comment */fn alpha<'a>(c: char) -> &'a str {\n\
                let q1 = '\"';\n\
                let q2 = '\\\"';\n\
                let s1 = \"/* not a comment \\\" \\\\\";\n\
                let s2 = r#\"/* \"//*/\" \"#;\n\
                let r#type = \"multi\\\n\
            line\";\n\
                let _ = (c, q1, q2, s1, s2, r#type);\n\
                \"ok\"\n\
            }\n";
        let clean = strip_rust_comments_and_strings(src);
        let lines: Vec<&str> = clean.lines().collect();
        assert_eq!(lines.len(), 12);
        assert_eq!(lines[0].trim(), "");
        assert_eq!(lines[1].trim(), "#[cfg(charon)]");
        assert!(lines[2].contains("pub fn alpha<'a>"));
        assert!(!lines[2].contains("nested"));
        assert!(!lines[5].contains("not a comment"));
        assert!(!lines[6].contains("//*/"));
        assert!(lines[7].contains("let r#type ="));
        assert!(!lines[8].contains("line"));
        assert!(lines[9].contains("r#type"));
    }

    #[test]
    fn path_with_cargo_bin_orders_tool_then_cargo_then_path() {
        let tmp = tempfile::tempdir().unwrap();
        let tool_dir = tmp.path().join("tool");
        let cargo_home = tmp.path().join("cargo-home");
        let cargo_bin = cargo_home.join("bin");
        let home = tmp.path().join("home");
        let home_cargo_bin = home.join(".cargo/bin");
        let sys_bin = tmp.path().join("sys-bin");
        for d in [&tool_dir, &cargo_bin, &home_cargo_bin, &sys_bin] {
            fs::create_dir_all(d).unwrap();
        }
        let split = |v: OsString| env::split_paths(&v).collect::<Vec<_>>();

        let explicit = path_with_cargo_bin(Some(&tool_dir), &|k| match k {
            "CARGO_HOME" => Some(cargo_home.as_os_str().to_os_string()),
            "HOME" => Some(home.as_os_str().to_os_string()),
            "PATH" => Some(sys_bin.as_os_str().to_os_string()),
            _ => None,
        })
        .unwrap();
        assert_eq!(
            split(explicit),
            vec![tool_dir.clone(), cargo_bin, sys_bin.clone()]
        );

        let fallback = path_with_cargo_bin(Some(&tool_dir), &|k| match k {
            "HOME" => Some(home.as_os_str().to_os_string()),
            "PATH" => Some(sys_bin.as_os_str().to_os_string()),
            _ => None,
        })
        .unwrap();
        assert_eq!(
            split(fallback),
            vec![tool_dir.clone(), home_cargo_bin.clone(), sys_bin.clone()]
        );

        let missing_cargo = tmp.path().join("absent-cargo-home");
        let omitted = path_with_cargo_bin(Some(&tool_dir), &|k| match k {
            "CARGO_HOME" => Some(missing_cargo.as_os_str().to_os_string()),
            "HOME" => Some(home.as_os_str().to_os_string()),
            "PATH" => Some(sys_bin.as_os_str().to_os_string()),
            _ => None,
        })
        .unwrap();
        assert_eq!(split(omitted), vec![tool_dir, sys_bin.clone()]);

        let no_tool = path_with_cargo_bin(None, &|k| match k {
            "HOME" => Some(home.as_os_str().to_os_string()),
            "PATH" => Some(sys_bin.as_os_str().to_os_string()),
            _ => None,
        })
        .unwrap();
        assert_eq!(split(no_tool), vec![home_cargo_bin, sys_bin]);
    }
}
