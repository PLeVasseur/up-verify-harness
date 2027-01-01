// SPDX-License-Identifier: Apache-2.0

//! Standalone 5-ISA bare-metal ELF, call-graph stack bound, and QEMU smoke auditor.

pub mod binary;
pub mod build;
pub mod qemu;
pub mod stack;
pub mod targets;

use std::env;
use std::ffi::OsString;
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus};
use std::time::Instant;

/// One actionable audit, build, configuration, or CLI usage failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure {
    pub code: String,
    pub message: String,
    pub location: Option<String>,
    pub next_cmd: Option<String>,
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

/// Fatal CLI/config/IO error aborting execution early with an explicit exit code.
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

/// Captured output and wall-clock duration of a subprocess run.
#[derive(Debug, Clone)]
pub(crate) struct CmdOutput {
    pub(crate) status: ExitStatus,
    pub(crate) exit_code: i32,
    pub(crate) stdout: String,
    pub(crate) stderr: String,
    pub(crate) duration_ms: u64,
}

impl CmdOutput {
    pub(crate) fn success(&self) -> bool {
        self.status.success()
    }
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

pub(crate) fn spawn_io_err(cmd: &Command, err: io::Error) -> io::Error {
    io::Error::new(
        err.kind(),
        format!(
            "failed to spawn `{}`: {err}",
            cmd.get_program().to_string_lossy()
        ),
    )
}

pub(crate) fn run_cmd_capture(cmd: &mut Command) -> io::Result<CmdOutput> {
    cmd.env_remove("MIMALLOC_PURGE_DELAY");
    let started = Instant::now();
    let output = cmd.output().map_err(|err| spawn_io_err(cmd, err))?;
    Ok(CmdOutput {
        status: output.status,
        exit_code: exit_status_code(output.status),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
    })
}

pub(crate) fn format_cmd_failure(stderr: &str, stdout: &str, fallback: &str) -> (String, String) {
    const NOISE: [&str; 6] = [
        "Compiling ",
        "Checking ",
        "Fresh ",
        "Finished ",
        "Locking ",
        "Updating ",
    ];
    const ANCHORS: [&str; 7] = [
        "error[",
        "error:",
        ": error:",
        "Error:",
        "panicked at",
        "PANIC at ",
        "UP_ELF_SMOKE_FAIL ",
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
    let filtered: Vec<&str> = raw
        .iter()
        .copied()
        .filter(|l| !NOISE.iter().any(|p| l.trim_start().starts_with(p)))
        .collect();
    let lines = if filtered.is_empty() { &raw } else { &filtered };
    let slice = match lines
        .iter()
        .position(|l| ANCHORS.iter().any(|tok| l.contains(tok)))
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

pub(crate) fn canonical_or(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

pub(crate) fn absolutize_path(path: PathBuf) -> PathBuf {
    std::path::absolute(&path).unwrap_or(path)
}

pub(crate) fn fnv1a_64(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf29ce484222325u64, |h, &b| {
        (h ^ u64::from(b)).wrapping_mul(0x100000001b3)
    })
}

pub fn resolve_jobs(cli_jobs: Option<usize>) -> usize {
    let cap = std::thread::available_parallelism()
        .map_or(1, usize::from)
        .max(1);
    let env_pos = |k: &str| {
        env::var(k)
            .ok()
            .and_then(|v| v.trim().parse::<usize>().ok())
            .filter(|&n| n > 0)
    };
    cli_jobs
        .filter(|&n| n > 0)
        .or_else(|| env_pos("CARGO_BUILD_JOBS"))
        .unwrap_or(cap)
        .clamp(1, cap)
}

fn env_path(key: &str) -> Option<PathBuf> {
    env::var_os(key)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    #[cfg(unix)]
    let exec = std::os::unix::fs::PermissionsExt::mode(&meta.permissions()) & 0o111 != 0;
    #[cfg(not(unix))]
    let exec = true;
    meta.is_file() && exec
}

fn search_dirs(prefer_cargo_bin: bool) -> Vec<PathBuf> {
    let home = env_path("HOME");
    let cargo_bin = env_path("CARGO_HOME")
        .or_else(|| home.as_ref().map(|h| h.join(".cargo")))
        .map(|d| d.join("bin"));
    let local_bin =
        env_path("XDG_BIN_HOME").or_else(|| home.as_ref().map(|h| h.join(".local/bin")));
    let mut dirs = Vec::new();
    if prefer_cargo_bin {
        dirs.extend(cargo_bin.clone());
    }
    if let Some(path) = env::var_os("PATH") {
        dirs.extend(env::split_paths(&path));
    }
    if !prefer_cargo_bin {
        dirs.extend(cargo_bin);
    }
    dirs.extend(local_bin);
    dirs.push(PathBuf::from("/usr/bin"));
    dirs
}

pub(crate) fn find_tool(name: &str) -> Option<PathBuf> {
    find_in_dirs(name, false)
}

pub(crate) fn find_rust_tool(name: &str) -> Option<PathBuf> {
    find_in_dirs(name, true)
}

fn find_in_dirs(name: &str, prefer_cargo_bin: bool) -> Option<PathBuf> {
    if name.is_empty() {
        return None;
    }
    let as_path = Path::new(name);
    if as_path.components().count() > 1 {
        return is_executable_file(as_path).then(|| as_path.to_path_buf());
    }
    search_dirs(prefer_cargo_bin)
        .into_iter()
        .map(|d| d.join(name))
        .find(|p| is_executable_file(p))
}

/// Strip Rust comments (`//`, nested `/* */`), strings, raw strings, and quote char literals
/// while preserving `\n` so entry-point detection never matches commented or quoted text.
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

pub(crate) fn env_var_os(key: &str) -> Option<OsString> {
    env::var_os(key)
}
