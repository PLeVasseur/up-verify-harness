// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]

//! `up` CLI core library for `up-verify-harness`.

pub mod boundary;
pub mod cli;
pub mod common;
pub mod elf;
pub mod git_hook;
pub mod proofs;
pub mod registry;
pub mod slot;
pub mod verify;
pub(crate) mod verify_tools;

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use clap::error::ErrorKind;

use crate::cli::{Cli, Command, SUBCOMMANDS};
use crate::common::{CliError, Ctx, RunOutcome};

/// Top-level hints scanned before `clap` parses so `rc=2` errors still honor
/// `--json`, `-q/--quiet`, subcommand context, and explicit `-C/--repo`.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct PrescanHints {
    pub json: bool,
    pub quiet: bool,
    pub subcmd: Option<String>,
    pub repo: Option<PathBuf>,
}

/// Parse raw CLI arguments, dispatch the subcommand, emit output, and return exit code.
pub fn run_from_args<I, T>(args: I) -> i32
where
    I: IntoIterator<Item = T>,
    T: Into<OsString>,
{
    let raw: Vec<OsString> = args.into_iter().map(Into::into).collect();
    let hints = prescan_raw_args(&raw);
    let started = Instant::now();

    match Cli::try_parse_styled(&raw) {
        Ok(cli) => dispatch(cli, started),
        Err(err) => {
            if matches!(
                err.kind(),
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion
            ) {
                let _ = err.print();
                return 0;
            }
            let outcome = build_parse_error_outcome(
                hints.subcmd.as_deref().unwrap_or("up"),
                hints.repo.as_deref(),
                &err,
                started.elapsed(),
            );
            outcome.emit(hints.json, hints.quiet)
        }
    }
}

/// Dispatch a parsed [`Cli`] command and emit its outcome uniformly.
pub fn dispatch(cli: Cli, started: Instant) -> i32 {
    let mut ctx = Ctx::new(cli.repo.clone(), cli.json);
    ctx.quiet = cli.quiet;
    let tool = cli.command.tool_name();
    let is_slot = matches!(cli.command, Command::Slot(_));

    let result = match &cli.command {
        Command::Elf(args) => elf::run(args, &ctx),
        Command::Proofs(args) => proofs::run(args, &ctx),
        Command::Boundary(args) => boundary::run(args, &ctx),
        Command::GitHook(args) => git_hook::run(args, &ctx),
        Command::Slot(args) => slot::run(args, &ctx),
        Command::Verify(args) => verify::run(args, &ctx),
    };

    let outcome = match result {
        Ok(outcome) => outcome,
        Err(err) if is_slot => RunOutcome::from_cli_error_no_git(tool, err, started.elapsed()),
        Err(err) => RunOutcome::from_cli_error(tool, &ctx.repo, err, started.elapsed()),
    };
    outcome.emit(ctx.json, ctx.quiet)
}

/// Pre-scan argv up to `--` so parse errors never misread child arguments.
pub fn prescan_raw_args(raw: &[OsString]) -> PrescanHints {
    let mut hints = PrescanHints::default();
    let mut iter = raw.iter().skip(1).peekable();
    while let Some(arg) = iter.next() {
        let s = arg.to_string_lossy();
        if s == "--" {
            break;
        }
        if s == "--json" {
            hints.json = true;
        } else if s == "-q" || s == "--quiet" {
            hints.quiet = true;
        } else if s == "-C" || s == "--repo" {
            let takes_val = iter
                .peek()
                .is_some_and(|n| !n.to_string_lossy().starts_with('-'));
            if takes_val && let Some(val) = iter.next() {
                hints.repo = Some(PathBuf::from(val));
            }
        } else if let Some(val) = s.strip_prefix("-C").filter(|v| !v.is_empty()) {
            hints.repo = Some(PathBuf::from(val));
        } else if let Some(val) = s.strip_prefix("--repo=").filter(|v| !v.is_empty()) {
            hints.repo = Some(PathBuf::from(val));
        } else if hints.subcmd.is_none() && SUBCOMMANDS.contains(&s.as_ref()) {
            hints.subcmd = Some(s.into_owned());
        }
    }
    hints
}

/// Convert a `clap` parse failure into a uniform `rc=2` [`RunOutcome`] without spawning `git`.
pub fn build_parse_error_outcome(
    tool: &str,
    repo: Option<&Path>,
    err: &clap::Error,
    elapsed: Duration,
) -> RunOutcome {
    let rendered = err.to_string();
    let first = rendered
        .lines()
        .find(|line| !line.trim().is_empty())
        .unwrap_or("invalid command-line arguments")
        .trim();
    let message = first.strip_prefix("error: ").unwrap_or(first);
    let next = if SUBCOMMANDS.contains(&tool) {
        format!("up {tool} --help")
    } else {
        "up --help".to_string()
    };
    let mut outcome =
        RunOutcome::from_cli_error_no_git(tool, CliError::usage(message, next), elapsed);
    if let Some(repo_path) = repo {
        outcome.repo = common::repo_label(repo_path);
    }
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_error_wires_repo_hint_without_git_or_double_up() {
        let err = Cli::try_parse_styled(["up", "boundary", "--nope"]).unwrap_err();
        let tmp = tempfile::tempdir().unwrap();
        let out =
            build_parse_error_outcome("boundary", Some(tmp.path()), &err, Duration::from_millis(1));
        assert_eq!((out.exit_code, out.verdict), (2, "ERROR"));
        assert!(out.repo.is_some() && out.tree_sha.is_none() && out.dirty.is_none());
        assert_eq!(out.next_cmd.as_deref(), Some("up boundary --help"));
        assert!(out.render_human_stdout(false).is_empty());

        let root_err = Cli::try_parse_styled(["up", "--nope"]).unwrap_err();
        let root = build_parse_error_outcome("up", None, &root_err, Duration::from_millis(1));
        assert_eq!(root.repo, None);
        assert!(!root.render_human_stderr().contains("up up"));
    }

    #[test]
    fn prescan_and_run_from_args_honor_double_dash_quiet_and_json() {
        let mk = |xs: &[&str]| xs.iter().copied().map(OsString::from).collect::<Vec<_>>();
        let slot = prescan_raw_args(&mk(&[
            "up", "slot", "--", "echo", "--json", "-q", "-C", "/x",
        ]));
        assert!(!slot.json && !slot.quiet && slot.repo.is_none());
        assert_eq!(slot.subcmd.as_deref(), Some("slot"));

        let full = prescan_raw_args(&mk(&[
            "up",
            "-C",
            "/tmp/up-rust",
            "--json",
            "-q",
            "verify",
            "--bad",
        ]));
        assert!(full.json && full.quiet);
        assert_eq!(full.subcmd.as_deref(), Some("verify"));
        assert_eq!(full.repo, Some(PathBuf::from("/tmp/up-rust")));

        assert_eq!(run_from_args(["up", "--help"]), 0);
        assert_eq!(run_from_args(["up", "--version"]), 0);
        assert_eq!(
            run_from_args(["up", "--json", "-q", "boundary", "--nope"]),
            2
        );
    }
}
