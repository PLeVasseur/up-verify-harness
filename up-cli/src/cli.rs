// SPDX-License-Identifier: Apache-2.0

//! Clean, compact `clap` CLI definition for `up`.

use std::ffi::OsString;
use std::path::PathBuf;

use clap::{
    Arg, ArgAction, Args, Command as ClapCommand, CommandFactory, FromArgMatches, Parser,
    Subcommand,
};

use crate::registry::WorkspaceProfile;

/// Canonical top-level subcommand names shared with argv pre-scanning.
pub const SUBCOMMANDS: [&str; 6] = ["elf", "proofs", "boundary", "git-hook", "slot", "verify"];

const COMPACT_HELP: &str = "{about}\nUsage: {usage}\n\n{all-args}{after-help}";

const HELP_EXAMPLES: &[(&str, &str)] = &[
    (
        "",
        "  up verify --fast\n  up boundary --json\n  up proofs\n  up slot -- up verify\n\nExit codes: 0=PASS, 1=check failed, 2=usage/config/tool, 75=slot busy/low-RAM, 124=timeout\nTip: run `up <subcmd> --help` for full flags, stages, and bare-metal targets.",
    ),
    (
        "elf",
        "  up elf audit --target thumbv7em-none-eabihf --qemu\n  up elf scan target/audit.elf --stack-budget 4096 --json",
    ),
    (
        "elf audit",
        "  up elf audit --crate-dir safety-core/crates/up-core --qemu\n  up elf audit --target all --stack-budget 4096 -j 2 --json\n\nTargets: all | thumbv7em-none-eabihf | armv7r-none-eabihf | armv8r-none-eabihf\n         riscv32imac-unknown-none-elf | aarch64-unknown-none-softfloat",
    ),
    (
        "elf scan",
        "  up elf scan target/audit.elf\n  up elf scan --stack-budget 4096 target/cm4.elf target/rv32.elf --json",
    ),
    (
        "proofs",
        "  up proofs\n  up proofs --update --extract-only\n  up proofs --lake-only --root <MOD>\n  up proofs --spec \"${UP_SPEC_DIR:-${XDG_DATA_HOME:-$HOME/.local/share}/up/current/spec}\" --json",
    ),
    (
        "boundary",
        "  up boundary\n  up boundary --role up-rust --profile dual-workspace --json",
    ),
    (
        "git-hook",
        "  up git-hook commit-msg .git/COMMIT_EDITMSG\n  up git-hook pre-push origin git@github.com:example-org/up-rust.git\n\nNote: core.hooksPath auto-runs pre-commit (staged files only) and commit-msg on git commit.",
    ),
    (
        "git-hook commit-msg",
        "  up git-hook commit-msg .git/COMMIT_EDITMSG\n  up git-hook commit-msg --no-strip --json msg.txt",
    ),
    (
        "git-hook pre-commit",
        "  up git-hook pre-commit\n  up git-hook pre-commit --deny-file deny.txt --json",
    ),
    (
        "git-hook pre-push",
        "  up git-hook pre-push origin git@github.com:example-org/up-rust.git\n  up git-hook pre-push --json origin https://github.com/example-org/up-rust.git",
    ),
    (
        "slot",
        "  up slot -- up verify --fast\n  up slot --slot auto --wait --burst --same-llc-only --mem-max 12 -- cargo test",
    ),
    (
        "verify",
        "  up verify --fast\n  up verify --stage kani -j 2 -- --harness check_roundtrip --exact\n  up verify --stage lean -- --root <MOD>  # scope lake/spec-audit/nanoda\n\nStages: proofs, lean, boundary, elf, kani, fmt, clippy, doc, nextest, deny, hack, machete,\n        check32, miri, asan, tsan, careful, diagnostics\nNotes: elf runs --qemu unless --fast or -- --no-qemu is passed;\n       check32 runs i686/powerpc check (+ live qemu-ppc if ready); miri/careful skip safe no_std.",
    ),
];

fn style_cmd(cmd: ClapCommand, path: &str) -> ClapCommand {
    let mut styled = cmd
        .disable_help_flag(true)
        .disable_help_subcommand(true)
        .max_term_width(100)
        .next_line_help(false)
        .help_template(COMPACT_HELP);
    if let Some((_, body)) = HELP_EXAMPLES.iter().find(|&&(k, _)| k == path) {
        styled = styled.after_help(format!("Examples:\n{body}"));
    }
    styled.mut_subcommands(|sub| {
        let child = if path.is_empty() {
            sub.get_name().to_string()
        } else {
            format!("{path} {}", sub.get_name())
        };
        style_cmd(sub, &child)
    })
}

/// Top-level `up` CLI.
#[derive(Debug, Parser)]
#[command(
    name = "up",
    version = env!("CARGO_PKG_VERSION"),
    about = "uProtocol verification, proof, ELF, boundary, hook, and slot CLI"
)]
pub struct Cli {
    /// Target repository directory.
    #[arg(
        short = 'C',
        long,
        global = true,
        default_value = ".",
        value_name = "DIR",
        display_order = 900
    )]
    pub repo: PathBuf,
    /// Emit one-line flat JSON summary on stdout.
    #[arg(long, global = true, display_order = 901)]
    pub json: bool,
    /// Suppress per-check PASS/SKIP lines in human output.
    #[arg(short = 'q', long, global = true, display_order = 902)]
    pub quiet: bool,
    #[command(subcommand)]
    pub command: Command,
}

impl Cli {
    /// Build the styled `clap` command tree with unified compact `-h`/`--help` output.
    pub fn styled_command() -> ClapCommand {
        style_cmd(Self::command(), "").arg(
            Arg::new("help")
                .short('h')
                .long("help")
                .help("Print help")
                .action(ArgAction::HelpShort)
                .global(true)
                .display_order(999),
        )
    }

    /// Parse raw arguments against the styled command tree.
    pub fn try_parse_styled<I, T>(itr: I) -> Result<Self, clap::Error>
    where
        I: IntoIterator<Item = T>,
        T: Into<OsString> + Clone,
    {
        let mut cmd = Self::styled_command();
        let mut matches = cmd.try_get_matches_from_mut(itr)?;
        Self::from_arg_matches_mut(&mut matches).map_err(|err| err.format(&mut cmd))
    }
}

/// Top-level subcommands (`6` total).
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Build and audit bare-metal ELFs, stack bounds, and optional QEMU smoke.
    Elf(ElfArgs),
    /// Run Charon -> Aeneas -> Lake -> Lean kernel & nanoda proof verification.
    Proofs(ProofsArgs),
    /// Check workspace layout, profile, wire-out isolation, and dependency graph.
    Boundary(BoundaryArgs),
    /// Run delta-only git safety, DCO, commit-style, and secret hooks.
    GitHook(GitHookArgs),
    /// Run a build or verification command inside a resource-pooled slot.
    Slot(SlotArgs),
    /// Run declarative repository verification stages (fast or full pipeline).
    Verify(VerifyArgs),
}

impl Command {
    pub const fn tool_name(&self) -> &'static str {
        match self {
            Self::Elf(_) => "elf",
            Self::Proofs(_) => "proofs",
            Self::Boundary(_) => "boundary",
            Self::GitHook(_) => "git-hook",
            Self::Slot(_) => "slot",
            Self::Verify(_) => "verify",
        }
    }
}

/// Arguments for `up elf`.
#[derive(Debug, Args)]
pub struct ElfArgs {
    #[command(subcommand)]
    pub command: ElfCommand,
}

/// Subcommands for `up elf`.
#[derive(Debug, Subcommand)]
pub enum ElfCommand {
    /// Build bare-metal targets, check ELF/stack invariants, and optionally run QEMU.
    Audit(ElfAuditArgs),
    /// Statically inspect one or more linked bare-metal ELF binaries offline.
    Scan(ElfScanArgs),
}

/// Arguments for `up elf audit`.
#[derive(Debug, Args)]
pub struct ElfAuditArgs {
    /// Bare-metal target triple(s) or `all` (CSV/repeatable, default: all).
    #[arg(long, value_name = "TRIPLE")]
    pub target: Vec<String>,
    /// Override shared Cargo target cache directory for ELF builds.
    #[arg(long, value_name = "DIR")]
    pub target_dir: Option<PathBuf>,
    /// Worst-case stack + IRQ byte budget.
    #[arg(long, default_value_t = 4096, value_name = "BYTES")]
    pub stack_budget: u64,
    /// Execute QEMU semihosting smoke tests (QEMU_EMULATED_ONLY).
    #[arg(long)]
    pub qemu: bool,
    /// Parallel build/audit workers (clamped to available parallelism).
    #[arg(short = 'j', long, value_name = "N")]
    pub jobs: Option<usize>,
    /// Audit one crate directory (defaults to all declared ELF probes).
    #[arg(long, value_name = "DIR")]
    pub crate_dir: Option<PathBuf>,
}

/// Arguments for `up elf scan <ELF...>`.
#[derive(Debug, Args)]
pub struct ElfScanArgs {
    /// Worst-case stack + IRQ byte budget.
    #[arg(long, default_value_t = 4096, value_name = "BYTES")]
    pub stack_budget: u64,
    /// One or more ELF binary paths to audit.
    #[arg(required = true, value_name = "ELF")]
    pub elfs: Vec<PathBuf>,
}

/// Arguments for `up proofs`.
#[derive(Debug, Args)]
pub struct ProofsArgs {
    /// Select one safety-core crate directory instead of the proofs.toml crate list.
    #[arg(long, value_name = "DIR", conflicts_with = "crate_name")]
    pub crate_dir: Option<PathBuf>,
    /// Safety crate name to extract (auto-detected if omitted).
    #[arg(long = "crate-name", alias = "crate", value_name = "NAME")]
    pub crate_name: Option<String>,
    /// Generated Lean module directory under `proofs/` (e.g. `UpCore`).
    #[arg(long = "gen", value_name = "DIR")]
    pub gen_dir: Option<String>,
    /// Root Lean proof module (defaults to `proofs/lakefile.toml` target).
    #[arg(long, value_name = "MOD")]
    pub root: Option<String>,
    /// Path to `up-spec-lean4` checkout or prebuilt `.olean` store.
    #[arg(long, value_name = "DIR")]
    pub spec: Option<PathBuf>,
    /// Overwrite committed Aeneas-generated `.lean` files with fresh output.
    #[arg(long)]
    pub update: bool,
    /// Stop after Charon/LLBC/Aeneas extraction (skip Lake/kernel; dev-only).
    #[arg(long)]
    pub extract_only: bool,
    /// Run Lake build only (skip Charon/Aeneas extraction & kernel replay; dev-only).
    #[arg(long, conflicts_with_all = ["extract_only", "update"])]
    pub lake_only: bool,
    /// Run a cold scratch Lake/Charon build instead of warm caches.
    #[arg(long)]
    pub clean: bool,
    /// Skip independent `nanoda_bin` kernel export replay (dev-only).
    #[arg(long)]
    pub no_nanoda: bool,
    /// Parallel worker threads (clamped to available parallelism).
    #[arg(short = 'j', long, value_name = "N")]
    pub jobs: Option<usize>,
}

/// Arguments for `up boundary`.
#[derive(Debug, Args)]
pub struct BoundaryArgs {
    /// Override repository role name (auto-resolved from profiles/git/dir).
    #[arg(long, value_name = "ROLE")]
    pub role: Option<String>,
    /// Override expected workspace profile.
    #[arg(long, value_enum, value_name = "PROFILE")]
    pub profile: Option<WorkspaceProfile>,
    /// Explicit path to repository profiles JSON (`repo-profiles.json`).
    #[arg(long, value_name = "PATH")]
    pub registry: Option<PathBuf>,
}

/// Arguments for `up git-hook`.
#[derive(Debug, Args)]
pub struct GitHookArgs {
    /// Optional path to a declarative `git-guard.toml` policy file.
    #[arg(long, global = true, value_name = "PATH")]
    pub config: Option<PathBuf>,
    /// Fail closed (`rc=2`) if no `git-guard.toml` policy file is present.
    #[arg(long, global = true)]
    pub require_config: bool,
    /// Optional newline-delimited extra secret/path deny regex file.
    #[arg(long, global = true, value_name = "PATH")]
    pub deny_file: Option<PathBuf>,
    #[command(subcommand)]
    pub command: GitHookCommand,
}

/// Subcommands for `up git-hook`.
#[derive(Debug, Subcommand)]
pub enum GitHookCommand {
    /// Validate a commit message (Conventional Commits, DCO, secrets, policy trailers).
    CommitMsg {
        /// Do not strip `#` comments/scissors (for CI logs).
        #[arg(long, visible_alias = "committed")]
        no_strip: bool,
        /// Path to the commit message file.
        #[arg(value_name = "FILE")]
        file: PathBuf,
    },
    /// Validate staged delta (blob size cap, secrets, home paths, policy guards).
    PreCommit,
    /// Validate outgoing push target and delta commits (org and policy guards).
    PrePush {
        /// Git remote name (e.g. `origin`).
        #[arg(value_name = "REMOTE")]
        remote: String,
        /// Git remote URL being pushed to.
        #[arg(value_name = "URL")]
        url: String,
    },
}

/// Arguments for `up slot`.
#[derive(Debug, Args)]
pub struct SlotArgs {
    /// Optional path to a `pool.toml` host pool configuration file.
    #[arg(long, value_name = "PATH")]
    pub config: Option<PathBuf>,
    /// Slot index (`1..=N`) or choose automatically (`auto`).
    #[arg(long, default_value = "auto", value_name = "SLOT")]
    pub slot: String,
    /// Wait and retry if all eligible slots are busy instead of exiting 75.
    #[arg(long)]
    pub wait: bool,
    /// Acquire additional idle slots when pool contention is low.
    #[arg(long)]
    pub burst: bool,
    /// Keep burst allocations within a single last-level cache (LLC).
    #[arg(long)]
    pub same_llc_only: bool,
    /// Optional cgroup memory ceiling in GiB via `systemd-run --user --scope`.
    #[arg(long, value_name = "GIB")]
    pub mem_max: Option<u64>,
    /// Wall-clock timeout in seconds (exit 124; PGID TERM then KILL).
    #[arg(long, value_name = "SECS")]
    pub timeout: Option<u64>,
    /// Command and arguments to run inside the slot (after `--`).
    #[arg(
        last = true,
        required = true,
        allow_hyphen_values = true,
        value_name = "CMD"
    )]
    pub cmd: Vec<String>,
}

/// Arguments for `up verify`.
#[derive(Debug, Args)]
pub struct VerifyArgs {
    /// Stage(s) to run (comma-separated/repeatable; incl. `asan`, `tsan`).
    #[arg(long, value_delimiter = ',', value_name = "STAGE")]
    pub stage: Vec<String>,
    /// Fast loop (`boundary`, `fmt`, `clippy`, `nextest`, `machete`).
    #[arg(long)]
    pub fast: bool,
    /// ELF target CSV or `all` (default: `all`, env: `UP_ELF_TARGETS`).
    #[arg(long, value_name = "CSV")]
    pub elf_targets: Option<String>,
    /// Parallel stage/build jobs (clamped to available parallelism).
    #[arg(short = 'j', long, value_name = "N")]
    pub jobs: Option<usize>,
    /// Optional output directory for summary artifacts.
    #[arg(long, value_name = "DIR")]
    pub out: Option<PathBuf>,
    /// Extra arguments forwarded to the underlying stage tool (after `--`).
    #[arg(last = true, allow_hyphen_values = true, value_name = "EXTRA")]
    pub extra: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::error::ErrorKind;

    fn render_help(path: &[&str], flag: &str) -> String {
        let mut argv = vec!["up"];
        argv.extend_from_slice(path);
        argv.push(flag);
        let err = Cli::try_parse_styled(argv).expect_err("help must return DisplayHelp");
        assert_eq!(err.kind(), ErrorKind::DisplayHelp);
        err.to_string()
    }

    fn count_examples(help: &str) -> usize {
        help.lines()
            .skip_while(|l| l.trim() != "Examples:")
            .skip(1)
            .take_while(|l| !l.trim().is_empty())
            .filter(|l| l.starts_with("  up "))
            .count()
    }

    #[test]
    fn command_tree_debug_assert_and_subcommand_parity() {
        let cmd = Cli::styled_command();
        cmd.clone().debug_assert();
        let mut actual: Vec<&str> = cmd.get_subcommands().map(ClapCommand::get_name).collect();
        let mut expected = SUBCOMMANDS.to_vec();
        actual.sort_unstable();
        expected.sort_unstable();
        assert_eq!(actual, expected);
    }

    #[test]
    fn help_budget_symmetry_and_examples() {
        let cases: &[(&[&str], usize)] = &[
            (&[], 35),
            (&["elf"], 25),
            (&["elf", "audit"], 25),
            (&["elf", "scan"], 25),
            (&["proofs"], 25),
            (&["boundary"], 25),
            (&["git-hook"], 25),
            (&["git-hook", "commit-msg"], 25),
            (&["git-hook", "pre-commit"], 25),
            (&["git-hook", "pre-push"], 25),
            (&["slot"], 25),
            (&["verify"], 26),
        ];

        for &(path, max_lines) in cases {
            let short = render_help(path, "-h");
            let long = render_help(path, "--help");
            assert_eq!(short, long, "-h and --help differ for `{}`", path.join(" "));
            assert!(!long.contains('\x1b'));
            let lines = long.lines().count();
            assert!(
                lines <= max_lines,
                "`up {}` has {lines} > {max_lines} lines:\n{long}",
                path.join(" ")
            );
            assert!(
                count_examples(&long) >= 2,
                "`up {}` needs >=2 examples:\n{long}",
                path.join(" ")
            );
        }

        let ver = Cli::try_parse_styled(["up", "--version"]).unwrap_err();
        assert_eq!(ver.kind(), ErrorKind::DisplayVersion);
        assert!(ver.to_string().contains(env!("CARGO_PKG_VERSION")));
    }

    #[test]
    fn passthrough_aliases_and_global_flags_parse_cleanly() {
        let slot = Cli::try_parse_styled([
            "up",
            "-q",
            "slot",
            "--config",
            "/tmp/pool.toml",
            "--same-llc-only",
            "--timeout",
            "30",
            "--",
            "cargo",
            "test",
            "",
            "--",
            "--nocapture",
        ])
        .unwrap();
        assert!(slot.quiet);
        let Command::Slot(s) = slot.command else {
            panic!("expected slot command");
        };
        assert_eq!(s.config, Some(PathBuf::from("/tmp/pool.toml")));
        assert!(s.same_llc_only);
        assert_eq!(s.timeout, Some(30));
        assert_eq!(s.cmd, vec!["cargo", "test", "", "--", "--nocapture"]);

        let hook = Cli::try_parse_styled([
            "up",
            "git-hook",
            "--config",
            "/tmp/git-guard.toml",
            "--require-config",
            "pre-commit",
        ])
        .unwrap();
        let Command::GitHook(g) = hook.command else {
            panic!("expected git-hook command");
        };
        assert_eq!(g.config, Some(PathBuf::from("/tmp/git-guard.toml")));
        assert!(g.require_config);

        let proofs =
            Cli::try_parse_styled(["up", "proofs", "--crate", "up-core", "-j", "2"]).unwrap();
        let Command::Proofs(p) = proofs.command else {
            panic!("expected proofs command");
        };
        assert_eq!(p.crate_name.as_deref(), Some("up-core"));
        assert_eq!(p.jobs, Some(2));
        assert!(!p.extract_only);
        assert!(!p.lake_only);

        let proofs_extract =
            Cli::try_parse_styled(["up", "proofs", "--update", "--extract-only"]).unwrap();
        let Command::Proofs(pe) = proofs_extract.command else {
            panic!("expected proofs command");
        };
        assert!(pe.update);
        assert!(pe.extract_only);
        assert!(!pe.lake_only);

        let verify = Cli::try_parse_styled([
            "up",
            "-C",
            "/tmp/r",
            "--json",
            "verify",
            "--stage",
            "boundary,kani",
            "--elf-targets",
            "thumbv7em-none-eabihf,riscv32imac-unknown-none-elf",
            "--",
            "--exact",
        ])
        .unwrap();
        assert_eq!((verify.repo, verify.json), (PathBuf::from("/tmp/r"), true));
        let Command::Verify(v) = verify.command else {
            panic!("expected verify command");
        };
        assert_eq!(v.stage, vec!["boundary", "kani"]);
        assert_eq!(
            v.elf_targets.as_deref(),
            Some("thumbv7em-none-eabihf,riscv32imac-unknown-none-elf")
        );
        assert_eq!(v.extra, vec!["--exact"]);

        for (argv, want_no_strip) in [
            (vec!["up", "git-hook", "commit-msg", "msg.txt"], false),
            (
                vec!["up", "git-hook", "commit-msg", "--no-strip", "msg.txt"],
                true,
            ),
            (
                vec!["up", "git-hook", "commit-msg", "--committed", "msg.txt"],
                true,
            ),
        ] {
            let parsed = Cli::try_parse_styled(argv).unwrap();
            let Command::GitHook(gh) = parsed.command else {
                panic!("expected git-hook command");
            };
            let GitHookCommand::CommitMsg { no_strip, file } = gh.command else {
                panic!("expected commit-msg command");
            };
            assert_eq!((no_strip, file), (want_no_strip, PathBuf::from("msg.txt")));
        }
    }

    #[test]
    fn proofs_lake_only_parsing_and_conflicts() {
        let default_proofs = Cli::try_parse_styled(["up", "proofs"]).unwrap();
        let Command::Proofs(def) = default_proofs.command else {
            panic!("expected proofs command");
        };
        assert!(!def.lake_only);

        let lake_only =
            Cli::try_parse_styled(["up", "proofs", "--lake-only", "--root", "Foo"]).unwrap();
        let Command::Proofs(lo) = lake_only.command else {
            panic!("expected proofs command");
        };
        assert!(lo.lake_only);
        assert!(!lo.extract_only);
        assert!(!lo.update);
        assert_eq!(lo.root.as_deref(), Some("Foo"));

        let conflict_extract =
            Cli::try_parse_styled(["up", "proofs", "--lake-only", "--extract-only"]).unwrap_err();
        assert_eq!(conflict_extract.kind(), ErrorKind::ArgumentConflict);

        let conflict_update =
            Cli::try_parse_styled(["up", "proofs", "--lake-only", "--update"]).unwrap_err();
        assert_eq!(conflict_update.kind(), ErrorKind::ArgumentConflict);
    }
}
