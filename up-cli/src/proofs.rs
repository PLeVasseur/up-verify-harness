// SPDX-License-Identifier: Apache-2.0
//! Thin `up proofs`: soundness guards, Charon/Aeneas extraction, Lake 5.0, `up-lean-check`, Nanoda.
#![forbid(unsafe_code)]

use crate::cli::ProofsArgs;
use crate::common::{
    CheckResult, CliError, Ctx, Failure, RunOutcome, canonical_or, env_path, exe_dir,
    exit_status_code, format_cmd_failure, is_executable_file, os_env, path_with_cargo_bin,
    prepend_path, resolve_jobs, resolve_lean_threads_with, resolve_slot_cap, run_cmd_capture,
    spawn_io_err, strip_rust_comments_and_strings, warm_target_dir,
};
use crate::registry::{Registry, WorkspaceProfile};
use regex::{Regex, RegexBuilder};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::io::{self, BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::LazyLock;
use std::time::{Duration, Instant};
use std::{env, fs, iter::once};
use walkdir::WalkDir;

pub const PINNED_LEAN_TOOLCHAIN: &str = "leanprover/lean4:v4.36.0";
const PINNED_ELAN_SUB: &str = "toolchains/leanprover--lean4---v4.36.0/bin";
const EMBEDDED_SPEC_PIN_JSON: &str = include_str!("../../registry/SPEC_PIN.json");
// REUSE-IgnoreStart
const SPDX_HEADER: &str = "-- SPDX-License-Identifier: Apache-2.0\n";
// REUSE-IgnoreEnd
const AENEAS_SPLIT_FILES: [&str; 3] = ["Types.lean", "Funs.lean", "Clauses.lean"];
const DROP_SYMS: [&str; 4] = ["Drop", "drop_glue", "drop_in_place", "conditional_drop"];
pub(crate) const TIER2_HINT: &str = "${UP_HARNESS_DIR:-../up-verify-harness}/scripts/bootstrap.sh --tier 2 && ${UP_HARNESS_DIR:-../up-verify-harness}/scripts/doctor.sh --full";
const SPEC_HINT: &str =
    "up proofs --spec \"${UP_SPEC_DIR:-${XDG_DATA_HOME:-$HOME/.local/share}/up/current/spec}\"";
const DOC_HINT: &str = "${UP_HARNESS_DIR:-../up-verify-harness}/scripts/doctor.sh --full";
const LOCK_HINT: &str = "cargo +1.88.0 update --manifest-path safety-core/Cargo.toml (or --config 'patch.\"<URL>\".<CRATE>.path=\"<ABS>\"' offline)";
pub(crate) const LEAN_ENV: [(&str, &str); 6] = [
    ("LAKE_CACHE_DIR", ""),
    ("LAKE_NO_CACHE", "1"),
    ("LAKE_ARTIFACT_CACHE", "false"),
    ("LAKE_RESTORE_ARTIFACTS", "false"),
    ("ELAN_AUTO_INSTALL", "0"),
    ("UV_USE_IO_URING", "0"),
];
pub(crate) const LEAN_ENV_SCRUB: [&str; 6] = [
    "CI",
    "MIMALLOC_PURGE_DELAY",
    "LEAN_CC",
    "LEAN_AR",
    "LAKE_OVERRIDE_LEAN",
    "LEAN",
];
pub(crate) type EnvFn<'a> = &'a dyn Fn(&str) -> Option<OsString>;
type FailRes = Result<Vec<Failure>, CliError>;
type KernelOut = Result<(Vec<CheckResult>, Vec<Failure>, Option<Vec<String>>), CliError>;

/// Minimum worker stack size for `nanoda_bin` (128 MiB; verified on all 19,083 spec roots).
pub(crate) const DEFAULT_NANODA_STACK_BYTES: u64 = 134_217_728;

/// Empirically verified 12 lowercase Aeneas-opened shadow names (including `div`).
pub const AENEAS_TIER3_NAMES: [&str; 12] = [
    "ok", "fail", "div", "cont", "done", "lift", "loop", "massert", "panic", "undef", "some",
    "none",
];

// Regexes compiled once with unicode-perl/unicode-case disabled (zero runtime panic).
static IMPL_TRAIT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^impl(?:(?-u:\s)*<.*?>)?(?-u:\s)+(?:(?-u:\w)+::)*((?-u:\w)+)(?:(?-u:\s)*<.*?>)?(?-u:\s)+for(?-u:\b)",
    )
    .expect("re")
});

static RO_STORE_REBUILD_RE: LazyLock<Regex> = LazyLock::new(|| {
    RegexBuilder::new(
        r"\b(?:Building|Built)[ \t]+(?:(UPProtocol)|Aeneas|Mathlib|Batteries|ProofWidgets|proofwidgets/|Aesop|Qq|ImportGraph|Plausible|LeanSearchClient|Cli)\b",
    )
    .unicode(false)
    .build()
    .expect("re")
});

struct Extraction {
    crate_dir: PathBuf,
    crate_name: String,
    gen_dir: String,
    namespace: String,
}

struct ProofTarget {
    extraction: Option<Extraction>,
    root: String,
    non_neutral: bool,
}

struct Plan {
    repo: PathBuf,
    proofs_dir: PathBuf,
    targets: Vec<ProofTarget>,
    multi_crate: bool,
    spec_dir: Option<PathBuf>,
    ro_pkgs: bool,
    jobs: usize,
    cli_jobs: Option<usize>,
    lakefile: toml::Value,
}

impl Plan {
    fn extractions(&self) -> impl Iterator<Item = &Extraction> {
        self.targets
            .iter()
            .filter_map(|target| target.extraction.as_ref())
    }

    fn roots(&self) -> Vec<&str> {
        let mut roots = Vec::new();
        for target in &self.targets {
            if !roots.contains(&target.root.as_str()) {
                roots.push(target.root.as_str());
            }
        }
        roots
    }
}

struct Tools {
    charon: PathBuf,
    aeneas: PathBuf,
    up_lean_check: PathBuf,
    lake: PathBuf,
    nanoda: Option<(PathBuf, PathBuf)>,
    sysroot: Option<PathBuf>,
}

/// Whether to emit 1-line `[RUN]` progress banners on stderr (human non-quiet mode only).
pub(crate) fn should_emit_run_banner(ctx: &Ctx) -> bool {
    !ctx.json && !ctx.quiet
}

/// Entrypoint for `up proofs`.
pub fn run(args: &ProofsArgs, ctx: &Ctx) -> Result<RunOutcome, CliError> {
    let started = Instant::now();
    reject_no_nanoda_in_ci_with(args.no_nanoda, &os_env, "up proofs")?;
    reject_extract_only_in_ci_with(args.extract_only, &os_env, "up proofs")?;
    reject_lake_only_in_ci_with(args.lake_only, &os_env, "up proofs")?;
    let (plan, spec_ext) = build_plan(args, ctx)?;
    let tools = resolve_tools(args, plan.extractions().next().is_some())?;
    let banner = should_emit_run_banner(ctx);
    run_with_tools(args, plan, spec_ext, &tools, started, banner)
}

fn run_with_tools(
    args: &ProofsArgs,
    mut plan: Plan,
    spec_ext: bool,
    tools: &Tools,
    started: Instant,
    banner: bool,
) -> Result<RunOutcome, CliError> {
    let proofs_dir = plan.proofs_dir.clone();
    let ws_root = plan.repo.join("safety-core");
    let prefix = format!(
        "{}/",
        proofs_dir
            .strip_prefix(&plan.repo)
            .unwrap_or(&proofs_dir)
            .display()
    );
    check_lake_symlinks(&proofs_dir, &prefix, "up proofs")?;
    let generated = plan
        .extractions()
        .map(|e| e.gen_dir.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    let roots = plan.roots().join(" ");
    let integration = plan.extractions().next().is_none();
    let (mut checks, mut errors) = (Vec::new(), Vec::new());

    // 1. Preflight: toolchain pin, Cargo.lock, Cargo/Lake parity, UPProtocol/ ban, cfg(charon), spec pin.
    let t = Instant::now();
    let tc = fs::read_to_string(proofs_dir.join("lean-toolchain")).unwrap_or_default();
    if tc.trim() != PINNED_LEAN_TOOLCHAIN {
        let m = format!(
            "{prefix}lean-toolchain={:?}, want {PINNED_LEAN_TOOLCHAIN}",
            tc.trim()
        );
        errors.push(fail("LEAN_TOOLCHAIN_MISMATCH", m).with_next(format!(
            "printf '%s\\n' '{PINNED_LEAN_TOOLCHAIN}' > {prefix}lean-toolchain"
        )));
    }
    if !integration && !ws_root.join("Cargo.lock").is_file() {
        errors.push(
            fail("CARGO_LOCK_MISSING", "missing safety-core/Cargo.lock").with_next(LOCK_HINT),
        );
    }
    check_local_upprotocol_shadow(&proofs_dir, &plan.lakefile, &mut errors);
    for subject in plan.extractions() {
        check_a03(
            &ws_root,
            &proofs_dir,
            &subject.crate_name,
            &plan.lakefile,
            plan.multi_crate.then_some(subject.gen_dir.as_str()),
            &mut errors,
        );
        let src_dir = subject.crate_dir.join("src");
        for e in WalkDir::new(&src_dir).into_iter().flatten() {
            if e.file_type().is_file() && e.path().extension().is_some_and(|x| x == "rs") {
                let rel = e
                    .path()
                    .strip_prefix(&plan.repo)
                    .unwrap_or(e.path())
                    .to_string_lossy();
                check_cfg_charon_source(&rel, &fs::read_to_string(e.path())?, &mut errors);
            }
        }
    }
    let mut spec_rev = None;
    if spec_ext {
        let pin = read_spec_pin(&plan.repo, &os_env)?;
        let sd = resolve_spec_dir_with(args.spec.as_deref(), &plan.repo, Some(&pin), &os_env)
            .ok_or_else(|| {
                CliError::config("SPEC_DIR_MISSING", "external up-spec-lean4 store not found")
                    .with_next(SPEC_HINT)
            })?;
        spec_rev = verify_spec_pin_a02(&sd, &proofs_dir, Some(&pin), &mut errors);
        plan.spec_dir = Some(sd);
    }
    checks.push(stage_check("preflight", t.elapsed(), &errors, "ok"));

    let tmp = tempfile::tempdir()?;
    if args.extract_only {
        let t = Instant::now();
        let ee = run_extract(&plan, tools, tmp.path(), args, plan.jobs)?;
        checks.push(stage_check("extract", t.elapsed(), &ee, &generated));
        checks.push(CheckResult::skip("lake", 0, "SKIP (--extract-only)"));
        checks.push(CheckResult::skip("kernel", 0, "SKIP (--extract-only)"));
        errors.extend(ee);
    } else {
        // 2. Ephemeral Lake 5.0 --packages JSON and warm/clean layout.
        let aeneas_bin = (!tools.aeneas.as_os_str().is_empty()).then_some(tools.aeneas.as_path());
        let (pkgs, ro_pkgs) =
            build_lake_packages_json(&proofs_dir, plan.spec_dir.as_deref(), aeneas_bin, &os_env);
        plan.ro_pkgs = ro_pkgs;
        let pkg_json = tmp.path().join("lake-packages.json");
        fs::write(&pkg_json, pkgs.to_string())?;
        let lake_dir = if args.clean {
            tmp.path().join("proofs")
        } else {
            if !args.update {
                let _ = prune_orphan_lake_artifacts(&proofs_dir)?;
            }
            proofs_dir.clone()
        };

        let lake_ok = if args.lake_only || integration {
            let why = if args.lake_only {
                "SKIP (--lake-only)"
            } else {
                "Lean-only integration proofs"
            };
            checks.push(CheckResult::skip("extract", 0, why));
            let tl = Instant::now();
            let le = run_lake(&plan, tools, &lake_dir, &pkg_json, plan.jobs, banner)?;
            let lake_dur = tl.elapsed();
            checks.push(stage_check("lake", lake_dur, &le, &roots));
            let ok = le.is_empty();
            errors.extend(le);
            ok
        } else {
            // 3. Extract + Lake: serialize for --update or jobs<=1; partition budget when overlapping.
            let ((ee, extract_dur), (le, lake_dur)) = if args.update || plan.jobs <= 1 {
                let te = Instant::now();
                let ee = run_extract(&plan, tools, tmp.path(), args, plan.jobs)?;
                let extract_dur = te.elapsed();
                if !args.clean && args.update {
                    let _ = prune_orphan_lake_artifacts(&proofs_dir)?;
                }
                let tl = Instant::now();
                let le = (!args.update || ee.is_empty())
                    .then(|| run_lake(&plan, tools, &lake_dir, &pkg_json, plan.jobs, banner))
                    .transpose()?;
                let lake_dur = tl.elapsed();
                ((ee, extract_dur), (le, lake_dur))
            } else {
                let (ch_j, lk_j) = (plan.jobs / 2, plan.jobs - plan.jobs / 2);
                let ((er, extract_dur), (lr, lake_dur)) = std::thread::scope(|s| {
                    let eh = s.spawn(|| {
                        let te = Instant::now();
                        let res = run_extract(&plan, tools, tmp.path(), args, ch_j);
                        (res, te.elapsed())
                    });
                    let lh = s.spawn(|| {
                        let tl = Instant::now();
                        let res = run_lake(&plan, tools, &lake_dir, &pkg_json, lk_j, banner);
                        (res, tl.elapsed())
                    });
                    (eh.join().expect("extract"), lh.join().expect("lake"))
                });
                ((er?, extract_dur), (Some(lr?), lake_dur))
            };
            let lake_ok = le.as_ref().is_some_and(Vec::is_empty);
            checks.push(stage_check("extract", extract_dur, &ee, &generated));
            checks.push(match &le {
                Some(e) => stage_check("lake", lake_dur, e, &roots),
                None => CheckResult::skip("lake", 0, "SKIP"),
            });
            errors.extend(ee.into_iter().chain(le.into_iter().flatten()));

            lake_ok
        };
        // Audit each generation prefix independently, even with a shared Lake build.
        if args.lake_only {
            checks.push(CheckResult::skip("kernel", 0, "SKIP (--lake-only)"));
        } else if lake_ok {
            let whole_project =
                args.root.is_none() && args.crate_dir.is_none() && args.crate_name.is_none();
            let check_orphans_in_ulc = whole_project && plan.targets.len() == 1;
            let mut audited_mods: HashSet<String> = HashSet::new();
            let mut all_targets_audited = true;
            for target in &plan.targets {
                let (mut kc, mut ke, target_mods) = run_kernel(
                    &plan,
                    target,
                    tools,
                    &lake_dir,
                    &pkgs,
                    tmp.path(),
                    check_orphans_in_ulc,
                )?;
                if let Some(mods) = target_mods {
                    audited_mods.extend(mods);
                } else {
                    all_targets_audited = false;
                }
                if plan.targets.len() > 1
                    && let Some(subject) = &target.extraction
                {
                    for check in &mut kc {
                        check.id = format!("{}/{}", check.id, subject.crate_name);
                    }
                    for error in &mut ke {
                        error.message = format!("{}: {}", subject.crate_name, error.message);
                    }
                }
                checks.extend(kc);
                errors.extend(ke);
            }
            if whole_project && plan.targets.len() > 1 && all_targets_audited {
                let orphan_errs = check_orphan_lean_files(&proofs_dir, &audited_mods);
                if !orphan_errs.is_empty() {
                    checks.push(stage_check(
                        "lean-orphans",
                        Duration::ZERO,
                        &orphan_errs,
                        "ok",
                    ));
                    errors.extend(orphan_errs);
                }
            }
        } else {
            checks.push(CheckResult::skip("kernel", 0, "SKIP (lake failed)"));
        }
    }
    let mut out = RunOutcome::from_checks("proofs", &plan.repo, checks, errors, started.elapsed())
        .with_meta("root", json!(roots))
        .with_meta("clean", json!(args.clean))
        .with_meta("extract_only", json!(args.extract_only))
        .with_meta("lake_only", json!(args.lake_only))
        .with_meta(
            "nanoda",
            json!(!args.no_nanoda && !args.extract_only && !args.lake_only),
        );
    let names: Vec<_> = plan.extractions().map(|s| &s.crate_name).collect();
    match names.as_slice() {
        [] => out = out.with_meta("integration", json!(true)),
        [name] => out = out.with_meta("crate", json!(name)),
        _ => out = out.with_meta("crates", json!(names)),
    }
    if let Some(sd) = &plan.spec_dir {
        out = out.with_meta("spec_dir", json!(sd.to_string_lossy()));
    }
    if let Some(rev) = spec_rev {
        out = out.with_meta("spec_rev", json!(rev));
    }
    Ok(out)
}

pub(crate) fn project_dir(repo: &Path) -> PathBuf {
    let dir = repo.join("proofs");
    let integration = dir.join("integration");
    if !repo.join("safety-core").exists() && !has_lakefile(&dir) && has_lakefile(&integration) {
        integration
    } else {
        dir
    }
}

pub(crate) fn has_lakefile(dir: &Path) -> bool {
    dir.join("lakefile.toml").is_file() || dir.join("lakefile.lean").is_file()
}

#[derive(Default, Deserialize)]
struct ProofSettings {
    #[serde(alias = "name")]
    crate_name: Option<String>,
    gen_dir: Option<String>,
    namespace: Option<String>,
    root: Option<String>,
    non_neutral: Option<bool>,
}

#[derive(Deserialize)]
struct ProofConfig {
    #[serde(flatten)]
    defaults: ProofSettings,
    #[serde(default)]
    crates: Vec<ProofSettings>,
}

fn build_plan(args: &ProofsArgs, ctx: &Ctx) -> Result<(Plan, bool), CliError> {
    build_plan_with(args, ctx, &os_env)
}

fn build_plan_with(
    args: &ProofsArgs,
    ctx: &Ctx,
    env_lookup: EnvFn<'_>,
) -> Result<(Plan, bool), CliError> {
    let repo = ctx.canonical_repo();
    let (ws_root, proofs_dir) = (repo.join("safety-core"), project_dir(&repo));
    if !proofs_dir.is_dir() {
        return Err(CliError::config(
            "PROOFS_DIR_MISSING",
            format!("missing proofs/ under `{}`", repo.display()),
        )
        .with_next("up -C \"<repo>\" proofs"));
    }
    if proofs_dir.join("lakefile.lean").symlink_metadata().is_ok() {
        return Err(CliError::config(
            "FORBIDDEN_LAKEFILE_LEAN",
            format!(
                "legacy `lakefile.lean` is forbidden in `{}`; use `lakefile.toml`",
                proofs_dir.display()
            ),
        )
        .with_next("migrate lakefile.lean to lakefile.toml and remove lakefile.lean"));
    }
    let lakefile_path = proofs_dir.join("lakefile.toml");
    if !lakefile_path.is_file() {
        return Err(CliError::config(
            "LEAN_MISSING_LAKEFILE",
            format!("missing `{}`", lakefile_path.display()),
        )
        .with_next("add proofs/lakefile.toml"));
    }
    let cfg: ProofConfig =
        toml::from_str(&fs::read_to_string(proofs_dir.join("proofs.toml")).unwrap_or_default())
            .map_err(|e| CliError::config("PROOFS_TOML", e.to_string()).with_next("up proofs"))?;
    let lk: toml::Value =
        toml::from_str(&fs::read_to_string(&lakefile_path).unwrap_or_default())
            .map_err(|e| CliError::config("LAKEFILE_TOML", e.to_string()).with_next("up proofs"))?;
    let spec_ext = args.spec.is_some()
        || lk
            .get("require")
            .and_then(toml::Value::as_array)
            .into_iter()
            .flatten()
            .any(|r| {
                r.get("name")
                    .and_then(toml::Value::as_str)
                    .is_some_and(|n| n.trim_matches(['«', '»']) == "up-spec-lean4")
            })
        || proofs_dir.join(".lake/packages/up-spec-lean4").is_dir();
    let mut found: Vec<(PathBuf, String)> = fs::read_dir(ws_root.join("crates"))
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let v: toml::Value =
                toml::from_str(&fs::read_to_string(e.path().join("Cargo.toml")).ok()?).ok()?;
            Some((
                e.path(),
                v.get("package")?.get("name")?.as_str()?.to_string(),
            ))
        })
        .collect();
    found.sort_by(|a, b| a.1.cmp(&b.1));
    let multi_crate = found.len() > 1;
    let default_roots = lk
        .get("defaultTargets")
        .and_then(toml::Value::as_array)
        .map_or(&[][..], Vec::as_slice);
    // With multiple crates, each target needs its own Lean root module (checked below);
    // a single Lake defaultTarget still applies when auditing a single crate via --crate-dir.
    let default_root = default_roots
        .first()
        .and_then(toml::Value::as_str)
        .filter(|_| !multi_crate || default_roots.len() == 1);
    let repo_role = env_lookup("UP_REPO_ROLE")
        .and_then(|v| v.into_string().ok())
        .filter(|v| !v.trim().is_empty());
    let mut targets = Vec::new();
    if !ws_root.try_exists()?
        && Registry::discover_with(None, &repo, env_lookup, exe_dir().as_deref())?
            .resolve_repo(repo_role.as_deref(), &repo)
            .is_some_and(|r| r.profile() == WorkspaceProfile::QmOnly)
    {
        if args.extract_only
            || args.update
            || args.crate_dir.is_some()
            || args.crate_name.is_some()
            || args.gen_dir.is_some()
            || cfg.defaults.crate_name.is_some()
            || !cfg.crates.is_empty()
        {
            return Err(CliError::usage(
                "integration proofs have no Rust extraction target",
                "up proofs --help",
            ));
        }
        let root = match args.root.clone().or(cfg.defaults.root) {
            Some(explicit) => explicit,
            None if default_roots.len() > 1 => {
                let listed: Vec<&str> = default_roots
                    .iter()
                    .filter_map(toml::Value::as_str)
                    .collect();
                return Err(CliError::config(
                    "AMBIGUOUS_INTEGRATION_ROOT",
                    format!(
                        "lakefile.toml declares multiple defaultTargets ({}); declare a single aggregate defaultTargets root or pass --root <MODULE>",
                        listed.join(", ")
                    ),
                )
                .with_next("up proofs --root <MODULE>"));
            }
            None => default_roots
                .first()
                .and_then(toml::Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .map(str::to_owned)
                .ok_or_else(|| {
                    CliError::config(
                        "PROOFS_ROOT_MISSING",
                        "set a Lake default target or pass --root",
                    )
                })?,
        };
        targets.push(ProofTarget {
            extraction: None,
            root,
            non_neutral: cfg.defaults.non_neutral.unwrap_or(false),
        });
    } else {
        let selected = select_crates(&found, args, &cfg, &repo)?;
        for (dir, name, settings) in selected {
            let extraction = plan_extraction(&proofs_dir, dir, name, settings, args, multi_crate);
            if targets
                .iter()
                .filter_map(|t| t.extraction.as_ref())
                .any(|t| t.gen_dir == extraction.gen_dir)
            {
                return Err(CliError::config(
                    "PROOFS_TOML",
                    "each crate needs a distinct generated directory",
                ));
            }
            let root = args
                .root
                .as_ref()
                .or(settings.root.as_ref())
                .or(cfg.defaults.root.as_ref())
                .cloned()
                .or_else(|| default_root.map(str::to_owned))
                .unwrap_or_else(|| format!("{}AllProofs", extraction.gen_dir));
            if targets.iter().any(|t| t.root == root) {
                return Err(CliError::config(
                    "PROOFS_TOML",
                    format!(
                        "each crate in [[crates]] requires a distinct Lean root module (shared root `{root}` is unsupported)"
                    ),
                )
                .with_next("set a distinct `root` per [[crates]] entry in proofs/proofs.toml or pass --crate-dir"));
            }
            targets.push(ProofTarget {
                root,
                non_neutral: settings
                    .non_neutral
                    .or(cfg.defaults.non_neutral)
                    .unwrap_or(name.contains("wire")),
                extraction: Some(extraction),
            });
        }
    }
    let plan = Plan {
        targets,
        proofs_dir,
        multi_crate,
        spec_dir: None,
        ro_pkgs: false,
        jobs: resolve_jobs(args.jobs).max(1),
        cli_jobs: args.jobs,
        repo,
        lakefile: lk,
    };
    Ok((plan, spec_ext))
}

fn select_crates<'a>(
    found: &'a [(PathBuf, String)],
    args: &ProofsArgs,
    cfg: &'a ProofConfig,
    repo: &Path,
) -> Result<Vec<(&'a Path, &'a str, &'a ProofSettings)>, CliError> {
    let norm = |s: &str| s.replace('_', "-");
    let error = || {
        let names = found.iter().map(|(_, n)| n.as_str()).collect::<Vec<_>>();
        let msg = if names.is_empty() {
            "no crates under safety-core/crates/".into()
        } else {
            format!(
                "select a safety crate with --crate-dir or [[crates]] in proofs/proofs.toml (found: {})",
                names.join(", ")
            )
        };
        CliError::config("CRATE_NOT_FOUND", msg).with_next("up proofs --help")
    };
    let mut configured = Vec::new();
    for settings in &cfg.crates {
        let want = settings
            .crate_name
            .as_deref()
            .ok_or_else(|| CliError::config("PROOFS_TOML", "[[crates]] requires name"))?;
        let (dir, name) = found
            .iter()
            .find(|(_, n)| norm(n) == norm(want))
            .ok_or_else(error)?;
        configured.push((dir.as_path(), name.as_str(), settings));
    }
    let selected = if let Some(d) = &args.crate_dir {
        let path = canonical_or(&repo.join(d));
        found.iter().find(|(dir, _)| dir == &path)
    } else if let Some(want) = &args.crate_name {
        found.iter().find(|(_, n)| norm(n) == norm(want))
    } else if !configured.is_empty() {
        return Ok(configured);
    } else if let Some(want) = &cfg.defaults.crate_name {
        found.iter().find(|(_, n)| norm(n) == norm(want))
    } else if found.len() == 1 {
        found.first()
    } else {
        None
    };
    let (dir, name) = selected.ok_or_else(error)?;
    let settings = configured
        .iter()
        .find(|(d, _, _)| *d == dir)
        .map_or(&cfg.defaults, |s| s.2);
    Ok(vec![(dir, name, settings)])
}

fn plan_extraction(
    proofs_dir: &Path,
    dir: &Path,
    name: &str,
    settings: &ProofSettings,
    args: &ProofsArgs,
    multi_crate: bool,
) -> Extraction {
    let camel: String = name
        .split(['-', '_'])
        .filter_map(|s| {
            let mut chars = s.chars();
            chars.next().map(|c| {
                once(c.to_ascii_uppercase())
                    .chain(chars)
                    .collect::<String>()
            })
        })
        .collect();
    let mut gen_dir = args.gen_dir.clone().or_else(|| settings.gen_dir.clone());
    if !multi_crate && gen_dir.is_none() && !proofs_dir.join(&camel).is_dir() {
        let mut ds: Vec<_> = fs::read_dir(proofs_dir)
            .into_iter()
            .flatten()
            .flatten()
            .filter(|e| e.path().join("Funs.lean").is_file())
            .filter_map(|e| e.file_name().into_string().ok())
            .collect();
        gen_dir = (ds.len() == 1).then(|| ds.remove(0));
    }
    let gen_dir = gen_dir.unwrap_or(camel);
    let funs = fs::read_to_string(proofs_dir.join(&gen_dir).join("Funs.lean")).unwrap_or_default();
    let ns = settings.namespace.clone().or_else(|| {
        funs.lines()
            .find_map(|l| l.trim().strip_prefix("namespace "))?
            .split_whitespace()
            .next()
            .map(str::to_string)
    });
    Extraction {
        crate_dir: dir.to_owned(),
        crate_name: name.to_owned(),
        namespace: ns.unwrap_or_else(|| gen_dir.clone()),
        gen_dir,
    }
}

pub(crate) fn resolve_pinned_lake_and_sysroot() -> Result<(PathBuf, Option<PathBuf>), CliError> {
    let exe = exe_dir();
    let lake = resolve_tool_with("lake", true, &os_env, exe.as_deref())
        .ok_or_else(|| CliError::missing_tool("lake", TIER2_HINT))?;
    let lean = resolve_tool_with("lean", true, &os_env, exe.as_deref());
    let sysroot = env_path(&os_env, "LEAN_SYSROOT")
        .filter(|p| p.join("lib/lean").is_dir())
        .or_else(|| {
            lean.as_deref()
                .into_iter()
                .chain(once(lake.as_path()))
                .find_map(|b| {
                    let r = canonical_or(b).parent()?.parent()?.to_path_buf();
                    r.join("lib/lean/Init.olean").is_file().then_some(r)
                })
        });
    Ok((lake, sysroot))
}

fn resolve_tools(args: &ProofsArgs, extract: bool) -> Result<Tools, CliError> {
    let exe = exe_dir();
    let req = |n, lean| {
        resolve_tool_with(n, lean, &os_env, exe.as_deref())
            .ok_or_else(|| CliError::missing_tool(n, TIER2_HINT))
    };
    if args.lake_only {
        let (lake, sysroot) = resolve_pinned_lake_and_sysroot()?;
        let _ = req("lean", true)?;
        let aeneas =
            resolve_tool_with("aeneas", false, &os_env, exe.as_deref()).unwrap_or_default();
        return Ok(Tools {
            charon: PathBuf::new(),
            aeneas,
            up_lean_check: PathBuf::new(),
            lake,
            nanoda: None,
            sysroot,
        });
    }
    let (charon, aeneas) = if extract {
        (req("charon", false)?, req("aeneas", false)?)
    } else {
        (PathBuf::new(), PathBuf::new())
    };
    if args.extract_only {
        return Ok(Tools {
            charon,
            aeneas,
            up_lean_check: PathBuf::new(),
            lake: PathBuf::new(),
            nanoda: None,
            sysroot: None,
        });
    }
    let (lake, sysroot) = resolve_pinned_lake_and_sysroot()?;
    let _ = req("lean", true)?;
    let nanoda = if args.no_nanoda {
        None
    } else {
        Some((req("leanexport", true)?, req("nanoda_bin", true)?))
    };
    Ok(Tools {
        charon,
        aeneas,
        up_lean_check: req("up-lean-check", false)?,
        lake,
        nanoda,
        sysroot,
    })
}

pub(crate) fn resolve_tool_with(
    bin: &str,
    lean: bool,
    env: EnvFn<'_>,
    exe: Option<&Path>,
) -> Option<PathBuf> {
    let mut dirs = Vec::new();
    let elan =
        env_path(env, "ELAN_HOME").or_else(|| env_path(env, "HOME").map(|h| h.join(".elan")));
    let is_nanoda = bin == "nanoda_bin";
    if lean && !is_nanoda {
        dirs.extend(elan.as_ref().map(|e| e.join(PINNED_ELAN_SUB)));
    }
    if let Some(ud) = xdg_up(env, "XDG_DATA_HOME", ".local/share") {
        if is_nanoda {
            dirs.extend([
                ud.join("toolchains/nanoda/bin"),
                ud.join("toolchains/nanoda"),
                ud.join("bin"),
                ud.join("toolchains/up/bin"),
            ]);
        } else {
            dirs.extend([ud.join("toolchains/up/bin"), ud.join("bin")]);
            if !lean {
                dirs.extend([
                    ud.join("toolchains/aeneas"),
                    ud.join("toolchains/up-lean-check"),
                ]);
            }
        }
    }
    dirs.extend(exe.map(Path::to_path_buf));
    dirs.extend(
        env_path(env, "XDG_BIN_HOME")
            .or_else(|| env_path(env, "HOME").map(|h| h.join(".local/bin"))),
    );
    let shim = elan.as_ref().map(|e| e.join("bin"));
    for d in env("PATH").iter().flat_map(env::split_paths) {
        let s = d.to_string_lossy();
        let bad_tc = s.contains("leanprover--lean4---") && !s.contains("v4.36.0");
        let is_shim = d.ends_with(".elan/bin") || shim.as_deref() == Some(d.as_path());
        if is_nanoda {
            if !is_shim {
                dirs.push(d);
            }
        } else if !(lean && (is_shim || bad_tc)) {
            dirs.push(d);
        }
    }
    if is_nanoda {
        dirs.extend(elan.as_ref().map(|e| e.join(PINNED_ELAN_SUB)));
    }
    dirs.into_iter()
        .map(|d| d.join(bin))
        .find(|p| is_executable_file(p))
}

fn spec_pin_err(label: &str, msg: String, next: &str) -> CliError {
    CliError::config("A02_SPEC_PIN_INVALID", msg)
        .at(label)
        .with_next(next)
}

fn parse_spec_pin_json(raw: &str, label: &str, next: &str) -> Result<String, CliError> {
    let v: Value = serde_json::from_str(raw).map_err(|e| {
        spec_pin_err(
            label,
            format!("failed to parse spec pin `{label}`: {e}"),
            next,
        )
    })?;
    v["commit"]
        .as_str()
        .or_else(|| v["spec_pin"]["commit"].as_str())
        .map(str::trim)
        .filter(|c| is_hex_rev(c))
        .map(str::to_ascii_lowercase)
        .ok_or_else(|| {
            spec_pin_err(
                label,
                format!("spec pin `{label}` missing valid hex `commit`"),
                next,
            )
        })
}

fn load_spec_pin_file(path: &Path, next: &str) -> Result<String, CliError> {
    let label = path.display().to_string();
    let raw = fs::read_to_string(path).map_err(|e| {
        spec_pin_err(
            &label,
            format!("failed to read spec pin `{label}`: {e}"),
            next,
        )
    })?;
    parse_spec_pin_json(&raw, &label, next)
}

fn read_spec_pin(repo: &Path, env: EnvFn<'_>) -> Result<String, CliError> {
    if let Some(explicit) = env_path(env, "UP_SPEC_PIN") {
        return load_spec_pin_file(&explicit, "env -u UP_SPEC_PIN up proofs");
    }
    let mut candidates = vec![project_dir(repo).join("SPEC_PIN.json")];
    if candidates[0] != repo.join("proofs/SPEC_PIN.json") {
        candidates.push(repo.join("proofs/SPEC_PIN.json"));
    }
    if let Some(xdg) = xdg_up(env, "XDG_DATA_HOME", ".local/share") {
        candidates.push(xdg.join("registry/SPEC_PIN.json"));
    }
    if let Some(parent) = repo.parent() {
        candidates.push(parent.join("up-verify-harness/registry/SPEC_PIN.json"));
    }
    for path in candidates {
        if fs::symlink_metadata(&path).is_ok() {
            return load_spec_pin_file(&path, SPEC_HINT);
        }
    }
    parse_spec_pin_json(
        EMBEDDED_SPEC_PIN_JSON,
        "<embedded registry/SPEC_PIN.json>",
        SPEC_HINT,
    )
}

fn resolve_spec_dir_with(
    explicit: Option<&Path>,
    repo: &Path,
    pin: Option<&str>,
    env: EnvFn<'_>,
) -> Option<PathBuf> {
    if let Some(p) = explicit {
        if p.is_dir() {
            return Some(canonical_or(p));
        }
        let r = repo.join(p);
        return (p.is_relative() && r.is_dir()).then(|| canonical_or(&r));
    }
    if let Some(p) = env_path(env, "UP_SPEC_DIR") {
        return p.is_dir().then(|| canonical_or(&p));
    }
    let (xd, xc) = (
        xdg_up(env, "XDG_DATA_HOME", ".local/share"),
        xdg_up(env, "XDG_CACHE_HOME", ".cache"),
    );
    let mut cs = Vec::new();
    if let Some(s12) = pin.filter(|c| is_hex_rev(c)).map(|c| &c[..12]) {
        let nm = format!("spec-{s12}");
        cs.extend(xd.as_ref().map(|d| d.join(&nm)));
        cs.extend(xc.as_ref().map(|d| d.join(&nm)));
    }
    cs.extend(xd.map(|d| d.join("current/spec")));
    cs.extend(repo.parent().map(|p| p.join("up-spec-lean4")));
    cs.push(project_dir(repo).join(".lake/packages/up-spec-lean4"));
    cs.into_iter()
        .find(|p| p.is_dir())
        .map(|p| canonical_or(&p))
}

fn build_lake_packages_json(
    d: &Path,
    s: Option<&Path>,
    a: Option<&Path>,
    e: EnvFn<'_>,
) -> (Value, bool) {
    let (mut pkgs, mut seen) = (Vec::new(), HashSet::new());
    let mut add = |raw: &str, dir: &Path, inh: bool| -> bool {
        let k = raw.trim_matches(['«', '»']);
        if !dir.is_dir() || !seen.insert(k.to_string()) {
            return false;
        }
        let c = canonical_or(dir);
        let name = if k.contains('-') {
            format!("«{k}»")
        } else {
            k.into()
        };
        let cfg = if c.join("lakefile.toml").is_file() {
            "lakefile.toml"
        } else {
            "lakefile.lean"
        };
        pkgs.push(json!({
            "type": "path",
            "name": name,
            "scope": "",
            "inherited": inh,
            "configFile": cfg,
            "manifestFile": "lake-manifest.json",
            "dir": c.to_string_lossy(),
            "copy": false,
        }));
        true
    };
    if let Some(sp) = s {
        add("up-spec-lean4", sp, false);
    }
    let (du, cu) = (
        xdg_up(e, "XDG_DATA_HOME", ".local/share"),
        xdg_up(e, "XDG_CACHE_HOME", ".cache"),
    );
    let mut ro = false;
    if let Some(ad) = env_path(e, "UP_AENEAS_LEAN_DIR") {
        ro |= add("aeneas", &ad, false);
    }
    if let Some(u) = &du {
        ro |= add("aeneas", &u.join("toolchains/aeneas/backends/lean"), false);
        ro |= add("aeneas", &u.join("lean-packages-v4.36.0/aeneas"), false);
    }
    if let Some(b) = a.map(canonical_or) {
        for anc in b.ancestors().skip(1).take(3) {
            add("aeneas", &anc.join("backends/lean"), false);
        }
    }
    let roots = [
        (env_path(e, "UP_LAKE_PACKAGES_DIR"), true),
        (du.map(|u| u.join("lean-packages-v4.36.0")), true),
        (cu.map(|u| u.join("lean-packages-v4.36.0")), true),
        (Some(d.join(".lake/packages")), false),
    ];
    for (root, is_ro) in roots {
        let Some(r) = root else { continue };
        let mut ents: Vec<_> = fs::read_dir(&r)
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|ent| {
                let n = ent.file_name().into_string().ok()?;
                (!n.starts_with('.')).then(|| (n, ent.path()))
            })
            .collect();
        ents.sort_by(|x, y| x.0.cmp(&y.0));
        for (n, p) in ents {
            ro |= add(&n, &p, n != "aeneas") && is_ro;
        }
    }
    (json!({ "schemaVersion": "1.3.0", "packages": pkgs }), ro)
}

// CI, symlink, spec-pin, Cargo/Lake parity, and soundness guards.
fn reject_ci_dev_flag_with(
    enabled: bool,
    code: &str,
    flag: &str,
    env: EnvFn<'_>,
    next: &str,
) -> Result<(), CliError> {
    let is_ci_enabled = |k: &str| {
        env(k).is_some_and(|v| {
            let s = v.to_string_lossy();
            !matches!(
                s.trim().to_ascii_lowercase().as_str(),
                "" | "0" | "false" | "no" | "off"
            )
        })
    };
    if enabled && (is_ci_enabled("CI") || is_ci_enabled("GITHUB_ACTIONS")) {
        return Err(CliError::config(
            code,
            format!("`{flag}` is forbidden when CI or GITHUB_ACTIONS is enabled"),
        )
        .with_next(next));
    }
    Ok(())
}

pub(crate) fn reject_no_nanoda_in_ci_with(
    no_nanoda: bool,
    env: EnvFn<'_>,
    next: &str,
) -> Result<(), CliError> {
    reject_ci_dev_flag_with(no_nanoda, "NANODA_REQUIRED_IN_CI", "--no-nanoda", env, next)
}

pub(crate) fn reject_extract_only_in_ci_with(
    extract_only: bool,
    env: EnvFn<'_>,
    next: &str,
) -> Result<(), CliError> {
    reject_ci_dev_flag_with(
        extract_only,
        "EXTRACT_ONLY_FORBIDDEN_IN_CI",
        "--extract-only",
        env,
        next,
    )
}

pub(crate) fn reject_lake_only_in_ci_with(
    lake_only: bool,
    env: EnvFn<'_>,
    next: &str,
) -> Result<(), CliError> {
    reject_ci_dev_flag_with(
        lake_only,
        "LAKE_ONLY_FORBIDDEN_IN_CI",
        "--lake-only",
        env,
        next,
    )
}

pub(crate) fn check_lake_symlinks(dir: &Path, prefix: &str, retry: &str) -> Result<(), CliError> {
    for rel in [".lake", ".lake/packages"] {
        if fs::symlink_metadata(dir.join(rel)).is_ok_and(|m| m.file_type().is_symlink()) {
            let next = if prefix.is_empty() && rel == ".lake/packages" {
                "unlink .lake/packages && cp -a \"${UP_LAKE_PACKAGES_DIR:-$HOME/.local/share/up/lean-packages-v4.36.0}\" .lake/packages".to_string()
            } else {
                format!("unlink {prefix}{rel} && {retry}")
            };
            return Err(CliError::config(
                "LAKE_SYMLINK_FORBIDDEN",
                format!("`{prefix}{rel}` must not be a symlink"),
            )
            .with_next(next));
        }
    }
    Ok(())
}

fn verify_spec_pin_a02(
    spec_dir: &Path,
    proofs_dir: &Path,
    pin: Option<&str>,
    errors: &mut Vec<Failure>,
) -> Option<String> {
    let actual = if spec_dir.join(".git").exists() {
        let mut c = Command::new("git");
        c.args(["--no-optional-locks", "-C"])
            .arg(spec_dir)
            .args(["rev-parse", "HEAD"])
            .env("GIT_TERMINAL_PROMPT", "0");
        run_cmd_capture(&mut c)
            .ok()
            .filter(|o| o.success() && is_hex_rev(o.stdout.trim()))
            .map(|o| o.stdout.trim().to_ascii_lowercase())
    } else {
        load_spec_pin_file(&spec_dir.join("SPEC_PIN.json"), SPEC_HINT)
            .ok()
            .or_else(|| load_spec_pin_file(&spec_dir.join("SPEC_SEAL.json"), SPEC_HINT).ok())
            .or_else(|| {
                [canonical_or(spec_dir), spec_dir.to_path_buf()]
                    .into_iter()
                    .find_map(|p| {
                        let r = p.file_name()?.to_str()?.strip_prefix("spec-")?;
                        is_hex_rev(r).then(|| r.to_ascii_lowercase())
                    })
            })
    };
    let Some(pin) = pin.map(str::trim).filter(|p| is_hex_rev(p)) else {
        errors.push(
            fail(
                "A02_SPEC_PIN_MISSING",
                "missing or invalid spec pin commit (refusing to skip spec pin check)",
            )
            .with_next(SPEC_HINT),
        );
        return actual;
    };
    let pin_lc = pin.to_ascii_lowercase();
    let eq = |a: &str, b: &str| {
        a.len() >= 12 && b.len() >= 12 && (a == b || a.starts_with(b) || b.starts_with(a))
    };
    if !actual.as_deref().is_some_and(|a| eq(a, &pin_lc)) {
        errors.push(
            fail(
                "A02_SPEC_PIN_MISMATCH",
                format!(
                    "spec `{}` != pin `{pin_lc}`",
                    actual.as_deref().unwrap_or("unknown")
                ),
            )
            .with_next(SPEC_HINT),
        );
    }
    if let Ok(raw) = fs::read_to_string(proofs_dir.join("lake-manifest.json"))
        && let Ok(lm) = serde_json::from_str::<Value>(&raw)
    {
        for pkg in arr(&lm["packages"]) {
            let n = pkg["name"].as_str().unwrap_or("").trim_matches(['«', '»']);
            if n == "up-spec-lean4"
                && let Some(r) = pkg["rev"].as_str().map(str::trim).filter(|r| is_hex_rev(r))
                && !eq(&r.to_ascii_lowercase(), &pin_lc)
            {
                errors.push(
                    fail(
                        "A02_SPEC_PIN_MISMATCH",
                        format!("lake-manifest up-spec-lean4 rev `{r}` != pin `{pin_lc}`"),
                    )
                    .with_next(SPEC_HINT),
                );
            }
        }
    }
    actual
}

fn check_a03(
    ws: &Path,
    proofs: &Path,
    krate: &str,
    lk: &toml::Value,
    shared_gen: Option<&str>,
    errors: &mut Vec<Failure>,
) {
    let norm = |s: &str| {
        s.trim_matches(['«', '»'])
            .replace('_', "-")
            .to_ascii_lowercase()
    };
    let (cn, lname) = (norm(krate), lk.get("name").and_then(toml::Value::as_str));
    if let Some(raw) = lname {
        let ln = norm(raw);
        let shared = shared_gen.is_some_and(|gen_dir| {
            lk.get("lean_lib")
                .and_then(toml::Value::as_array)
                .is_some_and(|libs| {
                    libs.iter()
                        .any(|lib| lib.get("name").and_then(toml::Value::as_str) == Some(gen_dir))
                })
        });
        if ln != cn && !ln.starts_with(&format!("{cn}-")) && !shared {
            errors.push(fail(
                "A03_CARGO_LAKE_PARITY",
                format!("lakefile `{raw}` != Cargo crate `{krate}`"),
            ));
        }
    }
    if let Ok(raw) = fs::read_to_string(ws.join("Cargo.lock"))
        && let Ok(lock) = toml::from_str::<toml::Value>(&raw)
        && let Some(pkgs) = lock.get("package").and_then(toml::Value::as_array)
        && !pkgs.iter().any(|p| {
            p.get("name")
                .and_then(toml::Value::as_str)
                .is_some_and(|n| norm(n) == cn)
        })
    {
        errors.push(
            fail(
                "A03_CARGO_LAKE_PARITY",
                format!("Cargo.lock missing `{krate}`"),
            )
            .with_next(LOCK_HINT),
        );
    }
    if let Ok(raw) = fs::read_to_string(proofs.join("lake-manifest.json"))
        && let Ok(lm) = serde_json::from_str::<Value>(&raw)
        && let (Some(mn), Some(ln)) = (lm["name"].as_str(), lname)
        && norm(mn) != norm(ln)
    {
        errors.push(fail(
            "A03_CARGO_LAKE_PARITY",
            format!("lake-manifest `{mn}` != `{ln}`"),
        ));
    }
}

fn check_local_upprotocol_shadow(
    proofs_dir: &Path,
    lakefile: &toml::Value,
    errors: &mut Vec<Failure>,
) {
    for rel in ["UPProtocol", "UPProtocol.lean"] {
        if fs::symlink_metadata(proofs_dir.join(rel)).is_ok() {
            let m = format!("local proofs/{rel} shadows external up-spec-lean4");
            errors.push(
                fail("FORBIDDEN_LOCAL_UPPROTOCOL", m).with_next(format!("git rm -r proofs/{rel}")),
            );
        }
    }
    let has_shadow_lib = lakefile
        .get("lean_lib")
        .and_then(toml::Value::as_array)
        .into_iter()
        .flatten()
        .any(|lib| {
            lib.get("name")
                .and_then(toml::Value::as_str)
                .is_some_and(|n| n.trim_matches(['«', '»']) == "UPProtocol")
        });
    if has_shadow_lib {
        errors.push(
            fail(
                "FORBIDDEN_LOCAL_UPPROTOCOL",
                "proofs/lakefile.toml declares local [[lean_lib]] `UPProtocol`",
            )
            .with_next("remove [[lean_lib]] name = \"UPProtocol\" from proofs/lakefile.toml"),
        );
    }
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn has_ascii_word(hay: &str, word: &str) -> bool {
    let b = hay.as_bytes();
    hay.match_indices(word).any(|(s, _)| {
        let e = s + word.len();
        (s == 0 || !is_ident_byte(b[s - 1])) && (e == b.len() || !is_ident_byte(b[e]))
    })
}

fn skip_ws(b: &[u8], mut i: usize) -> usize {
    while i < b.len() && b[i].is_ascii_whitespace() {
        i += 1;
    }
    i
}

fn skip_char_literal(b: &[u8], i: usize) -> Option<usize> {
    if b.get(i) != Some(&b'\'') {
        return None;
    }
    match b.get(i + 1) {
        Some(&b'\\') => {
            let mut j = (i + 3).min(b.len());
            let limit = (i + 16).min(b.len());
            while j < limit {
                if b[j] == b'\'' {
                    return Some(j + 1);
                }
                if b[j] == b'\n' {
                    return None;
                }
                j += 1;
            }
            None
        }
        Some(&c) if c != b'\'' && c != b'\n' && b.get(i + 2) == Some(&b'\'') => Some(i + 3),
        _ => None,
    }
}

fn find_matching_delim(b: &[u8], open: usize) -> Option<usize> {
    let close = match *b.get(open)? {
        b'(' => b')',
        b'[' => b']',
        b'{' => b'}',
        _ => return None,
    };
    let mut stack = vec![close];
    let mut i = open + 1;
    while i < b.len() {
        if let Some(next) = skip_char_literal(b, i) {
            i = next;
            continue;
        }
        match b[i] {
            b'(' => stack.push(b')'),
            b'[' => stack.push(b']'),
            b'{' => stack.push(b'}'),
            c @ (b')' | b']' | b'}') => {
                if stack.pop() != Some(c) {
                    return None;
                }
                if stack.is_empty() {
                    return Some(i);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn split_top_level_commas(s: &str) -> Option<Vec<&str>> {
    let b = s.as_bytes();
    let mut parts = Vec::new();
    let mut stack = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    while i < b.len() {
        if let Some(next) = skip_char_literal(b, i) {
            i = next;
            continue;
        }
        match b[i] {
            b'(' => stack.push(b')'),
            b'[' => stack.push(b']'),
            b'{' => stack.push(b'}'),
            c @ (b')' | b']' | b'}') => {
                if stack.pop() != Some(c) {
                    return None;
                }
            }
            b',' if stack.is_empty() => {
                parts.push(&s[start..i]);
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    if !stack.is_empty() {
        return None;
    }
    parts.push(&s[start..]);
    Some(parts)
}

fn cfg_attr_kind(head: &str) -> Option<&'static str> {
    let compact: String = head.split_whitespace().collect();
    let path = compact.strip_prefix("::").unwrap_or(&compact);
    let mut last = None;
    for seg in path.split("::") {
        let ident = seg.strip_prefix("r#").unwrap_or(seg);
        if ident.is_empty() || !ident.bytes().all(is_ident_byte) {
            return None;
        }
        last = Some(ident);
    }
    match last? {
        "cfg" => Some("cfg"),
        "cfg_attr" => Some("cfg_attr"),
        _ => None,
    }
}

fn is_allowed_cfg_attr_item(item: &str, is_inner: bool) -> bool {
    let t = item.trim();
    if t.is_empty() {
        return false;
    }
    if !is_inner && t == "default" {
        return true;
    }
    let Some(open) = t.find('(') else {
        return false;
    };
    let head = t[..open].trim();
    let ok_name = if is_inner {
        matches!(head, "deny" | "allow" | "expect" | "warn")
    } else {
        matches!(head, "derive" | "deny" | "allow" | "expect" | "warn")
    };
    if !ok_name {
        return false;
    }
    let Some(close) = find_matching_delim(t.as_bytes(), open) else {
        return false;
    };
    t[close + 1..].trim().is_empty()
}

fn is_allowed_cfg_attr_args(inner_args: &str, is_inner: bool) -> bool {
    let Some(mut parts) = split_top_level_commas(inner_args) else {
        return false;
    };
    if parts.len() > 2 && parts.last().is_some_and(|p| p.trim().is_empty()) {
        parts.pop();
    }
    if parts.len() < 2 {
        return false;
    }
    let pred: String = parts[0].split_whitespace().collect();
    if pred != "not(charon)" {
        return false;
    }
    parts[1..]
        .iter()
        .all(|item| is_allowed_cfg_attr_item(item, is_inner))
}

fn next_item_header(clean: &str, mut pos: usize) -> String {
    let b = clean.as_bytes();
    loop {
        pos = skip_ws(b, pos);
        if b.get(pos) == Some(&b'#') {
            let after_hash = skip_ws(b, pos + 1);
            if b.get(after_hash) == Some(&b'[')
                && let Some(close) = find_matching_delim(b, after_hash)
            {
                pos = close + 1;
                continue;
            }
        }
        break;
    }
    let mut end = pos;
    let mut depth = 0usize;
    while end < b.len() {
        if let Some(next) = skip_char_literal(b, end) {
            end = next;
            continue;
        }
        match b[end] {
            b'(' | b'[' => depth += 1,
            b')' | b']' => depth = depth.saturating_sub(1),
            b'{' | b';' if depth == 0 => break,
            _ => {}
        }
        end += 1;
    }
    clean[pos..end]
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn check_cfg_charon_source(rel: &str, src: &str, errors: &mut Vec<Failure>) {
    const COLD: &str =
        " Display Debug Error Hash PartialOrd Ord Default Write LowerHex UpperHex PartialEq Eq ";
    let clean = strip_rust_comments_and_strings(src);
    let b = clean.as_bytes();
    let mut line = 1usize;
    let mut i = 0usize;
    while i < b.len() {
        if b[i] == b'\n' {
            line += 1;
            i += 1;
            continue;
        }
        if let Some(next) = skip_char_literal(b, i) {
            i = next;
            continue;
        }
        if b[i] == b'c'
            && clean[i..].starts_with("cfg")
            && (i == 0 || !is_ident_byte(b[i - 1]))
            && !b.get(i + 3).is_some_and(|&c| is_ident_byte(c))
        {
            let bang = skip_ws(b, i + 3);
            if b.get(bang) == Some(&b'!') {
                let open = skip_ws(b, bang + 1);
                if matches!(b.get(open), Some(b'(' | b'[' | b'{')) {
                    let close = find_matching_delim(b, open).unwrap_or(b.len());
                    if has_ascii_word(&clean[open + 1..close], "charon") {
                        let loc = format!("{rel}:{line}");
                        errors.push(fail("CHARON_CFG_MACRO_FORBIDDEN", "cfg!(charon)").at(&loc));
                    }
                }
            }
            i += 1;
            continue;
        }
        if b[i] == b'#' {
            let after_hash = skip_ws(b, i + 1);
            let (is_inner, open_bracket) = if b.get(after_hash) == Some(&b'!') {
                (true, skip_ws(b, after_hash + 1))
            } else {
                (false, after_hash)
            };
            if b.get(open_bracket) == Some(&b'[') {
                let close_bracket = find_matching_delim(b, open_bracket).unwrap_or(b.len());
                let attr_body = clean[open_bracket + 1..close_bracket].trim();
                if let Some(open_paren) = attr_body.find('(')
                    && let Some(kind) = cfg_attr_kind(&attr_body[..open_paren])
                {
                    let loc = format!("{rel}:{line}");
                    match find_matching_delim(attr_body.as_bytes(), open_paren) {
                        Some(close_paren) if attr_body[close_paren + 1..].trim().is_empty() => {
                            let inner_args = &attr_body[open_paren + 1..close_paren];
                            if has_ascii_word(inner_args, "charon") {
                                if kind == "cfg_attr" {
                                    if !is_allowed_cfg_attr_args(inner_args, is_inner) {
                                        errors.push(
                                            fail("CHARON_CFG_FORBIDDEN", inner_args.trim())
                                                .at(&loc),
                                        );
                                    }
                                } else if is_inner {
                                    let msg = format!(
                                        "inner `#![cfg({})]` is forbidden",
                                        inner_args.trim()
                                    );
                                    errors.push(fail("CHARON_CFG_FORBIDDEN", msg).at(&loc));
                                } else {
                                    let norm: String = inner_args.split_whitespace().collect();
                                    if norm != "not(charon)" {
                                        errors.push(fail("CHARON_CFG_FORBIDDEN", &norm).at(&loc));
                                    } else {
                                        let h = next_item_header(&clean, close_bracket + 1);
                                        let is_mod = h == "mod cold" || h.starts_with("mod cold ");
                                        let is_fmt = h.starts_with("fn ")
                                            && (h.contains("Formatter")
                                                || h.contains("fmt::Result"));
                                        let is_cold = is_mod
                                            || is_fmt
                                            || IMPL_TRAIT_RE.captures(&h).is_some_and(|m| {
                                                COLD.contains(&format!(" {} ", &m[1]))
                                            });
                                        if h.starts_with("pub ")
                                            || h.starts_with("pub(")
                                            || !is_cold
                                        {
                                            let msg = format!(
                                                "`#[cfg(not(charon))]` is not allowed on `{h}` (only private `mod cold`, `fmt` helpers, or cold trait impls)"
                                            );
                                            let hint = "keep logic visible to Charon, or move private non-extracted helpers into `#[cfg(not(charon))] mod cold` (direct allowlist: private `mod cold`, `fmt` helpers, and Display/Debug/Error/Hash/PartialOrd/Ord/Default/Write/LowerHex/UpperHex/PartialEq/Eq impls)";
                                            errors.push(
                                                fail("CHARON_SCOPE_ESCAPE", msg)
                                                    .at(&loc)
                                                    .with_next(hint),
                                            );
                                        }
                                    }
                                }
                            }
                        }
                        _ if has_ascii_word(attr_body, "charon") => {
                            errors.push(fail("CHARON_CFG_FORBIDDEN", attr_body).at(&loc));
                        }
                        _ => {}
                    }
                }
            }
        }
        i += 1;
    }
}

fn audit_llbc(bytes: &[u8]) -> FailRes {
    let mut de = serde_json::Deserializer::from_slice(bytes);
    de.disable_recursion_limit();
    let val = Value::deserialize(&mut de).map_err(|e| {
        CliError::config("LLBC_PARSE", e.to_string()).with_next("up proofs --clean")
    })?;
    let mut errors = Vec::new();
    if let Some(he) = val.get("has_errors")
        && he.as_bool() != Some(false)
    {
        errors.push(
            fail("LLBC_HAS_ERRORS", format!("LLBC has_errors={he}")).with_next("up proofs --clean"),
        );
    }
    let tr = val.get("translated").ok_or_else(|| {
        CliError::config("LLBC_SCHEMA", "missing `translated`").with_next("up proofs --clean")
    })?;
    let (mut dedup, mut stk) = (HashMap::new(), vec![tr]);
    while let Some(v) = stk.pop() {
        if let Value::Object(m) = v {
            if let [k, inn] = arr(&v["Value"]) {
                dedup.extend(k.as_u64().map(|id| (id, inn)));
            }
            stk.extend(m.values());
        } else {
            stk.extend(arr(v));
        }
    }
    fn ok(e: &Value) -> Option<&Value> {
        (!e.is_null() && e.get("Err").is_none()).then(|| e.get("Ok").unwrap_or(e))
    }
    fn loc(e: &Value) -> Option<&Value> {
        ok(e).filter(|o| o["item_meta"]["is_local"] == true)
    }
    let tid = |v: &Value| v["id"].as_u64().or_else(|| v["trait_id"].as_u64());
    let mut drops = HashSet::new();
    for (i, e) in arr(&tr["trait_decls"]).iter().enumerate() {
        if let Some(o) = ok(e)
            && llbc_name(&o["item_meta"]["name"], &dedup).1
        {
            drops.insert(o["def_id"].as_u64().unwrap_or(i as u64));
        }
    }
    let mut lfuns = HashMap::new();
    for (i, e) in arr(&tr["fun_decls"]).iter().enumerate() {
        let Some(o) = loc(e) else { continue };
        let (leaf, has_drop) = llbc_name(&o["item_meta"]["name"], &dedup);
        let name = leaf.unwrap_or("fun");
        lfuns.insert(o["def_id"].as_u64().unwrap_or(i as u64), name);
        if o["signature"]["is_unsafe"] == true {
            errors.push(fail("LLBC_LOCAL_UNSAFE_FUN", format!("unsafe `{name}`")));
        }
        let ti = &o["src"]["TraitImpl"];
        let tr_id = tid(&ti["trait_ref"]).or_else(|| tid(ti));
        let dg = has_drop || o["src"] == "DropGlue" || !o["src"]["DropGlue"].is_null();
        if dg || body_has_drop(&o["body"]) || tr_id.is_some_and(|t| drops.contains(&t)) {
            errors.push(fail("LLBC_LOCAL_DROP_FORBIDDEN", format!("Drop `{name}`")));
        }
        if ti.is_null() {
            check_tier3_name(leaf.unwrap_or(""), &mut errors);
        }
    }
    for o in arr(&tr["trait_impls"]).iter().filter_map(loc) {
        let (leaf, has_drop) = llbc_name(&o["item_meta"]["name"], &dedup);
        if has_drop || tid(&o["impl_trait"]).is_some_and(|t| drops.contains(&t)) {
            errors.push(fail("LLBC_LOCAL_DROP_FORBIDDEN", leaf.unwrap_or("Drop")));
        }
    }
    for k in ["type_decls", "global_decls"] {
        for o in arr(&tr[k]).iter().filter_map(loc) {
            check_tier3_name(
                llbc_name(&o["item_meta"]["name"], &dedup).0.unwrap_or(""),
                &mut errors,
            );
        }
    }
    for item in arr(&tr["ordered_decls"]) {
        for id in arr(&item["Fun"]["Rec"]) {
            if let Some(n) = id.as_u64().and_then(|k| lfuns.get(&k)) {
                errors.push(fail("LLBC_LOCAL_RECURSIVE_FUN", format!("Fun.Rec `{n}`")));
            }
        }
    }
    Ok(errors)
}

fn check_tier3_name(leaf: &str, errors: &mut Vec<Failure>) {
    if AENEAS_TIER3_NAMES.contains(&leaf) {
        let m = format!("identifier `{leaf}` shadows Aeneas Tier-3 Lean name");
        let next = format!(
            "rename Rust item `{leaf}` away from reserved Aeneas Tier-3 names, then re-run `up proofs`"
        );
        errors.push(fail("AENEAS_TIER3_SHADOW", m).with_next(next));
    }
}

fn body_has_drop(body: &Value) -> bool {
    let mut stk = vec![body];
    while let Some(v) = stk.pop() {
        if v.as_str().is_some_and(|s| DROP_SYMS[1..].contains(&s)) {
            return true;
        }
        if let Value::Object(m) = v {
            if m.contains_key("Drop")
                || matches!(
                    v["TraitMethod"]["name"].as_str(),
                    Some("drop" | "drop_glue")
                )
            {
                return true;
            }
            stk.extend(m.values());
        } else {
            stk.extend(arr(v));
        }
    }
    false
}

fn llbc_name<'a>(mut n: &'a Value, dedup: &HashMap<u64, &'a Value>) -> (Option<&'a str>, bool) {
    if let Some(s) = n.as_str() {
        return (
            s.rsplit("::").next(),
            s.split("::").any(|p| DROP_SYMS.contains(&p)),
        );
    }
    let (mut leaf, mut drop, mut steps) = (None, false, 0);
    while !n.is_null() && steps < 64 {
        steps += 1;
        if let [_, inn] = arr(&n["Value"]) {
            n = inn;
        } else if let Some(id) = n["Deduplicated"].as_u64() {
            let Some(&next) = dedup.get(&id) else { break };
            n = next;
        } else {
            if let Some(id) = n["elem"]["Ident"][0].as_str() {
                leaf = leaf.or(Some(id));
                drop |= DROP_SYMS.contains(&id);
            }
            n = &n["parent"];
        }
    }
    (leaf, drop)
}

fn normalize_aeneas_sources(src: &str, chome: Option<&Path>, ws: &Path, repo: &Path) -> String {
    let mut pairs: Vec<_> = [(chome, "/cargo/"), (Some(ws), ""), (Some(repo), "")]
        .into_iter()
        .filter_map(|(opt, r)| {
            opt.map(|p| (format!("{}/", p.to_string_lossy().trim_end_matches('/')), r))
        })
        .collect();
    pairs.sort_by_key(|a| std::cmp::Reverse(a.0.len()));
    let mut out = String::with_capacity(src.len());
    for l in src.split_inclusive('\n') {
        if let Some(i) = l.find("Source: '")
            && let Some(e) = l[i + 9..].find('\'')
            && let Some((k, r)) = pairs
                .iter()
                .find(|(k, _)| l[i + 9..i + 9 + e].starts_with(k.as_str()))
        {
            out.push_str(&format!(
                "{}{r}{}{}",
                &l[..i + 9],
                &l[i + 9 + k.len()..i + 9 + e],
                &l[i + 9 + e..]
            ));
            continue;
        }
        out.push_str(l);
    }
    out
}

pub(crate) fn prune_orphan_lake_artifacts(proofs_dir: &Path) -> Result<usize, CliError> {
    const EXTS: &str =
        " olean ilean olean.hash ilean.hash trace c c.hash ir ir.sig setup.json ir.setup.json ";
    let mut n = 0;
    for sub in [".lake/build/lib/lean", ".lake/build/ir"] {
        let root = proofs_dir.join(sub);
        for e in WalkDir::new(&root).into_iter().flatten() {
            let p = e.path();
            if e.file_type().is_file()
                && let Ok(rel) = p.strip_prefix(&root)
                && let Some((s, x)) = rel
                    .file_name()
                    .and_then(OsStr::to_str)
                    .and_then(|f| f.split_once('.'))
                && EXTS.contains(&format!(" {x} "))
                && !proofs_dir
                    .join(rel.with_file_name(format!("{s}.lean")))
                    .is_file()
            {
                fs::remove_file(p)?;
                n += 1;
            }
        }
    }
    Ok(n)
}

fn detect_ro_store_rebuild(out: &str, err: &str, spec_ro: bool, pkgs_ro: bool) -> Option<String> {
    if !spec_ro && !pkgs_ro {
        return None;
    }
    out.lines()
        .chain(err.lines())
        .map(str::trim)
        .find(|l| {
            RO_STORE_REBUILD_RE
                .captures(l)
                .is_some_and(|c| spec_ro || c.get(1).is_none())
        })
        .map(str::to_string)
}

// Charon/Aeneas extraction, Lake build & kernel/nanoda zero-copy pipe.
fn run_extract(p: &Plan, t: &Tools, tmp: &Path, a: &ProofsArgs, jobs: usize) -> FailRes {
    let mut errors = Vec::new();
    for subject in p.extractions() {
        let scratch = tempfile::tempdir_in(tmp)?;
        let mut failures = extract_crate(p, subject, t, scratch.path(), a, jobs)?;
        if p.multi_crate {
            for failure in &mut failures {
                failure.message = format!("{}: {}", subject.crate_name, failure.message);
            }
        }
        errors.extend(failures);
    }
    Ok(errors)
}

fn extract_crate(
    p: &Plan,
    subject: &Extraction,
    t: &Tools,
    tmp: &Path,
    a: &ProofsArgs,
    jobs: usize,
) -> FailRes {
    let ws = p.repo.join("safety-core");
    let llbc = tmp.join(format!("{}.llbc", subject.crate_name.replace('-', "_")));
    let ch_tgt = if a.clean {
        let d = tmp.join("charon-target");
        fs::create_dir_all(&d)?;
        d
    } else {
        warm_target_dir(&p.repo, "safety-core", "charon")?
    };
    let mut ch = Command::new(&t.charon);
    let jobs_str = jobs.max(1).to_string();
    ch.current_dir(&subject.crate_dir)
        .args(["cargo", "--preset=aeneas", "--dest-file"])
        .arg(&llbc)
        .args(["--", "--locked", "--offline"])
        .env_remove("RUSTUP_TOOLCHAIN")
        .env("RUSTUP_AUTO_INSTALL", "0")
        .env("CARGO_INCREMENTAL", "0")
        .env("CARGO_TARGET_DIR", &ch_tgt)
        .env("CARGO_BUILD_JOBS", &jobs_str)
        .env("RAYON_NUM_THREADS", &jobs_str)
        .env("CARGO_NET_OFFLINE", "true");
    if let Some(path) = path_with_cargo_bin(t.charon.parent(), &os_env) {
        ch.env("PATH", path);
    }
    let ch_out = run_cmd_capture(&mut ch)?;
    if !ch_out.success() {
        let (_, diag) = format_cmd_failure(&ch_out.stderr, &ch_out.stdout, "command failed");
        return Ok(vec![
            fail("CHARON_FAILED", diag).with_next(retry_cmd(p, false)),
        ]);
    }
    let mut errors = audit_llbc(&fs::read(&llbc)?)?;
    let ae_dir = tmp.join("aeneas");
    fs::create_dir_all(&ae_dir)?;
    let mut ae = Command::new(&t.aeneas);
    ae.args([
        "-backend",
        "lean",
        "-impl-namespace",
        "-split-files",
        "-no-progress-bar",
        "-namespace",
        &subject.namespace,
    ])
    .arg("-dest")
    .arg(&ae_dir)
    .arg(&llbc);
    apply_default_ocamlrunparam(&mut ae, &os_env);
    let ae_out = run_cmd_capture(&mut ae)?;
    let has_warn = ae_out.stdout.lines().chain(ae_out.stderr.lines()).any(|l| {
        ["[Warn]", "[Error]", "Warning:", "Error:"]
            .iter()
            .any(|b| l.trim().starts_with(b))
    });
    if !ae_out.success() || has_warn {
        let (_, diag) = format_cmd_failure(&ae_out.stderr, &ae_out.stdout, "command failed");
        errors.push(fail("AENEAS_FAILED", diag).with_next(retry_cmd(p, false)));
        return Ok(errors);
    }
    let chome = env_path(&os_env, "CARGO_HOME")
        .or_else(|| env_path(&os_env, "HOME").map(|h| h.join(".cargo")))
        .map(|d| canonical_or(&d));
    let committed = p.proofs_dir.join(&subject.gen_dir);
    if a.update && errors.is_empty() {
        fs::create_dir_all(&committed)?;
    }
    let mut n = 0usize;
    let mut emitted = HashSet::new();
    for entry in fs::read_dir(&ae_dir)?.flatten() {
        let f = entry.file_name().to_string_lossy().into_owned();
        if !f.ends_with(".lean") || f.ends_with("External_Template.lean") {
            continue;
        }
        n += 1;
        emitted.insert(f.clone());
        let norm = normalize_aeneas_sources(
            &fs::read_to_string(entry.path())?,
            chome.as_deref(),
            &ws,
            &p.repo,
        );
        let dst = committed.join(&f);
        let cur = fs::read_to_string(&dst).ok();
        let want = format!("{SPDX_HEADER}{norm}");
        let cur_body = cur
            .as_deref()
            .map(|s| s.strip_prefix(SPDX_HEADER).unwrap_or(s));
        if a.update && errors.is_empty() && cur.as_deref() != Some(want.as_str()) {
            fs::write(&dst, want)?;
        } else if !a.update && cur_body != Some(norm.as_str()) {
            errors.push(
                fail(
                    "AENEAS_GENERATED_DRIFT",
                    format!("proofs/{}/{f} drifted", subject.gen_dir),
                )
                .with_next(retry_cmd(p, true)),
            );
        }
    }
    if n == 0 {
        errors.push(fail("AENEAS_EMPTY_OUTPUT", "zero .lean files").with_next(retry_cmd(p, false)));
    } else {
        reconcile_aeneas_stale_split_files(
            &committed,
            &subject.gen_dir,
            &emitted,
            a.update,
            &mut errors,
            &retry_cmd(p, true),
        )?;
    }
    Ok(errors)
}

fn reconcile_aeneas_stale_split_files(
    committed: &Path,
    gen_dir: &str,
    emitted: &HashSet<String>,
    update: bool,
    errors: &mut Vec<Failure>,
    retry_update: &str,
) -> Result<(), CliError> {
    for name in AENEAS_SPLIT_FILES {
        let stale = committed.join(name);
        if !emitted.contains(name) && stale.is_file() {
            if update && errors.is_empty() {
                fs::remove_file(&stale)?;
            } else {
                errors.push(
                    fail(
                        "AENEAS_GENERATED_DRIFT",
                        format!("stale proofs/{gen_dir}/{name} not emitted by Aeneas"),
                    )
                    .with_next(retry_update),
                );
            }
        }
    }
    Ok(())
}

fn run_lake(p: &Plan, t: &Tools, dir: &Path, pkg: &Path, jobs: usize, banner: bool) -> FailRes {
    let src = &p.proofs_dir;
    if dir != src {
        let ok = |e: &walkdir::DirEntry| !matches!(e.file_name().to_str(), Some(".lake" | ".git"));
        for e in WalkDir::new(src).into_iter().filter_entry(ok).flatten() {
            let tgt = dir.join(e.path().strip_prefix(src).unwrap_or(e.path()));
            if e.file_type().is_dir() {
                fs::create_dir_all(&tgt)?;
            } else if e.file_type().is_file() {
                fs::copy(e.path(), &tgt)?;
            }
        }
    }
    let mut cmd = lean_cmd(&t.lake, t, lean_threads(p.cli_jobs, jobs));
    cmd.current_dir(dir)
        .args(["--no-cache", "--wfail"])
        .arg("--packages")
        .arg(pkg)
        .arg("build")
        .args(p.roots());
    if banner {
        eprintln!("[RUN] lake build {}", p.roots().join(" "));
    }
    let out = run_cmd_capture(&mut cmd)?;
    let mut errs = Vec::new();
    if let Some(h) =
        detect_ro_store_rebuild(&out.stdout, &out.stderr, p.spec_dir.is_some(), p.ro_pkgs)
    {
        errs.push(
            fail(
                "RO_STORE_REBUILD_DETECTED",
                format!("Lake rebuilt read-only store target: {h}"),
            )
            .with_next(DOC_HINT),
        );
    }
    if !out.success() {
        let (_, diag) = format_cmd_failure(&out.stderr, &out.stdout, "lake build failed");
        errs.push(fail("LAKE_BUILD_FAILED", diag).with_next(retry_cmd(p, false)));
    }
    Ok(errs)
}

pub(crate) fn check_orphan_lean_files(
    proofs_dir: &Path,
    audited_modules: &HashSet<String>,
) -> Vec<Failure> {
    let mut orphans = Vec::new();
    let keep = |e: &walkdir::DirEntry| {
        !matches!(
            e.file_name().to_str(),
            Some(".lake" | ".git" | "target" | "build")
        )
    };
    for e in WalkDir::new(proofs_dir)
        .into_iter()
        .filter_entry(keep)
        .flatten()
    {
        if !e.file_type().is_file() {
            continue;
        }
        let p = e.path();
        let Ok(rel) = p.strip_prefix(proofs_dir) else {
            continue;
        };
        let Some(fname) = rel.file_name().and_then(OsStr::to_str) else {
            continue;
        };
        if !fname.ends_with(".lean")
            || fname.ends_with("External_Template.lean")
            || rel == Path::new("lakefile.lean")
        {
            continue;
        }
        let Some(stem) = rel.file_stem().and_then(OsStr::to_str) else {
            continue;
        };
        let mut parts: Vec<String> = rel
            .parent()
            .into_iter()
            .flat_map(|par| par.components())
            .filter_map(|c| c.as_os_str().to_str().map(str::to_string))
            .collect();
        parts.push(stem.to_string());
        let mod_name = parts.join(".");
        if !audited_modules.contains(&mod_name) {
            orphans.push((rel.display().to_string(), mod_name));
        }
    }
    orphans.sort();
    orphans
        .into_iter()
        .map(|(rel, mod_name)| {
            fail(
                "ORPHAN_LEAN_FILE",
                format!(
                    "{rel}: module `{mod_name}` is on disk under proofs/ but not imported into audited proof roots"
                ),
            )
            .at(rel)
            .with_next("import the module from the proof root or remove the unused .lean file")
        })
        .collect()
}

fn run_kernel(
    p: &Plan,
    target: &ProofTarget,
    t: &Tools,
    dir: &Path,
    pkgs: &Value,
    tmp: &Path,
    check_orphans: bool,
) -> KernelOut {
    let (t0, no_nan) = (Instant::now(), t.nanoda.is_none());
    let overlap = !no_nan && p.jobs >= 2;
    let (ulc_j, nan_j) = if overlap {
        (p.jobs / 2, p.jobs - p.jobs / 2)
    } else {
        (p.jobs, p.jobs)
    };
    let ulc_thr = lean_threads(p.cli_jobs, ulc_j);
    let mut cmd = lean_cmd(&t.up_lean_check, t, ulc_thr);
    cmd.args(["proofs", &target.root, "--json", "--project"])
        .arg(dir);
    if let Some(subject) = &target.extraction {
        cmd.args(["--gen-prefix", &subject.gen_dir]);
    }
    cmd.args(["--jobs", &ulc_thr.to_string()])
        .arg("--packages")
        .arg(tmp.join("lake-packages.json"));
    if let Some(s) = &p.spec_dir {
        cmd.arg("--spec").arg(s);
    }
    cmd.args(
        [
            target.non_neutral.then_some("--non-neutral"),
            check_orphans.then_some("--check-orphans"),
            (!no_nan).then_some("--emit-nanoda-roots"),
        ]
        .into_iter()
        .flatten(),
    );
    let lib = ".lake/build/lib/lean";
    let mut lp = vec![dir.join(lib)];
    lp.extend(
        arr(&pkgs["packages"])
            .iter()
            .filter_map(|x| x["dir"].as_str().map(|d| Path::new(d).join(lib))),
    );
    lp.extend(t.sysroot.iter().map(|sr| sr.join("lib/lean")));
    let lean_path = env::join_paths(lp).unwrap_or_default();
    let lp_ref = lean_path.as_os_str();
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut ulc = cmd.spawn().map_err(|e| spawn_io_err(&cmd, e))?;
    let (ulc_out, ulc_err) = (ulc.stdout.take().unwrap(), ulc.stderr.take().unwrap());
    let (err_s, lines, mut nan_res, ready) = std::thread::scope(|s| {
        let eh = s.spawn(move || io::read_to_string(ulc_err).unwrap_or_default());
        let (mut nh, mut lines, mut ready) = (None, Vec::new(), None);
        for line in BufReader::new(ulc_out).lines().map_while(Result::ok) {
            if let Some(rest) = line.strip_prefix("ROOTS_READY") {
                if !no_nan && nh.is_none() && ready.is_none() {
                    let rs: Vec<String> = rest.split_whitespace().map(str::to_string).collect();
                    if overlap {
                        nh =
                            Some(s.spawn(move || {
                                run_nanoda_plan(p, target, t, lp_ref, tmp, &rs, nan_j)
                            }));
                    } else {
                        ready = Some(rs);
                    }
                }
            } else if !line.trim().is_empty() {
                lines.push(line);
            }
        }
        let nr = nh.map(|h| {
            h.join().unwrap_or_else(|_| {
                Err(fail("NANODA_PANIC", "panicked")
                    .with_next(DOC_HINT)
                    .with_exit_code(2))
            })
        });
        (eh.join().unwrap_or_default(), lines, nr, ready)
    });
    let st = ulc.wait()?;
    let retry = retry_cmd(p, false);
    let stdout_joined = lines.join("\n");
    let mut ke = eval_proofs_lean_check(st.success(), &stdout_joined, &err_s, &retry);
    let ulc_ok = ke.is_empty();
    let checked_mods = ulc_ok
        .then(|| {
            parse_lean_check_json(&stdout_joined).and_then(|v| {
                v.get("checked_modules")?
                    .as_array()?
                    .iter()
                    .map(|m| m.as_str().map(str::to_string))
                    .collect::<Option<Vec<String>>>()
            })
        })
        .flatten();
    let mut checks = vec![stage_check("up-lean-check", t0.elapsed(), &ke, "ok")];
    if no_nan {
        checks.push(CheckResult::skip("nanoda", 0, "SKIP (--no-nanoda)"));
    } else if nan_res.is_none() && ulc_ok {
        nan_res = Some(match ready {
            Some(r) => run_nanoda_plan(p, target, t, lp_ref, tmp, &r, p.jobs),
            None => Err(fail("NANODA_NO_ROOTS", "zero nanoda roots").with_next(DOC_HINT)),
        });
    }
    match nan_res {
        Some(Ok(c)) => checks.push(c),
        Some(Err(f)) => {
            let first = f.message.lines().next().unwrap_or("nanoda failed");
            checks.push(CheckResult::fail("nanoda", 0, first));
            ke.push(f);
        }
        None => {}
    }
    Ok((checks, ke, checked_mods))
}

fn run_nanoda_plan(
    p: &Plan,
    target: &ProofTarget,
    t: &Tools,
    lean_path: &OsStr,
    tmp: &Path,
    rs: &[String],
    jobs: usize,
) -> Result<CheckResult, Failure> {
    match &t.nanoda {
        Some((eb, nb)) => run_nanoda_pipe(
            std::slice::from_ref(&target.root),
            rs,
            lean_path,
            eb,
            nb,
            t.sysroot.as_deref(),
            lean_threads(p.cli_jobs, jobs),
            tmp,
        ),
        None => Err(fail("MISSING_TOOL", "leanexport/nanoda_bin")
            .with_next(TIER2_HINT)
            .with_exit_code(2)),
    }
}

pub(crate) fn resolve_nanoda_stack_bytes_with<F: Fn(&str) -> Option<String>>(lookup: F) -> u64 {
    lookup("UP_NANODA_STACK_BYTES")
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(0)
        .max(DEFAULT_NANODA_STACK_BYTES)
}

pub(crate) fn build_nanoda_config_with<F: Fn(&str) -> Option<String>>(
    jobs: usize,
    lookup: F,
) -> Value {
    json!({
        "use_stdin": true,
        "permitted_axioms": ["propext", "Classical.choice", "Quot.sound"],
        "unpermitted_axiom_hard_error": true,
        "nat_extension": true,
        "string_extension": true,
        "num_threads": jobs.clamp(1, 4),
        "stack_size_bytes": resolve_nanoda_stack_bytes_with(lookup),
        "print_success_message": false,
    })
}

pub(crate) fn build_nanoda_command(nanoda_bin: &Path, cfg_path: &Path) -> Command {
    let mut nc = Command::new(nanoda_bin);
    nc.arg(cfg_path)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env_remove("MIMALLOC_PURGE_DELAY");
    nc
}

fn is_sigpipe(status: std::process::ExitStatus) -> bool {
    if status.code() == Some(141) {
        return true;
    }
    #[cfg(unix)]
    if std::os::unix::process::ExitStatusExt::signal(&status) == Some(13) {
        return true;
    }
    false
}

/// Zero-copy `leanexport | nanoda_bin` kernel replay shared with `up verify --stage lean`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_nanoda_pipe(
    mods: &[String],
    roots: &[String],
    lean_path: &OsStr,
    leanexport: &Path,
    nanoda_bin: &Path,
    sysroot: Option<&Path>,
    jobs: usize,
    tmp_dir: &Path,
) -> Result<CheckResult, Failure> {
    let t0 = Instant::now();
    let iof = |e: io::Error| {
        fail("NANODA_IO", e.to_string())
            .with_next(DOC_HINT)
            .with_exit_code(2)
    };
    if mods.is_empty() || roots.is_empty() {
        return Err(fail("NANODA_NO_ROOTS", "zero nanoda roots").with_next(DOC_HINT));
    }
    let cfg_path = tmp_dir.join("nanoda.json");
    let cfg = build_nanoda_config_with(jobs, |k| env::var(k).ok());
    fs::write(&cfg_path, cfg.to_string()).map_err(iof)?;
    let threads = jobs.max(1).to_string();
    let max_bytes = nanoda_argv_budget(mods);
    for batch in pack_argv_batches(roots, max_bytes) {
        let mut ec = Command::new(leanexport);
        for key in LEAN_ENV_SCRUB {
            ec.env_remove(key);
        }
        ec.envs(LEAN_ENV.iter().copied())
            .env("LEAN_NUM_THREADS", &threads)
            .env("LEAN_PATH", lean_path);
        if let Some(sr) = sysroot {
            ec.env("LEAN_SYSROOT", sr);
        }
        prepend_path(&mut ec, leanexport.parent());
        ec.args(mods)
            .arg("--")
            .args(batch)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut exp = ec.spawn().map_err(|e| iof(spawn_io_err(&ec, e)))?;
        let (exp_out, exp_err) = (exp.stdout.take().unwrap(), exp.stderr.take().unwrap());
        let mut nc = build_nanoda_command(nanoda_bin, &cfg_path);
        nc.stdin(Stdio::from(exp_out));
        let nan = match nc.spawn() {
            Ok(child) => child,
            Err(e) => {
                let err = spawn_io_err(&nc, e);
                drop(nc);
                let _ = (exp.kill(), exp.wait());
                return Err(iof(err));
            }
        };
        drop(nc);
        let (n_res, e_err) = std::thread::scope(|s| {
            let h = s.spawn(move || io::read_to_string(exp_err).unwrap_or_default());
            (nan.wait_with_output(), h.join().unwrap_or_default())
        });
        let e_st = exp.wait().map_err(iof)?;
        let n_out = n_res.map_err(iof)?;
        if !e_st.success() && !is_sigpipe(e_st) {
            let fb = format!("leanexport failed (rc={})", exit_status_code(e_st));
            let n_err = String::from_utf8_lossy(&n_out.stderr);
            let secondary = if e_err.trim().is_empty() && !n_out.status.success() {
                n_err.as_ref()
            } else {
                ""
            };
            let (_, diag) = format_cmd_failure(&e_err, secondary, &fb);
            return Err(fail("LEANEXPORT_FAILED", diag).with_next(DOC_HINT));
        }
        if !n_out.status.success() {
            let (e, o) = (
                String::from_utf8_lossy(&n_out.stderr),
                String::from_utf8_lossy(&n_out.stdout),
            );
            let fb = format!("nanoda failed (rc={})", exit_status_code(n_out.status));
            let (_, diag) = format_cmd_failure(&e, &o, &fb);
            return Err(fail("NANODA_FAILED", diag).with_next(DOC_HINT));
        }
        if !e_st.success() {
            let fb = format!("leanexport failed (rc={})", exit_status_code(e_st));
            let (_, diag) = format_cmd_failure(&e_err, "", &fb);
            return Err(fail("LEANEXPORT_FAILED", diag).with_next(DOC_HINT));
        }
    }
    let ms = u64::try_from(t0.elapsed().as_millis()).unwrap_or(u64::MAX);
    Ok(CheckResult::pass(
        "nanoda",
        ms,
        format!("{} roots", roots.len()),
    ))
}

fn apply_default_ocamlrunparam(cmd: &mut Command, env: EnvFn<'_>) {
    if env("OCAMLRUNPARAM").is_none_or(|v| v.is_empty()) {
        cmd.env("OCAMLRUNPARAM", "s=512k,o=200");
    }
}

fn nanoda_argv_budget(mods: &[String]) -> usize {
    let ptr = std::mem::size_of::<usize>();
    let env_bytes: usize = env::vars_os()
        .map(|(k, v)| k.len() + v.len() + 2 + ptr)
        .sum();
    let mod_bytes: usize = mods.iter().map(|m| m.len() + 1 + ptr).sum();
    let platform_cap = {
        #[cfg(target_os = "linux")]
        {
            let rlim = rustix::process::getrlimit(rustix::process::Resource::Stack)
                .current
                .unwrap_or(8 * 1024 * 1024);
            let quarter = usize::try_from(rlim / 4).unwrap_or(usize::MAX);
            quarter.saturating_sub(262_144).min(1_572_864)
        }
        #[cfg(not(target_os = "linux"))]
        {
            786_432usize
        }
    };
    platform_cap
        .saturating_sub(env_bytes.saturating_add(mod_bytes))
        .max(65_536)
}

fn pack_argv_batches(roots: &[String], max_bytes: usize) -> Vec<&[String]> {
    let ptr = std::mem::size_of::<usize>();
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut bytes = 0usize;
    for (i, r) in roots.iter().enumerate() {
        let len = r.len() + 1 + ptr;
        if i > start && bytes + len > max_bytes {
            out.push(&roots[start..i]);
            start = i;
            bytes = 0;
        }
        bytes += len;
    }
    if start < roots.len() {
        out.push(&roots[start..]);
    }
    out
}

fn fail(code: &str, msg: impl Into<String>) -> Failure {
    Failure::new(code, msg).with_next("up proofs")
}

fn arr(v: &Value) -> &[Value] {
    v.as_array().map(Vec::as_slice).unwrap_or(&[])
}

fn is_hex_rev(s: &str) -> bool {
    s.len() >= 12 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn xdg_up(env: EnvFn<'_>, k: &str, sub: &str) -> Option<PathBuf> {
    Some(
        env_path(env, k)
            .or_else(|| Some(env_path(env, "HOME")?.join(sub)))?
            .join("up"),
    )
}

fn lean_threads_with<F: Fn(&str) -> Option<String>>(
    cli_jobs: Option<usize>,
    budget: usize,
    env_lookup: F,
    slot_cap: usize,
) -> usize {
    let b = budget.max(1);
    resolve_lean_threads_with(
        cli_jobs.filter(|&n| n > 0).map(|_| b),
        env_lookup,
        b.min(slot_cap),
    )
}

fn lean_threads(cli_jobs: Option<usize>, budget: usize) -> usize {
    lean_threads_with(cli_jobs, budget, |k| env::var(k).ok(), resolve_slot_cap())
}

#[derive(Debug)]
pub(crate) enum LeanCheckJson {
    Ok(Value),
    Outdated {
        parsed: Value,
        reason: String,
    },
    Invalid {
        parsed: Option<Value>,
        reason: String,
    },
}

pub(crate) fn parse_lean_check_json(stdout: &str) -> Option<Value> {
    let lines: Vec<&str> = stdout
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("ROOTS_READY"))
        .collect();
    let last = *lines.last()?;
    serde_json::from_str::<Value>(last).ok().or_else(|| {
        (lines.len() > 1)
            .then(|| serde_json::from_str::<Value>(&lines.join("\n")).ok())
            .flatten()
    })
}

pub(crate) fn validate_lean_check_ok_json(stdout: &str) -> LeanCheckJson {
    let Some(val) = parse_lean_check_json(stdout) else {
        return LeanCheckJson::Invalid {
            parsed: None,
            reason: "up-lean-check --json exited 0 without valid JSON output".to_string(),
        };
    };
    let Some(obj) = val.as_object() else {
        return LeanCheckJson::Invalid {
            parsed: Some(val),
            reason: "up-lean-check --json output is not a JSON object".to_string(),
        };
    };
    if obj.get("ok").and_then(Value::as_bool) != Some(true) {
        let ok_val = obj
            .get("ok")
            .map_or_else(|| "missing".to_string(), ToString::to_string);
        return LeanCheckJson::Invalid {
            parsed: Some(val),
            reason: format!("up-lean-check --json exited 0 with ok={ok_val} (expected true)"),
        };
    }
    match obj.get("errors").and_then(Value::as_array) {
        Some(errs) if errs.is_empty() => {}
        Some(errs) => {
            let reason = format!(
                "up-lean-check --json exited 0 with ok=true but {} error(s)",
                errs.len()
            );
            return LeanCheckJson::Invalid {
                parsed: Some(val),
                reason,
            };
        }
        None => {
            return LeanCheckJson::Invalid {
                parsed: Some(val),
                reason: "up-lean-check --json output missing `errors` array".to_string(),
            };
        }
    }
    match obj.get("checked_modules") {
        None => {
            let ver = obj
                .get("version")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            LeanCheckJson::Outdated {
                reason: format!(
                    "up-lean-check --json output missing `checked_modules` (version={ver}); upgrade up-lean-check to v2.0.3+"
                ),
                parsed: val,
            }
        }
        Some(Value::Array(mods)) if mods.iter().all(Value::is_string) => LeanCheckJson::Ok(val),
        Some(_) => LeanCheckJson::Invalid {
            parsed: Some(val),
            reason: "up-lean-check --json `checked_modules` must be an array of strings"
                .to_string(),
        },
    }
}

pub(crate) fn format_invalid_lean_check_msg(
    parsed: Option<&Value>,
    mut msg: String,
    stdout: &str,
    stderr: &str,
) -> String {
    if let Some(first_err) = parsed
        .and_then(|v| v.get("errors")?.as_array()?.first()?.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        msg.push_str(&format!("; first error: {first_err}"));
    } else {
        let clean: String = stdout
            .lines()
            .filter(|l| !l.trim().starts_with("ROOTS_READY"))
            .collect::<Vec<_>>()
            .join("\n");
        if !stderr.trim().is_empty() || !clean.trim().is_empty() {
            let (_, diag) = format_cmd_failure(stderr, &clean, "invalid JSON");
            msg.push_str(&format!(": {diag}"));
        }
    }
    msg
}

fn eval_proofs_lean_check(success: bool, stdout: &str, stderr: &str, retry: &str) -> Vec<Failure> {
    if success {
        return match validate_lean_check_ok_json(stdout) {
            LeanCheckJson::Ok(_) => Vec::new(),
            LeanCheckJson::Outdated { reason, .. } => {
                vec![fail("UP_LEAN_CHECK_OUTDATED", reason).with_next(TIER2_HINT)]
            }
            LeanCheckJson::Invalid { parsed, reason } => {
                let msg = format_invalid_lean_check_msg(parsed.as_ref(), reason, stdout, stderr);
                vec![fail("LEAN_CHECK_INVALID_JSON", msg).with_next(retry)]
            }
        };
    }
    let parsed = parse_lean_check_json(stdout);
    let mut ke = Vec::new();
    for e in parsed.as_ref().map(|v| arr(&v["errors"])).unwrap_or(&[]) {
        ke.extend(
            e.as_str()
                .map(|s| fail("UP_LEAN_CHECK_FAILED", s).with_next(retry)),
        );
    }
    if ke.is_empty() {
        let (_, diag) = format_cmd_failure(stderr, stdout, "command failed");
        ke.push(fail("UP_LEAN_CHECK_FAILED", diag).with_next(retry));
    }
    ke
}

fn stage_check(id: &str, elapsed: Duration, errs: &[Failure], ok: &str) -> CheckResult {
    let ms = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX);
    if errs.is_empty() {
        CheckResult::pass(id, ms, ok)
    } else {
        CheckResult::fail(id, ms, format!("{} err(s)", errs.len()))
    }
}

fn lean_cmd(bin: &Path, tools: &Tools, threads: usize) -> Command {
    let mut cmd = Command::new(bin);
    for key in LEAN_ENV_SCRUB {
        cmd.env_remove(key);
    }
    cmd.envs(LEAN_ENV.iter().copied())
        .env("LEAN_NUM_THREADS", threads.max(1).to_string());
    if let Some(sr) = &tools.sysroot {
        cmd.env("LEAN_SYSROOT", sr);
    }
    prepend_path(&mut cmd, tools.lake.parent());
    cmd
}

fn retry_cmd(p: &Plan, update: bool) -> String {
    let mut cmd = format!("up -C \"{}\" proofs", p.repo.display());
    if p.targets.len() == 1
        && let Some(subject) = p.extractions().next()
    {
        cmd.push_str(&format!(" --crate-name {}", subject.crate_name));
    }
    if let Some(sp) = &p.spec_dir {
        cmd.push_str(&format!(" --spec \"{}\"", sp.display()));
    }
    if update {
        cmd.push_str(" --update");
    }
    cmd
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wr(path: &Path, body: &str) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, body).unwrap();
    }

    fn proof_args(extra: &[&str]) -> ProofsArgs {
        let args = crate::cli::Cli::try_parse_styled(
            ["up", "proofs"].into_iter().chain(extra.iter().copied()),
        )
        .unwrap();
        let crate::cli::Command::Proofs(args) = args.command else {
            unreachable!()
        };
        args
    }

    #[test]
    fn proof_directory_selection_and_multi_crate_configuration() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path();
        for name in ["up-streamer-core", "up-streamer-static"] {
            wr(
                &repo.join(format!("safety-core/crates/{name}/Cargo.toml")),
                &format!("[package]\nname='{name}'"),
            );
        }
        wr(
            &repo.join("proofs/lakefile.toml"),
            "name='up-streamer-proofs'\ndefaultTargets=['UpStreamerCoreAllProofs','UpStreamerStaticAllProofs']\n\
            [[lean_lib]]\nname='UpStreamerCore'\n[[lean_lib]]\nname='UpStreamerStatic'\n",
        );
        let ctx = Ctx::new(repo.to_owned(), false);
        let args = proof_args(&[]);
        let err = build_plan(&args, &ctx).err().unwrap();
        assert!(err.failure.message.contains("--crate-dir"));
        let one = proof_args(&["--crate-dir", "safety-core/crates/up-streamer-static"]);
        let (plan, _) = build_plan(&one, &ctx).unwrap();
        assert_eq!(plan.roots(), ["UpStreamerStaticAllProofs"]);
        assert_eq!(
            plan.extractions().next().unwrap().crate_name,
            "up-streamer-static"
        );
        let bad = proof_args(&["--crate-dir", "qm/crates/up-streamer"]);
        assert!(build_plan(&bad, &ctx).is_err());
        wr(
            &repo.join("proofs/proofs.toml"),
            "[[crates]]\nname='up-streamer-core'\nroot='CoreProofs'\n[[crates]]\nname='up-streamer-static'\nroot='StaticProofs'\n",
        );
        let (plan, _) = build_plan(&args, &ctx).unwrap();
        assert_eq!(plan.roots(), ["CoreProofs", "StaticProofs"]);
        let gens: Vec<_> = plan.extractions().map(|s| s.gen_dir.as_str()).collect();
        assert_eq!(gens, ["UpStreamerCore", "UpStreamerStatic"]);
        assert_eq!(build_plan(&one, &ctx).unwrap().0.roots(), ["StaticProofs"]);
        let ws = repo.join("safety-core");
        wr(
            &ws.join("Cargo.lock"),
            "[[package]]\nname='up-streamer-core'\n",
        );
        let mut errors = vec![];
        for subject in plan.extractions() {
            check_a03(
                &ws,
                &plan.proofs_dir,
                &subject.crate_name,
                &plan.lakefile,
                Some(&subject.gen_dir),
                &mut errors,
            );
        }
        assert_eq!(errors.len(), 1);
        assert!(errors[0].message.contains("Cargo.lock missing"));
        wr(
            &repo.join("proofs/proofs.toml"),
            "[[crates]]\nname='missing'\n",
        );
        assert!(build_plan(&args, &ctx).is_err());
        wr(
            &repo.join("proofs/proofs.toml"),
            "[[crates]]\nname='up-streamer-core'\n[[crates]]\nname='up-streamer-core'\n",
        );
        assert!(build_plan(&args, &ctx).is_err());

        // Multi-crate [[crates]] sharing a single root must fail at plan time;
        // selecting one crate via --crate-dir with --root remains supported.
        wr(
            &repo.join("proofs/proofs.toml"),
            "[[crates]]\nname='up-streamer-core'\nroot='SharedProofs'\n[[crates]]\nname='up-streamer-static'\nroot='SharedProofs'\n",
        );
        assert_eq!(
            build_plan(&args, &ctx).err().unwrap().failure.code,
            "PROOFS_TOML"
        );
        let shared_one = proof_args(&[
            "--crate-dir",
            "safety-core/crates/up-streamer-static",
            "--root",
            "SharedProofs",
        ]);
        assert_eq!(
            build_plan(&shared_one, &ctx).unwrap().0.roots(),
            ["SharedProofs"]
        );
        wr(
            &repo.join("proofs/proofs.toml"),
            "[[crates]]\nname='up-streamer-core'\n[[crates]]\nname='up-streamer-static'\n",
        );
        assert_eq!(
            build_plan(&proof_args(&["--root", "SharedProofs"]), &ctx)
                .err()
                .unwrap()
                .failure
                .code,
            "PROOFS_TOML"
        );
        wr(
            &repo.join("proofs/lakefile.toml"),
            "name='up-streamer-proofs'\ndefaultTargets=['SharedProofs']\n",
        );
        assert_eq!(
            build_plan(&args, &ctx).err().unwrap().failure.code,
            "PROOFS_TOML"
        );
    }

    #[test]
    fn integration_only_requires_a_registered_qm_profile_and_absent_safety_core() {
        let no_env = |_: &str| None;
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("up-tck");
        wr(
            &repo.join("proofs/integration/lakefile.toml"),
            "name='integration'\ndefaultTargets=['Integration']",
        );
        let ctx = Ctx::new(repo.clone(), false);
        let args = proof_args(&[]);
        let (plan, _) = build_plan_with(&args, &ctx, &no_env).unwrap();
        assert_eq!(plan.proofs_dir, repo.join("proofs/integration"));
        assert!(plan.extractions().next().is_none());
        assert!(build_plan_with(&proof_args(&["--extract-only"]), &ctx, &no_env).is_err());
        wr(
            &repo.join("proofs/lakefile.toml"),
            "name='integration'\ndefaultTargets=['Main']",
        );
        assert_eq!(
            build_plan_with(&args, &ctx, &no_env).unwrap().0.roots(),
            ["Main"]
        );
        fs::create_dir(repo.join("safety-core")).unwrap();
        assert!(build_plan_with(&args, &ctx, &no_env).is_err());
        let other = tmp.path().join("up-rust");
        wr(
            &other.join("proofs/lakefile.toml"),
            "defaultTargets=['Main']",
        );
        let other_ctx = Ctx::new(other.clone(), false);
        assert!(build_plan_with(&args, &other_ctx, &no_env).is_err());
        wr(
            &other.join("registry/repo-profiles.json"),
            r#"{"repositories":[{"name":"up-rust","profile":"integration-proofs"}]}"#,
        );
        assert!(
            build_plan_with(&args, &other_ctx, &no_env)
                .unwrap()
                .0
                .extractions()
                .next()
                .is_none()
        );

        // Legacy lakefile.lean (alone or alongside lakefile.toml) is rejected.
        let lean_repo = tmp.path().join("up-tck-lean");
        wr(
            &lean_repo.join("proofs/integration/proofs.toml"),
            "root = 'Integration'\n",
        );
        wr(
            &lean_repo.join("proofs/integration/lakefile.lean"),
            "import Lake\nopen Lake DSL\nlean_lib UPProtocol where srcDir := \"src\"\n",
        );
        let lean_ctx = Ctx::new(lean_repo.clone(), false);
        let role_env = |k: &str| (k == "UP_REPO_ROLE").then(|| OsString::from("up-tck"));
        let err_alone = build_plan_with(&args, &lean_ctx, &role_env).err().unwrap();
        assert_eq!(err_alone.failure.code, "FORBIDDEN_LAKEFILE_LEAN");
        wr(
            &lean_repo.join("proofs/integration/lakefile.toml"),
            "name = \"integration\"\ndefaultTargets = [\"Integration\"]\n[[require]]\nname = \"up-spec-lean4\"\n",
        );
        let err_both = build_plan_with(&args, &lean_ctx, &role_env).err().unwrap();
        assert_eq!(err_both.failure.code, "FORBIDDEN_LAKEFILE_LEAN");
        fs::remove_file(lean_repo.join("proofs/integration/lakefile.lean")).unwrap();
        let (_, spec_ext) = build_plan_with(&args, &lean_ctx, &role_env).unwrap();
        assert!(spec_ext);
    }

    #[test]
    #[cfg(unix)]
    fn integration_executes_lake_checker_and_replay_without_extraction() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("up-tck");
        let project = repo.join("proofs/integration");
        wr(
            &project.join("lakefile.toml"),
            "defaultTargets=['Integration']",
        );
        wr(&project.join("lean-toolchain"), PINNED_LEAN_TOOLCHAIN);
        let script = |name: &str, body: &str| {
            let path = tmp.path().join(name);
            wr(&path, &format!("#!/bin/sh\nset -eu\n{body}\n"));
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
            path
        };
        let tools = Tools {
            charon: PathBuf::new(),
            aeneas: PathBuf::new(),
            lake: script("lake", "test -f lakefile.toml"),
            up_lean_check: script(
                "check",
                "case \"$*\" in *--gen-prefix*) exit 1 ;; esac\nprintf '%s\\n' 'ROOTS_READY Integration.ok' '{\"ok\":true,\"checked_modules\":[\"Integration\"],\"errors\":[]}'",
            ),
            nanoda: Some((
                script("export", "echo \"$1\""),
                script("replay", "grep -qx Integration"),
            )),
            sysroot: None,
        };
        let args = proof_args(&["--clean"]);
        let (plan, spec) = build_plan_with(&args, &Ctx::new(repo, false), &|_| None).unwrap();
        let out = run_with_tools(&args, plan, spec, &tools, Instant::now(), false).unwrap();
        assert!(out.ok, "{:?}", out.errors);
        let statuses: Vec<_> = out
            .checks
            .iter()
            .map(|c| (c.id.as_str(), c.status))
            .collect();
        assert_eq!(
            statuses,
            [
                ("preflight", "PASS"),
                ("extract", "SKIP"),
                ("lake", "PASS"),
                ("up-lean-check", "PASS"),
                ("nanoda", "PASS")
            ]
        );
    }

    #[test]
    fn cfg_charon_allows_cold_and_rejects_escapes() {
        let _ = (&*IMPL_TRAIT_RE, &*RO_STORE_REBUILD_RE);
        let ok_src = "/* multi-line UTF-8 — #[cfg(charon)] */\n\
            #![cfg_attr(not(charon), deny(missing_debug_implementations))]\n\
            #[cfg_attr(not(charon), derive(Debug, Default))]\n\
            pub enum Foo { #[cfg_attr(not(charon), default)] A }\n\
            #[cfg(not(charon))] mod cold;\n#[cfg(not(charon))] mod cold { pub fn h() {} }\n\
            #[cfg(not(charon))] fn fmt_raw(r: i32, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result { let _ = (r, f); Ok(()) }\n\
            #[cfg(not(charon))] impl<const N: usize> core::fmt::Debug for Foo { fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result { Ok(()) } }\n\
            #[cfg(not(charon))] impl core::error::Error for Foo {}\n// #[cfg(charon)]\n";
        let mut errs = Vec::new();
        check_cfg_charon_source("lib.rs", ok_src, &mut errs);
        assert!(errs.is_empty(), "unexpected: {errs:?}");

        let bad_src = "#[cfg(charon)] fn a() {}\nfn b() -> bool { cfg!(charon) }\n\
            #[cfg(not(charon))] pub fn c() -> u32 { 1 }\n#[cfg(not(charon))] impl From<u8> for Foo { fn from(_: u8) -> Self { Foo::A } }\n";
        let mut bad = Vec::new();
        check_cfg_charon_source("bad.rs", bad_src, &mut bad);
        let codes: Vec<&str> = bad.iter().map(|e| e.code.as_str()).collect();
        assert!(
            codes.contains(&"CHARON_CFG_FORBIDDEN")
                && codes.contains(&"CHARON_CFG_MACRO_FORBIDDEN")
        );
        assert_eq!(
            codes
                .iter()
                .filter(|&&c| c == "CHARON_SCOPE_ESCAPE")
                .count(),
            2
        );
        assert!(
            bad.iter()
                .filter(|e| e.code == "CHARON_SCOPE_ESCAPE")
                .all(|e| e
                    .next_cmd
                    .as_deref()
                    .is_some_and(|n| n.contains("mod cold")))
        );
    }

    #[test]
    fn tier3_and_llbc_local_filtering_guards() {
        assert_eq!(AENEAS_TIER3_NAMES.len(), 12);
        assert!(AENEAS_TIER3_NAMES.contains(&"div"));
        for name in AENEAS_TIER3_NAMES {
            let mut errs = Vec::new();
            check_tier3_name(name, &mut errs);
            assert_eq!(
                (errs.len(), errs[0].code.as_str()),
                (1, "AENEAS_TIER3_SHADOW")
            );
        }
        let mut ok = Vec::new();
        for n in ["from", "matches", "open", "mk", "success"] {
            check_tier3_name(n, &mut ok);
        }
        assert!(ok.is_empty());

        let llbc = json!({"has_errors": false, "translated": {
            "trait_decls": [{"Ok": {"def_id": 4, "item_meta": {"is_local": false, "name": "core::ops::drop::drop_glue"}}}],
            "fun_decls": [
                {"Ok": {"def_id": 0, "item_meta": {"is_local": false, "name": "core::hint::unreachable_unchecked"}, "signature": {"is_unsafe": true}, "src": "DropGlue"}},
                {"Ok": {"def_id": 1, "item_meta": {"is_local": true, "name": {"Value": [10, {"parent": null, "elem": {"Ident": ["rec_fn", 0]}}]}}, "signature": {"is_unsafe": false}, "src": "Normal"}},
                {"Ok": {"def_id": 2, "item_meta": {"is_local": true, "name": {"Deduplicated": 10}}, "signature": {"is_unsafe": true}, "src": "Normal"}},
                {"Ok": {"def_id": 3, "item_meta": {"is_local": true, "name": "up_core::div"}, "signature": {"is_unsafe": false}, "src": "InherentImpl", "body": {"Drop": 0}}}
            ],
            "trait_impls": [
                {"Ok": {"item_meta": {"is_local": false, "name": "core::ops::Drop"}, "impl_trait": {"id": 4}}},
                {"Ok": {"item_meta": {"is_local": true, "name": "up_core::Impl"}, "impl_trait": {"id": 4}}}
            ],
            "ordered_decls": [{"TraitImpl": {"Rec": [0, 1, 2]}}, {"Fun": {"Rec": [0, 1]}}]
        }});
        let errs = audit_llbc(&serde_json::to_vec(&llbc).unwrap()).unwrap();
        let codes: Vec<&str> = errs.iter().map(|e| e.code.as_str()).collect();
        for want in [
            "LLBC_LOCAL_RECURSIVE_FUN",
            "LLBC_LOCAL_UNSAFE_FUN",
            "LLBC_LOCAL_DROP_FORBIDDEN",
            "AENEAS_TIER3_SHADOW",
        ] {
            assert!(codes.contains(&want), "missing {want} in {codes:?}");
        }
        assert_eq!(errs.len(), 5, "got {errs:?}");
        let he = audit_llbc(
            &serde_json::to_vec(&json!({"has_errors": true, "translated": {}})).unwrap(),
        )
        .unwrap();
        assert_eq!((he.len(), he[0].code.as_str()), (1, "LLBC_HAS_ERRORS"));
    }

    #[test]
    fn shadow_ban_source_normalizer_and_orphan_pruner() {
        let tmp = tempfile::tempdir().unwrap();
        fs::create_dir_all(tmp.path().join("UPProtocol")).unwrap();
        wr(&tmp.path().join("UPProtocol.lean"), "-- vendored\n");
        let empty_lk = toml::Value::Table(toml::map::Map::new());
        let mut errs = Vec::new();
        check_local_upprotocol_shadow(tmp.path(), &empty_lk, &mut errs);
        assert_eq!(errs.len(), 2);
        assert!(errs.iter().all(|e| e.code == "FORBIDDEN_LOCAL_UPPROTOCOL"));

        let lib_lk: toml::Value = toml::from_str("[[lean_lib]]\nname = \"UPProtocol\"\n").unwrap();
        let mut lib_errs = Vec::new();
        let clean_dir = tmp.path().join("clean-proofs");
        fs::create_dir_all(&clean_dir).unwrap();
        check_local_upprotocol_shadow(&clean_dir, &lib_lk, &mut lib_errs);
        assert_eq!(lib_errs.len(), 1);
        assert_eq!(lib_errs[0].code, "FORBIDDEN_LOCAL_UPPROTOCOL");

        #[cfg(unix)]
        {
            let dang_dir = tmp.path().join("dangling-proofs");
            fs::create_dir_all(&dang_dir).unwrap();
            std::os::unix::fs::symlink(
                tmp.path().join("nonexistent-target"),
                dang_dir.join("UPProtocol.lean"),
            )
            .unwrap();
            let mut dang_errs = Vec::new();
            check_local_upprotocol_shadow(&dang_dir, &empty_lk, &mut dang_errs);
            assert_eq!(dang_errs.len(), 1);
            assert_eq!(dang_errs[0].code, "FORBIDDEN_LOCAL_UPPROTOCOL");
        }

        let raw = "    Source: '/opt/cargo/git/checkouts/up-rust-abc/03f07bf/safety-core/crates/up-core/src/status.rs', lines 1:0-2:1\n\
                   Source: '/work/repo/safety-core/crates/up-core/src/hex.rs', lines 3:0-4:1 -/\ndef keep := '/opt/cargo/literal'\n";
        let got = normalize_aeneas_sources(
            raw,
            Some(Path::new("/opt/cargo")),
            Path::new("/work/repo/safety-core"),
            Path::new("/work/repo"),
        );
        assert!(got.contains("Source: '/cargo/git/checkouts/up-rust-abc/03f07bf/safety-core/crates/up-core/src/status.rs'"));
        assert!(
            got.contains("Source: 'crates/up-core/src/hex.rs'")
                && got.contains("def keep := '/opt/cargo/literal'")
        );

        wr(&tmp.path().join("UpCore/Live.lean"), "-- live\n");
        let lib = tmp.path().join(".lake/build/lib/lean/UpCore");
        for f in [
            "Live.olean",
            "Stale.olean",
            "Stale.ilean",
            "Stale.olean.hash",
        ] {
            wr(&lib.join(f), "x");
        }
        assert_eq!(prune_orphan_lake_artifacts(tmp.path()).unwrap(), 3);
        assert!(lib.join("Live.olean").is_file() && !lib.join("Stale.olean").exists());
    }

    #[test]
    fn lake_packages_tool_resolver_and_spec_dir_precedence() {
        let tmp = tempfile::tempdir().unwrap();
        let (proofs, spec, xdg) = (
            tmp.path().join("proofs"),
            tmp.path().join("up-spec-lean4"),
            tmp.path().join("xdg-data"),
        );
        let mathlib = xdg.join("up/lean-packages-v4.36.0/mathlib");
        fs::create_dir_all(&proofs).unwrap();
        wr(&spec.join("lakefile.toml"), "name = \"up-spec-lean4\"\n");
        wr(&mathlib.join("lakefile.lean"), "import Lake\n");
        let xdg_lk = |k: &str| (k == "XDG_DATA_HOME").then(|| xdg.as_os_str().to_os_string());
        let (val, ro_pkgs) = build_lake_packages_json(&proofs, Some(&spec), None, &xdg_lk);
        assert!(
            ro_pkgs
                && val["schemaVersion"] == "1.3.0"
                && val["packages"][0]["name"] == "«up-spec-lean4»"
                && val["packages"][0]["copy"] == false
        );
        assert!(
            arr(&val["packages"])
                .iter()
                .any(|p| p["name"] == "mathlib" && p["copy"] == false)
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let elan = tmp.path().join("custom-elan");
            let (v4360, shim) = (elan.join(PINNED_ELAN_SUB), elan.join("bin"));
            let (tc_bin, legacy_bin) = (xdg.join("up/toolchains/up/bin"), xdg.join("up/bin"));
            for p in [
                v4360.join("lake"),
                shim.join("lake"),
                tc_bin.join("charon"),
                legacy_bin.join("aeneas"),
            ] {
                wr(&p, "#!/bin/sh\n");
                fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
            }
            let lk = |k: &str| match k {
                "ELAN_HOME" => Some(elan.as_os_str().to_os_string()),
                "XDG_DATA_HOME" => Some(xdg.as_os_str().to_os_string()),
                "PATH" => Some(shim.as_os_str().to_os_string()),
                _ => None,
            };
            assert_eq!(
                resolve_tool_with("lake", true, &lk, None),
                Some(v4360.join("lake"))
            );
            assert_eq!(
                resolve_tool_with("charon", false, &lk, None),
                Some(tc_bin.join("charon"))
            );
            assert_eq!(
                resolve_tool_with("aeneas", false, &lk, None),
                Some(legacy_bin.join("aeneas"))
            );
        }

        let (repo, pinned, decoy, current, env_spec, cli_spec) = (
            tmp.path().join("iso/repo"),
            xdg.join("up/spec-48d926dffa35"),
            xdg.join("up/spec-ffffffffffff"),
            xdg.join("up/current/spec"),
            tmp.path().join("env-spec"),
            tmp.path().join("cli-spec"),
        );
        for d in [&repo, &pinned, &decoy, &env_spec, &cli_spec] {
            fs::create_dir_all(d).unwrap();
        }
        let pin = Some("48d926dffa352b774c95b6035fc1cbd4b9ff7722");
        assert_eq!(resolve_spec_dir_with(None, &repo, None, &xdg_lk), None);
        assert_eq!(
            resolve_spec_dir_with(None, &repo, pin, &xdg_lk),
            Some(canonical_or(&pinned))
        );
        fs::create_dir_all(&current).unwrap();
        assert_eq!(
            resolve_spec_dir_with(None, &repo, None, &xdg_lk),
            Some(canonical_or(&current))
        );
        let env_lk = |k: &str| (k == "UP_SPEC_DIR").then(|| env_spec.as_os_str().to_os_string());
        assert_eq!(
            resolve_spec_dir_with(None, &repo, pin, &env_lk),
            Some(canonical_or(&env_spec))
        );
        assert_eq!(
            resolve_spec_dir_with(Some(&cli_spec), &repo, pin, &env_lk),
            Some(canonical_or(&cli_spec))
        );
    }

    #[test]
    fn ci_guard_symlinks_ro_rebuild_a02_and_a03() {
        let ci = |k: &str| (k == "CI").then(|| OsString::from("true"));
        let gha = |k: &str| (k == "GITHUB_ACTIONS").then(|| OsString::from("true"));
        let none = |_: &str| None;
        assert_eq!(
            reject_no_nanoda_in_ci_with(true, &ci, "up proofs")
                .unwrap_err()
                .failure
                .code,
            "NANODA_REQUIRED_IN_CI"
        );
        assert_eq!(
            reject_no_nanoda_in_ci_with(true, &gha, "up proofs")
                .unwrap_err()
                .failure
                .code,
            "NANODA_REQUIRED_IN_CI"
        );
        assert!(
            reject_no_nanoda_in_ci_with(false, &ci, "up proofs").is_ok()
                && reject_no_nanoda_in_ci_with(true, &none, "up proofs").is_ok()
        );

        let user_t = |k: &str| (k == "LEAN_NUM_THREADS").then(|| "6".to_string());
        assert_eq!(
            (
                lean_threads_with(Some(2), 2, user_t, 8),
                lean_threads_with(Some(4), 2, user_t, 8),
                lean_threads_with(None, 2, user_t, 8),
                lean_threads_with(None, 2, |_| None, 8)
            ),
            (2, 2, 6, 2)
        );
        assert!(
            detect_ro_store_rebuild("[1/4] Building UPProtocol.Spec", "", true, false).is_some()
        );
        assert!(
            detect_ro_store_rebuild("[1/4] Building UPProtocol.Spec", "", false, true).is_none()
        );
        assert!(detect_ro_store_rebuild("[1/4] Building Mathlib.Init", "", false, true).is_some());
        assert!(detect_ro_store_rebuild("[1/4] Building UpCore.Funs", "", true, true).is_none());
        let roots: Vec<String> = (0..5).map(|i| format!("Mod.sym_{i}")).collect();
        let one_item = roots[0].len() + 1 + std::mem::size_of::<usize>();
        assert_eq!(pack_argv_batches(&roots, 1024).len(), 1);
        assert_eq!(pack_argv_batches(&roots, one_item * 2).len(), 3);

        let tmp = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        {
            fs::create_dir_all(tmp.path().join("ext")).unwrap();
            fs::create_dir_all(tmp.path().join("sym/.lake")).unwrap();
            std::os::unix::fs::symlink(
                tmp.path().join("ext"),
                tmp.path().join("sym/.lake/packages"),
            )
            .unwrap();
            assert_eq!(
                check_lake_symlinks(&tmp.path().join("sym"), "proofs/", "up proofs")
                    .unwrap_err()
                    .failure
                    .code,
                "LAKE_SYMLINK_FORBIDDEN"
            );
        }

        let (spec, ws, proofs) = (
            tmp.path().join("spec-48d926dffa35"),
            tmp.path().join("safety-core"),
            tmp.path().join("proofs"),
        );
        let pin = "48d926dffa352b774c95b6035fc1cbd4b9ff7722";
        wr(
            &spec.join("SPEC_PIN.json"),
            &json!({"commit": pin}).to_string(),
        );
        fs::create_dir_all(&proofs).unwrap();
        let mut errs = Vec::new();
        assert_eq!(
            verify_spec_pin_a02(&spec, &proofs, Some(pin), &mut errs).as_deref(),
            Some(pin)
        );
        assert!(errs.is_empty());
        verify_spec_pin_a02(
            &spec,
            &proofs,
            Some("0000000000000000000000000000000000000000"),
            &mut errs,
        );
        assert_eq!(errs[0].code, "A02_SPEC_PIN_MISMATCH");
        let mut miss = Vec::new();
        verify_spec_pin_a02(&spec, &proofs, None, &mut miss);
        assert_eq!(
            (miss.len(), miss[0].code.as_str()),
            (1, "A02_SPEC_PIN_MISSING")
        );

        wr(
            &ws.join("Cargo.lock"),
            "version = 4\n[[package]]\nname = \"up-core\"\nversion = \"0.1.0\"\n",
        );
        let (mut ok_a03, mut bad_a03) = (Vec::new(), Vec::new());
        check_a03(
            &ws,
            &proofs,
            "up-core",
            &toml::from_str("name = \"up-core-status-hex-proofs\"\n").unwrap(),
            None,
            &mut ok_a03,
        );
        check_a03(
            &ws,
            &proofs,
            "up-core",
            &toml::from_str("name = \"other-crate-proofs\"\n").unwrap(),
            None,
            &mut bad_a03,
        );
        assert!(ok_a03.is_empty() && bad_a03[0].code == "A03_CARGO_LAKE_PARITY");

        let (repo, home, xdg) = (
            tmp.path().join("up-rust"),
            tmp.path().join("home"),
            tmp.path().join("xdg"),
        );
        fs::create_dir_all(repo.join("proofs")).unwrap();
        assert_eq!(read_spec_pin(&repo, &none).unwrap(), pin);
        for (sha, path, var) in [
            (
                "1111111111111111111111111111111111111111",
                tmp.path().join("up-verify-harness/registry/SPEC_PIN.json"),
                "",
            ),
            (
                "2020202020202020202020202020202020202020",
                home.join(".local/share/up/registry/SPEC_PIN.json"),
                "HOME",
            ),
            (
                "2222222222222222222222222222222222222222",
                xdg.join("up/registry/SPEC_PIN.json"),
                "XDG_DATA_HOME",
            ),
            (
                "3333333333333333333333333333333333333333",
                repo.join("proofs/SPEC_PIN.json"),
                "XDG_DATA_HOME",
            ),
        ] {
            wr(&path, &json!({"commit": sha}).to_string());
            let val = if var == "HOME" {
                home.as_os_str()
            } else {
                xdg.as_os_str()
            };
            let lk = |k: &str| (!var.is_empty() && k == var).then(|| val.to_os_string());
            assert_eq!(read_spec_pin(&repo, &lk).unwrap(), sha);
        }
        wr(&repo.join("proofs/SPEC_PIN.json"), "{not-json");
        let err = read_spec_pin(&repo, &none).unwrap_err();
        assert_eq!(
            (err.exit_code, err.failure.code.as_str()),
            (2, "A02_SPEC_PIN_INVALID")
        );
    }

    #[test]
    fn nanoda_config_stack_size_bytes_and_0431_resolution() {
        assert_eq!(DEFAULT_NANODA_STACK_BYTES, 134_217_728);
        assert_eq!(
            resolve_nanoda_stack_bytes_with(|_| None),
            DEFAULT_NANODA_STACK_BYTES
        );
        assert_eq!(
            resolve_nanoda_stack_bytes_with(|k| {
                (k == "UP_NANODA_STACK_BYTES").then(|| "268435456".into())
            }),
            268_435_456
        );
        for raw in ["", "0", "67108864", "-1", "bad"] {
            assert_eq!(
                resolve_nanoda_stack_bytes_with(|k| {
                    (k == "UP_NANODA_STACK_BYTES").then(|| raw.into())
                }),
                DEFAULT_NANODA_STACK_BYTES
            );
        }

        let def_cfg = build_nanoda_config_with(2, |_| None);
        assert_eq!(def_cfg["stack_size_bytes"], json!(134_217_728));
        assert_eq!(def_cfg["num_threads"], json!(2));

        let big_cfg = build_nanoda_config_with(3, |k| {
            (k == "UP_NANODA_STACK_BYTES").then(|| "536870912".into())
        });
        assert_eq!(big_cfg["stack_size_bytes"], json!(536_870_912));

        let cmd = build_nanoda_command(Path::new("nanoda_bin"), Path::new("nanoda.json"));
        let has_rust_min_stack = cmd
            .get_envs()
            .any(|(k, _)| k == OsStr::new("RUST_MIN_STACK"));
        assert!(!has_rust_min_stack);
        let scrubs_mimalloc = cmd
            .get_envs()
            .any(|(k, v)| k == OsStr::new("MIMALLOC_PURGE_DELAY") && v.is_none());
        assert!(scrubs_mimalloc);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let tmp = tempfile::tempdir().unwrap();
            let elan = tmp.path().join("elan");
            let xdg = tmp.path().join("xdg");
            let v4360 = elan.join(PINNED_ELAN_SUB);
            let up_bin = xdg.join("up/bin");
            let nanoda_tc = xdg.join("up/toolchains/nanoda/bin");
            let v4371 = elan.join("toolchains/leanprover--lean4---v4.37.1/bin");
            let mk_exec = |p: &Path| {
                wr(p, "#!/bin/sh\n");
                fs::set_permissions(p, fs::Permissions::from_mode(0o755)).unwrap();
            };
            let old_nan = v4360.join("nanoda_bin");
            let path_nan = v4371.join("nanoda_bin");
            let bin_nan = up_bin.join("nanoda_bin");
            let tc_nan = nanoda_tc.join("nanoda_bin");
            mk_exec(&old_nan);
            let lk = |k: &str| match k {
                "ELAN_HOME" => Some(elan.as_os_str().to_os_string()),
                "XDG_DATA_HOME" => Some(xdg.as_os_str().to_os_string()),
                "PATH" => Some(v4371.as_os_str().to_os_string()),
                _ => None,
            };
            assert_eq!(
                resolve_tool_with("nanoda_bin", true, &lk, None),
                Some(old_nan.clone())
            );
            mk_exec(&path_nan);
            assert_eq!(
                resolve_tool_with("nanoda_bin", true, &lk, None),
                Some(path_nan)
            );
            mk_exec(&bin_nan);
            assert_eq!(
                resolve_tool_with("nanoda_bin", true, &lk, None),
                Some(bin_nan)
            );
            mk_exec(&tc_nan);
            assert_eq!(
                resolve_tool_with("nanoda_bin", true, &lk, None),
                Some(tc_nan)
            );
        }
    }

    #[test]
    fn cfg_charon_detects_attrs_after_doc_uri_wildcard_comment() {
        let paired = "//! let pattern: UUri = \"//*/FFFF/FFFF/FF/8001\".parse()?;\n\
            #[cfg(charon)]\n\
            pub fn hidden() {}\n\
            /// //*/...\n";
        let mut errs = Vec::new();
        check_cfg_charon_source("uri/mod.rs", paired, &mut errs);
        assert_eq!(errs.len(), 1);
        assert_eq!(errs[0].code, "CHARON_CFG_FORBIDDEN");
        assert_eq!(errs[0].location.as_deref(), Some("uri/mod.rs:2"));

        let odd = "//! \"//*/\"\n#[cfg(charon)]\npub fn also_hidden() {}\n";
        let mut odd_errs = Vec::new();
        check_cfg_charon_source("uri/mod.rs", odd, &mut odd_errs);
        assert_eq!(odd_errs.len(), 1);
        assert_eq!(odd_errs[0].code, "CHARON_CFG_FORBIDDEN");
        assert_eq!(odd_errs[0].location.as_deref(), Some("uri/mod.rs:2"));

        let same_line = "const U: &str = \"up://foo\"; #[cfg(charon)]\nfn hidden_inline() {}\n";
        let mut inline_errs = Vec::new();
        check_cfg_charon_source("inline.rs", same_line, &mut inline_errs);
        assert_eq!(inline_errs.len(), 1);
        assert_eq!(inline_errs[0].code, "CHARON_CFG_FORBIDDEN");
        assert_eq!(inline_errs[0].location.as_deref(), Some("inline.rs:1"));
    }

    #[test]
    fn three_file_aeneas_prune_and_tier3_next_hint() {
        let tmp = tempfile::tempdir().unwrap();
        let gen_dir = tmp.path().join("UpCore");
        for f in [
            "Types.lean",
            "Funs.lean",
            "Clauses.lean",
            "FunsExternal.lean",
            "Witness.lean",
        ] {
            wr(&gen_dir.join(f), "-- lean\n");
        }
        let emitted: HashSet<String> = ["Types.lean".into(), "Funs.lean".into()].into();

        let mut drift_errs = Vec::new();
        reconcile_aeneas_stale_split_files(
            &gen_dir,
            "UpCore",
            &emitted,
            false,
            &mut drift_errs,
            "up proofs --update",
        )
        .unwrap();
        assert_eq!(drift_errs.len(), 1);
        assert_eq!(drift_errs[0].code, "AENEAS_GENERATED_DRIFT");
        assert!(drift_errs[0].message.contains("Clauses.lean"));
        assert!(gen_dir.join("Clauses.lean").is_file());

        let mut update_errs = Vec::new();
        reconcile_aeneas_stale_split_files(
            &gen_dir,
            "UpCore",
            &emitted,
            true,
            &mut update_errs,
            "up proofs --update",
        )
        .unwrap();
        assert!(update_errs.is_empty());
        assert!(!gen_dir.join("Clauses.lean").exists());
        assert!(gen_dir.join("Types.lean").is_file());
        assert!(gen_dir.join("Funs.lean").is_file());
        assert!(gen_dir.join("FunsExternal.lean").is_file());
        assert!(gen_dir.join("Witness.lean").is_file());

        let mut t3_errs = Vec::new();
        check_tier3_name("div", &mut t3_errs);
        assert_eq!(t3_errs.len(), 1);
        let hint = t3_errs[0].next_cmd.as_deref().unwrap_or("");
        assert!(hint.contains("rename Rust item `div`"));
        assert!(!hint.contains("--update"));
    }

    #[test]
    fn extract_only_ci_guard_lean_scrub_and_flow() {
        let ci = |k: &str| (k == "CI").then(|| OsString::from("1"));
        let gha = |k: &str| (k == "GITHUB_ACTIONS").then(|| OsString::from("true"));
        let none = |_: &str| None;

        let ci_err = reject_extract_only_in_ci_with(true, &ci, "up proofs").unwrap_err();
        assert_eq!(ci_err.exit_code, 2);
        assert_eq!(ci_err.failure.code, "EXTRACT_ONLY_FORBIDDEN_IN_CI");

        let gha_err = reject_extract_only_in_ci_with(true, &gha, "up proofs").unwrap_err();
        assert_eq!(gha_err.exit_code, 2);
        assert_eq!(gha_err.failure.code, "EXTRACT_ONLY_FORBIDDEN_IN_CI");

        assert!(reject_extract_only_in_ci_with(false, &ci, "up proofs").is_ok());
        assert!(reject_extract_only_in_ci_with(true, &none, "up proofs").is_ok());

        let dummy_tools = Tools {
            charon: PathBuf::from("charon"),
            aeneas: PathBuf::from("aeneas"),
            up_lean_check: PathBuf::from("up-lean-check"),
            lake: PathBuf::from("/opt/lean/bin/lake"),
            nanoda: None,
            sysroot: Some(PathBuf::from("/opt/lean")),
        };
        let cmd = lean_cmd(Path::new("/opt/lean/bin/lake"), &dummy_tools, 2);
        assert!(LEAN_ENV_SCRUB.contains(&"CI"));
        for key in LEAN_ENV_SCRUB {
            let removed = cmd
                .get_envs()
                .any(|(k, v)| k == OsStr::new(key) && v.is_none());
            assert!(removed, "expected lean_cmd to scrub {key}");
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let tmp = tempfile::tempdir().unwrap();
            let repo = tmp.path().join("demo");
            wr(
                &repo.join("safety-core/crates/up-demo/Cargo.toml"),
                "[package]\nname = \"up-demo\"\nversion = \"0.1.0\"\n",
            );
            wr(
                &repo.join("safety-core/crates/up-demo/src/lib.rs"),
                "pub fn ok() {}\n",
            );
            wr(
                &repo.join("safety-core/Cargo.lock"),
                "version = 4\n[[package]]\nname = \"up-demo\"\nversion = \"0.1.0\"\n",
            );
            wr(
                &repo.join("proofs/lean-toolchain"),
                &format!("{PINNED_LEAN_TOOLCHAIN}\n"),
            );
            wr(&repo.join("proofs/lakefile.toml"), "name = \"up-demo\"\n");
            wr(
                &repo.join("proofs/UpDemo/Funs.lean"),
                &format!("{SPDX_HEADER}namespace UpDemo\nend UpDemo\n"),
            );

            let mock_charon = tmp.path().join("mock-charon");
            wr(
                &mock_charon,
                "#!/bin/sh\ndest=\"\"\nwhile [ \"$#\" -gt 0 ]; do\n  if [ \"$1\" = \"--dest-file\" ]; then\n    dest=\"$2\"\n    shift 2\n    continue\n  fi\n  shift\ndone\nprintf '%s' '{\"has_errors\":false,\"translated\":{}}' > \"$dest\"\n",
            );
            fs::set_permissions(&mock_charon, fs::Permissions::from_mode(0o755)).unwrap();

            let mock_aeneas = tmp.path().join("mock-aeneas");
            wr(
                &mock_aeneas,
                "#!/bin/sh\ndest=\"\"\nwhile [ \"$#\" -gt 0 ]; do\n  if [ \"$1\" = \"-dest\" ]; then\n    dest=\"$2\"\n    shift 2\n    continue\n  fi\n  shift\ndone\nprintf '%s\\n' 'namespace UpDemo' 'end UpDemo' > \"$dest/Funs.lean\"\n",
            );
            fs::set_permissions(&mock_aeneas, fs::Permissions::from_mode(0o755)).unwrap();

            let args = ProofsArgs {
                crate_dir: None,
                crate_name: None,
                gen_dir: None,
                root: None,
                spec: None,
                update: false,
                extract_only: true,
                lake_only: false,
                clean: true,
                no_nanoda: false,
                jobs: Some(1),
            };
            let ctx = Ctx::new(repo.clone(), false);
            let (plan, spec_ext) = build_plan(&args, &ctx).unwrap();
            let tools = Tools {
                charon: mock_charon,
                aeneas: mock_aeneas,
                up_lean_check: PathBuf::from("nonexistent-ulc"),
                lake: PathBuf::from("nonexistent-lake"),
                nanoda: None,
                sysroot: None,
            };
            let out = run_with_tools(&args, plan, spec_ext, &tools, Instant::now(), false).unwrap();
            assert!(out.ok);
            assert_eq!(out.meta.get("extract_only"), Some(&json!(true)));
            assert_eq!(out.meta.get("nanoda"), Some(&json!(false)));
            let lake_chk = out.checks.iter().find(|c| c.id == "lake").unwrap();
            assert_eq!(lake_chk.status, "SKIP");
            assert_eq!(lake_chk.detail, "SKIP (--extract-only)");
            let kernel_chk = out.checks.iter().find(|c| c.id == "kernel").unwrap();
            assert_eq!(kernel_chk.status, "SKIP");
            assert_eq!(kernel_chk.detail, "SKIP (--extract-only)");
        }
    }

    #[test]
    fn lake_build_failure_preserves_multiline_error_location_and_goal_context() {
        let stdout = "✔ [1/20] Built UPProtocol.Spec\n✖ [3/20] Building UpCore.Proofs\n\
            file.lean:42:4: error: tactic 'simp' failed\nunsolved goals\nx : Nat\n⊢ x + 0 = x\n✔ [4/20] Built Aux\n";
        let (_, diag) = format_cmd_failure("error: build failed\n", stdout, "lake build failed");
        assert!(diag.contains("file.lean:42:4: error:"));
        assert!(diag.contains("⊢ x + 0 = x"));
        assert!(!diag.contains("✔ [1/20] Built"));
        assert!(diag.lines().count() <= 40);
        assert!(diag.chars().count() <= 4_000);

        let mut huge = String::from("file.lean:42:4: error: unsolved goals\n");
        for i in 0..60 {
            huge.push_str(&format!("h_{i} : {}\n", "a".repeat(120)));
        }
        let (_, bounded) = format_cmd_failure(&huge, "", "lake build failed");
        assert!(bounded.lines().count() <= 40);
        assert!(bounded.chars().count() <= 4_000);
        assert!(bounded.contains("file.lean:42:4: error:"));
    }

    #[test]
    fn pack_argv_batches_fits_19083_spec_roots_in_single_spawn() {
        let roots: Vec<String> = (0..19_083)
            .map(|i| format!("UPProtocol.Spec.Section.LongModuleName.theorem_{i:010}"))
            .collect();
        assert_eq!(roots[0].len(), 57);
        let batches = pack_argv_batches(&roots, 1_572_864);
        assert_eq!(batches.len(), 1);
        assert_eq!(batches[0].len(), 19_083);

        let mut cmd_default = Command::new("aeneas");
        apply_default_ocamlrunparam(&mut cmd_default, &|_| None);
        assert!(cmd_default.get_envs().any(
            |(k, v)| k == OsStr::new("OCAMLRUNPARAM") && v == Some(OsStr::new("s=512k,o=200"))
        ));

        let mut cmd_caller = Command::new("aeneas");
        apply_default_ocamlrunparam(&mut cmd_caller, &|k| {
            (k == "OCAMLRUNPARAM").then(|| OsString::from("b=1"))
        });
        assert!(
            !cmd_caller
                .get_envs()
                .any(|(k, _)| k == OsStr::new("OCAMLRUNPARAM"))
        );
    }

    #[test]
    #[cfg(unix)]
    fn nanoda_pipe_avoids_deadlock_and_preserves_nanoda_vs_leanexport_errors() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();
        let make_script = |name: &str, body: &str| {
            let p = tmp.path().join(name);
            fs::write(&p, body).unwrap();
            fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
            p
        };

        // >128 KiB producer + immediately failing consumer must not deadlock and must report NANODA_FAILED.
        let big_exp = make_script(
            "big-exp.sh",
            "#!/bin/sh\ni=0\nwhile [ \"$i\" -lt 256 ]; do\n  printf '%01024d\\n' 0\n  i=$((i + 1))\ndone\n",
        );
        let bad_nan = make_script(
            "bad-nan.sh",
            "#!/bin/sh\necho 'error: unpermitted axiom BadAx' >&2\nexit 1\n",
        );
        let err = run_nanoda_pipe(
            &["Mod".into()],
            &["Mod.thm".into()],
            OsStr::new(""),
            &big_exp,
            &bad_nan,
            None,
            1,
            tmp.path(),
        )
        .unwrap_err();
        assert_eq!(err.code, "NANODA_FAILED");
        assert!(err.message.contains("unpermitted axiom BadAx"));
        let nanoda_cfg: Value =
            serde_json::from_str(&fs::read_to_string(tmp.path().join("nanoda.json")).unwrap())
                .unwrap();
        let stack_bytes = nanoda_cfg["stack_size_bytes"].as_u64().unwrap();
        assert!(stack_bytes >= DEFAULT_NANODA_STACK_BYTES);

        // Exit code 141 (SIGPIPE) from leanexport + failing nanoda must also report NANODA_FAILED.
        let sigpipe_exp = make_script("sigpipe-exp.sh", "#!/bin/sh\nexit 141\n");
        let sigpipe_err = run_nanoda_pipe(
            &["Mod".into()],
            &["Mod.thm".into()],
            OsStr::new(""),
            &sigpipe_exp,
            &bad_nan,
            None,
            1,
            tmp.path(),
        )
        .unwrap_err();
        assert_eq!(sigpipe_err.code, "NANODA_FAILED");
        assert!(sigpipe_err.message.contains("unpermitted axiom BadAx"));

        // Failing leanexport + nanoda failing on empty EOF must report LEANEXPORT_FAILED (not NANODA_FAILED).
        let bad_exp = make_script(
            "bad-exp.sh",
            "#!/bin/sh\necho 'error: missing olean for Mod' >&2\nexit 2\n",
        );
        let eof_nan = make_script(
            "eof-nan.sh",
            "#!/bin/sh\ncat >/dev/null\necho 'error: unexpected EOF on stdin' >&2\nexit 1\n",
        );
        let exp_err = run_nanoda_pipe(
            &["Mod".into()],
            &["Mod.thm".into()],
            OsStr::new(""),
            &bad_exp,
            &eof_nan,
            None,
            1,
            tmp.path(),
        )
        .unwrap_err();
        assert_eq!(exp_err.code, "LEANEXPORT_FAILED");
        assert!(exp_err.message.contains("missing olean for Mod"));

        // Missing binary reports NANODA_IO with exit_code=2 and program name.
        let spawn_err = run_nanoda_pipe(
            &["Mod".into()],
            &["Mod.thm".into()],
            OsStr::new(""),
            Path::new("up-nonexistent-leanexport-bin"),
            &eof_nan,
            None,
            1,
            tmp.path(),
        )
        .unwrap_err();
        assert_eq!(spawn_err.code, "NANODA_IO");
        assert_eq!(spawn_err.exit_code, Some(2));
        assert!(spawn_err.message.contains("up-nonexistent-leanexport-bin"));
    }

    #[test]
    fn lean_check_json_fails_closed_on_missing_malformed_or_non_ok() {
        let valid =
            "ROOTS_READY UpDemo.ok\n{\"ok\":true,\"checked_modules\":[\"UpDemo\"],\"errors\":[]}\n";
        assert!(eval_proofs_lean_check(true, valid, "", "up proofs").is_empty());

        let outdated = eval_proofs_lean_check(
            true,
            "ROOTS_READY UpDemo.ok\n{\"ok\":true,\"version\":\"0.1.0-thin\",\"errors\":[]}\n",
            "",
            "up proofs",
        );
        assert_eq!(outdated.len(), 1);
        assert_eq!(outdated[0].code, "UP_LEAN_CHECK_OUTDATED");
        assert!(outdated[0].message.contains("checked_modules"));

        let invalid_cases = [
            "",
            "ROOTS_READY UpDemo.ok\n",
            "not json at all\n",
            "{\"ok\":true,\"errors\":[]\n",
            "{\"ok\":true,\"checked_modules\":[],\"errors\":[]}\ntrailing garbage\n",
            "[]\n",
            "{\"errors\":[]}\n",
            "{\"ok\":null,\"errors\":[]}\n",
            "{\"ok\":true}\n",
            "{\"ok\":true,\"errors\":\"none\"}\n",
            "{\"ok\":true,\"checked_modules\":\"UpDemo\",\"errors\":[]}\n",
            "{\"ok\":true,\"checked_modules\":[123],\"errors\":[]}\n",
        ];
        for raw in invalid_cases {
            let errs = eval_proofs_lean_check(true, raw, "", "up proofs");
            assert_eq!(errs.len(), 1, "expected 1 error for {raw:?}");
            assert_eq!(errs[0].code, "LEAN_CHECK_INVALID_JSON");
        }

        let false_ok = eval_proofs_lean_check(
            true,
            "{\"ok\":false,\"errors\":[\"SORRY_FORBIDDEN(UpDemo.foo)\"]}\n",
            "",
            "up proofs",
        );
        assert_eq!(false_ok.len(), 1);
        assert_eq!(false_ok[0].code, "LEAN_CHECK_INVALID_JSON");
        assert!(false_ok[0].message.contains("SORRY_FORBIDDEN(UpDemo.foo)"));

        let contradictory = eval_proofs_lean_check(
            true,
            "{\"ok\":true,\"errors\":[\"AXIOM_FORBIDDEN(UpDemo.bar)\"]}\n",
            "",
            "up proofs",
        );
        assert_eq!(contradictory.len(), 1);
        assert_eq!(contradictory[0].code, "LEAN_CHECK_INVALID_JSON");
        assert!(
            contradictory[0]
                .message
                .contains("AXIOM_FORBIDDEN(UpDemo.bar)")
        );

        let nonzero_json = eval_proofs_lean_check(
            false,
            "{\"ok\":false,\"errors\":[\"SORRY_FORBIDDEN(UpDemo.baz)\"]}\n",
            "",
            "up proofs",
        );
        assert_eq!(nonzero_json.len(), 1);
        assert_eq!(nonzero_json[0].code, "UP_LEAN_CHECK_FAILED");
        assert_eq!(nonzero_json[0].message, "SORRY_FORBIDDEN(UpDemo.baz)");

        let nonzero_raw = eval_proofs_lean_check(false, "", "panic: bad olean\n", "up proofs");
        assert_eq!(nonzero_raw.len(), 1);
        assert_eq!(nonzero_raw[0].code, "UP_LEAN_CHECK_FAILED");
        assert!(nonzero_raw[0].message.contains("panic: bad olean"));
    }

    #[test]
    #[cfg(unix)]
    fn run_with_tools_records_separate_extract_timer_and_fails_on_bad_ulc_json() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("demo");
        wr(
            &repo.join("safety-core/crates/up-demo/Cargo.toml"),
            "[package]\nname = \"up-demo\"\nversion = \"0.1.0\"\n",
        );
        wr(
            &repo.join("safety-core/crates/up-demo/src/lib.rs"),
            "pub fn ok() {}\n",
        );
        wr(
            &repo.join("safety-core/Cargo.lock"),
            "version = 4\n[[package]]\nname = \"up-demo\"\nversion = \"0.1.0\"\n",
        );
        wr(
            &repo.join("proofs/lean-toolchain"),
            &format!("{PINNED_LEAN_TOOLCHAIN}\n"),
        );
        wr(&repo.join("proofs/lakefile.toml"), "name = \"up-demo\"\n");
        wr(
            &repo.join("proofs/UpDemo/Funs.lean"),
            &format!("{SPDX_HEADER}namespace UpDemo\nend UpDemo\n"),
        );

        let make_exec = |name: &str, body: &str| {
            let p = tmp.path().join(name);
            wr(&p, body);
            fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
            p
        };
        let mock_charon = make_exec(
            "mock-charon",
            "#!/bin/sh\ndest=\"\"\nwhile [ \"$#\" -gt 0 ]; do\n  if [ \"$1\" = \"--dest-file\" ]; then\n    dest=\"$2\"\n    shift 2\n    continue\n  fi\n  shift\ndone\nprintf '%s' '{\"has_errors\":false,\"translated\":{}}' > \"$dest\"\n",
        );
        let mock_aeneas = make_exec(
            "mock-aeneas",
            "#!/bin/sh\ndest=\"\"\nwhile [ \"$#\" -gt 0 ]; do\n  if [ \"$1\" = \"-dest\" ]; then\n    dest=\"$2\"\n    shift 2\n    continue\n  fi\n  shift\ndone\nprintf '%s\\n' 'namespace UpDemo' 'end UpDemo' > \"$dest/Funs.lean\"\n",
        );
        let mock_lake = make_exec("mock-lake", "#!/bin/sh\nsleep 0.2\nexit 0\n");
        let mock_ulc = make_exec("mock-ulc", "#!/bin/sh\nprintf 'not-json\\n'\nexit 0\n");

        let args = ProofsArgs {
            crate_dir: None,
            crate_name: None,
            gen_dir: None,
            root: None,
            spec: None,
            update: false,
            extract_only: false,
            lake_only: false,
            clean: true,
            no_nanoda: true,
            jobs: Some(1),
        };
        let ctx = Ctx::new(repo, false);
        let (plan, spec_ext) = build_plan(&args, &ctx).unwrap();
        let tools = Tools {
            charon: mock_charon,
            aeneas: mock_aeneas,
            up_lean_check: mock_ulc,
            lake: mock_lake,
            nanoda: None,
            sysroot: None,
        };
        let out = run_with_tools(&args, plan, spec_ext, &tools, Instant::now(), false).unwrap();
        assert!(!out.ok);
        let extract_chk = out.checks.iter().find(|c| c.id == "extract").unwrap();
        let lake_chk = out.checks.iter().find(|c| c.id == "lake").unwrap();
        let ulc_chk = out.checks.iter().find(|c| c.id == "up-lean-check").unwrap();
        assert_eq!(extract_chk.status, "PASS");
        assert_eq!(lake_chk.status, "PASS");
        assert_eq!(ulc_chk.status, "FAIL");
        assert!(lake_chk.duration_ms >= 150);
        assert!(extract_chk.duration_ms < lake_chk.duration_ms);
        assert!(
            out.errors
                .iter()
                .any(|e| e.code == "LEAN_CHECK_INVALID_JSON")
        );
    }

    #[test]
    fn lake_only_ci_guard_banner_helper_and_flow() {
        let ci = |k: &str| (k == "CI").then(|| OsString::from("1"));
        let gha = |k: &str| (k == "GITHUB_ACTIONS").then(|| OsString::from("true"));
        let none = |_: &str| None;

        let ci_err = reject_lake_only_in_ci_with(true, &ci, "up proofs").unwrap_err();
        assert_eq!(ci_err.exit_code, 2);
        assert_eq!(ci_err.failure.code, "LAKE_ONLY_FORBIDDEN_IN_CI");

        let gha_err = reject_lake_only_in_ci_with(true, &gha, "up proofs").unwrap_err();
        assert_eq!(gha_err.exit_code, 2);
        assert_eq!(gha_err.failure.code, "LAKE_ONLY_FORBIDDEN_IN_CI");

        assert!(reject_lake_only_in_ci_with(false, &ci, "up proofs").is_ok());
        assert!(reject_lake_only_in_ci_with(true, &none, "up proofs").is_ok());

        let mut ctx = Ctx::new(PathBuf::from("."), false);
        assert!(should_emit_run_banner(&ctx));
        ctx.json = true;
        assert!(!should_emit_run_banner(&ctx));
        ctx.json = false;
        ctx.quiet = true;
        assert!(!should_emit_run_banner(&ctx));
        ctx.json = true;
        assert!(!should_emit_run_banner(&ctx));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            let tmp = tempfile::tempdir().unwrap();
            let repo = tmp.path().join("demo");
            wr(
                &repo.join("safety-core/crates/up-demo/Cargo.toml"),
                "[package]\nname = \"up-demo\"\nversion = \"0.1.0\"\n",
            );
            wr(
                &repo.join("safety-core/crates/up-demo/src/lib.rs"),
                "pub fn ok() {}\n",
            );
            wr(
                &repo.join("safety-core/Cargo.lock"),
                "version = 4\n[[package]]\nname = \"up-demo\"\nversion = \"0.1.0\"\n",
            );
            wr(
                &repo.join("proofs/lean-toolchain"),
                &format!("{PINNED_LEAN_TOOLCHAIN}\n"),
            );
            wr(&repo.join("proofs/lakefile.toml"), "name = \"up-demo\"\n");
            wr(
                &repo.join("proofs/UpDemo/Funs.lean"),
                &format!("{SPDX_HEADER}namespace UpDemo\nend UpDemo\n"),
            );

            let make_exec = |name: &str, body: &str| {
                let p = tmp.path().join(name);
                wr(&p, body);
                fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
                p
            };
            let lake_args_log = tmp.path().join("lake-args.txt");
            let forbidden_sentinel = tmp.path().join("must-not-run");
            let mock_lake = make_exec(
                "mock-lake",
                &format!(
                    "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"{}\"\nexit 0\n",
                    lake_args_log.display()
                ),
            );
            let forbidden_script = format!(
                "#!/bin/sh\ntouch \"{}\"\nexit 99\n",
                forbidden_sentinel.display()
            );
            let mock_charon = make_exec("mock-charon", &forbidden_script);
            let mock_ulc = make_exec("mock-ulc", &forbidden_script);

            let args = ProofsArgs {
                crate_dir: None,
                crate_name: None,
                gen_dir: None,
                root: Some("UpDemo.SingleMod".into()),
                spec: None,
                update: false,
                extract_only: false,
                lake_only: true,
                clean: true,
                no_nanoda: false,
                jobs: Some(2),
            };
            let run_ctx = Ctx::new(repo, false);
            let (plan, spec_ext) = build_plan(&args, &run_ctx).unwrap();
            let tools = Tools {
                charon: mock_charon,
                aeneas: PathBuf::new(),
                up_lean_check: mock_ulc,
                lake: mock_lake,
                nanoda: None,
                sysroot: None,
            };
            let out = run_with_tools(&args, plan, spec_ext, &tools, Instant::now(), false).unwrap();
            assert!(out.ok);
            assert_eq!(out.meta.get("lake_only"), Some(&json!(true)));
            assert_eq!(out.meta.get("extract_only"), Some(&json!(false)));
            assert_eq!(out.meta.get("nanoda"), Some(&json!(false)));

            let extract_chk = out.checks.iter().find(|c| c.id == "extract").unwrap();
            assert_eq!(extract_chk.status, "SKIP");
            assert_eq!(extract_chk.detail, "SKIP (--lake-only)");

            let lake_chk = out.checks.iter().find(|c| c.id == "lake").unwrap();
            assert_eq!(lake_chk.status, "PASS");
            assert_eq!(lake_chk.detail, "UpDemo.SingleMod");

            let kernel_chk = out.checks.iter().find(|c| c.id == "kernel").unwrap();
            assert_eq!(kernel_chk.status, "SKIP");
            assert_eq!(kernel_chk.detail, "SKIP (--lake-only)");

            let recorded = fs::read_to_string(&lake_args_log).unwrap();
            let argv: Vec<&str> = recorded.lines().collect();
            assert!(argv.contains(&"--packages"));
            assert!(argv.iter().any(|a| a.ends_with("lake-packages.json")));
            assert!(argv.contains(&"build"));
            assert!(argv.contains(&"UpDemo.SingleMod"));
            assert!(!forbidden_sentinel.exists());
        }
    }

    #[test]
    fn cfg_charon_blocks_multiline_multi_attr_and_inner_module_bypasses() {
        // 1. Multi-line #[cfg(\n not(charon)\n)] on non-cold item & #[cfg(\n charon\n)]
        let multiline_not = "#[cfg(\n    not(charon)\n)]\npub fn sneaky() -> u32 { 1 }\n";
        let mut errs = Vec::new();
        check_cfg_charon_source("ml.rs", multiline_not, &mut errs);
        assert_eq!(errs.len(), 1, "got {errs:?}");
        assert_eq!(errs[0].code, "CHARON_SCOPE_ESCAPE");
        assert_eq!(errs[0].location.as_deref(), Some("ml.rs:1"));

        let multiline_wrapped = "#[cfg(\n    charon\n)]\nfn a() {}\n\
            #[cfg(all(\n    not(charon),\n    not(feature = \"extra\")\n))]\nfn b() {}\n";
        let mut wrap_errs = Vec::new();
        check_cfg_charon_source("wrap.rs", multiline_wrapped, &mut wrap_errs);
        assert_eq!(wrap_errs.len(), 2, "got {wrap_errs:?}");
        assert!(wrap_errs.iter().all(|e| e.code == "CHARON_CFG_FORBIDDEN"));
        assert_eq!(wrap_errs[0].location.as_deref(), Some("wrap.rs:1"));
        assert_eq!(wrap_errs[1].location.as_deref(), Some("wrap.rs:5"));

        // 2. Multi-line cfg!(\n charon\n)
        let multiline_macro =
            "pub fn f() -> u32 {\n    if cfg!(\n        charon\n    ) { 0 } else { 1 }\n}\n";
        let mut mac_errs = Vec::new();
        check_cfg_charon_source("mac.rs", multiline_macro, &mut mac_errs);
        assert_eq!(mac_errs.len(), 1, "got {mac_errs:?}");
        assert_eq!(mac_errs[0].code, "CHARON_CFG_MACRO_FORBIDDEN");
        assert_eq!(mac_errs[0].location.as_deref(), Some("mac.rs:2"));

        // 3. Multi-attribute cfg_attr smuggled path= and cfg(false)
        for bad_attr in [
            "#[cfg_attr(not(charon), allow(dead_code), path = \"x.rs\")]\nmod inner;\n",
            "#[cfg_attr(not(charon), allow(dead_code), cfg(false))]\npub fn gone() {}\n",
            "#[cfg_attr(\n    not(charon),\n    allow(dead_code),\n    path = \"hidden.rs\"\n)]\nmod inner;\n",
            "#![cfg_attr(not(charon), allow(dead_code), cfg(false))]\n",
            "#![cfg_attr(not(charon), derive(Debug))]\n",
        ] {
            let mut attr_errs = Vec::new();
            check_cfg_charon_source("attr.rs", bad_attr, &mut attr_errs);
            assert_eq!(
                attr_errs.len(),
                1,
                "expected 1 error for {bad_attr:?}: {attr_errs:?}"
            );
            assert_eq!(attr_errs[0].code, "CHARON_CFG_FORBIDDEN");
        }

        // 4. Inner #![cfg(not(charon))] followed by mod cold {} must unconditionally fail
        let inner_escape = "#![cfg(not(charon))]\nmod cold {}\npub fn unverified() -> u32 { 7 }\n";
        let mut inner_errs = Vec::new();
        check_cfg_charon_source("inner.rs", inner_escape, &mut inner_errs);
        assert_eq!(inner_errs.len(), 1, "got {inner_errs:?}");
        assert_eq!(inner_errs[0].code, "CHARON_CFG_FORBIDDEN");
        assert_eq!(inner_errs[0].location.as_deref(), Some("inner.rs:1"));

        // 5. Passing controls: multi-attr allowlisted outer cfg_attr + pure-lint inner cfg_attr
        let ok_src = "#![cfg_attr(not(charon), allow(dead_code), warn(unused))]\n\
            #[cfg_attr(not(charon), derive(Debug), allow(dead_code))]\n\
            #[cfg_attr(\n    not(charon),\n    derive(Clone, PartialEq),\n    expect(clippy::all),\n)]\n\
            pub struct Good(u32);\n\
            #[cfg(\n    not(charon)\n)]\n\
            mod cold {}\n";
        let mut ok_errs = Vec::new();
        check_cfg_charon_source("ok.rs", ok_src, &mut ok_errs);
        assert!(ok_errs.is_empty(), "unexpected errors: {ok_errs:?}");
    }

    #[test]
    fn detect_ro_store_rebuild_catches_lake5_built_and_ignores_local_modules() {
        // Lake 5.0 completed Built lines for external spec trigger when spec_ro=true
        assert!(
            detect_ro_store_rebuild("✔ [3/7] Built UPProtocol.Spec.Basics", "", true, false)
                .is_some()
        );
        // Same UPProtocol Built line ignored when spec_ro=false (spec_dir absent)
        assert!(
            detect_ro_store_rebuild("✔ [3/7] Built UPProtocol.Spec.Basics", "", false, true)
                .is_none()
        );
        // Local UpCore Built line never false-positives
        assert!(detect_ro_store_rebuild("✔ [1/4] Built UpCore.Types", "", true, true).is_none());
        // Mathlib, Aeneas, ProofWidgets, Batteries, Aesop, Qq & bundled RO packages trigger
        for line in [
            "✔ [2/5] Built Mathlib.Init",
            "✔ [2/5] Built Batteries.Data.List",
            "✔ [2/5] Built ProofWidgets.Data.Html",
            "[2/5] Building proofwidgets/widgetPackageLock",
            "✔ [2/5] Built Aesop.Main",
            "✔ [2/5] Built Qq.Macro",
            "✔ [2/5] Built ImportGraph.RequiredModules",
            "✔ [2/5] Built Plausible.Sampleable",
            "✔ [2/5] Built LeanSearchClient.Syntax",
            "✔ [2/5] Built Cli.Basic",
        ] {
            assert!(
                detect_ro_store_rebuild(line, "", false, true).is_some(),
                "expected RO rebuild match for: {line}"
            );
        }
        assert!(detect_ro_store_rebuild("", "✔ [2/5] Built Aeneas.Std", false, true).is_some());
        assert!(
            detect_ro_store_rebuild("✔ [1/4] Built ClientProofs.Basic", "", true, true).is_none()
        );
        // Disabled when neither store is read-only
        assert!(
            detect_ro_store_rebuild("✔ [3/7] Built UPProtocol.Spec.Basics", "", false, false)
                .is_none()
        );
    }

    #[test]
    fn ci_dev_flag_guards_reject_affirmative_values_and_allow_explicit_false() {
        for (var, val) in [
            ("CI", "yes"),
            ("CI", "YES"),
            ("CI", "on"),
            ("CI", "1"),
            ("CI", "true"),
            ("GITHUB_ACTIONS", "yes"),
            ("GITHUB_ACTIONS", "on"),
            ("GITHUB_ACTIONS", "true"),
        ] {
            let lk = |k: &str| (k == var).then(|| OsString::from(val));
            let no_nan = reject_no_nanoda_in_ci_with(true, &lk, "up proofs").unwrap_err();
            assert_eq!(no_nan.exit_code, 2, "{var}={val} --no-nanoda");
            assert_eq!(no_nan.failure.code, "NANODA_REQUIRED_IN_CI");

            let ext_only = reject_extract_only_in_ci_with(true, &lk, "up proofs").unwrap_err();
            assert_eq!(ext_only.exit_code, 2, "{var}={val} --extract-only");
            assert_eq!(ext_only.failure.code, "EXTRACT_ONLY_FORBIDDEN_IN_CI");

            let lake_only = reject_lake_only_in_ci_with(true, &lk, "up proofs").unwrap_err();
            assert_eq!(lake_only.exit_code, 2, "{var}={val} --lake-only");
            assert_eq!(lake_only.failure.code, "LAKE_ONLY_FORBIDDEN_IN_CI");
        }

        for val in ["0", "false", "FALSE", "no", "NO", "off", "OFF", "", "   "] {
            let lk = |k: &str| (k == "CI").then(|| OsString::from(val));
            assert!(reject_no_nanoda_in_ci_with(true, &lk, "up proofs").is_ok());
            assert!(reject_extract_only_in_ci_with(true, &lk, "up proofs").is_ok());
            assert!(reject_lake_only_in_ci_with(true, &lk, "up proofs").is_ok());
        }

        let unset = |_: &str| None;
        assert!(reject_no_nanoda_in_ci_with(true, &unset, "up proofs").is_ok());
        assert!(reject_extract_only_in_ci_with(true, &unset, "up proofs").is_ok());
        assert!(reject_lake_only_in_ci_with(true, &unset, "up proofs").is_ok());
    }

    #[test]
    fn cfg_charon_enforces_raw_identifier_cfg_and_cfg_attr_consistently() {
        assert_eq!(cfg_attr_kind("r#cfg"), Some("cfg"));
        assert_eq!(cfg_attr_kind("::core::r#cfg"), Some("cfg"));
        assert_eq!(cfg_attr_kind("r#core::r#cfg_attr"), Some("cfg_attr"));
        assert_eq!(cfg_attr_kind("r#"), None);
        assert_eq!(cfg_attr_kind("core::::cfg"), None);
        assert_eq!(cfg_attr_kind("r#r#cfg"), None);

        let mut scope_errs = Vec::new();
        check_cfg_charon_source(
            "raw_scope.rs",
            "#[r#cfg(not(charon))]\npub fn hidden() -> u32 { 1 }\n",
            &mut scope_errs,
        );
        assert_eq!(scope_errs.len(), 1, "got {scope_errs:?}");
        assert_eq!(scope_errs[0].code, "CHARON_SCOPE_ESCAPE");
        assert_eq!(scope_errs[0].location.as_deref(), Some("raw_scope.rs:1"));

        for (file, src) in [
            ("raw_inner.rs", "#![r#cfg(not(charon))]\nmod cold {}\n"),
            ("raw_pos.rs", "#[r#cfg(charon)]\nfn only_charon() {}\n"),
            (
                "raw_inline.rs",
                "#[r#cfg_attr(not(charon), inline(never))]\npub fn hot() {}\n",
            ),
            (
                "raw_path.rs",
                "#[::core::r#cfg(charon)]\nfn qualified() {}\n",
            ),
        ] {
            let mut errs = Vec::new();
            check_cfg_charon_source(file, src, &mut errs);
            assert_eq!(errs.len(), 1, "expected 1 error for {src:?}: {errs:?}");
            assert_eq!(errs[0].code, "CHARON_CFG_FORBIDDEN");
        }

        let mut ok_errs = Vec::new();
        check_cfg_charon_source(
            "raw_ok.rs",
            "#[r#cfg_attr(not(charon), allow(dead_code))]\npub fn ok() -> u32 { 0 }\n",
            &mut ok_errs,
        );
        assert!(ok_errs.is_empty(), "unexpected errors: {ok_errs:?}");
    }

    #[test]
    fn integration_rejects_ambiguous_multi_default_targets_without_explicit_root() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("up-tck");
        wr(
            &repo.join("proofs/integration/lakefile.toml"),
            "name = \"integration\"\ndefaultTargets = [\"First\", \"Second\"]\n",
        );
        let ctx = Ctx::new(repo.clone(), false);
        let err = build_plan_with(&proof_args(&[]), &ctx, &|_| None)
            .err()
            .unwrap();
        assert_eq!(err.exit_code, 2);
        assert_eq!(err.failure.code, "AMBIGUOUS_INTEGRATION_ROOT");

        let (explicit, _) =
            build_plan_with(&proof_args(&["--root", "Second"]), &ctx, &|_| None).unwrap();
        assert_eq!(explicit.roots(), ["Second"]);

        wr(
            &repo.join("proofs/integration/lakefile.toml"),
            "name = \"integration\"\ndefaultTargets = [\"First\"]\n",
        );
        let (single, _) = build_plan_with(&proof_args(&[]), &ctx, &|_| None).unwrap();
        assert_eq!(single.roots(), ["First"]);
    }

    #[test]
    fn empty_repo_role_preserves_automatic_up_tck_integration_and_nested_pin() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("repo");
        wr(
            &repo.join("qm/crates/up-tck/Cargo.toml"),
            "[package]\nname = \"up-tck\"\nversion = \"0.1.0\"\n",
        );
        wr(
            &repo.join("proofs/integration/lakefile.toml"),
            "name = \"integration\"\ndefaultTargets = [\"Integration\"]\n",
        );
        let ctx = Ctx::new(repo.clone(), false);
        for blank in ["", "   "] {
            let env = |k: &str| (k == "UP_REPO_ROLE").then(|| OsString::from(blank));
            let (plan, _) = build_plan_with(&proof_args(&[]), &ctx, &env).unwrap();
            assert_eq!(
                plan.proofs_dir,
                canonical_or(&repo.join("proofs/integration"))
            );
            assert_eq!(plan.roots(), ["Integration"]);
            assert!(plan.extractions().next().is_none());
        }
        let explicit_role = |k: &str| (k == "UP_REPO_ROLE").then(|| OsString::from("up-tck"));
        let (plan, _) = build_plan_with(&proof_args(&[]), &ctx, &explicit_role).unwrap();
        assert_eq!(plan.roots(), ["Integration"]);

        // Nested integration SPEC_PIN.json wins over outer/registry pins unless UP_SPEC_PIN is set.
        let nested_sha = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let outer_sha = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let env_sha = "cccccccccccccccccccccccccccccccccccccccc";
        wr(
            &repo.join("proofs/SPEC_PIN.json"),
            &json!({"commit": outer_sha}).to_string(),
        );
        wr(
            &repo.join("proofs/integration/SPEC_PIN.json"),
            &json!({"commit": nested_sha}).to_string(),
        );
        assert_eq!(read_spec_pin(&repo, &|_| None).unwrap(), nested_sha);
        let custom_pin = tmp.path().join("override-pin.json");
        wr(&custom_pin, &json!({"commit": env_sha}).to_string());
        let env_pin = |k: &str| (k == "UP_SPEC_PIN").then(|| custom_pin.as_os_str().to_os_string());
        assert_eq!(read_spec_pin(&repo, &env_pin).unwrap(), env_sha);
    }

    #[test]
    fn orphan_lean_file_detector_flags_unimported_files_and_ignores_templates_and_lake() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path();
        wr(&p.join("lakefile.lean"), "-- root lakefile ignored\n");
        wr(&p.join("AllProofs.lean"), "import Sub.Good\n");
        wr(&p.join("Sub/Good.lean"), "def ok : Nat := 1\n");
        wr(&p.join("Sub/FunsExternal_Template.lean"), "-- template\n");
        wr(&p.join(".lake/build/Hidden.lean"), "-- lake dir ignored\n");
        wr(&p.join("Sub/Orphan.lean"), "theorem bad : 1 = 2 := rfl\n");

        let audited: HashSet<String> = ["AllProofs", "Sub.Good"]
            .into_iter()
            .map(String::from)
            .collect();
        let errs = check_orphan_lean_files(p, &audited);
        assert_eq!(errs.len(), 1, "{errs:?}");
        assert_eq!(errs[0].code, "ORPHAN_LEAN_FILE");
        assert!(errs[0].message.contains("Sub.Orphan"));

        let mut all_audited = audited;
        all_audited.insert("Sub.Orphan".to_string());
        assert!(check_orphan_lean_files(p, &all_audited).is_empty());
    }

    #[test]
    #[cfg(unix)]
    fn multi_crate_scoped_and_full_orphan_checks_and_outdated_ulc_fail_closed() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("multi");
        for (krate, gen_dir) in [("crate-a", "CrateA"), ("crate-b", "CrateB")] {
            wr(
                &repo.join(format!("safety-core/crates/{krate}/Cargo.toml")),
                &format!("[package]\nname = \"{krate}\"\nversion = \"0.1.0\"\n"),
            );
            wr(
                &repo.join(format!("safety-core/crates/{krate}/src/lib.rs")),
                "pub fn ok() {}\n",
            );
            wr(
                &repo.join(format!("proofs/{gen_dir}/Funs.lean")),
                &format!("{SPDX_HEADER}namespace {gen_dir}\nend {gen_dir}\n"),
            );
            wr(
                &repo.join(format!("proofs/{gen_dir}AllProofs.lean")),
                &format!("import {gen_dir}.Funs\n"),
            );
        }
        wr(
            &repo.join("safety-core/Cargo.lock"),
            "version = 4\n[[package]]\nname = \"crate-a\"\nversion = \"0.1.0\"\n\
             [[package]]\nname = \"crate-b\"\nversion = \"0.1.0\"\n",
        );
        wr(
            &repo.join("proofs/lean-toolchain"),
            &format!("{PINNED_LEAN_TOOLCHAIN}\n"),
        );
        wr(
            &repo.join("proofs/lakefile.toml"),
            "name = \"multi\"\n[[lean_lib]]\nname = \"CrateA\"\n[[lean_lib]]\nname = \"CrateB\"\n",
        );
        wr(
            &repo.join("proofs/proofs.toml"),
            "[[crates]]\nname = \"crate-a\"\ngen_dir = \"CrateA\"\nroot = \"CrateAAllProofs\"\n\
             [[crates]]\nname = \"crate-b\"\ngen_dir = \"CrateB\"\nroot = \"CrateBAllProofs\"\n",
        );

        let make_exec = |name: &str, body: &str| {
            let p = tmp.path().join(name);
            wr(&p, body);
            fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
            p
        };
        let mock_charon = make_exec(
            "mock-charon",
            "#!/bin/sh\ndest=\"\"\nwhile [ \"$#\" -gt 0 ]; do\n  if [ \"$1\" = \"--dest-file\" ]; then\n    dest=\"$2\"\n    shift 2\n    continue\n  fi\n  shift\ndone\nprintf '%s' '{\"has_errors\":false,\"translated\":{}}' > \"$dest\"\n",
        );
        let mock_aeneas = make_exec(
            "mock-aeneas",
            "#!/bin/sh\ndest=\"\"\nns=\"\"\nwhile [ \"$#\" -gt 0 ]; do\n  if [ \"$1\" = \"-dest\" ]; then\n    dest=\"$2\"\n    shift 2\n    continue\n  fi\n  if [ \"$1\" = \"-namespace\" ]; then\n    ns=\"$2\"\n    shift 2\n    continue\n  fi\n  shift\ndone\nprintf '%s\\n' \"namespace $ns\" \"end $ns\" > \"$dest/Funs.lean\"\n",
        );
        let mock_lake = make_exec("mock-lake", "#!/bin/sh\nexit 0\n");
        let ulc_args_log = tmp.path().join("ulc-args.txt");
        let mock_ulc = make_exec(
            "mock-ulc",
            &format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"{}\"\n\
                 root=\"$2\"\n\
                 case \"$root\" in\n\
                   CrateAAllProofs) printf '%s\\n' '{{\"ok\":true,\"checked_modules\":[\"CrateAAllProofs\",\"CrateA.Funs\"],\"errors\":[]}}' ;;\n\
                   CrateBAllProofs) printf '%s\\n' '{{\"ok\":true,\"checked_modules\":[\"CrateBAllProofs\",\"CrateB.Funs\"],\"errors\":[]}}' ;;\n\
                   *) exit 1 ;;\n\
                 esac\n",
                ulc_args_log.display()
            ),
        );
        let base_args = |crate_name: Option<&str>| ProofsArgs {
            crate_dir: None,
            crate_name: crate_name.map(str::to_string),
            gen_dir: None,
            root: None,
            spec: None,
            update: false,
            extract_only: false,
            lake_only: false,
            clean: true,
            no_nanoda: true,
            jobs: Some(1),
        };
        let tools = Tools {
            charon: mock_charon.clone(),
            aeneas: mock_aeneas.clone(),
            up_lean_check: mock_ulc,
            lake: mock_lake.clone(),
            nanoda: None,
            sysroot: None,
        };
        let ctx = Ctx::new(repo.clone(), false);

        // (a) Scoped --crate-name run in a multi-crate repo must NOT pass --check-orphans or flag sibling crates.
        let scoped_args = base_args(Some("crate-a"));
        let (scoped_plan, spec_ext) = build_plan(&scoped_args, &ctx).unwrap();
        let scoped_out = run_with_tools(
            &scoped_args,
            scoped_plan,
            spec_ext,
            &tools,
            Instant::now(),
            false,
        )
        .unwrap();
        assert!(scoped_out.ok, "{:?}", scoped_out.errors);
        let recorded = fs::read_to_string(&ulc_args_log).unwrap();
        assert!(!recorded.contains("--check-orphans"), "args={recorded}");

        // (b) Full multi-crate run passes when all files are covered, and catches an unimported orphan file.
        let full_args = base_args(None);
        let (clean_plan, spec_ext) = build_plan(&full_args, &ctx).unwrap();
        let clean_out = run_with_tools(
            &full_args,
            clean_plan,
            spec_ext,
            &tools,
            Instant::now(),
            false,
        )
        .unwrap();
        assert!(clean_out.ok, "{:?}", clean_out.errors);

        wr(
            &repo.join("proofs/Orphan/Bad.lean"),
            "theorem bad : 1 = 2 := rfl\n",
        );
        let (orphan_plan, spec_ext) = build_plan(&full_args, &ctx).unwrap();
        let orphan_out = run_with_tools(
            &full_args,
            orphan_plan,
            spec_ext,
            &tools,
            Instant::now(),
            false,
        )
        .unwrap();
        assert!(!orphan_out.ok);
        assert!(
            orphan_out
                .errors
                .iter()
                .any(|e| e.code == "ORPHAN_LEAN_FILE" && e.message.contains("Orphan.Bad")),
            "{:?}",
            orphan_out.errors
        );

        // (c) Partial target failure must NOT emit spurious ORPHAN_LEAN_FILE errors for the failed crate.
        let mock_ulc_partial_fail = make_exec(
            "mock-ulc-fail",
            "#!/bin/sh\nroot=\"$2\"\n\
             case \"$root\" in\n\
               CrateAAllProofs) printf '%s\\n' '{\"ok\":false,\"errors\":[\"SORRY_FORBIDDEN(CrateA.bad)\"]}'; exit 1 ;;\n\
               CrateBAllProofs) printf '%s\\n' '{\"ok\":true,\"checked_modules\":[\"CrateBAllProofs\",\"CrateB.Funs\"],\"errors\":[]}' ;;\n\
             esac\n",
        );
        let fail_tools = Tools {
            charon: mock_charon.clone(),
            aeneas: mock_aeneas.clone(),
            up_lean_check: mock_ulc_partial_fail,
            lake: mock_lake.clone(),
            nanoda: None,
            sysroot: None,
        };
        let (fail_plan, spec_ext) = build_plan(&full_args, &ctx).unwrap();
        let fail_out = run_with_tools(
            &full_args,
            fail_plan,
            spec_ext,
            &fail_tools,
            Instant::now(),
            false,
        )
        .unwrap();
        assert!(!fail_out.ok);
        assert!(
            fail_out
                .errors
                .iter()
                .any(|e| e.code == "UP_LEAN_CHECK_FAILED")
        );
        assert!(
            !fail_out.errors.iter().any(|e| e.code == "ORPHAN_LEAN_FILE"),
            "spurious orphan errors on target failure: {:?}",
            fail_out.errors
        );

        // (d) Outdated up-lean-check lacking checked_modules fails closed with UP_LEAN_CHECK_OUTDATED.
        let mock_ulc_old = make_exec(
            "mock-ulc-old",
            "#!/bin/sh\nprintf '%s\\n' '{\"ok\":true,\"version\":\"0.1.0-thin\",\"errors\":[]}'\n",
        );
        let old_tools = Tools {
            charon: mock_charon,
            aeneas: mock_aeneas,
            up_lean_check: mock_ulc_old,
            lake: mock_lake,
            nanoda: None,
            sysroot: None,
        };
        let (old_plan, spec_ext) = build_plan(&scoped_args, &ctx).unwrap();
        let old_out = run_with_tools(
            &scoped_args,
            old_plan,
            spec_ext,
            &old_tools,
            Instant::now(),
            false,
        )
        .unwrap();
        assert!(!old_out.ok);
        assert!(
            old_out
                .errors
                .iter()
                .any(|e| e.code == "UP_LEAN_CHECK_OUTDATED"),
            "{:?}",
            old_out.errors
        );
    }

    #[test]
    #[cfg(unix)]
    fn multi_crate_single_configured_target_checks_orphans_when_unscoped_only() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("multi-single");
        for krate in ["crate-a", "crate-b"] {
            wr(
                &repo.join(format!("safety-core/crates/{krate}/Cargo.toml")),
                &format!("[package]\nname = \"{krate}\"\nversion = \"0.1.0\"\n"),
            );
            wr(
                &repo.join(format!("safety-core/crates/{krate}/src/lib.rs")),
                "pub fn ok() {}\n",
            );
        }
        wr(
            &repo.join("safety-core/Cargo.lock"),
            "version = 4\n[[package]]\nname = \"crate-a\"\nversion = \"0.1.0\"\n\
             [[package]]\nname = \"crate-b\"\nversion = \"0.1.0\"\n",
        );
        wr(
            &repo.join("proofs/CrateA/Funs.lean"),
            &format!("{SPDX_HEADER}namespace CrateA\nend CrateA\n"),
        );
        wr(
            &repo.join("proofs/CrateAAllProofs.lean"),
            "import CrateA.Funs\n",
        );
        wr(
            &repo.join("proofs/Orphan/Bad.lean"),
            "theorem bad : 1 = 2 := rfl\n",
        );
        wr(
            &repo.join("proofs/lean-toolchain"),
            &format!("{PINNED_LEAN_TOOLCHAIN}\n"),
        );
        wr(
            &repo.join("proofs/lakefile.toml"),
            "name = \"multi-single\"\n[[lean_lib]]\nname = \"CrateA\"\n",
        );
        wr(
            &repo.join("proofs/proofs.toml"),
            "[[crates]]\nname = \"crate-a\"\ngen_dir = \"CrateA\"\nroot = \"CrateAAllProofs\"\n",
        );

        let make_exec = |name: &str, body: &str| {
            let p = tmp.path().join(name);
            wr(&p, body);
            fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
            p
        };
        let ulc_args_log = tmp.path().join("ulc-args.txt");
        let tools = Tools {
            charon: make_exec(
                "mock-charon",
                "#!/bin/sh\nwhile [ \"$#\" -gt 0 ]; do [ \"$1\" = --dest-file ] && printf '%s' '{\"has_errors\":false,\"translated\":{}}' > \"$2\"; shift; done\n",
            ),
            aeneas: make_exec(
                "mock-aeneas",
                "#!/bin/sh\ndest=\"\"; ns=\"\"\nwhile [ \"$#\" -gt 0 ]; do case \"$1\" in -dest) dest=\"$2\";; -namespace) ns=\"$2\";; esac; shift; done\nprintf 'namespace %s\\nend %s\\n' \"$ns\" \"$ns\" > \"$dest/Funs.lean\"\n",
            ),
            up_lean_check: make_exec(
                "mock-ulc",
                &format!(
                    "#!/bin/sh\nprintf '%s\\n' \"$*\" > \"{}\"\n\
                     proj=\"\"; chk=0\n\
                     while [ \"$#\" -gt 0 ]; do case \"$1\" in --project) proj=\"$2\";; --check-orphans) chk=1;; esac; shift; done\n\
                     if [ \"$chk\" -eq 1 ] && [ -f \"$proj/Orphan/Bad.lean\" ]; then\n\
                       printf '%s\\n' '{{\"ok\":false,\"errors\":[\"ORPHAN_LEAN_FILE(Orphan/Bad.lean)\"]}}'; exit 1\n\
                     fi\n\
                     printf '%s\\n' '{{\"ok\":true,\"checked_modules\":[\"CrateAAllProofs\",\"CrateA.Funs\"],\"errors\":[]}}'\n",
                    ulc_args_log.display()
                ),
            ),
            lake: make_exec("mock-lake", "#!/bin/sh\nexit 0\n"),
            nanoda: None,
            sysroot: None,
        };
        let ctx = Ctx::new(repo, false);
        for (extra, expect_orphans) in [
            (&["--clean", "--no-nanoda", "--jobs", "1"][..], true),
            (
                &[
                    "--clean",
                    "--no-nanoda",
                    "--jobs",
                    "1",
                    "--crate-name",
                    "crate-a",
                ][..],
                false,
            ),
        ] {
            let args = proof_args(extra);
            let (plan, spec_ext) = build_plan(&args, &ctx).unwrap();
            assert!(plan.multi_crate && plan.targets.len() == 1);
            let out = run_with_tools(&args, plan, spec_ext, &tools, Instant::now(), false).unwrap();
            let recorded = fs::read_to_string(&ulc_args_log).unwrap();
            assert_eq!(
                recorded.contains("--check-orphans"),
                expect_orphans,
                "args={recorded}"
            );
            assert_eq!(out.ok, !expect_orphans, "{:?}", out.errors);
            assert_eq!(
                out.errors
                    .iter()
                    .any(|e| e.message.contains("ORPHAN_LEAN_FILE")),
                expect_orphans,
                "{:?}",
                out.errors
            );
        }
    }
}
