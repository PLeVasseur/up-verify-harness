// SPDX-License-Identifier: Apache-2.0

//! Zero-subprocess workspace boundary, profile layout, diagnostic lane,
//! wire-out isolation, and dependency graph auditor (`up boundary`).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ffi::OsStr;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::time::Instant;

use serde_json::json;
use toml::{Table, Value as TomlValue};
use walkdir::WalkDir;

use crate::cli::BoundaryArgs;
use crate::common::{
    CheckResult, CliError, Ctx, Failure, RunOutcome, canonical_or, strip_rust_comments_and_strings,
};
use crate::registry::{CANONICAL_QM_README_GLOSS, Registry, RepoEntry, WorkspaceProfile};

// Defensive guard preventing accidental reintroduction of retired C-ABI crates.
const RETIRED_C_ABI: [&str; 2] = ["up-safety-abi", "up-safety-bridge"];
const WORKSPACES: [&str; 3] = ["safety-core", "safety-bindings", "qm"];
const SKIP_DIRS: [&str; 4] = [".git", "target", ".lake", "node_modules"];
const DIAG_DIR: &str = "verification/diagnostics";
const PROTO_STEMS: &str = "protobuf rust-protobuf prost protoc pbjson quick-protobuf \
    micropb femtopb puroro pb-rs buffa protox grpcio tonic";

type CoreIds = BTreeSet<(String, Option<String>)>;

#[derive(Default)]
struct RepoScan {
    manifests: Vec<PathBuf>,
    lockfiles: Vec<PathBuf>,
    cargo_configs: Vec<PathBuf>,
    clippy_configs: Vec<PathBuf>,
    rs_files: Vec<PathBuf>,
}

impl RepoScan {
    fn collect(repo: &Path) -> Self {
        let mut s = Self::default();
        let keep = |e: &walkdir::DirEntry| {
            e.depth() == 0 || !SKIP_DIRS.iter().any(|d| e.file_name() == OsStr::new(d))
        };
        for e in WalkDir::new(repo).into_iter().filter_entry(keep).flatten() {
            let Ok(rel) = e.path().strip_prefix(repo) else {
                continue;
            };
            if e.depth() == 0 {
                continue;
            }
            let (ft, name) = (e.file_type(), e.file_name());
            if ft.is_symlink() && name == ".cargo" {
                for c in ["config", "config.toml"] {
                    if e.path().join(c).symlink_metadata().is_ok() {
                        s.cargo_configs.push(rel.join(c));
                    }
                }
                continue;
            }
            if !(ft.is_file() || ft.is_symlink()) {
                continue;
            }
            let dot = rel.parent().and_then(Path::file_name) == Some(OsStr::new(".cargo"));
            match name.to_str() {
                Some("Cargo.toml") => s.manifests.push(rel.to_path_buf()),
                Some("Cargo.lock") => s.lockfiles.push(rel.to_path_buf()),
                Some("config" | "config.toml") if dot => s.cargo_configs.push(rel.to_path_buf()),
                Some("clippy.toml" | ".clippy.toml") => s.clippy_configs.push(rel.to_path_buf()),
                _ if rel.extension() == Some(OsStr::new("rs")) => {
                    s.rs_files.push(rel.to_path_buf())
                }
                _ => {}
            }
        }
        for v in [
            &mut s.manifests,
            &mut s.lockfiles,
            &mut s.cargo_configs,
            &mut s.clippy_configs,
            &mut s.rs_files,
        ] {
            v.sort();
        }
        s.cargo_configs.dedup();
        s
    }
}

struct Pkg {
    name: String,
    rel: PathBuf,
    deps: Vec<Dep>,
    features: BTreeMap<String, Vec<String>>,
}

struct Dep {
    name: String,
    key: String,
    normal: bool,
    opt: bool,
    def_feats: bool,
    dep_feats: bool,
    targeted: bool,
    path: Option<PathBuf>,
}

struct DiagLane {
    name: String,
    pkg: String,
    doc: Table,
    lock_pkgs: BTreeSet<String>,
}

#[derive(Default)]
struct WsAudit {
    name: &'static str,
    pkgs: Vec<Pkg>,
    lock_pkgs: BTreeSet<String>,
    core_ids: CoreIds,
}

struct Auditor<'a> {
    repo: &'a Path,
    role: &'a str,
    entry: Option<&'a RepoEntry>,
    registry: &'a Registry,
    scan: &'a RepoScan,
    wire_crates: BTreeSet<String>,
    cli_crates: BTreeSet<String>,
    scanned_miri: BTreeSet<PathBuf>,
    errors: Vec<Failure>,
}

/// Execute `up boundary` against `ctx.repo` and return a structured [`RunOutcome`].
pub fn run(args: &BoundaryArgs, ctx: &Ctx) -> Result<RunOutcome, CliError> {
    let started = Instant::now();
    if !ctx.repo.is_dir() {
        let msg = format!("repository `{}` does not exist", ctx.repo.display());
        return Err(CliError::config("REPO_NOT_FOUND", msg)
            .with_next("up -C \"<existing-repo-dir>\" boundary"));
    }
    let repo = ctx.canonical_repo();
    let registry = Registry::discover(args.registry.as_deref(), &repo)?;
    let entry = registry.resolve_repo(args.role.as_deref(), &repo);
    let base = repo.file_name().and_then(OsStr::to_str);
    let has_lake = repo.join("lakefile.toml").is_file() || repo.join("lakefile.lean").is_file();
    let is_lean = args.profile.is_none()
        && (args
            .role
            .as_deref()
            .is_some_and(|n| registry.is_lean_repo(n))
            || (entry.is_none() && (base.is_some_and(|n| registry.is_lean_repo(n)) || has_lake)));
    let role = args
        .role
        .as_deref()
        .or_else(|| entry.map(|e| e.name.as_str()))
        .or(is_lean.then_some("up-spec-lean4"))
        .or(base)
        .unwrap_or("unknown");

    let wire_crates = registry
        .wire_and_transport_crate_names()
        .into_iter()
        .map(norm_crate)
        .collect();
    let mut cli_crates = BTreeSet::from(["up-cli".to_string()]);
    for r in &registry.repositories {
        if r.profile() == WorkspaceProfile::HarnessToolbox || registry.is_harness_repo(&r.name) {
            cli_crates.extend(r.crates.iter().map(|c| norm_crate(&c.name)));
        }
    }
    let scan = RepoScan::collect(&repo);
    let mut aud = Auditor {
        repo: &repo,
        role,
        entry,
        registry: &registry,
        scan: &scan,
        wire_crates,
        cli_crates,
        scanned_miri: BTreeSet::new(),
        errors: Vec::new(),
    };
    let (profile_label, staged) = if is_lean {
        aud.check_lean_repo();
        ("spec-lean4", "spec-lean4")
    } else {
        let has = |w: &str| repo.join(w).is_dir();
        let profile = args.profile.unwrap_or_else(|| match entry {
            Some(e) if registry.is_harness_repo(&e.name) => WorkspaceProfile::HarnessToolbox,
            Some(e) => e.profile(),
            None if registry.is_harness_repo(role) => WorkspaceProfile::HarnessToolbox,
            None if has("safety-core") && has("qm") => WorkspaceProfile::DualWorkspace,
            None if has("safety-core") => WorkspaceProfile::PureCore,
            None if has("safety-bindings") => WorkspaceProfile::AuditedBinding,
            None if has("qm") => WorkspaceProfile::QmOnly,
            None => WorkspaceProfile::BootstrapOnly,
        });
        (
            profile.as_str(),
            aud.check_rust_repo(profile, args.profile.is_some()),
        )
    };

    let elapsed = started.elapsed();
    let ms = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX);
    let check = if aud.errors.is_empty() {
        CheckResult::pass(
            "boundary",
            ms,
            format!("{role} ({profile_label}, {staged})"),
        )
    } else {
        CheckResult::fail("boundary", ms, format!("{} error(s)", aud.errors.len()))
    };
    Ok(
        RunOutcome::from_checks("boundary", &repo, vec![check], aud.errors, elapsed)
            .with_meta("role", json!(role))
            .with_meta("profile", json!(profile_label))
            .with_meta("staged_state", json!(staged))
            .with_meta("PRODUCT_QUALIFICATION_PASS", json!(false)),
    )
}

impl Auditor<'_> {
    fn err(&mut self, loc: &str, code: &'static str, msg: impl Into<String>) {
        self.errors.push(
            Failure::new(code, msg)
                .at(loc)
                .with_next(boundary_next_hint(code, loc)),
        );
    }

    fn err_p(&mut self, p: &Path, code: &'static str, msg: impl Into<String>) {
        self.err(&p.display().to_string(), code, msg);
    }

    fn no_sym(&mut self, path: &Path, loc: &str, code: &'static str) -> bool {
        let sym = is_symlink(path);
        if sym {
            self.err(
                loc,
                code,
                format!("`{loc}` must be a regular file or directory, not a symlink"),
            );
        }
        sym
    }

    fn parse_toml(&mut self, path: &Path, loc: &str) -> Option<Table> {
        let res = fs::read_to_string(path)
            .map_err(|e| format!("cannot read `{loc}`: {e}"))
            .and_then(|s| {
                toml::from_str::<Table>(&s).map_err(|e| format!("invalid TOML in `{loc}`: {e}"))
            });
        res.map_err(|m| self.err(loc, "INVALID_CARGO_TOML", m)).ok()
    }

    fn is_up_rust_banned(&self, name: &str) -> bool {
        let n = norm_crate(name);
        self.wire_crates.contains(n.as_str())
            || n == "up-wire"
            || n.starts_with("up-wire-")
            || n.starts_with("up-transport-")
            || PROTO_STEMS
                .split_whitespace()
                .any(|s| n == s || n.strip_prefix(s).is_some_and(|r| r.starts_with('-')))
            || RETIRED_C_ABI.contains(&n.as_str())
    }

    fn check_patch_replace(&mut self, loc: &str, doc: &Table) {
        if doc.contains_key("patch") {
            self.err(
                loc,
                "FORBIDDEN_CARGO_PATCH_TABLE",
                format!("`[patch]` table is forbidden in `{loc}`"),
            );
        }
        if doc.contains_key("replace") {
            self.err(
                loc,
                "FORBIDDEN_CARGO_REPLACE_TABLE",
                format!("`[replace]` table is forbidden in `{loc}`"),
            );
        }
    }

    fn check_bans(&mut self, loc: &str, name: &str, wire_code: &'static str) -> bool {
        if RETIRED_C_ABI.contains(&norm_crate(name).as_str()) {
            self.err(
                loc,
                "RETIRED_C_ABI_FORBIDDEN",
                format!("retired C-ABI crate `{name}` is forbidden"),
            );
            return true;
        }
        if self.role == "up-rust" && self.is_up_rust_banned(name) {
            self.err(
                loc,
                wire_code,
                format!("forbidden wire/transport/Protobuf crate `{name}` in `up-rust`"),
            );
            return true;
        }
        false
    }

    fn check_lean_repo(&mut self) {
        let (r, scan) = (self.repo, self.scan);
        if r.join("shell").symlink_metadata().is_ok() {
            self.err(
                "shell",
                "LEGACY_SHELL_DIR_FORBIDDEN",
                "legacy `shell/` workspace directory is forbidden; use `qm/` instead",
            );
        }
        if !r.join("lakefile.toml").is_file() {
            self.err(
                "lakefile.toml",
                "LEAN_MISSING_LAKEFILE",
                "Lean repository is missing root `lakefile.toml`",
            );
        }
        if !r.join("lean-toolchain").is_file() {
            self.err(
                "lean-toolchain",
                "LEAN_MISSING_TOOLCHAIN",
                "Lean repository is missing root `lean-toolchain`",
            );
        }
        self.no_sym(
            &r.join(".lake/packages"),
            ".lake/packages",
            "LEAN_LAKE_PACKAGES_SYMLINK_FORBIDDEN",
        );
        for p in &scan.manifests {
            self.err_p(
                p,
                "LEAN_REPO_CARGO_MANIFEST_FORBIDDEN",
                format!(
                    "Cargo manifest `{}` is forbidden in a Lean repository",
                    p.display()
                ),
            );
        }
    }

    fn check_rust_repo(&mut self, profile: WorkspaceProfile, forced: bool) -> &'static str {
        let (r, scan) = (self.repo, self.scan);
        let no_root = !matches!(
            profile,
            WorkspaceProfile::HarnessToolbox | WorkspaceProfile::BootstrapOnly
        );
        if r.join("shell").symlink_metadata().is_ok() {
            self.err(
                "shell",
                "LEGACY_SHELL_DIR_FORBIDDEN",
                "legacy `shell/` workspace directory is forbidden; use `qm/` instead",
            );
        }
        if no_root && r.join("Cargo.toml").symlink_metadata().is_ok() {
            self.err(
                "Cargo.toml",
                "ROOT_CARGO_TOML_FORBIDDEN",
                "top-level `Cargo.toml` is forbidden; use sibling workspaces (`safety-core/`, `safety-bindings/`, `qm/`)",
            );
        }
        if no_root && r.join("Cargo.lock").symlink_metadata().is_ok() {
            self.err(
                "Cargo.lock",
                "ROOT_CARGO_LOCK_FORBIDDEN",
                "top-level `Cargo.lock` is forbidden; each sibling workspace owns its own `Cargo.lock`",
            );
        }
        for rel in &scan.cargo_configs {
            if rel == Path::new(".cargo/config") || rel == Path::new(".cargo/config.toml") {
                self.err_p(
                    rel,
                    "LAYOUT_CARGO_CONFIG_FORBIDDEN",
                    format!("repo-level `{}` is forbidden", rel.display()),
                );
            } else if WORKSPACES.iter().any(|w| rel.starts_with(w))
                || rel.starts_with("verification")
            {
                self.err_p(
                    rel,
                    "FORBIDDEN_CARGO_CONFIG",
                    format!(
                        "nested `{}` is forbidden in workspace/verification dirs",
                        rel.display()
                    ),
                );
            }
        }
        if profile == WorkspaceProfile::BootstrapOnly {
            for p in &scan.manifests {
                self.err_p(
                    p,
                    "BOOTSTRAP_CARGO_MANIFEST_FORBIDDEN",
                    format!(
                        "Cargo manifest `{}` is forbidden under `bootstrap-only`",
                        p.display()
                    ),
                );
            }
            for p in &scan.lockfiles {
                self.err_p(
                    p,
                    "BOOTSTRAP_CARGO_LOCK_FORBIDDEN",
                    format!(
                        "lockfile `{}` is forbidden under `bootstrap-only`",
                        p.display()
                    ),
                );
            }
            if r.join(DIAG_DIR).symlink_metadata().is_ok() {
                self.err(
                    DIAG_DIR,
                    "BOOTSTRAP_DIAG_LANE_FORBIDDEN",
                    "diagnostic lanes are forbidden under `bootstrap-only`",
                );
            }
            return "bootstrap-only";
        }
        if profile == WorkspaceProfile::HarnessToolbox {
            return self.audit_harness_toolbox();
        }
        let any_ws = WORKSPACES
            .iter()
            .any(|w| r.join(w).symlink_metadata().is_ok());
        if !forced && scan.manifests.is_empty() && !any_ws {
            return "bootstrap-empty";
        }

        let (mut active, mut staged) = (Vec::new(), "complete");
        for ws in WORKSPACES {
            let wp = r.join(ws);
            if self.no_sym(&wp, ws, "WORKSPACE_SYMLINK_FORBIDDEN") {
                continue;
            }
            let exists = wp.is_dir();
            let req = profile.required_workspaces().contains(&ws);
            let opt = profile.optional_workspaces().contains(&ws)
                || (ws == "qm"
                    && profile == WorkspaceProfile::AuditedBinding
                    && self.entry.is_none_or(|e| {
                        e.has_nested_safety_bindings()
                            && e.profile() == WorkspaceProfile::DualWorkspace
                    }));
            let bind_ok = !(ws == "safety-bindings" && opt)
                || self.entry.is_none_or(RepoEntry::has_nested_safety_bindings);
            if ws == "qm" && profile == WorkspaceProfile::DualWorkspace && !forced && !exists {
                staged = "staged-pure-core";
            } else if exists && (req || opt) && bind_ok {
                active.push(ws);
            } else if exists && (req || opt) {
                self.err(
                    ws,
                    "UNDECLARED_SAFETY_BINDINGS_FORBIDDEN",
                    format!(
                        "`{ws}/` present but `{}` does not declare nested safety bindings",
                        self.role
                    ),
                );
            } else if req {
                self.err(
                    ws,
                    "MISSING_REQUIRED_WORKSPACE",
                    format!(
                        "required workspace `{ws}/` is missing for `{}`",
                        profile.as_str()
                    ),
                );
            } else if exists {
                self.err(
                    ws,
                    "DISALLOWED_WORKSPACE_FORBIDDEN",
                    format!(
                        "workspace `{ws}/` is not allowed for `{}`",
                        profile.as_str()
                    ),
                );
            }
        }
        for rel in &scan.manifests {
            if rel == Path::new("Cargo.toml") {
                continue;
            }
            let parts: Vec<&str> = rel.iter().filter_map(OsStr::to_str).collect();
            match parts.as_slice() {
                ["safety-core" | "safety-bindings" | "qm", ..]
                | ["verification", "diagnostics", _, "Cargo.toml"] => {}
                ["verification", ..] => self.err_p(
                    rel,
                    "DIAG_STRAY_CARGO_TOML",
                    format!("stray manifest `{}` under `verification/`", rel.display()),
                ),
                _ => self.err_p(
                    rel,
                    "STRAY_CARGO_MANIFEST",
                    format!(
                        "stray Cargo manifest `{}` outside allowed workspaces",
                        rel.display()
                    ),
                ),
            }
        }
        let audits: Vec<WsAudit> = active.iter().map(|&w| self.audit_workspace(w)).collect();
        let diag_names = self.audit_diagnostic_lanes(&active, &audits);
        self.audit_workspace_deps(&audits, &diag_names);
        staged
    }

    fn audit_harness_toolbox(&mut self) -> &'static str {
        let (r, scan) = (self.repo, self.scan);
        if scan.manifests.is_empty() {
            return "bootstrap-empty";
        }
        for rel in &scan.manifests {
            let (abs, loc) = (r.join(rel), rel.display().to_string());
            if self.no_sym(&abs, &loc, "MANIFEST_SYMLINK_FORBIDDEN") {
                continue;
            }
            let Some(doc) = self.parse_toml(&abs, &loc) else {
                continue;
            };
            if let Some(p) = toml_table(&doc, "package").and_then(|t| toml_str(t, "name")) {
                self.check_bans(&loc, p, "RETIRED_C_ABI_FORBIDDEN");
            }
            for d in self.parse_deps(None, abs.parent().unwrap_or(r), &loc, &doc) {
                if d.path.as_deref().is_some_and(|p| !inside_repo(p, r)) {
                    self.err(
                        &loc,
                        "PRODUCT_DEP_ESCAPES_REPO",
                        format!("path dependency `{}` escapes the repository root", d.name),
                    );
                }
                self.check_bans(&loc, &d.name, "RETIRED_C_ABI_FORBIDDEN");
            }
        }
        for rel in &scan.lockfiles {
            let (abs, loc) = (r.join(rel), rel.display().to_string());
            if !self.no_sym(&abs, &loc, "LOCKFILE_SYMLINK_FORBIDDEN") {
                self.audit_lockfile(&abs, &loc, false);
            }
        }
        "harness-toolbox"
    }

    fn audit_workspace(&mut self, ws: &'static str) -> WsAudit {
        let scan = self.scan;
        let mut audit = WsAudit {
            name: ws,
            ..Default::default()
        };
        let (ws_dir, ws_loc) = (self.repo.join(ws), format!("{ws}/Cargo.toml"));
        let (ws_rel, ws_toml) = (PathBuf::from(&ws_loc), ws_dir.join("Cargo.toml"));
        if self.no_sym(&ws_toml, &ws_loc, "MANIFEST_SYMLINK_FORBIDDEN") {
            return audit;
        }
        if !ws_toml.is_file() {
            self.err(
                &ws_loc,
                "MISSING_WORKSPACE_MANIFEST",
                format!("workspace `{ws}/` is missing `{ws_loc}`"),
            );
            return audit;
        }
        let (lock, lock_loc) = (ws_dir.join("Cargo.lock"), format!("{ws}/Cargo.lock"));
        if !self.no_sym(&lock, &lock_loc, "LOCKFILE_SYMLINK_FORBIDDEN") {
            if !lock.is_file() {
                self.err(
                    &lock_loc,
                    "MISSING_WORKSPACE_LOCKFILE",
                    format!("workspace `{ws}/` is missing committed `{lock_loc}`"),
                );
            } else {
                (audit.lock_pkgs, audit.core_ids) = self.audit_lockfile(&lock, &lock_loc, false);
            }
        }
        let mut docs = BTreeMap::new();
        for rel in std::iter::once(&ws_rel).chain(
            scan.manifests
                .iter()
                .filter(|r| r.starts_with(ws) && **r != ws_rel),
        ) {
            let (abs, loc) = (self.repo.join(rel), rel.display().to_string());
            if self.no_sym(&abs, &loc, "MANIFEST_SYMLINK_FORBIDDEN") {
                continue;
            }
            let Some(doc) = self.parse_toml(&abs, &loc) else {
                continue;
            };
            self.check_patch_replace(&loc, &doc);
            if *rel == ws_rel {
                self.audit_ws_root(ws, &ws_dir, &ws_loc, &doc);
            }
            docs.insert(rel.clone(), doc);
        }
        if ws == "qm"
            && !fs::read_to_string(self.repo.join("README.md"))
                .is_ok_and(|s| s.contains(CANONICAL_QM_README_GLOSS))
        {
            self.err(
                "README.md",
                "QM_MISSING_README_GLOSS",
                format!(
                    "README.md is missing the required canonical `qm/` gloss: {CANONICAL_QM_README_GLOSS}"
                ),
            );
        }
        let empty = Table::new();
        let ws_doc = docs.get(&ws_rel).cloned().unwrap_or(empty);
        let diag_root = canonical_or(&self.repo.join(DIAG_DIR));
        let other_ws_roots: Vec<PathBuf> = WORKSPACES
            .iter()
            .filter(|&&other| other != ws)
            .map(|other| canonical_or(&self.repo.join(other)))
            .collect();
        let mut queue: VecDeque<PathBuf> = self
            .expand_members(ws, &ws_dir, &ws_doc, &docs)
            .into_iter()
            .collect();
        let mut visited: BTreeSet<PathBuf> = queue
            .iter()
            .map(|rel| canonical_or(&self.repo.join(rel)))
            .collect();
        while let Some(rel) = queue.pop_front() {
            let doc = match docs.get(&rel).cloned() {
                Some(d) => d,
                None => {
                    if rel.starts_with(ws) {
                        continue;
                    }
                    let (abs, loc) = (self.repo.join(&rel), rel.display().to_string());
                    if self.no_sym(&abs, &loc, "MANIFEST_SYMLINK_FORBIDDEN") {
                        continue;
                    }
                    let Some(parsed) = self.parse_toml(&abs, &loc) else {
                        continue;
                    };
                    self.check_patch_replace(&loc, &parsed);
                    docs.insert(rel.clone(), parsed.clone());
                    parsed
                }
            };
            let Some(pkg) = self.audit_member(ws, &ws_dir, &ws_doc, &rel, &doc) else {
                continue;
            };
            for dep in &pkg.deps {
                let Some(dep_dir) = dep.path.as_deref() else {
                    continue;
                };
                if !inside_repo(dep_dir, self.repo) {
                    continue;
                }
                let canon_dir = canonical_or(dep_dir);
                if canon_dir.starts_with(&diag_root)
                    || other_ws_roots.iter().any(|o| canon_dir.starts_with(o))
                {
                    continue;
                }
                let raw_manifest = dep_dir.join("Cargo.toml");
                let canon_manifest = canonical_or(&raw_manifest);
                if visited.contains(&canon_manifest) || raw_manifest.symlink_metadata().is_err() {
                    continue;
                }
                let Ok(dep_rel) = canon_manifest
                    .strip_prefix(self.repo)
                    .or_else(|_| raw_manifest.strip_prefix(self.repo))
                else {
                    continue;
                };
                let dep_rel = dep_rel.to_path_buf();
                if !dep_rel.starts_with(ws)
                    && self.no_sym(
                        &raw_manifest,
                        &dep_rel.display().to_string(),
                        "MANIFEST_SYMLINK_FORBIDDEN",
                    )
                {
                    visited.insert(canon_manifest);
                    continue;
                }
                if raw_manifest.is_file() && visited.insert(canon_manifest) {
                    queue.push_back(dep_rel);
                }
            }
            audit.pkgs.push(pkg);
        }
        self.audit_clippy(ws, &audit.pkgs);
        let pkg_dirs: BTreeSet<&Path> = audit
            .pkgs
            .iter()
            .filter_map(|p| p.rel.parent())
            .filter(|d| !d.as_os_str().is_empty() && !d.starts_with(ws))
            .collect();
        for rel in scan
            .rs_files
            .iter()
            .filter(|p| p.starts_with(ws) || pkg_dirs.iter().any(|d| p.starts_with(d)))
        {
            if !self.scanned_miri.insert(rel.clone()) {
                continue;
            }
            if let Ok(raw) = fs::read_to_string(self.repo.join(rel))
                && raw.contains("miri")
            {
                let in_tests = rel.components().any(|c| c.as_os_str() == "tests");
                let msg = if in_tests {
                    "`cfg(not(miri))` or `cfg_attr(miri, ignore)` skips tests under Miri"
                } else {
                    "`cfg(miri)` / `cfg_attr(miri, ...)` is forbidden in library/binary source"
                };
                for ln in scan_cfg_miri(&raw, in_tests) {
                    self.err(&format!("{}:{ln}", rel.display()), "MIRI_CFG_EVASION", msg);
                }
            }
        }
        audit
    }

    fn audit_ws_root(&mut self, ws: &str, ws_dir: &Path, loc: &str, doc: &Table) {
        let diag_root = self.repo.join(DIAG_DIR);
        let Some(wt) = toml_table(doc, "workspace") else {
            self.err(
                loc,
                "MISSING_WORKSPACE_TABLE",
                format!("`{loc}` is missing a `[workspace]` table"),
            );
            return;
        };
        for f in ["members", "default-members"] {
            for e in toml_strs(wt, f) {
                let n = normalize_path(&ws_dir.join(&e));
                if !n.starts_with(ws_dir) {
                    self.err(
                        loc,
                        "WORKSPACE_MEMBER_ESCAPES_WORKSPACE",
                        format!("workspace member `{e}` escapes `{ws}/`"),
                    );
                    if n.starts_with(&diag_root) {
                        self.err(
                            loc,
                            "PRODUCT_DEPENDS_ON_DIAG_LANE",
                            format!("workspace `{ws}/` must not include diagnostic lane `{e}`"),
                        );
                    }
                }
            }
        }
        if ws == "safety-core" || ws == "safety-bindings" {
            let ok = toml_table(doc, "profile")
                .and_then(|p| toml_table(p, "release"))
                .is_some_and(|r| {
                    r.get("opt-level").and_then(TomlValue::as_integer) == Some(2)
                        && toml_str(r, "panic") == Some("abort")
                        && r.get("overflow-checks").and_then(TomlValue::as_bool) == Some(true)
                        && !r.contains_key("package")
                        && !r.contains_key("build-override")
                });
            if !ok {
                self.err(
                    loc,
                    "SAFETY_RELEASE_PROFILE_INVALID",
                    format!(
                        "`{loc}` `[profile.release]` must set opt-level=2, panic=\"abort\", overflow-checks=true, no overrides"
                    ),
                );
            }
        }
    }

    fn expand_members(
        &mut self,
        ws: &str,
        ws_dir: &Path,
        ws_doc: &Table,
        docs: &BTreeMap<PathBuf, Table>,
    ) -> Vec<PathBuf> {
        let mut out = BTreeSet::new();
        if ws_doc.contains_key("package") {
            out.insert(PathBuf::from(ws).join("Cargo.toml"));
        }
        let Some(wt) = toml_table(ws_doc, "workspace") else {
            return out.into_iter().collect();
        };
        let clean = |raw: &str| {
            let s = raw.replace('\\', "/");
            let t = s.trim_start_matches("./").trim_end_matches('/');
            if t == "." {
                String::new()
            } else {
                t.to_string()
            }
        };
        let excl: Vec<String> = toml_strs(wt, "exclude").iter().map(|p| clean(p)).collect();
        let is_excl = |d: &str| {
            excl.iter().any(|x| {
                glob_match(x.as_bytes(), d.as_bytes())
                    || (!x.is_empty() && d.starts_with(&format!("{x}/")))
            })
        };
        for raw in toml_strs(wt, "members") {
            if !normalize_path(&ws_dir.join(&raw)).starts_with(ws_dir) {
                continue;
            }
            let pat = clean(&raw);
            let mut matched = false;
            for r in docs.keys() {
                let Some(dir) = r.strip_prefix(ws).ok().and_then(Path::parent) else {
                    continue;
                };
                let d = dir.to_string_lossy().replace('\\', "/");
                if glob_match(pat.as_bytes(), d.as_bytes()) && !is_excl(&d) {
                    out.insert(r.clone());
                    matched = true;
                }
            }
            if !matched && !pat.contains(['*', '?']) && !is_excl(&pat) {
                let rel = PathBuf::from(ws).join(&pat).join("Cargo.toml");
                if !is_symlink(&self.repo.join(&rel)) {
                    self.err_p(
                        &rel,
                        "INVALID_CARGO_TOML",
                        format!(
                            "workspace member manifest `{}` does not exist",
                            rel.display()
                        ),
                    );
                }
            }
        }
        out.into_iter().collect()
    }

    fn audit_clippy(&mut self, ws: &str, pkgs: &[Pkg]) {
        let root_rel = PathBuf::from(ws).join("clippy.toml");
        let has_root = self.repo.join(&root_rel).symlink_metadata().is_ok();
        let mdirs: BTreeSet<PathBuf> = pkgs
            .iter()
            .filter_map(|p| p.rel.parent().map(Path::to_path_buf))
            .collect();
        let mut covered = BTreeSet::new();
        for r in self
            .scan
            .clippy_configs
            .iter()
            .filter(|r| r.starts_with(ws))
        {
            let (loc, abs) = (r.display().to_string(), self.repo.join(r));
            let parent = r.parent().map(Path::to_path_buf);
            let is_dot = r.file_name() == Some(OsStr::new(".clippy.toml"));
            let is_root = *r == root_rel;
            let member_ok = !is_dot
                && !has_root
                && ws != "qm"
                && parent.as_ref().is_some_and(|p| mdirs.contains(p));
            if is_dot || (!is_root && !member_ok) {
                self.err(
                    &loc,
                    "CLIPPY_TOML_SHADOW_FORBIDDEN",
                    format!("`{loc}` shadows workspace clippy config"),
                );
            } else if !self.no_sym(&abs, &loc, "CLIPPY_TOML_SYMLINK_FORBIDDEN")
                && let Some(t) = self.parse_toml(&abs, &loc)
            {
                if t.is_empty() {
                    self.err(&loc, "CLIPPY_TOML_EMPTY", format!("`{loc}` is empty"));
                } else if !is_root && let Some(p) = parent {
                    covered.insert(p);
                }
            }
        }
        if ws == "qm" && !has_root {
            self.err(
                "qm/clippy.toml",
                "QM_MISSING_CLIPPY_TOML",
                "missing `qm/clippy.toml`",
            );
        }
        if ws == "safety-core" && !has_root && (mdirs.is_empty() || !mdirs.is_subset(&covered)) {
            self.err(
                "safety-core/clippy.toml",
                "SAFETY_CORE_MISSING_CLIPPY_TOML",
                "missing `safety-core/clippy.toml` (or per-crate `clippy.toml`)",
            );
        }
    }

    fn audit_member(
        &mut self,
        ws: &str,
        ws_dir: &Path,
        ws_doc: &Table,
        rel: &Path,
        doc: &Table,
    ) -> Option<Pkg> {
        let loc = rel.display().to_string();
        let Some(pkg) = toml_table(doc, "package") else {
            self.err(
                &loc,
                "INVALID_CARGO_TOML",
                format!("`{loc}` missing `[package]`"),
            );
            return None;
        };
        let Some(name) = toml_str(pkg, "name")
            .filter(|s| !s.is_empty())
            .map(str::to_string)
        else {
            self.err(
                &loc,
                "INVALID_CARGO_TOML",
                format!("`{loc}` missing `[package].name`"),
            );
            return None;
        };
        self.check_bans(&loc, &name, "UP_RUST_WIRE_OR_PROTO_DEP_FORBIDDEN");
        let ws_pkg = toml_table(ws_doc, "workspace").and_then(|w| toml_table(w, "package"));
        let pstr = |k: &str| match pkg.get(k) {
            Some(TomlValue::String(s)) => Some(s.clone()),
            Some(TomlValue::Table(t)) if t.get("workspace") == Some(&TomlValue::Boolean(true)) => {
                ws_pkg.and_then(|w| toml_str(w, k)).map(str::to_string)
            }
            _ => None,
        };
        let edition = pstr("edition").unwrap_or_else(|| "2015".into());
        let want_ed = if ws == "qm" { "2024" } else { "2021" };
        if edition != want_ed {
            self.err(
                &loc,
                "WRONG_CRATE_EDITION",
                format!(
                    "crate `{name}` uses edition `{edition}`, expected `{want_ed}` for `{ws}/`"
                ),
            );
        }
        let crate_rel = rel.parent().unwrap_or(Path::new(""));
        let crate_abs = self.repo.join(crate_rel);
        let lib_tbl = toml_table(doc, "lib");
        let lib_rel = crate_rel.join(
            lib_tbl
                .and_then(|l| toml_str(l, "path"))
                .unwrap_or("src/lib.rs"),
        );
        for t in lib_tbl.into_iter().chain(
            ["bin", "test", "bench", "example"]
                .into_iter()
                .flat_map(|k| toml_tables(doc, k)),
        ) {
            if let Some(ed) = toml_str(t, "edition")
                && ed != want_ed
                && ed != edition
            {
                let p =
                    toml_str(t, "path").map_or_else(|| rel.to_path_buf(), |s| crate_rel.join(s));
                self.err_p(
                    &p,
                    "WRONG_TARGET_EDITION",
                    format!(
                        "target `{}` edition `{ed}`, expected `{want_ed}`",
                        p.display()
                    ),
                );
            }
        }
        if ws == "safety-core" || ws == "safety-bindings" {
            let core = ws == "safety-core";
            let rv = pstr("rust-version");
            if !matches!(rv.as_deref(), Some("1.88" | "1.88.0")) {
                self.err(
                    &loc,
                    "WRONG_RUST_VERSION",
                    format!(
                        "crate `{name}` sets `rust-version = {}`, expected `1.88`",
                        rv.as_deref().unwrap_or("<missing>")
                    ),
                );
            }
            if matches!(pkg.get("build"), Some(TomlValue::String(_)))
                || crate_abs.join("build.rs").symlink_metadata().is_ok()
            {
                let c = if core {
                    "SAFETY_CORE_BUILD_SCRIPT_FORBIDDEN"
                } else {
                    "SAFETY_BINDINGS_BUILD_SCRIPT_FORBIDDEN"
                };
                self.err(
                    &loc,
                    c,
                    format!("build script forbidden in `{ws}/` crate `{name}`"),
                );
            }
            let has_pm = lib_tbl.is_some_and(|l| {
                toml_bool2(l, "proc-macro", "proc_macro") == Some(true)
                    || toml_strs(l, "crate-type")
                        .into_iter()
                        .chain(toml_strs(l, "crate_type"))
                        .any(|s| s == "proc-macro")
            });
            if has_pm {
                let c = if core {
                    "SAFETY_CORE_PROC_MACRO_FORBIDDEN"
                } else {
                    "SAFETY_BINDINGS_PROC_MACRO_FORBIDDEN"
                };
                self.err(
                    &loc,
                    c,
                    format!("proc-macro crate `{name}` forbidden in `{ws}/`"),
                );
            }
            let auto_bin = pkg.get("autobins") != Some(&TomlValue::Boolean(false))
                && has_auto_bin(crate_rel, &self.scan.rs_files);
            if !toml_tables(doc, "bin").is_empty() || auto_bin {
                let c = if core {
                    "SAFETY_CORE_BIN_TARGET_FORBIDDEN"
                } else {
                    "SAFETY_BINDINGS_BIN_TARGET_FORBIDDEN"
                };
                self.err(
                    &loc,
                    c,
                    format!("binary target forbidden in `{ws}/` crate `{name}`"),
                );
            }
            let lib_loc = lib_rel.display().to_string();
            let c_ns = if core {
                "SAFETY_CORE_MISSING_NO_STD"
            } else {
                "SAFETY_BINDINGS_MISSING_NO_STD"
            };
            let c_lr = if core {
                "SAFETY_CORE_MISSING_LIB_RS"
            } else {
                "SAFETY_BINDINGS_MISSING_LIB_RS"
            };
            match fs::read_to_string(self.repo.join(&lib_rel)) {
                Ok(raw) if !has_no_std_attr(&raw) => {
                    self.err(
                        &lib_loc,
                        c_ns,
                        format!("`{lib_loc}` missing top-level `#![no_std]`"),
                    );
                }
                Err(_) => {
                    self.err(
                        &lib_loc,
                        c_lr,
                        format!("safety crate `{name}` missing `{lib_loc}`"),
                    );
                }
                Ok(_) => {}
            }
            if !core {
                let mut test_files = BTreeSet::new();
                if pkg.get("autotests") != Some(&TomlValue::Boolean(false)) {
                    for r in &self.scan.rs_files {
                        if let Ok(inner) = r.strip_prefix(crate_rel) {
                            let parts: Vec<&str> = inner.iter().filter_map(OsStr::to_str).collect();
                            if matches!(parts.as_slice(), ["tests", _] | ["tests", _, "main.rs"]) {
                                test_files.insert(r.clone());
                            }
                        }
                    }
                }
                for t in toml_tables(doc, "test") {
                    if let Some(p) = toml_str(t, "path") {
                        test_files.insert(crate_rel.join(p));
                    } else if let Some(n) = toml_str(t, "name") {
                        let cand = crate_rel.join("tests").join(format!("{n}.rs"));
                        if self.repo.join(&cand).is_file() {
                            test_files.insert(cand);
                        }
                    }
                }
                for rel_test in test_files {
                    let tloc = rel_test.display().to_string();
                    if let Ok(raw) = fs::read_to_string(self.repo.join(&rel_test))
                        && !has_forbid_unsafe_attr(&raw)
                    {
                        self.err(
                            &tloc,
                            "SAFETY_BINDINGS_TEST_MISSING_FORBID_UNSAFE",
                            format!("test `{tloc}` in `safety-bindings/` missing `#![forbid(unsafe_code)]`"),
                        );
                    }
                }
            }
        }
        let deps = self.parse_deps(Some((ws_dir, ws_doc)), &crate_abs, &loc, doc);
        let mut features: BTreeMap<String, Vec<String>> = toml_table(doc, "features")
            .into_iter()
            .flatten()
            .map(|(k, v)| (k.clone(), toml_val_strs(v)))
            .collect();
        for d in &deps {
            let tok = format!("dep:{}", d.key);
            if d.opt
                && !features.contains_key(&d.key)
                && !features.values().flatten().any(|v| v == &tok)
            {
                features.insert(d.key.clone(), vec![tok]);
            }
        }
        Some(Pkg {
            name,
            rel: rel.to_path_buf(),
            deps,
            features,
        })
    }

    fn parse_deps(
        &mut self,
        ws: Option<(&Path, &Table)>,
        crate_abs: &Path,
        loc: &str,
        doc: &Table,
    ) -> Vec<Dep> {
        let ws_deps = ws
            .and_then(|(_, d)| toml_table(d, "workspace"))
            .and_then(|w| toml_table(w, "dependencies"));
        let targets = toml_table(doc, "target").into_iter().flat_map(|t| {
            t.values()
                .filter_map(TomlValue::as_table)
                .map(|m| (true, m))
        });
        let mut out = Vec::new();
        for (targeted, owner) in std::iter::once((false, doc)).chain(targets) {
            for (sec, normal) in [
                ("dependencies", true),
                ("dev-dependencies", false),
                ("dev_dependencies", false),
                ("build-dependencies", false),
                ("build_dependencies", false),
            ] {
                for (key, spec) in toml_table(owner, sec).into_iter().flatten() {
                    let tbl = spec.as_table();
                    let inh = ws.is_some()
                        && tbl.and_then(|t| t.get("workspace")) == Some(&TomlValue::Boolean(true));
                    let ws_val = inh.then(|| ws_deps.and_then(|d| d.get(key))).flatten();
                    if inh && ws_val.is_none() {
                        self.err(
                            loc,
                            "INVALID_CARGO_TOML",
                            format!("dependency `{key}` missing from `[workspace.dependencies]`"),
                        );
                    }
                    let wt = ws_val.and_then(TomlValue::as_table);
                    let (src, base) = if inh {
                        (wt, ws.map_or(crate_abs, |(d, _)| d))
                    } else {
                        (tbl, crate_abs)
                    };
                    let name = src
                        .and_then(|t| toml_str(t, "package"))
                        .unwrap_or(key)
                        .to_string();
                    let path = src
                        .and_then(|t| toml_str(t, "path"))
                        .map(|r| normalize_path(&base.join(r)));
                    let mdf =
                        tbl.and_then(|t| toml_bool2(t, "default-features", "default_features"));
                    let def_feats = if inh {
                        wt.and_then(|t| toml_bool2(t, "default-features", "default_features"))
                            .unwrap_or(true)
                            || mdf.unwrap_or(false)
                    } else {
                        mdf.unwrap_or(true)
                    };
                    let dep_feats = src.is_some_and(|t| !toml_strs(t, "features").is_empty())
                        || (inh && tbl.is_some_and(|t| !toml_strs(t, "features").is_empty()));
                    let opt = tbl
                        .and_then(|t| t.get("optional"))
                        .and_then(TomlValue::as_bool)
                        .unwrap_or(false);
                    out.push(Dep {
                        name,
                        key: key.clone(),
                        normal,
                        opt,
                        def_feats,
                        dep_feats,
                        targeted,
                        path,
                    });
                }
            }
        }
        out
    }

    fn audit_lockfile(
        &mut self,
        path: &Path,
        loc: &str,
        in_diag: bool,
    ) -> (BTreeSet<String>, CoreIds) {
        let (mut names, mut core_ids) = (BTreeSet::new(), BTreeSet::new());
        let Some(doc) = fs::read_to_string(path)
            .ok()
            .and_then(|r| toml::from_str::<Table>(&r).ok())
        else {
            self.err(
                loc,
                "INVALID_CARGO_LOCK",
                format!("invalid Cargo.lock `{loc}`"),
            );
            return (names, core_ids);
        };
        let mut core_n = 0usize;
        for pkg in toml_tables(&doc, "package") {
            let Some(name) = toml_str(pkg, "name") else {
                continue;
            };
            if norm_crate(name) == "up-core" {
                core_n += 1;
                let ver = toml_str(pkg, "version").unwrap_or("").into();
                core_ids.insert((ver, toml_str(pkg, "source").map(str::to_string)));
            }
            names.insert(name.to_string());
        }
        if core_n > 1 {
            self.err(
                loc,
                "UP_CORE_DIAMOND_SKEW",
                format!("`{loc}` resolves {core_n} duplicate `up-core` entries"),
            );
        }
        for name in &names {
            self.check_bans(loc, name, "UP_RUST_WIRE_OR_PROTO_DEP_FORBIDDEN");
            if in_diag && self.cli_crates.contains(norm_crate(name).as_str()) {
                self.err(
                    loc,
                    "DIAG_LANE_HARNESS_CLI_FORBIDDEN",
                    format!("diagnostic lane must not depend on harness CLI crate `{name}`"),
                );
            }
        }
        (names, core_ids)
    }

    fn audit_diagnostic_lanes(&mut self, active: &[&str], audits: &[WsAudit]) -> BTreeSet<String> {
        let (mut lane_names, diag_root) = (BTreeSet::new(), self.repo.join(DIAG_DIR));
        if self.no_sym(
            &self.repo.join("verification"),
            "verification",
            "VERIFICATION_SYMLINK_FORBIDDEN",
        ) || self.no_sym(&diag_root, DIAG_DIR, "DIAG_LANE_SYMLINK_FORBIDDEN")
        {
            return lane_names;
        }
        let Ok(rd) = fs::read_dir(&diag_root) else {
            return lane_names;
        };
        let mut entries: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
        entries.sort();
        let mut lanes = Vec::new();
        for path in entries {
            let Some(name) = path.file_name().and_then(OsStr::to_str).map(str::to_string) else {
                continue;
            };
            if name == ".cargo" {
                continue;
            }
            let rel = format!("{DIAG_DIR}/{name}");
            if self.no_sym(&path, &rel, "DIAG_LANE_SYMLINK_FORBIDDEN") {
                continue;
            }
            if !path.is_dir() {
                self.err(
                    &rel,
                    "DIAG_STRAY_ENTRY_FORBIDDEN",
                    format!("stray entry `{name}` under `{DIAG_DIR}/`"),
                );
                continue;
            }
            lane_names.insert(norm_crate(&name));
            let ok_name = name.starts_with(|c: char| c.is_ascii_lowercase())
                && name.bytes().all(|b| {
                    b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_')
                });
            if !ok_name {
                self.err(
                    &rel,
                    "DIAG_LANE_NAME_INVALID",
                    format!("invalid diagnostic lane name `{name}`"),
                );
            }
            let m_ok =
                self.check_lane_file(&path, "Cargo.toml", &rel, "DIAG_LANE_MANIFEST_MISSING");
            let l_ok =
                self.check_lane_file(&path, "Cargo.lock", &rel, "DIAG_LANE_LOCKFILE_MISSING");
            let lock_pkgs = if l_ok {
                self.audit_lockfile(&path.join("Cargo.lock"), &format!("{rel}/Cargo.lock"), true)
                    .0
            } else {
                BTreeSet::new()
            };
            let m_loc = format!("{rel}/Cargo.toml");
            let Some(doc) = m_ok
                .then(|| self.parse_toml(&path.join("Cargo.toml"), &m_loc))
                .flatten()
            else {
                continue;
            };
            let pkg = toml_table(&doc, "package")
                .and_then(|p| toml_str(p, "name"))
                .unwrap_or(&name)
                .to_string();
            self.check_bans(&m_loc, &pkg, "DIAG_LANE_UP_RUST_WIRE_DEP_FORBIDDEN");
            lane_names.insert(norm_crate(&pkg));
            lanes.push(DiagLane {
                name,
                pkg,
                doc,
                lock_pkgs,
            });
        }
        let ws_dirs: Vec<PathBuf> = active
            .iter()
            .map(|w| canonical_or(&self.repo.join(w)))
            .collect();
        let mdirs: BTreeSet<PathBuf> = audits
            .iter()
            .flat_map(|a| &a.pkgs)
            .filter_map(|p| p.rel.parent())
            .map(|d| canonical_or(&self.repo.join(d)))
            .collect();
        for (idx, lane) in lanes.iter().enumerate() {
            let rel = format!("{DIAG_DIR}/{}", lane.name);
            let (m, l, dir) = (
                format!("{rel}/Cargo.toml"),
                format!("{rel}/Cargo.lock"),
                self.repo.join(&rel),
            );
            self.check_patch_replace(&m, &lane.doc);
            let pt = toml_table(&lane.doc, "package");
            if pt.and_then(|p| p.get("publish")) != Some(&TomlValue::Boolean(false)) {
                self.err(
                    &m,
                    "DIAG_LANE_PUBLISH_NOT_FALSE",
                    format!("`{m}` must set `publish = false`"),
                );
            }
            if toml_table(&lane.doc, "workspace").is_none_or(|w| w.keys().any(|k| k != "resolver"))
            {
                self.err(
                    &m,
                    "DIAG_LANE_MISSING_STANDALONE_WORKSPACE",
                    format!("`{m}` needs standalone `[workspace]`"),
                );
            }
            if pt.is_some_and(|p| p.contains_key("workspace"))
                || lane.doc.values().any(uses_ws_inherit)
            {
                self.err(
                    &m,
                    "DIAG_LANE_WORKSPACE_INHERITANCE_FORBIDDEN",
                    format!("`{m}` must not inherit workspace"),
                );
            }
            for lp in &lane.lock_pkgs {
                if hits_other_lane(&lanes, idx, &lane_names, lp) {
                    self.err(
                        &l,
                        "DIAG_LANE_CROSS_LANE_EDGE_FORBIDDEN",
                        format!("lane `{}` lockfile hits lane `{lp}`", lane.name),
                    );
                }
            }
            for d in self.parse_deps(None, &dir, &m, &lane.doc) {
                if let Some(p) = d.path {
                    if !inside_repo(&p, self.repo) {
                        self.err(
                            &m,
                            "DIAG_LANE_DEP_ESCAPES_REPO",
                            format!("lane dep `{}` escapes repo", d.name),
                        );
                    } else {
                        let res = canonical_or(&p);
                        let ok = if mdirs.is_empty() {
                            ws_dirs.iter().any(|w| res.starts_with(w))
                        } else {
                            mdirs.contains(&res)
                        };
                        if res.starts_with(&diag_root) {
                            self.err(
                                &m,
                                "DIAG_LANE_CROSS_LANE_EDGE_FORBIDDEN",
                                format!("lane `{}` depends on lane `{}`", lane.name, d.name),
                            );
                        } else if !ok {
                            self.err(
                                &m,
                                "DIAG_LANE_INVALID_PATH_SUBJECT",
                                format!(
                                    "lane dep `{}` must target declared workspace crate",
                                    d.name
                                ),
                            );
                        }
                    }
                } else if hits_other_lane(&lanes, idx, &lane_names, &d.name) {
                    self.err(
                        &m,
                        "DIAG_LANE_CROSS_LANE_EDGE_FORBIDDEN",
                        format!("lane `{}` depends on lane `{}`", lane.name, d.name),
                    );
                }
                if self.cli_crates.contains(norm_crate(&d.name).as_str()) {
                    self.err(
                        &m,
                        "DIAG_LANE_HARNESS_CLI_FORBIDDEN",
                        format!("lane must not depend on harness CLI crate `{}`", d.name),
                    );
                } else {
                    self.check_bans(&m, &d.name, "DIAG_LANE_UP_RUST_WIRE_DEP_FORBIDDEN");
                }
            }
        }
        lane_names
    }

    fn check_lane_file(&mut self, dir: &Path, f: &str, rel: &str, miss: &'static str) -> bool {
        let loc = format!("{rel}/{f}");
        match dir.join(f).symlink_metadata() {
            Err(_) => self.err(
                &loc,
                miss,
                format!("diagnostic lane `{rel}` missing `{loc}`"),
            ),
            Ok(m) if m.file_type().is_symlink() => {
                self.err(
                    &loc,
                    "DIAG_LANE_SYMLINK_FORBIDDEN",
                    format!("`{loc}` must not be a symlink"),
                );
            }
            Ok(m) if !m.file_type().is_file() => {
                self.err(
                    &loc,
                    "DIAG_LANE_NOT_REGULAR_FILE",
                    format!("`{loc}` must be a regular file"),
                );
            }
            Ok(_) => return true,
        }
        false
    }

    fn audit_workspace_deps(&mut self, workspaces: &[WsAudit], diag: &BTreeSet<String>) {
        let mut all_core_ids = BTreeSet::new();
        for a in workspaces {
            all_core_ids.extend(a.core_ids.iter().cloned());
            let lock_loc = format!("{}/Cargo.lock", a.name);
            for lp in &a.lock_pkgs {
                if diag.contains(norm_crate(lp).as_str()) {
                    self.err(
                        &lock_loc,
                        "PRODUCT_DEPENDS_ON_DIAG_LANE",
                        format!("product lockfile `{lock_loc}` must not depend on diagnostic lane `{lp}`"),
                    );
                }
            }
        }
        if all_core_ids.len() > 1 {
            self.err(
                ".",
                "UP_CORE_DIAMOND_SKEW",
                format!(
                    "workspaces resolve {} distinct `up-core` versions/sources",
                    all_core_ids.len()
                ),
            );
        }
        let first_party: BTreeSet<String> = self
            .registry
            .all_first_party_crate_names()
            .into_iter()
            .map(norm_crate)
            .collect();
        let ws_idx = |name: &str| WORKSPACES.iter().position(|&w| w == name).unwrap_or(2);
        let crate_layers: BTreeMap<String, usize> = workspaces
            .iter()
            .flat_map(|a| {
                let l = ws_idx(a.name);
                a.pkgs.iter().map(move |p| (norm_crate(&p.name), l))
            })
            .collect();
        for a in workspaces {
            let my_layer = ws_idx(a.name);
            for pkg in &a.pkgs {
                let loc = pkg.rel.display().to_string();
                let pkg_norm = norm_crate(&pkg.name);
                let ce = self.entry.and_then(|e| {
                    e.crate_entry(&pkg.name)
                        .or_else(|| e.crates.iter().find(|c| norm_crate(&c.name) == pkg_norm))
                });
                let allow = ce
                    .map(|c| &c.allowed_first_party_dependencies)
                    .or_else(|| self.entry.map(|e| &e.allowed_first_party_dependencies));
                for dep in &pkg.deps {
                    let (dn, norm) = (dep.name.as_str(), norm_crate(&dep.name));
                    if self.role == "up-tck" && norm == "up-subscription" {
                        self.audit_tck_sub(pkg, dep, &loc);
                    }
                    let (mut is_diag, mut path_layer) = (diag.contains(norm.as_str()), None);
                    if let Some(p) = dep.path.as_deref() {
                        if !inside_repo(p, self.repo) {
                            self.err(
                                &loc,
                                "PRODUCT_DEP_ESCAPES_REPO",
                                format!("path dep `{dn}` escapes repo"),
                            );
                        } else {
                            let res = canonical_or(p);
                            is_diag |= res.starts_with(self.repo.join(DIAG_DIR));
                            path_layer = WORKSPACES
                                .iter()
                                .position(|w| res.starts_with(self.repo.join(w)));
                        }
                    }
                    let cl = crate_layers.get(&norm).copied();
                    let up = [cl, path_layer].into_iter().flatten().any(|l| l > my_layer);
                    let down = [cl, path_layer].into_iter().flatten().any(|l| l < my_layer);
                    if is_diag {
                        self.err(
                            &loc,
                            "PRODUCT_DEPENDS_ON_DIAG_LANE",
                            format!("crate `{}` depends on diag lane `{dn}`", pkg.name),
                        );
                    }
                    if up {
                        self.err(
                            &loc,
                            "UPWARD_WORKSPACE_DEP_FORBIDDEN",
                            format!("`{}` crate `{}` depends upward on `{dn}`", a.name, pkg.name),
                        );
                    }
                    if down && dep.def_feats {
                        self.err(&loc, "DOWNWARD_SAFETY_DEP_DEFAULT_FEATURES_FORBIDDEN", format!("downward safety dep `{dn}` in `{}` needs `default-features = false`", pkg.name));
                    }
                    if self.check_bans(&loc, dn, "UP_RUST_WIRE_OR_PROTO_DEP_FORBIDDEN") {
                        continue;
                    }
                    if self.role == "up-tck" && norm == "up-subscription-core" {
                        self.err(
                            &loc,
                            "TCK_FORBIDDEN_DIRECT_SUBSCRIPTION_CORE",
                            format!("`up-tck` must not depend directly on `{dn}`"),
                        );
                        continue;
                    }
                    if is_diag || up || norm == pkg_norm {
                        continue;
                    }
                    let local_ok = cl.is_some_and(|l| l <= my_layer);
                    let is_cli = self.cli_crates.contains(norm.as_str());
                    let ext_code = if my_layer == 0 {
                        "SAFETY_CORE_EXTERNAL_DEP_FORBIDDEN"
                    } else {
                        "SAFETY_BINDINGS_EXTERNAL_DEP_FORBIDDEN"
                    };
                    if first_party.contains(&norm) || norm.starts_with("up-") || is_cli {
                        if let Some(allowed) = allow {
                            if !allowed.iter().any(|x| norm_crate(x) == norm)
                                && !(ce.is_none() && local_ok)
                            {
                                self.err(
                                    &loc,
                                    "UNALLOWED_FIRST_PARTY_DEP",
                                    format!(
                                        "crate `{}` cannot depend on first-party `{dn}`",
                                        pkg.name
                                    ),
                                );
                            }
                        } else if my_layer <= 1 && !local_ok {
                            self.err(
                                &loc,
                                ext_code,
                                format!(
                                    "`{}` crate `{}` cannot depend on `{dn}`",
                                    a.name, pkg.name
                                ),
                            );
                        } else if my_layer == 2 && is_cli {
                            self.err(
                                &loc,
                                "UNALLOWED_FIRST_PARTY_DEP",
                                format!("crate `{}` cannot depend on harness CLI `{dn}`", pkg.name),
                            );
                        }
                    } else if my_layer <= 1 {
                        self.err(
                            &loc,
                            ext_code,
                            format!(
                                "`{}` crate `{}` cannot depend on external `{dn}`",
                                a.name, pkg.name
                            ),
                        );
                    }
                }
            }
        }
    }

    fn audit_tck_sub(&mut self, pkg: &Pkg, dep: &Dep, loc: &str) {
        if !dep.normal || !dep.opt {
            self.err(
                loc,
                "TCK_SUBSCRIPTION_NOT_OPTIONAL",
                "`up-tck` `up-subscription` must be optional normal dep",
            );
        }
        if dep.def_feats {
            self.err(
                loc,
                "TCK_SUBSCRIPTION_DEFAULT_FEATURES_MUST_BE_FALSE",
                "`up-tck` must set `default-features = false` on `up-subscription`",
            );
        }
        if dep.targeted {
            self.err(
                loc,
                "TCK_SUBSCRIPTION_TARGET_SPECIFIC_FORBIDDEN",
                "`up-tck` must not put `up-subscription` in `[target.*.dependencies]`",
            );
        }
        if dep.dep_feats {
            self.err(
                loc,
                "TCK_SUBSCRIPTION_DEP_FEATURES_FORBIDDEN",
                "`up-tck` must not set `features` on `up-subscription` dep",
            );
        }
        if dep.key != dep.name {
            self.err(
                loc,
                "TCK_SUBSCRIPTION_RENAME_FORBIDDEN",
                format!(
                    "`up-tck` must not rename `up-subscription` (key `{}`)",
                    dep.key
                ),
            );
        }
        let k = dep.key.as_str();
        let (dep_tok, util_tok) = (format!("dep:{k}"), format!("{k}/test-util"));
        let refs = |t: &str| {
            t == k
                || t == dep_tok
                || t.starts_with(&format!("{k}/"))
                || t.starts_with(&format!("{k}?/"))
        };
        let (mut q, mut seen) = (VecDeque::from(["default"]), BTreeSet::new());
        'bfs: while let Some(f) = q.pop_front() {
            if !seen.insert(f) {
                continue;
            }
            for t in pkg.features.get(f).into_iter().flatten() {
                if t == "subscription" || refs(t) {
                    self.err(
                        loc,
                        "TCK_DEFAULT_ENABLES_SUBSCRIPTION",
                        "`up-tck` `default` must not enable `subscription`",
                    );
                    break 'bfs;
                }
                if !t.contains(['/', ':']) && pkg.features.contains_key(t) {
                    q.push_back(t.as_str());
                }
            }
        }
        let want = BTreeSet::from([dep_tok.as_str(), util_tok.as_str()]);
        let got: BTreeSet<&str> = pkg
            .features
            .get("subscription")
            .into_iter()
            .flatten()
            .map(String::as_str)
            .collect();
        if !want.is_subset(&got) {
            self.err(loc, "TCK_SUBSCRIPTION_FEATURE_MISSING_ACTIVATION", "`[features].subscription` must activate `dep:up-subscription` and `up-subscription/test-util`");
        }
        let extras: Vec<&str> = got.difference(&want).copied().collect();
        if !extras.is_empty() {
            self.err(
                loc,
                "TCK_SUBSCRIPTION_UNEXPECTED_FEATURE_ACTIVATION",
                format!(
                    "unexpected `[features].subscription` items: {}",
                    extras.join(", ")
                ),
            );
        }
        for (feat, toks) in &pkg.features {
            if feat != "subscription"
                && feat != "default"
                && toks.iter().any(|t| t == "subscription" || refs(t))
            {
                self.err(
                    loc,
                    "TCK_SUBSCRIPTION_UNEXPECTED_FEATURE_ACTIVATION",
                    format!("feature `{feat}` must not activate `up-subscription`"),
                );
            }
        }
    }
}

fn boundary_next_hint(code: &str, loc: &str) -> String {
    match code {
        "QM_MISSING_README_GLOSS" => format!("add verbatim to README.md: {CANONICAL_QM_README_GLOSS}"),
        "DIAG_LANE_LOCKFILE_MISSING" => {
            format!(
                "generate and commit `{loc}` with `cargo +1.100.1 generate-lockfile --offline --manifest-path {}`",
                loc.replace("Cargo.lock", "Cargo.toml")
            )
        }
        "MISSING_WORKSPACE_LOCKFILE" | "INVALID_CARGO_LOCK" => {
            format!(
                "generate and commit `{loc}` with `cargo generate-lockfile --manifest-path {}`",
                loc.replace("Cargo.lock", "Cargo.toml")
            )
        }
        "LEGACY_SHELL_DIR_FORBIDDEN" => "rename `shell/` to `qm/` and remove any remaining `shell/` directory or symlink".into(),
        "UP_CORE_DIAMOND_SKEW" => "align every workspace `Cargo.toml` and `Cargo.lock` to a single shared `up-core` version/source".into(),
        "RETIRED_C_ABI_FORBIDDEN" => format!("remove the retired C-ABI crate from `{loc}` and depend directly on `safety-core/`"),
        "MIRI_CFG_EVASION" => format!("remove the Miri `cfg` gate at `{loc}` so code and tests run identically under Miri"),
        "SAFETY_RELEASE_PROFILE_INVALID" => format!("set `[profile.release]` in `{loc}` to `opt-level = 2`, `panic = \"abort\"`, `overflow-checks = true` (no overrides)"),
        "SAFETY_BINDINGS_TEST_MISSING_FORBID_UNSAFE" => format!("add `#![forbid(unsafe_code)]` at the top of `{loc}`"),
        "DOWNWARD_SAFETY_DEP_DEFAULT_FEATURES_FORBIDDEN" => format!("add `default-features = false` to the safety-crate dependency in `{loc}`"),
        "UPWARD_WORKSPACE_DEP_FORBIDDEN" => format!("remove the upward dependency in `{loc}` (dependencies flow `qm/` -> `safety-bindings/` -> `safety-core/`)"),
        "PRODUCT_DEPENDS_ON_DIAG_LANE" => format!("remove the edge to `verification/diagnostics/` from `{loc}` (diagnostic lanes are one-way only)"),
        "UNDECLARED_SAFETY_BINDINGS_FORBIDDEN" => "remove `safety-bindings/` or declare `nested_bindings = true` in `registry/repo-profiles.json`".into(),
        "UNALLOWED_FIRST_PARTY_DEP" | "PRODUCT_DEP_ESCAPES_REPO" => format!("fix disallowed or out-of-repo dependency in `{loc}` (check `registry/repo-profiles.json`)"),
        c if c.contains("SYMLINK") => format!("replace symlink `{loc}` with a real directory or regular committed file (`unlink {loc}`)"),
        c if c.contains("WIRE_") => format!("remove wire/transport/Protobuf dependency from `{loc}` (`up-rust` must stay wire-free) and refresh `Cargo.lock`"),
        c if c.starts_with("TCK_") => format!("fix optional `up-subscription` config in `{loc}` (`optional = true, default-features = false`, `[features].subscription = [\"dep:up-subscription\", \"up-subscription/test-util\"]`)"),
        c if c.starts_with("DIAG_") || c.starts_with("VERIFICATION_") => format!("fix diagnostic lane `{loc}` (direct lowercase `verification/diagnostics/<lane>/`, standalone `[workspace]`, `publish = false`, regular `Cargo.toml`/`Cargo.lock`, one-way subject deps only)"),
        c if c.starts_with("BOOTSTRAP_") => format!("remove `{loc}` or switch the repository profile out of `bootstrap-only`"),
        c if c.starts_with("LEAN_") => format!("fix Lean layout at `{loc}` (root `lakefile.toml`, `lean-toolchain` = `leanprover/lean4:v4.36.0`, no Cargo manifests)"),
        c if c.contains("CLIPPY_TOML") => format!("keep a single non-empty workspace `clippy.toml` (fix `{loc}` and remove shadow configs)"),
        c if c.starts_with("SAFETY_CORE_") || c.starts_with("SAFETY_BINDINGS_") => format!("fix safety-crate invariant in `{loc}` (`#![no_std]` library only, no `build.rs`/proc-macro/bin, zero external deps in `safety-core/` and `safety-bindings/`)"),
        c if c.contains("CARGO_CONFIG") => format!("delete `{loc}` and pass Cargo configuration via environment variables or CLI flags"),
        c if c.starts_with("FORBIDDEN_CARGO_") => format!("remove `[patch]` / `[replace]` table from `{loc}`"),
        c if c.starts_with("ROOT_CARGO_") || c.contains("STRAY_CARGO") => format!("remove `{loc}` and keep Cargo manifests/lockfiles only inside sibling workspaces (`safety-core/`, `safety-bindings/`, `qm/`, or `verification/diagnostics/<lane>/`)"),
        c if c.starts_with("WRONG_") => format!("set `edition = \"2021\"` + `rust-version = \"1.88\"` in `safety-core/`/`safety-bindings/` or `edition = \"2024\"` in `qm/` for `{loc}`"),
        c if c.contains("WORKSPACE") => format!("fix workspace layout or `[workspace]` table at `{loc}` to match `registry/repo-profiles.json`"),
        _ => format!("fix TOML syntax, member paths, or `[workspace.dependencies]` in `{loc}`"),
    }
}

fn has_crate_attr(raw: &str, mut pred: impl FnMut(&str) -> bool) -> bool {
    let clean = strip_rust_comments_and_strings(raw);
    let mut rest = clean.trim_start();
    while rest.starts_with("#!") {
        let after_bang = rest[2..].trim_start();
        let Some(after_open) = after_bang.strip_prefix('[') else {
            break;
        };
        let mut depth = 1usize;
        let mut end = None;
        for (idx, b) in after_open.bytes().enumerate() {
            match b {
                b'[' => depth += 1,
                b']' => {
                    depth -= 1;
                    if depth == 0 {
                        end = Some(idx);
                        break;
                    }
                }
                _ => {}
            }
        }
        let Some(end_idx) = end else {
            break;
        };
        let mut compact = String::with_capacity(end_idx + 4);
        compact.push_str("#![");
        for ch in after_open[..end_idx].chars() {
            if !ch.is_ascii_whitespace() {
                compact.push(ch);
            }
        }
        compact.push(']');
        if pred(&compact) {
            return true;
        }
        rest = after_open[end_idx + 1..].trim_start();
    }
    false
}

fn has_no_std_attr(raw: &str) -> bool {
    has_crate_attr(raw, |c| c.starts_with("#![no_std]"))
}

pub(crate) fn has_forbid_unsafe_attr(raw: &str) -> bool {
    has_crate_attr(raw, |c| {
        c.strip_prefix("#![forbid(")
            .and_then(|r| r.split_once(")]"))
            .is_some_and(|(inner, _)| inner.split(',').any(|it| it == "unsafe_code"))
    })
}

fn split_cfg_attr(inner: &str) -> Option<(&str, &str)> {
    let mut depth = 1usize;
    let mut split_at = None;
    for (i, ch) in inner.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return split_at.map(|k| (&inner[..k], &inner[k + 1..i]));
                }
            }
            ',' if depth == 1 && split_at.is_none() => split_at = Some(i),
            _ => {}
        }
    }
    None
}

fn scan_cfg_miri(raw: &str, in_tests: bool) -> Vec<usize> {
    let clean = strip_rust_comments_and_strings(raw);
    let lines: Vec<(usize, &str)> = clean
        .lines()
        .enumerate()
        .map(|(i, l)| (i + 1, l.trim()))
        .collect();
    let has_not_miri = |s: &str| {
        s.match_indices("not(").any(|(pos, _)| {
            let rest = &s[pos + 4..];
            let mut depth = 1usize;
            for (i, ch) in rest.char_indices() {
                match ch {
                    '(' => depth += 1,
                    ')' => {
                        depth -= 1;
                        if depth == 0 {
                            return has_word(&rest[..i], "miri");
                        }
                    }
                    _ => {}
                }
            }
            false
        })
    };
    let mut hits = BTreeSet::new();
    for i in 0..lines.len() {
        let (ln, code) = lines[i];
        if code.is_empty() {
            continue;
        }
        let mut win = code.to_string();
        let mut end = i;
        while win.matches('(').count() > win.matches(')').count() && end + 1 < lines.len() {
            end += 1;
            win.push(' ');
            win.push_str(lines[end].1);
        }
        if !in_tests {
            if (has_word(&win, "cfg") || has_word(&win, "cfg_attr"))
                && win.contains('(')
                && has_word(&win, "miri")
            {
                hits.insert(ln);
            }
            continue;
        }
        let c = win.replace([' ', '\t'], "");
        if let Some(inner) = c
            .strip_prefix("#[cfg_attr(")
            .or_else(|| c.strip_prefix("#![cfg_attr("))
            && let Some((pred, attrs)) = split_cfg_attr(inner)
        {
            let has_attr = |n| {
                attrs.split(',').any(|s| {
                    s.split(['=', '('])
                        .next()
                        .and_then(|h| h.rsplit("::").next())
                        == Some(n)
                })
            };
            let neg = has_not_miri(pred);
            if (!neg && has_word(pred, "miri") && (has_attr("ignore") || has_attr("cfg")))
                || (neg && has_attr("test"))
            {
                hits.insert(ln);
            }
        } else if (c.starts_with("#![cfg(") || c.starts_with("#[cfg(")) && has_not_miri(&c) {
            let tail = win.split_once(']').map_or("", |(_, r)| r.trim());
            let mut gated = c.starts_with("#![cfg(");
            let rest = lines[end + 1..]
                .iter()
                .map(|(_, s)| *s)
                .filter(|s| !s.is_empty());
            for mut s in (!tail.is_empty()).then_some(tail).into_iter().chain(rest) {
                while let Some(a) = s.strip_prefix("#[") {
                    let Some((attr, t)) = a.split_once(']') else {
                        gated = true;
                        break;
                    };
                    if attr
                        .split(['(', '='])
                        .next()
                        .and_then(|h| h.trim().rsplit("::").next())
                        == Some("test")
                    {
                        gated = true;
                        break;
                    }
                    s = t.trim_start();
                }
                if gated || !s.is_empty() {
                    let head = s.split(['{', ';', '=']).next().unwrap_or("");
                    gated |= has_word(head, "fn") || has_word(head, "mod");
                    break;
                }
            }
            if gated {
                hits.insert(ln);
            }
        }
    }
    hits.into_iter().collect()
}

fn has_word(hay: &str, w: &str) -> bool {
    let b = hay.as_bytes();
    hay.match_indices(w).any(|(s, _)| {
        let e = s + w.len();
        let sep = |i: usize| !(b[i].is_ascii_alphanumeric() || b[i] == b'_');
        (s == 0 || sep(s - 1)) && (e == b.len() || sep(e))
    })
}

fn hits_other_lane(lanes: &[DiagLane], idx: usize, all: &BTreeSet<String>, dep: &str) -> bool {
    let (n, me) = (norm_crate(dep), &lanes[idx]);
    lanes
        .iter()
        .enumerate()
        .any(|(i, o)| i != idx && (norm_crate(&o.name) == n || norm_crate(&o.pkg) == n))
        || (n != norm_crate(&me.pkg) && n != norm_crate(&me.name) && all.contains(n.as_str()))
}

fn uses_ws_inherit(v: &TomlValue) -> bool {
    match v {
        TomlValue::Table(t) => {
            t.get("workspace") == Some(&TomlValue::Boolean(true)) || t.values().any(uses_ws_inherit)
        }
        TomlValue::Array(a) => a.iter().any(uses_ws_inherit),
        _ => false,
    }
}

fn has_auto_bin(crate_rel: &Path, rs: &[PathBuf]) -> bool {
    rs.iter().any(|r| {
        r.strip_prefix(crate_rel).ok().is_some_and(|i| {
            let p: Vec<&str> = i.iter().filter_map(OsStr::to_str).collect();
            matches!(
                p.as_slice(),
                ["src", "main.rs"] | ["src", "bin", _] | ["src", "bin", _, "main.rs"]
            )
        })
    })
}

fn glob_match(p: &[u8], t: &[u8]) -> bool {
    match (p.first(), t.first()) {
        (None, None) => true,
        (Some(b'*'), _) if p.get(1) == Some(&b'*') => {
            glob_match(&p[2..], t) || (!t.is_empty() && glob_match(p, &t[1..]))
        }
        (Some(b'*'), _) => {
            glob_match(&p[1..], t)
                || (t.first().is_some_and(|&c| c != b'/') && glob_match(p, &t[1..]))
        }
        (Some(b'?'), Some(&c)) if c != b'/' => glob_match(&p[1..], &t[1..]),
        (Some(a), Some(b)) if a == b => glob_match(&p[1..], &t[1..]),
        _ => false,
    }
}

fn normalize_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in path.components() {
        if c == Component::ParentDir {
            if matches!(out.components().next_back(), Some(Component::Normal(_))) {
                out.pop();
            }
        } else if c != Component::CurDir {
            out.push(c);
        }
    }
    out
}

fn inside_repo(res: &Path, repo: &Path) -> bool {
    res.starts_with(repo)
        && (!res.exists() || fs::canonicalize(res).is_ok_and(|c| c.starts_with(repo)))
}

fn norm_crate(name: &str) -> String {
    name.to_ascii_lowercase().replace('_', "-")
}

fn is_symlink(p: &Path) -> bool {
    p.symlink_metadata()
        .is_ok_and(|m| m.file_type().is_symlink())
}

fn toml_table<'a>(t: &'a Table, k: &str) -> Option<&'a Table> {
    t.get(k).and_then(TomlValue::as_table)
}

fn toml_str<'a>(t: &'a Table, k: &str) -> Option<&'a str> {
    t.get(k).and_then(TomlValue::as_str)
}

fn toml_bool2(t: &Table, k1: &str, k2: &str) -> Option<bool> {
    t.get(k1).or_else(|| t.get(k2)).and_then(TomlValue::as_bool)
}

fn toml_val_strs(v: &TomlValue) -> Vec<String> {
    v.as_array()
        .into_iter()
        .flatten()
        .filter_map(TomlValue::as_str)
        .map(str::to_string)
        .collect()
}

fn toml_tables<'a>(t: &'a Table, k: &str) -> Vec<&'a Table> {
    t.get(k)
        .and_then(TomlValue::as_array)
        .into_iter()
        .flatten()
        .filter_map(TomlValue::as_table)
        .collect()
}

fn toml_strs(t: &Table, k: &str) -> Vec<String> {
    t.get(k).map(toml_val_strs).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    const WS_SAFETY: &str = "[workspace]\nmembers = [\"crates/*\"]\nresolver = \"2\"\n\
        [workspace.package]\nedition = \"2021\"\nrust-version = \"1.88\"\n\
        [profile.release]\nopt-level = 2\npanic = \"abort\"\noverflow-checks = true\n";
    const WS_QM: &str = "[workspace]\nmembers = [\"crates/*\"]\nresolver = \"3\"\n\
        [workspace.package]\nedition = \"2024\"\n\
        [workspace.dependencies]\nup-core = { path = \"../safety-core/crates/up-core\", default-features = false }\n";
    const CORE_TOML: &str = "[package]\nname = \"up-core\"\nversion = \"0.1.0\"\n\
        edition.workspace = true\nrust-version.workspace = true\n";
    const QM_TOML: &str = "[package]\nname = \"up-rust\"\nversion = \"0.1.0\"\n\
        edition.workspace = true\n[dependencies]\nup-core.workspace = true\n";

    fn wr(root: &Path, rel: &str, body: &str) {
        let p = root.join(rel);
        if let Some(d) = p.parent() {
            fs::create_dir_all(d).unwrap();
        }
        fs::write(p, body).unwrap();
    }

    fn lock_with(pkgs: &[(&str, &str)]) -> String {
        let mut s = String::from("version = 4\n");
        for (n, v) in pkgs {
            s.push_str(&format!("[[package]]\nname = \"{n}\"\nversion = \"{v}\"\n"));
        }
        s
    }

    fn run_b(dir: &Path, role: &str) -> RunOutcome {
        let args = BoundaryArgs {
            role: Some(role.into()),
            profile: None,
            registry: None,
        };
        run(&args, &Ctx::new(dir.to_path_buf(), false)).unwrap()
    }

    fn has(out: &RunOutcome, code: &str) -> bool {
        out.errors.iter().any(|f| f.code == code)
    }

    fn has_at(out: &RunOutcome, code: &str, loc: &str, sub: &str) -> bool {
        out.errors.iter().any(|f| {
            f.code == code && f.location.as_deref() == Some(loc) && f.message.contains(sub)
        })
    }

    fn assert_at(out: &RunOutcome, code: &str, loc: &str, sub: &str) {
        assert!(
            has_at(out, code, loc, sub),
            "missing {code}@{loc}: {:?}",
            out.errors
        );
    }

    fn mk_ws(root: &Path, ws: &str, krate: &str, toml: &str, lib: &str) {
        wr(
            root,
            &format!("{ws}/Cargo.toml"),
            if ws == "qm" { WS_QM } else { WS_SAFETY },
        );
        wr(root, &format!("{ws}/Cargo.lock"), "version = 4\n");
        wr(root, &format!("{ws}/crates/{krate}/Cargo.toml"), toml);
        wr(root, &format!("{ws}/crates/{krate}/src/lib.rs"), lib);
        wr(
            root,
            &format!("{ws}/clippy.toml"),
            "disallowed-types = []\n",
        );
    }

    fn mk_dual(root: &Path) {
        wr(
            root,
            "README.md",
            &format!("# up-rust\n\n{CANONICAL_QM_README_GLOSS}\n"),
        );
        mk_ws(root, "safety-core", "up-core", CORE_TOML, "#![no_std]\n");
        mk_ws(root, "qm", "up-rust", QM_TOML, "pub fn ok() {}\n");
    }

    #[test]
    fn valid_pure_core_dual_workspace_and_per_crate_clippy() {
        let pure = tempfile::tempdir().unwrap();
        let e2e = CORE_TOML.replace("up-core", "up-wire-e2e");
        mk_ws(
            pure.path(),
            "safety-core",
            "up-wire-e2e",
            &e2e,
            "#![no_std]\n",
        );
        fs::remove_file(pure.path().join("safety-core/clippy.toml")).unwrap();
        wr(
            pure.path(),
            "safety-core/crates/up-wire-e2e/clippy.toml",
            "avoid-breaking-exported-api = false\n",
        );
        let res = run_b(pure.path(), "up-wire-e2e-rust");
        assert!(res.verdict == "PASS" && res.head_sha.is_none());

        let dual = tempfile::tempdir().unwrap();
        mk_dual(dual.path());
        assert_eq!(run_b(dual.path(), "up-rust").verdict, "PASS");
    }

    #[test]
    fn up_rust_lockfile_prost_wire_and_retired_c_abi() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path();
        mk_dual(p);
        let lane = "[workspace]\n[package]\nname = \"up_safety_bridge\"\nversion = \"0.1.0\"\n\
            edition = \"2024\"\npublish = false\n[dependencies.up-core]\npath = \"../../../safety-core/crates/up-core\"\n";
        let (dm, dl) = (
            format!("{DIAG_DIR}/fuzz/Cargo.toml"),
            format!("{DIAG_DIR}/fuzz/Cargo.lock"),
        );
        wr(
            p,
            "safety-core/Cargo.lock",
            &lock_with(&[("prost", "0.13.5")]),
        );
        wr(
            p,
            "qm/Cargo.lock",
            &lock_with(&[("up-wire-protobuf", "0.1.0"), ("UP_SAFETY_ABI", "0.1.0")]),
        );
        wr(p, &dm, lane);
        wr(p, &dl, &lock_with(&[("prost-reflect", "0.14.0")]));
        let out = run_b(p, "up-rust");
        let wire = "UP_RUST_WIRE_OR_PROTO_DEP_FORBIDDEN";
        assert_at(&out, wire, "safety-core/Cargo.lock", "prost");
        assert_at(&out, wire, "qm/Cargo.lock", "up-wire-protobuf");
        assert_at(&out, wire, &dl, "prost-reflect");
        assert_at(
            &out,
            "RETIRED_C_ABI_FORBIDDEN",
            "qm/Cargo.lock",
            "UP_SAFETY_ABI",
        );
        assert_at(&out, "RETIRED_C_ABI_FORBIDDEN", &dm, "up_safety_bridge");
    }

    #[test]
    fn patch_replace_cargo_configs_and_safety_core_invariants() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path();
        mk_dual(p);
        let bad_core = "[package]\nname = \"up-core\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
            rust-version = \"1.80\"\n[dev-dependencies]\nserde = \"1.0\"\nup-rust = { path = \"../../../qm/crates/up-rust\" }\n";
        let bad_qm = "[package]\nname = \"up-rust\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\
            [dependencies.up-core]\npath = \"../../../safety-core/crates/up-core\"\n";
        wr(
            p,
            "safety-core/Cargo.toml",
            &format!("{WS_SAFETY}\n[patch.crates-io]\nserde = {{ path = \"v\" }}\n"),
        );
        wr(
            p,
            "qm/Cargo.toml",
            &format!("{WS_QM}\n[replace]\n\"serde:1.0.0\" = {{ path = \"v\" }}\n"),
        );
        wr(p, ".cargo/config.toml", "[net]\noffline = true\n");
        wr(
            p,
            "safety-core/.cargo/config.toml",
            "[net]\noffline = true\n",
        );
        wr(p, "safety-core/crates/up-core/Cargo.toml", bad_core);
        wr(
            p,
            "safety-core/crates/up-core/src/lib.rs",
            "//! #![no_std]\n",
        );
        wr(p, "safety-core/crates/up-core/build.rs", "fn main() {}\n");
        wr(p, "qm/crates/up-rust/Cargo.toml", bad_qm);
        let out = run_b(p, "up-rust");
        for c in [
            "FORBIDDEN_CARGO_PATCH_TABLE",
            "FORBIDDEN_CARGO_REPLACE_TABLE",
            "LAYOUT_CARGO_CONFIG_FORBIDDEN",
            "FORBIDDEN_CARGO_CONFIG",
            "WRONG_RUST_VERSION",
            "SAFETY_CORE_EXTERNAL_DEP_FORBIDDEN",
            "UPWARD_WORKSPACE_DEP_FORBIDDEN",
            "SAFETY_CORE_MISSING_NO_STD",
            "SAFETY_CORE_BUILD_SCRIPT_FORBIDDEN",
            "DOWNWARD_SAFETY_DEP_DEFAULT_FEATURES_FORBIDDEN",
        ] {
            assert!(has(&out, c), "missing {c}: {:?}", out.errors);
        }
    }

    #[test]
    fn diagnostic_lanes_cross_reverse_symlink_and_up_cli_bans() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path();
        mk_dual(p);
        let alpha = "[workspace]\n[package]\nname = \"alpha-diag\"\nversion = \"0.1.0\"\n\
            edition = \"2024\"\npublish = false\n[dev-dependencies]\nzeta-pkg = \"0.1\"\nup-cli = \"0.1\"\n";
        let zeta = "[workspace]\n[package]\nname = \"zeta-pkg\"\nversion = \"0.1.0\"\n\
            edition = \"2024\"\npublish = false\n[dependencies.up-core]\npath = \"../../../safety-core/crates/up-core\"\n";
        let am = format!("{DIAG_DIR}/alpha/Cargo.toml");
        wr(p, &am, alpha);
        wr(p, &format!("{DIAG_DIR}/alpha/Cargo.lock"), "version = 4\n");
        wr(p, &format!("{DIAG_DIR}/zeta/Cargo.toml"), zeta);
        wr(p, &format!("{DIAG_DIR}/zeta/Cargo.lock"), "version = 4\n");
        wr(p, "qm/Cargo.lock", &lock_with(&[("zeta-pkg", "0.1.0")]));
        #[cfg(unix)]
        std::os::unix::fs::symlink(p.join(DIAG_DIR).join("zeta"), p.join(DIAG_DIR).join("ln"))
            .unwrap();
        let out = run_b(p, "up-rust");
        assert_at(&out, "DIAG_LANE_CROSS_LANE_EDGE_FORBIDDEN", &am, "zeta-pkg");
        assert_at(&out, "DIAG_LANE_HARNESS_CLI_FORBIDDEN", &am, "up-cli");
        assert_at(
            &out,
            "PRODUCT_DEPENDS_ON_DIAG_LANE",
            "qm/Cargo.lock",
            "zeta-pkg",
        );
        #[cfg(unix)]
        assert!(has(&out, "DIAG_LANE_SYMLINK_FORBIDDEN"));
    }

    #[test]
    fn tck_indirect_bfs_up_core_diamond_and_cfg_miri_scan() {
        let tck = tempfile::tempdir().unwrap();
        wr(
            tck.path(),
            "README.md",
            &format!("# up-tck\n\n{CANONICAL_QM_README_GLOSS}\n"),
        );
        let tck_toml = "[package]\nname = \"up-tck\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\
            [features]\ndefault = [\"all\"]\nall = [\"mid\"]\nmid = [\"subscription\"]\n\
            subscription = [\"dep:up-subscription\", \"up-subscription/test-util\", \"extra\"]\nextra = []\n\
            [dependencies]\nup-subscription = { version = \"0.1.0\", optional = true, default-features = false }\n\
            up-subscription-core = \"0.1.0\"\n";
        mk_ws(tck.path(), "qm", "up-tck", tck_toml, "pub fn tck() {}\n");
        let tout = run_b(tck.path(), "up-tck");
        let tloc = "qm/crates/up-tck/Cargo.toml";
        assert_at(&tout, "TCK_DEFAULT_ENABLES_SUBSCRIPTION", tloc, "default");
        assert_at(
            &tout,
            "TCK_SUBSCRIPTION_UNEXPECTED_FEATURE_ACTIVATION",
            tloc,
            "extra",
        );
        assert_at(
            &tout,
            "TCK_FORBIDDEN_DIRECT_SUBSCRIPTION_CORE",
            tloc,
            "up-subscription-core",
        );

        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path();
        mk_dual(p);
        wr(
            p,
            "safety-core/Cargo.lock",
            &lock_with(&[("up-core", "0.1.0")]),
        );
        wr(p, "qm/Cargo.lock", &lock_with(&[("up-core", "0.2.0")]));
        let src = "// safe cfg(miri)\npub fn a() -> bool { cfg!(miri) }\n#[cfg(not(miri))]\npub fn b() {}\n";
        let tst = "#[cfg(not(miri))]\nconst N: usize = 64;\nfn n() -> usize { if cfg!(miri) { 8 } else { N } }\n\
            #[cfg(not(miri))]\n#[test]\nfn t1() { assert!(n() > 0); }\n#[cfg_attr(all(unix, miri), ignore)]\n\
            #[test]\nfn t2() {}\n#[cfg(all(unix, not(miri)))]\nmod m {}\n#[cfg_attr(miri, doc = \"not_ignore\")]\n\
            pub fn ok() {}\n#[cfg_attr(not(miri), test)]\nfn t3() {}\n";
        wr(p, "qm/crates/up-rust/src/lib.rs", src);
        wr(p, "qm/crates/up-rust/tests/smoke.rs", tst);
        let out = run_b(p, "up-rust");
        assert_at(&out, "UP_CORE_DIAMOND_SKEW", ".", "distinct");
        for loc in [
            "qm/crates/up-rust/src/lib.rs:2",
            "qm/crates/up-rust/src/lib.rs:3",
            "qm/crates/up-rust/tests/smoke.rs:4",
            "qm/crates/up-rust/tests/smoke.rs:7",
            "qm/crates/up-rust/tests/smoke.rs:10",
            "qm/crates/up-rust/tests/smoke.rs:14",
        ] {
            assert_at(&out, "MIRI_CFG_EVASION", loc, "");
        }
        for ok in [
            "qm/crates/up-rust/src/lib.rs:1",
            "qm/crates/up-rust/tests/smoke.rs:1",
            "qm/crates/up-rust/tests/smoke.rs:3",
            "qm/crates/up-rust/tests/smoke.rs:12",
        ] {
            assert!(!has_at(&out, "MIRI_CFG_EVASION", ok, ""), "fp {ok}");
        }
    }

    #[test]
    fn audited_binding_allows_optional_qm_and_checks_binding_tests_forbid_unsafe() {
        let run_prof = |dir: &Path, role: Option<&str>, profile: WorkspaceProfile| {
            let args = BoundaryArgs {
                role: role.map(str::to_string),
                profile: Some(profile),
                registry: None,
            };
            run(&args, &Ctx::new(dir.to_path_buf(), false)).unwrap()
        };
        let binding_toml = "[package]\nname = \"up-binding-core\"\nversion = \"0.1.0\"\n\
            edition.workspace = true\nrust-version.workspace = true\n\
            [dependencies]\nup-core = { path = \"../../../safety-core/crates/up-core\", default-features = false }\n";
        let dual = tempfile::tempdir().unwrap();
        mk_dual(dual.path());
        mk_ws(
            dual.path(),
            "safety-bindings",
            "up-binding-core",
            binding_toml,
            "#![no_std]\n",
        );
        wr(
            dual.path(),
            "safety-bindings/crates/up-binding-core/tests/smoke.rs",
            "#![forbid(unsafe_code)]\n#[test]\nfn ok() {}\n",
        );
        wr(
            dual.path(),
            "safety-bindings/crates/up-binding-core/tests/common/mod.rs",
            "pub fn helper() {}\n",
        );
        assert_eq!(
            run_prof(
                dual.path(),
                Some("up-rust"),
                WorkspaceProfile::AuditedBinding
            )
            .verdict,
            "PASS"
        );

        wr(
            dual.path(),
            "safety-bindings/crates/up-binding-core/tests/bad.rs",
            "#[test]\nfn missing_forbid() {}\n",
        );
        let bad = run_prof(
            dual.path(),
            Some("up-rust"),
            WorkspaceProfile::AuditedBinding,
        );
        assert_at(
            &bad,
            "SAFETY_BINDINGS_TEST_MISSING_FORBID_UNSAFE",
            "safety-bindings/crates/up-binding-core/tests/bad.rs",
            "forbid(unsafe_code)",
        );
        assert!(!has_at(
            &bad,
            "SAFETY_BINDINGS_TEST_MISSING_FORBID_UNSAFE",
            "safety-bindings/crates/up-binding-core/tests/common/mod.rs",
            ""
        ));

        let dma = tempfile::tempdir().unwrap();
        wr(
            dma.path(),
            "README.md",
            &format!("# dma\n\n{CANONICAL_QM_README_GLOSS}\n"),
        );
        mk_ws(
            dma.path(),
            "safety-bindings",
            "up-transport-dma",
            &CORE_TOML.replace("up-core", "up-transport-dma"),
            "#![no_std]\n",
        );
        wr(
            dma.path(),
            "qm/Cargo.toml",
            "[workspace]\nmembers = [\"crates/*\"]\nresolver = \"3\"\n[workspace.package]\nedition = \"2024\"\n",
        );
        wr(dma.path(), "qm/Cargo.lock", "version = 4\n");
        wr(dma.path(), "qm/clippy.toml", "disallowed-types = []\n");
        wr(
            dma.path(),
            "qm/crates/demo/Cargo.toml",
            "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition.workspace = true\n",
        );
        wr(dma.path(), "qm/crates/demo/src/lib.rs", "pub fn ok() {}\n");
        let dma_out = run_prof(
            dma.path(),
            Some("up-transport-dma-rust"),
            WorkspaceProfile::AuditedBinding,
        );
        assert_at(&dma_out, "DISALLOWED_WORKSPACE_FORBIDDEN", "qm", "qm");
    }

    #[test]
    fn boundary_hints_are_specific_non_circular_and_preserve_qm_gloss() {
        let tmp = tempfile::tempdir().unwrap();
        mk_dual(tmp.path());
        wr(tmp.path(), "README.md", "# up-rust\n");
        wr(tmp.path(), "Cargo.toml", "[workspace]\n");
        wr(
            tmp.path(),
            &format!("{DIAG_DIR}/badlane/Cargo.toml"),
            "[package]\nname = \"badlane\"\nversion = \"0.1.0\"\nedition.workspace = true\n",
        );
        let out = run_b(tmp.path(), "up-rust");
        assert!(!out.errors.is_empty());
        for err in &out.errors {
            let next = err.next_cmd.as_deref().unwrap_or("");
            assert!(
                !next.trim().is_empty() && next != "up boundary" && !next.contains("$MIRROR"),
                "bad hint: {err:?}"
            );
        }
        let gloss = out
            .errors
            .iter()
            .find(|e| e.code == "QM_MISSING_README_GLOSS")
            .unwrap();
        assert!(
            gloss
                .next_cmd
                .as_deref()
                .is_some_and(|n| n.contains(CANONICAL_QM_README_GLOSS))
        );
        for code in [
            "MISSING_WORKSPACE_LOCKFILE",
            "DIAG_LANE_LOCKFILE_MISSING",
            "UP_RUST_WIRE_OR_PROTO_DEP_FORBIDDEN",
            "TCK_DEFAULT_ENABLES_SUBSCRIPTION",
            "DIAG_LANE_PUBLISH_NOT_FALSE",
            "SAFETY_CORE_MISSING_NO_STD",
            "WORKSPACE_SYMLINK_FORBIDDEN",
            "BOOTSTRAP_CARGO_MANIFEST_FORBIDDEN",
            "LEAN_MISSING_LAKEFILE",
            "INVALID_CARGO_TOML",
        ] {
            let h = boundary_next_hint(code, "qm/Cargo.lock");
            assert!(
                !h.trim().is_empty() && h != "up boundary" && !h.contains("$MIRROR"),
                "bad hint for {code}: {h}"
            );
        }
        assert!(
            boundary_next_hint("MISSING_WORKSPACE_LOCKFILE", "qm/Cargo.lock")
                .contains("qm/Cargo.toml")
        );
        let diag_hint = boundary_next_hint(
            "DIAG_LANE_LOCKFILE_MISSING",
            "verification/diagnostics/fuzz/Cargo.lock",
        );
        assert!(diag_hint.contains("verification/diagnostics/fuzz/Cargo.toml"));
        assert!(diag_hint.contains("+1.100.1"));
        assert!(diag_hint.contains("--offline"));
    }

    #[test]
    fn boundary_scanner_handles_doc_uri_wildcard_multiline_forbid_and_miri() {
        let src = "//! let pattern: UUri = \"//*/FFFF/FFFF/FF/8001\".parse()?;\n\
            #![doc = \"https://example.org\"]\n\
            #![no_std]\n\
            #![forbid(\n\
                unsafe_code\n\
            )]\n\
            #[cfg(miri)] pub fn bad() {}\n\
            /// //*/\n";
        assert!(has_no_std_attr(src));
        assert!(has_forbid_unsafe_attr(src));
        assert_eq!(scan_cfg_miri(src, false), vec![7]);

        let test_src = "#[cfg_attr(miri, cfg(any()))]\n#[test]\nfn hidden_from_miri() {}\n";
        assert_eq!(scan_cfg_miri(test_src, true), vec![1]);
    }

    #[test]
    fn audits_implicit_in_repo_path_workspace_members_transitively() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path();
        let e2e_toml = "[package]\nname = \"up-wire-e2e\"\nversion = \"0.1.0\"\n\
            edition.workspace = true\nrust-version.workspace = true\n\
            [dependencies]\nup-core = { path = \"../../vendor/up-core\", default-features = false }\n";
        mk_ws(p, "safety-core", "up-wire-e2e", e2e_toml, "#![no_std]\n");
        wr(
            p,
            "safety-core/vendor/up-core/Cargo.toml",
            "[package]\nname = \"up-core\"\nversion = \"0.1.0\"\nedition = \"2024\"\nrust-version = \"1.88\"\n",
        );
        wr(
            p,
            "safety-core/vendor/up-core/src/lib.rs",
            "pub fn args() -> usize { std::env::args().count() }\n",
        );

        let bad = run_b(p, "up-wire-e2e-rust");
        assert_eq!(bad.verdict, "FAIL");
        assert_at(
            &bad,
            "WRONG_CRATE_EDITION",
            "safety-core/vendor/up-core/Cargo.toml",
            "2024",
        );
        assert_at(
            &bad,
            "SAFETY_CORE_MISSING_NO_STD",
            "safety-core/vendor/up-core/src/lib.rs",
            "no_std",
        );

        // Passing control: compliant Edition 2021 no_std implicit path crate passes cleanly.
        wr(
            p,
            "safety-core/vendor/up-core/Cargo.toml",
            "[package]\nname = \"up-core\"\nversion = \"0.1.0\"\nedition = \"2021\"\nrust-version = \"1.88\"\n",
        );
        wr(
            p,
            "safety-core/vendor/up-core/src/lib.rs",
            "#![no_std]\npub fn ok() -> usize { 0 }\n",
        );
        let ok = run_b(p, "up-wire-e2e-rust");
        assert_eq!(ok.verdict, "PASS", "unexpected errors: {:?}", ok.errors);
    }

    #[test]
    fn audits_miri_cfg_evasion_in_implicit_path_crate_outside_workspace() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path();
        mk_dual(p);
        wr(
            p,
            "safety-core/crates/up-core/Cargo.toml",
            "[package]\nname = \"up-core\"\nversion = \"0.1.0\"\n\
             edition.workspace = true\nrust-version.workspace = true\n\
             [dependencies]\nup-helper = { path = \"../../../vendor/up-helper\", default-features = false }\n",
        );
        wr(
            p,
            "qm/crates/up-rust/Cargo.toml",
            "[package]\nname = \"up-rust\"\nversion = \"0.1.0\"\nedition.workspace = true\n\
             [dependencies]\nup-core.workspace = true\n\
             up-helper = { path = \"../../../vendor/up-helper\", default-features = false }\n",
        );
        wr(
            p,
            "vendor/up-helper/Cargo.toml",
            "[package]\nname = \"up-helper\"\nversion = \"0.1.0\"\nedition = \"2021\"\nrust-version = \"1.88\"\n",
        );
        wr(
            p,
            "vendor/up-helper/src/lib.rs",
            "#![no_std]\n#[cfg(miri)]\npub fn hidden() {}\n",
        );
        wr(
            p,
            "vendor/unused/src/lib.rs",
            "#[cfg(miri)]\npub fn unreferenced() {}\n",
        );

        let out = run_b(p, "up-rust");
        assert_at(
            &out,
            "MIRI_CFG_EVASION",
            "vendor/up-helper/src/lib.rs:2",
            "",
        );
        let hits = out
            .errors
            .iter()
            .filter(|f| {
                f.code == "MIRI_CFG_EVASION"
                    && f.location.as_deref() == Some("vendor/up-helper/src/lib.rs:2")
            })
            .count();
        assert_eq!(hits, 1, "expected deduplicated Miri hit: {:?}", out.errors);
        assert!(!has_at(
            &out,
            "MIRI_CFG_EVASION",
            "vendor/unused/src/lib.rs:1",
            ""
        ));
    }

    #[test]
    fn safety_bindings_forbids_external_deps_allows_first_party_and_normalizes_names() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path();
        let bad_dma = "[package]\nname = \"up-transport-dma\"\nversion = \"0.1.0\"\n\
            edition.workspace = true\nrust-version.workspace = true\n\
            [dependencies]\nmemchr = { version = \"=2.8.4\", default-features = false }\n\
            bitflags = \"2\"\n";
        mk_ws(
            p,
            "safety-bindings",
            "up-transport-dma",
            bad_dma,
            "#![no_std]\n",
        );
        let bad = run_b(p, "up-transport-dma-rust");
        assert_eq!(bad.verdict, "FAIL");
        assert_at(
            &bad,
            "SAFETY_BINDINGS_EXTERNAL_DEP_FORBIDDEN",
            "safety-bindings/crates/up-transport-dma/Cargo.toml",
            "memchr",
        );
        assert_at(
            &bad,
            "SAFETY_BINDINGS_EXTERNAL_DEP_FORBIDDEN",
            "safety-bindings/crates/up-transport-dma/Cargo.toml",
            "bitflags",
        );

        // Passing control: allowed first-party up-core in safety-bindings passes cleanly.
        let ok_dma = "[package]\nname = \"up-transport-dma\"\nversion = \"0.1.0\"\n\
            edition.workspace = true\nrust-version.workspace = true\n\
            [dependencies]\nup-core = { version = \"0.1.0\", default-features = false }\n";
        wr(
            p,
            "safety-bindings/crates/up-transport-dma/Cargo.toml",
            ok_dma,
        );
        let ok = run_b(p, "up-transport-dma-rust");
        assert_eq!(ok.verdict, "PASS", "unexpected errors: {:?}", ok.errors);

        // Underscore-spelled first-party dependency is normalized and checked consistently.
        let norm_tmp = tempfile::tempdir().unwrap();
        mk_dual(norm_tmp.path());
        wr(
            norm_tmp.path(),
            "qm/crates/up-rust/Cargo.toml",
            "[package]\nname = \"up-rust\"\nversion = \"0.1.0\"\nedition.workspace = true\n\
             [dependencies]\nup_core = { path = \"../../../safety-core/crates/up-core\", default-features = false }\n\
             up_streamer = \"0.1.0\"\n",
        );
        let norm_out = run_b(norm_tmp.path(), "up-rust");
        assert_at(
            &norm_out,
            "UNALLOWED_FIRST_PARTY_DEP",
            "qm/crates/up-rust/Cargo.toml",
            "up_streamer",
        );
        assert!(!has_at(
            &norm_out,
            "UNALLOWED_FIRST_PARTY_DEP",
            "qm/crates/up-rust/Cargo.toml",
            "up_core",
        ));
    }

    #[test]
    fn edition_2021_legacy_dep_tables_enforced_in_safety_bindings() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path();
        let bad_dma = "[package]\nname = \"up-transport-dma\"\nversion = \"0.1.0\"\n\
            edition = \"2021\"\nrust-version = \"1.88\"\n\
            [dev_dependencies]\nserde = \"1.0\"\n\
            [target.'cfg(unix)'.build_dependencies]\ncc = \"1.0\"\n";
        mk_ws(
            p,
            "safety-bindings",
            "up-transport-dma",
            bad_dma,
            "#![no_std]\n",
        );
        let bad = run_b(p, "up-transport-dma-rust");
        assert_eq!(bad.verdict, "FAIL");
        assert_at(
            &bad,
            "SAFETY_BINDINGS_EXTERNAL_DEP_FORBIDDEN",
            "safety-bindings/crates/up-transport-dma/Cargo.toml",
            "serde",
        );
        assert_at(
            &bad,
            "SAFETY_BINDINGS_EXTERNAL_DEP_FORBIDDEN",
            "safety-bindings/crates/up-transport-dma/Cargo.toml",
            "cc",
        );

        // Passing control: Edition 2021 safety-bindings crate with only allowed first-party [dev_dependencies].
        let ok_dma = "[package]\nname = \"up-transport-dma\"\nversion = \"0.1.0\"\n\
            edition = \"2021\"\nrust-version = \"1.88\"\n\
            [dev_dependencies]\nup-core = { version = \"0.1.0\", default-features = false }\n";
        wr(
            p,
            "safety-bindings/crates/up-transport-dma/Cargo.toml",
            ok_dma,
        );
        let ok = run_b(p, "up-transport-dma-rust");
        assert_eq!(ok.verdict, "PASS", "unexpected errors: {:?}", ok.errors);
    }
}
