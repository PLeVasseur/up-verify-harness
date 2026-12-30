// SPDX-License-Identifier: Apache-2.0

//! Owner-neutral repository profile registry (`registry/repo-profiles.json`).
//!
//! Resolves profiles basename-first (0 `git` spawns on basename match), then via
//! in-process `.git`/`config` parsing with at most one `git rev-parse` fallback.

use std::collections::BTreeSet;
use std::env;
use std::ffi::OsString;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::LazyLock;

use clap::ValueEnum;
use serde::{Deserialize, Deserializer};

use crate::common::{CliError, CmdOutput, canonical_or, env_path, exe_dir, run_cmd_capture};

/// Canonical one-line `qm/` README gloss required in every consumer repo.
pub const CANONICAL_QM_README_GLOSS: &str = "`qm/` is the non-safety-critical Rust Edition 2024 `std` workspace with its own `Cargo.lock` and no formal extraction. QM denotes ISO 26262 Quality Management scope and makes no certification claim.";

const EMBEDDED_PROFILES_JSON: &str = include_str!("../../registry/repo-profiles.json");

static BUILTIN_REGISTRY: LazyLock<Registry> = LazyLock::new(|| {
    Registry::parse_json(EMBEDDED_PROFILES_JSON)
        .expect("compiled-in registry/repo-profiles.json must parse")
});

/// Workspace profile enum shared by `registry.rs`, `cli.rs`, and `boundary.rs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize, ValueEnum)]
#[serde(rename_all = "kebab-case")]
pub enum WorkspaceProfile {
    PureCore,
    DualWorkspace,
    #[serde(alias = "integration-proofs")]
    QmOnly,
    AuditedBinding,
    BootstrapOnly,
    HarnessToolbox,
}

impl WorkspaceProfile {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PureCore => "pure-core",
            Self::DualWorkspace => "dual-workspace",
            Self::QmOnly => "qm-only",
            Self::AuditedBinding => "audited-binding",
            Self::BootstrapOnly => "bootstrap-only",
            Self::HarnessToolbox => "harness-toolbox",
        }
    }

    pub const fn required_workspaces(self) -> &'static [&'static str] {
        match self {
            Self::PureCore => &["safety-core"],
            Self::DualWorkspace => &["safety-core", "qm"],
            Self::QmOnly => &["qm"],
            Self::AuditedBinding => &["safety-bindings"],
            Self::BootstrapOnly | Self::HarnessToolbox => &[],
        }
    }

    pub const fn optional_workspaces(self) -> &'static [&'static str] {
        match self {
            Self::DualWorkspace => &["safety-bindings"],
            Self::AuditedBinding => &["safety-core"],
            Self::PureCore | Self::QmOnly | Self::BootstrapOnly | Self::HarnessToolbox => &[],
        }
    }
}

impl fmt::Display for WorkspaceProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Lean specification repository entry.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct LeanRepoEntry {
    pub name: String,
}

/// Deserialized repository profile registry (`up-repo-profiles-v1`).
#[derive(Debug, Clone, Deserialize)]
pub struct Registry {
    #[serde(default)]
    pub schema: String,
    #[serde(
        default,
        alias = "lean_repos",
        deserialize_with = "deserialize_lean_repos"
    )]
    pub lean_repositories: Vec<LeanRepoEntry>,
    #[serde(default, deserialize_with = "deserialize_name_list")]
    pub harness_repos: Vec<String>,
    #[serde(default, alias = "repos")]
    pub repositories: Vec<RepoEntry>,
}

/// One active Rust repository entry from `repositories[]`.
#[derive(Debug, Clone, Deserialize)]
pub struct RepoEntry {
    pub name: String,
    #[serde(alias = "workspace_profile")]
    pub profile: WorkspaceProfile,
    #[serde(
        default,
        alias = "nested_audited_binding_workspace",
        deserialize_with = "deserialize_nested_bindings"
    )]
    pub nested_bindings: bool,
    #[serde(default)]
    pub allowed_first_party_dependencies: Vec<String>,
    #[serde(default)]
    pub crates: Vec<CrateEntry>,
}

impl RepoEntry {
    pub const fn profile(&self) -> WorkspaceProfile {
        self.profile
    }

    pub fn crate_entry(&self, crate_name: &str) -> Option<&CrateEntry> {
        self.crates.iter().find(|c| c.name == crate_name)
    }

    pub const fn has_nested_safety_bindings(&self) -> bool {
        self.nested_bindings
    }
}

/// Per-crate dependency policy entry inside [`RepoEntry::crates`].
#[derive(Debug, Clone, Deserialize)]
pub struct CrateEntry {
    pub name: String,
    #[serde(default)]
    pub allowed_first_party_dependencies: Vec<String>,
}

fn deserialize_name_list<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Item {
        Name(String),
        Obj { name: String },
    }
    Ok(Vec::<Item>::deserialize(d)?
        .into_iter()
        .map(|i| match i {
            Item::Name(name) | Item::Obj { name } => name,
        })
        .collect())
}

fn deserialize_lean_repos<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<LeanRepoEntry>, D::Error> {
    Ok(deserialize_name_list(d)?
        .into_iter()
        .map(|name| LeanRepoEntry { name })
        .collect())
}

fn deserialize_nested_bindings<'de, D: Deserializer<'de>>(d: D) -> Result<bool, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Nested {
        Flag(bool),
        Dir(Option<String>),
    }
    Ok(match Nested::deserialize(d)? {
        Nested::Flag(flag) => flag,
        Nested::Dir(dir) => dir.as_deref() == Some("safety-bindings"),
    })
}

impl Registry {
    pub fn builtin() -> &'static Self {
        &BUILTIN_REGISTRY
    }

    pub fn builtin_default() -> Self {
        Self::builtin().clone()
    }

    pub fn parse_json(raw: &str) -> Result<Self, CliError> {
        serde_json::from_str(raw).map_err(|err| {
            CliError::config(
                "REGISTRY_PARSE",
                format!("failed to parse repository profiles JSON: {err}"),
            )
            .with_next("up boundary --registry registry/repo-profiles.json")
        })
    }

    pub fn load_from_path(path: &Path) -> Result<Self, CliError> {
        let raw = fs::read_to_string(path).map_err(|err| {
            CliError::io(format!("cannot read registry `{}`", path.display()), err)
                .at(path.display().to_string())
                .with_next("up boundary --registry registry/repo-profiles.json")
        })?;
        Self::parse_json(&raw).map_err(|e| e.at(path.display().to_string()))
    }

    pub fn discover(explicit: Option<&Path>, repo_dir: &Path) -> Result<Self, CliError> {
        Self::discover_with(explicit, repo_dir, |k| env::var_os(k), exe_dir().as_deref())
    }

    pub fn discover_with<F: Fn(&str) -> Option<OsString>>(
        explicit: Option<&Path>,
        repo_dir: &Path,
        env_lookup: F,
        exe_dir: Option<&Path>,
    ) -> Result<Self, CliError> {
        if let Some(path) = explicit {
            return Self::load_from_path(path);
        }
        if let Some(env_file) = env_path(&env_lookup, "UP_REGISTRY") {
            return Self::load_from_path(&env_file)
                .map_err(|e| e.with_next("env -u UP_REGISTRY up boundary"));
        }
        if let Some(found) = find_profiles_file(repo_dir, exe_dir) {
            return Self::load_from_path(&found);
        }
        Ok(Self::builtin_default())
    }

    pub fn find_by_name(&self, name: &str) -> Option<&RepoEntry> {
        self.repositories.iter().find(|r| r.name == name)
    }

    pub fn is_lean_repo(&self, name: &str) -> bool {
        self.lean_repositories.iter().any(|r| r.name == name)
    }

    pub fn is_harness_repo(&self, name: &str) -> bool {
        self.harness_repos.iter().any(|r| r == name)
    }

    /// Resolve an active repo basename-first (0 git spawns), then in-process `.git/config`,
    /// then `<= 1` fallback git spawn, then unique Cargo.toml crate ownership.
    pub fn resolve_repo(&self, explicit_name: Option<&str>, repo_dir: &Path) -> Option<&RepoEntry> {
        if let Some(name) = explicit_name {
            return self.find_by_name(name);
        }
        let canon = canonical_or(repo_dir);
        if let Some(base) = basename_str(&canon)
            && let Some(entry) = self.find_by_name(base)
        {
            return Some(entry);
        }
        for cand in git_candidate_names(&canon) {
            if let Some(entry) = self.find_by_name(&cand) {
                return Some(entry);
            }
        }
        self.resolve_repo_by_cargo_crates(&canon)
    }

    pub fn wire_and_transport_crate_names(&self) -> Vec<&str> {
        self.repositories
            .iter()
            .filter(|r| r.name.starts_with("up-wire-") || r.name.starts_with("up-transport-"))
            .flat_map(|r| r.crates.iter().map(|c| c.name.as_str()))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    pub fn all_first_party_crate_names(&self) -> Vec<&str> {
        self.repositories
            .iter()
            .flat_map(|r| r.crates.iter().map(|c| c.name.as_str()))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    fn resolve_repo_by_cargo_crates(&self, root: &Path) -> Option<&RepoEntry> {
        let mut manifests = vec![root.join("Cargo.toml"), root.join("up-cli/Cargo.toml")];
        for ws in ["safety-core", "safety-bindings", "qm"] {
            manifests.push(root.join(ws).join("Cargo.toml"));
            if let Ok(entries) = fs::read_dir(root.join(ws).join("crates")) {
                manifests.extend(entries.flatten().map(|e| e.path().join("Cargo.toml")));
            }
        }
        let mut matched = BTreeSet::new();
        for manifest in manifests {
            if let Some(pkg) = parse_package_name(&manifest) {
                for (idx, repo) in self.repositories.iter().enumerate() {
                    if repo.crate_entry(&pkg).is_some() {
                        matched.insert(idx);
                    }
                }
            }
        }
        (matched.len() == 1).then(|| &self.repositories[*matched.first().unwrap()])
    }
}

/// Extract a repository basename from a Git remote URL (SSH or HTTPS).
pub fn extract_repo_name_from_url(url: &str) -> Option<String> {
    let trimmed = url.trim().trim_end_matches('/');
    let last = trimmed.rsplit(['/', ':']).next()?;
    let stem = last.strip_suffix(".git").unwrap_or(last);
    (!stem.is_empty()).then(|| stem.to_string())
}

fn basename_str(path: &Path) -> Option<&str> {
    path.file_name()
        .and_then(|n| n.to_str())
        .filter(|s| !s.is_empty())
}

fn common_dir_repo_name(common_dir: &Path) -> Option<String> {
    let resolved = canonical_or(common_dir);
    let dir = if basename_str(&resolved) == Some(".git") {
        resolved.parent()?
    } else {
        resolved.as_path()
    };
    let stem = basename_str(dir)?
        .strip_suffix(".git")
        .unwrap_or(basename_str(dir)?);
    (!stem.is_empty()).then(|| stem.to_string())
}

fn resolve_git_dirs_in_process(repo_dir: &Path) -> Option<(PathBuf, PathBuf)> {
    let dot_git = repo_dir.join(".git");
    if dot_git.is_dir() {
        return Some((dot_git.clone(), dot_git));
    }
    if dot_git.is_file() {
        let raw = fs::read_to_string(&dot_git).ok()?;
        let target = raw.lines().next()?.trim().strip_prefix("gitdir:")?.trim();
        let raw_dir = PathBuf::from(target);
        let git_dir = if raw_dir.is_absolute() {
            raw_dir
        } else {
            repo_dir.join(raw_dir)
        };
        let common_dir = fs::read_to_string(git_dir.join("commondir"))
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(|rel| {
                let p = PathBuf::from(rel);
                if p.is_absolute() { p } else { git_dir.join(p) }
            })
            .unwrap_or_else(|| git_dir.clone());
        return Some((git_dir, common_dir));
    }
    None
}

fn parse_git_config_remotes(config_path: &Path) -> (Vec<String>, Vec<String>) {
    let Ok(raw) = fs::read_to_string(config_path) else {
        return (Vec::new(), Vec::new());
    };
    let (mut origin, mut upstream, mut section) = (Vec::new(), Vec::new(), "");
    for line in raw.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some(header) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            section = "";
            let mut parts = header.trim().splitn(2, char::is_whitespace);
            if let (Some(kind), Some(rest)) = (parts.next(), parts.next())
                && kind.eq_ignore_ascii_case("remote")
            {
                section = match rest.trim().trim_matches('"') {
                    "origin" => "origin",
                    "upstream" => "upstream",
                    _ => "",
                };
            }
        } else if !section.is_empty()
            && let Some((k, v)) = line.split_once('=')
            && k.trim().eq_ignore_ascii_case("url")
            && let Some(repo) = extract_repo_name_from_url(v.trim().trim_matches('"'))
        {
            if section == "origin" {
                origin.push(repo);
            } else {
                upstream.push(repo);
            }
        }
    }
    (origin, upstream)
}

fn git_common_dir_fallback(repo_dir: &Path) -> Option<PathBuf> {
    if !repo_dir.exists() {
        return None;
    }
    let mut cmd = Command::new("git");
    cmd.args(["--no-optional-locks", "-C"])
        .arg(repo_dir)
        .args(["rev-parse", "--git-common-dir"])
        .env("GIT_TERMINAL_PROMPT", "0");
    let out = run_cmd_capture(&mut cmd).ok().filter(CmdOutput::success)?;
    let trimmed = out.stdout.trim();
    if trimmed.is_empty() {
        return None;
    }
    let raw = PathBuf::from(trimmed);
    Some(if raw.is_absolute() {
        raw
    } else {
        repo_dir.join(raw)
    })
}

fn git_candidate_names(canon: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let Some((git_dir, common_dir)) = resolve_git_dirs_in_process(canon)
        .or_else(|| git_common_dir_fallback(canon).map(|c| (c.clone(), c)))
    else {
        return out;
    };
    let (mut origin, mut upstream) = parse_git_config_remotes(&common_dir.join("config"));
    if git_dir != common_dir {
        let (wo, wu) = parse_git_config_remotes(&git_dir.join("config.worktree"));
        origin.extend(wo);
        upstream.extend(wu);
    }
    for name in origin
        .into_iter()
        .chain(upstream)
        .chain(common_dir_repo_name(&common_dir))
    {
        if !name.is_empty() && !out.contains(&name) {
            out.push(name);
        }
    }
    out
}

fn parse_package_name(manifest: &Path) -> Option<String> {
    #[derive(Deserialize)]
    struct MiniManifest {
        package: Option<MiniPackage>,
    }
    #[derive(Deserialize)]
    struct MiniPackage {
        name: String,
    }
    let parsed: MiniManifest = toml::from_str(&fs::read_to_string(manifest).ok()?).ok()?;
    let name = parsed.package?.name;
    (!name.is_empty()).then_some(name)
}

fn find_profiles_file(repo_dir: &Path, exe_dir: Option<&Path>) -> Option<PathBuf> {
    let local = canonical_or(repo_dir).join("registry/repo-profiles.json");
    if local.is_file() {
        return Some(local);
    }
    exe_dir
        .into_iter()
        .flat_map(|e| [Some(e), e.parent()])
        .flatten()
        .find_map(|dir| {
            let cand = dir.join("registry/repo-profiles.json");
            cand.is_file().then_some(cand)
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::test_git;

    #[test]
    fn builtin_registry_is_owner_neutral_and_complete() {
        let reg = Registry::builtin();
        assert_eq!(reg.schema, "up-repo-profiles-v1");
        assert_eq!(reg.repositories.len(), 15);
        assert!(reg.is_lean_repo("up-spec-lean4") && reg.is_harness_repo("up-verify-harness"));

        let harness = reg.find_by_name("up-verify-harness").unwrap();
        assert_eq!(harness.profile(), WorkspaceProfile::HarnessToolbox);
        assert!(harness.crate_entry("up-cli").is_some());

        let up_rust = reg.find_by_name("up-rust").unwrap();
        assert_eq!(up_rust.profile(), WorkspaceProfile::DualWorkspace);
        assert!(up_rust.has_nested_safety_bindings());

        let tck_deps = &reg
            .find_by_name("up-tck")
            .unwrap()
            .crate_entry("up-tck")
            .unwrap()
            .allowed_first_party_dependencies;
        assert_eq!(tck_deps.len(), 24);
        assert!(tck_deps.iter().any(|d| d == "up-subscription"));

        let wires = reg.wire_and_transport_crate_names();
        assert_eq!(wires.len(), 17);
        assert!(wires.contains(&"up-wire-protobuf-core") && wires.contains(&"up-transport-dma"));
        assert!(!wires.contains(&"up-core"));
    }

    #[test]
    fn discover_fails_closed_on_missing_and_malformed_json() {
        let tmp = tempfile::tempdir().unwrap();
        let err = Registry::discover_with(
            Some(&tmp.path().join("nope.json")),
            tmp.path(),
            |_| None,
            None,
        )
        .unwrap_err();
        assert_eq!(err.exit_code, 2);
        assert_eq!(
            err.failure.next_cmd.as_deref(),
            Some("up boundary --registry registry/repo-profiles.json")
        );

        let bad = tmp.path().join("bad.json");
        fs::write(&bad, "{not json").unwrap();
        let err = Registry::discover_with(
            None,
            tmp.path(),
            |k| (k == "UP_REGISTRY").then(|| bad.as_os_str().to_os_string()),
            None,
        )
        .unwrap_err();
        assert_eq!(err.exit_code, 2);
        assert_eq!(
            err.failure.next_cmd.as_deref(),
            Some("env -u UP_REGISTRY up boundary")
        );
    }

    #[test]
    fn resolves_basename_git_config_worktree_and_cargo_crates() {
        let tmp = tempfile::tempdir().unwrap();
        let reg = Registry::builtin();

        let zenoh_dir = tmp.path().join("up-transport-zenoh-rust");
        fs::create_dir_all(&zenoh_dir).unwrap();
        assert_eq!(
            reg.resolve_repo(None, &zenoh_dir).unwrap().name,
            "up-transport-zenoh-rust"
        );

        let work_core = tmp.path().join("work/safety-core/crates/up-core");
        fs::create_dir_all(&work_core).unwrap();
        fs::write(
            work_core.join("Cargo.toml"),
            "[package]\nname = \"up-core\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();
        assert_eq!(
            reg.resolve_repo(None, &tmp.path().join("work"))
                .unwrap()
                .name,
            "up-rust"
        );

        let clone_dir = tmp.path().join("ephemeral-clone");
        fs::create_dir_all(&clone_dir).unwrap();
        test_git(&clone_dir, &["init", "-q"]);
        test_git(
            &clone_dir,
            &["remote", "add", "origin", "/var/tmp/local/repo"],
        );
        test_git(
            &clone_dir,
            &[
                "remote",
                "add",
                "upstream",
                "https://github.com/eclipse-uprotocol/up-streamer-rust.git",
            ],
        );
        assert_eq!(
            reg.resolve_repo(None, &clone_dir).unwrap().name,
            "up-streamer-rust"
        );

        let orig = tmp.path().join("up-rust");
        fs::create_dir_all(&orig).unwrap();
        test_git(&orig, &["init", "-q"]);
        test_git(&orig, &["config", "user.name", "Test Dev"]);
        test_git(&orig, &["config", "user.email", "dev@example.org"]);
        fs::write(orig.join("README.md"), "hello\n").unwrap();
        test_git(&orig, &["add", "README.md"]);
        test_git(&orig, &["commit", "-q", "-m", "chore: init"]);
        let wt = tmp.path().join("wt-ephemeral");
        test_git(
            &orig,
            &[
                "worktree",
                "add",
                "-q",
                "-b",
                "wt-test",
                wt.to_str().unwrap(),
            ],
        );
        assert_eq!(reg.resolve_repo(None, &wt).unwrap().name, "up-rust");

        assert_eq!(
            extract_repo_name_from_url("git@github.com:example-org/up-rust.git").as_deref(),
            Some("up-rust")
        );
        assert_eq!(
            extract_repo_name_from_url("https://github.com/example-org/up-tck/").as_deref(),
            Some("up-tck")
        );
    }
}
