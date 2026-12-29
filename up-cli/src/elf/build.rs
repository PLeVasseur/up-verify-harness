// SPDX-License-Identifier: Apache-2.0

//! Offline bare-metal Cargo harness builder (`+1.100.1`, `edition = "2021"`, per-crate/triple cache).

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::ffi::OsString;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::sync::LazyLock;

use regex::Regex;
use tempfile::TempDir;

use crate::common::{
    CliError, Failure, canonical_or, configure_warm_cargo, find_tool, fnv1a_64, format_cmd_failure,
    run_cmd_capture,
};
use crate::elf::targets::{QemuMachine, TargetSpec};

pub const DEFAULT_ELF_TOOLCHAIN: &str = "1.100.1";

const BASE_RUSTFLAGS: &str = "-Z emit-stack-sizes -C jump-tables=no -C panic=abort \
    -C opt-level=2 -C codegen-units=1 -C overflow-checks=yes -C debuginfo=0 -C force-unwind-tables=no";
const SCRUB_ENV: &str = "RUSTFLAGS CARGO_ENCODED_RUSTFLAGS RUSTC_WRAPPER RUSTC_WORKSPACE_WRAPPER";

const LINK_X_TPL: &str = include_str!("templates/link.x");
const AUDIT_ROOT_TPL: &str = include_str!("templates/audit_root.rs");
const BUILD_RS_TPL: &str = include_str!("templates/build.rs");
const SMOKE_RT_TPL: &str = include_str!("templates/smoke_rt.rs");
const SMOKE_ARM_TPL: &str = include_str!("templates/smoke_arm.rs");
const SMOKE_RV32_TPL: &str = include_str!("templates/smoke_riscv32.rs");
const SMOKE_A64_TPL: &str = include_str!("templates/smoke_aarch64.rs");

static PUB_FN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?-u)\bpub\s+fn\s+([A-Za-z_][A-Za-z0-9_]*)\b").expect("PUB_FN_RE")
});

#[derive(Debug, Clone)]
pub struct ToolchainInfo {
    pub channel: String,
    pub cargo: PathBuf,
    pub rustc: PathBuf,
    pub rustc_key: String,
    pub vendor_dir: PathBuf,
    pub llvm_objdump: PathBuf,
}

#[derive(Debug, Clone)]
pub struct SubjectSpec {
    pub crate_dir: PathBuf,
    pub package_name: String,
    pub probe_src: String,
    pub probe_fn: String,
    pub probe_path: PathBuf,
    pub smoke: Option<(String, String)>,
    pub smoke_path: Option<PathBuf>,
    pub lockfile: Option<PathBuf>,
    pub forwarded_deps: BTreeMap<String, String>,
}

pub struct BuildCfg<'a> {
    pub tc: &'a ToolchainInfo,
    pub subject: &'a SubjectSpec,
    pub cache_root: &'a Path,
    pub stack_budget: u64,
    pub build_smoke: bool,
    pub cargo_jobs: usize,
}

#[derive(Debug)]
pub struct BuiltTarget {
    pub audit_elf: PathBuf,
    pub smoke_elf: Option<PathBuf>,
    pub build_ms: u64,
}

pub fn resolve_toolchain_channel_with<F: Fn(&str) -> Option<String>>(env_get: F) -> String {
    let raw = env_get("UP_TOOLCHAIN_MAIN");
    match raw.as_deref().map(|s| s.trim().trim_start_matches('+')) {
        Some(s) if !s.is_empty() => s.into(),
        _ => DEFAULT_ELF_TOOLCHAIN.into(),
    }
}

fn is_direct_toolchain_bin(bin: &Path, rustup_home: Option<&Path>) -> bool {
    if let Some(rh) = rustup_home
        && bin.starts_with(rh.join("toolchains"))
    {
        return true;
    }
    let comps: Vec<_> = bin
        .components()
        .map(|c| c.as_os_str().to_string_lossy())
        .collect();
    comps
        .windows(2)
        .any(|w| matches!(w[0].as_ref(), ".rustup" | "rustup") && w[1].as_ref() == "toolchains")
}

/// Pure core for [`toolchain_command`] honoring `$RUSTUP_HOME` for direct binaries.
pub fn toolchain_command_with<F: Fn(&str) -> Option<OsString>>(
    bin: &Path,
    channel: &str,
    env_get: F,
) -> Command {
    let mut cmd = Command::new(bin);
    let rh = env_get("RUSTUP_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    if !is_direct_toolchain_bin(bin, rh.as_deref()) {
        cmd.arg(format!("+{channel}"));
    }
    if let Some(home) = rh {
        cmd.env("RUSTUP_HOME", home);
    }
    cmd.env("RUSTUP_TOOLCHAIN", channel);
    cmd
}

/// Pin `cargo`/`rustc` to `+<channel>` when invoked via a rustup proxy.
pub fn toolchain_command(bin: &Path, channel: &str) -> Command {
    toolchain_command_with(bin, channel, |k| env::var_os(k))
}

pub fn parse_rustc_vv(text: &str) -> Option<(String, String)> {
    let f = |p: &str| {
        text.lines()
            .find_map(|l| l.trim().strip_prefix(p))
            .map(str::trim)
    };
    let c = f("commit-hash:")
        .filter(|s| !s.is_empty())
        .unwrap_or("unknown");
    let raw = format!("{}-{}", f("release:")?, &c[..c.len().min(8)]);
    let bad = |ch: char| !(ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_'));
    Some((raw.replace(bad, "_"), f("host:")?.into()))
}

const RUST_TOOL_HINT: &str = "${UP_HARNESS_DIR:-../up-verify-harness}/scripts/bootstrap.sh --tier 0 or ensure cargo/rustc are in PATH";

fn toolchain_install_hint(ch: &str) -> String {
    format!(
        "${{UP_HARNESS_DIR:-../up-verify-harness}}/scripts/bootstrap.sh --tier 0 or: rustup toolchain install {ch} --component rust-src --component llvm-tools"
    )
}

fn llvm_tools_hint(ch: &str) -> String {
    format!(
        "${{UP_HARNESS_DIR:-../up-verify-harness}}/scripts/bootstrap.sh --tier 0 or: rustup component add --toolchain {ch} llvm-tools"
    )
}

fn rust_src_hint(ch: &str) -> String {
    format!(
        "${{UP_HARNESS_DIR:-../up-verify-harness}}/scripts/bootstrap.sh --tier 0 or: rustup toolchain install {ch} --component rust-src"
    )
}

fn find_tool_or(name: &str, hint: impl Into<String>) -> Result<PathBuf, CliError> {
    find_tool(name).ok_or_else(|| CliError::missing_tool(name, hint))
}

fn probe_rustc(ch: &str) -> Result<(PathBuf, String, String, PathBuf), CliError> {
    let rc = find_tool_or("rustc", RUST_TOOL_HINT)?;
    let ask = |args: &[&str]| -> Result<String, CliError> {
        let out = run_cmd_capture(toolchain_command(&rc, ch).args(args))?;
        if out.success() {
            return Ok(out.stdout);
        }
        let (_, diag) = format_cmd_failure(&out.stderr, &out.stdout, "rustc probe failed");
        let m = format!(
            "`rustc +{ch} {}` rc={}: {diag}",
            args.join(" "),
            out.exit_code
        );
        Err(CliError::config("RUSTC_PROBE_FAILED", m).with_next(toolchain_install_hint(ch)))
    };
    let (key, host) = parse_rustc_vv(&ask(&["-Vv"])?)
        .ok_or_else(|| CliError::config("RUSTC_PROBE_FAILED", "bad `rustc -Vv`"))?;
    let sys = PathBuf::from(ask(&["--print", "sysroot"])?.trim());
    Ok((rc, key, host, sys))
}

fn find_objdump(ch: &str, sys: Option<(&Path, &str)>) -> Result<PathBuf, CliError> {
    if let Some((s, h)) = sys {
        let p = s.join("lib/rustlib").join(h).join("bin/llvm-objdump");
        if p.is_file() {
            return Ok(p);
        }
    }
    find_tool_or("llvm-objdump", llvm_tools_hint(ch))
}

pub fn discover_toolchain() -> Result<ToolchainInfo, CliError> {
    let ch = resolve_toolchain_channel_with(|k| env::var(k).ok());
    let cargo = find_tool_or("cargo", RUST_TOOL_HINT)?;
    let (rc_bin, rustc_key, host, sys) = probe_rustc(&ch)?;
    let lib = sys.join("lib/rustlib/src/rust/library");
    if !lib.join("core").is_dir() || !lib.join("vendor").is_dir() {
        let m = format!("`+{ch}` lacks vendored rust-src at {}", lib.display());
        return Err(CliError::config("MISSING_RUST_SRC", m).with_next(rust_src_hint(&ch)));
    }
    let llvm_objdump = find_objdump(&ch, Some((&sys, &host)))?;
    let sys_rc = sys.join("bin/rustc");
    let rustc = if sys_rc.is_file() { sys_rc } else { rc_bin };
    Ok(ToolchainInfo {
        channel: ch,
        cargo,
        rustc,
        rustc_key,
        vendor_dir: lib.join("vendor"),
        llvm_objdump,
    })
}

pub fn discover_llvm_objdump_only() -> Result<PathBuf, CliError> {
    let ch = resolve_toolchain_channel_with(|k| env::var(k).ok());
    let p = probe_rustc(&ch).ok();
    let sys = p.as_ref().map(|(_, _, h, s)| (s.as_path(), h.as_str()));
    find_objdump(&ch, sys)
}

pub fn resolve_cache_root_with<F: Fn(&str) -> Option<OsString>>(
    cli: Option<&Path>,
    key: &str,
    env_get: F,
) -> PathBuf {
    let get = |k: &str| env_get(k).filter(|v| !v.is_empty()).map(PathBuf::from);
    cli.map(PathBuf::from)
        .or_else(|| get("UP_ELF_CACHE_DIR"))
        .or_else(|| get("XDG_CACHE_HOME").map(|d| d.join("up/elf-target")))
        .or_else(|| get("HOME").map(|h| h.join(".cache/up/elf-target")))
        .unwrap_or_else(|| env::temp_dir().join("up/elf-target"))
        .join(key)
}

pub fn resolve_cache_root(cli: Option<&Path>, key: &str) -> PathBuf {
    resolve_cache_root_with(cli, key, |k| env::var_os(k))
}

/// Deterministic `<slug>-<hash16>` cache key from the canonical crate/manifest path.
pub fn subject_cache_key(crate_or_manifest: &Path) -> String {
    let dir = if crate_or_manifest
        .file_name()
        .is_some_and(|n| n == "Cargo.toml")
    {
        match crate_or_manifest.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        }
    } else {
        crate_or_manifest
    };
    let canon = canonical_or(dir);
    let raw_slug: String = canon
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("crate")
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .take(32)
        .collect();
    let slug = raw_slug.trim_matches(['-', '_']);
    let prefix = if slug.is_empty() { "crate" } else { slug };
    let hash = fnv1a_64(canon.as_os_str().as_encoded_bytes());
    format!("{prefix}-{hash:016x}")
}

/// Resolve per-crate/per-triple target dir: `<cache_root>/<repo_key>/<triple>`.
pub fn target_cache_dir(cache_root: &Path, crate_or_manifest: &Path, triple: &str) -> PathBuf {
    cache_root
        .join(subject_cache_key(crate_or_manifest))
        .join(triple)
}

pub fn target_rustflags_env_key(triple: &str) -> String {
    let n = triple.to_ascii_uppercase().replace(['-', '.'], "_");
    format!("CARGO_TARGET_{n}_RUSTFLAGS")
}

/// Strictly path-free, bin-invariant rustflags (zero deprecated target-feature flags).
pub fn build_invariant_rustflags(_target: &TargetSpec) -> String {
    BASE_RUSTFLAGS.into()
}

/// Strip `//`, nested `/* ... */`, and quoted strings before scanning for `pub fn <entry>`.
pub fn detect_entry_fn(src: &str, candidates: &[&str], origin: &str) -> Result<String, CliError> {
    let (b, mut clean, mut i, mut d) =
        (src.as_bytes(), String::with_capacity(src.len()), 0, 0usize);
    while i < b.len() {
        let two = b.get(i..i + 2);
        if two == Some(b"/*") {
            (d, i) = (d + 1, i + 2);
        } else if d > 0 {
            let e = usize::from(two == Some(b"*/"));
            (d, i) = (d - e, i + 1 + e);
            clean.push(' ');
        } else if two == Some(b"//") {
            while i < b.len() && b[i] != b'\n' {
                i += 1;
            }
        } else if b.get(i..i + 3) == Some(b"'\"'") {
            i += 3;
        } else if b[i] == b'"' {
            i += 1;
            while i < b.len() && b[i] != b'"' {
                i += 1 + usize::from(b[i] == b'\\');
            }
            i = (i + 1).min(b.len());
            clean.push(' ');
        } else {
            clean.push(if b[i].is_ascii() { b[i] as char } else { ' ' });
            i += 1;
        }
    }
    let found: BTreeSet<&str> = PUB_FN_RE
        .captures_iter(&clean)
        .filter_map(|c| candidates.iter().copied().find(|&e| e == &c[1]))
        .collect();
    if found.len() == 1 {
        return Ok(found.into_iter().next().unwrap_or_default().into());
    }
    let c = if found.is_empty() {
        "MISSING_ENTRY_FN"
    } else {
        "AMBIGUOUS_ENTRY_FN"
    };
    let msg = format!("{origin}: expected one of {candidates:?}, found {found:?}");
    Err(CliError::config(c, msg).at(origin))
}

fn read_pkg_name(manifest: &Path) -> Result<String, CliError> {
    let loc = manifest.display().to_string();
    let val: toml::Value = toml::from_str(&fs::read_to_string(manifest)?)
        .map_err(|e| CliError::config("INVALID_CARGO_TOML", format!("{loc}: {e}")).at(&loc))?;
    let nm = val.get("package").and_then(|p| p.get("name")?.as_str());
    let m = format!("{loc} lacks [package].name");
    nm.filter(|n| !n.is_empty())
        .map(str::to_string)
        .ok_or_else(|| CliError::config("MISSING_PACKAGE_SECTION", m).at(&loc))
}

fn resolve_crate(repo: &Path, override_dir: Option<&Path>) -> Result<(PathBuf, String), CliError> {
    let hint = "up elf audit --crate-dir safety-core/crates/<crate>";
    let canon = |p: PathBuf| fs::canonicalize(&p).unwrap_or(p);
    if let Some(d) = override_dir {
        let c = if d.is_absolute() || d.join("Cargo.toml").is_file() {
            d.into()
        } else {
            repo.join(d)
        };
        let m = c.join("Cargo.toml");
        if m.is_file() {
            return Ok((canon(c), read_pkg_name(&m)?));
        }
        let msg = format!("`{}` lacks Cargo.toml", c.display());
        return Err(CliError::config("CRATE_DIR_NOT_FOUND", msg).with_next(hint));
    }
    let mut cands = vec![repo.join("safety-core/crates/up-core")];
    for ws in ["safety-core", "safety-bindings"] {
        if let Ok(rd) = fs::read_dir(repo.join(ws).join("crates")) {
            let start = cands.len();
            cands.extend(rd.flatten().map(|e| e.path()).filter(|p| p.is_dir()));
            cands[start..].sort();
        }
        cands.push(repo.join(ws));
    }
    cands.push(repo.to_path_buf());
    for c in cands {
        if let Ok(pkg) = read_pkg_name(&c.join("Cargo.toml")) {
            return Ok((canon(c), pkg));
        }
    }
    let m = format!(
        "no safety-core or safety-bindings crate in {}",
        repo.display()
    );
    Err(CliError::config("NO_SAFETY_CRATE", m).with_next(hint))
}

fn toml_quote(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_else(|_| format!("\"{s}\""))
}

fn format_toml_key(key: &str) -> String {
    if !key.is_empty()
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        key.to_string()
    } else {
        toml_quote(key)
    }
}

fn format_toml_inline(val: &toml::Value) -> Option<String> {
    match val {
        toml::Value::String(s) => Some(toml_quote(s)),
        toml::Value::Integer(n) => Some(n.to_string()),
        toml::Value::Float(f) => Some(f.to_string()),
        toml::Value::Boolean(b) => Some(b.to_string()),
        toml::Value::Datetime(_) => None,
        toml::Value::Array(items) => {
            let inner: Vec<String> = items.iter().filter_map(format_toml_inline).collect();
            Some(format!("[{}]", inner.join(", ")))
        }
        toml::Value::Table(tbl) => {
            let mut pairs: Vec<(&str, &toml::Value)> =
                tbl.iter().map(|(k, v)| (k.as_str(), v)).collect();
            pairs.sort_by_key(|&(k, _)| k);
            let inner: Vec<String> = pairs
                .into_iter()
                .filter_map(|(k, v)| {
                    format_toml_inline(v).map(|fv| format!("{} = {fv}", format_toml_key(k)))
                })
                .collect();
            Some(format!("{{ {} }}", inner.join(", ")))
        }
    }
}

fn resolve_dep_path(base_dir: &Path, raw_path: &str) -> PathBuf {
    let p = Path::new(raw_path);
    let joined = if p.is_absolute() {
        p.to_path_buf()
    } else {
        base_dir.join(p)
    };
    if let Ok(canon) = fs::canonicalize(&joined) {
        return canon;
    }
    let mut out = PathBuf::new();
    for comp in joined.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(out.components().next_back(), Some(Component::Normal(_))) {
                    out.pop();
                } else {
                    out.push(comp.as_os_str());
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn find_workspace_manifest(crate_dir: &Path) -> Option<(PathBuf, toml::Table)> {
    for dir in crate_dir.ancestors() {
        let manifest = dir.join("Cargo.toml");
        let Ok(raw) = fs::read_to_string(&manifest) else {
            continue;
        };
        let Ok(val) = toml::from_str::<toml::Value>(&raw) else {
            continue;
        };
        if let Some(ws) = val.get("workspace").and_then(toml::Value::as_table) {
            let deps = ws
                .get("dependencies")
                .and_then(toml::Value::as_table)
                .cloned()
                .unwrap_or_default();
            return Some((dir.to_path_buf(), deps));
        }
    }
    None
}

fn merge_workspace_dep(
    ws_dir: &Path,
    ws_val: &toml::Value,
    member_tbl: &toml::Table,
) -> toml::Value {
    let mut merged = match ws_val {
        toml::Value::String(ver) => {
            let mut t = toml::Table::new();
            t.insert("version".into(), toml::Value::String(ver.clone()));
            t
        }
        toml::Value::Table(t) => t.clone(),
        other => return other.clone(),
    };
    if let Some(toml::Value::String(raw_p)) = merged.get("path").cloned() {
        let abs = resolve_dep_path(ws_dir, &raw_p);
        merged.insert(
            "path".into(),
            toml::Value::String(abs.display().to_string()),
        );
    }
    if let Some(mem_feats) = member_tbl.get("features").and_then(toml::Value::as_array) {
        let mut combined: Vec<toml::Value> = merged
            .get("features")
            .and_then(toml::Value::as_array)
            .cloned()
            .unwrap_or_default();
        for f in mem_feats {
            if !combined.contains(f) {
                combined.push(f.clone());
            }
        }
        merged.insert("features".into(), toml::Value::Array(combined));
    }
    if let Some(df) = member_tbl.get("default-features") {
        merged.insert("default-features".into(), df.clone());
    }
    for (k, v) in member_tbl {
        if matches!(
            k.as_str(),
            "workspace" | "optional" | "features" | "default-features" | "public"
        ) {
            continue;
        }
        merged.entry(k.clone()).or_insert_with(|| v.clone());
    }
    merged.remove("workspace");
    merged.remove("optional");
    merged.remove("public");
    toml::Value::Table(merged)
}

/// Forward non-optional `[dependencies]` from the subject crate's `Cargo.toml`,
/// rebasing relative `path` dependencies and expanding `workspace = true` entries.
pub fn extract_forwarded_deps(
    crate_dir: &Path,
    package_name: &str,
) -> Result<BTreeMap<String, String>, CliError> {
    let manifest = crate_dir.join("Cargo.toml");
    let loc = manifest.display().to_string();
    let val: toml::Value = toml::from_str(&fs::read_to_string(&manifest)?)
        .map_err(|e| CliError::config("INVALID_CARGO_TOML", format!("{loc}: {e}")).at(&loc))?;
    let Some(dep_tbl) = val.get("dependencies").and_then(toml::Value::as_table) else {
        return Ok(BTreeMap::new());
    };
    let mut ws_cache: Option<Option<(PathBuf, toml::Table)>> = None;
    let mut out = BTreeMap::new();
    for (name, raw_val) in dep_tbl {
        if name == package_name {
            continue;
        }
        let resolved = match raw_val {
            toml::Value::String(_) => raw_val.clone(),
            toml::Value::Table(tbl) => {
                if tbl.get("optional").and_then(toml::Value::as_bool) == Some(true) {
                    continue;
                }
                if tbl.get("workspace").and_then(toml::Value::as_bool) == Some(true) {
                    let ws = ws_cache.get_or_insert_with(|| find_workspace_manifest(crate_dir));
                    let Some((ws_dir, ws_deps)) = ws.as_ref() else {
                        let msg = format!(
                            "{loc}: dependency `{name}` sets `workspace = true` without an enclosing [workspace]"
                        );
                        return Err(CliError::config("UNRESOLVED_WORKSPACE_DEP", msg).at(&loc));
                    };
                    let Some(ws_dep) = ws_deps.get(name) else {
                        let msg = format!(
                            "{loc}: dependency `{name}` missing from [workspace.dependencies]"
                        );
                        return Err(CliError::config("UNRESOLVED_WORKSPACE_DEP", msg).at(&loc));
                    };
                    merge_workspace_dep(ws_dir, ws_dep, tbl)
                } else {
                    let mut cloned = tbl.clone();
                    cloned.remove("optional");
                    cloned.remove("public");
                    if let Some(toml::Value::String(raw_p)) = cloned.get("path").cloned() {
                        let abs = resolve_dep_path(crate_dir, &raw_p);
                        cloned.insert(
                            "path".into(),
                            toml::Value::String(abs.display().to_string()),
                        );
                    }
                    toml::Value::Table(cloned)
                }
            }
            _ => continue,
        };
        if let Some(rendered) = format_toml_inline(&resolved) {
            out.insert(name.clone(), rendered);
        }
    }
    Ok(out)
}

pub fn discover_subject(
    repo: &Path,
    override_dir: Option<&Path>,
    want_smoke: bool,
) -> Result<SubjectSpec, CliError> {
    let canon = fs::canonicalize(repo).unwrap_or_else(|_| repo.to_path_buf());
    let (crate_dir, package_name) = resolve_crate(&canon, override_dir)?;
    let forwarded_deps = extract_forwarded_deps(&crate_dir, &package_name)?;
    let hook = |k: &str, entries: &[&str]| -> Result<(String, String, PathBuf), CliError> {
        let rel = format!("verification/elf/{k}.rs");
        let ps = [
            canon.join(&rel),
            crate_dir.join(&rel),
            crate_dir.join(format!("elf_{k}.rs")),
        ];
        if let Some(p) = ps.into_iter().find(|p| p.is_file()) {
            let src = fs::read_to_string(&p)?;
            let f = detect_entry_fn(&src, entries, &p.display().to_string())?;
            return Ok((src, f, p));
        }
        let msg = format!("missing required bare-metal harness `{rel}` for `{package_name}`");
        let next = format!("create `{rel}` exporting `pub fn {}`", entries[0]);
        Err(CliError::config("ELF_HARNESS_MISSING", msg)
            .at(rel)
            .with_next(next))
    };
    let (probe_src, probe_fn, probe_path) = hook("probe", &["up_audit_entry", "uvh_audit_entry"])?;
    let (smoke, smoke_path) = if want_smoke {
        let (s_src, s_fn, s_path) = hook("smoke", &["up_smoke", "uvh_smoke"])?;
        (Some((s_src, s_fn)), Some(s_path))
    } else {
        (None, None)
    };
    let mut lock_dirs = vec![crate_dir.clone()];
    if let Some((ws_dir, _)) = find_workspace_manifest(&crate_dir) {
        lock_dirs.push(ws_dir);
    }
    lock_dirs.extend([
        canon.join("safety-core"),
        canon.join("safety-bindings"),
        canon,
    ]);
    let lockfile = lock_dirs
        .into_iter()
        .map(|d| d.join("Cargo.lock"))
        .find(|p| p.is_file());
    Ok(SubjectSpec {
        crate_dir,
        package_name,
        probe_src,
        probe_fn,
        probe_path,
        smoke,
        smoke_path,
        lockfile,
        forwarded_deps,
    })
}

/// Render ephemeral harness `Cargo.toml` pinned to `edition = "2021"`, forwarding
/// subject `[dependencies]` so `probe.rs` and `smoke.rs` resolve them cleanly.
pub fn render_harness_manifest(subject: &SubjectSpec, want_smoke: bool) -> String {
    let smoke = if want_smoke {
        "\n[[bin]]\nname = \"smoke\"\npath = \"src/smoke_rt.rs\"\n"
    } else {
        ""
    };
    let pkg = toml_quote(&subject.package_name);
    let path = toml_quote(&subject.crate_dir.display().to_string());
    let mut deps = format!("{pkg} = {{ path = {path}, default-features = false }}\n");
    for (name, spec) in &subject.forwarded_deps {
        if name != &subject.package_name {
            deps.push_str(&format!("{} = {spec}\n", format_toml_key(name)));
        }
    }
    format!(
        "[workspace]\n\n[package]\nname = \"up-elf-harness\"\nversion = \"0.1.0\"\nedition = \"2021\"\nbuild = \"build.rs\"\n\n\
         [[bin]]\nname = \"audit\"\npath = \"src/audit_root.rs\"\n{smoke}\n\
         [dependencies]\n{deps}\n\
         [profile.release]\nopt-level = 2\npanic = \"abort\"\ncodegen-units = 1\noverflow-checks = true\ndebug = 0\n"
    )
}

/// Build `audit` (+ optional `smoke`) offline via `cargo +<channel> -Z build-std=core`.
pub fn build_target(
    cfg: &BuildCfg<'_>,
    tgt: &TargetSpec,
) -> Result<Result<BuiltTarget, Failure>, CliError> {
    let sub = cfg.subject;
    let smoke = if cfg.build_smoke {
        tgt.qemu.zip(sub.smoke.as_ref())
    } else {
        None
    };
    let want_smoke = smoke.is_some();
    let harness_dir = TempDir::with_prefix("up-elf-harness-")?;
    let root = harness_dir.path();
    for d in ["src", ".cargo"] {
        fs::create_dir_all(root.join(d))?;
    }
    let put = |p: &str, b: &str| fs::write(root.join(p), b);
    let ident = sub.package_name.replace('-', "_");
    let use_c = format!("#[allow(unused_imports)]\nuse {ident} as _;");
    let link = LINK_X_TPL
        .replace("__ROM__", &format!("{:#x}", tgt.rom_origin))
        .replace("__RAM__", &format!("{:#x}", tgt.ram_origin))
        .replace("__TEXT_FILL__", tgt.text_fill);
    let audit = AUDIT_ROOT_TPL
        .replace("// __UP_ELF_USE_CRATE__", &use_c)
        .replace("__UP_ELF_PROBE_FN__", &sub.probe_fn);
    let vdir = toml_quote(&cfg.tc.vendor_dir.display().to_string());
    let ccfg = format!(
        "[source.crates-io]\nreplace-with = \"vendored-sources\"\n\n[source.vendored-sources]\ndirectory = {vdir}\n"
    );
    put("Cargo.toml", &render_harness_manifest(sub, want_smoke))?;
    put("build.rs", BUILD_RS_TPL)?;
    put("link.x", &link)?;
    put("src/audit_root.rs", &audit)?;
    put("src/probe.rs", &sub.probe_src)?;
    put(".cargo/config.toml", &ccfg)?;
    if let Some((m, (s_src, s_fn))) = smoke {
        let arch = match m {
            QemuMachine::CortexM4 => SMOKE_ARM_TPL,
            QemuMachine::Rv32 => SMOKE_RV32_TPL,
            QemuMachine::Aarch64 => SMOKE_A64_TPL,
        };
        let rt = SMOKE_RT_TPL
            .replace("// __UP_ELF_USE_CRATE__", &use_c)
            .replace("__UP_ELF_SMOKE_FN__", s_fn)
            .replace("__UP_ELF_TARGET__", tgt.triple);
        put("src/smoke_rt.rs", &rt)?;
        put("src/arch.rs", arch)?;
        put("src/smoke.rs", s_src)?;
    }
    if let Some(lock) = &sub.lockfile {
        let _ = fs::copy(lock, root.join("Cargo.lock"));
    }

    let cache_dir = target_cache_dir(cfg.cache_root, &sub.crate_dir, tgt.triple);
    fs::create_dir_all(&cache_dir)?;
    let mut cmd = toolchain_command(&cfg.tc.cargo, &cfg.tc.channel);
    let base = "-Z build-std=core build --offline --release --target";
    cmd.current_dir(root)
        .args(base.split_whitespace())
        .args([tgt.triple, "--bin", "audit"]);
    if want_smoke {
        cmd.args(["--bin", "smoke"]);
    }
    configure_warm_cargo(&mut cmd, &cache_dir, true, true);
    let rf_key = target_rustflags_env_key(tgt.triple);
    let bins = if want_smoke { "audit,smoke" } else { "audit" };
    cmd.env("RUSTC", &cfg.tc.rustc)
        .env(rf_key, build_invariant_rustflags(tgt))
        .env("UP_ELF_LINK_X", root.join("link.x"))
        .env("UP_ELF_LINK_BINS", bins)
        .env("UP_ELF_STACK_BUDGET", cfg.stack_budget.to_string())
        .env("CARGO_BUILD_JOBS", cfg.cargo_jobs.max(1).to_string())
        .env("CARGO_TERM_COLOR", "never")
        .env("RUSTC_BOOTSTRAP", "1");
    for k in SCRUB_ENV.split_whitespace() {
        cmd.env_remove(k);
    }

    let out = run_cmd_capture(&mut cmd).map_err(|e| CliError::io(tgt.triple, e))?;
    if !out.success() {
        let (_, diag) = format_cmd_failure(&out.stderr, &out.stdout, "cargo exited non-zero");
        let tr = tgt.triple;
        let rc = out.exit_code;
        let cd = sub.crate_dir.display();
        let sep = if diag.contains('\n') { "\n" } else { " " };
        let m = format!("build failed for {tr} (rc={rc}):{sep}{diag}");
        let n = format!("up elf audit --target {tr} --crate-dir {cd}");
        return Ok(Err(Failure::new("ELF_BUILD_FAILED", m).at(tr).with_next(n)));
    }
    let rel = cache_dir.join(tgt.triple).join("release");
    Ok(Ok(BuiltTarget {
        audit_elf: rel.join("audit"),
        smoke_elf: want_smoke.then(|| rel.join("smoke")),
        build_ms: out.duration_ms,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::elf::targets::TARGETS;

    #[test]
    fn resolves_pinned_toolchain_and_respects_rustup_home() {
        assert_eq!(resolve_toolchain_channel_with(|_| None), "1.100.1");
        assert_eq!(
            resolve_toolchain_channel_with(
                |k| (k == "UP_TOOLCHAIN_MAIN").then(|| "+1.100.2 ".into())
            ),
            "1.100.2"
        );
        let cmd = toolchain_command_with(Path::new("/opt/cargo/bin/cargo"), "1.100.1", |_| None);
        let args: Vec<_> = cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(args, vec!["+1.100.1"]);

        let direct = toolchain_command_with(
            Path::new("/opt/rustup/toolchains/1.100.1/bin/cargo"),
            "1.100.1",
            |_| None,
        );
        assert_eq!(direct.get_args().count(), 0);

        let custom_rh = tempfile::tempdir().unwrap();
        let custom_bin = custom_rh.path().join("toolchains/1.100.1/bin/cargo");
        let custom_cmd = toolchain_command_with(&custom_bin, "1.100.1", |k| {
            (k == "RUSTUP_HOME").then(|| custom_rh.path().as_os_str().to_os_string())
        });
        assert_eq!(custom_cmd.get_args().count(), 0);
        let has_rh = custom_cmd
            .get_envs()
            .any(|(k, v)| k == "RUSTUP_HOME" && v == Some(custom_rh.path().as_os_str()));
        assert!(has_rh);
    }

    #[test]
    fn parses_rustc_vv_and_invariant_rustflags_omit_deprecated_features() {
        let sample =
            "commit-hash: 20ddd01716a87c0f\nhost: x86_64-unknown-linux-gnu\nrelease: 1.100.1\n";
        assert_eq!(
            parse_rustc_vv(sample).unwrap(),
            ("1.100.1-20ddd017".into(), "x86_64-unknown-linux-gnu".into())
        );
        for spec in TARGETS {
            let flags = build_invariant_rustflags(spec);
            assert!(
                flags.contains("emit-stack-sizes")
                    && flags.contains("jump-tables=no")
                    && flags.contains("panic=abort")
            );
            assert!(
                !flags.contains("link-arg")
                    && !flags.contains("-T")
                    && !flags.contains("strict-align")
                    && !flags.contains("fp-armv8")
            );
        }
        assert_eq!(
            target_rustflags_env_key("thumbv7em-none-eabihf"),
            "CARGO_TARGET_THUMBV7EM_NONE_EABIHF_RUSTFLAGS"
        );
    }

    #[test]
    fn harness_manifest_uses_edition_2021_and_forwards_subject_deps() {
        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path().join("safety-core");
        let crate_dir = ws.join("crates/up-streamer-core");
        let sibling = ws.join("crates/local-helper");
        let ws_dep_dir = ws.join("crates/ws-core");
        for d in [&crate_dir, &sibling, &ws_dep_dir] {
            fs::create_dir_all(d).unwrap();
        }
        fs::write(
            ws.join("Cargo.toml"),
            "[workspace]\nmembers = [\"crates/up-streamer-core\"]\n\n\
             [workspace.dependencies]\n\
             ws-core = { path = \"crates/ws-core\", default-features = false, features = [\"a\"] }\n",
        )
        .unwrap();
        fs::write(
            crate_dir.join("Cargo.toml"),
            "[package]\nname = \"up-streamer-core\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n\
             [dependencies]\n\
             up-core = { git = \"https://github.com/eclipse-uprotocol/up-rust\", rev = \"01234567\", default-features = false }\n\
             local-helper = { path = \"../local-helper\", default-features = false }\n\
             ws-core = { workspace = true, features = [\"b\"] }\n\
             opt-dep = { version = \"1.0\", optional = true }\n",
        )
        .unwrap();
        fs::create_dir_all(tmp.path().join("verification/elf")).unwrap();
        fs::write(
            tmp.path().join("verification/elf/probe.rs"),
            "pub fn uvh_audit_entry() {}\n",
        )
        .unwrap();

        let subj = discover_subject(tmp.path(), None, false).unwrap();
        assert_eq!(subj.package_name, "up-streamer-core");
        assert!(subj.forwarded_deps.contains_key("up-core"));
        assert!(subj.forwarded_deps.contains_key("local-helper"));
        assert!(subj.forwarded_deps.contains_key("ws-core"));
        assert!(!subj.forwarded_deps.contains_key("opt-dep"));

        let manifest = render_harness_manifest(&subj, true);
        assert!(
            manifest.contains("edition = \"2021\"") && !manifest.contains("edition = \"2024\"")
        );
        assert!(manifest.contains("name = \"smoke\""));
        let parsed: toml::Value = toml::from_str(&manifest).unwrap();
        let deps = parsed["dependencies"].as_table().unwrap();
        assert_eq!(
            deps["up-core"]["git"].as_str(),
            Some("https://github.com/eclipse-uprotocol/up-rust")
        );
        assert_eq!(deps["up-core"]["rev"].as_str(), Some("01234567"));
        assert_eq!(
            deps["local-helper"]["path"].as_str(),
            Some(fs::canonicalize(&sibling).unwrap().to_str().unwrap())
        );
        assert_eq!(
            deps["ws-core"]["path"].as_str(),
            Some(fs::canonicalize(&ws_dep_dir).unwrap().to_str().unwrap())
        );
        assert!(deps["ws-core"].get("workspace").is_none());
        let feats: Vec<&str> = deps["ws-core"]["features"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(toml::Value::as_str)
            .collect();
        assert_eq!(feats, vec!["a", "b"]);
    }

    #[test]
    fn discover_subject_fails_closed_when_harness_missing_and_supports_safety_bindings() {
        let tmp = tempfile::tempdir().unwrap();
        let crate_dir = tmp.path().join("safety-bindings/crates/up-bind");
        fs::create_dir_all(&crate_dir).unwrap();
        fs::write(
            crate_dir.join("Cargo.toml"),
            "[package]\nname = \"up-bind\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();

        let missing_probe = discover_subject(tmp.path(), None, false).unwrap_err();
        assert_eq!(
            (missing_probe.exit_code, missing_probe.failure.code.as_str()),
            (2, "ELF_HARNESS_MISSING")
        );

        fs::create_dir_all(tmp.path().join("verification/elf")).unwrap();
        fs::write(
            tmp.path().join("verification/elf/probe.rs"),
            "pub fn up_audit_entry() {}\n",
        )
        .unwrap();
        let ok_static = discover_subject(tmp.path(), None, false).unwrap();
        assert_eq!(ok_static.package_name, "up-bind");
        assert!(ok_static.smoke.is_none());

        let missing_smoke = discover_subject(tmp.path(), None, true).unwrap_err();
        assert_eq!(
            (missing_smoke.exit_code, missing_smoke.failure.code.as_str()),
            (2, "ELF_HARNESS_MISSING")
        );
    }

    #[test]
    fn cache_root_and_entry_fn_detector_work() {
        let tmp = tempfile::tempdir().unwrap();
        let (cli, xdg, env_dir) = (
            tmp.path().join("cli"),
            tmp.path().join("xdg"),
            tmp.path().join("env"),
        );
        let lx = |k: &str| (k == "XDG_CACHE_HOME").then(|| xdg.as_os_str().to_os_string());
        assert_eq!(
            resolve_cache_root_with(Some(&cli), "1.100.1-ab", lx),
            cli.join("1.100.1-ab")
        );
        assert_eq!(
            resolve_cache_root_with(None, "1.100.1-ab", lx),
            xdg.join("up/elf-target/1.100.1-ab")
        );
        let le = |k: &str| (k == "UP_ELF_CACHE_DIR").then(|| env_dir.as_os_str().to_os_string());
        assert_eq!(
            resolve_cache_root_with(None, "1.100.1-ab", le),
            env_dir.join("1.100.1-ab")
        );

        let src = "// pub fn up_audit_entry() {}\n/* pub fn up_audit_entry() {} /* nested */ */\nconst S: &str = \"/* pub fn up_audit_entry() {}\";\npub fn uvh_audit_entry() {}\n";
        assert_eq!(
            detect_entry_fn(src, &["up_audit_entry", "uvh_audit_entry"], "probe.rs").unwrap(),
            "uvh_audit_entry"
        );
        assert_eq!(
            detect_entry_fn(
                "pub fn up_smoke() {}\npub fn uvh_smoke() {}\n",
                &["up_smoke", "uvh_smoke"],
                "smoke.rs"
            )
            .unwrap_err()
            .failure
            .code,
            "AMBIGUOUS_ENTRY_FN"
        );
    }

    #[test]
    fn target_cache_dir_keys_by_repo_and_crate_deterministically() {
        let tmp = tempfile::tempdir().unwrap();
        let cache_root = tmp.path().join("elf-target/1.100.1-20ddd017");
        let crate_a = tmp.path().join("repo-a/safety-core/crates/up-core");
        let crate_b = tmp.path().join("repo-b/safety-core/crates/up-core");
        fs::create_dir_all(&crate_a).unwrap();
        fs::create_dir_all(&crate_b).unwrap();

        let key_a = subject_cache_key(&crate_a);
        let key_a_manifest = subject_cache_key(&crate_a.join("Cargo.toml"));
        let key_b = subject_cache_key(&crate_b);
        assert_eq!(key_a, key_a_manifest);
        assert!(key_a.starts_with("up-core-"));
        assert!(key_b.starts_with("up-core-"));
        assert_ne!(key_a, key_b);

        let triple = "thumbv7em-none-eabihf";
        let dir_a = target_cache_dir(&cache_root, &crate_a, triple);
        let dir_b = target_cache_dir(&cache_root, &crate_b, triple);
        assert_eq!(dir_a, cache_root.join(&key_a).join(triple));
        assert_eq!(dir_b, cache_root.join(&key_b).join(triple));
        assert_ne!(dir_a, dir_b);
    }

    #[test]
    fn toolchain_hints_use_valid_flags_and_portable_bootstrap_path() {
        let probe = toolchain_install_hint("1.100.1");
        assert!(probe.contains("--component rust-src --component llvm-tools"));
        assert!(!probe.contains("--component rust-src llvm-tools"));
        assert!(
            probe.contains("up-verify-harness}/scripts/bootstrap.sh") && probe.contains("rustup")
        );
        assert!(!probe.contains("$MIRROR"));

        let objdump = llvm_tools_hint("1.100.2");
        assert!(objdump.contains("up-verify-harness}/scripts/bootstrap.sh"));
        assert!(objdump.contains("rustup component add --toolchain 1.100.2 llvm-tools"));

        let rsrc = rust_src_hint("1.100.2");
        assert!(rsrc.contains("up-verify-harness}/scripts/bootstrap.sh"));
        assert!(rsrc.contains("rustup toolchain install 1.100.2 --component rust-src"));
        assert!(RUST_TOOL_HINT.contains("up-verify-harness}/scripts/bootstrap.sh"));
    }
}
