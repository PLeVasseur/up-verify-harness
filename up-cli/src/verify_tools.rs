// SPDX-License-Identifier: Apache-2.0
//! Optional verification tool helpers (`check32` big-endian `qemu-ppc` and offline `cargo-careful`).
#![forbid(unsafe_code)]

use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::{env, fs};

#[cfg(unix)]
use rustix::fs::{FlockOperation, flock};
#[cfg(unix)]
use rustix::io::retry_on_intr;
use serde_json::json;

use crate::common::{
    CliError, absolutize_path, env_path, find_tool, format_cmd_failure, os_env, prepend_path,
    run_cmd_capture, warm_target_dir,
};
use crate::verify::{
    CARGO_BASE, TC_HOST, TC_NIGHTLY, base_cmd, cargo_cmd, miri_sysroot_key, need, nightly_rustc,
    nightly_vendor_dir, rust_tool_bin, workspace_flag,
};

pub(crate) const CAREFUL_HINT: &str =
    "install `cargo-careful` (e.g. `cargo install cargo-careful`) and nightly `rust-src`";
pub(crate) const QEMU_PPC_HINT: &str =
    "install `gcc-powerpc-linux-gnu`, `libc6-dev-powerpc-cross`, and `qemu-user`";
pub(crate) const PPC_TARGET: &str = "powerpc-unknown-linux-gnu";
pub(crate) const CHECK32_TARGETS: [&str; 2] = ["i686-unknown-linux-gnu", PPC_TARGET];
pub(crate) const DEFAULT_PPC_SYSROOT: &str = "/usr/powerpc-linux-gnu";

pub(crate) enum Check32CompilePlan {
    Combined(&'static str),
    Split(Vec<(&'static str, &'static str)>),
}

pub(crate) fn has_rustup_target(toolchains_dir: &Path, tc: &str, tgt: &str) -> bool {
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

pub(crate) fn resolve_check32_compile_plan(
    tc_dir: Option<&Path>,
    tier0_hint: &str,
) -> Result<Check32CompilePlan, CliError> {
    if let Some(dir) = tc_dir
        && let Some(tc) = [TC_HOST, TC_NIGHTLY].into_iter().find(|&tc| {
            CHECK32_TARGETS
                .iter()
                .all(|t| has_rustup_target(dir, tc, t))
        })
    {
        return Ok(Check32CompilePlan::Combined(tc));
    }
    let mut split = Vec::with_capacity(CHECK32_TARGETS.len());
    for tgt in CHECK32_TARGETS {
        let tc = tc_dir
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
                .with_next(tier0_hint)
            })?;
        split.push((tgt, tc));
    }
    Ok(Check32CompilePlan::Split(split))
}

pub(crate) fn build_check32_command(
    ws_dir: &Path,
    tc: &str,
    td: &Path,
    targets: &[&str],
    j: usize,
    extra: &[String],
) -> Command {
    let mut c = cargo_cmd(ws_dir, tc, Some(td), j, false, &["check"]);
    c.args(CARGO_BASE).args(["--all-targets", "--all-features"]);
    for tgt in targets {
        c.args(["--target", tgt]);
    }
    c.args(extra);
    c
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum QemuPpcMode {
    Auto,
    Require,
    Off,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct QemuPpcPrereqs {
    pub(crate) qemu: PathBuf,
    pub(crate) linker: PathBuf,
    pub(crate) sysroot: PathBuf,
}

pub(crate) enum QemuPpcPlan {
    Run(QemuPpcPrereqs),
    Skip(String),
    FailMissing(String),
}

pub(crate) fn plan_qemu_ppc() -> Result<QemuPpcPlan, CliError> {
    match parse_qemu_ppc_mode_with(os_env)? {
        QemuPpcMode::Off => Ok(QemuPpcPlan::Skip(
            "SKIP: disabled via UP_CHECK32_QEMU_PPC=0".into(),
        )),
        mode => match probe_qemu_ppc_prereqs() {
            Ok(prereqs) => Ok(QemuPpcPlan::Run(prereqs)),
            Err(why) if mode == QemuPpcMode::Require => Ok(QemuPpcPlan::FailMissing(format!(
                "live big-endian qemu-ppc requested (`UP_CHECK32_QEMU_PPC=1`) but {why}"
            ))),
            Err(why) => Ok(QemuPpcPlan::Skip(format!("SKIP: {why} ({QEMU_PPC_HINT})"))),
        },
    }
}

pub(crate) fn parse_qemu_ppc_mode_with<F: Fn(&str) -> Option<OsString>>(
    env_lookup: F,
) -> Result<QemuPpcMode, CliError> {
    let Some(raw) = env_lookup("UP_CHECK32_QEMU_PPC") else {
        return Ok(QemuPpcMode::Auto);
    };
    let s = raw.to_string_lossy();
    match s.trim().to_ascii_lowercase().as_str() {
        "" | "auto" => Ok(QemuPpcMode::Auto),
        "1" | "true" | "on" | "yes" | "require" => Ok(QemuPpcMode::Require),
        "0" | "false" | "off" | "no" => Ok(QemuPpcMode::Off),
        other => Err(CliError::usage(
            format!("invalid `UP_CHECK32_QEMU_PPC={other}` (expected auto|1|0)"),
            "up verify --stage check32",
        )),
    }
}

fn probe_ppc_crt(linker: &Path) -> bool {
    let mut cmd = base_cmd(linker, &[]);
    cmd.arg("-print-file-name=Scrt1.o");
    run_cmd_capture(&mut cmd).is_ok_and(|out| {
        let p = out.stdout.trim();
        out.success() && p.contains('/') && Path::new(p).is_file()
    })
}

pub(crate) fn probe_qemu_ppc_prereqs_with<E, F, C>(
    env_lookup: E,
    find_bin: F,
    probe_crt: C,
) -> Result<QemuPpcPrereqs, String>
where
    E: Fn(&str) -> Option<OsString>,
    F: Fn(&str) -> Option<PathBuf>,
    C: Fn(&Path) -> bool,
{
    let qemu = find_bin("qemu-ppc").ok_or_else(|| "qemu-ppc not found".to_string())?;
    let linker = if let Some(custom) =
        env_path(&env_lookup, "CARGO_TARGET_POWERPC_UNKNOWN_LINUX_GNU_LINKER")
    {
        if custom.is_file() {
            absolutize_path(custom)
        } else {
            custom.to_str().and_then(&find_bin).ok_or_else(|| {
                format!("configured powerpc linker `{}` not found", custom.display())
            })?
        }
    } else {
        find_bin("powerpc-linux-gnu-gcc")
            .ok_or_else(|| "powerpc-linux-gnu-gcc not found".to_string())?
    };
    let sysroot = absolutize_path(
        env_path(&env_lookup, "UP_PPC_SYSROOT")
            .unwrap_or_else(|| PathBuf::from(DEFAULT_PPC_SYSROOT)),
    );
    if !sysroot.join("lib/ld.so.1").is_file() || !sysroot.join("lib/libc.so.6").is_file() {
        return Err(format!(
            "powerpc runtime sysroot missing lib/ld.so.1 or lib/libc.so.6 under {}",
            sysroot.display()
        ));
    }
    if !sysroot.join("lib/Scrt1.o").is_file() && !probe_crt(&linker) {
        return Err(format!(
            "powerpc link CRT (`Scrt1.o`) missing for {}",
            sysroot.display()
        ));
    }
    Ok(QemuPpcPrereqs {
        qemu,
        linker,
        sysroot,
    })
}

pub(crate) fn probe_qemu_ppc_prereqs() -> Result<QemuPpcPrereqs, String> {
    probe_qemu_ppc_prereqs_with(os_env, find_tool, probe_ppc_crt)
}

pub(crate) fn build_check32_qemu_ppc_command(
    ws_dir: &Path,
    tc: &str,
    td: &Path,
    prereqs: &QemuPpcPrereqs,
    j: usize,
    extra: &[String],
) -> Command {
    let mut c = cargo_cmd(ws_dir, tc, Some(td), j, false, &["test"]);
    c.args(CARGO_BASE)
        .args(["--all-features", "--target", PPC_TARGET])
        .env(
            "CARGO_TARGET_POWERPC_UNKNOWN_LINUX_GNU_LINKER",
            &prereqs.linker,
        )
        .env(
            "CARGO_TARGET_POWERPC_UNKNOWN_LINUX_GNU_RUNNER",
            format!(
                "{} -L {}",
                prereqs.qemu.display(),
                prereqs.sysroot.display()
            ),
        )
        .args(extra);
    c
}

pub(crate) fn ensure_careful_cache(
    nightly_vv: &str,
    careful_bin: &Path,
) -> Result<PathBuf, CliError> {
    let key = miri_sysroot_key(nightly_vv);
    let dir = resolve_careful_cache_dir_with(&key, os_env);
    ensure_careful_cache_at(dir, |staging| {
        let sysroot = nightly_rustc(&["--print", "sysroot"])?;
        let vendor = nightly_vendor_dir(Path::new(sysroot.trim()));
        let (mut cmd, _home) = build_careful_setup_command(careful_bin, staging, &vendor)?;
        let cap = run_cmd_capture(&mut cmd)?;
        if !cap.success() {
            let (_, diag) =
                format_cmd_failure(&cap.stderr, &cap.stdout, "cargo careful setup failed");
            return Err(CliError::config("CAREFUL_SETUP_FAILED", diag).with_next(CAREFUL_HINT));
        }
        Ok(())
    })
}

pub(crate) fn resolve_careful_cache_dir_with<F: Fn(&str) -> Option<OsString>>(
    key: &str,
    env_lookup: F,
) -> PathBuf {
    if let Some(p) = env_path(&env_lookup, "UP_CAREFUL_CACHE_DIR") {
        return absolutize_path(p);
    }
    let base = env_path(&env_lookup, "UP_TARGET_DIR")
        .or_else(|| env_path(&env_lookup, "CARGO_TARGET_DIR"))
        .unwrap_or_else(|| {
            env_path(&env_lookup, "XDG_CACHE_HOME")
                .or_else(|| env_path(&env_lookup, "HOME").map(|h| h.join(".cache")))
                .unwrap_or_else(env::temp_dir)
                .join("up")
        });
    absolutize_path(base.join("careful-cache").join(key))
}

pub(crate) fn build_careful_setup_command(
    careful_bin: &Path,
    staging: &Path,
    vendor: &Path,
) -> Result<(Command, Option<tempfile::TempDir>), CliError> {
    let mut cmd = base_cmd(
        rust_tool_bin("cargo"),
        &[("RUSTUP_AUTO_INSTALL", "0"), ("CARGO_NET_OFFLINE", "true")],
    );
    cmd.args([TC_NIGHTLY, "careful", "setup"])
        .env_remove("RUSTUP_TOOLCHAIN")
        .env("XDG_CACHE_HOME", std::path::absolute(staging)?);
    prepend_path(&mut cmd, careful_bin.parent());
    if !vendor.is_dir() {
        return Ok((cmd, None));
    }
    let home = tempfile::tempdir()?;
    let config = format!(
        "[source.crates-io]\nreplace-with = \"vendored-sources\"\n\n\
         [source.vendored-sources]\ndirectory = {}\n",
        json!(vendor)
    );
    fs::write(home.path().join("config.toml"), config)?;
    cmd.current_dir(home.path()).env("CARGO_HOME", home.path());
    Ok((cmd, Some(home)))
}

pub(crate) fn ensure_careful_cache_at<F: FnOnce(&Path) -> Result<(), CliError>>(
    dir: PathBuf,
    setup: F,
) -> Result<PathBuf, CliError> {
    let dir = std::path::absolute(&dir)?;
    let child = dir.join("cargo-careful");
    if child.join("lib").is_dir() {
        return Ok(dir);
    }
    fs::create_dir_all(&dir)?;
    let lock = dir.join(".cargo-careful.lock");
    let _f = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(&lock)?;
    #[cfg(unix)]
    retry_on_intr(|| flock(&_f, FlockOperation::LockExclusive))
        .map_err(|e| CliError::io(format!("flock {}", lock.display()), io::Error::from(e)))?;
    if child.join("lib").is_dir() {
        return Ok(dir);
    }
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let staging = dir.join(format!(
        ".cargo-careful.tmp.{}.{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&staging);
    fs::create_dir_all(&staging)?;
    if let Err(err) = setup(&staging) {
        let _ = fs::remove_dir_all(&staging);
        return Err(err);
    }
    let staged_child = staging.join("cargo-careful");
    if !staged_child.join("lib").is_dir() {
        let _ = fs::remove_dir_all(&staging);
        return Err(CliError::config(
            "CAREFUL_SETUP_FAILED",
            format!(
                "cargo careful setup did not populate {}",
                staged_child.join("lib").display()
            ),
        )
        .with_next(CAREFUL_HINT));
    }
    if child.is_symlink() || child.is_file() {
        fs::remove_file(&child)?;
    } else if child.exists() {
        fs::remove_dir_all(&child)?;
    }
    fs::rename(&staged_child, &child)?;
    let _ = fs::remove_dir_all(&staging);
    Ok(dir)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_careful_command(
    dir: &Path,
    is_diag: bool,
    careful_bin: &Path,
    cache_dir: &Path,
    td: &Path,
    jobs: usize,
    extra: &[String],
    env_keys: impl IntoIterator<Item = OsString>,
) -> Command {
    let mut c = cargo_cmd(
        dir,
        TC_NIGHTLY,
        Some(td),
        jobs,
        false,
        &["careful", "test", "--offline", "--locked"],
    );
    prepend_path(&mut c, careful_bin.parent());
    for key in env_keys {
        if key
            .to_str()
            .is_some_and(|k| k.starts_with("CARGO_TARGET_") && k.ends_with("_RUNNER"))
        {
            c.env_remove(key);
        }
    }
    c.env("XDG_CACHE_HOME", cache_dir);
    let has_profile = extra.iter().take_while(|a| a.as_str() != "--").any(|a| {
        matches!(a.as_str(), "--release" | "-r" | "--profile") || a.starts_with("--profile=")
    });
    if !has_profile {
        c.arg("--release");
    }
    if !is_diag {
        c.args(workspace_flag(extra));
    }
    c.arg("--all-features").args(extra);
    c
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn prepare_careful_run(
    repo: &Path,
    nightly_vv: &str,
    label: &str,
    dir: &Path,
    is_diag: bool,
    j: usize,
    extra: &[String],
) -> Result<(String, Command), CliError> {
    let careful_bin = need("cargo-careful", CAREFUL_HINT)?;
    let cache_dir = ensure_careful_cache(nightly_vv, &careful_bin)?;
    let (td_lane, id) = if is_diag {
        (
            warm_target_dir(repo, "diagnostics", &format!("{label}-careful"))?,
            format!("careful.diagnostics.{label}"),
        )
    } else {
        (
            warm_target_dir(repo, label, "careful")?,
            format!("careful.{label}"),
        )
    };
    let cmd = build_careful_command(
        dir,
        is_diag,
        &careful_bin,
        &cache_dir,
        &td_lane,
        j,
        extra,
        env::vars_os().map(|(k, _)| k),
    );
    Ok((id, cmd))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::ffi::OsStr;

    use super::*;

    fn env_str<'a>(envs: &BTreeMap<&'a OsStr, Option<&'a OsStr>>, key: &str) -> Option<&'a str> {
        envs.get(OsStr::new(key))
            .copied()
            .flatten()
            .and_then(OsStr::to_str)
    }

    #[test]
    fn check32_qemu_ppc_mode_prereqs_and_command_contract() {
        assert_eq!(
            parse_qemu_ppc_mode_with(|_| None).unwrap(),
            QemuPpcMode::Auto
        );
        assert_eq!(
            parse_qemu_ppc_mode_with(|k| (k == "UP_CHECK32_QEMU_PPC").then(|| OsString::from("1")))
                .unwrap(),
            QemuPpcMode::Require
        );
        assert_eq!(
            parse_qemu_ppc_mode_with(|k| (k == "UP_CHECK32_QEMU_PPC").then(|| OsString::from("0")))
                .unwrap(),
            QemuPpcMode::Off
        );
        assert_eq!(
            parse_qemu_ppc_mode_with(|k| {
                (k == "UP_CHECK32_QEMU_PPC").then(|| OsString::from("bogus"))
            })
            .unwrap_err()
            .exit_code,
            2
        );

        let tmp = tempfile::tempdir().unwrap();
        let sysroot = tmp.path().join("ppc-sysroot");
        let bin_dir = tmp.path().join("bin");
        fs::create_dir_all(sysroot.join("lib")).unwrap();
        fs::create_dir_all(&bin_dir).unwrap();
        let qemu = bin_dir.join("qemu-ppc");
        let gcc = bin_dir.join("powerpc-linux-gnu-gcc");
        fs::write(&qemu, "").unwrap();
        fs::write(&gcc, "").unwrap();

        let env_sr = |k: &str| (k == "UP_PPC_SYSROOT").then(|| sysroot.as_os_str().to_os_string());
        assert!(
            probe_qemu_ppc_prereqs_with(env_sr, |_| None, |_| false)
                .unwrap_err()
                .contains("qemu-ppc")
        );
        assert!(
            probe_qemu_ppc_prereqs_with(
                env_sr,
                |b| (b == "qemu-ppc").then(|| qemu.clone()),
                |_| false
            )
            .unwrap_err()
            .contains("powerpc-linux-gnu-gcc")
        );
        let find_both = |b: &str| match b {
            "qemu-ppc" => Some(qemu.clone()),
            "powerpc-linux-gnu-gcc" => Some(gcc.clone()),
            _ => None,
        };
        assert!(
            probe_qemu_ppc_prereqs_with(env_sr, find_both, |_| false)
                .unwrap_err()
                .contains("lib/ld.so.1")
        );
        fs::write(sysroot.join("lib/ld.so.1"), "").unwrap();
        fs::write(sysroot.join("lib/libc.so.6"), "").unwrap();
        assert!(
            probe_qemu_ppc_prereqs_with(env_sr, find_both, |_| false)
                .unwrap_err()
                .contains("Scrt1.o")
        );
        let ok_via_gcc = probe_qemu_ppc_prereqs_with(env_sr, find_both, |_| true).unwrap();
        assert_eq!(ok_via_gcc.qemu, qemu);
        assert_eq!(ok_via_gcc.linker, gcc);
        assert_eq!(ok_via_gcc.sysroot, sysroot);

        fs::write(sysroot.join("lib/Scrt1.o"), "").unwrap();
        let ok_via_sr = probe_qemu_ppc_prereqs_with(env_sr, find_both, |_| false).unwrap();
        assert_eq!(ok_via_sr, ok_via_gcc);

        let td = tmp.path().join("td");
        let cmd = build_check32_qemu_ppc_command(tmp.path(), TC_HOST, &td, &ok_via_sr, 2, &[]);
        let args: Vec<_> = cmd.get_args().collect();
        for want in [
            TC_HOST,
            "test",
            "--offline",
            "--locked",
            "--workspace",
            "--all-features",
            "--target",
            PPC_TARGET,
        ] {
            assert!(args.contains(&OsStr::new(want)), "missing arg {want}");
        }
        let envs: BTreeMap<_, _> = cmd.get_envs().collect();
        assert_eq!(
            envs.get(OsStr::new("CARGO_TARGET_POWERPC_UNKNOWN_LINUX_GNU_LINKER"))
                .copied()
                .flatten(),
            Some(gcc.as_os_str())
        );
        let runner_str = format!("{} -L {}", qemu.display(), sysroot.display());
        assert_eq!(
            env_str(&envs, "CARGO_TARGET_POWERPC_UNKNOWN_LINUX_GNU_RUNNER"),
            Some(runner_str.as_str())
        );
    }

    #[test]
    fn careful_caches_offline_and_builds_expected_commands() {
        let tmp = tempfile::tempdir().unwrap();
        let custom = tmp.path().join("careful-override");
        let up_tgt = tmp.path().join("up-tgt");
        let xdg = tmp.path().join("xdg");
        assert_eq!(
            resolve_careful_cache_dir_with("k1", |k| {
                (k == "UP_CAREFUL_CACHE_DIR").then(|| custom.as_os_str().to_os_string())
            }),
            custom
        );
        assert_eq!(
            resolve_careful_cache_dir_with("k1", |k| {
                (k == "UP_TARGET_DIR").then(|| up_tgt.as_os_str().to_os_string())
            }),
            up_tgt.join("careful-cache/k1")
        );
        assert_eq!(
            resolve_careful_cache_dir_with("k1", |k| {
                (k == "XDG_CACHE_HOME").then(|| xdg.as_os_str().to_os_string())
            }),
            xdg.join("up/careful-cache/k1")
        );

        let ro_cache = tmp.path().join("ro-careful");
        fs::create_dir_all(ro_cache.join("cargo-careful/lib")).unwrap();
        assert_eq!(
            ensure_careful_cache_at(ro_cache.clone(), |_| panic!("warm must skip setup")).unwrap(),
            ro_cache
        );

        let vendor = tmp.path().join("vendor");
        fs::create_dir_all(&vendor).unwrap();
        let staging = tmp.path().join("staging");
        let bin = tmp.path().join("tools/cargo-careful");
        let (setup_cmd, home) = build_careful_setup_command(&bin, &staging, &vendor).unwrap();
        assert!(home.is_some());
        let sargs: Vec<_> = setup_cmd.get_args().collect();
        assert_eq!(
            sargs,
            [
                OsStr::new(TC_NIGHTLY),
                OsStr::new("careful"),
                OsStr::new("setup")
            ]
        );
        let senvs: BTreeMap<_, _> = setup_cmd.get_envs().collect();
        assert_eq!(env_str(&senvs, "CARGO_NET_OFFLINE"), Some("true"));

        let td = tmp.path().join("td");
        let cmd = build_careful_command(
            tmp.path(),
            false,
            &bin,
            &ro_cache,
            &td,
            2,
            &[],
            [OsString::from(
                "CARGO_TARGET_POWERPC_UNKNOWN_LINUX_GNU_RUNNER",
            )],
        );
        let args: Vec<_> = cmd.get_args().collect();
        for want in [
            TC_NIGHTLY,
            "careful",
            "test",
            "--offline",
            "--locked",
            "--release",
            "--workspace",
            "--all-features",
        ] {
            assert!(args.contains(&OsStr::new(want)), "missing arg {want}");
        }
        let envs: BTreeMap<_, _> = cmd.get_envs().collect();
        assert_eq!(
            envs.get(OsStr::new("XDG_CACHE_HOME")).copied().flatten(),
            Some(ro_cache.as_os_str())
        );
        assert_eq!(
            envs.get(OsStr::new("CARGO_TARGET_POWERPC_UNKNOWN_LINUX_GNU_RUNNER")),
            Some(&None)
        );

        let diag_cmd = build_careful_command(
            tmp.path(),
            true,
            &bin,
            &ro_cache,
            &td,
            2,
            &["--profile".into(), "dev".into()],
            [],
        );
        let dargs: Vec<_> = diag_cmd.get_args().collect();
        assert!(!dargs.contains(&OsStr::new("--workspace")));
        assert!(!dargs.contains(&OsStr::new("--release")));
        assert!(dargs.contains(&OsStr::new("--profile")));
    }

    #[test]
    fn careful_cache_absolutizes_relative_overrides_and_preserves_sibling_files() {
        let rel_override = resolve_careful_cache_dir_with("k1", |k| {
            (k == "UP_CAREFUL_CACHE_DIR").then(|| OsString::from("rel-careful-cache"))
        });
        assert!(rel_override.is_absolute());
        assert_eq!(
            rel_override,
            std::path::absolute("rel-careful-cache").unwrap()
        );

        let rel_target = resolve_careful_cache_dir_with("k1", |k| {
            (k == "CARGO_TARGET_DIR").then(|| OsString::from("rel-target"))
        });
        assert!(rel_target.is_absolute());
        assert_eq!(
            rel_target,
            std::path::absolute("rel-target/careful-cache/k1").unwrap()
        );

        let tmp = tempfile::tempdir().unwrap();
        let shared = tmp.path().join("shared-cache");
        let sibling_file = shared.join("unrelated.txt");
        let sibling_dir = shared.join("other-tool");
        let stale_child = shared.join("cargo-careful/incomplete.txt");
        fs::create_dir_all(&sibling_dir).unwrap();
        fs::create_dir_all(stale_child.parent().unwrap()).unwrap();
        fs::write(&sibling_file, "keep-me\n").unwrap();
        fs::write(sibling_dir.join("data.bin"), "keep-dir\n").unwrap();
        fs::write(&stale_child, "replace-me\n").unwrap();

        let cwd = env::current_dir().unwrap();
        let mut rel_shared = PathBuf::new();
        for _ in cwd.components().skip(1) {
            rel_shared.push("..");
        }
        for comp in shared.components().skip(1) {
            rel_shared.push(comp);
        }
        assert!(!rel_shared.is_absolute());

        let populated = ensure_careful_cache_at(rel_shared, |staging| {
            assert!(staging.is_absolute());
            let lib = staging.join("cargo-careful/lib");
            fs::create_dir_all(&lib)?;
            fs::write(lib.join("sysroot.rlib"), "ok")?;
            Ok(())
        })
        .unwrap();
        assert!(populated.is_absolute());
        assert_eq!(
            fs::canonicalize(&populated).unwrap(),
            fs::canonicalize(&shared).unwrap()
        );
        assert!(shared.join("cargo-careful/lib/sysroot.rlib").is_file());
        assert!(!stale_child.exists());
        assert_eq!(fs::read_to_string(&sibling_file).unwrap(), "keep-me\n");
        assert_eq!(
            fs::read_to_string(sibling_dir.join("data.bin")).unwrap(),
            "keep-dir\n"
        );
    }
}
