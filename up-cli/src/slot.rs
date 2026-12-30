// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]

//! Generic, hardware-agnostic resource pool, host guards, and PGID supervision (`up slot`).

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
#[cfg(unix)]
use std::os::unix::{
    fs::MetadataExt,
    process::{CommandExt, ExitStatusExt},
};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
#[cfg(unix)]
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant};
#[cfg(unix)]
use std::time::{SystemTime, UNIX_EPOCH};
use std::{env, fs, io, thread};

#[cfg(target_os = "linux")]
use rustix::thread::{CpuSet, sched_getaffinity, sched_setaffinity};
#[cfg(unix)]
use rustix::{
    fs::{FlockOperation, flock, statvfs},
    io::{Errno, retry_on_intr},
    process::{Pid, Signal, getuid, kill_process_group, setpriority_pgrp},
};
use serde::Deserialize;
use serde_json::{Value, json};
#[cfg(unix)]
use signal_hook::consts::signal::{SIGINT, SIGTERM};
#[cfg(unix)]
use walkdir::WalkDir;

use crate::cli::SlotArgs;
#[cfg(target_os = "linux")]
use crate::common::find_tool;
#[cfg(unix)]
use crate::common::fnv1a_64;
use crate::common::{CliError, Ctx, Failure, RunOutcome, env_path, resolve_slot_cap, spawn_io_err};

#[cfg(any(unix, test))]
const KIB_GIB: u64 = 1024 * 1024;
#[cfg(any(unix, test))]
const BYTES_GIB: u128 = 1024 * 1024 * 1024;
const SYSFS_CPU: &str = "/sys/devices/system/cpu";

#[cfg(unix)]
type SlotLease = Vec<(usize, fs::File)>;

const fn default_ttl() -> u64 {
    30
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiskMinFree {
    pub path: PathBuf,
    pub min_free_gib: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirMaxUsed {
    pub path: PathBuf,
    pub max_used_gib: u64,
    #[serde(default = "default_ttl")]
    pub ttl_secs: u64,
}

/// Generic declarative host pool configuration (`pool.toml`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PoolConfig {
    pub cpus_per_slot: Option<usize>,
    pub max_slots: Option<usize>,
    pub reserved_cpus: Vec<u32>,
    pub slots: Option<Vec<Vec<u32>>>,
    pub same_llc_burst: bool,
    pub max_burst_slots: usize,
    pub min_free_mem_gib: Option<u64>,
    pub throttle_mem_gib: Option<u64>,
    pub throttle_max_slots: Option<usize>,
    pub disk_min_free: Vec<DiskMinFree>,
    pub dir_max_used: Vec<DirMaxUsed>,
    pub nice: Option<i32>,
    pub cgroup_slice: Option<String>,
    pub ionice_class: Option<u8>,
    pub child_env: BTreeMap<String, String>,
}

impl Default for PoolConfig {
    fn default() -> Self {
        Self {
            cpus_per_slot: None,
            max_slots: None,
            reserved_cpus: Vec::new(),
            slots: None,
            same_llc_burst: true,
            max_burst_slots: 2,
            min_free_mem_gib: None,
            throttle_mem_gib: None,
            throttle_max_slots: None,
            disk_min_free: Vec::new(),
            dir_max_used: Vec::new(),
            nice: None,
            cgroup_slice: None,
            ionice_class: None,
            child_env: BTreeMap::new(),
        }
    }
}

impl PoolConfig {
    #[cfg(any(unix, test))]
    fn has_guards(&self) -> bool {
        self.min_free_mem_gib.is_some()
            || self.throttle_mem_gib.is_some()
            || !self.disk_min_free.is_empty()
            || !self.dir_max_used.is_empty()
    }

    pub fn validate(&self) -> Result<(), CliError> {
        let bad = |m: &str| Err(CliError::config("POOL_CONFIG", m).with_next("up slot --help"));
        let zero = self.cpus_per_slot == Some(0)
            || self.max_slots == Some(0)
            || self.max_burst_slots == 0
            || self.throttle_max_slots == Some(0);
        if zero {
            return bad("slot counts and cpus_per_slot must be >= 1");
        }
        if self
            .min_free_mem_gib
            .zip(self.throttle_mem_gib)
            .is_some_and(|(a, b)| a > b)
            || self
                .throttle_max_slots
                .zip(self.max_slots)
                .is_some_and(|(a, b)| a > b)
        {
            return bad("min_free_mem_gib <= throttle_mem_gib and throttle_max_slots <= max_slots");
        }
        if self.nice.is_some_and(|n| !(-20..=19).contains(&n))
            || self.ionice_class.is_some_and(|k| !(1..=3).contains(&k))
        {
            return bad("nice must be -20..=19 and ionice_class must be 1..=3");
        }
        let bad_sl = self.cgroup_slice.as_deref().is_some_and(|s| {
            s.trim().is_empty() || s.starts_with('-') || s.chars().any(char::is_whitespace)
        });
        if bad_sl
            || self
                .child_env
                .keys()
                .any(|k| k.is_empty() || k.contains(['=', '\0']))
        {
            return bad("invalid cgroup_slice or child_env key");
        }
        let bad_disk = self
            .disk_min_free
            .iter()
            .any(|d| d.path.as_os_str().is_empty());
        let bad_dir = self
            .dir_max_used
            .iter()
            .any(|d| d.path.as_os_str().is_empty() || d.max_used_gib == 0);
        if bad_disk || bad_dir {
            return bad("invalid disk_min_free or dir_max_used entry");
        }
        if let Some(slots) = &self.slots {
            if slots.is_empty() || self.max_slots.is_some_and(|m| m > slots.len()) {
                return bad("slots must be non-empty and >= max_slots");
            }
            let res: BTreeSet<u32> = self.reserved_cpus.iter().copied().collect();
            let mut seen = BTreeSet::new();
            for cpus in slots {
                if cpus.is_empty() || cpus.iter().any(|x| !seen.insert(*x) || res.contains(x)) {
                    return bad("slots CPUs must be non-empty, unique, and not reserved");
                }
            }
        }
        Ok(())
    }
}

fn env_truthy<F: Fn(&str) -> Option<OsString>>(env_get: &F, key: &str) -> bool {
    env_get(key).is_some_and(|v| {
        let s = v.to_string_lossy();
        s.trim() == "1" || s.trim().eq_ignore_ascii_case("true")
    })
}

/// Bypass local host pool guardrails only on GitHub Actions or when `CI` is set without `pool.toml`.
fn should_bypass_host_pool<F: Fn(&str) -> Option<OsString>>(
    has_pool_config: bool,
    env_get: &F,
) -> bool {
    env_truthy(env_get, "GITHUB_ACTIONS") || (env_truthy(env_get, "CI") && !has_pool_config)
}

/// Resolve `pool.toml`: `--config` -> `$UP_POOL_CONFIG` ->
/// `$XDG_CONFIG_HOME/up/pool.toml` (or `$HOME/.config/up/pool.toml` when
/// `XDG_CONFIG_HOME` is unset/empty) -> `PoolConfig::default()`.
pub fn load_pool_config_with<F: Fn(&str) -> Option<OsString>>(
    cli_path: Option<&Path>,
    env_get: &F,
) -> Result<(PoolConfig, Option<PathBuf>), CliError> {
    let load = |p: &Path| -> Result<PoolConfig, CliError> {
        let loc = p.display().to_string();
        let e = |m: String| {
            CliError::config("POOL_CONFIG", m)
                .at(loc.clone())
                .with_next("up slot --help")
        };
        let raw = fs::read_to_string(p).map_err(|x| e(format!("cannot read `{loc}`: {x}")))?;
        let cfg: PoolConfig =
            toml::from_str(&raw).map_err(|x| e(format!("invalid `{loc}`: {x}")))?;
        cfg.validate().map_err(|x| x.at(loc))?;
        Ok(cfg)
    };
    let explicit = cli_path
        .map(Path::to_path_buf)
        .or_else(|| env_path(env_get, "UP_POOL_CONFIG"));
    if let Some(p) = explicit {
        return Ok((load(&p)?, Some(p)));
    }
    let default_path = env_path(env_get, "XDG_CONFIG_HOME")
        .map(|d| d.join("up/pool.toml"))
        .or_else(|| env_path(env_get, "HOME").map(|h| h.join(".config/up/pool.toml")));
    if let Some(p) = default_path {
        match fs::symlink_metadata(&p) {
            Ok(_) => return Ok((load(&p)?, Some(p))),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => {
                let loc = p.display().to_string();
                let m = format!("cannot inspect `{loc}`: {e}");
                return Err(CliError::config("POOL_CONFIG", m)
                    .at(loc)
                    .with_next("up slot --help"));
            }
        }
    }
    if env_truthy(env_get, "UP_POOL_REQUIRED") || env_truthy(env_get, "UP_REQUIRE_POOL_CONFIG") {
        let m = "UP_POOL_REQUIRED / UP_REQUIRE_POOL_CONFIG is set but no pool.toml was found";
        return Err(CliError::config("POOL_CONFIG", m).with_next("up slot --help"));
    }
    Ok((PoolConfig::default(), None))
}

#[derive(Debug, Clone)]
struct PoolPlan {
    slots: Vec<(Vec<u32>, String)>,
    probe_order: Vec<usize>,
    max_slots: usize,
    cpus_per_slot: usize,
    pinned: bool,
    unpinned_reason: Option<&'static str>,
    use_flock: bool,
}

fn format_cpu_list(cpus: &[u32]) -> String {
    cpus.iter()
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

fn parse_cpu_list(raw: &str) -> Vec<u32> {
    let mut out = Vec::new();
    for p in raw.trim().split(',').map(str::trim) {
        if let Some((a, b)) = p.split_once('-') {
            if let (Ok(lo), Ok(hi)) = (a.trim().parse::<u32>(), b.trim().parse::<u32>())
                && lo <= hi
                && hi - lo <= 4096
            {
                out.extend(lo..=hi);
            }
        } else if let Ok(c) = p.parse::<u32>() {
            out.push(c);
        }
    }
    out.sort_unstable();
    out.dedup();
    out
}

fn discover_llc_group(sysfs: &Path, cpu: u32) -> String {
    let Ok(entries) = fs::read_dir(sysfs.join(format!("cpu{cpu}/cache"))) else {
        return "0".into();
    };
    let mut best: Option<(u32, String)> = None;
    for e in entries.flatten() {
        let n = e.file_name();
        let idx = n
            .to_str()
            .and_then(|s| s.strip_prefix("index"))
            .and_then(|s| s.parse().ok());
        let Ok(raw) = fs::read_to_string(e.path().join("shared_cpu_list")) else {
            continue;
        };
        let list = parse_cpu_list(&raw);
        if let Some(i) = idx
            && !list.is_empty()
            && best.as_ref().is_none_or(|(b, _)| i > *b)
        {
            best = Some((i, format_cpu_list(&list)));
        }
    }
    best.map_or_else(|| "0".into(), |(_, k)| k)
}

fn build_pool_plan(
    cfg: &PoolConfig,
    sysfs: &Path,
    allowed: Option<&[u32]>,
    nproc: usize,
    is_linux: bool,
    is_ci: bool,
) -> PoolPlan {
    let nproc = nproc.max(1);
    let cps = cfg.cpus_per_slot.unwrap_or_else(|| nproc.min(2)).max(1);
    let slots: Vec<(Vec<u32>, String)> = if let Some(explicit) = &cfg.slots {
        explicit
            .iter()
            .map(|c| {
                let llc = c
                    .first()
                    .map_or_else(|| "0".into(), |&cpu| discover_llc_group(sysfs, cpu));
                (c.clone(), llc)
            })
            .collect()
    } else if !cfg.reserved_cpus.is_empty() {
        let res: BTreeSet<u32> = cfg.reserved_cpus.iter().copied().collect();
        let top = u32::try_from(nproc).unwrap_or(u32::MAX);
        let all: Vec<u32> = allowed
            .map(<[u32]>::to_vec)
            .unwrap_or_else(|| (0..top).collect());
        let free: BTreeSet<u32> = all.into_iter().filter(|c| !res.contains(c)).collect();
        let (mut seen, mut pri) = (BTreeSet::new(), Vec::new());
        for &c in &free {
            if !seen.insert(c) {
                continue;
            }
            let tp = sysfs.join(format!("cpu{c}/topology/thread_siblings_list"));
            if let Ok(raw) = fs::read_to_string(tp) {
                seen.extend(
                    parse_cpu_list(&raw)
                        .into_iter()
                        .filter(|s| free.contains(s)),
                );
            }
            pri.push(c);
        }
        let mut by_llc: BTreeMap<String, Vec<u32>> = BTreeMap::new();
        for c in if pri.len() >= cps {
            pri
        } else {
            free.into_iter().collect()
        } {
            by_llc
                .entry(discover_llc_group(sysfs, c))
                .or_default()
                .push(c);
        }
        let mut out = Vec::new();
        for (llc, mut cs) in by_llc {
            cs.sort_unstable();
            out.extend(cs.chunks_exact(cps).map(|ch| (ch.to_vec(), llc.clone())));
        }
        out.sort_by_key(|(cs, _)| cs[0]);
        out
    } else {
        Vec::new()
    };

    if !slots.is_empty() {
        let mut groups: BTreeMap<&str, Vec<(usize, u32)>> = BTreeMap::new();
        for (i, (cs, llc)) in slots.iter().enumerate() {
            groups
                .entry(llc.as_str())
                .or_default()
                .push((i + 1, cs.first().copied().unwrap_or(0)));
        }
        let mut ranked: Vec<_> = groups
            .into_iter()
            .map(|(llc, mut ms)| {
                ms.sort_by_key(|&(id, c)| (c, id));
                let mc = ms.iter().map(|&(_, c)| c).min().unwrap_or(0);
                (
                    ms.len(),
                    mc,
                    llc,
                    ms.into_iter().map(|(id, _)| id).collect::<Vec<_>>(),
                )
            })
            .collect();
        ranked.sort_by(|a, b| b.0.cmp(&a.0).then(b.1.cmp(&a.1)).then(b.2.cmp(a.2)));
        let probe_order = ranked.into_iter().flat_map(|(_, _, _, ids)| ids).collect();
        let max_slots = cfg.max_slots.unwrap_or(slots.len()).min(slots.len()).max(1);
        let set: Option<BTreeSet<u32>> = allowed.map(|xs| xs.iter().copied().collect());
        let ok = set.is_some_and(|s| slots.iter().all(|(cs, _)| cs.iter().all(|c| s.contains(c))));
        let reason = match (is_linux, is_ci, ok) {
            (false, _, _) => Some("non-linux"),
            (_, true, _) => Some("ci"),
            (_, _, false) => Some("restricted-affinity"),
            _ => None,
        };
        return PoolPlan {
            slots,
            probe_order,
            max_slots,
            cpus_per_slot: cps,
            pinned: reason.is_none(),
            unpinned_reason: reason,
            use_flock: true,
        };
    }

    let use_flock = cfg.max_slots.is_some() || !cfg.reserved_cpus.is_empty();
    let count = cfg.max_slots.unwrap_or_else(|| (nproc / cps).max(1)).max(1);
    let slot_cpus = cfg
        .cpus_per_slot
        .unwrap_or_else(|| (nproc / count).max(1))
        .max(1);
    let reason = match (is_linux, is_ci, !cfg.reserved_cpus.is_empty(), use_flock) {
        (false, _, _, _) => Some("non-linux"),
        (_, true, _, _) => Some("ci"),
        (_, _, true, _) => Some("restricted-affinity"),
        (_, _, _, true) => Some("unpinned-pool"),
        _ => Some("unconfigured"),
    };
    PoolPlan {
        slots: (0..count).map(|_| (Vec::new(), "0".into())).collect(),
        probe_order: (1..=count).collect(),
        max_slots: count,
        cpus_per_slot: slot_cpus,
        pinned: false,
        unpinned_reason: reason,
        use_flock,
    }
}

#[cfg(unix)]
struct Signals([(Signal, Arc<AtomicBool>, signal_hook::SigId); 2]);

#[cfg(unix)]
impl Signals {
    fn register() -> io::Result<Self> {
        let (f1, f2) = (Arc::<AtomicBool>::default(), Arc::<AtomicBool>::default());
        let i1 = signal_hook::flag::register(SIGINT, Arc::clone(&f1))?;
        let i2 = signal_hook::flag::register(SIGTERM, Arc::clone(&f2)).inspect_err(|_| {
            let _ = signal_hook::low_level::unregister(i1);
        })?;
        Ok(Self([(Signal::INT, f1, i1), (Signal::TERM, f2, i2)]))
    }

    fn take(&self) -> Option<Signal> {
        self.0
            .iter()
            .find_map(|(s, f, _)| f.swap(false, Ordering::SeqCst).then_some(*s))
    }
}

#[cfg(unix)]
impl Drop for Signals {
    fn drop(&mut self) {
        for (_, _, id) in &self.0 {
            let _ = signal_hook::low_level::unregister(*id);
        }
    }
}

struct SupervisedChild {
    child: std::process::Child,
    #[cfg(unix)]
    pgid: Pid,
    reaped: bool,
}

impl SupervisedChild {
    fn spawn(cmd: &mut Command, #[cfg(target_os = "linux")] pin_cpus: &[u32]) -> io::Result<Self> {
        #[cfg(unix)]
        cmd.process_group(0);
        #[cfg(target_os = "linux")]
        let prev = if pin_cpus.is_empty() {
            None
        } else {
            let prev = sched_getaffinity(None).map_err(io::Error::from)?;
            let mut set = CpuSet::new();
            for &c in pin_cpus {
                if (c as usize) < CpuSet::MAX_CPU {
                    set.set(c as usize);
                }
            }
            sched_setaffinity(None, &set).map_err(io::Error::from)?;
            Some(prev)
        };
        let spawned = cmd.spawn();
        #[cfg(target_os = "linux")]
        if let Some(prev) = prev {
            let _ = sched_setaffinity(None, &prev);
        }
        let child = spawned.map_err(|e| spawn_io_err(cmd, e))?;
        #[cfg(unix)]
        let pgid = Pid::from_child(&child);
        Ok(Self {
            child,
            #[cfg(unix)]
            pgid,
            reaped: false,
        })
    }
}

impl Drop for SupervisedChild {
    fn drop(&mut self) {
        #[cfg(unix)]
        let _ = kill_process_group(self.pgid, Signal::KILL);
        if !self.reaped {
            #[cfg(not(unix))]
            let _ = self.child.kill();
            let _ = self.child.wait();
            self.reaped = true;
        }
    }
}

fn parse_slot_arg(raw: &str, max_id: usize) -> Result<Option<usize>, CliError> {
    let s = raw.trim();
    if s.eq_ignore_ascii_case("auto") {
        return Ok(None);
    }
    let hi = max_id.max(1);
    s.parse::<usize>()
        .ok()
        .filter(|id| (1..=hi).contains(id))
        .map(Some)
        .ok_or_else(|| {
            let m = format!("invalid --slot `{s}` (expected `auto` or `1`..=`{hi}`)");
            CliError::usage(m, "up slot --help")
        })
}

fn quote_arg(a: &str) -> String {
    let ok = !a.is_empty()
        && a.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_./:@=-,+".contains(&b));
    if ok {
        a.into()
    } else {
        format!("'{}'", a.replace('\'', "'\\''"))
    }
}

fn quote_cmd(cmd: &[String]) -> String {
    cmd.iter()
        .map(|s| quote_arg(s))
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(any(target_os = "linux", test))]
fn parse_mem_available_kib(meminfo: &str) -> Option<u64> {
    meminfo.lines().find_map(|l| {
        let mut t = l.strip_prefix("MemAvailable:")?.split_whitespace();
        let kib = t.next()?.parse::<u64>().ok()?;
        matches!(t.next(), None | Some("kB")).then_some(kib)
    })
}

#[cfg(any(unix, test))]
fn gib_str(val: u128, unit: u128) -> String {
    let t = val.saturating_mul(10) / unit;
    format!("{}.{}", t / 10, t % 10)
}

#[cfg(any(unix, test))]
fn evaluate_host_floors(
    cfg: &PoolConfig,
    max_slots: usize,
    ram_kib: Option<u64>,
    disk_free: &[u128],
    dir_used: &[u128],
) -> Result<(usize, bool), CliError> {
    let busy = |c: &str, m: String, n: String, l: String| Err(CliError::busy(c, m, n).at(l));
    let (mut cap, mut throttled) = (max_slots.max(1), false);
    if let Some(ram) = ram_kib {
        if let Some(min) = cfg.min_free_mem_gib
            && ram < min.saturating_mul(KIB_GIB)
        {
            let g = gib_str(u128::from(ram), u128::from(KIB_GIB));
            let m = format!("MemAvailable={g} GiB is below {min} GiB floor");
            return busy(
                "HOST_LOW_RAM",
                m,
                "free -h && pgrep -af 'lake|cargo|lean'".into(),
                "/proc/meminfo".into(),
            );
        }
        if let Some(thr) = cfg.throttle_mem_gib
            && ram < thr.saturating_mul(KIB_GIB)
        {
            cap = cfg
                .throttle_max_slots
                .unwrap_or((cap / 2).max(1))
                .min(cap)
                .max(1);
            throttled = true;
        }
    }
    for (d, &free) in cfg.disk_min_free.iter().zip(disk_free) {
        if free < u128::from(d.min_free_gib).saturating_mul(BYTES_GIB) {
            let (g, p) = (gib_str(free, BYTES_GIB), d.path.display().to_string());
            let m = format!(
                "free space on `{p}` is {g} GiB (below {} GiB)",
                d.min_free_gib
            );
            return busy("HOST_LOW_DISK", m, format!("df -h {}", quote_arg(&p)), p);
        }
    }
    for (d, &used) in cfg.dir_max_used.iter().zip(dir_used) {
        if used >= u128::from(d.max_used_gib).saturating_mul(BYTES_GIB) {
            let (g, p) = (gib_str(used, BYTES_GIB), d.path.display().to_string());
            let m = format!("`{p}` usage is {g} GiB (ceiling {} GiB)", d.max_used_gib);
            return busy(
                "HOST_DIR_FULL",
                m,
                format!("du -sh {}/* | sort -h | tail -n 20", quote_arg(&p)),
                p,
            );
        }
    }
    Ok((cap, throttled))
}

#[cfg(unix)]
fn cached_dir_used(lock_dir: &Path, entry: &DirMaxUsed) -> u128 {
    let limit = u128::from(entry.max_used_gib).saturating_mul(BYTES_GIB);
    let now = || {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
    };
    let h = fnv1a_64(entry.path.as_os_str().as_encoded_bytes());
    let cache = lock_dir.join(format!("dir-{h:016x}.cache"));
    let fresh = || -> Option<u128> {
        let txt = (entry.ttl_secs > 0)
            .then(|| fs::read_to_string(&cache).ok())
            .flatten()?;
        let mut it = txt.split_whitespace();
        let (ts, b): (u64, u128) = (it.next()?.parse().ok()?, it.next()?.parse().ok()?);
        let ok = it.next().is_none() && now().checked_sub(ts).is_some_and(|a| a < entry.ttl_secs);
        (ok && b < limit).then_some(b)
    };
    if let Some(b) = fresh() {
        return b;
    }
    let Ok(meta) = fs::metadata(&entry.path) else {
        return 0;
    };
    let mp = entry
        .path
        .parent()
        .is_none_or(|p| fs::metadata(p).is_ok_and(|pm| pm.dev() != meta.dev()));
    if mp && let Ok(st) = statvfs(&entry.path) {
        let bs = u128::from(if st.f_frsize > 0 {
            st.f_frsize
        } else {
            st.f_bsize
        });
        return u128::from(st.f_blocks.saturating_sub(st.f_bfree)) * bs;
    }
    let _ = fs::create_dir_all(lock_dir);
    let _gate = flock_file(&lock_dir.join("slots-acquire.lock"), true).ok();
    if let Some(b) = fresh() {
        return b;
    }
    let mut total = 0u128;
    for e in WalkDir::new(&entry.path)
        .same_file_system(true)
        .follow_links(false)
    {
        if let Ok(m) = e.and_then(|x| x.metadata()) {
            total = total.saturating_add(u128::from(m.blocks()) * 512);
            if total >= limit {
                break;
            }
        }
    }
    if total < limit && entry.ttl_secs > 0 {
        let tmp = cache.with_extension(format!("tmp.{}", std::process::id()));
        if fs::write(&tmp, format!("{} {total}\n", now())).is_ok()
            && fs::rename(&tmp, &cache).is_err()
        {
            let _ = fs::remove_file(&tmp);
        }
    }
    total
}

#[cfg(unix)]
fn flock_file(path: &Path, blocking: bool) -> io::Result<Option<fs::File>> {
    let file = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(path)?;
    let op = if blocking {
        FlockOperation::LockExclusive
    } else {
        FlockOperation::NonBlockingLockExclusive
    };
    match retry_on_intr(|| flock(&file, op)) {
        Ok(()) => Ok(Some(file)),
        Err(e) if !blocking && (e == Errno::WOULDBLOCK || e == Errno::AGAIN) => Ok(None),
        Err(e) => Err(io::Error::from(e)),
    }
}

#[cfg(unix)]
impl PoolPlan {
    #[allow(clippy::too_many_arguments)]
    fn try_acquire(
        &self,
        dir: &Path,
        cfg: &PoolConfig,
        args: &SlotArgs,
        pinned: Option<usize>,
        cap: usize,
        thr: bool,
        qcmd: &str,
    ) -> Result<SlotLease, CliError> {
        fs::create_dir_all(dir)?;
        let _gate = flock_file(&dir.join("slots-acquire.lock"), true)?;
        let busy = || {
            let h = format!("up slot --wait -- {qcmd}");
            CliError::busy("SLOT_BUSY", "no eligible pool slot is free", h)
        };
        let order = pinned
            .as_ref()
            .map_or(self.probe_order.as_slice(), std::slice::from_ref);
        let mut primary = None;
        for &id in order {
            if let Some(f) = flock_file(&dir.join(format!("slot-{id}.lock")), false)? {
                primary = Some((id, f));
                break;
            }
        }
        let (pid, pfile) = primary.ok_or_else(busy)?;
        let llc_of = |id: usize| {
            id.checked_sub(1)
                .and_then(|i| self.slots.get(i))
                .map_or("0", |s| s.1.as_str())
        };
        let p_llc = llc_of(pid);
        let mut leased = vec![(pid, pfile)];
        let eff_cap = cap.min(self.max_slots).max(1);
        let (same_llc, limit) = (
            args.same_llc_only || cfg.same_llc_burst,
            cfg.max_burst_slots.max(1),
        );
        if eff_cap < self.slots.len() || args.burst {
            let mut peers = 0usize;
            for &id in self.probe_order.iter().filter(|&&i| i != pid) {
                let ok_llc = !same_llc || llc_of(id) == p_llc;
                match flock_file(&dir.join(format!("slot-{id}.lock")), false)? {
                    None => peers += 1,
                    Some(f) if args.burst && leased.len() < limit && ok_llc => leased.push((id, f)),
                    Some(_) => {}
                }
            }
            if peers + 1 > eff_cap {
                return Err(busy());
            }
            if peers > 0 || thr || cap < self.max_slots {
                leased.truncate(1);
            }
        }
        leased.sort_by_key(|(id, _)| *id);
        Ok(leased)
    }

    #[allow(clippy::too_many_arguments)]
    fn acquire_loop<F: Fn(&str) -> Option<OsString>>(
        &self,
        args: &SlotArgs,
        cfg: &PoolConfig,
        pinned: Option<usize>,
        is_ci: bool,
        started: Instant,
        deadline: Option<Instant>,
        signals: &Signals,
        qcmd: &str,
        env_get: &F,
    ) -> Result<Option<SlotLease>, CliError> {
        let lock_dir = env_path(env_get, "UP_SLOT_LOCK_DIR")
            .or_else(|| env_path(env_get, "XDG_RUNTIME_DIR").map(|d| d.join("up-slots")))
            .unwrap_or_else(|| PathBuf::from(format!("/tmp/up-slots-{}", getuid().as_raw())));
        let guards = !is_ci && cfg.has_guards();
        let (pid, mut attempt) = (std::process::id(), 0u32);
        loop {
            if let Some(sig) = signals.take() {
                return Err(sig_err(sig));
            }
            let step = (|| -> Result<Option<SlotLease>, CliError> {
                let (cap, thr) = if guards {
                    #[cfg(target_os = "linux")]
                    let ram = if cfg.min_free_mem_gib.is_some() || cfg.throttle_mem_gib.is_some() {
                        let raw = fs::read_to_string("/proc/meminfo")?;
                        let kb = parse_mem_available_kib(&raw)
                            .ok_or_else(|| CliError::config("MEMINFO", "missing MemAvailable"))?;
                        Some(kb)
                    } else {
                        None
                    };
                    #[cfg(not(target_os = "linux"))]
                    let ram = None;
                    let mut df = Vec::with_capacity(cfg.disk_min_free.len());
                    for d in &cfg.disk_min_free {
                        let st = statvfs(&d.path).map_err(io::Error::from)?;
                        let bs = u128::from(if st.f_frsize > 0 {
                            st.f_frsize
                        } else {
                            st.f_bsize
                        });
                        df.push(u128::from(st.f_bavail) * bs);
                    }
                    let dir_used: Vec<u128> = cfg
                        .dir_max_used
                        .iter()
                        .map(|e| cached_dir_used(&lock_dir, e))
                        .collect();
                    evaluate_host_floors(cfg, self.max_slots, ram, &df, &dir_used)?
                } else {
                    (self.max_slots, false)
                };
                if self.use_flock {
                    self.try_acquire(&lock_dir, cfg, args, pinned, cap, thr, qcmd)
                        .map(Some)
                } else {
                    Ok(None)
                }
            })();
            match step {
                Ok(lease) => return Ok(lease),
                Err(e) => {
                    let code = e.failure.code.as_str();
                    if !args.wait
                        || e.exit_code != 75
                        || !matches!(code, "SLOT_BUSY" | "HOST_LOW_RAM")
                    {
                        return Err(e);
                    }
                }
            }
            let now = Instant::now();
            if deadline.is_some_and(|d| now >= d) {
                return Err(timeout_err(args.timeout.unwrap_or(0), true, qcmd));
            }
            let ns = u64::from(started.elapsed().subsec_nanos());
            let seed = (u64::from(attempt) << 32) ^ u64::from(pid) ^ (ns << 16);
            let wait = Duration::from_millis(200 + (fnv1a_64(&seed.to_le_bytes()) % 801));
            attempt = attempt.wrapping_add(1);
            let until = deadline.map_or(now + wait, |d| d.min(now + wait));
            while Instant::now() < until {
                if let Some(sig) = signals.take() {
                    return Err(sig_err(sig));
                }
                let rem = until.saturating_duration_since(Instant::now());
                thread::sleep(rem.min(Duration::from_millis(50)));
            }
        }
    }
}

fn build_wrapped_argv(
    cmd: &[String],
    slice: Option<&str>,
    mem_max: Option<u64>,
    ionice_cls: Option<u8>,
    sr: Option<&Path>,
    io_b: Option<&Path>,
) -> Vec<OsString> {
    let mut out = Vec::new();
    if (slice.is_some() || mem_max.is_some())
        && let Some(sr) = sr
    {
        out.push(sr.as_os_str().to_os_string());
        let flags = [
            "--user",
            "--scope",
            "--quiet",
            "--collect",
            "--expand-environment=no",
        ];
        out.extend(flags.map(OsString::from));
        if let Some(s) = slice {
            out.push(OsString::from(format!("--slice={s}")));
        }
        if let Some(g) = mem_max {
            for p in [
                format!("MemoryMax={g}G"),
                "MemorySwapMax=0".to_string(),
                "OOMPolicy=kill".to_string(),
            ] {
                out.push(OsString::from("-p"));
                out.push(OsString::from(p));
            }
        }
        out.push(OsString::from("--"));
    }
    if let (Some(c), Some(b)) = (ionice_cls, io_b) {
        out.extend([
            OsString::from(b.as_os_str()),
            OsString::from("-c"),
            OsString::from(c.to_string()),
            OsString::from("--"),
        ]);
    }
    out.extend(cmd.iter().map(OsString::from));
    out
}

fn timeout_err(secs: u64, waiting: bool, qcmd: &str) -> CliError {
    let w = if waiting { "--wait " } else { "" };
    let next = format!(
        "up slot {w}--timeout {} -- {qcmd}",
        secs.saturating_mul(2).max(2)
    );
    CliError {
        exit_code: 124,
        failure: Failure::new("SLOT_TIMEOUT", "slot wait exceeded --timeout").with_next(next),
    }
}

#[cfg(unix)]
fn sig_err(sig: Signal) -> CliError {
    CliError {
        exit_code: 128 + sig.as_raw(),
        failure: Failure::new("SLOT_SIGNAL", "interrupted by signal"),
    }
}

fn spawn_and_supervise(
    cmd: &mut Command,
    deadline: Option<Instant>,
    secs: u64,
    qcmd: &str,
    #[cfg(unix)] signals: &Signals,
    #[cfg(target_os = "linux")] pin_cpus: &[u32],
    #[cfg(unix)] nice_val: Option<i32>,
) -> Result<(i32, bool), CliError> {
    #[cfg(unix)]
    if let Some(sig) = signals.take() {
        return Err(sig_err(sig));
    }
    if deadline.is_some_and(|d| Instant::now() >= d) {
        return Err(timeout_err(secs, false, qcmd));
    }
    let mut guard = SupervisedChild::spawn(
        cmd,
        #[cfg(target_os = "linux")]
        pin_cpus,
    )?;
    #[cfg(unix)]
    if let Some(n) = nice_val {
        let _ = setpriority_pgrp(Some(guard.pgid), n);
    }
    let (mut timed_out, mut poll_ms) = (false, 1u64);
    #[cfg(unix)]
    let (mut hard_killed, mut fwd_sig, mut kill_at) = (false, None::<Signal>, None::<Instant>);

    let status = loop {
        if let Some(st) = guard.child.try_wait()? {
            guard.reaped = true;
            break st;
        }
        let now = Instant::now();
        #[cfg(unix)]
        {
            let grace = Duration::from_secs(5);
            if let Some(sig) = signals.take() {
                let first = fwd_sig.replace(sig).is_none();
                hard_killed |= !first;
                let _ = kill_process_group(guard.pgid, if first { sig } else { Signal::KILL });
                kill_at.get_or_insert(now + grace);
            }
            if !timed_out && deadline.is_some_and(|d| now >= d) {
                timed_out = true;
                let _ = kill_process_group(guard.pgid, Signal::TERM);
                kill_at.get_or_insert(now + grace);
            }
            if !hard_killed && kill_at.is_some_and(|k| now >= k) {
                hard_killed = true;
                let _ = kill_process_group(guard.pgid, Signal::KILL);
            }
        }
        #[cfg(not(unix))]
        if !timed_out && deadline.is_some_and(|d| now >= d) {
            timed_out = true;
            let _ = guard.child.kill();
        }
        thread::sleep(Duration::from_millis(poll_ms));
        poll_ms = (poll_ms * 2).min(20);
    };
    drop(guard);

    let rc = if timed_out {
        124
    } else {
        #[cfg(unix)]
        {
            let fb = fwd_sig.map_or(1, |s| 128 + s.as_raw());
            let code = status.code().filter(|&c| fwd_sig.is_none() || c != 0);
            status.signal().map(|s| 128 + s).or(code).unwrap_or(fb)
        }
        #[cfg(not(unix))]
        status.code().unwrap_or(1)
    };
    Ok((rc, timed_out))
}

fn apply_pool_env(
    cmd: &mut Command,
    cfg: &PoolConfig,
    slot_ids: &str,
    total_cpus: usize,
    slot_count: usize,
    caller_lean: Option<&str>,
) -> Option<usize> {
    cmd.env("UP_SLOT_IDS", slot_ids);
    let mut lean = caller_lean
        .and_then(|v| v.trim().parse::<usize>().ok())
        .filter(|&n| n > 0);
    let jobs = total_cpus.max(1);
    if slot_count > 0 {
        let js = jobs.to_string();
        cmd.env("UP_JOBS", &js)
            .env("CARGO_BUILD_JOBS", &js)
            .env("RAYON_NUM_THREADS", &js);
        if lean.is_none() {
            cmd.env("LEAN_NUM_THREADS", &js);
            lean = Some(jobs);
        }
    }
    for (k, v) in &cfg.child_env {
        let scaled = matches!(
            k.as_str(),
            "UP_JOBS" | "CARGO_BUILD_JOBS" | "RAYON_NUM_THREADS" | "LEAN_NUM_THREADS"
        );
        if slot_count > 1 && scaled {
            if k == "LEAN_NUM_THREADS" {
                let b = v.trim().parse::<usize>().ok().filter(|&n| n > 0);
                let s = b.map_or(jobs, |n| n.saturating_mul(slot_count).min(jobs));
                cmd.env("LEAN_NUM_THREADS", s.to_string());
                lean = Some(s);
            }
            continue;
        }
        cmd.env(k, v);
        if k == "LEAN_NUM_THREADS" {
            lean = v.trim().parse::<usize>().ok();
        }
    }
    lean
}

fn run_inner<F: Fn(&str) -> Option<OsString>>(
    args: &SlotArgs,
    ctx: &Ctx,
    env_get: F,
) -> Result<RunOutcome, CliError> {
    let started = Instant::now();
    let bad = args.cmd.is_empty() || args.cmd[0].is_empty();
    if bad || args.mem_max == Some(0) || args.timeout == Some(0) {
        let m = "command must be non-empty and --mem-max/--timeout must be >= 1";
        return Err(CliError::usage(m, "up slot --help"));
    }
    let qcmd = quote_cmd(&args.cmd);
    if ctx.repo != Path::new(".") && !ctx.repo.is_dir() {
        let m = format!("target directory `{}` does not exist", ctx.repo.display());
        let h = format!("up -C \"<existing-repo>\" slot -- {qcmd}");
        return Err(CliError::config("INVALID_REPO", m).with_next(h));
    }
    let deadline = args.timeout.map(|s| started + Duration::from_secs(s));
    #[cfg(unix)]
    let signals = Signals::register()?;
    #[cfg(unix)]
    let (mut lease, mut nice_val) = (None::<SlotLease>, None::<i32>);
    #[cfg(target_os = "linux")]
    let mut pin_cpus = Vec::<u32>::new();
    let mut meta = Value::Null;
    let mut cmd;

    let inherited = env_get("UP_SLOT_IDS").map(|v| v.to_string_lossy().into_owned());
    if let Some(ids) = inherited
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        cmd = Command::new(&args.cmd[0]);
        cmd.args(&args.cmd[1..]);
        if ctx.json {
            meta = json!({"nested_passthrough": true, "inherited_slot_ids": ids});
        }
    } else {
        let (cfg, cfg_src) = load_pool_config_with(args.config.as_deref(), &env_get)?;
        let is_ci = should_bypass_host_pool(cfg_src.is_some(), &env_get);
        let nproc = resolve_slot_cap();
        #[cfg(target_os = "linux")]
        let allowed = sched_getaffinity(None).ok().map(|s| {
            (0..CpuSet::MAX_CPU)
                .filter(|&c| s.is_set(c))
                .filter_map(|c| u32::try_from(c).ok())
                .collect::<Vec<_>>()
        });
        #[cfg(not(target_os = "linux"))]
        let allowed: Option<Vec<u32>> = None;
        let plan = build_pool_plan(
            &cfg,
            Path::new(SYSFS_CPU),
            allowed.as_deref(),
            nproc,
            cfg!(target_os = "linux"),
            is_ci,
        );
        let pinned_slot = parse_slot_arg(&args.slot, plan.slots.len())?;

        let slice = (!is_ci).then_some(cfg.cgroup_slice.as_deref()).flatten();
        let io_cls = (!is_ci).then_some(cfg.ionice_class).flatten();
        #[cfg(target_os = "linux")]
        let (sr_bin, io_bin) = {
            let sr = if slice.is_some() || args.mem_max.is_some() {
                let h = format!("up slot -- {qcmd}");
                Some(
                    find_tool("systemd-run")
                        .ok_or_else(|| CliError::missing_tool("systemd-run", h))?,
                )
            } else {
                None
            };
            (sr, io_cls.and_then(|_| find_tool("ionice")))
        };
        #[cfg(not(target_os = "linux"))]
        let (sr_bin, io_bin): (Option<PathBuf>, Option<PathBuf>) = {
            if args.mem_max.is_some() {
                let m = "--mem-max requires Linux systemd-run";
                return Err(CliError::config("UNSUPPORTED_PLATFORM", m)
                    .with_next(format!("up slot -- {qcmd}")));
            }
            (None, None)
        };
        let argv = build_wrapped_argv(
            &args.cmd,
            slice,
            args.mem_max,
            io_cls,
            sr_bin.as_deref(),
            io_bin.as_deref(),
        );
        cmd = Command::new(&argv[0]);
        cmd.args(&argv[1..]);

        #[cfg(unix)]
        if plan.use_flock || (!is_ci && cfg.has_guards()) {
            lease = plan.acquire_loop(
                args,
                &cfg,
                pinned_slot,
                is_ci,
                started,
                deadline,
                &signals,
                &qcmd,
                &env_get,
            )?;
        }
        #[cfg(unix)]
        {
            nice_val = (!is_ci).then_some(cfg.nice).flatten();
        }
        #[cfg(not(unix))]
        let _ = pinned_slot;

        #[cfg(unix)]
        let ids: Vec<usize> = lease
            .as_ref()
            .map(|l| l.iter().map(|(i, _)| *i).collect())
            .unwrap_or_default();
        #[cfg(not(unix))]
        let ids: Vec<usize> = Vec::new();
        let cpus: Vec<u32> = ids
            .iter()
            .filter_map(|&id| id.checked_sub(1).and_then(|i| plan.slots.get(i)))
            .flat_map(|s| s.0.iter().copied())
            .collect();
        let total = match (ids.is_empty(), cpus.is_empty()) {
            (true, _) => nproc,
            (false, true) => ids.len().saturating_mul(plan.cpus_per_slot).clamp(1, nproc),
            (false, false) => cpus.len(),
        };
        #[cfg(target_os = "linux")]
        if plan.pinned && !ids.is_empty() {
            pin_cpus = cpus.clone();
        }
        let slot_ids = if ids.is_empty() {
            "unpinned".into()
        } else {
            ids.iter()
                .map(usize::to_string)
                .collect::<Vec<_>>()
                .join(",")
        };
        let caller_lean = env_get("LEAN_NUM_THREADS").map(|v| v.to_string_lossy().into_owned());
        let lean = apply_pool_env(
            &mut cmd,
            &cfg,
            &slot_ids,
            total,
            ids.len(),
            caller_lean.as_deref(),
        );
        if ctx.json {
            meta = if plan.pinned && !ids.is_empty() {
                json!({"pinned": true, "slots": &ids, "cpu_list": format_cpu_list(&cpus), "cpus": total, "lean_threads": lean})
            } else {
                let r = plan.unpinned_reason.unwrap_or("unconfigured");
                let mut m = json!({"pinned": false, "unpinned_reason": r, "cpus": total, "lean_threads": lean});
                if !ids.is_empty() {
                    m["slots"] = json!(&ids);
                }
                m
            };
        }
    }

    cmd.stdin(Stdio::inherit())
        .stderr(Stdio::inherit())
        .stdout(ctx.json.then(Stdio::null).unwrap_or_else(Stdio::inherit));
    if ctx.repo != Path::new(".") {
        cmd.current_dir(&ctx.repo);
    }
    let (rc, timed_out) = spawn_and_supervise(
        &mut cmd,
        deadline,
        args.timeout.unwrap_or(0),
        &qcmd,
        #[cfg(unix)]
        &signals,
        #[cfg(target_os = "linux")]
        &pin_cpus,
        #[cfg(unix)]
        nice_val,
    )?;
    #[cfg(unix)]
    drop(lease);

    let repo = if ctx.json {
        ctx.repo.as_path()
    } else {
        Path::new("")
    };
    let mut out = RunOutcome::passthrough("slot", repo, rc, started.elapsed());
    if let Value::Object(mut map) = meta {
        map.insert("timed_out".into(), json!(timed_out));
        out.meta = map;
    }
    let failure = if timed_out {
        out.verdict = "TIMEOUT";
        let s = args.timeout.unwrap_or(0);
        let h = format!("up slot --timeout {} -- {qcmd}", s.saturating_mul(2).max(2));
        Some(Failure::new("SLOT_TIMEOUT", format!("exceeded --timeout {s}s")).with_next(h))
    } else if rc != 0 && ctx.json {
        let n = args.cmd.first().map_or("command", String::as_str);
        let m = format!("child `{n}` exited with status {rc}");
        Some(Failure::new("SLOT_CHILD_FAILED", m).with_next(format!("up slot -- {qcmd}")))
    } else {
        None
    };
    if let Some(f) = failure {
        out.next_cmd = f.next_cmd.clone();
        out.errors.push(f);
    }
    Ok(out)
}

/// Execute `up slot`.
pub fn run(args: &SlotArgs, ctx: &Ctx) -> Result<RunOutcome, CliError> {
    run_inner(args, ctx, |k| env::var_os(k))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_args(cmd: &[&str], timeout: Option<u64>) -> SlotArgs {
        SlotArgs {
            config: None,
            slot: "auto".to_string(),
            wait: false,
            burst: false,
            same_llc_only: false,
            mem_max: None,
            timeout,
            cmd: cmd.iter().map(|s| (*s).to_string()).collect(),
        }
    }

    fn write_sysfs_cpu(root: &Path, cpu: u32, llc_idx: u32, llc_list: &str, siblings: &str) {
        let cache = root.join(format!("cpu{cpu}/cache/index{llc_idx}"));
        let topo = root.join(format!("cpu{cpu}/topology"));
        fs::create_dir_all(&cache).unwrap();
        fs::create_dir_all(&topo).unwrap();
        fs::write(cache.join("shared_cpu_list"), format!("{llc_list}\n")).unwrap();
        fs::write(topo.join("thread_siblings_list"), format!("{siblings}\n")).unwrap();
    }

    #[test]
    fn pool_config_schema_precedence_and_fail_closed_validation() {
        let tmp = tempfile::tempdir().unwrap();
        let xdg = tmp.path().join("xdg");
        let home = tmp.path().join("home");
        fs::create_dir_all(xdg.join("up")).unwrap();
        fs::create_dir_all(home.join(".config/up")).unwrap();

        let (def, src) = load_pool_config_with(None, &|_| None).unwrap();
        assert_eq!(def, PoolConfig::default());
        assert_eq!(src, None);
        assert!(def.same_llc_burst && def.max_burst_slots == 2 && !def.has_guards());

        let req_err = load_pool_config_with(None, &|k| {
            (k == "UP_REQUIRE_POOL_CONFIG").then(|| OsString::from("1"))
        })
        .unwrap_err();
        assert_eq!(
            (req_err.exit_code, req_err.failure.code.as_str()),
            (2, "POOL_CONFIG")
        );

        let full_toml = r#"
cpus_per_slot = 2
max_slots = 5
reserved_cpus = [0, 1]
slots = [[2, 3], [4, 5], [6, 7], [8, 9], [10, 11]]
same_llc_burst = true
max_burst_slots = 3
min_free_mem_gib = 4
throttle_mem_gib = 8
throttle_max_slots = 2
nice = 10
cgroup_slice = "example-build-pool.slice"
ionice_class = 3
disk_min_free = [{ path = "/", min_free_gib = 10 }]
dir_max_used = [{ path = "/tmp", max_used_gib = 16, ttl_secs = 30 }]
[child_env]
CARGO_BUILD_JOBS = "2"
LEAN_NUM_THREADS = "2"
"#;
        let home_cfg = home.join(".config/up/pool.toml");
        let xdg_cfg = xdg.join("up/pool.toml");
        let env_cfg = tmp.path().join("env-pool.toml");
        let cli_cfg = tmp.path().join("cli-pool.toml");
        fs::write(&home_cfg, full_toml).unwrap();
        fs::write(&xdg_cfg, "max_slots = 4\n").unwrap();
        fs::write(&env_cfg, "max_slots = 3\n").unwrap();
        fs::write(&cli_cfg, "max_slots = 2\n").unwrap();

        let (c_home, p_home) = load_pool_config_with(None, &|k| {
            (k == "HOME").then(|| home.as_os_str().to_os_string())
        })
        .unwrap();
        assert_eq!(p_home, Some(home_cfg));
        assert_eq!((c_home.max_slots, c_home.max_burst_slots), (Some(5), 3));
        assert_eq!((c_home.nice, c_home.ionice_class), (Some(10), Some(3)));
        assert_eq!(
            c_home.child_env.get("LEAN_NUM_THREADS").map(String::as_str),
            Some("2")
        );

        let (c_xdg, _) = load_pool_config_with(None, &|k| match k {
            "XDG_CONFIG_HOME" => Some(xdg.as_os_str().to_os_string()),
            "HOME" => Some(home.as_os_str().to_os_string()),
            _ => None,
        })
        .unwrap();
        assert_eq!(c_xdg.max_slots, Some(4));

        let (c_env, _) = load_pool_config_with(None, &|k| match k {
            "UP_POOL_CONFIG" => Some(env_cfg.as_os_str().to_os_string()),
            "XDG_CONFIG_HOME" => Some(xdg.as_os_str().to_os_string()),
            _ => None,
        })
        .unwrap();
        assert_eq!(c_env.max_slots, Some(3));

        let (c_cli, _) = load_pool_config_with(Some(&cli_cfg), &|k| {
            (k == "UP_POOL_CONFIG").then(|| env_cfg.as_os_str().to_os_string())
        })
        .unwrap();
        assert_eq!(c_cli.max_slots, Some(2));

        for bad in [
            "unknown_key = 1\n",
            "nice = 25\n",
            "ionice_class = 4\n",
            "min_free_mem_gib = 16\nthrottle_mem_gib = 8\n",
            "slots = [[0, 1], [1, 2]]\n",
            "reserved_cpus = [0]\nslots = [[0, 1]]\n",
            "max_slots = 3\nslots = [[0, 1], [2, 3]]\n",
            "max_burst_slots = 0\n",
            "cgroup_slice = \"--bad\"\n",
        ] {
            let p = tmp.path().join("bad.toml");
            fs::write(&p, bad).unwrap();
            let err = load_pool_config_with(Some(&p), &|_| None).unwrap_err();
            assert_eq!(
                (err.exit_code, err.failure.code.as_str()),
                (2, "POOL_CONFIG")
            );
        }
    }

    #[test]
    fn sysfs_llc_discovery_probe_order_and_auto_topology() {
        let sysfs = tempfile::tempdir().unwrap();
        for c in 0..6 {
            write_sysfs_cpu(sysfs.path(), c, 3, "0-5", &format!("{c}"));
        }
        for c in 6..12 {
            write_sysfs_cpu(sysfs.path(), c, 3, "6-11", &format!("{c}"));
        }
        let cfg: PoolConfig =
            toml::from_str("reserved_cpus = [0,1]\nslots = [[2,3],[4,5],[6,7],[8,9],[10,11]]\n")
                .unwrap();
        let all_cpus: Vec<u32> = (0..12).collect();
        let plan = build_pool_plan(&cfg, sysfs.path(), Some(&all_cpus), 12, true, false);
        assert!(plan.pinned && plan.use_flock);
        assert_eq!(plan.probe_order, vec![3, 4, 5, 1, 2]);
        assert_eq!(format_cpu_list(&plan.slots[2].0), "6,7");

        let ci_plan = build_pool_plan(&cfg, sysfs.path(), Some(&all_cpus), 12, true, true);
        assert!(!ci_plan.pinned && ci_plan.unpinned_reason == Some("ci"));

        let auto_cfg: PoolConfig =
            toml::from_str("cpus_per_slot = 2\nreserved_cpus = [0,1]\n").unwrap();
        let auto_plan = build_pool_plan(&auto_cfg, sysfs.path(), Some(&all_cpus), 12, true, false);
        assert!(auto_plan.pinned && auto_plan.slots.len() == 5);
        assert_eq!(auto_plan.probe_order, vec![3, 4, 5, 1, 2]);

        let def_plan = build_pool_plan(
            &PoolConfig::default(),
            sysfs.path(),
            Some(&all_cpus),
            8,
            true,
            false,
        );
        assert!(!def_plan.pinned && !def_plan.use_flock);
        assert_eq!(def_plan.unpinned_reason, Some("unconfigured"));
    }

    #[test]
    fn host_guards_and_wrapper_argv_generation() {
        assert_eq!(
            parse_mem_available_kib("MemTotal: 32768000 kB\nMemAvailable:   24576000 kB\n"),
            Some(24_576_000)
        );
        let cfg = PoolConfig {
            min_free_mem_gib: Some(4),
            throttle_mem_gib: Some(8),
            throttle_max_slots: Some(2),
            disk_min_free: vec![DiskMinFree {
                path: PathBuf::from("/"),
                min_free_gib: 10,
            }],
            dir_max_used: vec![DirMaxUsed {
                path: PathBuf::from("/tmp"),
                max_used_gib: 16,
                ttl_secs: 30,
            }],
            ..PoolConfig::default()
        };
        let ram =
            evaluate_host_floors(&cfg, 4, Some(3 * KIB_GIB), &[20 * BYTES_GIB], &[0]).unwrap_err();
        assert_eq!(
            (ram.exit_code, ram.failure.code.as_str()),
            (75, "HOST_LOW_RAM")
        );
        assert_eq!(
            evaluate_host_floors(&cfg, 4, Some(6 * KIB_GIB), &[20 * BYTES_GIB], &[0]).unwrap(),
            (2, true)
        );
        let disk =
            evaluate_host_floors(&cfg, 4, Some(16 * KIB_GIB), &[9 * BYTES_GIB], &[0]).unwrap_err();
        assert_eq!(
            (disk.exit_code, disk.failure.code.as_str()),
            (75, "HOST_LOW_DISK")
        );
        let dir = evaluate_host_floors(
            &cfg,
            4,
            Some(16 * KIB_GIB),
            &[20 * BYTES_GIB],
            &[16 * BYTES_GIB],
        )
        .unwrap_err();
        assert_eq!(
            (dir.exit_code, dir.failure.code.as_str()),
            (75, "HOST_DIR_FULL")
        );

        let argv = build_wrapped_argv(
            &["cargo".into(), "test".into()],
            Some("example-build-pool.slice"),
            Some(6),
            Some(3),
            Some(Path::new("/usr/bin/systemd-run")),
            Some(Path::new("/usr/bin/ionice")),
        );
        let strs: Vec<String> = argv
            .into_iter()
            .map(|s| s.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            strs,
            vec![
                "/usr/bin/systemd-run",
                "--user",
                "--scope",
                "--quiet",
                "--collect",
                "--expand-environment=no",
                "--slice=example-build-pool.slice",
                "-p",
                "MemoryMax=6G",
                "-p",
                "MemorySwapMax=0",
                "-p",
                "OOMPolicy=kill",
                "--",
                "/usr/bin/ionice",
                "-c",
                "3",
                "--",
                "cargo",
                "test",
            ]
        );
    }

    #[cfg(unix)]
    #[test]
    fn flock_multi_slot_burst_llc_and_reentrancy_timeout() {
        let dir = tempfile::tempdir().unwrap();
        let sysfs = tempfile::tempdir().unwrap();
        for c in 0..6 {
            write_sysfs_cpu(sysfs.path(), c, 3, "0-5", &format!("{c}"));
        }
        for c in 6..12 {
            write_sysfs_cpu(sysfs.path(), c, 3, "6-11", &format!("{c}"));
        }
        let cfg: PoolConfig =
            toml::from_str("slots = [[2,3],[4,5],[6,7],[8,9],[10,11]]\nmax_burst_slots = 3\n")
                .unwrap();
        let all: Vec<u32> = (0..12).collect();
        let plan = build_pool_plan(&cfg, sysfs.path(), Some(&all), 12, true, false);
        let ids = |l: &SlotLease| -> Vec<usize> { l.iter().map(|(id, _)| *id).collect() };

        let mut burst_args = make_args(&["true"], None);
        burst_args.burst = true;
        let burst3 = plan
            .try_acquire(dir.path(), &cfg, &burst_args, None, 5, false, "true")
            .unwrap();
        assert_eq!(ids(&burst3), vec![3, 4, 5]);
        assert!(
            rustix::io::fcntl_getfd(&burst3[0].1)
                .unwrap()
                .contains(rustix::io::FdFlags::CLOEXEC)
        );
        drop(burst3);

        let plain = make_args(&["true"], None);
        let peer = plan
            .try_acquire(dir.path(), &cfg, &plain, Some(1), 5, false, "true")
            .unwrap();
        let solo_denied = plan
            .try_acquire(dir.path(), &cfg, &burst_args, None, 5, false, "true")
            .unwrap();
        assert_eq!(ids(&solo_denied), vec![3]);
        drop((solo_denied, peer));

        let ctx = Ctx::new(dir.path().to_path_buf(), false);
        let ctx_json = Ctx::new(dir.path().to_path_buf(), true);
        let fail = make_args(&["/bin/sh", "-c", "exit 7"], None);
        let nested = run_inner(&fail, &ctx_json, |k| {
            (k == "UP_SLOT_IDS").then(|| OsString::from("3,4"))
        })
        .unwrap();
        assert_eq!((nested.exit_code, nested.ok), (7, false));
        assert_eq!(nested.meta.get("nested_passthrough"), Some(&json!(true)));

        let timed_args = make_args(&["/bin/sh", "-c", "sleep 30 & wait"], Some(1));
        let t0 = Instant::now();
        let timed = run_inner(&timed_args, &ctx_json, |_| None).unwrap();
        assert_eq!(
            (timed.exit_code, timed.ok, timed.verdict),
            (124, false, "TIMEOUT")
        );
        assert_eq!(timed.errors[0].code, "SLOT_TIMEOUT");
        assert!(
            timed.errors[0]
                .next_cmd
                .as_deref()
                .is_some_and(|n| n.contains("--timeout 2 --"))
        );
        assert!(t0.elapsed() < Duration::from_secs(5));
        let ok = run_inner(&make_args(&["/bin/sh", "-c", "true"], None), &ctx, |_| None).unwrap();
        assert_eq!(ok.exit_code, 0);
    }

    #[test]
    fn xdg_config_home_isolates_from_home_and_accepts_up_pool_required() {
        let tmp = tempfile::tempdir().unwrap();
        let empty_xdg = tmp.path().join("empty-xdg");
        let home = tmp.path().join("home");
        fs::create_dir_all(&empty_xdg).unwrap();
        fs::create_dir_all(home.join(".config/up")).unwrap();
        let home_cfg = home.join(".config/up/pool.toml");
        fs::write(&home_cfg, "max_slots = 5\n").unwrap();

        let (cfg, src) = load_pool_config_with(None, &|k| match k {
            "XDG_CONFIG_HOME" => Some(empty_xdg.as_os_str().to_os_string()),
            "HOME" => Some(home.as_os_str().to_os_string()),
            _ => None,
        })
        .unwrap();
        assert_eq!((cfg, src), (PoolConfig::default(), None));

        let req_isolated = load_pool_config_with(None, &|k| match k {
            "XDG_CONFIG_HOME" => Some(empty_xdg.as_os_str().to_os_string()),
            "HOME" => Some(home.as_os_str().to_os_string()),
            "UP_POOL_REQUIRED" => Some(OsString::from("1")),
            _ => None,
        })
        .unwrap_err();
        assert_eq!(
            (req_isolated.exit_code, req_isolated.failure.code.as_str()),
            (2, "POOL_CONFIG")
        );

        let (fallback, fb_src) = load_pool_config_with(None, &|k| match k {
            "XDG_CONFIG_HOME" => Some(OsString::new()),
            "HOME" => Some(home.as_os_str().to_os_string()),
            _ => None,
        })
        .unwrap();
        assert_eq!((fallback.max_slots, fb_src), (Some(5), Some(home_cfg)));

        let req_alias = load_pool_config_with(None, &|k| {
            (k == "UP_POOL_REQUIRED").then(|| OsString::from("true"))
        })
        .unwrap_err();
        assert_eq!(
            (req_alias.exit_code, req_alias.failure.code.as_str()),
            (2, "POOL_CONFIG")
        );
    }

    #[test]
    fn supervised_child_spawn_failure_names_binary_and_restores_affinity() {
        #[cfg(target_os = "linux")]
        let before = sched_getaffinity(None).unwrap();
        #[cfg(target_os = "linux")]
        let first_cpu = (0..CpuSet::MAX_CPU)
            .find(|&c| before.is_set(c))
            .map(|c| c as u32)
            .unwrap_or(0);
        #[cfg(target_os = "linux")]
        let pin = [first_cpu];

        let mut cmd = Command::new("up-nonexistent-slot-probe");
        let res = SupervisedChild::spawn(
            &mut cmd,
            #[cfg(target_os = "linux")]
            &pin,
        );
        let err = res.err().expect("missing binary must fail to spawn");
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
        assert!(err.to_string().contains("up-nonexistent-slot-probe"));

        #[cfg(target_os = "linux")]
        {
            let after = sched_getaffinity(None).unwrap();
            assert_eq!(after, before);
        }
    }

    #[test]
    fn ci_env_does_not_bypass_configured_host_pool() {
        let ci_only = |k: &str| (k == "CI").then(|| OsString::from("true"));
        let gha_only = |k: &str| (k == "GITHUB_ACTIONS").then(|| OsString::from("true"));
        let ci_and_gha =
            |k: &str| matches!(k, "CI" | "GITHUB_ACTIONS").then(|| OsString::from("true"));
        assert!(!should_bypass_host_pool(true, &ci_only));
        assert!(should_bypass_host_pool(false, &ci_only));
        assert!(should_bypass_host_pool(true, &gha_only));
        assert!(should_bypass_host_pool(true, &ci_and_gha));
        assert!(!should_bypass_host_pool(true, &|_| None));
        assert!(!should_bypass_host_pool(false, &|_| None));

        #[cfg(unix)]
        {
            let tmp = tempfile::tempdir().unwrap();
            let pool_cfg = tmp.path().join("pool.toml");
            fs::write(&pool_cfg, "max_slots = 1\nmin_free_mem_gib = 999999\n").unwrap();
            let mut args = make_args(&["true"], None);
            args.config = Some(pool_cfg);
            let ctx = Ctx::new(tmp.path().to_path_buf(), false);
            let lock_dir = tmp.path().join("locks");
            let err = run_inner(&args, &ctx, |k| match k {
                "CI" => Some(OsString::from("true")),
                "UP_SLOT_LOCK_DIR" => Some(lock_dir.as_os_str().to_os_string()),
                _ => None,
            })
            .unwrap_err();
            assert_eq!(
                (err.exit_code, err.failure.code.as_str()),
                (75, "HOST_LOW_RAM")
            );
            let gha_ok = run_inner(&args, &ctx, |k| match k {
                "CI" | "GITHUB_ACTIONS" => Some(OsString::from("true")),
                "UP_SLOT_LOCK_DIR" => Some(lock_dir.as_os_str().to_os_string()),
                _ => None,
            })
            .unwrap();
            assert_eq!(gha_ok.exit_code, 0);
        }
    }
}
