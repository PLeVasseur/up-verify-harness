// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]

//! Delta-only git hooks (`commit-msg`, `pre-commit`, `pre-push`) with optional declarative policy.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::{
    borrow::Cow,
    env,
    ffi::{OsStr, OsString},
    fs,
    sync::LazyLock,
    time::Instant,
};

use regex::Regex;
use regex::bytes::{Regex as BytesRegex, RegexBuilder as BytesRegexBuilder};
use serde::Deserialize;

use crate::cli::{GitHookArgs, GitHookCommand};
use crate::common::{
    CheckResult, CliError, Ctx, Failure, RunOutcome, canonical_or, env_path, exit_status_code,
    format_cmd_failure, spawn_io_err,
};

const MAX_SUBJECT_CHARS: usize = 72;
const DEFAULT_MAX_BLOB_BYTES: u64 = 5 * 1024 * 1024;
const DEFAULT_PUSH_HOST: &str = "github.com";
const STDIN_CHUNK_OIDS: usize = 200;
const DIFF_FLAGS: &str = "--no-ext-diff --no-textconv --no-color";

type Patterns = Vec<(String, BytesRegex)>;
type Remote<'a> = (Option<&'a str>, Vec<&'a str>, Option<&'a str>, bool);

struct DiffBlob {
    oid: String,
    loc: String,
    changed: bool,
    saw_hunk: bool,
}

type Blobs = Vec<DiffBlob>;

struct RepoCtx {
    top: PathBuf,
    strict_priv: Option<String>,
    broad_priv: BTreeSet<String>,
    configured_remotes: BTreeSet<String>,
    disabled_remotes: BTreeSet<String>,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct GitGuardConfig {
    required_dco: Option<String>,
    forbidden_trailers: Vec<String>,
    allowed_push_orgs: Vec<String>,
    forbidden_push_orgs: Vec<String>,
    allowed_push_hosts: Vec<String>,
    readonly_repos: Vec<String>,
    protected_paths: Vec<String>,
    private_repos: Vec<String>,
    forbidden_patterns: Vec<String>,
    forbidden_ref_patterns: Vec<String>,
    verify_visibility: bool,
    require_private: bool,
    max_blob_bytes: Option<u64>,
}

struct Guard {
    repo: PathBuf,
    required_dco: Option<String>,
    forbidden_trailers: Vec<(String, String)>,
    allowed_orgs: BTreeSet<String>,
    forbid_orgs: BTreeSet<String>,
    allowed_hosts: BTreeSet<String>,
    readonly_repos: BTreeSet<String>,
    protected_paths: Vec<String>,
    private_repos: BTreeSet<String>,
    cfg_forbidden: Patterns,
    deny_forbidden: Patterns,
    forbidden_refs: Patterns,
    verify_visibility: bool,
    require_private: bool,
    max_blob: u64,
}

/// Dispatch `up git-hook <commit-msg|pre-commit|pre-push>`.
pub fn run(args: &GitHookArgs, ctx: &Ctx) -> Result<RunOutcome, CliError> {
    run_with(args, ctx, |k| env::var_os(k))
}

fn run_with(
    args: &GitHookArgs,
    ctx: &Ctx,
    env_get: impl Fn(&str) -> Option<OsString>,
) -> Result<RunOutcome, CliError> {
    let started = Instant::now();
    let cfg = (args.config.as_deref(), args.require_config);
    let deny = args.deny_file.as_deref();
    let g = Guard::load(ctx.repo.clone(), cfg, deny, env_get)?;
    let (id, errs) = match &args.command {
        GitHookCommand::CommitMsg { no_strip, file } => {
            ("commit-msg", g.commit_msg(file, !*no_strip)?)
        }
        GitHookCommand::PreCommit => ("pre-commit", g.pre_commit()?),
        GitHookCommand::PrePush { remote, url } => {
            let mut stdin = String::new();
            if !io::stdin().is_terminal() {
                io::stdin().read_to_string(&mut stdin)?;
            }
            ("pre-push", g.pre_push(remote, url, &stdin)?)
        }
    };
    let dt = started.elapsed();
    let ms = u64::try_from(dt.as_millis()).unwrap_or(u64::MAX);
    let chk = match errs.len() {
        0 => CheckResult::pass(id, ms, format!("{id} clean")),
        n => CheckResult::fail(id, ms, format!("{n} violation(s)")),
    };
    let out = RunOutcome::from_checks("git-hook", &ctx.repo, vec![chk], errs, dt);
    Ok(out)
}

impl Guard {
    fn load(
        repo: PathBuf,
        (cli_cfg, cli_req): (Option<&Path>, bool),
        deny: Option<&Path>,
        env_get: impl Fn(&str) -> Option<OsString>,
    ) -> Result<Self, CliError> {
        let env_s = |k: &str| env_get(k)?.into_string().ok().and_then(|s| trim_opt(&s));
        let is_on = |k: &str| env_s(k).is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
        let req = cli_req || is_on("UP_GIT_GUARD_REQUIRED") || is_on("UP_REQUIRE_GUARD_CONFIG");
        let explicit = cli_cfg.map(Path::to_path_buf);
        let explicit = explicit.or_else(|| env_path(&env_get, "UP_GIT_GUARD_CONFIG"));
        let xdg = || env_path(&env_get, "XDG_CONFIG_HOME").map(|d| d.join("up/git-guard.toml"));
        let home = || env_path(&env_get, "HOME").map(|h| h.join(".config/up/git-guard.toml"));
        let cfg_p = explicit.clone().or_else(xdg).or_else(home);
        let (rc, gc) = ("GUARD_CONFIG_REQUIRED", "GIT_GUARD_CONFIG");
        let code = if req { rc } else { gc };
        let ce = |c: &str, m: String| match cfg_p.as_deref() {
            Some(p) => CliError::config(c, m).at(p.display().to_string()),
            None => CliError::config(c, m),
        };
        let mut cfg = GitGuardConfig::default();
        if let Some(p) = cfg_p.as_deref() {
            match fs::symlink_metadata(p) {
                Err(e) if !req && explicit.is_none() && e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(ce(code, format!("cannot access git-guard.toml: {e}"))),
                Ok(_) if !p.is_file() => return Err(ce(code, "not a regular file".into())),
                Ok(_) => {
                    let raw = fs::read_to_string(p).map_err(|e| ce(code, format!("read: {e}")))?;
                    cfg = toml::from_str(&raw).map_err(|e| ce(gc, format!("TOML: {e}")))?;
                }
            }
        } else if req {
            return Err(CliError::config(code, "guard config required"));
        }
        if cfg.max_blob_bytes == Some(0) {
            return Err(ce(gc, "max_blob_bytes must be > 0".into()));
        }
        let dco = |r: String| trim_opt(r.trim().strip_prefix("Signed-off-by:").unwrap_or(&r));
        let raw_dco = env_s("UP_DCO_SIGNER").or(cfg.required_dco).and_then(dco);
        let split_csv = |s: String| s.split(',').map(str::to_string).collect();
        let allow_raw = env_s("UP_ALLOW_ORG").map_or(cfg.allowed_push_orgs, split_csv);
        let (allowed_orgs, forbid_orgs) =
            (lower_set(allow_raw), lower_set(cfg.forbidden_push_orgs));
        let (readonly_repos, private_repos) =
            (lower_set(cfg.readonly_repos), lower_set(cfg.private_repos));
        let hosts = if cfg.allowed_push_hosts.is_empty() {
            vec![DEFAULT_PUSH_HOST.into()]
        } else {
            cfg.allowed_push_hosts
        };
        let allowed_hosts = lower_set(hosts);
        if allowed_hosts.is_empty() {
            return Err(ce(gc, "allowed_push_hosts empty".into()));
        }
        if !private_repos.is_empty() {
            if allowed_orgs.difference(&forbid_orgs).next().is_none() {
                return Err(ce(gc, "private_repos needs allowed_push_orgs".into()));
            }
            if let Some(ov) = private_repos.intersection(&readonly_repos).next() {
                return Err(ce(gc, format!("private/readonly overlap `{ov}`")));
            }
        }
        let mut forbidden_trailers = Vec::new();
        for raw in cfg.forbidden_trailers {
            if let Some(l) = trim_opt(&raw) {
                let k = l.trim_end_matches(':').trim_end().to_ascii_lowercase();
                if k.is_empty() {
                    return Err(ce(gc, format!("invalid forbidden_trailers `{l}`")));
                }
                forbidden_trailers.push((l, k));
            }
        }
        let cfg_forbidden = compile_patterns(cfg.forbidden_patterns)?;
        let forbidden_refs = compile_patterns(cfg.forbidden_ref_patterns)?;
        let deny_txt = match deny {
            Some(p) => fs::read_to_string(p)
                .map_err(|e| CliError::io("deny file", e).at(p.display().to_string()))?,
            None => String::new(),
        };
        let deny_ls = deny_txt
            .lines()
            .filter(|l| !l.trim_start().starts_with('#'));
        let deny_forbidden = compile_patterns(deny_ls.map(str::to_string))?;
        let norm_p = |s: String| trim_opt(&s).map(|t| t.replace('\\', "/").to_ascii_lowercase());
        Ok(Self {
            repo,
            required_dco: raw_dco.map(|s| format!("Signed-off-by: {s}")),
            forbidden_trailers,
            allowed_orgs,
            forbid_orgs,
            allowed_hosts,
            readonly_repos,
            protected_paths: cfg.protected_paths.into_iter().filter_map(norm_p).collect(),
            private_repos,
            cfg_forbidden,
            deny_forbidden,
            forbidden_refs,
            verify_visibility: cfg.verify_visibility,
            require_private: cfg.require_private,
            max_blob: cfg.max_blob_bytes.unwrap_or(DEFAULT_MAX_BLOB_BYTES),
        })
    }

    fn commit_msg(&self, file: &Path, strip: bool) -> Result<Vec<Failure>, CliError> {
        let joined = self.repo.join(file);
        let path = if joined.exists() { &joined } else { file };
        let (mut errs, loc) = (Vec::new(), path.display().to_string());
        let raw = fs::read_to_string(path).map_err(|e| CliError::io("msg", e).at(loc.clone()))?;
        let ex = self.check_repo_guards(&mut errs).strict_priv.is_some();
        let hint = if strip {
            "git commit -s"
        } else {
            "git rebase --signoff <base>"
        };
        self.validate_msg(&raw, (strip, ex), hint, &loc, &mut errs);
        Ok(errs)
    }

    fn validate_msg(
        &self,
        raw: &str,
        (strip, ex): (bool, bool),
        hint: &str,
        loc: &str,
        out: &mut Vec<Failure>,
    ) {
        let cleaned: Vec<&str> = raw
            .lines()
            .map(|l| l.trim_end_matches('\r'))
            .take_while(|l| !(strip && l.starts_with('#') && l.contains(">8") && l.contains("---")))
            .filter(|l| !(strip && l.starts_with('#')))
            .collect();
        let paragraphs = split_paragraphs(&cleaned);
        let Some(&subj) = paragraphs.first().and_then(|p| p.first()) else {
            out.push(
                err("COMMIT_SUBJECT_INVALID", "empty message", loc)
                    .with_next("use `type(scope): imperative summary <= 72 chars`"),
            );
            return;
        };
        let len = subj.chars().count();
        if len > MAX_SUBJECT_CHARS {
            let m = format!("subject {len} > {MAX_SUBJECT_CHARS}c");
            out.push(
                err("COMMIT_SUBJECT_INVALID", m, loc)
                    .with_next("shorten subject to `type(scope): imperative summary <= 72 chars`"),
            );
        } else if !COMMIT_RE.subject.is_match(subj) {
            out.push(
                err("COMMIT_SUBJECT_INVALID", "not Conventional", loc)
                    .with_next("use `type(scope): imperative summary <= 72 chars`"),
            );
        }
        let trailer_para_idx = (paragraphs.len() >= 2
            && paragraphs.last().is_some_and(|p| is_trailer_block(p)))
        .then_some(paragraphs.len() - 1);
        let (mut has_dco, mut matched_dco, mut trailers) = (false, false, BTreeSet::new());
        let exp = self.required_dco.as_deref();
        for (p_idx, para) in paragraphs.iter().enumerate() {
            let in_trailer_block = trailer_para_idx == Some(p_idx);
            for (l_idx, &line) in para.iter().enumerate() {
                let t = line.trim();
                if let Some((hdr, _)) = t.split_once(':') {
                    let k = hdr.trim_end();
                    for (l, key) in &self.forbidden_trailers {
                        if k.eq_ignore_ascii_case(key) {
                            trailers.insert(l.as_str());
                        }
                    }
                }
                let has_cont = para
                    .get(l_idx + 1)
                    .is_some_and(|next| next.starts_with([' ', '\t']));
                let dco_cand = in_trailer_block && !line.starts_with([' ', '\t']) && !has_cont;
                let dco_line = line.trim_end();
                let is_dco = dco_cand && COMMIT_RE.dco.is_match(dco_line);
                let ok_dco = dco_cand && exp.map_or(is_dco, |e| dco_line == e);
                has_dco |= is_dco || ok_dco;
                matched_dco |= ok_dco;
                let fl = (!ok_dco && !ex, !ok_dco);
                self.scan_content(line.as_bytes(), fl, || loc.to_string(), out);
            }
        }
        for tr in trailers {
            let m = format!("forbidden trailer `{tr}`");
            let next = if strip {
                format!("remove `{tr}` from the commit message and retry `git commit`")
            } else {
                format!("remove `{tr}` from outgoing commits with `git rebase -i <base>`")
            };
            out.push(err("COMMIT_FORBIDDEN_TRAILER", m, loc).with_next(next));
        }
        if !has_dco {
            out.push(err("COMMIT_MISSING_DCO", "missing DCO", loc).with_next(hint));
        } else if !matched_dco && let Some(e) = exp {
            let next = if strip {
                format!("sign the commit with `{e}` (check `git config user.name` / `user.email`)")
            } else {
                format!(
                    "rewrite outgoing commits with `{e}` (`git rebase --signoff <base>` after checking `git config user.name` / `user.email`)"
                )
            };
            out.push(err("COMMIT_DCO_MISMATCH", format!("DCO != `{e}`"), loc).with_next(next));
        }
    }

    fn pre_commit(&self) -> Result<Vec<Failure>, CliError> {
        let mut errs = Vec::new();
        let repo_ctx = self.check_repo_guards(&mut errs);
        let ex = repo_ctx.strict_priv.is_some();
        let diff_c = format!("diff --cached --raw -p --no-abbrev -U0 {DIFF_FLAGS}");
        let diff = self.git(&diff_c, None)?;
        let blobs = self.scan_diff(&diff, Some(&repo_ctx.top), ex, &mut errs);
        self.check_blobs(&blobs, ex, &mut errs)?;
        Ok(errs)
    }

    fn pre_push(&self, remote: &str, url: &str, stdin: &str) -> Result<Vec<Failure>, CliError> {
        self.pre_push_with_visibility(remote, url, stdin, query_gh_visibility)
    }

    fn pre_push_with_visibility<F>(
        &self,
        remote: &str,
        url: &str,
        stdin: &str,
        query_visibility: F,
    ) -> Result<Vec<Failure>, CliError>
    where
        F: Fn(&str) -> Result<String, String>,
    {
        let mut errs = Vec::new();
        let repo_ctx = self.check_repo_guards(&mut errs);
        let strict_priv = repo_ctx.strict_priv;
        let broad_priv = repo_ctx.broad_priv;
        if let Some(m) = self.protected_match(url) {
            errs.push(
                err("PROTECTED_PATH_FORBIDDEN", format!("url `{m}`"), url).with_next(
                    "push to an unprotected fork remote instead (check `git remote -v`)",
                ),
            );
        }
        let parsed = parse_remote_url(url);
        let (host, orgs, repo, local) = (parsed.0, &parsed.1, parsed.2, parsed.3);
        let fork_hint = || {
            if self.allowed_orgs.is_empty() {
                "push to your fork remote instead (check `git remote -v`)".to_string()
            } else {
                let allowed: Vec<&str> = self.allowed_orgs.iter().map(String::as_str).collect();
                format!(
                    "push to an allowed fork remote ({}) instead (check `git remote -v`)",
                    allowed.join(", ")
                )
            }
        };
        let mut blocked = false;
        if !local {
            for org in orgs {
                if self.forbid_orgs.contains(&org.to_ascii_lowercase()) {
                    blocked = true;
                    errs.push(
                        err("FORBIDDEN_PUSH_TARGET", format!("org `{org}`"), url)
                            .with_next(fork_hint()),
                    );
                }
            }
        }
        if let Some(n) = repo.filter(|n| self.readonly_repos.contains(&n.to_ascii_lowercase())) {
            let m = format!("read-only `{n}`");
            errs.push(
                err("READONLY_REPO_FORBIDDEN", m, url).with_next(format!(
                    "do not push to read-only repo `{n}`; revert changes or push to an active fork repository"
                )),
            );
        }
        let need_allow = !self.allowed_orgs.is_empty() && !blocked && !local;
        if need_allow && !self.allowed_remote(&parsed) {
            let h_ok = host.is_some_and(|h| self.allowed_hosts.contains(&h.to_ascii_lowercase()));
            let (msg, next) = if !h_ok {
                let hosts: Vec<&str> = self.allowed_hosts.iter().map(String::as_str).collect();
                (
                    host.map_or_else(
                        || "invalid remote url".into(),
                        |h| format!("host `{h}` not allowed"),
                    ),
                    format!(
                        "push to an allowed host ({}) instead (check `git remote -v`)",
                        hosts.join(", ")
                    ),
                )
            } else if orgs.len() != 1 || repo.is_none() {
                (
                    "remote path must be <org>/<repo>".into(),
                    format!("use a `<org>/<repo>` remote URL and {}", fork_hint()),
                )
            } else {
                (
                    format!("org `{}` not in allowed_push_orgs", orgs[0]),
                    fork_hint(),
                )
            };
            errs.push(err("FORBIDDEN_PUSH_TARGET", msg, url).with_next(next));
        }
        let target_priv = self.private_remote(&parsed);
        if !broad_priv.is_empty()
            && (broad_priv.len() != 1 || broad_priv.first() != target_priv.as_ref())
        {
            let want: Vec<&str> = broad_priv.iter().map(String::as_str).collect();
            let joined = want.join(", ");
            let m = format!("private repo `{joined}` cannot push to target");
            let next = format!(
                "push private repo `{joined}` only to its configured private remote (check `git remote -v`)"
            );
            errs.push(err("PRIVATE_REPO_PUSH_MISMATCH", m, url).with_next(next));
        }
        let must_verify_private = self.require_private
            || (self.verify_visibility && (!broad_priv.is_empty() || target_priv.is_some()));
        if must_verify_private {
            verify_remote_visibility_with(url, &parsed, &mut errs, &query_visibility);
        }
        let ex = strict_priv.is_some() && strict_priv == target_priv;

        let mut excluded_remotes: BTreeSet<&str> = repo_ctx
            .disabled_remotes
            .iter()
            .map(String::as_str)
            .filter(|name| is_valid_remote_name(name))
            .collect();
        if is_valid_remote_name(remote)
            && (remote != url || repo_ctx.configured_remotes.contains(remote))
        {
            excluded_remotes.insert(remote);
        }

        let mut pushed_refs: Vec<(&str, &str, &str, &str)> = Vec::new();
        for line in stdin.lines() {
            let f: Vec<&str> = line.split_whitespace().collect();
            let [lr, lo, rr, ro, ..] = f.as_slice() else {
                continue;
            };
            let pm = self.protected_match(rr);
            if let Some(m) = pm.or_else(|| self.protected_match(lr)) {
                errs.push(
                    err("PROTECTED_PATH_FORBIDDEN", format!("ref `{m}`"), rr)
                        .with_next("push to an unprotected branch or tag ref instead"),
                );
            }
            if !is_zero_oid(lo) {
                self.scan_ref_name(rr, ex, &mut errs);
                if *lr != "(delete)" && *lr != *rr {
                    self.scan_ref_name(lr, ex, &mut errs);
                }
                pushed_refs.push((lr, lo, rr, ro));
            }
        }

        let unique_los: Vec<&str> = pushed_refs
            .iter()
            .map(|&(_, lo, _, _)| lo)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let obj_types = self.resolve_object_types(&unique_los)?;

        let mut commits = BTreeSet::new();
        let mut extra_blobs: Blobs = Vec::new();
        for (_, lo, rr, ro) in pushed_refs {
            let kind = obj_types.get(lo).map(String::as_str).unwrap_or("commit");
            let commit_oid = match kind {
                "tag" => {
                    let raw_tag = self.git_args(["cat-file", "tag", lo], None)?;
                    self.scan_annotated_tag(&raw_tag, rr, ex, &mut errs);
                    match self.peel_object(lo)? {
                        Some((peeled_oid, peeled_type)) => match peeled_type.as_str() {
                            "commit" => Some(peeled_oid),
                            "blob" => {
                                extra_blobs.push(DiffBlob {
                                    oid: peeled_oid,
                                    loc: rr.to_string(),
                                    changed: true,
                                    saw_hunk: false,
                                });
                                None
                            }
                            "tree" => {
                                self.collect_tree_blobs(&peeled_oid, rr, &mut extra_blobs)?;
                                None
                            }
                            _ => None,
                        },
                        None => None,
                    }
                }
                "blob" => {
                    extra_blobs.push(DiffBlob {
                        oid: lo.to_string(),
                        loc: rr.to_string(),
                        changed: true,
                        saw_hunk: false,
                    });
                    None
                }
                "tree" => {
                    self.collect_tree_blobs(lo, rr, &mut extra_blobs)?;
                    None
                }
                _ => Some(lo.to_string()),
            };
            let Some(target_oid) = commit_oid else {
                continue;
            };
            let rng = format!("{ro}..{target_oid}");
            let hit = (!is_zero_oid(ro)).then(|| self.git_str_args(["rev-list", &rng], None).ok());
            let fb = || {
                let mut args = vec!["rev-list".to_string(), target_oid.clone()];
                if !excluded_remotes.is_empty() {
                    args.push("--not".to_string());
                    for name in &excluded_remotes {
                        args.push(format!("--remotes={name}"));
                    }
                }
                self.git_str_args(&args, None)
            };
            let revs = hit.flatten().map_or_else(fb, Ok)?;
            commits.extend(revs.lines().filter(|s| !s.is_empty()).map(str::to_string));
        }

        let oids: Vec<String> = commits.into_iter().collect();
        let log = "log --no-walk=unsorted --stdin --no-show-signature -z --format=tformat:%H%x00%B";
        let dt = "diff-tree --stdin -r -m --first-parent --raw -p --no-abbrev --root -U0";
        let diff_c = format!("{dt} {DIFF_FLAGS}");
        for chunk in oids.chunks(STDIN_CHUNK_OIDS) {
            let sin: String = chunk.iter().flat_map(|s| [s.as_str(), "\n"]).collect();
            let raw_msgs = self.git(log, Some(sin.as_bytes()))?;
            let mut parts = raw_msgs.split(|&b| b == 0);
            while let (Some(sb), Some(bb)) = (parts.next(), parts.next()) {
                let s = std::str::from_utf8(sb).unwrap_or("").trim();
                if !s.is_empty() {
                    let body = String::from_utf8_lossy(bb);
                    let short = s.get(..12).unwrap_or(s);
                    let h = "git rebase --signoff <base>";
                    self.validate_msg(&body, (false, ex), h, short, &mut errs);
                }
            }
            let diff = self.git(&diff_c, Some(sin.as_bytes()))?;
            let blobs = self.scan_diff(&diff, None, ex, &mut errs);
            self.check_blobs(&blobs, ex, &mut errs)?;
        }
        if !extra_blobs.is_empty() {
            self.check_blobs(&extra_blobs, ex, &mut errs)?;
        }
        Ok(errs)
    }

    fn scan_ref_name(&self, ref_name: &str, ex: bool, errs: &mut Vec<Failure>) {
        self.scan_content(
            ref_name.as_bytes(),
            (!ex, true),
            || ref_name.to_string(),
            errs,
        );
        if !ex {
            for (pat, re) in &self.forbidden_refs {
                if re.is_match(ref_name.as_bytes()) {
                    errs.push(
                        err("FORBIDDEN_REF_NAME", format!("ref matches `{pat}`"), ref_name)
                            .with_next(
                                "rename or delete the branch/tag ref before pushing (check `forbidden_ref_patterns` in git-guard.toml)",
                            ),
                    );
                }
            }
        }
    }

    fn resolve_object_types(&self, oids: &[&str]) -> Result<BTreeMap<String, String>, CliError> {
        let mut out = BTreeMap::new();
        for chunk in oids.chunks(STDIN_CHUNK_OIDS) {
            let sin: String = chunk.iter().flat_map(|o| [*o, "\n"]).collect();
            let res = self.git_str(
                "cat-file --batch-check=%(objecttype) --buffer",
                Some(sin.as_bytes()),
            )?;
            for (oid, line) in chunk.iter().zip(res.lines()) {
                out.insert((*oid).to_string(), line.trim().to_string());
            }
        }
        Ok(out)
    }

    fn peel_object(&self, oid: &str) -> Result<Option<(String, String)>, CliError> {
        let q = format!("{oid}^{{}}\n");
        let res = self.git_str_args(
            ["cat-file", "--batch-check=%(objectname) %(objecttype)"],
            Some(q.as_bytes()),
        )?;
        let line = res.lines().next().unwrap_or("").trim();
        let mut parts = line.split_whitespace();
        let (Some(p_oid), Some(p_type)) = (parts.next(), parts.next()) else {
            return Ok(None);
        };
        if p_type == "missing" {
            return Ok(None);
        }
        Ok(Some((p_oid.to_string(), p_type.to_string())))
    }

    fn collect_tree_blobs(
        &self,
        tree_oid: &str,
        ref_loc: &str,
        out: &mut Blobs,
    ) -> Result<(), CliError> {
        let raw = self.git_args(["ls-tree", "-r", tree_oid], None)?;
        for line in raw.split(|&b| b == b'\n') {
            let Some((meta, path_b)) = split_byte(line, b'\t') else {
                continue;
            };
            let Ok(meta_s) = std::str::from_utf8(meta) else {
                continue;
            };
            let mut it = meta_s.split_whitespace();
            let (Some(mode), Some(kind), Some(oid)) = (it.next(), it.next(), it.next()) else {
                continue;
            };
            if kind == "blob" && mode != "160000" && !is_zero_oid(oid) {
                let path = String::from_utf8_lossy(path_b);
                out.push(DiffBlob {
                    oid: oid.to_string(),
                    loc: format!("{ref_loc}:{path}"),
                    changed: true,
                    saw_hunk: false,
                });
            }
        }
        Ok(())
    }

    fn scan_annotated_tag(&self, raw: &[u8], loc: &str, ex: bool, errs: &mut Vec<Failure>) {
        let text = String::from_utf8_lossy(raw);
        let mut in_body = false;
        let mut trailers = BTreeSet::new();
        let exp_dco = self.required_dco.as_deref();
        for raw_line in text.lines() {
            let line = raw_line.trim_end_matches('\r');
            if !in_body {
                if line.is_empty() {
                    in_body = true;
                    continue;
                }
                if let Some(tagger) = line.strip_prefix("tagger ") {
                    // Check tagger line for secrets, home paths, and explicit deny patterns
                    // without false-positiving on the signer's own email in `forbidden_patterns`.
                    self.scan_content(tagger.as_bytes(), (false, true), || loc.to_string(), errs);
                }
                continue;
            }
            let t = line.trim();
            if let Some((hdr, _)) = t.split_once(':') {
                let k = hdr.trim_end();
                for (label, key) in &self.forbidden_trailers {
                    if k.eq_ignore_ascii_case(key) {
                        trailers.insert(label.as_str());
                    }
                }
            }
            let dco_line = line.trim_end();
            let ok_dco = exp_dco.is_some_and(|e| dco_line == e);
            self.scan_content(
                line.as_bytes(),
                (!ok_dco && !ex, !ok_dco),
                || loc.to_string(),
                errs,
            );
        }
        for tr in trailers {
            errs.push(
                err(
                    "TAG_FORBIDDEN_TRAILER",
                    format!("forbidden trailer `{tr}`"),
                    loc,
                )
                .with_next(format!(
                    "recreate annotated tag `{loc}` without `{tr}` (`git tag -f -a ...`)"
                )),
            );
        }
    }

    fn check_blobs(
        &self,
        blobs: &Blobs,
        ex: bool,
        errs: &mut Vec<Failure>,
    ) -> Result<(), CliError> {
        let cat = "cat-file --batch-check=%(objectsize) --buffer";
        let mut raw_scan: Vec<(&str, &str)> = Vec::new();
        for chunk in blobs.chunks(STDIN_CHUNK_OIDS) {
            let sin: String = chunk.iter().flat_map(|b| [b.oid.as_str(), "\n"]).collect();
            let out = self.git_str(cat, Some(sin.as_bytes()))?;
            for (blob, line) in chunk.iter().zip(out.lines()) {
                let s = line.trim();
                let Ok(sz) = s.parse::<u64>() else {
                    continue;
                };
                if sz > self.max_blob {
                    let m = format!("blob {s} B > {}", self.max_blob);
                    let next = format!(
                        "remove or shrink `{}` to <= {} bytes (unstage with `git reset HEAD -- <file>` or rewrite outgoing history)",
                        blob.loc, self.max_blob
                    );
                    errs.push(err("BLOB_TOO_LARGE", m, &blob.loc).with_next(next));
                } else if sz > 0 && blob.changed && !blob.saw_hunk {
                    raw_scan.push((blob.oid.as_str(), blob.loc.as_str()));
                }
            }
        }
        self.scan_raw_blobs(&raw_scan, ex, errs)
    }

    fn scan_raw_blobs(
        &self,
        blobs: &[(&str, &str)],
        ex: bool,
        errs: &mut Vec<Failure>,
    ) -> Result<(), CliError> {
        for chunk in blobs.chunks(STDIN_CHUNK_OIDS) {
            let sin: String = chunk.iter().flat_map(|(oid, _)| [*oid, "\n"]).collect();
            let raw = self.git("cat-file --batch --buffer", Some(sin.as_bytes()))?;
            let mut pos = 0usize;
            for &(_, loc) in chunk {
                let Some(nl) = raw[pos..].iter().position(|&b| b == b'\n') else {
                    break;
                };
                let hdr = std::str::from_utf8(&raw[pos..pos + nl]).unwrap_or("");
                pos += nl + 1;
                let parts: Vec<&str> = hdr.split_whitespace().collect();
                if parts.len() < 3 || parts[1] == "missing" {
                    continue;
                }
                let Ok(sz) = parts[2].parse::<usize>() else {
                    break;
                };
                if pos.saturating_add(sz) > raw.len() {
                    break;
                }
                let content = &raw[pos..pos + sz];
                self.scan_content(content, (!ex, true), || loc.to_string(), errs);
                pos += sz;
                if raw.get(pos) == Some(&b'\n') {
                    pos += 1;
                }
            }
        }
        Ok(())
    }

    fn check_repo_guards(&self, errs: &mut Vec<Failure>) -> RepoCtx {
        let rev_c = "rev-parse --show-toplevel --git-common-dir --git-dir";
        let rev = self.git_str(rev_c, None).unwrap_or_default();
        let mut ls = rev.lines().map(str::trim).filter(|s| !s.is_empty());
        let top = ls.next().map_or_else(|| self.repo.clone(), PathBuf::from);
        let mut paths = vec![self.repo.clone(), canonical_or(&top)];
        if let Some(cd) = ls.next().map(|s| canonical_or(&self.repo.join(s))) {
            if cd.ends_with(".git") {
                paths.extend(cd.parent().map(Path::to_path_buf));
            }
            paths.push(cd);
        }
        let head_p = ls.next().map(|d| self.repo.join(d).join("HEAD"));
        let head = head_p.and_then(|p| fs::read_to_string(p).ok());
        let head_ref = head.as_deref().and_then(|s| s.trim().strip_prefix("ref:"));

        let cfg_cmd = r"config --get-regexp ^remote\..*\.(url|pushurl)$";
        let cfg = self.git_str(cfg_cmd, None).unwrap_or_default();
        let mut remotes: BTreeMap<&str, (Vec<&str>, Vec<&str>)> = BTreeMap::new();
        for line in cfg.lines() {
            let (k, v) = line.split_once(' ').unwrap_or((line, ""));
            let (v, Some(rest)) = (v.trim(), k.strip_prefix("remote.")) else {
                continue;
            };
            if let Some(n) = rest.strip_suffix(".url")
                && !v.is_empty()
            {
                remotes.entry(n).or_default().0.push(v);
            } else if let Some(n) = rest.strip_suffix(".pushurl") {
                remotes.entry(n).or_default().1.push(v);
            }
        }
        let has_forb = |u: &&str| {
            let (_, os, _, l) = parse_remote_url(u);
            !l && os
                .iter()
                .any(|o| self.forbid_orgs.contains(&o.to_ascii_lowercase()))
        };
        if !self.forbid_orgs.is_empty() {
            for (name, (urls, push)) in &remotes {
                if urls.iter().chain(push).any(has_forb) && push.as_slice() != ["DISABLED"] {
                    let key = format!("remote.{name}.pushurl");
                    let next = if push.len() > 1 {
                        format!("git config --replace-all {key} DISABLED")
                    } else {
                        format!("git remote set-url --push {name} DISABLED")
                    };
                    let m = format!("remote `{name}` targets forbidden org (pushurl != DISABLED)");
                    errs.push(err("FORBIDDEN_REMOTE_PUSH_ENABLED", m, &key).with_next(next));
                }
            }
        }

        let origins: Vec<&str> = match remotes.get("origin") {
            Some((u, p)) => u.iter().chain(p).copied().collect(),
            None => Vec::new(),
        };
        let loc = top.display().to_string();
        let mut prot = head_ref.and_then(|h| self.protected_match(h.trim()));
        let (mut ro, mut broad_priv) = (None::<String>, BTreeSet::new());
        let mut mark = |n: &str| {
            let nl = n.to_ascii_lowercase();
            if ro.is_none() && self.readonly_repos.contains(&nl) {
                ro = Some(n.to_string());
            }
            if self.private_repos.contains(&nl) {
                broad_priv.insert(nl);
            }
        };
        for u in &origins {
            prot = prot.or_else(|| self.protected_match(u));
            if let Some(n) = parse_remote_url(u).2 {
                mark(n);
            }
        }
        for p in &paths {
            prot = prot.or_else(|| self.protected_match(&p.to_string_lossy()));
            if let Some(n) = p.file_name().and_then(|f| f.to_str()) {
                mark(n.strip_suffix(".git").unwrap_or(n));
            }
        }
        if let Some(m) = prot {
            errs.push(
                err("PROTECTED_PATH_FORBIDDEN", format!("`{m}`"), &loc).with_next(
                    "revert changes in this protected checkout/branch (`git checkout -- .`) and work in an active checkout instead",
                ),
            );
        }
        if let Some(n) = ro {
            let m = format!("read-only `{n}`");
            let next = format!(
                "revert edits in read-only repo `{n}` (`git checkout -- .` / `git reset`) and make changes in an active repo instead"
            );
            errs.push(err("READONLY_REPO_FORBIDDEN", m, &loc).with_next(next));
        }
        let configured_remotes: BTreeSet<String> =
            remotes.keys().map(|name| (*name).to_string()).collect();
        let disabled_remotes: BTreeSet<String> = remotes
            .iter()
            .filter(|(_, (_, push))| push.as_slice() == ["DISABLED"])
            .map(|(name, _)| (*name).to_string())
            .collect();
        let strict_priv = (!self.private_repos.is_empty() && !origins.is_empty()).then(|| {
            let mut it = origins
                .iter()
                .map(|u| self.private_remote(&parse_remote_url(u)));
            it.next()
                .flatten()
                .filter(|r| it.all(|m| m.as_ref() == Some(r)))
        });
        RepoCtx {
            top,
            strict_priv: strict_priv.flatten(),
            broad_priv,
            configured_remotes,
            disabled_remotes,
        }
    }

    fn allowed_remote(&self, (host, orgs, repo, local): &Remote<'_>) -> bool {
        let host_ok = host.is_some_and(|h| self.allowed_hosts.contains(&h.to_ascii_lowercase()));
        let org_ok = || {
            let o = orgs[0].to_ascii_lowercase();
            self.allowed_orgs.contains(&o) && !self.forbid_orgs.contains(&o)
        };
        !*local && host_ok && orgs.len() == 1 && repo.is_some() && org_ok()
    }

    fn private_remote(&self, r: &Remote<'_>) -> Option<String> {
        let ok = !self.private_repos.is_empty() && self.allowed_remote(r);
        let name = ok.then_some(r.2?)?.to_ascii_lowercase();
        self.private_repos.contains(&name).then_some(name)
    }

    fn active_pats(
        &self,
        cfg_on: bool,
        deny_on: bool,
    ) -> impl Iterator<Item = &(String, BytesRegex)> {
        let cs = if cfg_on { &self.cfg_forbidden[..] } else { &[] };
        let ds = if deny_on {
            &self.deny_forbidden[..]
        } else {
            &[]
        };
        cs.iter().chain(ds)
    }

    fn protected_match(&self, value: &str) -> Option<&str> {
        let norm = value.replace('\\', "/").to_ascii_lowercase();
        self.protected_paths
            .iter()
            .find_map(|m| norm.contains(m).then_some(m.as_str()))
    }

    fn scan_diff(&self, d: &[u8], top: Option<&Path>, ex: bool, out: &mut Vec<Failure>) -> Blobs {
        let (mut commit, mut file, mut blobs) = (None::<&str>, Cow::Borrowed(""), Vec::new());
        let mut blob_index: BTreeMap<(Option<String>, String), usize> = BTreeMap::new();
        let (mut line_no, mut in_patch, mut in_hunk) = (1usize, false, false);
        for raw in d.split(|&b| b == b'\n') {
            let line = raw.strip_suffix(b"\r").unwrap_or(raw);
            if let Some(oid) = parse_commit_oid(line) {
                commit = Some(oid.get(..12).unwrap_or(oid));
                (line_no, in_patch, in_hunk, file) = (1, false, false, Cow::Borrowed(""));
            } else if line.starts_with(b"diff --git ") {
                (line_no, in_patch, in_hunk, file) = (1, true, false, Cow::Borrowed(""));
            } else if !in_patch && let Some(entry) = parse_raw_entry(line) {
                for touched in [entry.src, entry.dst].into_iter().flatten() {
                    let path_s = String::from_utf8_lossy(touched);
                    if let Some(m) = self.protected_match(&path_s) {
                        let loc =
                            commit.map_or_else(|| path_s.to_string(), |s| format!("{s}:{path_s}"));
                        let next = format!(
                            "revert or unstage protected path `{path_s}` (`git reset HEAD -- \"{path_s}\"` or rewrite outgoing history)"
                        );
                        out.push(
                            err("PROTECTED_PATH_FORBIDDEN", format!("path `{m}`"), &loc)
                                .with_next(next),
                        );
                    }
                }
                let Some(p) = entry.dst else {
                    continue;
                };
                let dst = String::from_utf8_lossy(p);
                let loc = commit.map_or_else(|| dst.to_string(), |s| format!("{s}:{dst}"));
                self.scan_content(dst.as_bytes(), (!ex, true), || loc.clone(), out);
                if let Some(top) = top
                    && entry.mode == "120000"
                    && fs::metadata(top.join(&*dst)).is_err()
                {
                    let next = format!(
                        "point symlink `{dst}` to an existing target or remove it (`git rm --cached \"{dst}\"`)"
                    );
                    out.push(err("DANGLING_SYMLINK", "dangling symlink", &dst).with_next(next));
                }
                if entry.mode != "160000" && !is_zero_oid(entry.oid) {
                    let idx = blobs.len();
                    blob_index.insert((commit.map(str::to_string), dst.into_owned()), idx);
                    blobs.push(DiffBlob {
                        oid: entry.oid.to_string(),
                        loc,
                        changed: entry.src_oid != entry.oid,
                        saw_hunk: false,
                    });
                }
            } else if !in_hunk && let Some(rest) = line.strip_prefix(b"+++ ") {
                let t = rest.strip_suffix(b"\t").unwrap_or(rest);
                file = Cow::Borrowed("");
                if t != b"/dev/null" {
                    file = String::from_utf8_lossy(t.strip_prefix(b"b/").unwrap_or(t));
                }
            } else if let Some(start) = parse_hunk_start(line) {
                (line_no, in_hunk) = (start, true);
                if let Some(&idx) =
                    blob_index.get(&(commit.map(str::to_string), file.as_ref().to_string()))
                {
                    blobs[idx].saw_hunk = true;
                }
            } else if in_hunk {
                if let Some(added) = line.strip_prefix(b"+") {
                    let loc = || match (commit, &*file) {
                        (Some(s), "") => format!("{s}:{line_no}"),
                        (Some(s), f) => format!("{s}:{f}:{line_no}"),
                        (None, "") => line_no.to_string(),
                        (None, f) => format!("{f}:{line_no}"),
                    };
                    self.scan_content(added, (!ex, true), loc, out);
                    line_no += 1;
                } else if line.starts_with(b" ") {
                    line_no += 1;
                } else if !line.starts_with(b"-") && !line.starts_with(b"\\") {
                    in_hunk = false;
                }
            }
        }
        blobs
    }

    fn scan_content(
        &self,
        b: &[u8],
        (c, d): (bool, bool),
        loc: impl Fn() -> String,
        out: &mut Vec<Failure>,
    ) {
        let mut at = None;
        let mut hit = |code: &str, m: String, next: String| {
            out.push(err(code, m, at.get_or_insert_with(&loc)).with_next(next));
        };
        for (label, re) in &DIFF_RE.secrets {
            if re.is_match(b) {
                hit(
                    "SECRET_LEAK",
                    format!("{label} detected (redacted)"),
                    "remove the secret from the diff/commit message, load it from env or secret storage, and rotate if exposed".into(),
                );
            }
        }
        if DIFF_RE.home_path.is_match(b) {
            hit(
                "HOME_PATH_LEAK",
                "local home path".into(),
                "replace hardcoded local home directory paths with relative paths or environment variables (e.g. $HOME)".into(),
            );
        }
        for (pat, re) in self.active_pats(c, d) {
            if re.is_match(b) {
                hit(
                    "FORBIDDEN_PATTERN_LEAK",
                    format!("matches `{pat}`"),
                    format!(
                        "remove matched token `{pat}` from the diff/commit message (or check `forbidden_patterns` in git-guard.toml)"
                    ),
                );
            }
        }
    }

    fn git_args<I, S>(&self, args: I, sin: Option<&[u8]>) -> Result<Vec<u8>, CliError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        let mut cmd = Command::new("git");
        let base = "--no-optional-locks -c core.quotepath=false -c diff.mnemonicPrefix=false -c diff.noprefix=false -C";
        cmd.args(base.split(' ')).arg(&self.repo);
        cmd.args(args).env("GIT_TERMINAL_PROMPT", "0");
        cmd.env_remove("MIMALLOC_PURGE_DELAY");
        run_git_cmd(&mut cmd, sin)
    }

    fn git(&self, args: &str, sin: Option<&[u8]>) -> Result<Vec<u8>, CliError> {
        self.git_args(args.split(' '), sin)
    }

    fn git_str(&self, args: &str, sin: Option<&[u8]>) -> Result<String, CliError> {
        Ok(String::from_utf8_lossy(&self.git(args, sin)?).into_owned())
    }

    fn git_str_args<I, S>(&self, args: I, sin: Option<&[u8]>) -> Result<String, CliError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        Ok(String::from_utf8_lossy(&self.git_args(args, sin)?).into_owned())
    }
}

fn run_git_cmd(cmd: &mut Command, sin: Option<&[u8]>) -> Result<Vec<u8>, CliError> {
    let out = if let Some(data) = sin {
        cmd.stdin(Stdio::piped()).stdout(Stdio::piped());
        cmd.stderr(Stdio::piped());
        let mut child = cmd.spawn().map_err(|e| spawn_io_err(cmd, e))?;
        let w = child.stdin.take().expect("stdin").write_all(data);
        if let Err(e) = w
            && e.kind() != io::ErrorKind::BrokenPipe
        {
            return Err(e.into());
        }
        child.wait_with_output()?
    } else {
        cmd.output().map_err(|e| spawn_io_err(cmd, e))?
    };
    if !out.status.success() {
        let err_s = String::from_utf8_lossy(&out.stderr);
        let out_s = String::from_utf8_lossy(&out.stdout);
        let (_, diag) = format_cmd_failure(&err_s, &out_s, "git command failed");
        let rc = exit_status_code(out.status);
        let m = format!("git rc={rc}: {diag}");
        return Err(CliError::config("GIT_COMMAND_FAILED", m));
    }
    Ok(out.stdout)
}

fn trim_opt(s: &str) -> Option<String> {
    (!s.trim().is_empty()).then(|| s.trim().to_string())
}

fn lower_set(xs: Vec<String>) -> BTreeSet<String> {
    let f = |s: String| trim_opt(&s).map(|t| t.to_ascii_lowercase());
    xs.into_iter().filter_map(f).collect()
}

fn compile_patterns(raw: impl IntoIterator<Item = String>) -> Result<Patterns, CliError> {
    let mut out = Vec::new();
    for pat in raw.into_iter().filter_map(|s| trim_opt(&s)) {
        let res = BytesRegexBuilder::new(&pat).unicode(false).build();
        let re =
            res.map_err(|e| CliError::config("INVALID_DENY_REGEX", format!("`{pat}`: {e}")))?;
        out.push((pat, re));
    }
    Ok(out)
}

fn err(code: &str, msg: impl Into<String>, loc: &str) -> Failure {
    Failure::new(code, msg).at(loc)
}

fn is_zero_oid(oid: &str) -> bool {
    !oid.is_empty() && oid.bytes().all(|b| b == b'0')
}

fn is_valid_remote_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with(['-', '/', '.'])
        && !name.ends_with(['/', '.'])
        && !name.contains("..")
        && !name.contains("//")
        && !name.contains("@{")
        && !name
            .split('/')
            .any(|seg| seg.is_empty() || seg.starts_with('.') || seg.ends_with(".lock"))
        && !name.chars().any(|c| {
            c.is_control()
                || c.is_whitespace()
                || matches!(c, '*' | '?' | '[' | ']' | '\\' | ':' | '~' | '^')
        })
}

fn split_byte(s: &[u8], b: u8) -> Option<(&[u8], &[u8])> {
    let i = s.iter().position(|&x| x == b)?;
    Some((&s[..i], &s[i + 1..]))
}

fn split_paragraphs<'a>(lines: &[&'a str]) -> Vec<Vec<&'a str>> {
    let mut paragraphs: Vec<Vec<&'a str>> = Vec::new();
    for &line in lines {
        if line.trim().is_empty() {
            if paragraphs.last().is_some_and(|p| !p.is_empty()) {
                paragraphs.push(Vec::new());
            }
        } else {
            if paragraphs.is_empty() {
                paragraphs.push(Vec::new());
            }
            if let Some(cur) = paragraphs.last_mut() {
                cur.push(line);
            }
        }
    }
    if paragraphs.last().is_some_and(Vec::is_empty) {
        paragraphs.pop();
    }
    paragraphs
}

fn is_trailer_header(line: &str) -> bool {
    let bytes = line.as_bytes();
    let Some(&first) = bytes.first() else {
        return false;
    };
    if !first.is_ascii_alphabetic() {
        return false;
    }
    let mut i = 1;
    while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'-') {
        i += 1;
    }
    while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
        i += 1;
    }
    bytes.get(i) == Some(&b':') && matches!(bytes.get(i + 1), Some(b' ' | b'\t'))
}

fn is_git_generated_trailer(line: &str) -> bool {
    line.starts_with("(cherry picked from commit ") && line.ends_with(')')
}

fn is_trailer_block(para: &[&str]) -> bool {
    if para.is_empty() {
        return false;
    }
    let mut saw_header = false;
    for &line in para {
        if is_trailer_header(line) || is_git_generated_trailer(line) {
            saw_header = true;
        } else if saw_header && line.starts_with([' ', '\t']) {
            // RFC-822 folded continuation line inside a trailer value.
        } else {
            return false;
        }
    }
    saw_header
}

struct RawEntry<'a> {
    mode: &'a str,
    src_oid: &'a str,
    oid: &'a str,
    src: Option<&'a [u8]>,
    dst: Option<&'a [u8]>,
}

fn parse_raw_entry(line: &[u8]) -> Option<RawEntry<'_>> {
    let (meta, rest) = split_byte(line.strip_prefix(b":")?, b'\t')?;
    let mut it = std::str::from_utf8(meta).ok()?.split_whitespace();
    let _src_mode = it.next()?;
    let mode = it.next()?;
    let src_oid = it.next()?;
    let oid = it.next()?;
    let status = it.next()?;
    let (src, dst) = if status == "D" {
        (Some(rest), None)
    } else if status.starts_with(['R', 'C']) {
        let (old_path, new_path) = split_byte(rest, b'\t')?;
        (Some(old_path), Some(new_path))
    } else {
        (None, Some(rest))
    };
    Some(RawEntry {
        mode,
        src_oid,
        oid,
        src,
        dst,
    })
}

fn parse_commit_oid(line: &[u8]) -> Option<&str> {
    let (oid, tail) = split_byte(line, b' ').unwrap_or((line, b""));
    let is_hex = |b: &u8| matches!(b, b'0'..=b'9' | b'a'..=b'f');
    let hex = matches!(oid.len(), 40 | 64) && oid.iter().all(is_hex);
    let ok = hex && (tail.is_empty() || tail.starts_with(b"(from "));
    ok.then(|| std::str::from_utf8(oid).ok())?
}

fn parse_hunk_start(line: &[u8]) -> Option<usize> {
    let r = line.strip_prefix(b"@@ ")?;
    let end = r.windows(3).position(|w| w == b" @@")?;
    let after = std::str::from_utf8(&r[..end]).ok()?.split_once(" +")?.1;
    after.split([',', ' ']).next()?.parse().ok()
}

fn parse_host(auth: &str, port: bool) -> Option<&str> {
    let hp = auth.rsplit_once('@').map_or(auth, |(_, h)| h);
    let bad = |b: u8| b.is_ascii_whitespace() || matches!(b, b'?' | b'#');
    let dig = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    if hp.is_empty() || hp.bytes().any(bad) {
        return None;
    }
    let h = if let Some(rest) = hp.strip_prefix('[') {
        let (addr, tail) = rest.split_once(']')?;
        let t_ok = tail.is_empty() || (port && tail.strip_prefix(':').is_some_and(dig));
        (!addr.is_empty() && t_ok).then_some(&hp[..=addr.len() + 1])?
    } else if let Some((h, p)) = hp.rsplit_once(':') {
        (port && dig(p)).then_some(h)?
    } else {
        hp
    };
    (!h.is_empty()).then_some(h)
}

fn parse_remote_url(raw: &str) -> Remote<'_> {
    let t = raw.trim().trim_end_matches('/');
    let schemes = [
        "http", "https", "ssh", "git", "git+ssh", "ssh+git", "ftp", "ftps",
    ];
    let net = |s: &str| schemes.iter().any(|x| s.eq_ignore_ascii_case(x));
    let scp = |h: &str, r: &str| {
        h.len() > 1 && !h.contains(['/', '\\']) && !r.is_empty() && !r.starts_with(':')
    };
    let (host, path, local) = match t.split_once("://") {
        Some((s, r)) if s.eq_ignore_ascii_case("file") => (None, r, true),
        Some((s, r)) if net(s) => {
            let (a, p) = r.split_once('/').unwrap_or((r, ""));
            (parse_host(a, true), p, false)
        }
        Some(_) => return (None, Vec::new(), None, false),
        None if !t.starts_with(['/', '.']) && t.contains(':') => match t.split_once(':') {
            Some((h, r)) if scp(h, r) => (parse_host(h, false), r, false),
            _ if t.contains("::") => return (None, Vec::new(), None, false),
            _ => (None, t, true),
        },
        None => (None, t, true),
    };
    let mut orgs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    let dirty = path.contains(['?', '#']) || orgs.iter().any(|&s| s == "." || s == "..");
    let pop = orgs.pop().map(|s| s.strip_suffix(".git").unwrap_or(s));
    let repo = pop.filter(|s| !s.is_empty());
    let host = (!dirty && repo.is_some()).then_some(host).flatten();
    (host, orgs, repo, local)
}

fn github_slug<'a>((host, orgs, repo, local): &Remote<'a>) -> Option<String> {
    if *local || orgs.len() != 1 {
        return None;
    }
    let h = (*host)?;
    let r = (*repo)?;
    if !h.eq_ignore_ascii_case(DEFAULT_PUSH_HOST) {
        return None;
    }
    Some(format!("{}/{r}", orgs[0]))
}

fn query_gh_visibility(slug: &str) -> Result<String, String> {
    let mut cmd = Command::new("gh");
    cmd.args(["repo", "view", slug, "--json", "visibility"])
        .stdin(Stdio::null())
        .env("GH_PROMPT_DISABLED", "1")
        .env("NO_COLOR", "1")
        .env_remove("MIMALLOC_PURGE_DELAY");
    let out = cmd
        .output()
        .map_err(|e| format!("failed to run `gh repo view`: {e}"))?;
    if !out.status.success() {
        let err_s = String::from_utf8_lossy(&out.stderr);
        let out_s = String::from_utf8_lossy(&out.stdout);
        let (_, diag) = format_cmd_failure(&err_s, &out_s, "gh repo view failed");
        return Err(format!(
            "`gh repo view {slug}` rc={}: {diag}",
            exit_status_code(out.status)
        ));
    }
    let val: serde_json::Value = serde_json::from_slice(&out.stdout)
        .map_err(|e| format!("invalid JSON from `gh repo view`: {e}"))?;
    val.get("visibility")
        .and_then(serde_json::Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| "missing `visibility` field in `gh repo view` JSON".to_string())
}

fn verify_remote_visibility_with<F>(
    url: &str,
    parsed: &Remote<'_>,
    errs: &mut Vec<Failure>,
    query: &F,
) where
    F: Fn(&str) -> Result<String, String>,
{
    let Some(slug) = github_slug(parsed) else {
        errs.push(
            err(
                "PRIVATE_REPO_VISIBILITY_FAILED",
                "cannot verify PRIVATE visibility for non-GitHub or malformed remote URL",
                url,
            )
            .with_next("push to a verified PRIVATE GitHub remote URL (`git remote -v`)"),
        );
        return;
    };
    let next = format!(
        "verify `{slug}` is PRIVATE (`gh repo view {slug} --json visibility`) before pushing"
    );
    match query(&slug) {
        Ok(vis) if vis.eq_ignore_ascii_case("PRIVATE") => {}
        Ok(vis) => {
            errs.push(
                err(
                    "PRIVATE_REPO_VISIBILITY_FAILED",
                    format!("remote `{slug}` visibility is `{vis}` (expected `PRIVATE`)"),
                    url,
                )
                .with_next(next),
            );
        }
        Err(why) => {
            errs.push(
                err(
                    "PRIVATE_REPO_VISIBILITY_FAILED",
                    format!("failed to verify PRIVATE visibility for `{slug}`: {why}"),
                    url,
                )
                .with_next(next),
            );
        }
    }
}

struct CommitMatchers {
    subject: Regex,
    dco: Regex,
}

static COMMIT_RE: LazyLock<CommitMatchers> = LazyLock::new(|| {
    let s = r"^(?:feat|fix|docs|style|refactor|perf|test|build|ci|chore|revert)(?:\([A-Za-z0-9._/@-]+\))?!?: [^ \t\r\n]";
    let d =
        r"^Signed-off-by: [^ \t\r\n<>][^\r\n<>]* <[^ \t\r\n<>@]+@[^ \t\r\n<>@]+\.[^ \t\r\n<>@]+>$";
    let (subject, dco) = (Regex::new(s).expect("re"), Regex::new(d).expect("re"));
    CommitMatchers { subject, dco }
});

struct DiffMatchers {
    home_path: BytesRegex,
    secrets: [(&'static str, BytesRegex); 6],
}

static DIFF_RE: LazyLock<DiffMatchers> = LazyLock::new(|| {
    let b = |p| {
        let mut r = BytesRegexBuilder::new(p);
        r.unicode(false).build().expect("re")
    };
    let sk = r"\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{20,}\b";
    DiffMatchers {
        home_path: b(r"(?:^|[^A-Za-z0-9_])/(?:home|Users)/[A-Za-z0-9._-]+"),
        secrets: [
            ("AWS key", r"\bAKIA[0-9A-Z]{16}\b"),
            ("GitHub token", r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
            ("GitHub PAT", r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
            ("PEM key", r"-----BEGIN (?:[A-Z0-9 -]+ )?PRIVATE KEY-----"),
            ("Slack token", r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
            ("sk- key", sk),
        ]
        .map(|(l, p)| (l, b(p))),
    }
});

#[cfg(test)]
mod tests {
    use super::*;

    fn test_git(dir: &Path, args: &[&str]) -> String {
        let mut cmd = Command::new("git");
        for kv in [
            "user.name=Jane Dev",
            "user.email=jane@example.org",
            "commit.gpgsign=false",
        ] {
            cmd.args(["-c", kv]);
        }
        cmd.arg("-C")
            .arg(dir)
            .args(args)
            .env("GIT_TERMINAL_PROMPT", "0");
        cmd.env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null");
        let out = cmd.output().expect("git");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "git {args:?}: {err}");
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    fn init_repo(dir: &Path) {
        fs::create_dir_all(dir).unwrap();
        test_git(dir, &["init", "-b", "main"]);
    }

    fn commit_file(repo: &Path, rel: &str, body: &str, msg: &str) -> String {
        let full = repo.join(rel);
        if let Some(p) = full.parent() {
            fs::create_dir_all(p).unwrap();
        }
        fs::write(&full, body).unwrap();
        test_git(repo, &["add", rel]);
        test_git(repo, &["commit", "--no-verify", "-m", msg]);
        test_git(repo, &["rev-parse", "HEAD"])
    }

    fn load_toml(repo: &Path, cfg: &Path, body: &str) -> Guard {
        fs::write(cfg, body).unwrap();
        Guard::load(repo.to_path_buf(), (Some(cfg), false), None, |_| None).unwrap()
    }

    fn push(g: &Guard, r: &str, u: &str, s: &str) -> Vec<Failure> {
        g.pre_push(r, u, s).unwrap()
    }

    fn has(errs: &[Failure], code: &str) {
        let matched: Vec<&Failure> = errs.iter().filter(|e| e.code == code).collect();
        assert!(!matched.is_empty(), "missing {code}: {errs:?}");
        assert!(
            matched
                .iter()
                .all(|e| e.next_cmd.as_deref().is_some_and(|n| !n.trim().is_empty())),
            "missing next_cmd for {code}: {matched:?}"
        );
    }

    fn lacks(errs: &[Failure], code: &str) {
        assert!(
            errs.iter().all(|e| e.code != code),
            "unexpected {code}: {errs:?}"
        );
    }

    fn assert_cfg_err(res: Result<Guard, CliError>, code: &str) {
        let e = res.err().expect("expected config error");
        assert_eq!((e.exit_code, e.failure.code.as_str()), (2, code));
    }

    #[test]
    fn zero_config_oss_defaults_allow_co_authored_and_upstream_push() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("example-repo");
        init_repo(&repo);
        let up = "https://github.com/upstream-org/example-repo.git";
        test_git(&repo, &["remote", "add", "upstream", up]);

        let oss = Guard::load(repo.clone(), (None, false), None, |_| None).unwrap();
        let msg = repo.join("COMMIT_EDITMSG");
        let ok = "feat(core): add parser\n\nCo-Authored-By: Pair <pair@example.org>\n\
                  Signed-off-by: José <j@example.org>\n";
        fs::write(&msg, ok).unwrap();
        assert!(oss.commit_msg(&msg, true).unwrap().is_empty());
        assert!(oss.pre_commit().unwrap().is_empty());
        assert!(push(&oss, "upstream", up, "").is_empty());

        fs::write(
            &msg,
            "bad subject\n\nCo-Authored-By: Pair <pair@example.org>\n",
        )
        .unwrap();
        let errs = oss.commit_msg(&msg, true).unwrap();
        has(&errs, "COMMIT_SUBJECT_INVALID");
        has(&errs, "COMMIT_MISSING_DCO");
        lacks(&errs, "COMMIT_FORBIDDEN_TRAILER");
        assert!(
            errs.iter()
                .any(|e| e.next_cmd.as_deref() == Some("git commit -s"))
        );

        let home = concat!("/ho", "me/alice/ws");
        let aws = concat!("AKIA", "0123456789ABCDEF");
        fs::write(
            &msg,
            format!("fix: leak {home} {aws}\n\nSigned-off-by: Jane Dev <jane@example.org>\n"),
        )
        .unwrap();
        let leak_errs = oss.commit_msg(&msg, true).unwrap();
        has(&leak_errs, "HOME_PATH_LEAK");
        has(&leak_errs, "SECRET_LEAK");
        assert_eq!(DIFF_RE.secrets.len(), 6);
    }

    #[test]
    fn config_precedence_require_fail_closed_and_schema_validation() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("example-repo");
        init_repo(&repo);

        let req_new = |k: &str| (k == "UP_GIT_GUARD_REQUIRED").then(|| OsString::from("1"));
        assert_cfg_err(
            Guard::load(repo.clone(), (None, false), None, req_new),
            "GUARD_CONFIG_REQUIRED",
        );
        let req_old = |k: &str| (k == "UP_REQUIRE_GUARD_CONFIG").then(|| OsString::from("true"));
        assert_cfg_err(
            Guard::load(repo.clone(), (None, false), None, req_old),
            "GUARD_CONFIG_REQUIRED",
        );
        assert_cfg_err(
            Guard::load(repo.clone(), (None, true), None, |_| None),
            "GUARD_CONFIG_REQUIRED",
        );

        let missing = tmp.path().join("missing.toml");
        assert_cfg_err(
            Guard::load(repo.clone(), (Some(&missing), false), None, |_| None),
            "GIT_GUARD_CONFIG",
        );
        let missing_os = missing.into_os_string();
        let env_missing = move |k: &str| match k {
            "UP_GIT_GUARD_REQUIRED" => Some(OsString::from("1")),
            "UP_GIT_GUARD_CONFIG" => Some(missing_os.clone()),
            _ => None,
        };
        assert_cfg_err(
            Guard::load(repo.clone(), (None, false), None, env_missing),
            "GUARD_CONFIG_REQUIRED",
        );

        let cli_cfg = tmp.path().join("cli.toml");
        let env_cfg = tmp.path().join("env.toml");
        fs::write(&cli_cfg, "allowed_push_orgs = [\"cli-org\"]\n").unwrap();
        fs::write(&env_cfg, "allowed_push_orgs = [\"env-org\"]\n").unwrap();
        let env_os = env_cfg.into_os_string();
        let prec = Guard::load(repo.clone(), (Some(&cli_cfg), false), None, move |k| {
            (k == "UP_GIT_GUARD_CONFIG").then(|| env_os.clone())
        })
        .unwrap();
        assert!(push(&prec, "origin", "git@github.com:cli-org/r.git", "").is_empty());
        has(
            &push(&prec, "origin", "git@github.com:env-org/r.git", ""),
            "FORBIDDEN_PUSH_TARGET",
        );

        #[cfg(unix)]
        {
            let xdg = tmp.path().join("xdg");
            fs::create_dir_all(xdg.join("up")).unwrap();
            let dst = xdg.join("up/git-guard.toml");
            std::os::unix::fs::symlink(tmp.path().join("missing.toml"), &dst).unwrap();
            let os = xdg.into_os_string();
            let env = move |k: &str| (k == "XDG_CONFIG_HOME").then(|| os.clone());
            assert_cfg_err(
                Guard::load(repo.clone(), (None, false), None, env),
                "GIT_GUARD_CONFIG",
            );
        }

        let bad_cfg = tmp.path().join("bad.toml");
        for bad in [
            "unknown_key = true\n",
            "expected_dco = \"Jane Dev <jane@example.org>\"\n",
            "max_blob_bytes = 0\n",
            "private_repos = [\"my-private-ops\"]\n",
            "allowed_push_orgs = [\"my-fork\"]\nreadonly_repos = [\"ops\"]\nprivate_repos = [\"ops\"]\n",
        ] {
            fs::write(&bad_cfg, bad).unwrap();
            assert_cfg_err(
                Guard::load(repo.clone(), (Some(&bad_cfg), false), None, |_| None),
                "GIT_GUARD_CONFIG",
            );
        }

        let full = tmp.path().join("full.toml");
        let full_body = format!(
            "required_dco = \"Your Name <you@example.com>\"\n\
             forbidden_trailers = [\"Co-Authored-By:\"]\n\
             allowed_push_orgs = [\"my-fork\"]\n\
             forbidden_push_orgs = [\"upstream-org\"]\n\
             allowed_push_hosts = [\"github.com\"]\n\
             readonly_repos = [\"archived-repo-a\", \"archived-repo-b\"]\n\
             protected_paths = [\"frozen-mirror/upstream-spec\", \"sealed-tag-v1\"]\n\
             private_repos = [\"my-private-ops\"]\n\
             forbidden_patterns = [\"INTERNAL-ONLY-\", \"{ci}mixed-case\"]\n\
             max_blob_bytes = 5242880\n",
            ci = concat!("(?i", ")"),
        );
        let full_g = load_toml(&repo, &full, &full_body);
        assert_eq!(full_g.max_blob, 5_242_880);
        assert_eq!(full_g.forbidden_trailers.len(), 1);
        assert_eq!(full_g.readonly_repos.len(), 2);
        assert_eq!(full_g.private_repos.len(), 1);
        assert_eq!(full_g.cfg_forbidden.len(), 2);

        let env_org = |k: &str| (k == "UP_ALLOW_ORG").then(|| OsString::from("example-org"));
        let g = Guard::load(repo, (None, false), None, env_org).unwrap();
        has(
            &push(&g, "origin", "git@github.com:other-org/repo.git", ""),
            "FORBIDDEN_PUSH_TARGET",
        );
    }

    #[test]
    fn commit_msg_trailers_dco_scissors_and_repo_guards() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = tmp.path().join("guard.toml");
        let toml = "required_dco = \"Jane Dev <jane@example.org>\"\n\
                    forbidden_trailers = [\"Co-Authored-By:\", \"Reviewed-By\"]\n\
                    readonly_repos = [\"archived-example-repo\"]\n\
                    protected_paths = [\"frozen-mirror/sealed-spec\"]\n\
                    forbidden_patterns = [\"(?i-u)jane@example\\\\.org\", \"INTERNAL-TAG-\"]\n";

        let repo = tmp.path().join("example-repo");
        init_repo(&repo);
        let guard = load_toml(&repo, &cfg, toml);
        let msg = repo.join("COMMIT_EDITMSG");

        let ok = "# comment\nfeat(core): mention Co-Authored-By: in subject\n\n\
                  Signed-off-by: Jane Dev <jane@example.org>\n\
                  # ------ >8 ------\nCo-Authored-By: Ignored <b@example.org>\nINTERNAL-TAG-1\n";
        fs::write(&msg, ok).unwrap();
        assert!(guard.commit_msg(&msg, true).unwrap().is_empty());

        let xs = "x".repeat(70);
        fs::write(
            &msg,
            format!("feat: {xs}\n\nSigned-off-by: Jane Dev <jane@example.org>\n"),
        )
        .unwrap();
        has(
            &guard.commit_msg(&msg, true).unwrap(),
            "COMMIT_SUBJECT_INVALID",
        );

        let home = concat!("/ho", "me/alice/ws");
        let bad = format!(
            "fix: leak jane@example.org {home}\n\n\
             cO-aUtHoReD-bY: Bot <b@example.org>\n\
             Reviewed-By : Reviewer <r@example.org>\n\
             Signed-off-by: Bob <b@example.org>\n"
        );
        fs::write(&msg, bad).unwrap();
        let errs = guard.commit_msg(&msg, true).unwrap();
        has(&errs, "COMMIT_DCO_MISMATCH");
        has(&errs, "COMMIT_FORBIDDEN_TRAILER");
        has(&errs, "FORBIDDEN_PATTERN_LEAK");
        has(&errs, "HOME_PATH_LEAK");

        let dco_env =
            |k: &str| (k == "UP_DCO_SIGNER").then(|| OsString::from("Jane Dev <jane@example.org>"));
        let g_dco = Guard::load(repo.clone(), (None, false), None, dco_env).unwrap();
        fs::write(&msg, "feat: ok\n\nSigned-off-by: Other <o@example.org>\n").unwrap();
        has(
            &g_dco.commit_msg(&msg, true).unwrap(),
            "COMMIT_DCO_MISMATCH",
        );

        let ro_repo = tmp.path().join("archived-example-repo");
        init_repo(&ro_repo);
        let ro_msg = ro_repo.join("COMMIT_EDITMSG");
        fs::write(
            &ro_msg,
            "feat: touch\n\nSigned-off-by: Jane Dev <jane@example.org>\n",
        )
        .unwrap();
        has(
            &load_toml(&ro_repo, &cfg, toml)
                .commit_msg(&ro_msg, true)
                .unwrap(),
            "READONLY_REPO_FORBIDDEN",
        );

        let prot_repo = tmp.path().join("frozen-mirror/sealed-spec");
        init_repo(&prot_repo);
        let prot_msg = prot_repo.join("COMMIT_EDITMSG");
        fs::write(
            &prot_msg,
            "feat: touch\n\nSigned-off-by: Jane Dev <jane@example.org>\n",
        )
        .unwrap();
        has(
            &load_toml(&prot_repo, &cfg, toml)
                .commit_msg(&prot_msg, true)
                .unwrap(),
            "PROTECTED_PATH_FORBIDDEN",
        );
    }

    #[test]
    fn commit_msg_no_strip_catches_leaks_and_trailers_after_scissors() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = tmp.path().join("guard.toml");
        let toml = "required_dco = \"Jane Dev <jane@example.org>\"\n\
                    forbidden_trailers = [\"Co-Authored-By:\"]\n\
                    forbidden_patterns = [\"INTERNAL-TAG-\"]\n";

        let repo = tmp.path().join("example-repo");
        init_repo(&repo);
        let guard = load_toml(&repo, &cfg, toml);
        let msg = repo.join("COMMIT_EDITMSG");
        let aws = concat!("AKIA", "0123456789ABCDEF");
        let body = format!(
            "feat(core): add parser\n\n\
             Signed-off-by: Jane Dev <jane@example.org>\n\
             # ------------------------ >8 ------------------------\n\
             Co-Authored-By: Hidden <bot@example.org>\n\
             INTERNAL-TAG-42\n\
             {aws}\n"
        );
        fs::write(&msg, body).unwrap();

        assert!(guard.commit_msg(&msg, true).unwrap().is_empty());

        let errs = guard.commit_msg(&msg, false).unwrap();
        has(&errs, "COMMIT_FORBIDDEN_TRAILER");
        has(&errs, "FORBIDDEN_PATTERN_LEAK");
        has(&errs, "SECRET_LEAK");

        let ctx = Ctx::new(repo.clone(), false);
        let interactive_out = run_with(
            &GitHookArgs {
                config: Some(cfg.clone()),
                require_config: false,
                deny_file: None,
                command: GitHookCommand::CommitMsg {
                    no_strip: false,
                    file: msg.clone(),
                },
            },
            &ctx,
            |_| None,
        )
        .unwrap();
        assert!(interactive_out.ok && interactive_out.exit_code == 0);

        let ci_out = run_with(
            &GitHookArgs {
                config: Some(cfg),
                require_config: false,
                deny_file: None,
                command: GitHookCommand::CommitMsg {
                    no_strip: true,
                    file: msg,
                },
            },
            &ctx,
            |_| None,
        )
        .unwrap();
        assert!(!ci_out.ok && ci_out.exit_code == 1);
        has(&ci_out.errors, "COMMIT_FORBIDDEN_TRAILER");
        has(&ci_out.errors, "FORBIDDEN_PATTERN_LEAK");
        has(&ci_out.errors, "SECRET_LEAK");
    }

    #[test]
    fn pre_commit_secrets_home_blob_cap_forbidden_remote_and_dangling_symlink() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = tmp.path().join("guard.toml");
        let toml = "forbidden_push_orgs = [\"upstream-org\"]\n\
                    readonly_repos = [\"archived-example-repo\"]\n\
                    protected_paths = [\"frozen-mirror/sealed-spec\"]\n\
                    forbidden_patterns = [\"INTERNAL-SECRET-\"]\n";

        let ro = tmp.path().join("archived-example-repo");
        init_repo(&ro);
        has(
            &load_toml(&ro, &cfg, toml).pre_commit().unwrap(),
            "READONLY_REPO_FORBIDDEN",
        );

        let prot = tmp.path().join("frozen-mirror/sealed-spec");
        init_repo(&prot);
        has(
            &load_toml(&prot, &cfg, toml).pre_commit().unwrap(),
            "PROTECTED_PATH_FORBIDDEN",
        );

        let repo = tmp.path().join("example-repo");
        init_repo(&repo);
        let up = "https://github.com/upstream-org/example-repo.git";
        test_git(&repo, &["remote", "add", "mirror", up]);
        let guard = load_toml(&repo, &cfg, toml);
        let rem_errs = guard.pre_commit().unwrap();
        has(&rem_errs, "FORBIDDEN_REMOTE_PUSH_ENABLED");
        assert!(
            rem_errs
                .iter()
                .any(|e| e.next_cmd.as_deref() == Some("git remote set-url --push mirror DISABLED"))
        );
        test_git(&repo, &["config", "--add", "remote.mirror.pushurl", up]);
        test_git(
            &repo,
            &["config", "--add", "remote.mirror.pushurl", "DISABLED"],
        );
        let multi_errs = guard.pre_commit().unwrap();
        has(&multi_errs, "FORBIDDEN_REMOTE_PUSH_ENABLED");
        assert!(multi_errs.iter().any(|e| {
            e.next_cmd.as_deref() == Some("git config --replace-all remote.mirror.pushurl DISABLED")
        }));
        test_git(&repo, &["config", "--unset-all", "remote.mirror.pushurl"]);
        test_git(
            &repo,
            &["remote", "set-url", "--push", "mirror", "DISABLED"],
        );
        assert!(guard.pre_commit().unwrap().is_empty());

        let pem = concat!("-----BEGIN ", "RSA PRIVATE KEY-----");
        let pat = concat!("github_pat_", "a1b2c3d4e5f6g7h8i9j0k1l2");
        let aws = concat!("AKIA", "0123456789ABCDEF");
        let home = concat!("/ho", "me/alice/ws");
        let mac = concat!("/Us", "ers/bob/src");
        let body = format!("{pem}\n{pat}\n{aws}\n{home}\n{mac}\nINTERNAL-SECRET-1\n");
        fs::write(repo.join("leak.txt"), body).unwrap();
        fs::write(repo.join("INTERNAL-SECRET-name.bin"), b"\x00\x01").unwrap();
        fs::write(repo.join("big.bin"), vec![0u8; 5 * 1024 * 1024 + 1]).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink("missing-target.txt", repo.join("broken_link")).unwrap();
        test_git(&repo, &["add", "."]);

        let errs = guard.pre_commit().unwrap();
        for c in [
            "BLOB_TOO_LARGE",
            "SECRET_LEAK",
            "HOME_PATH_LEAK",
            "FORBIDDEN_PATTERN_LEAK",
        ] {
            has(&errs, c);
        }
        assert!(
            errs.iter()
                .any(|e| e.location.as_deref() == Some("INTERNAL-SECRET-name.bin"))
        );
        #[cfg(unix)]
        has(&errs, "DANGLING_SYMLINK");
        assert!(
            !errs
                .iter()
                .any(|e| e.message.contains(aws) || e.message.contains(pat))
        );
    }

    #[test]
    fn pre_push_orgs_hosts_protected_outgoing_blobs_and_merge_delta() {
        let tmp = tempfile::tempdir().unwrap();
        let bare_dir = tmp.path().join("origin.git");
        fs::create_dir_all(&bare_dir).unwrap();
        test_git(&bare_dir, &["init", "--bare"]);
        let bare = bare_dir.to_str().unwrap().to_string();

        let repo = tmp.path().join("example-repo");
        init_repo(&repo);
        test_git(&repo, &["remote", "add", "origin", &bare]);
        let cfg = tmp.path().join("guard.toml");
        let toml = "required_dco = \"Jane Dev <jane@example.org>\"\n\
                    allowed_push_orgs = [\"example-org\"]\n\
                    forbidden_push_orgs = [\"upstream-org\", \"blocked-vendor\"]\n\
                    readonly_repos = [\"archived-example-repo\"]\n\
                    protected_paths = [\"sealed-tag-v1\"]\n\
                    forbidden_patterns = [\"(?i-u)jane@example\\\\.org\", \"PRIVATE-TOKEN-\"]\n";
        let g = load_toml(&repo, &cfg, toml);

        for ok in [
            "git@github.com:example-org/example-repo.git",
            "ssh://git@github.com:22/example-org/example-repo.git",
            "https://github.com/example-org/example-repo.git",
        ] {
            assert!(push(&g, "origin", ok, "").is_empty(), "failed for {ok}");
        }
        for bad_u in [
            "https://github.com/upstream-org/example-repo.git",
            "git@github.com:blocked-vendor/example-repo.git",
            "git@github.com:other-org/example-repo.git",
            "git@evil.example:example-org/example-repo.git",
            "https://github.com@evil.example/example-org/example-repo.git",
            "https://github.com/example-org/sub/example-repo.git",
            "helper::https://github.com/example-org/example-repo.git",
            "ext::sh -c echo",
        ] {
            has(&push(&g, "origin", bad_u, ""), "FORBIDDEN_PUSH_TARGET");
        }
        has(
            &push(
                &g,
                "origin",
                "git@github.com:example-org/archived-example-repo.git",
                "",
            ),
            "READONLY_REPO_FORBIDDEN",
        );

        let corp_cfg = tmp.path().join("corp.toml");
        let corp = load_toml(
            &repo,
            &corp_cfg,
            "allowed_push_orgs = [\"example-org\"]\nallowed_push_hosts = [\"git.corp.example\"]\n",
        );
        assert!(
            push(
                &corp,
                "origin",
                "git@git.corp.example:example-org/r.git",
                ""
            )
            .is_empty()
        );
        has(
            &push(&corp, "origin", "git@github.com:example-org/r.git", ""),
            "FORBIDDEN_PUSH_TARGET",
        );

        let pem = concat!("-----BEGIN ", "RSA PRIVATE KEY-----\n");
        let base = commit_file(&repo, "legacy.txt", pem, "legacy commit without dco");
        test_git(&repo, &["push", "origin", "HEAD:refs/heads/main"]);

        let ok_msg = "feat: clean change\n\nSigned-off-by: Jane Dev <jane@example.org>";
        let clean = commit_file(&repo, "clean.txt", "ok\n", ok_msg);
        let ok_in = format!("refs/heads/main {clean} refs/heads/main {base}\n");
        assert!(push(&g, "origin", &bare, &ok_in).is_empty());

        let z = "0".repeat(40);
        let up_in = format!("refs/heads/main {clean} refs/heads/sealed-tag-v1 {z}\n");
        let del_in = format!("(delete) {z} refs/heads/sealed-tag-v1 {clean}\n");
        has(
            &push(&g, "origin", &bare, &up_in),
            "PROTECTED_PATH_FORBIDDEN",
        );
        has(
            &push(&g, "origin", &bare, &del_in),
            "PROTECTED_PATH_FORBIDDEN",
        );

        let sk = concat!("sk-", "live-1234567890abcdef1234567890\n");
        let bad = commit_file(&repo, "PRIVATE-TOKEN-file.txt", sk, "bad PRIVATE-TOKEN-1");
        let bad_in = format!("refs/heads/main {bad} refs/heads/main {base}\n");
        let errs = push(&g, "origin", &bare, &bad_in);
        has(&errs, "COMMIT_SUBJECT_INVALID");
        has(&errs, "SECRET_LEAK");
        has(&errs, "FORBIDDEN_PATTERN_LEAK");
        assert!(
            errs.iter()
                .any(|e| e.next_cmd.as_deref() == Some("git rebase --signoff <base>"))
        );

        test_git(&repo, &["reset", "--hard", &clean]);
        fs::write(repo.join("huge.bin"), vec![0u8; 5 * 1024 * 1024 + 1]).unwrap();
        test_git(&repo, &["add", "huge.bin"]);
        test_git(&repo, &["commit", "--no-verify", "-m", ok_msg]);
        let big_sha = test_git(&repo, &["rev-parse", "HEAD"]);
        let big_in = format!("refs/heads/main {big_sha} refs/heads/main {base}\n");
        has(&push(&g, "origin", &bare, &big_in), "BLOB_TOO_LARGE");

        test_git(&repo, &["reset", "--hard", &clean]);
        test_git(&repo, &["checkout", "-b", "side"]);
        commit_file(&repo, "side.txt", "from side\n", ok_msg);
        test_git(&repo, &["checkout", "main"]);
        commit_file(&repo, "main.txt", "from main\n", ok_msg);
        test_git(&repo, &["merge", "--no-commit", "--no-ff", "side"]);
        let aws = concat!("AKIA", "0123456789ABCDEF");
        fs::write(repo.join("clean.txt"), format!("ok\n{aws}\n")).unwrap();
        test_git(&repo, &["add", "clean.txt"]);
        let m_msg = "chore: merge side\n\nSigned-off-by: Jane Dev <jane@example.org>";
        test_git(&repo, &["commit", "--no-verify", "-m", m_msg]);
        let m_sha = test_git(&repo, &["rev-parse", "HEAD"]);
        let m_in = format!("refs/heads/main {m_sha} refs/heads/main {base}\n");
        let m_errs = push(&g, "origin", &bare, &m_in);
        has(&m_errs, "SECRET_LEAK");
        let want = format!("{}:clean.txt:2", &m_sha[..12]);
        assert!(
            m_errs
                .iter()
                .any(|e| e.location.as_deref() == Some(want.as_str()))
        );
    }

    #[test]
    fn private_repos_strict_and_exemption_and_broad_or_push_block() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = tmp.path().join("guard.toml");
        let deny = tmp.path().join("deny.txt");
        fs::write(&deny, "# extra deny\nDENY-FILE-TOKEN\n").unwrap();
        let toml = "required_dco = \"Jane Dev <jane@example.org>\"\n\
                    forbidden_trailers = [\"Co-Authored-By:\"]\n\
                    allowed_push_orgs = [\"example-org\"]\n\
                    forbidden_push_orgs = [\"upstream-org\"]\n\
                    protected_paths = [\"sealed-ref\"]\n\
                    private_repos = [\"my-private-ops\"]\n\
                    forbidden_patterns = [\"INTERNAL-GOV-TOKEN\"]\n\
                    max_blob_bytes = 1024\n";
        fs::write(&cfg, toml).unwrap();

        let priv_url = "git@github.com:example-org/my-private-ops.git";
        let ops = tmp.path().join("ops-checkout");
        init_repo(&ops);
        test_git(&ops, &["remote", "add", "origin", priv_url]);
        let g = Guard::load(ops.clone(), (Some(&cfg), false), Some(&deny), |_| None).unwrap();

        let msg = ops.join("COMMIT_EDITMSG");
        fs::write(
            &msg,
            "docs: record INTERNAL-GOV-TOKEN\n\nSigned-off-by: Jane Dev <jane@example.org>\n",
        )
        .unwrap();
        assert!(g.commit_msg(&msg, true).unwrap().is_empty());

        fs::write(
            &msg,
            "docs: leak DENY-FILE-TOKEN\n\nCo-Authored-By: Bot <b@example.org>\n\
             Signed-off-by: Other <o@example.org>\n",
        )
        .unwrap();
        let msg_errs = g.commit_msg(&msg, true).unwrap();
        has(&msg_errs, "FORBIDDEN_PATTERN_LEAK");
        has(&msg_errs, "COMMIT_FORBIDDEN_TRAILER");
        has(&msg_errs, "COMMIT_DCO_MISMATCH");

        fs::write(ops.join("gov.txt"), "INTERNAL-GOV-TOKEN\n").unwrap();
        test_git(&ops, &["add", "gov.txt"]);
        assert!(g.pre_commit().unwrap().is_empty());

        let home = concat!("/ho", "me/alice/ws");
        let aws = concat!("AKIA", "0123456789ABCDEF");
        fs::write(
            ops.join("bad.txt"),
            format!("DENY-FILE-TOKEN\n{home}\n{aws}\n"),
        )
        .unwrap();
        fs::write(ops.join("over.bin"), vec![b'a'; 1025]).unwrap();
        test_git(&ops, &["add", "bad.txt", "over.bin"]);
        let pc_errs = g.pre_commit().unwrap();
        has(&pc_errs, "FORBIDDEN_PATTERN_LEAK");
        has(&pc_errs, "HOME_PATH_LEAK");
        has(&pc_errs, "SECRET_LEAK");
        has(&pc_errs, "BLOB_TOO_LARGE");
        test_git(&ops, &["rm", "--cached", "-f", "bad.txt", "over.bin"]);
        fs::remove_file(ops.join("bad.txt")).unwrap();
        fs::remove_file(ops.join("over.bin")).unwrap();

        let ok_msg = "docs: add INTERNAL-GOV-TOKEN\n\nSigned-off-by: Jane Dev <jane@example.org>";
        let sha = commit_file(&ops, "gov.txt", "INTERNAL-GOV-TOKEN\n", ok_msg);
        let z = "0".repeat(40);
        let push_in = format!("refs/heads/main {sha} refs/heads/main {z}\n");
        assert!(push(&g, "origin", priv_url, &push_in).is_empty());

        for bad_target in [
            "git@github.com:example-org/public-repo.git",
            "git@evil.example:example-org/my-private-ops.git",
            "file:///tmp/my-private-ops.git",
            "/tmp/local-backup.git",
        ] {
            let e = push(&g, "origin", bad_target, &push_in);
            has(&e, "PRIVATE_REPO_PUSH_MISMATCH");
            has(&e, "FORBIDDEN_PATTERN_LEAK");
        }

        test_git(
            &ops,
            &[
                "config",
                "--add",
                "remote.origin.url",
                "git@github.com:example-org/public-repo.git",
            ],
        );
        fs::write(
            &msg,
            "docs: mixed origin INTERNAL-GOV-TOKEN\n\nSigned-off-by: Jane Dev <jane@example.org>\n",
        )
        .unwrap();
        has(&g.commit_msg(&msg, true).unwrap(), "FORBIDDEN_PATTERN_LEAK");

        let no_origin = tmp.path().join("my-private-ops");
        init_repo(&no_origin);
        let g2 = Guard::load(no_origin.clone(), (Some(&cfg), false), None, |_| None).unwrap();
        let m2 = no_origin.join("COMMIT_EDITMSG");
        fs::write(
            &m2,
            "docs: INTERNAL-GOV-TOKEN\n\nSigned-off-by: Jane Dev <jane@example.org>\n",
        )
        .unwrap();
        has(&g2.commit_msg(&m2, true).unwrap(), "FORBIDDEN_PATTERN_LEAK");
        has(
            &push(
                &g2,
                "origin",
                "git@github.com:example-org/public-repo.git",
                "",
            ),
            "PRIVATE_REPO_PUSH_MISMATCH",
        );
        has(
            &push(&g2, "origin", "file:///tmp/my-private-ops.git", ""),
            "PRIVATE_REPO_PUSH_MISMATCH",
        );
    }

    #[test]
    fn git_spawn_failure_names_missing_binary() {
        let mut cmd_out = Command::new("up-nonexistent-git-probe");
        let err_out = run_git_cmd(&mut cmd_out, None).unwrap_err();
        assert_eq!(err_out.exit_code, 2);
        assert_eq!(err_out.failure.code, "IO_ERROR");
        assert!(err_out.failure.message.contains("up-nonexistent-git-probe"));

        let mut cmd_in = Command::new("up-nonexistent-git-probe-stdin");
        let err_in = run_git_cmd(&mut cmd_in, Some(b"data")).unwrap_err();
        assert_eq!(err_in.exit_code, 2);
        assert_eq!(err_in.failure.code, "IO_ERROR");
        assert!(
            err_in
                .failure
                .message
                .contains("up-nonexistent-git-probe-stdin")
        );
    }

    #[test]
    fn commit_msg_rejects_dco_in_prose_body_and_accepts_trailing_trailer_block() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("example-repo");
        init_repo(&repo);
        let cfg = tmp.path().join("guard.toml");
        let toml = "required_dco = \"Your Name <you@example.com>\"\n\
                    forbidden_trailers = [\"Co-Authored-By:\"]\n";
        let guard = load_toml(&repo, &cfg, toml);
        let msg = repo.join("COMMIT_EDITMSG");

        // Mid-body prose example must NOT satisfy DCO.
        let prose_mid = "docs: illustrate sign-off syntax\n\n\
            Example from our contributing guide\n\
            Signed-off-by: Your Name <you@example.com>\n\n\
            Add this to the docs.\n";
        fs::write(&msg, prose_mid).unwrap();
        has(
            &guard.commit_msg(&msg, false).unwrap(),
            "COMMIT_MISSING_DCO",
        );

        // Prose line mixed into the final paragraph with Signed-off-by is not a valid trailer block.
        let prose_tail = "docs: illustrate sign-off syntax\n\n\
            Example from our contributing guide\n\
            Signed-off-by: Your Name <you@example.com>\n";
        fs::write(&msg, prose_tail).unwrap();
        has(
            &guard.commit_msg(&msg, false).unwrap(),
            "COMMIT_MISSING_DCO",
        );

        // Signed-off-by directly on line 2 with no blank line after subject is not a trailer block.
        let no_blank = "docs: illustrate sign-off syntax\n\
            Signed-off-by: Your Name <you@example.com>\n";
        fs::write(&msg, no_blank).unwrap();
        has(
            &guard.commit_msg(&msg, false).unwrap(),
            "COMMIT_MISSING_DCO",
        );

        // Moving Signed-off-by into its own trailing trailer paragraph passes cleanly.
        let valid_trailer = "docs: illustrate sign-off syntax\n\n\
            Example from our contributing guide.\n\n\
            Signed-off-by: Your Name <you@example.com>\n";
        fs::write(&msg, valid_trailer).unwrap();
        assert!(guard.commit_msg(&msg, false).unwrap().is_empty());

        // Forbidden trailer in body is still caught even when trailing DCO trailer is valid.
        let body_coauthor = "docs: illustrate sign-off syntax\n\n\
            Co-Authored-By: Bot <bot@example.com>\n\n\
            Signed-off-by: Your Name <you@example.com>\n";
        fs::write(&msg, body_coauthor).unwrap();
        let errs = guard.commit_msg(&msg, false).unwrap();
        has(&errs, "COMMIT_FORBIDDEN_TRAILER");
        lacks(&errs, "COMMIT_MISSING_DCO");
    }

    #[test]
    fn pre_push_blocks_protected_path_deletion_and_rename_but_allows_unprotected_deletion() {
        let tmp = tempfile::tempdir().unwrap();
        let bare_dir = tmp.path().join("origin.git");
        fs::create_dir_all(&bare_dir).unwrap();
        test_git(&bare_dir, &["init", "--bare"]);
        let bare = bare_dir.to_str().unwrap().to_string();

        let repo = tmp.path().join("example-repo");
        init_repo(&repo);
        test_git(&repo, &["remote", "add", "origin", &bare]);
        let cfg = tmp.path().join("guard.toml");
        let toml = "required_dco = \"Jane Dev <jane@example.org>\"\n\
                    protected_paths = [\"bin/check-proofs\"]\n";
        let g = load_toml(&repo, &cfg, toml);

        let ok_msg = "chore: seed files\n\nSigned-off-by: Jane Dev <jane@example.org>";
        fs::create_dir_all(repo.join("bin")).unwrap();
        fs::write(repo.join("bin/check-proofs"), "#!/bin/sh\n").unwrap();
        fs::write(repo.join("notes.txt"), "hello\n").unwrap();
        test_git(&repo, &["add", "."]);
        test_git(&repo, &["commit", "--no-verify", "-m", ok_msg]);
        let base = test_git(&repo, &["rev-parse", "HEAD"]);
        test_git(&repo, &["push", "origin", "HEAD:refs/heads/main"]);

        // Deleting a protected path must fail pre-push with PROTECTED_PATH_FORBIDDEN.
        test_git(&repo, &["rm", "bin/check-proofs"]);
        let del_prot_msg = "chore: remove script\n\nSigned-off-by: Jane Dev <jane@example.org>";
        test_git(&repo, &["commit", "--no-verify", "-m", del_prot_msg]);
        let del_prot_sha = test_git(&repo, &["rev-parse", "HEAD"]);
        let del_prot_in = format!("refs/heads/main {del_prot_sha} refs/heads/main {base}\n");
        let del_prot_errs = push(&g, "origin", &bare, &del_prot_in);
        has(&del_prot_errs, "PROTECTED_PATH_FORBIDDEN");
        assert!(del_prot_errs.iter().any(|e| {
            e.location
                .as_deref()
                .is_some_and(|l| l.ends_with(":bin/check-proofs"))
        }));

        // Renaming a protected path (old path -> unprotected destination) must also fail.
        let rename_diff = b"0123456789abcdef0123456789abcdef01234567\n\
            :100644 100644 aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb R100\tbin/check-proofs\tbin/renamed.sh\n";
        let mut rename_errs = Vec::new();
        let _ = g.scan_diff(rename_diff, None, false, &mut rename_errs);
        has(&rename_errs, "PROTECTED_PATH_FORBIDDEN");

        // Deleting an unprotected file passes cleanly.
        test_git(&repo, &["reset", "--hard", &base]);
        test_git(&repo, &["rm", "notes.txt"]);
        let del_ok_msg = "chore: drop notes\n\nSigned-off-by: Jane Dev <jane@example.org>";
        test_git(&repo, &["commit", "--no-verify", "-m", del_ok_msg]);
        let del_ok_sha = test_git(&repo, &["rev-parse", "HEAD"]);
        let del_ok_in = format!("refs/heads/main {del_ok_sha} refs/heads/main {base}\n");
        assert!(push(&g, "origin", &bare, &del_ok_in).is_empty());
    }

    #[test]
    fn pre_push_new_branch_scans_other_remote_commits_but_excludes_target_and_disabled_upstream() {
        let tmp = tempfile::tempdir().unwrap();
        let upstream_bare = tmp.path().join("upstream.git");
        let origin_bare = tmp.path().join("origin.git");
        let priv_bare = tmp.path().join("priv.git");
        for bare in [&upstream_bare, &origin_bare, &priv_bare] {
            fs::create_dir_all(bare).unwrap();
            test_git(bare, &["init", "--bare"]);
        }
        let upstream_str = upstream_bare.to_str().unwrap().to_string();
        let origin_str = origin_bare.to_str().unwrap().to_string();
        let priv_str = priv_bare.to_str().unwrap().to_string();

        let repo = tmp.path().join("example-repo");
        init_repo(&repo);
        test_git(&repo, &["remote", "add", "upstream", &upstream_str]);
        test_git(&repo, &["remote", "add", "origin", &origin_str]);
        test_git(&repo, &["remote", "add", "priv", &priv_str]);

        // Seed upstream history (legacy commit without DCO), push once, then disable upstream push.
        let up_base = commit_file(&repo, "upstream.txt", "upstream\n", "legacy upstream base");
        test_git(&repo, &["push", "upstream", "HEAD:refs/heads/main"]);
        test_git(
            &repo,
            &["remote", "set-url", "--push", "upstream", "DISABLED"],
        );

        // Seed origin history (legacy commit without DCO) so refs/remotes/origin/main exists.
        let origin_base = commit_file(&repo, "origin.txt", "origin\n", "legacy origin base");
        test_git(&repo, &["push", "origin", "HEAD:refs/heads/main"]);

        // Create a leaky commit without DCO and push it to `priv` so refs/remotes/priv/main exists.
        let ghp = concat!("ghp_", "0123456789abcdefghij1234567890abcdef");
        let home = concat!("/ho", "me/alice/ws");
        let leaky = commit_file(
            &repo,
            "leak.txt",
            &format!("{ghp}\n{home}\n"),
            "wip leaky commit without dco",
        );
        test_git(&repo, &["push", "priv", "HEAD:refs/heads/main"]);

        let cfg = tmp.path().join("guard.toml");
        let toml = "required_dco = \"Jane Dev <jane@example.org>\"\n";
        let g = load_toml(&repo, &cfg, toml);
        let z = "0".repeat(40);

        // Pushing a new branch with `leaky` to `origin` must STILL scan and reject it.
        let leak_in = format!("refs/heads/new-leak {leaky} refs/heads/new-leak {z}\n");
        let leak_errs = push(&g, "origin", &origin_str, &leak_in);
        has(&leak_errs, "SECRET_LEAK");
        has(&leak_errs, "HOME_PATH_LEAK");
        has(&leak_errs, "COMMIT_MISSING_DCO");
        has(&leak_errs, "COMMIT_SUBJECT_INVALID");

        // A wildcard remote argument must never act as a glob to exclude other remotes.
        let glob_errs = push(&g, "*", &origin_str, &leak_in);
        has(&glob_errs, "SECRET_LEAK");
        has(&glob_errs, "COMMIT_MISSING_DCO");

        // New branch rooted on `origin/main` excludes legacy commits on `refs/remotes/origin/*`.
        let ok_msg = "feat: clean follow-up\n\nSigned-off-by: Jane Dev <jane@example.org>";
        test_git(&repo, &["checkout", "-b", "from-origin", &origin_base]);
        let clean_from_origin = commit_file(&repo, "clean_origin.txt", "ok\n", ok_msg);
        let origin_in =
            format!("refs/heads/from-origin {clean_from_origin} refs/heads/from-origin {z}\n");
        assert!(push(&g, "origin", &origin_str, &origin_in).is_empty());

        // New branch rooted on push-disabled `upstream/main` excludes `refs/remotes/upstream/*`.
        test_git(&repo, &["checkout", "-b", "from-upstream", &up_base]);
        let clean_from_up = commit_file(&repo, "clean_up.txt", "ok\n", ok_msg);
        let up_in =
            format!("refs/heads/from-upstream {clean_from_up} refs/heads/from-upstream {z}\n");
        assert!(push(&g, "origin", &origin_str, &up_in).is_empty());
    }

    #[test]
    fn pre_push_and_repo_guards_catch_git_ssh_and_ssh_git_schemes() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("example-repo");
        init_repo(&repo);

        // With ONLY forbidden_push_orgs configured, git+ssh:// and ssh+git:// must be caught.
        let forbid_cfg = tmp.path().join("forbid.toml");
        let forbid_only = load_toml(
            &repo,
            &forbid_cfg,
            "forbidden_push_orgs = [\"upstream-org\"]\n",
        );
        for bad_url in [
            "git+ssh://git@github.com/upstream-org/example-repo.git",
            "ssh+git://git@github.com:22/upstream-org/example-repo.git",
            "GIT+SSH://git@github.com/upstream-org/example-repo.git",
        ] {
            has(
                &push(&forbid_only, "origin", bad_url, ""),
                "FORBIDDEN_PUSH_TARGET",
            );
        }
        for ok_url in [
            "git+ssh://git@github.com/example-org/example-repo.git",
            "ssh+git://git@github.com/example-org/example-repo.git",
        ] {
            assert!(
                push(&forbid_only, "origin", ok_url, "").is_empty(),
                "unexpected failure for {ok_url}"
            );
        }

        // Repo-level FORBIDDEN_REMOTE_PUSH_ENABLED must also catch git+ssh:// and ssh+git://.
        test_git(
            &repo,
            &[
                "remote",
                "add",
                "up-a",
                "git+ssh://git@github.com/upstream-org/example-repo.git",
            ],
        );
        test_git(
            &repo,
            &[
                "remote",
                "add",
                "up-b",
                "ssh+git://git@github.com/upstream-org/example-repo.git",
            ],
        );
        let guard_errs = forbid_only.pre_commit().unwrap();
        has(&guard_errs, "FORBIDDEN_REMOTE_PUSH_ENABLED");
        assert!(
            guard_errs
                .iter()
                .any(|e| e.location.as_deref() == Some("remote.up-a.pushurl"))
        );
        assert!(
            guard_errs
                .iter()
                .any(|e| e.location.as_deref() == Some("remote.up-b.pushurl"))
        );
        test_git(&repo, &["remote", "set-url", "--push", "up-a", "DISABLED"]);
        test_git(&repo, &["remote", "set-url", "--push", "up-b", "DISABLED"]);
        assert!(forbid_only.pre_commit().unwrap().is_empty());

        // With allowed_push_orgs configured, allowed org passes and disallowed org/host fails.
        let allow_cfg = tmp.path().join("allow.toml");
        let allow_g = load_toml(
            &repo,
            &allow_cfg,
            "allowed_push_orgs = [\"example-org\"]\nforbidden_push_orgs = [\"upstream-org\"]\n",
        );
        for ok_url in [
            "git+ssh://git@github.com/example-org/example-repo.git",
            "ssh+git://git@github.com:22/example-org/example-repo.git",
        ] {
            assert!(
                push(&allow_g, "origin", ok_url, "").is_empty(),
                "unexpected failure for {ok_url}"
            );
        }
        for bad_url in [
            "git+ssh://git@github.com/other-org/example-repo.git",
            "ssh+git://git@evil.example/example-org/example-repo.git",
        ] {
            has(
                &push(&allow_g, "origin", bad_url, ""),
                "FORBIDDEN_PUSH_TARGET",
            );
        }
    }

    #[test]
    fn pre_push_scans_ref_names_annotated_tags_and_raw_blob_tags() {
        let tmp = tempfile::tempdir().unwrap();
        let bare_dir = tmp.path().join("origin.git");
        fs::create_dir_all(&bare_dir).unwrap();
        test_git(&bare_dir, &["init", "--bare"]);
        let bare = bare_dir.to_str().unwrap().to_string();

        let repo = tmp.path().join("example-repo");
        init_repo(&repo);
        test_git(&repo, &["remote", "add", "origin", &bare]);
        let cfg = tmp.path().join("guard.toml");
        let toml = "required_dco = \"Jane Dev <jane@example.org>\"\n\
                    forbidden_trailers = [\"Co-Authored-By:\"]\n\
                    forbidden_patterns = [\"INTERNAL-TAG-\", \"(?i-u)jane@example\\\\.org\"]\n\
                    forbidden_ref_patterns = [\"^refs/heads/wip/\"]\n\
                    max_blob_bytes = 1024\n";
        let g = load_toml(&repo, &cfg, toml);

        let ok_msg = "feat: init\n\nSigned-off-by: Jane Dev <jane@example.org>";
        let base = commit_file(&repo, "ok.txt", "clean\n", ok_msg);
        test_git(&repo, &["push", "origin", "HEAD:refs/heads/main"]);
        let z = "0".repeat(40);

        // Forbidden ref patterns and forbidden patterns inside branch/tag names are rejected.
        let wip_in = format!("refs/heads/wip/dev {base} refs/heads/wip/dev {z}\n");
        has(&push(&g, "origin", &bare, &wip_in), "FORBIDDEN_REF_NAME");
        // Deleting a remote forbidden ref (`git push origin --delete wip/dev`) is allowed.
        let del_wip_in = format!("(delete) {z} refs/heads/wip/dev {base}\n");
        assert!(
            push(&g, "origin", &bare, &del_wip_in).is_empty(),
            "deleting remote forbidden ref should be allowed"
        );
        let pat_ref_in =
            format!("refs/heads/INTERNAL-TAG-1 {base} refs/heads/INTERNAL-TAG-1 {z}\n");
        has(
            &push(&g, "origin", &bare, &pat_ref_in),
            "FORBIDDEN_PATTERN_LEAK",
        );

        // Clean annotated tag with DCO passes even when user email is in forbidden_patterns.
        test_git(
            &repo,
            &[
                "tag",
                "-a",
                "v1.0.0",
                "-m",
                "Release v1.0.0\n\nSigned-off-by: Jane Dev <jane@example.org>",
            ],
        );
        let ok_tag = test_git(&repo, &["rev-parse", "refs/tags/v1.0.0"]);
        let ok_tag_in = format!("refs/tags/v1.0.0 {ok_tag} refs/tags/v1.0.0 {z}\n");
        assert!(push(&g, "origin", &bare, &ok_tag_in).is_empty());

        // Leaky annotated tag message on an already-pushed commit is caught.
        let aws = concat!("AKIA", "0123456789ABCDEF");
        let home = concat!("/ho", "me/alice/ws");
        let bad_tag_msg = format!(
            "Release INTERNAL-TAG-99 {aws} {home}\n\nCo-Authored-By: Bot <b@example.org>\n"
        );
        test_git(&repo, &["tag", "-a", "v9.9.9", "-m", &bad_tag_msg]);
        let bad_tag = test_git(&repo, &["rev-parse", "refs/tags/v9.9.9"]);
        let bad_tag_in = format!("refs/tags/v9.9.9 {bad_tag} refs/tags/v9.9.9 {z}\n");
        let tag_errs = push(&g, "origin", &bare, &bad_tag_in);
        has(&tag_errs, "FORBIDDEN_PATTERN_LEAK");
        has(&tag_errs, "SECRET_LEAK");
        has(&tag_errs, "HOME_PATH_LEAK");
        has(&tag_errs, "TAG_FORBIDDEN_TRAILER");

        // Annotated tag pointing to a raw blob enforces content scan AND max_blob_bytes.
        fs::write(
            repo.join("raw_secret.bin"),
            format!("\x00INTERNAL-TAG-7 {aws}\n"),
        )
        .unwrap();
        let raw_blob = test_git(&repo, &["hash-object", "-w", "raw_secret.bin"]);
        fs::remove_file(repo.join("raw_secret.bin")).unwrap();
        test_git(
            &repo,
            &["tag", "-a", "blob-leak", &raw_blob, "-m", "raw blob"],
        );
        let blob_tag = test_git(&repo, &["rev-parse", "refs/tags/blob-leak"]);
        let blob_tag_in = format!("refs/tags/blob-leak {blob_tag} refs/tags/blob-leak {z}\n");
        let blob_errs = push(&g, "origin", &bare, &blob_tag_in);
        has(&blob_errs, "FORBIDDEN_PATTERN_LEAK");
        has(&blob_errs, "SECRET_LEAK");

        fs::write(repo.join("raw_big.bin"), vec![0u8; 1025]).unwrap();
        let big_blob = test_git(&repo, &["hash-object", "-w", "raw_big.bin"]);
        fs::remove_file(repo.join("raw_big.bin")).unwrap();
        let big_ref_in = format!("refs/tags/big-blob {big_blob} refs/tags/big-blob {z}\n");
        has(&push(&g, "origin", &bare, &big_ref_in), "BLOB_TOO_LARGE");
    }

    #[test]
    fn binary_and_diff_suppressed_files_are_scanned_in_pre_commit_and_pre_push() {
        let tmp = tempfile::tempdir().unwrap();
        let bare_dir = tmp.path().join("origin.git");
        fs::create_dir_all(&bare_dir).unwrap();
        test_git(&bare_dir, &["init", "--bare"]);
        let bare = bare_dir.to_str().unwrap().to_string();

        let repo = tmp.path().join("example-repo");
        init_repo(&repo);
        test_git(&repo, &["remote", "add", "origin", &bare]);
        let cfg = tmp.path().join("guard.toml");
        let toml = "required_dco = \"Jane Dev <jane@example.org>\"\n\
                    forbidden_patterns = [\"INTERNAL-BIN-TOKEN\"]\n";
        let g = load_toml(&repo, &cfg, toml);

        let ok_msg = "feat: seed\n\nSigned-off-by: Jane Dev <jane@example.org>";
        let base = commit_file(&repo, "clean.txt", "hello\nworld\n", ok_msg);
        test_git(&repo, &["push", "origin", "HEAD:refs/heads/main"]);

        // Clean NUL binary passes pre-commit.
        fs::write(repo.join("ok.bin"), b"\x00\x01\x02clean-binary\n").unwrap();
        test_git(&repo, &["add", "ok.bin"]);
        assert!(g.pre_commit().unwrap().is_empty());
        test_git(&repo, &["reset", "--hard", &base]);

        // NUL-byte binary and `.gitattributes -diff` file carrying leaks are caught in BOTH hooks.
        let aws = concat!("AKIA", "0123456789ABCDEF");
        let home = concat!("/ho", "me/alice/ws");
        fs::write(
            repo.join("nul_leak.bin"),
            format!("\x00INTERNAL-BIN-TOKEN {aws} {home}\n"),
        )
        .unwrap();
        fs::write(repo.join(".gitattributes"), "*.md -diff\n").unwrap();
        fs::write(repo.join("suppressed.md"), "INTERNAL-BIN-TOKEN\n").unwrap();
        test_git(
            &repo,
            &["add", "nul_leak.bin", ".gitattributes", "suppressed.md"],
        );

        let pc_errs = g.pre_commit().unwrap();
        has(&pc_errs, "FORBIDDEN_PATTERN_LEAK");
        has(&pc_errs, "SECRET_LEAK");
        has(&pc_errs, "HOME_PATH_LEAK");
        assert!(
            pc_errs
                .iter()
                .any(|e| e.location.as_deref() == Some("suppressed.md"))
        );

        test_git(&repo, &["commit", "--no-verify", "-m", ok_msg]);
        let leaky = test_git(&repo, &["rev-parse", "HEAD"]);
        let push_in = format!("refs/heads/main {leaky} refs/heads/main {base}\n");
        let pp_errs = push(&g, "origin", &bare, &push_in);
        has(&pp_errs, "FORBIDDEN_PATTERN_LEAK");
        has(&pp_errs, "SECRET_LEAK");
        has(&pp_errs, "HOME_PATH_LEAK");
        assert!(pp_errs.iter().any(|e| {
            e.location
                .as_deref()
                .is_some_and(|l| l.ends_with(":suppressed.md"))
        }));
    }

    #[test]
    fn require_private_and_verify_visibility_fail_closed_on_public_or_error() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("my-private-ops");
        init_repo(&repo);
        let priv_url = "git@github.com:example-org/my-private-ops.git";
        test_git(&repo, &["remote", "add", "origin", priv_url]);

        let cfg = tmp.path().join("req-priv.toml");
        let g_req = load_toml(
            &repo,
            &cfg,
            "allowed_push_orgs = [\"example-org\"]\nrequire_private = true\n",
        );

        // PRIVATE -> passes.
        assert!(
            g_req
                .pre_push_with_visibility("origin", priv_url, "", |slug| {
                    assert_eq!(slug, "example-org/my-private-ops");
                    Ok("PRIVATE".into())
                })
                .unwrap()
                .is_empty()
        );
        // Trailing slash + ssh://:22 port both normalize cleanly.
        assert!(
            g_req
                .pre_push_with_visibility(
                    "origin",
                    "ssh://git@github.com:22/example-org/my-private-ops.git/",
                    "",
                    |slug| {
                        assert_eq!(slug, "example-org/my-private-ops");
                        Ok("PRIVATE".into())
                    }
                )
                .unwrap()
                .is_empty()
        );

        // PUBLIC, INTERNAL, gh error, and non-GitHub/local URLs all fail closed.
        for resp in [
            Ok("PUBLIC".into()),
            Ok("INTERNAL".into()),
            Err("gh auth missing".into()),
        ] {
            let errs = g_req
                .pre_push_with_visibility("origin", priv_url, "", |_| resp.clone())
                .unwrap();
            has(&errs, "PRIVATE_REPO_VISIBILITY_FAILED");
        }
        let local_errs = g_req
            .pre_push_with_visibility("origin", "/tmp/local-ops.git", "", |_| {
                panic!("must fail before calling gh on local path")
            })
            .unwrap();
        has(&local_errs, "PRIVATE_REPO_VISIBILITY_FAILED");

        // Shared policy with `verify_visibility = true` checks ONLY `private_repos`, skipping public repos.
        let shared_cfg = tmp.path().join("shared.toml");
        let pub_repo = tmp.path().join("public-repo");
        init_repo(&pub_repo);
        let shared_toml = "allowed_push_orgs = [\"example-org\"]\n\
                           private_repos = [\"my-private-ops\"]\n\
                           verify_visibility = true\n";
        let g_pub = load_toml(&pub_repo, &shared_cfg, shared_toml);
        assert!(
            g_pub
                .pre_push_with_visibility(
                    "origin",
                    "git@github.com:example-org/public-repo.git",
                    "",
                    |_| panic!("public repo must not invoke visibility check")
                )
                .unwrap()
                .is_empty()
        );
        let g_priv = load_toml(&repo, &shared_cfg, shared_toml);
        has(
            &g_priv
                .pre_push_with_visibility("origin", priv_url, "", |_| Ok("PUBLIC".into()))
                .unwrap(),
            "PRIVATE_REPO_VISIBILITY_FAILED",
        );
    }
}
