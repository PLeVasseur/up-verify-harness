#!/usr/bin/env python3
# Copyright (c) 2026 Contributors to the Eclipse uProtocol Project
# SPDX-License-Identifier: Apache-2.0
"""Offline Cargo staging of reviewed cross-repo safety dependencies (used by verify_slice.sh).

Subcommands
-----------
`stage`  (used by `verify_slice.sh`; never touches the network or any repository):
    For every `trusted_safety_deps[]` entry of the reviewed slice manifest:
      1. resolve `<deps-root>/<registry name of repo_role>` (must be a Git top-level whose
         registry `github_url` equals the pinned `git_url`);
      2. `git --no-optional-locks archive <40-hex rev> <subdir>` → regular files only
         (tar members are checked: no links, devices, absolute or `..` paths);
      3. verify the sorted regular-file `crate_tree_sha256` (uvh_common.dep_tree_sha256: every
         file, a tracked top-level `target/` included) equals the reviewed pin and the
         crate manifest is self-contained (no `workspace = true` inheritance);
      4. write `.cargo-checksum.json` (`{"files": {...}, "package": null}`);
      5. measure the post-checksum staged tree (`staged_tree_sha256`, the exact bytes Cargo and the
         consumers will read) and record it, IMMUTABLY, with the package, rev, archive pin and path
         in the --record JSON (`up-verify-harness-offline-deps-v2`, `deps` an ordered array in
         declared order); verify_slice.sh binds every consumer receipt and the final vendor tree to
         that recorded value (uvh_common.dep_digest_binding);
    then emit `<cargo-home>/config.toml` with
        [source."git+<url>?rev=<rev>"]  git/rev/replace-with = "trusted-local-vendor"  (one table per
                                        distinct url and rev, however many deps share it)
        [source.trusted-local-vendor]   directory = "<vendor-dir>"
    so `cargo ... --locked --offline` resolves the exact locked Git source from the
    verified vendor directory. `[patch]` is NOT used (it is incompatible with `--locked`).

`lockfile-helper` (developer co-development only; NEVER used during verification):
    Generates a Cargo.lock for a workspace that depends on an unpushed local commit by
    copying the repository into scratch (without `.git`, `.lake`, `Cargo.lock` files and the
    Cargo build directories, i.e. a `target/` beside a `Cargo.toml`; a source module directory
    such as `src/target/` is copied) and running `cargo generate-lockfile` with an
    ephemeral `HOME/.gitconfig` `[url "file://<deps-root>/<repo>"] insteadOf = <git_url>`
    and `CARGO_NET_GIT_FETCH_WITH_CLI=true`. The resulting lockfile is written to
    `--out-lock`; the source workspace is never modified. (Cargo 1.100.1 refuses to create
    an initial lockfile against a vendored source replacement — Gate 3 finding 1.)
"""
from __future__ import annotations

import argparse
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import tomllib
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import uvh_common  # noqa: E402

LIB = vars(uvh_common)
PREFIX = "OFFLINE DEPS FAIL"


def require(cond, message):
    if not cond:
        sys.exit(f"{PREFIX}: {message}")


def dep_repo(deps_root: Path, registry: dict, dep: dict) -> Path:
    entry = LIB["registry_repo"](registry, dep["repo_role"])
    require(entry["github_url"] == dep["git_url"],
            f"pinned git_url {dep['git_url']} != registry {entry['github_url']} for role {dep['repo_role']}")
    repo = deps_root / entry["name"]
    require(repo.is_dir() and not repo.is_symlink(), f"missing dependency repository {repo}")
    top = LIB["git_bytes"](repo, "rev-parse", "--show-toplevel").decode().strip()
    require(Path(top).resolve() == repo.resolve(), f"{repo} is not a Git top-level")
    return repo


def extract_archive(repo: Path, rev: str, subdir: str, dest: Path) -> None:
    kind = LIB["git_bytes"](repo, "cat-file", "-t", rev).decode().strip()
    require(kind == "commit", f"{rev} is not a commit in {repo}")
    data = LIB["git_bytes"](repo, "archive", "--format=tar", rev, "--", subdir)
    prefix = subdir.rstrip("/") + "/"
    count = 0
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as tar:
        for member in tar.getmembers():
            name = member.name
            require(not name.startswith("/") and ".." not in Path(name).parts, f"unsafe archive path {name}")
            if member.isdir():
                continue
            require(member.isfile(), f"non-regular archive member {name} (links/devices forbidden)")
            require(name.startswith(prefix), f"archive member outside {subdir}: {name}")
            rel = Path(name[len(prefix):])
            require(rel.parts and not LIB["has_control"](str(rel)), f"bad archive member {name}")
            target = dest / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            fh = tar.extractfile(member)
            require(fh is not None, f"unreadable archive member {name}")
            with open(target, "xb") as out:
                shutil.copyfileobj(fh, out)
            if member.mode & 0o111:
                os.chmod(target, 0o755)
            count += 1
    require(count > 0, f"empty archive {rev}:{subdir}")


def cmd_stage(args) -> int:
    repo_root = LIB["checked_path"](args.repo_root)
    manifest = LIB["load_slice_manifest"](LIB["checked_path"](args.slice_manifest), repo_root)
    registry = LIB["load_registry"]()
    deps = manifest["trusted_safety_deps"]
    require(deps, "slice manifest declares no trusted safety dependencies")
    deps_root = LIB["checked_path"](args.deps_root)
    vendor = Path(args.vendor_dir)
    cargo_home = Path(args.cargo_home)
    for d in (vendor, cargo_home):
        require(LIB["raw_path_has_symlink"](d) is None, f"symlink in staging path {d}")
    require(not vendor.exists() or not any(vendor.iterdir()), f"vendor dir must be fresh and empty: {vendor}")
    require(cargo_home.is_dir() and not (cargo_home / "config.toml").exists(),
            f"cargo home must exist without a config.toml: {cargo_home}")
    for p in (vendor, cargo_home):
        require(not LIB["overlaps"](p.resolve(), repo_root) and not LIB["overlaps"](p.resolve(), deps_root),
                f"staging path overlaps inputs: {p}")
    vendor.mkdir(parents=True, exist_ok=True)
    record = {"schema": "up-verify-harness-offline-deps-v2", "slice_id": manifest["slice_id"], "deps": []}
    config, sources = [], []  # sources: distinct (git_url, rev); Cargo rejects a duplicate source table
    for dep in deps:
        repo = dep_repo(deps_root, registry, dep)
        dest = vendor / dep["package"]
        require(dest.resolve().parent == vendor.resolve(), f"{dep['package']!r} does not name a direct child of {vendor}")
        dest.mkdir()
        extract_archive(repo, dep["rev"], dep["subdir"], dest)
        tree = LIB["dep_tree_sha256"](dest)
        require(tree == dep["crate_tree_sha256"],
                f"{dep['package']} crate_tree_sha256 {tree} != reviewed {dep['crate_tree_sha256']}")
        cargo_toml = tomllib.loads((dest / "Cargo.toml").read_text(encoding="utf-8"))
        require(cargo_toml.get("package", {}).get("name") == dep["package"], f"{dep['package']}: package name mismatch")
        require(not LIB["has_workspace_inheritance"](cargo_toml),
                f"{dep['package']}: vendored safety crate must be self-contained (Gate 3 gotcha 2)")
        files = {}
        for p in sorted(dest.rglob("*")):
            if p.is_file():
                files[p.relative_to(dest).as_posix()] = LIB["sha256_file"](p)
        (dest / ".cargo-checksum.json").write_text(json.dumps({"files": files, "package": None}, sort_keys=True))
        staged = LIB["dep_tree_sha256"](dest)  # post-checksum: what Cargo, check-oracle and check-target-elf read
        if (dep["git_url"], dep["rev"]) not in sources:
            sources.append((dep["git_url"], dep["rev"]))
            config.append(f'[source."git+{dep["git_url"]}?rev={dep["rev"]}"]\n'
                          f'git = "{dep["git_url"]}"\nrev = "{dep["rev"]}"\nreplace-with = "trusted-local-vendor"\n')
        record["deps"].append({"order": len(record["deps"]), "package": dep["package"],
                               "crate": dep["package"].replace("-", "_"), "repo": str(repo), "rev": dep["rev"],
                               "subdir": dep["subdir"], "path": str(dest.resolve()),
                               "src": str(dest.resolve() / "src" / "lib.rs"), "crate_tree_sha256": tree,
                               "staged_tree_sha256": staged, "files": len(files)})
        print(f"STAGED {dep['package']} {dep['git_url']}@{dep['rev']} tree={tree} staged_tree={staged} files={len(files)}")
    vend_str = str(vendor.resolve())
    require('"' not in vend_str and "\\" not in vend_str and not LIB["has_control"](vend_str), "unsupported vendor path")
    config.append(f'[source.trusted-local-vendor]\ndirectory = "{vend_str}"\n')
    text = "\n".join(config)
    require(len(tomllib.loads(text).get("source", {})) == len(sources) + 1,
            "the generated Cargo config does not hold one source table per (git_url, rev) plus the vendor directory")
    (cargo_home / "config.toml").write_text(text, encoding="utf-8")
    record["cargo_config_sha256"] = LIB["sha256_file"](cargo_home / "config.toml")
    if args.record:
        LIB["atomic_write_text"](Path(args.record), json.dumps(record, indent=2, sort_keys=True) + "\n")
    print(f"OFFLINE DEPS STAGED: {len(deps)} trusted dep(s); source replacement trusted-local-vendor -> {vend_str}")
    return 0


def cmd_lockfile_helper(args) -> int:
    ws = LIB["checked_path"](args.workspace)
    require((ws / "Cargo.toml").is_file(), f"no Cargo.toml in {ws}")
    deps_root = LIB["checked_path"](args.deps_root)
    out_lock = Path(args.out_lock)
    require(LIB["raw_path_has_symlink"](out_lock) is None and not out_lock.resolve().is_relative_to(ws.parent),
            "--out-lock must not be a symlink path or inside the repository")
    cargo = LIB["checked_path"](args.cargo)
    with tempfile.TemporaryDirectory(prefix="uvh-lockhelper-", dir=args.scratch_root) as tmp:
        t = Path(tmp)
        home = t / "home"
        home.mkdir()
        rules = []
        for spec in args.map:
            url, _, repo_name = spec.partition("=")
            require(LIB["_GITHUB_FORK"].fullmatch(url) and repo_name and "/" not in repo_name, f"bad --map {spec}")
            src = deps_root / repo_name
            require(src.is_dir(), f"missing {src}")
            rules.append(f'[url "file://{src}"]\n\tinsteadOf = {url}\n')
        (home / ".gitconfig").write_text("".join(rules), encoding="utf-8")
        # Copy the whole repository root so sibling path dependencies (shell -> safety-core) resolve.
        repo_copy = t / "repo"
        shutil.copytree(ws.parent, repo_copy, symlinks=False,
                        ignore=LIB["ignore_cargo_build_dirs"](".git", ".lake", "Cargo.lock"))
        copy = repo_copy / ws.name
        env = {"PATH": f"{cargo.parent}:/usr/bin:/bin", "HOME": str(home), "CARGO_HOME": str(t / "cargo"),
               "CARGO_NET_GIT_FETCH_WITH_CLI": "true", "TMPDIR": str(t), "LC_ALL": "C",
               "GIT_CONFIG_NOSYSTEM": "1", "CARGO_TERM_COLOR": "never"}
        proc = subprocess.run([str(cargo), "generate-lockfile", "--manifest-path", str(copy / "Cargo.toml")],
                              env=env, cwd=str(copy), capture_output=True, text=True, check=False)
        sys.stdout.write(proc.stdout + proc.stderr)
        require(proc.returncode == 0, f"cargo generate-lockfile failed rc={proc.returncode}")
        LIB["atomic_write_text"](out_lock.resolve(), (copy / "Cargo.lock").read_text(encoding="utf-8"))
    print(f"LOCKFILE HELPER: wrote {out_lock} (developer helper; verification never uses insteadOf)")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(allow_abbrev=False)
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("stage", allow_abbrev=False)
    s.add_argument("--slice-manifest", required=True)
    s.add_argument("--repo-root", required=True)
    s.add_argument("--deps-root", required=True)
    s.add_argument("--vendor-dir", required=True)
    s.add_argument("--cargo-home", required=True)
    s.add_argument("--record", default=None)
    lh = sub.add_parser("lockfile-helper", allow_abbrev=False)
    lh.add_argument("--workspace", required=True)
    lh.add_argument("--deps-root", required=True)
    lh.add_argument("--map", action="append", required=True, help="<https://github.com/PLeVasseur/repo>=<repo dir name>")
    lh.add_argument("--cargo", required=True)
    lh.add_argument("--out-lock", required=True)
    lh.add_argument("--scratch-root", default="/var/tmp")
    args = ap.parse_args()
    return cmd_stage(args) if args.cmd == "stage" else cmd_lockfile_helper(args)


if __name__ == "__main__":
    sys.exit(main())
