# Copyright (c) 2026 Contributors to the Eclipse uProtocol Project
# SPDX-License-Identifier: Apache-2.0
"""Shared helpers for the five up-verify-harness commands (stdlib only).

Every command writes one receipt (`up-verify-harness-receipt-v2`). A receipt always carries the
readiness block below; no command can turn it into a GO.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HARNESS = Path(__file__).resolve().parent.parent
READINESS = {"PRODUCTION": "NO-GO", "SILICON_QUALIFICATION": "NO-GO", "ASIL-B": "NO-GO"}
DCO = "Signed-off-by: Pete LeVasseur <plevasseur@gmail.com>"
# STOP-1: parked, write-forbidden repositories. They stay in the 18-entry registry projection but
# no harness command may accept them as a repository role (also hard-coded in check-git-guard).
PARKED_ROLES = ("up-binding-core-rust", "up-gateway-rust", "up-transport-someip-rust")
_GITHUB_FORK = re.compile(r"https://github\.com/PLeVasseur/[A-Za-z0-9._-]+")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def tree_sha256(root, skip=("target", ".lake", ".git"), nested_skip=False, cargo_targets=False, *, skip_rel_dirs=()) -> str:
    """Digest of every regular file below `root` (sorted relative path + content digest). The `skip`
    names are ignored ONLY as top-level entries of `root` (root/target, root/.lake and root/.git:
    build output and VCS data), so a nested source directory such as src/target/mod.rs is always
    hashed. nested_skip=True skips them at any depth (the repository snapshot and the harness
    digest). A symlink fails closed, and a skipped entry that is itself a symlink (`target ->
    elsewhere`) does too: a later copy would follow it. The contents of a skipped real directory are
    not walked. cargo_targets=True additionally skips, at any depth, exactly the Cargo build
    directories (a `target` directory beside a Cargo.toml; see is_cargo_build_dir), and nothing else
    named target."""
    root = Path(root)
    h = hashlib.sha256()
    def walk_error(exc):
        raise exc

    files = []
    for cur, dirs, names in os.walk(root, followlinks=False, onerror=walk_error):
        rel_cur = Path(cur).relative_to(root)
        for n in sorted(dirs):
            rel = rel_cur / n
            if (root / rel).is_symlink():  # before the skip rule: a skipped name may not be a link either
                raise SystemExit(f"UVH FAIL: symlink inside audited tree: {root / rel}")
            if rel in skip_rel_dirs or (n in skip and (nested_skip or rel_cur == Path("."))) or (cargo_targets and is_cargo_build_dir(root / rel)):
                dirs.remove(n)
        for n in names:
            rel = rel_cur / n
            if (root / rel).is_symlink():
                raise SystemExit(f"UVH FAIL: symlink inside audited tree: {root / rel}")
            if n in skip and (nested_skip or rel_cur == Path(".")):
                continue
            if (root / rel).is_file():
                files.append(rel)
    for rel in sorted(files):  # Path order (by component), exactly as before
        h.update(f"{rel.as_posix()}\0{sha256_file(root / rel)}\n".encode())
    return h.hexdigest()


def snapshot_sha256(root) -> str:
    """Repository snapshot digest, shared by verify_slice.sh, check-workspace-boundary and the release
    dogfoods: .lake/ and .git/ skipped at any depth, and exactly the Cargo build directories."""
    return tree_sha256(root, skip=(".lake", ".git"), nested_skip=True, cargo_targets=True)


def is_cargo_build_dir(path) -> bool:
    """A Cargo build directory: a real (non-symlink) directory named `target` directly beside a
    Cargo.toml (a workspace or package root). A Rust module directory such as src/target/ or a Lean
    source directory named target/ is never one."""
    path = Path(path)
    return path.name == "target" and path.is_dir() and not path.is_symlink() and (path.parent / "Cargo.toml").is_file()


def ignore_cargo_build_dirs(*patterns):
    """shutil.copytree ignore= callable: the Cargo build directories (is_cargo_build_dir) plus any
    fnmatch `patterns`; a nested src/target/ module is copied."""
    import fnmatch

    def ignore(d, names):
        out = {n for n in names for pat in patterns if fnmatch.fnmatch(n, pat)}
        return out | ({"target"} if "target" in names and is_cargo_build_dir(Path(d) / "target") else set())
    return ignore


def prune_cargo_build_dirs(root) -> list:
    """Delete every Cargo build directory below `root` and return their paths; every other directory
    named target is kept. (verify_slice.sh leaves them out of its copy with ignore_cargo_build_dirs.)"""
    found = []
    for cur, dirs, _ in os.walk(root, followlinks=False):
        for n in list(dirs):
            if is_cargo_build_dir(Path(cur) / n):
                found.append(Path(cur) / n)
                dirs.remove(n)
    for d in found:
        shutil.rmtree(d)
    return [str(d) for d in found]


def tree_symlinks(root) -> list:
    """Every symlink anywhere below `root`, skipped directories included (never followed)."""
    out = []
    for cur, dirs, names in os.walk(root, followlinks=False):
        out += [Path(cur) / n for n in (*dirs, *names) if (Path(cur) / n).is_symlink()]
    return sorted(out)


canonical_tree_sha256 = tree_sha256


def dep_tree_sha256(root) -> str:
    """Digest of a trusted dependency crate: EVERY regular file, its top-level target/, .lake/ and
    .git/ included, because the consumers compile that directory as it is (`include!` can reach any
    of it). The reviewed archive pin, the staging record, the consumer receipts and the final binding
    all use this rule."""
    return tree_sha256(root, skip=())


def harness_digest() -> str:
    return tree_sha256(HARNESS, skip=(".git", "__pycache__"), nested_skip=True)


def load_json(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def atomic_write_text(path, text: str) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, path)


def has_control(text: str) -> bool:
    return any(ord(c) < 32 or ord(c) == 127 for c in text)


def checked_path(p) -> Path:
    if os.fspath(p) == "":
        raise SystemExit("UVH FAIL: empty path is not accepted")
    path = Path(p)
    if raw_path_has_symlink(path) is not None or not path.exists():
        raise SystemExit(f"UVH FAIL: missing path or symlink component: {p}")
    return path.resolve()


def raw_path_has_symlink(p):
    """The first symlink among the components of `p` exactly as written (a relative path is taken
    from the working directory), checked BEFORE any `..` is collapsed: `link/../x` reports `link`,
    where os.path.abspath would have dropped it. None when no component is a symlink."""
    raw = os.fspath(p)
    cur = raw if os.path.isabs(raw) else os.path.join(os.getcwd(), raw)
    walked = os.sep
    for part in cur.split(os.sep):
        if part in ("", "."):
            continue
        walked = os.path.join(walked, part)
        if os.path.islink(walked):
            return Path(walked)
    return None


def overlaps(a: Path, b: Path) -> bool:
    return a == b or a.is_relative_to(b) or b.is_relative_to(a)


def fresh_work_dir(root, tool: str, *inputs) -> Path:
    """A new private directory below `root` for one run. Nothing that already exists is removed,
    and the work root may not overlap any input."""
    root = Path(root).resolve()
    for i in inputs:
        if i is not None and overlaps(root, Path(i).resolve()):
            raise SystemExit(f"UVH FAIL: --work {root} overlaps input {i}")
    root.mkdir(parents=True, exist_ok=True)
    return Path(tempfile.mkdtemp(prefix=f"uvh-{tool}-", dir=root))


def spec_pin() -> str:
    return load_json(HARNESS / "registry" / "SPEC_PIN.json")["authoritative"]["commit"]


def verify_spec_files(spec_checkout, root) -> dict:
    """A02, shared by check-proofs and check-oracle: the up-spec-lean4 checkout is clean at the
    SPEC_PIN commit, and `root/UPProtocol.lean` plus every `root/UPProtocol/**.lean` has the pinned
    Git blob id. Returns {pin, head, dirty, verified: {module: blob}, bad: [...]}."""
    pin, root = spec_pin(), Path(root)
    res = {"pin": pin, "head": None, "dirty": None, "verified": {}, "bad": []}
    try:
        res["head"] = git_bytes(spec_checkout, "rev-parse", "HEAD").decode().strip()
        res["dirty"] = bool(git_bytes(spec_checkout, "status", "--porcelain").strip())
    except SystemExit as exc:
        res["bad"].append(f"spec checkout unusable: {exc}")
        return res
    files = [root / "UPProtocol.lean"] if (root / "UPProtocol.lean").exists() else []
    files += sorted((root / "UPProtocol").rglob("*.lean")) if (root / "UPProtocol").is_dir() else []
    for f in files:
        rel = f.relative_to(root).as_posix()
        if f.is_symlink() or not f.is_file():
            res["bad"].append(f"{rel}: not a regular file")
            continue
        r1, want = run(["git", "-C", spec_checkout, "rev-parse", "--verify", "--quiet", f"{pin}:{rel}"])
        r2, have = run(["git", "hash-object", "--no-filters", f])
        if r1 or r2 or want.strip() != have.strip():
            res["bad"].append(f"{rel}: blob {have.strip()[:12]} != pinned {want.strip()[:40] or 'absent'}")
        else:
            res["verified"][rel[:-len(".lean")].replace("/", ".")] = have.strip()
    return res


_DEFAULT_DIR = (".", "./", "")
_PACKAGES = ".lake/packages"
PACKAGE_OVERRIDES = ".lake/package-overrides.json"  # Lake/Config/Workspace.lean packageOverridesFile


def _claims_spec(pattern) -> bool:
    """Whether a Lake module root or glob (`M`, `M.*`, `M.+`) can own `UPProtocol` or any
    `UPProtocol.*` module (an empty/anonymous root or a bare wildcard owns everything)."""
    base = re.sub(r"\.?[*+]$", "", str(pattern).replace("\u00ab", "").replace("\u00bb", "").strip())
    return base == "" or base.split(".")[0] == "UPProtocol"


def lake_toml(pdir):
    """The parsed root `lakefile.toml` of `pdir` (tomllib, so `[[require]]`, `[[ require ]]`,
    `require = [...]` and `"require" = [...]` all decode alike), or None when it is absent,
    unreadable or invalid, or a `lakefile.lean` is present."""
    import tomllib
    pdir = Path(pdir)
    if (pdir / "lakefile.lean").exists() or not (pdir / "lakefile.toml").is_file():
        return None
    try:  # raw bytes as UTF-8 text, no newline translation: a lone CR is invalid TOML here too
        return tomllib.loads(read_lean(pdir / "lakefile.toml"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError):
        return None


def _entries(value) -> list:
    return value if isinstance(value, list) else [value]


def _arr(value):
    """A Lake `roots` / `globs` value: a TOML array, or a single string as Lake accepts it; anything
    else is None."""
    return [value] if isinstance(value, str) else (value if isinstance(value, list) else None)


def load_lake_manifest(path) -> tuple[dict, list]:
    """(manifest, problems) of a lake-manifest.json; never raises. An absent file is ({}, []). An
    unreadable file, invalid JSON, a non-object, a non-array `packages` or a package that is not a
    table is a problem, and the returned manifest keeps only its well-formed package tables."""
    path = Path(path)
    if not path.is_file():
        return {}, []
    try:
        doc = load_json(path)
    except (OSError, ValueError, RecursionError) as exc:
        return {}, [f"lake-manifest.json is unreadable: {exc}"]
    if not isinstance(doc, dict):
        return {}, [f"lake-manifest.json is not a JSON object: {type(doc).__name__}"]
    pkgs = doc.get("packages", [])
    if not isinstance(pkgs, list):
        return {**doc, "packages": []}, [f"lake-manifest.json packages is not an array: {pkgs!r}"]
    return ({**doc, "packages": [p for p in pkgs if isinstance(p, dict)]},
            [f"lake-manifest.json package is not a table: {p!r}" for p in pkgs if not isinstance(p, dict)])


def _spec_named(root: Path) -> list[str]:
    """Every path below `root` (symlinks not followed) whose name is `UPProtocol` or
    `UPProtocol.<ext>`: a source, directory or build artifact that could supply UPProtocol*."""
    return _walk_dep(root, ("UPProtocol",))[0]


def _walk_dep(root: Path, protected) -> tuple[list, list]:
    """One walk of a dependency tree (symlinks never followed): (paths whose name is a protected
    module root `R` or `R.<ext>` at any depth, symlinks)."""
    hits, links = [], []
    for cur, dirs, files in os.walk(root, followlinks=False):
        for n in (*dirs, *files):
            p = Path(cur) / n
            if any(n == r or n.startswith(r + ".") for r in protected):
                hits.append(p.relative_to(root).as_posix())
            if p.is_symlink():
                links.append(p)
    return sorted(hits), links


# Reviewed lakefile.toml keys (allow-list). Every other key is rejected, among them moreLeanArgs /
# weakLeanArgs (`--plugin=...`, `--load-dynlib=...`), buildDir and the other output-directory keys,
# precompileModules, extraDepTargets and the link/leanc argument keys, so a slice cannot change how
# Lean is invoked or where Lake writes and reads artifacts.
_PKG_KEYS = frozenset({"name", "version", "versionTags", "description", "keywords", "homepage", "license",
                       "licenseFiles", "readmeFile", "reservoir", "defaultTargets", "testDriver", "lintDriver",
                       "require", "lean_lib", "lean_exe", "srcDir", "packagesDir", "leanOptions"})
_LIB_KEYS = frozenset({"name", "roots", "globs", "srcDir", "leanOptions"})
_EXE_KEYS = frozenset({"name", "root", "srcDir", "exeName", "leanOptions"})
_REQ_KEYS = frozenset({"name", "path", "git", "rev", "scope", "version", "source", "subDir"})
_SRC_KEYS = frozenset({"type", "dir", "url", "rev", "subDir", "scope"})
_LEAN_OPTION = re.compile(r"autoImplicit|relaxedAutoImplicit|maxHeartbeats|maxRecDepth|synthInstance\.maxHeartbeats|"
                          r"synthInstance\.maxSize|(?:pp|linter)\.[A-Za-z0-9_.]+")
_CONFIG_FILES = ("lakefile", "lakefile.toml", "lakefile.lean")


def _flatten(table, prefix=""):
    out = {}
    for k, v in table.items():
        if isinstance(v, dict):
            out.update(_flatten(v, f"{prefix}{k}."))
        else:
            out[f"{prefix}{k}"] = v
    return out


def _config_problems(cfg: dict, where: str) -> list:
    """Allow-list review of a parsed lakefile.toml: package, lean_lib, lean_exe and require keys, and
    leanOptions limited to elaboration limits, auto-implicit, pp.* and linter.* (bool/int values)."""
    out = []

    def keys(table, allowed, what):
        bad = sorted(set(table) - allowed)
        if bad:
            out.append(f"{where}: {what} sets unreviewed Lake key(s) {bad}; only {sorted(allowed)} are accepted "
                       f"(moreLeanArgs, buildDir and the other build-option keys are rejected)")
        if "leanOptions" in table:
            opts = table["leanOptions"]
            flat = _flatten(opts) if isinstance(opts, dict) else None
            if flat is None or any(not _LEAN_OPTION.fullmatch(k) or not isinstance(v, (bool, int)) for k, v in flat.items()):
                out.append(f"{where}: {what} leanOptions {opts!r} are outside the reviewed set "
                           f"(autoImplicit, relaxedAutoImplicit, maxHeartbeats, maxRecDepth, synthInstance.*, pp.*, linter.*)")

    keys(cfg, _PKG_KEYS, "package")
    for kind, allowed in (("lean_lib", _LIB_KEYS), ("lean_exe", _EXE_KEYS), ("require", _REQ_KEYS)):
        for e in _entries(cfg.get(kind, [])):
            if isinstance(e, dict):
                keys(e, allowed, f"{kind} {e.get('name')!r}")
                if kind == "require" and isinstance(e.get("git"), dict):
                    keys(e["git"], {"url", "subDir"}, f"require {e.get('name')!r} git")
                if kind == "require" and isinstance(e.get("source"), dict):
                    keys(e["source"], _SRC_KEYS, f"require {e.get('name')!r} source")
    return out


def _glob_matches(glob, parts: list) -> bool:
    """Lake 5.0.0 Glob.matches on a TOML glob string (Glob.ofString?): `M` is Glob.one (exactly M),
    `M.+` Glob.submodules (strictly below M), `M.*` Glob.andSubmodules (M and below). Anything else
    is not a glob Lake accepts and matches nothing."""
    if not isinstance(glob, str) or not glob:
        return False
    kind = glob[-2:] if glob.endswith((".+", ".*")) else ""
    base = (glob[:-2] if kind else glob).split(".")
    if not all(base):
        return False
    if kind == ".+":
        return parts[:len(base)] == base and len(parts) > len(base)
    if kind == ".*":
        return parts[:len(base)] == base
    return parts == base


def _owns(lib: dict, mod: str) -> bool:
    """Whether a lean_lib can build module `mod`, exactly as Lake 5.0.0 decides it for
    LeanLib.findModule? (LeanLibConfig.isBuildableModule): a glob matches `mod`, or a root is a
    name prefix of `mod` AND some glob matches that root. `roots` defaults to [name] and `globs`
    to Glob.one of each root; either may be a TOML array or a single string. A non-list value,
    `globs = []` or globs disjoint from the roots own nothing below the roots."""
    roots = _arr(lib.get("roots", [lib.get("name")]))
    globs = _arr(lib["globs"]) if "globs" in lib else roots
    if roots is None or globs is None:
        return False
    parts = mod.split(".")
    if any(_glob_matches(g, parts) for g in globs):
        return True
    for r in roots:
        rp = r.split(".") if isinstance(r, str) and r else None
        if rp and parts[:len(rp)] == rp and any(_glob_matches(g, rp) for g in globs):
            return True
    return False


def _package_name(name: str) -> bool:
    return bool(name) and name not in (".", "..") and Path(name).name == name and not has_control(name)


def _package_subdir(value) -> Path:
    """A Git package can live below its checkout, never above or outside it."""
    if value is None:
        return Path()
    if not isinstance(value, str) or has_control(value) or Path(value).is_absolute() or ".." in Path(value).parts:
        raise ValueError(f"invalid Lake subDir {value!r}: expected a contained relative path")
    return Path(value)


def lake_redirects(pdir, trusted=(), gen=None, pinned_git=False, store=None) -> list[str]:
    """A02 Lake binding, shared by check-proofs and check-oracle: every way a Lake build of `pdir`
    could compile UPProtocol* (or, given `gen`, the generated `<gen>.Funs` / `<gen>.Types`) from
    files other than the verified ones in `pdir`. [] means bound.

    Root package: only a lakefile.toml is accepted, and only its reviewed keys (no moreLeanArgs,
    buildDir, ...; leanOptions limited); it declares exactly one `[[lean_lib]] name = "UPProtocol"`
    and that entry is bare (Lake 5.0.0 resolves a module in the root package first, and a second
    provider then fails the build as ambiguous); no .lake/package-overrides.json, which Lake would load
    on its own; no package, lean_lib or lean_exe sets a srcDir; every
    lean_lib/lean_exe is inspected whatever its name, and only the bare UPProtocol lib may claim
    UPProtocol* through its name, roots, globs or root; packagesDir is the default; given `gen`, a
    root lean_lib owns both `<gen>.Funs` and `<gen>.Types`, so the byte-verified files are the providers.

    Dependencies (the parsed `require` entries of every lakefile.toml in the closure, the packages
    of lake-manifest.json, and every directory below .lake/packages), followed recursively: each
    must be staged (an unavailable dependency could be fetched later) inside `pdir` (a path
    dependency outside it is rejected); every lake-manifest.json entry names a canonical configFile
    (`lakefile.toml`; a trusted toolchain package may use `lakefile.lean`) and manifestFile; no
    dependency tree may hold anything named UPProtocol or UPProtocol.* at any depth.

    A dependency is a slice input unless it is EXACTLY a harness-staged toolchain package: one of the
    `trusted` directories itself, or a direct child of one whose directory name is its verified
    package name (the name it was reached by, listed in lake-manifest.json); with `pinned_git` such
    a child must also be a Git checkout at its manifest rev with no modified tracked file. A slice
    input must be a lakefile.toml package with reviewed keys, contained srcDirs, no symlinks and
    nothing named `<gen>`. A toolchain package may keep its lakefile.lean, but its tree may hold no
    directory symlink and only file symlinks that stay inside the package (Git-tracked as symlinks
    under `pinned_git`), so the UPProtocol scan covers a symlink-free tree; nothing named `<gen>` at
    its top level or among its top-level build artifacts.

    `store` (check-proofs with a read-only package store) maps the path at which a toolchain package
    would be staged to its directory in the store. Nothing is staged then: `trusted` names the store
    directories, a package is a toolchain package only when it is reached through `store`, and
    `pdir` may hold no .lake/packages. Every rule above applies to the store directory itself."""
    trusted = list(trusted)
    for path in (pdir, *trusted):
        if not os.fspath(path) or raw_path_has_symlink(path) is not None or not Path(path).is_dir():
            return [f"Lake directory {path} is missing or crosses a symlink"]
    pdir = Path(pdir)
    root = pdir.resolve()
    trusted = [Path(t).resolve() for t in trusted]
    if (pdir / "lakefile.lean").exists() or not (pdir / "lakefile.toml").is_file():
        return ["only a lakefile.toml (no lakefile.lean) is accepted, so the UPProtocol origin is reviewable"]
    cfg = lake_toml(pdir)
    if cfg is None:
        return ["lakefile.toml is unreadable or invalid TOML"]
    out = _config_problems(cfg, "root lakefile.toml")
    if os.path.lexists(pdir / PACKAGE_OVERRIDES):
        out.append(f"{PACKAGE_OVERRIDES} is present: Lake loads that file by itself and redirects packages with it")
    if store is not None and os.path.lexists(pdir / _PACKAGES):
        out.append(f"{_PACKAGES} is present although the packages come from the read-only store")
    if str(cfg.get("srcDir", ".")) not in _DEFAULT_DIR:
        out.append(f"package srcDir={cfg['srcDir']!r}")
    if str(cfg.get("packagesDir", _PACKAGES)).rstrip("/") != _PACKAGES:
        out.append(f"package packagesDir={cfg['packagesDir']!r} (only the default {_PACKAGES} is accepted)")
    spec_libs, libs = [], []
    for kind in ("lean_lib", "lean_exe"):
        for e in _entries(cfg.get(kind, [])):
            if not isinstance(e, dict) or not isinstance(e.get("name"), str):
                out.append(f"{kind} entry is not a named table: {e!r}")
                continue
            if kind == "lean_lib":
                libs.append(e)
            if kind == "lean_lib" and e["name"] == "UPProtocol":
                spec_libs.append(e)
            if "srcDir" in e and str(e["srcDir"]) not in _DEFAULT_DIR:
                out.append(f"{kind} {e['name']} redirects its sources: srcDir={e['srcDir']!r}")
            if kind == "lean_lib":
                roots = _arr(e.get("roots", [e["name"]]))
                globs = _arr(e["globs"]) if "globs" in e else roots
                pats = None if roots is None or globs is None else [*roots, *globs]
            else:
                pats = [e.get("root", e["name"])]
            if pats is None or not all(isinstance(x, str) for x in pats):
                out.append(f"{kind} {e['name']} has non-string roots/globs: {e!r}")
                continue
            claims = sorted({x for x in pats if _claims_spec(x)})
            if claims and not (kind == "lean_lib" and e == {"name": "UPProtocol"}):
                out.append(f"{kind} {e['name']} claims {claims} with {sorted(set(e) - {'name'}) or 'its name'}; "
                           f"only a bare lean_lib UPProtocol may own UPProtocol*: {e!r}")
    if len(spec_libs) != 1 or spec_libs[0] != {"name": "UPProtocol"}:
        out.append(f"the root lakefile.toml must declare exactly one bare [[lean_lib]] name = \"UPProtocol\" "
                   f"(found {len(spec_libs)}: {spec_libs!r}), so the staged pinned copy is the module provider")
    if gen is not None:
        unowned = [m for m in (f"{gen}.Funs", f"{gen}.Types") if not any(_owns(lib, m) for lib in libs)]
        if unowned:
            out.append(f"the root lakefile.toml does not own {unowned} through a lean_lib (roots or globs), so the "
                       f"byte-verified {gen}/Funs.lean and {gen}/Types.lean are not bound as the module providers")
    protected = ("UPProtocol",) + ((gen,) if gen else ())
    pkgs = pdir / _PACKAGES
    if raw_path_has_symlink(pkgs) is not None:
        return out + [f"{pkgs} crosses a symlink"]
    mdoc, mproblems = load_lake_manifest(pdir / "lake-manifest.json")
    out += mproblems
    if str(mdoc.get("packagesDir", _PACKAGES)).rstrip("/") != _PACKAGES:
        out.append(f"lake-manifest.json packagesDir={mdoc.get('packagesDir')!r} (only {_PACKAGES} is accepted)")
    mpkgs = [p for p in mdoc.get("packages", []) if isinstance(p.get("name"), str)]
    out += [f"lake-manifest.json package is not a named table: {p!r}"
            for p in mdoc.get("packages", []) if not isinstance(p.get("name"), str)]
    by_name = {p["name"]: p for p in mpkgs}
    if len(by_name) != len(mpkgs):
        return out + ["duplicate package name in lake-manifest.json"]
    # Match only the manifest's exact subdirectory. A sibling or a slice path into
    # another package does not inherit its trust. Git identity belongs to the checkout.
    subdirs, checkouts = {}, {}
    locations = dict(store or {})
    for name, pkg in by_name.items():
        if not _package_name(name):
            return out + [f"invalid Lake package name {name!r}"]
        if pkg.get("type") == "path":
            continue
        try:
            sub = subdirs[name] = _package_subdir(pkg.get("subDir"))
        except ValueError as exc:
            return out + [str(exc)]
        staged = pkgs / name
        checkout = locations.get(os.path.abspath(staged), staged)
        if raw_path_has_symlink(checkout) is not None:
            return out + [f"manifest package {name}: checkout crosses a symlink: {checkout}"]
        checkout = checkout.resolve()
        if checkout.parent in trusted and checkout.name == name:
            checkouts[name] = checkout
            if store is not None and os.path.abspath(staged) in locations:
                locations[os.path.abspath(staged / sub)] = checkout / sub

    def place(p):
        return locations.get(os.path.abspath(p))

    def toolchain(rd: Path, name: str):
        """The manifest entry (or {}) when rd is exactly a harness-staged toolchain package, else None."""
        if name not in subdirs and rd in trusted and rd != pkgs.resolve():  # the caller staged exactly this package directory
            entry = next((p for p in mpkgs if p.get("type") == "path"
                          and os.path.abspath(place(d := pdir / str(p.get("dir", ""))) or d) == str(rd)), None)
            return None if entry is not None and entry["name"] != name else (entry or {})
        if name in checkouts and rd == checkouts[name] / subdirs[name]:
            return by_name[name]
        return None

    todo = []  # (label, directory, name)
    for req in _entries(cfg.get("require", [])):
        todo += _require_dirs(pdir, pkgs, req, "root", out, subdirs)
    for pkg in mpkgs:
        d = pdir / str(pkg.get("dir", "")) if pkg.get("type") == "path" else pkgs / pkg["name"] / subdirs[pkg["name"]]
        todo.append((f"manifest package {pkg['name']}", d, pkg["name"]))
    if pkgs.is_dir():
        todo += [(f"staged package {d.name}", d / subdirs.get(d.name, ""), d.name) for d in sorted(pkgs.iterdir())]
    seen = set()
    while todo:
        label, d, name = todo.pop(0)
        via = place(d)
        if raw_path_has_symlink(d) is not None or (via and raw_path_has_symlink(via) is not None):
            out.append(f"{label}: package directory crosses a symlink: {via or d}")
            continue
        d = via or d
        if not d.is_dir():
            out.append(f"{label}: dependency directory {d} is not staged (an unavailable dependency could be "
                       f"fetched at build time)")
            continue
        rd = d.resolve()
        tc = toolchain(rd, name) if store is None or via else None
        if tc is None and not rd.is_relative_to(root):
            out.append(f"{label} ({d}) lies outside the slice's Lake project {root}: a slice dependency must be "
                       f"staged inside it (only the harness-staged toolchain packages may lie elsewhere)")
        entry = by_name.get(name) if name in by_name else None
        if pinned_git and entry is not None and entry.get("type") == "git" and tc is None:
            out.append(f"{label} ({d}): pinned Git package identity is unavailable (not a trusted checkout)")
            continue
        if (rd, name) in seen:
            continue
        seen.add((rd, name))
        if entry is not None:
            cf, mf = entry.get("configFile", "lakefile"), entry.get("manifestFile", "lake-manifest.json")
            ok_cf = _CONFIG_FILES if tc is not None else ("lakefile", "lakefile.toml")
            if cf not in ok_cf or (cf != "lakefile" and not (rd / str(cf)).is_file()) or mf != "lake-manifest.json":
                out.append(f"{label} ({d}): lake-manifest.json configFile={cf!r} manifestFile={mf!r}; "
                           f"Lake loads exactly that file, so only {list(ok_cf)} (present in the package) and "
                           f"lake-manifest.json are accepted")
        checkout = checkouts.get(name, rd) if tc is not None else rd
        hits, links = _walk_dep(checkout, protected if tc is None else ("UPProtocol",))
        if spec := [h for h in hits if h.split("/")[-1].split(".")[0] == "UPProtocol"]:
            out.append(f"{label} ({d}) ships UPProtocol sources or artifacts: {spec[:4]}")
        if tc is not None:  # harness-staged pinned toolchain package: lakefile.lean allowed, identity checked
            out += _toolchain_problems(label, d, rd, tc, gen, links, pinned_git, checkout)
            continue
        if gens := [h for h in hits if gen and h.split("/")[-1].split(".")[0] == gen]:
            out.append(f"{label} ({d}) ships {gen} sources or artifacts: {gens[:4]} (the generated modules must "
                       f"come from the byte-verified root files)")
        if (rd / "lakefile.lean").exists() or not (rd / "lakefile.toml").is_file():
            out.append(f"{label} ({d}): a slice-supplied dependency must be a lakefile.toml package "
                       f"(lakefile.lean is not reviewable)")
            continue
        if links:
            out.append(f"{label} ({d}) contains symlinks: {[p.relative_to(rd).as_posix() for p in links[:4]]}")
        dcfg = lake_toml(rd)
        if dcfg is None:
            out.append(f"{label} ({d}): lakefile.toml is unreadable or invalid TOML")
            continue
        out += _config_problems(dcfg, f"{label} ({d}) lakefile.toml")
        for e in [dcfg] + [x for k in ("lean_lib", "lean_exe") for x in _entries(dcfg.get(k, []))]:
            if isinstance(e, dict) and "srcDir" in e and not (rd / str(e["srcDir"])).resolve().is_relative_to(rd):
                out.append(f"{label} ({d}): srcDir={e['srcDir']!r} escapes the dependency")
        for req in _entries(dcfg.get("require", [])):
            todo += _require_dirs(rd, pkgs, req, label, out, subdirs)
    return out


def package_store(pdir, aeneas_lean=None, packages=None) -> dict:
    """The `store` map of lake_redirects(): the path at which copy mode would stage each toolchain
    package of the Lake project `pdir` -> its directory in the toolchain cache."""
    out = {}
    for path in (aeneas_lean, packages):
        if path is not None and (not os.fspath(path) or raw_path_has_symlink(path) is not None or not Path(path).is_dir()):
            raise ValueError(f"package store directory {path} is missing or crosses a symlink")
    if aeneas_lean is not None:
        out[os.path.abspath(Path(pdir) / "../tc/aeneas/backends/lean")] = Path(aeneas_lean).resolve()
    if packages is not None:
        for d in sorted(Path(packages).iterdir()):
            if d.is_symlink():
                raise ValueError(f"Lean package root crosses a symlink: {d}")
            if d.is_dir():
                out[os.path.abspath(Path(pdir) / _PACKAGES / d.name)] = d.resolve()
    return out


def package_overrides(pdir, store: dict) -> list:
    """Entries for `lake --packages <file>`: every lake-manifest.json package that `store` holds, as a
    path package that is read in place ("copy": false). Name, scope, configFile, manifestFile and
    inherited are the manifest's own, and no file of the slice is touched. With overrides Lake no
    longer compares any revision, so they may only be used after lake_redirects(..., store=store)
    returned []."""
    pdir, out = Path(pdir), []
    for p in load_lake_manifest(pdir / "lake-manifest.json")[0].get("packages", []):
        path = p.get("type") == "path"
        sub = Path() if path else _package_subdir(p.get("subDir"))
        via = store.get(os.path.abspath(pdir / (str(p.get("dir", "")) if path else f"{_PACKAGES}/{p.get('name')}")))
        if via:
            if raw_path_has_symlink(via / sub) is not None:
                raise ValueError(f"Lake package subDir crosses a symlink: {via / sub}")
            out.append({"type": "path", "name": p["name"], "scope": p.get("scope", ""), "copy": False,
                        "dir": str(via / sub),
                        "configFile": p.get("configFile", "lakefile"), "inherited": p.get("inherited", False),
                        "manifestFile": p.get("manifestFile", "lake-manifest.json")})
    return out


def read_only_tree(root, *, allow_internal_file_symlinks=False, link_root=None) -> tuple[list, str]:
    """(problems, fingerprint) of a directory that concurrent runs share. It must be a real directory
    reached without a symlink, with no write bit on it or on anything below it, and this user must
    not be root, so the kernel refuses every write. The fingerprint covers type, mode, size, mtime
    and ctime of every entry: equal fingerprints around a run mean that nothing in it was written,
    created, deleted or re-moded. Only Lean packages may contain relative file links (e.g.
    batteries/docs/README.md). The link text is hashed and the target must stay in the tree.
    lake_redirects additionally checks the individual package boundary and Git tracking."""
    if os.fspath(root) == "" or raw_path_has_symlink(root) is not None or not Path(root).is_dir():
        return [f"{root} is not a directory reached without a symlink"], ""
    if link_root is not None and (os.fspath(link_root) == "" or raw_path_has_symlink(link_root) is not None
                                  or not Path(link_root).is_dir()):
        return [f"{link_root} is not a directory reached without a symlink"], ""
    problems = ["running as root, whom write permissions do not stop"] if os.geteuid() == 0 else []
    root = Path(root).resolve()
    allowed = Path(link_root).resolve() if link_root is not None else root
    h, writable, todo = hashlib.sha256(), [], [os.fspath(root)]
    while todo:
        cur = todo.pop()
        with os.scandir(cur) as it:
            entries = sorted(it, key=lambda e: e.name)
        todo += [e.path for e in entries if e.is_dir(follow_symlinks=False)]
        own = [(cur, os.lstat(cur))] if cur == os.fspath(root) else []
        for p, st in [*own, *((e.path, e.stat(follow_symlinks=False)) for e in entries)]:
            if stat.S_ISLNK(st.st_mode):
                target = os.readlink(p)
                h.update(os.fsencode(target) + b"\0")
                if (not allow_internal_file_symlinks or not allowed.is_relative_to(root)
                        or not Path(p).is_relative_to(allowed) or os.path.isabs(target)
                        or not Path(os.path.realpath(p)).is_relative_to(allowed)
                        or not os.path.isfile(p) or os.stat(p).st_mode & 0o222):
                    problems.append(f"disallowed symlink {p} -> {target}")
            elif st.st_mode & 0o222:
                writable.append(p)
            h.update(os.fsencode(p[len(os.fspath(root)):]) + f"\0{st.st_mode} {st.st_size} {st.st_mtime_ns} {st.st_ctime_ns}\n".encode())
    if writable:
        problems.append(f"{root} is writable ({len(writable)} entries with a write bit, e.g. {writable[0]})")
    return problems, h.hexdigest()


def lake_dir_problems(overrides) -> list:
    """Lake elaborates lakefile.lean in .lake/, which it cannot create in a locked store."""
    return [f"{o['name']}: no .lake/ directory, which Lake creates for a lakefile.lean package" for o in overrides
            if o["configFile"] != "lakefile.toml" and (Path(o["dir"]) / "lakefile.lean").is_file()
            and not (Path(o["dir"]) / ".lake").is_dir()]


def _toolchain_problems(label, d, rd: Path, entry: dict, gen, links, pinned_git, checkout=None) -> list:
    """Identity and shape of one harness-staged toolchain package (see lake_redirects)."""
    out = []
    if gen and any((rd / x).exists() or (rd / ".lake/build/lib/lean" / x).exists()
                   for x in (gen, f"{gen}.lean", f"{gen}.olean", f"{gen}.ilean")):
        out.append(f"{label} ({d}) ships a top-level {gen} module or artifact")
    rd = checkout or rd  # Git identity and link containment cover the entire checkout, even with subDir.
    tracked = None
    if pinned_git and entry.get("type") == "git":
        if not (rd / ".git").exists():  # never let git search a parent repository
            return out + [f"{label} ({d}): toolchain package is not a Git checkout, so its pinned rev cannot be verified"]
        try:
            head = git_bytes(rd, "rev-parse", "HEAD").decode().strip()
            dirty = git_bytes(rd, "status", "--porcelain", "--untracked-files=no").decode().strip()
            tracked = {ln.split("\t", 1)[1] for ln in git_bytes(rd, "ls-files", "-s").decode().splitlines()
                       if ln.startswith("120000 ")}
        except SystemExit as exc:
            return out + [f"{label} ({d}): toolchain package identity cannot be verified: {exc}"]
        if head != entry.get("rev") or dirty:
            out.append(f"{label} ({d}): toolchain package is not the pinned checkout (HEAD {head[:12]} vs manifest "
                       f"rev {str(entry.get('rev'))[:12]}; modified tracked files: {dirty.splitlines()[:3]})")
    for p in links:
        rel = p.relative_to(rd).as_posix()
        tgt = os.path.normpath(os.path.join(os.path.dirname(p), os.readlink(p)))
        real = Path(os.path.realpath(p))
        if (os.path.isabs(os.readlink(p)) or not Path(tgt).is_relative_to(rd) or not real.is_relative_to(rd)
                or not real.is_file() or p.is_dir() or (tracked is not None and rel not in tracked)):
            out.append(f"{label} ({d}) contains a symlink {rel} -> {os.readlink(p)} that is not a pinned file link "
                       f"inside the package (directory links and links leaving the package are rejected)")
    return out


def _require_dirs(base: Path, pkgs: Path, req, owner: str, out: list, subdirs: dict) -> list:
    """Directory a parsed `require` entry resolves to: a `path`/`source = {type = "path", dir}`
    package relative to the requiring package, else the fetched copy in the root packagesDir."""
    if not isinstance(req, dict) or not isinstance(req.get("name"), str):
        out.append(f"{owner} require entry is not a named table: {req!r}")
        return []
    name = req["name"]
    if not _package_name(name):
        out.append(f"{owner} requires invalid package name {name!r}")
        return []
    # Lake 5.0.0 Dependency.decodeToml selects path, then git, then source.
    # Scalar git reads the enclosing subDir. Each table reads only its own.
    try:
        if "path" in req:
            src = {"type": "path", "dir": req["path"]}
        elif "git" in req:
            git = req["git"]
            if isinstance(git, str):
                src = {"type": "git", "url": git, "subDir": req.get("subDir")}
            elif isinstance(git, dict) and not set(git) - {"url", "subDir"}:
                src = {"type": "git", **git}
            else:
                raise ValueError("expected a Git URL or a table with url and optional subDir")
        else:
            src = req.get("source", {})
        if isinstance(src, dict) and src.get("type") == "path" and isinstance(src.get("dir"), str):
            if has_control(src["dir"]):
                raise ValueError("invalid Lake path")
            return [(f"{owner} requires {name} (path)", base / src["dir"], name)]
        if "source" in req or "git" in req or "path" in req:
            if not isinstance(src, dict) or src.get("type") != "git" or not isinstance(src.get("url"), str):
                raise ValueError("invalid Lake dependency source")
        active = _package_subdir(src.get("subDir"))
    except ValueError as exc:
        out.append(f"{owner} requires {name}: {exc}")
        return []
    sub = subdirs.get(name, active)
    if active != sub:
        out.append(f"{owner} requires {name}: subDir differs from the manifest")
        return []
    return [(f"{owner} requires {name} (fetched)", pkgs / name / sub, name)]


_HEADER_WORDS = ("import", "module", "prelude", "public", "private", "meta")
_NAME_PART = re.compile(r"[A-Za-z_][\w'!?]*")
_PLAIN_PART = re.compile(r"[A-Za-z_][A-Za-z0-9_'!?]*")
LONE_CR = re.compile(r"\r(?!\n)")


def read_lean(path) -> str:
    """A Lean (or Lake TOML) source as UTF-8 text exactly as Lean reads it: `newline="\\n"` turns
    off Python's universal newlines, which would split a lone CR into a line break that Lean does not
    see (Lean ends a `--` comment at LF only)."""
    with open(path, encoding="utf-8", newline="\n") as fh:
        return fh.read()


def _module_name(text: str, i: int):
    """(name, end, problem) for the dotted name at offset i: plain components, or a «escaped»
    component whose content is itself one plain identifier (`«Foo»` is `Foo`). An escaped component
    holding anything else (`«UPProtocol.Spec.Prelude»` is ONE component with dots in it, `«B C»`)
    or an unterminated escape is a problem: fail closed rather than guess the module."""
    parts, j = [], i
    while True:
        if text.startswith("\u00ab", j):
            k = text.find("\u00bb", j + 1)
            if k < 0:
                return None, j, f"unterminated \u00ab...\u00bb name at offset {j} in the import header"
            inner = text[j + 1:k]
            if not _PLAIN_PART.fullmatch(inner):
                return None, j, (f"escaped name component \u00ab{inner[:40]}\u00bb at offset {j} is not one plain "
                                 f"identifier (fail closed)")
            parts.append(inner)
            j = k + 1
        elif m := _NAME_PART.match(text, j):
            parts.append(m.group(0))
            j = m.end()
        else:
            return (".".join(parts), j, None) if parts else (None, j, None)
        if text.startswith(".", j) and (text.startswith("\u00ab", j + 1) or _NAME_PART.match(text, j + 1)):
            j += 1
        else:
            return ".".join(parts), j, None


def lean_header_imports(text: str):
    """Modules named by the import header of a Lean source, read with a comment-aware lexer: line
    comments, nested `/- ... -/` block comments (doc comments included) and whitespace are skipped,
    `module`/`prelude` and `public`/`private`/`meta` modifiers and `import all` are understood, each
    `import` names exactly one module (the Lean 4.36 grammar), and the header ends at the first other
    token, so a commented-out import, a string literal or any later text can never count.
    Returns (modules, problem). Fail closed (a problem) on ambiguous input: an unterminated block
    comment, a lone CR anywhere (read the file with read_lean(); Lean ends a line comment at LF
    only), or an escaped «...» module component that is not one plain identifier."""
    if cr := LONE_CR.search(text):
        return [], f"lone CR (U+000D not followed by LF) at offset {cr.start()}: line structure is ambiguous"
    i, n, mods, state = 0, len(text), [], "start"
    while True:
        while i < n:
            if text[i].isspace():
                i += 1
            elif text.startswith("--", i):
                j = text.find("\n", i)
                i = n if j < 0 else j + 1
            elif text.startswith("/-", i):
                depth, i = 1, i + 2
                while i < n and depth:
                    if text.startswith("/-", i):
                        depth, i = depth + 1, i + 2
                    elif text.startswith("-/", i):
                        depth, i = depth - 1, i + 2
                    else:
                        i += 1
                if depth:
                    return mods, "unterminated /- block comment in the import header"
            else:
                break
        word, end, problem = _module_name(text, i)
        if problem:
            return mods, problem
        if state == "import" and word == "all":
            state = "all"
        elif state in ("import", "all"):
            if word is None or word in _HEADER_WORDS:
                return mods, f"`import` is not followed by a module name (at offset {i})"
            mods.append(word)
            state = "start"
        elif word in _HEADER_WORDS and not text.startswith("\u00ab", i):
            state = "import" if word == "import" else "start"
        else:
            return mods, None  # the first other token ends the header
        i = end


# Build-time execution tokens, banned in every byte of a hand-written .lean file (comments, doc
# comments and strings included): no lexer decides what is code, so no lexer divergence from Lean
# can hide one. `#eval` is matched as a bare substring (`#eval!`, `#eval` followed by anything or EOF)
# and is never excused; `#guard` likewise (`#guard_msgs`, `#guard_expr`). The word commands are
# matched with no left boundary and excused in exactly two token shapes in which Lean always lexes a
# longer identifier, never the command: an ASCII identifier character follows (`uninitialized`,
# `run_cmds`), or the word is the last component of a plain dotted name that itself starts at a token
# boundary (`Gen.State.impl.initialize`, an Aeneas method name; see _dotted_tail). Everything else is
# reported, among them `builtin_initialize`, `1run_cmd`, `x»run_elab`, ` .initialize`, `0x1.run_cmd` and
# a keyword glued to a dotted word (`#where.run_cmd`, which Lean lexes as `#where` then `.run_cmd`).
LEAN_BUILD_EXEC = re.compile(r"#eval|#guard|(?:run_cmd|run_elab|run_meta|run_tac|initialize)(?![A-Za-z0-9_'!?])")
_CHAIN = re.compile(r"(?:[A-Za-z_][A-Za-z0-9_'!?]*\.)+")
_CHAIN_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_'!?.")
_CHAIN_BEFORE = frozenset(" \t\r\n([{,;:=@⟨")


def _dotted_tail(text: str, k: int) -> bool:
    """Whether the word at offset k ends a dotted identifier `<id>.<...>.<word>` whose whole chain
    is plain ASCII identifiers and starts the text or follows whitespace or one of `([{,;:=@⟨`."""
    i = k
    while i and text[i - 1] in _CHAIN_CHARS:
        i -= 1
    return _CHAIN.fullmatch(text, i, k) is not None and (i == 0 or text[i - 1] in _CHAIN_BEFORE)


def lean_build_eval(text: str) -> list:
    """Build-time execution tokens in a hand-written Lean source: `#eval` / `#eval!` (Lean runs
    them, with full IO, whenever the file is elaborated, `lake build` included), `#guard...`,
    `run_cmd`, `run_elab`, `run_meta`, `run_tac` and `initialize` / `builtin_initialize`. The ban
    is unconditional and lexer-free: every byte of the file is scanned, comments, doc comments and
    string literals included, so there is no comment or string exemption to get wrong (see
    LEAN_BUILD_EXEC for the only two identifier shapes excused for the word commands).
    Returns ["line N: ..."] (empty: none)."""
    hits = []
    for m in LEAN_BUILD_EXEC.finditer(text):
        if not m.group(0).startswith("#") and _dotted_tail(text, m.start()):
            continue
        tok = m.group(0) + ("!" if m.group(0) == "#eval" and text.startswith("!", m.end()) else "")
        hits.append(f"line {text.count(chr(10), 0, m.start()) + 1}: `{tok}` runs arbitrary IO when the file is "
                    f"elaborated (lake build included); banned unconditionally in every byte of a hand-written "
                    f".lean file (also inside a doc comment, a plain comment or a string)")
    return hits


def lean_hits_batch(texts: list[str]) -> list[list[str]]:
    """One pinned, offline lexer per batch. A JSON string per line keeps source data inert."""
    if not texts:
        return []
    pin = toolchain_pins()["lean"]
    home = Path(os.environ.get("ELAN_HOME") or Path.home() / ".elan")
    lean = (home / "toolchains" / pin["toolchain"].replace("/", "--").replace(":", "---") / "bin/lean").absolute()
    env = base_env()
    try:
        if not lean.is_file():
            raise ValueError(f"missing pinned compiler {lean}")
        rc, version = run([lean, "--version"], cwd=HARNESS, env=env, timeout=10)
        if rc or not version.startswith(f"Lean (version {pin['version']},"):
            raise ValueError(f"unexpected Lean version: {version[:200]}")
        proc = subprocess.run([lean, "--run", HARNESS / "bin/uvh_lean_hygiene.lean", "--stdio"],
                              cwd=HARNESS, env=env, capture_output=True, text=True, encoding="utf-8", timeout=60,
                              input="".join(json.dumps(t, ensure_ascii=False) + "\n" for t in texts))
        frames = proc.stdout.splitlines()
        if proc.returncode or len(frames) != len(texts):
            raise ValueError(f"helper exit {proc.returncode}, {len(frames)} replies: {(proc.stderr or proc.stdout)[:200]}")
        results = []
        for text, frame in zip(texts, frames):
            hits, lines, records = {}, text.split("\n"), json.loads(frame)
            if not isinstance(records, list):
                raise ValueError("bad hygiene response")
            for n, why in records:
                if not isinstance(n, int) or not 1 <= n <= len(lines) or not isinstance(why, str):
                    raise ValueError("bad hygiene hit")
                hits.setdefault(n, f"{n}: {' '.join(lines[n - 1].split())[:90]} ({why})")
            results.append(list(hits.values()))
        return results
    except (OSError, ValueError, TypeError, subprocess.TimeoutExpired) as exc:
        return [[f"Lean hygiene failed closed: {exc}"] for _ in texts]


def lean_statement_hits(text: str) -> list:
    return lean_hits_batch([text])[0]


def lean_file_hits(root: Path, files: list[Path]) -> list[str]:
    hits, paths, texts = [], [], []
    for f in files:
        try:
            if raw_path_has_symlink(f) or not f.is_file():
                raise ValueError("symlink or not a regular Lean file")
            texts.append(read_lean(f))
            paths.append(f.relative_to(root))
        except (OSError, ValueError) as exc:
            hits.append(f"{f}: {exc}")
    for path, result in zip(paths, lean_hits_batch(texts)):
        hits.extend(f"{path}:{h}" for h in result)
    return hits


SWEEP = r"""import Lean
-- up-verify-harness shared proof and oracle kernel sweep (generated; runs out of process, imports only Lean).
open Lean

def roots : Array Name := #[{roots}]
def oracle : Bool := {oracle}
def localPrefixes : List Name := [{locals}]
def specPrefix : Name := `UPProtocol.Spec
def genPrefix : Name := `{gen}
def verifiedSpec : List Name := [{verified}]
def allowed : List Name := [`propext, `Classical.choice, `Quot.sound]
def obligations : List (Name × Name × Name × Name) := [{obligations}]

def fail (msg : String) : IO α := throw (IO.userError msg)
def isLocalMod (m : Name) : Bool := localPrefixes.any (·.isPrefixOf m)

def constDeps (ci : ConstantInfo) : Array Name :=
  match ci with
  | .defnInfo v => v.type.getUsedConstants ++ v.value.getUsedConstants
  | .thmInfo v => v.type.getUsedConstants ++ v.value.getUsedConstants
  | .opaqueInfo v => v.type.getUsedConstants ++ v.value.getUsedConstants
  | .inductInfo v => v.type.getUsedConstants ++ v.ctors.toArray
  | ci => ci.type.getUsedConstants

/-- Unfold the head of `e` through definitions/abbreviations (not `Not`/`Ne`) and `let`. `none` when
a definition or `let` still heads the term after `fuel` steps: never a silent partial answer. -/
partial def unfoldHead (env : Environment) (e : Expr) (fuel : Nat := 512) : Option Expr :=
  let e := e.consumeMData.headBeta
  let step (e : Expr) : Option Expr := match fuel with
    | 0 => none
    | fuel + 1 => unfoldHead env e fuel
  match e.getAppFn with
  | .letE _ _ v b _ => step ((b.instantiate1 v).beta e.getAppArgs)
  | .mdata _ f => step (f.beta e.getAppArgs)
  | .const c us =>
    if c == ``Not || c == ``Ne then some e else
    match env.find? c with
    | some (.defnInfo v) => step ((v.value.instantiateLevelParams v.levelParams us).beta e.getAppArgs)
    | _ => some e
  | _ => some e

/-- Leading binders after unfolding at every step (loose bound variables are left in place). -/
partial def binders (env : Environment) (e : Expr) : Option Nat :=
  match unfoldHead env e with
  | some (.forallE _ _ b _) => (binders env b).map (· + 1)
  | some _ => some 0
  | none => none

/-- What a statement concludes, below its binders, after unfolding at every step. -/
partial def conclusion (env : Environment) (e : Expr) : Option Expr :=
  match unfoldHead env e with
  | some (.forallE _ _ b _) => conclusion env b
  | r => r

/-- `True`, `a = a`, `a <-> a`, `HEq a a`, or a conjunction of such. The two sides are compared
syntactically, not up to definitional equality: a theorem proved by `rfl` is definitionally
reflexive and may still state something. -/
partial def vacuous (env : Environment) (e : Expr) : Bool :=
  let side (e : Expr) : Bool := match conclusion env e with
    | some c => vacuous env c
    | none => true
  e.isConstOf ``True ||
  (e.isAppOfArity ``Eq 3 && e.appFn!.appArg! == e.appArg!) ||
  (e.isAppOfArity ``Iff 2 && e.appFn!.appArg! == e.appArg!) ||
  (e.isAppOfArity ``HEq 4 && e.appFn!.appFn!.appArg! == e.appArg!) ||
  (e.isAppOfArity ``And 2 && side e.appFn!.appArg! && side e.appArg!)

-- In an executable, only the actual loop/uvhLoop pair in the root module may be partial.
def driverPair (env : Environment) (n : Name) : Bool := Id.run do
  unless oracle && (n == `loop || n == `uvhLoop) do return false
  let aux := Compiler.mkUnsafeRecName n
  let some (.opaqueInfo decl) := env.find? n | return false
  let some (.defnInfo impl) := env.find? aux | return false
  let idx := env.getModuleIdx? roots[0]!
  return idx.isSome && env.getModuleIdxFor? n == idx && env.getModuleIdxFor? aux == idx &&
    impl.safety == .partial && impl.type == decl.type

def badKind (env : Environment) (n : Name) (ci : ConstantInfo) : Option String :=
  match ci with
  | .axiomInfo _ => some "axiom declaration"
  | .opaqueInfo _ => if driverPair env n then none else some "opaque declaration"
  | .defnInfo v =>
    -- Only Lean's own compiler auxiliaries `<decl>._impl` / `<decl>._unsafe_rec` are exempt (code
    -- generation only; the kernel forbids safe declarations from referencing unsafe constants).
    if !oracle then
      if v.safety == .safe || (match n with | .str _ s => s == "_impl" || s == "_unsafe_rec" | _ => false) then none
      else some "unsafe/partial definition"
    else
      let p := n.getPrefix
      let same := env.getModuleIdxFor? p == env.getModuleIdxFor? n
      let impl := n == p.str "_impl" && (isCtorIdxCore? env p).isSome &&
        Compiler.getImplementedBy? env p == some n
      let recAux := Compiler.isUnsafeRecName? n == some p && ci.isPartial &&
        (driverPair env p || (env.find? p).any fun c => c.isDefinition && !c.isUnsafe && !c.isPartial)
      if v.safety == .safe || (same && (impl || recAux)) then none
      else some "unsafe/partial definition"
  | _ => none

def checkObligation (env : Environment) (modOf : Name → Name) (thm fn spec wit : Name) : String :=
  match env.find? thm with
  | some (.thmInfo t) =>
    let refs := t.type.getUsedConstants
    let anchors := refs.filter fun c => specPrefix.isPrefixOf (modOf c)
    let fnOk := match env.find? fn with
      | some (.defnInfo _) => modOf fn == genPrefix.str "Funs"
      | _ => false
    let n? := binders env t.type
    let c? := conclusion env t.type
    let n := n?.getD 0
    let why : List String :=
      (if fnOk then [] else [s!"function {{fn}} is not a definition in the byte-verified {{genPrefix}}.Funs module ({{modOf fn}})"]) ++
      (if refs.contains fn then [] else [s!"statement does not mention {{fn}}"]) ++
      (if spec == .anonymous then [s!"no declared spec anchor (candidates {{anchors.toList}})"]
       else if spec == fn then ["function and spec anchor are the same constant"]
       else if !(specPrefix.isPrefixOf (modOf spec) && verifiedSpec.contains (modOf spec)) then
         [s!"spec {{spec}} is not declared in a blob-verified UPProtocol.Spec module ({{modOf spec}})"]
       else if !refs.contains spec then [s!"statement does not mention spec {{spec}}"] else []) ++
      (if n?.isNone || c?.isNone then ["unfolding depth exceeded in the statement"] else []) ++
      (if c?.any (vacuous env) then ["vacuous conclusion (a = a / a <-> a / True, or a conjunction of such)"] else []) ++
      (match env.find? wit with
       | some (.thmInfo w) =>
         (match binders env w.type with
          | some 0 => []
          | some _ => ["witness is not closed (its unfolded type has binders)"]
          | none => ["unfolding depth exceeded in the witness type"]) ++
         (if w.value.consumeMData.getAppFn.isConstOf thm && w.value.consumeMData.getAppNumArgs ≥ n then []
          else [s!"witness proof is not the obligation applied to {{n}} concrete argument(s)"])
       | _ => [s!"no concrete witness {{wit}}"])
    if why.isEmpty then s!"A01\tPASS\t{{thm}}\tspec={{spec}} binders={{n}}"
    else s!"A01\tFAIL\t{{thm}}\t{{", ".intercalate why}}"
  | _ => s!"A01\tFAIL\t{{thm}}\tobligation theorem missing"

def main : IO UInt32 := do
  let some bin := (← IO.appPath).parent | fail "no lean binary directory"
  let some sysroot := bin.parent | fail "no lean sysroot"
  initSearchPath sysroot
  let env ← importModules (roots.map fun r => {{ module := r }}) {{}} (trustLevel := 0) (loadExts := false)
  let env := env.setExporting false
  let modOf (c : Name) : Name :=
    match env.getModuleIdxFor? c with
    | some i => env.header.moduleNames[i.toNat]!
    | none => .anonymous
  let mut visited : Std.HashSet Name := {{}}
  let mut checked := 0
  let mut bad := 0
  let mut seeds : Array (Name × Name) := #[]
  for mod in env.header.moduleNames, data in env.header.moduleData do
    if (`UPProtocol).isPrefixOf mod then
      IO.println s!"MODULE\t{{mod}}"
    if oracle && (`UPProtocol).isPrefixOf mod && !verifiedSpec.contains mod then
      fail s!"unverified oracle module {{mod}}"
    if isLocalMod mod || specPrefix.isPrefixOf mod || (oracle && (`UPProtocol).isPrefixOf mod) then
      for n in data.constNames do
        seeds := seeds.push (mod, n)
  -- Every obligation theorem and witness is an explicit closure root, wherever it is declared.
  for (thm, _, _, wit) in obligations do
    for c in [thm, wit] do
      if (env.find? c).isSome then seeds := seeds.push (modOf c, c)
  if oracle && (seeds.isEmpty || !env.header.moduleNames.any (fun m => verifiedSpec.contains m)) then
    fail "empty oracle sweep or no verified spec module"
  for (mod, n) in seeds do
    let some ci := env.find? n | fail s!"unresolved {{n}}"
    checked := checked + 1
    if let some k := badKind env n ci then
      IO.println s!"BAD\t{{k}}\t{{mod}}\t{{n}}"
      bad := bad + 1
    let mut stack : Array Name := #[n]
    while _h : stack.size > 0 do
      let c := stack.back!
      stack := stack.pop
      if visited.contains c then continue
      visited := visited.insert c
      let some cci := env.find? c | fail s!"unresolved dependency {{c}}"
      if let .axiomInfo _ := cci then
        unless allowed.contains c do
          IO.println s!"BAD\tdisallowed axiom {{c}}\t{{mod}}\t{{n}}"
          bad := bad + 1
      stack := stack ++ constDeps cci
  for (thm, fn, spec, wit) in obligations do
    IO.println (checkObligation env modOf thm fn spec wit)
  IO.println s!"SWEEP\tconstants={{checked}}\tclosure={{visited.size}}\tbad={{bad}}"
  return 0
"""


def kernel_sweep(rc, work, pdir, lake, log, roots, prefixes, verified, *, gen=None, rows=()):
    """Import built modules without extensions, sharing the same trust and axiom policy."""
    names = lambda ms: ", ".join("`" + m for m in ms)  # noqa: E731
    driver = SWEEP.format(
        oracle="true" if gen is None else "false", roots=names(roots), locals=names(prefixes),
        gen=gen or "NoGeneratedModule", verified=names(sorted(verified)),
        obligations=", ".join(f"(`{o['theorem']}, `{o['function']}, " + (f"`{o['spec']}" if o.get("spec") else "Name.anonymous")
                              + f", `{o['witness']})" for o in rows))
    path = work / "UvhSweep.lean"
    path.write_text(driver, encoding="utf-8")
    r, out = run([*lake, "env", "lean", "--run", path], cwd=pdir, env=base_env(), log=log, timeout=3600)
    (work / "sweep.txt").write_text(out, encoding="utf-8")
    bad = [x for x in out.splitlines() if x.startswith("BAD\t")]
    summ = next((x for x in out.splitlines() if x.startswith("SWEEP\t")), None)
    rc.check("kernel.axiom_opaque_unsafe_sweep", r == 0 and summ is not None and not bad,
             (summ or out.strip()[-300:]) + "; " + "; ".join(bad[:8]))
    return out


def has_workspace_inheritance(doc) -> bool:
    if isinstance(doc, dict):
        return doc.get("workspace") is True or any(has_workspace_inheritance(v) for v in doc.values())
    if isinstance(doc, list):
        return any(has_workspace_inheritance(v) for v in doc)
    return False


# Repository-local config keys that name a program git may run (or a file that selects one).
_GIT_PROGRAM_KEY = re.compile(r"filter\..*\.(?:clean|smudge|process)|diff\..*\.(?:textconv|command|external)|"
                              r"diff\.external|core\.(?:sshcommand|askpass|pager|attributesfile)|"
                              r"credential\.(?:.*\.)?helper", re.I | re.S)
_GIT_REQUIRED_KEY = re.compile(r"filter\..*\.required", re.I | re.S)


def git_bytes(repo, *args) -> bytes:
    """Output of a read-only git command. The repository's own config is still read, so the programs
    it may name there are neutralised first: hooks and fsmonitor always, and each configured filter,
    diff driver, pager, askpass, ssh command and credential helper by an overriding empty value, passed
    as GIT_CONFIG_KEY_n / GIT_CONFIG_VALUE_n because a driver name may hold `=`. Listing the
    config never runs a filter. A file whose blob needs a clean filter then reads as modified."""
    env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "HOME": "/nonexistent", "GIT_CONFIG_NOSYSTEM": "1",
           "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_NO_REPLACE_OBJECTS": "1", "GIT_TERMINAL_PROMPT": "0"}
    base = ["git", "--no-optional-locks", "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false", "-C", str(repo)]

    def call(argv, extra):
        proc = subprocess.run([*base, *argv], env={**env, **extra}, capture_output=True, check=False)
        if proc.returncode:
            raise SystemExit(f"UVH FAIL: git {' '.join(argv)} in {repo}: {proc.stderr.decode(errors='replace').strip()}")
        return proc.stdout

    over = {}
    for rec in call(["config", "--null", "--list"], {}).split(b"\0"):
        key = os.fsdecode(rec.partition(b"\n")[0])
        if _GIT_PROGRAM_KEY.fullmatch(key):
            over[key] = ""
        elif _GIT_REQUIRED_KEY.fullmatch(key):
            over[key] = "false"
    extra = {"GIT_CONFIG_COUNT": str(len(over))} if over else {}
    for n, (key, value) in enumerate(over.items()):
        extra.update({f"GIT_CONFIG_KEY_{n}": key, f"GIT_CONFIG_VALUE_{n}": value})
    return call(list(args), extra)


def load_registry() -> dict:
    return load_json(HARNESS / "registry" / "ECOSYSTEM_REPO_REGISTRY.json")


def registry_repo(registry: dict, role: str) -> dict:
    if role in PARKED_ROLES:
        raise SystemExit(f"UVH FAIL: STOP-1: {role} is a parked write-forbidden repository")
    hits = [r for r in registry["repositories"] if r["repo_role"] == role]
    if len(hits) != 1:
        raise SystemExit(f"UVH FAIL: unknown repo role {role!r}")
    return hits[0]


DIAGNOSTICS = Path("verification/diagnostics")
LANE_NAME = re.compile("[a-z0-9][a-z0-9_-]*")


def require_workspace_layout(root):
    root = Path(root)
    if os.path.lexists(root / "shell"):
        raise SystemExit("UVH FAIL: layout.legacy_workspace: shell is retired")
    for name in ("qm", "safety-core", "safety-bindings"):
        ws = root / name
        if not os.path.lexists(ws):
            continue
        if ws.is_symlink() or not ws.is_dir():
            raise SystemExit(f"UVH FAIL: layout.real_directory: {name}")
        for p in (ws / "Cargo.toml", ws / "Cargo.lock"):
            if os.path.lexists(p) and (p.is_symlink() or not p.is_file() or p.stat().st_nlink != 1):
                raise SystemExit(f"UVH FAIL: layout.regular_single_link: {p.relative_to(root)}")


def require_diagnostics_preflight(root):
    """Inspect originals, including paths excluded from the copy and digest."""
    root = Path(root)
    def inspect(path, component=False):
        rel = path.relative_to(root)
        try:
            st = path.lstat()
        except FileNotFoundError:
            if component:
                return False
            raise
        if stat.S_ISLNK(st.st_mode):
            raise SystemExit(f"UVH FAIL: diagnostics.symlink: {rel}")
        if component and not stat.S_ISDIR(st.st_mode):
            raise SystemExit(f"UVH FAIL: diagnostics.not_directory: {rel}")
        if component:
            return True
        prefix = f"diagnostics.{rel.parts[2]}"
        if path.name in (".git", ".lake"):
            raise SystemExit(f"UVH FAIL: {prefix}.no_vcs_or_lake_dir: {rel}")
        if len(rel.parts) > 4 and path.name in ("Cargo.toml", "Cargo.lock"):
            kind = "manifests" if path.name == "Cargo.toml" else "lockfiles"
            raise SystemExit(f"UVH FAIL: {prefix}.no_nested_{kind}: {rel} (layout.no_undeclared_cargo_manifests)")
        if stat.S_ISDIR(st.st_mode):
            with os.scandir(path) as entries:
                for e in entries:
                    inspect(Path(e.path))
        elif not stat.S_ISREG(st.st_mode) or not os.access(path, os.R_OK):
            raise SystemExit(f"UVH FAIL: diagnostics.unreadable: {rel}")
        elif st.st_nlink != 1 and path.name in ("Cargo.toml", "Cargo.lock", "config", "config.toml"):
            check = {"Cargo.toml": "manifest_regular_single_link", "Cargo.lock": "separate_lockfile"}
            raise SystemExit(f"UVH FAIL: {prefix}.{check.get(path.name, 'cargo_config_isolated')}: {rel}")
        return True
    try:
        base = root / DIAGNOSTICS
        if inspect(base.parent, True) and inspect(base, True):
            with os.scandir(base) as entries:
                for entry in entries:
                    inspect(Path(entry.path))
    except OSError as exc:
        raise SystemExit(f"UVH FAIL: diagnostics.unreadable: {exc.filename}: {exc}") from exc


def require_product_path(field, rel):
    if not isinstance(rel, str):
        return  # type/containment validation reports this separately
    path = Path(rel.replace("\\", "/"))
    if path.is_absolute() or ".." in path.parts or path.parts[:1] == ("shell",):
        raise SystemExit(f"UVH FAIL: {field} {rel}: invalid product path (no `..`, no shell)")
    if path.is_relative_to(DIAGNOSTICS):
        raise SystemExit(f"UVH FAIL: {field} {rel} targets forbidden diagnostic subtree 'verification/diagnostics'")


def dependency_tables(doc):
    """Include inherited, renamed, target, build, dev and inactive dependencies."""
    for part in (doc, doc.get("workspace", {}), *doc.get("target", {}).values()):
        for kind in ("dependencies", "dev-dependencies", "build-dependencies", "dev_dependencies", "build_dependencies"):
            for alias, value in part.get(kind, {}).items():
                spec = value if isinstance(value, dict) else {}
                yield alias, spec.get("package", alias), spec


def lane_record(root, lane, doc):
    manifest, lock = lane / "Cargo.toml", lane / "Cargo.lock"
    return dict(lane=lane.name, package_name=doc["package"]["name"],
                manifest_rel=manifest.relative_to(root).as_posix(), manifest_sha256=sha256_file(manifest),
                lockfile_rel=lock.relative_to(root).as_posix(), lockfile_sha256=sha256_file(lock),
                subject_deps=sorted({name for _, name, dep in dependency_tables(doc) if "path" in dep}))


def production_projection_sha256(root):
    return tree_sha256(root, skip=(".lake", ".git"), nested_skip=True, cargo_targets=True,
                       skip_rel_dirs=(DIAGNOSTICS,))


def lane_inventory(root):
    import tomllib
    base = root / DIAGNOSTICS
    return [lane_record(root, p, tomllib.loads((p / "Cargo.toml").read_text(encoding="utf-8")))
            for p in sorted(base.iterdir())] if base.is_dir() else []


QM_GLOSS = '`qm/` is the non-safety-critical Rust Edition 2024 `std` workspace with its own `Cargo.lock` and no formal extraction. QM denotes ISO 26262 Quality Management scope and makes no certification claim.'
PROFILES = ("pure-core", "dual-workspace", "qm-only", "audited-binding", "bootstrap-only")


CRATE_NAME = re.compile(r"[a-z_][a-z0-9_]*")
_PACKAGE_NAME = re.compile(r"[a-z0-9][a-z0-9_-]*")
_HEX64 = re.compile(r"[0-9a-f]{64}")
# Every path a slice manifest may hold, by section: {field: kind}.
_MANIFEST_PATHS = {"proofs": {"crate_dir": "dir", "proofs_dir": "dir", "obligations": "file"},
                   "oracle": {"manifest": "file", "crate_dir": "dir"},
                   "elf": {"crate_dir": "dir", "probe": "file", "smoke": "file"}}


def contained(root, rel, kind=None) -> bool:
    """Whether `rel` is a non-empty relative path with no `..` part and no control character and,
    given `root`, names an existing `kind` ("dir" or "file") inside root reached without a symlink."""
    if not isinstance(rel, str) or not rel or has_control(rel) or rel.startswith("/") or ".." in rel.split("/"):
        return False
    if root is None:
        return True
    root = Path(root).resolve()
    path = root / rel
    return (raw_path_has_symlink(path) is None and path.resolve().is_relative_to(root)
            and (path.is_dir() if kind == "dir" else path.is_file()))


def load_slice_manifest(path, repo_root=None) -> dict:
    """Load and validate an `up-verify-harness-slice-v2` manifest. Every path in it must be relative
    without `..`; given `repo_root` it must also exist there, with its kind and without symlinks."""
    m = load_json(path)
    if not isinstance(m, dict) or m.get("schema") != "up-verify-harness-slice-v2":
        raise SystemExit(f"UVH FAIL: {path}: schema must be up-verify-harness-slice-v2")
    if m.get("profile") not in PROFILES:
        raise SystemExit(f"UVH FAIL: {path}: profile must be one of {PROFILES}")
    if not re.fullmatch(r"[a-z0-9][a-z0-9._-]*", str(m.get("slice_id", ""))):
        raise SystemExit(f"UVH FAIL: {path}: invalid slice_id")
    registry_repo(load_registry(), str(m.get("repo_role", "")))  # required; parked roles fail STOP-1
    m.setdefault("trusted_safety_deps", [])
    if not isinstance(m["trusted_safety_deps"], list):
        raise SystemExit(f"UVH FAIL: {path}: trusted_safety_deps must be an array")
    crates = set()
    for i, d in enumerate(m["trusted_safety_deps"]):
        if isinstance(d, dict):
            require_product_path(f"{path}: trusted_safety_deps[{i}].subdir", d.get("subdir"))
        crate = d["package"].replace("-", "_") if isinstance(d, dict) and isinstance(d.get("package"), str) else ""
        if not (isinstance(d, dict) and all(isinstance(d.get(k), str) and d[k] for k in
                                            ("package", "repo_role", "git_url", "rev", "subdir", "crate_tree_sha256"))
                and re.fullmatch(r"[0-9a-f]{40}", d["rev"]) and _HEX64.fullmatch(d["crate_tree_sha256"])
                and _PACKAGE_NAME.fullmatch(d["package"]) and CRATE_NAME.fullmatch(crate) and contained(None, d["subdir"])):
            raise SystemExit(f"UVH FAIL: {path}: malformed trusted_safety_deps entry {d!r}")
        if crate in crates:
            raise SystemExit(f"UVH FAIL: {path}: trusted_safety_deps declares crate {crate} twice")
        crates.add(crate)
    for section, fields in _MANIFEST_PATHS.items():
        table = m.get(section)
        if table is None:
            continue
        if not isinstance(table, dict):
            raise SystemExit(f"UVH FAIL: {path}: {section} must be an object")
        for field, kind in fields.items():
            require_product_path(f"{path}: {section}.{field}", table.get(field))
            if field in table and not contained(repo_root, table[field], kind):
                raise SystemExit(f"UVH FAIL: {path}: {section}.{field} {table[field]!r} must be a repository-relative {kind} "
                                 f"path (no `..`, no symlink) inside the repository")
    elf = m.get("elf")
    if elf is not None and not (isinstance(elf.get("targets"), list) and elf["targets"]
                                and all(isinstance(t, str) and t for t in elf["targets"])):
        raise SystemExit(f"UVH FAIL: {path}: elf.targets must be a non-empty list of target triples")
    if elf is not None and not isinstance(elf.get("qemu", False), bool):  # "false" / "true" / 1 / null
        raise SystemExit(f"UVH FAIL: {path}: elf.qemu must be true or false (a JSON boolean): {elf['qemu']!r}")
    command = m.get("tck_command", "")
    if not isinstance(command, str) or re.search(r"""(?:^|[\s=/'"])verification/+(?:\./+)*diagnostics/+[^\s]*Cargo\.toml""", command):
        raise SystemExit(f"UVH FAIL: {path}: invalid or diagnostic tck_command")
    if repo_root and m["profile"] in ("qm-only", "bootstrap-only") and any(k in m for k in _MANIFEST_PATHS):
        raise SystemExit(f"UVH FAIL: {path}: safety declarations require a safety workspace")
    if m["profile"] == "dual-workspace" and any(
            not Path(m[k]["crate_dir"]).is_relative_to("safety-core")
            for k in _MANIFEST_PATHS if isinstance(m.get(k), dict) and "crate_dir" in m[k]):
        raise SystemExit(f"UVH FAIL: {path}: dual-workspace safety checks must target safety-core")
    return m


def crate_name(crate_dir) -> str:
    """The library crate name of `crate_dir`, from its parsed Cargo.toml (package.name with `-` as
    `_`). The checks compile `src/lib.rs` under that name, so a [lib] table naming another path or
    another crate name fails: Cargo would build something the checks do not audit."""
    import tomllib
    path = Path(crate_dir) / "Cargo.toml"
    try:
        doc = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise SystemExit(f"UVH FAIL: {path}: unreadable or invalid TOML: {exc}")
    package, lib = doc.get("package"), doc.get("lib", {})
    raw = package.get("name") if isinstance(package, dict) else None
    name = raw.replace("-", "_") if isinstance(raw, str) else ""
    if not CRATE_NAME.fullmatch(name):
        raise SystemExit(f"UVH FAIL: {path}: package.name {raw!r} is not a plain crate name")
    if not isinstance(lib, dict) or lib.get("path", "src/lib.rs") != "src/lib.rs" or lib.get("name", name) != name:
        raise SystemExit(f"UVH FAIL: {path}: [lib] must keep path = \"src/lib.rs\" and name = {name!r}: {lib!r}")
    return name


def parse_deps(values, own_crate=None) -> list:
    """`--dep <crate_name>=<path to src/lib.rs>` (repeatable, used by check-oracle and check-target-elf)
    -> [(crate_name, resolved src/lib.rs)] in declared order. Fails closed (UVH FAIL) on bad syntax,
    a crate name outside [a-z_][a-z0-9_]*, a duplicate name or the audited crate's own name, a path
    with a symlink component (every component as written, before `..` is collapsed) or that is not
    a regular `<crate>/src/lib.rs`, or a symlink anywhere in the dependency crate tree, its target/,
    .git/ and .lake/ directories included (the receipts record the crate's tree digest)."""
    deps, seen = [], set()
    for v in values:
        name, sep, src = str(v).partition("=")
        if not sep or not src or not CRATE_NAME.fullmatch(name):
            raise SystemExit(f"UVH FAIL: --dep must be <crate_name>=<path to src/lib.rs> with a crate name "
                             f"matching {CRATE_NAME.pattern}: {v!r}")
        if name in seen or name == own_crate:
            raise SystemExit(f"UVH FAIL: --dep {name} is declared twice or names the audited crate itself")
        p = Path(src)
        if raw_path_has_symlink(p) is not None or p.is_symlink() or not p.is_file():
            raise SystemExit(f"UVH FAIL: --dep {name}: {src} is not a regular file reached without symlinks")
        p = p.resolve()
        if p.name != "lib.rs" or p.parent.name != "src":
            raise SystemExit(f"UVH FAIL: --dep {name}: {src} is not a crate's src/lib.rs")
        if links := tree_symlinks(p.parent.parent):
            raise SystemExit(f"UVH FAIL: --dep {name}: symlink inside the dependency crate: {links[0]}")
        seen.add(name)
        deps.append((name, p))
    return deps


def trusted_dep_args(manifest, vendor=None) -> list:
    """verify_slice.sh arguments for a slice manifest's trusted_safety_deps: `--trusted-dep
    <package>=<git_url>#<rev>` pairs for check-workspace-boundary, or, given the verified offline
    vendor directory, `--dep <crate_name>=<vendor>/<package>/src/lib.rs` pairs in declared order for
    check-oracle and check-target-elf."""
    out = []
    for d in load_slice_manifest(manifest)["trusted_safety_deps"]:
        if vendor is None:
            out += ["--trusted-dep", d["package"] + "=" + d["git_url"] + "#" + d["rev"]]
        else:
            out += ["--dep", d["package"].replace("-", "_") + "=" + str(Path(vendor) / d["package"] / "src" / "lib.rs")]
    return out


def dep_records(deps) -> list:
    """The receipt form of parse_deps() output for check-oracle and check-target-elf: an ORDERED JSON
    array (never an object, whose keys Receipt.finish sorts) of {crate, src, path, crate_tree_sha256}
    in exactly the declared and compiled order."""
    return [{"crate": n, "src": str(p), "path": str(p.parent.parent), "crate_tree_sha256": dep_tree_sha256(p.parent.parent)}
            for n, p in deps]


def dep_digest_binding(manifest, vendor, receipts: dict, staged=None, staged_sha256=None,
                       required_consumers=("oracle", "target_elf")) -> list:
    """verify_slice.sh binding of the reviewed trusted safety deps to the IMMUTABLE staging record of
    stage_offline_deps.py (`staged`: the --record path; `staged_sha256`: the record's digest captured
    by the orchestrator right after staging). With deps declared both are required, and the record
    is read exactly once: the bytes that are hashed are the bytes that are judged. The record must
    list the manifest's trusted_safety_deps in declared order (package, rev, reviewed archive
    crate_tree_sha256) with each vendor path and the post-checksum staged_tree_sha256 measured
    when staging finished. check-oracle and check-target-elf must each have compiled exactly that
    ordered list (an ordered JSON array of {crate, src, path, crate_tree_sha256 = staged digest}),
    and the final vendor tree of every dep must still hash to its staged digest. A change made
    after staging therefore fails even when both consumers measured the changed tree. `receipts`
    maps oracle / target_elf to its parsed receipt; with deps declared, a consumer named in
    `required_consumers` (default: both) without a receipt is a problem. [] means bound."""
    deps = load_slice_manifest(manifest)["trusted_safety_deps"]
    want, probs = [], []
    if deps:
        if not vendor:
            return [f"{len(deps)} trusted_safety_deps declared but no verified offline vendor copy was staged"]
        if not isinstance(staged, (str, os.PathLike)):
            return [f"{len(deps)} trusted_safety_deps declared but no stage_offline_deps.py staging record path was given "
                    f"({type(staged).__name__})"]
        if not (isinstance(staged_sha256, str) and _HEX64.fullmatch(staged_sha256)):
            return [f"staging record {staged}: no SHA-256 captured right after staging was given ({staged_sha256!r})"]
        try:
            raw = Path(staged).read_bytes()
            if sha256_bytes(raw) != staged_sha256:
                return [f"staging record {staged} changed after staging (sha256 {sha256_bytes(raw)} != {staged_sha256})"]
            rec = json.loads(raw)
        except (OSError, ValueError, RecursionError) as exc:
            return [f"staging record {staged} is unreadable: {exc}"]
        rdeps = rec.get("deps") if isinstance(rec, dict) else None
        if not (isinstance(rec, dict) and rec.get("schema") == "up-verify-harness-offline-deps-v2"
                and isinstance(rdeps, list) and all(isinstance(r, dict) for r in rdeps)):
            return [f"staging record is not an up-verify-harness-offline-deps-v2 ordered deps array: {str(rec)[:200]}"]
        if [r.get("package") for r in rdeps] != [d["package"] for d in deps]:
            return [f"staging record packages {[r.get('package') for r in rdeps]} != declared order "
                    f"{[d['package'] for d in deps]}"]
        if Path(vendor).name == "vendor":
            config = Path(vendor).parent / "config.toml"
            if not config.is_file() or config.is_symlink() or sha256_file(config) != rec.get("cargo_config_sha256"):
                probs.append("staged safety Cargo config changed")
        if "proofs" in receipts:
            proof = receipts["proofs"].get("inputs", {})
            used = {d["package"]: f"git+{d['git_url']}?rev={d['rev']}#{d['rev']}" for d in deps}
            if proof.get("cargo_config_sha256") != rec.get("cargo_config_sha256") or proof.get("resolved_vendor") != used:
                probs.append("proofs: unbound safety Cargo config or resolved vendor sources")
        for d, r in zip(deps, rdeps):
            path = (Path(vendor) / d["package"]).resolve()
            if r.get("rev") != d["rev"] or r.get("crate_tree_sha256") != d["crate_tree_sha256"] or r.get("path") != str(path):
                probs.append(f"{d['package']}: staging record rev/archive pin/path {r.get('rev')} {r.get('crate_tree_sha256')} "
                             f"{r.get('path')} != reviewed {d['rev']} {d['crate_tree_sha256']} {path}")
            staged_digest = r.get("staged_tree_sha256")
            if not (isinstance(staged_digest, str) and _HEX64.fullmatch(staged_digest)):
                probs.append(f"{d['package']}: staging record has no post-checksum staged_tree_sha256")
                continue
            try:
                now = dep_tree_sha256(path) if path.is_dir() else None
            except (SystemExit, OSError) as exc:  # a symlink or an unreadable file appeared after staging
                now = f"unhashable ({exc})"
            if now != staged_digest:
                probs.append(f"{d['package']}: vendor tree {now} != post-checksum digest {staged_digest} recorded at "
                             f"staging (the vendor copy changed after it was verified)")
            want.append({"crate": d["package"].replace("-", "_"), "src": str(path / "src" / "lib.rs"),
                         "path": str(path), "crate_tree_sha256": staged_digest})
        probs += [f"{k}: no receipt, so the deps it compiled are not bound" for k in required_consumers if k not in receipts]
    for k in ("proofs", "oracle", "target_elf"):
        if k not in receipts:
            continue
        inputs = receipts[k].get("inputs") if isinstance(receipts[k], dict) else None
        got = inputs.get("deps") if isinstance(inputs, dict) else None
        if not isinstance(got, list):
            probs.append(f"{k}: compiled deps are not an ordered JSON array: {got!r}")
        elif got != want:
            probs.append(f"{k}: compiled deps {got} != staged deps in declared order {want}")
    return probs


class Receipt:
    """Collects check results and publishes one atomic JSON receipt."""

    STATUSES = ("PASS", "FAIL", "WARN", "NOT_APPLICABLE")

    def __init__(self, tool: str, out=None, **inputs):
        self.tool, self.out, self.started = tool, out, time.time()
        self.data = {"schema": "up-verify-harness-receipt-v2", "tool": tool, "inputs": inputs,
                     "harness_sha256": harness_digest(), "checks": [], "readiness": dict(READINESS),
                     "PRODUCT_QUALIFICATION_PASS": False}

    def check(self, cid: str, ok, detail="", **extra) -> bool:
        status = ok if isinstance(ok, str) else ("PASS" if ok else "FAIL")
        if status not in self.STATUSES:
            status, detail = "FAIL", f"unknown status {ok!r}: {detail}"
        rec = {"id": cid, "status": status, "detail": detail, **extra}
        self.data["checks"].append(rec)
        line = f"[{status}] {cid}" + (f": {detail}" if detail else "")
        print(line if len(line) < 2000 else line[:2000] + " ...", file=sys.stderr if status == "FAIL" else sys.stdout)
        return status != "FAIL"

    def not_applicable(self, cid: str, reason: str) -> None:
        self.check(cid, "NOT_APPLICABLE", reason)

    @property
    def failed(self) -> list:
        return [c["id"] for c in self.data["checks"] if c["status"] == "FAIL"]

    def finish(self, partial: bool = False, required_checks=(), **extra) -> int:
        """PASS needs all mandatory check IDs to pass and no FAIL. A focused (--only) run is never a PASS: it is
        PARTIAL and exits 3, so no orchestrator can take it for a complete gate."""
        self.data.update(extra)
        passed = {c["id"] for c in self.data["checks"] if c["status"] == "PASS"}
        if not partial:
            needed = sorted(set(required_checks or ()))
            self.data["required_checks"] = needed
            absent = [k for k in needed if k not in passed]
            if not needed or absent:
                self.check("receipt.required_checks", False, f"empty inventory or missing PASS checks: {absent}")
        if (self.failed or partial) and "HOST_VERIFICATION_PASS" in self.data:
            self.data["HOST_VERIFICATION_PASS"] = False
        self.data["verdict"] = "FAIL" if self.failed or not passed else ("PARTIAL" if partial else "PASS")
        self.data["failed_checks"] = self.failed
        self.data["seconds"] = round(time.time() - self.started, 3)
        self.data["readiness"] = dict(READINESS)
        self.data["PRODUCT_QUALIFICATION_PASS"] = False
        if self.out:
            atomic_write_text(self.out, json.dumps(self.data, indent=2, sort_keys=True) + "\n")
        print(f"{self.tool.upper()} {self.data['verdict']} checks={len(self.data['checks'])} "
              f"failed={len(self.failed)} PRODUCTION=NO-GO SILICON_QUALIFICATION=NO-GO ASIL-B=NO-GO")
        return {"PASS": 0, "PARTIAL": 3}.get(self.data["verdict"], 1)


def run(cmd, cwd=None, env=None, log=None, timeout=None, stdin=None):
    """Run a command; return (returncode, combined output). Never raises on failure."""
    try:
        proc = subprocess.run([str(c) for c in cmd], cwd=cwd, env=env, capture_output=True, text=True,
                              errors="replace", timeout=timeout, check=False, stdin=stdin)
        rc, out = proc.returncode, proc.stdout + proc.stderr
    except (OSError, subprocess.TimeoutExpired) as exc:
        rc, out = 124 if isinstance(exc, subprocess.TimeoutExpired) else 127, f"{type(exc).__name__}: {exc}"
    if log:
        Path(log).parent.mkdir(parents=True, exist_ok=True)
        with open(log, "a", encoding="utf-8") as fh:
            fh.write(f"$ {' '.join(map(str, cmd))}\n{out}\n# exit_code={rc}\n")
    return rc, out


ALLOWED_PAIRS = ((4, 5), (6, 7), (8, 9), (10, 11), (12, 13), (14, 15))
INTRASLOT_COLUMNS = ("wave", "index", "role_or_arch", "phase", "cpu", "pid", "start_ns", "end_ns", "rc", "reason_code")
_TASKSET = "/usr/bin/taskset"
_BWRAP = "/usr/bin/bwrap"


def paired_cpus(serial: bool = False) -> tuple[tuple[int, int] | None, str]:
    """Return the assigned allowed 2-core pair from actual process affinity, or (None, reason)."""
    if serial:
        return None, "serial_flag"
    try:
        aff = tuple(sorted(os.sched_getaffinity(0)))
    except (AttributeError, OSError):
        return None, "affinity_unavailable"
    if aff in ALLOWED_PAIRS:
        return aff, "ok"
    return None, "affinity_" + "_".join(map(str, aff)) + "_not_allowed_pair"


def isolated_argv(cpu: int, scratch: Path, cwd: Path, cmd: list, ro_files: tuple = ()) -> list[str]:
    """Build fixed argv prefix pinning one worker to `cpu` inside an unprivileged read-only bwrap view."""
    scratch_p, cwd_p = Path(scratch), Path(cwd)
    for p in (scratch_p, cwd_p, *(Path(r) for r in ro_files)):
        if raw_path_has_symlink(p) is not None or not p.exists():
            raise ValueError(f"isolated path missing or crosses symlink: {p}")
    argv = [
        _TASKSET, "-c", str(cpu),
        _BWRAP, "--die-with-parent", "--unshare-pid",
        "--ro-bind", "/", "/",
        "--proc", "/proc",
        "--dev", "/dev",
        "--bind", str(scratch_p.resolve()), str(scratch_p.resolve()),
    ]
    for ro in ro_files:
        rp = str(Path(ro).resolve())
        argv += ["--ro-bind", rp, rp]
    argv += ["--chdir", str(cwd_p.resolve()), "--", *[str(x) for x in cmd]]
    return argv


def probe_paired_isolation(cpus: tuple[int, int], probe_root: Path, protected_paths: list,
                           *, ro_overlay: bool = False) -> tuple[bool, str]:
    """Probe taskset + bwrap read-only view, matching device/inode, and private writes before dispatch."""
    for exe in (_TASKSET, _BWRAP):
        if not (Path(exe).is_file() and os.access(exe, os.X_OK)):
            return False, f"missing_{Path(exe).name}"
    probe_root = Path(probe_root)
    if raw_path_has_symlink(probe_root) is not None:
        return False, "probe_root_symlink"
    prot = []
    for raw in protected_paths:
        if raw is None:
            continue
        p = Path(raw)
        if raw_path_has_symlink(p) is not None or not p.exists():
            return False, f"protected_invalid_{p.name}"
        rp = p.resolve()
        if overlaps(probe_root.resolve() if probe_root.exists() else probe_root, rp):
            return False, "probe_overlaps_protected"
        st = rp.stat()
        prot.append((str(rp), st.st_dev, st.st_ino, rp.is_dir()))
    probe_root.mkdir(parents=True, exist_ok=True)
    d = Path(tempfile.mkdtemp(prefix="bwrap-probe-", dir=probe_root))
    try:
        (d / "tmp").mkdir()
        ro_files = ()
        if ro_overlay:
            (d / "cfg").mkdir()
            cfg = d / "cfg/config.toml"
            cfg.write_text("# probe\n", encoding="utf-8")
            ro_files = (cfg,)
        script = (
            "import json, os, sys; from pathlib import Path\n"
            "cpu, d, prot, ro = int(sys.argv[1]), Path(sys.argv[2]), json.loads(sys.argv[3]), sys.argv[4]\n"
            "if sorted(os.sched_getaffinity(0)) != [cpu]: sys.exit('affinity_mismatch')\n"
            "for path, dev, ino, is_dir in prot:\n"
            "    st = os.stat(path)\n"
            "    if st.st_dev != dev or st.st_ino != ino: sys.exit('inode_mismatch')\n"
            "    try:\n"
            "        if is_dir:\n"
            "            fd = os.open(os.path.join(path, '.uvh-ro-probe'), os.O_CREAT | os.O_WRONLY, 0o600)\n"
            "        else:\n"
            "            fd = os.open(path, os.O_WRONLY | os.O_APPEND)\n"
            "        os.close(fd); sys.exit('protected_writable')\n"
            "    except OSError:\n"
            "        pass\n"
            "if ro:\n"
            "    try:\n"
            "        fd = os.open(ro, os.O_WRONLY | os.O_APPEND); os.close(fd); sys.exit('overlay_writable')\n"
            "    except OSError:\n"
            "        pass\n"
            "p = d / 'tmp' / f'ok-{cpu}'; p.write_text('ok', encoding='utf-8')\n"
            "if p.read_text(encoding='utf-8') != 'ok': sys.exit('scratch_readback')\n"
        )
        for cpu in cpus:
            argv = isolated_argv(
                cpu, d, d,
                [sys.executable, "-IB", "-c", script, str(cpu), str(d), json.dumps(prot),
                 str(ro_files[0]) if ro_files else ""],
                ro_files=ro_files,
            )
            rc, out = run(argv, cwd=d, env=base_env(TMPDIR=d / "tmp"), timeout=15)
            if rc != 0:
                reason = re.sub(r"[^A-Za-z0-9_.-]+", "_", out.strip().splitlines()[-1] if out.strip() else f"rc_{rc}")[:60]
                return False, f"probe_cpu{cpu}_{reason}"
        return True, "ok"
    except (OSError, ValueError) as exc:
        return False, f"probe_error_{type(exc).__name__}"
    finally:
        shutil.rmtree(d, ignore_errors=True)


def _tsv_token(value) -> str:
    s = re.sub(r"[\t\r\n ]+", "_", str(value)).strip("_")
    return s or "none"


def write_intraslot_tsv(path, rows: list[dict], *, append: bool = False) -> None:
    """Write fixed-column monotonic intraslot telemetry outside JSON receipts."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    need_header = not append or not path.exists() or path.stat().st_size == 0
    mode = "a" if append else "w"
    with open(path, mode, encoding="utf-8") as fh:
        if need_header:
            fh.write("\t".join(INTRASLOT_COLUMNS) + "\n")
        for row in rows:
            fh.write("\t".join(_tsv_token(row.get(col, "none")) for col in INTRASLOT_COLUMNS) + "\n")


def _terminate_pgid(pgid: int, proc: subprocess.Popen, grace_s: float) -> None:
    """Terminate and reap one owned child process group without affecting parent or sibling groups."""
    if pgid > 0 and pgid != os.getpgrp():
        try:
            os.killpg(pgid, signal.SIGTERM)
        except ProcessLookupError:
            pass
    deadline = time.monotonic() + max(grace_s, 0.1)
    while proc.poll() is None and time.monotonic() < deadline:
        time.sleep(0.02)
    if proc.poll() is None and pgid > 0 and pgid != os.getpgrp():
        try:
            os.killpg(pgid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        pass


def _run_wave(jobs: list[dict], *, grace_s: float = 5.0) -> tuple[list[dict], list[dict], int | None]:
    """Private supervisor for two (or N) indexed jobs with independent process groups and deadlines.

    Starts step 0 of every job before waiting, polls each independently, advances each successful
    step to its next step without waiting on the sibling, isolates ordinary failures and timeouts
    to the failing process group, and forwards INT/TERM/HUP to all owned groups before reaping.
    Returns (ordered_results, ordered_tsv_rows, interrupted_signal_or_None).
    """
    ordered = sorted(jobs, key=lambda j: j["index"])
    interrupted = [None]
    state = []
    old_handlers = {}

    def on_sig(signum, _frame):
        if interrupted[0] is None:
            interrupted[0] = signum

    def open_exclusive(path: Path) -> int:
        if path.is_symlink():
            raise OSError(f"log path is a symlink: {path}")
        path.parent.mkdir(parents=True, exist_ok=True)
        return os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)

    def close_fds(st: dict) -> None:
        for k in ("out_fd", "err_fd"):
            fd = st.get(k)
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
                st[k] = None

    def record_step(st: dict, phase: str, pid: int, start_ns: int, end_ns: int, rc: int, reason: str,
                    ok: bool, start_off: int, end_off: int) -> None:
        st["step_results"].append({
            "phase": phase, "pid": pid, "start_ns": start_ns, "end_ns": end_ns,
            "rc": rc, "reason_code": reason, "ok": ok,
            "start_offset": start_off, "end_offset": end_off,
        })
        st["tsv_rows"].append({
            "wave": st["job"]["wave"], "index": st["job"]["index"], "role_or_arch": st["job"]["role"],
            "phase": phase, "cpu": st["job"]["cpu"], "pid": pid,
            "start_ns": start_ns, "end_ns": end_ns, "rc": rc, "reason_code": reason,
        })

    def block_remaining(st: dict, from_idx: int, why: str) -> None:
        for rem in st["job"]["steps"][from_idx:]:
            record_step(st, rem["phase"], 0, 0, 0, -1, why, False, 0, 0)

    def spawn_step(st: dict, step_idx: int) -> None:
        job = st["job"]
        step = job["steps"][step_idx]
        st["step_idx"] = step_idx
        start_off = os.fstat(st["out_fd"]).st_size if st["out_fd"] is not None else 0
        st["start_off"] = start_off
        st["start_ns"] = time.monotonic_ns()
        st["start_mono"] = time.monotonic()
        argv = [str(x) for x in step["argv"]]
        try:
            proc = subprocess.Popen(
                argv, cwd=job["cwd"], env=job["env"],
                stdin=subprocess.DEVNULL,
                stdout=st["out_fd"],
                stderr=st["err_fd"] if st["err_fd"] is not None else st["out_fd"],
                shell=False, close_fds=True, start_new_session=True,
            )
            st["proc"] = proc
            st["pgid"] = proc.pid
        except OSError as exc:
            end_ns = time.monotonic_ns()
            msg = f"spawn_error_{type(exc).__name__}"
            if st["err_fd"] is not None or st["out_fd"] is not None:
                try:
                    os.write(st["err_fd"] if st["err_fd"] is not None else st["out_fd"],
                             f"{type(exc).__name__}: {exc}\n".encode("utf-8", errors="replace"))
                except OSError:
                    pass
            end_off = os.fstat(st["out_fd"]).st_size if st["out_fd"] is not None else 0
            record_step(st, step["phase"], 0, st["start_ns"], end_ns, 127, msg, False, start_off, end_off)
            block_remaining(st, step_idx + 1, f"blocked_by_{step['phase']}")
            st["proc"] = None
            st["done"] = True
            close_fds(st)

    for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        try:
            old_handlers[sig] = signal.signal(sig, on_sig)
        except (ValueError, OSError):
            pass

    try:
        for job in ordered:
            st = {"job": job, "out_fd": None, "err_fd": None, "proc": None, "pgid": 0,
                  "step_idx": 0, "done": False, "step_results": [], "tsv_rows": [],
                  "start_ns": 0, "start_mono": 0.0, "start_off": 0}
            state.append(st)
            if job.get("pre_failed"):
                reason = str(job["pre_failed"])
                block_remaining(st, 0, reason)
                st["done"] = True
                continue
            try:
                if job.get("separate_streams"):
                    st["out_fd"] = open_exclusive(Path(job["stdout_path"]))
                    st["err_fd"] = open_exclusive(Path(job["stderr_path"]))
                else:
                    st["out_fd"] = open_exclusive(Path(job["log_path"]))
            except OSError as exc:
                record_step(st, job["steps"][0]["phase"], 0, time.monotonic_ns(), time.monotonic_ns(),
                            126, f"log_open_error_{type(exc).__name__}", False, 0, 0)
                block_remaining(st, 1, "blocked_by_log_open")
                st["done"] = True
                close_fds(st)

        # Start step 0 of EVERY eligible job before waiting.
        for st in state:
            if not st["done"]:
                if not st["job"]["steps"]:
                    st["done"] = True
                    close_fds(st)
                else:
                    spawn_step(st, 0)

        # Poll independently until every job completes or interruption terminates all groups.
        while any(not st["done"] for st in state):
            if interrupted[0] is not None:
                sig = interrupted[0]
                for st in state:
                    if st["proc"] is not None:
                        _terminate_pgid(st["pgid"], st["proc"], grace_s)
                        end_ns = time.monotonic_ns()
                        end_off = os.fstat(st["out_fd"]).st_size if st["out_fd"] is not None else 0
                        step = st["job"]["steps"][st["step_idx"]]
                        record_step(st, step["phase"], st["proc"].pid, st["start_ns"], end_ns,
                                    128 + sig, f"interrupted_sig_{sig}", False, st["start_off"], end_off)
                        block_remaining(st, st["step_idx"] + 1, f"interrupted_sig_{sig}")
                        st["proc"] = None
                        st["done"] = True
                        close_fds(st)
                break

            progressed = False
            now_mono = time.monotonic()
            for st in state:
                if st["done"] or st["proc"] is None:
                    continue
                step = st["job"]["steps"][st["step_idx"]]
                raw_rc = st["proc"].poll()
                timeout = step.get("timeout")
                if raw_rc is None:
                    if timeout is not None and (now_mono - st["start_mono"]) > timeout:
                        pid = st["proc"].pid
                        _terminate_pgid(st["pgid"], st["proc"], grace_s)
                        end_ns = time.monotonic_ns()
                        end_off = os.fstat(st["out_fd"]).st_size if st["out_fd"] is not None else 0
                        record_step(st, step["phase"], pid, st["start_ns"], end_ns,
                                    124, "timeout", False, st["start_off"], end_off)
                        block_remaining(st, st["step_idx"] + 1, f"blocked_by_{step['phase']}")
                        st["proc"] = None
                        st["done"] = True
                        close_fds(st)
                        progressed = True
                    continue

                # Step finished
                progressed = True
                pid = st["proc"].pid
                end_ns = time.monotonic_ns()
                st["proc"] = None
                end_off = os.fstat(st["out_fd"]).st_size if st["out_fd"] is not None else 0
                rc = (128 + (-raw_rc)) if raw_rc < 0 else raw_rc
                reason = "ok" if raw_rc == 0 else (f"signal_{-raw_rc}" if raw_rc < 0 else f"exit_{raw_rc}")
                step_ok = raw_rc == 0
                if step_ok and step.get("validate") is not None:
                    try:
                        v_ok, v_why = step["validate"](st["job"], st["step_idx"], {
                            "rc": rc, "start_offset": st["start_off"], "end_offset": end_off,
                        })
                    except Exception as exc:
                        v_ok, v_why = False, f"validate_error_{type(exc).__name__}"
                    if not v_ok:
                        step_ok, reason = False, v_why or "validation_failed"
                record_step(st, step["phase"], pid, st["start_ns"], end_ns, rc, reason,
                            step_ok, st["start_off"], end_off)
                next_idx = st["step_idx"] + 1
                if step_ok and next_idx < len(st["job"]["steps"]) and interrupted[0] is None:
                    spawn_step(st, next_idx)
                else:
                    if next_idx < len(st["job"]["steps"]):
                        block_remaining(st, next_idx, f"blocked_by_{step['phase']}")
                    st["done"] = True
                    close_fds(st)
            if not progressed:
                time.sleep(0.02)
    finally:
        for st in state:
            if st["proc"] is not None:
                _terminate_pgid(st["pgid"], st["proc"], grace_s)
                st["proc"] = None
            close_fds(st)
        for sig, h in old_handlers.items():
            try:
                signal.signal(sig, h)
            except (ValueError, OSError):
                pass

    results = []
    tsv_rows = []
    for st in state:
        results.append({
            "index": st["job"]["index"],
            "wave": st["job"]["wave"],
            "role": st["job"]["role"],
            "cpu": st["job"]["cpu"],
            "steps": st["step_results"],
            "all_ok": bool(st["step_results"]) and all(s["ok"] for s in st["step_results"]),
        })
        tsv_rows.extend(st["tsv_rows"])
    return results, tsv_rows, interrupted[0]


_TEST_HEADER = re.compile(r"\s+(?:Running (?:unittests |tests|benches|\S+\.rs)|Doc-tests )")
_TEST_RESULT = re.compile(r"test result: ok\. (\d+) passed; 0 failed; \d+ ignored; \d+ measured; \d+ filtered out\b.*")


def count_passed(text: str) -> int:
    """Tests passed in a `cargo test` / `cargo miri test` log: a `Running ...` / `Doc-tests ...` header
    arms the counter and only the next fully shaped `test result: ok.` line counts, once. Text that a
    build script or a test prints is not a header. This keeps the count honest; it is not a trust
    boundary (a slice author can always write an empty #[test])."""
    total, armed = 0, False
    for line in text.splitlines():
        if _TEST_HEADER.match(line):
            armed = True
        elif armed and (m := _TEST_RESULT.fullmatch(line)):
            total, armed = total + int(m.group(1)), False
    return total


def validate_miri_output(log_path, setup_bytes: int) -> tuple[bool, int, str]:
    """Validate one completed Miri target log: readable regular file, grep UB/leak exit 1, positive counted tests."""
    p = Path(log_path)
    if p.is_symlink() or not p.is_file():
        return False, 0, "Miri log missing or symlink"
    try:
        raw = p.read_bytes()
    except OSError as exc:
        return False, 0, f"Miri log unreadable: {exc}"
    if not isinstance(setup_bytes, int) or setup_bytes < 0 or setup_bytes > len(raw):
        return False, 0, f"invalid Miri setup byte offset {setup_bytes}"
    try:
        gres = subprocess.run(["grep", "-qiE", "Undefined Behavior|memory leak", str(p)],
                              stdin=subprocess.DEVNULL, capture_output=True, check=False)
    except OSError as exc:
        return False, 0, f"Miri UB/leak grep failed: {exc}"
    if gres.returncode == 0:
        return False, 0, "Miri log contains Undefined Behavior or memory leak"
    if gres.returncode != 1:
        return False, 0, f"Miri UB/leak scan error (grep exit={gres.returncode})"
    full_text = raw.decode("utf-8", errors="replace")
    test_text = raw[setup_bytes:].decode("utf-8", errors="replace")
    n_full = count_passed(full_text)
    n_test = count_passed(test_text)
    if n_test <= 0 or n_test != n_full:
        return False, 0, f"invalid Miri test count (test={n_test}, full={n_full})"
    return True, n_test, f"{n_test} tests passed (counted)"


def toolchain_pins() -> dict:
    return load_json(HARNESS / "registry" / "TOOLCHAIN_PINS.json")


def rustc_pin_problem(rustc, pin=None) -> str:
    """"" when `rustc -Vv` reports exactly the pinned stable release and commit-hash, else why not.
    This checks what the executable says about itself; it does not authenticate the executable."""
    pin = pin or toolchain_pins()["stable"]
    rc, out = run([rustc, "-Vv"])
    said = dict(line.split(": ", 1) for line in out.splitlines() if ": " in line)
    want = {"release": pin["release"], "commit-hash": pin["commit"]}
    got = {k: said.get(k) for k in want}
    return "" if rc == 0 and got == want else f"{rustc} reports {got} (exit {rc}), pinned {want}"


def lean_pin_problem(project) -> str:
    """"" when the project's lean-toolchain file names exactly the pinned Lean toolchain, else why not."""
    pin, path = toolchain_pins()["lean"]["toolchain"], Path(project) / "lean-toolchain"
    try:
        have = path.read_text(encoding="utf-8").strip()
    except (OSError, ValueError) as exc:
        return f"lean-toolchain is unreadable: {exc}"
    return "" if have == pin else f"lean-toolchain names {have!r}, pinned {pin!r}"


def tool_record(tool, manager=None, cwd=None) -> dict:
    """{path, sha256} of the executable a check runs, for the receipt. `manager` (rustup, elan)
    resolves a proxy to the executable it selects in `cwd`. Recorded for review, not pinned."""
    path, mgr = shutil.which(str(tool)), shutil.which(manager) if manager else None
    if path and mgr and Path(path).parent == Path(mgr).parent:  # a proxy lives beside its manager
        rc, out = run([mgr, "which", Path(path).name], cwd=cwd)
        path = out.strip() if rc == 0 else path
    if not path or not Path(path).is_file():
        return {"path": None, "sha256": None}
    return {"path": str(Path(path).resolve()), "sha256": sha256_file(path)}


def base_env(**extra) -> dict:
    env = {k: os.environ[k] for k in ("PATH", "HOME", "RUSTUP_HOME", "ELAN_HOME", "CARGO_HOME", "TMPDIR",
                                      "LEAN_NUM_THREADS", "CARGO_BUILD_JOBS", "RAYON_NUM_THREADS")
           if k in os.environ}
    env.update({"LC_ALL": "C.UTF-8", "PYTHONDONTWRITEBYTECODE": "1", "CARGO_TERM_COLOR": "never", "CARGO_INCREMENTAL": "0"})
    env.update({k: str(v) for k, v in extra.items()})
    return env


def stable_tools():
    """Resolve one installation for metadata and native work, independent of directory overrides."""
    pin = toolchain_pins()["stable"]
    channel = pin["toolchain"]
    rc, path = run(["rustup", "which", "--toolchain", channel, "rustc"])
    if rc:
        raise ValueError(f"{channel}: {path}")
    bindir = Path(path.strip()).parent
    problem = rustc_pin_problem(bindir / "rustc", pin)
    if problem:
        raise ValueError(problem)
    info = {"channel": channel, "bindir": str(bindir), "rustc": pin["commit"], "release": pin["release"],
            "rustc_path": str(bindir / "rustc"), "cargo_path": str(bindir / "cargo")}
    for tool in ("cargo", "clippy-driver"):
        rc, out = run([bindir / tool, "-V"])
        version = pin["release"] if tool == "cargo" else "0.1." + pin["release"].split(".")[1]
        if rc or not out.startswith(("cargo" if tool == "cargo" else "clippy") + " " + version + " ") or (
                tool != "cargo" and pin["commit"][:9] not in out):
            raise ValueError(f"{bindir / tool}: {out!r} differs from {pin}")
        info[tool] = out.strip()
    return info


_ANSI_ESC = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])")
_LIBTEST_OK = re.compile(
    r"^\s*test (?:[A-Za-z_][A-Za-z0-9_:$-]*(?: - should panic)?|"
    r"\S+\.rs - [A-Za-z0-9_:.<>]+ \(line \d+\)(?: - (?:compile(?: fail)?|should panic))?)"
    r" \.\.\. ok\s*$"
)


def tck_summary(text):
    """One complete, unambiguous scenario result across the entire combined log."""
    candidates = []
    for raw_line in text.splitlines():
        line = _ANSI_ESC.sub("", raw_line)
        # A passing feature row includes a free-form scenario title and a step count.
        # The title may itself describe a failed operation.
        if re.fullmatch(r"\s*PASS\s+\S+\.feature:\d+ \[.+\] .+ \(\d+ steps?\)\s*", line):
            continue
        # Complete successful libtest rows (e.g. `test steps::pending::retry ... ok`)
        # are not Gherkin step outcomes.
        if _LIBTEST_OK.fullmatch(line):
            continue
        if re.match(r"\s*(?:\[[^\]]+\]\s*)*(?:FAIL(?:ED)?|SKIP(?:PED)?|UNDEFINED|PENDING)\b", line):
            return None
        if re.match(r"\s*error:\s*(?:test failed\b|doctest failed\b|\d+ targets? failed\b|process didn't exit successfully\b)", line, re.I):
            return None
        if re.match(r"\s*test (?:result:\s*FAILED\b|.+ \.\.\. FAILED\b)", line):
            return None
        if re.search(r"(?:^|[\s:\]|>])FAILED(?:\s|$|[.,:;!])|\.\.\.\s*FAILED\b", line):
            return None
        if re.search(r"\b(?:scenarios?|steps?)\b", line, re.I) and re.search(
                r"\b(?:failed|skipped|undefined|pending)\b", line, re.I):
            return None
        if re.search(r"\b\d+\s+scenarios?\b|^\s*scenarios?\s*[:(]", line, re.I):
            candidates.append(line)
    if len(candidates) == 1:
        match = re.fullmatch(r"[ \t]*([1-9][0-9]*) scenarios? \(([1-9][0-9]*) passed\)[ \t]*", candidates[0])
        if match and match[1] == match[2]:
            return candidates[0].strip()
    return None
