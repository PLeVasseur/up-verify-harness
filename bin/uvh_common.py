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


def tree_sha256(root, skip=("target", ".lake", ".git"), nested_skip=False, cargo_targets=False) -> str:
    """Digest of every regular file below `root` (sorted relative path + content digest). The `skip`
    names are ignored ONLY as top-level entries of `root` (root/target, root/.lake and root/.git:
    build output and VCS data), so a nested source directory such as src/target/mod.rs is always
    hashed. nested_skip=True skips them at any depth; only the repository snapshot of verify_slice.sh
    (whose scratch copy deletes every target/ directory) and the harness digest use it. A symlink in
    the hashed part fails closed. cargo_targets=True additionally skips, at any depth, exactly the
    Cargo build directories (a `target` directory beside a Cargo.toml; see is_cargo_build_dir), and
    nothing else named target: verify_slice.sh hashes its repository snapshot this way."""
    root = Path(root)
    h = hashlib.sha256()
    files = []
    for cur, dirs, names in os.walk(root, followlinks=False):
        rel_cur = Path(cur).relative_to(root)
        for n in sorted(dirs):
            rel = rel_cur / n
            if (n in skip and (nested_skip or rel_cur == Path("."))) or (cargo_targets and is_cargo_build_dir(root / rel)):
                dirs.remove(n)
            elif (root / rel).is_symlink():
                raise SystemExit(f"UVH FAIL: symlink inside audited tree: {root / rel}")
        for n in names:
            rel = rel_cur / n
            if n in skip and (nested_skip or rel_cur == Path(".")):
                continue
            if (root / rel).is_symlink():
                raise SystemExit(f"UVH FAIL: symlink inside audited tree: {root / rel}")
            if (root / rel).is_file():
                files.append(rel)
    for rel in sorted(files):  # Path order (by component), exactly as before
        h.update(f"{rel.as_posix()}\0{sha256_file(root / rel)}\n".encode())
    return h.hexdigest()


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
    """Delete every Cargo build directory below `root` (verify_slice.sh's scratch copy) and return
    their paths; every other directory named target is kept."""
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
    def arr(v):
        return [v] if isinstance(v, str) else (v if isinstance(v, list) else None)
    roots = arr(lib.get("roots", [lib.get("name")]))
    globs = arr(lib["globs"]) if "globs" in lib else roots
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


def lake_redirects(pdir, trusted=(), gen=None, pinned_git=False) -> list[str]:
    """A02 Lake binding, shared by check-proofs and check-oracle: every way a Lake build of `pdir`
    could compile UPProtocol* (or, given `gen`, the generated `<gen>.Funs` / `<gen>.Types`) from
    files other than the verified ones in `pdir`. [] means bound.

    Root package: only a lakefile.toml is accepted, and only its reviewed keys (no moreLeanArgs,
    buildDir, ...; leanOptions limited); it declares exactly one `[[lean_lib]] name = "UPProtocol"`
    and that entry is bare (Lake 5.0.0 resolves a module in the root package first, and a second
    provider then fails the build as ambiguous); no package, lean_lib or lean_exe sets a srcDir; every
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
    its top level or among its top-level build artifacts."""
    pdir = Path(pdir)
    root = pdir.resolve()
    trusted = [Path(t).resolve() for t in trusted]
    if (pdir / "lakefile.lean").exists() or not (pdir / "lakefile.toml").is_file():
        return ["only a lakefile.toml (no lakefile.lean) is accepted, so the UPProtocol origin is reviewable"]
    cfg = lake_toml(pdir)
    if cfg is None:
        return ["lakefile.toml is unreadable or invalid TOML"]
    out = _config_problems(cfg, "root lakefile.toml")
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
                roots = e.get("roots", [e["name"]])
                globs = e.get("globs", roots)
                pats = [*roots, *globs] if isinstance(roots, list) and isinstance(globs, list) else None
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
    man = pdir / "lake-manifest.json"
    try:
        mdoc = load_json(man) if man.is_file() else {}
    except (OSError, ValueError) as exc:
        mdoc = {}
        out.append(f"lake-manifest.json is unreadable: {exc}")
    if not isinstance(mdoc, dict):
        out.append(f"lake-manifest.json is not a JSON object: {type(mdoc).__name__}")
        mdoc = {}
    if str(mdoc.get("packagesDir", _PACKAGES)).rstrip("/") != _PACKAGES:
        out.append(f"lake-manifest.json packagesDir={mdoc.get('packagesDir')!r} (only {_PACKAGES} is accepted)")
    mpkgs = [p for p in _entries(mdoc.get("packages", [])) if isinstance(p, dict) and isinstance(p.get("name"), str)]
    out += [f"lake-manifest.json package is not a named table: {p!r}"
            for p in _entries(mdoc.get("packages", [])) if not (isinstance(p, dict) and isinstance(p.get("name"), str))]
    by_name = {p["name"]: p for p in mpkgs}

    def toolchain(rd: Path, name: str):
        """The manifest entry (or {}) when rd is exactly a harness-staged toolchain package, else None."""
        if rd in trusted and rd != pkgs.resolve():  # the caller staged exactly this package directory
            entry = next((p for p in mpkgs if p.get("type") == "path" and (pdir / str(p.get("dir", ""))).resolve() == rd), None)
            return None if entry is not None and entry["name"] != name else (entry or {})
        if rd.parent in trusted and rd.name == name and name in by_name and by_name[name].get("type") != "path":
            return by_name[name]
        return None

    todo = []  # (label, directory, name)
    for req in _entries(cfg.get("require", [])):
        todo += _require_dirs(pdir, pkgs, req, "root", out)
    for pkg in mpkgs:
        d = pdir / str(pkg.get("dir", "")) if pkg.get("type") == "path" else pkgs / pkg["name"] / str(pkg.get("subDir") or "")
        todo.append((f"manifest package {pkg['name']}", d, pkg["name"]))
    if pkgs.is_dir():
        todo += [(f"staged package {d.name}", d, d.name) for d in sorted(pkgs.iterdir())]
    seen = set()
    while todo:
        label, d, name = todo.pop(0)
        if not d.is_dir():
            out.append(f"{label}: dependency directory {d} is not staged (an unavailable dependency could be "
                       f"fetched at build time)")
            continue
        rd = d.resolve()
        if (rd, name) in seen:
            continue
        seen.add((rd, name))
        tc = toolchain(rd, name)
        if tc is None and not rd.is_relative_to(root):
            out.append(f"{label} ({d}) lies outside the slice's Lake project {root}: a slice dependency must be "
                       f"staged inside it (only the harness-staged toolchain packages may lie elsewhere)")
        entry = by_name.get(name) if name in by_name else None
        if entry is not None:
            cf, mf = entry.get("configFile", "lakefile"), entry.get("manifestFile", "lake-manifest.json")
            ok_cf = _CONFIG_FILES if tc is not None else ("lakefile", "lakefile.toml")
            if cf not in ok_cf or (cf != "lakefile" and not (rd / str(cf)).is_file()) or mf != "lake-manifest.json":
                out.append(f"{label} ({d}): lake-manifest.json configFile={cf!r} manifestFile={mf!r}; "
                           f"Lake loads exactly that file, so only {list(ok_cf)} (present in the package) and "
                           f"lake-manifest.json are accepted")
        hits, links = _walk_dep(rd, protected if tc is None else ("UPProtocol",))
        if spec := [h for h in hits if h.split("/")[-1].split(".")[0] == "UPProtocol"]:
            out.append(f"{label} ({d}) ships UPProtocol sources or artifacts: {spec[:4]}")
        if tc is not None:  # harness-staged pinned toolchain package: lakefile.lean allowed, identity checked
            out += _toolchain_problems(label, d, rd, tc, gen, links, pinned_git)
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
            todo += _require_dirs(rd, pkgs, req, label, out)
    return out


def _toolchain_problems(label, d, rd: Path, entry: dict, gen, links, pinned_git) -> list:
    """Identity and shape of one harness-staged toolchain package (see lake_redirects)."""
    out = []
    if gen and any((rd / x).exists() or (rd / ".lake/build/lib/lean" / x).exists()
                   for x in (gen, f"{gen}.lean", f"{gen}.olean", f"{gen}.ilean")):
        out.append(f"{label} ({d}) ships a top-level {gen} module or artifact")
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


def _require_dirs(base: Path, pkgs: Path, req, owner: str, out: list) -> list:
    """Directory a parsed `require` entry resolves to: a `path`/`source = {type = "path", dir}`
    package relative to the requiring package, else the fetched copy in the root packagesDir."""
    if not isinstance(req, dict) or not isinstance(req.get("name"), str):
        out.append(f"{owner} require entry is not a named table: {req!r}")
        return []
    src = req.get("source") if isinstance(req.get("source"), dict) else {}
    if isinstance(req.get("path"), str):
        return [(f"{owner} requires {req['name']} (path)", base / req["path"], req["name"])]
    if src.get("type") == "path" and isinstance(src.get("dir"), str):
        return [(f"{owner} requires {req['name']} (source path)", base / src["dir"], req["name"])]
    sub = req.get("subDir") or src.get("subDir") or ""
    return [(f"{owner} requires {req['name']} (fetched)", pkgs / req["name"] / str(sub), req["name"])]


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
# `run_cmds`), or the word is the last component of a dotted name whose ASCII identifier run starts
# with a letter or `_` (`Gen.State.impl.initialize`, an Aeneas method name). So `builtin_initialize`,
# `1run_cmd`, `x»run_elab`, ` .initialize` or `0x1.run_cmd` are reported.
LEAN_BUILD_EXEC = re.compile(r"#eval|#guard|(?:run_cmd|run_elab|run_meta|run_tac|initialize)(?![A-Za-z0-9_'!?])")
_ID_RUN = re.compile(r"[A-Za-z0-9_'!?]+\Z")


def _dotted_tail(text: str, k: int) -> bool:
    """Whether the word at offset k is the last component of a dotted identifier `<id>.<word>`."""
    run = _ID_RUN.search(text, 0, k - 1) if k >= 2 and text[k - 1] == "." else None
    return run is not None and (run.group(0)[0].isalpha() or run.group(0)[0] == "_")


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


def has_workspace_inheritance(doc) -> bool:
    if isinstance(doc, dict):
        return doc.get("workspace") is True or any(has_workspace_inheritance(v) for v in doc.values())
    if isinstance(doc, list):
        return any(has_workspace_inheritance(v) for v in doc)
    return False


def git_bytes(repo, *args) -> bytes:
    env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "HOME": "/nonexistent", "GIT_CONFIG_NOSYSTEM": "1",
           "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_NO_REPLACE_OBJECTS": "1", "GIT_TERMINAL_PROMPT": "0"}
    # Repository-local config is still read by git: neutralise the hooks and fsmonitor it could name.
    proc = subprocess.run(["git", "--no-optional-locks", "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false",
                           "-C", str(repo), *args], env=env,
                          capture_output=True, check=False)
    if proc.returncode:
        raise SystemExit(f"UVH FAIL: git {' '.join(args)} in {repo}: {proc.stderr.decode(errors='replace').strip()}")
    return proc.stdout


def load_registry() -> dict:
    return load_json(HARNESS / "registry" / "ECOSYSTEM_REPO_REGISTRY.json")


def registry_repo(registry: dict, role: str) -> dict:
    if role in PARKED_ROLES:
        raise SystemExit(f"UVH FAIL: STOP-1: {role} is a parked write-forbidden repository")
    hits = [r for r in registry["repositories"] if r["repo_role"] == role]
    if len(hits) != 1:
        raise SystemExit(f"UVH FAIL: unknown repo role {role!r}")
    return hits[0]


PROFILES = ("pure-core", "dual-workspace", "shell-only", "audited-binding", "bootstrap-only")


def load_slice_manifest(path, repo_root=None) -> dict:
    """Load and minimally validate an `up-verify-harness-slice-v2` manifest."""
    m = load_json(path)
    if m.get("schema") != "up-verify-harness-slice-v2":
        raise SystemExit(f"UVH FAIL: {path}: schema must be up-verify-harness-slice-v2")
    if m.get("profile") not in PROFILES:
        raise SystemExit(f"UVH FAIL: {path}: profile must be one of {PROFILES}")
    if not re.fullmatch(r"[a-z0-9][a-z0-9._-]*", str(m.get("slice_id", ""))):
        raise SystemExit(f"UVH FAIL: {path}: invalid slice_id")
    registry_repo(load_registry(), str(m.get("repo_role", "")))  # required; parked roles fail STOP-1
    m.setdefault("trusted_safety_deps", [])
    for d in m["trusted_safety_deps"]:
        if not (isinstance(d, dict) and all(isinstance(d.get(k), str) and d[k] for k in
                                            ("package", "repo_role", "git_url", "rev", "subdir", "crate_tree_sha256"))
                and re.fullmatch(r"[0-9a-f]{40}", d["rev"])):
            raise SystemExit(f"UVH FAIL: {path}: malformed trusted_safety_deps entry {d!r}")
    elf = m.get("elf")
    if elf is not None and not (isinstance(elf, dict) and isinstance(elf.get("targets"), list) and elf["targets"]
                                and all(isinstance(t, str) and t for t in elf["targets"])):
        raise SystemExit(f"UVH FAIL: {path}: elf.targets must be a non-empty list of target triples")
    return m


CRATE_NAME = re.compile(r"[a-z_][a-z0-9_]*")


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
    return [{"crate": n, "src": str(p), "path": str(p.parent.parent), "crate_tree_sha256": tree_sha256(p.parent.parent)}
            for n, p in deps]


_HEX64 = re.compile(r"[0-9a-f]{64}")


def dep_digest_binding(manifest, vendor, receipts: dict, staged=None, staged_sha256=None) -> list:
    """verify_slice.sh binding of the reviewed trusted safety deps to the IMMUTABLE staging record of
    stage_offline_deps.py (`staged`: the --record path or its parsed JSON; `staged_sha256`: the
    record's digest captured by the orchestrator right after staging). The record must list the
    manifest's trusted_safety_deps in declared order (package, rev, reviewed archive
    crate_tree_sha256) with each vendor path and the post-checksum staged_tree_sha256 measured
    when staging finished. check-oracle and check-target-elf must each have compiled exactly that
    ordered list (an ordered JSON array of {crate, src, path, crate_tree_sha256 = staged digest}),
    and the final vendor tree of every dep must still hash to its staged digest. A change made
    after staging therefore fails even when both consumers measured the changed tree. `receipts`
    maps oracle / target_elf to its parsed receipt (an absent receipt is judged by the
    required-stage table). [] means bound."""
    deps = load_slice_manifest(manifest)["trusted_safety_deps"]
    want, probs = [], []
    if deps:
        if not vendor:
            return [f"{len(deps)} trusted_safety_deps declared but no verified offline vendor copy was staged"]
        if staged is None:
            return [f"{len(deps)} trusted_safety_deps declared but no stage_offline_deps.py staging record was given"]
        rec = staged
        if not isinstance(staged, dict):
            if staged_sha256 is not None and sha256_file(staged) != staged_sha256:
                return [f"staging record {staged} changed after staging (sha256 {sha256_file(staged)} != {staged_sha256})"]
            try:
                rec = load_json(staged)
            except (OSError, ValueError) as exc:
                return [f"staging record {staged} is unreadable: {exc}"]
        rdeps = rec.get("deps") if isinstance(rec, dict) else None
        if not (isinstance(rec, dict) and rec.get("schema") == "up-verify-harness-offline-deps-v2"
                and isinstance(rdeps, list) and all(isinstance(r, dict) for r in rdeps)):
            return [f"staging record is not an up-verify-harness-offline-deps-v2 ordered deps array: {str(rec)[:200]}"]
        if [r.get("package") for r in rdeps] != [d["package"] for d in deps]:
            return [f"staging record packages {[r.get('package') for r in rdeps]} != declared order "
                    f"{[d['package'] for d in deps]}"]
        for d, r in zip(deps, rdeps):
            path = (Path(vendor) / d["package"]).resolve()
            if r.get("rev") != d["rev"] or r.get("crate_tree_sha256") != d["crate_tree_sha256"] or r.get("path") != str(path):
                probs.append(f"{d['package']}: staging record rev/archive pin/path {r.get('rev')} {r.get('crate_tree_sha256')} "
                             f"{r.get('path')} != reviewed {d['rev']} {d['crate_tree_sha256']} {path}")
            staged_digest = r.get("staged_tree_sha256")
            if not (isinstance(staged_digest, str) and _HEX64.fullmatch(staged_digest)):
                probs.append(f"{d['package']}: staging record has no post-checksum staged_tree_sha256")
                continue
            now = tree_sha256(path) if path.is_dir() else None
            if now != staged_digest:
                probs.append(f"{d['package']}: vendor tree {now} != post-checksum digest {staged_digest} recorded at "
                             f"staging (the vendor copy changed after it was verified)")
            want.append({"crate": d["package"].replace("-", "_"), "src": str(path / "src" / "lib.rs"),
                         "path": str(path), "crate_tree_sha256": staged_digest})
    for k in ("oracle", "target_elf"):
        if k not in receipts:
            continue
        got = receipts[k].get("inputs", {}).get("deps") if isinstance(receipts[k], dict) else None
        if not isinstance(got, list):
            probs.append(f"{k}: compiled deps are not an ordered JSON array: {got!r}")
        elif got != want:
            probs.append(f"{k}: compiled deps {got} != staged deps in declared order {want}")
    return probs


class Receipt:
    """Collects check results and publishes one atomic JSON receipt."""

    def __init__(self, tool: str, out=None, **inputs):
        self.tool, self.out, self.started = tool, out, time.time()
        self.data = {"schema": "up-verify-harness-receipt-v2", "tool": tool, "inputs": inputs,
                     "harness_sha256": harness_digest(), "checks": [], "readiness": dict(READINESS),
                     "PRODUCT_QUALIFICATION_PASS": False}

    def check(self, cid: str, ok, detail="", **extra) -> bool:
        status = ok if isinstance(ok, str) else ("PASS" if ok else "FAIL")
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

    def finish(self, partial: bool = False, **extra) -> int:
        """PASS needs at least one check and no FAIL. A focused (--only) run is never a PASS: it is
        PARTIAL and exits 3, so no orchestrator can take it for a complete gate."""
        self.data.update(extra)
        self.data["verdict"] = "FAIL" if self.failed or not self.data["checks"] else ("PARTIAL" if partial else "PASS")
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


def base_env(**extra) -> dict:
    env = {k: os.environ[k] for k in ("PATH", "HOME", "RUSTUP_HOME", "CARGO_HOME", "TMPDIR",
                                      "LEAN_NUM_THREADS", "CARGO_BUILD_JOBS", "RAYON_NUM_THREADS")
           if k in os.environ}
    env.update({"LC_ALL": "C.UTF-8", "PYTHONDONTWRITEBYTECODE": "1", "CARGO_TERM_COLOR": "never"})
    env.update({k: str(v) for k, v in extra.items()})
    return env
