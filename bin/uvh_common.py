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


def tree_sha256(root, skip=("target", ".lake", ".git")) -> str:
    """Digest of every regular file below `root` (sorted relative path + content digest)."""
    root = Path(root)
    h = hashlib.sha256()
    for p in sorted(root.rglob("*")):
        rel = p.relative_to(root)
        if any(part in skip for part in rel.parts):
            continue
        if p.is_symlink():
            raise SystemExit(f"UVH FAIL: symlink inside audited tree: {p}")
        if p.is_file():
            h.update(f"{rel.as_posix()}\0{sha256_file(p)}\n".encode())
    return h.hexdigest()


canonical_tree_sha256 = tree_sha256


def harness_digest() -> str:
    return tree_sha256(HARNESS, skip=(".git", "__pycache__"))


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
    cur = Path(os.path.abspath(p))
    for part in (cur, *cur.parents):
        if part.is_symlink():
            return part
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


def _claims_spec(pattern) -> bool:
    """Whether a Lake module root or glob (`M`, `M.*`, `M.+`) can own `UPProtocol` or any
    `UPProtocol.*` module (an empty/anonymous root or a bare wildcard owns everything)."""
    base = re.sub(r"\.?[*+]$", "", str(pattern).replace("\u00ab", "").replace("\u00bb", "").strip())
    return base == "" or base.split(".")[0] == "UPProtocol"


def lake_redirects(pdir) -> list[str]:
    """A02 Lake binding, shared by check-proofs and check-oracle: every way a Lake build of `pdir`
    could compile UPProtocol* from files other than the blob-verified `pdir/UPProtocol{.lean,/**}`.
    Only a lakefile.toml is accepted; no package, lean_lib or lean_exe may set a srcDir; every
    lean_lib/lean_exe is inspected whatever its name, and the only entry whose name, roots, globs or
    root may claim UPProtocol* is a bare `[[lean_lib]] name = "UPProtocol"` (no other keys); no
    required path package or fetched dependency may ship UPProtocol sources. [] means bound."""
    import tomllib
    pdir = Path(pdir)
    if (pdir / "lakefile.lean").exists() or not (pdir / "lakefile.toml").is_file():
        return ["only a lakefile.toml (no lakefile.lean) is accepted, so the UPProtocol origin is reviewable"]
    try:
        cfg = tomllib.loads((pdir / "lakefile.toml").read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        return [f"lakefile.toml is unreadable: {exc}"]
    out = []
    if str(cfg.get("srcDir", ".")) not in _DEFAULT_DIR:
        out.append(f"package srcDir={cfg['srcDir']!r}")
    for kind in ("lean_lib", "lean_exe"):
        entries = cfg.get(kind, [])
        for e in entries if isinstance(entries, list) else [entries]:
            if not isinstance(e, dict) or not isinstance(e.get("name"), str):
                out.append(f"{kind} entry is not a named table: {e!r}")
                continue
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
    reqs = cfg.get("require", [])
    for req in reqs if isinstance(reqs, list) else [reqs]:
        if isinstance(req, dict) and isinstance(req.get("path"), str):
            d = pdir / req["path"]
            if (d / "UPProtocol").exists() or (d / "UPProtocol.lean").exists():
                out.append(f"required path package {req.get('name')} ({req['path']}) ships UPProtocol sources")
    man = pdir / "lake-manifest.json"
    for pkg in load_json(man).get("packages", []) if man.is_file() else []:
        d = (pdir / pkg["dir"]) if pkg.get("type") == "path" else pdir / ".lake" / "packages" / pkg.get("name", "")
        if (d / "UPProtocol").exists() or (d / "UPProtocol.lean").exists():
            out.append(f"dependency package {pkg.get('name')} ships UPProtocol sources")
    return out


def has_workspace_inheritance(doc) -> bool:
    if isinstance(doc, dict):
        return doc.get("workspace") is True or any(has_workspace_inheritance(v) for v in doc.values())
    if isinstance(doc, list):
        return any(has_workspace_inheritance(v) for v in doc)
    return False


def git_bytes(repo, *args) -> bytes:
    env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "HOME": "/nonexistent", "GIT_CONFIG_NOSYSTEM": "1",
           "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_NO_REPLACE_OBJECTS": "1", "GIT_TERMINAL_PROMPT": "0"}
    proc = subprocess.run(["git", "--no-optional-locks", "-C", str(repo), *args], env=env,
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
