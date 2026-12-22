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
import time
from pathlib import Path

HARNESS = Path(__file__).resolve().parent.parent
READINESS = {"PRODUCTION": "NO-GO", "SILICON_QUALIFICATION": "NO-GO", "ASIL-B": "NO-GO"}
DCO = "Signed-off-by: Pete LeVasseur <plevasseur@gmail.com>"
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
    m.setdefault("trusted_safety_deps", [])
    return m


class Receipt:
    """Collects check results and publishes one atomic JSON receipt."""

    def __init__(self, tool: str, out=None, **inputs):
        self.tool, self.out, self.started = tool, out, time.time()
        self.data = {"schema": "up-verify-harness-receipt-v2", "tool": tool, "inputs": inputs,
                     "harness_sha256": harness_digest(), "checks": [], "readiness": dict(READINESS)}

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

    def finish(self, **extra) -> int:
        self.data.update(extra)
        self.data["verdict"] = "FAIL" if self.failed or not self.data["checks"] else "PASS"
        self.data["failed_checks"] = self.failed
        self.data["seconds"] = round(time.time() - self.started, 3)
        self.data["readiness"] = dict(READINESS)
        if self.out:
            atomic_write_text(self.out, json.dumps(self.data, indent=2, sort_keys=True) + "\n")
        print(f"{self.tool.upper()} {self.data['verdict']} checks={len(self.data['checks'])} "
              f"failed={len(self.failed)} PRODUCTION=NO-GO SILICON_QUALIFICATION=NO-GO ASIL-B=NO-GO")
        return 0 if self.data["verdict"] == "PASS" else 1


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
