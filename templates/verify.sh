#!/bin/bash -p
# Copyright (c) 2026 Contributors to the Eclipse uProtocol Project
# SPDX-License-Identifier: Apache-2.0
#
# Product-repository shim (copy to <repo>/scripts/verify.sh). It holds no verification logic:
# it locates the pinned up-verify-harness checkout, requires the reviewed commit and a clean
# tree, then hands over to "$HARNESS_DIR/bin/verify_slice.sh" with this repository as
# --repo-root and the pinned slice manifest.
#   Harness location: $UP_VERIFY_HARNESS_DIR, else <repo>/../up-verify-harness.
#   Usage: scripts/verify.sh --out <dir> [--spec-checkout <dir>] [--toolchain-cache <dir>]
#            [--cores X,Y] [--commit-msg-file <file>] [--deps-root <dir>] [--staged-tree]
#            [--copy-packages] [--serial-checkers] [--var-tmp-cap-gib <1..25>]
#   --toolchain-cache is a read-only store made once by the harness's bin/prepare-ro-cache.
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1
die() { echo "verify.sh: $*" >&2; exit 1; }
for arg in "$@"; do
  case "$arg" in
    --repo-root|--repo-root=*|--slice-manifest|--slice-manifest=*) die "${arg%%=*} is owned by this shim" ;;
  esac
done
REPO_ROOT=$(cd "$(dirname "$0")/.." && pwd -P)
PIN="$REPO_ROOT/verification/HARNESS_PIN.json"
[[ -f $PIN && ! -L $PIN ]] || die "missing $PIN"
read -r COMMIT MANIFEST < <(python3 -IB -c '
import json, re, sys
p = json.load(open(sys.argv[1], encoding="utf-8"))
c, m = p.get("harness_commit", ""), p.get("slice_manifest", "")
ok = p.get("schema") == "up-verify-harness-pin-v1" and re.fullmatch(r"[0-9a-f]{40}", c) and c != "0" * 40
sys.exit(1) if not ok or not re.fullmatch(r"[A-Za-z0-9_./-]+", m) or ".." in m or m.startswith("/") else print(c, m)
' "$PIN") || die "invalid HARNESS_PIN.json"
HARNESS_DIR=${UP_VERIFY_HARNESS_DIR:-$REPO_ROOT/../up-verify-harness}
[[ -d $HARNESS_DIR && ! -L $HARNESS_DIR ]] || die "harness checkout not found: $HARNESS_DIR"
hgit() {
  /usr/bin/env -i PATH=/usr/bin:/bin LC_ALL=C HOME=/nonexistent GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null \
    GIT_NO_REPLACE_OBJECTS=1 GIT_TERMINAL_PROMPT=0 git --no-optional-locks -c core.hooksPath=/dev/null -c core.fsmonitor=false \
    -C "$HARNESS_DIR" "$@"
}
[[ $(hgit rev-parse HEAD) == "$COMMIT" ]] || die "harness HEAD != pinned $COMMIT"
[[ -z $(hgit status --porcelain --untracked-files=all --ignored=matching) ]] || die "harness checkout is dirty"
! hgit ls-files -v | grep -qE '^([a-z]|S) ' || die "harness index has assume-unchanged or skip-worktree entries"
exec "$HARNESS_DIR/bin/verify_slice.sh" --repo-root "$REPO_ROOT" --slice-manifest "$MANIFEST" "$@"
