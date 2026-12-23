#!/bin/bash
# Copyright (c) 2026 Contributors to the Eclipse uProtocol Project
# SPDX-License-Identifier: Apache-2.0
#
# verify_slice.sh: thin orchestrator for the five shared checks plus native Rust tooling.
#
#   check-git-guard -> [stage_offline_deps.py] -> check-workspace-boundary -> per workspace:
#   cargo fmt / clippy -D warnings / counted tests / counted doc tests / rustc -F unsafe_code /
#   counted cargo +1.88.0 test (MSRV) / counted 4-target Miri -> check-proofs -> check-oracle ->
#   check-target-elf -> TCK (Gherkin, counted scenarios) -> cross-stage binding.
#
# Every stage is PASS, FAIL, NOT_APPLICABLE (with an explicit reason) or MISSING. The receipt lists
# the stages each profile REQUIRES; a required stage that is absent, FAIL or MISSING, or
# NOT_APPLICABLE where the profile does not allow it, withholds HOST_VERIFICATION_PASS.
# bootstrap-only can at most reach SETUP_ONLY_PASS (never a host badge). PRODUCT_QUALIFICATION_PASS
# is always false and PRODUCTION / SILICON_QUALIFICATION / ASIL-B stay NO-GO.
#
# Usage: verify_slice.sh --repo-root <dir> --slice-manifest <repo-relative json> --out <dir>
#          [--spec-checkout <dir>] [--toolchain-cache <dir>] [--cores X,Y] [--commit-msg-file <f>]
#          [--deps-root <dir>] [--staged-tree] [--copy-packages] [--serial-checkers]
#          [--var-tmp-cap-gib <1..25>]
#   --toolchain-cache  a read-only store made once by bin/prepare-ro-cache. The Lean packages and the Miri
#                  sysroot are read in place, so a run keeps them out of its scratch; a writable cache fails.
#   --copy-packages  accept a writable toolchain cache: copy its Lean packages (about 8 GiB) into the scratch
#                  tree and build a private Miri sysroot there.
#   --serial-checkers  force serial leanchecker --fresh replays and serial Miri targets.
#   --var-tmp-cap-gib  lower the 25 GiB ceiling for everything under /var/tmp (it cannot be raised).
#   --staged-tree  the input is a staged tree, not a Git checkout: git_guard is NOT_APPLICABLE and the
#                  receipt says input_mode=staged-tree. Without it a non-Git root is git_guard MISSING.
# Output: <out>/SLICE_RECEIPT.json (published atomically, last) and <out>/stages/ (harness-owned,
# marked; previous stages retained on reuse), under an exclusive .uvh.lock. The repository is copied into a
# private scratch tree; the original is never written and is re-hashed at the end. The offline Cargo
# config of the staged safety dependencies lives in a separate CARGO_HOME outside that copy, used for
# safety-core/ and safety-bindings/ only, so the copy stays byte-identical and qm/ never sees it. The
# same source replacement is passed to safety builds with --config (after clippy and miri).
# Charon inherits the same private CARGO_HOME, including its vendor directory.
# Exit 75 (EX_TEMPFAIL): not started, because this host has no room for the run now; retry later.
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1
HARNESS=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)
BIN=$HARNESS/bin
REPO="" MANIFEST="" OUT="" SPEC="" TC="" CORES=8,9 MSG="" DEPS="" STAGED=0 COPY=0 SERIAL=0 CAP=25
ARGS=("$@")
die() { echo "VERIFY_SLICE FAIL: $*" >&2; exit 2; }
while (($#)); do
  if [[ $1 == --staged-tree ]]; then STAGED=1; shift; continue; fi
  if [[ $1 == --copy-packages ]]; then COPY=1; shift; continue; fi
  if [[ $1 == --serial-checkers ]]; then SERIAL=1; shift; continue; fi
  [[ $# -ge 2 && -n $2 ]] || die "$1 requires a value"
  case "$1" in
    --repo-root) REPO=$2 ;; --slice-manifest) MANIFEST=$2 ;; --out) OUT=$2 ;; --spec-checkout) SPEC=$2 ;;
    --toolchain-cache) TC=$2 ;; --cores) CORES=$2 ;; --commit-msg-file) MSG=$2 ;; --deps-root) DEPS=$2 ;;
    --var-tmp-cap-gib) CAP=$2 ;;
    *) die "unknown argument $1" ;;
  esac
  shift 2
done
[[ -n $REPO && -n $MANIFEST && -n $OUT ]] || die "--repo-root, --slice-manifest and --out are required"
[[ $CORES =~ ^[0-9]+,[0-9]+$ ]] || die "--cores expects X,Y"
[[ $CAP =~ ^([1-9]|1[0-9]|2[0-5])$ ]] || die "--var-tmp-cap-gib expects 1..25"
CORES=$(tr ',' '\n' <<< "$CORES" | sort -n | paste -sd, -)
[[ $MANIFEST =~ ^[A-Za-z0-9_./-]+$ && $MANIFEST != /* && $MANIFEST != *..* ]] || die "--slice-manifest must be repo-relative"

# Clean launcher: re-exec under taskset + env -i unless this process is ALREADY pinned to exactly
# CORES with exactly the clean environment (an inherited UVH_PINNED alone proves nothing).
clean_env() {
  local k
  for k in $(compgen -e); do
    case $k in HOME|USER|PATH|LC_ALL|LEAN_NUM_THREADS|CARGO_BUILD_JOBS|RAYON_NUM_THREADS|PYTHONDONTWRITEBYTECODE|\
CARGO_TERM_COLOR|RUSTUP_HOME|ELAN_HOME|TMPDIR|UVH_PINNED|UVH_REEXEC|PWD|SHLVL|OLDPWD|_) ;; *) return 1 ;; esac
  done
}
affinity() { python3 -IB -c 'import os; print(",".join(map(str, sorted(os.sched_getaffinity(0)))))'; }
if ! { [[ ${UVH_PINNED:-} == "$CORES" && ${UVH_REEXEC:-} == 1 && $(affinity) == "$CORES" ]] && clean_env; }; then
  [[ ${UVH_REEXEC:-} != 1 || ${UVH_PINNED:-} != "$CORES" ]] || die "clean pinned re-exec did not take effect"
  exec taskset -c "$CORES" env -i UVH_PINNED="$CORES" UVH_REEXEC=1 HOME="$HOME" USER="${USER:-}" \
    PATH="$HOME/.cargo/bin:${ELAN_HOME:-$HOME/.elan}/bin:/usr/local/bin:/usr/bin:/bin" LC_ALL=C.UTF-8 \
    ${RUSTUP_HOME:+RUSTUP_HOME="$RUSTUP_HOME"} ${ELAN_HOME:+ELAN_HOME="$ELAN_HOME"} ${TMPDIR:+TMPDIR="$TMPDIR"} LEAN_NUM_THREADS=2 CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 \
    PYTHONDONTWRITEBYTECODE=1 CARGO_TERM_COLOR=never "$BASH" "${BASH_SOURCE[0]}" "${ARGS[@]}"
fi

# Check the raw path before mkdir. In particular, never create a missing ancestor of "..".
OUT=$(python3 -IB - "$BIN" "$OUT" "$REPO" "$HARNESS" "$SPEC" "$TC" "$DEPS" <<'PYOUT'
import sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import uvh_common as U
raw = Path(sys.argv[2])
if U.has_control(str(raw)) or ".." in raw.parts or U.raw_path_has_symlink(raw):
    sys.exit("--out cannot contain symlinks, control characters or '..'")
out = raw.resolve()
if any(p and U.overlaps(out, Path(p).resolve()) for p in sys.argv[3:]):
    sys.exit("--out overlaps the repository, harness, spec, cache or dependency root")
print(out)
PYOUT
) || die "invalid --out"
mkdir -p -- "$OUT"
LOCK=$OUT/.uvh.lock
[[ ! -L $LOCK && ( ! -e $LOCK || -f $LOCK ) ]] || die "invalid output lock"
exec {lockfd}>>"$LOCK"
flock -n "$lockfd" || die "output already locked"
RECEIPT=$OUT/SLICE_RECEIPT.json
[[ ! -L $RECEIPT && ( ! -e $RECEIPT || -f $RECEIPT ) ]] || die "receipt must be a regular non-symlink file"
SD=$OUT/stages
new_receipt() { mktemp "$OUT/.SLICE_RECEIPT.XXXXXXXX"; }
CAND=$(new_receipt)
printf '{"schema":"up-verify-harness-slice-receipt-v3","verdict":"FAIL","HOST_VERIFICATION_PASS":false,"PRODUCT_QUALIFICATION_PASS":false,"reason":"run in progress or aborted","readiness":{"PRODUCTION":"NO-GO","SILICON_QUALIFICATION":"NO-GO","ASIL-B":"NO-GO"}}\n' \
  > "$CAND"
mv -fT -- "$CAND" "$RECEIPT"
# A marker alone never authorizes deletion. Retain prior evidence even on failed reruns.
if [[ -e $SD || -L $SD ]]; then
  marker=$SD/.up-verify-harness-owned
  [[ -d $SD && ! -L $SD && -f $marker && ! -L $marker ]] || die "$SD exists and is not harness-owned; refusing to touch it"
  previous=$(mktemp -d "$OUT/.uvh-previous.XXXXXXXX")
  mv -T -- "$SD" "$previous/stages"
fi
mkdir -- "$SD"
: > "$SD/.up-verify-harness-owned"
REPO=$(cd -- "$REPO" && pwd -P)
publish() {  # publish <file>: validate the NO-GO invariants of it and of every tool receipt, then rename it
  local r files=(--receipt-file "$1")
  for r in "$SD"/*.json; do  # offline_deps.json is a staging record, not a receipt
    [[ ! -e $r || $r == */offline_deps.json ]] || files+=(--receipt-file "$r")
  done
  "$BIN/check-git-guard" "${files[@]}" > "$SD/receipt_nogo.log" 2>&1 || die "receipt does not keep NO-GO"
  mv -fT -- "$1" "$RECEIPT"
}
preflight_error() {
  CAND=$(new_receipt)
  python3 -IB -c 'import json, sys
with open(sys.argv[1]) as f:
    receipt = json.load(f)
print(json.dumps(dict(receipt, reason=sys.argv[2])))' "$RECEIPT" "$1" > "$CAND"
  publish "$CAND"
  die "$1"
}
if ! reason=$(python3 -IB - "$BIN" "$REPO" "$MANIFEST" 2>&1 <<'PYCHECK'
import sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import uvh_common as U
root = Path(sys.argv[2])
U.require_workspace_layout(root)
U.require_diagnostics_preflight(root)
U.require_product_path("slice manifest", sys.argv[3])
PYCHECK
); then preflight_error "$reason"; fi
if [[ -n $TC ]]; then
  TC=$(python3 -IB -c 'import sys; sys.path.insert(0, sys.argv[1]); import uvh_common as U
p = U.checked_path(sys.argv[2])
if not p.is_dir(): sys.exit(1)
print(p)' "$BIN" "$TC") || preflight_error "--toolchain-cache must be a directory reached without a symlink"
fi

# Room for the run, checked before anything is copied: its projected scratch must fit under the cap for all
# of /var/tmp and leave the 20 GiB disk floor free. RAM-backed scratch is refused.
SCRATCH_ROOT=$(cd -- "${TMPDIR:-/var/tmp}" 2>/dev/null && pwd -P) || preflight_error "TMPDIR ${TMPDIR:-/var/tmp} is not an accessible directory"
[[ $(stat -f -c %T "$SCRATCH_ROOT") != tmpfs ]] || preflight_error "TMPDIR $SCRATCH_ROOT is a tmpfs; heavy scratch belongs in /var/tmp"
NEED_KIB=$(( 3 << 19 ))  # 1.5 GiB, or 9 GiB when a proofs stage copies the Lean packages
[[ $COPY == 0 ]] || ! grep -qs '"proofs"' "$REPO/$MANIFEST" || NEED_KIB=$(( 9 << 20 ))
if [[ ( -z $TC || $COPY == 1 ) && ( -f $REPO/safety-core/Cargo.toml || -f $REPO/safety-bindings/Cargo.toml ) ]]; then
  NEED_KIB=$(( NEED_KIB + (1 << 20) ))  # private Miri sysroot
fi
EXTRA_PAIR_KIB=0
if [[ $SERIAL == 0 && -n $TC && $COPY == 0 && ( -f $REPO/safety-core/Cargo.toml || -f $REPO/safety-bindings/Cargo.toml ) ]]; then
  EXTRA_PAIR_KIB=262144  # 256 MiB provisional extra reservation for a second active worker
fi
USED_KIB=0
[[ $SCRATCH_ROOT/ != /var/tmp/* ]] || USED_KIB=$({ du -sk /var/tmp 2>/dev/null || true; } | cut -f1)
FREE_KIB=$(df -k --output=avail "$SCRATCH_ROOT" | tail -1 | tr -d ' ')
if (( USED_KIB + NEED_KIB > CAP << 20 || FREE_KIB - NEED_KIB < 20 << 20 )); then
  WHY="not started: scratch headroom (/var/tmp holds $USED_KIB KiB of $CAP GiB, disk has $FREE_KIB KiB free, this run needs up to $NEED_KIB KiB)"
  CAND=$(new_receipt)
  sed "s|run in progress or aborted|$WHY|" "$RECEIPT" > "$CAND"
  publish "$CAND"
  echo "VERIFY_SLICE REFUSED: $WHY" >&2
  exit 75
fi
PAIRED_ROOM=1
if (( EXTRA_PAIR_KIB > 0 && ( USED_KIB + NEED_KIB + EXTRA_PAIR_KIB > CAP << 20 || FREE_KIB - NEED_KIB - EXTRA_PAIR_KIB < 20 << 20 ) )); then
  PAIRED_ROOM=0
fi
SCRATCH=$(mktemp -d "$SCRATCH_ROOT/uvh-vs.XXXXXXXX")
ACTIVE_CHILD_PID=""
cleanup() {
  if [[ -n $ACTIVE_CHILD_PID ]]; then
    kill -TERM "$ACTIVE_CHILD_PID" 2>/dev/null || true
    wait "$ACTIVE_CHILD_PID" 2>/dev/null || true
    ACTIVE_CHILD_PID=""
  fi
  chmod -R u+w "$SCRATCH" 2>/dev/null || true
  rm -rf -- "$SCRATCH"
}
on_signal() {
  local sig=$1
  if [[ -n $ACTIVE_CHILD_PID ]]; then
    kill -TERM "$ACTIVE_CHILD_PID" 2>/dev/null || true
    wait "$ACTIVE_CHILD_PID" 2>/dev/null || true
    ACTIVE_CHILD_PID=""
  fi
  exit $((128 + sig))
}
trap cleanup EXIT
trap 'on_signal 2' INT
trap 'on_signal 15' TERM
trap 'on_signal 1' HUP
export TMPDIR=$SCRATCH/tmp CARGO_HOME=$HOME/.cargo CARGO_INCREMENTAL=0
mkdir -p "$TMPDIR"
# Repository snapshot digest (uvh_common.snapshot_sha256): .lake/ and .git/ are skipped at any depth,
# and exactly the Cargo build directories (a target/ beside a Cargo.toml), matching the scratch copy,
# which leaves out only those. A Rust module directory src/target/ or a Lean directory named target/ is
# copied and hashed; a symlink anywhere else fails. The tool receipts hash crates strictly
# (root-level build output only).
digest() { python3 -IB -c 'import sys; sys.path.insert(0, sys.argv[1]); import uvh_common as U
print(U.snapshot_sha256(sys.argv[2]))' "$BIN" "$1"; }
SRC_BEFORE=$(digest "$REPO")
R=$SCRATCH/repo
python3 -IB -c 'import shutil, sys; sys.path.insert(0, sys.argv[1]); import uvh_common as U
shutil.copytree(sys.argv[2], sys.argv[3], symlinks=True, ignore=U.ignore_cargo_build_dirs(".lake", ".git"))' "$BIN" "$REPO" "$R"
SNAP=$(digest "$R")
M=$R/$MANIFEST
[[ -f $M ]] || die "slice manifest $MANIFEST not found"
STAGES=$SD/stages.tsv
: > "$STAGES"
TELEMETRY=$SD/telemetry.tsv
printf 'stage\tstart_ns\tend_ns\tduration_ms\tmem_current_bytes\tmem_peak_bytes\n' > "$TELEMETRY"
mono_ns() { python3 -IB -c 'import time; print(time.monotonic_ns())'; }
record_telemetry() {
  local stage=$1 t0=$2 t1=$3 cg="" cur="na" peak="na"
  if [[ -r /proc/self/cgroup ]]; then
    IFS=: read -r _ _ cg < /proc/self/cgroup || cg=""
    if [[ -n $cg ]]; then
      [[ -r /sys/fs/cgroup$cg/memory.current ]] && cur=$(<"/sys/fs/cgroup$cg/memory.current") || true
      [[ -r /sys/fs/cgroup$cg/memory.peak ]] && peak=$(<"/sys/fs/cgroup$cg/memory.peak") || true
    fi
  fi
  printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$stage" "$t0" "$t1" "$(( (t1 - t0) / 1000000 ))" "${cur:-na}" "${peak:-na}" >> "$TELEMETRY"
}
# record <stage> <status> <detail>
record() { printf '%s\t%s\t%s\n' "$1" "$2" "${3//$'\n'/ }" >> "$STAGES"; echo "== $1: $2 ${3:0:300}"; }
count_tests() { python3 -IB -c 'import sys; sys.path.insert(0, sys.argv[1]); import uvh_common as U
print(U.count_passed(open(sys.argv[2], encoding="utf-8", errors="replace").read()))' "$BIN" "$1"; }
# run_stage <stage> <cmd...>: PASS/FAIL from the exit code, output in stages/<stage>.log.
# With COUNT=1 a PASS also needs >= 1 passed test in the log ("0 tests" is a FAIL, never a skip).
run_stage() {
  local name=$1 rc=0 n t0 t1; shift
  t0=$(date +%s%N)
  if [[ ${SUPERVISE:-0} == 1 ]]; then
    "$@" > "$SD/$name.log" 2>&1 &
    ACTIVE_CHILD_PID=$!
    wait "$ACTIVE_CHILD_PID" || rc=$?
    ACTIVE_CHILD_PID=""
  else
    "$@" > "$SD/$name.log" 2>&1 || rc=$?
  fi
  t1=$(date +%s%N)
  record_telemetry "$name" "$t0" "$t1"
  if [[ $rc != 0 ]]; then record "$name" FAIL "exit=$rc $(grep -m3 -E 'FAIL|error' "$SD/$name.log" | tr '\n' ' ')"
  elif [[ ${COUNT:-0} == 1 ]]; then
    n=$(count_tests "$SD/$name.log")
    if [[ $n -gt 0 ]]; then record "$name" PASS "$n tests passed (counted)"; else record "$name" FAIL "0 tests ran"; fi
  else record "$name" PASS "$(tail -1 "$SD/$name.log")"; fi
}
# reap <path>...: delete scratch that no later stage reads, as soon as its own stage has been recorded. The
# sources in $R, $SCRATCH/safety-cargo/vendor and $OUT/stages are inputs of the binding and stay; so does
# qm/target. The tools never delete their own --work.
reap() { rm -rf -- "$@"; }
# Line tables of dev and test builds are dead weight here. Only these builds get this variable: Miri, the
# ELF audit, the oracle and Charon keep their own flags, and RUSTFLAGS is never used for it.
NODEBUG=(env CARGO_PROFILE_DEV_DEBUG=0)
mf() { python3 -IB -c 'import json,sys; d=json.load(open(sys.argv[1]))
v=d
for k in sys.argv[2].split("."):
    v = v.get(k) if isinstance(v, dict) else None
print("" if v is None else (json.dumps(v) if isinstance(v, (dict, list)) else v))' "$M" "$1"; }
python3 -IB -c "import sys; sys.path.insert(0, sys.argv[1]); import uvh_common as U; U.load_slice_manifest(sys.argv[2], sys.argv[3])" \
  "$BIN" "$M" "$R" || die "invalid slice manifest (schema, profile, slice_id, registered non-parked repo_role, contained paths, trusted_safety_deps, elf.targets)"
PROFILE=$(mf profile) ROLE=$(mf repo_role)
[[ $SRC_BEFORE == "$SNAP" ]] && record source.snapshot PASS "tested snapshot $SNAP == source" \
  || record source.snapshot FAIL "scratch copy $SNAP != source $SRC_BEFORE"

MSG_SHA="" MSG_RECEIPT=""
# 1. check-git-guard (a .git file, i.e. a linked worktree, is a checkout too)
if [[ -e $REPO/.git ]]; then
  [[ $STAGED == 0 ]] || die "--staged-tree given but $REPO is a Git checkout"
  run_stage git_guard "$BIN/check-git-guard" --repo "$REPO" --repo-role "$ROLE" ${MSG:+--commit-msg-file "$MSG"} \
    --receipt "$SD/git_guard.json"
elif [[ $STAGED == 1 ]]; then
  record git_guard NOT_APPLICABLE "explicit --staged-tree input (not a Git checkout); role $ROLE validated against the registry"
  if [[ -n $MSG ]]; then
    MSG_SHA=$(sha256sum < "$MSG" | cut -d' ' -f1)
    run_stage git_message "$BIN/check-git-guard" --commit-msg-file "$MSG" --receipt "$SD/git_message.json"
    MSG_RECEIPT=$(sha256sum < "$SD/git_message.json" | cut -d' ' -f1)
    [[ $(sha256sum < "$MSG" | cut -d' ' -f1) == "$MSG_SHA" ]] || record git_message FAIL "message changed"
  fi
else
  record git_guard MISSING "repository root is not a Git checkout (pass --staged-tree for a staged input)"
fi

# 2. reviewed cross-repo safety dependencies, staged offline into a separate Cargo home
NDEPS=$(python3 -IB -c 'import json,sys; print(len(json.load(open(sys.argv[1])).get("trusted_safety_deps", [])))' "$M")
TRUSTED=() DEPARGS=() VENDOR="" STAGED_RECORD="" STAGED_SHA=""
# dep_args [<vendor>]: uvh_common.trusted_dep_args, one argument per line. A failure here aborts the run
# (never an empty argument list that silently drops the trusted dependencies).
dep_args() { python3 -IB -c 'import sys; sys.path.insert(0, sys.argv[1]); import uvh_common as U
print("\n".join(U.trusted_dep_args(sys.argv[2], *sys.argv[3:])))' "$BIN" "$M" "$@"; }
if [[ $NDEPS -gt 0 ]]; then
  out=$(dep_args) || die "cannot build the --trusted-dep arguments from $MANIFEST"
  mapfile -t TRUSTED <<< "$out"
  if [[ -z $DEPS ]]; then record offline_deps MISSING "$NDEPS trusted_safety_deps declared; --deps-root is required"
  else
    mkdir "$SCRATCH/safety-cargo"
    run_stage offline_deps python3 -IB "$BIN/stage_offline_deps.py" stage --slice-manifest "$M" --repo-root "$REPO" \
      --deps-root "$DEPS" --vendor-dir "$SCRATCH/safety-cargo/vendor" --cargo-home "$SCRATCH/safety-cargo" --record "$SD/offline_deps.json"
    # The oracle and ELF builds compile the verified vendor copies (declared order) and link them with
    # --extern; only a successfully staged vendor directory is ever passed.
    if [[ $(tail -1 "$STAGES" | cut -f1,2) == $'offline_deps\tPASS' ]]; then
      out=$(dep_args "$SCRATCH/safety-cargo/vendor") || die "cannot build the --dep arguments from $MANIFEST"
      mapfile -t DEPARGS <<< "$out"
      VENDOR=$SCRATCH/safety-cargo/vendor
      # The staging record holds each dep's post-checksum staged_tree_sha256; its own digest is
      # captured now, before any consumer runs, so the binding judges against the staged bytes.
      STAGED_RECORD=$SD/offline_deps.json
      STAGED_SHA=$(sha256sum "$STAGED_RECORD" | cut -d' ' -f1)
      echo "STAGED_RECORD_SHA256 $STAGED_SHA" >> "$SD/offline_deps.log"
    fi
  fi
fi
# Keep the failure receipt but do not resolve or build anything without staged inputs.
if [[ $NDEPS -gt 0 && -z $VENDOR ]]; then
  record workspace_boundary MISSING "offline dependency staging failed"
  PROJ_SNAP="" BOUNDARY_SHA="" WSS=() BINDING_SLICE=0 BINARY=0
else
run_stage workspace_boundary python3 -IB "$BIN/check-workspace-boundary" --repo-root "$R" --profile "$PROFILE" \
  --repo-role "$ROLE" "${TRUSTED[@]}" ${VENDOR:+--safety-cargo-home "$SCRATCH/safety-cargo"} --receipt "$SD/workspace_boundary.json"

# The boundary sees the full snapshot. The only permitted projection removes the lane container.
if ! PROJ_SNAP=$(python3 -IB - "$BIN" "$REPO" "$R" "$SNAP" "$PROFILE" "$ROLE" "$SD/workspace_boundary.json" <<'PYPROJECT'
import shutil, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import uvh_common as U
source, root = map(Path, sys.argv[2:4])
snap, profile, role = sys.argv[4:7]
boundary = U.load_json(sys.argv[7])
base = root / U.DIAGNOSTICS
projection = U.production_projection_sha256(source)
if (boundary.get("tool") != "check-workspace-boundary" or boundary.get("schema") != "up-verify-harness-receipt-v2"
        or boundary.get("harness_sha256") != U.harness_digest() or boundary.get("diagnostic_only")
        or boundary.get("production_projection_sha256") != projection
        or boundary.get("inputs", {}).get("repo_tree_sha256") != snap
        or boundary["inputs"].get("profile") != profile or boundary["inputs"].get("repo_role") != role
        or U.snapshot_sha256(source) != snap or U.snapshot_sha256(root) != snap):
    sys.exit("inconsistent workspace boundary or snapshot")
if base.exists():
    if boundary.get("verdict") != "PASS" or boundary.get("diagnostics") != U.lane_inventory(source):
        sys.exit("diagnostic boundary failure in workspace_boundary")
    shutil.rmtree(base)
if U.snapshot_sha256(root) != projection:
    sys.exit("incorrect production projection")
print(projection)
PYPROJECT
); then preflight_error "diagnostic boundary failure in workspace_boundary; native stages aborted"; fi
BOUNDARY_SHA=$(sha256sum < "$SD/workspace_boundary.json" | cut -d' ' -f1)

# 3. native Rust checks per workspace
# Miri never uses the shared, mutable $HOME/.cache/miri: a concurrent run with other flags would wipe it.
# MIRI_SYSROOT is the read-only sysroot of the toolchain store, or a private one in this scratch tree.
MIRI_SYSROOT_DIR=$SCRATCH/miri-sysroot
MIRI_BEFORE=""
check_sysroot() {
  python3 -IB -c 'import sys; sys.path.insert(0, sys.argv[1]); import uvh_common as U
probs, state = U.read_only_tree(sys.argv[2])
if sys.argv[3] and sys.argv[3] != state:
    probs.append(f"MIRI_SYSROOT changed during use: {sys.argv[3]} -> {state}")
print("FAIL: " + "; ".join(probs) + " (create a store with bin/prepare-ro-cache or pass --copy-packages)" if probs else
      f"read-only MIRI_SYSROOT {sys.argv[2]} fingerprint={state}")
sys.exit(bool(probs))' "$BIN" "$MIRI_SYSROOT_DIR" "${1:-}"
}
if [[ -n $TC && $COPY == 0 && ( -f $R/safety-core/Cargo.toml || -f $R/safety-bindings/Cargo.toml ) ]]; then
  MIRI_SYSROOT_DIR=$TC/miri-sysroot
  run_stage miri_sysroot check_sysroot
  if [[ $(tail -1 "$STAGES" | cut -f2) == PASS ]]; then
    MIRI_BEFORE=$(sed -n 's/^.* fingerprint=//p' "$SD/miri_sysroot.log")
    [[ $MIRI_BEFORE =~ ^[0-9a-f]{64}$ ]] || die "missing Miri sysroot fingerprint"
  else
    MIRI_SYSROOT_DIR=$SCRATCH/miri-sysroot  # never write to a cache
  fi
fi
miri_env() {
  local sysroot rustlib
  sysroot=$(rustup run nightly-2026-12-01 rustc --print sysroot)
  rustlib=$sysroot/lib/rustlib/src/rust/library
  mkdir -p "$SCRATCH/miri-home"
  sed "s|= \"vendor\"|= \"$rustlib/vendor\"|" "$rustlib/.cargo/config.toml" > "$SCRATCH/miri-home/config.toml"
}
WSS=()
BINARY=0
if [[ $PROFILE != bootstrap-only ]]; then
  # Cargo can select build.rustc independently of rustup. Bind only the stable
  # invocations, leaving MSRV, Miri and extraction on their own toolchains.
  STABLE=$(python3 -IB -c 'import sys; sys.path.insert(0, sys.argv[1]); import uvh_common as U
tools = U.stable_tools()
if tools != U.load_json(sys.argv[2]).get("stable"):
    sys.exit("stable toolchain changed after metadata")
print(tools["channel"], tools["bindir"], sep="\t")' "$BIN" "$SD/workspace_boundary.json") \
    || preflight_error "stable toolchain not verified by workspace_boundary"
  IFS=$'\t' read -r CHANNEL BINDIR <<< "$STABLE"
  NATIVE=(env RUSTUP_TOOLCHAIN="$CHANNEL" PATH="$BINDIR:$PATH" RUSTC="$BINDIR/rustc"
          RUSTDOC="$BINDIR/rustdoc" RUSTC_WRAPPER= RUSTC_WORKSPACE_WRAPPER=)
fi
for ws in safety-core safety-bindings qm; do
  [[ -f $R/$ws/Cargo.toml ]] || continue
  WSS+=("$ws")
  W=$R/$ws
  CFG=""
  if [[ $ws != qm && -n $VENDOR ]]; then
    export CARGO_HOME=$SCRATCH/safety-cargo; CFG="--config '$CARGO_HOME/config.toml'"
  else export CARGO_HOME=$HOME/.cargo; fi
  LINT=""
  if [[ $ws == qm ]]; then LINT="-F unsafe_code"
  elif [[ $ws == safety-bindings ]]; then LINT="-D unsafe_op_in_unsafe_fn"; fi
  run_stage "$ws.fmt" "${NATIVE[@]}" bash -c "cd '$W' && cargo fmt --all -- --check"
  run_stage "$ws.clippy" "${NATIVE[@]}" "${NODEBUG[@]}" bash -c "cd '$W' && cargo clippy $CFG --workspace --all-targets --locked --offline -- -D warnings $LINT"
  COUNT=1 run_stage "$ws.test" "${NATIVE[@]}" "${NODEBUG[@]}" bash -c "cd '$W' && cargo $CFG test --workspace --all-targets --locked --offline"
  # cargo test --doc exits 101 in a workspace without any library target (a binary-only qm).
  if [[ $ws == qm ]] && python3 -IB -c 'import json,sys
sys.exit(json.load(open(sys.argv[1])).get("qm_binary_only") is not True)' "$SD/workspace_boundary.json"; then
    BINARY=1
    record "$ws.doctest" NOT_APPLICABLE "no member of qm/ has a library target"
    record "$ws.doctest_count" NOT_APPLICABLE "no member of qm/ has a library target"
  else
    run_stage "$ws.doctest" "${NATIVE[@]}" "${NODEBUG[@]}" bash -c "cd '$W' && cargo $CFG test --workspace --doc --locked --offline"
    n_doc=$(count_tests "$SD/$ws.doctest.log")
    record "$ws.doctest_count" "$( [[ $n_doc -gt 0 ]] && echo PASS || echo WARN)" "$n_doc doc tests passed (counted)"
  fi
  [[ $ws == qm ]] || reap "$W/target"  # qm/target is kept: the TCK command may reuse it
  if [[ $ws == safety-core ]]; then
    run_stage "$ws.forbid_unsafe_rustc" "${NATIVE[@]}" bash -c "cd '$W' && RUSTFLAGS='-F unsafe_code' CARGO_TARGET_DIR='$SCRATCH/forbid-$ws' \
      cargo $CFG check --workspace --all-targets --locked --offline"
  elif [[ $ws == qm && -f $W/crates/up-rust/Cargo.toml ]]; then
    run_stage qm.up-rust.forbid_unsafe_rustc "${NATIVE[@]}" bash -c "cd '$W' && CARGO_TARGET_DIR='$SCRATCH/forbid-$ws' \
      cargo rustc -p up-rust --lib --locked --offline -- -F unsafe_code"
  fi
  reap "$SCRATCH/forbid-$ws"
  if [[ $ws == qm ]]; then
    record "$ws.msrv_1_88" NOT_APPLICABLE "QM: the harness pins MSRV 1.88 for safety workspaces only"
    for t in x86_64 i686 s390x powerpc; do
      record "$ws.miri.$t" NOT_APPLICABLE "QM: Miri is mandatory for safety-core and audited bindings only"
    done
    continue
  fi
  COUNT=1 run_stage "$ws.msrv_1_88" "${NODEBUG[@]}" bash -c "cd '$W' && CARGO_TARGET_DIR='$SCRATCH/msrv-$ws' \
    cargo +1.88.0 $CFG test --workspace --all-targets --locked --offline"
  reap "$SCRATCH/msrv-$ws"
  miri_env
  if [[ -n $VENDOR ]]; then
    { printf '\n'; cat "$SCRATCH/safety-cargo/config.toml"; } >> "$SCRATCH/miri-home/config.toml"
  fi
  python3 -IB -c 'import sys,tomllib; tomllib.load(open(sys.argv[1],"rb"))' "$SCRATCH/miri-home/config.toml"
  IFS=$'\t' read -r MIRI_TC MIRI_COMMIT MIRI_FLAGS < <(python3 -IB -c 'import json,sys
m=json.load(open(sys.argv[1]))["miri"]
print(m["toolchain"], m["commit"], m["flags"], sep="\t")' "$HARNESS/registry/TOOLCHAIN_PINS.json")
  rustup_miri_vv=$(rustup run "$MIRI_TC" rustc -Vv)
  [[ $'\n'$rustup_miri_vv$'\n' == *$'\n'"commit-hash: $MIRI_COMMIT"$'\n'* ]] \
    || preflight_error "Miri compiler differs from pin"
  MIRI_CFG_SHA=$(sha256sum "$SCRATCH/miri-home/config.toml" | cut -d' ' -f1)
  MIRI_MODE="serial" CPU_X="" CPU_Y=""
  if [[ $SERIAL == 0 && $PAIRED_ROOM == 1 && -n $MIRI_BEFORE ]]; then
    IFS=$'\t' read -r MIRI_MODE CPU_X CPU_Y < <(python3 -IB - "$BIN" "$SCRATCH" "$W" "$MIRI_SYSROOT_DIR" "$VENDOR" <<'PYPROBE'
import shutil, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import uvh_common as U
scratch, ws_dir, sysroot_dir, vendor = sys.argv[2:6]
cpus, why = U.paired_cpus(serial=False)
if cpus is None:
    print("serial", why, "", sep="\t")
else:
    probe_dir = Path(scratch) / "miri-probe"
    prot = [Path(ws_dir), Path(sysroot_dir)] + ([Path(vendor)] if vendor else [])
    ok, pwhy = U.probe_paired_isolation(cpus, probe_dir, prot, ro_overlay=True)
    shutil.rmtree(probe_dir, ignore_errors=True)
    if ok:
        print("paired", cpus[0], cpus[1], sep="\t")
    else:
        print("serial", pwhy, "", sep="\t")
PYPROBE
    ) || MIRI_MODE="serial"
  fi
  if [[ $MIRI_MODE == paired ]]; then
    WAVE_ABORT=0 WAVE_ABORT_WHY=""
    for wspec in "1|x86_64-unknown-linux-gnu|i686-unknown-linux-gnu" "2|s390x-unknown-linux-gnu|powerpc-unknown-linux-gnu"; do
      IFS='|' read -r widx t0 t1 <<< "$wspec"
      a0=${t0%%-*} a1=${t1%%-*}
      if (( WAVE_ABORT )); then
        record "$ws.miri.$a0" FAIL "$WAVE_ABORT_WHY"
        record "$ws.miri.$a1" FAIL "$WAVE_ABORT_WHY"
        continue
      fi
      if [[ $widx == 2 ]]; then
        if ! check_sysroot "$MIRI_BEFORE" > /dev/null 2>&1; then
          WAVE_ABORT=1 WAVE_ABORT_WHY="MIRI_SYSROOT changed between Miri waves"
          record "$ws.miri.$a0" FAIL "$WAVE_ABORT_WHY"
          record "$ws.miri.$a1" FAIL "$WAVE_ABORT_WHY"
          continue
        fi
        if [[ $(sha256sum "$SCRATCH/miri-home/config.toml" | cut -d' ' -f1) != "$MIRI_CFG_SHA" ]]; then
          WAVE_ABORT=1 WAVE_ABORT_WHY="Miri config changed between waves"
          record "$ws.miri.$a0" FAIL "$WAVE_ABORT_WHY"
          record "$ws.miri.$a1" FAIL "$WAVE_ABORT_WHY"
          continue
        fi
      fi
      RES_FILE=$SCRATCH/miri-wave-$ws-$widx.json
      rm -f -- "$RES_FILE"
      wt0=$(date +%s%N)
      sup_rc=0
      python3 -IB - "$BIN" "$SCRATCH" "$W" "$SD" "$ws" "wave$widx" "$CPU_X" "$CPU_Y" "$t0" "$t1" \
        "$MIRI_SYSROOT_DIR" "$SCRATCH/miri-home/config.toml" "$MIRI_CFG_SHA" "$MIRI_TC" "$MIRI_FLAGS" "$RES_FILE" <<'PYWAVE' &
import json, os, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import uvh_common as U
(scratch, ws_dir, sd, ws, wave, cpu_x, cpu_y, t0, t1,
 sysroot_dir, cfg_src, cfg_sha, miri_tc, miri_flags, res_file) = sys.argv[2:17]
scratch_p, ws_p, sd_p, sr_p = Path(scratch), Path(ws_dir), Path(sd), Path(sysroot_dir)
cfg_bytes = Path(cfg_src).read_bytes()
if U.sha256_bytes(cfg_bytes) != cfg_sha:
    sys.exit("Miri config hash drift before wave")
expect_hit = f"A sysroot for Miri is already available in `{sysroot_dir}`."
jobs = []
for idx, (triple, cpu) in enumerate(((t0, int(cpu_x)), (t1, int(cpu_y)))):
    arch = triple.split("-")[0]
    d = scratch_p / f"miri-{ws}-{arch}"
    log_path = sd_p / f"{ws}.miri.{arch}.log"
    if d.exists() or log_path.exists():
        sys.exit(f"stale Miri scratch or log for {arch}")
    tdir = sr_p / "lib" / "rustlib" / triple
    warm_ok = (tdir.is_dir() and not tdir.is_symlink()
               and (tdir / ".rustc-build-sysroot-hash").is_file()
               and not (tdir / ".rustc-build-sysroot-hash").is_symlink()
               and (tdir / "lib").is_dir() and not (tdir / "lib").is_symlink()
               and any((tdir / "lib").iterdir()))
    if not warm_ok:
        log_path.write_text(f"FAIL: shared MIRI_SYSROOT missing warm target or cache marker for {triple}\n", encoding="utf-8")
        jobs.append({
            "index": idx, "wave": wave, "role": arch, "cpu": cpu, "cwd": ws_p, "env": {},
            "log_path": log_path, "triple": triple, "cfg_path": None,
            "pre_failed": "missing_sysroot_target",
            "steps": [{"phase": "setup", "argv": [], "timeout": 7200},
                      {"phase": "test", "argv": [], "timeout": 7200}],
        })
        continue
    for sub in ("cargo", "target", "tmp", "cache"):
        (d / sub).mkdir(parents=True)
    cfg_path = d / "cargo" / "config.toml"
    cfg_path.write_bytes(cfg_bytes)
    if U.sha256_file(cfg_path) != cfg_sha:
        sys.exit(f"Miri worker config hash mismatch for {arch}")
    env = U.base_env(
        CARGO_HOME=d / "cargo",
        CARGO_TARGET_DIR=d / "target",
        TMPDIR=d / "tmp",
        XDG_CACHE_HOME=d / "cache",
        MIRI_SYSROOT=sysroot_dir,
        CARGO_NET_OFFLINE="true",
        CARGO_BUILD_JOBS="1",
        RAYON_NUM_THREADS="1",
        CARGO_INCREMENTAL="0",
        MIRIFLAGS=miri_flags,
    )
    for k in ("RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "CARGO_PROFILE_DEV_DEBUG",
              "RUSTUP_TOOLCHAIN", "MAKEFLAGS", "CARGO_MAKEFLAGS"):
        env.pop(k, None)

    def make_setup_validator(lp, cp):
        def _val(_job, _sidx, sres):
            if U.sha256_file(cp) != cfg_sha:
                return False, "config_drift_after_setup"
            raw = lp.read_bytes()[sres["start_offset"]:sres["end_offset"]].decode("utf-8", errors="replace")
            lines = [ln.strip() for ln in raw.splitlines()]
            if expect_hit not in lines or "Preparing a sysroot for Miri" in raw:
                return False, "setup_cache_miss"
            return True, "ok"
        return _val

    def make_test_validator(cp):
        def _val(_job, _sidx, _sres):
            if U.sha256_file(cp) != cfg_sha:
                return False, "config_drift_after_test"
            return True, "ok"
        return _val

    setup_argv = U.isolated_argv(
        cpu, d, ws_p,
        ["rustup", "run", miri_tc, "cargo", "miri", "setup", "--config", str(cfg_path), "--offline", "--target", triple],
        ro_files=(cfg_path,),
    )
    test_argv = U.isolated_argv(
        cpu, d, ws_p,
        ["rustup", "run", miri_tc, "cargo", "miri", "test", "--config", str(cfg_path), "--workspace", "--locked", "--offline", "--target", triple],
        ro_files=(cfg_path,),
    )
    jobs.append({
        "index": idx, "wave": wave, "role": arch, "cpu": cpu, "cwd": ws_p, "env": env,
        "log_path": log_path, "triple": triple, "cfg_path": cfg_path,
        "steps": [
            {"phase": "setup", "argv": setup_argv, "timeout": 7200, "validate": make_setup_validator(log_path, cfg_path)},
            {"phase": "test", "argv": test_argv, "timeout": 7200, "validate": make_test_validator(cfg_path)},
        ],
    })

results, tsv_rows, interrupted = U._run_wave(jobs)
U.write_intraslot_tsv(sd_p / f"{ws}.miri.intraslot.tsv", tsv_rows, append=True)
out_rows = []
for idx, (job, res) in enumerate(zip(jobs, results)):
    s0 = res["steps"][0] if len(res["steps"]) > 0 else {"rc": -1, "ok": False, "reason_code": "missing_setup", "end_offset": 0}
    s1 = res["steps"][1] if len(res["steps"]) > 1 else {"rc": -1, "ok": False, "reason_code": "missing_test", "end_offset": 0}
    cfg_after = U.sha256_file(job["cfg_path"]) if job["cfg_path"] and job["cfg_path"].is_file() else None
    out_rows.append({
        "index": res["index"], "triple": job["triple"], "arch": job["role"],
        "log_path": str(job["log_path"]),
        "setup_rc": s0["rc"], "setup_ok": s0["ok"], "setup_reason": s0["reason_code"], "setup_bytes": s0["end_offset"],
        "test_rc": s1["rc"], "test_ok": s1["ok"], "test_reason": s1["reason_code"],
        "config_sha_after": cfg_after,
    })
U.atomic_write_text(res_file, json.dumps({"wave": wave, "workspace": ws, "interrupted": interrupted, "results": out_rows}, indent=1) + "\n")
sys.exit(0 if interrupted is None else 128 + interrupted)
PYWAVE
      ACTIVE_CHILD_PID=$!
      wait "$ACTIVE_CHILD_PID" || sup_rc=$?
      ACTIVE_CHILD_PID=""
      wt1=$(date +%s%N)
      record_telemetry "$ws.miri.wave$widx" "$wt0" "$wt1"
      if (( sup_rc != 0 )) || [[ ! -f $RES_FILE ]]; then
        WAVE_ABORT=1 WAVE_ABORT_WHY="Miri wave $widx supervisor failed (exit=$sup_rc)"
        record "$ws.miri.$a0" FAIL "$WAVE_ABORT_WHY"
        record "$ws.miri.$a1" FAIL "$WAVE_ABORT_WHY"
        reap "$SCRATCH/miri-$ws-$a0" "$SCRATCH/miri-$ws-$a1" "$RES_FILE"
        continue
      fi
      mapfile -t _wlines < <(python3 -IB - "$BIN" "$RES_FILE" "$SD" "$ws" "wave$widx" "$t0" "$t1" "$MIRI_CFG_SHA" <<'PYVAL'
import json, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import uvh_common as U
res_file, sd, ws, wave, t0, t1, cfg_sha = sys.argv[2:9]
data = U.load_json(res_file)
rows = data.get("results")
if (data.get("wave") != wave or data.get("workspace") != ws or data.get("interrupted") is not None
        or not isinstance(rows, list) or len(rows) != 2):
    sys.exit("malformed wave result")
for idx, (row, want_t) in enumerate(zip(rows, (t0, t1))):
    arch = want_t.split("-")[0]
    want_log = str(Path(sd) / f"{ws}.miri.{arch}.log")
    if row.get("index") != idx or row.get("triple") != want_t or row.get("arch") != arch or row.get("log_path") != want_log:
        sys.exit(f"wave result identity mismatch at index {idx}")
    if not row.get("setup_ok"):
        print(arch, "FAIL", f"setup failed (rc={row.get('setup_rc')} {row.get('setup_reason')})", sep="\t")
        continue
    if not row.get("test_ok"):
        print(arch, "FAIL", f"test failed (rc={row.get('test_rc')} {row.get('test_reason')})", sep="\t")
        continue
    if row.get("config_sha_after") != cfg_sha:
        print(arch, "FAIL", "Miri worker config hash changed", sep="\t")
        continue
    ok, _cnt, detail = U.validate_miri_output(want_log, row.get("setup_bytes", -1))
    print(arch, "PASS" if ok else "FAIL", detail, sep="\t")
PYVAL
      ) || {
        WAVE_ABORT=1 WAVE_ABORT_WHY="Miri wave $widx result validation failed"
        record "$ws.miri.$a0" FAIL "$WAVE_ABORT_WHY"
        record "$ws.miri.$a1" FAIL "$WAVE_ABORT_WHY"
        reap "$SCRATCH/miri-$ws-$a0" "$SCRATCH/miri-$ws-$a1" "$RES_FILE"
        continue
      }
      if (( ${#_wlines[@]} != 2 )); then
        WAVE_ABORT=1 WAVE_ABORT_WHY="Miri wave $widx returned ${#_wlines[@]} result rows"
        record "$ws.miri.$a0" FAIL "$WAVE_ABORT_WHY"
        record "$ws.miri.$a1" FAIL "$WAVE_ABORT_WHY"
      else
        for _wl in "${_wlines[@]}"; do
          IFS=$'\t' read -r _wa _wst _wdet <<< "$_wl"
          record "$ws.miri.$_wa" "$_wst" "$_wdet"
        done
      fi
      ct0=$(mono_ns)
      reap "$SCRATCH/miri-$ws-$a0" "$SCRATCH/miri-$ws-$a1" "$RES_FILE"
      ct1=$(mono_ns)
      _crc=0 _creason="ok"
      if [[ -e $SCRATCH/miri-$ws-$a0 || -e $SCRATCH/miri-$ws-$a1 || -e $RES_FILE ]]; then
        _crc=1 _creason="cleanup_residual"
        WAVE_ABORT=1 WAVE_ABORT_WHY="Miri wave $widx scratch cleanup left residual paths"
      fi
      printf 'wave%s\t0\tcleanup\tcleanup\t%s_%s\t%s\t%s\t%s\t%s\t%s\n' \
        "$widx" "$CPU_X" "$CPU_Y" "$$" "$ct0" "$ct1" "$_crc" "$_creason" >> "$SD/$ws.miri.intraslot.tsv"
    done
  else
    _saff=${CORES/,/_}
    printf 'wave\tindex\trole_or_arch\tphase\tcpu\tpid\tstart_ns\tend_ns\trc\treason_code\n' > "$SD/$ws.miri.intraslot.tsv"
    _midx=0
    for t in x86_64-unknown-linux-gnu i686-unknown-linux-gnu s390x-unknown-linux-gnu powerpc-unknown-linux-gnu; do
      _mt0=$(mono_ns)
      COUNT=1 run_stage "$ws.miri.${t%%-*}" bash -c "cd '$W' && export CARGO_HOME='$SCRATCH/miri-home' MIRI_SYSROOT='$MIRI_SYSROOT_DIR' \
        MIRIFLAGS='-Zmiri-strict-provenance -Zmiri-symbolic-alignment-check -Zmiri-tree-borrows' \
        CARGO_TARGET_DIR='$SCRATCH/miri-target' && rustup run nightly-2026-12-01 cargo miri setup --config '$SCRATCH/miri-home/config.toml' --offline --target $t \
        && rustup run nightly-2026-12-01 cargo miri test --config '$SCRATCH/miri-home/config.toml' --workspace --locked --offline --target $t \
        && ! grep -qiE 'Undefined Behavior|memory leak' '$SD/$ws.miri.${t%%-*}.log'"
      _mt1=$(mono_ns)
      _mst=$(tail -1 "$STAGES" | cut -f2)
      printf 'serial\t%s\t%s\tserial\t%s\t%s\t%s\t%s\t%s\t%s\n' \
        "$_midx" "${t%%-*}" "$_saff" "$$" "$_mt0" "$_mt1" "$([[ $_mst == PASS ]] && echo 0 || echo 1)" "$([[ $_mst == PASS ]] && echo ok || echo serial_fail)" >> "$SD/$ws.miri.intraslot.tsv"
      _midx=$((_midx + 1))
      reap "$SCRATCH/miri-target"
    done
  fi
  reap "$SCRATCH/miri-home"
done
[[ -z $MIRI_BEFORE ]] || run_stage miri_sysroot_unwritten check_sysroot "$MIRI_BEFORE"
reap "$SCRATCH/miri-sysroot"  # the private one, if this run built it
export CARGO_HOME=$HOME/.cargo
[[ $PROFILE != bootstrap-only ]] || record rust.native NOT_APPLICABLE "bootstrap-only: no Cargo workspace (metadata-only commit)"

# 4-6. proofs, oracle, target ELF: required whenever safety-core exists (ELF also for safety-bindings)
has() { [[ " ${WSS[*]} " == *" $1 "* ]]; }
# An audited-binding slice whose image is a safety-bindings/ crate proves nothing in safety-core/ (that
# workspace is proved in its own slices), provided the manifest declares neither proofs nor oracle.
BINDING_SLICE=0
[[ $PROFILE != audited-binding || $(mf elf.crate_dir) != safety-bindings/* || -n $(mf proofs)$(mf oracle) ]] || BINDING_SLICE=1
BINDING_NA="audited-binding slice targets safety-bindings; safety-core is proved in its own slices"
LOCKS=(); for ws in "${WSS[@]}"; do LOCKS+=(--cargo-lock "$R/$ws/Cargo.lock"); done
PKGMODE=(); [[ $COPY == 0 ]] || PKGMODE=(--copy-packages)
SERIALARGS=(); [[ $SERIAL == 0 && $PAIRED_ROOM == 1 ]] || SERIALARGS=(--serial-checkers)
if [[ -n $(mf proofs) && -n $SPEC && -n $TC ]]; then
  if [[ -n $VENDOR ]]; then
    python3 -IB -c 'import sys; sys.path.insert(0, sys.argv[1]); import uvh_common as U
problems = U.dep_digest_binding(*sys.argv[2:4], {}, *sys.argv[4:], required_consumers=())
if problems: sys.exit(str(problems))' "$BIN" "$M" "$VENDOR" "$STAGED_RECORD" "$STAGED_SHA" \
      || preflight_error "unverified proof vendor"
  fi
  SUPERVISE=1 run_stage proofs python3 -IB "$BIN/check-proofs" --crate-dir "$R/$(mf proofs.crate_dir)" \
    "${DEPARGS[@]}" ${VENDOR:+--safety-cargo-home "$SCRATCH/safety-cargo"} \
    --proofs-dir "$R/$(mf proofs.proofs_dir)" --namespace "$(mf proofs.namespace)" \
    --generated-dir "$(mf proofs.generated_dir)" --release-root "$(mf proofs.release_root)" \
    --obligations "$R/$(mf proofs.obligations)" --spec-checkout "$SPEC" --aeneas-dir "$TC/tc/aeneas" \
    --lean-packages "$TC/lean-template/.lake/packages" "${PKGMODE[@]}" "${SERIALARGS[@]}" --work "$SCRATCH/proofs" "${LOCKS[@]}" --receipt "$SD/proofs.json"
  shopt -s nullglob
  _pdirs=("$SCRATCH"/proofs/uvh-proofs-*)
  if (( ${#_pdirs[@]} == 1 )); then
    [[ ! -f "${_pdirs[0]}/proofs.intraslot.tsv" ]] || cp -p -- "${_pdirs[0]}/proofs.intraslot.tsv" "$SD/proofs.intraslot.tsv"
    for _fl in "${_pdirs[0]}"/fresh-logs/*.log; do
      cp -p -- "$_fl" "$SD/proofs.fresh.${_fl##*/}"
    done
  fi
  shopt -u nullglob
  reap "$SCRATCH/proofs"
elif [[ -n $(mf proofs) ]]; then record proofs MISSING "check-proofs needs --spec-checkout and --toolchain-cache"
elif has safety-core && [[ $BINDING_SLICE == 1 ]]; then record proofs NOT_APPLICABLE "$BINDING_NA"
elif has safety-core; then record proofs MISSING "safety-core requires check-proofs; manifest declares none"
else record proofs NOT_APPLICABLE "no safety-core workspace: nothing to extract (audited bindings are not Aeneas-extractable)"; fi
if [[ -n $(mf oracle) && -n $SPEC ]]; then
  run_stage oracle python3 -IB "$BIN/check-oracle" --repo-root "$R" --manifest "$R/$(mf oracle.manifest)" \
    --crate-dir "$R/$(mf oracle.crate_dir)" --spec-checkout "$SPEC" --work "$SCRATCH/oracle" "${DEPARGS[@]}" \
    --receipt "$SD/oracle.json"
  reap "$SCRATCH/oracle"
elif [[ -n $(mf oracle) ]]; then record oracle MISSING "check-oracle needs --spec-checkout (pinned spec origin)"
elif has safety-core && [[ $BINDING_SLICE == 1 ]]; then record oracle NOT_APPLICABLE "$BINDING_NA"
elif has safety-core; then record oracle MISSING "safety-core requires check-oracle (G10 + A05 mutant); manifest declares none"
else record oracle NOT_APPLICABLE "no safety-core operation to differentially test"; fi
if [[ -n $(mf elf) ]]; then
  mapfile -t TARGETS < <(python3 -IB -c 'import json,sys; [print(t) for t in json.load(open(sys.argv[1]))["elf"]["targets"]]' "$M")
  args=(); for t in "${TARGETS[@]}"; do args+=(--target "$t"); done
  [[ $(mf elf.qemu) == True ]] && args+=(--qemu --smoke "$R/$(mf elf.smoke)")
  [[ -n $(mf elf.stack_budget) ]] && args+=(--stack-budget "$(mf elf.stack_budget)")
  [[ $(mf elf.crate_dir) == safety-bindings/* ]] && args+=(--audited-binding)
  run_stage target_elf python3 -IB "$BIN/check-target-elf" audit --crate-dir "$R/$(mf elf.crate_dir)" \
    --probe "$R/$(mf elf.probe)" --work "$SCRATCH/elf" --rustc "$(rustup run stable rustc --print sysroot)/bin/rustc" \
    "${args[@]}" "${DEPARGS[@]}" --receipt "$SD/target_elf.json"
  reap "$SCRATCH/elf"
elif has safety-core || has safety-bindings; then record target_elf MISSING "safety workspaces require check-target-elf"
else record target_elf NOT_APPLICABLE "no safety workspace ships an image"; fi
if [[ -n $(mf tck_command) ]]; then
  run_stage tck "${NATIVE[@]}" "${NODEBUG[@]}" bash -eo pipefail -c "cd '$R' || exit 1
$(mf tck_command)"
  # A TCK earns credit only for a counted, all-passing run: "N scenarios (N passed)" with N > 0.
  if [[ $(tail -1 "$STAGES" | cut -f2) == PASS ]]; then
    python3 -IB -c 'import sys; sys.path.insert(0, sys.argv[1]); import uvh_common as U
sys.exit(U.tck_summary(open(sys.argv[2],encoding="utf-8").read()) is None)' "$BIN" "$SD/tck.log" \
      || record tck FAIL "expected exactly one all-passing scenario summary and no failed or skipped outcomes"
  fi
elif [[ $PROFILE == qm-only || $PROFILE == dual-workspace ]]; then
  record tck MISSING "profile $PROFILE requires the fail-closed Gherkin TCK command (tck_command)"
else record tck NOT_APPLICABLE "profile $PROFILE exposes no qm API for the Gherkin TCK"; fi
fi  # dependency staging succeeded or no dependencies declared

# What is still in the scratch tree when the binding starts: evidence that the dead build trees are gone.
( cd "$SCRATCH" && find . -mindepth 1 -maxdepth 1 -printf '%f\n' | sort ) > "$SD/scratch_at_binding.txt"
# 7. cross-stage binding: every stage that passed left its own PASS receipt from this harness for this
# snapshot; one crate and one pinned spec across proofs / oracle / ELF; the audited Cargo.lock files are
# this repository's; and the trusted deps that oracle and ELF compiled are exactly the staged copies
run_stage binding python3 -IB - "$SD" "$BIN" "$M" "$VENDOR" "$STAGED_RECORD" "$STAGED_SHA" \
  "$STAGES" "$R" "$SNAP" "$PROFILE" "${WSS[*]:-}" "$PROJ_SNAP" "$REPO" "$MSG_SHA" "$MSG_RECEIPT" "$BOUNDARY_SHA" <<'PY'
import json, sys
from pathlib import Path
sys.path.insert(0, sys.argv[2])
import uvh_common as U
sd, m = Path(sys.argv[1]), U.load_json(sys.argv[3])
root, snap, profile, wss = Path(sys.argv[8]), sys.argv[9], sys.argv[10], sys.argv[11].split()
projection, source, msg_sha, msg_receipt, boundary_sha = sys.argv[12:]
source = Path(source)
status = {}
for line in open(sys.argv[7], encoding="utf-8"):
    row = line.rstrip("\n").split("\t")
    if len(row) > 1 and status.get(row[0]) not in ("FAIL", "MISSING"):
        status[row[0]] = row[1]
TOOLS = {"workspace_boundary": "check-workspace-boundary", "proofs": "check-proofs", "oracle": "check-oracle",
         "target_elf": "check-target-elf", "git_guard": "check-git-guard", "git_message": "check-git-guard"}
rec, rprobs = {}, []
if (root / U.DIAGNOSTICS).exists() or U.snapshot_sha256(root) != projection:
    rprobs.append("binding: changed or unstripped production projection")
if U.snapshot_sha256(source) != snap or U.production_projection_sha256(source) != projection:
    rprobs.append("binding: original or projection digest mismatch")
if msg_sha and status.get("git_message") != "PASS":
    rprobs.append("git_message: required message was not checked")
for k, tool in TOOLS.items():  # FAIL / MISSING / NOT_APPLICABLE rows are judged by the required-stage table
    if status.get(k) != "PASS":
        continue
    try:
        r = U.load_json(sd / f"{k}.json")
    except (OSError, ValueError, RecursionError) as exc:
        rprobs.append(f"{k}: the stage passed but its receipt is missing or unreadable: {exc}")
        continue
    if not (isinstance(r, dict) and r.get("schema") == "up-verify-harness-receipt-v2"
            and r.get("readiness") == U.READINESS and not r.get("diagnostic_only") and r.get("tool") == tool and r.get("verdict") == "PASS"
            and r.get("PRODUCT_QUALIFICATION_PASS") is False
            and (tool == "check-git-guard" or (r.get("harness_sha256") == U.harness_digest() and isinstance(r.get("inputs"), dict)
                                      and isinstance(r.get("checks"), list)))):
        rprobs.append(f"{k}: not a PASS receipt of {tool} from this harness")
        continue
    if tool != "check-git-guard":
        ids = [row.get("id") for row in r["checks"] if isinstance(row, dict)]
        if (not ids or len(ids) != len(r["checks"]) or not all(isinstance(i, str) and i.strip() for i in ids)
                or len(ids) != len(set(ids))):
            rprobs.append(f"{k}: missing, malformed or duplicate check id")
            continue
    if k == "git_message" and (r.get("summary") != "messages=1 receipts=0" or not msg_sha
                               or U.sha256_file(sd / "git_message.json") != msg_receipt):
        rprobs.append("git_message: message guard summary or digest mismatch")
    if k == "workspace_boundary":
        inputs = r["inputs"]
        if (r.get("production_projection_sha256") != projection or r.get("diagnostics") != U.lane_inventory(source)
                or inputs.get("profile") != profile or inputs.get("repo_role") != m["repo_role"]
                or r.get("workspaces") != sorted(wss) or any(c["id"].startswith("shell.") for c in r["checks"])
                or boundary_sha != U.sha256_file(sd / f"{k}.json")):
            rprobs.append("workspace_boundary: snapshot layout, inventory, projection or receipt mismatch")
    rec[k] = r
if status.get("workspace_boundary") != "PASS":
    rprobs.append("workspace_boundary: no PASS row")
elif "workspace_boundary" in rec and rec["workspace_boundary"]["inputs"].get("repo_tree_sha256") != snap:
    rprobs.append(f"workspace_boundary: audited tree {rec['workspace_boundary']['inputs'].get('repo_tree_sha256')} != snapshot {snap}")
for k, section in (("proofs", "proofs"), ("oracle", "oracle"), ("target_elf", "elf")):
    if k in rec:  # the audited crate is the one the manifest names, as it is now
        rel = (m.get(section) or {}).get("crate_dir")
        want = U.tree_sha256(root / rel) if U.contained(root, rel, "dir") else None
        if want is None or rec[k]["inputs"].get("crate_tree_sha256") != want:
            rprobs.append(f"{k}: crate digest {rec[k]['inputs'].get('crate_tree_sha256')} != {rel} {want}")
if "proofs" in rec:
    locks = [{"path": str((root / ws / "Cargo.lock").resolve()), "sha256": U.sha256_file(root / ws / "Cargo.lock")} for ws in wss]
    if rec["proofs"]["inputs"].get("cargo_locks") != locks:
        rprobs.append(f"proofs: audited Cargo.lock files {rec['proofs']['inputs'].get('cargo_locks')} != {locks}")
consumers = tuple(k for k in ("proofs", "oracle", "target_elf") if status.get(k) == "PASS")
wb, rec = rec.get("workspace_boundary"), {k: r for k, r in rec.items() if k in ("proofs", "oracle", "target_elf")}
dirs = {m[k]["crate_dir"] for k in ("proofs", "oracle", "elf") if isinstance(m.get(k), dict) and "crate_dir" in m[k]}
probs = list(rprobs)
probs += [f"proofs/oracle/ELF audit different crates {sorted(dirs)}"] if len(dirs) > 1 else []
crates = {k: r["inputs"].get("crate_tree_sha256") for k, r in rec.items()}
probs += [f"crate digests differ {crates}"] if len(set(crates.values())) > 1 else []
pins = {k: rec[k]["inputs"].get("spec_pin") for k in ("proofs", "oracle") if k in rec}
probs += [f"spec pins differ from SPEC_PIN {U.spec_pin()}: {pins}"] if any(v != U.spec_pin() for v in pins.values()) else []
if "proofs" in rec and "oracle" in rec:
    pm = next((c.get("spec_modules", {}) for c in rec["proofs"]["checks"] if c["id"] == "a02.staged_spec_blob_identity"), {})
    om = next((c.get("spec_modules", {}) for c in rec["oracle"]["checks"] if c["id"] == "spec.pinned_origin"), {})
    probs += [f"{k}: oracle blob {om[k]} != proofs blob {pm[k]}" for k in sorted(set(pm) & set(om)) if pm[k] != om[k]]
dprobs = U.dep_digest_binding(sys.argv[3], sys.argv[4] or None, rec, staged=sys.argv[5] or None,
                              staged_sha256=sys.argv[6] or None, required_consumers=consumers)
probs += dprobs
ndeps = len(m.get("trusted_safety_deps", []))
try:  # report only; dep_digest_binding above already judged the record
    staged = [d for d in U.load_json(sys.argv[5])["deps"] if isinstance(d, dict)] if sys.argv[5] else []
except (OSError, ValueError, KeyError, TypeError):
    staged = []
print(f"DEPS_BINDING {'FAIL' if dprobs else 'PASS'} {ndeps} trusted dep(s); staging record sha256={sys.argv[6] or None} "
      f"post-checksum staged digests={[(d.get('package'), d.get('rev'), d.get('staged_tree_sha256')) for d in staged]}; "
      f"proofs/oracle/target_elf deps (ordered) = {[(k, rec[k]['inputs'].get('deps')) for k in ('proofs', 'oracle', 'target_elf') if k in rec]}")
print(f"BINDING {'FAIL' if probs else 'PASS'} profile={profile} workspace_boundary={'bound' if wb else 'unbound'} receipts={sorted(rec)} crates={crates} spec_pins={pins}; " + "; ".join(probs))
sys.exit(1 if probs else 0)
PY
SRC_AFTER=$(digest "$REPO")
[[ $SRC_AFTER == "$SRC_BEFORE" ]] && record source.unchanged PASS "source digest unchanged during the run" \
  || record source.unchanged FAIL "source changed during the run: $SRC_BEFORE -> $SRC_AFTER"

# 8. receipt: required-stage table per profile; published only after it is complete and NO-GO-checked
CAND=$(new_receipt)
python3 -IB - "$STAGES" "$CAND" "$M" "$SNAP" "$BIN" "$PROFILE" "$STAGED" "$NDEPS" "${WSS[*]:-}" "$ROLE" \
  "$BINDING_SLICE" "$PROJ_SNAP" "$BINARY" "$MSG_SHA" <<'PY'
import json, sys
sys.path.insert(0, sys.argv[5])
import uvh_common as U
stages = [dict(zip(("stage", "status", "detail"), l.rstrip("\n").split("\t", 2))) for l in open(sys.argv[1]) if l.strip()]
profile, staged, ndeps, wss = sys.argv[6], sys.argv[7] == "1", int(sys.argv[8]), sys.argv[9].split()
role, binding_slice = sys.argv[10], sys.argv[11] == "1"
projection, binary, msg_sha = sys.argv[12], sys.argv[13] == "1", sys.argv[14]
last = {}
for s in stages:  # a later record of the same stage (e.g. the TCK scenario count) overrides
    last[s["stage"]] = s if s["status"] != "PASS" or s["stage"] not in last else last[s["stage"]]
MIRI = ("x86_64", "i686", "s390x", "powerpc")
need = ["source.snapshot", "git_guard", "workspace_boundary", "source.unchanged"] + (["offline_deps"] if ndeps else [])
if msg_sha:
    need.append("git_message")
if last.get("miri_sysroot", {}).get("status") == "PASS":
    need.append("miri_sysroot_unwritten")
na_ok = {"git_guard"} if staged else set()
need.append("binding")
if profile != "bootstrap-only":
    need += ["proofs", "oracle", "target_elf", "tck"]
    for ws in wss:
        need += [f"{ws}.{x}" for x in ("fmt", "clippy", "test", "doctest", "doctest_count", "msrv_1_88")]
        need += [f"{ws}.miri.{t}" for t in MIRI]
    need += ["safety-core.forbid_unsafe_rustc"] if "safety-core" in wss else []
    need += ["qm.up-rust.forbid_unsafe_rustc"] if role == "up-rust" and "qm" in wss else []
    na_ok |= {"qm.msrv_1_88", *(f"qm.miri.{t}" for t in MIRI)}
    if binary:
        na_ok |= {"qm.doctest", "qm.doctest_count"}
    na_ok |= {"proofs", "oracle"} if "safety-core" not in wss or (profile == "audited-binding" and binding_slice) else set()
    na_ok |= {"target_elf"} if not {"safety-core", "safety-bindings"} & set(wss) else set()
    na_ok |= {"tck"} if profile not in ("qm-only", "dual-workspace") else set()
problems = [f"{n}: required stage absent" for n in need if n not in last]
for n, s in last.items():
    if n.startswith(("shell.", "diagnostics.")):
        problems.append(f"{n}: forbidden stage")
    st = s["status"]
    if st in ("FAIL", "MISSING") or st not in ("PASS", "NOT_APPLICABLE", "WARN"):
        problems.append(f"{n}: {st}")
    elif st == "NOT_APPLICABLE" and n in need and n not in na_ok:
        problems.append(f"{n}: NOT_APPLICABLE is not allowed for profile {profile}")
    elif st == "WARN" and not n.endswith(".doctest_count"):
        problems.append(f"{n}: WARN is not an accepted outcome")
ok = not problems
host = ok and profile != "bootstrap-only"
verdict = "PASS" if host else ("SETUP_ONLY_PASS" if ok else "FAIL")
d = {"schema": "up-verify-harness-slice-receipt-v3", "profile": profile, "repo_role": role,
     "message_sha256": msg_sha or None, "input_mode": "staged-tree" if staged else "git-checkout", "manifest_sha256": U.sha256_file(sys.argv[3]),
     "repo_tree_sha256": sys.argv[4], "production_projection_sha256": projection,
     "harness_sha256": U.harness_digest(), "required_stages": need,
     "stages": list(last.values()), "problems": problems, "failed_or_missing": [p.split(":")[0] for p in problems],
     "verdict": verdict, "HOST_VERIFICATION_PASS": host, "PRODUCT_QUALIFICATION_PASS": False,
     "readiness": dict(U.READINESS),
     "qualification_blockers": ["Ferrocene 26.11.0 qualified toolchain not used", "no final ECU image on real silicon",
                                "QEMU results are QEMU_EMULATED_ONLY", "no safety case"]}
U.atomic_write_text(sys.argv[2], json.dumps(d, indent=2) + "\n")
print(f"VERIFY_SLICE {verdict} HOST_VERIFICATION_PASS={host} PRODUCT_QUALIFICATION_PASS=False "
      f"problems={problems} PRODUCTION=NO-GO SILICON_QUALIFICATION=NO-GO ASIL-B=NO-GO")
PY
publish "$CAND"
python3 -IB -c 'import json,sys; sys.exit(0 if json.load(open(sys.argv[1]))["verdict"] in ("PASS", "SETUP_ONLY_PASS") else 1)' "$RECEIPT"
