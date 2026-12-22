#!/bin/bash
# Copyright (c) 2026 Contributors to the Eclipse uProtocol Project
# SPDX-License-Identifier: Apache-2.0
#
# verify_slice.sh: thin orchestrator for the five shared checks plus native Rust tooling.
#
#   check-git-guard -> check-workspace-boundary -> cargo fmt / clippy -D warnings / test /
#   counted doc tests / cargo +1.88.0 test (MSRV) / 4-target Miri -> check-proofs ->
#   check-oracle -> check-target-elf -> optional TCK (Gherkin) command.
#
# Every stage is PASS, FAIL, NOT_APPLICABLE (with an explicit reason) or MISSING. The slice
# receipt reports HOST_VERIFICATION_PASS=true only when every stage required by the profile
# PASSED; a setup-only or pre-oracle run is incomplete. PRODUCT_QUALIFICATION_PASS is always
# false and PRODUCTION / SILICON_QUALIFICATION / ASIL-B stay NO-GO.
#
# Usage: verify_slice.sh --repo-root <dir> --slice-manifest <repo-relative json> --out <dir>
#          [--spec-checkout <dir>] [--toolchain-cache <dir>] [--cores X,Y] [--commit-msg-file <f>]
# The repository is copied into a private scratch tree; the original is never written.
set -euo pipefail
HARNESS=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)
BIN=$HARNESS/bin
REPO="" MANIFEST="" OUT="" SPEC="" TC="" CORES=8,9 MSG=""
die() { echo "VERIFY_SLICE FAIL: $*" >&2; exit 2; }
while (($#)); do
  [[ $# -ge 2 ]] || die "$1 requires a value"
  case "$1" in
    --repo-root) REPO=$2 ;; --slice-manifest) MANIFEST=$2 ;; --out) OUT=$2 ;; --spec-checkout) SPEC=$2 ;;
    --toolchain-cache) TC=$2 ;; --cores) CORES=$2 ;; --commit-msg-file) MSG=$2 ;;
    *) die "unknown argument $1" ;;
  esac
  shift 2
done
[[ -n $REPO && -n $MANIFEST && -n $OUT ]] || die "--repo-root, --slice-manifest and --out are required"
[[ $CORES =~ ^[0-9]+,[0-9]+$ ]] || die "--cores expects X,Y"
if [[ ${UVH_PINNED:-} != "$CORES" ]]; then
  exec taskset -c "$CORES" env -i UVH_PINNED="$CORES" HOME="$HOME" USER="${USER:-}" \
    PATH="$HOME/.cargo/bin:$HOME/.elan/bin:/usr/local/bin:/usr/bin:/bin" LC_ALL=C.UTF-8 \
    LEAN_NUM_THREADS=2 CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 PYTHONDONTWRITEBYTECODE=1 \
    CARGO_TERM_COLOR=never "$BASH" "${BASH_SOURCE[0]}" --repo-root "$REPO" --slice-manifest "$MANIFEST" \
    --out "$OUT" --cores "$CORES" ${SPEC:+--spec-checkout "$SPEC"} ${TC:+--toolchain-cache "$TC"} \
    ${MSG:+--commit-msg-file "$MSG"}
fi
REPO=$(cd "$REPO" && pwd -P)
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd -P)
case "$OUT/" in "$REPO/"*|"$HARNESS/"*) die "--out must lie outside the repository and the harness" ;; esac
# Stale-pass invalidation: no earlier receipt survives into this run.
rm -f "$OUT"/*.json "$OUT"/*.log
printf '{"schema":"up-verify-harness-slice-receipt-v2","verdict":"FAIL","HOST_VERIFICATION_PASS":false,"PRODUCT_QUALIFICATION_PASS":false,"reason":"run in progress or aborted"}\n' > "$OUT/SLICE_RECEIPT.json"
SCRATCH=$(mktemp -d /var/tmp/ov-b2-harness-vs.XXXXXXXX)
trap 'rm -rf "$SCRATCH"' EXIT
export TMPDIR=$SCRATCH/tmp CARGO_HOME=${CARGO_HOME_OVERRIDE:-$HOME/.cargo}
mkdir -p "$TMPDIR"
cp -a "$REPO" "$SCRATCH/repo"
R=$SCRATCH/repo
find "$R" -name target -type d -prune -exec rm -rf {} +
M=$R/$MANIFEST
[[ -f $M ]] || die "slice manifest $MANIFEST not found"
STAGES=$OUT/stages.tsv
: > "$STAGES"
# record <stage> <status> <detail>
record() { printf '%s\t%s\t%s\n' "$1" "$2" "${3//$'\n'/ }" >> "$STAGES"; echo "== $1: $2 ${3:0:300}"; }
# run_stage <stage> <cmd...>: PASS/FAIL from the exit code, output in <stage>.log
run_stage() {
  local name=$1 rc=0; shift
  "$@" > "$OUT/$name.log" 2>&1 || rc=$?
  if [[ $rc == 0 ]]; then record "$name" PASS "$(tail -1 "$OUT/$name.log")"
  else record "$name" FAIL "exit=$rc $(grep -m3 -E 'FAIL|error' "$OUT/$name.log" | tr '\n' ' ')"; fi
}
mf() { python3 -IB -c 'import json,sys; d=json.load(open(sys.argv[1]))
v=d
for k in sys.argv[2].split("."):
    v = v.get(k) if isinstance(v, dict) else None
print("" if v is None else (json.dumps(v) if isinstance(v, (dict, list)) else v))' "$M" "$1"; }
PROFILE=$(mf profile) ROLE=$(mf repo_role)
python3 -IB -c "import sys; sys.path.insert(0, '$BIN'); import uvh_common as U; U.load_slice_manifest('$M')" \
  || die "invalid slice manifest"

# 1. check-git-guard
if [[ -d $REPO/.git && -n $ROLE ]]; then
  run_stage git_guard "$BIN/check-git-guard" --repo "$REPO" --repo-role "$ROLE" ${MSG:+--commit-msg-file "$MSG"} \
    --receipt "$OUT/git_guard.json"
elif [[ -n $MSG ]]; then
  run_stage git_guard "$BIN/check-git-guard" --commit-msg-file "$MSG" --receipt "$OUT/git_guard.json"
else
  record git_guard NOT_APPLICABLE "repository root is not a Git checkout and no --commit-msg-file was given"
fi

# 2. check-workspace-boundary
TRUSTED=$(python3 -IB -c 'import json,sys; print(" ".join("--trusted-dep " + d["package"] for d in json.load(open(sys.argv[1])).get("trusted_safety_deps", [])))' "$M")
# shellcheck disable=SC2086
run_stage workspace_boundary python3 -IB "$BIN/check-workspace-boundary" --repo-root "$R" --profile "$PROFILE" \
  ${ROLE:+--repo-role "$ROLE"} $TRUSTED --receipt "$OUT/workspace_boundary.json"

# 3. native Rust checks per workspace
count_tests() { grep -oE 'test result: ok\. [0-9]+ passed' "$1" | awk '{s+=$4} END {print s+0}'; }
miri_env() {
  local sysroot rustlib
  sysroot=$(rustup run nightly-2026-12-01 rustc --print sysroot)
  rustlib=$sysroot/lib/rustlib/src/rust/library
  mkdir -p "$SCRATCH/miri-home"
  sed "s|= \"vendor\"|= \"$rustlib/vendor\"|" "$rustlib/.cargo/config.toml" > "$SCRATCH/miri-home/config.toml"
}
for ws in safety-core safety-bindings shell; do
  [[ -f $R/$ws/Cargo.toml ]] || continue
  W=$R/$ws
  run_stage "$ws.fmt" bash -c "cd '$W' && cargo fmt --all -- --check"
  run_stage "$ws.clippy" bash -c "cd '$W' && cargo clippy --workspace --all-targets --locked --offline -- -D warnings"
  run_stage "$ws.test" bash -c "cd '$W' && cargo test --workspace --locked --offline"
  n=$(count_tests "$OUT/$ws.test.log")
  if [[ $n -gt 0 ]]; then record "$ws.test_count" PASS "$n tests passed"; else record "$ws.test_count" FAIL "0 tests ran"; fi
  run_stage "$ws.doctest" bash -c "cd '$W' && cargo test --workspace --doc --locked --offline"
  record "$ws.doctest_count" "$( [[ $(count_tests "$OUT/$ws.doctest.log") -gt 0 ]] && echo PASS || echo WARN)" \
    "$(count_tests "$OUT/$ws.doctest.log") doc tests passed (counted)"
  run_stage "$ws.msrv_1_88" bash -c "cd '$W' && CARGO_TARGET_DIR='$SCRATCH/msrv-$ws' cargo +1.88.0 test --workspace --locked --offline"
  if [[ $ws == shell ]]; then
    for t in x86_64 i686 s390x powerpc; do
      record "$ws.miri.$t" NOT_APPLICABLE "QM shell: Miri is mandatory for safety-core and audited bindings only"
    done
    continue
  fi
  miri_env
  for t in x86_64-unknown-linux-gnu i686-unknown-linux-gnu s390x-unknown-linux-gnu powerpc-unknown-linux-gnu; do
    run_stage "$ws.miri.${t%%-*}" bash -c "cd '$W' && export CARGO_HOME='$SCRATCH/miri-home' \
      MIRIFLAGS='-Zmiri-strict-provenance -Zmiri-symbolic-alignment-check -Zmiri-tree-borrows' \
      CARGO_TARGET_DIR='$SCRATCH/miri-target' && rustup run nightly-2026-12-01 cargo miri setup --offline --target $t \
      && rustup run nightly-2026-12-01 cargo miri test --locked --offline --target $t \
      && ! grep -qiE 'Undefined Behavior|memory leak' '$OUT/$ws.miri.${t%%-*}.log'"
  done
done
if [[ $PROFILE == bootstrap-only ]]; then
  record rust.native NOT_APPLICABLE "bootstrap-only: no Cargo workspace (metadata-only commit)"
fi

# 4-6. proofs, oracle, target ELF (required for pure-core, dual-workspace, audited-binding)
needs_core=1; [[ $PROFILE == shell-only || $PROFILE == bootstrap-only ]] && needs_core=0
if [[ -n $(mf proofs) ]]; then
  run_stage proofs python3 -IB "$BIN/check-proofs" --crate-dir "$R/$(mf proofs.crate_dir)" \
    --proofs-dir "$R/$(mf proofs.proofs_dir)" --namespace "$(mf proofs.namespace)" \
    --generated-dir "$(mf proofs.generated_dir)" --release-root "$(mf proofs.release_root)" \
    --obligations "$R/$(mf proofs.obligations)" --spec-checkout "${SPEC:?--spec-checkout required for proofs}" \
    --aeneas-dir "${TC:?--toolchain-cache required for proofs}/tc/aeneas" --lean-packages "$TC/lean-template/.lake/packages" \
    --work "$SCRATCH/proofs" --cargo-lock "$R/$(dirname "$(dirname "$(mf proofs.crate_dir)")")/Cargo.lock" \
    --receipt "$OUT/proofs.json"
elif [[ $needs_core == 1 ]]; then record proofs MISSING "profile $PROFILE requires check-proofs; manifest declares none"
else record proofs NOT_APPLICABLE "profile $PROFILE extracts no safety-core proofs"; fi
if [[ -n $(mf oracle) ]]; then
  run_stage oracle python3 -IB "$BIN/check-oracle" --manifest "$R/$(mf oracle.manifest)" \
    --crate-dir "$R/$(mf oracle.crate_dir)" --work "$SCRATCH/oracle" --receipt "$OUT/oracle.json"
elif [[ $needs_core == 1 ]]; then record oracle MISSING "profile $PROFILE requires check-oracle (G10 + A05 mutant); manifest declares none"
else record oracle NOT_APPLICABLE "profile $PROFILE has no safety-core operation to differentially test"; fi
if [[ -n $(mf elf) ]]; then
  mapfile -t TARGETS < <(python3 -IB -c 'import json,sys; [print(t) for t in json.load(open(sys.argv[1]))["elf"]["targets"]]' "$M")
  args=(); for t in "${TARGETS[@]}"; do args+=(--target "$t"); done
  [[ $(mf elf.qemu) == True ]] && args+=(--qemu --smoke "$R/$(mf elf.smoke)")
  [[ -n $(mf elf.stack_budget) ]] && args+=(--stack-budget "$(mf elf.stack_budget)")
  run_stage target_elf python3 -IB "$BIN/check-target-elf" audit --crate-dir "$R/$(mf elf.crate_dir)" \
    --probe "$R/$(mf elf.probe)" --work "$SCRATCH/elf" --rustc "$(rustup run stable rustc --print sysroot)/bin/rustc" \
    "${args[@]}" --receipt "$OUT/target_elf.json"
elif [[ $needs_core == 1 ]]; then record target_elf MISSING "profile $PROFILE requires check-target-elf"
else record target_elf NOT_APPLICABLE "profile $PROFILE ships no safety-core image"; fi
if [[ -n $(mf tck_command) ]]; then
  run_stage tck bash -c "cd '$R' && $(mf tck_command)"
elif [[ $PROFILE == shell-only || $PROFILE == dual-workspace ]]; then
  record tck MISSING "profile $PROFILE requires the fail-closed Gherkin TCK command (tck_command)"
else record tck NOT_APPLICABLE "profile $PROFILE exposes no shell API for the Gherkin TCK"; fi

# 7. receipt
python3 -IB - "$STAGES" "$OUT/SLICE_RECEIPT.json" "$M" "$REPO" "$BIN" "$PROFILE" <<'PY'
import json, sys
sys.path.insert(0, sys.argv[5])
import uvh_common as U
stages = [dict(zip(("stage", "status", "detail"), l.rstrip("\n").split("\t", 2))) for l in open(sys.argv[1]) if l.strip()]
bad = [s["stage"] for s in stages if s["status"] in ("FAIL", "MISSING")]
host = not bad and any(s["status"] == "PASS" for s in stages)
d = {"schema": "up-verify-harness-slice-receipt-v2", "profile": sys.argv[6], "manifest_sha256": U.sha256_file(sys.argv[3]),
     "repo_tree_sha256": U.tree_sha256(sys.argv[4]), "harness_sha256": U.harness_digest(), "stages": stages,
     "failed_or_missing": bad, "verdict": "PASS" if host else "FAIL", "HOST_VERIFICATION_PASS": host,
     "PRODUCT_QUALIFICATION_PASS": False, "readiness": dict(U.READINESS),
     "qualification_blockers": ["Ferrocene 26.11.0 qualified toolchain not used", "no final ECU image on real silicon",
                                "QEMU results are QEMU_EMULATED_ONLY", "no safety case"]}
U.atomic_write_text(sys.argv[2], json.dumps(d, indent=2) + "\n")
print(f"VERIFY_SLICE {d['verdict']} HOST_VERIFICATION_PASS={host} PRODUCT_QUALIFICATION_PASS=False "
      f"failed_or_missing={bad} PRODUCTION=NO-GO SILICON_QUALIFICATION=NO-GO ASIL-B=NO-GO")
PY
"$BIN/check-git-guard" --receipt-file "$OUT/SLICE_RECEIPT.json" > "$OUT/receipt_nogo.log" 2>&1 \
  || die "slice receipt does not keep the NO-GO readiness values"
python3 -IB -c 'import json,sys; sys.exit(0 if json.load(open(sys.argv[1]))["HOST_VERIFICATION_PASS"] else 1)' "$OUT/SLICE_RECEIPT.json"
