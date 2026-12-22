#!/bin/bash
# Copyright (c) 2026 Contributors to the Eclipse uProtocol Project
# SPDX-License-Identifier: Apache-2.0
#
# Focused negative controls for the five shared checks (replaces the R2b 196-case self-test
# runner). Each planted defect must be rejected by the EXACT check that owns it, and each has a
# positive twin that passes, so a rejection cannot come from an unrelated failure.
#
# Inputs (environment): UVH_BASE_REPO   clone containing up-verify-harness commit1 (default: this
#                                       harness if it is a Git checkout)
#                       UVH_TOOLCHAIN   up-rust-proven/.toolchain-cache (Charon/Aeneas)
#                       UVH_SPEC        read-only up-spec-lean4 checkout at registry/SPEC_PIN.json
# Run pinned: taskset -c 8,9 env LEAN_NUM_THREADS=2 CARGO_BUILD_JOBS=2 tests/run_negative_controls.sh
set -uo pipefail
H=$(cd "$(dirname "$0")/.." && pwd -P)
B=$H/bin
SCRATCH=$(mktemp -d /var/tmp/ov-b2-harness-nc.XXXXXXXX)
trap 'rm -rf "$SCRATCH"' EXIT
export PYTHONDONTWRITEBYTECODE=1 TMPDIR=$SCRATCH
RUSTC=$(rustup run stable rustc --print sysroot)/bin/rustc
PASS=0 FAILN=0
ok() { PASS=$((PASS + 1)); echo "ok   $*"; }
bad() { FAILN=$((FAILN + 1)); echo "FAIL $*"; }
# expect <label> <receipt> <check-id regex> <PASS|FAIL> [detail substring]
expect() {
  if python3 -IB - "$2" "$3" "$4" "${5:-}" <<'PY'; then ok "$1"; else bad "$1"; fi
import json, re, sys
r, pat, want, sub = json.load(open(sys.argv[1])), sys.argv[2], sys.argv[3], sys.argv[4]
hits = [c for c in r["checks"] if re.fullmatch(pat, c["id"])]
good = hits and all(c["status"] == want for c in hits) and (not sub or any(sub in json.dumps(c) for c in hits))
if not good:
    print(f"    expected {pat}={want} ({sub!r}); got {[(c['id'], c['status'], c['detail'][:160]) for c in hits]}")
sys.exit(0 if good else 1)
PY
}
cd "$SCRATCH"

echo "## check-git-guard"
BASE=${UVH_BASE_REPO:-$H}
git clone -q "$BASE" g && git -C g remote set-url origin git@github.com:PLeVasseur/up-verify-harness.git
git -C g checkout -q -B main 21e04957d29976aaf6c7de60281f2a7544b9b1e5 2>/dev/null
git -C g config --unset remote.origin.gh-resolved 2>/dev/null
NOGO=$'PRODUCTION = NO-GO\nSILICON_QUALIFICATION = NO-GO\nASIL-B = NO-GO'
SOB='Signed-off-by: Pete LeVasseur <plevasseur@gmail.com>'
commit() { echo "$RANDOM" > g/f; git -C g add f; git -C g -c user.name='Pete LeVasseur' -c user.email=plevasseur@gmail.com commit -q -m "$1"; }
commit "feat: good"$'\n\n'"$NOGO"$'\n\n'"$SOB"
if "$B/check-git-guard" --repo g --repo-role up-verify-harness >gg1.log 2>&1; then
  ok "N2 fresh clone without remote.origin.gh-resolved is accepted"; else bad "N2 fresh clone rejected: $(tail -2 gg1.log)"; fi
commit "feat: bad"$'\n\n'"$NOGO"$'\n\n'"$SOB"$'\nCo-Authored-By: Claude <noreply@anthropic.com>'
"$B/check-git-guard" --repo g --repo-role up-verify-harness >gg2.log 2>&1
grep -q 'Co-Authored-By: trailer (forbidden)' gg2.log && ok "N1a Co-Authored-By in the commit range is rejected" || bad "N1a $(tail -2 gg2.log)"
printf 'feat: x\n\n%s\n\n%s\nco-authored-by: Someone <a@b>\n' "$NOGO" "$SOB" > msg
"$B/check-git-guard" --commit-msg-file msg >gg3.log 2>&1
grep -q 'Co-Authored-By: trailer (forbidden)' gg3.log && ok "N1b Co-Authored-By in --commit-msg-file is rejected" || bad "N1b"
printf 'feat: x\n\nPRODUCTION = NO-GO\n\n%s\n' "$SOB" > msg2
"$B/check-git-guard" --commit-msg-file msg2 >gg4.log 2>&1
grep -q "lacks the literal disclosure 'ASIL-B = NO-GO'" gg4.log && ok "   missing NO-GO disclosure is rejected" || bad "   NO-GO disclosure"
printf '{"readiness": {"PRODUCTION": "NO-GO", "SILICON_QUALIFICATION": "NO-GO", "ASIL-B": "NO-GO"}, "PRODUCT_QUALIFICATION_PASS": false}\n' > r-ok.json
sed 's/"ASIL-B": "NO-GO"/"ASIL-B": "GO"/' r-ok.json > r-go.json
"$B/check-git-guard" --receipt-file r-ok.json >gg6.log 2>&1 && ok "   NO-GO receipt passes --receipt-file" || bad "   NO-GO receipt: $(tail -2 gg6.log)"
"$B/check-git-guard" --receipt-file r-go.json >gg7.log 2>&1
grep -q "does not keep PRODUCTION/SILICON_QUALIFICATION/ASIL-B = NO-GO" gg7.log && ! grep -q SyntaxError gg7.log \
  && ok "   receipt claiming ASIL-B = GO is rejected" || bad "   GO receipt: $(tail -2 gg7.log)"
git -C g config remote.origin.pushurl git@github.com:eclipse-uprotocol/up-verify-harness.git
"$B/check-git-guard" --repo g --repo-role up-verify-harness >gg5.log 2>&1
grep -q 'origin must be PLeVasseur' gg5.log && ok "   eclipse-uprotocol push URL is rejected" || bad "   push URL"

echo "## check-workspace-boundary"
mkws() {  # mkws <dir> <edition>
  mkdir -p "$1/safety-core/crates/toy-core/src"
  printf '[workspace]\nmembers = ["crates/toy-core"]\nresolver = "2"\n[profile.release]\nopt-level = 2\npanic = "abort"\noverflow-checks = true\ncodegen-units = 1\n' > "$1/safety-core/Cargo.toml"
  printf '[package]\nname = "toy-core"\nversion = "0.1.0"\nedition = "%s"\nrust-version = "1.88"\n[lints.rust]\nunsafe_code = "forbid"\n[lints.clippy]\narithmetic_side_effects = "deny"\nindexing_slicing = "deny"\nunwrap_used = "deny"\nexpect_used = "deny"\npanic = "deny"\ntodo = "deny"\nunimplemented = "deny"\nunreachable = "deny"\n' "$2" > "$1/safety-core/crates/toy-core/Cargo.toml"
  cat > "$1/safety-core/crates/toy-core/src/lib.rs" <<'RS'
//! Ordinary identifiers that R2b's source regexes rejected.
#![no_std]
#![forbid(unsafe_code)]
/// Overflow strategy; `Atomic` is an ordinary enum variant.
pub enum OverflowAction { Atomic, Drop }
/// A parameter named `cell` is an ordinary identifier.
pub fn observe(cell: u8, action: &OverflowAction) -> u8 { match action { OverflowAction::Atomic => cell, OverflowAction::Drop => 0 } }
RS
  (cd "$1/safety-core" && cargo generate-lockfile --offline -q)
}
mkws ws 2021
python3 -IB "$B/check-workspace-boundary" --repo-root ws --profile pure-core --receipt wb1.json >/dev/null 2>&1
expect "N3/N4 \`cell\` identifier and \`Atomic\` enum variant are accepted" wb1.json '.*' PASS
mkws ws24 2024
python3 -IB "$B/check-workspace-boundary" --repo-root ws24 --profile pure-core --receipt wb2.json >/dev/null 2>&1
expect "   Edition 2024 leaking into safety-core is rejected" wb2.json 'safety-core.toy-core.edition' FAIL "required 2021"
echo '[workspace]' > ws/Cargo.toml
python3 -IB "$B/check-workspace-boundary" --repo-root ws --profile pure-core --receipt wb3.json >/dev/null 2>&1
expect "   a top-level Cargo workspace is rejected" wb3.json 'layout.no_undeclared_cargo_manifests' FAIL "Cargo.toml"

echo "## check-proofs"
TCD=${UVH_TOOLCHAIN:-}
proofs() { python3 -IB "$B/check-proofs" --crate-dir "$1" --proofs-dir "$2" --namespace Gen --generated-dir Gen \
  --release-root Proofs --obligations "$3" --spec-checkout "${UVH_SPEC:-/nonexistent}" --work "$SCRATCH/pw" \
  ${TCD:+--aeneas-dir "$TCD/tc/aeneas"} --only "$4" --receipt "$5" "${@:6}" >"$5.log" 2>&1; }
mkdir -p lt/crates/lt/src && printf '[workspace]\nmembers = ["crates/lt"]\nresolver = "2"\n' > lt/Cargo.toml
printf '[package]\nname = "lt"\nversion = "0.1.0"\nedition = "2021"\n' > lt/crates/lt/Cargo.toml
cat > lt/crates/lt/src/lib.rs <<'RS'
#![no_std]
#![forbid(unsafe_code)]
pub struct Permit { pub granted: bool }
impl Permit {
    pub fn admit(&self) -> bool { self.granted }
    pub fn initialize() -> Permit { Permit { granted: false } }
}
pub fn depth(n: u32) -> u32 { if n == 0 { 0 } else { depth(n - 1).wrapping_add(1) } }
RS
echo '{"obligations": []}' > none.json
if [[ -n $TCD ]]; then
  proofs lt/crates/lt lt none.json llbc pr1.json
  expect "N5 Charon \"Rec\" group is accepted and audited" pr1.json 'llbc.rec_groups_audited' PASS "1 Rec group"
  expect "N6a methods named admit/initialize pass the Tier-3 guard" pr1.json 'llbc.tier3_guard' PASS
  sed -i 's/pub fn admit/pub fn ok/' lt/crates/lt/src/lib.rs
  proofs lt/crates/lt lt none.json llbc pr2.json
  expect "   Tier-3: an extracted method named \`ok\` is rejected" pr2.json 'llbc.tier3_guard' FAIL "shadows"
else bad "N5/N6a need UVH_TOOLCHAIN (Charon)"; fi
mkdir -p hy/Gen
printf 'def Gen.Permit.impl.admit (b : Bool) : Bool := b\ndef Gen.State.impl.initialize : Nat := 0\n' > hy/Gen/Funs.lean
printf 'import Gen.Funs\ntheorem admit_id (b : Bool) : Gen.Permit.impl.admit b = b := rfl\n' > hy/Proofs.lean
proofs lt/crates/lt hy none.json hygiene pr3.json
expect "N6b generated/used \`.admit\` / \`.initialize\` names are not proof cheats" pr3.json 'lean.hand_written_hygiene' PASS
printf 'import Gen.Funs\ntheorem cheat (b : Bool) : Gen.Permit.impl.admit b = b := by admit\n' > hy/Proofs.lean
proofs lt/crates/lt hy none.json hygiene pr4.json
expect "   a real \`admit\` tactic in a hand-written proof is rejected" pr4.json 'lean.hand_written_hygiene' FAIL "admit"

mkdir -p a1/UPProtocol/Spec a1/Gen
echo 'leanprover/lean4:v4.36.0' > a1/lean-toolchain
printf 'name = "a1"\ndefaultTargets = ["Proofs"]\n[[lean_lib]]\nname = "UPProtocol"\n[[lean_lib]]\nname = "Gen"\n[[lean_lib]]\nname = "Proofs"\n' > a1/lakefile.toml
printf 'namespace UPProtocol.Toy\ndef spec (x : Nat) : Nat := x + 1\nend UPProtocol.Toy\n' > a1/UPProtocol/Spec/Toy.lean
printf 'def Gen.f (x : Nat) : Nat := x + 1\n' > a1/Gen/Funs.lean
cat > a1/Proofs.lean <<'LEAN'
import UPProtocol.Spec.Toy
import Gen.Funs
theorem good (x : Nat) : Gen.f x = UPProtocol.Toy.spec x := rfl
theorem good_w : Gen.f 2 = UPProtocol.Toy.spec 2 := good 2
theorem vac (x : Nat) : Gen.f x = Gen.f x := rfl
theorem vac_w : Gen.f 2 = Gen.f 2 := vac 2
theorem disconnected (x : Nat) (h : x < 0) : Gen.f x = UPProtocol.Toy.spec 7 := absurd h (Nat.not_lt_zero x)
LEAN
echo '{"obligations": [{"theorem": "good", "function": "Gen.f", "witness": "good_w"}]}' > ob-good.json
cat > ob-bad.json <<'JSON'
{"obligations": [{"theorem": "good", "function": "Gen.f", "witness": "good_w"},
                 {"theorem": "vac", "function": "Gen.f", "witness": "vac_w"},
                 {"theorem": "disconnected", "function": "Gen.f", "witness": "disconnected_w"}]}
JSON
proofs lt/crates/lt a1 ob-good.json lean pr5.json
expect "   A01 anchored + witnessed obligation passes (kernel sweep, leanchecker --fresh)" pr5.json 'a01.*|kernel.*|lean.leanchecker_fresh|lake.build_wfail' PASS
proofs lt/crates/lt a1 ob-bad.json lean pr6.json
expect "N7a vacuous A01 proof (f x = f x) is rejected" pr6.json 'a01.spec_anchor_and_witness' FAIL "vac: statement has no pinned UPProtocol.Spec anchor, vacuous conclusion"
expect "N7b A01 uninhabited-premise proof without a concrete witness is rejected" pr6.json 'a01.spec_anchor_and_witness' FAIL "disconnected: no concrete witness"

if [[ -n ${UVH_SPEC:-} ]]; then
  PIN=$(python3 -IB -c "import json; print(json.load(open('$H/registry/SPEC_PIN.json'))['authoritative']['commit'])")
  mkdir -p a2/UPProtocol/Spec
  git -C "$UVH_SPEC" show "$PIN:UPProtocol/Spec/Prelude.lean" > a2/UPProtocol/Spec/Prelude.lean
  proofs lt/crates/lt a2 none.json a02 pr7.json
  expect "   A02 file staged from the pinned up-spec-lean4 commit passes" pr7.json 'a02.*' PASS
  echo '-- locally edited' >> a2/UPProtocol/Spec/Prelude.lean
  proofs lt/crates/lt a2 none.json a02 pr8.json
  expect "N8 A02 spec file from a wrong origin (not the pinned blob) is rejected" pr8.json 'a02.staged_spec_blob_identity' FAIL "!= pinned"
else bad "N8 needs UVH_SPEC (read-only up-spec-lean4 checkout)"; fi

mkdir -p a3
SHA_A=1111111111111111111111111111111111111111 SHA_B=2222222222222222222222222222222222222222
lock() { printf 'version = 4\n[[package]]\nname = "up-core"\nversion = "0.1.0"\nsource = "git+https://github.com/PLeVasseur/up-rust?rev=%s#%s"\n' "$1" "$1" > a3/Cargo.lock; }
printf '{"version": "1.3.0", "packages": [{"type": "git", "name": "upRustProofs", "url": "https://github.com/PLeVasseur/up-rust.git", "rev": "%s"}]}\n' "$SHA_A" > a3/lake-manifest.json
lock $SHA_A
proofs lt/crates/lt a3 none.json a03 pr9.json --cargo-lock a3/Cargo.lock
expect "   A03 same producer commit in Cargo and Lake passes" pr9.json 'a03.*' PASS "plevasseur/up-rust"
lock $SHA_B
proofs lt/crates/lt a3 none.json a03 pr10.json --cargo-lock a3/Cargo.lock
expect "N9 A03 Cargo/Lake producer SHA drift is rejected" pr10.json 'a03.cargo_lake_producer_lockstep' FAIL "SHA drift"

echo "## check-oracle"
mkdir -p or/crate/src or/lean
printf '[package]\nname = "toy-oracle"\nversion = "0.1.0"\nedition = "2021"\n' > or/crate/Cargo.toml
cat > or/crate/src/lib.rs <<'RS'
#![no_std]
#![forbid(unsafe_code)]
/// 0 = zero, 1 = small (< 100), 2 = big.
pub fn classify(x: u64) -> u8 { if x == 0 { 0 } else if x < 100 { 1 } else { 2 } }
RS
cat > or/runner.rs <<'RS'
use std::io::BufRead;
fn main() {
    for line in std::io::stdin().lock().lines() {
        let line = line.unwrap();
        let f: Vec<&str> = line.split('\t').collect();
        let c = toy_oracle::classify(f[2].parse().unwrap());
        println!("{}\t{}\tclass={}\tbranch={}", f[0], f[1], c, ["zero", "small", "big"][c as usize]);
    }
}
RS
printf 'name = "spec"\n[[lean_exe]]\nname = "spec"\nroot = "Main"\n' > or/lean/lakefile.toml
echo 'leanprover/lean4:v4.36.0' > or/lean/lean-toolchain
cat > or/lean/Main.lean <<'LEAN'
def classify (x : Nat) : Nat := if x = 0 then 0 else if x < 100 then 1 else 2
def label : Nat → String | 0 => "zero" | 1 => "small" | _ => "big"
partial def loop (h : IO.FS.Stream) : IO Unit := do
  let l ← h.getLine
  if l.isEmpty then return
  let f : List String := (l.replace "\n" "").splitOn "\t"
  let c := classify (String.toNat! f[2]!)
  IO.println s!"{f[0]!}\t{f[1]!}\tclass={c}\tbranch={label c}"
  loop h
def main : IO Unit := do loop (← IO.getStdin)
LEAN
printf -- '--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -4 +4 @@\n-pub fn classify(x: u64) -> u8 { if x == 0 { 0 } else if x < 100 { 1 } else { 2 } }\n+pub fn classify(x: u64) -> u8 { if x == 0 { 0 } else if x <= 100 { 1 } else { 2 } }\n' > or/off-by-one.patch
printf -- '--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -4 +4 @@\n-pub fn classify(x: u64) -> u8 { if x == 0 { 0 } else if x < 100 { 1 } else { 2 } }\n+pub fn classify(x: u64) -> u8 { if x == 0 { 0 } else if x < 100 { 1 } else { 2 + 0 } }\n' > or/inert.patch
oracle() {  # oracle <label> <required branches json> <patch> <case>
  printf '{"schema": "up-verify-harness-oracle-v1", "seed": "0x5eed", "rust_runner": "runner.rs", "lean_project": "lean", "lean_exe": "spec", "ops": [{"op": "classify", "count": 64, "args": [{"bits": 16, "boundaries": [0, 1, 99, 100, 101, 65535]}]}], "required_branches": %s, "mutant": {"patch": "%s", "case": "%s", "field": "class"}}\n' "$2" "$3" "$4" > "or/$1.json"
  python3 -IB "$B/check-oracle" --manifest "or/$1.json" --crate-dir or/crate --work "$SCRATCH/ow" --rustc "$RUSTC" --receipt "$1.json" >"$1.log" 2>&1
}
oracle o-good '{"classify": ["zero", "small", "big"]}' off-by-one.patch 0000004
expect "   oracle: complete, agreeing, all branches hit, mutant diverges at 0000004/class" o-good.json '.*' PASS
oracle o-zero '{"classify": ["zero", "small", "big", "huge"]}' off-by-one.patch 0000004
expect "N10 a required oracle branch with hit_count 0 is rejected" o-zero.json 'coverage.required_branch_hits' FAIL "classify:huge"
expect "    (the same run is otherwise complete and agreeing)" o-zero.json 'differential.rust_equals_lean|observations.*' PASS
oracle o-inert '{"classify": ["zero", "small", "big"]}' inert.patch 0000004
expect "N14 a compiling mutant that does not diverge at the predicted case is rejected" o-inert.json 'a05.mutant_divergence' FAIL "predicted 0000004/class"
oracle o-wrongcase '{"classify": ["zero", "small", "big"]}' off-by-one.patch 0000003
expect "    a mutant diverging elsewhere than predicted earns no credit" o-wrongcase.json 'a05.mutant_divergence' FAIL "predicted 0000003/class"

echo "## check-target-elf"
trapobj() {  # trapobj <target> <asm-insn> <out>
  printf '#![no_std]\ncore::arch::global_asm!(".globl uvh_probe", ".p2align 2", "uvh_probe:", "%s", "nop", ".size uvh_probe, .-uvh_probe");\n' "$2" > t.rs
  "$RUSTC" --edition 2021 --target "$1" --crate-type lib --emit obj -C panic=abort t.rs -o "$3" 2>/dev/null
}
for spec in "x86_64-unknown-linux-gnu:ud2" "thumbv7em-none-eabihf:udf #0" "riscv32imac-unknown-none-elf:unimp" "aarch64-unknown-none:brk #0x1"; do
  trapobj "${spec%%:*}" "${spec#*:}" trap.o
  python3 -IB "$B/check-target-elf" scan trap.o --receipt e-trap.json >/dev/null 2>&1
  expect "N13 trap instruction '${spec#*:}' rejected on ${spec%%:*}" e-trap.json 'scan.trap.o' FAIL trap_instruction
  trapobj "${spec%%:*}" "nop" clean.o
  python3 -IB "$B/check-target-elf" scan clean.o --receipt e-clean.json >/dev/null 2>&1
  expect "    clean object for ${spec%%:*} passes" e-clean.json 'scan.clean.o' PASS
done
mkdir -p so/src
printf '[package]\nname = "toy-so"\nversion = "0.1.0"\nedition = "2021"\n' > so/Cargo.toml
cat > so/src/lib.rs <<'RS'
#![no_std]
#![forbid(unsafe_code)]
pub fn mix(a: u64, b: u64) -> u64 { a.rotate_left(7) ^ b.wrapping_mul(0x9e37_79b9_7f4a_7c15) }
pub fn pick(v: &[u8], i: usize) -> u8 { v.get(i).copied().unwrap_or(0) }
RS
printf 'use core::hint::black_box;\n#[no_mangle]\npub fn audit_mix(a: u64, b: u64) -> u64 { toy_so::mix(a, b) }\n#[no_mangle]\npub fn audit_pick(v: &[u8], i: usize) -> u8 { toy_so::pick(v, i) }\npub fn uvh_audit_entry() { black_box(audit_mix(black_box(1), 2)); black_box(audit_pick(black_box(&[1, 2]), 1)); }\n' > probe.rs
python3 -IB "$B/check-target-elf" audit --crate-dir so --probe probe.rs --work "$SCRATCH/ew" --rustc "$RUSTC" --receipt e-audit.json >/dev/null 2>&1
expect "   real linked x86-64 image (with int3 alignment padding) passes" e-audit.json '.*(zero_trap|link|build).*' PASS
SO=$SCRATCH/ew/x86_64-unknown-linux-gnu/audit/audit.so
llvm-objdump-21 -d -r -z --demangle "$SO" > base.dis
llvm-objdump-21 -t --demangle "$SO" > base.sym
python3 -IB "$B/check-target-elf" scan-listing --arch x86_64 --linked --listing base.dis --symbols base.sym --receipt e-l0.json >/dev/null 2>&1
expect "    its unmodified listing passes scan-listing" e-l0.json 'scan_listing' PASS
python3 -IB - base.dis <<'PY'
import re, sys
lines = open(sys.argv[1]).read().splitlines()
rows = [i for i, l in enumerate(lines) if re.match(r"^\s*[0-9a-f]+:\s([0-9a-f]{2} )+", l) and "\t" in l]
# PB-R4-1: a bytes-only continuation row after a short instruction (a hidden opcode).
i = next(i for i in rows if len(lines[i].split("\t")[0].split(":")[1].split()) <= 2)
addr = int(lines[i].split(":")[0], 16)
n = len(lines[i].split("\t")[0].split(":")[1].split())
pb1 = lines[:i + 1] + [f"{addr + n:8x}: 0f 0b"] + lines[i + 1:]
open("pb1.dis", "w").write("\n".join(pb1) + "\n")
# PB-R4-2: an int3 run after the last function with no following label.
last = rows[-1]
end = int(lines[last].split(":")[0], 16) + len(lines[last].split("\t")[0].split(":")[1].split())
pb2 = lines[:last + 1] + [f"{end + k:8x}: cc                           \tint3" for k in range(3)] + lines[last + 1:]
open("pb2.dis", "w").write("\n".join(pb2) + "\n")
PY
python3 -IB "$B/check-target-elf" scan-listing --arch x86_64 --linked --listing pb1.dis --symbols base.sym --receipt e-l1.json >/dev/null 2>&1
expect "N11 PB-R4-1 malformed bytes-only continuation row is rejected" e-l1.json 'scan_listing' FAIL unwrapped_continuation
python3 -IB "$B/check-target-elf" scan-listing --arch x86_64 --linked --listing pb2.dis --symbols base.sym --receipt e-l2.json >/dev/null 2>&1
expect "N12 PB-R4-2 terminal int3 padding without a following label is rejected" e-l2.json 'scan_listing' FAIL "PB-R4-2"

echo
echo "NEGATIVE_CONTROLS passed=$PASS failed=$FAILN PRODUCTION=NO-GO SILICON_QUALIFICATION=NO-GO ASIL-B=NO-GO"
[[ $FAILN -eq 0 ]]
