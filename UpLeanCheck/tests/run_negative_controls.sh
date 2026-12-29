#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Negative-control & regression test suite for up-lean-check (H1.1, H1.2, H1.3 + soundness).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ULC_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
if [ $# -ge 1 ] && [ -n "$1" ]; then
  ULC="$1"
elif [ -x "$ULC_DIR/.lake/build/bin/up-lean-check" ]; then
  ULC="$ULC_DIR/.lake/build/bin/up-lean-check"
elif [ -x "../UpLeanCheck/.lake/build/bin/up-lean-check" ]; then
  ULC="../UpLeanCheck/.lake/build/bin/up-lean-check"
elif ULC="$(command -v up-lean-check 2>/dev/null)"; then
  :
else
  printf 'error: up-lean-check binary not found (pass path or build UpLeanCheck first)\n' >&2
  exit 1
fi
if [ ! -x "$ULC" ]; then
  printf 'error: up-lean-check not executable: %s\n' "$ULC" >&2
  exit 1
fi
if ! command -v lake >/dev/null 2>&1; then
  printf 'error: lake not found on PATH\n' >&2
  exit 1
fi

export LEAN_NUM_THREADS="${LEAN_NUM_THREADS:-2}"
export LAKE_NO_CACHE=1 LAKE_ARTIFACT_CACHE=false LAKE_RESTORE_ARTIFACTS=false
export ELAN_AUTO_INSTALL=0 UV_USE_IO_URING=0
unset MIMALLOC_PURGE_DELAY

WORK="$(mktemp -d "${TMPDIR:-/tmp}/ulc-neg-controls.XXXXXX")"
cleanup() { rm -rf "$WORK"; }
trap cleanup EXIT INT TERM

cp "$ULC_DIR/lean-toolchain" "$WORK/lean-toolchain"
CASES=(
  Clean Sorry Axiom Native CharLit Vacuous Wire NoBridge
  SetOptStr AttrCsimp WireE2E WireNeutral
)
mkdir -p \
  "$WORK/UPProtocol/Spec/Wires" \
  "$WORK/UPProtocol/Spec/Profile/Wires" \
  "$WORK/UPProtocol/Spec/Safety" \
  "$WORK/ModA" "$WORK/ModB" "$WORK/CaseSetOptEof"
for c in "${CASES[@]}"; do mkdir -p "$WORK/Case$c"; done

cat <<'EOF' >"$WORK/lakefile.toml"
name = "ulc-neg-controls"
version = "0.1.0"
defaultTargets = [
  "UPProtocol",
  "CaseClean",
  "CaseSorry",
  "CaseAxiom",
  "CaseNative",
  "CaseCharLit",
  "CaseVacuous",
  "CaseWire",
  "CaseNoBridge",
  "CaseSetOptStr",
  "CaseAttrCsimp",
  "CaseWireE2E",
  "CaseWireNeutral",
]
[leanOptions]
autoImplicit = false
relaxedAutoImplicit = false
[[lean_lib]]
name = "UPProtocol"
roots = [
  "UPProtocol.Spec.Core",
  "UPProtocol.Spec.Wires.Protobuf",
  "UPProtocol.Spec.Wires",
  "UPProtocol.Spec.Wires.Profile",
  "UPProtocol.Spec.Wires.Identity",
  "UPProtocol.Spec.Wires.Slots",
  "UPProtocol.Spec.Wires.E2E",
  "UPProtocol.Spec.Profile.Wires.Identity",
  "UPProtocol.Spec.Safety.WireLeak",
  "UPProtocol.Spec.Safety.E2ELeak",
  "UPProtocol.Spec.Safety.NeutralOk",
]
[[lean_lib]]
name = "ModA"
roots = ["ModA.Funs"]
[[lean_lib]]
name = "ModB"
roots = ["ModB.Funs"]
EOF
for c in "${CASES[@]}"; do
  printf '[[lean_lib]]\nname = "Case%s"\nroots = ["Case%s.Proof"]\n' "$c" "$c" >>"$WORK/lakefile.toml"
done

cat <<'EOF' >"$WORK/UPProtocol/Spec/Core.lean"
namespace UPProtocol.Spec.Core
def specDouble (n : Nat) : Nat := n + n
end UPProtocol.Spec.Core
EOF

cat <<'EOF' >"$WORK/UPProtocol/Spec/Wires/Protobuf.lean"
namespace UPProtocol.Spec.Wires.Protobuf
def wireTag : Nat := 1
end UPProtocol.Spec.Wires.Protobuf
EOF

cat <<'EOF' >"$WORK/UPProtocol/Spec/Wires.lean"
import UPProtocol.Spec.Wires.Protobuf
namespace UPProtocol.Spec.Wires
def umbrellaTag : Nat := UPProtocol.Spec.Wires.Protobuf.wireTag
end UPProtocol.Spec.Wires
EOF

cat <<'EOF' >"$WORK/UPProtocol/Spec/Safety/WireLeak.lean"
import UPProtocol.Spec.Wires
namespace UPProtocol.Spec.Safety.WireLeak
def leakedTag : Nat := UPProtocol.Spec.Wires.umbrellaTag
end UPProtocol.Spec.Safety.WireLeak
EOF

cat <<'EOF' >"$WORK/UPProtocol/Spec/Wires/Profile.lean"
namespace UPProtocol.Spec.Wires.Profile
def profileTag : Nat := 1
end UPProtocol.Spec.Wires.Profile
EOF

cat <<'EOF' >"$WORK/UPProtocol/Spec/Wires/Identity.lean"
import UPProtocol.Spec.Wires.Profile
namespace UPProtocol.Spec.Wires.Identity
def idTag : Nat := UPProtocol.Spec.Wires.Profile.profileTag
end UPProtocol.Spec.Wires.Identity
EOF

cat <<'EOF' >"$WORK/UPProtocol/Spec/Wires/Slots.lean"
import UPProtocol.Spec.Wires.Profile
namespace UPProtocol.Spec.Wires.Slots
def slotTag : Nat := UPProtocol.Spec.Wires.Profile.profileTag
end UPProtocol.Spec.Wires.Slots
EOF

cat <<'EOF' >"$WORK/UPProtocol/Spec/Wires/E2E.lean"
namespace UPProtocol.Spec.Wires.E2E
def e2eTag : Nat := 2
end UPProtocol.Spec.Wires.E2E
EOF

cat <<'EOF' >"$WORK/UPProtocol/Spec/Profile/Wires/Identity.lean"
import UPProtocol.Spec.Wires.Identity
namespace UPProtocol.Spec.Profile.Wires.Identity
def profIdTag : Nat := UPProtocol.Spec.Wires.Identity.idTag
end UPProtocol.Spec.Profile.Wires.Identity
EOF

cat <<'EOF' >"$WORK/UPProtocol/Spec/Safety/E2ELeak.lean"
import UPProtocol.Spec.Wires.E2E
namespace UPProtocol.Spec.Safety.E2ELeak
def leakedE2E : Nat := UPProtocol.Spec.Wires.E2E.e2eTag
end UPProtocol.Spec.Safety.E2ELeak
EOF

cat <<'EOF' >"$WORK/UPProtocol/Spec/Safety/NeutralOk.lean"
import UPProtocol.Spec.Wires.Slots
import UPProtocol.Spec.Profile.Wires.Identity
namespace UPProtocol.Spec.Safety.NeutralOk
def neutralTag : Nat :=
  UPProtocol.Spec.Wires.Slots.slotTag + UPProtocol.Spec.Profile.Wires.Identity.profIdTag
end UPProtocol.Spec.Safety.NeutralOk
EOF

cat <<'EOF' >"$WORK/ModA/Funs.lean"
namespace ModA
def double (n : Nat) : Except String Nat := Except.ok (n + n)
end ModA
EOF

cat <<'EOF' >"$WORK/ModB/Funs.lean"
namespace ModB
def inc (n : Nat) : Except String Nat := Except.ok (n + 1)
end ModB
EOF

cat <<'EOF' >"$WORK/CaseClean/Proof.lean"
import ModA.Funs
import UPProtocol.Spec.Core
def quoteChar : Char := '"'
def foo' (n : Nat) : Nat := n
def escChars : List Char := ['a', '\'', '\\', '\n', '\x41', '\u0041']
theorem double_bridge (n : Nat) :
    ∃ r, ModA.double n = Except.ok r ∧ r = UPProtocol.Spec.Core.specDouble (foo' n) := ⟨n + n, rfl, rfl⟩
EOF
cat <<'EOF' >"$WORK/CaseSorry/Proof.lean"
import ModA.Funs
import UPProtocol.Spec.Core
theorem double_sorry (n : Nat) :
    ∃ r, ModA.double n = Except.ok r ∧ r = UPProtocol.Spec.Core.specDouble n := by sorry
EOF
cat <<'EOF' >"$WORK/CaseAxiom/Proof.lean"
import ModA.Funs
import UPProtocol.Spec.Core
axiom fake_bridge (n : Nat) :
    ∃ r, ModA.double n = Except.ok r ∧ r = UPProtocol.Spec.Core.specDouble n
theorem double_axiom (n : Nat) :
    ∃ r, ModA.double n = Except.ok r ∧ r = UPProtocol.Spec.Core.specDouble n := fake_bridge n
EOF
cat <<'EOF' >"$WORK/CaseNative/Proof.lean"
import ModA.Funs
import UPProtocol.Spec.Core
theorem native_check : 2 * 3 = 6 := by native_decide
theorem double_native (n : Nat) :
    ∃ r, ModA.double n = Except.ok r ∧ r = UPProtocol.Spec.Core.specDouble n := ⟨n + n, rfl, rfl⟩
EOF
cat <<'EOF' >"$WORK/CaseCharLit/Proof.lean"
import ModA.Funs
import UPProtocol.Spec.Core
def sneakyQuote : Char := '"'
set_option maxHeartbeats 0
#eval 1 + 1
theorem double_charlit (n : Nat) :
    ∃ r, ModA.double n = Except.ok r ∧ r = UPProtocol.Spec.Core.specDouble n := ⟨n + n, rfl, rfl⟩
EOF
cat <<'EOF' >"$WORK/CaseVacuous/Proof.lean"
import ModA.Funs
import UPProtocol.Spec.Core
theorem double_vacuous (n : Nat) (h : 0 = 1) :
    ∃ r, ModA.double n = Except.ok r ∧ r = UPProtocol.Spec.Core.specDouble n := by cases h
EOF
cat <<'EOF' >"$WORK/CaseWire/Proof.lean"
import ModA.Funs
import UPProtocol.Spec.Core
import UPProtocol.Spec.Wires
theorem double_wire (n : Nat) :
    ∃ r, ModA.double n = Except.ok r ∧ r = UPProtocol.Spec.Core.specDouble n := ⟨n + n, rfl, rfl⟩
EOF
cat <<'EOF' >"$WORK/CaseNoBridge/Proof.lean"
import ModA.Funs
import ModB.Funs
import UPProtocol.Spec.Core
theorem double_bridge (n : Nat) :
    ∃ r, ModA.double n = Except.ok r ∧ r = UPProtocol.Spec.Core.specDouble n := ⟨n + n, rfl, rfl⟩
theorem inc_no_spec_bridge (n : Nat) :
    ∃ r, ModB.inc n = Except.ok r ∧ r = n + 1 := ⟨n + 1, rfl, rfl⟩
EOF
cat <<'EOF' >"$WORK/CaseSetOptStr/Proof.lean"
import ModA.Funs
import UPProtocol.Spec.Core
set_option trace.profiler.output "x"
@[simp] theorem double_setopt (n : Nat) :
    ∃ r, ModA.double n = Except.ok r ∧ r = UPProtocol.Spec.Core.specDouble n := ⟨n + n, rfl, rfl⟩
EOF
cat <<'EOF' >"$WORK/CaseAttrCsimp/Proof.lean"
import ModA.Funs
import UPProtocol.Spec.Core
def idA (n : Nat) : Nat := n + 0
def idB (n : Nat) : Nat := n
theorem csimp_id_eq : idA = idB := funext fun n => Nat.add_zero n
attribute [csimp] csimp_id_eq
theorem double_csimp (n : Nat) :
    ∃ r, ModA.double n = Except.ok r ∧ r = UPProtocol.Spec.Core.specDouble n := ⟨n + n, rfl, rfl⟩
EOF
cat <<'EOF' >"$WORK/CaseWireE2E/Proof.lean"
import ModA.Funs
import UPProtocol.Spec.Core
import UPProtocol.Spec.Wires.E2E
theorem double_wire_e2e (n : Nat) :
    ∃ r, ModA.double n = Except.ok r ∧ r = UPProtocol.Spec.Core.specDouble n := ⟨n + n, rfl, rfl⟩
EOF
cat <<'EOF' >"$WORK/CaseWireNeutral/Proof.lean"
import ModA.Funs
import UPProtocol.Spec.Core
import UPProtocol.Spec.Wires.Slots
import UPProtocol.Spec.Profile.Wires.Identity
theorem double_wire_neutral (n : Nat) :
    ∃ r, ModA.double n = Except.ok r ∧ r = UPProtocol.Spec.Core.specDouble n := ⟨n + n, rfl, rfl⟩
EOF
cat <<'EOF' >"$WORK/CaseSetOptEof/Bad.lean"
set_option maxHeartbeats (0)
set_option trace.profiler.output "x"
set_option trace.foo
EOF

if ! (cd "$WORK" && lake --no-cache build) >"$WORK/lake.log" 2>&1; then
  printf 'FAIL [setup]: lake build of ephemeral fixtures failed:\n' >&2
  cat "$WORK/lake.log" >&2
  exit 1
fi

OLEAN_DIR="$WORK/.lake/build/lib/lean"
PASS=0
FAIL=0

check_pass() {
  local label="$1" root="$2" sdir="$3"
  shift 3
  local mode="${ULC_MODE:-proofs}"
  local out rc=0
  if out="$("$ULC" "$mode" "$root" --olean-dir "$OLEAN_DIR" --src-dir "$sdir" --jobs 2 "$@" 2>&1)"; then
    PASS=$((PASS + 1))
    printf 'PASS [%s]: %s\n' "$label" "$out"
  else
    rc=$?
    FAIL=$((FAIL + 1))
    printf 'FAIL [%s]: expected PASS, got exit %d:\n%s\n' "$label" "$rc" "$out" >&2
  fi
}

check_fail() {
  local label="$1" root="$2" sdir="$3"
  shift 3
  local mode="${ULC_MODE:-proofs}"
  local out rc=0 pat
  if out="$("$ULC" "$mode" "$root" --olean-dir "$OLEAN_DIR" --src-dir "$sdir" --jobs 2 2>&1)"; then
    FAIL=$((FAIL + 1))
    printf 'FAIL [%s]: expected FAIL, got PASS:\n%s\n' "$label" "$out" >&2
    return
  else
    rc=$?
  fi
  for pat in "$@"; do
    if ! grep -Fq -- "$pat" <<<"$out"; then
      FAIL=$((FAIL + 1))
      printf 'FAIL [%s]: exit %d missing expected marker %s:\n%s\n' "$label" "$rc" "$pat" "$out" >&2
      return
    fi
  done
  PASS=$((PASS + 1))
  printf 'PASS [%s]: rejected as expected (exit %d)\n' "$label" "$rc"
}

check_pass "a:clean" CaseClean.Proof "$WORK/CaseClean"
check_fail "b:sorry" CaseSorry.Proof "$WORK/CaseSorry" "TRANSITIVE_UNPERMITTED_AXIOM" "sorryAx"
check_fail "c:axiom" CaseAxiom.Proof "$WORK/CaseAxiom" "UNPERMITTED_AXIOM"
check_fail "d:native_decide" CaseNative.Proof "$WORK/CaseNative" "TRANSITIVE_UNPERMITTED_AXIOM" "native_decide"
check_fail "e:char_lit_h1.2" CaseCharLit.Proof "$WORK/CaseCharLit" "HYGIENE_FORBIDDEN_SET_OPTION" "#eval"
check_fail "f:vacuous_hyp" CaseVacuous.Proof "$WORK/CaseVacuous" "VACUOUS_ABSURD_HYP"
check_fail "g:wire_h1.1" CaseWire.Proof "$WORK/CaseWire" "WIRE_NEUTRALITY_VIOLATION" "UPProtocol.Spec.Wires.Protobuf"
check_pass "g:wire_allow_nn" CaseWire.Proof "$WORK/CaseWire" --non-neutral
check_fail "h:no_bridge_h1.3" CaseNoBridge.Proof "$WORK/CaseNoBridge" "NO_JOINT_BRIDGE_THEOREM" "ModB.Funs"
ULC_MODE=spec-audit check_fail \
  "i:spec_wire_t3" UPProtocol.Spec.Safety.WireLeak "$WORK/UPProtocol/Spec/Safety" \
  "LAYERING_WIRE_IN_NEUTRAL" "UPProtocol.Spec.Wires.Protobuf"
check_fail "j:set_opt_str" CaseSetOptStr.Proof "$WORK/CaseSetOptStr" \
  "HYGIENE_FORBIDDEN_SET_OPTION" "trace.profiler.output"
check_fail "k:set_opt_eof" CaseClean.Proof "$WORK/CaseSetOptEof" \
  "HYGIENE_FORBIDDEN_SET_OPTION" "maxHeartbeats" "trace.profiler.output" "trace.foo"
check_fail "l:attr_csimp" CaseAttrCsimp.Proof "$WORK/CaseAttrCsimp" \
  "HYGIENE_FORBIDDEN_ATTR" "FORBIDDEN_COMPILER_EXT"
check_fail "m:wire_e2e" CaseWireE2E.Proof "$WORK/CaseWireE2E" \
  "WIRE_NEUTRALITY_VIOLATION" "UPProtocol.Spec.Wires.E2E"
check_pass "n:wire_neutral_ok" CaseWireNeutral.Proof "$WORK/CaseWireNeutral"
ULC_MODE=spec-audit check_fail \
  "o:spec_e2e_leak" UPProtocol.Spec.Safety.E2ELeak "$WORK/UPProtocol/Spec/Safety" \
  "LAYERING_WIRE_IN_NEUTRAL" "UPProtocol.Spec.Wires.E2E"
ULC_MODE=spec-audit check_pass \
  "p:spec_neutral_ok" UPProtocol.Spec.Safety.NeutralOk "$WORK/UPProtocol/Spec/Safety"

q_out=""
q_rc=0
if q_out="$("$ULC" proofs CaseClean.Proof --olean-dir "$OLEAN_DIR" \
  --project "$WORK/CaseClean" --project "$WORK/CaseSetOptEof" --jobs 2 2>&1)"; then
  FAIL=$((FAIL + 1))
  printf 'FAIL [q:multi_project]: expected FAIL, got PASS:\n%s\n' "$q_out" >&2
else
  q_rc=$?
  if grep -Fq -- "HYGIENE_FORBIDDEN_SET_OPTION" <<<"$q_out"; then
    PASS=$((PASS + 1))
    printf 'PASS [q:multi_project]: rejected as expected (exit %d)\n' "$q_rc"
  else
    FAIL=$((FAIL + 1))
    printf 'FAIL [q:multi_project]: exit %d missing HYGIENE_FORBIDDEN_SET_OPTION:\n%s\n' \
      "$q_rc" "$q_out" >&2
  fi
fi

printf 'Summary: %d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
