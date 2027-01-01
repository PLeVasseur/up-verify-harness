#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Trimmed kernel-Expr negative-control suite for up-lean-check:
#   - <Gen>.Funs coverage & UPProtocol.Spec.* bridge graph
#   - TRIVIAL_WP_POSTCONDITION (type, proof body, private, conjunct, uncurry')
#   - UPProtocol.Spec.* computability (SPEC_NONCOMPUTABLE / SPEC_CLASSICAL_CHOICE)
#   - UPProtocol layering DAG, CI leak, wire neutrality & Nanoda CLI root export
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ULC_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
if [ $# -ge 1 ] && [ -n "$1" ]; then
  ULC="$1"
elif [ -x "$ULC_DIR/.lake/build/bin/up-lean-check" ]; then
  ULC="$ULC_DIR/.lake/build/bin/up-lean-check"
elif ULC="$(command -v up-lean-check 2>/dev/null)"; then
  :
else
  printf 'error: up-lean-check binary not found (build UpLeanCheck first)\n' >&2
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
  Clean Unref NoBridge Wire WireE2E WireNeutral
  ExistsLegit WpRealPost WpFakePost WpConstTrue
  WpHaveTrue WpPrivateTrue WpConjTrue WpUncurryTrue
)
mkdir -p \
  "$WORK/Aeneas/Std" \
  "$WORK/UPProtocol/Spec/Prelude" \
  "$WORK/UPProtocol/Spec/Basics" \
  "$WORK/UPProtocol/Spec/Wires" \
  "$WORK/UPProtocol/Spec/Profile/Wires" \
  "$WORK/UPProtocol/Spec/Safety" \
  "$WORK/UPProtocol/Thm/Safety" \
  "$WORK/UPProtocolCI" \
  "$WORK/ModA" "$WORK/ModB"
for c in "${CASES[@]}"; do mkdir -p "$WORK/Case$c"; done

cat <<'EOF' >"$WORK/lakefile.toml"
name = "ulc-neg-controls"
version = "0.1.0"
defaultTargets = [
  "Aeneas",
  "UPProtocolCI",
  "Shared",
  "SharedClean",
  "HelperBridge",
  "HelperOk",
  "UPProtocol",
  "ModA",
  "ModB",
  "CaseClean",
  "CaseUnref",
  "CaseNoBridge",
  "CaseWire",
  "CaseWireE2E",
  "CaseWireNeutral",
  "CaseExistsLegit",
  "CaseWpRealPost",
  "CaseWpFakePost",
  "CaseWpConstTrue",
  "CaseWpHaveTrue",
  "CaseWpPrivateTrue",
  "CaseWpConjTrue",
  "CaseWpUncurryTrue",
]
[leanOptions]
autoImplicit = false
relaxedAutoImplicit = false
[[lean_lib]]
name = "Aeneas"
roots = ["Aeneas.Std.WP"]
[[lean_lib]]
name = "UPProtocolCI"
roots = ["UPProtocolCI.TestData"]
[[lean_lib]]
name = "Shared"
roots = ["Shared"]
[[lean_lib]]
name = "SharedClean"
roots = ["SharedClean"]
[[lean_lib]]
name = "HelperBridge"
roots = ["HelperBridge"]
[[lean_lib]]
name = "HelperOk"
roots = ["HelperOk"]
[[lean_lib]]
name = "UPProtocol"
roots = [
  "UPProtocol.Spec.Core",
  "UPProtocol.Spec.Prelude.SeedNoncomp",
  "UPProtocol.Spec.Basics.IndirectCi",
  "UPProtocol.Spec.Basics.IndirectClean",
  "UPProtocol.Spec.Basics.HelperLeak",
  "UPProtocol.Spec.Basics.HelperOkTarget",
  "UPProtocol.Spec.Basics.HelperClean",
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
  "UPProtocol.Thm.Safety.Target",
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

cat <<'EOF' >"$WORK/Aeneas/Std/WP.lean"
namespace Aeneas.Std.WP
def spec {α : Type} (x : Except String α) (p : α → Prop) : Prop :=
  ∃ r, x = Except.ok r ∧ p r
def uncurry' {α β : Type} (f : α → β → Prop) : α × β → Prop :=
  fun p => f p.1 p.2
end Aeneas.Std.WP
EOF

cat <<'EOF' >"$WORK/UPProtocolCI/TestData.lean"
namespace UPProtocolCI.TestData
def ciOnlyFlag : Nat := 3
end UPProtocolCI.TestData
EOF

cat <<'EOF' >"$WORK/Shared.lean"
import UPProtocolCI.TestData
def sharedFlag : Nat := UPProtocolCI.TestData.ciOnlyFlag
EOF

cat <<'EOF' >"$WORK/SharedClean.lean"
def cleanFlag : Nat := 7
EOF

cat <<'EOF' >"$WORK/UPProtocol/Spec/Core.lean"
namespace UPProtocol.Spec.Core
def specDouble (n : Nat) : Nat := n + n
end UPProtocol.Spec.Core
EOF

cat <<'EOF' >"$WORK/UPProtocol/Spec/Prelude/SeedNoncomp.lean"
namespace UPProtocol.Spec.Prelude.SeedNoncomp
open Classical in
noncomputable def specChoose (p : Nat → Prop) : Bool := decide (∃ n, p n)
end UPProtocol.Spec.Prelude.SeedNoncomp
EOF

cat <<'EOF' >"$WORK/UPProtocol/Spec/Basics/IndirectCi.lean"
import Shared
namespace UPProtocol.Spec.Basics.IndirectCi
def implicitFlag : Nat := sharedFlag
end UPProtocol.Spec.Basics.IndirectCi
EOF

cat <<'EOF' >"$WORK/UPProtocol/Spec/Basics/IndirectClean.lean"
import SharedClean
namespace UPProtocol.Spec.Basics.IndirectClean
def okFlag : Nat := cleanFlag
end UPProtocol.Spec.Basics.IndirectClean
EOF

cat <<'EOF' >"$WORK/UPProtocol/Thm/Safety/Target.lean"
namespace UPProtocol.Thm.Safety.Target
def safetyTarget : Nat := 1
end UPProtocol.Thm.Safety.Target
EOF

cat <<'EOF' >"$WORK/HelperBridge.lean"
import UPProtocol.Thm.Safety.Target
def bridgedTarget : Nat := UPProtocol.Thm.Safety.Target.safetyTarget
EOF

cat <<'EOF' >"$WORK/UPProtocol/Spec/Basics/HelperLeak.lean"
import HelperBridge
namespace UPProtocol.Spec.Basics.HelperLeak
def leakedViaHelper : Nat := bridgedTarget
end UPProtocol.Spec.Basics.HelperLeak
EOF

cat <<'EOF' >"$WORK/UPProtocol/Spec/Basics/HelperOkTarget.lean"
namespace UPProtocol.Spec.Basics.HelperOkTarget
def okTarget : Nat := 2
end UPProtocol.Spec.Basics.HelperOkTarget
EOF

cat <<'EOF' >"$WORK/HelperOk.lean"
import UPProtocol.Spec.Basics.HelperOkTarget
def okBridged : Nat := UPProtocol.Spec.Basics.HelperOkTarget.okTarget
EOF

cat <<'EOF' >"$WORK/UPProtocol/Spec/Basics/HelperClean.lean"
import HelperOk
namespace UPProtocol.Spec.Basics.HelperClean
def cleanViaHelper : Nat := okBridged
end UPProtocol.Spec.Basics.HelperClean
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

cat <<'EOF' >"$WORK/UPProtocol/Spec/Safety/WireLeak.lean"
import UPProtocol.Spec.Wires
namespace UPProtocol.Spec.Safety.WireLeak
def leakedTag : Nat := UPProtocol.Spec.Wires.umbrellaTag
end UPProtocol.Spec.Safety.WireLeak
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
def pairDouble (n : Nat) : Except String (Nat × Nat) := Except.ok (n + n, n)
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
theorem double_bridge (n : Nat) :
    ∃ r, ModA.double n = Except.ok r ∧ r = UPProtocol.Spec.Core.specDouble n := ⟨n + n, rfl, rfl⟩
theorem pair_bridge (n : Nat) :
    ∃ r, ModA.pairDouble n = Except.ok r ∧ r.1 = UPProtocol.Spec.Core.specDouble n :=
  ⟨(n + n, n), rfl, rfl⟩
EOF

cat <<'EOF' >"$WORK/CaseUnref/Proof.lean"
import ModA.Funs
import UPProtocol.Spec.Core
theorem double_only (n : Nat) :
    ∃ r, ModA.double n = Except.ok r ∧ r = UPProtocol.Spec.Core.specDouble n := ⟨n + n, rfl, rfl⟩
EOF

cat <<'EOF' >"$WORK/CaseNoBridge/Proof.lean"
import ModA.Funs
import ModB.Funs
import UPProtocol.Spec.Core
theorem double_bridge (n : Nat) :
    ∃ r, ModA.double n = Except.ok r ∧ r = UPProtocol.Spec.Core.specDouble n := ⟨n + n, rfl, rfl⟩
theorem pair_bridge (n : Nat) :
    ∃ r, ModA.pairDouble n = Except.ok r ∧ r.1 = UPProtocol.Spec.Core.specDouble n :=
  ⟨(n + n, n), rfl, rfl⟩
theorem inc_no_spec_bridge (n : Nat) :
    ∃ r, ModB.inc n = Except.ok r ∧ r = n + 1 := ⟨n + 1, rfl, rfl⟩
EOF

cat <<'EOF' >"$WORK/CaseWire/Proof.lean"
import ModA.Funs
import UPProtocol.Spec.Core
import UPProtocol.Spec.Wires
theorem double_wire (n : Nat) :
    ∃ r, ModA.double n = Except.ok r ∧ r = UPProtocol.Spec.Core.specDouble n := ⟨n + n, rfl, rfl⟩
theorem pair_wire (n : Nat) :
    ∃ r, ModA.pairDouble n = Except.ok r ∧ r.1 = UPProtocol.Spec.Core.specDouble n :=
  ⟨(n + n, n), rfl, rfl⟩
EOF

cat <<'EOF' >"$WORK/CaseWireE2E/Proof.lean"
import ModA.Funs
import UPProtocol.Spec.Core
import UPProtocol.Spec.Wires.E2E
theorem double_wire_e2e (n : Nat) :
    ∃ r, ModA.double n = Except.ok r ∧ r = UPProtocol.Spec.Core.specDouble n := ⟨n + n, rfl, rfl⟩
theorem pair_wire_e2e (n : Nat) :
    ∃ r, ModA.pairDouble n = Except.ok r ∧ r.1 = UPProtocol.Spec.Core.specDouble n :=
  ⟨(n + n, n), rfl, rfl⟩
EOF

cat <<'EOF' >"$WORK/CaseWireNeutral/Proof.lean"
import ModA.Funs
import UPProtocol.Spec.Core
import UPProtocol.Spec.Wires.Slots
import UPProtocol.Spec.Profile.Wires.Identity
theorem double_wire_neutral (n : Nat) :
    ∃ r, ModA.double n = Except.ok r ∧ r = UPProtocol.Spec.Core.specDouble n := ⟨n + n, rfl, rfl⟩
theorem pair_wire_neutral (n : Nat) :
    ∃ r, ModA.pairDouble n = Except.ok r ∧ r.1 = UPProtocol.Spec.Core.specDouble n :=
  ⟨(n + n, n), rfl, rfl⟩
EOF

cat <<'EOF' >"$WORK/CaseExistsLegit/Proof.lean"
import ModA.Funs
import UPProtocol.Spec.Core
def matchesSpec (n r : Nat) : Prop :=
  ModA.double n = Except.ok r ∧ r = UPProtocol.Spec.Core.specDouble n
theorem legit_exists_pred (n : Nat) : Exists (matchesSpec n) := ⟨n + n, rfl, rfl⟩
theorem pair_ok (n : Nat) :
    ∃ r, ModA.pairDouble n = Except.ok r ∧ r.1 = UPProtocol.Spec.Core.specDouble n :=
  ⟨(n + n, n), rfl, rfl⟩
EOF

cat <<'EOF' >"$WORK/CaseWpRealPost/Proof.lean"
import Aeneas.Std.WP
import ModA.Funs
import UPProtocol.Spec.Core
def realPost (n r : Nat) : Prop := r = UPProtocol.Spec.Core.specDouble n
theorem wp_real_bridge (n : Nat) :
    Aeneas.Std.WP.spec (ModA.double n) (realPost n) := ⟨n + n, rfl, rfl⟩
theorem wp_pair_bridge (n : Nat) :
    Aeneas.Std.WP.spec (ModA.pairDouble n)
      (Aeneas.Std.WP.uncurry' fun a b => a = UPProtocol.Spec.Core.specDouble n ∧ b = n) :=
  ⟨(n + n, n), rfl, rfl, rfl⟩
EOF

cat <<'EOF' >"$WORK/CaseWpFakePost/Proof.lean"
import Aeneas.Std.WP
import ModA.Funs
import UPProtocol.Spec.Core
def fakePost (_specArg _res : Nat) : Prop := True
theorem wp_fake_bridge (n : Nat) :
    Aeneas.Std.WP.spec (ModA.double n) (fakePost (UPProtocol.Spec.Core.specDouble n)) :=
  ⟨n + n, rfl, trivial⟩
EOF

cat <<'EOF' >"$WORK/CaseWpConstTrue/Proof.lean"
import Aeneas.Std.WP
import ModA.Funs
import UPProtocol.Spec.Core
theorem wp_const_true (n : Nat) :
    Aeneas.Std.WP.spec (ModA.double n) (Function.const Nat True) :=
  ⟨n + n, rfl, trivial⟩
EOF

cat <<'EOF' >"$WORK/CaseWpHaveTrue/Proof.lean"
import Aeneas.Std.WP
import ModA.Funs
import UPProtocol.Spec.Core
theorem wp_have_true (n : Nat) :
    ∃ r, ModA.double n = Except.ok r ∧ r = UPProtocol.Spec.Core.specDouble n := by
  have hwp : Aeneas.Std.WP.spec (ModA.double n) (fun _ => True) := ⟨n + n, rfl, trivial⟩
  let _ := hwp
  exact ⟨n + n, rfl, rfl⟩
theorem wp_pair_ok (n : Nat) :
    ∃ r, ModA.pairDouble n = Except.ok r ∧ r.1 = UPProtocol.Spec.Core.specDouble n :=
  ⟨(n + n, n), rfl, rfl⟩
EOF

cat <<'EOF' >"$WORK/CaseWpPrivateTrue/Proof.lean"
import Aeneas.Std.WP
import ModA.Funs
import UPProtocol.Spec.Core
private theorem wp_priv_true (n : Nat) :
    Aeneas.Std.WP.spec (ModA.double n) (fun _ => True) := ⟨n + n, rfl, trivial⟩
theorem wp_pub_bridge (n : Nat) :
    ∃ r, ModA.double n = Except.ok r ∧ r = UPProtocol.Spec.Core.specDouble n := by
  let _ := wp_priv_true n
  exact ⟨n + n, rfl, rfl⟩
theorem wp_pair_ok (n : Nat) :
    ∃ r, ModA.pairDouble n = Except.ok r ∧ r.1 = UPProtocol.Spec.Core.specDouble n :=
  ⟨(n + n, n), rfl, rfl⟩
EOF

cat <<'EOF' >"$WORK/CaseWpConjTrue/Proof.lean"
import Aeneas.Std.WP
import ModA.Funs
import UPProtocol.Spec.Core
theorem wp_conj_true (n : Nat) :
    (∃ r, ModA.double n = Except.ok r ∧ r = UPProtocol.Spec.Core.specDouble n) ∧
    Aeneas.Std.WP.spec (ModA.double n) (fun _ => True) :=
  ⟨⟨n + n, rfl, rfl⟩, ⟨n + n, rfl, trivial⟩⟩
EOF

cat <<'EOF' >"$WORK/CaseWpUncurryTrue/Proof.lean"
import Aeneas.Std.WP
import ModA.Funs
import UPProtocol.Spec.Core
theorem wp_uncurry_true (n : Nat) :
    Aeneas.Std.WP.spec (ModA.pairDouble n) (Aeneas.Std.WP.uncurry' fun _ _ => True) :=
  ⟨(n + n, n), rfl, trivial⟩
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
  local label="$1" root="$2"
  shift 2
  local mode="${ULC_MODE:-proofs}"
  local out rc=0
  if out="$("$ULC" "$mode" "$root" --olean-dir "$OLEAN_DIR" "$@" 2>&1)"; then
    PASS=$((PASS + 1))
    printf 'PASS [%s]: %s\n' "$label" "$out"
  else
    rc=$?
    FAIL=$((FAIL + 1))
    printf 'FAIL [%s]: expected PASS, got exit %d:\n%s\n' "$label" "$rc" "$out" >&2
  fi
}

check_fail() {
  local label="$1" root="$2"
  shift 2
  local mode="${ULC_MODE:-proofs}"
  local out rc=0 pat
  if out="$("$ULC" "$mode" "$root" --olean-dir "$OLEAN_DIR" 2>&1)"; then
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

check_pass "clean" CaseClean.Proof
check_fail "unreferenced_gen" CaseUnref.Proof "UNREFERENCED_GEN_DEF" "ModA.pairDouble"
check_fail "no_bridge" CaseNoBridge.Proof "NO_JOINT_BRIDGE_THEOREM" "ModB.Funs"
check_fail "wire_transitive" CaseWire.Proof "WIRE_NEUTRALITY_VIOLATION" "UPProtocol.Spec.Wires.Protobuf"
check_pass "wire_non_neutral_ok" CaseWire.Proof --non-neutral
check_fail "wire_e2e" CaseWireE2E.Proof "WIRE_NEUTRALITY_VIOLATION" "UPProtocol.Spec.Wires.E2E"
check_pass "wire_neutral_ok" CaseWireNeutral.Proof
check_pass "exists_pred_ok" CaseExistsLegit.Proof
check_pass "wp_real_post_ok" CaseWpRealPost.Proof
check_fail "wp_fake_post" CaseWpFakePost.Proof "TRIVIAL_WP_POSTCONDITION" "UNREFERENCED_GEN_DEF"
check_fail "wp_const_true" CaseWpConstTrue.Proof "TRIVIAL_WP_POSTCONDITION" "UNREFERENCED_GEN_DEF"
check_fail "wp_have_true" CaseWpHaveTrue.Proof "TRIVIAL_WP_POSTCONDITION" "wp_have_true"
check_fail "wp_private_true" CaseWpPrivateTrue.Proof "TRIVIAL_WP_POSTCONDITION" "wp_priv_true"
check_fail "wp_conj_true" CaseWpConjTrue.Proof "TRIVIAL_WP_POSTCONDITION" "wp_conj_true"
check_fail "wp_uncurry_true" CaseWpUncurryTrue.Proof "TRIVIAL_WP_POSTCONDITION" "wp_uncurry_true"

ULC_MODE=spec-audit check_fail "spec_noncomp" UPProtocol.Spec.Prelude.SeedNoncomp \
  "SPEC_NONCOMPUTABLE" "SPEC_CLASSICAL_CHOICE"
ULC_MODE=spec-audit check_fail "spec_wire_leak" UPProtocol.Spec.Safety.WireLeak \
  "LAYERING_WIRE_IN_NEUTRAL" "UPProtocol.Spec.Wires.Protobuf"
ULC_MODE=spec-audit check_fail "spec_e2e_leak" UPProtocol.Spec.Safety.E2ELeak \
  "LAYERING_WIRE_IN_NEUTRAL" "UPProtocol.Spec.Wires.E2E"
ULC_MODE=spec-audit check_pass "spec_neutral_ok" UPProtocol.Spec.Safety.NeutralOk
ULC_MODE=spec-audit check_fail "spec_ci_leak" UPProtocol.Spec.Basics.IndirectCi \
  "LAYERING_CI_LEAK" "UPProtocol.Spec.Basics.IndirectCi -> Shared -> UPProtocolCI.TestData"
ULC_MODE=spec-audit check_pass "spec_shared_clean" UPProtocol.Spec.Basics.IndirectClean
ULC_MODE=spec-audit check_fail "spec_helper_layer_leak" UPProtocol.Spec.Basics.HelperLeak \
  "LAYERING_ROLE_VIOLATION" "LAYERING_RANK_VIOLATION" \
  "UPProtocol.Spec.Basics.HelperLeak -> HelperBridge ->* UPProtocol.Thm.Safety.Target"
ULC_MODE=spec-audit check_pass "spec_helper_layer_ok" UPProtocol.Spec.Basics.HelperClean

roots_out="$("$ULC" proofs CaseClean.Proof --olean-dir "$OLEAN_DIR" --emit-nanoda-roots 2>&1)"
if grep -Fq -- "ROOTS_READY " <<<"$roots_out" && grep -Fq -- "double_bridge" <<<"$roots_out"; then
  PASS=$((PASS + 1))
  printf 'PASS [nanoda_roots_emit]: emitted minimal CLI roots\n'
else
  FAIL=$((FAIL + 1))
  printf 'FAIL [nanoda_roots_emit]: unexpected output:\n%s\n' "$roots_out" >&2
fi

printf 'Summary: %d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
