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
  CircHyp CircSymm CircAnd CircForall GenuineEq
  CircTrueImp CircImp CircImpSameConcl CircForallImp CircLeInd StrongIndOk
  ExistsLegit ExistsVacEta WpFakePost WpConstTrue WpRealPost
  RawQuote InterpQuote RawInterpClean EvalBang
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
  "$WORK/ModA" "$WORK/ModB" "$WORK/ModC" \
  "$WORK/CaseSetOptEof" "$WORK/CaseUnclosedLex" \
  "$WORK/CaseExamplesEvalBang/UPProtocol/Examples" \
  "$WORK/CaseExamplesEvalOk/UPProtocol/Examples"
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
  "CaseCircHyp",
  "CaseCircSymm",
  "CaseCircAnd",
  "CaseCircForall",
  "CaseGenuineEq",
  "CaseCircTrueImp",
  "CaseCircImp",
  "CaseCircImpSameConcl",
  "CaseCircForallImp",
  "CaseCircLeInd",
  "CaseStrongIndOk",
  "CaseExistsLegit",
  "CaseExistsVacEta",
  "CaseWpFakePost",
  "CaseWpConstTrue",
  "CaseWpRealPost",
  "CaseRawQuote",
  "CaseInterpQuote",
  "CaseRawInterpClean",
  "CaseEvalBang",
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
  "UPProtocol.Spec.Prelude.SeedNoncomp",
  "UPProtocol.Thm.Safety.Target",
]
[[lean_lib]]
name = "ModA"
roots = ["ModA.Funs"]
[[lean_lib]]
name = "ModB"
roots = ["ModB.Funs"]
[[lean_lib]]
name = "ModC"
roots = ["ModC.Funs"]
EOF
for c in "${CASES[@]}"; do
  printf '[[lean_lib]]\nname = "Case%s"\nroots = ["Case%s.Proof"]\n' "$c" "$c" >>"$WORK/lakefile.toml"
done

cat <<'EOF' >"$WORK/Aeneas/Std/WP.lean"
namespace Aeneas.Std.WP
def spec {α : Type} (x : Except String α) (p : α → Prop) : Prop :=
  ∃ r, x = Except.ok r ∧ p r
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

cat <<'EOF' >"$WORK/UPProtocol/Spec/Prelude/SeedNoncomp.lean"
namespace UPProtocol.Spec.Prelude.SeedNoncomp
open Classical in
noncomputable def specChoose (p : Nat → Prop) : Bool := decide (∃ n, p n)
end UPProtocol.Spec.Prelude.SeedNoncomp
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

cat <<'EOF' >"$WORK/ModC/Funs.lean"
namespace ModC
def actual (n : Nat) : Nat := n + 1
end ModC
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
cat <<'EOF' >"$WORK/CaseCircHyp/Proof.lean"
import ModC.Funs
import UPProtocol.Spec.Core
theorem bridge (n : Nat) (h : ModC.actual n = UPProtocol.Spec.Core.specDouble n) :
    ModC.actual n = UPProtocol.Spec.Core.specDouble n := h
EOF
cat <<'EOF' >"$WORK/CaseCircSymm/Proof.lean"
import ModC.Funs
import UPProtocol.Spec.Core
theorem bridge_symm (n : Nat) (h : UPProtocol.Spec.Core.specDouble n = ModC.actual n) :
    ModC.actual n = UPProtocol.Spec.Core.specDouble n := h.symm
EOF
cat <<'EOF' >"$WORK/CaseCircAnd/Proof.lean"
import ModC.Funs
import UPProtocol.Spec.Core
theorem bridge_and (n : Nat)
    (h : n > 0 ∧ ModC.actual n = UPProtocol.Spec.Core.specDouble n) :
    ModC.actual n = UPProtocol.Spec.Core.specDouble n ∧ n + 0 = n :=
  ⟨h.2, Nat.add_zero n⟩
EOF
cat <<'EOF' >"$WORK/CaseCircForall/Proof.lean"
import ModC.Funs
import UPProtocol.Spec.Core
theorem bridge_forall
    (h : ∀ m, ModC.actual m = UPProtocol.Spec.Core.specDouble m) (n : Nat) :
    ModC.actual n = UPProtocol.Spec.Core.specDouble n := h n
EOF
cat <<'EOF' >"$WORK/CaseGenuineEq/Proof.lean"
import ModA.Funs
import UPProtocol.Spec.Core
theorem double_eq (n : Nat) :
    ModA.double n = Except.ok (UPProtocol.Spec.Core.specDouble n) := rfl
theorem double_eq_cond (n : Nat) (h : n > 0) :
    ModA.double n = Except.ok (UPProtocol.Spec.Core.specDouble n) := by
  let _ := h
  rfl
EOF
cat <<'EOF' >"$WORK/CaseCircTrueImp/Proof.lean"
import ModC.Funs
import UPProtocol.Spec.Core
theorem bridge_true_imp (n : Nat)
    (h : True → ModC.actual n = UPProtocol.Spec.Core.specDouble n) :
    ModC.actual n = UPProtocol.Spec.Core.specDouble n := h trivial
EOF
cat <<'EOF' >"$WORK/CaseCircImp/Proof.lean"
import ModC.Funs
import UPProtocol.Spec.Core
theorem bridge_imp (n : Nat) (hn : n > 0)
    (h : n > 0 → ModC.actual n = UPProtocol.Spec.Core.specDouble n) :
    ModC.actual n = UPProtocol.Spec.Core.specDouble n := h hn
EOF
cat <<'EOF' >"$WORK/CaseCircImpSameConcl/Proof.lean"
import ModC.Funs
import UPProtocol.Spec.Core
theorem bridge_imp_same (n : Nat)
    (h : n > 0 → ModC.actual n = UPProtocol.Spec.Core.specDouble n) :
    n > 0 → ModC.actual n = UPProtocol.Spec.Core.specDouble n := h
EOF
cat <<'EOF' >"$WORK/CaseCircForallImp/Proof.lean"
import ModC.Funs
import UPProtocol.Spec.Core
theorem bridge_forall_imp (n : Nat) (hn : n > 0)
    (h : ∀ m, m > 0 → ModC.actual m = UPProtocol.Spec.Core.specDouble m) :
    ModC.actual n = UPProtocol.Spec.Core.specDouble n := h n hn
EOF
cat <<'EOF' >"$WORK/CaseCircLeInd/Proof.lean"
import ModC.Funs
import UPProtocol.Spec.Core
theorem bridge_le_ind (n : Nat)
    (ih : ∀ m, m ≤ n → ModC.actual m = UPProtocol.Spec.Core.specDouble m) :
    ModC.actual n = UPProtocol.Spec.Core.specDouble n := ih n (Nat.le_refl n)
EOF
cat <<'EOF' >"$WORK/CaseStrongIndOk/Proof.lean"
import ModA.Funs
import ModC.Funs
import UPProtocol.Spec.Core
theorem strong_ind_ok (n : Nat)
    (ih : ∀ m, m < n → ModA.double m = Except.ok (UPProtocol.Spec.Core.specDouble m)) :
    ModA.double n = Except.ok (UPProtocol.Spec.Core.specDouble n) := by
  let _ := ih
  rfl
theorem cond_const_ok (n : Nat) (hn : n > 0) :
    ModC.actual 1 = UPProtocol.Spec.Core.specDouble 1 := by
  let _ := hn
  rfl
EOF
cat <<'EOF' >"$WORK/CaseExistsLegit/Proof.lean"
import ModA.Funs
import UPProtocol.Spec.Core
def matchesSpec (n r : Nat) : Prop :=
  ModA.double n = Except.ok r ∧ r = UPProtocol.Spec.Core.specDouble n
theorem legit_exists_pred (n : Nat) : Exists (matchesSpec n) := ⟨n + n, rfl, rfl⟩
EOF
cat <<'EOF' >"$WORK/CaseExistsVacEta/Proof.lean"
import ModA.Funs
import UPProtocol.Spec.Core
theorem foo_vac_eta (n : Nat) : Exists (Eq (ModA.double n)) := ⟨_, rfl⟩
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
cat <<'EOF' >"$WORK/CaseWpRealPost/Proof.lean"
import Aeneas.Std.WP
import ModA.Funs
import UPProtocol.Spec.Core
def realPost (n r : Nat) : Prop := r = UPProtocol.Spec.Core.specDouble n
theorem wp_real_bridge (n : Nat) :
    Aeneas.Std.WP.spec (ModA.double n) (realPost n) :=
  ⟨n + n, rfl, rfl⟩
EOF
cat <<'EOF' >"$WORK/CaseRawQuote/Proof.lean"
import ModA.Funs
import UPProtocol.Spec.Core
def quoteExample : String := r#"one"two"#
def rawBackslash : String := r#"\"#
def rawZeroHash : String := r"\"
set_option autoImplicit true
#eval 42
theorem double_raw (n : Nat) :
    ∃ r, ModA.double n = Except.ok r ∧ r = UPProtocol.Spec.Core.specDouble n := ⟨n + n, rfl, rfl⟩
EOF
cat <<'EOF' >"$WORK/CaseInterpQuote/Proof.lean"
import ModA.Funs
import UPProtocol.Spec.Core
def interpQuote : String := s!"{"\""}"
set_option maxHeartbeats 0
#eval 1 + 1
theorem double_interp (n : Nat) :
    ∃ r, ModA.double n = Except.ok r ∧ r = UPProtocol.Spec.Core.specDouble n := ⟨n + n, rfl, rfl⟩
EOF
cat <<'EOF' >"$WORK/CaseRawInterpClean/Proof.lean"
import ModA.Funs
import UPProtocol.Spec.Core
def quoteOk : String := r#"one"two"#
def rawBsOk : String := r#"\"#
def rawZeroOk : String := r"\"
def interpOk : String := s!"{"\""}"
theorem double_raw_ok (n : Nat) :
    ∃ r, ModA.double n = Except.ok r ∧ r = UPProtocol.Spec.Core.specDouble n := ⟨n + n, rfl, rfl⟩
EOF
cat <<'EOF' >"$WORK/CaseUnclosedLex/Bad.lean"
def unclosedRaw : String := r#"missing closing delimiter
EOF
cat <<'EOF' >"$WORK/CaseEvalBang/Proof.lean"
import ModA.Funs
import UPProtocol.Spec.Core
#eval! 1 + 1
theorem double_eval_bang (n : Nat) :
    ∃ r, ModA.double n = Except.ok r ∧ r = UPProtocol.Spec.Core.specDouble n := ⟨n + n, rfl, rfl⟩
EOF
cat <<'EOF' >"$WORK/CaseExamplesEvalBang/UPProtocol/Examples/Demo.lean"
#eval! 1 + 1
EOF
cat <<'EOF' >"$WORK/CaseExamplesEvalOk/UPProtocol/Examples/Demo.lean"
#eval 1 + 1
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

ULC_MODE=spec-audit check_fail \
  "r1:spec_ci_indirect" UPProtocol.Spec.Basics.IndirectCi "$WORK/UPProtocol/Spec/Basics" \
  "LAYERING_CI_LEAK" "UPProtocol.Spec.Basics.IndirectCi -> Shared -> UPProtocolCI.TestData"
ULC_MODE=spec-audit check_pass \
  "r2:spec_shared_clean" UPProtocol.Spec.Basics.IndirectClean "$WORK/UPProtocol/Spec/Basics"
check_fail "s1:circ_hyp" CaseCircHyp.Proof "$WORK/CaseCircHyp" \
  "VACUOUS_TRIVIAL_THEOREM" "UNREFERENCED_GEN_DEF" "NO_JOINT_BRIDGE_THEOREM"
check_fail "s2:circ_symm" CaseCircSymm.Proof "$WORK/CaseCircSymm" \
  "VACUOUS_TRIVIAL_THEOREM" "UNREFERENCED_GEN_DEF" "NO_JOINT_BRIDGE_THEOREM"
check_fail "s3:circ_and_partial" CaseCircAnd.Proof "$WORK/CaseCircAnd" \
  "UNREFERENCED_GEN_DEF" "NO_JOINT_BRIDGE_THEOREM"
check_fail "s4:circ_forall_hyp" CaseCircForall.Proof "$WORK/CaseCircForall" \
  "VACUOUS_TRIVIAL_THEOREM" "UNREFERENCED_GEN_DEF" "NO_JOINT_BRIDGE_THEOREM"
check_pass "s5:genuine_eq_cond" CaseGenuineEq.Proof "$WORK/CaseGenuineEq"
check_pass "t1:exists_pred_ok" CaseExistsLegit.Proof "$WORK/CaseExistsLegit"
check_fail "t2:exists_vac_eta" CaseExistsVacEta.Proof "$WORK/CaseExistsVacEta" \
  "VACUOUS_TRIVIAL_THEOREM" "UNREFERENCED_GEN_DEF" "NO_JOINT_BRIDGE_THEOREM"
check_fail "t3:wp_fake_post" CaseWpFakePost.Proof "$WORK/CaseWpFakePost" \
  "VACUOUS_TRIVIAL_THEOREM" "UNREFERENCED_GEN_DEF" "NO_JOINT_BRIDGE_THEOREM"
check_fail "t4:wp_const_true" CaseWpConstTrue.Proof "$WORK/CaseWpConstTrue" \
  "VACUOUS_TRIVIAL_THEOREM" "UNREFERENCED_GEN_DEF" "NO_JOINT_BRIDGE_THEOREM"
check_pass "t5:wp_real_post" CaseWpRealPost.Proof "$WORK/CaseWpRealPost"
check_fail "u1:raw_str_hide" CaseRawQuote.Proof "$WORK/CaseRawQuote" \
  "HYGIENE_FORBIDDEN_SET_OPTION" "#eval"
check_fail "u2:interp_str_hide" CaseInterpQuote.Proof "$WORK/CaseInterpQuote" \
  "HYGIENE_FORBIDDEN_SET_OPTION" "#eval"
check_pass "u3:raw_interp_ok" CaseRawInterpClean.Proof "$WORK/CaseRawInterpClean"
check_fail "u4:unclosed_lex" CaseClean.Proof "$WORK/CaseUnclosedLex" \
  "HYGIENE_UNCLOSED_LEXICAL_STATE"
check_fail "v1:circ_true_imp" CaseCircTrueImp.Proof "$WORK/CaseCircTrueImp" \
  "VACUOUS_TRIVIAL_THEOREM" "UNREFERENCED_GEN_DEF" "NO_JOINT_BRIDGE_THEOREM"
check_fail "v2:circ_imp" CaseCircImp.Proof "$WORK/CaseCircImp" \
  "VACUOUS_TRIVIAL_THEOREM" "UNREFERENCED_GEN_DEF" "NO_JOINT_BRIDGE_THEOREM"
check_fail "v3:circ_imp_same_concl" CaseCircImpSameConcl.Proof "$WORK/CaseCircImpSameConcl" \
  "VACUOUS_TRIVIAL_THEOREM" "UNREFERENCED_GEN_DEF" "NO_JOINT_BRIDGE_THEOREM"
check_fail "v4:circ_forall_imp" CaseCircForallImp.Proof "$WORK/CaseCircForallImp" \
  "VACUOUS_TRIVIAL_THEOREM" "UNREFERENCED_GEN_DEF" "NO_JOINT_BRIDGE_THEOREM"
check_fail "v6:circ_le_ind" CaseCircLeInd.Proof "$WORK/CaseCircLeInd" \
  "VACUOUS_TRIVIAL_THEOREM" "UNREFERENCED_GEN_DEF" "NO_JOINT_BRIDGE_THEOREM"
check_pass "v5:strong_ind_ok" CaseStrongIndOk.Proof "$WORK/CaseStrongIndOk"
ULC_MODE=spec-audit check_fail \
  "w1:helper_layer_leak" UPProtocol.Spec.Basics.HelperLeak "$WORK/UPProtocol/Spec/Basics" \
  "LAYERING_ROLE_VIOLATION" "LAYERING_RANK_VIOLATION" \
  "UPProtocol.Spec.Basics.HelperLeak -> HelperBridge ->* UPProtocol.Thm.Safety.Target"
ULC_MODE=spec-audit check_pass \
  "w2:helper_layer_ok" UPProtocol.Spec.Basics.HelperClean "$WORK/UPProtocol/Spec/Basics"
check_fail "x1:eval_bang" CaseEvalBang.Proof "$WORK/CaseEvalBang" \
  "HYGIENE_FORBIDDEN_TOKEN" "#eval!"
ULC_MODE=spec-audit check_fail \
  "x2:examples_eval_bang" UPProtocol.Spec.Safety.NeutralOk "$WORK/CaseExamplesEvalBang" \
  "HYGIENE_FORBIDDEN_TOKEN" "#eval!"
ULC_MODE=spec-audit check_pass \
  "x3:examples_eval_ok" UPProtocol.Spec.Safety.NeutralOk "$WORK/CaseExamplesEvalOk"

y_out=""
y_rc=0
if y_out="$("$ULC" proofs CaseClean.Proof --olean-dir "$OLEAN_DIR" \
  --project "$WORK/CaseSetOptEof" --src-dir "$WORK/CaseClean" --jobs 2 2>&1)"; then
  FAIL=$((FAIL + 1))
  printf 'FAIL [y1:project_plus_src]: expected FAIL, got PASS:\n%s\n' "$y_out" >&2
else
  y_rc=$?
  if grep -Fq -- "HYGIENE_FORBIDDEN_SET_OPTION" <<<"$y_out"; then
    PASS=$((PASS + 1))
    printf 'PASS [y1:project_plus_src]: rejected as expected (exit %d)\n' "$y_rc"
  else
    FAIL=$((FAIL + 1))
    printf 'FAIL [y1:project_plus_src]: exit %d missing HYGIENE_FORBIDDEN_SET_OPTION:\n%s\n' \
      "$y_rc" "$y_out" >&2
  fi
fi

check_fail "y2:missing_src_dir" CaseClean.Proof "$WORK/DoesNotExist" "HYGIENE_MISSING_SRC_DIR"
check_pass "y3:project_plus_src_ok" CaseClean.Proof "$WORK/CaseRawInterpClean" \
  --project "$WORK/CaseClean"

# RT09-01: noncomputable / Classical.choice in UPProtocol/Spec/ (kernel + source hygiene)
ULC_MODE=spec-audit check_fail \
  "z1:spec_noncomp_rt09_01" UPProtocol.Spec.Prelude.SeedNoncomp "$WORK/UPProtocol/Spec/Prelude" \
  "SPEC_NONCOMPUTABLE" "SPEC_CLASSICAL_CHOICE" "HYGIENE_SPEC_NONCOMPUTABLE"

# RT09-05: on-disk orphan .lean file detection in spec-audit (auto-discovered) & proofs (--check-orphans)
ORPHAN_PROJ="$WORK/OrphanSpecProj"
mkdir -p "$ORPHAN_PROJ/UPProtocol/Spec/Basics" "$ORPHAN_PROJ/UPProtocol/Thm/Basics"
cp "$ULC_DIR/lean-toolchain" "$ORPHAN_PROJ/lean-toolchain"
cat <<'EOF' >"$ORPHAN_PROJ/lakefile.toml"
name = "orphan-spec-proj"
version = "0.1.0"
defaultTargets = ["UPProtocol"]
[leanOptions]
autoImplicit = false
relaxedAutoImplicit = false
[[lean_lib]]
name = "UPProtocol"
globs = ["UPProtocol"]
EOF
printf 'import UPProtocol.Spec.Basics.Ok\n' >"$ORPHAN_PROJ/UPProtocol.lean"
printf 'namespace UPProtocol.Spec.Basics.Ok\ndef ok : Nat := 1\nend UPProtocol.Spec.Basics.Ok\n' \
  >"$ORPHAN_PROJ/UPProtocol/Spec/Basics/Ok.lean"
if ! (cd "$ORPHAN_PROJ" && lake --no-cache build) >"$ORPHAN_PROJ/lake.log" 2>&1; then
  printf 'FAIL [setup]: orphan spec fixture lake build failed:\n' >&2
  cat "$ORPHAN_PROJ/lake.log" >&2
  exit 1
fi
if z2_out="$("$ULC" spec-audit --project "$ORPHAN_PROJ" --jobs 2 2>&1)"; then
  PASS=$((PASS + 1))
  printf 'PASS [z2:spec_no_orphan_ok]: %s\n' "$z2_out"
else
  FAIL=$((FAIL + 1))
  printf 'FAIL [z2:spec_no_orphan_ok]: expected PASS:\n%s\n' "$z2_out" >&2
fi
printf 'theorem orphan_broken : 1 = 2 := rfl\n' >"$ORPHAN_PROJ/UPProtocol/Thm/Basics/OrphanBroken.lean"
if z3_out="$("$ULC" spec-audit --project "$ORPHAN_PROJ" --jobs 2 2>&1)"; then
  FAIL=$((FAIL + 1))
  printf 'FAIL [z3:spec_orphan_fail]: expected FAIL, got PASS:\n%s\n' "$z3_out" >&2
else
  if grep -Fq -- "ORPHAN_LEAN_FILE" <<<"$z3_out" && grep -Fq -- "UPProtocol.Thm.Basics.OrphanBroken" <<<"$z3_out"; then
    PASS=$((PASS + 1))
    printf 'PASS [z3:spec_orphan_fail]: rejected orphan as expected\n'
  else
    FAIL=$((FAIL + 1))
    printf 'FAIL [z3:spec_orphan_fail]: missing ORPHAN_LEAN_FILE:\n%s\n' "$z3_out" >&2
  fi
fi
if z4_out="$("$ULC" proofs CaseClean.Proof --olean-dir "$OLEAN_DIR" --project "$WORK" --check-orphans --jobs 2 2>&1)"; then
  FAIL=$((FAIL + 1))
  printf 'FAIL [z4:proofs_orphan_fail]: expected FAIL, got PASS:\n%s\n' "$z4_out" >&2
else
  if grep -Fq -- "ORPHAN_LEAN_FILE" <<<"$z4_out"; then
    PASS=$((PASS + 1))
    printf 'PASS [z4:proofs_orphan_fail]: rejected unimported proof file as expected\n'
  else
    FAIL=$((FAIL + 1))
    printf 'FAIL [z4:proofs_orphan_fail]: missing ORPHAN_LEAN_FILE:\n%s\n' "$z4_out" >&2
  fi
fi

# Warm-to-orphan regression: import -> build -> drop import + break -> clean build -> ORPHAN
WARM_ORPHAN_PROJ="$WORK/WarmOrphanSpecProj"
mkdir -p "$WARM_ORPHAN_PROJ/UPProtocol/Spec/Basics" "$WARM_ORPHAN_PROJ/UPProtocol/Thm/Basics"
cp "$ULC_DIR/lean-toolchain" "$WARM_ORPHAN_PROJ/lean-toolchain"
cat <<'EOF' >"$WARM_ORPHAN_PROJ/lakefile.toml"
name = "warm-orphan-spec-proj"
version = "0.1.0"
defaultTargets = ["UPProtocol"]
[leanOptions]
autoImplicit = false
relaxedAutoImplicit = false
[[lean_lib]]
name = "UPProtocol"
globs = ["UPProtocol"]
EOF
printf 'import UPProtocol.Spec.Basics.Ok\nimport UPProtocol.Thm.Basics.OrphanWarm\n' \
  >"$WARM_ORPHAN_PROJ/UPProtocol.lean"
cat <<'EOF' >"$WARM_ORPHAN_PROJ/UPProtocol/Spec/Basics/Ok.lean"
namespace UPProtocol.Spec.Basics.Ok
def ok : Nat := 1
end UPProtocol.Spec.Basics.Ok
EOF
cat <<'EOF' >"$WARM_ORPHAN_PROJ/UPProtocol/Thm/Basics/OrphanWarm.lean"
namespace UPProtocol.Thm.Basics.OrphanWarm
theorem warm_ok : 1 = 1 := rfl
end UPProtocol.Thm.Basics.OrphanWarm
EOF
if ! (cd "$WARM_ORPHAN_PROJ" && lake --no-cache build) >"$WARM_ORPHAN_PROJ/lake1.log" 2>&1; then
  printf 'FAIL [setup]: warm orphan fixture initial lake build failed:\n' >&2
  cat "$WARM_ORPHAN_PROJ/lake1.log" >&2
  exit 1
fi
if z5a_out="$("$ULC" spec-audit --project "$WARM_ORPHAN_PROJ" --jobs 2 2>&1)"; then
  PASS=$((PASS + 1))
  printf 'PASS [z5a:spec_warm_imported_ok]: %s\n' "$z5a_out"
else
  FAIL=$((FAIL + 1))
  printf 'FAIL [z5a:spec_warm_imported_ok]: expected PASS:\n%s\n' "$z5a_out" >&2
fi
printf 'import UPProtocol.Spec.Basics.Ok\n' >"$WARM_ORPHAN_PROJ/UPProtocol.lean"
cat <<'EOF' >"$WARM_ORPHAN_PROJ/UPProtocol/Thm/Basics/OrphanWarm.lean"
namespace UPProtocol.Thm.Basics.OrphanWarm
theorem warm_broken : 1 = 2 := rfl
end UPProtocol.Thm.Basics.OrphanWarm
EOF
rm -rf -- "$WARM_ORPHAN_PROJ/.lake/build/lib/lean"
if ! (cd "$WARM_ORPHAN_PROJ" && lake --no-cache build) >"$WARM_ORPHAN_PROJ/lake2.log" 2>&1; then
  printf 'FAIL [setup]: warm orphan fixture clean rebuild failed:\n' >&2
  cat "$WARM_ORPHAN_PROJ/lake2.log" >&2
  exit 1
fi
if z5b_out="$("$ULC" spec-audit --project "$WARM_ORPHAN_PROJ" --jobs 2 2>&1)"; then
  FAIL=$((FAIL + 1))
  printf 'FAIL [z5b:spec_warm_to_orphan_fail]: expected FAIL, got PASS:\n%s\n' "$z5b_out" >&2
else
  if grep -Fq -- "ORPHAN_LEAN_FILE" <<<"$z5b_out" &&
    grep -Fq -- "UPProtocol.Thm.Basics.OrphanWarm" <<<"$z5b_out"; then
    PASS=$((PASS + 1))
    printf 'PASS [z5b:spec_warm_to_orphan_fail]: rejected dropped-import broken file as expected\n'
  else
    FAIL=$((FAIL + 1))
    printf 'FAIL [z5b:spec_warm_to_orphan_fail]: missing ORPHAN_LEAN_FILE:\n%s\n' "$z5b_out" >&2
  fi
fi

printf 'Summary: %d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
