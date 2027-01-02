#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Kernel-Expr negative-control suite for up-lean-check (zero .lean text parsers):
#   - Kernel axiom allowlist (sorryAx, custom axiom, ofReduceBool/trustCompiler)
#   - Opaque, partial, unsafe, @[export], @[implemented_by], @[csimp] rejection
#   - <Gen>.Funs / <Gen>.FunsExternal coverage, genPrefix?=none 0-def guard, bridge graph
#   - Strengthened TRIVIAL_WP_POSTCONDITION & non-WP anti-vacuity / .isOk discard
#   - below_*/eq_1 naming bypass closure, --spec precedence over --project
#   - UPProtocol.Spec.* computability, UPProtocol.Thm.* anti-vacuity, layering DAG
#   - Live leanexport | nanoda_bin replay with unpermitted_axiom_hard_error=true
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
  WireMovedPath WireMovedNs WireUnclassified
  WireGenHelper WireGenHelperUser
  ExistsLegit WpRealPost WpFakePost WpConstTrue
  WpHaveTrue WpPrivateTrue WpConjTrue WpUncurryTrue
  WpNonempty WpSubtype WpNotFalse WpEm WpFalseImp
  BelowBypass NonWpRefl NonWpIsOk NonWpAbsurdHyp NonWpEm NonWpOkTrue
  FunsExt ZeroGenDefs
  Sorry CustomAxiom NativeDecide Opaque Partial Unsafe ExportAttr ImplBy Csimp
)
mkdir -p \
  "$WORK/Aeneas/Std" \
  "$WORK/UPProtocol/Spec/Prelude" \
  "$WORK/UPProtocol/Spec/Basics" \
  "$WORK/UPProtocol/Spec/Transport" \
  "$WORK/UPProtocol/Spec/Execution" \
  "$WORK/UPProtocol/Spec/Wires" \
  "$WORK/UPProtocol/Spec/L1/Wires" \
  "$WORK/UPProtocol/Spec/AltDomain" \
  "$WORK/UPProtocol/Spec/Profile/Wires" \
  "$WORK/UPProtocol/Spec/Safety" \
  "$WORK/UPProtocol/Thm/Profile/Wires" \
  "$WORK/UPProtocol/Thm/Safety" \
  "$WORK/UPProtocolCI" \
  "$WORK/IsolatedSafety" \
  "$WORK/ModA" "$WORK/ModB" "$WORK/ModExt"
for c in "${CASES[@]}"; do mkdir -p "$WORK/Case$c"; done

cat <<'EOF' >"$WORK/lakefile.toml"
name = "ulc-neg-controls"
version = "0.1.0"
defaultTargets = [
  "Aeneas",
  "UPProtocolCI",
  "IsolatedSafety",
  "Shared",
  "SharedClean",
  "HelperBridge",
  "HelperOk",
  "UPProtocol",
  "ModA",
  "ModB",
  "ModExt",
EOF
for c in "${CASES[@]}"; do
  printf '  "Case%s",\n' "$c" >>"$WORK/lakefile.toml"
done
cat <<'EOF' >>"$WORK/lakefile.toml"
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
name = "IsolatedSafety"
roots = ["IsolatedSafety.Isolation"]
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
  "UPProtocol.Spec.Basics.Core",
  "UPProtocol.Spec.Basics.CrossLayerL1",
  "UPProtocol.Spec.Prelude.SeedNoncomp",
  "UPProtocol.Spec.Prelude.BadOpaque",
  "UPProtocol.Spec.Prelude.BadPartial",
  "UPProtocol.Spec.Prelude.BadAxiom",
  "UPProtocol.Spec.Basics.IndirectCi",
  "UPProtocol.Spec.Basics.IndirectClean",
  "UPProtocol.Spec.Basics.HelperLeak",
  "UPProtocol.Spec.Basics.HelperOkTarget",
  "UPProtocol.Spec.Basics.HelperClean",
  "UPProtocol.Spec.Transport.Message",
  "UPProtocol.Spec.Execution.Carrier",
  "UPProtocol.Spec.Execution.Discovery",
  "UPProtocol.Spec.Execution.Twin",
  "UPProtocol.Spec.Execution.Rpc",
  "UPProtocol.Spec.Execution.Wire",
  "UPProtocol.Spec.Execution.Unassigned",
  "UPProtocol.Spec.Wires.Protobuf",
  "UPProtocol.Spec.Wires",
  "UPProtocol.Spec.Wires.Profile",
  "UPProtocol.Spec.Wires.Identity",
  "UPProtocol.Spec.Wires.Slots",
  "UPProtocol.Spec.Wires.E2E",
  "UPProtocol.Spec.L1.Wires.MovedProto",
  "UPProtocol.Spec.AltDomain.OpaqueCodec",
  "UPProtocol.Spec.Profile.Wires.Identity",
  "UPProtocol.Spec.Profile.Wires.Native",
  "UPProtocol.Spec.Safety.NativeProtection",
  "UPProtocol.Spec.Safety.NativeProtectionCollision",
  "UPProtocol.Spec.Safety.NativeProtectionAuxCollision",
  "UPProtocol.Spec.Safety.WireLeak",
  "UPProtocol.Spec.Safety.E2ELeak",
  "UPProtocol.Spec.Safety.MovedWirePathLeak",
  "UPProtocol.Spec.Safety.MovedWireNsLeak",
  "UPProtocol.Spec.Safety.MovedWireNsCollisionLeak",
  "UPProtocol.Spec.Safety.NeutralOk",
  "UPProtocol.Spec.Safety.NeutralGenHelper",
  "UPProtocol.Thm.Profile.Wires.Native",
  "UPProtocol.Thm.Safety.Target",
  "UPProtocol.Thm.Safety.BadSorry",
  "UPProtocol.Thm.Safety.BadVacuous",
]
[[lean_lib]]
name = "ModA"
roots = ["ModA.Funs"]
[[lean_lib]]
name = "ModB"
roots = ["ModB.Funs"]
[[lean_lib]]
name = "ModExt"
roots = ["ModExt.FunsExternal"]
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

cat <<'EOF' >"$WORK/UPProtocol/Spec/Basics/Core.lean"
namespace UPProtocol.Spec.Basics.Core
def specDouble (n : Nat) : Nat := n + n
end UPProtocol.Spec.Basics.Core
EOF

cat <<'EOF' >"$WORK/UPProtocol/Spec/Transport/Message.lean"
import UPProtocol.Spec.Basics.Core
namespace UPProtocol.Spec.Transport.Message
def msgTag (n : Nat) : Nat := UPProtocol.Spec.Basics.Core.specDouble n
end UPProtocol.Spec.Transport.Message
EOF

cat <<'EOF' >"$WORK/UPProtocol/Spec/Basics/CrossLayerL1.lean"
import UPProtocol.Spec.Transport.Message
namespace UPProtocol.Spec.Basics.CrossLayerL1
def badBasicsToL1 (n : Nat) : Nat := UPProtocol.Spec.Transport.Message.msgTag n
end UPProtocol.Spec.Basics.CrossLayerL1
EOF

cat <<'EOF' >"$WORK/UPProtocol/Spec/Execution/Carrier.lean"
import UPProtocol.Spec.Basics.Core
namespace UPProtocol.Spec.Execution.Carrier
def carrierTag (n : Nat) : Nat := UPProtocol.Spec.Basics.Core.specDouble n
end UPProtocol.Spec.Execution.Carrier
EOF

cat <<'EOF' >"$WORK/UPProtocol/Spec/Execution/Discovery.lean"
import UPProtocol.Spec.Execution.Carrier
namespace UPProtocol.Spec.Execution.Discovery
def discoveryTag (n : Nat) : Nat := UPProtocol.Spec.Execution.Carrier.carrierTag n
end UPProtocol.Spec.Execution.Discovery
EOF

cat <<'EOF' >"$WORK/UPProtocol/Spec/Execution/Twin.lean"
import UPProtocol.Spec.Basics.Core
namespace UPProtocol.Spec.Execution.Twin
def twinTag (n : Nat) : Nat := UPProtocol.Spec.Basics.Core.specDouble n
end UPProtocol.Spec.Execution.Twin
EOF

cat <<'EOF' >"$WORK/UPProtocol/Spec/Execution/Rpc.lean"
import UPProtocol.Spec.Execution.Twin
namespace UPProtocol.Spec.Execution.Rpc
def badL2ToL3 (n : Nat) : Nat := UPProtocol.Spec.Execution.Twin.twinTag n
end UPProtocol.Spec.Execution.Rpc
EOF

cat <<'EOF' >"$WORK/UPProtocol/Spec/Execution/Wire.lean"
import UPProtocol.Spec.Execution.Carrier
namespace UPProtocol.Spec.Execution.Wire
def badBasicsToL2 (n : Nat) : Nat := UPProtocol.Spec.Execution.Carrier.carrierTag n
end UPProtocol.Spec.Execution.Wire
EOF

cat <<'EOF' >"$WORK/UPProtocol/Spec/Execution/Unassigned.lean"
namespace UPProtocol.Spec.Execution.Unassigned
def unassignedTag : Nat := 1
end UPProtocol.Spec.Execution.Unassigned
EOF

cat <<'EOF' >"$WORK/IsolatedSafety/Isolation.lean"
import UPProtocol.Spec.Basics.Core
namespace IsolatedSafety.Isolation
opaque plantedIsoOpaque : Nat := 0
def isoCheck (n : Nat) : Nat := UPProtocol.Spec.Basics.Core.specDouble n + plantedIsoOpaque
end IsolatedSafety.Isolation
EOF

cat <<'EOF' >"$WORK/UPProtocol/Spec/Prelude/SeedNoncomp.lean"
namespace UPProtocol.Spec.Prelude.SeedNoncomp
open Classical in
noncomputable def specChoose (p : Nat → Prop) : Bool := decide (∃ n, p n)
end UPProtocol.Spec.Prelude.SeedNoncomp
EOF

cat <<'EOF' >"$WORK/UPProtocol/Spec/Prelude/BadOpaque.lean"
namespace UPProtocol.Spec.Prelude.BadOpaque
opaque specOpaque : Nat := 0
end UPProtocol.Spec.Prelude.BadOpaque
EOF

cat <<'EOF' >"$WORK/UPProtocol/Spec/Prelude/BadPartial.lean"
namespace UPProtocol.Spec.Prelude.BadPartial
partial def specLoop (n : Nat) : Nat := specLoop n
end UPProtocol.Spec.Prelude.BadPartial
EOF

cat <<'EOF' >"$WORK/UPProtocol/Spec/Prelude/BadAxiom.lean"
namespace UPProtocol.Spec.Prelude.BadAxiom
axiom specAx : Nat
end UPProtocol.Spec.Prelude.BadAxiom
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

cat <<'EOF' >"$WORK/UPProtocol/Thm/Safety/BadSorry.lean"
import UPProtocol.Spec.Basics.Core
namespace UPProtocol.Thm.Safety.BadSorry
theorem sorry_thm (n : Nat) : UPProtocol.Spec.Basics.Core.specDouble n = n + n := by
  sorry
end UPProtocol.Thm.Safety.BadSorry
EOF

cat <<'EOF' >"$WORK/UPProtocol/Thm/Safety/BadVacuous.lean"
import UPProtocol.Spec.Basics.Core
namespace UPProtocol.Thm.Safety.BadVacuous
theorem vac_true : True := trivial
theorem vac_absurd (h : False) (n : Nat) : UPProtocol.Spec.Basics.Core.specDouble n = 0 := h.elim
theorem vac_em (n : Nat) :
    UPProtocol.Spec.Basics.Core.specDouble n = 0 ∨ UPProtocol.Spec.Basics.Core.specDouble n ≠ 0 :=
  Classical.em _
end UPProtocol.Thm.Safety.BadVacuous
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
def profileBranch : Nat → Nat
  | 0 => 1
  | n + 1 => n + 2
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

cat <<'EOF' >"$WORK/UPProtocol/Spec/Profile/Wires/Native.lean"
namespace UPProtocol.Profile.Wires.Native
structure Acquired where
  slot : Nat
def wireBranch (a : Acquired) : Nat :=
  match a.slot with
  | 0 => 1
  | k + 1 => k + 2
end UPProtocol.Profile.Wires.Native
EOF

cat <<'EOF' >"$WORK/UPProtocol/Thm/Profile/Wires/Native.lean"
import UPProtocol.Spec.Profile.Wires.Native
namespace UPProtocol.Thm.Profile.Wires.Native
theorem wireBranch_pos (a : UPProtocol.Profile.Wires.Native.Acquired) :
    0 < UPProtocol.Profile.Wires.Native.wireBranch a := by
  unfold UPProtocol.Profile.Wires.Native.wireBranch
  split
  · decide
  · omega
end UPProtocol.Thm.Profile.Wires.Native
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

cat <<'EOF' >"$WORK/UPProtocol/Spec/L1/Wires/MovedProto.lean"
namespace UPProtocol.Wires.Protobuf
def movedWireTag : Nat := 5
end UPProtocol.Wires.Protobuf
EOF

cat <<'EOF' >"$WORK/UPProtocol/Spec/AltDomain/OpaqueCodec.lean"
namespace AltDomain.OpaqueCodec
def opaqueCodecTag : Nat := 6
end AltDomain.OpaqueCodec
EOF

cat <<'EOF' >"$WORK/UPProtocol/Spec/Safety/NativeProtection.lean"
namespace UPProtocol.Profile.Wires.Native
def movedNativeTag : Nat := 7
end UPProtocol.Profile.Wires.Native
EOF

cat <<'EOF' >"$WORK/UPProtocol/Spec/Safety/NativeProtectionCollision.lean"
namespace UPProtocol.Profile.Wires.Native.Acquired
def movedNativeTag : Nat := 7
end UPProtocol.Profile.Wires.Native.Acquired
EOF

cat <<'EOF' >"$WORK/UPProtocol/Spec/Safety/NativeProtectionAuxCollision.lean"
namespace UPProtocol.Profile.Wires.Native.Acquired
def eq_1 : Nat := 8
end UPProtocol.Profile.Wires.Native.Acquired
EOF

cat <<'EOF' >"$WORK/UPProtocol/Spec/Safety/MovedWirePathLeak.lean"
import UPProtocol.Spec.L1.Wires.MovedProto
namespace UPProtocol.Spec.Safety.MovedWirePathLeak
def leakedMovedPath : Nat := UPProtocol.Wires.Protobuf.movedWireTag
end UPProtocol.Spec.Safety.MovedWirePathLeak
EOF

cat <<'EOF' >"$WORK/UPProtocol/Spec/Safety/MovedWireNsLeak.lean"
import UPProtocol.Spec.Safety.NativeProtection
namespace UPProtocol.Spec.Safety.MovedWireNsLeak
def leakedMovedNs : Nat := UPProtocol.Profile.Wires.Native.movedNativeTag
end UPProtocol.Spec.Safety.MovedWireNsLeak
EOF

cat <<'EOF' >"$WORK/UPProtocol/Spec/Safety/MovedWireNsCollisionLeak.lean"
import UPProtocol.Spec.Safety.NativeProtectionCollision
namespace UPProtocol.Spec.Safety.MovedWireNsCollisionLeak
def leakedCollision : Nat := UPProtocol.Profile.Wires.Native.Acquired.movedNativeTag
end UPProtocol.Spec.Safety.MovedWireNsCollisionLeak
EOF

cat <<'EOF' >"$WORK/UPProtocol/Spec/Safety/NeutralGenHelper.lean"
import UPProtocol.Spec.Wires.Profile
namespace UPProtocol.Spec.Safety.NeutralGenHelper
def neutralBranchCheck (n : Nat) : Nat := UPProtocol.Spec.Wires.Profile.profileBranch n
theorem neutralBranch_pos (n : Nat) : 0 < UPProtocol.Spec.Wires.Profile.profileBranch n := by
  cases n with
  | zero => simp [UPProtocol.Spec.Wires.Profile.profileBranch]
  | succ k => simp [UPProtocol.Spec.Wires.Profile.profileBranch]
end UPProtocol.Spec.Safety.NeutralGenHelper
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

cat <<'EOF' >"$WORK/ModExt/FunsExternal.lean"
namespace ModExt
def extOp (n : Nat) : Except String Nat := Except.ok (n + n)
end ModExt
EOF

cat <<'EOF' >"$WORK/CaseClean/Proof.lean"
import ModA.Funs
import UPProtocol.Spec.Basics.Core
theorem double_bridge (n : Nat) :
    ∃ r, ModA.double n = Except.ok r ∧ r = UPProtocol.Spec.Basics.Core.specDouble n := ⟨n + n, rfl, rfl⟩
theorem pair_bridge (n : Nat) :
    ∃ r, ModA.pairDouble n = Except.ok r ∧ r.1 = UPProtocol.Spec.Basics.Core.specDouble n :=
  ⟨(n + n, n), rfl, rfl⟩
EOF

cat <<'EOF' >"$WORK/CaseUnref/Proof.lean"
import ModA.Funs
import UPProtocol.Spec.Basics.Core
theorem double_only (n : Nat) :
    ∃ r, ModA.double n = Except.ok r ∧ r = UPProtocol.Spec.Basics.Core.specDouble n := ⟨n + n, rfl, rfl⟩
EOF

cat <<'EOF' >"$WORK/CaseNoBridge/Proof.lean"
import ModA.Funs
import ModB.Funs
import UPProtocol.Spec.Basics.Core
theorem double_bridge (n : Nat) :
    ∃ r, ModA.double n = Except.ok r ∧ r = UPProtocol.Spec.Basics.Core.specDouble n := ⟨n + n, rfl, rfl⟩
theorem pair_bridge (n : Nat) :
    ∃ r, ModA.pairDouble n = Except.ok r ∧ r.1 = UPProtocol.Spec.Basics.Core.specDouble n :=
  ⟨(n + n, n), rfl, rfl⟩
theorem inc_no_spec_bridge (n : Nat) :
    ∃ r, ModB.inc n = Except.ok r ∧ r = n + 1 := ⟨n + 1, rfl, rfl⟩
EOF

cat <<'EOF' >"$WORK/CaseWire/Proof.lean"
import ModA.Funs
import UPProtocol.Spec.Basics.Core
import UPProtocol.Spec.Wires
theorem double_wire (n : Nat) :
    ∃ r, ModA.double n = Except.ok r ∧ r = UPProtocol.Spec.Basics.Core.specDouble n := ⟨n + n, rfl, rfl⟩
theorem pair_wire (n : Nat) :
    ∃ r, ModA.pairDouble n = Except.ok r ∧ r.1 = UPProtocol.Spec.Basics.Core.specDouble n :=
  ⟨(n + n, n), rfl, rfl⟩
EOF

cat <<'EOF' >"$WORK/CaseWireE2E/Proof.lean"
import ModA.Funs
import UPProtocol.Spec.Basics.Core
import UPProtocol.Spec.Wires.E2E
theorem double_wire_e2e (n : Nat) :
    ∃ r, ModA.double n = Except.ok r ∧ r = UPProtocol.Spec.Basics.Core.specDouble n := ⟨n + n, rfl, rfl⟩
theorem pair_wire_e2e (n : Nat) :
    ∃ r, ModA.pairDouble n = Except.ok r ∧ r.1 = UPProtocol.Spec.Basics.Core.specDouble n :=
  ⟨(n + n, n), rfl, rfl⟩
EOF

cat <<'EOF' >"$WORK/CaseWireNeutral/Proof.lean"
import ModA.Funs
import UPProtocol.Spec.Basics.Core
import UPProtocol.Spec.Wires.Slots
import UPProtocol.Spec.Profile.Wires.Identity
theorem double_wire_neutral (n : Nat) :
    ∃ r, ModA.double n = Except.ok r ∧ r = UPProtocol.Spec.Basics.Core.specDouble n := ⟨n + n, rfl, rfl⟩
theorem pair_wire_neutral (n : Nat) :
    ∃ r, ModA.pairDouble n = Except.ok r ∧ r.1 = UPProtocol.Spec.Basics.Core.specDouble n :=
  ⟨(n + n, n), rfl, rfl⟩
EOF

cat <<'EOF' >"$WORK/CaseWireMovedPath/Proof.lean"
import ModA.Funs
import UPProtocol.Spec.Basics.Core
import UPProtocol.Spec.L1.Wires.MovedProto
theorem double_wire_moved_path (n : Nat) :
    ∃ r, ModA.double n = Except.ok r ∧ r = UPProtocol.Spec.Basics.Core.specDouble n := ⟨n + n, rfl, rfl⟩
theorem pair_wire_moved_path (n : Nat) :
    ∃ r, ModA.pairDouble n = Except.ok r ∧ r.1 = UPProtocol.Spec.Basics.Core.specDouble n :=
  ⟨(n + n, n), rfl, rfl⟩
EOF

cat <<'EOF' >"$WORK/CaseWireMovedNs/Proof.lean"
import ModA.Funs
import UPProtocol.Spec.Basics.Core
import UPProtocol.Spec.Safety.NativeProtection
theorem double_wire_moved_ns (n : Nat) :
    ∃ r, ModA.double n = Except.ok r ∧ r = UPProtocol.Spec.Basics.Core.specDouble n := ⟨n + n, rfl, rfl⟩
theorem pair_wire_moved_ns (n : Nat) :
    ∃ r, ModA.pairDouble n = Except.ok r ∧ r.1 = UPProtocol.Spec.Basics.Core.specDouble n :=
  ⟨(n + n, n), rfl, rfl⟩
EOF

cat <<'EOF' >"$WORK/CaseWireUnclassified/Proof.lean"
import ModA.Funs
import UPProtocol.Spec.Basics.Core
import UPProtocol.Spec.AltDomain.OpaqueCodec
theorem double_wire_unclassified (n : Nat) :
    ∃ r, ModA.double n = Except.ok r ∧ r = UPProtocol.Spec.Basics.Core.specDouble n := ⟨n + n, rfl, rfl⟩
theorem pair_wire_unclassified (n : Nat) :
    ∃ r, ModA.pairDouble n = Except.ok r ∧ r.1 = UPProtocol.Spec.Basics.Core.specDouble n :=
  ⟨(n + n, n), rfl, rfl⟩
EOF

cat <<'EOF' >"$WORK/CaseWireGenHelper/Proof.lean"
import ModA.Funs
import UPProtocol.Spec.Basics.Core
import UPProtocol.Spec.Profile.Wires.Native
theorem wire_branch_pos (a : UPProtocol.Profile.Wires.Native.Acquired) :
    0 < UPProtocol.Profile.Wires.Native.wireBranch a := by
  unfold UPProtocol.Profile.Wires.Native.wireBranch
  split
  · decide
  · omega
theorem wire_branch_congr (s1 s2 : Nat) (h : s1 = s2) :
    UPProtocol.Profile.Wires.Native.wireBranch { slot := s1 } =
    UPProtocol.Profile.Wires.Native.wireBranch { slot := s2 } := by
  simp [h]
theorem double_wire_helper (n : Nat) :
    ∃ r, ModA.double n = Except.ok r ∧ r = UPProtocol.Spec.Basics.Core.specDouble n := ⟨n + n, rfl, rfl⟩
theorem pair_wire_helper (n : Nat) :
    ∃ r, ModA.pairDouble n = Except.ok r ∧ r.1 = UPProtocol.Spec.Basics.Core.specDouble n :=
  ⟨(n + n, n), rfl, rfl⟩
EOF

cat <<'EOF' >"$WORK/CaseWireGenHelperUser/Proof.lean"
import CaseWireGenHelper.Proof
theorem helper_user_pos (a : UPProtocol.Profile.Wires.Native.Acquired) :
    0 < UPProtocol.Profile.Wires.Native.wireBranch a :=
  wire_branch_pos a
EOF

cat <<'EOF' >"$WORK/CaseExistsLegit/Proof.lean"
import ModA.Funs
import UPProtocol.Spec.Basics.Core
def matchesSpec (n r : Nat) : Prop :=
  ModA.double n = Except.ok r ∧ r = UPProtocol.Spec.Basics.Core.specDouble n
theorem legit_exists_pred (n : Nat) : Exists (matchesSpec n) := ⟨n + n, rfl, rfl⟩
theorem pair_ok (n : Nat) :
    ∃ r, ModA.pairDouble n = Except.ok r ∧ r.1 = UPProtocol.Spec.Basics.Core.specDouble n :=
  ⟨(n + n, n), rfl, rfl⟩
EOF

cat <<'EOF' >"$WORK/CaseWpRealPost/Proof.lean"
import Aeneas.Std.WP
import ModA.Funs
import UPProtocol.Spec.Basics.Core
def realPost (n r : Nat) : Prop := r = UPProtocol.Spec.Basics.Core.specDouble n
theorem wp_real_bridge (n : Nat) :
    Aeneas.Std.WP.spec (ModA.double n) (realPost n) := ⟨n + n, rfl, rfl⟩
theorem wp_pair_bridge (n : Nat) :
    Aeneas.Std.WP.spec (ModA.pairDouble n)
      (Aeneas.Std.WP.uncurry' fun a b => a = UPProtocol.Spec.Basics.Core.specDouble n ∧ b = n) :=
  ⟨(n + n, n), rfl, rfl, rfl⟩
EOF

cat <<'EOF' >"$WORK/CaseWpFakePost/Proof.lean"
import Aeneas.Std.WP
import ModA.Funs
import UPProtocol.Spec.Basics.Core
def fakePost (_specArg _res : Nat) : Prop := True
theorem wp_fake_bridge (n : Nat) :
    Aeneas.Std.WP.spec (ModA.double n) (fakePost (UPProtocol.Spec.Basics.Core.specDouble n)) :=
  ⟨n + n, rfl, trivial⟩
EOF

cat <<'EOF' >"$WORK/CaseWpConstTrue/Proof.lean"
import Aeneas.Std.WP
import ModA.Funs
import UPProtocol.Spec.Basics.Core
theorem wp_const_true (n : Nat) :
    Aeneas.Std.WP.spec (ModA.double n) (Function.const Nat True) :=
  ⟨n + n, rfl, trivial⟩
EOF

cat <<'EOF' >"$WORK/CaseWpHaveTrue/Proof.lean"
import Aeneas.Std.WP
import ModA.Funs
import UPProtocol.Spec.Basics.Core
theorem wp_have_true (n : Nat) :
    ∃ r, ModA.double n = Except.ok r ∧ r = UPProtocol.Spec.Basics.Core.specDouble n := by
  have hwp : Aeneas.Std.WP.spec (ModA.double n) (fun _ => True) := ⟨n + n, rfl, trivial⟩
  let _ := hwp
  exact ⟨n + n, rfl, rfl⟩
theorem wp_pair_ok (n : Nat) :
    ∃ r, ModA.pairDouble n = Except.ok r ∧ r.1 = UPProtocol.Spec.Basics.Core.specDouble n :=
  ⟨(n + n, n), rfl, rfl⟩
EOF

cat <<'EOF' >"$WORK/CaseWpPrivateTrue/Proof.lean"
import Aeneas.Std.WP
import ModA.Funs
import UPProtocol.Spec.Basics.Core
private theorem wp_priv_true (n : Nat) :
    Aeneas.Std.WP.spec (ModA.double n) (fun _ => True) := ⟨n + n, rfl, trivial⟩
theorem wp_pub_bridge (n : Nat) :
    ∃ r, ModA.double n = Except.ok r ∧ r = UPProtocol.Spec.Basics.Core.specDouble n := by
  let _ := wp_priv_true n
  exact ⟨n + n, rfl, rfl⟩
theorem wp_pair_ok (n : Nat) :
    ∃ r, ModA.pairDouble n = Except.ok r ∧ r.1 = UPProtocol.Spec.Basics.Core.specDouble n :=
  ⟨(n + n, n), rfl, rfl⟩
EOF

cat <<'EOF' >"$WORK/CaseWpConjTrue/Proof.lean"
import Aeneas.Std.WP
import ModA.Funs
import UPProtocol.Spec.Basics.Core
theorem wp_conj_true (n : Nat) :
    (∃ r, ModA.double n = Except.ok r ∧ r = UPProtocol.Spec.Basics.Core.specDouble n) ∧
    Aeneas.Std.WP.spec (ModA.double n) (fun _ => True) :=
  ⟨⟨n + n, rfl, rfl⟩, ⟨n + n, rfl, trivial⟩⟩
EOF

cat <<'EOF' >"$WORK/CaseWpUncurryTrue/Proof.lean"
import Aeneas.Std.WP
import ModA.Funs
import UPProtocol.Spec.Basics.Core
theorem wp_uncurry_true (n : Nat) :
    Aeneas.Std.WP.spec (ModA.pairDouble n) (Aeneas.Std.WP.uncurry' fun _ _ => True) :=
  ⟨(n + n, n), rfl, trivial⟩
EOF

cat <<'EOF' >"$WORK/CaseWpNonempty/Proof.lean"
import Aeneas.Std.WP
import ModA.Funs
import UPProtocol.Spec.Basics.Core
theorem wp_nonempty (n : Nat) :
    Aeneas.Std.WP.spec (ModA.double n) (fun _ => Nonempty Nat) :=
  ⟨n + n, rfl, ⟨0⟩⟩
EOF

cat <<'EOF' >"$WORK/CaseWpSubtype/Proof.lean"
import Aeneas.Std.WP
import ModA.Funs
import UPProtocol.Spec.Basics.Core
theorem wp_subtype (n : Nat) :
    Aeneas.Std.WP.spec (ModA.double n) (fun _ => Nonempty { x : Nat // True }) :=
  ⟨n + n, rfl, ⟨⟨0, trivial⟩⟩⟩
EOF

cat <<'EOF' >"$WORK/CaseWpNotFalse/Proof.lean"
import Aeneas.Std.WP
import ModA.Funs
import UPProtocol.Spec.Basics.Core
theorem wp_not_false (n : Nat) :
    Aeneas.Std.WP.spec (ModA.double n) (fun _ => ¬ False) :=
  ⟨n + n, rfl, id⟩
EOF

cat <<'EOF' >"$WORK/CaseWpEm/Proof.lean"
import Aeneas.Std.WP
import ModA.Funs
import UPProtocol.Spec.Basics.Core
theorem wp_em (n : Nat) :
    Aeneas.Std.WP.spec (ModA.double n) (fun r => r = 0 ∨ r ≠ 0) :=
  ⟨n + n, rfl, Classical.em _⟩
EOF

cat <<'EOF' >"$WORK/CaseWpFalseImp/Proof.lean"
import Aeneas.Std.WP
import ModA.Funs
import UPProtocol.Spec.Basics.Core
theorem wp_false_imp (n : Nat) :
    Aeneas.Std.WP.spec (ModA.double n) (fun _ => False → 0 = 1) :=
  ⟨n + n, rfl, False.elim⟩
EOF

cat <<'EOF' >"$WORK/CaseBelowBypass/Proof.lean"
import Aeneas.Std.WP
import ModA.Funs
import UPProtocol.Spec.Basics.Core
theorem below_bypass (n : Nat) :
    Aeneas.Std.WP.spec (ModA.double n) (fun _ => True) := ⟨n + n, rfl, trivial⟩
theorem eq_1 (n : Nat) :
    Aeneas.Std.WP.spec (ModA.pairDouble n) (fun _ => True) := ⟨(n + n, n), rfl, trivial⟩
EOF

cat <<'EOF' >"$WORK/CaseNonWpRefl/Proof.lean"
import ModA.Funs
import UPProtocol.Spec.Basics.Core
theorem bad_refl (n : Nat) :
    ModA.double n = ModA.double n ∧
    UPProtocol.Spec.Basics.Core.specDouble n = UPProtocol.Spec.Basics.Core.specDouble n := ⟨rfl, rfl⟩
EOF

cat <<'EOF' >"$WORK/CaseNonWpIsOk/Proof.lean"
import ModA.Funs
import UPProtocol.Spec.Basics.Core
theorem bad_isok (n : Nat) : (ModA.double n).isOk = true := rfl
EOF

cat <<'EOF' >"$WORK/CaseNonWpAbsurdHyp/Proof.lean"
import ModA.Funs
import UPProtocol.Spec.Basics.Core
theorem bad_absurd (n : Nat) (h : False) :
    ∃ r, ModA.double n = Except.ok r ∧ r = UPProtocol.Spec.Basics.Core.specDouble n := h.elim
EOF

cat <<'EOF' >"$WORK/CaseNonWpEm/Proof.lean"
import ModA.Funs
import UPProtocol.Spec.Basics.Core
theorem bad_em (n : Nat) :
    ModA.double n = Except.ok (UPProtocol.Spec.Basics.Core.specDouble n) ∨
    ModA.double n ≠ Except.ok (UPProtocol.Spec.Basics.Core.specDouble n) := Classical.em _
EOF

cat <<'EOF' >"$WORK/CaseNonWpOkTrue/Proof.lean"
import ModA.Funs
import UPProtocol.Spec.Basics.Core
theorem bad_ok_true (n : Nat) :
    ∃ r, ModA.double n = Except.ok r ∧ True := ⟨n + n, rfl, trivial⟩
EOF

cat <<'EOF' >"$WORK/CaseFunsExt/Proof.lean"
import ModA.Funs
import ModExt.FunsExternal
import UPProtocol.Spec.Basics.Core
theorem double_bridge (n : Nat) :
    ∃ r, ModA.double n = Except.ok r ∧ r = UPProtocol.Spec.Basics.Core.specDouble n := ⟨n + n, rfl, rfl⟩
theorem pair_bridge (n : Nat) :
    ∃ r, ModA.pairDouble n = Except.ok r ∧ r.1 = UPProtocol.Spec.Basics.Core.specDouble n :=
  ⟨(n + n, n), rfl, rfl⟩
EOF

cat <<'EOF' >"$WORK/CaseZeroGenDefs/Proof.lean"
import UPProtocol.Spec.Basics.Core
theorem spec_only (n : Nat) : UPProtocol.Spec.Basics.Core.specDouble n = n + n := rfl
EOF

cat <<'EOF' >"$WORK/CaseSorry/Proof.lean"
import ModA.Funs
import UPProtocol.Spec.Basics.Core
theorem double_sorry (n : Nat) :
    ∃ r, ModA.double n = Except.ok r ∧ r = UPProtocol.Spec.Basics.Core.specDouble n := by sorry
theorem pair_bridge (n : Nat) :
    ∃ r, ModA.pairDouble n = Except.ok r ∧ r.1 = UPProtocol.Spec.Basics.Core.specDouble n :=
  ⟨(n + n, n), rfl, rfl⟩
EOF

cat <<'EOF' >"$WORK/CaseCustomAxiom/Proof.lean"
import ModA.Funs
import UPProtocol.Spec.Basics.Core
axiom sneakyAxiom : ∀ n, ∃ r, ModA.double n = Except.ok r ∧ r = UPProtocol.Spec.Basics.Core.specDouble n
theorem double_ax (n : Nat) :
    ∃ r, ModA.double n = Except.ok r ∧ r = UPProtocol.Spec.Basics.Core.specDouble n := sneakyAxiom n
theorem pair_bridge (n : Nat) :
    ∃ r, ModA.pairDouble n = Except.ok r ∧ r.1 = UPProtocol.Spec.Basics.Core.specDouble n :=
  ⟨(n + n, n), rfl, rfl⟩
EOF

cat <<'EOF' >"$WORK/CaseNativeDecide/Proof.lean"
import ModA.Funs
import UPProtocol.Spec.Basics.Core
theorem native_check : UPProtocol.Spec.Basics.Core.specDouble 2 = 4 := by native_decide
theorem double_bridge (n : Nat) :
    ∃ r, ModA.double n = Except.ok r ∧ r = UPProtocol.Spec.Basics.Core.specDouble n := ⟨n + n, rfl, rfl⟩
theorem pair_bridge (n : Nat) :
    ∃ r, ModA.pairDouble n = Except.ok r ∧ r.1 = UPProtocol.Spec.Basics.Core.specDouble n :=
  ⟨(n + n, n), rfl, rfl⟩
EOF

cat <<'EOF' >"$WORK/CaseOpaque/Proof.lean"
import ModA.Funs
import UPProtocol.Spec.Basics.Core
opaque badOpaque : Nat := 1
theorem double_bridge (n : Nat) :
    ∃ r, ModA.double n = Except.ok r ∧ r = UPProtocol.Spec.Basics.Core.specDouble n := ⟨n + n, rfl, rfl⟩
theorem pair_bridge (n : Nat) :
    ∃ r, ModA.pairDouble n = Except.ok r ∧ r.1 = UPProtocol.Spec.Basics.Core.specDouble n :=
  ⟨(n + n, n), rfl, rfl⟩
EOF

cat <<'EOF' >"$WORK/CasePartial/Proof.lean"
import ModA.Funs
import UPProtocol.Spec.Basics.Core
partial def badPartial (n : Nat) : Nat := badPartial n
theorem double_bridge (n : Nat) :
    ∃ r, ModA.double n = Except.ok r ∧ r = UPProtocol.Spec.Basics.Core.specDouble n := ⟨n + n, rfl, rfl⟩
theorem pair_bridge (n : Nat) :
    ∃ r, ModA.pairDouble n = Except.ok r ∧ r.1 = UPProtocol.Spec.Basics.Core.specDouble n :=
  ⟨(n + n, n), rfl, rfl⟩
EOF

cat <<'EOF' >"$WORK/CaseUnsafe/Proof.lean"
import ModA.Funs
import UPProtocol.Spec.Basics.Core
unsafe def badUnsafe (n : Nat) : Nat := n
theorem double_bridge (n : Nat) :
    ∃ r, ModA.double n = Except.ok r ∧ r = UPProtocol.Spec.Basics.Core.specDouble n := ⟨n + n, rfl, rfl⟩
theorem pair_bridge (n : Nat) :
    ∃ r, ModA.pairDouble n = Except.ok r ∧ r.1 = UPProtocol.Spec.Basics.Core.specDouble n :=
  ⟨(n + n, n), rfl, rfl⟩
EOF

cat <<'EOF' >"$WORK/CaseExportAttr/Proof.lean"
import ModA.Funs
import UPProtocol.Spec.Basics.Core
@[export ulc_bad_export] def badExported (n : Nat) : Nat := n
theorem double_bridge (n : Nat) :
    ∃ r, ModA.double n = Except.ok r ∧ r = UPProtocol.Spec.Basics.Core.specDouble n := ⟨n + n, rfl, rfl⟩
theorem pair_bridge (n : Nat) :
    ∃ r, ModA.pairDouble n = Except.ok r ∧ r.1 = UPProtocol.Spec.Basics.Core.specDouble n :=
  ⟨(n + n, n), rfl, rfl⟩
EOF

cat <<'EOF' >"$WORK/CaseImplBy/Proof.lean"
import ModA.Funs
import UPProtocol.Spec.Basics.Core
def badImplTarget (n : Nat) : Nat := n + 1
@[implemented_by badImplTarget] def badImplBase (n : Nat) : Nat := n
theorem double_bridge (n : Nat) :
    ∃ r, ModA.double n = Except.ok r ∧ r = UPProtocol.Spec.Basics.Core.specDouble n := ⟨n + n, rfl, rfl⟩
theorem pair_bridge (n : Nat) :
    ∃ r, ModA.pairDouble n = Except.ok r ∧ r.1 = UPProtocol.Spec.Basics.Core.specDouble n :=
  ⟨(n + n, n), rfl, rfl⟩
EOF

cat <<'EOF' >"$WORK/CaseCsimp/Proof.lean"
import ModA.Funs
import UPProtocol.Spec.Basics.Core
def csimpA (n : Nat) : Nat := n + 1
def csimpB (n : Nat) : Nat := 1 + n
@[csimp] theorem csimp_bad : @csimpA = @csimpB := funext fun n => Nat.add_comm n 1
theorem double_bridge (n : Nat) :
    ∃ r, ModA.double n = Except.ok r ∧ r = UPProtocol.Spec.Basics.Core.specDouble n := ⟨n + n, rfl, rfl⟩
theorem pair_bridge (n : Nat) :
    ∃ r, ModA.pairDouble n = Except.ok r ∧ r.1 = UPProtocol.Spec.Basics.Core.specDouble n :=
  ⟨(n + n, n), rfl, rfl⟩
EOF

if ! (cd "$WORK" && lake --no-cache build) >"$WORK/lake.log" 2>&1; then
  printf 'FAIL [setup]: lake build of ephemeral fixtures failed:\n' >&2
  cat "$WORK/lake.log" >&2
  exit 1
fi

# Separate poisoned-spec project to verify `--spec` takes precedence over `--project`.
POISON="$WORK/poison-proj"
mkdir -p "$POISON/UPProtocol/Spec/Basics"
cp "$ULC_DIR/lean-toolchain" "$POISON/lean-toolchain"
cat <<'EOF' >"$POISON/lakefile.toml"
name = "poison-proj"
version = "0.1.0"
defaultTargets = ["UPProtocol"]
[[lean_lib]]
name = "UPProtocol"
roots = ["UPProtocol.Spec.Basics.HelperOkTarget"]
EOF
cat <<'EOF' >"$POISON/UPProtocol/Spec/Basics/HelperOkTarget.lean"
namespace UPProtocol.Spec.Basics.HelperOkTarget
axiom poisonedSpecAx : Nat
noncomputable def okTarget : Nat := poisonedSpecAx
end UPProtocol.Spec.Basics.HelperOkTarget
EOF
if ! (cd "$POISON" && lake --no-cache build) >"$POISON/lake.log" 2>&1; then
  printf 'FAIL [setup-poison]: lake build of poison fixture failed:\n' >&2
  cat "$POISON/lake.log" >&2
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
check_fail "wire_moved_path" CaseWireMovedPath.Proof \
  "WIRE_NEUTRALITY_VIOLATION" "UPProtocol.Spec.L1.Wires.MovedProto"
check_pass "wire_moved_path_non_neutral_ok" CaseWireMovedPath.Proof --non-neutral
check_fail "wire_moved_ns" CaseWireMovedNs.Proof \
  "WIRE_NEUTRALITY_VIOLATION" "UPProtocol.Spec.Safety.NativeProtection"
check_pass "wire_moved_ns_non_neutral_ok" CaseWireMovedNs.Proof --non-neutral
check_fail "wire_unclassified_up_mod" CaseWireUnclassified.Proof \
  "WIRE_NEUTRALITY_VIOLATION" "UPProtocol.Spec.AltDomain.OpaqueCodec"
check_pass "wire_gen_helper_non_neutral_ok" CaseWireGenHelperUser.Proof --non-neutral
if out="$("$ULC" proofs CaseWireGenHelperUser.Proof --olean-dir "$OLEAN_DIR" --json 2>&1)"; then
  FAIL=$((FAIL + 1))
  printf 'FAIL [wire_gen_helper_no_sibling_blame]: expected FAIL, got PASS:\n%s\n' "$out" >&2
elif grep -Fq -- '"ok":false' <<<"$out" \
    && grep -Fq -- 'CaseWireGenHelper.Proof -> UPProtocol.Spec.Profile.Wires.Native' <<<"$out" \
    && ! grep -Fq -- 'CaseWireGenHelperUser.Proof -> CaseWireGenHelper.Proof' <<<"$out"; then
  PASS=$((PASS + 1))
  printf 'PASS [wire_gen_helper_no_sibling_blame]: generated wire helpers exempted without blaming proof sibling\n'
else
  FAIL=$((FAIL + 1))
  printf 'FAIL [wire_gen_helper_no_sibling_blame]: unexpected JSON output:\n%s\n' "$out" >&2
fi
check_pass "exists_pred_ok" CaseExistsLegit.Proof
check_pass "wp_real_post_ok" CaseWpRealPost.Proof
check_fail "wp_fake_post" CaseWpFakePost.Proof "TRIVIAL_WP_POSTCONDITION" "UNREFERENCED_GEN_DEF"
check_fail "wp_const_true" CaseWpConstTrue.Proof "TRIVIAL_WP_POSTCONDITION" "UNREFERENCED_GEN_DEF"
check_fail "wp_have_true" CaseWpHaveTrue.Proof "TRIVIAL_WP_POSTCONDITION" "wp_have_true"
check_fail "wp_private_true" CaseWpPrivateTrue.Proof "TRIVIAL_WP_POSTCONDITION" "wp_priv_true"
check_fail "wp_conj_true" CaseWpConjTrue.Proof "TRIVIAL_WP_POSTCONDITION" "wp_conj_true"
check_fail "wp_uncurry_true" CaseWpUncurryTrue.Proof "TRIVIAL_WP_POSTCONDITION" "wp_uncurry_true"
check_fail "wp_nonempty" CaseWpNonempty.Proof "TRIVIAL_WP_POSTCONDITION" "wp_nonempty"
check_fail "wp_subtype" CaseWpSubtype.Proof "TRIVIAL_WP_POSTCONDITION" "wp_subtype"
check_fail "wp_not_false" CaseWpNotFalse.Proof "TRIVIAL_WP_POSTCONDITION" "wp_not_false"
check_fail "wp_em" CaseWpEm.Proof "TRIVIAL_WP_POSTCONDITION" "wp_em"
check_fail "wp_false_imp" CaseWpFalseImp.Proof "TRIVIAL_WP_POSTCONDITION" "wp_false_imp"
check_fail "below_eq_bypass" CaseBelowBypass.Proof "TRIVIAL_WP_POSTCONDITION" "below_bypass" "eq_1"
check_fail "non_wp_refl" CaseNonWpRefl.Proof "VACUOUS_TRIVIAL_THEOREM" "bad_refl"
check_fail "non_wp_isok" CaseNonWpIsOk.Proof "ERROR_DISCARD_THEOREM" "bad_isok"
check_fail "non_wp_absurd_hyp" CaseNonWpAbsurdHyp.Proof "VACUOUS_ABSURD_HYP" "bad_absurd"
check_fail "non_wp_em" CaseNonWpEm.Proof "VACUOUS_TRIVIAL_THEOREM" "bad_em"
check_fail "non_wp_ok_true" CaseNonWpOkTrue.Proof "VACUOUS_TRIVIAL_THEOREM" "bad_ok_true"
check_fail "funs_external_uncovered" CaseFunsExt.Proof "UNREFERENCED_GEN_DEF" "ModExt.extOp"
check_fail "zero_gen_defs" CaseZeroGenDefs.Proof "GEN_FUNS_EMPTY"
check_fail "kernel_sorry" CaseSorry.Proof "TRANSITIVE_UNPERMITTED_AXIOM" "sorryAx"
check_fail "kernel_custom_axiom" CaseCustomAxiom.Proof "UNPERMITTED_AXIOM" "sneakyAxiom"
check_fail "kernel_native_decide" CaseNativeDecide.Proof "UNPERMITTED_AXIOM" "native_decide"
check_fail "kernel_opaque" CaseOpaque.Proof "FORBIDDEN_OPAQUE" "badOpaque"
check_fail "kernel_partial" CasePartial.Proof "FORBIDDEN_PARTIAL_DEF" "badPartial"
check_fail "kernel_unsafe" CaseUnsafe.Proof "FORBIDDEN_UNSAFE_DEF" "badUnsafe"
check_fail "kernel_export_attr" CaseExportAttr.Proof "FORBIDDEN_COMPILER_EXT" "Lean.exportAttr"
check_fail "kernel_impl_by" CaseImplBy.Proof "FORBIDDEN_IMPLEMENTED_BY"
check_fail "kernel_csimp" CaseCsimp.Proof "FORBIDDEN_COMPILER_EXT" "Lean.Compiler.CSimp.ext"

ULC_MODE=spec-audit check_fail "spec_noncomp" UPProtocol.Spec.Prelude.SeedNoncomp \
  "SPEC_NONCOMPUTABLE" "SPEC_CLASSICAL_CHOICE"
ULC_MODE=spec-audit check_fail "spec_bad_opaque" UPProtocol.Spec.Prelude.BadOpaque \
  "FORBIDDEN_OPAQUE" "SPEC_NONEXECUTABLE_DECL"
ULC_MODE=spec-audit check_fail "spec_bad_partial" UPProtocol.Spec.Prelude.BadPartial \
  "FORBIDDEN_PARTIAL_DEF" "SPEC_NONEXECUTABLE_DECL"
ULC_MODE=spec-audit check_fail "spec_bad_axiom" UPProtocol.Spec.Prelude.BadAxiom \
  "UNPERMITTED_AXIOM" "SPEC_NONEXECUTABLE_DECL"
ULC_MODE=spec-audit check_fail "spec_thm_sorry" UPProtocol.Thm.Safety.BadSorry \
  "TRANSITIVE_UNPERMITTED_AXIOM" "sorryAx"
ULC_MODE=spec-audit check_fail "spec_thm_vacuous" UPProtocol.Thm.Safety.BadVacuous \
  "VACUOUS_TRIVIAL_THEOREM" "VACUOUS_ABSURD_HYP" "vac_true" "vac_absurd" "vac_em"
ULC_MODE=spec-audit check_fail "spec_wire_leak" UPProtocol.Spec.Safety.WireLeak \
  "LAYERING_WIRE_IN_NEUTRAL" "UPProtocol.Spec.Wires.Protobuf"
ULC_MODE=spec-audit check_fail "spec_e2e_leak" UPProtocol.Spec.Safety.E2ELeak \
  "LAYERING_WIRE_IN_NEUTRAL" "UPProtocol.Spec.Wires.E2E"
ULC_MODE=spec-audit check_fail "spec_moved_wire_path_leak" UPProtocol.Spec.Safety.MovedWirePathLeak \
  "LAYERING_WIRE_IN_NEUTRAL" "UPProtocol.Spec.L1.Wires.MovedProto"
ULC_MODE=spec-audit check_fail "spec_moved_wire_ns_leak" UPProtocol.Spec.Safety.MovedWireNsLeak \
  "LAYERING_WIRE_IN_NEUTRAL" "UPProtocol.Spec.Safety.NativeProtection"
ULC_MODE=spec-audit check_fail "spec_moved_wire_collision_alone" UPProtocol.Spec.Safety.MovedWireNsCollisionLeak \
  "LAYERING_WIRE_IN_NEUTRAL" "UPProtocol.Spec.Safety.NativeProtectionCollision"
if out="$("$ULC" spec-audit UPProtocol.Spec.Safety.MovedWireNsCollisionLeak UPProtocol.Spec.Profile.Wires.Native --olean-dir "$OLEAN_DIR" --json 2>&1)"; then
  FAIL=$((FAIL + 1))
  printf 'FAIL [spec_moved_wire_collision_with_native_root]: expected FAIL, got PASS:\n%s\n' "$out" >&2
elif grep -Fq -- '"ok":false' <<<"$out" \
    && grep -Fq -- 'LAYERING_WIRE_IN_NEUTRAL(UPProtocol.Spec.Safety.MovedWireNsCollisionLeak -> UPProtocol.Spec.Safety.NativeProtectionCollision)' <<<"$out" \
    && grep -Fq -- 'LAYERING_WIRE_IN_NEUTRAL(UPProtocol.Spec.Safety.NativeProtectionCollision: neutral module declares concrete wire definitions)' <<<"$out"; then
  PASS=$((PASS + 1))
  printf 'PASS [spec_moved_wire_collision_with_native_root]: foreign prefix owner in unimported root did not mask wire violation\n'
else
  FAIL=$((FAIL + 1))
  printf 'FAIL [spec_moved_wire_collision_with_native_root]: unexpected JSON output:\n%s\n' "$out" >&2
fi
if out="$("$ULC" spec-audit UPProtocol.Spec.Safety.NativeProtectionAuxCollision UPProtocol.Spec.Profile.Wires.Native --olean-dir "$OLEAN_DIR" --json 2>&1)"; then
  FAIL=$((FAIL + 1))
  printf 'FAIL [spec_moved_wire_aux_collision_with_native_root]: expected FAIL, got PASS:\n%s\n' "$out" >&2
elif grep -Fq -- '"ok":false' <<<"$out" \
    && grep -Fq -- 'LAYERING_WIRE_IN_NEUTRAL(UPProtocol.Spec.Safety.NativeProtectionAuxCollision: neutral module declares concrete wire definitions)' <<<"$out"; then
  PASS=$((PASS + 1))
  printf 'PASS [spec_moved_wire_aux_collision_with_native_root]: unimported foreign parent did not trigger aux exemption\n'
else
  FAIL=$((FAIL + 1))
  printf 'FAIL [spec_moved_wire_aux_collision_with_native_root]: unexpected JSON output:\n%s\n' "$out" >&2
fi
ULC_MODE=spec-audit check_pass "spec_neutral_ok" UPProtocol.Spec.Safety.NeutralOk
ULC_MODE=spec-audit check_pass "spec_neutral_gen_helper_ok" UPProtocol.Spec.Safety.NeutralGenHelper
ULC_MODE=spec-audit check_pass "spec_thm_native_gen_helper_ok" UPProtocol.Thm.Profile.Wires.Native
ULC_MODE=spec-audit check_fail "spec_protocol_dir_l2_to_l3" UPProtocol.Spec.Execution.Rpc \
  "PROTOCOL_DIRECTION" "UPProtocol.Spec.Execution.Rpc -> UPProtocol.Spec.Execution.Twin"
ULC_MODE=spec-audit check_fail "spec_protocol_dir_basics_to_l2" UPProtocol.Spec.Execution.Wire \
  "PROTOCOL_DIRECTION" "UPProtocol.Spec.Execution.Wire -> UPProtocol.Spec.Execution.Carrier"
ULC_MODE=spec-audit check_fail "spec_protocol_dir_basics_to_l1" UPProtocol.Spec.Basics.CrossLayerL1 \
  "PROTOCOL_DIRECTION" "UPProtocol.Spec.Basics.CrossLayerL1 -> UPProtocol.Spec.Transport.Message"
ULC_MODE=spec-audit check_fail "spec_missing_protocol_owner" UPProtocol.Spec.Execution.Unassigned \
  "MISSING_PROTOCOL_OWNER" "UPProtocol.Spec.Execution.Unassigned"
ULC_MODE=spec-audit check_pass "spec_protocol_dir_l3_to_l2_ok" UPProtocol.Spec.Execution.Discovery
ULC_MODE=spec-audit check_fail "spec_isolated_root_opaque" IsolatedSafety.Isolation \
  "FORBIDDEN_OPAQUE" "plantedIsoOpaque" "SPEC_NONEXECUTABLE_DECL" "UNCLASSIFIED_UP_MODULE"
if out="$("$ULC" spec-audit IsolatedSafety.Isolation --olean-dir "$OLEAN_DIR" --json 2>&1)"; then
  FAIL=$((FAIL + 1))
  printf 'FAIL [spec_isolated_root_json]: expected FAIL, got PASS:\n%s\n' "$out" >&2
elif grep -Fq -- '"ok":false' <<<"$out" \
    && grep -Fq -- '"modules_checked":2' <<<"$out" \
    && grep -Fq -- '"IsolatedSafety.Isolation"' <<<"$out" \
    && grep -Fq -- 'FORBIDDEN_OPAQUE(IsolatedSafety.Isolation: IsolatedSafety.Isolation.plantedIsoOpaque)' <<<"$out"; then
  PASS=$((PASS + 1))
  printf 'PASS [spec_isolated_root_json]: requested non-UPProtocol root audited and opaque rejected\n'
else
  FAIL=$((FAIL + 1))
  printf 'FAIL [spec_isolated_root_json]: unexpected JSON output:\n%s\n' "$out" >&2
fi
ULC_MODE=spec-audit check_fail "spec_ci_leak" UPProtocol.Spec.Basics.IndirectCi \
  "LAYERING_CI_LEAK" "UPProtocol.Spec.Basics.IndirectCi -> Shared -> UPProtocolCI.TestData"
ULC_MODE=spec-audit check_pass "spec_shared_clean" UPProtocol.Spec.Basics.IndirectClean
ULC_MODE=spec-audit check_fail "spec_helper_layer_leak" UPProtocol.Spec.Basics.HelperLeak \
  "LAYERING_ROLE_VIOLATION" "LAYERING_RANK_VIOLATION" \
  "UPProtocol.Spec.Basics.HelperLeak -> HelperBridge ->* UPProtocol.Thm.Safety.Target"
ULC_MODE=spec-audit check_pass "spec_helper_layer_ok" UPProtocol.Spec.Basics.HelperClean

# Verify `--spec` takes precedence over `--project` even when `--project` appears first.
if out="$("$ULC" spec-audit UPProtocol.Spec.Basics.HelperOkTarget --project "$POISON" --spec "$WORK" 2>&1)"; then
  PASS=$((PASS + 1))
  printf 'PASS [spec_precedence_over_project]: %s\n' "$out"
else
  FAIL=$((FAIL + 1))
  printf 'FAIL [spec_precedence_over_project]: --project shadowed --spec:\n%s\n' "$out" >&2
fi
if out="$("$ULC" spec-audit UPProtocol.Spec.Basics.HelperOkTarget --project "$POISON" 2>&1)"; then
  FAIL=$((FAIL + 1))
  printf 'FAIL [poison_spec_rejected]: expected poisoned spec failure, got PASS:\n%s\n' "$out" >&2
elif grep -Fq -- "UNPERMITTED_AXIOM" <<<"$out"; then
  PASS=$((PASS + 1))
  printf 'PASS [poison_spec_rejected]: poisoned spec rejected without clean --spec\n'
else
  FAIL=$((FAIL + 1))
  printf 'FAIL [poison_spec_rejected]: unexpected error:\n%s\n' "$out" >&2
fi

# Verify that adding an out-of-defaultTargets auxiliary `[[lean_exe]]` outside
# `UPProtocol.*` passes `up-lean-check spec-audit --project` untouched, while importing
# that external tool back into `UPProtocol.Spec.*` is still rejected fail-closed.
AUX_EXE_PROJ="$WORK/aux-exe-proj"
mkdir -p "$AUX_EXE_PROJ/UPProtocol/Spec/Basics"
cp "$ULC_DIR/lean-toolchain" "$AUX_EXE_PROJ/lean-toolchain"
cat <<'EOF' >"$AUX_EXE_PROJ/lakefile.toml"
name = "aux-exe-proj"
version = "0.1.0"
defaultTargets = ["UPProtocol"]
[[lean_lib]]
name = "UPProtocol"
roots = ["UPProtocol.Spec.Basics.Core"]
[[lean_exe]]
name = "aux-exe"
root = "AuxExe"
EOF
cat <<'EOF' >"$AUX_EXE_PROJ/UPProtocol/Spec/Basics/Core.lean"
namespace UPProtocol.Spec.Basics.Core
def evalDouble (n : Nat) : Nat := n + n
end UPProtocol.Spec.Basics.Core
EOF
cat <<'EOF' >"$AUX_EXE_PROJ/AuxExe.lean"
import UPProtocol.Spec.Basics.Core
partial def loopEval (n : Nat) : Nat :=
  if n == 0 then 0 else UPProtocol.Spec.Basics.Core.evalDouble n
def main : IO Unit :=
  IO.println (toString (loopEval 3))
EOF
if ! (cd "$AUX_EXE_PROJ" && lake --no-cache --wfail build && lake --no-cache --wfail build aux-exe) \
    >"$AUX_EXE_PROJ/lake.log" 2>&1; then
  printf 'FAIL [setup-aux-exe]: lake build of external-tool fixture failed:\n' >&2
  cat "$AUX_EXE_PROJ/lake.log" >&2
  exit 1
fi
if out="$("$ULC" spec-audit --project "$AUX_EXE_PROJ" --json 2>&1)"; then
  PASS=$((PASS + 1))
  printf 'PASS [spec_audit_with_external_aux_exe]: %s\n' "$out"
else
  FAIL=$((FAIL + 1))
  printf 'FAIL [spec_audit_with_external_aux_exe]: unexpected failure:\n%s\n' "$out" >&2
fi

AUX_EXE_LEAK="$WORK/aux-exe-leak"
mkdir -p "$AUX_EXE_LEAK/UPProtocol/Spec/Basics"
cp "$ULC_DIR/lean-toolchain" "$AUX_EXE_LEAK/lean-toolchain"
cat <<'EOF' >"$AUX_EXE_LEAK/lakefile.toml"
name = "aux-exe-leak"
version = "0.1.0"
defaultTargets = ["UPProtocol"]
[[lean_lib]]
name = "ExternalTool"
roots = ["ExternalTool"]
[[lean_lib]]
name = "UPProtocol"
roots = ["UPProtocol.Spec.Basics.Leak"]
EOF
cat <<'EOF' >"$AUX_EXE_LEAK/ExternalTool.lean"
partial def externalToolPartial (n : Nat) : Nat := externalToolPartial n
EOF
cat <<'EOF' >"$AUX_EXE_LEAK/UPProtocol/Spec/Basics/Leak.lean"
import ExternalTool
namespace UPProtocol.Spec.Basics.Leak
def leaked (n : Nat) : Nat := externalToolPartial n
end UPProtocol.Spec.Basics.Leak
EOF
if ! (cd "$AUX_EXE_LEAK" && lake --no-cache --wfail build) >"$AUX_EXE_LEAK/lake.log" 2>&1; then
  printf 'FAIL [setup-aux-exe-leak]: lake build failed:\n' >&2
  cat "$AUX_EXE_LEAK/lake.log" >&2
  exit 1
fi
if out="$("$ULC" spec-audit --project "$AUX_EXE_LEAK" 2>&1)"; then
  FAIL=$((FAIL + 1))
  printf 'FAIL [spec_audit_rejects_external_tool_back_import]: expected FAIL, got PASS:\n%s\n' "$out" >&2
elif grep -Fq -- "TRANSITIVE_FORBIDDEN_OPAQUE" <<<"$out" \
    && grep -Fq -- "SPEC_NONEXECUTABLE_DEP" <<<"$out"; then
  PASS=$((PASS + 1))
  printf 'PASS [spec_audit_rejects_external_tool_back_import]: rejected partial/opaque external-tool import into UPProtocol.Spec\n'
else
  FAIL=$((FAIL + 1))
  printf 'FAIL [spec_audit_rejects_external_tool_back_import]: unexpected error:\n%s\n' "$out" >&2
fi

# Verify minimal Nanoda CLI roots export + real leanexport | nanoda_bin replay.
ROOTS_FILE="$WORK/nanoda_roots.txt"
roots_out="$("$ULC" proofs CaseClean.Proof --olean-dir "$OLEAN_DIR" --emit-nanoda-roots --export-roots "$ROOTS_FILE" 2>&1)"
if grep -Fq -- "ROOTS_READY " <<<"$roots_out" && grep -Fq -- "double_bridge" "$ROOTS_FILE"; then
  PASS=$((PASS + 1))
  printf 'PASS [nanoda_roots_emit]: emitted minimal CLI roots\n'
else
  FAIL=$((FAIL + 1))
  printf 'FAIL [nanoda_roots_emit]: unexpected output:\n%s\n' "$roots_out" >&2
fi

LEAN_SYSROOT="$(lean --print-prefix)"
LEANEXPORT="$LEAN_SYSROOT/bin/leanexport"
NANODA_BIN="$LEAN_SYSROOT/bin/nanoda_bin"
if [ ! -x "$LEANEXPORT" ] || [ ! -x "$NANODA_BIN" ]; then
  FAIL=$((FAIL + 1))
  printf 'FAIL [nanoda_tools]: leanexport or nanoda_bin missing in %s/bin\n' "$LEAN_SYSROOT" >&2
else
  cat <<'EOF' >"$WORK/nanoda.json"
{
  "use_stdin": true,
  "permitted_axioms": ["propext", "Classical.choice", "Quot.sound"],
  "unpermitted_axiom_hard_error": true,
  "nat_extension": true,
  "string_extension": true,
  "num_threads": 2,
  "stack_size_bytes": 134217728,
  "print_success_message": false
}
EOF
  mapfile -t clean_roots <"$ROOTS_FILE"
  if LEAN_ABORT_ON_PANIC=1 LEAN_PATH="$OLEAN_DIR:$LEAN_SYSROOT/lib/lean" \
      "$LEANEXPORT" CaseClean.Proof -- "${clean_roots[@]}" >"$WORK/clean.ndjson" 2>"$WORK/exp.err" && \
     "$NANODA_BIN" "$WORK/nanoda.json" <"$WORK/clean.ndjson" >"$WORK/nan.out" 2>"$WORK/nan.err"; then
    PASS=$((PASS + 1))
    printf 'PASS [nanoda_replay_clean]: leanexport | nanoda_bin accepted CaseClean.Proof\n'
  else
    FAIL=$((FAIL + 1))
    printf 'FAIL [nanoda_replay_clean]: leanexport/nanoda_bin failed:\n%s\n%s\n' \
      "$(cat "$WORK/exp.err")" "$(cat "$WORK/nan.err")" >&2
  fi
  if (cd "$WORK" && lake check --from-export="$WORK/clean.ndjson" --paranoid) \
      >"$WORK/paranoid.out" 2>"$WORK/paranoid.err"; then
    PASS=$((PASS + 1))
    printf 'PASS [lake_check_paranoid_from_export]: sandboxed lake check --from-export --paranoid accepted CaseClean.Proof\n'
  else
    FAIL=$((FAIL + 1))
    printf 'FAIL [lake_check_paranoid_from_export]: lake check --from-export --paranoid failed:\n%s\n%s\n' \
      "$(cat "$WORK/paranoid.out")" "$(cat "$WORK/paranoid.err")" >&2
  fi
  if LEAN_ABORT_ON_PANIC=1 LEAN_PATH="$OLEAN_DIR:$LEAN_SYSROOT/lib/lean" \
      "$LEANEXPORT" CaseSorry.Proof -- double_sorry >"$WORK/sorry.ndjson" 2>"$WORK/exp_sorry.err" && \
     ! "$NANODA_BIN" "$WORK/nanoda.json" <"$WORK/sorry.ndjson" >"$WORK/nan_sorry.out" 2>"$WORK/nan_sorry.err"; then
    PASS=$((PASS + 1))
    printf 'PASS [nanoda_replay_sorry_rejected]: nanoda_bin rejected sorryAx with hard error\n'
  else
    FAIL=$((FAIL + 1))
    printf 'FAIL [nanoda_replay_sorry_rejected]: nanoda_bin failed to reject sorryAx\n' >&2
  fi
  # Verify LEAN_ABORT_ON_PANIC=1 makes leanexport fail non-zero on missing root names
  # (rather than exiting 0 with a silently dropped declaration) while restored valid roots pass.
  missing_rc=0
  if (
    ulimit -c 0
    rc=0
    LEAN_ABORT_ON_PANIC=1 LEAN_PATH="$OLEAN_DIR:$LEAN_SYSROOT/lib/lean" \
      "$LEANEXPORT" CaseClean.Proof -- nonexistent_missing_root \
      >"$WORK/missing.ndjson" 2>"$WORK/exp_missing.err" || rc=$?
    exit "$rc"
  ) 2>/dev/null; then
    missing_rc=0
  else
    missing_rc=$?
  fi
  mixed_rc=0
  if (
    ulimit -c 0
    rc=0
    LEAN_ABORT_ON_PANIC=1 LEAN_PATH="$OLEAN_DIR:$LEAN_SYSROOT/lib/lean" \
      "$LEANEXPORT" CaseClean.Proof -- "${clean_roots[@]}" nonexistent_missing_root \
      >"$WORK/missing_mixed.ndjson" 2>"$WORK/exp_missing_mixed.err" || rc=$?
    exit "$rc"
  ) 2>/dev/null; then
    mixed_rc=0
  else
    mixed_rc=$?
  fi
  if [ "$missing_rc" -ne 0 ] && [ "$mixed_rc" -ne 0 ] && \
     grep -Fq -- "not found in environment" "$WORK/exp_missing.err" && \
     grep -Fq -- "not found in environment" "$WORK/exp_missing_mixed.err" && \
     LEAN_ABORT_ON_PANIC=1 LEAN_PATH="$OLEAN_DIR:$LEAN_SYSROOT/lib/lean" \
       "$LEANEXPORT" CaseClean.Proof -- "${clean_roots[@]}" >"$WORK/restored.ndjson" 2>"$WORK/exp_restored.err" && \
     "$NANODA_BIN" "$WORK/nanoda.json" <"$WORK/restored.ndjson" >"$WORK/nan_restored.out" 2>"$WORK/nan_restored.err"; then
    PASS=$((PASS + 1))
    printf 'PASS [leanexport_missing_root_abort]: LEAN_ABORT_ON_PANIC=1 rejected missing roots (solo_rc=%d mixed_rc=%d) and accepted restored valid roots\n' \
      "$missing_rc" "$mixed_rc"
  else
    FAIL=$((FAIL + 1))
    printf 'FAIL [leanexport_missing_root_abort]: solo_rc=%d mixed_rc=%d\nmissing_err:\n%s\nmixed_err:\n%s\nrestored_err:\n%s\n%s\n' \
      "$missing_rc" "$mixed_rc" \
      "$(cat "$WORK/exp_missing.err" 2>/dev/null || true)" \
      "$(cat "$WORK/exp_missing_mixed.err" 2>/dev/null || true)" \
      "$(cat "$WORK/exp_restored.err" 2>/dev/null || true)" \
      "$(cat "$WORK/nan_restored.err" 2>/dev/null || true)" >&2
  fi
fi

printf 'Summary: %d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
