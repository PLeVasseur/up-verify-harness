#!/bin/bash
# Copyright (c) 2026 Contributors to the Eclipse uProtocol Project
# SPDX-License-Identifier: Apache-2.0
#
# Focused negative controls for the five shared checks and the orchestrator. Each planted defect
# must be rejected by the EXACT check that owns it, with a non-zero process exit, and each has a
# positive twin that passes, so a rejection cannot come from an unrelated failure. Every case writes
# fresh, uniquely named artifacts and fixture builds are asserted, so no stale file can satisfy one.
#
# Inputs (environment): UVH_BASE_REPO   clone containing up-verify-harness commit1 (default: this
#                                       harness if it is a Git checkout)
#                       UVH_TOOLCHAIN   up-rust-proven/.toolchain-cache (Charon/Aeneas)
#                       UVH_SPEC        read-only up-spec-lean4 checkout at registry/SPEC_PIN.json
# Run pinned: taskset -c 8,9 env LEAN_NUM_THREADS=2 CARGO_BUILD_JOBS=2 tests/run_negative_controls.sh
set -uo pipefail
H=$(cd "$(dirname "$0")/.." && pwd -P)
B=$H/bin
SCRATCH=$(mktemp -d "${TMPDIR:-/var/tmp}/uvh-nc.XXXXXXXX")
trap 'rm -rf "$SCRATCH"' EXIT
export PYTHONDONTWRITEBYTECODE=1 TMPDIR=$SCRATCH
RUSTC=$(rustup run stable rustc --print sysroot)/bin/rustc
SPEC=${UVH_SPEC:-/nonexistent}
PIN=$(python3 -IB -c "import json; print(json.load(open('$H/registry/SPEC_PIN.json'))['authoritative']['commit'])")
PASS=0 FAILN=0
ok() { PASS=$((PASS + 1)); echo "ok   $*"; }
bad() { FAILN=$((FAILN + 1)); echo "FAIL $*"; }
# run <name> <cmd...>: output in <name>.log, exit status in <name>.rc
run() { local n=$1; shift; rm -f "$n.json" "$n.log" "$n.rc"; "$@" > "$n.log" 2>&1; echo $? > "$n.rc"; }
# expect <label> <name> <check-id regex> <PASS|FAIL> [detail substring]: reads <name>.json and <name>.rc.
# FAIL also needs a non-zero exit; a whole-receipt PASS ('.*') needs exit 0.
expect() {
  if python3 -IB - "$2" "$3" "$4" "${5:-}" <<'PY'; then ok "$1"; else bad "$1"; fi
import json, re, sys
n, pat, want, sub = sys.argv[1:5]
try:
    r, rc = json.load(open(n + ".json")), int(open(n + ".rc").read())
except (OSError, ValueError) as exc:
    print(f"    no receipt/exit status for {n}: {exc}"); sys.exit(1)
hits = [c for c in r["checks"] if re.fullmatch(pat, c["id"])]
good = hits and all(c["status"] == want for c in hits) and (not sub or any(sub in json.dumps(c) for c in hits))
good = good and (rc != 0 if want == "FAIL" else (rc == 0 if pat == ".*" else True))
if not good:
    print(f"    expected {pat}={want} ({sub!r}) rc={rc}; got {[(c['id'], c['status'], c['detail'][:160]) for c in hits]}")
sys.exit(0 if good else 1)
PY
}
# expect_log <label> <name> <pass|fail> [log substring]: process status plus an exact log reason.
expect_log() {
  local rc; rc=$(cat "$2.rc" 2>/dev/null || echo missing)
  if [[ $3 == pass && $rc == 0 ]] || [[ $3 == fail && $rc != 0 && $rc != missing && -n ${4:-} ]] && grep -qF -- "${4:-}" "$2.log"; then
    ok "$1"; else bad "$1 (rc=$rc) $(tail -2 "$2.log" 2>/dev/null | tr '\n' ' ')"; fi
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
guard() { local n=$1; shift; run "$n" "$B/check-git-guard" "$@"; }
commit "feat: good"$'\n\n'"$NOGO"$'\n\n'"$SOB"
guard gg1 --repo g --repo-role up-verify-harness
expect_log "N2 fresh clone without remote.origin.gh-resolved is accepted (registry pin = C0 projection)" gg1 pass
git -C g config remote.origin.gh-resolved base
guard gg1b --repo g --repo-role up-verify-harness
expect_log "    remote.origin.gh-resolved=base is accepted" gg1b pass
git -C g config remote.origin.gh-resolved eclipse-uprotocol/up-verify-harness
guard gg1c --repo g --repo-role up-verify-harness
expect_log "R2-G1 remote.origin.gh-resolved=eclipse-uprotocol/... is rejected" gg1c fail "gh-resolved may only be remote.origin.gh-resolved=base"
git -C g config --unset remote.origin.gh-resolved
for parked in up-binding-core-rust up-gateway-rust up-transport-someip-rust; do
  guard "gg-$parked" --repo g --repo-role "$parked"
  expect_log "R2-G2 parked write-forbidden role $parked fails STOP-1" "gg-$parked" fail "STOP-1: $parked is a parked"
done
printf 'feat: x\n\n%s\n\n%s\n' "$NOGO" "$SOB" > m-ok
guard gm0 --commit-msg-file m-ok
expect_log "    an exact message passes --commit-msg-file" gm0 pass
printf 'feat: x\n\n%s\n\nSigned-off-by:  Pete LeVasseur <plevasseur@gmail.com>\n' "$NOGO" > m-dco2
guard gm1 --commit-msg-file m-dco2
expect_log "R2-G3 a non-matching DCO (two spaces after the colon) is rejected" gm1 fail "malformed sign-off"
printf 'feat: x\n\n%s\n\n%s\nSigned-off-by: Someone <a@b>\n' "$NOGO" "$SOB" > m-dco3
guard gm2 --commit-msg-file m-dco3
expect_log "    a foreign sign-off is rejected" gm2 fail "foreign or malformed sign-off"
printf 'feat: x\n\n%s\n\n%s\n\ntrailing text\n' "$NOGO" "$SOB" > m-dco4
guard gm3 --commit-msg-file m-dco4
expect_log "    a DCO that is not the last line is rejected" gm3 fail "must end with exactly one exact DCO"
printf 'feat: x\n\nPREPRODUCTION = NO-GO\nSILICON_QUALIFICATION = NO-GO\nASIL-B = NO-GO\n\n%s\n' "$SOB" > m-pre
guard gm4 --commit-msg-file m-pre
expect_log "R2-G4 near-match 'PREPRODUCTION = NO-GO' does not satisfy the exact disclosure" gm4 fail "lacks the exact disclosure line 'PRODUCTION = NO-GO'"
printf 'feat: x\n\n%s\nASIL-B: GO\n\n%s\n' "$NOGO" "$SOB" > m-go
guard gm5 --commit-msg-file m-go
expect_log "    a conflicting 'ASIL-B: GO' line is rejected" gm5 fail "is not one of the exact NO-GO disclosures"
printf 'feat: x\n\n%s\n\n%s\nco-authored-by: Someone <a@b>\n' "$NOGO" "$SOB" > msg
guard gg3 --commit-msg-file msg
expect_log "N1b Co-Authored-By in --commit-msg-file is rejected" gg3 fail "Co-Authored-By: trailer (forbidden)"
printf 'feat: x\n\nPRODUCTION = NO-GO\n\n%s\n' "$SOB" > msg2
guard gg4 --commit-msg-file msg2
expect_log "    missing NO-GO disclosure is rejected" gg4 fail "lacks the exact disclosure line 'ASIL-B = NO-GO'"
printf '{"readiness": {"PRODUCTION": "NO-GO", "SILICON_QUALIFICATION": "NO-GO", "ASIL-B": "NO-GO"}, "PRODUCT_QUALIFICATION_PASS": false}\n' > r-ok.json
sed 's/"ASIL-B": "NO-GO"/"ASIL-B": "GO"/' r-ok.json > r-go.json
sed 's/"PRODUCT_QUALIFICATION_PASS": false/"PRODUCT_QUALIFICATION_PASS": "true"/' r-ok.json > r-pq.json
guard gg6 --receipt-file r-ok.json
expect_log "    NO-GO receipt passes --receipt-file" gg6 pass
guard gg7 --receipt-file r-go.json
expect_log "    receipt claiming ASIL-B = GO is rejected" gg7 fail "does not keep PRODUCTION/SILICON_QUALIFICATION/ASIL-B = NO-GO"
guard gg8 --receipt-file r-pq.json
expect_log "R2-G5 receipt with PRODUCT_QUALIFICATION_PASS \"true\" (string) is rejected" gg8 fail "does not keep"
commit "feat: bad"$'\n\n'"$NOGO"$'\n\n'"$SOB"$'\nCo-Authored-By: Claude <noreply@anthropic.com>'
guard gg2 --repo g --repo-role up-verify-harness
expect_log "N1a Co-Authored-By in the commit range is rejected" gg2 fail "Co-Authored-By: trailer (forbidden)"
git -C g config remote.origin.pushurl git@github.com:eclipse-uprotocol/up-verify-harness.git
guard gg5 --repo g --repo-role up-verify-harness
expect_log "    eclipse-uprotocol push URL is rejected" gg5 fail "origin must be PLeVasseur"

echo "## check-workspace-boundary"
wsb() { local n=$1; shift; run "$n" python3 -IB "$B/check-workspace-boundary" --receipt "$n.json" "$@"; }
LINTS='[lints.clippy]\narithmetic_side_effects = "deny"\nindexing_slicing = "deny"\nunwrap_used = "deny"\nexpect_used = "deny"\npanic = "deny"\ntodo = "deny"\nunimplemented = "deny"\nunreachable = "deny"\n'
mkcore() {  # mkcore <repo> <edition> [lints.rust line]
  mkdir -p "$1/safety-core/crates/up-core/src"
  printf '[workspace]\nmembers = ["crates/up-core"]\nresolver = "2"\n[profile.release]\nopt-level = 2\npanic = "abort"\noverflow-checks = true\ncodegen-units = 1\n' > "$1/safety-core/Cargo.toml"
  printf "[package]\nname = \"up-core\"\nversion = \"0.1.0\"\nedition = \"%s\"\nrust-version = \"1.88\"\n%s\n$LINTS" "$2" "${3-[lints.rust]
unsafe_code = \"forbid\"}" > "$1/safety-core/crates/up-core/Cargo.toml"
  cat > "$1/safety-core/crates/up-core/src/lib.rs" <<'RS'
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
mkcore ws 2021
wsb wb1 --repo-root ws --profile pure-core
expect "N3/N4 \`cell\` identifier and \`Atomic\` enum variant are accepted" wb1 '.*' PASS
mkcore ws24 2024
wsb wb2 --repo-root ws24 --profile pure-core
expect "   Edition 2024 leaking into safety-core is rejected" wb2 'safety-core.up-core.edition' FAIL "required 2021"
cp -a ws wstop && echo '[workspace]' > wstop/Cargo.toml
wsb wb3 --repo-root wstop --profile pure-core
expect "   a top-level Cargo workspace is rejected" wb3 'layout.no_undeclared_cargo_manifests' FAIL "Cargo.toml"
mkcore wslit 2021 ""
cat > wslit/safety-core/crates/up-core/src/lib.rs <<'RS'
//! #![no_std]
/* #![forbid(unsafe_code)] */
/// Documentation text, not an attribute.
pub const GUIDE: &str = "#![forbid(unsafe_code)]";
/// Raw strings are not attributes either.
pub const RAW: &str = r#"#![no_std] #![forbid(unsafe_code)]"#;
mod scoped {
    #![forbid(unsafe_code)]
}
RS
wsb wb4 --repo-root wslit --profile pure-core
expect "R2-W1 forbid(unsafe_code) only in a string literal / comment / module is rejected" wb4 'safety-core.up-core.forbid_unsafe_code' FAIL
expect "      ... and so is #![no_std] only in a raw string or doc comment" wb4 'safety-core.up-core.no_std' FAIL
mkdual() {  # mkdual <repo>: dual-workspace up-rust with a proper facade edge
  mkcore "$1" 2021
  mkdir -p "$1/shell/crates/up-rust/src"
  printf '[workspace]\nmembers = ["crates/up-rust"]\nresolver = "3"\n' > "$1/shell/Cargo.toml"
  printf '[package]\nname = "up-rust"\nversion = "0.1.0"\nedition = "2024"\n[dependencies]\nup-core = { path = "../../../safety-core/crates/up-core", default-features = false }\n' > "$1/shell/crates/up-rust/Cargo.toml"
  printf '//! Facade.\n#![forbid(unsafe_code)]\n/// Re-export.\npub use up_core::observe;\n' > "$1/shell/crates/up-rust/src/lib.rs"
}
mkdual dual && (cd dual/shell && cargo generate-lockfile --offline -q)
wsb wb5 --repo-root dual --profile dual-workspace --repo-role up-rust
expect "   dual-workspace up-rust with one up-core and a default-features=false facade edge passes" wb5 '.*' PASS
mkdual dual2
mkdir -p dual2/shell/vendor/up-core/src && printf '[package]\nname = "up-core"\nversion = "0.2.0"\nedition = "2021"\n' > dual2/shell/vendor/up-core/Cargo.toml
echo '#![no_std]' > dual2/shell/vendor/up-core/src/lib.rs
sed -i 's|path = "../../../safety-core/crates/up-core"|path = "../../vendor/up-core"|' dual2/shell/crates/up-rust/Cargo.toml
(cd dual2/shell && cargo generate-lockfile --offline -q)
wsb wb6 --repo-root dual2 --profile dual-workspace --repo-role up-rust
expect "R2-W2 two up-core identities (0.1.0 safety-core + 0.2.0 elsewhere) are rejected" wb6 'up-core.single_resolved_identity' FAIL "2 distinct"
expect "      ... and the facade edge must reach safety-core/crates/up-core" wb6 'shell.up-rust.direct_up_core_edge' FAIL
mkdual dual3
mkdir -p dual3/shell/crates/up-wire-x/src && printf '[package]\nname = "up-wire-x"\nversion = "0.1.0"\nedition = "2024"\n' > dual3/shell/crates/up-wire-x/Cargo.toml
echo '//! wire' > dual3/shell/crates/up-wire-x/src/lib.rs
printf 'up-wire-x = { path = "../up-wire-x", optional = true }\n' >> dual3/shell/crates/up-rust/Cargo.toml
(cd dual3/shell && cargo generate-lockfile --offline -q)
wsb wb7 --repo-root dual3 --profile dual-workspace --repo-role up-rust
expect "R2-W3 an optional (non-default) wire dependency declared by up-rust is rejected" wb7 'up-rust.zero_wire_and_protobuf_crates' FAIL "up-rust->up-wire-x"
mkdir -p outside/src bind/safety-bindings/crates/b/src
printf '[package]\nname = "outside"\nversion = "0.1.0"\nedition = "2021"\n' > outside/Cargo.toml && echo '#![no_std]' > outside/src/lib.rs
printf '[workspace]\nmembers = ["crates/b"]\nresolver = "2"\n' > bind/safety-bindings/Cargo.toml
printf '[package]\nname = "b"\nversion = "0.1.0"\nedition = "2021"\nrust-version = "1.88"\n[package.metadata.up-verify-harness]\nclassification = "audited-binding"\n[lints.rust]\nunsafe_op_in_unsafe_fn = "deny"\n[dependencies]\noutside = { path = "../../../../outside" }\n' > bind/safety-bindings/crates/b/Cargo.toml
echo '#![no_std]' > bind/safety-bindings/crates/b/src/lib.rs
(cd bind/safety-bindings && cargo generate-lockfile --offline -q)
wsb wb8 --repo-root bind --profile audited-binding
expect "R2-W4 a safety-bindings path dependency outside the repository fails with a receipt (no crash)" wb8 'safety-bindings.b.direction' FAIL "outside safety-bindings/"

# R3: a downstream repository (wire/transport/streamer) consumes up-core as a reviewed trusted git
# dependency. cargo cannot fetch offline, so a cargo wrapper resolves a local up-core copy and reports it
# with the pinned git source, exactly as `cargo metadata` does for `git = ..., rev = ...`.
UPC_REV=3333333333333333333333333333333333333333
mkcore upc 2021 && mkdir -p dn/safety-core/crates/up-wire-x-core/src
printf '[workspace]\nmembers = ["crates/up-wire-x-core"]\nresolver = "2"\n[profile.release]\nopt-level = 2\npanic = "abort"\noverflow-checks = true\ncodegen-units = 1\n' > dn/safety-core/Cargo.toml
printf "[package]\nname = \"up-wire-x-core\"\nversion = \"0.1.0\"\nedition = \"2021\"\nrust-version = \"1.88\"\n[dependencies]\nup-core = { path = \"$SCRATCH/upc/safety-core/crates/up-core\" }\n[lints.rust]\nunsafe_code = \"forbid\"\n$LINTS" > dn/safety-core/crates/up-wire-x-core/Cargo.toml
printf '//! Downstream wire core.\n#![no_std]\n#![forbid(unsafe_code)]\npub use up_core::observe;\n' > dn/safety-core/crates/up-wire-x-core/src/lib.rs
(cd dn/safety-core && cargo generate-lockfile --offline -q)
cat > fakecargo <<SH
#!/bin/bash
set -o pipefail
# cargo metadata, with the local up-core reported as git+https://github.com/PLeVasseur/up-rust?rev=$UPC_REV
"$(command -v cargo)" "\$@" | python3 -IB -c '
import json, sys
src = "git+https://github.com/PLeVasseur/up-rust?rev=$UPC_REV#$UPC_REV"
d = json.load(sys.stdin)
for p in d["packages"]:
    if p["name"] == "up-core" and p["id"] not in d["workspace_members"]:
        p["source"] = src
    for dep in p["dependencies"]:
        if dep["name"] == "up-core":
            dep.pop("path", None); dep["source"] = src
print(json.dumps(d))'
SH
chmod +x fakecargo
[[ -f dn/safety-core/Cargo.lock ]] || bad "fixture dn/safety-core/Cargo.lock did not build"
wsb wb9 --repo-root dn --profile pure-core --repo-role up-wire-protobuf-rust --cargo "$SCRATCH/fakecargo" \
  --trusted-dep "up-core=https://github.com/PLeVasseur/up-rust#$UPC_REV"
expect "R3-W1 a downstream crate with --trusted-dep up-core=<pinned rev> is accepted (positive control)" wb9 '.*' PASS
expect "      ... the trusted up-core edge itself is verified" wb9 'safety-core.dep.up-core' PASS "PLeVasseur/up-rust?rev=$UPC_REV"
wsb wb10 --repo-root dn --profile pure-core --repo-role up-wire-protobuf-rust --cargo "$SCRATCH/fakecargo" \
  --trusted-dep "up-core=https://github.com/PLeVasseur/up-rust#1111111111111111111111111111111111111111"
expect "R3-W2 a tampered up-core dependency (resolved rev != --trusted-dep rev) is rejected" wb10 'safety-core.dep.up-core' FAIL "pinned git source"
wsb wb11 --repo-root dn --profile pure-core --repo-role up-rust --cargo "$SCRATCH/fakecargo" \
  --trusted-dep "up-core=https://github.com/PLeVasseur/up-rust#$UPC_REV"
expect "      ... and up-rust itself may never take up-core from outside its own workspace" wb11 'safety-core.dep.up-core' FAIL

echo "## check-proofs"
TCD=${UVH_TOOLCHAIN:-}
proofs() {  # proofs <name> <crate> <proofs-dir> <obligations> <only> [extra...]
  local n=$1 crate=$2 pd=$3 ob=$4 only=$5; shift 5
  run "$n" python3 -IB "$B/check-proofs" --crate-dir "$crate" --proofs-dir "$pd" --namespace Gen --generated-dir Gen \
    --release-root Proofs --obligations "$ob" --spec-checkout "$SPEC" --work "$SCRATCH/pw" \
    --aeneas-dir "${AENEAS_DIR:-${TCD:+$TCD/tc/aeneas}}" --only "$only" --receipt "$n.json" "$@"
}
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
  proofs pr1 lt/crates/lt lt none.json llbc
  expect "N5 Charon \"Rec\" group is accepted and audited" pr1 'llbc.rec_groups_audited' PASS "1 Rec group"
  expect "N6a methods named admit/initialize pass the Tier-3 guard" pr1 'llbc.tier3_guard|charon.pretty_print' PASS
  sed -i 's/pub fn admit/pub fn ok/' lt/crates/lt/src/lib.rs
  proofs pr2 lt/crates/lt lt none.json llbc
  expect "   Tier-3: an extracted method named \`ok\` is rejected" pr2 'llbc.tier3_guard' FAIL "shadows"
else bad "N5/N6a need UVH_TOOLCHAIN (Charon)"; fi
mkdir -p fakec && cat > fakec/charon <<'SH'
#!/bin/bash
# Fake Charon: a valid LLBC with one local function, and a pretty-printer that fails.
if [[ $1 == cargo ]]; then
  printf '{"has_errors": false, "charon_version": "fake", "translated": {"fun_decls": [{"Ok": {"item_meta": {"is_local": true, "opacity": "Transparent", "source_text": "fn ok()"}, "body": {}}}], "global_decls": [], "type_decls": [], "trait_decls": [], "trait_impls": [], "ordered_decls": []}}\n' > lt.llbc
  exit 0
fi
echo "error: pretty-printer crashed" >&2; exit 1
SH
chmod +x fakec/charon
AENEAS_DIR=$SCRATCH/fakec proofs pr2b lt/crates/lt lt none.json llbc
expect "R2-P1 a failed Charon pretty-print fails closed (no green Drop / Tier-3)" pr2b 'charon.pretty_print|llbc.drop_free|llbc.tier3_guard' FAIL
mkdir -p hy/Gen
printf 'def Gen.Permit.impl.admit (b : Bool) : Bool := b\ndef Gen.State.impl.initialize : Nat := 0\n' > hy/Gen/Funs.lean
printf 'import Gen.Funs\ntheorem admit_id (b : Bool) : Gen.Permit.impl.admit b = b := rfl\n' > hy/Proofs.lean
proofs pr3 lt/crates/lt hy none.json hygiene
expect "N6b generated/used \`.admit\` / \`.initialize\` names are not proof cheats" pr3 'lean.hand_written_hygiene' PASS
printf 'import Gen.Funs\ntheorem cheat (b : Bool) : Gen.Permit.impl.admit b = b := by admit\n' > hy/Proofs.lean
proofs pr4 lt/crates/lt hy none.json hygiene
expect "   a real \`admit\` tactic in a hand-written proof is rejected" pr4 'lean.hand_written_hygiene' FAIL "admit"
printf 'public import Gen.Cheat\n' > hy/Proofs.lean && printf 'axiom bad : False\n' > hy/Gen/Cheat.lean
proofs pr4b lt/crates/lt hy none.json hygiene
expect "   a \`public import\` of a hand-written module is followed by hygiene" pr4b 'lean.hand_written_hygiene' FAIL "Cheat.lean"
mkdir -p hy2/Gen && cp hy/Gen/Funs.lean hy2/Gen/ && printf 'import Gen.Funs\ntheorem admit_id (b : Bool) : Gen.Permit.impl.admit b = b := rfl\n' > hy2/Proofs.lean
proofs pr4d lt/crates/lt hy2 none.json hygiene
python3 -IB -c 'import json,sys; r=json.load(open("pr4d.json")); sys.exit(0 if r["verdict"] == "PARTIAL" and open("pr4d.rc").read().strip() == "3" else 1)' \
  && ok "R2-P2 a clean focused --only run is PARTIAL (exit 3), never a PASS receipt" || bad "R2-P2 PARTIAL verdict"

mkdir -p a1/UPProtocol/Spec a1/Gen
git -C "$SPEC" show "$PIN:UPProtocol/Spec/Prelude.lean" > a1/UPProtocol/Spec/Prelude.lean 2>/dev/null
echo 'leanprover/lean4:v4.36.0' > a1/lean-toolchain
printf 'name = "a1"\ndefaultTargets = ["Proofs"]\n[[lean_lib]]\nname = "UPProtocol"\n[[lean_lib]]\nname = "Gen"\n[[lean_lib]]\nname = "Proofs"\n[[lean_lib]]\nname = "Wit"\n' > a1/lakefile.toml
printf 'import UPProtocol.Spec.Prelude\ndef Gen.f (x : Nat) : Nat := x + 1\n' > a1/Gen/Funs.lean
cat > a1/Proofs.lean <<'LEAN'
import UPProtocol.Spec.Prelude
import Gen.Funs
open UPProtocol
theorem good (c : UCode) : Gen.f c.toNat = UCode.toNat c + 1 := rfl
theorem good_w : Gen.f UCode.ok.toNat = UCode.toNat .ok + 1 := good .ok
theorem vac (x : Nat) : Gen.f x = Gen.f x := rfl
theorem vac_w : Gen.f 2 = Gen.f 2 := vac 2
theorem disconnected (x : Nat) (h : x < 0) : Gen.f x = UCode.toNat .ok := absurd h (Nat.not_lt_zero x)
abbrev AbbrevForall : Prop := ∀ x : Nat, x < 0 → Gen.f x = UCode.toNat .ok
theorem disc2 : AbbrevForall := fun x h => absurd h (Nat.not_lt_zero x)
theorem disc2_w : AbbrevForall := disc2
LEAN
ob() { printf '{"obligations": [%s]}\n' "$1" > "$2"; }
O_GOOD='{"theorem": "good", "function": "Gen.f", "spec": "UPProtocol.UCode.toNat", "witness": "good_w"}'
ob "$O_GOOD" ob-good.json
ob "$O_GOOD"', {"theorem": "vac", "function": "Gen.f", "spec": "UPProtocol.UCode.toNat", "witness": "vac_w"}, {"theorem": "disconnected", "function": "Gen.f", "spec": "UPProtocol.UCode.toNat", "witness": "disconnected_w"}' ob-bad.json
ob '{"theorem": "disc2", "function": "Gen.f", "spec": "UPProtocol.UCode.toNat", "witness": "disc2_w"}' ob-abbrev.json
ob '{"theorem": "good", "function": "UPProtocol.UCode.toNat", "spec": "UPProtocol.UCode.toNat", "witness": "good_w"}' ob-speconly.json
proofs pr5 lt/crates/lt a1 ob-good.json lean
expect "   A01 anchored + witnessed obligation passes (kernel sweep, leanchecker --fresh, pinned spec)" pr5 'a01.*|kernel.*|lean.leanchecker_fresh|lake.build_wfail|a02.loaded_spec_modules_verified' PASS
proofs pr6 lt/crates/lt a1 ob-bad.json lean
expect "N7a vacuous A01 proof (f x = f x) is rejected" pr6 'a01.spec_anchor_and_witness' FAIL "vac: statement does not mention spec UPProtocol.UCode.toNat, vacuous conclusion"
expect "N7b A01 uninhabited-premise proof without a concrete witness is rejected" pr6 'a01.spec_anchor_and_witness' FAIL "disconnected: no concrete witness"
proofs pr6b lt/crates/lt a1 ob-abbrev.json lean
expect "R2-P3 A01 \`theorem w : AbbrevForall := thm\` (binders hidden in an abbrev) is rejected" pr6b 'a01.spec_anchor_and_witness' FAIL "witness is not closed"
proofs pr6c lt/crates/lt a1 ob-speconly.json lean
expect "R2-P4 A01 obligation whose 'function' is the spec constant itself is rejected" pr6c 'a01.spec_anchor_and_witness' FAIL "is not a definition in the byte-verified Gen.Funs module"
printf 'import Proofs\naxiom cheat : (2 : Nat) < 0\ntheorem disconnected_w : Gen.f 2 = UPProtocol.UCode.toNat .ok := disconnected 2 cheat\n' > a1/Wit.lean
printf '{"witness_module": "Wit", "obligations": [{"theorem": "disconnected", "function": "Gen.f", "spec": "UPProtocol.UCode.toNat", "witness": "disconnected_w"}]}\n' > ob-wit.json
proofs pr6d lt/crates/lt a1 ob-wit.json lean,hygiene
expect "R2-P5 an axiom in a separate-prefix witness_module is caught by the kernel sweep" pr6d 'kernel.axiom_opaque_unsafe_sweep' FAIL "cheat"
expect "      ... and by hand-written hygiene" pr6d 'lean.hand_written_hygiene' FAIL "Wit.lean"
rm a1/Wit.lean
cp -a a1 a1u && printf 'namespace UPProtocol\ndef toy : Nat := 1\nend UPProtocol\n' > a1u/UPProtocol/Spec/Toy.lean
sed -i '1a import UPProtocol.Spec.Toy' a1u/Proofs.lean
proofs pr6e lt/crates/lt a1u ob-good.json lean
expect "R2-P6 a loaded UPProtocol module outside the blob-verified A02 set is rejected" pr6e 'a02.loaded_spec_modules_verified' FAIL "UPProtocol.Spec.Toy"
expect "R3-P0 positive twin: the canonical bare \`lean_lib UPProtocol\` passes the Lake redirect guard" pr5 'a02.lake_cannot_redirect_upprotocol' PASS
cp -a a1 a1r && mkdir -p a1r/alt/UPProtocol/Spec && rm -rf a1r/.lake
{ cat a1r/UPProtocol/Spec/Prelude.lean; echo '-- EDITED decoy compiled instead of the pinned copy'; } > a1r/alt/UPProtocol/Spec/Prelude.lean
printf 'name = "a1"\ndefaultTargets = ["Proofs"]\n[[lean_lib]]\nname = "Spec"\nroots = ["UPProtocol"]\nsrcDir = "alt"\n[[lean_lib]]\nname = "Gen"\n[[lean_lib]]\nname = "Proofs"\n' > a1r/lakefile.toml
proofs pr6f lt/crates/lt a1r ob-good.json lean
expect "R3-P1 a renamed lib (name = \"Spec\", roots = [\"UPProtocol\"], srcDir = \"alt\") cannot redirect UPProtocol" pr6f 'a02.lake_cannot_redirect_upprotocol' FAIL "lean_lib Spec claims ['UPProtocol'] with ['roots', 'srcDir']"
cp -a a1 a1f && rm -rf a1f/.lake && printf 'import UPProtocol.Spec.Prelude\ndef Gen.g (x : Nat) : Nat := x + 1\n' > a1f/Gen/Other.lean
cat >> a1f/Proofs.lean <<'LEAN'
theorem good_g (c : UCode) : Gen.g c.toNat = UCode.toNat c + 1 := rfl
theorem good_g_w : Gen.g UCode.ok.toNat = UCode.toNat .ok + 1 := good_g .ok
LEAN
sed -i '2a import Gen.Other' a1f/Proofs.lean
ob '{"theorem": "good_g", "function": "Gen.g", "spec": "UPProtocol.UCode.toNat", "witness": "good_g_w"}' ob-other.json
proofs pr6g lt/crates/lt a1f ob-other.json lean
expect "R3-P2 A01 'function' in another generated-prefix module (Gen.Other, not byte-verified Gen.Funs) is rejected" pr6g 'a01.spec_anchor_and_witness' FAIL "is not a definition in the byte-verified Gen.Funs module (Gen.Other)"
expect "      ... while the same project builds and sweeps cleanly (only the A01 module binding fails)" pr6g 'lake.build_wfail|kernel.*|a02.*' PASS
proofs pr6h lt/crates/lt a1f ob-good.json lean
expect "      positive twin: the same project with 'function' in Gen.Funs passes A01" pr6h 'a01.*' PASS
python3 -IB - "$B" <<'PY' && ok "R3-L1 shared uvh_common.lake_redirects rejects every UPProtocol redirect form (13 variants)" || bad "R3-L1 lake_redirects variants"
import sys, tempfile
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import uvh_common as U
bad = {
    "lib srcDir": '[[lean_lib]]\nname = "UPProtocol"\nsrcDir = "alt"\n',
    "renamed lib roots+srcDir": '[[lean_lib]]\nname = "Spec"\nroots = ["UPProtocol"]\nsrcDir = "alt"\n',
    "renamed lib roots": '[[lean_lib]]\nname = "UPProtocol"\n[[lean_lib]]\nname = "Spec"\nroots = ["UPProtocol"]\n',
    "renamed lib globs": '[[lean_lib]]\nname = "Spec"\nglobs = ["UPProtocol.+"]\n',
    "sub-module glob": '[[lean_lib]]\nname = "Spec"\nglobs = ["UPProtocol.Spec.*"]\n',
    "lib named for a submodule": '[[lean_lib]]\nname = "UPProtocol.Spec"\n',
    "anonymous root": '[[lean_lib]]\nname = "Any"\nroots = [""]\n',
    "defaultFacet on the spec lib": '[[lean_lib]]\nname = "UPProtocol"\ndefaultFacet = "shared"\n',
    "unrelated lib srcDir": '[[lean_lib]]\nname = "UPProtocol"\n[[lean_lib]]\nname = "Gen"\nsrcDir = "gen"\n',
    "exe rooted at UPProtocol": '[[lean_exe]]\nname = "x"\nroot = "UPProtocol"\n',
    "package srcDir": 'srcDir = "alt"\n[[lean_lib]]\nname = "UPProtocol"\n',
    "path dependency ships UPProtocol": '[[require]]\nname = "dep"\npath = "dep"\n',
    "lakefile.lean present": '[[lean_lib]]\nname = "UPProtocol"\n',
}
good = '[[lean_lib]]\nname = "UPProtocol"\n[[lean_lib]]\nname = "Gen"\nglobs = ["Gen.+"]\n[[lean_exe]]\nname = "oracle"\nroot = "Oracle"\n'
miss = []
for label, body in [*bad.items(), ("canonical twin", good)]:
    d = Path(tempfile.mkdtemp())
    (d / "lakefile.toml").write_text('name = "p"\n' + body)
    if label == "lakefile.lean present":
        (d / "lakefile.lean").write_text("import Lake\n")
    if label.startswith("path dependency"):
        (d / "dep").mkdir(); (d / "dep" / "UPProtocol.lean").write_text("")
    got = U.lake_redirects(d)
    if bool(got) != (label != "canonical twin"):
        miss.append((label, got))
print("    mismatches:", miss) if miss else None
sys.exit(1 if miss else 0)
PY

if [[ -d $SPEC ]]; then
  mkdir -p a2/UPProtocol/Spec
  git -C "$SPEC" show "$PIN:UPProtocol/Spec/Prelude.lean" > a2/UPProtocol/Spec/Prelude.lean
  proofs pr7 lt/crates/lt a2 none.json a02
  expect "   A02 file staged from the pinned up-spec-lean4 commit passes" pr7 'a02.*' PASS
  echo '-- locally edited' >> a2/UPProtocol/Spec/Prelude.lean
  proofs pr8 lt/crates/lt a2 none.json a02
  expect "N8 A02 spec file from a wrong origin (not the pinned blob) is rejected" pr8 'a02.staged_spec_blob_identity' FAIL "!= pinned"
  git -C "$SPEC" show "$PIN:UPProtocol/Spec/Prelude.lean" > a2/UPProtocol/Spec/Prelude.lean
  { git -C "$SPEC" show "$PIN:UPProtocol.lean"; echo '-- edited root'; } > a2/UPProtocol.lean
  proofs pr8b lt/crates/lt a2 none.json a02
  expect "R2-P7 an edited root UPProtocol.lean is blob-checked and rejected" pr8b 'a02.staged_spec_blob_identity' FAIL "UPProtocol.lean: blob"
else bad "N8 needs UVH_SPEC (read-only up-spec-lean4 checkout)"; fi

mkdir -p a3
SHA_A=1111111111111111111111111111111111111111 SHA_B=2222222222222222222222222222222222222222
lock() { printf 'version = 4\n[[package]]\nname = "up-core"\nversion = "0.1.0"\nsource = "git+https://github.com/PLeVasseur/up-rust?rev=%s#%s"\n' "$1" "$1" > a3/Cargo.lock; }
lakeman() { printf '{"version": "1.3.0", "packages": [%s]}\n' "$1" > a3/lake-manifest.json; }
pkg() { printf '{"type": "git", "name": "%s", "url": "%s", "rev": "%s"}' "$1" "$2" "$3"; }
lakeman "$(pkg upRustProofs https://github.com/PLeVasseur/up-rust.git $SHA_A)"
lock $SHA_A
proofs pr9 lt/crates/lt a3 none.json a03 --cargo-lock a3/Cargo.lock
expect "   A03 same producer commit in Cargo and Lake passes" pr9 'a03.*' PASS "plevasseur/up-rust"
lock $SHA_B
proofs pr10 lt/crates/lt a3 none.json a03 --cargo-lock a3/Cargo.lock
expect "N9 A03 Cargo/Lake producer SHA drift is rejected" pr10 'a03.cargo_lake_producer_lockstep' FAIL "SHA drift"
lock $SHA_A
lakeman "$(pkg first https://github.com/PLeVasseur/up-rust $SHA_B), $(pkg second https://github.com/PLeVasseur/up-rust.git $SHA_A)"
proofs pr11 lt/crates/lt a3 none.json a03 --cargo-lock a3/Cargo.lock
expect "R2-P8 A03 two Lake revisions of one producer are both kept and rejected" pr11 'a03.cargo_lake_producer_lockstep' FAIL "2 Lake commits"
lakeman "$(pkg upRustProofs https://github.com/PLeVasseur/up-rust/ $SHA_B)"
proofs pr12 lt/crates/lt a3 none.json a03 --cargo-lock a3/Cargo.lock
expect "    A03 a trailing-slash Lake URL still joins (drift rejected)" pr12 'a03.cargo_lake_producer_lockstep' FAIL "SHA drift"

echo "## check-oracle"
mkdir -p or/crate/src or/lean or/spec/UPProtocol/Spec
git -C "$SPEC" show "$PIN:UPProtocol/Spec/Prelude.lean" > or/spec/UPProtocol/Spec/Prelude.lean 2>/dev/null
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
sed 's/^fn main() {/fn main() {\n    eprint!("\\n");/' or/runner.rs > or/runner-err.rs
printf 'name = "spec"\n[[lean_lib]]\nname = "UPProtocol"\n[[lean_exe]]\nname = "spec"\nroot = "Main"\n' > or/lean/lakefile.toml
echo 'leanprover/lean4:v4.36.0' > or/lean/lean-toolchain
cat > or/lean/Main.lean <<'LEAN'
import UPProtocol.Spec.Prelude
def classify (x : Nat) : Nat := if x = 0 then UPProtocol.UCode.ok.toNat else if x < 100 then 1 else 2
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
# oracle <name> <manifest overrides as a Python dict literal>
oracle() {
  python3 -IB - "or/$1.json" "$2" <<'PY'
import ast, json, sys
m = {"schema": "up-verify-harness-oracle-v1", "seed": "0x5eed", "rust_runner": "runner.rs", "lean_project": "lean",
     "lean_exe": "spec", "lean_stage": ["spec/UPProtocol"],
     "ops": [{"op": "classify", "count": 64, "args": [{"bits": 16, "boundaries": [0, 1, 99, 100, 101, 65535]}]}],
     "required_branches": {"classify": ["zero", "small", "big"]},
     "mutant": {"patch": "off-by-one.patch", "case": "0000004", "field": "class"}}
m.update(ast.literal_eval(sys.argv[2]))
json.dump({k: v for k, v in m.items() if v != "__omit__"}, open(sys.argv[1], "w"))
PY
  run "$1" python3 -IB "$B/check-oracle" --manifest "or/$1.json" --crate-dir or/crate --spec-checkout "$SPEC" \
    --work "$SCRATCH/ow" --rustc "$RUSTC" --receipt "$1.json"
}
oracle o-good '{}'
expect "   oracle: pinned spec, complete, agreeing, all branches hit, mutant diverges at 0000004/class" o-good '.*' PASS
oracle o-zero '{"required_branches": {"classify": ["zero", "small", "big", "huge"]}}'
expect "N10 a required oracle branch with hit_count 0 is rejected" o-zero 'coverage.required_branch_hits' FAIL "classify:huge"
expect "    (the same run is otherwise complete and agreeing)" o-zero 'differential.rust_equals_lean|observations.*|runners.executed' PASS
oracle o-inert '{"mutant": {"patch": "inert.patch", "case": "0000004", "field": "class"}}'
expect "N14 a compiling mutant that does not diverge at the predicted case is rejected" o-inert 'a05.mutant_divergence' FAIL "predicted 0000004/class"
oracle o-wrongcase '{"mutant": {"patch": "off-by-one.patch", "case": "0000003", "field": "class"}}'
expect "    a mutant diverging elsewhere than predicted earns no credit" o-wrongcase 'a05.mutant_divergence' FAIL "predicted 0000003/class"
oracle o-empty '{"mutant": {}}'
expect "R2-O1 \"mutant\": {} fails closed (schema and the all-required-checks gate)" o-empty 'manifest.schema|g10.all_required_checks_passed' FAIL
oracle o-false '{"mutant": False, "required_branches": {"classify": []}}'
expect "      \"mutant\": false and an empty branch list fail closed" o-false 'manifest.schema' FAIL "required_branches must map"
oracle o-omit '{"mutant": "__omit__"}'
expect "      an omitted mutant section fails closed" o-omit 'manifest.schema' FAIL "mutant must be"
oracle o-noexe '{"lean_exe": "UPProtocol"}'
expect "R2-O2 a Lean build that produces no oracle executable fails (nothing ran)" o-noexe 'build.lean_runner|g10.all_required_checks_passed' FAIL
oracle o-stderr '{"rust_runner": "runner-err.rs"}'
expect "R2-O3 a lone newline on runner stderr is rejected (raw bytes)" o-stderr 'observations.complete_unique_ordered' FAIL "byte(s) to stderr"
expect "R3-O0 positive twin: the canonical oracle project passes the shared Lake redirect guard" o-good 'spec.pinned_origin' PASS "redirects=[]"
cp -a or/lean or/lean-redir && rm -rf or/lean-redir/.lake && mkdir -p or/lean-redir/alt/UPProtocol/Spec
{ cat or/spec/UPProtocol/Spec/Prelude.lean; echo '-- EDITED decoy compiled instead of the pinned copy'; } > or/lean-redir/alt/UPProtocol/Spec/Prelude.lean
printf 'name = "spec"\n[[lean_lib]]\nname = "UPProtocol"\nsrcDir = "alt"\n[[lean_exe]]\nname = "spec"\nroot = "Main"\n' > or/lean-redir/lakefile.toml
oracle o-redir '{"lean_project": "lean-redir"}'
expect "R3-O1 check-oracle rejects a Lake redirect (lean_lib UPProtocol + srcDir = \"alt\") with pinned decoy files" o-redir 'spec.pinned_origin|g10.all_required_checks_passed' FAIL
expect "      ... reported by the shared guard as a source redirect" o-redir 'spec.pinned_origin' FAIL "redirects its sources: srcDir='alt'"
echo '-- locally edited' >> or/spec/UPProtocol/Spec/Prelude.lean
oracle o-spec '{}'
expect "R2-O4 the oracle's Lean spec must be the pinned A02 blob (edited copy rejected)" o-spec 'spec.pinned_origin' FAIL "!= pinned"

echo "## check-target-elf"
asmobj() {  # asmobj <target> <asm-insn> <out>: assert the fixture really built
  rm -f "$3"
  printf '#![no_std]\ncore::arch::global_asm!(".globl uvh_probe", ".p2align 2", "uvh_probe:", "%s", "nop", ".size uvh_probe, .-uvh_probe");\n' "$2" > "$3.rs"
  "$RUSTC" --edition 2021 --target "$1" --crate-name uvh_fixture --crate-type lib --emit obj -C panic=abort "$3.rs" -o "$3" 2>"$3.err" && [[ -s $3 ]] \
    || { bad "fixture $3 for $1 did not build: $(head -2 "$3.err")"; return 1; }
}
scan() { local n=$1; shift; run "$n" python3 -IB "$B/check-target-elf" scan "$@" --receipt "$n.json"; }
for spec in "x86_64-unknown-linux-gnu:ud2" "thumbv7em-none-eabihf:udf #0" "riscv32imac-unknown-none-elf:unimp" "aarch64-unknown-none:brk #0x1"; do
  t=${spec%%:*}
  asmobj "$t" "${spec#*:}" "trap-$t.o" && scan "e-trap-$t" "trap-$t.o" && \
    expect "N13 trap instruction '${spec#*:}' rejected on $t" "e-trap-$t" "scan.trap-$t.o" FAIL trap_instruction
  asmobj "$t" "nop" "clean-$t.o" && scan "e-clean-$t" "clean-$t.o" && \
    expect "    clean object for $t passes" "e-clean-$t" "scan.clean-$t.o" PASS
done
for h in __aeabi_uidiv __aeabi_uldivmod __udivsi3; do
  asmobj thumbv7em-none-eabihf "bl $h" "div-$h.o" && scan "e-div-$h" "div-$h.o" && \
    expect "R2-E1 soft division helper $h is rejected (32- and 64-bit families)" "e-div-$h" "scan.div-$h.o" FAIL soft_division_builtin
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
audit() { local n=$1; shift; run "$n" python3 -IB "$B/check-target-elf" audit --work "$SCRATCH/ew-$n" --rustc "$RUSTC" --receipt "$n.json" "$@"; }
audit e-audit --crate-dir so --probe probe.rs --target x86_64-unknown-linux-gnu
expect "   real linked x86-64 image (with int3 alignment padding) passes" e-audit '.*(zero_trap|link|build|llvm_pin).*' PASS
audit e-thumb --crate-dir so --probe probe.rs --target thumbv7em-none-eabihf --stack-budget 4096
expect "   real Cortex-M7 image: no recursion, all frames known, within budget" e-thumb '.*(zero_trap|link|build|llvm_pin|undefined|stack|call_graph).*' PASS "budget 4096"
mkdir -p rec/src
printf '[package]\nname = "toy-rec"\nversion = "0.1.0"\nedition = "2021"\n' > rec/Cargo.toml
cat > rec/src/lib.rs <<'RS'
#![no_std]
#![forbid(unsafe_code)]
pub fn walk(v: &[u8]) -> u32 {
    match v {
        [] => 1,
        [a, rest @ ..] => (*a as u32).wrapping_add(walk(rest)).wrapping_mul(walk(rest) | 1),
    }
}
RS
printf 'use core::hint::black_box;\npub fn uvh_audit_entry() { black_box(toy_rec::walk(black_box(&[1, 2, 3]))); }\n' > probe-rec.rs
audit e-rec --crate-dir rec --probe probe-rec.rs --target thumbv7em-none-eabihf --stack-budget 4096
expect "R2-E2 a real non-tail self-recursive function is detected (no finite stack credit)" e-rec 'thumbv7em-none-eabihf.call_graph_no_recursion|thumbv7em-none-eabihf.stack_budget' FAIL "walk"
SO=$(ls "$SCRATCH"/ew-e-audit/uvh-elf-*/x86_64-unknown-linux-gnu/audit/audit.so 2>/dev/null | head -1)
llvm-objdump-21 -d -r -z --demangle "$SO" > base.dis
llvm-objdump-21 -t --demangle "$SO" > base.sym
listing() { local n=$1; shift; run "$n" python3 -IB "$B/check-target-elf" scan-listing --receipt "$n.json" "$@"; }
listing e-l0 --arch x86_64 --linked --listing base.dis --symbols base.sym
expect "    its unmodified listing passes scan-listing" e-l0 'scan_listing' PASS
python3 -IB - base.dis base.sym <<'PY'
import re, sys
lines = open(sys.argv[1]).read().splitlines()
rows = [i for i, l in enumerate(lines) if re.match(r"^\s*[0-9a-f]+:\s([0-9a-f]{2} )+", l) and "\t" in l]
# PB-R4-1: a bytes-only continuation row after a short instruction (a hidden opcode).
i = next(i for i in rows if len(lines[i].split("\t")[0].split(":")[1].split()) <= 2)
addr = int(lines[i].split(":")[0], 16)
n = len(lines[i].split("\t")[0].split(":")[1].split())
open("pb1.dis", "w").write("\n".join(lines[:i + 1] + [f"{addr + n:8x}: 0f 0b"] + lines[i + 1:]) + "\n")
# PB-R4-2: an int3 run after the last function with no following label.
last = rows[-1]
end = int(lines[last].split(":")[0], 16) + len(lines[last].split("\t")[0].split(":")[1].split())
pad = [f"{end + k:8x}: cc                           \tint3" for k in range(3)]
open("pb2.dis", "w").write("\n".join(lines[:last + 1] + pad + lines[last + 1:]) + "\n")
# Symbol-only successor: the symbol table claims a function right after the padding, the listing does not.
open("pb3.sym", "w").write(open(sys.argv[2]).read() + f"{end + 3:016x} g     F .text\t0000000000000001 ghost\n")
PY
listing e-l1 --arch x86_64 --linked --listing pb1.dis --symbols base.sym
expect "N11 PB-R4-1 malformed bytes-only continuation row is rejected" e-l1 'scan_listing' FAIL unwrapped_continuation
listing e-l2 --arch x86_64 --linked --listing pb2.dis --symbols base.sym
expect "N12 PB-R4-2 terminal int3 padding without a following label is rejected" e-l2 'scan_listing' FAIL "PB-R4-2"
listing e-l3 --arch x86_64 --linked --listing pb2.dis --symbols pb3.sym
expect "R2-E3 padding before a symbol-table-only successor (no observed label/instruction) is rejected" e-l3 'scan_listing' FAIL "no observed function label"
# Synthetic llvm-objdump listings for the call-graph and padding rules.
lst() { printf '\nx.elf:\tfile format %s\n\nDisassembly of section .text:\n%b' "$1" "$2" > "$3.dis"; printf '%b' "$4" > "$3.sym"; }
A64='elf64-littleaarch64' ARM='elf32-littlearm'
lst $A64 '\n0000000000001000 <_start>:\n    1000: 94000000     \tbl\t0x1000 <_start>\n    1004: d65f03c0     \tret\n' a64rec '0000000000001000 g     F .text\t0000000000000008 _start\n'
lst $A64 '\n0000000000001000 <_start>:\n    1000: 14000000     \tb\t0x1000 <_start>\n    1004: d65f03c0     \tret\n' a64loop '0000000000001000 g     F .text\t0000000000000008 _start\n'
printf '_start\t32\n' > sz32
listing e-s1 --arch aarch64 --linked --listing a64rec.dis --symbols a64rec.sym --stack-root _start --stack-sizes sz32
expect "R2-E4 direct self-recursion (\`bl _start\` inside _start) yields no finite bound" e-s1 'stack_bound' FAIL "_start -> _start"
listing e-s2 --arch aarch64 --linked --listing a64loop.dis --symbols a64loop.sym --stack-root _start --stack-sizes sz32
expect "    a branch back to the entry (a loop) is not recursion" e-s2 'stack_bound' PASS "worst=32"
lst $ARM '\n00001000 <_start>:\n    1000: 4700         \tbx\tr0\n    1002: 4770         \tbx\tlr\n' bx '00001000 g     F .text\t00000004 _start\n'
listing e-s3 --arch arm --linked --listing bx.dis --symbols bx.sym --stack-root _start --stack-sizes sz32
expect "R2-E5 a register-indirect tail call \`bx r0\` makes the bound unknown" e-s3 'stack_bound' FAIL "indirect or unresolved transfer"
lst $ARM '\n00001000 <_start>:\n    1000: f000 f802    \tbl\t0x1008 <leaf>\n    1004: 4770         \tbx\tlr\n    1006: bf00         \tnop\n\n00001008 <leaf>:\n    1008: b510         \tpush\t{r4, lr}\n    100a: bd10         \tpop\t{r4, pc}\n' mf '00001000 g     F .text\t00000006 _start\n00001008 g     F .text\t00000004 leaf\n'
listing e-s4 --arch arm --linked --listing mf.dis --symbols mf.sym --stack-root _start --stack-sizes sz32
expect "R2-E6 a reachable function with no .stack_sizes record makes the bound unknown" e-s4 'stack_bound' FAIL "leaf (no .stack_sizes record)"
printf '_start\t32\nleaf\t8\n' > sz2
listing e-s5 --arch arm --linked --listing mf.dis --symbols mf.sym --stack-root _start --stack-sizes sz2
expect "    with every frame recorded the bound is finite (32 + 8)" e-s5 'stack_bound' PASS "worst=40"
lst $ARM '\n00001000 <fa>:\n    1000: 4770         \tbx\tlr\n    1002: de00         \tudf\t#0x0\n\n00001004 <fb>:\n    1004: 4770         \tbx\tlr\n' tpad '00001000 g     F .text\t00000002 fa\n00001004 g     F .text\t00000002 fb\n'
listing e-p1 --arch arm --linked --listing tpad.dis --symbols tpad.sym
expect "R2-E7 Thumb \`udf\` in inter-function padding is a trap" e-p1 'scan_listing' FAIL trap_instruction
sed 's/de00         \tudf\t#0x0/bf00         \tnop/' tpad.dis > tpad-nop.dis
listing e-p2 --arch arm --linked --listing tpad-nop.dis --symbols tpad.sym
expect "    Thumb \`nop\` alignment padding after \`bx lr\` passes" e-p2 'scan_listing' PASS
lst $ARM '\n00000000 <fa>:\n       0: 4800         \tldr\tr0, [pc, #0x0]\n       2: bf00         \tnop\n\n00000004 <fb>:\n       4: 4770         \tbx\tlr\n' tldr '00000000 g     F .text\t00000002 fa\n00000004 g     F .text\t00000002 fb\n'
listing e-p3 --arch arm --linked --listing tldr.dis --symbols tldr.sym
expect "    \`ldr r0, [pc, #0]\` is not a terminator (fallthrough into padding)" e-p3 'scan_listing' FAIL "non-terminator"
lst $ARM '\n00001000 <fa>:\n    1000: 4770         \tbx\tlr\n    1002: bf00         \tnop\n    1004: 00 00 00 20  \t.word\t0x20000000\n' tdat '00001000 g     F .text\t00000008 fa\n'
listing e-p4 --arch arm --linked --listing tdat.dis --symbols tdat.sym
expect "R2-E8 a data row outside a \$d mapping region is rejected" e-p4 'scan_listing' FAIL unmapped_data
printf '00001004 l       .text\t00000000 $d.1\n' >> tdat.sym
listing e-p5 --arch arm --linked --listing tdat.dis --symbols tdat.sym
expect "    the same literal inside a \$d region passes" e-p5 'scan_listing' PASS

# R3: ARM/Thumb condition codes. Real llvm-mc-21 + ld.lld-21 images, listed by llvm-objdump-21 exactly as
# the audit does; each conditional transfer has an unconditional / non-call twin.
armfix() {  # armfix <name> <arm|thumb> <body> <expected mnemonic>: assert the fixture decodes as intended
  local tf=""; [[ $2 == thumb ]] && tf=".thumb_func"
  printf '.syntax unified\n.arch armv7-a\n.%s\n.globl _start\n.type _start,%%function\n%s\n_start:\n%b\n  bx lr\n.size _start, .-_start\n' "$2" "$tf" "$3" > "$1.s"
  llvm-mc-21 -triple=armv7a-none-eabi -filetype=obj "$1.s" -o "$1.o" 2>"$1.err" && ld.lld-21 -Ttext=0x20000 -e _start "$1.o" -o "$1.elf" 2>>"$1.err" \
    && llvm-objdump-21 -d -r -z --demangle "$1.elf" > "$1.dis" && llvm-objdump-21 -t --demangle "$1.elf" > "$1.sym" \
    && grep -qP "\t$4\t" "$1.dis" || { bad "fixture $1 did not assemble/decode as '$4': $(head -2 "$1.err")"; return 1; }
}
for mode in arm thumb; do
  it() { [[ $mode == thumb ]] && printf '  it %s\\n' "$1"; }
  armfix "c-bl-$mode" $mode "$(it ne)  blne _start" blne && \
    listing "e-cbl-$mode" --arch arm --linked --listing "c-bl-$mode.dis" --symbols "c-bl-$mode.sym" --stack-root _start --stack-sizes sz32 && \
    expect "R3-E1 conditional self-recursion \`blne <self>\` ($mode) is a call edge: no finite bound" "e-cbl-$mode" 'stack_bound' FAIL "_start -> _start"
  bls=bls; [[ $mode == thumb ]] && bls=bls.w  # Thumb-2 encodes the backward conditional branch as bls.w
  armfix "c-bls-$mode" $mode "  bls _start" $bls && \
    listing "e-cbls-$mode" --arch arm --linked --listing "c-bls-$mode.dis" --symbols "c-bls-$mode.sym" --stack-root _start --stack-sizes sz32 && \
    expect "      twin: \`$bls <self>\` ($mode) is a conditional branch (b+ls), a loop, not recursion" "e-cbls-$mode" 'stack_bound' PASS "worst=32"
  for ins in "blxne r3" "bxne r3"; do
    armfix "c-${ins%% *}-$mode" $mode "$(it ne)  $ins" "${ins%% *}" && \
      listing "e-c${ins%% *}-$mode" --arch arm --linked --listing "c-${ins%% *}-$mode.dis" --symbols "c-${ins%% *}-$mode.sym" --stack-root _start --stack-sizes sz32 && \
      expect "R3-E2 conditional register-indirect \`$ins\` ($mode) makes the bound unknown" "e-c${ins%% *}-$mode" 'stack_bound' FAIL "indirect or unresolved transfer"
  done
  armfix "c-bxnelr-$mode" $mode "$(it ne)  bxne lr" bxne && \
    listing "e-cbxnelr-$mode" --arch arm --linked --listing "c-bxnelr-$mode.dis" --symbols "c-bxnelr-$mode.sym" --stack-root _start --stack-sizes sz32 && \
    expect "      twin: a conditional return \`bxne lr\` ($mode) is not an indirect transfer" "e-cbxnelr-$mode" 'stack_bound' PASS "worst=32"
done
mkdir -p ind/src
printf '[package]\nname = "toy-ind"\nversion = "0.1.0"\nedition = "2021"\n' > ind/Cargo.toml
printf '#![no_std]\n#![forbid(unsafe_code)]\npub fn apply(f: fn(u32) -> u32, x: u32) -> u32 { f(x).wrapping_add(1) }\n' > ind/src/lib.rs
printf 'use core::hint::black_box;\nfn dbl(x: u32) -> u32 { x.wrapping_mul(2) }\npub fn uvh_audit_entry() { black_box(toy_ind::apply(black_box(dbl as fn(u32) -> u32), black_box(3))); }\n' > probe-ind.rs
audit e-ind --crate-dir ind --probe probe-ind.rs --target thumbv7em-none-eabihf
expect "R3-E3 an unknown bound (indirect call) fails closed on a bare-metal image with NO --stack-budget" e-ind 'thumbv7em-none-eabihf.stack_bounded' FAIL "indirect or unresolved transfer"
audit e-thumb-nb --crate-dir so --probe probe.rs --target thumbv7em-none-eabihf
expect "      twin: a fully known bound passes without --stack-budget" e-thumb-nb 'thumbv7em-none-eabihf.stack_bounded' PASS "no --stack-budget declared"
audit e-rec-nb --crate-dir rec --probe probe-rec.rs --target thumbv7em-none-eabihf
expect "R3-E4 recursion without --stack-budget also fails the bound check (not only call_graph_no_recursion)" e-rec-nb 'thumbv7em-none-eabihf.stack_bounded' FAIL "walk"

echo "## verify_slice.sh"
mkdir -p vs/shell/crates/toy-shell/src vs/verification/slices
printf '[workspace]\nmembers = ["crates/toy-shell"]\nresolver = "3"\n' > vs/shell/Cargo.toml
printf '[package]\nname = "toy-shell"\nversion = "0.1.0"\nedition = "2024"\n' > vs/shell/crates/toy-shell/Cargo.toml
printf '//! Toy QM shell crate.\n\n/// Adds one.\npub fn bump(x: u32) -> u32 {\n    x.wrapping_add(1)\n}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn bump_adds_one() {\n        assert_eq!(super::bump(1), 2);\n    }\n}\n' > vs/shell/crates/toy-shell/src/lib.rs
(cd vs/shell && cargo generate-lockfile --offline -q)
slice() {  # slice <tck_command or __none__> [extra manifest JSON]
  python3 -IB -c 'import json,sys; m={"schema":"up-verify-harness-slice-v2","slice_id":"toy-shell","repo_role":"up-tck","profile":"shell-only"}
m.update(json.loads(sys.argv[2])) if len(sys.argv) > 2 else None
m.update({} if sys.argv[1] == "__none__" else {"tck_command": sys.argv[1]})
json.dump({k: v for k, v in m.items() if v is not None}, open("vs/verification/slices/s.json", "w"))' "$@"
}
vslice() { local n=$1; shift; mkdir -p "vo-$n"; echo "user notes" > "vo-$n/USER_NOTES.txt"
  run "$n" "$B/verify_slice.sh" --repo-root vs --slice-manifest verification/slices/s.json --out "vo-$n" "$@"; }
vreceipt() {  # vreceipt <label> <name> <rc pass|fail> <python predicate over receipt d>
  local rc; rc=$(cat "$2.rc")
  if [[ ( $3 == pass && $rc == 0 ) || ( $3 == fail && $rc != 0 ) ]] && [[ -f vo-$2/USER_NOTES.txt ]] && python3 -IB -c \
    "import json,sys; d=json.load(open('vo-$2/SLICE_RECEIPT.json')); sys.exit(0 if ($4) else 1)"; then ok "$1"
  else bad "$1 (rc=$rc) $(tail -3 "$2.log" | tr '\n' ' ')"; fi
}
slice "echo '1 scenarios (1 passed)'"
vslice v-ok --staged-tree
vreceipt "   shell-only staged slice with a counted 1/1 TCK earns HOST_VERIFICATION_PASS; user file kept" v-ok pass \
  "d['HOST_VERIFICATION_PASS'] is True and d['input_mode'] == 'staged-tree' and d['PRODUCT_QUALIFICATION_PASS'] is False"
slice __none__
vslice v-notck --staged-tree
vreceipt "R2-V1 a missing required Gherkin TCK fails closed; user file in --out survives" v-notck fail \
  "d['verdict'] == 'FAIL' and 'tck: MISSING' in d['problems']"
slice "echo '0 scenarios (0 passed)'"
vslice v-zero --staged-tree
vreceipt "R2-V2 a TCK that exits 0 after 0 scenarios fails closed" v-zero fail "any(p.startswith('tck: FAIL') for p in d['problems'])"
slice "echo '1 scenarios (1 passed)'"
vslice v-nogit
vreceipt "R2-V3 a non-Git root without --staged-tree is git_guard MISSING (never silently skipped)" v-nogit fail \
  "'git_guard: MISSING' in d['problems']"
slice "echo '1 scenarios (1 passed)'" '{"repo_role": null}'
vslice v-norole --staged-tree
vreceipt "R2-V4 a manifest without repo_role is rejected before any stage (placeholder FAIL stays)" v-norole fail \
  "d['verdict'] == 'FAIL' and d['reason'] == 'run in progress or aborted'"
slice "echo '1 scenarios (1 passed)'" '{"repo_role": "up-gateway-rust"}'
vslice v-parked --staged-tree
vreceipt "      ... and so is a parked write-forbidden repo_role (STOP-1)" v-parked fail "d['verdict'] == 'FAIL'"
mkdir -p vo-v-owned/stages && echo keep > vo-v-owned/stages/mine.txt
slice "echo '1 scenarios (1 passed)'"
vslice v-owned --staged-tree
[[ $(cat v-owned.rc) != 0 && -f vo-v-owned/stages/mine.txt ]] && grep -q 'is not harness-owned' v-owned.log \
  && ok "R2-V5 an existing non-harness <out>/stages directory is never deleted" || bad "R2-V5 stages ownership"

echo
echo "NEGATIVE_CONTROLS passed=$PASS failed=$FAILN PRODUCTION=NO-GO SILICON_QUALIFICATION=NO-GO ASIL-B=NO-GO"
[[ $FAILN -eq 0 ]]
