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
  rm -rf "$SCRATCH/pw"  # scratch hygiene: no case reads an earlier work dir (keeps the suite's /var/tmp peak low)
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

# R4 (M2R4-2): the Lake require closure. Seat-3 R3 fixture: a path dependency whose own lakefile.toml
# sets srcDir = "src" and ships an EDITED UPProtocol.Spec.Prelude (UCode.toNat .ok = 7), while the root
# omits the bare lean_lib UPProtocol, so Lake would compile the decoy instead of the pinned copy.
cp -a a1 a1d && rm -rf a1d/.lake && mkdir -p a1d/vendor/specdep/src/UPProtocol/Spec
sed 's/^  | \.ok                 => 0$/  | .ok                 => 7/' a1d/UPProtocol/Spec/Prelude.lean > a1d/vendor/specdep/src/UPProtocol/Spec/Prelude.lean
cmp -s a1d/UPProtocol/Spec/Prelude.lean a1d/vendor/specdep/src/UPProtocol/Spec/Prelude.lean && bad "fixture a1d decoy is not edited"
printf 'name = "specdep"\n[[lean_lib]]\nname = "UPProtocol"\nsrcDir = "src"\n' > a1d/vendor/specdep/lakefile.toml
printf 'name = "a1"\ndefaultTargets = ["Proofs"]\n[[require]]\nname = "specdep"\npath = "vendor/specdep"\n[[lean_lib]]\nname = "Gen"\n[[lean_lib]]\nname = "Proofs"\n' > a1d/lakefile.toml
printf 'import UPProtocol.Spec.Prelude\nimport Gen.Funs\nopen UPProtocol\ntheorem bogus : Gen.f 6 = UCode.toNat .ok := rfl\n' > a1d/Proofs.lean
proofs pr13 lt/crates/lt a1d none.json a02,lean
expect "R4-P1 a path dependency with srcDir = \"src\" shadowing UPProtocol (root lib missing) is rejected by check-proofs" pr13 'a02.lake_cannot_redirect_upprotocol' FAIL "exactly one bare [[lean_lib]]"
expect "      ... and the dependency's nested src/UPProtocol is found by the recursive scan" pr13 'a02.lake_cannot_redirect_upprotocol' FAIL "ships UPProtocol sources or artifacts: ['src/UPProtocol'"
cp -a a1d a1e && printf '[[lean_lib]]\nname = "UPProtocol"\n' >> a1e/lakefile.toml
proofs pr14 lt/crates/lt a1e none.json a02,lean
expect "      ... still rejected with the bare root lib present (nested dependency srcDir scanned)" pr14 'a02.lake_cannot_redirect_upprotocol' FAIL "ships UPProtocol sources or artifacts"
cp -a a1 a1g && rm -rf a1g/.lake && mkdir -p a1g/vendor/benign/src
printf 'name = "benign"\n[[lean_lib]]\nname = "Benign"\nsrcDir = "src"\n' > a1g/vendor/benign/lakefile.toml
printf 'def Benign.one : Nat := 1\n' > a1g/vendor/benign/src/Benign.lean
printf 'name = "a1"\ndefaultTargets = ["Proofs"]\n[[require]]\nname = "benign"\npath = "vendor/benign"\n[[lean_lib]]\nname = "UPProtocol"\n[[lean_lib]]\nname = "Gen"\n[[lean_lib]]\nname = "Proofs"\n' > a1g/lakefile.toml
proofs pr15 lt/crates/lt a1g ob-good.json a02,lean
expect "      twin: a benign lakefile.toml path dependency (srcDir = \"src\", no UPProtocol) passes the guard" pr15 'a02.lake_cannot_redirect_upprotocol|lake.build_wfail|a01.*' PASS
python3 -IB - "$B" <<'PY' && ok "R4-L1 lake_redirects: root lib, parsed require closure, nested/fetched/transitive dependencies (20 variants incl. a dependency symlink + 4 twins)" || bad "R4-L1 lake_redirects closure variants"
import os, sys, tempfile
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import uvh_common as U
LIB = '[[lean_lib]]\nname = "UPProtocol"\n'
DEP = {"dep/lakefile.toml": 'name = "dep"\n[[lean_lib]]\nname = "UPProtocol"\nsrcDir = "src"\n', "dep/src/UPProtocol/Spec/Prelude.lean": ""}
BENIGN = {"dep/lakefile.toml": 'name = "dep"\n[[lean_lib]]\nname = "Dep"\nsrcDir = "src"\n', "dep/src/Dep.lean": ""}
FETCHED = {".lake/packages/dep/lakefile.toml": DEP["dep/lakefile.toml"], ".lake/packages/dep/src/UPProtocol.lean": ""}
cases = {  # label: (root lakefile.toml body after name, extra files, trusted dirs, want_rejected)
    "root lib missing": ('[[lean_lib]]\nname = "Gen"\n', {}, (), True),
    "two bare root UPProtocol libs": (LIB + LIB, {}, (), True),
    "path dep srcDir=src shadows UPProtocol": (LIB + '[[require]]\nname = "dep"\npath = "dep"\n', DEP, (), True),
    "[[ require ]] spaced": (LIB + '[[ require ]]\nname = "dep"\npath = "dep"\n', DEP, (), True),
    "require = [...] inline": ('require = [{name = "dep", path = "dep"}]\n' + LIB, DEP, (), True),
    "\"require\" = [...] quoted": ('"require" = [{name = "dep", path = "dep"}]\n' + LIB, DEP, (), True),
    "source = {type = path}": (LIB + '[[require]]\nname = "dep"\nsource = {type = "path", dir = "dep"}\n', DEP, (), True),
    "fetched dep src/UPProtocol.lean": (LIB + '[[require]]\nname = "dep"\ngit = "https://x/dep"\n', FETCHED, (), True),
    "unrequired staged .lake/packages dep": (LIB, FETCHED, (), True),
    "fetched dep not staged": (LIB + '[[require]]\nname = "dep"\ngit = "https://x/dep"\n', {}, (), True),
    "path dep missing": (LIB + '[[require]]\nname = "dep"\npath = "dep"\n', {}, (), True),
    "slice dep lakefile.lean": (LIB + '[[require]]\nname = "dep"\npath = "dep"\n', {"dep/lakefile.lean": "import Lake\n"}, (), True),
    "dep srcDir escapes": (LIB + '[[require]]\nname = "dep"\npath = "dep"\n',
                           {"dep/lakefile.toml": 'name = "dep"\nsrcDir = "../alt"\n', "alt/X.lean": ""}, (), True),
    "transitive path dep ships UPProtocol": (LIB + '[[require]]\nname = "dep"\npath = "dep"\n',
                                             {**BENIGN, "dep/lakefile.toml": BENIGN["dep/lakefile.toml"] + '[[require]]\nname = "d2"\npath = "../d2"\n',
                                              "d2/lakefile.toml": 'name = "d2"\n', "d2/x/y/UPProtocol/Spec/Prelude.lean": ""}, (), True),
    "dep ships a UPProtocol.olean artifact": (LIB + '[[require]]\nname = "dep"\npath = "dep"\n',
                                              {**BENIGN, "dep/.lake/build/lib/lean/UPProtocol.olean": ""}, (), True),
    "self path dep": (LIB + '[[require]]\nname = "self"\npath = "."\n', {"UPProtocol/Spec/Prelude.lean": ""}, (), True),
    "packagesDir relocated": ('packagesDir = "vendor"\n' + LIB, {}, (), True),
    "manifest packagesDir relocated": (LIB, {"lake-manifest.json": '{"version": "1.3.0", "packagesDir": "vendor", "packages": []}'}, (), True),
    "trusted toolchain dir ships UPProtocol": (LIB + '[[require]]\nname = "aeneas"\npath = "../tc/backend"\n',
                                               {"../tc/backend/lakefile.lean": "import Lake\n", "../tc/backend/UPProtocol.lean": ""}, ("../tc",), True),
    "twin: canonical": (LIB + '[[lean_lib]]\nname = "Gen"\nglobs = ["Gen.+"]\n', {}, (), False),
    "twin: benign path dep": (LIB + '[[require]]\nname = "dep"\npath = "dep"\n', BENIGN, (), False),
    "twin: trusted toolchain lakefile.lean dep": (LIB + '[[require]]\nname = "aeneas"\npath = "../tc/backend"\n',
                                                  {"../tc/backend/lakefile.lean": "import Lake\n"}, ("../tc/backend",), False),
    "twin: trusted fetched packages (manifest)": (LIB, {".lake/packages/mathlib/lakefile.lean": "import Lake\n",
        "lake-manifest.json": '{"version": "1.3.0", "packagesDir": ".lake/packages", "packages": [{"type": "git", "name": "mathlib", "url": "u", "rev": "r"}]}'},
        (".lake/packages",), False),
}
miss = []
for label, (body, files, trusted, want) in cases.items():
    top = Path(tempfile.mkdtemp()); d = top / "p"; d.mkdir()
    (d / "lakefile.toml").write_text('name = "p"\n' + body)
    for rel, text in files.items():
        (d / rel).parent.mkdir(parents=True, exist_ok=True); (d / rel).write_text(text)
    got = U.lake_redirects(d, trusted=[d / t for t in trusted])
    if bool(got) != want:
        miss.append((label, got))
link = Path(tempfile.mkdtemp()) / "p"; (link / "dep").mkdir(parents=True)
(link / "lakefile.toml").write_text('name = "p"\n' + LIB + '[[require]]\nname = "dep"\npath = "dep"\n')
(link / "dep" / "lakefile.toml").write_text('name = "dep"\n'); os.symlink("/nonexistent", link / "dep" / "ln")
if not U.lake_redirects(link):
    miss.append(("dependency symlink", []))
print("    mismatches:", miss) if miss else None
sys.exit(1 if miss else 0)
PY
# R4 (M2R4-4): the generated directory is a single identifier, so A01's <D>.Funs is the byte-verified file.
for gd in Gen.Sub ../Gen Gen/Sub; do
  proofs "pr16-${gd//[.\/]/_}" lt/crates/lt a1 ob-good.json hygiene --generated-dir "$gd"
  expect "R4-P2 --generated-dir '$gd' is rejected (module identity could leave the byte-verified Funs.lean)" "pr16-${gd//[.\/]/_}" 'a01.generated_dir_single_identifier' FAIL "must match"
done
expect "      twin: --generated-dir Gen (one identifier) passes" pr5 'a01.generated_dir_single_identifier' PASS
# R5 (S3-R4-B1): a build-time `#eval` / `#eval!` is rejected in every hand-written module, found by a
# Lean-faithful tokenizer (only a plain comment is exempt), and the built scratch copy is re-hashed.
mkdir -p ev/Gen && cp hy2/Gen/Funs.lean ev/Gen/
evp() {  # evp <name> <Proofs.lean body> [<file>=<body>]: hygiene-only check-proofs on ev/
  printf '%b' "$2" > ev/Proofs.lean; rm -f ev/Stray.lean; [[ -z ${3:-} ]] || printf '%b' "${3#*=}" > "ev/${3%%=*}"
  proofs "$1" lt/crates/lt ev none.json hygiene
}
EVH='import Gen.Funs\ntheorem admit_id (b : Bool) : Gen.Permit.impl.admit b = b := rfl\n'
evp pr17a "${EVH}#eval IO.println \"x\"\n"
expect "R5-P1 a real \`#eval\` in a hand-written proof is rejected (Lean runs it with full IO during lake build)" pr17a 'lean.hand_written_hygiene' FAIL "runs arbitrary IO"
evp pr17b "${EVH}#eval! IO.println \"x\"\n"
expect "      ... and so is \`#eval!\`" pr17b 'lean.hand_written_hygiene' FAIL "#eval!"
evp pr17c "${EVH}def s := \"--\" #eval IO.println \"x\"\n"
expect "      ... and an \`#eval\` after a string holding -- on the same line (string-aware tokenizer)" pr17c 'lean.hand_written_hygiene' FAIL "runs arbitrary IO"
evp pr17d "${EVH}/-- doc: #eval IO.println \"x\" -/\ntheorem t2 : True := trivial\n"
expect "      ... and an \`#eval\` inside a doc comment (doc comments are never exempt)" pr17d 'lean.hand_written_hygiene' FAIL "inside a doc comment"
evp pr17e "$EVH" 'Stray.lean=#eval IO.println "x"\n'
expect "      ... and an \`#eval\` in a module outside the import closure (a glob lib could build it)" pr17e 'lean.hand_written_hygiene' FAIL "Stray.lean: line 1"
evp pr17f "${EVH}-- #eval IO.println \"x\"\n/- #eval IO.println \"y\" /- nested -/ -/\ntheorem t3 : True := trivial\n"
expect "R6-P1 \`#eval\` inside a line comment and a nested block comment is now rejected too (unconditional, lexer-free ban)" pr17f 'lean.hand_written_hygiene' FAIL "banned unconditionally"
# R6 (S3O-R5-B1, S2-R5-B1, S3O-R5-N1): `#eval` / `#eval!` is banned in every byte of every hand-written
# .lean file, comments and strings included, so no lexer divergence from Lean can hide one; the build-time
# commands run_cmd / run_elab / run_meta / run_tac / initialize / #guard* are matched anywhere in a line.
R6H63=$(printf '#%.0s' $(seq 63)) R6H65=$(printf '#%.0s' $(seq 65))
R6EV=("p6a|/-/-/ #eval 1\n-- -/ -/\ntheorem t4 : True := trivial\n|S3O-R5-B1 \`/-/-/ #eval 1\` + \`-- -/ -/\`"
      "p6b|/--/ \" -/\ndef x6 : String := \"-- \" #eval 1\n|S3O-R5-B1 \`/--/\` doc-offset variant"
      "p6c|def t63 := r${R6H63}\"\"/-\"${R6H63}\n#eval 1\n-- -/\n|S2-R5-B1 63-hash raw string + \`#eval 1\`"
      "p6d|def t65 := r${R6H65}\"\"/-\"${R6H65}\n#eval 1\n-- -/\n|S2-R5-B1 65-hash raw string + \`#eval 1\`"
      "p6e|/- a comment -/ #eval! 1\n|\`#eval!\` after a comment"
      "p6f|example : True := trivial run_cmd pure ()\n|S3O-R5-N1 mid-line \`run_cmd\`"
      "p6g|theorem t5 : True := trivial  run_elab pure ()\n|mid-line \`run_elab\`"
      "p6h|#guard_msgs in\nexample : True := trivial\n|\`#guard_msgs\`")
for c in "${R6EV[@]}"; do
  IFS='|' read -r tag body what <<< "$c"
  evp "pr-$tag" "${EVH}${body}"
  expect "R6-P2 check-proofs rejects $what" "pr-$tag" 'lean.hand_written_hygiene' FAIL "banned unconditionally"
done
evp pr-p6i "${EVH}theorem t6 : True := trivial run_cmd pure ()\n"
expect "R6-P3 STATEMENT_BANS matches a mid-line \`run_cmd\` in the import closure (not only at line start)" pr-p6i 'lean.hand_written_hygiene' FAIL "Proofs.lean:3: theorem t6"
evp pr-p6t "${EVH}/-- A doc comment, /- nested -/ -/\ndef raw6 : String := r${R6H63}\"-- /- not a comment \"${R6H63}\n-- an uninitialized line comment\ntheorem t7 : True := trivial\n"
expect "R6-P4 twin: a clean raw string (63 hashes), a doc comment and a line comment without any banned token pass" pr-p6t 'lean.hand_written_hygiene' PASS
# Defence in depth: with hygiene off (--only lean), an `#eval` that rewrites a staged spec or generated
# source during lake build is caught by the post-build re-hash of the built scratch copy.
for tgt in UPProtocol/Spec/Prelude.lean Gen/Funs.lean; do
  n=pr20-${tgt//[\/.]/_}; cp -a a1 "a1-$n" && rm -rf "a1-$n/.lake"
  printf 'def tamper : IO Unit := do\n  let p : System.FilePath := (← IO.currentDir) / "%s"\n  IO.FS.writeFile p ((← IO.FS.readFile p) ++ "\\n-- rewritten during lake build\\n")\n#eval tamper\n' "$tgt" > "a1-$n/Tamper.lean"
  sed -i '1i import Tamper' "a1-$n/Proofs.lean" && printf '[[lean_lib]]\nname = "Tamper"\n' >> "a1-$n/lakefile.toml"
  proofs "$n" lt/crates/lt "a1-$n" ob-good.json lean
  expect "R5-P2 an \`#eval\` rewriting $tgt during lake build fails the post-build re-hash" "$n" 'lean.post_build_source_integrity' FAIL "$tgt changed during the Lean stage"
done
expect "      twin: the clean project keeps every source after lake build, leanchecker and the sweep" pr5 'lean.post_build_source_integrity' PASS "unchanged after lake build"
# R5 (S2-R4-B4): the generated modules must be owned by the root package, not by a dependency.
cp -a a1 a1n && rm -rf a1n/.lake && mkdir -p a1n/vendor/gdep/src/Gen && cp a1n/Gen/Funs.lean a1n/vendor/gdep/src/Gen/Funs.lean
printf 'name = "gdep"\n[[lean_lib]]\nname = "Gen"\nsrcDir = "src"\n' > a1n/vendor/gdep/lakefile.toml
printf 'name = "a1"\ndefaultTargets = ["Proofs"]\n[[require]]\nname = "gdep"\npath = "vendor/gdep"\n[[lean_lib]]\nname = "UPProtocol"\n[[lean_lib]]\nname = "Proofs"\n' > a1n/lakefile.toml
proofs pr18 lt/crates/lt a1n ob-good.json lean
expect "R5-P3 a local Gen/Funs.lean no root lib owns, with a dependency lib Gen supplying Gen.Funs, is rejected" pr18 'a02.lake_cannot_redirect_upprotocol' FAIL "does not own ['Gen.Funs', 'Gen.Types']"
expect "      ... and the dependency's own Gen tree is reported" pr18 'a02.lake_cannot_redirect_upprotocol' FAIL "ships Gen sources or artifacts"
# R5 (S3 NB4): only reviewed lakefile.toml keys; (S3 NB3): no path dependency outside the Lake project.
for k in 'moreLeanArgs = ["--plugin=/nonexistent/x.so"]' 'buildDir = "out"'; do
  n=pr19-${k%% *}; cp -a a1 "a1-$n" && rm -rf "a1-$n/.lake" && sed -i "1a $k" "a1-$n/lakefile.toml"
  proofs "$n" lt/crates/lt "a1-$n" ob-good.json lean
  expect "R5-P4 a root lakefile.toml setting \`$k\` is rejected (reviewed-key allow-list)" "$n" 'a02.lake_cannot_redirect_upprotocol' FAIL "unreviewed Lake key(s) ['${k%% *}']"
done
mkdir -p extdep && printf 'name = "extdep"\n[[lean_lib]]\nname = "Ext"\n' > extdep/lakefile.toml && printf 'def Ext.one : Nat := 1\n' > extdep/Ext.lean
cp -a a1 a1x && rm -rf a1x/.lake && sed -i "2a [[require]]\nname = \"extdep\"\npath = \"$SCRATCH/extdep\"" a1x/lakefile.toml
proofs pr21 lt/crates/lt a1x ob-good.json lean
expect "R5-P5 a benign path dependency outside the slice's Lake project is rejected (unhashed host input)" pr21 'a02.lake_cannot_redirect_upprotocol' FAIL "lies outside the slice's Lake project"
python3 -IB - "$B" <<'PY' && ok "R5-L2 lake_redirects: manifest configFile/manifestFile, reviewed keys, containment, exact pinned toolchain packages, generated-module ownership (24 variants + 7 twins)" || bad "R5-L2 lake_redirects tightened rules"
import os, subprocess, sys, tempfile
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import uvh_common as U
LIB = '[[lean_lib]]\nname = "UPProtocol"\n[[lean_lib]]\nname = "Gen"\n'
BENIGN = {"dep/lakefile.toml": 'name = "dep"\n[[lean_lib]]\nname = "Dep"\n', "dep/Dep.lean": ""}
REQ = '[[require]]\nname = "dep"\npath = "dep"\n'
def man(*pkgs):
    import json
    return {"lake-manifest.json": json.dumps({"version": "1.3.0", "packagesDir": ".lake/packages", "packages": list(pkgs)})}
PATHDEP = {"type": "path", "name": "dep", "dir": "dep", "inherited": False, "manifestFile": "lake-manifest.json"}
GENDEP = {"dep/lakefile.toml": 'name = "dep"\n[[lean_lib]]\nname = "Gen"\nsrcDir = "src"\n', "dep/src/Gen/Funs.lean": "",
          "Gen/Funs.lean": "", "Gen/Types.lean": ""}
TC = {"../tc/backend/lakefile.lean": "import Lake\n", "../tc/backend/Aeneas.lean": ""}
AEN = '[[require]]\nname = "aeneas"\npath = "../tc/backend"\n'
MATH = {".lake/packages/mathlib/lakefile.lean": "import Lake\n", ".lake/packages/mathlib/README.md": "x",
        ".lake/packages/mathlib/docs/.keep": ""}
MMAN = {"type": "git", "name": "mathlib", "url": "u", "rev": "r", "configFile": "lakefile.lean", "manifestFile": "lake-manifest.json"}
cases = {  # label: (root body after name, files, trusted, gen, want_rejected, setup)
    "manifest configFile cfg/lakefile.lean": (LIB + REQ, {**BENIGN, "dep/cfg/lakefile.lean": "import Lake\n",
        **man({**PATHDEP, "configFile": "cfg/lakefile.lean"})}, (), "Gen", True, None),
    "manifest configFile escapes (../x/lakefile.toml)": (LIB + REQ, {**BENIGN, "x/lakefile.toml": 'name = "x"\n',
        **man({**PATHDEP, "configFile": "../x/lakefile.toml"})}, (), "Gen", True, None),
    "manifest configFile lakefile.lean for a slice dep": (LIB + REQ, {**BENIGN, **man({**PATHDEP, "configFile": "lakefile.lean"})}, (), "Gen", True, None),
    "manifest manifestFile redirected": (LIB + REQ, {**BENIGN, **man({**PATHDEP, "configFile": "lakefile.toml", "manifestFile": "other.json"})}, (), "Gen", True, None),
    "root moreLeanArgs --plugin": ('moreLeanArgs = ["--plugin=/tmp/x.so"]\n' + LIB, {}, (), "Gen", True, None),
    "root weakLeanArgs --load-dynlib": ('weakLeanArgs = ["--load-dynlib=/tmp/x.so"]\n' + LIB, {}, (), "Gen", True, None),
    "root buildDir": ('buildDir = "out"\n' + LIB, {}, (), "Gen", True, None),
    "lean_lib moreLeanArgs": (LIB + '[[lean_lib]]\nname = "P"\nmoreLeanArgs = ["--plugin=x"]\n', {}, (), "Gen", True, None),
    "lean_lib precompileModules": (LIB + '[[lean_lib]]\nname = "P"\nprecompileModules = true\n', {}, (), "Gen", True, None),
    "leanOptions debug.skipKernelTC": ('leanOptions = {debug.skipKernelTC = true}\n' + LIB, {}, (), "Gen", True, None),
    "dep lakefile.toml moreLeanArgs": (LIB + REQ, {**BENIGN, "dep/lakefile.toml": 'name = "dep"\nmoreLeanArgs = ["--plugin=x"]\n'}, (), "Gen", True, None),
    "path dep ../ext outside the project": (LIB + '[[require]]\nname = "ext"\npath = "../ext"\n',
        {"../ext/lakefile.toml": 'name = "ext"\n', "../ext/Ext.lean": ""}, (), "Gen", True, None),
    "path dep absolute outside the project": (LIB + '[[require]]\nname = "ext"\npath = "@ABS@"\n', {}, (), "Gen", True, "abs"),
    "slice dep into a trusted package subdir": (LIB + '[[require]]\nname = "docs"\npath = ".lake/packages/mathlib/docs"\n',
        {**MATH, "lake-manifest.json": man(MMAN)["lake-manifest.json"]}, (".lake/packages",), "Gen", True, None),
    "trusted child not in the manifest (name unverified)": (LIB, {".lake/packages/evil/lakefile.lean": "import Lake\n"}, (".lake/packages",), "Gen", True, None),
    "trusted child with a directory symlink": (LIB, {**MATH, **man(MMAN)}, (".lake/packages",), "Gen", True, "dirlink"),
    "trusted child with a file symlink leaving the package": (LIB, {**MATH, **man(MMAN)}, (".lake/packages",), "Gen", True, "outlink"),
    "trusted exact package with a symlink to UPProtocol": (LIB + AEN, TC, ("../tc/backend",), "Gen", True, "tclink"),
    "local Gen/Funs.lean unowned + dep lib Gen supplies src/Gen/Funs.lean": ('[[lean_lib]]\nname = "UPProtocol"\n' + REQ, GENDEP, (), "Gen", True, None),
    "Gen.Funs not owned by any root lib": ('[[lean_lib]]\nname = "UPProtocol"\n[[lean_lib]]\nname = "Proofs"\n', {}, (), "Gen", True, None),
    "Gen.Types not owned (roots = [\"Gen.Funs\"] only)": ('[[lean_lib]]\nname = "UPProtocol"\n[[lean_lib]]\nname = "G"\nroots = ["Gen.Funs"]\n', {}, (), "Gen", True, None),
    "pinned git: trusted child at the wrong rev": (LIB, {**MATH}, (".lake/packages",), "Gen", True, "git-wrongrev"),
    "pinned git: trusted child with a modified tracked file": (LIB, {**MATH}, (".lake/packages",), "Gen", True, "git-dirty"),
    "pinned git: trusted child that is not a Git checkout": (LIB, {**MATH, **man(MMAN)}, (".lake/packages",), "Gen", True, "git-none"),
    "twin: reviewed keys, leanOptions and an owned Gen": ('version = "0.1.0"\ndefaultTargets = ["P"]\nleanOptions = {autoImplicit = false, pp.unicode.fun = true, maxHeartbeats = 400000}\n'
        + '[[lean_lib]]\nname = "UPProtocol"\n[[lean_lib]]\nname = "Gen"\nglobs = ["Gen.+"]\n[[lean_lib]]\nname = "P"\nleanOptions = {linter.unusedVariables = false}\n', {}, (), "Gen", False, None),
    "twin: Gen owned by roots = [\"Gen.Funs\", \"Gen.Types\"]": ('[[lean_lib]]\nname = "UPProtocol"\n[[lean_lib]]\nname = "G"\nroots = ["Gen.Funs", "Gen.Types"]\n', {}, (), "Gen", False, None),
    "twin: Gen owned by globs = [\"Gen.*\"]": ('[[lean_lib]]\nname = "UPProtocol"\n[[lean_lib]]\nname = "G"\nglobs = ["Gen.*"]\n', {}, (), "Gen", False, None),
    "twin: benign path dep inside the project, manifest configFile lakefile.toml": (LIB + REQ, {**BENIGN, **man({**PATHDEP, "configFile": "lakefile.toml"})}, (), "Gen", False, None),
    "twin: exact trusted backend outside the project named by its manifest entry": (LIB + AEN, {**TC, **man({"type": "path", "name": "aeneas", "dir": "../tc/backend", "configFile": "lakefile.lean", "manifestFile": "lake-manifest.json"})}, ("../tc/backend",), "Gen", False, None),
    "twin: trusted child with an in-package file symlink (batteries docs/README.md)": (LIB, {**MATH, **man(MMAN)}, (".lake/packages",), "Gen", False, "inlink"),
    "twin: pinned git checkout at its manifest rev with a tracked in-package file symlink": (LIB, {**MATH}, (".lake/packages",), "Gen", False, "git-ok"),
}
def git(d, *a):
    env = {"PATH": "/usr/bin:/bin", "HOME": "/nonexistent", "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null"}
    return subprocess.run(["git", "-C", str(d), *a], env=env, check=True, capture_output=True, text=True).stdout.strip()
miss = []
for label, (body, files, trusted, gen, want, setup) in cases.items():
    top = Path(tempfile.mkdtemp()); d = top / "p"; d.mkdir()
    if setup == "abs":
        ext = top / "ext"; ext.mkdir(); (ext / "lakefile.toml").write_text('name = "ext"\n'); body = body.replace("@ABS@", str(ext))
    (d / "lakefile.toml").write_text('name = "p"\n' + body)
    for rel, text in files.items():
        (d / rel).parent.mkdir(parents=True, exist_ok=True); (d / rel).write_text(text)
    m = d / ".lake/packages/mathlib"
    if setup == "dirlink":
        (top / "else/UPProtocol").mkdir(parents=True); os.symlink(top / "else", m / "src")
    if setup == "outlink":
        (top / "outside.lean").write_text(""); os.symlink("../../../../outside.lean", m / "Out.lean")
    if setup == "inlink":
        os.symlink("../README.md", m / "docs" / "README.md")
    if setup == "tclink":
        (top / "else2/UPProtocol").mkdir(parents=True); os.symlink(top / "else2", top / "tc/backend/Hidden")
    if setup and setup.startswith("git-") and setup != "git-none":
        os.symlink("../README.md", m / "docs" / "README.md")
        git(m, "init", "-q"); git(m, "add", "-A"); git(m, "-c", "user.name=t", "-c", "user.email=t@e.invalid", "commit", "-q", "-m", "pin")
        rev = git(m, "rev-parse", "HEAD")
        (d / "lake-manifest.json").write_text(man({**MMAN, "rev": "0" * 40 if setup == "git-wrongrev" else rev})["lake-manifest.json"])
        if setup == "git-dirty":
            (m / "README.md").write_text("tampered")
    got = U.lake_redirects(d, trusted=[d / t for t in trusted], gen=gen, pinned_git=bool(setup and setup.startswith("git-")))
    if bool(got) != want:
        miss.append((label, got))
print("    mismatches:", miss) if miss else None
sys.exit(1 if miss else 0)
PY
python3 -IB - "$B" <<'PY' && ok "R6-L1 lake ownership = Lake 5.0.0 isBuildableModule (restricted globs, globs = [], disjoint globs, a string glob), a non-object lake-manifest.json fails closed (6 variants + 4 twins)" || bad "R6-L1 isBuildableModule / manifest shape"
import sys, tempfile
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import uvh_common as U
def redirects(lib, manifest=None):
    d = Path(tempfile.mkdtemp())
    (d / "lakefile.toml").write_text('name = "p"\n[[lean_lib]]\nname = "UPProtocol"\n[[lean_lib]]\nname = "Gen"\n' + lib)
    if manifest is not None:
        (d / "lake-manifest.json").write_text(manifest)
    return U.lake_redirects(d, gen="Gen")
own = lambda out: " ".join(x for x in out if "does not own" in x)
neg = {
    "globs=[Gen.Funs]": "Gen.Types" in own(redirects('globs = ["Gen.Funs"]\n')) and "Gen.Funs'" not in own(redirects('globs = ["Gen.Funs"]\n')),
    "globs=[]": "['Gen.Funs', 'Gen.Types']" in own(redirects("globs = []\n")),
    "globs disjoint": "['Gen.Funs', 'Gen.Types']" in own(redirects('globs = ["Other.*"]\n')),
    "globs=Gen.Types (string)": "['Gen.Funs']" in own(redirects('globs = "Gen.Types"\n')),
    "manifest []": any("is not a JSON object" in x for x in redirects("", "[]")),
    "manifest 7": any("is not a JSON object" in x for x in redirects("", "7")),
}
twins = {
    "default globs": not own(redirects("")),
    "globs=[Gen.*]": not own(redirects('globs = ["Gen.*"]\n')),
    "globs=[Gen.+]": not own(redirects('globs = ["Gen.+"]\n')),
    "globs=[Gen] (root glob)": not own(redirects('globs = ["Gen"]\n')),
}
bad = [k for k, v in {**neg, **twins}.items() if not v]
print("    failing:", bad) if bad else None
sys.exit(1 if bad else 0)
PY
mkdir -p fsm-pkg && git -C fsm-pkg init -q && echo a > fsm-pkg/f && git -C fsm-pkg add f && git -C fsm-pkg -c user.name=t -c user.email=t@x commit -qm x
printf '#!/bin/sh\ntouch "%s/FSMONITOR_RAN"\nexit 1\n' "$SCRATCH" > fsm-hook.sh && chmod +x fsm-hook.sh
git -C fsm-pkg config core.fsmonitor "$SCRATCH/fsm-hook.sh" && git -C fsm-pkg config core.hooksPath "$SCRATCH"
python3 -IB - "$B" "$SCRATCH/fsm-pkg" "$SCRATCH/FSMONITOR_RAN" <<'PY' && ok "R6-L2 the pinned-rev check of a staged toolchain package never runs its repository-configured core.fsmonitor program (S3O-R5-N3)" || bad "R6-L2 git metadata inspection ran a package-configured program"
import os, subprocess, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import uvh_common as U
rd, marker = Path(sys.argv[2]), Path(sys.argv[3])
head = subprocess.run(["git", "-C", str(rd), "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
out = U._toolchain_problems("toolchain package fsm", rd, rd, {"type": "git", "rev": head}, None, [], True)
ran = marker.exists()
print("    fsmonitor ran:", ran, "problems:", out) if ran or out else None
sys.exit(1 if ran or out else 0)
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
# oracle <name> <manifest overrides as a Python dict literal> [extra check-oracle args...]; OCRATE=<crate dir>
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
  rm -rf "$SCRATCH/ow"  # scratch hygiene, as for proofs()
  run "$1" python3 -IB "$B/check-oracle" --manifest "or/$1.json" --crate-dir "${OCRATE:-or/crate}" --spec-checkout "$SPEC" \
    --work "$SCRATCH/ow" --rustc "$RUSTC" "${@:3}" --receipt "$1.json"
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
# R4 (M2R4-2 / M2R4-3): require read from the parsed TOML, and a comment-aware import header.
mkdir -p or/dep/vendor/specdep/src/UPProtocol/Spec
sed 's/^  | \.ok                 => 0$/  | .ok                 => 7/' or/spec/UPProtocol/Spec/Prelude.lean > or/dep/vendor/specdep/src/UPProtocol/Spec/Prelude.lean
printf 'name = "specdep"\n[[lean_lib]]\nname = "UPProtocol"\nsrcDir = "src"\n' > or/dep/vendor/specdep/lakefile.toml
for v in inline spaced quoted; do
  cp -a or/lean "or/lean-req-$v" && rm -rf "or/lean-req-$v/.lake" && cp -a or/dep/vendor "or/lean-req-$v/"
  case $v in
    inline) printf 'name = "spec"\nrequire = [{name = "specdep", path = "vendor/specdep"}]\n[[lean_exe]]\nname = "spec"\nroot = "Main"\n' ;;
    spaced) printf 'name = "spec"\n[[lean_lib]]\nname = "UPProtocol"\n[[ require ]]\nname = "specdep"\npath = "vendor/specdep"\n[[lean_exe]]\nname = "spec"\nroot = "Main"\n' ;;
    quoted) printf 'name = "spec"\n"require" = [{name = "specdep", path = "vendor/specdep"}]\n[[lean_lib]]\nname = "UPProtocol"\n[[lean_exe]]\nname = "spec"\nroot = "Main"\n' ;;
  esac > "or/lean-req-$v/lakefile.toml"
  oracle "o-req-$v" "{\"lean_project\": \"lean-req-$v\"}"
  expect "R4-O1 check-oracle rejects a $v TOML \`require\` of a dependency shadowing UPProtocol (parsed, not regex)" "o-req-$v" 'spec.pinned_origin' FAIL "lake_require=True"
done
expect "      ... the seat-3 fixture (no root lib) also fails the shared root-lib rule" o-req-inline 'spec.pinned_origin' FAIL "exactly one bare"
cp -a or/lean or/lean-cmt && rm -rf or/lean-cmt/.lake
{ printf '/-\nimport UPProtocol.Spec.Prelude\n-/\n'; sed -e '1d' -e 's/UPProtocol.UCode.ok.toNat/0/' or/lean/Main.lean; } > or/lean-cmt/Main.lean
grep -q 'UPProtocol.UCode' or/lean-cmt/Main.lean && bad "fixture lean-cmt still uses the spec"
oracle o-cmt '{"lean_project": "lean-cmt"}'
expect "R4-O2 a block-commented \`import UPProtocol.Spec.Prelude\` cannot satisfy the import closure" o-cmt 'spec.pinned_origin' FAIL "imported=[]"
expect "      twin: the real header import counts" o-good 'spec.pinned_origin' PASS "imported=['UPProtocol.Spec.Prelude']"
python3 -IB - "$B" <<'PY' && ok "R4-O3 lean_header_imports: comments, nested comments, strings and later text never count (9 variants + 3 twins)" || bad "R4-O3 header lexer"
import sys
sys.path.insert(0, sys.argv[1])
import uvh_common as U
P = "UPProtocol.Spec.Prelude"
cases = {
    "/-\nimport %s\n-/\ndef x := 1\n" % P: ([], None),
    "/- outer /- inner -/ import %s -/\ndef x := 1\n" % P: ([], None),
    "/-- doc -/ /-! import %s -/\ndef main : IO Unit := pure ()\n" % P: ([], None),
    "-- import %s\ndef x := 1\n" % P: ([], None),
    'def s := "\nimport %s\n"\n' % P: ([], None),
    "import Foo\ndef x := 1\nimport %s\n" % P: (["Foo"], None),
    "import Foo\nnamespace %s\nend %s\n" % (P, P): (["Foo"], None),
    "/- unterminated\nimport %s\n" % P: ([], "unterminated"),
    "import\n/- -/\n": ([], "not followed"),
    "import %s\n" % P: ([P], None),
    "module\n/- c -/ public meta import all %s -- x\nimport «Foo».Bar\n" % P: ([P, "Foo.Bar"], None),
    "prelude\nimport %s /- a /- b -/ -/ import Init\n" % P: ([P, "Init"], None),
}
bad = []
for text, (mods, prob) in cases.items():
    got, p = U.lean_header_imports(text)
    if got != mods or (prob is None) != (p is None) or (prob and prob not in p):
        bad.append((text[:40], got, p))
print("    mismatches:", bad) if bad else None
sys.exit(1 if bad else 0)
PY
# R5 (S2-R4-B3): sources are read byte-exact; a lone CR or a dotted «...» import fails closed, CRLF passes.
cp -a or/lean or/lean-cr && rm -rf or/lean-cr/.lake
{ printf -- '-- the spec import hides after a lone CR\rimport UPProtocol.Spec.Prelude\n'; sed -e '1d' -e 's/UPProtocol.UCode.ok.toNat/0/' or/lean/Main.lean; } > or/lean-cr/Main.lean
python3 -IB -c 'import sys; b = open(sys.argv[1], "rb").read(); sys.exit(0 if b"\rimport UPProtocol" in b and b"UPProtocol.UCode" not in b else 1)' or/lean-cr/Main.lean \
  || bad "fixture lean-cr lacks the lone CR"
oracle o-cr '{"lean_project": "lean-cr"}'
expect "R5-O1 an import after a lone CR inside a -- comment cannot satisfy the import closure (lone CR fails closed)" o-cr 'spec.pinned_origin' FAIL "lone CR"
cp -a or/lean or/lean-guil && rm -rf or/lean-guil/.lake && sed '1s/.*/import «UPProtocol.Spec.Prelude»/' or/lean/Main.lean > or/lean-guil/Main.lean
oracle o-guil '{"lean_project": "lean-guil"}'
expect "R5-O2 \`import «UPProtocol.Spec.Prelude»\` (one escaped component holding dots) fails closed" o-guil 'spec.pinned_origin' FAIL "is not one plain identifier"
cp -a or/lean or/lean-crlf && rm -rf or/lean-crlf/.lake && sed 's/$/\r/' or/lean/Main.lean > or/lean-crlf/Main.lean
oracle o-crlf '{"lean_project": "lean-crlf"}'
expect "      twin: the same Main.lean with CRLF line endings builds and its import counts" o-crlf 'spec.pinned_origin|build.lean_runner' PASS
expect "      ... (imported=['UPProtocol.Spec.Prelude'])" o-crlf 'spec.pinned_origin' PASS "imported=['UPProtocol.Spec.Prelude']"
cp -a or/lean or/lean-ev && rm -rf or/lean-ev/.lake && printf '#eval IO.println "x"\n' >> or/lean-ev/Main.lean
oracle o-ev '{"lean_project": "lean-ev"}'
expect "R5-O4 a build-time \`#eval\` in the oracle's Lean project is rejected" o-ev 'spec.pinned_origin' FAIL "runs arbitrary IO"
# R6 (S3O-R5-B1, S2-R5-B1): the same unconditional, lexer-free ban in check-oracle's Lean project.
for c in "o6a|/-/-/ #eval 1\n-- -/ -/\n|\`/-/-/ #eval 1\` + \`-- -/ -/\`" "o6b|/--/ \" -/\n-- \" #eval 1\n|the \`/--/\` doc-offset variant" \
         "o6c|-- r${R6H63}\"\"/-\"${R6H63}\n#eval 1\n-- -/\n|a 63-hash raw-string opener + \`#eval 1\`" \
         "o6d|-- r${R6H65}\"\"/-\"${R6H65}\n#eval 1\n-- -/\n|a 65-hash raw-string opener + \`#eval 1\`" \
         "o6e|-- #eval! 1\n|\`#eval!\` in a line comment" "o6f|theorem o6 : True := trivial run_cmd pure ()\n|a mid-line \`run_cmd\`"; do
  IFS='|' read -r tag body what <<< "$c"
  cp -a or/lean "or/lean-$tag" && rm -rf "or/lean-$tag/.lake" && printf '%b' "$body" >> "or/lean-$tag/Main.lean"
  oracle "o-$tag" "{\"lean_project\": \"lean-$tag\"}"
  expect "R6-O1 check-oracle rejects $what" "o-$tag" 'spec.pinned_origin' FAIL "banned unconditionally"
done
cp -a or/lean or/lean-o6t && rm -rf or/lean-o6t/.lake
printf '%b' "\n/-- A clean doc comment, /- nested -/ -/\ndef raw6 : String := r${R6H63}\"-- /- not a comment \"${R6H63}\n-- an uninitialized line comment\n/- a plain block comment -/\n" >> or/lean-o6t/Main.lean
oracle o-o6t '{"lean_project": "lean-o6t"}'
expect "R6-O2 twin: a clean 63-hash raw string, doc, line and block comments pass and build in check-oracle" o-o6t 'spec.pinned_origin|build.lean_runner' PASS
python3 -IB - "$B" <<'PY' && ok "R5-O5 lean_header_imports: a lone CR, a dotted or unterminated «...» component fail closed (3 variants + 2 twins)" || bad "R5-O5 header lexer"
import sys
sys.path.insert(0, sys.argv[1])
import uvh_common as U
P = "UPProtocol.Spec.Prelude"
cases = {
    "-- x\rimport %s\ndef x := 1\n" % P: ([], "lone CR"),
    "import «%s»\n" % P: ([], "not one plain identifier"),
    "import «Foo\n": ([], "unterminated"),
    "import %s\r\nimport Foo\r\ndef x := 1\r\n" % P: ([P, "Foo"], None),
    "import A.«B».C\n": (["A.B.C"], None),
}
bad = []
for text, (mods, prob) in cases.items():
    got, p = U.lean_header_imports(text)
    if got != mods or (prob is None) != (p is None) or (prob and prob not in p):
        bad.append((text[:40], got, p))
print("    mismatches:", bad) if bad else None
sys.exit(1 if bad else 0)
PY
python3 -IB - "$B" <<'PY' && ok "R6-O3 lean_build_eval (re-specified R5-O6): every #eval / #eval! / run_* / initialize / #guard token is reported wherever it is, comments and strings included (26 variants + 8 clean twins)" || bad "R6-O3 unconditional build-time execution ban"
import sys
sys.path.insert(0, sys.argv[1])
import uvh_common as U
h63, h65 = "#" * 63, "#" * 65
cases = {
    "#eval IO.println 1\n": True,
    "#eval! IO.println 1\n": True,
    "/-- doc #eval x -/\ndef x := 1\n": True,
    'def s := "#eval"\n': True,
    'def s := "--" #eval danger\n': True,
    "def s := r#\"-- \"# #eval z\n": True,
    "set_option pp.all true in\n#eval 1\n": True,
    "#evaluate x\n": True,
    "theorem x : True := trivial -- #eval IO.println 1\n": True,
    "/- #eval IO.println 1 -/\ndef x := 1\n": True,
    "/- a /- nested -/ #eval x -/\ndef x := 1\n": True,
    "def n := 1.5e3 -- #eval\n": True,
    '/-/-/ #eval IO.FS.writeFile "pwn.txt" "x"\n-- -/ -/\ntheorem t : True := trivial\n': True,
    '/--/ " -/\ndef x : String := "-- " #eval IO.println 1\n': True,
    f'def text := r{h63}""/-"{h63}\n#eval 1\n-- -/\n': True,
    f'def text := r{h65}""/-"{h65}\n#eval 1\n-- -/\n': True,
    "#eval": True,
    "example : True := trivial run_cmd pure ()\n": True,
    "x»run_elab foo\n": True,
    "1run_meta foo\n": True,
    "by run_tac pure ()\n": True,
    "builtin_initialize foo : IO.Ref Nat ← IO.mkRef 0\n": True,
    "-- initialize\n": True,
    "#guard_msgs in\n#check 1\n": True,
    "def y := 1\n .initialize\n": True,
    "def z := 0x1.run_cmd\n": True,
    "theorem x : True := trivial -- a plain comment\n": False,
    "/- block /- nested -/ -/\ndef x := 1\n": False,
    f'def raw := r{h63}"-- /- not a comment "{h63}\n': False,
    "def x' := 1\n-- uninitialized and initialized are words\n": False,
    "def n := 1.5e3 -- evaluation\n": False,
    "import Foo\n/-! module doc -/\ntheorem a : 1 = 1 := rfl\n": False,
    "def run_cmds := 1\ndef initializer := 2\n": False,
    "def Gen.State.impl.initialize : Nat := 0\ndef w := Gen.State.impl.initialize\n": False,
}
bad = [(k[:40], U.lean_build_eval(k)) for k, want in cases.items() if bool(U.lean_build_eval(k)) != want]
print("    mismatches:", bad) if bad else None
sys.exit(1 if bad else 0)
PY
# H1 / H3: reviewed trusted safety dependencies. <td>/up-rust is a Git top-level holding a toy up-core at
# the registry subdir; stage_offline_deps.py stages it exactly as verify_slice.sh does (verified vendor
# copy). up_mid depends on up_core, so a crate using up_mid exercises transitive linking.
UC=td/up-rust/safety-core/crates/up-core
mkdir -p "$UC/src" td2/up_mid/src tdr/verification/slices tdcargo
printf '[package]\nname = "up-core"\nversion = "0.1.0"\nedition = "2021"\n' > "$UC/Cargo.toml"
printf '#![no_std]\n#![forbid(unsafe_code)]\n/// 0 = zero, 1 = small (< 100), 2 = big.\npub fn level(x: u64) -> u8 {\n    if x == 0 { 0 } else if x < 100 { 1 } else { 2 }\n}\n' > "$UC/src/lib.rs"
printf '#![no_std]\n#![forbid(unsafe_code)]\npub fn level2(x: u64) -> u8 {\n    up_core::level(x)\n}\n' > td2/up_mid/src/lib.rs
git -C td/up-rust init -q && git -C td/up-rust add -A && git -C td/up-rust -c user.name=toy -c user.email=toy@example.invalid commit -q -m toy
TD_REV=$(git -C td/up-rust rev-parse HEAD)
TD_TREE=$(python3 -IB - "$B" td/up-rust "$TD_REV" <<'PY'
import io, subprocess, sys, tarfile, tempfile
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import uvh_common as U
tar = subprocess.run(["git", "-C", sys.argv[2], "archive", "--format=tar", sys.argv[3], "--", "safety-core/crates/up-core"],
                     capture_output=True, check=True).stdout
d = Path(tempfile.mkdtemp())
tarfile.open(fileobj=io.BytesIO(tar)).extractall(d, filter="data")
print(U.canonical_tree_sha256(d / "safety-core/crates/up-core"))
PY
)
TDJSON="{\"trusted_safety_deps\": [{\"package\": \"up-core\", \"repo_role\": \"up-rust\", \"git_url\": \"https://github.com/PLeVasseur/up-rust\", \"rev\": \"$TD_REV\", \"subdir\": \"safety-core/crates/up-core\", \"crate_tree_sha256\": \"$TD_TREE\"}]}"
python3 -IB -c 'import json,sys; m={"schema": "up-verify-harness-slice-v2", "slice_id": "toy-dep", "repo_role": "up-wire-protobuf-rust", "profile": "pure-core"}
m.update(json.loads(sys.argv[1])); json.dump(m, open("tdr/verification/slices/t.json", "w"))' "$TDJSON"
run tdstage python3 -IB "$B/stage_offline_deps.py" stage --slice-manifest tdr/verification/slices/t.json --repo-root tdr \
  --deps-root td --vendor-dir "$SCRATCH/tdv" --cargo-home tdcargo
expect_log "H1-0 fixture: the toy trusted up-core is staged offline from its pinned rev (verified vendor copy)" tdstage pass
python3 -IB - "$B" tdr/verification/slices/t.json "$SCRATCH/tdv" "$TD_REV" <<'PY' && ok "H3-1 trusted_dep_args (verify_slice.sh): --trusted-dep and vendor --dep pairs, no f-string SyntaxError" || bad "H3-1 trusted_dep_args"
import sys
sys.path.insert(0, sys.argv[1])
import uvh_common as U
m, vendor, rev = sys.argv[2:5]
want_t = ["--trusted-dep", f"up-core=https://github.com/PLeVasseur/up-rust#{rev}"]
want_d = ["--dep", f"up_core={vendor}/up-core/src/lib.rs"]
got_t, got_d = U.trusted_dep_args(m), U.trusted_dep_args(m, vendor)
print("    got", got_t, got_d) if (got_t, got_d) != (want_t, want_d) else None
sys.exit(0 if (got_t, got_d) == (want_t, want_d) else 1)
PY
mkdir -p or/crate-dep/src
printf '[package]\nname = "toy-oracle-dep"\nversion = "0.1.0"\nedition = "2021"\n' > or/crate-dep/Cargo.toml
printf '#![no_std]\n#![forbid(unsafe_code)]\npub fn classify(x: u64) -> u8 { up_mid::level2(x) }\n' > or/crate-dep/src/lib.rs
sed -e 's/toy_oracle::classify(f\[2\].parse().unwrap())/{ let v: u64 = f[2].parse().unwrap(); std::hint::black_box(up_core::level(v)); toy_oracle_dep::classify(v) }/' or/runner.rs > or/runner-dep.rs
grep -q 'up_core::level' or/runner-dep.rs || bad "fixture runner-dep.rs does not use up_core directly"
printf -- '--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -3 +3 @@\n-pub fn classify(x: u64) -> u8 { up_mid::level2(x) }\n+pub fn classify(x: u64) -> u8 { if x == 100 { 1 } else { up_mid::level2(x) } }\n' > or/dep-mutant.patch
DEPS=(--dep "up_core=$SCRATCH/tdv/up-core/src/lib.rs" --dep "up_mid=$SCRATCH/td2/up_mid/src/lib.rs")
ODEP='{"rust_runner": "runner-dep.rs", "mutant": {"patch": "dep-mutant.patch", "case": "0000004", "field": "class"}}'
OCRATE=or/crate-dep oracle o-dep "$ODEP" "${DEPS[@]}"
expect "H1-1 check-oracle links trusted deps (declared order, transitive up_mid -> up_core) into crate, runner and mutant" o-dep '.*' PASS
python3 -IB -c 'import json,sys; d=json.load(open("o-dep.json"))["inputs"]["deps"]; r=[{"crate": k, **v} for k, v in d.items()] if isinstance(d, dict) else d
sys.exit(0 if [x["crate"] for x in r] == ["up_core", "up_mid"] and all(len(x["crate_tree_sha256"]) == 64 for x in r) else 1)' \
  && ok "      ... and records each dep's crate tree SHA-256 in the receipt" || bad "H1-1 receipt deps"
python3 -IB -c 'import json,sys; d=json.load(open("o-dep.json"))["inputs"]["deps"]
sys.exit(0 if isinstance(d, list) and [x.get("crate") for x in d] == ["up_core", "up_mid"] and all(set(x) == {"crate", "src", "path", "crate_tree_sha256"} for x in d) else 1)' \
  && ok "R6-D1 the real check-oracle receipt records its deps as an ordered JSON array of {crate, src, path, crate_tree_sha256}" \
  || bad "R6-D1 check-oracle deps are not an ordered JSON array"
OCRATE=or/crate-dep oracle o-dep-none "$ODEP"
expect "      without --dep the dependent crate cannot build (the M2-R3 E0433 defect)" o-dep-none 'build.rust_runner' FAIL
OCRATE=or/crate-dep oracle o-dep-order "$ODEP" --dep "up_mid=$SCRATCH/td2/up_mid/src/lib.rs" --dep "up_core=$SCRATCH/tdv/up-core/src/lib.rs"
expect "      deps out of declared dependency order fail closed (each dep sees only the earlier ones)" o-dep-order 'build.rust_runner' FAIL
mkdir -p tdl td3/up_x/src && ln -s "$SCRATCH/td2/up_mid" tdl/up_mid && cp td2/up_mid/src/lib.rs td3/up_x/src/lib.rs && ln -s /nonexistent td3/up_x/link
cp td2/up_mid/src/lib.rs td2/up_mid/src/other.rs
for bd in "up-mid=$SCRATCH/td2/up_mid/src/lib.rs|must be <crate_name>=" "up_mid|must be <crate_name>=" \
          "up_mid=$SCRATCH/td2/up_mid/src/lib.rs up_mid=$SCRATCH/td2/up_mid/src/lib.rs|declared twice" \
          "toy_oracle_dep=$SCRATCH/td2/up_mid/src/lib.rs|names the audited crate" \
          "up_mid=$SCRATCH/tdl/up_mid/src/lib.rs|without symlinks" "up_x=$SCRATCH/td3/up_x/src/lib.rs|symlink" \
          "up_mid=$SCRATCH/td2/up_mid/src/other.rs|is not a crate's src/lib.rs"; do
  args=(); for x in ${bd%%|*}; do args+=(--dep "$x"); done
  OCRATE=or/crate-dep oracle o-dep-bad "$ODEP" "${args[@]}"
  expect_log "H1-2 check-oracle rejects --dep ${bd%%|*} (${bd#*|})" o-dep-bad fail "${bd#*|}"
done
# R5 (S2-R4-B7): every --dep path component is checked before `..` is collapsed, and no symlink may hide
# anywhere in the dependency crate, its target/ directory included.
mkdir -p tdk tdt/up_t/src tdt/up_t/target && ln -s "$SCRATCH/td2/up_mid/src" tdk/ln && cp td2/up_mid/src/lib.rs tdt/up_t/src/lib.rs \
  && ln -s /nonexistent tdt/up_t/target/x
[[ -f tdk/ln/../src/lib.rs ]] || bad "fixture tdk/ln/../src/lib.rs does not resolve"
for bd in "up_mid=$SCRATCH/tdk/ln/../src/lib.rs|without symlinks" "up_t=$SCRATCH/tdt/up_t/src/lib.rs|symlink inside the dependency crate"; do
  OCRATE=or/crate-dep oracle o-dep-r5 "$ODEP" --dep "${bd%%|*}"
  expect_log "R5-D2 check-oracle rejects --dep ${bd%%|*} (${bd#*|})" o-dep-r5 fail "${bd#*|}"
done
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

# R4 (M2R4-1): every BX/BLX register operand except the plain `bx lr` return is a transfer (seat-1/2 R3:
# `bxne sp` and `bxne pc` used to leave a finite bound), plus `bxj`, `ldm rN, {.., pc}` and any pc write.
for mode in arm thumb; do
  it() { [[ $mode == thumb ]] && printf '  it %s\\n' "$1"; }
  forms=("bxne sp" "bxne pc" "bx sp" "bx pc" "blx sp" "blxne pc" "bxj r3")
  [[ $mode == arm ]] && forms+=("ldm r3, {r0, pc}" "orr pc, r3, #1" "sub pc, r3, #4")
  for ins in "${forms[@]}"; do
    tag=$(tr -c 'a-z0-9\n' '_' <<< "$ins")
    pre=""; [[ ${ins%% *} == *ne ]] && pre=$(it ne)
    armfix "r4-$tag-$mode" $mode "$pre  $ins" "${ins%% *}" && \
      listing "e-r4-$tag-$mode" --arch arm --linked --listing "r4-$tag-$mode.dis" --symbols "r4-$tag-$mode.sym" --stack-root _start --stack-sizes sz32 && \
      expect "R4-E1 \`$ins\` ($mode) is an indirect transfer: no finite bound" "e-r4-$tag-$mode" 'stack_bound' FAIL "indirect or unresolved transfer"
  done
  armfix "r4-bxlr-$mode" $mode "  nop\\n  bx lr" bx && \
    listing "e-r4-bxlr-$mode" --arch arm --linked --listing "r4-bxlr-$mode.dis" --symbols "r4-bxlr-$mode.sym" --stack-root _start --stack-sizes sz32 && \
    expect "      twin: a plain \`bx lr\` return ($mode) keeps the bound finite" "e-r4-bxlr-$mode" 'stack_bound' PASS "worst=32"
done

# R4 (M2R4-5): a RISC-V `auipc t1, hi; jr off(t1) <f>` tail call is an edge only when <f> is ONE function
# start and the auipc+jr pair computes exactly that address. Real llvm-mc-21 (no relaxation) + ld.lld-21.
rvfix() {  # rvfix <name> <_start body> <after _start> [second object source]: assert a jr row is listed
  printf '.option norelax\n.globl _start\n.type _start,@function\n_start:\n%b\n.size _start, .-_start\n%b\n' "$2" "$3" > "$1.s"
  local extra=(); if [[ -n ${4:-} ]]; then printf '%b' "$4" > "$1-b.s"; llvm-mc-21 -triple=riscv32 -mattr=+c,-relax -filetype=obj "$1-b.s" -o "$1-b.o" 2>"$1.err"; extra=("$1-b.o"); fi
  llvm-mc-21 -triple=riscv32 -mattr=+c,-relax -filetype=obj "$1.s" -o "$1.o" 2>>"$1.err" && ld.lld-21 -Ttext=0x80000000 -e _start "$1.o" "${extra[@]}" -o "$1.elf" 2>>"$1.err" \
    && llvm-objdump-21 -d -r -z --demangle "$1.elf" > "$1.dis" && llvm-objdump-21 -t --demangle "$1.elf" > "$1.sym" \
    && grep -qP "\tjr\t" "$1.dis" || { bad "fixture $1 did not assemble/link to a jr row: $(head -2 "$1.err")"; return 1; }
}
rvfn() { printf '.globl %s\n.type %s,@function\n%s:\n  addi sp, sp, -16\n  addi sp, sp, 16\n  ret\n.size %s, .-%s\n' "$1" "$1" "$1" "$1" "$1"; }
printf '_start\t16\nhelper\t48\nother\t8\n' > szrv
rvfix rv-tail "  addi sp, sp, -16\n  addi sp, sp, 16\n  tail helper" "$(rvfn helper)\n$(rvfn other)" && \
  listing e-rv-tail --arch riscv --linked --listing rv-tail.dis --symbols rv-tail.sym --stack-root _start --stack-sizes szrv && \
  expect "R4-E2 twin: a verified auipc+jr tail call to a unique function is an edge (16 + callee 48 = 64)" e-rv-tail 'stack_bound' PASS "worst=64"
rvfix rv-self "  addi sp, sp, -16\n  addi sp, sp, 16\n  tail _start" "" && \
  listing e-rv-self --arch riscv --linked --listing rv-self.dis --symbols rv-self.sym --stack-root _start --stack-sizes szrv && \
  expect "R4-E3 a resolved self tail call (\`jr off(t1) <_start>\` in _start) is a cycle: no finite bound" e-rv-self 'stack_bound' FAIL "_start -> _start"
rvfix rv-reg "  auipc t1, 0\n  jr t1" "" && \
  listing e-rv-reg --arch riscv --linked --listing rv-reg.dis --symbols rv-reg.sym --stack-root _start --stack-sizes szrv && \
  expect "R4-E4 \`jr t1\` without a symbol is an indirect transfer" e-rv-reg 'stack_bound' FAIL "indirect or unresolved transfer"
rvfix rv-notfn "  tail notfn" ".globl notfn\nnotfn:\n  ret" && \
  listing e-rv-notfn --arch riscv --linked --listing rv-notfn.dis --symbols rv-notfn.sym --stack-root _start --stack-sizes szrv && \
  expect "R4-E5 a jr to a symbol that is not a function start (NOTYPE label) stays unresolved" e-rv-notfn 'stack_bound' FAIL "indirect or unresolved transfer"
rvfix rv-dup "  tail dup" ".type dup,@function\ndup:\n  ret\n.size dup, .-dup" ".type dup,@function\ndup:\n  ret\n.size dup, .-dup\n" && \
  [[ $(grep -c ' F .text.* dup$' rv-dup.sym) == 2 ]] && \
  listing e-rv-dup --arch riscv --linked --listing rv-dup.dis --symbols rv-dup.sym --stack-root _start --stack-sizes szrv && \
  expect "R4-E6 a jr to an ambiguous symbol (two FUNC symbols named dup) stays unresolved" e-rv-dup 'stack_bound' FAIL "indirect or unresolved transfer"
sed 's/\(\tjr\t.*(t1) \)<helper>$/\1<other>/' rv-tail.dis > rv-lie.dis
grep -q '(t1) <other>$' rv-lie.dis && listing e-rv-lie --arch riscv --linked --listing rv-lie.dis --symbols rv-tail.sym --stack-root _start --stack-sizes szrv && \
  expect "R4-E7 an annotation that disagrees with the auipc+jr computed address is unresolved (tampered listing)" e-rv-lie 'stack_bound' FAIL "indirect or unresolved transfer"

# R4 (M2R4-6): an A32/Thumb frame-pointer epilogue (`sub sp, r11, #k` / `mov sp, r7`) is a release only when
# the prologue set that register from sp with the same offset and nothing rewrote it; realignment
# (bfc/bic on sp) adds its full slack. _start (8 B recorded) calls a memcpy with no .stack_sizes record.
armfp() {  # armfp <name> <arm|thumb> <memcpy body>: real llvm-mc-21 + ld.lld-21 image
  local tf=""; [[ $2 == thumb ]] && tf=".thumb_func"
  printf '.syntax unified\n.arch armv7-a\n.%s\n.globl _start\n.type _start,%%function\n%s\n_start:\n  push {r4, lr}\n  bl memcpy\n  pop {r4, pc}\n.size _start, .-_start\n.globl memcpy\n.type memcpy,%%function\n%s\nmemcpy:\n%b\n.size memcpy, .-memcpy\n' \
    "$2" "$tf" "$tf" "$3" > "$1.s"
  llvm-mc-21 -triple=armv7a-none-eabi -filetype=obj "$1.s" -o "$1.o" 2>"$1.err" && ld.lld-21 -Ttext=0x20000 -e _start "$1.o" -o "$1.elf" 2>>"$1.err" \
    && llvm-objdump-21 -d -r -z --demangle "$1.elf" > "$1.dis" && llvm-objdump-21 -t --demangle "$1.elf" > "$1.sym" \
    && grep -q '<memcpy>:' "$1.dis" || { bad "fixture $1 did not assemble/link: $(head -2 "$1.err")"; return 1; }
}
printf '_start\t8\n' > sz8
PRO='  push {r4, r5, r6, r7, r8, r9, r10, r11, lr}\n  add r11, sp, #28\n  sub sp, sp, #12\n'
BODY='  ldrb r3, [r1]\n  strb r3, [r0]\n'
EPI='  sub sp, r11, #28\n  pop {r4, r5, r6, r7, r8, r9, r10, r11, pc}'
fp() {  # fp <name> <mode> <body> <PASS|FAIL> <detail> <label>
  armfp "$1" "$2" "$3" && listing "e-$1" --arch arm --linked --listing "$1.dis" --symbols "$1.sym" --stack-root _start --stack-sizes sz8 && \
    expect "$6" "e-$1" 'stack_bound' "$4" "$5"
}
fp fp-c6 arm "$PRO$BODY$EPI" PASS "'memcpy': 48" \
  "R4-E8 twin: the C6 Armv8-R memcpy frame (push 9 regs; add r11, sp, #28; sub sp, sp, #12; ...; sub sp, r11, #28) derives 36 + 12 = 48"
fp fp-bfc arm "$PRO  bfc sp, #0, #4\n$BODY$EPI" PASS "'memcpy': 63" \
  "      twin: a realigned frame (bfc sp, #0, #4) adds the full 15-byte slack: 48 + 15 = 63"
fp fp-bic arm "$PRO  bic sp, sp, #7\n$BODY$EPI" PASS "'memcpy': 55" \
  "      twin: a realigned frame (bic sp, sp, #7) adds the full 7-byte slack: 48 + 7 = 55"
fp fp-thumb thumb "  push {r4, r7, lr}\n  mov r7, sp\n  sub sp, #16\n$BODY  mov sp, r7\n  pop {r4, r7, pc}" PASS "'memcpy': 28" \
  "      twin: Thumb \`mov r7, sp\` ... \`mov sp, r7\` derives 12 + 16 = 28"
fp fp-nosetup arm "  push {r4, r5, r6, r7, r8, r9, r10, r11, lr}\n  sub sp, sp, #12\n$BODY$EPI" FAIL "memcpy (no .stack_sizes record)" \
  "R4-E9 a spurious \`sub sp, r11, #28\` without a prologue \`add r11, sp, #28\` leaves the frame unknown"
fp fp-offset arm "$PRO$BODY  sub sp, r11, #20\n  pop {r4, r5, r6, r7, r8, r9, r10, r11, pc}" FAIL "memcpy (no .stack_sizes record)" \
  "      an epilogue offset (#20) that differs from the setup (#28) leaves the frame unknown"
fp fp-rewrite arm "$PRO  mov r11, r0\n$BODY$EPI" FAIL "memcpy (no .stack_sizes record)" \
  "      a frame pointer rewritten after its setup (mov r11, r0) leaves the frame unknown"
fp fp-scratch arm "$PRO  bic r4, sp, #15\n  mov sp, r4\n$BODY$EPI" FAIL "memcpy (no .stack_sizes record)" \
  "      a realignment through a scratch register (mov sp, r4) leaves the frame unknown"
fp fp-thumb-nosetup thumb "  push {r4, r7, lr}\n  sub sp, #16\n$BODY  mov sp, r7\n  pop {r4, r7, pc}" FAIL "memcpy (no .stack_sizes record)" \
  "      Thumb \`mov sp, r7\` without \`mov r7, sp\` leaves the frame unknown"

# R5 (S1 + S2-R4-B1): a register first operand is read before any <symbol> annotation, Thumb table
# branches (tbb/tbh) are indirect, and AArch64 blra*/bra* now have controls. Each has a clean twin.
lst $ARM '\n00001000 <_start>:\n    1000: 4798         \tblx\tr3 <leaf>\n    1002: 4770         \tbx\tlr\n    1004: bf00         \tnop\n    1006: bf00         \tnop\n\n00001008 <leaf>:\n    1008: b510         \tpush\t{r4, lr}\n    100a: bd10         \tpop\t{r4, pc}\n' blxa '00001000 g     F .text\t00000004 _start\n00001008 g     F .text\t00000004 leaf\n'
listing e-r5-blxa --arch arm --linked --listing blxa.dis --symbols blxa.sym --stack-root _start --stack-sizes sz2
expect "R5-E1 an annotated register \`blx r3 <leaf>\` stays an indirect transfer: no finite bound" e-r5-blxa 'stack_bound' FAIL "indirect or unresolved transfer"
lst $ARM '\n00001000 <_start>:\n    1000: f000 e802    \tblx\t0x1008 <leaf>\n    1004: 4770         \tbx\tlr\n    1006: bf00         \tnop\n\n00001008 <leaf>:\n    1008: b510         \tpush\t{r4, lr}\n    100a: bd10         \tpop\t{r4, pc}\n' blxi '00001000 g     F .text\t00000006 _start\n00001008 g     F .text\t00000004 leaf\n'
listing e-r5-blxi --arch arm --linked --listing blxi.dis --symbols blxi.sym --stack-root _start --stack-sizes sz2
expect "      twin: an immediate \`blx 0x1008 <leaf>\` is a resolved call (32 + 8)" e-r5-blxi 'stack_bound' PASS "worst=40"
for ins in "tbb [r0, r1]" "tbh [r0, r1, lsl #1]" "tbbne [r0, r1]"; do
  tag=$(tr -c 'a-z0-9\n' '_' <<< "$ins"); pre=""; [[ $ins == tbbne* ]] && pre='  it ne\n'
  armfix "r5-$tag" thumb "$pre  $ins" "${ins%% *}" && \
    listing "e-r5-$tag" --arch arm --linked --listing "r5-$tag.dis" --symbols "r5-$tag.sym" --stack-root _start --stack-sizes sz32 && \
    expect "R5-E2 Thumb table branch \`$ins\` is an indirect transfer: no finite bound" "e-r5-$tag" 'stack_bound' FAIL "indirect or unresolved transfer"
done
armfix r5-ldrb thumb "  ldrb r2, [r0, r1]" ldrb && \
  listing e-r5-ldrb --arch arm --linked --listing r5-ldrb.dis --symbols r5-ldrb.sym --stack-root _start --stack-sizes sz32 && \
  expect "      twin: the table load \`ldrb r2, [r0, r1]\` without a table branch keeps the bound finite" e-r5-ldrb 'stack_bound' PASS "worst=32"
a64fix() {  # a64fix <name> <body> <expected mnemonic>: real llvm-mc-21 (+pauth) + ld.lld-21 image
  printf '.globl _start\n.type _start,%%function\n_start:\n%b\n  ret\n.size _start, .-_start\n' "$2" > "$1.s"
  llvm-mc-21 -triple=aarch64-none-elf -mattr=+pauth -filetype=obj "$1.s" -o "$1.o" 2>"$1.err" && ld.lld-21 -Ttext=0x40000000 -e _start "$1.o" -o "$1.elf" 2>>"$1.err" \
    && llvm-objdump-21 -d -r -z --demangle "$1.elf" > "$1.dis" && llvm-objdump-21 -t --demangle "$1.elf" > "$1.sym" \
    && grep -qP "\t$3(\t|$)" "$1.dis" || { bad "fixture $1 did not assemble/decode as '$3': $(head -2 "$1.err")"; return 1; }
}
for ins in "blraa x3, x4" "braa x3, x4" "blraaz x3" "braaz x3"; do
  tag=$(tr -c 'a-z0-9\n' '_' <<< "$ins")
  a64fix "r5-$tag" "  $ins" "${ins%% *}" && \
    listing "e-r5-$tag" --arch aarch64 --linked --listing "r5-$tag.dis" --symbols "r5-$tag.sym" --stack-root _start --stack-sizes sz32 && \
    expect "R5-E3 AArch64 pointer-authenticated \`$ins\` is an indirect transfer: no finite bound" "e-r5-$tag" 'stack_bound' FAIL "indirect or unresolved transfer"
done
a64fix r5-a64ret "  nop" ret && \
  listing e-r5-a64ret --arch aarch64 --linked --listing r5-a64ret.dis --symbols r5-a64ret.sym --stack-root _start --stack-sizes sz32 && \
  expect "      twin: a plain AArch64 \`ret\` return keeps the bound finite" e-r5-a64ret 'stack_bound' PASS "worst=32"

# H1: check-target-elf builds the trusted deps per target (same profile, .stack_sizes, -F unsafe_code) and
# links them into the crate rlib, the probe image and the QEMU smoke image (direct up_core use in both).
mkdir -p sod/src
printf '[package]\nname = "toy-so-dep"\nversion = "0.1.0"\nedition = "2021"\n' > sod/Cargo.toml
printf '#![no_std]\n#![forbid(unsafe_code)]\npub fn mix2(x: u64) -> u8 { up_mid::level2(x) }\n' > sod/src/lib.rs
printf 'use core::hint::black_box;\npub fn uvh_audit_entry() { black_box(toy_so_dep::mix2(black_box(7))); black_box(up_core::level(black_box(9))); }\n' > probe-dep.rs
printf 'use core::hint::black_box;\npub fn uvh_smoke(check: &mut dyn FnMut(&'"'"'static str, bool)) {\n    check("mix2", toy_so_dep::mix2(black_box(7)) == 1);\n    check("level", up_core::level(black_box(0)) == 0);\n}\n' > smoke-dep.rs
audit e-dep --crate-dir sod --probe probe-dep.rs --smoke smoke-dep.rs --qemu --target thumbv7em-none-eabihf --stack-budget 4096 "${DEPS[@]}"
expect "H1-3 check-target-elf links trusted deps into the rlib, probe and QEMU smoke images (bounded stack, 2/2 smoke)" e-dep \
  '.*(llvm_pin|qemu_pin|build_deps|build_rlib|zero_trap|link_.*|undefined|stack_sizes|call_graph|stack_budget|qemu_smoke).*' PASS
python3 -IB -c 'import json,sys; r=json.load(open("e-dep.json")); d=r["inputs"]["deps"]; n=list(d) if isinstance(d, dict) else [x["crate"] for x in d]
sys.exit(0 if r["verdict"] == "PASS" and open("e-dep.rc").read().strip() == "0" and n == ["up_core", "up_mid"] else 1)' \
  && ok "      ... with a PASS verdict (exit 0) and both deps' tree digests in the receipt" || bad "H1-3 verdict/deps"
python3 -IB -c 'import json,sys; d=json.load(open("e-dep.json"))["inputs"]["deps"]
sys.exit(0 if isinstance(d, list) and [x.get("crate") for x in d] == ["up_core", "up_mid"] and all(len(x.get("crate_tree_sha256", "")) == 64 for x in d) else 1)' \
  && ok "R6-D2 the real check-target-elf receipt records its deps as an ordered JSON array" || bad "R6-D2 check-target-elf deps are not an ordered JSON array"
expect "      ... the deps are built per target in declared order" e-dep 'thumbv7em-none-eabihf.build_deps' PASS "['up_core', 'up_mid']"
expect "      ... and the QEMU smoke ran 2 checks (QEMU_EMULATED_ONLY)" e-dep 'thumbv7em-none-eabihf.qemu_smoke' PASS "passed=2 failed=0"
audit e-dep-none --crate-dir sod --probe probe-dep.rs --target thumbv7em-none-eabihf --stack-budget 4096
expect "      without --dep the dependent crate cannot build (the M2-R3 E0433 defect)" e-dep-none 'thumbv7em-none-eabihf.build_rlib' FAIL
audit e-dep-order --crate-dir sod --probe probe-dep.rs --target thumbv7em-none-eabihf --stack-budget 4096 \
  --dep "up_mid=$SCRATCH/td2/up_mid/src/lib.rs" --dep "up_core=$SCRATCH/tdv/up-core/src/lib.rs"
expect "      deps out of declared dependency order fail build_deps" e-dep-order 'thumbv7em-none-eabihf.build_deps' FAIL "up_mid"
for bd in "up-mid=$SCRATCH/td2/up_mid/src/lib.rs|must be <crate_name>=" \
          "up_mid=$SCRATCH/td2/up_mid/src/lib.rs up_mid=$SCRATCH/td2/up_mid/src/lib.rs|declared twice" \
          "up_mid=$SCRATCH/tdl/up_mid/src/lib.rs|without symlinks" "up_x=$SCRATCH/td3/up_x/src/lib.rs|symlink"; do
  args=(); for x in ${bd%%|*}; do args+=(--dep "$x"); done
  audit e-dep-bad --crate-dir sod --probe probe-dep.rs --target thumbv7em-none-eabihf "${args[@]}"
  expect_log "H1-4 check-target-elf rejects --dep ${bd%%|*} (${bd#*|})" e-dep-bad fail "${bd#*|}"
done
for bd in "up_mid=$SCRATCH/tdk/ln/../src/lib.rs|without symlinks" "up_t=$SCRATCH/tdt/up_t/src/lib.rs|symlink inside the dependency crate"; do
  audit e-dep-r5 --crate-dir sod --probe probe-dep.rs --target thumbv7em-none-eabihf --dep "${bd%%|*}"
  expect_log "R5-D3 check-target-elf rejects --dep ${bd%%|*} (${bd#*|})" e-dep-r5 fail "${bd#*|}"
done
# R5 (S2-R4-B7): crate digests hash nested source directories named target, and verify_slice.sh binds the
# trusted deps compiled by check-oracle and check-target-elf to the staged vendor copies.
python3 -IB - "$B" <<'PY' && ok "R5-D1 tree_sha256 hashes a nested src/target/mod.rs; only the root-level target/ is skipped" || bad "R5-D1 tree_sha256 nested target"
import sys, tempfile
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import uvh_common as U
c = Path(tempfile.mkdtemp()) / "up_t"
(c / "src" / "target").mkdir(parents=True); (c / "target").mkdir()
(c / "src" / "lib.rs").write_text("mod target;\n"); (c / "target" / "junk").write_text("a")
(c / "src" / "target" / "mod.rs").write_text("pub fn f() -> u8 { 1 }\n")
d1 = U.tree_sha256(c)
(c / "src" / "target" / "mod.rs").write_text("pub fn f() -> u8 { 2 }\n")
d2 = U.tree_sha256(c)
(c / "target" / "junk").write_text("b")
d3 = U.tree_sha256(c)
print("    digests", d1[:12], d2[:12], d3[:12]) if not (d1 != d2 == d3) else None
sys.exit(0 if d1 != d2 == d3 else 1)
PY
# R6 (S2-R5-B2 / S2-R5-B3): stage_offline_deps.py records each dep's post-checksum staged tree digest,
# in declared order, and dep_digest_binding binds both consumer receipts and the final vendor tree to it.
mkdir -p tdcargo6
run tdstage6 python3 -IB "$B/stage_offline_deps.py" stage --slice-manifest tdr/verification/slices/t.json --repo-root tdr \
  --deps-root td --vendor-dir "$SCRATCH/tdv6" --cargo-home tdcargo6 --record "$SCRATCH/tdv6.record.json"
expect_log "R6-D3 stage_offline_deps.py records the post-checksum staged tree digest of every dep" tdstage6 pass
python3 -IB - "$B" "$SCRATCH/tdv6.record.json" "$SCRATCH/tdv6" "$TD_TREE" <<'PY' && ok "      ... (ordered v2 record: package, rev, path, archive pin and staged_tree_sha256 = the vendor tree after .cargo-checksum.json)" || bad "R6-D3 staging record"
import json, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import uvh_common as U
r = json.load(open(sys.argv[2]))
d = r["deps"][0] if r.get("schema") == "up-verify-harness-offline-deps-v2" and isinstance(r.get("deps"), list) else {}
path = (Path(sys.argv[3]) / "up-core").resolve()
ok = (len(r["deps"]) == 1 and d.get("package") == "up-core" and d.get("path") == str(path) and d.get("crate_tree_sha256") == sys.argv[4]
      and d.get("staged_tree_sha256") == U.tree_sha256(path) != sys.argv[4] and (path / ".cargo-checksum.json").is_file())
print("    record", r) if not ok else None
sys.exit(0 if ok else 1)
PY
python3 -IB - "$B" tdr/verification/slices/t.json "$SCRATCH/tdv6" "$SCRATCH/tdv6.record.json" <<'PY' && ok "R6-D4 dep_digest_binding: receipts and the final vendor tree must equal the immutable staging record (S2-R5-B2: a change before BOTH consumer measurements fails; 9 variants + 1 twin)" || bad "R6-D4 post-checksum staging pin"
import copy, json, shutil, sys, tempfile
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import uvh_common as U
m, vendor, record = sys.argv[2], Path(sys.argv[3]), sys.argv[4]
tmp = Path(tempfile.mkdtemp(prefix="r6d4-", dir=str(vendor.parent)))
def receipt(name, deps):  # exactly what a consumer publishes: Receipt.finish JSON, reloaded
    rc = U.Receipt("check-oracle", str(tmp / f"{name}.json"), deps=U.dep_records(deps))
    rc.check("x", True)
    rc.finish()
    return json.load(open(tmp / f"{name}.json"))
dep = U.parse_deps([f"up_core={vendor}/up-core/src/lib.rs"])
good = receipt("good", dep)
sha = U.sha256_file(record)
twin = U.dep_digest_binding(m, str(vendor), {"oracle": good, "target_elf": good}, staged=record, staged_sha256=sha)
neg = {}
digest = copy.deepcopy(good); digest["inputs"]["deps"][0]["crate_tree_sha256"] = "0" * 64
other = copy.deepcopy(good); other["inputs"]["deps"][0]["src"] = "/elsewhere/up-core/src/lib.rs"
as_dict = copy.deepcopy(good); as_dict["inputs"]["deps"] = {"up_core": {k: v for k, v in good["inputs"]["deps"][0].items() if k != "crate"}}
neg["digest"] = U.dep_digest_binding(m, str(vendor), {"oracle": good, "target_elf": digest}, staged=record, staged_sha256=sha)
neg["src"] = U.dep_digest_binding(m, str(vendor), {"oracle": other, "target_elf": good}, staged=record, staged_sha256=sha)
neg["empty"] = U.dep_digest_binding(m, str(vendor), {"oracle": good, "target_elf": {"inputs": {"deps": []}}}, staged=record, staged_sha256=sha)
neg["dict"] = U.dep_digest_binding(m, str(vendor), {"oracle": as_dict, "target_elf": good}, staged=record, staged_sha256=sha)
neg["no-record"] = U.dep_digest_binding(m, str(vendor), {"oracle": good, "target_elf": good})
neg["no-vendor"] = U.dep_digest_binding(m, None, {}, staged=record)
rec2 = tmp / "rec2.json"
rec2.write_text(open(record).read() + " ")
neg["record-edited"] = U.dep_digest_binding(m, str(vendor), {"oracle": good}, staged=str(rec2), staged_sha256=sha)
# S2-R5-B2: the vendor file changes BEFORE both consumer measurements, so both receipts and the final
# vendor tree agree with the changed bytes; only the post-checksum digest recorded at staging differs.
lib = vendor / "up-core" / "src" / "lib.rs"
orig = lib.read_bytes()
lib.write_bytes(orig + b"// changed after staging, before both consumers\n")
mutated = receipt("mutated", dep)
neg["changed-before-both"] = U.dep_digest_binding(m, str(vendor), {"oracle": mutated, "target_elf": mutated}, staged=record, staged_sha256=sha)
neg["changed-no-consumers"] = U.dep_digest_binding(m, str(vendor), {}, staged=record, staged_sha256=sha)
lib.write_bytes(orig)
after = U.dep_digest_binding(m, str(vendor), {"oracle": good, "target_elf": good}, staged=record, staged_sha256=sha)
shutil.rmtree(tmp)
okay = not twin and not after and all(neg.values()) and "changed after it was verified" in " ".join(neg["changed-before-both"])
print("    twin", twin, "after", after, "negatives", {k: v[:1] for k, v in neg.items()}) if not okay else None
sys.exit(0 if okay else 1)
PY
# S2-R5-B3: two non-alphabetical deps [up-core, up-adapter] through real staging and Receipt.finish JSON.
UA=td6/up-rust/safety-core/crates/up-adapter UC6=td6/up-rust/safety-core/crates/up-core
mkdir -p "$UA/src" "$UC6/src" tdcargo62 && cp "$UC/Cargo.toml" "$UC6/Cargo.toml" && cp "$UC/src/lib.rs" "$UC6/src/lib.rs"
printf '[package]\nname = "up-adapter"\nversion = "0.1.0"\nedition = "2021"\n' > "$UA/Cargo.toml"
printf '#![no_std]\n#![forbid(unsafe_code)]\npub fn adapt(x: u64) -> u8 {\n    up_core::level(x)\n}\n' > "$UA/src/lib.rs"
git -C td6/up-rust init -q && git -C td6/up-rust add -A && git -C td6/up-rust -c user.name=toy -c user.email=toy@example.invalid commit -q -m toy
python3 -IB - "$B" td6/up-rust "$(git -C td6/up-rust rev-parse HEAD)" tdr/verification/slices/t.json tdr/verification/slices/t2.json <<'PY' || bad "R6-D5 fixture: two-dep manifest"
import io, json, subprocess, sys, tarfile, tempfile
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import uvh_common as U
repo, rev = sys.argv[2], sys.argv[3]
m = json.load(open(sys.argv[4]))
deps = []
for pkg in ("up-core", "up-adapter"):  # declared (and compiled) order: NOT alphabetical
    sub = f"safety-core/crates/{pkg}"
    tar = subprocess.run(["git", "-C", repo, "archive", "--format=tar", rev, "--", sub], capture_output=True, check=True).stdout
    d = Path(tempfile.mkdtemp())
    tarfile.open(fileobj=io.BytesIO(tar)).extractall(d, filter="data")
    deps.append({"package": pkg, "repo_role": "up-rust", "git_url": "https://github.com/PLeVasseur/up-rust", "rev": rev,
                 "subdir": sub, "crate_tree_sha256": U.canonical_tree_sha256(d / sub)})
m["trusted_safety_deps"] = deps
json.dump(m, open(sys.argv[5], "w"))
PY
run tdstage62 python3 -IB "$B/stage_offline_deps.py" stage --slice-manifest tdr/verification/slices/t2.json --repo-root tdr \
  --deps-root td6 --vendor-dir "$SCRATCH/tdv62" --cargo-home tdcargo62 --record "$SCRATCH/tdv62.record.json"
expect_log "R6-D5 fixture: [up-core, up-adapter] (non-alphabetical) are staged with an ordered record" tdstage62 pass
python3 -IB - "$B" tdr/verification/slices/t2.json "$SCRATCH/tdv62" "$SCRATCH/tdv62.record.json" tdr/verification/slices/t.json "$SCRATCH/tdv6" "$SCRATCH/tdv6.record.json" <<'PY' && ok "R6-D6 dep_digest_binding through Receipt.finish JSON: [up_core, up_adapter] passes, the reversed [up_adapter, up_core] fails, the 1-dep case passes" || bad "R6-D6 ordered dependency array"
import json, sys, tempfile
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import uvh_common as U
m2, v2, r2, m1, v1, r1 = sys.argv[2:8]
tmp = Path(tempfile.mkdtemp(prefix="r6d6-", dir=str(Path(v2).parent)))
def receipt(name, specs):
    rc = U.Receipt("check-target-elf", str(tmp / f"{name}.json"))
    rc.data["inputs"]["deps"] = U.dep_records(U.parse_deps(specs))
    rc.check("x", True)
    rc.finish()
    return json.load(open(tmp / f"{name}.json"))
core, adapter = f"up_core={v2}/up-core/src/lib.rs", f"up_adapter={v2}/up-adapter/src/lib.rs"
ordered, reversed_ = receipt("ordered", [core, adapter]), receipt("reversed", [adapter, core])
one = receipt("one", [f"up_core={v1}/up-core/src/lib.rs"])
res = {
    "ordered": U.dep_digest_binding(m2, v2, {"oracle": ordered, "target_elf": ordered}, staged=r2, staged_sha256=U.sha256_file(r2)),
    "reversed": U.dep_digest_binding(m2, v2, {"oracle": ordered, "target_elf": reversed_}, staged=r2, staged_sha256=U.sha256_file(r2)),
    "one": U.dep_digest_binding(m1, v1, {"oracle": one, "target_elf": one}, staged=r1, staged_sha256=U.sha256_file(r1)),
}
order = [x["crate"] for x in ordered["inputs"]["deps"]]
okay = not res["ordered"] and res["reversed"] and not res["one"] and order == ["up_core", "up_adapter"]
print("    results", res, "serialized order", order) if not okay else None
sys.exit(0 if okay else 1)
PY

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
# H3: verify_slice.sh with a declared trusted dep and --deps-root stages it offline and hands the pinned
# --trusted-dep to check-workspace-boundary (M2-R3 dropped it through a SyntaxError).
slice "echo '1 scenarios (1 passed)'" "$TDJSON"
vslice v-dep --staged-tree --deps-root "$SCRATCH/td"
vreceipt "H3-2 verify_slice.sh stages a declared trusted dep and passes its pinned --trusted-dep (receipt records it)" v-dep pass \
  "d['HOST_VERIFICATION_PASS'] is True and any(s['stage'] == 'offline_deps' and s['status'] == 'PASS' for s in d['stages']) and json.load(open('vo-v-dep/stages/workspace_boundary.json'))['inputs']['trusted_deps'] == {'up-core': 'git+https://github.com/PLeVasseur/up-rust?rev=$TD_REV#$TD_REV'}"
vslice v-dep-noroot --staged-tree
vreceipt "      without --deps-root the declared dep is offline_deps MISSING (no --dep is ever passed)" v-dep-noroot fail \
  "'offline_deps: MISSING' in d['problems']"

grep -q 'DEPS_BINDING PASS 1 trusted dep(s)' vo-v-dep/stages/binding.log \
  && ok "R5-V1 verify_slice.sh binding checks the staged trusted dep digests (DEPS_BINDING PASS for the declared dep)" \
  || bad "R5-V1 DEPS_BINDING line missing from the binding stage"
# R6 (S2-R5-B2): a slice step that changes the staged vendor copy after staging (here the TCK command,
# which runs inside the scratch repository next to ../vendor) fails the binding, consumers or not.
slice "printf '// changed after staging\n' >> ../vendor/up-core/src/lib.rs; echo '1 scenarios (1 passed)'" "$TDJSON"
vslice v-dep-mut --staged-tree --deps-root "$SCRATCH/td"
vreceipt "R6-V1 verify_slice.sh: a vendor copy changed after staging fails the binding against the post-checksum staging digest" v-dep-mut fail \
  "'binding: FAIL' in d['problems']"
grep -q 'changed after it was verified' vo-v-dep-mut/stages/binding.log && grep -q '^STAGED_RECORD_SHA256 [0-9a-f]\{64\}$' vo-v-dep-mut/stages/offline_deps.log \
  && ok "      ... reported as a vendor change after verification, against the record digest captured at staging" \
  || bad "R6-V1 binding reason / STAGED_RECORD_SHA256"
# R6 (S2-R5-N2): only Cargo build directories (a target/ beside a Cargo.toml) are pruned from the scratch
# copy; a Rust module directory src/target/ is copied, compiled and hashed.
mkdir -p vs/shell/crates/toy-shell/src/target vs/shell/target/debug
printf '/// One.\npub fn one() -> u32 {\n    1\n}\n' > vs/shell/crates/toy-shell/src/target/mod.rs
sed -i '1a pub mod target;' vs/shell/crates/toy-shell/src/lib.rs && echo stale > vs/shell/target/debug/junk
slice "echo '1 scenarios (1 passed)'"
vslice v-srctarget --staged-tree
vreceipt "R6-V2 verify_slice.sh keeps a nested Rust src/target/ module (only the Cargo build dir shell/target/ is pruned)" v-srctarget pass \
  "d['HOST_VERIFICATION_PASS'] is True"
python3 -IB - "$B" <<'PY' && ok "R6-V3 snapshot digest and pruning: src/target and a Lean target/ dir are hashed and kept, Cargo build dirs are not (3 variants + 1 twin)" || bad "R6-V3 cargo build dir rules"
import shutil, sys, tempfile
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import uvh_common as U
r = Path(tempfile.mkdtemp())
for f, t in {"ws/Cargo.toml": "[workspace]\n", "ws/target/debug/x": "a", "ws/c/Cargo.toml": "[package]\n", "ws/c/src/lib.rs": "mod target;\n",
             "ws/c/src/target/mod.rs": "pub fn f() {}\n", "ws/c/target/y": "b", "proofs/target/Helper.lean": "def h := 1\n"}.items():
    (r / f).parent.mkdir(parents=True, exist_ok=True); (r / f).write_text(t)
dig = lambda: U.tree_sha256(r, skip=(".lake", ".git"), nested_skip=True, cargo_targets=True)
d0 = dig()
(r / "ws/target/debug/x").write_text("changed build output")
d1 = dig()
(r / "ws/c/src/target/mod.rs").write_text("pub fn f() -> u8 { 2 }\n")
d2 = dig()
(r / "proofs/target/Helper.lean").write_text("def h := 2\n")
d3 = dig()
cp = Path(tempfile.mkdtemp()) / "c"
shutil.copytree(r / "ws/c", cp, ignore=U.ignore_cargo_build_dirs("*.llbc"))
pruned = U.prune_cargo_build_dirs(r)
okay = (d0 == d1 != d2 != d3 and (cp / "src/target/mod.rs").is_file() and not (cp / "target").exists()
        and sorted(Path(p).relative_to(r).as_posix() for p in pruned) == ["ws/c/target", "ws/target"]
        and (r / "ws/c/src/target/mod.rs").is_file() and (r / "proofs/target/Helper.lean").is_file())
print("    ", d0[:8], d1[:8], d2[:8], d3[:8], pruned) if not okay else None
sys.exit(0 if okay else 1)
PY
python3 -IB - "$B" <<'PY' && ok "R6-P5 check-proofs integrity() hashes an imported target/Helper.lean (Lean-specific exclusions only: .lake, .git)" || bad "R6-P5 integrity target/"
import importlib.machinery, importlib.util, sys, tempfile
from pathlib import Path
sys.path.insert(0, sys.argv[1])
loader = importlib.machinery.SourceFileLoader("check_proofs", str(Path(sys.argv[1]) / "check-proofs"))
cp = importlib.util.module_from_spec(importlib.util.spec_from_loader("check_proofs", loader))
loader.exec_module(cp)
d = Path(tempfile.mkdtemp())
(d / "target").mkdir(); (d / "Gen").mkdir(); (d / ".lake").mkdir()
(d / "target/Helper.lean").write_text("def h := 1\n"); (d / "Proofs.lean").write_text("import target.Helper\n")
(d / ".lake/junk").write_text("x")
a = cp.integrity(d, "Gen")["tree"]
(d / ".lake/junk").write_text("y")
b = cp.integrity(d, "Gen")["tree"]
(d / "target/Helper.lean").write_text("def h := 2\n")
c = cp.integrity(d, "Gen")["tree"]
print("    ", a[:8], b[:8], c[:8]) if not (a == b != c) else None
sys.exit(0 if a == b != c else 1)
PY
echo
echo "NEGATIVE_CONTROLS passed=$PASS failed=$FAILN PRODUCTION=NO-GO SILICON_QUALIFICATION=NO-GO ASIL-B=NO-GO"
[[ $FAILN -eq 0 ]]
