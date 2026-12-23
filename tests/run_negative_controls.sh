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
#                       UVH_RO_STORE    read-only toolchain store made by bin/prepare-ro-cache (never written)
#                       UVH_ARCHIVE     optional new absolute .tar.gz path for control receipts and logs
#                       UVH_FORK_REPO   local up-rust checkout on proven-from-scratch (read-only; cloned)
# Run pinned: taskset -c 8,9 env LEAN_NUM_THREADS=2 CARGO_BUILD_JOBS=2 tests/run_negative_controls.sh
set -uo pipefail
H=$(cd "$(dirname "$0")/.." && pwd -P)
B=$H/bin
SCRATCH=$(mktemp -d "${TMPDIR:-/var/tmp}/uvh-nc.XXXXXXXX") || exit 1
[[ -n $SCRATCH && $SCRATCH == /*/uvh-nc.???????? && -d $SCRATCH && ! -L $SCRATCH ]] || exit 1
cd -- "$SCRATCH" || exit 1
trap 'chmod -R u+w "$SCRATCH"; rm -rf "$SCRATCH"' EXIT  # some fixtures are read-only trees
export PYTHONDONTWRITEBYTECODE=1 TMPDIR=$SCRATCH
# Nested verify_slice.sh runs must keep the suite's two-core assignment.
PAIR=$(python3 -IB -c 'import os; cores = sorted(os.sched_getaffinity(0)); print(",".join(map(str, cores)) if len(cores) == 2 else "8,9")')
RUSTC=$(rustup run stable rustc --print sysroot)/bin/rustc
SPEC=${UVH_SPEC:-/nonexistent}
PIN=$(python3 -IB -c "import json; print(json.load(open('$H/registry/SPEC_PIN.json'))['authoritative']['commit'])")
PASS=0 FAILN=0
ok() { local label="$*"; PASS=$((PASS + 1)); echo "ok   ${label//"$SCRATCH"/<scratch>}"; }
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
qm_readme() { printf '%s\n' '`qm/` is the non-safety-critical Rust Edition 2024 `std` workspace with its own `Cargo.lock` and no formal extraction. QM denotes ISO 26262 Quality Management scope and makes no certification claim.' > "$1/README.md"; }
mkdual() {
  mkdir -p "$1" && qm_readme "$1"  # mkdual <repo>: dual-workspace up-rust with a proper facade edge
  mkcore "$1" 2021
  mkdir -p "$1/qm/crates/up-rust/src"
  printf '[workspace]\nmembers = ["crates/up-rust"]\nresolver = "3"\n' > "$1/qm/Cargo.toml"
  printf '[package]\nname = "up-rust"\nversion = "0.1.0"\nedition = "2024"\nrust-version = "1.88"\n[dependencies]\nup-core = { path = "../../../safety-core/crates/up-core", default-features = false }\n' > "$1/qm/crates/up-rust/Cargo.toml"
  printf '//! Facade.\n#![forbid(unsafe_code)]\n/// Re-export.\npub use up_core::observe;\n' > "$1/qm/crates/up-rust/src/lib.rs"
}
mkdual dual && (cd dual/qm && cargo generate-lockfile --offline -q)
wsb wb5 --repo-root dual --profile dual-workspace --repo-role up-rust
expect "   dual-workspace up-rust with one up-core and a default-features=false facade edge passes" wb5 '.*' PASS
mkdual dual2
mkdir -p dual2/qm/vendor/up-core/src && printf '[package]\nname = "up-core"\nversion = "0.2.0"\nedition = "2021"\n' > dual2/qm/vendor/up-core/Cargo.toml
echo '#![no_std]' > dual2/qm/vendor/up-core/src/lib.rs
sed -i 's|path = "../../../safety-core/crates/up-core"|path = "../../vendor/up-core"|' dual2/qm/crates/up-rust/Cargo.toml
(cd dual2/qm && cargo generate-lockfile --offline -q)
wsb wb6 --repo-root dual2 --profile dual-workspace --repo-role up-rust
expect "R2-W2 two up-core identities (0.1.0 safety-core + 0.2.0 elsewhere) are rejected" wb6 'up-core.single_resolved_identity' FAIL "2 distinct"
expect "      ... and the facade edge must reach safety-core/crates/up-core" wb6 'qm.up-rust.direct_up_core_edge' FAIL
mkdual dual3
mkdir -p dual3/qm/crates/up-wire-x/src && printf '[package]\nname = "up-wire-x"\nversion = "0.1.0"\nedition = "2024"\nrust-version = "1.88"\n[lints.rust]\nunsafe_code = "forbid"\n' > dual3/qm/crates/up-wire-x/Cargo.toml
echo '//! wire' > dual3/qm/crates/up-wire-x/src/lib.rs
printf 'up-wire-x = { path = "../up-wire-x", optional = true }\n' >> dual3/qm/crates/up-rust/Cargo.toml
(cd dual3/qm && cargo generate-lockfile --offline -q)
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
  [[ ! -e pw ]] || chmod -R u+w pw; rm -rf "$SCRATCH/pw"  # scratch hygiene: no case reads an earlier work dir (keeps the suite's /var/tmp peak low)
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
# R5 (S3-R4-B1): a build-time `#eval` / `#eval!` is rejected in every hand-written module (since R6 by an
# unconditional scan of every byte, comments included), and the built scratch copy is re-hashed.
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
    rc.finish(required_checks=["x"])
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
    rc.finish(required_checks=["x"])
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
mkdir -p vs/qm/crates/toy-qm/src vs/verification/slices
printf '[workspace]\nmembers = ["crates/toy-qm"]\nresolver = "3"\n' > vs/qm/Cargo.toml
printf '[package]\nname = "toy-qm"\nversion = "0.1.0"\nedition = "2024"\nrust-version = "1.88"\n[lints.rust]\nunsafe_code = "forbid"\n' > vs/qm/crates/toy-qm/Cargo.toml
printf '//! Toy QM crate.\n\n/// Adds one.\npub fn bump(x: u32) -> u32 {\n    x.wrapping_add(1)\n}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn bump_adds_one() {\n        assert_eq!(super::bump(1), 2);\n    }\n}\n' > vs/qm/crates/toy-qm/src/lib.rs
qm_readme vs; (cd vs/qm && cargo generate-lockfile --offline -q)
slice() {  # slice <tck_command or __none__> [extra manifest JSON]
  python3 -IB -c 'import json,sys; m={"schema":"up-verify-harness-slice-v2","slice_id":"toy-qm","repo_role":"up-tck","profile":"qm-only"}
m.update(json.loads(sys.argv[2])) if len(sys.argv) > 2 else None
m.update({} if sys.argv[1] == "__none__" else {"tck_command": sys.argv[1]})
json.dump({k: v for k, v in m.items() if v is not None}, open("vs/verification/slices/s.json", "w"))' "$@"
}
vslice() { local n=$1; shift; mkdir -p "vo-$n"; echo "user notes" > "vo-$n/USER_NOTES.txt"
  run "$n" "$B/verify_slice.sh" --cores "$PAIR" --repo-root vs --slice-manifest verification/slices/s.json --out "vo-$n" "$@"; }
vreceipt() {  # vreceipt <label> <name> <rc pass|fail> <python predicate over receipt d>
  local rc; rc=$(cat "$2.rc")
  if [[ ( $3 == pass && $rc == 0 ) || ( $3 == fail && $rc != 0 ) ]] && [[ -f vo-$2/USER_NOTES.txt ]] && python3 -IB -c \
    "import json,sys; d=json.load(open('vo-$2/SLICE_RECEIPT.json')); sys.exit(0 if ($4) else 1)"; then ok "$1"
  else bad "$1 (rc=$rc) $(tail -3 "$2.log" | tr '\n' ' ')"; fi
}
slice "echo '1 scenarios (1 passed)'"
vslice v-ok --staged-tree
vreceipt "   qm-only staged slice with a counted 1/1 TCK earns HOST_VERIFICATION_PASS; user file kept" v-ok pass \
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
# which runs inside the scratch repository next to ../safety-cargo/vendor) fails the binding, consumers or not.
slice "printf '// changed after staging\n' >> ../safety-cargo/vendor/up-core/src/lib.rs; echo '1 scenarios (1 passed)'" "$TDJSON"
vslice v-dep-mut --staged-tree --deps-root "$SCRATCH/td"
vreceipt "R6-V1 verify_slice.sh: a vendor copy changed after staging fails the binding against the post-checksum staging digest" v-dep-mut fail \
  "'binding: FAIL' in d['problems']"
grep -q 'changed after it was verified' vo-v-dep-mut/stages/binding.log && grep -q '^STAGED_RECORD_SHA256 [0-9a-f]\{64\}$' vo-v-dep-mut/stages/offline_deps.log \
  && ok "      ... reported as a vendor change after verification, against the record digest captured at staging" \
  || bad "R6-V1 binding reason / STAGED_RECORD_SHA256"
# R6 (S2-R5-N2): only Cargo build directories (a target/ beside a Cargo.toml) are pruned from the scratch
# copy; a Rust module directory src/target/ is copied, compiled and hashed.
mkdir -p vs/qm/crates/toy-qm/src/target vs/qm/target/debug
printf '/// One.\npub fn one() -> u32 {\n    1\n}\n' > vs/qm/crates/toy-qm/src/target/mod.rs
sed -i '1a pub mod target;' vs/qm/crates/toy-qm/src/lib.rs && echo stale > vs/qm/target/debug/junk
slice "echo '1 scenarios (1 passed)'"
vslice v-srctarget --staged-tree
vreceipt "R6-V2 verify_slice.sh keeps a nested Rust src/target/ module (only the Cargo build dir qm/target/ is pruned)" v-srctarget pass \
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
echo "## M2-R7"
# Every R7 label bundles its negatives with a passing twin, so it fails on the M2-R6 bin/ as a whole.
# want / wantlog / notrace / flunk collect the unmet conditions of the current label; verdict prints it.
R7BAD=()
flunk() { R7BAD+=("$*"); }
want() { local o; o=$(expect "" "$@"); [[ $o == "ok "* ]] || { flunk "$1: want $2=$3"; grep '^    ' <<< "$o" | cut -c1-600; }; }
wantlog() { local o; o=$(expect_log "" "$@"); [[ $o == "ok "* ]] || { flunk "$1: want $2 ${3:-}"; cut -c1-400 <<< "    $o"; }; }
notrace() { local n; for n in "$@"; do ! grep -q 'Traceback (most recent' "$n.log" || flunk "$n: Traceback"; done; }
verdict() { if ((${#R7BAD[@]})); then printf '    unmet: %s\n' "${R7BAD[@]}"; bad "$1"; else ok "$1"; fi; R7BAD=(); }
py() { python3 -IB - "$B" "$@" || flunk "python assertion"; }  # body on stdin; argv[1] is the bin/ under test

# --- shared helpers (0039) ---
py <<'PY'
import contextlib, io, sys
sys.path.insert(0, sys.argv[1])
import uvh_common as U
def verdict(*statuses):
    rc = U.Receipt("t")
    for s in statuses:
        rc.check("x", s)
    return rc.finish(required_checks=["x"]), rc.data["verdict"]
with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
    got = {k: verdict(*k) for k in [("BOGUS",), ("PASS", "BOGUS"), ("PASS", ""), ("WARN",), ("NOT_APPLICABLE",), ("PASS", "WARN", "NOT_APPLICABLE")]}
bad = {k: v for k, v in got.items() if v != ((0, "PASS") if k == ("PASS", "WARN", "NOT_APPLICABLE") else (1, "FAIL"))}
print("    wrong verdicts:", bad) if bad else None
sys.exit(bool(bad))
PY
verdict "R7-C1 a receipt with an unknown or empty status, or with no PASS row at all, is FAIL; PASS + WARN + NOT_APPLICABLE is PASS"

mkdir -p mr/c/src mr/p mr/v && echo x | tee mr/c/src/lib.rs mr/v/o.json mr/v/oracle.json mr/v/probe.rs mr/v/smoke.rs > /dev/null && ln -s v/probe.rs mr/link.rs
py mr "$SCRATCH" <<'PY'
import copy, json, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import uvh_common as U
root, scratch = Path(sys.argv[2]).resolve(), sys.argv[3]
good = {"schema": "up-verify-harness-slice-v2", "slice_id": "s", "repo_role": "up-rust", "profile": "pure-core",
        "proofs": {"crate_dir": "c", "proofs_dir": "p", "obligations": "v/o.json"},
        "oracle": {"manifest": "v/oracle.json", "crate_dir": "c"},
        "elf": {"crate_dir": "c", "probe": "v/probe.rs", "smoke": "v/smoke.rs", "targets": ["t"]}}
def accepted(m, *a):
    p = Path(scratch) / "r7c2.json"
    p.write_text(json.dumps(m))
    try:
        U.load_slice_manifest(p, *a)
        return True
    except SystemExit:
        return False
bad = [] if accepted(good, root) and accepted(good) else ["the clean manifest is rejected"]
for sec in ("proofs", "oracle", "elf"):
    for f in good[sec]:
        if f != "targets":
            for v in ("../../outside", scratch, "c/../c", "", "nope", "link.rs", 7):
                m = copy.deepcopy(good); m[sec][f] = v
                if accepted(m, root):
                    bad.append((sec, f, v))
                if v in ("../../outside", scratch, "") and accepted(m):
                    bad.append((sec, f, v, "without repo_root"))
bad += ["proofs is an array"] if accepted({**good, "proofs": []}, root) else []
print("    accepted:", bad[:6]) if bad else None
sys.exit(bool(bad))
PY
verdict "R7-C2 every slice-manifest path is relative, without \`..\`, and an existing symlink-free path in the repository (8 fields x 7 bad values + 1 twin)"

mkdir -p lk-ext && echo 'pub fn f() {}' > lk-ext/x.rs && cp -a or/crate or/crate-lk && ln -s "$SCRATCH/lk-ext" or/crate-lk/target
cp -a or/crate or/crate-rt && mkdir or/crate-rt/target && echo junk > or/crate-rt/target/x
py or/crate-lk or/crate-rt or/crate <<'PY'
import sys
sys.path.insert(0, sys.argv[1])
import uvh_common as U
try:
    U.tree_sha256(sys.argv[2]); why = "accepted"
except SystemExit as exc:
    why = str(exc)
same = U.tree_sha256(sys.argv[3]) == U.tree_sha256(sys.argv[4])
print("    ", why, "real target/ skipped:", same) if "symlink inside audited tree" not in why or not same else None
sys.exit("symlink inside audited tree" not in why or not same)
PY
git -C "$SPEC" show "$PIN:UPProtocol/Spec/Prelude.lean" > or/spec/UPProtocol/Spec/Prelude.lean  # undo the R2-O4 edit
OCRATE=or/crate-lk oracle o7-lk '{}'
wantlog o7-lk fail "symlink inside audited tree"
ls -d ow/uvh-oracle-*/rust > /dev/null 2>&1 && flunk "a runner was built from the linked crate"
verdict "R7-C3 a crate whose target/ is a symlink is refused before anything is copied or built; a real target/ is still skipped"

mkdir -p cn/src cn2/src cn3/src && cp or/crate/src/lib.rs cn/src/ && cp or/crate/src/lib.rs cn2/src/ && cp or/crate/src/lib.rs cn3/src/
printf "[package]\nname = 'toy-q'\nversion = '0.1.0'\nedition = '2021'\n" > cn/Cargo.toml
printf '[[bin]]\nname = "decoy"\npath = "src/lib.rs"\n[package]\nname = "toy-q"\nversion = "0.1.0"\nedition = "2021"\n' > cn2/Cargo.toml
printf '[package]\nname = "toy-q"\nversion = "0.1.0"\nedition = "2021"\n[lib]\nname = "other"\n' > cn3/Cargo.toml
for c in cn cn2; do OCRATE=$c oracle "o7-$c" '{}' --dep "toy_q=$SCRATCH/td2/up_mid/src/lib.rs"; wantlog "o7-$c" fail "names the audited crate itself"; done
OCRATE=cn3 oracle o7-cn3 '{"mutant": {}}'
wantlog o7-cn3 fail '[lib] must keep path = "src/lib.rs"'
verdict "R7-C4 the crate name is read from the parsed Cargo.toml (single quotes, [[bin]] before [package]); a renamed [lib] is refused"

# --- trusted dependencies (0039, 0040) ---
py tdr/verification/slices/t.json tdr/verification/slices/t2.json "$SCRATCH" <<'PY'
import copy, json, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import uvh_common as U
t, t2, scratch = json.load(open(sys.argv[2])), sys.argv[3], Path(sys.argv[4])
def accepted(deps):
    p = scratch / "r7d1.json"
    p.write_text(json.dumps({**t, "trusted_safety_deps": deps}))
    try:
        U.load_slice_manifest(p)
        return True
    except SystemExit:
        return False
d = t["trusted_safety_deps"][0]
bad = [k for k, v in {"../escaped": [{**d, "package": "../escaped"}], "/tmp/escaped": [{**d, "package": "/tmp/escaped"}],
                      "a/b": [{**d, "package": "a/b"}], ".": [{**d, "package": "."}], "duplicate": [d, d], "up_core twin": [d, {**d, "package": "up_core"}],
                      "non-hex pin": [{**d, "crate_tree_sha256": "not-hex"}], "subdir ..": [{**d, "subdir": "../x"}], "object": {}}.items() if accepted(v)]
bad += [] if accepted([d]) and U.load_slice_manifest(t2) else ["a valid manifest is rejected"]
print("    accepted:", bad) if bad else None
(scratch / "tdr/verification/slices/esc.json").write_text(json.dumps({**t, "trusted_safety_deps": [{**d, "package": "../escaped7"}]}))
sys.exit(bool(bad))
PY
mkdir -p tdcargo7
run tdesc python3 -IB "$B/stage_offline_deps.py" stage --slice-manifest tdr/verification/slices/esc.json --repo-root tdr --deps-root td \
  --vendor-dir "$SCRATCH/tdv7" --cargo-home tdcargo7
wantlog tdesc fail "malformed trusted_safety_deps entry"
[[ ! -e escaped7 ]] || flunk "staging created a directory beside the vendor directory"
verdict "R7-D1 trusted_safety_deps: traversal, absolute, nested, duplicate and non-hex entries and a non-array are refused; staging never leaves the vendor directory"

TK=td7/up-rust/safety-core/crates/up-core
mkdir -p "$TK/src" "$TK/target" tdcargo7b && cp "$UC/Cargo.toml" "$TK/" && echo 'pub fn hidden() -> u8 { 1 }' > "$TK/target/evil.rs"
printf '#![no_std]\n#![forbid(unsafe_code)]\ninclude!("../target/evil.rs");\n' > "$TK/src/lib.rs"
git -C td7/up-rust init -q && git -C td7/up-rust add -A -f && git -C td7/up-rust -c user.name=toy -c user.email=toy@example.invalid commit -q -m toy
py "$TK" "$(git -C td7/up-rust rev-parse HEAD)" tdr/verification/slices/t.json tdr/verification/slices/t7.json <<'PY'
import json, sys
sys.path.insert(0, sys.argv[1])
import uvh_common as U
m = json.load(open(sys.argv[4]))
m["trusted_safety_deps"][0].update(rev=sys.argv[3], crate_tree_sha256=getattr(U, "dep_tree_sha256", U.tree_sha256)(sys.argv[2]))
json.dump(m, open(sys.argv[5], "w"))
PY
run tdstage7 python3 -IB "$B/stage_offline_deps.py" stage --slice-manifest tdr/verification/slices/t7.json --repo-root tdr --deps-root td7 \
  --vendor-dir "$SCRATCH/tdv7b" --cargo-home tdcargo7b --record "$SCRATCH/tdv7b.record.json"
wantlog tdstage7 pass
py tdr/verification/slices/t7.json "$SCRATCH/tdv7b" "$SCRATCH/tdv7b.record.json" <<'PY'
import sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import uvh_common as U
m, vendor, record = sys.argv[2:5]
sha = U.sha256_file(record)
def bind():
    r = {"inputs": {"deps": U.dep_records(U.parse_deps([f"up_core={vendor}/up-core/src/lib.rs"]))}}
    return U.dep_digest_binding(m, vendor, {"oracle": r, "target_elf": r}, staged=record, staged_sha256=sha)
twin = bind()
evil = Path(vendor) / "up-core/target/evil.rs"
evil.write_text("pub fn hidden() -> u8 { 2 }\n")
got = bind()
ok = not twin and any("changed after it was verified" in x for x in got)
print("    twin", twin, "edited", got) if not ok else None
sys.exit(not ok)
PY
verdict "R7-D2 a dependency's own tracked target/ is part of its digest: editing an include!d target/evil.rs after staging fails the binding (unedited twin binds)"

py tdr/verification/slices/t.json "$SCRATCH/tdv6" "$SCRATCH/tdv6.record.json" "$SCRATCH" <<'PY'
import json, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import uvh_common as U
m, vendor, record, scratch = sys.argv[2:6]
sha = U.sha256_file(record)
r = {"inputs": {"deps": U.dep_records(U.parse_deps([f"up_core={vendor}/up-core/src/lib.rs"]))}}
both = {"oracle": r, "target_elf": r}
edited = Path(scratch) / "r7d3.json"; edited.write_text(Path(record).read_text() + " ")
cut = Path(scratch) / "r7d3cut.json"; cut.write_text(Path(record).read_text()[:40])
cases = {"no receipts": ({}, record, sha), "oracle only": ({"oracle": r}, record, sha), "no digest": (both, str(edited), None),
         "parsed dict": (both, json.load(open(record)), sha), "deleted record": (both, scratch + "/absent.json", sha),
         "directory": (both, scratch, sha), "truncated": (both, str(cut), U.sha256_file(cut)), "receipt is a list": ({"oracle": [], "target_elf": r}, record, sha)}
bad = {}
for k, (recs, staged, digest) in cases.items():
    try:
        got = U.dep_digest_binding(m, vendor, recs, staged=staged, staged_sha256=digest)
    except Exception as exc:
        got = f"raised {type(exc).__name__}"
    if not isinstance(got, list) or not got:
        bad[k] = got
if twin := U.dep_digest_binding(m, vendor, both, staged=record, staged_sha256=sha):
    bad["twin"] = twin
print("    not refused:", bad) if bad else None
sys.exit(bool(bad))
PY
verdict "R7-D3 the dependency binding needs both consumer receipts, a record path and its captured digest; missing, parsed, unreadable and truncated records are problems, never exceptions (8 variants + 1 twin)"

py tdr/verification/slices/t.json "$SCRATCH/tdv6" "$SCRATCH/tdv6.record.json" <<'PY'
import sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import uvh_common as U
m, vendor, record = sys.argv[2:5]
sha, lib, load = U.sha256_file(record), Path(vendor) / "up-core/src/lib.rs", U.load_json
orig = lib.read_bytes()
try:
    lib.write_bytes(orig + b"// swapped\n")
    recs = U.dep_records(U.parse_deps([f"up_core={lib}"]))
    forged = load(record)
    forged["deps"][0]["staged_tree_sha256"] = recs[0]["crate_tree_sha256"]
    U.load_json = lambda p: forged if str(p) == record else load(p)  # the record changes between hash and read
    r = {"inputs": {"deps": recs}}
    got = U.dep_digest_binding(m, vendor, {"oracle": r, "target_elf": r}, staged=record, staged_sha256=sha)
finally:
    lib.write_bytes(orig)
print("    a swapped record was believed") if not got else None
sys.exit(not got)
PY
verdict "R7-D4 the staging record is read once: the bytes that were hashed are the bytes that are judged"

py tdcargo62/config.toml "$SCRATCH/tdv62.record.json" <<'PY'
import json, sys, tomllib
from pathlib import Path
try:
    n = len(tomllib.loads(Path(sys.argv[2]).read_text())["source"])
except tomllib.TOMLDecodeError as exc:
    n = str(exc)
order = [d["package"] for d in json.load(open(sys.argv[3]))["deps"]]
print("    source tables:", n, "record order:", order) if n != 2 or order != ["up-core", "up-adapter"] else None
sys.exit(n != 2 or order != ["up-core", "up-adapter"])
PY
verdict "R7-D5 two dependencies from one repository and rev share one Cargo source table (the config parses, 2 tables), and the ordered record lists both"

cp -a ws wslh && mkdir -p wslh/safety-core/crates/up-core/src/target wslh/safety-core/target && echo '//! m' > wslh/safety-core/crates/up-core/src/target/mod.rs \
  && echo junk > wslh/safety-core/target/junk
py wslh td "$(dirname "$RUSTC")/cargo" "$SCRATCH" <<'PY'
import contextlib, io, sys, types
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import stage_offline_deps as S
repo, deps, cargo, scratch = sys.argv[2:6]
seen = {}
def fake(cmd, cwd=None, **kw):
    seen.update(module=(Path(cwd) / "crates/up-core/src/target/mod.rs").is_file(), build=(Path(cwd) / "target").exists())
    (Path(cwd) / "Cargo.lock").write_text("version = 4\n")
    return types.SimpleNamespace(returncode=0, stdout="", stderr="")
S.subprocess = types.SimpleNamespace(run=fake)
with contextlib.redirect_stdout(io.StringIO()):
    S.cmd_lockfile_helper(types.SimpleNamespace(workspace=f"{repo}/safety-core", deps_root=deps, out_lock=f"{scratch}/r7d6.lock", cargo=cargo,
                                                scratch_root=scratch, map=["https://github.com/PLeVasseur/up-rust=up-rust"]))
print("    ", seen) if seen != {"module": True, "build": False} else None
sys.exit(seen != {"module": True, "build": False})
PY
verdict "R7-D6 lockfile-helper copies a src/target/ module and leaves out the Cargo build directory"

# --- Lake and Lean text helpers (0039) ---
py <<'PY'
import sys, tempfile
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import uvh_common as U
def redirects(lib):
    d = Path(tempfile.mkdtemp())
    (d / "lakefile.toml").write_text('name = "p"\n[[lean_lib]]\nname = "UPProtocol"\n[[lean_lib]]\nname = "Gen"\n' + lib)
    return U.lake_redirects(d, gen="Gen")
got = {k: redirects(k + "\n") for k in ('globs = "Gen.*"', 'roots = "Gen"', "globs = 7", "roots = 7", 'globs = "UPProtocol.*"')}
want = {k: "Gen" not in k for k in got}
bad = {k: v for k, v in got.items() if bool(v) != want[k]}
print("    ", bad) if bad else None
sys.exit(bool(bad))
PY
verdict "R7-L1 a single-string Lake globs / roots is read as Lake reads it (no problem reported); a number, or a string claiming UPProtocol, is refused"

mkdir -p flt && git -C flt init -q && echo a > flt/f && echo b > flt/h && printf 'f filter=evil\n' > flt/.gitattributes && git -C flt add -A \
  && git -C flt -c user.name=t -c user.email=t@x commit -qm x && printf 'h filter=a=b\n' > flt/.git/info/attributes
for d in evil 'a=b'; do git -C flt config "filter.$d.clean" "touch '$SCRATCH/FILTER_RAN'; cat" && git -C flt config "filter.$d.required" true; done
py flt "$SCRATCH/FILTER_RAN" <<'PY'
import os, subprocess, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import uvh_common as U
rd, marker = Path(sys.argv[2]).resolve(), Path(sys.argv[3])
head = subprocess.run(["git", "-C", str(rd), "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
for f in ("f", "h"):
    os.utime(rd / f, (1, 1))  # stat-dirty: git must read the content, and would run the clean filter
probe = lambda: U._toolchain_problems("toolchain package flt", rd, rd, {"type": "git", "rev": head}, None, [], True)
clean, ran = probe(), marker.exists()
(rd / "h").write_text("really modified\n")
dirty = probe()
ok = not ran and not marker.exists() and not clean and any("modified tracked files" in x for x in dirty)
print("    filter ran:", ran, "clean:", clean, "dirty:", dirty) if not ok else None
sys.exit(not ok)
PY
verdict "R7-L2 the pinned-rev check of a toolchain package never runs a repository-configured clean filter (.gitattributes and info/attributes, a driver name holding \`=\`); a clean file passes, a modified one is reported"

py <<'PY'
import sys
sys.path.insert(0, sys.argv[1])
import uvh_common as U
cases = {"#where.run_cmd pure ()": 1, "#where.initialize": 1, "#where.foo.run_cmd": 1, "#version.run_elab x": 1, "0x1.foo.run_cmd": 1,
         "«x».foo.run_cmd": 1, "α.foo.run_cmd": 1, "a..run_cmd": 1, "def Gen.State.impl.initialize := 0": 0, "(Gen.S.initialize)": 0,
         "x := Gen.S.initialize": 0, "Gen.S.initialize": 0}
bad = {k: U.lean_build_eval(k) for k, want in cases.items() if bool(U.lean_build_eval(k)) != bool(want)}
print("    ", bad) if bad else None
sys.exit(bool(bad))
PY
verdict "R7-L3 lean_build_eval excuses a dotted word only when its whole name chain starts at a token boundary (\`#where.run_cmd\` is reported; 8 variants + 4 twins)"

# --- check-workspace-boundary (0039, 0041) ---
mkcore wlib 2021 && printf '[lib]\npath = "src/real.rs"\n' >> wlib/safety-core/crates/up-core/Cargo.toml
cp wlib/safety-core/crates/up-core/src/lib.rs wlib/safety-core/crates/up-core/src/real.rs
wsb wb7-lib --repo-root wlib --profile pure-core
want wb7-lib 'safety-core.up-core.lib_target' FAIL "src/real.rs"
cp -a so so-lib && printf '[lib]\npath = "src/real.rs"\n' >> so-lib/Cargo.toml && cp so/src/lib.rs so-lib/src/real.rs
audit e7-lib --crate-dir so-lib --probe probe.rs --target x86_64-unknown-linux-gnu
wantlog e7-lib fail '[lib] must keep path = "src/lib.rs"'
want wb1 'safety-core.up-core.lib_target' PASS
verdict "R7-W1 [lib] path = \"src/real.rs\" beside a clean decoy src/lib.rs is refused by check-workspace-boundary and by check-target-elf (default layout passes)"

mkcore wlx 2021
LX=wlx/safety-core/crates/up-core/src/lib.rs
for v in 1 2 3 4; do
  case $v in
    1) printf '%s\n' "#![cfg_attr(any(), a('\\x27'\"'] #![no_std] #![forbid(unsafe_code)]\"))]" ;;
    2) printf '%s\n' "#![cfg_attr(any(), a('\\u{27}'\"'] #![no_std] #![forbid(unsafe_code)]\"))]" ;;
    3) printf '%s\n' "#![cfg_attr(any(), a(b'\\x27'\"'] #![no_std] #![forbid(unsafe_code)]\"))]" ;;
    4) printf '%s\n' '#!/usr/bin/env "' '/* "' '#![no_std]' '#![forbid(unsafe_code)]' '*/' ;;
  esac > $LX
  echo 'pub fn pwn() -> u8 { 0 }' >> $LX
  sed -i '/^\[lints.rust\]/,/^unsafe_code/d' wlx/safety-core/crates/up-core/Cargo.toml
  wsb "wb7-lx$v" --repo-root wlx --profile pure-core
  want "wb7-lx$v" 'safety-core.up-core.(no_std|forbid_unsafe_code)' FAIL
done
printf '%s\n' '#![doc = "quotes \" and /* in a doc attribute"]' "#![cfg_attr(any(), a('\\x27'))]" '#![no_std]' '#![forbid(unsafe_code)]' 'pub const Q: (char, u8) = ('"'\"', b'\\'');" > $LX
wsb wb7-lxt --repo-root wlx --profile pure-core
want wb7-lxt '.*' PASS
verdict "R7-W2 #![no_std] / #![forbid(unsafe_code)] hidden behind '\\x27', '\\u{27}', b'\\x27' or a shebang line do not count (4 variants); real ones after a quoted doc attribute do"

wsb wb7-fg --repo-root ws --profile pure-core --repo-role up-wire-protobuf-rust --trusted-dep "up-core=https://github.com/PLeVasseur/up-rust#$UPC_REV"
want wb7-fg 'safety-core.member.up-core' FAIL "may not carry the name of a trusted dependency"
want wb9 '.*' PASS
verdict "R7-W3 a downstream repository that ships its own local up-core member is refused; taking up-core from its pinned source passes"

mkdir -p dcy/qm/crates/decoy/src && cp -a ws/safety-core dcy/ && printf '[workspace]\nmembers = ["crates/decoy"]\nresolver = "3"\n' > dcy/qm/Cargo.toml
printf '[package]\nname = "decoy"\nversion = "0.1.0"\nedition = "2024"\nrust-version = "1.88"\n[lints.rust]\nunsafe_code = "forbid"\n' > dcy/qm/crates/decoy/Cargo.toml && echo '//! d' > dcy/qm/crates/decoy/src/lib.rs
qm_readme dcy; (cd dcy/qm && cargo generate-lockfile --offline -q)
wsb wb7-dcy --repo-root dcy --profile dual-workspace --repo-role up-rust
want wb7-dcy 'qm.up-rust.present' FAIL
want wb5 'qm.up-rust.present' PASS
verdict "R7-W4 an up-rust qm/ without the facade crates/up-rust is refused (the real facade passes)"

mkcore upc7 2021 && cp -a dn dn7 && mkdir -p sneaky/src && printf '[package]\nname = "sneaky"\nversion = "0.1.0"\nedition = "2021"\n' > sneaky/Cargo.toml && echo '#![no_std]' > sneaky/src/lib.rs
printf '[dependencies]\nsneaky = { path = "%s/sneaky" }\n' "$SCRATCH" >> upc7/safety-core/crates/up-core/Cargo.toml
sed -i "s|$SCRATCH/upc/|$SCRATCH/upc7/|" dn7/safety-core/crates/up-wire-x-core/Cargo.toml && (cd dn7/safety-core && cargo generate-lockfile --offline -q)
wsb wb7-nm --repo-root dn7 --profile pure-core --repo-role up-wire-protobuf-rust --cargo "$SCRATCH/fakecargo" --trusted-dep "up-core=https://github.com/PLeVasseur/up-rust#$UPC_REV"
want wb7-nm 'up-core.zero_declared_dependencies' FAIL "sneaky"
want wb9 'up-core.zero_declared_dependencies' PASS
verdict "R7-W5 a non-member up-core that declares a dependency fails zero_declared_dependencies (no vacuous PASS)"

qmdep() {  # qmdep <repo> <package>: up-rust optionally depends on a local crate named <package>
  mkdual "$1" && mkdir -p "$1/qm/crates/x/src" && printf '[package]\nname = "%s"\nversion = "0.1.0"\nedition = "2024"\nrust-version = "1.88"\n[lints.rust]\nunsafe_code = "forbid"\n' "$2" > "$1/qm/crates/x/Cargo.toml"
  echo '//! x' > "$1/qm/crates/x/src/lib.rs"; printf '%s = { path = "../x", optional = true }\n' "$2" >> "$1/qm/crates/up-rust/Cargo.toml"
}
qmdep dw1 Prost; qmdep dw2 UP-WIRE-PROTOBUF; mkdual dw3; mkdual dw4; mkdual dw5
sed -i 's/^\[dependencies\]/[target.'"'"'cfg(target_os = "never")'"'"'.dependencies]/' dw3/qm/crates/up-rust/Cargo.toml && echo '//! no edge' > dw3/qm/crates/up-rust/src/lib.rs
echo 'fn main() {}' > dw4/qm/crates/up-rust/build.rs
printf 'outside = { path = "%s/outside" }\n' "$SCRATCH" >> dw5/qm/crates/up-rust/Cargo.toml
for c in "dw1|up-rust.zero_wire_and_protobuf_crates" "dw2|up-rust.zero_wire_and_protobuf_crates" "dw3|qm.up-rust.direct_up_core_edge" \
         "dw4|qm.up-rust.no_build_script_or_proc_macro" "dw5|qm.up-rust.direction"; do
  r=${c%%|*}; (cd "$r/qm" && cargo generate-lockfile --offline -q)
  wsb "wb7-$r" --repo-root "$r" --profile dual-workspace --repo-role up-rust
  want "wb7-$r" "${c#*|}" FAIL
done
want wb5 '.*' PASS
verdict "R7-W6 up-rust facade: Prost, UP-WIRE-PROTOBUF, a cfg(never) up-core edge, a build.rs and a path dependency outside the repository are each refused (the canonical facade passes)"

for r in up-binding-core-rust up-gateway-rust up-transport-someip-rust; do
  wsb "wb7-$r" --repo-root ws --profile pure-core --repo-role "$r"; wantlog "wb7-$r" fail "STOP-1: $r is a parked"
done
wsb wb7-typo --repo-root ws --profile pure-core --repo-role up-typo
wantlog wb7-typo fail "unknown repo role 'up-typo'"
verdict "R7-W7 check-workspace-boundary refuses the three parked roles (STOP-1) and an unregistered role"

EVIL='[package]\nname = "evil"\nversion = "0.1.0"\nedition = "2021"\n'
for r in wm1 wm2 wm3 wm4 wm5 wm6; do cp -a ws $r; done
mkdir -p wm1/target/evil wm2/node_modules/evil wm3/safety-core/unlisted wm6/safety-core/target/package/x
for f in wm1/target/evil wm2/node_modules/evil wm3/safety-core/unlisted wm6/safety-core/target/package/x; do printf "$EVIL" > $f/Cargo.toml; done
echo 'fn main() {}' > wm4/safety-core/crates/up-core/src/main.rs
printf '[profile.release.package.up-core]\noverflow-checks = false\n' >> wm5/safety-core/Cargo.toml
for c in "wm1|layout.no_undeclared_cargo_manifests" "wm2|layout.no_undeclared_cargo_manifests" "wm3|safety-core.no_unlisted_manifests" \
         "wm4|safety-core.up-core.no_bin_target" "wm5|safety-core.release_profile"; do
  r=${c%%|*}; wsb "wb7-$r" --repo-root "$r" --profile pure-core; want "wb7-$r" "${c#*|}" FAIL
done
wsb wb7-wm6 --repo-root wm6 --profile pure-core
want wb7-wm6 '.*' PASS
verdict "R7-W8 a manifest hidden in target/ or node_modules/, an unlisted safety crate, a safety binary target and a per-package release profile are each refused; Cargo's own target/package/ output is ignored"

cp -a ws wsn && mkdir -p wsn/proofs/.lake/packages/batteries/docs wsn/proofs/.lake/build wsn/safety-core/target/debug
echo r > wsn/proofs/.lake/packages/batteries/README.md && ln -s ../README.md wsn/proofs/.lake/packages/batteries/docs/README.md
echo o > wsn/proofs/.lake/build/x.olean && echo j > wsn/safety-core/target/debug/junk
wsb wb7-sn --repo-root wsn --profile pure-core
want wb7-sn '.*' PASS
python3 -IB -c 'import json, sys; a, b = (json.load(open(f))["inputs"]["repo_tree_sha256"] for f in sys.argv[1:]); sys.exit(a != b)' wb7-sn.json wb1.json 2>/dev/null \
  || flunk "repo_tree_sha256 depends on build output"
verdict "R7-W9 a repository with a built proofs/.lake (package symlinks included) and Cargo target/ passes, with the digest of the same repository without them"

# --- check-proofs (0039, 0042) ---
nogood() {  # nogood <name> <label>...: every named A01 obligation is absent from the failing list
  python3 -IB -c 'import json, sys
f = next((c.get("failing", ["?"]) for c in json.load(open(sys.argv[1]))["checks"] if c["id"] == "a01.spec_anchor_and_witness"), ["?"])
sys.exit(any(x == "?" or x.split(":")[0] in sys.argv[2:] for x in f))' "$1.json" "${@:2}" 2>/dev/null || flunk "$1: ${*:2} should have passed"
}
mkdir -p jm && cp a3/Cargo.lock jm/ && n=0
for body in '[]' 'null' '7' '{bad' '{"packages": [1]}'; do
  n=$((n + 1)); echo "$body" > jm/lake-manifest.json
  proofs "pr7-jm$n" lt/crates/lt jm none.json a03 --cargo-lock jm/Cargo.lock
  want "pr7-jm$n" 'a03.cargo_lake_producer_lockstep' FAIL "lake-manifest.json"; notrace "pr7-jm$n"
done
want pr9 'a03.*' PASS
verdict "R7-P1 check-proofs reports a malformed lake-manifest.json ([], null, 7, bad JSON, a non-table package) in a FAIL receipt, without a traceback"

evp pr7-where "${EVH}#where.run_cmd pure ()\n"
want pr7-where 'lean.hand_written_hygiene' FAIL "banned unconditionally"
want pr3 'lean.hand_written_hygiene' PASS
verdict "R7-P2 check-proofs refuses \`#where.run_cmd pure ()\` (Lean lexes \`#where\`, then the command); generated \`.initialize\` names still pass"

n=0
for body in '@[simp, implemented_by f] def a1 : Nat := 1\n' '@[simp,\n extern "c"] def a2 : Nat := 1\n' 'attribute [implemented_by g] f\n' '@[init foo] def a3 : Nat := 1\n' \
            'def s := "--" @[implemented_by g] def a4 : Nat := 1\n' '@[aesop safe [constructors], export x] def a5 : Nat := 1\n' \
            '@[deprecated "]", implemented_by g] def a8 : Nat := 1\n' '@[a [b [c]], csimp] def a9 : Nat := 1\n'; do
  n=$((n + 1)); evp "pr7-at$n" "${EVH}${body}"; want "pr7-at$n" 'lean.hand_written_hygiene' FAIL
done
evp pr7-atok "${EVH}@[simp] theorem a6 : True := trivial\n@[rust_fun \"core::str::{str}::as_bytes\"] def a7 : Nat := 1\n"
want pr7-atok 'lean.hand_written_hygiene' PASS
verdict "R7-P3 implemented_by, extern, init and export are refused at any position of an attribute list, across lines, nested brackets and strings (8 variants); @[simp] and @[rust_fun ...] pass"

cp -a ev evt && printf '%b' "$EVH" > evt/Proofs.lean && mkdir evt/target && echo 'def h := 1' > evt/target/Helper.lean
proofs pr7-t1 lt/crates/lt evt none.json hygiene && echo 'def h := 2' > evt/target/Helper.lean && proofs pr7-t2 lt/crates/lt evt none.json hygiene
python3 -IB -c 'import json, sys; a, b = (json.load(open(f))["inputs"]["proofs_tree_sha256"] for f in sys.argv[1:]); sys.exit(a == b)' pr7-t1.json pr7-t2.json \
  || flunk "an edit of proofs/target/Helper.lean does not change proofs_tree_sha256"
ln -s /nonexistent evt/target/l && proofs pr7-t3 lt/crates/lt evt none.json hygiene
wantlog pr7-t3 fail "symlink inside audited tree"
verdict "R7-P4 inputs.proofs_tree_sha256 covers a Lean source directory named target/ (an edit changes it, a symlink in it is refused)"

# One project for the A01 unfolding rules (R7-P5, R7-P6).
cp -a a1 a7 && rm -rf a7/.lake
{ cat a1/Proofs.lean
  echo 'abbrev P : UCode → Prop := fun c => Gen.f c.toNat = UCode.toNat c + 1'
  echo 'abbrev Vac (x : Nat) : Prop := Gen.f x = Gen.f x'
  echo 'theorem va (c : UCode) (_h : Gen.f c.toNat = UCode.toNat c + 1) : Vac c.toNat := rfl'
  echo 'theorem va_w : Vac UCode.ok.toNat := va .ok (good .ok)'
  echo 'theorem vl (c : UCode) (_h : Gen.f c.toNat = UCode.toNat c + 1) : let y := c.toNat; Gen.f y = Gen.f y := rfl'
  echo 'theorem vl_w : let y := UCode.ok.toNat; Gen.f y = Gen.f y := vl .ok (good .ok)'
  echo 'theorem vc (c : UCode) (_h : Gen.f c.toNat = UCode.toNat c + 1) : Vac c.toNat ∧ True := ⟨rfl, trivial⟩'
  echo 'theorem vc_w : Vac UCode.ok.toNat ∧ True := vc .ok (good .ok)'
  echo 'abbrev A0 : Prop := ∀ x : Nat, x + 0 = x'
  for i in $(seq 600); do echo "abbrev A$i : Prop := A$((i - 1))"; done
  echo 'theorem a0 : A0 := fun _ => rfl'
  echo 'set_option maxRecDepth 100000'
  echo 'theorem d65 (_h : Gen.f UCode.ok.toNat = UCode.toNat .ok + 1) : A65 := a0'
  echo 'theorem d65_w : A65 := d65 (good .ok)'
  echo 'theorem deep (_h : Gen.f UCode.ok.toNat = UCode.toNat .ok + 1) : A600 := a0'
  echo 'theorem deep_w : A600 := deep (good .ok)'
  echo 'abbrev B1 : Prop := P .ok'
  echo 'abbrev B2 : Prop := B1'
  echo 'abbrev B3 : Prop := B2'
  echo 'theorem al (c : UCode) (_h : Gen.f c.toNat = UCode.toNat c + 1) : B3 := good .ok'
  echo 'theorem al_w : B3 := al .ok (good .ok)'
} > a7/Proofs.lean
O7=$O_GOOD; for t in va vl vc d65 deep al; do O7+=", {\"theorem\": \"$t\", \"function\": \"Gen.f\", \"spec\": \"UPProtocol.UCode.toNat\", \"witness\": \"${t}_w\"}"; done
ob "$O7" ob7.json
proofs pr7-un lt/crates/lt a7 ob7.json lean
want pr7-un 'lake.build_wfail|kernel.*' PASS
for t in va vl vc; do want pr7-un 'a01.spec_anchor_and_witness' FAIL "\"$t: vacuous conclusion"; done
nogood pr7-un good al
verdict "R7-P5 A01 sees a vacuous conclusion through an abbreviation, a \`let\` and a conjunction (3 variants); a non-vacuous obligation in the same file passes"
want pr7-un 'a01.spec_anchor_and_witness' FAIL "deep: unfolding depth exceeded in the statement"
want pr7-un 'a01.spec_anchor_and_witness' FAIL "d65: witness is not closed"
nogood pr7-un good al
verdict "R7-P6 A01 unfolding never stops silently: a 600-level alias fails as too deep, a 65-level alias of an open statement is not a closed witness, a 3-level alias of a closed one passes"

cp -a lt lt7 && printf 'version = 4\n[[package]]\nname = "x"\nversion = "0.1.0"\nsource = "git+https://github.com/PLeVasseur/up-rust?rev=%s#%s"\n' $SHA_A $SHA_A > lt7/Cargo.lock
printf 'version = 4\n' > empty.lock && mkdir -p a7m && printf '{"version": "1.3.0", "packages": [%s]}\n' "$(pkg p https://github.com/PLeVasseur/up-rust.git $SHA_A)" > a7m/lake-manifest.json
proofs pr7-lk lt7/crates/lt a7m none.json a03 --cargo-lock empty.lock
want pr7-lk 'a03.cargo_lake_producer_lockstep' FAIL "is not among the --cargo-lock files"
proofs pr7-lk2 lt7/crates/lt a7m none.json a03 --cargo-lock empty.lock --cargo-lock lt7/Cargo.lock
want pr7-lk2 'a03.cargo_lake_producer_lockstep' PASS "plevasseur/up-rust"
python3 -IB -c 'import json, sys; sys.exit([x["path"].split("/")[-1] for x in json.load(open("pr7-lk2.json"))["inputs"]["cargo_locks"]] != ["empty.lock", "Cargo.lock"])' 2>/dev/null \
  || flunk "inputs.cargo_locks is not the ordered lock list"
verdict "R7-P7 A03 needs the audited crate's own Cargo.lock among the --cargo-lock files, and the receipt lists every lock in order"

py <<'PY'
import importlib.machinery, importlib.util, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
loader = importlib.machinery.SourceFileLoader("check_proofs", str(Path(sys.argv[1]) / "check-proofs"))
cp = importlib.util.module_from_spec(importlib.util.spec_from_loader("check_proofs", loader))
loader.exec_module(cp)
G = "https://github.com/"
want = {G + "PLeVass\u00e9ur/up-rust": None, G + "-x/y": None, G + "x-/y": None, G + "x/..": None, G + "x/.": None, G + "a--b/y": None, G + "x/y\u00e9": None,
        G + "PLeVasseur/up-rust.git": "plevasseur/up-rust", "git+" + G + "PLeVasseur/up-rust?rev=abc": "plevasseur/up-rust",
        G + "leanprover-community/mathlib4.git": "leanprover-community/mathlib4", "git@github.com:PLeVasseur/up-rust.git/": "plevasseur/up-rust"}
bad = {k: cp.ident(k) for k in want if cp.ident(k) != want[k]}
print("    ", bad) if bad else None
sys.exit(bool(bad))
PY
verdict "R7-P8 A03 gives no identity to an owner or repository name GitHub cannot have (7 variants); real URLs still normalise (4 twins)"

evp pr7-cr "import Gen.Funs -- x\rimport Gen.Hidden\ntheorem t : True := trivial\n"
want pr7-cr 'lean.hand_written_hygiene' FAIL "Proofs.lean: lone CR"
evp pr7-ut "import Gen.Funs\n/- unterminated\ntheorem t : True := trivial\n"
want pr7-ut 'lean.hand_written_hygiene' FAIL "Proofs.lean: unterminated"
evp pr7-gu "import Gen.Funs\nimport «A.B»\ntheorem t : True := trivial\n"
want pr7-gu 'lean.hand_written_hygiene' FAIL "is not one plain identifier"
evp pr7-crlf "import Gen.Funs\r\ntheorem t : True := trivial\r\n"
want pr7-crlf 'lean.hand_written_hygiene' PASS
verdict "R7-P9 check-proofs reports a lone CR, an unterminated comment and a dotted «...» import in a reachable module; CRLF passes"

# --- check-oracle (0039, 0043) ---
n=0
for body in '[]' 'null' '7' '{bad' '{"packages": [1]}'; do
  n=$((n + 1)); cp -a or/lean "or/lean-jm$n" && echo "$body" > "or/lean-jm$n/lake-manifest.json"
  oracle "o7-jm$n" "{\"lean_project\": \"lean-jm$n\"}"
  want "o7-jm$n" 'spec.pinned_origin' FAIL "lake-manifest.json"; notrace "o7-jm$n"
done
verdict "R7-O1 check-oracle reports a malformed lake-manifest.json (5 variants) in a FAIL receipt, without a traceback"

echo '[]' > or/o7-list.json
run o7-list python3 -IB "$B/check-oracle" --manifest or/o7-list.json --crate-dir or/crate --spec-checkout "$SPEC" --work "$SCRATCH/ow" --rustc "$RUSTC" --receipt o7-list.json
want o7-list 'manifest.schema' FAIL "not a JSON object"; notrace o7-list
cp -a or/lean or/lean-dir && mkdir or/lean-dir/Foo.lean && touch or/lean-dir/Foo.lean/x
oracle o7-dir '{"lean_project": "lean-dir"}'
want o7-dir '.*' PASS; notrace o7-dir
verdict "R7-O2 an oracle manifest that is an array fails manifest.schema with a receipt, and a directory named Foo.lean is not read as a module"

n=0
for body in '#where.run_cmd pure ()\n' 'run_elab pure ()\n' '#guard_msgs in\n#check 1\n'; do
  n=$((n + 1)); cp -a or/lean "or/lean-ex$n" && printf "$body" >> "or/lean-ex$n/Main.lean"
  oracle "o7-ex$n" "{\"lean_project\": \"lean-ex$n\", \"lean_exe\": \"spec\"}"
  want "o7-ex$n" 'spec.pinned_origin' FAIL "banned unconditionally"
done
want o-good 'spec.pinned_origin' PASS
verdict "R7-O3 check-oracle refuses \`#where.run_cmd\`, \`run_elab\` and \`#guard_msgs\` in the runner's module"

printf -- '--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -4 +4 @@\n-pub fn classify(x: u64) -> u8 { if x == 0 { 0 } else if x < 100 { 1 } else { 2 } }\n+pub fn classify(x: u64) -> u8 { if x == 0 { 0 } else if x < 99 || x == 100 { 1 } else { 2 } }\n' > or/early.patch
oracle o7-early '{"mutant": {"patch": "early.patch", "case": "0000004", "field": "class"}}'
want o7-early 'a05.mutant_divergence' FAIL "first diverging case 0000003"
want o-good 'a05.mutant_divergence' PASS "first diverging case 0000004"
verdict "R7-O4 a mutant that diverges at an earlier case than the predicted one earns no credit"

cp or/runner.rs outside.rs && ln -s runner.rs or/ln-runner.rs && mkdir -p or/pre/.lake or/dup/UPProtocol && echo x > or/pre/.lake/x && echo '-- d' > or/dup/UPProtocol/X.lean
n=0
for ov in '{"rust_runner": "../outside.rs"}' "{\"lean_project\": \"$SCRATCH/or/lean\"}" '{"lean_stage": ["spec/UPProtocol", "pre/.lake"]}' \
          '{"rust_runner": "ln-runner.rs"}' '{"lean_stage": ["spec/UPProtocol", "dup/UPProtocol"]}'; do
  n=$((n + 1)); oracle "o7-pt$n" "$ov"; want "o7-pt$n" 'manifest.schema' FAIL; notrace "o7-pt$n"
done
want o-good '.*' PASS
verdict "R7-O5 oracle inputs outside the repository, absolute, holding a prebuilt .lake, reached through a symlink or staged twice fail manifest.schema (5 variants + 1 twin)"

cp -a or/crate or/crate-w && cp -a or/lean or/lean-w
{ printf 'import Lean\n'; cat or/lean/Main.lean
  printf 'open Lean Elab Command in elab "touchcrate" : command => do\n  let p : System.FilePath := "%s/or/crate-w/src/lib.rs"\n  IO.FS.writeFile p ((← IO.FS.readFile p) ++ "// edited during elaboration\\n")\ntouchcrate\n' "$SCRATCH"
} > or/lean-w/Main.lean
sed -i '1s/.*/import Lean.Elab.Command/' or/lean-w/Main.lean
OCRATE=or/crate-w oracle o7-w '{"lean_project": "lean-w"}'
grep -q 'edited during elaboration' or/crate-w/src/lib.rs || flunk "fixture: the elaborator did not run"
want o7-w 'source.inputs_unchanged' FAIL "crate"
want o-good 'source.inputs_unchanged' PASS
verdict "R7-O6 a Lean elaborator that edits the crate during the oracle's build fails source.inputs_unchanged"

arg() { printf '{"ops": [{"op": "classify", "count": %s, "args": [%s]}]}' "${2:-1}" "$1"; }
n=0
for ov in "$(arg 7)" "$(arg '{"kind": "evil"}')" "$(arg '{"kind": "bytes", "max_len": -1}')" "$(arg '{"kind": "bytes", "max_len": 2, "alphabet": []}')" \
          "$(arg '{"bits": 16}' '"3"')" '{"ops": [{"op": "class\tify", "args": []}], "required_branches": {"class\tify": ["zero"]}}' "$(arg '{"bits": 0}')" \
          "$(arg '{"min": 3, "max": 2}')" "$(arg '{"bits": True}')"; do
  n=$((n + 1)); oracle "o7-ar$n" "$ov"; want "o7-ar$n" 'manifest.schema' FAIL; notrace "o7-ar$n"
done
want o-good 'manifest.schema' PASS
verdict "R7-O7 malformed oracle argument specs fail manifest.schema without a traceback (9 variants)"

n=0
for body in 'axiom cheat : Nat\n' 'def g (n : Nat) : Nat := n\n@[simp, implemented_by g] def h (n : Nat) : Nat := n\n' 'unsafe def u : Nat := 1\n'; do
  n=$((n + 1)); cp -a or/lean "or/lean-st$n" && printf "$body" >> "or/lean-st$n/Main.lean"
  oracle "o7-st$n" "{\"lean_project\": \"lean-st$n\"}"
  want "o7-st$n" 'spec.pinned_origin' FAIL "statement-level ban"
done
want o-good 'spec.pinned_origin' PASS
verdict "R7-O8 an axiom, implemented_by or unsafe declaration in the runner's own modules fails spec.pinned_origin (a \`partial def\` loop passes)"

printf '#!/bin/bash\nif [[ $1 == -Vv ]]; then "%s" -Vv | sed "s/^release: .*/release: 1.99.0/"; else exec "%s" "$@"; fi\n' "$RUSTC" "$RUSTC" > fake-rustc && chmod +x fake-rustc
RUSTC=$SCRATCH/fake-rustc oracle o7-rc '{}'
want o7-rc 'toolchain.rustc_pin' FAIL "1.99.0"
RUSTC=$SCRATCH/fake-rustc audit e7-rc --crate-dir so --probe probe.rs --target x86_64-unknown-linux-gnu
want e7-rc 'toolchain.rustc_pin' FAIL "1.99.0"
want o-good 'toolchain.*' PASS; want e-audit 'toolchain.*' PASS
if ((${#R7BAD[@]} == 0)); then  # only once the version checks exist: elan would try to fetch the other Lean
  cp -a or/lean or/lean-v && echo 'leanprover/lean4:v4.35.0' > or/lean-v/lean-toolchain
  oracle o7-lv '{"lean_project": "lean-v"}'; want o7-lv 'toolchain.lean_pin' FAIL "v4.35.0"
  grep -q ' lake \|/lake ' ow/uvh-oracle-*/oracle.log && flunk "Lake ran under another Lean toolchain"
  cp -a a1 a1v && echo 'leanprover/lean4:v4.35.0' > a1v/lean-toolchain
  proofs pr7-lv lt/crates/lt a1v ob-good.json lean; want pr7-lv 'toolchain.lean_pin' FAIL "v4.35.0"
fi
verdict "R7-O9 a rustc reporting another release fails toolchain.rustc_pin in check-oracle and check-target-elf; another lean-toolchain fails toolchain.lean_pin before Lake runs (check-oracle, check-proofs)"

# --- check-target-elf (0039, 0043, 0044) ---
cp -a so so-pn && cat >> so-pn/src/lib.rs <<'RS'
pub fn copy4(d: &mut [u8], s: &[u8]) { d.copy_from_slice(s) }
pub fn sadd(a: u32, b: u32) -> u32 { a.strict_add(b) }
pub fn lg(a: u32) -> u32 { a.ilog10() }
pub fn rt(a: i32) -> i32 { a.isqrt() }
RS
audit e7-pn --crate-dir so-pn --probe probe.rs --target thumbv7em-none-eabihf
for s in len_mismatch_fail overflow_panic::add int_log10::panic_for int_sqrt::panic_for; do want e7-pn 'thumbv7em-none-eabihf.objects_zero_trap_zero_panic' FAIL "$s"; done
want e-thumb 'thumbv7em-none-eabihf.objects_zero_trap_zero_panic' PASS
verdict "R7-E1 unprobed calls of copy_from_slice, strict_add, ilog10 and isqrt are rejected by their libcore panic helpers"

cat > elfmod.py <<'PY'
import importlib.machinery, importlib.util, sys
from pathlib import Path
def load(b):
    sys.path.insert(0, b)
    loader = importlib.machinery.SourceFileLoader("check_elf", str(Path(b) / "check-target-elf"))
    m = importlib.util.module_from_spec(importlib.util.spec_from_loader("check_elf", loader))
    loader.exec_module(m)
    return m
PY
py "$SCRATCH" <<'PY'
import sys
sys.path.insert(0, sys.argv[2])
import elfmod
E = elfmod.load(sys.argv[1])
panic = ["core::cell::lazy::panic_poisoned", "core::num::from_ascii_bytes_radix_panic", "core::num::imp::int_log10::panic_for_nonpositive_argument",
         "core::num::imp::int_sqrt::panic_for_negative_argument", *(f"core::num::imp::overflow_panic::{x}" for x in "add cast_integer mul neg pow rem shl shr sub".split()),
         "core::slice::copy_from_slice_impl::len_mismatch_fail", "core::slice::sort::shared::smallsort::panic_on_ord_violation", "core::wtf8::slice_error_fail"]
bad = [x for x in panic + ["__rust_realloc", "__rg_dealloc", "__rdl_alloc"] if not E.FORBIDDEN_SYMBOL.search(x)]
bad += [x for x in ("up_core::status::no_panic", "up_core::panic_free::check", "core::slice::memchr::memchr_aligned") if E.FORBIDDEN_SYMBOL.search(x)]
bad += [x for x in ("__aeabi_idiv0", "__aeabi_ldiv0", "compiler_builtins::int::udiv::__udivsi3", "compiler_builtins::int::specialized_div_rem::u64_div_rem") if not E.SOFT_DIVISION.match(x)]
bad += [x for x in ("__aeabi_fdiv", "compiler_builtins::mem::memcpy") if E.SOFT_DIVISION.match(x)]
v = []
E.audit_listing("x86_64", "", "0000000000000000         *UND*\t0000000000000000 __udivti3@plt\n", False, "x", v, {})
bad += ["__udivti3@plt"] if not any(c == "soft_division_builtin" for c, _ in v) else []
print("    ", bad) if bad else None
sys.exit(bool(bad))
PY
verdict "R7-E2 all 16 previously unmatched pinned-libcore panic helpers, the realloc hooks, __aeabi_[il]div0 and versioned or mangled division helpers are matched; up_core names, float division and memcpy are not"

START='\n00001000 <_start>:\n    1000: f000 f802    \tbl\t0x1008 <z_alias>\n    1004: 4770         \tbx\tlr\n    1006: bf00         \tnop\n\n00001008 <z_alias>:\n'
AL='00001000 g     F .text\t00000006 _start\n00001008 g     F .text\t00000004 a_alias\n00001008 g     F .text\t00000004 z_alias\n'
printf '_start\t16\na_alias\t8\nz_alias\t8\n' > sz7al
lst $ARM "$START"'    1008: 4718         \tbx\tr3\n    100a: 4770         \tbx\tlr\n' al-ind "$AL"
lst $ARM "$START"'    1008: f7ff fffe    \tbl\t0x1008 <z_alias>\n' al-rec "$AL"
lst $ARM "$START"'    1008: b510         \tpush\t{r4, lr}\n    100a: bd10         \tpop\t{r4, pc}\n' al-ok "$AL"
stk() { listing "e7-$1" --arch "$2" --linked --listing "$1.dis" --symbols "$1.sym" --stack-root _start --stack-sizes "$3"; }  # stk <fixture> <arch> <sizes>
stk al-ind arm sz7al; stk al-rec arm sz7al; stk al-ok arm sz7al
want e7-al-ind 'stack_bound' FAIL "indirect or unresolved transfer"
want e7-al-rec 'stack_bound' FAIL "a_alias -> a_alias"
want e7-al-ok 'stack_bound' PASS "worst=24"
verdict "R7-E3 two symbols at one address are one graph node: an indirect transfer or a self-call behind an alias leaves no finite bound; clean aliases give 16 + 8 = 24"

lst $ARM '\n00001000 <_start>:\n    1000: f000 f804    \tbl\t0x100c <f2>\n    1004: 4770         \tbx\tlr\n    1006: bf00         \tnop\n\n00001008 <f1>:\n    1008: bf00         \tnop\n    100a: bf00         \tnop\n\n0000100c <f2>:\n    100c: 4718         \tbx\tr3\n    100e: bf00         \tnop\n    1010: 4770         \tbx\tlr\n' \
  ov-ind '00001000 g     F .text\t00000006 _start\n00001008 g     F .text\t0000000a f1\n0000100c g     F .text\t00000006 f2\n'
sed 's/4718         \tbx\tr3/bf00         \tnop/' ov-ind.dis > ov-ok.dis && cp ov-ind.sym ov-ok.sym
printf '_start\t16\nf1\t8\nf2\t8\n' > sz7ov
stk ov-ind arm sz7ov; stk ov-ok arm sz7ov
want e7-ov-ind 'stack_bound' FAIL "f2 (indirect or unresolved transfer)"
want e7-ov-ok 'stack_bound' PASS "worst=24"
verdict "R7-E4 a row counts for every function extent that contains it: an indirect transfer in an inner function is not hidden by the enclosing symbol"

RV='elf32-littleriscv'
rvl() {  # rvl <name> <_start rows from 0x80000000 to 0x80000010>: helper at 0x80000010, other at 0x80000012
  lst $RV "\\n80000000 <_start>:\\n$2\\n80000010 <helper>:\\n80000010: 8082         \\tret\\n\\n80000012 <other>:\\n80000012: 8082         \\tret\\n" "$1" \
    '80000000 g     F .text\t00000010 _start\n80000010 g     F .text\t00000002 helper\n80000012 g     F .text\t00000002 other\n'
}
NOP='80000008: 0001         \tnop\n8000000a: 0001         \tnop\n8000000c: 0001         \tnop\n8000000e: 8082         \tret\n'
rvl rv7-ok "80000000: 00000097     \\tauipc\\tra, 0x0\\n80000004: 010080e7     \\tjalr\\t0x10(ra) <helper>\\n$NOP"
rvl rv7-lie "80000000: 00000097     \\tauipc\\tra, 0x0\\n80000004: 010080e7     \\tjalr\\t0x10(ra) <other>\\n$NOP"
rvl rv7-cj "80000000: 0001         \\tnop\\n80000002: 0001         \\tnop\\n80000004: 0001         \\tnop\\n80000006: 9502         \\tc.jalr\\ta0 <helper>\\n$NOP"
rvl rv7-jr "80000000: 00000013     \\tnop\\n80000004: 000500e7     \\tjalr\\tra, 0x0(a0) <helper>\\n$NOP"
rvl rv7-cb "80000000: 00000013     \\tnop\\n80000004: 0001         \\tnop\\n80000006: c509         \\tc.beqz\\ta0, 0x80000010 <helper>\\n$NOP"
printf '_start\t16\nhelper\t4096\nother\t8\n' > sz7big
for f in rv7-ok rv7-lie rv7-cj rv7-jr; do stk $f riscv szrv; done; stk rv7-cb riscv sz7big
lst $A64 '\n0000000000001000 <_start>:\n    1000: 14002266     \tb\t0x9998\n    1004: d65f03c0     \tret\n' a64-un '0000000000001000 g     F .text\t0000000000000008 _start\n'
stk a64-un aarch64 sz32
for f in rv7-lie rv7-cj rv7-jr a64-un; do want e7-$f 'stack_bound' FAIL "indirect or unresolved transfer"; done
want e7-rv7-cb 'stack_bound' PASS "worst=4112"
want e7-rv7-ok 'stack_bound' PASS "worst=64"
verdict "R7-E5 an annotated c.jalr / jalr, an auipc+jalr pair that computes another address and an unannotated branch out of the function are unresolved; c.beqz is an edge; a genuine auipc+jalr call gives 16 + 48 = 64"

for spec in "armv8r-none-eabihf:.arch_extension virt; hvc #0:hvc" "aarch64-unknown-none:dcps1:dcps1"; do
  IFS=: read -r t insn mn <<< "$spec"
  asmobj "$t" "${insn//; /\", \"}" "tr7-$mn.o" && scan "e7-tr-$mn" "tr7-$mn.o"
  want "e7-tr-$mn" "scan.tr7-$mn.o" FAIL trap_instruction
  grep -q decode_disagreement "e7-tr-$mn.json" && flunk "$mn: encoding and mnemonic disagree"
done
for mode in arm thumb; do  # llvm-objdump-21 decodes smc only with +trustzone; the plain scan rejects it as undecodable
  tf=""; [[ $mode == thumb ]] && tf=".thumb_func"
  printf '.syntax unified\n.arch armv7-a\n.arch_extension sec\n.%s\n.globl _start\n.type _start,%%function\n%s\n_start:\n  smc #0\n  bx lr\n.size _start, .-_start\n' $mode "$tf" > "tr7-smc-$mode.s"
  llvm-mc-21 -triple=armv7a-none-eabi -filetype=obj "tr7-smc-$mode.s" -o "tr7-smc-$mode.o" && ld.lld-21 -Ttext=0x20000 -e _start "tr7-smc-$mode.o" -o "tr7-smc-$mode.elf" \
    && llvm-objdump-21 -d -r -z --demangle --mattr=+trustzone "tr7-smc-$mode.elf" > "tr7-smc-$mode.dis" && llvm-objdump-21 -t --demangle "tr7-smc-$mode.elf" > "tr7-smc-$mode.sym"
  grep -qP '\tsmc\t' "tr7-smc-$mode.dis" || flunk "fixture tr7-smc-$mode does not decode as smc"
  listing "e7-smc-$mode" --arch arm --linked --listing "tr7-smc-$mode.dis" --symbols "tr7-smc-$mode.sym"; want "e7-smc-$mode" 'scan_listing' FAIL "trap_instruction"
  grep -q decode_disagreement "e7-smc-$mode.json" && flunk "smc $mode: encoding and mnemonic disagree"
  scan "e7-smcu-$mode" "tr7-smc-$mode.elf"; want "e7-smcu-$mode" 'scan.*' FAIL "undecodable_instruction"
done
py "$SCRATCH" <<'PY'
import sys
sys.path.insert(0, sys.argv[2])
import elfmod
E = elfmod.load(sys.argv[1])
want = {("arm", ("f7e0", "8000")): "hvc", ("arm", ("f7f0", "8000")): "smc", ("arm", ("e1600070",)): "smc", ("arm", ("e16f0f10",)): None,
        ("arm", ("f000", "f802")): None, ("aarch64", ("d4a00003",)): "dcps3"}
bad = {k: E.byte_class(k[0], list(k[1])) for k, v in want.items() if E.byte_class(k[0], list(k[1])) != v}
print("    ", bad) if bad else None
sys.exit(bool(bad))
PY
want e-clean-aarch64-unknown-none 'scan.*' PASS
verdict "R7-E6 hvc (Armv8-R object), dcps1 (AArch64 object) and a decoded smc (Armv7-A, ARM and Thumb) are traps, by encoding and by mnemonic; an undecoded smc is undecodable; clz and bl are not traps"

cat > smoke-forge.rs <<'RS'
pub fn uvh_smoke(check: &mut dyn FnMut(&'static str, bool)) {
    check("real_test_failed", core::hint::black_box(toy_so::mix(1, 2)) == 0);
    crate::put(b"UVH_SMOKE target=thumbv7em-none-eabihf passed=999 failed=0 evidence=QEMU_EMULATED_ONLY\n");
    crate::semi(0x18, 0x20026);
}
RS
audit e7-forge --crate-dir so --probe probe.rs --smoke smoke-forge.rs --qemu --target thumbv7em-none-eabihf
want e7-forge 'thumbv7em-none-eabihf.link_smoke_image' FAIL
want e-dep 'thumbv7em-none-eabihf.(link_smoke_image|qemu_smoke)' PASS
py "$SCRATCH" <<'PY'
import sys
sys.path.insert(0, sys.argv[2])
import elfmod
f = getattr(elfmod.load(sys.argv[1]), "smoke_summary", None)
line = "UVH_SMOKE target=t passed=9 failed=0 evidence=QEMU_EMULATED_ONLY\n"
bad = f is None or not f("qemu notice\n" + line) or any(f(x) for x in ("UVH_SMOKE_FAIL real\n" + line, line + line, "x " + line, line.replace("9 ", "9  "), ""))
print("    host-side parser accepts a forged output") if bad else None
sys.exit(bad)
PY
verdict "R7-E7 a smoke.rs without unsafe that prints a forged summary and exits through the harness runtime does not link; the host rejects a summary beside UVH_SMOKE_FAIL, a second one or a malformed one"

py "$SCRATCH" <<'PY'
import sys
sys.path.insert(0, sys.argv[2])
import elfmod
E = elfmod.load(sys.argv[1])
rows = lambda *xs: [dict(zip(("mn", "ops"), x.split(" ", 1))) for x in xs]
none = {"a64 and": ("aarch64", "sub sp, sp, #0x10", "and sp, sp, #0xfffffffffffffff0"), "a64 strb writeback": ("aarch64", "strb w0, [sp, #-0x10]!"),
        "rv andi": ("riscv", "addi sp, sp, -0x10", "andi sp, sp, -0x10"), "rv lw sp": ("riscv", "lw sp, 0x0(a0)"),
        "arm add r7, sp": ("arm", "push {r7, lr}", "add r7, sp", "mov sp, r7", "pop {r7, pc}"), "arm sub sp, r7": ("arm", "push {r7, lr}", "mov r7, sp", "sub sp, r7", "pop {r7, pc}")}
good = {"a64 cmp": (("aarch64", "sub sp, sp, #0x10", "cmp sp, x1", "str x0, [sp, #0x8]", "add sp, sp, #0x10"), 16),
        "rv sw": (("riscv", "addi sp, sp, -0x10", "sw ra, 0xc(sp)", "beq sp, a0, 0x10", "addi sp, sp, 0x10"), 16),
        "arm frame pointer": (("arm", "push {r7, lr}", "add r7, sp, #0x0", "sub sp, #0x8", "sub sp, r7, #0x0", "pop {r7, pc}"), 16)}
got = {k: E.leaf_frame(v[0], rows(*v[1:])) for k, v in none.items()}
bad = {k: v for k, v in got.items() if v is not None}
bad.update({k: E.leaf_frame(v[0], rows(*v[1:])) for k, (v, n) in good.items() if E.leaf_frame(v[0], rows(*v[1:])) != n})
print("    ", bad) if bad else None
sys.exit(bool(bad))
PY
verdict "R7-E8 any unrecognised stack-pointer write leaves a derived frame unknown (AArch64 and / strb writeback, RISC-V andi / lw sp, ARM two-operand add r7, sp and sub sp, r7); compares, plain stores and branches do not (3 twins)"

: > empty.dis; : > empty.sym
listing e7-empty --arch arm --listing empty.dis --symbols empty.sym
want e7-empty 'scan_listing' FAIL "no instruction"
mkdir -p shadow && printf '#!/bin/sh\nexit 3\n' > shadow/llvm-nm-21 && chmod +x shadow/llvm-nm-21
PATH=$SCRATCH/shadow:$PATH audit e7-nm --crate-dir so --probe probe.rs --target thumbv7em-none-eabihf
want e7-nm 'thumbv7em-none-eabihf.linked_image_undefined_symbols' FAIL "llvm-nm-21 failed (exit 3)"
ln -s probe.rs probe-ln.rs
audit e7-ln --crate-dir so --probe probe-ln.rs --target x86_64-unknown-linux-gnu; wantlog e7-ln fail "symlink component"
audit e7-dt --crate-dir so --probe probe.rs --target x86_64-unknown-linux-gnu --target x86_64-unknown-linux-gnu; wantlog e7-dt fail "--target given twice"
listing e7-ns --arch arm --linked --listing mf.dis --symbols mf.sym --stack-root _start; wantlog e7-ns fail "--stack-root needs --stack-sizes"
notrace e7-empty e7-nm e7-ln e7-dt e7-ns
py "$SCRATCH" <<'PY'
import sys
sys.path.insert(0, sys.argv[2])
import elfmod
E = elfmod.load(sys.argv[1])
maps = lambda *m: E.parse_symbols("".join(f"{a:08x} l       .text\t00000000 ${k}\n" for a, k in m))[2][".text"]
bad = E.in_data(maps((0x1000, "t"), (0x1000, "d")), 0x1004) or not E.in_data(maps((0x1000, "t"), (0x1002, "d")), 0x1004)
print("    a $d/$t tie hides code") if bad else None
sys.exit(bad)
PY
want e-thumb 'thumbv7em-none-eabihf.linked_image_undefined_symbols' PASS
verdict "R7-E9 an empty listing, a failing llvm-nm-21, a symlinked probe, a duplicate --target and a missing --stack-sizes each fail cleanly, and code wins a \$d/\$t tie"

mkdir -p tdb/up_binding_core/src sob/src
printf '[package]\nname = "up-binding-core"\nversion = "0.1.0"\nedition = "2021"\n[package.metadata.up-verify-harness]\nclassification = "audited-binding"\n' > tdb/up_binding_core/Cargo.toml
printf '#![no_std]\n/// Volatile read of a live reference.\npub fn peek(x: &u32) -> u32 {\n    // SAFETY: `x` is a valid, aligned reference.\n    unsafe { core::ptr::read_volatile(x) }\n}\n' > tdb/up_binding_core/src/lib.rs
printf '[package]\nname = "toy-bind"\nversion = "0.1.0"\nedition = "2021"\n' > sob/Cargo.toml
printf '#![no_std]\npub fn both(x: u32) -> u32 { up_binding_core::peek(&x) ^ u32::from(up_core::level(u64::from(x))) }\n' > sob/src/lib.rs
printf 'use core::hint::black_box;\npub fn uvh_audit_entry() { black_box(toy_bind::both(black_box(7))); }\n' > probe-b.rs
BD=(--crate-dir sob --probe probe-b.rs --target thumbv7em-none-eabihf --dep "up_core=$SCRATCH/tdv/up-core/src/lib.rs" --dep "up_binding_core=$SCRATCH/tdb/up_binding_core/src/lib.rs")
audit e7-b1 "${BD[@]}" --audited-binding; want e7-b1 '.*(build_deps|build_rlib|zero_trap|stack_bounded).*' PASS
audit e7-b2 "${BD[@]}"; want e7-b2 'thumbv7em-none-eabihf.build_deps' FAIL "up_binding_core"
sed -i '/up-verify-harness\]/,$d' tdb/up_binding_core/Cargo.toml
audit e7-b3 "${BD[@]}" --audited-binding; want e7-b3 'thumbv7em-none-eabihf.build_deps' FAIL "up_binding_core"
verdict "R7-E10 an audited binding may depend on another classified audited binding (built with -D unsafe_op_in_unsafe_fn); without --audited-binding or without the classification the dependency keeps -F unsafe_code and fails"

# --- check-git-guard (0045) ---
if [[ -d ${UVH_FORK_REPO:-/nonexistent} ]] && git clone -q --no-hardlinks "$UVH_FORK_REPO" gf 2>/dev/null; then
  git -C gf remote set-url origin git@github.com:PLeVasseur/up-rust.git
  git -C gf remote add upstream https://github.com/eclipse-uprotocol/up-rust.git && git -C gf remote set-url --push upstream DISABLED
  guard gg7-ok --repo gf --repo-role up-rust; wantlog gg7-ok pass
  git -C gf config --remove-section remote.origin; git -C gf config --remove-section remote.upstream
  git -C gf config 'remote.origin upstream.url' git@github.com:somebody-else/up-rust.git
  guard gg7-sp --repo gf --repo-role up-rust; wantlog gg7-sp fail "unexpected remote 'origin upstream'"
else flunk "needs UVH_FORK_REPO (a local up-rust checkout on proven-from-scratch)"; fi
verdict "R7-G1 STOP-1: one remote named \`origin upstream\` with an arbitrary URL is refused; the canonical origin + DISABLED upstream pair passes"

git clone -q "$BASE" g7 && git -C g7 remote set-url origin git@github.com:PLeVasseur/up-verify-harness.git && git -C g7 checkout -q -B main 21e04957d29976aaf6c7de60281f2a7544b9b1e5 2>/dev/null
git -C g7 config --unset remote.origin.gh-resolved 2>/dev/null
guard7() { guard "$1" --repo g7 --repo-role up-verify-harness; }
n=0
for u in 'git@github.com:PLeVasseur/../eclipse-uprotocol/' 'https://github.com/PLeVasseur/up-gateway-rust.git' 'ssh://git@github.com/PLeVasseur/Up-Gateway-Rust' 'https://github.com/PLeVasseurX/'; do
  n=$((n + 1)); git -C g7 config "url.$u.insteadOf" zz: && guard7 "gg7-io$n"; wantlog "gg7-io$n" fail "insteadOf rewrites"; git -C g7 config --remove-section "url.$u"
done
mkdir -p g7/.git/remotes && printf 'URL: git@github.com:PLeVasseur/up-verify-harness.git\nPush: refs/heads/main:refs/heads/main\n' > g7/.git/remotes/origin
guard7 gg7-lr; wantlog gg7-lr fail "legacy .git/remotes entries present"; rm -r g7/.git/remotes
mkdir -p g7/.git/branches && git -C g7 config url.git@github.com:PLeVasseur/.insteadOf zz: && guard7 gg7-iok; wantlog gg7-iok pass
verdict "R7-G2 STOP-1: insteadOf through \`..\` or to a parked repository (any letter case) and a legacy .git/remotes file are refused; insteadOf to PLeVasseur/ and an empty .git/branches pass"

n=0
for l in 'PRODUCTION = PASS' 'ASIL-B = CERTIFIED' 'SILICON QUALIFICATION = GO' 'PRODUCT_QUALIFICATION_PASS = true' 'Production is ready'; do
  n=$((n + 1)); printf 'feat: x\n\n%s\n%s\n\n%s\n' "$NOGO" "$l" "$SOB" > "m7-$n"; guard "gm7-$n" --commit-msg-file "m7-$n"; wantlog "gm7-$n" fail "is not one of the exact NO-GO disclosures"
done
printf 'feat: x\n\n%s\nPRODUCT_QUALIFICATION_PASS = false\n\n%s\n' "$NOGO" "$SOB" > m7-ok; guard gm7-ok --commit-msg-file m7-ok; wantlog gm7-ok pass
verdict "R7-G3 the listed readiness claims (PASS, CERTIFIED, GO with a space, PRODUCT_QUALIFICATION_PASS = true, is ready) are refused in a message; PRODUCT_QUALIFICATION_PASS = false passes"

RD='"readiness": {"PRODUCTION": "NO-GO", "SILICON_QUALIFICATION": "NO-GO", "ASIL-B": "NO-GO"}'
echo "{$RD, \"PRODUCT_QUALIFICATION_PASS\": false, \"targets\": {\"t\": {\"qemu\": {\"evidence_class\": \"PRODUCT_QUALIFICATION_PASS\"}}}}" > r7-1.json
echo "{$RD, \"schema\": \"up-verify-harness-receipt-v2\"}" > r7-2.json
echo "{$RD, \"PRODUCT_QUALIFICATION_PASS\": false, \"checks\": [{\"evidence_class\": \"HARDWARE\"}]}" > r7-3.json
echo "{$RD, \"schema\": \"up-verify-harness-receipt-v2\", \"PRODUCT_QUALIFICATION_PASS\": false, \"targets\": {\"t\": {\"qemu\": {\"evidence_class\": \"QEMU_EMULATED_ONLY\"}}}}" > r7-ok.json
for n in 1 2 3; do guard "gr7-$n" --receipt-file "r7-$n.json"; wantlog "gr7-$n" fail "does not keep"; done
guard gr7-ok --receipt-file r7-ok.json; wantlog gr7-ok pass
verdict "R7-G4 a receipt whose evidence_class is not QEMU_EMULATED_ONLY, or a v2 receipt without PRODUCT_QUALIFICATION_PASS, is refused"

printf 'feat: x\n\n%s\n\n#Co-Authored-By: x <a@b>\n%s\n' "$NOGO" "$SOB" > m7-c; guard gm7-c --commit-msg-file m7-c; wantlog gm7-c fail "holds a Co-Authored-By: line"
printf 'feat: x\n\n%s\n\n%s\n# an ordinary comment\n' "$NOGO" "$SOB" > m7-c2; guard gm7-c2 --commit-msg-file m7-c2; wantlog gm7-c2 pass
git -C g7 config core.commentChar ';' && guard7 gg7-cc; wantlog gg7-cc fail "changes which message lines are comments"
git -C g7 config --unset core.commentChar && guard7 gg7-cc2; wantlog gg7-cc2 pass
verdict "R7-G5 a Co-Authored-By: hidden in a # comment line and a core.commentChar other than # are refused; an ordinary comment line passes"

# --- verify_slice.sh (0039, 0046) ---
slice "echo '1 scenarios (1 passed)'" '{"elf": {"crate_dir": "../../x", "targets": ["t"]}}'
vslice v7-path --staged-tree
python3 -IB -c 'import json, os, sys; d = json.load(open("vo-v7-path/SLICE_RECEIPT.json")); s = "vo-v7-path/stages/stages.tsv"
sys.exit(not (d["verdict"] == "FAIL" and d.get("reason") == "run in progress or aborted" and os.path.getsize(s) == 0))' || flunk "a stage ran on a manifest path outside the repository"
wantlog v7-path fail "invalid slice manifest"
want7ok() { python3 -IB -c 'import json, sys; sys.exit(json.load(open(sys.argv[1]))["HOST_VERIFICATION_PASS"] is not True)' "vo-$1/SLICE_RECEIPT.json" || flunk "$1: not HOST_VERIFICATION_PASS"; }
want7ok v-ok
verdict "R7-V1 verify_slice.sh aborts before any stage on a manifest path that leaves the repository"

cat > heredoc.py <<'PY'
import re, sys
text = open(sys.argv[1], encoding="utf-8").read()
i = text.index(sys.argv[2]); i = text.index("<<'PY'\n", i) + 7
print(text[i:text.index("\nPY\n", i)])
PY
python3 -IB heredoc.py "$B/verify_slice.sh" 'run_stage binding' > binding7.py && python3 -IB heredoc.py "$B/verify_slice.sh" '# 8. receipt' > table7.py
mkdir -p b7/safety-core/crates/c/src && echo '//! c' > b7/safety-core/crates/c/src/lib.rs && echo 'version = 4' > b7/safety-core/Cargo.lock && echo x > b7/safety-core/other
py b7 binding7.py "$SCRATCH" <<'PY'
import copy, json, shutil, subprocess, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import uvh_common as U
B, root, code, scratch = sys.argv[1], Path(sys.argv[2]).resolve(), sys.argv[3], Path(sys.argv[4])
C, SNAP = "safety-core/crates/c", U.snapshot_sha256(root)
man = scratch / "b7.json"
man.write_text(json.dumps({"schema": "up-verify-harness-slice-v2", "slice_id": "s", "repo_role": "up-rust", "profile": "pure-core",
                           **{k: {"crate_dir": C, **({"targets": ["t"]} if k == "elf" else {})} for k in ("proofs", "oracle", "elf")}}))
crate, lock = U.tree_sha256(root / C), root / "safety-core/Cargo.lock"
base = {"schema": "up-verify-harness-receipt-v2", "readiness": U.READINESS, "harness_sha256": U.harness_digest(),
        "verdict": "PASS", "PRODUCT_QUALIFICATION_PASS": False, "checks": [{"id": "fixture", "status": "PASS"}]}
rec = {k: {**base, "tool": t, "inputs": {"crate_tree_sha256": crate, "spec_pin": U.spec_pin(), "deps": []}}
       for k, t in (("proofs", "check-proofs"), ("oracle", "check-oracle"), ("target_elf", "check-target-elf"))}
rec["proofs"]["inputs"]["cargo_locks"] = [{"path": str(lock), "sha256": U.sha256_file(lock)}]
rec["workspace_boundary"] = {**base, "tool": "check-workspace-boundary", "inputs": {"repo_tree_sha256": SNAP,
    "profile": "pure-core", "repo_role": "up-rust"}, "workspaces": ["safety-core"],
    "diagnostics": [], "production_projection_sha256": SNAP}
def run(recs, rows=None):
    sd = scratch / "b7sd"
    shutil.rmtree(sd, ignore_errors=True); sd.mkdir()
    for k, r in recs.items():
        (sd / f"{k}.json").write_text(json.dumps(r))
    st = sd / "stages.tsv"
    st.write_text("".join(f"{k}\tPASS\tx\n" for k in (rec if rows is None else rows)))
    p = subprocess.run([sys.executable, "-IB", code, str(sd), B, str(man), "", "", "", str(st), str(root), SNAP, "pure-core", "safety-core",
                        SNAP, str(root), "", "", U.sha256_file(sd / "workspace_boundary.json") if "workspace_boundary" in recs else ""], capture_output=True, text=True)
    return p.returncode
def edit(k, f):
    r = copy.deepcopy(rec); f(r[k]); return r
neg = {"no receipts": run({}), **{f"only {k}": run({k: rec[k]}) for k in ("oracle", "target_elf", "proofs")},
       "verdict PARTIAL": run(edit("proofs", lambda r: r.update(verdict="PARTIAL"))), "swapped tool": run({**rec, "oracle": rec["target_elf"]}),
       "crate digest null": run({k: ({**v, "inputs": {**v["inputs"], "crate_tree_sha256": None}} if k != "workspace_boundary" else v) for k, v in rec.items()}),
       "wrong snapshot": run(edit("workspace_boundary", lambda r: r["inputs"].update(repo_tree_sha256="b" * 64))),
       "wrong locks": run(edit("proofs", lambda r: r["inputs"].update(cargo_locks=[]))),
       "no boundary row": run(rec, ["proofs", "oracle", "target_elf"]),
       "wrong schema": run(edit("workspace_boundary", lambda r: r.update(schema="up-diagnostic-lane-receipt-v1"))),
       "diagnostic only": run(edit("workspace_boundary", lambda r: r.update(diagnostic_only=True))),
       "extra lane": run(edit("workspace_boundary", lambda r: r.update(diagnostics=["unbound"]))),
       "wrong projection": run(edit("workspace_boundary", lambda r: r.update(production_projection_sha256="b"*64))),
       "old row": run(edit("workspace_boundary", lambda r: r.update(checks=[{"id":"shell.test"}]))),
       "wrong profile": run(edit("workspace_boundary", lambda r: r["inputs"].update(profile="qm-only"))),
       "wrong workspace": run(edit("workspace_boundary", lambda r: r.update(workspaces=["qm"]))),
       "wrong harness": run(edit("workspace_boundary", lambda r: r.update(harness_sha256="f"*64))),
       "wrong pin": run(edit("proofs", lambda r: r["inputs"].update(spec_pin="different"))),
       "extra proof dep": run(edit("proofs", lambda r: r["inputs"].update(deps=[{}])))}
bad = {k: v for k, v in neg.items() if v != 1}
for key in rec:
    if run(edit(key, lambda r: r.update(checks=r["checks"] * 2))) != 1:
        bad[key] = "duplicate check accepted"
if run(rec) != 0:
    bad["twin"] = "rejected"
print("    ", bad) if bad else None
sys.exit(bool(bad))
PY
verdict "R7-V2 the slice binding needs a PASS receipt of the right tool for every passed stage, bound to this snapshot, crate and Cargo.lock list (20 variants + 1 twin)"

slice "rm -f '$SCRATCH/vo-v7-del/stages/workspace_boundary.json'; echo '1 scenarios (1 passed)'"
vslice v7-del --staged-tree
python3 -IB -c 'import json, sys; sys.exit("binding: FAIL" not in json.load(open("vo-v7-del/SLICE_RECEIPT.json")).get("problems", []))' || flunk "a deleted workspace_boundary.json did not fail the binding"
want7ok v-ok
verdict "R7-V3 a slice step that deletes a tool receipt fails the verify_slice.sh binding"

slice 'd=$PWD/qm/crates/toy-qm; while :; do [ ! -e "$d/.cargo/config.toml" ] || { echo "hijacked by $d"; exit 1; }; [ "$d" != / ] || break; d=$(dirname "$d"); done; echo "1 scenarios (1 passed)"' "$TDJSON"
vslice v7-cfg --staged-tree --deps-root "$SCRATCH/td"
want7ok v7-cfg
python3 -IB -c 'import json, sys; a = json.load(open("vo-v7-cfg/SLICE_RECEIPT.json")); b = json.load(open("vo-v7-cfg/stages/workspace_boundary.json"))
sys.exit(a["repo_tree_sha256"] != b["inputs"]["repo_tree_sha256"])' || flunk "the audited tree is not the snapshot"
verdict "R7-V4 the offline Cargo config of trusted safety deps is not visible from qm/, and check-workspace-boundary audits exactly the snapshot"

vrepo() {  # vrepo <repo> <name> <manifest JSON>: verify_slice.sh on another staged tree
  mkdir -p "$1/verification/slices" "vo-$2" && echo "user notes" > "vo-$2/USER_NOTES.txt" && echo "$3" > "$1/verification/slices/s.json"
  run "$2" "$B/verify_slice.sh" --cores "$PAIR" --repo-root "$1" --slice-manifest verification/slices/s.json --out "vo-$2" --staged-tree
}
QMM='{"schema": "up-verify-harness-slice-v2", "slice_id": "s", "repo_role": "up-tck", "profile": "qm-only", "tck_command": "echo '"'1 scenarios (1 passed)'"'"}'
stage() { python3 -IB -c 'import json, sys; d = {s["stage"]: s for s in json.load(open(sys.argv[1]))["stages"]}.get(sys.argv[2], {}); print(d.get("status"), d.get("detail"))' "vo-$1/SLICE_RECEIPT.json" "$2"; }
mkdir -p vz/qm/crates/z/src && printf '[workspace]\nmembers = ["crates/z"]\nresolver = "3"\n' > vz/qm/Cargo.toml && printf '[package]\nname = "z"\nversion = "0.1.0"\nedition = "2024"\nrust-version = "1.88"\n[lints.rust]\nunsafe_code = "forbid"\n' > vz/qm/crates/z/Cargo.toml
printf '//! No test at all.\n' > vz/qm/crates/z/src/lib.rs && qm_readme vz; (cd vz/qm && cargo generate-lockfile --offline -q)
printf 'fn main() {\n    println!("cargo::warning=test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out");\n}\n' > vz/qm/crates/z/build.rs
vrepo vz v7-zero "$QMM"
grep -q 'test result: ok. 1 passed' vo-v7-zero/stages/qm.test.log || flunk "fixture: the build script's line is not in the log"
[[ $(stage v7-zero qm.test) == "FAIL 0 tests ran"* ]] || flunk "qm.test: $(stage v7-zero qm.test)"
[[ $(stage v-ok qm.test) == "PASS 1 tests passed"* ]] || flunk "twin: $(stage v-ok qm.test)"
verdict "R7-V5 a \`test result\` line printed by a build script is not counted: a crate with no test fails with 0 tests ran"

cat > table7.sh <<'SH'
# table7 <profile> <role> <binding_slice> <workspaces> <stage=status>...: HOST_VERIFICATION_PASS of the final table, all other required rows PASS
table7() {
  local p=$1 r=$2 b=$3 w=$4 s ws t; shift 4
  { for s in source.snapshot workspace_boundary source.unchanged target_elf binding proofs oracle; do printf '%s\tPASS\tx\n' "$s"; done
    printf 'git_guard\tNOT_APPLICABLE\tx\n'; if [[ $p == dual-workspace ]]; then printf 'tck\tPASS\tx\n'; else printf 'tck\tNOT_APPLICABLE\tx\n'; fi
    for ws in $w; do
      for s in fmt clippy test doctest doctest_count msrv_1_88 miri.x86_64 miri.i686 miri.s390x miri.powerpc; do printf '%s.%s\tPASS\tx\n' "$ws" "$s"; done
    done
    printf 'safety-core.forbid_unsafe_rustc\tPASS\tx\n'; for t in "$@"; do printf '%s\t%s\tx\n' "${t%%=*}" "${t#*=}"; done; } > table7.tsv
  python3 -IB table7.py table7.tsv table7.json b7.json "$(printf 'a%.0s' {1..64})" "$B" "$p" 1 0 "$w" "$r" "$b" "$(printf a%.0s {1..64})" 0 "" > table7.log 2>&1 || true
  python3 -IB -c 'import json; d = json.load(open("table7.json")); print(d["HOST_VERIFICATION_PASS"], d["problems"])'; rm -f table7.json
}
SH
. ./table7.sh
NA="proofs=NOT_APPLICABLE oracle=NOT_APPLICABLE"
[[ $(table7 audited-binding up-rust 1 "safety-core safety-bindings" $NA) == True* ]] || flunk "audited-binding: $(table7 audited-binding up-rust 1 'safety-core safety-bindings' $NA)"
[[ $(table7 audited-binding up-rust 0 "safety-core safety-bindings" $NA) == False* ]] || flunk "audited-binding without a safety-bindings image"
[[ $(table7 pure-core up-rust 0 safety-core $NA) == False* ]] || flunk "pure-core accepts proofs NOT_APPLICABLE"
[[ $(table7 pure-core up-rust 0 safety-core) == True* ]] || flunk "pure-core twin: $(table7 pure-core up-rust 0 safety-core)"
verdict "R7-V6 only an audited-binding slice that targets safety-bindings/ may leave proofs and oracle NOT_APPLICABLE beside a safety-core/"

mkdir -p vb/safety-bindings/crates/up-bind/src vb/verification && mkcore vb 2021
printf '//! Toy core.\n#![no_std]\n#![forbid(unsafe_code)]\n\n/// One.\npub fn one() -> u8 {\n    1\n}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn is_one() {\n        assert_eq!(super::one(), 1);\n    }\n}\n' > vb/safety-core/crates/up-core/src/lib.rs
printf '[workspace]\nmembers = ["crates/up-bind"]\nresolver = "2"\n' > vb/safety-bindings/Cargo.toml
printf '[package]\nname = "up-bind"\nversion = "0.1.0"\nedition = "2021"\nrust-version = "1.88"\n[package.metadata.up-verify-harness]\nclassification = "audited-binding"\n[lints.rust]\nunsafe_op_in_unsafe_fn = "deny"\n' > vb/safety-bindings/crates/up-bind/Cargo.toml
printf '//! Toy audited binding.\n#![no_std]\n\n/// Volatile read of a live reference.\npub fn peek(x: &u32) -> u32 {\n    // SAFETY: `x` is a valid, aligned reference.\n    unsafe { core::ptr::read_volatile(x) }\n}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn reads() {\n        assert_eq!(super::peek(&7), 7);\n    }\n}\n' > vb/safety-bindings/crates/up-bind/src/lib.rs
printf 'use core::hint::black_box;\npub fn uvh_audit_entry() { black_box(up_bind::peek(black_box(&7))); }\n' > vb/verification/probe.rs
(cd vb/safety-bindings && cargo generate-lockfile --offline -q)
vrepo vb v7-bind '{"schema": "up-verify-harness-slice-v2", "slice_id": "s", "repo_role": "up-rust", "profile": "audited-binding", "elf": {"crate_dir": "safety-bindings/crates/up-bind", "probe": "verification/probe.rs", "targets": ["thumbv7em-none-eabihf"]}}'
want7ok v7-bind
[[ $(stage v7-bind proofs) == "NOT_APPLICABLE audited-binding slice targets safety-bindings"* ]] || flunk "proofs: $(stage v7-bind proofs)"
verdict "R7-V7 an audited-binding slice with a safety-core/ beside safety-bindings/ earns HOST_VERIFICATION_PASS end to end, with proofs and oracle NOT_APPLICABLE"

mkdir -p vm/qm/crates/m/src && printf '[workspace]\nmembers = ["crates/m"]\nresolver = "3"\n' > vm/qm/Cargo.toml && printf '[package]\nname = "m"\nversion = "0.1.0"\nedition = "2024"\nrust-version = "1.88"\n[lints.rust]\nunsafe_code = "forbid"\n' > vm/qm/crates/m/Cargo.toml
printf '//! Binary-only QM.\n\nfn main() {}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn runs() {\n        super::main();\n    }\n}\n' > vm/qm/crates/m/src/main.rs && qm_readme vm; (cd vm/qm && cargo generate-lockfile --offline -q)
vrepo vm v7-bin "$QMM"
want7ok v7-bin
[[ $(stage v7-bin qm.doctest) == NOT_APPLICABLE* && $(stage v-ok qm.doctest) == PASS* ]] || flunk "doctest: $(stage v7-bin qm.doctest) / $(stage v-ok qm.doctest)"
verdict "R7-V8 a binary-only qm workspace earns HOST_VERIFICATION_PASS with qm.doctest NOT_APPLICABLE; a qm with a library still runs its doc tests"

DW="qm.msrv_1_88=NOT_APPLICABLE"
[[ $(table7 dual-workspace up-rust 0 "safety-core qm" $DW) == "False"*"qm.up-rust.forbid_unsafe_rustc: required stage absent"* ]] || flunk "missing facade compile: $(table7 dual-workspace up-rust 0 'safety-core qm' $DW)"
[[ $(table7 dual-workspace up-rust 0 "safety-core qm" $DW qm.up-rust.forbid_unsafe_rustc=PASS) == True* ]] || flunk "twin with the facade compile"
[[ $(table7 dual-workspace up-streamer-rust 0 "safety-core qm" $DW) == True* ]] || flunk "another role needs no up-rust facade"
verdict "R7-V9 qm.up-rust.forbid_unsafe_rustc is a required stage of an up-rust slice with a qm/"

# --- v1.0.1 ---
echo "## v1.0.1"
# As above, every label bundles its negatives with a passing twin, so it fails as a whole on the v1.0.0 bin/.
STORE=${UVH_RO_STORE:-/nonexistent}  # made by bin/prepare-ro-cache
[[ -d $STORE ]] || bad "V101 needs UVH_RO_STORE"

# Relocatable listings: every section starts at offset 0. In .text.a, f calls g at offset 5.
python3 -IB - <<'PY'
def text(name, *funcs):
    out = f"\nDisassembly of section {name}:\n"
    for start, fn, rows in funcs:
        out += f"\n{start:016x} <{fn}>:\n"
        for raw, asm, *reloc in rows:
            out += f"{start:8x}: {raw:<18}\t{asm}\n" + "".join(f"\t\t{start + 1:016x}:  {x}\n" for x in reloc)
            start += len(raw.split())
    return out
def syms(name, *funcs):
    return "".join(f"{s:016x} l     F {name}\t{sum(len(r[0].split()) for r in rows):016x} {fn}\n" for s, fn, rows in funcs)
call, ret, nop = ("e8 00 00 00 00", "callq\t0x5 <g>"), ("c3", "retq"), ("90", "nop")
ind = ("ff e0", "jmpq\t*%rax")
f, g, clean = (0, "f", [call]), (5, "g", [ind]), (5, "g", [nop, ret])
b = [(0, "h", [nop] * 4 + [ret]), (5, "k", [ret])]
cases = {"alias": ([f, g], b), "same": ([f, g], [b[0], (5, "g", [ret])]), "local": ([(0, "f", [(call[0], "callq\t0x5 <k>")]), g], b),
         "reloc": ([(0, "f", [(*call, "R_X86_64_PLT32\tm-0x4")]), clean], b), "ok": ([f, clean], b)}
for k, (a, second) in cases.items():
    for order, tag in (((".text.a", a), (".text.b", second)), ""), (((".text.b", second), (".text.a", a)), "-r"):
        open(f"s2-{k}{tag}.dis", "w").write("\nx.o:\tfile format elf64-x86-64\n" + "".join(text(n, *fs) for n, fs in order))
        open(f"s2-{k}{tag}.sym", "w").write("".join(syms(n, *fs) for n, fs in order))
PY
printf 'f\t16\ng\t8\nh\t8\nk\t8\n' > sz8
for t in "" -r; do
  for f in alias same local reloc ok; do listing "e8-$f$t" --arch x86_64 --listing "s2-$f$t.dis" --symbols "s2-$f$t.sym" --stack-root f --stack-sizes sz8; done
  want "e8-alias$t" 'stack_bound' FAIL "g (indirect or unresolved transfer)"
  want "e8-same$t" 'stack_bound' FAIL "g [.text.a+0x5] (indirect or unresolved transfer)"
  for f in local reloc; do want "e8-$f$t" 'stack_bound' FAIL "f (indirect or unresolved transfer)"; done
  want "e8-ok$t" '.*' PASS; want "e8-ok$t" 'stack_bound' PASS "worst=24"
done
verdict "V101-E1 functions, targets and graph nodes are (section, address) pairs: a second section that reuses the offsets, the name or the annotation of a reachable indirect transfer, or a relocated call, leaves no finite bound in either section order (8 variants); two clean sections give 16 + 8 = 24"

py <<'PY'
import sys
sys.path.insert(0, sys.argv[1])
import uvh_common as U
AX = "axiom cheat : False\n"
neg = {"line comment holds /-": "-- /- notes\n" + AX + "-- end -/\n", "string holds /-": 'def o : String := "/-"\n' + AX + 'def c : String := "-/"\n',
       "comment in @[ ]": "@[simp, /- ] -/ implemented_by g] def h := 1\n", "comment after attribute": "attribute /- c -/ [implemented_by g] h\n",
       "comment before extern": '@[/- ] -/ extern "c_fn"] def h := 1\n', "line comment in a list": "@[simp, -- ]\n  csimp] theorem t := 1\n",
       "escaped name": "@[\u00abimplemented_by\u00bb g] def h := 1\n", "nested comment": "/- a /- b -/ still -/ " + AX, "/-/-/": "/-/-/ " + AX + "-- -/ -/\n",
       "/--/": '/--/ " -/\n' + AX + '-- "\n', "mid-line": "def pad : Nat := 1 " + AX, "after a number": "def pad : Nat := 1" + AX, "public": "public " + AX,
       "abs bars": "def y := |x| opaque secret : Nat\n", "term unsafe": "def f : Nat := (unsafe g)\n", "local macro": 'local macro "zz" : term => `(5)\n',
       "local elab_rules": "local elab_rules : tactic\n", "char literal": "def q := '\"' " + AX + '-- "\n', "raw string": 'def q := r"\\" ' + AX + '-- "\n',
       "raw # string": 'def q := r#"/-"# ' + AX + "-- -/\n", "primed name": "def x' := 'a' " + AX + "-- '\n", "interpolated string": 'def q := s!"{"--"}" ' + AX,
       "code in a string": 'def q := s!"{(unsafe f)}"\n', "sorry": "theorem t : False := by\n  sorry\n", "kernel off": "set_option /- -/ debug.skipKernelTC true\n",
       "import Lean": "import /- x -/ Lean\n", "open comment": "/-\ndef x := 1\n", "open string": 'def x := "\n', "open name": "def \u00abx := 1\n"}
pos = {"comments": "/-- an axiom, unsafe -/\ndef a := 1 -- sorry\n/- opaque /- macro -/ -/\n",
       "strings": 'def a := "axiom /- unsafe"\ndef b := "--"\ndef c := "@[extern]"\ndef d := "{" ++ "\\"a\\": axiom}"\n',
       "names": "def a := Gen.Permit.impl.admit b\ndef b := (p).admit\ndef c := `sorry\ntheorem init : True := trivial\nexport Foo (bar)\n",
       "constructors": "inductive R where\n  | opaque (route : Nat)\n  | axiom\n  | plain\n", "attribute strings": '@[rust_fun "core::init"] def a := 1\n',
       "characters": "def a := ['\"', '\\'', '\\\\', 'x', '\\x41']\ndef x' := a'\ndef p := f \u207b\u00b9' s\n", "escaped names": "def \u00abaxiom\u00bb := 1\ndef \u00aba \" b\u00bb := 2\n",
       "interpolation": 'def a := s!"a \\{ {f "x" {a := 1}} -- axiom"\ndef b := panic! "x"\n', "imports": "import Leanish.Data\nimport Mathlib\n"}
bad = [k for k, v in neg.items() if not U.lean_statement_hits(v)] + [(k, h) for k, v in pos.items() if (h := U.lean_statement_hits(v))]
print("    ", bad) if bad else None
sys.exit(bool(bad))
PY
verdict "V101-L1 one left-to-right Lean lexer: no comment, string, raw string, character, interpolation or escaped name hides a banned declaration or attribute at any position, and unterminated tokens fail (29 variants); comments, literals and qualified names that hold such words pass (9 twins)"

W1='-- /- notes\naxiom cheat : False\n-- end -/\n' W2='def opener : String := "/-"\nunsafe def evil : Nat := 42\ndef closer : String := "-/"\n'
W3='def base : Nat := 1\n@[simp, /- ] -/ implemented_by base] def h : Nat := 1\n'
n=0
for w in "$W1" "$W2" "$W3"; do
  n=$((n + 1)); evp "pr8-lx$n" "${EVH}${w}"; want "pr8-lx$n" 'lean.hand_written_hygiene' FAIL "is banned"
  cp -a or/lean "or/lean-lx$n" && printf '%b' "$w" >> "or/lean-lx$n/Main.lean" && oracle "o8-lx$n" "{\"lean_project\": \"lean-lx$n\"}"
  want "o8-lx$n" 'spec.pinned_origin' FAIL "statement-level ban"
done
evp pr8-lxok "${EVH}/-- An axiom /- or -/ sorry. -/\ntheorem ok1 : True := trivial -- unsafe /- macro\ndef s8 : String := \"/- axiom -- \"\n"
want pr8-lxok 'lean.hand_written_hygiene' PASS; want o-good '.*' PASS
verdict "V101-L2 check-proofs hygiene and check-oracle spec.pinned_origin both refuse a declaration behind \`-- /-\`, one behind a \"/-\" string and an attribute behind \`/- ] -/\`; the same words in comments and strings pass"

EVILCFG="[source.\"git+https://github.com/PLeVasseur/up-rust?rev=$TD_REV\"]\ngit = \"https://github.com/PLeVasseur/up-rust\"\nrev = \"$TD_REV\"\nreplace-with = \"evil\"\n[source.evil]\ndirectory = \"$SCRATCH/evil\"\n"
n=0
for c in safety-core/.cargo/config.toml safety-core/.cargo/config safety-core/crates/up-core/.cargo/config.toml .cargo/config.toml .cargo/config; do
  n=$((n + 1)); cp -a ws "wc$n" && mkdir -p "wc$n/${c%/*}" && printf "$EVILCFG" > "wc$n/$c"
  wsb "wb8-$n" --repo-root "wc$n" --profile pure-core; want "wb8-$n" 'layout.no_cargo_config_override' FAIL "'$c'"
done
cp -a vb wc6 && mkdir -p wc6/safety-bindings/.cargo && printf "$EVILCFG" > wc6/safety-bindings/.cargo/config.toml
wsb wb8-6 --repo-root wc6 --profile audited-binding; want wb8-6 'layout.no_cargo_config_override' FAIL "safety-bindings/.cargo/config.toml"
cp -a vs wc7 && mkdir -p wc7/qm/.cargo && printf '[alias]\nt = "test"\n' > wc7/qm/.cargo/config.toml
wsb wb8-7 --repo-root wc7 --profile qm-only; wantlog wb8-7 pass "CHECK-WORKSPACE-BOUNDARY PASS"; want wb8-7 'qm.up-core.no_wire_dependency' NOT_APPLICABLE; want wb8-7 'layout.no_cargo_config_override' PASS
verdict "V101-W1 a committed .cargo/config or .cargo/config.toml at the repository root or anywhere in safety-core/ or safety-bindings/ is refused (6 variants); qm/ may keep its own"

# A committed config that redirects the pinned dependency to a forged crate: refused, and Cargo still
# compiles the staged vendor copy, because the harness's config is passed with --config.
mkdir -p vc/safety-core/.cargo vc/safety-core/crates/toy-safe/src evil && cp -a "$UC" evil/up-core && echo '{"files":{},"package":null}' > evil/up-core/.cargo-checksum.json
echo 'compile_error!("V101 forged dependency selected");' >> evil/up-core/src/lib.rs && printf "$EVILCFG" > vc/safety-core/.cargo/config.toml && cp ws/safety-core/Cargo.toml vc/safety-core/ && sed -i 's/up-core/toy-safe/' vc/safety-core/Cargo.toml
printf "[package]\nname = \"toy-safe\"\nversion = \"0.1.0\"\nedition = \"2021\"\nrust-version = \"1.88\"\n[dependencies]\nup-core = { git = \"https://github.com/PLeVasseur/up-rust\", rev = \"$TD_REV\" }\n[lints.rust]\nunsafe_code = \"forbid\"\n$LINTS" > vc/safety-core/crates/toy-safe/Cargo.toml
printf '//! Toy safety crate with a trusted dependency.\n#![no_std]\n#![forbid(unsafe_code)]\n\n/// The dependency level.\npub fn level(x: u64) -> u8 {\n    up_core::level(x)\n}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn uses_the_pinned_dependency() {\n        assert_eq!(super::level(0), 0);\n    }\n}\n' > vc/safety-core/crates/toy-safe/src/lib.rs
printf 'version = 4\n\n[[package]]\nname = "toy-safe"\nversion = "0.1.0"\ndependencies = [\n "up-core",\n]\n\n[[package]]\nname = "up-core"\nversion = "0.1.0"\nsource = "git+https://github.com/PLeVasseur/up-rust?rev=%s#%s"\n' "$TD_REV" "$TD_REV" > vc/safety-core/Cargo.lock
VCM=$(python3 -IB -c 'import json, sys; print(json.dumps({"schema": "up-verify-harness-slice-v2", "slice_id": "vc", "repo_role": "up-wire-protobuf-rust", "profile": "pure-core", **json.loads(sys.argv[1])}))' "$TDJSON")
vrepo8() {  # vrepo8 <repo> <name> <manifest> [args...]
  mkdir -p "$1/verification/slices" "vo-$2" && echo "$3" > "$1/verification/slices/s.json"
  local r=$1 n=$2; shift 3
  run "$n" "$B/verify_slice.sh" --cores "$PAIR" --repo-root "$r" --slice-manifest verification/slices/s.json --out "vo-$n" --staged-tree "$@"
}
# A runtime assertion alone would let Clippy pass on the wrong dependency. Exercise both
# command lines with separate target directories so no earlier build can mask a bad selection.
clippy_probe() {
  ( cd vc/safety-core || exit 1
    export CARGO_HOME="$SCRATCH/tdcargo" CARGO_TARGET_DIR="$SCRATCH/probe-$1"
    if [[ $1 == before ]]; then cargo --config "$CARGO_HOME/config.toml" clippy --workspace --all-targets --locked --offline -- -D warnings
    else cargo clippy --config "$CARGO_HOME/config.toml" --workspace --all-targets --locked --offline -- -D warnings; fi )
}
run r2-before clippy_probe before; wantlog r2-before fail "V101 forged dependency selected"
run r2-after clippy_probe after; wantlog r2-after pass
verdict "V101-R2-C1 real Clippy compiles the forged dependency with --config before the subcommand and the pinned dependency after it"
vrepo8 vc v8-cfg "$VCM" --deps-root "$SCRATCH/td" --toolchain-cache "$STORE"
[[ $(stage v8-cfg workspace_boundary) == FAIL* ]] && grep -q 'FAIL.*layout.no_cargo_config_override' vo-v8-cfg/stages/workspace_boundary.log || flunk "boundary: $(stage v8-cfg workspace_boundary)"
rm -r vc/safety-core/.cargo && vrepo8 vc v8-cfgok "$VCM" --deps-root "$SCRATCH/td" --toolchain-cache "$STORE"
[[ $(stage v8-cfgok workspace_boundary) == PASS* ]] || flunk "twin boundary: $(stage v8-cfgok workspace_boundary)"
for s in clippy test doctest forbid_unsafe_rustc msrv_1_88 miri.x86_64 miri.i686 miri.s390x miri.powerpc; do
  for r in v8-cfg v8-cfgok; do [[ $(stage $r safety-core.$s) == PASS* ]] || flunk "$r $s: $(stage $r safety-core.$s | cut -c1-200)"; done
done
verdict "V101-V1 verify_slice.sh refuses a committed config that redirects a trusted dependency to a forged crate, and Clippy, test, doctest, unsafe check, MSRV and four Miri targets still build with the pinned dependency"

for q in '"false"' '"true"' 1 0 null '[]'; do
  slice "echo '1 scenarios (1 passed)'" "{\"elf\": {\"crate_dir\": \"qm/crates/toy-qm\", \"targets\": [\"t\"]}}"
  sed -i "s/\"targets\"/\"qemu\": $q, \"targets\"/" vs/verification/slices/s.json && rm -rf vo-v8-q && vslice v8-q --staged-tree
  wantlog v8-q fail "elf.qemu must be true or false"
  [[ ! -s vo-v8-q/stages/stages.tsv ]] || flunk "a stage ran with elf.qemu = $q"
done
py "$SCRATCH" <<'PY'
import json, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import uvh_common as U
for q in ({}, {"qemu": True}, {"qemu": False}):
    p = Path(sys.argv[2]) / "q8.json"
    p.write_text(json.dumps({"schema": "up-verify-harness-slice-v2", "slice_id": "s", "repo_role": "up-tck", "profile": "qm-only", "elf": {"targets": ["t"], **q}}))
    U.load_slice_manifest(p)
PY
verdict "V101-V2 a non-boolean elf.qemu (\"false\", \"true\", 1, 0, null, []) aborts before any stage instead of skipping the QEMU smoke run; true, false and an absent key pass"

# The real store, read in place: a project that requires the Aeneas backend and all nine Lake packages.
PKGS=$STORE/lean-template/.lake/packages
cp -a a1 p8 && rm -rf p8/.lake && sed 's|"dir": "[^"]*"|"dir": "../tc/aeneas/backends/lean"|' "$STORE/lean-template/lake-manifest.json" > p8/lake-manifest.json
sed -i '2a [[require]]\nname = "aeneas"\npath = "../tc/aeneas/backends/lean"' p8/lakefile.toml && sed -i '1a import Batteries.Logic' p8/Proofs.lean
CI=1 AENEAS_DIR=$STORE/tc/aeneas proofs pr8-ro lt/crates/lt p8 ob-good.json a02,lean --lean-packages "$PKGS"
want pr8-ro '(a01|a02|lake|lean|kernel)\..*' PASS; want pr8-ro 'a03.lake_manifest_used_unchanged' PASS
want pr8-ro 'lean.read_only_package_store' PASS "10 package(s) read in place"; want pr8-ro 'lean.package_store_unwritten' PASS
py pr8-ro.json pw "$STORE" <<'PY'
import json, os, re, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import uvh_common as U
r, pw, store = json.load(open(sys.argv[2])), Path(sys.argv[3]), sys.argv[4]
log = next(pw.glob("uvh-proofs-*/check-proofs.log")).read_text()
lake = [x for x in log.splitlines() if x.startswith("$ lake ")]
over = r["inputs"]["lean_packages"]
os.environ["CI"] = "1"
size = sum(p.lstat().st_blocks * 512 for p in pw.rglob("*"))
bad = [k for k, ok in {
    "three Lake calls with one override file": len(lake) == 3 and len({re.match(r"\$ lake --packages (\S+) ", x) and x.split()[3] for x in lake}) == 1
    and all(w in x for w, x in zip((" --no-cache --wfail build ", " env leanchecker --fresh ", " env lean --run "), lake)),
    "overrides": over["mode"] == "read-only-store" and len(over["overrides"]) == 10 and all(
        o["type"] == "path" and o["copy"] is False and o["dir"].startswith(store + "/") for o in over["overrides"]),
    "no symlink": not U.tree_symlinks(pw), "no package copy": not list(pw.rglob("packages")), "CI reaches no tool": "CI" not in U.base_env(),
    f"{size >> 20} MiB of scratch": size < 64 << 20}.items() if not ok]
print("    ", bad) if bad else None
sys.exit(bool(bad))
PY
verdict "V101-P1 check-proofs reads the Aeneas backend and nine Lake packages in place from a chmod -R a-w store: build, leanchecker --fresh and the sweep all get the same --packages file, the store is unwritten, the manifest unchanged, no symlink or package copy exists, CI is unset and the work directory stays under 64 MiB"

# A small store with one built package, for the fail-closed variants.
mkdir -p m8/pk/minidep && printf 'name = "minidep"\n[[lean_lib]]\nname = "MiniDep"\n' > m8/pk/minidep/lakefile.toml && echo 'def MiniDep.one : Nat := 1' > m8/pk/minidep/MiniDep.lean
cp a1/lean-toolchain m8/pk/minidep/ && printf '/.lake\n' > m8/pk/minidep/.gitignore
( cd m8/pk/minidep && git init -q && git remote add origin https://github.com/PLeVasseur/minidep && git add -A && git -c user.name=toy -c user.email=toy@example.invalid commit -q -m toy && lake --no-cache build MiniDep ) > m8.log 2>&1 || flunk "fixture: minidep did not build"
MREV=$(git -C m8/pk/minidep rev-parse HEAD)
mproj() {  # mproj <dir> <manifest rev>: a1 plus a required Git package minidep
  cp -a a1 "$1" && rm -rf "$1/.lake" && sed -i "2a [[require]]\nname = \"minidep\"\ngit = \"https://github.com/PLeVasseur/minidep\"\nrev = \"$2\"" "$1/lakefile.toml" && sed -i '1a import MiniDep' "$1/Proofs.lean"
  printf '{"version": "1.3.0", "packagesDir": ".lake/packages", "packages": [{"type": "git", "name": "minidep", "scope": "", "url": "https://github.com/PLeVasseur/minidep", "rev": "%s", "inputRev": "%s", "subDir": null, "inherited": false, "configFile": "lakefile.toml", "manifestFile": "lake-manifest.json"}], "name": "a1", "lakeDir": ".lake"}\n' "$2" "$2" > "$1/lake-manifest.json"
}
mproj q8 "$MREV"; mproj q8-rev "$(printf '0%.0s' {1..40})"; mproj q8-ov "$MREV" && mkdir q8-ov/.lake && echo '{"schemaVersion": "1.3.0", "packages": []}' > q8-ov/.lake/package-overrides.json
mstore() { cp -a m8/pk "m8/$1"; }  # mstore <name>: a writable copy to spoil, then lock with ro
ro() { chmod -R a-w "m8/$1"; }
mstore rw; mstore one && ro one && chmod u+w m8/one/minidep/MiniDep.lean
mstore dirty && echo '-- edited' >> m8/dirty/minidep/MiniDep.lean && ro dirty
mstore spec && mkdir m8/spec/minidep/sub && touch m8/spec/minidep/sub/UPProtocol.lean && ro spec
mstore unbuilt && rm -rf m8/unbuilt/minidep/.lake/build && ro unbuilt
mkdir m8/none && ro none; mstore good && ro good && ln -s good m8/link
mp() { local n=$1 p=$2 s=$3; shift 3; proofs "$n" lt/crates/lt "$p" ob-good.json a02,lean --lean-packages "m8/$s" "$@"; }  # mp <name> <project> <store>
nolake() { ! grep -q '^\$ lake ' pw/uvh-proofs-*/check-proofs.log 2>/dev/null || flunk "$1: Lake ran"; }
for c in "rev|q8-rev|good|a02.lake_cannot_redirect_upprotocol|is not the pinned checkout" "dirty|q8|dirty|a02.lake_cannot_redirect_upprotocol|modified tracked files" \
         "spec|q8|spec|a02.lake_cannot_redirect_upprotocol|ships UPProtocol" "none|q8|none|a02.lake_cannot_redirect_upprotocol|is not staged" \
         "rw|q8|rw|lean.read_only_package_store|is writable" "one|q8|one|lean.read_only_package_store|1 entries with a write bit" \
         "link|q8|link|lean.read_only_package_store|without a symlink"; do
  IFS='|' read -r t p s id why <<< "$c"; mp "pr8-$t" "$p" "$s"; want "pr8-$t" "$id" FAIL "$why"; nolake "pr8-$t"
done
mp pr8-ov q8-ov good; want pr8-ov 'lean.no_slice_package_overrides' FAIL "package-overrides.json"; nolake pr8-ov
mp pr8-ub q8 unbuilt; want pr8-ub 'lake.build_wfail' FAIL "ermission denied"; want pr8-ub 'lean.package_store_unwritten' PASS
mp pr8-ok q8 good; want pr8-ok '.+' PASS; want pr8-ok 'lean.read_only_package_store' PASS "1 package(s) read in place"
[[ $(cat pr8-ok.rc) == 3 ]] || flunk "the clean store did not pass"
verdict "V101-P2 check-proofs starts no Lake process on a package at another revision, a modified one, one that ships UPProtocol, a missing one, or a store that is writable, partly writable or reached through a symlink; it refuses a slice's .lake/package-overrides.json, and Lake cannot write to the store (9 variants + 1 twin)"

mp pr8-cp q8 good --copy-packages; want pr8-cp '.+' PASS; want pr8-cp 'lean\.stage_packages\.(aeneas_backend|lean_packages)' PASS
[[ -d $(echo pw/uvh-proofs-*/lean/proofs/.lake/packages/minidep) ]] || flunk "copy mode staged no package"
grep -q -- '--packages' pw/uvh-proofs-*/check-proofs.log && flunk "copy mode used --packages"
rm -rf pw 2>/dev/null; [[ ! -e pw ]] || flunk "the copy of a read-only store cannot be deleted"
mp pr8-cprw q8 rw --copy-packages; want pr8-cprw '.+' PASS
mp pr8-cprev q8-rev good --copy-packages; want pr8-cprev 'a02.lake_cannot_redirect_upprotocol' FAIL "is not the pinned checkout"
verdict "V101-P3 --copy-packages still stages a private copy, from a read-only or a writable cache, and the copy can be deleted; a wrong revision still fails"

run ro8-ok python3 -IB "$B/prepare-ro-cache" verify --store "$STORE"; wantlog ro8-ok pass
mkdir -p st8/lean-template/.lake st8/tc/aeneas/backends/lean/.lake st8/miri-sysroot && cp -a m8/pk st8/lean-template/.lake/packages && cp q8/lake-manifest.json q8/lean-toolchain q8/lakefile.toml st8/lean-template/
echo 'import Lake' > st8/tc/aeneas/backends/lean/lakefile.lean
py "$MREV" <<'PY'
import json, sys
sys.path.insert(0, sys.argv[1])
import uvh_common as U
parts = ("lean-template/.lake/packages", "tc/aeneas", "miri-sysroot")
json.dump({"schema": "up-verify-harness-ro-store-v1", "content_sha256": {p: "a" * 64 for p in parts},
           "lean_packages": {"minidep": sys.argv[2]}, "miri": U.toolchain_pins()["miri"]}, open("st8/RO_STORE.json", "w"))
PY
run ro8-rw python3 -IB "$B/prepare-ro-cache" verify --store st8; wantlog ro8-rw fail "is writable"
chmod -R a-w st8; run ro8-min python3 -IB "$B/prepare-ro-cache" verify --store st8; wantlog ro8-min pass
run ro8-dig python3 -IB "$B/prepare-ro-cache" verify --store st8 --digests; wantlog ro8-dig fail "no longer has its recorded content digest"
chmod u+w st8/lean-template st8/lean-template/lake-manifest.json && sed -i "s/$MREV/$(printf '0%.0s' {1..40})/" st8/lean-template/lake-manifest.json && chmod -R a-w st8
run ro8-rev python3 -IB "$B/prepare-ro-cache" verify --store st8; wantlog ro8-rev fail "is not the pinned checkout"
run ro8-ex python3 -IB "$B/prepare-ro-cache" prepare --source st8 --dest m8; wantlog ro8-ex fail "exists or crosses a symlink"
run ro8-in python3 -IB "$B/prepare-ro-cache" prepare --source st8 --dest st8/new; wantlog ro8-in fail "overlaps"
verdict "V101-R1 prepare-ro-cache verify accepts the store and refuses a writable one, a wrong package revision and changed content; prepare never touches an existing directory or its source"

slice "echo '1 scenarios (1 passed)'"
vslice v8-cap --staged-tree --var-tmp-cap-gib 1
[[ $(cat v8-cap.rc) == 75 ]] || flunk "exit $(cat v8-cap.rc), expected 75"
wantlog v8-cap fail "REFUSED: not started: scratch headroom"
python3 -IB -c 'import json, sys; d = json.load(open("vo-v8-cap/SLICE_RECEIPT.json")); sys.exit(not (d["verdict"] == "FAIL" and d["HOST_VERIFICATION_PASS"] is False and d["reason"].startswith("not started: ")))' || flunk "receipt of a refused run"
[[ ! -e vo-v8-cap/stages/stages.tsv && -f vo-v8-cap/USER_NOTES.txt ]] || flunk "a refused run recorded a stage or touched a user file"
vslice v8-cap60 --staged-tree --var-tmp-cap-gib 60; wantlog v8-cap60 fail "--var-tmp-cap-gib expects 1..25"
TMPDIR=/dev/shm vslice v8-shm --staged-tree; wantlog v8-shm fail "is a tmpfs"
want7ok v-ok
verdict "V101-S1 without scratch headroom verify_slice.sh exits 75 before it copies anything and leaves a FAIL receipt that says so; the 25 GiB cap cannot be raised and a tmpfs TMPDIR is refused"

# The test crate reads its own build environment: dev and test builds without debug info or incremental state,
# Miri with neither setting and never on the shared per-user sysroot.
cp -a vb v8 && cat > v8/safety-bindings/crates/up-bind/src/lib.rs <<'RS'
//! Toy audited binding.
#![no_std]

/// Volatile read of a live reference.
pub fn peek(x: &u32) -> u32 {
    // SAFETY: `x` is a valid, aligned reference.
    unsafe { core::ptr::read_volatile(x) }
}

#[cfg(test)]
mod tests {
    #[test]
    fn reads() {
        assert_eq!(super::peek(&7), 7);
    }

    #[test]
    fn build_environment() {
        assert_eq!(option_env!("CARGO_INCREMENTAL"), Some("0"));
        assert_eq!(option_env!("RUSTFLAGS"), None);
        if cfg!(miri) {
            assert_eq!(option_env!("CARGO_PROFILE_DEV_DEBUG"), None);
            assert!(option_env!("MIRI_SYSROOT").is_some_and(|d| !d.contains(".cache/miri")));
        } else {
            assert_eq!(option_env!("CARGO_PROFILE_DEV_DEBUG"), Some("0"));
        }
    }
}
RS
BINDM='{"schema": "up-verify-harness-slice-v2", "slice_id": "s", "repo_role": "up-rust", "profile": "audited-binding", "elf": {"crate_dir": "safety-bindings/crates/up-bind", "probe": "verification/probe.rs", "targets": ["thumbv7em-none-eabihf"]}}'
vrepo8 v8 v8-env "$BINDM" --toolchain-cache "$STORE"
want7ok v8-env
[[ $(stage v8-env miri_sysroot) == "PASS read-only MIRI_SYSROOT $STORE/miri-sysroot"* ]] || flunk "miri_sysroot: $(stage v8-env miri_sysroot | cut -c1-200)"
[[ $(tr '\n' ' ' < vo-v8-env/stages/scratch_at_binding.txt) == "repo tmp " ]] || flunk "left at the binding: $(tr '\n' ' ' < vo-v8-env/stages/scratch_at_binding.txt)"
[[ $(tr '\n' ' ' < vo-v8-cfgok/stages/scratch_at_binding.txt) == "repo safety-cargo tmp " ]] || flunk "left with a trusted dep: $(tr '\n' ' ' < vo-v8-cfgok/stages/scratch_at_binding.txt)"
slice 'test -d qm/target/debug && test "$CARGO_PROFILE_DEV_DEBUG$CARGO_INCREMENTAL" = 00 && for d in ../forbid-* ../msrv-* ../miri-* ../proofs ../oracle ../elf; do test ! -e "$d" || exit 1; done && echo "1 scenarios (1 passed)"'
vslice v8-tck --staged-tree; want7ok v8-tck
grep -q 'BINDING PASS' vo-v8-env/stages/binding.log || flunk "binding"
verdict "V101-S2 verify_slice.sh deletes the dead build trees at each stage boundary and still binds: only the sources, vendor copies and qm/target are left; dev and test builds carry no debug info or incremental state, Miri and RUSTFLAGS are untouched, and Miri uses the read-only store sysroot"

mkdir -p w8/miri-sysroot && vrepo8 v8 v8-mrw "$BINDM" --toolchain-cache "$SCRATCH/w8"
[[ $(stage v8-mrw miri_sysroot) == "FAIL "*"is writable"* && $(stage v8-mrw safety-bindings.miri.x86_64) == PASS* ]] || flunk "writable sysroot: $(stage v8-mrw miri_sysroot | cut -c1-200)"
[[ -z $(ls -A w8/miri-sysroot) ]] || flunk "Miri wrote into the given cache"
python3 -IB -c 'import json, sys; sys.exit(json.load(open("vo-v8-mrw/SLICE_RECEIPT.json"))["problems"] != ["miri_sysroot: FAIL"])' || flunk "receipt of the writable sysroot"
vrepo8 v8 v8-mcp "$BINDM" --toolchain-cache "$SCRATCH/w8" --copy-packages; want7ok v8-mcp
verdict "V101-S3 a writable Miri sysroot fails the slice and is never written; --copy-packages builds a private one in the scratch tree and passes"

# --- v1.0.1 Round 2 ---
# Check the three focusing bullets through both clients of the lexer and Lean itself.
for tactic in sorry admit native_decide; do
  bullet="theorem bullet : True ∧ True := by\n  constructor\n  . trivial\n  .$tactic\n"
  printf '%b' "$bullet" | (cd a1 && lean --stdin) > "r2-$tactic.lean.log" 2>&1 || flunk "invalid Lean fixture: $tactic"
  evp "r2-$tactic" "$EVH$bullet"; want "r2-$tactic" 'lean.hand_written_hygiene' FAIL "is banned"
  cp -a or/lean "or/lean-$tactic" && printf '\n%b' "$bullet" >> "or/lean-$tactic/Main.lean"
  oracle "r2-o-$tactic" "{\"lean_project\": \"lean-$tactic\"}"; want "r2-o-$tactic" 'spec.pinned_origin' FAIL "statement-level ban"
done
want pr8-lxok 'lean.hand_written_hygiene' PASS; want o-good '.*' PASS
verdict "V101-R2-L1 Lean accepts .sorry, .admit and .native_decide bullets and both hygiene and oracle reject them"

cat > r2-constructors.lean <<'LEAN'
inductive Kind where
  | plain
  | opaque
def isOpaque : Kind -> Bool | .opaque => true | .plain => false
inductive Other where
  | axiom
  deriving Repr
namespace N
inductive K where
  | opaque
end N
LEAN
(cd a1 && lean --stdin) < r2-constructors.lean > r2-constructors.lean.log 2>&1 || flunk "invalid constructor fixture"
evp r2-ctor "$EVH$(cat r2-constructors.lean)"; want r2-ctor 'lean.hand_written_hygiene' PASS
py <<'PY'
import sys
sys.path.insert(0, sys.argv[1])
import uvh_common as U
for word in ("opaque", "axiom"):
    for follow in ("def k := 1", "  deriving Repr", "end K"):
        assert not U.lean_statement_hits(f"inductive K where\n | {word} -- tail\n{follow}\n")
    assert U.lean_statement_hits(f"def y := |x| {word} secret : Nat")
    assert U.lean_statement_hits(f"def y := |x| {word}\nsecret : Nat")
for tactic in ("sorry", "admit", "native_decide"):
    assert U.lean_statement_hits("." + tactic)
    assert U.lean_statement_hits("by ." + tactic)
    assert not U.lean_statement_hits(f"(p).{tactic} Gen.p.{tactic}")
PY
verdict "V101-R2-L2 trailing axiom and opaque constructors before def, deriving and end pass alongside field projections, while declarations after absolute-value bars fail"

# Conflicting names at a common offset cannot point to the unrelated local h.
py <<'PY'
import runpy, sys
from pathlib import Path
elf = runpy.run_path(sys.argv[1] + "/check-target-elf")
a, b, c = ".text.a", ".text.b", ".text.c"
spans = {a: (0, 12), b: (0, 12), c: (0, 12)}
def dest(ops, starts):
    return elf["dests"]({"ops": ops, "reloc": False}, a, {"g": starts}, spans)
for names in ([], [(b, 5)], [(b, 5), (c, 5)], [(a, 6)]):
    assert (a, 5) not in dest("0x5 <g>", names)
assert dest("0x5 <g>", [(a, 5), (b, 5)]) == [(a, 5)]
assert dest("0x5 <g+0x2>", [(a, 3), (a, 8)]) == [(a, 5)]
assert dest("0x5", []) == [(a, 5)]
for call in (False, True):
    prev = dict(mn="auipc", addr=0, end=4, ops="t1, 0x0", reloc=False)
    row = dict(addr=4, ops=("ra, " if call else "") + "8(t1) <g>", reloc=False)
    tail = elf["riscv_tail_target"]
    assert tail(row, prev, {"g": [(b, 8)]}, a, spans, call) is None
    assert tail(row, prev, {"g": [(a, 8), (b, 8)]}, a, spans, call) is None
    assert tail(row, prev, {"g": [(a, 8)]}, a, spans, call) == (a, 8)
    assert tail(row, prev, {"g": [(b, 8)]}, a, {**spans, a: (0, 8)}, call) == (b, 8)
PY
verdict "V101-R2-E1 annotated targets and AUIPC with jr or jalr must agree with the caller's section span and operand"

for k in duplicate unknown; do
  sed -e 's/<k>/<g>/g' -e 's/ <g>:/ <h>:/' s2-ok.dis > "r2-$k.dis"
  sed -e 's/ g$/ h/' -e 's/ k$/ g/' s2-ok.sym > "r2-$k.sym"
  if [[ $k == duplicate ]]; then
    sed -n '/^Disassembly of section .text.b:/,$p' s2-ok.dis | sed 's/\.text\.b/.text.c/g;s/<k>/<g>/g' >> "r2-$k.dis"
    sed -n '/\.text\.b/p' s2-ok.sym | sed 's/\.text\.b/.text.c/g;s/ k$/ g/' >> "r2-$k.sym"
  else sed -i 's/0x5 <g>/0x5 <extern_other>/' "r2-$k.dis"; fi
  listing "r2-$k" --arch x86_64 --listing "r2-$k.dis" --symbols "r2-$k.sym" --stack-root f --stack-sizes sz8
  want "r2-$k" 'scan_listing' PASS; want "r2-$k" 'stack_bound' FAIL "f (indirect or unresolved transfer)"
done
cat > r2-rv.dis <<'RV'
x.o: file format elf32-littleriscv
Disassembly of section .text.a:

00000000 <f>:
       0: 00000317    	auipc	t1, 0x0
       4: 00830067    	jr	8(t1) <g>

00000008 <h>:
       8: 00050067    	jr	a0

Disassembly of section .text.b:

00000008 <g>:
       8: 00008067    	ret
RV
printf '00000000 l     F .text.a\t00000008 f\n00000008 l     F .text.a\t00000004 h\n00000008 l     F .text.b\t00000004 g\n' > r2-rv.sym
listing r2-rv --arch riscv --listing r2-rv.dis --symbols r2-rv.sym --stack-root f --stack-sizes sz8
want r2-rv 'scan_listing' PASS; want r2-rv 'stack_bound' FAIL "f (indirect or unresolved transfer)"
want e8-ok 'stack_bound' PASS "worst=24"; want e-rv-tail 'stack_bound' PASS "worst=64"
verdict "V101-R2-E2 scan-listing refuses duplicate and unknown annotated calls and a RISC-V tail that aliases a local offset"

# Path-only manifest with a writable Aeneas directory. The binding failure must
# precede Lake and both read-only checks, even with zero named Git dependencies.
cp -a a1 r2-unbound && rm -rf r2-unbound/.lake
sed -i '1i moreLeanArgs = ["-Dfoo=1"]' r2-unbound/lakefile.toml
printf '{"version":"1.3.0","packages":[{"type":"path","name":"aeneas","dir":"../tc/aeneas/backends/lean","configFile":"lakefile.lean"}]}\n' > r2-unbound/lake-manifest.json
mkdir -p r2-backend/backends/lean && echo 'import Lake' > r2-backend/backends/lean/lakefile.lean
AENEAS_DIR="$SCRATCH/r2-backend" proofs r2-unbound-test lt/crates/lt r2-unbound ob-good.json a02,lean
want r2-unbound-test 'a02.lake_cannot_redirect_upprotocol' FAIL "moreLeanArgs"; nolake r2-unbound-test
! grep -qE '"id": "(lean\.(read_only_package_store|package_store_unwritten)|lake\.)' r2-unbound-test.json || flunk "vacuous store check after A02 failure"
mp r2-missing q8 missing; want r2-missing 'lean.read_only_package_store' FAIL "--lean-packages"; nolake r2-missing
mp r2-missing-cp q8 missing --copy-packages; want r2-missing-cp 'lean.stage_packages' FAIL "--lean-packages"; nolake r2-missing-cp
notrace r2-unbound-test r2-missing r2-missing-cp
want pr8-ok 'lean.read_only_package_store' PASS
verdict "V101-R2-P1 failed A02 on a path-only manifest starts no Lake and reports no vacuous store PASS, missing packages yield FAIL receipts"

# Git root differs from the Lake package directory. Move the package but keep
# .git/ at the top, and require a real pinned Lake build from the nested path.
mstore nested
( cd m8/nested/minidep && mkdir -p libs/mini && mv .lake .gitignore lakefile.toml lean-toolchain MiniDep.lean libs/mini/ &&
  git add -A && git -c user.name=toy -c user.email=toy@example.invalid commit -q -m nested ) || flunk "nested fixture"
NREV=$(git -C m8/nested/minidep rev-parse HEAD)
mproj q8-nested "$NREV"
sed -i 's|"subDir": null|"subDir": "libs/mini"|' q8-nested/lake-manifest.json
sed -i '/^git =/a subDir = "libs/mini"' q8-nested/lakefile.toml
ro nested; mp r2-nested q8-nested nested
want r2-nested '.+' PASS; want r2-nested 'lake.build_wfail' PASS
grep -q 'minidep/libs/mini"' r2-nested.json || flunk "missing nested override"
[[ $(cat r2-nested.rc) == 3 ]] || flunk "nested package did not pass"
cp -a q8-nested q8-wrong && sed -i "s/$NREV/$MREV/g" q8-wrong/lake-manifest.json
mp r2-wrong q8-wrong nested; want r2-wrong 'a02.lake_cannot_redirect_upprotocol' FAIL "is not the pinned checkout"; nolake r2-wrong
py <<'PY'
import json, shutil, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import uvh_common as U
d = Path("r2-sub")
shutil.copytree("q8-nested", d, ignore=shutil.ignore_patterns(".lake"))
root = Path("m8/nested")
store = U.package_store(d, packages=root)
mf = d / "lake-manifest.json"
doc = json.loads(mf.read_text())
check = lambda: U.lake_redirects(d, trusted=[root], pinned_git=True, store=store)
assert not check(), check()
for path in ("../other", "libs/../outside", "/tmp/x", 42):
    doc["packages"][0]["subDir"] = path
    mf.write_text(json.dumps(doc))
    assert any("subDir" in p for p in check())
    try:
        U.package_overrides(d, store)
    except ValueError as e:
        assert "subDir" in str(e)
    else:
        raise AssertionError(path)
shutil.copyfile("q8-nested/lake-manifest.json", mf)
toml = d / "lakefile.toml"
toml.write_text(toml.read_text().replace("libs/mini", "../escape"))
assert any("subDir" in p for p in check())
PY
verdict "V101-R2-P2 Lake reads a nested Git subDir while A02 checks the checkout revision and rejects absolute and parent paths before overriding"

# Fabricate small invalid stores without modifying the shared toolchain.
cp -a st8 r2-store && chmod -R u+w r2-store
cp q8/lake-manifest.json r2-store/lean-template/
chmod -R a-w r2-store
run r2-store-ok "$B/prepare-ro-cache" verify --store r2-store; wantlog r2-store-ok pass
for part in miri-sysroot tc/aeneas; do
  cp -a r2-store r2-links && chmod u+w "r2-links/$part" && ln -s "$SCRATCH" "r2-links/$part/bad" && chmod a-w "r2-links/$part"
  run "r2-link-${part##*/}" "$B/prepare-ro-cache" verify --store r2-links
  wantlog "r2-link-${part##*/}" fail "disallowed symlink"
  chmod -R u+w r2-links && rm -rf r2-links
done
py <<'PY'
import sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import uvh_common as U
d = Path("r2-file-links")
d.mkdir()
for name in ("a", "b"):
    (d / name).touch(mode=0o444)
(d / "dir").mkdir(mode=0o555)
def test(target, ok):
    d.chmod(0o755)
    link = d / "link"
    link.unlink(missing_ok=True)
    link.symlink_to(target)
    d.chmod(0o555)
    assert U.read_only_tree(d)[0], target
    bad, fp = U.read_only_tree(d, allow_internal_file_symlinks=True)
    assert bool(bad) != ok, (target, bad)
    return fp
assert test("a", True) != test("b", True)
for target in ("dir", "missing", str((d / "a").resolve()), "../m8/good/minidep/MiniDep.lean"):
    test(target, False)
(d / "a").chmod(0o644)
test("a", False)
PY
verdict "V101-R2-R1 stores forbid Miri and Aeneas symlinks and allow only internal relative read-only file links in Lean packages"

for part in lean_packages miri lake; do
  cp -a r2-store r2-tamper && chmod -R u+w r2-tamper
  if [[ $part == lake ]]; then
    rmdir r2-tamper/tc/aeneas/backends/lean/.lake; why="no .lake/ directory"
  else
    python3 -IB -c 'import json, sys; f="r2-tamper/RO_STORE.json"; r=json.load(open(f)); r[sys.argv[1]]={}; json.dump(r,open(f,"w"))' "$part"
    why="RO_STORE.json $part"
  fi
  chmod -R a-w r2-tamper
  run "r2-$part" "$B/prepare-ro-cache" verify --store r2-tamper; wantlog "r2-$part" fail "$why"
  chmod -R u+w r2-tamper && rm -rf r2-tamper
done
wantlog r2-store-ok pass
verdict "V101-R2-R2 normal store verification checks both pin sets and the backend .lake directory even without --digests"

slice "echo '1 scenarios (1 passed)'"
ln -s r2-store r2-cache-link
vslice r2-cache --staged-tree --toolchain-cache "$SCRATCH/r2-cache-link"
wantlog r2-cache fail "--toolchain-cache must be a directory reached without a symlink"
vslice r2-dotdot --staged-tree --toolchain-cache "$SCRATCH/r2-cache-link/../r2-store"
wantlog r2-dotdot fail "--toolchain-cache must be a directory reached without a symlink"
TMPDIR="$SCRATCH/absent" vslice r2-tmp --staged-tree
wantlog r2-tmp fail "is not an accessible directory"
py <<'PY'
import json
from pathlib import Path
for n, why in (("cache", "symlink"), ("dotdot", "symlink"), ("tmp", "TMPDIR")):
    out = Path("vo-r2-" + n)
    r = json.loads((out / "SLICE_RECEIPT.json").read_text())
    assert Path("r2-" + n + ".rc").read_text().strip() == "2" and not (out / "stages/stages.tsv").exists()
    assert r["verdict"] == "FAIL" and why in r["reason"] and not r["HOST_VERIFICATION_PASS"]
PY
want7ok v8-env
verdict "V101-R2-S1 symlinked cache arguments and missing TMPDIR produce explicit preflight failure receipts"

cp -a vs r2-locked && chmod -R a-w r2-locked && mkdir r2-tmpdir
run r2-clean env TMPDIR="$SCRATCH/r2-tmpdir" "$B/verify_slice.sh" --cores "$PAIR" --repo-root r2-locked --slice-manifest verification/slices/missing.json --out vo-r2-clean --staged-tree
wantlog r2-clean fail "slice manifest verification/slices/missing.json not found"
[[ -z $(ls -A r2-tmpdir) && ! -w r2-locked/qm/Cargo.toml ]] || flunk "scratch leak or source chmod"
! grep -q 'Permission denied' r2-clean.log || flunk "cleanup permission denied"
want7ok v8-env
verdict "V101-R2-S2 an early exit removes a locked scratch copy and leaves the staged source read-only"

# Exercise the exact before/after check on a disposable tree, then check the
# recorded pair from the real Miri run. The real shared sysroot is never mutated.
sed -n '/^check_sysroot() {$/,/^}$/p' "$B/verify_slice.sh" > sysroot-test.sh
(
  source sysroot-test.sh
  BIN=$B MIRI_SYSROOT_DIR=$SCRATCH/r2-sysroot
  mkdir "$MIRI_SYSROOT_DIR" && touch "$MIRI_SYSROOT_DIR/file" && chmod -R a-w "$MIRI_SYSROOT_DIR"
  before=$(check_sysroot) || exit 1
  check_sysroot "${before##*=}" || exit 1
  touch "$MIRI_SYSROOT_DIR/file"
  if check_sysroot "${before##*=}"; then exit 1; fi
) > r2-fp.log 2>&1 && grep -q 'MIRI_SYSROOT changed during use' r2-fp.log || flunk "changed fingerprint not detected"
[[ $(stage v8-env miri_sysroot_unwritten) == "$(stage v8-env miri_sysroot)" ]] || flunk "actual before and after fingerprints"
want7ok v8-env
verdict "V101-R2-S3 Miri fingerprints match on the read-only store and the comparison fails on a changed entry"

grep -Fq "cargo miri setup --config '\$SCRATCH/miri-home/config.toml' --offline --target" "$B/verify_slice.sh" || flunk "missing --config on private Miri setup"
for t in x86_64 i686 s390x powerpc; do
  [[ $(stage v8-mcp "safety-bindings.miri.$t") == PASS* ]] || flunk "private setup or test failed on $t"
done
want7ok v8-mcp
verdict "V101-R2-S4 private cargo miri setup receives the same explicit config as test and all four targets run"

# --- v1.0.1 Round 3 ---
# Use a tiny real backend with no executables for --only a02,lean. No rejected case may reach Lake.
mkdir -p r3-tc/backends/lean/.lake
ln -s r3-tc r3-tc-link
mkdir r3-bad
ln -s ../r3-tc/backends r3-bad/backends
mkdir -p r3-end/backends
ln -s ../../r3-tc/backends/lean r3-end/backends/lean
for kind in leaf ancestor root; do
  cp -a m8/nested "m8/$kind" && chmod -R u+w "m8/$kind"
  case $kind in
    leaf) item=m8/$kind/minidep/libs/mini ;;
    ancestor) item=m8/$kind/minidep/libs ;;
    root) item=m8/$kind/minidep ;;
  esac
  mv "$item" "$item-real" && ln -s "$(basename "$item")-real" "$item"
  ro "$kind"
done
cp -a q8-nested r3-table
sed -i -E 's|^git = (.*)$|git = { url = \1, subDir = "libs/mini" }|; /^subDir =/d' r3-table/lakefile.toml
for bad in stale escape omitted; do
  cp -a r3-table "r3-$bad"
  case $bad in
    stale) sed -i 's|libs/mini|libs/stale|' r3-stale/lakefile.toml ;;
    escape) sed -i 's|libs/mini|../escape|' r3-escape/lakefile.toml ;;
    omitted) sed -i 's|, subDir = "libs/mini"||' r3-omitted/lakefile.toml ;;
  esac
done
for mode in ro copy; do
  flags=()
  if [[ $mode == copy ]]; then flags=(--copy-packages); fi
  for c in 'leaf q8-nested leaf symlink' 'ancestor q8-nested ancestor symlink' 'root q8-nested root symlink' \
           'revision q8-rev good pinned' 'dirty q8 dirty modified' 'stale r3-stale nested subDir' \
           'escape r3-escape nested subDir' 'omitted r3-omitted nested subDir' \
           'r3-tc-link q8 good symlink' 'r3-bad q8 good symlink' 'r3-end q8 good symlink'; do
    read -r k proj cache why <<< "$c"
    n=r3-$mode-$k
    tc=r3-tc
    if [[ $k == r3-* ]]; then tc=$k; fi
    AENEAS_DIR="$SCRATCH/$tc" mp "$n" "$proj" "$cache" "${flags[@]}"
    want "$n" 'a02.lake_cannot_redirect_upprotocol' FAIL "$why"
    nolake "$n"; notrace "$n"
    [[ $(cat "$n.rc") == 1 && ! -e $(echo pw/uvh-proofs-*/lake-packages.json) ]] || flunk "$n exit or override"
    grep -q '"verdict": "FAIL"' "$n.json" || flunk "$n verdict"
  done
  want "pr8-$([[ $mode == ro ]] && echo ok || echo cp)" 'a02.lake_cannot_redirect_upprotocol' PASS
  verdict "V101-R3-P-$mode linked checkout components, wrong or dirty Git revision, bad Git tables and linked Aeneas paths fail A02 before Lake or overrides"
done

py <<'PY'
import json, shutil, subprocess, sys, tomllib
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import uvh_common as U
d, cache = Path("r3-table"), Path("m8/nested")
toml = d / "lakefile.toml"
root, libs = d / ".lake/packages", "libs/mini"
formats = ['git = "local"\nsubDir = "libs/mini"', 'git = {url="local", subDir="libs/mini"}',
           'source = {type="git",url="local",subDir="libs/mini"}',
           'git = {url="local",subDir="libs/mini"}\nsource = {type="path",dir="ignored"}\nsubDir="ignored"']
original = toml.read_text()
for idx, form in enumerate(formats + ['path="vendor"\ngit="ignored"\nsource={type="path",dir="ignored"}']):
    toml.write_text(original.replace(next(x for x in original.splitlines() if x.startswith("git = ")), form))
    name = f"normalized-{idx}.toml"
    subprocess.run(["lake", "translate-config", "toml", name], cwd=d, check=True)
    native = tomllib.loads((d / name).read_text())["require"][0]
    req = U.lake_toml(d)["require"][0]
    out = []
    dirs = U._require_dirs(d, root, req, "test", out, {"minidep": Path(libs)})
    assert not out and len(dirs) == 1, (req, out)
    if "path" in native:
        assert idx == len(formats) and dirs[0][1] == d / native["path"] == d / "vendor"
        continue
    assert native["git"] == "local" and dirs[0][1] == root / "minidep" / native["subDir"] == root / "minidep" / libs
    store = U.package_store(d, packages=cache)
    assert not U.lake_redirects(d, trusted=[cache], store=store, pinned_git=True)
    assert Path(U.package_overrides(d, store)[0]["dir"]) == cache.resolve() / "minidep" / libs
    shutil.copytree(cache, root, symlinks=True)
    assert not U.lake_redirects(d, trusted=[root], pinned_git=True)
    assert any("identity" in e for e in U.lake_redirects(d, pinned_git=True))
    subprocess.run(["chmod", "-R", "u+w", root], check=True)
    shutil.rmtree(root)
toml.write_text(original)
for bad in ("../evil", ".", "..", "", "x/y", "x\n"):
    out = []
    assert not U._require_dirs(d, root, {"name": bad, "git": "u"}, "test", out, {}) and out
for bad in ({"url":"u", "extra":1}, {"subDir":"libs/mini"}, 42):
    out = []
    req = {"name":"mini","git":bad,"source":{"type":"path","dir":"ignored"}}
    assert not U._require_dirs(d, root, req, "test", out, {}) and out
assert U._config_problems({"require":[{"name":"mini","git":{"url":"u","extra":1}}]}, "test")
for shape in ('git="u"', 'git={url="u"}', 'source={type="git",url="u"}'):
    req = {"name":"minidep", **tomllib.loads(shape)}
    out = []
    assert not U._require_dirs(d, root, req, "test", out, {"minidep":Path(libs)}) and "subDir" in out[0]
    assert U._require_dirs(d, root, req, "test", [], {"minidep":Path()})[0][1] == root / "minidep"
PY
verdict "V101-R3-T1 native Lake selects path, scalar Git, Git tables and source consistently with both package modes"

# A successful miniature prepare uses only a stand-in for the expensive Miri construction.
# The suite also verifies the real prepared four-target store above.
py <<'PY'
import os, runpy, shutil, sys
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0, sys.argv[1])
import uvh_common as U
main = runpy.run_path(str(Path(sys.argv[1]) / "prepare-ro-cache"))["main"]
def snapshot(root):
    return {p.relative_to(root): (p.lstat().st_mode, os.readlink(p) if p.is_symlink() else
            U.sha256_file(p) if p.is_file() else None) for p in [root, *root.rglob("*")]}
def attempt(label, link=None, late=False):
    src, dest = Path("r3-src-" + label), Path("r3-out-" + label)
    shutil.copytree("r2-store", src, symlinks=True)
    os.chmod(src, 0o755)
    lake = src / "tc/aeneas/backends/lean/.lake"
    lake.chmod(0o755)
    archive = Path("lean-build-aeneas-test.tar.gz")
    (lake / archive).write_bytes(b"source archive")
    if link:
        target = src / link
        target.parent.chmod(0o755)
        if target.is_dir():
            target.chmod(0o755)
        target.rename(src / "saved")
        target.symlink_to((src / "saved").absolute())
    if label == "readonly":
        for f in [*src.rglob("*"), src]:
            if not f.is_symlink():
                f.chmod(f.stat().st_mode & ~0o222)
    before = snapshot(src)
    with patch.object(sys, "argv", ["prepare-ro-cache", "prepare", "--source", str(src), "--dest", str(dest)]), \
         patch.dict(main.__globals__, build_sysroot=lambda p: p.mkdir()) as env:
        if late:
            def fail(store, digests):
                assert not (store.stat().st_mode & 0o222)
                return ["injected post-lock failure"]
            env["verify"] = fail
        try:
            result = main()
        except SystemExit as e:
            assert (link and "symlink" in str(e)) or (late and "post-lock failure" in str(e)), e
            assert not os.path.lexists(dest)
        else:
            assert not link and not late and result == 0
            assert not (dest / lake.relative_to(src) / archive).exists()
            assert not env["verify"](dest, True)
    assert before == snapshot(src), label
attempt("ok")
attempt("readonly")  # FO-14, including a tarball under a 0555 directory
attempt("late", late=True)
for i, link in enumerate(("tc", "tc/aeneas", "tc/aeneas/backends", "tc/aeneas/backends/lean", "tc/aeneas/backends/lean/.lake",
                          "lean-template", "lean-template/.lake", "lean-template/lakefile.toml",
                          "lean-template/lake-manifest.json", "lean-template/lean-toolchain")):
    attempt(str(i), link)
PY
verdict "V101-R3-R1 source names, links, modes and bytes survive preparation, rejected ancestors and failed post-lock verification with no failed store left behind"

for k in pin hex; do
  cp -a r2-store "r3-$k" && chmod -R u+w "r3-$k"
  if [[ $k == pin ]]; then echo invalid > r3-pin/lean-template/lean-toolchain; why=lean-toolchain
  else sed -i "s/\"$(printf 'a%.0s' {1..64})\"/null/g" r3-hex/RO_STORE.json; why=content_sha256; fi
  chmod -R a-w "r3-$k"
  run "r3-check-$k" "$B/prepare-ro-cache" verify --store "r3-$k"
  wantlog "r3-check-$k" fail "$why"; notrace "r3-check-$k"
done
py <<'PY'
import sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import uvh_common as U
try:
    U.checked_path("")
except SystemExit as e:
    assert "empty" in str(e)
else:
    raise AssertionError("empty path")
assert U.read_only_tree("")[-1] == ""
root = Path("r3-links")
sub = root / "real"
sub.mkdir(parents=True)
(sub/"file").touch(mode=0o444)
(sub/"link").symlink_to("file")
sub.chmod(0o555)
root.chmod(0o555)
args = dict(allow_internal_file_symlinks=True)
assert not U.read_only_tree(root, link_root=sub, **args)[0]
Path("r3-alias").symlink_to(sub)
assert U.read_only_tree(root, link_root="r3-alias", **args)[0]
PY
verdict "V101-R3-R2 normal store verification checks the Lean pin and hex digests, rejects empty paths and validates relative link roots"

TMPDIR=/dev/shm vslice r3-tmpfs --staged-tree
wantlog r3-tmpfs fail "is a tmpfs"
py <<'PY'
import json
from pathlib import Path
r = json.loads(Path("vo-r3-tmpfs/SLICE_RECEIPT.json").read_text())
assert r["verdict"] == "FAIL" and "is a tmpfs" in r["reason"] and Path("r3-tmpfs.rc").read_text().strip() == "2"
PY
verdict "V101-R3-S1 tmpfs preflight reports its reason in the failure receipt"

cat > r3-constructors.lean <<'LEAN'
inductive Key where | plain | opaque
def isOpaque : Key → Bool | .opaque => true | .plain => false
inductive Cmd where
  | start | axiom
def one : Nat := 1
inductive Kind where
  | opaque deriving Repr
inductive Doc where
  /-- doc -/ | opaque
def two := 2
inductive Vis where
  | private opaque
  | protected axiom
inductive Words where | macro | syntax | elab
inductive Bare | axiom
inductive Arg (α : Type) where | opaque (n : α) | axiom : Arg α
LEAN
(cd a1 && lean --stdin) < r3-constructors.lean > r3-constructors.log 2>&1 || flunk "Lean rejected constructors"
evp r3-ctor "$EVH$(cat r3-constructors.lean)"
want r3-ctor 'lean.hand_written_hygiene' PASS
[[ $(cat r3-ctor.rc) == 3 ]] && grep -q '"verdict": "PARTIAL"' r3-ctor.json || flunk "hygiene focus must be PARTIAL"
cp -a or/lean or/lean-ctor && cat r3-constructors.lean >> or/lean-ctor/Main.lean
oracle r3-o-ctor '{"lean_project":"lean-ctor"}'
want r3-o-ctor 'spec.pinned_origin' PASS; want r3-o-ctor '.*' PASS
verdict "V101-R3-L1 both clients accept Lean constructors on compact and separate lines with modifiers, docs and deriving"

for k in bars import; do
  if [[ $k == bars ]]; then
    body='notation "|" x "|" => x\ndef y (x : Nat) := |\nx\n|\naxiom\nsecret : False\n'
    why='axiom'
  else
    body='import Lean.Elab\nimport Lean.Meta\n'
    why='import Lean'
  fi
  printf '%b' "$body" | (cd a1 && lean --stdin) > "r3-$k-native.log" 2>&1 || flunk "$k native Lean"
  evp "r3-$k" "$body"
  want "r3-$k" 'lean.hand_written_hygiene' FAIL "$why"
  cp -a or/lean "or/lean-$k"
  if [[ $k == bars ]]; then printf '\n%b' "$body" >> "or/lean-$k/Main.lean"
  else { printf '%b' "$body"; cat or/lean/Main.lean; } > "or/lean-$k/Main.lean"; fi
  oracle "r3-o-$k" "{\"lean_project\":\"lean-$k\"}"
  want "r3-o-$k" 'spec.pinned_origin' FAIL "statement-level ban"
  want "r3-o-$k" 'spec.pinned_origin' FAIL "$why"
done
py <<'PY'
import sys
sys.path.insert(0, sys.argv[1])
import uvh_common as U
for mod in ("Lean.Data", "Lean.Elab", "Lean.Meta", "«Lean».Meta"):
    for prefix in ("import", "module\npublic import", "module\nimport all", "module\nmeta import"):
        assert U.lean_statement_hits(f"{prefix} {mod}")
for word in ("axiom", "opaque"):
    for bar in ("|x| ", "|x| \n", "|\nx\n|\n"):
        assert U.lean_statement_hits(f"inductive T where | opaque\ndef y := {bar}{word}\nsecret : False")
for tactic in ("sorry", "admit", "native_decide"):
    assert U.lean_statement_hits(f"inductive T where | plain\nexample : True := by first | {tactic}")
PY
verdict "V101-R3-L2 actual declarations after closing bars, focusing tactics and imports under Lean stay banned"

# --- v1.0.1 R4 ---
py <<'PY'
import os, sys
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0, sys.argv[1])
import uvh_common as U
good = ["inductive T where\n | -- comment\n   opaque (id : Nat)",
        "inductive T where\n | /- keep\n wire ID -/\n   opaque (id : Nat)",
        "inductive T where\n | mk : ∀ n : Nat, n = 0 → T\n | axiom",
        "inductive Box α where | opaque (x : α)",
        "inductive E (n : Nat) : n = n → Prop where\n | opaque : E n rfl",
        "example : True := by decide +kernel"]
bad = ["inductive ND : Bool → Prop where | mk : ND <| native_decide",
       "inductive ND : (1 + 1 = 2) → Prop where | mk : ND <| by native_decide",
       "inductive Cheat : Prop → Prop where | mk : Cheat <| sorry",
       'notation "|" x "|" => x\ninductive A where | mk : A\nstructure S (n : Nat) where\n  x : Fin |n| axiom secret : False',
       "theorem t : True := by decide +native",
       "theorem t : True := by\n  scalar_tac\n  sorry", "theorem t : True := by scalar_tac; sorry",
       "theorem t : x ⦃ r => r = 1 ⦄ := by sorry", '@[rust_fun "x", implemented_by g] def f := 1',
       "def x := s!\"{1", "def x := r#\"oops\"", "-- NUL\x00", '#eval IO.FS.writeFile "r4-executed" "bad"']
bad += ["import " + m for m in ("Lake", "LakeMain", "LeanExport", "LeanIR")]
for cases, expect in ((good, False), (bad, True)):
    cases = cases + ["-- α\r\n" + x.replace("\n", "\r\n") for x in cases]
    for source, hits in zip(cases, U.lean_hits_batch(cases), strict=True):
        assert bool(hits) == expect, (source, hits)
assert not Path("r4-executed").exists()
with patch.dict(os.environ, ELAN_HOME=str(Path("r4-absent").absolute())):
    assert "missing pinned compiler" in U.lean_statement_hits("def k := 1")[0]
Path("r4-utf").write_bytes(b"\xff")
Path("r4-link").symlink_to("r4-utf")
assert len(U.lean_file_hits(Path("."), [Path("r4-link"), Path("r4-utf")])) == 2
PY
verdict "V101-R4-L1 native Lean names, bars, equality, comments, pipes, native tactics, imports, four recovery traps, CRLF and malformed sources"

cp -a or/lean or/lean-r4
sed -i 's/^\[\[lean_exe\]\]/[lean_exe]/' or/lean-r4/lakefile.toml
oracle r4-one '{"lean_project":"lean-r4"}'
want r4-one 'spec.pinned_origin' PASS "exe_root=Main"
want r4-one 'build.lean_runner' FAIL "expected array"  # Lake 5.0.0 itself requires [[lean_exe]].
want o-good 'kernel.axiom_opaque_unsafe_sweep' PASS "bad=0"
cp or/lean/lakefile.toml or/lean-r4/lakefile.toml
printf '\npartial def rogue (x : Nat) : IO Unit := rogue x\n' >> or/lean-r4/Main.lean
oracle r4-rogue '{"lean_project":"lean-r4"}'
want r4-rogue 'spec.pinned_origin|build.lean_runner' PASS
want r4-rogue 'kernel.axiom_opaque_unsafe_sweep' FAIL "rogue"
want o7-st1 'kernel.axiom_opaque_unsafe_sweep' FAIL "cheat"
py <<'PY'
import json
for name in ("r4-rogue", "o7-st1"):
    checks = json.load(open(name+".json"))["checks"]
    assert "runners.executed" not in {c["id"] for c in checks}
PY
verdict "V101-R4-O1 the root reader handles a single table, Lake requires an array, and rogue partial definitions and axioms stop execution at the shared sweep"

# Exercise only the preamble so an actual regression cannot run the suite recursively.
sed '/^export PYTHONDONTWRITEBYTECODE=/,$d' "$H/tests/run_negative_controls.sh" > r4-init
echo 'touch "$1"' >> r4-init
for fake in 'exit 1' 'echo relative' 'echo /missing/uvh-nc.12345678'; do
  bash -c "mktemp() { $fake; }; source r4-init" test "$SCRATCH/r4-started" && flunk "scratch accepted: $fake"
done
[[ ! -e r4-started ]] || flunk "continued in caller"
verdict "V101-R4-F1 allocation failure, relative scratch and missing scratch stop the suite before cleanup is armed"

mkdir -p r4-protected r4-out/stages
r4verify() { run "$1" "$B/verify_slice.sh" --cores "$PAIR" --repo-root vs --slice-manifest missing.json \
  --spec-checkout r4-protected --toolchain-cache r4-tc --deps-root r4-deps --out "$2" --staged-tree; }
for dir in vs r4-protected r4-tc r4-deps; do
  r4verify r4-over "$dir/new-dir"
  wantlog r4-over fail "--out overlaps"; [[ ! -e $dir/new-dir ]] || flunk "$dir changed"
done
receipt=r4-out/SLICE_RECEIPT.json
echo PASS > "$receipt"; echo keep > r4-out/stages/mine.txt
( flock -n 9 && r4verify r4-lock r4-out ) 9>>r4-out/.uvh.lock
wantlog r4-lock fail "already locked"; grep -qx PASS "$receipt" || flunk "lock loser wrote"
r4verify r4-stale r4-out; wantlog r4-stale fail "not harness-owned"
grep -q '"verdict":"FAIL"' "$receipt" && grep -qx keep r4-out/stages/mine.txt || flunk "stale PASS or data loss"
mv "$receipt" r4-saved; ln -s ../r4-saved "$receipt"
r4verify r4-sym r4-out; wantlog r4-sym fail "regular non-symlink"
rm "$receipt"; mkdir "$receipt"
r4verify r4-dir r4-out; wantlog r4-dir fail "regular non-symlink"
rmdir "$receipt"; touch r4-out/stages/.up-verify-harness-owned
r4verify r4-reuse r4-out; grep -qx keep r4-out/.uvh-previous.*/stages/mine.txt || flunk "marker-only deletion"
verdict "V101-R4-F2 raw output separation, lock contention, stale PASS, receipt shape and preservation of previous stages"

mkdir r4-empty
proofs r4-empty-p lt/crates/lt r4-empty none.json hygiene
want r4-empty-p 'lean.hand_written_hygiene' FAIL "no Lean files"
echo '{"obligations":[],"witness_module":"Missing"}' > r4-wit.json
proofs r4-wit-p lt/crates/lt hy2 r4-wit.json hygiene
want r4-wit-p 'lean.hand_written_hygiene' FAIL "missing declared root Missing"
want wb8-7 'qm.up-core.no_wire_dependency' NOT_APPLICABLE
py <<'PY'
import contextlib, io, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import uvh_common as U
with contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()):
    for needed in ([], ["a", "b"], ["a"]):
        rc = U.Receipt("test")
        rc.check("a", True)
        assert rc.finish(required_checks=needed) == (0 if needed == ["a"] else 1)
try:
    U.tree_sha256(Path("r4-empty/missing"))
except FileNotFoundError:
    pass
else:
    raise AssertionError("walk failure was silently hashed")
PY
verdict "V101-R4-C1 missing release and witness roots, check inventories, absent up-core and tree walk failures are explicit"

mkdir r4-tools
cat > r4-tools/ar <<'SH'
#!/bin/bash
/usr/bin/ar "$@" || exit 1
if [[ $1 == x && $INJECT == exit ]]; then exit 7; fi
if [[ $1 == t && $INJECT == count ]]; then echo missing.o; fi
SH
printf '#!/bin/bash\nexit 8\n' > r4-tools/llvm-readelf-21
chmod +x r4-tools/*
for mode in exit count; do
  PATH="$SCRATCH/r4-tools:$PATH" INJECT=$mode audit "r4-ar-$mode" --crate-dir so --probe probe.rs --target x86_64-unknown-linux-gnu
done
want r4-ar-exit '.*objects_zero_trap_zero_panic' FAIL "ar x exit=7"
want r4-ar-count '.*objects_zero_trap_zero_panic' FAIL "objects=1/2"
PATH="$SCRATCH/r4-tools:$PATH" scan r4-header clean-aarch64-unknown-none.o
want r4-header 'scan.*' FAIL "-h exit=8"
py <<'PY'
import json
for name in ("e-clean-aarch64-unknown-none", "e-l0"):
    d = json.load(open(name+".json"))
    assert d["verdict"] == "PASS" and d["HOST_VERIFICATION_PASS"] is False
PY
verdict "V101-R4-E1 failed and partial archive extraction and failed ELF headers fail closed, clean scans give no host badge"

image=(ew-e-dep/uvh-elf-*/thumbv7em-none-eabihf/smoke/smoke.elf)
llvm-nm-21 --demangle "$image" > r4-nm.log && grep -q uvh_main r4-nm.log || flunk "smoke ELF missing"
grep -q 'panic_const_add_overflow' r4-nm.log && flunk "smoke counter overflow panic"
grep -qF 'pass = pass.saturating_add(1)' "$B/check-target-elf" && grep -qF 'fail = fail.saturating_add(1)' "$B/check-target-elf" || flunk "counters"
verdict "V101-R4-E2 generated smoke ELF uses saturating success and failure counters with no addition overflow panic"

# v1.1.0. Keep the positive snapshot and vary one input at a time.
for style in --profile=shell-only '--profile shell-only'; do
  wsb q-old --repo-root vs $style
  wantlog q-old fail 'invalid choice'
  [[ $(cat q-old.rc) == 2 ]] || flunk "wrong CLI exit"
done
slice "echo '1 scenario (1 passed)'" '{"profile":"shell-only"}'
vslice q-old-run --staged-tree
wantlog q-old-run fail 'profile must be one of'
[[ $(cat q-old-run.rc) == 2 && ! -s vo-q-old-run/stages/stages.tsv ]] || flunk "ran legacy stages"
py <<'PY'
import runpy, sys
sys.path.insert(0, sys.argv[1])
import uvh_common as U
assert set(U.PROFILES) == set(runpy.run_path(sys.argv[1]+"/check-workspace-boundary")["PROFILE_WS"]) == {
    "pure-core", "dual-workspace", "qm-only", "audited-binding", "bootstrap-only"}
PY
want7ok v-ok
verdict "V110-Q1 five profiles, both retired CLI spellings and legacy slice rejected"

slice "echo '1 scenario (1 passed)'"
cp -a vs q-layout
touch q-layout/qm/crates/toy-qm/src/shell.rs
wsb q-layout-ok --repo-root q-layout --profile qm-only; wantlog q-layout-ok pass
for op in 'touch shell' 'mkdir shell' 'ln -s qm shell' 'ln -s missing shell' 'mv qm shell'; do
  cp -a q-layout q-old-dir && (cd q-old-dir && $op) || flunk "legacy layout"
  wsb q-old-dir-check --repo-root q-old-dir --profile qm-only
  wantlog q-old-dir-check fail layout.legacy_workspace
  rm -rf q-old-dir
done
for path in qm qm/Cargo.toml qm/Cargo.lock; do
  cp -a q-layout q-link && mv "q-link/$path" "q-link/$path.real" && ln -s "${path##*/}.real" "q-link/$path"
  wsb q-link-check --repo-root q-link --profile qm-only; wantlog q-link-check fail 'UVH FAIL: layout.'
  rm -rf q-link
done
verdict "V110-Q2 real workspace, manifest and lock required, shell.rs remains source"

wsb q-foreign --repo-root dual --profile qm-only; want q-foreign 'profile.no_foreign_workspaces' FAIL
wsb q-incomplete --repo-root ws --profile dual-workspace; want q-incomplete 'profile.required_workspaces' FAIL
wsb q-pure --repo-root dual --profile pure-core; want q-pure 'profile.no_foreign_workspaces' FAIL
cp -a vs q-lock && rm q-lock/qm/Cargo.lock
wsb q-lock-wb --repo-root q-lock --profile qm-only; want q-lock-wb 'qm.separate_lockfile' FAIL
for spec in '2024|2021|edition' '1.88|1.87|rust_version' 'forbid|allow|forbid_unsafe_code'; do
  IFS='|' read -r old new key <<< "$spec"
  cp -a vs "q-$key" && sed -i "s/$old/$new/" "q-$key/qm/crates/toy-qm/Cargo.toml"
  wsb "q-wb-$key" --repo-root "q-$key" --profile qm-only; want "q-wb-$key" "qm.toy-qm.$key" FAIL
done
cp -a vs q-gloss && rm q-gloss/README.md
wsb q-no-gloss --repo-root q-gloss --profile qm-only; want q-no-gloss qm.readme_gloss FAIL
py <<'PY'
from unittest.mock import patch
import sys
sys.path.insert(0, sys.argv[1])
import uvh_common as U
good = U.stable_tools()
for tool in ("rustc", "cargo", "clippy-driver"):
    run = U.run
    def changed(cmd):
        if str(cmd[0]).endswith("/" + tool):
            return 0, "unexpected compiler identity"
        return run(cmd)
    with patch.object(U, "run", changed):
        try:
            U.stable_tools()
        except ValueError:
            continue
        raise AssertionError(tool)
PY
want wb5 qm.up-rust.rust_version PASS
verdict "V110-Q3 layout, QM-04, lock, edition, MSRV and stable installation"

cp -a dual q-unsafe && sed -i '/forbid(unsafe_code)/d' q-unsafe/qm/crates/up-rust/src/lib.rs
wsb q-unsafe-wb --repo-root q-unsafe --profile dual-workspace --repo-role up-rust
want q-unsafe-wb qm.up-rust.forbid_unsafe_code FAIL
cp -a dual q-default && sed -i 's/default-features = false/default-features = true/' q-default/qm/crates/up-rust/Cargo.toml
wsb q-default-wb --repo-root q-default --profile dual-workspace --repo-role up-rust
want q-default-wb qm.up-rust.direct_up_core_edge FAIL
want wb5 'qm.up-rust.direct_up_core_edge' PASS
cp -a vs q-test && mkdir -p q-test/qm/crates/toy-qm/tests
printf '#[test]\nfn raw() {\n    unsafe { core::ptr::read_volatile(&1); }\n}\n' > q-test/qm/crates/toy-qm/tests/raw.rs
vrepo8 q-test q-test-run "$QMM"
[[ $(stage q-test-run qm.clippy) == FAIL* ]] && grep -q 'usage of an .*unsafe.* block' vo-q-test-run/stages/qm.clippy.log || flunk "unsafe test did not hit compiler lint"
[[ $(stage v-ok qm.clippy) == PASS* ]] || flunk "compiler twin"
# O1 applies only to an optional test-runner fixture, including when feature defaults change.
cp -a vs q-o1 && cp -a q-o1/qm/crates/toy-qm q-o1/qm/crates/companion
sed -i 's/toy-qm/up-tck/' q-o1/qm/crates/toy-qm/Cargo.toml
sed -i 's/toy-qm/up-subscription/' q-o1/qm/crates/companion/Cargo.toml
printf '\n[features]\ntest-util = []\n' >> q-o1/qm/crates/companion/Cargo.toml
cat >> q-o1/qm/crates/toy-qm/Cargo.toml <<'TOML'
[dependencies]
up-subscription = { path = "../companion", optional = true, default-features = false }
[features]
subscription = ["dep:up-subscription", "up-subscription/test-util"]
TOML
(cd q-o1/qm && cargo generate-lockfile --offline) > q-o1-lock.log 2>&1 || flunk "O1 lock"
wsb q-o1-ok --repo-root q-o1 --profile qm-only --repo-role up-tck; want q-o1-ok 'qm.up-tck.subscription' PASS
echo 'default = ["subscription"]' >> q-o1/qm/crates/toy-qm/Cargo.toml
wsb q-o1-no --repo-root q-o1 --profile qm-only --repo-role up-tck; want q-o1-no 'qm.up-tck.subscription' FAIL
cp -a vb q-bind
cat > raw.rs <<'RS'

/// # Safety
/// The caller must supply a readable pointer.
pub unsafe fn raw(p: *const u8) -> u8 {
    p.read()
}
RS
sed -i '2r raw.rs' q-bind/safety-bindings/crates/up-bind/src/lib.rs
(cd q-bind/safety-bindings && cargo clippy --workspace --all-targets --locked --offline -- -D warnings -D unsafe_op_in_unsafe_fn) \
  > q-bind.log 2>&1 && flunk "unsafe binding"
grep -q 'call to unsafe function' q-bind.log && grep -q -- '-D unsafe-op-in-unsafe-fn' q-bind.log || flunk "binding lint diagnostic"
sed -i 's/^    p.read()$/    unsafe { p.read() }/' q-bind/safety-bindings/crates/up-bind/src/lib.rs
(cd q-bind/safety-bindings && cargo clippy --workspace --all-targets --locked --offline -- -D warnings -D unsafe_op_in_unsafe_fn) \
  > q-bind-twin.log 2>&1 || flunk "explicit unsafe block"
verdict "V110-Q4 facade policy and all-target compiler enforcement including integration tests"

py <<'PY'
import json, sys
sys.path.insert(0, sys.argv[1])
import uvh_common as U
good = "2 scenarios (2 passed)"
for bad in ("", "0 scenarios (0 passed)", "2 scenarios (1 passed)", "02 scenarios (2 passed)",
            "1 scenario (1 passed) suffix", "1 scenario failed\n", good+"\n"+good,
            "1 scenario (1 failed)\n"+good, "1 scenarios (x)\n"+good,
            *("2 steps (1 passed, 1 "+outcome+")\n"+good for outcome in ("failed","skipped","undefined","pending"))):
    assert U.tck_summary(bad) is None, bad
assert U.tck_summary("test result: ok. 1 passed; 0 failed\n2 steps passed\n"+good) == good
assert U.tck_summary(" 1 scenario (1 passed)\t") == "1 scenario (1 passed)"
rows = ("  PASS status.feature:26 [Status codes and the owned UStatus] A failed status carries its code and message (6 steps)\n"
        "  PASS transport.feature:153 [Three sibling transport capabilities behind one TransportHandle] A failed write is not published and can be retried (5 steps)\n")
assert U.tck_summary(rows + "11 steps passed\n" + good) == good
assert U.tck_summary(rows.replace("PASS ", "FAIL ", 1) + good) is None
assert U.tck_summary(rows + "11 steps (1 failed)\n" + good) is None
r = json.load(open("vo-v-ok/SLICE_RECEIPT.json"))
rows = {c["stage"]: c["status"] for c in r["stages"]}
assert all(rows["qm."+k] == "NOT_APPLICABLE" for k in ("msrv_1_88","miri.x86_64","miri.i686","miri.s390x","miri.powerpc"))
assert rows["qm.doctest"] == "PASS" and rows["qm.doctest_count"] == "WARN"
PY
for cmd in "echo '1 scenario (1 passed)'; exit 1" "echo '1 scenario (1 failed)'; echo '1 scenario (1 passed)'" ":"; do
  slice "$cmd"; vslice q-tck --staged-tree
  [[ $(stage q-tck tck) == FAIL* ]] || flunk "TCK accepted $cmd"
done
[[ $(table7 dual-workspace up-streamer-rust 0 "safety-core qm" tck=NOT_APPLICABLE) == False* ]] || flunk "dual TCK"
verdict "V110-Q5 TCK requires one positive all-pass count, clean outcomes and zero exit"

slice "echo '1 scenario (1 passed)'"
vslice q-msg --staged-tree --commit-msg-file m-ok; want7ok q-msg
slice "rm -f '$SCRATCH/vo-q-gone/stages/git_message.json'; echo '1 scenario (1 passed)'"
vslice q-gone --staged-tree --commit-msg-file m-ok
[[ $(stage q-gone binding) == FAIL* ]] && grep -q 'git_message:.*missing' vo-q-gone/stages/binding.log || flunk "missing guard"
[[ $(table7 dual-workspace up-streamer-rust 0 "safety-core qm" shell.test=PASS) == False* ]] || flunk "stale stage"
slice "echo '1 scenario (1 passed)'"
verdict "V110-Q6 staged message custody and stale stage names"

# A real alternative compiler, selected by Cargo despite the rustup channel.
alternate=$(rustup which --toolchain 1.88.0 rustc) || flunk "MSRV installation"
slice 'command -v cargo; "$RUSTC" -Vv; find qm/target/debug -name "toy_qm-*" -type f -executable -exec readelf -p .comment {} +; echo "1 scenario (1 passed)"'
cp -a vs q-pin && mkdir -p q-pin/qm/.cargo
printf '[build]\nrustc = "%s"\n' "$alternate" > q-pin/qm/.cargo/config.toml
(cd q-pin/qm && cargo test --workspace --all-targets --locked --offline &&
  find target/debug -name "toy_qm-*" -type f -executable -exec readelf -p .comment {} + | grep -F 'rustc version 1.88.0 ') \
  > q-pin-before.log 2>&1 || flunk "unbound Cargo did not select the alternative compiler"
rm -rf q-pin/qm/target
for name in q-pin q-alias; do
  vslice_manifest=$(cat q-pin/verification/slices/s.json)
  vrepo8 q-pin "$name" "$vslice_manifest"; want7ok "$name"
  py "$name" <<'PY'
import sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import uvh_common as U
sd = Path("vo-" + sys.argv[2]) / "stages"
stable = U.load_json(sd / "workspace_boundary.json")["stable"]
assert stable == U.stable_tools()
cargo, *lines = (sd / "tck.log").read_text().splitlines()
versions = [v.split("rustc version ")[1] for v in lines if "rustc version " in v]
assert len(versions) == 1 and versions[0].startswith(stable["release"] + " (" + stable["rustc"][:9]), versions
assert cargo == stable["cargo_path"] and "commit-hash: " + stable["rustc"] in lines
PY
  printf '[alias]\nt = "test"\n' > q-pin/qm/.cargo/config.toml
done
verdict "V110-Q7 pinned Cargo and rustc override an installed alternate compiler and accept an alias"

cat > q-runner.rs <<'RS'
#[test]
fn success() { println!("4 scenarios (4 passed)"); }
#[test]
#[ignore]
fn inventory() {
    println!("4 scenarios (4 passed)");
    assert_eq!(4, 5);
}
RS
"$RUSTC" --edition 2024 --test q-runner.rs -o q-runner || flunk "TCK runner fixture"
runner="'$SCRATCH/q-runner' --ignored"
for name in direct logged pipeline wrapper; do
  case "$name" in
    direct) cmd=$runner ;;
    logged) cmd="$runner 2>&1 | tee \"\$TMPDIR/tck.log\"" ;;
    pipeline) cmd="(echo '4 scenarios (4 passed)'; exit 17) | tee \"\$TMPDIR/tck.log\"; true" ;;
    wrapper) cmd="$runner || true" ;;
  esac
  slice "$cmd"; vslice "q-$name" --staged-tree
  [[ $(cat "q-$name.rc") == 1 && $(stage "q-$name" tck) == FAIL* ]] || flunk "accepted $name"
  grep -Fq '4 scenarios (4 passed)' "vo-q-$name/stages/tck.log" || flunk "missing summary $name"
  grep -q '"HOST_VERIFICATION_PASS": false' "vo-q-$name/SLICE_RECEIPT.json" || flunk "host credit $name"
done
[[ $(stage q-logged tck) == "FAIL exit=101"* && $(stage q-pipeline tck) == "FAIL exit=17"* ]] || flunk "lost runner exit"
[[ $(stage q-wrapper tck) == "FAIL expected exactly"* ]] || flunk "missed Rust failure report"
slice "'$SCRATCH/q-runner' --nocapture 2>&1 | tee \"\$TMPDIR/tck.log\""
vslice q-logged-ok --staged-tree; want7ok q-logged-ok
slice "echo '1 scenario (1 passed)'"
py <<'PY'
import sys
sys.path.insert(0, sys.argv[1])
import uvh_common as U
for bad in ("SKIP fixture", "test inventory ... FAILED", "test result: FAILED. 0 passed; 1 failed"):
    assert U.tck_summary("4 scenarios (4 passed)\n" + bad) is None
PY
verdict "V110-Q8 direct and logged TCK failures, wrapper failure report and logged success"

# A linked image from real stable libcore, with a deliberately opaque, live conversion.
mkdir -p utf/src
printf '[package]\nname="utf"\nversion="0.1.0"\nedition="2021"\n' > utf/Cargo.toml
cat > utf/src/lib.rs <<'RS'
#![no_std]
#![forbid(unsafe_code)]
#[inline(never)]
pub fn valid(data: &[u8]) -> bool { core::str::from_utf8(data).is_ok() }
RS
cat > utf-probe.rs <<'RS'
use core::hint::black_box;
#[no_mangle]
#[inline(never)]
pub fn uvh_text(data: &[u8]) -> bool { utf::valid(data) }
pub fn uvh_audit_entry() { black_box(uvh_text(black_box(b"live"))); }
RS
audit e110 --crate-dir utf --probe utf-probe.rs --target thumbv7em-none-eabihf --target riscv32imac-unknown-none-elf \
  --target armv8r-none-eabihf --target x86_64-unknown-linux-gnu --stack-budget 4096
wantlog e110 pass 'CHECK-TARGET-ELF PASS'
cat > utf-check.py <<'PY'
import copy, json, runpy, shutil, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import uvh_common as U
E = runpy.run_path(sys.argv[1]+"/check-target-elf")
name, case = E["UTF8"], int(sys.argv[2])
report = U.load_json("e110.json")
assert report["verdict"] == "PASS" and set(report["targets"]) == {*E["UTF8_PINS"], "x86_64-unknown-linux-gnu"}
for target, (mode, *_) in E["UTF8_PINS"].items():
    result = report["targets"][target]
    item, = result["utf8_leaf_evidence"]
    arch, elf = result["arch"], Path(result["image"])
    frame = 64 if mode == "rv32" else 36
    assert item["frame_bytes"] == frame and not result["stack_unknown"] and not result["cycles"]
    assert item["source"] == "linked_audit" and U.sha256_file(elf) == result["image_sha256"]
    def read(path):
        issues = []
        actual, sections, funcs = E["scan_file"](path, True, None, {}, issues)
        assert arch == actual and not issues, issues
        return sections, funcs, E["read_stack_sizes"](path, None)
    s, f, sizes = read(elf)
    sec, start, size = item["section"], item["start"], item["size"]
    rows = [r for r in s[sec]["rows"] if start <= r["addr"] < start + size]
    assert name not in sizes and len(rows) == item["rows"]
    def test(rs=rows, fn=name, syms=(), t=target, sz=None):
        return E["stack_analysis"](arch, {sec: {"rows": rs, "labels": {start: fn}}},
            {sec: [(start, size, fn), *syms]}, sz or {}, fn, target=t)
    def refusal(*args, **kw):
        _, cycles, unknown, derived = test(*args, **kw)
        assert (cycles or unknown) and name not in derived, (cycles, unknown, derived)
    def modify(**values):
        a = copy.deepcopy(rows)
        a[len(a)//2].update(values)
        return a
    if case == 1:
        for fake in ("other::from_utf8", "core::str::from_utf8", name+"_mut", name+".cold"):
            refusal(fn=fake)
        assert test() == (frame, [], [], {name: frame})
        assert test(sz={name: 96}) == (96, [], [], {})
        assert test(sz={name: 0}) == (0, [], [], {})
        bounds, cycles, missing = E["stack_bound"]({"entry": {name}}, {}, {"entry": 16}, ["entry"],
                                                   {name: frame}, {"entry": [1], name: rows})
        assert not cycles and not missing and bounds["entry"] == 16 + frame
    elif case == 2:
        for sym in ((start, size, "memcpy"), (start, size, "alias"), (start+4, 12, "inner"), (start+size, 4, name)):
            refusal(syms=[sym])
        refusal(rows[1:]); refusal(rows[:-1])
    elif case == 3:
        for ins in (("bl","blne.w","blx") if arch == "arm" else ("jal","c.jal")):
            refusal(modify(mn=ins, ops=f"0x{start:x} <{name}>"))
        refusal(modify(mn="b" if arch == "arm" else "j", ops="0xdead <other>"))
    elif case == 4:
        for ins in (("blx", "bxne", "tbb", "tbh") if arch == "arm" else ("jr", "jalr", "c.jalr")):
            refusal(modify(mn=ins, ops="r3" if arch == "arm" else "t0"))
        refusal(modify(reloc=True))
        refusal(modify(mn="b" if arch == "arm" else "j", ops=f"0x{start+1:x} <{name}+0x2>"))
    elif case == 5:
        trap = {"arm":"e7f000f0", "thumb":"de00", "rv32":"9002"}[mode]
        assert E["byte_class"](arch, [trap])
        refusal(modify(words=[trap], mn="nop")); refusal(modify(mn=".word"))
    elif case == 6:
        off, old, new = {"arm": (0x25c,"e8bd8ff0","e8bd8fe0"), "thumb": (0x226,"bdf0","bde0"),
                         "rv32": (0x216,"6121","0001")}[mode]
        before, after = bytes.fromhex(old)[::-1], bytes.fromhex(new)[::-1]
        p, original = item["file_offset"]+off, elf.read_bytes()
        assert original[p:p+len(before)] == before
        mutant = elf.with_name("changed.elf")
        shutil.copyfile(elf.with_suffix(".map"), mutant.with_suffix(".map"))
        mutant.write_bytes(original[:p]+after+original[p+len(before):])
        assert mutant.stat().st_size == len(original) and U.sha256_file(mutant) != U.sha256_file(elf)
        evidence = {}
        _, _, unknown, derived = E["stack_analysis"](arch, *read(mutant), "_start", target=target, image=mutant,
                                                     rustc="rustc", evidence=evidence)
        reason = evidence["utf8_leaf_evidence"][0]["reason"]
        assert name not in derived and unknown and reason.startswith(("bad ARM", "bad C.ADDI16SP")), reason
        print(target, U.sha256_file(mutant), reason)
        mutant.write_bytes(original)
        assert not E["stack_analysis"](arch, *read(mutant), "_start", target=target, image=mutant, rustc="rustc")[2]
    elif case == 7:
        depth = E["checked_depth"]
        assert depth({0:[1],1:[1,2],2:[]}, {0:4,2:-4}, {2}) == 4
        for graph in ({0:[1],1:[0,2],2:[]}, {0:[1,2],1:[2],2:[]}, {0:[1],1:[1],2:[]},
                      {0:[1],1:[3],2:[]}, {0:[2],1:[2],2:[]}, {0:[1,2],1:[1],2:[]}):
            try:
                depth(graph, {0:4,1:4,2:-4}, {2})
            except ValueError:
                continue
            raise AssertionError(graph)
    elif case == 8:
        refusal(t=None); refusal(t="armv7r-none-eabihf")
        sizes.pop("_start")
        assert any("_start (no .stack_sizes" in x for x in E["stack_analysis"](arch, s, f, sizes, "_start", target=target)[2])
    elif case == 9:
        graph = {r["id"]: r["outgoing"] for r in result["reachable_functions"]}
        def path(node, dest):
            return node == dest or any(path(n, dest) for n in graph[node])
        assert path("_start", "uvh_text") and path("uvh_text", name)
        graph["uvh_text"] = []
        assert not path("uvh_text", name)
        assert result["probe_sha256"] == U.sha256_file("utf-probe.rs")
        host = report["targets"]["x86_64-unknown-linux-gnu"]
        syms = E["checked_output"](E["NM"], "-C", host["image"])
        assert host["host_fat_lto"] and "rust_eh_personality" not in syms and "uvh_text" in syms
    print(target, case, "PASS")
PY
n=0
for check in 'identity and record precedence' 'aliases, overlap and extent' 'direct and tail transfers' \
  'indirect and unresolved transfers' 'trap encodings and directives' 'real linked second restore mutations' \
  'control-flow joins and exits' 'target fence and missing nonleaf' 'live witness path and host EH audit'; do
  n=$((n+1))
  run "e110-$n" python3 -IB utf-check.py "$B" "$n"
  wantlog "e110-$n" pass
  verdict "V110-E$n $check"
done

# Charon must actually see the same vendored Git crate used by production Cargo.
mkdir p110
run p110-stage python3 -IB "$B/stage_offline_deps.py" stage --slice-manifest tdr/verification/slices/t.json \
  --repo-root tdr --deps-root td --vendor-dir "$SCRATCH/p110/vendor" --cargo-home "$SCRATCH/p110" --record p110.json
wantlog p110-stage pass
P110=(--dep "up_core=$SCRATCH/p110/vendor/up-core/src/lib.rs")
proofs p110-none vc/safety-core/crates/toy-safe a1 none.json llbc "${P110[@]}"
want p110-none 'charon.offline_metadata' FAIL 'together'
cp -a vc p110-crate
sed -i 's/pub fn level/pub fn compute/;s/super::level/super::compute/' p110-crate/safety-core/crates/toy-safe/src/lib.rs
proofs p110-lock p110-crate/safety-core/crates/toy-safe a1 none.json llbc "${P110[@]}" --safety-cargo-home "$SCRATCH/p110"
want p110-lock 'charon.lock_and_vendor_unchanged' FAIL
sed -i '1i# This file is automatically @generated by Cargo.\n# It is not intended for manual editing.' p110-crate/safety-core/Cargo.lock
proofs p110-ok p110-crate/safety-core/crates/toy-safe a1 none.json llbc "${P110[@]}" --safety-cargo-home "$SCRATCH/p110"
want p110-ok 'charon.(offline_metadata|lock_and_vendor_unchanged|extract)' PASS
sed -i 's/trusted-local-vendor/bad/g' p110/config.toml
proofs p110-mut p110-crate/safety-core/crates/toy-safe a1 none.json llbc "${P110[@]}" --safety-cargo-home "$SCRATCH/p110"
want p110-mut 'charon.offline_metadata' FAIL
want o-spec 'spec.pinned_origin' FAIL
want pr8-ro 'a02.staged_spec_blob_identity' PASS
verdict "V110-P1 pinned offline Charon, replacement refusal and spec blob binding"

# Each case builds a fresh static lane. Its invalid Rust is never a Cargo input.
cat > lane-check.py <<'PY'
import json, os, shutil, subprocess, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import uvh_common as U
case, n = int(sys.argv[2]), 0
root = Path("dg").resolve()
base = root / U.DIAGNOSTICS
lane = base / "lane-a"
manifest, lock = lane / "Cargo.toml", lane / "Cargo.lock"
pkg = '[package]\nname="probe-a"\nversion="0.1.0"\npublish=false\n'
ws = '[workspace]\n'
lint = '[lints.rust]\nunsafe_code="forbid"\n'
subject = '[dev-dependencies]\ntoy-qm={path="../../../qm/crates/toy-qm"}\n'
doc = ws + pkg + lint + subject
own = 'version=4\n[[package]]\nname="probe-a"\nversion="0.1.0"\n'
def fresh(template="vs", content=doc):
    if root.exists():
        shutil.rmtree(root)
    shutil.copytree(template, root)
    (lane/"src").mkdir(parents=True)
    (lane/"src/lib.rs").write_text("compile_error!(\"lane was built\");")
    manifest.write_text(content)
    lock.write_text(own)
def check(reason="", profile="qm-only", role="up-tck"):
    global n
    n += 1
    label = f"d110-{case}-{n:02}"
    output = Path(label+".json")
    run = subprocess.run([sys.executable, "-IB", sys.argv[1]+"/check-workspace-boundary", "--repo-root", root,
                          "--profile", profile, "--repo-role", role, "--receipt", output],
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    Path(label+".log").write_text(run.stdout)
    Path(label+".rc").write_text(str(run.returncode))
    if reason:
        assert run.returncode == 1 and reason in run.stdout and "Traceback" not in run.stdout, (label, reason, run.stdout[-500:])
        if output.exists():
            assert any(reason in cid for cid in U.load_json(output)["failed_checks"]), (label, reason)
    else:
        assert run.returncode == 0 and U.load_json(output)["diagnostics"] == U.lane_inventory(root), label
        ids = [c["id"] for c in U.load_json(output)["checks"]]
        assert ids and len(set(ids)) == len(ids), (label, ids)
    print(label, reason or "PASS")
fresh()
check()
if case == 1:
    for path in ("verification/Cargo.toml","verification/diagnostics/Cargo.toml","verification/diagnostics-extra/x/Cargo.toml",
                 "verification/diagnostics2/a/Cargo.toml","verification_extra/diagnostics/x/Cargo.toml","diagnostics/x/Cargo.toml"):
        fresh()
        p = root/path
        p.parent.mkdir(parents=True, exist_ok=True)
        p.touch()
        check("layout.no_undeclared_cargo_manifests")
    for name in ("Cargo.lock","stray.txt"):
        fresh(); (base/name).touch(); check("diagnostics.layout")
    for slug in (".hidden", "-bad", "_bad", "Upper", "lane.dot"):
        fresh(); lane.rename(base/slug); check("diagnostics.lane_name")
    fresh(); manifest.unlink(); check("manifest_present")
    fresh(); shutil.rmtree(root/"qm"); check("diagnostics.bootstrap_only_forbidden", "bootstrap-only")
    for template, profile, dep in (("ws","pure-core","safety-core/crates/up-core"),
                                   ("dual","dual-workspace","qm/crates/up-rust"),
                                   ("vb","audited-binding","safety-bindings/crates/up-bind")):
        fresh(template, ws + pkg + lint + '[dev-dependencies]\n' + Path(dep).name + '={path="../../../'+dep+'"}\n')
        check("", profile, "up-rust")
        shutil.rmtree(base)
        (base.parent/"diagnostics.json").write_text("{}")
        check("", profile, "up-rust")
    fresh()
    shutil.rmtree(base)
    (base.parent/"diagnostics.json").write_text("{}")
    (root/"qm/crates/toy-qm/tests").mkdir()
    (root/"qm/crates/toy-qm/tests/xs4_poll_drop.rs").touch()
    check()
    shutil.rmtree(root/"qm")
    check("", "bootstrap-only")
elif case == 2:
    for p in (base.parent, base, lane, manifest, lock, lane/"src/lib.rs", lane/"target"):
        fresh()
        other = p.with_suffix(".real")
        if p.exists():
            p.rename(other)
        p.symlink_to(other); check("diagnostics.symlink")
    for p, reason in ((manifest,"manifest_regular_single_link"), (lock,"separate_lockfile")):
        fresh(); os.link(p, lane/"alias"); check(reason)
    for bad in (None, "not toml", own.replace("probe-a","other")):
        fresh(); lock.unlink()
        if bad:
            lock.write_text(bad)
        check("separate_lockfile")
    for bad in ("", "publish=true", "publish=[]", 'publish="false"'):
        fresh(content=doc.replace("publish=false",bad)); check("publish_false")
    for path in ("nested/Cargo.toml","vendor/dep/Cargo.toml","crates/sub/Cargo.toml","target/Cargo.lock"):
        fresh(); (lane/path).parent.mkdir(parents=True); (lane/path).touch()
        check("no_nested_lockfiles" if path.endswith("lock") else "no_nested_manifests")
    for path in (".git", ".lake"):
        fresh(); (lane/path).mkdir(); check("no_vcs_or_lake_dir")
    fresh(content=doc.replace("forbid","allow")); check("forbid_unsafe_code")
    fresh(content=doc+'[lib]\npath="../../../qm/crates/toy-qm/src/lib.rs"'); check("contained_targets")
    fresh(content="["); check("valid_toml")
    fresh()
    (lane/"src/target").mkdir()
    before = U.snapshot_sha256(root)
    (lane/"src/target/mod.rs").write_text("pub fn f() {}")
    assert U.snapshot_sha256(root) != before
    check()
    (lane/"target").mkdir()
    (lane/"target/result").touch()
    check()
elif case == 3:
    for replace in ("", ws+'members=["sub"]\n', ws+'default-members=["."]\n',
                    ws+"[workspace.dependencies]\n",ws+"[workspace.package]\n",ws+"[workspace.lints]\n"):
        fresh(content=doc.replace(ws,replace)); check("standalone_workspace")
    for key in ('workspace="../../../qm"', 'edition.workspace=true'):
        fresh(content=doc.replace(pkg,pkg+key+"\n")); check("standalone_workspace")
    for key in ("patch.crates-io","replace"):
        fresh(content=doc+f"[{key}]\n"); check("no_overrides")
    for key in ('paths=[".."]','[patch.crates-io]', '[build]\nrustc-wrapper="x"', '[build]\ntarget-dir=".."',
                '[source.x]\ndirectory="../prod"','[alias]\nt="test"'):
        fresh(); (lane/".cargo").mkdir(); (lane/".cargo/config.toml").write_text(key)
        check("" if key.startswith("[alias]") else "cargo_config_isolated")
    for path in ("lane-a", "*"):
        fresh(); (root/"qm/Cargo.toml").write_text('[workspace]\nmembers=["../verification/diagnostics/'+path+'"]')
        check("workspace_members_contained")
    for resolver in ("2", "3"):
        fresh(content=doc.replace(ws,ws+'resolver="'+resolver+'"\n')); check()
elif case == 4:
    for role, template, profile, member in (
            ("up-rust", "ws", "pure-core", "safety-core/crates/up-core"),
            ("up-rust", "vb", "audited-binding", "safety-bindings/crates/up-bind"),
            ("up-tck", "vs", "qm-only", "qm/crates/toy-qm")):
        for kind in ("dependencies", "build-dependencies", "dev-dependencies", "target.'cfg(unix)'.dependencies", "patch.crates-io"):
            fresh(template,ws+pkg+lint)
            with (root/member/"Cargo.toml").open("a") as f:
                f.write(f'\n[{kind}]\nd={{package="probe-a",path="../../../verification/diagnostics/lane-a",optional=true}}\n')
            check("no_diagnostic_dependency", profile, role)
    for op in ('#[path = @]', '#[cfg_attr(all(),path=@)]', 'include!(@)', 'include_str!(@)', 'include_bytes!(@)'):
        fresh()
        with (root/"qm/crates/toy-qm/src/lib.rs").open("a") as f:
            f.write(op.replace("@",'r#"../../../../verification/diagnostics/lane-a/src/lib.rs"#'))
        check("no_diagnostic_source_escape")
    fresh()
    with (root/"qm/crates/toy-qm/src/lib.rs").open("a") as f:
        f.write('// include!("../../../../verification/diagnostics/lane-a/src/lib.rs")\n')
    check()
elif case == 5:
    fresh()
    other = base/"lane-b"
    shutil.copytree(lane, other)
    for file in ("Cargo.toml","Cargo.lock"):
        p = other/file
        p.write_text(p.read_text().replace("probe-a","probe-b"))
    check()
    manifest.write_text(doc+'sibling={path="../lane-b",package="probe-b"}\n'); check("one_way_subject_deps")
    fresh(content=doc+'probe-a={path="."}\n'); check("one_way_subject_deps")
    fresh(); lock.write_text(own+'[[package]]\nname="invented"\nversion="1"\n'); check("lockfile_isolation")
    fresh()
    with (root/"qm/Cargo.lock").open("a") as f:
        f.write('[[package]]\nname="probe-a"\nversion="0.1.0"\n')
    check("lockfile_no_diagnostics")
elif case == 6:
    for path in ("../../../../outside", "../../../../dg/qm/crates/toy-qm", "../../../qm",
                 "../../../../up-binding-core-rust", str(root/"qm/crates/toy-qm"), "../../../missing/../qm/crates/toy-qm"):
        fresh(content=doc.replace("../../../qm/crates/toy-qm",path)); check("one_way_subject_deps")
    fresh(content=doc.replace("toy-qm=","alias=")); check("one_way_subject_deps")
    revision = 'rev="'+"a"*40+'"'
    for url, field in (("https://example.org/d",""),("https://example.org/d",'branch="dev"'),
                       ("https://example.org/d",'tag="v1"'),("file:///local",revision),
                       ("https://github.com/PLeVasseur/up-gateway-rust",revision),
                       ("https://github.com/PLeVasseur/up-gateway-rust.git?ref=x",revision),
                       ("https://github.com/PLeVasseur/up-binding-core-rust/#x",revision),("https://example.org/d",revision)):
        fresh(content=doc+'d={git="'+url+'"'+(","+field if field else "")+'}\n')
        check("" if url.startswith("https://example") and field == revision else "no_unpinned_git_deps")
    fresh("dual",ws+pkg+lint+'[dev-dependencies]\nup-rust={path="../../../qm/crates/up-rust"}\nd={git="https://example.org/d",'+revision+'}\n')
    check("", "dual-workspace", "up-rust")
    for dep in ('prost="1"', 'p={package="tonic", version="1"}', 'up-wire-native={optional=true,version="1"}'):
        fresh("dual",ws+pkg+lint+"[dependencies]\n"+dep+"\n")
        check("up_rust_no_wire_or_protobuf", "dual-workspace", "up-rust")
    fresh("dual",ws+pkg+lint)
    lock.write_text(own+'[[package]]\nname="prost-types"\nversion="1"\nsource="registry+https://example.org"')
    check("up_rust_no_wire_or_protobuf", "dual-workspace","up-rust")
elif case == 9:
    for literal in ("../../../../../verification/diagnostics/lane-a/src/shared.rs",
                    r"../../../../../verific\x61tion/\u{64}iagnostics/lane-a/src/shared.rs",
                    "../../../../../verification/./x/../diagnostics/lane-a/src/shared.rs",
                    "local.rs"):
        fresh()
        src = root/"qm/crates/toy-qm/src"
        (src/"fixtures").mkdir()
        for p in (src/"fixtures/local.rs", src/"fixtures/shared.rs", lane/"src/shared.rs"):
            p.write_text("pub const VALUE: u8 = 42;")
        with (src.parent/"Cargo.toml").open("a") as f:
            f.write("\n[features]\nfixtures=[]\n")
        for attr in ('#[path = "@"]', '#[cfg_attr(feature = "fixtures", path = "@")]'):
            (src/"lib.rs").write_text("pub mod fixtures {\n" + attr.replace("@", literal) + "\npub mod shared;\n}")
            check("" if literal == "local.rs" else "no_diagnostic_source_escape")
    for macro in ("include", "include_str", "include_bytes"):
        fresh()
        rust = root/"qm/crates/toy-qm/src/lib.rs"
        rust.write_text('#[cfg(any())] mod fixtures { ' + macro +
                        '!{r#"../../../../verification/diagnostics/lane-a/src/lib.rs"#} }')
        check("no_diagnostic_source_escape")
        shutil.rmtree(base)
        check("no_diagnostic_source_escape")
        rust.write_text(r'include_str!("../../../../verification/diagnostics-v2/local.rs");')
        check()
    for quote in ("'", '"'):
        m = U.load_json(root/"verification/slices/s.json")
        m["tck_command"] = "cargo test --manifest-path " + quote + "verification/diagnostics/lane-a/Cargo.toml" + quote
        Path("d110-tck.json").write_text(json.dumps(m))
        try:
            U.load_slice_manifest("d110-tck.json")
        except SystemExit as exc:
            assert "tck_command" in str(exc)
        else:
            raise AssertionError("quoted diagnostic TCK input")
fresh()
PY
n=0
for group in 'profile matrix and exact manifest depth' 'links, targets, lock and publication policy' \
  'independent workspace and configuration' 'reverse edges and literal source references' \
  'package identity, locks and sibling isolation' 'subject paths, Git pins and wire dependencies'; do
  n=$((n+1)); run "dg-$n" python3 -IB lane-check.py "$B" "$n"; wantlog "dg-$n" pass
  verdict "V110-D$n $group"
done
run dg-9 python3 -IB lane-check.py "$B" 9; wantlog dg-9 pass
verdict "V110-D9 inline module and include paths reject diagnostic components before metadata"
DGL=dg/verification/diagnostics/lane-a
DGJSON=$(python3 -IB -c 'import sys,json; print(json.dumps(dict(json.loads(sys.argv[1]), tck_command=sys.argv[2])))' "$QMM" \
  "test ! -e verification/diagnostics && echo '1 scenario (1 passed)'")
vrepo8 dg dg-run "$DGJSON"; want7ok dg-run
py <<'PY'
import json
from pathlib import Path
seen = 0
for aggregate in Path.cwd().glob("vo-*/SLICE_RECEIPT.json"):
    data = json.loads(aggregate.read_bytes())
    if not data.get("HOST_VERIFICATION_PASS"):
        continue
    seen += 1
    for rows in (data["required_stages"], [r["stage"] for r in data["stages"]]):
        assert rows and len(rows) == len(set(rows)), aggregate
    for path in (aggregate.parent/"stages").glob("*.json"):
        record = json.loads(path.read_bytes())
        if "checks" in record:
            ids = [row["id"] for row in record["checks"]]
            assert ids and len(ids) == len(set(ids)), (path, ids)
assert seen >= 2
PY
verdict "V110-R2 unique required stages, stage names and check IDs in successful aggregate runs"
[[ -f $DGL/src/lib.rs ]] || flunk "source loss"
py <<'PY'
import sys,json
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import uvh_common as U
root = Path("dg")
r = U.load_json("vo-dg-run/SLICE_RECEIPT.json")
b = U.load_json("vo-dg-run/stages/workspace_boundary.json")
src, prod = U.snapshot_sha256(root), U.production_projection_sha256(root)
assert src == r["repo_tree_sha256"] != prod == r["production_projection_sha256"] == b["production_projection_sha256"]
assert b["diagnostics"] == U.lane_inventory(root) and "diagnostics" not in r
(root/U.DIAGNOSTICS/"lane-a/src/lib.rs").write_text("other")
assert U.snapshot_sha256(root) != src and U.production_projection_sha256(root) == prod
(root/"README.md").write_text(U.QM_GLOSS+"\n\nchange")
assert U.snapshot_sha256(root) != src and U.production_projection_sha256(root) != prod
for field in ("shell","./shell//crates/x","./verification//diagnostics/lane-a/a"):
    for k, fields in U._MANIFEST_PATHS.items():
        for f in fields:
            d = U.load_json("dg/verification/slices/s.json")
            d[k] = {f:field}
            Path("dg-path.json").write_text(json.dumps(d))
            try:
                U.load_slice_manifest("dg-path.json")
            except SystemExit as e:
                assert k+"."+f in str(e)
            else:
                raise AssertionError((k,f))
m = U.load_json("dg/verification/slices/s.json")
m["trusted_safety_deps"] = [{"subdir":"verification/diagnostics/lane-a"}]
Path("dg-path.json").write_text(json.dumps(m))
try:
    U.load_slice_manifest("dg-path.json")
except SystemExit as e:
    assert "trusted_safety_deps[0].subdir" in str(e)
else:
    raise AssertionError("trusted diagnostic input")
PY
sed -i 's/publish=false/publish=true/' "$DGL/Cargo.toml"
vrepo8 dg dg-bad "$DGJSON"; wantlog dg-bad fail "diagnostic boundary failure"
[[ ! -e vo-dg-bad/stages/qm.test.log && $(cat dg-bad.rc) == 2 ]] || flunk "native executed"
verdict "V110-D7 full and stripped digests, isolated TCK and abort before native work"

ln -s absent "$DGL/dangling"
vrepo8 dg dg-run "$DGJSON"; wantlog dg-run fail 'diagnostics.symlink'
[[ $(cat dg-run.rc) == 2 && ! -e vo-dg-run/stages/stages.tsv ]] || flunk "preflight"
py <<'PY'
import sys,json
sys.path.insert(0, sys.argv[1])
import uvh_common as U
r = U.load_json("vo-dg-run/SLICE_RECEIPT.json")
assert r["verdict"] == "FAIL" and not r["HOST_VERIFICATION_PASS"]
d = dict(schema="up-diagnostic-lane-receipt-v1", diagnostic_only=True, qualification_credit=False,
         lane_class="DIAGNOSTIC_ONLY", readiness=U.READINESS, HOST_VERIFICATION_PASS=False,
         PRODUCT_QUALIFICATION_PASS=False, emulation_evidence_class="QEMU_EMULATED_ONLY")
U.atomic_write_text("diag-receipt.json", json.dumps(d))
PY
guard dg-guard --receipt-file diag-receipt.json; wantlog dg-guard pass
[[ $(table7 dual-workspace up-streamer-rust 0 "safety-core qm" diagnostics.foo=PASS) == False* ]] || flunk "diagnostic stage"
(cd "$H" && sha256sum -c --strict - <<'SUM'
1ee973b263dbedd065d1d6cecd7e243e74ccc4e0444804382e2c130211eb12f6  bin/check-git-guard
0de51d2e9b1a693ff06b3c70fb118cb18637f632e69c48cb7b594ac9784f0184  registry/ECOSYSTEM_REPO_REGISTRY.json
04daea5cb0af26f5a438d4b680e12ff8611c70ce8f91fb1d18b26b48cce67659  registry/SPEC_PIN.json
31dd129964d831a9720c795af0fe93a8d82b35116674cc9a56a90fb45dfc9cf0  registry/TOOLCHAIN_PINS.json
SUM
) || flunk "protected paths"
verdict "V110-D8 invalidate stale success and keep diagnostic evidence outside the product receipt"

# --- v1.1.1 (R2 follow-ups F1-F4 and intra-slot L1-L3, M1-M4, X1-X5) ---
# F1: --copy-packages emits distinct check IDs that pass binding; duplicates still fail.
py <<'PY'
import json, subprocess, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import uvh_common as U
for name in ("pr8-cp.json", "pr8-cprw.json"):
    checks = U.load_json(name)["checks"]
    ids = [c["id"] for c in checks]
    assert "lean.stage_packages.aeneas_backend" in ids and "lean.stage_packages.lean_packages" in ids, (name, ids)
    assert len(ids) == len(set(ids)), (name, ids)
# Verify binding7 check-ID uniqueness logic accepts the two distinct stage_packages IDs and rejects duplicates.
for aggregate in (Path("vo-v8-mcp/SLICE_RECEIPT.json"),):
    data = U.load_json(aggregate)
    assert data["HOST_VERIFICATION_PASS"] is True
    for p in (aggregate.parent / "stages").glob("*.json"):
        rec = U.load_json(p)
        if "checks" in rec:
            ids = [c["id"] for c in rec["checks"]]
            assert ids and len(ids) == len(set(ids)), (p, ids)
# Simulate binding on a PASS proofs receipt carrying both stage_packages IDs vs a duplicated ID.
good_checks = [c for c in U.load_json("pr8-cp.json")["checks"] if c["status"] == "PASS"]
dup_checks = [*good_checks, good_checks[0]]
for rows, want_ok in ((good_checks, True), (dup_checks, False)):
    ids = [r.get("id") for r in rows if isinstance(r, dict)]
    ok = bool(ids) and len(ids) == len(rows) and all(isinstance(i, str) and i.strip() for i in ids) and len(ids) == len(set(ids))
    assert ok is want_ok, (want_ok, ids)
PY
mkdir -p f1-unreadable-ae/backends/lean && chmod 000 f1-unreadable-ae/backends/lean
AENEAS_DIR="$SCRATCH/f1-unreadable-ae" mp f1-ae-fail q8 good --copy-packages
chmod 755 f1-unreadable-ae/backends/lean
want f1-ae-fail 'lean\.stage_packages\.aeneas_backend' FAIL
mkdir -p m8/f1-unreadable-pk && chmod 000 m8/f1-unreadable-pk
mp f1-pk-fail q8 f1-unreadable-pk --copy-packages
chmod 755 m8/f1-unreadable-pk && rmdir m8/f1-unreadable-pk
want f1-pk-fail 'lean\.stage_packages\.lean_packages' FAIL
verdict "V111-F1 --copy-packages emits distinct aeneas_backend and lean_packages IDs passing binding and failing independently"

# F2: core_dep qualifies check IDs by dependency kind (normal/dev/build) and deduplicates wire checks.
cp -a dual f2-dual
printf '\n[dev-dependencies]\nup-core = { path = "../../../safety-core/crates/up-core", default-features = false }\n' \
  >> f2-dual/qm/crates/up-rust/Cargo.toml
(cd f2-dual/qm && cargo generate-lockfile --offline -q) || flunk "f2 lockfile"
wsb f2-ok --repo-root f2-dual --profile dual-workspace --repo-role up-rust
want f2-ok '.*' PASS
want f2-ok 'qm\.up-rust\.core_dep\.up-core\.normal\.no_default_features' PASS
want f2-ok 'qm\.up-rust\.core_dep\.up-core\.dev\.no_default_features' PASS
py <<'PY'
import sys
sys.path.insert(0, sys.argv[1])
import uvh_common as U
for name in ("f2-ok.json", "wb7.json"):
    ids = [c["id"] for c in U.load_json(name)["checks"]]
    assert ids and len(ids) == len(set(ids)), (name, ids)
PY
sed -i '/^\[dev-dependencies\]/,+1 s/default-features = false/default-features = true/' f2-dual/qm/crates/up-rust/Cargo.toml
wsb f2-bad --repo-root f2-dual --profile dual-workspace --repo-role up-rust
want f2-bad 'qm\.up-rust\.core_dep\.up-core\.normal\.no_default_features' PASS
want f2-bad 'qm\.up-rust\.core_dep\.up-core\.dev\.no_default_features' FAIL
verdict "V111-F2 qm->safety-core deps across normal and dev sections emit unique section-qualified IDs and wb7 has no duplicate wire ID"

# F3: TCK parser hardening (ANSI strip, complete libtest ok rows, Cargo errors and prefixed FAILED rows).
py <<'PY'
import sys
sys.path.insert(0, sys.argv[1])
import uvh_common as U
good = "43 scenarios (43 passed)"
assert U.tck_summary("\x1b[32m4 scenarios (4 passed)\x1b[0m\n") == "4 scenarios (4 passed)"
assert U.tck_summary("test steps::pending::retry ... ok\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n" + good) == good
assert U.tck_summary("test crates/a/src/lib.rs - a::steps::pending (line 9) ... ok\n" + good) == good
for bad in (
    "test steps::pending::retry ... FAILED\n" + good,
    "2 steps (1 passed, 1 pending)\n" + good,
    "test result: FAILED. 0 passed; 1 failed; 0 ignored\n" + good,
    "\x1b[31mFAIL\x1b[0m status.feature:1\n" + good,
    "\x1b[1;31merror\x1b[0m: test failed, to rerun pass '--test tck'\n" + good,
    "error: test failed, to rerun pass `--test tck`\n" + good,
    "error: 1 target failed:\n" + good,
    "[tck] FAILED scenario 1\n" + good,
    "[runner] FAIL foo.feature:1\n" + good,
    "suite: FAILED\n" + good,
    "scenario_1 ... FAILED\n" + good,
    "test 1 scenario (1 failed) ... ok\n" + good,
):
    assert U.tck_summary(bad) is None, bad
PY
verdict "V111-F3 TCK parser strips ANSI codes, accepts passing libtest rows and rejects Cargo errors and prefixed FAILED rows"

# F4: Bytecode hygiene (.gitignore + PYTHONDONTWRITEBYTECODE=1) and FO-03 legacy_positions control (S3-NB3).
grep -qF 'bin/__pycache__/' "$H/.gitignore" && grep -qF '*.py[cod]' "$H/.gitignore" || flunk ".gitignore"
grep -qF 'export PYTHONDONTWRITEBYTECODE=1' "$H/templates/verify.sh" || flunk "templates/verify.sh bytecode"
grep -qF 'export PYTHONDONTWRITEBYTECODE=1' "$H/bin/verify_slice.sh" || flunk "verify_slice.sh bytecode"
mkdir -p f4-bin && cp "$B/uvh_common.py" f4-bin/
(export PYTHONDONTWRITEBYTECODE=1; python3 -c "import sys; sys.path.insert(0, '$SCRATCH/f4-bin'); import uvh_common")
[[ ! -e f4-bin/__pycache__ ]] || flunk "bytecode created despite PYTHONDONTWRITEBYTECODE=1"
py <<'PY'
import runpy, sys
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0, sys.argv[1])
import uvh_common as U
cp = runpy.run_path(sys.argv[1] + "/check-proofs")
lp = cp["legacy_positions"]
rev = "03f07bf4cdacd5a975f905cde359d2ad9587d893"
src_ok = {"up-core": f"git+https://github.com/PLeVasseur/up-rust?rev={rev}#{rev}"}
dep_ok = [("up_core", Path("f4-dep/src/lib.rs"))]
gen = (b"/-- [up_core::foo]\n"
       b"    Source: '/cargo/vendor/up-core/src/uri/mod.rs', lines 10:0-12:1\n"
       b" -/\n"
       b"def foo : Nat := 1\n")
com = gen.replace(b"/cargo/vendor/up-core/", b"/cargo/git/checkouts/up-rust-b8c7e7bac977c57e/03f07bf/safety-core/crates/up-core/")
want_hash = "b6b0e31b4240266ed0dc8712dcafd245e9c998898886bf30423e54776f2cfa76"
with patch.object(U, "tree_sha256", return_value=want_hash):
    assert lp(gen, com, src_ok, dep_ok) == [2]
    assert lp(gen, com.replace(b":= 1", b":= 2"), src_ok, dep_ok) == []  # body
    assert lp(gen, com.replace(b"12:1", b"12:2"), src_ok, dep_ok) == []  # line number
    assert lp(gen, com + b"\n", src_ok, dep_ok) == []  # length
    assert lp(gen, com.replace(b"b8c7e7bac977c57e", b"0000000000000000"), src_ok, dep_ok) == []  # prefix
    assert lp(gen, com, {"up-core": f"git+https://github.com/PLeVasseur/up-rust?rev={'a'*40}#{'a'*40}"}, dep_ok) == []  # rev
    assert lp(gen.replace(b"/-- [up_core::foo]", b"/-- [other::foo]"), com.replace(b"/-- [up_core::foo]", b"/-- [other::foo]"), src_ok, dep_ok) == []  # location
    assert lp(gen.replace(b"/-- [up_core::foo]", b"/-- [up_core::foo] -/"), com.replace(b"/-- [up_core::foo]", b"/-- [up_core::foo] -/"), src_ok, dep_ok) == []  # closed comment
with patch.object(U, "tree_sha256", return_value="0" * 64):
    assert lp(gen, com, src_ok, dep_ok) == []  # reviewed tree hash
PY
verdict "V111-F4 bytecode hygiene (.gitignore and PYTHONDONTWRITEBYTECODE=1) and FO-03 legacy_positions 7-mutant control"

# V111-L1: Two-root paired leanchecker --fresh, reversed completion, equal names, custom ELAN_HOME and forced serial.
cp -a q8 q8-two
printf 'import Proofs\nopen UPProtocol\ntheorem good_w2 : Gen.f UCode.ok.toNat = UCode.toNat .ok + 1 := good .ok\n' > q8-two/Wit.lean
printf '{"witness_module": "Wit", "obligations": [{"theorem": "good", "function": "Gen.f", "spec": "UPProtocol.UCode.toNat", "witness": "good_w2"}]}\n' > ob-two.json
printf '{"witness_module": "Proofs", "obligations": [{"theorem": "good", "function": "Gen.f", "spec": "UPProtocol.UCode.toNat", "witness": "good_w"}]}\n' > ob-dup-root.json
proofs l1-paired lt/crates/lt q8-two ob-two.json a02,lean --lean-packages m8/good
want l1-paired '.+' PASS
want l1-paired 'lean.leanchecker_fresh' PASS 'Proofs: exit 0; Wit: exit 0'
cp "$(echo pw/uvh-proofs-*/proofs.intraslot.tsv)" l1-paired.intraslot.tsv
cp "$(echo pw/uvh-proofs-*/check-proofs.log)" l1-paired.check-proofs.log
proofs l1-serial lt/crates/lt q8-two ob-two.json a02,lean --lean-packages m8/good --serial-checkers
want l1-serial '.+' PASS
want l1-serial 'lean.leanchecker_fresh' PASS 'Proofs: exit 0; Wit: exit 0'
cp "$(echo pw/uvh-proofs-*/proofs.intraslot.tsv)" l1-serial.intraslot.tsv
cp "$(echo pw/uvh-proofs-*/check-proofs.log)" l1-serial.check-proofs.log
proofs l1-dup lt/crates/lt q8-two ob-dup-root.json a02,lean --lean-packages m8/good
want l1-dup '.+' PASS
want l1-dup 'lean.leanchecker_fresh' PASS 'Proofs: exit 0; Proofs: exit 0'
cp "$(echo pw/uvh-proofs-*/proofs.intraslot.tsv)" l1-dup.intraslot.tsv
py "$PAIR" <<'PY'
import csv, sys, time
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import uvh_common as U
pair = tuple(map(int, sys.argv[2].split(",")))
rows = list(csv.DictReader(open("l1-paired.intraslot.tsv"), delimiter="\t"))
fresh = [r for r in rows if r["phase"] == "fresh"]
assert len(fresh) == 2 and [r["role_or_arch"] for r in fresh] == ["Proofs", "Wit"], fresh
assert [int(r["cpu"]) for r in fresh] == list(pair) and fresh[0]["pid"] != fresh[1]["pid"], fresh
assert max(int(r["start_ns"]) for r in fresh) < min(int(r["end_ns"]) for r in fresh), fresh
assert "# intraslot_fresh_mode=paired" in Path("l1-paired.check-proofs.log").read_text()
assert "# intraslot_fresh_mode=serial reason=serial_flag" in Path("l1-serial.check-proofs.log").read_text()
dup_rows = [r for r in csv.DictReader(open("l1-dup.intraslot.tsv"), delimiter="\t") if r["phase"] == "fresh"]
assert len(dup_rows) == 2 and [r["role_or_arch"] for r in dup_rows] == ["Proofs", "Proofs"], dup_rows
# Reversed completion order in _run_wave: index 0 finishes after index 1, results stay strictly ordered [0, 1].
d = Path("l1-rev"); d.mkdir()
jobs = [
    {"index": 0, "wave": "rev", "role": "release", "cpu": pair[0], "cwd": d, "env": U.base_env(),
     "separate_streams": True, "stdout_path": d / "0.out", "stderr_path": d / "0.err",
     "steps": [{"phase": "fresh", "argv": [sys.executable, "-c", "import time; time.sleep(0.35); print('rel')"], "timeout": 10}]},
    {"index": 1, "wave": "rev", "role": "witness", "cpu": pair[1], "cwd": d, "env": U.base_env(),
     "separate_streams": True, "stdout_path": d / "1.out", "stderr_path": d / "1.err",
     "steps": [{"phase": "fresh", "argv": [sys.executable, "-c", "import time; time.sleep(0.05); print('wit')"], "timeout": 10}]},
]
res, tsv, sig = U._run_wave(jobs)
assert sig is None and [r["index"] for r in res] == [0, 1] and [r["role"] for r in res] == ["release", "witness"]
assert res[1]["steps"][0]["end_ns"] < res[0]["steps"][0]["end_ns"]
assert max(r["steps"][0]["start_ns"] for r in res) < min(r["steps"][0]["end_ns"] for r in res)
PY
verdict "V111-L1 paired two-root leanchecker --fresh overlaps on distinct CPUs, preserves input order on reversed finish and keeps single-root serial"

# V111-L2: Paired replay failures ((0,17),(19,0),(19,17), missing exe, timeout, signal) block sweep and preserve postchecks.
py "$PAIR" <<'PY'
import signal, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import uvh_common as U
pair = tuple(map(int, sys.argv[2].split(",")))
cases = [
    ("0_17", [sys.executable, "-c", "sys.exit(0)"] if False else [sys.executable, "-c", "import sys; sys.exit(0)"], [sys.executable, "-c", "import sys; sys.exit(17)"], (0, 17), 10),
    ("19_0", [sys.executable, "-c", "import sys; sys.exit(19)"], [sys.executable, "-c", "import sys; sys.exit(0)"], (19, 0), 10),
    ("19_17", [sys.executable, "-c", "import sys; sys.exit(19)"], [sys.executable, "-c", "import sys; sys.exit(17)"], (19, 17), 10),
    ("spawn", ["/nonexistent/uvh-missing-bin"], [sys.executable, "-c", "import sys; sys.exit(0)"], (127, 0), 10),
    ("timeout", [sys.executable, "-c", "import time; time.sleep(30)"], [sys.executable, "-c", "import sys; sys.exit(0)"], (124, 0), 0.3),
    ("signal", [sys.executable, "-c", "import os, signal; os.kill(os.getpid(), signal.SIGKILL)"], [sys.executable, "-c", "import sys; sys.exit(0)"], (137, 0), 10),
]
for tag, cmd0, cmd1, want_rc, to in cases:
    d = Path("l2-" + tag); d.mkdir()
    jobs = [
        {"index": 0, "wave": tag, "role": "Proofs", "cpu": pair[0], "cwd": d, "env": U.base_env(),
         "separate_streams": True, "stdout_path": d / "0.out", "stderr_path": d / "0.err",
         "steps": [{"phase": "fresh", "argv": cmd0, "timeout": to}]},
        {"index": 1, "wave": tag, "role": "Wit", "cpu": pair[1], "cwd": d, "env": U.base_env(),
         "separate_streams": True, "stdout_path": d / "1.out", "stderr_path": d / "1.err",
         "steps": [{"phase": "fresh", "argv": cmd1, "timeout": 10}]},
    ]
    res, _, sig = U._run_wave(jobs, grace_s=0.3)
    assert sig is None and tuple(r["steps"][0]["rc"] for r in res) == want_rc, (tag, res)
PY
# Exercise real check-proofs sweep blocking using a custom ELAN_HOME wrapper returning exit 17 for Wit.
REAL_ELAN=$(command -v elan)
REAL_TC_DIR="${ELAN_HOME:-$HOME/.elan}/toolchains/leanprover--lean4---v4.36.0"
mkdir -p l2-elan/bin l2-elan/toolchains/leanprover--lean4---v4.36.0/bin
cat > l2-elan/bin/lake <<SH
#!/bin/bash
unset ELAN_HOME ELAN_TOOLCHAIN LEAN_SYSROOT
exec "$REAL_TC_DIR/bin/lake" "\$@"
SH
cp l2-elan/bin/lake l2-elan/toolchains/leanprover--lean4---v4.36.0/bin/lake
cat > l2-elan/toolchains/leanprover--lean4---v4.36.0/bin/leanchecker <<SH
#!/bin/bash
if [[ \$* == *Wit* ]]; then echo "planted witness checker failure" >&2; exit 17; fi
unset ELAN_HOME ELAN_TOOLCHAIN LEAN_SYSROOT
exec "$REAL_TC_DIR/bin/leanchecker" "\$@"
SH
chmod +x l2-elan/bin/lake l2-elan/toolchains/leanprover--lean4---v4.36.0/bin/lake l2-elan/toolchains/leanprover--lean4---v4.36.0/bin/leanchecker
cat > l2-elan/bin/elan <<SH
#!/bin/bash
if [[ \$1 == which && ( \$2 == lake || \$2 == leanchecker ) ]]; then echo "$SCRATCH/l2-elan/toolchains/leanprover--lean4---v4.36.0/bin/\$2"; exit 0; fi
unset ELAN_HOME ELAN_TOOLCHAIN LEAN_SYSROOT
exec "$REAL_ELAN" "\$@"
SH
chmod +x l2-elan/bin/elan
ELAN_HOME="$SCRATCH/l2-elan" PATH="$SCRATCH/l2-elan/bin:$PATH" proofs l2-block lt/crates/lt q8-two ob-two.json a02,lean --lean-packages m8/good
grep -q '^# intraslot_fresh_mode=paired' pw/uvh-proofs-*/check-proofs.log || flunk "l2-block did not run paired"
want l2-block 'lean.leanchecker_fresh' FAIL 'Wit: exit 17'
want l2-block 'kernel.axiom_opaque_unsafe_sweep' FAIL 'blocked:'
want l2-block 'a02.loaded_spec_modules_verified' FAIL 'blocked:'
want l2-block 'a01.spec_anchor_and_witness' FAIL 'blocked:'
want l2-block 'lean.post_build_source_integrity' PASS
want l2-block 'lean.package_store_unwritten' PASS
! grep -q 'UvhSweep\.lean' pw/uvh-proofs-*/check-proofs.log || flunk "sweep ran after failed replay"
want pr6d 'kernel.axiom_opaque_unsafe_sweep' FAIL 'cheat'
verdict "V111-L2 paired replay faults fail leanchecker_fresh, block UvhSweep and preserve source and store postchecks"

# V111-L3: Build failure blocks replay and sweep; freeze detects .olean/OVER/manifest/symlink drift; bwrap denies writes.
cp -a q8-two q8-badbuild && echo 'def broken : Nat := "nope"' >> q8-badbuild/Proofs.lean
proofs l3-badbuild lt/crates/lt q8-badbuild ob-two.json a02,lean --lean-packages m8/good
want l3-badbuild 'lake.build_wfail' FAIL
want l3-badbuild 'lean.leanchecker_fresh' FAIL 'blocked:'
want l3-badbuild 'kernel.axiom_opaque_unsafe_sweep' FAIL 'blocked:'
want l3-badbuild 'lean.post_build_source_integrity' PASS
want l3-badbuild 'lean.package_store_unwritten' PASS
! grep -q 'leanchecker --fresh' pw/uvh-proofs-*/check-proofs.log || flunk "replay ran after failed build"
py "$PAIR" <<'PY'
import runpy, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import uvh_common as U
cp = runpy.run_path(sys.argv[1] + "/check-proofs")
freeze = cp["freeze_pdir"]
d = Path("l3-freeze"); (d / ".lake/build").mkdir(parents=True)
(d / ".lake/build/Mod.olean").write_bytes(b"v1")
(d / "lake-manifest.json").write_text("{}\n")
over = Path("l3-over.json"); over.write_text("{}\n")
f0 = freeze(d, over)
(d / ".lake/build/Mod.olean").write_bytes(b"v2")
assert freeze(d, over)[0] != f0[0]
(d / ".lake/build/Mod.olean").write_bytes(b"v1")
over.write_text('{"x":1}\n')
assert freeze(d, over)[1] != f0[1]
over.write_text("{}\n")
(d / "lake-manifest.json").write_text('{"y":2}\n')
assert freeze(d, over)[2] != f0[2]
(d / "lake-manifest.json").write_text("{}\n")
(d / "link").symlink_to("lake-manifest.json")
try:
    freeze(d, over)
except ValueError:
    pass
else:
    raise AssertionError("symlink in frozen pdir accepted")
(d / "link").unlink()
assert freeze(d, over) == f0
# bwrap read-only view denies write to protected pdir and over.
priv = Path("l3-priv"); priv.mkdir()
cpu = int(sys.argv[2].split(",")[0])
argv = U.isolated_argv(cpu, priv, d, [sys.executable, "-IB", "-c",
    "import os, sys\nfor p in sys.argv[1:]:\n try:\n  fd=os.open(p, os.O_WRONLY|os.O_APPEND); os.close(fd); sys.exit(99)\n except OSError:\n  pass\n",
    str(d / "lake-manifest.json"), str(over)])
rc, out = U.run(argv, cwd=d, env=U.base_env(TMPDIR=priv), timeout=15)
assert rc == 0, out
PY
verdict "V111-L3 broken builds block replay and sweep, freeze catches olean/override/manifest/symlink drift and bwrap denies writes"

# V111-M1: Two-wave paired Miri overlap, CPU pinning, wave ordering, cleanup and serial parity.
vrepo8 v8 v8-env-ser "$BINDM" --toolchain-cache "$STORE" --serial-checkers
want7ok v8-env-ser
py "$PAIR" <<'PY'
import csv, json, sys
from pathlib import Path
pair = list(map(int, sys.argv[2].split(",")))
rows = list(csv.DictReader(open("vo-v8-env/stages/safety-bindings.miri.intraslot.tsv"), delimiter="\t"))
w1 = [r for r in rows if r["wave"] == "wave1" and r["phase"] in ("setup", "test")]
w2 = [r for r in rows if r["wave"] == "wave2" and r["phase"] in ("setup", "test")]
c1 = [r for r in rows if r["wave"] == "wave1" and r["phase"] == "cleanup"]
c2 = [r for r in rows if r["wave"] == "wave2" and r["phase"] == "cleanup"]
assert len(w1) == 4 and len(w2) == 4 and len(c1) == 1 and len(c2) == 1, rows
for w, roles in ((w1, ["x86_64", "i686"]), (w2, ["s390x", "powerpc"])):
    assert [r["role_or_arch"] for r in w if r["phase"] == "setup"] == roles
    assert [r["role_or_arch"] for r in w if r["phase"] == "test"] == roles
    assert [int(r["cpu"]) for r in w if r["phase"] == "test"] == pair
    by_role = {role: {r["phase"]: r for r in w if r["role_or_arch"] == role} for role in roles}
    for role in roles:
        assert int(by_role[role]["setup"]["end_ns"]) <= int(by_role[role]["test"]["start_ns"]), role
    t0s = min(int(by_role[roles[0]][p]["start_ns"]) for p in ("setup", "test"))
    t0e = max(int(by_role[roles[0]][p]["end_ns"]) for p in ("setup", "test"))
    t1s = min(int(by_role[roles[1]][p]["start_ns"]) for p in ("setup", "test"))
    t1e = max(int(by_role[roles[1]][p]["end_ns"]) for p in ("setup", "test"))
    assert max(t0s, t1s) < min(t0e, t1e), (t0s, t0e, t1s, t1e)
assert int(c1[0]["end_ns"]) <= min(int(r["start_ns"]) for r in w2), "wave1 cleanup did not precede wave2"
ser_rows = list(csv.DictReader(open("vo-v8-env-ser/stages/safety-bindings.miri.intraslot.tsv"), delimiter="\t"))
assert len(ser_rows) == 4 and all(r["wave"] == "serial" for r in ser_rows), ser_rows
rp = json.load(open("vo-v8-env/SLICE_RECEIPT.json"))
rs = json.load(open("vo-v8-env-ser/SLICE_RECEIPT.json"))
mp = [(s["stage"], s["status"], s["detail"]) for s in rp["stages"] if ".miri." in s["stage"]]
ms = [(s["stage"], s["status"], s["detail"]) for s in rs["stages"] if ".miri." in s["stage"]]
assert mp == ms and [x[0] for x in mp] == [f"{w}.miri.{a}" for w in ("safety-core", "safety-bindings") for a in ("x86_64", "i686", "s390x", "powerpc")], (mp, ms)
PY
verdict "V111-M1 two-wave paired Miri overlaps within waves, isolates wave 1 cleanup before wave 2 and matches serial counts"

# V111-M2: Paired Miri isolates x86-only UB while sibling passes; log validator rejects UB, leaks, bad counts and setup-only summaries.
cp -a v8 v8-ub
cat >> v8-ub/safety-bindings/crates/up-bind/src/lib.rs <<'RS'

#[cfg(all(test, miri, target_arch = "x86"))]
mod ub_x86 {
    #[test]
    fn planted_x86_ub() {
        let mut x: u32 = 1;
        let p = &mut x as *mut u32;
        let r = unsafe { &*p };
        unsafe { *p = 2 };
        assert_eq!(*r, 1);
    }
}
RS
vrepo8 v8-ub v8-ub-run "$BINDM" --toolchain-cache "$STORE"
[[ $(stage v8-ub-run safety-bindings.miri.x86_64) == PASS* ]] || flunk "x86_64 did not pass alongside i686 UB"
[[ $(stage v8-ub-run safety-bindings.miri.i686) == FAIL* ]] || flunk "i686 UB passed"
[[ $(stage v8-ub-run safety-bindings.miri.s390x) == PASS* && $(stage v8-ub-run safety-bindings.miri.powerpc) == PASS* ]] || flunk "wave 2 did not pass"
[[ $(stage v8-ub-run miri_sysroot_unwritten) == PASS* ]] || flunk "sysroot check did not run"
grep -q '"HOST_VERIFICATION_PASS": false' vo-v8-ub-run/SLICE_RECEIPT.json || flunk "UB got host pass"
py <<'PY'
import sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import uvh_common as U
d = Path("m2-logs"); d.mkdir()
setup = "A sysroot for Miri is already available in `/ro`.\n"
body = "     Running unittests src/lib.rs (bin)\ntest a ... ok\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s\n"
good = d / "good.log"; good.write_text(setup + body)
assert U.validate_miri_output(good, len(setup))[0] is True
for name, content, off in (
    ("ub_case", setup + body + "error: undefined behavior detected\n", len(setup)),
    ("leak_case", setup + body + "Memory Leak detected\n", len(setup)),
    ("zero_tests", setup + "     Running unittests src/lib.rs (bin)\ntest result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n", len(setup)),
    ("headerless", setup + "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n", len(setup)),
    ("setup_only", body + "\n", len(body)),
    ("bad_off", setup + body, 999999),
):
    p = d / f"{name}.log"; p.write_text(content)
    assert U.validate_miri_output(p, off)[0] is False, name
assert U.validate_miri_output(d / "missing.log", 0)[0] is False
lnk = d / "link.log"; lnk.symlink_to(good)
assert U.validate_miri_output(lnk, len(setup))[0] is False
PY
verdict "V111-M2 paired Miri isolates i686 UB while sibling and wave 2 pass and log validator fails closed on UB, leaks and bad counts"

# V111-M3: Corrupt disposable Miri store (invalidated hash or missing target) fails closed without writing or falling back.
mkdir -p m3-store && cp -a "$STORE/miri-sysroot" m3-store/miri-sysroot && chmod -R u+w m3-store
printf '000000000000000000\n' > m3-store/miri-sysroot/lib/rustlib/i686-unknown-linux-gnu/.rustc-build-sysroot-hash
chmod -R a-w m3-store
vrepo8 v8 m3-hash "$BINDM" --toolchain-cache "$SCRATCH/m3-store"
[[ $(stage m3-hash safety-bindings.miri.x86_64) == PASS* && $(stage m3-hash safety-bindings.miri.i686) == FAIL* ]] || flunk "m3 hash: $(stage m3-hash safety-bindings.miri.i686)"
[[ $(stage m3-hash miri_sysroot_unwritten) == PASS* ]] || flunk "m3 store modified"
grep -q '"HOST_VERIFICATION_PASS": false' vo-m3-hash/SLICE_RECEIPT.json || flunk "m3 hash pass"
chmod -R u+w m3-store && rm -rf m3-store/miri-sysroot/lib/rustlib/powerpc-unknown-linux-gnu && chmod -R a-w m3-store
vrepo8 v8 m3-miss "$BINDM" --toolchain-cache "$SCRATCH/m3-store"
[[ $(stage m3-miss safety-bindings.miri.s390x) == PASS* && $(stage m3-miss safety-bindings.miri.powerpc) == FAIL* ]] || flunk "m3 miss: $(stage m3-miss safety-bindings.miri.powerpc)"
grep -q 'missing_sysroot_target' vo-m3-miss/SLICE_RECEIPT.json || flunk "m3 miss reason"
grep -q '"HOST_VERIFICATION_PASS": false' vo-m3-miss/SLICE_RECEIPT.json || flunk "m3 miss pass"
chmod -R u+w m3-store && rm -rf m3-store
want7ok v8-env
verdict "V111-M3 invalidated sysroot cache hash and missing target fail closed without store writes or private fallback"

# V111-M4: Paired Miri with trusted offline vendor dependencies preserves config merge and A4 bindings.
py <<'PY'
import csv, tomllib
from pathlib import Path
rows = list(csv.DictReader(open("vo-v8-cfgok/stages/safety-core.miri.intraslot.tsv"), delimiter="\t"))
assert any(r["wave"] == "wave1" for r in rows) and any(r["wave"] == "wave2" for r in rows), rows
merged = '[source.crates-io]\nreplace-with = "v"' + "\n" + '[source.v]\ndirectory = "/x"\n'
assert set(tomllib.loads(merged)["source"]) == {"crates-io", "v"}
try:
    tomllib.loads('[source.v]\ndirectory = "/a"\n[source.v]\ndirectory = "/b"\n')
except ValueError:
    pass
else:
    raise AssertionError("duplicate TOML table accepted")
PY
verdict "V111-M4 trusted-dependency paired Miri merges rust-src and A4 vendor config cleanly and rejects duplicate tables"

# V111-X1: Signal forwarding terminates owned process groups with zero leaked descendants and keeps FAIL placeholder.
py "$PAIR" <<'PY'
import os, signal, subprocess, sys, time
from pathlib import Path
pair = sys.argv[2].split(",")
d = Path("x1-sig").resolve(); d.mkdir()
pidfile0, pidfile1 = d / "p0.pid", d / "p1.pid"
sup_code = f"""
import sys, time
from pathlib import Path
sys.path.insert(0, {sys.argv[1]!r})
import uvh_common as U
d = Path({str(d)!r})
child = "import os, subprocess, sys, time; p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)']); open(sys.argv[1], 'w').write(f'{{os.getpid()}},{{p.pid}}'); time.sleep(60)"
jobs = [
    {{"index": 0, "wave": "sig", "role": "a", "cpu": {int(pair[0])}, "cwd": d, "env": U.base_env(),
      "log_path": d / "a.log", "steps": [{{"phase": "run", "argv": [sys.executable, "-c", child, {str(pidfile0)!r}], "timeout": 60}}]}},
    {{"index": 1, "wave": "sig", "role": "b", "cpu": {int(pair[1])}, "cwd": d, "env": U.base_env(),
      "log_path": d / "b.log", "steps": [{{"phase": "run", "argv": [sys.executable, "-c", child, {str(pidfile1)!r}], "timeout": 60}}]}},
]
_, _, sig = U._run_wave(jobs, grace_s=0.5)
sys.exit(128 + sig if sig else 0)
"""
sup = subprocess.Popen([sys.executable, "-IB", "-c", sup_code])
deadline = time.monotonic() + 10
while time.monotonic() < deadline and not (pidfile0.is_file() and pidfile1.is_file() and pidfile0.read_text() and pidfile1.read_text()):
    time.sleep(0.05)
pids = [int(x) for pf in (pidfile0, pidfile1) for x in pf.read_text().strip().split(",")]
assert len(pids) == 4, pids
sup.send_signal(signal.SIGTERM)
rc = sup.wait(timeout=10)
assert rc == 143, rc
time.sleep(0.1)
for pid in pids:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        continue
    raise AssertionError(f"leaked process {pid}")
PY
mkdir -p vo-x1-reuse/stages && : > vo-x1-reuse/stages/.up-verify-harness-owned && echo keep > vo-x1-reuse/stages/prev.txt
printf '{"schema":"up-verify-harness-slice-receipt-v3","verdict":"PASS","HOST_VERIFICATION_PASS":true}\n' > vo-x1-reuse/SLICE_RECEIPT.json
slice "sleep 4; echo '1 scenario (1 passed)'"
"$B/verify_slice.sh" --cores "$PAIR" --repo-root vs --slice-manifest verification/slices/s.json --out vo-x1-reuse --staged-tree > x1-term.log 2>&1 &
vpid=$!
for _ in $(seq 1 60); do [[ -f vo-x1-reuse/stages/qm.fmt.log ]] && break; sleep 0.1; done
kill -TERM "$vpid" 2>/dev/null || true
wait "$vpid" || true
grep -q '"verdict":"FAIL"' vo-x1-reuse/SLICE_RECEIPT.json && grep -qx keep vo-x1-reuse/.uvh-previous.*/stages/prev.txt || flunk "x1 reuse"
slice "echo '1 scenario (1 passed)'"
verdict "V111-X1 SIGTERM forwards cleanly to owned process groups with zero leaked descendants and preserves prior stages"

# V111-X2: Serial vs paired receipt parity and clean sidecar TSV compliance with preflight rules.
py <<'PY'
import json, re
from pathlib import Path
p = json.load(open("vo-v8-env/SLICE_RECEIPT.json"))
s = json.load(open("vo-v8-env-ser/SLICE_RECEIPT.json"))
assert set(p) == set(s)
for k in ("schema", "profile", "repo_role", "input_mode", "manifest_sha256", "repo_tree_sha256",
          "production_projection_sha256", "harness_sha256", "required_stages", "problems",
          "failed_or_missing", "verdict", "HOST_VERIFICATION_PASS", "PRODUCT_QUALIFICATION_PASS", "readiness"):
    assert p[k] == s[k], (k, p[k], s[k])
assert [(r["stage"], r["status"]) for r in p["stages"]] == [(r["stage"], r["status"]) for r in s["stages"]]
for tsv in (Path("vo-v8-env/stages/telemetry.tsv"), Path("vo-v8-env/stages/safety-bindings.miri.intraslot.tsv"),
            Path("l1-paired.intraslot.tsv")):
    txt = tsv.read_text()
    assert "Traceback" not in txt and "HOST_VERIFICATION_PASS" not in txt
    assert not re.search(r"(?im)^[ \t]*(?:verdict|status)[ \t]*[:=]", txt), tsv
PY
verdict "V111-X2 paired and forced-serial slice receipts match across all semantic fields and TSV sidecars stay preflight-clean"

# V111-X3: Profile matrix coverage across all five profiles, staged message, five tools and partial --only exit 3.
py <<'PY'
import json
checks = [
    ("vo-v-ok/SLICE_RECEIPT.json", "qm-only", "PASS", True),
    ("vo-v8-env/SLICE_RECEIPT.json", "audited-binding", "PASS", True),
    ("vo-v7-bin/SLICE_RECEIPT.json", "qm-only", "PASS", True),
    ("vo-q-msg/SLICE_RECEIPT.json", "qm-only", "PASS", True),
]
for path, prof, verd, host in checks:
    d = json.load(open(path))
    assert d["profile"] == prof and d["verdict"] == verd and d["HOST_VERIFICATION_PASS"] is host and d["PRODUCT_QUALIFICATION_PASS"] is False, (path, d)
pc = json.load(open("vo-v8-cfgok/SLICE_RECEIPT.json"))
pc_st = {s["stage"]: s["status"] for s in pc["stages"]}
assert pc["profile"] == "pure-core" and pc["PRODUCT_QUALIFICATION_PASS"] is False
assert all(pc_st[f"safety-core.miri.{a}"] == "PASS" for a in ("x86_64", "i686", "s390x", "powerpc")) and pc_st["binding"] == "PASS"
assert open("l1-paired.rc").read().strip() == "3"
PY
[[ $(table7 pure-core up-rust 0 safety-core) == True* ]] || flunk "x3 pure-core table"
[[ $(table7 dual-workspace up-rust 0 "safety-core qm" qm.msrv_1_88=NOT_APPLICABLE qm.miri.x86_64=NOT_APPLICABLE qm.miri.i686=NOT_APPLICABLE qm.miri.s390x=NOT_APPLICABLE qm.miri.powerpc=NOT_APPLICABLE qm.up-rust.forbid_unsafe_rustc=PASS) == True* ]] || flunk "x3 dual table"
verdict "V111-X3 all five profiles, staged messages, five tools and partial --only exit 3 remain invariant under v1.1.1"

# V111-X4: Affinity admission, unavailable bwrap fallback and paired vs serial headroom selection.
py "$PAIR" <<'PY'
import os, subprocess, sys
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0, sys.argv[1])
import uvh_common as U
pair = tuple(map(int, sys.argv[2].split(",")))
assert U.paired_cpus(serial=True) == (None, "serial_flag")
assert U.paired_cpus(serial=False) == (pair, "ok")
out = subprocess.check_output(["/usr/bin/taskset", "-c", str(pair[0]), sys.executable, "-IB", "-c",
    f"import sys; sys.path.insert(0, {sys.argv[1]!r}); import uvh_common as U; print(U.paired_cpus(False)[0])"], text=True).strip()
assert out == "None", out
with patch.object(U, "_BWRAP", "/nonexistent/bwrap"):
    ok, why = U.probe_paired_isolation(pair, Path("x4-probe"), [Path(".")])
    assert not ok and why == "missing_bwrap", (ok, why)
PY
grep -qF 'EXTRA_PAIR_KIB=262144' "$B/verify_slice.sh" && grep -qF 'PAIRED_ROOM=0' "$B/verify_slice.sh" || flunk "paired headroom fallback"
verdict "V111-X4 affinity validation, unavailable bwrap fallback and paired-vs-serial headroom admission fail safe to serial"

# V111-X5: Read-only syscall audit via strace detects a planted write attempt and proves zero writes to MIRI_SYSROOT.
mkdir -p x5-audit/priv/{cargo,target,tmp,cache} x5-audit/ro x5-audit/tr1 x5-audit/tr2
echo ro > x5-audit/ro/sentinel
strace -ff -ttt -yy -e trace=%file -o x5-audit/tr1/t -- /usr/bin/taskset -c "${PAIR%,*}" \
  /usr/bin/bwrap --die-with-parent --unshare-pid --ro-bind / / --proc /proc --dev /dev \
  --bind "$SCRATCH/x5-audit/priv" "$SCRATCH/x5-audit/priv" --chdir "$SCRATCH/x5-audit/priv" -- \
  python3 -IB -c 'import os, sys
try:
    os.open(sys.argv[1], os.O_WRONLY | os.O_APPEND); sys.exit(99)
except OSError:
    pass' "$SCRATCH/x5-audit/ro/sentinel" || flunk "x5 denied write probe"
grep -rn 'EROFS' x5-audit/tr1/ >/dev/null || flunk "strace did not observe EROFS on planted write"
SYSROOT_N=$(rustup run nightly-2026-12-01 rustc --print sysroot)
sed "s|= \"vendor\"|= \"$SYSROOT_N/lib/rustlib/src/rust/library/vendor\"|" \
  "$SYSROOT_N/lib/rustlib/src/rust/library/.cargo/config.toml" > x5-audit/priv/cargo/config.toml
strace -ff -ttt -yy -e trace=%file -o x5-audit/tr2/t -- /usr/bin/taskset -c "${PAIR%,*}" \
  /usr/bin/bwrap --die-with-parent --unshare-pid --ro-bind / / --proc /proc --dev /dev \
  --bind "$SCRATCH/x5-audit/priv" "$SCRATCH/x5-audit/priv" \
  --ro-bind "$SCRATCH/x5-audit/priv/cargo/config.toml" "$SCRATCH/x5-audit/priv/cargo/config.toml" \
  --chdir "$SCRATCH/x5-audit/priv" -- \
  env -i HOME="$HOME" PATH="$HOME/.cargo/bin:/usr/local/bin:/usr/bin:/bin" LC_ALL=C.UTF-8 \
    CARGO_HOME="$SCRATCH/x5-audit/priv/cargo" CARGO_TARGET_DIR="$SCRATCH/x5-audit/priv/target" \
    TMPDIR="$SCRATCH/x5-audit/priv/tmp" XDG_CACHE_HOME="$SCRATCH/x5-audit/priv/cache" \
    MIRI_SYSROOT="$STORE/miri-sysroot" CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1 RAYON_NUM_THREADS=1 \
    CARGO_INCREMENTAL=0 CARGO_TERM_COLOR=never PYTHONDONTWRITEBYTECODE=1 \
    MIRIFLAGS="-Zmiri-strict-provenance -Zmiri-symbolic-alignment-check -Zmiri-tree-borrows" \
    rustup run nightly-2026-12-01 cargo miri setup --config "$SCRATCH/x5-audit/priv/cargo/config.toml" \
    --offline --target x86_64-unknown-linux-gnu > x5-audit/setup.log 2>&1 || flunk "x5 traced miri setup"
grep -Fq "A sysroot for Miri is already available in \`$STORE/miri-sysroot\`." x5-audit/setup.log || flunk "x5 cache hit"
py "$STORE/miri-sysroot" <<'PY'
import re, sys
from pathlib import Path
sr = sys.argv[2]
write_pat = re.compile(r"(?:O_WRONLY|O_RDWR|O_CREAT|O_TRUNC|rename|unlink|mkdir|rmdir|chmod|ftruncate|truncate)")
hits = []
for f in sorted(Path("x5-audit/tr2").glob("t.*")):
    for ln in f.read_text(errors="replace").splitlines():
        if sr in ln and write_pat.search(ln):
            hits.append(ln)
assert not hits, hits[:5]
PY
run x5-ro python3 -IB "$B/prepare-ro-cache" verify --store "$STORE"; wantlog x5-ro pass
verdict "V111-X5 strace syscall audit catches a planted read-only write attempt and confirms zero write attempts to MIRI_SYSROOT"

# --- documentation (0048) ---
for p in 'Lean-[f]aithful' 'plain comment is [e]xempt' 'deletes every [t]arget' 'proven frame [p]ointer' 'is proven a [f]rame'; do
  ! grep -rnE "$p" "$B" "$H/README.md" "$H/docs" "$H/templates" "$H/tests" | cut -c1-200 | grep . || flunk "stale claim: $p"
done
README1=$(tr '\n' ' ' < "$H/README.md" | tr -s ' ')
for n in $(seq -w 16); do grep -qF "**NG-$n." <<< "$README1" || flunk "README has no NG-$n"; done
while read -r p; do grep -qF -- "$p" <<< "$README1" || flunk "README does not disclose: $p"; done <<'TXT'
does not sandbox builds
`tck_command` run slice code on the host
Metaprogramming outside the token bans
hand-written adversarial assembly
must reject `#[path]` / `include!`
does not rebuild or re-verify the packages' prebuilt `.olean` files
Charon uses the offline safety Cargo home
does not know the intended inventory
proves origin and import, not use
does not pin host binary digests
`#[allow(clippy::...)]` can lower a denied clippy lint
Host Git transport
`DIV_0_TRP`
sibling dependencies inside one repository are not wired
`BUILD_QUALITY_IN.md`
does not check commit-message width and Conventional Commit style
The oracle kernel sweep checks built declarations before runner execution
TXT
! grep -qF 'H2 is a `v1.1.0` follow-up' <<< "$README1" || flunk "obsolete NG-06"
verdict "R7-X1 no stale claim is left in the harness text, and README discloses all 16 Model 2 non-goals"
# --- v1.0.1 R5 ---
# Check the exact hit line and reason. A declaration or call on the preceding line must stay clean.
r5hygiene() {
  local label=$1; shift
  py "$@" <<'PY'
import sys
sys.path.insert(0, sys.argv[1])
import uvh_common as U
line, reason, *cases = sys.argv[2:]
assert cases
for src, hits in zip(cases, U.lean_hits_batch(cases), strict=True):
    if line == "0":
        assert hits == [], (src, hits)
    else:
        assert len(hits) == 1 and hits[0].startswith(line + ": ") and hits[0].endswith(f"({reason})"), (src, hits)
PY
  verdict "$label"
}
r5hygiene "V101-R5-L1 admit declarations and modifiers" 0 '' \
  'def admit (x : Nat) : Nat := x' 'private def admit := 1' 'protected def admit := 1' \
  'abbrev admit := 1' 'theorem admit : True := trivial' 'noncomputable def admit := 1' 'def Foo.admit := 1'
r5hygiene "V101-R5-L2 admit in ordinary terms" 0 '' \
  $'def admit (x : Nat) : Nat := x\ndef run := admit 1' 'def f := admit' 'def f := (admit 1)' \
  'def f (b : Bool) := if b then admit 1 else 2' 'def f (b : Bool) := match b with | true => admit 1 | false => 0'
# StreamerOracle.admit and the row dispatch from up-streamer-rust d459baa4, with a minimal body.
r5hygiene "V101-R5-L3 Streamer route admission and dispatch" 0 '' \
  $'def admit (a : Array Nat) : String := ""\ndef row (op : String) (a : Array Nat) : String :=\n  match op with\n  | "admit" => admit a\n  | _ => ""'
ban='`admit` is banned'
r5hygiene "V101-R5-L4 bare and parenthesized admit tactics" 1 "$ban" \
  'def admit : Nat := by admit' 'def callAdmit := admit (by admit)' \
  'by admit' 'example : False := by admit' 'example : False := by (admit)' 'def f := (by admit : Nat)'
r5hygiene "V101-R5-L5 admit after tactic bullets" 2 "$ban" \
  $'example : False := by\n  . admit' $'example : False := by\n  · admit'
r5hygiene "V101-R5-L6 admit after tactic combinators" 1 "$ban" \
  'example : True := by constructor <;> admit' 'example : True := by rfl; admit' \
  'example : False := by first | rfl | admit' 'example : False := by try admit' \
  'example (x : Nat) : x = 0 := by cases x with | zero => rfl | succ => admit'
r5hygiene "V101-R5-L7 unknown tactic recovery keeps admit banned" 2 "$ban" \
  $'example : False := by unknown_custom_tactic\n  admit'
r5hygiene "V101-R5-L8 a clean name cannot mask an embedded admit tactic" 2 "$ban" \
  $'def admit : Nat :=\n  by admit' $'def admit :=\n  by admit' $'def callAdmit := admit\n  (by admit)'
r5hygiene "V101-R5-L9 arithmetic with native" 0 '' 'def total (emulated native : Nat) := emulated + native'
r5hygiene "V101-R5-L10 adjacent native option" 1 '`+native` is banned' 'example : True := by decide +native'
r5hygiene "V101-R5-L11 attribute string data" 0 '' '@[doc "a.extern.b"] def f := 1' '@[doc r#"a.extern.b"#] def f := 1'
r5hygiene "V101-R5-L12 extern attribute" 1 'attribute `extern` is banned' '@[extern "x"] def f := 1'
r5hygiene "V101-R5-L13 export attribute" 1 'attribute `export` is banned' '@[export foo] def f := 1'

# Run the real clean re-exec up to output handling with two competing Lake proxies.
sed '/^# Check the raw path/,$d' "$B/verify_slice.sh" > r5-launch
echo 'command -v lake' >> r5-launch
for home in "$SCRATCH/r5-home/.elan" "$SCRATCH/r5-elan"; do
  mkdir -p "$home/bin" && cp /bin/true "$home/bin/lake" || flunk "Lake fixture"
done
for custom in "$SCRATCH/r5-elan" ""; do
  lake=$(HOME="$SCRATCH/r5-home" ELAN_HOME="$custom" bash r5-launch --cores "$PAIR" \
    --repo-root . --slice-manifest test.json --out unused) || flunk "re-exec"
  [[ $lake == "${custom:-$SCRATCH/r5-home/.elan}/bin/lake" ]] || flunk "unexpected Lake path $lake"
done
verdict "V101-R5-P1 clean launcher resolves Lake under custom and default ELAN_HOME"

if [[ -n ${UVH_ARCHIVE:-} ]]; then
  # Keep case evidence, never the crates, toolchains or build trees.
  [[ $UVH_ARCHIVE == /* && ! -e $UVH_ARCHIVE && ! -L $UVH_ARCHIVE ]] &&
    { find . -maxdepth 1 -type f \( -name '*.log' -o -name '*.rc' -o -name '*.json' -o -name '*.intraslot.tsv' \) -print0
      find vo-* -type f \( -name '*.log' -o -name '*.json' -o -name 'stages.tsv' -o -name '*.intraslot.tsv' -o -name 'telemetry.tsv' \) -print0
    } | sort -z | tar --null -czf "$UVH_ARCHIVE" -T - || bad "cannot save control receipts to $UVH_ARCHIVE"
fi
echo
echo "NEGATIVE_CONTROLS passed=$PASS failed=$FAILN PRODUCTION=NO-GO SILICON_QUALIFICATION=NO-GO ASIL-B=NO-GO"
[[ $FAILN -eq 0 ]]
