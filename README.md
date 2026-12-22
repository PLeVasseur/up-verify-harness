<!--
Copyright (c) 2026 Contributors to the Eclipse uProtocol Project
SPDX-License-Identifier: Apache-2.0
-->

# up-verify-harness (Model 2: five shared checks)

Shared verification for the proven-from-scratch uProtocol Rust repositories (`PLeVasseur/*`).
**PRODUCTION = NO-GO. SILICON_QUALIFICATION = NO-GO. ASIL-B = NO-GO.** Ferrocene `26.11.0`
qualification is pending, so no receipt can claim product qualification.

Contributors use ordinary tools (`cargo fmt`, `cargo clippy`, `cargo test`, `lake build`). The harness
adds only the checks that catch cross-repository failures, each with one stable command:

| Command | Checks |
|---|---|
| `bin/check-git-guard` | fork-only push routing (`origin` = `PLeVasseur/*`, `upstream` push URL `DISABLED`, no `pushInsteadOf`, grafts or replace refs), exact DCO `Signed-off-by: Pete LeVasseur <plevasseur@gmail.com>`, **zero `Co-Authored-By:`** (commit range and `--commit-msg-file`), the three literal NO-GO disclosures, NO-GO receipts. A fresh clone without `gh-resolved` is valid. |
| `bin/check-workspace-boundary` | five profiles (`pure-core`, `dual-workspace`, `shell-only`, `audited-binding`, `bootstrap-only`) from `cargo metadata`: Edition 2021 `safety-core/` and `safety-bindings/`, Edition 2024 `shell/`, separate `Cargo.lock` files, `no_std` + `-F unsafe_code` on `safety-core` and `shell/crates/up-rust`, zero external/wire/Protobuf dependencies in `up-core`, one resolved `up-core`. No identifier regexes. |
| `bin/check-proofs` | Charon (Rec groups audited), Tier-3 Aeneas guard only, Aeneas `-backend lean -impl-namespace` byte identity, hand-written proof hygiene, `lake --wfail build`, `leanchecker --fresh`, out-of-process kernel sweep (0 `sorryAx`, 0 custom axioms, 0 `opaque`), A01 spec anchor + concrete witness, A02 read-only `up-spec-lean4` origin, A03 Cargo↔Lake producer lockstep. |
| `bin/check-oracle` | G10 differential oracle: shared SplitMix64 vectors with a recorded seed, harness-built Rust and Lean runners, unique ordered complete observations, every required branch hit, A05 compiling production mutant diverging at the predicted case and field. |
| `bin/check-target-elf` | `llvm-objdump-21` zero-trap / zero-panic audit for x86-64, ARM/Thumb (thumbv7em, armv7r, armv8r), AArch64 and RV32 on rlib objects **and** final linked images (PB-R4-1, PB-R4-2 closed), banned soft 64/128-bit division builtins, `-Z emit-stack-sizes` worst-case stack with recursion and indirect-call detection, optional QEMU 10.2.1 smoke stamped `QEMU_EMULATED_ONLY`. Receipt badges: `HOST_VERIFICATION_PASS`, `PRODUCT_QUALIFICATION_PASS` (always `false`). |

`bin/verify_slice.sh` runs all five plus `cargo fmt --all -- --check`, `cargo clippy --workspace
--all-targets -- -D warnings`, counted `cargo test` and `cargo test --doc`, `cargo +1.88.0 test` and Miri on
x86_64, i686, s390x and powerpc, recording `NOT_APPLICABLE` with a reason instead of skipping. A slice
earns `HOST_VERIFICATION_PASS` only when every stage its profile requires passed.
`templates/verify.sh` is the per-repository shim; `tests/run_negative_controls.sh` plants the known
defects and proves each is rejected by the check that owns it.

Slice manifests (`verification/slices/<id>.json`, schema `up-verify-harness-slice-v2`) declare the
profile and, where they apply, the `proofs`, `oracle`, `elf` and `tck_command` inputs.

Rules: pin heavy work to two cores (`taskset -c 8,9`, `LEAN_NUM_THREADS=2`, `CARGO_BUILD_JOBS=2`); never
pass `-j`/`-D` to Lake 5.0.0; Python is stdlib-only. Council reviewers use
[`docs/COUNCIL_ERGONOMICS_CHECKLIST.md`](docs/COUNCIL_ERGONOMICS_CHECKLIST.md) (advisory) and
[`docs/ORACLE_GUIDE.md`](docs/ORACLE_GUIDE.md).
