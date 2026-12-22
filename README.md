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
| `bin/check-git-guard` | registry pinned to the Track C0 B2 projection (SHA-256 in the script); **STOP-1**: the parked `up-binding-core-rust`, `up-gateway-rust` and `up-transport-someip-rust` are always rejected. Fork-only push routing (`origin` = `PLeVasseur/*`, `upstream` push URL `DISABLED`, no `pushInsteadOf`, grafts or replace refs); `remote.origin.gh-resolved` unset or exactly `base`. Raw-line message rules: exactly one exact DCO `Signed-off-by: Pete LeVasseur <plevasseur@gmail.com>` as the last line, **zero `Co-Authored-By:`**, the three exact NO-GO disclosure lines and no other readiness value; NO-GO receipts. |
| `bin/check-workspace-boundary` | five profiles (`pure-core`, `dual-workspace`, `shell-only`, `audited-binding`, `bootstrap-only`) from `cargo metadata`: Edition 2021 `safety-core/` and `safety-bindings/`, Edition 2024 `shell/`, separate `Cargo.lock` files, crate-root `#![no_std]` / `#![forbid(unsafe_code)]` read by a Rust lexer (never from strings, comments or modules) on `safety-core` and `shell/crates/up-rust`, zero declared or resolved external/wire/Protobuf dependencies in `up-core` and `up-rust`, exactly one `up-core` (name, version, source/path) reached by a direct `default-features = false` facade edge, trusted deps only from their pinned git source (a downstream wire/transport/streamer repository may take `up-core` itself as a `--trusted-dep`; `up-rust` never). No identifier regexes. |
| `bin/check-proofs` | Charon (Rec groups audited; a failed pretty-print fails closed), Tier-3 Aeneas guard only, Aeneas `-backend lean -impl-namespace` byte identity, hand-written proof hygiene and `leanchecker --fresh` on the release root **and** the witness module, `lake --wfail build`, out-of-process kernel sweep (0 `sorryAx`, 0 custom axioms, 0 `opaque`; witness module and every obligation closure swept), A01 exact extracted function (only in the byte-verified `<generated-dir>.Funs` module) + exact pinned spec anchor + witness arity after unfolding, A02 blob-verified `up-spec-lean4` origin (root `UPProtocol.lean` included, no Lake redirection by any `lean_lib`/`lean_exe` whatever its name — shared `uvh_common.lake_redirects`: exactly one bare root `[[lean_lib]] name = "UPProtocol"`, the parsed `require` closure staged and recursively free of anything named `UPProtocol` at any depth, slice-supplied dependencies `lakefile.toml`-only with contained `srcDir`s; loaded modules ⊆ verified set), `--generated-dir` a single identifier, A03 Cargo↔Lake producer lockstep over every lock with no revision dropped. |
| `bin/check-oracle` | G10 differential oracle: exact manifest schema (no truthiness), pinned spec origin and Lake redirect guard shared with A02, `require` read from the parsed TOML, import closure rooted at the manifest's own `[[lean_exe]]` and read from each module's import header by a comment-aware lexer, shared SplitMix64 vectors with a recorded seed, harness-built Rust and Lean runners that must run (zero stderr bytes), unique ordered complete observations, every required branch hit, A05 compiling production mutant diverging at the predicted case and field; PASS only when every required check ran. |
| `bin/check-target-elf` | `llvm-objdump-21` zero-trap / zero-panic audit for x86-64, ARM/Thumb (thumbv7em, armv7r, armv8r), AArch64 and RV32 on rlib objects **and** final linked images (PB-R4-1, PB-R4-2 closed; non-x86 padding trap-classified; data only inside `$d` regions), banned soft division/modulo helpers of every width (32-bit `__aeabi_[u]idiv[mod]`, `__[u]{div,mod}si3` and the 64/128-bit families), `-Z emit-stack-sizes` worst-case stack with direct self-recursion, register-indirect calls/tail jumps and missing frames all making the bound unknown (ARM/Thumb condition codes and `.w`/`.n` normalised, so `blne`/`blxne`/`bxne` count; every `bx`/`blx` register other than the `bx lr` return, `bxj` and any other `pc` write is a transfer; a RISC-V `auipc`+`jr <f>` tail call is an edge only when `<f>` is one function start and the pair computes its address; an A32/Thumb frame-pointer epilogue counts only after a proven `add rF, sp, #k`/`mov rF, sp` with the same offset, and a realignment adds its full slack; a bare-metal image fails on an unknown bound with or without a declared budget), optional QEMU smoke; the receipt records the exact `llvm-objdump-21` and `qemu-system-*` versions checked against `TOOLCHAIN_PINS.json`. Receipt badges: `HOST_VERIFICATION_PASS`, `PRODUCT_QUALIFICATION_PASS` (always `false`); emulation is `QEMU_EMULATED_ONLY`. |

`bin/verify_slice.sh` runs all five plus `cargo fmt --all -- --check`, `cargo clippy --workspace
--all-targets -- -D warnings`, counted `cargo test` and `cargo test --doc`, `-F unsafe_code` compiles,
counted `cargo +1.88.0 test` and counted Miri on x86_64, i686, s390x and powerpc, a counted Gherkin TCK
and a cross-stage binding (one harness, one crate, one pinned spec), recording `NOT_APPLICABLE` with a
reason instead of skipping. A slice earns `HOST_VERIFICATION_PASS` only when every stage its profile
requires is present and passed; `bootstrap-only` reaches at most `SETUP_ONLY_PASS`. It writes only
`<out>/SLICE_RECEIPT.json` (atomically, last) and the marked `<out>/stages/`; a staged input needs
`--staged-tree`, and declared trusted dependencies are staged offline from `--deps-root`: their pinned
`--trusted-dep` sources go to `check-workspace-boundary`, and the verified vendor copies are compiled in
declared order (`-F unsafe_code`, same profile and stack flags) and linked with `--dep` into the
`check-oracle` runner and mutant and the `check-target-elf` rlib, probe and QEMU smoke images.
`templates/verify.sh` is the per-repository shim; `tests/run_negative_controls.sh` plants the known
defects and proves each is rejected by the check that owns it.

Slice manifests (`verification/slices/<id>.json`, schema `up-verify-harness-slice-v2`) declare the
profile and, where they apply, the `proofs`, `oracle`, `elf` and `tck_command` inputs.

Rules: pin heavy work to two cores (e.g. `taskset -c 10,11`, `LEAN_NUM_THREADS=2`, `CARGO_BUILD_JOBS=2`); never
pass `-j`/`-D` to Lake 5.0.0; Python is stdlib-only. Council reviewers use
[`docs/COUNCIL_ERGONOMICS_CHECKLIST.md`](docs/COUNCIL_ERGONOMICS_CHECKLIST.md) (advisory) and
[`docs/ORACLE_GUIDE.md`](docs/ORACLE_GUIDE.md).
