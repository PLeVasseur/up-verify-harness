<!--
Copyright (c) 2026 Contributors to the Eclipse uProtocol Project
SPDX-License-Identifier: Apache-2.0
-->

# up-verify-harness (Model 2: five shared checks)

Shared verification for the proven-from-scratch uProtocol Rust repositories (`PLeVasseur/*`).
**PRODUCTION = NO-GO. SILICON_QUALIFICATION = NO-GO. ASIL-B = NO-GO.** Ferrocene `26.11.0`
qualification is pending, so no receipt can claim product qualification.

## Threat Model & v1.0.0 Scope (Model 2 Thin Toolbox)

Owner-ratified Model 2 scope for `v1.0.0`. The harness is a thin toolbox of five checks; every
receipt keeps **PRODUCTION = NO-GO**, **SILICON_QUALIFICATION = NO-GO** and **ASIL-B = NO-GO**,
`PRODUCT_QUALIFICATION_PASS = false`, and QEMU results are `QEMU_EMULATED_ONLY`.

**In scope.** Slices whose safety code is compiler-generated Rust: `rustc` with the Ferrocene
`26.11.0` profile flags (`--edition 2021`, `-C opt-level=2 -C panic=abort -C overflow-checks=yes`),
`#![no_std]` and `#![forbid(unsafe_code)]` (so no `asm!`, `global_asm!` or `#[no_mangle]`), with proofs in Lean `4.36.0` / Lake `5.0.0` projects configured by `lakefile.toml`.
Against such a slice the checks are designed to fail closed when a slice tries to earn a PASS it has
not earned:

* spec and generated-code binding: blob-pinned `UPProtocol` sources, byte-identical Aeneas output,
  a Lake configuration limited to reviewed keys whose root package owns `UPProtocol*` and the
  generated modules, dependencies contained in the project, and exactly the pinned toolchain
  packages exempted;
* build-time evaluation: `#eval` / `#eval!` is banned unconditionally in every byte of every
  hand-written `.lean` file, comments, doc comments and string literals included. The scan is
  lexer-free, so no divergence from Lean's lexer can hide one. `run_cmd`, `run_elab`, `run_meta`,
  `run_tac`, `initialize` / `builtin_initialize` and `#guard...` are banned in the same way, and
  are also matched anywhere in a line of the import closure. The built scratch copy is re-hashed
  after `lake build`;
* oracle import closure read byte-exact (a lone CR or a dotted `«...»` import fails closed);
* stack bounds: register transfers (annotated or not), Thumb `tbb`/`tbh` and AArch64 `blra*`/`bra*`
  make a bound unknown;
* trusted dependencies: every `--dep` path component is checked before `..` is collapsed, crate
  digests hash nested source directories, and the receipts record the compiled deps as an ordered
  JSON array. `stage_offline_deps.py` records each dep's post-checksum staged tree digest when it
  stages it. `verify_slice.sh` captures that record's digest at once. It then binds the deps that
  `check-oracle` and `check-target-elf` compiled, and the final vendor tree, to the recorded
  values. A vendor change after staging therefore fails, even when both consumers measured it;
* source layout: only Cargo build directories (a `target/` beside a `Cargo.toml`) are pruned or
  skipped. A Rust module directory `src/target/` or a Lean directory named `target/` is copied and
  hashed like any other source.

**Explicit non-goals for `v1.0.0`.**

* `check-target-elf` is a static listing analyzer for compiler-generated code. It is **not** a formal
  binary control-flow or dataflow verifier, and it does not defend against hand-written adversarial
  assembly. Examples it does not try to catch:
  * a synthetic branch that skips the `auipc` of a RISC-V `auipc` + `jr` pair and lands on the `jr`;
  * a hand-crafted return through a rewritten return address, such as `mov lr, r0; bxne lr` (A32) or
    `mov x30, x0; ret` (AArch64);
  * a hand-crafted `compiler_builtins::mem::memcpy`-named function with an allocation loop, a branch
    that skips its frame setup, or `strex` / `ldmdb sp!` / `mrc` writes that corrupt `r11`.

  In-scope source cannot produce these: `#![forbid(unsafe_code)]` excludes inline and global
  assembly, and frames are derived only for the precompiled compiler-builtins memory family, which
  has no `.stack_sizes` record.
* The harness does not sandbox builds. `cargo test`, Miri, Charon and `lake build` run slice code on
  the host. The `#eval` ban and the post-build re-hash protect gate integrity, not the host. The
  re-hash covers sources; `.olean` provenance rests on the `#eval` ban and the hygiene bans
  (`initialize`, `run_cmd`, `elab`, `macro`, ...). These are token bans: metaprogramming
  reached only through an attribute on an ordinary declaration (an elaborator or `simproc`
  registration) is left to Council review of the hand-written modules.
* The pinned toolchain cache is a harness input. `check-proofs` verifies that each prebuilt Lake
  package has its manifest name, is a Git checkout at its manifest rev, has no modified tracked
  file and has no directory symlink or link leaving the package. It does not rebuild or re-verify
  the packages' prebuilt `.olean` files.
* Crate digests cover the crate directory. Reviewers must reject `#[path]` / `include!` that reach
  outside it; no check does.
* **H2 is a `v1.0.1` follow-up.** `check-proofs` runs Charon through Cargo. For a slice with a
  trusted dependency, it therefore resolves the dependency through Cargo's existing Git checkout,
  not the verified offline vendor copy. Honouring the staged offline `.cargo/config.toml` would
  change the Aeneas `Source:` path comments in committed generated files. It needs a reviewed
  normalisation of those path comments first.

## Commands

Contributors use ordinary tools (`cargo fmt`, `cargo clippy`, `cargo test`, `lake build`). The harness
adds only the checks that catch cross-repository failures, each with one stable command:

| Command | Checks |
|---|---|
| `bin/check-git-guard` | registry pinned to the Track C0 B2 projection (SHA-256 in the script); **STOP-1**: the parked `up-binding-core-rust`, `up-gateway-rust` and `up-transport-someip-rust` are always rejected. Fork-only push routing (`origin` = `PLeVasseur/*`, `upstream` push URL `DISABLED`, no `pushInsteadOf`, grafts or replace refs); `remote.origin.gh-resolved` unset or exactly `base`. Raw-line message rules: exactly one exact DCO `Signed-off-by: Pete LeVasseur <plevasseur@gmail.com>` as the last line, **zero `Co-Authored-By:`**, the three exact NO-GO disclosure lines and no other readiness value; NO-GO receipts. |
| `bin/check-workspace-boundary` | five profiles (`pure-core`, `dual-workspace`, `shell-only`, `audited-binding`, `bootstrap-only`) from `cargo metadata`: Edition 2021 `safety-core/` and `safety-bindings/`, Edition 2024 `shell/`, separate `Cargo.lock` files, crate-root `#![no_std]` / `#![forbid(unsafe_code)]` read by a Rust lexer (never from strings, comments or modules) on `safety-core` and `shell/crates/up-rust`, zero declared or resolved external/wire/Protobuf dependencies in `up-core` and `up-rust`, exactly one `up-core` (name, version, source/path) reached by a direct `default-features = false` facade edge, trusted deps only from their pinned git source (a downstream wire/transport/streamer repository may take `up-core` itself as a `--trusted-dep`; `up-rust` never). No identifier regexes. |
| `bin/check-proofs` | Charon (Rec groups audited; a failed pretty-print fails closed), Tier-3 Aeneas guard only, Aeneas `-backend lean -impl-namespace` byte identity, hand-written proof hygiene (no `#eval` / `#eval!`, `run_*`, `initialize` or `#guard...` in any byte of any hand-written module, comments and strings included; no lexer) and `leanchecker --fresh` on the release root **and** the witness module, `lake --wfail build` followed by a re-hash of the built sources (`lean.post_build_source_integrity`), out-of-process kernel sweep (0 `sorryAx`, 0 custom axioms, 0 `opaque`; witness module and every obligation closure swept), A01 exact extracted function (only in the byte-verified `<generated-dir>.Funs` module) + exact pinned spec anchor + witness arity after unfolding, A02 blob-verified `up-spec-lean4` origin (root `UPProtocol.lean` included, no Lake redirection by any `lean_lib`/`lean_exe` whatever its name — shared `uvh_common.lake_redirects`: exactly one bare root `[[lean_lib]] name = "UPProtocol"`, reviewed `lakefile.toml` keys only (no `moreLeanArgs`, `buildDir`, ...), a root lib that can build `<generated-dir>.Funs`/`.Types` exactly as Lake 5.0.0 `isBuildableModule` decides (globs, or a root prefix whose own glob matches), the parsed `require` closure staged inside the project with canonical manifest `configFile`s and recursively free of anything named `UPProtocol` at any depth, slice-supplied dependencies `lakefile.toml`-only with contained `srcDir`s, and only the exact pinned toolchain packages (verified name, Git checkout at the manifest rev, no directory or escaping symlink) exempt; loaded modules ⊆ verified set), `--generated-dir` a single identifier, A03 Cargo↔Lake producer lockstep over every lock with no revision dropped. |
| `bin/check-oracle` | G10 differential oracle: exact manifest schema (no truthiness), pinned spec origin and Lake redirect guard shared with A02, `require` read from the parsed TOML, import closure rooted at the manifest's own `[[lean_exe]]` and read byte-exact from each module's import header by a comment-aware lexer (a lone CR or a dotted `«...»` component fails closed), no `#eval` / `#eval!` / `run_*` / `initialize` / `#guard...` in any byte of a staged module outside the pinned spec, spec unchanged by the build, shared SplitMix64 vectors with a recorded seed, harness-built Rust and Lean runners that must run (zero stderr bytes), unique ordered complete observations, every required branch hit, A05 compiling production mutant diverging at the predicted case and field; PASS only when every required check ran. |
| `bin/check-target-elf` | `llvm-objdump-21` zero-trap / zero-panic audit for x86-64, ARM/Thumb (thumbv7em, armv7r, armv8r), AArch64 and RV32 on rlib objects **and** final linked images (PB-R4-1, PB-R4-2 closed; non-x86 padding trap-classified; data only inside `$d` regions), banned soft division/modulo helpers of every width (32-bit `__aeabi_[u]idiv[mod]`, `__[u]{div,mod}si3` and the 64/128-bit families), `-Z emit-stack-sizes` worst-case stack with direct self-recursion, register-indirect calls/tail jumps and missing frames all making the bound unknown (ARM/Thumb condition codes and `.w`/`.n` normalised, so `blne`/`blxne`/`bxne` count; every `bx`/`blx` register other than the `bx lr` return, annotated or not, `bxj`, Thumb `tbb`/`tbh`, AArch64 `blra*`/`bra*` and any other `pc` write is a transfer; a RISC-V `auipc`+`jr <f>` tail call is an edge only when `<f>` is one function start and the pair computes its address; an A32/Thumb frame-pointer epilogue counts only after an earlier (in listing order) `add rF, sp, #k`/`mov rF, sp` with the same offset, and a realignment adds its full slack; a bare-metal image fails on an unknown bound with or without a declared budget), optional QEMU smoke; the receipt records the exact `llvm-objdump-21` and `qemu-system-*` versions checked against `TOOLCHAIN_PINS.json`. Receipt badges: `HOST_VERIFICATION_PASS`, `PRODUCT_QUALIFICATION_PASS` (always `false`); emulation is `QEMU_EMULATED_ONLY`. |

`bin/verify_slice.sh` runs all five plus `cargo fmt --all -- --check`, `cargo clippy --workspace
--all-targets -- -D warnings`, counted `cargo test` and `cargo test --doc`, `-F unsafe_code` compiles,
counted `cargo +1.88.0 test` and counted Miri on x86_64, i686, s390x and powerpc, a counted Gherkin TCK
and a cross-stage binding (one harness, one crate, one pinned spec, and the trusted deps that
`check-oracle` and `check-target-elf` compiled, as an ordered JSON array, equal to the immutable
staging record by name, order, path and post-checksum tree digest, with the final vendor tree still
at that digest), recording `NOT_APPLICABLE` with a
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
