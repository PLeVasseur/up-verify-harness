<!-- SPDX-License-Identifier: Apache-2.0 -->
# `up-verify-harness` (Extracted Domain Tools)

> `PRODUCTION = NO-GO` · `SILICON_QUALIFICATION = NO-GO` · `ASIL-B = NO-GO` · `QEMU_EMULATED_ONLY` · `PRODUCT_QUALIFICATION_PASS = false`

The monolithic `up` wrapper CLI, bootstrap/pool scripts, central registries, git-hook shims, and custom source-text scanners have been retired. Standard Rust and Lean verification runs directly via stock `cargo`, `lake`, `nanoda_bin`, and per-repo policies.

This repository retains only the two domain-specific verification tools without stock equivalents plus thin reusable GitHub Actions workflows:

- [`up-elf-check/`](up-elf-check/): Standalone 5-ISA bare-metal ELF auditor (`thumbv7em-none-eabihf`, `armv7r-none-eabihf`, `armv8r-none-eabihf`, `riscv32imac-unknown-none-elf`, `aarch64-unknown-none-softfloat`) covering W^X, `0 B` `.data`, forbidden symbols, `llvm-objdump` call-graph + IRQ stack bounds, persistent per-target `-Z build-std=core` harness builds, and QEMU semihosting smoke tests (`QEMU_EMULATED_ONLY`).
- [`UpLeanCheck/`](UpLeanCheck/): Standalone Lean 4.36.0 kernel-`Expr` auditor enforcing `UPProtocol.Spec.*` computability, `<Gen>.Funs` coverage and spec-bridge graphs, `TRIVIAL_WP_POSTCONDITION` detection, `UPProtocol` layering and wire-neutrality DAGs, and minimal `leanexport | nanoda_bin` CLI root selection (zero source-text lexing).
- [`.github/workflows/`](.github/workflows/): Plain stock reusable CI (`ci.yml`, `rust-stock.yml`, `lean-stock.yml`) invoking `cargo` and `lake` directly with SHA-pinned actions.

## Usage

### Prerequisites

- **Rust toolchains:** `1.88.0` (MSRV for building `up-elf-check`) and `1.100.1` with `--component rust-src --component llvm-tools` (for bare-metal `-Z build-std=core` builds and `llvm-objdump` disassembly). Note: bare-metal `core` builds use `RUSTC_BOOTSTRAP=1` + `-Z build-std=core` and QEMU emulation (`QEMU_EMULATED_ONLY`), which do not qualify as production or silicon evidence.
- **QEMU (for `--qemu` smoke execution):** `qemu-system-arm` (provides `qemu-system-arm` and `qemu-system-aarch64`) and `qemu-system-misc` (`qemu-system-riscv32`).
- **Lean & sandbox:** `elan` with Lean `v4.36.0` and working `bwrap` (bubblewrap) with a scoped AppArmor profile (no host-wide userns relaxation and no unsandboxed fallback).

### `up-elf-check`

```sh
cargo +1.88.0 test --manifest-path up-elf-check/Cargo.toml --locked
cargo +1.100.1 build --release --manifest-path up-elf-check/Cargo.toml --locked

# Build and audit a bare-metal crate (+ optional QEMU smoke; verifies `_start` entry identity,
# call-graph reachability, non-trivial subject code, and repeated `--required-symbol <SYM>` on
# both `audit.elf` and `smoke.elf` without comma-mangling generic Rust paths)
up-elf-check audit --crate-dir path/to/crate --probe path/to/probe.rs [--smoke path/to/smoke.rs --qemu] \
  [--required-symbol mod::entry_a --required-symbol 'mod::encode::<u8, u16>'] \
  [--min-subject-symbols N] [--min-subject-insns N]

# Offline static ELF + call-graph stack audit (+ optional subject reachability verification)
up-elf-check scan --stack-budget 4096 [--subject-crate my-core --required-symbol mod::entry] path/to/audit.elf
```

When explicit `--required-symbol` entries are supplied without overriding `--min-subject-symbols` or `--min-subject-insns`, generic symbol/instruction floors relax (`1` symbol / `8` non-nop instructions) so heavily-inlined crates with a single required entry point do not false-fail while trivial getters and missing required operations still fail closed.

### `UpLeanCheck`

```sh
(cd UpLeanCheck && lake --no-cache --wfail build)
./UpLeanCheck/tests/run_negative_controls.sh

# Audit UPProtocol spec computability, layering DAG, and wire neutrality
UpLeanCheck/.lake/build/bin/up-lean-check spec-audit --project path/to/up-spec-lean4

# Audit Aeneas <Gen>.Funs coverage, spec bridges, and TRIVIAL_WP_POSTCONDITION
UpLeanCheck/.lake/build/bin/up-lean-check proofs --root MyProofs --project path/to/proofs --spec path/to/up-spec-lean4
```

### Reusable CI & Rule 4 Repo-Local Enforcement

- [`.github/workflows/rust-stock.yml`](.github/workflows/rust-stock.yml) runs stock `cargo fmt`, `clippy`, `test`, optional locked MSRV check, toolchain-pinned `cargo deny`, `doc`, and optional `up-elf-check` (supporting newline-separated `elf-required-symbols` so generic names with commas pass intact).
- **Rule 4 enforcement stays repo-local in each consumer repository:** `safety-core/` and shared `safety-bindings/` must remain Edition 2021 `no_std` with zero external dependencies (normal, dev, and build; `forbid(unsafe_code)` in `safety-core/`). The only permitted exception is the single-middleware SHM `safety-bindings/` boundary in `up-transport-iceoryx2-rust` (`iceoryx2 = "=0.11.0"`, `default-features = false`, exact toolchain >= `1.89`) and `up-transport-lola-rust` (pinned Eclipse S-CORE `LoLa` C++ FFI at one full commit SHA, `default-features = false`, repo-local C++/LoLa build setup) behind a documented AoU/SEooC boundary, never re-exported and never reachable from `safety-core/` or `up-binding-core`. Public API isolation (`cargo public-api` diff review and offline pinned nightly `rustdoc` JSON diff across `default`, `cfg(test)`, and `cfg(loom)`) also remains repo-local.
- [`.github/workflows/lean-stock.yml`](.github/workflows/lean-stock.yml) enforces frozen-base `lake comparator --paranoid` against a complete independent base checkout (always using `github.event.pull_request.base.sha` on `pull_request` and ignoring caller `comparator-base-ref`, while requiring a pinned 40-hex `comparator-base-ref` on `push`/`workflow_dispatch`; never overlaying into `HEAD`), requires `lakefile.toml` with no competing root `lakefile.lean` in either checkout for comparator projects (passing `-f lakefile.toml` to project `lake` invocations while leaving non-comparator projects and dependencies with `lakefile.lean` unaffected), enforces guillemet-normalized `lake-manifest.json` `up-spec-lean4` pin verification against `SPEC_PIN.json`, pinned `nanoda_bin 0.4.31` replay, and scoped `bwrap` sandboxing. Both reusable workflows default `tools-repo` to `PLeVasseur/up-verify-harness`.
  - **Reviewed spec-pin and contract updates (two-step flow):** By default, any diff in `SPEC_PIN.json`, `lakefile.toml`, `lake-manifest.json`, or `contract/` against the frozen base fails closed. To land an intentional spec-pin bump (including rename-only spec bumps) or contract update without ever weakening `definition_names: []`, `external_kernels` prohibition, or the strict 3-axiom allowlist (`propext`, `Quot.sound`, `Classical.choice`):
    1. In the update PR, set `reviewed-spec-pin-commit` to the exact target 40-hex `up-spec-lean4` commit SHA (must match candidate `SPEC_PIN.json`, `lakefile.toml` `up-spec-lean4` `rev`, `lake-manifest.json`, and the checked-out `up-spec-lean4` HEAD, and must differ from frozen base `SPEC_PIN.json`) and/or set `reviewed-contract-base-ref` to the exact 40-hex resolved frozen base commit (requiring an actual `contract/` or `comparator.json` diff). For a contract change on workflows triggered by both `pull_request` and `push`, also align the non-PR `comparator-base-ref` input with `reviewed-contract-base-ref` in the update PR so the post-merge `push` run resolves the same frozen base prior to step 2. The workflow logs explicit audit warnings and runs full `lake comparator --paranoid` with `definition_names: []` and the 3-axiom allowlist enforced.
    2. In a follow-up freeze PR after merge, advance `comparator-base-ref` to the merged commit and remove `reviewed-spec-pin-commit` / `reviewed-contract-base-ref`. Stale opt-ins fail closed automatically once the frozen base moves (`reviewed-spec-pin-commit` fails when base `SPEC_PIN.json` matches it; `reviewed-contract-base-ref` fails when the PR base SHA changes).

## License

Licensed under the Apache License, Version 2.0 ([`LICENSE`](LICENSE), [`NOTICE`](NOTICE), [`REUSE.toml`](REUSE.toml)).
