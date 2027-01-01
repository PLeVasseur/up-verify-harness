<!-- SPDX-License-Identifier: Apache-2.0 -->
# `up-verify-harness` (Extracted Domain Tools)

> `PRODUCTION = NO-GO` · `SILICON_QUALIFICATION = NO-GO` · `ASIL-B = NO-GO` · `QEMU_EMULATED_ONLY` · `PRODUCT_QUALIFICATION_PASS = false`

The monolithic `up` wrapper CLI, bootstrap/pool scripts, central registries, git-hook shims, and custom source-text scanners have been retired. Standard Rust and Lean verification runs directly via stock `cargo`, `lake`, `nanoda_bin`, and per-repo policies.

This repository retains only the two domain-specific verification tools without stock equivalents plus thin reusable GitHub Actions workflows:

- [`up-elf-check/`](up-elf-check/): Standalone 5-ISA bare-metal ELF auditor (`thumbv7em-none-eabihf`, `armv7r-none-eabihf`, `armv8r-none-eabihf`, `riscv32imac-unknown-none-elf`, `aarch64-unknown-none-softfloat`) covering W^X, `0 B` `.data`, forbidden symbols, `llvm-objdump` call-graph + IRQ stack bounds, persistent per-target `-Z build-std=core` harness builds, and QEMU semihosting smoke tests (`QEMU_EMULATED_ONLY`).
- [`UpLeanCheck/`](UpLeanCheck/): Standalone Lean 4.36.0 kernel-`Expr` auditor enforcing `UPProtocol.Spec.*` computability, `<Gen>.Funs` coverage and spec-bridge graphs, `TRIVIAL_WP_POSTCONDITION` detection, `UPProtocol` layering and wire-neutrality DAGs, and minimal `leanexport | nanoda_bin` CLI root selection (zero source-text lexing).
- [`.github/workflows/`](.github/workflows/): Plain stock reusable CI (`ci.yml`, `rust-stock.yml`, `lean-stock.yml`) invoking `cargo` and `lake` directly with SHA-pinned actions.

## Usage

### `up-elf-check`

```sh
cargo +1.88.0 test --manifest-path up-elf-check/Cargo.toml --locked
cargo +1.88.0 build --release --manifest-path up-elf-check/Cargo.toml --locked

# Build and audit a bare-metal crate (+ optional QEMU smoke; enforces `_start` call-graph reachability, non-trivial subject code, and optional `--required-symbol` on both `audit.elf` and `smoke.elf`)
up-elf-check audit --crate-dir path/to/crate --probe path/to/probe.rs [--smoke path/to/smoke.rs --qemu] \
  [--min-subject-symbols 2] [--min-subject-insns 16] [--required-symbol mod::entry]

# Offline static ELF + call-graph stack audit (+ optional subject reachability verification)
up-elf-check scan --stack-budget 4096 [--subject-crate my-core --required-symbol mod::entry] path/to/audit.elf
```

### `UpLeanCheck`

```sh
(cd UpLeanCheck && lake --no-cache --wfail build)
./UpLeanCheck/tests/run_negative_controls.sh

# Audit UPProtocol spec computability, layering DAG, and wire neutrality
UpLeanCheck/.lake/build/bin/up-lean-check spec-audit --project path/to/up-spec-lean4

# Audit Aeneas <Gen>.Funs coverage, spec bridges, and TRIVIAL_WP_POSTCONDITION
UpLeanCheck/.lake/build/bin/up-lean-check proofs --root MyProofs --project path/to/proofs --spec path/to/up-spec-lean4
```

## License

Licensed under the Apache License, Version 2.0 ([`LICENSE`](LICENSE), [`NOTICE`](NOTICE), [`REUSE.toml`](REUSE.toml)).
