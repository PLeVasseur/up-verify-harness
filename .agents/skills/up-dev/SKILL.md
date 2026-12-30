---
name: up-dev
description: >-
  Use when editing, testing, or verifying uProtocol Rust crates (safety-core/, qm/,
  diagnostic lanes), workspace boundaries, Lean 4.36/Aeneas proofs, bare-metal ELF/QEMU
  audits, offline cross-repo deps, or git hooks/DCO with up or up-lean-check. Skip for
  pure math, doc-only prose edits, or unrelated repos.
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
# `up-dev`

- **Global flags:** `-C <DIR>` / `--repo <DIR>`, `--json`, `-q` / `--quiet`.
- **Exit codes:** `0` pass, `1` fail, `2` usage/config/tool, `75` slot busy or low RAM,
  `124` timeout.
- **Discovery & troubleshooting:** run `up <cmd> --help` for full flags; consult
  `references/traps.md` when diagnosing build, proof, or tool errors.

## Common Commands

### Verification Pipelines

```sh
up verify --fast                                  # boundary, fmt, clippy, nextest, machete
up verify [--elf-targets <csv>]                   # Full pipeline (optional ELF subset)
up verify --stage nextest -- -p <CRATE>           # Single stage with forwarded args
up boundary                                       # Workspace & wire-out layout audit
up slot -- up verify                              # Pooled run (pool.toml; --wait/--burst)
```

Optional `up slot` flags: `--wait`, `--burst`, `--mem-max`, `--timeout`. `up verify` and
`up verify --stage elf` run `elf --qemu` unless `--fast` or `-- --no-qemu` is passed. `check32`
checks `qm/` on `i686-unknown-linux-gnu` and `powerpc-unknown-linux-gnu` (`--all-targets`,
`--all-features`); `miri` smart-skips pure-safe `no_std` crates with zero external dependencies.

### Proofs & Lean Spec Audit

```sh
up proofs                                         # Auto-discovers --spec (override: --spec <DIR>)
up proofs --update --extract-only                 # Refresh Aeneas .lean before proofs (dev-only)
up proofs --lake-only --root <MOD>                # Fast Lake-only single-module build (dev-only)
up proofs --update                                # Refresh Aeneas .lean + verify proofs
up verify --stage lean [-- --root <MOD>]          # In up-spec-lean4 (build, audit, nanoda)
```

`up proofs` auto-discovers `--spec` (no manual `--spec` needed normally) and runs `nanoda_bin`
kernel replay by default (`--extract-only`, `--lake-only`, and `--no-nanoda` are dev-only and
rejected in CI).
In `up-spec-lean4`, `up verify` runs `lean` (building `lakefile.toml` `defaultTargets`,
auto-discovering `UPProtocol`/`UPProtocolCI` roots for `spec-audit`, and running `nanoda_bin`
~2m) plus `boundary` — do not redundantly run single-threaded `lake env leanchecker --fresh`
locally (~15m). Scope a single module with `up verify --stage lean -- --root <MOD>` (always runs
`nanoda_bin`; bare positional args like `-- <MOD>` are rejected).

### Bare-Metal ELF, Kani, Miri & Sanitizers

```sh
up elf audit --qemu [--target <triple|csv>]       # Bare-metal ELF + QEMU_EMULATED_ONLY
up elf scan <ELF...>                              # Offline static ELF scan
up verify --stage kani --jobs 2 -- --harness <NAME> --exact
up verify --stage miri
up verify --stage asan
up verify --stage tsan
```

### Git Hooks & Offline Cross-Repo Overrides

```sh
up git-hook pre-commit
up git-hook commit-msg .git/COMMIT_EDITMSG
up git-hook pre-push origin <URL>
```

`core.hooksPath` auto-runs `pre-commit` (staged files only) and `commit-msg` on `git commit`.

For local sibling overrides without editing `Cargo.toml`:

```sh
cargo +1.88.0 check --offline \
  --manifest-path <WS>/Cargo.toml \
  --config 'patch."<URL>".<CRATE>.path="<ABS>"'
git checkout -- <WS>/Cargo.lock
```

## Layout, Proofs & Guardrails

### Diagnostic Lanes (`verification/diagnostics/<lane>/`)

- Standalone unpublished Edition 2024 crate (`publish = false`, `license = "Apache-2.0"`,
  SPDX header, bare `[workspace]` with no `members` or workspace inheritance).
- Lowercase lane name matching `[a-z][a-z0-9_-]*` with regular non-symlink `Cargo.toml` and
  `Cargo.lock`.
- One-way path dependencies into in-repo subject crates only; **zero wire, Protobuf, or
  transport dependencies in `up-rust`**.

```sh
# Inside verification/diagnostics/<lane>/ when creating or updating Cargo.lock:
cargo +1.100.1 generate-lockfile --offline

# From the repository root (layout, cargo-deny, fmt, clippy -F unsafe_code, tests):
up verify --stage boundary,deny,diagnostics
```

### Proof Coverage & Aeneas Naming

- Every public definition in `<Gen>.Funs` must be transitively covered by a non-vacuous
  behavioral or spec-bridge theorem reachable from `--root` (refresh generated `.lean` files
  before writing new proofs with `up proofs --update --extract-only`, or prune stale defs via
  `up proofs --update`).
- Prefer `up verify --stage lean` (or `-- --root <MOD>` for a single module; bare positional
  module args are rejected) for spec audits; if invoking `up-lean-check` directly, always run
  `lake --no-cache --wfail build` first.
- Avoid the 12 Aeneas reserved names in extracted Rust code: `ok`, `fail`, `div`, `cont`,
  `done`, `lift`, `loop`, `massert`, `panic`, `undef`, `some`, `none`.

### Toolchains & Git Rules

- **Toolchains:** `+1.100.1` (`qm/`, `check32`, `elf`, `diagnostics`), `+1.88.0` (`safety-core/`,
  `safety-bindings/`), `+nightly-2026-12-01` (Miri/sanitizers), Lean `v4.36.0` (inspect exact
  per-workspace toolchains via `up verify --json` `meta.toolchains`).
- **Forbidden:** `-j` or `-D` flags on `lake`, `.lake/packages` symlinks, and committed
  `[patch]` sections in `Cargo.toml`.
- **Commits:** Conventional Commits with Eclipse DCO `Signed-off-by:`.
