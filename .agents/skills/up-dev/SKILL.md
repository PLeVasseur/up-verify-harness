---
name: up-dev
description: "Use when editing, testing, or verifying uProtocol Rust crates (safety-core/, qm/, diagnostic lanes), workspace boundaries, Lean 4.36/Aeneas proofs, bare-metal ELF/QEMU audits, offline cross-repo deps, or git hooks/DCO with up or up-lean-check. Skip for pure math, doc-only prose edits, or unrelated repos."
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
# `up-dev`
Global flags: `-C <DIR>`, `--json`, `-q`/`--quiet`. Exits: `0` pass, `1` fail, `2` usage/config/tool, `75` slot busy/low-RAM, `124` timeout. Run `up <cmd> --help` for flags. See `references/traps.md` when diagnosing a specific build, proof, or tool error.

## Common Commands
| Task | Command |
|---|---|
| Fast loop / full CI | `up verify --fast` · `up verify` · `up verify --stage nextest -- -p <CRATE>` (stages incl. `asan`, `tsan`) |
| Workspace boundary | `up boundary` |
| Proofs & regen | `up proofs` (auto-discovers spec cache; add `--update` to regen; `nanoda_bin` on by default) |
| Lean spec audit | `lake --no-cache --wfail build && up-lean-check spec-audit --jobs 2` |
| Bare-metal ELF + QEMU | `up elf audit --qemu` · `up elf scan <ELF...>` |
| Kani / Miri / Sanitizers | `up verify --stage kani --jobs 2 -- --harness <NAME> --exact` · `--stage miri` · `--stage lean` · `--stage asan` · `--stage tsan` |
| Resource slot | `up slot -- up verify` (optional `pool.toml`; `--wait`, `--burst`, `--mem-max`, `--timeout`) |
| Git hooks | `up git-hook pre-commit` · `commit-msg .git/COMMIT_EDITMSG` · `pre-push origin <URL>` |
| Cross-repo offline | Local sibling override: `cargo +1.88.0 check --offline --manifest-path <WS>/Cargo.toml --config 'patch."<URL>".<CRATE>.path="<ABS>"'` then `git checkout -- <WS>/Cargo.lock`. |

## Layout, Proofs & Guardrails
- **Diagnostic lanes (`verification/diagnostics/<lane>/`):** standalone unpublished Edition 2024 crate (`[a-z][a-z0-9_-]*`, regular non-symlink `Cargo.toml`/`Cargo.lock`, SPDX header, `publish = false`, `license = "Apache-2.0"`, bare `[workspace]` with no `members`/inheritance, one-way in-repo subject path deps; **zero wire, Protobuf, or transport deps in `up-rust`**). From the lane dir: `cargo +1.100.1 generate-lockfile --offline && cargo +1.100.1 test --offline --locked` and `CARGO_NET_OFFLINE=true cargo deny --offline --locked --config "${XDG_DATA_HOME:-$HOME/.local/share}/up/config/deny-diagnostics.toml" check bans licenses sources` (or `../up-verify-harness/config/deny-diagnostics.toml` with `--manifest-path` from repo root).
- **Proof coverage & non-vacuity:** every public def in `<Gen>.Funs` must be transitively covered by a non-vacuous behavioral/spec-bridge theorem reachable from `--root` (or pruned with `up proofs --update`). Always run `lake --no-cache --wfail build` before direct `up-lean-check`.
- **Aeneas reserved names (12):** avoid `ok`, `fail`, `div`, `cont`, `done`, `lift`, `loop`, `massert`, `panic`, `undef`, `some`, `none` in extracted Rust code.
- **Toolchains & Git:** `+1.100.1` (`qm/`, `elf`), `+1.88.0` (MSRV), `+nightly-2026-12-01` (Miri/sanitizers), Lean `v4.36.0`; no `-j`/`-D` on `lake`, no `.lake/packages` symlinks, no `[patch]` in `Cargo.toml`; Conventional Commits + Eclipse DCO `Signed-off-by:`.
