<!-- SPDX-License-Identifier: Apache-2.0 -->
# `up-verify-harness` (`v2.0.0`)

Rust and Lean 4 verification harness for uProtocol Rust crates and Lean 4 specifications.
Provides the `up` CLI (`up-cli/`) and standalone Lean 4.36 auditor (`up-lean-check`) delegating
directly to `cargo`, `nextest`, `clippy`, `cargo-deny`, `cargo-hack`, `miri`, `kani`, `lake`, and
`nanoda_bin`.

> **Scope & Safety Disclosures**
> - `PRODUCTION = NO-GO` — engineering and research verification tooling only; no release,
>   target-silicon, or ISO 26262 certification claim.
> - `SILICON_QUALIFICATION = NO-GO` · `ASIL-B = NO-GO`
> - `QEMU_EMULATED_ONLY` · `PRODUCT_QUALIFICATION_PASS = false` — bare-metal QEMU runs are
>   emulated smoke tests only and do not qualify target hardware.

## Quickstart

Run from the parent directory of your uProtocol repos (`bootstrap.sh` is Linux `x86_64`/`aarch64`
only; use a Linux container on macOS/Windows). On Debian/Ubuntu, install host prerequisites first:
`sudo apt-get install -y git build-essential jq curl zstd` (add `qemu-system-arm qemu-system-misc`
for bare-metal QEMU smoke), then run `./up-verify-harness/scripts/doctor.sh --pre-install`.

### Online
```sh
git clone https://github.com/eclipse-uprotocol/up-verify-harness
./up-verify-harness/scripts/doctor.sh --pre-install && ./up-verify-harness/scripts/bootstrap.sh
export PATH="${XDG_DATA_HOME:-$HOME/.local/share}/up/bin:$HOME/.local/bin:$HOME/.cargo/bin:$HOME/.elan/bin:$PATH"
git clone https://github.com/eclipse-uprotocol/up-rust   # 2-repo quickstart (or clone-all.sh below)
./up-verify-harness/scripts/doctor.sh
```
`bootstrap.sh` places all tool shims in `${XDG_DATA_HOME:-$HOME/.local/share}/up/bin` (and
`registry/SPEC_PIN.json` in `${XDG_DATA_HOME:-$HOME/.local/share}/up/registry/SPEC_PIN.json`)
without overwriting existing `~/.local/bin` tools or global `rustup`/`elan` defaults; `up` itself
is linked into `~/.local/bin/up` only when absent or already pointing into `$XDG_DATA_HOME/up`.
Pass `--link-local-bin` or `--set-defaults` to opt in. To clone repos (default org:
`eclipse-uprotocol`; hooks enabled by default), run `./up-verify-harness/scripts/clone-all.sh`
(pass `--only <csv>` to filter repos, `--best-effort` to skip unavailable/404 repos with a
summary count, `--org <YOUR_ORG>` for a full fork set, or `--manifest <FILE>` for custom layouts).
`bootstrap.sh` defaults to `--tier 1` (`0` Rust + `up`, `1` + locked `.mise.toml` tools, `2`/`all`
+ Lean 4.36/Charon/Aeneas/`nanoda_bin` and local source-built `up-lean-check` requiring
`glibc >= 2.30`, `3` or `--with-kani` + Kani; Tier `2`/`all` fetches from `UP_RELEASE_BASE`
defaulting to `v2.0.0`, or `--offline-mirror <DIR>`). Run `scripts/doctor.sh --full --with-kani`
for Tier 2/3 checks and `just -f ../up-verify-harness/justfile --list` (or `just status <root>`)
from sibling repos.

### Offline Mirror
```sh
git clone "$MIRROR/git/up-verify-harness.git" && \
  ./up-verify-harness/scripts/bootstrap.sh --offline-mirror "$MIRROR" --tier all --with-kani
export PATH="${XDG_DATA_HOME:-$HOME/.local/share}/up/bin:$HOME/.local/bin:$HOME/.cargo/bin:$HOME/.elan/bin:$PATH"
./up-verify-harness/scripts/clone-all.sh --fork-base "$MIRROR/git"
```

## Daily Commands

Run inside a repo (or pass `-C`/`--repo <DIR>`). Global `--json` and `-q`/`--quiet` work
everywhere. Exits: `0` pass, `1` fail, `2` usage/config/tool, `75` slot busy/low-RAM, `124` timeout.

| Command | Purpose | Common Invocation |
|---|---|---|
| `up verify` | Fast inner loop (`--fast`: `boundary`, `fmt`, `clippy`, `nextest`, `machete`) or full repo pipeline (`doc`, `deny`, `hack`, plus Tier 2+ `proofs`, `elf` [`--elf-targets <csv>`], `kani`, `check32`, `miri`, `lean`, `asan`, `tsan` as applicable) | `up verify --fast` · `up verify` · `up verify --stage nextest -- -p up-core` |
| `up boundary` | Workspace layout (`safety-core/`, `safety-bindings/`, `qm/`, diagnostic lanes), profile rules, wire-out isolation | `up boundary` |
| `up proofs` | Charon -> Aeneas (`-impl-namespace`) diff/`--update` -> Lake -> `up-lean-check` + `nanoda_bin` kernel replay | `up proofs` (auto-discovers spec; `--spec <DIR>` overrides) |
| `up elf` | Bare-metal `build-std=core` ELF audit (W^X, `0 B` `.data`, forbidden symbols, stack budget) & optional QEMU smoke | `up elf audit --qemu` · `up elf scan target/audit.elf` |
| `up git-hook` | Delta-only git seatbelt (Conventional Commits, Eclipse DCO `Signed-off-by:`, `5 MiB` blob cap, secret/path scan, optional `git-guard.toml`) | `up git-hook pre-commit` · `up git-hook commit-msg .git/COMMIT_EDITMSG` |
| `up slot` | Optional CPU/RAM/cgroup resource-pool wrapper (copy `config/pool.example.toml` to `$XDG_CONFIG_HOME/up/pool.toml`; `--wait`, `--burst`, `--mem-max`, `--timeout`) | `up slot -- up verify` |

Run `up <subcommand> --help` for full flags and supported bare-metal targets.

## Key Workflows

### Diagnostic Lanes (`verification/diagnostics/<lane>/`)
Put dependency-bearing tests, fuzzers, and benchmarks in `verification/diagnostics/<lane>/`
(`[a-z][a-z0-9_-]*`, regular non-symlink `Cargo.toml`/`Cargo.lock`, SPDX header, `publish = false`,
`license = "Apache-2.0"`, `edition = "2024"`, bare `[workspace]` without `members`/`*.workspace =
true`, one-way in-repo subject path deps; no cross-lane/reverse edges; no wire/Protobuf deps in
`up-rust`). `up boundary` validates layout; run checks from the lane directory:
```sh
cargo +1.100.1 generate-lockfile --offline && cargo +1.100.1 test --offline --locked
CARGO_NET_OFFLINE=true cargo deny --offline --locked --config "${XDG_DATA_HOME:-$HOME/.local/share}/up/config/deny-diagnostics.toml" check bans licenses sources
```

### Proofs, Lean Spec Audit & RO Store Packing (`up proofs`, `up-lean-check`, `pack-lean-spec.sh`)
`up proofs` auto-discovers the cached RO spec store (`$XDG_DATA_HOME/up/current/spec`) or sibling
`up-spec-lean4` and runs `nanoda_bin` by default (`--no-nanoda` is dev-only). Every public
`<Gen>.Funs` def needs a non-vacuous theorem reachable from `--root`; avoid the 12 Aeneas reserved
names (`ok`, `fail`, `div`, `cont`, `done`, `lift`, `loop`, `massert`, `panic`, `undef`, `some`,
`none`). In `up-spec-lean4`, run `lake --no-cache --wfail build && up-lean-check spec-audit --jobs 2`.
Pack relocatable `.olean` stores via `scripts/pack-lean-spec.sh [--packages] <dir> <out.tar.zst>`.

### Git Hooks (`up git-hook`)
Defaults validate Conventional Commits, Eclipse DCO `Signed-off-by: Name <email>` (`UP_DCO_SIGNER`
overrides), `--config git-guard.toml`, `--deny-file`, secrets, and `5 MiB` blobs.

## Repository Layout
- `up-cli/` (`verify`, `boundary`, `proofs`, `elf`, `git-hook`, `slot`) · `UpLeanCheck/` (`up-lean-check`)
- `config/` (`clippy-safety.toml`, `deny.toml`, `deny-safety.toml`, `deny-diagnostics.toml`, `git-guard.example.toml`, `pool.example.toml`)
- `registry/` (`repo-profiles.json`, `SPEC_PIN.json`) · `scripts/` (`bootstrap.sh`, `doctor.sh`, `clone-all.sh`, `pack-lean-spec.sh`)
- `justfile` · `.mise.toml` · `mise.lock` · `REUSE.toml` · `git-hooks/` · `.github/workflows/` (`verify-harness.yml`, `verify-reusable.yml`, `verify-lean.yml`, `release.yml`)

## Contributor Docs & License
- [`CONTRIBUTING.md`](CONTRIBUTING.md) · [`THREAT_MODEL.md`](THREAT_MODEL.md) · [`AGENTS.md`](AGENTS.md) · [`.agents/skills/up-dev/SKILL.md`](.agents/skills/up-dev/SKILL.md) (sibling repos: `../up-verify-harness/.agents/skills/up-dev/SKILL.md`)
- Licensed under the Apache License, Version 2.0 ([`LICENSE`](LICENSE) · [`NOTICE`](NOTICE) · [`REUSE.toml`](REUSE.toml)).
