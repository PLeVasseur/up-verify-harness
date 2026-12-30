<!-- SPDX-License-Identifier: Apache-2.0 -->
# `up-verify-harness` (`v2.0.3`)

Rust and Lean 4 verification harness for uProtocol Rust crates and Lean 4 specifications.
Provides the `up` CLI (`up-cli/`) and standalone Lean 4.36 auditor (`up-lean-check`),
delegating directly to `cargo`, `nextest`, `clippy`, `cargo-deny`, `cargo-hack`, `miri`,
`kani`, `lake`, and `nanoda_bin`.

> **Scope & Safety Disclosures**
> - `PRODUCTION = NO-GO` — engineering and research verification tooling only; no release,
>   target-silicon, or ISO 26262 certification claim.
> - `SILICON_QUALIFICATION = NO-GO` · `ASIL-B = NO-GO`
> - `QEMU_EMULATED_ONLY` · `PRODUCT_QUALIFICATION_PASS = false` — bare-metal QEMU runs are
>   emulated smoke tests only and do not qualify target hardware.

## Quickstart

Run from the parent directory of your uProtocol repositories (`bootstrap.sh` supports Linux
`x86_64` and `aarch64`; use a Linux container on macOS or Windows).

On Debian/Ubuntu, install host prerequisites first:

```sh
sudo apt-get install -y git build-essential jq curl zstd
```

For bare-metal QEMU smoke tests, also install `qemu-system-arm qemu-system-riscv` (use
`qemu-system-misc` instead of `qemu-system-riscv` on Ubuntu 24.04).

### Online

```sh
git clone https://github.com/eclipse-uprotocol/up-verify-harness
./up-verify-harness/scripts/doctor.sh --pre-install
./up-verify-harness/scripts/bootstrap.sh

# 2-repo quickstart (or use clone-all.sh below)
git clone https://github.com/eclipse-uprotocol/up-rust
./up-verify-harness/scripts/doctor.sh
```

`bootstrap.sh` links `$HOME/.local/bin/up` (already on `PATH` on standard Linux distros) and keeps
pinned internal toolchains private under `${XDG_DATA_HOME:-$HOME/.local/share}/up` so `up` resolves
them automatically without shadowing your `~/.local/bin` tools or `elan` defaults.

### Setup Notes & Tiers

- **Isolated shims:** `bootstrap.sh` installs shims into
  `${XDG_DATA_HOME:-$HOME/.local/share}/up/bin` and `registry/SPEC_PIN.json` into
  `${XDG_DATA_HOME:-$HOME/.local/share}/up/registry/SPEC_PIN.json` without overwriting
  existing `~/.local/bin` tools or global `rustup`/`elan` defaults. It links `~/.local/bin/up`
  only when absent or already pointing into `$XDG_DATA_HOME/up`. Pass `--link-local-bin` or
  `--set-defaults` to opt in.
- **Bootstrap tiers (default: `--tier 1`):**
  - `0`: Rust toolchains and `up`.
  - `1`: Tier 0 plus locked `.mise.toml` tools.
  - `2` / `all`: Tier 1 plus Lean 4.36, Charon, Aeneas, `nanoda_bin`, and a source-built
    `up-lean-check` (requires `glibc >= 2.30`; fetches from `UP_RELEASE_BASE`, defaulting to
    `v2.0.3`, or from `--offline-mirror <DIR>`).
  - `3` (or `--with-kani`): adds Kani.
- **Cloning repositories:** run `./up-verify-harness/scripts/clone-all.sh` (default org:
  `eclipse-uprotocol`; git hooks enabled by default). Supported flags include `--only <csv>`,
  `--best-effort` (skips unavailable/404 repos with a summary count), `--org <YOUR_ORG>`, and
  `--manifest <FILE>`.
- **Full readiness & sibling tasks:** run
  `./up-verify-harness/scripts/doctor.sh --full --with-kani` for Tier 2/3 checks. From
  sibling repos, list or inspect tasks with:

```sh
just -f ../up-verify-harness/justfile --list
just -f ../up-verify-harness/justfile status <root>
```

### Offline Mirror

```sh
git clone "$MIRROR/git/up-verify-harness.git"
./up-verify-harness/scripts/bootstrap.sh \
  --offline-mirror "$MIRROR" --tier all --with-kani
./up-verify-harness/scripts/clone-all.sh --fork-base "$MIRROR/git"
```

## Daily Commands

Run inside a repository or pass `-C` / `--repo <DIR>`. Global flags `--json` and `-q` /
`--quiet` work on every subcommand. Run `up <subcommand> --help` for full flags and supported
bare-metal targets.

**Exit codes:** `0` pass, `1` fail, `2` usage/config/tool, `75` slot busy or low RAM,
`124` timeout.

| Command | Purpose |
|---|---|
| `up verify` | Fast inner loop (`--fast`), full pipeline, or targeted `--stage` runs |
| `up boundary` | Workspace layout, profile rules, diagnostic lanes, and wire-out isolation |
| `up proofs` | Charon, Aeneas (`-impl-namespace`), Lake, `up-lean-check`, and `nanoda_bin` |
| `up elf` | Bare-metal `build-std=core` ELF audit (W^X, `0 B` `.data`, stack) and QEMU smoke |
| `up git-hook` | Delta-only Conventional Commits, Eclipse DCO, blob cap, and secret checks |
| `up slot` | Optional CPU/RAM/cgroup resource-pool wrapper (`pool.toml`) |

**`up verify` stages:**

- `--fast` runs `boundary`, `fmt`, `clippy`, `nextest`, and `machete`.
- Full `up verify` adds `doc`, `deny`, `hack`, plus Tier 2+ `proofs`, `elf` (`up verify` and
  `up verify --stage elf` run `--qemu` unless `--fast` or `-- --no-qemu`), `kani`, `check32`
  (`qm/` on `i686`/`powerpc`, `--all-targets`), `miri` (smart-skips pure-safe `no_std` crates
  with zero external deps), and `lean` as applicable to the repository profile.
- Opt-in stages (never run by default or `--fast`): `asan`, `tsan`, `diagnostics`.

```sh
# Verification pipelines
up verify --fast                                  # Tier 1 inner loop
up verify [--elf-targets <csv>]                   # Full pipeline (optional ELF subset)
up verify --stage nextest -- -p up-core           # Single stage with forwarded args
up verify --stage lean [-- --root <MOD>]          # Lean 4 spec build, audit & nanoda
up verify --stage boundary,deny,diagnostics       # Opt-in diagnostic lanes

# Direct subcommands
up boundary                                       # Workspace & wire-out layout check
up proofs                                         # Auto-discovers --spec (override: --spec <DIR>)
up proofs --update --extract-only                 # Refresh Aeneas .lean before proofs (dev-only)
up proofs --lake-only --root <MOD>                # Fast Lake-only single-module build (dev-only)
up elf audit --qemu [--target <triple|csv>]       # Bare-metal audit + QEMU smoke
up elf scan target/audit.elf                      # Offline static ELF scan
up git-hook pre-commit                            # Staged delta check
up git-hook commit-msg .git/COMMIT_EDITMSG        # Commit message & DCO check
up slot -- up verify                              # Pooled run (--wait/--burst/--mem-max)
```

To enable `up slot` resource pooling, copy `config/pool.example.toml` to
`${XDG_CONFIG_HOME:-$HOME/.config}/up/pool.toml` (supports `--wait`, `--burst`, `--mem-max`,
and `--timeout`).

## Key Workflows

### Diagnostic Lanes (`verification/diagnostics/<lane>/`)

Place dependency-bearing tests, fuzzers, and benchmarks in standalone diagnostic lanes
strictly outside the product dependency graph (`diagnostic_only = true`,
`qualification_credit = false`):

- **Naming & files:** lowercase lane name matching `[a-z][a-z0-9_-]*` containing regular,
  non-symlink `Cargo.toml` and `Cargo.lock` files.
- **Manifest rules:** SPDX header, `publish = false`, `license = "Apache-2.0"`,
  `edition = "2024"`, and a bare `[workspace]` table with no `members` or `*.workspace = true`.
- **Dependency rules:** one-way path dependencies into in-repo subject crates only; no
  cross-lane or reverse edges, and no wire or Protobuf dependencies in `up-rust`.

```sh
# Inside verification/diagnostics/<lane>/ when creating or updating Cargo.lock:
cargo +1.100.1 generate-lockfile --offline

# From the repository root (layout, cargo-deny, fmt, clippy -F unsafe_code, tests):
up verify --stage boundary,deny,diagnostics
```

### Proofs, Lean Spec Audit & RO Store Packing

- **Spec discovery & replay:** `up proofs` auto-discovers `--spec` from the cached read-only
  spec store (`${XDG_DATA_HOME:-$HOME/.local/share}/up/current/spec`) or a sibling
  `up-spec-lean4` checkout (no manual `--spec` needed normally; pass `--spec <DIR>` to
  override) and runs `nanoda_bin` by default (`--no-nanoda` is dev-only, rejected in CI).
- **Pre-proof extraction & refresh:** run `up proofs --update --extract-only` to refresh
  generated Aeneas `.lean` files before writing new proofs (skips Lake and kernel replay;
  dev-only, rejected in CI). Once proofs exist, run `up proofs --update` to refresh generated
  files and verify coverage.
- **Fast Lake-only iteration:** run `up proofs --lake-only --root <MOD>` to iterate on a single
  Lean module without Charon/Aeneas extraction or kernel replay (dev-only, rejected in CI).
- **Proof coverage:** every public definition in `<Gen>.Funs` needs a non-vacuous theorem
  reachable from `--root`.
- **Aeneas reserved names (12):** avoid `ok`, `fail`, `div`, `cont`, `done`, `lift`, `loop`,
  `massert`, `panic`, `undef`, `some`, and `none` in extracted Rust code.
- **Lean specification (`up-spec-lean4`):** run `up verify` or `up verify --stage lean`
  inside `up-spec-lean4` to build `lakefile.toml` `defaultTargets`, auto-discover
  `UPProtocol`/`UPProtocolCI` roots for `spec-audit`, and run `nanoda_bin` replay (~2m; no need
  to redundantly run single-threaded `lake env leanchecker --fresh` locally, ~15m). Audit a
  single module with `-- --root <MOD>` (bare positional args like `-- <MOD>` are rejected):

```sh
up verify --stage lean
up verify --stage lean -- --root <MOD>
```

- **Relocatable `.olean` stores:** pack a prebuilt Lean spec store with:

```sh
./scripts/pack-lean-spec.sh [--packages] <dir> <out.tar.zst>
```

### Git Hooks (`up git-hook`)

With `core.hooksPath` set, `git commit` auto-runs `pre-commit` (staged files only) and
`commit-msg`. Defaults validate Conventional Commits, Eclipse DCO `Signed-off-by: Name <email>`
(`UP_DCO_SIGNER` overrides), secrets, and `5 MiB` blobs. Optional flags add
`--config git-guard.toml` and `--deny-file <PATH>`.

## Repository Layout

- `up-cli/`: `up` CLI (`verify`, `boundary`, `proofs`, `elf`, `git-hook`, `slot`)
- `UpLeanCheck/`: standalone Lean 4.36 auditor (`up-lean-check`)
- `config/`: `clippy-safety.toml`, `deny.toml`, `deny-safety.toml`, `deny-diagnostics.toml`,
  `git-guard.example.toml`, `pool.example.toml`
- `registry/`: `repo-profiles.json`, `SPEC_PIN.json`
- `scripts/`: `bootstrap.sh`, `doctor.sh`, `clone-all.sh`, `pack-lean-spec.sh`
- `git-hooks/`: local `commit-msg`, `pre-commit`, and `pre-push` shims
- `.github/workflows/`: `verify-harness.yml`, `verify-reusable.yml`, `verify-lean.yml`,
  `release.yml`
- Top-level files: `justfile`, `.mise.toml`, `mise.lock`, `REUSE.toml`

## Contributor Docs & License

- [`CONTRIBUTING.md`](CONTRIBUTING.md) — ECA/DCO, commit style, and pre-PR checks
- [`THREAT_MODEL.md`](THREAT_MODEL.md) — scope, trust boundaries, and non-goals
- [`AGENTS.md`](AGENTS.md) — concise repository guide for coding agents
- [`.agents/skills/up-dev/SKILL.md`](.agents/skills/up-dev/SKILL.md) — agent workflow skill
  (from sibling repos: `../up-verify-harness/.agents/skills/up-dev/SKILL.md`)
- Licensed under the Apache License, Version 2.0 ([`LICENSE`](LICENSE), [`NOTICE`](NOTICE),
  [`REUSE.toml`](REUSE.toml)).
