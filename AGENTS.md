<!-- SPDX-License-Identifier: Apache-2.0 -->
# `up-verify-harness` Repository Guide

> `PRODUCTION = NO-GO` · `SILICON_QUALIFICATION = NO-GO` · `ASIL-B = NO-GO` ·
> `QEMU_EMULATED_ONLY` · `PRODUCT_QUALIFICATION_PASS = false`

## Layout

- `up-cli/`: `up` CLI (`verify`, `boundary`, `proofs`, `elf`, `git-hook`, `slot`)
- `UpLeanCheck/`: standalone Lean 4.36 auditor (`up-lean-check`)
- `config/`: `clippy-safety.toml`, `deny*.toml`, `git-guard.example.toml`, `pool.example.toml`
- `registry/`: `repo-profiles.json`, `SPEC_PIN.json`
- `scripts/`: `bootstrap.sh`, `doctor.sh`, `clone-all.sh`, `pack-lean-spec.sh`
- Root & CI: `git-hooks/`, `.github/workflows/`, `justfile`, `.mise.toml`, `mise.lock`,
  `REUSE.toml`

## Environment

- Ensure `$HOME/.local/bin` is on `PATH` (`bootstrap.sh` links `$HOME/.local/bin/up` and keeps
  pinned internal toolchains private under `${XDG_DATA_HOME:-$HOME/.local/share}/up` without
  clobbering `~/.local/bin` or global `rustup`/`elan` defaults).
- For optional `up slot` resource pooling, copy `config/pool.example.toml` to
  `${XDG_CONFIG_HOME:-$HOME/.config}/up/pool.toml`.

## Verification Commands

### Harness Self-Checks (This Repo)

```sh
./scripts/doctor.sh
up verify --fast                  # boundary, fmt, clippy, nextest, machete
up verify                         # adds doc, deny, hack
up boundary
```

### Consumer Repositories (e.g. `up-rust`)

```sh
up verify --fast                              # Tier 1 inner loop
up slot -- up verify [--elf-targets <csv>]    # Tier 2+ full pipeline (exit 75 if busy)
up proofs                                     # Auto-discovers spec cache (--spec <DIR>)
up elf audit --qemu [--target <triple>]       # Bare-metal ELF + QEMU_EMULATED_ONLY
up verify --stage boundary,deny,diagnostics   # Opt-in diagnostic lanes
```

### Lean Specification (`up-spec-lean4`)

```sh
up verify                         # Runs lean + boundary
up verify --stage lean            # Lake build, spec-audit, nanoda_bin & env scrubbing
```

### Git Hooks & Discovery

```sh
up git-hook pre-commit
up git-hook commit-msg .git/COMMIT_EDITMSG
up --help
up <subcommand> --help
just --list                                   # Inside up-verify-harness
just -f ../up-verify-harness/justfile --list  # From sibling repos
```

## Docs & Skill

- [`README.md`](README.md) — quickstart, CLI overview, and workflows
- [`CONTRIBUTING.md`](CONTRIBUTING.md) — ECA/DCO, commit style, and pre-PR checks
- [`THREAT_MODEL.md`](THREAT_MODEL.md) — scope, trust boundaries, and non-goals
- [`.agents/skills/up-dev/SKILL.md`](.agents/skills/up-dev/SKILL.md) — agent workflow skill
  (sibling repos: `../up-verify-harness/.agents/skills/up-dev/SKILL.md`)
