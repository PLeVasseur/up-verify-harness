<!-- SPDX-License-Identifier: Apache-2.0 -->
# `up-verify-harness` Repository Guide

- **Layout:** `up-cli/` (`up`: `verify`, `boundary`, `proofs`, `elf`, `git-hook`, `slot`), `UpLeanCheck/` (`up-lean-check`),
  `config/` (`clippy-safety.toml`, `deny*.toml`, `git-guard.example.toml`, `pool.example.toml`), `registry/` (`repo-profiles.json`, `SPEC_PIN.json`),
  `scripts/` (`bootstrap.sh`, `doctor.sh`, `clone-all.sh`, `pack-lean-spec.sh`),
  `git-hooks/`, `.github/workflows/`, `justfile`, `.mise.toml`, `mise.lock`, `REUSE.toml`.
- **Environment:** keep `${XDG_DATA_HOME:-$HOME/.local/share}/up/bin` on `PATH` (`bootstrap.sh` installs all shims there without clobbering `~/.local/bin` or global `rustup`/`elan` defaults); copy `config/pool.example.toml` to `${XDG_CONFIG_HOME:-$HOME/.config}/up/pool.toml` for `up slot`.
- **Harness self-checks (this repo):** `./scripts/doctor.sh` · `up verify --fast` (`boundary`, `fmt`, `clippy`, `nextest`, `machete`) · `up verify` (adds `doc`, `deny`, `hack`) · `up boundary`
- **Consumer repos (e.g. `up-rust`):** `up verify --fast` (Tier 1 inner loop) · `up slot -- up verify` (Tier 2+ full pipeline; `--elf-targets <csv>` for subsets; exit `75` if busy/low-RAM) ·
  `up proofs` (auto-discovers spec cache) · `up elf audit --qemu`
- **Lean spec (`up-spec-lean4`):** `lake --no-cache --wfail build && up-lean-check spec-audit --jobs 2`
- **Git hooks:** `up git-hook pre-commit` · `up git-hook commit-msg .git/COMMIT_EDITMSG`
- **Live CLI & recipes:** `up --help` · `up <subcommand> --help` · `just --list` (sibling repos: `just -f ../up-verify-harness/justfile --list`).
- **Docs & skill:** [`README.md`](README.md) · [`CONTRIBUTING.md`](CONTRIBUTING.md) · [`THREAT_MODEL.md`](THREAT_MODEL.md) ·
  [`.agents/skills/up-dev/SKILL.md`](.agents/skills/up-dev/SKILL.md) (sibling repos: `../up-verify-harness/.agents/skills/up-dev/SKILL.md`).
- **Disclosures:** `PRODUCTION = NO-GO` · `SILICON_QUALIFICATION = NO-GO` · `ASIL-B = NO-GO` ·
  `QEMU_EMULATED_ONLY` · `PRODUCT_QUALIFICATION_PASS = false`.
