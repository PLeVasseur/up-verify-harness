<!-- SPDX-License-Identifier: Apache-2.0 -->
# Contributing to `up-verify-harness`

> `PRODUCTION = NO-GO` · `SILICON_QUALIFICATION = NO-GO` · `ASIL-B = NO-GO` ·
> `QEMU_EMULATED_ONLY` · `PRODUCT_QUALIFICATION_PASS = false`

## Licensing, Eclipse ECA & DCO

- Licensed under the Apache License, Version 2.0 ([`LICENSE`](LICENSE) · [`NOTICE`](NOTICE) ·
  [`REUSE.toml`](REUSE.toml)).
- Include <!-- REUSE-IgnoreStart -->`SPDX-License-Identifier: Apache-2.0`<!-- REUSE-IgnoreEnd -->
  at the top of every new source, script, config, workflow, and documentation file (`REUSE.toml`
  declares project-wide `SPDX-FileCopyrightText` and `Apache-2.0` metadata).
- Contributors must have a signed
  [Eclipse Contributor Agreement (ECA)](https://www.eclipse.org/legal/eca/) on file and
  certify every commit with a DCO sign-off: `git commit -s` (adds
  `Signed-off-by: Your Name <you@example.com>`; optionally set `UP_DCO_SIGNER`).
- Use [Conventional Commits](https://www.conventionalcommits.org/) (`type(scope): subject`,
  `<= 72` chars). Enable local hooks with `git config core.hooksPath git-hooks` here or
  `git config core.hooksPath ../up-verify-harness/git-hooks` in sibling repositories.

## Pre-PR Verification

Ensure `$HOME/.local/bin` is on `PATH` so `up` resolves via `$HOME/.local/bin/up` (`scripts/bootstrap.sh`
keeps pinned internal toolchains private under `${XDG_DATA_HOME:-$HOME/.local/share}/up` without
overwriting existing `~/.local/bin` tools or global defaults). To configure optional slot pooling, copy
`config/pool.example.toml` to `${XDG_CONFIG_HOME:-$HOME/.config}/up/pool.toml`.

### Harness Self-Checks (Inside `up-verify-harness`)

```sh
./scripts/doctor.sh
shellcheck -S style scripts/* git-hooks/* UpLeanCheck/tests/*.sh
shfmt -d -i 2 -ci scripts/*.sh git-hooks/* UpLeanCheck/tests/*.sh
taplo check config/*.toml .mise.toml REUSE.toml
up verify --fast                  # boundary, fmt, clippy, nextest, machete
up verify                         # full harness pipeline (adds doc, deny, hack)
```

When editing `UpLeanCheck/`, also rebuild and run negative controls:

```sh
(cd UpLeanCheck && lake --no-cache build up-lean-check)
./UpLeanCheck/tests/run_negative_controls.sh UpLeanCheck/.lake/build/bin/up-lean-check
```

### Consumer Product Repositories (e.g. `up-rust`)

```sh
up verify --fast                              # Tier 1 inner loop
up slot -- up verify [--elf-targets <csv>]    # Tier 2+ full pipeline (exit 75 if busy)
up proofs                                     # Auto-discovers spec (--spec <DIR>)
up elf audit --qemu [--target <triple>]       # QEMU_EMULATED_ONLY
```

### Lean Specification (`up-spec-lean4`)

Run from `up-spec-lean4` (`up verify` runs `lean` and `boundary`; `--stage lean` runs the
Lean build, `up-lean-check spec-audit`, `nanoda_bin` replay, and environment scrubbing):

```sh
up verify --stage lean
```

### Diagnostic Lanes (`verification/diagnostics/<lane>/`)

Generate or refresh a lane lockfile inside the lane directory, then run the opt-in
diagnostics pipeline from the repository root:

```sh
# Inside verification/diagnostics/<lane>/ when updating Cargo.lock:
cargo +1.100.1 generate-lockfile --offline

# From the repository root:
up verify --stage boundary,deny,diagnostics
```

## References

See [`README.md`](README.md) for quickstart and CLI usage, and
[`THREAT_MODEL.md`](THREAT_MODEL.md) for scope, trust boundaries, and safety disclosures.
