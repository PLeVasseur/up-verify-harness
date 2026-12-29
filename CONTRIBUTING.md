<!-- SPDX-License-Identifier: Apache-2.0 -->
# Contributing to `up-verify-harness`

> `PRODUCTION = NO-GO` · `SILICON_QUALIFICATION = NO-GO` · `ASIL-B = NO-GO` ·
> `QEMU_EMULATED_ONLY` · `PRODUCT_QUALIFICATION_PASS = false`

## Licensing, Eclipse ECA & DCO

- Licensed under the Apache License, Version 2.0 ([`LICENSE`](LICENSE) · [`NOTICE`](NOTICE) · [`REUSE.toml`](REUSE.toml)).
- Include `SPDX-License-Identifier: Apache-2.0` at the top of every new source, script, config,
  workflow, and documentation file (`REUSE.toml` declares project-wide `SPDX-FileCopyrightText` and
  `Apache-2.0` metadata).
- Contributors must have a signed [Eclipse Contributor Agreement (ECA)](https://www.eclipse.org/legal/eca/)
  on file and certify every commit with a DCO sign-off: `git commit -s` (adds
  `Signed-off-by: Your Name <you@example.com>`; optionally set `UP_DCO_SIGNER`).
- Use [Conventional Commits](https://www.conventionalcommits.org/) (`type(scope): subject`,
  `<= 72` chars). Local hooks: `git config core.hooksPath git-hooks` here or
  `git config core.hooksPath ../up-verify-harness/git-hooks` in sibling repos.

## Pre-PR Verification

Ensure `${XDG_DATA_HOME:-$HOME/.local/share}/up/bin` is on `PATH` (placed there by
`scripts/bootstrap.sh` without overwriting existing `~/.local/bin` tools or global defaults). To
configure optional slot pooling, copy `config/pool.example.toml` to
`${XDG_CONFIG_HOME:-$HOME/.config}/up/pool.toml`.

**Harness self-checks (run inside `up-verify-harness`):**
```sh
./scripts/doctor.sh
shellcheck -S style scripts/* git-hooks/* && taplo check config/*.toml .mise.toml REUSE.toml
up verify --fast              # boundary, fmt, clippy, nextest, machete
up verify                     # full harness pipeline (adds doc, deny, hack)
```
When editing `UpLeanCheck/`, also rebuild and run negative controls:
```sh
(cd UpLeanCheck && lake --no-cache build up-lean-check)
./UpLeanCheck/tests/run_negative_controls.sh UpLeanCheck/.lake/build/bin/up-lean-check
```

**Consumer product repositories (e.g. `up-rust`):**
```sh
up verify --fast              # Tier 1 fast inner loop: boundary, fmt, clippy, nextest, machete
up slot -- up verify          # Tier 2+ full pipeline (optional pool.toml; exit 75 if busy/low-RAM)
up proofs                     # auto-discovers spec cache; pass --spec <DIR> to override
up elf audit --qemu           # QEMU_EMULATED_ONLY (or --elf-targets <csv> with up verify)
```

- **Lean specification (`up-spec-lean4`):** `lake --no-cache --wfail build && up-lean-check spec-audit --jobs 2`
- **Diagnostic lanes (`verification/diagnostics/<lane>/`):** from the lane dir, run
  `cargo +1.100.1 test --offline --locked` and
  `CARGO_NET_OFFLINE=true cargo deny --offline --locked --config "${XDG_DATA_HOME:-$HOME/.local/share}/up/config/deny-diagnostics.toml" check bans licenses sources`

## References
See [`README.md`](README.md) for quickstart and CLI usage, and [`THREAT_MODEL.md`](THREAT_MODEL.md)
for scope, trust boundaries, and safety disclosures.
