<!-- SPDX-License-Identifier: Apache-2.0 -->
# Threat Model (Canonical Single Source)

> `PRODUCTION = NO-GO` · `SILICON_QUALIFICATION = NO-GO` · `ASIL-B = NO-GO`
> `QEMU_EMULATED_ONLY` · `PRODUCT_QUALIFICATION_PASS = false`

## What `up` and `up-lean-check` Defend Against
`up-verify-harness` models contributors and AI coding agents as **honest-but-buggy** and catches
accidental engineering regressions early in local development and CI:

- **Boundaries & Safety (`up boundary`, `cargo-deny`, `rustc`, `clippy`):** unauthorized `unsafe`,
  workspace-profile breaks, wire/Protobuf coupling into `up-rust`, disallowed first-party edges, and
  malformed `verification/diagnostics/<lane>/` layouts (symlinks rejected).
- **Bare-Metal ELF & Stack (`up elf`):** W^X violations, non-zero `.data`, forbidden runtime symbols,
  call-graph + IRQ stack overruns (`<= 4,096 B`), and QEMU smoke failures (`QEMU_EMULATED_ONLY`).
- **Proof Soundness (`up proofs`, `up-lean-check`, `nanoda_bin`):** stale Charon/Aeneas extractions,
  `sorry`/axiom/unsafe-opaque leaks, unreferenced generated defs, and `nanoda_bin` kernel mismatches.
- **Accidental Git Slips (`up git-hook`):** malformed commits, missing DCO, accidental upstream
  pushes (`eclipse-uprotocol/*`), oversized blobs, and secret or home-path leaks.
- **Credential & Memory Hygiene (`up-rust` `safety-core/` & `qm/` — Always In Scope):** `Debug`
  redaction, full `0..capacity` zeroization on drop and rejected paths with sound barrier ordering,
  and bounded hosted heap (`<= 4,096 B`).

## Authoritative Boundaries & Explicit Non-Goals
- **Authoritative Enforcement:** `rustc -F unsafe_code`, independent Lean kernels (`nanoda_bin`,
  fresh Lake builds), ephemeral GitHub Actions CI, branch protection, `CODEOWNERS`, and human review.
- **Accidental-Slip Seatbelt (Not a Same-UID Sandbox):** Local `up`, `up-lean-check`, and
  `up git-hook` catch accidental slips; hostile same-UID local evasion is an explicit non-goal.
- **Excluded Hardlink & Filesystem Sandboxing:** Symlinks in diagnostic manifests are rejected;
  hardlink-count tracking (`-links +1`) and OS filesystem sandboxing are explicit non-goals.
- **Excluded CLI-Flag Smuggling & Synthetic Module Trees:** Deliberate local `-- <args>`
  introspection flag smuggling (`-vh`, `-Whelp`, `-Chelp`, `-Ctarget_cpu=help`, `-Z=help`,
  `-lh`/`-lV`, duplicate `--root`) and synthetic out-of-fleet multi-hop `#[path]`/inline-`mod` Kani
  layouts absent from our 16 repositories are explicit non-goals.
- **Best-Effort Proof Heuristics & Honest Simulators:** `up-lean-check` circular-hypothesis checks
  catch accidental slips while `nanoda_bin` stays authoritative (contrived existential tautology
  puzzles and synthetic multi-hop re-exports are non-goals). Manual simulator clock rewinds
  (`now := 0`) breaking monotonicity assumptions are explicit non-goals.
