<!-- SPDX-License-Identifier: Apache-2.0 -->
# Verification Scope & Boundary Specification (Canonical Single Source)

> `PRODUCTION = NO-GO` · `SILICON_QUALIFICATION = NO-GO` · `ASIL-B = NO-GO`
> `QEMU_EMULATED_ONLY` · `PRODUCT_QUALIFICATION_PASS = false`

## What `up` and `up-lean-check` Verify
`up-verify-harness` models open-source contributors and coding assistants as **honest-but-buggy**
and catches accidental engineering regressions early in local development and CI:

- **Workspace Boundaries & Safety (`up boundary`, `cargo-deny`, `rustc`, `clippy`):** unintended
  `unsafe`, workspace-profile mismatches, wire/Protobuf coupling into `up-rust`, disallowed
  first-party dependency edges, and malformed `verification/diagnostics/<lane>/` layouts (symlinks
  rejected).
- **Bare-Metal ELF & Stack (`up elf`):** writable-and-executable ELF segments, non-zero `.data`,
  forbidden runtime symbols, call-graph + IRQ stack overruns (`<= 4,096 B`), and QEMU smoke
  failures (`QEMU_EMULATED_ONLY`).
- **Proof Soundness (`up proofs`, `up-lean-check`, `nanoda_bin`):** stale Charon/Aeneas
  extractions, `sorry`/axiom/unsafe-opaque definitions, unreferenced generated defs, and
  `nanoda_bin` kernel mismatches.
- **Accidental Git Slips (`up git-hook`):** malformed commits, missing DCO, accidental upstream
  pushes (`eclipse-uprotocol/*`), oversized blobs, and accidental API-key literals or local
  home-directory paths.
- **Sensitive-Buffer Lifecycle & Memory Bounds (`up-rust` `safety-core/` & `qm/` — Always In
  Scope):** redacted `Debug` output for `AuthToken`, full `0..capacity` byte clearing on drop and
  refused-input paths with proper compiler barrier ordering, and bounded hosted heap (`<= 4,096 B`).

## Authoritative Gates & Explicit Non-Goals
- **Authoritative Enforcement:** `rustc -F unsafe_code`, independent Lean kernels (`nanoda_bin`,
  fresh Lake builds), ephemeral GitHub Actions CI, branch protection, `CODEOWNERS`, and human
  review.
- **Accidental-Slip Seatbelt (Not a Local Isolation Boundary):** Local `up`, `up-lean-check`, and
  `up git-hook` catch accidental engineering mistakes; deliberate local-process workarounds by the
  same OS user are an explicit non-goal.
- **Excluded Hardlink & Filesystem Isolation Checks:** Symlinks in diagnostic manifests are
  rejected; hardlink-count tracking (`-links +1`) and OS-level filesystem isolation are explicit
  non-goals.
- **Excluded Forwarded Help Flags & Synthetic Module Trees:** Deliberate local `-- <args>`
  help/version pass-through flags (`-vh`, `-Whelp`, `-Chelp`, `-Ctarget_cpu=help`, `-Z=help`,
  `-lh`/`-lV`, duplicate `--root`) and synthetic out-of-fleet multi-hop `#[path]`/inline-`mod` Kani
  layouts absent from our 16 repositories are explicit non-goals.
- **Best-Effort Proof Heuristics & Monotone Test Clocks:** `up-lean-check` circular-hypothesis
  checks catch accidental proof slips while `nanoda_bin` remains authoritative (contrived
  existential tautology puzzles and synthetic multi-hop re-exports are non-goals). Manual test
  clock rewinds (`now := 0`) that break monotonicity assumptions are explicit non-goals.
