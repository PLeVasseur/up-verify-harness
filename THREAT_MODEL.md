<!-- SPDX-License-Identifier: Apache-2.0 -->
# Threat Model

> **Scope & Safety Disclosures**
> - `PRODUCTION = NO-GO` · `SILICON_QUALIFICATION = NO-GO` · `ASIL-B = NO-GO`
> - `QEMU_EMULATED_ONLY` · `PRODUCT_QUALIFICATION_PASS = false`

## What `up` and `up-lean-check` Defend Against

`up-verify-harness` models contributors and AI coding agents as honest-but-buggy and catches
accidental engineering regressions early in local development and CI:

- **Boundary, safety, and dependency regressions (`up boundary`, `cargo-deny`, `rustc`, `clippy`):**
  unauthorized `unsafe` code, workspace-profile violations, wire/Protobuf coupling into `up-rust`,
  disallowed first-party dependency edges, and malformed `verification/diagnostics/<lane>/` layouts.
- **Bare-metal ELF and stack regressions (`up elf`):** W^X section violations, non-zero `.data`,
  forbidden runtime symbols, call-graph + IRQ stack-budget overruns, and optional QEMU smoke
  failures (`QEMU_EMULATED_ONLY`).
- **Proof soundness and vacuity regressions (`up proofs`, `up-lean-check`, `nanoda_bin`):**
  stale Charon/Aeneas extractions, `sorry`/axiom/unsafe-opaque leaks, unreferenced Aeneas-generated
  definitions (`UNREFERENCED_GEN_DEF`), and independent `nanoda_bin` Lean kernel replay mismatches.
- **Accidental Git slips (`up git-hook`):** malformed commit messages, missing DCO `Signed-off-by:`,
  accidental upstream pushes, oversized blobs, and stray secrets or home-dir paths.

## Trust Boundaries & Explicit Non-Goals

- **Authoritative enforcement** lives in compilers (`rustc -F unsafe_code`), independent Lean proof
  kernels (`nanoda_bin`, fresh Lake builds), ephemeral GitHub Actions CI, branch protection,
  `CODEOWNERS`, and human code review.
- **Not a hostile same-UID sandbox:** local developer tooling (`up`, `up-lean-check`, `up git-hook`)
  is an accidental-slip seatbelt, not a security boundary against a malicious local process running
  as the same user.
- **No hardlink-count defense:** `up boundary` rejects symlinks in diagnostic-lane manifests, but
  hardlink-count tracking and OS-level filesystem sandboxing are explicit non-goals.
