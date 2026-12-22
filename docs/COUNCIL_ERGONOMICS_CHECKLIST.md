<!--
Copyright (c) 2026 Contributors to the Eclipse uProtocol Project
SPDX-License-Identifier: Apache-2.0
-->

# Council ergonomics checklist (advisory, one page)

This list is for reviewers. No tool enforces it and it never blocks a slice on its own; a reviewer
raises a finding only with a concrete call site. **PRODUCTION = NO-GO, SILICON_QUALIFICATION = NO-GO,
ASIL-B = NO-GO.**

## API shape

- [ ] Names read like upstream `up-rust` (`UUri::matches`, `UStatus::ok` in the shell). A rename is
      justified only by the Tier-3 Aeneas guard (`ok`, `fail`, `div`, … in extracted code) or a real
      ambiguity, and the shell facade restores the idiomatic name.
- [ ] No positional-boolean or 6+-argument constructors; related inputs travel in a typed carrier.
- [ ] Standard derives (`Clone`, `Copy`, `PartialEq`, `Eq`, `Debug` where `no_std` allows) are present
      unless the item has a written reason not to.
- [ ] Containers are `<const N: usize>` or caller-provided slices; protocol constants are named (no magic
      numbers in library logic).
- [ ] Errors are enums that say what failed; no stringly-typed status.

## Proof and oracle meaning (check-proofs and check-oracle prove the mechanics; reviewers judge intent)

- [ ] Each A01 obligation states the property a user cares about, not a restatement of the code.
- [ ] Premises are the real preconditions; the witness instantiates them with meaningful values.
- [ ] Oracle branches cover every refusal and boundary named in the spec, and the A05 mutant models a
      plausible bug (off-by-one, swapped field, missing check).

## Custody and failure semantics

- [ ] Every refusal path fails closed and leaves caller-visible state unchanged (or documents the change).
- [ ] Two-phase `reserve` / `commit` / `abort` paths cannot leak a slot on cancellation.

## Documentation

- [ ] Public items say what they guarantee and when they refuse; examples compile as doc tests.
- [ ] The commit message carries the exact DCO line, no `Co-Authored-By:`, and the three NO-GO lines.
