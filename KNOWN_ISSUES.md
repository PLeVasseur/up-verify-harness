<!-- Copyright (c) 2026 Contributors to the Eclipse uProtocol Project -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Known limits of v1.1.1

PRODUCTION = NO-GO · SILICON_QUALIFICATION = NO-GO · ASIL-B = NO-GO
QEMU_EMULATED_ONLY · PRODUCT_QUALIFICATION_PASS = false

The Path A plan skipped v1.0.2; v1.1.1 builds directly on tagged v1.1.0 with intra-slot parallelism and
closes the four converged v1.1.0 R2 non-blocking follow-ups while keeping five tools, five profiles,
and the frozen Git guard unchanged. These entries identify outstanding work and the checks needed to
close it. Run reproductions only on disposable copies. The named owner is the responsible component maintainer.

| ID and owner | Impact and reproducer | Next fix and closure test |
|---|---|---|
| S2-NB2 · launcher | A write failure before the first rename, including SIGXFSZ, can leave the preceding result in a reused output directory. | Require a fresh output and successful exit with current hashes. Test first-write interruption against a previous PASS and require independent run identity before reuse. |
| PB C3 r3 smoke ELF · Protobuf fixtures | Symbol inspection of the legacy Thumb and RV smoke executables finds `panic_const_add_overflow` in fixture arithmetic. The linked audit images have a separate check. | Use checked operations in that fixture and require both emulated counts plus zero matching smoke symbols. |
| Subscription C2 · Subscription proofs | Running hygiene on `fd65b5c4` rejects `local macro` by design. | Use explicit terms in S1/C3. Recheck the full closure and preserve rejection of the original macro. |
| S4-R5-NB1 · Lean hygiene | The lexer can leave `decide (native := true)` or `decide (config := { native := true })` to the deterministic `UvhSweep` backstop. | Add an earlier targeted diagnostic. Reject both spellings while accepting ordinary arithmetic with `native`. |
| FO-04 · target ELF | The audit probe can use unsafe operations or internal memory helpers. Insert an unsafe block or a reference to `uvh_mem` in the probe. Current Council preflight (`preflight_council.py`) rejects both. The harness alone cannot enforce that filter. | v1.1.2+ will move exported symbols out of the probe before applying the unsafe ban. Reject both examples and link the migrated C6 and C3 probes, whose current `no_mangle` exports conflict with a blanket ban. |
| FO-11, TB-01 · Git guard | A synthetic custom summary can nest `ASIL_B` with a contradictory GO. Official v2/v3 receipts use the checked top-level readiness block. | Keep `bin/check-git-guard` pinned at `1ee973b263dbedd065d1d6cecd7e243e74ccc4e0444804382e2c130211eb12f6`. In v1.1.2+ coordinate the new pin with schema validation. Reject contradictory aliases and replay authentic receipts. |
| S4-R2-NB3, S4-R2-NB4 · launcher/manifest | `verify_slice.sh` re-queries `rustup run stable rustc --print sysroot` for `check-target-elf` (which re-checks `rustc_pin_problem` fail-closed); a `bootstrap-only` manifest with `tck_command` fails closed under `set -u` instead of at manifest load. | Reuse verified `$BINDIR/rustc` and forbid `tck_command` on `bootstrap-only` in `load_slice_manifest()` in a future cleanup cut. |

## Scope of the v1.1.0 and v1.1.1 repairs

* **v1.1.1 intra-slot parallelism (`V111-L1`..`V111-L3`, `V111-M1`..`V111-M4`, `V111-X1`..`V111-X5`):**
  Concurrent two-root `leanchecker --fresh` replays and two-wave paired Miri targets inside one
  assigned two-core pair using optional unprivileged `bwrap` read-only views, with `--serial-checkers`
  and automatic serial fallback. Telemetry sidecars (`stages/*.intraslot.tsv`, `stages/telemetry.tsv`)
  stay outside JSON receipts and confer no qualification credit.
* **v1.1.0 R2 non-blocking follow-ups closed in v1.1.1 (`V111-F1`..`V111-F4`):**
  * **S2-NB1 / S4-R2-NB1 (`--copy-packages` check IDs):** `check-proofs` now emits distinct
    `lean.stage_packages.aeneas_backend` and `lean.stage_packages.lean_packages` IDs.
  * **S3-NB1 / S4-R2-NB2 (`core_dep` section qualification):** `check-workspace-boundary` qualifies
    `qm.<crate>.core_dep.<dep>.<kind>.no_default_features` by section kind (`normal`/`dev`/`build`)
    and folds early wire/Protobuf findings into one `up-rust.zero_wire_and_protobuf_crates` row.
  * **S2-NB2 / S3-NB2 (TCK parser hardening):** `uvh_common.tck_summary` strips ANSI escape sequences,
    accepts complete passing libtest rows before matching Gherkin outcome words, and rejects Cargo
    `error: test failed` and prefixed `FAILED` rows fail-closed.
  * **S3-NB3 / S3-NB4 (bytecode hygiene and FO-03 legacy control):** `.gitignore` covers
    `bin/__pycache__/`, `templates/verify.sh` and `bin/verify_slice.sh` export
    `PYTHONDONTWRITEBYTECODE=1`, and `V111-F4` adds the 7-mutant control over `legacy_positions`.
* **FO-03** covers declared trusted safety dependencies. Check `V110-P1`, `V111-F4`, and dependency-bearing
  runs for `charon.offline_metadata`, `charon.lock_and_vendor_unchanged`, generated identity, and
  `DEPS_BINDING PASS`. The only legacy mapping is the reviewed PB r3 up-core documentation prefix.
  Other path drift requires regenerated, reviewed sources.
* **FO-12** covers every QM member, toolchain identity, staged messages and the full
  TCK output. Check `V110-Q1` through `V110-Q8`, `V111-F3`, the QM v2 dual run and up-tck C2.
  The four runner self-tests exercise the runner itself. Product conformance, QM MSRV,
  QM Miri and a separate binding image remain independent evidence requirements.

## Bucket 3 register

These groups include the original aliases. FO-11 and TB-01 appear above. Issues in external
scripts describe the audited snapshots. Their current status belongs to those components.
Reopen a group when its example affects a supported workflow. A real false pass, custody loss
or Git safety failure requires immediate action.

| IDs and owner | Impact and reproducer | Next fix and closure test |
|---|---|---|
| FO-15, F37, S1-NB1, S4-R3-NB2 · Lake adapter | A missing or unknown package type reaches Lake before rejection. | Check supported types at manifest load. Reject an invented type once and accept Git and path packages. |
| FO-05, FO-06, TB-09, F33, F34 · staging tools | Draft preflight can misclassify mutual blocks, killed mutants or folded headers. Interrupt staging after directory creation to expose residue. | Use structured metadata and rollback. Accept a real mutual block and killed mutant, preserve folded subjects and leave no partial publication. |
| TB-05, TB-08, TB-10 · ELF and workspace | Unbalanced generic names, edited disassembly separators or uncommon crate attributes can cause spurious parsing failures. | Validate delimiters and compare native output. Test malformed rows alongside LLVM 21 and rustc fixtures. |
| FO-18, TB-03 · Atlas | Grade caps can mislabel v0.9.0. Prose containing `not passed=1 failed=9` can resemble evidence. | Bind grades to structured receipts. Verify the grade on a clean slice and reject prose. |
| F15, F16, F20, F32 · Atlas | Empty or linked output, full disk, missing repository path or changed state can leave a partial dashboard. | Validate the registry and publish a stable snapshot atomically. Inject each failure and preserve the previous dashboard. |
| FO-16, FO-17, F22, F35 · docs and Lean CI | Private definitions and old shell references confuse text checks. A foreign working directory or a second failed temporary allocation can break CI. | Anchor checks and isolate fixtures. Exercise both spellings from another directory and verify cleanup on allocation failure. |
| TB-07, F17, F18 · Council rollup | Equal basenames distort overlap counts. Output aliasing a verdict or a changed review link can damage evidence. | Bind full relative paths and separate outputs. Preserve both verdicts and reject changed inputs. |
| F39, F40 · slice staging | Running archived development helpers or packaging a local helper makes the bundle unreliable. | Retire development entry points and check the tracked inventory. Repackage without those files and replay from patches. |
| F30, F36, F38, F43 · controls | Interrupted optional archives, fixture pruning, expanded loop literals or ad hoc Python imports can leave residue. | Publish archives atomically, confine pruning, quote fixture inputs and disable bytecode. Interrupt a fixture and compare the clean tree after replay. |
| F04, F05, F19 · standalone receipts and generators | Concurrent writers, a power loss, output equal to input or two identical destinations can clobber data. | Reserve distinct files and sync before replacement. Reject aliases and preserve inputs during interrupted publication. |
| F06, F07, F08 · dependency staging | An empty Cargo home, dangling config link, linked lock, in-tree scratch or late vendor failure can misplace output or impede retry. | Validate standalone paths and roll back failed copies. Exercise each refusal and retry into a fresh destination. |
| F09, S4-R3-NB1, F25 · cache and oracle paths | A missing directory followed by `../link` can obscure a redirect before canonicalization. | Reject ambiguous parent components. Check that a sentinel behind the link is untouched. |
| F10, F41, F42 · scratch lifecycle | Concurrent directory replacement during rollback or build can change a snapshot. Abrupt process termination leaves scratch. | Bind directory identities and record ownership. Simulate replacement and interruption, then recover only the reserved tree. |
| F12, F13, F27 · hashing and copies | A named pipe can block reads. Standalone copies may include skipped Git data. Optional content hashes omit empty directories and inode changes. | Align file policies across copies and digests. Reject the pipe, exclude VCS metadata and compare empty-directory behavior. |
| F14, F24, F28, F29 · launcher paths | In-tree temporary storage, empty work or spec arguments, pipes and unusual path characters can lead to residue, blocked reads or quoting failures. | Validate path roles before use and pass arguments directly. Exercise each shape with immutable input sentinels. |
| F21, F23, F31 · capacity | Simultaneous free-space samples can overbook disk. Legacy copy mode duplicates the package cache. | Use the read-only store and coordinate reservations. Run two constrained starts and verify the disk reserve survives. |
