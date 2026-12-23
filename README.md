<!--
Copyright (c) 2026 Contributors to the Eclipse uProtocol Project
SPDX-License-Identifier: Apache-2.0
-->

# up-verify-harness (Model 2: five shared checks)

Shared verification for the proven-from-scratch uProtocol Rust repositories (`PLeVasseur/*`).
**PRODUCTION = NO-GO. SILICON_QUALIFICATION = NO-GO. ASIL-B = NO-GO.** Ferrocene `26.11.0`
qualification is pending, so no receipt can claim product qualification.

## Layout

`qm/` is the non-safety-critical Rust Edition 2024 `std` workspace with its own `Cargo.lock` and no formal extraction. QM denotes ISO 26262 Quality Management scope and makes no certification claim.

Use one slice manifest for each run. The launcher reads its registered role and profile.
Each workspace must have its own manifest and lock. A root Cargo manifest or a legacy
`shell` entry is rejected.

| Profile | Workspaces | Required evidence |
|---|---|---|
| `pure-core` | `safety-core` | Native, proofs, oracle and ELF |
| `dual-workspace` | `safety-core` and `qm`, optionally `safety-bindings` | Core gates, native checks on every workspace and a counted TCK |
| `qm-only` | `qm` | Native QM checks and a counted TCK |
| `audited-binding` | `safety-bindings`, optionally `safety-core` | Native and ELF. A binding-only image without declared proofs or oracle leaves core proofs and oracle to the core slice. |
| `bootstrap-only` | None | Setup only. All Cargo manifests and diagnostic lanes are forbidden. |

The boundary records the verified stable Cargo and rustc paths and checks Clippy identity.
Metadata, native builds and the TCK use this installation with an explicit `RUSTC` even
when QM configures `build.rustc`. Every QM member
declares Rust 1.88, forbids unsafe code and undergoes all-target Clippy with `-F unsafe_code`.
Bindings use `-D unsafe_op_in_unsafe_fn`. The safety workspaces run separate 1.88 and four-target
Miri tests. These five rows are explicitly inapplicable to QM. Product transfer still needs its
own MSRV and Miri evidence. A core probe gives no ELF credit to a sibling binding.

The TCK command must exit successfully with exactly one standalone `N scenarios (N passed)`
line, allowing singular `scenario`. Both counts must be positive and equal. Repeated summaries
or failed, skipped, undefined or pending outcomes invalidate the run. A count establishes only
the exercised scenarios. The runner shell enables `pipefail` and rejects explicit Rust test
failures in the log. The up-tck runner's self-tests confer no consumer scenario coverage.
Its optional up-subscription fixture requires defaults off and the dedicated `subscription` feature.
A staged run checks a supplied message separately and grants no checkout or commit clearance.

### Diagnostic packages

Each optional `verification/diagnostics/<lane>/` contains one unpublished, independently
locked package with `publish = false`, its own `[workspace]` and `unsafe_code = "forbid"`.
Use lowercase lane names matching `[a-z0-9][a-z0-9_-]*`. Manifests and locks must be regular
single-link files. Links, nested packages, workspace inheritance, overrides, sibling dependencies
and product dependencies on lanes are rejected. Relative paths may point only to actual
in-repository product members. The up-rust wire and Protobuf ban extends to lanes and locks.
Keep dependency-free XS-4 tests in `qm/crates/*/tests/` and `cfg(kani)` in the bindings.

The boundary checks the full snapshot and inventories lanes statically. A literal path into
`verification/diagnostics` is forbidden in product modules and includes, even in inactive
inline modules. Binding rejects duplicate check IDs within a stage receipt. Only after the boundary passes
does the launcher remove the diagnostic directory from its private build copy. Binding rechecks
`repo_tree_sha256` and `production_projection_sha256`. Without lanes these hashes match.
Optional `verification/diagnostics.json` remains in the product copy. No lane is built or
credited by the launcher. Separate `up-diagnostic-lane-receipt-v1` evidence stays outside
`SLICE_RECEIPT.json` with `diagnostic_only=true`, `qualification_credit=false`, both pass
flags false, the three NO-GO values and `QEMU_EMULATED_ONLY`.

## Threat Model & v1.1.0 Scope (Model 2 Thin Toolbox)

Owner-ratified Model 2 scope for `v1.1.0`. The harness is a thin toolbox of five checks; every
receipt keeps **PRODUCTION = NO-GO**, **SILICON_QUALIFICATION = NO-GO** and **ASIL-B = NO-GO**,
`PRODUCT_QUALIFICATION_PASS = false`, and QEMU results are `QEMU_EMULATED_ONLY`.

**In scope.** Slices whose safety code is compiler-generated Rust: `rustc` with the Ferrocene
`26.11.0` profile flags (`--edition 2021`, `-C opt-level=2 -C panic=abort -C overflow-checks=yes`),
`#![no_std]` and `#![forbid(unsafe_code)]` (so no `asm!`, `global_asm!` or `#[no_mangle]`), with proofs in Lean `4.36.0` / Lake `5.0.0` projects configured by `lakefile.toml`.
Against such a slice the checks are designed to fail closed when a slice tries to earn a PASS it has
not earned:

* spec and generated-code binding: blob-pinned `UPProtocol` sources, byte-identical Aeneas output,
  a Lake configuration limited to reviewed keys whose root package owns `UPProtocol*` and the
  generated modules, dependencies contained in the project, and exactly the pinned toolchain
  packages exempted. Every path a slice or oracle manifest names stays inside the repository and
  crosses no symlink. The checks compile `src/lib.rs` under the package's own crate name, so a
  `[lib]` table that points Cargo elsewhere is refused;
* build-time evaluation: `#eval` / `#eval!` is banned unconditionally in every byte of every
  hand-written `.lean` file, comments, doc comments and string literals included. The scan is
  lexer-free, so no divergence from Lean's lexer can hide one. `run_cmd`, `run_elab`, `run_meta`,
  `run_tac`, `initialize` / `builtin_initialize` and `#guard...` are banned in the same way, and
  are also matched anywhere in a line of the import closure. A word command is excused only where
  Lean always lexes a longer identifier: an identifier character follows it, or it ends a plain
  dotted name that starts at a token boundary (`Gen.State.impl.initialize`). `builtin_initialize` is
  never excused, and `#where.run_cmd` is reported. The built scratch copy is re-hashed after
  `lake build`;
* declarations and attributes: `axiom`, `opaque`, `unsafe`, `macro`, `elab`, `syntax`, `sorry`, `admit`,
  `native_decide` and the attributes `extern`, `implemented_by`, `csimp`, `init`, `builtin_init` and
  `export` are checked by `bin/uvh_lean_hygiene.lean`. This internal helper runs in batches with the
  pinned Lean 4.36.0 binary. Its token scan also rejects `decide +native`. It loads only the `Init`
  grammar when needed to confirm constructor names. It never imports or elaborates the input.
  Unknown syntax cannot suppress the independent token scan. Unterminated literals fail closed.
* import closures read byte-exact (a lone CR or a dotted `«...»` import fails closed) in
  `check-proofs` and `check-oracle`;
* oracle inputs: both Rust runners are built and hashed before Lake runs any slice code. After the runs
  the manifest, crate, deps, runner, patch, Lean sources, vectors and both Rust binaries must be
  unchanged;
* stack bounds: register transfers (annotated or not), Thumb `tbb`/`tbh`, AArch64 `blra*`/`bra*`, a
  RISC-V `jalr` that its `auipc` does not resolve and a branch without a destination make a bound
  unknown. All symbols at one address of one section are one function; a second section that reuses the
  offsets of a relocatable listing never stands in for it, and a relocated call is unresolved;
* receipts: a receipt needs a PASS row and only known statuses. `verify_slice.sh` accepts a passed
  tool stage only with that tool's own PASS receipt. The receipts of the four analysis tools must come
  from this harness and name this snapshot, this crate and this repository's `Cargo.lock` files;
* trusted dependencies: every `--dep` path component is checked before `..` is collapsed, crate
  digests hash nested source directories, and the receipts record the compiled deps as an ordered
  JSON array. A dependency digest covers every file of the dependency, its own `target/` included.
  `stage_offline_deps.py` records each dep's post-checksum staged tree digest when it
  stages it. `verify_slice.sh` captures that record's digest at once. It then binds the deps that
  `check-proofs`, `check-oracle` and `check-target-elf` consumed, and the final vendor tree, to the recorded
  values. A vendor change after staging therefore fails, even when all consumers measured it.
  The offline Cargo configuration sits in its own `CARGO_HOME` for the safety workspaces, so it
  neither changes the tested copy nor reaches `qm/`. Cargo would prefer a config file committed in the
  repository, so `check-workspace-boundary` refuses `.cargo/config` and `.cargo/config.toml` at the
  repository root and in the safety workspaces. Safety metadata, Clippy, tests, doctests, the unsafe
  check, MSRV tests and Miri setup and tests receive the staged configuration with `--config`.
  Clippy needs the option **after** the subcommand for its inner Cargo process. Formatting does
  not build dependencies. Charon inherits the verified safety home (NG-06).
* source layout: the full snapshot leaves out only `.lake/`, `.git/` and Cargo build directories (a
  `target/` beside a `Cargo.toml`). A Rust module directory `src/target/` or a Lean directory named `target/` is copied
  and hashed like any other source.

**Digest rules.** A symlink in a digested tree fails, and so does a skipped name that is itself a
symlink.

| Digest | Leaves out |
|---|---|
| audited crate (`crate_tree_sha256`) | top-level `target/`, `.lake/`, `.git/` |
| trusted dependency (archive pin, staging record, consumer receipts) | nothing |
| repository snapshot (`repo_tree_sha256`) | `.lake/` and `.git/` at any depth, Cargo build directories |
| proofs input (`proofs_tree_sha256`) | top-level `.lake/`, `.git/` |
| proofs integrity before and after the build | top-level `.lake/`, `.git/`, `UvhSweep.lean`, `lake-manifest.json` (bound by its own check) |
| harness (`harness_sha256`) | `.git/`, `__pycache__/` at any depth |

**Explicit non-goals for `v1.1.0`** (NG-01 to NG-16).

* **NG-01.** The harness does not sandbox builds. `cargo test`, Miri, Charon, `lake build`, the oracle
  runners and the manifest's `tck_command` run slice code on the host. The `#eval` ban, the post-build
  re-hash and the oracle's input re-hash protect gate integrity, not the host. The re-hash covers
  sources; `.olean` provenance rests on the `#eval` ban and the hygiene bans (`initialize`,
  `run_cmd`, `elab`, `macro`, ...).
* **NG-02.** Metaprogramming outside the token bans is left to Council review of the hand-written
  modules, including elaborators or `simproc`s registered only through an attribute. The import
  closure deliberately bans `local macro`, `scoped macro` and `elab` even with modifiers.
  Subscription C2 at `fd65b5c4` needs the S1/C3 migration. Ordinary and qualified imports
  under the `Lean` namespace, including `import Lean` and `import Lean.*`, are rejected by the hygiene
  lexer, as are `Lake`, `LakeMain`, `LeanExport`, `LeanIR` and their submodules.
  `leanchecker --fresh`, the kernel sweep and the re-hash still judge the proofs such code produces.
  The lexer reads `{...}` as code in the strings of `s!`, `m!`, `f!`, `v!`, `panic!`, `println!`, `throwError`,
  `dbg_trace` and `logInfo` / `logWarning` / `logError`; a string given to another macro that interpolates is one literal to it.
* **NG-03.** `check-target-elf` is a static listing analyzer for compiler-generated code. It is **not** a
  formal binary control-flow or dataflow verifier, and it does not defend against hand-written adversarial
  assembly. Examples it does not try to catch:
  * a synthetic branch that skips the `auipc` of a RISC-V `auipc` + `jr` pair and lands on the `jr`;
  * a hand-crafted return through a rewritten return address, such as `mov lr, r0; bxne lr` (A32) or
    `mov x30, x0; ret` (AArch64);
  * a hand-crafted `compiler_builtins::mem::memcpy`-named function with an allocation loop, a branch
    that skips its frame setup, or `strex` / `ldmdb sp!` / `mrc` writes that corrupt `r11`.

  In-scope source cannot produce these: `#![forbid(unsafe_code)]` excludes inline and global
  assembly. Stack records take precedence. Missing frames may be derived for the existing memory
  helpers and the pinned libcore `from_utf8` leaf on Thumbv7EM, RV32IMAC and Armv8-R. The latter
  requires the linked image, map, archive identity, matching instruction bytes and a balanced
  control-flow graph through every return. An unresolved transfer, cycle or unknown reachable
  frame fails a bare image even without a budget. Host fat LTO retains the panic and trap checks.
  Host stack results are informational.
* **NG-04.** Crate digests cover the crate directory. Reviewers must reject `#[path]` / `include!` that
  reach outside it. The boundary checks literal references into diagnostics. Dynamic paths,
  macros and other source escapes still need review. A dependency's own `target/` is hashed. An audited crate's
  top-level `target/` is build output, and `verify_slice.sh` leaves it out of the tested copy before
  anything compiles.
* **NG-05.** The pinned toolchain cache is a harness input. `check-proofs` verifies that each prebuilt Lake
  package has its manifest name, is a Git checkout at its manifest rev, has no modified tracked
  file and has no directory symlink or link leaving the package. It does not rebuild or re-verify
  the packages' prebuilt `.olean` files. In a read-only store the kernel refuses writes to them, and
  `prepare-ro-cache verify --digests` compares them with the digests taken when the store was made.
* **NG-06.** Charon uses the offline safety Cargo home for declared trusted dependencies.
  Locked metadata must resolve to the verified vendor libraries. Lock or vendor drift fails.
  Generated identity permits only the reviewed PB C3 r3 source-comment prefix change for
  up-core at `03f07bf4` with its exact reviewed tree. Positions and hashes are recorded.
  Other generated paths require byte identity after the standard SPDX handling.
* **NG-07.** `check-oracle` checks what the reviewed manifest declares: operations, branches,
  boundaries and the mutant. It does not know the intended inventory.
* **NG-08.** `spec.pinned_origin` proves origin and import, not use. No check shows that each
  observation of the Lean runner is computed from a spec declaration: one unused mention of a spec
  constant would satisfy such a test, and the body of a `partial def` runner is not in its kernel
  term. The receipt records the digests of the runner sources, so Council can review exactly those
  bytes.
* **NG-09.** The host executables (`rustc`, `lake`, `lean`, `charon`, `aeneas`, LLVM, QEMU) are trusted
  harness inputs. The harness checks the versions that `rustc`, the LLBC, `lean-toolchain`,
  `llvm-objdump-21` and QEMU report, and it records the paths and digests of the `rustc`, `lake`, `charon`, `aeneas`,
  LLVM and QEMU executables it calls. It does not pin host binary digests, and an executable that lies about its version is out of scope.
* **NG-10.** A local `#[allow(clippy::...)]` can lower a denied clippy lint. Clippy is defence in depth:
  unsafe code is judged by `-F unsafe_code`, panics by the ELF audit.
* **NG-11.** Host Git transport (`core.sshCommand`, `receivepack`, `~/.ssh/config`) is outside
  `check-git-guard`, which checks names, URLs, rewrites and push routing.
* **NG-12.** ARM hardware `udiv` / `sdiv` do not trap unless the silicon enables `DIV_0_TRP`. That is a
  silicon-configuration question, and SILICON_QUALIFICATION = NO-GO.
* **NG-13.** Safety crates with sibling dependencies inside one repository are not wired:
  `verify_slice.sh` passes `--dep` only for cross-repository trusted dependencies. Such a slice fails
  closed today. This must be addressed before the `up-safety-core`, `up-strict-mode`,
  `up-binding-core` or `up-streamer-static` slices.
* **NG-14.** The optional `BUILD_QUALITY_IN.md` additions remain outside this release.
* **NG-15.** `check-git-guard` does not check commit-message width and Conventional Commit style.
  Council reviews both. The release build script enforces 72 columns from patch 0021 on; patches
  0001 to 0020 are frozen at up to 79 columns.
* **NG-16.** The oracle kernel sweep checks built declarations before runner execution.
  The shared `UvhSweep` imports the executable root with `trustLevel := 0` and `loadExts := false`.
  A public top-level `partial def` driver named `uvhLoop` or `loop` in that root needs a matching compiler-generated
  partial companion of the same type and module. Failed sweeps stop the runners. The sweep does
  not prove the behavior of that IO loop or establish that observations implement the spec.

## Read-only toolchain store and intra-slot parallelism (v1.1.1)

`check-proofs` used to copy about 8 GiB of prebuilt Lean packages into every run. It now reads them in
place from one store that all concurrent runs share. Make the store once, from an existing toolchain
cache (which is only read):

```
bin/prepare-ro-cache prepare --source <toolchain-cache> --dest <new dir>   # copy, check, chmod -R a-w
bin/prepare-ro-cache verify  --store <dir> [--digests]
bin/verify_slice.sh ... --toolchain-cache <dir> [--serial-checkers]
```

* Lake 5.0.0 gets `--packages <file>`, a list of path packages (`"copy": false`) that the harness writes
  outside the project. The build, `leanchecker --fresh` and the kernel sweep all get the same file.
  `lakefile.toml` and `lake-manifest.json` stay byte-identical, and no symlink or package copy is made.
* With overrides Lake compares no revision, so `check-proofs` does it first: every package must be the
  unmodified Git checkout at the slice's own manifest revision, and must pass every other A02 rule. If
  one does not, Lake is not started.
* The store must have no write bit anywhere, must be reached without a symlink and may not be used as
  root. Only pinned relative file links within a Lean package are allowed. The fingerprint covers
  link text, type, mode, size, mtime and ctime before and after use. Git checks cover the checkout
  root even when Lake reads a contained `subDir`. Verification checks the recorded Lean and Miri
  pins and requires an existing `.lake/` for each package using `lakefile.lean`.
* A slice's own `.lake/package-overrides.json`, which Lake would load by itself, is refused by `check-proofs`
  (and `verify_slice.sh` copies no `.lake/`). `CI` never
  reaches Lake, because the Aeneas backend builds differently when it is set.
* The store also holds the Miri sysroot, fingerprinted before and after use. Without a store, or with `--copy-packages`, a run builds a private
  one. No run uses `$HOME/.cache/miri`, which a run with other flags would wipe.
* `--copy-packages` keeps the old behaviour for a writable cache and needs about 9 GiB of scratch.
* **Intra-slot parallelism (`v1.1.1`):** When running on one of the six allowed physical two-core pairs
  (`4,5` through `14,15`) with a verified read-only store and unprivileged `/usr/bin/bwrap` available,
  the harness overlaps two read-only workers inside the single assigned slot without adding heavy slots,
  tools, profiles, or receipt JSON fields:
  * **Paired `leanchecker --fresh`:** For two-root proof projects (release root plus witness module),
    after a single clean `lake --no-cache --wfail build` and unchanged `lake-manifest.json`, both roots
    are replayed concurrently on the two cores inside read-only `bwrap` views using resolved pinned
    absolute `lake` and `leanchecker` binaries. Full project, override, and manifest digests are frozen
    across the replays; any build, manifest, replay, or freeze failure blocks `UvhSweep` while source
    and store postchecks still execute. Results and logs are emitted in deterministic input order.
  * **Two-wave paired Miri:** Each safety workspace runs two waves (`x86_64`+`i686`, then `s390x`+`powerpc`)
    inside read-only `bwrap` views with disjoint private `CARGO_HOME`, `CARGO_TARGET_DIR`, `TMPDIR`,
    `XDG_CACHE_HOME`, `CARGO_BUILD_JOBS=1`, `RAYON_NUM_THREADS=1`, and a read-only overlaid `config.toml`
    checked by SHA-256 before and after setup and test. Each target advances from `setup` to `test` only
    after verifying the pinned warm-sysroot cache-hit line, the original `MIRI_SYSROOT` fingerprint is
    rechecked between waves, private worker trees are reaped between waves, and stages are recorded
    strictly in registry order by the parent Bash launcher.
  * **Automatic serial selection:** Passing `--serial-checkers`, having a single Lean root, using
    `--copy-packages`, lacking a verified read-only store, running on unassigned affinity, lacking
    working `bwrap` isolation, or having scratch headroom for serial only selects the original serial
    paths before dispatch (no automatic retry after a started pair fails).
  * **Telemetry outside JSON receipts:** Per-process monotonic intervals (`stages/proofs.intraslot.tsv`,
    `stages/<workspace>.miri.intraslot.tsv`) and per-stage wall-time/cgroup memory telemetry
    (`stages/telemetry.tsv`) are recorded outside JSON receipts and confer no qualification credit.

`verify_slice.sh` deletes each stage's build tree once that stage is recorded, and keeps the sources, the
vendor copies and `qm/target` for the binding (`stages/scratch_at_binding.txt` lists what was left).
Before it copies anything it checks that its scratch fits under 25 GiB for all of `/var/tmp` and leaves
20 GiB of disk free. If not, it exits **75**: nothing ran, retry later. Runs that start together do not see
each other's future use, so the launcher still limits their number. Run a heavy lane in its own scope:

```
systemd-run --user --scope -p MemoryMax=6G -p MemorySwapMax=0 -p OOMPolicy=kill bin/verify_slice.sh ...
```

## Commands

Contributors use ordinary tools (`cargo fmt`, `cargo clippy`, `cargo test`, `lake build`). The harness
adds only the checks that catch cross-repository failures, each with one stable command:

| Command | Checks |
|---|---|
| `bin/check-git-guard` | registry pinned to the Track C0 B2 projection (SHA-256 in the script); **STOP-1**: the parked `up-binding-core-rust`, `up-gateway-rust` and `up-transport-someip-rust` are always rejected. Fork-only push routing (`origin` = `PLeVasseur/*`, `upstream` push URL `DISABLED`, no `pushInsteadOf`, grafts or replace refs); exactly the class's remotes by exact name, a verified `origin` push URL, `insteadOf` only to `PLeVasseur/` or one non-parked `PLeVasseur/<repo>`, no legacy `.git/remotes` or `.git/branches` entry; `remote.origin.gh-resolved` unset or exactly `base`. Raw-line message rules: exactly one exact DCO `Signed-off-by: Pete LeVasseur <plevasseur@gmail.com>` as the last line, **zero `Co-Authored-By:`** (in a message file also inside a `#` comment), the three exact NO-GO disclosure lines, and no other line that gives `PRODUCTION`, `SILICON_QUALIFICATION`, `ASIL-B` or `PRODUCT_QUALIFICATION_PASS` one of the values `*GO`, `PASS`, `PASSED`, `READY`, `YES`, `TRUE`, `CERTIFIED`, `QUALIFIED`, `APPROVED` or `OK` (other wordings are left to review). Receipts keep the three NO-GO values and `PRODUCT_QUALIFICATION_PASS = false`, and every `evidence_class` is `QEMU_EMULATED_ONLY`. |
| `bin/check-workspace-boundary` | five profiles (`pure-core`, `dual-workspace`, `qm-only`, `audited-binding`, `bootstrap-only`) from `cargo metadata`: Edition 2021 `safety-core/` and `safety-bindings/`, Edition 2024 `qm/`, separate `Cargo.lock` files, crate-root `#![no_std]` / `#![forbid(unsafe_code)]` read by a Rust lexer (never from strings, comments or modules) on `safety-core` and `qm/crates/up-rust` (an unterminated literal or a shebang line yields no attribute), one library target at `src/lib.rs` named after its package, no build script, proc macro, binary target or unlisted `Cargo.toml` in a safety workspace, no per-package release profile in `safety-core`, zero external dependencies in `up-core` and no declared or resolved wire or Protobuf dependencies in `up-rust`, exactly one `up-core` (name, version, source/path) reached by a direct, unconditional `default-features = false` edge from `qm/crates/up-rust` (which an `up-rust` `qm/` must contain), trusted deps only from their pinned git source (a downstream wire/transport/streamer repository may take `up-core` itself as a `--trusted-dep` but may not ship a member of that name; `up-rust` never takes it from outside). `--repo-role` must be registered and not parked. No `.cargo/config` or `.cargo/config.toml` at the repository root or in a safety workspace. No identifier regexes. |
| `bin/check-proofs` | Charon (Rec groups audited; a failed pretty-print fails closed), Tier-3 Aeneas guard only, Aeneas `-backend lean -impl-namespace` byte identity, hand-written proof hygiene (no `#eval` / `#eval!`, `run_*`, `initialize` or `#guard...` in any byte of any hand-written module, comments and strings included; no lexer; in the import closure also no `axiom`, `opaque`, `unsafe`, `macro` or `elab` at any position outside comments and strings and no `extern`, `implemented_by`, `csimp`, `init` or `export` anywhere in an attribute list) and `leanchecker --fresh` on the release root **and** the witness module, `lake --wfail build` followed by a re-hash of the built sources (`lean.post_build_source_integrity`), out-of-process kernel sweep (0 `sorryAx`, 0 custom axioms, 0 `opaque`; witness module and every obligation closure swept), A01 exact extracted function (only in the byte-verified `<generated-dir>.Funs` module) + exact pinned spec anchor + a conclusion that is not syntactically reflexive or `True` after unfolding aliases and `let` + witness arity after the same unfolding (which fails when 512 steps do not finish), A02 blob-verified `up-spec-lean4` origin (root `UPProtocol.lean` included, no Lake redirection by any `lean_lib`/`lean_exe` whatever its name — shared `uvh_common.lake_redirects`: exactly one bare root `[[lean_lib]] name = "UPProtocol"`, reviewed `lakefile.toml` keys only (no `moreLeanArgs`, `buildDir`, ...), a root lib that can build `<generated-dir>.Funs`/`.Types` exactly as Lake 5.0.0 `isBuildableModule` decides (globs, or a root prefix whose own glob matches), the parsed `require` closure staged inside the project with canonical manifest `configFile`s and recursively free of anything named `UPProtocol` at any depth, slice-supplied dependencies `lakefile.toml`-only with contained `srcDir`s, and only the exact pinned toolchain packages (verified name, Git checkout at the manifest rev, no directory or escaping symlink) exempt; loaded modules ⊆ verified set), `--generated-dir` a single identifier, A03 Cargo↔Lake producer lockstep over every lock with no revision dropped, the audited crate's own lock included; pinned `charon_version` and `lean-toolchain`. The Lean packages are read in place from a read-only store through `lake --packages` (see below), or copied with `--copy-packages`. |
| `bin/check-oracle` | G10 differential oracle: exact manifest schema (no truthiness; typed argument specs; paths inside `--repo-root`), pinned `rustc` release and `lean-toolchain`, pinned spec origin and Lake redirect guard shared with A02, `require` read from the parsed TOML, import closure rooted at the manifest's own `[[lean_exe]]` and read byte-exact from each module's import header by a comment-aware lexer (a lone CR or a dotted `«...»` component fails closed), no `#eval` / `#eval!` / `run_*` / `initialize` / `#guard...` in any byte of a staged module outside the pinned spec, and the statement and attribute bans of `check-proofs` in the runner's own modules, spec unchanged by the build, Rust runners built and hashed before Lake runs and all of its inputs unchanged after the runs, shared SplitMix64 vectors with a recorded seed, harness-built Rust and Lean runners that must run (zero stderr bytes), unique ordered complete observations, every required branch hit, A05 compiling production mutant whose first diverging case is the predicted one, in the predicted field (later divergences are allowed and recorded); PASS only when every required check ran. |
| `bin/check-target-elf` | `llvm-objdump-21` zero-trap / zero-panic audit for x86-64, ARM/Thumb (thumbv7em, armv7r, armv8r), AArch64 and RV32 on rlib objects **and** final linked images (PB-R4-1, PB-R4-2 closed; non-x86 padding trap-classified; data only inside `$d` regions), banned soft division/modulo helpers of every width (32-bit `__aeabi_[u]idiv[mod]`, `__[u]{div,mod}si3`, the 64/128-bit families and `__aeabi_[il]div0`), libcore panic helpers by name pattern, traps including ARM `hvc`/`smc` and AArch64 `dcps1`-`dcps3`, `-Z emit-stack-sizes` worst-case stack with direct self-recursion, register-indirect calls/tail jumps and missing frames all making the bound unknown (ARM/Thumb condition codes and `.w`/`.n` normalised, so `blne`/`blxne`/`bxne` count; every `bx`/`blx` register other than the `bx lr` return, annotated or not, `bxj`, Thumb `tbb`/`tbh`, AArch64 `blra*`/`bra*` and any other `pc` write is a transfer; a RISC-V `auipc`+`jr <f>` tail call or `auipc`+`jalr <f>` call is an edge only when the pair computes the start of `<f>`; aliases are one node, nodes and targets are (section, address) pairs, a row counts for every extent that holds it, and a branch without a destination is unresolved; an A32/Thumb frame-pointer epilogue counts only after an earlier (in listing order) `add rF, sp, #k`/`mov rF, sp` with the same offset, and a realignment adds its full slack; a bare-metal image fails on an unknown bound with or without a declared budget), optional QEMU smoke (`smoke.rs` is a `#[forbid(unsafe_code)]` module without access to the harness runtime, and the output must hold exactly one summary line and no failure line); the receipt records the exact `rustc`, `llvm-objdump-21` and `qemu-system-*` versions checked against `TOOLCHAIN_PINS.json`. Receipt badges: `HOST_VERIFICATION_PASS`, `PRODUCT_QUALIFICATION_PASS` (always `false`); emulation is `QEMU_EMULATED_ONLY`. |

`bin/verify_slice.sh` runs all five plus `cargo fmt --all -- --check`, `cargo clippy --workspace
--all-targets -- -D warnings`, `-F unsafe_code` compiles, `cargo test` and, for safety workspaces, `cargo +1.88.0 test` and Miri on
x86_64, i686, s390x and powerpc (each counted, and a count of zero fails), `cargo test --doc` (it must
pass; its count is reported, and zero is an accepted WARN; `NOT_APPLICABLE` for a `qm/` without a
library target), a counted Gherkin TCK and a cross-stage binding (a PASS receipt of the right tool for
every passed tool stage, one harness, one crate, one pinned spec, and the trusted deps that `check-proofs`, `check-oracle` and `check-target-elf` consumed, as an ordered JSON array, equal to the immutable staging record by name, order, path and post-checksum tree digest, with the final vendor tree still
at that digest; the same snapshot in `check-workspace-boundary`, and exactly this repository's
`Cargo.lock` files in `check-proofs`), recording `NOT_APPLICABLE` with a
reason instead of skipping. A slice earns `HOST_VERIFICATION_PASS` only when every stage its profile
requires is present and passed; `bootstrap-only` reaches at most `SETUP_ONLY_PASS`. After checking that the output
directory is separate from all inputs, the orchestrator locks `<out>/.uvh.lock` and replaces the
regular `SLICE_RECEIPT.json` with a FAIL placeholder before touching stages. It retains a previous
marked `stages/` under `.uvh-previous.*` and publishes the new receipt atomically. A staged input needs
`--staged-tree`, and declared trusted dependencies are staged offline from `--deps-root`: their pinned
`--trusted-dep` sources go to `check-workspace-boundary`, and the verified vendor copies are compiled in
declared order (`-F unsafe_code`, same profile and stack flags; `check-target-elf --audited-binding` uses
`-D unsafe_op_in_unsafe_fn` for a dependency that declares the audited-binding classification) and linked with `--dep` into the
`check-oracle` runner and mutant and the `check-target-elf` rlib, probe and QEMU smoke images.
`templates/verify.sh` is the per-repository shim; `tests/run_negative_controls.sh` plants the known
defects and proves each is rejected by the check that owns it.

Slice manifests (`verification/slices/<id>.json`, schema `up-verify-harness-slice-v2`) declare the
profile and, where they apply, the `proofs`, `oracle`, `elf` and `tck_command` inputs.

Rules: pin heavy work to two cores (e.g. `taskset -c 10,11`, `LEAN_NUM_THREADS=2`, `CARGO_BUILD_JOBS=2`); never
pass `-j`/`-D` to Lake 5.0.0; Python is stdlib-only. Council reviewers use
[`docs/COUNCIL_ERGONOMICS_CHECKLIST.md`](docs/COUNCIL_ERGONOMICS_CHECKLIST.md) (advisory) and
[`docs/ORACLE_GUIDE.md`](docs/ORACLE_GUIDE.md).
