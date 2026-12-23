<!--
Copyright (c) 2026 Contributors to the Eclipse uProtocol Project
SPDX-License-Identifier: Apache-2.0
-->

# G10 oracle guide (`bin/check-oracle`)

Readiness: **PRODUCTION = NO-GO**, **SILICON_QUALIFICATION = NO-GO**, **ASIL-B = NO-GO**.

The oracle compares the production Rust crate with an executable built from the frozen Lean
specification (`registry/SPEC_PIN.json`, `up-spec-lean4` `695061f8…`) over one deterministic corpus.

## Manifest (`up-verify-harness-oracle-v1`)

```json
{"schema": "up-verify-harness-oracle-v1", "seed": "0xC4",
 "ops": [{"op": "decode_nibble", "count": 512,
          "args": [{"kind": "int", "bits": 8, "boundaries": [0, 47, 48, 57, 58, 70, 71, 255]}]}],
 "required_branches": {"decode_nibble": ["digit", "upper", "lower", "invalid"]},
 "rust_runner": "oracle/runner.rs", "lean_project": "oracle/lean", "lean_exe": "oracle",
 "lean_stage": ["../proofs/UPProtocol"],
 "mutant": {"patch": "oracle/mutant.patch", "case": "0000004", "field": "value"}}
```

* Paths are relative to the manifest. `..` is allowed while the path stays inside `--repo-root`
  (`verify_slice.sh` passes the repository; the default is the manifest's directory). A path may not
  be absolute, cross a symlink or name `.lake` or `.git`; `lean_stage` directory names must be
  distinct and absent from `lean_project`. No prebuilt `.lake` is ever staged.
* Arguments: `int` takes `bits` (1 to 128, default 64), `signed`, `min`, `max`, `boundaries`; `bytes`
  takes `max_len`, `boundary_lengths`, `alphabet` (0 to 255). Unknown keys and wrong types fail. A
  boundary outside `[min, max]` is allowed on purpose: it probes the refusal of such a value.
* Vectors: `<case-id>\t<op>\t<arg>...` from the shared SplitMix64 generator (boundaries first, then
  `count` random cases). Integers are decimal; `"kind": "bytes"` arguments are hex (`-` = empty).
* Each runner reads the vectors on stdin and prints exactly one line per case, in order:
  `<case-id>\t<op>\t<field>=<value>...\tbranch=<label>`.
* The harness builds both runners itself, rejects copied system utilities, and requires distinct
  binaries. `rustc` must report the pinned release and commit, and `lean-toolchain` must name the
  pinned Lean. The production and mutant Rust runners are built and hashed before Lake runs; after
  the runs `source.inputs_unchanged` requires the manifest, crate, deps, runner, patch, Lean sources,
  vectors and both Rust binaries to be unchanged. Every runner must actually execute: exit 0, one row per case, zero
  bytes on stderr.
* `required_branches` maps every op to a non-empty list of the outcomes the spec distinguishes; each
  needs `hit_count > 0`.
* The mutant patch is applied by the harness to a scratch copy of the crate. It must compile and
  the first diverging case must be the predicted one, with the predicted field different there.
  Divergences at later cases are allowed; the receipt records their count, a digest of the case list
  and the fields that differ at the predicted case. A crash, duplicate, missing or empty row, or an
  earlier divergence, earns no credit.
* Spec origin: `check-oracle --spec-checkout <up-spec-lean4>` verifies every staged `UPProtocol.lean` /
  `UPProtocol/**.lean` against the pinned Git blobs (the same verifier as `check-proofs` A02), rejects
  a Lake `require` in any TOML spelling (`[[require]]`, `[[ require ]]`, `require = [...]`,
  `"require" = [...]`, read from the parsed `lakefile.toml`), applies the same Lake redirect guard as
  A02 (`uvh_common.lake_redirects`: only a `lakefile.toml`, exactly one bare `[[lean_lib]] name =
  "UPProtocol"` which alone may own `UPProtocol*`, no `srcDir` anywhere, no dependency shipping
  anything named `UPProtocol`), and requires the import closure of the manifest's own `[[lean_exe]]`
  root to reach at least one verified `UPProtocol` module and no unverified one. Imports are read
  from each module's header with a comment-aware lexer (nested `/- -/`, `--`, one module per
  `import`), so a commented-out `import` or one inside a string never counts. Sources are read
  byte-exact (UTF-8, no newline translation): a lone CR (not followed by LF) or an escaped
  `«...»` component that is not one plain identifier, such as `«UPProtocol.Spec.Prelude»`, fails
  closed. No staged module outside the pinned spec may contain `#eval` / `#eval!`, `run_cmd`,
  `run_elab`, `run_meta`, `run_tac`, `initialize` or `#guard...` in any byte, comments and strings
  included (the ban is lexer-free). The runner's own modules may not hold `axiom`, `opaque`, `unsafe`,
  `macro` or `elab` at any position, nor `extern`, `implemented_by`, `csimp`, `init` or `export` in
  an attribute list. These bans read the tokens of a Lean lexer, so a word in a comment or a string
  neither counts nor hides code; a `partial def` loop is fine. The staged spec files must keep their pinned blob
  ids after `lake build`.
* Trusted safety dependencies: `--dep <crate_name>=<path>/src/lib.rs` (repeatable; `verify_slice.sh`
  passes the verified offline vendor copy of each declared `trusted_safety_deps` entry) is compiled in
  declared order with `-F unsafe_code` and linked into the crate, the runner and the mutant, so both
  direct and transitive imports resolve. A bad name, a duplicate, a symlink (every path component is
  checked as written, before `..` is collapsed, and the whole crate tree including `target/`) or a
  path that is not a crate's `src/lib.rs` fails closed; each dependency's tree digest (every file, its
  top-level `target/` included) is recorded in the receipt as an ordered JSON array in declared order.
  `verify_slice.sh` checks it against the post-checksum digest that `stage_offline_deps.py` recorded
  when it staged the vendor copy.
* Fail closed: an omitted, empty or mistyped section (`"mutant": {}`, `false`, `[]`, `""`) fails
  `manifest.schema`, and PASS needs `g10.all_required_checks_passed`, so a run that stops early
  never passes.

## What the oracle does not show

* `spec.pinned_origin` proves origin and import, not use: it does not show that each observation is
  computed from a spec declaration (README NG-08). The receipt records the digests of the runner
  sources (`inputs.sources`); Council reads those bytes.
* The harness does not know the intended inventory of operations, branches, boundaries or mutants
  (README NG-07).
* `UvhSweep` checks built declarations before either runner executes (README NG-16). A failed sweep
  stops both runners. A `partial def` driver must be a non-private top-level `loop` or `uvhLoop` in
  the executable root with a matching compiler-generated partial companion of the same type and
  module. The sweep does not prove the IO loop's behavior or that observations implement the spec.

Hash agreement does not authenticate who wrote the Lean oracle; the Council reviews its meaning.
