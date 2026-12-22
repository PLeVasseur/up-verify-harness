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

* Vectors: `<case-id>\t<op>\t<arg>...` from the shared SplitMix64 generator (boundaries first, then
  `count` random cases). Integers are decimal; `"kind": "bytes"` arguments are hex (`-` = empty).
* Each runner reads the vectors on stdin and prints exactly one line per case, in order:
  `<case-id>\t<op>\t<field>=<value>...\tbranch=<label>`.
* The harness builds both runners itself, rejects copied system utilities, and requires distinct
  binaries. Every runner must actually execute: exit 0, one row per case, zero bytes on stderr.
* `required_branches` maps every op to a non-empty list of the outcomes the spec distinguishes; each
  needs `hit_count > 0`.
* The mutant patch is applied by the harness to a scratch copy of the crate. It must compile and
  diverge at the predicted case and field. A crash, duplicate, missing or empty row earns no credit.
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
  included (the ban is lexer-free). The staged spec files must keep their pinned blob ids after
  `lake build`.
* Trusted safety dependencies: `--dep <crate_name>=<path>/src/lib.rs` (repeatable; `verify_slice.sh`
  passes the verified offline vendor copy of each declared `trusted_safety_deps` entry) is compiled in
  declared order with `-F unsafe_code` and linked into the crate, the runner and the mutant, so both
  direct and transitive imports resolve. A bad name, a duplicate, a symlink (every path component is
  checked as written, before `..` is collapsed, and the whole crate tree including `target/`) or a
  path that is not a crate's `src/lib.rs` fails closed; each dependency's tree digest (nested
  `src/target/` included) is recorded in the receipt as an ordered JSON array in declared order.
  `verify_slice.sh` checks it against the post-checksum digest that `stage_offline_deps.py` recorded
  when it staged the vendor copy.
* Fail closed: an omitted, empty or mistyped section (`"mutant": {}`, `false`, `[]`, `""`) fails
  `manifest.schema`, and PASS needs `g10.all_required_checks_passed`, so a run that stops early
  never passes.

Hash agreement does not authenticate who wrote the Lean oracle; the Council reviews its meaning.
