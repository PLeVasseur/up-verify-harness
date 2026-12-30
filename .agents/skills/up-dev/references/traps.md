<!-- SPDX-License-Identifier: Apache-2.0 -->
# Troubleshooting Reference

## Proofs & Lean 4

### `VACUOUS_TRIVIAL_THEOREM(<thm>)`
Replace tautologies (`True`, `x = x`, `HEq x x`, `P ↔ P`, vacuous `Or`, unconstrained
`∃ r, fn x = r`, or `Aeneas.Std.WP.spec _ (fun _ => True)`) with concrete behavioral or
spec-bridge postconditions (`gen x = spec x := rfl` and non-trivial `WP.spec`/`WP.dspec`
postconditions are accepted).

### `UNREFERENCED_GEN_DEF(<decl>)`
Prove `<decl>` in `proofs/` reachable from `--root` (helper `def`s do not count; proving
`.from` clears `*.Insts.*`), or prune stale generated definitions:

```sh
up proofs --update
```

To refresh generated Aeneas `.lean` files before writing proofs for new Rust items, run the
dev-only extraction mode (rejected in CI), then write the proofs and run `up proofs`:

```sh
up proofs --update --extract-only
```

For fast single-module Lean iteration without Charon/Aeneas extraction or kernel replay (dev-only,
rejected in CI):

```sh
up proofs --lake-only --root <MOD>
```

### `TRANSITIVE_UNPERMITTED_AXIOM` / `HYGIENE_FORBIDDEN_TOKEN`
Remove `sorry`, `admit`, `#eval`, `native_decide`, or custom `axiom` declarations in your
proofs or imports (standard Lean axioms only), then re-run `lake build`.

### `MISSING_SPEC_MODULES` / Stale `.olean`
- Prefer `up verify --stage lean` inside `up-spec-lean4` so build, audit, `nanoda_bin`, and
  environment scrubbing stay aligned. To audit a single Lean module, pass `-- --root <MOD>`
  (bare positional module arguments like `-- <MOD>` are rejected):

```sh
up verify --stage lean -- --root <MOD>
```

- When running `up-lean-check` directly, run `lake --no-cache --wfail build` first and
  import `UPProtocol.Spec.*` from `--root`.
- `up proofs` auto-discovers `--spec` from the cached spec store or a sibling `up-spec-lean4`
  checkout (no manual `--spec` needed normally; pass `--spec <DIR>` to override), and omit
  the positional `UPProtocol` argument on multi-root `spec-audit`.

### `NO_JOINT_BRIDGE_THEOREM` / `ERROR_DISCARD_THEOREM`
Conclude with a direct equality/equivalence (`gen x = spec x`), `∃ r, gen x = ok r ∧ Spec...`,
or `Aeneas.Std.WP.spec (gen x) (fun r => Spec...)` linking `<Gen>.Funs` to `UPProtocol.Spec.*`
(never discard-only `.isOk`/`.isErr`/`.isSome`/`.isNone`/`.toOption`, top-level `Or`,
hypothesis-only `gen x = ok r → Spec r`, or disconnected `And`).

### Lean 4.36 `String.Slice` Type Mismatch
Lean `v4.36.0` string slicing and split operations return `String.Slice`. Convert with
`.toString` or `.copy`, or work on `List Char` / `ByteArray`.

### Aeneas Extraction Fails (`size_hint` / Closures / `const loop`)
Use first-order traits (no closures), avoid `Iterator::size_hint`, and avoid bare `const`
`loop {}`.

### Lake 5 `lake-manifest.json` Package Error
Include `"inherited": false` on direct `[[require]]` entries in `lake-manifest.json`, and
pass `--packages` when packing or working offline.

### `Init.olean` Incompatible Header
Point `LEAN_SYSROOT` at the Lean `v4.36.0` sysroot and disable Lake caches:

```sh
LAKE_NO_CACHE=1 LAKE_ARTIFACT_CACHE=false lake --no-cache --wfail build
```

### Lean Stalls or Faults (`MIMALLOC_PURGE_DELAY`)
Unset `MIMALLOC_PURGE_DELAY` (never set `=0`) and disable `io_uring`:

```sh
env -u MIMALLOC_PURGE_DELAY UV_USE_IO_URING=0 <command>
```

## Rust, Kani & Diagnostic Lanes

### Kani `-Z uninit-checks` Fails on `Option` / `Result` / `Drop` / `MaybeUninit`
Replace `is_ok_and`, `is_none_or`, `Result::is_ok`/`is_err`, and `MaybeUninit::map` with explicit
`match` blocks, and avoid borrowing padded `Option<NonZero*>` or `Result<T, E>` enums. When a
matched payload implements `Drop`, bind and move it out (`Ok(v) => { drop(v); ... }`) instead of
`Ok(_)` so Kani does not emit `drop_in_place` over the padded `Result`.

### Diagnostic Lane `error[unlicensed]` (`rc=4`) / `unused_dependencies` / Rootless `cargo deny` (`rc=1`)
- Set `license = "Apache-2.0"`, `edition = "2024"`, and bare `[workspace]` in the lane
  `Cargo.toml`; put test-only crates under `[dev-dependencies]`.
- Generate the lockfile inside the lane directory, then verify from the repository root:

```sh
# Inside verification/diagnostics/<lane>/:
cargo +1.100.1 generate-lockfile --offline

# From the repository root:
up verify --stage boundary,deny,diagnostics
```

- If running `cargo deny` directly, invoke it from the lane directory (or pass
  `--manifest-path`) with
  `--config "${XDG_DATA_HOME:-$HOME/.local/share}/up/config/deny-diagnostics.toml"` (or
  `../up-verify-harness/config/deny-diagnostics.toml`).

### Offline Sibling Git Dependency or Uncommitted Cross-Repo Edit
Override the dependency on the CLI against the local sibling checkout (never commit `[patch]`
in `Cargo.toml`) and restore `Cargo.lock` afterward, or update `Cargo.lock` online first:

```sh
cargo +1.88.0 check --offline \
  --manifest-path <WS>/Cargo.toml \
  --config 'patch."<URL>".<CRATE>.path="<ABS>"'
git checkout -- <WS>/Cargo.lock
```

## CLI, Hooks & Environment

### `up verify --fast -- <EXTRA>` Rejected
Forwarding `-- <EXTRA>` requires an explicit `--stage` (for `lean`, pass `-- --root <MOD>`;
bare positional module args are rejected):

```sh
up verify --stage nextest -- -p up-core
up verify --stage lean -- --root <MOD>
```

### Manual `up git-hook pre-push` Skips Diffs
On a TTY, `pre-push` checks remote policy only. Pipe ref lines on stdin to scan outgoing
commits and diffs:

```sh
printf 'HEAD %s refs/heads/%s %s\n' "$LOCAL_SHA" "$BRANCH" "$REMOTE_SHA" \
  | up git-hook pre-push origin "$URL"
```

### `up` Not Found After `bootstrap.sh`
Ensure `$HOME/.local/bin` is on `PATH` (default on Ubuntu/Debian `~/.profile`) so `up` resolves via
`$HOME/.local/bin/up`; `up` resolves its private pinned toolchains under
`${XDG_DATA_HOME:-$HOME/.local/share}/up` automatically without adding `up/bin` to your global `PATH`:

```sh
export PATH="$HOME/.local/bin:$PATH"
```

### `up slot` Exits `75`
All pool slots are busy or host RAM/disk is below floor. Re-run with `--wait` or inspect
`${XDG_CONFIG_HOME:-$HOME/.config}/up/pool.toml`.
