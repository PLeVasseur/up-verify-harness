<!-- SPDX-License-Identifier: Apache-2.0 -->
# Troubleshooting Reference

| Symptom | Fix |
|---|---|
| `VACUOUS_TRIVIAL_THEOREM(<thm>)` | Replace tautologies (`x = x`, `True`) with behavioral/spec-bridge theorems (`gen x = spec x := rfl` is valid). |
| `UNREFERENCED_GEN_DEF(<decl>)` | Prove `<decl>` in `proofs/` reachable from `--root` (helper `def`s do not count; proving `.from` clears `*.Insts.*`), or prune stale defs via `up proofs --update`. |
| `TRANSITIVE_UNPERMITTED_AXIOM` / `HYGIENE_FORBIDDEN_TOKEN` | Remove `sorry`/`admit`/`#eval`/`native_decide` or custom `axiom` in proof or imports (standard Lean axioms only), then re-run `lake build`. |
| `MISSING_SPEC_MODULES` / stale `.olean` | Run `lake --no-cache --wfail build` first, import `UPProtocol.Spec.*` from `--root`, and omit `--spec` to use the cached spec store (or pass `--spec <DIR>` to override); omit positional `UPProtocol` on multi-root `spec-audit`. |
| `NO_JOINT_BRIDGE_THEOREM` / `ERROR_DISCARD_THEOREM` | Link the `<Gen>.Funs` output variable directly to `UPProtocol.Spec.*` in one joint theorem (never `.isOk`-only or split `And`/`Or`). |
| Lean 4.36 `String.Slice` type mismatch | Lean `v4.36.0` string slicing/split ops return `String.Slice`; convert with `.toString`/`.copy` or work on `List Char`/`ByteArray`. |
| Aeneas extraction fails (`size_hint` / closures / `const loop`) | Use first-order traits (no closures), avoid `Iterator::size_hint`, and avoid bare `const` `loop {}`. |
| Lake 5 `lake-manifest.json` package error | Include `"inherited": false` on direct `[[require]]` entries in `lake-manifest.json` and pass `--packages` offline. |
| Kani `-Z uninit-checks` fails on `Option`/`Drop`/`MaybeUninit` | Replace `is_ok_and`/`is_none_or`/`MaybeUninit::map` with explicit `match`; avoid borrowing padded `Option<NonZero*>` structs. |
| Diagnostic lane `error[unlicensed]` (`rc=4`) / `unused_dependencies` / rootless `cargo deny` (`rc=1`) | Set `license = "Apache-2.0"`, bare `[workspace]`, `edition = "2024"`, `[dev-dependencies]` for test-only lanes; run `cargo +1.100.1 generate-lockfile --offline` and `CARGO_NET_OFFLINE=true cargo deny --offline --locked --config "${XDG_DATA_HOME:-$HOME/.local/share}/up/config/deny-diagnostics.toml" check bans licenses sources` from the lane dir (or `--manifest-path` with `../up-verify-harness/config/deny-diagnostics.toml`). |
| `Init.olean` incompatible header | Set `LEAN_SYSROOT` to the Lean `v4.36.0` sysroot and `LAKE_NO_CACHE=1 LAKE_ARTIFACT_CACHE=false`. |
| Lean stalls or faults (`MIMALLOC_PURGE_DELAY`) | Run `env -u MIMALLOC_PURGE_DELAY UV_USE_IO_URING=0` (unset the variable; never set `=0`). |
| Offline sibling git dep fails to resolve | Use `--config 'patch."<URL>".<CRATE>.path="<ABS>"'` against the local sibling checkout or update `Cargo.lock` online before offline checks. |
| Uncommitted cross-repo edit offline | Pass `--config 'patch."<URL>".<crate>.path="<ABS>"'` on the CLI (never commit `[patch]`), then `git checkout -- <ws>/Cargo.lock`. |
| `up verify --fast -- <EXTRA>` rejected | `-- <EXTRA>` requires an explicit `--stage` (e.g. `up verify --stage nextest -- -p up-core`). |
| Manual `up git-hook pre-push` skips diffs | On a TTY it checks remote policy only; pipe `HEAD <sha> refs/heads/<br> <remote-sha>` on stdin to scan outgoing commits and diffs. |
| `up` not found after `bootstrap.sh` | Add `$HOME/.local/bin:$HOME/.local/share/up/bin:$HOME/.cargo/bin:$HOME/.elan/bin` to `PATH` and open a new shell. |
| `up slot` exits `75` | All pool slots are busy or host RAM/disk is below floor; re-run with `--wait` or inspect `pool.toml`. |
