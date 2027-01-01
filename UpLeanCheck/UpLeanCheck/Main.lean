/-
SPDX-License-Identifier: Apache-2.0
UpLeanCheck.Main — Minimal CLI (`--version`, `proofs`, `spec-audit`, `--json`).
Audits compiled `.olean` kernel environments with zero source-text parsing.
-/
import UpLeanCheck.Modes

open Lean
open System (FilePath)
open UpLeanCheck.Kernel
open UpLeanCheck.Modes

private structure CliOpts where
  mode            : String := ""
  roots           : Array String := #[]
  genPrefix?      : Option String := none
  projectDirs     : List FilePath := []
  specOleanDirs   : List FilePath := []
  packagesJson?   : Option FilePath := none
  extraOleanDirs  : List FilePath := []
  exportRoots?    : Option FilePath := none
  emitNanodaRoots : Bool := false
  nonNeutral      : Bool := false
  jsonOut         : Bool := false
  deriving Inhabited

private def usageText : String :=
  s!"up-lean-check {toolVersion} — Lean 4 kernel-Expr coverage, WP, computability & layering auditor\n\n" ++
  "Usage:\n" ++
  "  up-lean-check --version | --help\n" ++
  "  up-lean-check proofs [--root <Mod> | <Mod>...] [OPTIONS]\n" ++
  "  up-lean-check spec-audit [--root <Mod|Dir> | <Mod>...] [OPTIONS]\n\n" ++
  "Options:\n" ++
  "  --root <Mod|Dir>     Root module to load (repeatable; spec-audit also accepts a Lake dir)\n" ++
  "  --gen-prefix <Pfx>   Restrict generated-def coverage to <Pfx>*.Funs (alias: --gen)\n" ++
  "  --project <Dir>      Add <Dir>/.lake/build/lib/lean to search path\n" ++
  "  --spec <Dir>         Add <Dir>/.lake/build/lib/lean for UPProtocol.Spec.* imports\n" ++
  "  --packages <File>    Load Lake --packages JSON (e.g. Aeneas/Mathlib transitive dep dirs)\n" ++
  "  --olean-dir <Dir>    Add an explicit directory containing compiled .olean files\n" ++
  "  --non-neutral        Allow concrete wire spec imports in `proofs` mode\n" ++
  "  --emit-nanoda-roots  Print `ROOTS_READY <decl...>` to stdout for leanexport/nanoda piping\n" ++
  "  --export-roots <F>   Write minimal Nanoda CLI root declarations to file <F>\n" ++
  "  --json               Emit machine-readable JSON on stdout"

private def jsonEscape (s : String) : String := Id.run do
  let mut out := "\""
  for c in s.toList do
    out := match c with
      | '"' => out ++ "\\\""
      | '\\' => out ++ "\\\\"
      | '\n' => out ++ "\\n"
      | '\r' => out ++ "\\r"
      | '\t' => out ++ "\\t"
      | _ => if c.toNat < 0x20 then out ++ " " else out.push c
  return out ++ "\""

private def renderJson (r : AuditResult) : String :=
  let rootsJson := "[" ++ ",".intercalate (r.roots.toList.map fun n => jsonEscape n.toString) ++ "]"
  let modsJson := "[" ++ ",".intercalate (r.checkedModules.toList.map fun n => jsonEscape n.toString) ++ "]"
  let errsJson := "[" ++ ",".intercalate (r.errors.toList.map jsonEscape) ++ "]"
  "{\"ok\":" ++ (if r.errors.isEmpty then "true" else "false") ++
  ",\"version\":" ++ jsonEscape toolVersion ++ ",\"mode\":" ++ jsonEscape r.mode ++
  ",\"roots\":" ++ rootsJson ++ ",\"modules_checked\":" ++ toString r.modulesCount ++
  ",\"checked_modules\":" ++ modsJson ++
  ",\"nanoda_roots_count\":" ++ toString r.nanodaRoots.size ++
  ",\"error_count\":" ++ toString r.errors.size ++ ",\"errors\":" ++ errsJson ++ "}"

private def parseArgs (args : List String) : Except String CliOpts := do
  let mode :: rest := args | throw "missing subcommand (expected 'proofs', 'spec-audit', or '--version')"
  if mode != "proofs" && mode != "spec-audit" then
    throw s!"unknown subcommand '{mode}'"
  let mut opts : CliOpts := { mode }
  let mut rem := rest
  while !rem.isEmpty do
    match rem with
    | "--root" :: v :: tl =>
      opts := { opts with roots := opts.roots.push v }
      rem := tl
    | "--gen-prefix" :: v :: tl | "--gen" :: v :: tl =>
      opts := { opts with genPrefix? := some v }
      rem := tl
    | "--project" :: v :: tl =>
      let p := FilePath.mk v
      opts := {
        opts with
        projectDirs := opts.projectDirs ++ [p],
        extraOleanDirs := opts.extraOleanDirs ++ [p / ".lake" / "build" / "lib" / "lean"]
      }
      rem := tl
    | "--spec" :: v :: tl =>
      let specDir := FilePath.mk v / ".lake" / "build" / "lib" / "lean"
      opts := { opts with specOleanDirs := opts.specOleanDirs ++ [specDir] }
      rem := tl
    | "--olean-dir" :: v :: tl =>
      opts := { opts with extraOleanDirs := opts.extraOleanDirs ++ [FilePath.mk v] }
      rem := tl
    | "--packages" :: v :: tl =>
      opts := { opts with packagesJson? := some (FilePath.mk v) }
      rem := tl
    | "--export-roots" :: v :: tl =>
      opts := { opts with exportRoots? := some (FilePath.mk v) }
      rem := tl
    | "--emit-nanoda-roots" :: tl =>
      opts := { opts with emitNanodaRoots := true }
      rem := tl
    | "--non-neutral" :: tl =>
      opts := { opts with nonNeutral := true }
      rem := tl
    | "--json" :: tl =>
      opts := { opts with jsonOut := true }
      rem := tl
    | flag :: tl =>
      if flag.startsWith "-" then
        throw s!"unknown or incomplete option '{flag}'"
      else
        opts := { opts with roots := opts.roots.push flag }
        rem := tl
    | [] => break
  if mode == "proofs" && opts.roots.isEmpty then
    throw "mode 'proofs' requires at least one root module"
  if mode == "spec-audit" && opts.roots.isEmpty && opts.projectDirs.isEmpty &&
     opts.specOleanDirs.isEmpty && opts.extraOleanDirs.isEmpty then
    let p := FilePath.mk "."
    opts := {
      opts with
      projectDirs := [p],
      extraOleanDirs := [p / ".lake" / "build" / "lib" / "lean"]
    }
  return opts

private def isLakeProjectDir (p : FilePath) : IO Bool := do
  if !(← p.isDir) then return false
  return (← (p / ".lake" / "build" / "lib" / "lean").isDir) ||
         (← (p / "lakefile.toml").pathExists) || (← (p / "lakefile.lean").pathExists)

private partial def collectOleanRoots (dir : FilePath) (pfx : Name) : IO (Array Name) := do
  if !(← dir.isDir) then return #[]
  let mut out : Array Name := #[]
  for entry in (← dir.readDir) do
    let p := entry.path
    if ← p.isDir then out := out ++ (← collectOleanRoots p (pfx.str entry.fileName))
    else if p.extension == some "olean" then
      if let some stem := p.fileStem then
        if !stem.isEmpty then out := out.push (pfx.str stem)
  return out

private def dedupSortedNames (xs : Array Name) : Array Name := Id.run do
  let sorted := xs.qsort Name.lt
  let mut out : Array Name := Array.emptyWithCapacity sorted.size
  for n in sorted do
    if out.isEmpty || out.back! != n then out := out.push n
  return out

private def discoverSpecRoots (leanLibDir : FilePath) : IO (Array Name) := do
  let mut roots : Array Name := #[]
  for top in #["UPProtocol", "UPProtocolCI"] do
    if ← (leanLibDir / (top ++ ".olean")).pathExists then
      roots := roots.push (Name.mkSimple top)
    roots := roots ++ (← collectOleanRoots (leanLibDir / top) (Name.mkSimple top))
  return dedupSortedNames roots

private def emitFatal (jsonOut : Bool) (mode : String) (roots : Array Name)
    (msg : String) (showUsage : Bool := false) : IO UInt32 := do
  if jsonOut then
    IO.println (renderJson {
      mode, roots, modulesCount := 0, nanodaRoots := #[], errors := #[msg]
    })
  else
    let errOut ← IO.getStderr
    errOut.putStrLn (if showUsage then s!"error: {msg}\n\n{usageText}" else s!"error: {msg}")
  return 1

def main (args : List String) : IO UInt32 := do
  if args == ["--version"] || args == ["-V"] then
    IO.println s!"up-lean-check {toolVersion}"
    return 0
  if args.isEmpty || args.contains "--help" || args.contains "-h" then
    IO.println usageText
    return (if args.isEmpty then 1 else 0)
  let wantJson := args.contains "--json"
  let opts ← match parseArgs args with
    | .ok o => pure o
    | .error msg =>
      return ← emitFatal wantJson (args.headD "") #[] s!"CLI_ERROR({msg})" (showUsage := true)
  let rootNamesRef ← IO.mkRef (#[] : Array Name)
  try
    let mut projectDirs := opts.projectDirs
    let mut extraOleanDirs := opts.extraOleanDirs
    let mut rootNames : Array Name := #[]
    for r in opts.roots do
      let p := FilePath.mk r
      match parseModName? r with
      | some nm =>
        if opts.mode == "spec-audit" && projectDirs.isEmpty && (← isLakeProjectDir p) then
          projectDirs := projectDirs ++ [p]
          extraOleanDirs := extraOleanDirs ++ [p / ".lake" / "build" / "lib" / "lean"]
        else
          rootNames := rootNames.push nm
      | none =>
        if opts.mode == "spec-audit" && (← isLakeProjectDir p) then
          projectDirs := projectDirs ++ [p]
          extraOleanDirs := extraOleanDirs ++ [p / ".lake" / "build" / "lib" / "lean"]
        else
          let msg := s!"CLI_ERROR(invalid module name '{r}'; pass project directories with --project <Dir>)"
          return ← emitFatal opts.jsonOut opts.mode rootNames msg
    let mut autoDiscovered := false
    if opts.mode == "spec-audit" && rootNames.isEmpty then
      autoDiscovered := true
      let searchDirs :=
        if !projectDirs.isEmpty then projectDirs.map (· / ".lake" / "build" / "lib" / "lean")
        else opts.specOleanDirs ++ extraOleanDirs
      for d in searchDirs do
        rootNames := rootNames ++ (← discoverSpecRoots d)
      rootNames := dedupSortedNames rootNames
      if rootNames.isEmpty then
        let msg :=
          "ZERO_MODULES_AUDITED(no UPProtocol .olean modules found under project directory; " ++
          "run `lake build` first or pass <Root...>)"
        return ← emitFatal opts.jsonOut opts.mode rootNames msg
    rootNamesRef.set rootNames
    let genPrefix? ← match opts.genPrefix? with
      | none => pure none
      | some p => match parseModName? p with
        | some nm => pure (some nm)
        | none =>
          return ← emitFatal opts.jsonOut opts.mode rootNames s!"CLI_ERROR(invalid --gen-prefix '{p}')"
    -- Always place `--spec` ahead of `--project` / `--olean-dir` so local vendored
    -- `UPProtocol` modules cannot shadow the pinned `up-spec-lean4` build.
    initEnvSearchPath (opts.specOleanDirs ++ extraOleanDirs) opts.packagesJson?
    let workers ← resolveWorkers
    let res ← if opts.mode == "proofs" then
        runProofs rootNames genPrefix? opts.nonNeutral opts.exportRoots? opts.emitNanodaRoots workers
      else
        runSpecAudit rootNames opts.exportRoots? opts.emitNanodaRoots workers (pruneRoots := autoDiscovered)
    let sortedErrs := res.errors.qsort (· < ·)
    let res := { res with errors := sortedErrs }
    if opts.jsonOut then IO.println (renderJson res)
    else if sortedErrs.isEmpty then
      let extra := if res.mode == "proofs" then s!" plumbing_excluded={res.plumbingSkipped}" else ""
      let rootsN := res.nanodaRoots.size
      IO.println s!"OK [{res.mode}] modules={res.modulesCount} nanoda_roots={rootsN}{extra} errors=0"
    else
      let errOut ← IO.getStderr
      errOut.putStrLn s!"FAIL [{res.mode}] modules={res.modulesCount} errors={sortedErrs.size}:"
      for e in sortedErrs do errOut.putStrLn s!"  - {e}"
    return (if sortedErrs.isEmpty then 0 else 1)
  catch ex =>
    let rootsNow ← rootNamesRef.get
    return ← emitFatal opts.jsonOut opts.mode rootsNow s!"LOAD_ENV_ERROR({ex.toString.trimAscii.toString})"
