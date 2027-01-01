/-
SPDX-License-Identifier: Apache-2.0
UpLeanCheck.Kernel — Thin Lean 4 v4.36.0 kernel environment loader, executable-spec
computability audit (`UPProtocol.Spec.*`), and minimal `leanexport | nanoda_bin` CLI root
selector. Imports ONLY `Lean.Environment` so `supportInterpreter = false` links lean.
-/
import Lean.Environment

namespace UpLeanCheck.Kernel

open Lean
open System (FilePath)

def toolVersion : String := "3.0.0-thin"

/-! ### Name, Search-Path & Single-Load Environment Helpers -/

def nameRootStr (n : Name) : String :=
  match n.getRoot with | .str .anonymous s => s | other => other.toString

def ownerMod? (env : Environment) (decl : Name) : Option Name :=
  (env.getModuleIdxFor? decl).bind fun idx => env.header.moduleNames[idx.toNat]?

def isStdlibMod (m : Name) : Bool :=
  ["Init", "Std", "Lean", "Lake"].contains (nameRootStr m)

def isSpecMod (m : Name) : Bool :=
  m == `UPProtocol.Spec || (`UPProtocol.Spec).isPrefixOf m

/-- Parse a dotted Lean module name (`Seg(.Seg)*`), rejecting empty or malformed segments. -/
def parseModName? (s : String) : Option Name :=
  if s.isEmpty || s.length > 256 then none
  else
    let parts := s.splitOn "."
    let segOk (seg : String) : Bool := match seg.toList with
      | c0 :: rest => (c0.isAlpha || c0 == '_') && rest.all fun c => c.isAlphanum || c == '_' || c == '\''
      | [] => false
    if !parts.isEmpty && parts.all segOk then
      some (parts.foldl (init := Name.anonymous) fun acc seg => acc.str seg)
    else none

/-- Parse Lake 5.0 `--packages` JSON (`{"packages":[{"dir":...}]}`) into `.lake/build/lib/lean` dirs. -/
def parsePackagesJsonDirs (path : FilePath) : IO (List FilePath) := do
  match Json.parse (← IO.FS.readFile path) with
  | .error err => throw <| IO.userError s!"invalid --packages JSON '{path}': {err}"
  | .ok j =>
    let .ok (.arr arr) := j.getObjVal? "packages"
      | throw <| IO.userError s!"--packages JSON '{path}' missing 'packages' array"
    return arr.foldl (init := []) fun dirs item =>
      match item.getObjVal? "dir" with
      | .ok (.str d) => dirs ++ [FilePath.mk d / ".lake" / "build" / "lib" / "lean"]
      | _ => dirs

/-- Resolve the matching Lean sysroot (`LEAN_SYSROOT`, `ELAN_HOME` / `$HOME/.elan`
    `v{Lean.versionString}`, or `findSysroot`). -/
private def resolveSysroot : IO FilePath := do
  if let some s ← IO.getEnv "LEAN_SYSROOT" then
    if !s.isEmpty then return FilePath.mk s
  let envElan := (← IO.getEnv "ELAN_HOME").bind fun e =>
    if !e.isEmpty then some (FilePath.mk e) else none
  let elanHome? ← match envElan with
    | some p => pure (some p)
    | none => pure ((← IO.getEnv "HOME").bind fun h =>
        if !h.isEmpty then some (FilePath.mk h / ".elan") else none)
  if let some elanHome := elanHome? then
    let cand := elanHome / "toolchains" / s!"leanprover--lean4---v{Lean.versionString}"
    if ← (cand / "lib" / "lean" / "Init.olean").pathExists then return cand
  Lean.findSysroot

/-- Initialize Lean's `.olean` search path from sysroot, explicit dirs, `--packages`, and `LEAN_PATH`. -/
def initEnvSearchPath (extraDirs : List FilePath) (packagesJson? : Option FilePath) : IO Unit := do
  let pkgDirs ← match packagesJson? with | some p => parsePackagesJsonDirs p | none => pure []
  Lean.initSearchPath (← resolveSysroot) (extraDirs ++ pkgDirs)

/-- Single-load read-only environment: persistent (`leakEnv := true`), zero interpreter extensions
    (`loadExts := false`), private visibility (`level := .private` + `setExporting false`). -/
def loadEnv (roots : Array Name) : IO Environment := do
  let env ← Lean.importModules (roots.map fun m => { module := m }) {} 0
    (leakEnv := true) (loadExts := false) (level := .private)
  return env.setExporting false

partial def isPropFormerType : Expr → Bool
  | .forallE _ _ b _ | .mdata _ b => isPropFormerType b
  | .sort .zero => true
  | _ => false

/-- Collect all constant names directly referenced by a `ConstantInfo`. -/
def foldConstDeps {α : Type} (ci : ConstantInfo) (init : α) (f : Name → α → α) : α :=
  let acc := ci.type.foldConsts init f
  let acc := match ci.value? (allowOpaque := true) with | some v => v.foldConsts acc f | none => acc
  match ci with
  | .inductInfo iv => iv.ctors.foldl (fun a c => f c a) acc
  | .recInfo rv => rv.rules.foldl (fun a r => r.rhs.foldConsts a f) (rv.all.foldl (fun a c => f c a) acc)
  | _ => acc

private def isSafeDecl : ConstantInfo → Bool
  | .defnInfo dv => dv.safety == .safe
  | ci => !ci.isUnsafe

/-! ### Executable-Spec Computability Audit (`UPProtocol.Spec.*`) -/

/-- Audit executable computability of `UPProtocol.Spec.*`: reject `Lean.noncomputableExt`
    entries and any non-`Prop` safe `def` whose non-stdlib / `Classical.*` computational
    definition closure reaches `Classical.choice`. -/
def auditSpecComputability (pEnv : Environment) (targetModIdxs : Array Nat) : Array String := Id.run do
  let mut errs : Array String := #[]
  for idx in targetModIdxs do
    let mod := pEnv.header.moduleNames[idx]!
    if !isSpecMod mod then continue
    let md := pEnv.header.moduleData[idx]!
    for (extName, arr) in md.entries do
      if extName == `Lean.noncomputableExt && !arr.isEmpty then
        errs := errs.push <|
          s!"SPEC_NONCOMPUTABLE({mod}: found {arr.size} noncomputable declaration(s); " ++
          "UPProtocol.Spec.* definitions must be executable/computable)"
    for ci in md.constants do
      if let .defnInfo dv := ci then
        if dv.safety != .safe || isPropFormerType dv.type then continue
        let mut visited : Std.HashSet Name := ({} : Std.HashSet Name).insert dv.name
        let mut stack : Array Name := dv.value.getUsedConstants
        let mut usesChoice := false
        while !stack.isEmpty && !usesChoice do
          let c := stack.back!
          stack := stack.pop
          if c == `Classical.choice then
            usesChoice := true
          else if !visited.contains c then
            visited := visited.insert c
            let followStdlib := (`Classical).isPrefixOf c
            let om := (ownerMod? pEnv c).getD Name.anonymous
            if followStdlib || !isStdlibMod om then
              match pEnv.find? c with
              | some (.defnInfo sub) =>
                if sub.safety == .safe && !isPropFormerType sub.type then
                  stack := sub.value.foldConsts stack fun d st =>
                    if visited.contains d then st else st.push d
              | _ => pure ()
        if usesChoice then
          errs := errs.push <|
            s!"SPEC_CLASSICAL_CHOICE({mod}: {dv.name} depends on Classical.choice; " ++
            "UPProtocol.Spec.* definitions must be executable/computable)"
  return errs

/-! ### Minimal Nanoda CLI Root Selection (`leanexport | nanoda_bin`) -/

def canPassToLeanExportCli (c : Name) : Bool :=
  let s := c.toString
  !s.isEmpty && !(s.startsWith "--" && s.length >= 3) &&
  !(s.any Char.isWhitespace) && Lean.Syntax.decodeNameLit ("`" ++ s) == some c

private def reachableFrom (pEnv : Environment) (init : Std.HashSet Name)
    (seeds : Array Name) : Std.HashSet Name := Id.run do
  let mut visited := init
  let mut stack := seeds
  for c in seeds do visited := visited.insert c
  while !stack.isEmpty do
    let c := stack.back!
    stack := stack.pop
    if let some ci := pEnv.find? c then
      stack := foldConstDeps ci stack fun d st => if visited.contains d then st else st.push d
      visited := foldConstDeps ci visited fun d v => v.insert d
  return visited

/-- Prune target-module safe constants to minimal DAG in-degree-0 + cycle-cover CLI roots.
    Fails closed (never silently drops) if any safe declaration is neither passable to `leanexport`
    nor transitively reached from the exported CLI roots. -/
def selectNanodaCliRoots (pEnv : Environment) (targetModIdxs : Array Nat) :
    Array Name × Array String := Id.run do
  let mut cliArr : Array Name := #[]
  let mut cliSet : Std.HashSet Name := {}
  let mut unexpArr : Array Name := #[]
  let mut unexpSet : Std.HashSet Name := {}
  for idx in targetModIdxs do
    for ci in pEnv.header.moduleData[idx]!.constants do
      if isSafeDecl ci then
        if canPassToLeanExportCli ci.name then
          if !cliSet.contains ci.name then
            cliSet := cliSet.insert ci.name
            cliArr := cliArr.push ci.name
        else if !unexpSet.contains ci.name then
          unexpSet := unexpSet.insert ci.name
          unexpArr := unexpArr.push ci.name
  let mut referenced : Std.HashSet Name := {}
  for c in cliArr do
    if let some ci := pEnv.find? c then
      referenced := foldConstDeps ci referenced fun d ref =>
        if d != c && cliSet.contains d then ref.insert d else ref
  let sorted := cliArr.qsort Name.lt
  let mut roots := sorted.filter fun c => !referenced.contains c
  let mut reached := reachableFrom pEnv {} roots
  for c in sorted do
    if !reached.contains c then
      roots := roots.push c
      reached := reachableFrom pEnv reached #[c]
  let mut errs : Array String := #[]
  for c in unexpArr.qsort Name.lt do
    if !reached.contains c then
      errs := errs.push <|
        s!"UNEXPORTABLE_NANODA_ROOT({c}: declaration name fails leanexport CLI syntax " ++
        "[no spaces, '--' prefix, guillemets, or numeric segments]; " ++
        "rename it or reference it from a plain-named declaration)"
  return (roots, errs)

/-- Flush Nanoda roots to optional `--export-roots <file>` and/or stdout `ROOTS_READY ...`. -/
def emitNanodaRoots (roots : Array Name) (exportFile? : Option FilePath) (emitStdout : Bool) : IO Unit := do
  let names := roots.map Name.toString
  if let some f := exportFile? then
    IO.FS.writeFile f ("\n".intercalate names.toList ++ (if names.isEmpty then "" else "\n"))
  if emitStdout then
    let out ← IO.getStdout
    out.putStrLn ("ROOTS_READY " ++ " ".intercalate names.toList)
    out.flush

end UpLeanCheck.Kernel
