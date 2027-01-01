/-
SPDX-License-Identifier: Apache-2.0
UpLeanCheck.Kernel — Thin Lean 4 v4.36.0 kernel environment & `.olean`/`.ir` soundness auditor,
executable-spec computability audit (`UPProtocol.Spec.*`), and minimal `leanexport | nanoda_bin`
CLI root selector. Imports ONLY `Lean.Environment` so `supportInterpreter = false` links lean.
-/
import Lean.Environment

namespace UpLeanCheck.Kernel

open Lean
open System (FilePath)

def toolVersion : String := "3.0.0-thin"

/-! ### Bounded Work-Stealing Parallelism -/

/-- Resolve worker count from `LEAN_NUM_THREADS` (default `2`, clamped to `1..4`). -/
def resolveWorkers : IO Nat := do
  let n := ((← IO.getEnv "LEAN_NUM_THREADS").bind fun s => s.trimAscii.toString.toNat?).getD 2
  return min 4 (max 1 n)

/-- Bounded atomic work-stealing parallel map preserving canonical order and joining in `finally`. -/
def parMapBounded {α β : Type} (workers : Nat) (items : Array α) (f : α → IO β) : IO (Array β) := do
  if workers <= 1 || items.size <= 1 then return (← items.mapM f)
  let cursor ← IO.mkRef 0
  let tasksRef ← IO.mkRef (#[] : Array (Task (Except IO.Error (Array (Nat × β)))))
  try
    for _ in [:min workers items.size] do
      let t ← IO.asTask (prio := .dedicated) do
        let _ ← IO.checkCanceled
        let mut acc : Array (Nat × β) := #[]
        repeat
          let idx ← cursor.modifyGet fun i => (i, i + 1)
          if h : idx < items.size then acc := acc.push (idx, ← f (items[idx]'h)) else break
        return acc
      tasksRef.modify (·.push t)
    let mut pairs : Array (Nat × β) := Array.emptyWithCapacity items.size
    for t in (← tasksRef.get) do pairs := pairs ++ (← IO.ofExcept (← IO.wait t))
    return (pairs.qsort fun a b => a.1 < b.1).map (·.2)
  finally
    for t in (← tasksRef.get) do discard (IO.wait t)

/-! ### Name, Search-Path & Single-Load Environment Helpers -/

def nameRootStr (n : Name) : String :=
  match n.getRoot with | .str .anonymous s => s | other => other.toString

def ownerMod? (env : Environment) (decl : Name) : Option Name :=
  (env.getModuleIdxFor? decl).bind fun idx => env.header.moduleNames[idx.toNat]?

def isStdlibMod (m : Name) : Bool :=
  ["Init", "Std", "Lean", "Lake"].contains (nameRootStr m)

def isSpecMod (m : Name) : Bool :=
  m == `UPProtocol.Spec || (`UPProtocol.Spec).isPrefixOf m

def isUpThmMod (m : Name) : Bool :=
  m == `UPProtocol.Thm || (`UPProtocol.Thm).isPrefixOf m

/-- Modules subject to executable-spec computability checks: always `UPProtocol.Spec.*`, plus
    any non-`UPProtocol` / non-stdlib root explicitly audited in `spec-audit` mode. -/
def isSpecComputabilityTarget (m : Name) (checkNonUpAsSpec : Bool) : Bool :=
  isSpecMod m || (checkNonUpAsSpec && !isStdlibMod m &&
    m != `UPProtocol && !isUpThmMod m &&
    m != `UPProtocol.Examples && !(`UPProtocol.Examples).isPrefixOf m &&
    m != `UPProtocol.Proof && !(`UPProtocol.Proof).isPrefixOf m &&
    m != `UPProtocolCI && !(`UPProtocolCI).isPrefixOf m)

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

/-! ### Structural Verifiers for Compiler-Generated Helpers (`ctorIdx._impl`, `._unsafe_rec`) -/

private partial def stripLambdas : Expr → Expr
  | .lam _ _ b _ | .mdata _ b => stripLambdas b
  | e => e

partial def isPropFormerType : Expr → Bool
  | .forallE _ _ b _ | .mdata _ b => isPropFormerType b
  | .sort .zero => true
  | _ => false

private def isNatLitExpr (e : Expr) (expected : Nat) : Bool :=
  match e.consumeMData with
  | .lit (.natVal n) => n == expected
  | .const `Nat.zero _ => expected == 0
  | _ => false

/-- Strict verifier for compiler-emitted `<Ind>.ctorIdx._impl`: non-`Prop` inductive with
    `ctors.length >= 2`, pure safe `<Ind>.ctorIdx` returning `0..numCtors-1`, and `_impl` body
    strictly `getObjTagNat (Ind bvar...) (bvar 0)` with zero extraneous constants. -/
def isVerifiedCtorIdxImpl (env : Environment) (implName : Name) : Bool :=
  match implName with
  | .str (.str indName "ctorIdx") "_impl" =>
    match env.find? indName, env.find? (Name.str indName "ctorIdx"), env.find? implName with
    | some (.inductInfo iv), some (.defnInfo pDef), some (.defnInfo uDef) =>
      let indMod := ownerMod? env indName
      let sameMod := indMod == ownerMod? env pDef.name && indMod == ownerMod? env implName
      let sigOk := pDef.safety == .safe && pDef.levelParams == uDef.levelParams &&
        Expr.equal pDef.type uDef.type
      if !(sameMod && !isPropFormerType iv.type && iv.ctors.length >= 2 && sigOk) then false
      else
        let body := stripLambdas pDef.value
        let args := body.getAppArgs
        let fnOk := match body.getAppFn with
          | .const fnNm _ => fnNm == Name.str indName "casesOn" || fnNm == Name.str indName "rec"
          | _ => false
        let numCtors := iv.ctors.length
        let branchesOk := fnOk && args.size >= numCtors && Id.run do
          let base := args.size - numCtors
          for idx in [:numCtors] do
            if !isNatLitExpr (stripLambdas args[base + idx]!) idx then return false
          return true
        let bodyShapeOk := match stripLambdas uDef.value with
          | .app (.app (.const `getObjTagNat _) typeArg) (.bvar 0) =>
            let typeExpr := typeArg.consumeMData
            (match typeExpr.getAppFn.consumeMData with | .const nm _ => nm == indName | _ => false) &&
            typeExpr.getAppArgs.all (·.consumeMData.isBVar)
          | _ => false
        let allowed := pDef.type.foldConsts
          (({} : Std.HashSet Name).insert `getObjTagNat |>.insert indName) fun c s => s.insert c
        branchesOk && bodyShapeOk && uDef.value.foldConsts true fun c ok => ok && allowed.contains c
    | _, _, _ => false
  | _ => false

private def forbiddenUnsafeRecConsts : NameSet :=
  #[`sorryAx, `unsafeCast, `lcProof, `ptrAddrUnsafe, `unsafeBaseIO, `unsafeIO,
    `dbgTrace, `dbgTraceVal, `dbgSleep, `Lean.ofReduceBool, `Lean.trustCompiler].foldl
    (init := {}) NameSet.insert

private def isSafePureStdlibMod (om : Name) : Bool :=
  let r := nameRootStr om
  let s := om.toString
  (r == "Init" || r == "Std") && !s.startsWith "Init.System" &&
  !s.startsWith "Std.Internal" && !s.startsWith "IO." && s != "IO"

/-- Strict verifier for compiler-generated `<fn>._unsafe_rec` backed by a same-module safe `.defnInfo`. -/
def isVerifiedUnsafeRec (env : Environment) (uName : Name) : Bool :=
  match uName with
  | .str pName "_unsafe_rec" =>
    match env.find? pName, env.find? uName with
    | some (.defnInfo pDef), some (.defnInfo uDef) =>
      let uMod := ownerMod? env uName
      let pMod := ownerMod? env pName
      if uMod != pMod || pDef.safety != .safe ||
         uDef.levelParams != pDef.levelParams || !Expr.equal uDef.type pDef.type then false
      else Id.run do
        let mut pClosure : Std.HashSet Name := ({} : Std.HashSet Name).insert pName |>.insert uName
        let mut stack := pDef.value.getUsedConstants ++ pDef.all.toArray
        let mut steps := 0
        while !stack.isEmpty && steps < 4096 do
          steps := steps + 1
          let c := stack.back!
          stack := stack.pop
          if pClosure.contains c then continue
          pClosure := pClosure.insert c
          if ownerMod? env c == pMod then
            if let some (.defnInfo dv) := env.find? c then
              if dv.safety == .safe then
                stack := dv.value.foldConsts stack fun d st => if pClosure.contains d then st else st.push d
        let uUsed := uDef.value.getUsedConstants
        let isSameModUnsafeRec (c : Name) : Bool := c == uName || match c with
          | .str base "_unsafe_rec" => ownerMod? env c == uMod && pClosure.contains base
          | _ => false
        if !uUsed.any isSameModUnsafeRec then return false
        return uUsed.all fun c =>
          if forbiddenUnsafeRecConsts.contains c then false
          else if pClosure.contains c || isVerifiedCtorIdxImpl env c || isSameModUnsafeRec c then true
          else match ownerMod? env c, env.find? c with
            | some om, some constInfo =>
              isSafePureStdlibMod om && !constInfo.isUnsafe && match constInfo with
                | .axiomInfo _ => c == `propext || c == `Classical.choice || c == `Quot.sound
                | _ => true
            | _, _ => false
    | _, _ => false
  | _ => false

/-! ### Kernel Soundness Rules: Axioms, Imports, Compiler Extensions & `.ir` Inspection -/

def permittedAxioms : NameSet :=
  #[`propext, `Classical.choice, `Quot.sound].foldl (init := {}) NameSet.insert

/-- The 7 unconditionally banned compiler/init/export extensions (+ count-capped `implementedByAttr`). -/
private def bannedCompilerExts : Array Name := #[
  `Lean.regularInitAttr, `Lean.externAttr, `Lean.builtinInitAttr, `Lean.exportAttr,
  `Lean.Compiler.CSimp.ext, `Lean.Compiler.LCNF.passManagerExt, `Lean.Compiler.LCNF.folderExt]

private def forbiddenImportPrefixes : Array Name := #[
  `Lean, `Lake, `Init.System, `Init.Data.Random, `Init.Control.StateRef,
  `Init.Meta, `Std.Internal, `Std.Tactic.BVDecide]

private def isForbiddenImport (imp : Name) : Bool :=
  forbiddenImportPrefixes.any fun p => imp == p || p.isPrefixOf imp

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

private def scanEntries (tag : String) (mod : Name) (checkNoncomputable : Bool)
    (entries : Array (Name × Array EnvExtensionEntry)) :
    Array String × Nat := Id.run do
  let mut errs : Array String := #[]
  let mut implCount : Nat := 0
  for (extName, arr) in entries do
    if arr.isEmpty then continue
    if bannedCompilerExts.contains extName then
      errs := errs.push s!"FORBIDDEN_COMPILER_EXT({mod} {tag}: {extName}, count={arr.size})"
    else if checkNoncomputable && extName == `Lean.noncomputableExt then
      errs := errs.push <|
        s!"SPEC_NONCOMPUTABLE({mod} {tag}: found {arr.size} noncomputable declaration(s); " ++
        "UPProtocol.Spec.* definitions must be executable/computable)"
    else if extName == `Lean.Compiler.implementedByAttr then implCount := implCount + arr.size
  return (errs, implCount)

/-- Audit one target module: constants, direct `.olean` imports, compiler extensions in
    `md.entries`, AND `.ir`/`.ir.sig` parts via `Lean.readModuleDataParts`. -/
def auditTargetModule (pEnv : Environment) (modIdx : Nat)
    (allowSafetyExampleLean : Bool) (checkNonUpAsSpec : Bool := false) : IO (Array String) := do
  let mod := pEnv.header.moduleNames[modIdx]!
  let md := pEnv.header.moduleData[modIdx]!
  let checkNoncomp := isSpecComputabilityTarget mod checkNonUpAsSpec
  let mut errs : Array String := #[]
  let mut verifiedCtorIdxCount : Nat := 0
  for imp in md.imports do
    let m := imp.module
    let allowSafety := allowSafetyExampleLean && mod == `UPProtocol.Examples.Safety && m == `Lean
    if !allowSafety && isForbiddenImport m then
      errs := errs.push s!"FORBIDDEN_IMPORT({mod} -> {m})"
  for ci in md.constants do
    let nm := ci.name
    match ci with
    | .axiomInfo av =>
      if av.isUnsafe || !permittedAxioms.contains nm then
        errs := errs.push s!"UNPERMITTED_AXIOM({mod}: {nm})"
    | .opaqueInfo _ => errs := errs.push s!"FORBIDDEN_OPAQUE({mod}: {nm})"
    | .quotInfo _ => errs := errs.push s!"FORBIDDEN_QUOT_DECL({mod}: {nm})"
    | .inductInfo iv => if iv.isUnsafe then errs := errs.push s!"FORBIDDEN_UNSAFE_INDUCTIVE({mod}: {nm})"
    | .ctorInfo cv => if cv.isUnsafe then errs := errs.push s!"FORBIDDEN_UNSAFE_CTOR({mod}: {nm})"
    | .recInfo rv => if rv.isUnsafe then errs := errs.push s!"FORBIDDEN_UNSAFE_RECURSOR({mod}: {nm})"
    | .defnInfo dv => match dv.safety with
      | .safe => pure ()
      | .partial =>
        if !isVerifiedUnsafeRec pEnv nm then errs := errs.push s!"FORBIDDEN_PARTIAL_DEF({mod}: {nm})"
      | .unsafe =>
        if isVerifiedCtorIdxImpl pEnv nm then verifiedCtorIdxCount := verifiedCtorIdxCount + 1
        else if !isVerifiedUnsafeRec pEnv nm then errs := errs.push s!"FORBIDDEN_UNSAFE_DEF({mod}: {nm})"
    | .thmInfo _ => pure ()
  let (oleanExtErrs, oleanImplCount) := scanEntries ".olean" mod checkNoncomp md.entries
  errs := errs ++ oleanExtErrs
  let mut irImplCount : Nat := 0
  try
    let oleanPath ← Lean.findOLean mod
    let irPath := oleanPath.withExtension "ir"
    if ← irPath.pathExists then
      let irSigPath := oleanPath.withExtension "ir.sig"
      let partFiles := if ← irSigPath.pathExists then #[irSigPath, irPath] else #[irPath]
      for (partMd, _) in (← Lean.readModuleDataParts partFiles) do
        let (irErrs, cnt) := scanEntries ".ir" mod checkNoncomp partMd.entries
        errs := errs ++ irErrs
        irImplCount := irImplCount + cnt
  catch ex => errs := errs.push s!"IR_INSPECT_ERROR({mod}: {ex})"
  let maxImpl := max oleanImplCount irImplCount
  if maxImpl > verifiedCtorIdxCount then
    let msg :=
      s!"FORBIDDEN_IMPLEMENTED_BY({mod}: found {maxImpl} @[implemented_by] entries vs " ++
      s!"{verifiedCtorIdxCount} compiler-generated ctorIdx._impl entries; " ++
      "remove user @[implemented_by] attributes)"
    errs := errs.push msg
  return errs

/-- Minimal explicit allowlist of empirically verified Lean `Init` runtime core opaques.
    Local/proof/generated/spec modules and unverified Aeneas stubs are NEVER allowed. -/
def allowedCoreOpaques : NameSet :=
  #[`Lean.Macro.MethodsRefPointed,
    `Lean.Syntax.getHeadInfo?,
    `Lean.Syntax.getTailPos?,
    `System.Platform.getNumBits,
    `Lean.opaqueId,
    `String.Internal.append,
    `String.Internal.foldl,
    `String.Internal.isEmpty,
    `String.Internal.length,
    ((`_private.Init.Data.Iterators.Basic).num 0).str "Std" |>.str "Internal" |>.str "idOpaque",
    ((`_private.Init.WFExtrinsicFix).num 0).str "WellFounded" |>.str "opaqueFix"
  ].foldl (init := {}) NameSet.insert

private def aeneasScalarWrappedPfx : Name :=
  (((((`Aeneas.Std.wrapped).str "_@").str "Aeneas").str "Std").str "Scalar").str "Core"

private def isAllowedCoreOpaque (om : Name) (nm : Name) : Bool :=
  if nameRootStr om == "Init" then allowedCoreOpaques.contains nm
  else if om == `Aeneas.Std.Scalar.Core then aeneasScalarWrappedPfx.isPrefixOf nm
  else false

/-- Walk the full transitive constant closure of all target modules to reject missing constants,
    `sorryAx`, `Lean.ofReduceBool`, `Lean.trustCompiler`, custom axioms, forbidden opaques,
    unsafe recursors, non-Init `Quot`, and unsafe/non-stdlib partial defs. -/
def auditTransitiveClosure (pEnv : Environment) (targetModIdxs : Array Nat) : Array String := Id.run do
  let mut visited : Std.HashSet Name := {}
  let mut stack : Array (Name × Name) := #[]
  for idx in targetModIdxs do
    for ci in pEnv.header.moduleData[idx]!.constants do
      let verifiedHelper := !isSafeDecl ci &&
        (isVerifiedCtorIdxImpl pEnv ci.name || isVerifiedUnsafeRec pEnv ci.name)
      if !verifiedHelper && !visited.contains ci.name then
        visited := visited.insert ci.name
        stack := stack.push (ci.name, ci.name)

  let mut errs : Array String := #[]
  while !stack.isEmpty do
    let (nm, origin) := stack.back!
    stack := stack.pop
    match pEnv.find? nm with
    | none =>
      errs := errs.push s!"MISSING_CONSTANT({nm}, via {origin})"
    | some ci =>
      match ci with
      | .axiomInfo av =>
        if av.isUnsafe || !permittedAxioms.contains nm then
          let om := (ownerMod? pEnv nm).getD Name.anonymous
          errs := errs.push <|
            s!"TRANSITIVE_UNPERMITTED_AXIOM({nm} in {om}, via {origin}: " ++
            "remove sorry/admit/native_decide or custom axioms; " ++
            "only propext/Classical.choice/Quot.sound are allowed)"
      | .opaqueInfo ov =>
        let om := (ownerMod? pEnv nm).getD Name.anonymous
        if ov.isUnsafe then
          errs := errs.push s!"TRANSITIVE_UNSAFE_OPAQUE({nm} in {om}, via {origin})"
        else if !isAllowedCoreOpaque om nm then
          errs := errs.push s!"TRANSITIVE_FORBIDDEN_OPAQUE({nm} in {om}, via {origin})"
      | .recInfo rv =>
        if rv.isUnsafe then
          let om := (ownerMod? pEnv nm).getD Name.anonymous
          errs := errs.push s!"TRANSITIVE_UNSAFE_RECURSOR({nm} in {om}, via {origin})"
      | .quotInfo _ =>
        let om := (ownerMod? pEnv nm).getD Name.anonymous
        if nameRootStr om != "Init" then
          errs := errs.push s!"TRANSITIVE_NON_INIT_QUOT({nm} in {om}, via {origin})"
      | .defnInfo dv =>
        if dv.safety == .unsafe then
          let om := (ownerMod? pEnv nm).getD Name.anonymous
          errs := errs.push s!"TRANSITIVE_UNSAFE_CONST({nm} in {om}, via {origin})"
        else if dv.safety == .partial && !isVerifiedUnsafeRec pEnv nm then
          let om := (ownerMod? pEnv nm).getD Name.anonymous
          if !isStdlibMod om then
            errs := errs.push s!"TRANSITIVE_PARTIAL_DEF({nm} in {om}, via {origin})"
      | _ =>
        if ci.isUnsafe then
          let om := (ownerMod? pEnv nm).getD Name.anonymous
          errs := errs.push s!"TRANSITIVE_UNSAFE_CONST({nm} in {om}, via {origin})"
      let (nextVisited, nextStack) := foldConstDeps ci (visited, stack) fun d (v, st) =>
        if v.contains d then (v, st) else (v.insert d, st.push (d, origin))
      visited := nextVisited
      stack := nextStack
  return errs

/-! ### Executable-Spec Computability Audit (`UPProtocol.Spec.*`) -/

/-- Audit executable computability of `UPProtocol.Spec.*`: reject `Lean.noncomputableExt`
    entries, `axiom`/`opaque`/`partial`/`unsafe` declarations in `UPProtocol.Spec.*`, and
    any non-`Prop` safe `def` whose computational closure reaches `Classical.choice`,
    non-allowlisted opaques, or non-stdlib partial/unsafe defs. -/
def auditSpecComputability (pEnv : Environment) (targetModIdxs : Array Nat)
    (checkNonUpAsSpec : Bool := false) : Array String := Id.run do
  let mut errs : Array String := #[]
  for idx in targetModIdxs do
    let mod := pEnv.header.moduleNames[idx]!
    if !isSpecComputabilityTarget mod checkNonUpAsSpec then continue
    let md := pEnv.header.moduleData[idx]!
    for ci in md.constants do
      match ci with
      | .axiomInfo _ =>
        errs := errs.push <|
          s!"SPEC_NONEXECUTABLE_DECL({mod}: axiom {ci.name} is forbidden in UPProtocol.Spec.*)"
      | .opaqueInfo _ =>
        errs := errs.push <|
          s!"SPEC_NONEXECUTABLE_DECL({mod}: opaque {ci.name} is forbidden in UPProtocol.Spec.*)"
      | .defnInfo dv =>
        match dv.safety with
        | .partial =>
          if !isVerifiedUnsafeRec pEnv dv.name then
            errs := errs.push <|
              s!"SPEC_NONEXECUTABLE_DECL({mod}: partial def {dv.name} is forbidden in UPProtocol.Spec.*)"
        | .unsafe =>
          if !isVerifiedCtorIdxImpl pEnv dv.name && !isVerifiedUnsafeRec pEnv dv.name then
            errs := errs.push <|
              s!"SPEC_NONEXECUTABLE_DECL({mod}: unsafe def {dv.name} is forbidden in UPProtocol.Spec.*)"
        | .safe =>
          if isPropFormerType dv.type then continue
          let mut visited : Std.HashSet Name := ({} : Std.HashSet Name).insert dv.name
          let mut stack : Array Name := dv.value.getUsedConstants
          let mut usesChoice := false
          let mut badDep : Option String := none
          while !stack.isEmpty && !usesChoice && badDep.isNone do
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
                  if sub.safety == .safe then
                    if !isPropFormerType sub.type then
                      stack := sub.value.foldConsts stack fun d st =>
                        if visited.contains d then st else st.push d
                  else if sub.safety == .unsafe || !isVerifiedUnsafeRec pEnv c then
                    badDep := some s!"non-safe def {c}"
                | some (.opaqueInfo _) =>
                  if !isAllowedCoreOpaque om c then
                    badDep := some s!"opaque {c}"
                | some (.axiomInfo _) =>
                  if !permittedAxioms.contains c then
                    badDep := some s!"axiom {c}"
                | _ => pure ()
          if usesChoice then
            errs := errs.push <|
              s!"SPEC_CLASSICAL_CHOICE({mod}: {dv.name} depends on Classical.choice; " ++
              "UPProtocol.Spec.* definitions must be executable/computable)"
          if let some dep := badDep then
            errs := errs.push <|
              s!"SPEC_NONEXECUTABLE_DEP({mod}: {dv.name} depends on {dep}; " ++
              "UPProtocol.Spec.* definitions must be executable/computable)"
      | _ => pure ()
  return errs

/-- Run parallel per-module kernel soundness audit + transitive closure + spec computability. -/
def runKernelAudit (pEnv : Environment) (targetModIdxs : Array Nat) (workers : Nat)
    (allowSafetyExampleLean : Bool := false) (checkNonUpAsSpec : Bool := false) : IO (Array String) := do
  let perMod ← parMapBounded workers targetModIdxs fun idx =>
    auditTargetModule pEnv idx allowSafetyExampleLean checkNonUpAsSpec
  return perMod.foldl (init := #[]) (· ++ ·) ++
    auditTransitiveClosure pEnv targetModIdxs ++
    auditSpecComputability pEnv targetModIdxs checkNonUpAsSpec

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
