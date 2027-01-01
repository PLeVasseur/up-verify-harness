/-
SPDX-License-Identifier: Apache-2.0
UpLeanCheck.Modes — Kernel-`Expr` `proofs` & `spec-audit` modes:
  - `<Gen>.Funs` coverage & `UPProtocol.Spec.*` bridge reference graph
  - Kernel-`Expr` `TRIVIAL_WP_POSTCONDITION` guard (`WP.spec` / `WP.dspec`)
  - `UPProtocol` layering DAG & wire-neutrality enforcement
  - `UPProtocol.Spec.*` computability & minimal `nanoda_bin` CLI root export
-/
import UpLeanCheck.Kernel

namespace UpLeanCheck.Modes

open Lean
open System (FilePath)
open UpLeanCheck.Kernel

/-! ### 1. Kernel-`Expr` Reduction & `TRIVIAL_WP_POSTCONDITION` -/

private def nonLocalRoots : Array String := #[
  "Init", "Std", "Lean", "Lake", "Aeneas", "AeneasMeta", "AeneasExtract",
  "Mathlib", "Batteries", "Aesop", "Qq", "ImportGraph", "ProofWidgets",
  "Plausible", "LeanSearchClient", "Cli", "UPProtocol", "UPProtocolCI"]

def isLocalProofMod (m : Name) : Bool := !nonLocalRoots.contains (nameRootStr m)

private def auxSuffixes : Array String := #[
  "ctorIdx", "toCtorIdx", "ctorElim", "ctorElimType", "noConfusion",
  "noConfusionType", "recOn", "casesOn", "binductionOn", "sizeOf_spec", "_unsafe_rec", "_impl"]

private def isEqAuxSeg (seg : String) : Bool :=
  seg == "eq_def" || seg == "eq_unfold" ||
    let rest := seg.toList.drop 3
    seg.startsWith "eq_" && !rest.isEmpty && rest.all Char.isDigit

private def isMatchAuxSeg (seg : String) : Bool :=
  let rest := seg.toList.drop 6
  seg.startsWith "match_" && !rest.isEmpty && rest.all Char.isDigit

private def isAuxOrInternalName : Name → Bool
  | .anonymous => false
  | .num p _ => isAuxOrInternalName p
  | .str p seg =>
    seg.startsWith "_" || isMatchAuxSeg seg || isEqAuxSeg seg ||
    seg.startsWith "below" || seg.startsWith "brecOn" || auxSuffixes.contains seg ||
    isAuxOrInternalName p

private def stdTrivialUnfold : NameSet :=
  #[`trivial, `id, `Function.const, `optParam, `outParam, `autoParam].foldl
    (init := {}) NameSet.insert

private def canDeltaUnfold (pEnv : Environment) (genFunSet : Std.HashSet Name) (c : Name) : Bool :=
  if genFunSet.contains c then false
  else if stdTrivialUnfold.contains c then true
  else (ownerMod? pEnv c).any isLocalProofMod

/-- Bounded pure head reduction (beta/zeta/proj + local proof-module delta unfolding) so local
    postcondition aliases (`def fakePost _ _ := True`) cannot hide from `TRIVIAL_WP_POSTCONDITION`. -/
private def whnfHead (pEnv : Environment) (genFunSet : Std.HashSet Name)
    (e : Expr) (fuel : Nat := 64) : Expr :=
  go fuel e
where
  go : Nat → Expr → Expr
    | 0, e => e.consumeMData
    | fuel + 1, e =>
      let e := e.consumeMData
      match e with
      | .letE _ _ v b _ => go fuel (b.instantiate1 v)
      | _ =>
        let fn := e.getAppFn.consumeMData
        let args := e.getAppArgs
        match fn with
        | .lam _ _ b _ =>
          if h : args.size > 0 then
            go fuel (mkAppN (b.instantiate1 args[0]) (args.extract 1 args.size))
          else e
        | .letE _ _ v b _ => go fuel (mkAppN (b.instantiate1 v) args)
        | .proj structName idx s =>
          let s' := go fuel s
          match s'.getAppFn.consumeMData with
          | .const ctorName _ =>
            match pEnv.find? ctorName with
            | some (.ctorInfo cv) =>
              let sArgs := s'.getAppArgs
              if cv.induct == structName && sArgs.size == cv.numParams + cv.numFields &&
                 idx < cv.numFields then
                go fuel (mkAppN sArgs[cv.numParams + idx]! args)
              else e
            | _ => e
          | _ => e
        | .const c lvls =>
          if canDeltaUnfold pEnv genFunSet c then
            match pEnv.find? c with
            | some (.defnInfo dv) =>
              if dv.safety == .safe && dv.levelParams.length == lvls.length then
                go fuel (mkAppN (dv.value.instantiateLevelParams dv.levelParams lvls) args)
              else e
            | _ => e
          else e
        | _ => e

private def whnfApp (pEnv : Environment) (genFunSet : Std.HashSet Name)
    (e : Expr) : Expr × Expr × Array Expr :=
  let e := whnfHead pEnv genFunSet e
  (e, e.getAppFn, e.getAppArgs)

private partial def exprEqvNoMData (a b : Expr) : Bool :=
  match a.consumeMData, b.consumeMData with
  | .bvar i, .bvar j => i == j
  | .fvar i, .fvar j => i == j
  | .mvar i, .mvar j => i == j
  | .sort u, .sort v => u == v
  | .const n1 l1, .const n2 l2 => n1 == n2 && l1 == l2
  | .app f1 a1, .app f2 a2 => exprEqvNoMData f1 f2 && exprEqvNoMData a1 a2
  | .lam _ d1 b1 _, .lam _ d2 b2 _ => exprEqvNoMData d1 d2 && exprEqvNoMData b1 b2
  | .forallE _ d1 b1 _, .forallE _ d2 b2 _ => exprEqvNoMData d1 d2 && exprEqvNoMData b1 b2
  | .letE _ t1 v1 b1 _, .letE _ t2 v2 b2 _ =>
    exprEqvNoMData t1 t2 && exprEqvNoMData v1 v2 && exprEqvNoMData b1 b2
  | .lit l1, .lit l2 => l1 == l2
  | .proj s1 i1 e1, .proj s2 i2 e2 => s1 == s2 && i1 == i2 && exprEqvNoMData e1 e2
  | _, _ => false

private def isTrivialPropInductive (pEnv : Environment) (indName : Name) : Bool :=
  match pEnv.find? indName with
  | some (.inductInfo iv) =>
    iv.numIndices == 0 && isPropFormerType iv.type &&
    iv.ctors.any fun ctorName =>
      match pEnv.find? ctorName with
      | some (.ctorInfo cv) => cv.numFields == 0
      | _ => false
  | _ => false

private partial def peelWpPostBody (pEnv : Environment) (genFunSet : Std.HashSet Name)
    (e : Expr) (arity : Nat) (fuel : Nat := 32) : Expr :=
  match fuel, arity with
  | 0, _ => e
  | _, 0 => e
  | fuel + 1, k + 1 =>
    let (p, fn, args) := whnfApp pEnv genFunSet e
    if (fn.isConstOf `Aeneas.Std.WP.uncurry' && (args.size == 3 || args.size == 4)) ||
       (fn.isConstOf `Function.uncurry && args.size == 4) then
      peelWpPostBody pEnv genFunSet args[args.size - 1]! (k + 2) fuel
    else
      match p with
      | .lam _ _ b _ => peelWpPostBody pEnv genFunSet b k fuel
      | _ =>
        let step := whnfHead pEnv genFunSet (Expr.app (p.liftLooseBVars 0 1) (.bvar 0))
        peelWpPostBody pEnv genFunSet step k fuel

/-- Return true when a peeled `WP.spec` / `WP.dspec` postcondition body reduces to a tautology
    (`True`, 0-field `Prop` wrapper, reflexive `Eq`/`HEq`, trivial `Iff`/`Or`/`And`/`∀`). -/
private partial def isTrivialWpBody (pEnv : Environment) (genFunSet : Std.HashSet Name)
    (e : Expr) (fuel : Nat := 64) : Bool :=
  match fuel with
  | 0 => false
  | fuel + 1 =>
    let (e, fn, args) := whnfApp pEnv genFunSet e
    if fn.isConstOf `True then true
    else if (match fn with | .const c _ => isTrivialPropInductive pEnv c | _ => false) then true
    else if fn.isConstOf `Eq && args.size == 3 then
      exprEqvNoMData (whnfHead pEnv genFunSet args[1]!) (whnfHead pEnv genFunSet args[2]!)
    else if fn.isConstOf `HEq && args.size == 4 then
      exprEqvNoMData (whnfHead pEnv genFunSet args[1]!) (whnfHead pEnv genFunSet args[3]!)
    else if fn.isConstOf `Iff && args.size == 2 then
      let a := whnfHead pEnv genFunSet args[0]!
      let b := whnfHead pEnv genFunSet args[1]!
      exprEqvNoMData a b ||
      (isTrivialWpBody pEnv genFunSet a fuel && isTrivialWpBody pEnv genFunSet b fuel)
    else if fn.isConstOf `Or && args.size == 2 then
      isTrivialWpBody pEnv genFunSet args[0]! fuel ||
      isTrivialWpBody pEnv genFunSet args[1]! fuel
    else if fn.isConstOf `And && args.size == 2 then
      isTrivialWpBody pEnv genFunSet args[0]! fuel &&
      isTrivialWpBody pEnv genFunSet args[1]! fuel
    else if (fn.isConstOf `Aeneas.Std.WP.spec || fn.isConstOf `Aeneas.Std.WP.dspec) &&
            args.size >= 3 then
      let body := peelWpPostBody pEnv genFunSet args[args.size - 1]! 1
      isTrivialWpBody pEnv genFunSet body fuel
    else match e with
      | .forallE _ _ b _ => isTrivialWpBody pEnv genFunSet b fuel
      | _ => false

/-- Return true when `root` contains any `Aeneas.Std.WP.spec` / `Aeneas.Std.WP.dspec` application
    whose postcondition reduces to a tautology (such as `⦃ _ => True ⦄`, `Function.const _ True`,
    a trivial `uncurry'` tuple postcondition, or a local alias unfolding to `True`). Uses a
    worklist with a `HashSet Expr` visited set so DAG-shared proof terms traverse linearly. -/
private def exprHasTrivialWpSpec (pEnv : Environment) (genFunSet : Std.HashSet Name)
    (root : Expr) : Bool :=
  let mentionsWp := root.foldConsts false fun c ok =>
    ok || c == `Aeneas.Std.WP.spec || c == `Aeneas.Std.WP.dspec
  if !mentionsWp then false
  else Id.run do
    let mut visited : Std.HashSet Expr := {}
    let mut stack : Array Expr := #[root]
    while !stack.isEmpty do
      let cur := stack.back!.consumeMData
      stack := stack.pop
      if visited.contains cur then continue
      visited := visited.insert cur
      let fn := cur.getAppFn.consumeMData
      if fn.isConstOf `Aeneas.Std.WP.spec || fn.isConstOf `Aeneas.Std.WP.dspec then
        let args := cur.getAppArgs
        if args.size >= 3 then
          let body := peelWpPostBody pEnv genFunSet args[args.size - 1]! 1
          if isTrivialWpBody pEnv genFunSet body 64 then
            return true
      match cur with
      | .app f a =>
        stack := stack.push f |>.push a
      | .lam _ d b _ | .forallE _ d b _ =>
        stack := stack.push d |>.push b
      | .letE _ t v b _ =>
        stack := stack.push t |>.push v |>.push b
      | .proj _ _ b | .mdata _ b =>
        stack := stack.push b
      | _ => pure ()
    return false

/-! ### 2. `proofs` Mode: `<Gen>.Funs` Coverage, Spec-Ref Graph & Wire Neutrality -/

private def isAeneasLoopSeg (seg : String) : Bool :=
  match (seg.splitOn "_loop").reverse with
  | tail :: rest =>
    !rest.isEmpty && rest.any (!·.isEmpty) && (tail.isEmpty || tail.all Char.isDigit)
  | [] => false

private def isDeriveTraitSeg (seg : String) : Bool :=
  ["CoreMarkerCopy", "CoreCloneClone", "CoreCmpEq", "CoreFmtDebug",
   "CoreHashHash", "CoreMarkerStructuralPartialEq"].contains seg

private def isDeriveTraitMethod (traitSeg meth : String) : Bool :=
  if traitSeg == "CoreCloneClone" then meth == "clone" || meth == "clone_from"
  else if traitSeg == "CoreCmpEq" then meth == "assert_fields_are_eq"
  else if traitSeg == "CoreFmtDebug" then meth == "fmt"
  else if traitSeg == "CoreHashHash" then meth == "hash" || meth == "hash_slice"
  else false

private def isAeneasLoopDef (pEnv : Environment) (n : Name) : Bool :=
  match n with
  | .str (.str _ seg) "body" =>
    isAeneasLoopSeg seg && match pEnv.find? n with
      | some (.defnInfo dv) => dv.type.getUsedConstants.contains `Aeneas.Std.ControlFlow
      | _ => false
  | .str _ seg =>
    isAeneasLoopSeg seg && match pEnv.find? n with
      | some (.defnInfo dv) => dv.value.getUsedConstants.contains `Aeneas.Std.loop
      | _ => false
  | _ => false

/-- Exclude ONLY non-semantic Rust `#[derive]` / marker trait instances under `*.Insts.*` and true
    Aeneas loop recursion plumbing (`*_loop*` calling `Aeneas.Std.loop` and `*_loop*.body`
    returning `Aeneas.Std.ControlFlow`). -/
def isAeneasPlumbingDef (pEnv : Environment) (n : Name) : Bool :=
  isAeneasLoopDef pEnv n || match n with
    | .str (.str _ "Insts") traitSeg => isDeriveTraitSeg traitSeg
    | .str (.str (.str _ "Insts") traitSeg) meth => isDeriveTraitMethod traitSeg meth
    | _ => false

private def hasInstsSeg : Name → Bool
  | .anonymous => false
  | .num p _ => hasInstsSeg p
  | .str p seg => seg == "Insts" || hasInstsSeg p

private def isClosureSeg (seg : String) : Bool :=
  seg == "closure" ||
    let rest := seg.toList.drop 8
    seg.startsWith "closure_" && !rest.isEmpty && rest.all Char.isDigit

private def isAeneasClosureTraitDef : Name → Bool
  | .str (.str (.str _ cSeg) "Insts") tSeg =>
    isClosureSeg cSeg && tSeg.startsWith "CoreOpsFunctionFn"
  | .str (.str (.str (.str _ cSeg) "Insts") tSeg) meth =>
    isClosureSeg cSeg && tSeg.startsWith "CoreOpsFunctionFn" &&
    ["call", "call_mut", "call_once"].contains meth
  | _ => false

private def isNonClosureTraitDef (pEnv : Environment) (n : Name) : Bool :=
  hasInstsSeg n && !isAeneasClosureTraitDef n && !isAeneasPlumbingDef pEnv n

private partial def stripLamMDataDepth (e : Expr) (depth : Nat := 0) : Expr × Nat :=
  match e with
  | .lam _ _ b _ => stripLamMDataDepth b (depth + 1)
  | .mdata _ b => stripLamMDataDepth b depth
  | _ => (e, depth)

private partial def isTypeFormerType : Expr → Bool
  | .forallE _ _ b _ | .lam _ _ b _ | .mdata _ b => isTypeFormerType b
  | .sort u => !u.isZero
  | _ => false

private def isPureTypeConst (pEnv : Environment) (genFunSet : Std.HashSet Name) (c : Name) : Bool :=
  !genFunSet.contains c && match pEnv.find? c with
    | some (.inductInfo _) => true
    | some (.defnInfo dv) => isTypeFormerType dv.type
    | _ => false

private def isStructProjFn (pEnv : Environment) (c : Name) : Bool :=
  match pEnv.find? c with
  | some (.defnInfo dv) =>
    let (body, _) := stripLamMDataDepth dv.value
    match body.consumeMData with
    | .proj _ _ (.bvar 0) => true
    | _ => false
  | _ => false

private def isAeneasStructHelper (pEnv : Environment) (structName c : Name) : Bool :=
  structName.isPrefixOf c &&
  (ownerMod? pEnv c).any (fun m => nameRootStr m == "Aeneas") &&
  match pEnv.find? c with
  | some (.defnInfo _) => true
  | _ => false

private partial def isPureDictArg (pEnv : Environment) (genFunSet covered : Std.HashSet Name)
    (minBVar : Nat) (e : Expr) : Bool :=
  match e.consumeMData with
  | .bvar idx => idx >= minBVar
  | .sort _ => true
  | .forallE _ d b _ =>
    isPureDictArg pEnv genFunSet covered minBVar d &&
    isPureDictArg pEnv genFunSet covered (minBVar + 1) b
  | .proj _ _ inner => isPureDictArg pEnv genFunSet covered minBVar inner
  | other =>
    let fn := other.getAppFn.consumeMData
    let args := other.getAppArgs
    match fn with
    | .const c _ =>
      (covered.contains c || isPureTypeConst pEnv genFunSet c || isStructProjFn pEnv c) &&
      args.all (isPureDictArg pEnv genFunSet covered minBVar)
    | .bvar idx => idx >= minBVar && args.isEmpty
    | .proj _ _ inner => isPureDictArg pEnv genFunSet covered minBVar inner && args.isEmpty
    | _ => false

private def isPureDictField (pEnv : Environment) (genFunSet covered : Std.HashSet Name)
    (structName : Name) (e : Expr) : Bool :=
  let (b, lamDepth) := stripLamMDataDepth e
  let fn := b.getAppFn.consumeMData
  let args := b.getAppArgs
  match fn with
  | .const c _ =>
    let headOk :=
      covered.contains c ||
      isAeneasStructHelper pEnv structName c ||
      (lamDepth == 0 && (isStructProjFn pEnv c || isPureTypeConst pEnv genFunSet c))
    headOk &&
    args.all fun a => a.consumeMData.isBVar || isPureDictArg pEnv genFunSet covered lamDepth a
  | .bvar idx => idx >= lamDepth && args.isEmpty
  | .proj _ _ inner =>
    isPureDictArg pEnv genFunSet covered lamDepth inner &&
    args.all (fun a => a.consumeMData.isBVar)
  | _ => false

private def singleCtorFieldRange? (pEnv : Environment) (e : Expr) : Option (Name × Nat × Nat) :=
  match e.getAppFn.consumeMData with
  | .const c _ =>
    match pEnv.find? c with
    | some (.ctorInfo cv) =>
      match pEnv.find? cv.induct with
      | some (.inductInfo iv) =>
        let args := e.getAppArgs
        if iv.ctors.length == 1 && cv.numFields > 0 &&
           args.size == cv.numParams + cv.numFields then
          some (cv.induct, cv.numParams, args.size)
        else none
      | _ => none
    | _ => none
  | _ => none

private def isCoveredTraitDictWrapper (pEnv : Environment) (genFunSet covered : Std.HashSet Name)
    (d : Name) : Bool :=
  match d with
  | .str (.str _ "Insts") _ =>
    match pEnv.find? d with
    | some (.defnInfo dv) =>
      let (body, _) := stripLamMDataDepth dv.value
      match singleCtorFieldRange? pEnv body with
      | some (structName, startIdx, endIdx) =>
        let fields := body.getAppArgs.extract startIdx endIdx
        let genRefs := dv.value.getUsedConstants.filter fun c => c != d && genFunSet.contains c
        !genRefs.isEmpty && genRefs.all covered.contains &&
        fields.all (isPureDictField pEnv genFunSet covered structName)
      | none => false
    | _ => false
  | _ => false

private def isPublicGenFunDef : ConstantInfo → Bool
  | ci@(.defnInfo dv) => dv.safety == .safe && !Lean.isPrivateName ci.name &&
      !ci.name.isInternal && !isAuxOrInternalName (Lean.privateToUserName ci.name)
  | _ => false

/-- Propagate coverage forward from directly-proved `<Gen>.Funs` defs into internal helpers,
    constants, and local closures they call — never backward from unproved callers and never
    across non-closure, non-derive `*.Insts.*` trait boundaries. -/
private def closeGenFunRefs (pEnv : Environment) (genFunSet : Std.HashSet Name)
    (directRefs : Std.HashSet Name) : Std.HashSet Name := Id.run do
  let mut covered := directRefs
  let mut stack := directRefs.toArray
  while !stack.isEmpty do
    let d := stack.back!
    stack := stack.pop
    if let some (.defnInfo dv) := pEnv.find? d then
      for c in dv.value.getUsedConstants do
        if genFunSet.contains c && !covered.contains c && !isNonClosureTraitDef pEnv c then
          covered := covered.insert c
          stack := stack.push c
  return covered

private partial def peelForallsConcl (pEnv : Environment) (genFunSet : Std.HashSet Name)
    (e : Expr) (fuel : Nat := 256) : Expr :=
  match fuel with
  | 0 => e
  | fuel + 1 =>
    match whnfHead pEnv genFunSet e with
    | .forallE _ _ b _ => peelForallsConcl pEnv genFunSet b fuel
    | other => other

/-- Collect `<Gen>.Funs` references and whether any `UPProtocol.Spec.*` constant is reached from a
    theorem conclusion, expanding local proof-module `def` aliases transitively. -/
private def collectConclRefs (pEnv : Environment) (genFunSet : Std.HashSet Name)
    (concl : Expr) : Std.HashSet Name × Bool := Id.run do
  let mut genRefs : Std.HashSet Name := {}
  let mut hasSpec := false
  let mut visited : Std.HashSet Name := {}
  let mut stack : Array Name := concl.getUsedConstants
  while !stack.isEmpty do
    let c := stack.back!
    stack := stack.pop
    if visited.contains c then continue
    visited := visited.insert c
    if genFunSet.contains c then
      genRefs := genRefs.insert c
    else if (ownerMod? pEnv c).any isSpecMod then
      hasSpec := true
    else if (ownerMod? pEnv c).any isLocalProofMod then
      if let some (.defnInfo dv) := pEnv.find? c then
        if dv.safety == .safe then
          stack := dv.value.foldConsts stack fun d st =>
            if visited.contains d then st else st.push d
  return (genRefs, hasSpec)

/-- Codec-free wire foundation submodules permitted in wire-neutral repos and neutral spec roots. -/
def neutralWireSubs : Array String :=
  #["Profile", "Window", "Epoch", "Identity", "Slots", "Rpc"]

def neutralProfileWireSubs : Array String :=
  #["Identity", "Rpc"]

/-- Concrete wire codecs prohibited in wire-neutral repos and neutral spec roots. -/
def isConcreteWireMod (m : Name) : Bool :=
  match m.toString.splitOn "." with
  | "UPProtocol" :: role :: "Wires" :: sub :: _ =>
    (role == "Spec" || role == "Thm") && !neutralWireSubs.contains sub
  | "UPProtocol" :: role :: "Profile" :: "Wires" :: sub :: _ =>
    (role == "Spec" || role == "Thm") && !neutralProfileWireSubs.contains sub
  | _ => false

private def matchesGenFuns (genPrefix? : Option Name) : Name → Bool
  | m@(.str parent "Funs") =>
    match genPrefix? with
    | some pfx => pfx == parent || pfx.isPrefixOf m
    | none => true
  | _ => false

structure AuditResult where
  mode            : String
  roots           : Array Name
  modulesCount    : Nat
  checkedModules  : Array Name := #[]
  nanodaRoots     : Array Name
  plumbingSkipped : Nat := 0
  errors          : Array String
  deriving Inhabited

/-- Run `proofs` mode: `<Gen>.Funs` coverage + `UPProtocol.Spec.*` bridge reference graph +
    kernel-`Expr` `TRIVIAL_WP_POSTCONDITION` + wire neutrality + minimal `nanoda_bin` CLI roots. -/
def runProofs (roots : Array Name) (genPrefix? : Option Name) (nonNeutral : Bool)
    (exportFile? : Option FilePath) (emitStdout : Bool) : IO AuditResult := do
  let pEnv ← loadEnv roots
  let mut localModIdxs : Array Nat := #[]
  let mut hasSpecLoaded := false
  let mut genFunSet : Std.HashSet Name := {}
  let mut genFunList : Array Name := #[]
  let mut genFunMod : Std.HashMap Name Name := {}
  let mut genModDefs : Std.HashMap Name (Array Name) := {}
  let mut genMods : Array Name := #[]
  for idx in [:pEnv.header.moduleNames.size] do
    let m := pEnv.header.moduleNames[idx]!
    if isSpecMod m then hasSpecLoaded := true
    if isLocalProofMod m then
      localModIdxs := localModIdxs.push idx
      if matchesGenFuns genPrefix? m then
        let mut modDefs : Array Name := #[]
        for ci in pEnv.header.moduleData[idx]!.constants do
          if isPublicGenFunDef ci then
            genFunSet := genFunSet.insert ci.name
            genFunList := genFunList.push ci.name
            genFunMod := genFunMod.insert ci.name m
            modDefs := modDefs.push ci.name
        if !modDefs.isEmpty then
          genMods := genMods.push m
          genModDefs := genModDefs.insert m modDefs
  let (nanodaRoots, rootErrs) := selectNanodaCliRoots pEnv localModIdxs
  if !localModIdxs.isEmpty && rootErrs.isEmpty && (emitStdout || exportFile?.isSome) then
    emitNanodaRoots nanodaRoots exportFile? emitStdout
  let mut errs := rootErrs
  let rootsStr := ", ".intercalate (roots.toList.map Name.toString)
  if localModIdxs.isEmpty then
    errs := errs.push <|
      s!"ZERO_MODULES_AUDITED(proofs mode found 0 local proof modules for roots [{rootsStr}]; " ++
      "run `lake build` and pass a local proof --root with --project / --olean-dir)"
  if !nonNeutral then
    let mut directWireMods : Std.HashSet Name := {}
    for idx in localModIdxs do
      let mod := pEnv.header.moduleNames[idx]!
      for imp in pEnv.header.moduleData[idx]!.imports do
        if isConcreteWireMod imp.module then
          directWireMods := directWireMods.insert imp.module
          errs := errs.push <|
            s!"WIRE_NEUTRALITY_VIOLATION({mod} -> {imp.module}; " ++
            "wire-neutral repos cannot import concrete wire specs; " ++
            "pass --non-neutral only for wire-specific repos)"
    for wireIdx in [:pEnv.header.moduleNames.size] do
      let wireMod := pEnv.header.moduleNames[wireIdx]!
      if isConcreteWireMod wireMod && !directWireMods.contains wireMod then
        let mut viaMods : Array String := #[]
        for i in [:pEnv.header.moduleNames.size] do
          if pEnv.header.moduleData[i]!.imports.any (fun imp => imp.module == wireMod) then
            viaMods := viaMods.push pEnv.header.moduleNames[i]!.toString
        let viaStr :=
          if viaMods.isEmpty then s!"root [{rootsStr}]"
          else "via " ++ ", ".intercalate (viaMods.qsort (· < ·)).toList
        errs := errs.push <|
          s!"WIRE_NEUTRALITY_VIOLATION(transitive concrete wire module {wireMod} " ++
          s!"({viaStr}); wire-neutral repos cannot transitively import concrete wire specs; " ++
          "pass --non-neutral only for wire-specific repos)"
  let mut referencedGenDefs : Std.HashSet Name := {}
  let mut bridgedGenDefs : Std.HashSet Name := {}
  let mut bridgedGenMods : Std.HashSet Name := {}
  let mut proofNsRefs : Std.HashMap String (Std.HashSet Name) := {}
  let mut proofNsBridged : Std.HashSet String := {}
  let mut jointBridgeCount := 0
  for idx in localModIdxs do
    let mod := pEnv.header.moduleNames[idx]!
    let isGenMod := matchesGenFuns genPrefix? mod ||
      match mod with
      | .str _ "Types" | .str _ "FunsExternal" | .str _ "TypesExternal" => true
      | _ => false
    if isGenMod then continue
    let proofNs := nameRootStr mod
    for ci in pEnv.header.moduleData[idx]!.constants do
      let isAux := isAuxOrInternalName (Lean.privateToUserName ci.name)
      if isAux then continue
      let hasTrivWp :=
        exprHasTrivialWpSpec pEnv genFunSet ci.type ||
        match ci.value? (allowOpaque := true) with
        | some v => exprHasTrivialWpSpec pEnv genFunSet v
        | none => false
      if hasTrivWp then
        errs := errs.push <|
          s!"TRIVIAL_WP_POSTCONDITION({ci.name}: trivial WP.spec/WP.dspec postcondition " ++
          "(e.g. ⦃ _ => True ⦄) in declaration type or proof body; prove a concrete semantic " ++
          "postcondition instead)"
        continue
      if let .thmInfo tv := ci then
        if Lean.isPrivateName tv.name then continue
        let concl := peelForallsConcl pEnv genFunSet tv.type
        let (thmGenRefs, hasSpec) := collectConclRefs pEnv genFunSet concl
        if !thmGenRefs.isEmpty then
          for nm in thmGenRefs do
            referencedGenDefs := referencedGenDefs.insert nm
          let mut nsSet := proofNsRefs.getD proofNs {}
          for nm in thmGenRefs do nsSet := nsSet.insert nm
          proofNsRefs := proofNsRefs.insert proofNs nsSet
          if hasSpec then
            jointBridgeCount := jointBridgeCount + 1
            proofNsBridged := proofNsBridged.insert proofNs
            for nm in thmGenRefs do
              bridgedGenDefs := bridgedGenDefs.insert nm
              if let some gm := genFunMod.get? nm then
                bridgedGenMods := bridgedGenMods.insert gm
  let coveredGenDefs := closeGenFunRefs pEnv genFunSet referencedGenDefs
  let bridgedClosed := closeGenFunRefs pEnv genFunSet bridgedGenDefs
  let mut coveredOrPlumbing := coveredGenDefs
  for d in genFunList do
    if isAeneasPlumbingDef pEnv d then coveredOrPlumbing := coveredOrPlumbing.insert d
  let mut coveredDicts : Std.HashSet Name := {}
  let mut dictChanged := true
  while dictChanged do
    dictChanged := false
    for d in genFunList do
      if !coveredOrPlumbing.contains d &&
         isCoveredTraitDictWrapper pEnv genFunSet coveredOrPlumbing d then
        coveredOrPlumbing := coveredOrPlumbing.insert d
        coveredDicts := coveredDicts.insert d
        dictChanged := true
  let mut plumbingSkipped : Nat := 0
  if genPrefix?.isSome && genFunList.isEmpty then
    errs := errs.push <|
      s!"GEN_FUNS_EMPTY(no public defs matched --gen-prefix {genPrefix?.get!}; " ++
      "verify <Gen>.Funs is built and imported by --root)"
  for d in genFunList.qsort Name.lt do
    if coveredGenDefs.contains d then pure ()
    else if isAeneasPlumbingDef pEnv d || coveredDicts.contains d then
      plumbingSkipped := plumbingSkipped + 1
    else
      errs := errs.push <|
        s!"UNREFERENCED_GEN_DEF({d}: not transitively covered by any public theorem conclusion " ++
        s!"reachable from [{rootsStr}]; add a public theorem proving its specification)"
  if !hasSpecLoaded then
    errs := errs.push <|
      "MISSING_SPEC_MODULES(proofs mode requires UPProtocol.Spec.* loaded for bridge checks; " ++
      "run `lake build`, import UPProtocol.Spec.* from --root, and pass --spec <up-spec-lean4-dir>)"
  else if !genFunList.isEmpty then
    let semanticGenMods := (genMods.qsort Name.lt).filter fun gm =>
      (genModDefs.getD gm #[]).any fun d => !isAeneasPlumbingDef pEnv d && !coveredDicts.contains d
    for gm in semanticGenMods do
      if !bridgedGenMods.contains gm then
        errs := errs.push <|
          s!"NO_JOINT_BRIDGE_THEOREM(extracted module {gm}: 0 public theorems connected {gm} defs " ++
          s!"to UPProtocol.Spec.* [repo total: {jointBridgeCount}]; add a public theorem whose " ++
          "conclusion connects the extracted definition to UPProtocol.Spec.*)"
    if semanticGenMods.isEmpty && jointBridgeCount == 0 then
      errs := errs.push <|
        "NO_JOINT_BRIDGE_THEOREM(0 public theorems connected <Gen>.Funs defs to UPProtocol.Spec.*)"
    for (ns, refDefs) in proofNsRefs.toArray.qsort (fun a b => a.1 < b.1) do
      if !proofNsBridged.contains ns then
        let unbridged := (refDefs.toArray.qsort Name.lt).filter fun d =>
          !bridgedClosed.contains d && !isAeneasPlumbingDef pEnv d && !coveredDicts.contains d &&
          (genFunMod.get? d).any bridgedGenMods.contains
        if !unbridged.isEmpty then
          let sample := unbridged[0]!
          errs := errs.push <|
            s!"NO_JOINT_BRIDGE_THEOREM(proof namespace {ns}: 0 public bridge theorems to " ++
            s!"UPProtocol.Spec.* for unbridged defs such as {sample})"
  let checkedModules := (localModIdxs.map fun i => pEnv.header.moduleNames[i]!).qsort Name.lt
  return {
    mode := "proofs", roots, modulesCount := localModIdxs.size,
    checkedModules, nanodaRoots, plumbingSkipped, errors := errs
  }

/-! ### 3. `spec-audit` Mode: `UPProtocol` Layering, Wire Neutrality & Computability -/

private inductive Layer where
  | prelude | basics | transport | wires | execution | profile | safety | root
  deriving BEq

private inductive Role where
  | spec | thm | examples | proof | root
  deriving BEq

private def layerName : Layer → String
  | .prelude => "Prelude"
  | .basics => "Basics"
  | .transport => "Transport"
  | .wires => "Wires"
  | .execution => "Execution"
  | .profile => "Profile"
  | .safety => "Safety"
  | .root => "Root"

private def roleName : Role → String
  | .spec => "Spec"
  | .thm => "Thm"
  | .examples => "Examples"
  | .proof => "Proof"
  | .root => "Root"

private def layerRank : Layer → Nat
  | .prelude => 0
  | .basics => 1
  | .transport | .wires | .execution => 2
  | .profile => 3
  | .safety => 4
  | .root => 5

private def allowedLayer : Layer → Layer → Bool
  | .prelude, d => d == .prelude
  | .basics, d => layerRank d <= 1
  | s@(.transport), d | s@(.wires), d | s@(.execution), d => layerRank d <= 1 || d == s
  | .profile, d => layerRank d <= 3
  | .safety, d | .root, d => layerRank d <= 4

private def allowedRole : Role → Role → Bool
  | .spec, d | .proof, d => d == .spec
  | .thm, d => d == .spec || d == .thm
  | .examples, d => d == .spec || d == .thm || d == .examples
  | .root, d => d != .proof

private def isUpMod (m : Name) : Bool := m == `UPProtocol || (`UPProtocol).isPrefixOf m
private def isUpCiMod (m : Name) : Bool := m == `UPProtocolCI || (`UPProtocolCI).isPrefixOf m

private def classifyUpMod (mod : Name) : Except String (Layer × Role) := do
  if mod == `UPProtocol then return (.root, .root)
  if mod == `UPProtocol.Proof.Platform.AeneasBridge then return (.basics, .proof)
  match mod.toString.splitOn "." with
  | "UPProtocol" :: roleStr :: dom :: rest =>
    let role ← match roleStr with
      | "Spec" => pure Role.spec
      | "Thm" => pure Role.thm
      | "Examples" => pure Role.examples
      | _ =>
        throw <|
          s!"UNKNOWN_ROLE({mod}: unknown role '{roleStr}'; " ++
          "allowed roles: Spec|Thm|Examples, or UPProtocol.Proof.Platform.AeneasBridge)"
    let layer ← match dom, rest with
      | "Platform", ["Contract"] => pure Layer.safety
      | "Platform", _ =>
        if role == .examples then
          let sub := if rest.isEmpty then "<none>" else ".".intercalate rest
          throw <|
            s!"UNKNOWN_DOMAIN({mod}: unknown Examples.Platform submodule '{sub}'; " ++
            "allowed Examples.Platform submodule: Contract)"
        else match rest with
          | ["Arch"] => pure Layer.basics
          | ["Memory"] | ["Ordering"] | ["Dma"] | ["Faults"] => pure Layer.profile
          | ["Clock"] | ["Entropy"] => pure Layer.safety
          | _ =>
            let sub := if rest.isEmpty then "<none>" else ".".intercalate rest
            throw <|
              s!"UNKNOWN_DOMAIN({mod}: unknown Platform submodule '{sub}'; " ++
              "allowed Platform submodules: Arch|Memory|Ordering|Dma|Faults|Clock|Entropy|Contract)"
      | "Prelude", _ => pure Layer.prelude
      | "Basics", _ => pure Layer.basics
      | "Transport", _ => pure Layer.transport
      | "Wires", _ => pure Layer.wires
      | "Execution", _ => pure Layer.execution
      | "Profile", _ => pure Layer.profile
      | "Safety", _ => pure Layer.safety
      | _, _ =>
        throw <|
          s!"UNKNOWN_DOMAIN({mod}: unknown domain '{dom}'; " ++
          "allowed domains: Prelude|Basics|Transport|Wires|Execution|Profile|Safety|Platform)"
    return (layer, role)
  | _ =>
    throw <|
      s!"UNCLASSIFIED_UP_MODULE({mod}: expected UPProtocol.<Spec|Thm|Examples>.<Domain>[.<Sub>], " ++
      "UPProtocol.Proof.Platform.AeneasBridge, or UPProtocol)"

private def isNeutralSpecRoot (mod : Name) : Bool :=
  mod == `UPProtocol.Proof.Platform.AeneasBridge || match mod.toString.splitOn "." with
    | "UPProtocol" :: roleStr :: dom :: rest =>
      (roleStr == "Spec" || roleStr == "Thm") && (
        ["Prelude", "Basics", "Transport", "Execution", "Safety", "Platform"].contains dom ||
        (dom == "Wires" && match rest with | sub :: _ => neutralWireSubs.contains sub | [] => false) ||
        (dom == "Profile" && (rest == ["Execution", "Clock"] ||
          match rest with | "Wires" :: sub :: _ => neutralProfileWireSubs.contains sub | [] => false | _ => false)))
    | _ => false

/-- Check `UPProtocol` role/layer DAG monotonicity, transitive `UPProtocol ↛* UPProtocolCI`,
    and wire neutrality across the full loaded import graph. -/
def auditUpLayering (pEnv : Environment) (targetModIdxs : Array Nat) : Array String := Id.run do
  let mut errs : Array String := #[]
  let mut seenClassErrs : Std.HashSet String := {}
  let mut wireOf : Std.HashMap Name Name := {}
  let mut ciChainOf : Std.HashMap Name (List Name) := {}
  for idx in [:pEnv.header.moduleNames.size] do
    let m := pEnv.header.moduleNames[idx]!
    if isConcreteWireMod m then
      wireOf := wireOf.insert m m
    else
      for imp in pEnv.header.moduleData[idx]!.imports do
        if let some w := wireOf.get? imp.module then
          wireOf := wireOf.insert m w
          break
    if isUpCiMod m then
      ciChainOf := ciChainOf.insert m [m]
  let mut ciChanged := true
  while ciChanged do
    ciChanged := false
    for idx in [:pEnv.header.moduleNames.size] do
      let m := pEnv.header.moduleNames[idx]!
      if !ciChainOf.contains m then
        for imp in pEnv.header.moduleData[idx]!.imports do
          if let some chain := ciChainOf.get? imp.module then
            ciChainOf := ciChainOf.insert m (m :: chain)
            ciChanged := true
            break
  let mut upTargetsOf : Std.HashMap Name (Std.HashSet Name) := {}
  let mut upChanged := true
  while upChanged do
    upChanged := false
    for idx in [:pEnv.header.moduleNames.size] do
      let m := pEnv.header.moduleNames[idx]!
      if !isUpMod m && !isUpCiMod m then
        let mut cur := upTargetsOf.getD m {}
        let origSize := cur.size
        for imp in pEnv.header.moduleData[idx]!.imports do
          let d := imp.module
          if isUpCiMod d then continue
          else if isUpMod d then
            cur := cur.insert d
          else if let some targets := upTargetsOf.get? d then
            for t in targets do cur := cur.insert t
        if cur.size > origSize then
          upTargetsOf := upTargetsOf.insert m cur
          upChanged := true
  for idx in targetModIdxs do
    let mod := pEnv.header.moduleNames[idx]!
    if isUpCiMod mod then continue
    for imp in pEnv.header.moduleData[idx]!.imports do
      let dst := imp.module
      if let some ciChain := ciChainOf.get? dst then
        let chainStr := " -> ".intercalate ((mod :: ciChain).map Name.toString)
        errs := errs.push s!"LAYERING_CI_LEAK({chainStr})"
    match classifyUpMod mod with
    | .error e =>
      if !seenClassErrs.contains e then
        seenClassErrs := seenClassErrs.insert e
        errs := errs.push e
    | .ok (srcL, srcR) =>
      let checkUpEdge (edge : String) (target : Name)
          (errs : Array String) (seenClassErrs : Std.HashSet String) :
          Array String × Std.HashSet String :=
        match classifyUpMod target with
        | .error e =>
          if seenClassErrs.contains e then (errs, seenClassErrs)
          else (errs.push e, seenClassErrs.insert e)
        | .ok (dstL, dstR) =>
          let errs :=
            if allowedRole srcR dstR then errs
            else errs.push <|
              s!"LAYERING_ROLE_VIOLATION({edge}: " ++
              s!"role {roleName srcR} cannot import {roleName dstR})"
          let errs :=
            if allowedLayer srcL dstL then errs
            else errs.push <|
              s!"LAYERING_RANK_VIOLATION({edge}: " ++
              s!"[{layerName srcL}:{layerRank srcL} -> {layerName dstL}:{layerRank dstL}])"
          (errs, seenClassErrs)
      for imp in pEnv.header.moduleData[idx]!.imports do
        let dst := imp.module
        if !isUpCiMod dst then
          if isNeutralSpecRoot mod then
            if let some w := wireOf.get? dst then
              let chain := if w == dst then s!"{dst}" else s!"{dst} ->* {w}"
              errs := errs.push s!"LAYERING_WIRE_IN_NEUTRAL({mod} -> {chain})"
          if isUpMod dst then
            let (errs', seen') := checkUpEdge s!"{mod} -> {dst}" dst errs seenClassErrs
            errs := errs'
            seenClassErrs := seen'
          else if let some targets := upTargetsOf.get? dst then
            for target in targets.toArray.qsort Name.lt do
              let (errs', seen') :=
                checkUpEdge s!"{mod} -> {dst} ->* {target}" target errs seenClassErrs
              errs := errs'
              seenClassErrs := seen'
  return errs

/-- Run `spec-audit` mode: executable-spec computability + `UPProtocol` layering/wire-neutrality
    DAG + minimal `nanoda_bin` CLI root export. -/
def runSpecAudit (roots : Array Name) (exportFile? : Option FilePath)
    (emitStdout : Bool) (pruneRoots : Bool := false) : IO AuditResult := do
  let pEnv ← loadEnv roots
  let mut targetModIdxs : Array Nat := #[]
  for idx in [:pEnv.header.moduleNames.size] do
    let m := pEnv.header.moduleNames[idx]!
    if isUpMod m || isUpCiMod m then targetModIdxs := targetModIdxs.push idx
  let outRoots :=
    if !pruneRoots then roots
    else Id.run do
      let mut imported : Std.HashSet Name := {}
      for idx in targetModIdxs do
        for imp in pEnv.header.moduleData[idx]!.imports do
          imported := imported.insert imp.module
      let minimal := roots.filter fun r => !imported.contains r
      if minimal.isEmpty then roots else minimal
  let (nanodaRoots, rootErrs) := selectNanodaCliRoots pEnv targetModIdxs
  if !targetModIdxs.isEmpty && rootErrs.isEmpty && (emitStdout || exportFile?.isSome) then
    emitNanodaRoots nanodaRoots exportFile? emitStdout
  let mut errs := rootErrs ++
    auditSpecComputability pEnv targetModIdxs ++
    auditUpLayering pEnv targetModIdxs
  if targetModIdxs.isEmpty then
    let rs := ", ".intercalate (outRoots.toList.map Name.toString)
    errs := errs.push <|
      s!"ZERO_MODULES_AUDITED(spec-audit found 0 UPProtocol/UPProtocolCI modules for roots [{rs}]; " ++
      "run `lake build` and pass a UPProtocol root or --project <up-spec-lean4-dir>)"
  let checkedModules := (targetModIdxs.map fun i => pEnv.header.moduleNames[i]!).qsort Name.lt
  return { mode := "spec-audit", roots := outRoots, modulesCount := targetModIdxs.size,
           checkedModules, nanodaRoots, errors := errs }

end UpLeanCheck.Modes
