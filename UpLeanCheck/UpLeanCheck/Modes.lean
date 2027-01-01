/-
SPDX-License-Identifier: Apache-2.0
UpLeanCheck.Modes — Kernel-`Expr` `proofs` & `spec-audit` modes (zero `.lean` text parsing):
  - Kernel soundness audit (axioms, `sorryAx`, `ofReduceBool`/`trustCompiler`, `opaque`,
    `partial`, `unsafe`, `@[extern]`/`@[export]`/`@[init]`/`@[implemented_by]`/`@[csimp]`, `.ir`)
  - `<Gen>.Funs` / `<Gen>.FunsExternal` coverage & `UPProtocol.Spec.*` joint bridge graph
  - Strengthened kernel-`Expr` `TRIVIAL_WP_POSTCONDITION` & non-WP anti-vacuity / `.isOk`-discard
  - `UPProtocol` layering DAG, wire-neutrality, `UPProtocol.Thm.*` anti-vacuity & Nanoda roots
-/
import UpLeanCheck.Kernel

namespace UpLeanCheck.Modes

open Lean
open System (FilePath)
open UpLeanCheck.Kernel

/-! ### 1. Module Classification & Kernel-Backed Compiler Auxiliary Detection -/

private def nonLocalRoots : Array String := #[
  "Init", "Std", "Lean", "Lake", "Aeneas", "AeneasMeta",
  "Mathlib", "Batteries", "Aesop", "Qq", "ImportGraph", "ProofWidgets",
  "Plausible", "LeanSearchClient", "UPProtocol"]

def isLocalProofMod (m : Name) : Bool := !nonLocalRoots.contains (nameRootStr m)

private def inductAuxSuffixes : Array String := #[
  "ctorIdx", "toCtorIdx", "ctorElim", "ctorElimType", "noConfusion",
  "noConfusionType", "recOn", "casesOn", "binductionOn",
  "below", "ibelow", "brecOn", "ibrecOn"]

private def isEqAuxSeg (seg : String) : Bool :=
  seg == "eq_def" || seg == "eq_unfold" ||
    let rest := seg.toList.drop 3
    seg.startsWith "eq_" && !rest.isEmpty && rest.all Char.isDigit

private def isMatchAuxSeg (seg : String) : Bool :=
  let rest := seg.toList.drop 6
  seg.startsWith "match_" && !rest.isEmpty && rest.all Char.isDigit

private def isInductOrDef (pEnv : Environment) (n : Name) : Bool :=
  match pEnv.find? n with
  | some (.inductInfo _) | some (.defnInfo _) => true
  | _ => false

private def isInductDecl (pEnv : Environment) (n : Name) : Bool :=
  match pEnv.find? n with
  | some (.inductInfo _) => true
  | _ => false

/-- True ONLY for genuine compiler-generated auxiliary declarations anchored to an existing
    parent inductive or definition in `pEnv`. Never matches standalone user declarations named
    `below_*`, `brecOn_*`, `eq_1`, or `match_1`. -/
private partial def isCompilerAuxName (pEnv : Environment) : Name → Bool
  | .anonymous => false
  | .num p _ => p != .anonymous && isCompilerAuxName pEnv p
  | .str p seg =>
    if p == .anonymous then false
    else if inductAuxSuffixes.contains seg then
      isInductDecl pEnv p
    else if isEqAuxSeg seg || isMatchAuxSeg seg || seg == "sizeOf_spec" ||
            seg == "_unsafe_rec" || seg == "_impl" then
      isInductOrDef pEnv p || isCompilerAuxName pEnv p
    else if seg.startsWith "_" then
      pEnv.contains p || isCompilerAuxName pEnv p
    else
      isCompilerAuxName pEnv p

/-! ### 2. Kernel-`Expr` Reduction, Anti-Vacuity & `TRIVIAL_WP_POSTCONDITION` -/

private def stdTrivialUnfold : NameSet :=
  #[`trivial, `id, `Function.const, `optParam, `outParam, `autoParam].foldl
    (init := {}) NameSet.insert

private partial def stripLamBody : Expr → Expr
  | .lam _ _ b _ | .mdata _ b => stripLamBody b
  | e => e

/-- Alpha-equivalence ignoring binder names, binder infos, and nested `.mdata` wrappers. -/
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

private def isTrivialPropAliasDef (pEnv : Environment) (c : Name) : Bool :=
  match pEnv.find? c with
  | some (.defnInfo dv) =>
    if dv.safety != .safe then false
    else
      let body := stripLamBody dv.value
      let fn := body.getAppFn.consumeMData
      let args := body.getAppArgs
      fn.isConstOf `True ||
      (match fn with | .const ind _ => isTrivialPropInductive pEnv ind | _ => false) ||
      (fn.isConstOf `Eq && args.size == 3 && exprEqvNoMData args[1]! args[2]!) ||
      (fn.isConstOf `Nonempty && args.size == 1) ||
      (fn.isConstOf `Not && args.size == 1 && args[0]!.consumeMData.isConstOf `False)
  | _ => false

private def canDeltaUnfold (pEnv : Environment) (genFunSet : Std.HashSet Name)
    (unfoldThmMod : Bool) (c : Name) : Bool :=
  if genFunSet.contains c then false
  else if stdTrivialUnfold.contains c then true
  else (ownerMod? pEnv c).any fun m =>
    isLocalProofMod m || (unfoldThmMod && isUpThmMod m && isTrivialPropAliasDef pEnv c)

private def isPairCtor (c : Name) : Bool :=
  c == `Prod.mk || c == `PProd.mk || c == `MProd.mk

/-- Bounded pure head reduction (beta/zeta/proj + pair/subtype projections + ground `ite`/`cond`
    + local proof-module / `UPProtocol.Thm.*` delta unfolding) so local aliases cannot hide
    from `TRIVIAL_WP_POSTCONDITION` or anti-vacuity checks. -/
private def whnfHead (pEnv : Environment) (genFunSet : Std.HashSet Name)
    (e : Expr) (fuel : Nat := 64) (unfoldThmMod : Bool := false) : Expr :=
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
          if (c == `Prod.fst || c == `PProd.fst || c == `MProd.fst) && args.size >= 3 then
            let s' := go fuel args[2]!
            let sFn := s'.getAppFn.consumeMData
            let sArgs := s'.getAppArgs
            match sFn with
            | .const cn _ =>
              if isPairCtor cn && sArgs.size == 4 then
                go fuel (mkAppN sArgs[2]! (args.extract 3 args.size))
              else e
            | _ => e
          else if (c == `Prod.snd || c == `PProd.snd || c == `MProd.snd) && args.size >= 3 then
            let s' := go fuel args[2]!
            let sFn := s'.getAppFn.consumeMData
            let sArgs := s'.getAppArgs
            match sFn with
            | .const cn _ =>
              if isPairCtor cn && sArgs.size == 4 then
                go fuel (mkAppN sArgs[3]! (args.extract 3 args.size))
              else e
            | _ => e
          else if c == `Subtype.val && args.size >= 3 then
            let s' := go fuel args[2]!
            if s'.getAppFn.consumeMData.isConstOf `Subtype.mk && s'.getAppArgs.size == 4 then
              go fuel (mkAppN s'.getAppArgs[2]! (args.extract 3 args.size))
            else e
          else if c == `cond && args.size >= 4 then
            let b' := go fuel args[1]!
            if b'.isConstOf `Bool.true then
              go fuel (mkAppN args[2]! (args.extract 4 args.size))
            else if b'.isConstOf `Bool.false then
              go fuel (mkAppN args[3]! (args.extract 4 args.size))
            else e
          else if c == `ite && args.size >= 5 then
            let cond' := go fuel args[1]!
            if cond'.isConstOf `True then
              go fuel (mkAppN args[3]! (args.extract 5 args.size))
            else if cond'.isConstOf `False then
              go fuel (mkAppN args[4]! (args.extract 5 args.size))
            else e
          else if canDeltaUnfold pEnv genFunSet unfoldThmMod c then
            match pEnv.find? c with
            | some (.defnInfo dv) =>
              if dv.safety == .safe && dv.levelParams.length == lvls.length then
                go fuel (mkAppN (dv.value.instantiateLevelParams dv.levelParams lvls) args)
              else e
            | _ => e
          else e
        | _ => e

private def whnfApp (pEnv : Environment) (genFunSet : Std.HashSet Name)
    (e : Expr) (unfoldThmMod : Bool := false) : Expr × Expr × Array Expr :=
  let e := whnfHead pEnv genFunSet e 64 unfoldThmMod
  (e, e.getAppFn, e.getAppArgs)

/-- Extract the body of a unary predicate (`Exists P`, `Subtype P`, or `WP.spec` postcondition)
    under one fresh binder (`bvar 0`), reducing lambdas or eta-expanding partial applications. -/
private def extractPredBody (pEnv : Environment) (genFunSet : Std.HashSet Name)
    (pred : Expr) (unfoldThmMod : Bool := false) : Expr :=
  match whnfHead pEnv genFunSet pred 64 unfoldThmMod with
  | .lam _ _ body _ => body
  | p => whnfHead pEnv genFunSet (Expr.app (p.liftLooseBVars 0 1) (.bvar 0)) 64 unfoldThmMod

private def liftHyps (hyps : Array Expr) (amount : Nat := 1) : Array Expr :=
  if amount == 0 || hyps.isEmpty then hyps
  else hyps.map (·.liftLooseBVars 0 amount)

private partial def flattenAndHyps (pEnv : Environment) (genFunSet : Std.HashSet Name)
    (e : Expr) (acc : Array Expr := #[]) (unfoldThmMod : Bool := false) : Array Expr :=
  let (e, fn, args) := whnfApp pEnv genFunSet e unfoldThmMod
  if fn.isConstOf `And && args.size == 2 then
    flattenAndHyps pEnv genFunSet args[1]!
      (flattenAndHyps pEnv genFunSet args[0]! acc unfoldThmMod) unfoldThmMod
  else acc.push e

private def flattenHyps (pEnv : Environment) (genFunSet : Std.HashSet Name)
    (hyps : Array Expr) (unfoldThmMod : Bool := false) : Array Expr := Id.run do
  let mut flat : Array Expr := #[]
  for h in hyps do flat := flattenAndHyps pEnv genFunSet h flat unfoldThmMod
  return flat

private partial def hasLooseBVarBelow (bound : Nat) : Expr → Bool
  | .bvar idx => idx < bound
  | .app f a => hasLooseBVarBelow bound f || hasLooseBVarBelow bound a
  | .lam _ d b _ | .forallE _ d b _ =>
    hasLooseBVarBelow bound d || hasLooseBVarBelow (bound + 1) b
  | .letE _ t v b _ =>
    hasLooseBVarBelow bound t || hasLooseBVarBelow bound v || hasLooseBVarBelow (bound + 1) b
  | .mdata _ b | .proj _ _ b => hasLooseBVarBelow bound b
  | _ => false

private partial def peelForallHyp (pEnv : Environment) (genFunSet : Std.HashSet Name)
    (e : Expr) (k : Nat := 0) (guards : Array Expr := #[]) (fuel : Nat := 64)
    (unfoldThmMod : Bool := false) : Nat × Array Expr × Expr :=
  match fuel with
  | 0 => (k, guards, e)
  | fuel + 1 =>
    let e := whnfHead pEnv genFunSet e 64 unfoldThmMod
    match e with
    | .forallE _ d b _ =>
      if b.hasLooseBVar 0 then
        peelForallHyp pEnv genFunSet b (k + 1) (guards.map (·.liftLooseBVars 0 1)) fuel unfoldThmMod
      else
        peelForallHyp pEnv genFunSet (b.lowerLooseBVars 1 1) k (guards.push d) fuel unfoldThmMod
    | _ => (k, guards, e)

private def isPatVar (k : Nat) (e : Expr) : Bool :=
  match e.consumeMData with
  | .bvar idx => idx < k
  | _ => false

private partial def matchForallPattern (k depth : Nat) (pat target : Expr)
    (env : Array (Option Expr)) : Option (Array (Option Expr)) :=
  match pat.consumeMData, target.consumeMData with
  | .bvar idx, tgt =>
    if idx < depth then
      match tgt with
      | .bvar j => if j == idx then some env else none
      | _ => none
    else if idx < depth + k then
      if hasLooseBVarBelow depth tgt then none
      else
        let pIdx := idx - depth
        let shifted := if depth == 0 then tgt else tgt.lowerLooseBVars depth depth
        match env[pIdx]! with
        | none => some (env.set! pIdx (some shifted))
        | some prev => if exprEqvNoMData prev shifted then some env else none
    else
      match tgt with
      | .bvar j => if j == idx - k then some env else none
      | _ => none
  | .fvar i, .fvar j => if i == j then some env else none
  | .mvar i, .mvar j => if i == j then some env else none
  | .sort u, .sort v => if u == v then some env else none
  | .const n1 l1, .const n2 l2 => if n1 == n2 && l1 == l2 then some env else none
  | .lit l1, .lit l2 => if l1 == l2 then some env else none
  | .app f1 a1, .app f2 a2 =>
    (matchForallPattern k depth f1 f2 env).bind fun env1 =>
      matchForallPattern k depth a1 a2 env1
  | .lam _ d1 b1 _, .lam _ d2 b2 _ =>
    (matchForallPattern k depth d1 d2 env).bind fun env1 =>
      matchForallPattern k (depth + 1) b1 b2 env1
  | .forallE _ d1 b1 _, .forallE _ d2 b2 _ =>
    (matchForallPattern k depth d1 d2 env).bind fun env1 =>
      matchForallPattern k (depth + 1) b1 b2 env1
  | .letE _ t1 v1 b1 _, .letE _ t2 v2 b2 _ =>
    ((matchForallPattern k depth t1 t2 env).bind fun env1 =>
      matchForallPattern k depth v1 v2 env1).bind fun env2 =>
      matchForallPattern k (depth + 1) b1 b2 env2
  | .proj s1 i1 e1, .proj s2 i2 e2 =>
    if s1 == s2 && i1 == i2 then matchForallPattern k depth e1 e2 env else none
  | _, _ => none

private partial def substForallEnv (k depth : Nat) (env : Array (Option Expr)) : Expr → Option Expr
  | .bvar idx =>
    if idx < depth then some (.bvar idx)
    else if idx < depth + k then
      (env[idx - depth]!).map (·.liftLooseBVars 0 depth)
    else some (.bvar (idx - k))
  | .app f a => do
    let f' ← substForallEnv k depth env f
    let a' ← substForallEnv k depth env a
    return .app f' a'
  | .lam n d b bi => do
    let d' ← substForallEnv k depth env d
    let b' ← substForallEnv k (depth + 1) env b
    return .lam n d' b' bi
  | .forallE n d b bi => do
    let d' ← substForallEnv k depth env d
    let b' ← substForallEnv k (depth + 1) env b
    return .forallE n d' b' bi
  | .letE n t v b nd => do
    let t' ← substForallEnv k depth env t
    let v' ← substForallEnv k depth env v
    let b' ← substForallEnv k (depth + 1) env b
    return .letE n t' v' b' nd
  | .mdata m b => (substForallEnv k depth env b).map (.mdata m)
  | .proj s i b => (substForallEnv k depth env b).map (.proj s i)
  | e => some e

private partial def natLitVal? (pEnv : Environment) (genFunSet : Std.HashSet Name)
    (e : Expr) (fuel : Nat := 32) (unfoldThmMod : Bool := false) : Option Nat :=
  match fuel with
  | 0 => none
  | fuel + 1 =>
    let e := whnfHead pEnv genFunSet e 64 unfoldThmMod
    match e with
    | .lit (.natVal n) => some n
    | .const `Nat.zero _ => some 0
    | _ =>
      let fn := e.getAppFn.consumeMData
      let args := e.getAppArgs
      if fn.isConstOf `Nat.succ && args.size == 1 then
        (natLitVal? pEnv genFunSet args[0]! fuel unfoldThmMod).map (· + 1)
      else if fn.isConstOf `OfNat.ofNat && args.size == 3 &&
              args[0]!.consumeMData.isConstOf `Nat then
        natLitVal? pEnv genFunSet args[1]! fuel unfoldThmMod
      else none

private def areDistinctGroundVals (pEnv : Environment) (genFunSet : Std.HashSet Name)
    (a b : Expr) (unfoldThmMod : Bool := false) : Bool :=
  let a := whnfHead pEnv genFunSet a 64 unfoldThmMod
  let b := whnfHead pEnv genFunSet b 64 unfoldThmMod
  match natLitVal? pEnv genFunSet a 32 unfoldThmMod, natLitVal? pEnv genFunSet b 32 unfoldThmMod with
  | some x, some y => x != y
  | _, _ =>
    match a, b with
    | .lit (.strVal x), .lit (.strVal y) => x != y
    | _, _ =>
      match a.getAppFn.consumeMData, b.getAppFn.consumeMData with
      | .const ca _, .const cb _ =>
        ca != cb && match pEnv.find? ca, pEnv.find? cb with
          | some (.ctorInfo cva), some (.ctorInfo cvb) => cva.induct == cvb.induct
          | _, _ => false
      | _, _ => false

private partial def collectFreeVarIds (binderStack : List Nat) (depth : Nat)
    (e : Expr) (acc : Std.HashSet Nat := {}) : Std.HashSet Nat :=
  match e with
  | .bvar idx =>
    if idx >= depth then
      match binderStack[idx - depth]? with
      | some vid => acc.insert vid
      | none => acc
    else acc
  | .app f a => collectFreeVarIds binderStack depth a (collectFreeVarIds binderStack depth f acc)
  | .lam _ d b _ | .forallE _ d b _ =>
    collectFreeVarIds binderStack (depth + 1) b (collectFreeVarIds binderStack depth d acc)
  | .letE _ t v b _ =>
    let acc := collectFreeVarIds binderStack depth t acc
    let acc := collectFreeVarIds binderStack depth v acc
    collectFreeVarIds binderStack (depth + 1) b acc
  | .mdata _ b | .proj _ _ b => collectFreeVarIds binderStack depth b acc
  | _ => acc

/-- Recognize fresh existential witness patterns (bare var, nested pairs, and single-payload
    `Result.ok` / `Except.ok` / `Option.some` wrappers) so unconstrained `∃ r, fn x = ok r`
    cannot masquerade as a semantic postcondition. -/
private partial def isFreshWitnessPattern (pEnv : Environment) (genFunSet : Std.HashSet Name)
    (binderStack : List Nat) (existVars forbidden : Std.HashSet Nat)
    (e : Expr) (seen : Std.HashSet Nat := {}) (unfoldThmMod : Bool := false) :
    Option (Std.HashSet Nat) :=
  let e := whnfHead pEnv genFunSet e 64 unfoldThmMod
  match e with
  | .bvar idx =>
    match binderStack[idx]? with
    | some v =>
      if existVars.contains v && !forbidden.contains v && !seen.contains v then
        some (seen.insert v)
      else none
    | none => none
  | _ =>
    let fn := e.getAppFn.consumeMData
    let args := e.getAppArgs
    if (fn.isConstOf `Prod.mk || fn.isConstOf `PProd.mk || fn.isConstOf `MProd.mk) &&
       args.size == 4 then
      match isFreshWitnessPattern pEnv genFunSet binderStack existVars forbidden args[2]! seen unfoldThmMod with
      | some seen1 =>
        isFreshWitnessPattern pEnv genFunSet binderStack existVars forbidden args[3]! seen1 unfoldThmMod
      | none => none
    else if !unfoldThmMod && (fn.isConstOf `Except.ok || fn.isConstOf `core.result.Result.Ok) && args.size == 3 then
      isFreshWitnessPattern pEnv genFunSet binderStack existVars forbidden args[2]! seen unfoldThmMod
    else if !unfoldThmMod && (fn.isConstOf `Aeneas.Std.Result.ok || fn.isConstOf `Option.some) && args.size == 2 then
      isFreshWitnessPattern pEnv genFunSet binderStack existVars forbidden args[1]! seen unfoldThmMod
    else none

private def isUnconstrainedWitnessEq (pEnv : Environment) (genFunSet : Std.HashSet Name)
    (binderStack : List Nat) (existVars otherAtomVars : Std.HashSet Nat) (e : Expr)
    (unfoldThmMod : Bool := false) : Bool :=
  let (_, fn, args) := whnfApp pEnv genFunSet e unfoldThmMod
  let pair? :=
    if fn.isConstOf `Eq && args.size == 3 then some (args[1]!, args[2]!)
    else if fn.isConstOf `HEq && args.size == 4 then some (args[1]!, args[3]!)
    else none
  match pair? with
  | none => false
  | some (lhs, rhs) =>
    let forbidL := (collectFreeVarIds binderStack 0 rhs).fold (init := otherAtomVars)
      fun s v => s.insert v
    let forbidR := (collectFreeVarIds binderStack 0 lhs).fold (init := otherAtomVars)
      fun s v => s.insert v
    (isFreshWitnessPattern pEnv genFunSet binderStack existVars forbidL lhs {} unfoldThmMod).isSome ||
    (isFreshWitnessPattern pEnv genFunSet binderStack existVars forbidR rhs {} unfoldThmMod).isSome

private structure ConjAtom where
  expr        : Expr
  binderStack : List Nat
  vars        : Std.HashSet Nat
  hyps        : Array Expr := #[]
  deriving Inhabited

private partial def peelForalls (pEnv : Environment) (genFunSet : Std.HashSet Name)
    (e : Expr) (hyps : Array (Expr × Nat) := #[])
    (binderStack : List Nat := []) (nextId : Nat := 0) (unfoldThmMod : Bool := false) :
    Array Expr × Expr × List Nat × Nat :=
  let e := whnfHead pEnv genFunSet e 64 unfoldThmMod
  match e with
  | .forallE _ d b _ =>
    peelForalls pEnv genFunSet b (hyps.push (d, nextId)) (nextId :: binderStack) (nextId + 1) unfoldThmMod
  | _ =>
    let normHyps := hyps.map fun (d, depth) => d.liftLooseBVars 0 (nextId - depth)
    (normHyps, e, binderStack, nextId)

private partial def isFalseConcl (pEnv : Environment) (genFunSet : Std.HashSet Name)
    (e : Expr) (fuel : Nat := 64) (unfoldThmMod : Bool := false) : Bool :=
  match fuel with
  | 0 => false
  | fuel + 1 =>
    let (_, fn, args) := whnfApp pEnv genFunSet e unfoldThmMod
    fn.isConstOf `False || fn.isConstOf `Empty || fn.isConstOf `PEmpty ||
    (fn.isConstOf `And && args.size == 2 &&
      (isFalseConcl pEnv genFunSet args[0]! fuel unfoldThmMod ||
       isFalseConcl pEnv genFunSet args[1]! fuel unfoldThmMod)) ||
    (fn.isConstOf `Exists && args.size == 2 &&
      isFalseConcl pEnv genFunSet (extractPredBody pEnv genFunSet args[1]! unfoldThmMod) fuel unfoldThmMod)

private def isEqPair (pEnv : Environment) (genFunSet : Std.HashSet Name)
    (e : Expr) (unfoldThmMod : Bool) : Option (Expr × Expr) :=
  let (_, fn, args) := whnfApp pEnv genFunSet e unfoldThmMod
  if fn.isConstOf `Eq && args.size == 3 then
    some (whnfHead pEnv genFunSet args[1]! 64 unfoldThmMod,
          whnfHead pEnv genFunSet args[2]! 64 unfoldThmMod)
  else none

private def isNePair (pEnv : Environment) (genFunSet : Std.HashSet Name)
    (e : Expr) (unfoldThmMod : Bool) : Option (Expr × Expr) :=
  let (_, fn, args) := whnfApp pEnv genFunSet e unfoldThmMod
  if fn.isConstOf `Ne && args.size == 3 then
    some (whnfHead pEnv genFunSet args[1]! 64 unfoldThmMod,
          whnfHead pEnv genFunSet args[2]! 64 unfoldThmMod)
  else if fn.isConstOf `Not && args.size == 1 then
    isEqPair pEnv genFunSet args[0]! unfoldThmMod
  else none

private def sameUnorderedPair (a1 b1 a2 b2 : Expr) : Bool :=
  (exprEqvNoMData a1 a2 && exprEqvNoMData b1 b2) ||
  (exprEqvNoMData a1 b2 && exprEqvNoMData b1 a2)

/-- Detect excluded-middle / complementary disjunctions (`P ∨ ¬ P`, `¬ P ∨ P`, `a = b ∨ a ≠ b`,
    `b = true ∨ b = false`). -/
private def isComplementaryOr (pEnv : Environment) (genFunSet : Std.HashSet Name)
    (lhs rhs : Expr) (unfoldThmMod : Bool := false) : Bool :=
  let (a, afn, aargs) := whnfApp pEnv genFunSet lhs unfoldThmMod
  let (b, bfn, bargs) := whnfApp pEnv genFunSet rhs unfoldThmMod
  (afn.isConstOf `Not && aargs.size == 1 &&
    exprEqvNoMData (whnfHead pEnv genFunSet aargs[0]! 64 unfoldThmMod) b) ||
  (bfn.isConstOf `Not && bargs.size == 1 &&
    exprEqvNoMData a (whnfHead pEnv genFunSet bargs[0]! 64 unfoldThmMod)) ||
  (match isEqPair pEnv genFunSet a unfoldThmMod, isNePair pEnv genFunSet b unfoldThmMod with
   | some (x1, y1), some (x2, y2) => sameUnorderedPair x1 y1 x2 y2
   | _, _ => false) ||
  (match isNePair pEnv genFunSet a unfoldThmMod, isEqPair pEnv genFunSet b unfoldThmMod with
   | some (x1, y1), some (x2, y2) => sameUnorderedPair x1 y1 x2 y2
   | _, _ => false) ||
  (match isEqPair pEnv genFunSet a unfoldThmMod, isEqPair pEnv genFunSet b unfoldThmMod with
   | some (x1, y1), some (x2, y2) =>
     let boolSplit (v1 t1 v2 t2 : Expr) : Bool :=
       exprEqvNoMData v1 v2 &&
       ((t1.isConstOf `Bool.true && t2.isConstOf `Bool.false) ||
        (t1.isConstOf `Bool.false && t2.isConstOf `Bool.true))
     boolSplit x1 y1 x2 y2 || boolSplit x1 y1 y2 x2 ||
     boolSplit y1 x1 x2 y2 || boolSplit y1 x1 y2 x2
   | _, _ => false)

private partial def peelWpPostBody (pEnv : Environment) (genFunSet : Std.HashSet Name)
    (e : Expr) (arity : Nat) (fuel : Nat := 32) (unfoldThmMod : Bool := false) : Expr × Nat :=
  match fuel, arity with
  | 0, _ => (e, 0)
  | _, 0 => (e, 0)
  | fuel + 1, k + 1 =>
    let (p, fn, args) := whnfApp pEnv genFunSet e unfoldThmMod
    if (fn.isConstOf `Aeneas.Std.WP.uncurry' && (args.size == 3 || args.size == 4)) ||
       (fn.isConstOf `Function.uncurry && args.size == 4) then
      peelWpPostBody pEnv genFunSet args[args.size - 1]! (k + 2) fuel unfoldThmMod
    else
      match p with
      | .lam _ _ b _ =>
        let (body, depth) := peelWpPostBody pEnv genFunSet b k fuel unfoldThmMod
        (body, depth + 1)
      | _ =>
        let step := whnfHead pEnv genFunSet (Expr.app (p.liftLooseBVars 0 1) (.bvar 0)) 64 unfoldThmMod
        let (body, depth) := peelWpPostBody pEnv genFunSet step k fuel unfoldThmMod
        (body, depth + 1)

mutual
  private partial def matchForallHypBody (pEnv : Environment) (genFunSet : Std.HashSet Name)
      (hyps : Array Expr) (k : Nat) (guards : Array Expr) (hBody atom : Expr)
      (fuel : Nat := 8) (unfoldThmMod : Bool := false) : Bool :=
    match fuel with
    | 0 => false
    | fuel + 1 =>
      let (a, afn, aargs) := whnfApp pEnv genFunSet atom unfoldThmMod
      let (h, hfn, hargs) := whnfApp pEnv genFunSet hBody unfoldThmMod
      if h.isBVar then false
      else if hfn.isConstOf `And && hargs.size == 2 then
        matchForallHypBody pEnv genFunSet hyps k guards hargs[0]! a fuel unfoldThmMod ||
        matchForallHypBody pEnv genFunSet hyps k guards hargs[1]! a fuel unfoldThmMod
      else if h.isForall then
        let (k', guards', hBody') := peelForallHyp pEnv genFunSet h k guards 64 unfoldThmMod
        matchForallHypBody pEnv genFunSet hyps k' guards' hBody' a fuel unfoldThmMod
      else
        let guardsOk (env? : Option (Array (Option Expr))) : Bool :=
          match env? with
          | none => false
          | some env =>
            guards.all fun g =>
              match substForallEnv k 0 env g with
              | some g' => isTrivialConcl pEnv genFunSet hyps g' fuel unfoldThmMod
              | none => false
        let init := Array.replicate k (none : Option Expr)
        if afn.isConstOf `Eq && aargs.size == 3 && hfn.isConstOf `Eq && hargs.size == 3 then
          let hl := whnfHead pEnv genFunSet hargs[1]! 64 unfoldThmMod
          let hr := whnfHead pEnv genFunSet hargs[2]! 64 unfoldThmMod
          if isPatVar k hl && isPatVar k hr then false
          else
            let al := whnfHead pEnv genFunSet aargs[1]! 64 unfoldThmMod
            let ar := whnfHead pEnv genFunSet aargs[2]! 64 unfoldThmMod
            guardsOk ((matchForallPattern k 0 hl al init).bind (matchForallPattern k 0 hr ar)) ||
            guardsOk ((matchForallPattern k 0 hl ar init).bind (matchForallPattern k 0 hr al))
        else if afn.isConstOf `HEq && aargs.size == 4 && hfn.isConstOf `HEq && hargs.size == 4 then
          let hl := whnfHead pEnv genFunSet hargs[1]! 64 unfoldThmMod
          let hr := whnfHead pEnv genFunSet hargs[3]! 64 unfoldThmMod
          if isPatVar k hl && isPatVar k hr then false
          else
            let al := whnfHead pEnv genFunSet aargs[1]! 64 unfoldThmMod
            let ar := whnfHead pEnv genFunSet aargs[3]! 64 unfoldThmMod
            guardsOk ((matchForallPattern k 0 hl al init).bind (matchForallPattern k 0 hr ar)) ||
            guardsOk ((matchForallPattern k 0 hl ar init).bind (matchForallPattern k 0 hr al))
        else if afn.isConstOf `Iff && aargs.size == 2 && hfn.isConstOf `Iff && hargs.size == 2 then
          let hl := whnfHead pEnv genFunSet hargs[0]! 64 unfoldThmMod
          let hr := whnfHead pEnv genFunSet hargs[1]! 64 unfoldThmMod
          if isPatVar k hl && isPatVar k hr then false
          else
            let al := whnfHead pEnv genFunSet aargs[0]! 64 unfoldThmMod
            let ar := whnfHead pEnv genFunSet aargs[1]! 64 unfoldThmMod
            guardsOk ((matchForallPattern k 0 hl al init).bind (matchForallPattern k 0 hr ar)) ||
            guardsOk ((matchForallPattern k 0 hl ar init).bind (matchForallPattern k 0 hr al))
        else guardsOk (matchForallPattern k 0 h a init)

  private partial def exprMatchesHyp (pEnv : Environment) (genFunSet : Std.HashSet Name)
      (hyps : Array Expr) (atom hyp : Expr) (fuel : Nat := 16)
      (unfoldThmMod : Bool := false) : Bool :=
    match fuel with
    | 0 => false
    | fuel + 1 =>
      let (a, afn, aargs) := whnfApp pEnv genFunSet atom unfoldThmMod
      let (h, hfn, hargs) := whnfApp pEnv genFunSet hyp unfoldThmMod
      if exprEqvNoMData a h then true
      else if afn.isConstOf `And && aargs.size == 2 then
        exprMatchesHyp pEnv genFunSet hyps aargs[0]! h fuel unfoldThmMod &&
        exprMatchesHyp pEnv genFunSet hyps aargs[1]! h fuel unfoldThmMod
      else if hfn.isConstOf `And && hargs.size == 2 then
        exprMatchesHyp pEnv genFunSet hyps a hargs[0]! fuel unfoldThmMod ||
        exprMatchesHyp pEnv genFunSet hyps a hargs[1]! fuel unfoldThmMod
      else if h.isForall then
        let (k, guards, hBody) := peelForallHyp pEnv genFunSet h 0 #[] 64 unfoldThmMod
        if k == 0 then
          !guards.isEmpty &&
          guards.all (fun g => isTrivialConcl pEnv genFunSet hyps g fuel unfoldThmMod) &&
          exprMatchesHyp pEnv genFunSet hyps a hBody fuel unfoldThmMod
        else
          matchForallHypBody pEnv genFunSet hyps k guards hBody a fuel unfoldThmMod
      else if afn.isConstOf `Eq && aargs.size == 3 && hfn.isConstOf `Eq && hargs.size == 3 then
        let al := whnfHead pEnv genFunSet aargs[1]! 64 unfoldThmMod
        let ar := whnfHead pEnv genFunSet aargs[2]! 64 unfoldThmMod
        let hl := whnfHead pEnv genFunSet hargs[1]! 64 unfoldThmMod
        let hr := whnfHead pEnv genFunSet hargs[2]! 64 unfoldThmMod
        (exprEqvNoMData al hl && exprEqvNoMData ar hr) ||
        (exprEqvNoMData al hr && exprEqvNoMData ar hl)
      else if afn.isConstOf `HEq && aargs.size == 4 && hfn.isConstOf `HEq && hargs.size == 4 then
        let al := whnfHead pEnv genFunSet aargs[1]! 64 unfoldThmMod
        let ar := whnfHead pEnv genFunSet aargs[3]! 64 unfoldThmMod
        let hl := whnfHead pEnv genFunSet hargs[1]! 64 unfoldThmMod
        let hr := whnfHead pEnv genFunSet hargs[3]! 64 unfoldThmMod
        (exprEqvNoMData al hl && exprEqvNoMData ar hr) ||
        (exprEqvNoMData al hr && exprEqvNoMData ar hl)
      else if afn.isConstOf `Iff && aargs.size == 2 && hfn.isConstOf `Iff && hargs.size == 2 then
        let al := whnfHead pEnv genFunSet aargs[0]! 64 unfoldThmMod
        let ar := whnfHead pEnv genFunSet aargs[1]! 64 unfoldThmMod
        let hl := whnfHead pEnv genFunSet hargs[0]! 64 unfoldThmMod
        let hr := whnfHead pEnv genFunSet hargs[1]! 64 unfoldThmMod
        (exprEqvNoMData al hl && exprEqvNoMData ar hr) ||
        (exprEqvNoMData al hr && exprEqvNoMData ar hl)
      else if afn.isConstOf `Exists && aargs.size == 2 && hfn.isConstOf `Exists && hargs.size == 2 then
        exprMatchesHyp pEnv genFunSet (liftHyps hyps 1)
          (extractPredBody pEnv genFunSet aargs[1]! unfoldThmMod)
          (extractPredBody pEnv genFunSet hargs[1]! unfoldThmMod) fuel unfoldThmMod
      else if ((afn.isConstOf `Aeneas.Std.WP.spec && hfn.isConstOf `Aeneas.Std.WP.spec) ||
               (afn.isConstOf `Aeneas.Std.WP.dspec && hfn.isConstOf `Aeneas.Std.WP.dspec)) &&
              aargs.size >= 3 && hargs.size >= 3 then
        exprEqvNoMData (whnfHead pEnv genFunSet aargs[aargs.size - 2]! 64 unfoldThmMod)
          (whnfHead pEnv genFunSet hargs[hargs.size - 2]! 64 unfoldThmMod) &&
        exprMatchesHyp pEnv genFunSet (liftHyps hyps 1)
          (extractPredBody pEnv genFunSet aargs[aargs.size - 1]! unfoldThmMod)
          (extractPredBody pEnv genFunSet hargs[hargs.size - 1]! unfoldThmMod) fuel unfoldThmMod
      else false

  private partial def matchesAnyHyp (pEnv : Environment) (genFunSet : Std.HashSet Name)
      (hyps : Array Expr) (e : Expr) (fuel : Nat := 16) (unfoldThmMod : Bool := false) : Bool :=
    if hyps.isEmpty then false
    else match fuel with
      | 0 => false
      | fuel + 1 =>
        let (e, fn, args) := whnfApp pEnv genFunSet e unfoldThmMod
        if fn.isConstOf `And && args.size == 2 then
          matchesAnyHyp pEnv genFunSet hyps args[0]! fuel unfoldThmMod &&
          matchesAnyHyp pEnv genFunSet hyps args[1]! fuel unfoldThmMod
        else
          hyps.any fun h => exprMatchesHyp pEnv genFunSet hyps e h fuel unfoldThmMod

  private partial def collectConjAtoms (pEnv : Environment) (genFunSet : Std.HashSet Name)
      (binderStack : List Nat) (nextId : Nat) (existVars : Std.HashSet Nat)
      (hyps : Array Expr) (e : Expr) (acc : Array ConjAtom := #[]) (fuel : Nat := 512)
      (unfoldThmMod : Bool := false) : Array ConjAtom × Nat × Std.HashSet Nat :=
    match fuel with
    | 0 =>
      (acc.push { expr := e, binderStack, vars := collectFreeVarIds binderStack 0 e, hyps },
       nextId, existVars)
    | fuel + 1 =>
      let (e, fn, args) := whnfApp pEnv genFunSet e unfoldThmMod
      if fn.isConstOf `And && args.size == 2 then
        let (acc1, id1, ev1) :=
          collectConjAtoms pEnv genFunSet binderStack nextId existVars hyps args[0]! acc fuel unfoldThmMod
        collectConjAtoms pEnv genFunSet binderStack id1 ev1 hyps args[1]! acc1 fuel unfoldThmMod
      else if fn.isConstOf `Exists && args.size == 2 then
        let body := extractPredBody pEnv genFunSet args[1]! unfoldThmMod
        collectConjAtoms pEnv genFunSet (nextId :: binderStack) (nextId + 1)
          (existVars.insert nextId) (liftHyps hyps 1) body acc fuel unfoldThmMod
      else if fn.isConstOf `Or && args.size == 2 then
        if isFalseConcl pEnv genFunSet args[0]! 64 unfoldThmMod then
          collectConjAtoms pEnv genFunSet binderStack nextId existVars hyps args[1]! acc fuel unfoldThmMod
        else if isFalseConcl pEnv genFunSet args[1]! 64 unfoldThmMod then
          collectConjAtoms pEnv genFunSet binderStack nextId existVars hyps args[0]! acc fuel unfoldThmMod
        else
          (acc.push { expr := e, binderStack, vars := collectFreeVarIds binderStack 0 e, hyps },
           nextId, existVars)
      else if e.isForall then
        match e with
        | .forallE _ d b _ =>
          if isTrivialConcl pEnv genFunSet hyps d fuel unfoldThmMod then
            let nextHyps := flattenAndHyps pEnv genFunSet (d.liftLooseBVars 0 1) (liftHyps hyps 1) unfoldThmMod
            collectConjAtoms pEnv genFunSet (nextId :: binderStack) (nextId + 1)
              existVars nextHyps b acc fuel unfoldThmMod
          else
            (acc.push { expr := e, binderStack, vars := collectFreeVarIds binderStack 0 e, hyps },
             nextId, existVars)
        | _ =>
          (acc.push { expr := e, binderStack, vars := collectFreeVarIds binderStack 0 e, hyps },
           nextId, existVars)
      else
        (acc.push { expr := e, binderStack, vars := collectFreeVarIds binderStack 0 e, hyps },
         nextId, existVars)

  private partial def isAbsurdHyp (pEnv : Environment) (genFunSet : Std.HashSet Name)
      (h : Expr) (fuel : Nat := 64) (unfoldThmMod : Bool := false) : Bool :=
    match fuel with
    | 0 => false
    | fuel + 1 =>
      let (_, fn, args) := whnfApp pEnv genFunSet h unfoldThmMod
      if fn.isConstOf `False || fn.isConstOf `Empty || fn.isConstOf `PEmpty then true
      else if fn.isConstOf `Not && args.size == 1 then
        isTrivialConcl pEnv genFunSet #[] args[0]! fuel unfoldThmMod
      else if fn.isConstOf `Ne && args.size == 3 then
        exprEqvNoMData (whnfHead pEnv genFunSet args[1]! 64 unfoldThmMod)
          (whnfHead pEnv genFunSet args[2]! 64 unfoldThmMod)
      else if fn.isConstOf `Eq && args.size == 3 then
        areDistinctGroundVals pEnv genFunSet args[1]! args[2]! unfoldThmMod
      else if fn.isConstOf `HEq && args.size == 4 then
        exprEqvNoMData (whnfHead pEnv genFunSet args[0]! 64 unfoldThmMod)
          (whnfHead pEnv genFunSet args[2]! 64 unfoldThmMod) &&
        areDistinctGroundVals pEnv genFunSet args[1]! args[3]! unfoldThmMod
      else if fn.isConstOf `Nat.lt && args.size == 2 then
        match natLitVal? pEnv genFunSet args[0]! 32 unfoldThmMod,
              natLitVal? pEnv genFunSet args[1]! 32 unfoldThmMod with
        | some x, some y => x >= y
        | _, _ => false
      else if fn.isConstOf `LT.lt && args.size == 4 && args[0]!.consumeMData.isConstOf `Nat then
        match natLitVal? pEnv genFunSet args[2]! 32 unfoldThmMod,
              natLitVal? pEnv genFunSet args[3]! 32 unfoldThmMod with
        | some x, some y => x >= y
        | _, _ => false
      else if fn.isConstOf `Nat.le && args.size == 2 then
        match natLitVal? pEnv genFunSet args[0]! 32 unfoldThmMod,
              natLitVal? pEnv genFunSet args[1]! 32 unfoldThmMod with
        | some x, some y => x > y
        | _, _ => false
      else if fn.isConstOf `LE.le && args.size == 4 && args[0]!.consumeMData.isConstOf `Nat then
        match natLitVal? pEnv genFunSet args[2]! 32 unfoldThmMod,
              natLitVal? pEnv genFunSet args[3]! 32 unfoldThmMod with
        | some x, some y => x > y
        | _, _ => false
      else false

  /-- Reject tautologies (`True`, 0-field `Prop` wrappers, `Nonempty`, `Subtype` with trivial pred,
      `¬ False`, `0 ≠ 1`, `P ∨ ¬ P`, `x = x`, `HEq x x`, `P ↔ P`, `False ↔ _`, ground Nat inequalities,
      `ite`/`cond` with trivial branches, unconstrained `∃ r, fn x = r` / `∃ r, fn x = ok r`,
      trivial `WP.spec`/`WP.dspec`) and hypothesis-restated conclusions. -/
  private partial def isTrivialConcl (pEnv : Environment) (genFunSet : Std.HashSet Name)
      (hyps : Array Expr) (e : Expr) (fuel : Nat := 512) (unfoldThmMod : Bool := false) : Bool :=
    match fuel with
    | 0 => false
    | fuel + 1 =>
      let (e, fn, args) := whnfApp pEnv genFunSet e unfoldThmMod
      if matchesAnyHyp pEnv genFunSet hyps e (min fuel 16) unfoldThmMod then true
      else if fn.isConstOf `True then true
      else if (match fn with | .const c _ => isTrivialPropInductive pEnv c | _ => false) then true
      else if fn.isConstOf `Nonempty && args.size == 1 then
        let (_, tfn, targs) := whnfApp pEnv genFunSet args[0]! unfoldThmMod
        if (tfn.isConstOf `Subtype || tfn.isConstOf `PSigma || tfn.isConstOf `Sigma) &&
           targs.size == 2 then
          isTrivialConcl pEnv genFunSet (liftHyps hyps 1)
            (extractPredBody pEnv genFunSet targs[1]! unfoldThmMod) fuel unfoldThmMod
        else if tfn.isConstOf `PLift && targs.size == 1 then
          isTrivialConcl pEnv genFunSet hyps targs[0]! fuel unfoldThmMod
        else true
      else if fn.isConstOf `Subtype && args.size == 2 then
        isTrivialConcl pEnv genFunSet (liftHyps hyps 1)
          (extractPredBody pEnv genFunSet args[1]! unfoldThmMod) fuel unfoldThmMod
      else if fn.isConstOf `Not && args.size == 1 then
        isFalseConcl pEnv genFunSet args[0]! (min fuel 64) unfoldThmMod ||
        isAbsurdHyp pEnv genFunSet args[0]! (min fuel 64) unfoldThmMod
      else if fn.isConstOf `Ne && args.size == 3 then
        areDistinctGroundVals pEnv genFunSet args[1]! args[2]! unfoldThmMod
      else if fn.isConstOf `Eq && args.size == 3 then
        let a := whnfHead pEnv genFunSet args[1]! 64 unfoldThmMod
        let b := whnfHead pEnv genFunSet args[2]! 64 unfoldThmMod
        if exprEqvNoMData a b then true
        else
          let checkBoolTrueEq (lhs rhs : Expr) : Bool :=
            if rhs.isConstOf `Bool.true then
              let (_, lfn, largs) := whnfApp pEnv genFunSet lhs unfoldThmMod
              (lfn.isConstOf `BEq.beq && largs.size == 4 &&
                exprEqvNoMData (whnfHead pEnv genFunSet largs[2]! 64 unfoldThmMod)
                  (whnfHead pEnv genFunSet largs[3]! 64 unfoldThmMod)) ||
              (lfn.isConstOf `Decidable.decide && largs.size == 2 &&
                isTrivialConcl pEnv genFunSet hyps largs[0]! fuel unfoldThmMod)
            else false
          checkBoolTrueEq a b || checkBoolTrueEq b a
      else if fn.isConstOf `HEq && args.size == 4 then
        exprEqvNoMData (whnfHead pEnv genFunSet args[1]! 64 unfoldThmMod)
          (whnfHead pEnv genFunSet args[3]! 64 unfoldThmMod)
      else if fn.isConstOf `Nat.le && args.size == 2 then
        let a := whnfHead pEnv genFunSet args[0]! 64 unfoldThmMod
        let b := whnfHead pEnv genFunSet args[1]! 64 unfoldThmMod
        exprEqvNoMData a b ||
        match natLitVal? pEnv genFunSet a 32 unfoldThmMod,
              natLitVal? pEnv genFunSet b 32 unfoldThmMod with
        | some x, some y => x <= y
        | _, _ => false
      else if fn.isConstOf `Nat.lt && args.size == 2 then
        match natLitVal? pEnv genFunSet args[0]! 32 unfoldThmMod,
              natLitVal? pEnv genFunSet args[1]! 32 unfoldThmMod with
        | some x, some y => x < y
        | _, _ => false
      else if (fn.isConstOf `LE.le || fn.isConstOf `GE.ge) && args.size == 4 &&
          args[0]!.consumeMData.isConstOf `Nat then
        let a := whnfHead pEnv genFunSet args[2]! 64 unfoldThmMod
        let b := whnfHead pEnv genFunSet args[3]! 64 unfoldThmMod
        exprEqvNoMData a b ||
        match natLitVal? pEnv genFunSet a 32 unfoldThmMod,
              natLitVal? pEnv genFunSet b 32 unfoldThmMod with
        | some x, some y => if fn.isConstOf `LE.le then x <= y else x >= y
        | _, _ => false
      else if (fn.isConstOf `LT.lt || fn.isConstOf `GT.gt) && args.size == 4 &&
          args[0]!.consumeMData.isConstOf `Nat then
        match natLitVal? pEnv genFunSet args[2]! 32 unfoldThmMod,
              natLitVal? pEnv genFunSet args[3]! 32 unfoldThmMod with
        | some x, some y => if fn.isConstOf `LT.lt then x < y else x > y
        | _, _ => false
      else if fn.isConstOf `ite && args.size == 5 then
        isTrivialConcl pEnv genFunSet hyps args[3]! fuel unfoldThmMod &&
        isTrivialConcl pEnv genFunSet hyps args[4]! fuel unfoldThmMod
      else if fn.isConstOf `dite && args.size == 5 then
        isTrivialConcl pEnv genFunSet (liftHyps hyps 1)
          (extractPredBody pEnv genFunSet args[3]! unfoldThmMod) fuel unfoldThmMod &&
        isTrivialConcl pEnv genFunSet (liftHyps hyps 1)
          (extractPredBody pEnv genFunSet args[4]! unfoldThmMod) fuel unfoldThmMod
      else if fn.isConstOf `cond && args.size == 4 then
        isTrivialConcl pEnv genFunSet hyps args[2]! fuel unfoldThmMod &&
        isTrivialConcl pEnv genFunSet hyps args[3]! fuel unfoldThmMod
      else if fn.isConstOf `Iff && args.size == 2 then
        let a := whnfHead pEnv genFunSet args[0]! 64 unfoldThmMod
        let b := whnfHead pEnv genFunSet args[1]! 64 unfoldThmMod
        exprEqvNoMData a b || isFalseConcl pEnv genFunSet a 64 unfoldThmMod ||
        isFalseConcl pEnv genFunSet b 64 unfoldThmMod ||
        (isTrivialConcl pEnv genFunSet hyps a fuel unfoldThmMod &&
         isTrivialConcl pEnv genFunSet hyps b fuel unfoldThmMod)
      else if fn.isConstOf `Or && args.size == 2 then
        isTrivialConcl pEnv genFunSet hyps args[0]! fuel unfoldThmMod ||
        isTrivialConcl pEnv genFunSet hyps args[1]! fuel unfoldThmMod ||
        isComplementaryOr pEnv genFunSet args[0]! args[1]! unfoldThmMod
      else if fn.isConstOf `And && args.size == 2 then
        isTrivialConcl pEnv genFunSet hyps args[0]! fuel unfoldThmMod &&
        isTrivialConcl pEnv genFunSet hyps args[1]! fuel unfoldThmMod
      else if fn.isConstOf `Exists && args.size == 2 then
        let (atoms, _, existVars) :=
          collectConjAtoms pEnv genFunSet [] 0 {} hyps e #[] fuel unfoldThmMod
        if atoms.any (fun a => exprEqvNoMData a.expr e) then false
        else
          let active := eliminateVacuousExistAtoms pEnv genFunSet atoms existVars fuel unfoldThmMod
          !atoms.isEmpty && !(active.any id)
      else if (fn.isConstOf `Aeneas.Std.WP.spec || fn.isConstOf `Aeneas.Std.WP.dspec) &&
              args.size >= 3 then
        let (body, depth) := peelWpPostBody pEnv genFunSet args[args.size - 1]! 1 32 unfoldThmMod
        isTrivialConcl pEnv genFunSet (liftHyps hyps depth) body fuel unfoldThmMod
      else if e.isForall then
        match e with
        | .forallE _ d b _ =>
          let nextHyps := flattenAndHyps pEnv genFunSet (d.liftLooseBVars 0 1) (liftHyps hyps 1) unfoldThmMod
          isAbsurdHyp pEnv genFunSet d (min fuel 64) unfoldThmMod ||
          isTrivialConcl pEnv genFunSet nextHyps b fuel unfoldThmMod
        | _ => false
      else false

  private partial def eliminateVacuousExistAtoms (pEnv : Environment)
      (genFunSet : Std.HashSet Name) (atoms : Array ConjAtom)
      (existVars : Std.HashSet Nat) (fuel : Nat := 512) (unfoldThmMod : Bool := false) :
      Array Bool := Id.run do
    let mut active : Array Bool := atoms.map fun a =>
      !matchesAnyHyp pEnv genFunSet a.hyps a.expr (min fuel 16) unfoldThmMod &&
      !isTrivialConcl pEnv genFunSet a.hyps a.expr fuel unfoldThmMod
    if existVars.isEmpty then return active
    let mut changed := true
    while changed do
      changed := false
      for i in [:atoms.size] do
        if active[i]! then
          let mut otherVars : Std.HashSet Nat := {}
          for j in [:atoms.size] do
            if j != i && active[j]! then
              otherVars := atoms[j]!.vars.fold (init := otherVars) fun s v => s.insert v
          if isUnconstrainedWitnessEq pEnv genFunSet atoms[i]!.binderStack
              existVars otherVars atoms[i]!.expr unfoldThmMod then
            active := active.set! i false
            changed := true
    return active
end

private def hasContradictoryHyps (pEnv : Environment) (genFunSet : Std.HashSet Name)
    (flat : Array Expr) (unfoldThmMod : Bool := false) : Bool := Id.run do
  if flat.any (isAbsurdHyp pEnv genFunSet · 64 unfoldThmMod) then return true
  let cap := min flat.size 64
  for i in [:cap] do
    let hi := flat[i]!
    let fni := hi.getAppFn
    let argsi := hi.getAppArgs
    for j in [i + 1 : cap] do
      let hj := flat[j]!
      let fnj := hj.getAppFn
      let argsj := hj.getAppArgs
      if fni.isConstOf `Not && argsi.size == 1 &&
         exprEqvNoMData (whnfHead pEnv genFunSet argsi[0]! 64 unfoldThmMod) hj then return true
      if fnj.isConstOf `Not && argsj.size == 1 &&
         exprEqvNoMData (whnfHead pEnv genFunSet argsj[0]! 64 unfoldThmMod) hi then return true
      if fni.isConstOf `Eq && argsi.size == 3 && fnj.isConstOf `Eq && argsj.size == 3 then
        let a1 := whnfHead pEnv genFunSet argsi[1]! 64 unfoldThmMod
        let b1 := whnfHead pEnv genFunSet argsi[2]! 64 unfoldThmMod
        let a2 := whnfHead pEnv genFunSet argsj[1]! 64 unfoldThmMod
        let b2 := whnfHead pEnv genFunSet argsj[2]! 64 unfoldThmMod
        if (exprEqvNoMData a1 a2 && areDistinctGroundVals pEnv genFunSet b1 b2 unfoldThmMod) ||
           (exprEqvNoMData a1 b2 && areDistinctGroundVals pEnv genFunSet b1 a2 unfoldThmMod) ||
           (exprEqvNoMData b1 a2 && areDistinctGroundVals pEnv genFunSet a1 b2 unfoldThmMod) ||
           (exprEqvNoMData b1 b2 && areDistinctGroundVals pEnv genFunSet a1 a2 unfoldThmMod) then
          return true
  return false

private partial def isProjectedBVar (e : Expr) : Bool :=
  match e.consumeMData with
  | .bvar _ => true
  | .proj _ _ s => isProjectedBVar s
  | other =>
    let fn := other.getAppFn.consumeMData
    let args := other.getAppArgs
    if (fn.isConstOf `And.left || fn.isConstOf `And.right ||
        fn.isConstOf `PProd.fst || fn.isConstOf `PProd.snd ||
        fn.isConstOf `Prod.fst || fn.isConstOf `Prod.snd) && args.size >= 3 then
      isProjectedBVar args[args.size - 1]!
    else false

private partial def isProjectedHypProofBody (pEnv : Environment) (genFunSet : Std.HashSet Name)
    (e : Expr) (unfoldThmMod : Bool := false) : Bool :=
  let e := whnfHead pEnv genFunSet e 64 unfoldThmMod
  match e with
  | .lam _ _ b _ => isProjectedHypProofBody pEnv genFunSet b unfoldThmMod
  | _ => isProjectedBVar e

private partial def isTrivialProofBody (pEnv : Environment) (genFunSet : Std.HashSet Name)
    (e : Expr) (unfoldThmMod : Bool := false) : Bool :=
  let e := whnfHead pEnv genFunSet e 64 unfoldThmMod
  match e with
  | .lam _ _ b _ => isTrivialProofBody pEnv genFunSet b unfoldThmMod
  | _ =>
    match e.getAppFn.consumeMData with
    | .const c _ =>
      if c == `True.intro then true
      else match pEnv.find? c with
        | some (.ctorInfo cv) => cv.numFields == 0 && isTrivialPropInductive pEnv cv.induct
        | _ => false
    | _ => false

private def trivialConclReason (pEnv : Environment) (genFunSet : Std.HashSet Name)
    (hyps : Array Expr) (e : Expr) (unfoldThmMod : Bool := false) : String :=
  if matchesAnyHyp pEnv genFunSet hyps e 16 unfoldThmMod then
    "circular conclusion restated from hypothesis"
  else
    let (_, fn, args) := whnfApp pEnv genFunSet e unfoldThmMod
    if fn.isConstOf `True then "tautological True conclusion"
    else if (match fn with | .const c _ => isTrivialPropInductive pEnv c | _ => false) then
      "tautological 0-field Prop conclusion"
    else if fn.isConstOf `Nonempty || fn.isConstOf `Subtype then
      "tautological Nonempty/Subtype conclusion"
    else if fn.isConstOf `Not || fn.isConstOf `Ne then
      "tautological negated-absurdity / ground-inequality conclusion"
    else if fn.isConstOf `Eq && args.size == 3 then "reflexive or trivial Eq tautology"
    else if fn.isConstOf `HEq && args.size == 4 then "reflexive HEq tautology"
    else if fn.isConstOf `Iff && args.size == 2 then "trivial or False-equivalence Iff conclusion"
    else if fn.isConstOf `Or && args.size == 2 then
      "tautological, excluded-middle, or hypothesis-restated Or branch"
    else if fn.isConstOf `And && args.size == 2 then "tautological or hypothesis-restated conjuncts"
    else if fn.isConstOf `Exists && args.size == 2 then
      "unconstrained existential witness (e.g. ∃ r, fn x = r or ∃ r, fn x = ok r ∧ True)"
    else if (fn.isConstOf `Aeneas.Std.WP.spec || fn.isConstOf `Aeneas.Std.WP.dspec) &&
            args.size >= 3 then
      "trivial or hypothesis-restated WP.spec/dspec postcondition"
    else "tautological conclusion"

/-- Return true when `root` contains any `Aeneas.Std.WP.spec` / `Aeneas.Std.WP.dspec` application
    whose postcondition reduces to a tautology (`True`, 0-field `Prop`, `Nonempty`, `Subtype`,
    `¬ False`, `P ∨ ¬ P`, `False → ...`, reflexive `Eq`/`HEq`, `ite`/`cond`, unconstrained `Exists`,
    `uncurry'`, `Function.const`, or local alias). Uses a DAG worklist for linear traversal. -/
private def exprHasTrivialWpSpec (pEnv : Environment) (genFunSet : Std.HashSet Name)
    (root : Expr) (unfoldThmMod : Bool := false) : Bool :=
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
          let (body, _) := peelWpPostBody pEnv genFunSet args[args.size - 1]! 1 32 unfoldThmMod
          if isTrivialConcl pEnv genFunSet #[] body 128 unfoldThmMod then
            return true
      match cur with
      | .app f a => stack := stack.push f |>.push a
      | .lam _ d b _ | .forallE _ d b _ => stack := stack.push d |>.push b
      | .letE _ t v b _ => stack := stack.push t |>.push v |>.push b
      | .proj _ _ b | .mdata _ b => stack := stack.push b
      | _ => pure ()
    return false

/-! ### 3. Discard Detection, Plumbing Exclusion & Bridge Atom Graph -/

private def isResultDiscardConst : Name → Bool
  | .str _ seg => ["isOk", "isErr", "isError", "isFail", "toBool", "toOption"].contains seg
  | _ => false

private def isOptionDiscardConst : Name → Bool
  | .str _ seg => seg == "isSome" || seg == "isNone"
  | _ => false

private def isValueBinderConst (c : Name) : Bool :=
  [`Except.ok, `Except.error, `Option.some, `Option.none,
   `Aeneas.Std.Result.ok, `core.result.Result.Ok, `core.result.Result.Err].contains c

private def isFailConst (c : Name) : Bool :=
  c == `Aeneas.Std.Result.fail || c == `Aeneas.Std.Result.div

private def isFailOnlyConjunct (e : Expr) : Bool :=
  let used := e.getUsedConstants
  used.any isFailConst &&
  !used.any fun c => isValueBinderConst c || c == `Aeneas.Std.WP.spec || c == `Aeneas.Std.WP.dspec

private partial def splitConjuncts (pEnv : Environment) (genFunSet : Std.HashSet Name)
    (hyps : Array Expr) (e : Expr) (acc : Array (Expr × Array Expr) := #[])
    (fuel : Nat := 512) : Array (Expr × Array Expr) :=
  match fuel with
  | 0 => acc.push (e, hyps)
  | fuel + 1 =>
    let (e, fn, args) := whnfApp pEnv genFunSet e
    if fn.isConstOf `And && args.size == 2 then
      splitConjuncts pEnv genFunSet hyps args[1]!
        (splitConjuncts pEnv genFunSet hyps args[0]! acc fuel) fuel
    else if fn.isConstOf `Exists && args.size == 2 then
      let body := extractPredBody pEnv genFunSet args[1]!
      splitConjuncts pEnv genFunSet (liftHyps hyps 1) body acc fuel
    else acc.push (e, hyps)

private partial def appliesOptionDiscardToGen (genFunSet : Std.HashSet Name) (e : Expr) : Bool :=
  let e := e.consumeMData
  let fn := e.getAppFn.consumeMData
  let args := e.getAppArgs
  let here := match fn with
    | .const c _ => isOptionDiscardConst c &&
        args.any (·.foldConsts false fun nm ok => ok || genFunSet.contains nm)
    | _ => false
  if here then true
  else match e with
    | .app f a => appliesOptionDiscardToGen genFunSet f || appliesOptionDiscardToGen genFunSet a
    | .lam _ d b _ | .forallE _ d b _ =>
        appliesOptionDiscardToGen genFunSet d || appliesOptionDiscardToGen genFunSet b
    | .letE _ t v b _ =>
        appliesOptionDiscardToGen genFunSet t || appliesOptionDiscardToGen genFunSet v ||
        appliesOptionDiscardToGen genFunSet b
    | .mdata _ b | .proj _ _ b => appliesOptionDiscardToGen genFunSet b
    | _ => false

private partial def isDiscardOnlyConjunct (pEnv : Environment) (genFunSet : Std.HashSet Name)
    (hyps : Array Expr) (e : Expr) (fuel : Nat := 64) : Bool :=
  match fuel with
  | 0 => false
  | fuel + 1 =>
    let (e, fn, args) := whnfApp pEnv genFunSet e
    if (fn.isConstOf `Aeneas.Std.WP.spec || fn.isConstOf `Aeneas.Std.WP.dspec) && args.size >= 3 then
      let (body, depth) := peelWpPostBody pEnv genFunSet args[args.size - 1]! 1
      let sub := (splitConjuncts pEnv genFunSet (liftHyps hyps depth) body).filter fun (c, ch) =>
        !matchesAnyHyp pEnv genFunSet ch c && !isTrivialConcl pEnv genFunSet ch c
      !sub.isEmpty && sub.all fun (c, ch) => isDiscardOnlyConjunct pEnv genFunSet ch c fuel
    else
      let used := e.getUsedConstants
      if used.any isValueBinderConst then false
      else used.any isResultDiscardConst || appliesOptionDiscardToGen genFunSet e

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

private def isPublicGenFunDef (pEnv : Environment) : ConstantInfo → Bool
  | ci@(.defnInfo dv) => dv.safety == .safe && !Lean.isPrivateName ci.name &&
      !ci.name.isInternal && !isCompilerAuxName pEnv (Lean.privateToUserName ci.name)
  | _ => false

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

def neutralWireSubs : Array String :=
  #["Profile", "Window", "Epoch", "Identity", "Slots", "Rpc"]

def neutralProfileWireSubs : Array String :=
  #["Identity", "Rpc"]

private def concreteWireDeclPrefixes : Array Name := #[
  `UPProtocol.Wires.Protobuf,
  `UPProtocol.Wires.Native,
  `UPProtocol.Wires.Serialized,
  `UPProtocol.Wires.XCDR2,
  `UPProtocol.Wires.XcdrInterop,
  `UPProtocol.Profile.Wires.Native,
  `UPProtocol.Profile.Wires.Serialized,
  `UPProtocol.Profile.Wires.Sender,
  `UPProtocol.Profile.Execution.Protobuf
]

private def concreteWireCodecSegs : Array String :=
  #["Protobuf", "Xcdr", "XcdrInterop"]

private def hasConcreteWirePathSegs : List String → Bool
  | "Profile" :: "Wires" :: sub :: rest =>
    !neutralProfileWireSubs.contains sub || !rest.isEmpty
  | "Wires" :: sub :: rest =>
    !neutralWireSubs.contains sub || !rest.isEmpty
  | "Profile" :: "Execution" :: "Protobuf" :: _ => true
  | _ :: tl => hasConcreteWirePathSegs tl
  | [] => false

private def isConcreteWireDeclName (n : Name) : Bool :=
  let u := Lean.privateToUserName n
  if concreteWireDeclPrefixes.any fun p => u == p || p.isPrefixOf u then true
  else match u.toString.splitOn "." with
    | "UPProtocol" :: role :: "Wires" :: sub :: _ :: _ =>
      (role == "Spec" || role == "Thm") && !neutralWireSubs.contains sub
    | "UPProtocol" :: role :: "Profile" :: "Wires" :: sub :: _ :: _ =>
      (role == "Spec" || role == "Thm") && !neutralProfileWireSubs.contains sub
    | _ => false

/-- Collect all modules transitively imported by module `idx` (excluding `idx` itself). -/
private def transitiveImportsOf (pEnv : Environment) (idx : Nat) : Std.HashSet Name := Id.run do
  let mut idxOf : Std.HashMap Name Nat := {}
  for i in [:pEnv.header.moduleNames.size] do
    idxOf := idxOf.insert pEnv.header.moduleNames[i]! i
  let mut seen : Std.HashSet Name := {}
  let mut stack : Array Name := #[]
  for imp in pEnv.header.moduleData[idx]!.imports do
    if !seen.contains imp.module then
      seen := seen.insert imp.module
      stack := stack.push imp.module
  while !stack.isEmpty do
    let cur := stack.back!
    stack := stack.pop
    if let some ci := idxOf.get? cur then
      for imp in pEnv.header.moduleData[ci]!.imports do
        if !seen.contains imp.module then
          seen := seen.insert imp.module
          stack := stack.push imp.module
  return seen

/-- True iff `n` is owned by `mod` itself or by a module transitively imported by `mod`.
    Prevents unrelated modules loaded by other CLI roots from leaking into `mod`'s checks. -/
private def isDeclInImportScope (pEnv : Environment) (mod : Name)
    (importedMods : Std.HashSet Name) (n : Name) : Bool :=
  match ownerMod? pEnv n with
  | some om => om == mod || importedMods.contains om
  | none => false

/-- True iff `userNm` is a Lean compiler-generated auxiliary or congruence/splitter helper
    anchored to a parent declaration owned by `mod` or transitively imported by `mod`.
    Never consults declarations owned by unrelated sibling roots in the global environment. -/
private partial def isScopedCompilerAuxName (pEnv : Environment) (mod : Name)
    (importedMods : Std.HashSet Name) : Name → Bool
  | .anonymous => false
  | .num p _ => p != .anonymous && isScopedCompilerAuxName pEnv mod importedMods p
  | .str p seg =>
    if p == .anonymous then false
    else if inductAuxSuffixes.contains seg then
      isDeclInImportScope pEnv mod importedMods p && isInductDecl pEnv p
    else if isEqAuxSeg seg || isMatchAuxSeg seg || seg == "sizeOf_spec" ||
            seg == "_unsafe_rec" || seg == "_impl" then
      (isDeclInImportScope pEnv mod importedMods p && isInductOrDef pEnv p) ||
      isScopedCompilerAuxName pEnv mod importedMods p
    else if seg == "congr_simp" || seg == "fun_cases" || seg == "induct" ||
            seg == "elim" || seg == "splitter" then
      (isDeclInImportScope pEnv mod importedMods p && pEnv.contains p) ||
      isScopedCompilerAuxName pEnv mod importedMods p
    else if seg.startsWith "_" then
      (isDeclInImportScope pEnv mod importedMods p && pEnv.contains p) ||
      isScopedCompilerAuxName pEnv mod importedMods p
    else
      isScopedCompilerAuxName pEnv mod importedMods p

private def moduleDeclaresConcreteWire (pEnv : Environment) (idx : Nat) : Bool :=
  let mod := pEnv.header.moduleNames[idx]!
  if isStdlibMod mod then false
  else
    let consts := pEnv.header.moduleData[idx]!.constants
    if !(consts.any fun ci => isConcreteWireDeclName (Lean.privateToUserName ci.name)) then
      false
    else
      let importedMods := transitiveImportsOf pEnv idx
      consts.any fun ci =>
        let userNm := Lean.privateToUserName ci.name
        isConcreteWireDeclName userNm &&
          !isScopedCompilerAuxName pEnv mod importedMods userNm

private def isWiresUmbrellaMod (m : Name) : Bool :=
  if isStdlibMod m then false
  else match m.toString.splitOn "." with
    | "UPProtocol" :: "Examples" :: _ => false
    | segs => segs.getLast? == some "Wires"

def isConcreteWireMod (m : Name) : Bool :=
  if isStdlibMod m then false
  else match m.toString.splitOn "." with
    | "UPProtocol" :: "Examples" :: _ => false
    | segs@("UPProtocol" :: role :: rest) =>
      hasConcreteWirePathSegs segs ||
      ((role == "Spec" || role == "Thm") && rest.any concreteWireCodecSegs.contains)
    | segs => hasConcreteWirePathSegs segs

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

/-- Acyclic protocol layer ownership for `UPProtocol.Spec.*` at stable paths, independent of
    role and concrete-wire neutrality checks:
    `0 = Basics`, `1 = L1`, `2 = L2`, `3 = L3`, `4 = Safety`. -/
private def protocolRank (m : Name) : Option Nat :=
  match m.toString.splitOn "." with
  | "UPProtocol" :: "Spec" :: dom :: rest =>
    match dom, rest with
    | "Prelude", _ | "Basics", _ | "Platform", ["Arch"] | "Execution", ["Wire"] => some 0
    | "Transport", _ | "Wires", _ => some 1
    | "Execution", ["Rpc"] | "Execution", ["Carrier"] | "Execution", ["Streamer"] => some 2
    | "Execution", [] | "Execution", ["Subscription"] | "Execution", ["SubscriptionWire"]
    | "Execution", ["Discovery"] | "Execution", ["Twin"] => some 3
    | "Safety", _ | "Profile", _ => some 4
    | "Platform", ["Memory"] | "Platform", ["Ordering"] | "Platform", ["Dma"]
    | "Platform", ["Faults"] | "Platform", ["Clock"] | "Platform", ["Entropy"]
    | "Platform", ["Contract"] => some 4
    | _, _ => none
  | _ => none

private def protocolLayerName : Nat → String
  | 0 => "Basics"
  | 1 => "L1"
  | 2 => "L2"
  | 3 => "L3"
  | _ => "Safety"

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
    if role == .spec && (protocolRank mod).isNone then
      throw <|
        s!"MISSING_PROTOCOL_OWNER({mod}: UPProtocol.Spec.* module has no protocol layer rank; " ++
        "assign an explicit layer owner in protocolRank)"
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
        (dom == "Wires" && match rest with | [sub] => neutralWireSubs.contains sub | _ => false) ||
        (dom == "Profile" && (rest == ["Execution", "Clock"] ||
          match rest with | ["Wires", sub] => neutralProfileWireSubs.contains sub | _ => false)))
    | _ => false

/-- Fail-closed allowlist for wire-neutral `UPProtocol.*` imports in `proofs` mode. -/
private def isNeutralUpMod (mod : Name) : Bool :=
  match classifyUpMod mod with
  | .error _ => false
  | .ok _ => isNeutralSpecRoot mod

/-- Match both `<Gen>.Funs` and `<Gen>.FunsExternal` so external Aeneas stubs cannot evade coverage. -/
private def matchesGenFuns (genPrefix? : Option Name) : Name → Bool
  | m@(.str parent "Funs") | m@(.str parent "FunsExternal") =>
    match genPrefix? with
    | some pfx => pfx == parent || pfx.isPrefixOf m
    | none => true
  | _ => false

private structure BridgeAtom where
  expr        : Expr
  binderStack : List Nat
  vars        : Std.HashSet Nat
  hyps        : Array Expr := #[]
  hasGen      : Bool
  hasSpec     : Bool
  deriving Inhabited

private def exprHasGen (genFunSet : Std.HashSet Name) (e : Expr) : Bool :=
  e.foldConsts false fun nm ok => ok || genFunSet.contains nm

private def exprHasSpec (pEnv : Environment) (e : Expr) : Bool :=
  e.foldConsts false fun nm ok => ok || (ownerMod? pEnv nm).any isSpecMod

private partial def collectBridgeAtoms (pEnv : Environment) (genFunSet : Std.HashSet Name)
    (binderStack : List Nat) (nextId : Nat)
    (outVars existVars : Std.HashSet Nat) (hyps : Array Expr) (e : Expr)
    (acc : Array BridgeAtom := #[]) (fuel : Nat := 512) :
    Array BridgeAtom × Nat × Std.HashSet Nat × Std.HashSet Nat :=
  match fuel with
  | 0 => (acc, nextId, outVars, existVars)
  | fuel + 1 =>
    let (e, fn, args) := whnfApp pEnv genFunSet e
    if matchesAnyHyp pEnv genFunSet hyps e then
      (acc, nextId, outVars, existVars)
    else if fn.isConstOf `And && args.size == 2 then
      let (acc1, id1, ov1, ev1) :=
        collectBridgeAtoms pEnv genFunSet binderStack nextId outVars existVars hyps args[0]! acc fuel
      collectBridgeAtoms pEnv genFunSet binderStack id1 ov1 ev1 hyps args[1]! acc1 fuel
    else if fn.isConstOf `Exists && args.size == 2 then
      let body := extractPredBody pEnv genFunSet args[1]!
      collectBridgeAtoms pEnv genFunSet (nextId :: binderStack) (nextId + 1)
        (outVars.insert nextId) (existVars.insert nextId) (liftHyps hyps 1) body acc fuel
    else if (fn.isConstOf `Aeneas.Std.WP.spec || fn.isConstOf `Aeneas.Std.WP.dspec) &&
            args.size >= 3 then
      let scrut := args[args.size - 2]!
      let (body, depth) := peelWpPostBody pEnv genFunSet args[args.size - 1]! 1
      let bodyHyps := liftHyps hyps depth
      if isTrivialConcl pEnv genFunSet bodyHyps body then
        (acc, nextId, outVars, existVars)
      else
        let (curStack, curNext, curOut, scrutVars) := Id.run do
          let mut curStack := binderStack
          let mut curNext := nextId
          let mut curOut := outVars
          let mut scrutVars := collectFreeVarIds binderStack 0 scrut
          for _ in [:depth] do
            let rid := curNext
            curStack := rid :: curStack
            curNext := curNext + 1
            curOut := curOut.insert rid
            scrutVars := scrutVars.insert rid
          return (curStack, curNext, curOut, scrutVars)
        let scrutOk := !isFailOnlyConjunct scrut
        let scrutAtom : BridgeAtom := {
          expr := scrut, binderStack, vars := scrutVars, hyps := #[],
          hasGen := scrutOk && exprHasGen genFunSet scrut,
          hasSpec := exprHasSpec pEnv scrut
        }
        collectBridgeAtoms pEnv genFunSet curStack curNext
          curOut existVars bodyHyps body (acc.push scrutAtom) fuel
    else if e.isForall then
      match e with
      | .forallE _ d b _ =>
        if isTrivialConcl pEnv genFunSet #[] d || isAbsurdHyp pEnv genFunSet d then
          (acc.push { expr := mkConst `True, binderStack, vars := {}, hyps,
                      hasGen := false, hasSpec := false }, nextId, outVars, existVars)
        else
          let nextHyps := flattenAndHyps pEnv genFunSet (d.liftLooseBVars 0 1) (liftHyps hyps 1)
          collectBridgeAtoms pEnv genFunSet (nextId :: binderStack) (nextId + 1)
            outVars existVars nextHyps b acc fuel
      | _ => (acc, nextId, outVars, existVars)
    else if fn.isConstOf `Iff && args.size == 2 then
      let lhs := whnfHead pEnv genFunSet args[0]!
      let rhs := whnfHead pEnv genFunSet args[1]!
      if isFalseConcl pEnv genFunSet lhs || isFalseConcl pEnv genFunSet rhs ||
         isTrivialConcl pEnv genFunSet hyps lhs || isTrivialConcl pEnv genFunSet hyps rhs then
        (acc.push { expr := mkConst `True, binderStack, vars := {}, hyps,
                    hasGen := false, hasSpec := false }, nextId, outVars, existVars)
      else
        let lhsHasGen := exprHasGen genFunSet lhs
        let lhsHasSpec := exprHasSpec pEnv lhs
        let rhsHasGen := exprHasGen genFunSet rhs
        let rhsHasSpec := exprHasSpec pEnv rhs
        if (lhsHasGen && !lhsHasSpec && rhsHasSpec && !rhsHasGen) ||
           (lhsHasSpec && !lhsHasGen && rhsHasGen && !rhsHasSpec) then
          let lhsVars := collectFreeVarIds binderStack 0 lhs
          let rhsVars := collectFreeVarIds binderStack 0 rhs
          let sharesVar := lhsVars.toArray.any rhsVars.contains
          let okGen :=
            if lhsHasGen then !isDiscardOnlyConjunct pEnv genFunSet hyps lhs && !isFailOnlyConjunct lhs
            else !isDiscardOnlyConjunct pEnv genFunSet hyps rhs && !isFailOnlyConjunct rhs
          if sharesVar && okGen then
            let allVars := lhsVars.fold (init := rhsVars) fun s v => s.insert v
            (acc.push { expr := e, binderStack, vars := allVars, hyps,
                        hasGen := true, hasSpec := true },
             nextId, outVars, existVars)
          else
            let (acc1, id1, ov1, ev1) :=
              collectBridgeAtoms pEnv genFunSet binderStack nextId outVars existVars hyps lhs acc fuel
            collectBridgeAtoms pEnv genFunSet binderStack id1 ov1 ev1 hyps rhs acc1 fuel
        else if lhs.getAppFn.isConstOf `And || rhs.getAppFn.isConstOf `And ||
                lhs.getAppFn.isConstOf `Exists || rhs.getAppFn.isConstOf `Exists then
          let (acc1, id1, ov1, ev1) :=
            collectBridgeAtoms pEnv genFunSet binderStack nextId outVars existVars hyps lhs acc fuel
          collectBridgeAtoms pEnv genFunSet binderStack id1 ov1 ev1 hyps rhs acc1 fuel
        else
          let okGen := !isDiscardOnlyConjunct pEnv genFunSet hyps e && !isFailOnlyConjunct e
          (acc.push { expr := e, binderStack, vars := collectFreeVarIds binderStack 0 e, hyps,
                      hasGen := okGen && (lhsHasGen || rhsHasGen),
                      hasSpec := lhsHasSpec || rhsHasSpec },
           nextId, outVars, existVars)
    else
      let okGen := !isDiscardOnlyConjunct pEnv genFunSet hyps e && !isFailOnlyConjunct e
      let splitOr := fn.isConstOf `Or && args.size == 2 &&
        ((exprHasGen genFunSet args[0]! && !exprHasSpec pEnv args[0]! &&
          exprHasSpec pEnv args[1]! && !exprHasGen genFunSet args[1]!) ||
         (exprHasSpec pEnv args[0]! && !exprHasGen genFunSet args[0]! &&
          exprHasGen genFunSet args[1]! && !exprHasSpec pEnv args[1]!))
      (acc.push { expr := e, binderStack, vars := collectFreeVarIds binderStack 0 e, hyps,
                  hasGen := !splitOr && okGen && exprHasGen genFunSet e,
                  hasSpec := !splitOr && exprHasSpec pEnv e }, nextId, outVars, existVars)

private def bridgedGenDefsInConcl (pEnv : Environment) (binderStack : List Nat) (outVarMin : Nat)
    (hyps : Array Expr) (concl : Expr) (genFunSet : Std.HashSet Name) : Std.HashSet Name := Id.run do
  let c := whnfHead pEnv genFunSet concl
  if c.getAppFn.isConstOf `Or then return {}
  let (rawAtoms, _, outVars, existVars) :=
    collectBridgeAtoms pEnv genFunSet binderStack outVarMin {} {} hyps c
  if rawAtoms.isEmpty || rawAtoms.any (fun a =>
      isTrivialConcl pEnv genFunSet a.hyps a.expr || isFalseConcl pEnv genFunSet a.expr) then
    return {}
  let conjView := rawAtoms.map fun a =>
    { expr := a.expr, binderStack := a.binderStack, vars := a.vars, hyps := a.hyps }
  let active := eliminateVacuousExistAtoms pEnv genFunSet conjView existVars
  let mut atoms : Array BridgeAtom := #[]
  for i in [:rawAtoms.size] do
    if active[i]! then atoms := atoms.push rawAtoms[i]!
  if atoms.isEmpty then return {}
  let mut visited : Array Bool := Array.replicate atoms.size false
  let mut reachedVars : Std.HashSet Nat := {}
  let mut anySpec := false
  for i in [:atoms.size] do
    let a := atoms[i]!
    if a.hasSpec then
      anySpec := true
      visited := visited.set! i true
      for v in a.vars do
        if v >= outVarMin && outVars.contains v then reachedVars := reachedVars.insert v
  if !anySpec then return {}
  let mut changed := true
  while changed do
    changed := false
    for i in [:atoms.size] do
      if !visited[i]! then
        let a := atoms[i]!
        if a.vars.toArray.any reachedVars.contains then
          visited := visited.set! i true
          for v in a.vars do
            if v >= outVarMin && outVars.contains v then reachedVars := reachedVars.insert v
          changed := true
  let mut bridged : Std.HashSet Name := {}
  for i in [:atoms.size] do
    let a := atoms[i]!
    if visited[i]! && a.hasGen then
      bridged := a.expr.foldConsts bridged fun nm s =>
        if genFunSet.contains nm then s.insert nm else s
  return bridged

structure AuditResult where
  mode            : String
  roots           : Array Name
  modulesCount    : Nat
  checkedModules  : Array Name := #[]
  nanodaRoots     : Array Name
  plumbingSkipped : Nat := 0
  errors          : Array String
  deriving Inhabited

/-- Run `proofs` mode: kernel soundness audit (local + `UPProtocol.Spec.*`) + `<Gen>.Funs` /
    `FunsExternal` coverage + anti-vacuity / `.isOk` discard + `TRIVIAL_WP_POSTCONDITION` +
    joint `UPProtocol.Spec.*` bridge graph + wire neutrality + minimal Nanoda CLI roots. -/
def runProofs (roots : Array Name) (genPrefix? : Option Name) (nonNeutral : Bool)
    (exportFile? : Option FilePath) (emitStdout : Bool) (workers : Nat := 2) : IO AuditResult := do
  let pEnv ← loadEnv roots
  let rootSet : Std.HashSet Name := roots.foldl (init := {}) Std.HashSet.insert
  let mut localModIdxs : Array Nat := #[]
  let mut specModIdxs : Array Nat := #[]
  let mut extraRootModIdxs : Array Nat := #[]
  let mut genFunSet : Std.HashSet Name := {}
  let mut genFunList : Array Name := #[]
  let mut genFunMod : Std.HashMap Name Name := {}
  let mut genModDefs : Std.HashMap Name (Array Name) := {}
  let mut genMods : Array Name := #[]
  for idx in [:pEnv.header.moduleNames.size] do
    let m := pEnv.header.moduleNames[idx]!
    if isSpecMod m then specModIdxs := specModIdxs.push idx
    if isLocalProofMod m then
      localModIdxs := localModIdxs.push idx
      if matchesGenFuns genPrefix? m then
        let mut modDefs : Array Name := #[]
        for ci in pEnv.header.moduleData[idx]!.constants do
          if isPublicGenFunDef pEnv ci then
            genFunSet := genFunSet.insert ci.name
            genFunList := genFunList.push ci.name
            genFunMod := genFunMod.insert ci.name m
            modDefs := modDefs.push ci.name
        if !modDefs.isEmpty then
          genMods := genMods.push m
          genModDefs := genModDefs.insert m modDefs
    else if rootSet.contains m && !isSpecMod m then
      extraRootModIdxs := extraRootModIdxs.push idx
  let hasSpecLoaded := !specModIdxs.isEmpty
  let (nanodaRoots, rootErrs) := selectNanodaCliRoots pEnv localModIdxs
  if !localModIdxs.isEmpty && rootErrs.isEmpty && (emitStdout || exportFile?.isSome) then
    emitNanodaRoots nanodaRoots exportFile? emitStdout
  let kernelErrs ← runKernelAudit pEnv (localModIdxs ++ specModIdxs ++ extraRootModIdxs) workers
    (allowSafetyExampleLean := false)
  let mut errs := rootErrs ++ kernelErrs
  let rootsStr := ", ".intercalate (roots.toList.map Name.toString)
  if localModIdxs.isEmpty then
    errs := errs.push <|
      s!"ZERO_MODULES_AUDITED(proofs mode found 0 local proof modules for roots [{rootsStr}]; " ++
      "run `lake build` and pass a local proof --root with --project / --olean-dir)"
  if !nonNeutral then
    let mut concreteWireMods : Std.HashSet Name := {}
    let mut nonNeutralUpMods : Std.HashSet Name := {}
    for idx in [:pEnv.header.moduleNames.size] do
      let m := pEnv.header.moduleNames[idx]!
      if isStdlibMod m then continue
      if moduleDeclaresConcreteWire pEnv idx || isConcreteWireMod m then
        concreteWireMods := concreteWireMods.insert m
      else if isUpMod m && !isNeutralUpMod m then
        nonNeutralUpMods := nonNeutralUpMods.insert m
    let mut directFlagged : Std.HashSet Name := {}
    for idx in localModIdxs do
      let mod := pEnv.header.moduleNames[idx]!
      for imp in pEnv.header.moduleData[idx]!.imports do
        if concreteWireMods.contains imp.module then
          directFlagged := directFlagged.insert imp.module
          errs := errs.push <|
            s!"WIRE_NEUTRALITY_VIOLATION({mod} -> {imp.module}; " ++
            "wire-neutral repos cannot import concrete wire specs; " ++
            "pass --non-neutral only for wire-specific repos)"
        else if nonNeutralUpMods.contains imp.module then
          directFlagged := directFlagged.insert imp.module
          errs := errs.push <|
            s!"WIRE_NEUTRALITY_VIOLATION({mod} -> {imp.module}; " ++
            "wire-neutral repos cannot import non-neutral or unclassified UPProtocol specs; " ++
            "pass --non-neutral only for wire-specific repos)"
    for wireIdx in [:pEnv.header.moduleNames.size] do
      let wireMod := pEnv.header.moduleNames[wireIdx]!
      if (concreteWireMods.contains wireMod || nonNeutralUpMods.contains wireMod) &&
          !directFlagged.contains wireMod then
        let mut viaMods : Array String := #[]
        for i in [:pEnv.header.moduleNames.size] do
          if pEnv.header.moduleData[i]!.imports.any (fun imp => imp.module == wireMod) then
            viaMods := viaMods.push pEnv.header.moduleNames[i]!.toString
        let viaStr :=
          if viaMods.isEmpty then s!"root [{rootsStr}]"
          else "via " ++ ", ".intercalate (viaMods.qsort (· < ·)).toList
        if concreteWireMods.contains wireMod then
          errs := errs.push <|
            s!"WIRE_NEUTRALITY_VIOLATION(transitive concrete wire module {wireMod} " ++
            s!"({viaStr}); wire-neutral repos cannot transitively import concrete wire specs; " ++
            "pass --non-neutral only for wire-specific repos)"
        else
          errs := errs.push <|
            s!"WIRE_NEUTRALITY_VIOLATION(transitive non-neutral or unclassified UPProtocol module " ++
            s!"{wireMod} ({viaStr}); wire-neutral repos cannot transitively import non-neutral " ++
            "or unclassified UPProtocol specs; pass --non-neutral only for wire-specific repos)"
  let mut referencedGenDefs : Std.HashSet Name := {}
  let mut bridgedGenDefs : Std.HashSet Name := {}
  let mut bridgedGenMods : Std.HashSet Name := {}
  let mut proofNsRefs : Std.HashMap String (Std.HashSet Name) := {}
  let mut proofNsBridged : Std.HashSet String := {}
  let mut jointBridgeCount := 0
  let mut dualRefThms := 0
  for idx in localModIdxs do
    let mod := pEnv.header.moduleNames[idx]!
    let isPureGenMod := match mod with
      | .str _ "Funs" | .str _ "Types" => true
      | _ => false
    let proofNs := nameRootStr mod
    for ci in pEnv.header.moduleData[idx]!.constants do
      -- Check TRIVIAL_WP_POSTCONDITION on ALL local declarations (incl. private, defnInfo,
      -- FunsExternal, TypesExternal, and names like `below_*` / `eq_1` / `match_1`).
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
      if isPureGenMod then continue
      if let .thmInfo tv := ci then
        if Lean.isPrivateName tv.name || isCompilerAuxName pEnv (Lean.privateToUserName tv.name) then
          continue
        let (hyps, concl, binderStack, nextId) := peelForalls pEnv genFunSet tv.type
        let flatHyps := flattenHyps pEnv genFunSet hyps
        let refsGen := tv.type.foldConsts false fun c ok => ok || genFunSet.contains c
        let refsSpec := tv.type.foldConsts false fun c ok => ok || (ownerMod? pEnv c).any isSpecMod
        let refsLocalDef := tv.type.foldConsts false fun c ok =>
          ok || canDeltaUnfold pEnv genFunSet false c
        if refsGen && refsSpec then dualRefThms := dualRefThms + 1
        let conclMatchesHyp := matchesAnyHyp pEnv genFunSet flatHyps concl
        if hasContradictoryHyps pEnv genFunSet flatHyps then
          errs := errs.push <|
            s!"VACUOUS_ABSURD_HYP({tv.name}: contradictory or absurd hypothesis makes theorem " ++
            "vacuously true; fix theorem preconditions)"
        else if isTrivialConcl pEnv genFunSet flatHyps concl ||
                isTrivialProofBody pEnv genFunSet tv.value ||
                (conclMatchesHyp && isProjectedHypProofBody pEnv genFunSet tv.value) then
          let why :=
            if conclMatchesHyp && isProjectedHypProofBody pEnv genFunSet tv.value then
              "conclusion restated directly from hypothesis projection"
            else if isTrivialConcl pEnv genFunSet flatHyps concl then
              trivialConclReason pEnv genFunSet flatHyps concl
            else "trivial proof body (True.intro / 0-field Prop constructor)"
          errs := errs.push <|
            s!"VACUOUS_TRIVIAL_THEOREM({tv.name}: {why}; prove a non-trivial behavioral or " ++
            "spec-bridge property; definitional 'gen x = spec x := rfl' is permitted)"
        else if refsGen || refsSpec || refsLocalDef then
          let (conjAtoms, _, existVars) :=
            collectConjAtoms pEnv genFunSet binderStack nextId {} flatHyps concl
          let conjHasGen := conjAtoms.any fun a => exprHasGen genFunSet a.expr
          let conjHasSpec := conjAtoms.any fun a => exprHasSpec pEnv a.expr
          if !(refsGen && refsSpec) && (refsGen || conjHasGen) && (refsSpec || conjHasSpec) then
            dualRefThms := dualRefThms + 1
          if refsGen || refsSpec || conjHasGen || conjHasSpec then
            let activeMask := eliminateVacuousExistAtoms pEnv genFunSet conjAtoms existVars
            let mut conjs : Array ConjAtom := #[]
            for i in [:conjAtoms.size] do
              if activeMask[i]! then conjs := conjs.push conjAtoms[i]!
            if !conjAtoms.isEmpty && conjs.isEmpty then
              errs := errs.push <|
                s!"VACUOUS_TRIVIAL_THEOREM({tv.name}: unconstrained existential witness " ++
                "(e.g. ∃ r, fn x = r or ∃ r, fn x = ok r ∧ True) or tautological/hypothesis-restated " ++
                "conjuncts; prove a non-trivial behavioral or spec-bridge property)"
            else
              let hasDiscard := conjs.any fun a =>
                isDiscardOnlyConjunct pEnv genFunSet a.hyps a.expr
              let allDiscardOrFail := !conjs.isEmpty &&
                conjs.all fun a =>
                  isDiscardOnlyConjunct pEnv genFunSet a.hyps a.expr || isFailOnlyConjunct a.expr
              if hasDiscard && allDiscardOrFail then
                errs := errs.push <|
                  s!"ERROR_DISCARD_THEOREM({tv.name}: discard-only postcondition " ++
                  "[.isOk/.isErr/.isSome/.isNone/.toOption]; bind the concrete ok/some value " ++
                  "and assert its spec property)"
              else
                let functionalConjs := conjs.filter fun a =>
                  !matchesAnyHyp pEnv genFunSet a.hyps a.expr &&
                  !isTrivialConcl pEnv genFunSet a.hyps a.expr &&
                  !isDiscardOnlyConjunct pEnv genFunSet a.hyps a.expr &&
                  !isFailOnlyConjunct a.expr
                let mut thmGenRefs : Std.HashSet Name := {}
                for a in functionalConjs do
                  thmGenRefs := a.expr.foldConsts thmGenRefs fun nm s =>
                    if genFunSet.contains nm then s.insert nm else s
                for nm in thmGenRefs do
                  referencedGenDefs := referencedGenDefs.insert nm
                if !thmGenRefs.isEmpty then
                  let mut nsSet := proofNsRefs.getD proofNs {}
                  for nm in thmGenRefs do nsSet := nsSet.insert nm
                  proofNsRefs := proofNsRefs.insert proofNs nsSet
                if !functionalConjs.isEmpty then
                  let bridged :=
                    bridgedGenDefsInConcl pEnv binderStack nextId flatHyps concl genFunSet
                  if !bridged.isEmpty then
                    jointBridgeCount := jointBridgeCount + 1
                    proofNsBridged := proofNsBridged.insert proofNs
                    for nm in bridged do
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
  if genFunList.isEmpty then
    let pfxMsg := match genPrefix? with
      | some pfx => s!"matched --gen-prefix {pfx}"
      | none => "found in any imported <Gen>.Funs / <Gen>.FunsExternal module"
    errs := errs.push <|
      s!"GEN_FUNS_EMPTY(no public defs {pfxMsg}; verify <Gen>.Funs is built and imported by --root)"
  for d in genFunList.qsort Name.lt do
    if coveredGenDefs.contains d then pure ()
    else if isAeneasPlumbingDef pEnv d || coveredDicts.contains d then
      plumbingSkipped := plumbingSkipped + 1
    else
      errs := errs.push <|
        s!"UNREFERENCED_GEN_DEF({d}: not transitively covered by any public non-vacuous theorem " ++
        s!"postcondition reachable from [{rootsStr}]; helper defs, private theorems, hypotheses, " ++
        "and fail/.isOk-only specs do not count; add a public theorem proving its specification)"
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
          s!"to UPProtocol.Spec.* [repo total: {jointBridgeCount}/{dualRefThms}]; add a public " ++
          "non-vacuous theorem concluding '∃ r, gen x = ok r ∧ Spec...' or " ++
          "'WP.spec (gen x) (fun r => Spec...)', not a top-level 'Or' or hypothesis-only " ++
          "'gen x = ok r → Spec r')"
    if semanticGenMods.isEmpty && jointBridgeCount == 0 then
      errs := errs.push <|
        s!"NO_JOINT_BRIDGE_THEOREM(0/{dualRefThms} public theorems connected <Gen>.Funs defs to UPProtocol.Spec.*)"
    for (ns, refDefs) in proofNsRefs.toArray.qsort (fun a b => a.1 < b.1) do
      if !proofNsBridged.contains ns then
        let unbridged := (refDefs.toArray.qsort Name.lt).filter fun d =>
          !bridgedClosed.contains d && !isAeneasPlumbingDef pEnv d && !coveredDicts.contains d &&
          (genFunMod.get? d).any bridgedGenMods.contains
        if !unbridged.isEmpty then
          let sample := unbridged[0]!
          errs := errs.push <|
            s!"NO_JOINT_BRIDGE_THEOREM(proof namespace {ns}: 0 public joint bridge theorems to " ++
            s!"UPProtocol.Spec.* for unbridged defs such as {sample})"
  let checkedModules := (localModIdxs.map fun i => pEnv.header.moduleNames[i]!).qsort Name.lt
  return {
    mode := "proofs", roots, modulesCount := localModIdxs.size,
    checkedModules, nanodaRoots, plumbingSkipped, errors := errs
  }

/-! ### 4. `spec-audit` Mode: Kernel Soundness, Layering, Wire Neutrality & `UPProtocol.Thm.*` Anti-Vacuity -/

/-- Check `UPProtocol` role/layer DAG monotonicity, acyclic `PROTOCOL_DIRECTION` across protocol
    layers, transitive `UPProtocol ↛* UPProtocolCI`, and fail-closed wire neutrality across the
    full loaded import graph. -/
def auditUpLayering (pEnv : Environment) (targetModIdxs : Array Nat) : Array String := Id.run do
  let mut errs : Array String := #[]
  let mut seenClassErrs : Std.HashSet String := {}
  let mut wireOf : Std.HashMap Name Name := {}
  let mut ciChainOf : Std.HashMap Name (List Name) := {}
  for idx in [:pEnv.header.moduleNames.size] do
    let m := pEnv.header.moduleNames[idx]!
    if !isStdlibMod m && (isConcreteWireMod m || moduleDeclaresConcreteWire pEnv idx) then
      wireOf := wireOf.insert m m
    if isUpCiMod m then
      ciChainOf := ciChainOf.insert m [m]
  let mut wireChanged := true
  while wireChanged do
    wireChanged := false
    for idx in [:pEnv.header.moduleNames.size] do
      let m := pEnv.header.moduleNames[idx]!
      if !wireOf.contains m then
        for imp in pEnv.header.moduleData[idx]!.imports do
          if let some w := wireOf.get? imp.module then
            wireOf := wireOf.insert m w
            wireChanged := true
            break
  let mut umbrellaAdded := false
  for idx in [:pEnv.header.moduleNames.size] do
    let m := pEnv.header.moduleNames[idx]!
    if !wireOf.contains m && isWiresUmbrellaMod m then
      wireOf := wireOf.insert m m
      umbrellaAdded := true
  if umbrellaAdded then
    let mut umbChanged := true
    while umbChanged do
      umbChanged := false
      for idx in [:pEnv.header.moduleNames.size] do
        let m := pEnv.header.moduleNames[idx]!
        if !wireOf.contains m then
          for imp in pEnv.header.moduleData[idx]!.imports do
            if let some w := wireOf.get? imp.module then
              wireOf := wireOf.insert m w
              umbChanged := true
              break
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
    if isNeutralSpecRoot mod then
      if moduleDeclaresConcreteWire pEnv idx then
        errs := errs.push <|
          s!"LAYERING_WIRE_IN_NEUTRAL({mod}: neutral module declares concrete wire definitions)"
      else if isConcreteWireMod mod then
        errs := errs.push <|
          s!"LAYERING_WIRE_IN_NEUTRAL({mod}: neutral module path uses concrete wire codec name)"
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
          let errs :=
            match protocolRank mod, protocolRank target with
            | some src, some dst =>
              if src < dst then
                errs.push <|
                  s!"PROTOCOL_DIRECTION({edge}: " ++
                  s!"[{protocolLayerName src}:{src} -> {protocolLayerName dst}:{dst}])"
              else errs
            | _, _ => errs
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

/-- Run kernel-`Expr` anti-vacuity & `TRIVIAL_WP_POSTCONDITION` checks on `UPProtocol.Thm.*`. -/
def auditUpThmAntiVacuity (pEnv : Environment) (targetModIdxs : Array Nat) : Array String := Id.run do
  let emptyGen : Std.HashSet Name := {}
  let mut errs : Array String := #[]
  for idx in targetModIdxs do
    let mod := pEnv.header.moduleNames[idx]!
    if !isUpThmMod mod then continue
    for ci in pEnv.header.moduleData[idx]!.constants do
      let hasTrivWp :=
        exprHasTrivialWpSpec pEnv emptyGen ci.type (unfoldThmMod := true) ||
        match ci.value? (allowOpaque := true) with
        | some v => exprHasTrivialWpSpec pEnv emptyGen v (unfoldThmMod := true)
        | none => false
      if hasTrivWp then
        errs := errs.push <|
          s!"TRIVIAL_WP_POSTCONDITION({ci.name}: trivial WP.spec/WP.dspec postcondition in {mod})"
        continue
      if let .thmInfo tv := ci then
        if Lean.isPrivateName tv.name || isCompilerAuxName pEnv (Lean.privateToUserName tv.name) then
          continue
        let (hyps, concl, _, _) := peelForalls pEnv emptyGen tv.type #[] [] 0 (unfoldThmMod := true)
        let flatHyps := flattenHyps pEnv emptyGen hyps (unfoldThmMod := true)
        let conclMatchesHyp := matchesAnyHyp pEnv emptyGen flatHyps concl 16 (unfoldThmMod := true)
        if hasContradictoryHyps pEnv emptyGen flatHyps (unfoldThmMod := true) then
          errs := errs.push <|
            s!"VACUOUS_ABSURD_HYP({tv.name}: contradictory or absurd hypothesis in {mod})"
        else if isTrivialConcl pEnv emptyGen flatHyps concl 512 (unfoldThmMod := true) ||
                isTrivialProofBody pEnv emptyGen tv.value (unfoldThmMod := true) ||
                (conclMatchesHyp && isProjectedHypProofBody pEnv emptyGen tv.value (unfoldThmMod := true)) then
          let why :=
            if conclMatchesHyp && isProjectedHypProofBody pEnv emptyGen tv.value (unfoldThmMod := true) then
              "conclusion restated directly from hypothesis projection"
            else if isTrivialConcl pEnv emptyGen flatHyps concl 512 (unfoldThmMod := true) then
              trivialConclReason pEnv emptyGen flatHyps concl (unfoldThmMod := true)
            else "trivial proof body (True.intro / 0-field Prop constructor)"
          errs := errs.push <|
            s!"VACUOUS_TRIVIAL_THEOREM({tv.name}: {why} in {mod})"
  return errs

/-- Run `spec-audit` mode: kernel soundness audit + executable-spec computability +
    `UPProtocol` layering/wire-neutrality DAG + `UPProtocol.Thm.*` anti-vacuity +
    minimal `nanoda_bin` CLI root export. -/
def runSpecAudit (roots : Array Name) (exportFile? : Option FilePath)
    (emitStdout : Bool) (workers : Nat := 2) (pruneRoots : Bool := false) : IO AuditResult := do
  let pEnv ← loadEnv roots
  let rootSet : Std.HashSet Name := roots.foldl (init := {}) Std.HashSet.insert
  let extraRootPrefixes : Std.HashSet String := roots.foldl (init := {}) fun s r =>
    if !isUpMod r && !isUpCiMod r && !isStdlibMod r then s.insert (nameRootStr r) else s
  let mut targetModIdxs : Array Nat := #[]
  let mut auditedSet : Std.HashSet Name := {}
  for idx in [:pEnv.header.moduleNames.size] do
    let m := pEnv.header.moduleNames[idx]!
    if isUpMod m || isUpCiMod m || rootSet.contains m ||
       extraRootPrefixes.contains (nameRootStr m) then
      targetModIdxs := targetModIdxs.push idx
      auditedSet := auditedSet.insert m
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
  let kernelErrs ← runKernelAudit pEnv targetModIdxs workers
    (allowSafetyExampleLean := true) (checkNonUpAsSpec := true)
  let mut errs := rootErrs ++ kernelErrs ++
    auditUpLayering pEnv targetModIdxs ++
    auditUpThmAntiVacuity pEnv targetModIdxs
  for r in roots do
    if !auditedSet.contains r then
      errs := errs.push <|
        s!"UNAUDITED_ROOT({r}: requested root was not audited in spec-audit)"
  if targetModIdxs.isEmpty then
    let rs := ", ".intercalate (outRoots.toList.map Name.toString)
    errs := errs.push <|
      s!"ZERO_MODULES_AUDITED(spec-audit found 0 UPProtocol/UPProtocolCI modules for roots [{rs}]; " ++
      "run `lake build` and pass a UPProtocol root or --project <up-spec-lean4-dir>)"
  let checkedModules := (targetModIdxs.map fun i => pEnv.header.moduleNames[i]!).qsort Name.lt
  return { mode := "spec-audit", roots := outRoots, modulesCount := targetModIdxs.size,
           checkedModules, nanodaRoots, errors := errs }

end UpLeanCheck.Modes
