/-
SPDX-License-Identifier: Apache-2.0
UpLeanCheck.Modes — `proofs` & `spec-audit` modes: fail-closed `<Gen>.Funs` coverage,
manifest-free anti-vacuity & `.isOk`-discard guards, `UPProtocol` layering/wire neutrality,
and comment-stripping Lean source hygiene.
-/
import UpLeanCheck.Kernel

namespace UpLeanCheck.Modes

open Lean
open System (FilePath)
open UpLeanCheck.Kernel

/-! ### 1. Byte-Level Comment-Stripping Lean Source Hygiene Scanner -/

@[inline] private def isIdentByte (b : UInt8) : Bool :=
  b >= 0x80 || (0x41 <= b && b <= 0x5A) || (0x61 <= b && b <= 0x7A) ||
  (0x30 <= b && b <= 0x39) || b == 0x5F || b == 0x27 || b == 0x21 || b == 0x3F

@[inline] private def isIdentStartByte (b : UInt8) : Bool :=
  b >= 0x80 || (0x41 <= b && b <= 0x5A) || (0x61 <= b && b <= 0x7A) ||
  (0x30 <= b && b <= 0x39) || b == 0x5F

@[inline] private def isHexByte (b : UInt8) : Bool :=
  (0x30 <= b && b <= 0x39) || (0x41 <= b && b <= 0x46) || (0x61 <= b && b <= 0x66)

@[inline] private def isCharLitPrevIdentByte (b : UInt8) : Bool :=
  (0x41 <= b && b <= 0x5A) || (0x61 <= b && b <= 0x7A) ||
  (0x30 <= b && b <= 0x39) || b == 0x5F || b == 0x21 || b == 0x3F || b == 0x27

@[inline] private def isUtf8ContByte (b : UInt8) : Bool :=
  0x80 <= b && b <= 0xBF

/-- If `bs` at index `i` (where `bs.get! i == '\''`) begins a Lean character literal
    (`'a'`, `'"'`, `'\''`, `'\\'`, `'\n'`, `'\xHH'`, `'\uHHHH'`, or a single multi-byte UTF-8 char),
    return the byte index immediately past the closing `'`. Never consumes `\n` or `\r`. -/
private def matchCharLitEnd? (bs : ByteArray) (i : Nat) : Option Nat :=
  let n := bs.size
  if i + 2 >= n then none
  else
    let b1 := bs.get! (i + 1)
    if b1 == 0x5C then
      let b2 := bs.get! (i + 2)
      if b2 == 0x78 && i + 5 < n &&
         isHexByte (bs.get! (i + 3)) && isHexByte (bs.get! (i + 4)) &&
         bs.get! (i + 5) == 0x27 then
        some (i + 6)
      else if b2 == 0x75 && i + 7 < n &&
         isHexByte (bs.get! (i + 3)) && isHexByte (bs.get! (i + 4)) &&
         isHexByte (bs.get! (i + 5)) && isHexByte (bs.get! (i + 6)) &&
         bs.get! (i + 7) == 0x27 then
        some (i + 8)
      else if b2 != 0x0A && b2 != 0x0D && i + 3 < n && bs.get! (i + 3) == 0x27 then
        some (i + 4)
      else
        none
    else if b1 == 0x27 || b1 == 0x0A || b1 == 0x0D then
      none
    else if b1 < 0x80 then
      if bs.get! (i + 2) == 0x27 then some (i + 3) else none
    else if 0xC2 <= b1 && b1 <= 0xDF then
      if i + 3 < n && isUtf8ContByte (bs.get! (i + 2)) && bs.get! (i + 3) == 0x27 then
        some (i + 4)
      else none
    else if 0xE0 <= b1 && b1 <= 0xEF then
      if i + 4 < n && isUtf8ContByte (bs.get! (i + 2)) && isUtf8ContByte (bs.get! (i + 3)) &&
         bs.get! (i + 4) == 0x27 then
        some (i + 5)
      else none
    else if 0xF0 <= b1 && b1 <= 0xF4 then
      if i + 5 < n && isUtf8ContByte (bs.get! (i + 2)) && isUtf8ContByte (bs.get! (i + 3)) &&
         isUtf8ContByte (bs.get! (i + 4)) && bs.get! (i + 5) == 0x27 then
        some (i + 6)
      else none
    else
      none

/-- Strip `--` line comments, nested `/- ... -/` block/doc comments, `'...'` character literals,
    and `"..."` string literals directly over UTF-8 bytes while preserving `\n` line numbers
    (UTF-8 multi-byte safe). -/
def stripLeanCommentsAndStrings (raw : String) : ByteArray := Id.run do
  let bs := raw.toUTF8
  let n := bs.size
  let mut out := ByteArray.emptyWithCapacity n
  let mut i := 0
  let mut depth := 0
  let mut inLine := false
  let mut inStr := false
  while i < n do
    let b := bs.get! i
    if inLine then
      if b == 0x0A then -- '\n'
        inLine := false
        out := out.push 0x0A
      i := i + 1
    else if depth > 0 then
      if b == 0x2F && i + 1 < n && bs.get! (i + 1) == 0x2D then -- "/-"
        depth := depth + 1
        i := i + 2
      else if b == 0x2D && i + 1 < n && bs.get! (i + 1) == 0x2F then -- "-/"
        depth := depth - 1
        out := out.push 0x20 -- ' '
        i := i + 2
      else
        if b == 0x0A then -- '\n'
          out := out.push 0x0A
        i := i + 1
    else if inStr then
      if b == 0x5C && i + 1 < n then -- '\\' escape
        if bs.get! (i + 1) == 0x0A then -- '\n'
          out := out.push 0x0A
        i := i + 2
      else if b == 0x22 then -- '"'
        inStr := false
        out := out.push 0x20 -- ' '
        i := i + 1
      else
        if b == 0x0A then -- '\n'
          out := out.push 0x0A
        i := i + 1
    else if b == 0x2D && i + 1 < n && bs.get! (i + 1) == 0x2D then -- "--"
      inLine := true
      out := out.push 0x20 -- ' '
      i := i + 2
    else if b == 0x2F && i + 1 < n && bs.get! (i + 1) == 0x2D then -- "/-"
      depth := 1
      out := out.push 0x20 -- ' '
      i := i + 2
    else if b == 0x27 && (i == 0 || !isCharLitPrevIdentByte (bs.get! (i - 1))) then -- '\''
      match matchCharLitEnd? bs i with
      | some nextIdx =>
        out := out.push 0x20 -- ' '
        i := nextIdx
      | none =>
        out := out.push b
        i := i + 1
    else if b == 0x22 then -- '"'
      inStr := true
      out := out.push 0x22 -- '"' (string sentinel for set_option)
      i := i + 1
    else
      out := out.push b
      i := i + 1
  return out

private def bannedKeywords : Array String := #[
  "sorry", "admit", "axiom", "unsafe", "partial", "native_decide",
  "opaque", "initialize", "builtin_initialize",
  "elab", "elab_rules", "macro", "macro_rules",
  "run_cmd", "run_elab", "run_tac"]
private def bannedHashCmds : Array String := #["#eval"]
private def ctorContextKeywords : Array String := #["opaque", "initialize"]
private def bannedAttrs : Array String :=
  #["implemented_by", "extern", "cpass", "csimp", "init", "builtin_init", "export"]

private def checkSetOption (opt rawVal : String) : Option String :=
  let o := (opt.replace "«" "").replace "»" ""
  let v := rawVal.trimAscii.toString
  if o.startsWith "linter." || o.startsWith "weak.linter." || o.startsWith "pp." then none
  else if o == "autoImplicit" || o == "relaxedAutoImplicit" then
    if v == "false" then none else some s!"set_option {o} {v} (only false allowed)"
  else if o == "warningAsError" || o == "quotPrecheck" || o == "hygiene" || o == "tactic.hygienic" then
    if v == "true" then none else some s!"set_option {o} {v} (only true allowed)"
  else if ["maxHeartbeats", "maxRecDepth", "synthInstance.maxHeartbeats",
           "synthInstance.maxSize"].contains o then
    let d := v.replace "_" ""
    if !d.isEmpty && d.all Char.isDigit && (d.toNat?.getD 0) > 0 then none
    else some s!"set_option {o} {v} (positive integer required)"
  else some s!"forbidden set_option {o} {v}"

private def pushPendingOptErr (errs : Array String) (path : FilePath) (lineNo : Nat)
    (pendingOpt : Nat) (optName val : String) : Array String :=
  if pendingOpt == 0 then errs
  else
    let o := if pendingOpt == 1 || optName.isEmpty then "<missing>" else optName
    match checkSetOption o val with
    | some msg => errs.push s!"HYGIENE_FORBIDDEN_SET_OPTION({path}:{lineNo}: {msg})"
    | none => errs

/-- Audit one `.lean` source file after comment/string stripping, reporting exact line numbers. -/
def auditLeanSourceFile (path : FilePath) (allowEval : Bool := false) : IO (Array String) := do
  let raw ← IO.FS.readFile path
  let rawBs := raw.toUTF8
  let mut errs : Array String := #[]
  let mut crLine := 1
  for i in [:rawBs.size] do
    let b := rawBs.get! i
    if b == 0x0A then -- '\n'
      crLine := crLine + 1
    else if b == 0x0D && (i + 1 >= rawBs.size || rawBs.get! (i + 1) != 0x0A) then -- bare '\r'
      errs := errs.push s!"HYGIENE_LONE_CR({path}:{crLine}: bare CR without LF; normalize line endings to LF)"
      break
  let bs := stripLeanCommentsAndStrings raw
  let n := bs.size
  let mut i := 0
  let mut lineNo := 1
  let mut attrDepth : Nat := 0
  let mut pendingAttr := false
  let mut pendingOpt := 0
  let mut optName := ""
  let mut prevNonWs : UInt8 := 0
  while i < n do
    let b := bs.get! i
    if b == 0x0A then -- '\n'
      lineNo := lineNo + 1
      i := i + 1
    else if b == 0x20 || b == 0x09 || b == 0x0D then -- ' ', '\t', '\r'
      i := i + 1
    else if b == 0x22 then -- '"' (stripped string sentinel)
      if pendingOpt > 0 then
        errs := pushPendingOptErr errs path lineNo pendingOpt optName "\"\""
        pendingOpt := 0
        optName := ""
      pendingAttr := false
      prevNonWs := 0x22
      i := i + 1
    else if isIdentStartByte b then
      let start := i
      i := i + 1
      while i < n && (isIdentByte (bs.get! i) || bs.get! i == 0x2E) do -- '.'
        i := i + 1
      let tok := String.fromUTF8! (bs.extract start i)
      let dotPrefixed := start > 0 && bs.get! (start - 1) == 0x2E -- '.'
      let ctorCtx := (prevNonWs == 0x7C || dotPrefixed) && ctorContextKeywords.contains tok -- '|'
      pendingAttr := false
      if pendingOpt == 1 then
        optName := tok
        pendingOpt := 2
      else if pendingOpt == 2 then
        if let some msg := checkSetOption optName tok then
          errs := errs.push s!"HYGIENE_FORBIDDEN_SET_OPTION({path}:{lineNo}: {msg})"
        pendingOpt := 0
        optName := ""
      else if tok == "set_option" then
        pendingOpt := 1
        optName := ""
      else if !ctorCtx && bannedKeywords.contains tok then
        errs := errs.push s!"HYGIENE_FORBIDDEN_TOKEN({path}:{lineNo}: {tok})"
      else if attrDepth > 0 && bannedAttrs.contains tok then
        errs := errs.push s!"HYGIENE_FORBIDDEN_ATTR({path}:{lineNo}: @[{tok}])"
      else if tok == "implemented_by" || tok == "extern" then
        errs := errs.push s!"HYGIENE_FORBIDDEN_ATTR_TOKEN({path}:{lineNo}: {tok})"
      else if !dotPrefixed && tok == "attribute" then
        pendingAttr := true
      prevNonWs := 0x61 -- 'a' (identifier sentinel; distinct from '|' / 0x7C)
    else
      if pendingOpt > 0 then
        errs := pushPendingOptErr errs path lineNo pendingOpt optName "<non-ident>"
        pendingOpt := 0
        optName := ""
      let openAttrBracket := pendingAttr || attrDepth > 0
      pendingAttr := false
      if b == 0x40 && i + 1 < n && bs.get! (i + 1) == 0x5B then -- "@["
        attrDepth := attrDepth + 1
        prevNonWs := 0x5B -- '['
        i := i + 2
      else if b == 0x5B && openAttrBracket then -- '['
        attrDepth := attrDepth + 1
        prevNonWs := 0x5B -- '['
        i := i + 1
      else if b == 0x5D then -- ']'
        if attrDepth > 0 then attrDepth := attrDepth - 1
        prevNonWs := 0x5D -- ']'
        i := i + 1
      else if b == 0x23 then -- '#'
        let start := i
        i := i + 1
        while i < n && isIdentByte (bs.get! i) do
          i := i + 1
        let tok := String.fromUTF8! (bs.extract start i)
        if bannedHashCmds.contains tok && !(allowEval && tok == "#eval") then
          errs := errs.push s!"HYGIENE_FORBIDDEN_TOKEN({path}:{lineNo}: {tok})"
        prevNonWs := 0x23 -- '#'
      else
        prevNonWs := b
        i := i + 1
  if pendingOpt > 0 then
    errs := pushPendingOptErr errs path lineNo pendingOpt optName "<non-ident>"
  return errs

private def isUpExamplesRelPath : List String → Bool
  | "UPProtocol" :: "Examples" :: _ :: _ => true
  | _ => false

private partial def collectLeanFiles (dir : FilePath) (relRev : List String := []) :
    IO (Array (FilePath × List String)) := do
  if !(← dir.isDir) then return #[]
  let mut out : Array (FilePath × List String) := #[]
  for entry in (← dir.readDir) do
    if [".lake", ".git", "target", "build"].contains entry.fileName then continue
    let p := entry.path
    let nextRel := entry.fileName :: relRev
    if ← p.isDir then out := out ++ (← collectLeanFiles p nextRel)
    else if p.extension == some "lean" then out := out.push (p, nextRel.reverse)
  return out

def auditSourceDir (dir : FilePath) (workers : Nat)
    (allowExamplesEval : Bool := false) : IO (Array String) := do
  let files := (← collectLeanFiles dir).qsort fun a b => a.1.toString < b.1.toString
  return (← parMapBounded workers files fun (p, rel) =>
    auditLeanSourceFile p (allowEval := allowExamplesEval && isUpExamplesRelPath rel)).foldl
    (init := #[]) (· ++ ·)

/-! ### 2. `proofs` Mode: `<Gen>.Funs` Coverage, Anti-Vacuity & Wire Neutrality -/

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
    returning `Aeneas.Std.ControlFlow`). NEVER exempts `PartialEq`, `From`/`TryFrom`,
    `Ord`/`PartialOrd`, custom trait impls, or user `.default` logic. -/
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

/-- True iff `d` is a pure Aeneas trait-dictionary record (`*.Insts.<Trait>`) whose value is a
    single-constructor structure referencing at least one `<Gen>.Funs` def and where every
    non-type constructor field is a pure covered `<Gen>.Funs` ref / plumbing / projection. -/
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

private def stdTrivialUnfold : NameSet :=
  #[`trivial, `id, `optParam, `outParam, `autoParam].foldl (init := {}) NameSet.insert

private def canDeltaUnfold (pEnv : Environment) (genFunSet : Std.HashSet Name) (c : Name) : Bool :=
  if genFunSet.contains c then false
  else if stdTrivialUnfold.contains c then true
  else (ownerMod? pEnv c).any isLocalProofMod

/-- Bounded pure head reduction (beta/zeta/proj + local proof-module delta unfolding) so trivial
    wrapper aliases (`def R _ _ := True`, `def mkR := trivial`) cannot hide from anti-vacuity. -/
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

private def isTrivialPropInductive (pEnv : Environment) (indName : Name) : Bool :=
  match pEnv.find? indName with
  | some (.inductInfo iv) =>
    iv.numIndices == 0 && isPropFormerType iv.type &&
    iv.ctors.any fun ctorName =>
      match pEnv.find? ctorName with
      | some (.ctorInfo cv) => cv.numFields == 0
      | _ => false
  | _ => false

private partial def natLitVal? (pEnv : Environment) (genFunSet : Std.HashSet Name)
    (e : Expr) (fuel : Nat := 32) : Option Nat :=
  match fuel with
  | 0 => none
  | fuel + 1 =>
    let e := whnfHead pEnv genFunSet e
    match e with
    | .lit (.natVal n) => some n
    | .const `Nat.zero _ => some 0
    | _ =>
      let fn := e.getAppFn.consumeMData
      let args := e.getAppArgs
      if fn.isConstOf `Nat.succ && args.size == 1 then
        (natLitVal? pEnv genFunSet args[0]! fuel).map (· + 1)
      else if fn.isConstOf `OfNat.ofNat && args.size == 3 &&
              args[0]!.consumeMData.isConstOf `Nat then
        natLitVal? pEnv genFunSet args[1]! fuel
      else none

private def areDistinctGroundVals (pEnv : Environment) (genFunSet : Std.HashSet Name)
    (a b : Expr) : Bool :=
  let a := whnfHead pEnv genFunSet a
  let b := whnfHead pEnv genFunSet b
  match natLitVal? pEnv genFunSet a, natLitVal? pEnv genFunSet b with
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

private partial def isFreshWitnessPattern (pEnv : Environment) (genFunSet : Std.HashSet Name)
    (binderStack : List Nat) (existVars forbidden : Std.HashSet Nat)
    (e : Expr) (seen : Std.HashSet Nat := {}) : Option (Std.HashSet Nat) :=
  let e := whnfHead pEnv genFunSet e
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
      match isFreshWitnessPattern pEnv genFunSet binderStack existVars forbidden args[2]! seen with
      | some seen1 =>
        isFreshWitnessPattern pEnv genFunSet binderStack existVars forbidden args[3]! seen1
      | none => none
    else none

private def isUnconstrainedWitnessEq (pEnv : Environment) (genFunSet : Std.HashSet Name)
    (binderStack : List Nat) (existVars otherAtomVars : Std.HashSet Nat) (e : Expr) : Bool :=
  let (_, fn, args) := whnfApp pEnv genFunSet e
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
    (isFreshWitnessPattern pEnv genFunSet binderStack existVars forbidL lhs).isSome ||
    (isFreshWitnessPattern pEnv genFunSet binderStack existVars forbidR rhs).isSome

private structure ConjAtom where
  expr        : Expr
  binderStack : List Nat
  vars        : Std.HashSet Nat
  deriving Inhabited

private partial def peelForalls (pEnv : Environment) (genFunSet : Std.HashSet Name)
    (e : Expr) (hyps : Array (Expr × Nat) := #[])
    (binderStack : List Nat := []) (nextId : Nat := 0) :
    Array Expr × Expr × List Nat × Nat :=
  let e := whnfHead pEnv genFunSet e
  match e with
  | .forallE _ d b _ =>
    peelForalls pEnv genFunSet b (hyps.push (d, nextId)) (nextId :: binderStack) (nextId + 1)
  | _ =>
    let normHyps := hyps.map fun (d, depth) => d.liftLooseBVars 0 (nextId - depth)
    (normHyps, e, binderStack, nextId)

private partial def isFalseConcl (pEnv : Environment) (genFunSet : Std.HashSet Name)
    (e : Expr) : Bool :=
  let (_, fn, args) := whnfApp pEnv genFunSet e
  fn.isConstOf `False || fn.isConstOf `Empty || fn.isConstOf `PEmpty ||
  (fn.isConstOf `And && args.size == 2 &&
    (isFalseConcl pEnv genFunSet args[0]! || isFalseConcl pEnv genFunSet args[1]!)) ||
  (fn.isConstOf `Exists && args.size == 2 &&
    match args[1]!.consumeMData with
    | .lam _ _ body _ => isFalseConcl pEnv genFunSet body
    | _ => false)

mutual
  private partial def collectConjAtoms (pEnv : Environment) (genFunSet : Std.HashSet Name)
      (binderStack : List Nat) (nextId : Nat) (existVars : Std.HashSet Nat) (e : Expr)
      (acc : Array ConjAtom := #[]) : Array ConjAtom × Nat × Std.HashSet Nat :=
    let (e, fn, args) := whnfApp pEnv genFunSet e
    if fn.isConstOf `And && args.size == 2 then
      let (acc1, id1, ev1) :=
        collectConjAtoms pEnv genFunSet binderStack nextId existVars args[0]! acc
      collectConjAtoms pEnv genFunSet binderStack id1 ev1 args[1]! acc1
    else if fn.isConstOf `Exists && args.size == 2 then
      match args[1]!.consumeMData with
      | .lam _ _ body _ =>
        collectConjAtoms pEnv genFunSet (nextId :: binderStack) (nextId + 1)
          (existVars.insert nextId) body acc
      | _ =>
        (acc.push { expr := e, binderStack, vars := collectFreeVarIds binderStack 0 e },
         nextId, existVars)
    else if fn.isConstOf `Or && args.size == 2 then
      if isFalseConcl pEnv genFunSet args[0]! then
        collectConjAtoms pEnv genFunSet binderStack nextId existVars args[1]! acc
      else if isFalseConcl pEnv genFunSet args[1]! then
        collectConjAtoms pEnv genFunSet binderStack nextId existVars args[0]! acc
      else
        (acc.push { expr := e, binderStack, vars := collectFreeVarIds binderStack 0 e },
         nextId, existVars)
    else if e.isForall then
      match e with
      | .forallE _ d b _ =>
        if isTrivialConcl pEnv genFunSet d then
          collectConjAtoms pEnv genFunSet (nextId :: binderStack) (nextId + 1) existVars b acc
        else
          (acc.push { expr := e, binderStack, vars := collectFreeVarIds binderStack 0 e },
           nextId, existVars)
      | _ =>
        (acc.push { expr := e, binderStack, vars := collectFreeVarIds binderStack 0 e },
         nextId, existVars)
    else
      (acc.push { expr := e, binderStack, vars := collectFreeVarIds binderStack 0 e },
       nextId, existVars)

  private partial def isAbsurdHyp (pEnv : Environment) (genFunSet : Std.HashSet Name)
      (h : Expr) : Bool :=
    let (_, fn, args) := whnfApp pEnv genFunSet h
    if fn.isConstOf `False || fn.isConstOf `Empty || fn.isConstOf `PEmpty then true
    else if fn.isConstOf `Not && args.size == 1 then isTrivialConcl pEnv genFunSet args[0]!
    else if fn.isConstOf `Eq && args.size == 3 then
      areDistinctGroundVals pEnv genFunSet args[1]! args[2]!
    else if fn.isConstOf `HEq && args.size == 4 then
      Expr.equal (whnfHead pEnv genFunSet args[0]!) (whnfHead pEnv genFunSet args[2]!) &&
      areDistinctGroundVals pEnv genFunSet args[1]! args[3]!
    else if fn.isConstOf `Nat.lt && args.size == 2 then
      match natLitVal? pEnv genFunSet args[0]!, natLitVal? pEnv genFunSet args[1]! with
      | some x, some y => x >= y
      | _, _ => false
    else if fn.isConstOf `LT.lt && args.size == 4 && args[0]!.consumeMData.isConstOf `Nat then
      match natLitVal? pEnv genFunSet args[2]!, natLitVal? pEnv genFunSet args[3]! with
      | some x, some y => x >= y
      | _, _ => false
    else if fn.isConstOf `Nat.le && args.size == 2 then
      match natLitVal? pEnv genFunSet args[0]!, natLitVal? pEnv genFunSet args[1]! with
      | some x, some y => x > y
      | _, _ => false
    else if fn.isConstOf `LE.le && args.size == 4 && args[0]!.consumeMData.isConstOf `Nat then
      match natLitVal? pEnv genFunSet args[2]!, natLitVal? pEnv genFunSet args[3]! with
      | some x, some y => x > y
      | _, _ => false
    else false

  /-- Reject tautologies (`True`, 0-field `Prop` wrappers, `x = x`, `HEq x x`, `P ↔ P`, `False ↔ _`,
      vacuous `Or`, vacuous `∃ r, fn x = r`, `WP.spec _ (fun _ => True)`), unfolding local aliases. -/
  private partial def isTrivialConcl (pEnv : Environment) (genFunSet : Std.HashSet Name)
      (e : Expr) : Bool :=
    let (e, fn, args) := whnfApp pEnv genFunSet e
    if fn.isConstOf `True then true
    else if (match fn with | .const c _ => isTrivialPropInductive pEnv c | _ => false) then true
    else if fn.isConstOf `Eq && args.size == 3 then
      Expr.equal (whnfHead pEnv genFunSet args[1]!) (whnfHead pEnv genFunSet args[2]!)
    else if fn.isConstOf `HEq && args.size == 4 then
      Expr.equal (whnfHead pEnv genFunSet args[1]!) (whnfHead pEnv genFunSet args[3]!)
    else if fn.isConstOf `Iff && args.size == 2 then
      let a := whnfHead pEnv genFunSet args[0]!
      let b := whnfHead pEnv genFunSet args[1]!
      Expr.equal a b || isFalseConcl pEnv genFunSet a || isFalseConcl pEnv genFunSet b ||
      (isTrivialConcl pEnv genFunSet a && isTrivialConcl pEnv genFunSet b)
    else if fn.isConstOf `Or && args.size == 2 then
      isTrivialConcl pEnv genFunSet args[0]! || isTrivialConcl pEnv genFunSet args[1]!
    else if fn.isConstOf `And && args.size == 2 then
      isTrivialConcl pEnv genFunSet args[0]! && isTrivialConcl pEnv genFunSet args[1]!
    else if fn.isConstOf `Exists && args.size == 2 then
      let (atoms, _, existVars) := collectConjAtoms pEnv genFunSet [] 0 {} e
      let active := eliminateVacuousExistAtoms pEnv genFunSet atoms existVars
      !atoms.isEmpty && !(active.any id)
    else if (fn.isConstOf `Aeneas.Std.WP.spec || fn.isConstOf `Aeneas.Std.WP.dspec) &&
            args.size >= 3 then
      match args[args.size - 1]!.consumeMData with
      | .lam _ _ body _ => isTrivialConcl pEnv genFunSet body
      | _ => false
    else if e.isForall then
      match e with
      | .forallE _ d b _ =>
        isAbsurdHyp pEnv genFunSet d || isTrivialConcl pEnv genFunSet b
      | _ => false
    else false

  private partial def eliminateVacuousExistAtoms (pEnv : Environment)
      (genFunSet : Std.HashSet Name) (atoms : Array ConjAtom)
      (existVars : Std.HashSet Nat) : Array Bool := Id.run do
    let mut active : Array Bool := atoms.map fun a => !isTrivialConcl pEnv genFunSet a.expr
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
              existVars otherVars atoms[i]!.expr then
            active := active.set! i false
            changed := true
    return active
end

private partial def flattenAndHyps (pEnv : Environment) (genFunSet : Std.HashSet Name)
    (e : Expr) (acc : Array Expr := #[]) : Array Expr :=
  let (e, fn, args) := whnfApp pEnv genFunSet e
  if fn.isConstOf `And && args.size == 2 then
    flattenAndHyps pEnv genFunSet args[1]! (flattenAndHyps pEnv genFunSet args[0]! acc)
  else acc.push e

private def hasContradictoryHyps (pEnv : Environment) (genFunSet : Std.HashSet Name)
    (hyps : Array Expr) : Bool := Id.run do
  let mut flat : Array Expr := #[]
  for h in hyps do flat := flattenAndHyps pEnv genFunSet h flat
  if flat.any (isAbsurdHyp pEnv genFunSet) then return true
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
         Expr.equal (whnfHead pEnv genFunSet argsi[0]!) hj then return true
      if fnj.isConstOf `Not && argsj.size == 1 &&
         Expr.equal (whnfHead pEnv genFunSet argsj[0]!) hi then return true
      if fni.isConstOf `Eq && argsi.size == 3 && fnj.isConstOf `Eq && argsj.size == 3 then
        let a1 := whnfHead pEnv genFunSet argsi[1]!
        let b1 := whnfHead pEnv genFunSet argsi[2]!
        let a2 := whnfHead pEnv genFunSet argsj[1]!
        let b2 := whnfHead pEnv genFunSet argsj[2]!
        if (Expr.equal a1 a2 && areDistinctGroundVals pEnv genFunSet b1 b2) ||
           (Expr.equal a1 b2 && areDistinctGroundVals pEnv genFunSet b1 a2) ||
           (Expr.equal b1 a2 && areDistinctGroundVals pEnv genFunSet a1 b2) ||
           (Expr.equal b1 b2 && areDistinctGroundVals pEnv genFunSet a1 a2) then return true
  return false

private partial def isTrivialProofBody (pEnv : Environment) (genFunSet : Std.HashSet Name)
    (e : Expr) : Bool :=
  let e := whnfHead pEnv genFunSet e
  match e with
  | .lam _ _ b _ => isTrivialProofBody pEnv genFunSet b
  | _ =>
    match e.getAppFn.consumeMData with
    | .const c _ =>
      if c == `True.intro then true
      else match pEnv.find? c with
        | some (.ctorInfo cv) => cv.numFields == 0 && isTrivialPropInductive pEnv cv.induct
        | _ => false
    | _ => false

private def trivialConclReason (pEnv : Environment) (genFunSet : Std.HashSet Name)
    (e : Expr) : String :=
  let (_, fn, args) := whnfApp pEnv genFunSet e
  if fn.isConstOf `True then "tautological True conclusion"
  else if (match fn with | .const c _ => isTrivialPropInductive pEnv c | _ => false) then
    "tautological 0-field Prop conclusion"
  else if fn.isConstOf `Eq && args.size == 3 then "reflexive tautology (a = a)"
  else if fn.isConstOf `HEq && args.size == 4 then "reflexive HEq tautology"
  else if fn.isConstOf `Iff && args.size == 2 then "trivial or False-equivalence Iff conclusion"
  else if fn.isConstOf `Or && args.size == 2 then "tautological Or branch"
  else if fn.isConstOf `Exists && args.size == 2 then
    "unconstrained existential witness (e.g. ∃ r, fn x = r)"
  else if (fn.isConstOf `Aeneas.Std.WP.spec || fn.isConstOf `Aeneas.Std.WP.dspec) &&
          args.size >= 3 then
    "trivial WP.spec/dspec postcondition"
  else "tautological conclusion"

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

/-- True when a conjunct mentions `Result.fail` / `Result.div` without binding any non-failure
    result constructor (`Result.ok`, `WP.spec`, `WP.dspec`, `Except.ok`, `core.result.Result.*`). -/
private def isFailOnlyConjunct (e : Expr) : Bool :=
  let used := e.getUsedConstants
  used.any isFailConst &&
  !used.any fun c => isValueBinderConst c || c == `Aeneas.Std.WP.spec || c == `Aeneas.Std.WP.dspec

private partial def splitConjuncts (e : Expr) (acc : Array Expr := #[]) : Array Expr :=
  let e := e.consumeMData
  let fn := e.getAppFn
  let args := e.getAppArgs
  if fn.isConstOf `And && args.size == 2 then
    splitConjuncts args[1]! (splitConjuncts args[0]! acc)
  else if fn.isConstOf `Exists && args.size == 2 then
    match args[1]!.consumeMData with
    | .lam _ _ body _ => splitConjuncts body acc
    | _ => acc.push e
  else acc.push e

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

private partial def isDiscardOnlyConjunct (genFunSet : Std.HashSet Name) (e : Expr) : Bool :=
  let e := e.consumeMData
  let fn := e.getAppFn
  let args := e.getAppArgs
  if (fn.isConstOf `Aeneas.Std.WP.spec || fn.isConstOf `Aeneas.Std.WP.dspec) && args.size >= 3 then
    match args[args.size - 1]!.consumeMData with
    | .lam _ _ body _ =>
      let sub := splitConjuncts body
      !sub.isEmpty && sub.all (isDiscardOnlyConjunct genFunSet)
    | _ => false
  else
    let used := e.getUsedConstants
    if used.any isValueBinderConst then false
    else used.any isResultDiscardConst || appliesOptionDiscardToGen genFunSet e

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
def isSpecMod (m : Name) : Bool := m == `UPProtocol.Spec || (`UPProtocol.Spec).isPrefixOf m

private def matchesGenFuns (genPrefix? : Option Name) : Name → Bool
  | m@(.str parent "Funs") =>
    match genPrefix? with
    | some pfx => pfx == parent || pfx.isPrefixOf m
    | none => true
  | _ => false

private structure BridgeAtom where
  expr        : Expr
  binderStack : List Nat
  vars        : Std.HashSet Nat
  hasGen      : Bool
  hasSpec     : Bool
  deriving Inhabited

private def exprHasGen (genFunSet : Std.HashSet Name) (e : Expr) : Bool :=
  e.foldConsts false fun nm ok => ok || genFunSet.contains nm

private def exprHasSpec (pEnv : Environment) (e : Expr) : Bool :=
  e.foldConsts false fun nm ok => ok || (ownerMod? pEnv nm).any isSpecMod

private partial def collectBridgeAtoms (pEnv : Environment) (genFunSet : Std.HashSet Name)
    (binderStack : List Nat) (nextId : Nat)
    (outVars existVars : Std.HashSet Nat) (e : Expr)
    (acc : Array BridgeAtom := #[]) :
    Array BridgeAtom × Nat × Std.HashSet Nat × Std.HashSet Nat :=
  let (e, fn, args) := whnfApp pEnv genFunSet e
  if fn.isConstOf `And && args.size == 2 then
    let (acc1, id1, ov1, ev1) :=
      collectBridgeAtoms pEnv genFunSet binderStack nextId outVars existVars args[0]! acc
    collectBridgeAtoms pEnv genFunSet binderStack id1 ov1 ev1 args[1]! acc1
  else if fn.isConstOf `Exists && args.size == 2 then
    match args[1]!.consumeMData with
    | .lam _ _ body _ =>
      collectBridgeAtoms pEnv genFunSet (nextId :: binderStack) (nextId + 1)
        (outVars.insert nextId) (existVars.insert nextId) body acc
    | _ =>
      let okGen := !isDiscardOnlyConjunct genFunSet e && !isFailOnlyConjunct e
      (acc.push { expr := e, binderStack, vars := collectFreeVarIds binderStack 0 e,
                  hasGen := okGen && exprHasGen genFunSet e,
                  hasSpec := exprHasSpec pEnv e }, nextId, outVars, existVars)
  else if (fn.isConstOf `Aeneas.Std.WP.spec || fn.isConstOf `Aeneas.Std.WP.dspec) &&
          args.size >= 3 then
    let scrut := args[args.size - 2]!
    match args[args.size - 1]!.consumeMData with
    | .lam _ _ body _ =>
      let rid := nextId
      let scrutVars := (collectFreeVarIds binderStack 0 scrut).insert rid
      let scrutOk := !isFailOnlyConjunct scrut
      let scrutAtom : BridgeAtom := {
        expr := scrut, binderStack, vars := scrutVars,
        hasGen := scrutOk && exprHasGen genFunSet scrut,
        hasSpec := exprHasSpec pEnv scrut
      }
      collectBridgeAtoms pEnv genFunSet (rid :: binderStack) (nextId + 1)
        (outVars.insert rid) existVars body (acc.push scrutAtom)
    | _ =>
      let okGen := !isDiscardOnlyConjunct genFunSet e && !isFailOnlyConjunct e
      (acc.push { expr := e, binderStack, vars := collectFreeVarIds binderStack 0 e,
                  hasGen := okGen && exprHasGen genFunSet e,
                  hasSpec := exprHasSpec pEnv e }, nextId, outVars, existVars)
  else if e.isForall then
    match e with
    | .forallE _ d b _ =>
      if isTrivialConcl pEnv genFunSet d || isAbsurdHyp pEnv genFunSet d then
        (acc.push { expr := mkConst `True, binderStack, vars := {},
                    hasGen := false, hasSpec := false }, nextId, outVars, existVars)
      else
        collectBridgeAtoms pEnv genFunSet (nextId :: binderStack) (nextId + 1)
          outVars existVars b acc
    | _ => (acc, nextId, outVars, existVars)
  else if fn.isConstOf `Iff && args.size == 2 then
    let lhs := whnfHead pEnv genFunSet args[0]!
    let rhs := whnfHead pEnv genFunSet args[1]!
    if isFalseConcl pEnv genFunSet lhs || isFalseConcl pEnv genFunSet rhs ||
       isTrivialConcl pEnv genFunSet lhs || isTrivialConcl pEnv genFunSet rhs then
      (acc.push { expr := mkConst `True, binderStack, vars := {},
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
          if lhsHasGen then !isDiscardOnlyConjunct genFunSet lhs && !isFailOnlyConjunct lhs
          else !isDiscardOnlyConjunct genFunSet rhs && !isFailOnlyConjunct rhs
        if sharesVar && okGen then
          let allVars := lhsVars.fold (init := rhsVars) fun s v => s.insert v
          (acc.push { expr := e, binderStack, vars := allVars, hasGen := true, hasSpec := true },
           nextId, outVars, existVars)
        else
          let (acc1, id1, ov1, ev1) :=
            collectBridgeAtoms pEnv genFunSet binderStack nextId outVars existVars lhs acc
          collectBridgeAtoms pEnv genFunSet binderStack id1 ov1 ev1 rhs acc1
      else if lhs.getAppFn.isConstOf `And || rhs.getAppFn.isConstOf `And ||
              lhs.getAppFn.isConstOf `Exists || rhs.getAppFn.isConstOf `Exists then
        let (acc1, id1, ov1, ev1) :=
          collectBridgeAtoms pEnv genFunSet binderStack nextId outVars existVars lhs acc
        collectBridgeAtoms pEnv genFunSet binderStack id1 ov1 ev1 rhs acc1
      else
        let okGen := !isDiscardOnlyConjunct genFunSet e && !isFailOnlyConjunct e
        (acc.push { expr := e, binderStack, vars := collectFreeVarIds binderStack 0 e,
                    hasGen := okGen && (lhsHasGen || rhsHasGen),
                    hasSpec := lhsHasSpec || rhsHasSpec },
         nextId, outVars, existVars)
  else
    let okGen := !isDiscardOnlyConjunct genFunSet e && !isFailOnlyConjunct e
    let splitOr := fn.isConstOf `Or && args.size == 2 &&
      ((exprHasGen genFunSet args[0]! && !exprHasSpec pEnv args[0]! &&
        exprHasSpec pEnv args[1]! && !exprHasGen genFunSet args[1]!) ||
       (exprHasSpec pEnv args[0]! && !exprHasGen genFunSet args[0]! &&
        exprHasGen genFunSet args[1]! && !exprHasSpec pEnv args[1]!))
    (acc.push { expr := e, binderStack, vars := collectFreeVarIds binderStack 0 e,
                hasGen := !splitOr && okGen && exprHasGen genFunSet e,
                hasSpec := !splitOr && exprHasSpec pEnv e }, nextId, outVars, existVars)

/-- Compute the exact set of `<Gen>.Funs` definitions bridged to `UPProtocol.Spec.*` by `concl`.
    Honors Aeneas `∃ r, fn x = ok r ∧ spec_rel r ...` and `WP.spec (fn x) (fun r => ...)`
    while rejecting disconnected `Or`, unconstrained `∃ r, fn x = r`, and `And`-split
    `P(genFn) ∧ Q(specFn)` that fail to connect through an output-bound var (`v >= outVarMin`). -/
private def bridgedGenDefsInConcl (pEnv : Environment) (binderStack : List Nat) (outVarMin : Nat)
    (concl : Expr) (genFunSet : Std.HashSet Name) : Std.HashSet Name := Id.run do
  let c := whnfHead pEnv genFunSet concl
  if c.getAppFn.isConstOf `Or then return {}
  let (rawAtoms, _, outVars, existVars) :=
    collectBridgeAtoms pEnv genFunSet binderStack outVarMin {} {} c
  if rawAtoms.isEmpty || rawAtoms.any (fun a =>
      isTrivialConcl pEnv genFunSet a.expr || isFalseConcl pEnv genFunSet a.expr) then
    return {}
  let conjView := rawAtoms.map fun a => { expr := a.expr, binderStack := a.binderStack, vars := a.vars }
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
  nanodaRoots     : Array Name
  plumbingSkipped : Nat := 0
  errors          : Array String
  deriving Inhabited

/-- Run `proofs` mode: kernel checks + fail-closed `<Gen>.Funs` coverage + anti-vacuity / `.isOk`
    error-discard checks + transitive wire-neutrality + per-module/namespace joint bridges +
    optional source hygiene. -/
def runProofs (roots : Array Name) (genPrefix? : Option Name) (nonNeutral : Bool)
    (srcDirs : List FilePath) (exportFile? : Option FilePath) (emitStdout : Bool)
    (workers : Nat) : IO AuditResult := do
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
  let mut errs := rootErrs ++
    (← runKernelAudit pEnv localModIdxs workers (allowSafetyExampleLean := false))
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
  let mut dualRefThms := 0
  for idx in localModIdxs do
    let mod := pEnv.header.moduleNames[idx]!
    let isGenMod := matchesGenFuns genPrefix? mod ||
      match mod with
      | .str _ "Types" | .str _ "FunsExternal" | .str _ "TypesExternal" => true
      | _ => false
    if isGenMod then continue
    let proofNs := nameRootStr mod
    for ci in pEnv.header.moduleData[idx]!.constants do
      if let .thmInfo tv := ci then
        if Lean.isPrivateName tv.name || isAuxOrInternalName (Lean.privateToUserName tv.name) then
          continue
        let (hyps, concl, binderStack, nextId) := peelForalls pEnv genFunSet tv.type
        let refsGen := tv.type.foldConsts false fun c ok => ok || genFunSet.contains c
        let refsSpec := tv.type.foldConsts false fun c ok => ok || (ownerMod? pEnv c).any isSpecMod
        if refsGen && refsSpec then dualRefThms := dualRefThms + 1
        if hasContradictoryHyps pEnv genFunSet hyps then
          errs := errs.push <|
            s!"VACUOUS_ABSURD_HYP({tv.name}: contradictory or absurd hypothesis makes theorem " ++
            "vacuously true; fix theorem preconditions)"
        else if isTrivialConcl pEnv genFunSet concl || isTrivialProofBody pEnv genFunSet tv.value then
          let why :=
            if isTrivialConcl pEnv genFunSet concl then trivialConclReason pEnv genFunSet concl
            else "trivial proof body (True.intro / 0-field Prop constructor)"
          errs := errs.push <|
            s!"VACUOUS_TRIVIAL_THEOREM({tv.name}: {why}; prove a non-trivial behavioral or " ++
            "spec-bridge property; definitional 'gen x = spec x := rfl' is permitted)"
        else if refsGen || refsSpec then
          let (conjAtoms, _, existVars) := collectConjAtoms pEnv genFunSet binderStack nextId {} concl
          let activeMask := eliminateVacuousExistAtoms pEnv genFunSet conjAtoms existVars
          let mut conjs : Array Expr := #[]
          for i in [:conjAtoms.size] do
            if activeMask[i]! then conjs := conjs.push conjAtoms[i]!.expr
          if !conjAtoms.isEmpty && conjs.isEmpty then
            errs := errs.push <|
              s!"VACUOUS_TRIVIAL_THEOREM({tv.name}: unconstrained existential witness " ++
              "(e.g. ∃ r, fn x = r) or tautological conjuncts; prove a non-trivial behavioral or " ++
              "spec-bridge property; definitional 'gen x = spec x := rfl' is permitted)"
          else
            let hasDiscard := conjs.any (isDiscardOnlyConjunct genFunSet)
            let allDiscardOrFail := !conjs.isEmpty &&
              conjs.all fun c => isDiscardOnlyConjunct genFunSet c || isFailOnlyConjunct c
            if hasDiscard && allDiscardOrFail then
              errs := errs.push <|
                s!"ERROR_DISCARD_THEOREM({tv.name}: discard-only postcondition " ++
                "[.isOk/.isErr/.isSome/.isNone/.toOption]; bind the concrete ok/some value " ++
                "and assert its spec property)"
            else
              let functionalConjs := conjs.filter fun c =>
                !isTrivialConcl pEnv genFunSet c &&
                !isDiscardOnlyConjunct genFunSet c && !isFailOnlyConjunct c
              let mut thmGenRefs : Std.HashSet Name := {}
              for c in functionalConjs do
                thmGenRefs := c.foldConsts thmGenRefs fun nm s =>
                  if genFunSet.contains nm then s.insert nm else s
              for nm in thmGenRefs do
                referencedGenDefs := referencedGenDefs.insert nm
              if !thmGenRefs.isEmpty then
                let mut nsSet := proofNsRefs.getD proofNs {}
                for nm in thmGenRefs do nsSet := nsSet.insert nm
                proofNsRefs := proofNsRefs.insert proofNs nsSet
              if !functionalConjs.isEmpty then
                let bridged := bridgedGenDefsInConcl pEnv binderStack nextId concl genFunSet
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
        s!"UNREFERENCED_GEN_DEF({d}: not transitively covered by any public non-vacuous theorem " ++
        s!"postcondition reachable from [{rootsStr}]; helper defs, private theorems, hypotheses, " ++
        "and fail/.isOk-only specs do not count; add a public theorem (extract before writing " ++
        "proofs with 'up proofs --update --extract-only') or prune stale defs with " ++
        "'up proofs --update')"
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
        s!"NO_JOINT_BRIDGE_THEOREM(0/{dualRefThms} public theorems referencing both <Gen>.Funs " ++
        "and UPProtocol.Spec.* qualified; add a public non-vacuous theorem concluding " ++
        "'∃ r, gen x = ok r ∧ Spec...' or 'WP.spec (gen x) (fun r => Spec...)', " ++
        "not a top-level 'Or' or hypothesis-only 'gen x = ok r → Spec r')"
    for (ns, refDefs) in proofNsRefs.toArray.qsort (fun a b => a.1 < b.1) do
      if !proofNsBridged.contains ns then
        let unbridged := (refDefs.toArray.qsort Name.lt).filter fun d =>
          !bridgedClosed.contains d && !isAeneasPlumbingDef pEnv d && !coveredDicts.contains d &&
          (genFunMod.get? d).any bridgedGenMods.contains
        if !unbridged.isEmpty then
          let sample := unbridged[0]!
          errs := errs.push <|
            s!"NO_JOINT_BRIDGE_THEOREM(proof namespace {ns}: 0 public joint bridge theorems to " ++
            s!"UPProtocol.Spec.* for unbridged defs such as {sample}; add a public non-vacuous " ++
            "theorem concluding '∃ r, gen x = ok r ∧ Spec...' or 'WP.spec (gen x) (fun r => Spec...)', " ++
            "not a top-level 'Or' or hypothesis-only 'gen x = ok r → Spec r')"
  for dir in srcDirs.eraseDups do
    errs := errs ++ (← auditSourceDir dir workers (allowExamplesEval := false))
  return {
    mode := "proofs", roots, modulesCount := localModIdxs.size,
    nanodaRoots, plumbingSkipped, errors := errs
  }

/-! ### 3. `spec-audit` Mode: `UPProtocol` Layering, Wire Neutrality & Hygiene -/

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
          match rest with | "Wires" :: sub :: _ => neutralProfileWireSubs.contains sub | _ => false)))
    | _ => false

/-- Check `UPProtocol` role/layer DAG monotonicity, `UPProtocol ↛ UPProtocolCI`, and wire neutrality. -/
def auditUpLayering (pEnv : Environment) (targetModIdxs : Array Nat) : Array String := Id.run do
  let mut errs : Array String := #[]
  let mut seenClassErrs : Std.HashSet String := {}
  let mut wireOf : Std.HashMap Name Name := {}
  for idx in [:pEnv.header.moduleNames.size] do
    let m := pEnv.header.moduleNames[idx]!
    if isConcreteWireMod m then
      wireOf := wireOf.insert m m
    else
      for imp in pEnv.header.moduleData[idx]!.imports do
        if let some w := wireOf.get? imp.module then
          wireOf := wireOf.insert m w
          break
  for idx in targetModIdxs do
    let mod := pEnv.header.moduleNames[idx]!
    if isUpCiMod mod then continue
    match classifyUpMod mod with
    | .error e =>
      if !seenClassErrs.contains e then
        seenClassErrs := seenClassErrs.insert e
        errs := errs.push e
    | .ok (srcL, srcR) =>
      for imp in pEnv.header.moduleData[idx]!.imports do
        let dst := imp.module
        if isUpCiMod dst then
          errs := errs.push s!"LAYERING_CI_LEAK({mod} -> {dst})"
        else
          if isNeutralSpecRoot mod then
            if let some w := wireOf.get? dst then
              let chain := if w == dst then s!"{dst}" else s!"{dst} ->* {w}"
              errs := errs.push s!"LAYERING_WIRE_IN_NEUTRAL({mod} -> {chain})"
          if isUpMod dst then
            match classifyUpMod dst with
            | .error e =>
              if !seenClassErrs.contains e then
                seenClassErrs := seenClassErrs.insert e
                errs := errs.push e
            | .ok (dstL, dstR) =>
              if !allowedRole srcR dstR then
                errs := errs.push <|
                  s!"LAYERING_ROLE_VIOLATION({mod} -> {dst}: " ++
                  s!"role {roleName srcR} cannot import {roleName dstR})"
              if !allowedLayer srcL dstL then
                errs := errs.push <|
                  s!"LAYERING_RANK_VIOLATION({mod} -> {dst}: " ++
                  s!"[{layerName srcL}:{layerRank srcL} -> {layerName dstL}:{layerRank dstL}])"
  return errs

/-- Run `spec-audit` mode: load env, immediately flush `ROOTS_READY`, then run parallel kernel
    soundness + layering + optional source hygiene. -/
def runSpecAudit (roots : Array Name) (srcDirs : List FilePath) (exportFile? : Option FilePath)
    (emitStdout : Bool) (workers : Nat) (pruneRoots : Bool := false) : IO AuditResult := do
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
    (← runKernelAudit pEnv targetModIdxs workers (allowSafetyExampleLean := true))
  errs := errs ++ auditUpLayering pEnv targetModIdxs
  if targetModIdxs.isEmpty then
    let rs := ", ".intercalate (outRoots.toList.map Name.toString)
    errs := errs.push <|
      s!"ZERO_MODULES_AUDITED(spec-audit found 0 UPProtocol/UPProtocolCI modules for roots [{rs}]; " ++
      "run `lake build` and pass a UPProtocol root or --project <up-spec-lean4-dir>)"
  for dir in srcDirs.eraseDups do
    errs := errs ++ (← auditSourceDir dir workers (allowExamplesEval := true))
  return { mode := "spec-audit", roots := outRoots, modulesCount := targetModIdxs.size,
           nanodaRoots, errors := errs }

end UpLeanCheck.Modes
