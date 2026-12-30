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

/-- Match Lean 4 raw string literal prefix `r#*"` (0 or more `#` bytes followed by `"`).
    Returns `(hashCount, bodyStartIdx)` when `bs` at `i` starts a raw string literal. -/
private def matchRawStrStart? (bs : ByteArray) (i : Nat) : Option (Nat × Nat) :=
  let n := bs.size
  if i + 1 >= n || bs.get! i != 0x72 then none -- 'r'
  else Id.run do
    let mut j := i + 1
    while j < n && bs.get! j == 0x23 do -- '#'
      j := j + 1
    if j < n && bs.get! j == 0x22 then -- '"'
      return some (j - (i + 1), j + 1)
    else
      return none

/-- True when `bs` at `i` closes a raw string literal with `"` followed by `hashes` `#` bytes. -/
private def matchesRawStrEnd (bs : ByteArray) (i hashes : Nat) : Bool :=
  if i + hashes >= bs.size || bs.get! i != 0x22 then false -- '"'
  else Id.run do
    for k in [:hashes] do
      if bs.get! (i + 1 + k) != 0x23 then return false -- '#'
    return true

private inductive LexState where
  | code
  | lineComment
  | blockComment (startLine depth : Nat)
  | str (startLine : Nat) (interp : Bool)
  | rawStr (startLine hashes : Nat)
  | escapedIdent (startLine : Nat)

/-- Strip `--` line comments, nested `/- ... -/` block/doc comments, `'...'` character literals,
    `"..."` string literals, `<ident>!"..."` interpolated strings (scanning `{ ... }` expressions
    recursively), and `r#*"..."#*` raw string literals directly over UTF-8 bytes while preserving
    `\n` line numbers and guillemet-escaped identifiers `«...»`. Returns an optional
    `(startLine, reason)` when EOF is reached inside an unclosed lexical construct. -/
def stripLeanCommentsAndStringsChecked (raw : String) : ByteArray × Option (Nat × String) := Id.run do
  let bs := raw.toUTF8
  let n := bs.size
  let mut out := ByteArray.emptyWithCapacity n
  let mut i := 0
  let mut lineNo := 1
  let mut state : LexState := .code
  let mut interpStack : Array (Nat × Nat) := #[]
  while i < n do
    let b := bs.get! i
    match state with
    | .lineComment =>
      if b == 0x0A then -- '\n'
        state := .code
        out := out.push 0x0A
        lineNo := lineNo + 1
      i := i + 1
    | .blockComment sLine depth =>
      if b == 0x2F && i + 1 < n && bs.get! (i + 1) == 0x2D then -- "/-"
        state := .blockComment sLine (depth + 1)
        i := i + 2
      else if b == 0x2D && i + 1 < n && bs.get! (i + 1) == 0x2F then -- "-/"
        if depth <= 1 then
          state := .code
          out := out.push 0x20 -- ' '
        else
          state := .blockComment sLine (depth - 1)
        i := i + 2
      else
        if b == 0x0A then -- '\n'
          out := out.push 0x0A
          lineNo := lineNo + 1
        i := i + 1
    | .rawStr _ hashes =>
      if matchesRawStrEnd bs i hashes then
        state := .code
        out := out.push 0x20 -- ' '
        i := i + 1 + hashes
      else
        if b == 0x0A then -- '\n'
          out := out.push 0x0A
          lineNo := lineNo + 1
        i := i + 1
    | .str sLine interp =>
      if b == 0x5C && i + 1 < n then -- '\\' escape
        if bs.get! (i + 1) == 0x0A then -- '\n'
          out := out.push 0x0A
          lineNo := lineNo + 1
        i := i + 2
      else if b == 0x5C then -- trailing '\\' at EOF
        i := i + 1
      else if b == 0x22 then -- '"'
        state := .code
        out := out.push 0x20 -- ' '
        i := i + 1
      else if interp && b == 0x7B then -- '{' enters interpolated expression
        interpStack := interpStack.push (sLine, 1)
        state := .code
        out := out.push 0x20 -- ' '
        i := i + 1
      else
        if b == 0x0A then -- '\n'
          out := out.push 0x0A
          lineNo := lineNo + 1
        i := i + 1
    | .escapedIdent _ =>
      if b == 0xC2 && i + 1 < n && bs.get! (i + 1) == 0xBB then -- '»'
        out := out.push 0xC2
        out := out.push 0xBB
        state := .code
        i := i + 2
      else
        out := out.push b
        if b == 0x0A then lineNo := lineNo + 1
        i := i + 1
    | .code =>
      if b == 0x0A then -- '\n'
        out := out.push 0x0A
        lineNo := lineNo + 1
        i := i + 1
      else if b == 0x2D && i + 1 < n && bs.get! (i + 1) == 0x2D then -- "--"
        state := .lineComment
        out := out.push 0x20 -- ' '
        i := i + 2
      else if b == 0x2F && i + 1 < n && bs.get! (i + 1) == 0x2D then -- "/-"
        state := .blockComment lineNo 1
        out := out.push 0x20 -- ' '
        i := i + 2
      else if b == 0xC2 && i + 1 < n && bs.get! (i + 1) == 0xAB then -- '«'
        out := out.push 0xC2
        out := out.push 0xAB
        state := .escapedIdent lineNo
        i := i + 2
      else if b == 0x7B && !interpStack.isEmpty then -- '{' inside interpolated expression
        let (sLine, bd) := interpStack.back!
        interpStack := interpStack.pop.push (sLine, bd + 1)
        out := out.push b
        i := i + 1
      else if b == 0x7D && !interpStack.isEmpty then -- '}' inside/closing interpolated expression
        let (sLine, bd) := interpStack.back!
        interpStack := interpStack.pop
        if bd <= 1 then
          state := .str sLine true
          out := out.push 0x20 -- ' '
        else
          interpStack := interpStack.push (sLine, bd - 1)
          out := out.push b
        i := i + 1
      else if b == 0x72 && (i == 0 || (!isIdentByte (bs.get! (i - 1)) && bs.get! (i - 1) != 0x2E)) then
        match matchRawStrStart? bs i with
        | some (hashes, bodyStart) =>
          state := .rawStr lineNo hashes
          out := out.push 0x22 -- '"' (string sentinel for set_option)
          i := bodyStart
        | none =>
          out := out.push b
          i := i + 1
      else if b == 0x27 && (i == 0 || !isCharLitPrevIdentByte (bs.get! (i - 1))) then -- '\''
        match matchCharLitEnd? bs i with
        | some nextIdx =>
          out := out.push 0x20 -- ' '
          i := nextIdx
        | none =>
          out := out.push b
          i := i + 1
      else if b == 0x22 then -- '"'
        let isInterp :=
          i >= 2 && bs.get! (i - 1) == 0x21 &&
          isIdentByte (bs.get! (i - 2)) && bs.get! (i - 2) != 0x21
        state := .str lineNo isInterp
        out := out.push 0x22 -- '"' (string sentinel for set_option)
        i := i + 1
      else
        out := out.push b
        i := i + 1
  let unclosed? : Option (Nat × String) :=
    match state with
    | .blockComment sLine _ => some (sLine, "unclosed block comment")
    | .rawStr sLine _ => some (sLine, "unclosed raw string literal")
    | .str sLine true => some (sLine, "unclosed interpolated string literal")
    | .str sLine false => some (sLine, "unclosed string literal")
    | .escapedIdent sLine => some (sLine, "unclosed escaped identifier")
    | .code | .lineComment =>
      if !interpStack.isEmpty then
        let (sLine, _) := interpStack.back!
        some (sLine, "unclosed interpolated string expression")
      else none
  return (out, unclosed?)

/-- Strip comments and string/char literals while preserving line numbers. -/
def stripLeanCommentsAndStrings (raw : String) : ByteArray :=
  (stripLeanCommentsAndStringsChecked raw).1

private def bannedKeywords : Array String := #[
  "sorry", "admit", "axiom", "unsafe", "partial", "native_decide",
  "opaque", "initialize", "builtin_initialize",
  "elab", "elab_rules", "macro", "macro_rules",
  "run_cmd", "run_elab", "run_tac"]
private def bannedHashCmds : Array String := #["#eval", "#eval!"]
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
def auditLeanSourceFile (path : FilePath) (allowEval : Bool := false)
    (forbidNoncomputable : Bool := false) : IO (Array String) := do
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
  let (bs, unclosed?) := stripLeanCommentsAndStringsChecked raw
  if let some (uLine, uReason) := unclosed? then
    errs := errs.push s!"HYGIENE_UNCLOSED_LEXICAL_STATE({path}:{uLine}: {uReason})"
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
      else if forbidNoncomputable && !ctorCtx && tok == "noncomputable" then
        errs := errs.push <|
          s!"HYGIENE_SPEC_NONCOMPUTABLE({path}:{lineNo}: noncomputable is forbidden in UPProtocol/Spec/)"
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

private def hasAdjacentPair (a b : String) : List String → Bool
  | x :: y :: rest => (x == a && y == b) || hasAdjacentPair a b (y :: rest)
  | _ => false

private def isUpSpecPath (path : FilePath) (rel : List String) : Bool :=
  match rel with
  | "UPProtocol" :: "Spec" :: _ => true
  | _ => hasAdjacentPair "UPProtocol" "Spec" path.components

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

private def relPathToModName? (rel : List String) : Option Name :=
  match rel.reverse with
  | [] => none
  | file :: revInit =>
    if file.endsWith "External_Template.lean" || (revInit.isEmpty && file == "lakefile.lean") then
      none
    else match (FilePath.mk file).fileStem with
      | some stem =>
        if stem.isEmpty then none
        else
          let segs := revInit.reverse ++ [stem]
          parseModName? (".".intercalate segs)
      | none => none

/-- Check that every `.lean` source file under a Lake project directory is loaded into `pEnv`
    (preventing silent skipping of unimported / unbuilt orphan files). -/
def auditOrphanLeanFiles (projectDirs : List FilePath) (pEnv : Environment) : IO (Array String) := do
  let mut loaded : Std.HashSet Name := {}
  for m in pEnv.header.moduleNames do
    loaded := loaded.insert m
  let mut errs : Array String := #[]
  for dir in projectDirs.eraseDups do
    let isLakeRoot := (← (dir / "lakefile.toml").pathExists) || (← (dir / "lakefile.lean").pathExists)
    if !isLakeRoot then continue
    let files := (← collectLeanFiles dir).qsort fun a b => a.1.toString < b.1.toString
    for (p, rel) in files do
      if let some mod := relPathToModName? rel then
        if !loaded.contains mod then
          errs := errs.push <|
            s!"ORPHAN_LEAN_FILE({p}: module {mod} is on disk but not imported/built into audited " ++
            "modules; import it from the root or remove the unused file)"
  return errs

def auditSourceDir (dir : FilePath) (workers : Nat)
    (allowExamplesEval : Bool := false) (checkSpecNoncomputable : Bool := false) : IO (Array String) := do
  if !(← dir.isDir) then
    return #[s!"HYGIENE_MISSING_SRC_DIR({dir})"]
  let files := (← collectLeanFiles dir).qsort fun a b => a.1.toString < b.1.toString
  return (← parMapBounded workers files fun (p, rel) =>
    auditLeanSourceFile p
      (allowEval := allowExamplesEval && isUpExamplesRelPath rel)
      (forbidNoncomputable := checkSpecNoncomputable && isUpSpecPath p rel)).foldl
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
  #[`trivial, `id, `Function.const, `optParam, `outParam, `autoParam].foldl
    (init := {}) NameSet.insert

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

/-- Extract the body of a unary predicate (`Exists P` or `WP.spec`/`WP.dspec` postcondition)
    under one fresh binder (`bvar 0`), reducing lambdas or eta-expanding partial applications. -/
private def extractPredBody (pEnv : Environment) (genFunSet : Std.HashSet Name)
    (pred : Expr) : Expr :=
  match whnfHead pEnv genFunSet pred with
  | .lam _ _ body _ => body
  | p => whnfHead pEnv genFunSet (Expr.app (p.liftLooseBVars 0 1) (.bvar 0))

private def liftHyps (hyps : Array Expr) (amount : Nat := 1) : Array Expr :=
  if amount == 0 || hyps.isEmpty then hyps
  else hyps.map (·.liftLooseBVars 0 amount)

private partial def flattenAndHyps (pEnv : Environment) (genFunSet : Std.HashSet Name)
    (e : Expr) (acc : Array Expr := #[]) : Array Expr :=
  let (e, fn, args) := whnfApp pEnv genFunSet e
  if fn.isConstOf `And && args.size == 2 then
    flattenAndHyps pEnv genFunSet args[1]! (flattenAndHyps pEnv genFunSet args[0]! acc)
  else acc.push e

private def flattenHyps (pEnv : Environment) (genFunSet : Std.HashSet Name)
    (hyps : Array Expr) : Array Expr := Id.run do
  let mut flat : Array Expr := #[]
  for h in hyps do flat := flattenAndHyps pEnv genFunSet h flat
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
    (e : Expr) (k : Nat := 0) (guards : Array Expr := #[]) (fuel : Nat := 64) :
    Nat × Array Expr × Expr :=
  match fuel with
  | 0 => (k, guards, e)
  | fuel + 1 =>
    let e := whnfHead pEnv genFunSet e
    match e with
    | .forallE _ d b _ =>
      if b.hasLooseBVar 0 then
        peelForallHyp pEnv genFunSet b (k + 1) (guards.map (·.liftLooseBVars 0 1)) fuel
      else
        peelForallHyp pEnv genFunSet (b.lowerLooseBVars 1 1) k (guards.push d) fuel
    | _ => (k, guards, e)

private def isPatVar (k : Nat) (e : Expr) : Bool :=
  match e.consumeMData with
  | .bvar idx => idx < k
  | _ => false

/-- First-order pattern match of `pat` (with `k` universal pattern vars at `bvar 0..k-1`)
    against `target`, preserving outer context indices (`idx >= depth + k` maps to `idx - k`). -/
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

/-- Instantiate `k` universal pattern vars (`bvar depth..depth+k-1`) using `env` and lower outer
    context indices (`idx >= depth + k` maps to `idx - k`). Returns `none` if any pattern var is unbound. -/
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
  hyps        : Array Expr := #[]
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
    (e : Expr) (fuel : Nat := 64) : Bool :=
  match fuel with
  | 0 => false
  | fuel + 1 =>
    let (_, fn, args) := whnfApp pEnv genFunSet e
    fn.isConstOf `False || fn.isConstOf `Empty || fn.isConstOf `PEmpty ||
    (fn.isConstOf `And && args.size == 2 &&
      (isFalseConcl pEnv genFunSet args[0]! fuel || isFalseConcl pEnv genFunSet args[1]! fuel)) ||
    (fn.isConstOf `Exists && args.size == 2 &&
      isFalseConcl pEnv genFunSet (extractPredBody pEnv genFunSet args[1]!) fuel)

mutual
  private partial def matchForallHypBody (pEnv : Environment) (genFunSet : Std.HashSet Name)
      (hyps : Array Expr) (k : Nat) (guards : Array Expr) (hBody atom : Expr)
      (fuel : Nat := 8) : Bool :=
    match fuel with
    | 0 => false
    | fuel + 1 =>
      let (a, afn, aargs) := whnfApp pEnv genFunSet atom
      let (h, hfn, hargs) := whnfApp pEnv genFunSet hBody
      if h.isBVar then false
      else if hfn.isConstOf `And && hargs.size == 2 then
        matchForallHypBody pEnv genFunSet hyps k guards hargs[0]! a fuel ||
        matchForallHypBody pEnv genFunSet hyps k guards hargs[1]! a fuel
      else if h.isForall then
        let (k', guards', hBody') := peelForallHyp pEnv genFunSet h k guards
        matchForallHypBody pEnv genFunSet hyps k' guards' hBody' a fuel
      else
        let guardsOk (env? : Option (Array (Option Expr))) : Bool :=
          match env? with
          | none => false
          | some env =>
            guards.all fun g =>
              match substForallEnv k 0 env g with
              | some g' => isTrivialConcl pEnv genFunSet hyps g' fuel
              | none => false
        let init := Array.replicate k (none : Option Expr)
        if afn.isConstOf `Eq && aargs.size == 3 && hfn.isConstOf `Eq && hargs.size == 3 then
          let hl := whnfHead pEnv genFunSet hargs[1]!
          let hr := whnfHead pEnv genFunSet hargs[2]!
          if isPatVar k hl && isPatVar k hr then false
          else
            let al := whnfHead pEnv genFunSet aargs[1]!
            let ar := whnfHead pEnv genFunSet aargs[2]!
            guardsOk ((matchForallPattern k 0 hl al init).bind (matchForallPattern k 0 hr ar)) ||
            guardsOk ((matchForallPattern k 0 hl ar init).bind (matchForallPattern k 0 hr al))
        else if afn.isConstOf `HEq && aargs.size == 4 && hfn.isConstOf `HEq && hargs.size == 4 then
          let hl := whnfHead pEnv genFunSet hargs[1]!
          let hr := whnfHead pEnv genFunSet hargs[3]!
          if isPatVar k hl && isPatVar k hr then false
          else
            let al := whnfHead pEnv genFunSet aargs[1]!
            let ar := whnfHead pEnv genFunSet aargs[3]!
            guardsOk ((matchForallPattern k 0 hl al init).bind (matchForallPattern k 0 hr ar)) ||
            guardsOk ((matchForallPattern k 0 hl ar init).bind (matchForallPattern k 0 hr al))
        else if afn.isConstOf `Iff && aargs.size == 2 && hfn.isConstOf `Iff && hargs.size == 2 then
          let hl := whnfHead pEnv genFunSet hargs[0]!
          let hr := whnfHead pEnv genFunSet hargs[1]!
          if isPatVar k hl && isPatVar k hr then false
          else
            let al := whnfHead pEnv genFunSet aargs[0]!
            let ar := whnfHead pEnv genFunSet aargs[1]!
            guardsOk ((matchForallPattern k 0 hl al init).bind (matchForallPattern k 0 hr ar)) ||
            guardsOk ((matchForallPattern k 0 hl ar init).bind (matchForallPattern k 0 hr al))
        else guardsOk (matchForallPattern k 0 h a init)

  /-- True when normalized `atom` is already supplied verbatim by normalized hypothesis `hyp`
      (including symmetric `Eq`/`HEq`/`Iff`, `And`, `Exists`, `WP.spec`/`WP.dspec`, implications
      with satisfied guards, and universally quantified instances `∀ x, ...`). -/
  private partial def exprMatchesHyp (pEnv : Environment) (genFunSet : Std.HashSet Name)
      (hyps : Array Expr) (atom hyp : Expr) (fuel : Nat := 16) : Bool :=
    match fuel with
    | 0 => false
    | fuel + 1 =>
      let (a, afn, aargs) := whnfApp pEnv genFunSet atom
      let (h, hfn, hargs) := whnfApp pEnv genFunSet hyp
      if exprEqvNoMData a h then true
      else if afn.isConstOf `And && aargs.size == 2 then
        exprMatchesHyp pEnv genFunSet hyps aargs[0]! h fuel &&
        exprMatchesHyp pEnv genFunSet hyps aargs[1]! h fuel
      else if hfn.isConstOf `And && hargs.size == 2 then
        exprMatchesHyp pEnv genFunSet hyps a hargs[0]! fuel ||
        exprMatchesHyp pEnv genFunSet hyps a hargs[1]! fuel
      else if h.isForall then
        let (k, guards, hBody) := peelForallHyp pEnv genFunSet h
        if k == 0 then
          !guards.isEmpty &&
          guards.all (fun g => isTrivialConcl pEnv genFunSet hyps g fuel) &&
          exprMatchesHyp pEnv genFunSet hyps a hBody fuel
        else
          matchForallHypBody pEnv genFunSet hyps k guards hBody a fuel
      else if afn.isConstOf `Eq && aargs.size == 3 && hfn.isConstOf `Eq && hargs.size == 3 then
        let al := whnfHead pEnv genFunSet aargs[1]!
        let ar := whnfHead pEnv genFunSet aargs[2]!
        let hl := whnfHead pEnv genFunSet hargs[1]!
        let hr := whnfHead pEnv genFunSet hargs[2]!
        (exprEqvNoMData al hl && exprEqvNoMData ar hr) ||
        (exprEqvNoMData al hr && exprEqvNoMData ar hl)
      else if afn.isConstOf `HEq && aargs.size == 4 && hfn.isConstOf `HEq && hargs.size == 4 then
        let al := whnfHead pEnv genFunSet aargs[1]!
        let ar := whnfHead pEnv genFunSet aargs[3]!
        let hl := whnfHead pEnv genFunSet hargs[1]!
        let hr := whnfHead pEnv genFunSet hargs[3]!
        (exprEqvNoMData al hl && exprEqvNoMData ar hr) ||
        (exprEqvNoMData al hr && exprEqvNoMData ar hl)
      else if afn.isConstOf `Iff && aargs.size == 2 && hfn.isConstOf `Iff && hargs.size == 2 then
        let al := whnfHead pEnv genFunSet aargs[0]!
        let ar := whnfHead pEnv genFunSet aargs[1]!
        let hl := whnfHead pEnv genFunSet hargs[0]!
        let hr := whnfHead pEnv genFunSet hargs[1]!
        (exprEqvNoMData al hl && exprEqvNoMData ar hr) ||
        (exprEqvNoMData al hr && exprEqvNoMData ar hl)
      else if afn.isConstOf `Exists && aargs.size == 2 && hfn.isConstOf `Exists && hargs.size == 2 then
        exprMatchesHyp pEnv genFunSet (liftHyps hyps 1)
          (extractPredBody pEnv genFunSet aargs[1]!)
          (extractPredBody pEnv genFunSet hargs[1]!) fuel
      else if ((afn.isConstOf `Aeneas.Std.WP.spec && hfn.isConstOf `Aeneas.Std.WP.spec) ||
               (afn.isConstOf `Aeneas.Std.WP.dspec && hfn.isConstOf `Aeneas.Std.WP.dspec)) &&
              aargs.size >= 3 && hargs.size >= 3 then
        exprEqvNoMData (whnfHead pEnv genFunSet aargs[aargs.size - 2]!)
          (whnfHead pEnv genFunSet hargs[hargs.size - 2]!) &&
        exprMatchesHyp pEnv genFunSet (liftHyps hyps 1)
          (extractPredBody pEnv genFunSet aargs[aargs.size - 1]!)
          (extractPredBody pEnv genFunSet hargs[hargs.size - 1]!) fuel
      else false

  private partial def matchesAnyHyp (pEnv : Environment) (genFunSet : Std.HashSet Name)
      (hyps : Array Expr) (e : Expr) (fuel : Nat := 16) : Bool :=
    if hyps.isEmpty then false
    else match fuel with
      | 0 => false
      | fuel + 1 =>
        let (e, fn, args) := whnfApp pEnv genFunSet e
        if fn.isConstOf `And && args.size == 2 then
          matchesAnyHyp pEnv genFunSet hyps args[0]! fuel &&
          matchesAnyHyp pEnv genFunSet hyps args[1]! fuel
        else
          hyps.any fun h => exprMatchesHyp pEnv genFunSet hyps e h fuel

  private partial def collectConjAtoms (pEnv : Environment) (genFunSet : Std.HashSet Name)
      (binderStack : List Nat) (nextId : Nat) (existVars : Std.HashSet Nat)
      (hyps : Array Expr) (e : Expr) (acc : Array ConjAtom := #[]) (fuel : Nat := 512) :
      Array ConjAtom × Nat × Std.HashSet Nat :=
    match fuel with
    | 0 =>
      (acc.push { expr := e, binderStack, vars := collectFreeVarIds binderStack 0 e, hyps },
       nextId, existVars)
    | fuel + 1 =>
      let (e, fn, args) := whnfApp pEnv genFunSet e
      if fn.isConstOf `And && args.size == 2 then
        let (acc1, id1, ev1) :=
          collectConjAtoms pEnv genFunSet binderStack nextId existVars hyps args[0]! acc fuel
        collectConjAtoms pEnv genFunSet binderStack id1 ev1 hyps args[1]! acc1 fuel
      else if fn.isConstOf `Exists && args.size == 2 then
        let body := extractPredBody pEnv genFunSet args[1]!
        collectConjAtoms pEnv genFunSet (nextId :: binderStack) (nextId + 1)
          (existVars.insert nextId) (liftHyps hyps 1) body acc fuel
      else if fn.isConstOf `Or && args.size == 2 then
        if isFalseConcl pEnv genFunSet args[0]! then
          collectConjAtoms pEnv genFunSet binderStack nextId existVars hyps args[1]! acc fuel
        else if isFalseConcl pEnv genFunSet args[1]! then
          collectConjAtoms pEnv genFunSet binderStack nextId existVars hyps args[0]! acc fuel
        else
          (acc.push { expr := e, binderStack, vars := collectFreeVarIds binderStack 0 e, hyps },
           nextId, existVars)
      else if e.isForall then
        match e with
        | .forallE _ d b _ =>
          if isTrivialConcl pEnv genFunSet hyps d fuel then
            let nextHyps := flattenAndHyps pEnv genFunSet (d.liftLooseBVars 0 1) (liftHyps hyps 1)
            collectConjAtoms pEnv genFunSet (nextId :: binderStack) (nextId + 1)
              existVars nextHyps b acc fuel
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
      (h : Expr) (fuel : Nat := 64) : Bool :=
    match fuel with
    | 0 => false
    | fuel + 1 =>
      let (_, fn, args) := whnfApp pEnv genFunSet h
      if fn.isConstOf `False || fn.isConstOf `Empty || fn.isConstOf `PEmpty then true
      else if fn.isConstOf `Not && args.size == 1 then isTrivialConcl pEnv genFunSet #[] args[0]! fuel
      else if fn.isConstOf `Eq && args.size == 3 then
        areDistinctGroundVals pEnv genFunSet args[1]! args[2]!
      else if fn.isConstOf `HEq && args.size == 4 then
        exprEqvNoMData (whnfHead pEnv genFunSet args[0]!) (whnfHead pEnv genFunSet args[2]!) &&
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
      vacuous `Or`, vacuous `∃ r, fn x = r`, `WP.spec _ (fun _ => True)`) and hypothesis-restated
      conclusions, unfolding local aliases and eta-expanding unary predicates. -/
  private partial def isTrivialConcl (pEnv : Environment) (genFunSet : Std.HashSet Name)
      (hyps : Array Expr) (e : Expr) (fuel : Nat := 512) : Bool :=
    match fuel with
    | 0 => false
    | fuel + 1 =>
      let (e, fn, args) := whnfApp pEnv genFunSet e
      if matchesAnyHyp pEnv genFunSet hyps e (min fuel 16) then true
      else if fn.isConstOf `True then true
      else if (match fn with | .const c _ => isTrivialPropInductive pEnv c | _ => false) then true
      else if fn.isConstOf `Eq && args.size == 3 then
        exprEqvNoMData (whnfHead pEnv genFunSet args[1]!) (whnfHead pEnv genFunSet args[2]!)
      else if fn.isConstOf `HEq && args.size == 4 then
        exprEqvNoMData (whnfHead pEnv genFunSet args[1]!) (whnfHead pEnv genFunSet args[3]!)
      else if fn.isConstOf `Nat.le && args.size == 2 then
        let a := whnfHead pEnv genFunSet args[0]!
        let b := whnfHead pEnv genFunSet args[1]!
        exprEqvNoMData a b ||
        match natLitVal? pEnv genFunSet a, natLitVal? pEnv genFunSet b with
        | some x, some y => x <= y
        | _, _ => false
      else if (fn.isConstOf `LE.le || fn.isConstOf `GE.ge) && args.size == 4 &&
          args[0]!.consumeMData.isConstOf `Nat then
        let a := whnfHead pEnv genFunSet args[2]!
        let b := whnfHead pEnv genFunSet args[3]!
        exprEqvNoMData a b ||
        match natLitVal? pEnv genFunSet a, natLitVal? pEnv genFunSet b with
        | some x, some y => if fn.isConstOf `LE.le then x <= y else x >= y
        | _, _ => false
      else if fn.isConstOf `Iff && args.size == 2 then
        let a := whnfHead pEnv genFunSet args[0]!
        let b := whnfHead pEnv genFunSet args[1]!
        exprEqvNoMData a b || isFalseConcl pEnv genFunSet a || isFalseConcl pEnv genFunSet b ||
        (isTrivialConcl pEnv genFunSet hyps a fuel && isTrivialConcl pEnv genFunSet hyps b fuel)
      else if fn.isConstOf `Or && args.size == 2 then
        isTrivialConcl pEnv genFunSet hyps args[0]! fuel ||
        isTrivialConcl pEnv genFunSet hyps args[1]! fuel
      else if fn.isConstOf `And && args.size == 2 then
        isTrivialConcl pEnv genFunSet hyps args[0]! fuel &&
        isTrivialConcl pEnv genFunSet hyps args[1]! fuel
      else if fn.isConstOf `Exists && args.size == 2 then
        let (atoms, _, existVars) := collectConjAtoms pEnv genFunSet [] 0 {} hyps e #[] fuel
        if atoms.any (fun a => exprEqvNoMData a.expr e) then false
        else
          let active := eliminateVacuousExistAtoms pEnv genFunSet atoms existVars fuel
          !atoms.isEmpty && !(active.any id)
      else if (fn.isConstOf `Aeneas.Std.WP.spec || fn.isConstOf `Aeneas.Std.WP.dspec) &&
              args.size >= 3 then
        let body := extractPredBody pEnv genFunSet args[args.size - 1]!
        isTrivialConcl pEnv genFunSet (liftHyps hyps 1) body fuel
      else if e.isForall then
        match e with
        | .forallE _ d b _ =>
          let nextHyps := flattenAndHyps pEnv genFunSet (d.liftLooseBVars 0 1) (liftHyps hyps 1)
          isAbsurdHyp pEnv genFunSet d fuel || isTrivialConcl pEnv genFunSet nextHyps b fuel
        | _ => false
      else false

  private partial def eliminateVacuousExistAtoms (pEnv : Environment)
      (genFunSet : Std.HashSet Name) (atoms : Array ConjAtom)
      (existVars : Std.HashSet Nat) (fuel : Nat := 512) : Array Bool := Id.run do
    let mut active : Array Bool := atoms.map fun a =>
      !matchesAnyHyp pEnv genFunSet a.hyps a.expr (min fuel 16) &&
      !isTrivialConcl pEnv genFunSet a.hyps a.expr fuel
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

private def hasContradictoryHyps (pEnv : Environment) (genFunSet : Std.HashSet Name)
    (flat : Array Expr) : Bool := Id.run do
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
         exprEqvNoMData (whnfHead pEnv genFunSet argsi[0]!) hj then return true
      if fnj.isConstOf `Not && argsj.size == 1 &&
         exprEqvNoMData (whnfHead pEnv genFunSet argsj[0]!) hi then return true
      if fni.isConstOf `Eq && argsi.size == 3 && fnj.isConstOf `Eq && argsj.size == 3 then
        let a1 := whnfHead pEnv genFunSet argsi[1]!
        let b1 := whnfHead pEnv genFunSet argsi[2]!
        let a2 := whnfHead pEnv genFunSet argsj[1]!
        let b2 := whnfHead pEnv genFunSet argsj[2]!
        if (exprEqvNoMData a1 a2 && areDistinctGroundVals pEnv genFunSet b1 b2) ||
           (exprEqvNoMData a1 b2 && areDistinctGroundVals pEnv genFunSet b1 a2) ||
           (exprEqvNoMData b1 a2 && areDistinctGroundVals pEnv genFunSet a1 b2) ||
           (exprEqvNoMData b1 b2 && areDistinctGroundVals pEnv genFunSet a1 a2) then return true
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
    (e : Expr) : Bool :=
  let e := whnfHead pEnv genFunSet e
  match e with
  | .lam _ _ b _ => isProjectedHypProofBody pEnv genFunSet b
  | _ => isProjectedBVar e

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
    (hyps : Array Expr) (e : Expr) : String :=
  if matchesAnyHyp pEnv genFunSet hyps e then "circular conclusion restated from hypothesis"
  else
    let (_, fn, args) := whnfApp pEnv genFunSet e
    if fn.isConstOf `True then "tautological True conclusion"
    else if (match fn with | .const c _ => isTrivialPropInductive pEnv c | _ => false) then
      "tautological 0-field Prop conclusion"
    else if fn.isConstOf `Eq && args.size == 3 then "reflexive tautology (a = a)"
    else if fn.isConstOf `HEq && args.size == 4 then "reflexive HEq tautology"
    else if fn.isConstOf `Iff && args.size == 2 then "trivial or False-equivalence Iff conclusion"
    else if fn.isConstOf `Or && args.size == 2 then "tautological or hypothesis-restated Or branch"
    else if fn.isConstOf `And && args.size == 2 then "tautological or hypothesis-restated conjuncts"
    else if fn.isConstOf `Exists && args.size == 2 then
      "unconstrained existential witness (e.g. ∃ r, fn x = r)"
    else if (fn.isConstOf `Aeneas.Std.WP.spec || fn.isConstOf `Aeneas.Std.WP.dspec) &&
            args.size >= 3 then
      "trivial or hypothesis-restated WP.spec/dspec postcondition"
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
      let body := extractPredBody pEnv genFunSet args[args.size - 1]!
      let sub := (splitConjuncts pEnv genFunSet (liftHyps hyps 1) body).filter fun (c, ch) =>
        !matchesAnyHyp pEnv genFunSet ch c && !isTrivialConcl pEnv genFunSet ch c
      !sub.isEmpty && sub.all fun (c, ch) => isDiscardOnlyConjunct pEnv genFunSet ch c fuel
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
      let body := extractPredBody pEnv genFunSet args[args.size - 1]!
      let bodyHyps := liftHyps hyps 1
      if isTrivialConcl pEnv genFunSet bodyHyps body then
        (acc, nextId, outVars, existVars)
      else
        let rid := nextId
        let scrutVars := (collectFreeVarIds binderStack 0 scrut).insert rid
        let scrutOk := !isFailOnlyConjunct scrut
        let scrutAtom : BridgeAtom := {
          expr := scrut, binderStack, vars := scrutVars, hyps := #[],
          hasGen := scrutOk && exprHasGen genFunSet scrut,
          hasSpec := exprHasSpec pEnv scrut
        }
        collectBridgeAtoms pEnv genFunSet (rid :: binderStack) (nextId + 1)
          (outVars.insert rid) existVars bodyHyps body (acc.push scrutAtom) fuel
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

/-- Compute the exact set of `<Gen>.Funs` definitions bridged to `UPProtocol.Spec.*` by `concl`.
    Honors Aeneas `∃ r, fn x = ok r ∧ spec_rel r ...` and `WP.spec (fn x) (fun r => ...)`
    while rejecting disconnected `Or`, hypothesis-restated atoms, unconstrained `∃ r, fn x = r`,
    and `And`-split `P(genFn) ∧ Q(specFn)` that fail to connect through an output-bound var
    (`v >= outVarMin`). -/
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

/-- Run `proofs` mode: kernel checks + fail-closed `<Gen>.Funs` coverage + anti-vacuity / `.isOk`
    error-discard checks + transitive wire-neutrality + per-module/namespace joint bridges +
    optional source hygiene and orphan `.lean` file detection. -/
def runProofs (roots : Array Name) (genPrefix? : Option Name) (nonNeutral : Bool)
    (srcDirs : List FilePath) (exportFile? : Option FilePath) (emitStdout : Bool)
    (workers : Nat) (projectDirs : List FilePath := []) (checkOrphans : Bool := false) :
    IO AuditResult := do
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
        let flatHyps := flattenHyps pEnv genFunSet hyps
        let refsGen := tv.type.foldConsts false fun c ok => ok || genFunSet.contains c
        let refsSpec := tv.type.foldConsts false fun c ok => ok || (ownerMod? pEnv c).any isSpecMod
        let refsLocalDef := tv.type.foldConsts false fun c ok =>
          ok || canDeltaUnfold pEnv genFunSet c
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
                "(e.g. ∃ r, fn x = r) or tautological/hypothesis-restated conjuncts; prove a " ++
                "non-trivial behavioral or spec-bridge property; definitional " ++
                "'gen x = spec x := rfl' is permitted)"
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
  if checkOrphans then
    errs := errs ++ (← auditOrphanLeanFiles projectDirs pEnv)
  let checkedModules := (localModIdxs.map fun i => pEnv.header.moduleNames[i]!).qsort Name.lt
  return {
    mode := "proofs", roots, modulesCount := localModIdxs.size,
    checkedModules, nanodaRoots, plumbingSkipped, errors := errs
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

/-- Run `spec-audit` mode: load env, immediately flush `ROOTS_READY`, then run parallel kernel
    soundness + layering + optional source hygiene and orphan `.lean` detection. -/
def runSpecAudit (roots : Array Name) (srcDirs : List FilePath) (exportFile? : Option FilePath)
    (emitStdout : Bool) (workers : Nat) (pruneRoots : Bool := false)
    (projectDirs : List FilePath := []) (checkOrphans : Bool := false) : IO AuditResult := do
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
    errs := errs ++
      (← auditSourceDir dir workers (allowExamplesEval := true) (checkSpecNoncomputable := true))
  if checkOrphans then
    errs := errs ++ (← auditOrphanLeanFiles projectDirs pEnv)
  let checkedModules := (targetModIdxs.map fun i => pEnv.header.moduleNames[i]!).qsort Name.lt
  return { mode := "spec-audit", roots := outRoots, modulesCount := targetModIdxs.size,
           checkedModules, nanodaRoots, errors := errs }

end UpLeanCheck.Modes
