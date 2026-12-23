/-
Copyright (c) 2026 Contributors to the Eclipse uProtocol Project
SPDX-License-Identifier: Apache-2.0
-/
import Lean.Parser.Module
import Lean.Data.Json

open Lean Parser

private def banned := ["axiom", "opaque", "unsafe", "elab", "elab_rules", "macro", "macro_rules",
  "syntax", "initialize", "builtin_initialize", "run_cmd", "run_elab", "run_meta", "run_tac",
  "declare_syntax_cat", "sorry", "admit", "native_decide"]
private def attrs := ["extern", "implemented_by", "csimp", "init", "builtin_init", "export"]
private def interpolates := ["s!", "m!", "f!", "v!", "panic!", "println!", "throwError",
  "dbg_trace", "logInfo", "logWarning", "logError"]

structure Tok where
  first : String.Pos.Raw
  stop : String.Pos.Raw
  raw : String
  deriving Inhabited

abbrev Hit := Nat × String

/-- Walk tokens independently of command recovery. An unknown notation character is
    punctuation, never permission to skip the rest of an unknown tactic or command. -/
def lex (ctx : InputContext) (env : Environment) : Except Hit (Array Tok) := do
  let run := fun (p : ParserFn) => p.run ctx {env, options := {}} (getTokenTable env)
  let mut s := mkParserState ctx.inputString
  let mut ts : Array Tok := #[]
  let mut holes : List Nat := []
  let err := fun p why => ((ctx.fileMap.toPosition p).line, why)
  repeat
    s := run whitespace s
    let i := s.pos
    if s.hasError then throw (err i "invalid whitespace or unterminated comment")
    if ctx.atEnd i then break
    let ch := ctx.get i
    let after := ctx.next i
    if ch == '/' && ctx.get after == '-' then
      -- whitespace leaves /-- and /-! for the command parser.
      s := run (finishCommentBlock false 1) (s.setPos (ctx.next (ctx.next after)))
      if s.hasError then throw (err i "unterminated doc comment")
      continue
    let resumeStr := ch == '}' && holes.head? == some 0
    if resumeStr || (ch == '"' && ts.back?.any (fun t => interpolates.contains t.raw)) then
      if resumeStr then holes := holes.drop 1
      let mut j := after
      repeat
        if ctx.atEnd j then throw (err i "unterminated interpolated string")
        let c := ctx.get j
        j := ctx.next j
        if c == '"' then break
        if c == '{' then
          holes := 0 :: holes
          break
        if c == '\\' && !ctx.atEnd j then j := ctx.next j
      ts := ts.push ⟨i, j, ""⟩
      s := s.setPos j
      continue
    if let d :: ds := holes then
      if ch == '{' then holes := (d+1) :: ds
      if ch == '}' then holes := (d-1) :: ds
    let tok := run (tokenFn []) s
    if tok.hasError then
      if ch == '"' || ch == '«' || ch == 'r' || isIdFirst ch ||
          (tok.stackSize > 0 && !tok.stxStack.back.isMissing) then
        throw (err i "malformed or unterminated token or comment")
      ts := ts.push ⟨i, after, ctx.extract i after⟩
      s := s.setPos after
    else
      let stop := tok.stxStack.back.getTailPos?.getD tok.pos
      if stop <= i then throw (err i "token did not advance")
      -- Keep the span but hide literal contents from attribute name matching.
      let raw := if tok.stxStack.back.isOfKind strLitKind then "" else ctx.extract i stop
      ts := ts.push ⟨i, stop, raw⟩
      s := tok.popSyntax
  if !holes.isEmpty then throw (err s.pos "unterminated interpolation")
  return ts

abbrev Spans := Std.HashSet (Nat × Nat)

/-- Exempt exact name spans only. Init parses tactic `admit` as an atom, ordinary
    `admit` as an identifier. Never infer that distinction in tactic or recovered syntax. -/
partial def collect (x : Syntax) (acc : Spans) (allowAdmit : Bool) : Spans := Id.run do
  let mut out := acc
  let allowAdmit := allowAdmit && !x.isOfKind `Lean.Parser.Term.byTactic &&
    !(`Lean.Parser.Tactic).isPrefixOf x.getKind
  let ctor := x.isOfKind `Lean.Parser.Command.ctor && !x.hasMissing && x[3].isIdent
  if ctor || (allowAdmit && x.isIdent && x.getId == `admit) then
    let id := if ctor then x[3] else x
    if let some a := id.getPos? then
      if let some b := id.getTailPos? then out := out.insert (a.byteIdx, b.byteIdx)
  for arg in x.getArgs do out := collect arg out allowAdmit
  return out

def nameSpans (ctx : InputContext) (env : Environment) : IO Spans := do
  let (_, state, _) ← parseHeader ctx
  let mut state := state
  let mut out := {}
  while !ctx.atEnd state.pos do
    let (cmd, next, msgs) := parseCommand ctx {env, options := {}} state {}
    if next.pos <= state.pos then break
    out := collect cmd out (!state.recovering && !next.recovering && !msgs.hasErrors && !cmd.hasMissing)
    state := next
  return out

def inspect (ctx : InputContext) (ts : Array Tok) (names : Spans) : Array Hit := Id.run do
  let mut hits := #[]
  let mut depth := 0
  let raw := fun i => (ts[i]?.map (·.raw)).getD ""
  let word := fun i => ((raw i).replace "«" "").replace "»" ""
  for t in ts, i in [:ts.size] do
    let tok := t.raw
    let prev := if i == 0 then "" else raw (i-1)
    let hit := fun why => hits.push ((ctx.fileMap.toPosition t.first).line, why)
    if tok == "@[" || (tok == "[" && (depth > 0 || prev == "attribute" || prev == "@")) then
      depth := depth+1
    if tok == "]" then depth := depth-1
    if depth > 0 && !tok.isEmpty then
      if let some a := ((word i).splitOn ".").find? attrs.contains then
        hits := hit s!"attribute `{a}` is banned"
        continue
    if banned.contains tok then
      if names.contains (t.first.byteIdx, t.stop.byteIdx) then continue
      if prev == "." && ts[i-1]!.stop == t.first then
        if !["sorry", "admit", "native_decide"].contains tok then continue
        if i >= 2 && [")", "]", "}"].contains (raw (i-2)) && ts[i-2]!.stop == ts[i-1]!.first then continue
      hits := hit s!"`{tok}` is banned"
    else if word i == "debug.skipKernelTC" then
      hits := hit "`debug.skipKernelTC` is banned"
    else if tok == "import" then
      let m := ((word (if word (i+1) == "all" then i+2 else i+1)).splitOn ".").head!
      if ["Lean", "Lake", "LakeMain", "LeanExport", "LeanIR"].contains m then
        hits := hit s!"`import {m}` is banned"
    else if tok == "+" && word (i+1) == "native" && t.stop == ts[i+1]!.first then
      hits := hit "`+native` is banned"
    else if tok.startsWith "#eval" || tok.startsWith "#guard" ||
            (tok == "#" && ((word (i+1)).startsWith "eval" || (word (i+1)).startsWith "guard")) then
      hits := hit "`#eval` and `#guard` are banned"
  return hits

-- Only the pinned sysroot's Init grammar is loaded. No input is imported or elaborated.
unsafe def main (args : List String) : IO Unit := do
  unless args == ["--stdio"] do throw (IO.userError "expected --stdio")
  let some bin := (← IO.appPath).parent | throw (IO.userError "missing Lean bin")
  let some root := bin.parent | throw (IO.userError "missing Lean sysroot")
  searchPathRef.set [← getLibDir root]
  let env ← mkEmptyEnvironment
  let mut grammar : Option Environment := none
  let stdin ← IO.getStdin
  let stdout ← IO.getStdout
  repeat
    let line ← stdin.getLine
    if line.isEmpty then break
    let .ok text := Json.parse line >>= Json.getStr? | throw (IO.userError "invalid frame")
    let ctx := mkInputContext text "source"
    let result : Array Hit ← do
      if text.contains '\x00' then pure #[(1, "NUL in source")]
      else match lex ctx env with
        | .error e => pure #[e]
        | .ok ts => do
          let mut spans := {}
          if ts.any (fun t => t.raw == "admit") ||
              (ts.any (fun t => t.raw == "inductive" || t.raw == "coinductive") &&
               ts.any (fun t => banned.contains t.raw)) then
            if grammar.isNone then
              enableInitializersExecution
              grammar := some (← importModules #[{module := `Init}] {} (loadExts := true))
            spans ← nameSpans ctx (grammar.getD env)
          pure (inspect ctx ts spans)
    stdout.putStrLn (toJson result).compress
    stdout.flush
