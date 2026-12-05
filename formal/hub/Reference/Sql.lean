import Hub.Sql.Rows
import Reference.Json
import Reference.Run

/-!
# Reference commands: the database transaction substrate

`sql-batch` runs one checked batch over a small database of rows, and
`sql-isolation` runs a schedule of concurrent transactions under both
isolation readings. Both call `Hub.Sql.Rows`; this file only translates JSON.

Rows, conditions, and statements have the same shape in both commands:

```text
row:        {"table": S, "key": S, "version": N, "value": S}
condition:  {"is": "present" | "absent", "table": S, "key": S}
          | {"is": "version", "table": S, "key": S, "version": N}
          | {"is": "value", "table": S, "key": S, "value": S}
statement:  {"op": "insert" | "update", "table": S, "key": S, "value": S,
             "when": [condition, ...], "expect": N | null}
          | {"op": "touch" | "delete" | "assert", "table": S, "key": S,
             "when": [condition, ...], "expect": N | null}
```

An absent `when` is no condition, an absent `expect` is no row-count
assertion, and an absent `value` is the empty string.
-/

open Lean Hub.Sql Hub.Sql.Rows

namespace Reference.Sql

/-! ## Shared translation -/

/-- Reads a row. -/
def parseRow (j : Json) : Except String Row := do
  return { table := ← field String j "table", key := ← field String j "key",
           version := fieldOr Nat j "version" 1, value := fieldOr String j "value" "" }

/-- Prints a row. -/
def rowJson (row : Row) : Json :=
  Json.mkObj [("table", row.table), ("key", row.key), ("version", row.version),
    ("value", row.value)]

/-- Reads a condition. -/
def parseCond (j : Json) : Except String Cond := do
  let table ← field String j "table"
  let key ← field String j "key"
  match ← field String j "is" with
  | "present" => return .present table key
  | "absent" => return .absent table key
  | "version" => return .versionIs table key (← field Nat j "version")
  | "value" => return .valueIs table key (← field String j "value")
  | other => throw s!"unknown condition {other}"

/-- Reads a statement. -/
def parseStatement (j : Json) : Except String Statement := do
  let table ← field String j "table"
  let key ← field String j "key"
  let value := fieldOr String j "value" ""
  let action ← match ← field String j "op" with
    | "insert" => pure (Action.insert table key value)
    | "update" => pure (Action.update table key value)
    | "touch" => pure (Action.touch table key)
    | "delete" => pure (Action.delete table key)
    | "assert" => pure (Action.assert table key)
    | other => throw s!"unknown statement {other}"
  let conds ← (items j "when").mapM parseCond
  return { action, conds, expect := fieldOpt Nat j "expect" }

/-- Prints why a batch failed. -/
def refusalFields : Refusal → List (String × Json)
  | .rowCount expected actual =>
    [("reason", "row-count"), ("expected", expected), ("actual", actual)]
  | .uniqueViolation => [("reason", "unique-violation")]
  | .checkFailed => [("reason", "check-failed")]

/-! ## `sql-batch`

```text
input:  {"rows": [row, ...], "statements": [statement, ...]}
output: {"committed": true, "rows": [row, ...]}
      | {"committed": false, "statement": N,
         "reason": "row-count", "expected": N, "actual": N, "rows": [row, ...]}
      | {"committed": false, "statement": N,
         "reason": "unique-violation" | "check-failed", "rows": [row, ...]}
```

Runs the statements as one checked batch (`Rows.runBatch`). `statement` is the
zero-based position of the statement that failed. `rows` is the database
afterwards: the committed rows, or the input rows when the batch rolled
back. -/

namespace Batch

def run (j : Json) : Except String Json := do
  let db ← (items j "rows").mapM parseRow
  let statements ← (items j "statements").mapM parseStatement
  match runBatch statements db with
  | .ok done => return Json.mkObj [("committed", true), ("rows", listJson rowJson done)]
  | .error (index, reason) =>
    return Json.mkObj
      ([("committed", Json.bool false), ("statement", toJson index)] ++ refusalFields reason ++
        [("rows", listJson rowJson db)])

end Batch

/-! ## `sql-isolation`

```text
input:  {"rows": [row, ...],
         "transactions": [{"name": S, "locks": [S, ...], "observe": [condition, ...],
                           "statements": [statement, ...]}, ...],
         "schedule": [{"begin": S} | {"commit": S} | {"abort": S}, ...]}
output: {"serializable": result, "statementSnapshot": result, "agree": B}
result: {"rows": [row, ...], "committed": [S, ...], "aborted": [S, ...],
         "waited": [S, ...]}
```

Runs the schedule under both readings (`Rows.runSchedule`). A transaction's
`observe` conditions are read when it begins; its statements' conditions are
evaluated at commit, when the statements run as one checked batch. `locks`
are taken at `begin`, and a `begin` that finds a shared lock held is listed in
`waited` and must be scheduled again. Events name transactions by `name`.
`committed` and `aborted` are in order of occurrence. `agree` says whether
both readings leave the same rows. -/

namespace Isolation

/-- Reads a transaction. -/
def parseTx (j : Json) : Except String Tx := do
  return { name := ← field String j "name"
           locks := fieldOr (List String) j "locks" []
           observe := ← (items j "observe").mapM parseCond
           statements := ← (items j "statements").mapM parseStatement }

/-- Reads an event, resolving the transaction's name to its position. -/
def parseEvent (txs : List Tx) (j : Json) : Except String Event := do
  let position (name : String) : Except String Nat :=
    match txs.findIdx? (·.name == name) with
    | some index => pure index
    | none => throw s!"unknown transaction {name}"
  match fieldOpt String j "begin", fieldOpt String j "commit", fieldOpt String j "abort" with
  | some name, none, none => return .begin (← position name)
  | none, some name, none => return .commit (← position name)
  | none, none, some name => return .abort (← position name)
  | _, _, _ => throw "an event is one of begin, commit, abort"

/-- Prints the result of one run. -/
def resultJson (txs : List Tx) (result : Conc Db) : Json :=
  let names (positions : List Nat) : Json :=
    listJson (fun index => Json.str ((txs[index]?.map (·.name)).getD "")) positions
  Json.mkObj [("rows", listJson rowJson result.db), ("committed", names result.committed),
    ("aborted", names result.aborted), ("waited", names result.waited)]

def run (j : Json) : Except String Json := do
  let db ← (items j "rows").mapM parseRow
  let txs ← (items j "transactions").mapM parseTx
  let events ← (items j "schedule").mapM (parseEvent txs)
  return Json.mkObj
    [("serializable", resultJson txs (runSchedule .serializable txs db events)),
     ("statementSnapshot", resultJson txs (runSchedule .statementSnapshot txs db events)),
     ("agree", schedulesAgree txs db events)]

end Isolation

/-- The commands this module adds to `hub-model`. -/
def commands : List Reference.Command :=
  [("sql-batch", Batch.run), ("sql-isolation", Isolation.run)]

end Reference.Sql
