import Hub.Sql.Rows
import Hub.Sql.RowSet
import Hub.Sql.LockRows
import Hub.Sql.Repeatable
import Reference.Json
import Reference.Run

/-!
# Reference commands: the database transaction substrate

`sql-batch` runs one checked batch over a small database of rows, and
`sql-isolation` runs a schedule of concurrent transactions under both
isolation readings. Both call `Hub.Sql.Rows`; this file only translates JSON.

Four more commands cover the rest of the substrate: `sql-set-batch` runs a
checked batch that may contain set-valued statements (`Hub.Sql.RowSet`),
`sql-locks` runs a schedule with row locks taken statement by statement and a
deadlock detector (`Hub.Sql.Locks`), `sql-repeatable` runs a schedule under
all three isolation readings (`Hub.Sql.Repeatable`), and `sql-portable`
classifies guard declarations for the three engines.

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

/-! ## `sql-set-batch`

```text
input:   {"rows": [row, ...], "statements": [statement | setStatement, ...]}
setStatement: {"op": "update-where", "table": S, "value": S, "match": [filter, ...],
               "when": [condition, ...], "expect": N | null}
            | {"op": "touch-where" | "delete-where", "table": S, "match": [filter, ...],
               "when": [condition, ...], "expect": N | null}
filter:  {"value": S} | {"version": N} | {"keys": [S, ...]}
output:  as `sql-batch`
```

Runs the statements as one checked batch (`RowSet.runOps`). A set-valued
statement acts on every row of `table` that passes every filter in `match`,
when every condition in `when` holds; its count is the number of such rows.
An absent `match` selects every row of the table. -/

namespace SetBatch

open Hub.Sql.RowSet

/-- Reads a row filter. -/
def parseFilter (j : Json) : Except String Filter :=
  match fieldOpt String j "value", fieldOpt Nat j "version", fieldOpt (List String) j "keys" with
  | some value, none, none => pure (.valueIs value)
  | none, some version, none => pure (.versionIs version)
  | none, none, some keys => pure (.keyIn keys)
  | _, _, _ => throw "a filter is one of value, version, keys"

/-- Reads a statement of either kind. -/
def parseOp (j : Json) : Except String Op := do
  let setStatement (action : SetAction) : Except String Op := do
    let filters ← (items j "match").mapM parseFilter
    let conds ← (items j "when").mapM parseCond
    return .many { action, target := ⟨← field String j "table", filters⟩, conds,
                   expect := fieldOpt Nat j "expect" }
  match ← field String j "op" with
  | "update-where" => setStatement (.update (fieldOr String j "value" ""))
  | "touch-where" => setStatement .touch
  | "delete-where" => setStatement .delete
  | _ => return .one (← parseStatement j)

def run (j : Json) : Except String Json := do
  let db ← (items j "rows").mapM parseRow
  let ops ← (items j "statements").mapM parseOp
  match runOps ops db with
  | .ok done => return Json.mkObj [("committed", true), ("rows", listJson rowJson done)]
  | .error (index, reason) =>
    return Json.mkObj
      ([("committed", Json.bool false), ("statement", toJson index)] ++ refusalFields reason ++
        [("rows", listJson rowJson db)])

end SetBatch

/-! ## `sql-locks`

```text
input:  {"rows": [row, ...],
         "order": [S, ...],
         "transactions": [{"name": S,
                           "statements": [{"lock": S | null, "observe": [condition, ...]}, ...],
                           "commit": [statement, ...]}, ...],
         "schedule": [{"advance": S} | {"commit": S} | {"abort": S} | {"detect": true}, ...]}
output: {"rows": [row, ...], "committed": [S, ...], "aborted": [S, ...],
         "waited": [S, ...], "victims": [S, ...],
         "transactions": [{"name": S, "ordered": B, "statementsRun": N, "holds": [S, ...],
                           "waitsFor": S | null, "deadlocked": B}, ...]}
```

Runs the schedule with row locks taken as each statement runs
(`Locks.runRows`). `advance` runs the transaction's next statement, or logs a
wait in `waited` when its lock is held by another transaction. `commit` runs
the `commit` batch of a transaction that has run every statement, and rolls
the transaction back when a condition it observed was false or the batch
fails. `detect` is the deadlock detector: it rolls back the first transaction
on a cycle of waits and lists it in `victims`. A rolled-back transaction
starts again from its first statement at its next `advance`.

`order` is the lock order, earliest first; `ordered` says whether the
transaction takes its locks in that order (`Locks.Ordered` with
`Locks.rankOf`). The per-transaction fields describe the final state. -/

namespace Locks

open Hub.Sql.Locks

/-- Reads a statement's lock and observed conditions. -/
def parseLockStatement (j : Json) : Except String LockStatement := do
  return { lock := fieldOpt String j "lock", observe := ← (items j "observe").mapM parseCond }

/-- Reads a transaction. -/
def parseTx (j : Json) : Except String LockTx := do
  return { name := ← field String j "name"
           statements := ← (items j "statements").mapM parseLockStatement
           commit := ← (items j "commit").mapM parseStatement }

/-- Reads an event, resolving the transaction's name to its position. -/
def parseEvent (txs : List LockTx) (j : Json) : Except String Hub.Sql.Locks.Event := do
  let position (name : String) : Except String Nat :=
    match txs.findIdx? (·.name == name) with
    | some index => pure index
    | none => throw s!"unknown transaction {name}"
  match fieldOpt String j "advance", fieldOpt String j "commit", fieldOpt String j "abort",
      fieldOpt Bool j "detect" with
  | some name, none, none, none => return .advance (← position name)
  | none, some name, none, none => return .commit (← position name)
  | none, none, some name, none => return .abort (← position name)
  | none, none, none, some true => return .detect
  | _, _, _, _ => throw "an event is one of advance, commit, abort, detect"

def run (j : Json) : Except String Json := do
  let db ← (items j "rows").mapM parseRow
  let order := fieldOr (List String) j "order" []
  let txs ← (items j "transactions").mapM parseTx
  let events ← (items j "schedule").mapM (parseEvent txs)
  let progs := txs.map LockTx.toProg
  let final := runRows txs db events
  let name (index : Nat) : String := (txs[index]?.map (·.name)).getD ""
  let names (positions : List Nat) : Json := listJson (fun index => Json.str (name index)) positions
  let describe (index : Nat) (tx : LockTx) : Json :=
    Json.mkObj
      [("name", tx.name),
       ("ordered", decide (Ordered (rankOf order) tx.toProg)),
       ("statementsRun", (final.slot index).pc),
       ("holds", listJson Json.str (tx.toProg.locks.filter (held progs final index))),
       ("waitsFor", optJson (fun holder => Json.str (name holder)) (waitsOn progs final index)),
       ("deadlocked", deadlocked progs final index)]
  return Json.mkObj
    [("rows", listJson rowJson final.db), ("committed", names final.committed),
     ("aborted", names final.aborted), ("waited", names final.waited),
     ("victims", names final.victims),
     ("transactions", Json.arr (txs.zipIdx.map fun (tx, index) => describe index tx).toArray)]

end Locks

/-! ## `sql-repeatable`

```text
input:  {"rows": [row, ...],
         "transactions": [{"name": S, "locks": [S, ...], "observe": [condition, ...],
                           "lockingRead": B, "statements": [statement, ...]}, ...],
         "schedule": [{"open": S} | {"begin": S} | {"commit": S} | {"abort": S}, ...]}
output: {"serializable": result, "statementSnapshot": result,
         "transactionSnapshot": result, "agree": B}
result: as `sql-isolation`
```

Runs the schedule under all three readings. `open` takes the transaction's
snapshot; it has no effect under the serializable and statement-snapshot
readings, which run the schedule without it. Under the transaction snapshot
(`Repeatable.runRows`) a transaction's `observe` conditions are read at
`begin` from the current rows when `lockingRead` is true or the transaction
has no snapshot, and from its snapshot otherwise. `agree` says whether all
three readings leave the same rows. -/

namespace Repeatable

open Hub.Sql.Repeatable

/-- Reads an event, resolving the transaction's name to its position. -/
def parseEvent (txs : List Tx) (j : Json) : Except String Hub.Sql.Repeatable.Event := do
  let position (name : String) : Except String Nat :=
    match txs.findIdx? (·.name == name) with
    | some index => pure index
    | none => throw s!"unknown transaction {name}"
  match fieldOpt String j "open", fieldOpt String j "begin", fieldOpt String j "commit",
      fieldOpt String j "abort" with
  | some name, none, none, none => return .open (← position name)
  | none, some name, none, none => return .begin (← position name)
  | none, none, some name, none => return .commit (← position name)
  | none, none, none, some name => return .abort (← position name)
  | _, _, _, _ => throw "an event is one of open, begin, commit, abort"

def run (j : Json) : Except String Json := do
  let db ← (items j "rows").mapM parseRow
  let txs ← (items j "transactions").mapM Isolation.parseTx
  let reads := (items j "transactions").map fun tx => flag tx "lockingRead"
  let locking (index : Nat) : Bool := reads[index]?.getD false
  let events ← (items j "schedule").mapM (parseEvent txs)
  let plain := events.filterMap Event.plain
  let serializable := runSchedule .serializable txs db plain
  let statement := runSchedule .statementSnapshot txs db plain
  let transaction := (runRows locking txs db events).conc
  return Json.mkObj
    [("serializable", Isolation.resultJson txs serializable),
     ("statementSnapshot", Isolation.resultJson txs statement),
     ("transactionSnapshot", Isolation.resultJson txs transaction),
     ("agree", decide (serializable.db = statement.db ∧ statement.db = transaction.db))]

end Repeatable

/-! ## `sql-portable`

```text
input:  {"guards": [{"transition": S, "guard": S, "row": S,
                     "backing": "compare-and-swap" | "unique-key" | "locked-row"
                              | "shared-guard-row" | "stable-fact" | "observed",
                     "lockingRead": B, "share": "lock" | "advance"}, ...]}
output: {"portable": B, "allBacked": B,
         "guards": [{"transition": S, "guard": S, "serial": B, "statementSnapshot": B,
                     "transactionSnapshot": B}, ...]}
```

Classifies each guard declaration for the three engines
(`Repeatable.soundOn`). `allBacked` is the check of `Hub.Sql.Guard`, which is
the statement-snapshot column taken together; `portable` requires every
column of every guard. An absent `lockingRead` is false and an absent `share`
is `advance`. -/

namespace Portable

open Hub.Sql.Repeatable

/-- Reads a guard declaration. -/
def parseGuard (j : Json) : Except String Hub.Sql.Repeatable.Portable := do
  let backing ← match ← field String j "backing" with
    | "compare-and-swap" => pure Backing.compareAndSwap
    | "unique-key" => pure Backing.uniqueKey
    | "locked-row" => pure Backing.lockedRow
    | "shared-guard-row" => pure Backing.sharedGuardRow
    | "stable-fact" => pure Backing.stableFact
    | "observed" => pure Backing.observed
    | other => throw s!"unknown backing {other}"
  let share ← match fieldOr String j "share" "advance" with
    | "lock" => pure Share.lock
    | "advance" => pure Share.advance
    | other => throw s!"unknown share {other}"
  return { decl := { transition := fieldOr String j "transition" "", guard := fieldOr String j "guard" "",
                     backing, row := fieldOr String j "row" "" }
           lockingRead := flag j "lockingRead", share }

def run (j : Json) : Except String Json := do
  let guards ← (items j "guards").mapM parseGuard
  let describe (g : Hub.Sql.Repeatable.Portable) : Json :=
    Json.mkObj
      [("transition", g.decl.transition), ("guard", g.decl.guard),
       ("serial", soundOn .serial g), ("statementSnapshot", soundOn .statementSnapshot g),
       ("transactionSnapshot", soundOn .transactionSnapshot g)]
  return Json.mkObj
    [("portable", portable guards), ("allBacked", allBacked (guards.map (·.decl))),
     ("guards", listJson describe guards)]

end Portable

/-- The commands this module adds to `hub-model`. -/
def commands : List Reference.Command :=
  [("sql-batch", Batch.run), ("sql-isolation", Isolation.run),
   ("sql-set-batch", SetBatch.run), ("sql-locks", Locks.run),
   ("sql-repeatable", Repeatable.run), ("sql-portable", Portable.run)]

end Reference.Sql
