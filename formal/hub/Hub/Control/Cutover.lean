import Hub.Base

/-!
# The topology cutover ledger

A topology cutover moves a deployment from one storage and database layout
to another. Its evidence is a signed *transition ledger*: the stages the
attempt went through, in order, each with the number of target writers that
were open during it. A verifier accepts or refuses a ledger. This module
specifies exactly which ledgers are accepted, as a pure function, and proves
the properties a reader of an accepted ledger may rely on.

## The accepted ledgers

```text
 succeeded      quiesced, backed_up, transformed, validated, switched, closed
 rolled back    quiesced, backed_up, transformed, validated, switched, rolled_back
 failed closed  quiesced, backed_up, transformed, validated, failed_closed
```

An attempt starts from `planned`, which is not recorded. Each recorded stage
follows the previous one by the transition relation `follows`. The attempt
ends at exactly one of the three terminal stages, and nothing follows a
terminal stage.

**Target writes open exactly once, and only on success.** The ledger records
for each stage how many target writers were admitted. A succeeded attempt
has none through `validated` and one from `switched` on: writes opened once,
after every gate passed. A rolled-back or failed-closed attempt has none at
any stage: an attempt that did not succeed never admitted a target write, so
rolling it back loses nothing.

## Design decisions

**The predicate is defined by the transition relation, not by listing the
three ledgers.** `accepts` walks the ledger checking each step against
`follows`. `accepts_iff` then proves that the ledgers it accepts are exactly
the three above, so the list in the documentation and the rule in the
verifier cannot drift apart.

**There is no partial acceptance.** A ledger that stops before a terminal
stage is refused (`prefix_refused`), and so is one that continues after it
(`extension_refused`). A crashed attempt's evidence is an incomplete ledger;
it proves nothing, and the retry is a new attempt with its own ledger.

## Theorems

* `accepts_iff`: the accepted stage sequences are exactly the three listed.
* `accepted_one_terminal`: an accepted ledger has exactly one terminal
  stage, and it is the last.
* `accepted_gates_in_order`: an accepted ledger begins quiesced, backed up,
  transformed, validated, in that order.
* `prefix_refused`, `extension_refused`: no proper prefix and no extension
  of an accepted ledger is accepted.
* `acceptsLedger_iff`: the accepted ledgers with their writer counts.
* `writes_open_once`: target writes open exactly once on success, at the
  switch, and never otherwise.
-/

namespace Hub.Control.Cutover

/-- A stage of a cutover attempt. -/
inductive Stage where
  /-- Writes to the old layout are stopped. -/
  | quiesced
  /-- Every source database and store is backed up and the backup
  verified. -/
  | backedUp
  /-- The new layout is built from the old. -/
  | transformed
  /-- The new layout passed every check and smoke test. -/
  | validated
  /-- Traffic was switched to the new layout. -/
  | switched
  /-- Rollback was closed unused: the attempt succeeded. Terminal. -/
  | closed
  /-- The old layout was restored and verified after the switch. Terminal. -/
  | rolledBack
  /-- The attempt stopped before the switch with writes closed. Terminal. -/
  | failedClosed
  deriving DecidableEq, Repr

/-- Whether a stage ends an attempt. -/
def Stage.terminal : Stage → Bool
  | .closed => true
  | .rolledBack => true
  | .failedClosed => true
  | _ => false

/-- The transition relation: whether `next` may be recorded directly after
`previous`. `none` is the unrecorded `planned` state every attempt starts
from. -/
def follows : Option Stage → Stage → Bool
  | none, .quiesced => true
  | some .quiesced, .backedUp => true
  | some .backedUp, .transformed => true
  | some .transformed, .validated => true
  | some .validated, .switched => true
  | some .validated, .failedClosed => true
  | some .switched, .closed => true
  | some .switched, .rolledBack => true
  | _, _ => false

/-- Whether the rest of a ledger is a legal continuation from a stage and
ends at a terminal stage. -/
def walk : Option Stage → List Stage → Bool
  | previous, [] => (previous.map Stage.terminal).getD false
  | previous, next :: rest => follows previous next && walk (some next) rest

/-- **The acceptance predicate** on the sequence of stages: every step
follows the transition relation from `planned`, and the last stage is
terminal. -/
def accepts (ledger : List Stage) : Bool :=
  walk none ledger

/-- The ledger of a succeeded attempt. -/
def succeeded : List Stage :=
  [.quiesced, .backedUp, .transformed, .validated, .switched, .closed]

/-- The ledger of a rolled-back attempt. -/
def rolledBack : List Stage :=
  [.quiesced, .backedUp, .transformed, .validated, .switched, .rolledBack]

/-- The ledger of an attempt that failed closed. -/
def failedClosed : List Stage :=
  [.quiesced, .backedUp, .transformed, .validated, .failedClosed]

/-- Nothing follows a terminal stage. -/
theorem follows_terminal {previous next : Stage} (done : previous.terminal = true) :
    follows (some previous) next = false := by
  cases previous <;> cases next <;> simp_all [Stage.terminal, follows]

/-- After a terminal stage the only accepted continuation is to stop. -/
theorem walk_terminal {previous : Stage} (done : previous.terminal = true) (rest : List Stage) :
    walk (some previous) rest = true ↔ rest = [] := by
  cases rest with
  | nil => simp [walk, done]
  | cons next more => simp [walk, follows_terminal done]

/-- From `switched` the attempt closes or rolls back, and stops. -/
theorem walk_switched (rest : List Stage) :
    walk (some .switched) rest = true ↔ rest = [.closed] ∨ rest = [.rolledBack] := by
  cases rest with
  | nil => simp [walk, Stage.terminal]
  | cons next more =>
    cases next <;> simp [walk, follows, walk_terminal (previous := .closed) rfl,
      walk_terminal (previous := .rolledBack) rfl]

/-- From `validated` the attempt switches or fails closed. -/
theorem walk_validated (rest : List Stage) :
    walk (some .validated) rest = true ↔
      rest = [.switched, .closed] ∨ rest = [.switched, .rolledBack] ∨ rest = [.failedClosed] := by
  cases rest with
  | nil => simp [walk, Stage.terminal]
  | cons next more =>
    cases next <;> simp [walk, follows, walk_switched,
      walk_terminal (previous := .failedClosed) rfl]

/-- **Exactly three ledgers.** The acceptance predicate accepts the
succeeded, rolled-back, and failed-closed ledgers and nothing else. -/
theorem accepts_iff (ledger : List Stage) :
    accepts ledger = true ↔ ledger = succeeded ∨ ledger = rolledBack ∨ ledger = failedClosed := by
  have transformed : ∀ rest, walk (some .transformed) rest = true ↔
      rest = [.validated, .switched, .closed] ∨ rest = [.validated, .switched, .rolledBack] ∨
        rest = [.validated, .failedClosed] := by
    intro rest
    cases rest with
    | nil => simp [walk, Stage.terminal]
    | cons next more => cases next <;> simp [walk, follows, walk_validated]
  have backedUp : ∀ rest, walk (some .backedUp) rest = true ↔
      rest = [.transformed, .validated, .switched, .closed] ∨
        rest = [.transformed, .validated, .switched, .rolledBack] ∨
        rest = [.transformed, .validated, .failedClosed] := by
    intro rest
    cases rest with
    | nil => simp [walk, Stage.terminal]
    | cons next more => cases next <;> simp [walk, follows, transformed]
  have quiesced : ∀ rest, walk (some .quiesced) rest = true ↔
      rest = [.backedUp, .transformed, .validated, .switched, .closed] ∨
        rest = [.backedUp, .transformed, .validated, .switched, .rolledBack] ∨
        rest = [.backedUp, .transformed, .validated, .failedClosed] := by
    intro rest
    cases rest with
    | nil => simp [walk, Stage.terminal]
    | cons next more => cases next <;> simp [walk, follows, backedUp]
  cases ledger with
  | nil => simp [accepts, walk, succeeded, rolledBack, failedClosed]
  | cons next more =>
    cases next <;> simp [accepts, walk, follows, quiesced, succeeded, rolledBack, failedClosed]

/-- An accepted ledger has exactly one terminal stage, and it is the last
stage. -/
theorem accepted_one_terminal {ledger : List Stage} (accepted : accepts ledger = true) :
    (ledger.filter Stage.terminal).length = 1 ∧
      (ledger.getLast?.map Stage.terminal) = some true := by
  rcases (accepts_iff ledger).mp accepted with rfl | rfl | rfl <;> decide

/-- An accepted ledger begins with the four gates in order: quiesced, backed
up, transformed, validated. Nothing is switched, and no attempt ends, before
all four. -/
theorem accepted_gates_in_order {ledger : List Stage} (accepted : accepts ledger = true) :
    ledger.take 4 = [.quiesced, .backedUp, .transformed, .validated] := by
  rcases (accepts_iff ledger).mp accepted with rfl | rfl | rfl <;> decide

/-- No proper prefix of an accepted ledger is accepted: an attempt whose
evidence stops early proves nothing. -/
theorem prefix_refused {ledger : List Stage} (accepted : accepts ledger = true) {n : Nat}
    (shorter : n < ledger.length) : accepts (ledger.take n) = false := by
  rcases (accepts_iff ledger).mp accepted with rfl | rfl | rfl
  all_goals
    have : n < 6 := Nat.lt_of_lt_of_le shorter (by decide)
    match n, this with
    | 0, _ => decide
    | 1, _ => decide
    | 2, _ => decide
    | 3, _ => decide
    | 4, _ => first | decide | exact absurd shorter (by decide)
    | 5, _ => first | decide | exact absurd shorter (by decide)

/-- Nothing may be recorded after a terminal stage: an accepted ledger with
any stage appended is refused. -/
theorem extension_refused {ledger : List Stage} (accepted : accepts ledger = true) (extra : Stage) :
    accepts (ledger ++ [extra]) = false := by
  rcases (accepts_iff ledger).mp accepted with rfl | rfl | rfl <;> cases extra <;> decide

/-! ## Target writes -/

/-- One recorded transition: the stage reached and the number of target
writers admitted during it. -/
structure Entry where
  /-- The stage reached. -/
  stage : Stage
  /-- How many target writers were open. -/
  writesOpen : Nat
  deriving DecidableEq, Repr

/-- The writer counts an accepted ledger must show: one from `switched` on
when the attempt closed successfully, zero everywhere otherwise. -/
def expectedWrites (stages : List Stage) : List Nat :=
  if stages.getLast? = some .closed then
    stages.map fun stage => if stage = .switched ∨ stage = .closed then 1 else 0
  else stages.map fun _ => 0

/-- **The acceptance predicate** on a full ledger: the stages are accepted
and the writer counts are the ones that outcome requires. -/
def acceptsLedger (ledger : List Entry) : Bool :=
  accepts (ledger.map (·.stage)) &&
    decide (ledger.map (·.writesOpen) = expectedWrites (ledger.map (·.stage)))

/-- The accepted ledgers, with their writer counts. -/
theorem acceptsLedger_iff (ledger : List Entry) :
    acceptsLedger ledger = true ↔
      (ledger.map (·.stage) = succeeded ∧ ledger.map (·.writesOpen) = [0, 0, 0, 0, 1, 1]) ∨
        (ledger.map (·.stage) = rolledBack ∧ ledger.map (·.writesOpen) = [0, 0, 0, 0, 0, 0]) ∨
        (ledger.map (·.stage) = failedClosed ∧ ledger.map (·.writesOpen) = [0, 0, 0, 0, 0]) := by
  simp only [acceptsLedger, Bool.and_eq_true, decide_eq_true_eq, accepts_iff]
  constructor
  · rintro ⟨shape | shape | shape, counts⟩
    · exact .inl ⟨shape, by rw [counts, shape]; decide⟩
    · exact .inr (.inl ⟨shape, by rw [counts, shape]; decide⟩)
    · exact .inr (.inr ⟨shape, by rw [counts, shape]; decide⟩)
  · rintro (⟨shape, counts⟩ | ⟨shape, counts⟩ | ⟨shape, counts⟩)
    · exact ⟨.inl shape, by rw [counts, shape]; decide⟩
    · exact ⟨.inr (.inl shape), by rw [counts, shape]; decide⟩
    · exact ⟨.inr (.inr shape), by rw [counts, shape]; decide⟩

/-- How many times the writer count rises from zero along a ledger. -/
def opens : Nat → List Nat → Nat
  | _, [] => 0
  | previous, count :: rest => (if previous = 0 ∧ 0 < count then 1 else 0) + opens count rest

/-- **Target writes open exactly once, and only on success.** In an accepted
ledger that ends `closed`, the writer count rises from zero exactly once and
no writer is open before the switch. In an accepted ledger that ends any
other way, no target writer is ever open. -/
theorem writes_open_once {ledger : List Entry} (accepted : acceptsLedger ledger = true) :
    (ledger.map (·.stage) = succeeded ∧ opens 0 (ledger.map (·.writesOpen)) = 1 ∧
        (ledger.map (·.writesOpen)).take 4 = [0, 0, 0, 0]) ∨
      (ledger.map (·.stage) ≠ succeeded ∧ ∀ count ∈ ledger.map (·.writesOpen), count = 0) := by
  rcases (acceptsLedger_iff ledger).mp accepted with
    ⟨shape, counts⟩ | ⟨shape, counts⟩ | ⟨shape, counts⟩
  · exact .inl ⟨shape, by rw [counts]; decide, by rw [counts]; decide⟩
  · exact .inr ⟨by rw [shape]; decide, by rw [counts]; decide⟩
  · exact .inr ⟨by rw [shape]; decide, by rw [counts]; decide⟩

end Hub.Control.Cutover
