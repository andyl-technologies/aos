import Hub.Publish.RegistryRestoreSafety

/-!
# A registry across a database restore: why each row is reconciled

The reconciliation pass of `Hub.Publish.RegistryRestore` does not trust three
restored rows: it raises the channel floor and the index generation to what
was shown to the world, and it rebuilds the authority row from the
confirmation receipt. This module leaves each of the three rows as restored,
one at a time, and exhibits what goes wrong.

Each weakened design is the specified one with a single row kept
(`reconcileKeeping`); everything else, including the incarnation fence, is
unchanged. So each failure is the work of callers admitted after the restore
doing ordinary, allowed things.

## Theorems

* `floor_restored_backward_offers_older_release`: with the restored channel
  row kept, the channel lists a release older than the floor consumers were
  already given.
* `unfloored_index_reissues_generation`: with the restored index row kept,
  an index generation that was published is issued again with other content.
* `unreconciled_authority_admits_second_writer`: with the restored authority
  row kept, writes land at two placements under one generation.
-/

namespace Hub.Publish.RegistryRestore

/-- The row a weakened pass leaves as restored. -/
inductive Kept where
  /-- The channel row: the floor may go back. -/
  | channel
  /-- The index row: the generation is not raised. -/
  | index
  /-- The authority row: the confirmation receipt is not read. -/
  | authority
  deriving DecidableEq, Repr

/-- The registry after a pass that leaves one row as restored. -/
def reconcileKeeping (kept : Kept) (seen : Seen) (r : Registry.State) : Registry.State :=
  match kept with
  | .channel => { reconcileReg seen r with channel := r.channel }
  | .index => { reconcileReg seen r with index := r.index }
  | .authority => { reconcileReg seen r with auth := r.auth }

/-- The effect with a pass that leaves one row as restored. The receipts
outside the database are not touched by the pass. -/
def applyKeeping (kept : Kept) (tm : Timing) (s : State) : Event → State
  | .reconcile =>
    { s with
      reg := reconcileKeeping kept s.seen s.reg
      mirror := reconcileMirror s.mirror
      mode := .normal }
  | e => apply tm s e

/-- One step with a pass that leaves one row as restored. -/
def StepKeeping (kept : Kept) (tm : Timing) (s t : State) : Prop :=
  ∃ e, Allowed tm s e ∧ t = applyKeeping kept tm s e

/-- A registry with one placement, which is its writer. -/
def single : State := State.initial [1] ⟨1, 0, 0⟩

/-! ## A channel floor that goes back -/

/-- An index is installed and attests releases 3 and 5. The channel is
advanced to 3 and the backup is taken. The channel is advanced to 5. The
backup is restored and reconciled. -/
def floorSchedule : List Event :=
  [ .reg 0 (.index (.install 0 ⟨0, 7, 0, true, true⟩)), .reg 0 (.attest 3), .reg 0 (.attest 5),
    .reg 0 (.advance 0 3), .capture, .reg 0 (.advance 1 5), .restore, .reconcile ]

/-- With the restored channel row kept, a serving registry lists release 3
for a channel whose consumers were already given release 5. The specified
pass raises the floor to 5 and unlists the channel
(`frontier_not_below_seen_floor`). -/
theorem floor_restored_backward_offers_older_release :
    ∃ s, Star (StepKeeping .channel .standard) single s ∧ s.mode = .normal ∧
      s.reg.channel.frontier = some 3 ∧ s.seen.floor = 5 :=
  ⟨run (applyKeeping .channel .standard) single floorSchedule,
    star_run (allowed := Allowed .standard) (by decide), by decide, by decide, by decide⟩

/-! ## An index generation issued twice -/

/-- An index is installed and the backup is taken. A second index is
installed, with content 8, as generation 2. -/
def indexBefore : List Event :=
  [ .reg 0 (.index (.install 0 ⟨0, 7, 0, true, true⟩)), .capture,
    .reg 0 (.index (.install 1 ⟨0, 8, 0, true, true⟩)) ]

/-- The backup is restored and reconciled, and a builder of the new
incarnation installs an index with content 9. -/
def indexAfter : List Event :=
  [ .restore, .reconcile, .reg 1 (.index (.install 1 ⟨0, 9, 0, true, true⟩)) ]

/-- With the restored index row kept, generation 2 is published with content
8 before the restore and with content 9 after it. The specified pass raises
the generation, so the next install is generation 3
(`install_issues_unseen`). -/
theorem unfloored_index_reissues_generation :
    ∃ s t, Star (StepKeeping .index .standard) single s ∧
      Star (StepKeeping .index .standard) s t ∧
      s.reg.index.generation = 2 ∧ s.reg.index.content = some 8 ∧
      t.reg.index.generation = 2 ∧ t.reg.index.content = some 9 :=
  ⟨run (applyKeeping .index .standard) single indexBefore,
    run (applyKeeping .index .standard)
      (run (applyKeeping .index .standard) single indexBefore) indexAfter,
    star_run (allowed := Allowed .standard) (by decide),
    star_run (allowed := Allowed .standard) (by decide), by decide, by decide, by decide, by decide⟩

/-! ## A second writer under one generation -/

/-- A registry with two placements; the first is its writer. -/
def pair : State := State.initial [1, 2] ⟨1, 0, 0⟩

/-- Placement 1 is confirmed as the writer at generation 1 and the backup is
taken. Placement 2 is requested, fenced, and confirmed at generation 2, and
a write lands there. The backup is restored and reconciled. An operator of
the new incarnation asks for placement 1 again: the restored row calls that
generation 2, every floor is already there, so it is confirmed, and a write
lands at placement 1. -/
def writerSchedule : List Event :=
  [ .reg 0 (.authority (.fence 1 1)), .reg 0 (.authority (.fence 2 1)),
    .reg 0 (.authority (.recordFence 1)), .reg 0 (.authority (.confirm 1)), .capture,
    .reg 0 (.authority (.request 1 ⟨2, 0, 0⟩)), .reg 0 (.authority (.fence 1 2)),
    .reg 0 (.authority (.fence 2 2)), .reg 0 (.authority (.recordFence 2)),
    .reg 0 (.authority (.confirm 2)), .reg 0 (.authority (.openTicket 2)),
    .reg 0 (.authority (.land 2 2)), .restore, .reconcile,
    .reg 1 (.authority (.request 1 ⟨1, 0, 0⟩)), .reg 1 (.authority (.recordFence 2)),
    .reg 1 (.authority (.confirm 2)), .reg 1 (.authority (.openTicket 1)),
    .reg 1 (.authority (.land 1 2)) ]

/-- With the restored authority row kept, writes land at placement 1 and at
placement 2 under generation 2. The specified pass asks for a generation
above every store floor (`reconciled_generation_unseen`), and writes that
landed under one generation landed at one placement
(`one_writer_per_generation`). -/
theorem unreconciled_authority_admits_second_writer :
    ∃ s, Star (StepKeeping .authority .standard) pair s ∧
      (⟨1, 2⟩ : Authority.Ticket) ∈ s.reg.auth.landed ∧
      (⟨2, 2⟩ : Authority.Ticket) ∈ s.reg.auth.landed :=
  ⟨run (applyKeeping .authority .standard) pair writerSchedule,
    star_run (allowed := Allowed .standard) (by decide), by decide, by decide⟩

end Hub.Publish.RegistryRestore
