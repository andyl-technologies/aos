import Hub.Job
import Hub.Upload.Safety

/-!
# The expiry reaper

A client can vanish between admission and Complete. Its session then holds a
quota reservation, a ticket or slot, perhaps the final key's reservation, and
a staging upload at the provider. The reaper is the background loop that
ends such sessions. It runs on every replica, with no lease.

## Two phases

**Phase one: claim.** For a session whose `expires_at` plus the grace has
passed on the reaper's own clock, the reaper performs the row's `reapClaim`
transition: `admitted` or `staged_verified` becomes `abort_pending`. Nothing
is released. From that moment the session is an ordinary abort, and the
cleanup it owes is a durable job (`CleanupJob`, an instance of `Hub.Job`)
keyed by the session: abort the staging multipart upload or delete the
staging object, and have the final key's guard close the session's book.

**Phase two: finalize.** When the job's effects are done the reaper performs
`abortSettled`, which releases the quota and the ticket or slot. `finalize`
is refused unless the staging disposition is settled (removed, or recorded as
a leak with its size) and the reservation is released
(`finalize_needs_evidence`); `Hub.Upload.Complete` ties those two flags to
the journal and the guard.

What the reaper never does:

* It never claims a `promoting` session (`promoting_not_claimed`). A
  permission is out, so the final key decides; a recovery actor settles the
  guard and commits or rolls back (`Hub.Upload.Liveness`).
* It never finishes a session in `abort_unknown` by the passage of time
  (`unknown_not_claimed`, with `Hub.Upload.unknown_needs_settlement`): the
  slot of a session whose provider outcome is unknown stays occupied until
  the outcome is settled.
* It never releases in phase one (`claim_holds_slot`).

## Exclusion without a lease

Every reaper step is a compare-and-swap on the session row. Two replicas that
list the same row read the same version; the first claim advances it and the
second is refused (`claim_one_winner`). A commit, a client abort, or any
other transition that lands first refuses the reaper's stale claim the same
way (`stale_claim_refused`). Phase two inherits the fence of `Hub.Job`: a
worker that was taken over presents a claim number that is no longer current
(`cleanup_reclaim_fences`), and the job's result is recorded once
(`cleanup_recorded_once`).

## The scan cursor

A sweep inspects a bounded number of candidates (`budget`, the page size
times the pages per sweep). Rows the reaper may not finish yet, such as a
`promoting` session or an abort whose cleanup keeps failing, stay candidates.
A sweep that always started from the first candidate would never reach a row
behind `budget` such rows (`fromStart_misses`). The cursor is therefore
round-robin and must survive a restart: a durable row, compared and swapped
like `write_recovery_cursors`, or a boundary re-derived from durable state.

The cursor is specified as a ring: the candidates in scan order, starting
just after the last one inspected. A sweep inspects the first `budget`
entries of the ring and rotates them to the back (`rotate`). `ring` computes
the ring from a key cursor, which is what an implementation stores.
`visited_within` is the fairness property: a candidate at position `index`
of the ring is inspected within `index / budget` further sweeps, so every
candidate is inspected within `length / budget` sweeps whatever the others
are. The cursor is fairness only; a lost or stale cursor delays a session
and cannot make a wrong transition succeed.

## Theorems

* `visited_within`: every candidate in the ring is inspected within a bounded number of sweeps.
* `fromStart_misses`: a sweep that restarts from the first candidate never
  inspects a position at or beyond the budget.
* `ring_perm_length`: the ring holds every candidate exactly as often as the list does.
* `check_iff`, `run_reaches`: the executable check accepts exactly the allowed
  steps, and a replay takes only steps of the reaper.
* `apply_row`: the row a step addressed is that row after its transition.
* `claim_one_winner`: of two replicas claiming one session from the same reading, one is refused.
* `stale_claim_refused`: a claim prepared before any other accepted transition
  of the row is refused.
* `claim_holds_slot`: a claim releases nothing.
* `promoting_not_claimed`, `unknown_not_claimed`: sessions the reaper must leave alone.
* `finalize_needs_evidence`: phase two needs the staging disposition settled and
  the reservation released.
* `Wf.init`, `Wf.step`: every row the reaper touches keeps its accounting tied to its phase.
* `cleanupTiming_valid`: the cleanup job's constants are valid.
* `cleanup_reclaim_fences`, `cleanup_recorded_once`, `cleanup_can_exit`: the
  cleanup job inherits the durable job's fence, its single result, and its exit.
-/

namespace Hub.Upload.Reaper

/-! ## The round-robin cursor -/

section Ring

variable {κ : Type}

/-- The candidates a sweep inspects: the first `budget` of the ring. -/
def visited (budget : Nat) (ring : List κ) : List κ :=
  ring.take budget

/-- The ring after a sweep: the inspected candidates move to the back. -/
def rotate (budget : Nat) (ring : List κ) : List κ :=
  ring.drop budget ++ ring.take budget

/-- The ring after a number of sweeps. -/
def sweeps (budget : Nat) : Nat → List κ → List κ
  | 0, ring => ring
  | n + 1, ring => sweeps budget n (rotate budget ring)

/-- Fairness of the round-robin cursor. A candidate at position `index` of
the ring is inspected by a sweep no later than `index / budget` sweeps from
now. No candidate is skipped forever, however many others there are and
whatever becomes of them. -/
theorem visited_within {budget : Nat} (positive : 0 < budget) (index : Nat) :
    ∀ (ring : List κ) (k : κ), ring[index]? = some k →
      ∃ n, n * budget ≤ index ∧ k ∈ visited budget (sweeps budget n ring) := by
  induction index using Nat.strongRecOn with
  | _ index ih =>
    intro ring k at_
    by_cases near : index < budget
    · refine ⟨0, by omega, ?_⟩
      have taken : (ring.take budget)[index]? = some k := by
        rw [List.getElem?_take]
        simp [near, at_]
      exact List.mem_of_getElem? taken
    · have inside : index < ring.length := by
        cases bound : ring[index]? with
        | none => rw [bound] at at_; cases at_
        | some _ => exact (List.getElem?_eq_some_iff.mp bound).1
      have moved : (rotate budget ring)[index - budget]? = some k := by
        unfold rotate
        rw [List.getElem?_append_left (by rw [List.length_drop]; omega), List.getElem?_drop]
        have same : budget + (index - budget) = index := by omega
        rw [same]
        exact at_
      obtain ⟨n, bound, found⟩ := ih (index - budget) (by omega) (rotate budget ring) k moved
      refine ⟨n + 1, ?_, found⟩
      rw [Nat.succ_mul]
      omega

/-- A sweep that starts from the first candidate every time, because its
cursor did not survive, never inspects a position at or beyond the budget. -/
theorem fromStart_misses {budget index : Nat} (beyond : budget ≤ index) (ring : List κ) :
    (visited budget ring)[index]? = none := by
  unfold visited
  rw [List.getElem?_take]
  simp [Nat.not_lt.mpr beyond]

end Ring

/-- The ring a key cursor stands for: the candidates above the cursor in scan
order, then those at or below it. -/
def ring (cursor : Nat) (ids : List Nat) : List Nat :=
  ids.filter (cursor < ·) ++ ids.filter (· ≤ cursor)

/-- The cursor after a sweep: the last candidate inspected, or the old cursor
when there was none. -/
def nextCursor (budget cursor : Nat) (ids : List Nat) : Nat :=
  ((visited budget (ring cursor ids)).getLast?).getD cursor

/-- The ring holds exactly the candidates: none is dropped and none is
added. -/
theorem ring_perm_length (cursor : Nat) (ids : List Nat) :
    (ring cursor ids).length = ids.length := by
  unfold ring
  induction ids with
  | nil => rfl
  | cons id rest ih =>
    simp only [List.length_append, List.filter_cons, List.length_cons] at ih ⊢
    by_cases above : cursor < id
    · have notBelow : ¬id ≤ cursor := by omega
      simp only [above, notBelow, decide_true, decide_false, Bool.false_eq_true, ↓reduceIte,
        List.length_cons]
      omega
    · have below : id ≤ cursor := by omega
      simp only [above, below, decide_true, decide_false, Bool.false_eq_true, ↓reduceIte,
        List.length_cons]
      omega

/-! ## The reaper's steps on the session table -/

/-- The session table as the reaper sees it. -/
structure State where
  /-- The session identifiers in scan order. -/
  ids : List Nat
  /-- The rows. -/
  row : Nat → Option Row

/-- Whether a row is a candidate at a reading of the reaper's clock: not
terminal, and past its expiry plus the grace. -/
def candidate (tm : Timing) (now : Nat) (r : Row) : Bool :=
  !r.phase.terminal && decide (r.expiresAt + tm.reapGrace ≤ now)

/-- The candidates in scan order. -/
def candidates (tm : Timing) (now : Nat) (s : State) : List Nat :=
  s.ids.filter fun id =>
    match s.row id with
    | some r => candidate tm now r
    | none => false

/-- One step on the table. -/
inductive Event where
  /-- Phase one, by a replica that read `expected` as the row's version. -/
  | claim (id expected now : Nat)
  /-- Phase two: finish the abort, with what the journal and the guard
  report. -/
  | finalize (id expected : Nat) (disposed released : Bool)
  /-- Any other actor's transition of the row: a commit, a client abort, a
  freeze. -/
  | other (id : Nat) (op : Op)
  deriving DecidableEq, Repr

/-- Why a step is refused. -/
inductive Denial where
  /-- No such session. -/
  | noSession
  /-- The row refused the transition. -/
  | row (why : Refusal)
  /-- Staging is neither removed nor recorded as leaked. -/
  | cleanupOwed
  /-- The final key's guard has not closed the session's book. -/
  | reservationHeld
  /-- `abortSettled` goes through `finalize`, which carries its evidence. -/
  | needsEvidence
  deriving DecidableEq, Repr

/-- The row transition a step performs. -/
def Event.op : Event → Op
  | .claim _ expected now => .reapClaim expected now
  | .finalize _ expected _ _ => .abortSettled expected
  | .other _ op => op

/-- The session a step addresses. -/
def Event.id : Event → Nat
  | .claim id _ _ | .finalize id _ _ _ | .other id _ => id

/-- What a step needs beside the row's consent. -/
def Event.evidence : Event → List (Bool × Denial)
  | .claim _ _ _ => []
  | .finalize _ _ disposed released => [(disposed, .cleanupOwed), (released, .reservationHeld)]
  | .other _ op =>
    [(match op with
      | .abortSettled _ => false
      | _ => true, .needsEvidence)]

/-- Whether a step is allowed: the session exists, the row accepts the
transition, and the evidence is there. -/
def Allowed (tm : Timing) (s : State) (e : Event) : Prop :=
  (∃ r, s.row e.id = some r ∧ r.Can tm e.op) ∧ ∀ c ∈ e.evidence, c.1 = true

/-- The table after a step. -/
def apply (tm : Timing) (s : State) (e : Event) : State :=
  match s.row e.id with
  | some r => { s with row := fun id => if id = e.id then some (r.after tm e.op) else s.row id }
  | none => s

/-- One step of the reaper or of another actor. -/
def Step (tm : Timing) (s t : State) : Prop :=
  ∃ e, Allowed tm s e ∧ t = apply tm s e

/-- Decides `Allowed`, with the reason for a refusal. -/
def check (tm : Timing) (s : State) (e : Event) : Except Denial Unit :=
  match s.row e.id with
  | none => .error .noSession
  | some r =>
    match r.check tm e.op with
    | .error why => .error (.row why)
    | .ok () => firstFailure e.evidence

/-- The check accepts exactly the allowed steps. -/
theorem check_iff (tm : Timing) (s : State) (e : Event) :
    check tm s e = .ok () ↔ Allowed tm s e := by
  unfold check Allowed
  cases held : s.row e.id with
  | none => simp
  | some r =>
    have decided := Row.check_iff tm r e.op
    cases verdict : r.check tm e.op with
    | error why =>
      rw [verdict] at decided
      simp only [reduceCtorEq, false_iff] at decided
      simp [verdict, decided]
    | ok u =>
      cases u
      rw [verdict] at decided
      simp only [true_iff] at decided
      simp [verdict, decided, firstFailure_ok]

/-- Runs steps in order. A refused step changes nothing and the run
continues. -/
def run (tm : Timing) (s : State) : List Event → List (Except Denial Unit) × State
  | [] => ([], s)
  | e :: rest =>
    match check tm s e with
    | .ok () =>
      let out := run tm (apply tm s e) rest
      (.ok () :: out.1, out.2)
    | .error why =>
      let out := run tm s rest
      (.error why :: out.1, out.2)

/-- A replay takes only steps of the table. -/
theorem run_reaches (tm : Timing) (s : State) (events : List Event) :
    Star (Step tm) s (run tm s events).2 := by
  induction events generalizing s with
  | nil => exact .refl s
  | cons e rest ih =>
    simp only [run]
    cases verdict : check tm s e with
    | error why => exact ih s
    | ok u =>
      cases u
      exact .head ⟨e, (check_iff tm s e).mp verdict, rfl⟩ (ih _)

/-! ## Exclusion -/

variable {tm : Timing} {s : State}

/-- The row a step addressed, after the step. -/
theorem apply_row {e : Event} {r : Row} (held : s.row e.id = some r) :
    (apply tm s e).row e.id = some (r.after tm e.op) := by
  simp [apply, held]

/-- A step addressed to a session is refused after any accepted step on that
session that was prepared against the same version: the row has moved on. -/
theorem stale_claim_refused {first second : Event} (won : Allowed tm s first)
    (same : second.id = first.id) (version : second.op.expected = first.op.expected) :
    ¬Allowed tm (apply tm s first) second := by
  obtain ⟨⟨r, held, can⟩, _⟩ := won
  rintro ⟨⟨r', held', can'⟩, _⟩
  rw [same, apply_row held] at held'
  cases held'
  exact one_winner can version can'

/-- Two replicas that read the same version of an expired session and both
claim it: the second claim is refused. No lease is involved. -/
theorem claim_one_winner {id expected now later : Nat}
    (won : Allowed tm s (.claim id expected now)) :
    ¬Allowed tm (apply tm s (.claim id expected now)) (.claim id expected later) :=
  stale_claim_refused won rfl rfl

/-- A claim releases nothing: the row is `abort_pending`, with its slot, its
quota, and its expiry as they were. -/
theorem claim_holds_slot {id expected now : Nat} (won : Allowed tm s (.claim id expected now)) :
    ∃ r, s.row id = some r ∧
      (apply tm s (.claim id expected now)).row id =
        some { r with phase := .abortPending, version := r.version + 1 } := by
  obtain ⟨⟨r, held, _⟩, _⟩ := won
  exact ⟨r, held, apply_row (e := .claim id expected now) held⟩

/-- The reaper never claims a session whose promotion permission is out. -/
theorem promoting_not_claimed {id expected now : Nat} {r : Row} (held : s.row id = some r)
    (latched : r.phase = .promoting) : ¬Allowed tm s (.claim id expected now) := by
  rintro ⟨⟨r', held', can⟩, _⟩
  rw [show (Event.claim id expected now).id = id from rfl, held] at held'
  cases held'
  rcases can.2.1 with phase | phase <;> rw [latched] at phase <;> cases phase

/-- The reaper never claims a session whose abort outcome is unknown. -/
theorem unknown_not_claimed {id expected now : Nat} {r : Row} (held : s.row id = some r)
    (unknown : r.phase = .abortUnknown) : ¬Allowed tm s (.claim id expected now) := by
  rintro ⟨⟨r', held', can⟩, _⟩
  rw [show (Event.claim id expected now).id = id from rfl, held] at held'
  cases held'
  rcases can.2.1 with phase | phase <;> rw [unknown] at phase <;> cases phase

/-- Phase two is accepted only with the staging disposition settled and the
reservation released. -/
theorem finalize_needs_evidence {id expected : Nat} {disposed released : Bool}
    (allowed : Allowed tm s (.finalize id expected disposed released)) :
    disposed = true ∧ released = true := by
  have evidence := allowed.2
  simp only [Event.evidence, List.forall_mem_cons, List.not_mem_nil, false_imp_iff,
    implies_true, and_true] at evidence
  exact evidence

/-- Every row has its accounting tied to its phase. -/
def Wf (s : State) : Prop :=
  ∀ id r, s.row id = some r → r.wf = true

/-- An empty table is well formed. -/
theorem Wf.init (ids : List Nat) : Wf ⟨ids, fun _ => none⟩ :=
  fun _ _ h => nomatch h

/-- Every step keeps every row's accounting tied to its phase: quota and
slot are released by the step that makes the row terminal and by no other. -/
theorem Wf.step {t : State} (wf : Wf s) (h : Step tm s t) : Wf t := by
  obtain ⟨e, ⟨⟨r, held, can⟩, _⟩, rfl⟩ := h
  intro id r' held'
  simp only [apply, held] at held'
  split at held'
  · cases held'
    exact Row.wf_after (wf e.id r held) can
  · exact wf id r' held'

/-! ## Phase two is a durable job -/

/-- What an aborting session owes before its row may become `aborted`. -/
structure Owed where
  /-- Abort the staging multipart upload or delete the staging object. -/
  staging : Bool
  /-- Have the final key's guard close the session's book. -/
  reservation : Bool
  deriving DecidableEq, Repr

/-- How the staging object was disposed of. -/
inductive Disposition where
  /-- It is gone. -/
  | removed
  /-- It could not be removed and is recorded as leaked, with its size. -/
  | leaked (size : Nat)
  deriving DecidableEq, Repr

/-- The cleanup job of one aborting session: identified by the session,
worked by a replica, with the staging disposition as its result. -/
abbrev CleanupJob := Hub.Job.Job Nat Nat Disposition Owed

/-- The cleanup jobs. -/
abbrev CleanupTable := Hub.Job.State Nat Nat Disposition Owed

/-- The cleanup job's constants: a 60 second claim, retries from 10 seconds
up to an hour, 6 attempts, at most 18 claims, kept a day. -/
def cleanupTiming : Hub.Job.Timing :=
  { lease := 60, backoffBase := 10, backoffCap := 3600, maxAttempts := 6, maxClaims := 18,
    retention := 86400 }

/-- The cleanup job's constants are valid. -/
theorem cleanupTiming_valid : cleanupTiming.Valid :=
  ⟨by decide, by decide, by decide, by decide, by decide⟩

/-- A replica whose cleanup claim was taken over is refused: it can neither
extend the claim, nor record a result, nor record a failure. Two replicas
working one session's cleanup never both record its disposition. -/
theorem cleanup_reclaim_fences {jobs : CleanupTable} (inv : Hub.Job.Inv cleanupTiming jobs)
    {job : CleanupJob} (member : job ∈ jobs.jobs) {replica now : Nat}
    (claimed : Hub.Job.Allowed cleanupTiming jobs (.claim job.id replica now))
    (result : Disposition) (later : Nat) :
    ¬Hub.Job.Allowed cleanupTiming (Hub.Job.apply cleanupTiming jobs (.claim job.id replica now))
        (.complete job.id job.claims result later) :=
  (Hub.Job.reclaim_fences_old_owner cleanupTiming_valid inv member claimed result later).2.1

/-- A session's staging disposition is recorded at most once. -/
theorem cleanup_recorded_once {jobs : CleanupTable} (inv : Hub.Job.Inv cleanupTiming jobs)
    {job : CleanupJob} (member : job ∈ jobs.jobs) : job.recorded.length ≤ 1 :=
  Hub.Job.result_recorded_once inv member

/-- A claimed cleanup job always has an exit, even if every replica that
claims it dies: it succeeds, or it is recorded dead, which is when the
staging object is recorded as leaked. -/
theorem cleanup_can_exit {jobs : CleanupTable} {job : CleanupJob} (member : job ∈ jobs.jobs)
    {owner expires : Nat} (isClaimed : job.phase = .claimed owner expires) (replica : Nat)
    (result : Disposition) :
    CanReach (Hub.Job.AutoStep cleanupTiming)
      (fun after => ∃ job' ∈ after.jobs, job'.id = job.id ∧ job'.phase.terminal = true) jobs :=
  Hub.Job.claimed_can_exit member isClaimed replica result

end Hub.Upload.Reaper
