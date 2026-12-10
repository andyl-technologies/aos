import Hub.Upload.Liveness

/-!
# Why the protocol is the way it is

`Today` is a small model of the direct-upload protocol as the code has it
now, with exactly the features that matter for the four findings below. Each
theorem exhibits a run of it that ends in a state the specified protocol
excludes, and names the theorem of the specification that excludes it.

The model keeps one session's SQL phase, whether its promotion permission has
been issued, whether the promotion copy is in flight, whether the final key
holds the session's bytes, whether the guard's reservation is held, whether
the staging object exists, whether the slot and quota are held, and whether a
later session obtained the key. Its steps follow the code:

* the permission is issued by retaining the baseline, which changes neither
  the row's state nor its version;
* the guard sends the copy on the permission alone, without consulting SQL;
* a client abort is accepted from `staged_verified`, with or without a
  permission;
* the reaper moves any non-terminal row to `aborted` and releases the slot,
  touching neither the provider nor the guard;
* the guard releases its reservation only on a commit acknowledgement.

## The findings

**A reap during a promotion strands the bytes** (`reap_strands_bytes`). The
permission is out and the copy is in flight; the session expires and the
reaper aborts it in SQL; the copy lands. The final key now holds the bytes of
a session the database says was aborted. The same happens with a client
abort in place of the reaper (`abort_after_permit_strands_bytes`). The
specification makes `promoting` a latch that neither can pass
(`Hub.Upload.permit_fences_abort`), and proves
`Hub.Upload.abort_side_never_promoted`. The standalone native runtime has the
same shape with the copy sent to the real final path before the SQL commit.

**An aborted session keeps the key forever** (`aborted_keeps_key`,
`aborted_holder_reachable`). The session reserved the key and then aborted.
Nothing releases a reservation whose session did not commit, so no later
session and no other writer can ever use the key again. The specification
closes the session's book on every terminal path and proves
`Hub.Upload.aborted_leaves_nothing` and
`Hub.Upload.later_session_can_reserve`.

**A reap leaks the staging object and releases the slot anyway**
(`reap_leaks_staging`). The row is `aborted`, the slot is free, the staging
upload is still at the provider, and nothing records it. The specification's
reaper only starts the abort; `abortSettled` needs the staging disposition
settled (`Hub.Upload.Reaper.finalize_needs_evidence`).

## Theorems

* `run_star`: a list of accepted steps is a run of today's protocol.
* `reap_strands_bytes`: a reap during an in-flight promotion leaves the new
  bytes at the final key with the session aborted.
* `abort_after_permit_strands_bytes`: so does a client abort after the permission was issued.
* `reap_leaks_staging`: a reap frees the slot and leaves the staging object, unrecorded.
* `aborted_holder_reachable`: a session can abort while holding the key's reservation.
* `aborted_keeps_key`: from then on the reservation is never released and no
  later session obtains the key.
-/

namespace Hub.Upload.Today

/-- One session and its final key, as the current code treats them. -/
structure State where
  /-- The SQL `state`. `promoting` is never used: today there is no latch. -/
  phase : Phase
  /-- Whether the promotion permission has been issued. -/
  permitted : Bool
  /-- Whether the promotion copy is in flight to the final key. -/
  copying : Bool
  /-- Whether the final key holds this session's bytes. -/
  finalNew : Bool
  /-- Whether the guard's reservation for this session is held. -/
  held : Bool
  /-- Whether the staging object exists at the provider. -/
  staging : Bool
  /-- Whether the slot and quota are still held. -/
  slot : Bool
  /-- Whether a later session obtained the key. -/
  laterOwner : Bool
  deriving DecidableEq, Repr

/-- A verified session with its staging object, before it reserves the key. -/
def State.init : State :=
  { phase := .stagedVerified, permitted := false, copying := false, finalNew := false,
    held := false, staging := true, slot := true, laterOwner := false }

/-- One step. -/
inductive Event where
  /-- The guard reserves the key for the session. -/
  | reserve
  /-- The baseline is retained and the permission issued. -/
  | permit
  /-- The guard sends the copy. -/
  | send
  /-- The copy takes effect. -/
  | land
  /-- SQL commits. -/
  | commit
  /-- The guard hears of the commit and releases the reservation. -/
  | ack
  /-- The client aborts. -/
  | clientAbort
  /-- The abort removes the staging object and finishes. -/
  | abortCleanup
  /-- The expiry reaper finishes the session. -/
  | reap
  /-- A later session asks for the key. -/
  | laterReserve
  deriving DecidableEq, Repr

/-- The guard of each step, as the code has it. -/
def Allowed (s : State) : Event → Prop
  | .reserve => s.phase = .stagedVerified ∧ s.held = false
  | .permit => s.phase = .stagedVerified ∧ s.held = true ∧ s.permitted = false
  | .send => s.permitted = true ∧ s.held = true ∧ s.copying = false ∧ s.finalNew = false
  | .land => s.copying = true
  | .commit => s.phase = .stagedVerified ∧ s.finalNew = true
  | .ack => s.phase = .committed ∧ s.held = true
  | .clientAbort => s.phase = .stagedVerified
  | .abortCleanup => s.phase = .abortPending
  | .reap => s.phase.terminal = false
  | .laterReserve => s.held = false

/-- Whether a step is allowed is decidable. -/
instance (s : State) (e : Event) : Decidable (Allowed s e) := by
  cases e <;> simp only [Allowed] <;> infer_instance

/-- The state after a step. -/
def apply (s : State) : Event → State
  | .reserve => { s with held := true }
  | .permit => { s with permitted := true }
  | .send => { s with copying := true }
  | .land => { s with copying := false, finalNew := true }
  | .commit => { s with phase := .committed, slot := false }
  | .ack => { s with held := false }
  | .clientAbort => { s with phase := .abortPending }
  | .abortCleanup => { s with phase := .aborted, staging := false, slot := false }
  | .reap => { s with phase := .aborted, slot := false }
  | .laterReserve => { s with laterOwner := true }

/-- One step of today's protocol. -/
def Step (s t : State) : Prop :=
  ∃ e, Allowed s e ∧ t = apply s e

/-- Runs steps in order, stopping at the first one that is not allowed. -/
def run (s : State) : List Event → Option State
  | [] => some s
  | e :: rest => if Allowed s e then run (apply s e) rest else none

/-- A list of accepted steps is a run of today's protocol. -/
theorem run_star {events : List Event} {s t : State} (h : run s events = some t) :
    Star Step s t := by
  induction events generalizing s with
  | nil =>
    simp only [run, Option.some.injEq] at h
    exact h ▸ .refl s
  | cons e rest ih =>
    simp only [run] at h
    split at h
    · rename_i allowed
      exact .head ⟨e, allowed, rfl⟩ (ih h)
    · cases h

/-- A reap during an in-flight promotion: the session is aborted in SQL, its
slot is released, and then its bytes arrive at the final key. -/
theorem reap_strands_bytes :
    ∃ t, Star Step .init t ∧ t.phase = .aborted ∧ t.finalNew = true ∧ t.slot = false :=
  ⟨_, run_star (events := [.reserve, .permit, .send, .reap, .land]) rfl, by decide⟩

/-- A client abort accepted after the permission was issued has the same
end: the copy is sent on the permission and lands for an aborting session. -/
theorem abort_after_permit_strands_bytes :
    ∃ t, Star Step .init t ∧ t.phase = .aborted ∧ t.finalNew = true :=
  ⟨_, run_star (events := [.reserve, .permit, .clientAbort, .send, .land, .abortCleanup]) rfl,
    by decide⟩

/-- A reap frees the slot and leaves the staging object at the provider,
with no record that it is there. -/
theorem reap_leaks_staging :
    ∃ t, Star Step .init t ∧ t.phase = .aborted ∧ t.slot = false ∧ t.staging = true :=
  ⟨_, run_star (events := [.reap]) rfl, by decide⟩

/-- A session can abort while it holds the key's reservation. -/
theorem aborted_holder_reachable :
    ∃ t, Star Step .init t ∧ t.phase = .aborted ∧ t.held = true ∧ t.laterOwner = false :=
  ⟨_, run_star (events := [.reserve, .clientAbort, .abortCleanup]) rfl, by decide⟩

/-- Once a session is aborted while holding the reservation, the reservation
is never released and no later session ever obtains the key: the only
release is the acknowledgement of a commit that will never happen. -/
theorem aborted_keeps_key {s t : State} (run : Star Step s t) (aborted : s.phase = .aborted)
    (held : s.held = true) (free : s.laterOwner = false) :
    t.phase = .aborted ∧ t.held = true ∧ t.laterOwner = false := by
  induction run with
  | refl => exact ⟨aborted, held, free⟩
  | tail _ step ih =>
    obtain ⟨phase, holds, none_⟩ := ih
    obtain ⟨e, allowed, rfl⟩ := step
    cases e <;> simp_all [Allowed, apply, Phase.terminal]

end Hub.Upload.Today
