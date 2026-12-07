import Hub.Cache.MultipartAccounting

/-!
# Multipart uploads: what each rule is for

Four runs, each under the protocol with exactly one rule relaxed, each
ending in a state the specification's theorems forbid. Every run is replayed
by the same `allowed` and `apply` as the specification, so each is a real
interleaving. For each run the specification refuses a step of it, and the
theorem says which.

All four share one opening: an uploader is admitted to write the archive of
store path 3 in parts, with a reservation of 100 bytes.

| Rule relaxed | What goes wrong |
| --- | --- |
| a ticket is released only when its upload is settled | the ticket expires and is recovered while the provider still holds a 60 byte part: the bytes are stored, nothing is reserved, and no record names them (`expired_release_strands_parts`) |
| a part is bound to its declared digest | a part with other content is stored under a declared number and the completion assembles the object from it (`unbound_digest_completes`) |
| an abort is confirmed only once the create cannot land | the row is recorded `aborted` and the ticket released; then the delayed create lands and leaves a session no row will ever abort (`early_confirm_leaves_session`) |
| a completion needs its session and consumes it | a re-sent complete request lands twice and the object is written twice (`unconsumed_completion_writes_twice`) |

## Theorems

* `witnesses_reaches`: a replay that ends in a bad state is a run of the
  relaxed protocol that reaches one.
* `expired_release_strands_parts`, `expired_release_refused`.
* `unbound_digest_stores_undeclared`, `unbound_digest_completes`,
  `unbound_digest_refused`.
* `early_confirm_leaves_session`, `early_confirm_refused`.
* `unconsumed_completion_writes_twice`, `unconsumed_completion_refused`.
-/

namespace Hub.Cache.Multipart.Counterexample

/-- Two placements, which is all these runs need. -/
local instance twoPlacements : Placements := ⟨2⟩

/-- The placement the runs write to. -/
def primary : Placement := ⟨0, by decide⟩

/-- A world where each store path has its own archive and nothing refers to
anything. -/
def world : World :=
  { narOf := fun h => h, refsOf := fun _ => [], quota := 1000000 }

/-- Whether replaying steps from an empty cache accepts every one and ends in
a state satisfying a test. -/
def witnesses (rules : Rules) (events : List Event) (bad : State → Bool) : Bool :=
  match replay rules world Hub.Cache.Timing.standard Timing.standard State.initial events with
  | .ok t => bad t
  | .error _ => false

/-- Whether replaying steps from an empty cache is first refused at an
index. -/
def refusedAt (rules : Rules) (events : List Event) (index : Nat) : Bool :=
  match replay rules world Hub.Cache.Timing.standard Timing.standard State.initial events with
  | .ok _ => false
  | .error (i, _) => i == index

/-- A replay that ends in a bad state is a run of the relaxed protocol that
reaches one. -/
theorem witnesses_reaches {rules : Rules} {events : List Event} {bad : State → Bool}
    (h : witnesses rules events bad = true) :
    ∃ t, Star (StepUnder rules world Hub.Cache.Timing.standard Timing.standard) State.initial t ∧
      bad t = true := by
  unfold witnesses at h
  split at h
  · next t done => exact ⟨t, replay_reaches done, h⟩
  · cases h

/-- The archive of store path 3 on the primary placement. -/
def narLoc : Loc := ⟨primary, .nar 3⟩

/-- The declared part: number 1, content digest 77, 60 bytes. -/
def part : Part := ⟨1, 77, 60⟩

/-- An upload is begun under ticket 1 with a 100 byte reservation, the
provider creates the session, and the Hub records it. -/
def opened : List Event :=
  [.begin 1 (.nar 3) primary 100 1, .createLand 1, .created 1]

/-- The part is declared and stored. -/
def onePart : List Event :=
  [.partIssue 1 part 2, .partLand 1 part]

/-! ## A ticket released while its session exists -/

/-- The uploader stores a part and stops. The ticket expires and is
recovered. -/
def expiredRun : List Event :=
  opened ++ onePart ++ [.cache (.ticketRecover 1 400)]

/-- The provider holds more part bytes than the reservations and the
part-leak records cover. -/
def uncovered (t : State) : Bool :=
  decide (t.cache.reserved + leakBytes t.leaks < storedBytes t.sessions)

/-- **Releasing an expired ticket strands its parts.** The provider holds 60
bytes; nothing is reserved for them and no record names them, so nothing
will abort the session and the quota does not count it. -/
theorem expired_release_strands_parts :
    ∃ t, Star (StepUnder { Rules.strict with holdUntilSettled := false } world
        Hub.Cache.Timing.standard Timing.standard) State.initial t ∧ uncovered t = true :=
  witnesses_reaches (events := expiredRun) (by decide)

/-- The specification refuses the recovery: the upload is not settled. -/
theorem expired_release_refused : refusedAt .strict expiredRun 5 = true := by decide

/-! ## A part not bound to its digest -/

/-- A part with other content is sent under the declared number and size. -/
def forgedRun : List Event :=
  opened ++ [.partIssue 1 part 2, .partLand 1 ⟨1, 99, 60⟩]

/-- The session holds a part the row does not declare. -/
def undeclared (t : State) : Bool :=
  t.sessions.any fun x =>
    x.parts.any fun p => !rowIs t.uploads x.ticket fun u => decide (p ∈ u.parts)

/-- The archive exists. -/
def archived (t : State) : Bool := (t.cache.store narLoc).isSome

/-- **Without the digest binding the provider stores content the Hub never
declared.** -/
theorem unbound_digest_stores_undeclared :
    ∃ t, Star (StepUnder { Rules.strict with bindDigest := false } world
        Hub.Cache.Timing.standard Timing.standard) State.initial t ∧ undeclared t = true :=
  witnesses_reaches (events := forgedRun) (by decide)

/-- **And the completion assembles the object from it.** -/
theorem unbound_digest_completes :
    ∃ t, Star (StepUnder { Rules.strict with bindDigest := false } world
        Hub.Cache.Timing.standard Timing.standard) State.initial t ∧ archived t = true :=
  witnesses_reaches (events := forgedRun ++ [.completeSend 1 3, .completeLand 1 500]) (by decide)

/-- The specification refuses the forged part. -/
theorem unbound_digest_refused : refusedAt .strict forgedRun 4 = true := by decide

/-! ## An abort confirmed before the create is closed -/

/-- The create request is delayed. The Hub aborts, sees no session, records
the abort, and releases the ticket. Then the create lands. -/
def earlyConfirmRun : List Event :=
  [.begin 1 (.nar 3) primary 100 1, .abortSend 1, .abortLand 1, .abortConfirm 1,
   .cache (.ticketAbort 1 5), .createLand 1]

/-- A session exists whose row is `aborted`, with nothing reserved. -/
def orphanSession (t : State) : Bool :=
  hasSession t.sessions 1 && rowIs t.uploads 1 (fun u => decide (u.phase = .aborted)) &&
    decide (t.cache.reserved = 0)

/-- **Confirming an abort while the create may still land leaves a session
nothing will abort.** -/
theorem early_confirm_leaves_session :
    ∃ t, Star (StepUnder { Rules.strict with abortWaitsCreate := false } world
        Hub.Cache.Timing.standard Timing.standard) State.initial t ∧ orphanSession t = true :=
  witnesses_reaches (events := earlyConfirmRun) (by decide)

/-- The specification refuses the confirmation: the create is open. -/
theorem early_confirm_refused : refusedAt .strict earlyConfirmRun 3 = true := by decide

/-! ## A completion that does not consume its session -/

/-- The complete request lands twice. -/
def twiceRun : List Event :=
  opened ++ onePart ++ [.completeSend 1 3, .completeLand 1 500, .completeLand 1 501]

/-- Two objects were written. -/
def wroteTwice (t : State) : Bool :=
  decide (t.cache.nextUpload = Hub.Cache.State.initial.nextUpload + 2)

/-- **A completion that does not consume its session writes the object
twice.** -/
theorem unconsumed_completion_writes_twice :
    ∃ t, Star (StepUnder { Rules.strict with sessionRule := false } world
        Hub.Cache.Timing.standard Timing.standard) State.initial t ∧ wroteTwice t = true :=
  witnesses_reaches (events := twiceRun) (by decide)

/-- The specification refuses the second completion: no request is in
flight. -/
theorem unconsumed_completion_refused : refusedAt .strict twiceRun 7 = true := by decide

end Hub.Cache.Multipart.Counterexample
