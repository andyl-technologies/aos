import Hub.Authority.Admission

/-!
# The authority ledger

The ledger is the durable record, outside the SQL database, of what was
actually published for a physical storage authority. It holds one immutable
*receipt* per generation, a head (the newest receipt), and permanent
*reservations* of names (endpoint aliases, binding revisions, the physical
resource) to authorities. The database is restored from backups; the ledger
never is. Everything that must survive a database restore is decided here.

**Requests.** Two requests change the ledger. Both carry a `Publication`: a
decision, its generation, and the predecessor the database had when the
decision was reviewed.

* *Publish.* Accepted only when the publication's predecessor is exactly the
  ledger's head: the same generation and the same decision. This is the only
  way an `admitted` decision is ever recorded, so an admission always extends
  the exact history it was reviewed against.
* *Deny from a watermark.* Carries a `blocked` or `retired` publication and
  the watermark the sender observed. Accepted only when that watermark is
  exactly the head and the publication's generation is above it. A denial may
  therefore jump over generations the ledger never saw, which is what lets a
  database that is ahead of the ledger always close an authority. It may not
  jump over a *fork*: if the head has the generation the publication names as
  its predecessor but a different decision, the denial is refused.

Both are refused once the head is `retired`, and both are refused when a
reservation they carry names an owner different from the one recorded.

**Replays.** A request for a generation that already has a receipt records
nothing. If it names the same decision it is answered from the receipt
(`Verdict.replayed`); otherwise it is refused. A denial replay must match the
stored receipt including the watermark it was made from, and a receipt made
by a plain publication is never relabelled as a denial.

**What backs each step.** The ledger is one durable object with one input
gate: requests are processed one at a time, and each accepted request is one
atomic write of the reservations, the receipt, and the head. So each request
is one atomic step of the model (`apply`), and a refused or replayed request
is a step that changes nothing. The theorems quantify over every request,
whoever sent it and however stale, so they hold for retries, reordered
deliveries, and requests built from a restored database.

**What an implementer must do.** Compare the predecessor before anything
else; write receipt, head, and reservations in one transaction; never delete
or overwrite a receipt or a reservation; answer a replay from the stored
receipt and the *latest* head, never from the request.

**Not here.** Authentication of requests and their lifetime (see
`Hub.Authority.requestTimely`), validation of an admitted publication's
evidence, and the byte limits of a publication.

## Theorems

* `admit_recorded`: a new receipt is written only by a ledger that is not
  retired, with reservations that fit.
* `Inv.le_generation`: every receipt's generation is at most the ledger's.
* `claimsFit_functional`: reservations that fit leave one owner per name.
* `publish_recorded`: a publication is recorded only as the exact successor of the head.
* `deny_recorded`: a denial is recorded only from the exact observed head,
  upwards, never as an admission, never across a fork.
* `recorded_advances`: every recorded request has a generation above the head's
  and finds the ledger not retired.
* `replay_changes_nothing`, `refusal_changes_nothing`: only a recorded request changes the ledger.
* `step_cases`: a step changes nothing or records one receipt above the head.
* `Inv.init`, `Inv.step`, `Inv.reach`: the invariant holds in every reachable state.
* `step_generation_monotone`, `reach_generation_monotone`: the ledger's generation never decreases.
* `step_keeps_receipts`, `receipts_immutable`: a receipt, once recorded, is in every later state.
* `step_keeps_reservations`, `reservations_permanent`: a reservation, once
  recorded, is in every later state.
* `one_receipt_per_generation`: two receipts with one generation are the same receipt.
* `no_fork`: a generation recorded now can never later hold a different receipt.
* `retired_terminal`: a retired ledger never changes.
* `admitted_never_jumps`: a recorded admission is the head's exact successor.
* `reservation_never_transfers`: a reserved name keeps its owner in every later state.
* `find_none_above`: no receipt exists above the head's generation.
* `can_succeed`: unless retired, the ledger accepts the exact successor of its head.
* `can_block`: unless retired, an authority can always be blocked at the ledger.
* `guards_backed`: every guard is backed.
-/

namespace Hub.Authority

/-- A permanent reservation: a name (an endpoint alias, a binding revision, a
physical resource digest) and the authority that owns it. -/
structure Claim where
  /-- The reserved name. -/
  name : Nat
  /-- The authority the name belongs to. -/
  owner : Nat
  deriving DecidableEq, Repr

/-- A reviewed decision as the database publishes it. -/
structure Publication where
  /-- The generation of this decision. -/
  generation : Nat
  /-- The decision. -/
  decision : Decision
  /-- The generation of the head the decision was reviewed against. -/
  expectedGeneration : Nat
  /-- The decision of that head; `none` exactly for the first decision. -/
  expectedDecision : Option Decision
  /-- For an admission, the instant its exclusivity evidence expires. -/
  validUntil : Nat
  /-- The reservations the decision relies on. -/
  claims : List Claim
  deriving DecidableEq, Repr

/-- The publication's decision at its generation. -/
def Publication.mark (p : Publication) : Mark :=
  ⟨p.generation, p.decision⟩

/-- Whether a publication is shaped as one decision after its predecessor: its
generation is the predecessor's plus one, and it names a predecessor decision
exactly when there is a predecessor. -/
def Publication.wellFormed (p : Publication) : Bool :=
  decide (p.generation = p.expectedGeneration + 1) &&
    (decide (p.expectedGeneration = 0) == p.expectedDecision.isNone)

namespace Ledger

/-! ## State -/

/-- One recorded generation. -/
structure Receipt where
  /-- The decision recorded at the generation. -/
  mark : Mark
  /-- For a receipt made by a denial, the watermark the denial was made from.
  `none` for a plain publication. -/
  bridged : Option (Option Mark)
  deriving DecidableEq, Repr

/-- A receipt's generation. -/
def Receipt.generation (r : Receipt) : Nat :=
  r.mark.generation

/-- The ledger of one authority, with the reservations it relies on. -/
structure State where
  /-- The receipts, newest first. The first is the head. -/
  receipts : List Receipt
  /-- Every reservation ever recorded. -/
  reserved : List Claim
  deriving DecidableEq, Repr

/-- A ledger nothing was published to. -/
def State.init : State :=
  ⟨[], []⟩

/-- The watermark: the head's generation and decision. -/
def State.head (s : State) : Option Mark :=
  s.receipts.head?.map (·.mark)

/-- The head's generation; zero for an empty ledger. -/
def State.generation (s : State) : Nat :=
  match s.receipts with
  | r :: _ => r.generation
  | [] => 0

/-- Whether the head is retired. -/
def State.retired (s : State) : Bool :=
  match s.receipts with
  | r :: _ => decide (r.mark.decision.standing = .retired)
  | [] => false

/-- The receipt recorded for a generation, if any. -/
def State.find (s : State) (generation : Nat) : Option Receipt :=
  s.receipts.find? fun r => decide (r.generation = generation)

/-- Whether a publication's reservations agree with the recorded ones and
with each other: no name gets a second owner. -/
def claimsFit (reserved claims : List Claim) : Bool :=
  claims.all fun c => (claims ++ reserved).all fun d => decide (d.name = c.name → d.owner = c.owner)

/-- Whether the head holds the generation a publication names as its
predecessor but a different decision: the database and the ledger forked. -/
def State.forked (s : State) (p : Publication) : Bool :=
  match s.head with
  | some m => decide (m.generation = p.expectedGeneration) && decide (some m.decision ≠ p.expectedDecision)
  | none => false

/-! ## Requests -/

/-- A request that can change the ledger. -/
inductive Request where
  /-- Record a decision as the exact successor of the head. -/
  | publish (p : Publication)
  /-- Record a denial above the head, given the watermark the sender saw. -/
  | deny (p : Publication) (remote : Option Mark)
  deriving DecidableEq, Repr

/-- The publication a request carries. -/
def Request.publication : Request → Publication
  | .publish p => p
  | .deny p _ => p

/-- What a receipt made by the request records about its origin. -/
def Request.bridged : Request → Option (Option Mark)
  | .publish _ => none
  | .deny _ remote => some remote

/-- How an accepted request is answered. -/
inductive Verdict where
  /-- A new receipt was written and the head advanced. -/
  | recorded
  /-- The generation already had this receipt; nothing was written. -/
  | replayed
  deriving DecidableEq, Repr

/-- Why a request is refused. -/
inductive Refusal where
  /-- The publication is not one decision after its predecessor. -/
  | malformed
  /-- A denial carried an admitted decision. -/
  | notADenial
  /-- The generation has a receipt for a different decision. -/
  | replayDiffers
  /-- A denial named a generation recorded by a plain publication. -/
  | appliedWithoutDenial
  /-- A denial named a generation whose denial receipt differs. -/
  | denialReplayDiffers
  /-- Publish: the predecessor is not the head. -/
  | stalePredecessor
  /-- Deny: the observed watermark is not the head. -/
  | staleRemote
  /-- Deny: the generation is not above the head. -/
  | rollback
  /-- Deny: the head forks from the publication's predecessor. -/
  | conflictingPredecessor
  /-- The head is retired. -/
  | retired
  /-- A reservation names a different owner than the one recorded. -/
  | reservationDiffers
  deriving DecidableEq, Repr

/-- The checks every new receipt passes after its predecessor check: the
ledger is not retired and the reservations fit. -/
def State.admit (s : State) (p : Publication) : Except Refusal Verdict :=
  if s.retired then .error .retired
  else if claimsFit s.reserved p.claims then .ok .recorded
  else .error .reservationDiffers

/-- Decides a request. -/
def judge (s : State) : Request → Except Refusal Verdict
  | .publish p =>
    if p.wellFormed then
      match s.find p.generation with
      | some r => if r.mark = p.mark then .ok .replayed else .error .replayDiffers
      | none =>
        if s.generation = p.expectedGeneration ∧ s.head.map (·.decision) = p.expectedDecision then
          s.admit p
        else .error .stalePredecessor
    else .error .malformed
  | .deny p remote =>
    if p.wellFormed then
      if p.decision.standing = .admitted then .error .notADenial
      else
        match s.find p.generation with
        | some r =>
          if r.bridged = none then .error .appliedWithoutDenial
          else if r = ⟨p.mark, some remote⟩ then .ok .replayed
          else .error .denialReplayDiffers
        | none =>
          if s.head = remote then
            if s.generation < p.generation then
              if s.forked p then .error .conflictingPredecessor else s.admit p
            else .error .rollback
          else .error .staleRemote
    else .error .malformed

/-- The ledger after recording a publication. -/
def State.record (s : State) (p : Publication) (bridged : Option (Option Mark)) : State :=
  ⟨⟨p.mark, bridged⟩ :: s.receipts, p.claims ++ s.reserved⟩

/-- The ledger after a request: a recorded request writes its receipt and
reservations; any other request writes nothing. -/
def apply (s : State) (req : Request) : State :=
  match judge s req with
  | .ok .recorded => s.record req.publication req.bridged
  | _ => s

/-- One request processed by the ledger. -/
def Step (s t : State) : Prop :=
  ∃ req, t = apply s req

/-! ## What a recorded request satisfied -/

/-- A new receipt was written only if the ledger was not retired and the
reservations fit. -/
theorem admit_recorded {s : State} {p : Publication} {v : Verdict} (h : s.admit p = .ok v) :
    v = .recorded ∧ s.retired = false ∧ claimsFit s.reserved p.claims = true := by
  simp only [State.admit] at h
  split at h
  · cases h
  · split at h
    · simp only [Except.ok.injEq] at h
      simp_all
    · cases h

/-- A publication is recorded only as the exact successor of the head: its
predecessor generation and decision are the head's. -/
theorem publish_recorded {s : State} {p : Publication} (h : judge s (.publish p) = .ok .recorded) :
    p.generation = s.generation + 1 ∧ s.generation = p.expectedGeneration ∧
      s.head.map (·.decision) = p.expectedDecision ∧ s.retired = false ∧
      claimsFit s.reserved p.claims = true := by
  simp only [judge] at h
  split at h
  · next shaped =>
    split at h
    · split at h <;> cases h
    · split at h
      · next exact =>
        have ⟨_, open_, fit⟩ := admit_recorded h
        simp only [Publication.wellFormed, Bool.and_eq_true, decide_eq_true_eq] at shaped
        exact ⟨by omega, exact.1, exact.2, open_, fit⟩
      · cases h
  · cases h

/-- A denial is recorded only when it is not an admission, the watermark it
was made from is exactly the head, its generation is above the head's, and
the head does not fork from its predecessor. -/
theorem deny_recorded {s : State} {p : Publication} {remote : Option Mark}
    (h : judge s (.deny p remote) = .ok .recorded) :
    p.decision.standing ≠ .admitted ∧ s.head = remote ∧ s.generation < p.generation ∧
      s.forked p = false ∧ s.retired = false ∧ claimsFit s.reserved p.claims = true := by
  simp only [judge] at h
  split at h
  · split at h
    · cases h
    · next denial =>
      split at h
      · repeat' split at h
        all_goals cases h
      · split at h
        · next same =>
          split at h
          · next above =>
            split at h
            · cases h
            · next clear =>
              have ⟨_, open_, fit⟩ := admit_recorded h
              exact ⟨denial, same, above, by simpa using clear, open_, fit⟩
          · cases h
        · cases h
  · cases h

/-- Every recorded request has a generation above the head's, and finds the
ledger not retired and the reservations fitting. -/
theorem recorded_advances {s : State} {req : Request} (h : judge s req = .ok .recorded) :
    s.generation < req.publication.generation ∧ s.retired = false ∧
      claimsFit s.reserved req.publication.claims = true := by
  cases req with
  | publish p =>
    have ⟨next, _, _, open_, fit⟩ := publish_recorded h
    exact ⟨by simp only [Request.publication]; omega, open_, fit⟩
  | deny p remote =>
    have ⟨_, _, above, _, open_, fit⟩ := deny_recorded h
    exact ⟨above, open_, fit⟩

/-- A replayed request changes nothing. -/
theorem replay_changes_nothing {s : State} {req : Request} (h : judge s req = .ok .replayed) :
    apply s req = s := by
  simp [apply, h]

/-- A refused request changes nothing. -/
theorem refusal_changes_nothing {s : State} {req : Request} {why : Refusal}
    (h : judge s req = .error why) : apply s req = s := by
  simp [apply, h]

/-- A step either changes nothing or records one receipt whose generation is
above the head's, in a ledger that was not retired, with reservations that
fit. -/
theorem step_cases {s t : State} (h : Step s t) :
    t = s ∨ ∃ p bridged, t = s.record p bridged ∧ s.generation < p.generation ∧
      s.retired = false ∧ claimsFit s.reserved p.claims = true := by
  obtain ⟨req, rfl⟩ := h
  cases verdict : judge s req with
  | error why => exact .inl (refusal_changes_nothing verdict)
  | ok v =>
    cases v with
    | replayed => exact .inl (replay_changes_nothing verdict)
    | recorded =>
      refine .inr ⟨req.publication, req.bridged, by simp [apply, verdict], recorded_advances verdict⟩

/-! ## Invariant -/

/-- What holds of the ledger in every reachable state. -/
structure Inv (s : State) : Prop where
  /-- Receipts are in strictly decreasing generation order. -/
  descending : Descending Receipt.generation s.receipts
  /-- Every receipt has a positive generation. -/
  positive : ∀ r ∈ s.receipts, 0 < r.generation
  /-- No name is reserved to two owners. -/
  functional : ∀ c ∈ s.reserved, ∀ d ∈ s.reserved, c.name = d.name → c.owner = d.owner

/-- The invariant holds of the empty ledger. -/
theorem Inv.init : Inv State.init :=
  { descending := trivial
    positive := fun _ member => by cases member
    functional := fun _ member => by cases member }

/-- Every receipt's generation is at most the ledger's generation. -/
theorem Inv.le_generation {s : State} (inv : Inv s) {r : Receipt} (member : r ∈ s.receipts) :
    r.generation ≤ s.generation := by
  obtain ⟨receipts, reserved⟩ := s
  cases receipts with
  | nil => cases member
  | cons first rest => exact Descending.le_head inv.descending member

/-- Reservations that fit, added to a set with one owner per name, leave one
owner per name. -/
theorem claimsFit_functional {reserved claims : List Claim}
    (old : ∀ c ∈ reserved, ∀ d ∈ reserved, c.name = d.name → c.owner = d.owner)
    (fit : claimsFit reserved claims = true) :
    ∀ c ∈ claims ++ reserved, ∀ d ∈ claims ++ reserved, c.name = d.name → c.owner = d.owner := by
  simp only [claimsFit, List.all_eq_true, decide_eq_true_eq] at fit
  intro c inC d inD same
  rcases List.mem_append.mp inC with newC | oldC
  · exact (fit c newC d inD same.symm).symm
  · rcases List.mem_append.mp inD with newD | oldD
    · exact fit d newD c inC same
    · exact old c oldC d oldD same

/-- Every request preserves the invariant. -/
theorem Inv.step {s t : State} (inv : Inv s) (h : Step s t) : Inv t := by
  rcases step_cases h with rfl | ⟨p, bridged, rfl, above, _, fit⟩
  · exact inv
  · refine ⟨⟨fun n member => ?_, inv.descending⟩, fun r member => ?_,
      claimsFit_functional inv.functional fit⟩
    · have := inv.le_generation member
      show n.generation < p.generation
      omega
    · rcases List.mem_cons.mp member with rfl | old
      · show 0 < p.generation
        omega
      · exact inv.positive r old

/-- The invariant holds in every state reachable from one that satisfies it. -/
theorem Inv.reach {s t : State} (run : Star Step s t) (inv : Inv s) : Inv t :=
  Star.invariant (inv := Inv) (fun _ _ kept h => Inv.step kept h) run inv

/-! ## Monotonicity and immutability -/

/-- A request never lowers the ledger's generation. -/
theorem step_generation_monotone {s t : State} (h : Step s t) : s.generation ≤ t.generation := by
  rcases step_cases h with rfl | ⟨p, bridged, rfl, above, _, _⟩
  · exact Nat.le_refl _
  · exact Nat.le_of_lt above

/-- The ledger's generation never decreases in a run. -/
theorem reach_generation_monotone {s t : State} (run : Star Step s t) :
    s.generation ≤ t.generation := by
  induction run with
  | refl => exact Nat.le_refl _
  | tail _ h ih => exact Nat.le_trans ih (step_generation_monotone h)

/-- A request never removes or changes a receipt. -/
theorem step_keeps_receipts {s t : State} (h : Step s t) {r : Receipt} (member : r ∈ s.receipts) :
    r ∈ t.receipts := by
  rcases step_cases h with rfl | ⟨p, bridged, rfl, _, _, _⟩
  · exact member
  · exact List.mem_cons_of_mem _ member

/-- Receipts are immutable: a receipt, once recorded, is in every later
state. -/
theorem receipts_immutable {s t : State} (run : Star Step s t) {r : Receipt}
    (member : r ∈ s.receipts) : r ∈ t.receipts := by
  induction run with
  | refl => exact member
  | tail _ h ih => exact step_keeps_receipts h ih

/-- A request never removes a reservation. -/
theorem step_keeps_reservations {s t : State} (h : Step s t) {c : Claim}
    (member : c ∈ s.reserved) : c ∈ t.reserved := by
  rcases step_cases h with rfl | ⟨p, bridged, rfl, _, _, _⟩
  · exact member
  · exact List.mem_append_right _ member

/-- Reservations are permanent: once recorded, a reservation is in every
later state. -/
theorem reservations_permanent {s t : State} (run : Star Step s t) {c : Claim}
    (member : c ∈ s.reserved) : c ∈ t.reserved := by
  induction run with
  | refl => exact member
  | tail _ h ih => exact step_keeps_reservations h ih

/-- Two receipts with one generation are the same receipt. -/
theorem one_receipt_per_generation {s : State} (inv : Inv s) {r r' : Receipt}
    (inR : r ∈ s.receipts) (inR' : r' ∈ s.receipts) (same : r.generation = r'.generation) :
    r = r' :=
  inv.descending.unique inR inR' same

/-- Two different publications for one generation cannot both be recorded,
now or later: a generation that has a receipt keeps exactly that receipt. -/
theorem no_fork {s t : State} (inv : Inv s) (run : Star Step s t) {r r' : Receipt}
    (inR : r ∈ s.receipts) (inR' : r' ∈ t.receipts) (same : r.generation = r'.generation) :
    r = r' :=
  one_receipt_per_generation (inv.reach run) (receipts_immutable run inR) inR' same

/-- Retirement is terminal: a retired ledger answers every request without
changing. -/
theorem retired_terminal {s : State} (retired : s.retired = true) (req : Request) :
    apply s req = s := by
  rcases step_cases ⟨req, rfl⟩ with same | ⟨_, _, _, _, open_, _⟩
  · exact same
  · rw [open_] at retired
    cases retired

/-- An admission never jumps: a recorded admitted decision is the exact
successor of the head, reviewed against the head's own decision. Only a
denial may skip generations. -/
theorem admitted_never_jumps {s : State} {req : Request} (h : judge s req = .ok .recorded)
    (admitted : req.publication.decision.standing = .admitted) :
    req.publication.generation = s.generation + 1 ∧
      s.head.map (·.decision) = req.publication.expectedDecision := by
  cases req with
  | publish p =>
    have ⟨next, _, predecessor, _, _⟩ := publish_recorded h
    exact ⟨next, predecessor⟩
  | deny p remote => exact absurd admitted (deny_recorded h).1

/-- Reservations never transfer: a name reserved to an owner is reserved to
that owner, and no other, in every later state. -/
theorem reservation_never_transfers {s t : State} (inv : Inv s) (run : Star Step s t)
    {c d : Claim} (before : c ∈ s.reserved) (after : d ∈ t.reserved) (same : c.name = d.name) :
    c.owner = d.owner :=
  (inv.reach run).functional c (reservations_permanent run before) d after same

/-! ## Exits -/

/-- No receipt exists above the ledger's generation. -/
theorem find_none_above {s : State} (inv : Inv s) {generation : Nat}
    (above : s.generation < generation) : s.find generation = none := by
  simp only [State.find, List.find?_eq_none, decide_eq_true_eq]
  intro r member same
  have := inv.le_generation member
  omega

/-- The publication that extends a ledger's head by one decision. -/
def State.successor (s : State) (decision : Decision) : Publication :=
  { generation := s.generation + 1, decision := decision, expectedGeneration := s.generation,
    expectedDecision := s.head.map (·.decision), validUntil := 0, claims := [] }

/-- Unless it is retired, the ledger accepts the exact successor of its head,
whatever that decision is, and the decision becomes the head. -/
theorem can_succeed {s : State} (inv : Inv s)
    (open_ : s.retired = false) (decision : Decision) :
    judge s (.publish (s.successor decision)) = .ok .recorded ∧
      (apply s (.publish (s.successor decision))).head = some ⟨s.generation + 1, decision⟩ := by
  have shaped : (s.successor decision).wellFormed = true := by
    obtain ⟨receipts, reserved⟩ := s
    cases receipts with
    | nil => simp [State.successor, Publication.wellFormed, State.generation, State.head]
    | cons first rest =>
      have : first.generation ≠ 0 :=
        Nat.pos_iff_ne_zero.mp (inv.positive first (List.mem_cons_self ..))
      simp [State.successor, Publication.wellFormed, State.generation, State.head, this]
  have absent : s.find (s.successor decision).generation = none :=
    find_none_above inv (Nat.lt_succ_self _)
  have verdict : judge s (.publish (s.successor decision)) = .ok .recorded := by
    simp only [judge, shaped, absent, ite_true]
    simp [State.successor, State.admit, open_, claimsFit]
  have written : apply s (.publish (s.successor decision)) =
      s.record (s.successor decision) none := by
    simp only [apply, verdict]
    rfl
  exact ⟨verdict, by rw [written]; rfl⟩

/-- Unless it is retired, an authority can always be blocked at the ledger. -/
theorem can_block {s : State} (inv : Inv s)
    (open_ : s.retired = false) (digest : Nat) :
    (apply s (.publish (s.successor ⟨.blocked, digest⟩))).head =
      some ⟨s.generation + 1, ⟨.blocked, digest⟩⟩ :=
  (can_succeed inv open_ _).2

/-! ## Guard backing -/

/-- What backs each guard. The ledger's durable object processes one request
at a time, so every guard reads state that cannot change before the request's
single atomic write. -/
def guards : List Hub.Sql.GuardDecl :=
  [ { transition := "publish", guard := "the predecessor is the head",
      backing := .lockedRow, row := "ledger object input gate" },
    { transition := "publish", guard := "no receipt exists at the generation",
      backing := .lockedRow, row := "ledger object input gate" },
    { transition := "deny", guard := "the observed watermark is the head",
      backing := .lockedRow, row := "ledger object input gate" },
    { transition := "deny", guard := "the head does not fork from the predecessor",
      backing := .lockedRow, row := "ledger object input gate" },
    { transition := "publish, deny", guard := "the head is not retired",
      backing := .stableFact, row := "retirement is terminal" },
    { transition := "publish, deny", guard := "each reserved name has no other owner",
      backing := .lockedRow, row := "ledger object input gate" } ]

/-- Every guard is backed. -/
theorem guards_backed : Hub.Sql.allBacked guards = true := by
  decide

end Ledger

end Hub.Authority
