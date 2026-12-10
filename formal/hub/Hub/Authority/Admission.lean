import Hub.Authority.Timing
import Hub.Sql.Guard

/-!
# Desired admission in the SQL database

The SQL database records what a root operator *reviewed* for a physical
storage authority: a chain of admission revisions, each `admitted`, `blocked`,
or `retired`, numbered by a generation. It is the desired state. It is not
permission to do anything: the database can be restored from a backup, and a
restored image must not be able to reopen an authority that was closed after
the backup was taken. So SQL alone never admits work.

**The protocol.**

1. *Decide.* An operator applies a reviewed decision against the head it was
   reviewed for. The transaction compares the expected generation and the
   expected decision with the head row and writes generation `expected + 1`.
   A decision made against a stale head is refused. A new head clears the
   acknowledgement. Once the head is `retired` no decision is accepted.
2. *Acknowledge.* After the ledger (`Hub.Authority.Ledger`) has recorded the
   head, the reconciler writes the ledger's watermark into the head row as
   the acknowledgement. The transaction is refused unless the watermark is
   exactly the current head.
3. *Use.* `usable` is the only question the rest of the Hub may ask of this
   table. It takes a *fresh* watermark, read from the ledger for this
   question, and answers yes only when the head is `admitted` and the fresh
   watermark, the head, and the acknowledgement are the same generation and
   decision. A restored image holds an old head and an old acknowledgement
   that agree with each other; they do not agree with the fresh watermark.
4. *Adopt.* When the database and the ledger disagree and no publication can
   reconcile them (the database was restored behind the ledger, or a restored
   database made decisions that fork from what the ledger recorded), an
   operator runs the explicit reviewed reconciliation: the ledger's head is
   written into the database as its head. Revisions at or above that
   generation, which the ledger never recorded or recorded differently, are
   superseded. The acknowledgement is cleared, so use still waits for an
   ordinary acknowledgement against a fresh watermark. The current code has
   no such step; this module specifies it. The transaction here accepts any
   watermark that differs from the head; `Hub.Authority.Control` adds the
   rule that the watermark was read from the ledger for this operation.

**Decisions and digests.** The implementation compares canonical digests of
decisions. The model compares the decisions themselves (`Decision`: the
standing and a number standing for the rest of the reviewed specification),
which is the same comparison under the assumption that digests do not
collide.

**What backs each guard.** `guards` lists them. Every comparison is on the
head row the same statement updates, so the head row must carry the desired
generation *and* the desired digest. The current code compares the generation
in the update and reads the digest and the retired standing beforehand; that
is sound only while revisions are immutable, which adoption ends, so the
specification moves both into the compare-and-swap.

**Not here.** Validation of an admitted decision's evidence (attestation,
credential members, associations) and the plan and permission checks around a
decision.

## Theorems

* `Descending.le_head`, `Descending.unique`, `Descending.filter_lt`: facts about a
  list of records in strictly decreasing generation order.
* `runWith_reaches`: replaying accepted steps is a run of the protocol.
* `check_iff`: the executable check accepts exactly the allowed steps.
* `step_sound`: an accepted step is a step of the protocol.
* `decide_generation_succ`: an applied decision raises the desired generation by exactly one.
* `decide_clears_ack`, `adopt_clears_ack`: a new head clears the acknowledgement.
* `retired_terminal`: no decision is accepted once the head is retired.
* `usable_iff`: admission is usable exactly when the head is admitted and the
  fresh watermark, head, and acknowledgement agree.
* `usable_needs_fresh`: without a fresh watermark equal to the head, nothing is usable.
* `Inv.init`, `Inv.step`, `Inv.reach`: the invariant holds in every reachable state.
* `one_revision_per_generation`: two revisions with one generation are the same revision.
* `acked_is_head`: an acknowledgement always names the current head.
* `Inv.le_desired`: every revision's generation is at most the desired generation.
* `can_decide`: unless retired, a decision against the current head is accepted.
* `can_block`: unless retired, a blocking decision is always accepted.
* `can_retire`: unless retired, a retiring decision is always accepted.
* `guards_backed`: every guard of every transaction is backed.
-/

namespace Hub.Authority

/-! ## Vocabulary shared by the database, the ledger, and the issuer -/

/-- Whether an authority admits new work. -/
inductive Standing where
  /-- New work may be admitted. -/
  | admitted
  /-- New work is stopped; the authority may be admitted again later. -/
  | blocked
  /-- New work is stopped for good. -/
  | retired
  deriving DecidableEq, Repr

/-- One reviewed admission decision. Two decisions are the same exactly when
their canonical digests are. -/
structure Decision where
  /-- What the decision does to admission. -/
  standing : Standing
  /-- A number standing for the rest of the reviewed specification. -/
  digest : Nat
  deriving DecidableEq, Repr

/-- A decision at a generation: a database revision, a ledger watermark, or
the identity of a ledger receipt. -/
structure Mark where
  /-- The generation. -/
  generation : Nat
  /-- The decision recorded at that generation. -/
  decision : Decision
  deriving DecidableEq, Repr

/-- Records listed newest first, in strictly decreasing generation order.
`gen` reads a record's generation. -/
def Descending {α : Type} (gen : α → Nat) : List α → Prop
  | [] => True
  | m :: rest => (∀ n ∈ rest, gen n < gen m) ∧ Descending gen rest

/-- In a descending list every record's generation is at most the first
one's. -/
theorem Descending.le_head {α : Type} {gen : α → Nat} {m : α} {rest : List α}
    (sorted : Descending gen (m :: rest)) {n : α} (member : n ∈ m :: rest) : gen n ≤ gen m := by
  rcases List.mem_cons.mp member with same | later
  · rw [same]; exact Nat.le_refl _
  · exact Nat.le_of_lt (sorted.1 n later)

/-- A descending list holds at most one record per generation. -/
theorem Descending.unique {α : Type} {gen : α → Nat} : ∀ {records : List α},
    Descending gen records → ∀ {m n : α}, m ∈ records → n ∈ records → gen m = gen n → m = n
  | [], _, _, _, inM, _, _ => by cases inM
  | first :: rest, sorted, m, n, inM, inN, same => by
    rcases List.mem_cons.mp inM with rfl | laterM <;> rcases List.mem_cons.mp inN with rfl | laterN
    · rfl
    · have := sorted.1 n laterN; omega
    · have := sorted.1 m laterM; omega
    · exact Descending.unique sorted.2 laterM laterN same

/-- Keeping only the records below a generation keeps the order. -/
theorem Descending.filter_lt {α : Type} {gen : α → Nat} (bound : Nat) : ∀ {records : List α},
    Descending gen records → Descending gen (records.filter fun m => decide (gen m < bound))
  | [], _ => trivial
  | first :: rest, sorted => by
    simp only [List.filter]
    split
    · refine ⟨fun n member => ?_, Descending.filter_lt bound sorted.2⟩
      exact sorted.1 n (List.mem_filter.mp member).1
    · exact Descending.filter_lt bound sorted.2

/-- Replays steps through a step function. A refused step changes nothing and
the replay continues. -/
def runWith {σ ε ρ : Type} (step : σ → ε → Except ρ σ) (s : σ) : List ε → σ
  | [] => s
  | e :: rest =>
    match step s e with
    | .ok t => runWith step t rest
    | .error _ => runWith step s rest

/-- A replay takes only steps of the protocol when every accepted step is
one, so every theorem about reachable states holds of its result. -/
theorem runWith_reaches {σ ε ρ : Type} {step : σ → ε → Except ρ σ} {rel : σ → σ → Prop}
    (sound : ∀ s e t, step s e = .ok t → rel s t) :
    ∀ (events : List ε) (s : σ), Star rel s (runWith step s events)
  | [], s => .refl s
  | e :: rest, s => by
    simp only [runWith]
    split
    · next t accepted => exact Star.head (sound s e t accepted) (runWith_reaches sound rest t)
    · exact runWith_reaches sound rest s

namespace Admission

/-! ## State -/

/-- The admission rows of one authority. -/
structure State where
  /-- The revisions, newest first. The first is the desired head. -/
  revisions : List Mark
  /-- The acknowledgement: the ledger watermark last written into the head
  row, cleared whenever the head changes. -/
  acked : Option Mark
  deriving DecidableEq, Repr

/-- An authority with no decision yet. -/
def State.init : State :=
  ⟨[], none⟩

/-- The desired head. -/
def State.head (s : State) : Option Mark :=
  s.revisions.head?

/-- The desired generation; zero before the first decision. -/
def State.desired (s : State) : Nat :=
  match s.head with
  | some m => m.generation
  | none => 0

/-- Whether the head is retired. -/
def State.retired (s : State) : Bool :=
  match s.head with
  | some m => decide (m.decision.standing = .retired)
  | none => false

/-! ## Steps -/

/-- One transaction against the admission rows. -/
inductive Event where
  /-- Operator: apply a decision reviewed against the given head. -/
  | decide (expected : Nat) (expectedDecision : Option Decision) (decision : Decision)
  /-- Reconciler: record the ledger watermark as the acknowledgement. -/
  | acknowledge (remote : Mark)
  /-- Operator: the reviewed reconciliation that adopts the ledger's head. -/
  | adopt (remote : Mark)
  deriving DecidableEq, Repr

/-- When a transaction commits.

* `decide`: the expected generation and decision are the head's, and the head
  is not retired.
* `acknowledge`: the watermark is exactly the head.
* `adopt`: the watermark differs from the head, and names a real generation. -/
def Allowed (s : State) : Event → Prop
  | .decide expected expectedDecision _ =>
    expected = s.desired ∧ expectedDecision = s.head.map (·.decision) ∧ s.retired = false
  | .acknowledge remote => s.head = some remote
  | .adopt remote => s.head ≠ some remote ∧ 0 < remote.generation

/-- What a transaction writes. A decision becomes generation `expected + 1`
and clears the acknowledgement. An adoption makes the ledger's head the head,
supersedes every revision at or above its generation, and clears the
acknowledgement. -/
def apply (s : State) : Event → State
  | .decide expected _ decision => ⟨⟨expected + 1, decision⟩ :: s.revisions, none⟩
  | .acknowledge remote => { s with acked := some remote }
  | .adopt remote =>
    ⟨remote :: s.revisions.filter (fun m => decide (m.generation < remote.generation)), none⟩

/-- One transaction. -/
def Step (s t : State) : Prop :=
  ∃ e, Allowed s e ∧ t = apply s e

/-- Why a transaction is refused. -/
inductive Refusal where
  /-- Decide: the expected generation is not the desired generation. -/
  | staleGeneration
  /-- Decide: the expected decision is not the head's. -/
  | staleDecision
  /-- Decide: the head is retired. -/
  | retired
  /-- Acknowledge: the watermark is not the head. -/
  | watermarkDiffers
  /-- Adopt: the head already is the watermark. -/
  | alreadyAgrees
  /-- Adopt: the watermark names generation zero. -/
  | invalidGeneration
  deriving DecidableEq, Repr

/-- Decides whether a transaction commits, and says why not. -/
def check (s : State) : Event → Except Refusal Unit
  | .decide expected expectedDecision _ =>
    if expected ≠ s.desired then .error .staleGeneration
    else if expectedDecision ≠ s.head.map (·.decision) then .error .staleDecision
    else if s.retired then .error .retired
    else .ok ()
  | .acknowledge remote => if s.head = some remote then .ok () else .error .watermarkDiffers
  | .adopt remote =>
    if s.head = some remote then .error .alreadyAgrees
    else if remote.generation = 0 then .error .invalidGeneration
    else .ok ()

/-- The check accepts exactly the allowed transactions. -/
theorem check_iff (s : State) (e : Event) : check s e = .ok () ↔ Allowed s e := by
  cases e with
  | decide expected expectedDecision decision =>
    simp only [check, Allowed]
    repeat' split
    all_goals simp_all
  | acknowledge remote =>
    simp only [check, Allowed]
    split <;> simp_all
  | adopt remote =>
    simp only [check, Allowed]
    repeat' split
    all_goals simp_all
    omega

/-- Runs one transaction: the state after it, or the refusal. -/
def step (s : State) (e : Event) : Except Refusal State :=
  match check s e with
  | .ok () => .ok (apply s e)
  | .error why => .error why

/-- An accepted transaction is a step of the protocol. -/
theorem step_sound (s : State) (e : Event) (t : State) (accepted : step s e = .ok t) :
    Step s t := by
  simp only [step] at accepted
  split at accepted
  · next ok =>
    simp only [Except.ok.injEq] at accepted
    exact ⟨e, (check_iff s e).mp ok, accepted.symm⟩
  · cases accepted

/-! ## Use -/

/-- Whether admission may be used, given a watermark freshly read from the
ledger: the head is admitted, and the fresh watermark, the head, and the
acknowledgement are one mark. -/
def usable (s : State) (fresh : Option Mark) : Bool :=
  match s.head with
  | some m =>
    decide (m.decision.standing = .admitted) && decide (fresh = some m) &&
      decide (s.acked = some m)
  | none => false

/-- Admission is usable exactly when some admitted mark is at once the head,
the fresh watermark, and the acknowledgement. -/
theorem usable_iff (s : State) (fresh : Option Mark) :
    usable s fresh = true ↔
      ∃ m, s.head = some m ∧ m.decision.standing = .admitted ∧ fresh = some m ∧
        s.acked = some m := by
  simp only [usable]
  cases s.head with
  | none => simp
  | some m => simp [and_assoc]

/-- Nothing is usable unless the fresh watermark is exactly the head. An
acknowledgement stored in the database is never enough. -/
theorem usable_needs_fresh {s : State} {fresh : Option Mark} (differs : fresh ≠ s.head) :
    usable s fresh = false := by
  cases h : usable s fresh with
  | false => rfl
  | true =>
    obtain ⟨m, head, _, same, _⟩ := (usable_iff s fresh).mp h
    exact absurd (same.trans head.symm) differs

/-! ## What each transaction does -/

/-- An applied decision raises the desired generation by exactly one. -/
theorem decide_generation_succ {s : State} {expected : Nat} {expectedDecision : Option Decision}
    {decision : Decision} (allowed : Allowed s (.decide expected expectedDecision decision)) :
    (apply s (.decide expected expectedDecision decision)).desired = s.desired + 1 := by
  simp [apply, State.desired, State.head, allowed.1]

/-- A decision clears the acknowledgement. -/
theorem decide_clears_ack (s : State) (expected : Nat) (expectedDecision : Option Decision)
    (decision : Decision) : (apply s (.decide expected expectedDecision decision)).acked = none :=
  rfl

/-- An adoption clears the acknowledgement. -/
theorem adopt_clears_ack (s : State) (remote : Mark) : (apply s (.adopt remote)).acked = none :=
  rfl

/-- Once the head is retired, no decision is accepted. -/
theorem retired_terminal {s : State} (retired : s.retired = true) (expected : Nat)
    (expectedDecision : Option Decision) (decision : Decision) :
    ¬ Allowed s (.decide expected expectedDecision decision) := by
  intro allowed
  rw [allowed.2.2] at retired
  cases retired

/-- Unless the head is retired, a decision with the given standing against
the current head is accepted. -/
theorem can_decide {s : State} (open_ : s.retired = false) (decision : Decision) :
    Allowed s (.decide s.desired (s.head.map (·.decision)) decision) :=
  ⟨rfl, rfl, open_⟩

/-- Unless retired, an authority can always be blocked in the database. -/
theorem can_block {s : State} (open_ : s.retired = false) (digest : Nat) :
    Allowed s (.decide s.desired (s.head.map (·.decision)) ⟨.blocked, digest⟩) :=
  can_decide open_ _

/-- Unless retired, an authority can always be retired in the database. -/
theorem can_retire {s : State} (open_ : s.retired = false) (digest : Nat) :
    Allowed s (.decide s.desired (s.head.map (·.decision)) ⟨.retired, digest⟩) :=
  can_decide open_ _

/-! ## Invariant -/

/-- What holds of the admission rows in every reachable state. -/
structure Inv (s : State) : Prop where
  /-- Revisions are in strictly decreasing generation order. -/
  descending : Descending Mark.generation s.revisions
  /-- Every revision has a positive generation. -/
  positive : ∀ m ∈ s.revisions, 0 < m.generation
  /-- An acknowledgement names the current head. -/
  acked : ∀ w, s.acked = some w → s.head = some w

/-- The invariant holds before the first decision. -/
theorem Inv.init : Inv State.init :=
  { descending := trivial
    positive := fun _ member => by cases member
    acked := fun _ h => by cases h }

/-- Every revision's generation is at most the desired generation. -/
theorem Inv.le_desired {s : State} (inv : Inv s) {m : Mark} (member : m ∈ s.revisions) :
    m.generation ≤ s.desired := by
  obtain ⟨revisions, acked⟩ := s
  cases revisions with
  | nil => cases member
  | cons first rest => exact Descending.le_head inv.descending member

/-- Every transaction preserves the invariant. -/
theorem Inv.step {s t : State} (inv : Inv s) (h : Step s t) : Inv t := by
  obtain ⟨e, allowed, rfl⟩ := h
  cases e with
  | decide expected expectedDecision decision =>
    refine ⟨⟨fun n member => ?_, inv.descending⟩, fun m member => ?_, fun _ h => by cases h⟩
    · show n.generation < expected + 1
      have := inv.le_desired member
      have := allowed.1
      omega
    · rcases List.mem_cons.mp member with rfl | old
      · exact Nat.succ_pos _
      · exact inv.positive m old
  | acknowledge remote =>
    refine ⟨inv.descending, inv.positive, fun w h => ?_⟩
    simp only [apply, Option.some.injEq] at h
    rw [← h]
    exact allowed
  | adopt remote =>
    refine ⟨⟨fun n member => ?_, Descending.filter_lt _ inv.descending⟩, fun m member => ?_,
      fun _ h => by cases h⟩
    · simpa using (List.mem_filter.mp member).2
    · rcases List.mem_cons.mp member with rfl | old
      · exact allowed.2
      · exact inv.positive m (List.mem_filter.mp old).1

/-- The invariant holds in every state reachable from one that satisfies it. -/
theorem Inv.reach {s t : State} (run : Star Step s t) (inv : Inv s) : Inv t :=
  Star.invariant (inv := Inv) (fun _ _ kept h => Inv.step kept h) run inv

/-- Two revisions with one generation are the same revision: the database
never holds two decisions for a generation. -/
theorem one_revision_per_generation {s : State} (inv : Inv s) {m n : Mark}
    (inM : m ∈ s.revisions) (inN : n ∈ s.revisions) (same : m.generation = n.generation) :
    m = n :=
  inv.descending.unique inM inN same

/-- An acknowledgement always names the current head. -/
theorem acked_is_head {s : State} (inv : Inv s) {w : Mark} (h : s.acked = some w) :
    s.head = some w :=
  inv.acked w h

/-! ## Guard backing -/

/-- What backs each guard of each transaction. -/
def guards : List Hub.Sql.GuardDecl :=
  [ { transition := "decide", guard := "the expected generation is the desired generation",
      backing := .compareAndSwap, row := "storage_authority_admission_heads.desired_generation" },
    { transition := "decide", guard := "the expected decision is the head's decision",
      backing := .compareAndSwap, row := "storage_authority_admission_heads.desired_digest" },
    { transition := "decide", guard := "the head is not retired",
      backing := .compareAndSwap, row := "storage_authority_admission_heads.desired_digest" },
    { transition := "decide", guard := "no revision exists at the new generation",
      backing := .uniqueKey, row := "storage_authority_admission_revisions(authority_id, generation)" },
    { transition := "acknowledge", guard := "the watermark is the head",
      backing := .compareAndSwap,
      row := "storage_authority_admission_heads.(desired_generation, desired_digest)" },
    { transition := "adopt", guard := "the head is the one the reconciliation was reviewed against",
      backing := .compareAndSwap, row := "storage_authority_admission_heads.resource_version" } ]

/-- Every guard of every transaction is backed. -/
theorem guards_backed : Hub.Sql.allBacked guards = true := by
  decide

end Admission

end Hub.Authority
