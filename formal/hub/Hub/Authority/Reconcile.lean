import Hub.Authority.Ledger

/-!
# Reconciling the database with the ledger

The SQL database holds the *desired* admission of an authority
(`Hub.Authority.Admission`); the ledger holds what was *published*
(`Hub.Authority.Ledger`). Reconciliation brings the two into agreement, in a
fixed order: **the ledger first, then the database's acknowledgement.** This
module puts the two stores side by side, adds the two things that happen to a
database and never to the ledger (a backup is taken; a backup is restored),
and proves what that order buys.

**The protocol.**

1. Read the desired head from the database and a fresh watermark from the
   ledger.
2. Send the head to the ledger: as a publication when the watermark is its
   exact predecessor (or the head itself, a retry), or as a denial from that
   watermark when the head is `blocked` or `retired` and the ledger is behind.
3. Read a fresh watermark again; if it is the head, write it into the
   database as the acknowledgement.
4. If the watermark is neither the head nor something the head can be
   published onto, reconciliation is blocked. An operator then either decides
   a denial (which can jump the gap) or runs the reviewed *adoption* of the
   ledger's head into the database.

**Crashes and stale messages.** The reconciler keeps nothing durable of its
own. In the model every message it could ever send is an event that may
happen at any time: `publish` and `deny` carry an arbitrary publication (a
current one, one read before a restore, a retry, a forgery by a restored
database), and `acknowledge` and `adopt` carry any watermark the ledger ever
had (a fresh one, or one that went stale in transit). A crash between any two
steps is therefore just a run in which the later step happens later or never.
The theorems hold for every such run. `Hub.Authority.Control` is the same
system with the issuer added and with the specified restriction that an
acknowledged or adopted watermark is freshly read; everything proved here of
arbitrary watermarks holds there too.

**Restore.** `Event.restore` replaces the database's admission rows by an
earlier image. The ledger is untouched. Three things follow, and they are the
point of keeping the ledger outside the database:

* the restored rows are not `usable`, because use requires a fresh watermark
  equal to the head and the ledger has moved on (`behind_never_usable`,
  `restored_image_cannot_reopen`);
* nothing the restored database sends can make the ledger record a
  generation at or below its head, or change a receipt
  (`ledger_never_records_older`, `ledger_receipts_immutable`);
* reconciliation can still complete, by adoption (`agreement_reachable`).

**Why the fresh watermark.** `ackOnlyUsable` is the weaker rule "the head is
admitted and acknowledged". `ack_only_reopens_after_restore` shows a restore
making it true while the ledger's head is `blocked`.

**What "usable" does not mean.** It says the three records agree at the moment
the watermark was read. The ledger can advance a moment later. Execution is
therefore never admitted by this predicate alone: the issuer
(`Hub.Authority.Issuer`) is what stops work, and it has its own durable
journal.

## Theorems

* `check_iff`: the executable check accepts exactly the allowed steps.
* `step_sound`: an accepted step is a step of the system.
* `ledger_step`, `ledger_run`: every step of the system is a request to the
  ledger or leaves it alone.
* `restore_keeps_ledger`: a restore changes nothing in the ledger.
* `ledger_generation_monotone`: the ledger's generation never decreases,
  whatever happens to the database.
* `ledger_receipts_immutable`: no step, restore included, removes or changes a receipt.
* `ledger_never_records_older`: a receipt recorded by a step is above the head the ledger had.
* `usable_agrees`: usable admission means the database head is the ledger head and is admitted.
* `behind_never_usable`: a database whose desired generation is not the ledger's is not usable.
* `restored_image_cannot_reopen`: no database image is usable while the ledger's
  head is not admitted.
* `restore_behind_not_usable`: a restore to an image behind the ledger leaves admission unusable.
* `Inv.init`, `Inv.step`, `Inv.reach`: the invariant holds in every reachable state.
* `acked_was_recorded`: the database never holds an acknowledgement of something
  the ledger did not record, even after a restore.
* `liftSql_ok`: a lifted database verdict accepts exactly when the database does.
* `ledger_head_generation`, `head_mem_watermarks`: the ledger's head carries its
  generation and is one of its watermarks.
* `ack_agrees`, `adopt_agrees`, `deny_agrees`: the three ways reconciliation
  completes: acknowledge a shared head, adopt the ledger's head, or deny the
  database's head onto an empty ledger.
* `empty_ledger_records_denial`: an empty ledger records a denial of any non-admitted head.
* `agreed_usable_or_denied`: once the stores agree, admission is usable or the authority is denied.
* `agreement_reachable`: from every reachable state, reconciliation can complete.
* `ack_only_reopens_after_restore`: without the fresh watermark, a restore
  reopens a blocked authority.
* `fresh_watermark_refuses_restore`: in the same run the specified rule refuses.
-/

namespace Hub.Authority.Reconcile

/-! ## State -/

/-- The database's admission rows, the ledger, and the backups taken. -/
structure State where
  /-- The admission rows in the SQL database. -/
  sql : Admission.State
  /-- The ledger. -/
  ledger : Ledger.State
  /-- Backups of the admission rows, newest first. -/
  images : List Admission.State
  deriving DecidableEq, Repr

/-- Nothing decided, nothing published, no backup. -/
def State.init : State :=
  ⟨.init, .init, []⟩

/-- Every watermark the ledger has ever had. -/
def watermarks (ledger : Ledger.State) : List Mark :=
  ledger.receipts.map (·.mark)

/-- One step of one actor. -/
inductive Event where
  /-- Operator: apply a reviewed decision to the database. -/
  | decide (expected : Nat) (expectedDecision : Option Decision) (decision : Decision)
  /-- Any sender: a publication reaches the ledger. -/
  | publish (p : Publication)
  /-- Any sender: a denial from a watermark reaches the ledger. -/
  | deny (p : Publication) (remote : Option Mark)
  /-- Reconciler: write a watermark it read from the ledger into the
  database as the acknowledgement. -/
  | acknowledge (remote : Mark)
  /-- Operator: adopt a watermark read from the ledger as the database's head. -/
  | adopt (remote : Mark)
  /-- Operator: take a backup of the database. -/
  | backup
  /-- Operator: restore the backup at this position. -/
  | restore (index : Nat)
  deriving DecidableEq, Repr

/-- When a step may happen. The database transactions are those of
`Admission.Allowed`; an acknowledged or adopted watermark must be one the
ledger has had; a restore needs the backup to exist. Messages to the ledger
are always deliverable: the ledger decides what they do. -/
def Allowed (s : State) : Event → Prop
  | .decide expected expectedDecision decision =>
    Admission.Allowed s.sql (.decide expected expectedDecision decision)
  | .publish _ => True
  | .deny _ _ => True
  | .acknowledge remote =>
    remote ∈ watermarks s.ledger ∧ Admission.Allowed s.sql (.acknowledge remote)
  | .adopt remote => remote ∈ watermarks s.ledger ∧ Admission.Allowed s.sql (.adopt remote)
  | .backup => True
  | .restore index => ∃ image, s.images[index]? = some image

/-- What a step does. -/
def apply (s : State) : Event → State
  | .decide expected expectedDecision decision =>
    { s with sql := Admission.apply s.sql (.decide expected expectedDecision decision) }
  | .publish p => { s with ledger := Ledger.apply s.ledger (.publish p) }
  | .deny p remote => { s with ledger := Ledger.apply s.ledger (.deny p remote) }
  | .acknowledge remote => { s with sql := Admission.apply s.sql (.acknowledge remote) }
  | .adopt remote => { s with sql := Admission.apply s.sql (.adopt remote) }
  | .backup => { s with images := s.sql :: s.images }
  | .restore index =>
    match s.images[index]? with
    | some image => { s with sql := image }
    | none => s

/-- One step of the system. -/
def Step (s t : State) : Prop :=
  ∃ e, Allowed s e ∧ t = apply s e

/-- Why a step is refused. -/
inductive Refusal where
  /-- The database transaction was refused. -/
  | sql (why : Admission.Refusal)
  /-- The watermark was never the ledger's. -/
  | neverRecorded
  /-- There is no backup at that position. -/
  | noSuchImage
  deriving DecidableEq, Repr

/-- A database verdict as a verdict of the system. -/
def liftSql : Except Admission.Refusal Unit → Except Refusal Unit
  | .ok () => .ok ()
  | .error why => .error (.sql why)

/-- A lifted verdict accepts exactly when the database accepts. -/
theorem liftSql_ok (x : Except Admission.Refusal Unit) : liftSql x = .ok () ↔ x = .ok () := by
  cases x <;> simp [liftSql]

/-- Decides whether a step may happen, and says why not. -/
def check (s : State) : Event → Except Refusal Unit
  | .decide expected expectedDecision decision =>
    liftSql (Admission.check s.sql (.decide expected expectedDecision decision))
  | .publish _ => .ok ()
  | .deny _ _ => .ok ()
  | .acknowledge remote =>
    if remote ∈ watermarks s.ledger then liftSql (Admission.check s.sql (.acknowledge remote))
    else .error .neverRecorded
  | .adopt remote =>
    if remote ∈ watermarks s.ledger then liftSql (Admission.check s.sql (.adopt remote))
    else .error .neverRecorded
  | .backup => .ok ()
  | .restore index => if (s.images[index]?).isSome then .ok () else .error .noSuchImage

/-- The check accepts exactly the allowed steps. -/
theorem check_iff (s : State) (e : Event) : check s e = .ok () ↔ Allowed s e := by
  cases e with
  | decide expected expectedDecision decision =>
    simp only [check, Allowed, liftSql_ok, Admission.check_iff]
  | publish p => simp [check, Allowed]
  | deny p remote => simp [check, Allowed]
  | acknowledge remote =>
    simp only [check, Allowed]
    split <;> simp_all [liftSql_ok, Admission.check_iff]
  | adopt remote =>
    simp only [check, Allowed]
    split <;> simp_all [liftSql_ok, Admission.check_iff]
  | backup => simp [check, Allowed]
  | restore index =>
    simp only [check, Allowed]
    cases s.images[index]? <;> simp

/-- Runs one step: the state after it, or the refusal. -/
def step (s : State) (e : Event) : Except Refusal State :=
  match check s e with
  | .ok () => .ok (apply s e)
  | .error why => .error why

/-- An accepted step is a step of the system. -/
theorem step_sound (s : State) (e : Event) (t : State) (accepted : step s e = .ok t) :
    Step s t := by
  simp only [step] at accepted
  split at accepted
  · next ok =>
    simp only [Except.ok.injEq] at accepted
    exact ⟨e, (check_iff s e).mp ok, accepted.symm⟩
  · cases accepted

/-- Whether admission may be used now: the database's rule, given the
ledger's current watermark. -/
def usable (s : State) : Bool :=
  Admission.usable s.sql s.ledger.head

/-! ## The ledger never goes back -/

/-- Every step of the system either leaves the ledger alone or is one request
processed by the ledger. -/
theorem ledger_step {s t : State} (h : Step s t) :
    t.ledger = s.ledger ∨ Ledger.Step s.ledger t.ledger := by
  obtain ⟨e, _, rfl⟩ := h
  cases e with
  | publish p => exact .inr ⟨.publish p, rfl⟩
  | deny p remote => exact .inr ⟨.deny p remote, rfl⟩
  | restore index =>
    simp only [apply]
    split <;> exact .inl rfl
  | _ => exact .inl rfl

/-- A run of the system is a run of the ledger. -/
theorem ledger_run {s t : State} (run : Star Step s t) : Star Ledger.Step s.ledger t.ledger := by
  induction run with
  | refl => exact .refl _
  | tail _ h ih =>
    rcases ledger_step h with same | moved
    · rw [same]; exact ih
    · exact .tail ih moved

/-- A restore changes nothing in the ledger. -/
theorem restore_keeps_ledger (s : State) (index : Nat) :
    (apply s (.restore index)).ledger = s.ledger := by
  simp only [apply]
  split <;> rfl

/-- The ledger's generation never decreases, whatever happens to the
database, a restore included. -/
theorem ledger_generation_monotone {s t : State} (run : Star Step s t) :
    s.ledger.generation ≤ t.ledger.generation :=
  Ledger.reach_generation_monotone (ledger_run run)

/-- No step, a restore included, removes or changes a ledger receipt. -/
theorem ledger_receipts_immutable {s t : State} (run : Star Step s t) {r : Ledger.Receipt}
    (member : r ∈ s.ledger.receipts) : r ∈ t.ledger.receipts :=
  Ledger.receipts_immutable (ledger_run run) member

/-- A restored database can never cause the ledger to record an older
decision: a receipt a step adds has a generation above the head the ledger
had before the step. -/
theorem ledger_never_records_older {s t : State} (h : Step s t) {r : Ledger.Receipt}
    (after : r ∈ t.ledger.receipts) (before : r ∉ s.ledger.receipts) :
    s.ledger.generation < r.generation := by
  rcases ledger_step h with same | moved
  · rw [same] at after
    exact absurd after before
  · rcases Ledger.step_cases moved with same | ⟨p, bridged, written, above, _, _⟩
    · rw [same] at after
      exact absurd after before
    · rw [written] at after
      rcases List.mem_cons.mp after with rfl | old
      · exact above
      · exact absurd old before

/-! ## Use -/

/-- Usable admission means the database's head is the ledger's head and is
admitted. -/
theorem usable_agrees {s : State} (h : usable s = true) :
    ∃ m, s.sql.head = some m ∧ s.ledger.head = some m ∧ m.decision.standing = .admitted := by
  obtain ⟨m, head, admitted, fresh, _⟩ := (Admission.usable_iff _ _).mp h
  exact ⟨m, head, fresh, admitted⟩

/-- The ledger's generation is its head's. -/
theorem ledger_head_generation {ledger : Ledger.State} {m : Mark} (head : ledger.head = some m) :
    ledger.generation = m.generation := by
  obtain ⟨receipts, reserved⟩ := ledger
  cases receipts with
  | nil => cases head
  | cons first rest =>
    simp only [Ledger.State.head, List.head?_cons, Option.map_some, Option.some.injEq] at head
    rw [← head]
    rfl

/-- A database whose desired generation is not the ledger's generation is not
usable. In particular a restored image cannot make admission usable for a
generation the ledger has passed. -/
theorem behind_never_usable {s : State} (differs : s.sql.desired ≠ s.ledger.generation) :
    usable s = false := by
  cases h : usable s with
  | false => rfl
  | true =>
    obtain ⟨m, sqlHead, ledgerHead, _⟩ := usable_agrees h
    rw [ledger_head_generation ledgerHead] at differs
    simp [Admission.State.desired, sqlHead] at differs

/-- No database image at all is usable while the ledger's head is not
admitted: a restore cannot reopen an authority the ledger has closed. -/
theorem restored_image_cannot_reopen (ledger : Ledger.State) (image : Admission.State)
    (closed : ∀ m, ledger.head = some m → m.decision.standing ≠ .admitted) :
    Admission.usable image ledger.head = false := by
  cases h : Admission.usable image ledger.head with
  | false => rfl
  | true =>
    obtain ⟨m, _, admitted, fresh, _⟩ := (Admission.usable_iff _ _).mp h
    exact absurd admitted (closed m fresh)

/-- A restore to an image whose desired generation is behind the ledger
leaves admission unusable. -/
theorem restore_behind_not_usable {s : State} {index : Nat}
    (behind : (apply s (.restore index)).sql.desired < s.ledger.generation) :
    usable (apply s (.restore index)) = false := by
  apply behind_never_usable
  rw [restore_keeps_ledger]
  omega

/-! ## Invariant -/

/-- What holds of one image of the admission rows against the ledger: the
rows are well formed, and an acknowledgement in them names something the
ledger recorded. -/
structure Sound (ledger : Ledger.State) (x : Admission.State) : Prop where
  /-- The rows satisfy the database's own invariant. -/
  rows : Admission.Inv x
  /-- An acknowledgement names a watermark the ledger has had. -/
  recorded : ∀ w, x.acked = some w → w ∈ watermarks ledger

/-- What holds in every reachable state. -/
structure Inv (s : State) : Prop where
  /-- The ledger's own invariant. -/
  ledger : Ledger.Inv s.ledger
  /-- The live database rows are sound against the ledger. -/
  sql : Sound s.ledger s.sql
  /-- Every backup is sound against the ledger. -/
  images : ∀ x ∈ s.images, Sound s.ledger x

/-- The invariant holds initially. -/
theorem Inv.init : Inv State.init :=
  { ledger := Ledger.Inv.init
    sql := ⟨Admission.Inv.init, fun _ h => by cases h⟩
    images := fun _ member => by cases member }

/-- Soundness of an image survives a ledger request: watermarks only
accumulate. -/
theorem Sound.ledger_step {ledger ledger' : Ledger.State} {x : Admission.State}
    (sound : Sound ledger x) (h : Ledger.Step ledger ledger') : Sound ledger' x := by
  refine ⟨sound.rows, fun w acked => ?_⟩
  obtain ⟨r, member, same⟩ := List.mem_map.mp (sound.recorded w acked)
  exact List.mem_map.mpr ⟨r, Ledger.step_keeps_receipts h member, same⟩

/-- Every step preserves the invariant. -/
theorem Inv.step {s t : State} (inv : Inv s) (h : Step s t) : Inv t := by
  obtain ⟨e, allowed, rfl⟩ := h
  cases e with
  | decide expected expectedDecision decision =>
    exact ⟨inv.ledger, ⟨inv.sql.rows.step ⟨.decide expected expectedDecision decision, allowed, rfl⟩,
      fun _ h => by cases h⟩, inv.images⟩
  | publish p =>
    have moved : Ledger.Step s.ledger (Ledger.apply s.ledger (.publish p)) := ⟨_, rfl⟩
    exact ⟨inv.ledger.step moved, inv.sql.ledger_step moved,
      fun x member => (inv.images x member).ledger_step moved⟩
  | deny p remote =>
    have moved : Ledger.Step s.ledger (Ledger.apply s.ledger (.deny p remote)) := ⟨_, rfl⟩
    exact ⟨inv.ledger.step moved, inv.sql.ledger_step moved,
      fun x member => (inv.images x member).ledger_step moved⟩
  | acknowledge remote =>
    refine ⟨inv.ledger, ⟨inv.sql.rows.step ⟨.acknowledge remote, allowed.2, rfl⟩, fun w acked => ?_⟩, inv.images⟩
    simp only [apply, Admission.apply, Option.some.injEq] at acked
    rw [← acked]
    exact allowed.1
  | adopt remote =>
    exact ⟨inv.ledger, ⟨inv.sql.rows.step ⟨.adopt remote, allowed.2, rfl⟩, fun _ h => by cases h⟩,
      inv.images⟩
  | backup =>
    refine ⟨inv.ledger, inv.sql, fun x member => ?_⟩
    rcases List.mem_cons.mp member with rfl | old
    · exact inv.sql
    · exact inv.images x old
  | restore index =>
    obtain ⟨image, found⟩ := allowed
    simp only [apply, found]
    exact ⟨inv.ledger, inv.images image (List.mem_of_getElem? found), inv.images⟩

/-- The invariant holds in every reachable state. -/
theorem Inv.reach {s : State} (run : Star Step State.init s) : Inv s :=
  Star.invariant (inv := Inv) (fun _ _ kept h => Inv.step kept h) run Inv.init

/-- The database never holds an acknowledgement of something the ledger did
not record, even after a restore: the ledger is always written first. -/
theorem acked_was_recorded {s : State} (run : Star Step State.init s) {w : Mark}
    (acked : s.sql.acked = some w) : w ∈ watermarks s.ledger :=
  (Inv.reach run).sql.recorded w acked

/-! ## Reconciliation can always complete -/

/-- The two stores agree: one mark is the database's head, the ledger's head,
and the acknowledgement. -/
def Agreed (s : State) : Prop :=
  ∃ m, s.sql.head = some m ∧ s.ledger.head = some m ∧ s.sql.acked = some m

/-- Once the stores agree, admission is usable or the authority is denied. -/
theorem agreed_usable_or_denied {s : State} (agreed : Agreed s) :
    usable s = true ∨ ∃ m, s.ledger.head = some m ∧ m.decision.standing ≠ .admitted := by
  obtain ⟨m, sqlHead, ledgerHead, acked⟩ := agreed
  by_cases admitted : m.decision.standing = .admitted
  · exact .inl ((Admission.usable_iff _ _).mpr ⟨m, sqlHead, admitted, ledgerHead, acked⟩)
  · exact .inr ⟨m, ledgerHead, admitted⟩

/-- The ledger's head is one of its watermarks. -/
theorem head_mem_watermarks {ledger : Ledger.State} {m : Mark} (head : ledger.head = some m) :
    m ∈ watermarks ledger := by
  obtain ⟨receipts, reserved⟩ := ledger
  cases receipts with
  | nil => cases head
  | cons first rest =>
    simp only [Ledger.State.head, List.head?_cons, Option.map_some, Option.some.injEq] at head
    simp [watermarks, head]

/-- When both heads are the same mark, one acknowledgement completes
reconciliation. -/
theorem ack_agrees {s : State} {m : Mark} (sqlHead : s.sql.head = some m)
    (ledgerHead : s.ledger.head = some m) : CanReach Step Agreed s :=
  .after ⟨.acknowledge m, ⟨head_mem_watermarks ledgerHead, sqlHead⟩, rfl⟩
    (.now ⟨m, sqlHead, ledgerHead, rfl⟩)

/-- When the ledger has a head, adopting it and acknowledging it completes
reconciliation, whatever the database holds. -/
theorem adopt_agrees {s : State} (inv : Inv s) {m : Mark} (ledgerHead : s.ledger.head = some m) :
    CanReach Step Agreed s := by
  by_cases same : s.sql.head = some m
  · exact ack_agrees same ledgerHead
  · have recorded := head_mem_watermarks ledgerHead
    obtain ⟨r, member, rfl⟩ := List.mem_map.mp recorded
    exact .after ⟨.adopt r.mark, ⟨recorded, same, inv.ledger.positive r member⟩, rfl⟩
      (ack_agrees (s := apply s (.adopt r.mark)) rfl ledgerHead)

/-- The denial that carries a database head onto an empty ledger. -/
def bridgeOf (m : Mark) : Publication :=
  { generation := m.generation, decision := m.decision, expectedGeneration := m.generation - 1,
    expectedDecision := if m.generation - 1 = 0 then none else some m.decision, validUntil := 0,
    claims := [] }

/-- An empty ledger records a denial of any non-admitted head. -/
theorem empty_ledger_records_denial {reserved : List Claim} {m : Mark}
    (denied : m.decision.standing ≠ .admitted) (positive : 0 < m.generation) :
    Ledger.apply ⟨[], reserved⟩ (.deny (bridgeOf m) none) =
      ⟨[⟨m, some none⟩], reserved⟩ := by
  have shaped : (bridgeOf m).wellFormed = true := by
    by_cases first : m.generation - 1 = 0
    · simp only [Publication.wellFormed, bridgeOf, first]
      simp
      omega
    · simp only [Publication.wellFormed, bridgeOf, first]
      simp
      omega
  have verdict : Ledger.judge ⟨[], reserved⟩ (.deny (bridgeOf m) none) = .ok .recorded := by
    simp only [Ledger.judge, shaped, ite_true]
    simp [bridgeOf, denied, Ledger.State.find, Ledger.State.head, Ledger.State.generation,
      Ledger.State.forked, Ledger.State.admit, Ledger.State.retired, Ledger.claimsFit, positive]
  simp only [Ledger.apply, verdict]
  rfl

/-- When the ledger is empty and the database's head is not an admission,
denying that head onto the ledger and acknowledging it completes
reconciliation. -/
theorem deny_agrees {s : State} {m : Mark} (empty : s.ledger.receipts = [])
    (sqlHead : s.sql.head = some m) (denied : m.decision.standing ≠ .admitted)
    (positive : 0 < m.generation) : CanReach Step Agreed s := by
  obtain ⟨sql, ⟨receipts, reserved⟩, images⟩ := s
  simp only at empty
  subst empty
  refine .after ⟨.deny (bridgeOf m) none, trivial, rfl⟩ (ack_agrees sqlHead ?_)
  simp only [apply, empty_ledger_records_denial denied positive]
  rfl

/-- Reconciliation can always complete. From every reachable state, whatever
was restored and whatever was lost in transit, some continuation reaches
agreement: the database's head, the ledger's head, and the acknowledgement are
one mark, so admission is usable or the authority is denied. -/
theorem agreement_reachable {s : State} (run : Star Step State.init s) :
    CanReach Step Agreed s := by
  have inv := Inv.reach run
  cases ledgerHead : s.ledger.head with
  | some m => exact adopt_agrees inv ledgerHead
  | none =>
    have empty : s.ledger.receipts = [] := by
      cases receipts : s.ledger.receipts with
      | nil => rfl
      | cons first rest => simp [Ledger.State.head, receipts] at ledgerHead
    cases sqlHead : s.sql.head with
    | none =>
      have open_ : s.sql.retired = false := by simp [Admission.State.retired, sqlHead]
      refine .after ⟨.decide _ _ ⟨.blocked, 0⟩, Admission.can_block open_ 0, rfl⟩ ?_
      exact deny_agrees (m := ⟨s.sql.desired + 1, ⟨.blocked, 0⟩⟩) empty rfl (by simp)
        (Nat.succ_pos _)
    | some m =>
      have positive : 0 < m.generation := by
        apply inv.sql.rows.positive
        have : s.sql.revisions.head? = some m := sqlHead
        exact List.mem_of_head? this
      by_cases admitted : m.decision.standing = .admitted
      · have open_ : s.sql.retired = false := by
          simp [Admission.State.retired, sqlHead, admitted]
        refine .after ⟨.decide _ _ ⟨.blocked, 0⟩, Admission.can_block open_ 0, rfl⟩ ?_
        exact deny_agrees (m := ⟨s.sql.desired + 1, ⟨.blocked, 0⟩⟩) empty rfl (by simp)
          (Nat.succ_pos _)
      · exact deny_agrees empty sqlHead admitted positive

/-! ## Counterexample: acknowledgement without a fresh watermark -/

/-- The weaker rule the specification rejects: the head is admitted and the
database's stored acknowledgement names it. No fresh watermark is consulted. -/
def ackOnlyUsable (sql : Admission.State) : Bool :=
  match sql.head with
  | some m => decide (m.decision.standing = .admitted) && decide (sql.acked = some m)
  | none => false

/-- An authority is admitted and reconciled, a backup is taken, the authority
is blocked and reconciled, and the backup is restored. -/
def restoreScenario : List Event :=
  [ .decide 0 none ⟨.admitted, 1⟩,
    .publish ⟨1, ⟨.admitted, 1⟩, 0, none, 1000, []⟩,
    .acknowledge ⟨1, ⟨.admitted, 1⟩⟩,
    .backup,
    .decide 1 (some ⟨.admitted, 1⟩) ⟨.blocked, 2⟩,
    .publish ⟨2, ⟨.blocked, 2⟩, 1, some ⟨.admitted, 1⟩, 0, []⟩,
    .acknowledge ⟨2, ⟨.blocked, 2⟩⟩,
    .restore 0 ]

/-- Without the fresh watermark, a restore reopens a blocked authority: after
the scenario the ledger's head is blocked and the acknowledgement-only rule
says admission is usable. -/
theorem ack_only_reopens_after_restore :
    ∃ t, Star Step State.init t ∧ t.ledger.head = some ⟨2, ⟨.blocked, 2⟩⟩ ∧
      ackOnlyUsable t.sql = true :=
  ⟨runWith step State.init restoreScenario, runWith_reaches step_sound _ _, by decide, by decide⟩

/-- In the same run the specified rule refuses: the restored head is not the
ledger's fresh watermark. -/
theorem fresh_watermark_refuses_restore :
    usable (runWith step State.init restoreScenario) = false := by
  decide

end Hub.Authority.Reconcile
