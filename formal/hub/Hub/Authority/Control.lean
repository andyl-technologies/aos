import Hub.Authority.Prune
import Hub.Authority.Reconcile
import Hub.Authority.Revocation

/-!
# The whole control operation

Changing an authority's admission touches three durable stores that share
nothing: the SQL database (what was reviewed), the ledger (what was
published), and the issuer's journal (what leases are signed under). This
module puts the three in one state, with time, the guards' lease checks, the
database's backups, and the reclamation of old records, and specifies the one
order in which a control operation crosses them:

1. **Ledger.** The reviewed decision is sent to the ledger, which records it
   or refuses it (`Hub.Authority.Ledger`).
2. **Issuer.** The issuer applies a publication or a denial to its journal
   only when it is shown that the ledger recorded that exact generation and
   decision. Its own rules still apply (`Hub.Authority.Issuer`): a denial at
   once, an admission only from `blocked` and after the cutoff.
3. **Database.** The acknowledgement is written only for a watermark read
   from the ledger for this operation, and only when the issuer's journal has
   reached that generation.

**Crashes and lost replies.** No step of the operation holds a lock or leaves
a marker that a later step must clear. Each of the three writes is its own
event, and an event of another actor may happen between any two. A crash, a
lost reply, or a restart is therefore a run in which the next write happens
later, twice, or never, and every theorem here quantifies over all of them.
A repeated ledger request is answered from its receipt; a repeated issuer
command finds the journal already past its predecessor and changes nothing
(`repeated_command_refused`); a repeated acknowledgement rewrites the same
value.

**Divergence.** Between steps 1 and 2 the ledger is ahead of the issuer.
That is the only divergence the order permits: the issuer's journal always
names a generation and decision the ledger recorded
(`Hub.Authority.ControlInvariant`), so the issuer is never ahead and never on
a fork. `Hub.Authority.ControlExits` proves the ledger and issuer can always
be brought to agreement, from every reachable state.

**Why this order.** `Rules.ordered` switches it off. An issuer that writes
its journal first can sign leases for a decision the ledger then refuses,
and nothing can repair the fork (`ControlExits.issuer_first_forks`). The
current Worker issuer already reserves at the ledger before it writes its
journal; the native issuer and the native reconciler do not talk to each
other at all, so a native deployment has no step 2 in any operation.

**Fresh watermarks.** An acknowledgement or an adoption carries a watermark
the reconciler read from the ledger. The reconciler opens the operation with
a nonce it has never used (`Event.probe`); the ledger's answer names the
nonce and the head at the moment of the answer (`Event.answer`); the
database transaction is accepted only with an answer for a nonce this
reconciler still holds, and it consumes the nonce. A reconciler crash drops
every nonce. An answer for another operation, from before a restart, or
replayed from an earlier attempt is refused (`Refusal.staleWatermark`). The
nonce does not make the watermark current at commit, which no protocol across
two stores can; it bounds its age: the adopted head is no older than the
ledger was when the operation began
(`ControlInvariant.adopt_not_older_than_probe`).

**Reclamation.** Three events remove records: `pruneLedger`, `pruneSql`, and
`expire` (drop a backup). The ledger's prune is permitted up to the
generation the issuer's journal has reached, so the issuer never needs a
receipt that is gone; the database's prune is `Admission.Prunable`. The
safety theorems hold with pruning at any moment.

**What backs each guard.** `guards` lists the guards that read another
store. Each reads a fact that only grows (a recorded receipt stays recorded;
the journal's generation never decreases), so a value read earlier is still
true at the write.

## Theorems

* `check_iff`: the executable check accepts exactly the allowed steps.
* `step_sound`: an accepted step is a step of the system.
* `recordLedger_cases`: a ledger request either changes nothing or records one receipt and its mark.
* `issuer_step`, `issuer_run`: every step of the system is a step of the issuer,
  its leases, and the guards, or leaves them alone.
* `witnessed_strict`: what a fresh watermark is under the specified rules.
* `guards_backed`: every cross-store guard is backed.
-/

namespace Hub.Authority.Control

open Hub.Authority.Issuer
open Hub.Authority.Reconcile (watermarks)

/-! ## Rules -/

/-- Which rules the composite follows. The specification is `Rules.strict`;
the others exist for the counterexamples. -/
structure Rules where
  /-- The control operation's order: the issuer applies only what the ledger
  recorded, and the database acknowledges only what the issuer applied. -/
  ordered : Bool
  /-- An acknowledgement or adoption carries a watermark answered for a nonce
  the reconciler still holds. -/
  freshWatermark : Bool
  /-- The issuer's own rules. -/
  issuer : Revocation.Policy
  deriving DecidableEq, Repr

/-- The specified rules. -/
def Rules.strict : Rules :=
  ⟨true, true, .strict⟩

/-! ## State -/

/-- A reconciler's open watermark read. -/
structure Probe where
  /-- The nonce the read was opened with. -/
  nonce : Nat
  /-- Bookkeeping: the ledger's generation when the read was opened. -/
  floor : Nat
  deriving DecidableEq, Repr

/-- The ledger's answer to a watermark read. -/
structure Answer where
  /-- The nonce of the read it answers. -/
  nonce : Nat
  /-- The ledger's head when it answered. -/
  mark : Mark
  deriving DecidableEq, Repr

/-- The three stores, the issuer's leases and the guards that check them,
time, the database's backups, and the reconciler's watermark reads. -/
structure State where
  /-- The admission rows in the SQL database. -/
  sql : Admission.State
  /-- The ledger. -/
  ledger : Ledger.State
  /-- The issuer's journal, its leases, the guards' checks, and time. -/
  issuer : Revocation.State
  /-- Backups of the admission rows, newest first. -/
  images : List Admission.State
  /-- Reconciler: how many nonces have been used. -/
  nonces : Nat
  /-- Reconciler, volatile: the watermark reads it still holds open. -/
  probes : List Probe
  /-- Answers the ledger has sent and that have not been consumed. -/
  answers : List Answer
  /-- Bookkeeping: every mark the ledger has ever recorded. Pruning does not
  touch it. A signed ledger receipt is evidence of membership. -/
  recorded : List Mark
  deriving DecidableEq, Repr

/-- The mark every store holds once an authority is installed: generation
one, blocked. -/
def installed : Mark :=
  ⟨1, ⟨.blocked, 0⟩⟩

/-- A freshly installed authority: the database, the ledger, and the issuer
agree on generation one, blocked; nothing is issued. -/
def State.init : State :=
  { sql := ⟨[installed], some installed⟩, ledger := ⟨[⟨installed, none⟩], []⟩,
    issuer := Revocation.State.init, images := [], nonces := 0, probes := [], answers := [],
    recorded := [installed] }

/-- Whether admission may be used now: the database's rule against the
ledger's current head. -/
def usable (s : State) : Bool :=
  Admission.usable s.sql s.ledger.head

/-! ## Steps -/

/-- One step of one actor. -/
inductive Event where
  /-- Operator: apply a reviewed decision to the database. -/
  | decide (expected : Nat) (expectedDecision : Option Decision) (decision : Decision)
  /-- Any sender: a publication reaches the ledger. -/
  | publish (p : Publication)
  /-- Any sender: a denial from a watermark reaches the ledger. -/
  | deny (p : Publication) (remote : Option Mark)
  /-- The issuer, a guard checking a lease, or time takes a step. -/
  | issuer (e : Revocation.Event)
  /-- Reconciler: open a watermark read with an unused nonce. -/
  | probe
  /-- Ledger: answer a watermark read with the current head. -/
  | answer (nonce : Nat)
  /-- Reconciler: write an answered watermark as the acknowledgement. -/
  | acknowledge (nonce : Nat) (remote : Mark)
  /-- Operator: adopt an answered watermark as the database's head. -/
  | adopt (nonce : Nat) (remote : Mark)
  /-- Reconciler: the process dies; its open reads are lost. -/
  | reconcilerCrash
  /-- Operator: take a backup of the database. -/
  | backup
  /-- Operator: restore the backup at this position. -/
  | restore (index : Nat)
  /-- Operator: delete the backup at this position. -/
  | expire (index : Nat)
  /-- Ledger: remove the receipts under a generation. -/
  | pruneLedger (below : Nat)
  /-- Database: remove the revisions under a generation. -/
  | pruneSql (below : Nat)
  deriving DecidableEq, Repr

/-- The generation and decision an issuer step would move the journal to, for
the steps that apply a control decision. -/
def controlMark : Revocation.Event → Option Mark
  | .command (.publish p _) => some p.mark
  | .command (.denyGap p _ _) => some p.mark
  | .forceOpen p _ => some p.mark
  | _ => none

/-- Whether the ledger has recorded what an issuer step would apply. Steps
that apply no control decision pass. -/
def controlRecorded (recorded : List Mark) (e : Revocation.Event) : Bool :=
  match controlMark e with
  | some m => decide (m ∈ recorded)
  | none => true

/-- Whether a watermark may be written into the database. Under the
specified rule it was answered for a nonce the reconciler still holds; under
the weaker rule any mark the ledger ever recorded passes. -/
def witnessed (rules : Rules) (s : State) (nonce : Nat) (remote : Mark) : Bool :=
  if rules.freshWatermark then
    s.probes.any (fun p => decide (p.nonce = nonce)) && decide (⟨nonce, remote⟩ ∈ s.answers)
  else decide (remote ∈ s.recorded)

/-- When a step may happen.

* `decide`: the database's own guard.
* `publish`, `deny`: always deliverable; the ledger decides what they do.
* `issuer`: the issuer's own guard, and the ledger has recorded what the
  step applies.
* `answer`: the nonce was issued and the ledger has a head.
* `acknowledge`: the watermark is fresh, it is the database's head, and the
  issuer's journal has reached its generation.
* `adopt`: the watermark is fresh, and the database's guard.
* `restore`, `expire`: the backup exists.
* `pruneLedger`: the head is kept and the issuer has reached the bound.
* `pruneSql`: the database's own prune rule. -/
def Allowed (tm : Timing) (rules : Rules) (s : State) : Event → Prop
  | .decide expected expectedDecision decision =>
    Admission.Allowed s.sql (.decide expected expectedDecision decision)
  | .publish _ => True
  | .deny _ _ => True
  | .issuer e =>
    Revocation.Allowed tm rules.issuer s.issuer e ∧
      (rules.ordered = true → controlRecorded s.recorded e = true)
  | .probe => True
  | .answer nonce => nonce < s.nonces ∧ ∃ m, s.ledger.head = some m
  | .acknowledge nonce remote =>
    witnessed rules s nonce remote = true ∧ Admission.Allowed s.sql (.acknowledge remote) ∧
      (rules.ordered = true → remote.generation ≤ s.issuer.journal.generation)
  | .adopt nonce remote =>
    witnessed rules s nonce remote = true ∧ Admission.Allowed s.sql (.adopt remote)
  | .reconcilerCrash => True
  | .backup => True
  | .restore index => ∃ image, s.images[index]? = some image
  | .expire index => index < s.images.length
  | .pruneLedger below =>
    below ≤ s.issuer.journal.generation ∧ Ledger.Prunable s.ledger below
  | .pruneSql below => Admission.Prunable s.sql below

/-- The state after a request reaches the ledger: the ledger's own
transition, and the mark added to the bookkeeping when it was recorded. -/
def recordLedger (s : State) (req : Ledger.Request) : State :=
  { s with
    ledger := Ledger.apply s.ledger req
    recorded :=
      match Ledger.judge s.ledger req with
      | .ok .recorded => req.publication.mark :: s.recorded
      | _ => s.recorded }

/-- The reconciler's reads and the answers left after a nonce is consumed. -/
def consume (s : State) (nonce : Nat) : State :=
  { s with probes := s.probes.filter (fun p => decide (p.nonce ≠ nonce)),
           answers := s.answers.filter (fun a => decide (a.nonce ≠ nonce)) }

/-- What a step does. -/
def apply (tm : Timing) (s : State) : Event → State
  | .decide expected expectedDecision decision =>
    { s with sql := Admission.apply s.sql (.decide expected expectedDecision decision) }
  | .publish p => recordLedger s (.publish p)
  | .deny p remote => recordLedger s (.deny p remote)
  | .issuer e => { s with issuer := Revocation.apply tm s.issuer e }
  | .probe =>
    { s with nonces := s.nonces + 1, probes := ⟨s.nonces, s.ledger.generation⟩ :: s.probes }
  | .answer nonce =>
    match s.ledger.head with
    | some m => { s with answers := ⟨nonce, m⟩ :: s.answers }
    | none => s
  | .acknowledge nonce remote =>
    consume { s with sql := Admission.apply s.sql (.acknowledge remote) } nonce
  | .adopt nonce remote =>
    consume { s with sql := Admission.apply s.sql (.adopt remote) } nonce
  | .reconcilerCrash => { s with probes := [] }
  | .backup => { s with images := s.sql :: s.images }
  | .restore index =>
    match s.images[index]? with
    | some image => { s with sql := image }
    | none => s
  | .expire index => { s with images := s.images.eraseIdx index }
  | .pruneLedger below => { s with ledger := s.ledger.prune below }
  | .pruneSql below => { s with sql := s.sql.prune below }

/-- One step of the system under the given rules. -/
def Step (tm : Timing) (rules : Rules) (s t : State) : Prop :=
  ∃ e, Allowed tm rules s e ∧ t = apply tm s e

/-! ## The executable check -/

/-- Why a step is refused. -/
inductive Refusal where
  /-- The database transaction was refused. -/
  | sql (why : Admission.Refusal)
  /-- The issuer's own guard refused the step; for a command, the journal's
  reason. -/
  | issuer (why : Option Issuer.Refusal)
  /-- Issuer: the ledger has not recorded this generation and decision. -/
  | notRecorded
  /-- Answer: the nonce was never issued. -/
  | unknownNonce
  /-- Answer: the ledger has no head. -/
  | emptyLedger
  /-- Acknowledge or adopt: the watermark was not answered for a nonce the
  reconciler still holds. -/
  | staleWatermark
  /-- Acknowledge: the issuer's journal has not reached the generation. -/
  | issuerBehind
  /-- There is no backup at that position. -/
  | noSuchImage
  /-- Ledger prune: the issuer's journal has not reached the bound. -/
  | aboveIssuer
  /-- Ledger prune: the bound is above the head. -/
  | aboveHead
  /-- Database prune: the head is unacknowledged, or the bound is above it. -/
  | unacknowledged
  deriving DecidableEq, Repr

/-- The journal's reason for refusing a command, when the step is one. -/
def issuerReason (tm : Timing) (s : Revocation.State) : Revocation.Event → Option Issuer.Refusal
  | .command c =>
    match s.journal.run tm c with
    | .error why => some why
    | .ok _ => none
  | _ => none

/-- Decides whether a step may happen, and says why not. -/
def check (tm : Timing) (rules : Rules) (s : State) : Event → Except Refusal Unit
  | .decide expected expectedDecision decision =>
    match Admission.check s.sql (.decide expected expectedDecision decision) with
    | .ok () => .ok ()
    | .error why => .error (.sql why)
  | .publish _ => .ok ()
  | .deny _ _ => .ok ()
  | .issuer e =>
    if Revocation.Allowed tm rules.issuer s.issuer e then
      if rules.ordered = true → controlRecorded s.recorded e = true then .ok ()
      else .error .notRecorded
    else .error (.issuer (issuerReason tm s.issuer e))
  | .probe => .ok ()
  | .answer nonce =>
    if nonce < s.nonces then
      if s.ledger.head.isSome then .ok () else .error .emptyLedger
    else .error .unknownNonce
  | .acknowledge nonce remote =>
    if witnessed rules s nonce remote then
      match Admission.check s.sql (.acknowledge remote) with
      | .error why => .error (.sql why)
      | .ok () =>
        if rules.ordered = true → remote.generation ≤ s.issuer.journal.generation then .ok ()
        else .error .issuerBehind
    else .error .staleWatermark
  | .adopt nonce remote =>
    if witnessed rules s nonce remote then
      match Admission.check s.sql (.adopt remote) with
      | .error why => .error (.sql why)
      | .ok () => .ok ()
    else .error .staleWatermark
  | .reconcilerCrash => .ok ()
  | .backup => .ok ()
  | .restore index => if (s.images[index]?).isSome then .ok () else .error .noSuchImage
  | .expire index => if index < s.images.length then .ok () else .error .noSuchImage
  | .pruneLedger below =>
    if below ≤ s.issuer.journal.generation then
      if Ledger.Prunable s.ledger below then .ok () else .error .aboveHead
    else .error .aboveIssuer
  | .pruneSql below =>
    match s.sql.acked with
    | some w => if below ≤ w.generation then .ok () else .error .unacknowledged
    | none => .error .unacknowledged

/-- The check accepts exactly the allowed steps. -/
theorem check_iff (tm : Timing) (rules : Rules) (s : State) (e : Event) :
    check tm rules s e = .ok () ↔ Allowed tm rules s e := by
  cases e with
  | decide expected expectedDecision decision =>
    simp only [check, Allowed, ← Admission.check_iff]
    cases Admission.check s.sql (.decide expected expectedDecision decision) <;> simp
  | publish p => simp [check, Allowed]
  | deny p remote => simp [check, Allowed]
  | issuer e =>
    simp only [check, Allowed]
    repeat' split
    all_goals simp_all
  | probe => simp [check, Allowed]
  | answer nonce =>
    simp only [check, Allowed]
    cases s.ledger.head <;> repeat' split
    all_goals simp_all
  | acknowledge nonce remote =>
    simp only [check, Allowed, ← Admission.check_iff]
    repeat' split
    all_goals simp_all
  | adopt nonce remote =>
    simp only [check, Allowed, ← Admission.check_iff]
    repeat' split
    all_goals simp_all
  | reconcilerCrash => simp [check, Allowed]
  | backup => simp [check, Allowed]
  | restore index =>
    simp only [check, Allowed]
    cases s.images[index]? <;> simp
  | expire index =>
    simp only [check, Allowed]
    split <;> simp_all
  | pruneLedger below =>
    simp only [check, Allowed]
    repeat' split
    all_goals simp_all
    intros
    omega
  | pruneSql below =>
    simp only [check, Allowed, Admission.Prunable]
    cases s.sql.acked with
    | none => simp
    | some w => by_cases bound : below ≤ w.generation <;> simp [bound]

/-- The reason a step is refused, if it is. -/
def refusal (tm : Timing) (rules : Rules) (s : State) (e : Event) : Option Refusal :=
  match check tm rules s e with
  | .ok () => none
  | .error why => some why

/-- Runs one step: the state after it, or the refusal. -/
def step (tm : Timing) (rules : Rules) (s : State) (e : Event) : Except Refusal State :=
  match check tm rules s e with
  | .ok () => .ok (apply tm s e)
  | .error why => .error why

/-- An accepted step is a step of the system. -/
theorem step_sound (tm : Timing) (rules : Rules) (s : State) (e : Event) (t : State)
    (accepted : step tm rules s e = .ok t) : Step tm rules s t := by
  simp only [step] at accepted
  split at accepted
  · next ok =>
    simp only [Except.ok.injEq] at accepted
    exact ⟨e, (check_iff tm rules s e).mp ok, accepted.symm⟩
  · cases accepted

/-! ## Projections -/

/-- A ledger request either changes nothing, or the ledger recorded it and
the mark joined the bookkeeping. -/
theorem recordLedger_cases (s : State) (req : Ledger.Request) :
    recordLedger s req = s ∨
      (Ledger.judge s.ledger req = .ok .recorded ∧
        recordLedger s req =
          { s with ledger := s.ledger.record req.publication req.bridged,
                   recorded := req.publication.mark :: s.recorded }) := by
  cases verdict : Ledger.judge s.ledger req with
  | error why => exact .inl (by simp [recordLedger, Ledger.apply, verdict])
  | ok v =>
    cases v with
    | replayed => exact .inl (by simp [recordLedger, Ledger.apply, verdict])
    | recorded => exact .inr ⟨rfl, by simp [recordLedger, Ledger.apply, verdict]⟩

/-- Every step of the system either leaves the issuer, its leases, and the
guards alone, or is one step of `Hub.Authority.Revocation` under the issuer's
rules. -/
theorem issuer_step {tm : Timing} {rules : Rules} {s t : State} (h : Step tm rules s t) :
    t.issuer = s.issuer ∨ Revocation.Step tm rules.issuer s.issuer t.issuer := by
  obtain ⟨e, allowed, rfl⟩ := h
  cases e with
  | issuer e => exact .inr ⟨e, allowed.1, rfl⟩
  | answer nonce =>
    simp only [apply]
    split <;> exact .inl rfl
  | restore index =>
    simp only [apply]
    split <;> exact .inl rfl
  | _ => exact .inl rfl

/-- A run of the system is a run of the issuer, its leases, and the guards:
every theorem of `Hub.Authority.Revocation` about reachable states holds of
the composite. -/
theorem issuer_run {tm : Timing} {rules : Rules} {s t : State} (run : Star (Step tm rules) s t) :
    Star (Revocation.Step tm rules.issuer) s.issuer t.issuer := by
  induction run with
  | refl => exact .refl _
  | tail _ h ih =>
    rcases issuer_step h with same | moved
    · rw [same]; exact ih
    · exact .tail ih moved

/-- Under the specified rules a fresh watermark was answered for a nonce the
reconciler still holds. -/
theorem witnessed_strict {s : State} {nonce : Nat} {remote : Mark}
    (h : witnessed .strict s nonce remote = true) :
    (∃ p ∈ s.probes, p.nonce = nonce) ∧ (⟨nonce, remote⟩ : Answer) ∈ s.answers := by
  simpa [witnessed, Rules.strict] using h

/-! ## Guard backing -/

/-- What backs each guard that reads another store. Each reads a fact that
only grows, so a value read before the write still holds at the write. -/
def guards : List Hub.Sql.GuardDecl :=
  [ { transition := "issuer publish, denyGap", guard := "the ledger recorded this generation and decision",
      backing := .stableFact, row := "a signed ledger receipt; receipts are never rewritten" },
    { transition := "acknowledge", guard := "the issuer's journal has reached the generation",
      backing := .stableFact, row := "issuer journal generation; never decreases" },
    { transition := "acknowledge, adopt", guard := "the watermark answers a nonce this reconciler holds",
      backing := .lockedRow, row := "the reconciler's own volatile nonce" },
    { transition := "acknowledge", guard := "the watermark is the head",
      backing := .compareAndSwap,
      row := "storage_authority_admission_heads.(desired_generation, desired_digest)" },
    { transition := "adopt", guard := "the head is the one the reconciliation was reviewed against",
      backing := .compareAndSwap, row := "storage_authority_admission_heads.resource_version" },
    { transition := "pruneLedger", guard := "the issuer's journal has reached the bound",
      backing := .stableFact, row := "issuer journal generation; never decreases" } ]

/-- Every cross-store guard is backed. -/
theorem guards_backed : Hub.Sql.allBacked guards = true := by
  decide

end Hub.Authority.Control
