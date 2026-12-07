import Hub.Authority.Ledger

/-!
# The lease issuer's journal

Each physical storage authority has one *issuer*: the only holder of the key
that signs execution leases. A lease is a short-lived, signed statement that
names an admission epoch (the generation and decision under which it was
issued), an exact cohort and set of purposes, an absolute expiry, and a
sequence number. Object guards admit work against leases
(`Hub.Authority.Verifier`).

The issuer keeps a durable *journal*, outside the SQL database and never
restored from a backup. This module is the journal's pure transition core:
each function takes the current journal and an input and returns either a
refusal or a `Transition` (the exact journal it expects and the journal that
replaces it), which the storage adapter applies by compare-and-swap. The
functions follow `prepare_publication`, `prepare_denied_gap`, and
`prepare_issue` of the implementation, with the differences listed below.

**The journal.** The current epoch (generation, decision, and the expiry of
the exclusivity evidence the admission was reviewed with), the last sequence
number issued, the *largest expiry ever issued*, and a clock floor. The last
three never decrease and are never reset, whatever happens to the epoch.

**Issuing.** `prepareIssue` is accepted only when the journal is admitted and
the caller names the journal's exact head. The lease expires at the earliest
of the requested expiry, the issuer's reading plus the maximum lifetime, and
the evidence's expiry. The transition raises the sequence by one and the
largest expiry to at least the lease's. The adapter must make that transition
durable *before* the signed token leaves the issuer. A crash after the write
loses the token but not the record of it: the sequence is consumed and the
expiry is counted. `Hub.Authority.Revocation` models the order and shows what
goes wrong when it is reversed.

**Denying.** `preparePublication` with a `blocked` or `retired` successor is
accepted from any standing but `retired`, at any admissible reading. From
that moment `prepareIssue` is refused. `prepareDeniedGap` does the same when
the denial's generation is more than one above the journal's, given the exact
head it was made from.

**The cutoff.** Leases already issued stay valid until they expire, and a
guard that has just checked one may call the provider a little later. The
journal's `cutoff` is the largest expiry ever issued plus the dispatch pause.
A denial does not change the largest expiry, and nothing issues while denied,
so the cutoff is fixed, and recorded, from the moment of denial.

**Admitting again.** `preparePublication` with an `admitted` successor is
accepted only when the journal is `blocked` and the lower bound of the
issuer's reading has reached the cutoff. `Hub.Authority.Revocation` proves
that this is what keeps two epochs from dispatching at once. Reaching the
cutoff says only that no old lease can admit a *new* dispatch; a request
already sent may still be in flight, and per-key outcomes stay with the key's
guard (`Hub.Effect`).

**Differences from the current code.**

* The cutoff includes `Timing.dispatchPause`. The code compares the reading's
  lower bound with the largest expiry alone and leaves the pause between a
  guard's check and its provider call to operator qualification.
* `install` takes the authority's *reused* flag and refuses a used namespace.
  The code's constructor cannot tell and documents the obligation.
* The journal stores the evidence expiry; the code stores the digest of the
  whole publication and re-reads the expiry from the publication it is shown.

**What backs each guard.** Every function's guards read only the journal, and
the adapter replaces the journal only if it still equals `Transition.expected`
(`guards`). Issuance and denial therefore serialize on the journal row.

## Theorems

* `Lease.timely_live`: a lease that passes the time test has not expired at the true instant.
* `preparePublication_ok_iff`, `prepareDeniedGap_ok_iff`, `prepareIssue_ok_iff`:
  each function accepts exactly its stated guard and returns the stated
  transition.
* `publicationRefusal_none_iff`, `gapRefusal_none_iff`, `issueRefusal_none_iff`:
  no refusal reason applies exactly when the guard holds.
* `run_cases`: what an accepted command is: the guard that held and the outcome.
* `run_expected`: every transition expects exactly the journal it was prepared from.
* `run_monotone`: no transition lowers the generation, sequence, largest expiry, or clock floor.
* `control_keeps_history`: a publication or denial changes neither the sequence
  nor the largest expiry, so not the cutoff.
* `issue_spec`: an issued lease names the journal's epoch, carries the next
  sequence, expires within the lifetime and the evidence, is counted in the
  largest expiry, and is not yet expired.
* `issue_needs_admitted`: nothing is issued unless the journal is admitted at the named head.
* `denied_refuses_issue`: a blocked or retired journal issues nothing.
* `readmit_needs_denial_and_cutoff`: an admission is accepted only from a
  blocked journal whose cutoff has been reached.
* `retired_terminal`: a retired journal accepts no command.
* `installInto_keeps_existing`: installation never replaces an existing journal.
* `install_refuses_used`: an empty journal is never installed for a used namespace.
* `install_fresh`: what a fresh installation holds.
* `successor_wellFormed`: the successor of an installed journal is well formed.
* `can_deny`, `can_retire`: unless retired, a journal can always be blocked or retired.
* `can_readmit`: a blocked journal can be admitted again once the cutoff is reached.
* `can_issue`: an admitted journal with live evidence can issue.
* `guards_backed`: every guard is backed.
-/

namespace Hub.Authority

/-- What a lease may be used for. The implementation's nine effect kinds fall
into these three classes. -/
inductive Purpose where
  /-- Observe or read an object, or list a prefix. -/
  | read
  /-- Create or replace an object, including multipart steps. -/
  | write
  /-- Conditionally delete an object. -/
  | delete
  deriving DecidableEq, Repr

/-- A signed execution lease. -/
structure Lease where
  /-- The admission generation it was issued under. -/
  generation : Nat
  /-- The decision of that generation. -/
  decision : Decision
  /-- The exact association, credential member, and prefix it covers. -/
  cohort : Nat
  /-- The purposes it may be used for. -/
  purposes : List Purpose
  /-- The issuer key that signed it. -/
  keyId : Nat
  /-- The issuer's reading when it was issued. -/
  issuedAt : Nat
  /-- The absolute expiry: the lease admits nothing at or after this. -/
  notAfter : Nat
  /-- The authority-wide issuance sequence number. -/
  sequence : Nat
  deriving DecidableEq, Repr

/-- Whether a lease is within its validity at a reading: it was issued no
later than the latest the true instant can be, and that latest instant is
strictly before the expiry. Every admission boundary applies this test. -/
def Lease.timely (l : Lease) (r : Reading) : Bool :=
  decide (l.issuedAt ≤ r.latest) && decide (r.latest < l.notAfter)

/-- A timely lease has not expired at the true instant of a qualified
reading. -/
theorem Lease.timely_live {l : Lease} {r : Reading} {instant : Nat}
    (timely : l.timely r = true) (qualified : r.Qualified instant) : instant < l.notAfter := by
  simp only [Lease.timely, Bool.and_eq_true, decide_eq_true_eq] at timely
  have := qualified.2
  simp only [Reading.latest] at timely
  omega

namespace Issuer

/-! ## The journal -/

/-- The issuer's durable journal. -/
structure Journal where
  /-- The current generation. -/
  generation : Nat
  /-- The current decision. -/
  decision : Decision
  /-- For an admitted decision, the expiry of its exclusivity evidence. -/
  validUntil : Nat
  /-- The last sequence number issued. Never reset. -/
  lastSequence : Nat
  /-- The largest expiry of any lease ever committed. Never lowered. -/
  largestExpiry : Nat
  /-- The largest clock reading the issuer has acted on. -/
  clockFloor : Nat
  deriving DecidableEq, Repr

/-- The journal's head as a mark. -/
def Journal.mark (j : Journal) : Mark :=
  ⟨j.generation, j.decision⟩

/-- Whether the journal admits issuance. -/
def Journal.standing (j : Journal) : Standing :=
  j.decision.standing

/-- The lease admission cutoff: the largest expiry ever issued, plus the
longest pause between a guard's expiry check and its provider call. -/
def cutoff (tm : Timing) (j : Journal) : Nat :=
  j.largestExpiry + tm.dispatchPause

/-- Whether the cutoff has been reached at a reading: the earliest the true
instant can be is at or past it. -/
def cutoffReached (tm : Timing) (j : Journal) (r : Reading) : Bool :=
  decide (cutoff tm j ≤ r.earliest)

/-- The exact compare-and-swap the adapter performs. -/
structure Transition where
  /-- The journal that must be the durable one. -/
  expected : Journal
  /-- The journal that replaces it. -/
  next : Journal
  deriving DecidableEq, Repr

/-- Why a command is refused. -/
inductive Refusal where
  /-- The publication is not one decision after its predecessor. -/
  | malformed
  /-- The journal is retired. -/
  | retired
  /-- The publication's predecessor is not the journal's head. -/
  | stalePredecessor
  /-- The reading is behind the clock floor or its uncertainty is not
  qualified. -/
  | clock
  /-- An admission was offered to a journal that is not blocked. -/
  | notDenied
  /-- An admission was offered before the cutoff. -/
  | cutoffPending
  /-- The exclusivity evidence has expired. -/
  | evidenceExpired
  /-- A denial carried an admitted decision. -/
  | notADenial
  /-- A denied gap named a head that is not the journal's. -/
  | staleRemote
  /-- A denied gap's generation is not above the journal's. -/
  | rollback
  /-- A denied gap's predecessor forks from the journal's head. -/
  | conflictingPredecessor
  /-- Issue: the journal is blocked or retired. -/
  | denied
  /-- Issue: the caller did not name the journal's exact head. -/
  | notHead
  /-- Issue: no expiry later than the reading is available. -/
  | noLifetime
  /-- Install: the namespace has been used before. -/
  | usedNamespace
  deriving DecidableEq, Repr

/-- The journal after a publication or denial: the epoch is replaced, the
reading becomes the clock floor, and the issuance history is kept. -/
def Journal.advance (j : Journal) (p : Publication) (r : Reading) : Journal :=
  { j with generation := p.generation, decision := p.decision, validUntil := p.validUntil,
           clockFloor := r.observed }

/-! ## Publication and denial -/

/-- The guard of `preparePublication`. -/
def PublicationOk (tm : Timing) (j : Journal) (p : Publication) (r : Reading) : Prop :=
  p.wellFormed = true ∧ j.standing ≠ .retired ∧
    (p.expectedGeneration = j.generation ∧ p.expectedDecision = some j.decision) ∧
    r.admissible tm j.clockFloor = true ∧
    (p.decision.standing = .admitted →
      j.standing = .blocked ∧ cutoffReached tm j r = true ∧ r.latest < p.validUntil)

/-- The first reason a publication is refused, if any. -/
def publicationRefusal (tm : Timing) (j : Journal) (p : Publication) (r : Reading) :
    Option Refusal :=
  if p.wellFormed = false then some .malformed
  else if j.standing = .retired then some .retired
  else if ¬ (p.expectedGeneration = j.generation ∧ p.expectedDecision = some j.decision) then
    some .stalePredecessor
  else if r.admissible tm j.clockFloor = false then some .clock
  else if p.decision.standing = .admitted then
    if j.standing ≠ .blocked then some .notDenied
    else if cutoffReached tm j r = false then some .cutoffPending
    else if ¬ r.latest < p.validUntil then some .evidenceExpired
    else none
  else none

/-- Prepares the journal transition for the exact successor of the head: a
denial from any standing but retired, or an admission from blocked after the
cutoff. -/
def preparePublication (tm : Timing) (j : Journal) (p : Publication) (r : Reading) :
    Except Refusal Transition :=
  match publicationRefusal tm j p r with
  | some why => .error why
  | none => .ok ⟨j, j.advance p r⟩

/-- No refusal reason applies exactly when the guard holds. -/
theorem publicationRefusal_none_iff {tm : Timing} {j : Journal} {p : Publication} {r : Reading} :
    publicationRefusal tm j p r = none ↔ PublicationOk tm j p r := by
  simp only [publicationRefusal, PublicationOk]
  repeat' split
  all_goals simp_all

/-- A publication is accepted exactly when its guard holds, and then the
transition replaces the epoch and keeps the history. -/
theorem preparePublication_ok_iff {tm : Timing} {j : Journal} {p : Publication} {r : Reading}
    {tr : Transition} :
    preparePublication tm j p r = .ok tr ↔ PublicationOk tm j p r ∧ tr = ⟨j, j.advance p r⟩ := by
  simp only [preparePublication, ← publicationRefusal_none_iff]
  cases publicationRefusal tm j p r <;> simp [eq_comm]

/-- The guard of `prepareDeniedGap`. -/
def GapOk (tm : Timing) (j : Journal) (p : Publication) (remote : Option Mark) (r : Reading) :
    Prop :=
  p.wellFormed = true ∧ p.decision.standing ≠ .admitted ∧ j.standing ≠ .retired ∧
    remote = some j.mark ∧ j.generation < p.generation ∧
    (p.expectedGeneration = j.generation → p.expectedDecision = some j.decision) ∧
    r.admissible tm j.clockFloor = true

/-- The first reason a denied gap is refused, if any. -/
def gapRefusal (tm : Timing) (j : Journal) (p : Publication) (remote : Option Mark)
    (r : Reading) : Option Refusal :=
  if p.wellFormed = false then some .malformed
  else if p.decision.standing = .admitted then some .notADenial
  else if j.standing = .retired then some .retired
  else if remote ≠ some j.mark then some .staleRemote
  else if ¬ j.generation < p.generation then some .rollback
  else if ¬ (p.expectedGeneration = j.generation → p.expectedDecision = some j.decision) then
    some .conflictingPredecessor
  else if r.admissible tm j.clockFloor = false then some .clock
  else none

/-- Prepares the journal transition for a denial that jumps over generations
the issuer never saw, given the exact head it was made from. -/
def prepareDeniedGap (tm : Timing) (j : Journal) (p : Publication) (remote : Option Mark)
    (r : Reading) : Except Refusal Transition :=
  match gapRefusal tm j p remote r with
  | some why => .error why
  | none => .ok ⟨j, j.advance p r⟩

/-- No refusal reason applies exactly when the guard holds. -/
theorem gapRefusal_none_iff {tm : Timing} {j : Journal} {p : Publication} {remote : Option Mark}
    {r : Reading} : gapRefusal tm j p remote r = none ↔ GapOk tm j p remote r := by
  simp only [gapRefusal, GapOk]
  repeat' split
  all_goals simp_all
  intros
  omega

/-- A denied gap is accepted exactly when its guard holds, and then the
transition replaces the epoch and keeps the history. -/
theorem prepareDeniedGap_ok_iff {tm : Timing} {j : Journal} {p : Publication}
    {remote : Option Mark} {r : Reading} {tr : Transition} :
    prepareDeniedGap tm j p remote r = .ok tr ↔
      GapOk tm j p remote r ∧ tr = ⟨j, j.advance p r⟩ := by
  simp only [prepareDeniedGap, ← gapRefusal_none_iff]
  cases gapRefusal tm j p remote r <;> simp [eq_comm]

/-! ## Issuance -/

/-- The expiry a lease gets: the earliest of the requested expiry, the
reading plus the maximum lifetime, and the evidence's expiry. -/
def leaseExpiry (tm : Timing) (j : Journal) (requested : Nat) (r : Reading) : Nat :=
  min requested (min (r.observed + tm.maxLifetime) j.validUntil)

/-- The guard of `prepareIssue`. -/
def IssueOk (tm : Timing) (j : Journal) (head : Mark) (requested : Nat) (r : Reading) : Prop :=
  j.standing = .admitted ∧ head = j.mark ∧ r.admissible tm j.clockFloor = true ∧
    r.latest < j.validUntil ∧ r.latest < leaseExpiry tm j requested r

/-- The first reason an issuance is refused, if any. -/
def issueRefusal (tm : Timing) (j : Journal) (head : Mark) (requested : Nat) (r : Reading) :
    Option Refusal :=
  if j.standing ≠ .admitted then some .denied
  else if head ≠ j.mark then some .notHead
  else if r.admissible tm j.clockFloor = false then some .clock
  else if ¬ r.latest < j.validUntil then some .evidenceExpired
  else if ¬ r.latest < leaseExpiry tm j requested r then some .noLifetime
  else none

/-- The lease an issuance signs. -/
def leaseOf (tm : Timing) (j : Journal) (cohort : Nat) (purposes : List Purpose) (keyId : Nat)
    (requested : Nat) (r : Reading) : Lease :=
  { generation := j.generation, decision := j.decision, cohort := cohort, purposes := purposes,
    keyId := keyId, issuedAt := r.observed, notAfter := leaseExpiry tm j requested r,
    sequence := j.lastSequence + 1 }

/-- The journal after an issuance: the sequence is consumed, the lease's
expiry is counted, and the reading becomes the clock floor. -/
def Journal.issued (tm : Timing) (j : Journal) (requested : Nat) (r : Reading) : Journal :=
  { j with lastSequence := j.lastSequence + 1,
           largestExpiry := max j.largestExpiry (leaseExpiry tm j requested r),
           clockFloor := r.observed }

/-- Prepares an issuance: the unsigned lease and the journal transition that
must be durable before the lease is signed and returned. -/
def prepareIssue (tm : Timing) (j : Journal) (head : Mark) (cohort : Nat)
    (purposes : List Purpose) (keyId : Nat) (requested : Nat) (r : Reading) :
    Except Refusal (Lease × Transition) :=
  match issueRefusal tm j head requested r with
  | some why => .error why
  | none => .ok (leaseOf tm j cohort purposes keyId requested r, ⟨j, j.issued tm requested r⟩)

/-- No refusal reason applies exactly when the guard holds. -/
theorem issueRefusal_none_iff {tm : Timing} {j : Journal} {head : Mark} {requested : Nat}
    {r : Reading} : issueRefusal tm j head requested r = none ↔ IssueOk tm j head requested r := by
  simp only [issueRefusal, IssueOk]
  repeat' split
  all_goals simp_all
  intros
  omega

/-- An issuance is accepted exactly when its guard holds, and then it returns
the stated lease and transition. -/
theorem prepareIssue_ok_iff {tm : Timing} {j : Journal} {head : Mark} {cohort : Nat}
    {purposes : List Purpose} {keyId requested : Nat} {r : Reading} {out : Lease × Transition} :
    prepareIssue tm j head cohort purposes keyId requested r = .ok out ↔
      IssueOk tm j head requested r ∧
        out = (leaseOf tm j cohort purposes keyId requested r, ⟨j, j.issued tm requested r⟩) := by
  simp only [prepareIssue, ← issueRefusal_none_iff]
  cases issueRefusal tm j head requested r <;> simp [eq_comm]

/-! ## Installation -/

/-- Initializes the journal of a freshly qualified authority from its first
publication. `used` is the authority's reused-namespace flag: whether the
bucket or prefix has ever been served by an issuer or written by anything
else. A used namespace is refused: its history lives in a journal that must
be retained, and an empty journal would forget every lease and cutoff. -/
def install (tm : Timing) (used : Bool) (p : Publication) (r : Reading) :
    Except Refusal Journal :=
  if used then .error .usedNamespace
  else if p.wellFormed = false ∨ p.expectedGeneration ≠ 0 then .error .malformed
  else if r.admissible tm 0 = false then .error .clock
  else .ok ⟨p.generation, p.decision, p.validUntil, 0, 0, r.observed⟩

/-- Installs into the issuer's storage as it is. A journal that already
exists is the strongest evidence of use, so installation over one is refused
the same way. -/
def installInto (tm : Timing) (current : Option Journal) (used : Bool) (p : Publication)
    (r : Reading) : Except Refusal Journal :=
  install tm (used || current.isSome) p r

/-- Installation never replaces an existing journal. -/
theorem installInto_keeps_existing (tm : Timing) (j : Journal) (used : Bool) (p : Publication)
    (r : Reading) : installInto tm (some j) used p r = .error .usedNamespace := by
  simp [installInto, install]

/-- An empty journal is never installed for a used namespace. -/
theorem install_refuses_used (tm : Timing) (p : Publication) (r : Reading) :
    install tm true p r = .error .usedNamespace :=
  rfl

/-- A fresh installation starts at generation one with no issuance history. -/
theorem install_fresh {tm : Timing} {used : Bool} {p : Publication} {r : Reading} {j : Journal}
    (h : install tm used p r = .ok j) :
    used = false ∧ j.generation = 1 ∧ j.lastSequence = 0 ∧ j.largestExpiry = 0 := by
  simp only [install] at h
  repeat' split at h
  all_goals simp_all [Publication.wellFormed]
  subst h
  simp_all

/-! ## Commands -/

/-- One request to the issuer. -/
inductive Command where
  /-- Apply the exact successor of the head. -/
  | publish (p : Publication) (r : Reading)
  /-- Apply a denial that jumps generations. -/
  | denyGap (p : Publication) (remote : Option Mark) (r : Reading)
  /-- Issue a lease under the named head. -/
  | issue (head : Mark) (cohort : Nat) (purposes : List Purpose) (keyId : Nat) (requested : Nat)
      (r : Reading)
  deriving DecidableEq, Repr

/-- What an accepted command produces. -/
structure Outcome where
  /-- The journal compare-and-swap. -/
  transition : Transition
  /-- The lease to sign once the transition is durable, for an issuance. -/
  lease : Option Lease
  deriving DecidableEq, Repr

/-- Decides a command against a journal. -/
def Journal.run (tm : Timing) (j : Journal) : Command → Except Refusal Outcome
  | .publish p r => (preparePublication tm j p r).map fun tr => ⟨tr, none⟩
  | .denyGap p remote r => (prepareDeniedGap tm j p remote r).map fun tr => ⟨tr, none⟩
  | .issue head cohort purposes keyId requested r =>
    (prepareIssue tm j head cohort purposes keyId requested r).map fun out =>
      ⟨out.2, some out.1⟩

/-- What an accepted command is: the guard that held and the outcome. -/
theorem run_cases {tm : Timing} {j : Journal} {c : Command} {out : Outcome}
    (h : j.run tm c = .ok out) :
    (∃ p r, c = .publish p r ∧ PublicationOk tm j p r ∧ out = ⟨⟨j, j.advance p r⟩, none⟩) ∨
    (∃ p remote r, c = .denyGap p remote r ∧ GapOk tm j p remote r ∧
      out = ⟨⟨j, j.advance p r⟩, none⟩) ∨
    (∃ head cohort purposes keyId requested r,
      c = .issue head cohort purposes keyId requested r ∧ IssueOk tm j head requested r ∧
      out = ⟨⟨j, j.issued tm requested r⟩, some (leaseOf tm j cohort purposes keyId requested r)⟩) := by
  cases c with
  | publish p r =>
    simp only [Journal.run] at h
    cases prepared : preparePublication tm j p r with
    | error why => simp [prepared, Except.map] at h
    | ok tr =>
      have ⟨ok, shape⟩ := preparePublication_ok_iff.mp prepared
      simp only [prepared, Except.map, Except.ok.injEq] at h
      exact .inl ⟨p, r, rfl, ok, by rw [← h, shape]⟩
  | denyGap p remote r =>
    simp only [Journal.run] at h
    cases prepared : prepareDeniedGap tm j p remote r with
    | error why => simp [prepared, Except.map] at h
    | ok tr =>
      have ⟨ok, shape⟩ := prepareDeniedGap_ok_iff.mp prepared
      simp only [prepared, Except.map, Except.ok.injEq] at h
      exact .inr (.inl ⟨p, remote, r, rfl, ok, by rw [← h, shape]⟩)
  | issue head cohort purposes keyId requested r =>
    simp only [Journal.run] at h
    cases prepared : prepareIssue tm j head cohort purposes keyId requested r with
    | error why => simp [prepared, Except.map] at h
    | ok both =>
      have ⟨ok, shape⟩ := prepareIssue_ok_iff.mp prepared
      simp only [prepared, Except.map, Except.ok.injEq] at h
      exact .inr (.inr ⟨head, cohort, purposes, keyId, requested, r, rfl, ok, by rw [← h, shape]⟩)

/-! ## What every transition keeps -/

/-- Every transition expects exactly the journal it was prepared from. -/
theorem run_expected {tm : Timing} {j : Journal} {c : Command} {out : Outcome}
    (h : j.run tm c = .ok out) : out.transition.expected = j := by
  rcases run_cases h with ⟨_, _, _, _, rfl⟩ | ⟨_, _, _, _, _, rfl⟩ | ⟨_, _, _, _, _, _, _, _, rfl⟩ <;>
    rfl

/-- No transition lowers the generation, the sequence, the largest expiry, or
the clock floor. A new lease that expires sooner than an older one never
shrinks the cutoff, and no epoch change resets the sequence. -/
theorem run_monotone {tm : Timing} {j : Journal} {c : Command} {out : Outcome}
    (h : j.run tm c = .ok out) :
    j.generation ≤ out.transition.next.generation ∧
      j.lastSequence ≤ out.transition.next.lastSequence ∧
      j.largestExpiry ≤ out.transition.next.largestExpiry ∧
      j.clockFloor ≤ out.transition.next.clockFloor := by
  rcases run_cases h with ⟨p, r, _, ok, rfl⟩ | ⟨p, remote, r, _, ok, rfl⟩ |
    ⟨_, _, _, _, requested, r, _, ok, rfl⟩
  · have ⟨shaped, _, ⟨predecessor, _⟩, clock, _⟩ := ok
    have ⟨floor, _, _⟩ := Reading.admissible_iff.mp clock
    simp only [Publication.wellFormed, Bool.and_eq_true, decide_eq_true_eq] at shaped
    simp only [Journal.advance]
    omega
  · have ⟨_, _, _, _, above, _, clock⟩ := ok
    have ⟨floor, _, _⟩ := Reading.admissible_iff.mp clock
    simp only [Journal.advance]
    omega
  · have ⟨_, _, clock, _, _⟩ := ok
    have ⟨floor, _, _⟩ := Reading.admissible_iff.mp clock
    simp only [Journal.issued]
    omega

/-- A publication or a denial changes neither the sequence nor the largest
expiry: the cutoff recorded at a denial stays as it is until a lease is
issued again. -/
theorem control_keeps_history (tm : Timing) (j : Journal) (p : Publication) (r : Reading) :
    (j.advance p r).lastSequence = j.lastSequence ∧
      (j.advance p r).largestExpiry = j.largestExpiry ∧
      cutoff tm (j.advance p r) = cutoff tm j :=
  ⟨rfl, rfl, rfl⟩

/-- An issued lease names the journal's epoch, carries the next sequence
number, expires no later than the maximum lifetime after the reading and no
later than the evidence, is counted in the journal's largest expiry, and has
not expired at the reading. -/
theorem issue_spec {tm : Timing} {j : Journal} {head : Mark} {requested : Nat} {r : Reading}
    (ok : IssueOk tm j head requested r) (cohort : Nat) (purposes : List Purpose) (keyId : Nat) :
    let lease := leaseOf tm j cohort purposes keyId requested r
    lease.generation = j.generation ∧ lease.decision = j.decision ∧
      lease.sequence = j.lastSequence + 1 ∧
      lease.notAfter ≤ r.observed + tm.maxLifetime ∧ lease.notAfter ≤ j.validUntil ∧
      lease.notAfter ≤ (j.issued tm requested r).largestExpiry ∧ r.latest < lease.notAfter := by
  have ⟨_, _, _, _, live⟩ := ok
  refine ⟨rfl, rfl, rfl, ?_, ?_, ?_, live⟩ <;>
    simp only [leaseOf, Journal.issued, leaseExpiry] <;> omega

/-- Nothing is issued unless the journal is admitted and the caller named its
exact head. -/
theorem issue_needs_admitted {tm : Timing} {j : Journal} {head : Mark} {cohort : Nat}
    {purposes : List Purpose} {keyId requested : Nat} {r : Reading} {out : Lease × Transition}
    (h : prepareIssue tm j head cohort purposes keyId requested r = .ok out) :
    j.standing = .admitted ∧ head = j.mark :=
  have ⟨ok, _⟩ := prepareIssue_ok_iff.mp h
  ⟨ok.1, ok.2.1⟩

/-- A blocked or retired journal issues nothing: denial stops issuance at
once. -/
theorem denied_refuses_issue {tm : Timing} {j : Journal} (denied : j.standing ≠ .admitted)
    (head : Mark) (cohort : Nat) (purposes : List Purpose) (keyId requested : Nat) (r : Reading) :
    prepareIssue tm j head cohort purposes keyId requested r = .error .denied := by
  simp [prepareIssue, issueRefusal, denied]

/-- An admission is accepted only from a blocked journal, and only when the
earliest the true instant can be has reached the cutoff. -/
theorem readmit_needs_denial_and_cutoff {tm : Timing} {j : Journal} {p : Publication}
    {r : Reading} {tr : Transition} (h : preparePublication tm j p r = .ok tr)
    (admitted : p.decision.standing = .admitted) :
    j.standing = .blocked ∧ cutoff tm j ≤ r.earliest := by
  have ⟨⟨_, _, _, _, gate⟩, _⟩ := preparePublication_ok_iff.mp h
  have ⟨blocked, reached, _⟩ := gate admitted
  exact ⟨blocked, by simpa [cutoffReached] using reached⟩

/-- Retirement is terminal: a retired journal accepts no command. -/
theorem retired_terminal {tm : Timing} {j : Journal} (retired : j.standing = .retired)
    (c : Command) : ∀ out, j.run tm c ≠ .ok out := by
  intro out h
  rcases run_cases h with ⟨_, _, _, ok, _⟩ | ⟨_, _, _, _, ok, _⟩ | ⟨_, _, _, _, _, _, _, ok, _⟩
  · exact ok.2.1 retired
  · exact ok.2.2.1 retired
  · rw [ok.1] at retired
    cases retired

/-! ## Exits -/

/-- The publication that extends a journal's head by one decision. -/
def Journal.successor (j : Journal) (decision : Decision) (validUntil : Nat) : Publication :=
  { generation := j.generation + 1, decision := decision, expectedGeneration := j.generation,
    expectedDecision := some j.decision, validUntil := validUntil, claims := [] }

/-- The successor of an installed journal is well formed. -/
theorem successor_wellFormed {j : Journal} (installed : 0 < j.generation) (decision : Decision)
    (validUntil : Nat) : (j.successor decision validUntil).wellFormed = true := by
  have : j.generation ≠ 0 := Nat.pos_iff_ne_zero.mp installed
  simp [Journal.successor, Publication.wellFormed, this]

/-- Unless it is retired, a journal accepts a denial at any admissible
reading: an authority can always be blocked or retired, at once. -/
theorem can_deny {tm : Timing} {j : Journal} (installed : 0 < j.generation)
    (open_ : j.standing ≠ .retired) {r : Reading} (clock : r.admissible tm j.clockFloor = true)
    {decision : Decision} (denial : decision.standing ≠ .admitted) (validUntil : Nat) :
    preparePublication tm j (j.successor decision validUntil) r =
      .ok ⟨j, j.advance (j.successor decision validUntil) r⟩ :=
  preparePublication_ok_iff.mpr
    ⟨⟨successor_wellFormed installed _ _, open_, ⟨rfl, rfl⟩, clock,
      fun admitted => absurd admitted denial⟩, rfl⟩

/-- Unless it is retired, a journal can always be retired. -/
theorem can_retire {tm : Timing} {j : Journal} (installed : 0 < j.generation)
    (open_ : j.standing ≠ .retired) {r : Reading} (clock : r.admissible tm j.clockFloor = true)
    (digest : Nat) :
    preparePublication tm j (j.successor ⟨.retired, digest⟩ 0) r =
      .ok ⟨j, j.advance (j.successor ⟨.retired, digest⟩ 0) r⟩ :=
  can_deny installed open_ clock (by simp) 0

/-- A blocked journal accepts an admission once the cutoff is reached, given
evidence that has not expired. -/
theorem can_readmit {tm : Timing} {j : Journal} (installed : 0 < j.generation)
    (blocked : j.standing = .blocked) {r : Reading} (clock : r.admissible tm j.clockFloor = true)
    (reached : cutoff tm j ≤ r.earliest) (digest : Nat) {validUntil : Nat}
    (live : r.latest < validUntil) :
    preparePublication tm j (j.successor ⟨.admitted, digest⟩ validUntil) r =
      .ok ⟨j, j.advance (j.successor ⟨.admitted, digest⟩ validUntil) r⟩ :=
  preparePublication_ok_iff.mpr
    ⟨⟨successor_wellFormed installed _ _, by simp [blocked], ⟨rfl, rfl⟩, clock,
      fun _ => ⟨blocked, by simpa [cutoffReached] using reached, live⟩⟩, rfl⟩

/-- An admitted journal whose evidence has not expired issues a lease at any
admissible reading, for any requested expiry later than the reading. -/
theorem can_issue {tm : Timing} (valid : tm.Valid) {j : Journal} (admitted : j.standing = .admitted)
    {r : Reading} (clock : r.admissible tm j.clockFloor = true) (live : r.latest < j.validUntil)
    {requested : Nat} (later : r.latest < requested) (cohort : Nat) (purposes : List Purpose)
    (keyId : Nat) :
    prepareIssue tm j j.mark cohort purposes keyId requested r =
      .ok (leaseOf tm j cohort purposes keyId requested r, ⟨j, j.issued tm requested r⟩) := by
  refine prepareIssue_ok_iff.mpr ⟨⟨admitted, rfl, clock, live, ?_⟩, rfl⟩
  have ⟨_, within, _⟩ := Reading.admissible_iff.mp clock
  have := valid.lifetime
  simp only [leaseExpiry, Reading.latest] at *
  omega

/-! ## Guard backing -/

/-- What backs each guard: every guard reads the journal, and the adapter
replaces the journal only if it still equals the expected one. -/
def guards : List Hub.Sql.GuardDecl :=
  [ { transition := "publish", guard := "the predecessor is the journal's head",
      backing := .compareAndSwap, row := "issuer journal (whole row)" },
    { transition := "publish", guard := "an admission follows a denial and the cutoff",
      backing := .compareAndSwap, row := "issuer journal (whole row)" },
    { transition := "denyGap", guard := "the named head is the journal's head",
      backing := .compareAndSwap, row := "issuer journal (whole row)" },
    { transition := "issue", guard := "the journal is admitted at the named head",
      backing := .compareAndSwap, row := "issuer journal (whole row)" },
    { transition := "issue", guard := "the sequence is the next unused one",
      backing := .compareAndSwap, row := "issuer journal (whole row)" },
    { transition := "publish, denyGap, issue", guard := "the journal is not retired",
      backing := .compareAndSwap, row := "issuer journal (whole row)" },
    { transition := "install", guard := "no journal exists for the authority",
      backing := .uniqueKey, row := "issuer journal (singleton)" } ]

/-- Every guard is backed. -/
theorem guards_backed : Hub.Sql.allBacked guards = true := by
  decide

end Issuer

end Hub.Authority
