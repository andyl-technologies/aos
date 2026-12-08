import Hub.Clock
import Hub.Sql.Guard
import Hub.Store

/-!
# The direct-upload session row

A direct upload lets a client send bytes straight to object storage. The Hub
never proxies the bytes, so it needs one authoritative record of what was
admitted and how it ended. That record is one row of `direct_upload_sessions`
in the SQL database, and this module is the row's state machine: the phases,
the compare-and-swap that every transition performs, and the accounting that
travels with the row.

```text
                freeze         stageVerified            permit
 admitted ---------------> admitted ------> staged_verified ------> promoting
  (frozen = false)       (frozen = true)          |                  |     |
     |                        |                   |           commit |     | rollback
     | abort / reapClaim      |                   |                  v     v
     +------------------------+-------------------+            committed  abort_pending
                              v                                              |    ^
                        abort_pending --markUnknown--> abort_unknown         |    |
                              |                              |               |    |
                              +---------- abortSettled ------+---------------+    |
                              v                                                   |
                           aborted <----------------------------------------------+
```

## Design decisions

**Every transition is a compare-and-swap on `resource_version`, and every
transition advances it.** The transaction's `UPDATE` names the version its
author read and adds one. Two actors that read the same row therefore cannot
both change it (`one_winner`), and an actor holding any older reading is
refused (`stale_refused`). This includes the steps that leave `state`
unchanged: freezing the Complete request is a transition and advances the
version. A step that changed what the row authorizes without advancing the
version would let a decision made on the older reading still succeed
(`Current.abort_after_permit`).

**`promoting` is a latch.** The step that issues the promotion permission
(`permit`) retains the destination baseline, records the permission's
deadline, and moves the row to `promoting`, all in the one statement that
advances the version. From `promoting` the row has exactly two exits
(`promoting_exits`): `commit`, when the final key's guard has recorded this
session's promotion as stored, and `rollback`, when the guard has recorded it
as not performed. A client abort and the expiry reaper are both refused
(`permit_fences_abort`). The evidence each exit needs lives in the guard and
is specified in `Hub.Upload.Complete`; this module fixes which exits exist.
The deadline is not an exit: it tells a recovery actor when to go and settle
the guard, and nothing becomes allowed because it passed.

**Expiry starts an abort; it never finishes one.** The reaper's claim moves
an expired `admitted` or `staged_verified` row to `abort_pending` and
releases nothing. Quota and the ticket or slot are released by
`abortSettled`, which needs evidence that the provider cleanup is settled and
the final-key reservation released. A row in `abort_unknown` leaves only by
`abortSettled` (`unknown_needs_settlement`): a slot whose provider outcome is
unknown is never released by the passage of time.

**Which transitions re-assert the pinned authority.** The row pins the
placement, binding, binding write revision, and the actor's incarnation it
was admitted under, modelled as one number `pins`. `freeze`, `stageVerified`,
and `permit` carry the current value and are refused when it differs: they
are the steps that extend what the session may do. `commit`, `rollback`, and
the abort family do not compare it. A promotion permission is the point of no
return: once it is issued the final key may already hold the new bytes, and a
row that could then neither commit nor roll back would be stuck with them.
The abort family must stay available precisely when authority was withdrawn.

**Accounting travels with the row.** The quota reservation and the cache
write ticket or OCI upload slot are columns of rows written in the same
transaction as the session row. `Row.wf` ties them to the phase: reserved and
held while the session is live, committed exactly when it committed, released
exactly when it aborted. Because a terminal row admits no transition
(`terminal_final`), the quota is settled exactly once (`quota_settles_once`).

## What backs each guard

Every guard of every transition is a predicate on the session row in the
`WHERE` clause of the `UPDATE` that changes it, with one affected row
required. The pinned-authority comparison reads other tables; it is backed by
the per-scope guard row that every binding or placement change advances
(`guards`, `guards_backed`).

## The current implementation

`Current` is the row machine as the code has it today, kept for the
counterexamples: retaining the baseline (the step that issues the promotion
permission) leaves both the state and the version unchanged, a client abort
is accepted from `staged_verified` whether or not a permission is out, and
the expiry reaper terminalizes any non-terminal row.

## Theorems

* `Timing.standard_valid`: the deployed constants satisfy the timing requirements.
* `grantExpiry_le_admission`, `grantExpiry_le_lifetime`: a part capability ends
  no later than the admission and no later than its lifetime.
* `grant_dead_at_reap`: when the reaper's clock says a session is due, the
  provider's clock already refuses every capability issued for it.
* `firstFailure_ok`: the decision accepts exactly when every condition holds.
* `Row.check_iff`: the executable check accepts exactly the allowed transitions.
* `Row.can_expected`, `stale_refused`: an accepted transition named the row's
  current version; any other is refused.
* `Row.after_bumps`: every accepted transition advances the version by one.
* `one_winner`: of two transitions prepared against the same version, the second is refused.
* `Row.can_live`, `terminal_final`: only a live row accepts a transition; a
  committed or aborted row accepts no transition.
* `Row.after_declared`, `Row.after_pins`, `Row.after_expiresAt`: no transition
  changes the admitted bytes, the pinned authority, or the expiry.
* `promoting_exits`: from `promoting` only `commit` and `rollback` are accepted.
* `permit_fences_abort`: after the permission is issued, no abort and no reap is
  accepted, whatever version it names.
* `unknown_needs_settlement`: from `abort_unknown` only `abortSettled` is accepted.
* `reap_needs_grace`: the reaper's claim is accepted only at or after expiry plus the grace.
* `Row.winding_after`, `Row.abortSide_after`, `Row.frozen_after`: winding down,
  the abort side, and a frozen request are never left.
* `Row.after_aborted`, `Row.after_promoting`, `Row.after_pastVerify`,
  `Row.after_final`, `Row.after_landed`: which transition produced a phase or a
  receipt.
* `Row.wf_admit`, `Row.wf_after`: the accounting stays tied to the phase.
* `Row.wf_committed`, `Row.wf_aborted`, `Row.wf_live`: what the accounting is in each kind of phase.
* `quota_settles_once`: the quota leaves `reserved` in the step that makes the
  row terminal, and never changes again.
* `Reach.terminal_fixed`, `commit_excludes_abort`: a terminal row never changes,
  so no row is ever both committed and aborted.
* `guards_backed`: every guard is backed.
* `Current.abort_after_permit`: today, an abort prepared before the permission
  was issued is accepted after it.
* `Current.reap_releases_unknown`: today, the reaper terminalizes an
  `abort_unknown` row and releases its slot.
* `Current.reap_after_permit`: today, the reaper terminalizes a row whose
  promotion permission is out.
-/

namespace Hub.Upload

open Hub.Store (Body)

/-! ## Timing -/

/-- The durations the direct-upload protocol depends on, in seconds. -/
structure Timing where
  /-- The longest a part-upload capability lasts. -/
  grantLifetime : Nat
  /-- The assumed bound on disagreement between two actors' clocks. -/
  skew : Nat
  /-- How long after `expires_at` the reaper waits before it claims a
  session, on its own clock. -/
  reapGrace : Nat
  /-- How long a promotion permission lasts. -/
  permitLifetime : Nat
  /-- The largest backward step of its own clock a journal absorbs by
  clamping to the persisted floor. -/
  clockClamp : Nat
  /-- The longest a signed journal request stays acceptable after it was
  issued. -/
  transport : Nat
  /-- How long after `expires_at` an unsettled journal waits before its
  cleanup alarm first asks whether it may be deleted. -/
  abandonedGrace : Nat
  /-- How long after settlement a journal is kept to answer replays. -/
  replayGrace : Nat
  /-- How long a cleanup alarm waits before asking again when deletion is not
  yet admissible. -/
  retryDelay : Nat
  /-- How long the final key's guard keeps a released receipt
  (`Hub.Effect.Timing.callLag`). -/
  receiptLag : Nat
  deriving DecidableEq, Repr

/-- What the durations must satisfy. -/
structure Timing.Valid (tm : Timing) : Prop where
  /-- A capability lasts some positive time. -/
  grant_pos : 0 < tm.grantLifetime
  /-- The reaper's grace exceeds the clock skew, so a capability that ends at
  the admission's expiry is refused by the provider before the reaper acts. -/
  grantBeforeReap : tm.skew < tm.reapGrace
  /-- A journal clamps no more than the assumed skew. -/
  clampWithinSkew : tm.clockClamp ≤ tm.skew
  /-- A promotion permission, plus skew, ends before the guard may retire the
  receipt that answers it. -/
  permitOutlived : tm.permitLifetime + tm.skew < tm.receiptLag
  /-- A cleanup alarm that asks again waits some positive time. -/
  retry_pos : 0 < tm.retryDelay

/-- The deployed constants: 300 second capabilities, 5 seconds of skew, a
300 second reaper grace, 30 second permissions and transport, a 5 second
clock clamp, 24 hour journal retention, an hourly cleanup re-check, and the
guard's 900 second receipt wait. -/
def Timing.standard : Timing :=
  { grantLifetime := 300, skew := 5, reapGrace := 300, permitLifetime := 30, clockClamp := 5,
    transport := 30, abandonedGrace := 86400, replayGrace := 86400, retryDelay := 3600,
    receiptLag := 900 }

/-- The deployed constants are valid. -/
theorem Timing.standard_valid : Timing.standard.Valid :=
  ⟨by decide, by decide, by decide, by decide, by decide⟩

/-- When a part capability issued at `issued` ends: at the admission's
expiry or after its lifetime, whichever is first. -/
def grantExpiry (tm : Timing) (issued admissionExpires : Nat) : Nat :=
  min admissionExpires (issued + tm.grantLifetime)

/-- A capability never outlasts the admission. -/
theorem grantExpiry_le_admission (tm : Timing) (issued admissionExpires : Nat) :
    grantExpiry tm issued admissionExpires ≤ admissionExpires :=
  Nat.min_le_left _ _

/-- A capability never outlasts its lifetime. -/
theorem grantExpiry_le_lifetime (tm : Timing) (issued admissionExpires : Nat) :
    grantExpiry tm issued admissionExpires ≤ issued + tm.grantLifetime :=
  Nat.min_le_right _ _

/-- When the reaper finds a session due on its own clock, the provider, whose
clock is within the skew bound of the reaper's, already refuses every
capability issued for that session. -/
theorem grant_dead_at_reap {tm : Timing} (valid : tm.Valid) {issued admissionExpires : Nat}
    {reaper provider : Nat} (agree : Hub.Clock.Agree ⟨tm.skew⟩ reaper provider)
    (due : admissionExpires + tm.reapGrace ≤ reaper) :
    grantExpiry tm issued admissionExpires < provider := by
  have bound := grantExpiry_le_admission tm issued admissionExpires
  have grace := valid.grantBeforeReap
  have near : reaper ≤ provider + tm.skew := agree.1
  omega

/-! ## The row -/

/-- The `state` column, plus the `promoting` latch. -/
inductive Phase where
  /-- Admitted; parts may be uploaded, and the Complete request may be
  frozen. -/
  | admitted
  /-- The closed staging object was verified against the admitted digest and
  length. -/
  | stagedVerified
  /-- A promotion permission is out: the final key may hold the new bytes. -/
  | promoting
  /-- The final key holds the admitted bytes. Terminal. -/
  | committed
  /-- An abort is in progress; provider cleanup is owed. -/
  | abortPending
  /-- An abort is in progress and a cleanup request's outcome is unknown. -/
  | abortUnknown
  /-- Aborted. Terminal. -/
  | aborted
  deriving DecidableEq, Repr

/-- Whether a phase is terminal. -/
def Phase.terminal : Phase → Bool
  | .committed | .aborted => true
  | _ => false

/-- Whether an abort is in progress. -/
def Phase.aborting : Phase → Bool
  | .abortPending | .abortUnknown => true
  | _ => false

/-- Whether the session is aborting or aborted. -/
def Phase.abortSide : Phase → Bool
  | .abortPending | .abortUnknown | .aborted => true
  | _ => false

/-- Whether the session is winding down: aborting, aborted, or committed.
Staging cleanup happens only in these phases. -/
def Phase.winding : Phase → Bool
  | .admitted | .stagedVerified | .promoting => false
  | _ => true

/-- Whether the staging object has been verified for this phase: the phases
from `staged_verified` to `committed`. -/
def Phase.pastVerify : Phase → Bool
  | .stagedVerified | .promoting | .committed => true
  | _ => false

/-- The state of the quota reservation the session holds. -/
inductive Quota where
  /-- Reserved against the organization's usage. -/
  | reserved
  /-- Counted as used: the object exists. -/
  | committed
  /-- Returned. -/
  | released
  deriving DecidableEq, Repr

/-- One session row together with the accounting columns its transactions
write. -/
structure Row where
  /-- `state`. -/
  phase : Phase
  /-- `resource_version`. -/
  version : Nat
  /-- The pinned placement, binding, write revision, and actor incarnation,
  as one value. -/
  pins : Nat
  /-- The admitted digest and length. -/
  declared : Body
  /-- `expires_at`, on the clock of the process that admitted the session. -/
  expiresAt : Nat
  /-- Whether the Complete request is frozen
  (`direct_upload_completion_intents`). -/
  frozen : Bool
  /-- The deadline of the promotion permission, once issued. -/
  promoteBy : Option Nat
  /-- The completion receipt: the final key's incarnation and upload version
  that this session's promotion produced. -/
  final : Option (Nat × Nat)
  /-- The quota reservation. -/
  quota : Quota
  /-- Whether the cache write ticket or OCI upload slot is still occupied. -/
  slot : Bool
  deriving DecidableEq, Repr

/-- The row an admission inserts. -/
def Row.admit (declared : Body) (pins expiresAt : Nat) : Row :=
  { phase := .admitted, version := 1, pins, declared, expiresAt, frozen := false,
    promoteBy := none, final := none, quota := .reserved, slot := true }

/-- One transition of the row. `expected` is the version the author read;
`current` is the live value of the pinned authority; `now` is the author's
own clock. -/
inductive Op where
  /-- Freeze the Complete request. -/
  | freeze (expected current now : Nat)
  /-- Record that the closed staging object was verified. -/
  | stageVerified (expected current now : Nat)
  /-- Retain the destination baseline and issue the promotion permission. -/
  | permit (expected current now : Nat)
  /-- Record the promotion as committed, with the guard's receipt. -/
  | commit (expected incarnation upload : Nat)
  /-- Give up a promotion the guard recorded as not performed. -/
  | rollback (expected : Nat)
  /-- A client abort. -/
  | abort (expected : Nat)
  /-- The expiry reaper's claim. -/
  | reapClaim (expected now : Nat)
  /-- Record that a cleanup request's outcome is unknown. -/
  | markUnknown (expected : Nat)
  /-- Finish an abort whose cleanup is settled. -/
  | abortSettled (expected : Nat)
  deriving DecidableEq, Repr

/-- The version a transition names. -/
def Op.expected : Op → Nat
  | .freeze expected _ _ | .stageVerified expected _ _ | .permit expected _ _
  | .commit expected _ _ | .rollback expected | .abort expected | .reapClaim expected _
  | .markUnknown expected | .abortSettled expected => expected

/-- Whether a transition is an abort or a reap. -/
def Op.aborts : Op → Bool
  | .abort _ | .reapClaim _ _ => true
  | _ => false

/-- Whether the row accepts a transition. The version comparison is first in
every case. -/
def Row.Can (tm : Timing) (r : Row) : Op → Prop
  | .freeze expected current now =>
    expected = r.version ∧ r.phase = .admitted ∧ r.frozen = false ∧ current = r.pins ∧
      now < r.expiresAt
  | .stageVerified expected current now =>
    expected = r.version ∧ r.phase = .admitted ∧ r.frozen = true ∧ current = r.pins ∧
      now < r.expiresAt
  | .permit expected current now =>
    expected = r.version ∧ r.phase = .stagedVerified ∧ current = r.pins ∧ now < r.expiresAt
  | .commit expected _ _ => expected = r.version ∧ r.phase = .promoting
  | .rollback expected => expected = r.version ∧ r.phase = .promoting
  | .abort expected =>
    expected = r.version ∧ (r.phase = .admitted ∨ r.phase = .stagedVerified)
  | .reapClaim expected now =>
    expected = r.version ∧ (r.phase = .admitted ∨ r.phase = .stagedVerified) ∧
      r.expiresAt + tm.reapGrace ≤ now
  | .markUnknown expected => expected = r.version ∧ r.phase = .abortPending
  | .abortSettled expected =>
    expected = r.version ∧ (r.phase = .abortPending ∨ r.phase = .abortUnknown)

/-- The row after a transition. Every case advances the version. -/
def Row.after (tm : Timing) (r : Row) : Op → Row
  | .freeze _ _ _ => { r with frozen := true, version := r.version + 1 }
  | .stageVerified _ _ _ => { r with phase := .stagedVerified, version := r.version + 1 }
  | .permit _ _ now =>
    { r with phase := .promoting, promoteBy := some (now + tm.permitLifetime),
             version := r.version + 1 }
  | .commit _ incarnation upload =>
    { r with phase := .committed, final := some (incarnation, upload), quota := .committed,
             slot := false, version := r.version + 1 }
  | .rollback _ => { r with phase := .abortPending, version := r.version + 1 }
  | .abort _ => { r with phase := .abortPending, version := r.version + 1 }
  | .reapClaim _ _ => { r with phase := .abortPending, version := r.version + 1 }
  | .markUnknown _ => { r with phase := .abortUnknown, version := r.version + 1 }
  | .abortSettled _ =>
    { r with phase := .aborted, quota := .released, slot := false, version := r.version + 1 }

/-! ## The executable check -/

/-- Why a transition is refused. -/
inductive Refusal where
  /-- The row's version is not the one the author read. -/
  | staleVersion
  /-- The row is committed or aborted. -/
  | terminal
  /-- A promotion permission is out; only commit or rollback may follow. -/
  | promotionInFlight
  /-- The transition does not apply in the row's phase. -/
  | wrongPhase
  /-- The Complete request is already frozen. -/
  | alreadyFrozen
  /-- The Complete request is not frozen. -/
  | notFrozen
  /-- The pinned placement, binding, write revision, or actor incarnation is
  no longer current. -/
  | pinsChanged
  /-- The admission has expired on the author's clock. -/
  | expired
  /-- The reaper's grace has not passed on its clock. -/
  | notDue
  deriving DecidableEq, Repr

/-- The first condition that fails, in order, or success. -/
def firstFailure {ε : Type} : List (Bool × ε) → Except ε Unit
  | [] => .ok ()
  | (holds, why) :: rest => if holds then firstFailure rest else .error why

/-- The decision accepts exactly when every condition holds. -/
theorem firstFailure_ok {ε : Type} (conditions : List (Bool × ε)) :
    firstFailure conditions = .ok () ↔ ∀ c ∈ conditions, c.1 = true := by
  induction conditions with
  | nil => simp [firstFailure]
  | cons c rest ih =>
    obtain ⟨holds, why⟩ := c
    cases holds <;> simp [firstFailure, ih]

/-- The reason a transition is refused for the row's phase alone. -/
def Row.phaseRefusal (r : Row) : Refusal :=
  match r.phase with
  | .committed | .aborted => .terminal
  | .promoting => .promotionInFlight
  | _ => .wrongPhase

/-- The conditions of a transition with the reason each one fails, in the
order they are reported. -/
def Row.conditions (tm : Timing) (r : Row) : Op → List (Bool × Refusal)
  | .freeze expected current now =>
    [(decide (expected = r.version), .staleVersion),
     (decide (r.phase = .admitted), r.phaseRefusal),
     (decide (r.frozen = false), .alreadyFrozen),
     (decide (current = r.pins), .pinsChanged),
     (decide (now < r.expiresAt), .expired)]
  | .stageVerified expected current now =>
    [(decide (expected = r.version), .staleVersion),
     (decide (r.phase = .admitted), r.phaseRefusal),
     (decide (r.frozen = true), .notFrozen),
     (decide (current = r.pins), .pinsChanged),
     (decide (now < r.expiresAt), .expired)]
  | .permit expected current now =>
    [(decide (expected = r.version), .staleVersion),
     (decide (r.phase = .stagedVerified), r.phaseRefusal),
     (decide (current = r.pins), .pinsChanged),
     (decide (now < r.expiresAt), .expired)]
  | .commit expected _ _ =>
    [(decide (expected = r.version), .staleVersion),
     (decide (r.phase = .promoting), r.phaseRefusal)]
  | .rollback expected =>
    [(decide (expected = r.version), .staleVersion),
     (decide (r.phase = .promoting), r.phaseRefusal)]
  | .abort expected =>
    [(decide (expected = r.version), .staleVersion),
     (decide (r.phase = .admitted ∨ r.phase = .stagedVerified), r.phaseRefusal)]
  | .reapClaim expected now =>
    [(decide (expected = r.version), .staleVersion),
     (decide (r.phase = .admitted ∨ r.phase = .stagedVerified), r.phaseRefusal),
     (decide (r.expiresAt + tm.reapGrace ≤ now), .notDue)]
  | .markUnknown expected =>
    [(decide (expected = r.version), .staleVersion),
     (decide (r.phase = .abortPending), r.phaseRefusal)]
  | .abortSettled expected =>
    [(decide (expected = r.version), .staleVersion),
     (decide (r.phase = .abortPending ∨ r.phase = .abortUnknown), r.phaseRefusal)]

/-- Decides `Row.Can`, with the reason for a refusal. -/
def Row.check (tm : Timing) (r : Row) (op : Op) : Except Refusal Unit :=
  firstFailure (r.conditions tm op)

/-- The check accepts exactly the allowed transitions. -/
theorem Row.check_iff (tm : Timing) (r : Row) (op : Op) :
    r.check tm op = .ok () ↔ r.Can tm op := by
  cases op <;> simp [Row.check, firstFailure_ok, Row.conditions, Row.Can]

/-- One checked transition: the row after it, or the reason it is refused. -/
def Row.step (tm : Timing) (r : Row) (op : Op) : Except Refusal Row :=
  match r.check tm op with
  | .ok () => .ok (r.after tm op)
  | .error why => .error why

/-- Applies transitions in order. A refused transition changes nothing and
the replay continues, so the result lists a verdict for every transition. -/
def Row.replay (tm : Timing) (r : Row) : List Op → List (Except Refusal Unit) × Row
  | [] => ([], r)
  | op :: rest =>
    match r.check tm op with
    | .ok () =>
      let (verdicts, last) := (r.after tm op).replay tm rest
      (.ok () :: verdicts, last)
    | .error why =>
      let (verdicts, last) := r.replay tm rest
      (.error why :: verdicts, last)

/-! ## Compare-and-swap -/

variable {tm : Timing} {r : Row}

/-- An accepted transition named the row's current version. -/
theorem Row.can_expected {op : Op} (can : r.Can tm op) : op.expected = r.version := by
  cases op <;> exact can.1

/-- A transition that names any other version is refused. -/
theorem stale_refused {op : Op} (stale : op.expected ≠ r.version) : ¬r.Can tm op :=
  fun can => stale (Row.can_expected can)

/-- Every accepted transition advances the version by one, whether or not it
changes the phase. -/
theorem Row.after_bumps (tm : Timing) (r : Row) (op : Op) :
    (r.after tm op).version = r.version + 1 := by
  cases op <;> rfl

/-- Of two transitions prepared against the same reading of the row, at most
one is accepted: after the first, the second names a stale version. This is
the whole exclusion between a client abort, the reaper on any replica, and
the commit. -/
theorem one_winner {first second : Op} (won : r.Can tm first)
    (same : second.expected = first.expected) : ¬(r.after tm first).Can tm second := by
  refine stale_refused ?_
  rw [Row.after_bumps, same, Row.can_expected won]
  omega

/-- Only a live row accepts a transition. -/
theorem Row.can_live {op : Op} (can : r.Can tm op) : r.phase.terminal = false := by
  cases op <;> simp only [Row.Can] at can
  case freeze => simp [can.2.1, Phase.terminal]
  case stageVerified => simp [can.2.1, Phase.terminal]
  case permit => simp [can.2.1, Phase.terminal]
  case commit => simp [can.2, Phase.terminal]
  case rollback => simp [can.2, Phase.terminal]
  case abort => rcases can.2 with h | h <;> simp [h, Phase.terminal]
  case reapClaim => rcases can.2.1 with h | h <;> simp [h, Phase.terminal]
  case markUnknown => simp [can.2, Phase.terminal]
  case abortSettled => rcases can.2 with h | h <;> simp [h, Phase.terminal]

/-- A committed or aborted row accepts no transition. -/
theorem terminal_final {op : Op} (terminal : r.phase.terminal = true) : ¬r.Can tm op := by
  intro can
  rw [Row.can_live can] at terminal
  cases terminal

/-- No transition changes the admitted digest and length. -/
theorem Row.after_declared (tm : Timing) (r : Row) (op : Op) :
    (r.after tm op).declared = r.declared := by
  cases op <;> rfl

/-- No transition changes the pinned authority. -/
theorem Row.after_pins (tm : Timing) (r : Row) (op : Op) : (r.after tm op).pins = r.pins := by
  cases op <;> rfl

/-- No transition renews the admission. -/
theorem Row.after_expiresAt (tm : Timing) (r : Row) (op : Op) :
    (r.after tm op).expiresAt = r.expiresAt := by
  cases op <;> rfl

/-! ## The latch -/

/-- From `promoting` only `commit` and `rollback` are accepted. -/
theorem promoting_exits {op : Op} (latched : r.phase = .promoting) (can : r.Can tm op) :
    (∃ expected incarnation upload, op = .commit expected incarnation upload) ∨
      (∃ expected, op = .rollback expected) := by
  cases op <;> simp_all [Row.Can]

/-- Once the promotion permission is issued, no client abort and no reap is
accepted, whatever version it names. -/
theorem permit_fences_abort {expected current now : Nat}
    (_issued : r.Can tm (.permit expected current now)) {op : Op} (aborts : op.aborts = true) :
    ¬(r.after tm (.permit expected current now)).Can tm op := by
  intro can
  cases op <;> simp_all [Row.Can, Row.after, Op.aborts]

/-- From `abort_unknown` only `abortSettled` is accepted: a session whose
cleanup outcome is unknown is never finished by a client, by expiry, or by
the passage of time. -/
theorem unknown_needs_settlement {op : Op} (unknown : r.phase = .abortUnknown)
    (can : r.Can tm op) : ∃ expected, op = .abortSettled expected := by
  cases op <;> simp_all [Row.Can]

/-- The reaper's claim is accepted only once the grace has passed on the
reaper's own clock. -/
theorem reap_needs_grace {expected now : Nat} (can : r.Can tm (.reapClaim expected now)) :
    r.expiresAt + tm.reapGrace ≤ now :=
  can.2.2

/-! ## Accounting -/

/-- Whether the accounting columns agree with the phase: committed quota,
released slot, and a completion receipt exactly when committed; released
quota and slot exactly when aborted; reserved quota and a held slot
otherwise; and a permission deadline whenever a permission was issued. -/
def Row.wf (r : Row) : Bool :=
  match r.phase with
  | .committed =>
    decide (r.quota = .committed) && !r.slot && r.final.isSome && r.promoteBy.isSome
  | .aborted => decide (r.quota = .released) && !r.slot && r.final.isNone
  | .promoting =>
    decide (r.quota = .reserved) && r.slot && r.final.isNone && r.promoteBy.isSome
  | _ => decide (r.quota = .reserved) && r.slot && r.final.isNone

/-- A freshly admitted row is well formed. -/
theorem Row.wf_admit (declared : Body) (pins expiresAt : Nat) :
    (Row.admit declared pins expiresAt).wf = true := rfl

/-- Every accepted transition keeps the accounting tied to the phase. -/
theorem Row.wf_after {op : Op} (wf : r.wf = true) (can : r.Can tm op) :
    (r.after tm op).wf = true := by
  cases op <;> simp only [Row.Can] at can
  case freeze => simp_all [Row.wf, Row.after]
  case stageVerified => simp_all [Row.wf, Row.after]
  case permit => simp_all [Row.wf, Row.after]
  case commit => simp_all [Row.wf, Row.after]
  case rollback => simp_all [Row.wf, Row.after]
  case abort => rcases can.2 with h | h <;> simp_all [Row.wf, Row.after]
  case reapClaim => rcases can.2.1 with h | h <;> simp_all [Row.wf, Row.after]
  case markUnknown => simp_all [Row.wf, Row.after]
  case abortSettled => rcases can.2 with h | h <;> simp_all [Row.wf, Row.after]

/-- A committed row has committed its quota, released its slot, and holds a
completion receipt. -/
theorem Row.wf_committed (wf : r.wf = true) (committed : r.phase = .committed) :
    r.quota = .committed ∧ r.slot = false ∧ r.final.isSome = true := by
  simp [Row.wf, committed] at wf
  exact ⟨wf.1.1.1, wf.1.1.2, wf.1.2⟩

/-- An aborted row has released its quota and its slot and holds no
completion receipt. -/
theorem Row.wf_aborted (wf : r.wf = true) (aborted : r.phase = .aborted) :
    r.quota = .released ∧ r.slot = false ∧ r.final = none := by
  simp [Row.wf, aborted] at wf
  exact ⟨wf.1.1, wf.1.2, wf.2⟩

/-- A live row still reserves its quota, still occupies its slot, and holds
no completion receipt. -/
theorem Row.wf_live (wf : r.wf = true) (live : r.phase.terminal = false) :
    r.quota = .reserved ∧ r.slot = true ∧ r.final = none := by
  cases phase : r.phase <;> simp_all [Row.wf, Phase.terminal]

/-- The quota is settled exactly once. A transition changes it only out of
`reserved` and only in the step that makes the row terminal, after which
`terminal_final` allows no further step. -/
theorem quota_settles_once {op : Op} (wf : r.wf = true) (can : r.Can tm op)
    (changed : (r.after tm op).quota ≠ r.quota) :
    r.quota = .reserved ∧ (r.after tm op).phase.terminal = true := by
  have live : r.phase.terminal = false := by
    cases terminal : r.phase.terminal
    · rfl
    · exact absurd can (terminal_final terminal)
  refine ⟨(Row.wf_live wf live).1, ?_⟩
  cases op <;> first | rfl | exact absurd rfl changed

/-! ## Runs of one row -/

/-- A run of accepted transitions of one row. -/
def Reach (tm : Timing) : Row → Row → Prop :=
  Star (fun a b => ∃ op, a.Can tm op ∧ b = a.after tm op)

/-- A terminal row never changes. -/
theorem Reach.terminal_fixed {a b : Row} (run : Reach tm a b)
    (terminal : a.phase.terminal = true) : b = a := by
  induction run with
  | refl => rfl
  | tail _ step ih =>
    obtain ⟨op, can, _⟩ := step
    rw [ih] at can
    exact absurd can (terminal_final terminal)

/-- Commit and abort exclude each other: no run takes a committed row to
`aborted` or an aborted row to `committed`. -/
theorem commit_excludes_abort {a b : Row} (run : Reach tm a b) :
    (a.phase = .committed → b.phase = .committed) ∧ (a.phase = .aborted → b.phase = .aborted) := by
  constructor
  · intro committed
    rw [run.terminal_fixed (by simp [committed, Phase.terminal])]
    exact committed
  · intro aborted
    rw [run.terminal_fixed (by simp [aborted, Phase.terminal])]
    exact aborted

/-! ## How the phase moves -/

/-- A session that is winding down keeps winding down. -/
theorem Row.winding_after {op : Op} (can : r.Can tm op) (winding : r.phase.winding = true) :
    (r.after tm op).phase.winding = true := by
  cases op <;> cases phase : r.phase <;>
    simp_all [Row.Can, Row.after, Phase.winding]

/-- A session on the abort side stays there. -/
theorem Row.abortSide_after {op : Op} (can : r.Can tm op) (side : r.phase.abortSide = true) :
    (r.after tm op).phase.abortSide = true := by
  cases op <;> cases phase : r.phase <;>
    simp_all [Row.Can, Row.after, Phase.abortSide]

/-- A frozen Complete request stays frozen. -/
theorem Row.frozen_after (tm : Timing) (r : Row) (op : Op) (frozen : r.frozen = true) :
    (r.after tm op).frozen = true := by
  cases op <;> first | exact frozen | rfl

/-- Only `abortSettled` makes a row aborted. -/
theorem Row.after_aborted {op : Op} (can : r.Can tm op)
    (aborted : (r.after tm op).phase = .aborted) : ∃ expected, op = .abortSettled expected := by
  cases op <;> simp_all [Row.Can, Row.after]

/-- Only `permit` makes a row promoting. -/
theorem Row.after_promoting {op : Op} (can : r.Can tm op)
    (latched : (r.after tm op).phase = .promoting) :
    ∃ expected current now, op = .permit expected current now := by
  cases op <;> simp_all [Row.Can, Row.after]

/-- A row is past verification after a transition only if it was before, or
the transition is `stageVerified`. -/
theorem Row.after_pastVerify {op : Op} (can : r.Can tm op)
    (past : (r.after tm op).phase.pastVerify = true) :
    r.phase.pastVerify = true ∨ ∃ expected current now, op = .stageVerified expected current now := by
  cases op <;> cases phase : r.phase <;>
    simp_all [Row.Can, Row.after, Phase.pastVerify]

/-- A completion receipt on the row after a transition was there before, or
the transition is the `commit` that carries it. -/
theorem Row.after_final {op : Op} {incarnation upload : Nat}
    (final : (r.after tm op).final = some (incarnation, upload)) :
    r.final = some (incarnation, upload) ∨ ∃ expected, op = .commit expected incarnation upload := by
  cases op <;> simp_all [Row.after]

/-- A row that is promoting or committed after a transition that is neither
`permit` nor `commit` was already so, and a `rollback` never leaves it so. -/
theorem Row.after_landed {op : Op} (can : r.Can tm op)
    (landed : r.phase = .promoting ∨ r.phase = .committed) :
    (r.after tm op).phase = .promoting ∨ (r.after tm op).phase = .committed ∨
      ∃ expected, op = .rollback expected := by
  cases op <;> cases phase : r.phase <;> simp_all [Row.Can, Row.after]

/-! ## What backs each guard -/

open Hub.Sql in
/-- One declaration per guard of each transition. -/
def guards : List GuardDecl :=
  [ ⟨"admit", "no session with this deployment, principal, and client operation id",
      .uniqueKey, "direct_upload_sessions (deployment_id, principal_id, client_operation_id)"⟩,
    ⟨"every transition", "resource_version is the one the author read", .compareAndSwap,
      "direct_upload_sessions.resource_version"⟩,
    ⟨"every transition", "state is one the transition applies to", .compareAndSwap,
      "direct_upload_sessions.state"⟩,
    ⟨"freeze, stageVerified, permit", "the admission has not expired", .compareAndSwap,
      "direct_upload_sessions.expires_at"⟩,
    ⟨"freeze", "no Complete request is frozen", .uniqueKey,
      "direct_upload_completion_intents (session_id)"⟩,
    ⟨"freeze, stageVerified, permit",
      "the pinned placement, binding, write revision, and actor incarnation are current",
      .sharedGuardRow, "the scope's authority epoch row, advanced by every binding change"⟩,
    ⟨"reapClaim", "expires_at plus the grace has passed", .compareAndSwap,
      "direct_upload_sessions.expires_at"⟩,
    ⟨"commit, abortSettled", "the ticket or slot is still occupied by this session",
      .compareAndSwap, "cache_write_tickets.resource_version / oci_upload_sessions.resource_version"⟩,
    ⟨"commit", "the guard recorded this session's promotion as stored", .stableFact,
      "the final key guard's receipt, kept until the session is acknowledged"⟩,
    ⟨"rollback", "the guard recorded this session's promotion as not performed", .stableFact,
      "the final key guard's receipt, kept until the session is acknowledged"⟩,
    ⟨"abortSettled", "the staging cleanup is settled and the reservation released",
      .stableFact, "the journal's cleanup receipt or leak record, and the guard's closed book"⟩ ]

/-- Every guard is backed. -/
theorem guards_backed : Hub.Sql.allBacked guards = true := by decide

/-! ## The current implementation -/

namespace Current

/-- Whether today's code accepts a transition. `permit` is baseline
retention: it needs only the `staged_verified` state. Abort is accepted from
`staged_verified` with or without a permission. The reaper is accepted from
every non-terminal state. -/
def Can (tm : Timing) (r : Row) : Op → Prop
  | .freeze _ _ now => r.phase = .admitted ∧ r.frozen = false ∧ now < r.expiresAt
  | .stageVerified expected _ now =>
    expected = r.version ∧ r.phase = .admitted ∧ r.frozen = true ∧ now < r.expiresAt
  | .permit _ _ _ => r.phase = .stagedVerified ∧ r.promoteBy = none
  | .commit expected _ _ => expected = r.version ∧ r.phase = .stagedVerified
  | .rollback _ => False
  | .abort expected =>
    expected = r.version ∧ (r.phase = .admitted ∨ r.phase = .stagedVerified)
  | .reapClaim expected now =>
    expected = r.version ∧ r.phase.terminal = false ∧ r.expiresAt + tm.reapGrace ≤ now
  | .markUnknown expected => expected = r.version ∧ r.phase = .abortPending
  | .abortSettled expected =>
    expected = r.version ∧ (r.phase = .abortPending ∨ r.phase = .abortUnknown)

/-- Whether today's code accepts a transition is decidable. -/
instance (tm : Timing) (r : Row) (op : Op) : Decidable (Can tm r op) := by
  cases op <;> simp only [Can] <;> infer_instance

/-- The row after a transition of today's code. Freezing and baseline
retention leave the version as it was, and the reaper goes straight to
`aborted`, releasing the quota and the slot. -/
def after (tm : Timing) (r : Row) : Op → Row
  | .freeze _ _ _ => { r with frozen := true }
  | .permit _ _ now => { r with promoteBy := some (now + tm.permitLifetime) }
  | .reapClaim _ _ =>
    { r with phase := .aborted, quota := .released, slot := false, version := r.version + 1 }
  | op => r.after tm op

/-- Applies transitions of today's code in order, skipping refused ones. -/
def replay (tm : Timing) (r : Row) : List Op → List Bool × Row
  | [] => ([], r)
  | op :: rest =>
    if Can tm r op then
      let (verdicts, last) := replay tm (after tm r op) rest
      (true :: verdicts, last)
    else
      let (verdicts, last) := replay tm r rest
      (false :: verdicts, last)

/-- A verified session admitted for the bytes `⟨7, 100⟩`. -/
def verified : Row :=
  { Row.admit ⟨7, 100⟩ 1 1000 with phase := .stagedVerified, frozen := true, version := 2 }

/-- Today, an abort prepared against the version read before the promotion
permission was issued is still accepted after it: the permission did not
advance the version and did not latch the row. The final key can then
receive the bytes of a session the database has aborted. -/
theorem abort_after_permit :
    Can Timing.standard verified (.permit 2 1 10) ∧
      Can Timing.standard (after Timing.standard verified (.permit 2 1 10)) (.abort 2) ∧
      (after Timing.standard verified (.permit 2 1 10)).promoteBy = some 40 := by
  decide

/-- Today, the reaper terminalizes a row whose promotion permission is out,
and releases its quota and slot. -/
theorem reap_after_permit :
    let permitted := after Timing.standard verified (.permit 2 1 10)
    Can Timing.standard permitted (.reapClaim 2 1300) ∧
      (after Timing.standard permitted (.reapClaim 2 1300)).phase = .aborted ∧
      (after Timing.standard permitted (.reapClaim 2 1300)).slot = false := by
  decide

/-- Today, the reaper terminalizes a row in `abort_unknown` and releases its
slot, by the passage of time alone. -/
theorem reap_releases_unknown :
    let unknown := { verified with phase := .abortUnknown }
    Can Timing.standard unknown (.reapClaim 2 1300) ∧
      (after Timing.standard unknown (.reapClaim 2 1300)).phase = .aborted ∧
      (after Timing.standard unknown (.reapClaim 2 1300)).slot = false := by
  decide

end Current

end Hub.Upload
