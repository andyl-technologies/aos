import Hub.Lifecycle.RestoreInvariant
import Hub.Runtime.Loops

/-!
# Runtime records across a database restore

`Hub.Lifecycle.Restore` specifies what a restore of the SQL database must do:
mint a new deployment incarnation in the authority outside SQL, fence the
incarnation that was running, start the restored deployment in reconciling
mode, and perform every job's external effect under a terminal receipt that
lives outside SQL. This module puts the runtime's own SQL records into that
model and proves they are safe across a restore: queue execution records,
placement scan claims, and ingress nonces.

A restored database is behind the world in three ways that matter here. It
has forgotten executions that completed after the capture. Its scan claim
counters are those of the capture, so the next claim it grants repeats a
number a worker of the old deployment may still hold. Its nonce table lacks
every envelope accepted after the capture, some of which are still inside
their validity.

## The model

`State` is a state of `Hub.Lifecycle.Restore` (`base`) together with, for
each incarnation's SQL image, the scan claim counter of every placement and
the remembered ingress envelopes. A capture records them with the image; a
restore installs the recorded ones under the new incarnation. Every step of
the lifecycle model is a step here (`Event.base`), so every theorem of that
model holds of `base` (`base_run`).

## The rules

1. **A claim token names its incarnation.** A scan claim's token is the
   pair of the deployment incarnation and the row's claim number
   (`claimScan`). A fenced evidence write presents the pair, and the
   statement that commits it compares the incarnation with the authority's
   and the number with the row's (`writeScan`). The restored counter may
   repeat a number; it cannot repeat a token, because the incarnation is
   new (`tokens_never_repeat`). A claim taken before the restore is refused
   from the moment the restore is recorded
   (`restore_fences_earlier_claims`).
2. **An ingress envelope names its incarnation.** The edge signs the
   incarnation it is paired with into the envelope (the envelope's
   deployment field), and the origin admits a mutating envelope only if it
   names the origin's own incarnation and that incarnation is the one the
   authority admits (`accept`). An envelope accepted before the restore
   names the old incarnation, so the restored origin refuses it however
   much of its validity remains, without consulting a clock and without
   needing the nonce row the restore lost (`earlier_envelope_refused`,
   `mutation_once`).
3. **A reconciling deployment claims nothing and admits no mutation**
   (`reconciling_admits_nothing`).
4. **Completed executions.** An execution's effect outside SQL is performed
   under its terminal receipt, which the restore does not move back: run
   again by a database that forgot it, it is answered from the receipt
   (`external_effect_once`, `receipt_answers_rerun`). An execution's effect
   inside SQL is committed in the transaction that completes its row
   (`Hub.Runtime.Loops`), so the image holds the effect exactly when it
   holds the completion: the restored table is a state the table was in
   (`Timeline.rewound_was_reached`), and every theorem of
   `Hub.Runtime.Loops` holds of it. In particular a job the image records
   as finished is not claimed again (`Timeline.finished_not_rerun`), and the
   restored domain is exactly the effects the image records, each once
   (`Timeline.rewound_serial`).

## Why the incarnation

`Rules` switches the two incarnation comparisons off. Without the first, a
scan claim taken before the restore and one taken after it carry the same
number and both pass the fence (`counter_only_token_admits_old_holder`).
Without the second, a mutation accepted after the capture is accepted again
by the restored deployment (`unbound_envelope_replays`).

## What backs each guard

* `claimScan`: a compare-and-swap of the claim row, as in `Hub.Job`. The
  incarnation is the deployment's own configuration, compared with the
  authority's by the conditional write that performs any external effect.
* `writeScan`: the claim number is compared on the claim row in the
  committing transaction; the incarnation is compared by the authority in
  the same conditional write as the evidence's external effect, as for
  every write of `Hub.Lifecycle.Restore`.
* `accept`: absence of the envelope is backed by the nonce table's primary
  key, which includes the incarnation; the incarnation comparison is on the
  signed envelope.

## Assumptions

* The authority's incarnation counter is outside the restored database.
* A restore is performed through the `restore` step: it mints the
  incarnation before the restored deployment serves.
* The edge learns the incarnation from the authority, not from the origin
  it forwards to.

## Theorems

* `check_iff`: the executable check accepts exactly the allowed steps.
* `trace_reaches`: a replay takes only steps of the protocol.
* `gate_none`: a step is admitted only for the current incarnation of a
  database in normal operation.
* `apply_base`: a lifecycle step changes only the lifecycle part.
* `base_current`: a lifecycle step keeps the admitted incarnation or moves
  it to a newly minted one.
* `base_step`, `base_run`: every run projects to a run of the lifecycle
  model.
* `lift`: every run of the lifecycle model is a run here.
* `Inv.initial`, `Inv.step`, `Inv.reach`: the invariant.
* `external_effect_once`: no execution's external effect is performed
  twice, across any number of restores.
* `receipt_answers_rerun`: running a job that has a receipt performs no
  effect.
* `tokens_never_repeat`: no scan claim token is granted twice.
* `write_needs_current_claim`: a committed evidence write presents the
  admitted incarnation and the row's current claim number, and no token
  granted in that incarnation for that placement is newer.
* `restore_fences_earlier_claims`: after a restore, every token of an
  earlier incarnation is refused.
* `stale_incarnation_refused`: a token or envelope naming an incarnation
  other than the admitted one is refused.
* `mutation_once`: no mutating envelope is handled twice, across any number
  of restores.
* `earlier_envelope_refused`: after a restore, every envelope of an earlier
  incarnation is refused.
* `reconciling_admits_nothing`: a reconciling deployment grants no claim,
  commits no evidence, and admits no mutation.
* `restored_can_work`: after any restore the deployment can reach a state
  in which it claims scans again.
* `specified_check`: with both rules kept, the switched check is the check.
* `counter_only_token_admits_old_holder`, `unbound_envelope_replays`: the
  two counterexamples.
* `Timeline.rewound_was_reached`: the table and domain after any captures
  and restores are a state reachable without them.
* `Timeline.rewound_serial`: the domain is the recorded effects applied
  once each.
* `Timeline.finished_not_rerun`: a job the current image records as
  finished is not claimed again.
-/

namespace Hub.Runtime.Restore

open Hub.Lifecycle (StepOf trace)

/-- The lifecycle model's restore protocol. -/
abbrev Base := Hub.Lifecycle.Restore.State

/-! ## State -/

/-- The runtime rows of one SQL image. -/
structure Image where
  /-- Each placement's scan claim counter. -/
  claims : Nat → Nat
  /-- The remembered mutating envelopes: incarnation and request
  identifier. -/
  nonces : List (Nat × Nat)

/-- An image with no claims and no envelopes. -/
def Image.empty : Image := ⟨fun _ => 0, []⟩

/-- A scan claim token: the incarnation that granted it, the placement, and
the claim number. -/
abbrev Token := Nat × Nat × Nat

/-- The lifecycle state and the runtime rows of every incarnation. -/
structure State where
  /-- The deployments, the store, and the authority. -/
  base : Base
  /-- Each incarnation's scan claim counters, by placement. SQL. -/
  claims : Nat → Nat → Nat
  /-- Each incarnation's remembered envelopes. SQL. -/
  nonces : Nat → List (Nat × Nat)
  /-- The runtime rows of each snapshot, in capture order. -/
  images : List Image
  /-- Every claim token granted, newest first. Bookkeeping. -/
  granted : List Token
  /-- Every evidence write committed, by the token it presented, newest
  first. Bookkeeping. -/
  written : List Token
  /-- Every mutating envelope handled, newest first. Bookkeeping. -/
  handled : List (Nat × Nat)

/-- A new deployment with no runtime rows. -/
def State.initial : State :=
  { base := Hub.Lifecycle.Restore.State.initial, claims := fun _ _ => 0, nonces := fun _ => [],
    images := [], granted := [], written := [], handled := [] }

/-- One step. -/
inductive Event where
  /-- A step of the lifecycle model: stage, publish, capture, restore,
  reconcile, run a job, and the rest. -/
  | base (event : Hub.Lifecycle.Restore.Event)
  /-- A deployment grants a scan claim on a placement. -/
  | claimScan (deployment placement : Nat)
  /-- A scan commits fenced evidence, presenting its token: the incarnation
  that granted it and the claim number. -/
  | writeScan (deployment placement : Nat) (incarnation claim : Nat)
  /-- An origin admits a mutating envelope naming an incarnation and a
  request identifier. -/
  | accept (deployment : Nat) (incarnation request : Nat)
  deriving DecidableEq, Repr

/-- Why a step is refused. -/
inductive Refusal where
  /-- The lifecycle model refused, for its own reason. -/
  | base (why : Hub.Lifecycle.Restore.Refusal)
  /-- No deployment has this incarnation. -/
  | noSuchDeployment
  /-- The deployment's incarnation is not the one the authority admits. -/
  | fenced
  /-- The deployment is reconciling. -/
  | reconciling
  /-- Write: the token names another incarnation. -/
  | otherIncarnation
  /-- Write: the claim number is not the row's current one. -/
  | superseded
  /-- Accept: the envelope names another incarnation. -/
  | envelopeIncarnation
  /-- Accept: the envelope was accepted before. -/
  | replayed
  deriving DecidableEq, Repr

/-- Whether a deployment may write: it exists, it is the incarnation the
authority admits, and it is in ordinary serving. `none` means it may. -/
def gate (b : Base) (d : Nat) : Option Refusal :=
  match b.dbs d with
  | none => some .noSuchDeployment
  | some db =>
    if b.authority.current ≠ d then some .fenced
    else if db.mode ≠ .normal then some .reconciling
    else none

/-- When a step may happen. -/
def Allowed (s : State) : Event → Prop
  | .base e => Hub.Lifecycle.Restore.Allowed s.base e
  | .claimScan d _ => gate s.base d = none
  | .writeScan d p incarnation claim =>
    gate s.base d = none ∧ incarnation = d ∧ claim = s.claims d p
  | .accept d incarnation request =>
    gate s.base d = none ∧ incarnation = d ∧ (incarnation, request) ∉ s.nonces d

/-- The runtime rows a capture records, if the step is a capture. -/
def captured (s : State) : Hub.Lifecycle.Restore.Event → List Image
  | .capture d => [⟨s.claims d, s.nonces d⟩]
  | _ => []

/-- The runtime rows a restore installs, if the step is a restore. -/
def restored (s : State) : Hub.Lifecycle.Restore.Event → Image
  | .restore i => (s.images[i]?).getD .empty
  | _ => .empty

/-- What a step does. A lifecycle step that moves the admitted incarnation
is a restore: the new incarnation's rows are the snapshot's. -/
def apply (s : State) : Event → State
  | .base e =>
    let next := Hub.Lifecycle.Restore.apply s.base e
    if next.authority.current = s.base.authority.current then
      { s with base := next, images := s.images ++ captured s e }
    else
      { s with
        base := next
        claims := fun d => if d = next.authority.current then (restored s e).claims else s.claims d
        nonces := fun d => if d = next.authority.current then (restored s e).nonces else s.nonces d }
  | .claimScan d p =>
    { s with
      claims := fun i q => if i = d ∧ q = p then s.claims d p + 1 else s.claims i q
      granted := (d, p, s.claims d p + 1) :: s.granted }
  | .writeScan _ p incarnation claim => { s with written := (incarnation, p, claim) :: s.written }
  | .accept d incarnation request =>
    { s with
      nonces := fun i => if i = d then (incarnation, request) :: s.nonces d else s.nonces i
      handled := (incarnation, request) :: s.handled }

/-- Any allowed step. -/
abbrev Step : State → State → Prop := StepOf Allowed apply

/-! ## Deciding a step -/

/-- Decides whether a step is allowed and says why not. `none` accepts. -/
def check (s : State) : Event → Option Refusal
  | .base e => (Hub.Lifecycle.Restore.check s.base e).map .base
  | .claimScan d _ => gate s.base d
  | .writeScan d p incarnation claim =>
    match gate s.base d with
    | some why => some why
    | none =>
      if incarnation ≠ d then some .otherIncarnation
      else if claim ≠ s.claims d p then some .superseded
      else none
  | .accept d incarnation request =>
    match gate s.base d with
    | some why => some why
    | none =>
      if incarnation ≠ d then some .envelopeIncarnation
      else if (incarnation, request) ∈ s.nonces d then some .replayed
      else none

/-- The check accepts exactly the allowed steps. -/
theorem check_iff {s : State} {e : Event} : check s e = none ↔ Allowed s e := by
  cases e with
  | base e =>
    simp only [check, Option.map_eq_none_iff, Allowed]
    exact ⟨Hub.Lifecycle.Restore.check_sound, Hub.Lifecycle.Restore.check_complete⟩
  | claimScan d p => exact Iff.rfl
  | writeScan d p incarnation claim =>
    simp only [check, Allowed]
    cases gate s.base d with
    | some why => simp
    | none =>
      by_cases same : incarnation = d <;> by_cases current : claim = s.claims d p <;>
        simp [same, current]
  | accept d incarnation request =>
    simp only [check, Allowed]
    cases gate s.base d with
    | some why => simp
    | none =>
      by_cases same : incarnation = d <;> by_cases seen : (incarnation, request) ∈ s.nonces d <;>
        simp [same, seen]

/-- A replay takes only steps of the protocol, whatever was refused. -/
theorem trace_reaches (events : List Event) (s : State) :
    Star Step s (trace check apply s events).2 :=
  Hub.Lifecycle.trace_reaches (fun _ _ => check_iff.mp) events s

/-- What passing the gate means. -/
theorem gate_none {b : Base} {d : Nat} (open_ : gate b d = none) :
    b.authority.current = d ∧ ∃ db, b.dbs d = some db ∧ db.mode = .normal := by
  unfold gate at open_
  split at open_
  · cases open_
  · next db found =>
    by_cases current : b.authority.current = d
    · by_cases normal : db.mode = .normal
      · exact ⟨current, db, found, normal⟩
      · simp [current, normal] at open_
    · simp [current] at open_

/-! ## The lifecycle model inside -/

/-- A lifecycle step keeps the admitted incarnation, or moves it to a newly
minted one: the only step that changes it is a restore. -/
theorem base_current (b : Base) (e : Hub.Lifecycle.Restore.Event) :
    (Hub.Lifecycle.Restore.apply b e).authority.current = b.authority.current ∨
      (Hub.Lifecycle.Restore.apply b e).authority.current = b.authority.minted + 1 := by
  cases e <;> simp only [Hub.Lifecycle.Restore.apply] <;> (repeat' split) <;>
    first
    | exact .inl rfl
    | exact .inr rfl
    | exact .inl trivial

/-- The lifecycle part of a step is what the lifecycle model does. -/
theorem apply_base (s : State) (e : Hub.Lifecycle.Restore.Event) :
    (apply s (.base e)).base = Hub.Lifecycle.Restore.apply s.base e := by
  simp only [apply]
  split <;> rfl

/-- Every step is a step of the lifecycle model or leaves it alone. -/
theorem base_step {s t : State} (step : Step s t) :
    Star Hub.Lifecycle.Restore.Step s.base t.base := by
  obtain ⟨e, allowed, rfl⟩ := step
  cases e with
  | base e => rw [apply_base]; exact .single ⟨e, allowed, rfl⟩
  | claimScan d p => exact .refl _
  | writeScan d p incarnation claim => exact .refl _
  | accept d incarnation request => exact .refl _

/-- Every run projects to a run of the lifecycle model, so every theorem of
`Hub.Lifecycle.Restore` over reachable states holds of `base`. -/
theorem base_run {s t : State} (run : Star Step s t) :
    Star Hub.Lifecycle.Restore.Step s.base t.base := by
  induction run with
  | refl => exact .refl _
  | tail _ step ih => exact ih.trans (base_step step)

/-- Every run of the lifecycle model is a run here. -/
theorem lift {b : Base} (s : State) (run : Star Hub.Lifecycle.Restore.Step s.base b) :
    ∃ t, Star Step s t ∧ t.base = b := by
  induction run with
  | refl => exact ⟨s, .refl s, rfl⟩
  | tail _ step ih =>
    obtain ⟨t, reached, same⟩ := ih
    obtain ⟨e, allowed, rfl⟩ := step
    have permitted : Allowed t (.base e) := by
      show Hub.Lifecycle.Restore.Allowed t.base e
      rw [same]
      exact allowed
    refine ⟨apply t (.base e), .tail reached ⟨.base e, permitted, rfl⟩, ?_⟩
    rw [apply_base, same]

/-! ## The invariant -/

/-- What holds in every reachable state. -/
structure Inv (s : State) : Prop where
  /-- The lifecycle model's invariant. -/
  base : Hub.Lifecycle.Restore.Inv s.base
  /-- No granted token names an incarnation newer than the admitted one. -/
  grantedOld : ∀ t ∈ s.granted, t.1 ≤ s.base.authority.current
  /-- A token granted in the admitted incarnation is no newer than its
  placement's claim counter. -/
  grantedLow : ∀ t ∈ s.granted, t.1 = s.base.authority.current →
    t.2.2 ≤ s.claims t.1 t.2.1
  /-- No token was granted twice. -/
  grantedOnce : s.granted.Nodup
  /-- No handled envelope names an incarnation newer than the admitted
  one. -/
  handledOld : ∀ e ∈ s.handled, e.1 ≤ s.base.authority.current
  /-- An envelope handled in the admitted incarnation is remembered. -/
  handledKept : ∀ e ∈ s.handled, e.1 = s.base.authority.current → e ∈ s.nonces e.1
  /-- No envelope was handled twice. -/
  handledOnce : s.handled.Nodup

/-- A new deployment satisfies the invariant. -/
theorem Inv.initial : Inv State.initial :=
  ⟨Hub.Lifecycle.Restore.Inv.initial, (fun _ h => nomatch h), (fun _ h => nomatch h),
    List.nodup_nil, (fun _ h => nomatch h), (fun _ h => nomatch h), List.nodup_nil⟩

/-- Every step preserves the invariant. -/
theorem Inv.step {s t : State} (inv : Inv s) (step : Step s t) : Inv t := by
  obtain ⟨e, allowed, rfl⟩ := step
  cases e with
  | base e =>
    have lifecycle : Hub.Lifecycle.Restore.Inv (Hub.Lifecycle.Restore.apply s.base e) :=
      inv.base.step ⟨e, allowed, rfl⟩
    by_cases same : (Hub.Lifecycle.Restore.apply s.base e).authority.current =
        s.base.authority.current
    · simp only [apply, same, ite_true]
      exact ⟨lifecycle, fun t h => same ▸ inv.grantedOld t h,
        fun t h cur => inv.grantedLow t h (cur.trans same), inv.grantedOnce,
        fun x h => same ▸ inv.handledOld x h, fun x h cur => inv.handledKept x h (cur.trans same),
        inv.handledOnce⟩
    · have minted : (Hub.Lifecycle.Restore.apply s.base e).authority.current =
          s.base.authority.minted + 1 := (base_current s.base e).resolve_left same
      have older := inv.base.minted
      simp only [apply, same, ite_false]
      refine ⟨lifecycle, fun t h => ?_, fun t h cur => ?_, inv.grantedOnce, fun x h => ?_,
        fun x h cur => ?_, inv.handledOnce⟩
      · have := inv.grantedOld t h
        show t.1 ≤ (Hub.Lifecycle.Restore.apply s.base e).authority.current
        omega
      · have := inv.grantedOld t h
        have fresh : t.1 = s.base.authority.minted + 1 := cur.trans minted
        omega
      · have := inv.handledOld x h
        show x.1 ≤ (Hub.Lifecycle.Restore.apply s.base e).authority.current
        omega
      · have := inv.handledOld x h
        have fresh : x.1 = s.base.authority.minted + 1 := cur.trans minted
        omega
  | claimScan d p =>
    have current := (gate_none allowed).1
    refine ⟨inv.base, fun t h => ?_, fun t h cur => ?_, ?_, inv.handledOld, inv.handledKept,
      inv.handledOnce⟩
    · rcases List.mem_cons.mp h with rfl | old
      · exact Nat.le_of_eq current.symm
      · exact inv.grantedOld t old
    · rcases List.mem_cons.mp h with rfl | old
      · simp [apply]
      · have low := inv.grantedLow t old cur
        have here : t.1 = d := cur.trans current
        simp only [apply]
        by_cases place : t.2.1 = p
        · simp only [here, place, and_self, ite_true]
          rw [here, place] at low
          omega
        · simp only [here, place, and_false, ite_false]
          rw [here] at low
          exact low
    · refine List.nodup_cons.mpr ⟨fun again => ?_, inv.grantedOnce⟩
      have low := inv.grantedLow _ again current.symm
      exact Nat.not_succ_le_self _ low
  | writeScan d p incarnation claim =>
    exact ⟨inv.base, inv.grantedOld, inv.grantedLow, inv.grantedOnce, inv.handledOld,
      inv.handledKept, inv.handledOnce⟩
  | accept d incarnation request =>
    obtain ⟨open_, named, fresh⟩ := allowed
    have current := (gate_none open_).1
    subst named
    refine ⟨inv.base, inv.grantedOld, inv.grantedLow, inv.grantedOnce, fun x h => ?_,
      fun x h cur => ?_, ?_⟩
    · rcases List.mem_cons.mp h with rfl | old
      · exact Nat.le_of_eq current.symm
      · exact inv.handledOld x old
    · have here : x.1 = incarnation := cur.trans current
      simp only [apply, here, ite_true]
      rcases List.mem_cons.mp h with rfl | old
      · exact List.mem_cons_self
      · exact List.mem_cons_of_mem _ (here ▸ inv.handledKept x old cur)
    · refine List.nodup_cons.mpr ⟨fun again => fresh ?_, inv.handledOnce⟩
      exact inv.handledKept _ again current.symm

/-- The invariant holds in every reachable state. -/
theorem Inv.reach {s : State} (reach : Star Step State.initial s) : Inv s :=
  Star.invariant (fun _ _ inv step => inv.step step) reach Inv.initial

/-! ## Completed executions -/

/-- **A completed execution's external effect is not repeated.** Across any
number of captures and restores, no job's effect outside SQL is performed
twice, and every performed effect has its receipt outside SQL. -/
theorem external_effect_once {s : State} (reach : Star Step State.initial s) :
    s.base.executions.Nodup ∧ ∀ j ∈ s.base.executions, j ∈ s.base.authority.receipts :=
  (Inv.reach reach).base.once

/-- A deployment whose database has forgotten a completed job may run it
again; it is answered from the receipt and performs nothing. -/
theorem receipt_answers_rerun (s : State) (d j : Nat)
    (settled : j ∈ s.base.authority.receipts) :
    (apply s (.base (.runJob d j))).base.executions = s.base.executions := by
  rw [apply_base]
  simp only [Hub.Lifecycle.Restore.apply]
  split
  · simp [settled, Hub.Lifecycle.Restore.State.setDb]
  · rfl

/-! ## Scan claims -/

/-- **No scan claim token is granted twice**, although a restored counter
grants numbers it granted before. -/
theorem tokens_never_repeat {s : State} (reach : Star Step State.initial s) : s.granted.Nodup :=
  (Inv.reach reach).grantedOnce

/-- A committed evidence write presented the admitted incarnation and the
row's current claim number, and no token granted in that incarnation for
that placement is newer than the one presented. -/
theorem write_needs_current_claim {s : State} (reach : Star Step State.initial s)
    {d p incarnation claim : Nat} (allowed : Allowed s (.writeScan d p incarnation claim)) :
    incarnation = s.base.authority.current ∧ claim = s.claims incarnation p ∧
      ∀ t ∈ s.granted, t.1 = incarnation → t.2.1 = p → t.2.2 ≤ claim := by
  obtain ⟨open_, named, current⟩ := allowed
  have admitted := (gate_none open_).1
  subst named
  refine ⟨admitted.symm, current, fun t h here place => ?_⟩
  have low := (Inv.reach reach).grantedLow t h (here.trans admitted.symm)
  rw [here, place] at low
  rw [current]
  exact low

/-- A token or an envelope that names an incarnation other than the one the
authority admits is refused, by every deployment. -/
theorem stale_incarnation_refused {s : State} {incarnation : Nat}
    (stale : incarnation ≠ s.base.authority.current) (d p claim request : Nat) :
    ¬ Allowed s (.writeScan d p incarnation claim) ∧
      ¬ Allowed s (.accept d incarnation request) :=
  ⟨fun allowed => stale (allowed.2.1.trans (gate_none allowed.1).1.symm),
    fun allowed => stale (allowed.2.1.trans (gate_none allowed.1).1.symm)⟩

/-- **A scan claim taken before a restore is fenced.** Once a restore is
recorded, every token granted before it is refused, at every deployment,
whatever the restored claim counter says. -/
theorem restore_fences_earlier_claims {s : State} (reach : Star Step State.initial s) {i : Nat}
    (allowed : Allowed s (.base (.restore i))) {t : Token} (earlier : t ∈ s.granted) (d : Nat) :
    ¬ Allowed (apply s (.base (.restore i))) (.writeScan d t.2.1 t.1 t.2.2) := by
  have inv := Inv.reach reach
  obtain ⟨image, taken⟩ := allowed
  have moved : (apply s (.base (.restore i))).base.authority.current =
      s.base.authority.minted + 1 := by
    rw [apply_base]
    simp only [Hub.Lifecycle.Restore.apply, taken]
  refine (stale_incarnation_refused ?_ d t.2.1 t.2.2 0).1
  have := inv.grantedOld t earlier
  have := inv.base.minted
  omega

/-! ## Ingress nonces -/

/-- **A mutation is handled once, across any number of restores.** No
mutating envelope is accepted twice, although a restore loses the nonce
rows written after the capture. -/
theorem mutation_once {s : State} (reach : Star Step State.initial s) : s.handled.Nodup :=
  (Inv.reach reach).handledOnce

/-- **A nonce accepted before a restore is not accepted again.** Once a
restore is recorded, every envelope handled before it is refused at every
deployment, for all of its remaining validity and without the row the
restore lost. -/
theorem earlier_envelope_refused {s : State} (reach : Star Step State.initial s) {i : Nat}
    (allowed : Allowed s (.base (.restore i))) {e : Nat × Nat} (earlier : e ∈ s.handled)
    (d : Nat) : ¬ Allowed (apply s (.base (.restore i))) (.accept d e.1 e.2) := by
  have inv := Inv.reach reach
  obtain ⟨image, taken⟩ := allowed
  have moved : (apply s (.base (.restore i))).base.authority.current =
      s.base.authority.minted + 1 := by
    rw [apply_base]
    simp only [Hub.Lifecycle.Restore.apply, taken]
  refine (stale_incarnation_refused ?_ d 0 0 e.2).2
  have := inv.handledOld e earlier
  have := inv.base.minted
  omega

/-- A reconciling deployment grants no claim, commits no evidence, and
admits no mutation. -/
theorem reconciling_admits_nothing {s : State} {d : Nat} {db : Hub.Lifecycle.Restore.Db}
    (image : s.base.dbs d = some db) (mode : db.mode = .reconciling)
    (p incarnation claim request : Nat) :
    ¬ Allowed s (.claimScan d p) ∧ ¬ Allowed s (.writeScan d p incarnation claim) ∧
      ¬ Allowed s (.accept d incarnation request) := by
  have closed : gate s.base d ≠ none := by
    intro open_
    obtain ⟨_, db', found, normal⟩ := gate_none open_
    rw [image] at found
    cases found
    rw [mode] at normal
    cases normal
  exact ⟨closed, fun allowed => closed allowed.1, fun allowed => closed allowed.1⟩

/-- **A restore is not a trap for the runtime.** From any reachable state
the admitted deployment can reach ordinary serving, where it grants scan
claims again. -/
theorem restored_can_work {s : State} (reach : Star Step State.initial s) (p : Nat) :
    CanReach Step (fun t => Allowed t (.claimScan t.base.authority.current p)) s := by
  obtain ⟨b, run, _, db, found, normal⟩ := Hub.Lifecycle.Restore.can_serve (base_run reach)
  obtain ⟨t, reached, same⟩ := lift s run
  refine ⟨t, reached, ?_⟩
  simp [Allowed, gate, same, found, normal]

/-! ## The two comparisons, switched off -/

/-- The rules that can be dropped to obtain a weaker design. -/
structure Rules where
  /-- A scan claim token names its incarnation, and the write compares it. -/
  tokenIncarnation : Bool
  /-- An ingress envelope names its incarnation, and the origin compares
  it. -/
  envelopeIncarnation : Bool
  deriving DecidableEq, Repr

/-- Every rule kept: the specification. -/
def Rules.specified : Rules := ⟨true, true⟩

/-- The check under a choice of rules. With a rule dropped, the
corresponding comparison of the incarnation is skipped: a write is fenced by
the claim number alone, and an envelope is recognised by its request
identifier alone. -/
def checkUnder (rules : Rules) (s : State) : Event → Option Refusal
  | .writeScan d p incarnation claim =>
    if rules.tokenIncarnation then check s (.writeScan d p incarnation claim)
    else
      match gate s.base d with
      | some why => some why
      | none => if claim ≠ s.claims d p then some .superseded else none
  | .accept d incarnation request =>
    if rules.envelopeIncarnation then check s (.accept d incarnation request)
    else
      match gate s.base d with
      | some why => some why
      | none => if (s.nonces d).any (·.2 = request) then some .replayed else none
  | e => check s e

/-- With both rules kept, the switched check is the check. -/
theorem specified_check (s : State) (e : Event) : checkUnder .specified s e = check s e := by
  cases e <;> rfl

/-- **A claim number alone does not survive a restore.** A scan claims
placement 7 and is given number 1. The database is restored from a snapshot
taken before the claim; the restored deployment reconciles and grants
number 1 again. If the write compares only the number, the first scan's
token passes the fence alongside the second's; the specified check refuses
it as naming another incarnation. -/
theorem counter_only_token_admits_old_holder :
    let run := Hub.Lifecycle.run apply State.initial
      [.base (.capture 0), .claimScan 0 7, .base (.restore 0), .base (.reconcile 1),
       .claimScan 1 7]
    Hub.Lifecycle.accepts (fun s e => (check s e).isNone) apply State.initial
        [.base (.capture 0), .claimScan 0 7, .base (.restore 0), .base (.reconcile 1),
         .claimScan 1 7] = true ∧
      run.granted = [(1, 7, 1), (0, 7, 1)] ∧
      checkUnder ⟨false, true⟩ run (.writeScan 1 7 0 1) = none ∧
      check run (.writeScan 1 7 0 1) = some .otherIncarnation ∧
      check run (.writeScan 1 7 1 1) = none := by
  decide

/-- **A request identifier alone does not survive a restore.** An origin
accepts a mutation after a snapshot was taken. The database is restored
from the snapshot, which has no row for it, and the restored deployment
reconciles. If the origin recognises an envelope by its request identifier
alone, the same envelope is accepted a second time; the specified check
refuses it as naming another incarnation. -/
theorem unbound_envelope_replays :
    let run := Hub.Lifecycle.run apply State.initial
      [.base (.capture 0), .accept 0 0 5, .base (.restore 0), .base (.reconcile 1)]
    Hub.Lifecycle.accepts (fun s e => (check s e).isNone) apply State.initial
        [.base (.capture 0), .accept 0 0 5, .base (.restore 0), .base (.reconcile 1)] = true ∧
      run.handled = [(0, 5)] ∧
      checkUnder ⟨true, false⟩ run (.accept 1 0 5) = none ∧
      check run (.accept 1 0 5) = some .envelopeIncarnation := by
  decide

/-! ## Effects inside SQL -/

namespace Timeline

variable {ι ω ρ β σ : Type} [DecidableEq ι]

/-- A job table and its domain over time: the current image and the
snapshots taken of it. Both are SQL, so a snapshot holds both as they were
at one instant. -/
structure State (ι ω ρ β σ : Type) where
  /-- The table and the domain now. -/
  current : Loops.State ι ω ρ β σ
  /-- The snapshots, in capture order. -/
  snapshots : List (Loops.State ι ω ρ β σ)

/-- One step. -/
inductive Event (ι ω ρ β σ : Type) where
  /-- A step of the loop and queue protocol. -/
  | work (event : Loops.Event ι ω ρ β)
  /-- A snapshot is taken. -/
  | capture
  /-- The snapshot at this position is restored. -/
  | restore (snapshot : Nat)

/-- When a step may happen. -/
def Allowed (tm : Hub.Job.Timing) (s : State ι ω ρ β σ) : Event ι ω ρ β σ → Prop
  | .work e => Loops.Allowed tm s.current e
  | .capture => True
  | .restore i => ∃ image, s.snapshots[i]? = some image

/-- What a step does. A restore replaces the table and the domain together
with the snapshot's. -/
def apply (tm : Hub.Job.Timing) (body : β → σ → σ) (s : State ι ω ρ β σ) :
    Event ι ω ρ β σ → State ι ω ρ β σ
  | .work e => { s with current := Loops.apply tm body s.current e }
  | .capture => { s with snapshots := s.snapshots ++ [s.current] }
  | .restore i => { s with current := (s.snapshots[i]?).getD s.current }

/-- Any allowed step. -/
def Step (tm : Hub.Job.Timing) (body : β → σ → σ) (s t : State ι ω ρ β σ) : Prop :=
  ∃ e, Allowed tm s e ∧ t = apply tm body s e

variable {tm : Hub.Job.Timing} {body : β → σ → σ} {start : σ}

/-- **A restored table is a state the table was in.** After any captures,
restores, and work, the current table and domain, and every snapshot, are
states the loop and queue protocol reaches from the start with no restore
at all. Because an execution's SQL effect commits with its completion, a
snapshot never holds one without the other. -/
theorem rewound_was_reached {s : State ι ω ρ β σ}
    (reach : Star (Step tm body) ⟨Loops.State.initial start, []⟩ s) :
    Star (Loops.Step tm body) (Loops.State.initial start) s.current ∧
      ∀ image ∈ s.snapshots, Star (Loops.Step tm body) (Loops.State.initial start) image := by
  induction reach with
  | refl => exact ⟨.refl _, fun _ h => nomatch h⟩
  | tail _ step ih =>
    obtain ⟨e, allowed, rfl⟩ := step
    cases e with
    | work e => exact ⟨.tail ih.1 ⟨e, allowed, rfl⟩, ih.2⟩
    | capture =>
      refine ⟨ih.1, fun image h => ?_⟩
      rcases List.mem_append.mp h with old | new
      · exact ih.2 image old
      · rw [List.mem_singleton.mp new]
        exact ih.1
    | restore i =>
      obtain ⟨image, taken⟩ := allowed
      refine ⟨?_, ih.2⟩
      simp only [apply, taken, Option.getD_some]
      exact ih.2 image (List.mem_of_getElem? taken)

/-- Across any captures and restores, the domain is exactly the effects the
current image records as applied, each applied once, in their order. A job
that completed after the capture is forgotten together with its effect, so
running it again applies its effect to a domain that does not have it. -/
theorem rewound_serial (valid : tm.Valid) {s : State ι ω ρ β σ}
    (reach : Star (Step tm body) ⟨Loops.State.initial start, []⟩ s) :
    s.current.domain = s.current.applied.foldr (fun x d => body x.2 d) start ∧
      (s.current.applied.map Prod.fst).Nodup :=
  Loops.serial_execution valid (rewound_was_reached reach).1

/-- A job the current image records as finished is not claimed again,
whether the image is the original or a restored one: a redelivered message
for it runs nothing. -/
theorem finished_not_rerun (valid : tm.Valid) {s : State ι ω ρ β σ}
    (reach : Star (Step tm body) ⟨Loops.State.initial start, []⟩ s)
    {j : Hub.Job.Job ι ω ρ β} (row : j ∈ s.current.table.jobs)
    (done : j.phase.terminal = true) (worker : ω) (now : Nat) :
    ¬ Allowed tm s (.work (.job (.claim j.id worker now))) :=
  Loops.redelivery_after_done_refused (Loops.Inv.reach valid (rewound_was_reached reach).1) row
    done worker now

end Timeline

end Hub.Runtime.Restore
