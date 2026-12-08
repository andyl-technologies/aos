import Hub.Effect

/-!
# What the final key's guard proves about the bytes

A direct upload ends by copying the verified staging object to the final key.
That copy is a PUT sent by the final key's mutation guard (`Hub.Effect`), so
it inherits everything the guard guarantees: one request at a time, a fence
while an outcome is unknown, and a sound settlement. This module adds the two
facts the upload protocol needs on top, both about a single key and both
consequences of the guard's own invariant.

**A receipt names bytes.** `Holds g incarnation upload body` says: the guard
has reached at least `incarnation`, and for as long as `incarnation` is still
the current one and no change is waiting to be recorded, the key holds an
object with upload version `upload` and exactly the digest and length of
`body`. When the guard records a PUT as stored, `Holds` is true of the
incarnation and upload version in the receipt and the body in the intent
(`record_holds`), and no later step of the guard falsifies it
(`Holds.apply`). A session that copies a receipt into its database row can
therefore keep relying on it: the row says which incarnation is its own, and
the key holds its bytes until the guard records a later change.

**The stamp identifies the intent's bytes.** The guard's PUT carries its
attempt number as object metadata. `Stamped` says an object that carries the
pending attempt's number has the pending intent's digest and length. This is
what lets a settlement that reads the stamp conclude which bytes are there.

The rest of the module is bookkeeping about single guard steps, stated once
here so that the upload protocol can treat a guard step as a black box: where
a pending intent came from (`pending_kept`), where a receipt came from
(`receipt_origin`), which steps touch the callers' records (`done_kept`,
`finish_done`), and that only a landing request changes the object
(`object_kept`).

## Theorems

* `Stamped.init`, `Stamped.apply`: every reachable guard state is stamped.
* `record_incarnation`, `Holds.record`: recording an outcome raises the
  incarnation exactly when the request took effect, and keeps every earlier
  claim.
* `Unanswered.init`, `Unanswered.apply`: the pending operation never already has a receipt.
* `Holds.apply`: once a receipt's bytes hold, every later guard step keeps the claim true.
* `record_holds`: recording a stored PUT establishes the claim for the receipt it writes.
* `pending_kept`: a pending intent after any step other than `begin` was pending
  before, with the same operation and bytes.
* `record_receipts`, `record_origin`, `receipt_origin`: a receipt after a step
  was there before, or records the intent that was pending, with its bytes.
* `Shaped.init`, `Shaped.apply`: a receipt that says deleted answers a deletion,
  so a PUT's receipt says stored or not performed.
* `done_kept`, `finish_done`: only `finish` and a database restore change the callers' records.
* `object_kept`: only a landing request changes what the key holds.
-/

namespace Hub.Upload

open Hub.Store (Body Object)
open Hub.Effect (Intent Kind Outcome Result Receipt Allowed apply observe)

/-! ## The stamp -/

/-- An object that carries the pending attempt's number has the pending
intent's digest and length. -/
structure Stamped (g : Effect.State) : Prop where
  /-- The pending intent is a PUT of exactly the bytes the stamped object
  has. -/
  body : ∀ i o, g.pending = some i → g.object = some o → o.stamp = i.attempt →
    i.kind = .put ⟨o.digest, o.size⟩

/-- A key nobody has written is stamped. -/
theorem Stamped.init : Stamped Effect.State.init :=
  ⟨fun _ _ h => nomatch h⟩

variable {cfg : Effect.Timing} {g : Effect.State}

/-- Every guard step keeps the stamp meaningful. -/
theorem Stamped.apply (inv : Effect.Inv cfg g) (st : Stamped g) {e : Effect.Event}
    (allowed : Allowed cfg g e) : Stamped (apply g e) := by
  refine ⟨fun j o hp ho hs => ?_⟩
  cases e with
  | «begin» id kind =>
    simp only [Effect.apply, Option.some.injEq] at hp ho
    subst hp
    have issued := inv.objectIssued o ho
    simp only at hs
    omega
  | dispatch =>
    obtain ⟨i, pending, _, _⟩ := allowed
    simp only [Effect.apply, pending, Option.some.injEq] at hp ho
    subst hp
    exact st.body i o pending ho hs
  | land attempt =>
    obtain ⟨f, flying, alive⟩ := allowed
    obtain ⟨i, pending, mine, _, kind, _⟩ := inv.liveFlight attempt f flying alive
    simp only [Effect.apply, flying] at hp ho
    rw [(Effect.State.land_kept g attempt f).1, pending] at hp
    cases hp
    cases hk : f.kind with
    | put body =>
      simp only [Effect.State.land, hk, Option.some.injEq] at ho
      subst ho
      rw [← kind, hk]
      rfl
    | delete reviewed => simp [Effect.State.land, hk] at ho
  | drop attempt => exact st.body j o hp ho hs
  | acknowledge =>
    obtain ⟨⟨i, pending⟩, _, out, landed⟩ := allowed
    simp only [Effect.apply, pending, landed, Effect.State.record_pending] at hp
    cases hp
  | replay id kind => exact st.body j o hp ho hs
  | crash => exact st.body j o hp ho hs
  | settle =>
    obtain ⟨i, pending, _⟩ := allowed
    simp only [Effect.apply, pending, Effect.State.record_pending] at hp
    cases hp
  | advance elapsed => exact st.body j o hp ho hs
  | finish id => exact st.body j o hp ho hs
  | release id =>
    cases hr : g.receipts id <;> simp only [Effect.apply, hr] at hp ho <;>
      exact st.body j o hp ho hs
  | retire id => exact st.body j o hp ho hs
  | restoreSql done => exact st.body j o hp ho hs

/-! ## A pending operation has no receipt -/

/-- The pending intent's operation has no receipt yet: an operation is
pending or answered, never both. -/
def Unanswered (g : Effect.State) : Prop :=
  ∀ p, g.pending = some p → g.receipts p.id = none

/-- A key nobody has written has no pending intent. -/
theorem Unanswered.init : Unanswered Effect.State.init :=
  fun _ h => nomatch h

/-- Every guard step keeps the pending operation unanswered. -/
theorem Unanswered.apply (un : Unanswered g) {e : Effect.Event} (allowed : Allowed cfg g e) :
    Unanswered (apply g e) := by
  intro p hp
  cases e with
  | «begin» id kind =>
    simp only [Effect.apply, Option.some.injEq] at hp
    subst hp
    exact allowed.2.1
  | dispatch =>
    obtain ⟨i, pending, _, _⟩ := allowed
    simp only [Effect.apply, pending, Option.some.injEq] at hp ⊢
    subst hp
    exact un i pending
  | land attempt =>
    obtain ⟨f, flying, _⟩ := allowed
    simp only [Effect.apply, flying] at hp ⊢
    rw [(Effect.State.land_kept g attempt f).1] at hp
    rw [(Effect.State.land_kept g attempt f).2.1]
    exact un p hp
  | drop attempt => exact un p hp
  | acknowledge =>
    obtain ⟨⟨i, pending⟩, _, out, landed⟩ := allowed
    simp only [Effect.apply, pending, landed, Effect.State.record_pending] at hp
    cases hp
  | replay id kind => exact un p hp
  | crash => exact un p hp
  | settle =>
    obtain ⟨i, pending, _⟩ := allowed
    simp only [Effect.apply, pending, Effect.State.record_pending] at hp
    cases hp
  | advance elapsed => exact un p hp
  | finish id => exact un p hp
  | release id =>
    obtain ⟨r, held, _, _⟩ := allowed
    simp only [Effect.apply, held] at hp ⊢
    have none_ := un p hp
    simp only [Map.set]
    split
    · rename_i same
      rw [same, held] at none_
      cases none_
    · exact none_
  | retire id =>
    simp only [Effect.apply, Map.erase] at hp ⊢
    split
    · rfl
    · exact un p hp
  | restoreSql done => exact un p hp

/-! ## What a receipt proves -/

/-- The guard has reached `incarnation`, and while that is still the current
incarnation and no change waits to be recorded, the key holds an object with
upload version `upload` and the digest and length of `body`. -/
def Holds (g : Effect.State) (incarnation upload : Nat) (body : Body) : Prop :=
  incarnation ≤ g.incarnation ∧
    (incarnation = g.incarnation → g.landed = none →
      ∃ o, g.object = some o ∧ o.upload = upload ∧ o.digest = body.digest ∧ o.size = body.size)

/-- Recording an outcome never lowers the incarnation, and raises it exactly
when the request took effect. -/
theorem record_incarnation (g : Effect.State) (i : Intent) (out : Option Outcome) :
    g.incarnation ≤ (g.record i out).incarnation ∧
      (out = none → (g.record i out).incarnation = g.incarnation ∧
        (g.record i out).object = g.object ∧ (g.record i out).landed = none) ∧
      (out ≠ none → (g.record i out).incarnation = g.incarnation + 1) := by
  cases out with
  | none => exact ⟨Nat.le_refl _, ⟨fun _ => ⟨rfl, rfl, rfl⟩, fun h => absurd rfl h⟩⟩
  | some o => exact ⟨Nat.le_succ _, ⟨fun h => (by cases h), fun _ => rfl⟩⟩

/-- A claim about the bytes survives recording an outcome. -/
theorem Holds.record (i : Intent) {out : Option Outcome} (truth : out = none → g.landed = none)
    {incarnation upload : Nat} {body : Body} (holds : Holds g incarnation upload body) :
    Holds (g.record i out) incarnation upload body := by
  obtain ⟨grown, same, more⟩ := record_incarnation g i out
  refine ⟨Nat.le_trans holds.1 grown, fun current _ => ?_⟩
  cases out with
  | none =>
    obtain ⟨inc, obj, _⟩ := same rfl
    rw [inc] at current
    rw [obj]
    exact holds.2 current (truth rfl)
  | some o =>
    have next := more (fun h => by cases h)
    have le := holds.1
    omega

/-- Once a receipt's bytes hold, every later guard step keeps the claim
true: either the object is untouched, or a change is waiting to be recorded,
or the incarnation has moved on. -/
theorem Holds.apply (inv : Effect.Inv cfg g) {e : Effect.Event} (allowed : Allowed cfg g e)
    {incarnation upload : Nat} {body : Body} (holds : Holds g incarnation upload body) :
    Holds (apply g e) incarnation upload body := by
  cases e with
  | «begin» id kind => exact holds
  | dispatch =>
    obtain ⟨i, pending, _, _⟩ := allowed
    simp only [Effect.apply, pending]
    exact holds
  | land attempt =>
    obtain ⟨f, flying, alive⟩ := allowed
    obtain ⟨i, pending, mine, _, _, _⟩ := inv.liveFlight attempt f flying alive
    simp only [Effect.apply, flying]
    refine ⟨by rw [(Effect.State.land_kept g attempt f).2.2.2.2.1]; exact holds.1, fun _ quiet => ?_⟩
    exfalso
    cases hk : f.kind <;> simp [Effect.State.land, hk, pending, mine] at quiet
  | drop attempt => exact holds
  | acknowledge =>
    obtain ⟨⟨i, pending⟩, _, out, landed⟩ := allowed
    simp only [Effect.apply, pending, landed]
    exact holds.record i (fun h => by cases h)
  | replay id kind => exact holds
  | crash => exact holds
  | settle =>
    obtain ⟨i, pending, _⟩ := allowed
    simp only [Effect.apply, pending]
    refine holds.record i (fun seen => ?_)
    cases landed : g.landed with
    | none => rfl
    | some out =>
      obtain ⟨j, hj, _, _, _, saw⟩ := inv.effect out landed
      rw [pending] at hj
      cases hj
      rw [seen] at saw
      cases saw
  | advance elapsed => exact holds
  | finish id => exact holds
  | release id =>
    cases hr : g.receipts id <;> simp only [Effect.apply, hr] <;> exact holds
  | retire id => exact holds
  | restoreSql done => exact holds

/-- Recording a PUT as stored establishes the claim for the receipt it
writes: the new incarnation holds the intent's bytes as the upload version
the settlement or the reply reported. -/
theorem record_holds (st : Stamped g) {i : Intent} (pending : g.pending = some i)
    {body : Body} (kind : i.kind = .put body) {upload : Nat}
    (seen : observe i g.object = some (.stored upload)) :
    Holds (g.record i (some (.stored upload))) (g.incarnation + 1) upload body := by
  refine ⟨Nat.le_refl _, fun _ _ => ?_⟩
  unfold observe at seen
  cases hd : i.dispatched with
  | none => simp [hd] at seen
  | some sent =>
    cases ho : g.object with
    | none => simp [hd, kind, ho] at seen
    | some o =>
      simp only [hd, kind, ho] at seen
      split at seen
      · rename_i stamped
        simp only [Option.some.injEq, Outcome.stored.injEq] at seen
        have bytes := st.body i o pending ho stamped
        rw [kind] at bytes
        simp only [Kind.put.injEq] at bytes
        refine ⟨o, ho, seen, ?_, ?_⟩
        · rw [bytes]
        · rw [bytes]
      · cases seen

/-! ## Single guard steps -/

/-- A pending intent after any step other than `begin` was pending before the
step, for the same operation and the same bytes. -/
theorem pending_kept {e : Effect.Event} (notBegin : ∀ id kind, e ≠ .begin id kind)
    (allowed : Allowed cfg g e) {p : Intent} (hp : (apply g e).pending = some p) :
    ∃ q, g.pending = some q ∧ q.id = p.id ∧ q.kind = p.kind := by
  cases e with
  | «begin» id kind => exact absurd rfl (notBegin id kind)
  | dispatch =>
    obtain ⟨i, pending, _, _⟩ := allowed
    simp only [Effect.apply, pending, Option.some.injEq] at hp
    subst hp
    exact ⟨i, pending, rfl, rfl⟩
  | land attempt =>
    obtain ⟨f, flying, _⟩ := allowed
    simp only [Effect.apply, flying] at hp
    rw [(Effect.State.land_kept g attempt f).1] at hp
    exact ⟨p, hp, rfl, rfl⟩
  | drop attempt => exact ⟨p, hp, rfl, rfl⟩
  | acknowledge =>
    obtain ⟨⟨i, pending⟩, _, out, landed⟩ := allowed
    simp only [Effect.apply, pending, landed, Effect.State.record_pending] at hp
    cases hp
  | replay id kind => exact ⟨p, hp, rfl, rfl⟩
  | crash => exact ⟨p, hp, rfl, rfl⟩
  | settle =>
    obtain ⟨i, pending, _⟩ := allowed
    simp only [Effect.apply, pending, Effect.State.record_pending] at hp
    cases hp
  | advance elapsed => exact ⟨p, hp, rfl, rfl⟩
  | finish id => exact ⟨p, hp, rfl, rfl⟩
  | release id =>
    cases hr : g.receipts id <;> simp only [Effect.apply, hr] at hp <;> exact ⟨p, hp, rfl, rfl⟩
  | retire id => exact ⟨p, hp, rfl, rfl⟩
  | restoreSql done => exact ⟨p, hp, rfl, rfl⟩

/-- Where a receipt came from. -/
inductive Origin (g t : Effect.State) (id : Effect.OpId) (rc : Receipt) : Prop where
  /-- It was there before the step, naming the same request and result. -/
  | kept (was : Receipt) (held : g.receipts id = some was) (kind : was.kind = rc.kind)
      (result : was.result = rc.result)
  /-- The step recorded the pending intent, whose request it names; if the
  result is a stored PUT, its bytes hold. -/
  | recorded (p : Intent) (pending : g.pending = some p) (mine : p.id = id)
      (kind : rc.kind = p.kind)
      (holds : ∀ incarnation upload body, rc.result = .stored incarnation upload →
        p.kind = .put body → Holds t incarnation upload body)
      (shape : ∀ incarnation, rc.result = .deleted incarnation →
        ∃ reviewed, p.kind = .delete reviewed)

/-- The receipts after recording an outcome: the intent's own, and every
other as it was. -/
theorem record_receipts (g : Effect.State) (i : Intent) (out : Option Outcome) (id : Effect.OpId) :
    (g.record i out).receipts id =
      if id = i.id then
        some ⟨i.kind, (match out with
          | some o => o.result (g.incarnation + 1)
          | none => .notPerformed), none⟩
      else g.receipts id := by
  cases out <;> simp [Effect.State.record, Map.set]

/-- The receipt a recorded outcome writes, traced to the pending intent. -/
theorem record_origin (st : Stamped g) {i : Intent} (pending : g.pending = some i)
    {out : Option Outcome} (seen : observe i g.object = out) {id : Effect.OpId} {rc : Receipt}
    (held : (g.record i out).receipts id = some rc) : Origin g (g.record i out) id rc := by
  rw [record_receipts] at held
  split at held
  · rename_i same
    simp only [Option.some.injEq] at held
    subst held
    refine .recorded i pending same.symm rfl (fun incarnation upload body stored kind => ?_)
      (fun incarnation deleted => ?_)
    · cases out with
      | none => cases stored
      | some o =>
        cases o with
        | deleted => cases stored
        | stored up =>
          simp only [Outcome.result, Result.stored.injEq] at stored
          obtain ⟨rfl, rfl⟩ := stored
          exact record_holds st pending kind seen
    · cases out with
      | none => cases deleted
      | some o =>
        cases o with
        | stored up => cases deleted
        | deleted =>
          cases hk : i.kind with
          | delete reviewed => exact ⟨reviewed, rfl⟩
          | put body =>
            unfold observe at seen
            cases hd : i.dispatched <;> cases ho : g.object <;> simp [hd, hk, ho] at seen
  · exact .kept rc held rfl rfl

/-- A receipt held after a guard step was held before it with the same
request and result, or was written by the step for the intent that was
pending, in which case a stored result comes with its bytes. -/
theorem receipt_origin (inv : Effect.Inv cfg g) (st : Stamped g) {e : Effect.Event}
    (allowed : Allowed cfg g e) {id : Effect.OpId} {rc : Receipt}
    (held : (apply g e).receipts id = some rc) : Origin g (apply g e) id rc := by
  cases e with
  | «begin» id' kind => exact .kept rc held rfl rfl
  | dispatch =>
    obtain ⟨i, pending, _, _⟩ := allowed
    simp only [Effect.apply, pending] at held
    exact .kept rc held rfl rfl
  | land attempt =>
    obtain ⟨f, flying, _⟩ := allowed
    simp only [Effect.apply, flying] at held
    rw [(Effect.State.land_kept g attempt f).2.1] at held
    exact .kept rc held rfl rfl
  | drop attempt => exact .kept rc held rfl rfl
  | acknowledge =>
    obtain ⟨⟨i, pending⟩, _, out, landed⟩ := allowed
    obtain ⟨j, hj, _, _, _, saw⟩ := inv.effect out landed
    rw [pending] at hj
    cases hj
    simp only [Effect.apply, pending, landed] at held ⊢
    exact record_origin st pending saw held
  | replay id' kind => exact .kept rc held rfl rfl
  | crash => exact .kept rc held rfl rfl
  | settle =>
    obtain ⟨i, pending, _⟩ := allowed
    simp only [Effect.apply, pending] at held ⊢
    exact record_origin st pending rfl held
  | advance elapsed => exact .kept rc held rfl rfl
  | finish id' => exact .kept rc held rfl rfl
  | release id' =>
    cases hr : g.receipts id' with
    | none =>
      simp only [Effect.apply, hr] at held
      exact .kept rc held rfl rfl
    | some r =>
      simp only [Effect.apply, hr, Map.set] at held
      split at held
      · rename_i same
        simp only [Option.some.injEq] at held
        subst held
        exact .kept r (same ▸ hr) rfl rfl
      · exact .kept rc held rfl rfl
  | retire id' =>
    simp only [Effect.apply, Map.erase] at held
    split at held
    · cases held
    · exact .kept rc held rfl rfl
  | restoreSql done => exact .kept rc held rfl rfl

/-- A receipt that says *deleted* answers a deletion. In particular a PUT's
receipt says *stored* or *not performed*. -/
def Shaped (g : Effect.State) : Prop :=
  ∀ id rc incarnation, g.receipts id = some rc → rc.result = .deleted incarnation →
    ∃ reviewed, rc.kind = .delete reviewed

/-- A key nobody has written has no receipts. -/
theorem Shaped.init : Shaped Effect.State.init :=
  fun _ _ _ h => nomatch h

/-- Every guard step keeps receipts shaped like their requests. -/
theorem Shaped.apply (inv : Effect.Inv cfg g) (st : Stamped g) (sh : Shaped g)
    {e : Effect.Event} (allowed : Allowed cfg g e) : Shaped (apply g e) := by
  intro id rc incarnation held deleted
  cases receipt_origin inv st allowed held with
  | kept was before kind result =>
    obtain ⟨reviewed, deletion⟩ := sh id was incarnation before (result.trans deleted)
    exact ⟨reviewed, kind ▸ deletion⟩
  | recorded p pending mine kind holds shape =>
    obtain ⟨reviewed, deletion⟩ := shape incarnation deleted
    exact ⟨reviewed, kind.trans deletion⟩

/-- Whether an event writes the callers' records. -/
def writesDone : Effect.Event → Bool
  | .finish _ | .restoreSql _ => true
  | _ => false

/-- Only `finish` and a database restore change the callers' records. -/
theorem done_kept {e : Effect.Event} (quiet : writesDone e = false) (allowed : Allowed cfg g e) :
    (apply g e).done = g.done := by
  cases e with
  | finish id => cases quiet
  | restoreSql done => cases quiet
  | dispatch =>
    obtain ⟨i, pending, _, _⟩ := allowed
    simp only [Effect.apply, pending]
  | land attempt =>
    obtain ⟨f, flying, _⟩ := allowed
    simp only [Effect.apply, flying]
    exact (Effect.State.land_kept g attempt f).2.2.1
  | acknowledge =>
    obtain ⟨⟨i, pending⟩, _, out, landed⟩ := allowed
    simp only [Effect.apply, pending, landed]
    rfl
  | settle =>
    obtain ⟨i, pending, _⟩ := allowed
    simp only [Effect.apply, pending]
    cases observe i g.object <;> rfl
  | release id => cases hr : g.receipts id <;> simp only [Effect.apply, hr]
  | «begin» id kind => rfl
  | drop attempt => rfl
  | replay id kind => rfl
  | crash => rfl
  | advance elapsed => rfl
  | retire id => rfl

/-- `finish` marks one operation's record terminal and no other. -/
theorem finish_done (g : Effect.State) (id other : Effect.OpId)
    (marked : (apply g (.finish id)).done other = true) : other = id ∨ g.done other = true := by
  simp only [Effect.apply] at marked
  split at marked
  · rename_i same
    exact .inl same
  · exact .inr marked

/-- Only a landing request changes what the key holds. -/
theorem object_kept {e : Effect.Event} (notLand : ∀ attempt, e ≠ .land attempt)
    (allowed : Allowed cfg g e) : (apply g e).object = g.object := by
  cases e with
  | land attempt => exact absurd rfl (notLand attempt)
  | dispatch =>
    obtain ⟨i, pending, _, _⟩ := allowed
    simp only [Effect.apply, pending]
  | acknowledge =>
    obtain ⟨⟨i, pending⟩, _, out, landed⟩ := allowed
    simp only [Effect.apply, pending, landed]
    rfl
  | settle =>
    obtain ⟨i, pending, _⟩ := allowed
    simp only [Effect.apply, pending]
    cases observe i g.object <;> rfl
  | release id => cases hr : g.receipts id <;> simp only [Effect.apply, hr]
  | «begin» id kind => rfl
  | drop attempt => rfl
  | replay id kind => rfl
  | crash => rfl
  | advance elapsed => rfl
  | finish id => rfl
  | retire id => rfl
  | restoreSql done => rfl

end Hub.Upload
