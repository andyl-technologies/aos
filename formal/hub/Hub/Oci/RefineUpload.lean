import Hub.Oci.Join
import Hub.Oci.Upload

/-!
# An upload session joined to the registry

`Hub.Oci.Upload` specifies one upload session on its own: chunks, the
completion claim, the quota reservation. `Hub.Oci.Gc` specifies the registry
a session pushes into: the materialization claim on a digest, the canonical
object, the catalog row, the roots. This module runs the two as one machine
over one registry state and proves that every step of the session is zero or
more steps of the registry, so the registry's theorems hold of a session's
push.

## Which registry statements a session step carries

A session has an identity (`id`), the digest it uploads, the placement it
writes to, and the children its manifest names. From its first step to its
last it holds an **upload root** `⟨upload, id, digest⟩` in the registry. The
root is what keeps a digest that is already catalogued from being collected
while a session is about to link to it.

```text
 session step                   registry statements, in the same transaction
 ----------------------------   -------------------------------------------------
 claim (digest not catalogued)  claim digest            (the session now `owns`)
 claim (digest catalogued)      none                    (the push will deduplicate)
 send                           send digest placement   (a write request, in flight)
 materialize (claim holder)     land                    (its request is the oldest)
 materialize (deduplicating)    none                    (the row exists already)
 finish, not deduplicated       catalog digest ...; dropRoot upload id digest
 finish, deduplicated           [releaseClaim digest;] dropRoot upload id digest
 cancel, fail                   [releaseClaim digest;] dropRoot upload id digest
 every other step               none
```

`owns` is a column of the session row: whether this session took the
materialization claim. A session that does not own the claim cannot insert
the row; it can only finish deduplicated, and only when the row exists.

A step is allowed when the session's own guard holds (`Hub.Oci.Upload.guard`)
*and* every registry statement it carries is allowed, in order. So a `claim`
is refused while a run holds the registry lock, and a `finish` is refused
while a child of the manifest is missing. The statements that end a session
without a row are quiet in the registry's sense and are never refused
(`closing_runs`), so a session can always end (`can_terminate`).

## Other parties

`Event.wire x` is a step of any other party. `foreign` says which: every
step except removing this session's root, and, while this session owns the
claim, releasing that claim or inserting the row under it. Those three are
this session's own statements; nobody else takes them. `Hub.Oci.Registry`
discharges that for the composite.

## What the session and the registry agree on

`Agree` is the coupling invariant:

* a session that has not ended holds its root;
* a session that owns the claim is completing, and the claim exists;
* once the canonical object is written, the claim records a write on the
  session's placement, which is what the catalog insert requires;
* a completing session that does not own the claim has the row to link to;
* an active session has taken no claim.

## Results

* `refines`: every step is zero or more steps of `Hub.Oci.Wire`, and so of
  `Hub.Oci.Gc`.
* `session_step`: the session's part of every step is a step of
  `Hub.Oci.Upload` or leaves the session as it was, so `Hub.Oci.Upload.Inv`
  and every theorem of that module holds here (`Inv.joined`).
* `finish_present`: **a push that returned success leaves its content
  catalogued and present.** After an accepted `finish`, deduplicated or not,
  the digest has an active row and its object is stored on every placement
  the row records.
* `live_session_protects`: while a session has not ended, the row of its
  digest, if there is one, is active and present, and no run can take it.

## What backs each guard

The session statements are those of `Hub.Oci.Upload.guards`; the registry
statements are those of `Hub.Oci.guards`. They run in one transaction, which
locks the session row first, then the registry state row.

## Theorems

* `run_nil`, `run_cons`: what a list of registry statements that all commit
  did.
* `refines`, `Inv.registry`: steps and the registry invariant.
* `session_step`, `Inv.joined`: the session's own invariant.
* `Agree.initial`, `Agree.wire`, `Agree.step`, `Agree.reach`: the coupling
  invariant.
* `finish_present`, `live_session_protects`: what a push guarantees.
* `closing_runs`, `claim_runs`, `finish_runs`: when the registry accepts a
  session's statements.
* `can_terminate`: every session can end.
* `finished_by_finish`: a session becomes complete only by its own `finish`.
-/

namespace Hub.Oci.Refine.Upload

open Hub.Oci

/-! ## State -/

/-- One upload session and the registry it pushes into. -/
structure State where
  /-- The registry and its write requests in flight. -/
  wire : Wire.State
  /-- The session identity, which is the source of its upload root. -/
  id : Nat
  /-- The digest the session uploads. -/
  digest : Nat
  /-- The placement the session writes the canonical object to. -/
  placement : Nat
  /-- The digests the uploaded manifest names; empty for a layer. -/
  children : List Nat
  /-- Whether this session took the materialization claim on its digest. -/
  owns : Bool
  /-- The session itself. -/
  up : Oci.Upload.State

/-- The registry. -/
def State.reg (s : State) : Oci.State :=
  s.wire.reg

/-- The root the session holds while it has not ended. -/
def State.root (s : State) : Root :=
  ⟨.upload, s.id, s.digest⟩

/-- A session just begun over a registry: its root is added in the
transaction that creates the session row. -/
def State.opened (wire : Wire.State) (id digest placement : Nat) (children : List Nat)
    (expires : Nat) : State :=
  { wire := { wire with reg := Oci.apply wire.reg (.addRoot .upload id digest) }
    id, digest, placement, children, owns := false, up := Oci.Upload.State.initial expires }

/-- One step. -/
inductive Event where
  /-- A step of the session, taken at the actor's reading `now`. -/
  | step (e : Oci.Upload.Event) (now : Nat)
  /-- The claim holder sends the write of the canonical object. -/
  | send
  /-- A step of any other party of the registry. -/
  | wire (x : Wire.Event)
  deriving DecidableEq, Repr

/-! ## The registry statements a step carries -/

/-- The statements that end a session without inserting a row: release the
claim if the session owns it, and remove the root. -/
def closing (s : State) (now : Nat) : List Wire.Event :=
  (if s.owns then [.gc (.releaseClaim s.digest)] else []) ++
    [.gc (.dropRoot .upload s.id s.digest now)]

/-- The registry statements a session step carries, in order. -/
def emit (s : State) (now : Nat) : Oci.Upload.Event → List Wire.Event
  | .claim _ _ => if (s.reg.blobs s.digest).isSome then [] else [.gc (.claim s.digest)]
  | .materialize => if s.owns then [.land] else []
  | .finish _ _ true => closing s now
  | .finish _ _ false =>
    [.gc (.catalog s.digest s.children [s.placement] s.up.uploaded now),
      .gc (.dropRoot .upload s.id s.digest now)]
  | .cancel | .fail _ => closing s now
  | _ => []

/-- What a session step requires of the joined state beyond its own guard
and its registry statements.

* `materialize`: for the claim holder, its request is the oldest in flight
  and lands; for a session that found the digest catalogued, the row exists,
  so the canonical object is the one already written and nothing is sent.
* `finish`, deduplicated: the row exists.
* `finish`, not deduplicated: the session owns the claim. -/
def extra (s : State) : Oci.Upload.Event → Bool
  | .materialize =>
    if s.owns then s.wire.flight.head? == some (s.placement, s.digest)
    else (s.reg.blobs s.digest).isSome
  | .finish _ _ true => (s.reg.blobs s.digest).isSome
  | .finish _ _ false => s.owns
  | _ => true

/-- Whether the session owns the claim after a step. -/
def ownsAfter (s : State) : Oci.Upload.Event → Bool
  | .claim _ _ => !(s.reg.blobs s.digest).isSome
  | .finish _ _ _ | .cancel | .fail _ => false
  | _ => s.owns

/-- Which steps other parties may take: all but this session's own registry
statements. -/
def foreign (s : State) : Wire.Event → Bool
  | .gc (.dropRoot kind source d _) => !(kind == .upload && source == s.id && d == s.digest)
  | .gc (.releaseClaim d) => !(s.owns && d == s.digest)
  | .gc (.catalog d _ _ _ _) => !(s.owns && d == s.digest)
  | _ => true

/-- The state after a step, or nothing when the step is refused. -/
def next (tm : Oci.Upload.Timing) (s : State) : Event → Option State
  | .step e now =>
    if Oci.Upload.guard s.up e && extra s e then
      (Wire.run s.wire (emit s now e)).map fun w =>
        { s with wire := w, owns := ownsAfter s e, up := Oci.Upload.apply tm s.up e }
    else none
  | .send =>
    if s.owns && s.up.phase == .completing && Wire.guard s.wire (.send s.digest s.placement) then
      some { s with wire := Wire.apply s.wire (.send s.digest s.placement) }
    else none
  | .wire x =>
    if Wire.guard s.wire x && foreign s x then some { s with wire := Wire.apply s.wire x }
    else none

/-- One step of the session joined to the registry. -/
def Step (tm : Oci.Upload.Timing) (s t : State) : Prop :=
  ∃ ev, next tm s ev = some t

/-! ## Running registry statements -/

/-- An empty list of statements changes nothing. -/
theorem run_nil {w w' : Wire.State} : Wire.run w [] = some w' ↔ w' = w := by
  simp [Wire.run, eq_comm]

/-- A list of statements commits when its first is allowed and the rest
commit after it. -/
theorem run_cons {w w' : Wire.State} {x : Wire.Event} {rest : List Wire.Event} :
    Wire.run w (x :: rest) = some w' ↔
      Wire.Allowed w x ∧ Wire.run (Wire.apply w x) rest = some w' := by
  simp only [Wire.run, Wire.Allowed]
  cases Wire.guard w x <;> simp

variable {tm : Oci.Upload.Timing} {s : State}

/-! ## Refinement -/

/-- **Every step is zero or more steps of the registry.** -/
theorem refines {t : State} (step : Step tm s t) : Star Wire.Step s.wire t.wire := by
  obtain ⟨ev, done⟩ := step
  cases ev with
  | step e now =>
    simp only [next] at done
    split at done
    · obtain ⟨w, ran, rfl⟩ := Option.map_eq_some_iff.mp done
      exact Wire.run_reaches _ _ _ ran
    · cases done
  | send =>
    simp only [next] at done
    split at done
    · next ok =>
      simp only [Bool.and_eq_true] at ok
      cases done
      exact .single ⟨_, ok.2, rfl⟩
    · cases done
  | wire x =>
    simp only [next] at done
    split at done
    · next ok =>
      simp only [Bool.and_eq_true] at ok
      cases done
      exact .single ⟨x, ok.1, rfl⟩
    · cases done

/-- The registry invariant holds after every step. -/
theorem Inv.registry {t : State} (inv : Oci.Inv s.reg) (step : Step tm s t) : Oci.Inv t.reg :=
  Wire.Inv.wire (refines step) inv

/-- The session's part of every step is a step of `Hub.Oci.Upload`, or
leaves the session as it was. -/
theorem session_step {t : State} (step : Step tm s t) :
    Oci.Upload.Step tm s.up t.up ∨ t.up = s.up := by
  obtain ⟨ev, done⟩ := step
  cases ev with
  | step e now =>
    simp only [next] at done
    split at done
    · next ok =>
      simp only [Bool.and_eq_true] at ok
      obtain ⟨w, _, rfl⟩ := Option.map_eq_some_iff.mp done
      exact .inl ⟨e, ok.1, rfl⟩
    · cases done
  | send =>
    simp only [next] at done
    split at done
    · cases done; exact .inr rfl
    · cases done
  | wire x =>
    simp only [next] at done
    split at done
    · cases done; exact .inr rfl
    · cases done

/-- The session invariant of `Hub.Oci.Upload` holds after every step of the
joined machine, so every theorem of that module holds of a joined session. -/
theorem Inv.joined {t : State} (inv : Oci.Upload.Inv s.up) (step : Step tm s t) :
    Oci.Upload.Inv t.up := by
  rcases session_step step with moved | same
  · exact inv.step moved
  · rw [same]; exact inv

/-! ## The coupling invariant -/

/-- What the session and the registry agree on. -/
structure Agree (s : State) : Prop where
  /-- A session that has not ended holds its root. -/
  root : s.up.phase.terminal = false → s.root ∈ s.reg.roots
  /-- A session that owns the claim is completing, and the claim exists. -/
  claim : s.owns = true → s.up.phase = .completing ∧ (s.reg.claims s.digest).isSome = true
  /-- Once the canonical object is written under the session's claim, the
  claim records a write on the session's placement. -/
  wrote : s.owns = true → s.up.canonical = true →
    ∃ wrote w, s.reg.claims s.digest = some wrote ∧ (s.placement, w) ∈ wrote
  /-- A completing session that does not own the claim has the row to link
  to. -/
  dedup : s.up.phase = .completing → s.owns = false → (s.reg.blobs s.digest).isSome = true
  /-- An active session has taken no claim and written no canonical
  object. -/
  fresh : s.up.phase = .active → s.owns = false ∧ s.up.canonical = false ∧ s.up.claim = 0

/-- A session just opened agrees with the registry. -/
theorem Agree.initial (wire : Wire.State) (id digest placement : Nat) (children : List Nat)
    (expires : Nat) : Agree (State.opened wire id digest placement children expires) where
  root := fun _ => List.mem_cons_self
  claim := fun h => by cases h
  wrote := fun h => by cases h
  dedup := fun h => by cases h
  fresh := fun _ => ⟨rfl, rfl, rfl⟩

/-- A rooted row is still there after a registry step. -/
theorem rooted_row_kept {reg : Oci.State} (inv : Oci.Inv reg) {e : Oci.Event}
    (ok : Oci.Allowed reg e) {d : Nat} (isRooted : rooted reg.roots d = true)
    (had : (reg.blobs d).isSome = true) : ((Oci.apply reg e).blobs d).isSome = true := by
  obtain ⟨row, hb⟩ := Option.isSome_iff_exists.mp had
  rcases row_kept inv ok hb with ⟨after, ha, _⟩ | ⟨_, gone, _⟩
  · simp [ha]
  · have live := protected_active inv hb (.inl isRooted)
    rw [live] at gone
    cases gone

/-- The agreement survives one registry step that is not one of the
session's own statements, whatever happens to the requests in flight. -/
theorem Agree.reg_step (inv : Oci.Inv s.reg) (agree : Agree s) {e : Oci.Event}
    (ok : Oci.Allowed s.reg e)
    (notDrop : ∀ now, e ≠ .dropRoot .upload s.id s.digest now)
    (notRelease : s.owns = true → e ≠ .releaseClaim s.digest)
    (notCatalog : s.owns = true → ∀ children placed size now,
      e ≠ .catalog s.digest children placed size now)
    (flight : List (Nat × Nat)) :
    Agree { s with wire := { reg := Oci.apply s.reg e, flight } } where
  root := by
    intro live
    rcases root_kept (e := e) (agree.root live) with
      kept | ⟨now, dropped⟩ | ⟨_, _, _, _, _, _, owned, _⟩
    · exact kept
    · exact absurd dropped (notDrop now)
    · cases owned
  claim := by
    intro owns
    obtain ⟨phase, held⟩ := agree.claim owns
    obtain ⟨wrote, hc⟩ := Option.isSome_iff_exists.mp held
    obtain ⟨wrote', hc', _⟩ := claim_wrote_kept ok hc (notRelease owns) (notCatalog owns)
    exact ⟨phase, by show ((Oci.apply s.reg e).claims s.digest).isSome = true; simp [hc']⟩
  wrote := by
    intro owns written
    obtain ⟨wrote, w, hc, mem⟩ := agree.wrote owns written
    obtain ⟨wrote', hc', sub⟩ := claim_wrote_kept ok hc (notRelease owns) (notCatalog owns)
    exact ⟨wrote', w, hc', sub _ mem⟩
  dedup := by
    intro completing other
    have live : s.up.phase.terminal = false := by rw [completing]; rfl
    exact rooted_row_kept inv ok (rooted_iff.mpr ⟨s.root, agree.root live, rfl⟩)
      (agree.dedup completing other)
  fresh := agree.fresh

/-- **The agreement survives a step of any other party.** -/
theorem Agree.wire (inv : Oci.Inv s.reg) (agree : Agree s) {x : Wire.Event}
    (ok : Wire.Allowed s.wire x) (other : foreign s x = true) :
    Agree { s with wire := Wire.apply s.wire x } := by
  cases x with
  | gc e =>
    simp only [Wire.Allowed, Wire.guard, Bool.and_eq_true] at ok
    refine agree.reg_step inv ok.1 ?_ ?_ ?_ s.wire.flight
    · rintro now rfl
      simp [foreign] at other
    · rintro owns rfl
      simp [foreign, owns] at other
    · rintro owns children placed size now rfl
      simp [foreign, owns] at other
  | send d p => exact ⟨agree.root, agree.claim, agree.wrote, agree.dedup, agree.fresh⟩
  | land =>
    simp only [Wire.apply]
    split
    · next p d rest _ =>
      refine agree.reg_step inv (Wire.landing_allowed s.wire.reg p d) ?_ ?_ ?_ rest <;>
        (intros; unfold Wire.landing; split <;> simp)
    · exact agree
  | lapse => exact ⟨agree.root, agree.claim, agree.wrote, agree.dedup, agree.fresh⟩

/-- What a session step that carries no registry statement and does not end
or claim the session leaves alone. -/
def Quiet : Oci.Upload.Event → Prop
  | .intend | .land _ | .record _ | .timeout _ | .append _ _ _ | .renew _ _ | .takeover _ _
  | .clean _ | .crash => True
  | _ => False

/-- A quiet session step keeps the phase and the canonical flag, and keeps
the claim number unless the session is completing. -/
theorem quiet_keeps {up : Oci.Upload.State} {e : Oci.Upload.Event} (quiet : Quiet e)
    (ok : Oci.Upload.Allowed up e) :
    (Oci.Upload.apply tm up e).phase = up.phase ∧
      (Oci.Upload.apply tm up e).canonical = up.canonical ∧
      (up.phase = .active → (Oci.Upload.apply tm up e).claim = up.claim) := by
  cases e <;> simp only [Quiet] at quiet
  case timeout k =>
    simp only [Oci.Upload.apply]
    split <;> exact ⟨rfl, rfl, fun _ => rfl⟩
  case takeover now work =>
    simp only [Oci.Upload.Allowed, Oci.Upload.guard, Bool.and_eq_true, beq_iff_eq] at ok
    refine ⟨rfl, rfl, fun active => ?_⟩
    rw [ok.1] at active
    cases active
  all_goals exact ⟨rfl, rfl, fun _ => rfl⟩

/-- **Every step preserves the agreement.** -/
theorem Agree.step {t : State} (inv : Oci.Inv s.reg) (agree : Agree s) (step : Step tm s t) :
    Agree t := by
  obtain ⟨ev, done⟩ := step
  cases ev with
  | wire x =>
    simp only [next] at done
    split at done
    · next ok =>
      simp only [Bool.and_eq_true] at ok
      cases done
      exact agree.wire inv ok.1 ok.2
    · cases done
  | send =>
    simp only [next] at done
    split at done
    · cases done
      exact ⟨agree.root, agree.claim, agree.wrote, agree.dedup, agree.fresh⟩
    · cases done
  | step e now =>
    simp only [next] at done
    split at done
    case isFalse => cases done
    next ok =>
    simp only [Bool.and_eq_true] at ok
    obtain ⟨allowed, more⟩ := ok
    obtain ⟨w, ran, rfl⟩ := Option.map_eq_some_iff.mp done
    -- A step that ends the session leaves nothing to agree on.
    have ended : ∀ (w : Wire.State) (up : Oci.Upload.State), up.phase.terminal = true →
        Agree { s with wire := w, owns := false, up := up } := by
      intro w up done
      refine ⟨fun live => ?_, fun h => (by cases h), fun h => (by cases h), fun completing => ?_,
        fun active => ?_⟩
      · rw [done] at live; cases live
      · rw [show up.phase = .completing from completing] at done; cases done
      · rw [show up.phase = .active from active] at done; cases done
    -- A quiet step changes neither the registry nor what is agreed.
    have quiet : Quiet e → emit s now e = [] → ownsAfter s e = s.owns →
        Agree { s with wire := w, owns := ownsAfter s e, up := Oci.Upload.apply tm s.up e } := by
      intro isQuiet none same
      rw [none] at ran
      rw [run_nil.mp ran, same]
      obtain ⟨phase, canonical, claim⟩ := quiet_keeps (tm := tm) isQuiet allowed
      refine ⟨fun live => agree.root (by rw [← phase]; exact live),
        fun owns => ⟨phase.trans (agree.claim owns).1, (agree.claim owns).2⟩,
        fun owns written => agree.wrote owns (by rw [← canonical]; exact written),
        fun completing => agree.dedup (by rw [← phase]; exact completing), fun active => ?_⟩
      have was : s.up.phase = .active := by rw [← phase]; exact active
      obtain ⟨notOwner, unwritten, unclaimed⟩ := agree.fresh was
      exact ⟨notOwner, canonical.trans unwritten, (claim was).trans unclaimed⟩
    cases e with
    | intend => exact quiet trivial rfl rfl
    | land k => exact quiet trivial rfl rfl
    | record k => exact quiet trivial rfl rfl
    | timeout k => exact quiet trivial rfl rfl
    | append k offset size => exact quiet trivial rfl rfl
    | renew claim at_ => exact quiet trivial rfl rfl
    | takeover at_ work => exact quiet trivial rfl rfl
    | clean k => exact quiet trivial rfl rfl
    | crash => exact quiet trivial rfl rfl
    | cancel => exact ended w _ rfl
    | fail at_ => exact ended w _ rfl
    | finish claim at_ deduplicated => exact ended w _ rfl
    | claim at_ work =>
      simp only [Oci.Upload.guard, beq_iff_eq] at allowed
      obtain ⟨notOwner, unwritten, _⟩ := agree.fresh allowed
      have live : s.up.phase.terminal = false := by rw [allowed]; rfl
      cases exists_ : (s.reg.blobs s.digest).isSome with
      | true =>
        simp only [emit, exists_, ite_true] at ran
        rw [run_nil.mp ran]
        refine ⟨fun _ => agree.root live, fun owns => ?_, fun owns => ?_, fun _ _ => exists_,
          fun active => by cases active⟩ <;>
          simp [ownsAfter, exists_] at owns
      | false =>
        simp only [emit, exists_] at ran
        obtain ⟨_, rest⟩ := run_cons.mp ran
        rw [run_nil.mp rest]
        refine ⟨fun _ => agree.root live, fun _ => ⟨rfl, ?_⟩, fun _ written => ?_, fun _ owns => ?_,
          fun active => by cases active⟩
        · show ((s.reg.claims.set s.digest []) s.digest).isSome = true
          simp
        · rw [show (Oci.Upload.apply tm s.up (.claim at_ work)).canonical = s.up.canonical from rfl,
            unwritten] at written
          cases written
        · simp [ownsAfter, exists_] at owns
    | materialize =>
      simp only [Oci.Upload.guard, decide_eq_true_eq] at allowed
      have completing : s.up.phase ≠ .active := by
        intro active
        have := (agree.fresh active).2.2
        omega
      cases own : s.owns with
      | false =>
        simp only [emit, own, Bool.false_eq_true, ite_false] at ran
        rw [run_nil.mp ran]
        refine ⟨agree.root, agree.claim, fun owns _ => ?_, agree.dedup,
          fun active => absurd active completing⟩
        have held : s.owns = true := owns
        rw [own] at held
        cases held
      | true =>
        simp only [extra, own, ite_true, beq_iff_eq] at more
        simp only [emit, own, ite_true] at ran
        obtain ⟨_, rest⟩ := run_cons.mp ran
        rw [run_nil.mp rest]
        cases flying : s.wire.flight with
        | nil => simp [flying] at more
        | cons head tail =>
          have isHead : head = (s.placement, s.digest) := by simpa [flying] using more
          subst isHead
          have landed : Wire.apply s.wire .land =
              { reg := Oci.apply s.reg (Wire.landing s.reg s.placement s.digest)
                flight := tail } := by
            simp only [Wire.apply, flying]
            rfl
          rw [landed]
          have base := agree.reg_step inv (Wire.landing_allowed s.reg s.placement s.digest)
            (by intros; unfold Wire.landing; split <;> simp)
            (by intros; unfold Wire.landing; split <;> simp)
            (by intros; unfold Wire.landing; split <;> simp) tail
          refine ⟨base.root, base.claim, fun owns _ => ?_, base.dedup, fun active => ?_⟩
          · obtain ⟨_, held⟩ := agree.claim owns
            obtain ⟨wrote, hc⟩ := Option.isSome_iff_exists.mp held
            have isPut : Wire.landing s.reg s.placement s.digest = .put s.digest s.placement := by
              unfold Wire.landing
              simp [held]
            refine ⟨(s.placement, s.reg.nextVersion) :: wrote, s.reg.nextVersion, ?_,
              List.mem_cons_self⟩
            show (Oci.apply s.reg (Wire.landing s.reg s.placement s.digest)).claims s.digest = _
            rw [isPut, apply_put hc]
            exact Map.set_same _ _ _
          · exact absurd active completing

/-- The agreement and the registry invariant hold in every state reachable
from one that satisfies them. -/
theorem Agree.reach {t : State} (run : Star (Step tm) s t) (inv : Oci.Inv s.reg)
    (agree : Agree s) : Oci.Inv t.reg ∧ Agree t :=
  Star.invariant (inv := fun u => Oci.Inv u.reg ∧ Agree u)
    (fun _ _ h st => ⟨Inv.registry h.1 st, h.2.step h.1 st⟩) run ⟨inv, agree⟩

/-! ## What a push guarantees -/

/-- Removing a root leaves every row's lifecycle and placements, and every
object, as they were. -/
theorem dropRoot_keeps {reg : Oci.State} {kind : RootKind} {source d now d' : Nat} {row : Blob}
    (hb : reg.blobs d' = some row) :
    ∃ after, (Oci.apply reg (.dropRoot kind source d now)).blobs d' = some after ∧
      after.lifecycle = row.lifecycle ∧ after.placed = row.placed ∧
      (Oci.apply reg (.dropRoot kind source d now)).store = reg.store := by
  refine ⟨stampAt d now (rooted (reg.roots.filter fun root => root != ⟨kind, source, d⟩) d) d' row,
    ?_, ?_, ?_, rfl⟩
  · show (reg.blobs d').map (stampAt d now _ d') = _
    rw [hb]
    rfl
  all_goals unfold stampAt; split <;> rfl

/-- **A push that returned success leaves its content catalogued and
present.** After an accepted `finish`, whether the session inserted the row
or linked to one that existed, the digest has an active row and its object is
stored on every placement the row records. -/
theorem finish_present {t : State} (inv : Oci.Inv s.reg) (agree : Agree s)
    {claim at_ now : Nat} {deduplicated : Bool}
    (done : next tm s (.step (.finish claim at_ deduplicated) now) = some t) :
    ∃ row, t.reg.blobs s.digest = some row ∧ row.lifecycle = .active ∧
      ∀ p ∈ row.placed, (t.reg.store p s.digest).isSome = true := by
  simp only [next] at done
  split at done
  case isFalse => cases done
  next ok =>
  simp only [Bool.and_eq_true] at ok
  obtain ⟨allowed, more⟩ := ok
  obtain ⟨w, ran, rfl⟩ := Option.map_eq_some_iff.mp done
  show ∃ row, w.reg.blobs s.digest = some row ∧ _
  cases deduplicated with
  | false =>
    simp only [emit] at ran
    obtain ⟨first, rest⟩ := run_cons.mp ran
    obtain ⟨second, last⟩ := run_cons.mp rest
    rw [run_nil.mp last]
    simp only [Wire.Allowed, Wire.guard, Bool.and_eq_true] at first
    obtain ⟨row, hb, live, placed, _, present⟩ := pushed_present inv first.1
    obtain ⟨after, ha, life, places, store⟩ := dropRoot_keeps (kind := .upload) (source := s.id)
      (d := s.digest) (now := now) hb
    refine ⟨after, ha, life.trans live, fun p hp => ?_⟩
    rw [places, placed] at hp
    exact (congrArg (fun objects => (objects p s.digest).isSome) store).trans (present p hp)
  | true =>
    simp only [extra] at more
    simp only [Oci.Upload.guard, Bool.and_eq_true, beq_iff_eq] at allowed
    have completing : s.up.phase = .completing := allowed.1.1.1
    have live : s.up.phase.terminal = false := by rw [completing]; rfl
    have isRooted : rooted s.reg.roots s.digest = true :=
      rooted_iff.mpr ⟨s.root, agree.root live, rfl⟩
    obtain ⟨row, hb⟩ := Option.isSome_iff_exists.mp more
    have active := protected_active inv hb (.inl isRooted)
    -- An owner has no row to deduplicate against, so the claim is not released.
    have notOwner : s.owns = false := by
      cases owns : s.owns with
      | false => rfl
      | true =>
        obtain ⟨wrote, hc⟩ := Option.isSome_iff_exists.mp (agree.claim owns).2
        rw [show s.reg.blobs s.digest = none from inv.store.claim_fresh _ wrote hc] at hb
        cases hb
    simp only [emit, closing, notOwner, Bool.false_eq_true, ite_false, List.nil_append] at ran
    obtain ⟨_, last⟩ := run_cons.mp ran
    rw [run_nil.mp last]
    obtain ⟨after, ha, life, places, store⟩ := dropRoot_keeps (kind := .upload) (source := s.id)
      (d := s.digest) (now := now) hb
    refine ⟨after, ha, life.trans active, fun p hp => ?_⟩
    rw [places] at hp
    exact (congrArg (fun objects => (objects p s.digest).isSome) store).trans
      (kept_present inv hb (by rw [active]; decide) hp)

/-- **A live session protects its digest.** While a session has not ended,
the row of its digest, if there is one, is active and its object is on every
placement the row records; and no run that is not retiring can be applied
with the digest among its candidates. -/
theorem live_session_protects (inv : Oci.Inv s.reg) (agree : Agree s)
    (live : s.up.phase.terminal = false) :
    (∀ row, s.reg.blobs s.digest = some row →
        row.lifecycle = .active ∧ ∀ p ∈ row.placed, (s.reg.store p s.digest).isSome = true) ∧
      ∀ r now run, s.reg.runs r = some run → run.retire = false → s.digest ∈ run.candidates →
        ¬ Oci.Allowed s.reg (.apply r now) := by
  have isRooted : rooted s.reg.roots s.digest = true :=
    rooted_iff.mpr ⟨s.root, agree.root live, rfl⟩
  refine ⟨fun row hb => ?_, fun r now run hr retiring candidate =>
    rooted_blocks_apply hr candidate retiring isRooted⟩
  have active := protected_active inv hb (.inl isRooted)
  exact ⟨active, fun p hp => kept_present inv hb (by rw [active]; decide) hp⟩

/-! ## When the registry accepts a session's statements -/

/-- **The statements that end a session are never refused.** Releasing the
claim and removing the root compare neither the lock nor the fence, and the
claim and the root are there. -/
theorem closing_runs (agree : Agree s) (live : s.up.phase.terminal = false) (now : Nat) :
    ∃ w, Wire.run s.wire (closing s now) = some w := by
  have rootThere : s.reg.roots.contains s.root = true :=
    List.contains_iff_mem.mpr (agree.root live)
  have drop : ∀ (w : Wire.State), w.reg.roots = s.reg.roots →
      ∃ w', Wire.run w [.gc (.dropRoot .upload s.id s.digest now)] = some w' := by
    intro w same
    refine ⟨_, run_cons.mpr ⟨?_, run_nil.mpr rfl⟩⟩
    simp only [Wire.Allowed, Wire.guard, Oci.guard, Wire.direct, Bool.and_true, same]
    exact rootThere
  cases owns : s.owns with
  | false =>
    simp only [closing, owns, Bool.false_eq_true, ite_false, List.nil_append]
    exact drop s.wire rfl
  | true =>
    obtain ⟨w', ran⟩ := drop (Wire.apply s.wire (.gc (.releaseClaim s.digest))) rfl
    refine ⟨w', ?_⟩
    simp only [closing, owns, ite_true, List.cons_append, List.nil_append]
    refine run_cons.mpr ⟨?_, ran⟩
    simp only [Wire.Allowed, Wire.guard, Oci.guard, Wire.direct, Bool.and_true]
    exact (agree.claim owns).2

/-- A session's `claim` is refused by the registry only while a run holds
the lock, a deletion holds the fence, or another session holds the claim on
the digest. When the digest is already catalogued it is never refused. -/
theorem claim_runs (ok : Oci.Upload.Allowed s.up (.claim 0 0))
    (free : (s.reg.blobs s.digest).isSome = false →
      s.reg.unlocked = true ∧ (s.reg.claims s.digest).isNone = true)
    (now at_ work : Nat) : ∃ t, next tm s (.step (.claim at_ work) now) = some t := by
  have allowed : Oci.Upload.guard s.up (.claim at_ work) = true := ok
  simp only [next, allowed, extra, Bool.and_self, ite_true, emit]
  cases exists_ : (s.reg.blobs s.digest).isSome with
  | true => exact ⟨_, rfl⟩
  | false =>
    obtain ⟨unlocked, unclaimed⟩ := free exists_
    have first : Wire.Allowed s.wire (.gc (.claim s.digest)) := by
      have none : (s.reg.blobs s.digest).isNone = true := by
        cases hb : s.reg.blobs s.digest with
        | none => rfl
        | some row => rw [hb] at exists_; cases exists_
      simp only [Wire.Allowed, Wire.guard, Oci.guard, Wire.direct, Bool.and_true,
        Bool.and_eq_true]
      exact ⟨⟨unlocked, unclaimed⟩, none⟩
    simp only [Bool.false_eq_true, ite_false, Wire.run, show Wire.guard s.wire
      (.gc (.claim s.digest)) = true from first, ite_true, Option.map_some]
    exact ⟨_, rfl⟩

/-- A session's `finish` that inserts the row is accepted when the registry
is unlocked and every child of the manifest is catalogued, active, and on
the session's placement. Those two conditions are the registry's; the
session supplies the rest. -/
theorem finish_runs (agree : Agree s) {claim at_ : Nat}
    (ok : Oci.Upload.Allowed s.up (.finish claim at_ false)) (owns : s.owns = true)
    (unlocked : s.reg.unlocked = true)
    (kids : ∀ c ∈ s.children, ∃ child, s.reg.blobs c = some child ∧ child.lifecycle = .active ∧
      s.placement ∈ child.placed)
    (now : Nat) : ∃ t, next tm s (.step (.finish claim at_ false) now) = some t := by
  have allowed : Oci.Upload.guard s.up (.finish claim at_ false) = true := ok
  have written : s.up.canonical = true := by
    simp only [Oci.Upload.guard, Bool.and_eq_true] at allowed
    exact allowed.2
  have live : s.up.phase.terminal = false := by rw [(agree.claim owns).1]; rfl
  obtain ⟨wrote, w, hc, mem⟩ := agree.wrote owns written
  have first : Wire.Allowed s.wire
      (.gc (.catalog s.digest s.children [s.placement] s.up.uploaded now)) := by
    have hc' : s.wire.reg.claims s.digest = some wrote := hc
    have materialized : ([s.placement].all fun p => wrote.any fun w => w.1 == p) = true := by
      simp only [List.all_cons, List.all_nil, Bool.and_true, List.any_eq_true, beq_iff_eq]
      exact ⟨_, mem, rfl⟩
    have unlocked' : s.wire.reg.unlocked = true := unlocked
    simp only [Wire.Allowed, Wire.guard, Oci.guard, Wire.direct, Bool.and_true, unlocked', hc',
      materialized, Bool.true_and]
    refine Bool.and_eq_true_iff.mpr ⟨List.all_eq_true.mpr fun c hcm => ?_, rfl⟩
    obtain ⟨child, hb, active, placed⟩ := kids c hcm
    have hb' : s.wire.reg.blobs c = some child := hb
    simp [hb', active, placed]
  have second : Wire.Allowed (Wire.apply s.wire
      (.gc (.catalog s.digest s.children [s.placement] s.up.uploaded now)))
      (.gc (.dropRoot .upload s.id s.digest now)) := by
    simp only [Wire.Allowed, Wire.guard, Oci.guard, Wire.direct, Bool.and_true]
    exact List.contains_iff_mem.mpr (agree.root live)
  have ran := run_cons.mpr ⟨first, run_cons.mpr ⟨second, run_nil.mpr rfl⟩⟩
  simp only [next, allowed, extra, owns, Bool.and_self, ite_true, emit, ran, Option.map_some]
  exact ⟨_, rfl⟩

/-! ## Exits -/

/-- **Every session can end.** From any state that agrees with the registry,
a session that has not ended reaches a terminal phase with its claim
released and its root removed: a sweeper whose clock has reached the expiry
fails it, and the registry refuses none of the statements that carries. -/
theorem can_terminate (agree : Agree s) (live : s.up.phase.terminal = false) :
    CanReach (Step tm) (fun t => t.up.phase.terminal = true ∧ t.owns = false ∧
      t.up.quota ≠ .reserved) s := by
  obtain ⟨w, ran⟩ := closing_runs agree live s.up.expires
  have allowed : Oci.Upload.guard s.up (.fail s.up.expires) = true := by
    simp [Oci.Upload.guard, live]
  have done : next tm s (.step (.fail s.up.expires) s.up.expires) =
      some
        { s with
          wire := w, owns := false, up := Oci.Upload.apply tm s.up (.fail s.up.expires) } := by
    simp only [next, allowed, extra, Bool.and_self, ite_true, emit, ran, Option.map_some]
    rfl
  exact CanReach.after ⟨_, done⟩ (CanReach.now ⟨rfl, rfl, by simp [Oci.Upload.apply]⟩)

/-! ## Taking part in a transaction of the composite -/

/-- The registry statements a step carries. -/
def statements (s : State) : Event → List Wire.Event
  | .step e now => emit s now e
  | .send => [.send s.digest s.placement]
  | .wire x => [x]

/-- The session as a mechanism joined to the registry: it observes the
statements of other parties with `Event.wire`, and its own transactions are
`Event.step` and `Event.send`. -/
def machine (tm : Oci.Upload.Timing) : Machine State where
  wire := State.wire
  step := Step tm
  follow a x b := next tm a (.wire x) = some b
  own a xs b := ∃ ev, (∀ x, ev ≠ .wire x) ∧ xs = statements a ev ∧ next tm a ev = some b
  follow_step h := ⟨_, h⟩
  own_step h := let ⟨ev, _, _, done⟩ := h; ⟨ev, done⟩
  follow_wire := by
    intro a b x done
    simp only [next] at done
    split at done
    · next ok =>
      simp only [Bool.and_eq_true] at ok
      cases done
      exact ⟨ok.1, rfl⟩
    · cases done
  own_wire := by
    rintro a b xs ⟨ev, own, rfl, done⟩
    cases ev with
    | wire x => exact absurd rfl (own x)
    | send =>
      simp only [next] at done
      split at done
      · next ok =>
        simp only [Bool.and_eq_true] at ok
        cases done
        simp only [statements, Wire.run, ok.2, ite_true]
      · cases done
    | step e now =>
      simp only [next] at done
      split at done
      · obtain ⟨w, ran, rfl⟩ := Option.map_eq_some_iff.mp done
        exact ran
      · cases done
  refines := refines

/-- A session becomes complete only by its own `finish`: no other step of
the joined machine moves a completing session to `complete`. -/
theorem finished_by_finish {t : State} {ev : Event} (done : next tm s ev = some t)
    (completing : s.up.phase = .completing) (complete : t.up.phase = .complete) :
    ∃ claim at_ deduplicated now, ev = .step (.finish claim at_ deduplicated) now := by
  cases ev with
  | send =>
    simp only [next] at done
    split at done
    · cases done
      rw [completing] at complete
      cases complete
    · cases done
  | wire x =>
    simp only [next] at done
    split at done
    · cases done
      rw [completing] at complete
      cases complete
    · cases done
  | step e now =>
    simp only [next] at done
    split at done
    case isFalse => cases done
    next ok =>
    simp only [Bool.and_eq_true] at ok
    obtain ⟨w, _, rfl⟩ := Option.map_eq_some_iff.mp done
    have unchanged : Quiet e → False := by
      intro quiet
      have same := (quiet_keeps (tm := tm) quiet ok.1).1
      rw [show (Oci.Upload.apply tm s.up e).phase = .complete from complete, completing] at same
      cases same
    cases e with
    | finish claim at_ deduplicated => exact ⟨claim, at_, deduplicated, now, rfl⟩
    | claim at_ work => cases complete
    | materialize =>
      rw [show (Oci.Upload.apply tm s.up .materialize).phase = s.up.phase from rfl,
        completing] at complete
      cases complete
    | cancel => cases complete
    | fail at_ => cases complete
    | _ => exact (unchanged trivial).elim

end Hub.Oci.Refine.Upload
