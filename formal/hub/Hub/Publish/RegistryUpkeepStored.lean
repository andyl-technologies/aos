import Hub.Publish.RegistryUpkeepInvariant

/-!
# Registry retention: the stored registry and the three retention layers

`Hub.Publish.RegistryUpkeep` keeps the phase of a pruned publication in its
model state and keeps the ledger and timestamp lists whole, marking deleted
rows. This module shows that what an implementation stores behaves the same,
and that each retention rule of the registry is the rule of the layer that
specified it for one row.

## The stored registry

`stored s` is the registry with no row for a pruned publication. Every
transaction gets the same verdict from it as from the model
(`stored_allowed_iff`), given the generation counter in the guard, and
changes it the way the model changes (`stored_apply`). So the kept phase is a
device of the proof: no guard and no effect depends on it.

## The layers

* `upkeep s` is the registry's publication rows as a state of
  `Hub.Publish.Upkeep`, with the references the registry holds (`refs`) as
  its pins. Every publication step of the registry is a step of that layer
  and the registry's prune is its prune.
* `chain s` is the release chain as `Hub.Publish.History` stores it. It
  refines the registry's chain; the registry's ledger and timestamp prunes
  are that module's, with the floor's generation and the snapshots'
  generations and versions as its pins (`pins`).
* `forget` is the step of `Hub.Publish.ChannelHistory` on the registry's
  channel row.

The theorems of those modules about a prune therefore hold of the registry's
prunes.

## Theorems

* `rows_eq`: the stored rows are the model's with the pruned ones hidden.
* `hide_allowed_iff`, `hide_apply`, `table_ext`: a publication step has the
  same verdict and the same effect with and without the rows of retired
  publications.
* `extra_of_create`, `part_fresh`: a transaction that passes the added guard
  creates no publication with a pruned id.
* `stored_manifestJoin`, `stored_joined`: the join conditions read the same
  from the stored rows.
* `stored_allowed_iff`: the stored registry gives every transaction the
  model's verdict.
* `stored_apply`: the stored registry changes as the model does.
* `mint_eq`, `registry_is_upkeep_step`: a publication step of the registry is
  a step of the upkeep layer.
* `prune_is_upkeep_prune`: the registry's prune is the upkeep layer's, with
  the registry's references as the pins.
* `chain_refines`, `chain_verdict`: the stored chain refines the registry's
  and decides every chain step the same way.
* `pruneLedger_is_history_prune`, `pruneTimestamp_is_history_prune`: the
  registry's row prunes are the stored chain's.
* `forget_is_channel_forget`, `forget_keeps_channel_verdicts`: the registry's
  `forget` is the channel history's and changes no channel verdict.
-/

namespace Hub.Publish.RegistryUpkeep

open Hub.Publish.Release (Advance Timestamp)

variable {tm : Registry.Timing}

/-- The publication table with the rows of the listed ids removed. -/
def hide (gone : List Nat) (s : Publication.State) : Publication.State :=
  { s with phase := fun j => if j ∈ gone then none else s.phase j }

/-- The stored rows are the model's rows with the pruned ones hidden. -/
theorem rows_eq (s : State) : rows s = hide s.pruned s.reg.pub := rfl

/-- A publication step gets the same verdict with and without the rows of
retired publications, provided a `create` does not take one of their ids. -/
theorem hide_allowed_iff {s : Publication.State} (inv : Publication.Inv s) {gone : List Nat}
    (retired : ∀ j ∈ gone, s.phase j = some .retired) {x : Publication.Event}
    (fresh : ∀ id parent required now, x = .create id parent required now → id ∉ gone) :
    Publication.Allowed (hide gone s) x ↔ Publication.Allowed s x := by
  have head := inv.head_ready
  cases x <;>
    simp only [Publication.Allowed, hide, Publication.holds, Publication.overdue] <;>
    grind

/-- Two publication tables with the same columns are the same table. -/
theorem table_ext {a b : Publication.State} (placements : a.placements = b.placements)
    (phase : ∀ j, a.phase j = b.phase j) (pubs : a.pubs = b.pubs) (head : a.head = b.head)
    (slot : a.slot = b.slot) (epoch : a.epoch = b.epoch)
    (slotExpires : a.slotExpires = b.slotExpires) (wm : a.wm = b.wm)
    (pointer : a.pointer = b.pointer) (op : a.op = b.op) : a = b := by
  cases a
  cases b
  have same := funext phase
  simp_all

/-- A publication step does the same to the table with and without the rows
of retired publications. -/
theorem hide_apply {s : Publication.State} (inv : Publication.Inv s) {gone : List Nat}
    (retired : ∀ j ∈ gone, s.phase j = some .retired) {x : Publication.Event}
    (allowed : Publication.Allowed s x) (ptm : Publication.Timing) :
    hide gone (Publication.apply ptm s x) = Publication.apply ptm (hide gone s) x := by
  have head := inv.head_ready
  cases x <;> simp only [Publication.Allowed] at allowed <;> apply table_ext <;>
    (try intro j) <;> simp only [Publication.apply, hide, Publication.failed] <;>
    (try split) <;> (try rfl) <;>
    grind [Publication.setPhase, Publication.holds, Publication.overdue]

/-! ## The stored registry behaves as the model -/

/-- A transaction that creates a publication takes an id at or above the
counter. -/
theorem extra_of_create {s : State} {e : Registry.Event} (extra : Extra s e) {id : Nat}
    {parent : Option Nat} {required : List Nat} {now : Nat}
    (part : Registry.pubPart s.reg e = [.create id parent required now]) : s.minted ≤ id := by
  cases e <;> simp only [Registry.pubPart] at part <;> (try split at part) <;>
    simp_all [Extra]

/-- The one publication step of a transaction that passes the added guard
does not take a pruned id. -/
theorem part_fresh {s : State} (inv : Inv s) {e : Registry.Event} (extra : Extra s e)
    {x : Publication.Event} (part : Registry.pubPart s.reg e = [x]) :
    ∀ id parent required now, x = .create id parent required now → id ∉ s.pruned := by
  rintro id parent required now rfl gone
  have low := inv.pruned_minted gone
  have high := extra_of_create extra part
  omega

/-- The manifest join reads the same from the stored rows. -/
theorem stored_manifestJoin {s : State} (inv : Inv s) (id : Nat) (m : Manifest.Event) :
    Registry.manifestJoin (stored s) id m ↔ Registry.manifestJoin s.reg id m := by
  have retired := inv.pruned_retired id
  cases m <;> simp only [Registry.manifestJoin, stored, rows] <;> grind

/-- The join condition reads the same from the stored rows. -/
theorem stored_joined {s : State} (inv : Inv s) (e : Registry.Event) :
    Registry.Joined (stored s) e ↔ Registry.Joined s.reg e := by
  cases e with
  | manifest id m =>
    exact and_congr (stored_manifestJoin inv id m) Iff.rfl
  | _ => exact Iff.rfl

/-- **The stored registry gives every transaction the model's verdict.** The
model keeps `retired` as the phase of a pruned publication; the stored table
has no row for it. With the generation counter in the guard, no transaction
can tell the difference. -/
theorem stored_allowed_iff {s : State} (inv : Inv s) {e : Registry.Event} (extra : Extra s e) :
    Registry.Allowed tm (stored s) e ↔ Registry.Allowed tm s.reg e := by
  have pub : accepted Publication.Allowed (Publication.apply tm.publication) (rows s)
        (Registry.pubPart s.reg e) =
      accepted Publication.Allowed (Publication.apply tm.publication) s.reg.pub
        (Registry.pubPart s.reg e) := by
    have short := Registry.pubPart_short s.reg e
    cases part : Registry.pubPart s.reg e with
    | nil => rfl
    | cons x rest =>
      rw [part] at short
      have none : rest = [] := by cases rest <;> simp_all
      subst none
      have same := hide_allowed_iff inv.reg.pub inv.pruned_retired (part_fresh inv extra part)
      simp only [accepted, Bool.and_true, rows_eq]
      exact decide_eq_decide.mpr same
  show (Registry.Joined (stored s) e ∧
      accepted Publication.Allowed (Publication.apply tm.publication) (rows s)
        (Registry.pubPart s.reg e) = true ∧ _) ↔ _
  rw [pub]
  exact and_congr (stored_joined inv e) Iff.rfl

/-- **The stored registry changes as the model does.** Hiding the pruned rows
after a transaction gives the registry the transaction makes of the stored
one. -/
theorem stored_apply {s : State} (inv : Inv s) {e : Registry.Event}
    (allowed : Registry.Allowed tm s.reg e) :
    stored (apply tm s (.registry e)) = Registry.apply tm (stored s) e := by
  have pub : rows (apply tm s (.registry e)) =
      run (Publication.apply tm.publication) (rows s) (Registry.pubPart s.reg e) := by
    show hide s.pruned (Registry.apply tm s.reg e).pub = _
    rcases Registry.pub_after allowed with ⟨none, same⟩ | ⟨x, part, ok, changed⟩
    · rw [same, none]
      rfl
    · rw [changed, part, hide_apply inv.reg.pub inv.pruned_retired ok]
      rfl
  show ({ Registry.apply tm s.reg e with pub := rows (apply tm s (.registry e)) } :
    Registry.State) = _
  rw [pub]
  rfl

/-! ## Agreement with the publication upkeep -/

/-- The registry's publication rows as a state of `Hub.Publish.Upkeep`: the
stored rows, the counter, and as pins the references the registry holds. No
catch-up is in progress. -/
def upkeep (s : State) : Upkeep.State :=
  { pub := rows s, minted := s.minted, pins := refs s, received := [],
    catching := fun _ => none, cop := fun _ => none }

/-- The counter moves as the upkeep layer moves it. -/
theorem mint_eq {s : State} {e : Registry.Event} {x : Publication.Event}
    (part : Registry.pubPart s.reg e = [x]) :
    mintAfter s e = Upkeep.mintAfter (upkeep s) x := by
  cases e with
  | publication y =>
    simp only [Registry.pubPart, List.cons.injEq, and_true] at part
    subst part
    cases y <;> rfl
  | stageEdit id required now =>
    simp only [Registry.pubPart, List.cons.injEq, and_true] at part
    subst part
    rfl
  | stageFreeze now =>
    simp only [Registry.pubPart] at part
    split at part
    · simp only [List.cons.injEq, and_true] at part
      subst part
      rfl
    · cases part
  | _ => cases part

/-- **A publication step of the registry is a step of the upkeep layer**, on
the stored rows, and does to them what the layer says. -/
theorem registry_is_upkeep_step {s : State} (inv : Inv s) {e : Registry.Event}
    (allowed : Allowed tm s (.registry e)) {x : Publication.Event}
    (part : Registry.pubPart s.reg e = [x]) :
    Upkeep.Allowed (upkeep s) (.base x) ∧
      (upkeep (apply tm s (.registry e))).pub =
        (Upkeep.apply tm.publication (upkeep s) (.base x)).pub ∧
      (upkeep (apply tm s (.registry e))).minted =
        (Upkeep.apply tm.publication (upkeep s) (.base x)).minted := by
  obtain ⟨ok, extra⟩ := allowed
  rcases Registry.pub_after ok with ⟨none, _⟩ | ⟨y, part', okPub, changed⟩
  · rw [none] at part
    cases part
  · rw [part] at part'
    cases part'
    have counter : Upkeep.baseExtra (upkeep s) x := by
      cases x with
      | create id parent required now => exact extra_of_create extra part
      | beginAdvance id token p => rfl
      | _ => trivial
    refine ⟨⟨(hide_allowed_iff inv.reg.pub inv.pruned_retired (part_fresh inv extra part)).mpr
      okPub, counter⟩, ?_, mint_eq part⟩
    show hide s.pruned (Registry.apply tm s.reg e).pub = _
    rw [changed, hide_apply inv.reg.pub inv.pruned_retired okPub]
    rfl

/-- **The registry's prune is the upkeep layer's prune**, with the pins being
the references the registry holds. -/
theorem prune_is_upkeep_prune {s : State} {id : Nat} (allowed : Allowed tm s (.prune id)) :
    Upkeep.Allowed (upkeep s) (.prune id) ∧
      (upkeep (apply tm s (.prune id))).pub =
        (Upkeep.apply tm.publication (upkeep s) (.prune id)).pub := by
  obtain ⟨retired, kept, unreferenced, dead⟩ := allowed
  refine ⟨⟨by simp [upkeep, rows, kept, retired], unreferenced, fun p placed =>
    ⟨(dead p placed).1, by simp [upkeep], (dead p placed).2⟩⟩, ?_⟩
  apply table_ext <;> (try intro j) <;>
    simp only [upkeep, rows, apply, tombstone, Upkeep.apply, Upkeep.pruneRow, List.mem_cons] <;>
    (try rfl) <;> grind

/-! ## Agreement with the stored release chain -/

/-- The registry's release chain as `Hub.Publish.History` stores it: the two
counters and the retained rows. -/
def chain (s : State) : History.Stored :=
  { stage := s.reg.release.stage, publication := s.reg.release.publication,
    generation := s.reg.release.ledger.length, ledger := keptLedger s,
    version := s.reg.release.timestamps.length, timestamps := keptStamps s }

/-- The stored chain refines the registry's unpruned chain. -/
theorem chain_refines {s : State} (inv : Inv s) : History.Refines (chain s) s.reg.release := by
  refine ⟨rfl, rfl, rfl, rfl, List.filter_sublist, List.filter_sublist, ?_, ?_⟩
  · have line := inv.reg.release.ledger_chained
    have gone := inv.ledger_gone
    show (keptLedger s).head? = _
    unfold keptLedger
    cases rows : s.reg.release.ledger with
    | nil => rfl
    | cons a rest =>
      rw [rows] at line gone
      refine History.head_filter rfl ?_
      simp only [decide_eq_true_eq]
      intro deleted
      have := gone _ deleted
      have := line.2.1
      simp only [List.length_cons] at *
      omega
  · have line := inv.reg.release.timestamps_numbered
    have gone := inv.stamps_gone
    show (keptStamps s).head? = _
    unfold keptStamps
    cases rows : s.reg.release.timestamps with
    | nil => rfl
    | cons t rest =>
      rw [rows] at line gone
      refine History.head_filter rfl ?_
      simp only [decide_eq_true_eq]
      intro deleted
      have := gone _ deleted
      have := line.1
      simp only [List.length_cons] at *
      omega

/-- A step of the release chain gets the same verdict from the stored chain,
which reads only the counters, as from the registry. -/
theorem chain_verdict {s : State} (inv : Inv s) (r : Release.Event) :
    History.chainAllowed (chain s) r ↔ Release.Allowed s.reg.release r :=
  History.chain_allowed_iff (chain_refines inv) r

/-- **The registry's ledger prune is the stored chain's**, with the pins
being the floor's generation and the snapshots' generations. -/
theorem pruneLedger_is_history_prune {s : State} {g : Nat}
    (allowed : Allowed tm s (.pruneLedger g)) :
    History.Allowed (pins s) (chain s) (.pruneLedger g) ∧
      chain (apply tm s (.pruneLedger g)) = History.apply (chain s) (.pruneLedger g) := by
  refine ⟨allowed, ?_⟩
  simp only [chain, apply, History.apply, keptLedger, List.filter_filter,
    History.Stored.mk.injEq, true_and]
  refine ⟨?_, rfl⟩
  apply List.filter_congr
  intro a _
  by_cases same : a.next = g <;> simp [same]

/-- **The registry's timestamp prune is the stored chain's**, with the pins
being the snapshots' versions. -/
theorem pruneTimestamp_is_history_prune {s : State} {v : Nat}
    (allowed : Allowed tm s (.pruneTimestamp v)) :
    History.Allowed (pins s) (chain s) (.pruneTimestamp v) ∧
      chain (apply tm s (.pruneTimestamp v)) = History.apply (chain s) (.pruneTimestamp v) := by
  refine ⟨allowed, ?_⟩
  simp only [chain, apply, History.apply, keptStamps, List.filter_filter,
    History.Stored.mk.injEq, true_and]
  refine ⟨rfl, ?_⟩
  apply List.filter_congr
  intro t _
  by_cases same : t.version = v <;> simp [same]

/-! ## Agreement with the channel history -/

/-- **The registry's `forget` is the channel history's**: the same guard on
the same channel row, and the same effect on it. -/
theorem forget_is_channel_forget (s : State) (r : Nat) :
    (Allowed tm s (.forget r) ↔ ChannelHistory.Allowed s.reg.channel (.forget r)) ∧
      (apply tm s (.forget r)).reg.channel = ChannelHistory.apply s.reg.channel (.forget r) :=
  ⟨Iff.rfl, rfl⟩

/-- Forgetting changes the verdict of no channel step of the registry. -/
theorem forget_keeps_channel_verdicts {s : State} {r : Nat} (allowed : Allowed tm s (.forget r))
    (e : Channel.Event) :
    Channel.Allowed (apply tm s (.forget r)).reg.channel e ↔ Channel.Allowed s.reg.channel e :=
  ChannelHistory.forget_keeps_verdicts allowed e

end Hub.Publish.RegistryUpkeep
