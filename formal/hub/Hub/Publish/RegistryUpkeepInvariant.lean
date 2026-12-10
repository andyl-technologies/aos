import Hub.Publish.RegistryUpkeep

/-!
# Registry retention: the invariant

What holds in every reachable state of `Hub.Publish.RegistryUpkeep`: the
composite invariant of the registry, and referential integrity between the
registry's rows and the publications they name.

## The invariant

`Inv` is `Hub.Publish.Registry.Inv` of the registry together with:

* only retired publications were pruned, no watermark names one, and every id
  ever used is below the generation counter;
* the stage's publication, the source of every retained attestation, the
  publication of every bundle, of every retained timestamp row, and of every
  retained snapshot has its row;
* only rows below the current generation and version were deleted, so the
  newest ledger and timestamp rows are retained;
* the ledger row that set the floor and the rows a snapshot names are
  retained.

The head needs no field: it is `ready`, and a pruned publication is
`retired`.

## How it is proved

A registry transaction contains at most one publication step and at most one
step of the release chain (`pub_after`, `release_after`), so a fact about one
step of a row is a fact about the transaction. A prune changes the columns of
one retired row and nothing a join of the registry reads
(`prune_registry`).

## Theorems

* `Publication.row_stays`: no publication step deletes a row.
* `Publication.unnamed_stays`: a retired publication that no watermark names
  is named by none after any step.
* `Publication.Inv.tombstone`: clearing a retired row keeps the publication
  invariant.
* `Registry.pubPart_short`, `Registry.pub_after`, `Registry.releasePart_short`,
  `Registry.release_after`: what one transaction does to the publication
  rows and to the release chain.
* `Release.chained_bound`, `Release.numbered_bound`: the generations and
  versions of the rows lie between one and the number of rows.
* `minted_le`, `mint_of_create`: the counter never goes down and passes every
  id created.
* `bind_origin`, `stamps_origin`, `stamps_kept`, `ledger_kept`, `chain_grows`,
  `ledger_advance`, `floor_cases`: where the stage's binding, the timestamp
  rows, the ledger rows, and the floor's generation come from.
* `Inv.initial`: a new registry satisfies the invariant.
* `Inv.pruned_minted`, `Inv.head_present`, `Inv.stage_present`: a pruned id is
  below the counter; the head and the stage's publication have their rows.
* `present_registry`, `keptLedger_registry`, `keptStamps_registry`: a registry
  transaction deletes no publication row and no retained row.
* `Inv.registry`: a registry transaction keeps the invariant.
* `prune_registry`: the registry after a prune satisfies the composite
  invariant.
* `mem_refs`: `refs` lists exactly the six kinds of reference.
* `Inv.newest_ledger`, `Inv.newest_stamp`: the newest rows are retained.
* `Inv.prune`, `Inv.pruneLedger`, `Inv.pruneTimestamp`, `Inv.forget`,
  `Inv.retain`, `Inv.dropSnapshot`: each retention step keeps the invariant.
* `Inv.step`, `Inv.reach`: the invariant holds in every reachable state.
-/

namespace Hub.Publish.Publication

variable {tm : Timing}

/-- A publication row is deleted by no step of the publication protocol. -/
theorem row_stays {s : State} {e : Event} (allowed : Allowed s e) {id : Nat}
    (row : s.phase id ≠ none) : (apply tm s e).phase id ≠ none := by
  cases e <;> simp only [Allowed] at allowed <;> simp only [apply, failed] <;>
    (try split) <;> grind [holds, overdue, setPhase]

/-- Whether no watermark names a publication in any of its three fields. -/
def unnamed (s : State) (id : Nat) : Prop :=
  ∀ p, (s.wm p).mutable ≠ some id ∧ (s.wm p).pending ≠ some id ∧ (s.wm p).restore ≠ some id

/-- A retired publication that no watermark names is named by none after any
step. -/
theorem unnamed_stays {s : State} {e : Event} (allowed : Allowed s e) {id : Nat}
    (retired : s.phase id = some .retired) (clear : unnamed s id) :
    unnamed (apply tm s e) id := by
  unfold unnamed at *
  cases e <;> simp only [Allowed] at allowed <;> simp only [apply, failed] <;>
    (try split) <;> grind [holds, overdue, setWm]

/-- Clearing the columns of a retired publication, and the watermark fields
that name it, keeps the invariant. -/
theorem Inv.tombstone {s : State} (inv : Inv s) {id : Nat} (retired : s.phase id = some .retired) :
    Inv (RegistryUpkeep.tombstone s id) := by
  obtain ⟨i1, i2, i3, i4, i5, i6, i7, i8, i9, i10, i11, i12, i13⟩ := inv
  constructor <;> simp only [RegistryUpkeep.tombstone, Upkeep.pruneRow] <;> grind [setPub, complete]

end Hub.Publish.Publication

namespace Hub.Publish.Registry

variable {tm : Timing}

/-- A transaction contains at most one publication step. -/
theorem pubPart_short (s : State) (e : Event) : (pubPart s e).length ≤ 1 := by
  cases e <;> simp only [pubPart] <;> (try split) <;> simp

/-- The publication rows after a transaction: unchanged, or changed by the
one publication step the transaction contains. -/
theorem pub_after {s : State} {e : Event} (allowed : Allowed tm s e) :
    (pubPart s e = [] ∧ (apply tm s e).pub = s.pub) ∨
      ∃ x, pubPart s e = [x] ∧ Publication.Allowed s.pub x ∧
        (apply tm s e).pub = Publication.apply tm.publication s.pub x := by
  have ok := allowed.2.1
  have short := pubPart_short s e
  show (_ ∧ run _ s.pub (pubPart s e) = _) ∨ ∃ x, _ ∧ _ ∧ run _ s.pub (pubPart s e) = _
  cases part : pubPart s e with
  | nil => exact .inl ⟨rfl, rfl⟩
  | cons x rest =>
    rw [part] at ok short
    have none : rest = [] := by cases rest <;> simp_all
    subst none
    exact .inr ⟨x, rfl, (accepted_cons.mp ok).1, rfl⟩

/-- A transaction contains at most one step of the release chain. -/
theorem releasePart_short (s : State) (e : Event) : (releasePart s e).length ≤ 1 := by
  cases e <;> simp only [releasePart] <;> (try split) <;> simp

/-- The release chain after a transaction: unchanged, or changed by the one
step of the chain the transaction contains. -/
theorem release_after {s : State} {e : Event} (allowed : Allowed tm s e) :
    (releasePart s e = [] ∧ (apply tm s e).release = s.release) ∨
      ∃ r, releasePart s e = [r] ∧ Release.Allowed s.release r ∧
        (apply tm s e).release = Release.apply s.release r := by
  have ok := allowed.2.2.2.2.2.1
  have short := releasePart_short s e
  show (_ ∧ run _ s.release (releasePart s e) = _) ∨
    ∃ r, _ ∧ _ ∧ run _ s.release (releasePart s e) = _
  cases part : releasePart s e with
  | nil => exact .inl ⟨rfl, rfl⟩
  | cons r rest =>
    rw [part] at ok short
    have none : rest = [] := by cases rest <;> simp_all
    subst none
    exact .inr ⟨r, rfl, (accepted_cons.mp ok).1, rfl⟩

end Hub.Publish.Registry

namespace Hub.Publish.Release

/-- Every row of a ledger that is a line reached a generation between one
and the number of rows. -/
theorem chained_bound {l : List Advance} (line : chained l) :
    ∀ a ∈ l, 0 < a.next ∧ a.next ≤ l.length := by
  induction l with
  | nil => simp
  | cons b rest ih =>
    obtain ⟨_, next, tail⟩ := line
    intro a member
    rcases List.mem_cons.mp member with rfl | older
    · simp [next]
    · have := ih tail a older
      simp only [List.length_cons]
      omega

/-- Every timestamp of a list numbered in order has a version between one
and the number of rows. -/
theorem numbered_bound {l : List Timestamp} (line : numbered l) :
    ∀ t ∈ l, 0 < t.version ∧ t.version ≤ l.length := by
  induction l with
  | nil => simp
  | cons b rest ih =>
    obtain ⟨version, tail⟩ := line
    intro t member
    rcases List.mem_cons.mp member with rfl | older
    · simp [version]
    · have := ih tail t older
      simp only [List.length_cons]
      omega

end Hub.Publish.Release

namespace Hub.Publish.RegistryUpkeep

open Hub.Publish.Release (Advance Timestamp)

variable {tm : Registry.Timing}

/-! ## What a registry transaction does to the retention state -/

/-- The counter never goes down. -/
theorem minted_le {s : State} {e : Registry.Event} (extra : Extra s e) :
    s.minted ≤ mintAfter s e := by
  unfold mintAfter
  unfold Extra at extra
  split <;> simp_all <;> omega

/-- A transaction that creates a publication moves the counter past its
id. -/
theorem mint_of_create {s : State} {e : Registry.Event} {id : Nat} {parent : Option Nat}
    {required : List Nat} {now : Nat}
    (part : Registry.pubPart s.reg e = [.create id parent required now]) :
    mintAfter s e = id + 1 := by
  cases e <;> simp only [Registry.pubPart] at part <;> (try split at part) <;>
    simp_all [mintAfter]

/-- The stage is bound to the publication it was bound to, or to the one a
new revision creates. -/
theorem bind_origin {s : Registry.State} {e : Registry.Event} {id : Nat}
    (bound : (Registry.apply tm s e).stagePub = some id) :
    s.stagePub = some id ∨ ∃ required now, e = .stageEdit id required now := by
  change Registry.bind s e = some id at bound
  cases e with
  | staged x => cases x <;> simp_all [Registry.bind]
  | _ => simp_all [Registry.bind]

/-- A timestamp row after a transaction was there before, or is the row the
transaction records. -/
theorem stamps_origin {s : Registry.State} {e : Registry.Event}
    (allowed : Registry.Allowed tm s e) {t : Timestamp}
    (member : t ∈ (Registry.apply tm s e).release.timestamps) :
    t ∈ s.release.timestamps ∨ ∃ v p, e = .release (.timestamp v p) ∧ t = ⟨v, p⟩ := by
  rcases Registry.release_after allowed with ⟨_, same⟩ | ⟨r, part, _, changed⟩
  · rw [same] at member
    exact .inl member
  · rw [changed] at member
    cases r with
    | timestamp v p =>
      rcases List.mem_cons.mp member with rfl | older
      · right
        refine ⟨v, p, ?_, rfl⟩
        cases e <;> simp only [Registry.releasePart] at part <;> (try split at part) <;> simp_all
      · exact .inl older
    | _ => exact .inl member

/-- The timestamp rows a transaction finds are still there after it. -/
theorem stamps_kept {s : Registry.State} {e : Registry.Event}
    (allowed : Registry.Allowed tm s e) {t : Timestamp} (member : t ∈ s.release.timestamps) :
    t ∈ (Registry.apply tm s e).release.timestamps := by
  rcases Registry.release_after allowed with ⟨_, same⟩ | ⟨r, _, _, changed⟩
  · rw [same]
    exact member
  · rw [changed]
    cases r <;> simp_all [Release.apply]

/-- The ledger rows a transaction finds are still there after it. -/
theorem ledger_kept {s : Registry.State} {e : Registry.Event}
    (allowed : Registry.Allowed tm s e) {a : Advance} (member : a ∈ s.release.ledger) :
    a ∈ (Registry.apply tm s e).release.ledger := by
  rcases Registry.release_after allowed with ⟨_, same⟩ | ⟨r, _, _, changed⟩
  · rw [same]
    exact member
  · rw [changed]
    cases r <;> simp_all [Release.apply]

/-- Neither list of the release chain gets shorter. -/
theorem chain_grows {s : Registry.State} {e : Registry.Event}
    (allowed : Registry.Allowed tm s e) :
    s.release.ledger.length ≤ (Registry.apply tm s e).release.ledger.length ∧
      s.release.timestamps.length ≤ (Registry.apply tm s e).release.timestamps.length := by
  rcases Registry.release_after allowed with ⟨_, same⟩ | ⟨r, _, _, changed⟩
  · rw [same]
    exact ⟨Nat.le_refl _, Nat.le_refl _⟩
  · rw [changed]
    cases r <;> simp [Release.apply]

/-- A ledger advance appends the row of the next generation. -/
theorem ledger_advance {s : Registry.State} {prior bundle expected target : Nat}
    (allowed : Registry.Allowed tm s (.ledgerAdvance prior bundle expected target)) :
    prior = s.release.ledger.length ∧
      (Registry.apply tm s (.ledgerAdvance prior bundle expected target)).release.ledger =
        ⟨prior, prior + 1, bundle⟩ :: s.release.ledger := by
  have ok := (Registry.accepted_cons.mp allowed.2.2.2.2.2.1).1
  exact ⟨ok.1, rfl⟩

/-- A registry transaction keeps or clears the floor's generation, unless it
is a ledger advance. -/
theorem floor_cases (s : State) (e : Registry.Event) :
    (∃ prior bundle expected target, e = .ledgerAdvance prior bundle expected target) ∨
      floorAfter s e = none ∨ floorAfter s e = s.floorGen := by
  cases e <;> simp [floorAfter]

end Hub.Publish.RegistryUpkeep

namespace Hub.Publish.RegistryUpkeep

open Hub.Publish.Release (Advance Timestamp)

variable {tm : Registry.Timing}

/-! ## The invariant -/

/-- What holds in every reachable state. -/
structure Inv (s : State) : Prop where
  /-- The registry satisfies the composite invariant. -/
  reg : Registry.Inv s.reg
  /-- Only retired publications were pruned. -/
  pruned_retired : ∀ id ∈ s.pruned, s.reg.pub.phase id = some .retired
  /-- No watermark names a pruned publication. -/
  pruned_unnamed : ∀ id ∈ s.pruned, Publication.unnamed s.reg.pub id
  /-- Every publication id ever used is below the counter. -/
  minted_bound : ∀ id, s.reg.pub.phase id ≠ none → id < s.minted
  /-- The stage is not bound to a pruned publication. -/
  stage_fresh : ∀ id, s.reg.stagePub = some id → id ∉ s.pruned
  /-- The source of every retained attestation has its row. -/
  sources_present : ∀ row ∈ s.sources, present s row.2
  /-- The publication a bundle names has its row. -/
  bundles_present : ∀ b id, s.bundlePub b = some id → present s id
  /-- The publication every retained timestamp row names has its row. -/
  stamps_present : ∀ t ∈ keptStamps s, present s t.publication
  /-- The publication of every retained snapshot has its row. -/
  snaps_present : ∀ x ∈ s.snaps, present s x.publication
  /-- Only rows below the current generation were deleted from the ledger. -/
  ledger_gone : ∀ g ∈ s.ledgerGone, g < s.reg.release.ledger.length
  /-- Only rows below the current version were deleted from the timestamps. -/
  stamps_gone : ∀ v ∈ s.stampGone, v < s.reg.release.timestamps.length
  /-- The ledger row that set the floor is retained. -/
  floor_row : ∀ g, s.floorGen = some g → ∃ a ∈ keptLedger s, a.next = g
  /-- The ledger and timestamp rows a snapshot names are retained. -/
  snap_rows : ∀ x ∈ s.snaps,
    (x.generation = 0 ∨ ∃ a ∈ keptLedger s, a.next = x.generation) ∧
      (x.version = 0 ∨ ∃ t ∈ keptStamps s, t.version = x.version)

/-- A new registry satisfies the invariant. -/
theorem Inv.initial {placements : List Nat} {writer : Authority.Writer}
    (placed : writer.placement ∈ placements) : Inv (State.initial placements writer) := by
  constructor <;>
    first
    | exact Registry.Inv.initial placed
    | simp [State.initial, keptStamps, keptLedger, Registry.State.initial,
        Publication.State.initial, Release.State.initial]

/-- A pruned publication's id is below the counter. -/
theorem Inv.pruned_minted {s : State} (inv : Inv s) {id : Nat} (gone : id ∈ s.pruned) :
    id < s.minted :=
  inv.minted_bound id (by simp [inv.pruned_retired id gone])

/-- The head has its row. -/
theorem Inv.head_present {s : State} (inv : Inv s) {id : Nat} (head : s.reg.pub.head = some id) :
    present s id := by
  have ready := inv.reg.pub.head_ready id head
  refine ⟨by simp [ready], fun gone => ?_⟩
  have := inv.pruned_retired id gone
  simp_all

/-- The publication the stage is bound to has its row. -/
theorem Inv.stage_present {s : State} (inv : Inv s) {id : Nat}
    (bound : s.reg.stagePub = some id) : present s id := by
  refine ⟨?_, inv.stage_fresh id bound⟩
  have s1 := inv.reg.staged.stage_preparing id bound
  have s2 := inv.reg.staged.stage_writing id bound
  have s3 := inv.reg.staged.stage_ready id bound
  have s4 := inv.reg.staged.stage_failed id bound
  have l3 := inv.reg.links.committed_phase id
  have l4 := inv.reg.links.failed_phase id
  cases progress : s.reg.stage.publication <;> grind

/-! ## Registry transactions keep the invariant -/

/-- A row that exists still exists after a registry transaction. -/
theorem present_registry {s : State} {e : Registry.Event}
    (allowed : Registry.Allowed tm s.reg e) {id : Nat} (row : present s id) :
    present (apply tm s (.registry e)) id := by
  refine ⟨?_, row.2⟩
  show (Registry.apply tm s.reg e).pub.phase id ≠ none
  rcases Registry.pub_after allowed with ⟨_, same⟩ | ⟨x, _, ok, changed⟩
  · rw [same]
    exact row.1
  · rw [changed]
    exact Publication.row_stays ok row.1

/-- A retained ledger row is still retained after a registry transaction. -/
theorem keptLedger_registry {s : State} {e : Registry.Event}
    (allowed : Registry.Allowed tm s.reg e) {a : Advance} (kept : a ∈ keptLedger s) :
    a ∈ keptLedger (apply tm s (.registry e)) := by
  simp only [keptLedger, List.mem_filter] at kept ⊢
  exact ⟨ledger_kept allowed kept.1, kept.2⟩

/-- A retained timestamp row is still retained after a registry
transaction. -/
theorem keptStamps_registry {s : State} {e : Registry.Event}
    (allowed : Registry.Allowed tm s.reg e) {t : Timestamp} (kept : t ∈ keptStamps s) :
    t ∈ keptStamps (apply tm s (.registry e)) := by
  simp only [keptStamps, List.mem_filter] at kept ⊢
  exact ⟨stamps_kept allowed kept.1, kept.2⟩

/-- A registry transaction keeps the invariant. -/
theorem Inv.registry {s : State} (inv : Inv s) {e : Registry.Event}
    (allowed : Registry.Allowed tm s.reg e) (extra : Extra s e) :
    Inv (apply tm s (.registry e)) := by
  have after := Registry.pub_after allowed
  have grows := chain_grows allowed
  exact
    { reg := inv.reg.step ⟨e, allowed, rfl⟩
      pruned_retired := by
        intro id gone
        show (Registry.apply tm s.reg e).pub.phase id = some .retired
        rcases after with ⟨_, same⟩ | ⟨x, _, ok, changed⟩
        · rw [same]
          exact inv.pruned_retired id gone
        · rw [changed]
          exact Publication.retired_stays inv.reg.pub ok (inv.pruned_retired id gone)
      pruned_unnamed := by
        intro id gone
        show Publication.unnamed (Registry.apply tm s.reg e).pub id
        rcases after with ⟨_, same⟩ | ⟨x, _, ok, changed⟩
        · rw [same]
          exact inv.pruned_unnamed id gone
        · rw [changed]
          exact Publication.unnamed_stays ok (inv.pruned_retired id gone)
            (inv.pruned_unnamed id gone)
      minted_bound := by
        intro id row
        show id < mintAfter s e
        have le := minted_le extra
        change (Registry.apply tm s.reg e).pub.phase id ≠ none at row
        rcases after with ⟨_, same⟩ | ⟨x, part, ok, changed⟩
        · rw [same] at row
          exact Nat.lt_of_lt_of_le (inv.minted_bound id row) le
        · rw [changed] at row
          by_cases before : s.reg.pub.phase id = none
          · by_cases creates : ∃ parent required now, x = .create id parent required now
            · obtain ⟨parent, required, now, rfl⟩ := creates
              rw [mint_of_create part]
              exact Nat.lt_succ_self id
            · exact absurd (Publication.none_stays inv.reg.pub ok before
                (fun parent required now is => creates ⟨parent, required, now, is⟩)) row
          · exact Nat.lt_of_lt_of_le (inv.minted_bound id before) le
      stage_fresh := by
        intro id bound gone
        rcases bind_origin bound with before | ⟨required, now, rfl⟩
        · exact inv.stage_fresh id before gone
        · have low := inv.pruned_minted gone
          have high : s.minted ≤ id := extra
          omega
      sources_present := by
        intro row member
        apply present_registry allowed
        change row ∈ sourcesAfter s e at member
        unfold sourcesAfter at member
        split at member
        · rcases List.mem_append.mp member with new | old
          · cases head : s.reg.pub.head with
            | none => simp [head] at new
            | some h =>
              simp only [head, Option.toList, List.map, List.mem_singleton] at new
              subst new
              exact inv.head_present head
          · exact inv.sources_present row (List.mem_filter.mp old).1
        · exact inv.sources_present row member
      bundles_present := by
        intro b id named
        apply present_registry allowed
        change bundlesAfter s e b = some id at named
        unfold bundlesAfter at named
        split at named
        · split at named
          · cases named
            exact extra
          · exact inv.bundles_present b id named
        · exact inv.bundles_present b id named
      stamps_present := by
        intro t kept
        apply present_registry allowed
        simp only [keptStamps, List.mem_filter] at kept
        rcases stamps_origin allowed kept.1 with old | ⟨v, p, rfl, rfl⟩
        · exact inv.stamps_present t (List.mem_filter.mpr ⟨old, kept.2⟩)
        · exact extra
      snaps_present := fun x member => present_registry allowed (inv.snaps_present x member)
      ledger_gone := fun g gone => Nat.lt_of_lt_of_le (inv.ledger_gone g gone) grows.1
      stamps_gone := fun v gone => Nat.lt_of_lt_of_le (inv.stamps_gone v gone) grows.2
      floor_row := by
        intro g floor
        change floorAfter s e = some g at floor
        rcases floor_cases s e with ⟨prior, bundle, expected, target, rfl⟩ | none | same
        · obtain ⟨at_, appended⟩ := ledger_advance allowed
          simp only [floorAfter, Option.some.injEq] at floor
          subst floor
          refine ⟨⟨prior, prior + 1, bundle⟩, ?_, rfl⟩
          simp only [keptLedger, List.mem_filter, decide_eq_true_eq]
          refine ⟨?_, fun gone => ?_⟩
          · show _ ∈ (Registry.apply tm s.reg _).release.ledger
            rw [appended]
            exact List.mem_cons_self
          · have := inv.ledger_gone _ gone
            omega
        · rw [none] at floor
          cases floor
        · rw [same] at floor
          obtain ⟨a, kept, next⟩ := inv.floor_row g floor
          exact ⟨a, keptLedger_registry allowed kept, next⟩
      snap_rows := by
        intro x member
        obtain ⟨ledger, stamps⟩ := inv.snap_rows x member
        refine ⟨ledger.imp id ?_, stamps.imp id ?_⟩
        · rintro ⟨a, kept, next⟩
          exact ⟨a, keptLedger_registry allowed kept, next⟩
        · rintro ⟨t, kept, version⟩
          exact ⟨t, keptStamps_registry allowed kept, version⟩ }

/-! ## Retention keeps the invariant -/

/-- The registry after a retired publication is deleted satisfies the
composite invariant. -/
theorem prune_registry {r : Registry.State} (inv : Registry.Inv r) {id : Nat}
    (retired : r.pub.phase id = some .retired) :
    Registry.Inv
      { r with
        pub := tombstone r.pub id
        manifest := fun j => if j = id then .initial else r.manifest j } := by
  obtain ⟨l1, l2, l3, l4, l5⟩ := inv.links
  obtain ⟨s1, s2, s3, s4, s5, s6⟩ := inv.staged
  obtain ⟨t1, t2, t3, t4⟩ := inv.tickets
  obtain ⟨m1, m2, m3⟩ := inv.sessions
  have other : ∀ j, j ∈ r.live → j ≠ id := by
    intro j member same
    subst same
    have := (t2 j).mp member
    simp [Registry.unfinished, retired] at this
  exact
    { pub := inv.pub.tombstone retired
      auth := inv.auth
      manifest := by
        intro j
        show Manifest.Inv (if j = id then .initial else r.manifest j)
        split
        · exact Manifest.Inv.initial
        · exact inv.manifest j
      index := inv.index
      channel := inv.channel
      release := inv.release
      stage := inv.stage
      links := ⟨l1, l2, l3, l4, l5⟩
      staged := ⟨s1, s2, s3, s4, s5, s6⟩
      tickets := by
        refine ⟨t1, t2, t3, fun j member => ?_⟩
        obtain ⟨w, observed, required⟩ := t4 j member
        refine ⟨w, observed, ?_⟩
        simpa [tombstone, Upkeep.pruneRow, Publication.setPub, other j member] using required
      sessions := by
        refine ⟨fun j absent => ?_, fun j writing => ?_, fun j x session whole => ?_⟩
        · show (if j = id then Manifest.State.initial else r.manifest j).session = none
          split
          · rfl
          · exact m1 j absent
        · have differs : j ≠ id := by
            rintro rfl
            have : r.pub.phase j = some .writingPointers := writing
            simp [retired] at this
          simpa [Registry.sealed, differs] using m2 j writing
        · by_cases same : j = id
          · simp [same, Manifest.State.initial] at session
          · simp only [same, ↓reduceIte] at session
            simpa [tombstone, Upkeep.pruneRow, Publication.setPub, same] using
              m3 j x session whole }

/-- Every publication a row refers to is listed in `refs`. -/
theorem mem_refs {s : State} {id : Nat} :
    id ∈ refs s ↔
      s.reg.pub.head = some id ∨ s.reg.stagePub = some id ∨ (∃ row ∈ s.sources, row.2 = id) ∨
        (∃ t ∈ keptStamps s, t.publication = id) ∨
        (∃ a ∈ keptLedger s, s.bundlePub a.bundle = some id) ∨
        ∃ x ∈ s.snaps, x.publication = id := by
  simp [refs, headRefs, stageRefs, channelRefs, stampRefs, ledgerRefs, snapRefs]

/-- The newest ledger row is retained. -/
theorem Inv.newest_ledger {s : State} (inv : Inv s) (some_ : s.reg.release.ledger ≠ []) :
    ∃ a ∈ keptLedger s, a.next = s.reg.release.ledger.length := by
  have line := inv.reg.release.ledger_chained
  have gone := inv.ledger_gone
  cases rows : s.reg.release.ledger with
  | nil => exact absurd rows some_
  | cons a rest =>
    rw [rows] at line gone
    refine ⟨a, ?_, line.2.1⟩
    simp only [keptLedger, rows, List.mem_filter, List.mem_cons, true_or, decide_eq_true_eq,
      true_and]
    intro deleted
    have := gone _ deleted
    have := line.2.1
    simp only [List.length_cons] at *
    omega

/-- The newest timestamp row is retained. -/
theorem Inv.newest_stamp {s : State} (inv : Inv s) (some_ : s.reg.release.timestamps ≠ []) :
    ∃ t ∈ keptStamps s, t.version = s.reg.release.timestamps.length := by
  have line := inv.reg.release.timestamps_numbered
  have gone := inv.stamps_gone
  cases rows : s.reg.release.timestamps with
  | nil => exact absurd rows some_
  | cons t rest =>
    rw [rows] at line gone
    refine ⟨t, ?_, line.1⟩
    simp only [keptStamps, rows, List.mem_filter, List.mem_cons, true_or, decide_eq_true_eq,
      true_and]
    intro deleted
    have := gone _ deleted
    have := line.1
    simp only [List.length_cons] at *
    omega

/-- Deleting a retired publication that nothing references keeps the
invariant. -/
theorem Inv.prune {s : State} (inv : Inv s) {id : Nat} (allowed : Allowed tm s (.prune id)) :
    Inv (apply tm s (.prune id)) := by
  obtain ⟨retired, _, unreferenced, _⟩ := allowed
  have refs := mem_refs (s := s) (id := id)
  have stays : ∀ x, present s x → x ≠ id → present (apply tm s (.prune id)) x := by
    intro x row differs
    refine ⟨row.1, fun gone => ?_⟩
    rcases List.mem_cons.mp gone with same | older
    · exact differs same
    · exact row.2 older
  have base := inv.reg.pub
  exact
    { reg := prune_registry inv.reg retired
      pruned_retired := by
        intro j gone
        rcases List.mem_cons.mp gone with rfl | older
        · exact retired
        · exact inv.pruned_retired j older
      pruned_unnamed := by
        intro j gone p
        have pending := base.pending_slot p
        have slot := base.slot_phase
        have old : j ∈ s.pruned →
            (s.reg.pub.wm p).mutable ≠ some j ∧ (s.reg.pub.wm p).pending ≠ some j ∧
              (s.reg.pub.wm p).restore ≠ some j :=
          fun before => inv.pruned_unnamed j before p
        show ((tombstone s.reg.pub id).wm p).mutable ≠ some j ∧
          ((tombstone s.reg.pub id).wm p).pending ≠ some j ∧
          ((tombstone s.reg.pub id).wm p).restore ≠ some j
        simp only [tombstone, Upkeep.pruneRow]
        rcases List.mem_cons.mp gone with rfl | older <;> grind
      minted_bound := inv.minted_bound
      stage_fresh := by
        intro j bound gone
        rcases List.mem_cons.mp gone with rfl | older
        · exact unreferenced (refs.mpr (.inr (.inl bound)))
        · exact inv.stage_fresh j bound older
      sources_present := fun row member =>
        stays _ (inv.sources_present row member) (by
          rintro rfl
          exact unreferenced (refs.mpr (.inr (.inr (.inl ⟨row, member, rfl⟩)))))
      bundles_present := by
        intro b x named
        change (if s.bundlePub b = some id then none else s.bundlePub b) = some x at named
        split at named
        · cases named
        · exact stays x (inv.bundles_present b x named) (by
            rintro rfl
            contradiction)
      stamps_present := fun t kept =>
        stays _ (inv.stamps_present t kept) (by
          rintro rfl
          exact unreferenced (refs.mpr (.inr (.inr (.inr (.inl ⟨t, kept, rfl⟩))))))
      snaps_present := fun x member =>
        stays _ (inv.snaps_present x member) (by
          rintro rfl
          exact unreferenced (refs.mpr (.inr (.inr (.inr (.inr (.inr ⟨x, member, rfl⟩)))))))
      ledger_gone := inv.ledger_gone
      stamps_gone := inv.stamps_gone
      floor_row := inv.floor_row
      snap_rows := inv.snap_rows }

/-- Deleting a ledger row that is not the newest and that nothing names keeps
the invariant. -/
theorem Inv.pruneLedger {s : State} (inv : Inv s) {g : Nat}
    (allowed : Allowed tm s (.pruneLedger g)) : Inv (apply tm s (.pruneLedger g)) := by
  obtain ⟨⟨a, kept, next⟩, older, unpinned⟩ := allowed
  simp only [pins, List.mem_append, Option.mem_toList, List.mem_map, not_or, not_exists,
    not_and] at unpinned
  have still : ∀ b ∈ keptLedger s, b.next ≠ g → b ∈ keptLedger (apply tm s (.pruneLedger g)) := by
    intro b member differs
    simp only [keptLedger, List.mem_filter, decide_eq_true_eq] at member ⊢
    exact ⟨member.1, by simp [apply, member.2, differs]⟩
  exact
    { reg := inv.reg
      pruned_retired := inv.pruned_retired
      pruned_unnamed := inv.pruned_unnamed
      minted_bound := inv.minted_bound
      stage_fresh := inv.stage_fresh
      sources_present := inv.sources_present
      bundles_present := inv.bundles_present
      stamps_present := inv.stamps_present
      snaps_present := inv.snaps_present
      ledger_gone := by
        intro h gone
        rcases List.mem_cons.mp gone with rfl | before
        · have bound := Release.chained_bound inv.reg.release.ledger_chained a
            (List.mem_filter.mp kept).1
          show h < s.reg.release.ledger.length
          omega
        · exact inv.ledger_gone h before
      stamps_gone := inv.stamps_gone
      floor_row := by
        intro h floor
        obtain ⟨b, member, reached⟩ := inv.floor_row h floor
        exact ⟨b, still b member (by rw [reached]; rintro rfl; exact unpinned.1 floor), reached⟩
      snap_rows := by
        intro x member
        obtain ⟨ledger, stamps⟩ := inv.snap_rows x member
        refine ⟨ledger.imp id ?_, stamps⟩
        rintro ⟨b, retained, reached⟩
        exact ⟨b, still b retained (by
          rw [reached]
          exact fun same => unpinned.2 x member same), reached⟩ }

/-- Deleting a timestamp row that is not the newest and that no snapshot
names keeps the invariant. -/
theorem Inv.pruneTimestamp {s : State} (inv : Inv s) {v : Nat}
    (allowed : Allowed tm s (.pruneTimestamp v)) : Inv (apply tm s (.pruneTimestamp v)) := by
  obtain ⟨⟨t, kept, version⟩, older, unpinned⟩ := allowed
  simp only [pins, List.mem_map, not_exists, not_and] at unpinned
  have still : ∀ u ∈ keptStamps s, u.version ≠ v →
      u ∈ keptStamps (apply tm s (.pruneTimestamp v)) := by
    intro u member differs
    simp only [keptStamps, List.mem_filter, decide_eq_true_eq] at member ⊢
    exact ⟨member.1, by simp [apply, member.2, differs]⟩
  have fewer : ∀ u ∈ keptStamps (apply tm s (.pruneTimestamp v)), u ∈ keptStamps s := by
    intro u member
    simp only [keptStamps, List.mem_filter, decide_eq_true_eq] at member ⊢
    exact ⟨member.1, fun gone => member.2 (by simp [apply, gone])⟩
  exact
    { reg := inv.reg
      pruned_retired := inv.pruned_retired
      pruned_unnamed := inv.pruned_unnamed
      minted_bound := inv.minted_bound
      stage_fresh := inv.stage_fresh
      sources_present := inv.sources_present
      bundles_present := inv.bundles_present
      stamps_present := fun u member => inv.stamps_present u (fewer u member)
      snaps_present := inv.snaps_present
      ledger_gone := inv.ledger_gone
      stamps_gone := by
        intro h gone
        rcases List.mem_cons.mp gone with rfl | before
        · have bound := Release.numbered_bound inv.reg.release.timestamps_numbered t
            (List.mem_filter.mp kept).1
          show h < s.reg.release.timestamps.length
          omega
        · exact inv.stamps_gone h before
      floor_row := inv.floor_row
      snap_rows := by
        intro x member
        obtain ⟨ledger, stamps⟩ := inv.snap_rows x member
        refine ⟨ledger, stamps.imp id ?_⟩
        rintro ⟨u, retained, numbered⟩
        exact ⟨u, still u retained (by
          rw [numbered]
          exact fun same => unpinned x member same), numbered⟩ }

/-- Forgetting a superseded attestation keeps the invariant. -/
theorem Inv.forget {s : State} (inv : Inv s) {r : Nat} (allowed : Allowed tm s (.forget r)) :
    Inv (apply tm s (.forget r)) :=
  { reg :=
      { pub := inv.reg.pub
        auth := inv.reg.auth
        manifest := inv.reg.manifest
        index := inv.reg.index
        channel := ChannelHistory.inv_step inv.reg.channel ⟨.forget r, allowed, rfl⟩
        release := inv.reg.release
        stage := inv.reg.stage
        links := ⟨inv.reg.links.1, inv.reg.links.2, inv.reg.links.3, inv.reg.links.4,
          inv.reg.links.5⟩
        staged := ⟨inv.reg.staged.1, inv.reg.staged.2, inv.reg.staged.3, inv.reg.staged.4,
          inv.reg.staged.5, inv.reg.staged.6⟩
        tickets := ⟨inv.reg.tickets.1, inv.reg.tickets.2, inv.reg.tickets.3, inv.reg.tickets.4⟩
        sessions := ⟨inv.reg.sessions.1, inv.reg.sessions.2, inv.reg.sessions.3⟩ }
    pruned_retired := inv.pruned_retired
    pruned_unnamed := inv.pruned_unnamed
    minted_bound := inv.minted_bound
    stage_fresh := inv.stage_fresh
    sources_present := fun row member => inv.sources_present row (List.mem_filter.mp member).1
    bundles_present := inv.bundles_present
    stamps_present := inv.stamps_present
    snaps_present := inv.snaps_present
    ledger_gone := inv.ledger_gone
    stamps_gone := inv.stamps_gone
    floor_row := inv.floor_row
    snap_rows := inv.snap_rows }

/-- Retaining a snapshot of the head keeps the invariant. -/
theorem Inv.retain {s : State} (inv : Inv s) : Inv (apply tm s .retain) := by
  cases head : s.reg.pub.head with
  | none => simpa [apply, head] using inv
  | some h =>
    have taken : apply tm s .retain =
        { s with
          snaps :=
            ⟨h, s.reg.release.ledger.length, s.reg.release.timestamps.length⟩ :: s.snaps } := by
      simp [apply, head]
    rw [taken]
    exact
      { reg := inv.reg
        pruned_retired := inv.pruned_retired
        pruned_unnamed := inv.pruned_unnamed
        minted_bound := inv.minted_bound
        stage_fresh := inv.stage_fresh
        sources_present := inv.sources_present
        bundles_present := inv.bundles_present
        stamps_present := inv.stamps_present
        snaps_present := by
          intro x member
          rcases List.mem_cons.mp member with rfl | older
          · exact inv.head_present head
          · exact inv.snaps_present x older
        ledger_gone := inv.ledger_gone
        stamps_gone := inv.stamps_gone
        floor_row := inv.floor_row
        snap_rows := by
          intro x member
          rcases List.mem_cons.mp member with rfl | older
          · constructor
            · by_cases empty : s.reg.release.ledger = []
              · exact .inl (by simp [empty])
              · exact .inr (inv.newest_ledger empty)
            · by_cases empty : s.reg.release.timestamps = []
              · exact .inl (by simp [empty])
              · exact .inr (inv.newest_stamp empty)
          · exact inv.snap_rows x older }

/-- Deleting snapshots keeps the invariant. -/
theorem Inv.dropSnapshot {s : State} (inv : Inv s) (id : Nat) :
    Inv (apply tm s (.dropSnapshot id)) :=
  { reg := inv.reg
    pruned_retired := inv.pruned_retired
    pruned_unnamed := inv.pruned_unnamed
    minted_bound := inv.minted_bound
    stage_fresh := inv.stage_fresh
    sources_present := inv.sources_present
    bundles_present := inv.bundles_present
    stamps_present := inv.stamps_present
    snaps_present := fun x member => inv.snaps_present x (List.mem_filter.mp member).1
    ledger_gone := inv.ledger_gone
    stamps_gone := inv.stamps_gone
    floor_row := inv.floor_row
    snap_rows := fun x member => inv.snap_rows x (List.mem_filter.mp member).1 }

/-- Every step keeps the invariant. -/
theorem Inv.step {s t : State} (inv : Inv s) (step : Step tm s t) : Inv t := by
  obtain ⟨e, allowed, rfl⟩ := step
  cases e with
  | registry e => exact inv.registry allowed.1 allowed.2
  | prune id => exact inv.prune allowed
  | pruneLedger g => exact inv.pruneLedger allowed
  | pruneTimestamp v => exact inv.pruneTimestamp allowed
  | forget r => exact inv.forget allowed
  | retain => exact inv.retain
  | dropSnapshot id => exact inv.dropSnapshot id

/-- The invariant holds in every state reachable from one that satisfies
it. -/
theorem Inv.reach {s t : State} (run : Star (Step tm) s t) (inv : Inv s) : Inv t := by
  induction run with
  | refl => exact inv
  | tail _ step ih => exact ih.step step

end Hub.Publish.RegistryUpkeep
