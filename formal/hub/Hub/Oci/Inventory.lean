import Hub.Base
import Hub.Sql.Guard

/-!
# Provider inventory

An inventory generation is Hub's record of what one placement of one
registry physically holds (`oci_provider_inventory_generations` and its
object rows). Registry deletion commits only when a complete generation of
every placement is empty, and repair plans are built from the objects a
generation classifies as untracked. A generation that says "complete" while
missing objects therefore loses data's last witness: the registry is
recorded as deleted with objects still stored and billed, or an object is
never offered for repair.

Any replica may build a generation, and a replica can stall for any length
of time in the middle of one. The rules:

* **The build is leased, and the token is unique to the acquisition.**
  `begin` takes the placement's inventory lease, receives a token that was
  never issued before, and starts a new generation. Every later write of the
  build (`append`, `complete`) names the token and commits only if it is the
  current one, in the same statement. This is `Hub.Lease` instantiated; the
  token is a fresh random value, modelled as a counter.
* **Pages are appended and the generation sealed only at the epoch the
  generation was started at.** The generation stores the registry's mutation
  epoch at `begin`. `append` and `complete` compare it with the current epoch on
  the registry state row. Every writer that can create or remove an object
  advances that epoch (`Hub.Oci.Gc`), so a generation that seals has listed
  the provider over an interval in which no such writer committed.
* **A generation is used only while its epoch is still current**
  (`Usable`).

`usable_exact` is the result: a usable generation lists exactly the objects
the placement holds.

## A token derived from the placement

If the token is a function of the placement (a hash of a seed and the
placement id), every acquisition presents the same token and the comparison
no longer tells holders apart. `Step false` is that protocol.
`derived_token_seals_incomplete` runs it with no fault but one stall: replica
1 lists both objects, stalls before sealing; replica 2 takes over and starts
a new, empty generation; replica 1 resumes and seals it. The generation is
complete, current, and empty, while the placement holds two objects.
`unique_token_refuses_stale_seal` is the protocol on the same schedule.
`Hub.Lease.reused_token_double_write` is the same failure in general.

## Classification

`classify` sorts a listed object: `tracked` when the catalog has its digest,
`claimed` when a pusher holds a materialization claim on it, `untracked`
otherwise. Only an untracked object may enter a repair plan
(`untracked_is_repairable`), which is the precondition of the `repair` step
of `Hub.Oci.Gc`.

## What backs each guard

`guards_backed` lists them. The token comparison is a compare-and-swap on
the lease row the statement locks; the epoch comparison reads the registry
state row every catalog-affecting writer updates.

## Theorems

* `check_sound`, `check_complete`, `trace_reaches`: the decision accepts
  exactly the allowed steps and a replay takes only steps of the protocol.
* `guards_backed`: every guard is backed.
* `Inv.initial`, `Inv.step`, `Inv.reach`: the invariant holds in every
  reachable state.
* `holds_iff`: what holding the lease means.
* `usable_exact`: a usable generation lists exactly what the placement holds.
* `usable_empty_means_empty`: a usable generation with no rows means the
  placement holds nothing.
* `mutation_retires_generation`: any object writer makes the generation
  unusable.
* `superseded_refused`: after a takeover the earlier holder's writes are
  refused.
* `can_finish`, `can_complete`: from any state a usable generation can be
  built.
* `derived_token_seals_incomplete`, `unique_token_refuses_stale_seal`: why
  the token must be unique.
* `untracked_is_repairable`: an untracked object is neither catalogued nor
  claimed.
-/

namespace Hub.Oci.Inventory

/-! ## State -/

/-- One inventory generation of one placement. -/
structure Generation where
  /-- The registry mutation epoch when the build began (`start_epoch`). -/
  epoch : Nat
  /-- The object rows appended so far. -/
  pages : List Nat
  /-- Whether the generation is complete. -/
  sealed : Bool
  deriving DecidableEq, Repr

/-- One placement of one registry, its inventory lease, and the replicas
that may build its inventory. -/
structure State where
  /-- The registry mutation epoch (`oci_registry_state.mutation_epoch`). -/
  epoch : Nat
  /-- The objects the placement holds, in the provider's listing order. This
  is the provider's state. -/
  objects : List Nat
  /-- The token of the current lease holder (`claim_token`). -/
  holder : Option Nat
  /-- The next unused token. -/
  nextToken : Nat
  /-- The token each replica believes it holds. Replica-local. -/
  granted : Nat → Option Nat
  /-- How many objects of the listing each replica has appended.
  Replica-local. -/
  cursor : Nat → Nat
  /-- The generation being built or last built. -/
  generation : Generation

/-- A placement holding `objects`, with no generation built. -/
def State.initial (objects : List Nat) : State :=
  { epoch := 0, objects, holder := none, nextToken := 0, granted := fun _ => none,
    cursor := fun _ => 0, generation := ⟨0, [], false⟩ }

/-- One step of a replica or of a writer of the registry. -/
inductive Event where
  /-- A replica takes the lease (it is free, or expired by the replica's
  clock) and starts a new generation. -/
  | begin_ (replica : Nat)
  /-- A replica appends the next object of the listing. -/
  | append (replica : Nat)
  /-- A replica that has listed everything seals the generation. -/
  | complete (replica : Nat)
  /-- A catalog-affecting writer stores an object. -/
  | mutate (digest : Nat)
  deriving DecidableEq, Repr

/-! ## Guards and effects -/

/-- Whether a replica's token is the current holder's. -/
def holds (s : State) (replica : Nat) : Bool :=
  match s.granted replica, s.holder with
  | some mine, some current => mine == current
  | _, _ => false

/-- Whether a step may happen.

* `begin_`, `mutate`: always. A replica whose clock says the lease expired
  cannot be told otherwise.
* `append`: the replica's token is current, the generation is at the current
  epoch and not sealed, and the listing has a next object.
* `complete`: the replica's token is current, the generation is at the current
  epoch and not sealed, and the replica has appended the whole listing. -/
def guard (s : State) : Event → Bool
  | .begin_ _ => true
  | .append replica =>
    holds s replica && s.generation.epoch == s.epoch && !s.generation.sealed &&
      decide (s.cursor replica < s.objects.length)
  | .complete replica =>
    holds s replica && s.generation.epoch == s.epoch && !s.generation.sealed &&
      s.cursor replica == s.objects.length
  | .mutate _ => true

/-- A step may happen when its guard holds. -/
def Allowed (s : State) (e : Event) : Prop :=
  guard s e = true

/-- Whether a step is allowed is decided by evaluating its guard. -/
instance (s : State) (e : Event) : Decidable (Allowed s e) := by
  unfold Allowed; infer_instance

/-- What a step does. With `unique`, an acquisition receives a token never
issued before; without it, every acquisition receives token zero, which is
what a token derived from the placement amounts to. -/
def apply (unique : Bool) (s : State) : Event → State
  | .begin_ replica =>
    let token := if unique then s.nextToken else 0
    { s with
      holder := some token
      nextToken := s.nextToken + 1
      granted := fun r => if r = replica then some token else s.granted r
      cursor := fun r => if r = replica then 0 else s.cursor r
      generation := ⟨s.epoch, [], false⟩ }
  | .append replica =>
    match s.objects[s.cursor replica]? with
    | some d =>
      { s with
        cursor := fun r => if r = replica then s.cursor replica + 1 else s.cursor r
        generation := { s.generation with pages := s.generation.pages ++ [d] } }
    | none => s
  | .complete _ => { s with generation := { s.generation with sealed := true } }
  | .mutate d => { s with epoch := s.epoch + 1, objects := d :: s.objects }

/-- One step. `Step true` is the protocol; `Step false` is the protocol with
a token derived from the placement. -/
def Step (unique : Bool) (s t : State) : Prop :=
  ∃ e, Allowed s e ∧ t = apply unique s e

/-! ## Deciding steps -/

/-- Why a step is refused. -/
inductive Refusal where
  /-- The caller's token is not the current holder's: it was taken over, or
  never held the lease. -/
  | notHolder
  /-- A writer changed the registry since the generation began. Start a new
  generation. -/
  | staleEpoch
  /-- The generation is already complete. -/
  | alreadySealed
  /-- Append: the listing has no further object. -/
  | listingExhausted
  /-- Seal: the listing has not been appended in full. -/
  | listingIncomplete
  deriving DecidableEq, Repr

/-- The reason a refused step is refused: the first condition that fails. -/
def reason (s : State) : Event → Refusal
  | .begin_ _ | .mutate _ => .notHolder
  | .append replica =>
    if !holds s replica then .notHolder
    else if s.generation.epoch != s.epoch then .staleEpoch
    else if s.generation.sealed then .alreadySealed
    else .listingExhausted
  | .complete replica =>
    if !holds s replica then .notHolder
    else if s.generation.epoch != s.epoch then .staleEpoch
    else if s.generation.sealed then .alreadySealed
    else .listingIncomplete

/-- Decides whether a step is allowed, and says why not. -/
def check (s : State) (e : Event) : Except Refusal Unit :=
  if guard s e then .ok () else .error (reason s e)

/-- A step the check accepts is allowed. -/
theorem check_sound {s : State} {e : Event} (accepted : check s e = .ok ()) : Allowed s e := by
  unfold check at accepted
  split at accepted
  · assumption
  · cases accepted

/-- An allowed step is accepted. -/
theorem check_complete {s : State} {e : Event} (allowed : Allowed s e) : check s e = .ok () := by
  unfold Allowed at allowed
  simp [check, allowed]

/-- Replays steps from a state, recording for each whether it was accepted. A
refused step changes nothing and the replay continues. -/
def trace (unique : Bool) (s : State) : List Event → List (Except Refusal Unit) × State
  | [] => ([], s)
  | e :: rest =>
    match check s e with
    | .ok () =>
      (.ok () :: (trace unique (apply unique s e) rest).1, (trace unique (apply unique s e) rest).2)
    | .error why => (.error why :: (trace unique s rest).1, (trace unique s rest).2)

/-- A trace takes only steps of the protocol it was run with. -/
theorem trace_reaches (unique : Bool) :
    ∀ (events : List Event) (s : State), Star (Step unique) s (trace unique s events).2
  | [], s => .refl s
  | e :: rest, s => by
    simp only [trace]
    split
    · next accepted =>
      exact Star.head ⟨e, check_sound accepted, rfl⟩ (trace_reaches unique rest _)
    · exact trace_reaches unique rest s

open Hub.Sql in
/-- Every guard of the build's statements, with what backs it. -/
def guards : List GuardDecl :=
  [ ⟨"begin", "the lease is free or expired", .compareAndSwap,
      "oci_provider_inventory_generations.claim_token, claim_expires_at"⟩,
    ⟨"append", "the caller's token is current", .compareAndSwap,
      "oci_provider_inventory_generations.claim_token, locked by the statement"⟩,
    ⟨"append", "the generation is at the current epoch", .sharedGuardRow,
      "oci_registry_state.mutation_epoch: every object writer advances it"⟩,
    ⟨"append", "the generation is not sealed", .compareAndSwap,
      "oci_provider_inventory_generations.state"⟩,
    ⟨"seal", "the caller's token is current", .compareAndSwap,
      "oci_provider_inventory_generations.claim_token, locked by the statement"⟩,
    ⟨"seal", "the generation is at the current epoch", .sharedGuardRow,
      "oci_registry_state.mutation_epoch: every object writer advances it"⟩,
    ⟨"seal", "the generation is not sealed", .compareAndSwap,
      "oci_provider_inventory_generations.state"⟩ ]

/-- No guard of the inventory build is an unprotected snapshot read. -/
theorem guards_backed : Hub.Sql.allBacked guards = true := by
  decide

/-! ## The invariant -/

/-- A generation may be used when it is complete and no object writer has
committed since it began. -/
def Usable (s : State) : Prop :=
  s.generation.sealed = true ∧ s.generation.epoch = s.epoch

/-- What every reachable state of the protocol satisfies. -/
structure Inv (s : State) : Prop where
  /-- Every token a replica holds was issued. -/
  issued : ∀ r t, s.granted r = some t → t < s.nextToken
  /-- The generation began at or before the current epoch. -/
  not_ahead : s.generation.epoch ≤ s.epoch
  /-- At the current epoch, every row is an object the placement holds. -/
  sound : s.generation.epoch = s.epoch → ∀ d ∈ s.generation.pages, d ∈ s.objects
  /-- At the current epoch, the current holder has appended every object
  before its cursor. -/
  progress : s.generation.epoch = s.epoch → ∀ r, holds s r = true →
    ∀ (i d : Nat), i < s.cursor r → s.objects[i]? = some d → d ∈ s.generation.pages
  /-- A sealed generation at the current epoch has every object. -/
  complete : s.generation.sealed = true → s.generation.epoch = s.epoch →
    ∀ d ∈ s.objects, d ∈ s.generation.pages

/-- A placement with no generation satisfies the invariant. -/
theorem Inv.initial (objects : List Nat) : Inv (State.initial objects) :=
  ⟨(by intro r t h; cases h), Nat.le_refl _, (by intro _ d h; cases h),
    (by intro _ r h; cases h), (by intro h; cases h)⟩

variable {s : State}

/-- What holding the lease means. -/
theorem holds_iff {r : Nat} :
    holds s r = true ↔ ∃ t, s.granted r = some t ∧ s.holder = some t := by
  unfold holds
  cases s.granted r <;> cases s.holder <;> simp <;> exact eq_comm

/-- Every step of the protocol preserves the invariant. -/
theorem Inv.step {t : State} (inv : Inv s) (step : Step true s t) : Inv t := by
  obtain ⟨e, ok, rfl⟩ := step
  cases e with
  | begin_ replica =>
    refine ⟨?_, Nat.le_refl _, (by intro _ d h; cases h), ?_, (by intro h; cases h)⟩
    · intro r t h
      show t < s.nextToken + 1
      by_cases same : r = replica
      · have : (some s.nextToken : Option Nat) = some t := by simpa [apply, same] using h
        cases this
        exact Nat.lt_succ_self _
      · have old : s.granted r = some t := by simpa [apply, same] using h
        exact Nat.lt_succ_of_lt (inv.issued r t old)
    · intro _ r held i d before
      by_cases same : r = replica
      · have : (apply true s (.begin_ replica)).cursor r = 0 := by simp [apply, same]
        omega
      · -- Another replica's token was issued earlier, so it is not the new one.
        exfalso
        obtain ⟨t, mine, current⟩ := holds_iff.mp held
        have old : s.granted r = some t := by simpa [apply, same] using mine
        have fresh : (some s.nextToken : Option Nat) = some t := by simpa [apply] using current
        cases fresh
        exact Nat.lt_irrefl _ (inv.issued r _ old)
  | append replica =>
    simp only [Allowed, guard, Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq,
      Bool.not_eq_true'] at ok
    obtain ⟨⟨⟨held, current⟩, open_⟩, more⟩ := ok
    obtain ⟨d0, next⟩ : ∃ d0, s.objects[s.cursor replica]? = some d0 :=
      ⟨_, List.getElem?_eq_getElem more⟩
    have eq : apply true s (.append replica) =
        { s with
          cursor := fun r => if r = replica then s.cursor replica + 1 else s.cursor r
          generation := { s.generation with pages := s.generation.pages ++ [d0] } } := by
      simp only [apply, next]
    rw [eq]
    refine ⟨inv.issued, inv.not_ahead, ?_, ?_, ?_⟩
    · intro _ d hd
      rcases List.mem_append.mp hd with old | new
      · exact inv.sound current d old
      · rw [List.mem_singleton.mp new]
        exact List.mem_of_getElem? next
    · intro _ r heldR i d before found
      refine List.mem_append.mpr ?_
      by_cases same : r = replica
      · subst same
        have before' : i < s.cursor r + 1 := by simpa using before
        by_cases last : i = s.cursor r
        · subst last
          exact .inr (List.mem_singleton.mpr (Option.some.inj (found.symm.trans next)))
        · exact .inl (inv.progress current r held i d (by omega) found)
      · have before' : i < s.cursor r := by simpa [same] using before
        exact .inl (inv.progress current r heldR i d before' found)
    · intro sealed
      exact absurd sealed (by simp [open_])
  | complete replica =>
    simp only [Allowed, guard, Bool.and_eq_true, beq_iff_eq, Bool.not_eq_true'] at ok
    obtain ⟨⟨⟨held, current⟩, _⟩, done⟩ := ok
    refine ⟨inv.issued, inv.not_ahead, inv.sound, inv.progress, ?_⟩
    intro _ _ d (hd : d ∈ s.objects)
    obtain ⟨i, bound, at_⟩ := List.mem_iff_getElem.mp hd
    exact inv.progress current replica held i d (by omega)
      (at_ ▸ List.getElem?_eq_getElem bound)
  | mutate d =>
    have behind : s.generation.epoch ≠ s.epoch + 1 := by
      have := inv.not_ahead
      omega
    exact ⟨inv.issued, Nat.le_succ_of_le inv.not_ahead, fun h => absurd h behind,
      fun h => absurd h behind, fun _ h => absurd h behind⟩

/-- The invariant holds in every state the protocol reaches from one that
satisfies it. -/
theorem Inv.reach {t : State} (run : Star (Step true) s t) (inv : Inv s) : Inv t :=
  Star.invariant (inv := Inv) (fun _ _ i st => Inv.step i st) run inv

/-! ## Safety -/

/-- **A usable generation is exact.** It lists an object if and only if the
placement holds it. -/
theorem usable_exact (inv : Inv s) (usable : Usable s) (d : Nat) :
    d ∈ s.generation.pages ↔ d ∈ s.objects :=
  ⟨inv.sound usable.2 d, inv.complete usable.1 usable.2 d⟩

/-- **Empty means empty.** A usable generation with no rows means the
placement holds no object. This is what registry deletion relies on. -/
theorem usable_empty_means_empty (inv : Inv s) (usable : Usable s)
    (empty : s.generation.pages = []) : s.objects = [] := by
  cases objects : s.objects with
  | nil => rfl
  | cons d rest =>
    have listed := (usable_exact inv usable d).mpr (by rw [objects]; exact List.mem_cons_self)
    rw [empty] at listed
    cases listed

/-- **Any object writer retires the generation.** After a catalog-affecting
writer commits, the generation is not usable and its appends and seals are
refused; a new one must be started. -/
theorem mutation_retires_generation (inv : Inv s) (unique : Bool) (d replica : Nat) :
    ¬ Usable (apply unique s (.mutate d)) ∧
      ¬ Allowed (apply unique s (.mutate d)) (.append replica) ∧
      ¬ Allowed (apply unique s (.mutate d)) (.complete replica) := by
  have behind : s.generation.epoch ≠ s.epoch + 1 := by
    have := inv.not_ahead
    omega
  refine ⟨fun usable => behind usable.2, ?_, ?_⟩ <;>
    simp [Allowed, guard, apply, behind]

/-- **A superseded holder is fenced.** After another replica takes the lease,
the earlier holder's append and seal are refused, however long it stalled
and whatever it believes. -/
theorem superseded_refused (inv : Inv s) {old new : Nat} (other : old ≠ new) :
    ¬ Allowed (apply true s (.begin_ new)) (.append old) ∧
      ¬ Allowed (apply true s (.begin_ new)) (.complete old) := by
  have fenced : holds (apply true s (.begin_ new)) old = false := by
    cases held : holds (apply true s (.begin_ new)) old with
    | false => rfl
    | true =>
      exfalso
      obtain ⟨t, mine, current⟩ := holds_iff.mp held
      have was : s.granted old = some t := by simpa [apply, other] using mine
      have fresh : (some s.nextToken : Option Nat) = some t := by simpa [apply] using current
      cases fresh
      exact Nat.lt_irrefl _ (inv.issued old _ was)
  constructor <;> simp [Allowed, guard, fenced]

/-! ## Exits -/

/-- Appending the rest of the listing, then sealing. -/
theorem can_finish (r : Nat) :
    ∀ (left : Nat) (s : State), holds s r = true → s.generation.epoch = s.epoch →
      s.generation.sealed = false → s.cursor r + left = s.objects.length →
      CanReach (Step true) Usable s := by
  intro left
  induction left with
  | zero =>
    intro s held current open_ done
    exact CanReach.after
      ⟨.complete r, by simp [Allowed, guard, held, current, open_]; omega, rfl⟩
      (CanReach.now ⟨rfl, current⟩)
  | succ n ih =>
    intro s held current open_ more
    have bound : s.cursor r < s.objects.length := by omega
    obtain ⟨d0, next⟩ : ∃ d0, s.objects[s.cursor r]? = some d0 :=
      ⟨_, List.getElem?_eq_getElem bound⟩
    have eq : apply true s (.append r) =
        { s with
          cursor := fun x => if x = r then s.cursor r + 1 else s.cursor x
          generation := { s.generation with pages := s.generation.pages ++ [d0] } } := by
      simp only [apply, next]
    refine CanReach.after
      ⟨.append r, by simp [Allowed, guard, held, current, open_, bound], rfl⟩ ?_
    rw [eq]
    exact ih _ held current open_ (by simp; omega)

/-- **A usable generation can always be built.** From any state, whoever
holds the lease and whatever was half built, a replica can take the lease,
list the placement, and seal. -/
theorem can_complete (s : State) (r : Nat) : CanReach (Step true) Usable s := by
  refine CanReach.after ⟨.begin_ r, rfl, rfl⟩ ?_
  exact can_finish r s.objects.length _ (by simp [holds, apply]) rfl rfl (by simp [apply])

/-! ## Why the token must be unique -/

/-- The schedule with one stall: replica 1 lists both objects and stalls;
replica 2 takes over and starts a new generation; replica 1 resumes and
seals. -/
def stalledSeal : List Event :=
  [.begin_ 1, .append 1, .append 1, .begin_ 2, .complete 1]

/-- **With a token derived from the placement, a stalled holder seals
another holder's empty generation.** Every step is accepted, and the result
is a generation that is complete and current and lists nothing, for a
placement that holds two objects. -/
theorem derived_token_seals_incomplete :
    Star (Step false) (State.initial [10, 11])
        (trace false (State.initial [10, 11]) stalledSeal).2 ∧
      Usable (trace false (State.initial [10, 11]) stalledSeal).2 ∧
      (trace false (State.initial [10, 11]) stalledSeal).2.generation.pages = [] ∧
      (trace false (State.initial [10, 11]) stalledSeal).2.objects = [10, 11] :=
  ⟨trace_reaches false _ _, ⟨by decide, by decide⟩, by decide, by decide⟩

/-- With a unique token the same schedule refuses the stalled holder's seal,
and the generation is not complete. -/
theorem unique_token_refuses_stale_seal :
    (trace true (State.initial [10, 11]) stalledSeal).1.map (·.toBool) =
        [true, true, true, true, false] ∧
      (trace true (State.initial [10, 11]) stalledSeal).2.generation.sealed = false := by
  decide

/-! ## Classification -/

/-- What a listed object is. -/
inductive Class where
  /-- The catalog has its digest. -/
  | tracked
  /-- A pusher holds a materialization claim on its digest. -/
  | claimed
  /-- Neither: nothing in the database accounts for it. -/
  | untracked
  deriving DecidableEq, Repr

/-- Classifies a listed object against the catalog and the claims, read in
the transaction that appends the page. -/
def classify (catalogued claimed : List Nat) (d : Nat) : Class :=
  if catalogued.contains d then .tracked else if claimed.contains d then .claimed else .untracked

/-- An untracked object is neither catalogued nor claimed, which is what a
repair step requires of the digest it deletes. -/
theorem untracked_is_repairable {catalogued claimed : List Nat} {d : Nat}
    (untracked : classify catalogued claimed d = .untracked) : d ∉ catalogued ∧ d ∉ claimed := by
  unfold classify at untracked
  split at untracked
  · cases untracked
  · next notCatalogued =>
    split at untracked
    · cases untracked
    · next notClaimed => exact ⟨by simpa using notCatalogued, by simpa using notClaimed⟩

end Hub.Oci.Inventory
