import Terrane.Store

/-!
# Garbage collection

Writers add packs and move refs while one collector removes packs no ref
reaches. Nothing coordinates them but the object store. This module is the
protocol both sides follow and the proof that it never loses an object a ref
reaches, for every interleaving.

## The protocol

**Writers.** A writer works in a session (`Writer`). The session records the
store's answers: every object the store said it resolves (a `has` that
answered yes, or a pack the writer uploaded) and the time of the first
answer. A writer skips uploading an object only on such an answer. It
finishes with one compare-and-swap of a ref. The swap is accepted only if
the session is at most `window` old by the writer's clock, which may run
slow against the store's by `skew`, and only if every object reachable from
the new commit is either known to the session or already reachable from the
value the swap replaces. The gateway makes this closure check; the objects
it finds resolvable while checking count as session answers. A session that
outlives its window is abandoned and the writer starts over.

**The collector.** One collector holds the lease; `lease` is its epoch, and
every collector step names the epoch it believes it holds. A step naming a
stale epoch is refused. The collector's cycle is:

1. *Mark*: record the store time, then walk the object graph from every ref.
   The mark holds that time and at least every object reachable from a ref
   that has existed for `listLag`.
2. *Tombstone* a pack that is older than `grace`, has no tombstone, and is
   spare: each of its marked members is also in another pack without a
   tombstone. A pack with no marked member is the common case.
3. *Wait* until the store's clock is `delay` past the tombstone's own
   modification time.
4. *Mark again*.
5. *Delete* a tombstoned pack if the new mark was taken at least `delay`
   after its tombstone and each of its marked members is resolvable
   elsewhere. Otherwise *restore* it: remove the tombstone.

*Compaction* copies the marked members of a mostly dead pack into a new
pack. The old pack is then spare and goes through the same cycle.

A new collector *takes over* by raising the lease epoch. It inherits the
tombstones, which carry their own times, and none of the old collector's
marks.

## Why it is safe

A tombstone hides a pack from `has` and from nothing else. So a session that
knows an object learned it either from a pack with no tombstone, or from a
pack tombstoned after the session began (`Promised`). Its commit lands
within `window + skew` of its start, hence less than `delay` after that
tombstone, so the mark that licenses the pack's deletion is taken after the
commit and sees it. A session that begins after the tombstone is told the
object is absent and uploads it again. `Inv` is this argument as an
inductive invariant and `Inv.step` proves every step keeps it.

## Three rules the proof forces

A cycle of mark, tombstone, wait, mark, delete is not safe by itself: the
invariant is not inductive without the three rules below. Each is part of
the protocol an implementer must follow.

1. *Readers ignore tombstones.* A commit can land between a mark and the
   tombstone that mark licenses. If a tombstone hid a pack from readers, that
   commit's objects would be unreadable until the pack was restored. The
   guarantee is therefore `Readable` (the pack exists) at all times, and
   `Resolvable` (no tombstone) whenever no tombstone is outstanding
   (`reachable_resolvable`). Only `has` and the ref check consult tombstones.
2. *The wait is measured per pack, from the tombstone's own modification
   time, to the time of the second mark.* A collector that takes over cannot
   know when its predecessor started waiting; the tombstone's time is in the
   store.
3. *`delay` must also exceed the listing lag.* A mark finds refs by LIST,
   and LIST may omit a ref younger than `listLag`. A ref the second mark
   missed was created less than `listLag` before it; the bound
   `window + skew + listLag < delay` puts its writer's session after the
   tombstone. With a store whose LIST is immediately consistent `listLag` is
   zero and the bound is the familiar `delay > window + skew`.

Two further points follow from the proof and bind an implementer:

* The ref check never trusts an object because it was reachable a moment
  ago. Only a session answer, or reachability from the exact value the swap
  replaces, counts. Creating a ref at an existing commit therefore needs the
  commit's closure in the session like any other commit.
* `grace` plays no part in safety. It keeps the collector away from packs an
  open session just uploaded (`upload_outlives_window`), which needs
  `window + skew ≤ grace`.

`single_mark_unsafe` shows what the tombstone and second mark are for: a
collector that marks once and deletes loses a commit made between its mark
and its delete.

## What the model assumes

* A mark is a snapshot: it holds every object reachable at its time from the
  refs LIST must show.
* The epoch check and the destructive request it guards are one step. A
  collector must stop issuing destructive requests before its lease can
  expire.
* The store's clock does not go backwards.

## Theorems

* `Inv.step`: every step of the protocol preserves the invariant.
* `Inv.quiet`: a store with no sessions, no mark, and no tombstones, whose refs reach only stored objects, satisfies it.
* `reachable_readable`: in every reachable state every object reachable from every ref can be read.
* `reachable_resolvable`: with no tombstone outstanding, every such object is resolvable.
* `stale_collector_refused`, `stale_collector_never_acts`: a collector whose epoch is stale changes nothing, now or later.
* `young_never_tombstoned`: a pack younger than `grace` is never tombstoned.
* `upload_outlives_window`: a pack uploaded in a session stays resolvable for the session's whole window.
* `needed_pack_restored`: a tombstoned pack that alone holds a marked object cannot be deleted and can be restored, which makes the object resolvable.
* `compact_spare`, `compact_preserves`: compaction makes the old pack spare and keeps the invariant.
* `single_mark_unsafe`: marking once and deleting loses reachable objects.
* `check_sound`: a step the executable check accepts is allowed.
-/

namespace Terrane.Collect

open Terrane.Store

/-! ## Timing -/

/-- The protocol's time constants, in seconds of the store's clock. -/
structure Timing where
  /-- C, the commit window: a session's ref swap must land within this long
  of the session's first answer, by the writer's clock. -/
  window : Nat
  /-- G, the grace window: a pack younger than this is never tombstoned. -/
  grace : Nat
  /-- D, the delay between a pack's tombstone and the mark that may license
  its deletion. -/
  delay : Nat
  /-- The most a writer's measure of its own session age can fall short of
  the store's. -/
  skew : Nat
  /-- The longest a newly created key can be missing from LIST. -/
  listLag : Nat
  deriving Repr

/-- The inequalities the protocol's safety and usefulness rest on. -/
structure Timing.Valid (tm : Timing) : Prop where
  /-- A session that began before a tombstone has ended, and its ref is
  listed, before the mark that may delete the pack. -/
  delay_long : tm.window + tm.skew + tm.listLag < tm.delay
  /-- A pack uploaded in a session cannot be tombstoned while the session can
  still commit. -/
  grace_long : tm.window + tm.skew ≤ tm.grace

/-- The deployed constants: a 6 hour commit window, a 24 hour grace window,
5 minutes of clock skew, a listing lag equal to the grace window (the most
the store's LIST is allowed), and a delay of 31 hours. -/
def Timing.standard : Timing :=
  { window := 6 * 3600, grace := 24 * 3600, delay := 31 * 3600, skew := 300,
    listLag := 24 * 3600 }

/-- The deployed constants satisfy the inequalities. -/
theorem Timing.standard_valid : Timing.standard.Valid :=
  ⟨by decide, by decide⟩

/-! ## State -/

/-- A ref as the collector sees it. -/
structure Ref (ρ α : Type) where
  /-- The ref's name. -/
  name : ρ
  /-- The store time at which the ref's key was created. Deleting a ref keeps
  the key, so this never changes. -/
  created : Nat
  /-- The commit the ref names, or `none` for a deleted ref. -/
  head : Option α
  deriving DecidableEq, Repr

/-- A writer's session. -/
structure Writer (α : Type) where
  /-- The store time of the session's first answer. -/
  first : Nat
  /-- The objects the store has told this session it resolves. -/
  known : List α
  deriving Repr

/-- A collector's mark. -/
structure Mark (α : Type) where
  /-- The store time the mark was taken. -/
  taken : Nat
  /-- The objects the mark found reachable. -/
  live : List α
  deriving Repr

/-- Everything the protocol's participants share or hold. -/
structure State (ι α ρ ω : Type) where
  /-- The packs in the store. -/
  packs : List (Pack ι α)
  /-- The refs: heads, tags, and job refs alike. All are roots. -/
  refs : List (Ref ρ α)
  /-- The open sessions, by writer. -/
  writers : ω → Option (Writer α)
  /-- The lease epoch. Only the collector holding this epoch may act. -/
  lease : Nat
  /-- The lease holder's latest mark. -/
  mark : Option (Mark α)
  /-- The store's clock. -/
  now : Nat

/-- One step of a participant. -/
inductive Event (ι α ρ ω : Type) where
  /-- A writer asks whether the store resolves an object and is told yes. -/
  | has (writer : ω) (object : α)
  /-- A writer uploads a pack. -/
  | upload (writer : ω) (pack : ι) (members : List α)
  /-- A writer swaps a ref from `expect` to `commit`. -/
  | commit (writer : ω) (ref : ρ) (expect : Option α) (commit : α)
  /-- A writer gives up its session. -/
  | abandon (writer : ω)
  /-- A ref is deleted. -/
  | unref (ref : ρ)
  /-- The collector records a mark holding `live`. -/
  | mark (epoch : Nat) (live : List α)
  /-- The collector tombstones a pack. -/
  | tombstone (epoch : Nat) (pack : ι)
  /-- The collector removes a pack's tombstone. -/
  | restore (epoch : Nat) (pack : ι)
  /-- The collector deletes a pack. -/
  | delete (epoch : Nat) (pack : ι)
  /-- The collector writes a new pack holding objects copied from others. -/
  | compact (epoch : Nat) (pack : ι) (members : List α)
  /-- A new collector takes the lease. -/
  | takeover
  /-- Time passes. -/
  | tick (elapsed : Nat)

variable {ι α ρ ω : Type} {tm : Timing} {g : Graph α}

/-- An object some ref reaches. -/
def Rooted (g : Graph α) (refs : List (Ref ρ α)) (o : α) : Prop :=
  ∃ x ∈ refs, ∃ c, x.head = some c ∧ Reachable g [c] o

/-- The session after the store answers that it resolves `objects`. The first
answer opens the session and fixes its start. -/
def learn (now : Nat) (objects : List α) : Option (Writer α) → Writer α
  | none => { first := now, known := objects }
  | some w => { w with known := objects ++ w.known }

/-- A pack with a tombstone written at `now`, if it is pack `i`. -/
def entomb [DecidableEq ι] (now : Nat) (i : ι) (p : Pack ι α) : Pack ι α :=
  if p.id = i then { p with tombstone := some now } else p

/-- A pack with its tombstone removed, if it is pack `i`. -/
def revive [DecidableEq ι] (i : ι) (p : Pack ι α) : Pack ι α :=
  if p.id = i then { p with tombstone := none } else p

/-- Pack `i` is spare under a mark: each of its marked members is also held
by a different pack that has no tombstone. Removing a spare pack takes no
marked object away. -/
def Spare (packs : List (Pack ι α)) (i : ι) (live : List α) (p : Pack ι α) : Prop :=
  ∀ o ∈ p.members, o ∈ live → ∃ q ∈ packs, q.id ≠ i ∧ q.tombstone = none ∧ o ∈ q.members

/-- Whether a pack's tombstone is at least `delay` older than the mark. -/
def waited (tm : Timing) (m : Mark α) (p : Pack ι α) : Bool :=
  match p.tombstone with
  | some at_ => decide (at_ + tm.delay ≤ m.taken)
  | none => false

/-- The swap's condition on the ref: every record of the name holds `expect`,
and a name that has no record holds nothing. -/
def Expects (refs : List (Ref ρ α)) (r : ρ) (expect : Option α) : Prop :=
  (∀ x ∈ refs, x.name = r → x.head = expect) ∧ (expect ≠ none → ∃ x ∈ refs, x.name = r)

/-- The tombstone step's condition on pack `i` under mark `m`. -/
def Candidate (tm : Timing) (s : State ι α ρ ω) (m : Mark α) (i : ι) : Prop :=
  (∃ p ∈ s.packs, p.id = i) ∧
    ∀ p ∈ s.packs, p.id = i →
      p.tombstone = none ∧ p.born + tm.grace < s.now ∧ Spare s.packs i m.live p

/-- The delete step's condition on pack `i` under mark `m`. -/
def Doomed (tm : Timing) (s : State ι α ρ ω) (m : Mark α) (i : ι) : Prop :=
  (∃ p ∈ s.packs, p.id = i) ∧
    ∀ p ∈ s.packs, p.id = i →
      waited tm m p = true ∧ ∀ o ∈ p.members, o ∈ m.live → Resolvable s.packs o

/-- The mark step's condition: `live` holds every object reachable from a ref
old enough that LIST must show it. -/
def Complete (tm : Timing) (g : Graph α) (s : State ι α ρ ω) (live : List α) : Prop :=
  ∀ x ∈ s.refs, x.created + tm.listLag ≤ s.now →
    ∀ c, x.head = some c → ∀ o, Reachable g [c] o → o ∈ live

/-- When a step may happen. -/
def Allowed (tm : Timing) (g : Graph α) (s : State ι α ρ ω) : Event ι α ρ ω → Prop
  | .has _ o => Resolvable s.packs o
  | .upload _ _ _ => True
  | .commit w r expect c =>
    ∃ session, s.writers w = some session ∧ s.now ≤ session.first + tm.window + tm.skew ∧
      Expects s.refs r expect ∧
      ∀ o, Reachable g [c] o → o ∈ session.known ∨ Reachable g expect.toList o
  | .abandon _ => True
  | .unref _ => True
  | .mark epoch live => epoch = s.lease ∧ Complete tm g s live
  | .tombstone epoch i => epoch = s.lease ∧ ∃ m, s.mark = some m ∧ Candidate tm s m i
  | .restore epoch _ => epoch = s.lease
  | .delete epoch i => epoch = s.lease ∧ ∃ m, s.mark = some m ∧ Doomed tm s m i
  | .compact epoch j members =>
    epoch = s.lease ∧ (∀ p ∈ s.packs, p.id ≠ j) ∧ ∀ o ∈ members, Readable s.packs o
  | .takeover => True
  | .tick _ => True

section Apply

variable [DecidableEq ι] [DecidableEq α] [DecidableEq ρ] [DecidableEq ω]

/-- The state after the store tells a writer it resolves `objects`. -/
def State.learns (s : State ι α ρ ω) (w : ω) (objects : List α) : State ι α ρ ω :=
  { s with writers := fun x => if x = w then some (learn s.now objects (s.writers w))
                               else s.writers x }

/-- The state after an upload of pack `i`. A pack that exists is left as it
is: create-if-absent on an immutable key. -/
def State.addPack (s : State ι α ρ ω) (i : ι) (members : List α) : State ι α ρ ω :=
  if s.packs.any (fun p => decide (p.id = i)) then s
  else { s with packs := s.packs ++ [⟨i, members, s.now, none⟩] }

/-- The state after ref `r` is set to commit `c`. A name with no record gets
one, created now. -/
def State.setHead (s : State ι α ρ ω) (r : ρ) (c : α) : State ι α ρ ω :=
  { s with refs :=
      if s.refs.any (fun x => decide (x.name = r)) then
        s.refs.map fun x => if x.name = r then { x with head := some c } else x
      else s.refs ++ [⟨r, s.now, some c⟩] }

/-- What a step does. An upload teaches the session those members the store
resolves afterwards: all of them, unless the pack already existed under a
tombstone. -/
def apply (s : State ι α ρ ω) : Event ι α ρ ω → State ι α ρ ω
  | .has w o => s.learns w [o]
  | .upload w i members =>
    (s.addPack i members).learns w
      (members.filter fun o => decide (Resolvable (s.addPack i members).packs o))
  | .commit _ r _ c => s.setHead r c
  | .abandon w => { s with writers := fun x => if x = w then none else s.writers x }
  | .unref r =>
    { s with refs := s.refs.map fun x => if x.name = r then { x with head := none } else x }
  | .mark _ live => { s with mark := some ⟨s.now, live⟩ }
  | .tombstone _ i => { s with packs := s.packs.map (entomb s.now i) }
  | .restore _ i => { s with packs := s.packs.map (revive i) }
  | .delete _ i => { s with packs := s.packs.filter fun p => decide (p.id ≠ i) }
  | .compact _ j members => { s with packs := s.packs ++ [⟨j, members, s.now, none⟩] }
  | .takeover => { s with lease := s.lease + 1, mark := none }
  | .tick elapsed => { s with now := s.now + elapsed }

/-- One step of the system: any participant takes any step it is allowed. -/
def Step (tm : Timing) (g : Graph α) (s t : State ι α ρ ω) : Prop :=
  ∃ e, Allowed tm g s e ∧ t = apply s e

end Apply

/-! ## The invariant -/

/-- A ref created at `created` may rely on `o`: some pack holds it, and if
that pack has a tombstone, the tombstone is no more than a commit window
older than the ref and any mark taken `delay` after it holds `o`. Such a
pack cannot be deleted while it alone holds `o`. -/
def Covered (tm : Timing) (packs : List (Pack ι α)) (mark : Option (Mark α)) (created : Nat)
    (o : α) : Prop :=
  ∃ p ∈ packs, o ∈ p.members ∧ ∀ at_, p.tombstone = some at_ →
    created ≤ at_ + tm.window + tm.skew ∧
      ∀ m, mark = some m → at_ + tm.delay ≤ m.taken → o ∈ m.live

/-- A session begun at `first` may rely on `o`: some pack holds it, and if
that pack has a tombstone, the tombstone is not older than the session. -/
def Promised (packs : List (Pack ι α)) (first : Nat) (o : α) : Prop :=
  ∃ p ∈ packs, o ∈ p.members ∧ ∀ at_, p.tombstone = some at_ → first ≤ at_

/-- The protocol's invariant. -/
structure Inv (tm : Timing) (g : Graph α) (s : State ι α ρ ω) : Prop where
  /-- The mark was not taken in the future. -/
  mark_past : ∀ m, s.mark = some m → m.taken ≤ s.now
  /-- No session began in the future. -/
  writer_past : ∀ w session, s.writers w = some session → session.first ≤ s.now
  /-- No ref was created in the future. -/
  ref_past : ∀ x ∈ s.refs, x.created ≤ s.now
  /-- Every tombstone was written when its pack was older than `grace`, and
  not in the future. -/
  tomb_old : ∀ p ∈ s.packs, ∀ at_, p.tombstone = some at_ → p.born + tm.grace < at_ ∧ at_ ≤ s.now
  /-- Every object a ref reaches is covered. -/
  rooted : ∀ x ∈ s.refs, ∀ c, x.head = some c → ∀ o, Reachable g [c] o →
    Covered tm s.packs s.mark x.created o
  /-- Every object a session knows is promised, while the session can still
  commit. -/
  known : ∀ w session, s.writers w = some session →
    s.now ≤ session.first + tm.window + tm.skew → ∀ o ∈ session.known,
      Promised s.packs session.first o

/-- Adding packs keeps an object covered. -/
theorem Covered.mono {packs packs' : List (Pack ι α)} {mark : Option (Mark α)} {created : Nat}
    {o : α} (sub : ∀ p ∈ packs, p ∈ packs') (h : Covered tm packs mark created o) :
    Covered tm packs' mark created o :=
  let ⟨p, hp, rest⟩ := h
  ⟨p, sub p hp, rest⟩

/-- Adding packs keeps an object promised. -/
theorem Promised.mono {packs packs' : List (Pack ι α)} {first : Nat} {o : α}
    (sub : ∀ p ∈ packs, p ∈ packs') (h : Promised packs first o) : Promised packs' first o :=
  let ⟨p, hp, rest⟩ := h
  ⟨p, sub p hp, rest⟩

/-- What `has` answers is promised to any session. -/
theorem promised_of_resolvable {packs : List (Pack ι α)} {o : α} (h : Resolvable packs o)
    (first : Nat) : Promised packs first o :=
  let ⟨p, hp, live, ho⟩ := h
  ⟨p, hp, ho, fun at_ tomb => by rw [live] at tomb; cases tomb⟩

/-- The timing argument. An object promised to a session still inside its
window is covered for a ref created by now: a tombstone on its pack is too
recent for any existing mark to license a deletion. -/
theorem Promised.covered (valid : tm.Valid) {packs : List (Pack ι α)} {mark : Option (Mark α)}
    {first created now : Nat} {o : α} (h : Promised packs first o)
    (markPast : ∀ m, mark = some m → m.taken ≤ now) (young : created ≤ now)
    (window : now ≤ first + tm.window + tm.skew) : Covered tm packs mark created o := by
  obtain ⟨p, hp, ho, tomb⟩ := h
  refine ⟨p, hp, ho, fun at_ hat => ⟨?_, fun m hm late => ?_⟩⟩
  · have := tomb at_ hat
    omega
  · have := tomb at_ hat
    have := markPast m hm
    have := valid.delay_long
    omega

/-- `waited` holds exactly when the pack has a tombstone at least `delay`
older than the mark. -/
theorem waited_iff {m : Mark α} {p : Pack ι α} :
    waited tm m p = true ↔ ∃ at_, p.tombstone = some at_ ∧ at_ + tm.delay ≤ m.taken := by
  unfold waited
  cases p.tombstone <;> simp

section Preservation

variable [DecidableEq ι] [DecidableEq α] [DecidableEq ρ] [DecidableEq ω]
variable {s : State ι α ρ ω}

omit [DecidableEq ι] [DecidableEq α] [DecidableEq ρ] in
/-- A session may learn any object the store resolves. -/
theorem Inv.learns (inv : Inv tm g s) (w : ω) {objects : List α}
    (fresh : ∀ o ∈ objects, Resolvable s.packs o) : Inv tm g (s.learns w objects) where
  mark_past := inv.mark_past
  ref_past := inv.ref_past
  tomb_old := inv.tomb_old
  rooted := inv.rooted
  writer_past := by
    intro x session hx
    simp only [State.learns] at hx
    split at hx
    · cases hx
      cases prev : s.writers w with
      | none => exact Nat.le_refl _
      | some w₀ => exact inv.writer_past w w₀ prev
    · exact inv.writer_past x session hx
  known := by
    intro x session hx window o ho
    simp only [State.learns] at hx
    split at hx
    · cases hx
      cases prev : s.writers w with
      | none =>
        rw [prev] at ho
        exact promised_of_resolvable (fresh o ho) _
      | some w₀ =>
        rw [prev] at ho window
        rcases List.mem_append.mp ho with ho | ho
        · exact promised_of_resolvable (fresh o ho) _
        · exact inv.known w w₀ prev window o ho
    · exact inv.known x session hx window o ho

omit [DecidableEq ι] [DecidableEq α] [DecidableEq ρ] [DecidableEq ω] in
/-- Adding a pack without a tombstone keeps the invariant. -/
theorem Inv.grow (inv : Inv tm g s) (pack : Pack ι α) (live : pack.tombstone = none) :
    Inv tm g { s with packs := s.packs ++ [pack] } where
  mark_past := inv.mark_past
  writer_past := inv.writer_past
  ref_past := inv.ref_past
  tomb_old := by
    intro p hp at_ hat
    rcases List.mem_append.mp hp with hp | hp
    · exact inv.tomb_old p hp at_ hat
    · rw [List.mem_singleton.mp hp, live] at hat
      cases hat
  rooted := fun x hx c hc o reach =>
    (inv.rooted x hx c hc o reach).mono fun _ hp => List.mem_append_left _ hp
  known := fun w session hw window o ho =>
    (inv.known w session hw window o ho).mono fun _ hp => List.mem_append_left _ hp

omit [DecidableEq α] [DecidableEq ρ] [DecidableEq ω] in
/-- An upload keeps the invariant, whether or not the pack existed. -/
theorem Inv.addPack (inv : Inv tm g s) (i : ι) (members : List α) :
    Inv tm g (s.addPack i members) := by
  unfold State.addPack
  split
  · exact inv
  · exact inv.grow _ rfl

omit [DecidableEq ι] [DecidableEq α] [DecidableEq ω] in
/-- A ref swap keeps the invariant when the session is inside its window and
the new commit's closure is known to it or lies under the replaced value. -/
theorem Inv.commit (valid : tm.Valid) (inv : Inv tm g s) {r : ρ} {expect : Option α} {c : α}
    {session : Writer α} (window : s.now ≤ session.first + tm.window + tm.skew)
    (expects : Expects s.refs r expect)
    (promised : ∀ o ∈ session.known, Promised s.packs session.first o)
    (closure : ∀ o, Reachable g [c] o → o ∈ session.known ∨ Reachable g expect.toList o) :
    Inv tm g (s.setHead r c) := by
  -- An object under the new commit is covered for any record of the ref.
  have fresh : ∀ o, Reachable g [c] o → ∀ created, created ≤ s.now →
      (∀ o, Reachable g expect.toList o → Covered tm s.packs s.mark created o) →
      Covered tm s.packs s.mark created o := by
    intro o reach created young kept
    rcases closure o reach with ho | ho
    · exact (promised o ho).covered valid inv.mark_past young window
    · exact kept o ho
  refine { mark_past := inv.mark_past, writer_past := inv.writer_past, tomb_old := inv.tomb_old,
           known := inv.known, ref_past := ?_, rooted := ?_ }
  · intro x hx
    simp only [State.setHead] at hx
    split at hx
    · obtain ⟨y, hy, rfl⟩ := List.mem_map.mp hx
      split <;> exact inv.ref_past y hy
    · rcases List.mem_append.mp hx with hx | hx
      · exact inv.ref_past x hx
      · rw [List.mem_singleton.mp hx]
        exact Nat.le_refl _
  · intro x hx c' hc o reach
    simp only [State.setHead] at hx
    split at hx
    · obtain ⟨y, hy, rfl⟩ := List.mem_map.mp hx
      by_cases named : y.name = r
      · simp only [named, ↓reduceIte] at hc ⊢
        cases hc
        refine fresh o reach y.created (inv.ref_past y hy) fun o' reach' => ?_
        have head := expects.1 y hy named
        cases expect with
        | none => exact absurd reach' Reachable.not_nil
        | some old => exact inv.rooted y hy old head o' reach'
      · simp only [named, ↓reduceIte] at hc ⊢
        exact inv.rooted y hy c' hc o reach
    · rename_i unnamed
      rcases List.mem_append.mp hx with hx | hx
      · exact inv.rooted x hx c' hc o reach
      · rw [List.mem_singleton.mp hx] at hc ⊢
        cases hc
        refine fresh o reach s.now (Nat.le_refl _) fun o' reach' => ?_
        cases expect with
        | none => exact absurd reach' Reachable.not_nil
        | some old =>
          obtain ⟨y, hy, named⟩ := expects.2 (by simp)
          exact absurd (List.any_eq_true.mpr ⟨y, hy, by simpa using named⟩) unnamed

omit [DecidableEq ι] [DecidableEq α] [DecidableEq ρ] [DecidableEq ω] in
/-- A mark keeps the invariant. A ref too young to be listed is safe without
being marked: any tombstone on its objects is younger than `delay`. -/
theorem Inv.mark (valid : tm.Valid) (inv : Inv tm g s) {live : List α}
    (complete : Complete tm g s live) : Inv tm g { s with mark := some ⟨s.now, live⟩ } where
  mark_past := by
    intro m hm
    cases hm
    exact Nat.le_refl _
  writer_past := inv.writer_past
  ref_past := inv.ref_past
  tomb_old := inv.tomb_old
  known := inv.known
  rooted := by
    intro x hx c hc o reach
    obtain ⟨p, hp, ho, tomb⟩ := inv.rooted x hx c hc o reach
    refine ⟨p, hp, ho, fun at_ hat => ⟨(tomb at_ hat).1, fun m hm late => ?_⟩⟩
    cases hm
    by_cases listed : x.created + tm.listLag ≤ s.now
    · exact complete x hx listed c hc o reach
    · have := (tomb at_ hat).1
      have := valid.delay_long
      have late : at_ + tm.delay ≤ s.now := late
      omega

omit [DecidableEq α] [DecidableEq ρ] [DecidableEq ω] in
/-- A tombstone seen after `entomb` is the new one on pack `i` or was there
before. -/
theorem entomb_tombstone {now : Nat} {i : ι} {p : Pack ι α} {at_ : Nat}
    (h : (entomb now i p).tombstone = some at_) :
    (p.id = i ∧ at_ = now) ∨ p.tombstone = some at_ := by
  unfold entomb at h
  split at h
  · rename_i named
    cases h
    exact .inl ⟨named, rfl⟩
  · exact .inr h

omit [DecidableEq α] [DecidableEq ρ] [DecidableEq ω] in
/-- `entomb` changes neither a pack's members nor its age. -/
theorem entomb_members (now : Nat) (i : ι) (p : Pack ι α) :
    (entomb now i p).members = p.members ∧ (entomb now i p).born = p.born := by
  unfold entomb
  split <;> exact ⟨rfl, rfl⟩

omit [DecidableEq α] [DecidableEq ρ] [DecidableEq ω] in
/-- A tombstone keeps the invariant. It is written now, so no existing mark is
`delay` past it and no session began after it. -/
theorem Inv.tombstone (valid : tm.Valid) (inv : Inv tm g s) {m : Mark α} {i : ι}
    (candidate : Candidate tm s m i) :
    Inv tm g { s with packs := s.packs.map (entomb s.now i) } where
  mark_past := inv.mark_past
  writer_past := inv.writer_past
  ref_past := inv.ref_past
  tomb_old := by
    intro p' hp' at_ hat
    obtain ⟨p, hp, rfl⟩ := List.mem_map.mp hp'
    rw [(entomb_members s.now i p).2]
    rcases entomb_tombstone hat with ⟨named, rfl⟩ | old
    · exact ⟨(candidate.2 p hp named).2.1, Nat.le_refl _⟩
    · exact inv.tomb_old p hp at_ old
  rooted := by
    intro x hx c hc o reach
    obtain ⟨p, hp, ho, tomb⟩ := inv.rooted x hx c hc o reach
    refine ⟨entomb s.now i p, List.mem_map_of_mem hp, by rw [(entomb_members s.now i p).1]; exact ho,
      fun at_ hat => ?_⟩
    rcases entomb_tombstone hat with ⟨_, rfl⟩ | old
    · refine ⟨Nat.le_trans (inv.ref_past x hx) (by omega), fun m' hm' late => ?_⟩
      have := inv.mark_past m' hm'
      have := valid.delay_long
      omega
    · exact tomb at_ old
  known := by
    intro w session hw window o ho
    obtain ⟨p, hp, hmem, tomb⟩ := inv.known w session hw window o ho
    refine ⟨entomb s.now i p, List.mem_map_of_mem hp,
      by rw [(entomb_members s.now i p).1]; exact hmem, fun at_ hat => ?_⟩
    rcases entomb_tombstone hat with ⟨_, rfl⟩ | old
    · exact inv.writer_past w session hw
    · exact tomb at_ old

omit [DecidableEq α] [DecidableEq ρ] [DecidableEq ω] in
/-- `revive` changes neither members nor age and adds no tombstone. -/
theorem revive_spec (i : ι) (p : Pack ι α) :
    (revive i p).members = p.members ∧ (revive i p).born = p.born ∧
      ∀ at_, (revive i p).tombstone = some at_ → p.tombstone = some at_ := by
  unfold revive
  split
  · exact ⟨rfl, rfl, fun _ h => by cases h⟩
  · exact ⟨rfl, rfl, fun _ h => h⟩

omit [DecidableEq α] [DecidableEq ρ] [DecidableEq ω] in
/-- Removing a tombstone keeps the invariant. -/
theorem Inv.restore (inv : Inv tm g s) (i : ι) :
    Inv tm g { s with packs := s.packs.map (revive i) } where
  mark_past := inv.mark_past
  writer_past := inv.writer_past
  ref_past := inv.ref_past
  tomb_old := by
    intro p' hp' at_ hat
    obtain ⟨p, hp, rfl⟩ := List.mem_map.mp hp'
    rw [(revive_spec i p).2.1]
    exact inv.tomb_old p hp at_ ((revive_spec i p).2.2 at_ hat)
  rooted := by
    intro x hx c hc o reach
    obtain ⟨p, hp, ho, tomb⟩ := inv.rooted x hx c hc o reach
    exact ⟨revive i p, List.mem_map_of_mem hp, by rw [(revive_spec i p).1]; exact ho,
      fun at_ hat => tomb at_ ((revive_spec i p).2.2 at_ hat)⟩
  known := by
    intro w session hw window o ho
    obtain ⟨p, hp, hmem, tomb⟩ := inv.known w session hw window o ho
    exact ⟨revive i p, List.mem_map_of_mem hp, by rw [(revive_spec i p).1]; exact hmem,
      fun at_ hat => tomb at_ ((revive_spec i p).2.2 at_ hat)⟩

omit [DecidableEq α] [DecidableEq ρ] [DecidableEq ω] in
/-- A delete keeps the invariant. A ref that relied on the pack is in the mark,
so the delete condition found its object elsewhere; a session that relied on
it began at least `delay` ago and is over. -/
theorem Inv.delete (valid : tm.Valid) (inv : Inv tm g s) {m : Mark α} (hm : s.mark = some m)
    {i : ι} (doomed : Doomed tm s m i) :
    Inv tm g { s with packs := s.packs.filter fun p => decide (p.id ≠ i) } where
  mark_past := inv.mark_past
  writer_past := inv.writer_past
  ref_past := inv.ref_past
  tomb_old := fun p hp => inv.tomb_old p (List.mem_filter.mp hp).1
  rooted := by
    intro x hx c hc o reach
    obtain ⟨p, hp, ho, tomb⟩ := inv.rooted x hx c hc o reach
    by_cases named : p.id = i
    · -- The mark that dooms the pack holds `o`, so another pack resolves it.
      obtain ⟨at_, hat, late⟩ := waited_iff.mp (doomed.2 p hp named).1
      obtain ⟨q, hq, qlive, qo⟩ := (doomed.2 p hp named).2 o ho ((tomb at_ hat).2 m hm late)
      have other : q.id ≠ i := by
        intro same
        obtain ⟨at', hat', _⟩ := waited_iff.mp (doomed.2 q hq same).1
        rw [qlive] at hat'
        cases hat'
      exact ⟨q, List.mem_filter.mpr ⟨hq, by simpa using other⟩, qo,
        fun at' hat' => by rw [qlive] at hat'; cases hat'⟩
    · exact ⟨p, List.mem_filter.mpr ⟨hp, by simpa using named⟩, ho, tomb⟩
  known := by
    intro w session hw window o ho
    obtain ⟨p, hp, hmem, tomb⟩ := inv.known w session hw window o ho
    by_cases named : p.id = i
    · -- The pack's tombstone is at least as old as `delay`: the session is over.
      obtain ⟨at_, hat, late⟩ := waited_iff.mp (doomed.2 p hp named).1
      have := tomb at_ hat
      have := inv.mark_past m hm
      have := valid.delay_long
      have window : s.now ≤ session.first + tm.window + tm.skew := window
      omega
    · exact ⟨p, List.mem_filter.mpr ⟨hp, by simpa using named⟩, hmem, tomb⟩

/-- Every step of the protocol keeps the invariant. -/
theorem Inv.step (valid : tm.Valid) (inv : Inv tm g s) {e : Event ι α ρ ω}
    (allowed : Allowed tm g s e) : Inv tm g (apply s e) := by
  cases e with
  | has w o => exact inv.learns w fun o' ho' => by rw [List.mem_singleton.mp ho']; exact allowed
  | upload w i members =>
    exact (inv.addPack i members).learns w fun o ho => of_decide_eq_true (List.mem_filter.mp ho).2
  | commit w r expect c =>
    obtain ⟨session, hw, window, expects, closure⟩ := allowed
    exact inv.commit valid window expects (inv.known w session hw window) closure
  | abandon w =>
    refine { inv with writer_past := ?_, known := ?_ }
    · intro x session hx
      simp only [apply] at hx
      split at hx
      · cases hx
      · exact inv.writer_past x session hx
    · intro x session hx
      simp only [apply] at hx
      split at hx
      · cases hx
      · exact inv.known x session hx
  | unref r =>
    refine { inv with ref_past := ?_, rooted := ?_ }
    · intro x hx
      obtain ⟨y, hy, rfl⟩ := List.mem_map.mp hx
      split <;> exact inv.ref_past y hy
    · intro x hx c hc o reach
      obtain ⟨y, hy, rfl⟩ := List.mem_map.mp hx
      split at hc
      · cases hc
      · rename_i other
        simp only [other, ite_false]
        exact inv.rooted y hy c hc o reach
  | mark epoch live => exact inv.mark valid allowed.2
  | tombstone epoch i =>
    obtain ⟨_, m, _, candidate⟩ := allowed
    exact inv.tombstone valid candidate
  | restore epoch i => exact inv.restore i
  | delete epoch i =>
    obtain ⟨_, m, hm, doomed⟩ := allowed
    exact inv.delete valid hm doomed
  | compact epoch j members => exact inv.grow _ rfl
  | takeover =>
    refine { inv with mark_past := ?_, rooted := ?_ }
    · intro m hm
      cases hm
    · intro x hx c hc o reach
      obtain ⟨p, hp, ho, tomb⟩ := inv.rooted x hx c hc o reach
      exact ⟨p, hp, ho, fun at_ hat => ⟨(tomb at_ hat).1, fun m hm => by cases hm⟩⟩
  | tick elapsed =>
    exact
      { mark_past := fun m hm => Nat.le_trans (inv.mark_past m hm) (Nat.le_add_right _ _)
        writer_past := fun w session hw =>
          Nat.le_trans (inv.writer_past w session hw) (Nat.le_add_right _ _)
        ref_past := fun x hx => Nat.le_trans (inv.ref_past x hx) (Nat.le_add_right _ _)
        tomb_old := fun p hp at_ hat =>
          ⟨(inv.tomb_old p hp at_ hat).1,
            Nat.le_trans (inv.tomb_old p hp at_ hat).2 (Nat.le_add_right _ _)⟩
        rooted := inv.rooted
        known := fun w session hw window =>
          inv.known w session hw (Nat.le_trans (Nat.le_add_right _ _) window) }

end Preservation

/-! ## The guarantee -/

/-- A store at rest satisfies the invariant: no session, no mark, no
tombstone, and every object a ref reaches held by some pack. -/
theorem Inv.quiet {s : State ι α ρ ω} (noWriters : ∀ w, s.writers w = none)
    (noMark : s.mark = none) (noTombstones : ∀ p ∈ s.packs, p.tombstone = none)
    (refPast : ∀ x ∈ s.refs, x.created ≤ s.now)
    (stored : ∀ o, Rooted g s.refs o → Readable s.packs o) : Inv tm g s where
  mark_past := fun m hm => by rw [noMark] at hm; cases hm
  writer_past := fun w session hw => by rw [noWriters] at hw; cases hw
  ref_past := refPast
  tomb_old := fun p hp at_ hat => by rw [noTombstones p hp] at hat; cases hat
  rooted := by
    intro x hx c hc o reach
    obtain ⟨p, hp, ho⟩ := stored o ⟨x, hx, c, hc, reach⟩
    exact ⟨p, hp, ho, fun at_ hat => by rw [noTombstones p hp] at hat; cases hat⟩
  known := fun w session hw => by rw [noWriters] at hw; cases hw

section Guarantee

variable [DecidableEq ι] [DecidableEq α] [DecidableEq ρ] [DecidableEq ω]
variable {s₀ s : State ι α ρ ω}

/-- The invariant holds in every state the protocol reaches. -/
theorem Inv.reach (valid : tm.Valid) (run : Star (Step tm g) s₀ s) (init : Inv tm g s₀) :
    Inv tm g s :=
  Star.invariant (inv := Inv tm g)
    (fun _ _ inv ⟨_, allowed, eq⟩ => eq ▸ inv.step valid allowed) run init

/-- The collector never loses a reachable object. In every state reachable
by any interleaving of writers, collectors, takeovers, and time, every object
reachable from every ref is held by a pack that exists, so it can be read. -/
theorem reachable_readable (valid : tm.Valid) (run : Star (Step tm g) s₀ s)
    (init : Inv tm g s₀) : ∀ o, Rooted g s.refs o → Readable s.packs o := by
  rintro o ⟨x, hx, c, hc, reach⟩
  obtain ⟨p, hp, ho, _⟩ := (init.reach valid run).rooted x hx c hc o reach
  exact ⟨p, hp, ho⟩

/-- Whenever no tombstone is outstanding, every object reachable from every
ref is resolvable. -/
theorem reachable_resolvable (valid : tm.Valid) (run : Star (Step tm g) s₀ s)
    (init : Inv tm g s₀) (clean : ∀ p ∈ s.packs, p.tombstone = none) :
    ∀ o, Rooted g s.refs o → Resolvable s.packs o :=
  fun o rooted => (reachable_readable valid run init o rooted).resolvable clean

/-! ## The lease -/

omit [DecidableEq ι] [DecidableEq α] [DecidableEq ρ] [DecidableEq ω] in
/-- A collector step that names a stale epoch is refused, whichever step it
is. -/
theorem stale_collector_refused {s : State ι α ρ ω} {epoch : Nat} (stale : epoch ≠ s.lease)
    (i : ι) (objects : List α) :
    ¬ Allowed tm g s (.mark epoch objects) ∧ ¬ Allowed tm g s (.tombstone epoch i) ∧
      ¬ Allowed tm g s (.restore epoch i) ∧ ¬ Allowed tm g s (.delete epoch i) ∧
      ¬ Allowed tm g s (.compact epoch i objects) :=
  ⟨fun h => stale h.1, fun h => stale h.1, fun h => stale h, fun h => stale h.1,
    fun h => stale h.1⟩

/-- The lease epoch never falls. -/
theorem lease_mono (run : Star (Step tm g) s₀ s) : s₀.lease ≤ s.lease := by
  induction run with
  | refl => exact Nat.le_refl _
  | tail _ step ih =>
    obtain ⟨e, _, rfl⟩ := step
    refine Nat.le_trans ih ?_
    cases e <;> simp only [apply, State.learns, State.setHead, Nat.le_refl, Nat.le_succ]
    simp only [State.addPack]
    split <;> exact Nat.le_refl _

/-- Once a collector's epoch is stale it stays stale: it tombstones and
deletes nothing in any later state. -/
theorem stale_collector_never_acts (run : Star (Step tm g) s₀ s) {epoch : Nat}
    (stale : epoch < s₀.lease) (i : ι) :
    ¬ Allowed tm g s (.tombstone epoch i) ∧ ¬ Allowed tm g s (.delete epoch i) :=
  have stale' : epoch ≠ s.lease := Nat.ne_of_lt (Nat.lt_of_lt_of_le stale (lease_mono run))
  ⟨(stale_collector_refused stale' i []).2.1, (stale_collector_refused stale' i []).2.2.2.1⟩

/-! ## The grace window -/

omit [DecidableEq ι] [DecidableEq α] [DecidableEq ρ] [DecidableEq ω] in
/-- A pack younger than `grace` is never tombstoned. -/
theorem young_never_tombstoned {s : State ι α ρ ω} {epoch : Nat} {p : Pack ι α}
    (hp : p ∈ s.packs) (young : s.now ≤ p.born + tm.grace) :
    ¬ Allowed tm g s (.tombstone epoch p.id) := by
  rintro ⟨_, m, _, candidate⟩
  exact Nat.lt_irrefl _ (Nat.lt_of_lt_of_le (candidate.2 p hp rfl).2.1 young)

omit [DecidableEq ι] [DecidableEq α] [DecidableEq ρ] [DecidableEq ω] in
/-- A pack uploaded during a session stays resolvable for as long as the
session can commit, so the collector never forces an honest writer to start
over. -/
theorem upload_outlives_window {s : State ι α ρ ω} (valid : tm.Valid) (inv : Inv tm g s)
    {session : Writer α} {p : Pack ι α} (hp : p ∈ s.packs) (during : session.first ≤ p.born)
    (window : s.now ≤ session.first + tm.window + tm.skew) :
    ∀ o ∈ p.members, Resolvable s.packs o := by
  intro o ho
  refine ⟨p, hp, ?_, ho⟩
  cases tomb : p.tombstone with
  | none => rfl
  | some at_ =>
    have := inv.tomb_old p hp at_ tomb
    have := valid.grace_long
    omega

/-! ## Restore, not delete -/

/-- A tombstoned pack that a root has come to reach is restored, not
deleted. If the mark holds an object that nothing resolves, a pack holding
it cannot be deleted; the lease holder may restore it, and then the object is
resolvable again. -/
theorem needed_pack_restored {s : State ι α ρ ω} {m : Mark α} (hm : s.mark = some m)
    {p : Pack ι α} (hp : p ∈ s.packs) {o : α} (ho : o ∈ p.members) (live : o ∈ m.live)
    (needed : ¬ Resolvable s.packs o) :
    ¬ Allowed tm g s (.delete s.lease p.id) ∧ Allowed tm g s (.restore s.lease p.id) ∧
      Resolvable (apply s (.restore s.lease p.id)).packs o := by
  refine ⟨?_, rfl, revive p.id p, List.mem_map_of_mem hp, ?_, ?_⟩
  · rintro ⟨_, m', hm', doomed⟩
    rw [hm] at hm'
    cases hm'
    exact needed ((doomed.2 p hp rfl).2 o ho live)
  · simp [revive]
  · rw [(revive_spec p.id p).1]
    exact ho

/-! ## Compaction -/

omit [DecidableEq ι] [DecidableEq α] [DecidableEq ρ] [DecidableEq ω] in
/-- After the marked members of pack `i` are copied into a new pack `j`,
pack `i` is spare: it can be tombstoned and later deleted like a pack with
no marked member. -/
theorem compact_spare {s : State ι α ρ ω} {i j : ι} (distinct : j ≠ i) {live members : List α}
    {p : Pack ι α} (copied : ∀ o ∈ p.members, o ∈ live → o ∈ members) :
    Spare (s.packs ++ [⟨j, members, s.now, none⟩]) i live p :=
  fun o ho marked =>
    ⟨_, List.mem_append_right _ (List.mem_singleton.mpr rfl), distinct, rfl, copied o ho marked⟩

/-- Compaction keeps the invariant: copying objects into a new pack is safe
at any time. -/
theorem compact_preserves {s : State ι α ρ ω} (valid : tm.Valid) (inv : Inv tm g s)
    {j : ι} {members : List α} (allowed : Allowed tm g s (.compact s.lease j members)) :
    Inv tm g (apply s (.compact s.lease j members)) :=
  inv.step valid allowed

end Guarantee

/-! ## Why one mark is not enough -/

section Naive

variable [DecidableEq ι] [DecidableEq α] [DecidableEq ρ] [DecidableEq ω]

/-- The steps of a simpler collector: it marks once and deletes every pack
older than `grace` with no marked member. There are no tombstones, so `has`
keeps answering for a pack until the moment it is deleted. Writers behave
exactly as in the real protocol. -/
def NaiveAllowed (tm : Timing) (g : Graph α) (s : State ι α ρ ω) : Event ι α ρ ω → Prop
  | .delete epoch i =>
    epoch = s.lease ∧ ∃ m, s.mark = some m ∧
      ∀ p ∈ s.packs, p.id = i → p.born + tm.grace < s.now ∧ ∀ o ∈ p.members, o ∉ m.live
  | .tombstone _ _ => False
  | .restore _ _ => False
  | e => Allowed tm g s e

/-- One step of the simpler system. -/
def NaiveStep (tm : Timing) (g : Graph α) (s t : State ι α ρ ω) : Prop :=
  ∃ e, NaiveAllowed tm g s e ∧ t = apply s e

end Naive

/-- Marking once and deleting is unsafe, whatever the constants. From a store
at rest holding one old unreferenced pack: a writer asks `has` for the
pack's object and is told yes; the collector marks and finds nothing live;
the writer commits a ref to the object, inside its window and with its
closure known; the collector deletes the pack its mark showed dead. The ref
now reaches an object no pack holds. The tombstone closes this gap by hiding
the pack from `has` before the wait, and the second mark sees the commit. -/
theorem single_mark_unsafe (tm : Timing) :
    ∃ s₀ s : State Unit Unit Unit Unit, Inv tm ⟨fun _ => []⟩ s₀ ∧
      Star (NaiveStep tm ⟨fun _ => []⟩) s₀ s ∧
      ∃ o, Rooted ⟨fun _ => []⟩ s.refs o ∧ ¬ Readable s.packs o := by
  let g : Graph Unit := ⟨fun _ => []⟩
  let s₀ : State Unit Unit Unit Unit :=
    { packs := [⟨(), [()], 0, none⟩], refs := [], writers := fun _ => none, lease := 0,
      mark := none, now := tm.grace + 1 }
  let s₁ := apply s₀ (.has () ())
  let s₂ := apply s₁ (.mark 0 [])
  let s₃ := apply s₂ (.commit () () none ())
  let s₄ := apply s₃ (.delete 0 ())
  have init : Inv tm g s₀ :=
    Inv.quiet (fun _ => rfl) rfl (fun p hp => by rw [List.mem_singleton.mp hp])
      (fun x hx => by cases hx) (fun o ⟨x, hx, _⟩ => by cases hx)
  have has : Allowed tm g s₀ (.has () ()) :=
    ⟨_, List.mem_singleton.mpr rfl, rfl, List.mem_singleton.mpr rfl⟩
  have mark : Allowed tm g s₁ (.mark 0 []) := ⟨rfl, fun x hx => by cases hx⟩
  have commit : Allowed tm g s₂ (.commit () () none ()) :=
    ⟨⟨tm.grace + 1, [()]⟩, rfl, by show tm.grace + 1 ≤ tm.grace + 1 + tm.window + tm.skew; omega,
      ⟨(fun x hx => nomatch hx), fun h => absurd rfl h⟩,
      fun o _ => .inl (List.mem_singleton.mpr rfl)⟩
  have delete : NaiveAllowed tm g s₃ (.delete 0 ()) := by
    refine ⟨rfl, ⟨tm.grace + 1, []⟩, rfl, fun p hp _ => ?_⟩
    rw [List.mem_singleton.mp hp]
    exact ⟨by show 0 + tm.grace < tm.grace + 1; omega, fun o _ h => by cases h⟩
  have step₁ : NaiveStep tm g s₀ s₁ := ⟨.has () (), has, rfl⟩
  have step₂ : NaiveStep tm g s₁ s₂ := ⟨.mark 0 [], mark, rfl⟩
  have step₃ : NaiveStep tm g s₂ s₃ := ⟨.commit () () none (), commit, rfl⟩
  have step₄ : NaiveStep tm g s₃ s₄ := ⟨.delete 0 (), delete, rfl⟩
  refine ⟨s₀, s₄, init, (((Star.refl s₀).tail step₁).tail step₂).tail step₃ |>.tail step₄, (), ?_, ?_⟩
  · exact ⟨⟨(), tm.grace + 1, some ()⟩, List.mem_singleton.mpr rfl, (), rfl,
      .root (List.mem_singleton.mpr rfl)⟩
  · rintro ⟨p, hp, _⟩
    cases hp

/-! ## The executable check -/

/-- Why a step is refused. -/
inductive Refusal where
  /-- `has`: no pack without a tombstone holds the object. -/
  | notResolvable
  /-- Commit: the writer has no session. -/
  | noSession
  /-- Commit: the session is older than the commit window. -/
  | windowExpired
  /-- Commit: the ref does not hold the expected value. -/
  | refMoved
  /-- Commit: an object under the new commit is neither known to the session
  nor under the replaced value. -/
  | closureMissing
  /-- The graph walk ran out of fuel. -/
  | outOfFuel
  /-- A collector step named an epoch that is not the lease's. -/
  | staleLease
  /-- Mark: the mark omits an object a listed ref reaches. -/
  | incompleteMark
  /-- Tombstone or delete: the lease holder has no mark. -/
  | noMark
  /-- No pack has this identifier. -/
  | noSuchPack
  /-- Tombstone: the pack already has one. -/
  | alreadyTombstoned
  /-- Tombstone: the pack is younger than the grace window. -/
  | tooYoung
  /-- Tombstone or delete: the pack alone holds a marked object. -/
  | memberNeeded
  /-- Delete: the pack has no tombstone. -/
  | notTombstoned
  /-- Delete: the mark was taken less than `delay` after the tombstone. -/
  | waitNotOver
  /-- Compact: a pack with this identifier exists. -/
  | packExists
  /-- Compact: an object to copy is in no pack. -/
  | sourceMissing
  deriving DecidableEq, Repr

/-- The reason attached to the first check that fails. -/
def firstFailure : List (Bool × Refusal) → Option Refusal
  | [] => none
  | (ok, why) :: rest => if ok then firstFailure rest else some why

/-- A list of checks passes exactly when its first check holds and the rest
pass. -/
theorem firstFailure_cons {ok : Bool} {why : Refusal} {rest : List (Bool × Refusal)} :
    firstFailure ((ok, why) :: rest) = none ↔ ok = true ∧ firstFailure rest = none := by
  cases ok <;> simp [firstFailure]

section Check

variable [DecidableEq ι] [DecidableEq α] [DecidableEq ρ] [DecidableEq ω]

/-- `Spare` is decided by looking through the packs. -/
instance (packs : List (Pack ι α)) (i : ι) (live : List α) (p : Pack ι α) :
    Decidable (Spare packs i live p) := by
  unfold Spare; infer_instance

/-- `Expects` is decided by looking through the refs. -/
instance (refs : List (Ref ρ α)) (r : ρ) (expect : Option α) : Decidable (Expects refs r expect) := by
  unfold Expects; infer_instance

/-- `Candidate` is decided by looking through the packs. -/
instance (s : State ι α ρ ω) (m : Mark α) (i : ι) : Decidable (Candidate tm s m i) := by
  unfold Candidate; infer_instance

/-- `Doomed` is decided by looking through the packs. -/
instance (s : State ι α ρ ω) (m : Mark α) (i : ι) : Decidable (Doomed tm s m i) := by
  unfold Doomed; infer_instance

/-- The heads of the refs LIST must show. -/
def listedHeads (tm : Timing) (s : State ι α ρ ω) : List α :=
  (s.refs.filter fun x => decide (x.created + tm.listLag ≤ s.now)).filterMap Ref.head

/-- Decides whether a step is allowed and says why not. `none` accepts. The
graph walks spend `fuel`; the last check of each list is the step's whole
condition and the ones before it only give a more exact reason. -/
def check (tm : Timing) (g : Graph α) (fuel : Nat) (s : State ι α ρ ω) :
    Event ι α ρ ω → Option Refusal
  | .has _ o => firstFailure [(decide (Resolvable s.packs o), .notResolvable)]
  | .upload _ _ _ => none
  | .commit w r expect c =>
    match s.writers w with
    | none => some .noSession
    | some session =>
      match closure? g fuel [c], closure? g fuel expect.toList with
      | some fresh, some kept =>
        firstFailure
          [(decide (s.now ≤ session.first + tm.window + tm.skew), .windowExpired),
           (decide (Expects s.refs r expect), .refMoved),
           (fresh.all fun o => decide (o ∈ session.known ∨ o ∈ kept), .closureMissing)]
      | _, _ => some .outOfFuel
  | .abandon _ => none
  | .unref _ => none
  | .mark epoch live =>
    match closure? g fuel (listedHeads tm s) with
    | some reached =>
      firstFailure
        [(decide (epoch = s.lease), .staleLease),
         (reached.all fun o => decide (o ∈ live), .incompleteMark)]
    | none => some .outOfFuel
  | .tombstone epoch i =>
    match s.mark with
    | none => firstFailure [(decide (epoch = s.lease), .staleLease), (false, .noMark)]
    | some m =>
      firstFailure
        [(decide (epoch = s.lease), .staleLease),
         (decide (∃ p ∈ s.packs, p.id = i), .noSuchPack),
         (decide (∀ p ∈ s.packs, p.id = i → p.tombstone = none), .alreadyTombstoned),
         (decide (∀ p ∈ s.packs, p.id = i → p.born + tm.grace < s.now), .tooYoung),
         (decide (Candidate tm s m i), .memberNeeded)]
  | .restore epoch _ => firstFailure [(decide (epoch = s.lease), .staleLease)]
  | .delete epoch i =>
    match s.mark with
    | none => firstFailure [(decide (epoch = s.lease), .staleLease), (false, .noMark)]
    | some m =>
      firstFailure
        [(decide (epoch = s.lease), .staleLease),
         (decide (∃ p ∈ s.packs, p.id = i), .noSuchPack),
         (decide (∀ p ∈ s.packs, p.id = i → p.tombstone.isSome), .notTombstoned),
         (decide (∀ p ∈ s.packs, p.id = i → waited tm m p = true), .waitNotOver),
         (decide (Doomed tm s m i), .memberNeeded)]
  | .compact epoch j members =>
    firstFailure
      [(decide (epoch = s.lease), .staleLease),
       (decide (∀ p ∈ s.packs, p.id ≠ j), .packExists),
       (decide (∀ o ∈ members, Readable s.packs o), .sourceMissing)]
  | .takeover => none
  | .tick _ => none

omit [DecidableEq ω] in
/-- A step the check accepts is allowed. -/
theorem check_sound {fuel : Nat} {s : State ι α ρ ω} {e : Event ι α ρ ω}
    (accepted : check tm g fuel s e = none) : Allowed tm g s e := by
  cases e with
  | has w o =>
    simp only [check, firstFailure_cons, decide_eq_true_eq] at accepted
    exact accepted.1
  | upload w i members => trivial
  | commit w r expect c =>
    simp only [check] at accepted
    split at accepted
    · cases accepted
    · rename_i session hw
      split at accepted
      · rename_i fresh kept hfresh hkept
        simp only [firstFailure_cons, decide_eq_true_eq] at accepted
        obtain ⟨window, expects, all, _⟩ := accepted
        refine ⟨session, hw, window, expects, fun o reach => ?_⟩
        rcases of_decide_eq_true
          (List.all_eq_true.mp all o ((closure?_spec hfresh o).mpr reach)) with ho | ho
        · exact .inl ho
        · exact .inr ((closure?_spec hkept o).mp ho)
      · cases accepted
  | abandon w => trivial
  | unref r => trivial
  | mark epoch live =>
    simp only [check] at accepted
    split at accepted
    · rename_i reached hreached
      simp only [firstFailure_cons, decide_eq_true_eq] at accepted
      obtain ⟨current, all, _⟩ := accepted
      refine ⟨current, fun x hx listed c hc o reach => ?_⟩
      have head : c ∈ listedHeads tm s :=
        List.mem_filterMap.mpr ⟨x, List.mem_filter.mpr ⟨hx, decide_eq_true listed⟩, hc⟩
      have rooted : Reachable g (listedHeads tm s) o :=
        reach.mono fun r hr => by rw [List.mem_singleton.mp hr]; exact head
      exact of_decide_eq_true (List.all_eq_true.mp all o ((closure?_spec hreached o).mpr rooted))
    · cases accepted
  | tombstone epoch i =>
    simp only [check] at accepted
    split at accepted
    · simp only [firstFailure_cons] at accepted
      cases accepted.2.1
    · rename_i m hm
      simp only [firstFailure_cons, decide_eq_true_eq] at accepted
      exact ⟨accepted.1, m, hm, accepted.2.2.2.2.1⟩
  | restore epoch i =>
    simp only [check, firstFailure_cons, decide_eq_true_eq] at accepted
    exact accepted.1
  | delete epoch i =>
    simp only [check] at accepted
    split at accepted
    · simp only [firstFailure_cons] at accepted
      cases accepted.2.1
    · rename_i m hm
      simp only [firstFailure_cons, decide_eq_true_eq] at accepted
      exact ⟨accepted.1, m, hm, accepted.2.2.2.2.1⟩
  | compact epoch j members =>
    simp only [check, firstFailure_cons, decide_eq_true_eq] at accepted
    exact ⟨accepted.1, accepted.2.1, accepted.2.2.1⟩
  | takeover => trivial
  | tick elapsed => trivial

/-- A step as the reference executable is given it: an event spelled out,
or a mark the model computes from the state at that point. -/
inductive Input (ι α ρ ω : Type) where
  /-- This event. -/
  | event (e : Event ι α ρ ω)
  /-- The mark a collector with this epoch takes now: everything reachable
  from every ref, listed or not. -/
  | markAll (epoch : Nat)

/-- The event an input stands for in a state, or `none` when the walk for a
mark runs out of fuel. -/
def Input.event? (g : Graph α) (fuel : Nat) (s : State ι α ρ ω) :
    Input ι α ρ ω → Option (Event ι α ρ ω)
  | .event e => some e
  | .markAll epoch => (closure? g fuel (s.refs.filterMap Ref.head)).map (.mark epoch)

/-- Replays inputs in order from a state. An input the check refuses is
reported with its reason and changes nothing; the inputs after it still
run. -/
def replay (tm : Timing) (g : Graph α) (fuel : Nat) (s : State ι α ρ ω) :
    List (Input ι α ρ ω) → List (Option Refusal) × State ι α ρ ω
  | [] => ([], s)
  | input :: rest =>
    match input.event? g fuel s with
    | none => ((some .outOfFuel) :: (replay tm g fuel s rest).1, (replay tm g fuel s rest).2)
    | some e =>
      match check tm g fuel s e with
      | none =>
        (none :: (replay tm g fuel (apply s e) rest).1, (replay tm g fuel (apply s e) rest).2)
      | some why => (some why :: (replay tm g fuel s rest).1, (replay tm g fuel s rest).2)

omit [DecidableEq ι] [DecidableEq α] [DecidableEq ρ] [DecidableEq ω] in
/-- A step followed by a run is a run. -/
theorem star_head {σ : Type} {step : σ → σ → Prop} {s t u : σ} (first : step s t)
    (rest : Star step t u) : Star step s u := by
  induction rest with
  | refl => exact (Star.refl s).tail first
  | tail _ next ih => exact ih.tail next

/-- A replay only takes steps of the protocol, so its final state is one the
guarantee covers. -/
theorem replay_reaches {fuel : Nat} :
    ∀ (inputs : List (Input ι α ρ ω)) (s : State ι α ρ ω),
      Star (Step tm g) s (replay tm g fuel s inputs).2
  | [], s => .refl s
  | input :: rest, s => by
    simp only [replay]
    split
    · exact replay_reaches (fuel := fuel) rest s
    · rename_i e _
      split
      · rename_i accepted
        exact star_head ⟨e, check_sound accepted, rfl⟩
          (replay_reaches (fuel := fuel) rest (apply s e))
      · exact replay_reaches (fuel := fuel) rest s

end Check

end Terrane.Collect
