import Terrane.Collect.Invariant
import Terrane.Domains

/-!
# Garbage collection

Writers add packs and move refs while one collector removes packs no ref
reaches. Nothing coordinates them but the object store. This module
describes the protocol both sides follow and proves that it never loses an
object a ref reaches, for every interleaving. `Terrane.Collect.Protocol`
defines the state and the steps, `Terrane.Collect.Invariant` proves the
invariant, `Terrane.Collect.Check` decides the steps, and
`Terrane.Collect.Writer` shows a publishing writer takes only these steps.

## The protocol

**Sessions.** A writer works in a session (`Writer`). The session records
what the store told it and when it first answered: the objects the store
resolves (a `has` that answered yes, or an upload) and the commits it read
from refs. A session ends with one compare-and-swap of a ref, accepted only
while the session is at most `window` old by the writer's clock, which may
run slow against the store's by `skew`. Every object reachable from the new
commit must be backed by one of three kinds of evidence:

* the store told this session it resolves the object;
* the object is reachable from the value the swap replaces;
* the object is reachable from a commit this session read from a ref.

A fork is the third kind alone: read the source ref, create the new ref at
the commit read, with no upload and no `has`. It costs two requests.

**Refs retain what they abandon.** A swap states whether it `descends`: the
new commit reaches the old one, as after an ordinary commit or a fold. The
gateway checks the claim, and the old commit, being under the new one, needs
no record. Any other change (a reset, a rollback, a delete) keeps the old
commit in the ref's record with the time of the change, and it stays a root
for `delay` (`Ref.values`). Entries older than that are dropped at the next
swap. `Terrane.Refs` fixes the record's fields (`retired`, and `descends` on
a write); this module proves why they are needed. So a session that read a
commit from a ref can rely on it for its whole window: the commit is still
the ref's value, or is reachable from the value that superseded it, or is
retained (`Anchored`). This is what makes a fork safe. Without it
(`unretained_swap_unsafe`): a pack is tombstoned; a commit made inside its window lands on the
source ref and depends on the pack; a reader reads the source ref late in
the wait; the source ref is deleted; the collector's second mark, taken a
moment later, finds the pack dead and deletes it; the fork, still inside its
window, creates a ref to a commit whose pack is gone. The window of the read
and the wait of the tombstone are unrelated, so no inequality between
`window` and `delay` closes this. Retention does: from the moment the source
ref changes, its old value is a root for `delay`, which is longer than the
fork's window plus the time for the new ref to appear in LIST.

**Uploads.** A pack that exists is not rewritten. If it exists under a
tombstone younger than `delay - skew`, the upload removes the tombstone and
the pack is resolvable again; an identical pack rebuilt after a crash is
therefore not stuck behind its own tombstone. Under an older tombstone the
collector is about to decide, and the upload teaches the session nothing: the
writer asks again after the collector's next step.

**The collector.** One collector holds the lease; `lease` is its epoch, and
every collector step names the epoch it believes it holds. A step naming a
stale epoch is refused. The cycle is:

1. *Mark*: record the store time, then walk the object graph from every ref:
   its value and the values it retains. The mark holds that time and at least
   every object reachable from a ref that has existed for `listLag`.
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
pack. The old pack is then spare and goes through the same cycle. A new
collector *takes over* by raising the lease epoch; it inherits the
tombstones, which carry their own times, and none of the old marks.

## Why it is safe

A tombstone hides a pack from `has` and from nothing else: readers ignore
it. A session that knows an object learned it from a pack with no tombstone
or from a pack tombstoned after the session began (`Promised`). Its commit
lands within `window + skew` of its start, less than `delay` after that
tombstone, so the mark that licenses the deletion is taken after the commit
and sees it. A session that begins after the tombstone is told the object is
absent and uploads it again. An object under a commit read from a ref is, at
every later moment, under a value some ref holds or retains, and a ref too
young for LIST is bridged by an older one that still does (`Prot`). `Inv` is
this argument as an inductive invariant.

The guarantee is `Readable` at all times and `Resolvable` whenever no
tombstone is outstanding. The inequality is `window + skew + listLag <
delay`: a mark finds refs by LIST, which may omit a ref younger than
`listLag`. `grace` plays no part in safety; it keeps the collector away from
packs an open session just uploaded, which needs `window + skew <= grace`.

## What the model assumes and operational invariants

* **Two-phase Mark (`Timing.markBudget`, `markBudget_snapshot`).** A mark is
  taken in two phases:
  - *Phase 1 (Ref Snapshot)*: record the store time `t_start`, `LIST`
    `<e>/refs/` for EVERY disclosure domain `e` with `Domains.mayReference e d = true`
    (so collecting `public` snapshots `public/refs/` AND every
    `private/<name>/refs/`; collecting `private/<name>` snapshots only
    `private/<name>/refs/`), `GET` every ref record (collecting each ref's
    `head` and active `retired` entries), and record `t_end`. Phase 1 MUST
    finish strictly within `Timing.markBudget` (`delay - (window + skew + listLag)`,
    3,300 s = 55 minutes under `Timing.standard`), i.e.,
    `t_end < t_start + tm.markBudget`; otherwise the collector MUST abort the
    mark and restart.
  - *Phase 2 (Graph Walk)*: walk the immutable content-addressed object graph
    from the Phase 1 root commits, installing `Mark.taken := t_start`. Because
    every object (commit, node, manifest, chunk) is immutable, Phase 2 is
    unbounded in duration (subject only to renewing the collector lease).
* **Delete order and orphan tombstone sweep.** When deleting a doomed pack,
  the collector MUST delete keys in the strict order:
  1. `<domain>/packs/<aa>/<id>-<nonce>.idx` (index first, hiding the pack
     from readers and `has`),
  2. `<domain>/packs/<aa>/<id>-<nonce>.pack` (pack body second),
  3. `gc/trash/<domain>/<id>-<nonce>` (tombstone last, so a crash mid-delete
     never exposes a partially deleted pack to `has`).
  On startup or on a subsequent cycle, a collector sweeps any orphan
  tombstone whose `.idx` is already absent by deleting any remaining `.pack`
  first and then deleting the tombstone.
* **Pack birth time (`born = max(pack.mtime, idx.mtime)`).** Because a pack
  becomes resolvable only once both `.pack` and `.idx` exist, the collector
  sets `Pack.born := max(pack.mtime, idx.mtime)` so a pack is never
  tombstoned before `grace` has elapsed since it became visible.
* **Clocks (`CLOCK_BOOTTIME` + store `Date:` header).** Writers measure their
  own commit-window age (`window`) using a suspend-aware monotonic clock
  (`CLOCK_BOOTTIME` on Linux, never wall-clock `CLOCK_REALTIME` or
  suspend-pausing `CLOCK_MONOTONIC`). All store timestamps (`now`, `born`,
  tombstone `written`, ref `retired` timestamps, lease `expiry`, mark
  `taken`) come from the object store's authoritative clock (the HTTP `Date:`
  header or object `Last-Modified` / filesystem mtime). The store's clock
  does not go backwards.
* **Non-reusable pack keys and lease-margin fencing.** Because object-store
  `DELETE` is unconditional (it cannot check `gc/lease` atomically), two
  mechanisms fence a stale collector:
  1. *Lease-margin fencing*: a collector stops issuing destructive requests
     with a safety margin (measured by `CLOCK_BOOTTIME`) before its lease
     `expiry`, and a new collector waits until after `expiry` to take over.
  2. *Non-reusable pack keys*: every pack upload uses a fresh 128-bit random
     `<nonce>` (`<id>-<nonce>.pack`, `.idx`, `gc/trash/<domain>/<id>-<nonce>`),
     so a delayed `DELETE` from a stale collector targeting an old
     `<id>-<old_nonce>` can never delete a re-uploaded pack with the same
     content digest `<id>`.
* **Upload tombstone removal margin.** An upload that removes a young
  tombstone checks `now + skew < tombstone + delay` so the removal reaches
  the store before the tombstone is `delay` old.

## Theorems

* `Inv.quiet`: a store at rest satisfies the invariant.
* `Inv.reach`: the invariant holds in every reachable state.
* `reachable_readable`: in every reachable state every object reachable from every ref can be read.
* `reachable_resolvable`: with no tombstone outstanding, every such object is resolvable.
* `markBudget_snapshot`: a Phase 1 ref snapshot finishing in `< Timing.markBudget` preserves both tombstone listing completeness and retired-anchor visibility across the entire snapshot window.
* `fork_allowed`: creating a ref at a commit just read from another ref is an allowed step with no other evidence.
* `stale_collector_refused`, `stale_collector_never_acts`: a collector whose epoch is stale changes nothing, now or later.
* `young_never_tombstoned`: a pack younger than `grace` is never tombstoned.
* `upload_outlives_window`: a pack uploaded in a session stays resolvable for the session's whole window.
* `reupload_resolves`: uploading a pack that sits under a young tombstone makes its members resolvable.
* `needed_pack_restored`: a tombstoned pack that alone holds a marked object cannot be deleted and can be restored.
* `compact_spare`: compaction makes the old pack spare.
* `single_mark_unsafe`: marking once and deleting loses reachable objects.
* `unretained_swap_unsafe`: if a deleted ref's value is not retained, a fork loses reachable objects.
-/
namespace Terrane.Collect

open Terrane.Store

variable {ι α ρ ω : Type} {tm : Timing} {g : Graph α}

/-! ## The guarantee -/

/-- A store at rest satisfies the invariant: no session, no mark, no
tombstone, and every object under a value a ref holds or retains held by
some pack. -/
theorem Inv.quiet {s : State ι α ρ ω} (noWriters : ∀ w, s.writers w = none)
    (noMark : s.mark = none) (noTombstones : ∀ p ∈ s.packs, p.tombstone = none)
    (refPast : ∀ x ∈ s.refs, x.created ≤ s.now)
    (stored : ∀ x ∈ s.refs, ∀ c ∈ x.values tm s.now, ∀ o, Reachable g [c] o →
      Readable s.packs o)
    (noMarkStart : s.markStarted = none := by rfl) : Inv tm g s where
  mark_past := fun m hm => by rw [noMark] at hm; cases hm
  markStart_past := fun t ht => by rw [noMarkStart] at ht; cases ht
  writer_past := fun w session hw => by rw [noWriters] at hw; cases hw
  ref_past := refPast
  tomb_old := fun p hp time ht => by rw [noTombstones p hp] at ht; cases ht
  rooted := by
    intro x hx c hc o reach
    obtain ⟨p, hp, ho⟩ := stored x hx c hc o reach
    exact ⟨p, hp, ho, fun time ht => by rw [noTombstones p hp] at ht; cases ht⟩
  known := fun w session hw => by rw [noWriters] at hw; cases hw
  seen := fun w session hw => by rw [noWriters] at hw; cases hw

section Guarantee

variable [DecidableEq ι] [DecidableEq α] [DecidableEq ρ] [DecidableEq ω]
variable {s₀ s : State ι α ρ ω}

/-- The invariant holds in every state the protocol reaches. -/
theorem Inv.reach (valid : tm.Valid) (run : Star (Step tm g) s₀ s) (init : Inv tm g s₀) :
    Inv tm g s :=
  Star.invariant (inv := Inv tm g)
    (fun _ _ inv ⟨_, allowed, eq⟩ => eq ▸ inv.step valid allowed) run init

/-- The collector never loses a reachable object. In every state reachable
by any interleaving of writers, forks, collectors, takeovers, and time, every
object reachable from every ref is held by a pack that exists, so it can be
read. -/
theorem reachable_readable (valid : tm.Valid) (run : Star (Step tm g) s₀ s)
    (init : Inv tm g s₀) : ∀ o, Rooted g s.refs o → Readable s.packs o := by
  rintro o ⟨x, hx, c, hc, reach⟩
  obtain ⟨p, hp, ho, _⟩ :=
    (init.reach valid run).rooted x hx c (mem_values.mpr (.inl hc)) o reach
  exact ⟨p, hp, ho⟩

/-- Whenever no tombstone is outstanding, every object reachable from every
ref is resolvable. -/
theorem reachable_resolvable (valid : tm.Valid) (run : Star (Step tm g) s₀ s)
    (init : Inv tm g s₀) (clean : ∀ p ∈ s.packs, p.tombstone = none) :
    ∀ o, Rooted g s.refs o → Resolvable s.packs o :=
  fun o rooted => (reachable_readable valid run init o rooted).resolvable clean

omit [DecidableEq ι] [DecidableEq α] [DecidableEq ρ] [DecidableEq ω] in
/-- Two-phase Mark Phase 1 budget guarantee. Suppose Phase 1 (Ref Snapshot:
`LIST` + `GET` of all refs) starts at `tStart` and finishes at `tEnd` within
the budget (`tEnd < tStart + tm.markBudget`). Then:

1. For any tombstone at `tombTime` that has waited `delay` by `tEnd`
   (`tombTime + tm.delay ≤ tEnd`), every writer session that started before
   the tombstone (`first ≤ tombTime`) finished committing and its ref aged
   past `listLag` strictly before Phase 1 even started (`tStart`).
2. For any ref created inside a session (`created ≤ first + tm.window + tm.skew`)
   that is still too young to appear in LIST at `tStart`
   (`tStart < created + tm.listLag`), any anchoring commit retired at
   `retiredAt ≥ first` remains active (not expired) throughout all of Phase 1
   (`tEnd < retiredAt + tm.delay`).

Phase 2 walks only immutable content-addressed objects from the Phase 1 root
commits and therefore needs no time budget. -/
theorem markBudget_snapshot (valid : tm.Valid) {tStart tEnd : Nat}
    (withinBudget : tEnd < tStart + tm.markBudget) :
    (∀ tombTime first, tombTime + tm.delay ≤ tEnd → first ≤ tombTime →
      first + tm.window + tm.skew + tm.listLag < tStart) ∧
    (∀ first created retiredAt, tStart < created + tm.listLag →
      created ≤ first + tm.window + tm.skew → first ≤ retiredAt →
      tEnd < retiredAt + tm.delay) := by
  have := valid.delay_long
  simp only [Timing.markBudget] at withinBudget
  constructor
  · intro tombTime first waited before
    omega
  · intro first created retiredAt unlisted inWindow afterStart
    omega

/-- A fork is two requests. A writer with no session reads a ref and finds
commit `c`; creating a ref of an unused name at `c` is then an allowed step,
with no upload and no `has`. By `Inv.step` it keeps the invariant even if the
source ref moves or is deleted in between. -/
theorem fork_allowed {s : State ι α ρ ω} {w : ω} {r r' : ρ} {c : α}
    (fresh : s.writers w = none) (unused : ∀ x ∈ s.refs, x.name ≠ r') :
    Allowed tm g (apply tm s (.read w r c)) (.commit w r' none c false) := by
  refine ⟨⟨s.now, [], [c]⟩, ?_, ?_, ⟨fun x hx named => absurd named (unused x hx),
    fun h => absurd rfl h⟩, (fun h => nomatch h), fun o reach => .inr (.inr reach)⟩
  · simp [apply, State.notes, note, fresh]
  · show s.now ≤ s.now + tm.window + tm.skew
    omega

/-! ## The lease -/

omit [DecidableEq ι] [DecidableEq α] [DecidableEq ρ] [DecidableEq ω] in
/-- A collector step that names a stale epoch is refused, whichever step it
is. -/
theorem stale_collector_refused {s : State ι α ρ ω} {epoch : Nat} (stale : epoch ≠ s.lease)
    (i : ι) (objects : List α) :
    ¬ Allowed tm g s (.mark epoch objects) ∧ ¬ Allowed tm g s (.markStart epoch) ∧
      ¬ Allowed tm g s (.markEnd epoch objects) ∧ ¬ Allowed tm g s (.tombstone epoch i) ∧
      ¬ Allowed tm g s (.restore epoch i) ∧ ¬ Allowed tm g s (.delete epoch i) ∧
      ¬ Allowed tm g s (.compact epoch i objects) :=
  ⟨fun h => stale h.1, fun h => stale h, fun h => stale h.1, fun h => stale h.1,
    fun h => stale h, fun h => stale h.1, fun h => stale h.1⟩

/-- The lease epoch never falls. -/
theorem lease_mono (run : Star (Step tm g) s₀ s) : s₀.lease ≤ s.lease := by
  induction run with
  | refl => exact Nat.le_refl _
  | tail _ step ih =>
    obtain ⟨e, _, rfl⟩ := step
    refine Nat.le_trans ih ?_
    cases e with
    | upload _ _ _ =>
      simp only [apply, State.notes, State.addPack]
      split <;> exact Nat.le_refl _
    | markEnd _ _ =>
      simp only [apply]
      split <;> exact Nat.le_refl _
    | takeover => exact Nat.le_succ _
    | _ => simp only [apply, State.notes, State.setHead, Nat.le_refl]

/-- Once a collector's epoch is stale it stays stale: it tombstones and
deletes nothing in any later state. -/
theorem stale_collector_never_acts (run : Star (Step tm g) s₀ s) {epoch : Nat}
    (stale : epoch < s₀.lease) (i : ι) :
    ¬ Allowed tm g s (.tombstone epoch i) ∧ ¬ Allowed tm g s (.delete epoch i) :=
  have stale' : epoch ≠ s.lease := Nat.ne_of_lt (Nat.lt_of_lt_of_le stale (lease_mono run))
  ⟨(stale_collector_refused stale' i []).2.2.2.1,
    (stale_collector_refused stale' i []).2.2.2.2.2.1⟩

/-! ## The grace window and uploads -/

omit [DecidableEq ι] [DecidableEq α] [DecidableEq ρ] [DecidableEq ω] in
/-- A pack younger than `grace` is never tombstoned. -/
theorem young_never_tombstoned {s : State ι α ρ ω} {epoch : Nat} {p : Pack ι α}
    (hp : p ∈ s.packs) (recent : s.now ≤ p.born + tm.grace) :
    ¬ Allowed tm g s (.tombstone epoch p.id) := by
  rintro ⟨_, m, _, candidate⟩
  exact Nat.lt_irrefl _ (Nat.lt_of_lt_of_le (candidate.2 p hp rfl).2.2.1 recent)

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
  | some time =>
    have := inv.tomb_old p hp time tomb
    have := valid.grace_long
    omega

omit [DecidableEq α] [DecidableEq ρ] [DecidableEq ω] in
/-- Uploading a pack that exists under a young tombstone removes the
tombstone: its members are resolvable afterwards. A writer that rebuilds an
identical pack is not blocked by the collector's interest in the old one. -/
theorem reupload_resolves {s : State ι α ρ ω} {p : Pack ι α} (hp : p ∈ s.packs)
    (recent : young tm s.now p = true) (members : List α) :
    ∀ o ∈ p.members, Resolvable (s.addPack tm p.id members).packs o := by
  intro o ho
  have found : s.packs.any (fun q => decide (q.id = p.id)) = true :=
    List.any_eq_true.mpr ⟨p, hp, by simp⟩
  simp only [State.addPack, found, ↓reduceIte]
  exact ⟨reupload tm s.now p.id p, List.mem_map_of_mem hp, by simp [reupload, recent],
    by simpa [reupload, recent] using ho⟩

/-! ## Restore, not delete -/

/-- A tombstoned pack that a root has come to reach is restored, not
deleted. If the mark holds an object that nothing resolves, a pack holding
it cannot be deleted; the lease holder may restore it, and then the object is
resolvable again. -/
theorem needed_pack_restored {s : State ι α ρ ω} {m : Mark α} (hm : s.mark = some m)
    {p : Pack ι α} (hp : p ∈ s.packs) {o : α} (ho : o ∈ p.members) (live : o ∈ m.live)
    (needed : ¬ Resolvable s.packs o) :
    ¬ Allowed tm g s (.delete s.lease p.id) ∧ Allowed tm g s (.restore s.lease p.id) ∧
      Resolvable (apply tm s (.restore s.lease p.id)).packs o := by
  refine ⟨?_, rfl, revive p.id p, List.mem_map_of_mem hp, ?_, ?_⟩
  · rintro ⟨_, m', hm', doomed⟩
    rw [hm] at hm'
    cases hm'
    exact needed ((doomed.2 p hp rfl).2 o ho live)
  · simp [revive]
  · rw [(lift_spec tm s.now p.id p).1.1]
    exact ho

/-! ## Compaction -/

omit [DecidableEq ι] [DecidableEq α] [DecidableEq ρ] [DecidableEq ω] in
/-- After the marked members of pack `i` are copied into a new pack `j`,
pack `i` is spare: it can be tombstoned and later deleted like a pack with
no marked member. Compaction is a step of the protocol, so `Inv.step` covers
it. -/
theorem compact_spare {s : State ι α ρ ω} {i j : ι} (distinct : j ≠ i) {live members : List α}
    {p : Pack ι α} (copied : ∀ o ∈ p.members, o ∈ live → o ∈ members) :
    Spare (s.packs ++ [⟨j, members, s.now, none⟩]) i live p :=
  fun o ho marked =>
    ⟨_, List.mem_append_right _ (List.mem_singleton.mpr rfl), distinct, rfl, copied o ho marked⟩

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
  ∃ e, NaiveAllowed tm g s e ∧ t = apply tm s e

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
  let s₁ := apply tm s₀ (.has () ())
  let s₂ := apply tm s₁ (.mark 0 [])
  let s₃ := apply tm s₂ (.commit () () none () false)
  let s₄ := apply tm s₃ (.delete 0 ())
  have init : Inv tm g s₀ :=
    Inv.quiet (fun _ => rfl) rfl (fun p hp => by rw [List.mem_singleton.mp hp])
      (fun x hx => nomatch hx) (fun x hx => nomatch hx)
  have has : Allowed tm g s₀ (.has () ()) :=
    ⟨_, List.mem_singleton.mpr rfl, rfl, List.mem_singleton.mpr rfl⟩
  have mark : Allowed tm g s₁ (.mark 0 []) := ⟨rfl, fun x hx => nomatch hx⟩
  have commit : Allowed tm g s₂ (.commit () () none () false) :=
    ⟨⟨tm.grace + 1, [()], []⟩, rfl,
      by show tm.grace + 1 ≤ tm.grace + 1 + tm.window + tm.skew; omega,
      ⟨(fun x hx => nomatch hx), fun h => absurd rfl h⟩, (fun h => nomatch h),
      fun o _ => .inl (List.mem_singleton.mpr rfl)⟩
  have delete : NaiveAllowed tm g s₃ (.delete 0 ()) := by
    refine ⟨rfl, ⟨tm.grace + 1, []⟩, rfl, fun p hp _ => ?_⟩
    rw [List.mem_singleton.mp hp]
    exact ⟨by show 0 + tm.grace < tm.grace + 1; omega, fun o _ h => nomatch h⟩
  have step₁ : NaiveStep tm g s₀ s₁ := ⟨.has () (), has, rfl⟩
  have step₂ : NaiveStep tm g s₁ s₂ := ⟨.mark 0 [], mark, rfl⟩
  have step₃ : NaiveStep tm g s₂ s₃ := ⟨.commit () () none () false, commit, rfl⟩
  have step₄ : NaiveStep tm g s₃ s₄ := ⟨.delete 0 (), delete, rfl⟩
  refine ⟨s₀, s₄, init, (((Star.refl s₀).tail step₁).tail step₂).tail step₃ |>.tail step₄, (), ?_, ?_⟩
  · exact ⟨⟨(), tm.grace + 1, some (), []⟩, List.mem_singleton.mpr rfl, (), rfl,
      .root (List.mem_singleton.mpr rfl)⟩
  · rintro ⟨p, hp, _⟩
    cases hp

/-! ## Why refs retain what they abandon -/

section Forgetful

variable [DecidableEq ι] [DecidableEq α] [DecidableEq ρ] [DecidableEq ω]

/-- What a step does in a store whose refs retain nothing: every swap and
every delete is recorded as if it descended. -/
def applyForgetful (tm : Timing) (s : State ι α ρ ω) : Event ι α ρ ω → State ι α ρ ω
  | .commit _ r _ c _ => s.setHead tm r (some c) true
  | .unref r => s.setHead tm r none true
  | e => apply tm s e

/-- One step of the system whose refs retain nothing. The conditions on the
steps are the real ones. -/
def ForgetfulStep (tm : Timing) (g : Graph α) (s t : State ι α ρ ω) : Prop :=
  ∃ e, Allowed tm g s e ∧ t = applyForgetful tm s e

end Forgetful

/-- Without retention a fork is unsafe, whatever the constants. From a store
at rest holding one old unreferenced pack: a writer asks `has` for its
object; the collector marks and tombstones the pack; the writer, inside its
window, commits ref `false` to the object; `delay` passes; a second writer
reads ref `false`; the ref is deleted and nothing is retained; the collector
marks again and finds nothing live; the second writer, inside its window,
creates ref `true` at the commit it read; the collector deletes the pack its
second mark showed dead. Every step satisfies the protocol's conditions, and
ref `true` now reaches an object no pack holds. -/
theorem unretained_swap_unsafe (tm : Timing) :
    ∃ s₀ s : State Unit Unit Bool Bool, Inv tm ⟨fun _ => []⟩ s₀ ∧
      Star (ForgetfulStep tm ⟨fun _ => []⟩) s₀ s ∧
      ∃ o, Rooted ⟨fun _ => []⟩ s.refs o ∧ ¬ Readable s.packs o := by
  let g : Graph Unit := ⟨fun _ => []⟩
  let start := tm.grace + 1
  let s₀ : State Unit Unit Bool Bool :=
    { packs := [⟨(), [()], 0, none⟩], refs := [], writers := fun _ => none, lease := 0,
      mark := none, now := start }
  let s₁ := applyForgetful tm s₀ (.has false ())
  let s₂ := applyForgetful tm s₁ (.mark 0 [])
  let s₃ := applyForgetful tm s₂ (.tombstone 0 ())
  let s₄ := applyForgetful tm s₃ (.commit false false none () false)
  let s₅ := applyForgetful tm s₄ (.tick tm.delay)
  let s₆ := applyForgetful tm s₅ (.read true false ())
  let s₇ := applyForgetful tm s₆ (.unref false)
  let s₈ := applyForgetful tm s₇ (.mark 0 [])
  let s₉ := applyForgetful tm s₈ (.commit true true none () false)
  let s₁₀ := applyForgetful tm s₉ (.delete 0 ())
  have init : Inv tm g s₀ :=
    Inv.quiet (fun _ => rfl) rfl (fun p hp => by rw [List.mem_singleton.mp hp])
      (fun x hx => nomatch hx) (fun x hx => nomatch hx)
  have known : ∀ o : Unit, o ∈ [()] := fun _ => List.mem_singleton.mpr rfl
  have a₁ : Allowed tm g s₀ (.has false ()) :=
    ⟨_, List.mem_singleton.mpr rfl, rfl, known ()⟩
  have a₂ : Allowed tm g s₁ (.mark 0 []) := ⟨rfl, fun x hx => nomatch hx⟩
  have a₃ : Allowed tm g s₂ (.tombstone 0 ()) := by
    refine ⟨rfl, ⟨start, []⟩, rfl, ⟨_, List.mem_singleton.mpr rfl, rfl⟩, fun p hp _ => ?_⟩
    rw [List.mem_singleton.mp hp]
    exact ⟨rfl, by show 0 + tm.grace ≤ tm.grace + 1; omega,
      by show 0 + tm.grace < tm.grace + 1; omega, fun _ _ h => nomatch h⟩
  have a₄ : Allowed tm g s₃ (.commit false false none () false) :=
    ⟨⟨start, [()], []⟩, rfl, by show start ≤ start + tm.window + tm.skew; omega,
      ⟨(fun x hx => nomatch hx), fun h => absurd rfl h⟩, (fun h => nomatch h),
      fun o _ => .inl (known o)⟩
  have a₅ : Allowed tm g s₄ (.tick tm.delay) := trivial
  have a₆ : Allowed tm g s₅ (.read true false ()) :=
    ⟨⟨false, start, some (), []⟩, List.mem_singleton.mpr rfl, rfl, rfl⟩
  have a₇ : Allowed tm g s₆ (.unref false) := trivial
  have a₈ : Allowed tm g s₇ (.mark 0 []) := by
    refine ⟨rfl, fun x hx _ c hc => ?_⟩
    rw [List.mem_singleton.mp hx] at hc
    exact nomatch hc
  have a₉ : Allowed tm g s₈ (.commit true true none () false) := by
    refine ⟨⟨start + tm.delay, [], [()]⟩, rfl,
      by show start + tm.delay ≤ start + tm.delay + tm.window + tm.skew; omega,
      ⟨fun x hx named => ?_, fun h => absurd rfl h⟩, (fun h => nomatch h),
      fun o _ => .inr (.inr (.root (known o)))⟩
    rw [List.mem_singleton.mp hx] at named
    exact nomatch named
  have a₁₀ : Allowed tm g s₉ (.delete 0 ()) := by
    refine ⟨rfl, ⟨start + tm.delay, []⟩, rfl, ⟨⟨(), [()], 0, some start⟩, List.mem_singleton.mpr rfl, rfl⟩,
      fun p hp _ => ?_⟩
    rw [List.mem_singleton.mp hp]
    exact ⟨waited_iff.mpr ⟨start, rfl, Nat.le_refl _⟩, fun _ _ h => nomatch h⟩
  have run : Star (ForgetfulStep tm g) s₀ s₁₀ :=
    ((((((((((Star.refl s₀).tail ⟨_, a₁, rfl⟩).tail ⟨_, a₂, rfl⟩).tail ⟨_, a₃, rfl⟩).tail
      ⟨_, a₄, rfl⟩).tail ⟨_, a₅, rfl⟩).tail ⟨_, a₆, rfl⟩).tail ⟨_, a₇, rfl⟩).tail
      ⟨_, a₈, rfl⟩).tail ⟨_, a₉, rfl⟩).tail ⟨_, a₁₀, rfl⟩
  refine ⟨s₀, s₁₀, init, run, (), ?_, ?_⟩
  · exact ⟨⟨true, start + tm.delay, some (), []⟩, List.mem_append_right _ (List.mem_singleton.mpr rfl),
      (), rfl, .root (known ())⟩
  · rintro ⟨p, hp, _⟩
    cases hp

/-! ## Cross-domain garbage collection (`Domains.mayReference`) -/

section CrossDomain

private theorem reachable_prepend {g : Graph Digest} {a b z : Digest}
    (hEdge : b ∈ g.refs a) (hReach : Reachable g [b] z) : Reachable g [a] z := by
  induction hReach with
  | root hMem =>
    simp only [List.mem_singleton] at hMem
    subst hMem
    exact .ref (.root (List.mem_singleton.mpr rfl)) hEdge
  | ref _ hStep ih => exact .ref ih hStep

private theorem domains_reach_snoc {children : Digest → List Digest} {a b c : Digest}
    (h1 : Domains.Reach children a b) (h2 : c ∈ children b) : Domains.Reach children a c := by
  induction h1 with
  | self _ => exact .step h2 (.self _)
  | step hFirst _ ih => exact .step hFirst (ih h2)

/-- Reachability in `Terrane.Domains` (`Domains.Reach children c x`) coincides
with reachability in `Terrane.Store` (`Store.Reachable ⟨children⟩ [c] x`). -/
theorem domains_reach_iff_store_reachable (children : Digest → List Digest) (c x : Digest) :
    Domains.Reach children c x ↔ Reachable ⟨children⟩ [c] x := by
  constructor
  · intro h
    induction h with
    | self a => exact .root (List.mem_singleton.mpr rfl)
    | step hChild _ ih => exact reachable_prepend hChild ih
  · intro h
    induction h with
    | root hMem =>
      simp only [List.mem_singleton] at hMem
      subst hMem
      exact .self _
    | ref _ hEdge ih => exact domains_reach_snoc ih hEdge

/-- A multi-domain collector state for target domain `d` is a `Collect.State`
whose ref list carries domain-tagged refs `(e, refPath)` covering every domain
`e` with `Domains.mayReference e d = true` (when `d = .public`, both `public`
and every `private/<name>` domain). -/
def CoversReferencingDomains (d : Domains.Domain)
    (refsOf : Domains.Domain → List (Ref Path Digest))
    (s : State ι Digest (Domains.Domain × Path) ω) : Prop :=
  ∀ e, Domains.mayReference e d = true →
    ∀ r ∈ refsOf e, ⟨(e, r.name), r.created, r.head, r.retired⟩ ∈ s.refs

/-- Cross-domain GC safety: running `Collect.Step` on a state for target domain
`d` (in particular `d = .public`) whose ref set covers every domain `e` with
`Domains.mayReference e d = true` preserves readability of every object
reachable from every live ref in every referencing domain — including every
`public` pack referenced by a live `private/<name>` ref. -/
theorem cross_domain_collect_preserves_public [DecidableEq ι] [DecidableEq ω]
    {children : Digest → List Digest}
    {s₀ s : State ι Digest (Domains.Domain × Path) ω}
    {refsOf : Domains.Domain → List (Ref Path Digest)}
    (valid : tm.Valid) (init : Inv tm ⟨children⟩ s₀)
    (run : Star (Step tm ⟨children⟩) s₀ s)
    (d : Domains.Domain) (covers : CoversReferencingDomains d refsOf s) :
    ∀ e, Domains.mayReference e d = true →
      ∀ r ∈ refsOf e, ∀ c, r.head = some c →
        ∀ x, Domains.Reach children c x → Readable s.packs x := by
  intro e hMay r hr c hHead x hReach
  have hRefIn : ⟨(e, r.name), r.created, r.head, r.retired⟩ ∈ s.refs := covers e hMay r hr
  have hRooted : Rooted ⟨children⟩ s.refs x :=
    ⟨⟨(e, r.name), r.created, r.head, r.retired⟩, hRefIn, c, hHead,
      (domains_reach_iff_store_reachable children c x).mp hReach⟩
  exact reachable_readable valid run init x hRooted

/-- A `public` pack `p` holding an object `x` referenced by a listed ref in any
`private/<name>` domain is ALWAYS marked live by a cross-domain mark
(`Complete`) and therefore NEVER satisfies `Candidate` (cannot be tombstoned)
when `p` is the sole un-tombstoned pack holding `x`. -/
theorem public_pack_protected_by_private_ref {children : Digest → List Digest}
    {s : State ι Digest (Domains.Domain × Path) ω}
    {refsOf : Domains.Domain → List (Ref Path Digest)}
    (covers : CoversReferencingDomains .public refsOf s)
    {privName : Bytes} {r : Ref Path Digest} {c x : Digest} {m : Mark Digest}
    (hr : r ∈ refsOf (.«private» privName)) (hListed : r.created + tm.listLag ≤ s.now)
    (hHead : r.head = some c) (hReach : Domains.Reach children c x)
    (hComplete : Complete tm ⟨children⟩ s m.live)
    {i : ι} {p : Pack ι Digest} (hp : p ∈ s.packs) (hId : p.id = i) (hx : x ∈ p.members)
    (hSole : ∀ q ∈ s.packs, q.id ≠ i → q.tombstone = none → x ∉ q.members) :
    ¬ Candidate tm s m i := by
  have hMay : Domains.mayReference (.«private» privName) .public = true := by
    simp [Domains.mayReference]
  have hRefIn : ⟨(.«private» privName, r.name), r.created, r.head, r.retired⟩ ∈ s.refs :=
    covers (.«private» privName) hMay r hr
  have hLive : x ∈ m.live :=
    hComplete _ hRefIn hListed c (mem_values.mpr (.inl hHead)) x
      ((domains_reach_iff_store_reachable children c x).mp hReach)
  intro hCand
  obtain ⟨q, hq, hNe, hNoTomb, hInQ⟩ := (hCand.2 p hp hId).2.2.2 x hx hLive
  exact hSole q hq hNe hNoTomb hInQ

/-- Connecting cross-domain GC deletion to `Domains.Step.collect`: when no
member of a pack `pack` in domain `d` is reachable from any ref of any domain
`e` with `Domains.mayReference e d = true`, removing `pack` from `d` is a
valid `Domains.Step.collect` transition. -/
theorem cross_domain_delete_is_domains_step (children : Digest → List Digest)
    (store : Domains.Store) (d : Domains.Domain) (pack : Digest)
    (hUnreferenced : ∀ row ∈ (store d).packs, row.1 = pack → ∀ x ∈ row.2,
      ∀ e ref, Domains.mayReference e d = true → ref ∈ (store e).refs →
        ¬ Domains.Reach children ref.2 x) :
    Domains.Step children store (store.removePack d pack) :=
  Domains.Step.collect store d pack hUnreferenced

end CrossDomain

end Terrane.Collect
