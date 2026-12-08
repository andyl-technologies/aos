import Terrane.Store

/-!
# The collector protocol: state and steps

The state writers and the collector share, the steps each may take, and the
condition under which each step is allowed. `Terrane.Collect` explains the
protocol and states what it guarantees; this module is its definition.

* `Timing` holds the constants and `Timing.Valid` the inequalities between
  them. `Timing.standard` is what is deployed.
* `State` is the store as the protocol sees it: packs with their ages and
  tombstones, refs with the values they hold and retain, open sessions, the
  lease epoch, the lease holder's mark, and the store's clock.
* `Event` is one step of one participant. `Allowed` says when the step may
  happen and `apply` what it does. `Step` is any allowed step.

## Theorems

* `Timing.standard_valid`: the deployed constants satisfy the inequalities.
* `Timing.markBudget_pos`, `Timing.standard_markBudget`: every valid timing
  has a strictly positive Phase 1 mark snapshot budget (3,300 seconds = 55
  minutes for the deployed constants).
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
  its deletion. A ref also retains a replaced value as a root this long. -/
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
300 seconds of clock skew, a 1 hour listing lag, and a delay of 8 hours. -/
def Timing.standard : Timing :=
  { window := 6 * 3600, grace := 24 * 3600, delay := 8 * 3600, skew := 300, listLag := 3600 }

/-- The deployed constants satisfy the inequalities. -/
theorem Timing.standard_valid : Timing.standard.Valid :=
  ⟨by decide, by decide⟩

/-- The Phase 1 (Ref Snapshot) duration budget for Mark:
`delay - (window + skew + listLag)`. Phase 1 (`LIST` + `GET` all refs) must
finish in strictly less than `markBudget` seconds (else abort and restart);
Phase 2 (walking the immutable content-addressed object graph from the
snapshotted roots) is unbounded. -/
def Timing.markBudget (tm : Timing) : Nat :=
  tm.delay - (tm.window + tm.skew + tm.listLag)

/-- Every valid timing has a strictly positive Phase 1 mark snapshot budget. -/
theorem Timing.markBudget_pos {tm : Timing} (valid : tm.Valid) : 0 < tm.markBudget := by
  have := valid.delay_long
  simp only [Timing.markBudget]
  omega

/-- Under the deployed constants, the Phase 1 mark snapshot budget is
3,300 seconds (55 minutes). -/
theorem Timing.standard_markBudget : Timing.standard.markBudget = 3300 := by
  decide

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
  /-- The commits the ref abandoned, by a swap that did not descend or by a
  delete, each with the store time of the change. `Terrane.Refs` keeps the
  same field in the ref's record. -/
  retired : List (α × Nat)
  deriving DecidableEq, Repr

/-- A writer's session. -/
structure Writer (α : Type) where
  /-- The store time of the session's first answer. -/
  first : Nat
  /-- The objects the store has told this session it resolves. -/
  known : List α
  /-- The commits this session has read from refs. -/
  seen : List α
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
  /-- Store time at which the current lease holder started Phase 1 of an
  in-flight non-atomic mark (`markStart`), cleared on `markEnd` and `takeover`. -/
  markStarted : Option Nat := none

/-- One step of a participant. -/
inductive Event (ι α ρ ω : Type) where
  /-- A writer asks whether the store resolves an object and is told yes. -/
  | has (writer : ω) (object : α)
  /-- A writer reads a ref and finds `commit`. -/
  | read (writer : ω) (ref : ρ) (commit : α)
  /-- A writer uploads a pack. -/
  | upload (writer : ω) (pack : ι) (members : List α)
  /-- A writer swaps a ref from `expect` to `commit`. `descends` claims the
  new commit reaches the old one, so the old one need not be retained. -/
  | commit (writer : ω) (ref : ρ) (expect : Option α) (commit : α) (descends : Bool)
  /-- A writer gives up its session. -/
  | abandon (writer : ω)
  /-- A ref is deleted. -/
  | unref (ref : ρ)
  /-- The collector records an atomic mark holding `live` at `s.now`. -/
  | mark (epoch : Nat) (live : List α)
  /-- The collector begins Phase 1 of a non-atomic two-phase mark, recording
  the snapshot start time `s.now`. -/
  | markStart (epoch : Nat)
  /-- The collector completes a non-atomic two-phase mark within `markBudget`
  (`s.now < startedAt + tm.markBudget`), installing `Mark.taken := startedAt`. -/
  | markEnd (epoch : Nat) (live : List α)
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

/-- The commits a ref makes roots at a time: its value, and each value it
replaced less than `delay` before. -/
def Ref.values (tm : Timing) (time : Nat) (x : Ref ρ α) : List α :=
  x.head.toList ++ (x.retired.filter fun e => decide (time < e.2 + tm.delay)).map Prod.fst

/-- The ref after its value becomes `head`. Unless the swap `descends`, the
old value is retained with the time of the change, deduplicated by commit ID
to keep only the latest timestamp (matching `Refs.retiredAfter`). Entries
retained `delay` or longer ago are dropped: they are no longer roots. -/
def Ref.replace [DecidableEq α] (tm : Timing) (now : Nat) (head : Option α) (descends : Bool)
    (x : Ref ρ α) : Ref ρ α :=
  let kept := x.retired.filter fun e => decide (now < e.2 + tm.delay)
  { x with
    head := head
    retired :=
      match x.head with
      | some old =>
        if descends then kept
        else (old, now) :: kept.filter fun e => decide (e.1 ≠ old)
      | none => kept }

/-- An object some ref reaches. -/
def Rooted (g : Graph α) (refs : List (Ref ρ α)) (o : α) : Prop :=
  ∃ x ∈ refs, ∃ c, x.head = some c ∧ Reachable g [c] o

/-- The session after the store answers: it resolves `objects`, and refs
held `commits`. The first answer opens the session and fixes its start. -/
def note (now : Nat) (objects commits : List α) (prev : Option (Writer α)) : Writer α :=
  { first := (prev.getD ⟨now, [], []⟩).first
    known := objects ++ (prev.getD ⟨now, [], []⟩).known
    seen := commits ++ (prev.getD ⟨now, [], []⟩).seen }

/-- A pack with a tombstone written at `now`, if it is pack `i`. -/
def entomb [DecidableEq ι] (now : Nat) (i : ι) (p : Pack ι α) : Pack ι α :=
  if p.id = i then { p with tombstone := some now } else p

/-- A pack with its tombstone removed, if it is pack `i`. -/
def revive [DecidableEq ι] (i : ι) (p : Pack ι α) : Pack ι α :=
  if p.id = i then { p with tombstone := none } else p

/-- Whether an upload may remove the pack's tombstone: it has none, or one
that will stay younger than `delay` for at least `skew`. -/
def young (tm : Timing) (now : Nat) (p : Pack ι α) : Bool :=
  match p.tombstone with
  | some time => decide (now + tm.skew < time + tm.delay)
  | none => true

/-- A pack after an upload of pack `i`: a young tombstone is removed. -/
def reupload [DecidableEq ι] (tm : Timing) (now : Nat) (i : ι) (p : Pack ι α) : Pack ι α :=
  if p.id = i ∧ young tm now p = true then { p with tombstone := none } else p

/-- Pack `i` is spare under a mark: each of its marked members is also held
by a different pack that has no tombstone. -/
def Spare (packs : List (Pack ι α)) (i : ι) (live : List α) (p : Pack ι α) : Prop :=
  ∀ o ∈ p.members, o ∈ live → ∃ q ∈ packs, q.id ≠ i ∧ q.tombstone = none ∧ o ∈ q.members

/-- Whether a pack's tombstone is at least `delay` older than the mark. -/
def waited (tm : Timing) (m : Mark α) (p : Pack ι α) : Bool :=
  match p.tombstone with
  | some time => decide (time + tm.delay ≤ m.taken)
  | none => false

/-- The swap's condition on the ref: every record of the name holds `expect`,
and a name that has no record holds nothing. -/
def Expects (refs : List (Ref ρ α)) (r : ρ) (expect : Option α) : Prop :=
  (∀ x ∈ refs, x.name = r → x.head = expect) ∧ (expect ≠ none → ∃ x ∈ refs, x.name = r)

/-- The tombstone step's condition on pack `i` under mark `m`. Requires
`p.born + tm.grace ≤ m.taken` (not merely `p.born ≤ m.taken`) so an arbitrarily
stale mark taken during a pack's grace window cannot tombstone a newly created
pack whose committing ref was not yet listed at `m.taken` (eliminating
24h-stale-mark tombstone churn). -/
def Candidate (tm : Timing) (s : State ι α ρ ω) (m : Mark α) (i : ι) : Prop :=
  (∃ p ∈ s.packs, p.id = i) ∧
    ∀ p ∈ s.packs, p.id = i →
      p.tombstone = none ∧ p.born + tm.grace ≤ m.taken ∧ p.born + tm.grace < s.now ∧
        Spare s.packs i m.live p

/-- The delete step's condition on pack `i` under mark `m`. -/
def Doomed (tm : Timing) (s : State ι α ρ ω) (m : Mark α) (i : ι) : Prop :=
  (∃ p ∈ s.packs, p.id = i) ∧
    ∀ p ∈ s.packs, p.id = i →
      waited tm m p = true ∧ ∀ o ∈ p.members, o ∈ m.live → Resolvable s.packs o

/-- The mark step's condition: `live` holds every object reachable from a
value, current or retained, of a ref old enough that LIST must show it. -/
def Complete (tm : Timing) (g : Graph α) (s : State ι α ρ ω) (live : List α) : Prop :=
  ∀ x ∈ s.refs, x.created + tm.listLag ≤ s.now →
    ∀ c ∈ x.values tm s.now, ∀ o, Reachable g [c] o → o ∈ live

/-- When a step may happen. -/
def Allowed (tm : Timing) (g : Graph α) (s : State ι α ρ ω) : Event ι α ρ ω → Prop
  | .has _ o => Resolvable s.packs o
  | .read _ r c => ∃ x ∈ s.refs, x.name = r ∧ x.head = some c
  | .upload _ _ _ => True
  | .commit w r expect c descends =>
    ∃ session, s.writers w = some session ∧ s.now ≤ session.first + tm.window + tm.skew ∧
      Expects s.refs r expect ∧
      (descends = true → ∀ old, expect = some old → Reachable g [c] old) ∧
      ∀ o, Reachable g [c] o →
        o ∈ session.known ∨ Reachable g expect.toList o ∨ Reachable g session.seen o
  | .abandon _ => True
  | .unref _ => True
  | .mark epoch live => epoch = s.lease ∧ Complete tm g s live
  | .markStart epoch => epoch = s.lease
  | .markEnd epoch live =>
    epoch = s.lease ∧ ∃ startedAt, s.markStarted = some startedAt ∧
      s.now < startedAt + tm.markBudget ∧ Complete tm g s live
  | .tombstone epoch i => epoch = s.lease ∧ ∃ m, s.mark = some m ∧ Candidate tm s m i
  | .restore epoch _ => epoch = s.lease
  | .delete epoch i => epoch = s.lease ∧ ∃ m, s.mark = some m ∧ Doomed tm s m i
  | .compact epoch j members =>
    epoch = s.lease ∧ (∀ p ∈ s.packs, p.id ≠ j) ∧ ∀ o ∈ members, Readable s.packs o
  | .takeover => True
  | .tick _ => True

section Apply

variable [DecidableEq ι] [DecidableEq α] [DecidableEq ρ] [DecidableEq ω]

/-- The state after the store answers a writer. -/
def State.notes (s : State ι α ρ ω) (w : ω) (objects commits : List α) : State ι α ρ ω :=
  { s with writers := fun x => if x = w then some (note s.now objects commits (s.writers w))
                               else s.writers x }

/-- The state after an upload of pack `i`. A pack that exists is not
rewritten; a young tombstone on it is removed. -/
def State.addPack (tm : Timing) (s : State ι α ρ ω) (i : ι) (members : List α) :
    State ι α ρ ω :=
  if s.packs.any (fun p => decide (p.id = i)) then
    { s with packs := s.packs.map (reupload tm s.now i) }
  else { s with packs := s.packs ++ [⟨i, members, s.now, none⟩] }

/-- The state after ref `r` is set to `head`; `none` deletes it. Every record
of the name retains its old value unless the swap `descends`. A name with no
record gets one, created now. -/
def State.setHead (tm : Timing) (s : State ι α ρ ω) (r : ρ) (head : Option α)
    (descends : Bool) : State ι α ρ ω :=
  { s with refs :=
      if s.refs.any (fun x => decide (x.name = r)) then
        s.refs.map fun x => if x.name = r then x.replace tm s.now head descends else x
      else match head with
        | some c => s.refs ++ [⟨r, s.now, some c, []⟩]
        | none => s.refs }

/-- What a step does. An upload teaches the session those members the store
resolves afterwards: all of them, unless the pack sits under a tombstone too
old to remove. -/
def apply (tm : Timing) (s : State ι α ρ ω) : Event ι α ρ ω → State ι α ρ ω
  | .has w o => s.notes w [o] []
  | .read w _ c => s.notes w [] [c]
  | .upload w i members =>
    (s.addPack tm i members).notes w
      (members.filter fun o => decide (Resolvable (s.addPack tm i members).packs o)) []
  | .commit _ r _ c descends => s.setHead tm r (some c) descends
  | .abandon w => { s with writers := fun x => if x = w then none else s.writers x }
  | .unref r => s.setHead tm r none false
  | .mark _ live => { s with mark := some ⟨s.now, live⟩, markStarted := none }
  | .markStart _ => { s with markStarted := some s.now }
  | .markEnd _ live =>
    match s.markStarted with
    | some startedAt => { s with mark := some ⟨startedAt, live⟩, markStarted := none }
    | none => s
  | .tombstone _ i => { s with packs := s.packs.map (entomb s.now i) }
  | .restore _ i => { s with packs := s.packs.map (revive i) }
  | .delete _ i => { s with packs := s.packs.filter fun p => decide (p.id ≠ i) }
  | .compact _ j members => { s with packs := s.packs ++ [⟨j, members, s.now, none⟩] }
  | .takeover => { s with lease := s.lease + 1, mark := none, markStarted := none }
  | .tick elapsed => { s with now := s.now + elapsed }

/-- One step of the system: any participant takes any step it is allowed. -/
def Step (tm : Timing) (g : Graph α) (s t : State ι α ρ ω) : Prop :=
  ∃ e, Allowed tm g s e ∧ t = apply tm s e

end Apply

end Terrane.Collect
