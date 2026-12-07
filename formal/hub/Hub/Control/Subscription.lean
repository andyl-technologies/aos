import Hub.Base
import Hub.Sql.Guard

/-!
# Subscription matching: which webhooks receive which event

When an outbox event is materialized (`Hub.Control.Outbox`,
`Hub.Control.OutboxRetention`) one delivery row is inserted for every webhook
that should hear of it. This module specifies *which* webhooks those are, as
a pure function with theorems, and the small protocol that makes a change to
a subscription take effect at a definite point in the sequence of events.

## Matching

**Scopes form a tree.** A scope is the path from the root to it: the root is
`[]`, an organization is `[org]`, a project of it is `[org, project]`. An
event is emitted in one scope. A subscription is made on one scope and hears
the events of that scope and of every scope below it: the subscription's path
must be a prefix of the event's. It never hears an event of a parent, of a
sibling, or of another tree (`outside_subtree_misses`,
`child_misses_parent`, `sibling_misses`).

**Kinds.** A subscription lists the event kinds it wants. The empty list
means every kind, which is how the `webhooks.events` column is read today
(`[]` = all). A subscription that should hear nothing is closed, not emptied.

**A window of sequence numbers.** Every event has a sequence number: its
outbox identity, taken from one counter when its mutation commits. A
subscription applies to the events numbered from `since` up to, and not
including, `closed`. `Row.covers` is the conjunction of the three tests
(`covers_iff`).

**One delivery per webhook.** `receivers` is the list of webhooks with a
covering subscription, with duplicates removed: a webhook with two
subscriptions that both cover an event gets one delivery row
(`receivers_distinct`), which is what the unique key (webhook, event) of the
delivery table requires.

**Deletion is not unsubscription.** `Hub.Control.Webhook` refuses to enqueue
a delivery for a deleted webhook, whatever it was subscribed to when the
event was committed. `liveReceivers` is `receivers` without the deleted
webhooks, and it is what a materialization inserts
(`deleted_receives_nothing`, `deleted_gets_nothing_later`).

## The definite sequence number

A subscription is never edited in place. The subscriptions are a log of
rows, and every change is stamped with the next sequence number:

* `subscribe` appends a row with `since := next`;
* `unsubscribe` sets `closed := next` on the open row;
* `change` (new kinds or a new scope) closes the open row at `next` and
  appends its replacement with `since := next`, in one transaction;
* `delete` marks the webhook deleted and closes its open rows at `next`.

Every event already committed has a sequence number below `next`, so none of
these changes alters which rows cover it. The receivers of a committed event
are therefore fixed from the moment it commits until it is materialized,
however long the drainer takes and in whatever order it works
(`receivers_stable`, `fanout_definite`). A subscription made at sequence
number `n` hears no event below `n` and every covered event from `n` until
it is closed (`covers_from_since`, `subscribed_receives`).

The alternative, fanning out to whatever subscriptions exist when the
drainer runs, is what `Hub.Control.Outbox` models with its `hooks` list. It
makes the receivers of an event depend on drain timing: the same commits and
the same subscription changes give different deliveries
(`drainTime_depends_on_drain_order`), where the windowed rule gives the same
(`definite_ignores_drain_order`).

**The log is compacted.** A closed row is removed by `compact` once no
unsettled event has a sequence number below its `closed` stamp. No later
event can be covered by it, so the removal changes no receiver set
(`receivers_stable` holds across `compact`), and every row can be closed and
removed (`subscription_can_be_removed`).

## What an implementer must do

Sequence numbers must be issued in commit order. `commit` and every
subscription change read and lock one counter row; `commit` advances it. If
numbers were taken from a database sequence outside the transaction, an
event numbered below a subscription's `since` could commit after it, and an
event numbered below a `closed` stamp could appear after the row was
compacted.

## What backs each guard

`guards` lists them. Identity and state guards are a unique key or a
compare-and-swap on the row written. The stamps are backed by the shared
counter row. The two reads of another table are stable facts, and the
theorems are the argument: the subscription rows covering a committed event
do not change (`receivers_stable`), and once no unsettled event is below a
`closed` stamp none ever is again (`Inv.closed_le` bounds the stamp by the
counter, and settled events stay settled).

## Theorems

* `mem_dedup`, `dedup_distinct`: removing duplicates keeps exactly the
  members and leaves no duplicate.
* `covers_iff`: a subscription covers an event exactly when its scope is a
  prefix of the event's, its kinds include the event's, and its window
  contains the event's sequence number.
* `mem_receivers`, `receiver_in_subtree`: a webhook receives an event
  exactly when one of its subscriptions covers it; in particular the event
  is in that subscription's subtree, of a wanted kind, inside its window.
* `outside_subtree_misses`, `child_misses_parent`, `sibling_misses`: a
  subscription hears nothing outside its subtree: not its parent's events,
  not a sibling's.
* `receivers_distinct`, `liveReceivers_distinct`: no webhook is listed
  twice.
* `ancestor_covers`, `ancestor_receives`: matching is monotone in scope: an
  ancestor subscription with the same kinds and window hears everything a
  descendant one does.
* `covers_from_since`: a subscription hears no event numbered below its
  `since`.
* `deleted_receives_nothing`: a deleted webhook is not a live receiver.
* `check_sound`, `check_complete`, `trace_reaches`, `guards_backed`.

`Hub.Control.SubscriptionInvariant` states the invariant and proves the
theorems about runs: `receivers_stable`, `fanout_definite`,
`subscribed_receives`, `deleted_gets_nothing_later`,
`subscription_can_be_removed`, and the drain-time counterexample.
-/

namespace Hub.Control.Subscription

/-! ## Events and subscriptions -/

/-- An event to announce: what the outbox row of a mutation says. -/
structure Emitted (σ κ : Type) where
  /-- The scope the event was emitted in, as the path from the root. -/
  scope : List σ
  /-- The event's kind, such as `release.published`. -/
  kind : κ
  /-- The event's sequence number: its outbox identity. -/
  seq : Nat
  deriving DecidableEq, Repr

/-- One row of the subscription log. -/
structure Row (σ κ ω : Type) where
  /-- The row's identity. -/
  id : Nat
  /-- The webhook that is subscribed. -/
  webhook : ω
  /-- The scope subscribed to, as the path from the root. The subscription
  hears this scope and everything below it. -/
  scope : List σ
  /-- The event kinds wanted. The empty list means every kind. -/
  kinds : List κ
  /-- The first sequence number the subscription applies to. -/
  since : Nat
  /-- The first sequence number it no longer applies to, once closed. -/
  closed : Option Nat
  deriving DecidableEq, Repr

variable {σ κ ω : Type} [DecidableEq σ] [DecidableEq κ] [DecidableEq ω]

/-- Whether a list of wanted kinds includes a kind. The empty list wants
every kind. -/
def wants (kinds : List κ) (kind : κ) : Bool :=
  kinds.isEmpty || decide (kind ∈ kinds)

/-- Whether a sequence number is in the window from `since` up to, and not
including, `closed`. -/
def inWindow (since : Nat) (closed : Option Nat) (seq : Nat) : Bool :=
  decide (since ≤ seq) &&
    match closed with
    | none => true
    | some stop => decide (seq < stop)

/-- Whether a subscription covers an event: the event is in the
subscription's subtree, of a wanted kind, and inside its window. -/
def Row.covers (b : Row σ κ ω) (e : Emitted σ κ) : Bool :=
  b.scope.isPrefixOf e.scope && wants b.kinds e.kind && inWindow b.since b.closed e.seq

/-- A list without its duplicates. -/
def dedup : List ω → List ω
  | [] => []
  | a :: rest => if a ∈ dedup rest then dedup rest else a :: dedup rest

/-- The webhooks of the covering subscriptions, one entry per subscription. -/
def hits (log : List (Row σ κ ω)) (e : Emitted σ κ) : List ω :=
  (log.filter (·.covers e)).map (·.webhook)

/-- The webhooks that receive an event: those with a covering subscription,
each listed once. -/
def receivers (log : List (Row σ κ ω)) (e : Emitted σ κ) : List ω :=
  dedup (hits log e)

/-- The receivers that are not deleted: the webhooks a materialization
inserts a delivery row for. -/
def liveReceivers (deleted : List ω) (log : List (Row σ κ ω)) (e : Emitted σ κ) : List ω :=
  (receivers log e).filter fun w => decide (w ∉ deleted)

/-! ## Matching theorems -/

omit [DecidableEq σ] [DecidableEq κ] in
/-- Removing duplicates keeps exactly the members. -/
theorem mem_dedup {a : ω} : ∀ {l : List ω}, a ∈ dedup l ↔ a ∈ l
  | [] => by simp [dedup]
  | b :: rest => by
    have ih := mem_dedup (a := a) (l := rest)
    simp only [dedup]
    split
    · next seen =>
      constructor
      · intro h
        exact List.mem_cons_of_mem _ (ih.mp h)
      · intro h
        rcases List.mem_cons.mp h with rfl | h
        · exact seen
        · exact ih.mpr h
    · simp [ih]

omit [DecidableEq σ] [DecidableEq κ] in
/-- Removing duplicates leaves no duplicate. -/
theorem dedup_distinct : ∀ (l : List ω), (dedup l).Pairwise (· ≠ ·)
  | [] => List.Pairwise.nil
  | a :: rest => by
    simp only [dedup]
    split
    · exact dedup_distinct rest
    · next fresh =>
      exact List.pairwise_cons.mpr ⟨fun b hb same => fresh (same ▸ hb), dedup_distinct rest⟩

omit [DecidableEq ω] in
/-- **What matching means.** A subscription covers an event exactly when its
scope is a prefix of the event's scope, its kinds are empty or include the
event's kind, and the event's sequence number is at least `since` and below
`closed` when the subscription is closed. -/
theorem covers_iff (b : Row σ κ ω) (e : Emitted σ κ) :
    b.covers e = true ↔
      b.scope <+: e.scope ∧ (b.kinds = [] ∨ e.kind ∈ b.kinds) ∧ b.since ≤ e.seq ∧
        ∀ stop, b.closed = some stop → e.seq < stop := by
  simp only [Row.covers, wants, inWindow, Bool.and_eq_true, Bool.or_eq_true,
    List.isPrefixOf_iff_prefix, List.isEmpty_iff, decide_eq_true_eq]
  cases b.closed <;> simp [and_assoc]

/-- A webhook receives an event exactly when one of its subscriptions covers
the event. -/
theorem mem_receivers {log : List (Row σ κ ω)} {e : Emitted σ κ} {w : ω} :
    w ∈ receivers log e ↔ ∃ b ∈ log, b.webhook = w ∧ b.covers e = true := by
  simp only [receivers, mem_dedup, hits, List.mem_map, List.mem_filter]
  constructor
  · rintro ⟨b, ⟨hb, covers⟩, named⟩
    exact ⟨b, hb, named, covers⟩
  · rintro ⟨b, hb, named, covers⟩
    exact ⟨b, ⟨hb, covers⟩, named⟩

/-- **A webhook never receives an event outside its subscription.** Every
receiver has a subscription whose scope is a prefix of the event's scope,
whose kinds include the event's kind, and whose window contains the event's
sequence number. -/
theorem receiver_in_subtree {log : List (Row σ κ ω)} {e : Emitted σ κ} {w : ω}
    (received : w ∈ receivers log e) :
    ∃ b ∈ log, b.webhook = w ∧ b.scope <+: e.scope ∧ (b.kinds = [] ∨ e.kind ∈ b.kinds) ∧
      b.since ≤ e.seq ∧ ∀ stop, b.closed = some stop → e.seq < stop := by
  obtain ⟨b, hb, named, covers⟩ := mem_receivers.mp received
  exact ⟨b, hb, named, (covers_iff b e).mp covers⟩

omit [DecidableEq ω] in
/-- A subscription covers no event outside the subtree of its scope. -/
theorem outside_subtree_misses {b : Row σ κ ω} {e : Emitted σ κ}
    (outside : ¬ b.scope <+: e.scope) : b.covers e = false := by
  cases covered : b.covers e with
  | false => rfl
  | true => exact absurd ((covers_iff b e).mp covered).1 outside

omit [DecidableEq ω] in
/-- A subscription on a scope strictly below the event's scope does not
cover it: a child never hears its parent's events. -/
theorem child_misses_parent {b : Row σ κ ω} {e : Emitted σ κ} {step : σ} {below : List σ}
    (child : b.scope = e.scope ++ step :: below) : b.covers e = false := by
  refine outside_subtree_misses fun pre => ?_
  have := pre.length_le
  rw [child, List.length_append, List.length_cons] at this
  omega

omit [DecidableEq ω] in
/-- A subscription on one branch does not cover an event of another branch:
a sibling never hears a sibling's events, at any depth below the fork. -/
theorem sibling_misses {b : Row σ κ ω} {e : Emitted σ κ} {common mine theirs : List σ}
    {here there : σ} (apart : here ≠ there) (sub : b.scope = common ++ here :: mine)
    (ev : e.scope = common ++ there :: theirs) : b.covers e = false := by
  refine outside_subtree_misses fun pre => ?_
  rw [sub, ev] at pre
  obtain ⟨rest, eq⟩ := pre
  rw [List.append_assoc] at eq
  have := List.append_cancel_left eq
  simp only [List.cons_append, List.cons.injEq] at this
  exact apart this.1

/-- **One delivery per webhook.** No webhook is listed twice, however many
of its subscriptions cover the event. -/
theorem receivers_distinct (log : List (Row σ κ ω)) (e : Emitted σ κ) :
    (receivers log e).Pairwise (· ≠ ·) :=
  dedup_distinct _

/-- The live receivers have no duplicate either. -/
theorem liveReceivers_distinct (deleted : List ω) (log : List (Row σ κ ω)) (e : Emitted σ κ) :
    (liveReceivers deleted log e).Pairwise (· ≠ ·) :=
  (receivers_distinct log e).sublist List.filter_sublist

omit [DecidableEq ω] in
/-- **Matching is monotone in scope.** A subscription on an ancestor scope,
with the same kinds and window, covers every event a descendant one covers. -/
theorem ancestor_covers {a b : Row σ κ ω} {e : Emitted σ κ} (above : a.scope <+: b.scope)
    (kinds : a.kinds = b.kinds) (since : a.since = b.since) (closed : a.closed = b.closed)
    (covered : b.covers e = true) : a.covers e = true := by
  rw [covers_iff] at covered ⊢
  rw [kinds, since, closed]
  exact ⟨above.trans covered.1, covered.2⟩

/-- An ancestor subscription's webhook receives every event a descendant
subscription with the same kinds and window covers. -/
theorem ancestor_receives {log : List (Row σ κ ω)} {a b : Row σ κ ω} {e : Emitted σ κ}
    (ha : a ∈ log) (above : a.scope <+: b.scope) (kinds : a.kinds = b.kinds)
    (since : a.since = b.since) (closed : a.closed = b.closed) (covered : b.covers e = true) :
    a.webhook ∈ receivers log e :=
  mem_receivers.mpr ⟨a, ha, rfl, ancestor_covers above kinds since closed covered⟩

omit [DecidableEq ω] in
/-- A subscription hears no event numbered below its `since`. -/
theorem covers_from_since {b : Row σ κ ω} {e : Emitted σ κ} (early : e.seq < b.since) :
    b.covers e = false := by
  cases covered : b.covers e with
  | false => rfl
  | true =>
    have := ((covers_iff b e).mp covered).2.2.1
    omega

/-- A deleted webhook is not a live receiver of anything. -/
theorem deleted_receives_nothing {deleted : List ω} {w : ω} (gone : w ∈ deleted)
    (log : List (Row σ κ ω)) (e : Emitted σ κ) : w ∉ liveReceivers deleted log e := by
  simp [liveReceivers, gone]

/-! ## The protocol: state and steps -/

/-- The sequence counter, the subscription log, the events not yet
materialized, the deleted webhooks, and what each materialization inserted. -/
structure State (σ κ ω : Type) where
  /-- The next sequence number. Every number below it is a committed event. -/
  next : Nat
  /-- The subscription log, oldest first. -/
  log : List (Row σ κ ω)
  /-- The committed events not yet materialized, oldest first. -/
  pending : List (Emitted σ κ)
  /-- The deleted webhooks. -/
  deleted : List ω
  /-- For each materialized event, newest first, its sequence number and the
  webhooks a delivery row was inserted for. -/
  fanout : List (Nat × List ω)

/-- Nothing committed, nobody subscribed. -/
def State.initial : State σ κ ω :=
  { next := 0, log := [], pending := [], deleted := [], fanout := [] }

/-- One step of a mutating transaction, an administrator, or a drainer. -/
inductive Event (σ κ ω : Type) where
  /-- A mutation commits an event, which takes the next sequence number. -/
  | commit (scope : List σ) (kind : κ)
  /-- A subscription is made, applying from the next sequence number. -/
  | subscribe (id : Nat) (webhook : ω) (scope : List σ) (kinds : List κ)
  /-- A subscription is closed at the next sequence number. -/
  | unsubscribe (id : Nat)
  /-- A subscription's scope or kinds change: the row is closed and its
  replacement `newId` opened, both at the next sequence number. -/
  | change (id newId : Nat) (scope : List σ) (kinds : List κ)
  /-- A webhook is deleted. Its open subscriptions are closed. -/
  | delete (webhook : ω)
  /-- The drainer materializes the event with a sequence number. -/
  | materialize (seq : Nat)
  /-- A closed row that no unsettled event can be covered by is removed. -/
  | compact (id : Nat)
  /-- A process stops. Nothing durable changes. -/
  | crash

/-- Whether some row has an identity. -/
def State.hasId (s : State σ κ ω) (id : Nat) : Bool :=
  s.log.any fun b => decide (b.id = id)

/-- Whether a row is the open row with an identity. -/
def openWith (id : Nat) (b : Row σ κ ω) : Bool :=
  decide (b.id = id) && b.closed.isNone

/-- The unsettled event with a sequence number, if any. -/
def State.unsettled (s : State σ κ ω) (seq : Nat) : Option (Emitted σ κ) :=
  s.pending.find? fun e => decide (e.seq = seq)

/-- Whether a row may be removed: it is closed and every unsettled event is
numbered at or above its `closed` stamp. -/
def State.removable (s : State σ κ ω) (b : Row σ κ ω) : Bool :=
  match b.closed with
  | none => false
  | some stop => s.pending.all fun e => decide (stop ≤ e.seq)

/-- When a step may happen. -/
def Allowed (s : State σ κ ω) : Event σ κ ω → Prop
  | .commit _ _ => True
  | .subscribe id webhook _ _ => s.hasId id = false ∧ webhook ∉ s.deleted
  | .unsubscribe id => s.log.any (openWith id) = true
  | .change id newId _ _ => s.log.any (openWith id) = true ∧ s.hasId newId = false
  | .delete webhook => webhook ∉ s.deleted
  | .materialize seq => (s.unsettled seq).isSome = true
  | .compact id => s.log.any (fun b => decide (b.id = id) && s.removable b) = true
  | .crash => True

/-- Whether a step is allowed is decided by evaluating its guard. -/
instance (s : State σ κ ω) (e : Event σ κ ω) : Decidable (Allowed s e) := by
  cases e <;> unfold Allowed <;> infer_instance

/-- A row closed at a sequence number, if it is selected and still open. -/
def close (stop : Nat) (selected : Row σ κ ω → Bool) (b : Row σ κ ω) : Row σ κ ω :=
  if selected b && b.closed.isNone then { b with closed := some stop } else b

/-- What a step does, given the rule a materialization uses to choose the
webhooks it inserts delivery rows for. -/
def applyWith (rule : List ω → List (Row σ κ ω) → Emitted σ κ → List ω) (s : State σ κ ω) :
    Event σ κ ω → State σ κ ω
  | .commit scope kind =>
    { s with next := s.next + 1, pending := s.pending ++ [⟨scope, kind, s.next⟩] }
  | .subscribe id webhook scope kinds =>
    { s with log := s.log ++ [⟨id, webhook, scope, kinds, s.next, none⟩] }
  | .unsubscribe id =>
    { s with log := s.log.map (close s.next fun b => decide (b.id = id)) }
  | .change id newId scope kinds =>
    match s.log.find? (openWith id) with
    | none => s
    | some b =>
      { s with
        log := s.log.map (close s.next fun b => decide (b.id = id)) ++
          [⟨newId, b.webhook, scope, kinds, s.next, none⟩] }
  | .delete webhook =>
    { s with
      deleted := webhook :: s.deleted
      log := s.log.map (close s.next fun b => decide (b.webhook = webhook)) }
  | .materialize seq =>
    match s.unsettled seq with
    | none => s
    | some e =>
      { s with
        pending := s.pending.filter fun p => decide (p.seq ≠ seq)
        fanout := (seq, rule s.deleted s.log e) :: s.fanout }
  | .compact id =>
    { s with log := s.log.filter fun b => !(decide (b.id = id) && s.removable b) }
  | .crash => s

/-- What a step does: a materialization inserts a delivery row for every
live receiver of the event. -/
def apply (s : State σ κ ω) (e : Event σ κ ω) : State σ κ ω :=
  applyWith liveReceivers s e

/-- One step of the system: any actor takes any step it is allowed. -/
def Step (s t : State σ κ ω) : Prop :=
  ∃ e, Allowed s e ∧ t = apply s e

/-! ## Deciding steps -/

/-- Why a step is refused. -/
inductive Refusal where
  /-- Subscribe, change: a row already has the new identity. -/
  | idTaken
  /-- Subscribe, delete: the webhook is deleted. -/
  | webhookDeleted
  /-- Unsubscribe, change: no open row has this identity. -/
  | notSubscribed
  /-- Materialize: no unsettled event has this sequence number. -/
  | noSuchEvent
  /-- Compact: no row with this identity is closed with every unsettled
  event at or above its `closed` stamp. -/
  | stillNeeded
  deriving DecidableEq, Repr

/-- The reason a refused step is refused. -/
def reason (s : State σ κ ω) : Event σ κ ω → Refusal
  | .subscribe id _ _ _ => if s.hasId id then .idTaken else .webhookDeleted
  | .unsubscribe _ => .notSubscribed
  | .change id _ _ _ => if s.log.any (openWith id) then .idTaken else .notSubscribed
  | .delete _ => .webhookDeleted
  | .compact _ => .stillNeeded
  | _ => .noSuchEvent

/-- Decides whether a step is allowed, and says why not. -/
def check (s : State σ κ ω) (e : Event σ κ ω) : Except Refusal Unit :=
  if Allowed s e then .ok () else .error (reason s e)

omit [DecidableEq σ] [DecidableEq κ] in
/-- A step the check accepts is allowed. -/
theorem check_sound {s : State σ κ ω} {e : Event σ κ ω} (accepted : check s e = .ok ()) :
    Allowed s e := by
  unfold check at accepted
  split at accepted
  · assumption
  · cases accepted

omit [DecidableEq σ] [DecidableEq κ] in
/-- An allowed step is accepted. -/
theorem check_complete {s : State σ κ ω} {e : Event σ κ ω} (allowed : Allowed s e) :
    check s e = .ok () := by
  simp [check, allowed]

/-- Replays steps, recording for each whether it was accepted. A refused step
changes nothing and the replay continues. -/
def trace (s : State σ κ ω) : List (Event σ κ ω) → List (Except Refusal Unit) × State σ κ ω
  | [] => ([], s)
  | e :: rest =>
    match check s e with
    | .ok () => (.ok () :: (trace (apply s e) rest).1, (trace (apply s e) rest).2)
    | .error why => (.error why :: (trace s rest).1, (trace s rest).2)

/-- A trace takes only steps of the protocol. -/
theorem trace_reaches :
    ∀ (events : List (Event σ κ ω)) (s : State σ κ ω), Star Step s (trace s events).2
  | [], s => .refl s
  | e :: rest, s => by
    simp only [trace]
    split
    · next accepted => exact Star.head ⟨e, check_sound accepted, rfl⟩ (trace_reaches rest _)
    · exact trace_reaches rest s

/-! ## What backs each guard -/

open Hub.Sql in
/-- The guards of the subscription transactions. -/
def guards : List GuardDecl :=
  [ { transition := "commit", guard := "the event takes the next sequence number",
      backing := .compareAndSwap, row := "event_sequence (next), advanced by the commit" },
    { transition := "subscribe", guard := "no row has the identity",
      backing := .uniqueKey, row := "webhook_subscriptions (id)" },
    { transition := "subscribe", guard := "the webhook is not deleted",
      backing := .lockedRow, row := "webhooks (active), locked by the subscribe" },
    { transition := "subscribe", guard := "since is the next sequence number",
      backing := .sharedGuardRow, row := "event_sequence (next), locked before the insert" },
    { transition := "unsubscribe", guard := "the row is open",
      backing := .compareAndSwap, row := "webhook_subscriptions (closed_seq IS NULL)" },
    { transition := "unsubscribe", guard := "closed is the next sequence number",
      backing := .sharedGuardRow, row := "event_sequence (next), locked before the update" },
    { transition := "change", guard := "the row is open",
      backing := .compareAndSwap, row := "webhook_subscriptions (closed_seq IS NULL)" },
    { transition := "change", guard := "no row has the new identity",
      backing := .uniqueKey, row := "webhook_subscriptions (id)" },
    { transition := "change", guard := "both stamps are the next sequence number",
      backing := .sharedGuardRow, row := "event_sequence (next), locked before the writes" },
    { transition := "delete", guard := "the webhook is not deleted",
      backing := .compareAndSwap, row := "webhooks (active = 1)" },
    { transition := "delete", guard := "the closing stamp is the next sequence number",
      backing := .sharedGuardRow, row := "event_sequence (next), locked before the update" },
    { transition := "materialize", guard := "the event is unsettled",
      backing := .compareAndSwap, row := "topology_event_outbox (materialized_at IS NULL)" },
    { transition := "materialize", guard := "the rows covering the event are as read",
      backing := .stableFact, row := "webhook_subscriptions: receivers_stable" },
    { transition := "materialize", guard := "a deleted webhook gets no delivery row",
      backing := .lockedRow, row := "webhooks (active), joined and locked by the insert" },
    { transition := "compact", guard := "the row is closed",
      backing := .compareAndSwap, row := "webhook_subscriptions (closed_seq = :stop), deleted" },
    { transition := "compact", guard := "no unsettled event is below the closed stamp",
      backing := .stableFact,
      row := "topology_event_outbox: numbers are issued in commit order above the stamp" } ]

/-- Every guard is backed. -/
theorem guards_backed : Hub.Sql.allBacked guards = true := by
  decide

end Hub.Control.Subscription
