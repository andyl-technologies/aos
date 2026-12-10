import Hub.Oci.Parts
import Hub.Oci.RefineUpload
import Hub.Oci.RefineQuota

/-!
# Frames: a mechanism observes what is outside its footprint

`Hub.Oci.Registry.Step` asks, of every transaction, that every mechanism
takes part: the transaction is its own, or it observes each statement. To
show that a transaction of one mechanism is a step of the composite, one
must therefore show that every *other* mechanism observes its statements.
This module discharges that obligation once.

## The frame of a mechanism

Each joined machine refuses to be an observer of the statements that write
the registry rows it owns: a session's upload root and claim, the tag and
release roots, the catalog insert and the finalize for the ledger, the fence
for the deletion operation, the phase of its action for a job. That is its
*footprint*. `Observer` packages, for one mechanism:

* `outside a x`: statement `x` is outside the footprint of instance `a`;
* `after a x`: the instance after it observes `x`;
* `observes`: if the registry allows `x` and `x` is outside, the mechanism
  observes it and ends in `after a x`;
* `stable`: observing a statement does not change what is outside.

`stable` holds because a footprint is named by identifiers that observing
never changes (a session's id and digest and whether it owns the claim, a
job's run and index, whether the operation has committed). So a whole
transaction is observed when each of its statements is outside in the state
*before* the transaction (`Observer.follows`), and a list of instances
observes it when each instance does (`Observer.all`, and `Observer.all_at`
when one instance of the list is the one whose transaction it is).

`Observer.keeps` is the frame fact: a column that observing one statement
leaves alone is left alone by the transaction. The `rows` theorem of each
mechanism lists such columns.

## The footprint tables

For each mechanism, `outside_<statement>` says a statement of that kind is
outside its footprint, with the exact side condition where there is one:

| Mechanism | Never outside | Outside under a condition |
| --- | --- | --- |
| upload session | | `dropRoot` (not its own upload root), `releaseClaim`, `catalog` (not its claimed digest) |
| ledger | `catalog`, `finalize` | |
| tag tables | | `addRoot`, `dropRoot` (not a tag or release root) |
| action job | | `dispatch`, `confirm`, `giveUp` (another action) |
| deletion operation | `fenceTake`, `fenceRelease` | everything but `providerDelete` (not committed) |
| repair plan, inventory build | | |

Everything not listed is outside unconditionally. A repair plan and an
inventory build have an empty footprint (`outside_all`).

## Theorems

* `Observer.wire_after`, `Observer.follows`, `Observer.acts`,
  `Observer.keeps`, `Observer.all`, `Observer.all_at`: the general frame
  lemmas.
* `Upload.rows`, `Quota.rows`, `Manifest.rows`, `Actions.rows`,
  `Repair.rows`, `Purge.follow_phase`, `Purge.rows`, `Inventory.rows`: what
  observing leaves alone.
* `Repair.outside_all`, `Inventory.outside_all`, `Purge.outside_live`,
  `Purge.outside_providerDelete`: footprints with no table.
* `Upload.{outside_send, outside_land, outside_lapse, outside_claim,
  outside_releaseClaim, outside_catalog, outside_addRoot, outside_dropRoot,
  outside_plan, outside_apply, outside_abort, outside_expire,
  outside_dispatch, outside_providerDelete, outside_confirm, outside_giveUp,
  outside_finalize, outside_repair, outside_fenceTake,
  outside_fenceRelease}`
* `Quota.{outside_send, outside_land, outside_lapse, outside_claim,
  outside_releaseClaim, outside_addRoot, outside_dropRoot, outside_plan,
  outside_apply, outside_abort, outside_expire, outside_dispatch,
  outside_providerDelete, outside_confirm, outside_giveUp, outside_repair,
  outside_fenceTake, outside_fenceRelease}`
* `Manifest.{outside_send, outside_land, outside_lapse, outside_claim,
  outside_releaseClaim, outside_catalog, outside_addRoot, outside_dropRoot,
  outside_plan, outside_apply, outside_abort, outside_expire,
  outside_dispatch, outside_providerDelete, outside_confirm, outside_giveUp,
  outside_finalize, outside_repair, outside_fenceTake,
  outside_fenceRelease}`
* `Actions.{outside_send, outside_land, outside_lapse, outside_claim,
  outside_releaseClaim, outside_catalog, outside_addRoot, outside_dropRoot,
  outside_plan, outside_apply, outside_abort, outside_expire,
  outside_dispatch, outside_providerDelete, outside_confirm, outside_giveUp,
  outside_finalize, outside_repair, outside_fenceTake,
  outside_fenceRelease}`
-/

namespace Hub.Oci.Frame

open Hub.Oci

/-! ## The general lemmas -/

/-- How one mechanism observes the statements outside its footprint. -/
structure Observer {σ : Type} (m : Machine σ) where
  /-- Statement `x` is outside the footprint of instance `a`. -/
  outside : σ → Wire.Event → Prop
  /-- The instance after it observes a statement. -/
  after : σ → Wire.Event → σ
  /-- A statement the registry allows and that is outside the footprint is
  observed. -/
  observes : ∀ (a : σ) (x : Wire.Event), Wire.Allowed (m.wire a) x → outside a x →
    m.follow a x (after a x)
  /-- Observing a statement does not change what is outside. -/
  stable : ∀ (a : σ) (x y : Wire.Event), outside a y → outside (after a x) y

namespace Observer

variable {σ : Type} {m : Machine σ} (o : Observer m)

/-- The instance after it observes a list of statements in order. -/
def afters (o : Observer m) : List Wire.Event → σ → σ
  | [], a => a
  | x :: rest, a => afters o rest (o.after a x)

/-- After observing a statement the instance holds the registry the
statement produces. -/
theorem wire_after {a : σ} {x : Wire.Event} (ok : Wire.Allowed (m.wire a) x)
    (out : o.outside a x) : m.wire (o.after a x) = Wire.apply (m.wire a) x :=
  (m.follow_wire (o.observes a x ok out)).2

/-- **A transaction whose statements are all outside the footprint is
observed**, and the instance ends on the registry the transaction
produces. -/
theorem follows : ∀ (xs : List Wire.Event) (a : σ) (w : Wire.State),
    Wire.run (m.wire a) xs = some w → (∀ x ∈ xs, o.outside a x) →
      m.follows xs a (o.afters xs a) ∧ m.wire (o.afters xs a) = w
  | [], a, w, ran, _ => by
    cases ran
    exact ⟨rfl, rfl⟩
  | x :: rest, a, w, ran, out => by
    simp only [Wire.run] at ran
    split at ran
    · next ok =>
      have here := out x List.mem_cons_self
      rw [← o.wire_after ok here] at ran
      obtain ⟨more, wire⟩ := follows rest (o.after a x) w ran
        (fun y hy => o.stable a x y (out y (List.mem_cons_of_mem _ hy)))
      exact ⟨⟨o.after a x, o.observes a x ok here, more⟩, wire⟩
    · cases ran

/-- An instance takes part in a transaction whose statements are all outside
its footprint. -/
theorem acts {xs : List Wire.Event} {a : σ} {w : Wire.State}
    (ran : Wire.run (m.wire a) xs = some w) (out : ∀ x ∈ xs, o.outside a x) :
    m.Acts xs a (o.afters xs a) :=
  .inl (o.follows xs a w ran out).1

/-- **The frame fact.** A column that observing one statement leaves alone
is left alone by observing a transaction. -/
theorem keeps {α : Type} (f : σ → α) (one : ∀ a x, f (o.after a x) = f a) :
    ∀ (xs : List Wire.Event) (a : σ), f (o.afters xs a) = f a
  | [], _ => rfl
  | x :: rest, a => (keeps f one rest (o.after a x)).trans (one a x)

/-- **Every instance of a list takes part** in a transaction whose
statements are outside the footprint of each of them. -/
theorem all {xs : List Wire.Event} {w w' : Wire.State} (ran : Wire.run w xs = some w') :
    ∀ as : List σ, (∀ a ∈ as, m.wire a = w) → (∀ a ∈ as, ∀ x ∈ xs, o.outside a x) →
      m.All xs as (as.map (o.afters xs))
  | [], _, _ => rfl
  | a :: rest, shared, out =>
    ⟨o.afters xs a, rest.map (o.afters xs), rfl,
      o.acts (w := w') (by rw [shared a List.mem_cons_self]; exact ran)
        (out a List.mem_cons_self),
      all ran rest (fun b hb => shared b (List.mem_cons_of_mem _ hb))
        (fun b hb => out b (List.mem_cons_of_mem _ hb))⟩

/-- **One instance runs its own transaction and the others observe it.** The
instances before and after it in the list hold the same registry and the
transaction's statements are outside the footprint of each. -/
theorem all_at {xs : List Wire.Event} {a b : σ} (own : m.own a xs b) (post : List σ)
    (sharedPost : ∀ c ∈ post, m.wire c = m.wire a)
    (outPost : ∀ c ∈ post, ∀ x ∈ xs, o.outside c x) :
    ∀ pre : List σ, (∀ c ∈ pre, m.wire c = m.wire a) → (∀ c ∈ pre, ∀ x ∈ xs, o.outside c x) →
      m.All xs (pre ++ a :: post) (pre.map (o.afters xs) ++ b :: post.map (o.afters xs))
  | [], _, _ =>
    ⟨b, post.map (o.afters xs), rfl, Machine.Acts.whole m own,
      o.all (m.own_wire own) post sharedPost outPost⟩
  | p :: pre, shared, out =>
    ⟨o.afters xs p, pre.map (o.afters xs) ++ b :: post.map (o.afters xs), rfl,
      o.acts (w := m.wire b)
        (by rw [shared p List.mem_cons_self]; exact m.own_wire own)
        (out p List.mem_cons_self),
      all_at own post sharedPost outPost pre
        (fun c hc => shared c (List.mem_cons_of_mem _ hc))
        (fun c hc => out c (List.mem_cons_of_mem _ hc))⟩

end Observer

/-! ## The upload session -/

namespace Upload

/-- How a session observes: everything but its own upload root and the
claim and catalog insert of a digest it holds the claim on. -/
def observer (tm : Oci.Upload.Timing) : Observer (Refine.Upload.machine tm) where
  outside a x := Refine.Upload.foreign a x = true
  after a x := { a with wire := Wire.apply a.wire x }
  observes := by
    intro a x ok out
    have guarded : Wire.guard a.wire x = true := ok
    show Refine.Upload.next tm a (.wire x) = some _
    simp only [Refine.Upload.next, guarded, out, Bool.and_self, ite_true]
  stable := by
    intro a x y out
    cases y with
    | gc e => cases e <;> exact out
    | _ => exact out

/-- Observing a transaction changes none of a session's own columns. -/
theorem rows (tm : Oci.Upload.Timing) (xs : List Wire.Event) (a : Refine.Upload.State) :
    ((observer tm).afters xs a).up = a.up ∧ ((observer tm).afters xs a).id = a.id ∧
      ((observer tm).afters xs a).digest = a.digest ∧
      ((observer tm).afters xs a).placement = a.placement ∧
      ((observer tm).afters xs a).children = a.children ∧
      ((observer tm).afters xs a).owns = a.owns :=
  ⟨(observer tm).keeps (·.up) (fun _ _ => rfl) xs a,
    (observer tm).keeps (·.id) (fun _ _ => rfl) xs a,
    (observer tm).keeps (·.digest) (fun _ _ => rfl) xs a,
    (observer tm).keeps (·.placement) (fun _ _ => rfl) xs a,
    (observer tm).keeps (·.children) (fun _ _ => rfl) xs a,
    (observer tm).keeps (·.owns) (fun _ _ => rfl) xs a⟩

/-- A `send` is outside the footprint. -/
theorem outside_send (tm : Oci.Upload.Timing) (a : Refine.Upload.State) (d p : Nat) :
    (observer tm).outside a (.send d p) :=
  rfl

/-- A `land` is outside the footprint. -/
theorem outside_land (tm : Oci.Upload.Timing) (a : Refine.Upload.State) :
    (observer tm).outside a (.land) :=
  rfl

/-- A `lapse` is outside the footprint. -/
theorem outside_lapse (tm : Oci.Upload.Timing) (a : Refine.Upload.State) :
    (observer tm).outside a (.lapse) :=
  rfl

/-- A `claim` is outside the footprint. -/
theorem outside_claim (tm : Oci.Upload.Timing) (a : Refine.Upload.State) (d : Nat) :
    (observer tm).outside a (.gc (.claim d)) :=
  rfl

/-- A `releaseClaim` is outside the footprint unless the session owns the
claim on that digest. -/
theorem outside_releaseClaim (tm : Oci.Upload.Timing) (a : Refine.Upload.State) (d : Nat)
    (other : a.owns = false ∨ d ≠ a.digest) :
    (observer tm).outside a (.gc (.releaseClaim d)) := by
  show Refine.Upload.foreign a _ = true
  simp only [Refine.Upload.foreign, Bool.not_eq_true', Bool.and_eq_false_iff, beq_eq_false_iff_ne]
  exact other

/-- A `catalog` is outside the footprint unless the session owns the claim
on that digest. -/
theorem outside_catalog (tm : Oci.Upload.Timing)
    (a : Refine.Upload.State) (d : Nat) (children placed : List Nat) (size now : Nat)
    (other : a.owns = false ∨ d ≠ a.digest) :
    (observer tm).outside a (.gc (.catalog d children placed size now)) := by
  show Refine.Upload.foreign a _ = true
  simp only [Refine.Upload.foreign, Bool.not_eq_true', Bool.and_eq_false_iff, beq_eq_false_iff_ne]
  exact other

/-- A `addRoot` is outside the footprint. -/
theorem outside_addRoot (tm : Oci.Upload.Timing)
    (a : Refine.Upload.State) (kind : RootKind) (source d : Nat) :
    (observer tm).outside a (.gc (.addRoot kind source d)) :=
  rfl

/-- A `dropRoot` is outside the footprint unless it drops this session's own
upload root. -/
theorem outside_dropRoot (tm : Oci.Upload.Timing)
    (a : Refine.Upload.State) (kind : RootKind) (source d now : Nat)
    (other : kind ≠ .upload ∨ source ≠ a.id ∨ d ≠ a.digest) :
    (observer tm).outside a (.gc (.dropRoot kind source d now)) := by
  show Refine.Upload.foreign a _ = true
  simp only [Refine.Upload.foreign, Bool.not_eq_true', Bool.and_eq_false_iff, beq_eq_false_iff_ne]
  rcases other with h | h | h
  · exact .inl (.inl h)
  · exact .inl (.inr h)
  · exact .inr h

/-- A `plan` is outside the footprint. -/
theorem outside_plan (tm : Oci.Upload.Timing)
    (a : Refine.Upload.State) (r captured : Nat) (candidates : List Nat)
    (targets : List (Nat × Nat × Nat))
    (retire : Bool) (expires : Nat) :
    (observer tm).outside a (.gc (.plan r captured candidates targets retire expires)) :=
  rfl

/-- A `apply` is outside the footprint. -/
theorem outside_apply (tm : Oci.Upload.Timing) (a : Refine.Upload.State) (r now : Nat) :
    (observer tm).outside a (.gc (.apply r now)) :=
  rfl

/-- A `abort` is outside the footprint. -/
theorem outside_abort (tm : Oci.Upload.Timing) (a : Refine.Upload.State) (r : Nat) :
    (observer tm).outside a (.gc (.abort r)) :=
  rfl

/-- A `expire` is outside the footprint. -/
theorem outside_expire (tm : Oci.Upload.Timing) (a : Refine.Upload.State) (r now : Nat) :
    (observer tm).outside a (.gc (.expire r now)) :=
  rfl

/-- A `dispatch` is outside the footprint. -/
theorem outside_dispatch (tm : Oci.Upload.Timing) (a : Refine.Upload.State) (r i : Nat) :
    (observer tm).outside a (.gc (.dispatch r i)) :=
  rfl

/-- A `providerDelete` is outside the footprint. -/
theorem outside_providerDelete (tm : Oci.Upload.Timing) (a : Refine.Upload.State) (p d v : Nat) :
    (observer tm).outside a (.gc (.providerDelete p d v)) :=
  rfl

/-- A `confirm` is outside the footprint. -/
theorem outside_confirm (tm : Oci.Upload.Timing) (a : Refine.Upload.State) (r i : Nat) :
    (observer tm).outside a (.gc (.confirm r i)) :=
  rfl

/-- A `giveUp` is outside the footprint. -/
theorem outside_giveUp (tm : Oci.Upload.Timing) (a : Refine.Upload.State) (r i : Nat) :
    (observer tm).outside a (.gc (.giveUp r i)) :=
  rfl

/-- A `finalize` is outside the footprint. -/
theorem outside_finalize (tm : Oci.Upload.Timing) (a : Refine.Upload.State) (r : Nat) :
    (observer tm).outside a (.gc (.finalize r)) :=
  rfl

/-- A `repair` is outside the footprint. -/
theorem outside_repair (tm : Oci.Upload.Timing) (a : Refine.Upload.State) (p d v : Nat) :
    (observer tm).outside a (.gc (.repair p d v)) :=
  rfl

/-- A `fenceTake` is outside the footprint. -/
theorem outside_fenceTake (tm : Oci.Upload.Timing) (a : Refine.Upload.State) (op : Nat) :
    (observer tm).outside a (.gc (.fenceTake op)) :=
  rfl

/-- A `fenceRelease` is outside the footprint. -/
theorem outside_fenceRelease (tm : Oci.Upload.Timing) (a : Refine.Upload.State) (op : Nat) :
    (observer tm).outside a (.gc (.fenceRelease op)) :=
  rfl

end Upload

/-! ## The ledger -/

namespace Quota

/-- How the ledger observes: everything but a catalog insert and a
finalize, which it must take part in. -/
def observer : Observer Refine.Quota.machine where
  outside _ x := Refine.Quota.foreign x = true
  after a x := { a with wire := Wire.apply a.wire x }
  observes := by
    intro a x ok out
    have guarded : Wire.guard a.wire x = true := ok
    show Refine.Quota.next a (.wire x) = some _
    simp only [Refine.Quota.next, guarded, out, Bool.and_self, ite_true]
  stable := fun _ _ _ out => out

/-- Observing a transaction changes no row of the ledger. -/
theorem rows (xs : List Wire.Event) (a : Refine.Quota.State) :
    (observer.afters xs a).ledger = a.ledger :=
  observer.keeps (·.ledger) (fun _ _ => rfl) xs a

/-- A `send` is outside the footprint. -/
theorem outside_send (a : Refine.Quota.State) (d p : Nat) :
    observer.outside a (.send d p) :=
  rfl

/-- A `land` is outside the footprint. -/
theorem outside_land (a : Refine.Quota.State) :
    observer.outside a (.land) :=
  rfl

/-- A `lapse` is outside the footprint. -/
theorem outside_lapse (a : Refine.Quota.State) :
    observer.outside a (.lapse) :=
  rfl

/-- A `claim` is outside the footprint. -/
theorem outside_claim (a : Refine.Quota.State) (d : Nat) :
    observer.outside a (.gc (.claim d)) :=
  rfl

/-- A `releaseClaim` is outside the footprint. -/
theorem outside_releaseClaim (a : Refine.Quota.State) (d : Nat) :
    observer.outside a (.gc (.releaseClaim d)) :=
  rfl

/-- A `addRoot` is outside the footprint. -/
theorem outside_addRoot (a : Refine.Quota.State) (kind : RootKind) (source d : Nat) :
    observer.outside a (.gc (.addRoot kind source d)) :=
  rfl

/-- A `dropRoot` is outside the footprint. -/
theorem outside_dropRoot (a : Refine.Quota.State) (kind : RootKind) (source d now : Nat) :
    observer.outside a (.gc (.dropRoot kind source d now)) :=
  rfl

/-- A `plan` is outside the footprint. -/
theorem outside_plan (a : Refine.Quota.State)
    (r captured : Nat) (candidates : List Nat) (targets : List (Nat × Nat × Nat))
    (retire : Bool) (expires : Nat) :
    observer.outside a (.gc (.plan r captured candidates targets retire expires)) :=
  rfl

/-- A `apply` is outside the footprint. -/
theorem outside_apply (a : Refine.Quota.State) (r now : Nat) :
    observer.outside a (.gc (.apply r now)) :=
  rfl

/-- A `abort` is outside the footprint. -/
theorem outside_abort (a : Refine.Quota.State) (r : Nat) :
    observer.outside a (.gc (.abort r)) :=
  rfl

/-- A `expire` is outside the footprint. -/
theorem outside_expire (a : Refine.Quota.State) (r now : Nat) :
    observer.outside a (.gc (.expire r now)) :=
  rfl

/-- A `dispatch` is outside the footprint. -/
theorem outside_dispatch (a : Refine.Quota.State) (r i : Nat) :
    observer.outside a (.gc (.dispatch r i)) :=
  rfl

/-- A `providerDelete` is outside the footprint. -/
theorem outside_providerDelete (a : Refine.Quota.State) (p d v : Nat) :
    observer.outside a (.gc (.providerDelete p d v)) :=
  rfl

/-- A `confirm` is outside the footprint. -/
theorem outside_confirm (a : Refine.Quota.State) (r i : Nat) :
    observer.outside a (.gc (.confirm r i)) :=
  rfl

/-- A `giveUp` is outside the footprint. -/
theorem outside_giveUp (a : Refine.Quota.State) (r i : Nat) :
    observer.outside a (.gc (.giveUp r i)) :=
  rfl

/-- A `repair` is outside the footprint. -/
theorem outside_repair (a : Refine.Quota.State) (p d v : Nat) :
    observer.outside a (.gc (.repair p d v)) :=
  rfl

/-- A `fenceTake` is outside the footprint. -/
theorem outside_fenceTake (a : Refine.Quota.State) (op : Nat) :
    observer.outside a (.gc (.fenceTake op)) :=
  rfl

/-- A `fenceRelease` is outside the footprint. -/
theorem outside_fenceRelease (a : Refine.Quota.State) (op : Nat) :
    observer.outside a (.gc (.fenceRelease op)) :=
  rfl

end Quota

/-! ## The tag tables -/

namespace Manifest

/-- How the tag tables observe: everything but a statement that adds or
drops a tag root or a release root. -/
def observer : Observer Refine.Manifest.machine where
  outside _ x := Refine.Manifest.foreign x = true
  after a x := Refine.Manifest.apply a (.wire x)
  observes := fun _ _ ok out => ⟨⟨ok, out⟩, rfl⟩
  stable := fun _ _ _ out => out

/-- What observing one statement does to the tag tables: only a retiring
apply and a finalize change them (`Hub.Oci.Refine.Manifest.follow`). -/
theorem rows (a : Refine.Manifest.State) (x : Wire.Event) :
    (observer.after a x).tables = Refine.Manifest.follow (Wire.apply a.wire x) x a.tables :=
  rfl

/-- A `send` is outside the footprint. -/
theorem outside_send (a : Refine.Manifest.State) (d p : Nat) :
    observer.outside a (.send d p) :=
  rfl

/-- A `land` is outside the footprint. -/
theorem outside_land (a : Refine.Manifest.State) :
    observer.outside a (.land) :=
  rfl

/-- A `lapse` is outside the footprint. -/
theorem outside_lapse (a : Refine.Manifest.State) :
    observer.outside a (.lapse) :=
  rfl

/-- A `claim` is outside the footprint. -/
theorem outside_claim (a : Refine.Manifest.State) (d : Nat) :
    observer.outside a (.gc (.claim d)) :=
  rfl

/-- A `releaseClaim` is outside the footprint. -/
theorem outside_releaseClaim (a : Refine.Manifest.State) (d : Nat) :
    observer.outside a (.gc (.releaseClaim d)) :=
  rfl

/-- A `catalog` is outside the footprint. -/
theorem outside_catalog (a : Refine.Manifest.State)
    (d : Nat) (children placed : List Nat) (size now : Nat) :
    observer.outside a (.gc (.catalog d children placed size now)) :=
  rfl

/-- An `addRoot` is outside the footprint unless it adds a tag root or a
release root. -/
theorem outside_addRoot (a : Refine.Manifest.State) (kind : RootKind) (source d : Nat)
    (other : Refine.Manifest.owned kind = false) :
    observer.outside a (.gc (.addRoot kind source d)) := by
  show Refine.Manifest.foreign _ = true
  simp only [Refine.Manifest.foreign, other, Bool.not_false]

/-- A `dropRoot` is outside the footprint unless it drops a tag root or a
release root. -/
theorem outside_dropRoot (a : Refine.Manifest.State) (kind : RootKind) (source d now : Nat)
    (other : Refine.Manifest.owned kind = false) :
    observer.outside a (.gc (.dropRoot kind source d now)) := by
  show Refine.Manifest.foreign _ = true
  simp only [Refine.Manifest.foreign, other, Bool.not_false]

/-- A `plan` is outside the footprint. -/
theorem outside_plan (a : Refine.Manifest.State)
    (r captured : Nat) (candidates : List Nat) (targets : List (Nat × Nat × Nat))
    (retire : Bool) (expires : Nat) :
    observer.outside a (.gc (.plan r captured candidates targets retire expires)) :=
  rfl

/-- A `apply` is outside the footprint. -/
theorem outside_apply (a : Refine.Manifest.State) (r now : Nat) :
    observer.outside a (.gc (.apply r now)) :=
  rfl

/-- A `abort` is outside the footprint. -/
theorem outside_abort (a : Refine.Manifest.State) (r : Nat) :
    observer.outside a (.gc (.abort r)) :=
  rfl

/-- A `expire` is outside the footprint. -/
theorem outside_expire (a : Refine.Manifest.State) (r now : Nat) :
    observer.outside a (.gc (.expire r now)) :=
  rfl

/-- A `dispatch` is outside the footprint. -/
theorem outside_dispatch (a : Refine.Manifest.State) (r i : Nat) :
    observer.outside a (.gc (.dispatch r i)) :=
  rfl

/-- A `providerDelete` is outside the footprint. -/
theorem outside_providerDelete (a : Refine.Manifest.State) (p d v : Nat) :
    observer.outside a (.gc (.providerDelete p d v)) :=
  rfl

/-- A `confirm` is outside the footprint. -/
theorem outside_confirm (a : Refine.Manifest.State) (r i : Nat) :
    observer.outside a (.gc (.confirm r i)) :=
  rfl

/-- A `giveUp` is outside the footprint. -/
theorem outside_giveUp (a : Refine.Manifest.State) (r i : Nat) :
    observer.outside a (.gc (.giveUp r i)) :=
  rfl

/-- A `finalize` is outside the footprint. -/
theorem outside_finalize (a : Refine.Manifest.State) (r : Nat) :
    observer.outside a (.gc (.finalize r)) :=
  rfl

/-- A `repair` is outside the footprint. -/
theorem outside_repair (a : Refine.Manifest.State) (p d v : Nat) :
    observer.outside a (.gc (.repair p d v)) :=
  rfl

/-- A `fenceTake` is outside the footprint. -/
theorem outside_fenceTake (a : Refine.Manifest.State) (op : Nat) :
    observer.outside a (.gc (.fenceTake op)) :=
  rfl

/-- A `fenceRelease` is outside the footprint. -/
theorem outside_fenceRelease (a : Refine.Manifest.State) (op : Nat) :
    observer.outside a (.gc (.fenceRelease op)) :=
  rfl

end Manifest

/-! ## The job of one delete action -/

namespace Actions

/-- How a job observes: everything but a statement that writes the phase of
its own action. -/
def observer (tm : Hub.Job.Timing) : Observer (Refine.Actions.machine tm) where
  outside a x := Refine.Actions.foreign a x = true
  after a x := Refine.Actions.apply tm a (.wire x)
  observes := fun _ _ ok out => ⟨⟨ok, out⟩, rfl⟩
  stable := by
    intro a x y out
    cases y with
    | gc e => cases e <;> exact out
    | _ => exact out

/-- Observing a transaction changes neither the job row nor which action it
is the job of. -/
theorem rows (tm : Hub.Job.Timing) (xs : List Wire.Event) (a : Refine.Actions.State) :
    ((observer tm).afters xs a).job = a.job ∧ ((observer tm).afters xs a).run = a.run ∧
      ((observer tm).afters xs a).index = a.index :=
  ⟨(observer tm).keeps (·.job) (fun _ _ => rfl) xs a,
    (observer tm).keeps (·.run) (fun _ _ => rfl) xs a,
    (observer tm).keeps (·.index) (fun _ _ => rfl) xs a⟩

/-- A `send` is outside the footprint. -/
theorem outside_send (tm : Hub.Job.Timing) (a : Refine.Actions.State) (d p : Nat) :
    (observer tm).outside a (.send d p) :=
  rfl

/-- A `land` is outside the footprint. -/
theorem outside_land (tm : Hub.Job.Timing) (a : Refine.Actions.State) :
    (observer tm).outside a (.land) :=
  rfl

/-- A `lapse` is outside the footprint. -/
theorem outside_lapse (tm : Hub.Job.Timing) (a : Refine.Actions.State) :
    (observer tm).outside a (.lapse) :=
  rfl

/-- A `claim` is outside the footprint. -/
theorem outside_claim (tm : Hub.Job.Timing) (a : Refine.Actions.State) (d : Nat) :
    (observer tm).outside a (.gc (.claim d)) :=
  rfl

/-- A `releaseClaim` is outside the footprint. -/
theorem outside_releaseClaim (tm : Hub.Job.Timing) (a : Refine.Actions.State) (d : Nat) :
    (observer tm).outside a (.gc (.releaseClaim d)) :=
  rfl

/-- A `catalog` is outside the footprint. -/
theorem outside_catalog (tm : Hub.Job.Timing)
    (a : Refine.Actions.State) (d : Nat) (children placed : List Nat) (size now : Nat) :
    (observer tm).outside a (.gc (.catalog d children placed size now)) :=
  rfl

/-- A `addRoot` is outside the footprint. -/
theorem outside_addRoot (tm : Hub.Job.Timing)
    (a : Refine.Actions.State) (kind : RootKind) (source d : Nat) :
    (observer tm).outside a (.gc (.addRoot kind source d)) :=
  rfl

/-- A `dropRoot` is outside the footprint. -/
theorem outside_dropRoot (tm : Hub.Job.Timing)
    (a : Refine.Actions.State) (kind : RootKind) (source d now : Nat) :
    (observer tm).outside a (.gc (.dropRoot kind source d now)) :=
  rfl

/-- A `plan` is outside the footprint. -/
theorem outside_plan (tm : Hub.Job.Timing)
    (a : Refine.Actions.State) (r captured : Nat) (candidates : List Nat)
    (targets : List (Nat × Nat × Nat))
    (retire : Bool) (expires : Nat) :
    (observer tm).outside a (.gc (.plan r captured candidates targets retire expires)) :=
  rfl

/-- A `apply` is outside the footprint. -/
theorem outside_apply (tm : Hub.Job.Timing) (a : Refine.Actions.State) (r now : Nat) :
    (observer tm).outside a (.gc (.apply r now)) :=
  rfl

/-- A `abort` is outside the footprint. -/
theorem outside_abort (tm : Hub.Job.Timing) (a : Refine.Actions.State) (r : Nat) :
    (observer tm).outside a (.gc (.abort r)) :=
  rfl

/-- A `expire` is outside the footprint. -/
theorem outside_expire (tm : Hub.Job.Timing) (a : Refine.Actions.State) (r now : Nat) :
    (observer tm).outside a (.gc (.expire r now)) :=
  rfl

/-- A `dispatch` is outside the footprint unless it names this job's action. -/
theorem outside_dispatch (tm : Hub.Job.Timing) (a : Refine.Actions.State) (r i : Nat)
    (other : r ≠ a.run ∨ i ≠ a.index) :
    (observer tm).outside a (.gc (.dispatch r i)) := by
  show Refine.Actions.foreign a _ = true
  simp only [Refine.Actions.foreign, Bool.not_eq_true', Bool.and_eq_false_iff, beq_eq_false_iff_ne]
  exact other

/-- A `providerDelete` is outside the footprint. -/
theorem outside_providerDelete (tm : Hub.Job.Timing) (a : Refine.Actions.State) (p d v : Nat) :
    (observer tm).outside a (.gc (.providerDelete p d v)) :=
  rfl

/-- A `confirm` is outside the footprint unless it names this job's action. -/
theorem outside_confirm (tm : Hub.Job.Timing) (a : Refine.Actions.State) (r i : Nat)
    (other : r ≠ a.run ∨ i ≠ a.index) :
    (observer tm).outside a (.gc (.confirm r i)) := by
  show Refine.Actions.foreign a _ = true
  simp only [Refine.Actions.foreign, Bool.not_eq_true', Bool.and_eq_false_iff, beq_eq_false_iff_ne]
  exact other

/-- A `giveUp` is outside the footprint unless it names this job's action. -/
theorem outside_giveUp (tm : Hub.Job.Timing) (a : Refine.Actions.State) (r i : Nat)
    (other : r ≠ a.run ∨ i ≠ a.index) :
    (observer tm).outside a (.gc (.giveUp r i)) := by
  show Refine.Actions.foreign a _ = true
  simp only [Refine.Actions.foreign, Bool.not_eq_true', Bool.and_eq_false_iff, beq_eq_false_iff_ne]
  exact other

/-- A `finalize` is outside the footprint. -/
theorem outside_finalize (tm : Hub.Job.Timing) (a : Refine.Actions.State) (r : Nat) :
    (observer tm).outside a (.gc (.finalize r)) :=
  rfl

/-- A `repair` is outside the footprint. -/
theorem outside_repair (tm : Hub.Job.Timing) (a : Refine.Actions.State) (p d v : Nat) :
    (observer tm).outside a (.gc (.repair p d v)) :=
  rfl

/-- A `fenceTake` is outside the footprint. -/
theorem outside_fenceTake (tm : Hub.Job.Timing) (a : Refine.Actions.State) (op : Nat) :
    (observer tm).outside a (.gc (.fenceTake op)) :=
  rfl

/-- A `fenceRelease` is outside the footprint. -/
theorem outside_fenceRelease (tm : Hub.Job.Timing) (a : Refine.Actions.State) (op : Nat) :
    (observer tm).outside a (.gc (.fenceRelease op)) :=
  rfl

end Actions

/-! ## A repair plan -/

namespace Repair

/-- How a plan observes: everything. It owns no registry row. -/
def observer : Observer Refine.Repair.machine where
  outside _ _ := True
  after a x := Refine.Repair.apply a (.wire x)
  observes := fun _ _ ok _ => ⟨⟨ok, rfl⟩, rfl⟩
  stable := fun _ _ _ _ => trivial

/-- Every statement is outside a plan's footprint. -/
theorem outside_all (a : Refine.Repair.State) (x : Wire.Event) : observer.outside a x :=
  trivial

/-- Observing a transaction changes neither a plan's phase nor its actions,
nor the epoch it captured: only the mirror columns are read again. -/
theorem rows (xs : List Wire.Event) (a : Refine.Repair.State) :
    (observer.afters xs a).plan.phase = a.plan.phase ∧
      (observer.afters xs a).plan.actions = a.plan.actions ∧
      (observer.afters xs a).plan.captured = a.plan.captured :=
  ⟨observer.keeps (·.plan.phase) (fun _ _ => rfl) xs a,
    observer.keeps (·.plan.actions) (fun _ _ => rfl) xs a,
    observer.keeps (·.plan.captured) (fun _ _ => rfl) xs a⟩

end Repair

/-! ## The deletion operation -/

namespace Purge

/-- Observing a statement never changes the operation's phase: the steps it
mirrors are writes, landings, lapses, deletes, and a retiring finalize. -/
theorem follow_phase (a : Refine.Purge.State) (x : Wire.Event) :
    (Refine.Purge.follow a x).phase = a.loc.phase := by
  unfold Refine.Purge.follow
  split
  · next e seen =>
    cases x with
    | gc g =>
      cases g <;> simp only [Refine.Purge.env] at seen <;>
        first
          | cases seen
          | (split at seen <;> first | (cases seen; rfl) | cases seen)
    | send d p => cases seen; rfl
    | land =>
      cases seen
      simp only [Oci.Purge.apply]
      split <;> rfl
    | lapse => cases seen; rfl
  · rfl

/-- How the operation observes: never a fence statement; a provider delete
always; anything else until the registry is deleted. -/
def observer : Observer Refine.Purge.machine where
  outside a x := Refine.Purge.foreign a x = true
  after a x := Refine.Purge.apply a (.wire x)
  observes := fun _ _ ok out => ⟨⟨ok, out⟩, rfl⟩
  stable := by
    intro a x y out
    have phase : (Refine.Purge.apply a (.wire x)).loc.phase = a.loc.phase := follow_phase a x
    show Refine.Purge.foreign _ y = true
    cases y with
    | gc e => cases e <;> first | exact out | (simp only [Refine.Purge.foreign, phase]; exact out)
    | _ => simp only [Refine.Purge.foreign, phase]; exact out

/-- Observing a transaction does not change the operation's phase. -/
theorem rows (xs : List Wire.Event) (a : Refine.Purge.State) :
    (observer.afters xs a).loc.phase = a.loc.phase :=
  observer.keeps (·.loc.phase) follow_phase xs a

/-- A provider delete is outside the footprint, even of a deleted
registry. -/
theorem outside_providerDelete (a : Refine.Purge.State) (p d v : Nat) :
    observer.outside a (.gc (.providerDelete p d v)) :=
  rfl

/-- Until the registry is deleted, every statement but the two fence
statements is outside the footprint. -/
theorem outside_live (a : Refine.Purge.State) (live : a.loc.phase ≠ .committed) (x : Wire.Event)
    (notTake : ∀ op, x ≠ .gc (.fenceTake op)) (notRelease : ∀ op, x ≠ .gc (.fenceRelease op)) :
    observer.outside a x := by
  have open_ : (a.loc.phase != .committed) = true := by simpa using live
  show Refine.Purge.foreign a x = true
  cases x with
  | gc e =>
    cases e with
    | fenceTake op => exact absurd rfl (notTake op)
    | fenceRelease op => exact absurd rfl (notRelease op)
    | providerDelete p d v => rfl
    | _ => exact open_
  | _ => exact open_

end Purge

/-! ## An inventory build -/

namespace Inventory

/-- How a build observes: everything. It owns no registry row. -/
def observer : Observer Refine.Inventory.machine where
  outside _ _ := True
  after a x := Refine.Inventory.apply a (.wire x)
  observes := fun _ _ ok _ => ⟨ok, rfl⟩
  stable := fun _ _ _ _ => trivial

/-- Every statement is outside a build's footprint. -/
theorem outside_all (a : Refine.Inventory.State) (x : Wire.Event) : observer.outside a x :=
  trivial

/-- Observing a transaction changes neither the placement a build lists nor
the generation it is building: only the epoch column and the listing of
landed objects follow the registry. -/
theorem rows (xs : List Wire.Event) (a : Refine.Inventory.State) :
    (observer.afters xs a).placement = a.placement ∧
      (observer.afters xs a).loc.generation = a.loc.generation :=
  ⟨observer.keeps (·.placement) (fun _ _ => rfl) xs a,
    observer.keeps (·.loc.generation) (fun _ _ => rfl) xs a⟩

end Inventory

end Hub.Oci.Frame
