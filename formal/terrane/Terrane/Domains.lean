import Terrane.Base
import Terrane.Relation

/-!
# Disclosure domains

A store is divided into disclosure domains: `public`, and one `private name`
per name. A domain is a key prefix in the bucket. Every pack and every ref
lives in exactly one domain, and an object is *held* by a domain when one of
that domain's packs lists it. The same object may be held by several domains;
each holds its own copy.

Two rules make a domain a unit of secrecy.

The reference rule. A tree may use objects of its own domain and of `public`
(`mayReference`), and of nothing else. So a public tree is complete within
the public domain, and a private tree never depends on another private
domain. The rule is enforced at one place: a ref is written only when every
object reachable from the new commit is held by the ref's domain or by
`public` (`Step.publish`). Uploading a pack is never checked for references;
a pack whose members point nowhere is unreferenced data that the collector
removes. `Sound` states the rule for a whole store, and it holds in every
reachable state (`reachable_sound`).

The observation rule. Every answer the gateway gives is computed from the
domains the caller may read and from nothing else (`observe`). A domain the
caller may not read is answered exactly like a domain that holds nothing: no
object, no pack, no ref, and no ref can be written there. There is no
"forbidden" answer, so a caller cannot tell a secret from an absence. A
writer that asks whether an object exists is told about the one domain it
asked about; identical content held elsewhere is reported absent and the
writer uploads it again. Deduplication never crosses a domain boundary the
caller cannot already read through.

Folding private work into a more public domain is a copy followed by a ref
write (`Store.fold`): the objects reachable from the folded commit that the
target cannot already see are written to the target as a new pack, and then
the target's ref is set. Nothing else moves.

An implementer must: keep one key prefix per domain; answer `has`, pack
index, presign, ref reads, and ref listings from the named domain's prefix
alone, after replacing every domain the caller cannot read by the empty
domain; walk the new commit before every ref write and refuse it unless each
object is held by the ref's domain or by `public` (and `public` counts only
when the caller may read it); copy before folding.

The object graph is a parameter, `children`: the identifiers an object's
bytes name. It is a function of the identifier because the identifier is the
hash of the bytes. The graph has no cycles; `rank` in the theorems below is
any witness of that (the height of an object will do), and `fuel` is the
bound a walk is given.

Theorems:

* `visible_iff`: an object is visible from a domain exactly when a domain it
  may reference holds it.
* `resolves_sound`, `resolves_complete`: the ref-write check passes exactly
  when every reachable object is held.
* `reachable_sound`: the reference rule holds in every reachable state.
* `public_closed`: every object of a public tree is held by `public`.
* `private_closed`: every object of a private tree is held by its own domain
  or by `public`.
* `fold_reachable`, `fold_sound`: a planned fold is a pack upload and a ref
  write, and the rule holds afterwards.
* `fold_holds`, `fold_other`: a fold adds exactly the planned members to the
  target and changes no other domain.
* `fold_members_plan`, `fold_members_exact`: the computed copy set is a valid
  plan and is exactly the reachable objects the target cannot already see.
* `foldFrom_reachable`: the fold an implementation performs is such a
  planned fold.
* `observe_agree`: stores that agree on the readable domains give the same
  answer to every query, including which ref writes are refused.
* `observe_unreadable`: a query about an unreadable domain is answered as if
  the store were empty.
* `observe_hidden`: whatever an unreadable domain holds changes no answer.
* `has_own_domain`: `has` reports what the named domain holds and nothing
  about any other domain.
* `publish_resolved`, `publish_step`: a ref write the gateway accepts names
  only objects held by the ref's domain or `public`, and is a step of the
  model.
* `publish_unreadable`: no ref write to an unreadable domain is accepted.
-/

namespace Terrane.Domains

/-- A disclosure domain. -/
inductive Domain where
  /-- The domain every caller of the store may be given. -/
  | «public»
  /-- A private domain, identified by its name. Two private domains with
  different names share nothing. -/
  | «private» (name : Bytes)
  deriving DecidableEq, Repr

/-- Whether a tree in domain `source` may use an object held by domain
`target`: its own domain and `public`, nothing else. -/
def mayReference (source target : Domain) : Bool :=
  decide (target = .public) || decide (target = source)

/-- `Reach children x y`: object `y` is `x` or is named, directly or through
other objects, by `x`. -/
inductive Reach (children : Digest → List Digest) : Digest → Digest → Prop where
  /-- An object reaches itself. -/
  | self (x : Digest) : Reach children x x
  /-- An object reaches whatever one of its children reaches. -/
  | step {x y z : Digest} : y ∈ children x → Reach children y z → Reach children x z

/-- What one domain holds. -/
structure Shelf where
  /-- The domain's packs: pack identifier and the objects its index lists. -/
  packs : List (Digest × List Digest)
  /-- The domain's refs: name and commit. Each name appears at most once. -/
  refs : List (Path × Digest)

/-- A domain that holds nothing. -/
def Shelf.empty : Shelf := ⟨[], []⟩

/-- Whether some pack of the domain lists the object. -/
def Shelf.holds (shelf : Shelf) (x : Digest) : Bool :=
  shelf.packs.any fun pack => pack.2.contains x

/-- The index of a pack of the domain, or `none` when the domain has no such
pack. -/
def Shelf.index (shelf : Shelf) (pack : Digest) : Option (List Digest) :=
  shelf.packs.lookup pack

/-- The commit a ref of the domain names, or `none`. -/
def Shelf.ref (shelf : Shelf) (name : Path) : Option Digest :=
  shelf.refs.lookup name

/-- A store: what each domain holds. -/
abbrev Store := Domain → Shelf

/-- The store that holds nothing. -/
def Store.empty : Store := fun _ => Shelf.empty

/-- Whether a tree in domain `d` can use the object: `d` or `public` holds
it. -/
def Store.visible (s : Store) (d : Domain) (x : Digest) : Bool :=
  (s d).holds x || (s .public).holds x

/-- The store with one domain's contents replaced. -/
def Store.update (s : Store) (d : Domain) (shelf : Shelf) : Store :=
  fun e => if e = d then shelf else s e

/-- The store after a pack is uploaded to a domain. A second upload of a pack
changes nothing in a real store, because the pack's identifier is the hash of
its bytes and so fixes its members; the model does not relate identifiers to
members and simply records the row. -/
def Store.addPack (s : Store) (d : Domain) (pack : Digest) (members : List Digest) : Store :=
  s.update d { s d with packs := (pack, members) :: (s d).packs }

/-- The store after the collector deletes a pack from a domain. -/
def Store.removePack (s : Store) (d : Domain) (pack : Digest) : Store :=
  s.update d { s d with packs := (s d).packs.filter fun row => row.1 != pack }

/-- The store after a ref of a domain is set to a commit. -/
def Store.setRef (s : Store) (d : Domain) (name : Path) (commit : Digest) : Store :=
  s.update d { s d with refs := (name, commit) :: (s d).refs.filter fun row => row.1 != name }

/-- The store after a ref of a domain is deleted. -/
def Store.deleteRef (s : Store) (d : Domain) (name : Path) : Store :=
  s.update d { s d with refs := (s d).refs.filter fun row => row.1 != name }

/-- The reference rule for a whole store: every object reachable from a ref
is held by the ref's domain or by `public`. -/
def Sound (children : Digest → List Digest) (s : Store) : Prop :=
  ∀ d row, row ∈ (s d).refs → ∀ x, Reach children row.2 x → s.visible d x = true

/-- One change to a store. -/
inductive Step (children : Digest → List Digest) : Store → Store → Prop where
  /-- A pack is uploaded. Nothing about its references is checked. -/
  | upload (s : Store) (d : Domain) (pack : Digest) (members : List Digest) :
    Step children s (s.addPack d pack members)
  /-- A ref is written. Every object reachable from the commit is held by the
  ref's domain or by `public`. -/
  | publish (s : Store) (d : Domain) (name : Path) (commit : Digest) :
    (∀ x, Reach children commit x → s.visible d x = true) →
    Step children s (s.setRef d name commit)
  /-- A ref is deleted. -/
  | deleteRef (s : Store) (d : Domain) (name : Path) : Step children s (s.deleteRef d name)
  /-- The collector deletes a pack. No member of the pack is reachable from a
  ref of any domain that may reference the pack's domain. -/
  | collect (s : Store) (d : Domain) (pack : Digest) :
    (∀ row, row ∈ (s d).packs → row.1 = pack → ∀ x, x ∈ row.2 →
      ∀ e ref, mayReference e d = true → ref ∈ (s e).refs → ¬ Reach children ref.2 x) →
    Step children s (s.removePack d pack)

/-! ## The ref-write check -/

/-- Whether every object reachable from `x` satisfies `held`, walking at most
`fuel` levels. A walk that runs out of fuel answers `false`. -/
def resolves (children : Digest → List Digest) (held : Digest → Bool) : Nat → Digest → Bool
  | 0, _ => false
  | fuel + 1, x => held x && (children x).all (resolves children held fuel)

/-- The objects reachable from `x`, walking at most `fuel` levels. An object
reached along two paths is listed twice. -/
def closure (children : Digest → List Digest) : Nat → Digest → List Digest
  | 0, _ => []
  | fuel + 1, x => x :: (children x).flatMap (closure children fuel)

variable {children : Digest → List Digest}

/-- When the check passes, every reachable object is held. -/
theorem resolves_sound {held : Digest → Bool} {fuel : Nat} {x y : Digest}
    (passed : resolves children held fuel x = true) (reach : Reach children x y) :
    held y = true := by
  induction reach generalizing fuel with
  | self x =>
    cases fuel with
    | zero => simp [resolves] at passed
    | succ fuel => simp only [resolves, Bool.and_eq_true] at passed; exact passed.1
  | step child _ ih =>
    cases fuel with
    | zero => simp [resolves] at passed
    | succ fuel =>
      simp only [resolves, Bool.and_eq_true, List.all_eq_true] at passed
      exact ih (passed.2 _ child)

/-- When every reachable object is held and the walk has enough fuel, the
check passes. `rank` witnesses that the object graph has no cycle. -/
theorem resolves_complete {held : Digest → Bool} (rank : Digest → Nat)
    (acyclic : ∀ x y, y ∈ children x → rank y < rank x) {fuel : Nat} {x : Digest}
    (enough : rank x < fuel) (all : ∀ y, Reach children x y → held y = true) :
    resolves children held fuel x = true := by
  induction fuel generalizing x with
  | zero => omega
  | succ fuel ih =>
    simp only [resolves, Bool.and_eq_true, List.all_eq_true]
    refine ⟨all x (.self x), fun y child => ih ?_ fun z reach => all z (.step child reach)⟩
    have := acyclic x y child
    omega

/-- The walk lists only reachable objects. -/
theorem closure_sound {fuel : Nat} {x y : Digest} (listed : y ∈ closure children fuel x) :
    Reach children x y := by
  induction fuel generalizing x with
  | zero => simp [closure] at listed
  | succ fuel ih =>
    simp only [closure, List.mem_cons, List.mem_flatMap] at listed
    rcases listed with rfl | ⟨child, isChild, inChild⟩
    · exact .self _
    · exact .step isChild (ih inChild)

/-- With enough fuel the walk lists every reachable object. -/
theorem closure_complete (rank : Digest → Nat)
    (acyclic : ∀ x y, y ∈ children x → rank y < rank x) {fuel : Nat} {x y : Digest}
    (enough : rank x < fuel) (reach : Reach children x y) : y ∈ closure children fuel x := by
  induction reach generalizing fuel with
  | self x =>
    cases fuel with
    | zero => omega
    | succ fuel => simp [closure]
  | @step x child z isChild _ ih =>
    cases fuel with
    | zero => omega
    | succ fuel =>
      simp only [closure, List.mem_cons, List.mem_flatMap]
      have := acyclic x child isChild
      exact .inr ⟨child, isChild, ih (by omega)⟩

/-! ## The reference rule is an invariant -/

/-- An object is visible from a domain exactly when a domain it may reference
holds it. -/
theorem visible_iff (s : Store) (d : Domain) (x : Digest) :
    s.visible d x = true ↔ ∃ e, mayReference d e = true ∧ (s e).holds x = true := by
  simp only [Store.visible, mayReference, Bool.or_eq_true, decide_eq_true_eq]
  constructor
  · rintro (own | pub)
    · exact ⟨d, .inr rfl, own⟩
    · exact ⟨.public, .inl rfl, pub⟩
  · rintro ⟨e, rfl | rfl, held⟩
    · exact .inr held
    · exact .inl held

/-- An object is held exactly when some pack lists it. -/
theorem Shelf.holds_iff (shelf : Shelf) (x : Digest) :
    shelf.holds x = true ↔ ∃ row, row ∈ shelf.packs ∧ x ∈ row.2 := by
  simp [Shelf.holds, List.any_eq_true]

/-- A store that keeps every ref and loses no object keeps the rule. -/
theorem Sound.mono {s t : Store} (refs : ∀ d, (t d).refs = (s d).refs)
    (grows : ∀ d x, (s d).holds x = true → (t d).holds x = true) (sound : Sound children s) :
    Sound children t := by
  intro d row isRef x reach
  rw [refs d] at isRef
  have seen := sound d row isRef x reach
  simp only [Store.visible, Bool.or_eq_true] at seen ⊢
  exact seen.imp (grows d x) (grows .public x)

/-- What a domain holds after a pack is uploaded somewhere. -/
theorem addPack_holds (s : Store) (d e : Domain) (pack : Digest) (members : List Digest)
    (x : Digest) :
    ((s.addPack d pack members) e).holds x =
      ((s e).holds x || (decide (e = d) && members.contains x)) := by
  by_cases same : e = d
  · subst same
    simp [Store.addPack, Store.update, Shelf.holds, Bool.or_comm]
  · simp [Store.addPack, Store.update, same]

/-- Uploading a pack changes no ref. -/
theorem addPack_refs (s : Store) (d e : Domain) (pack : Digest) (members : List Digest) :
    ((s.addPack d pack members) e).refs = (s e).refs := by
  by_cases same : e = d
  · subst same; simp [Store.addPack, Store.update]
  · simp [Store.addPack, Store.update, same]

/-- Uploading a pack keeps the rule. -/
theorem Sound.addPack (s : Store) (d : Domain) (pack : Digest) (members : List Digest)
    (sound : Sound children s) : Sound children (s.addPack d pack members) :=
  sound.mono (fun e => addPack_refs s d e pack members) fun e x held => by
    simp [addPack_holds, held]

/-- Writing a ref changes what no domain holds. -/
theorem setRef_holds (s : Store) (d e : Domain) (name : Path) (commit x : Digest) :
    ((s.setRef d name commit) e).holds x = (s e).holds x := by
  by_cases same : e = d <;> simp [Store.setRef, Store.update, same, Shelf.holds]

/-- Writing a ref whose commit resolves keeps the rule. -/
theorem Sound.setRef (s : Store) (d : Domain) (name : Path) (commit : Digest)
    (resolved : ∀ x, Reach children commit x → s.visible d x = true)
    (sound : Sound children s) : Sound children (s.setRef d name commit) := by
  have same : ∀ e x, (s.setRef d name commit).visible e x = s.visible e x := by
    intro e x
    by_cases he : e = d <;> by_cases hp : Domain.public = d <;>
      simp [Store.visible, Store.setRef, Store.update, he, hp, Shelf.holds]
  intro e row isRef x reach
  rw [same]
  by_cases he : e = d
  · subst he
    simp only [Store.setRef, Store.update, ite_true, List.mem_cons, List.mem_filter] at isRef
    rcases isRef with rfl | ⟨old, _⟩
    · exact resolved x reach
    · exact sound e row old x reach
  · simp only [Store.setRef, Store.update, he, ite_false] at isRef
    exact sound e row isRef x reach

/-- Deleting a ref keeps the rule. -/
theorem Sound.deleteRef (s : Store) (d : Domain) (name : Path) (sound : Sound children s) :
    Sound children (s.deleteRef d name) := by
  have same : ∀ e x, (s.deleteRef d name).visible e x = s.visible e x := by
    intro e x
    by_cases he : e = d <;> by_cases hp : Domain.public = d <;>
      simp [Store.visible, Store.deleteRef, Store.update, he, hp, Shelf.holds]
  intro e row isRef x reach
  rw [same]
  by_cases he : e = d
  · subst he
    simp only [Store.deleteRef, Store.update, ite_true, List.mem_filter] at isRef
    exact sound e row isRef.1 x reach
  · simp only [Store.deleteRef, Store.update, he, ite_false] at isRef
    exact sound e row isRef x reach

/-- Deleting a pack none of whose members is reachable keeps the rule. -/
theorem Sound.removePack (s : Store) (d : Domain) (pack : Digest)
    (dead : ∀ row, row ∈ (s d).packs → row.1 = pack → ∀ x, x ∈ row.2 →
      ∀ e ref, mayReference e d = true → ref ∈ (s e).refs → ¬ Reach children ref.2 x)
    (sound : Sound children s) : Sound children (s.removePack d pack) := by
  have refs : ∀ e, ((s.removePack d pack) e).refs = (s e).refs := by
    intro e
    by_cases he : e = d
    · subst he; simp [Store.removePack, Store.update]
    · simp [Store.removePack, Store.update, he]
  -- A held object that the removed pack does not list is still held; one it
  -- does list is, by `dead`, not the object in question.
  have keeps : ∀ e ref, ref ∈ (s e).refs → ∀ x, Reach children ref.2 x →
      ∀ f, mayReference e f = true → (s f).holds x = true →
        ((s.removePack d pack) f).holds x = true := by
    intro e ref isRef x reach f may held
    by_cases hf : f = d
    · subst hf
      obtain ⟨row, inPacks, listed⟩ := (Shelf.holds_iff _ _).mp held
      refine (Shelf.holds_iff _ _).mpr ⟨row, ?_, listed⟩
      simp only [Store.removePack, Store.update, ite_true, List.mem_filter, bne_iff_ne]
      exact ⟨inPacks, fun isPack => dead row inPacks isPack x listed e ref may isRef reach⟩
    · simpa [Store.removePack, Store.update, hf] using held
  intro e ref isRef x reach
  rw [refs e] at isRef
  obtain ⟨f, may, held⟩ := (visible_iff s e x).mp (sound e ref isRef x reach)
  exact (visible_iff _ e x).mpr ⟨f, may, keeps e ref isRef x reach f may held⟩

/-- Every step keeps the reference rule. -/
theorem Step.sound {s t : Store} (step : Step children s t) (sound : Sound children s) :
    Sound children t := by
  cases step with
  | upload d pack members => exact sound.addPack s d pack members
  | publish d name commit resolved => exact sound.setRef s d name commit resolved
  | deleteRef d name => exact sound.deleteRef s d name
  | collect d pack dead => exact sound.removePack s d pack dead

/-- The reference rule holds in every state reachable from one where it
holds, in particular from the empty store. -/
theorem reachable_sound {s t : Store} (reach : Star (Step children) s t)
    (sound : Sound children s) : Sound children t :=
  Star.invariant (fun _ _ inv step => step.sound inv) reach sound

/-- The empty store satisfies the reference rule. -/
theorem empty_sound : Sound children Store.empty := by
  intro d row isRef
  simp [Store.empty, Shelf.empty] at isRef

/-- A public tree never depends on a private domain: every object reachable
from a public ref is held by `public` itself. -/
theorem public_closed {s : Store} (sound : Sound children s) {row : Path × Digest}
    (isRef : row ∈ (s .public).refs) {x : Digest} (reach : Reach children row.2 x) :
    (s .public).holds x = true := by
  simpa [Store.visible] using sound .public row isRef x reach

/-- A private tree depends on its own domain and on `public` only: no other
private domain is needed to read it. -/
theorem private_closed {s : Store} (sound : Sound children s) {d : Domain}
    {row : Path × Digest} (isRef : row ∈ (s d).refs) {x : Digest}
    (reach : Reach children row.2 x) :
    (s d).holds x = true ∨ (s .public).holds x = true := by
  simpa [Store.visible] using sound d row isRef x reach

/-! ## Folding into another domain -/

/-- The store after a fold into `target`: when `members` is non-empty, the
copied objects arrive as one new pack and then the target's ref is set to the
folded commit; when `members` is empty (the target already sees every reachable
object), no empty pack is uploaded and only the target's ref is updated. -/
def Store.fold (s : Store) (target : Domain) (name : Path) (commit pack : Digest)
    (members : List Digest) : Store :=
  if members.isEmpty then s.setRef target name commit
  else (s.addPack target pack members).setRef target name commit

/-- A valid choice of objects to copy when folding `commit` from `source`
into `target`: only objects of the folded commit that `source` can supply are
copied, and every object of the folded commit that `target` cannot already
see is among them. -/
def FoldPlan (children : Digest → List Digest) (s : Store) (source target : Domain)
    (commit : Digest) (members : List Digest) : Prop :=
  (∀ x, x ∈ members → Reach children commit x ∧ s.visible source x = true) ∧
    ∀ x, Reach children commit x → x ∈ members ∨ s.visible target x = true

/-- The objects a fold copies: those reachable from the folded commit that
the target cannot already see, each once, in the order a depth-first walk
first meets them. -/
def foldMembers (children : Digest → List Digest) (fuel : Nat) (s : Store) (target : Domain)
    (commit : Digest) : List Digest :=
  ((closure children fuel commit).filter fun x => !s.visible target x).eraseDups

/-- After a planned fold every object of the folded commit is visible from
the target. -/
theorem FoldPlan.resolved {s : Store} {source target : Domain} {commit pack : Digest}
    {members : List Digest} (plan : FoldPlan children s source target commit members)
    (x : Digest) (reach : Reach children commit x) :
    (s.addPack target pack members).visible target x = true := by
  simp only [Store.visible, addPack_holds, Bool.or_eq_true, Bool.and_eq_true,
    List.contains_iff_mem, decide_eq_true_eq]
  rcases plan.2 x reach with copied | seen
  · exact .inl (.inr ⟨trivial, copied⟩)
  · simp only [Store.visible, Bool.or_eq_true] at seen
    exact seen.imp .inl .inl

/-- A planned fold is one step (`publish`) when `members = []` (no empty pack
is ever emitted) or two steps (`upload`, then `publish`) when `members ≠ []`. -/
theorem fold_reachable {s : Store} {source target : Domain} {commit : Digest}
    {members : List Digest} (plan : FoldPlan children s source target commit members)
    (name : Path) (pack : Digest) :
    Star (Step children) s (s.fold target name commit pack members) := by
  unfold Store.fold
  cases members with
  | nil =>
    simp only [List.isEmpty_nil, ↓reduceIte]
    exact .tail (.refl s) (.publish s target name commit fun x reach =>
      (plan.2 x reach).resolve_left (by simp))
  | cons m ms =>
    simp only [List.isEmpty_cons, Bool.false_eq_true, ↓reduceIte]
    exact .tail (.tail (.refl s) (.upload s target pack (m :: ms)))
      (.publish _ target name commit (plan.resolved (pack := pack)))

/-- The reference rule holds after a planned fold. -/
theorem fold_sound {s : Store} {source target : Domain} {commit : Digest}
    {members : List Digest} (plan : FoldPlan children s source target commit members)
    (name : Path) (pack : Digest) (sound : Sound children s) :
    Sound children (s.fold target name commit pack members) :=
  reachable_sound (fold_reachable plan name pack) sound

/-- A fold adds exactly the copied objects to what the target holds. -/
theorem fold_holds (s : Store) (target : Domain) (name : Path) (commit pack : Digest)
    (members : List Digest) (x : Digest) :
    ((s.fold target name commit pack members) target).holds x =
      ((s target).holds x || members.contains x) := by
  cases members <;>
    simp [Store.fold, Store.setRef, Store.update, Store.addPack, Shelf.holds, Bool.or_comm]

/-- A fold changes nothing in any domain but the target. The source keeps its
objects and its refs. -/
theorem fold_other (s : Store) {target d : Domain} (name : Path) (commit pack : Digest)
    (members : List Digest) (other : d ≠ target) :
    (s.fold target name commit pack members) d = s d := by
  cases members <;>
    simp [Store.fold, Store.setRef, Store.update, Store.addPack, other]

/-- The computed copy set is exactly the objects of the folded commit that
the target cannot already see. -/
theorem fold_members_exact (rank : Digest → Nat)
    (acyclic : ∀ x y, y ∈ children x → rank y < rank x) {fuel : Nat} (s : Store)
    (target : Domain) {commit : Digest} (enough : rank commit < fuel) (x : Digest) :
    x ∈ foldMembers children fuel s target commit ↔
      Reach children commit x ∧ s.visible target x = false := by
  simp only [foldMembers, List.mem_eraseDups, List.mem_filter, Bool.not_eq_true']
  exact and_congr_left fun _ =>
    ⟨closure_sound, closure_complete rank acyclic enough⟩

/-- The computed copy set is a valid plan whenever the source can supply the
folded commit. -/
theorem fold_members_plan (rank : Digest → Nat)
    (acyclic : ∀ x y, y ∈ children x → rank y < rank x) {fuel : Nat} (s : Store)
    (source target : Domain) {commit : Digest} (enough : rank commit < fuel)
    (supplied : ∀ x, Reach children commit x → s.visible source x = true) :
    FoldPlan children s source target commit (foldMembers children fuel s target commit) := by
  refine ⟨fun x copied => ?_, fun x reach => ?_⟩
  · have reach := ((fold_members_exact rank acyclic s target enough x).mp copied).1
    exact ⟨reach, supplied x reach⟩
  · cases seen : s.visible target x with
    | true => exact .inr rfl
    | false => exact .inl ((fold_members_exact rank acyclic s target enough x).mpr ⟨reach, seen⟩)

/-- The fold an implementation performs: check that the source can supply
every object of the folded commit, copy what the target cannot already see,
and set the target's ref. `none` when the source cannot supply the commit. -/
def Store.foldFrom (children : Digest → List Digest) (fuel : Nat) (s : Store)
    (source target : Domain) (name : Path) (commit pack : Digest) : Option Store :=
  if resolves children (s.visible source) fuel commit then
    some (s.fold target name commit pack (foldMembers children fuel s target commit))
  else none

/-- A fold that succeeds is a pack upload and an accepted ref write, so the
reference rule survives it. -/
theorem foldFrom_reachable (rank : Digest → Nat)
    (acyclic : ∀ x y, y ∈ children x → rank y < rank x) {fuel : Nat} {s t : Store}
    {source target : Domain} {name : Path} {commit pack : Digest} (enough : rank commit < fuel)
    (folded : s.foldFrom children fuel source target name commit pack = some t) :
    Star (Step children) s t := by
  unfold Store.foldFrom at folded
  split at folded
  · next supplied =>
    cases folded
    exact fold_reachable
      (fold_members_plan rank acyclic s source target enough fun _ reach =>
        resolves_sound supplied reach) name pack
  · cases folded

/-- `foldFrom` never emits an empty pack (`members = []`): every new pack
added to `target` holds at least one object. -/
theorem foldFrom_no_empty_pack {s t : Store} {source target : Domain}
    {name : Path} {commit pack : Digest} {fuel : Nat}
    (folded : s.foldFrom children fuel source target name commit pack = some t)
    (noEmptyBefore : ∀ d p ms, (p, ms) ∈ (s d).packs → ms ≠ []) :
    ∀ d p ms, (p, ms) ∈ (t d).packs → ms ≠ [] := by
  unfold Store.foldFrom at folded
  split at folded
  · cases folded
    intro d p ms hMem
    unfold Store.fold at hMem
    cases hM : foldMembers children fuel s target commit with
    | nil =>
      simp only [hM, List.isEmpty_nil, ↓reduceIte, Store.setRef, Store.update] at hMem
      split at hMem
      · exact noEmptyBefore target p ms hMem
      · exact noEmptyBefore d p ms hMem
    | cons m rest =>
      simp only [hM, List.isEmpty_cons, Bool.false_eq_true, ↓reduceIte, Store.setRef,
        Store.addPack, Store.update] at hMem
      split at hMem
      · rcases List.mem_cons.mp hMem with hNew | hOld
        · cases hNew; simp
        · exact noEmptyBefore target p ms hOld
      · exact noEmptyBefore d p ms hMem
  · cases folded

/-! ## What a caller observes -/

/-- A question a caller asks the gateway about one domain. -/
inductive Query where
  /-- Which of these objects does the domain hold? -/
  | has (domain : Domain) (ids : List Digest)
  /-- The index of a pack of the domain. -/
  | index (domain : Domain) (pack : Digest)
  /-- A short-lived URL for reading a pack of the domain from the bucket. -/
  | presign (domain : Domain) (pack : Digest)
  /-- The commit a ref of the domain names. -/
  | ref (domain : Domain) (name : Path)
  /-- The refs of the domain whose names start with a prefix. -/
  | refs (domain : Domain) (pre : Path)
  /-- Would a ref of the domain be allowed to name this commit? This is the
  outcome of the reference check of a ref write. -/
  | publish (domain : Domain) (commit : Digest)

/-- The domain a query is about. -/
def Query.domain : Query → Domain
  | .has d _ | .index d _ | .presign d _ | .ref d _ | .refs d _ | .publish d _ => d

/-- The gateway's answer to a query. Absence is an ordinary answer; there is
no separate answer for a domain the caller may not read. -/
inductive Answer where
  /-- One bit per object asked about, in order. -/
  | bits (present : List Bool)
  /-- The objects a pack lists, or `none` when there is no such pack. -/
  | members (ids : Option (List Digest))
  /-- The bucket key a presigned URL addresses, or `none` when there is no
  such pack. -/
  | url (key : Option (Domain × Digest))
  /-- The commit a ref names, or `none` when there is no such ref. -/
  | commit (id : Option Digest)
  /-- The matching refs. -/
  | names (refs : List (Path × Digest))
  /-- Whether the ref write passes the reference check. -/
  | accepted (ok : Bool)
  deriving DecidableEq, Repr

/-- The answer to a query computed from a store, with no regard to who asks. -/
def answer (children : Digest → List Digest) (fuel : Nat) (s : Store) : Query → Answer
  | .has d ids => .bits (ids.map (s d).holds)
  | .index d pack => .members ((s d).index pack)
  | .presign d pack => .url (((s d).index pack).map fun _ => (d, pack))
  | .ref d name => .commit ((s d).ref name)
  | .refs d pre => .names ((s d).refs.filter fun row => pre.isPrefixOf row.1)
  | .publish d commit => .accepted (resolves children (s.visible d) fuel commit)

/-- The store as a caller may see it: every domain outside `readable` is
replaced by the empty domain. -/
def Store.masked (s : Store) (readable : List Domain) : Store :=
  fun d => if d ∈ readable then s d else Shelf.empty

/-- What a caller who may read the domains in `readable` is told. A query
about a readable domain is answered from the readable part of the store; a
query about any other domain is answered from the empty store. -/
def observe (children : Digest → List Digest) (fuel : Nat) (readable : List Domain) (s : Store)
    (query : Query) : Answer :=
  answer children fuel (if query.domain ∈ readable then s.masked readable else Store.empty) query

/-- Non-interference. Two stores that agree on every domain the caller may
read give the same answer to every query: the same bits, the same indexes,
the same URLs, the same refs, and the same accepted and refused ref writes.
Nothing outside the readable domains can be learned from any answer. -/
theorem observe_agree (fuel : Nat) {readable : List Domain} {s t : Store}
    (agree : ∀ d, d ∈ readable → s d = t d) (query : Query) :
    observe children fuel readable s query = observe children fuel readable t query := by
  have same : s.masked readable = t.masked readable := by
    funext d
    by_cases known : d ∈ readable <;> simp [Store.masked, known, agree]
  simp [observe, same]

/-- A query about a domain the caller may not read is answered as if the
store were empty: no object, no pack, no ref, and every ref write refused.
Forbidden and absent are the same answer. -/
theorem observe_unreadable (fuel : Nat) {readable : List Domain} (s : Store) {query : Query}
    (hidden : query.domain ∉ readable) :
    observe children fuel readable s query = answer children fuel Store.empty query := by
  simp [observe, hidden]

/-- Whatever a domain the caller may not read holds, no answer changes. In
particular an object the caller's domains lack is reported absent however
many unreadable domains hold identical content. -/
theorem observe_hidden (fuel : Nat) {readable : List Domain} (s : Store) {d : Domain}
    (hidden : d ∉ readable) (shelf : Shelf) (query : Query) :
    observe children fuel readable (s.update d shelf) query =
      observe children fuel readable s query := by
  refine observe_agree fuel (fun e known => ?_) query
  have other : e ≠ d := fun same => hidden (same ▸ known)
  simp [Store.update, other]

/-- `has` reports what the named domain holds, object by object, and nothing
about any other domain: not even `public` is consulted. -/
theorem has_own_domain (fuel : Nat) {readable : List Domain} (s : Store) {d : Domain}
    (known : d ∈ readable) (ids : List Digest) :
    observe children fuel readable s (.has d ids) = .bits (ids.map (s d).holds) := by
  simp [observe, answer, Query.domain, Store.masked, known]

/-- A ref write the gateway accepts names a commit all of whose objects are
held by the ref's domain or by `public`. The check counts `public` only when
the caller may read it, which is why it reveals nothing about unreadable
domains. -/
theorem publish_resolved (fuel : Nat) {readable : List Domain} (s : Store) {d : Domain}
    {commit : Digest}
    (accepted : observe children fuel readable s (.publish d commit) = .accepted true)
    {x : Digest} (reach : Reach children commit x) : s.visible d x = true := by
  have masked : (s.masked readable).visible d x = true := by
    by_cases known : d ∈ readable
    · simp only [observe, answer, Query.domain, known, ite_true, Answer.accepted.injEq] at accepted
      exact resolves_sound accepted reach
    · simp only [observe, answer, Query.domain, known, ite_false, Answer.accepted.injEq] at accepted
      have := resolves_sound accepted reach
      simp [Store.visible, Store.empty, Shelf.empty, Shelf.holds] at this
  simp only [Store.visible, Store.masked, Bool.or_eq_true] at masked ⊢
  refine masked.imp (fun held => ?_) fun held => ?_
  · by_cases known : d ∈ readable
    · simpa [known] using held
    · simp [known, Shelf.empty, Shelf.holds] at held
  · by_cases known : Domain.public ∈ readable
    · simpa [known] using held
    · simp [known, Shelf.empty, Shelf.holds] at held

/-- A ref write the gateway accepts is a step of the model, so the gateway's
check enforces the reference rule. -/
theorem publish_step (fuel : Nat) {readable : List Domain} (s : Store) {d : Domain}
    {commit : Digest} (name : Path)
    (accepted : observe children fuel readable s (.publish d commit) = .accepted true) :
    Step children s (s.setRef d name commit) :=
  .publish s d name commit fun _ reach => publish_resolved fuel s accepted reach

/-- A ref write to a domain the caller may not read is never accepted. -/
theorem publish_unreadable (fuel : Nat) {readable : List Domain} (s : Store) {d : Domain}
    (hidden : d ∉ readable) (commit : Digest) :
    observe children fuel readable s (.publish d commit) = .accepted false := by
  cases fuel <;> simp [observe, answer, Query.domain, hidden, resolves, Store.visible,
    Store.empty, Shelf.empty, Shelf.holds]

end Terrane.Domains
