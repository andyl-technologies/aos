import Terrane.Base
import Terrane.Relation

/-!
# Disclosure domains

A store is divided into disclosure domains: `public`, and one `private name`
per name. A domain is a key prefix in the bucket. Every pack, L1 catalog
manifest, and L0 WAL segment lives in exactly one domain, and an object is
*held* by a domain when one of that domain's packs lists it. The same object
may be held by several domains; each holds its own copy.

Two rules make a domain a unit of secrecy.

The reference rule. A catalog entry may reference objects of its own domain
and of `public` (`mayReference`), and of nothing else. So a public catalog
tree is complete within the public domain, and a private catalog entry never
depends on another private domain. The rule is enforced at one place: a WAL
root is appended only when every object reachable from its target is held by
the domain or by `public` (`Step.appendWal`). Uploading a pack is never
checked for references; a pack whose members point nowhere is unreferenced
data that the collector removes. `Sound` states the rule for a whole store,
and it holds in every reachable state (`reachable_sound`).

The observation rule. Every answer the gateway gives is computed from the
domains the caller may read and from nothing else (`observe`). A domain the
caller may not read is answered exactly like a domain that holds nothing: no
object, no pack, no catalog entry, and no WAL root can be appended there.
There is no "forbidden" answer, so a caller cannot tell a secret from an
absence. A writer that asks whether an object exists is told about the one
domain it asked about; identical content held elsewhere is reported absent and
the writer uploads it again. Deduplication never crosses a domain boundary the
caller cannot already read through.

Promoting/folding private work into a more public domain is a copy followed by
a WAL append (`Store.fold`): the objects reachable from the promoted target
that the target domain cannot already see are written to the target domain as
a new pack, and then the target domain appends a WAL root. Nothing else moves.

The object graph is a parameter, `children`: the identifiers an object's
bytes name. It is a function of the identifier because the identifier is the
hash of the bytes. The graph has no cycles; `rank` in the theorems below is
any witness of that (the height of an object will do), and `fuel` is the
bound a walk is given.

Theorems:

* `visible_iff`: an object is visible from a domain exactly when a domain it
  may reference holds it.
* `resolves_sound`, `resolves_complete`: the closure check passes exactly
  when every reachable object is held.
* `reachable_sound`: the reference rule holds in every reachable state.
* `public_closed`: every object of a public catalog root is held by `public`.
* `private_closed`: every object of a private catalog root is held by its own
  domain or by `public`.
* `fold_reachable`, `fold_sound`: a planned fold is a pack upload (when
  non-empty) and a WAL append, and the rule holds afterwards.
* `fold_holds`, `fold_other`: a fold adds exactly the planned members to the
  target and changes no other domain.
* `fold_members_plan`, `fold_members_exact`: the computed copy set is a valid
  plan and is exactly the reachable objects the target cannot already see.
* `foldFrom_reachable`, `foldFrom_no_empty_pack`: the fold an implementation
  performs is such a planned fold and never emits an empty pack.
* `observe_agree`: stores that agree on the readable domains give the same
  answer to every query, including which WAL publishes are refused.
* `observe_unreadable`: a query about an unreadable domain is answered as if
  the store were empty.
* `observe_hidden`: whatever an unreadable domain holds changes no answer.
* `has_own_domain`: `has` reports what the named domain holds and nothing
  about any other domain.
* `publish_resolved`, `publish_step`: a WAL append the gateway accepts names
  only objects held by the target domain or `public`, and is a step of the
  model.
* `publish_unreadable`: no WAL append to an unreadable domain is accepted.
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

/-- Whether a byte is permitted inside a private disclosure domain name
(`a-z`, `0-9`, `.`, `-`). -/
def domainByteOk (b : UInt8) : Bool :=
  (0x61 ≤ b && b ≤ 0x7A) || (0x30 ≤ b && b ≤ 0x39) || b == 0x2E || b == 0x2D

/-- Canonical disclosure-domain validity shared across the entire specification:
`.public` is valid; `.private name` must be `1..63` bytes of `[a-z0-9.-]`,
distinct from `"public"`, and satisfy `validUtf8Name` (excluding empty, `.`,
`..`, `/`, and NUL). -/
def Domain.valid : Domain → Bool
  | .public => true
  | .private name =>
    decide (1 ≤ name.length) &&
      decide (name.length ≤ 63) &&
      name != [0x70, 0x75, 0x62, 0x6C, 0x69, 0x63] &&
      name.all domainByteOk &&
      validUtf8Name name

/-- Every valid private disclosure domain satisfies `validUtf8Name`. -/
theorem Domain.valid_utf8Name {name : Bytes} (h : (Domain.private name).valid = true) :
    validUtf8Name name = true := by
  simp only [Domain.valid, Bool.and_eq_true] at h
  exact h.2

/-- Whether a catalog root in domain `source` may use an object held by domain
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

/-- A catalog root entry `(ns, key, target)` held in a domain's L1 manifests
or L0 uncompacted WAL segments. -/
structure CatalogRoot where
  /-- Catalog namespace (e.g. `"refs"`, `"nix"`, `"oci"`, `"reapi-ac"`, `"jobs"`). -/
  ns : Bytes
  /-- Key within the namespace. -/
  key : Bytes
  /-- Target content/commit digest referenced by this catalog entry. -/
  target : Digest
  deriving DecidableEq, Repr

/-- What one domain holds: immutable packs, L1 catalog manifest roots, and L0
uncompacted WAL roots. -/
structure Shelf where
  /-- The domain's packs: pack identifier and the objects its index lists. -/
  packs : List (Digest × List Digest)
  /-- L1 compacted manifest catalog roots. -/
  manifests : List CatalogRoot
  /-- L0 uncompacted WAL segment catalog roots. -/
  wals : List CatalogRoot
  deriving DecidableEq, Repr

/-- A domain that holds nothing. -/
def Shelf.empty : Shelf := ⟨[], [], []⟩

/-- All catalog roots of a domain: L1 manifest roots together with L0 WAL roots. -/
def Shelf.roots (shelf : Shelf) : List CatalogRoot :=
  shelf.manifests ++ shelf.wals

/-- Whether some pack of the domain lists the object. -/
def Shelf.holds (shelf : Shelf) (x : Digest) : Bool :=
  shelf.packs.any fun pack => pack.2.contains x

/-- The index of a pack of the domain, or `none` when the domain has no such
pack. -/
def Shelf.index (shelf : Shelf) (pack : Digest) : Option (List Digest) :=
  shelf.packs.lookup pack

/-- All catalog targets matching `(ns, key)` across L1 manifests and L0 WALs. -/
def Shelf.catalog (shelf : Shelf) (ns key : Bytes) : List Digest :=
  (shelf.roots.filter fun r => r.ns == ns && r.key == key).map (·.target)

/-- All catalog `(key, target)` entries in `ns` whose key begins with `pre`. -/
def Shelf.catalogPrefix (shelf : Shelf) (ns pre : Bytes) : List (Bytes × Digest) :=
  (shelf.roots.filter fun r => r.ns == ns && pre.isPrefixOf r.key).map fun r => (r.key, r.target)

/-- A store: what each domain holds. -/
abbrev Store := Domain → Shelf

/-- The store that holds nothing. -/
def Store.empty : Store := fun _ => Shelf.empty

/-- Whether a catalog root in domain `d` can use the object: `d` or `public`
holds it. -/
def Store.visible (s : Store) (d : Domain) (x : Digest) : Bool :=
  (s d).holds x || (s .public).holds x

/-- The store with one domain's contents replaced. -/
def Store.update (s : Store) (d : Domain) (shelf : Shelf) : Store :=
  fun e => if e = d then shelf else s e

/-- The store after a pack is uploaded to a domain. -/
def Store.addPack (s : Store) (d : Domain) (pack : Digest) (members : List Digest) : Store :=
  s.update d { s d with packs := (pack, members) :: (s d).packs }

/-- The store after the collector deletes a pack from a domain. -/
def Store.removePack (s : Store) (d : Domain) (pack : Digest) : Store :=
  s.update d { s d with packs := (s d).packs.filter fun row => row.1 != pack }

/-- The store after a WAL catalog root is appended to a domain. -/
def Store.appendWal (s : Store) (d : Domain) (root : CatalogRoot) : Store :=
  s.update d { s d with wals := root :: (s d).wals }

/-- The store after compaction replaces a domain's L1 manifests and remaining
uncompacted WALs. -/
def Store.compact (s : Store) (d : Domain) (manifests wals : List CatalogRoot) : Store :=
  s.update d { s d with manifests := manifests, wals := wals }

/-- The reference rule for a whole store: every object reachable from any
catalog root (L1 manifest or L0 WAL) is held by the root's domain or by
`public`. -/
def Sound (children : Digest → List Digest) (s : Store) : Prop :=
  ∀ d root, root ∈ (s d).roots → ∀ x, Reach children root.target x → s.visible d x = true

/-- One change to a store. -/
inductive Step (children : Digest → List Digest) : Store → Store → Prop where
  /-- A pack is uploaded. Nothing about its references is checked. -/
  | upload (s : Store) (d : Domain) (pack : Digest) (members : List Digest) :
    Step children s (s.addPack d pack members)
  /-- A WAL catalog root is appended. Every object reachable from its target is
  held by the domain or by `public`. -/
  | appendWal (s : Store) (d : Domain) (root : CatalogRoot) :
    (∀ x, Reach children root.target x → s.visible d x = true) →
    Step children s (s.appendWal d root)
  /-- Compaction updates a domain's L1 manifests and uncompacted WALs while
  preserving closure in `d ∪ public`. -/
  | compact (s : Store) (d : Domain) (manifests wals : List CatalogRoot) :
    (∀ root, root ∈ manifests ++ wals → ∀ x, Reach children root.target x → s.visible d x = true) →
    Step children s (s.compact d manifests wals)
  /-- The collector deletes a pack. No member of the pack is reachable from a
  catalog root of any domain that may reference the pack's domain. -/
  | collect (s : Store) (d : Domain) (pack : Digest) :
    (∀ row, row ∈ (s d).packs → row.1 = pack → ∀ x, x ∈ row.2 →
      ∀ e root, mayReference e d = true → root ∈ (s e).roots → ¬ Reach children root.target x) →
    Step children s (s.removePack d pack)

/-! ## The closure check -/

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

/-- A store that keeps every catalog root and loses no object keeps the rule. -/
theorem Sound.mono {s t : Store} (roots : ∀ d, (t d).roots = (s d).roots)
    (grows : ∀ d x, (s d).holds x = true → (t d).holds x = true) (sound : Sound children s) :
    Sound children t := by
  intro d root isRoot x reach
  rw [roots d] at isRoot
  have seen := sound d root isRoot x reach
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

/-- Uploading a pack changes no catalog root. -/
theorem addPack_roots (s : Store) (d e : Domain) (pack : Digest) (members : List Digest) :
    ((s.addPack d pack members) e).roots = (s e).roots := by
  by_cases same : e = d
  · subst same; simp [Store.addPack, Store.update, Shelf.roots]
  · simp [Store.addPack, Store.update, same]

/-- Uploading a pack keeps the rule. -/
theorem Sound.addPack (s : Store) (d : Domain) (pack : Digest) (members : List Digest)
    (sound : Sound children s) : Sound children (s.addPack d pack members) :=
  sound.mono (fun e => addPack_roots s d e pack members) fun e x held => by
    simp [addPack_holds, held]

/-- Appending a WAL root changes what no domain holds. -/
theorem appendWal_holds (s : Store) (d e : Domain) (root : CatalogRoot) (x : Digest) :
    ((s.appendWal d root) e).holds x = (s e).holds x := by
  by_cases same : e = d <;> simp [Store.appendWal, Store.update, same, Shelf.holds]

/-- Appending a WAL root whose target resolves keeps the rule. -/
theorem Sound.appendWal (s : Store) (d : Domain) (root : CatalogRoot)
    (resolved : ∀ x, Reach children root.target x → s.visible d x = true)
    (sound : Sound children s) : Sound children (s.appendWal d root) := by
  have same : ∀ e x, (s.appendWal d root).visible e x = s.visible e x := by
    intro e x
    by_cases he : e = d <;> by_cases hp : Domain.public = d <;>
      simp [Store.visible, Store.appendWal, Store.update, he, hp, Shelf.holds]
  intro e r isRoot x reach
  rw [same]
  by_cases he : e = d
  · subst he
    simp only [Store.appendWal, Store.update, ite_true, Shelf.roots, List.mem_append,
      List.mem_cons] at isRoot
    rcases isRoot with inMan | rfl | inWal
    · exact sound e r (List.mem_append_left _ inMan) x reach
    · exact resolved x reach
    · exact sound e r (List.mem_append_right _ inWal) x reach
  · simp only [Store.appendWal, Store.update, he, ite_false] at isRoot
    exact sound e r isRoot x reach

/-- Compaction with resolved roots keeps the rule. -/
theorem Sound.compact (s : Store) (d : Domain) (manifests wals : List CatalogRoot)
    (resolved : ∀ r, r ∈ manifests ++ wals → ∀ x, Reach children r.target x → s.visible d x = true)
    (sound : Sound children s) : Sound children (s.compact d manifests wals) := by
  have same : ∀ e x, (s.compact d manifests wals).visible e x = s.visible e x := by
    intro e x
    by_cases he : e = d <;> by_cases hp : Domain.public = d <;>
      simp [Store.visible, Store.compact, Store.update, he, hp, Shelf.holds]
  intro e r isRoot x reach
  rw [same]
  by_cases he : e = d
  · subst he
    simp only [Store.compact, Store.update, ite_true, Shelf.roots] at isRoot
    exact resolved r isRoot x reach
  · simp only [Store.compact, Store.update, he, ite_false] at isRoot
    exact sound e r isRoot x reach

/-- Deleting a pack none of whose members is reachable keeps the rule. -/
theorem Sound.removePack (s : Store) (d : Domain) (pack : Digest)
    (dead : ∀ row, row ∈ (s d).packs → row.1 = pack → ∀ x, x ∈ row.2 →
      ∀ e root, mayReference e d = true → root ∈ (s e).roots → ¬ Reach children root.target x)
    (sound : Sound children s) : Sound children (s.removePack d pack) := by
  have roots : ∀ e, ((s.removePack d pack) e).roots = (s e).roots := by
    intro e
    by_cases he : e = d
    · subst he; simp [Store.removePack, Store.update, Shelf.roots]
    · simp [Store.removePack, Store.update, he]
  have keeps : ∀ e root, root ∈ (s e).roots → ∀ x, Reach children root.target x →
      ∀ f, mayReference e f = true → (s f).holds x = true →
        ((s.removePack d pack) f).holds x = true := by
    intro e root isRoot x reach f may held
    by_cases hf : f = d
    · subst hf
      obtain ⟨row, inPacks, listed⟩ := (Shelf.holds_iff _ _).mp held
      refine (Shelf.holds_iff _ _).mpr ⟨row, ?_, listed⟩
      simp only [Store.removePack, Store.update, ite_true, List.mem_filter, bne_iff_ne]
      exact ⟨inPacks, fun isPack => dead row inPacks isPack x listed e root may isRoot reach⟩
    · simpa [Store.removePack, Store.update, hf] using held
  intro e root isRoot x reach
  rw [roots e] at isRoot
  obtain ⟨f, may, held⟩ := (visible_iff s e x).mp (sound e root isRoot x reach)
  exact (visible_iff _ e x).mpr ⟨f, may, keeps e root isRoot x reach f may held⟩

/-- Every step keeps the reference rule. -/
theorem Step.sound {s t : Store} (step : Step children s t) (sound : Sound children s) :
    Sound children t := by
  cases step with
  | upload d pack members => exact sound.addPack s d pack members
  | appendWal d root resolved => exact sound.appendWal s d root resolved
  | compact d manifests wals resolved => exact sound.compact s d manifests wals resolved
  | collect d pack dead => exact sound.removePack s d pack dead

/-- The reference rule holds in every state reachable from one where it
holds, in particular from the empty store. -/
theorem reachable_sound {s t : Store} (reach : Star (Step children) s t)
    (sound : Sound children s) : Sound children t :=
  Star.invariant (fun _ _ inv step => step.sound inv) reach sound

/-- The empty store satisfies the reference rule. -/
theorem empty_sound : Sound children Store.empty := by
  intro d root isRoot
  simp [Store.empty, Shelf.empty, Shelf.roots] at isRoot

/-- A public catalog tree never depends on a private domain: every object
reachable from a public catalog root is held by `public` itself. -/
theorem public_closed {s : Store} (sound : Sound children s) {root : CatalogRoot}
    (isRoot : root ∈ (s .public).roots) {x : Digest} (reach : Reach children root.target x) :
    (s .public).holds x = true := by
  simpa [Store.visible] using sound .public root isRoot x reach

/-- A private catalog tree depends on its own domain and on `public` only: no
other private domain is needed to read it. -/
theorem private_closed {s : Store} (sound : Sound children s) {d : Domain}
    {root : CatalogRoot} (isRoot : root ∈ (s d).roots) {x : Digest}
    (reach : Reach children root.target x) :
    (s d).holds x = true ∨ (s .public).holds x = true := by
  simpa [Store.visible] using sound d root isRoot x reach

/-! ## Folding / promoting into another domain -/

/-- The store after a fold/promotion into `target`: when `members` is
non-empty, the copied objects arrive as one new pack and then the target
appends a WAL catalog root `⟨ns, key, commit⟩`; when `members` is empty, no
empty pack is uploaded and only the target appends the WAL root. -/
def Store.fold (s : Store) (target : Domain) (root : CatalogRoot) (pack : Digest)
    (members : List Digest) : Store :=
  if members.isEmpty then s.appendWal target root
  else (s.addPack target pack members).appendWal target root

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

/-- A planned fold is one step (`appendWal`) when `members = []` (no empty
pack is ever emitted) or two steps (`upload`, then `appendWal`) when
`members ≠ []`. -/
theorem fold_reachable {s : Store} {source target : Domain} {root : CatalogRoot}
    {members : List Digest} (plan : FoldPlan children s source target root.target members)
    (pack : Digest) :
    Star (Step children) s (s.fold target root pack members) := by
  unfold Store.fold
  cases members with
  | nil =>
    simp only [List.isEmpty_nil, ↓reduceIte]
    exact .tail (.refl s) (.appendWal s target root fun x reach =>
      (plan.2 x reach).resolve_left (by simp))
  | cons m ms =>
    simp only [List.isEmpty_cons, Bool.false_eq_true, ↓reduceIte]
    exact .tail (.tail (.refl s) (.upload s target pack (m :: ms)))
      (.appendWal _ target root (plan.resolved (pack := pack)))

/-- The reference rule holds after a planned fold. -/
theorem fold_sound {s : Store} {source target : Domain} {root : CatalogRoot}
    {members : List Digest} (plan : FoldPlan children s source target root.target members)
    (pack : Digest) (sound : Sound children s) :
    Sound children (s.fold target root pack members) :=
  reachable_sound (fold_reachable plan pack) sound

/-- A fold adds exactly the copied objects to what the target holds. -/
theorem fold_holds (s : Store) (target : Domain) (root : CatalogRoot) (pack : Digest)
    (members : List Digest) (x : Digest) :
    ((s.fold target root pack members) target).holds x =
      ((s target).holds x || members.contains x) := by
  cases members <;>
    simp [Store.fold, Store.appendWal, Store.update, Store.addPack, Shelf.holds, Bool.or_comm]

/-- A fold changes nothing in any domain but the target. The source keeps its
objects and its catalog roots. -/
theorem fold_other (s : Store) {target d : Domain} (root : CatalogRoot) (pack : Digest)
    (members : List Digest) (other : d ≠ target) :
    (s.fold target root pack members) d = s d := by
  cases members <;>
    simp [Store.fold, Store.appendWal, Store.update, Store.addPack, other]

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
every object of the folded target, copy what the target domain cannot already
see, and append the target WAL root. `none` when the source cannot supply it. -/
def Store.foldFrom (children : Digest → List Digest) (fuel : Nat) (s : Store)
    (source target : Domain) (root : CatalogRoot) (pack : Digest) : Option Store :=
  if resolves children (s.visible source) fuel root.target then
    some (s.fold target root pack (foldMembers children fuel s target root.target))
  else none

/-- A fold that succeeds is a pack upload (when non-empty) and an accepted WAL
append, so the reference rule survives it. -/
theorem foldFrom_reachable (rank : Digest → Nat)
    (acyclic : ∀ x y, y ∈ children x → rank y < rank x) {fuel : Nat} {s t : Store}
    {source target : Domain} {root : CatalogRoot} {pack : Digest} (enough : rank root.target < fuel)
    (folded : s.foldFrom children fuel source target root pack = some t) :
    Star (Step children) s t := by
  unfold Store.foldFrom at folded
  split at folded
  · next supplied =>
    cases folded
    exact fold_reachable
      (fold_members_plan rank acyclic s source target enough fun _ reach =>
        resolves_sound supplied reach) pack
  · cases folded

/-- `foldFrom` never emits an empty pack (`members = []`): every new pack
added to `target` holds at least one object. -/
theorem foldFrom_no_empty_pack {s t : Store} {source target : Domain}
    {root : CatalogRoot} {pack : Digest} {fuel : Nat}
    (folded : s.foldFrom children fuel source target root pack = some t)
    (noEmptyBefore : ∀ d p ms, (p, ms) ∈ (s d).packs → ms ≠ []) :
    ∀ d p ms, (p, ms) ∈ (t d).packs → ms ≠ [] := by
  unfold Store.foldFrom at folded
  split at folded
  · cases folded
    intro d p ms hMem
    unfold Store.fold at hMem
    cases hM : foldMembers children fuel s target root.target with
    | nil =>
      simp only [hM, List.isEmpty_nil, ↓reduceIte, Store.appendWal, Store.update] at hMem
      split at hMem
      · exact noEmptyBefore target p ms hMem
      · exact noEmptyBefore d p ms hMem
    | cons m rest =>
      simp only [hM, List.isEmpty_cons, Bool.false_eq_true, ↓reduceIte, Store.appendWal,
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
  /-- Catalog point lookup for `(ns, key)` in `domain`. -/
  | catalog (domain : Domain) (ns key : Bytes)
  /-- Catalog prefix scan in `domain` for `ns` keys beginning with `pre`. -/
  | catalogPrefix (domain : Domain) (ns pre : Bytes)
  /-- Would a WAL append in `domain` be allowed to reference `target`? -/
  | publish (domain : Domain) (target : Digest)

/-- The domain a query is about. -/
def Query.domain : Query → Domain
  | .has d _ | .index d _ | .presign d _ | .catalog d _ _ | .catalogPrefix d _ _
  | .publish d _ => d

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
  /-- Matching catalog targets for a point lookup. -/
  | targets (ids : List Digest)
  /-- Matching catalog `(key, target)` entries for a prefix scan. -/
  | entries (rows : List (Bytes × Digest))
  /-- Whether the WAL publish passes the closure check. -/
  | accepted (ok : Bool)
  deriving DecidableEq, Repr

/-- The answer to a query computed from a store, with no regard to who asks. -/
def answer (children : Digest → List Digest) (fuel : Nat) (s : Store) : Query → Answer
  | .has d ids => .bits (ids.map (s d).holds)
  | .index d pack => .members ((s d).index pack)
  | .presign d pack => .url (((s d).index pack).map fun _ => (d, pack))
  | .catalog d ns key => .targets ((s d).catalog ns key)
  | .catalogPrefix d ns pre => .entries ((s d).catalogPrefix ns pre)
  | .publish d target => .accepted (resolves children (s.visible d) fuel target)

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
the same URLs, the same catalog lookups/scans, and the same accepted and
refused WAL publishes. Nothing outside the readable domains can be learned
from any answer. -/
theorem observe_agree (fuel : Nat) {readable : List Domain} {s t : Store}
    (agree : ∀ d, d ∈ readable → s d = t d) (query : Query) :
    observe children fuel readable s query = observe children fuel readable t query := by
  have same : s.masked readable = t.masked readable := by
    funext d
    by_cases known : d ∈ readable <;> simp [Store.masked, known, agree]
  simp [observe, same]

/-- A query about a domain the caller may not read is answered as if the
store were empty: no object, no pack, no catalog entry, and every publish
refused. Forbidden and absent are the same answer. -/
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

/-- A WAL append the gateway accepts names a target all of whose objects are
held by the domain or by `public`. The check counts `public` only when the
caller may read it, which is why it reveals nothing about unreadable domains. -/
theorem publish_resolved (fuel : Nat) {readable : List Domain} (s : Store) {d : Domain}
    {target : Digest}
    (accepted : observe children fuel readable s (.publish d target) = .accepted true)
    {x : Digest} (reach : Reach children target x) : s.visible d x = true := by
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

/-- A WAL append the gateway accepts is a step of the model, so the gateway's
check enforces the reference rule. -/
theorem publish_step (fuel : Nat) {readable : List Domain} (s : Store) {d : Domain}
    (root : CatalogRoot)
    (accepted : observe children fuel readable s (.publish d root.target) = .accepted true) :
    Step children s (s.appendWal d root) :=
  .appendWal s d root fun _ reach => publish_resolved fuel s accepted reach

/-- A WAL append to a domain the caller may not read is never accepted. -/
theorem publish_unreadable (fuel : Nat) {readable : List Domain} (s : Store) {d : Domain}
    (hidden : d ∉ readable) (target : Digest) :
    observe children fuel readable s (.publish d target) = .accepted false := by
  cases fuel <;> simp [observe, answer, Query.domain, hidden, resolves, Store.visible,
    Store.empty, Shelf.empty, Shelf.holds]

end Terrane.Domains
