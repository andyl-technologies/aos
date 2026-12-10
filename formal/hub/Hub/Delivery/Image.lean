import Hub.Delivery.Route

/-!
# Signed image reads

A registry serves system image files under `images/`. A publisher uploads
the bytes first and the release that signs them is verified afterwards, so
there is a window in which the bytes are in storage and nothing vouches for
them. This module is the rule for when an image path may be read, and the
proof that the window is closed: bytes are served only as part of an image
that a verified, published release signs, and only if they are the bytes
that release recorded.

## Design

* **Two object shapes** (`parseKey`). The disk is
  `images/sha256/<digest>/<file>`. The image description is
  `images/sha256/<digest>/contracts/<contract>/<file>`. Anything else under
  `images/` is not an image object and is not found.
* **An image is listed only when everything holds** (`listed`): its release
  has a verified signed tag, publication evidence was recorded when it was
  indexed, the registry index is current, and both the disk and the
  description are ready. An image with one of its two objects missing is
  not listed, so neither object can be read: a disk is never served without
  the signed description that says what it is.
* **An object is ready** (`ready`) when the release recorded its hash and
  size and some servable placement holds a copy observed with exactly that
  hash and size.
* **A read checks the bytes again** (`read`). Candidate placements are those
  whose recorded copy matches. The placement's current entity tag and size
  must equal the recorded root before the response starts; a mismatch is
  corruption, and the next candidate is tried. If every candidate is
  corrupt or unreachable the read fails; it is never "not found", because
  the object is known.
* **Absence is `404` before any origin is opened.** An unlisted image, an
  unknown path, and an object of a release not yet verified are all
  indistinguishable from a path that never existed.

## What backs each guard

The listing is one snapshot read joining the verified release tag, the
index state, the recorded image roots, and object presence. Publication
evidence is a fact recorded by the indexer in the transaction that inserts
the image row, not re-read per request. The per-placement check compares
the origin's response headers with the recorded root before the first byte
is forwarded.

## What an implementer must do

Authorize the read first. Resolve the path with `lookup` in the request's
snapshot. Open only the placements `candidates` returns, and compare the
entity tag and size of each response with the recorded root before
sending headers.

## Assumptions

A storage placement's strong entity tag identifies the bytes it returns
(the recorded hash is the placement's version of the object). The release
signature covers the image roots.

## Theorems

* `parseKey_spec`: the two accepted shapes.
* `served_signed`: served bytes belong to a listed image and equal the root
  its release recorded.
* `never_ahead_of_release`: while no release is verified, published, and
  indexed, no image path is served, whatever is in storage.
* `unverified_not_found`: an object of an image whose release is not
  verified is answered `404`.
* `half_image_not_found`: an image without a ready description serves no
  disk.
* `known_never_not_found`: an object of a listed image is served or fails;
  it is never `404`.
* `corrupt_copy_skipped`: a copy whose bytes differ from the recorded root
  is not served.
* `image_examples`: a served read, failover past a corrupt copy, and the
  refusals.
* `Weak.presence_only_serves_unsigned`: serving on presence alone hands out
  bytes no release has signed.

Supporting lemmas:

* `firstGood_spec`: the copy a read serves is a candidate that returned the
  recorded root.
* `lookup_spec`: a resolved object belongs to a listed image.
* `unresolved_not_found`: a read that resolves nothing is `404`.
-/

namespace Hub.Delivery.Image

open Hub.Retention (Text text)
open Hub.Delivery.Route (Path)

/-! ## Paths -/

/-- Which of an image's two objects a path names. -/
inductive Part where
  /-- The disk image. -/
  | disk
  /-- The image description under a contract. -/
  | info (contract : Text)
  deriving DecidableEq, Repr

/-- A parsed image object path. -/
structure Key where
  /-- The image digest: 64 lower-case hexadecimal digits. -/
  digest : Text
  /-- The object. -/
  part : Part
  /-- The file name. -/
  filename : Text
  deriving DecidableEq, Repr

/-- A lower-case hexadecimal digit. -/
def isLowerHex (c : Nat) : Bool :=
  (decide (48 ≤ c) && decide (c ≤ 57)) || (decide (97 ≤ c) && decide (c ≤ 102))

/-- A digest: 64 lower-case hexadecimal digits. -/
def digestValid (digest : Text) : Bool :=
  decide (digest.length = 64) && digest.all isLowerHex

/-- Parses a surface-relative path as an image object. -/
def parseKey : Path → Option Key
  | [images, algorithm, digest, filename] =>
    if images = text "images" ∧ algorithm = text "sha256" ∧ digestValid digest = true then
      some ⟨digest, .disk, filename⟩
    else none
  | [images, algorithm, digest, contracts, contract, filename] =>
    if images = text "images" ∧ algorithm = text "sha256" ∧ digestValid digest = true
        ∧ contracts = text "contracts" then
      some ⟨digest, .info contract, filename⟩
    else none
  | _ => none

/-- A parsed key came from one of the two shapes, under `images/sha256` with
a well-formed digest. -/
theorem parseKey_spec {relative : Path} {key : Key} (parsed : parseKey relative = some key) :
    digestValid key.digest = true ∧
      (relative = [text "images", text "sha256", key.digest, key.filename] ∧ key.part = .disk ∨
        ∃ contract, key.part = .info contract ∧ relative
          = [text "images", text "sha256", key.digest, text "contracts", contract, key.filename]) := by
  unfold parseKey at parsed
  split at parsed
  · split at parsed
    · rename_i shape
      simp only [Option.some.injEq] at parsed
      rw [← parsed, shape.1, shape.2.1]
      exact ⟨shape.2.2, .inl ⟨rfl, rfl⟩⟩
    · simp at parsed
  · split at parsed
    · rename_i shape
      simp only [Option.some.injEq] at parsed
      rw [← parsed, shape.1, shape.2.1, shape.2.2.2]
      exact ⟨shape.2.2.1, .inr ⟨_, rfl, rfl⟩⟩
    · simp at parsed
  · simp at parsed

/-! ## The catalog -/

/-- The identity of an object's bytes: hash and size. -/
structure Root where
  /-- The content hash. -/
  hash : Nat
  /-- The size in bytes. -/
  size : Nat
  deriving DecidableEq, Repr

/-- One placement's copy of an object. -/
structure Copy where
  /-- The placement. -/
  placement : Nat
  /-- Whether the placement is complete, selected for reads, and observed
  ready or degraded. -/
  servable : Bool
  /-- The hash and size last observed there, if the copy is recorded
  present. -/
  observed : Option Root
  deriving DecidableEq, Repr

/-- One object of an image. -/
structure Object where
  /-- The file name. -/
  filename : Text
  /-- The root the release recorded for it, if any. -/
  root : Option Root
  /-- Its copies. -/
  copies : List Copy
  deriving DecidableEq, Repr

/-- A release, as the read path sees it. -/
structure Release where
  /-- The release. -/
  id : Nat
  /-- Whether its signed tag verified against the registry's trusted keys. -/
  verified : Bool
  /-- Whether publication evidence was recorded when it was indexed. -/
  published : Bool
  deriving DecidableEq, Repr

/-- An image row. -/
structure Image where
  /-- The image digest. -/
  digest : Text
  /-- The release that signs it. -/
  release : Nat
  /-- The disk. -/
  disk : Object
  /-- The contract of the description. -/
  contract : Text
  /-- The description. -/
  info : Object
  deriving DecidableEq, Repr

/-- The snapshot a read resolves against. -/
structure Catalog where
  /-- Whether the registry index is current. -/
  indexFresh : Bool
  /-- The releases. -/
  releases : List Release
  /-- The image rows. -/
  images : List Image
  deriving DecidableEq, Repr

/-- The copies that may be opened: servable and observed with the recorded
root. -/
def candidates (object : Object) : List Copy :=
  match object.root with
  | none => []
  | some root => object.copies.filter (fun copy => copy.servable && copy.observed == some root)

/-- Whether an object can be delivered. -/
def ready (object : Object) : Bool :=
  !(candidates object).isEmpty

/-- Whether a release signs for reads: verified and published. -/
def signs (catalog : Catalog) (release : Nat) : Bool :=
  catalog.releases.any (fun r => r.id == release && r.verified && r.published)

/-- Whether an image is listed. -/
def listed (catalog : Catalog) (image : Image) : Bool :=
  catalog.indexFresh && signs catalog image.release && ready image.disk && ready image.info

/-- The object a key names within an image, if the names agree. -/
def objectOf (image : Image) (key : Key) : Option Object :=
  match key.part with
  | .disk => if image.disk.filename = key.filename then some image.disk else none
  | .info contract =>
    if image.contract = contract ∧ image.info.filename = key.filename then some image.info
    else none

/-- Resolves a key to an object of a listed image. -/
def lookup (catalog : Catalog) (key : Key) : Option (Image × Object) :=
  (catalog.images.filter (fun image => listed catalog image && image.digest == key.digest)).findSome?
    (fun image => (objectOf image key).map (fun object => (image, object)))

/-! ## Reads -/

/-- The answer to an image read. -/
inductive Outcome where
  /-- `404`: nothing readable is at this path. -/
  | notFound
  /-- Bytes with this root, from this placement. -/
  | serve (placement : Nat) (root : Root)
  /-- `502`: the object is known and no copy could be served. -/
  | failure
  deriving DecidableEq, Repr

/-- The first candidate whose current bytes are the recorded root. `fetch`
is what a placement currently returns: its root, or nothing when it is
unreachable or the object is missing there. -/
def firstGood (fetch : Nat → Option Root) (root : Root) : List Copy → Option Nat
  | [] => none
  | copy :: rest =>
    if fetch copy.placement = some root then some copy.placement else firstGood fetch root rest

/-- Answers a read of a surface-relative path. -/
def read (catalog : Catalog) (fetch : Nat → Option Root) (relative : Path) : Outcome :=
  match parseKey relative with
  | none => .notFound
  | some key =>
    match lookup catalog key with
    | none => .notFound
    | some (_, object) =>
      match object.root with
      | none => .failure
      | some root =>
        match firstGood fetch root (candidates object) with
        | some placement => .serve placement root
        | none => .failure

/-- The placement a read serves from is a candidate that returned the
recorded root. -/
theorem firstGood_spec {fetch : Nat → Option Root} {root : Root} {copies : List Copy}
    {placement : Nat} (found : firstGood fetch root copies = some placement) :
    (∃ copy ∈ copies, copy.placement = placement) ∧ fetch placement = some root := by
  induction copies with
  | nil => simp [firstGood] at found
  | cons copy rest ih =>
    simp only [firstGood] at found
    split at found
    · rename_i good
      simp only [Option.some.injEq] at found
      rw [← found]
      exact ⟨⟨copy, by simp, rfl⟩, good⟩
    · obtain ⟨⟨other, member, same⟩, good⟩ := ih found
      exact ⟨⟨other, List.mem_cons_of_mem _ member, same⟩, good⟩

/-- A resolved object belongs to a listed image of the catalog with the
key's digest. -/
theorem lookup_spec {catalog : Catalog} {key : Key} {image : Image} {object : Object}
    (found : lookup catalog key = some (image, object)) :
    image ∈ catalog.images ∧ listed catalog image = true ∧ image.digest = key.digest ∧
      (object = image.disk ∨ object = image.info) := by
  simp only [lookup] at found
  obtain ⟨candidate, member, mapped⟩ := List.exists_of_findSome?_eq_some found
  simp only [List.mem_filter, Bool.and_eq_true, beq_iff_eq] at member
  cases named : objectOf candidate key with
  | none => rw [named] at mapped; simp at mapped
  | some resolved =>
    rw [named] at mapped
    simp only [Option.map_some, Option.some.injEq, Prod.mk.injEq] at mapped
    rw [← mapped.1, ← mapped.2]
    refine ⟨member.1, member.2.1, member.2.2, ?_⟩
    simp only [objectOf] at named
    split at named
    · split at named
      · simp only [Option.some.injEq] at named; exact .inl named.symm
      · simp at named
    · split at named
      · simp only [Option.some.injEq] at named; exact .inr named.symm
      · simp at named

/-- Served bytes belong to an image of the catalog whose release is verified
and published, with a current index; they are exactly the root that release
recorded for the object; and the placement returned that root on this
read. -/
theorem served_signed {catalog : Catalog} {fetch : Nat → Option Root} {relative : Path}
    {placement : Nat} {root : Root} (served : read catalog fetch relative = .serve placement root) :
    ∃ image ∈ catalog.images, catalog.indexFresh = true ∧
      (∃ release ∈ catalog.releases, release.id = image.release ∧ release.verified = true ∧
        release.published = true) ∧
      (image.disk.root = some root ∨ image.info.root = some root) ∧
      fetch placement = some root := by
  simp only [read] at served
  split at served
  · simp at served
  · split at served
    · simp at served
    · rename_i image object found
      split at served
      · simp at served
      · rename_i recorded hasRoot
        split at served
        · rename_i chosen good
          simp only [Outcome.serve.injEq] at served
          have facts := lookup_spec found
          have isListed := facts.2.1
          simp only [listed, signs, Bool.and_eq_true, List.any_eq_true, beq_iff_eq] at isListed
          obtain ⟨release, member, holds⟩ := isListed.1.1.2
          refine ⟨image, facts.1, isListed.1.1.1, ⟨release, member, holds.1.1, holds.1.2, holds.2⟩,
            ?_, ?_⟩
          · rw [← served.2]
            rcases facts.2.2.2 with isDisk | isInfo
            · exact .inl (by rw [← isDisk]; exact hasRoot)
            · exact .inr (by rw [← isInfo]; exact hasRoot)
          · rw [← served.1, ← served.2]
            exact (firstGood_spec good).2
        · simp at served

/-- Image bytes are never served ahead of the release that signs them:
while no release is both verified and published, or the index is not
current, no image path is served, whatever storage holds and returns. -/
theorem never_ahead_of_release {catalog : Catalog}
    (unsigned : catalog.indexFresh = false ∨
      ∀ release ∈ catalog.releases, release.verified = false ∨ release.published = false)
    (fetch : Nat → Option Root) (relative : Path) (placement : Nat) (root : Root) :
    read catalog fetch relative ≠ .serve placement root := by
  intro served
  obtain ⟨_, _, fresh, ⟨release, member, _, verified, published⟩, _⟩ := served_signed served
  rcases unsigned with stale | none
  · rw [fresh] at stale; simp at stale
  · rcases none release member with unverified | unpublished
    · rw [verified] at unverified; simp at unverified
    · rw [published] at unpublished; simp at unpublished

/-- A read that resolves nothing is `404`. -/
theorem unresolved_not_found {catalog : Catalog} (fetch : Nat → Option Root) {relative : Path}
    (unresolved : ∀ key, parseKey relative = some key → lookup catalog key = none) :
    read catalog fetch relative = .notFound := by
  simp only [read]
  cases parsed : parseKey relative with
  | none => rfl
  | some key => simp [unresolved key parsed]

/-- An object of an image whose release is not verified is answered `404`,
exactly as a path that never existed: when no listed image has the key's
digest, nothing resolves. -/
theorem unverified_not_found {catalog : Catalog} (fetch : Nat → Option Root) {relative : Path}
    {key : Key} (parsed : parseKey relative = some key)
    (unlisted : ∀ image ∈ catalog.images, image.digest = key.digest →
      listed catalog image = false) :
    read catalog fetch relative = .notFound := by
  apply unresolved_not_found
  intro other otherParsed
  rw [parsed] at otherParsed
  simp only [Option.some.injEq] at otherParsed
  rw [← otherParsed]
  cases found : lookup catalog key with
  | none => rfl
  | some pair =>
    obtain ⟨image, object⟩ := pair
    have facts := lookup_spec found
    have off := unlisted image facts.1 facts.2.2.1
    rw [facts.2.1] at off
    simp at off

/-- An image whose description is not ready is not listed, so its disk is
not served either. -/
theorem half_image_not_found {catalog : Catalog} {image : Image}
    (missing : ready image.info = false ∨ ready image.disk = false) :
    listed catalog image = false := by
  rcases missing with info | disk
  · simp [listed, info]
  · simp [listed, disk]

/-- An object of a listed image is served or fails: it is never `404`. -/
theorem known_never_not_found {catalog : Catalog} (fetch : Nat → Option Root) {relative : Path}
    {key : Key} {pair : Image × Object} (parsed : parseKey relative = some key)
    (found : lookup catalog key = some pair) : read catalog fetch relative ≠ .notFound := by
  obtain ⟨image, object⟩ := pair
  simp only [read, parsed, found]
  split
  · simp
  · split <;> simp

/-- A copy whose current bytes differ from the recorded root is not served:
a served placement returned exactly the recorded root. -/
theorem corrupt_copy_skipped {catalog : Catalog} {fetch : Nat → Option Root} {relative : Path}
    {placement : Nat} {root : Root} (corrupt : fetch placement ≠ some root) :
    read catalog fetch relative ≠ .serve placement root := by
  intro served
  obtain ⟨_, _, _, _, _, returned⟩ := served_signed served
  exact corrupt returned

/-! ## Examples -/

/-- A sample digest: 64 copies of `a`. -/
def sampleDigest : Text :=
  List.replicate 64 97

/-- The path of the sample disk. -/
def diskPath : Path :=
  [text "images", text "sha256", sampleDigest, text "disk.raw"]

/-- A sample image with its disk on placements 1 and 2 and its description
on placement 1. -/
def sampleImage : Image :=
  ⟨sampleDigest, 7, ⟨text "disk.raw", some ⟨11, 4096⟩,
      [⟨1, true, some ⟨11, 4096⟩⟩, ⟨2, true, some ⟨11, 4096⟩⟩]⟩,
    text "v1", ⟨text "image-info.json", some ⟨12, 300⟩, [⟨1, true, some ⟨12, 300⟩⟩]⟩⟩

/-- A catalog holding the sample image under a release in the given state.
-/
def sampleCatalog (verified published fresh : Bool) : Catalog :=
  ⟨fresh, [⟨7, verified, published⟩], [sampleImage]⟩

/-- What each placement returns when all copies are intact. -/
def intact (placement : Nat) : Option Root :=
  if placement = 1 ∨ placement = 2 then some ⟨11, 4096⟩ else none

/-- A served read; failover past a corrupt first copy; failure when every
copy is corrupt; and `404` for an unverified release, an unpublished
release, a stale index, an unknown file name, and a malformed digest. -/
theorem image_examples :
    read (sampleCatalog true true true) intact diskPath = .serve 1 ⟨11, 4096⟩ ∧
      read (sampleCatalog true true true)
        (fun placement => if placement = 1 then some ⟨99, 4096⟩ else intact placement) diskPath
        = .serve 2 ⟨11, 4096⟩ ∧
      read (sampleCatalog true true true) (fun _ => some ⟨99, 4096⟩) diskPath = .failure ∧
      read (sampleCatalog false true true) intact diskPath = .notFound ∧
      read (sampleCatalog true false true) intact diskPath = .notFound ∧
      read (sampleCatalog true true false) intact diskPath = .notFound ∧
      read (sampleCatalog true true true) intact
        [text "images", text "sha256", sampleDigest, text "other.raw"] = .notFound ∧
      read (sampleCatalog true true true) intact
        [text "images", text "sha256", text "abc", text "disk.raw"] = .notFound := by
  decide

namespace Weak

/-- Serving any object that is present, without consulting the release. -/
def readByPresence (catalog : Catalog) (fetch : Nat → Option Root) (relative : Path) : Outcome :=
  match parseKey relative with
  | none => .notFound
  | some key =>
    match catalog.images.find? (fun image => image.digest == key.digest) with
    | none => .notFound
    | some image =>
      match image.disk.copies.findSome? (fun copy => (fetch copy.placement).map
          (fun root => (copy.placement, root))) with
      | some (placement, root) => .serve placement root
      | none => .failure

/-- Serving on presence hands out the uploaded bytes of an image whose
release has not been verified; the specified read answers `404`. -/
theorem presence_only_serves_unsigned :
    readByPresence (sampleCatalog false false true) intact diskPath = .serve 1 ⟨11, 4096⟩ ∧
      read (sampleCatalog false false true) intact diskPath = .notFound := by
  decide

end Weak

end Hub.Delivery.Image
