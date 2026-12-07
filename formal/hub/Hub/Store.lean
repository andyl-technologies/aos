import Hub.Base

/-!
# The object store

The Hub keeps bytes in object stores: the deployment's R2 bucket, external
S3-compatible buckets, and a local directory. This module states what one
placement (one bucket and prefix) does as the Hub sees it, and which of its
answers identify an object well enough to delete it.

**Objects.** A key holds at most one `Object`. An object has four identities,
and they are not interchangeable:

* `digest` and `size` identify the bytes;
* `etag` is the strong entity tag, a function of the bytes, so two uploads of
  the same bytes carry the same tag;
* `upload` is the provider's upload version (R2's `version`, S3's
  `versionId`). The provider issues a new one for every upload, including an
  upload of identical bytes over the same key, and never issues one twice;
* `stamp` is metadata the writer chose and the provider returns from HEAD
  (R2 custom metadata, S3 user metadata). The Hub writes the number of the
  guarded attempt that sent the request; `Hub.Effect` reads it back to learn
  whether a request whose reply was lost took effect.

Only `upload` identifies one upload. A reviewer that remembers the tag and
the size cannot tell the object it reviewed from a byte-identical replacement
(`identical_upload_differs`).

**Requests.** `Request` lists what the Hub sends: unconditional PUT, HEAD,
GET with `If-Match`, unconditional DELETE, and DELETE conditioned on an upload
version and a tag. `apply` is their meaning. PUT is never conditional: nothing
in the Hub's write path relies on a provider-side write condition. LIST is
weaker than the rest (`Listing`): it must show an object written at least the
listing lag ago and may omit a younger one, so nothing may conclude absence
from a listing.

**Conditional deletion.** Providers differ in what a conditional DELETE does
(`DeleteClass`):

* `conditional`: the provider compares the named upload version and tag with
  the current object and deletes in the same atomic step (S3 general purpose
  buckets with a signed `versionId` and `If-Match`);
* `unsupported`: there is no conditional DELETE at all (the Workers R2
  binding, and R2 reached through S3 credentials);
* `ignored`: the provider accepts the request, ignores the condition, and
  deletes whatever is there.

Physical garbage collection needs the first behavior or an equivalent. A
conditional delete that names a reviewed object never removes anything written
after the review, not even identical bytes
(`conditional_delete_spares_replacement`). Reading and then deleting does
(`read_then_delete_removes_replacement`).

**The capability probe.** A placement may be used for conditional deletion
only after `probe` has passed against it. The probe writes two different
bodies to a key reserved for it, then asks the provider to delete the current
version on the condition of the *previous* tag. A provider that implements the
condition refuses; a provider that ignores it deletes the object, which the
following HEAD exposes. Only then does the probe delete with the right
condition and check absence. A probe with only the positive case accepts a
provider that ignores conditions (`positiveProbe_accepts_ignored`); the full
probe rejects it (`probe_rejects_ignored`). The probe ends with an
unconditional delete of its own key, so it leaves nothing behind whatever the
provider did (`probe_leaves_keys`).

**Cooperative deletion.** A placement without conditional DELETE can still be
collected if every writer of a key passes through one serializing guard for
that key. The guard reads the object, compares it with the reviewed identity,
and sends an unconditional DELETE; `splitDelete` is that sequence, with the
requests other parties get in between the read and the delete. When none of
those requests writes the key, the sequence is exactly a conditional delete
(`split_delete_serialized`). When one may, it is not
(`split_delete_unserialized`). The guard that makes the precondition true is
`Hub.Effect`; a shared bucket with a writer outside the guard does not meet
it, and neither does a second guard namespace over the same bucket.

**Assumptions.** The provider issues a fresh upload version to every PUT and
returns the writer's metadata unchanged. HEAD and GET are read-after-write.

## Theorems

* `Object.condition_holds`: an object satisfies the condition that names it.
* `Condition.holds_upload`: a condition holds only of the upload version it names.
* `apply_objects`: one request leaves a key's object, removes it, or replaces it
  with a newly issued upload.
* `Placement.Fresh.apply`: requests keep every upload version below the next one to be issued.
* `run_untouched`: requests that do not write a key leave its object as it was.
* `run_objects`: an object found after a run was there before or was uploaded during the run.
* `identical_upload_differs`: two uploads of the same bytes agree on digest,
  size, and tag and differ in upload version.
* `getIfMatch_exact`: GET with `If-Match` returns only an object carrying the tag asked for.
* `conditional_delete_exact`: a conditional delete whose condition fails changes nothing.
* `conditional_delete_spares_replacement`: a conditional delete naming a
  reviewed object refuses to delete anything written since, identical bytes
  included.
* `read_then_delete_removes_replacement`: read-then-delete removes a replacement
  written between the two requests.
* `etag_size_accepts_replacement`: a comparison of tag and size accepts a
  byte-identical replacement of the reviewed object.
* `split_delete_serialized`: read, compare, unconditional delete equals a
  conditional delete when nothing in between writes the key.
* `split_delete_unserialized`: with a writer in between, the same sequence
  deletes an object a conditional delete refuses to delete.
* `probe_accepts_conditional`: a provider with conditional delete passes the probe.
* `probe_rejects_ignored`: a provider that ignores the condition fails the probe.
* `probe_rejects_unsupported`: a provider without conditional delete fails the probe.
* `positiveProbe_accepts_ignored`: a probe without the negative case accepts a
  provider that ignores the condition.
* `probe_leaves_keys`: the probe leaves its own key absent and every other key untouched.
* `listing_shows_settled`: a listing shows a key whose object is older than the lag.
* `listing_may_omit_fresh`: the empty listing is a valid answer for a placement
  holding only young objects.
-/

namespace Hub.Store

variable {κ σ : Type}

/-! ## Objects -/

/-- The bytes of an upload, as far as identity goes. -/
structure Body where
  /-- The digest of the bytes. -/
  digest : Nat
  /-- The length of the bytes. -/
  size : Nat
  deriving DecidableEq, Repr

/-- One stored object, as HEAD reports it. -/
structure Object where
  /-- The digest of the bytes. -/
  digest : Nat
  /-- The length of the bytes. -/
  size : Nat
  /-- The strong entity tag. It is a function of the bytes. -/
  etag : Nat
  /-- The provider's upload version. Every upload receives a new one. -/
  upload : Nat
  /-- The metadata the writer attached: the number of the guarded attempt
  that sent the upload. -/
  stamp : Nat
  /-- The provider's clock when the object was written. -/
  written : Time
  deriving DecidableEq, Repr

/-- The object an upload of `body` creates. The tag is the digest: a strong
tag is determined by the bytes and by nothing else. -/
def Object.ofUpload (body : Body) (stamp upload : Nat) (now : Time) : Object :=
  { digest := body.digest, size := body.size, etag := body.digest, upload, stamp, written := now }

/-- The identity a conditional delete names: one upload version and the tag
the reviewer saw on it. -/
structure Condition where
  /-- The upload version (`versionId`). -/
  upload : Nat
  /-- The strong tag (`If-Match`). -/
  etag : Nat
  deriving DecidableEq, Repr

/-- Whether an object is the one a condition names. -/
def Condition.holds (c : Condition) (o : Object) : Bool :=
  o.upload == c.upload && o.etag == c.etag

/-- The condition that names exactly this object. -/
def Object.condition (o : Object) : Condition :=
  { upload := o.upload, etag := o.etag }

/-- An object satisfies its own condition. -/
theorem Object.condition_holds (o : Object) : o.condition.holds o = true := by
  simp [Condition.holds, Object.condition]

/-- A condition holds only of an object with the upload version it names. -/
theorem Condition.holds_upload {c : Condition} {o : Object} (h : c.holds o = true) :
    o.upload = c.upload := by
  simp only [Condition.holds, Bool.and_eq_true, beq_iff_eq] at h
  exact h.1

/-! ## The placement -/

/-- One placement: the objects under its keys, the next upload version, and
the provider's clock. -/
structure Placement (κ : Type) where
  /-- The object under each key. -/
  objects : Map κ Object
  /-- The upload version the next PUT receives. It only rises. -/
  nextUpload : Nat
  /-- The provider's clock. -/
  now : Time

/-- What a conditional DELETE does at a provider. -/
inductive DeleteClass where
  /-- Compares and deletes in one atomic step. -/
  | conditional
  /-- Has no conditional DELETE; the request is refused unexecuted. -/
  | unsupported
  /-- Accepts the request and deletes without looking at the condition. -/
  | ignored
  deriving DecidableEq, Repr

/-- A request on one key. -/
inductive Request (κ : Type) where
  /-- Write `body` under `key`, attaching `stamp` as metadata. -/
  | put (key : κ) (body : Body) (stamp : Nat)
  /-- Read the object's metadata. -/
  | head (key : κ)
  /-- Read the object if it carries the tag. -/
  | getIfMatch (key : κ) (etag : Nat)
  /-- Remove whatever is under `key`. -/
  | delete (key : κ)
  /-- Remove the object under `key` if it is the one `condition` names. -/
  | deleteIfMatch (key : κ) (condition : Condition)

/-- Whether a request can change what `key` holds. -/
def Request.writes [DecidableEq κ] (key : κ) : Request κ → Bool
  | .put k _ _ | .delete k | .deleteIfMatch k _ => decide (k = key)
  | .head _ | .getIfMatch _ _ => false

/-- The provider's answer. -/
inductive Answer where
  /-- PUT: written, with the upload version and tag issued. -/
  | stored (upload etag : Nat)
  /-- HEAD or GET: the object. -/
  | found (object : Object)
  /-- HEAD, GET, or conditional DELETE: no object under the key. -/
  | absent
  /-- DELETE: acknowledged. An unconditional DELETE answers this whether or
  not an object was there. -/
  | deleted
  /-- GET or conditional DELETE: the object is not the one named. -/
  | preconditionFailed
  /-- Conditional DELETE at a provider that has none. -/
  | unsupported
  deriving DecidableEq, Repr

section Apply

variable [DecidableEq κ]

/-- The placement after a PUT. -/
def Placement.write (p : Placement κ) (key : κ) (body : Body) (stamp : Nat) : Placement κ :=
  { p with
    objects := p.objects.set key (Object.ofUpload body stamp p.nextUpload p.now)
    nextUpload := p.nextUpload + 1 }

/-- The placement after removing `key`. -/
def Placement.remove (p : Placement κ) (key : κ) : Placement κ :=
  { p with objects := p.objects.erase key }

/-- The placement after its clock advances. -/
def Placement.advance (p : Placement κ) (elapsed : Nat) : Placement κ :=
  { p with now := p.now + elapsed }

/-- What each request answers and does at a provider of the given class. -/
def apply (cls : DeleteClass) (p : Placement κ) : Request κ → Answer × Placement κ
  | .put key body stamp => (.stored p.nextUpload body.digest, p.write key body stamp)
  | .head key =>
    match p.objects key with
    | some o => (.found o, p)
    | none => (.absent, p)
  | .getIfMatch key etag =>
    match p.objects key with
    | some o => if o.etag = etag then (.found o, p) else (.preconditionFailed, p)
    | none => (.absent, p)
  | .delete key => (.deleted, p.remove key)
  | .deleteIfMatch key condition =>
    match cls with
    | .conditional =>
      match p.objects key with
      | some o => if condition.holds o then (.deleted, p.remove key) else (.preconditionFailed, p)
      | none => (.absent, p)
    | .unsupported => (.unsupported, p)
    | .ignored => (.deleted, p.remove key)

/-- The placement after a list of requests, in order. -/
def run (cls : DeleteClass) (p : Placement κ) : List (Request κ) → Placement κ
  | [] => p
  | request :: rest => run cls (apply cls p request).2 rest

/-- Every upload version in use was issued before `nextUpload`. -/
def Placement.Fresh (p : Placement κ) : Prop :=
  ∀ k o, p.objects k = some o → o.upload < p.nextUpload

/-- What one request can do to a key: leave its object, remove it, or replace
it with an upload carrying the next version; and the next version never
falls. -/
theorem apply_objects (cls : DeleteClass) (p : Placement κ) (request : Request κ) :
    p.nextUpload ≤ (apply cls p request).2.nextUpload ∧
      ∀ k o, (apply cls p request).2.objects k = some o →
        p.objects k = some o ∨ p.nextUpload ≤ o.upload := by
  have removed : ∀ key, p.nextUpload ≤ (p.remove key).nextUpload ∧
      ∀ k o, (p.remove key).objects k = some o →
        p.objects k = some o ∨ p.nextUpload ≤ o.upload := by
    intro key
    refine ⟨Nat.le_refl _, fun k o h => ?_⟩
    simp only [Placement.remove, Map.erase] at h
    split at h
    · cases h
    · exact .inl h
  have kept : p.nextUpload ≤ p.nextUpload ∧
      ∀ k o, p.objects k = some o → p.objects k = some o ∨ p.nextUpload ≤ o.upload :=
    ⟨Nat.le_refl _, fun _ _ h => .inl h⟩
  cases request with
  | put key body stamp =>
    refine ⟨Nat.le_succ _, fun k o h => ?_⟩
    simp only [apply, Placement.write, Map.set] at h
    split at h
    · cases h
      exact .inr (Nat.le_refl _)
    · exact .inl h
  | head key => simp only [apply]; split <;> exact kept
  | getIfMatch key etag =>
    simp only [apply]
    split
    · split <;> exact kept
    · exact kept
  | delete key => exact removed key
  | deleteIfMatch key condition =>
    cases cls with
    | conditional =>
      simp only [apply]
      split
      · split
        · exact removed key
        · exact kept
      · exact kept
    | unsupported => exact kept
    | ignored => exact removed key

/-- Requests keep upload versions fresh. -/
theorem Placement.Fresh.apply {p : Placement κ} (fresh : p.Fresh) (cls : DeleteClass)
    (request : Request κ) : (Store.apply cls p request).2.Fresh := by
  intro k o h
  have ⟨rises, objects⟩ := apply_objects cls p request
  rcases objects k o h with before | issued
  · exact Nat.lt_of_lt_of_le (fresh k o before) rises
  · cases request with
    | put key body stamp =>
      simp only [Store.apply, Placement.write, Map.set] at h ⊢
      split at h
      · cases h
        exact Nat.lt_succ_self _
      · exact Nat.lt_succ_of_lt (fresh k o h)
    | head key =>
      have same : (Store.apply cls p (.head key)).2 = p := by
        simp only [Store.apply]; split <;> rfl
      rw [same] at h ⊢
      exact fresh k o h
    | getIfMatch key etag =>
      have same : (Store.apply cls p (.getIfMatch key etag)).2 = p := by
        simp only [Store.apply]
        split
        · split <;> rfl
        · rfl
      rw [same] at h ⊢
      exact fresh k o h
    | delete key =>
      simp only [Store.apply, Placement.remove, Map.erase] at h ⊢
      split at h
      · cases h
      · exact fresh k o h
    | deleteIfMatch key condition =>
      have old : p.objects k = some o := by
        cases cls with
        | conditional =>
          simp only [Store.apply] at h
          split at h
          · split at h
            · simp only [Placement.remove, Map.erase] at h
              split at h
              · cases h
              · exact h
            · exact h
          · exact h
        | unsupported => exact h
        | ignored =>
          simp only [Store.apply, Placement.remove, Map.erase] at h
          split at h
          · cases h
          · exact h
      exact absurd (fresh k o old) (Nat.not_lt.mpr issued)

/-- An object found under a key after a run of requests either was there
before the run or was uploaded during it, with a version the placement had
not yet issued. -/
theorem run_objects (cls : DeleteClass) (requests : List (Request κ)) (p : Placement κ) :
    p.nextUpload ≤ (run cls p requests).nextUpload ∧
      ∀ k o, (run cls p requests).objects k = some o →
        p.objects k = some o ∨ p.nextUpload ≤ o.upload := by
  induction requests generalizing p with
  | nil => exact ⟨Nat.le_refl _, fun _ _ h => .inl h⟩
  | cons request rest ih =>
    have ⟨rises, first⟩ := apply_objects cls p request
    have ⟨rises', later⟩ := ih (apply cls p request).2
    refine ⟨Nat.le_trans rises rises', fun k o h => ?_⟩
    rcases later k o h with mid | issued
    · exact first k o mid
    · exact .inr (Nat.le_trans rises issued)

/-- Requests that do not write a key leave its object as it was. -/
theorem run_untouched (cls : DeleteClass) (key : κ) (requests : List (Request κ))
    (p : Placement κ) (quiet : ∀ r ∈ requests, r.writes key = false) :
    (run cls p requests).objects key = p.objects key := by
  induction requests generalizing p with
  | nil => rfl
  | cons request rest ih =>
    have one : (apply cls p request).2.objects key = p.objects key := by
      have silent := quiet request (List.mem_cons_self ..)
      cases request with
      | put k body stamp =>
        have other : key ≠ k := fun eq => by simp [Request.writes, eq] at silent
        simp [apply, Placement.write, Map.set, other]
      | head k => simp only [apply]; split <;> rfl
      | getIfMatch k etag =>
        simp only [apply]
        split
        · split <;> rfl
        · rfl
      | delete k =>
        have other : key ≠ k := fun eq => by simp [Request.writes, eq] at silent
        simp [apply, Placement.remove, Map.erase, other]
      | deleteIfMatch k condition =>
        have other : key ≠ k := fun eq => by simp [Request.writes, eq] at silent
        cases cls with
        | conditional =>
          simp only [apply]
          split
          · split
            · simp [Placement.remove, Map.erase, other]
            · rfl
          · rfl
        | unsupported => rfl
        | ignored => simp [apply, Placement.remove, Map.erase, other]
    simp only [run]
    rw [ih _ fun r hr => quiet r (List.mem_cons_of_mem _ hr), one]

/-! ## What identifies an upload -/

/-- Uploading the same bytes twice to one key produces two objects that agree
on digest, size, and tag and differ in upload version. A reviewer holding the
tag and the size of the first cannot tell it from the second. -/
theorem identical_upload_differs (cls : DeleteClass) (p : Placement κ) (key : κ) (body : Body)
    (stamp stamp' : Nat) :
    ∃ first second,
      (apply cls p (.put key body stamp)).2.objects key = some first ∧
      (apply cls (apply cls p (.put key body stamp)).2 (.put key body stamp')).2.objects key =
        some second ∧
      first.digest = second.digest ∧ first.size = second.size ∧ first.etag = second.etag ∧
      first.upload ≠ second.upload := by
  refine ⟨Object.ofUpload body stamp p.nextUpload p.now,
    Object.ofUpload body stamp' (p.nextUpload + 1) p.now, ?_, ?_, rfl, rfl, rfl, ?_⟩
  · simp [apply, Placement.write]
  · simp [apply, Placement.write]
  · simp [Object.ofUpload]

/-- GET with `If-Match` returns only an object carrying the tag asked for. -/
theorem getIfMatch_exact {cls : DeleteClass} {p : Placement κ} {key : κ} {etag : Nat}
    {o : Object} (h : (apply cls p (.getIfMatch key etag)).1 = .found o) :
    p.objects key = some o ∧ o.etag = etag := by
  simp only [apply] at h
  split at h
  · rename_i found present
    split at h
    · rename_i same
      cases h
      exact ⟨present, same⟩
    · cases h
  · cases h

/-- A conditional delete whose condition does not hold of the current object
answers `preconditionFailed` and changes nothing. -/
theorem conditional_delete_exact {p : Placement κ} {key : κ} {o : Object} {c : Condition}
    (present : p.objects key = some o) (differs : c.holds o = false) :
    apply .conditional p (.deleteIfMatch key c) = (.preconditionFailed, p) := by
  simp [apply, present, differs]

/-- A conditional delete that names a reviewed object never removes a
replacement. Whatever requests reach the placement after the review, at a
provider of any class, if the key then holds a different object, the delete
is refused and the object stays. A byte-identical replacement is a different
object: it carries a later upload version. -/
theorem conditional_delete_spares_replacement {p : Placement κ} (fresh : p.Fresh) {key : κ}
    {reviewed : Object} (seen : p.objects key = some reviewed) (cls : DeleteClass)
    (since : List (Request κ)) {current : Object}
    (now : (run cls p since).objects key = some current) (replaced : current ≠ reviewed) :
    apply .conditional (run cls p since) (.deleteIfMatch key reviewed.condition) =
      (.preconditionFailed, run cls p since) := by
  refine conditional_delete_exact now ?_
  rcases (run_objects cls since p).2 key current now with same | issued
  · exact absurd (Option.some.inj (same.symm.trans seen)) replaced
  · have older := fresh key reviewed seen
    cases held : reviewed.condition.holds current with
    | false => rfl
    | true =>
      have equal : current.upload = reviewed.upload := Condition.holds_upload held
      exact absurd equal (by omega)

/-- A reviewer that compares only tag and size, as an inventory that recorded
no upload version must. -/
def sameEtagSize (reviewed current : Object) : Bool :=
  reviewed.etag == current.etag && reviewed.size == current.size

/-- Tag and size do not identify an upload: after the reviewed object is
replaced by the same bytes, the comparison still accepts, although the object
is a different upload. -/
theorem etag_size_accepts_replacement (cls : DeleteClass) (p : Placement κ) (key : κ)
    (body : Body) (stamp stamp' : Nat) :
    ∃ reviewed replacement,
      (apply cls p (.put key body stamp)).2.objects key = some reviewed ∧
      (apply cls (apply cls p (.put key body stamp)).2 (.put key body stamp')).2.objects key =
        some replacement ∧
      sameEtagSize reviewed replacement = true ∧ reviewed.upload ≠ replacement.upload := by
  obtain ⟨first, second, h₁, h₂, _, size, etag, upload⟩ :=
    identical_upload_differs cls p key body stamp stamp'
  exact ⟨first, second, h₁, h₂, by simp [sameEtagSize, size, etag], upload⟩

/-! ## Deleting without a provider condition -/

/-- Read, compare, delete, as three separate steps: the reader takes HEAD,
other parties' requests `between` reach the placement, and then, if the
object HEAD showed was the one `c` names, an unconditional DELETE is sent.
This is the only deletion available at a provider with no conditional
DELETE. -/
def splitDelete (cls : DeleteClass) (p : Placement κ) (key : κ) (c : Condition)
    (between : List (Request κ)) : Answer × Placement κ :=
  match (apply cls p (.head key)).1 with
  | .found o =>
    if c.holds o then apply cls (run cls p between) (.delete key)
    else (.preconditionFailed, run cls p between)
  | _ => (.absent, run cls p between)

/-- With every writer of the key held behind the reader, read, compare,
delete is a conditional delete: when no request between the read and the
delete writes the key, the answer and the resulting placement are those of an
atomic conditional delete sent after those requests. The hypothesis is the
serializing guard of `Hub.Effect`. -/
theorem split_delete_serialized (cls : DeleteClass) (p : Placement κ) (key : κ) (c : Condition)
    (between : List (Request κ)) (serialized : ∀ r ∈ between, r.writes key = false) :
    splitDelete cls p key c between =
      apply .conditional (run cls p between) (.deleteIfMatch key c) := by
  have same := run_untouched cls key between p serialized
  cases present : p.objects key with
  | none => simp [splitDelete, apply, present, same]
  | some o =>
    cases held : c.holds o <;> simp [splitDelete, apply, present, same, held]

/-- The placement the two counterexamples start from: key `0` holds the
reviewed upload of `body`. -/
def reviewedPlacement (body : Body) : Placement Nat :=
  (apply .unsupported ⟨Map.empty, 0, 0⟩ (.put 0 body 0)).2

/-- Without the serializing guard, read, compare, delete is not a conditional
delete. A writer replaces the reviewed object with identical bytes between
the read and the delete; the sequence deletes the replacement, and a
conditional delete would have refused. -/
theorem split_delete_unserialized :
    ∃ (p : Placement Nat) (reviewed : Object) (between : List (Request Nat)),
      p.objects 0 = some reviewed ∧
      (splitDelete .unsupported p 0 reviewed.condition between).2.objects 0 = none ∧
      (apply .conditional (run .unsupported p between) (.deleteIfMatch 0 reviewed.condition)).1 =
        .preconditionFailed := by
  refine ⟨reviewedPlacement ⟨7, 3⟩, Object.ofUpload ⟨7, 3⟩ 0 0 0, [.put 0 ⟨7, 3⟩ 1], ?_, ?_, ?_⟩
  · decide
  · decide
  · decide

/-- Reading and then deleting removes a replacement. The reviewer reads the
key and finds the reviewed object; a writer then uploads the same bytes
again; the reviewer's unconditional delete removes the new upload, which
nobody reviewed. -/
theorem read_then_delete_removes_replacement :
    ∃ (p : Placement Nat) (reviewed replacement : Object),
      (apply .unsupported p (.head 0)).1 = .found reviewed ∧
      (apply .unsupported p (.put 0 ⟨7, 3⟩ 1)).2.objects 0 = some replacement ∧
      replacement.upload ≠ reviewed.upload ∧
      (apply .unsupported (apply .unsupported p (.put 0 ⟨7, 3⟩ 1)).2 (.delete 0)).2.objects 0 =
        none := by
  refine ⟨reviewedPlacement ⟨7, 3⟩, Object.ofUpload ⟨7, 3⟩ 0 0 0, Object.ofUpload ⟨7, 3⟩ 1 1 0,
    ?_, ?_, ?_, ?_⟩
  · decide
  · decide
  · decide
  · decide

end Apply

/-! ## Listing -/

/-- Whether a listing with the given lag must show `key`: the key holds an
object written at least `lag` ago by the provider's clock. -/
def mustList (p : Placement κ) (lag : Nat) (key : κ) : Bool :=
  match p.objects key with
  | some o => decide (o.written + lag ≤ p.now)
  | none => false

/-- A valid LIST answer under a listing lag: it shows every key `mustList`
names and shows no key that holds nothing. It may show or omit a key whose
object is younger than the lag. A caller that needs to know about a key it
cannot wait for sends HEAD. -/
def Listing (p : Placement κ) (lag : Nat) (keys : List κ) : Prop :=
  (∀ k, mustList p lag k = true → k ∈ keys) ∧ ∀ k ∈ keys, (p.objects k).isSome

/-- A listing shows a key whose object has been there for the lag. -/
theorem listing_shows_settled {p : Placement κ} {lag : Nat} {keys : List κ} {key : κ}
    {o : Object} (valid : Listing p lag keys) (present : p.objects key = some o)
    (old : o.written + lag ≤ p.now) : key ∈ keys :=
  valid.1 key (by simp [mustList, present, old])

/-- A listing may omit everything young: for a placement whose objects were
all written less than the lag ago, the empty listing is a valid answer.
Absence from a listing proves nothing about a recent write. -/
theorem listing_may_omit_fresh (p : Placement κ) (lag : Nat)
    (young : ∀ k o, p.objects k = some o → p.now < o.written + lag) : Listing p lag [] := by
  refine ⟨fun k must => ?_, fun k member => nomatch member⟩
  simp only [mustList] at must
  split at must
  · rename_i o present
    exact absurd (of_decide_eq_true must) (Nat.not_le.mpr (young k o present))
  · cases must

/-! ## The capability probe -/

section Probe

/-- Whether a HEAD answer shows the object with the given version and tag. -/
def showsUpload (answer : Answer) (upload etag : Nat) : Bool :=
  match answer with
  | .found o => o.upload == upload && o.etag == etag
  | _ => false

/-- The conditional-delete capability probe. `run` sends one request to the
store under test; `key` is a key reserved for the probe that nothing else
uses; `a` and `b` are two small bodies with different digests, so their tags
differ. The store passes only if every answer is right:

1. PUT `a`: stored, version `v₁`, tag `e₁`;
2. PUT `b`: stored, version `v₂ ≠ v₁`, tag `e₂ ≠ e₁`;
3. DELETE if version `v₂` and tag `e₁` (the current version with the
   previous tag): `preconditionFailed`;
4. HEAD: the object with version `v₂` and tag `e₂` is still there;
5. DELETE if version `v₂` and tag `e₂`: `deleted`;
6. HEAD: `absent`.

Whatever the answers, the probe ends by sending an unconditional DELETE for
its own key. If `a` and `b` have the same digest the probe fails without
sending anything. -/
def probe (run : σ → Request κ → Answer × σ) (s : σ) (key : κ) (a b : Body) (stamp : Nat) :
    Bool × σ :=
  if a.digest = b.digest then (false, s)
  else
    let (r₁, s) := run s (.put key a stamp)
    let (r₂, s) := run s (.put key b stamp)
    match r₁, r₂ with
    | .stored v₁ e₁, .stored v₂ e₂ =>
      let (r₃, s) := run s (.deleteIfMatch key ⟨v₂, e₁⟩)
      let (r₄, s) := run s (.head key)
      let (r₅, s) := run s (.deleteIfMatch key ⟨v₂, e₂⟩)
      let (r₆, s) := run s (.head key)
      (v₁ != v₂ && e₁ != e₂ && r₃ == .preconditionFailed && showsUpload r₄ v₂ e₂ &&
        r₅ == .deleted && r₆ == .absent, (run s (.delete key)).2)
    | _, _ => (false, (run s (.delete key)).2)

/-- A probe with only the positive case: write, delete with the right
condition, check absence. It is here to show why the negative case is
required. -/
def positiveProbe (run : σ → Request κ → Answer × σ) (s : σ) (key : κ) (a : Body) (stamp : Nat) :
    Bool × σ :=
  let (r₁, s) := run s (.put key a stamp)
  match r₁ with
  | .stored v e =>
    let (r₂, s) := run s (.deleteIfMatch key ⟨v, e⟩)
    let (r₃, s) := run s (.head key)
    (r₂ == .deleted && r₃ == .absent, (run s (.delete key)).2)
  | _ => (false, (run s (.delete key)).2)

variable [DecidableEq κ]

/-- A provider with an atomic conditional delete passes the probe. -/
theorem probe_accepts_conditional (p : Placement κ) (key : κ) (a b : Body) (stamp : Nat)
    (distinct : a.digest ≠ b.digest) :
    (probe (apply .conditional) p key a b stamp).1 = true := by
  have distinct' : ¬b.digest = a.digest := fun eq => distinct eq.symm
  simp [probe, distinct, distinct', apply, Placement.write, Placement.remove, Condition.holds,
    Object.ofUpload, showsUpload]

/-- A provider that ignores the condition fails the probe: asked to delete
the current version on the previous tag, it deletes. -/
theorem probe_rejects_ignored (p : Placement κ) (key : κ) (a b : Body) (stamp : Nat) :
    (probe (apply .ignored) p key a b stamp).1 = false := by
  by_cases same : a.digest = b.digest
  · simp [probe, same]
  · simp [probe, same, apply]

/-- A provider with no conditional delete fails the probe. -/
theorem probe_rejects_unsupported (p : Placement κ) (key : κ) (a b : Body) (stamp : Nat) :
    (probe (apply .unsupported) p key a b stamp).1 = false := by
  by_cases same : a.digest = b.digest
  · simp [probe, same]
  · simp [probe, same, apply]

/-- A probe without the negative case accepts a provider that ignores the
condition. Observing that a correctly conditioned delete removed the object
shows nothing about what an incorrectly conditioned one would have done. -/
theorem positiveProbe_accepts_ignored (p : Placement κ) (key : κ) (a : Body) (stamp : Nat) :
    (positiveProbe (apply .ignored) p key a stamp).1 = true := by
  simp [positiveProbe, apply, Placement.write, Placement.remove]

/-- The probe cleans up after itself at a provider of any class: its own key
is absent afterwards and every other key holds what it held. -/
theorem probe_leaves_keys (cls : DeleteClass) (p : Placement κ) (key : κ) (a b : Body)
    (stamp : Nat) (distinct : a.digest ≠ b.digest) (k : κ) :
    (probe (apply cls) p key a b stamp).2.objects k = if k = key then none else p.objects k := by
  have distinct' : ¬b.digest = a.digest := fun eq => distinct eq.symm
  by_cases same : k = key
  · cases cls
    · simp [probe, distinct, distinct', apply, Placement.write, Placement.remove,
        Condition.holds, Object.ofUpload, Map.erase, same]
    · simp [probe, distinct, apply, Placement.write, Placement.remove, Map.erase, same]
    · simp [probe, distinct, apply, Placement.write, Placement.remove, Map.erase, same]
  · cases cls
    · simp [probe, distinct, distinct', apply, Placement.write, Placement.remove,
        Condition.holds, Object.ofUpload, Map.erase, Map.set, same]
    · simp [probe, distinct, apply, Placement.write, Placement.remove, Map.erase, Map.set, same]
    · simp [probe, distinct, apply, Placement.write, Placement.remove, Map.erase, Map.set, same]

end Probe

end Hub.Store
