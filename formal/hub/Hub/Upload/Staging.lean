import Hub.Upload.Session

/-!
# Staging: capabilities, parts, and verification

A direct upload's bytes go from the client to a private *staging* key, one
per session and placement, never to the final key. This module specifies the
two things that make that safe to allow: what a delegated capability can do,
and what the Hub believes about the staged bytes.

## Capabilities

The only capability a client ever holds is a presigned request to upload one
numbered part of one multipart upload at its own session's staging key,
valid until `grantExpiry`: the admission's expiry or the capability
lifetime, whichever is first. `issue` builds it and `Capability.authorizes`
is the provider's check. The client is never given a capability to create,
complete, or abort the upload, nor any request at all against a final key
(`issued_only_parts`, `never_final`, `never_lifecycle`, `other_session`).
Creating, completing, aborting, and copying are effects the Hub performs
itself, recorded in the journal (`Hub.Upload.Journal`) and, for the final
key, sent by its guard (`Hub.Effect`).

## Parts and the closed object

While the upload is open the client may send a part again; the provider
keeps the last bytes received for each part number. Closing the upload
assembles the object from the parts held at that moment.

**The Hub trusts the closed object and nothing else.** `verify` reads the
closed object and compares it with what was admitted. Whatever a client
uploaded, re-uploaded, or reported, a part that differs from the admitted
content at the moment of closing makes verification fail
(`late_part_caught`), and a successful verification says exactly that the
closed object is the admitted content (`verify_iff`).

**Closing must end the capabilities.** The promotion copies the closed
object after it was verified, so the closed object must not change in
between. That is a requirement on the provider, stated as the flag
`qualified`: at a qualified provider a part request against a completed
upload has no effect, whatever capability it carries (`closed_frozen`), and
so what is copied is what was verified (`verified_then_copied`). At a
provider without the property, a part sent under a still-valid capability
after verification changes the object that is then promoted
(`unqualified_corrupts`). A placement may be used for direct uploads only at
a provider qualified for this.

## Theorems

* `issued_only_parts`: an issued capability authorizes only an in-time upload of
  its own part at its own session's staging key.
* `never_final`, `never_lifecycle`, `other_session`: it authorizes no request at
  a final key, no create, complete, abort, copy, put, or delete, and nothing at
  another session's staging key.
* `issued_ends_with_admission`: it is refused at or after the admission's expiry.
* `verify_iff`: verification succeeds exactly when the closed object is the admitted content.
* `late_part_caught`: a part that differs from the admitted content when staging
  closes fails verification.
* `closed_frozen`, `verified_then_copied`: at a qualified provider nothing
  changes a closed object, so the bytes copied are the bytes verified.
* `unqualified_corrupts`: at an unqualified provider a late part changes the
  object after it was verified.
-/

namespace Hub.Upload.Staging

/-! ## Capabilities -/

/-- An object key at the provider. -/
inductive Key where
  /-- The private staging key of a session. -/
  | staging (session : Nat)
  /-- A final key that readers are served from. -/
  | final (object : Nat)
  deriving DecidableEq, Repr

/-- What a provider request does. -/
inductive Verb where
  /-- Upload one part of a multipart upload. -/
  | uploadPart
  /-- Create a multipart upload. -/
  | createUpload
  /-- Complete a multipart upload. -/
  | completeUpload
  /-- Abort a multipart upload. -/
  | abortUpload
  /-- Write an object. -/
  | putObject
  /-- Copy an object into the key. -/
  | copyObject
  /-- Delete an object. -/
  | deleteObject
  deriving DecidableEq, Repr

/-- A delegated capability: one presigned request shape. -/
structure Capability where
  /-- The key it is signed for. -/
  key : Key
  /-- The request it is signed for. -/
  verb : Verb
  /-- The part number it is signed for. -/
  part : Nat
  /-- When the signature stops being accepted, on the provider's clock. -/
  expires : Nat
  deriving DecidableEq, Repr

/-- A request arriving at the provider. -/
structure Request where
  /-- The key addressed. -/
  key : Key
  /-- What it does. -/
  verb : Verb
  /-- The part number it carries. -/
  part : Nat
  /-- The provider's clock when it arrives. -/
  arrives : Nat
  deriving DecidableEq, Repr

/-- The capability the Hub issues for one part of one session at `issued`. -/
def issue (tm : Timing) (session part issued admissionExpires : Nat) : Capability :=
  { key := .staging session, verb := .uploadPart, part,
    expires := grantExpiry tm issued admissionExpires }

/-- The provider's check of a request against a capability. -/
def Capability.authorizes (c : Capability) (q : Request) : Bool :=
  decide (q.key = c.key) && decide (q.verb = c.verb) && decide (q.part = c.part) &&
    decide (q.arrives < c.expires)

variable {tm : Timing} {session part issued admissionExpires : Nat} {q : Request}

/-- An issued capability authorizes only an upload of its own part at its
own session's staging key, before it expires. -/
theorem issued_only_parts
    (authorized : (issue tm session part issued admissionExpires).authorizes q = true) :
    q.key = .staging session ∧ q.verb = .uploadPart ∧ q.part = part ∧
      q.arrives < grantExpiry tm issued admissionExpires := by
  simp only [Capability.authorizes, Bool.and_eq_true] at authorized
  obtain ⟨⟨⟨key, verb⟩, number⟩, time⟩ := authorized
  exact ⟨of_decide_eq_true key, of_decide_eq_true verb, of_decide_eq_true number,
    of_decide_eq_true time⟩

/-- No issued capability authorizes any request at a final key. -/
theorem never_final (object : Nat) (final : q.key = .final object) :
    (issue tm session part issued admissionExpires).authorizes q = false := by
  simp [Capability.authorizes, issue, final]

/-- No issued capability authorizes creating, completing, or aborting an
upload, or writing, copying, or deleting an object. -/
theorem never_lifecycle (other : q.verb ≠ .uploadPart) :
    (issue tm session part issued admissionExpires).authorizes q = false := by
  simp [Capability.authorizes, issue, other]

/-- No issued capability authorizes a request at another session's staging
key. -/
theorem other_session {other : Nat} (differs : other ≠ session) (key : q.key = .staging other) :
    (issue tm session part issued admissionExpires).authorizes q = false := by
  simp [Capability.authorizes, issue, key, differs]

/-- An issued capability is refused at or after the admission's expiry. -/
theorem issued_ends_with_admission (late : admissionExpires ≤ q.arrives) :
    (issue tm session part issued admissionExpires).authorizes q = false := by
  have bound := grantExpiry_le_admission tm issued admissionExpires
  have expired : ¬q.arrives < grantExpiry tm issued admissionExpires := by omega
  simp [Capability.authorizes, issue, expired]

/-! ## The staging upload -/

/-- A staging upload at the provider. A part's bytes are one number; the
object's bytes are the list of its parts' bytes. -/
structure Upload where
  /-- The bytes held for each part, in part order. -/
  parts : List Nat
  /-- The assembled object, once the upload is completed. -/
  closed : Option (List Nat)
  deriving DecidableEq, Repr

/-- A part request arriving at the provider under a valid capability. While
the upload is open it replaces that part's bytes. Once the upload is closed,
a qualified provider ignores it; an unqualified one lets it change the
object. -/
def putPart (qualified : Bool) (u : Upload) (index content : Nat) : Upload :=
  if u.closed.isSome && qualified then u
  else { parts := u.parts.set index content, closed := u.closed.map (·.set index content) }

/-- The provider completes the upload: the object is assembled from the
parts held now. Completing again changes nothing. -/
def close (u : Upload) : Upload :=
  { u with closed := some (u.closed.getD u.parts) }

/-- Verification: read the closed object and compare it with the admitted
content. -/
def verify (declared : List Nat) (u : Upload) : Bool :=
  decide (u.closed = some declared)

/-- What a promotion copies to the final key: the closed object as it is at
that moment. -/
def promoted (u : Upload) : Option (List Nat) :=
  u.closed

/-- Verification succeeds exactly when the closed object is the admitted
content. It reads nothing a client reported. -/
theorem verify_iff (declared : List Nat) (u : Upload) :
    verify declared u = true ↔ u.closed = some declared := by
  simp [verify]

/-- A part whose bytes differ from the admitted content at the moment the
upload is closed makes verification fail, whether it arrived before or after
the client asked to complete. -/
theorem late_part_caught {qualified : Bool} {u : Upload} («open» : u.closed = none)
    {index content : Nat} {declared : List Nat} (inside : index < u.parts.length)
    (differs : declared[index]? ≠ some content) :
    verify declared (close (putPart qualified u index content)) = false := by
  simp only [verify, close, putPart, «open», Option.isSome_none, Bool.false_and,
    Bool.false_eq_true, ite_false, Option.map_none, Option.getD_none, decide_eq_false_iff_not,
    Option.some.injEq]
  intro same
  apply differs
  rw [← same]
  simp [inside]

/-- At a qualified provider a part request leaves a closed upload exactly as
it was. -/
theorem closed_frozen {u : Upload} (closed : u.closed.isSome = true) (index content : Nat) :
    putPart true u index content = u := by
  simp [putPart, closed]

/-- At a qualified provider, what is promoted after any number of late part
requests is what was verified. -/
theorem verified_then_copied {declared : List Nat} {u : Upload}
    (verified : verify declared u = true) (late : List (Nat × Nat)) :
    promoted (late.foldl (fun upload request => putPart true upload request.1 request.2) u) =
      some declared := by
  have closed := (verify_iff declared u).mp verified
  induction late with
  | nil => exact closed
  | cons request rest ih =>
    simp only [List.foldl_cons]
    rw [closed_frozen (by simp [closed])]
    exact ih

/-- At a provider that lets a part request change a completed upload, a late
part sent after verification changes what is promoted: the final key would
receive bytes that were never verified. -/
theorem unqualified_corrupts :
    let u : Upload := close ⟨[10, 20], none⟩
    verify [10, 20] u = true ∧ promoted (putPart false u 1 99) = some [10, 99] := by
  decide

end Hub.Upload.Staging
