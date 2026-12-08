import Hub.Control.Plan
import Hub.Control.Webhook

/-!
# Canonical bytes: what the confirmation hash and the webhook signature cover

A reviewer confirms a plan by its *confirmation hash*, and a subscriber
verifies a delivery by its *signature*. Both are a cryptographic function of
some bytes. The function is a parameter of this model (`Hub.Control.Plan` is
parametric in `digest`, `Hub.Control.Webhook.verify` in `mac`); the bytes are
not. This module fixes the bytes, so that two implementations hash and sign
the same thing, and proves the one property the encoding itself owes: **two
different plans never have the same canonical bytes**, and neither do two
different deliveries. With that, the only assumption left under
`Hub.Control.Plan.commit_is_what_was_reviewed` is the hash function's
collision resistance on byte strings (`digest_collisionFree`), and the only
assumption left under `Hub.Control.Webhook.retimed_replay_refused` is the
MAC's (`mac_collisionFree`).

## The encoding

Every field is self-delimiting, so no separator is needed and no field's
content can be mistaken for structure.

```text
 num(n)    = k, d1 .. dk       n in base 256, least significant byte first,
                               k the number of digits (k = 1 for n < 256)
 blob(b)   = num(len b), b     a byte string with its length
 token     = num(incarnation), num(revision)
 change    = 0, blob(key), num(id), blob(value)          create
           | 1, blob(key), token, blob(value)            update
           | 2, blob(key), token                         delete
 plan      = 1, blob(actor), num(actor incarnation), num(expires),
             num(count), change .. change
 delivery  = 1, num(delivery id), num(timestamp), blob(body)
```

The leading `1` is the format version: a later format starts with a different
byte, so bytes of one format are never bytes of another. Strings are their
UTF-8 bytes. A plan's changes are encoded in the plan's order, which is part
of what was reviewed.

The confirmation hash is `SHA-256(plan bytes)`. The delivery signature is
`HMAC-SHA-256(webhook secret, delivery bytes)`. The reference executable
prints the bytes, in hexadecimal, and compares bytes; it computes no hash.

## Why not text with separators

Joining fields with a separator is not injective when a field may contain
the separator: `separator_join_collides` gives two different field lists with
the same joined bytes. A resource key or a value containing the separator
would let two different plans share a confirmation hash, and a reviewer who
confirmed one would have confirmed the other.

## What is assumed

The encoders of keys, values, actors, and bodies into bytes are injective
(for strings, that UTF-8 encoding is injective). The hash and the MAC are
parameters; their collision resistance is a hypothesis of the two corollaries
and of nothing else.

## Theorems

* `digits_injective`, `num_delimited`, `blob_delimited`, `changes_delimited`:
  each piece of the encoding is self-delimiting.
* `Delimited.injective`: a self-delimiting encoder is injective.
* `encodeChange_delimited`, `encodePlan_delimited`.
* `encodePlan_injective`: two different plans never share canonical bytes.
* `digest_collisionFree`: a hash that is collision-free on bytes gives a
  confirmation digest that is collision-free on plans.
* `encodeDelivery_injective`: two different deliveries never share signed
  bytes.
* `mac_collisionFree`: a keyed tag that is collision-free on bytes gives a
  MAC that is collision-free on deliveries.
* `bodyOnly_tag_is_no_delivery_tag`: during a migration that sends both
  signatures, the body-only tag is a valid tag of no delivery in this format.
* `separator_join_collides`: separator-joined text is not injective.
-/

namespace Hub.Control.Canonical

/-! ## Self-delimiting encoders -/

/-- An encoder is self-delimiting when an encoding followed by anything
determines both the value and what follows. -/
def Delimited {τ : Type} (enc : τ → List Nat) : Prop :=
  ∀ a b r r', enc a ++ r = enc b ++ r' → a = b ∧ r = r'

/-- A self-delimiting encoder is injective. -/
theorem Delimited.injective {τ : Type} {enc : τ → List Nat} (delimited : Delimited enc)
    {a b : τ} (same : enc a = enc b) : a = b :=
  (delimited a b [] [] (by rw [same])).1

/-- A number in base 256, least significant digit first. Never empty. -/
def digits (n : Nat) : List Nat :=
  if h : n < 256 then [n] else n % 256 :: digits (n / 256)
decreasing_by omega

/-- A number has at least one digit. -/
theorem digits_ne_nil (n : Nat) : digits n ≠ [] := by
  rw [digits]
  split <;> simp

/-- Different numbers have different digits. -/
theorem digits_injective : ∀ n m, digits n = digits m → n = m := by
  intro n
  induction n using Nat.strongRecOn with
  | _ n ih =>
    intro m same
    rw [digits.eq_1 n, digits.eq_1 m] at same
    by_cases hn : n < 256 <;> by_cases hm : m < 256
    · simpa [hn, hm] using same
    · simp only [hn, hm, ↓reduceDIte, List.cons.injEq] at same
      exact absurd same.2.symm (digits_ne_nil _)
    · simp only [hn, hm, ↓reduceDIte, List.cons.injEq] at same
      exact absurd same.2 (digits_ne_nil _)
    · simp only [hn, hm, ↓reduceDIte, List.cons.injEq] at same
      have := ih (n / 256) (by omega) (m / 256) same.2
      omega

/-- A number: its digit count, then its digits. -/
def num (n : Nat) : List Nat :=
  (digits n).length :: digits n

/-- A number is self-delimiting. -/
theorem num_delimited : Delimited num := by
  intro a b r r' same
  simp only [num, List.cons_append, List.cons.injEq] at same
  obtain ⟨same, rest⟩ := List.append_inj same.2 same.1
  exact ⟨digits_injective a b same, rest⟩

/-- A byte string: its length, then its bytes. -/
def blob (bytes : List Nat) : List Nat :=
  num bytes.length ++ bytes

/-- A byte string is self-delimiting. -/
theorem blob_delimited : Delimited blob := by
  intro a b r r' same
  simp only [blob, List.append_assoc] at same
  obtain ⟨length, rest⟩ := num_delimited _ _ _ _ same
  exact List.append_inj rest length

/-- The concatenated encodings of a list's members. -/
def each {τ : Type} (enc : τ → List Nat) (items : List τ) : List Nat :=
  items.flatMap enc

/-- Lists of equal length whose members are self-delimiting are determined by
their concatenated encodings. -/
theorem each_delimited {τ : Type} {enc : τ → List Nat} (delimited : Delimited enc) :
    ∀ (a b : List τ) (r r' : List Nat), a.length = b.length →
      each enc a ++ r = each enc b ++ r' → a = b ∧ r = r'
  | [], [], _, _, _, same => ⟨rfl, same⟩
  | [], _ :: _, _, _, length, _ => nomatch length
  | _ :: _, [], _, _, length, _ => nomatch length
  | x :: xs, y :: ys, r, r', length, same => by
    simp only [each, List.flatMap_cons, List.append_assoc] at same
    obtain ⟨head, rest⟩ := delimited _ _ _ _ same
    obtain ⟨tail, last⟩ :=
      each_delimited delimited xs ys r r' (by simpa using length) rest
    exact ⟨by rw [head, tail], last⟩

/-- A list: its length, then its members. -/
def counted {τ : Type} (enc : τ → List Nat) (items : List τ) : List Nat :=
  num items.length ++ each enc items

/-- A list of self-delimiting members is self-delimiting. -/
theorem changes_delimited {τ : Type} {enc : τ → List Nat} (delimited : Delimited enc) :
    Delimited (counted enc) := by
  intro a b r r' same
  simp only [counted, List.append_assoc] at same
  obtain ⟨length, rest⟩ := num_delimited _ _ _ _ same
  exact each_delimited delimited a b r r' length rest

/-! ## Plans -/

open Hub.Control

/-- How the abstract fields of a plan become bytes: keys, values, and actors.
For strings these are the UTF-8 bytes. -/
structure Fields (κ ν α : Type) where
  /-- The bytes of a resource key. -/
  key : κ → List Nat
  /-- The bytes of a resource value. -/
  value : ν → List Nat
  /-- The bytes of an actor's identity. -/
  actor : α → List Nat

/-- The field encoders lose nothing: different keys, values, and actors have
different bytes. -/
structure Fields.Injective {κ ν α : Type} (f : Fields κ ν α) : Prop where
  /-- Different keys have different bytes. -/
  key : ∀ a b, f.key a = f.key b → a = b
  /-- Different values have different bytes. -/
  value : ∀ a b, f.value a = f.value b → a = b
  /-- Different actors have different bytes. -/
  actor : ∀ a b, f.actor a = f.actor b → a = b

variable {κ ν α : Type}

/-- The canonical bytes of a version token. -/
def encodeToken (t : Version.Token) : List Nat :=
  num t.incarnation ++ num t.revision

/-- The canonical bytes of one write: a tag, then its fields. -/
def encodeChange (f : Fields κ ν α) : Version.Event κ ν → List Nat
  | .create key id value => 0 :: (blob (f.key key) ++ (num id ++ blob (f.value value)))
  | .update key expected value =>
    1 :: (blob (f.key key) ++ (encodeToken expected ++ blob (f.value value)))
  | .delete key expected => 2 :: (blob (f.key key) ++ encodeToken expected)

/-- A version token is self-delimiting. -/
theorem encodeToken_delimited : Delimited encodeToken := by
  intro a b r r' same
  simp only [encodeToken, List.append_assoc] at same
  obtain ⟨incarnation, rest⟩ := num_delimited _ _ _ _ same
  obtain ⟨revision, last⟩ := num_delimited _ _ _ _ rest
  cases a
  cases b
  simp only at incarnation revision
  exact ⟨by rw [incarnation, revision], last⟩

/-- One write is self-delimiting: its bytes determine its kind, key, expected
version or new identity, and value. -/
theorem encodeChange_delimited {f : Fields κ ν α} (injective : f.Injective) :
    Delimited (encodeChange f) := by
  intro a b r r' same
  cases a <;> cases b <;>
    simp only [encodeChange, List.cons_append, List.append_assoc, List.cons.injEq,
      Nat.reduceEqDiff, false_and, true_and] at same
  · obtain ⟨key, rest⟩ := blob_delimited _ _ _ _ same
    obtain ⟨id, rest⟩ := num_delimited _ _ _ _ rest
    obtain ⟨value, last⟩ := blob_delimited _ _ _ _ rest
    exact ⟨by rw [injective.key _ _ key, id, injective.value _ _ value], last⟩
  · obtain ⟨key, rest⟩ := blob_delimited _ _ _ _ same
    obtain ⟨token, rest⟩ := encodeToken_delimited _ _ _ _ rest
    obtain ⟨value, last⟩ := blob_delimited _ _ _ _ rest
    exact ⟨by rw [injective.key _ _ key, token, injective.value _ _ value], last⟩
  · obtain ⟨key, rest⟩ := blob_delimited _ _ _ _ same
    obtain ⟨token, last⟩ := encodeToken_delimited _ _ _ _ rest
    exact ⟨by rw [injective.key _ _ key, token], last⟩

/-- The canonical bytes of a plan: the format version, the actor and its
incarnation, the expiry, and the change set in order. These are the bytes
the confirmation hash is computed over. -/
def encodePlan (f : Fields κ ν α) (b : Plan.Body κ ν α) : List Nat :=
  1 :: (blob (f.actor b.actor) ++ (num b.incarnation ++ (num b.expires ++
    counted (encodeChange f) b.changes)))

/-- A plan is self-delimiting. -/
theorem encodePlan_delimited {f : Fields κ ν α} (injective : f.Injective) :
    Delimited (encodePlan f) := by
  intro a b r r' same
  simp only [encodePlan, List.cons_append, List.append_assoc, List.cons.injEq, true_and] at same
  obtain ⟨actor, rest⟩ := blob_delimited _ _ _ _ same
  obtain ⟨incarnation, rest⟩ := num_delimited _ _ _ _ rest
  obtain ⟨expires, rest⟩ := num_delimited _ _ _ _ rest
  obtain ⟨changes, last⟩ := changes_delimited (encodeChange_delimited injective) _ _ _ _ rest
  cases a
  cases b
  simp only at actor incarnation expires changes
  exact ⟨by rw [injective.actor _ _ actor, incarnation, expires, changes], last⟩

/-- **Two different plans never share canonical bytes.** Whatever the keys
and values contain, the bytes determine the actor, its incarnation, the
expiry, and every write with its expected version. -/
theorem encodePlan_injective {f : Fields κ ν α} (injective : f.Injective) {a b : Plan.Body κ ν α}
    (same : encodePlan f a = encodePlan f b) : a = b :=
  (encodePlan_delimited injective).injective same

/-- If the hash is collision-free on byte strings, the confirmation digest
`hash (encodePlan body)` is collision-free on plans. This is the hypothesis
of `Hub.Control.Plan.commit_is_what_was_reviewed`, reduced to an assumption
about the hash function alone. -/
theorem digest_collisionFree {f : Fields κ ν α} (injective : f.Injective) {hash : List Nat → Nat}
    (collisionFree : ∀ x y, hash x = hash y → x = y) :
    ∀ a b : Plan.Body κ ν α, hash (encodePlan f a) = hash (encodePlan f b) → a = b :=
  fun _ _ same => encodePlan_injective injective (collisionFree _ _ same)

/-! ## Deliveries -/

variable {β : Type}

/-- The canonical bytes of a delivery: the format version, the delivery
identity, the timestamp of this attempt, and the body. These are the bytes
the signature is computed over. -/
def encodeDelivery (body : β → List Nat) (m : Webhook.Message β) : List Nat :=
  1 :: (num m.deliveryId ++ (num m.timestamp ++ blob (body m.body)))

/-- **Two different deliveries never share signed bytes**, given that
different bodies have different bytes. A signature over these bytes cannot
be moved to another delivery identity, timestamp, or body. -/
theorem encodeDelivery_injective {body : β → List Nat}
    (injective : ∀ a b, body a = body b → a = b) {a b : Webhook.Message β}
    (same : encodeDelivery body a = encodeDelivery body b) : a = b := by
  have framed : encodeDelivery body a ++ [] = encodeDelivery body b ++ [] := by rw [same]
  simp only [encodeDelivery, List.cons_append, List.append_assoc, List.cons.injEq,
    true_and] at framed
  obtain ⟨deliveryId, rest⟩ := num_delimited _ _ _ _ framed
  obtain ⟨timestamp, rest⟩ := num_delimited _ _ _ _ rest
  obtain ⟨content, _⟩ := blob_delimited _ _ _ _ rest
  cases a
  cases b
  simp only at deliveryId timestamp content
  rw [deliveryId, timestamp, injective _ _ content]

/-- If the keyed tag is collision-free on byte strings, the MAC
`tag (encodeDelivery message)` is collision-free on deliveries. This is the
hypothesis of `Hub.Control.Webhook.retimed_replay_refused`, reduced to an
assumption about the tag function alone. -/
theorem mac_collisionFree {τ : Type} {body : β → List Nat}
    (injective : ∀ a b, body a = body b → a = b) {tag : List Nat → τ}
    (collisionFree : ∀ x y, tag x = tag y → x = y) :
    ∀ a b : Webhook.Message β,
      tag (encodeDelivery body a) = tag (encodeDelivery body b) → a = b :=
  fun _ _ same => encodeDelivery_injective injective (collisionFree _ _ same)

/-- A body that does not begin with the format version byte is not the
signed bytes of any delivery. JSON bodies begin with `{`. So while a
subscriber migrates and the Hub still sends the earlier signature over the
body alone next to this one, the body-only tag of a captured delivery is not
a valid tag of any delivery under this format: the earlier header gives a
replayer nothing against a subscriber that verifies the new one. -/
theorem bodyOnly_tag_is_no_delivery_tag {τ : Type} {body : β → List Nat} {tag : List Nat → τ}
    (collisionFree : ∀ x y, tag x = tag y → x = y) {raw : List Nat}
    (unversioned : raw.head? ≠ some 1) (m : Webhook.Message β) :
    tag raw ≠ tag (encodeDelivery body m) := by
  intro same
  exact unversioned (by rw [collisionFree _ _ same]; rfl)

/-! ## Why not separators -/

/-- Fields joined with a separator byte between them. -/
def joinWith (separator : Nat) : List (List Nat) → List Nat
  | [] => []
  | [last] => last
  | field :: rest => field ++ separator :: joinWith separator rest

/-- Separator-joined text is not injective: the fields `a/b`, `c` and the
fields `a`, `b/c` join to the same bytes. A key or value that contains the
separator makes two different plans indistinguishable to any hash. -/
theorem separator_join_collides :
    joinWith 47 [[97, 47, 98], [99]] = joinWith 47 [[97], [98, 47, 99]] ∧
      ([[97, 47, 98], [99]] : List (List Nat)) ≠ [[97], [98, 47, 99]] := by
  decide

end Hub.Control.Canonical
