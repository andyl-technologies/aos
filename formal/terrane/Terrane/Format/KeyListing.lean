import Terrane.Format.Keys

/-!
# Listing keys by prefix

A program finds keys with LIST by prefix. This module names the prefixes
Terrane lists by and proves what each listing returns, so that a listing
never needs filtering afterwards and never leaks a key of another domain.
The key grammar is `Terrane.Format.Keys`; the definitions here live in the
same namespace.

```text
public/  |  private/<name>/        everything one domain owns (domainPrefix)
<domain>/refs/                     every ref of a domain      (refsPrefix)
<domain>/packs/                    every pack and index       (packsPrefix)
gc/trash/                          every tombstone            (trashPrefix)
```

A prefix always ends in `/`, so it matches whole components only:
`private/a/` is not a prefix of any key of the domain `private/ab`. A
gateway that serves one domain lists and signs URLs under that domain's
prefix only. The collector's keys lie under `gc/`, outside every domain's
prefix, so listing or copying a domain never returns the collector's state.

## Theorems

* `listed_iff`: a key lies under a component prefix exactly when its
  components begin with that prefix's components.
* `list_domain`: a domain's prefix holds exactly that domain's packs,
  indexes, refs, and logs.
* `list_refs`, `list_packs`, `list_trash`: what each collector listing
  returns.
* `log_order`: the log keys of one ref sort as text in the order of their
  sequence numbers, so a LIST returns them oldest first.
-/

namespace Terrane.Format.Keys

open Terrane.Domains (Domain)

/-! ## Prefixes -/

/-- The text every key under the given leading components begins with: the
components joined with `/`, then one more `/`. -/
def listPrefix (front : List Bytes) : Bytes :=
  Refs.join front ++ [0x2F]

/-- The prefix of everything a domain owns: `public/` or `private/<name>/`. -/
def domainPrefix (d : Domain) : Bytes :=
  listPrefix (domainParts d)

/-- The prefix a collector lists to find every ref of a domain. -/
def refsPrefix (d : Domain) : Bytes :=
  listPrefix (domainParts d ++ [refsPart])

/-- The prefix a collector lists to find every pack and index of a domain. -/
def packsPrefix (d : Domain) : Bytes :=
  listPrefix (domainParts d ++ [packsPart])

/-- The prefix a collector lists to find every tombstone: `gc/trash/`. -/
def trashPrefix : Bytes :=
  listPrefix [gcPart, trashPart]

/-- Joining two non-empty component lists puts one `/` between them. -/
theorem join_append : ∀ {front back : List Bytes}, front ≠ [] → back ≠ [] →
    Refs.join (front ++ back) = Refs.join front ++ 0x2F :: Refs.join back
  | [], _, ne, _ => absurd rfl ne
  | [_], [], _, ne => absurd rfl ne
  | [_], _ :: _, _, _ => rfl
  | first :: second :: rest, back, _, ne => by
    have tail := join_append (front := second :: rest) (List.cons_ne_nil _ _) ne
    simp only [List.cons_append] at tail ⊢
    simp only [Refs.join, tail, List.append_assoc, List.cons_append]

/-- Text that begins with slash-free components and a `/` splits into those
components and the split of the rest. -/
theorem split_join_append : ∀ {front : List Bytes} (tail : Bytes), front ≠ [] → NoSlash front →
    Refs.split (Refs.join front ++ 0x2F :: tail) = front ++ Refs.split tail
  | [], _, ne, _ => absurd rfl ne
  | [only], tail, _, clean => by
    simpa [Refs.join] using Refs.split_append tail (clean only List.mem_cons_self)
  | first :: second :: rest, tail, _, clean => by
    have inner := split_join_append (front := second :: rest) tail (List.cons_ne_nil _ _)
      fun c mem => clean c (List.mem_cons_of_mem _ mem)
    simp only [Refs.join, List.append_assoc, List.cons_append]
    rw [Refs.split_append _ (clean first List.mem_cons_self), inner]
    rfl

/-- A valid key's text begins with a component prefix exactly when its
components begin with the prefix's components and go on. A LIST by such a
prefix therefore returns the keys below those components and no others; in
particular `private/a/` never matches a key of `private/ab`. -/
theorem listed_iff {front : List Bytes} {key : Key} (valid : key.valid = true)
    (nonempty : front ≠ []) (clean : NoSlash front) :
    listPrefix front <+: render key ↔ ∃ back, back ≠ [] ∧ key.parts = front ++ back := by
  constructor
  · rintro ⟨tail, same⟩
    have split := congrArg Refs.split same
    rw [split_render valid, listPrefix, List.append_assoc, List.singleton_append,
      split_join_append tail nonempty clean] at split
    exact ⟨Refs.split tail, Refs.split_ne_nil tail, split.symm⟩
  · rintro ⟨back, more, parts⟩
    refine ⟨Refs.join back, ?_⟩
    rw [render, parts, join_append nonempty more, listPrefix, List.append_assoc,
      List.singleton_append]

/-- The keys whose components begin with a domain's path, and what follows
the path in each. -/
theorem split_domain {key : Key} {d : Domain} {tail : List Bytes}
    (parts : key.parts = domainParts d ++ tail) :
    (∃ id, key = .pack d id ∧ tail = [packsPart, fan id, hexId id ++ packSuffix]) ∨
      (∃ id, key = .index d id ∧ tail = [packsPart, fan id, hexId id ++ indexSuffix]) ∨
      (∃ name, key = .ref d name ∧ tail = refsPart :: nameParts name) ∨
      (∃ name seq, key = .log d name seq ∧
        tail = logsPart :: (nameParts name ++ [seqText seq])) := by
  have outside : ∀ {first : Bytes} {rest : List Bytes}, first ≠ publicPart → first ≠ privatePart →
      first :: rest ≠ domainParts d ++ tail := fun notPublic notPrivate same =>
    (domainParts_head same).elim notPublic notPrivate
  cases key with
  | store => exact absurd parts (outside (by decide) (by decide))
  | probe => exact absurd parts (outside (by decide) (by decide))
  | lease => exact absurd parts (outside (by decide) (by decide))
  | tombstone d' id => exact absurd parts (outside (by decide) (by decide))
  | pack d' id =>
    obtain ⟨rfl, rfl⟩ := domainParts_append_inj parts
    exact .inl ⟨id, rfl, rfl⟩
  | index d' id =>
    obtain ⟨rfl, rfl⟩ := domainParts_append_inj parts
    exact .inr (.inl ⟨id, rfl, rfl⟩)
  | ref d' name =>
    obtain ⟨rfl, rfl⟩ := domainParts_append_inj parts
    exact .inr (.inr (.inl ⟨name, rfl, rfl⟩))
  | log d' name seq =>
    obtain ⟨rfl, rfl⟩ := domainParts_append_inj parts
    exact .inr (.inr (.inr ⟨name, seq, rfl, rfl⟩))

/-- Listing with a domain's prefix returns that domain's packs, indexes,
refs, and log entries, and no key of any other domain or of the collector. -/
theorem list_domain {key : Key} {d : Domain} (valid : key.valid = true)
    (named : domainValid d = true) : domainPrefix d <+: render key ↔ key.domain? = some d := by
  rw [domainPrefix, listed_iff valid (domainParts_ne_nil d) (domainParts_noSlash named)]
  constructor
  · rintro ⟨back, -, parts⟩
    rcases split_domain parts with ⟨_, rfl, -⟩ | ⟨_, rfl, -⟩ | ⟨_, rfl, -⟩ | ⟨_, _, rfl, -⟩ <;> rfl
  · intro owner
    cases key <;> simp only [Key.domain?, Option.some.injEq, reduceCtorEq] at owner <;> subst owner
    all_goals exact ⟨_, List.cons_ne_nil _ _, rfl⟩

/-- Listing with a domain's refs prefix returns exactly that domain's refs. -/
theorem list_refs {key : Key} {d : Domain} (valid : key.valid = true)
    (named : domainValid d = true) : refsPrefix d <+: render key ↔ ∃ name, key = .ref d name := by
  have clean : NoSlash (domainParts d ++ [refsPart]) :=
    (domainParts_noSlash named).append (.cons (by decide) .nil)
  rw [refsPrefix, listed_iff valid (by simp) clean]
  constructor
  · rintro ⟨back, -, parts⟩
    rw [List.append_assoc] at parts
    rcases split_domain parts with ⟨_, -, tail⟩ | ⟨_, -, tail⟩ | ⟨name, rfl, -⟩ | ⟨_, _, -, tail⟩
    · exact absurd (List.cons.inj tail).1 (by decide)
    · exact absurd (List.cons.inj tail).1 (by decide)
    · exact ⟨name, rfl⟩
    · exact absurd (List.cons.inj tail).1 (by decide)
  · rintro ⟨name, rfl⟩
    exact ⟨nameParts name, List.cons_ne_nil _ _, by simp [Key.parts]⟩

/-- Listing with a domain's packs prefix returns exactly that domain's packs
and indexes. -/
theorem list_packs {key : Key} {d : Domain} (valid : key.valid = true)
    (named : domainValid d = true) :
    packsPrefix d <+: render key ↔ ∃ id, key = .pack d id ∨ key = .index d id := by
  have clean : NoSlash (domainParts d ++ [packsPart]) :=
    (domainParts_noSlash named).append (.cons (by decide) .nil)
  rw [packsPrefix, listed_iff valid (by simp) clean]
  constructor
  · rintro ⟨back, -, parts⟩
    rw [List.append_assoc] at parts
    rcases split_domain parts with ⟨id, rfl, -⟩ | ⟨id, rfl, -⟩ | ⟨_, -, tail⟩ | ⟨_, _, -, tail⟩
    · exact ⟨id, .inl rfl⟩
    · exact ⟨id, .inr rfl⟩
    · exact absurd (List.cons.inj tail).1 (by decide)
    · exact absurd (List.cons.inj tail).1 (by decide)
  · rintro ⟨id, rfl | rfl⟩
    · exact ⟨[fan id, hexId id ++ packSuffix], List.cons_ne_nil _ _, by simp [Key.parts]⟩
    · exact ⟨[fan id, hexId id ++ indexSuffix], List.cons_ne_nil _ _, by simp [Key.parts]⟩

/-- Listing with `gc/trash/` returns exactly the tombstones. -/
theorem list_trash {key : Key} (valid : key.valid = true) :
    trashPrefix <+: render key ↔ ∃ d id, key = .tombstone d id := by
  have clean : NoSlash [gcPart, trashPart] := .cons (by decide) (.cons (by decide) .nil)
  rw [trashPrefix, listed_iff valid (List.cons_ne_nil _ _) clean]
  constructor
  · rintro ⟨back, -, parts⟩
    have notPublic : gcPart ≠ publicPart := by decide
    have notPrivate : gcPart ≠ privatePart := by decide
    have inDomain : ∀ (d : Domain) (rest : List Bytes),
        domainParts d ++ rest ≠ [gcPart, trashPart] ++ back := by
      intro d rest same
      exact (domainParts_head same.symm).elim notPublic notPrivate
    cases key with
    | store => exact absurd (List.cons.inj parts).1 (by decide)
    | probe => exact absurd (List.cons.inj parts).1 (by decide)
    | lease => exact absurd (List.cons.inj (List.cons.inj parts).2).1 (by decide)
    | tombstone d id => exact ⟨d, id, rfl⟩
    | pack d id => exact absurd parts (inDomain d _)
    | index d id => exact absurd parts (inDomain d _)
    | ref d name => exact absurd parts (inDomain d _)
    | log d name seq => exact absurd parts (inDomain d _)
  · rintro ⟨d, id, rfl⟩
    exact ⟨domainParts d ++ [hexId id], by simp, rfl⟩

/-- The log keys of one ref sort as text in the order of their sequence
numbers. -/
theorem log_order (d : Domain) (name : Refs.Name) {a b : Nat} (ha : a < seqLimit)
    (hb : b < seqLimit) : render (.log d name a) < render (.log d name b) ↔ a < b := by
  have shape : ∀ seq, render (.log d name seq) =
      (Refs.join (domainParts d ++ logsPart :: nameParts name) ++ [0x2F]) ++ seqText seq := by
    intro seq
    have joined := join_append (front := domainParts d ++ logsPart :: nameParts name)
      (back := [seqText seq]) (by simp) (List.cons_ne_nil _ _)
    simp only [render, Key.parts]
    simpa [Refs.join, List.append_assoc] using joined
  refine order_iff (form := fun seq => render (.log d name seq)) (bound := seqLimit) ?_ ha hb
  intro a b ha hb lt
  simp only [shape]
  exact append_lt_append _ ((seq_order ha hb).mpr lt)

end Terrane.Format.Keys
