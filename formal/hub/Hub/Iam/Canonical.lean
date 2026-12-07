import Hub.Iam.Kernel

/-!
# Canonical scope keys

A scope crosses a process boundary as a string: in a membership row, in a
credential row, and in the claims of every bearer. Authorization compares
scopes for equality, so the string form must name each scope exactly once. If
two spellings named one scope, a revocation that matched one spelling would
miss the other; if one spelling named two scopes, a grant would leak.

This module proves that the grammar of `Scope.parse` is exactly the image of
`Scope.name`:

* every scope whose identifier fits in 128 bits parses back from its own name
  (`Scope.parse_name`);
* a key that parses is the name of the scope it parses to, character for
  character (`Scope.name_parse`), so no scope has a second accepted spelling;
* a key that is not the name of a scope parses to nothing, and a claim or a
  grant read from such a key authorizes nothing
  (`noncanonical_claim_denied`, `noncanonical_grant_ignored`).

## Design decisions

**The reader is the only gate.** A scope enters the kernel only through
`Scope.parse` (`Claims.ofKey` for a bearer's claim, `Grant.ofKey` for a stored
membership). Nothing normalizes a key first: an uppercase digit, a short
identifier, a slug, or surrounding white space is not repaired, it is
refused. Repairing would give one scope several accepted spellings, which is
the property this module exists to exclude.

**Identifiers are 128 bits.** `Scope.name` prints the low 128 bits of the
identifier as 32 digits. `Scope.Canonical` says the identifier has no higher
bits. Every scope a reader returns is canonical (`Scope.parse_canonical`), so
the truncation is never observable on a value that came from storage or from
a bearer.

## What an implementer must do

* Parse every scope key with the one closed grammar and treat a failure as
  "no scope": a claim with such a scope covers nothing, a membership row with
  such a scope is skipped.
* Never compare scope keys case-insensitively, trim them, or pad them.
* Mint identifiers below `2 ^ 128`.

## Theorems

* `position_sound`: a found position is in range and holds the character.
* `hexValue_hexDigit`, `hexDigit_hexValue`: the sixteen digits and the values
  below sixteen correspond one to one.
* `hexNumber_hexDigitsOf`, `hexDigitsOf_hexNumber`, `length_hexDigitsOf`:
  printing a number's low digits and reading them back are inverse.
* `parseHex_renderHex`, `renderHex_parseHex`, `length_renderHex`: the same for
  the most-significant-first form the key uses.
* `splitColon_append`, `splitColon_sound`: a key splits at its first colon and
  only there.
* `ScopeKind.parse_name`, `ScopeKind.name_parse`: the four kind names
  correspond one to one with the kinds.
* `Scope.parse_name_low`: a scope's name parses to the scope with the low 128
  bits of its identifier.
* `Scope.parse_name`: a canonical scope parses back from its name.
* `Scope.name_parse`: a key that parses is the name of what it parses to.
* `Scope.parse_canonical`: a parsed scope is canonical.
* `Scope.parse_eq_some_iff`: a key parses to a scope exactly when the scope is
  canonical and the key is its name.
* `Scope.name_injective`: two canonical scopes with one name are one scope.
* `tokenAllows_ofKey`: a claim read from a key covers a request only when the
  key is the name of the target or of one of its ancestors.
* `noncanonical_claim_denied`: a claim whose scope key is no scope's name
  authorizes nothing.
* `allow_ofKeys`: grants read from keys allow a request only through a key
  that is the name of an ancestor.
* `noncanonical_grant_ignored`: a membership whose scope key is no scope's
  name is dropped by the reader.
* `respelled_keys_refused`: uppercase digits, a short identifier, a slug, a
  second colon, and padding are each refused.
* `ScopeKind.name_plain`: a kind's name contains no colon.
* `Scope.name_toList`: the characters of a resource scope's name are its kind,
  a colon, and 32 digits.
* `Scope.resource_name_ne_instance`: no resource scope is named `instance`.
-/

namespace Hub.Iam

/-! ## Hexadecimal digits -/

/-- A found position is inside the list and holds the character looked for. -/
theorem position_sound {c : Char} {digits : List Char} {index : Nat}
    (found : position c digits = some index) :
    index < digits.length ∧ digits.getD index '0' = c := by
  induction digits generalizing index with
  | nil => simp [position] at found
  | cons d rest ih =>
    simp only [position] at found
    split at found
    · next same =>
      cases found
      simp [same]
    · obtain ⟨earlier, held, rfl⟩ := Option.map_eq_some_iff.mp found
      have ⟨bound, same⟩ := ih held
      exact ⟨by simp only [List.length_cons]; omega, by simpa using same⟩

/-- Each value below sixteen is the value of its own digit. -/
theorem hexValue_hexDigit {value : Nat} (small : value < 16) :
    hexValue (hexDigit value) = some value := by
  have all : ∀ digit : Fin 16, hexValue (hexDigit digit.val) = some digit.val := by decide
  exact all ⟨value, small⟩

/-- A character with a hexadecimal value is the digit of that value, and the
value is below sixteen. -/
theorem hexDigit_hexValue {c : Char} {value : Nat} (valued : hexValue c = some value) :
    value < 16 ∧ hexDigit value = c :=
  position_sound valued

/-- Printing a number's digits gives exactly as many as asked for. -/
theorem length_hexDigitsOf (width value : Nat) : (hexDigitsOf width value).length = width := by
  induction width generalizing value with
  | zero => rfl
  | succ width ih => simp [hexDigitsOf, ih]

/-- Reading back the `width` low digits of a number gives the number modulo
`16 ^ width`. -/
theorem hexNumber_hexDigitsOf (width value : Nat) :
    hexNumber (hexDigitsOf width value) = some (value % 16 ^ width) := by
  induction width generalizing value with
  | zero => simp [hexDigitsOf, hexNumber, Nat.mod_one]
  | succ width ih =>
    have small : value % 16 < 16 := Nat.mod_lt _ (by decide)
    simp only [hexDigitsOf, hexNumber, hexValue_hexDigit small, ih, Option.some.injEq]
    rw [Nat.pow_succ, Nat.mul_comm (16 ^ width) 16, Nat.mod_mul]
    omega

/-- Digits that read as a number are that number's digits, and the number has
no more digits than were read. -/
theorem hexDigitsOf_hexNumber {digits : List Char} {value : Nat}
    (read : hexNumber digits = some value) :
    hexDigitsOf digits.length value = digits ∧ value < 16 ^ digits.length := by
  induction digits generalizing value with
  | nil =>
    simp only [hexNumber, Option.some.injEq] at read
    subst read
    exact ⟨rfl, by decide⟩
  | cons c rest ih =>
    simp only [hexNumber] at read
    split at read
    · next digit higher valued rest_read =>
      cases read
      have ⟨small, same⟩ := hexDigit_hexValue valued
      have ⟨printed, bound⟩ := ih rest_read
      refine ⟨?_, ?_⟩
      · simp only [List.length_cons, hexDigitsOf]
        have low : (higher * 16 + digit) % 16 = digit := by omega
        have high : (higher * 16 + digit) / 16 = higher := by omega
        rw [low, high, same, printed]
      · simp only [List.length_cons, Nat.pow_succ]
        omega
    · contradiction

/-- A key's identifier has exactly the width printed. -/
theorem length_renderHex (width value : Nat) : (renderHex width value).length = width := by
  simp [renderHex, length_hexDigitsOf]

/-- Parsing a printed identifier gives the number modulo `16 ^ width`. -/
theorem parseHex_renderHex (width value : Nat) :
    parseHex (renderHex width value) = some (value % 16 ^ width) := by
  simp [parseHex, renderHex, hexNumber_hexDigitsOf]

/-- Digits that parse are the printed form of the number they parse to: an
identifier has one spelling. -/
theorem renderHex_parseHex {digits : List Char} {value : Nat}
    (parsed : parseHex digits = some value) :
    renderHex digits.length value = digits ∧ value < 16 ^ digits.length := by
  have ⟨printed, bound⟩ := hexDigitsOf_hexNumber parsed
  simp only [List.length_reverse] at printed bound
  exact ⟨by simp [renderHex, printed], bound⟩

/-! ## Splitting a key -/

/-- A key made of a colon-free prefix, a colon, and a rest splits into the
prefix and the rest. -/
theorem splitColon_append {kind rest : List Char} (plain : ∀ c ∈ kind, c ≠ ':') :
    splitColon (kind ++ ':' :: rest) = some (kind, rest) := by
  induction kind with
  | nil => simp [splitColon]
  | cons c more ih =>
    have other : c ≠ ':' := plain c (by simp)
    have later := ih fun d mem => plain d (by simp [mem])
    simp [splitColon, other, later]

/-- A key that splits is its two parts joined by one colon. -/
theorem splitColon_sound {key kind rest : List Char} (split : splitColon key = some (kind, rest)) :
    key = kind ++ ':' :: rest := by
  induction key generalizing kind with
  | nil => simp [splitColon] at split
  | cons c more ih =>
    simp only [splitColon] at split
    split at split
    · next colon =>
      cases split
      simp [colon]
    · obtain ⟨parts, held, same⟩ := Option.map_eq_some_iff.mp split
      cases same
      rw [ih (kind := parts.1) held]
      rfl

/-! ## Scope kinds -/

/-- Every kind parses from its own name. -/
theorem ScopeKind.parse_name (kind : ScopeKind) : ScopeKind.parse kind.name = some kind := by
  cases kind <;> decide

/-- A name that parses to a kind is that kind's name. -/
theorem ScopeKind.name_parse {name : String} {kind : ScopeKind}
    (parsed : ScopeKind.parse name = some kind) : kind.name = name := by
  have matched := List.find?_some parsed
  simpa using matched

/-- No kind name contains a colon. -/
theorem ScopeKind.name_plain (kind : ScopeKind) : ∀ c ∈ kind.name.toList, c ≠ ':' := by
  cases kind <;> decide

/-! ## The round trip -/

/-- A scope whose identifier fits in 128 bits. Every scope a reader returns is
canonical. -/
def Scope.Canonical : Scope → Prop
  | .instance => True
  | .resource _ id => id < 16 ^ 32

/-- Whether a scope is canonical is decided by one comparison. -/
instance (scope : Scope) : Decidable scope.Canonical := by
  cases scope <;> simp only [Scope.Canonical] <;> infer_instance

/-- The characters of a resource scope's name. -/
theorem Scope.name_toList (kind : ScopeKind) (id : Nat) :
    (Scope.resource kind id).name.toList = kind.name.toList ++ ':' :: renderHex 32 id := by
  simp [Scope.name, String.toList_append, String.toList_ofList]

/-- The name of a resource scope is never the name of the instance. -/
theorem Scope.resource_name_ne_instance (kind : ScopeKind) (id : Nat) :
    (Scope.resource kind id).name ≠ "instance" := by
  intro same
  have chars := congrArg String.toList same
  rw [Scope.name_toList] at chars
  have colon : ':' ∈ "instance".toList := by
    rw [← chars]
    simp
  exact absurd colon (by decide)

/-- A scope's name parses to the scope with the low 128 bits of its
identifier. -/
theorem Scope.parse_name_low (kind : ScopeKind) (id : Nat) :
    Scope.parse (Scope.resource kind id).name = some (.resource kind (id % 16 ^ 32)) := by
  simp only [Scope.parse, Scope.resource_name_ne_instance, ite_false, Scope.parseChars,
    Scope.name_toList, splitColon_append (ScopeKind.name_plain kind), length_renderHex,
    String.ofList_toList, ScopeKind.parse_name, Option.bind_some, parseHex_renderHex,
    Option.map_some, ite_true]

/-- A canonical scope parses back from its own name. -/
theorem Scope.parse_name {scope : Scope} (canonical : scope.Canonical) :
    Scope.parse scope.name = some scope :=
  match scope, canonical with
  | .instance, _ => rfl
  | .resource kind id, fits => by rw [Scope.parse_name_low, Nat.mod_eq_of_lt fits]

/-- A key that parses is, character for character, the name of the scope it
parses to: no scope has a second accepted spelling. -/
theorem Scope.name_parse {key : String} {scope : Scope} (parsed : Scope.parse key = some scope) :
    scope.name = key ∧ scope.Canonical := by
  unfold Scope.parse at parsed
  split at parsed
  · next same =>
    cases parsed
    exact ⟨same.symm, trivial⟩
  · unfold Scope.parseChars at parsed
    split at parsed
    · next kind id split =>
      split at parsed
      · next wide =>
        obtain ⟨parsedKind, kindParsed, rest⟩ := Option.bind_eq_some_iff.mp parsed
        obtain ⟨value, valueParsed, rfl⟩ := Option.map_eq_some_iff.mp rest
        have ⟨printed, bound⟩ := renderHex_parseHex valueParsed
        rw [wide] at printed bound
        refine ⟨?_, bound⟩
        have named := ScopeKind.name_parse kindParsed
        have chars := splitColon_sound split
        rw [← String.ofList_toList (s := key), chars, ← String.ofList_toList
          (s := (Scope.resource parsedKind value).name), Scope.name_toList, printed, named,
          String.toList_ofList]
      · contradiction
    · contradiction

/-- Every scope a reader returns is canonical. -/
theorem Scope.parse_canonical {key : String} {scope : Scope}
    (parsed : Scope.parse key = some scope) : scope.Canonical :=
  (Scope.name_parse parsed).2

/-- A key parses to a scope exactly when the scope is canonical and the key is
its name. The accepted keys are therefore exactly the names of canonical
scopes, each accepted for one scope. -/
theorem Scope.parse_eq_some_iff {key : String} {scope : Scope} :
    Scope.parse key = some scope ↔ scope.Canonical ∧ scope.name = key :=
  ⟨fun parsed => ⟨(Scope.name_parse parsed).2, (Scope.name_parse parsed).1⟩,
    fun ⟨canonical, named⟩ => named ▸ Scope.parse_name canonical⟩

/-- Two canonical scopes with the same name are the same scope. -/
theorem Scope.name_injective {first second : Scope} (canonicalFirst : first.Canonical)
    (canonicalSecond : second.Canonical) (same : first.name = second.name) : first = second := by
  have parsed := Scope.parse_name canonicalFirst
  rw [same, Scope.parse_name canonicalSecond] at parsed
  exact (Option.some.inj parsed).symm

/-! ## A key that is not canonical authorizes nothing -/

/-- The claims of a bearer as read from its wire form: the scope key is
parsed, and a key that names no scope leaves the claim without a scope. -/
def Claims.ofKey (key : String) (perms : List Permission) : Claims :=
  { scope := Scope.parse key, perms := perms }

/-- A membership as read from storage, or nothing when its scope key names no
scope. -/
def Grant.ofKey (key : String) (role : Role) : Option Grant :=
  (Scope.parse key).map fun scope => (scope, role)

/-- The grants read from stored memberships. A row whose scope key names no
scope is skipped. -/
def grantsOfKeys (rows : List (String × Role)) : List Grant :=
  rows.filterMap fun row => Grant.ofKey row.1 row.2

/-- A claim read from a key covers a request only when the key is exactly the
name of the target or of one of its ancestors. -/
theorem tokenAllows_ofKey {key : String} {perms : List Permission} {permission : Permission}
    {ctx : Context} (covered : tokenAllows (Claims.ofKey key perms) permission ctx = true) :
    ∃ scope ∈ ctx.ancestors, scope.Canonical ∧ scope.name = key := by
  obtain ⟨⟨scope, parsed, within⟩, _⟩ := tokenAllows_iff.mp covered
  have ⟨named, canonical⟩ := Scope.name_parse (key := key) parsed
  exact ⟨scope, within, canonical, named⟩

/-- A claim whose scope key is not the name of any scope authorizes nothing,
whatever the credential stores and whatever its owner is granted. -/
theorem noncanonical_claim_denied {key : String} (foreign : ∀ scope : Scope, scope.name ≠ key)
    (grants : List Grant) (stored perms : List Permission) (permission : Permission)
    (ctx : Context) : authorize grants stored (Claims.ofKey key perms) permission ctx = false := by
  cases decided : authorize grants stored (Claims.ofKey key perms) permission ctx with
  | false => rfl
  | true =>
    obtain ⟨scope, _, _, named⟩ := tokenAllows_ofKey (authorize_within_claims decided)
    exact absurd named (foreign scope)

/-- Grants read from keys allow a request only through a row whose key is
exactly the name of the target or of one of its ancestors and whose role
confers the permission. -/
theorem allow_ofKeys {rows : List (String × Role)} {permission : Permission} {ctx : Context}
    (allowed : allow (grantsOfKeys rows) permission ctx = true) :
    ∃ row ∈ rows, ∃ scope ∈ ctx.ancestors, scope.Canonical ∧ scope.name = row.1 ∧
      permission ∈ roleGrants row.2 := by
  obtain ⟨grant, held, within, conferred⟩ := allow_iff.mp allowed
  simp only [grantsOfKeys, List.mem_filterMap, Grant.ofKey, Option.map_eq_some_iff] at held
  obtain ⟨row, mem, scope, parsed, rfl⟩ := held
  have ⟨named, canonical⟩ := Scope.name_parse parsed
  exact ⟨row, mem, scope, within, canonical, named, conferred⟩

/-- A membership whose scope key is not the name of any scope is dropped by
the reader, so it can justify nothing. -/
theorem noncanonical_grant_ignored {key : String} (foreign : ∀ scope : Scope, scope.name ≠ key)
    (role : Role) : Grant.ofKey key role = none := by
  cases parsed : Scope.parse key with
  | none => simp [Grant.ofKey, parsed]
  | some scope => exact absurd (Scope.name_parse parsed).1 (foreign scope)

/-- The canonical key of organization 1, and five respellings of it that a
lenient reader might accept: uppercase digits, a short identifier, a slug, a
trailing second part, and a leading space. The first parses; none of the
others does. -/
theorem respelled_keys_refused :
    Scope.parse "org:0000000000000000000000000000000a" = some (.resource .org 10) ∧
      Scope.parse "org:0000000000000000000000000000000A" = none ∧
      Scope.parse "org:a" = none ∧
      Scope.parse "org:acme" = none ∧
      Scope.parse "org:0000000000000000000000000000000a:x" = none ∧
      Scope.parse " org:0000000000000000000000000000000a" = none ∧
      Scope.parse "Instance" = none := by
  decide

end Hub.Iam
