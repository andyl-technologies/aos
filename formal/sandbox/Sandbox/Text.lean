/-!
# Text

The concrete parts of the model (command lines, unit properties, firewall
rules, paths) are text. Text here is a list of characters, so that every
function over it reduces in the kernel and facts about fixed strings are
checked by evaluation. `t!"..."` writes one; the executable converts to and
from `String` at its boundary.

This module fixes the three kinds of text a user or a spec supplies, and what
the daemon accepts for each:

* **Numbers** are decimal, at most 18 digits (`number?`). `decimal` prints
  one, and reading what it printed gives the number back
  (`number?_decimal`), so identifiers in paths and unit names are unambiguous
  (`decimal_injective`).
* **Names** (`validName`) are 1 to 63 characters of `a-z`, `0-9`, `-`, `.`,
  and `_`, starting with a letter or digit. A name is therefore never empty,
  never an option (`validName_not_option`), never `.` or `..`, and never
  contains a path separator (`validName_no_slash`). Sandbox names, snapshot
  names, export names, attachment names, and secret names are all names.
* **Host paths** (`validPath`) are absolute, at most 4096 characters, with no
  empty, `.`, or `..` component and no control character. The daemon never
  resolves a path a client sent with its own credentials; validity only
  rejects text that could not name what the client meant.
-/

namespace Sandbox

/-- Text: a list of characters. -/
abbrev Text := List Char

open Lean in
/-- `t!"abc"` is the text `['a', 'b', 'c']`. -/
macro:max "t!" s:str : term => do
  let chars := s.getString.toList.map Syntax.mkCharLit
  `(([$(chars.toArray),*] : List Char))

namespace Text

/-! ## Numbers -/

/-- The character of one decimal digit. -/
def digit : Nat → Char
  | 0 => '0' | 1 => '1' | 2 => '2' | 3 => '3' | 4 => '4'
  | 5 => '5' | 6 => '6' | 7 => '7' | 8 => '8' | _ => '9'

/-- The digit a character stands for. -/
def digitValue : Char → Option Nat
  | '0' => some 0 | '1' => some 1 | '2' => some 2 | '3' => some 3 | '4' => some 4
  | '5' => some 5 | '6' => some 6 | '7' => some 7 | '8' => some 8 | '9' => some 9
  | _ => none

/-- The decimal digits of a number, least significant first, taking at most
`fuel` further steps. -/
def digitsFuel : Nat → Nat → List Nat
  | 0, n => [n % 10]
  | fuel + 1, n => if n < 10 then [n] else n % 10 :: digitsFuel fuel (n / 10)

/-- The decimal digits of a number, least significant first. A number has
fewer digits than its value plus one, so the fuel never runs out. -/
def digitsRev (n : Nat) : List Nat :=
  digitsFuel n n

/-- The number a list of digits stands for, least significant first. -/
def value : List Nat → Nat
  | [] => 0
  | d :: ds => d + 10 * value ds

/-- A number in decimal, with no sign, separator, or leading zero. -/
def decimal (n : Nat) : Text :=
  (digitsRev n).reverse.map digit

/-- Reads digits, most significant first, onto `acc`. -/
def readDigits (acc : Nat) : Text → Option Nat
  | [] => some acc
  | c :: cs =>
    match digitValue c with
    | none => none
    | some d => readDigits (acc * 10 + d) cs

/-- The most digits a number may have. Every accepted number is below
`10 ^ 18` and fits in 64 bits. -/
def maxDigits : Nat := 18

/-- Reads a decimal number: one to `maxDigits` digits and nothing else. -/
def number? (text : Text) : Option Nat :=
  if text.isEmpty || maxDigits < text.length then none else readDigits 0 text

theorem digitValue_digit {d : Nat} (small : d < 10) : digitValue (digit d) = some d := by
  match d, small with
  | 0, _ | 1, _ | 2, _ | 3, _ | 4, _ | 5, _ | 6, _ | 7, _ | 8, _ | 9, _ => rfl

theorem value_digitsFuel (fuel n : Nat) (enough : n ≤ fuel) : value (digitsFuel fuel n) = n := by
  induction fuel generalizing n with
  | zero =>
    have : n = 0 := by omega
    subst this
    rfl
  | succ fuel ih =>
    unfold digitsFuel
    split
    · simp [value]
    · simp only [value]
      rw [ih (n / 10) (by omega)]
      omega

theorem value_digitsRev (n : Nat) : value (digitsRev n) = n :=
  value_digitsFuel n n (Nat.le_refl n)

theorem digitsFuel_small (fuel n : Nat) : ∀ d ∈ digitsFuel fuel n, d < 10 := by
  induction fuel generalizing n with
  | zero =>
    intro d mem
    simp only [digitsFuel, List.mem_singleton] at mem
    omega
  | succ fuel ih =>
    unfold digitsFuel
    split
    · next small => simpa using small
    · intro d mem
      rcases List.mem_cons.mp mem with rfl | mem
      · omega
      · exact ih (n / 10) d mem

theorem digitsRev_small (n : Nat) : ∀ d ∈ digitsRev n, d < 10 :=
  digitsFuel_small n n

theorem digitsFuel_length (fuel k n : Nat) (bound : n < 10 ^ (k + 1)) :
    (digitsFuel fuel n).length ≤ k + 1 := by
  induction fuel generalizing k n with
  | zero => simp [digitsFuel]
  | succ fuel ih =>
    unfold digitsFuel
    split
    · simp
    · next large =>
      cases k with
      | zero => exact absurd (by simpa using bound) large
      | succ k =>
        have : n / 10 < 10 ^ (k + 1) := by
          apply Nat.div_lt_of_lt_mul
          rw [Nat.pow_succ] at bound
          omega
        simpa using ih k (n / 10) this

theorem digitsRev_length (k n : Nat) (bound : n < 10 ^ (k + 1)) : (digitsRev n).length ≤ k + 1 :=
  digitsFuel_length n k n bound

theorem digitsRev_ne_nil (n : Nat) : digitsRev n ≠ [] := by
  unfold digitsRev
  cases n with
  | zero => simp [digitsFuel]
  | succ n =>
    unfold digitsFuel
    split <;> simp

theorem readDigits_append (acc : Nat) (xs ys : Text) :
    readDigits acc (xs ++ ys) = (readDigits acc xs).bind fun a => readDigits a ys := by
  induction xs generalizing acc with
  | nil => rfl
  | cons c cs ih =>
    simp only [List.cons_append, readDigits]
    cases digitValue c with
    | none => rfl
    | some d => exact ih _

theorem readDigits_digits (ds : List Nat) (small : ∀ d ∈ ds, d < 10) :
    readDigits 0 (ds.reverse.map digit) = some (value ds) := by
  induction ds with
  | nil => rfl
  | cons d ds ih =>
    have rest := ih fun x mem => small x (List.mem_cons_of_mem _ mem)
    have here := digitValue_digit (small d List.mem_cons_self)
    simp only [List.reverse_cons, List.map_append, List.map_cons, List.map_nil, readDigits_append,
      rest, Option.bind_some, readDigits, here, value]
    congr 1
    omega

/-- Reading a printed number gives the number back. -/
theorem number?_decimal {n : Nat} (bound : n < 10 ^ maxDigits) : number? (decimal n) = some n := by
  have length := digitsRev_length 17 n bound
  have nonempty := digitsRev_ne_nil n
  unfold number? decimal
  have notEmpty : ((digitsRev n).reverse.map digit).isEmpty = false := by
    cases h : digitsRev n with
    | nil => exact absurd h nonempty
    | cons d ds => simp
  have short : ¬maxDigits < ((digitsRev n).reverse.map digit).length := by
    simp only [List.length_map, List.length_reverse, maxDigits]
    omega
  simp only [notEmpty, Bool.false_or, decide_eq_true_eq, short, ite_false]
  rw [readDigits_digits _ (digitsRev_small n), value_digitsRev]

/-- Distinct numbers print differently. -/
theorem decimal_injective {n m : Nat} (same : decimal n = decimal m) (bound : n < 10 ^ maxDigits)
    (bound' : m < 10 ^ maxDigits) : n = m := by
  have left := number?_decimal bound
  rw [same, number?_decimal bound'] at left
  exact (Option.some.inj left).symm

/-- A printed number is digits only: it holds no separator, sign, or space. -/
theorem decimal_digits (n : Nat) : ∀ c ∈ decimal n, (digitValue c).isSome = true := by
  intro c mem
  simp only [decimal, List.mem_map, List.mem_reverse] at mem
  obtain ⟨d, inDigits, rfl⟩ := mem
  rw [digitValue_digit (digitsRev_small n d inDigits)]
  rfl

/-! ## Names -/

/-- Whether a character may start a name. -/
def nameStart (c : Char) : Bool :=
  c.isLower || c.isDigit

/-- Whether a character may appear in a name. -/
def nameChar (c : Char) : Bool :=
  nameStart c || c == '-' || c == '.' || c == '_'

/-- The most characters a name may have. -/
def maxName : Nat := 63

/-- Whether text is a name. -/
def validName (text : Text) : Bool :=
  match text with
  | [] => false
  | c :: cs => nameStart c && cs.all nameChar && decide (text.length ≤ maxName)

/-- A name contains no path separator. -/
theorem validName_no_slash {text : Text} (valid : validName text = true) : '/' ∉ text := by
  cases text with
  | nil => simp [validName] at valid
  | cons c cs =>
    simp only [validName, Bool.and_eq_true, List.all_eq_true] at valid
    intro mem
    rcases List.mem_cons.mp mem with eq | mem
    · rw [← eq] at valid
      exact absurd valid.1.1 (by decide)
    · exact absurd (valid.1.2 _ mem) (by decide)

/-- A name is never read as an option, and is neither `.` nor `..`. -/
theorem validName_not_option {text : Text} (valid : validName text = true) :
    text.head? ≠ some '-' ∧ text.head? ≠ some '.' := by
  cases text with
  | nil => simp [validName] at valid
  | cons c cs =>
    simp only [validName, Bool.and_eq_true] at valid
    constructor <;> intro eq <;> simp only [List.head?_cons, Option.some.injEq] at eq <;>
      rw [eq] at valid <;> exact absurd valid.1.1 (by decide)

/-! ## Paths -/

/-- Splits text at each separator. -/
def splitOn (sep : Char) : Text → List Text
  | [] => [[]]
  | c :: cs =>
    match splitOn sep cs with
    | [] => [[]]
    | part :: parts => if c = sep then [] :: part :: parts else (c :: part) :: parts

/-- The most characters a path may have. -/
def maxPath : Nat := 4096

/-- Whether a path component is acceptable. -/
def validComponent (part : Text) : Bool :=
  !part.isEmpty && part != t!"." && part != t!".." && part.all fun c => decide (32 ≤ c.toNat ∧ c.toNat ≠ 127)

/-- Whether text is an absolute host path in canonical form. `/` alone is
not accepted: nothing may name the whole host. -/
def validPath (text : Text) : Bool :=
  match splitOn '/' text with
  | [] :: part :: parts => (part :: parts).all validComponent && decide (text.length ≤ maxPath)
  | _ => false

/-- Whether `path` is `root` or lies beneath it, component-wise. -/
def beneath (root path : Text) : Bool :=
  (splitOn '/' root).isPrefixOf (splitOn '/' path)

/-- Joins parts with a separator. -/
def join (sep : Text) (parts : List Text) : Text :=
  sep.intercalate parts

/-! ## Path and splitting properties -/

/-- Splitting text that does not contain `sep` yields a single part equal to
the whole text. -/
theorem splitOn_no_sep {sep : Char} : ∀ {text : Text}, sep ∉ text → splitOn sep text = [text]
  | [], _ => rfl
  | c :: cs, h => by
    have hne : c ≠ sep := fun eq => h (eq ▸ List.mem_cons_self)
    have hrest : sep ∉ cs := fun mem => h (List.mem_cons_of_mem _ mem)
    simp [splitOn, splitOn_no_sep hrest, hne]

/-- Splitting `xs ++ sep :: ys` where `sep ∉ xs` puts `xs` at the head followed
by `splitOn sep ys`. -/
theorem splitOn_append_sep {sep : Char} :
    ∀ {xs ys : Text}, sep ∉ xs → splitOn sep (xs ++ sep :: ys) = xs :: splitOn sep ys
  | [], ys, _ => by
    simp only [List.nil_append, splitOn]
    cases h : splitOn sep ys with
    | nil =>
      cases ys with
      | nil => simp [splitOn] at h
      | cons c cs =>
        simp only [splitOn] at h
        split at h
        · simp at h
        · split at h <;> simp at h
    | cons p ps => simp
  | c :: cs, ys, h => by
    have hne : c ≠ sep := fun eq => h (eq ▸ List.mem_cons_self)
    have hrest : sep ∉ cs := fun mem => h (List.mem_cons_of_mem _ mem)
    simp [List.cons_append, splitOn, splitOn_append_sep hrest, hne]

/-- A valid path starts with `/`, has length at most `maxPath`, and has no
empty, `.`, or `..` component. -/
theorem validPath_parts {text : Text} (valid : validPath text = true) :
    text.length ≤ maxPath ∧
      ∃ part parts, splitOn '/' text = [] :: part :: parts ∧
        ∀ seg ∈ part :: parts,
          !seg.isEmpty = true ∧ seg ≠ t!"." ∧ seg ≠ t!".." := by
  unfold validPath at valid
  cases h : splitOn '/' text with
  | nil => simp [h] at valid
  | cons first rest =>
    cases first with
    | cons _ _ => simp [h] at valid
    | nil =>
      cases rest with
      | nil => simp [h] at valid
      | cons part parts =>
        simp only [h, Bool.and_eq_true, List.all_eq_true, decide_eq_true_eq] at valid
        refine ⟨valid.2, part, parts, rfl, fun seg mem => ?_⟩
        have hc := valid.1 seg mem
        simp only [validComponent, Bool.and_eq_true, bne_iff_ne, ne_eq] at hc
        exact ⟨hc.1.1.1, hc.1.1.2, hc.1.2⟩

/-- A valid path begins with `/`. -/
theorem validPath_starts_slash {text : Text} (valid : validPath text = true) :
    text.head? = some '/' := by
  obtain ⟨_, part, parts, hsplit, _⟩ := validPath_parts valid
  cases text with
  | nil => simp [splitOn] at hsplit
  | cons c cs =>
    by_cases hslash : c = '/'
    · subst hslash; rfl
    · simp only [splitOn] at hsplit
      cases h : splitOn '/' cs with
      | nil => simp [h] at hsplit
      | cons p ps => simp [h, hslash] at hsplit

/-- `beneath` is reflexive: every path lies beneath itself. -/
theorem beneath_refl (path : Text) : beneath path path = true := by
  have helper : ∀ xs : List Text, xs.isPrefixOf xs = true := by
    intro xs
    induction xs with
    | nil => rfl
    | cons x xs ih => simp [List.isPrefixOf, ih]
  exact helper (splitOn '/' path)

/-- `beneath` is transitive: if `b` lies beneath `a` and `c` lies beneath `b`,
then `c` lies beneath `a`. -/
theorem beneath_trans {a b c : Text} (hab : beneath a b = true) (hbc : beneath b c = true) :
    beneath a c = true := by
  have helper : ∀ xs ys zs : List Text,
      xs.isPrefixOf ys = true → ys.isPrefixOf zs = true → xs.isPrefixOf zs = true := by
    intro xs
    induction xs with
    | nil => intros; rfl
    | cons x xs ih =>
      intro ys zs h1 h2
      cases ys with
      | nil => simp [List.isPrefixOf] at h1
      | cons y ys =>
        cases zs with
        | nil => simp [List.isPrefixOf] at h2
        | cons z zs =>
          simp only [List.isPrefixOf, Bool.and_eq_true, beq_iff_eq] at h1 h2 ⊢
          exact ⟨h1.1.trans h2.1, ih ys zs h1.2 h2.2⟩
  exact helper _ _ _ hab hbc

example : number? t!"042" = some 42 := by decide
example : number? t!"" = none := by decide
example : number? t!"12a" = none := by decide
example : decimal 1205 = t!"1205" := by decide
example : validName t!"build-1.x_y" = true := by decide
example : validName t!"-rf" = false := by decide
example : validName t!".." = false := by decide
example : validName t!"a/b" = false := by decide
example : validPath t!"/home/u/src" = true := by decide
example : validPath t!"/home/../etc" = false := by decide
example : validPath t!"/" = false := by decide
example : validPath t!"relative" = false := by decide
example : beneath t!"/home/u" t!"/home/u/src" = true := by decide
example : beneath t!"/home/u" t!"/home/user" = false := by decide

end Text

end Sandbox
