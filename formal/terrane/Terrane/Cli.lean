import Terrane.Ident
import Terrane.Refs
import Terrane.Algebra
import Terrane.Authz
import Terrane.Format.Token

/-!
# The command line

`terrane` is the client program. It parses its arguments, opens a store,
and runs one command. It decides nothing about access: every request it
sends is checked again by the gateway or fails at the object store.

`commands` is the whole command line: each command's words, its positional
arguments with their kinds, and its flags. `parse` is the parser. Nothing is
accepted that the table does not declare.

## Rules

* **Command words are typed in full.** There are no abbreviations and no
  aliases. A command has one word (`commit`) or two (`token issue`), and the
  words come first on the line (`choose_exact`).
* **Flags are `--name`, `--name=value`, or `--name value`.** There are no
  single-letter flags. A flag the command does not declare is an error, as
  is a second use of a flag that is not repeatable. The global flags
  (`globalFlags`) are declared for every command.
* **A token that begins with `-` is a flag or an error**, never a positional
  argument and never the separate value of a flag. A value that begins with
  `-` is written `--name=-value`. After a bare `--` every token is a
  positional argument, verbatim (`parse_no_dash`).
* **Every value is checked by its kind** (`accepts`) before anything is read
  or sent, so a malformed ref, view, URL, or grant never reaches a store.

## Values

* A **ref** is its full name: `heads/main`, `tags/v1`, `jobs/reindex`. The
  command line refuses a ref name that contains `:`.
* A **commit** is `blake3:` and 64 lowercase hexadecimal digits.
* A **view** is `REF[:SUBDIR]` or `COMMIT[:SUBDIR]`. The subdirectory is
  entry names joined by `/`; each must be a valid entry name, so it has no
  empty component and no `.` or `..` (`view?_subdir`). With no `:SUBDIR` the
  view is the whole tree.
* A **store URL** is `file:///abs/path` (a directory), `s3://bucket/prefix`
  or `gs://bucket/prefix` (a bucket, the prefix optional), or `https://host/`
  (a gateway).
* A **domain** is `public` or the name of a private domain (1 to 63 characters
  of `a-z`, `0-9`, `.`, and `-`, satisfying `validUtf8Name`, so `.` and `..`
  are refused).

## Global flags

`--store URL` names the store, `--domain NAME` the disclosure domain
(default `public`), `--ref REF` the branch a command works on (default
`heads/main`), `--token FILE` the token and its holder key, `--selector SPEC`
the provenance selector profile, `--freshness MODE` the snapshot freshness mode
(`monotonic` or `strict:<seconds>`), and `--json` asks for output as JSON.

## Token bundle

The file passed to `--token FILE` (and referenced by `Exposure.tokenFile`,
written by `token issue --output` and `token attenuate --output`) is a
canonical CBOR two-element array (`Terrane.Cbor`):

```text
bundle = [token_cbor_bytes, holder_privkey_32B]
```

where `token_cbor_bytes` is a CBOR byte string holding the canonical CBOR
encoding of the token (`Terrane.Format.Token`) and `holder_privkey_32B` is a
32-byte CBOR byte string holding the Ed25519 holder private seed. Token bundle
files MUST be created with file mode `0600` (owner read/write only), and
clients MUST refuse to read a bundle whose group or other permission bits are
non-zero.

## Exit status

0 on success. Each class of failure has its own status (`Failure.status`),
so a script can tell a lost race from a refusal without reading the message.

Theorems:

* `commands_distinct`, `words_not_flags`, `flags_distinct`: no two commands
  share their words, no command word begins with `-`, and no command
  declares a flag twice or redeclares a global flag.
* `choose_exact`: the command chosen is the one whose words were typed.
* `parse_declared`: a parsed command line has only flags its command
  declares, each with a value exactly when it takes one, acceptable for its
  kind.
* `parse_no_dash`: unless the line contains `--`, no positional argument
  begins with `-`.
* `view?_subdir`, `view?_ref`: a parsed view's subdirectory has only valid
  entry names, and its ref is a valid ref name.
* `domain?_valid`: a parsed private domain satisfies `validUtf8Name`, so `.`
  and `..` are refused.
* `validName_component`: a valid entry name is not empty, `.`, or `..`, and
  holds no `/`.
* `Failure.status_injective`, `Failure.status_nonzero`: failure classes have
  different statuses, none of them 0.
-/

namespace Terrane.Cli

/-- Text as typed: a list of characters, so that every function over it
reduces in the kernel and facts about fixed strings are checked by
evaluation. The executable converts to and from `String` at its boundary. -/
abbrev Text := List Char

open Lean in
/-- `t!"abc"` is the text `['a', 'b', 'c']`. -/
scoped macro:max "t!" s:str : term => do
  let chars := s.getString.toList.map Syntax.mkCharLit
  `(([$(chars.toArray),*] : List Char))

/-! ## Text -/

/-- The UTF-8 bytes of text. Names in trees and refs are bytes. -/
def bytes (text : Text) : Bytes :=
  text.flatMap String.utf8EncodeChar

/-- Splits text at the first occurrence of a separator. -/
def splitFirst (sep : Char) : Text → Option (Text × Text)
  | [] => none
  | c :: cs =>
    if c = sep then some ([], cs)
    else (splitFirst sep cs).map fun (before, after) => (c :: before, after)

/-- Splits text at every occurrence of a separator. The result is never
empty and empty parts are kept. -/
def splitOn (sep : Char) : Text → List Text
  | [] => [[]]
  | c :: cs =>
    if c = sep then [] :: splitOn sep cs
    else
      match splitOn sep cs with
      | first :: rest => (c :: first) :: rest
      | [] => [[c]]

/-- The text after a fixed lead, if the text begins with it. -/
def after (lead : Text) (raw : Text) : Option Text :=
  if lead.isPrefixOf raw then some (raw.drop lead.length) else none

/-- Reads a decimal number: 1 to 18 digits and nothing else. -/
def number? (raw : Text) : Option Nat :=
  if raw.isEmpty || 18 < raw.length then none
  else raw.foldlM (fun acc c => if c.isDigit then some (acc * 10 + (c.toNat - 48)) else none) 0

/-! ## Values -/

/-- What a view shows the tree of. -/
inductive Rev where
  /-- The commit a ref names when the command runs. -/
  | ref (name : Refs.Name)
  /-- One commit. -/
  | commit (id : Digest)
  deriving DecidableEq, Repr

/-- A view as typed: a ref or commit, narrowed to a subdirectory. -/
structure View where
  /-- The ref or commit. -/
  rev : Rev
  /-- The subdirectory, from the root down. Empty for the whole tree. -/
  subdir : Path
  deriving DecidableEq, Repr

/-- Reads a ref name. A name with a `:` is refused, so that the `:` of a
view always separates the subdirectory. -/
def ref? (raw : Text) : Option Refs.Name :=
  if raw.contains ':' then none else Refs.Name.parse (bytes raw)

/-- Reads a digest: `blake3:` and 64 lowercase hexadecimal digits. -/
def digest? (raw : Text) : Option Digest :=
  Ident.parse (bytes raw)

/-- Reads a commit: `blake3:` and 64 lowercase hexadecimal digits. -/
def commit? (raw : Text) : Option Digest :=
  digest? raw

/-- Reads a ref or a commit. No ref name begins with `blake3:`, so the two
never overlap. -/
def rev? (raw : Text) : Option Rev :=
  match commit? raw with
  | some id => some (.commit id)
  | none => (ref? raw).map .ref

/-- Reads a path inside a tree: entry names joined by `/`. Every component
must be a valid entry name. -/
def treePath? (raw : Text) : Option Path :=
  if ((splitOn '/' raw).map bytes).all validName then some ((splitOn '/' raw).map bytes) else none

/-- Splits a view into its ref or commit and its subdirectory. A commit is
71 characters and holds one `:` of its own. -/
def splitView (raw : Text) : Text × Option Text :=
  if t!"blake3:".isPrefixOf raw then
    match raw.drop 71 with
    | ':' :: sub => (raw.take 71, some sub)
    | _ => (raw, none)
  else
    match splitFirst ':' raw with
    | some (head, sub) => (head, some sub)
    | none => (raw, none)

/-- Reads the subdirectory part of a view. With none, the view is the whole
tree. -/
def subdir? : Option Text → Option Path
  | none => some []
  | some sub => treePath? sub

/-- Reads a view: `REF[:SUBDIR]` or `COMMIT[:SUBDIR]`. A `:` with nothing
after it is refused. -/
def view? (raw : Text) : Option View :=
  match rev? (splitView raw).1, subdir? (splitView raw).2 with
  | some rev, some subdir => some ⟨rev, subdir⟩
  | _, _ => none

/-- A valid entry name is one path component: not empty, not `.`, not `..`,
and without `/`. -/
theorem validName_component {name : Bytes} (valid : validName name = true) :
    name ≠ [] ∧ name ≠ [0x2E] ∧ name ≠ [0x2E, 0x2E] ∧ (0x2F : UInt8) ∉ name := by
  simp only [validName, Bool.and_eq_true, decide_eq_true_eq, Bool.not_eq_true',
    bne_iff_ne, ne_eq] at valid
  obtain ⟨⟨⟨⟨⟨positive, _⟩, noSlash⟩, _⟩, notDot⟩, notDotDot⟩ := valid
  refine ⟨?_, notDot, notDotDot, ?_⟩
  · intro empty
    simp [empty] at positive
  · simpa using noSlash

/-- A path that was read holds only valid entry names. -/
theorem treePath?_valid {raw : Text} {path : Path} (h : treePath? raw = some path) :
    ∀ name ∈ path, validName name = true := by
  unfold treePath? at h
  split at h
  · next all =>
    simp only [Option.some.injEq] at h
    subst h
    exact List.all_eq_true.mp all
  · simp at h

/-- A parsed view's subdirectory holds only valid entry names: no component
is empty, `.`, or `..`, so the subdirectory cannot name anything outside the
tree. -/
theorem view?_subdir {raw : Text} {view : View} (h : view? raw = some view) :
    ∀ name ∈ view.subdir, validName name = true := by
  unfold view? at h
  cases readRev : rev? (splitView raw).1 with
  | none => simp [readRev] at h
  | some rev =>
    cases readSub : subdir? (splitView raw).2 with
    | none => simp [readRev, readSub] at h
    | some subdir =>
      simp only [readRev, readSub, Option.some.injEq] at h
      subst h
      cases typed : (splitView raw).2 with
      | none =>
        simp only [typed, subdir?, Option.some.injEq] at readSub
        subst readSub
        simp
      | some sub =>
        simp only [typed, subdir?] at readSub
        exact treePath?_valid readSub

/-- A ref name that was read is valid. -/
theorem ref?_valid {raw : Text} {name : Refs.Name} (h : ref? raw = some name) :
    name.valid = true := by
  unfold ref? at h
  split at h
  · simp at h
  · unfold Refs.Name.parse at h
    split at h
    · simp only [Option.bind_eq_some_iff] at h
      obtain ⟨space, _, body⟩ := h
      split at body
      · next valid =>
        simp only [Option.some.injEq] at body
        exact body ▸ valid
      · simp at body
    · simp at h

/-- A parsed view's ref is a valid ref name. -/
theorem view?_ref {raw : Text} {name : Refs.Name} {subdir : Path}
    (h : view? raw = some ⟨.ref name, subdir⟩) : name.valid = true := by
  unfold view? at h
  cases readRev : rev? (splitView raw).1 with
  | none => simp [readRev] at h
  | some rev =>
    cases readSub : subdir? (splitView raw).2 with
    | none => simp [readRev, readSub] at h
    | some path =>
      simp only [readRev, readSub, Option.some.injEq, View.mk.injEq] at h
      obtain ⟨isRef, _⟩ := h
      subst isRef
      unfold rev? at readRev
      split at readRev
      · simp at readRev
      · simp only [Option.map_eq_some_iff, Rev.ref.injEq] at readRev
        obtain ⟨found, parsed, same⟩ := readRev
        exact ref?_valid (same ▸ parsed)

/-- Where a store is. -/
inductive StoreUrl where
  /-- `file:///abs/path`: a directory on this machine. -/
  | file (path : Text)
  /-- `s3://bucket/prefix`: an S3 bucket and a key prefix, possibly empty. -/
  | s3 (bucket : Text) (under : Text)
  /-- `gs://bucket/prefix`: a Google Cloud Storage bucket and a key prefix,
  possibly empty. -/
  | gs (bucket : Text) (under : Text)
  /-- `https://host/`: a gateway. -/
  | gateway (host : Text)
  deriving DecidableEq, Repr

/-- A character of a host or bucket name. -/
def hostChar (c : Char) : Bool :=
  c.isLower || c.isDigit || c = '.' || c = '-'

/-- Whether `host` is a valid non-empty lowercase hostname or bucket name:
only `hostChar` characters, not `.` or `..`, and no empty dot-separated label
(rejecting leading/trailing `.` and `..`). -/
def validHost (host : Text) : Bool :=
  !host.isEmpty && host != t!"." && host != t!".." && host.all hostChar &&
    (splitOn '.' host).all fun label => !label.isEmpty

/-- Whether `authority` is a valid `host` or `host:port` gateway authority
(`validHost host` and optional decimal port in `1..65535`). -/
def validGatewayHost (authority : Text) : Bool :=
  match splitFirst ':' authority with
  | none => validHost authority
  | some (host, portText) =>
    validHost host &&
      match number? portText with
      | some port => decide (0 < port && port ≤ 65535)
      | none => false

/-- Path components with nothing to normalize: none empty, `.`, or `..`, and
no NUL. -/
def cleanParts (parts : List Text) : Bool :=
  parts.all fun part => !part.isEmpty && part != t!"." && part != t!".." && !part.contains '\x00'

/-- Reads `bucket` or `bucket/prefix`, rejecting `.`, `..`, empty, and
malformed dot-label bucket names. -/
def bucket? (rest : Text) : Option (Text × Text) :=
  let (bucket, under) : Text × Text :=
    match splitFirst '/' rest with
    | some (bucket, under) => (bucket, under)
    | none => (rest, [])
  if validHost bucket && (under.isEmpty || cleanParts (splitOn '/' under))
  then some (bucket, under) else none

/-- Reads a store URL. A directory path is absolute and already normal. A
gateway is a valid `host[:port]`, optionally with a single trailing `/`. -/
def storeUrl? (raw : Text) : Option StoreUrl :=
  match after t!"file://" raw, after t!"s3://" raw, after t!"gs://" raw, after t!"https://" raw with
  | some path, _, _, _ =>
    match path with
    | '/' :: rest => if cleanParts (splitOn '/' rest) then some (.file path) else none
    | _ => none
  | _, some rest, _, _ => (bucket? rest).map fun (bucket, under) => .s3 bucket under
  | _, _, some rest, _ => (bucket? rest).map fun (bucket, under) => .gs bucket under
  | _, _, _, some rest =>
    let host := if rest.getLast? = some '/' then rest.dropLast else rest
    if validGatewayHost host then some (.gateway host)
    else none
  | _, _, _, _ => none

/-- Whether a byte is permitted inside a private disclosure domain name
(`a-z`, `0-9`, `.`, `-`). Reuses `Domains.domainByteOk`. -/
abbrev domainByteOk : UInt8 → Bool := Domains.domainByteOk

/-- Canonical disclosure-domain validation (`Domains.Domain.valid`):
`.public` is valid; `.private name` must be `1..63` bytes of `[a-z0-9.-]`,
distinct from `"public"`, and satisfy `validUtf8Name`. -/
abbrev domainValid : Domains.Domain → Bool := Domains.Domain.valid

/-- Reads a disclosure domain: `public`, or a private domain passing the
unified `Domains.Domain.valid` rule (`1..63` bytes of `[a-z0-9.-]`,
`≠ "public"`, and `validUtf8Name`). -/
def domain? (raw : Text) : Option Domains.Domain :=
  if raw = t!"public" then some .public
  else
    let d := Domains.Domain.private (bytes raw)
    if domainValid d then some d else none

/-- Every parsed private domain satisfies `domainValid` and `validUtf8Name`, so
`.` and `..` (and empty, `"public"`, overlong, NUL, `/`, or non-`[a-z0-9.-]`
names) are never accepted as disclosure domains. -/
theorem domain?_valid {raw : Text} {name : Bytes}
    (h : domain? raw = some (.private name)) :
    domainValid (.private name) = true ∧ validUtf8Name name = true := by
  unfold domain? at h
  split at h
  · simp at h
  · dsimp only at h
    split at h
    · next ok =>
      simp only [Option.some.injEq, Domains.Domain.private.injEq] at h
      subst h
      exact ⟨ok, Domains.Domain.valid_utf8Name ok⟩
    · simp at h

/-- Reads a merge policy: `ours`, `theirs`, or `fail`. -/
def policy? (raw : Text) : Option Algebra.Policy :=
  if raw = t!"ours" then some .ours
  else if raw = t!"theirs" then some .theirs
  else if raw = t!"fail" then some .fail
  else none

/-- Reads a verb of a grant. -/
def verb? (raw : Text) : Option Authz.Verb :=
  if raw = t!"read" then some .read
  else if raw = t!"fork" then some .fork
  else if raw = t!"commit" then some .commit
  else if raw = t!"tag" then some .tag
  else if raw = t!"admin" then some .admin
  else none

/-- Reads a ref-name or WAL pattern, enforcing BOTH `Authz.Pattern.parse` AND
wire-format `Format.Token.patternValid` (`validUtf8Name` on every literal
segment, rejecting ASCII control characters `0x01..0x1F`/`0x7F` and wildcard
literals) as well as the `Format.Token.maxPatternSegments` bound. -/
def pattern? (raw : Text) : Option Authz.Pattern :=
  match Authz.Pattern.parse (bytes raw) with
  | some pat =>
    if Format.Token.patternValid pat &&
        decide (pat.segments.length ≤ Format.Token.maxPatternSegments) then
      some pat
    else none
  | none => none

/-- Every parsed pattern satisfies `Format.Token.patternValid` and the wire
segment-count limit (`Format.Token.maxPatternSegments`). -/
theorem pattern?_valid {raw : Text} {pat : Authz.Pattern} (h : pattern? raw = some pat) :
    Format.Token.patternValid pat = true ∧ pat.segments.length ≤ Format.Token.maxPatternSegments := by
  unfold pattern? at h
  cases hP : Authz.Pattern.parse (bytes raw) with
  | none => simp [hP] at h
  | some p =>
    simp only [hP] at h
    split at h
    · rename_i hOk
      simp only [Option.some.injEq] at h
      subst h
      simp only [Bool.and_eq_true, decide_eq_true_eq] at hOk
      exact hOk
    · simp at h

/-- Reads a grant: `PATTERN=VERB[,VERB...]`, split at the first `=`. The
grant's domain is the one `--domain` names. Recognizes both ref patterns
(`heads/**`, `tags/*`) and writer-scoped WAL patterns (`wal/<writerId>`,
`wal/*`), enforcing wire-format `Format.Token.patternValid` and
`Format.Token.maxPatternSegments`. -/
def grant? (raw : Text) : Option (Authz.Pattern × List Authz.Verb) :=
  match splitFirst '=' raw with
  | some (pattern, verbs) =>
    match pattern? pattern, (splitOn ',' verbs).mapM verb? with
    | some pattern, some verbs => some (pattern, verbs)
    | _, _ => none
  | none => none

/-- Every parsed grant carries a wire-valid pattern (`Format.Token.patternValid`)
within `Format.Token.maxPatternSegments`. -/
theorem grant?_patternValid {raw : Text} {pat : Authz.Pattern} {verbs : List Authz.Verb}
    (h : grant? raw = some (pat, verbs)) :
    Format.Token.patternValid pat = true ∧ pat.segments.length ≤ Format.Token.maxPatternSegments := by
  unfold grant? at h
  cases hs : splitFirst '=' raw with
  | none => simp [hs] at h
  | some pair =>
    simp only [hs] at h
    cases hp : pattern? pair.1 with
    | none => simp [hp] at h
    | some p =>
      cases hv : (splitOn ',' pair.2).mapM verb? with
      | none => simp [hp, hv] at h
      | some vs =>
        simp only [hp, hv, Option.some.injEq, Prod.mk.injEq] at h
        obtain ⟨rfl, rfl⟩ := h
        exact pattern?_valid hp

/-- Reads a snapshot freshness mode for `--freshness`: `monotonic` or
`strict:<seconds>` (where `<seconds>` is a positive decimal number, `0 < secs`,
matching `Config`'s `.zeroMinFreshness`). -/
def freshness? (raw : Text) : Option Provenance.FreshnessMode :=
  if raw = t!"monotonic" then some .monotonic
  else
    match after t!"strict:" raw with
    | some secs =>
      match number? secs with
      | some n => if 0 < n then some (.strict n) else none
      | none => none
    | none => none

/-- Every strict freshness window parsed by `freshness?` is strictly positive. -/
theorem freshness?_strict_pos {raw : Text} {n : Nat}
    (h : freshness? raw = some (.strict n)) : 0 < n := by
  unfold freshness? at h
  split at h
  · cases h
  · split at h
    · split at h
      · split at h
        · simp only [Option.some.injEq, Provenance.FreshnessMode.strict.injEq] at h
          subst h; assumption
        · cases h
      · cases h
    · cases h

/-- Splits a byte list at the first occurrence of byte `sep`. -/
private def splitBytesFirst (sep : UInt8) : Bytes → Option (Bytes × Bytes)
  | [] => none
  | b :: bs =>
    if b = sep then some ([], bs)
    else (splitBytesFirst sep bs).map fun (before, after) => (b :: before, after)

/-- Splits a byte list at every occurrence of byte `sep`. -/
private def splitBytesOn (sep : UInt8) : Bytes → List Bytes
  | [] => [[]]
  | b :: bs =>
    if b = sep then [] :: splitBytesOn sep bs
    else
      match splitBytesOn sep bs with
      | first :: rest => (b :: first) :: rest
      | [] => [[b]]

/-- Returns the bytes after a fixed byte prefix `lead`, if present. -/
private def afterBytes (lead raw : Bytes) : Option Bytes :=
  if lead.isPrefixOf raw then some (raw.drop lead.length) else none

/-- Parses a decimal natural number (1..18 ASCII digits) from raw bytes. -/
private def bytesNumber? (raw : Bytes) : Option Nat :=
  if raw.isEmpty || 18 < raw.length then none
  else raw.foldlM (fun acc b =>
    if 0x30 ≤ b.toNat && b.toNat ≤ 0x39 then some (acc * 10 + (b.toNat - 48)) else none) 0

/-- Parses `<scope>.<key>=<value>` where `scope ∈ {"origin", "endorsed", "local"}`,
`validUtf8Name key`, and `value` is non-empty NUL-free valid UTF-8. -/
private def parseScopedLabelBytes (raw : Bytes) : Option Provenance.ScopedLabel :=
  match splitBytesFirst 0x2E raw with
  | none => none
  | some (scopeBs, rest) =>
    let scope? : Option Provenance.TrustScope :=
      if scopeBs == Ident.ascii "origin" then some .origin
      else if scopeBs == Ident.ascii "endorsed" then some .endorsed
      else if scopeBs == Ident.ascii "local" then some .localPolicy
      else none
    match scope?, splitBytesFirst 0x3D rest with
    | some sc, some (kb, vb) =>
      if validUtf8Name kb && !vb.isEmpty && validUtf8 vb && !vb.contains 0x00 then
        some ⟨sc, kb, vb⟩
      else none
    | _, _ => none

private theorem parseScopedLabelBytes_valid {raw : Bytes} {l : Provenance.ScopedLabel}
    (h : parseScopedLabelBytes raw = some l) :
    validUtf8Name l.key = true ∧ !l.value.isEmpty = true ∧
      validUtf8 l.value = true ∧ (0x00 : UInt8) ∉ l.value := by
  unfold parseScopedLabelBytes at h
  cases hs : splitBytesFirst 0x2E raw with
  | none => simp [hs] at h
  | some pair =>
    simp only [hs] at h
    split at h
    · rename_i sc kb vb _ _
      split at h
      · rename_i hOk
        simp only [Option.some.injEq] at h
        subst h
        simp only [Bool.and_eq_true, Bool.not_eq_true', List.contains_eq_mem,
          decide_eq_false_iff_not] at hOk
        exact ⟨hOk.1.1.1, by simp [hOk.1.1.2], hOk.1.2, hOk.2⟩
      · cases h
    · cases h

/-- Parses optional `:miss` / `:recall` flags before the `<reqs>` section of a
`tier:<prio>[:miss][:recall]:<reqs>` clause. -/
private def parseTierFlags (afterPrio : Bytes) : Bool × Bool × Bytes :=
  match afterBytes (Ident.ascii "miss:") afterPrio with
  | some r1 =>
    match afterBytes (Ident.ascii "recall:") r1 with
    | some r2 => (true, true, r2)
    | none => (true, false, r1)
  | none =>
    match afterBytes (Ident.ascii "recall:") afterPrio with
    | some r1 =>
      match afterBytes (Ident.ascii "miss:") r1 with
      | some r2 => (true, true, r2)
      | none => (false, true, r1)
    | none => (false, false, afterPrio)

/-- Parses a single `tier:<prio>[:miss][:recall]:<reqs>` clause body (after `"tier:"`),
where `<reqs>` is either `*` (unconstrained tier) or a comma-separated list of
`<scope>.<key>=<value>` label requirements. -/
private def parseTierClause (body : Bytes) : Option Provenance.Tier :=
  match splitBytesFirst 0x3A body with
  | none => none
  | some (prioBs, afterPrio) =>
    match bytesNumber? prioBs with
    | none => none
    | some prio =>
      let flags := parseTierFlags afterPrio
      let reqs := flags.2.2
      let labels? : Option (List Provenance.ScopedLabel) :=
        if reqs == Ident.ascii "*" then some []
        else (splitBytesOn 0x2C reqs).mapM parseScopedLabelBytes
      labels?.map fun reqsList =>
        { name := Ident.ascii "tier-" ++ prioBs
          requiredLabels := reqsList
          priority := prio
          allowFallbackOnMiss := flags.1
          allowFallbackOnRecall := flags.2.1 }

private theorem mapM_parseScopedLabelBytes_valid :
    ∀ {xs : List Bytes} {ls : List Provenance.ScopedLabel},
      xs.mapM parseScopedLabelBytes = some ls →
      ∀ l ∈ ls, validUtf8Name l.key = true ∧ !l.value.isEmpty = true ∧
        validUtf8 l.value = true ∧ (0x00 : UInt8) ∉ l.value
  | [], ls, h => by
    simp only [List.mapM_nil, pure, Option.some.injEq] at h
    subst h; intro _ hl; cases hl
  | x :: rest, ls, h => by
    simp only [List.mapM_cons, bind, Option.bind_eq_some_iff, pure] at h
    obtain ⟨hd, hHd, tl, hTl, hEq⟩ := h
    cases hEq
    intro l hl
    rcases List.mem_cons.mp hl with rfl | hInTl
    · exact parseScopedLabelBytes_valid hHd
    · exact mapM_parseScopedLabelBytes_valid hTl l hInTl

private theorem parseTierClause_valid {body : Bytes} {t : Provenance.Tier}
    (h : parseTierClause body = some t) :
    ∀ l ∈ t.requiredLabels,
      validUtf8Name l.key = true ∧ !l.value.isEmpty = true ∧
        validUtf8 l.value = true ∧ (0x00 : UInt8) ∉ l.value := by
  unfold parseTierClause at h
  split at h
  · cases h
  · split at h
    · cases h
    · simp only [Option.map_eq_some_iff] at h
      obtain ⟨reqsList, hReqs, rfl⟩ := h
      split at hReqs
      · cases hReqs; intro _ hl; cases hl
      · exact mapM_parseScopedLabelBytes_valid hReqs

/-- Parses a freshness mode from raw bytes: `monotonic` or `strict:<seconds>`
with `0 < seconds`. -/
private def parseFreshnessBytes (raw : Bytes) : Option Provenance.FreshnessMode :=
  if raw == Ident.ascii "monotonic" then some .monotonic
  else
    match afterBytes (Ident.ascii "strict:") raw with
    | some secs =>
      match bytesNumber? secs with
      | some n => if 0 < n then some (.strict n) else none
      | none => none
    | none => none

private theorem parseFreshnessBytes_strict_pos {raw : Bytes} {n : Nat}
    (h : parseFreshnessBytes raw = some (.strict n)) : 0 < n := by
  unfold parseFreshnessBytes at h
  split at h
  · cases h
  · split at h
    · split at h
      · split at h
        · simp only [Option.some.injEq, Provenance.FreshnessMode.strict.injEq] at h
          subst h; assumption
        · cases h
      · cases h
    · cases h

/-- Maximum raw byte length accepted by `parseSelectorSpec` (matching the wire
`Terrane-Selector` 4 KiB budget so oversized selectors fail cleanly at CLI/config
parse time). -/
def maxSelectorSpecBytes : Nat := 4096

/-- Parses a structured `--selector SPEC` string into a canonical
`Provenance.Selector`.

Grammar (semicolon-separated clauses, no empty clauses):
* `tier:<prio>[:miss][:recall]:<reqs>` where `<prio>` is a decimal `Nat`,
  optional `:miss` enables `allowFallbackOnMiss`, optional `:recall` enables
  `allowFallbackOnRecall`, and `<reqs>` is either `*` (unconstrained tier) or
  comma-separated `<scope>.<key>=<value>` (`scope ∈ {origin, endorsed, local}`).
* `local:<key>=<value>` adds a required local-policy label.
* `fresh:<monotonic|strict:N>` sets `freshness` (at most once; `0 < N`).

Requires at least one `tier:` clause and at most `maxSelectorSpecBytes` bytes. -/
def parseSelectorSpec (bs : Bytes) : Option Provenance.Selector :=
  if bs.isEmpty || maxSelectorSpecBytes < bs.length || bs.contains 0x00 || !validUtf8 bs then none
  else
    let clauses := splitBytesOn 0x3B bs
    let rec step (cs : List Bytes)
        (tiers : List Provenance.Tier)
        (locals : List Provenance.ScopedLabel)
        (fresh : Option Provenance.FreshnessMode) : Option Provenance.Selector :=
      match cs with
      | [] =>
        if tiers.isEmpty then none
        else some ⟨tiers, locals, fresh.getD .monotonic, 0⟩
      | c :: rest =>
        if c.isEmpty then none
        else if let some body := afterBytes (Ident.ascii "tier:") c then
          match parseTierClause body with
          | some t => step rest (tiers ++ [t]) locals fresh
          | none => none
        else if let some body := afterBytes (Ident.ascii "local:") c then
          match splitBytesFirst 0x3D body with
          | some (kb, vb) =>
            if validUtf8Name kb && !vb.isEmpty && validUtf8 vb && !vb.contains 0x00 then
              step rest tiers (locals ++ [⟨.localPolicy, kb, vb⟩]) fresh
            else none
          | none => none
        else if let some body := afterBytes (Ident.ascii "fresh:") c then
          match fresh, parseFreshnessBytes body with
          | none, some fm => step rest tiers locals (some fm)
          | _, _ => none
        else none
    step clauses [] [] none

private theorem parseSelectorSpec_step_valid :
    ∀ (cs : List Bytes) (tiers : List Provenance.Tier)
      (locals : List Provenance.ScopedLabel) (fresh : Option Provenance.FreshnessMode)
      {sel : Provenance.Selector},
      (∀ t ∈ tiers, ∀ l ∈ t.requiredLabels,
        validUtf8Name l.key = true ∧ !l.value.isEmpty = true ∧
          validUtf8 l.value = true ∧ (0x00 : UInt8) ∉ l.value) →
      (∀ l ∈ locals, l.scope = .localPolicy ∧ validUtf8Name l.key = true ∧
        !l.value.isEmpty = true ∧ validUtf8 l.value = true ∧ (0x00 : UInt8) ∉ l.value) →
      (∀ n, fresh = some (.strict n) → 0 < n) →
      parseSelectorSpec.step cs tiers locals fresh = some sel →
      sel.tiers ≠ [] ∧
        (∀ t ∈ sel.tiers, ∀ l ∈ t.requiredLabels,
          validUtf8Name l.key = true ∧ !l.value.isEmpty = true ∧
            validUtf8 l.value = true ∧ (0x00 : UInt8) ∉ l.value) ∧
        (∀ l ∈ sel.requiredLocal, l.scope = .localPolicy ∧ validUtf8Name l.key = true ∧
          !l.value.isEmpty = true ∧ validUtf8 l.value = true ∧ (0x00 : UInt8) ∉ l.value) ∧
        (∀ n, sel.freshness = .strict n → 0 < n)
  | [], tiers, locals, fresh, sel, hT, hL, hF, hStep => by
    unfold parseSelectorSpec.step at hStep
    split at hStep
    · cases hStep
    · rename_i hNe
      simp only [Option.some.injEq] at hStep
      subst hStep
      refine ⟨?_, hT, hL, ?_⟩
      · cases tiers with
        | nil => simp at hNe
        | cons _ _ => exact List.cons_ne_nil _ _
      · intro n hn
        cases fresh with
        | none => cases hn
        | some fm =>
          simp only [Option.getD_some] at hn
          subst hn
          exact hF n rfl
  | c :: rest, tiers, locals, fresh, sel, hT, hL, hF, hStep => by
    unfold parseSelectorSpec.step at hStep
    split at hStep
    · cases hStep
    · split at hStep
      · rename_i body _
        split at hStep
        · rename_i t ht
          refine parseSelectorSpec_step_valid rest (tiers ++ [t]) locals fresh ?_ hL hF hStep
          intro t' ht'
          rcases List.mem_append.mp ht' with hIn | hNew
          · exact hT t' hIn
          · rw [List.mem_singleton] at hNew; subst hNew
            exact parseTierClause_valid ht
        · cases hStep
      · split at hStep
        · rename_i body _
          split at hStep
          · rename_i kb vb _
            split at hStep
            · rename_i hOk
              simp only [Bool.and_eq_true, Bool.not_eq_true', List.contains_eq_mem,
                decide_eq_false_iff_not] at hOk
              refine parseSelectorSpec_step_valid rest tiers (locals ++ [⟨.localPolicy, kb, vb⟩])
                fresh hT ?_ hF hStep
              intro l hl
              rcases List.mem_append.mp hl with hIn | hNew
              · exact hL l hIn
              · rw [List.mem_singleton] at hNew; subst hNew
                exact ⟨rfl, hOk.1.1.1, by simp [hOk.1.1.2], hOk.1.2, hOk.2⟩
            · cases hStep
          · cases hStep
        · split at hStep
          · rename_i body _
            split at hStep
            · rename_i fm hFm
              refine parseSelectorSpec_step_valid rest tiers locals (some fm) hT hL ?_ hStep
              intro n hn
              simp only [Option.some.injEq] at hn
              subst hn
              exact parseFreshnessBytes_strict_pos hFm
            · cases hStep
          · cases hStep

/-- Every selector parsed by `parseSelectorSpec` has a non-empty tier list,
valid UTF-8 protocol-name label keys with non-empty NUL-free valid UTF-8 values,
local-scoped `requiredLocal` entries, and strictly positive strict freshness
windows (`0 < maxAge`). -/
theorem parseSelectorSpec_valid {bs : Bytes} {sel : Provenance.Selector}
    (h : parseSelectorSpec bs = some sel) :
    bs.length ≤ maxSelectorSpecBytes ∧
      sel.tiers ≠ [] ∧
      (∀ t ∈ sel.tiers, ∀ l ∈ t.requiredLabels,
        validUtf8Name l.key = true ∧ !l.value.isEmpty = true ∧
          validUtf8 l.value = true ∧ (0x00 : UInt8) ∉ l.value) ∧
      (∀ l ∈ sel.requiredLocal, l.scope = .localPolicy ∧ validUtf8Name l.key = true ∧
        !l.value.isEmpty = true ∧ validUtf8 l.value = true ∧ (0x00 : UInt8) ∉ l.value) ∧
      (∀ n, sel.freshness = .strict n → 0 < n) := by
  unfold parseSelectorSpec at h
  split at h
  · cases h
  · rename_i hOk
    simp only [Bool.or_eq_true, decide_eq_true_eq, not_or] at hOk
    exact ⟨Nat.le_of_not_lt hOk.1.1.2,
      parseSelectorSpec_step_valid _ [] [] none
        (fun _ hm => by cases hm) (fun _ hm => by cases hm) (fun _ hm => by cases hm) h⟩

/-- Reads a structured provenance selector specification for `--selector SPEC`. -/
def selector? (raw : Text) : Option Provenance.Selector :=
  parseSelectorSpec (bytes raw)

/-- Reads a root claim for `token issue --claim KEY=VALUE`: `KEY` must be a
valid UTF-8 protocol name (`validUtf8Name`) and `VALUE` must be valid NUL-free
UTF-8, matching `Format.Token.claimsValid`. -/
def claim? (raw : Text) : Option (Bytes × Bytes) :=
  match splitFirst '=' raw with
  | some (key, value) =>
    let kb := bytes key
    let vb := bytes value
    if validUtf8Name kb && validUtf8 vb && !vb.contains 0x00 then some (kb, vb)
    else none
  | none => none

/-- Reads a provenance caveat requirement for `token attenuate --provenance
QUALIFIED_KEY=VALUE`: `QUALIFIED_KEY` must satisfy
`Format.Token.provenanceKeyValid` (`origin.<validUtf8Name>` or
`endorsed.<validUtf8Name>`, forbidding `local.*` and unscoped keys) and
`VALUE` must be valid NUL-free UTF-8, matching
`Format.Token.provenanceLabelsValid`. -/
def provenance? (raw : Text) : Option (Bytes × Bytes) :=
  match splitFirst '=' raw with
  | some (key, value) =>
    let kb := bytes key
    let vb := bytes value
    if Format.Token.provenanceKeyValid kb && validUtf8 vb && !vb.contains 0x00 then some (kb, vb)
    else none
  | none => none

/-- Writer-scoped WAL grant patterns (`wal/<writerId>=commit`) are accepted
by `grant?`. -/
theorem grant?_wal_accepted : (grant? t!"wal/writer-1=commit").isSome = true := by decide

/-- Every parsed `--claim` produces a valid UTF-8 protocol name key and
NUL-free valid UTF-8 value. -/
theorem claim?_valid {raw : Text} {k v : Bytes} (h : claim? raw = some (k, v)) :
    validUtf8Name k = true ∧ validUtf8 v = true ∧ (0x00 : UInt8) ∉ v := by
  unfold claim? at h
  cases hs : splitFirst '=' raw with
  | none => simp [hs] at h
  | some pair =>
    simp only [hs] at h
    split at h
    · next ok =>
      simp only [Option.some.injEq, Prod.mk.injEq] at h
      obtain ⟨rfl, rfl⟩ := h
      simp only [Bool.and_eq_true, Bool.not_eq_true', List.contains_eq_mem,
        decide_eq_false_iff_not] at ok
      exact ⟨ok.1.1, ok.1.2, ok.2⟩
    · simp at h

/-- Every parsed `--provenance` requirement carries a valid `origin.*` or
`endorsed.*` key and a NUL-free valid UTF-8 value. -/
theorem provenance?_valid {raw : Text} {k v : Bytes} (h : provenance? raw = some (k, v)) :
    Format.Token.provenanceKeyValid k = true ∧ validUtf8 v = true ∧ (0x00 : UInt8) ∉ v := by
  unfold provenance? at h
  cases hs : splitFirst '=' raw with
  | none => simp [hs] at h
  | some pair =>
    simp only [hs] at h
    split at h
    · next ok =>
      simp only [Option.some.injEq, Prod.mk.injEq] at h
      obtain ⟨rfl, rfl⟩ := h
      simp only [Bool.and_eq_true, Bool.not_eq_true', List.contains_eq_mem,
        decide_eq_false_iff_not] at ok
      exact ⟨ok.1.1, ok.1.2, ok.2⟩
    · simp at h

/-- The kind of a positional argument or of a flag's value. -/
inductive Kind where
  /-- `REF[:SUBDIR]` or `COMMIT[:SUBDIR]`. -/
  | view
  /-- A ref or a commit. -/
  | rev
  /-- A `blake3:<64-hex>` content, payload, or token digest (never a ref name). -/
  | digest
  /-- A full ref name. -/
  | ref
  /-- The part of a ref name below `tags/` or `jobs/`. -/
  | refPath
  /-- A path inside a tree. -/
  | treePath
  /-- A store URL. -/
  | storeUrl
  /-- A disclosure domain. -/
  | domain
  /-- A file or directory on this machine, absolute or relative. -/
  | path
  /-- `ours`, `theirs`, or `fail`. -/
  | policy
  /-- A decimal number. -/
  | number
  /-- `PATTERN=VERB[,VERB...]` (ref or `wal/<writerId>` pattern). -/
  | grant
  /-- A ref-name or WAL pattern. -/
  | pattern
  /-- A snapshot freshness mode: `monotonic` or `strict:<seconds>`. -/
  | freshness
  /-- A provenance selector profile or specification. -/
  | selector
  /-- `KEY=VALUE` root claim for `token issue --claim` or `endorse --label`. -/
  | claim
  /-- `(origin|endorsed).<name>=VALUE` provenance caveat for `token attenuate --provenance`. -/
  | provenance
  /-- Anything. -/
  | text
  deriving DecidableEq, Repr

/-- Whether typed text is acceptable for a kind. -/
def accepts : Kind → Text → Bool
  | .view, raw => (view? raw).isSome
  | .rev, raw => (rev? raw).isSome
  | .digest, raw => (digest? raw).isSome
  | .ref, raw => (ref? raw).isSome
  | .refPath, raw => !raw.contains ':' && (treePath? raw).isSome
  | .treePath, raw => (treePath? raw).isSome
  | .storeUrl, raw => (storeUrl? raw).isSome
  | .domain, raw => (domain? raw).isSome
  | .path, raw => !raw.isEmpty && !raw.contains '\x00'
  | .policy, raw => (policy? raw).isSome
  | .number, raw => (number? raw).isSome
  | .grant, raw => (grant? raw).isSome
  | .pattern, raw => (pattern? raw).isSome
  | .freshness, raw => (freshness? raw).isSome
  | .selector, raw => (selector? raw).isSome
  | .claim, raw => (claim? raw).isSome
  | .provenance, raw => (provenance? raw).isSome
  | .text, _ => true

/-- Every text accepted by `Kind.pattern` parses to a wire-valid pattern
(`Format.Token.patternValid`) within `Format.Token.maxPatternSegments`. -/
theorem accepts_pattern_valid {raw : Text} (h : accepts .pattern raw = true) :
    ∃ pat, pattern? raw = some pat ∧ Format.Token.patternValid pat = true ∧
      pat.segments.length ≤ Format.Token.maxPatternSegments := by
  simp only [accepts, Option.isSome_iff_exists] at h
  obtain ⟨pat, hPat⟩ := h
  exact ⟨pat, hPat, pattern?_valid hPat⟩

/-! ## Commands -/

/-- How many values a positional argument takes. -/
inductive Arity where
  /-- Exactly one. -/
  | one
  /-- One or none. -/
  | optional
  /-- Any number, including none. -/
  | many
  deriving DecidableEq, Repr

/-- A positional argument of a command. -/
structure Arg where
  /-- Its name in usage text and in JSON output. -/
  field : Text
  /-- The kind of each value. -/
  kind : Kind
  /-- How many values it takes. Only a command's last argument is not `one`. -/
  arity : Arity

/-- A flag of a command. -/
structure Flag where
  /-- The name after `--`. -/
  long : Text
  /-- The kind of its value; none for a flag that takes no value. -/
  value : Option Kind
  /-- Whether it may be given more than once. -/
  many : Bool
  /-- Whether the command requires this flag to be present. -/
  required : Bool := false

/-- One command. -/
structure Command where
  /-- The words that select it: one or two. -/
  words : List Text
  /-- Its positional arguments, in order. -/
  args : List Arg
  /-- Its own flags. The global flags are added to these. -/
  flags : List Flag

/-- A required argument. -/
def arg (field : Text) (kind : Kind) : Arg := ⟨field, kind, .one⟩

/-- A flag with a value, given once. -/
def one (long : Text) (kind : Kind) : Flag := ⟨long, some kind, false, false⟩

/-- A required flag with a value, given once. -/
def req (long : Text) (kind : Kind) : Flag := ⟨long, some kind, false, true⟩

/-- A flag with a value, repeatable. -/
def many (long : Text) (kind : Kind) : Flag := ⟨long, some kind, true, false⟩

/-- A flag without a value. -/
def switch (long : Text) : Flag := ⟨long, none, false, false⟩

/-- The flags every command accepts. -/
def globalFlags : List Flag :=
  [one t!"store" .storeUrl, one t!"domain" .domain, one t!"ref" .ref, one t!"token" .path,
   one t!"selector" .selector, one t!"freshness" .freshness, switch t!"json"]

/-- Every flag a command accepts: its own, then the global ones. -/
def Command.allFlags (command : Command) : List Flag :=
  command.flags ++ globalFlags

/-- Every command.

* `init` writes the store descriptor of a new, empty store.
* `commit DIR` imports a directory and advances `--ref` to a commit of it.
* `checkout VIEW DIR` writes a view into a new or empty directory.
* `fork NEW` creates ref `NEW` at the head of ref `--from` (default `--ref`).
* `merge REV` merges a ref or commit into `--ref`.
* `fold REF --into REF` merges a fork into its target with a merge commit.
* `diff A B` lists what changed from view `A` to view `B`.
* `log [REV]` lists history from a ref or commit (default `--ref`).
* `blame VIEW PATH` names the commit that introduced an entry.
* `tag NAME [REV]` creates `tags/NAME` at a commit (default `--ref`).
* `delete REF` appends a delete operation for a branch or job ref.
* `promote REV --into DOMAIN` promotes content from `--domain` into a wider
  disclosure domain via copy + WAL append.
* `endorse TARGET --label KEY=VALUE` signs and publishes a provenance
  endorsement for a content digest or ref target.
* `recall content DIGEST` permanently recalls a content digest across all
  selectors; `recall payload DIGEST` permanently recalls an unsigned payload
  digest (`RecallTarget.unsignedPayload`); `recall token TOKEN_ID` permanently
  revokes a token by root token ID.
* `push REMOTE [REF...]` and `pull REMOTE [REF...]` copy refs and their
  objects to or from another store (default `--ref`).
* `mount VIEW DIR` mounts a view; `unmount DIR` removes the mount.
* `token issue`, `token attenuate TOKEN`, `token show TOKEN` make, narrow,
  and print tokens.
* `compact` compacts L0 WAL segments into a new L1 catalog manifest, applying
  compaction-driven retention (`Terrane.Multimap.Retention`).
* `gc` runs one unified collector cycle (`Terrane.Collect.Catalog`).
* `restore` gives a copied bucket its own identity: a fresh store record,
  no collector lease, no tombstones (`Terrane.Format.Records.restore`). It
  runs only on a store nothing else has open.
* `job run NAME TARGET COMMAND...` runs one shard of the tree job
  `jobs/NAME` over ref or pinned commit `TARGET`; `job status NAME` prints its
  cursors. The command to run is written after `--`.
* `status` prints the store, the domain, and the active catalog manifest. -/
def commands : List Command :=
  [⟨[t!"init"], [], []⟩,
   ⟨[t!"commit"], [arg t!"dir" .path], [one t!"message" .text]⟩,
   ⟨[t!"checkout"], [arg t!"view" .view, arg t!"dir" .path], []⟩,
   ⟨[t!"fork"], [arg t!"new" .ref], [one t!"from" .ref]⟩,
   ⟨[t!"merge"], [arg t!"rev" .rev], [one t!"policy" .policy, one t!"message" .text]⟩,
   ⟨[t!"fold"], [arg t!"fork" .ref],
      [one t!"into" .ref, one t!"policy" .policy, one t!"message" .text]⟩,
   ⟨[t!"diff"], [arg t!"old" .view, arg t!"new" .view], [switch t!"stat"]⟩,
   ⟨[t!"log"], [⟨t!"rev", .rev, .optional⟩], []⟩,
   ⟨[t!"blame"], [arg t!"view" .view, arg t!"path" .treePath], []⟩,
   ⟨[t!"tag"], [arg t!"name" .refPath, ⟨t!"rev", .rev, .optional⟩], []⟩,
   ⟨[t!"delete"], [arg t!"name" .ref], []⟩,
   ⟨[t!"promote"], [arg t!"rev" .rev], [one t!"into" .domain, one t!"target" .ref]⟩,
   ⟨[t!"endorse"], [⟨t!"target", .rev, .optional⟩],
      [one t!"ns" .text, one t!"catalog-key" .text, one t!"target" .digest,
       one t!"closure" .digest, req t!"label" .claim, req t!"key" .path,
       req t!"expires" .number]⟩,
   ⟨[t!"recall", t!"content"], [arg t!"digest" .digest],
      [one t!"reason" .text, switch t!"global"]⟩,
   ⟨[t!"recall", t!"payload"], [arg t!"digest" .digest],
      [one t!"reason" .text, switch t!"global"]⟩,
   ⟨[t!"recall", t!"token"], [arg t!"tokenId" .digest],
      [req t!"root-token" .path, one t!"expires" .number,
       one t!"reason" .text, switch t!"global"]⟩,
   ⟨[t!"push"], [arg t!"remote" .storeUrl, ⟨t!"refs", .ref, .many⟩], []⟩,
   ⟨[t!"pull"], [arg t!"remote" .storeUrl, ⟨t!"refs", .ref, .many⟩], []⟩,
   ⟨[t!"mount"], [arg t!"view" .view, arg t!"dir" .path],
      [switch t!"writable", switch t!"image"]⟩,
   ⟨[t!"unmount"], [arg t!"dir" .path], []⟩,
   ⟨[t!"token", t!"issue"], [],
      [one t!"subject" .text, many t!"grant" .grant, many t!"claim" .claim,
       one t!"expires" .number, one t!"holder" .path, one t!"key" .path, one t!"output" .path]⟩,
   ⟨[t!"token", t!"attenuate"], [arg t!"file" .path],
      [many t!"grant" .grant, one t!"before" .number, one t!"within" .pattern,
       many t!"provenance" .provenance, one t!"holder" .path, one t!"output" .path]⟩,
   ⟨[t!"token", t!"show"], [arg t!"file" .path], []⟩,
   ⟨[t!"compact"], [], [one t!"age" .number, switch t!"dry-run"]⟩,
   ⟨[t!"gc"], [], [switch t!"dry-run"]⟩,
   ⟨[t!"restore"], [], []⟩,
   ⟨[t!"job", t!"run"], [arg t!"name" .refPath, arg t!"target" .rev, ⟨t!"command", .text, .many⟩],
      [one t!"shards" .number, one t!"shard" .number]⟩,
   ⟨[t!"job", t!"status"], [arg t!"name" .refPath], []⟩,
   ⟨[t!"status"], [], []⟩]

/-- No two commands have the same words. -/
theorem commands_distinct : (commands.map (·.words)).Nodup := by decide

/-- No command word begins with `-`, so no command word is a flag. -/
theorem words_not_flags : ∀ command ∈ commands, ∀ word ∈ command.words, word.head? ≠ some '-' := by
  decide

/-- No command declares a flag twice, and none redeclares a global flag. -/
theorem flags_distinct : ∀ command ∈ commands, (command.allFlags.map (·.long)).Nodup := by
  decide

/-! ## Parsing -/

/-- A reason a command line is rejected. `terrane` prints it and exits with
the status of `Failure.usage`. -/
inductive Error where
  /-- Nothing was typed, or a two-word command lacks its second word. -/
  | noCommand
  /-- The leading words name no command. -/
  | unknownCommand (word : Text)
  /-- A token beginning with `-` is not a flag of the command. -/
  | unknownFlag (token : Text)
  /-- A flag that takes a value has none. -/
  | missingValue (flag : Text)
  /-- A flag that takes no value was given one. -/
  | unexpectedValue (flag : Text)
  /-- A flag that is not repeatable was given twice. -/
  | repeated (flag : Text)
  /-- A value is not acceptable for its kind. -/
  | badValue (field : Text) (raw : Text)
  /-- A required positional argument is missing. -/
  | missingArgument (field : Text)
  /-- A required flag is missing. -/
  | missingFlag (flag : Text)
  /-- There are more positional arguments than the command takes. -/
  | extraArgument (raw : Text)
  deriving Repr, DecidableEq

/-- An error's name and the text it is about, for the message. -/
def Error.code : Error → Text × List Text
  | .noCommand => (t!"noCommand", [])
  | .unknownCommand word => (t!"unknownCommand", [word])
  | .unknownFlag token => (t!"unknownFlag", [token])
  | .missingValue flag => (t!"missingValue", [flag])
  | .unexpectedValue flag => (t!"unexpectedValue", [flag])
  | .repeated flag => (t!"repeated", [flag])
  | .badValue field raw => (t!"badValue", [field, raw])
  | .missingArgument field => (t!"missingArgument", [field])
  | .missingFlag flag => (t!"missingFlag", [flag])
  | .extraArgument raw => (t!"extraArgument", [raw])

/-- Chooses the command the leading words name, and returns the remaining
tokens. A one-word command is tried first. -/
def choose (tokens : List Text) : Except Error (Command × List Text) :=
  match tokens with
  | [] => .error .noCommand
  | first :: rest =>
    match commands.find? fun command => command.words = [first] with
    | some command => .ok (command, rest)
    | none =>
      if commands.all fun command => command.words.head? != some first then
        .error (.unknownCommand first)
      else
        match rest with
        | [] => .error .noCommand
        | second :: rest =>
          match commands.find? fun command => command.words = [first, second] with
          | some command => .ok (command, rest)
          | none => .error (.unknownCommand second)

/-- The command chosen is in the table and its words are exactly the leading
tokens: nothing is abbreviated or guessed. -/
theorem choose_exact {tokens rest : List Text} {command : Command}
    (h : choose tokens = .ok (command, rest)) :
    command ∈ commands ∧ tokens = command.words ++ rest := by
  unfold choose at h
  split at h
  · simp at h
  · next first tail =>
    split at h
    · next found single =>
      simp only [Except.ok.injEq, Prod.mk.injEq] at h
      obtain ⟨rfl, rfl⟩ := h
      have words := List.find?_some single
      simp only [decide_eq_true_eq] at words
      exact ⟨List.mem_of_find?_eq_some single, by simp [words]⟩
    · split at h
      · simp at h
      · split at h
        · simp at h
        · next second tail' =>
          split at h
          · next found double =>
            simp only [Except.ok.injEq, Prod.mk.injEq] at h
            obtain ⟨rfl, rfl⟩ := h
            have words := List.find?_some double
            simp only [decide_eq_true_eq] at words
            exact ⟨List.mem_of_find?_eq_some double, by simp [words]⟩
          · simp at h

/-- Splits a `--name` or `--name=value` token. -/
def flagToken (token : Text) : Option (Text × Option Text) :=
  match token with
  | '-' :: '-' :: body =>
    if body.isEmpty then none
    else
      match splitFirst '=' body with
      | some (name, value) => some (name, some value)
      | none => some (body, none)
  | _ => none

/-- What scanning has collected. -/
structure Scan where
  /-- Positional arguments, in order. -/
  args : List Text
  /-- Flags, in order, each with its value if it takes one. -/
  flags : List (Text × Option Text)
  deriving Repr, DecidableEq

/-- Cross-flag validation run when adding a repeatable flag:
* `--claim` forbids duplicate claim keys (aligning with strict key ordering in
  `Format.Token.claimsValid`) and caps total claims at `Format.Token.maxClaims`.
* `--provenance` forbids duplicate `(key, value)` pairs and caps total
  provenance caveats at `Format.Token.maxClaims`.
* `--grant` caps total grants per block at `Format.Token.maxGrantsPerBlock`. -/
def flagUseAllowed (flag : Flag) (raw : Text) (used : List (Text × Option Text)) : Bool :=
  let priorCount := (used.filter fun u => u.1 == flag.long).length
  match flag.value with
  | some .claim =>
    match claim? raw with
    | none => false
    | some (k, _) =>
      decide (priorCount < Format.Token.maxClaims) &&
        !(used.any fun u =>
          u.1 == flag.long &&
            match u.2.bind claim? with
            | some (k', _) => k' == k
            | none => false)
  | some .provenance =>
    match provenance? raw with
    | none => false
    | some kv =>
      decide (priorCount < Format.Token.maxClaims) &&
        !(used.any fun u =>
          u.1 == flag.long &&
            match u.2.bind provenance? with
            | some kv' => kv' == kv
            | none => false)
  | some .grant => decide (priorCount < Format.Token.maxGrantsPerBlock)
  | _ => true

/-- Records one use of a flag, after checking its value and cross-flag rules. -/
def addFlag (flag : Flag) (value : Option Text) (acc : Scan) : Except Error Scan :=
  if !flag.many && acc.flags.any (fun used => used.1 = flag.long) then
    .error (.repeated flag.long)
  else
    match flag.value, value with
    | none, none => .ok { acc with flags := acc.flags ++ [(flag.long, none)] }
    | none, some _ => .error (.unexpectedValue flag.long)
    | some _, none => .error (.missingValue flag.long)
    | some kind, some raw =>
      if accepts kind raw && flagUseAllowed flag raw acc.flags then
        .ok { acc with flags := acc.flags ++ [(flag.long, some raw)] }
      else .error (.badValue flag.long raw)

/-- Scans the tokens after the command's words against the flags it
accepts. `pending` is a flag whose value is the next token. -/
def scan (flags : List Flag) : List Text → Option Flag → Scan → Except Error Scan
  | [], none, acc => .ok acc
  | [], some flag, _ => .error (.missingValue flag.long)
  | token :: rest, some flag, acc =>
    -- A separate value never begins with `-`: that token is a flag.
    if token.head? = some '-' then .error (.missingValue flag.long)
    else
      match addFlag flag (some token) acc with
      | .error error => .error error
      | .ok acc => scan flags rest none acc
  | token :: rest, none, acc =>
    if token = t!"--" then .ok { acc with args := acc.args ++ rest }
    else
      match flagToken token with
      | some (name, inline) =>
        match flags.find? fun flag => flag.long = name with
        | none => .error (.unknownFlag token)
        | some flag =>
          if flag.value.isSome && inline.isNone then scan flags rest (some flag) acc
          else
            match addFlag flag inline acc with
            | .error error => .error error
            | .ok acc => scan flags rest none acc
      | none =>
        if token.head? = some '-' then .error (.unknownFlag token)
        else scan flags rest none { acc with args := acc.args ++ [token] }

/-- Checks positional arguments against the command's, in order. -/
def checkArgs : List Arg → List Text → Except Error Unit
  | [], [] => .ok ()
  | [], extra :: _ => .error (.extraArgument extra)
  | declared :: more, [] =>
    if declared.arity = .one then .error (.missingArgument declared.field) else checkArgs more []
  | declared :: more, raw :: texts =>
    if !accepts declared.kind raw then .error (.badValue declared.field raw)
    else if declared.arity = .many then checkArgs (declared :: more) texts
    else checkArgs more texts
termination_by declared texts => declared.length + texts.length

/-- A parsed command line. -/
structure Invocation where
  /-- The command. -/
  command : Command
  /-- The positional arguments, in order. -/
  args : List Text
  /-- The flags, in order, each with its value if it takes one. -/
  flags : List (Text × Option Text)

/-- Checks that every required flag of the command was provided. -/
def checkRequiredFlags (flags : List Flag) (used : List (Text × Option Text)) : Except Error Unit :=
  match flags.find? fun f => f.required && !(used.any fun u => u.1 == f.long) with
  | some missing => .error (.missingFlag missing.long)
  | none => .ok ()

/-- Parses a command line, without the program name. -/
def parse (tokens : List Text) : Except Error Invocation :=
  match choose tokens with
  | .error error => .error error
  | .ok (command, rest) =>
    match scan command.allFlags rest none ⟨[], []⟩ with
    | .error error => .error error
    | .ok scanned =>
      match checkArgs command.args scanned.args with
      | .error error => .error error
      | .ok _ =>
        match checkRequiredFlags command.flags scanned.flags with
        | .error error => .error error
        | .ok _ => .ok ⟨command, scanned.args, scanned.flags⟩

/-- Every flag in `used` is one of `flags`, with a value exactly when it
takes one, and that value is acceptable for its kind. -/
def Declared (flags : List Flag) (used : List (Text × Option Text)) : Prop :=
  ∀ use ∈ used, ∃ flag ∈ flags, flag.long = use.1 ∧
    match flag.value, use.2 with
    | none, none => True
    | some kind, some raw => accepts kind raw = true
    | _, _ => False

/-- Recording a declared flag keeps every recorded flag declared. -/
theorem addFlag_declared {flags : List Flag} {flag : Flag} {value : Option Text} {acc out : Scan}
    (mem : flag ∈ flags) (declared : Declared flags acc.flags)
    (h : addFlag flag value acc = .ok out) : Declared flags out.flags := by
  unfold addFlag at h
  split at h
  · simp at h
  · cases takes : flag.value with
    | none =>
      cases value with
      | some _ => simp [takes] at h
      | none =>
        simp only [takes, Except.ok.injEq] at h
        subst h
        intro use inFlags
        rcases List.mem_append.mp inFlags with old | new
        · exact declared use old
        · rw [List.mem_singleton] at new
          subst new
          exact ⟨flag, mem, rfl, by simp [takes]⟩
    | some kind =>
      cases value with
      | none => simp [takes] at h
      | some raw =>
        simp only [takes] at h
        split at h
        · next accepted =>
          simp only [Bool.and_eq_true] at accepted
          simp only [Except.ok.injEq] at h
          subst h
          intro use inFlags
          rcases List.mem_append.mp inFlags with old | new
          · exact declared use old
          · rw [List.mem_singleton] at new
            subst new
            exact ⟨flag, mem, rfl, by simpa [takes] using accepted.1⟩
        · simp at h

/-- Recording a flag leaves the positional arguments alone. -/
theorem addFlag_args {flag : Flag} {value : Option Text} {acc out : Scan}
    (h : addFlag flag value acc = .ok out) : out.args = acc.args := by
  unfold addFlag at h
  split at h
  · simp at h
  · split at h
    · simp only [Except.ok.injEq] at h
      exact h ▸ rfl
    · simp at h
    · simp at h
    · split at h
      · simp only [Except.ok.injEq] at h
        exact h ▸ rfl
      · simp at h

/-- Scanning records only declared flags with acceptable values, and, when
the tokens hold no `--`, no positional argument that begins with `-`. -/
theorem scan_sound {flags : List Flag} :
    ∀ (tokens : List Text) (pending : Option Flag) (acc out : Scan),
      (∀ flag, pending = some flag → flag ∈ flags) → Declared flags acc.flags →
      scan flags tokens pending acc = .ok out →
      Declared flags out.flags ∧
        (t!"--" ∉ tokens → (∀ a ∈ acc.args, a.head? ≠ some '-') →
          ∀ a ∈ out.args, a.head? ≠ some '-') := by
  intro tokens
  induction tokens with
  | nil =>
    intro pending acc out _ declared h
    cases pending with
    | none =>
      simp only [scan, Except.ok.injEq] at h
      subst h
      exact ⟨declared, fun _ plain => plain⟩
    | some flag => simp [scan] at h
  | cons token rest ih =>
    intro pending acc out known declared h
    have later {acc' : Scan} {pending' : Option Flag}
        (known' : ∀ flag, pending' = some flag → flag ∈ flags)
        (declared' : Declared flags acc'.flags)
        (plain' : (∀ a ∈ acc.args, a.head? ≠ some '-') → ∀ a ∈ acc'.args, a.head? ≠ some '-')
        (ran : scan flags rest pending' acc' = .ok out) :
        Declared flags out.flags ∧
          (t!"--" ∉ token :: rest → (∀ a ∈ acc.args, a.head? ≠ some '-') →
            ∀ a ∈ out.args, a.head? ≠ some '-') := by
      have step := ih pending' acc' out known' declared' ran
      exact ⟨step.1, fun absent plain =>
        step.2 (fun inRest => absent (List.mem_cons_of_mem _ inRest)) (plain' plain)⟩
    cases pending with
    | some flag =>
      simp only [scan] at h
      split at h
      · simp at h
      · cases added : addFlag flag (some token) acc with
        | error error => simp [added] at h
        | ok acc' =>
          simp only [added] at h
          exact later (by simp) (addFlag_declared (known flag rfl) declared added)
            (fun plain => addFlag_args added ▸ plain) h
    | none =>
      simp only [scan] at h
      split at h
      · next isEnd =>
        simp only [Except.ok.injEq] at h
        subst h
        exact ⟨declared, fun absent => absurd (isEnd ▸ List.mem_cons_self) absent⟩
      · split at h
        · split at h
          · simp at h
          · next flag found =>
            have mem := List.mem_of_find?_eq_some found
            split at h
            · exact later (fun other eq => by cases eq; exact mem) declared (fun plain => plain) h
            · next inline _ _ _ =>
              cases added : addFlag flag inline acc with
              | error error => simp [added] at h
              | ok acc' =>
                simp only [added] at h
                exact later (by simp) (addFlag_declared mem declared added)
                  (fun plain => addFlag_args added ▸ plain) h
        · split at h
          · simp at h
          · next noDash =>
            refine later (pending' := none) (acc' := { acc with args := acc.args ++ [token] })
              (by simp) declared (fun plain a inArgs => ?_) h
            rcases List.mem_append.mp inArgs with old | new
            · exact plain a old
            · rw [List.mem_singleton] at new
              exact new ▸ noDash

/-- Cross-flag invariants enforced by `flagUseAllowed` across every repeatable
token flag in `flags`:
* `--claim` values are bounded by `Format.Token.maxClaims` and have unique keys;
* `--provenance` values are bounded by `Format.Token.maxClaims` and have unique
  `(key, value)` pairs;
* `--grant` values are bounded by `Format.Token.maxGrantsPerBlock`. -/
def FlagLimits (flags : List Flag) (used : List (Text × Option Text)) : Prop :=
  ∀ flag ∈ flags,
    let uses := used.filter fun u => u.1 == flag.long
    match flag.value with
    | some .claim =>
      uses.length ≤ Format.Token.maxClaims ∧
        (uses.filterMap fun u => u.2.bind fun raw => (claim? raw).map Prod.fst).Nodup
    | some .provenance =>
      uses.length ≤ Format.Token.maxClaims ∧
        (uses.filterMap fun u => u.2.bind provenance?).Nodup
    | some .grant =>
      uses.length ≤ Format.Token.maxGrantsPerBlock
    | _ => True

private theorem eq_of_long_eq {flags : List Flag} {f₁ f₂ : Flag}
    (hNodup : (flags.map (·.long)).Nodup) (h₁ : f₁ ∈ flags) (h₂ : f₂ ∈ flags)
    (hEq : f₁.long = f₂.long) : f₁ = f₂ := by
  induction flags with
  | nil => cases h₁
  | cons hd tl ih =>
    simp only [List.map_cons, List.nodup_cons] at hNodup
    rcases List.mem_cons.mp h₁ with rfl | h₁'
    · rcases List.mem_cons.mp h₂ with rfl | h₂'
      · rfl
      · exact absurd (hEq ▸ List.mem_map.mpr ⟨f₂, h₂', rfl⟩) hNodup.1
    · rcases List.mem_cons.mp h₂ with rfl | h₂'
      · exact absurd (hEq.symm ▸ List.mem_map.mpr ⟨f₁, h₁', rfl⟩) hNodup.1
      · exact ih hNodup.2 h₁' h₂'

private theorem nodup_append_singleton {α : Type} {xs : List α} {x : α}
    (hNodup : xs.Nodup) (hNotMem : x ∉ xs) : (xs ++ [x]).Nodup := by
  rw [List.nodup_append]
  refine ⟨hNodup, List.nodup_cons.mpr ⟨by simp, List.nodup_nil⟩, ?_⟩
  intro a ha b hb hEq
  rw [List.mem_singleton] at hb
  subst hb
  exact hNotMem (hEq ▸ ha)

/-- Recording a flag preserves all cross-flag uniqueness and cardinality bounds. -/
theorem addFlag_limits {flags : List Flag} {flag : Flag} {value : Option Text} {acc out : Scan}
    (hNodup : (flags.map (·.long)).Nodup) (mem : flag ∈ flags)
    (limits : FlagLimits flags acc.flags) (h : addFlag flag value acc = .ok out) :
    FlagLimits flags out.flags := by
  unfold addFlag at h
  split at h
  · simp at h
  · cases takes : flag.value with
    | none =>
      cases value with
      | some _ => simp [takes] at h
      | none =>
        simp only [takes, Except.ok.injEq] at h
        subst h
        intro f hf
        have hPrior := limits f hf
        by_cases hLong : flag.long = f.long
        · have hSame : flag = f := eq_of_long_eq hNodup mem hf hLong
          subst hSame
          simp [takes]
        · have hNe : (flag.long == f.long) = false := beq_false_of_ne hLong
          simpa [List.filter_append, hNe] using hPrior
    | some kind =>
      cases value with
      | none => simp [takes] at h
      | some raw =>
        simp only [takes] at h
        split at h
        · next accepted =>
          simp only [Bool.and_eq_true] at accepted
          simp only [Except.ok.injEq] at h
          subst h
          intro f hf
          have hPrior := limits f hf
          by_cases hLong : flag.long = f.long
          · have hSame : flag = f := eq_of_long_eq hNodup mem hf hLong
            subst hSame
            have hAllowed := accepted.2
            unfold flagUseAllowed at hAllowed
            simp only [takes] at hAllowed ⊢
            cases kind with
            | claim =>
              cases hCl : claim? raw with
              | none => simp [hCl] at hAllowed
              | some kv =>
                rcases kv with ⟨k, v⟩
                simp only [hCl, Bool.and_eq_true, decide_eq_true_eq, Bool.not_eq_true',
                  List.any_eq_false] at hAllowed
                simp only [takes] at hPrior
                refine ⟨?_, ?_⟩
                · simp only [List.filter_append, List.filter_cons, List.filter_nil,
                    beq_self_eq_true, ↓reduceIte, List.length_append, List.length_cons,
                    List.length_nil]
                  exact hAllowed.1
                · simp only [List.filter_append, List.filter_cons, List.filter_nil,
                    beq_self_eq_true, ↓reduceIte, List.filterMap_append, List.filterMap_cons,
                    List.filterMap_nil, Option.bind_some, hCl, Option.map_some]
                  refine nodup_append_singleton hPrior.2 ?_
                  intro hIn
                  simp only [List.mem_filterMap, List.mem_filter, beq_iff_eq] at hIn
                  obtain ⟨u, ⟨huMem, huLong⟩, huBind⟩ := hIn
                  have hNo := hAllowed.2 u huMem
                  simp only [huLong, beq_self_eq_true] at hNo
                  cases hU2 : u.2.bind claim? with
                  | none =>
                    cases hOpt : u.2 with
                    | none => simp [hOpt] at huBind
                    | some r' =>
                      simp only [hOpt, Option.bind_some] at hU2 huBind
                      simp [hU2] at huBind
                  | some kv' =>
                    rcases kv' with ⟨k', v'⟩
                    have hEq : k' = k := by
                      cases hOpt : u.2 with
                      | none => simp [hOpt] at huBind
                      | some r' =>
                        simp only [hOpt, Option.bind_some] at hU2 huBind
                        simp only [hU2, Option.map_some, Option.some.injEq] at huBind
                        exact huBind
                    simp [hU2, hEq] at hNo
            | provenance =>
              cases hPr : provenance? raw with
              | none => simp [hPr] at hAllowed
              | some kv =>
                simp only [hPr, Bool.and_eq_true, decide_eq_true_eq, Bool.not_eq_true',
                  List.any_eq_false] at hAllowed
                simp only [takes] at hPrior
                refine ⟨?_, ?_⟩
                · simp only [List.filter_append, List.filter_cons, List.filter_nil,
                    beq_self_eq_true, ↓reduceIte, List.length_append, List.length_cons,
                    List.length_nil]
                  exact hAllowed.1
                · simp only [List.filter_append, List.filter_cons, List.filter_nil,
                    beq_self_eq_true, ↓reduceIte, List.filterMap_append, List.filterMap_cons,
                    List.filterMap_nil, Option.bind_some, hPr]
                  refine nodup_append_singleton hPrior.2 ?_
                  intro hIn
                  simp only [List.mem_filterMap, List.mem_filter, beq_iff_eq] at hIn
                  obtain ⟨u, ⟨huMem, huLong⟩, huBind⟩ := hIn
                  have hNo := hAllowed.2 u huMem
                  simp only [huLong, beq_self_eq_true, huBind] at hNo
                  exact hNo ⟨trivial, trivial⟩
            | grant =>
              simp only [decide_eq_true_eq] at hAllowed
              simp only [List.filter_append, List.filter_cons, List.filter_nil,
                beq_self_eq_true, ↓reduceIte, List.length_append, List.length_cons,
                List.length_nil]
              exact hAllowed
            | _ => trivial
          · have hNe : (flag.long == f.long) = false := beq_false_of_ne hLong
            simpa [List.filter_append, hNe] using hPrior
        · simp at h

/-- Scanning preserves all cross-flag uniqueness and cardinality bounds. -/
theorem scan_limits {flags : List Flag} (hNodup : (flags.map (·.long)).Nodup) :
    ∀ (tokens : List Text) (pending : Option Flag) (acc out : Scan),
      (∀ flag, pending = some flag → flag ∈ flags) → FlagLimits flags acc.flags →
      scan flags tokens pending acc = .ok out →
      FlagLimits flags out.flags := by
  intro tokens
  induction tokens with
  | nil =>
    intro pending acc out _ limits h
    cases pending with
    | none =>
      simp only [scan, Except.ok.injEq] at h
      exact h ▸ limits
    | some _ => simp [scan] at h
  | cons token rest ih =>
    intro pending acc out known limits h
    cases pending with
    | some flag =>
      simp only [scan] at h
      split at h
      · simp at h
      · cases added : addFlag flag (some token) acc with
        | error _ => simp [added] at h
        | ok acc' =>
          simp only [added] at h
          exact ih none acc' out (by simp)
            (addFlag_limits hNodup (known flag rfl) limits added) h
    | none =>
      simp only [scan] at h
      split at h
      · simp only [Except.ok.injEq] at h
        exact h ▸ limits
      · split at h
        · split at h
          · simp at h
          · next flag found =>
            have mem := List.mem_of_find?_eq_some found
            split at h
            · exact ih (some flag) acc out (fun other eq => by cases eq; exact mem) limits h
            · next inline _ _ _ =>
              cases added : addFlag flag inline acc with
              | error _ => simp [added] at h
              | ok acc' =>
                simp only [added] at h
                exact ih none acc' out (by simp) (addFlag_limits hNodup mem limits added) h
        · split at h
          · simp at h
          · exact ih none { acc with args := acc.args ++ [token] } out (by simp) limits h

/-- Every parsed command line enforces cross-flag token bounds: unique `--claim`
keys (≤ `Format.Token.maxClaims`), unique `--provenance` `(key, value)` pairs
(≤ `Format.Token.maxClaims`), and ≤ `Format.Token.maxGrantsPerBlock` grants. -/
theorem parse_flag_limits {tokens : List Text} {invocation : Invocation}
    (h : parse tokens = .ok invocation) :
    FlagLimits invocation.command.allFlags invocation.flags := by
  unfold parse at h
  split at h
  · simp at h
  · next command rest chosen =>
    split at h
    · simp at h
    · next scanned ran =>
      split at h
      · simp at h
      · split at h
        · simp at h
        · simp only [Except.ok.injEq] at h
          subst h
          have hNodup := flags_distinct command (choose_exact chosen).1
          have hEmpty : FlagLimits command.allFlags [] := by
            intro f _
            cases f.value with
            | none => trivial
            | some kind =>
              cases kind <;> simp [Format.Token.maxClaims, Format.Token.maxGrantsPerBlock]
          exact scan_limits hNodup rest none _ scanned (by simp) hEmpty ran

/-- A parsed command line uses only flags its command accepts, each with a
value exactly when it takes one, and that value acceptable for its kind. An
unknown flag is an error, never passed through. -/
theorem parse_declared {tokens : List Text} {invocation : Invocation}
    (h : parse tokens = .ok invocation) :
    Declared invocation.command.allFlags invocation.flags := by
  unfold parse at h
  split at h
  · simp at h
  · next command rest _ =>
    split at h
    · simp at h
    · next scanned ran =>
      split at h
      · simp at h
      · split at h
        · simp at h
        · simp only [Except.ok.injEq] at h
          subst h
          exact (scan_sound rest none _ scanned (by simp) (by simp [Declared]) ran).1

/-- Unless the command line contains a bare `--`, no positional argument
begins with `-`. A token that begins with `-` is a flag or an error. -/
theorem parse_no_dash {tokens : List Text} {invocation : Invocation}
    (h : parse tokens = .ok invocation) (noEnd : t!"--" ∉ tokens) :
    ∀ a ∈ invocation.args, a.head? ≠ some '-' := by
  unfold parse at h
  split at h
  · simp at h
  · next command rest chosen =>
    split at h
    · simp at h
    · next scanned ran =>
      split at h
      · simp at h
      · split at h
        · simp at h
        · simp only [Except.ok.injEq] at h
          subst h
          have whole := (choose_exact chosen).2
          refine (scan_sound rest none _ scanned (by simp) (by simp [Declared]) ran).2 ?_ (by simp)
          intro inRest
          exact noEnd (whole ▸ List.mem_append_right _ inRest)

/-- Every required flag declared on the matched command was supplied on the
command line (`parse_required`). -/
theorem parse_required {tokens : List Text} {invocation : Invocation}
    (h : parse tokens = .ok invocation) :
    ∀ f ∈ invocation.command.flags, f.required = true →
      ∃ v, (f.long, v) ∈ invocation.flags := by
  unfold parse at h
  split at h
  · simp at h
  · next command rest _ =>
    split at h
    · simp at h
    · next scanned _ =>
      split at h
      · simp at h
      · split at h
        · simp at h
        · next hReq =>
          simp only [Except.ok.injEq] at h
          subst h
          intro f hfMem hfReq
          unfold checkRequiredFlags at hReq
          cases hFind : command.flags.find?
              (fun fl => fl.required && !(scanned.flags.any fun u => u.1 == fl.long)) with
          | some _ => rw [hFind] at hReq; cases hReq
          | none =>
            have hNone := List.find?_eq_none.mp hFind f hfMem
            simp only [hfReq, Bool.true_and, Bool.not_eq_true', Bool.not_eq_false] at hNone
            obtain ⟨⟨k, v⟩, hIn, hEq⟩ := List.any_eq_true.mp hNone
            have hk : k = f.long := beq_iff_eq.mp hEq
            subst hk
            exact ⟨v, hIn⟩

/-! ## Exit status -/

/-- Why a command failed. Each class has its own exit status. -/
inductive Failure where
  /-- The command line was rejected by `parse`, or a flag a command needs
  (such as `--store`) is missing. Nothing was read or sent. -/
  | usage
  /-- The store or the client refused the operation as not allowed: a write
  the token does not cover, a fenced writer, a second write to a tag, a
  checkout into a directory that is not empty, a store opened read-only. -/
  | refused
  /-- The operation lost to concurrent or divergent work: a WAL sequence slot
  was already claimed (`If-None-Match: *`), a branch diverged, or a merge under
  policy `fail` found conflicts. Running the command again may succeed. -/
  | conflict
  /-- A ref, commit, path, or object does not exist, or the token does not
  let the caller see it; the two are not told apart. -/
  | notFound
  /-- The store could not be reached, answered with a server error, or the
  commit window ran out. Nothing is known to be wrong with the data. -/
  | unavailable
  /-- Bytes failed verification against their identifier, or an object is
  not in canonical form. -/
  | corrupt
  deriving DecidableEq, Repr

/-- The exit status of a failure. 0 is success; 1 is left to a command that
`job run` ran and that failed on its own account. -/
def Failure.status : Failure → Nat
  | .usage => 2
  | .refused => 3
  | .conflict => 4
  | .notFound => 5
  | .unavailable => 6
  | .corrupt => 7

/-- Every failure class. -/
def Failure.all : List Failure :=
  [.usage, .refused, .conflict, .notFound, .unavailable, .corrupt]

/-- Different failure classes exit with different statuses. -/
theorem Failure.status_injective {a b : Failure} (same : a.status = b.status) : a = b := by
  cases a <;> cases b <;> first | rfl | (simp [Failure.status] at same)

/-- No failure exits with 0 or 1. -/
theorem Failure.status_nonzero (failure : Failure) : 2 ≤ failure.status := by
  cases failure <;> simp [Failure.status]

example : view? t!"heads/main:src/lib" =
    some ⟨.ref ⟨.heads, [bytes t!"main"]⟩, [bytes t!"src", bytes t!"lib"]⟩ := by decide
example : view? t!"heads/main" = some ⟨.ref ⟨.heads, [bytes t!"main"]⟩, []⟩ := by decide
example : view? t!"heads/main:" = none := by decide
example : view? t!"heads/main:a/../b" = none := by decide
example : view? t!"main" = none := by decide
example : storeUrl? t!"file:///var/lib/terrane" = some (.file t!"/var/lib/terrane") := by decide
example : storeUrl? t!"file://relative" = none := by decide
example : storeUrl? t!"s3://bucket/a/b" = some (.s3 t!"bucket" t!"a/b") := by decide
example : storeUrl? t!"gs://bucket" = some (.gs t!"bucket" []) := by decide
example : storeUrl? t!"https://store.example/" = some (.gateway t!"store.example") := by decide
example : storeUrl? t!"http://store.example/" = none := by decide
example : domain? t!"public" = some .public := by decide
example : domain? t!"team.a-1" = some (.private (bytes t!"team.a-1")) := by decide
example : domain? t!"." = none := by decide
example : domain? t!".." = none := by decide

end Terrane.Cli
