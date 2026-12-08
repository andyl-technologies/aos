import Terrane.Base
import Terrane.Relation

/-!
# Refs

A ref is a named, mutable pointer to a commit. Refs are the only mutable
state in a store: everything else is immutable and named by its digest. All
coordination between writers therefore happens here, and it happens through
one primitive, the object store's compare-and-swap of a whole record.

A ref name is `heads/<path>`, `tags/<path>`, or `jobs/<path>`, where the path
is one or more valid UTF-8 protocol names (`validUtf8Name`) joined by `/`.
Heads are branches, tags are permanent names for commits, and job refs hold
the progress of tree jobs.

A ref's value is a record `{target, seq, epoch}`:

* `target` is a commit id or `deleted`.
* `seq` counts the writes to this name. The first record has `seq = 1` and
  every write stores exactly the previous `seq` plus one. Deleting a branch
  is an ordinary write of a `deleted` record, so the record stays and the
  count goes on. A name that is created again after deletion continues the
  same count. Because `seq` never repeats for a name, it identifies the
  record and serves as the entity tag of the HTTP protocol.
* `retired` lists the commits the ref stopped reaching within the last
  `delay` (the collector's wait, 8 hours), each with the time it was
  replaced. A write that moves the ref to a commit that does not descend
  from the old one, and every delete, puts the old commit there (replacing
  any older entry for the same commit so each commit appears at most once
  with its latest timestamp); every write drops the entries that are `delay`
  old. The collector counts retired commits as roots. This is what makes a
  fork, which uploads nothing, safe against a concurrent delete or reset of
  the ref it read.
* `epoch` fences writers. A token may carry a caveat naming a ref and an
  epoch `n`; such a write is accepted only while the record's epoch is `n`.
  The epoch never goes down, so an administrator who raises it cuts off every
  holder of such a token at once and for good. A ref that does not exist yet
  has epoch 0.

What an implementer must do: read the record, decide the new record, and
write it with one compare-and-swap that expects the record read (`check`).
There is no other way to change a ref. A tag is written once, when absent,
and never again. After a lost reply, read the record again and conclude as
`conclude` says; sending the same compare-and-swap again is always safe.

Theorems:

* `split_join`, `Name.parse_render`, `Name.render_parse`: a valid name has
  one text form and parsing inverts rendering.
* `check_written`: exactly when a write is accepted.
* `advance`: along any run, a name's record is unchanged or has a higher
  `seq` and an epoch not lower.
* `never_restarts`: a record, once present, is never absent again, and a
  different later record has a higher `seq`; this covers deletion and
  creation after deletion.
* `reachable_logged`, `Chain.seq_lt`, `Chain.expected_ne`: the accepted
  writes to a name form a chain, each expecting the record the previous one
  stored, with strictly increasing `seq` and pairwise different expectations.
* `second_writer_fails`: of two writes expecting the same record, at most
  one is ever accepted.
* `fenced_out`: once the epoch has passed `n`, no write fenced at `n` is
  accepted.
* `tag_fixed`: a tag's record never changes.
* `retired_young`, `retired_nodup`, `reachable_retired_nodup`: every retired
  entry is younger than `delay` at the write that stored it, and each commit
  ID appears at most once, so the list stays short.
* `replaced_retained`, `delete_retains`, `entry_kept`, `retained_until`,
  `held_stays_root`: a commit a ref stops reaching stays in the record for
  `delay`; only a write marked `descends` replaces a commit without
  retaining it.
* `created_empty`, `tag_no_retired`: a new name, and every tag, has nothing
  retired.
* `applied_not_expected`, `moved_never_applies`: what a writer may conclude
  after a lost reply.
-/

namespace Terrane.Refs

/-! ## Names -/

/-- The three kinds of ref. -/
inductive Space where
  /-- Branches: `heads/...`. -/
  | heads
  /-- Tags: `tags/...`. Created once, never changed. -/
  | tags
  /-- Tree-job progress: `jobs/...`. -/
  | jobs
  deriving DecidableEq, Repr

/-- A ref name: its kind, then the path components below it. -/
structure Name where
  /-- Which kind of ref. -/
  space : Space
  /-- The components after the first. A valid name has at least one, and
  each is a valid UTF-8 protocol name (`validUtf8Name`). -/
  path : List Bytes
  deriving DecidableEq, Repr

/-- Whether a name is well-formed. Every operation refuses a name that is
not. -/
def Name.valid (name : Name) : Bool :=
  !name.path.isEmpty && name.path.all validUtf8Name

/-- The first component of a kind, in ASCII: `heads`, `tags`, `jobs`. -/
def Space.text : Space → Bytes
  | .heads => [0x68, 0x65, 0x61, 0x64, 0x73]
  | .tags => [0x74, 0x61, 0x67, 0x73]
  | .jobs => [0x6A, 0x6F, 0x62, 0x73]

/-- The kind a first component names. -/
def Space.parse (text : Bytes) : Option Space :=
  if text = Space.heads.text then some .heads
  else if text = Space.tags.text then some .tags
  else if text = Space.jobs.text then some .jobs
  else none

/-- Puts a byte in front of the first component. -/
def pushFront (b : UInt8) : List Bytes → List Bytes
  | [] => [[b]]
  | first :: rest => (b :: first) :: rest

/-- Splits text at every `/` (0x2F). The result is never empty, and empty
components are kept, so that no malformed text is silently repaired. -/
def split : Bytes → List Bytes
  | [] => [[]]
  | b :: rest => if b = 0x2F then [] :: split rest else pushFront b (split rest)

/-- Joins components with `/`. -/
def join : List Bytes → Bytes
  | [] => []
  | [last] => last
  | first :: second :: rest => first ++ 0x2F :: join (second :: rest)

/-- The text form of a name, as used in store keys and URLs. -/
def Name.render (name : Name) : Bytes :=
  join (name.space.text :: name.path)

/-- Parses the text form of a name. Answers only for a valid name. -/
def Name.parse (text : Bytes) : Option Name :=
  match split text with
  | first :: path =>
    (Space.parse first).bind fun space =>
      if (Name.mk space path).valid then some ⟨space, path⟩ else none
  | [] => none

/-- The ref-name validator: whether text is the text form of a valid name. -/
def validRefName (text : Bytes) : Bool :=
  (Name.parse text).isSome

theorem split_ne_nil : ∀ (text : Bytes), split text ≠ []
  | [] => by simp [split]
  | b :: rest => by
    rw [split]
    split
    · simp
    · cases h : split rest <;> simp [pushFront]

theorem split_of_no_slash : ∀ {c : Bytes}, 0x2F ∉ c → split c = [c]
  | [], _ => rfl
  | b :: c, free => by
    have ⟨ne, free'⟩ : ¬(0x2F = b) ∧ 0x2F ∉ c := by simpa using free
    have ne' : ¬b = 0x2F := fun eq => ne eq.symm
    simp [split, ne', split_of_no_slash free', pushFront]

theorem split_append : ∀ {c : Bytes} (rest : Bytes), 0x2F ∉ c →
    split (c ++ 0x2F :: rest) = c :: split rest
  | [], rest, _ => by simp [split]
  | b :: c, rest, free => by
    have ⟨ne, free'⟩ : ¬(0x2F = b) ∧ 0x2F ∉ c := by simpa using free
    have ne' : ¬b = 0x2F := fun eq => ne eq.symm
    simp [split, ne', split_append rest free', pushFront]

/-- Splitting inverts joining for components that contain no `/`. -/
theorem split_join : ∀ {parts : List Bytes}, parts ≠ [] → (∀ c ∈ parts, 0x2F ∉ c) →
    split (join parts) = parts
  | [], nonempty, _ => absurd rfl nonempty
  | [last], _, free => split_of_no_slash (free last (by simp))
  | first :: second :: rest, _, free => by
    rw [join, split_append _ (free first (by simp)),
      split_join (by simp) (fun c mem => free c (List.mem_cons_of_mem _ mem))]

/-- Joining inverts splitting: text has one decomposition. -/
theorem join_split : ∀ (text : Bytes), join (split text) = text
  | [] => rfl
  | b :: rest => by
    have ih := join_split rest
    rw [split]
    cases parts : split rest with
    | nil => exact absurd parts (split_ne_nil rest)
    | cons first more =>
      rw [parts] at ih
      split
      · next slash => rw [join, List.nil_append, ih, slash]
      · cases more <;> simp_all [pushFront, join]

theorem Space.parse_text (space : Space) : Space.parse space.text = some space := by
  cases space <;> decide

theorem Space.text_of_parse {text : Bytes} {space : Space} (parsed : Space.parse text = some space) :
    space.text = text := by
  unfold Space.parse at parsed
  split at parsed
  · next eq => cases parsed; exact eq.symm
  · split at parsed
    · next eq => cases parsed; exact eq.symm
    · split at parsed
      · next eq => cases parsed; exact eq.symm
      · cases parsed

theorem Space.no_slash (space : Space) : 0x2F ∉ space.text := by
  cases space <;> decide

theorem validName_no_slash {name : Bytes} (valid : validName name = true) : 0x2F ∉ name := by
  simp only [validName, Bool.and_eq_true, Bool.not_eq_true', List.contains_eq_mem,
    decide_eq_false_iff_not] at valid
  exact valid.1.1.1.2

theorem validUtf8Name_no_slash {name : Bytes} (valid : validUtf8Name name = true) : 0x2F ∉ name :=
  validName_no_slash (validName_of_validUtf8Name valid)

/-- Parsing the text of a valid name gives the name back, so different valid
names have different texts. -/
theorem Name.parse_render {name : Name} (valid : name.valid = true) :
    Name.parse name.render = some name := by
  have free : ∀ c ∈ name.space.text :: name.path, 0x2F ∉ c := by
    intro c mem
    rcases List.mem_cons.mp mem with rfl | inPath
    · exact name.space.no_slash
    · simp only [Name.valid, Bool.and_eq_true, List.all_eq_true] at valid
      exact validUtf8Name_no_slash (valid.2 c inPath)
  simp [Name.parse, Name.render, split_join (List.cons_ne_nil _ _) free, Space.parse_text, valid]

/-- Whatever parses is valid and is rendered back to the same text, so a
name has exactly one text form. -/
theorem Name.render_parse {text : Bytes} {name : Name} (parsed : Name.parse text = some name) :
    name.valid = true ∧ name.render = text := by
  unfold Name.parse at parsed
  split at parsed
  · next first path parts =>
    cases kind : Space.parse first with
    | none => simp [kind] at parsed
    | some space =>
      simp only [kind, Option.bind_some] at parsed
      split at parsed
      · next valid =>
        cases parsed
        refine ⟨valid, ?_⟩
        rw [Name.render, Space.text_of_parse kind, ← parts, join_split]
      · exact nomatch parsed
  · exact nomatch parsed

/-! ## Records and the compare-and-swap -/

/-- What a ref points at. -/
inductive Target where
  /-- A commit. -/
  | commit (id : Digest)
  /-- Nothing: the branch was deleted. The record remains so that `seq`
  carries on. -/
  | deleted
  deriving DecidableEq, Repr

/-- The value stored under a ref name. -/
structure Record where
  /-- The commit, or `deleted`. -/
  target : Target
  /-- The number of writes this name has seen, this one included. -/
  seq : Nat
  /-- The fencing epoch. -/
  epoch : Nat
  /-- The commits this ref stopped reaching, each with the time it was
  replaced, newest first. The collector treats every one as a root. -/
  retired : List (Digest × Nat)
  deriving DecidableEq, Repr

/-- The ref store: the record under each name; `none` for a name never
written. -/
abbrev Store := Name → Option Record

/-- The `seq` of a possibly absent record: 0 when absent. -/
def seqOf : Option Record → Nat
  | none => 0
  | some record => record.seq

/-- The epoch of a possibly absent record: 0 when absent. -/
def epochOf : Option Record → Nat
  | none => 0
  | some record => record.epoch

/-- Which record may replace which. Creation stores `seq = 1` and a commit.
Any later write stores the old `seq` plus one and an epoch not lower, and is
never to a tag. Deleting, restoring, moving, and raising the epoch are all
this one rule. -/
def allowed (name : Name) : Option Record → Record → Bool
  | none, new => new.seq == 1 && new.target != .deleted
  | some old, new =>
    name.space != .tags && new.seq == old.seq + 1 && decide (old.epoch ≤ new.epoch)

/-- One attempted write: a compare-and-swap of a whole record. -/
structure Write where
  /-- The ref. -/
  name : Name
  /-- The record the writer read; `none` when it read that there is none. -/
  expected : Option Record
  /-- The record to store. -/
  new : Record
  /-- The epoch named by the writer's token for this ref, if its token
  carries such a caveat. -/
  fence : Option Nat
  /-- The writer's claim that the new commit has the replaced commit as an
  ancestor or is that commit, so the replaced commit stays reachable from
  the ref. The gateway accepts the claim only after computing it itself
  (`History.descends`). It has no meaning when the new target is `deleted`. -/
  descends : Bool
  /-- The store's time of the write, in seconds. -/
  now : Nat
  deriving DecidableEq, Repr

/-- Monotonic retirement timestamp for `id` when `w` retires it: the maximum
of `w.now` and every still-live retirement timestamp for `id` in `kept`, so
backward clock skew can never shorten an already-retired commit's window. -/
def retireTime (id : Digest) (now : Nat) (kept : List (Digest × Nat)) : Nat :=
  (kept.filter fun e => e.1 == id).foldl (fun acc e => max acc e.2) now

private theorem foldl_max_ge_init (init : Nat) :
    ∀ (xs : List (Digest × Nat)), init ≤ xs.foldl (fun acc e => max acc e.2) init
  | [] => Nat.le_refl _
  | x :: rest =>
    Nat.le_trans (Nat.le_max_left init x.2) (foldl_max_ge_init (max init x.2) rest)

private theorem foldl_max_ge_mem (init : Nat) :
    ∀ (xs : List (Digest × Nat)) {e : Digest × Nat},
      e ∈ xs → e.2 ≤ xs.foldl (fun acc x => max acc x.2) init
  | [], _, h => nomatch h
  | x :: rest, e, h => by
    rcases List.mem_cons.mp h with rfl | hRest
    · exact Nat.le_trans (Nat.le_max_right init e.2) (foldl_max_ge_init (max init e.2) rest)
    · exact foldl_max_ge_mem (max init x.2) rest hRest

theorem retireTime_ge_now (id : Digest) (now : Nat) (kept : List (Digest × Nat)) :
    now ≤ retireTime id now kept :=
  foldl_max_ge_init now _

theorem retireTime_ge_mem {id : Digest} {now : Nat} {kept : List (Digest × Nat)}
    {e : Digest × Nat} (hMem : e ∈ kept) (hId : e.1 = id) :
    e.2 ≤ retireTime id now kept :=
  foldl_max_ge_mem now _ (List.mem_filter.mpr ⟨hMem, beq_iff_eq.mpr hId⟩)

/-- The `retired` list a write must store. Nothing for a new name. Otherwise
the old list without the entries that are `delay` old or older (evaluated with
overflow-safe subtraction `w.now - entry.2 < delay` / `0 < delay`; in Nat
arithmetic, `w.now < entry.2 + delay` is exact and equivalent to
`w.now - entry.2 < delay` whenever `0 < delay`), and in front of it the
replaced commit with `retireTime id w.now kept` (monotonic under backward clock
skew), unless the write descends from it. Prepending `(id, retireTime ...)`
filters out any older entry for the same commit `id`, so each commit appears
at most once with its latest retirement timestamp. A delete never descends, so
it always retains. -/
def retiredAfter (delay : Nat) (current : Option Record) (w : Write) : List (Digest × Nat) :=
  match current with
  | none => []
  | some old =>
    let kept := old.retired.filter fun entry => decide (w.now < entry.2 + delay)
    match old.target with
    | .commit id =>
      if w.descends && w.new.target != .deleted then kept
      else (id, retireTime id w.now kept) :: kept.filter fun entry => entry.1 != id
    | .deleted => kept

/-- The answer to an attempted write. -/
inductive Outcome where
  /-- The record was stored. -/
  | written
  /-- The name is not a valid ref name. -/
  | badName
  /-- The writer's token names an epoch that is not the ref's current one. -/
  | fenced
  /-- The ref does not hold the expected record. The writer reads again. -/
  | conflict
  /-- The new record breaks the rule in `allowed` or does not carry the
  `retired` list that `retiredAfter` prescribes. -/
  | invalid
  deriving DecidableEq, Repr

/-- Decides an attempted write against the current record. The checks run in
this order, and the first that fails is the answer. The comparison and the
store happen as one atomic step of the object store. -/
def check (delay : Nat) (current : Option Record) (w : Write) : Outcome :=
  if !w.name.valid then .badName
  else if w.fence.any (· != epochOf current) then .fenced
  else if w.expected != current then .conflict
  else if !allowed w.name current w.new then .invalid
  else if w.new.retired != retiredAfter delay current w then .invalid
  else .written

variable {delay : Nat}

/-- A write is accepted exactly when the name is valid, the fence (if any)
is the current epoch, the expected record is the current one, the new record
is allowed to follow it, and the new record retains what it must. -/
theorem check_written {current : Option Record} {w : Write} :
    check delay current w = .written ↔
      w.name.valid = true ∧ (∀ n, w.fence = some n → n = epochOf current) ∧
        w.expected = current ∧ allowed w.name current w.new = true ∧
        w.new.retired = retiredAfter delay current w := by
  unfold check
  cases fence : w.fence <;> by_cases valid : w.name.valid = true <;>
    by_cases same : w.expected = current <;>
    by_cases rule : allowed w.name current w.new = true <;>
    by_cases kept : w.new.retired = retiredAfter delay current w <;>
    simp [*] <;> split <;> simp_all

theorem allowed_seq {name : Name} {current : Option Record} {new : Record}
    (rule : allowed name current new = true) : new.seq = seqOf current + 1 := by
  cases current <;> simp_all [allowed, seqOf]

theorem allowed_epoch {name : Name} {current : Option Record} {new : Record}
    (rule : allowed name current new = true) : epochOf current ≤ new.epoch := by
  cases current <;> simp_all [allowed, epochOf]

theorem allowed_tag {name : Name} {current : Option Record} {new : Record}
    (rule : allowed name current new = true) (tag : name.space = .tags) : current = none := by
  cases current <;> simp_all [allowed]

/-! ## The ref store as a transition system -/

/-- The ref store and, for the theorems only, the list of accepted writes,
newest first. An implementation keeps no such list; the `logs/` objects it
writes after each accepted write are a convenience that nothing reads for a
decision. -/
structure State where
  /-- The current records. -/
  refs : Store
  /-- Every accepted write, newest first. -/
  log : List Write

/-- The store with no refs. -/
def State.init : State := ⟨fun _ => none, []⟩

/-- The state after an accepted write. -/
def State.write (s : State) (w : Write) : State :=
  ⟨fun name => if name = w.name then some w.new else s.refs name, w :: s.log⟩

/-- The only transition: one accepted compare-and-swap. -/
inductive Step (delay : Nat) : State → State → Prop where
  | write {s : State} {w : Write} : check delay (s.refs w.name) w = .written → Step delay s (s.write w)

/-- Attempts a write: the answer and the state after it. A refused write
changes nothing. -/
def attempt (delay : Nat) (s : State) (w : Write) : Outcome × State :=
  let outcome := check delay (s.refs w.name) w
  (outcome, if outcome = .written then s.write w else s)

/-- Attempts a write whose name arrives as text, as it does in a request.
Text that is not a valid ref name is refused before anything is read. -/
def attemptText (delay : Nat) (s : State) (name : Bytes) (expected : Option Record) (new : Record)
    (fence : Option Nat) (descends : Bool) (now : Nat) : Outcome × State :=
  match Name.parse name with
  | some name => attempt delay s ⟨name, expected, new, fence, descends, now⟩
  | none => (.badName, s)

/-- An accepted attempt is a step; a refused one leaves the state alone. -/
theorem attempt_step (s : State) (w : Write) :
    ((attempt delay s w).1 = .written ∧ Step delay s (attempt delay s w).2) ∨
      ((attempt delay s w).1 ≠ .written ∧ (attempt delay s w).2 = s) := by
  by_cases ok : check delay (s.refs w.name) w = .written
  · exact .inl ⟨ok, by simpa [attempt, ok] using Step.write ok⟩
  · exact .inr ⟨ok, by simp [attempt, ok]⟩

/-- How one name's record may differ between an earlier and a later state:
not at all, or by a higher `seq` with an epoch not lower. -/
def Advance (old new : Option Record) : Prop :=
  new = old ∨ (seqOf old < seqOf new ∧ epochOf old ≤ epochOf new)

theorem Step.advance {s t : State} (step : Step delay s t) (name : Name) :
    Advance (s.refs name) (t.refs name) := by
  cases step with
  | @write w ok =>
    obtain ⟨_, _, _, rule, _⟩ := check_written.mp ok
    by_cases here : name = w.name
    · subst here
      have stored : (s.write w).refs w.name = some w.new := by simp [State.write]
      have seq := allowed_seq rule
      rw [stored]
      exact .inr ⟨by show _ < w.new.seq; omega, allowed_epoch rule⟩
    · exact .inl (by simp [State.write, here])

/-- Along any run, each name's record is unchanged or has a higher `seq` and
an epoch not lower. -/
theorem advance {s t : State} (run : Star (Step delay) s t) (name : Name) :
    Advance (s.refs name) (t.refs name) := by
  induction run with
  | refl => exact .inl rfl
  | tail _ step ih =>
    rcases ih with same | ⟨seqUp, epochUp⟩ <;> rcases step.advance name with same' | ⟨seqUp', epochUp'⟩
    · exact .inl (same'.trans same)
    · exact .inr (same ▸ ⟨seqUp', epochUp'⟩)
    · exact .inr (same' ▸ ⟨seqUp, epochUp⟩)
    · exact .inr ⟨Nat.lt_trans seqUp seqUp', Nat.le_trans epochUp epochUp'⟩

/-- A name's history never restarts. Once a record exists the name always
has one, and any different later record has a higher `seq`. In particular
the record that follows a `deleted` record, and every record after it, has
a higher `seq` than every record the name held before. -/
theorem never_restarts {s t : State} (run : Star (Step delay) s t) {name : Name} {record : Record}
    (present : s.refs name = some record) :
    ∃ later, t.refs name = some later ∧ (later = record ∨ record.seq < later.seq) := by
  rcases advance run name with same | ⟨seqUp, _⟩
  · exact ⟨record, same.trans present, .inl rfl⟩
  · rw [present] at seqUp
    cases after : t.refs name with
    | none => simp [after, seqOf] at seqUp
    | some later => exact ⟨later, rfl, .inr (by simpa [after, seqOf] using seqUp)⟩

/-- Two writers that read the same record cannot both succeed: after one
write is accepted, a write to the same name expecting the same record is
refused in every later state. So is the first write itself if it is sent
again, which makes repeating a compare-and-swap safe. -/
theorem second_writer_fails {s t : State} {first second : Write}
    (accepted : check delay (s.refs first.name) first = .written) (run : Star (Step delay) (s.write first) t)
    (sameName : second.name = first.name) (sameExpected : second.expected = first.expected) :
    check delay (t.refs second.name) second ≠ .written := by
  intro again
  obtain ⟨_, _, expected, rule, _⟩ := check_written.mp accepted
  obtain ⟨_, _, expected', _, _⟩ := check_written.mp again
  have stored : (s.write first).refs first.name = some first.new := by simp [State.write]
  have ⟨later, current, order⟩ := never_restarts run stored
  have seq := allowed_seq rule
  rw [sameName, sameExpected, expected, current] at expected'
  rw [expected'] at seq
  rcases order with rfl | above <;> simp [seqOf] at seq <;> omega

/-- A writer whose token names epoch `n` never succeeds once the ref's epoch
has passed `n`. Raising the epoch is therefore a permanent cut-off. -/
theorem fenced_out {s t : State} (run : Star (Step delay) s t) {w : Write} {n : Nat}
    (fence : w.fence = some n) (passed : n < epochOf (s.refs w.name)) :
    check delay (t.refs w.name) w ≠ .written := by
  intro accepted
  obtain ⟨_, fenced, _, _, _⟩ := check_written.mp accepted
  have current := fenced n fence
  rcases advance run w.name with same | ⟨_, epochUp⟩
  · rw [same] at current
    omega
  · omega

/-- A tag's record never changes after creation. -/
theorem tag_fixed {s t : State} (run : Star (Step delay) s t) {name : Name} {record : Record}
    (tag : name.space = .tags) (present : s.refs name = some record) :
    t.refs name = some record := by
  induction run with
  | refl => exact present
  | tail _ step ih =>
    cases step with
    | @write w ok =>
      obtain ⟨_, _, _, rule, _⟩ := check_written.mp ok
      by_cases here : name = w.name
      · subst here
        rw [allowed_tag rule tag] at ih
        exact nomatch ih
      · simpa [State.write, here] using ih

/-! ## Retention

Forking is one ref write and uploads nothing, so a reader may be about to
create a ref at a commit this ref is just letting go of. The record therefore
keeps every commit it stops reaching for `delay`, the collector's wait, and
the collector counts those commits as roots. -/

/-- A new name starts with nothing retired. -/
theorem created_empty {w : Write} (accepted : check delay none w = .written) :
    w.new.retired = [] :=
  (check_written.mp accepted).2.2.2.2

/-- The bound on `retired`: every entry of an accepted record is younger
than `delay` at the time of the write. The list holds at most the
replacements of the last `delay` that did not descend. -/
theorem retired_young (positive : 0 < delay) {current : Option Record} {w : Write}
    (accepted : check delay current w = .written) :
    ∀ entry ∈ w.new.retired, w.now < entry.2 + delay := by
  obtain ⟨_, _, _, _, kept⟩ := check_written.mp accepted
  intro entry mem
  rw [kept] at mem
  unfold retiredAfter at mem
  cases current with
  | none => exact nomatch mem
  | some old =>
    simp only at mem
    cases target : old.target with
    | commit cid =>
      simp only [target] at mem
      split at mem
      · exact (by simpa using mem : _ ∧ _).2
      · rcases List.mem_cons.mp mem with rfl | inKept
        · have hGe := retireTime_ge_now cid w.now
            (old.retired.filter fun entry => w.now < entry.2 + delay)
          omega
        · have inKept := (List.mem_filter.mp inKept).1
          exact (by simpa using inKept : _ ∧ _).2
    | deleted =>
      simp only [target] at mem
      exact (by simpa using mem : _ ∧ _).2

/-- A write that replaces a commit either is marked `descends` and stores a
commit, or retains the replaced commit with the time of the write. -/
theorem replaced_retained {current : Record} {w : Write} {id : Digest}
    (accepted : check delay (some current) w = .written) (held : current.target = .commit id) :
    (w.descends = true ∧ w.new.target ≠ .deleted) ∨
      ∃ t, w.now ≤ t ∧ (id, t) ∈ w.new.retired := by
  obtain ⟨_, _, _, _, kept⟩ := check_written.mp accepted
  rw [kept]
  by_cases marked : w.descends = true ∧ w.new.target ≠ .deleted
  · exact .inl marked
  · refine .inr ?_
    have unmarked : (w.descends && w.new.target != .deleted) = false := by
      simpa [Bool.and_eq_false_iff] using marked
    exact ⟨retireTime id w.now (current.retired.filter fun entry => w.now < entry.2 + delay),
      retireTime_ge_now id w.now _,
      by simp [retiredAfter, held, unmarked]⟩

/-- A delete always retains the commit it removes. -/
theorem delete_retains {current : Record} {w : Write} {id : Digest}
    (accepted : check delay (some current) w = .written) (held : current.target = .commit id)
    (delete : w.new.target = .deleted) : ∃ t, w.now ≤ t ∧ (id, t) ∈ w.new.retired :=
  (replaced_retained accepted held).resolve_left fun marked => marked.2 delete

/-- A write keeps every retired entry that is still younger than `delay`,
either unchanged or refreshed with `w.now` when the same commit is retired
again. -/
theorem entry_kept {current : Record} {w : Write} {entry : Digest × Nat}
    (accepted : check delay (some current) w = .written) (mem : entry ∈ current.retired)
    (young : w.now < entry.2 + delay) :
    ∃ t, entry.2 ≤ t ∧ (entry.1, t) ∈ w.new.retired := by
  obtain ⟨_, _, _, _, kept⟩ := check_written.mp accepted
  rw [kept]
  have inKept : entry ∈ current.retired.filter fun e => decide (w.now < e.2 + delay) := by
    simp [mem, young]
  unfold retiredAfter
  cases target : current.target with
  | commit id =>
    simp only [target]
    split
    · exact ⟨entry.2, Nat.le_refl _, inKept⟩
    · by_cases same : entry.1 = id
      · exact ⟨retireTime id w.now _, retireTime_ge_mem inKept same, same ▸ List.mem_cons_self⟩
      · exact ⟨entry.2, Nat.le_refl _,
          List.mem_cons_of_mem _ (List.mem_filter.mpr ⟨inKept, by simp [same]⟩)⟩
  | deleted =>
    simp only [target]
    exact ⟨entry.2, Nat.le_refl _, inKept⟩

/-- Re-retiring an already-retired commit under backward clock skew
(`w.now < tOld`) never decreases its retirement timestamp: the resulting entry
in `retiredAfter` satisfies `max w.now tOld ≤ t`. -/
theorem retiredAfter_monotonic_skew (delay : Nat) {old : Record} {w : Write}
    {id : Digest} {tOld : Nat}
    (hTarget : old.target = .commit id)
    (hMem : (id, tOld) ∈ old.retired)
    (hYoung : w.now < tOld + delay)
    (hNoDesc : (w.descends && w.new.target != .deleted) = false) :
    ∃ t, max w.now tOld ≤ t ∧ (id, t) ∈ retiredAfter delay (some old) w := by
  have hInKept : (id, tOld) ∈ old.retired.filter fun e => decide (w.now < e.2 + delay) :=
    List.mem_filter.mpr ⟨hMem, decide_eq_true hYoung⟩
  unfold retiredAfter
  simp only [hTarget, hNoDesc, Bool.false_eq_true, ↓reduceIte]
  exact ⟨retireTime id w.now _,
    Nat.max_le.mpr ⟨retireTime_ge_now id w.now _, retireTime_ge_mem hInKept rfl⟩,
    List.mem_cons_self⟩

/-- A run in which every accepted write carries a time in `[since, limit)`,
reflecting a non-decreasing store clock after `since`. -/
inductive RunBefore (delay since limit : Nat) : State → State → Prop where
  | refl (s : State) : RunBefore delay since limit s s
  | tail {s t : State} {w : Write} : RunBefore delay since limit s t →
    check delay (t.refs w.name) w = .written → since ≤ w.now → w.now < limit →
    RunBefore delay since limit s (t.write w)

/-- A retired commit stays in the record (with its original timestamp or a
newer one) through every write made less than `delay` after the entry's
time. -/
theorem retained_until {s t : State} {name : Name} {record : Record} {entry : Digest × Nat}
    (run : RunBefore delay entry.2 (entry.2 + delay) s t) (present : s.refs name = some record)
    (mem : entry ∈ record.retired) :
    ∃ later time, t.refs name = some later ∧ entry.2 ≤ time ∧ (entry.1, time) ∈ later.retired := by
  induction run with
  | refl => exact ⟨record, entry.2, present, Nat.le_refl _, mem⟩
  | @tail t w _ accepted _ young ih =>
    obtain ⟨later, time, current, mono, inLater⟩ := ih
    by_cases here : name = w.name
    · subst here
      rw [current] at accepted
      have stillYoung : w.now < time + delay := by omega
      obtain ⟨time', hGe, hIn⟩ := entry_kept accepted inLater stillYoung
      exact ⟨w.new, time', by simp [State.write], Nat.le_trans mono hGe, hIn⟩
    · exact ⟨later, time, by simpa [State.write, here] using current, mono, inLater⟩

/-- Every commit a ref held is, for `delay` after the write that replaced
it, still in the record's `retired` list (with timestamp at least `w.now`),
unless that write was marked `descends` and stored a commit, in which case
the commit is still reachable from the ref's new value. The collector, which
walks from every current and retired value, therefore reaches the commit for
the whole of that span. -/
theorem held_stays_root {s t : State} {w : Write} {current : Record} {id : Digest}
    (present : s.refs w.name = some current) (held : current.target = .commit id)
    (accepted : check delay (s.refs w.name) w = .written)
    (run : RunBefore delay w.now (w.now + delay) (s.write w) t) :
    (w.descends = true ∧ w.new.target ≠ .deleted) ∨
      ∃ later time, t.refs w.name = some later ∧ w.now ≤ time ∧ (id, time) ∈ later.retired := by
  rw [present] at accepted
  rcases replaced_retained accepted held with marked | ⟨t0, hT0, retained⟩
  · exact .inl marked
  · have hWalk : ∀ {u : State}, RunBefore delay w.now (w.now + delay) (s.write w) u →
        ∃ later time, u.refs w.name = some later ∧ t0 ≤ time ∧ (id, time) ∈ later.retired := by
      intro u hRun
      induction hRun with
      | refl => exact ⟨w.new, t0, by simp [State.write], Nat.le_refl _, retained⟩
      | @tail u' w' _ acc' _ young' ih' =>
        obtain ⟨later, time, cur, mono, inLater⟩ := ih'
        by_cases here : w.name = w'.name
        · rw [here] at cur ⊢
          rw [cur] at acc'
          have stillYoung : w'.now < time + delay := by omega
          obtain ⟨time', hGe, hIn⟩ := entry_kept acc' inLater stillYoung
          exact ⟨w'.new, time', by simp [State.write], Nat.le_trans mono hGe, hIn⟩
        · exact ⟨later, time, by simpa [State.write, here] using cur, mono, inLater⟩
    obtain ⟨later, time, hRef, hGe, hIn⟩ := hWalk run
    exact .inr ⟨later, time, hRef, Nat.le_trans hT0 hGe, hIn⟩

private theorem nodup_map_fst_filter {xs : List (Digest × Nat)} {p : Digest × Nat → Bool}
    (nodup : (xs.map Prod.fst).Nodup) : ((xs.filter p).map Prod.fst).Nodup := by
  induction xs with
  | nil => exact .nil
  | cons head tail ih =>
    rw [List.map_cons, List.nodup_cons] at nodup
    simp only [List.filter_cons]
    split
    · rw [List.map_cons, List.nodup_cons]
      refine ⟨fun mem => ?_, ih nodup.2⟩
      obtain ⟨e, he, eq⟩ := List.mem_map.mp mem
      exact nodup.1 (List.mem_map.mpr ⟨e, (List.mem_filter.mp he).1, eq⟩)
    · exact ih nodup.2

/-- Deduplication preserves uniqueness of commit IDs in `retired`: if the
previous record had no duplicate commit IDs, neither does the new one. -/
theorem retired_nodup {current : Option Record} {w : Write}
    (accepted : check delay current w = .written)
    (before : ∀ r, current = some r → (r.retired.map Prod.fst).Nodup) :
    (w.new.retired.map Prod.fst).Nodup := by
  obtain ⟨_, _, _, _, kept⟩ := check_written.mp accepted
  rw [kept]
  cases current with
  | none => exact .nil
  | some old =>
    have oldNodup := before old rfl
    have keptNodup := nodup_map_fst_filter (p := fun e => decide (w.now < e.2 + delay)) oldNodup
    unfold retiredAfter
    cases target : old.target <;> simp only [target]
    · split
      · exact keptNodup
      · rw [List.map_cons, List.nodup_cons]
        refine ⟨fun mem => ?_, nodup_map_fst_filter keptNodup⟩
        obtain ⟨e, he, eq⟩ := List.mem_map.mp mem
        have ne := (List.mem_filter.mp he).2
        simp [eq] at ne
    · exact keptNodup

/-- In every reachable state, each ref's `retired` list holds each commit ID
at most once. -/
theorem reachable_retired_nodup {s : State} (run : Star (Step delay) State.init s) :
    ∀ name record, s.refs name = some record → (record.retired.map Prod.fst).Nodup := by
  refine Star.invariant
    (inv := fun s => ∀ name record, s.refs name = some record → (record.retired.map Prod.fst).Nodup)
    ?_ run (fun _ _ absent => nomatch absent)
  intro s _ inv step name record present
  cases step with
  | @write w ok =>
    by_cases here : name = w.name
    · subst here
      simp only [State.write, ↓reduceIte, Option.some.injEq] at present
      exact present ▸ retired_nodup ok (fun r hr => inv w.name r hr)
    · exact inv name record (by simpa [State.write, here] using present)

/-- A tag never has retired entries: it is created with none and never
written again. -/
theorem tag_no_retired {s : State} (run : Star (Step delay) State.init s) {name : Name}
    {record : Record} (tag : name.space = .tags) (present : s.refs name = some record) :
    record.retired = [] := by
  refine Star.invariant (inv := fun s => ∀ record, s.refs name = some record → record.retired = [])
    ?_ run (fun _ absent => nomatch absent) record present
  intro s _ before step record present
  cases step with
  | @write w ok =>
    by_cases here : name = w.name
    · subst here
      have rule := (check_written.mp ok).2.2.2.1
      rw [allowed_tag rule tag] at ok
      simp only [State.write, ↓reduceIte, Option.some.injEq] at present
      exact present ▸ created_empty ok
    · exact before record (by simpa [State.write, here] using present)

/-! ## The chain of accepted writes -/

/-- The record a log leaves under a name: the newest write to it. -/
def latest : List Write → Name → Option Record
  | [], _ => none
  | w :: older, name => if name = w.name then some w.new else latest older name

/-- A log (newest first) in which every write expected exactly the record
the previous write to the same name stored, or no record if there was none,
and stored a record allowed to follow it. -/
inductive Chain : List Write → Prop where
  | nil : Chain []
  | cons {w : Write} {older : List Write} : Chain older → w.expected = latest older w.name →
    allowed w.name w.expected w.new = true → Chain (w :: older)

/-- In every reachable state the accepted writes form a chain, and each
name holds what the newest write to it stored. -/
theorem reachable_logged {s : State} (run : Star (Step delay) State.init s) :
    Chain s.log ∧ ∀ name, s.refs name = latest s.log name := by
  refine Star.invariant (inv := fun s => Chain s.log ∧ ∀ name, s.refs name = latest s.log name)
    ?_ run ⟨.nil, fun _ => rfl⟩
  intro s _ ⟨chain, agrees⟩ step
  cases step with
  | @write w ok =>
    obtain ⟨_, _, expected, rule, _⟩ := check_written.mp ok
    refine ⟨.cons chain (expected.trans (agrees _)) (expected ▸ rule), fun name => ?_⟩
    by_cases here : name = w.name <;> simp [State.write, latest, here, agrees]

theorem Chain.suffix : ∀ {newer older : List Write}, Chain (newer ++ older) → Chain older
  | [], _, chain => chain
  | _ :: _, _, .cons chain _ _ => Chain.suffix chain

/-- Every write in a chain stored a `seq` no higher than the name's newest,
and one more than the `seq` it expected. -/
theorem Chain.bounds {log : List Write} (chain : Chain log) {w : Write} (mem : w ∈ log) :
    w.new.seq ≤ seqOf (latest log w.name) ∧ w.new.seq = seqOf w.expected + 1 := by
  induction chain with
  | nil => exact nomatch mem
  | @cons head older _ expected rule ih =>
    rcases List.mem_cons.mp mem with rfl | inOlder
    · exact ⟨by simp [latest, seqOf], allowed_seq rule⟩
    · have ⟨below, exact⟩ := ih inOlder
      refine ⟨?_, exact⟩
      by_cases sameName : w.name = head.name
      · have seq := allowed_seq rule
        rw [expected, ← sameName] at seq
        simp only [latest, sameName, ↓reduceIte, seqOf]
        rw [sameName] at below seq
        omega
      · simpa [latest, sameName] using below

/-- Per name, `seq` strictly increases along the accepted writes: a later
write stored a higher `seq` than every earlier write to the same name. -/
theorem Chain.seq_lt {newer older : List Write} {later earlier : Write}
    (chain : Chain (newer ++ later :: older)) (mem : earlier ∈ older)
    (sameName : earlier.name = later.name) : earlier.new.seq < later.new.seq := by
  cases chain.suffix with
  | cons rest expected rule =>
    have below := (rest.bounds mem).1
    have seq := allowed_seq rule
    rw [expected, ← sameName] at seq
    omega

/-- No two accepted writes to one name expected the same record. -/
theorem Chain.expected_ne {newer older : List Write} {later earlier : Write}
    (chain : Chain (newer ++ later :: older)) (mem : earlier ∈ older)
    (sameName : earlier.name = later.name) : earlier.expected ≠ later.expected := by
  have order := chain.seq_lt mem sameName
  have earlierSeq := (chain.suffix.bounds (List.mem_cons_of_mem _ mem)).2
  have laterSeq := (chain.suffix.bounds List.mem_cons_self).2
  intro same
  rw [same] at earlierSeq
  omega

/-! ## A lost reply -/

/-- What a writer concludes about a write whose reply it never received,
from the record it reads afterwards. -/
inductive Conclusion where
  /-- The ref still holds the expected record: the write was not applied.
  The writer may send it again. -/
  | notApplied
  /-- The ref holds exactly the record the writer asked for. Whether its
  own request or an identical one stored it cannot be told and does not
  matter: the writer proceeds as after success. -/
  | holds
  /-- The ref holds some other record. The write can no longer be applied.
  Whether it was applied and then overwritten is not answered by the ref;
  for a branch the writer checks whether its commit is the new head or an
  ancestor of it, and otherwise starts over from the record it just read. -/
  | movedOn
  deriving DecidableEq, Repr

/-- The conclusion from re-reading the ref after a lost reply. -/
def conclude (w : Write) (reread : Option Record) : Conclusion :=
  if reread = w.expected then .notApplied
  else if reread = some w.new then .holds
  else .movedOn

/-- If the write was applied at any point, the ref never again holds the
record it expected. So reading the expected record back proves the write was
not applied. -/
theorem applied_not_expected {s t : State} {w : Write}
    (accepted : check delay (s.refs w.name) w = .written) (run : Star (Step delay) (s.write w) t) :
    conclude w (t.refs w.name) ≠ .notApplied := by
  have refused := second_writer_fails accepted run rfl rfl
  intro concluded
  have unchanged : t.refs w.name = w.expected := by
    unfold conclude at concluded
    split at concluded
    · assumption
    · split at concluded <;> exact nomatch concluded
  obtain ⟨valid, fence, expected, rule, kept⟩ := check_written.mp accepted
  -- The fence held at `s`, whose record `t` holds again, so the write would be accepted.
  exact refused (check_written.mpr ⟨valid, by rw [unchanged, expected]; exact fence,
    unchanged.symm, by rw [unchanged, expected]; exact rule,
    by rw [unchanged, expected]; exact kept⟩)

/-- Once the ref has left the record a writer read, a write expecting that
record is refused in every later state. A request still in flight is dead,
and `movedOn` is final. -/
theorem moved_never_applies {s t u : State} {w : Write} (read : s.refs w.name = w.expected)
    (toReread : Star (Step delay) s t) (moved : t.refs w.name ≠ w.expected) (later : Star (Step delay) t u) :
    check delay (u.refs w.name) w ≠ .written := by
  intro accepted
  obtain ⟨_, _, expected, _, _⟩ := check_written.mp accepted
  rcases advance toReread w.name with same | ⟨seqUp, _⟩
  · exact moved (same.trans read)
  · rcases advance later w.name with same | ⟨seqUp', _⟩
    · exact moved (same.symm.trans expected.symm)
    · rw [← expected] at seqUp'
      rw [read] at seqUp
      omega

end Terrane.Refs
