import Hub.Effect.Receipt

/-!
# Accounting for outcomes that can be applied more than once

A guard's recorded outcome reaches the SQL database by a path that repeats.
The caller reads the receipt and applies it to its own rows; a crash between
reading and committing makes it read and apply again; two retries of one
request are both answered from the receipt; and after a database restore an
operation whose receipt was retired runs a second time at the guard
(`Hub.Effect.restore_repeats_retired`), which is safe for the key and
produces a second, different outcome for the same operation identifier. Quota,
byte counts, and usage metering sit upstream of all of this and must come out
right anyway.

**The rule.** Two requirements, one on each side.

1. *The guard's attempt number is part of the recorded outcome.* Whatever the
   guard hands a caller for an operation that took effect names the attempt
   that produced it (`Posting`, built by `posting` from the intent the guard
   recorded). Attempt numbers come from a counter that is never reset and
   never restored, so a second run of an operation carries a strictly greater
   attempt number than the first (`rerun_attempt_greater`), and one attempt
   has one outcome.
2. *Upstream applies a posting by attempt number.* The charge for an
   operation is a row keyed by the operation that remembers the attempt it
   was taken from (`Ledger`). Applying a posting (`post`) writes the row when
   there is none or when the posting's attempt is newer, and otherwise does
   nothing. It is one compare-and-swap on the row: `UPDATE ... SET attempt =
   :a, amount = :n WHERE op = :op AND attempt < :a`, or the insert under the
   operation's unique key.

**What follows.**

* The same posting applied twice counts once (`post_twice`), and any number
  of postings already reflected in the ledger change nothing
  (`redelivery_changes_nothing`, `redelivery_keeps_total`).
* Postings commute (`post_comm`): the ledger does not depend on the order in
  which outcomes arrive.
* A second run supersedes the first; it does not add to it. After the first
  and second runs' postings have been applied in any order and any number of
  times, to a ledger restored from before or after the first, the operation
  is charged exactly the second run's amount (`rerun_charged_once`). That is
  the truth at the provider: the key holds the latest upload.
* Metering that counts provider effects rather than stored state (requests
  billed, bytes transferred) keys on the attempt alone (`note`): every
  attempt is counted exactly once however often its posting is applied
  (`note_twice`, `noted_nodup`, `noted_iff`), and a second run is counted as
  the second effect it was.

**Why not something simpler.** A ledger that adds each posting it is handed
charges a replayed receipt twice (`additive_double_charges`). A ledger keyed
by the operation alone, which ignores a posting for an operation it has
already seen, keeps the first run's amount after a second run stored
something else, and counts one provider effect where there were two
(`byOperation_misses_rerun`).

A restore of the database restores the ledger with it. Nothing here assumes
the ledger is newer or older than the guard: `rerun_charged_once` starts from
a ledger with no row for the operation or with the first run's row.

## Theorems

* `posting_attempt`: a posting names the attempt of the intent it records.
* `begin_takes_counter`: a new intent takes the guard's attempt counter.
* `rerun_attempt_greater`: an operation begun later at the same key has a
  strictly greater attempt number than any intent that was pending before.
* `post_twice`: applying a posting twice equals applying it once.
* `post_absorbed`: a posting no newer than the row is a no-op.
* `post_reflected`, `post_keeps_reflected`: an applied posting is reflected,
  and stays reflected.
* `redelivery_changes_nothing`, `redelivery_keeps_total`: postings already
  reflected in the ledger change neither the ledger nor any total.
* `post_other`, `post_row`: a posting changes only its operation's row.
* `bump_comm`, `post_comm`: postings commute.
* `verdict_unchanged`: a posting classified as a repeat or out of date
  changes nothing.
* `post_newer`: a posting newer than the row replaces it.
* `rerun_charged_once`: after a first and a second run, applied in any order
  and number, the operation is charged the second run's amount.
* `note_twice`, `noted_nodup`, `noted_iff`: the effect log holds each attempt
  once.
* `additive_double_charges`: counting per application charges a replay twice.
* `byOperation_misses_rerun`: keying on the operation alone keeps a stale
  amount and undercounts effects after a second run.
-/

namespace Hub.Effect.Accounting

open Hub.Effect

/-! ## The recorded outcome -/

/-- What the guard hands upstream for an operation that took effect. -/
structure Posting where
  /-- The caller's operation identifier. -/
  op : OpId
  /-- The guard's attempt number that produced the outcome. -/
  attempt : Nat
  /-- The amount the outcome leaves charged: the stored bytes of a PUT, and
  nothing after a DELETE. -/
  amount : Nat
  deriving DecidableEq, Repr

/-- The amount an operation of this kind leaves charged when it takes
effect. -/
def Kind.amount : Kind → Nat
  | .put body => body.size
  | .delete _ => 0

/-- The posting for an intent whose request took effect. It is built from the
intent the guard recorded, in the same write that stores the receipt. -/
def posting (i : Intent) : Posting :=
  { op := i.id, attempt := i.attempt, amount := Kind.amount i.kind }

/-- A posting names the operation and the attempt of the intent it
records. -/
theorem posting_attempt (i : Intent) : (posting i).op = i.id ∧ (posting i).attempt = i.attempt :=
  ⟨rfl, rfl⟩

/-- A new intent takes the guard's attempt counter as its attempt number. -/
theorem begin_takes_counter (s : State) (id : OpId) (kind : Kind) :
    (apply s (.begin id kind)).pending = some ⟨id, kind, s.attempts, none⟩ :=
  rfl

/-- A second run has a new attempt number. If an intent was pending at some
reachable state, then an operation begun at any later state of the same key,
after any steps including a database restore and the retirement of every
receipt, has a strictly greater attempt number. -/
theorem rerun_attempt_greater {cfg : Timing} {s t : State} (inv : Inv cfg s) {first : Intent}
    (pending : s.pending = some first) (later : Star (Step cfg) s t) (id : OpId) (kind : Kind) :
    ∃ second, (apply t (.begin id kind)).pending = some second ∧
      first.attempt < second.attempt := by
  refine ⟨_, begin_takes_counter t id kind, ?_⟩
  have issued := inv.pendingIssued first pending
  have rises := (counters_never_fall later).2
  exact Nat.lt_of_lt_of_le issued rises

/-! ## The charge ledger -/

/-- The charge row of one operation. -/
structure Entry where
  /-- The attempt the charge was taken from. -/
  attempt : Nat
  /-- The amount charged. -/
  amount : Nat
  deriving DecidableEq, Repr

/-- The upstream charges, one row per operation. -/
abbrev Ledger := Map OpId Entry

/-- Applies a posting: write the operation's row when there is none or when
the posting's attempt is newer than the row's; otherwise do nothing. Backed by
a compare-and-swap on the row's attempt, or by the operation's unique key on
insert. -/
def post (l : Ledger) (p : Posting) : Ledger :=
  match l p.op with
  | some e => if e.attempt < p.attempt then l.set p.op ⟨p.attempt, p.amount⟩ else l
  | none => l.set p.op ⟨p.attempt, p.amount⟩

/-- What an operation is charged. -/
def charge (l : Ledger) (op : OpId) : Nat :=
  match l op with
  | some e => e.amount
  | none => 0

/-- The charges of a list of operations, summed. -/
def total (l : Ledger) (ops : List OpId) : Nat :=
  (ops.map (charge l)).sum

/-- Whether a posting is already reflected in the ledger: the operation's row
was taken from this attempt or a newer one. -/
def Reflected (l : Ledger) (p : Posting) : Prop :=
  ∃ e, l p.op = some e ∧ p.attempt ≤ e.attempt

/-- A posting no newer than the operation's row changes nothing. -/
theorem post_absorbed {l : Ledger} {p : Posting} (reflected : Reflected l p) : post l p = l := by
  obtain ⟨e, row, older⟩ := reflected
  simp only [post, row]
  split
  · omega
  · rfl

/-- After a posting is applied it is reflected. -/
theorem post_reflected (l : Ledger) (p : Posting) : Reflected (post l p) p := by
  unfold post
  cases row : l p.op with
  | none => exact ⟨⟨p.attempt, p.amount⟩, by simp, Nat.le_refl _⟩
  | some e =>
    by_cases newer : e.attempt < p.attempt
    · simp only [newer, ↓reduceIte]
      exact ⟨⟨p.attempt, p.amount⟩, by simp, Nat.le_refl _⟩
    · simp only [newer, ↓reduceIte]
      exact ⟨e, row, Nat.le_of_not_lt newer⟩

/-- **The same outcome applied twice counts once.** -/
theorem post_twice (l : Ledger) (p : Posting) : post (post l p) p = post l p :=
  post_absorbed (post_reflected l p)

/-- Applying a posting keeps every other posting that was reflected
reflected: a row's attempt never decreases. -/
theorem post_keeps_reflected {l : Ledger} {q : Posting} (reflected : Reflected l q)
    (p : Posting) : Reflected (post l p) q := by
  obtain ⟨e, row, older⟩ := reflected
  unfold post
  by_cases sameOp : q.op = p.op
  · rw [sameOp] at row
    simp only [row]
    by_cases newer : e.attempt < p.attempt
    · simp only [newer, ↓reduceIte]
      exact ⟨⟨p.attempt, p.amount⟩, by simp [sameOp], by show q.attempt ≤ p.attempt; omega⟩
    · simp only [newer, ↓reduceIte]
      exact ⟨e, sameOp ▸ row, older⟩
  · cases l p.op with
    | none => exact ⟨e, by simp [Map.set, sameOp, row], older⟩
    | some e' =>
      dsimp only
      split
      · exact ⟨e, by simp [Map.set, sameOp, row], older⟩
      · exact ⟨e, row, older⟩

/-- **Redelivery is harmless.** Applying any list of postings that are all
already reflected, in any order and with any repetition, leaves the ledger
exactly as it was. -/
theorem redelivery_changes_nothing {l : Ledger} :
    ∀ (again : List Posting), (∀ p ∈ again, Reflected l p) → again.foldl post l = l
  | [], _ => rfl
  | p :: rest, reflected => by
    have first := post_absorbed (reflected p (List.mem_cons_self ..))
    simp only [List.foldl_cons, first]
    exact redelivery_changes_nothing rest fun q present =>
      reflected q (List.mem_cons_of_mem _ present)

/-- Redelivery changes no total. -/
theorem redelivery_keeps_total {l : Ledger} (again : List Posting)
    (reflected : ∀ p ∈ again, Reflected l p) (ops : List OpId) :
    total (again.foldl post l) ops = total l ops := by
  rw [redelivery_changes_nothing again reflected]

/-- What applying a posting does to the operation's row. -/
inductive Verdict where
  /-- The operation had no row: the posting is charged. -/
  | charged
  /-- The row was taken from an older attempt: the posting replaces it. -/
  | superseded
  /-- The row was taken from this attempt: the posting is a repeat. -/
  | duplicate
  /-- The row was taken from a newer attempt: the posting is out of date. -/
  | stale
  deriving DecidableEq, Repr

/-- Classifies a posting against the ledger it is about to be applied to. -/
def verdict (l : Ledger) (p : Posting) : Verdict :=
  match l p.op with
  | none => .charged
  | some e =>
    if e.attempt < p.attempt then .superseded
    else if e.attempt = p.attempt then .duplicate
    else .stale

/-- A posting classified as a repeat or as out of date changes nothing. -/
theorem verdict_unchanged {l : Ledger} {p : Posting}
    (old : verdict l p = .duplicate ∨ verdict l p = .stale) : post l p = l := by
  unfold verdict at old
  cases row : l p.op with
  | none => simp [row] at old
  | some e =>
    by_cases newer : e.attempt < p.attempt
    · simp [row, newer] at old
    · exact post_absorbed ⟨e, row, Nat.le_of_not_lt newer⟩

/-- A posting newer than the operation's row, or for an operation with no
row, sets the row to the posting. -/
theorem post_newer {l : Ledger} {p : Posting}
    (newer : ∀ e, l p.op = some e → e.attempt < p.attempt) :
    post l p p.op = some ⟨p.attempt, p.amount⟩ := by
  unfold post
  cases row : l p.op with
  | none => simp
  | some e => simp [newer e row]

/-- Applying a posting changes no other operation's row. -/
theorem post_other (l : Ledger) (p : Posting) {op : OpId} (other : op ≠ p.op) :
    post l p op = l op := by
  unfold post
  cases l p.op with
  | none => simp [Map.set, other]
  | some e =>
    dsimp only
    split
    · simp [Map.set, other]
    · rfl

/-- The row a posting leaves for its operation, given the row before. -/
def bump (row : Option Entry) (p : Posting) : Entry :=
  match row with
  | some e => if e.attempt < p.attempt then ⟨p.attempt, p.amount⟩ else e
  | none => ⟨p.attempt, p.amount⟩

/-- Applying a posting, row by row: the posting's operation gets the bumped
row and every other row is unchanged. -/
theorem post_row (l : Ledger) (p : Posting) (op : OpId) :
    post l p op = if op = p.op then some (bump (l p.op) p) else l op := by
  by_cases here : op = p.op
  · subst here
    simp only [↓reduceIte]
    unfold post bump
    cases row : l p.op with
    | none => simp
    | some e =>
      dsimp only
      split
      · simp
      · exact row
  · simp only [here, ↓reduceIte]
    exact post_other l p here

/-- Bumping one row with two postings gives the same row in either order,
when postings of one attempt carry one amount. -/
theorem bump_comm (row : Option Entry) (p q : Posting)
    (oneOutcome : p.attempt = q.attempt → p.amount = q.amount) :
    bump (some (bump row p)) q = bump (some (bump row q)) p := by
  have agree : p.attempt = q.attempt →
      (⟨p.attempt, p.amount⟩ : Entry) = ⟨q.attempt, q.amount⟩ := fun same => by
    rw [same, oneOutcome same]
  unfold bump
  cases row with
  | none =>
    dsimp only
    by_cases pq : p.attempt < q.attempt
    · have qp : ¬q.attempt < p.attempt := by omega
      simp only [pq, qp, ↓reduceIte]
    · by_cases qp : q.attempt < p.attempt
      · simp only [pq, qp, ↓reduceIte]
      · simp only [pq, qp, ↓reduceIte]
        exact agree (by omega)
  | some e =>
    dsimp only
    by_cases ep : e.attempt < p.attempt <;> by_cases eq : e.attempt < q.attempt <;>
      simp only [ep, eq, ↓reduceIte]
    · by_cases pq : p.attempt < q.attempt
      · have qp : ¬q.attempt < p.attempt := by omega
        simp only [pq, qp, ↓reduceIte]
      · by_cases qp : q.attempt < p.attempt
        · simp only [pq, qp, ↓reduceIte]
        · simp only [pq, qp, ↓reduceIte]
          exact agree (by omega)
    · have qp : ¬p.attempt < q.attempt := by omega
      simp only [qp, ↓reduceIte]
    · have pq : ¬q.attempt < p.attempt := by omega
      simp only [pq, ↓reduceIte]

/-- **Postings commute.** Two postings applied in either order give the same
ledger, provided they agree when they name the same operation and attempt,
which they do because one attempt has one outcome. -/
theorem post_comm (l : Ledger) (p q : Posting)
    (oneOutcome : p.op = q.op → p.attempt = q.attempt → p.amount = q.amount) :
    post (post l p) q = post (post l q) p := by
  funext op
  simp only [post_row]
  by_cases sameOp : p.op = q.op
  · have back : q.op = p.op := sameOp.symm
    simp only [back, ↓reduceIte]
    by_cases here : op = p.op
    · simp only [here, ↓reduceIte]
      exact congrArg some (bump_comm (l p.op) p q (oneOutcome sameOp))
    · simp only [here, ↓reduceIte]
  · have back : ¬q.op = p.op := fun h => sameOp h.symm
    simp only [sameOp, back, ↓reduceIte]
    by_cases hereP : op = p.op
    · simp only [hereP, sameOp, ↓reduceIte]
    · simp only [hereP, ↓reduceIte]

/-! ## A second run -/

/-- **A second run is charged once.** Let `first` and `second` be the
postings of two runs of one operation, the second with the greater attempt
number. Start from a ledger with no row for the operation, or with the first
run's row: a database restored from before or after the first run was
applied. Apply any list made only of those two postings, in any order and
with any repetition, in which the second occurs. The operation is then
charged exactly the second run's amount. -/
theorem rerun_charged_once {first second : Posting} (sameOp : first.op = second.op)
    (newer : first.attempt < second.attempt) :
    ∀ (applied : List Posting) (l : Ledger),
      (∀ p ∈ applied, p = first ∨ p = second) →
      (l second.op = none ∨ l second.op = some ⟨first.attempt, first.amount⟩ ∨
        l second.op = some ⟨second.attempt, second.amount⟩) →
      (second ∈ applied ∨ l second.op = some ⟨second.attempt, second.amount⟩) →
      charge (applied.foldl post l) second.op = second.amount
  | [], l, _, _, reached => by
    rcases reached with present | row
    · cases present
    · simp [charge, row]
  | p :: rest, l, only, shape, reached => by
    simp only [List.foldl_cons]
    have onlyRest : ∀ q ∈ rest, q = first ∨ q = second := fun q present =>
      only q (List.mem_cons_of_mem _ present)
    rcases only p (List.mem_cons_self ..) with isFirst | isSecond
    · -- The first run's posting: it writes its own row, or is absorbed.
      subst isFirst
      have step : post l p second.op = some ⟨p.attempt, p.amount⟩ ∨
          post l p second.op = some ⟨second.attempt, second.amount⟩ := by
        rcases shape with empty | old | new
        · left
          rw [← sameOp]
          exact post_newer fun e row => by rw [sameOp, empty] at row; cases row
        · left
          rw [post_absorbed ⟨_, sameOp ▸ old, Nat.le_refl _⟩]
          exact old
        · right
          rw [post_absorbed ⟨_, sameOp ▸ new, Nat.le_of_lt newer⟩]
          exact new
      refine rerun_charged_once sameOp newer rest _ onlyRest
        (step.elim (fun h => .inr (.inl h)) (fun h => .inr (.inr h))) ?_
      rcases reached with present | row
      · rcases List.mem_cons.mp present with same | later
        · exact absurd (congrArg Posting.attempt same) (Nat.ne_of_gt newer)
        · exact .inl later
      · right
        rw [post_absorbed ⟨_, sameOp ▸ row, Nat.le_of_lt newer⟩]
        exact row
    · -- The second run's posting: afterwards the row is the second run's.
      subst isSecond
      have row : post l p p.op = some ⟨p.attempt, p.amount⟩ := by
        rcases shape with empty | old | new
        · exact post_newer fun e h => by rw [empty] at h; cases h
        · exact post_newer fun e h => by rw [old] at h; cases h; exact newer
        · rw [post_absorbed ⟨_, new, Nat.le_refl _⟩]
          exact new
      exact rerun_charged_once sameOp newer rest _ onlyRest (.inr (.inr row)) (.inr row)

/-! ## Counting effects -/

/-- Records a posting in the log of provider effects: the attempts seen,
each once. Backed by a unique key on the attempt number. -/
def note (seen : List Nat) (p : Posting) : List Nat :=
  if p.attempt ∈ seen then seen else p.attempt :: seen

/-- The same outcome noted twice is noted once. -/
theorem note_twice (seen : List Nat) (p : Posting) : note (note seen p) p = note seen p := by
  unfold note
  by_cases present : p.attempt ∈ seen <;> simp [present]

/-- An attempt is in the log exactly if it was there or one of the postings
carried it. -/
theorem noted_iff (n : Nat) :
    ∀ (ps : List Posting) (seen : List Nat),
      n ∈ ps.foldl note seen ↔ n ∈ seen ∨ ∃ p ∈ ps, p.attempt = n
  | [], seen => by simp
  | p :: rest, seen => by
    simp only [List.foldl_cons, noted_iff n rest, List.mem_cons, exists_eq_or_imp]
    unfold note
    by_cases present : p.attempt ∈ seen
    · simp only [present, ↓reduceIte]
      constructor
      · rintro (old | later)
        · exact .inl old
        · exact .inr (.inr later)
      · rintro (old | same | later)
        · exact .inl old
        · exact .inl (same ▸ present)
        · exact .inr later
    · simp only [present, ↓reduceIte, List.mem_cons]
      constructor
      · rintro ((same | old) | later)
        · exact .inr (.inl same.symm)
        · exact .inl old
        · exact .inr (.inr later)
      · rintro (old | same | later)
        · exact .inl (.inr old)
        · exact .inl (.inl same.symm)
        · exact .inr later

/-- Every attempt is counted exactly once: the log never holds a
duplicate, however often and in whatever order postings are applied. -/
theorem noted_nodup :
    ∀ (ps : List Posting) (seen : List Nat), seen.Nodup → (ps.foldl note seen).Nodup
  | [], _, distinct => distinct
  | p :: rest, seen, distinct => by
    simp only [List.foldl_cons]
    apply noted_nodup rest
    unfold note
    by_cases present : p.attempt ∈ seen
    · simp only [present, ↓reduceIte]
      exact distinct
    · simp only [present, ↓reduceIte]
      exact List.nodup_cons.mpr ⟨present, distinct⟩

/-! ## Why not something simpler -/

/-- A ledger that adds every posting it is handed to the operation's
charge. -/
def postAdditive (l : Ledger) (p : Posting) : Ledger :=
  l.set p.op ⟨p.attempt, charge l p.op + p.amount⟩

/-- A ledger keyed by the operation alone: a posting for an operation that
already has a row is ignored. -/
def postByOperation (l : Ledger) (p : Posting) : Ledger :=
  match l p.op with
  | some _ => l
  | none => l.set p.op ⟨p.attempt, p.amount⟩

/-- An effect log keyed by the operation alone. -/
def noteByOperation (seen : List OpId) (p : Posting) : List OpId :=
  if p.op ∈ seen then seen else p.op :: seen

/-- Operation 10 stored 4 bytes in attempt 0. -/
def firstRun : Posting := ⟨10, 0, 4⟩

/-- After a restore, operation 10 ran again as attempt 1 and stored 9
bytes. -/
def secondRun : Posting := ⟨10, 1, 9⟩

/-- Counting per application charges a replayed receipt twice: one outcome,
read twice by a caller that crashed before committing, is charged 8 bytes for
a 4 byte object. The ledger of this module charges 4. -/
theorem additive_double_charges :
    charge ([firstRun, firstRun].foldl postAdditive Map.empty) 10 = 8 ∧
      charge ([firstRun, firstRun].foldl post Map.empty) 10 = 4 := by
  decide

/-- Keying on the operation alone misses a second run. The first run's
posting is applied, the database is restored to before the operation was
terminal, and the operation runs again and stores 9 bytes. The ledger keyed
by operation still charges 4 and logs one effect; the ledger of this module
charges 9, and its effect log holds both attempts. -/
theorem byOperation_misses_rerun :
    charge ([firstRun, secondRun].foldl postByOperation Map.empty) 10 = 4 ∧
      ([firstRun, secondRun].foldl noteByOperation []).length = 1 ∧
      charge ([firstRun, secondRun].foldl post Map.empty) 10 = 9 ∧
      ([firstRun, secondRun].foldl note []).length = 2 := by
  decide

end Hub.Effect.Accounting
