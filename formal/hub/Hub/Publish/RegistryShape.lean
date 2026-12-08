import Hub.Publish.Registry

/-!
# One registry: the transactions, one by one

`Hub.Publish.Registry.apply` computes what a transaction does from the list of
steps each row contributes. That form is right for the executable and awkward
for proofs. This module states the same thing as a list of cases: `Shape tm s
t` holds when `t` is the result of one allowed transaction from `s`, and each
constructor names one kind of transaction, the registry it produces, and what
its guard established in each row. `Step.shape` proves that every step of the
registry is one of these cases, so a property of the registry is proved by
checking each case.

The cases are the rows of the table in `Hub.Publish.Registry`:

* `authority`, `manifest`, `index`, `chain`, `staged`: a step of one row
  alone, under its join condition.
* `plain`: a publication step that changes no publication's fate (declare,
  record presence, renew, advance a placement, the fate of a pointer write,
  restore pointers). Only the publication rows change.
* `replay`: a commit of the publication that already is the head. Nothing
  changes.
* `create`, `revise`: a publication is created and takes a ticket; `revise`
  also writes the stage's new revision and binds it.
* `open`, `freeze`: the pointer slot is taken and the index becomes busy;
  `freeze` also freezes the stage.
* `commit`: the head moves; the ticket closes; the index stops being busy and
  learns the head moved; the release chain records the commit; the stage, if
  it is the stage's publication, records it too.
* `fail`: a publication is aborted or expired; the release chain, and the
  stage if bound, record the failure.
* `release`: the slot of a failed publication is freed and the index stops
  being busy.
* `retire`: a failed publication is retired and its ticket closes.
* `attest`, `advance`, `deactivate`, `ledger`: channel transactions; `ledger`
  writes the ledger row with the channel row.

## Theorems

* `accepted_nil`, `accepted_cons`: a list of steps is accepted when each is
  allowed in turn.
* `quiet_effect`: a quiet publication step has no effect on any
  publication's fate.
* `Step.shape`: every step of the registry is one of the cases of `Shape`.
-/

namespace Hub.Publish.Registry

variable {tm : Timing}

/-- No steps are always accepted. -/
theorem accepted_nil {σ ε : Type} (allowed : σ → ε → Prop) [∀ s e, Decidable (allowed s e)]
    (apply : σ → ε → σ) (s : σ) : accepted allowed apply s [] = true := rfl

/-- A list of steps is accepted when its first is allowed and the rest are
accepted after it. -/
theorem accepted_cons {σ ε : Type} {allowed : σ → ε → Prop} [∀ s e, Decidable (allowed s e)]
    {apply : σ → ε → σ} {s : σ} {e : ε} {rest : List ε} :
    accepted allowed apply s (e :: rest) = true ↔
      allowed s e ∧ accepted allowed apply (apply s e) rest = true := by
  simp [accepted]

/-- Whether a publication step leaves every publication's fate alone: it
creates none, opens no pointer phase, and commits, fails, releases, and
retires none. -/
def quiet : Publication.Event → Prop
  | .create _ _ _ _ => False
  | .openPointers _ _ => False
  | .commit _ _ => False
  | .abort _ _ => False
  | .expire _ _ => False
  | .release _ => False
  | .retire _ => False
  | _ => True

/-- A quiet step has no effect the other rows need to know. -/
theorem quiet_effect (s : State) {e : Publication.Event} (h : quiet e) : pubEffect s e = .none := by
  cases e <;> first | rfl | exact absurd h (by simp [quiet])

/-- The stage's binding after a stage step: a discard or a prune unbinds. -/
def unbind (s : State) : Staged.Event → Option Nat
  | .discard _ => none
  | .prune _ => none
  | _ => s.stagePub

/-- The result of one allowed transaction, by kind. -/
inductive Shape (tm : Timing) (s : State) : State → Prop where
  /-- A step of the authority row. -/
  | authority (a : Authority.Event) (join : authorityJoin s a)
      (ok : Authority.Allowed s.auth a) :
      Shape tm s { s with auth := Authority.apply s.auth a }
  /-- A step of one manifest session. -/
  | manifest (id : Nat) (m : Manifest.Event) (join : manifestJoin s id m)
      (ok : Manifest.Allowed (s.manifest id) m) :
      Shape tm s { s with manifest := fun j =>
        if j = id then Manifest.apply tm.manifest (s.manifest j) m else s.manifest j }
  /-- A publication step that changes no publication's fate. -/
  | plain (e : Publication.Event) (calm : quiet e) (ok : Publication.Allowed s.pub e) :
      Shape tm s { s with pub := Publication.apply tm.publication s.pub e }
  /-- A commit of the publication that already is the head. -/
  | replay (id : Nat) (head : s.pub.head = some id) : Shape tm s s
  /-- A publication is created under the effective writer. -/
  | create (id : Nat) (parent : Option Nat) (required : List Nat) (now w : Nat)
      (writer : Authority.effective s.auth = some w) (needed : w ∈ required)
      (ok : Publication.Allowed s.pub (.create id parent required now)) :
      Shape tm s { s with
        pub := Publication.apply tm.publication s.pub (.create id parent required now)
        auth := Authority.apply s.auth (.openTicket w)
        live := id :: s.live }
  /-- The stage gets a new revision with a new publication. -/
  | revise (id : Nat) (required : List Nat) (now w : Nat)
      (writer : Authority.effective s.auth = some w) (needed : w ∈ required)
      (ok : Publication.Allowed s.pub (.create id s.pub.head required now))
      (draft : Staged.Allowed tm.staged s.stage (.edit now)) :
      Shape tm s { s with
        pub := Publication.apply tm.publication s.pub (.create id s.pub.head required now)
        auth := Authority.apply s.auth (.openTicket w)
        stage := Staged.apply s.stage (.edit now)
        stagePub := some id
        live := id :: s.live }
  /-- A publication that is not the stage's opens its pointer phase. -/
  | open (id now : Nat) (unbound : s.stagePub ≠ some id) (whole : sealed (s.manifest id))
      (ok : Publication.Allowed s.pub (.openPointers id now))
      (idle : Index.Allowed s.index .publicationBegins) :
      Shape tm s { s with
        pub := Publication.apply tm.publication s.pub (.openPointers id now)
        index := Index.apply s.index .publicationBegins }
  /-- The stage is frozen and its publication opens its pointer phase. -/
  | freeze (id now : Nat) (bound : s.stagePub = some id) (whole : sealed (s.manifest id))
      (ok : Publication.Allowed s.pub (.openPointers id now))
      (idle : Index.Allowed s.index .publicationBegins)
      (draft : Staged.Allowed tm.staged s.stage (.freeze now))
      (frozen : Staged.Allowed tm.staged (Staged.apply s.stage (.freeze now)) .writePointers) :
      Shape tm s { s with
        pub := Publication.apply tm.publication s.pub (.openPointers id now)
        index := Index.apply s.index .publicationBegins
        stage := Staged.apply (Staged.apply s.stage (.freeze now)) .writePointers }
  /-- A publication becomes the head. -/
  | commit (id token : Nat) (fresh : s.pub.head ≠ some id)
      (ok : Publication.Allowed s.pub (.commit id token))
      (ticket : Authority.Allowed s.auth .closeTicket)
      (busy : Index.Allowed s.index (.publicationEnds true))
      (undecided : Release.Allowed s.release (.commitPublication id))
      (finalizing : s.stagePub = some id → Staged.Allowed tm.staged s.stage .commit) :
      Shape tm s { s with
        pub := Publication.apply tm.publication s.pub (.commit id token)
        auth := Authority.apply s.auth .closeTicket
        index := Index.apply s.index (.publicationEnds true)
        release := Release.apply s.release (.commitPublication id)
        stage := if s.stagePub = some id then Staged.apply s.stage .commit else s.stage
        live := s.live.erase id }
  /-- A publication is aborted or expired. -/
  | fail (id : Nat)
      (was : s.pub.phase id = some .preparing ∨ s.pub.phase id = some .writingPointers)
      (undecided : Release.Allowed s.release (.failPublication id))
      (draft : s.stagePub = some id → Staged.Allowed tm.staged s.stage .failPublication) :
      Shape tm s { s with
        pub := Publication.failed s.pub id
        release := Release.apply s.release (.failPublication id)
        stage := if s.stagePub = some id then Staged.apply s.stage .failPublication else s.stage }
  /-- The slot of a failed publication is freed. -/
  | release (id : Nat) (ok : Publication.Allowed s.pub (.release id))
      (busy : Index.Allowed s.index (.publicationEnds false)) :
      Shape tm s { s with
        pub := Publication.apply tm.publication s.pub (.release id)
        index := Index.apply s.index (.publicationEnds false) }
  /-- A failed publication is retired. -/
  | retire (id : Nat) (ok : Publication.Allowed s.pub (.retire id))
      (ticket : Authority.Allowed s.auth .closeTicket) :
      Shape tm s { s with
        pub := Publication.apply tm.publication s.pub (.retire id)
        auth := Authority.apply s.auth .closeTicket
        live := s.live.erase id }
  /-- A step of an index builder. -/
  | index (i : Index.Event) (join : indexJoin i) (ok : Index.Allowed s.index i) :
      Shape tm s { s with index := Index.apply s.index i }
  /-- The fresh index attests a release. -/
  | attest (r : Nat) (fresh : s.index.status = .fresh) :
      Shape tm s { s with channel := Channel.apply s.channel (.attest r) }
  /-- The indexer moves the channel. -/
  | advance (expected target : Nat)
      (ok : Channel.Allowed s.channel (.advance .projection expected target)) :
      Shape tm s { s with
        channel := Channel.apply s.channel (.advance .projection expected target) }
  /-- The channel is no longer listed. -/
  | deactivate (expected : Nat) (ok : Channel.Allowed s.channel (.deactivate expected)) :
      Shape tm s { s with channel := Channel.apply s.channel (.deactivate expected) }
  /-- The release chain moves the channel. -/
  | ledger (prior bundle expected target : Nat)
      (ok : Channel.Allowed s.channel (.advance .ledger expected target))
      (next : Release.Allowed s.release (.advance prior bundle)) :
      Shape tm s { s with
        channel := Channel.apply s.channel (.advance .ledger expected target)
        release := Release.apply s.release (.advance prior bundle) }
  /-- A step of the release chain that decides no publication's fate. -/
  | chain (r : Release.Event) (join : releaseJoin r) (ok : Release.Allowed s.release r) :
      Shape tm s { s with release := Release.apply s.release r }
  /-- A step of the stage that involves no publication. -/
  | staged (x : Staged.Event) (join : stagedJoin s x)
      (ok : Staged.Allowed tm.staged s.stage x) :
      Shape tm s { s with stage := Staged.apply s.stage x, stagePub := unbind s x }

/-- A quiet publication step is the `plain` case. -/
theorem shape_plain {s : State} {e : Publication.Event} (calm : quiet e)
    (allowed : Allowed tm s (.publication e)) : Shape tm s (apply tm s (.publication e)) := by
  have none := quiet_effect s calm
  have eq : apply tm s (.publication e) =
      { s with pub := Publication.apply tm.publication s.pub e } := by
    simp only [apply, pubPart, authPart, indexPart, channelPart, releasePart, stagedPart, effect,
      none, run, bind, holders, sessions]
  rw [eq]
  exact .plain e calm (accepted_cons.mp allowed.2.1).1

/-- A fresh commit is the `commit` case; a replay is the `replay` case. -/
theorem shape_commit {s : State} {id token : Nat}
    (allowed : Allowed tm s (.publication (.commit id token))) :
    Shape tm s (apply tm s (.publication (.commit id token))) := by
  by_cases head : s.pub.head = some id
  · have eq : apply tm s (.publication (.commit id token)) = s := by
      simp only [apply, pubPart, authPart, indexPart, channelPart, releasePart, stagedPart,
        effect, pubEffect, head, ↓reduceIte, run, bind, holders, sessions, Publication.apply]
    rw [eq]
    exact .replay id head
  · obtain ⟨_, pubOk, authOk, indexOk, _, releaseOk, stagedOk⟩ := allowed
    simp only [pubPart, authPart, indexPart, releasePart, stagedPart, effect, pubEffect, head,
      ↓reduceIte] at pubOk authOk indexOk releaseOk stagedOk
    have eq : apply tm s (.publication (.commit id token)) =
        { s with
          pub := Publication.apply tm.publication s.pub (.commit id token)
          auth := Authority.apply s.auth .closeTicket
          index := Index.apply s.index (.publicationEnds true)
          release := Release.apply s.release (.commitPublication id)
          stage := if s.stagePub = some id then Staged.apply s.stage .commit else s.stage
          live := s.live.erase id } := by
      simp only [apply, pubPart, authPart, indexPart, channelPart, releasePart, stagedPart,
        effect, pubEffect, head, ↓reduceIte, run, bind, holders, sessions]
      by_cases bound : s.stagePub = some id <;> simp only [bound, ↓reduceIte, run]
    rw [eq]
    refine .commit id token head (accepted_cons.mp pubOk).1 (accepted_cons.mp authOk).1
      (accepted_cons.mp indexOk).1 (accepted_cons.mp releaseOk).1 ?_
    intro bound
    simp only [bound, ↓reduceIte] at stagedOk
    exact (accepted_cons.mp stagedOk).1

/-- An abort or an expiry is the `fail` case. -/
theorem shape_fail {s : State} {id : Nat} {e : Publication.Event}
    (is : (∃ token, e = .abort id token) ∨ ∃ now, e = .expire id now)
    (allowed : Allowed tm s (.publication e)) : Shape tm s (apply tm s (.publication e)) := by
  obtain ⟨_, pubOk, _, _, _, releaseOk, stagedOk⟩ := allowed
  have was : s.pub.phase id = some .preparing ∨ s.pub.phase id = some .writingPointers := by
    rcases is with ⟨token, rfl⟩ | ⟨now, rfl⟩
    · have := (accepted_cons.mp pubOk).1
      simp only [Publication.Allowed, Publication.holds] at this
      grind
    · have := (accepted_cons.mp pubOk).1
      simp only [Publication.Allowed, Publication.overdue] at this
      grind
  have eq : apply tm s (.publication e) =
      { s with
        pub := Publication.failed s.pub id
        release := Release.apply s.release (.failPublication id)
        stage :=
          if s.stagePub = some id then Staged.apply s.stage .failPublication else s.stage } := by
    rcases is with ⟨token, rfl⟩ | ⟨now, rfl⟩ <;>
      simp only [apply, pubPart, authPart, indexPart, channelPart, releasePart, stagedPart,
        effect, pubEffect, run, bind, holders, sessions, Publication.apply] <;>
      by_cases bound : s.stagePub = some id <;> simp only [bound, ↓reduceIte, run]
  have relOk : Release.Allowed s.release (.failPublication id) := by
    rcases is with ⟨token, rfl⟩ | ⟨now, rfl⟩ <;> exact (accepted_cons.mp releaseOk).1
  have stOk : s.stagePub = some id → Staged.Allowed tm.staged s.stage .failPublication := by
    intro bound
    rcases is with ⟨token, rfl⟩ | ⟨now, rfl⟩ <;>
      simp only [stagedPart, effect, pubEffect, bound, ↓reduceIte] at stagedOk <;>
      exact (accepted_cons.mp stagedOk).1
  rw [eq]
  exact .fail id was relOk stOk

/-- The effective writer a new publication was admitted under. -/
theorem writer_of {s : State} {required : List Nat} (h : writerRequired s required) :
    ∃ w, Authority.effective s.auth = some w ∧ w ∈ required := by
  unfold writerRequired at h
  split at h
  · exact ⟨_, by assumption, h⟩
  · exact absurd h id

/-- Every publication transaction is one of the cases. -/
theorem shape_publication {s : State} {e : Publication.Event}
    (allowed : Allowed tm s (.publication e)) : Shape tm s (apply tm s (.publication e)) := by
  cases e with
  | create id parent required now =>
    obtain ⟨w, writer, needed⟩ := writer_of allowed.1
    have eq : apply tm s (.publication (.create id parent required now)) =
        { s with
          pub := Publication.apply tm.publication s.pub (.create id parent required now)
          auth := Authority.apply s.auth (.openTicket w)
          live := id :: s.live } := by
      simp only [apply, pubPart, authPart, indexPart, channelPart, releasePart, stagedPart,
        effect, pubEffect, writer, run, bind, holders, sessions]
    rw [eq]
    exact .create id parent required now w writer needed (accepted_cons.mp allowed.2.1).1
  | openPointers id now =>
    have eq : apply tm s (.publication (.openPointers id now)) =
        { s with
          pub := Publication.apply tm.publication s.pub (.openPointers id now)
          index := Index.apply s.index .publicationBegins } := by
      simp only [apply, pubPart, authPart, indexPart, channelPart, releasePart, stagedPart,
        effect, pubEffect, run, bind, holders, sessions]
    rw [eq]
    exact .open id now allowed.1.1 allowed.1.2 (accepted_cons.mp allowed.2.1).1
      (accepted_cons.mp allowed.2.2.2.1).1
  | commit id token => exact shape_commit allowed
  | abort id token => exact shape_fail (.inl ⟨token, rfl⟩) allowed
  | expire id now => exact shape_fail (.inr ⟨now, rfl⟩) allowed
  | release id =>
    have eq : apply tm s (.publication (.release id)) =
        { s with
          pub := Publication.apply tm.publication s.pub (.release id)
          index := Index.apply s.index (.publicationEnds false) } := by
      simp only [apply, pubPart, authPart, indexPart, channelPart, releasePart, stagedPart,
        effect, pubEffect, run, bind, holders, sessions]
    rw [eq]
    exact .release id (accepted_cons.mp allowed.2.1).1 (accepted_cons.mp allowed.2.2.2.1).1
  | retire id =>
    have eq : apply tm s (.publication (.retire id)) =
        { s with
          pub := Publication.apply tm.publication s.pub (.retire id)
          auth := Authority.apply s.auth .closeTicket
          live := s.live.erase id } := by
      simp only [apply, pubPart, authPart, indexPart, channelPart, releasePart, stagedPart,
        effect, pubEffect, run, bind, holders, sessions]
    rw [eq]
    exact .retire id (accepted_cons.mp allowed.2.1).1 (accepted_cons.mp allowed.2.2.1).1
  | declare _ _ => exact shape_plain trivial allowed
  | present _ _ _ => exact shape_plain trivial allowed
  | renew _ _ _ => exact shape_plain trivial allowed
  | beginAdvance _ _ _ => exact shape_plain trivial allowed
  | dispatch _ _ _ => exact shape_plain trivial allowed
  | land _ => exact shape_plain trivial allowed
  | lose _ => exact shape_plain trivial allowed
  | settle _ => exact shape_plain trivial allowed
  | finalize _ _ _ => exact shape_plain trivial allowed
  | restoreDispatch _ _ => exact shape_plain trivial allowed
  | restoreFinish _ _ => exact shape_plain trivial allowed

/-- Every stage transaction is one of the cases. -/
theorem shape_stage {s : State} {e : Event}
    (is : (∃ id required now, e = .stageEdit id required now) ∨ (∃ now, e = .stageFreeze now) ∨
      ∃ x, e = .staged x)
    (allowed : Allowed tm s e) : Shape tm s (apply tm s e) := by
  rcases is with ⟨id, required, now, rfl⟩ | ⟨now, rfl⟩ | ⟨x, rfl⟩
  · obtain ⟨w, writer, needed⟩ := writer_of allowed.1
    have eq : apply tm s (.stageEdit id required now) =
        { s with
          pub := Publication.apply tm.publication s.pub (.create id s.pub.head required now)
          auth := Authority.apply s.auth (.openTicket w)
          stage := Staged.apply s.stage (.edit now)
          stagePub := some id
          live := id :: s.live } := by
      simp only [apply, pubPart, authPart, indexPart, channelPart, releasePart, stagedPart,
        effect, writer, run, bind, holders, sessions]
    rw [eq]
    exact .revise id required now w writer needed (accepted_cons.mp allowed.2.1).1
      (accepted_cons.mp allowed.2.2.2.2.2.2).1
  · obtain ⟨join, pubOk, _, indexOk, _, _, stagedOk⟩ := allowed
    cases bound : s.stagePub with
    | none => simp [Joined, freezeJoin, bound] at join
    | some id =>
      simp only [Joined, freezeJoin, bound] at join
      simp only [pubPart, indexPart, effect, bound] at pubOk indexOk
      have eq : apply tm s (.stageFreeze now) =
          { s with
            pub := Publication.apply tm.publication s.pub (.openPointers id now)
            index := Index.apply s.index .publicationBegins
            stage := Staged.apply (Staged.apply s.stage (.freeze now)) .writePointers } := by
        simp only [apply, pubPart, authPart, indexPart, channelPart, releasePart, stagedPart,
          effect, bound, run, bind, holders, sessions]
      rw [eq]
      have first := accepted_cons.mp stagedOk
      exact .freeze id now bound join (accepted_cons.mp pubOk).1 (accepted_cons.mp indexOk).1
        first.1 (accepted_cons.mp first.2).1
  · have eq : apply tm s (.staged x) =
        { s with stage := Staged.apply s.stage x, stagePub := unbind s x } := by
      cases x <;> rfl
    rw [eq]
    exact .staged x allowed.1 (accepted_cons.mp allowed.2.2.2.2.2.2).1

/-- Every step of the registry is one of the cases of `Shape`. -/
theorem Step.shape {s t : State} (step : Step tm s t) : Shape tm s t := by
  obtain ⟨e, allowed, rfl⟩ := step
  cases e with
  | authority a => exact .authority a allowed.1 (accepted_cons.mp allowed.2.2.1).1
  | manifest id m => exact .manifest id m allowed.1.1 allowed.1.2
  | publication e => exact shape_publication allowed
  | index i => exact .index i allowed.1 (accepted_cons.mp allowed.2.2.2.1).1
  | attest r => exact .attest r allowed.1
  | advance expected target =>
    exact .advance expected target (accepted_cons.mp allowed.2.2.2.2.1).1
  | deactivate expected => exact .deactivate expected (accepted_cons.mp allowed.2.2.2.2.1).1
  | ledgerAdvance prior bundle expected target =>
    exact .ledger prior bundle expected target (accepted_cons.mp allowed.2.2.2.2.1).1
      (accepted_cons.mp allowed.2.2.2.2.2.1).1
  | release r => exact .chain r allowed.1 (accepted_cons.mp allowed.2.2.2.2.2.1).1
  | stageEdit id required now => exact shape_stage (.inl ⟨id, required, now, rfl⟩) allowed
  | stageFreeze now => exact shape_stage (.inr (.inl ⟨now, rfl⟩)) allowed
  | staged x => exact shape_stage (.inr (.inr ⟨x, rfl⟩)) allowed

end Hub.Publish.Registry
