import Terrane.Publish
import Terrane.Refs
import Terrane.History
import Terrane.Collect
import Terrane.Format.Keys
import Terrane.Format.Records
import Terrane.Cli

/-!
# What each mutating command does, in order

A command that changes a store is a fixed sequence of requests. This module
writes each sequence down as data (`procedure`), so that the order is part
of the specification and the properties every sequence must have are
theorems about that data.

Every procedure has the same four phases (`Steps`):

1. **Before.** Local work and reads: chunk and encode the files, read the
   refs involved, fetch the commits and trees a merge needs, build and sign
   the new commit. Nothing here depends on an answer that can go stale
   without the final compare-and-swap noticing.
2. **Ask.** One `has` batch for every object the new commit needs. The
   store's first answer to the writer, a ref read or a `has`, opens its
   session (`Terrane.Collect`): from it the writer has the commit window to
   finish. Every read of a ref comes before the `has`, and the slow local
   work of a commit comes before its first read, so the window covers
   nothing but the batch, the uploads, and the swap.
3. **Upload.** The packs `Publish.plan` makes of the objects the store said
   it lacks, each followed by its index. A push or pull first fetches those
   objects from the other store.
4. **Finish.** One compare-and-swap of the ref, expecting the value read in
   phase 1, then the ref log entry. A procedure that finds nothing to do has
   no finish.

If the swap is refused because the ref moved, or the commit window has run
out, the procedure starts again from its first effect. If the reply to the
swap is lost, the writer reads the ref and concludes as `Refs.conclude`
says. The log entry is written only after the swap is known to have been
accepted; nothing reads it for a decision.

The swap an implementer sends is `write`: the record read, replaced by one
with the next `seq` and the same epoch. `write_accepted` and `write_stale`
tie it to `Refs.check`.

## The commands

* `init`: run the startup conditional-write probe (`PROBE/<nonce>`) and
  create the `STORE` record (`StoreRecord`).
* `commit`: import a directory, publish its objects, advance the branch.
* `fork`: read the source ref and the target ref (to discover any prior
  deleted record's `seq`), then create the new ref at the commit read.
  No `has`, nothing uploaded. The commit was read from a ref inside the
  session, which is all the evidence the swap needs (`Collect.fork_allowed`);
  a ref retains a value it abandons for the collector's whole delay, so the
  fork is safe even when the source ref is moved or deleted between the read
  and the swap.
* `merge`: when the other commit is already an ancestor, nothing; when the
  branch's head is an ancestor of it, a bare swap to it; otherwise publish a
  merge commit.
* `fold`: always a merge commit with parents target head, fork head.
* `tag`: create a tag at an existing commit, once.
* `delete`: swap a branch or job ref to the deleted record.
* `fence`: read a branch or job ref and swap it to the same target with
  `epoch := old.epoch + 1` and `descends := true`, permanently fencing out
  writers whose tokens carry an older epoch caveat (`fenceWrite`).
* `retain`: publish a cache's swept tree as a commit with no parents and
  swap the cache's ref to it without claiming descent.
* `restore` (`restore`): give a copied bucket its own identity. It is the
  one procedure outside the domains and is a list of store requests.
* `push`, `pull`: ask the destination what it lacks of the commit's
  closure, copy exactly that, then swap the destination's ref. A ref moves
  only forward: a destination head that is not an ancestor of the commit is
  refused.
* The collector's cycle (`cycle`): mark, tombstone, wait, mark again, then
  delete or restore every pack it tombstoned.

## Direct vs gateway transport

Direct clients (`Transport.direct`: `file://`, `s3://`, `gs://`) send every
effect in the procedure, including `.putIndex` and `.writeLog`. Gateway
clients (`Transport.gateway`: `https://`) strip `.putIndex` and `.writeLog`
via `forTransport`, because `terraned` derives `.idx` server-side on
`PUT /packs/<id>` and appends the ref log entry on `PUT /refs/<name>`.

Theorems:

* `procedure_after_swap`, `procedure_swap_once`: a procedure has at most one
  ref swap, and from the swap on its effects are exactly the swap and the
  log entry of that ref.
* `procedure_no_upload_after_swap`: nothing is uploaded after the swap.
* `procedure_reads_before_has`: no ref is read after the first `has`.
* `procedure_uploads_asked`: every uploaded object was in the `has` batch.
* `fork_effects`: fork reads source and target refs, swaps, and writes log.
* `fence_effects`, `init_effects`: exact effect lists for `fence` and `init`.
* `forTransport_preserves_order`, `forTransport_swap_once`,
  `forTransport_no_upload_after_swap`, `forTransport_uploaded`: stripping
  server-derived effects for gateway transport preserves order, single-swap,
  upload-before-swap, and uploaded members.
* `push_transfers`, `pull_transfers`: the objects uploaded are exactly those
  reachable from the commit that the destination lacks.
* `commit_publishes`, `push_publishes`: the requests a commit or a push
  sends to the store it writes are `Publish.procedure`, so that module's
  crash-safety and completion theorems apply to them; the destination
  accepts the swap only when the closure is resolvable there.
* `merge_no_upload`: a merge in which one head is an ancestor of the other
  uploads nothing.
* `publish_commit_only`: a merge or fold whose tree objects the store
  already resolves uploads the merge commit and nothing else.
* `plan_descends`, `descends_truthful`: a swap claims descent only when the
  replaced head is the new head or an ancestor of it.
* `retain_plan`: a retention commit never claims descent.
* `fork_collect`: the fork procedure is two allowed steps of the collector
  protocol.
* `Effect.keys_domain`, `Effect.keys_class`: a domain effect touches only
  keys of the command's domain, each with the request its key class permits.
* `restore_keys`: a restore touches no key of any domain.
* `write_accepted`, `write_stale`, `fenceWrite_accepted`, `fenceWrite_epoch`:
  ref swaps and epoch-bumping fence swaps satisfy `Refs.check`.
* `cycle_order`, `cycle_settles`: the collector deletes only packs it
  tombstoned before the wait and the second mark, and leaves no pack of its
  own tombstoned.
-/

namespace Terrane.Procedure

open Terrane.Refs (Name)

/-! ## Effects -/

/-- Which store a request goes to. -/
inductive Site where
  /-- The store the command works on: the home store of `--store`. -/
  | home
  /-- The other store of a push or pull. -/
  | remote
  deriving DecidableEq, Repr

/-- One step of a procedure. -/
inductive Effect (α : Type) where
  /-- Run the conditional-write startup probe (`Store.probe`) on a fresh
  per-invocation `PROBE/<nonce>` key. -/
  | probe (site : Site)
  /-- Create the store descriptor (`STORE`) with a fresh 16-byte UUID if
  absent. -/
  | createStore (site : Site)
  /-- Local work, no request: chunk the files, encode manifests and nodes.
  The objects are then held in memory or in the host cache. -/
  | prepare (objects : List α)
  /-- Read a ref's record. -/
  | readRef (site : Site) (ref : Name)
  /-- Read objects and verify each against its identifier: for a merge, the
  commits and trees of both heads back to the merge base. -/
  | fetch (site : Site) (objects : List α)
  /-- Build the commit object and sign it with the token's holder key. -/
  | sign (commit : α)
  /-- Ask whether the store resolves each of these objects, in one batch. -/
  | has (site : Site) (objects : List α)
  /-- Upload the pack holding these objects. -/
  | putPack (site : Site) (members : List α)
  /-- Upload the index of the pack holding these objects. -/
  | putIndex (site : Site) (members : List α)
  /-- Compare-and-swap a ref from the head read to a new head; `none` as the
  new head writes the deleted record. `descends` is the claim
  `Refs.Write.descends`: the new head is the old head or has it as an
  ancestor, so the old head need not be retained. -/
  | swapRef (site : Site) (ref : Name) (expect : Option α) (new : Option α) (descends : Bool)
  /-- Write the ref log entry of the swap just accepted. -/
  | writeLog (site : Site) (ref : Name)
  deriving DecidableEq, Repr

variable {α : Type}

/-- Whether an effect is a ref swap. -/
def Effect.isSwap : Effect α → Bool
  | .swapRef _ _ _ _ _ => true
  | _ => false

/-- Whether an effect uploads a pack or an index. -/
def Effect.isUpload : Effect α → Bool
  | .putPack _ _ | .putIndex _ _ => true
  | _ => false

/-- Whether an effect is a `has` batch. -/
def Effect.isHas : Effect α → Bool
  | .has _ _ => true
  | _ => false

/-- Whether an effect writes a ref log entry. -/
def Effect.isLog : Effect α → Bool
  | .writeLog _ _ => true
  | _ => false

/-- Whether an effect reads a ref. -/
def Effect.isReadRef : Effect α → Bool
  | .readRef _ _ => true
  | _ => false

/-- The objects an effect uploads: a pack's members. An index carries no
object bodies. -/
def Effect.members : Effect α → List α
  | .putPack _ members => members
  | _ => []

/-- The objects an effect asks about. -/
def Effect.asked : Effect α → List α
  | .has _ objects => objects
  | _ => []

/-- Every object a sequence of effects uploads, in order. -/
def uploaded (effects : List (Effect α)) : List α :=
  effects.flatMap Effect.members

/-- The request an effect sends to the store at `site`, in the terms of
`Terrane.Publish`. Reads, local work, the log entry, and requests to the
other store are not part of publication. -/
def Effect.toPublish (site : Site) : Effect α → Option (Publish.Effect α Name)
  | .putPack place members => if place = site then some (.putPack members) else none
  | .putIndex place members => if place = site then some (.putIndex members) else none
  | .swapRef place ref expect (some new) _ =>
    if place = site then some (.swapRef ref expect new) else none
  | _ => none

/-! ## The four phases -/

/-- A step of the first phase. -/
inductive Prep (α : Type) where
  /-- `Effect.probe`. -/
  | probe (site : Site)
  /-- `Effect.createStore`. -/
  | createStore (site : Site)
  /-- `Effect.prepare`. -/
  | prepare (objects : List α)
  /-- `Effect.readRef`. -/
  | readRef (site : Site) (ref : Name)
  /-- `Effect.fetch`. -/
  | fetch (site : Site) (objects : List α)
  /-- `Effect.sign`. -/
  | sign (commit : α)
  deriving DecidableEq, Repr

/-- A first-phase step as an effect. -/
def Prep.effect : Prep α → Effect α
  | .probe site => .probe site
  | .createStore site => .createStore site
  | .prepare objects => .prepare objects
  | .readRef site ref => .readRef site ref
  | .fetch site objects => .fetch site objects
  | .sign commit => .sign commit

/-- A procedure, by phase. -/
structure Steps (α : Type) where
  /-- Phase 1: local work and reads. -/
  before : List (Prep α)
  /-- The store the remaining phases write. -/
  site : Site
  /-- Phase 2: the objects of the one `has` batch; empty for no batch. -/
  asked : List α
  /-- For a push or pull, the store the uploaded objects are fetched from. -/
  origin : Option Site
  /-- Phase 3: the packs to upload. -/
  packs : List (List α)
  /-- Phase 4: the ref to swap, the head expected, the new head, and whether
  the swap claims the new head descends from the old. -/
  swap : Option (Name × Option α × Option α × Bool)

/-- Phase 2 as effects. -/
def Steps.ask (s : Steps α) : List (Effect α) :=
  if s.asked.isEmpty then [] else [.has s.site s.asked]

/-- The fetch of a push or pull: the objects it is about to upload. -/
def Steps.copy (s : Steps α) : List (Effect α) :=
  match s.origin with
  | some origin => if s.packs.isEmpty then [] else [.fetch origin s.packs.flatten]
  | none => []

/-- Phase 3 as effects: each pack, then its index. -/
def uploads (site : Site) (packs : List (List α)) : List (Effect α) :=
  packs.flatMap fun members => [.putPack site members, .putIndex site members]

/-- Phase 4 as effects: the swap, then the log entry. -/
def Steps.finish (s : Steps α) : List (Effect α) :=
  match s.swap with
  | some (ref, expect, new, descends) =>
    [.swapRef s.site ref expect new descends, .writeLog s.site ref]
  | none => []

/-- Phases 2 to 4. -/
def Steps.rest (s : Steps α) : List (Effect α) :=
  s.ask ++ s.copy ++ uploads s.site s.packs ++ s.finish

/-- The whole procedure, in order. -/
def Steps.effects (s : Steps α) : List (Effect α) :=
  s.before.map Prep.effect ++ s.rest

/-- Dropping a prefix whose every element passes the test. -/
theorem dropWhile_skip {β : Type} {p : β → Bool} : ∀ {front back : List β},
    (∀ x ∈ front, p x = true) → (front ++ back).dropWhile p = back.dropWhile p
  | [], _, _ => rfl
  | x :: front, back, pass => by
    simp only [List.cons_append, List.dropWhile_cons, pass x List.mem_cons_self, ↓reduceIte]
    exact dropWhile_skip fun y mem => pass y (List.mem_cons_of_mem _ mem)

/-- Everything before the finish: no swap, and membership by phase. -/
theorem Steps.mem_front {s : Steps α} {e : Effect α}
    (mem : e ∈ s.before.map Prep.effect ++ (s.ask ++ s.copy ++ uploads s.site s.packs)) :
    e.isSwap = false ∧
      (e.isUpload = true → ∃ members ∈ s.packs,
        e = .putPack s.site members ∨ e = .putIndex s.site members) := by
  simp only [List.mem_append, List.mem_map] at mem
  rcases mem with ⟨step, _, rfl⟩ | (mem | mem) | mem
  · cases step <;> exact ⟨rfl, fun upload => by simp [Prep.effect, Effect.isUpload] at upload⟩
  · unfold Steps.ask at mem
    split at mem
    · simp at mem
    · rw [List.mem_singleton] at mem
      subst mem
      exact ⟨rfl, fun upload => by simp [Effect.isUpload] at upload⟩
  · unfold Steps.copy at mem
    split at mem
    · split at mem
      · simp at mem
      · rw [List.mem_singleton] at mem
        subst mem
        exact ⟨rfl, fun upload => by simp [Effect.isUpload] at upload⟩
    · simp at mem
  · simp only [uploads, List.mem_flatMap, List.mem_cons, List.not_mem_nil, or_false] at mem
    obtain ⟨members, inPacks, rfl | rfl⟩ := mem
    · exact ⟨rfl, fun _ => ⟨members, inPacks, .inl rfl⟩⟩
    · exact ⟨rfl, fun _ => ⟨members, inPacks, .inr rfl⟩⟩

/-- The effects are everything before the finish, then the finish. -/
theorem Steps.effects_split (s : Steps α) :
    s.effects = (s.before.map Prep.effect ++ (s.ask ++ s.copy ++ uploads s.site s.packs)) ++
      s.finish := by
  simp [Steps.effects, Steps.rest, List.append_assoc]

/-- From the first swap on, a procedure's effects are its finish: the swap
and the log entry of the same ref, or nothing. -/
theorem Steps.after_swap (s : Steps α) :
    s.effects.dropWhile (fun e => !e.isSwap) = s.finish := by
  rw [s.effects_split, dropWhile_skip fun e mem => by simp [(Steps.mem_front mem).1]]
  unfold Steps.finish
  split <;> simp [Effect.isSwap]

/-- A procedure swaps a ref at most once. -/
theorem Steps.swap_once (s : Steps α) : (s.effects.filter (·.isSwap)).length ≤ 1 := by
  have quiet : (s.before.map Prep.effect ++ (s.ask ++ s.copy ++ uploads s.site s.packs)).filter
      (·.isSwap) = [] :=
    List.filter_eq_nil_iff.mpr fun e mem => by simp [(Steps.mem_front mem).1]
  rw [s.effects_split, List.filter_append, quiet]
  unfold Steps.finish
  split <;> simp [Effect.isSwap]

/-- No ref is read after the first `has`. -/
theorem Steps.reads_before_has (s : Steps α) :
    ∀ e ∈ s.effects.dropWhile (fun e => !e.isHas), e.isReadRef = false := by
  have early : ∀ e ∈ s.before.map Prep.effect, (!e.isHas) = true := by
    intro e mem
    obtain ⟨step, _, rfl⟩ := List.mem_map.mp mem
    cases step <;> rfl
  rw [Steps.effects, dropWhile_skip early]
  intro e mem
  have inRest := (List.dropWhile_sublist _).subset mem
  simp only [Steps.rest, List.mem_append] at inRest
  rcases inRest with ((inAsk | inCopy) | inUploads) | inFinish
  · unfold Steps.ask at inAsk
    split at inAsk <;> simp at inAsk
    subst inAsk
    rfl
  · unfold Steps.copy at inCopy
    split at inCopy
    · split at inCopy <;> simp at inCopy
      subst inCopy
      rfl
    · simp at inCopy
  · simp only [uploads, List.mem_flatMap, List.mem_cons, List.not_mem_nil, or_false] at inUploads
    obtain ⟨_, _, rfl | rfl⟩ := inUploads <;> rfl
  · unfold Steps.finish at inFinish
    split at inFinish
    · simp only [List.mem_cons, List.not_mem_nil, or_false] at inFinish
      rcases inFinish with rfl | rfl <;> rfl
    · simp at inFinish

/-- The objects a phase-3 list uploads are the packs' members. -/
theorem uploaded_uploads (site : Site) : ∀ packs : List (List α),
    uploaded (uploads site packs) = packs.flatten
  | [] => rfl
  | members :: packs => by
    have rest := uploaded_uploads site packs
    simp only [uploaded, uploads] at rest
    simp [uploaded, uploads, Effect.members, rest]

/-- A procedure uploads exactly the members of its packs. -/
theorem Steps.uploaded_eq (s : Steps α) : uploaded s.effects = s.packs.flatten := by
  have prep : (s.before.map Prep.effect).flatMap Effect.members = [] :=
    List.flatMap_eq_nil_iff.mpr fun e mem => by
      obtain ⟨step, _, rfl⟩ := List.mem_map.mp mem
      cases step <;> rfl
  have ask : s.ask.flatMap Effect.members = [] := by
    unfold Steps.ask
    split <;> simp [Effect.members]
  have copy : s.copy.flatMap Effect.members = [] := by
    unfold Steps.copy
    split
    · split <;> simp [Effect.members]
    · rfl
  have finish : s.finish.flatMap Effect.members = [] := by
    unfold Steps.finish
    split <;> simp [Effect.members]
  have packs := uploaded_uploads s.site s.packs
  simp only [uploaded] at packs
  simp [uploaded, Steps.effects, Steps.rest, List.flatMap_append, prep, ask, copy, finish, packs]

/-- The requests a procedure sends to the store it writes, in the terms of
`Terrane.Publish`: its uploads, then its swap. -/
theorem Steps.publishes {s : Steps α} {ref : Name} {expect : Option α} {new : α}
    {descends : Bool} (swaps : s.swap = some (ref, expect, some new, descends)) :
    s.effects.filterMap (Effect.toPublish s.site) =
      (s.packs.flatMap fun members => [.putPack members, .putIndex members]) ++
        [.swapRef ref expect new] := by
  have prep : (s.before.map Prep.effect).filterMap (Effect.toPublish s.site) = [] :=
    List.filterMap_eq_nil_iff.mpr fun e mem => by
      obtain ⟨step, _, rfl⟩ := List.mem_map.mp mem
      cases step <;> rfl
  have ask : s.ask.filterMap (Effect.toPublish s.site) = [] := by
    unfold Steps.ask
    split <;> simp [Effect.toPublish]
  have copy : s.copy.filterMap (Effect.toPublish s.site) = [] := by
    unfold Steps.copy
    split
    · split <;> simp [Effect.toPublish]
    · rfl
  have packs : ∀ packs : List (List α),
      (uploads s.site packs).filterMap (Effect.toPublish s.site) =
        packs.flatMap fun members => [.putPack members, .putIndex members] := by
    intro packs
    induction packs with
    | nil => rfl
    | cons members packs ih =>
      simp only [uploads] at ih
      simp [uploads, Effect.toPublish, ih]
  have finish : s.finish.filterMap (Effect.toPublish s.site) = [.swapRef ref expect new] := by
    simp [Steps.finish, swaps, Effect.toPublish]
  simp [Steps.effects, Steps.rest, List.filterMap_append, prep, ask, copy, packs, finish]

/-! ## Commands -/

/-- What a procedure is computed from: the refs as read, the stores' `has`
answers, and the object graph as the client knows it. -/
structure World (α : Type) where
  /-- The head of each ref at the home store; `none` when the ref is absent
  or deleted. -/
  refs : Name → Option α
  /-- The home store's `has` answers. -/
  present : α → Bool
  /-- The head of each ref at the other store of a push or pull. -/
  remoteRefs : Name → Option α
  /-- The other store's `has` answers. -/
  remotePresent : α → Bool
  /-- Every object reachable from a commit, the commit included. -/
  closure : α → List α
  /-- Whether an object is a chunk, which goes in a data pack. -/
  isData : α → Bool
  /-- `ancestor a b`: commit `a` is `b` or an ancestor of `b`
  (`History.fastForward`). -/
  ancestor : α → α → Bool

/-- The world over an object graph. A commit references its tree and its
parents, and only a commit references a commit, so the closure of a commit
is the graph walk from it and `a` is an ancestor of `b` exactly when the
walk from `b` reaches `a`. `fuel` must exceed the number of objects; a walk
that runs out reaches only the commit itself. -/
def World.ofGraph [DecidableEq α] (g : Store.Graph α) (fuel : Nat)
    (refs remoteRefs : Name → Option α) (present remotePresent isData : α → Bool) : World α :=
  let closure (c : α) : List α := (Store.closure? g fuel [c]).getD [c]
  { refs, present, remoteRefs, remotePresent, closure, isData,
    ancestor := fun a b => decide (a ∈ closure b) }

variable [DecidableEq α]

/-- A mutating command, with what the client computed for it. -/
inductive Command (α : Type) where
  /-- `init`: run the conditional-write startup probe and create `STORE`. -/
  | init
  /-- `commit DIR`: advance `ref` to the commit `new`, built from the
  directory on top of the ref's head. `objects` are the commit and every
  object of its tree. -/
  | commit (ref : Name) (new : α) (objects : List α)
  /-- `fork NEW --from REF`. -/
  | fork (new source : Name)
  /-- `merge REV`: merge commit `theirs` into `ref`. `merged` is the merge
  commit the client writes when neither head is an ancestor of the other,
  and `objects` are that commit and every object of its tree. -/
  | merge (ref : Name) (theirs : α) (merged : α) (objects : List α)
  /-- `fold REF --into REF`: `merged` is the merge commit with parents
  target head, fork head; `objects` as for `merge`. -/
  | fold (source target : Name) (merged : α) (objects : List α)
  /-- `tag NAME REV`. -/
  | tag (name : Name) (commit : α)
  /-- `delete REF`. -/
  | delete (ref : Name)
  /-- `fence [--ref REF]`: bump the ref's fencing epoch by one while keeping
  its target unchanged. -/
  | fence (ref : Name)
  /-- `retain CACHE`: replace the cache ref's head by the retention commit
  `new`, a commit with no parents whose tree is the swept tree
  (`Terrane.Cache.Retention`). `objects` are that commit and every object
  of its tree. -/
  | retain (ref : Name) (new : α) (objects : List α)
  /-- `push REMOTE REF`. -/
  | push (ref : Name)
  /-- `pull REMOTE REF`. -/
  | pull (ref : Name)

/-- Why a procedure is not started. -/
inductive Refusal where
  /-- The ref is of the wrong kind for the command: `tag` names a tag, and
  `fork` a branch or job ref. -/
  | wrongSpace
  /-- A ref or commit the command needs does not exist. -/
  | notFound
  /-- The ref to create already exists. -/
  | exists
  /-- A tag never changes: it is not committed to, merged into, deleted, or
  moved by a push or pull. -/
  | tagFixed
  /-- A push or pull would move a ref to a commit its head is not an
  ancestor of. -/
  | diverged
  deriving DecidableEq, Repr

/-- The exit status class of a refusal. -/
def Refusal.failure : Refusal → Cli.Failure
  | .wrongSpace => .usage
  | .notFound => .notFound
  | .exists => .refused
  | .tagFixed => .refused
  | .diverged => .conflict

/-- The steps that publish a new commit on a ref: ask for its objects,
upload what is missing, swap. -/
def publish (w : World α) (before : List (Prep α)) (ref : Name) (expect : Option α) (new : α)
    (objects : List α) (descends : Bool) : Steps α :=
  { before, site := .home, asked := objects, origin := none,
    packs := Publish.plan w.isData w.present objects,
    swap := some (ref, expect, some new, descends) }

/-- The steps that copy commit `c` and ref `ref` from `origin` to `site`.
`head` is the destination's head and `present` its `has` answers. -/
def transfer (w : World α) (origin site : Site) (present : α → Bool) (ref : Name)
    (head : Option α) (c : α) : Except Refusal (Steps α) :=
  if head = some c then
    -- Already there: two reads and nothing else.
    .ok { before := [.readRef origin ref, .readRef site ref], site, asked := [], origin := none,
          packs := [], swap := none }
  else if ref.space = .tags && head.isSome then .error .tagFixed
  else if head.any fun old => !w.ancestor old c then .error .diverged
  else
    .ok { before := [.readRef origin ref, .readRef site ref], site, asked := w.closure c,
          origin := some origin, packs := Publish.plan w.isData present (w.closure c),
          swap := some (ref, head, some c, head.isSome) }

/-- The steps of a command, or why it is not started. -/
def plan (w : World α) : Command α → Except Refusal (Steps α)
  | .init =>
    .ok { before := [.probe .home, .createStore .home], site := .home, asked := [], origin := none,
          packs := [], swap := none }
  | .commit ref new objects =>
    if ref.space = .tags then .error .tagFixed
    else
      .ok (publish w [.prepare objects, .readRef .home ref, .sign new] ref (w.refs ref) new
        objects (w.refs ref).isSome)
  | .fork new source =>
    if new.space = .tags then .error .wrongSpace
    else
      match w.refs source with
      | none => .error .notFound
      | some c =>
        if (w.refs new).isSome then .error .exists
        else
          .ok { before := [.readRef .home source, .readRef .home new], site := .home, asked := [],
                origin := none, packs := [], swap := some (new, none, some c, false) }
  | .merge ref theirs merged objects =>
    if ref.space = .tags then .error .tagFixed
    else
      match w.refs ref with
      | none => .error .notFound
      | some ours =>
        let reads : List (Prep α) := [.readRef .home ref, .fetch .home [ours, theirs]]
        if !w.present theirs then .error .notFound
        else if w.ancestor theirs ours then
          .ok { before := reads, site := .home, asked := [], origin := none, packs := [],
                swap := none }
        else if w.ancestor ours theirs then
          if !(w.closure theirs).all w.present then .error .notFound
          else
            .ok { before := reads, site := .home, asked := w.closure theirs, origin := none,
                  packs := [], swap := some (ref, some ours, some theirs, true) }
        else
          .ok (publish w (reads ++ [.prepare objects, .sign merged]) ref (some ours) merged
            objects true)
  | .fold source target merged objects =>
    if target.space = .tags then .error .tagFixed
    else
      match w.refs target, w.refs source with
      | some onto, some fork =>
        .ok (publish w
          [.readRef .home target, .readRef .home source, .fetch .home [onto, fork],
           .prepare objects, .sign merged] target (some onto) merged objects true)
      | _, _ => .error .notFound
  | .tag name commit =>
    if name.space ≠ .tags then .error .wrongSpace
    else if (w.refs name).isSome then .error .tagFixed
    else if !w.present commit || !(w.closure commit).all w.present then .error .notFound
    else
      .ok { before := [.readRef .home name], site := .home, asked := w.closure commit,
            origin := none, packs := [], swap := some (name, none, some commit, false) }
  | .delete ref =>
    if ref.space = .tags then .error .tagFixed
    else
      match w.refs ref with
      | none => .error .notFound
      | some c =>
        .ok { before := [.readRef .home ref], site := .home, asked := [], origin := none,
              packs := [], swap := some (ref, some c, none, false) }
  | .fence ref =>
    if ref.space = .tags then .error .tagFixed
    else
      match w.refs ref with
      | none => .error .notFound
      | some head =>
        .ok { before := [.readRef .home ref], site := .home, asked := [], origin := none,
              packs := [], swap := some (ref, some head, some head, true) }
  | .retain ref new objects =>
    if ref.space = .tags then .error .tagFixed
    else
      match w.refs ref with
      | none => .error .notFound
      | some old =>
        .ok (publish w
          [.readRef .home ref, .fetch .home [old], .prepare objects, .sign new] ref (some old)
          new objects false)
  | .push ref =>
    match w.refs ref with
    | none => .error .notFound
    | some c => transfer w .home .remote w.remotePresent ref (w.remoteRefs ref) c
  | .pull ref =>
    match w.remoteRefs ref with
    | none => .error .notFound
    | some c => transfer w .remote .home w.present ref (w.refs ref) c

/-- The effects of a command, in order, or why it is not started. -/
def procedure (w : World α) (command : Command α) : Except Refusal (List (Effect α)) :=
  (plan w command).map Steps.effects

/-- A procedure that runs is the effects of its steps. -/
theorem procedure_steps {w : World α} {command : Command α} {effects : List (Effect α)}
    (h : procedure w command = .ok effects) :
    ∃ s, plan w command = .ok s ∧ effects = s.effects := by
  unfold procedure at h
  cases planned : plan w command with
  | error refusal => simp [planned, Except.map] at h
  | ok s =>
    simp only [planned, Except.map, Except.ok.injEq] at h
    exact ⟨s, rfl, h.symm⟩

variable {w : World α} {command : Command α} {effects : List (Effect α)}

/-- Every procedure that changes a ref ends with one ref swap followed by
that ref's log entry and nothing else; a procedure that changes no ref has
no swap at all. -/
theorem procedure_after_swap (h : procedure w command = .ok effects) :
    effects.dropWhile (fun e => !e.isSwap) = [] ∨
      ∃ site ref expect new descends, effects.dropWhile (fun e => !e.isSwap) =
        [.swapRef site ref expect new descends, .writeLog site ref] := by
  obtain ⟨s, _, rfl⟩ := procedure_steps h
  rw [s.after_swap]
  unfold Steps.finish
  split
  · next ref expect new descends _ => exact .inr ⟨s.site, ref, expect, new, descends, rfl⟩
  · exact .inl rfl

/-- A procedure swaps a ref at most once. -/
theorem procedure_swap_once (h : procedure w command = .ok effects) :
    (effects.filter (·.isSwap)).length ≤ 1 := by
  obtain ⟨s, _, rfl⟩ := procedure_steps h
  exact s.swap_once

/-- Nothing is uploaded after the swap: once a ref names a commit, the
procedure adds no object that commit could need. -/
theorem procedure_no_upload_after_swap (h : procedure w command = .ok effects) :
    ∀ e ∈ effects.dropWhile (fun e => !e.isSwap), e.isUpload = false := by
  rcases procedure_after_swap h with none | ⟨site, ref, expect, new, descends, tail⟩
  · simp [none]
  · rw [tail]
    intro e mem
    simp only [List.mem_cons, List.not_mem_nil, or_false] at mem
    rcases mem with rfl | rfl <;> rfl

/-- No ref is read after the first `has`: the commit window opens after the
last read. -/
theorem procedure_reads_before_has (h : procedure w command = .ok effects) :
    ∀ e ∈ effects.dropWhile (fun e => !e.isHas), e.isReadRef = false := by
  obtain ⟨s, _, rfl⟩ := procedure_steps h
  exact s.reads_before_has

omit [DecidableEq α] in
/-- An object is in the packs `Publish.plan` makes exactly when it is one of
the objects and the store said it lacks it. -/
theorem mem_plan {isData present : α → Bool} {objects : List α} {o : α} :
    o ∈ (Publish.plan isData present objects).flatten ↔ o ∈ objects ∧ present o = false := by
  simp only [Publish.plan, List.mem_flatten, List.mem_filter, List.mem_cons, List.not_mem_nil,
    or_false]
  constructor
  · rintro ⟨members, ⟨rfl | rfl, _⟩, inMembers⟩
    · simp only [List.mem_filter] at inMembers
      simpa using inMembers.1
    · simp only [List.mem_filter] at inMembers
      simpa using inMembers.1
  · rintro ⟨inObjects, missing⟩
    cases data : isData o with
    | true =>
      have inside : o ∈ (objects.filter fun o => !present o).filter isData := by
        simp [List.mem_filter, inObjects, missing, data]
      exact ⟨_, ⟨.inl rfl, by cases shape : List.filter isData _ <;> simp_all⟩, inside⟩
    | false =>
      have inside : o ∈ (objects.filter fun o => !present o).filter fun o => !isData o := by
        simp [List.mem_filter, inObjects, missing, data]
      exact ⟨_, ⟨.inr rfl, by cases shape : List.filter (fun o => !isData o) _ <;> simp_all⟩,
        inside⟩

/-- Every object a procedure uploads was in its `has` batch: nothing is
uploaded, and nothing skipped, without asking. -/
theorem procedure_uploads_asked (h : procedure w command = .ok effects) :
    ∀ o ∈ uploaded effects, o ∈ effects.flatMap Effect.asked := by
  obtain ⟨s, planned, rfl⟩ := procedure_steps h
  have covered : ∀ o ∈ s.packs.flatten, o ∈ s.asked := by
    cases command with
    | init =>
      simp only [plan, Except.ok.injEq] at planned
      subst planned
      simp
    | commit ref new objects =>
      simp only [plan] at planned
      split at planned
      · simp at planned
      · simp only [Except.ok.injEq] at planned
        subst planned
        exact fun o mem => (mem_plan.mp mem).1
    | fork new source =>
      simp only [plan] at planned
      repeat' split at planned
      all_goals first
        | (simp at planned; done)
        | (simp only [Except.ok.injEq] at planned; subst planned; simp)
    | merge ref theirs merged objects =>
      simp only [plan] at planned
      repeat' split at planned
      all_goals first
        | (simp at planned; done)
        | (simp only [Except.ok.injEq] at planned; subst planned
           first | (simp; done) | exact fun o mem => (mem_plan.mp mem).1)
    | fold source target merged objects =>
      simp only [plan] at planned
      repeat' split at planned
      all_goals first
        | (simp at planned; done)
        | (simp only [Except.ok.injEq] at planned; subst planned
           exact fun o mem => (mem_plan.mp mem).1)
    | tag name commit =>
      simp only [plan] at planned
      repeat' split at planned
      all_goals first
        | (simp at planned; done)
        | (simp only [Except.ok.injEq] at planned; subst planned; simp)
    | delete ref =>
      simp only [plan] at planned
      repeat' split at planned
      all_goals first
        | (simp at planned; done)
        | (simp only [Except.ok.injEq] at planned; subst planned; simp)
    | fence ref =>
      simp only [plan] at planned
      repeat' split at planned
      all_goals first
        | (simp at planned; done)
        | (simp only [Except.ok.injEq] at planned; subst planned; simp)
    | retain ref new objects =>
      simp only [plan] at planned
      repeat' split at planned
      all_goals first
        | (simp at planned; done)
        | (simp only [Except.ok.injEq] at planned; subst planned
           exact fun o mem => (mem_plan.mp mem).1)
    | push ref =>
      simp only [plan, transfer] at planned
      repeat' split at planned
      all_goals first
        | (simp at planned; done)
        | (simp only [Except.ok.injEq] at planned; subst planned
           first | (simp; done) | exact fun o mem => (mem_plan.mp mem).1)
    | pull ref =>
      simp only [plan, transfer] at planned
      repeat' split at planned
      all_goals first
        | (simp at planned; done)
        | (simp only [Except.ok.injEq] at planned; subst planned
           first | (simp; done) | exact fun o mem => (mem_plan.mp mem).1)
  intro o mem
  rw [s.uploaded_eq] at mem
  have inAsked := covered o mem
  have nonempty : s.asked.isEmpty = false := by
    cases shape : s.asked with
    | nil => simp [shape] at inAsked
    | cons _ _ => rfl
  simp only [Steps.effects, Steps.rest, Steps.ask, nonempty, List.flatMap_append, List.mem_append]
  exact .inr (.inl (.inl (.inl (by simpa [Effect.asked] using inAsked))))

/-! ## Fork, fence, and init -/

/-- Fork reads the source ref and the target ref (to discover any prior
deleted record's `seq`), creates the new ref at the commit read, and writes
the log entry. It asks nothing and uploads nothing: the source read is the
session's evidence for the commit (`Collect.fork_allowed`), and the swap
must land within the commit window of the read. -/
theorem fork_effects {new source : Name} {c : α} (branch : new.space ≠ .tags)
    (found : w.refs source = some c) (free : w.refs new = none) :
    procedure w (.fork new source) =
      .ok [.readRef .home source, .readRef .home new,
           .swapRef .home new none (some c) false, .writeLog .home new] := by
  simp [procedure, plan, branch, found, free, Except.map, Steps.effects, Steps.rest, Steps.ask,
    Steps.copy, Steps.finish, uploads, Prep.effect]

/-- Fence reads the ref, swaps it back to the same target with `descends := true`
(bumping `epoch` via `fenceWrite`), and writes the log entry. -/
theorem fence_effects {ref : Name} {head : α} (branch : ref.space ≠ .tags)
    (found : w.refs ref = some head) :
    procedure w (.fence ref) =
      .ok [.readRef .home ref, .swapRef .home ref (some head) (some head) true,
           .writeLog .home ref] := by
  simp [procedure, plan, branch, found, Except.map, Steps.effects, Steps.rest, Steps.ask,
    Steps.copy, Steps.finish, uploads, Prep.effect]

/-- Init runs the conditional-write startup probe and creates `STORE`. -/
theorem init_effects :
    procedure w .init = .ok [.probe .home, .createStore .home] := by
  simp [procedure, plan, Except.map, Steps.effects, Steps.rest, Steps.ask, Steps.copy,
    Steps.finish, uploads, Prep.effect]

/-! ## Direct vs gateway transport -/

/-- How a client communicates with the store. -/
inductive Transport where
  /-- Direct object-store access (`file://`, `s3://`, `gs://`): the client
  uploads pack indexes (`.idx`) and writes ref log entries itself. -/
  | direct
  /-- Through `terraned` (`https://`): the gateway derives `.idx` on
  `PUT /packs/<id>` and appends the ref log entry on `PUT /refs/<name>`, so
  the client sends neither. -/
  | gateway
  deriving DecidableEq, Repr

/-- Whether an effect is sent by a client over the gateway transport. -/
def gatewayEffect : Effect α → Bool
  | .putIndex _ _ | .writeLog _ _ => false
  | _ => true

/-- Adapts a procedure's effect list to a transport. Direct clients send every
effect unchanged; gateway clients strip client-side `putIndex` and `writeLog`
effects. -/
def forTransport (transport : Transport) (effects : List (Effect α)) : List (Effect α) :=
  match transport with
  | .direct => effects
  | .gateway => effects.filter gatewayEffect

omit [DecidableEq α] in
/-- Adapting a procedure to a transport keeps all remaining effects in their
exact original order. -/
theorem forTransport_preserves_order (transport : Transport) (effects : List (Effect α)) :
    (forTransport transport effects).Sublist effects := by
  cases transport with
  | direct => exact List.Sublist.refl _
  | gateway => exact List.filter_sublist

/-- Adapting any valid procedure to any transport swaps a ref at most once. -/
theorem forTransport_swap_once (transport : Transport) (h : procedure w command = .ok effects) :
    ((forTransport transport effects).filter (·.isSwap)).length ≤ 1 := by
  have sub := (forTransport_preserves_order transport effects).filter (·.isSwap)
  exact Nat.le_trans sub.length_le (procedure_swap_once h)

omit [DecidableEq α] in
/-- Over the gateway transport, the client never sends `putIndex` or
`writeLog`. -/
theorem forTransport_gateway_no_index_or_log (effects : List (Effect α)) :
    ∀ e ∈ forTransport .gateway effects,
      (∀ site members, e ≠ .putIndex site members) ∧ (∀ site ref, e ≠ .writeLog site ref) := by
  intro e mem
  have keep := (List.mem_filter.mp mem).2
  cases e <;> simp [gatewayEffect] at keep ⊢

omit [DecidableEq α] in
/-- Adapting to either transport uploads the exact same pack members. -/
theorem forTransport_uploaded (transport : Transport) (effects : List (Effect α)) :
    uploaded (forTransport transport effects) = uploaded effects := by
  cases transport with
  | direct => rfl
  | gateway =>
    induction effects with
    | nil => rfl
    | cons e rest ih =>
      simp only [forTransport, uploaded, List.filter_cons] at ih ⊢
      cases e <;> simp [gatewayEffect, Effect.members, ih]

/-- Adapting any valid procedure to any transport uploads nothing after the
ref swap. -/
theorem forTransport_no_upload_after_swap (transport : Transport)
    (h : procedure w command = .ok effects) :
    ∀ e ∈ (forTransport transport effects).dropWhile (fun e => !e.isSwap),
      e.isUpload = false := by
  cases transport with
  | direct => exact procedure_no_upload_after_swap h
  | gateway =>
    obtain ⟨s, _, rfl⟩ := procedure_steps h
    have front : ∀ e ∈ (s.before.map Prep.effect ++ (s.ask ++ s.copy ++ uploads s.site s.packs)).filter
        gatewayEffect, (!e.isSwap) = true := by
      intro e mem
      simp [(Steps.mem_front (List.mem_filter.mp mem).1).1]
    rw [forTransport, s.effects_split, List.filter_append, dropWhile_skip front]
    unfold Steps.finish
    split
    · intro e mem
      simp only [List.filter_cons, List.filter_nil, gatewayEffect, ↓reduceIte, Bool.false_eq_true,
        List.dropWhile_cons, Effect.isSwap, Bool.not_true, List.mem_singleton] at mem
      subst mem
      rfl
    · simp

/-! ## Push and pull -/

/-- A transfer that moves the ref uploads exactly the objects reachable from
the commit that the destination lacks. -/
theorem transfer_uploads {origin site : Site} {present : α → Bool} {ref : Name}
    {head : Option α} {c : α} {s : Steps α} (moves : head ≠ some c)
    (h : transfer w origin site present ref head c = .ok s) :
    s.site = site ∧ s.swap = some (ref, head, some c, head.isSome) ∧
      s.packs = Publish.plan w.isData present (w.closure c) := by
  unfold transfer at h
  simp only [moves, ↓reduceIte] at h
  repeat' split at h
  all_goals first
    | (simp at h; done)
    | (simp only [Except.ok.injEq] at h; subst h; exact ⟨rfl, rfl, rfl⟩)

/-- A transfer's swap claims descent only over a head the commit descends
from. -/
theorem transfer_descends {origin site : Site} {present : α → Bool} {ref name : Name}
    {head expect new : Option α} {c : α} {s : Steps α}
    (h : transfer w origin site present ref head c = .ok s)
    (swaps : s.swap = some (name, expect, new, true)) :
    ∃ old tip, expect = some old ∧ new = some tip ∧ w.ancestor old tip = true := by
  unfold transfer at h
  split at h
  · simp only [Except.ok.injEq] at h
    subst h
    simp at swaps
  · split at h
    · simp at h
    · split at h
      · simp at h
      · next forward =>
        simp only [Except.ok.injEq] at h
        subst h
        simp only [Option.some.injEq, Prod.mk.injEq] at swaps
        obtain ⟨_, rfl, rfl, has⟩ := swaps
        obtain ⟨old, rfl⟩ := Option.isSome_iff_exists.mp has
        exact ⟨old, c, rfl, rfl, by simpa using forward⟩

/-- Push uploads to the destination exactly the objects reachable from the
pushed commit that the destination lacks. -/
theorem push_transfers {ref : Name} {c : α} (found : w.refs ref = some c)
    (moves : w.remoteRefs ref ≠ some c) (h : procedure w (.push ref) = .ok effects) :
    ∀ o, o ∈ uploaded effects ↔ o ∈ w.closure c ∧ w.remotePresent o = false := by
  obtain ⟨s, planned, rfl⟩ := procedure_steps h
  simp only [plan, found] at planned
  intro o
  rw [s.uploaded_eq, (transfer_uploads moves planned).2.2]
  exact mem_plan

/-- Pull uploads to the home store exactly the objects reachable from the
pulled commit that the home store lacks. -/
theorem pull_transfers {ref : Name} {c : α} (found : w.remoteRefs ref = some c)
    (moves : w.refs ref ≠ some c) (h : procedure w (.pull ref) = .ok effects) :
    ∀ o, o ∈ uploaded effects ↔ o ∈ w.closure c ∧ w.present o = false := by
  obtain ⟨s, planned, rfl⟩ := procedure_steps h
  simp only [plan, found] at planned
  intro o
  rw [s.uploaded_eq, (transfer_uploads moves planned).2.2]
  exact mem_plan

/-- What a push sends to the destination is `Publish.procedure` for the
commit's closure. So `Publish.crash_safe` holds for the destination at every
point of a push, and by `Publish.accepts` the destination moves its ref only
when everything reachable from the commit is resolvable there. -/
theorem push_publishes {ref : Name} {c : α} (found : w.refs ref = some c)
    (moves : w.remoteRefs ref ≠ some c) (h : procedure w (.push ref) = .ok effects) :
    effects.filterMap (Effect.toPublish .remote) =
      Publish.procedure w.isData w.remotePresent (w.closure c) ref (w.remoteRefs ref) c := by
  obtain ⟨s, planned, rfl⟩ := procedure_steps h
  simp only [plan, found] at planned
  obtain ⟨site, swaps, packs⟩ := transfer_uploads moves planned
  rw [← site, Steps.publishes swaps, packs, Publish.procedure]

/-- What a commit sends to the home store is `Publish.procedure`. -/
theorem commit_publishes {ref : Name} {new : α} {objects : List α} (branch : ref.space ≠ .tags)
    (h : procedure w (.commit ref new objects) = .ok effects) :
    effects.filterMap (Effect.toPublish .home) =
      Publish.procedure w.isData w.present objects ref (w.refs ref) new := by
  obtain ⟨s, planned, rfl⟩ := procedure_steps h
  simp only [plan, branch, ↓reduceIte, Except.ok.injEq] at planned
  subst planned
  exact Steps.publishes (s := publish w _ ref (w.refs ref) new objects _) rfl

/-! ## Merge and fold -/

/-- A merge in which one head is an ancestor of the other uploads nothing.
The three-way merge of such heads is the descendant's tree
(`Algebra.merge_unchanged_ours`, `Algebra.merge_unchanged_theirs`), so there
is no new object: the merge is nothing at all or a bare swap. -/
theorem merge_no_upload {ref : Name} {ours theirs merged : α} {objects : List α}
    (found : w.refs ref = some ours)
    (linear : w.ancestor theirs ours = true ∨ w.ancestor ours theirs = true)
    (h : procedure w (.merge ref theirs merged objects) = .ok effects) : uploaded effects = [] := by
  obtain ⟨s, planned, rfl⟩ := procedure_steps h
  rw [s.uploaded_eq]
  simp only [plan, found] at planned
  repeat' split at planned
  all_goals first
    | (simp at planned; done)
    | (simp only [Except.ok.injEq] at planned; subst planned; rfl)
    | (rcases linear with up | forward <;> simp_all)

/-- The steps that publish a commit upload only what the store lacks. When
the store already resolves every object but the new commit, as it does when
a merged tree equals one side's tree, the commit is the only upload. This
is the most a fold can save: it always writes its merge commit. -/
theorem publish_commit_only {before : List (Prep α)} {ref : Name} {expect : Option α} {new : α}
    {objects : List α} {descends : Bool}
    (held : ∀ o ∈ objects, o ≠ new → w.present o = true) :
    ∀ o ∈ uploaded (publish w before ref expect new objects descends).effects, o = new := by
  intro o mem
  rw [Steps.uploaded_eq] at mem
  obtain ⟨inObjects, missing⟩ := mem_plan.mp mem
  apply Decidable.byContradiction
  intro other
  simp [held o inObjects other] at missing

/-- A fold is the steps of `publish` on the target ref, expecting the
target's head. -/
theorem fold_plan {source target : Name} {onto fork merged : α} {objects : List α}
    (branch : target.space ≠ .tags) (foundTarget : w.refs target = some onto)
    (foundSource : w.refs source = some fork) :
    plan w (.fold source target merged objects) =
      .ok (publish w
        [.readRef .home target, .readRef .home source, .fetch .home [onto, fork],
         .prepare objects, .sign merged] target (some onto) merged objects true) := by
  simp [plan, branch, foundTarget, foundSource]

/-! ## The descent claim -/

/-- What the client owes for the commit it built: a commit made on a head,
a merge commit, and a fold's commit each have that head as a parent, so the
head is an ancestor; a fence keeps the same head, which is an ancestor of
itself. A retention commit has no parents and owes nothing; the other
commands build no commit. -/
def Command.Built (w : World α) : Command α → Prop
  | .commit ref new _ => ∀ old, w.refs ref = some old → w.ancestor old new = true
  | .merge ref _ merged _ => ∀ old, w.refs ref = some old → w.ancestor old merged = true
  | .fold _ target merged _ => ∀ old, w.refs target = some old → w.ancestor old merged = true
  | .fence ref => ∀ old, w.refs ref = some old → w.ancestor old old = true
  | _ => True

/-- A swap that claims descent replaces a commit by a commit the old one is
an ancestor of. The claim is made only where the procedure checked ancestry
(a fast-forward merge, a push, a pull), kept the head unchanged (a fence),
or the client built the new commit on the old head. A creation, a delete,
and a retention commit never claim it, so the head they replace is retained. -/
theorem plan_descends {s : Steps α} {ref : Name} {expect new : Option α}
    (built : command.Built w) (planned : plan w command = .ok s)
    (swaps : s.swap = some (ref, expect, new, true)) :
    ∃ old head, expect = some old ∧ new = some head ∧ w.ancestor old head = true := by
  cases command with
  | init =>
    simp only [plan, Except.ok.injEq] at planned
    subst planned
    simp at swaps
  | commit target commit objects =>
    simp only [plan] at planned
    split at planned
    · simp at planned
    · simp only [Except.ok.injEq] at planned
      subst planned
      simp only [publish, Option.some.injEq, Prod.mk.injEq] at swaps
      obtain ⟨_, rfl, rfl, has⟩ := swaps
      obtain ⟨old, found⟩ := Option.isSome_iff_exists.mp has
      exact ⟨old, commit, found, rfl, built old found⟩
  | fork target source =>
    simp only [plan] at planned
    repeat' split at planned
    all_goals first
      | (simp at planned; done)
      | (simp only [Except.ok.injEq] at planned; subst planned; simp at swaps)
  | merge target theirs merged objects =>
    simp only [plan] at planned
    split at planned
    · simp at planned
    · split at planned
      · simp at planned
      · next ours found =>
        split at planned
        · simp at planned
        · split at planned
          · simp only [Except.ok.injEq] at planned
            subst planned
            simp at swaps
          · split at planned
            · next forward =>
              split at planned
              · simp at planned
              · simp only [Except.ok.injEq] at planned
                subst planned
                simp only [Option.some.injEq, Prod.mk.injEq] at swaps
                obtain ⟨_, rfl, rfl, _⟩ := swaps
                exact ⟨ours, theirs, rfl, rfl, forward⟩
            · simp only [Except.ok.injEq] at planned
              subst planned
              simp only [publish, Option.some.injEq, Prod.mk.injEq] at swaps
              obtain ⟨_, rfl, rfl, _⟩ := swaps
              exact ⟨ours, merged, rfl, rfl, built ours found⟩
  | fold source target merged objects =>
    simp only [plan] at planned
    split at planned
    · simp at planned
    · split at planned
      · next onto fork foundTarget _ =>
        simp only [Except.ok.injEq] at planned
        subst planned
        simp only [publish, Option.some.injEq, Prod.mk.injEq] at swaps
        obtain ⟨_, rfl, rfl, _⟩ := swaps
        exact ⟨onto, merged, rfl, rfl, built onto foundTarget⟩
      · simp at planned
  | tag name commit =>
    simp only [plan] at planned
    repeat' split at planned
    all_goals first
      | (simp at planned; done)
      | (simp only [Except.ok.injEq] at planned; subst planned; simp at swaps)
  | delete target =>
    simp only [plan] at planned
    repeat' split at planned
    all_goals first
      | (simp at planned; done)
      | (simp only [Except.ok.injEq] at planned; subst planned; simp at swaps)
  | fence target =>
    simp only [plan] at planned
    split at planned
    · simp at planned
    · split at planned
      · simp at planned
      · next head found =>
        simp only [Except.ok.injEq] at planned
        subst planned
        simp only [Option.some.injEq, Prod.mk.injEq] at swaps
        obtain ⟨_, rfl, rfl, _⟩ := swaps
        exact ⟨head, head, rfl, rfl, built head found⟩
  | retain target commit objects =>
    simp only [plan] at planned
    repeat' split at planned
    all_goals first
      | (simp at planned; done)
      | (simp only [Except.ok.injEq] at planned; subst planned; simp [publish] at swaps)
  | push target =>
    simp only [plan] at planned
    split at planned
    · simp at planned
    · next c _ => exact transfer_descends planned swaps
  | pull target =>
    simp only [plan] at planned
    split at planned
    · simp at planned
    · next c _ => exact transfer_descends planned swaps

/-- With the world's ancestry taken from a commit history, a claim of
descent is true of that history: the replaced head is the new head or one of
its ancestors, which is what `Refs.Write.descends` asserts and what the
gateway recomputes with `History.descends`. -/
theorem descends_truthful {τ : Type} {h : History.History τ} (sound : History.Sound h)
    {w : World Digest} {command : Command Digest} {s : Steps Digest} {ref : Name}
    {expect new : Option Digest} (ancestry : ∀ a b, w.ancestor a b = History.descends h a b)
    (built : command.Built w) (planned : plan w command = .ok s)
    (swaps : s.swap = some (ref, expect, new, true)) :
    ∃ old head, expect = some old ∧ new = some head ∧
      (old = head ∨ History.Ancestor h.store old head) := by
  obtain ⟨old, head, rfl, rfl, reaches⟩ := plan_descends built planned swaps
  exact ⟨old, head, rfl, rfl, (History.descends_iff sound).mp (ancestry old head ▸ reaches)⟩

/-- A retention commit replaces the cache's head without claiming descent:
it has no parents, so the old history is not reachable from it, and the ref
retains the old head for the collector's delay before its storage can be
reclaimed (`Cache.Retention.cut_reclaims`). -/
theorem retain_plan {ref : Name} {old new : α} {objects : List α} (branch : ref.space ≠ .tags)
    (found : w.refs ref = some old) :
    plan w (.retain ref new objects) =
      .ok (publish w [.readRef .home ref, .fetch .home [old], .prepare objects, .sign new] ref
        (some old) new objects false) := by
  simp [plan, branch, found]

/-! ## Fork in the collector protocol -/

section Fork

variable {ι ω : Type} [DecidableEq ι] [DecidableEq ω]

/-- An effect at the home store as an event of session `writer` of the
collector protocol: a ref read that found a commit, and a swap to a commit.
`has` answers and uploads are read by `Collect.publishEvents`. -/
def Effect.event (writer : ω) (heads : Name → Option α) :
    Effect α → Option (Collect.Event ι α Name ω)
  | .readRef .home ref => (heads ref).map (.read writer ref)
  | .swapRef .home ref expect (some new) descends =>
    some (.commit writer ref expect new descends)
  | _ => none

/-- The fork procedure is a run of two allowed steps of the collector
protocol: the read of the source ref, then the creation of the new ref with
no claim of descent. So `Collect.Inv.step` covers it, and a fork never
leaves a ref whose objects the collector may delete, whatever happens to the
source ref in between. -/
theorem fork_collect {new source : Name} {c : α} {tm : Collect.Timing} {g : Store.Graph α}
    {state : Collect.State ι α Name ω} {writer : ω} (branch : new.space ≠ .tags)
    (found : w.refs source = some c) (free : w.refs new = none)
    (held : ∃ x ∈ state.refs, x.name = source ∧ x.head = some c)
    (fresh : state.writers writer = none) (unused : ∀ x ∈ state.refs, x.name ≠ new) :
    ∃ effects, procedure w (.fork new source) = .ok effects ∧
      effects.filterMap (Effect.event (ι := ι) writer w.refs) =
        [.read writer source c, .commit writer new none c false] ∧
      Collect.Allowed tm g state (.read writer source c) ∧
      Collect.Allowed tm g (Collect.apply tm state (.read writer source c))
        (.commit writer new none c false) :=
  ⟨_, fork_effects branch found free, by simp [Effect.event, found, free], held,
    Collect.fork_allowed fresh unused⟩

/-- Applies a sequence of `has` confirmations for `writer`, matching the
`asked` list emitted by a procedure's `Effect.has`. -/
def applyHasList (tm : Collect.Timing) (writer : ω)
    (state : Collect.State ι α Name ω) (objects : List α) :
    Collect.State ι α Name ω :=
  objects.foldl (fun st o => Collect.apply tm st (.has writer o)) state

private theorem applyHasList_refs (tm : Collect.Timing) (writer : ω)
    (state : Collect.State ι α Name ω) (objects : List α) :
    (applyHasList tm writer state objects).refs = state.refs ∧
      (applyHasList tm writer state objects).now = state.now := by
  induction objects generalizing state with
  | nil => exact ⟨rfl, rfl⟩
  | cons o rest ih =>
    simpa [applyHasList, Collect.apply, Collect.State.notes] using
      ih (Collect.apply tm state (.has writer o))

private theorem applyHasList_known (tm : Collect.Timing) (writer : ω)
    (state : Collect.State ι α Name ω) (objects : List α) (hNonempty : objects ≠ []) :
    ∃ session, (applyHasList tm writer state objects).writers writer = some session ∧
      session.first = (match state.writers writer with | some prev => prev.first | none => state.now) ∧
      (∀ o ∈ objects, o ∈ session.known) := by
  induction objects generalizing state with
  | nil => exact absurd rfl hNonempty
  | cons o rest ih =>
    have hStep : (Collect.apply tm state (.has writer o)).writers writer =
        some (Collect.note state.now [o] [] (state.writers writer)) := by
      simp [Collect.apply, Collect.State.notes]
    cases rest with
    | nil =>
      refine ⟨Collect.note state.now [o] [] (state.writers writer), ?_, ?_, ?_⟩
      · simpa [applyHasList] using hStep
      · cases state.writers writer <;> rfl
      · intro x hx
        simp only [List.mem_singleton] at hx
        subst hx
        simp [Collect.note]
    | cons o2 rest2 =>
      obtain ⟨session, hW, hFirst, hTail⟩ := ih (Collect.apply tm state (.has writer o)) (by simp)
      have hKeep : ∀ (s' : Collect.State ι α Name ω) (xs : List α) (prev : Collect.Writer α),
          s'.writers writer = some prev →
          ∃ sess, (applyHasList tm writer s' xs).writers writer = some sess ∧
            ∀ x ∈ prev.known, x ∈ sess.known := by
        intro s' xs
        induction xs generalizing s' with
        | nil =>
          intro prev hPrev
          exact ⟨prev, hPrev, fun _ h => h⟩
        | cons y ys ihy =>
          intro prev hPrev
          have hNext : (Collect.apply tm s' (.has writer y)).writers writer =
              some (Collect.note s'.now [y] [] (some prev)) := by
            simp [Collect.apply, Collect.State.notes, hPrev]
          obtain ⟨sess, hSess, hSub⟩ := ihy (Collect.apply tm s' (.has writer y)) _ hNext
          refine ⟨sess, hSess, fun x hx => hSub x ?_⟩
          simp [Collect.note, hx]
      obtain ⟨sess', hW', hKnown'⟩ :=
        hKeep (Collect.apply tm state (.has writer o)) (o2 :: rest2) _ hStep
      have hEq : sess' = session := by
        rw [hW] at hW'
        exact (Option.some.inj hW').symm
      subst hEq
      refine ⟨sess', hW, ?_, ?_⟩
      · rw [hFirst, hStep]
        cases state.writers writer <;> rfl
      · intro x hx
        rcases List.mem_cons.mp hx with rfl | hInTail
        · exact hKnown' x (by simp [Collect.note])
        · exact hTail x hInTail

/-- A fast-forward merge asks `has` for the entire closure of `theirs`, so
every object reachable from `theirs` enters `session.known` and the resulting
`.commit` event is allowed by `Collect.Allowed` (preventing GC from deleting a
tombstoned data pack inside `theirs`'s closure). -/
theorem ff_merge_collect_allowed {ref : Name} {ours theirs merged : α} {objects : List α}
    {tm : Collect.Timing} {g : Store.Graph α} {state : Collect.State ι α Name ω} {writer : ω}
    (branch : ref.space ≠ .tags) (found : w.refs ref = some ours)
    (present : w.present theirs = true) (notBack : w.ancestor theirs ours = false)
    (forward : w.ancestor ours theirs = true)
    (closurePresent : (w.closure theirs).all w.present = true)
    (closureCovers : ∀ o, Store.Reachable g [theirs] o → o ∈ w.closure theirs)
    (reachesOld : Store.Reachable g [theirs] ours)
    (fresh : state.writers writer = none)
    (expects : Collect.Expects state.refs ref (some ours)) :
    ∃ s, plan w (.merge ref theirs merged objects) = .ok s ∧
      s.asked = w.closure theirs ∧
      Collect.Allowed tm g (applyHasList tm writer state s.asked)
        (.commit writer ref (some ours) theirs true) := by
  have hPlan : plan w (.merge ref theirs merged objects) =
      .ok { before := [.readRef .home ref, .fetch .home [ours, theirs]], site := .home,
            asked := w.closure theirs, origin := none, packs := [],
            swap := some (ref, some ours, some theirs, true) } := by
    simp [plan, branch, found, present, notBack, forward, closurePresent]
  refine ⟨_, hPlan, rfl, ?_⟩
  have hNonempty : w.closure theirs ≠ [] := by
    intro hEmpty
    have hIn : theirs ∈ w.closure theirs :=
      closureCovers theirs (Store.Reachable.root (List.mem_singleton.mpr rfl))
    simp [hEmpty] at hIn
  obtain ⟨session, hW, hFirst, hKnown⟩ := applyHasList_known tm writer state (w.closure theirs) hNonempty
  obtain ⟨hRefs, hNow⟩ := applyHasList_refs tm writer state (w.closure theirs)
  rw [fresh] at hFirst
  refine ⟨session, hW, ?_, ?_, ?_, ?_⟩
  · simp only [hNow, hFirst]; omega
  · rwa [hRefs]
  · intro _ old hOld
    cases hOld
    exact reachesOld
  · intro o hReach
    exact .inl (hKnown o (closureCovers o hReach))

/-- Creating a tag asks `has` for the entire closure of `commit`, so every
object reachable from `commit` enters `session.known` and the resulting
`.commit` event is allowed by `Collect.Allowed`. -/
theorem tag_collect_allowed {name : Name} {commit : α}
    {tm : Collect.Timing} {g : Store.Graph α} {state : Collect.State ι α Name ω} {writer : ω}
    (isTag : name.space = .tags) (free : w.refs name = none)
    (present : w.present commit = true)
    (closurePresent : (w.closure commit).all w.present = true)
    (closureCovers : ∀ o, Store.Reachable g [commit] o → o ∈ w.closure commit)
    (fresh : state.writers writer = none)
    (unused : ∀ x ∈ state.refs, x.name ≠ name) :
    ∃ s, plan w (.tag name commit) = .ok s ∧
      s.asked = w.closure commit ∧
      Collect.Allowed tm g (applyHasList tm writer state s.asked)
        (.commit writer name none commit false) := by
  have hPlan : plan w (.tag name commit) =
      .ok { before := [.readRef .home name], site := .home,
            asked := w.closure commit, origin := none, packs := [],
            swap := some (name, none, some commit, false) } := by
    simp [plan, isTag, free, present, closurePresent]
  refine ⟨_, hPlan, rfl, ?_⟩
  have hNonempty : w.closure commit ≠ [] := by
    intro hEmpty
    have hIn : commit ∈ w.closure commit :=
      closureCovers commit (Store.Reachable.root (List.mem_singleton.mpr rfl))
    simp [hEmpty] at hIn
  obtain ⟨session, hW, hFirst, hKnown⟩ := applyHasList_known tm writer state (w.closure commit) hNonempty
  obtain ⟨hRefs, hNow⟩ := applyHasList_refs tm writer state (w.closure commit)
  rw [fresh] at hFirst
  refine ⟨session, hW, ?_, ?_, ?_, ?_⟩
  · simp only [hNow, hFirst]; omega
  · rw [hRefs]
    exact ⟨fun x hx hName => absurd hName (unused x hx), fun h => absurd rfl h⟩
  · intro h; simp at h
  · intro o hReach
    exact .inl (hKnown o (closureCovers o hReach))

end Fork

/-! ## Keys -/

/-- The store keys a domain effect reads or writes, in the store its site
names. `domain` is the disclosure domain of the command, `packId` the
identifier of the pack with given members (`Format.Pack.close`), `packNonce`
the 16-byte per-upload nonce of that pack, and `seq` the `seq` of the record
the swap of a ref stored. Local work and store-level init steps touch no
domain key; a `has` is answered from indexes and a `fetch` reads packs by
range, and which packs those are is the store's affair, not the procedure's. -/
def Effect.keys (domain : Domains.Domain) (packId : List α → Digest)
    (packNonce : List α → Bytes) (seq : Name → Nat) :
    Effect α → List Format.Keys.Key
  | .readRef _ ref => [.ref domain ref]
  | .putPack _ members => [.pack domain (packId members) (packNonce members)]
  | .putIndex _ members => [.index domain (packId members) (packNonce members)]
  | .swapRef _ ref _ _ _ => [.ref domain ref]
  | .writeLog _ ref => [.log domain ref (seq ref)]
  | _ => []

omit [DecidableEq α] in
/-- Every key a procedure's domain effect names lies under the command's
domain. A domain effect never touches the store record, the collector's
lease, a tombstone, or a key of another domain. -/
theorem Effect.keys_domain (domain : Domains.Domain) (packId : List α → Digest)
    (packNonce : List α → Bytes) (seq : Name → Nat) (effect : Effect α) :
    ∀ key ∈ effect.keys domain packId packNonce seq, key.domain? = some domain := by
  cases effect <;> simp [Effect.keys, Format.Keys.Key.domain?]

omit [DecidableEq α] in
/-- An effect sends each key the kind of request its class permits: packs,
indexes, and log entries are created once and never changed; a ref is read
and swapped. -/
theorem Effect.keys_class (domain : Domains.Domain) (packId : List α → Digest)
    (packNonce : List α → Bytes) (seq : Name → Nat) (effect : Effect α) :
    ∀ key ∈ effect.keys domain packId packNonce seq,
      key.keyClass = some (if effect.isUpload || effect.isLog then .immutable else .swap) := by
  cases effect <;>
    simp [Effect.keys, Format.Keys.Key.keyClass, Effect.isUpload, Effect.isLog]

/-! ## Store-level init and restore -/

/-- The requests of `terrane restore`, after it has read `STORE` (entity tag
`tag`) and listed every main-store tombstone `(domain, packId, nonce)` and
WAL delta-pack tombstone `(domain, writer, packId, nonce)`:
`Format.Records.restore`. It swaps the store record to one with a fresh UUID,
deletes the collector's lease, and deletes every main-store and WAL tombstone,
in that order. -/
def restore (fresh : Format.Records.StoreRecord) (tag : Nat)
    (tombstones : List (Domains.Domain × Digest × Bytes))
    (walTombstones : List (Domains.Domain × Bytes × Digest × Bytes) := []) :
    List (Store.Request Format.Keys.Key Bytes) :=
  Format.Records.restore fresh tag tombstones walTombstones

/-- A restore on `Format.Keys.Key` addresses no key of any domain: no ref, log
entry, pack, or index. It works outside the domains (`STORE`, `gc/lease`,
`gc/trash/...`, `gc/trash-wal/...`), and no domain effect works there
(`Effect.keys_domain`). -/
theorem restore_keys (fresh : Format.Records.StoreRecord) (tag : Nat)
    (tombstones : List (Domains.Domain × Digest × Bytes))
    (walTombstones : List (Domains.Domain × Bytes × Digest × Bytes) := []) :
    ∀ request ∈ restore fresh tag tombstones walTombstones, request.key.domain? = none := by
  intro request mem
  simp only [restore, Format.Records.restore, Format.Records.tombstoneKeys,
    Format.Records.walTombstoneKeys, List.mem_cons, List.mem_map, List.mem_append] at mem
  rcases mem with rfl | ⟨key, rfl | ⟨entry, _, rfl⟩ | ⟨entry, _, rfl⟩, rfl⟩ <;> rfl

/-- Complete raw byte-keyed `terrane restore` sequence including per-domain
catalog compaction lease cleanup (`<domain>/leases/compact`). -/
def restoreWithCatalog (fresh : Format.Records.StoreRecord) (tag : Nat)
    (tombstones : List (Domains.Domain × Digest × Bytes))
    (walTombstones : List (Domains.Domain × Bytes × Digest × Bytes) := [])
    (compactLeaseDomains : List Domains.Domain := []) :
    List (Store.Request Bytes Bytes) :=
  Format.Records.restoreRaw fresh tag tombstones walTombstones compactLeaseDomains

/-- Every request in `restoreWithCatalog` targets either a non-domain store key
(`STORE`, `gc/lease`, `gc/trash/...`, `gc/trash-wal/...`) or a per-domain
catalog compaction lease (`<domain>/leases/compact`); it never touches any ref,
log entry, pack, index, WAL segment, or catalog manifest. -/
theorem restoreWithCatalog_keys (fresh : Format.Records.StoreRecord) (tag : Nat)
    (tombstones : List (Domains.Domain × Digest × Bytes))
    (walTombstones : List (Domains.Domain × Bytes × Digest × Bytes))
    (compactLeaseDomains : List Domains.Domain) :
    ∀ request ∈ restoreWithCatalog fresh tag tombstones walTombstones compactLeaseDomains,
      (∃ k : Format.Keys.Key, k.domain? = none ∧ request.key = Format.Keys.render k) ∨
      (∃ d ∈ compactLeaseDomains, request = .delete (Format.Keys.compactLeaseKey d)) := by
  intro request mem
  simp only [restoreWithCatalog, Format.Records.restoreRaw, List.mem_append, List.mem_map] at mem
  rcases mem with ⟨req, hReq, rfl⟩ | ⟨d, hd, rfl⟩
  · refine .inl ⟨req.key, restore_keys fresh tag tombstones walTombstones req hReq, ?_⟩
    cases req <;> rfl
  · exact .inr ⟨d, hd, rfl⟩

/-- Runs `terrane init` against a bucket: executes the conditional-write
startup probe on `PROBE/<probeNonce>` with two distinct byte payloads, and
only if the probe passes creates `STORE` with the encoded `fresh` store
record. -/
def initStore (bucket : Format.Records.Bucket) (probeNonce : Bytes)
    (fresh : Format.Records.StoreRecord) :
    Except Cli.Failure Format.Records.Bucket :=
  let (passed, afterProbe) :=
    Store.probe Store.Bucket.apply bucket (.probe probeNonce) [0x01] [0x02]
  if !passed then .error .unavailable
  else
    match afterProbe.apply (.create .store (Format.Records.encodeStore fresh)) with
    | (.created _, next) => .ok next
    | _ => .error .refused

/-- The non-domain keys touched by `initStore` (`PROBE/<nonce>` and `STORE`)
lie outside every disclosure domain. -/
theorem init_keys_outside_domains (probeNonce : Bytes) :
    (Format.Keys.Key.probe probeNonce).domain? = none ∧
      Format.Keys.Key.store.domain? = none :=
  ⟨rfl, rfl⟩

/-! ## The swap as a record write -/

/-- The compare-and-swap of a `swapRef` effect: expect the record read, and
store the next `seq`, the same epoch, and the retained commits `Refs`
prescribes. An administrator's epoch bump (`fenceWrite`) is the one write
that stores a higher epoch. `fence` is the epoch of the token's epoch caveat
for this ref, when it has one; `descends` is the effect's own claim; `now`
is the store's time, which the gateway supplies. -/
def write (delay : Nat) (name : Name) (read : Option Refs.Record) (target : Refs.Target)
    (fence : Option Nat) (descends : Bool) (now : Nat) : Refs.Write :=
  let draft : Refs.Write :=
    ⟨name, read, ⟨target, Refs.seqOf read + 1, Refs.epochOf read, []⟩, fence, descends, now⟩
  { draft with new := { draft.new with retired := Refs.retiredAfter delay read draft } }

/-- The compare-and-swap of a `fence` command: expect the record read, keep its
target, advance `seq` by one, bump `epoch` by one, and claim descent (the
target does not change, so no commit is retired). -/
def fenceWrite (delay : Nat) (name : Name) (read : Refs.Record) (now : Nat) : Refs.Write :=
  let draft : Refs.Write :=
    ⟨name, some read, ⟨read.target, read.seq + 1, read.epoch + 1, []⟩, none, true, now⟩
  { draft with new := { draft.new with retired := Refs.retiredAfter delay (some read) draft } }

/-- A fence write raises the ref's epoch by exactly one. -/
theorem fenceWrite_epoch (delay : Nat) (name : Name) (read : Refs.Record) (now : Nat) :
    (fenceWrite delay name read now).new.epoch = read.epoch + 1 :=
  rfl

/-- A fence write is accepted when the ref is a valid non-tag ref holding the
record read. -/
theorem fenceWrite_accepted {delay : Nat} {name : Name} {read : Refs.Record} {now : Nat}
    (valid : name.valid = true) (mutable : name.space ≠ .tags) :
    Refs.check delay (some read) (fenceWrite delay name read now) = .written := by
  refine Refs.check_written.mpr ⟨valid, fun _ h => by simp [fenceWrite] at h, rfl, ?_, ?_⟩
  · simp [fenceWrite, Refs.allowed, mutable]
  · simp [fenceWrite, Refs.retiredAfter]

/-- The swap is accepted when the ref still holds the record read, the name
is valid, the token is not fenced out, a ref is not created deleted, and an
existing ref is not a tag. -/
theorem write_accepted {delay : Nat} {name : Name} {read : Option Refs.Record}
    {target : Refs.Target} {fence : Option Nat} {descends : Bool} {now : Nat}
    (valid : name.valid = true) (current : ∀ n, fence = some n → n = Refs.epochOf read)
    (creates : read = none → target ≠ .deleted) (mutable : read ≠ none → name.space ≠ .tags) :
    Refs.check delay read (write delay name read target fence descends now) = .written := by
  refine Refs.check_written.mpr ⟨valid, current, rfl, ?_, ?_⟩
  · cases read with
    | none => simp [write, Refs.allowed, Refs.seqOf, creates rfl]
    | some record => simp [write, Refs.allowed, Refs.seqOf, Refs.epochOf, mutable (by simp)]
  · cases read with
    | none => rfl
    | some record => simp [write, Refs.retiredAfter]

/-- The swap is refused as a conflict when the ref no longer holds the
record read. The procedure then starts over. -/
theorem write_stale {delay : Nat} {name : Name} {read held : Option Refs.Record}
    {target : Refs.Target} {fence : Option Nat} {descends : Bool} {now : Nat}
    (valid : name.valid = true) (current : ∀ n, fence = some n → n = Refs.epochOf held)
    (moved : read ≠ held) :
    Refs.check delay held (write delay name read target fence descends now) = .conflict := by
  have unfenced : (fence.any fun n => n != Refs.epochOf held) = false := by
    cases fence with
    | none => rfl
    | some n => simp [current n rfl]
  simp [Refs.check, write, valid, unfenced, moved]

/-! ## The collector's cycle -/

section Cycle

variable {ι ρ ω : Type}

/-- One collector cycle as the steps of `Terrane.Collect`, every one naming
the lease epoch the collector holds: mark; tombstone each candidate; wait
`delay`; mark again; then delete each candidate the second mark dooms and
restore each of the others. `first` and `second` are what the two marks
found reachable. The collector checks its lease before every step and stops
the cycle when the epoch has moved; the next holder finds the tombstones in
the store and settles them. -/
def cycle (tm : Collect.Timing) (epoch : Nat) (first : List α) (candidates : List ι)
    (second : List α) (doomed : ι → Bool) : List (Collect.Event ι α ρ ω) :=
  [.mark epoch first] ++ candidates.map (.tombstone epoch) ++
    [.tick tm.delay, .mark epoch second] ++
    candidates.map fun pack => if doomed pack then .delete epoch pack else .restore epoch pack

omit [DecidableEq α] in
/-- The cycle deletes nothing before the wait and the second mark, and
every pack it deletes afterwards is one it tombstoned before the wait and
found doomed by the second mark. -/
theorem cycle_order (tm : Collect.Timing) (epoch : Nat) (first : List α) (candidates : List ι)
    (second : List α) (doomed : ι → Bool) :
    ∃ early late, cycle (ρ := ρ) (ω := ω) tm epoch first candidates second doomed =
        early ++ .tick tm.delay :: .mark epoch second :: late ∧
      (∀ e pack, .delete e pack ∉ early) ∧
      ∀ e pack, .delete e pack ∈ late →
        e = epoch ∧ doomed pack = true ∧ .tombstone epoch pack ∈ early := by
  refine ⟨[.mark epoch first] ++ candidates.map (.tombstone epoch),
    candidates.map fun pack => if doomed pack then .delete epoch pack else .restore epoch pack,
    by simp [cycle], ?_, ?_⟩
  · intro e pack mem
    simp at mem
  · intro e pack mem
    obtain ⟨candidate, inCandidates, same⟩ := List.mem_map.mp mem
    split at same
    · next isDoomed =>
      cases same
      exact ⟨rfl, isDoomed, by simp [inCandidates]⟩
    · cases same

omit [DecidableEq α] in
/-- The cycle leaves no pack of its own tombstoned: each candidate is
deleted or restored. -/
theorem cycle_settles (tm : Collect.Timing) (epoch : Nat) (first : List α) (candidates : List ι)
    (second : List α) (doomed : ι → Bool) :
    ∀ pack ∈ candidates,
      .delete epoch pack ∈ cycle (ρ := ρ) (ω := ω) tm epoch first candidates second doomed ∨
      .restore epoch pack ∈ cycle (ρ := ρ) (ω := ω) tm epoch first candidates second doomed := by
  intro pack mem
  cases isDoomed : doomed pack with
  | true =>
    refine .inl (List.mem_append_right _ (List.mem_map.mpr ⟨pack, mem, ?_⟩))
    simp [isDoomed]
  | false =>
    refine .inr (List.mem_append_right _ (List.mem_map.mpr ⟨pack, mem, ?_⟩))
    simp [isDoomed]

end Cycle

end Terrane.Procedure
