import Terrane.Refs
import Terrane.History
import Terrane.Collect.Catalog
import Terrane.Wal.Keys
import Terrane.Format.Keys
import Terrane.Format.Records
import Terrane.Cli

/-!
# What each mutating command does, in order

A command that changes a store is a fixed sequence of requests over the unified
WAL + L1 Prolly labeled-multimap stack. This module writes each sequence down
as data (`procedure`), so that request ordering and crash-safety are theorems
about that data.

Every WAL-publishing procedure has the same four phases (`Steps`):

1. **Before.** Local work and reads: chunk and encode files, resolve active
   `ns = "refs"` heads, fetch commits/trees a merge needs, build and sign the
   new commit.
2. **Ask.** One `has` batch for every object the new commit needs.
3. **Upload.** Missing objects are packed by `packPlan` (data pack + metadata
   pack) and uploaded into the writer's WAL inbox via `putDeltaPack` followed
   by `putDeltaIndex` (`<domain>/wal/<writer>/packs/<aa>/<id>-<nonce>.{pack,idx}`).
4. **Finish.** One immutable create-if-absent `appendWal` (`If-None-Match: *`)
   writing `<domain>/wal/<writer>/<seq>.wal` carrying the signed `RefOp`
   (or provenance/promotion operation).

Because every delta pack and its index are written strictly before `appendWal`,
crashing at any point before `appendWal` leaves only invisible orphan delta
packs (reclaimed by `Collect.Catalog`), and once `appendWal` lands, every
referenced delta pack and index is already durable (`walPublish_crash_safe`).

## Direct vs gateway transport

Direct clients (`Transport.direct`: `file://`, `s3://`, `gs://`) send every
effect in the procedure, including `.putDeltaIndex`. Gateway clients
(`Transport.gateway`: `https://`) strip `.putDeltaIndex` via `forTransport`,
because `terraned` derives `.idx` server-side on `PUT /v1/<domain>/packs/<id>`
and `PUT /v1/<domain>/wal/<writer>/packs/<id>`.

Theorems:

* `procedure_after_append`, `procedure_append_once`: a procedure appends at
  most one WAL segment, and nothing follows `appendWal`.
* `procedure_no_upload_after_append`: nothing is uploaded after `appendWal`.
* `walPublish_crash_safe`: for every prefix of a procedure's effects, either
  no WAL segment was appended yet or every delta pack and index was already
  uploaded before `appendWal`.
* `procedure_reads_before_has`: no ref is read after the first `has`.
* `procedure_uploads_asked`: every uploaded object was in the `has` batch.
* `fork_effects`, `init_effects`: exact effect lists for `fork` and `init`.
* `forTransport_preserves_order`, `forTransport_append_once`,
  `forTransport_gateway_no_index`, `forTransport_uploaded`,
  `forTransport_no_upload_after_append`.
* `push_transfers`, `pull_transfers`, `merge_no_upload`, `publish_commit_only`,
  `fold_plan`, `plan_descends`, `descends_truthful`.
* `Effect.walKeys_domain`, `Effect.walKeys_immutable`: every WAL publish key
  belongs to the command's domain and is strictly `.immutable`.
* `restore_keys`, `restoreWithCatalog_keys`, `init_keys_outside_domains`.
* `cycle_order`, `cycle_settles`: unified `Collect.Catalog` GC cycle ordering
  and settlement.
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

/-- One step of a WAL-native mutating procedure. -/
inductive Effect (α : Type) where
  /-- Run the conditional-write startup probe (`Store.probe`) on a fresh
  per-invocation `PROBE/<nonce>` key. -/
  | probe (site : Site)
  /-- Create the store descriptor (`STORE`) with a fresh 16-byte UUID if absent. -/
  | createStore (site : Site)
  /-- Local work, no request: chunk the files, encode manifests and nodes. -/
  | prepare (objects : List α)
  /-- Resolve a ref's active binding from the `ns = "refs"` catalog. -/
  | readRef (site : Site) (ref : Name)
  /-- Read objects and verify each against its identifier. -/
  | fetch (site : Site) (objects : List α)
  /-- Build the commit object and sign it with the token's holder key. -/
  | sign (commit : α)
  /-- Ask whether the store resolves each of these objects, in one batch. -/
  | has (site : Site) (objects : List α)
  /-- Upload a writer-scoped delta pack holding these objects. -/
  | putDeltaPack (site : Site) (members : List α)
  /-- Upload the index of the writer-scoped delta pack holding these objects. -/
  | putDeltaIndex (site : Site) (members : List α)
  /-- Append one immutable WAL segment (`If-None-Match: *`) committing the
  `RefOp` transition for `ref` (`none` as `new` appends a delete op). -/
  | appendWal (site : Site) (ref : Name) (expect : Option α) (new : Option α) (descends : Bool)
  deriving DecidableEq, Repr

variable {α : Type}

/-- Whether an effect is a WAL segment append. -/
def Effect.isAppend : Effect α → Bool
  | .appendWal _ _ _ _ _ => true
  | _ => false

/-- Whether an effect uploads a delta pack or delta index. -/
def Effect.isUpload : Effect α → Bool
  | .putDeltaPack _ _ | .putDeltaIndex _ _ => true
  | _ => false

/-- Whether an effect is a `has` batch. -/
def Effect.isHas : Effect α → Bool
  | .has _ _ => true
  | _ => false

/-- Whether an effect reads a ref from the catalog. -/
def Effect.isReadRef : Effect α → Bool
  | .readRef _ _ => true
  | _ => false

/-- The objects an effect uploads: a delta pack's members. -/
def Effect.members : Effect α → List α
  | .putDeltaPack _ members => members
  | _ => []

/-- The objects an effect asks about. -/
def Effect.asked : Effect α → List α
  | .has _ objects => objects
  | _ => []

/-- Every object a sequence of effects uploads, in order. -/
def uploaded (effects : List (Effect α)) : List α :=
  effects.flatMap Effect.members

/-- Splits missing objects into a data pack (chunks) and a metadata pack
(manifests, nodes, commits), omitting any pack that would be empty. -/
def packPlan {β : Type} (isData : β → Bool) (present : β → Bool) (objects : List β) :
    List (List β) :=
  let missing := objects.filter fun o => !present o
  [missing.filter isData, missing.filter fun o => !isData o].filter fun members =>
    !members.isEmpty

/-- Every object the store lacks appears in one of the packs `packPlan` builds. -/
theorem packPlan_covers {β : Type} (isData : β → Bool) {present : β → Bool} {objects : List β}
    {o : β} (ho : o ∈ objects) (missing : present o = false) :
    ∃ members ∈ packPlan isData present objects, o ∈ members := by
  let members := (objects.filter fun x => !present x).filter fun x => isData x == isData o
  have inside : o ∈ members :=
    List.mem_filter.mpr ⟨List.mem_filter.mpr ⟨ho, by simp [missing]⟩, by simp⟩
  refine ⟨members, ?_, inside⟩
  have nonempty : (!members.isEmpty) = true := by
    cases h : members with
    | nil => rw [h] at inside; cases inside
    | cons _ _ => rfl
  refine List.mem_filter.mpr ⟨?_, nonempty⟩
  cases data : isData o with
  | true =>
    refine List.mem_cons.mpr (.inl ?_)
    show List.filter _ _ = List.filter _ _
    exact List.filter_congr fun x _ => by simp [data]
  | false =>
    refine List.mem_cons_of_mem _ (List.mem_singleton.mpr ?_)
    show List.filter _ _ = List.filter _ _
    exact List.filter_congr fun x _ => by simp [data]

/-! ## The four phases -/

/-- A step of the first phase. -/
inductive Prep (α : Type) where
  | probe (site : Site)
  | createStore (site : Site)
  | prepare (objects : List α)
  | readRef (site : Site) (ref : Name)
  | fetch (site : Site) (objects : List α)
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

/-- A WAL-publishing procedure, by phase. -/
structure Steps (α : Type) where
  /-- Phase 1: local work and catalog reads. -/
  before : List (Prep α)
  /-- The store the remaining phases write. -/
  site : Site
  /-- Phase 2: the objects of the one `has` batch; empty for no batch. -/
  asked : List α
  /-- For a push or pull, the store the uploaded objects are fetched from. -/
  origin : Option Site
  /-- Phase 3: the delta packs to upload. -/
  packs : List (List α)
  /-- Phase 4: the `appendWal` commit publishing the `RefOp` transition. -/
  walOp : Option (Name × Option α × Option α × Bool)

/-- Phase 2 as effects. -/
def Steps.ask (s : Steps α) : List (Effect α) :=
  if s.asked.isEmpty then [] else [.has s.site s.asked]

/-- The fetch of a push or pull: the objects it is about to upload. -/
def Steps.copy (s : Steps α) : List (Effect α) :=
  match s.origin with
  | some origin => if s.packs.isEmpty then [] else [.fetch origin s.packs.flatten]
  | none => []

/-- Phase 3 as effects: each delta pack, then its index. -/
def uploads (site : Site) (packs : List (List α)) : List (Effect α) :=
  packs.flatMap fun members => [.putDeltaPack site members, .putDeltaIndex site members]

/-- Phase 4 as effects: one create-if-absent `appendWal` (`If-None-Match: *`). -/
def Steps.finish (s : Steps α) : List (Effect α) :=
  match s.walOp with
  | some (ref, expect, new, descends) =>
    [.appendWal s.site ref expect new descends]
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

/-- Everything before the finish: no `appendWal`, and membership by phase. -/
theorem Steps.mem_front {s : Steps α} {e : Effect α}
    (mem : e ∈ s.before.map Prep.effect ++ (s.ask ++ s.copy ++ uploads s.site s.packs)) :
    e.isAppend = false ∧
      (e.isUpload = true → ∃ members ∈ s.packs,
        e = .putDeltaPack s.site members ∨ e = .putDeltaIndex s.site members) := by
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

/-- From the first `appendWal` on, a procedure's effects are its finish. -/
theorem Steps.after_append (s : Steps α) :
    s.effects.dropWhile (fun e => !e.isAppend) = s.finish := by
  rw [s.effects_split, dropWhile_skip fun e mem => by simp [(Steps.mem_front mem).1]]
  unfold Steps.finish
  split <;> simp [Effect.isAppend]

/-- A procedure appends at most one WAL segment. -/
theorem Steps.append_once (s : Steps α) : (s.effects.filter (·.isAppend)).length ≤ 1 := by
  have quiet : (s.before.map Prep.effect ++ (s.ask ++ s.copy ++ uploads s.site s.packs)).filter
      (·.isAppend) = [] :=
    List.filter_eq_nil_iff.mpr fun e mem => by simp [(Steps.mem_front mem).1]
  rw [s.effects_split, List.filter_append, quiet]
  unfold Steps.finish
  split <;> simp [Effect.isAppend]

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
    · simp only [List.mem_singleton] at inFinish
      subst inFinish; rfl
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

/-- **WAL Publish Crash Safety (`walPublish_crash_safe`):**
For any crash prefix `p` of a procedure `s.effects` (`p <+: s.effects`):
1. Either `p` contains NO `appendWal` effect (so no WAL segment became visible
   and any uploaded delta packs are unreachable orphans safely collected by
   `Collect.Catalog`), OR
2. `p` equals the entire `s.effects` list, so EVERY delta pack and delta index
   in `uploads s.site s.packs` was already durably uploaded strictly before
   `appendWal`! -/
theorem walPublish_crash_safe (s : Steps α) {p : List (Effect α)} (hPref : p <+: s.effects) :
    (∀ e ∈ p, e.isAppend = false) ∨
      (p = s.effects ∧ ∀ e ∈ uploads s.site s.packs, e ∈ p) := by
  obtain ⟨tail, hSplit⟩ := hPref
  rw [s.effects_split] at hSplit
  unfold Steps.finish at hSplit
  cases hOp : s.walOp with
  | none =>
    simp only [hOp, List.append_nil] at hSplit
    left
    intro e he
    have hIn : e ∈ s.before.map Prep.effect ++ (s.ask ++ s.copy ++ uploads s.site s.packs) := by
      rw [← hSplit]; exact List.mem_append_left tail he
    exact (Steps.mem_front hIn).1
  | some quad =>
    rcases quad with ⟨ref, expect, new, descends⟩
    simp only [hOp] at hSplit
    cases tail with
    | nil =>
      right
      have hEq : p = s.effects := by
        rw [s.effects_split, Steps.finish, hOp]
        simpa using hSplit
      refine ⟨hEq, fun e he => ?_⟩
      rw [hEq, s.effects_split]
      exact List.mem_append_left _ (List.mem_append_right _ (List.mem_append_right _ he))
    | cons t ts =>
      left
      intro e he
      let front := s.before.map Prep.effect ++ (s.ask ++ s.copy ++ uploads s.site s.packs)
      have hSplit' : p ++ t :: ts = front ++ [Effect.appendWal s.site ref expect new descends] := hSplit
      have hLen : p.length ≤ front.length := by
        have hEqLen := congrArg List.length hSplit'
        rw [List.length_append, List.length_cons, List.length_append, List.length_singleton] at hEqLen
        omega
      have hTake := congrArg (List.take p.length) hSplit'
      rw [List.take_left, List.take_append_of_le_length hLen] at hTake
      have hIn : e ∈ front := List.mem_of_mem_take (hTake ▸ he)
      exact (Steps.mem_front hIn).1

/-! ## Commands -/

/-- What a procedure is computed from: the resolved refs, the stores' `has`
answers, and the object graph as the client knows it. -/
structure World (α : Type) where
  refs : Name → Option α
  present : α → Bool
  remoteRefs : Name → Option α
  remotePresent : α → Bool
  closure : α → List α
  isData : α → Bool
  ancestor : α → α → Bool

/-- The world over an object graph. -/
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
  /-- `commit DIR`: import a directory, upload delta packs, append WAL `RefOp`. -/
  | commit (ref : Name) (new : α) (objects : List α)
  /-- `fork NEW --from REF`. -/
  | fork (new source : Name)
  /-- `merge REV`: merge commit `theirs` into `ref`. -/
  | merge (ref : Name) (theirs : α) (merged : α) (objects : List α)
  /-- `fold REF --into REF`: merge a fork into target. -/
  | fold (source target : Name) (merged : α) (objects : List α)
  /-- `tag NAME REV`: create an immutable tag ref via WAL `RefOp`. -/
  | tag (name : Name) (commit : α)
  /-- `delete REF`: append a WAL delete `RefOp` for a branch or job ref. -/
  | delete (ref : Name)
  /-- `push REMOTE REF`. -/
  | push (ref : Name)
  /-- `pull REMOTE REF`. -/
  | pull (ref : Name)

/-- Why a procedure is not started. -/
inductive Refusal where
  | wrongSpace
  | notFound
  | exists
  | tagFixed
  | diverged
  deriving DecidableEq, Repr

/-- The exit status class of a refusal. -/
def Refusal.failure : Refusal → Cli.Failure
  | .wrongSpace => .usage
  | .notFound => .notFound
  | .exists => .refused
  | .tagFixed => .refused
  | .diverged => .conflict

/-- The steps that publish a new commit on a ref via WAL: ask `has`, upload
missing delta packs, append immutable WAL segment. -/
def publish (w : World α) (before : List (Prep α)) (ref : Name) (expect : Option α) (new : α)
    (objects : List α) (descends : Bool) : Steps α :=
  { before, site := .home, asked := objects, origin := none,
    packs := packPlan w.isData w.present objects,
    walOp := some (ref, expect, some new, descends) }

/-- The steps that copy commit `c` and ref `ref` from `origin` to `site`. -/
def transfer (w : World α) (origin site : Site) (present : α → Bool) (ref : Name)
    (head : Option α) (c : α) : Except Refusal (Steps α) :=
  if head = some c then
    .ok { before := [.readRef origin ref, .readRef site ref], site, asked := [], origin := none,
          packs := [], walOp := none }
  else if ref.space = .tags && head.isSome then .error .tagFixed
  else if head.any fun old => !w.ancestor old c then .error .diverged
  else
    .ok { before := [.readRef origin ref, .readRef site ref], site, asked := w.closure c,
          origin := some origin, packs := packPlan w.isData present (w.closure c),
          walOp := some (ref, head, some c, head.isSome) }

/-- The steps of a command, or why it is not started. -/
def plan (w : World α) : Command α → Except Refusal (Steps α)
  | .init =>
    .ok { before := [.probe .home, .createStore .home], site := .home, asked := [], origin := none,
          packs := [], walOp := none }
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
                origin := none, packs := [], walOp := some (new, none, some c, false) }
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
                walOp := none }
        else if w.ancestor ours theirs then
          if !(w.closure theirs).all w.present then .error .notFound
          else
            .ok { before := reads, site := .home, asked := w.closure theirs, origin := none,
                  packs := [], walOp := some (ref, some ours, some theirs, true) }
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
            origin := none, packs := [], walOp := some (name, none, some commit, false) }
  | .delete ref =>
    if ref.space = .tags then .error .tagFixed
    else
      match w.refs ref with
      | none => .error .notFound
      | some c =>
        .ok { before := [.readRef .home ref], site := .home, asked := [], origin := none,
              packs := [], walOp := some (ref, some c, none, false) }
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

/-- Every procedure that mutates a ref ends with one `appendWal` and nothing else. -/
theorem procedure_after_append (h : procedure w command = .ok effects) :
    effects.dropWhile (fun e => !e.isAppend) = [] ∨
      ∃ site ref expect new descends, effects.dropWhile (fun e => !e.isAppend) =
        [.appendWal site ref expect new descends] := by
  obtain ⟨s, _, rfl⟩ := procedure_steps h
  rw [s.after_append]
  unfold Steps.finish
  split
  · next ref expect new descends _ => exact .inr ⟨s.site, ref, expect, new, descends, rfl⟩
  · exact .inl rfl

/-- A procedure appends at most one WAL segment. -/
theorem procedure_append_once (h : procedure w command = .ok effects) :
    (effects.filter (·.isAppend)).length ≤ 1 := by
  obtain ⟨s, _, rfl⟩ := procedure_steps h
  exact s.append_once

/-- Nothing is uploaded after `appendWal`. -/
theorem procedure_no_upload_after_append (h : procedure w command = .ok effects) :
    ∀ e ∈ effects.dropWhile (fun e => !e.isAppend), e.isUpload = false := by
  rcases procedure_after_append h with none | ⟨site, ref, expect, new, descends, tail⟩
  · simp [none]
  · rw [tail]
    intro e mem
    simp only [List.mem_singleton] at mem
    subst mem; rfl

/-- No ref is read after the first `has`. -/
theorem procedure_reads_before_has (h : procedure w command = .ok effects) :
    ∀ e ∈ effects.dropWhile (fun e => !e.isHas), e.isReadRef = false := by
  obtain ⟨s, _, rfl⟩ := procedure_steps h
  exact s.reads_before_has

omit [DecidableEq α] in
/-- An object is in the packs `packPlan` makes iff it is in `objects` and missing. -/
theorem mem_plan {isData present : α → Bool} {objects : List α} {o : α} :
    o ∈ (packPlan isData present objects).flatten ↔ o ∈ objects ∧ present o = false := by
  simp only [packPlan, List.mem_flatten, List.mem_filter, List.mem_cons, List.not_mem_nil,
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

/-- Every object a procedure uploads was in its `has` batch. -/
theorem procedure_uploads_asked (h : procedure w command = .ok effects) :
    ∀ o ∈ uploaded effects, o ∈ effects.flatMap Effect.asked := by
  obtain ⟨s, planned, rfl⟩ := procedure_steps h
  have covered : ∀ o ∈ s.packs.flatten, o ∈ s.asked := by
    cases command with
    | init =>
      simp only [plan, Except.ok.injEq] at planned; subst planned; simp
    | commit ref new objects =>
      simp only [plan] at planned
      split at planned
      · simp at planned
      · simp only [Except.ok.injEq] at planned; subst planned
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

/-! ## Fork and init -/

/-- Fork reads source and target refs and appends one WAL `RefOp` without uploading packs. -/
theorem fork_effects {new source : Name} {c : α} (branch : new.space ≠ .tags)
    (found : w.refs source = some c) (free : w.refs new = none) :
    procedure w (.fork new source) =
      .ok [.readRef .home source, .readRef .home new,
           .appendWal .home new none (some c) false] := by
  simp [procedure, plan, branch, found, free, Except.map, Steps.effects, Steps.rest, Steps.ask,
    Steps.copy, Steps.finish, uploads, Prep.effect]

/-- Init runs the conditional-write startup probe and creates `STORE`. -/
theorem init_effects :
    procedure w .init = .ok [.probe .home, .createStore .home] := by
  simp [procedure, plan, Except.map, Steps.effects, Steps.rest, Steps.ask, Steps.copy,
    Steps.finish, uploads, Prep.effect]

/-! ## Direct vs gateway transport -/

/-- How a client communicates with the store. -/
inductive Transport where
  | direct
  | gateway
  deriving DecidableEq, Repr

/-- Whether an effect is sent by a client over the gateway transport (`terraned`
derives `.idx` server-side on pack upload). -/
def gatewayEffect : Effect α → Bool
  | .putDeltaIndex _ _ => false
  | _ => true

/-- Adapts a procedure's effect list to a transport. -/
def forTransport (transport : Transport) (effects : List (Effect α)) : List (Effect α) :=
  match transport with
  | .direct => effects
  | .gateway => effects.filter gatewayEffect

omit [DecidableEq α] in
theorem forTransport_preserves_order (transport : Transport) (effects : List (Effect α)) :
    (forTransport transport effects).Sublist effects := by
  cases transport with
  | direct => exact List.Sublist.refl _
  | gateway => exact List.filter_sublist

theorem forTransport_append_once (transport : Transport) (h : procedure w command = .ok effects) :
    ((forTransport transport effects).filter (·.isAppend)).length ≤ 1 := by
  have sub := (forTransport_preserves_order transport effects).filter (·.isAppend)
  exact Nat.le_trans sub.length_le (procedure_append_once h)

omit [DecidableEq α] in
theorem forTransport_gateway_no_index (effects : List (Effect α)) :
    ∀ e ∈ forTransport .gateway effects, ∀ site members, e ≠ .putDeltaIndex site members := by
  intro e mem
  have keep := (List.mem_filter.mp mem).2
  cases e <;> simp [gatewayEffect] at keep ⊢

omit [DecidableEq α] in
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

theorem forTransport_no_upload_after_append (transport : Transport)
    (h : procedure w command = .ok effects) :
    ∀ e ∈ (forTransport transport effects).dropWhile (fun e => !e.isAppend),
      e.isUpload = false := by
  cases transport with
  | direct => exact procedure_no_upload_after_append h
  | gateway =>
    obtain ⟨s, _, rfl⟩ := procedure_steps h
    have front : ∀ e ∈ (s.before.map Prep.effect ++ (s.ask ++ s.copy ++ uploads s.site s.packs)).filter
        gatewayEffect, (!e.isAppend) = true := by
      intro e mem
      simp [(Steps.mem_front (List.mem_filter.mp mem).1).1]
    rw [forTransport, s.effects_split, List.filter_append, dropWhile_skip front]
    unfold Steps.finish
    split
    · intro e mem
      simp only [List.filter_cons, List.filter_nil, gatewayEffect, ↓reduceIte, Bool.false_eq_true,
        List.dropWhile_cons, Effect.isAppend, Bool.not_true, List.mem_singleton] at mem
      subst mem; rfl
    · simp

/-! ## Push, pull, merge, and fold -/

theorem transfer_uploads {origin site : Site} {present : α → Bool} {ref : Name}
    {head : Option α} {c : α} {s : Steps α} (moves : head ≠ some c)
    (h : transfer w origin site present ref head c = .ok s) :
    s.site = site ∧ s.walOp = some (ref, head, some c, head.isSome) ∧
      s.packs = packPlan w.isData present (w.closure c) := by
  unfold transfer at h
  simp only [moves, ↓reduceIte] at h
  repeat' split at h
  all_goals first
    | (simp at h; done)
    | (simp only [Except.ok.injEq] at h; subst h; exact ⟨rfl, rfl, rfl⟩)

theorem transfer_descends {origin site : Site} {present : α → Bool} {ref name : Name}
    {head expect new : Option α} {c : α} {s : Steps α}
    (h : transfer w origin site present ref head c = .ok s)
    (appends : s.walOp = some (name, expect, new, true)) :
    ∃ old tip, expect = some old ∧ new = some tip ∧ w.ancestor old tip = true := by
  unfold transfer at h
  split at h
  · simp only [Except.ok.injEq] at h; subst h; simp at appends
  · split at h
    · simp at h
    · split at h
      · simp at h
      · next forward =>
        simp only [Except.ok.injEq] at h; subst h
        simp only [Option.some.injEq, Prod.mk.injEq] at appends
        obtain ⟨_, rfl, rfl, has⟩ := appends
        obtain ⟨old, rfl⟩ := Option.isSome_iff_exists.mp has
        exact ⟨old, c, rfl, rfl, by simpa using forward⟩

theorem push_transfers {ref : Name} {c : α} (found : w.refs ref = some c)
    (moves : w.remoteRefs ref ≠ some c) (h : procedure w (.push ref) = .ok effects) :
    ∀ o, o ∈ uploaded effects ↔ o ∈ w.closure c ∧ w.remotePresent o = false := by
  obtain ⟨s, planned, rfl⟩ := procedure_steps h
  simp only [plan, found] at planned
  intro o
  rw [s.uploaded_eq, (transfer_uploads moves planned).2.2]
  exact mem_plan

theorem pull_transfers {ref : Name} {c : α} (found : w.remoteRefs ref = some c)
    (moves : w.refs ref ≠ some c) (h : procedure w (.pull ref) = .ok effects) :
    ∀ o, o ∈ uploaded effects ↔ o ∈ w.closure c ∧ w.present o = false := by
  obtain ⟨s, planned, rfl⟩ := procedure_steps h
  simp only [plan, found] at planned
  intro o
  rw [s.uploaded_eq, (transfer_uploads moves planned).2.2]
  exact mem_plan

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

theorem fold_plan {source target : Name} {onto fork merged : α} {objects : List α}
    (branch : target.space ≠ .tags) (foundTarget : w.refs target = some onto)
    (foundSource : w.refs source = some fork) :
    plan w (.fold source target merged objects) =
      .ok (publish w
        [.readRef .home target, .readRef .home source, .fetch .home [onto, fork],
         .prepare objects, .sign merged] target (some onto) merged objects true) := by
  simp [plan, branch, foundTarget, foundSource]

/-! ## The descent claim -/

def Command.Built (w : World α) : Command α → Prop
  | .commit ref new _ => ∀ old, w.refs ref = some old → w.ancestor old new = true
  | .merge ref _ merged _ => ∀ old, w.refs ref = some old → w.ancestor old merged = true
  | .fold _ target merged _ => ∀ old, w.refs target = some old → w.ancestor old merged = true
  | _ => True

theorem plan_descends {s : Steps α} {ref : Name} {expect new : Option α}
    (built : command.Built w) (planned : plan w command = .ok s)
    (appends : s.walOp = some (ref, expect, new, true)) :
    ∃ old head, expect = some old ∧ new = some head ∧ w.ancestor old head = true := by
  cases command with
  | init =>
    simp only [plan, Except.ok.injEq] at planned; subst planned; simp at appends
  | commit target commit objects =>
    simp only [plan] at planned
    split at planned
    · simp at planned
    · simp only [Except.ok.injEq] at planned; subst planned
      simp only [publish, Option.some.injEq, Prod.mk.injEq] at appends
      obtain ⟨_, rfl, rfl, has⟩ := appends
      obtain ⟨old, found⟩ := Option.isSome_iff_exists.mp has
      exact ⟨old, commit, found, rfl, built old found⟩
  | fork target source =>
    simp only [plan] at planned
    repeat' split at planned
    all_goals first
      | (simp at planned; done)
      | (simp only [Except.ok.injEq] at planned; subst planned; simp at appends)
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
          · simp only [Except.ok.injEq] at planned; subst planned; simp at appends
          · split at planned
            · next forward =>
              split at planned
              · simp at planned
              · simp only [Except.ok.injEq] at planned; subst planned
                simp only [Option.some.injEq, Prod.mk.injEq] at appends
                obtain ⟨_, rfl, rfl, _⟩ := appends
                exact ⟨ours, theirs, rfl, rfl, forward⟩
            · simp only [Except.ok.injEq] at planned; subst planned
              simp only [publish, Option.some.injEq, Prod.mk.injEq] at appends
              obtain ⟨_, rfl, rfl, _⟩ := appends
              exact ⟨ours, merged, rfl, rfl, built ours found⟩
  | fold source target merged objects =>
    simp only [plan] at planned
    split at planned
    · simp at planned
    · split at planned
      · next onto fork foundTarget _ =>
        simp only [Except.ok.injEq] at planned; subst planned
        simp only [publish, Option.some.injEq, Prod.mk.injEq] at appends
        obtain ⟨_, rfl, rfl, _⟩ := appends
        exact ⟨onto, merged, rfl, rfl, built onto foundTarget⟩
      · simp at planned
  | tag name commit =>
    simp only [plan] at planned
    repeat' split at planned
    all_goals first
      | (simp at planned; done)
      | (simp only [Except.ok.injEq] at planned; subst planned; simp at appends)
  | delete target =>
    simp only [plan] at planned
    repeat' split at planned
    all_goals first
      | (simp at planned; done)
      | (simp only [Except.ok.injEq] at planned; subst planned; simp at appends)
  | push target =>
    simp only [plan] at planned
    split at planned
    · simp at planned
    · next c _ => exact transfer_descends planned appends
  | pull target =>
    simp only [plan] at planned
    split at planned
    · simp at planned
    · next c _ => exact transfer_descends planned appends

theorem descends_truthful {τ : Type} {h : History.History τ} (sound : History.Sound h)
    {w : World Digest} {command : Command Digest} {s : Steps Digest} {ref : Name}
    {expect new : Option Digest} (ancestry : ∀ a b, w.ancestor a b = History.descends h a b)
    (built : command.Built w) (planned : plan w command = .ok s)
    (appends : s.walOp = some (ref, expect, new, true)) :
    ∃ old head, expect = some old ∧ new = some head ∧
      (old = head ∨ History.Ancestor h.store old head) := by
  obtain ⟨old, head, rfl, rfl, reaches⟩ := plan_descends built planned appends
  exact ⟨old, head, rfl, rfl, (History.descends_iff sound).mp (ancestry old head ▸ reaches)⟩

/-! ## WAL Keys -/

/-- The immutable WAL keys written by a domain effect in `domain` for `writer`. -/
def Effect.walKeys (domain : Domains.Domain) (writer : Bytes) (packId : List α → Digest)
    (packNonce : List α → Bytes) (seq : Name → Nat) :
    Effect α → List Wal.WalKey
  | .putDeltaPack _ members => [.deltaPack domain writer (packId members) (packNonce members)]
  | .putDeltaIndex _ members => [.deltaIndex domain writer (packId members) (packNonce members)]
  | .appendWal _ ref _ _ _ => [.segment domain writer (seq ref)]
  | _ => []

omit [DecidableEq α] in
/-- Every WAL key written by a procedure's effect belongs to the command's domain. -/
theorem Effect.walKeys_domain (domain : Domains.Domain) (writer : Bytes)
    (packId : List α → Digest) (packNonce : List α → Bytes) (seq : Name → Nat)
    (effect : Effect α) :
    ∀ key ∈ effect.walKeys domain writer packId packNonce seq, key.domain = domain := by
  cases effect <;> simp [Effect.walKeys, Wal.WalKey.domain]

omit [DecidableEq α] in
/-- Every WAL key written by a procedure's effect is strictly `.immutable`
(create-if-absent `If-None-Match: *`). -/
theorem Effect.walKeys_immutable (domain : Domains.Domain) (writer : Bytes)
    (packId : List α → Digest) (packNonce : List α → Bytes) (seq : Name → Nat)
    (effect : Effect α) :
    ∀ key ∈ effect.walKeys domain writer packId packNonce seq,
      key.keyClass = some .immutable := by
  cases effect <;> simp [Effect.walKeys, Wal.WalKey.keyClass]

/-! ## Store-level init and restore -/

/-- The requests of `terrane restore` on `Format.Keys.Key`. -/
def restore (fresh : Format.Records.StoreRecord) (tag : Nat)
    (tombstones : List (Domains.Domain × Digest × Bytes))
    (walTombstones : List (Domains.Domain × Bytes × Digest × Bytes) := []) :
    List (Store.Request Format.Keys.Key Bytes) :=
  Format.Records.restore fresh tag tombstones walTombstones

/-- A restore on `Format.Keys.Key` addresses no key of any domain. -/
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

/-- Runs `terrane init` against a bucket: executes `Store.probe` on
`PROBE/<probeNonce>` and creates `STORE` only if the probe passes. -/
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

theorem init_keys_outside_domains (probeNonce : Bytes) :
    (Format.Keys.Key.probe probeNonce).domain? = none ∧
      Format.Keys.Key.store.domain? = none :=
  ⟨rfl, rfl⟩

/-! ## Unified Compaction & Collector Cycle -/

section Cycle

variable {ι : Type}

/-- One unified collector cycle (`Terrane.Collect.Catalog`): mark, tombstone
candidate packs, wait `tm.grace`, mark again, then settle packs (delete doomed
packs, restore live packs) and reclaim drained WAL segments (`deleteWal`) and
expired superseded manifests (`deleteManifest`). -/
def cycle (tm : Collect.Catalog.CatalogTiming) (epoch : Nat)
    (first : Collect.Catalog.CatalogMark ι α) (candidates : List ι)
    (second : Collect.Catalog.CatalogMark ι α) (doomed : ι → Bool)
    (drainedWals : List (Domains.Domain × Bytes × Nat) := [])
    (expiredManifests : List (Domains.Domain × Nat × Nat) := []) :
    List (Collect.Catalog.CatalogEvent ι α) :=
  [.mark epoch first] ++ candidates.map (.tombstonePack epoch) ++
    [.tick tm.grace, .mark epoch second] ++
    (candidates.map fun pack => if doomed pack then .deletePack epoch pack else .restorePack epoch pack) ++
    (drainedWals.map fun row => .deleteWal epoch row.1 row.2.1 row.2.2) ++
    (expiredManifests.map fun row => .deleteManifest epoch row.1 row.2.1 row.2.2)

omit [DecidableEq α] in
/-- The cycle deletes NOTHING (no pack, no WAL segment, and no manifest) before
the `tm.grace` wait and second mark; afterwards, every deleted pack was
tombstoned before the wait and found doomed, every deleted WAL is in
`drainedWals`, and every deleted manifest is in `expiredManifests`. -/
theorem cycle_order (tm : Collect.Catalog.CatalogTiming) (epoch : Nat)
    (first : Collect.Catalog.CatalogMark ι α) (candidates : List ι)
    (second : Collect.Catalog.CatalogMark ι α) (doomed : ι → Bool)
    (drainedWals : List (Domains.Domain × Bytes × Nat) := [])
    (expiredManifests : List (Domains.Domain × Nat × Nat) := []) :
    ∃ early late, cycle tm epoch first candidates second doomed drainedWals expiredManifests =
        early ++ .tick tm.grace :: .mark epoch second :: late ∧
      (∀ e pack, .deletePack e pack ∉ early) ∧
      (∀ e d w seq, .deleteWal e d w seq ∉ early) ∧
      (∀ e d ce seq, .deleteManifest e d ce seq ∉ early) ∧
      (∀ e pack, .deletePack e pack ∈ late →
        e = epoch ∧ doomed pack = true ∧ .tombstonePack epoch pack ∈ early) ∧
      (∀ e d w seq, .deleteWal e d w seq ∈ late →
        e = epoch ∧ (d, w, seq) ∈ drainedWals) ∧
      (∀ e d ce seq, .deleteManifest e d ce seq ∈ late →
        e = epoch ∧ (d, ce, seq) ∈ expiredManifests) := by
  refine ⟨[.mark epoch first] ++ candidates.map (.tombstonePack epoch),
    (candidates.map fun pack => if doomed pack then .deletePack epoch pack else .restorePack epoch pack) ++
      (drainedWals.map fun row => .deleteWal epoch row.1 row.2.1 row.2.2) ++
      (expiredManifests.map fun row => .deleteManifest epoch row.1 row.2.1 row.2.2),
    by simp [cycle, List.append_assoc], ?_, ?_, ?_, ?_, ?_, ?_⟩
  · intro e pack mem; simp at mem
  · intro e d w seq mem; simp at mem
  · intro e d ce seq mem; simp at mem
  · intro e pack mem
    simp only [List.mem_append, List.mem_map] at mem
    rcases mem with (⟨candidate, inCandidates, same⟩ | ⟨_, _, hW⟩) | ⟨_, _, hM⟩
    · split at same
      · next isDoomed =>
        cases same
        exact ⟨rfl, isDoomed, by simp [inCandidates]⟩
      · cases same
    · cases hW
    · cases hM
  · intro e d w seq mem
    simp only [List.mem_append, List.mem_map] at mem
    rcases mem with (⟨_, _, same⟩ | ⟨row, hRow, hW⟩) | ⟨_, _, hM⟩
    · split at same <;> cases same
    · cases hW; exact ⟨rfl, hRow⟩
    · cases hM
  · intro e d ce seq mem
    simp only [List.mem_append, List.mem_map] at mem
    rcases mem with (⟨_, _, same⟩ | ⟨_, _, hW⟩) | ⟨row, hRow, hM⟩
    · split at same <;> cases same
    · cases hW
    · cases hM; exact ⟨rfl, hRow⟩

omit [DecidableEq α] in
/-- Every pack the cycle tombstones is settled in the second half (deleted if
doomed, restored otherwise), and every drained WAL and expired manifest is
deleted in the second half. -/
theorem cycle_settles (tm : Collect.Catalog.CatalogTiming) (epoch : Nat)
    (first : Collect.Catalog.CatalogMark ι α) (candidates : List ι)
    (second : Collect.Catalog.CatalogMark ι α) (doomed : ι → Bool)
    (drainedWals : List (Domains.Domain × Bytes × Nat) := [])
    (expiredManifests : List (Domains.Domain × Nat × Nat) := []) :
    (∀ pack ∈ candidates,
      (doomed pack = true ∧
        .deletePack epoch pack ∈
          cycle tm epoch first candidates second doomed drainedWals expiredManifests) ∨
      (doomed pack = false ∧
        .restorePack epoch pack ∈
          cycle tm epoch first candidates second doomed drainedWals expiredManifests)) ∧
    (∀ row ∈ drainedWals,
      .deleteWal epoch row.1 row.2.1 row.2.2 ∈
        cycle tm epoch first candidates second doomed drainedWals expiredManifests) ∧
    (∀ row ∈ expiredManifests,
      .deleteManifest epoch row.1 row.2.1 row.2.2 ∈
        cycle tm epoch first candidates second doomed drainedWals expiredManifests) := by
  refine ⟨fun pack inCandidates => ?_, fun row hRow => ?_, fun row hRow => ?_⟩
  · cases isDoomed : doomed pack with
    | true =>
      refine .inl ⟨rfl, ?_⟩
      simp only [cycle, List.mem_append]
      exact .inl (.inl (.inr (List.mem_map.mpr ⟨pack, inCandidates, by simp [isDoomed]⟩)))
    | false =>
      refine .inr ⟨rfl, ?_⟩
      simp only [cycle, List.mem_append]
      exact .inl (.inl (.inr (List.mem_map.mpr ⟨pack, inCandidates, by simp [isDoomed]⟩)))
  · simp only [cycle, List.mem_append]
    exact .inl (.inr (List.mem_map.mpr ⟨row, hRow, rfl⟩))
  · simp only [cycle, List.mem_append]
    exact .inr (List.mem_map.mpr ⟨row, hRow, rfl⟩)

end Cycle

end Terrane.Procedure
