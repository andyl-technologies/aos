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
   `ns = "refs"` heads (possibly multiple diverged heads), fetch commits/trees
   a merge needs, build and sign the new commit.
2. **Ask.** One `has` batch for every object the new commit or promotion needs.
3. **Upload.** Missing objects are packed by `packPlan` (data pack + metadata
   pack) and uploaded into the writer's WAL inbox via `putDeltaPack` followed
   by `putDeltaIndex` (`<domain>/wal/<writer>/packs/<aa>/<id>-<nonce>.{pack,idx}`).
4. **Finish.** One immutable create-if-absent terminal write:
   - `appendWal` (`If-None-Match: *`) writing `<domain>/wal/<writer>/<seq>.wal`
     carrying a multi-parent `WalOp` (`advance commitId parents` / `delete supersedes`),
   - `appendCatalogWal` for cross-domain promotion (`promote`),
   - `putEndorsement` for immutable provenance endorsements (`endorse`),
   - `putRecall` for immutable domain/global recall records (`recall`, using the
     caller's admin token rather than `terrane-compact`'s Snapshot signing key), or
   - `putShard`* + `putManifest` + `putSnapshot` + `putTimestamp` for compaction
     (`compact`, which never deletes WALs or old packs).

Because every delta pack and its index are written strictly before `appendWal`
or `appendCatalogWal`, crashing at any point before the terminal WAL append
leaves only invisible orphan delta packs (reclaimed by `Collect.Catalog`), and
once the WAL segment lands, every referenced delta pack and index is already
durable (`walPublish_crash_safe`, `promote_crash_safe`).

## Direct vs gateway transport

Direct clients (`Transport.direct`: `file://`, `s3://`, `gs://`) send every
effect in the procedure, including `.putDeltaIndex`. Gateway clients
(`Transport.gateway`: `https://`) strip `.putDeltaIndex` via `forTransport`,
because `terraned` derives `.idx` server-side on `PUT /v1/<domain>/packs/<id>`
and `PUT /v1/<domain>/wal/<writer>/packs/<id>`.

Theorems:

* `procedure_after_append`, `procedure_append_once`: a procedure appends at
  most one WAL segment, and nothing follows it.
* `procedure_no_upload_after_append`: nothing is uploaded after `appendWal` /
  `appendCatalogWal`.
* `walPublish_crash_safe`, `promote_crash_safe`: for every prefix of a
  procedure's effects, either no WAL segment was appended yet or every delta
  pack and index was already uploaded before the WAL append.
* `compact_never_deletes`: compaction uploads L1 shards followed by one
  manifest, one epoch-keyed Snapshot, and one Timestamp refresh, and never
  deletes WALs or packs.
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
  /-- The other store of a push, pull, or cross-domain promotion. -/
  | remote
  deriving DecidableEq, Repr

/-- The ref transition recorded inside an immutable WAL segment, parameterized
over object identifiers `α` and mirroring `Terrane.Refs.RefOp`. -/
inductive WalOp (α : Type) where
  /-- Advance the ref to `commitId`, declaring superseded parent head(s)
  `parents` (`[]` for initial creation, `[old]` for linear advance, or multiple
  parents when collapsing diverged heads or merging). -/
  | advance (commitId : α) (parents : List α)
  /-- Delete/suppress every active head in `supersedes`. -/
  | delete (supersedes : List α)
  deriving DecidableEq, Repr

/-- One step of a WAL/L1-native mutating procedure. -/
inductive Effect (α : Type) where
  /-- Run the conditional-write startup probe (`Store.probe`) on a fresh
  per-invocation `PROBE/<nonce>` key. -/
  | probe (site : Site)
  /-- Create the store descriptor (`STORE`) with a fresh 16-byte UUID if absent. -/
  | createStore (site : Site)
  /-- Local work, no request: chunk the files, encode manifests and nodes. -/
  | prepare (objects : List α)
  /-- Resolve a ref's active heads from the `ns = "refs"` catalog. -/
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
  /-- Append one immutable WAL segment (`If-None-Match: *`) carrying `op` for `ref`. -/
  | appendWal (site : Site) (ref : Name) (op : WalOp α)
  /-- Append one immutable catalog WAL segment (`If-None-Match: *`) promoting
  `target` into `(ns, key)` after its closure delta packs have been copied. -/
  | appendCatalogWal (site : Site) (ns : Bytes) (key : Bytes) (target : α)
  /-- Write one immutable provenance endorsement for `target`. -/
  | putEndorsement (site : Site) (target : α) (labelKey : Bytes) (labelValue : Bytes)
  /-- Write one immutable recall record (`CatalogKey.recall` when `global = false`,
  or `CatalogKey.globalRecall` when `global = true`), requiring only an admin
  token and never `terrane-compact`'s Snapshot signing key. -/
  | putRecall (site : Site) (target : α) (global : Bool)
  /-- Upload one immutable L1 Prolly shard during compaction. -/
  | putShard (site : Site) (members : List α)
  /-- Upload one immutable L1 compaction manifest referencing uploaded shards. -/
  | putManifest (site : Site) (manifestSeq : Nat)
  /-- Publish one epoch-keyed signed Snapshot (`CatalogKey.snapshot d epoch seq`)
  during compaction (exclusive to `terrane-compact`). -/
  | putSnapshot (site : Site) (epoch : Nat) (seq : Nat)
  /-- Refresh the signed Timestamp (`CatalogKey.timestamp d`) referencing `seq`
  during compaction (exclusive to `terrane-compact`). -/
  | putTimestamp (site : Site) (seq : Nat)
  deriving DecidableEq, Repr

variable {α : Type}

/-- Whether an effect is a terminal WAL segment append (`appendWal` or
`appendCatalogWal`). -/
def Effect.isAppend : Effect α → Bool
  | .appendWal _ _ _ | .appendCatalogWal _ _ _ _ => true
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

/-- The terminal phase-4 action of a procedure. -/
inductive Finish (α : Type) where
  /-- No terminal write (e.g. `init` or already-up-to-date merge/transfer). -/
  | none
  /-- One create-if-absent `appendWal` committing a `WalOp` on `ref`. -/
  | refWal (ref : Name) (op : WalOp α)
  /-- One create-if-absent `appendCatalogWal` promoting `target` into `(ns, key)`. -/
  | catalogWal (ns : Bytes) (key : Bytes) (target : α)
  /-- One immutable provenance endorsement write (`endorse`). -/
  | endorse (target : α) (labelKey : Bytes) (labelValue : Bytes)
  /-- One immutable domain or global recall write (`recall`). -/
  | recall (target : α) (global : Bool)
  /-- Compaction (`terrane-compact`): upload immutable L1 shards, publish one
  immutable manifest, publish one epoch-keyed signed Snapshot, and refresh the
  signed Timestamp (never deleting WALs or packs). -/
  | compact (shards : List (List α)) (epoch : Nat) (manifestSeq : Nat)
  deriving DecidableEq, Repr

/-- A WAL/L1 mutating procedure, by phase. -/
structure Steps (α : Type) where
  /-- Phase 1: local work and catalog reads. -/
  before : List (Prep α)
  /-- The store the remaining phases write. -/
  site : Site
  /-- Phase 2: the objects of the one `has` batch; empty for no batch. -/
  asked : List α
  /-- For a push, pull, or promotion, the store uploaded objects are fetched from. -/
  origin : Option Site
  /-- Phase 3: the delta packs to upload. -/
  packs : List (List α)
  /-- Phase 4: the terminal WAL, provenance, recall, or compaction finish. -/
  finishOp : Finish α

/-- Phase 2 as effects. -/
def Steps.ask (s : Steps α) : List (Effect α) :=
  if s.asked.isEmpty then [] else [.has s.site s.asked]

/-- The fetch of a push, pull, or promotion: the objects about to be uploaded. -/
def Steps.copy (s : Steps α) : List (Effect α) :=
  match s.origin with
  | some origin => if s.packs.isEmpty then [] else [.fetch origin s.packs.flatten]
  | none => []

/-- Phase 3 as effects: each delta pack, then its index. -/
def uploads (site : Site) (packs : List (List α)) : List (Effect α) :=
  packs.flatMap fun members => [.putDeltaPack site members, .putDeltaIndex site members]

/-- Phase 4 as effects. -/
def Steps.finish (s : Steps α) : List (Effect α) :=
  match s.finishOp with
  | .none => []
  | .refWal ref op => [.appendWal s.site ref op]
  | .catalogWal ns key target => [.appendCatalogWal s.site ns key target]
  | .endorse target labelKey labelValue => [.putEndorsement s.site target labelKey labelValue]
  | .recall target global => [.putRecall s.site target global]
  | .compact shards epoch manifestSeq =>
    shards.map (.putShard s.site) ++
      [.putManifest s.site manifestSeq, .putSnapshot s.site epoch manifestSeq,
       .putTimestamp s.site manifestSeq]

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

/-- Everything before the finish: no WAL append, and membership by phase. -/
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

/-- From the first WAL append on, a procedure's effects are its terminal WAL append
(or empty when the procedure does not append a WAL segment). -/
theorem Steps.after_append (s : Steps α) :
    s.effects.dropWhile (fun e => !e.isAppend) =
      match s.finishOp with
      | .refWal ref op => [.appendWal s.site ref op]
      | .catalogWal ns key target => [.appendCatalogWal s.site ns key target]
      | _ => [] := by
  rw [s.effects_split, dropWhile_skip fun e mem => by simp [(Steps.mem_front mem).1]]
  unfold Steps.finish
  cases hFin : s.finishOp with
  | none => simp
  | refWal ref op => simp [Effect.isAppend]
  | catalogWal ns key target => simp [Effect.isAppend]
  | endorse target lk lv => simp [Effect.isAppend]
  | «recall» target global => simp [Effect.isAppend]
  | compact shards epoch seq =>
    rw [dropWhile_skip]
    · simp [Effect.isAppend]
    · intro e he
      obtain ⟨_, _, rfl⟩ := List.mem_map.mp he
      rfl

/-- A procedure appends at most one WAL segment. -/
theorem Steps.append_once (s : Steps α) : (s.effects.filter (·.isAppend)).length ≤ 1 := by
  have quiet : (s.before.map Prep.effect ++ (s.ask ++ s.copy ++ uploads s.site s.packs)).filter
      (·.isAppend) = [] :=
    List.filter_eq_nil_iff.mpr fun e mem => by simp [(Steps.mem_front mem).1]
  rw [s.effects_split, List.filter_append, quiet]
  unfold Steps.finish
  cases s.finishOp with
  | none => simp
  | refWal _ _ => simp [Effect.isAppend]
  | catalogWal _ _ _ => simp [Effect.isAppend]
  | endorse _ _ _ => simp [Effect.isAppend]
  | «recall» _ _ => simp [Effect.isAppend]
  | compact shards _ _ =>
    have hShards : (shards.map (Effect.putShard s.site)).filter Effect.isAppend = [] :=
      List.filter_eq_nil_iff.mpr fun e he => by
        obtain ⟨_, _, rfl⟩ := List.mem_map.mp he; simp [Effect.isAppend]
    rw [List.filter_append, hShards]
    simp [Effect.isAppend]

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
    cases hFin : s.finishOp with
    | none => simp [hFin] at inFinish
    | refWal _ _ | catalogWal _ _ _ | endorse _ _ _ | «recall» _ _ =>
      simp only [hFin, List.mem_singleton] at inFinish; subst inFinish; rfl
    | compact shards _ _ =>
      simp only [hFin, List.mem_append, List.mem_map, List.mem_cons, List.not_mem_nil,
        or_false] at inFinish
      rcases inFinish with ⟨_, _, rfl⟩ | rfl | rfl | rfl <;> rfl

/-- The objects a phase-3 list uploads are the packs' members. -/
theorem uploaded_uploads (site : Site) : ∀ packs : List (List α),
    uploaded (uploads site packs) = packs.flatten
  | [] => rfl
  | members :: packs => by
    have rest := uploaded_uploads site packs
    simp only [uploaded, uploads] at rest
    simp [uploaded, uploads, Effect.members, rest]

/-- A procedure uploads exactly the members of its delta packs. -/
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
    cases s.finishOp with
    | none | refWal _ _ | catalogWal _ _ _ | endorse _ _ _ | «recall» _ _ =>
      simp [Effect.members]
    | compact shards _ _ =>
      have hSh : (shards.map (Effect.putShard s.site)).flatMap Effect.members = [] :=
        List.flatMap_eq_nil_iff.mpr fun e he => by
          obtain ⟨_, _, rfl⟩ := List.mem_map.mp he; rfl
      simp [List.flatMap_append, hSh, Effect.members]
  have packs := uploaded_uploads s.site s.packs
  simp only [uploaded] at packs
  simp [uploaded, Steps.effects, Steps.rest, List.flatMap_append, prep, ask, copy, finish, packs]

/-- **WAL Publish Crash Safety (`walPublish_crash_safe`):**
For any crash prefix `p` of a procedure `s.effects` (`p <+: s.effects`):
1. Either `p` contains NO WAL append (`appendWal` or `appendCatalogWal`), so no
   WAL segment became visible and any uploaded delta packs are unreachable
   orphans safely collected by `Collect.Catalog`, OR
2. `p` equals the entire `s.effects` list, so EVERY delta pack and delta index
   in `uploads s.site s.packs` was already durably uploaded strictly before
   the WAL append! -/
theorem walPublish_crash_safe (s : Steps α) {p : List (Effect α)} (hPref : p <+: s.effects) :
    (∀ e ∈ p, e.isAppend = false) ∨
      (p = s.effects ∧ ∀ e ∈ uploads s.site s.packs, e ∈ p) := by
  obtain ⟨tail, hSplit⟩ := hPref
  rw [s.effects_split] at hSplit
  unfold Steps.finish at hSplit
  let front := s.before.map Prep.effect ++ (s.ask ++ s.copy ++ uploads s.site s.packs)
  have hFrontNoAppend : ∀ e ∈ front, e.isAppend = false := fun e he => (Steps.mem_front he).1
  cases hOp : s.finishOp with
  | none =>
    simp only [hOp, List.append_nil] at hSplit
    left; intro e he
    have hIn : e ∈ front := by
      dsimp only [front]; rw [← hSplit]; exact List.mem_append_left tail he
    exact hFrontNoAppend e hIn
  | endorse target lk lv =>
    simp only [hOp] at hSplit
    left; intro e he
    have hIn : e ∈ front ++ [.putEndorsement s.site target lk lv] := by
      dsimp only [front]; rw [← hSplit]; exact List.mem_append_left tail he
    rcases List.mem_append.mp hIn with hf | hs
    · exact hFrontNoAppend e hf
    · rw [List.mem_singleton] at hs; subst hs; rfl
  | «recall» target global =>
    simp only [hOp] at hSplit
    left; intro e he
    have hIn : e ∈ front ++ [.putRecall s.site target global] := by
      dsimp only [front]; rw [← hSplit]; exact List.mem_append_left tail he
    rcases List.mem_append.mp hIn with hf | hs
    · exact hFrontNoAppend e hf
    · rw [List.mem_singleton] at hs; subst hs; rfl
  | compact shards epoch seq =>
    simp only [hOp] at hSplit
    left; intro e he
    have hIn : e ∈ front ++ (shards.map (.putShard s.site) ++
        [.putManifest s.site seq, .putSnapshot s.site epoch seq, .putTimestamp s.site seq]) := by
      dsimp only [front]; rw [← hSplit]; exact List.mem_append_left tail he
    rcases List.mem_append.mp hIn with hf | hRest
    · exact hFrontNoAppend e hf
    · rcases List.mem_append.mp hRest with hSh | hM
      · obtain ⟨_, _, rfl⟩ := List.mem_map.mp hSh; rfl
      · simp only [List.mem_cons, List.not_mem_nil, or_false] at hM
        rcases hM with rfl | rfl | rfl <;> rfl
  | refWal ref op =>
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
      left; intro e he
      have hSplit' : p ++ t :: ts = front ++ [Effect.appendWal s.site ref op] := hSplit
      have hLen : p.length ≤ front.length := by
        have hEqLen := congrArg List.length hSplit'
        rw [List.length_append, List.length_cons, List.length_append, List.length_singleton] at hEqLen
        omega
      have hTake := congrArg (List.take p.length) hSplit'
      rw [List.take_left, List.take_append_of_le_length hLen] at hTake
      exact hFrontNoAppend e (List.mem_of_mem_take (hTake ▸ he))
  | catalogWal ns key target =>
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
      left; intro e he
      have hSplit' : p ++ t :: ts = front ++ [Effect.appendCatalogWal s.site ns key target] := hSplit
      have hLen : p.length ≤ front.length := by
        have hEqLen := congrArg List.length hSplit'
        rw [List.length_append, List.length_cons, List.length_append, List.length_singleton] at hEqLen
        omega
      have hTake := congrArg (List.take p.length) hSplit'
      rw [List.take_left, List.take_append_of_le_length hLen] at hTake
      exact hFrontNoAppend e (List.mem_of_mem_take (hTake ▸ he))

/-! ## Commands -/

/-- What a procedure is computed from: the multi-head active refs of each store
(matching `Refs.activeHeads`), the stores' `has` answers, and the object graph
as the client knows it. -/
structure World (α : Type) where
  refs : Name → List α
  present : α → Bool
  remoteRefs : Name → List α
  remotePresent : α → Bool
  closure : α → List α
  isData : α → Bool
  ancestor : α → α → Bool

/-- The world over an object graph. -/
def World.ofGraph [DecidableEq α] (g : Store.Graph α) (fuel : Nat)
    (refs remoteRefs : Name → List α) (present remotePresent isData : α → Bool) : World α :=
  let closure (c : α) : List α := (Store.closure? g fuel [c]).getD [c]
  { refs, present, remoteRefs, remotePresent, closure, isData,
    ancestor := fun a b => decide (a ∈ closure b) }

variable [DecidableEq α]

/-- A mutating command over the unified WAL/L1 stack. -/
inductive Command (α : Type) where
  /-- `init`: run the conditional-write startup probe and create `STORE`. -/
  | init
  /-- `commit DIR`: import a directory, upload delta packs, append WAL `WalOp.advance`. -/
  | commit (ref : Name) (new : α) (objects : List α)
  /-- `fork NEW --from REF`. -/
  | fork (new source : Name)
  /-- `merge REV`: merge commit `theirs` into `ref` (collapsing multi-head divergence). -/
  | merge (ref : Name) (theirs : α) (merged : α) (objects : List α)
  /-- `fold REF --into REF`: merge a fork into target. -/
  | fold (source target : Name) (merged : α) (objects : List α)
  /-- `tag NAME REV`: create an immutable tag ref via WAL `WalOp.advance`. -/
  | tag (name : Name) (commit : α)
  /-- `delete REF`: append a WAL `WalOp.delete` superseding all active heads. -/
  | delete (ref : Name)
  /-- `push REMOTE REF`. -/
  | push (ref : Name)
  /-- `pull REMOTE REF`. -/
  | pull (ref : Name)
  /-- `promote`: copy `target`'s missing closure delta packs to destination BEFORE
  appending the catalog WAL entry for `(ns, key)`. -/
  | promote (ns : Bytes) (key : Bytes) (target : α)
  /-- `endorse`: write one immutable provenance endorsement for `target`. -/
  | endorse (target : α) (labelKey : Bytes) (labelValue : Bytes)
  /-- `recall`: write one immutable domain or global recall record (requiring
  only an admin token, never `terrane-compact`'s Snapshot signing key). -/
  | recall (target : α) (global : Bool)
  /-- `compact`: upload L1 shards followed by one L1 manifest, one epoch-keyed
  signed Snapshot, and one signed Timestamp refresh, never deleting WALs or
  packs. -/
  | compact (shards : List (List α)) (epoch : Nat) (manifestSeq : Nat)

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
missing delta packs, append immutable WAL segment carrying `WalOp.advance new parents`. -/
def publish (w : World α) (before : List (Prep α)) (ref : Name) (parents : List α) (new : α)
    (objects : List α) : Steps α :=
  { before, site := .home, asked := objects, origin := none,
    packs := packPlan w.isData w.present objects,
    finishOp := .refWal ref (.advance new parents) }

/-- The steps that copy commit `c` and ref `ref` from `origin` to `site`. -/
def transfer (w : World α) (origin site : Site) (present : α → Bool) (ref : Name)
    (heads : List α) (c : α) : Except Refusal (Steps α) :=
  if heads = [c] then
    .ok { before := [.readRef origin ref, .readRef site ref], site, asked := [], origin := none,
          packs := [], finishOp := .none }
  else if ref.space = .tags && !heads.isEmpty then .error .tagFixed
  else if heads.any fun old => !w.ancestor old c then .error .diverged
  else
    .ok { before := [.readRef origin ref, .readRef site ref], site, asked := w.closure c,
          origin := some origin, packs := packPlan w.isData present (w.closure c),
          finishOp := .refWal ref (.advance c heads) }

/-- The steps of a command, or why it is not started. -/
def plan (w : World α) : Command α → Except Refusal (Steps α)
  | .init =>
    .ok { before := [.probe .home, .createStore .home], site := .home, asked := [], origin := none,
          packs := [], finishOp := .none }
  | .commit ref new objects =>
    if ref.space = .tags then .error .tagFixed
    else
      .ok (publish w [.prepare objects, .readRef .home ref, .sign new] ref (w.refs ref) new
        objects)
  | .fork new source =>
    if new.space = .tags then .error .wrongSpace
    else
      match w.refs source with
      | [] => .error .notFound
      | [c] =>
        if !(w.refs new).isEmpty then .error .exists
        else
          .ok { before := [.readRef .home source, .readRef .home new], site := .home, asked := [],
                origin := none, packs := [], finishOp := .refWal new (.advance c []) }
      | _ :: _ :: _ => .error .diverged
  | .merge ref theirs merged objects =>
    if ref.space = .tags then .error .tagFixed
    else
      match w.refs ref with
      | [] => .error .notFound
      | heads =>
        let reads : List (Prep α) := [.readRef .home ref, .fetch .home (heads ++ [theirs])]
        if !w.present theirs then .error .notFound
        else if heads.all fun h => w.ancestor theirs h then
          .ok { before := reads, site := .home, asked := [], origin := none, packs := [],
                finishOp := .none }
        else if heads.all fun h => w.ancestor h theirs then
          if !(w.closure theirs).all w.present then .error .notFound
          else
            .ok { before := reads, site := .home, asked := w.closure theirs, origin := none,
                  packs := [], finishOp := .refWal ref (.advance theirs heads) }
        else
          .ok (publish w (reads ++ [.prepare objects, .sign merged]) ref (heads ++ [theirs])
            merged objects)
  | .fold source target merged objects =>
    if target.space = .tags then .error .tagFixed
    else
      match w.refs target, w.refs source with
      | [], _ | _, [] => .error .notFound
      | targetHeads, sourceHeads =>
        if !sourceHeads.all w.present then .error .notFound
        else
          .ok (publish w
            [.readRef .home target, .readRef .home source,
             .fetch .home (targetHeads ++ sourceHeads),
             .prepare objects, .sign merged]
            target (targetHeads ++ sourceHeads) merged objects)
  | .tag name commit =>
    if name.space ≠ .tags then .error .wrongSpace
    else if !(w.refs name).isEmpty then .error .tagFixed
    else if !w.present commit || !(w.closure commit).all w.present then .error .notFound
    else
      .ok { before := [.readRef .home name], site := .home, asked := w.closure commit,
            origin := none, packs := [], finishOp := .refWal name (.advance commit []) }
  | .delete ref =>
    if ref.space = .tags then .error .tagFixed
    else
      match w.refs ref with
      | [] => .error .notFound
      | heads =>
        .ok { before := [.readRef .home ref], site := .home, asked := [], origin := none,
              packs := [], finishOp := .refWal ref (.delete heads) }
  | .push ref =>
    match w.refs ref with
    | [] => .error .notFound
    | [c] => transfer w .home .remote w.remotePresent ref (w.remoteRefs ref) c
    | _ :: _ :: _ => .error .diverged
  | .pull ref =>
    match w.remoteRefs ref with
    | [] => .error .notFound
    | [c] => transfer w .remote .home w.present ref (w.refs ref) c
    | _ :: _ :: _ => .error .diverged
  | .promote ns key target =>
    if !w.present target || !(w.closure target).all w.present then .error .notFound
    else
      .ok { before := [], site := .remote, asked := w.closure target,
            origin := some .home,
            packs := packPlan w.isData w.remotePresent (w.closure target),
            finishOp := .catalogWal ns key target }
  | .endorse target labelKey labelValue =>
    if !w.present target then .error .notFound
    else
      .ok { before := [], site := .home, asked := [], origin := none,
            packs := [], finishOp := .endorse target labelKey labelValue }
  | .recall target global =>
    .ok { before := [], site := .home, asked := [], origin := none,
          packs := [], finishOp := .recall target global }
  | .compact shards epoch manifestSeq =>
    .ok { before := [], site := .home, asked := [], origin := none,
          packs := [], finishOp := .compact shards epoch manifestSeq }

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

/-- Every procedure that appends a WAL segment ends with that single WAL append
and nothing else. -/
theorem procedure_after_append (h : procedure w command = .ok effects) :
    effects.dropWhile (fun e => !e.isAppend) = [] ∨
      (∃ site ref op, effects.dropWhile (fun e => !e.isAppend) = [.appendWal site ref op]) ∨
      (∃ site ns key target,
        effects.dropWhile (fun e => !e.isAppend) = [.appendCatalogWal site ns key target]) := by
  obtain ⟨s, _, rfl⟩ := procedure_steps h
  rw [s.after_append]
  cases s.finishOp with
  | refWal ref op => exact .inr (.inl ⟨s.site, ref, op, rfl⟩)
  | catalogWal ns key target => exact .inr (.inr ⟨s.site, ns, key, target, rfl⟩)
  | none | endorse _ _ _ | «recall» _ _ | compact _ _ _ => exact .inl rfl

/-- A procedure appends at most one WAL segment. -/
theorem procedure_append_once (h : procedure w command = .ok effects) :
    (effects.filter (·.isAppend)).length ≤ 1 := by
  obtain ⟨s, _, rfl⟩ := procedure_steps h
  exact s.append_once

/-- Nothing is uploaded after `appendWal` / `appendCatalogWal`. -/
theorem procedure_no_upload_after_append (h : procedure w command = .ok effects) :
    ∀ e ∈ effects.dropWhile (fun e => !e.isAppend), e.isUpload = false := by
  rcases procedure_after_append h with none | ⟨_, _, _, tail⟩ | ⟨_, _, _, _, tail⟩
  · simp [none]
  · rw [tail]
    intro e mem
    simp only [List.mem_singleton] at mem
    subst mem; rfl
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
    | init | «recall» _ _ | compact _ _ _ =>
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
    | promote ns key target =>
      simp only [plan] at planned
      split at planned
      · simp at planned
      · simp only [Except.ok.injEq] at planned; subst planned
        exact fun o mem => (mem_plan.mp mem).1
    | endorse target lk lv =>
      simp only [plan] at planned
      split at planned
      · simp at planned
      · simp only [Except.ok.injEq] at planned; subst planned; simp
  intro o mem
  rw [s.uploaded_eq] at mem
  have inAsked := covered o mem
  have nonempty : s.asked.isEmpty = false := by
    cases shape : s.asked with
    | nil => simp [shape] at inAsked
    | cons _ _ => rfl
  simp only [Steps.effects, Steps.rest, Steps.ask, nonempty, List.flatMap_append, List.mem_append]
  exact .inr (.inl (.inl (.inl (by simpa [Effect.asked] using inAsked))))

/-! ## Promotion crash-safety and compaction non-deletion -/

/-- **Promotion Crash-Safety (`promote_crash_safe`):**
For any crash prefix `p` of a successful `promote ns key target` procedure,
either `appendCatalogWal` has NOT landed yet, or EVERY closure delta pack and
index missing from the destination was already durably uploaded before
`appendCatalogWal`! -/
theorem promote_crash_safe {ns key : Bytes} {target : α}
    (h : procedure w (.promote ns key target) = .ok effects)
    {p : List (Effect α)} (hPref : p <+: effects) :
    (∀ e ∈ p, e.isAppend = false) ∨
      (p = effects ∧
        ∀ e ∈ uploads .remote (packPlan w.isData w.remotePresent (w.closure target)), e ∈ p) := by
  obtain ⟨s, planned, rfl⟩ := procedure_steps h
  simp only [plan] at planned
  split at planned
  · simp at planned
  · simp only [Except.ok.injEq] at planned
    subst planned
    exact walPublish_crash_safe _ hPref

/-- **Compaction Never Deletes (`compact_never_deletes`):**
`procedure w (.compact shards epoch manifestSeq)` emits strictly `putShard`
effects followed by one `putManifest`, one epoch-keyed `putSnapshot`, and one
`putTimestamp` effect — never appending WAL segments, never uploading delta
packs, and never deleting any WAL segment or pack! -/
theorem compact_never_deletes (shards : List (List α)) (epoch manifestSeq : Nat) :
    procedure w (.compact shards epoch manifestSeq) =
      .ok (shards.map (Effect.putShard .home) ++
        [Effect.putManifest .home manifestSeq,
         Effect.putSnapshot .home epoch manifestSeq,
         Effect.putTimestamp .home manifestSeq]) ∧
    ∀ e ∈ shards.map (Effect.putShard .home) ++
        [Effect.putManifest .home manifestSeq,
         Effect.putSnapshot .home epoch manifestSeq,
         Effect.putTimestamp .home manifestSeq],
      (∃ members ∈ shards, e = Effect.putShard .home members) ∨
        e = Effect.putManifest .home manifestSeq ∨
        e = Effect.putSnapshot .home epoch manifestSeq ∨
        e = Effect.putTimestamp .home manifestSeq := by
  refine ⟨?_, ?_⟩
  · simp [procedure, plan, Except.map, Steps.effects, Steps.rest, Steps.ask, Steps.copy,
      Steps.finish, uploads]
  · intro e he
    rcases List.mem_append.mp he with hSh | hM
    · obtain ⟨members, hm, rfl⟩ := List.mem_map.mp hSh
      exact .inl ⟨members, hm, rfl⟩
    · simp only [List.mem_cons, List.not_mem_nil, or_false] at hM
      exact .inr hM

/-! ## Fork and init -/

/-- Fork reads source and target refs and appends one WAL `WalOp.advance` without uploading packs. -/
theorem fork_effects {new source : Name} {c : α} (branch : new.space ≠ .tags)
    (found : w.refs source = [c]) (free : w.refs new = []) :
    procedure w (.fork new source) =
      .ok [.readRef .home source, .readRef .home new,
           .appendWal .home new (.advance c [])] := by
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
    cases s.finishOp with
    | none => simp
    | refWal _ _ | catalogWal _ _ _ =>
      intro e mem
      simp only [List.filter_cons, List.filter_nil, gatewayEffect, ↓reduceIte, Bool.false_eq_true,
        List.dropWhile_cons, Effect.isAppend, Bool.not_true, List.mem_singleton] at mem
      subst mem; rfl
    | endorse _ _ _ | «recall» _ _ =>
      intro e mem
      simp only [List.filter_cons, List.filter_nil, gatewayEffect, ↓reduceIte,
        List.dropWhile_cons, Effect.isAppend, Bool.not_false, List.dropWhile_nil,
        List.not_mem_nil] at mem
    | compact shards _ _ =>
      have hSh : ∀ e ∈ (shards.map (Effect.putShard s.site)).filter gatewayEffect,
          (!e.isAppend) = true := by
        intro e he
        obtain ⟨_, _, rfl⟩ := List.mem_map.mp (List.mem_filter.mp he).1
        rfl
      rw [List.filter_append, dropWhile_skip hSh]
      intro e mem
      simp only [List.filter_cons, List.filter_nil, gatewayEffect, ↓reduceIte,
        List.dropWhile_cons, Effect.isAppend, Bool.not_false, List.dropWhile_nil,
        List.not_mem_nil] at mem

/-! ## Push, pull, merge, and fold -/

theorem transfer_uploads {origin site : Site} {present : α → Bool} {ref : Name}
    {heads : List α} {c : α} {s : Steps α} (moves : heads ≠ [c])
    (h : transfer w origin site present ref heads c = .ok s) :
    s.site = site ∧ s.finishOp = .refWal ref (.advance c heads) ∧
      s.packs = packPlan w.isData present (w.closure c) := by
  unfold transfer at h
  simp only [moves, ↓reduceIte] at h
  repeat' split at h
  all_goals first
    | (simp at h; done)
    | (simp only [Except.ok.injEq] at h; subst h; exact ⟨rfl, rfl, rfl⟩)

theorem transfer_descends {origin site : Site} {present : α → Bool} {ref name : Name}
    {heads parents : List α} {c head : α} {s : Steps α}
    (h : transfer w origin site present ref heads c = .ok s)
    (appends : s.finishOp = .refWal name (.advance head parents)) :
    ∀ old ∈ parents, w.ancestor old head = true := by
  unfold transfer at h
  split at h
  · simp only [Except.ok.injEq] at h; subst h; cases appends
  · split at h
    · simp at h
    · split at h
      · simp at h
      · next forward =>
        simp only [Except.ok.injEq] at h; subst h
        simp only [Finish.refWal.injEq, WalOp.advance.injEq] at appends
        obtain ⟨_, rfl, rfl⟩ := appends
        intro old hOld
        simp only [List.any_eq_true, not_exists, not_and, Bool.not_eq_true',
          Bool.not_eq_false] at forward
        exact forward old hOld

theorem push_transfers {ref : Name} {c : α} (found : w.refs ref = [c])
    (moves : w.remoteRefs ref ≠ [c]) (h : procedure w (.push ref) = .ok effects) :
    ∀ o, o ∈ uploaded effects ↔ o ∈ w.closure c ∧ w.remotePresent o = false := by
  obtain ⟨s, planned, rfl⟩ := procedure_steps h
  simp only [plan, found] at planned
  intro o
  rw [s.uploaded_eq, (transfer_uploads moves planned).2.2]
  exact mem_plan

theorem pull_transfers {ref : Name} {c : α} (found : w.remoteRefs ref = [c])
    (moves : w.refs ref ≠ [c]) (h : procedure w (.pull ref) = .ok effects) :
    ∀ o, o ∈ uploaded effects ↔ o ∈ w.closure c ∧ w.present o = false := by
  obtain ⟨s, planned, rfl⟩ := procedure_steps h
  simp only [plan, found] at planned
  intro o
  rw [s.uploaded_eq, (transfer_uploads moves planned).2.2]
  exact mem_plan

theorem merge_no_upload {ref : Name} {heads : List α} {theirs merged : α} {objects : List α}
    (found : w.refs ref = heads) (hNonEmpty : heads ≠ [])
    (linear : (∀ h ∈ heads, w.ancestor theirs h = true) ∨
      (∀ h ∈ heads, w.ancestor h theirs = true))
    (h : procedure w (.merge ref theirs merged objects) = .ok effects) : uploaded effects = [] := by
  obtain ⟨s, planned, rfl⟩ := procedure_steps h
  rw [s.uploaded_eq]
  simp only [plan, found] at planned
  cases heads with
  | nil => exact absurd rfl hNonEmpty
  | cons hd tl =>
    repeat' split at planned
    all_goals first
      | (simp at planned; done)
      | (simp only [Except.ok.injEq] at planned; subst planned; rfl)
      | (rcases linear with up | forward <;> simp_all)

theorem publish_commit_only {before : List (Prep α)} {ref : Name} {parents : List α} {new : α}
    {objects : List α}
    (held : ∀ o ∈ objects, o ≠ new → w.present o = true) :
    ∀ o ∈ uploaded (publish w before ref parents new objects).effects, o = new := by
  intro o mem
  rw [Steps.uploaded_eq] at mem
  obtain ⟨inObjects, missing⟩ := mem_plan.mp mem
  apply Decidable.byContradiction
  intro other
  simp [held o inObjects other] at missing

theorem fold_plan {source target : Name} {onto fork merged : α} {objects : List α}
    (branch : target.space ≠ .tags) (foundTarget : w.refs target = [onto])
    (foundSource : w.refs source = [fork]) (presentFork : w.present fork = true) :
    plan w (.fold source target merged objects) =
      .ok (publish w
        [.readRef .home target, .readRef .home source, .fetch .home [onto, fork],
         .prepare objects, .sign merged] target [onto, fork] merged objects) := by
  simp [plan, branch, foundTarget, foundSource, presentFork]

/-! ## Parent ancestry truthfulness -/

def Command.Built (w : World α) : Command α → Prop
  | .commit ref new _ => ∀ old ∈ w.refs ref, w.ancestor old new = true
  | .merge ref theirs merged _ =>
    (∀ old ∈ w.refs ref, w.ancestor old merged = true) ∧ w.ancestor theirs merged = true
  | .fold source target merged _ =>
    (∀ old ∈ w.refs target, w.ancestor old merged = true) ∧
      (∀ old ∈ w.refs source, w.ancestor old merged = true)
  | _ => True

/-- Every declared parent in any `WalOp.advance head parents` emitted by `plan`
is genuinely an ancestor of `head`. -/
theorem plan_descends {s : Steps α} {ref : Name} {head : α} {parents : List α}
    (built : command.Built w) (planned : plan w command = .ok s)
    (appends : s.finishOp = .refWal ref (.advance head parents)) :
    ∀ old ∈ parents, w.ancestor old head = true := by
  cases command with
  | init | «recall» _ _ | compact _ _ _ =>
    simp only [plan, Except.ok.injEq] at planned; subst planned; cases appends
  | promote ns key target =>
    simp only [plan] at planned
    split at planned
    · simp at planned
    · simp only [Except.ok.injEq] at planned; subst planned; cases appends
  | endorse target lk lv =>
    simp only [plan] at planned
    split at planned
    · simp at planned
    · simp only [Except.ok.injEq] at planned; subst planned; cases appends
  | commit target commit objects =>
    simp only [plan] at planned
    split at planned
    · simp at planned
    · simp only [Except.ok.injEq] at planned; subst planned
      simp only [publish, Finish.refWal.injEq, WalOp.advance.injEq] at appends
      obtain ⟨_, rfl, rfl⟩ := appends
      exact built
  | fork target source =>
    simp only [plan] at planned
    repeat' split at planned
    all_goals first
      | (simp at planned; done)
      | (simp only [Except.ok.injEq] at planned; subst planned
         simp only [Finish.refWal.injEq, WalOp.advance.injEq] at appends
         obtain ⟨_, rfl, rfl⟩ := appends; intro old hOld; cases hOld)
  | merge target theirs merged objects =>
    simp only [plan] at planned
    split at planned
    · simp at planned
    · split at planned
      · simp at planned
      · split at planned
        · simp at planned
        · split at planned
          · simp only [Except.ok.injEq] at planned; subst planned; cases appends
          · split at planned
            · next forward =>
              split at planned
              · simp at planned
              · simp only [Except.ok.injEq] at planned; subst planned
                simp only [Finish.refWal.injEq, WalOp.advance.injEq] at appends
                obtain ⟨_, rfl, rfl⟩ := appends
                exact List.all_eq_true.mp forward
            · simp only [Except.ok.injEq] at planned; subst planned
              simp only [publish, Finish.refWal.injEq, WalOp.advance.injEq] at appends
              obtain ⟨_, rfl, rfl⟩ := appends
              intro old hOld
              rcases List.mem_append.mp hOld with hIn | hT
              · exact built.1 old hIn
              · rw [List.mem_singleton] at hT; subst hT; exact built.2
  | fold source target merged objects =>
    simp only [plan] at planned
    split at planned
    · simp at planned
    · split at planned
      · simp at planned
      · simp at planned
      · split at planned
        · simp at planned
        · simp only [Except.ok.injEq] at planned; subst planned
          simp only [publish, Finish.refWal.injEq, WalOp.advance.injEq] at appends
          obtain ⟨_, rfl, rfl⟩ := appends
          intro old hOld
          rcases List.mem_append.mp hOld with hT | hS
          · exact built.1 old hT
          · exact built.2 old hS
  | tag name commit =>
    simp only [plan] at planned
    repeat' split at planned
    all_goals first
      | (simp at planned; done)
      | (simp only [Except.ok.injEq] at planned; subst planned
         simp only [Finish.refWal.injEq, WalOp.advance.injEq] at appends
         obtain ⟨_, rfl, rfl⟩ := appends; intro old hOld; cases hOld)
  | delete target =>
    simp only [plan] at planned
    repeat' split at planned
    all_goals first
      | (simp at planned; done)
      | (simp only [Except.ok.injEq] at planned; subst planned; cases appends)
  | push target =>
    simp only [plan] at planned
    split at planned
    · simp at planned
    · exact transfer_descends planned appends
    · simp at planned
  | pull target =>
    simp only [plan] at planned
    split at planned
    · simp at planned
    · exact transfer_descends planned appends
    · simp at planned

theorem descends_truthful {τ : Type} {h : History.History τ} (sound : History.Sound h)
    {w : World Digest} {command : Command Digest} {s : Steps Digest} {ref : Name}
    {head : Digest} {parents : List Digest}
    (ancestry : ∀ a b, w.ancestor a b = History.descends h a b)
    (built : command.Built w) (planned : plan w command = .ok s)
    (appends : s.finishOp = .refWal ref (.advance head parents)) :
    ∀ old ∈ parents, old = head ∨ History.Ancestor h.store old head := by
  intro old hOld
  have reaches := plan_descends built planned appends old hOld
  exact (History.descends_iff sound).mp (ancestry old head ▸ reaches)

/-! ## WAL Keys -/

/-- The immutable WAL keys written by a domain effect in `domain` for `writer`. -/
def Effect.walKeys (domain : Domains.Domain) (writer : Bytes) (packId : List α → Digest)
    (packNonce : List α → Bytes) (seq : Name → Nat) (catSeq : Bytes → Bytes → Nat) :
    Effect α → List Wal.WalKey
  | .putDeltaPack _ members => [.deltaPack domain writer (packId members) (packNonce members)]
  | .putDeltaIndex _ members => [.deltaIndex domain writer (packId members) (packNonce members)]
  | .appendWal _ ref _ => [.segment domain writer (seq ref)]
  | .appendCatalogWal _ ns key _ => [.segment domain writer (catSeq ns key)]
  | _ => []

omit [DecidableEq α] in
/-- Every WAL key written by a procedure's effect belongs to the command's domain. -/
theorem Effect.walKeys_domain (domain : Domains.Domain) (writer : Bytes)
    (packId : List α → Digest) (packNonce : List α → Bytes) (seq : Name → Nat)
    (catSeq : Bytes → Bytes → Nat) (effect : Effect α) :
    ∀ key ∈ effect.walKeys domain writer packId packNonce seq catSeq, key.domain = domain := by
  cases effect <;> simp [Effect.walKeys, Wal.WalKey.domain]

omit [DecidableEq α] in
/-- Every WAL key written by a procedure's effect is strictly `.immutable`
(create-if-absent `If-None-Match: *`). -/
theorem Effect.walKeys_immutable (domain : Domains.Domain) (writer : Bytes)
    (packId : List α → Digest) (packNonce : List α → Bytes) (seq : Name → Nat)
    (catSeq : Bytes → Bytes → Nat) (effect : Effect α) :
    ∀ key ∈ effect.walKeys domain writer packId packNonce seq catSeq,
      key.keyClass = some .immutable := by
  cases effect <;> simp [Effect.walKeys, Wal.WalKey.keyClass]

/-! ## Store-level init and restore -/

/-- The requests of `terrane restore` on `Format.Keys.Key`. -/
def restore (fresh : Format.Records.StoreRecord) (tag : Nat)
    (tombstones : List (Domains.Domain × Digest × Bytes))
    (walTombstones : List (Domains.Domain × Bytes × Digest × Bytes) := [])
    (metaTombstones : List (Domains.Domain × Digest) := [])
    (walQuarantines : List (Domains.Domain × Bytes × Nat) := []) :
    List (Store.Request Format.Keys.Key Bytes) :=
  Format.Records.restore fresh tag tombstones walTombstones metaTombstones walQuarantines

/-- A restore on `Format.Keys.Key` addresses no key of any domain. -/
theorem restore_keys (fresh : Format.Records.StoreRecord) (tag : Nat)
    (tombstones : List (Domains.Domain × Digest × Bytes))
    (walTombstones : List (Domains.Domain × Bytes × Digest × Bytes) := [])
    (metaTombstones : List (Domains.Domain × Digest) := [])
    (walQuarantines : List (Domains.Domain × Bytes × Nat) := []) :
    ∀ request ∈ restore fresh tag tombstones walTombstones metaTombstones walQuarantines,
      request.key.domain? = none := by
  intro request mem
  simp only [restore, Format.Records.restore, Format.Records.tombstoneKeys,
    Format.Records.walTombstoneKeys, Format.Records.metaTombstoneKeys,
    Format.Records.walQuarantineKeys, List.mem_cons, List.mem_map, List.mem_append] at mem
  rcases mem with rfl | ⟨key, rfl | (((⟨entry, _, rfl⟩ | ⟨entry, _, rfl⟩) | ⟨entry, _, rfl⟩) | ⟨entry, _, rfl⟩), rfl⟩ <;> rfl

/-- Complete raw byte-keyed `terrane restore` sequence including per-domain
catalog compaction lease cleanup (`<domain>/leases/compact`), metadata
tombstone cleanup (`gc/trash-meta/`), and WAL quarantine cleanup
(`gc/quarantine-wal/`). -/
def restoreWithCatalog (fresh : Format.Records.StoreRecord) (tag : Nat)
    (tombstones : List (Domains.Domain × Digest × Bytes))
    (walTombstones : List (Domains.Domain × Bytes × Digest × Bytes) := [])
    (compactLeaseDomains : List Domains.Domain := [])
    (metaTombstones : List (Domains.Domain × Digest) := [])
    (walQuarantines : List (Domains.Domain × Bytes × Nat) := []) :
    List (Store.Request Bytes Bytes) :=
  Format.Records.restoreRaw fresh tag tombstones walTombstones compactLeaseDomains
    metaTombstones walQuarantines

theorem restoreWithCatalog_keys (fresh : Format.Records.StoreRecord) (tag : Nat)
    (tombstones : List (Domains.Domain × Digest × Bytes))
    (walTombstones : List (Domains.Domain × Bytes × Digest × Bytes))
    (compactLeaseDomains : List Domains.Domain)
    (metaTombstones : List (Domains.Domain × Digest) := [])
    (walQuarantines : List (Domains.Domain × Bytes × Nat) := []) :
    ∀ request ∈ restoreWithCatalog fresh tag tombstones walTombstones compactLeaseDomains
      metaTombstones walQuarantines,
      (∃ k : Format.Keys.Key, k.domain? = none ∧ request.key = Format.Keys.render k) ∨
      (∃ d ∈ compactLeaseDomains, request = .delete (Format.Keys.compactLeaseKey d)) := by
  intro request mem
  simp only [restoreWithCatalog, Format.Records.restoreRaw, List.mem_append, List.mem_map] at mem
  rcases mem with ⟨req, hReq, rfl⟩ | ⟨d, hd, rfl⟩
  · refine .inl ⟨req.key, restore_keys fresh tag tombstones walTombstones metaTombstones walQuarantines req hReq, ?_⟩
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

/-- One complete unified collector cycle (`Terrane.Collect.Catalog`):
1. **Early phase (mark + stage):** mark (`first`), tombstone candidate packs
   (`tombstonePack`), tombstone unreferenced metadata artifacts (`tombstoneMeta`),
   and quarantine stuck/corrupt/gapped WAL segments (`quarantineWal`). No
   deletion happens before the grace wait.
2. **Wait + re-mark:** `.tick tm.grace`, then `.mark epoch second`.
3. **Late phase (settle + reclaim):** settle candidate packs (`deletePack` /
   `restorePack`), settle candidate metadata artifacts (`deleteMeta` /
   `restoreMeta`), delete drained WAL segments (`deleteWal`), delete doomed
   quarantined WAL segments (`deleteQuarantinedWal`), delete expired superseded
   manifests (`deleteManifest`), prune drained token recalls (`pruneRecall`),
   and delete stale probe objects (`deleteProbe`). -/
def cycle (tm : Collect.Catalog.CatalogTiming) (epoch : Nat)
    (first : Collect.Catalog.CatalogMark ι α) (candidates : List ι)
    (second : Collect.Catalog.CatalogMark ι α) (doomed : ι → Bool)
    (drainedWals : List (Domains.Domain × Bytes × Nat) := [])
    (expiredManifests : List (Domains.Domain × Nat × Nat) := [])
    (metaCandidates : List Bytes := [])
    (metaDoomed : Bytes → Bool := fun _ => false)
    (stuckWals : List (Domains.Domain × Bytes × Nat) := [])
    (quarantinedDoomed : Domains.Domain × Bytes × Nat → Bool := fun _ => false)
    (pruneRecallDomains : List (Option Domains.Domain) := [])
    (staleProbes : List Bytes := []) :
    List (Collect.Catalog.CatalogEvent ι α) :=
  [.mark epoch first] ++
    candidates.map (.tombstonePack epoch) ++
    metaCandidates.map (.tombstoneMeta epoch) ++
    (stuckWals.map fun row => .quarantineWal epoch row.1 row.2.1 row.2.2) ++
    [.tick tm.grace, .mark epoch second] ++
    (candidates.map fun pack => if doomed pack then .deletePack epoch pack else .restorePack epoch pack) ++
    (metaCandidates.map fun key => if metaDoomed key then .deleteMeta epoch key else .restoreMeta epoch key) ++
    (drainedWals.map fun row => .deleteWal epoch row.1 row.2.1 row.2.2) ++
    ((stuckWals.filter quarantinedDoomed).map fun row => .deleteQuarantinedWal epoch row.1 row.2.1 row.2.2) ++
    (expiredManifests.map fun row => .deleteManifest epoch row.1 row.2.1 row.2.2) ++
    (pruneRecallDomains.map (.pruneRecall epoch)) ++
    (staleProbes.map (.deleteProbe epoch))

omit [DecidableEq α] in
/-- The cycle deletes NOTHING (no pack, no metadata artifact, no WAL segment,
no quarantined WAL, no manifest, no recall pruning, and no probe) before the
`tm.grace` wait and second mark; afterwards, every deleted pack was tombstoned
before the wait and found doomed, every deleted metadata artifact was tombstoned
before the wait and found doomed, every deleted quarantined WAL was quarantined
before the wait and found doomed, and every `deleteWal`, `deleteManifest`,
`pruneRecall`, and `deleteProbe` comes from its corresponding list. -/
theorem cycle_order (tm : Collect.Catalog.CatalogTiming) (epoch : Nat)
    (first : Collect.Catalog.CatalogMark ι α) (candidates : List ι)
    (second : Collect.Catalog.CatalogMark ι α) (doomed : ι → Bool)
    (drainedWals : List (Domains.Domain × Bytes × Nat) := [])
    (expiredManifests : List (Domains.Domain × Nat × Nat) := [])
    (metaCandidates : List Bytes := [])
    (metaDoomed : Bytes → Bool := fun _ => false)
    (stuckWals : List (Domains.Domain × Bytes × Nat) := [])
    (quarantinedDoomed : Domains.Domain × Bytes × Nat → Bool := fun _ => false)
    (pruneRecallDomains : List (Option Domains.Domain) := [])
    (staleProbes : List Bytes := []) :
    ∃ early late,
      cycle tm epoch first candidates second doomed drainedWals expiredManifests
          metaCandidates metaDoomed stuckWals quarantinedDoomed pruneRecallDomains staleProbes =
        early ++ .tick tm.grace :: .mark epoch second :: late ∧
      (∀ e pack, .deletePack e pack ∉ early) ∧
      (∀ e key, .deleteMeta e key ∉ early) ∧
      (∀ e d w seq, .deleteWal e d w seq ∉ early) ∧
      (∀ e d w seq, .deleteQuarantinedWal e d w seq ∉ early) ∧
      (∀ e d ce seq, .deleteManifest e d ce seq ∉ early) ∧
      (∀ e dom?, .pruneRecall e dom? ∉ early) ∧
      (∀ e key, .deleteProbe e key ∉ early) ∧
      (∀ e pack, .deletePack e pack ∈ late →
        e = epoch ∧ doomed pack = true ∧ .tombstonePack epoch pack ∈ early) ∧
      (∀ e key, .deleteMeta e key ∈ late →
        e = epoch ∧ metaDoomed key = true ∧ .tombstoneMeta epoch key ∈ early) ∧
      (∀ e d w seq, .deleteWal e d w seq ∈ late →
        e = epoch ∧ (d, w, seq) ∈ drainedWals) ∧
      (∀ e d w seq, .deleteQuarantinedWal e d w seq ∈ late →
        e = epoch ∧ quarantinedDoomed (d, w, seq) = true ∧
          .quarantineWal epoch d w seq ∈ early) ∧
      (∀ e d ce seq, .deleteManifest e d ce seq ∈ late →
        e = epoch ∧ (d, ce, seq) ∈ expiredManifests) ∧
      (∀ e dom?, .pruneRecall e dom? ∈ late →
        e = epoch ∧ dom? ∈ pruneRecallDomains) ∧
      (∀ e key, .deleteProbe e key ∈ late →
        e = epoch ∧ key ∈ staleProbes) := by
  refine ⟨[.mark epoch first] ++ candidates.map (.tombstonePack epoch) ++
      metaCandidates.map (.tombstoneMeta epoch) ++
      (stuckWals.map fun row => .quarantineWal epoch row.1 row.2.1 row.2.2),
    (candidates.map fun pack => if doomed pack then .deletePack epoch pack else .restorePack epoch pack) ++
      (metaCandidates.map fun key => if metaDoomed key then .deleteMeta epoch key else .restoreMeta epoch key) ++
      (drainedWals.map fun row => .deleteWal epoch row.1 row.2.1 row.2.2) ++
      ((stuckWals.filter quarantinedDoomed).map fun row => .deleteQuarantinedWal epoch row.1 row.2.1 row.2.2) ++
      (expiredManifests.map fun row => .deleteManifest epoch row.1 row.2.1 row.2.2) ++
      (pruneRecallDomains.map (.pruneRecall epoch)) ++
      (staleProbes.map (.deleteProbe epoch)),
    by simp [cycle, List.append_assoc], ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · intro e pack mem; simp at mem
  · intro e key mem; simp at mem
  · intro e d w seq mem; simp at mem
  · intro e d w seq mem; simp at mem
  · intro e d ce seq mem; simp at mem
  · intro e dom? mem; simp at mem
  · intro e key mem; simp at mem
  · intro e pack mem
    simp only [List.mem_append, List.mem_map] at mem
    rcases mem with (((((⟨candidate, inCandidates, same⟩ | ⟨_, _, hMeta⟩) | ⟨_, _, hW⟩) | ⟨_, _, hQ⟩) | ⟨_, _, hM⟩) | ⟨_, _, hR⟩) | ⟨_, _, hP⟩
    · split at same
      · next isDoomed => cases same; exact ⟨rfl, isDoomed, by simp [inCandidates]⟩
      · cases same
    · split at hMeta <;> cases hMeta
    · cases hW
    · cases hQ
    · cases hM
    · cases hR
    · cases hP
  · intro e key mem
    simp only [List.mem_append, List.mem_map] at mem
    rcases mem with (((((⟨_, _, same⟩ | ⟨mk, inMeta, hMeta⟩) | ⟨_, _, hW⟩) | ⟨_, _, hQ⟩) | ⟨_, _, hM⟩) | ⟨_, _, hR⟩) | ⟨_, _, hP⟩
    · split at same <;> cases same
    · split at hMeta
      · next isDoomed => cases hMeta; exact ⟨rfl, isDoomed, by simp [inMeta]⟩
      · cases hMeta
    · cases hW
    · cases hQ
    · cases hM
    · cases hR
    · cases hP
  · intro e d w seq mem
    simp only [List.mem_append, List.mem_map] at mem
    rcases mem with (((((⟨_, _, same⟩ | ⟨_, _, hMeta⟩) | ⟨row, hRow, hW⟩) | ⟨_, _, hQ⟩) | ⟨_, _, hM⟩) | ⟨_, _, hR⟩) | ⟨_, _, hP⟩
    · split at same <;> cases same
    · split at hMeta <;> cases hMeta
    · cases hW; exact ⟨rfl, hRow⟩
    · cases hQ
    · cases hM
    · cases hR
    · cases hP
  · intro e d w seq mem
    simp only [List.mem_append, List.mem_map, List.mem_filter] at mem
    rcases mem with (((((⟨_, _, same⟩ | ⟨_, _, hMeta⟩) | ⟨_, _, hW⟩) | ⟨row, ⟨hStuck, hDoom⟩, hQ⟩) | ⟨_, _, hM⟩) | ⟨_, _, hR⟩) | ⟨_, _, hP⟩
    · split at same <;> cases same
    · split at hMeta <;> cases hMeta
    · cases hW
    · cases hQ
      refine ⟨rfl, hDoom, ?_⟩
      simp only [List.mem_append, List.mem_map]
      exact .inr ⟨row, hStuck, rfl⟩
    · cases hM
    · cases hR
    · cases hP
  · intro e d ce seq mem
    simp only [List.mem_append, List.mem_map] at mem
    rcases mem with (((((⟨_, _, same⟩ | ⟨_, _, hMeta⟩) | ⟨_, _, hW⟩) | ⟨_, _, hQ⟩) | ⟨row, hRow, hM⟩) | ⟨_, _, hR⟩) | ⟨_, _, hP⟩
    · split at same <;> cases same
    · split at hMeta <;> cases hMeta
    · cases hW
    · cases hQ
    · cases hM; exact ⟨rfl, hRow⟩
    · cases hR
    · cases hP
  · intro e dom? mem
    simp only [List.mem_append, List.mem_map] at mem
    rcases mem with (((((⟨_, _, same⟩ | ⟨_, _, hMeta⟩) | ⟨_, _, hW⟩) | ⟨_, _, hQ⟩) | ⟨_, _, hM⟩) | ⟨d?, hD, hR⟩) | ⟨_, _, hP⟩
    · split at same <;> cases same
    · split at hMeta <;> cases hMeta
    · cases hW
    · cases hQ
    · cases hM
    · cases hR; exact ⟨rfl, hD⟩
    · cases hP
  · intro e key mem
    simp only [List.mem_append, List.mem_map] at mem
    rcases mem with (((((⟨_, _, same⟩ | ⟨_, _, hMeta⟩) | ⟨_, _, hW⟩) | ⟨_, _, hQ⟩) | ⟨_, _, hM⟩) | ⟨_, _, hR⟩) | ⟨k, hK, hP⟩
    · split at same <;> cases same
    · split at hMeta <;> cases hMeta
    · cases hW
    · cases hQ
    · cases hM
    · cases hR
    · cases hP; exact ⟨rfl, hK⟩

omit [DecidableEq α] in
/-- Every pack and metadata artifact the cycle tombstones is settled in the
second half (deleted if doomed, restored otherwise), every doomed quarantined
WAL is deleted in the second half, and every drained WAL, expired manifest,
recall-pruning domain, and stale probe is cleaned up in the second half. -/
theorem cycle_settles (tm : Collect.Catalog.CatalogTiming) (epoch : Nat)
    (first : Collect.Catalog.CatalogMark ι α) (candidates : List ι)
    (second : Collect.Catalog.CatalogMark ι α) (doomed : ι → Bool)
    (drainedWals : List (Domains.Domain × Bytes × Nat) := [])
    (expiredManifests : List (Domains.Domain × Nat × Nat) := [])
    (metaCandidates : List Bytes := [])
    (metaDoomed : Bytes → Bool := fun _ => false)
    (stuckWals : List (Domains.Domain × Bytes × Nat) := [])
    (quarantinedDoomed : Domains.Domain × Bytes × Nat → Bool := fun _ => false)
    (pruneRecallDomains : List (Option Domains.Domain) := [])
    (staleProbes : List Bytes := []) :
    let evs := cycle tm epoch first candidates second doomed drainedWals expiredManifests
      metaCandidates metaDoomed stuckWals quarantinedDoomed pruneRecallDomains staleProbes
    (∀ pack ∈ candidates,
      (doomed pack = true ∧ .deletePack epoch pack ∈ evs) ∨
      (doomed pack = false ∧ .restorePack epoch pack ∈ evs)) ∧
    (∀ key ∈ metaCandidates,
      (metaDoomed key = true ∧ .deleteMeta epoch key ∈ evs) ∨
      (metaDoomed key = false ∧ .restoreMeta epoch key ∈ evs)) ∧
    (∀ row ∈ drainedWals, .deleteWal epoch row.1 row.2.1 row.2.2 ∈ evs) ∧
    (∀ row ∈ stuckWals, quarantinedDoomed row = true →
      .deleteQuarantinedWal epoch row.1 row.2.1 row.2.2 ∈ evs) ∧
    (∀ row ∈ expiredManifests, .deleteManifest epoch row.1 row.2.1 row.2.2 ∈ evs) ∧
    (∀ dom? ∈ pruneRecallDomains, .pruneRecall epoch dom? ∈ evs) ∧
    (∀ key ∈ staleProbes, .deleteProbe epoch key ∈ evs) := by
  refine ⟨fun pack inCandidates => ?_, fun key inMeta => ?_, fun row hRow => ?_,
    fun row hStuck hDoom => ?_, fun row hRow => ?_, fun dom? hDom => ?_, fun key hKey => ?_⟩
  · cases isDoomed : doomed pack with
    | true =>
      refine .inl ⟨rfl, ?_⟩
      simp only [cycle, List.mem_append]
      exact .inl (.inl (.inl (.inl (.inl (.inl (.inr
        (List.mem_map.mpr ⟨pack, inCandidates, by simp [isDoomed]⟩)))))))
    | false =>
      refine .inr ⟨rfl, ?_⟩
      simp only [cycle, List.mem_append]
      exact .inl (.inl (.inl (.inl (.inl (.inl (.inr
        (List.mem_map.mpr ⟨pack, inCandidates, by simp [isDoomed]⟩)))))))
  · cases isDoomed : metaDoomed key with
    | true =>
      refine .inl ⟨rfl, ?_⟩
      simp only [cycle, List.mem_append]
      exact .inl (.inl (.inl (.inl (.inl (.inr
        (List.mem_map.mpr ⟨key, inMeta, by simp [isDoomed]⟩))))))
    | false =>
      refine .inr ⟨rfl, ?_⟩
      simp only [cycle, List.mem_append]
      exact .inl (.inl (.inl (.inl (.inl (.inr
        (List.mem_map.mpr ⟨key, inMeta, by simp [isDoomed]⟩))))))
  · simp only [cycle, List.mem_append]
    exact .inl (.inl (.inl (.inl (.inr (List.mem_map.mpr ⟨row, hRow, rfl⟩)))))
  · simp only [cycle, List.mem_append]
    exact .inl (.inl (.inl (.inr
      (List.mem_map.mpr ⟨row, List.mem_filter.mpr ⟨hStuck, hDoom⟩, rfl⟩))))
  · simp only [cycle, List.mem_append]
    exact .inl (.inl (.inr (List.mem_map.mpr ⟨row, hRow, rfl⟩)))
  · simp only [cycle, List.mem_append]
    exact .inl (.inr (List.mem_map.mpr ⟨dom?, hDom, rfl⟩))
  · simp only [cycle, List.mem_append]
    exact .inr (List.mem_map.mpr ⟨key, hKey, rfl⟩)

end Cycle

end Terrane.Procedure
