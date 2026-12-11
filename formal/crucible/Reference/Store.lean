import Crucible.Authority
import Crucible.Store
import Reference.Json
import Reference.Protocol
import Reference.Run

/-!
# Reference command `"store"` and live oracle `"storage-gc"`

Provides:
* Vector command `"store"` covering `Crucible.Store` (CoW `BTreeIndex`
  compaction crash-prefix safety, `WriteBackJournal` children-before-journal,
  non-aliasing fenced physical repair, `PageGranularRamStore`
  flush-before-manifest, and weakened counterexamples).
* Live stateful `OracleModel` (`"storage-gc"`, required channel `storage_gc`)
  accepting abstract `"op"` commands and live `FormalTraceEvent` records:
  - `"kind": "store_compaction_transition"` `{ store_id, phase, epoch, crash_safe }`
  - `"kind": "campaign_gc_tier_transition"` `{ campaign_id, tier, phase, swept_objects }`
-/

open Lean

namespace Reference.Store

private def idToString (j : Json) (key : String) : Except String String :=
  match j.getObjVal? key with
  | .ok (.str s) => .ok s
  | .ok (.num n) => .ok (toString n)
  | .ok other => .error s!"field '{key}' expected string or number, got {other.compress}"
  | .error e => .error e

private def setAssoc {α : Type} (key : String) (val : α) : List (String × α) → List (String × α)
  | [] => [(key, val)]
  | (k, v) :: rest => if k == key then (key, val) :: rest else (k, v) :: setAssoc key val rest

/-! ## Store codecs -/

private def compactionPhaseName : Crucible.Store.CompactionPhase → String
  | .idle => "idle"
  | .staging => "staging"
  | .pagesSynced => "pages_synced"

private def storeRefusalName : Crucible.Store.Refusal → String
  | .compactionAlreadyActive => "compaction_already_active"
  | .noStagedCompaction => "no_staged_compaction"
  | .pagesNotSynced => "pages_not_synced"
  | .missingJournalChild => "missing_journal_child"
  | .aliasedRepairEndpoints => "aliased_repair_endpoints"
  | .repairSourceMissing => "repair_source_missing"
  | .unflushedRamPage => "unflushed_ram_page"

private def parseStoreEvent (j : Json) : Except String Crucible.Store.Event := do
  let op ← field String j "op"
  match op with
  | "begin_compact" => return .beginCompact
  | "sync_compacted_pages" => return .syncCompactedPages
  | "swap_btree_root" => return .swapBtreeRoot
  | "crash_before_root_swap" => return .crashBeforeRootSwap
  | "persist_object" => return .persistObject (nat j "object_id")
  | "append_write_back" =>
    let objId := nat j "object_id"
    let children := fieldOr (List Nat) j "children" []
    return .appendWriteBack objId children
  | "repair_physical" =>
    let src : Crucible.Store.PhysicalNode :=
      { nodeId := nat j "src_node_id", storageIdentity := nat j "src_storage_id" }
    let dst : Crucible.Store.PhysicalNode :=
      { nodeId := nat j "dst_node_id", storageIdentity := nat j "dst_storage_id" }
    return .repairPhysical src dst (nat j "object_id")
  | "flush_ram_page" => return .flushRamPage (nat j "page_id")
  | "publish_ram_manifest" =>
    let manifestId := nat j "manifest_id"
    let pageIds := fieldOr (List Nat) j "page_ids" []
    return .publishRamManifest manifestId pageIds
  | other => .error s!"unknown store op '{other}'"

private def storeStateJson (s : Crucible.Store.State) : Json :=
  Json.mkObj
    [("compaction_phase", Json.str (compactionPhaseName s.compactionPhase)),
     ("committed_root_gen", Json.num s.committedRootGen),
     ("staged_gen", optJson Json.num s.stagedGen),
     ("committed_root_synced", Json.bool (s.syncedBtreeGens.contains s.committedRootGen)),
     ("journal_entries", Json.num s.journalEntries.length),
     ("all_journal_children_present",
       Json.bool (s.journalEntries.all (fun e => Crucible.Store.allPresent s.persistedObjects e.children))),
     ("repairs_completed", Json.num s.repairsCompleted),
     ("aliased_repairs", Json.num s.aliasedRepairs),
     ("published_manifests", Json.num s.publishedManifests.length),
     ("all_manifest_pages_flushed",
       Json.bool (s.publishedManifests.all (fun m => Crucible.Store.allPresent s.flushedRamPages m.pageIds)))]

/-! ## Vector command `"store"` -/

/-- Vector command runner for `"store"`. -/
def run (input : Json) : Except String Json := do
  let rules : Crucible.Store.Rules :=
    { requireWriteBeforeRootSwap := fieldOr Bool input "require_write_before_root_swap" true
      requireChildrenBeforeJournal := fieldOr Bool input "require_children_before_journal" true
      rejectAliasedRepair := fieldOr Bool input "reject_aliased_repair" true
      requireFlushBeforeManifest := fieldOr Bool input "require_flush_before_manifest" true }
  let events ← (items input "steps").mapM parseStoreEvent
  let m := Crucible.Store.machineWith rules
  let (verdicts, finalState) := m.replay Crucible.Store.State.init events
  let vJson : Option Crucible.Store.Refusal → Json
    | none => Json.mkObj [("accepted", Json.bool true)]
    | some r => Json.mkObj [("accepted", Json.bool false), ("reason", Json.str (storeRefusalName r))]
  return Json.mkObj
    [("steps", listJson vJson verdicts),
     ("state", storeStateJson finalState)]

/-- Vector commands exported by `Reference.Store`. -/
def commands : List Reference.Command :=
  [("store", run)]

/-! ## Live stateful `"storage-gc"` `OracleModel` -/

private def parseGcTierFromJson (j : Json) (key : String) : Except String Crucible.Authority.GcLockTier :=
  match j.getObjVal? key with
  | .ok (.num n) =>
    match fromJson? (α := Nat) (.num n) with
    | .ok 1 => .ok .refNamespace
    | .ok 2 => .ok .exactPins
    | .ok 3 => .ok .assignmentLedger
    | .ok 4 => .ok .hotCheckpointFallbacks
    | .ok 5 => .ok .writeBackTransfers
    | .ok 6 => .ok .physicalLeaves
    | .ok 7 => .ok .cacheSourcePairs
    | _ => .error s!"invalid gc tier number '{n}'"
  | .ok (.str s) =>
    match s with
    | "ref_namespace" | "refs" | "tier1" => .ok .refNamespace
    | "exact_pins" | "pins" | "tier2" => .ok .exactPins
    | "assignment_ledger" | "ledger" | "tier3" => .ok .assignmentLedger
    | "hot_checkpoint_fallbacks" | "hot_fallbacks" | "tier4" => .ok .hotCheckpointFallbacks
    | "write_back_transfers" | "transfers" | "tier5" => .ok .writeBackTransfers
    | "physical_leaves" | "leaves" | "tier6" => .ok .physicalLeaves
    | "cache_source_pairs" | "cache_pairs" | "tier7" => .ok .cacheSourcePairs
    | other => .error s!"unknown gc tier '{other}'"
  | .ok other => .error s!"field '{key}' expected tier number or string, got {other.compress}"
  | .error e => .error e

private def gcPhaseName : Crucible.Authority.GcJournalPhase → String
  | .idle => "idle"
  | .planned => "planned"
  | .applying => "applying"
  | .complete => "complete"
  | .cancelled => "cancelled"

private structure LiveStorageGcState where
  storeRules : Crucible.Store.Rules
  gcRules : Crucible.Authority.Rules
  stores : List (String × Crucible.Store.State)
  campaigns : List (String × Crucible.Authority.State)
  defaultStore : Crucible.Store.State
  defaultGc : Crucible.Authority.State
  totalSweptObjects : Nat

private def LiveStorageGcState.init (cfg : Json) : LiveStorageGcState where
  storeRules :=
    { requireWriteBeforeRootSwap := fieldOr Bool cfg "require_write_before_root_swap" true
      requireChildrenBeforeJournal := fieldOr Bool cfg "require_children_before_journal" true
      rejectAliasedRepair := fieldOr Bool cfg "reject_aliased_repair" true
      requireFlushBeforeManifest := fieldOr Bool cfg "require_flush_before_manifest" true }
  gcRules :=
    { forbidResumeApplyingGc := fieldOr Bool cfg "forbid_resume_applying_gc" true
      enforceGcLockOrder := fieldOr Bool cfg "enforce_gc_lock_order" true }
  stores := []
  campaigns := []
  defaultStore := Crucible.Store.State.init
  defaultGc := Crucible.Authority.State.init 0
  totalSweptObjects := 0

private def LiveStorageGcState.toJson (s : LiveStorageGcState) : Json :=
  Json.mkObj
    [("default_store", storeStateJson s.defaultStore),
     ("default_gc_phase", Json.str (gcPhaseName s.defaultGc.gcPhase)),
     ("default_gc_max_tier", Json.num s.defaultGc.gcMaxLockTier),
     ("tracked_stores", Json.num s.stores.length),
     ("tracked_campaigns", Json.num s.campaigns.length),
     ("total_swept_objects", Json.num s.totalSweptObjects)]

private def stepLiveStorageGcEvent (s : LiveStorageGcState) (ev : Json) :
    Except String (Bool × Option String × LiveStorageGcState) := do
  let kind ← field String ev "kind"
  let storeM := Crucible.Store.machineWith s.storeRules
  let gcM := Crucible.Authority.machineWith s.gcRules
  match kind with
  | "store_compaction_transition" =>
    let storeId ← idToString ev "store_id"
    let phase ← field String ev "phase"
    let epoch ← field Nat ev "epoch"
    let crashSafe ← field Bool ev "crash_safe"
    if !crashSafe then
      return (false, some "compaction_not_crash_safe", s)
    let cur := (s.stores.lookup storeId).getD Crucible.Store.State.init
    if epoch < cur.committedRootGen then
      return (false, some "epoch_regression", s)
    let stEv : Except String Crucible.Store.Event :=
      match phase with
      | "begin" | "staging" | "begin_compact" => .ok .beginCompact
      | "pages_synced" | "synced" | "sync_compacted_pages" => .ok .syncCompactedPages
      | "swapped" | "committed" | "swap_btree_root" => .ok .swapBtreeRoot
      | "crash" | "crash_before_root_swap" | "aborted" => .ok .crashBeforeRootSwap
      | other => .error s!"unknown store_compaction_transition phase '{other}'"
    match stEv with
    | .error msg => .error msg
    | .ok e =>
      match storeM.attempt cur e with
      | (some r, _) => return (false, some (storeRefusalName r), s)
      | (none, nextSt) =>
        let nextStores := setAssoc storeId nextSt s.stores
        return (true, none, { s with stores := nextStores, defaultStore := nextSt })
  | "campaign_gc_tier_transition" =>
    let campaignId ← idToString ev "campaign_id"
    let phase ← field String ev "phase"
    let sweptObjects ← field Nat ev "swept_objects"
    let cur := (s.campaigns.lookup campaignId).getD (Crucible.Authority.State.init 0)
    match phase with
    | "planned" | "plan" =>
      if cur.gcPhase != .planned then
        match gcM.attempt cur .planGc with
        | (some _, _) => return (false, some "gc_invalid_phase", s)
        | (none, planned) =>
          let nextC := setAssoc campaignId planned s.campaigns
          return (true, none, { s with campaigns := nextC, defaultGc := planned })
      else
        let tier ← parseGcTierFromJson ev "tier"
        match gcM.attempt cur (.acquireGcTier tier) with
        | (some .gcLockOrderViolation, _) => return (false, some "gc_lock_order_violation", s)
        | (some _, _) => return (false, some "gc_invalid_phase", s)
        | (none, nextGc) =>
          let nextC := setAssoc campaignId nextGc s.campaigns
          return (true, none, { s with campaigns := nextC, defaultGc := nextGc })
    | "lock_tier" | "fenced" | "acquire_tier" =>
      let tier ← parseGcTierFromJson ev "tier"
      match gcM.attempt cur (.acquireGcTier tier) with
      | (some .gcLockOrderViolation, _) => return (false, some "gc_lock_order_violation", s)
      | (some _, _) => return (false, some "gc_invalid_phase", s)
      | (none, nextGc) =>
        let nextC := setAssoc campaignId nextGc s.campaigns
        return (true, none, { s with campaigns := nextC, defaultGc := nextGc })
    | "applying" | "begin_apply" =>
      if cur.gcPhase == .applying && cur.gcApplyingInterrupted then
        match gcM.attempt cur .resumeInterruptedGcApply with
        | (some _, _) => return (false, some "gc_applying_non_resumable", s)
        | (none, nextGc) =>
          let nextC := setAssoc campaignId nextGc s.campaigns
          return (true, none,
            { s with
              campaigns := nextC
              defaultGc := nextGc
              totalSweptObjects := s.totalSweptObjects + sweptObjects })
      else
        -- Journal-level transitions (`tier == 0`) enter `applying` after the daemon
        -- has internally acquired all 7 lock tiers; explicit tier-level traces
        -- (`tier > 0`) must have already locked through tier 7.
        let tierNum := nat ev "tier"
        let preparedCur :=
          if tierNum == 0 && (cur.gcPhase == .idle || cur.gcPhase == .complete || cur.gcPhase == .cancelled) then
            let p1 := (gcM.attempt cur .planGc).2
            (gcM.attempt p1 (.acquireGcTier .cacheSourcePairs)).2
          else if tierNum == 0 && cur.gcPhase == .planned && cur.gcMaxLockTier == 0 then
            (gcM.attempt cur (.acquireGcTier .cacheSourcePairs)).2
          else cur
        match gcM.attempt preparedCur .beginGcApply with
        | (some .gcIncompleteLockFences, _) => return (false, some "gc_incomplete_lock_fences", s)
        | (some _, _) => return (false, some "gc_invalid_phase", s)
        | (none, nextGc) =>
          let nextC := setAssoc campaignId nextGc s.campaigns
          return (true, none,
            { s with
              campaigns := nextC
              defaultGc := nextGc
              totalSweptObjects := s.totalSweptObjects + sweptObjects })
    | "cancelled" | "cancel" =>
      if cur.gcPhase == .idle || cur.gcPhase == .planned || cur.gcPhase == .cancelled then
        let nextGc := { cur with gcPhase := .cancelled, gcMaxLockTier := 0, gcApplyingInterrupted := false }
        let nextC := setAssoc campaignId nextGc s.campaigns
        return (true, none, { s with campaigns := nextC, defaultGc := nextGc })
      else
        return (false, some "gc_invalid_phase", s)
    | "interrupted" =>
      match gcM.attempt cur .interruptGcApply with
      | (some _, _) => return (false, some "gc_invalid_phase", s)
      | (none, nextGc) =>
        let nextC := setAssoc campaignId nextGc s.campaigns
        return (true, none, { s with campaigns := nextC, defaultGc := nextGc })
    | "complete" | "completed" =>
      match gcM.attempt cur .completeGcApply with
      | (some .gcApplyingNonResumable, _) => return (false, some "gc_applying_non_resumable", s)
      | (some _, _) => return (false, some "gc_invalid_phase", s)
      | (none, nextGc) =>
        let nextC := setAssoc campaignId nextGc s.campaigns
        return (true, none,
          { s with
            campaigns := nextC
            defaultGc := nextGc
            totalSweptObjects := s.totalSweptObjects + sweptObjects })
    | "reset" | "fresh_plan" =>
      match gcM.attempt cur .resetFreshGcPlan with
      | (some _, _) => return (false, some "gc_invalid_phase", s)
      | (none, nextGc) =>
        let nextC := setAssoc campaignId nextGc s.campaigns
        return (true, none, { s with campaigns := nextC, defaultGc := nextGc })
    | other => .error s!"unknown campaign_gc_tier_transition phase '{other}'"
  | other => .error s!"unknown live storage-gc event kind '{other}'"

private def stepAbstractStorageGcEvent (s : LiveStorageGcState) (ev : Json) :
    Except String (Bool × Option String × LiveStorageGcState) := do
  let op ← field String ev "op"
  let gcM := Crucible.Authority.machineWith s.gcRules
  match op with
  | "plan_gc" =>
    match gcM.attempt s.defaultGc .planGc with
    | (none, nextGc) => return (true, none, { s with defaultGc := nextGc })
    | (some _, _) => return (false, some "gc_invalid_phase", s)
  | "acquire_gc_tier" =>
    let tier ← parseGcTierFromJson ev "tier"
    match gcM.attempt s.defaultGc (.acquireGcTier tier) with
    | (none, nextGc) => return (true, none, { s with defaultGc := nextGc })
    | (some .gcLockOrderViolation, _) => return (false, some "gc_lock_order_violation", s)
    | (some _, _) => return (false, some "gc_invalid_phase", s)
  | "begin_gc_apply" =>
    match gcM.attempt s.defaultGc .beginGcApply with
    | (none, nextGc) => return (true, none, { s with defaultGc := nextGc })
    | (some .gcIncompleteLockFences, _) => return (false, some "gc_incomplete_lock_fences", s)
    | (some _, _) => return (false, some "gc_invalid_phase", s)
  | "interrupt_gc_apply" =>
    match gcM.attempt s.defaultGc .interruptGcApply with
    | (none, nextGc) => return (true, none, { s with defaultGc := nextGc })
    | (some _, _) => return (false, some "gc_invalid_phase", s)
  | "resume_interrupted_gc_apply" =>
    match gcM.attempt s.defaultGc .resumeInterruptedGcApply with
    | (none, nextGc) => return (true, none, { s with defaultGc := nextGc })
    | (some .gcApplyingNonResumable, _) => return (false, some "gc_applying_non_resumable", s)
    | (some _, _) => return (false, some "gc_invalid_phase", s)
  | "complete_gc_apply" =>
    match gcM.attempt s.defaultGc .completeGcApply with
    | (none, nextGc) => return (true, none, { s with defaultGc := nextGc })
    | (some .gcApplyingNonResumable, _) => return (false, some "gc_applying_non_resumable", s)
    | (some _, _) => return (false, some "gc_invalid_phase", s)
  | "reset_fresh_gc_plan" =>
    match gcM.attempt s.defaultGc .resetFreshGcPlan with
    | (none, nextGc) => return (true, none, { s with defaultGc := nextGc })
    | (some _, _) => return (false, some "gc_invalid_phase", s)
  | _ =>
    let e ← parseStoreEvent ev
    let m := Crucible.Store.machineWith s.storeRules
    match m.attempt s.defaultStore e with
    | (none, nextSt) => return (true, none, { s with defaultStore := nextSt })
    | (some r, _) => return (false, some (storeRefusalName r), s)

/-- Stateful oracle backend for `"storage-gc"` (`required_channels: [storage_gc]`). -/
def oracleModel : Reference.Protocol.OracleModel where
  name := "storage-gc"
  oracleId := "crucible-model/storage-gc"
  oracleDigest := "crucible-model:v1:storage-gc"
  requiredChannels := [{ channel := .storageGc, minPayloadCapBytes := 0 }]
  optionalChannels := []
  supportsGuidance := false
  create := fun cfg => do
    let ref ← IO.mkRef (LiveStorageGcState.init cfg, (0 : Nat))
    return .ok
      { stepCount := do
          let (_, c) ← ref.get
          return c
        reset := fun rcfg => do
          ref.set (LiveStorageGcState.init rcfg, 0)
          return .ok ()
        step := fun evJson => do
          let (st, count) ← ref.get
          let res :=
            if (fieldOpt String evJson "kind").isSome then
              stepLiveStorageGcEvent st evJson
            else
              stepAbstractStorageGcEvent st evJson
          match res with
          | .error msg => return .error msg
          | .ok (accepted, refusal?, nextSt) =>
            ref.set (nextSt, if accepted then count + 1 else count)
            return .ok (accepted, refusal?)
        stateJson := do
          let (st, _) ← ref.get
          return st.toJson }

end Reference.Store
