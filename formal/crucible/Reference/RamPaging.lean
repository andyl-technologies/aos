import Crucible.Vm.RamPaging
import Reference.Json
import Reference.Protocol
import Reference.Run

/-!
# Reference command `"ram-paging"` and live oracle `"ram-paging"`

Provides:
* Vector command `"ram-paging"` replaying events against
  `Crucible.Vm.RamPaging.machineWith rules`.
* Live stateful `OracleModel` (`"ram-paging"`, required channel `ram_paging`)
  for `crucible-model serve` and `crucible-model check-trace`, accepting:
  - Abstract `"op"` events (`set_paused`, `write_page`, `sync_backing`,
    `evict_page`, `restore_page`).
  - Live `FormalTraceEvent` records:
    * `"kind": "ram_paging_pass"` `{ node_id, paused, backing_written, evicted_pages, resident_pages }`
    * `"kind": "memory_budget_delta"` `{ node_id, used_permits, max_permits }`
-/

open Lean
open Crucible.Vm.RamPaging

namespace Reference.RamPaging

/-- Canonical refusal name for `RamPaging.Refusal`. -/
def refusalName : Refusal → String
  | .outOfRange => "out_of_range"
  | .notPaused => "not_paused"
  | .evictedPagesRemain => "evicted_pages_remain"
  | .pageNotResident => "page_not_resident"
  | .pageAlreadyResident => "page_already_resident"
  | .backingNotSynced => "backing_not_synced"
  | .budgetExhausted => "budget_exhausted"

/-- Parses `RamPaging.Rules` from config JSON. -/
def parseRules (j : Json) : Rules :=
  { requirePausedForEvict := fieldOr Bool j "require_paused_for_evict" true
    requireBackingWriteBeforeDontneed :=
      fieldOr Bool j "require_backing_write_before_dontneed" true }

/-- Parses initial `RamPaging.State` from config JSON. -/
def parseInitState (j : Json) : State :=
  let total := fieldOr Nat j "total_pages" 4
  let maxP := fieldOr Nat j "max_permits" total
  State.init total maxP

/-- Parses one abstract `RamPaging.Event` from JSON. -/
def parseEvent (j : Json) : Except String Event := do
  let op ← field String j "op"
  match op with
  | "set_paused" =>
    let p ← field Bool j "paused"
    return .setPaused p
  | "write_page" =>
    let idx ← field Nat j "page_index"
    return .writePage idx
  | "sync_backing" =>
    let idx ← field Nat j "page_index"
    return .syncBacking idx
  | "evict_page" =>
    let idx ← field Nat j "page_index"
    return .evictPage idx
  | "restore_page" =>
    let idx ← field Nat j "page_index"
    return .restorePage idx
  | other => .error s!"unknown ram-paging op '{other}'"

/-- Encodes one `PageSlot` as JSON. -/
def pageSlotJson (p : PageSlot) : Json :=
  Json.mkObj
    [("resident", Json.bool p.resident),
     ("dirty", Json.bool p.dirty),
     ("backed", Json.bool p.backed)]

/-- Encodes `RamPaging.State` as JSON. -/
def stateJson (s : State) : Json :=
  Json.mkObj
    [("total_pages", Json.num s.totalPages),
     ("paused", Json.bool s.paused),
     ("resident_pages", Json.num (residentCount s.pages)),
     ("evicted_pages", Json.num (evictedCount s.pages)),
     ("used_permits", Json.num s.usedPermits),
     ("max_permits", Json.num s.maxPermits),
     ("lost_dirty_pages", Json.num s.lostDirtyPages),
     ("unpaused_evictions", Json.num s.unpausedEvictions),
     ("pages", listJson pageSlotJson s.pages)]

private def verdictJson : Option Refusal → Json
  | none => Json.mkObj [("accepted", Json.bool true)]
  | some r => Json.mkObj [("accepted", Json.bool false), ("reason", Json.str (refusalName r))]

/-- Vector command runner for `"ram-paging"`. -/
def run (input : Json) : Except String Json := do
  let rules := parseRules input
  let initSt := parseInitState input
  let events ← (items input "steps").mapM parseEvent
  let m := machineWith rules
  let (verdicts, finalState) := m.replay initSt events
  return Json.mkObj
    [("steps", listJson verdictJson verdicts),
     ("state", stateJson finalState)]

/-- Vector commands exported by `Reference.RamPaging`. -/
def commands : List Reference.Command :=
  [("ram-paging", run)]

/-! ## Live trace translation (`ram_paging_pass`, `memory_budget_delta`) -/

/-- Live oracle session state pairing the abstract `RamPaging.State` with live
budget tracking observed from `memory_budget_delta` and `ram_paging_pass`. -/
private structure LiveSessionState where
  rules : Rules
  core : State
  budgetObserved : Bool
  liveUsedPermits : Nat
  liveMaxPermits : Nat
  liveEvictedPages : Nat
  liveResidentPages : Nat
  livePaused : Bool
  livePasses : Nat

private def LiveSessionState.init (cfg : Json) : LiveSessionState :=
  let core := parseInitState cfg
  { rules := parseRules cfg
    core := core
    budgetObserved := (fieldOpt Nat cfg "max_permits").isSome
    liveUsedPermits := core.usedPermits
    liveMaxPermits := core.maxPermits
    liveEvictedPages := 0
    liveResidentPages := core.totalPages
    livePaused := core.paused
    livePasses := 0 }

private def LiveSessionState.toJson (s : LiveSessionState) : Json :=
  Json.mkObj
    [("paused", Json.bool s.livePaused),
     ("resident_pages", Json.num s.liveResidentPages),
     ("evicted_pages", Json.num s.liveEvictedPages),
     ("used_permits", Json.num s.liveUsedPermits),
     ("max_permits", Json.num s.liveMaxPermits),
     ("passes", Json.num s.livePasses),
     ("lost_dirty_pages", Json.num s.core.lostDirtyPages),
     ("unpaused_evictions", Json.num s.core.unpausedEvictions),
     ("core", stateJson s.core)]

/-- Validates and applies one live `FormalTraceEvent` (`ram_paging_pass` or
`memory_budget_delta`). Fails closed on unpaused eviction, eviction without
backing writeback, zero budget capacity, or `used_permits > max_permits`. -/
private def stepLiveTraceEvent (st : LiveSessionState) (ev : Json) :
    Except String (Bool × Option String × LiveSessionState) := do
  let kind ← field String ev "kind"
  match kind with
  | "ram_paging_pass" =>
    let _nodeId ← field String ev "node_id"
    let paused ← field Bool ev "paused"
    let backingWritten ← field Bool ev "backing_written"
    let evictedPages ← field Nat ev "evicted_pages"
    let residentPages ← field Nat ev "resident_pages"
    -- Fail closed: eviction requires paused boundary.
    if evictedPages > 0 && st.rules.requirePausedForEvict && !paused then
      return (false, some "not_paused", st)
    -- Fail closed: MADV_DONTNEED requires backing-file writeback first.
    if evictedPages > 0 && st.rules.requireBackingWriteBeforeDontneed && !backingWritten then
      return (false, some "backing_not_synced", st)
    -- Fail closed: resident pages cannot exceed observed budget ceiling.
    if st.budgetObserved && residentPages > st.liveMaxPermits then
      return (false, some "budget_exhausted", st)
    let nextMax := if st.budgetObserved then st.liveMaxPermits else max st.liveMaxPermits residentPages
    let nextSt : LiveSessionState :=
      { st with
        livePaused := paused
        liveEvictedPages := evictedPages
        liveResidentPages := residentPages
        liveUsedPermits := residentPages
        liveMaxPermits := nextMax
        livePasses := st.livePasses + 1 }
    return (true, none, nextSt)
  | "memory_budget_delta" =>
    let _nodeId ← field String ev "node_id"
    let usedPermits ← field Nat ev "used_permits"
    let maxPermits ← field Nat ev "max_permits"
    if maxPermits == 0 then
      return (false, some "zero_budget_capacity", st)
    if usedPermits > maxPermits then
      return (false, some "budget_exhausted", st)
    let nextSt : LiveSessionState :=
      { st with
        budgetObserved := true
        liveUsedPermits := usedPermits
        liveMaxPermits := maxPermits }
    return (true, none, nextSt)
  | other => .error s!"unknown live ram-paging event kind '{other}'"

/-- Stateful oracle backend for `"ram-paging"` (`required_channels: [ram_paging]`). -/
def oracleModel : Reference.Protocol.OracleModel where
  name := "ram-paging"
  oracleId := "crucible-model/ram-paging"
  oracleDigest := "crucible-model:v1:ram-paging"
  requiredChannels := [{ channel := .ramPaging, minPayloadCapBytes := 0 }]
  optionalChannels := []
  supportsGuidance := false
  create := fun cfg => do
    let ref ← IO.mkRef (LiveSessionState.init cfg, (0 : Nat))
    return .ok
      { stepCount := do
          let (_, c) ← ref.get
          return c
        reset := fun rcfg => do
          ref.set (LiveSessionState.init rcfg, 0)
          return .ok ()
        step := fun evJson => do
          let (st, count) ← ref.get
          if (fieldOpt String evJson "kind").isSome then
            match stepLiveTraceEvent st evJson with
            | .error msg => return .error msg
            | .ok (ok, r?, nextSt) =>
              ref.set (nextSt, if ok then count + 1 else count)
              return .ok (ok, r?)
          else
            match parseEvent evJson with
            | .error msg => return .error msg
            | .ok ev =>
              let m := machineWith st.rules
              match m.attempt st.core ev with
              | (none, nextCore) =>
                let nextSt : LiveSessionState :=
                  { st with
                    core := nextCore
                    livePaused := nextCore.paused
                    liveResidentPages := residentCount nextCore.pages
                    liveEvictedPages := evictedCount nextCore.pages
                    liveUsedPermits := nextCore.usedPermits
                    liveMaxPermits := nextCore.maxPermits }
                ref.set (nextSt, count + 1)
                return .ok (true, none)
              | (some r, _) =>
                return .ok (false, some (refusalName r))
        stateJson := do
          let (st, _) ← ref.get
          return st.toJson }

end Reference.RamPaging
