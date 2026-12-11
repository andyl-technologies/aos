/-!
# Trace channels, trace profiles, and fail-closed coverage checks

Crucible's formal trace verification and debugging surface organizes runtime
observations into 14 typed channels (`TraceChannel`) grouped into 8 operator
profiles (`TraceProfile`). Any oracle or verification pass declares the list of
`ChannelRequirement`s it needs — both channel presence and minimum per-event
payload capture cap — and `validateCoverage` fails closed when a `TraceConfig`
omits a required channel or truncates payloads below the required cap.

## Theorems

* `TraceChannel.all_nodup`: all 14 trace channels are distinct.
* `TraceChannel.name_injective`: every channel has a unique wire name.
* `validateCoverage_rejects_missing_required`: missing any required channel
  causes `validateCoverage` to fail.
* `validateCoverage_rejects_insufficient_payload_cap`: a payload cap strictly
  below any requirement's minimum causes `validateCoverage` to fail.
* `validateCoverage_ok_iff`: `validateCoverage` succeeds iff every required
  channel is enabled and the payload cap satisfies every requirement.
* `fullDebug_covers_all_channels`: the `fullDebug` profile enables all 14
  channels.
-/

namespace Crucible.Core.Trace

/-- The 14 structured runtime trace channels of Crucible. -/
inductive TraceChannel where
  /-- Whole-world activation barrier and rollback transitions. -/
  | barrier
  /-- Node and session lifecycle transitions. -/
  | lifecycle
  /-- Hot-fork and exact checkpoint capture/restore events. -/
  | hotForkCkpt
  /-- Bounded host RAM paging and eviction events. -/
  | ramPaging
  /-- Content-addressed storage and GC sweep events. -/
  | storageGc
  /-- Campaign coordinator, planner, and executor decisions. -/
  | campaign
  /-- Shared-memory ring and record/replay transport events. -/
  | shmemRr
  /-- Authoritative scheduler quantum and ceiling publications. -/
  | scheduler
  /-- Deterministic network frame routing and delivery events. -/
  | netFrames
  /-- Deterministic block and 9p disk I/O events. -/
  | diskIo
  /-- Signal-driven fault bindings and injected fault effects. -/
  | faultSignal
  /-- Trigger conditions and event-graph firings. -/
  | triggers
  /-- Guest white-box doorbell markers. -/
  | guestMarkers
  /-- Exploration search-graph frontier and branch events. -/
  | searchGraph
  deriving DecidableEq, Repr

namespace TraceChannel

/-- Complete ordered list of all 14 trace channels. -/
def all : List TraceChannel :=
  [.barrier, .lifecycle, .hotForkCkpt, .ramPaging, .storageGc, .campaign,
   .shmemRr, .scheduler, .netFrames, .diskIo, .faultSignal, .triggers,
   .guestMarkers, .searchGraph]

/-- Canonical wire name for each channel. -/
def name : TraceChannel → String
  | .barrier => "barrier"
  | .lifecycle => "lifecycle"
  | .hotForkCkpt => "hot_fork_ckpt"
  | .ramPaging => "ram_paging"
  | .storageGc => "storage_gc"
  | .campaign => "campaign"
  | .shmemRr => "shmem_rr"
  | .scheduler => "scheduler"
  | .netFrames => "net_frames"
  | .diskIo => "disk_io"
  | .faultSignal => "fault_signal"
  | .triggers => "triggers"
  | .guestMarkers => "guest_markers"
  | .searchGraph => "search_graph"

/-- Parses a wire name into a `TraceChannel`. -/
def ofName? : String → Option TraceChannel
  | "barrier" => some .barrier
  | "lifecycle" => some .lifecycle
  | "hot_fork_ckpt" => some .hotForkCkpt
  | "ram_paging" => some .ramPaging
  | "storage_gc" => some .storageGc
  | "campaign" => some .campaign
  | "shmem_rr" => some .shmemRr
  | "scheduler" => some .scheduler
  | "net_frames" => some .netFrames
  | "disk_io" => some .diskIo
  | "fault_signal" => some .faultSignal
  | "triggers" => some .triggers
  | "guest_markers" => some .guestMarkers
  | "search_graph" => some .searchGraph
  | _ => none

/-- All 14 channels appear in `TraceChannel.all`. -/
theorem mem_all (ch : TraceChannel) : ch ∈ all := by
  cases ch <;> simp [all]

/-- `TraceChannel.all` contains no duplicates. -/
theorem all_nodup : all.Nodup := by
  decide

/-- There are exactly 14 trace channels. -/
theorem all_length : all.length = 14 := rfl

/-- Distinct channels have distinct wire names. -/
theorem name_injective {a b : TraceChannel} (h : a.name = b.name) : a = b := by
  cases a <;> cases b <;> simp [name] at h <;> rfl

end TraceChannel

/-- Operator trace preset selecting a baseline channel set. -/
inductive TraceProfile where
  /-- Context-derived baseline profile (barrier + lifecycle). -/
  | auto
  /-- Tracing disabled (zero channels enabled). -/
  | off
  /-- Barrier and lifecycle transitions only. -/
  | lifecycle
  /-- Network workload verification channels. -/
  | workloadNet
  /-- Storage workload verification channels. -/
  | workloadStorage
  /-- Full workload verification (network, storage, faults, triggers, guest markers). -/
  | workloadFull
  /-- Engine and storage verification channels. -/
  | engineVerify
  /-- Every trace channel enabled for full diagnostic capture. -/
  | fullDebug
  deriving DecidableEq, Repr, BEq

namespace TraceProfile

/-- Wire name of each trace profile. -/
def name : TraceProfile → String
  | .auto => "auto"
  | .off => "off"
  | .lifecycle => "lifecycle"
  | .workloadNet => "workload_net"
  | .workloadStorage => "workload_storage"
  | .workloadFull => "workload_full"
  | .engineVerify => "engine_verify"
  | .fullDebug => "full_debug"

/-- Parses a wire name into a `TraceProfile`. -/
def ofName? : String → Option TraceProfile
  | "auto" => some .auto
  | "off" => some .off
  | "lifecycle" => some .lifecycle
  | "workload_net" => some .workloadNet
  | "workload_storage" => some .workloadStorage
  | "workload_full" => some .workloadFull
  | "engine_verify" => some .engineVerify
  | "full_debug" => some .fullDebug
  | _ => none

/-- Channels enabled by default under each profile. -/
def enabledChannels : TraceProfile → List TraceChannel
  | .auto => []
  | .off => []
  | .lifecycle =>
    [.barrier, .lifecycle, .hotForkCkpt, .ramPaging, .storageGc, .campaign]
  | .workloadNet => [.lifecycle, .netFrames, .faultSignal, .guestMarkers]
  | .workloadStorage => [.lifecycle, .diskIo, .faultSignal, .guestMarkers]
  | .workloadFull =>
    [.lifecycle, .netFrames, .diskIo, .faultSignal, .triggers, .guestMarkers]
  | .engineVerify =>
    [.barrier, .lifecycle, .hotForkCkpt, .ramPaging, .storageGc, .campaign,
     .shmemRr, .scheduler, .netFrames, .diskIo, .faultSignal, .triggers,
     .guestMarkers]
  | .fullDebug => TraceChannel.all

end TraceProfile

/-- One required channel and the minimum per-event payload bytes needed to
decode it without silent truncation. -/
structure ChannelRequirement where
  /-- Channel that must be enabled. -/
  channel : TraceChannel
  /-- Minimum per-event payload cap in bytes. -/
  minPayloadCapBytes : Nat
  deriving DecidableEq, Repr, BEq

/-- Runtime trace capture configuration. -/
structure TraceConfig where
  /-- Base profile preset. -/
  profile : TraceProfile
  /-- Additional explicitly enabled channels. -/
  extraEnabled : List TraceChannel
  /-- Maximum payload bytes captured per trace record. -/
  payloadCapBytes : Nat
  deriving DecidableEq, Repr, BEq

namespace TraceConfig

/-- Reports whether `ch` is enabled by the profile or by `extraEnabled`. -/
def isEnabled (cfg : TraceConfig) (ch : TraceChannel) : Bool :=
  cfg.profile.enabledChannels.contains ch || cfg.extraEnabled.contains ch

end TraceConfig

/-- Structured fail-closed rejection returned by `validateCoverage`. -/
inductive CoverageError where
  /-- A required channel is not enabled in the trace configuration. -/
  | missingChannel (channel : TraceChannel)
  /-- The configured payload cap is smaller than a requirement's minimum. -/
  | insufficientPayloadCap (channel : TraceChannel) (required actual : Nat)
  deriving DecidableEq, Repr, BEq

/-- Verifies that `cfg` covers every requirement in `reqs`. Fails closed at
the first missing channel or insufficient payload cap. -/
def validateCoverage (cfg : TraceConfig) : List ChannelRequirement → Except CoverageError Unit
  | [] => .ok ()
  | req :: rest =>
    if !cfg.isEnabled req.channel then
      .error (.missingChannel req.channel)
    else if cfg.payloadCapBytes < req.minPayloadCapBytes then
      .error (.insufficientPayloadCap req.channel req.minPayloadCapBytes cfg.payloadCapBytes)
    else
      validateCoverage cfg rest

/-- `validateCoverage` succeeds iff every required channel is enabled and
`cfg.payloadCapBytes` meets every requirement's minimum payload cap. -/
theorem validateCoverage_ok_iff (cfg : TraceConfig) (reqs : List ChannelRequirement) :
    validateCoverage cfg reqs = .ok () ↔
      ∀ req ∈ reqs, cfg.isEnabled req.channel = true ∧ req.minPayloadCapBytes ≤ cfg.payloadCapBytes := by
  induction reqs with
  | nil =>
    simp [validateCoverage]
  | cons req rest ih =>
    unfold validateCoverage
    by_cases hen : cfg.isEnabled req.channel = true
    · simp only [hen, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
      by_cases hcap : cfg.payloadCapBytes < req.minPayloadCapBytes
      · simp only [hcap, ↓reduceIte, reduceCtorEq, false_iff]
        intro hall
        have h0 := hall req List.mem_cons_self
        omega
      · simp only [hcap, ↓reduceIte, ih]
        constructor
        · intro hall r hr
          rcases List.mem_cons.mp hr with rfl | hmem
          · exact ⟨hen, by omega⟩
          · exact hall r hmem
        · intro hall r hr
          exact hall r (List.mem_cons_of_mem req hr)
    · have hfalse : cfg.isEnabled req.channel = false := by
        cases h : cfg.isEnabled req.channel <;> simp_all
      simp only [hfalse, Bool.not_false, ↓reduceIte, reduceCtorEq, false_iff]
      intro hall
      have h0 := (hall req List.mem_cons_self).1
      rw [hfalse] at h0
      cases h0

/-- If any required channel is not enabled, `validateCoverage` fails closed. -/
theorem validateCoverage_rejects_missing_required (cfg : TraceConfig)
    (reqs : List ChannelRequirement) (req : ChannelRequirement)
    (hmem : req ∈ reqs) (hmissing : cfg.isEnabled req.channel = false) :
    ∃ err, validateCoverage cfg reqs = .error err := by
  cases h : validateCoverage cfg reqs with
  | error err => exact ⟨err, rfl⟩
  | ok _ =>
    have hok := (validateCoverage_ok_iff cfg reqs).mp h req hmem
    simp [hmissing] at hok

/-- If `cfg.payloadCapBytes` is strictly below any required channel's minimum
payload cap, `validateCoverage` fails closed. -/
theorem validateCoverage_rejects_insufficient_payload_cap (cfg : TraceConfig)
    (reqs : List ChannelRequirement) (req : ChannelRequirement)
    (hmem : req ∈ reqs) (hsmall : cfg.payloadCapBytes < req.minPayloadCapBytes) :
    ∃ err, validateCoverage cfg reqs = .error err := by
  cases h : validateCoverage cfg reqs with
  | error err => exact ⟨err, rfl⟩
  | ok _ =>
    have hok := (validateCoverage_ok_iff cfg reqs).mp h req hmem
    omega

/-- The `fullDebug` profile enables every trace channel. -/
theorem fullDebug_covers_all_channels (extra : List TraceChannel) (cap : Nat)
    (ch : TraceChannel) :
    (TraceConfig.mk .fullDebug extra cap).isEnabled ch = true := by
  cases ch <;> rfl

end Crucible.Core.Trace
