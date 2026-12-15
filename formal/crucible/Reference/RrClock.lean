import Crucible.Vm.ClockModel
import Crucible.Vm.RrMachine
import Reference.Json
import Reference.Protocol
import Reference.Run

/-!
# Stage 3 reference commands and live `rr-clock` oracle

Provides:
* `rr-machine` (`rrMachineCommand`): executable vector replay driving
  `Crucible.Vm.RrMachine.machine` (multi-vCPU deterministic RR execution,
  preemption mailbox, deterministic IPI delivery boundaries, CPU service
  capacity discipline, progress hangs with watchdogs, and node lifecycle
  transitions).
* `clock-model` (`clockModelCommand`): executable vector replay driving
  `Crucible.Vm.ClockModel.machine` (architectural x86 TSC / AArch64 CNTVCT
  projections, closed 6-mutation clock transforms, bounded wander, monotonicity
  policies, overdue timer resolution, and source health/failure/fallback
  transitions).
* `rrClockOracle`: live stateful `crucible.formal-oracle.v1` oracle
  (`"rr-clock"`, required channels `shmem_rr` and `fault_signal`), accepting
  both abstract `"op"` commands for `RrMachine` / `ClockModel` and the two live
  `FormalTraceEvent` kinds (`rr_machine_transition`, `clock_model_transition`).
-/

open Lean

namespace Reference.RrClock

/-! ## Section 1: `rr-machine` vector command (`Crucible.Vm.RrMachine`) -/

private def rrVcpuStateName : Crucible.Vm.RrMachine.VcpuExecState → String
  | .online => "online"
  | .offline => "offline"
  | .stalled => "stalled"
  | .halted => "halted"

private def parseRrVcpuState (s : String) : Except String Crucible.Vm.RrMachine.VcpuExecState :=
  match s with
  | "online" => .ok .online
  | "offline" => .ok .offline
  | "stalled" => .ok .stalled
  | "halted" => .ok .halted
  | other => .error s!"unknown vcpu_state '{other}'"

private def rrDisciplineName : Crucible.Vm.RrMachine.CpuServiceDiscipline → String
  | .workConserving => "work_conserving"
  | .strictCap => "strict_cap"

private def parseRrDiscipline (s : String) :
    Except String Crucible.Vm.RrMachine.CpuServiceDiscipline :=
  match s with
  | "work_conserving" => .ok .workConserving
  | "strict_cap" => .ok .strictCap
  | other => .error s!"unknown cpu_service_discipline '{other}'"

private def rrLifecycleName : Crucible.Vm.RrMachine.NodeLifecycleTransition → String
  | .boot => "boot"
  | .crash => "crash"
  | .reset => "reset"
  | .powerOff => "power_off"
  | .powerCycle => "power_cycle"
  | .permanentFailure => "permanent_failure"

private def parseRrLifecycle (s : String) :
    Except String Crucible.Vm.RrMachine.NodeLifecycleTransition :=
  match s with
  | "boot" => .ok .boot
  | "crash" => .ok .crash
  | "reset" => .ok .reset
  | "power_off" => .ok .powerOff
  | "power_cycle" => .ok .powerCycle
  | "permanent_failure" => .ok .permanentFailure
  | other => .error s!"unknown node_lifecycle_transition '{other}'"

private def parseRrStatePolicy (s : String) :
    Except String Crucible.Vm.RrMachine.NodeStatePolicy :=
  match s with
  | "preserve" => .ok .preserve
  | "clear" => .ok .clear
  | "device_reset" => .ok .deviceReset
  | other => .error s!"unknown node_state_policy '{other}'"

private def rrRefusalName : Crucible.Vm.RrMachine.Refusal → String
  | .nonPositiveDelta => "non_positive_delta"
  | .hangActive => "hang_active"
  | .notHung => "not_hung"
  | .nodeNotRunnable => "node_not_runnable"
  | .invalidVcpu => "invalid_vcpu"
  | .vcpuNotOnline => "vcpu_not_online"
  | .offQuantumBoundary => "off_quantum_boundary"
  | .strictCapExceeded => "strict_cap_exceeded"
  | .invalidPreemptionKind => "invalid_preemption_kind"
  | .preemptionOutstanding => "preemption_outstanding"
  | .invalidPreemptionWindow => "invalid_preemption_window"
  | .preemptionOutsideWindow => "preemption_outside_window"
  | .preemptionConsumeMismatch => "preemption_consume_mismatch"
  | .ipiDeliveryOverflow => "ipi_delivery_overflow"
  | .noDueIpis => "no_due_ipis"
  | .invalidServiceConfig => "invalid_service_config"
  | .invalidHangScope => "invalid_hang_scope"
  | .invalidWatchdogPolicy => "invalid_watchdog_policy"
  | .volatileForbidsDeviceReset => "volatile_forbids_device_reset"

private def parsePreemptionKind (step : Json) :
    Except String Crucible.Vm.RrMachine.PreemptionKind := do
  match step.getObjVal? "kind" with
  | .error _ => return .none
  | .ok .null => return .none
  | .ok (.str tag) =>
    match tag with
    | "none" => return .none
    | "vcpu_switch" =>
      let fromVcpu := fieldOr Nat step "from_vcpu" 0
      let toVcpu := fieldOr Nat step "to_vcpu" 1
      return .vcpuSwitch fromVcpu toVcpu
    | "interrupt_at" =>
      let targetVcpu := fieldOr Nat step "target_vcpu" 0
      let irq := fieldOr Nat step "irq" 32
      return .interruptAt targetVcpu irq
    | other => throw s!"unknown preemption kind '{other}'"
  | .ok obj@(.obj _) =>
    let tag ←
      match fieldOpt String obj "kind" with
      | some t => pure t
      | none => field String obj "type"
    match tag with
    | "none" => return .none
    | "vcpu_switch" =>
      let fromVcpu := fieldOr Nat obj "from_vcpu" 0
      let toVcpu := fieldOr Nat obj "to_vcpu" 1
      return .vcpuSwitch fromVcpu toVcpu
    | "interrupt_at" =>
      let targetVcpu := fieldOr Nat obj "target_vcpu" 0
      let irq := fieldOr Nat obj "irq" 32
      return .interruptAt targetVcpu irq
    | other => throw s!"unknown preemption kind object '{other}'"
  | .ok _ => throw "preemption kind must be string, object, or null"

private def parseHangScope (step : Json) : Except String Crucible.Vm.RrMachine.NodeHangScope := do
  match step.getObjVal? "scope" with
  | .error _ => return .node
  | .ok (.str "node") => return .node
  | .ok (.str "vcpus") =>
    let ids := fieldOr (List Nat) step "ids" []
    return .vcpus ids
  | .ok (.str "device") =>
    let name := fieldOr String step "device_name" (fieldOr String step "name" "")
    return .device name
  | .ok (.str other) => throw s!"unknown hang scope '{other}'"
  | .ok obj@(.obj _) =>
    let kind ← field String obj "kind"
    match kind with
    | "node" => return .node
    | "vcpus" =>
      let ids := fieldOr (List Nat) obj "ids" []
      return .vcpus ids
    | "device" =>
      let name := fieldOr String obj "name" ""
      return .device name
    | other => throw s!"unknown hang scope kind '{other}'"
  | .ok _ => throw "hang scope must be string or object"

private def parseWatchdogPolicy (step : Json) :
    Except String Crucible.Vm.RrMachine.NodeWatchdogPolicy := do
  match step.getObjVal? "watchdog" with
  | .error _ => return .disabled
  | .ok (.str "disabled") => return .disabled
  | .ok (.str other) => throw s!"unknown watchdog policy '{other}'"
  | .ok obj@(.obj _) =>
    let kind ← field String obj "kind"
    match kind with
    | "disabled" => return .disabled
    | "transition_after" =>
      let timeoutNanos ← field Nat obj "timeout_nanos"
      let trStr ← field String obj "transition"
      let tr ← parseRrLifecycle trStr
      return .transitionAfter timeoutNanos tr
    | other => throw s!"unknown watchdog policy kind '{other}'"
  | .ok _ => throw "watchdog policy must be string or object"

private def parseRrRules (j : Json) : Crucible.Vm.RrMachine.Rules :=
  { clampOutOfWindowPreemption := fieldOr Bool j "clamp_out_of_window_preemption" false
    allowExceedStrictCap := fieldOr Bool j "allow_exceed_strict_cap" false }

private def initRrState (j : Json) : Crucible.Vm.RrMachine.State :=
  let rules := parseRrRules j
  let base := Crucible.Vm.RrMachine.State.initWith rules
  let vcpuCount := fieldOr Nat j "vcpu_count" base.vcpuCount
  let quantum := fieldOr Nat j "rr_switch_quantum" base.rrSwitchQuantum
  { base with
    vcpuCount := vcpuCount
    vcpuStates := List.replicate vcpuCount .online
    rrSwitchQuantum := quantum }

/-- Parses one abstract `Crucible.Vm.RrMachine.Event` from JSON. -/
def parseRrEvent (step : Json) : Except String Crucible.Vm.RrMachine.Event := do
  let op ← field String step "op"
  match op with
  | "retire" =>
    let insns ← field Nat step "insns"
    return .retire insns
  | "rr_switch" =>
    let toVcpu ← field Nat step "to_vcpu"
    return .rrSwitch toVcpu
  | "advance_idle" =>
    let biasTicks ← field Nat step "bias_ticks"
    return .advanceIdle biasTicks
  | "publish_preemption" =>
    let kind ← parsePreemptionKind step
    let atTick ← field Nat step "at_tick"
    let deadline ←
      match fieldOpt Nat step "deadline_tick" with
      | some d => pure d
      | none => field Nat step "deadline"
    let ceiling ←
      match fieldOpt Nat step "ceiling_tick" with
      | some c => pure c
      | none => field Nat step "ceiling"
    return .publishPreemption kind atTick deadline ceiling
  | "consume_preemption" =>
    let seq ←
      match fieldOpt Nat step "seq" with
      | some s => pure s
      | none => field Nat step "sequence"
    return .consumePreemption seq
  | "send_ipi" =>
    let fromVcpu := fieldOr Nat step "from_vcpu" 0
    let toVcpu := fieldOr Nat step "to_vcpu" 1
    let fixedLatency :=
      fieldOr Nat step "fixed_latency" (fieldOr Nat step "fixed_latency_icount" 0)
    return .sendIpi fromVcpu toVcpu fixedLatency
  | "deliver_due_ipis" =>
    return .deliverDueIpis
  | "configure_cpu_service" =>
    let capacityNum ← field Nat step "capacity_num"
    let capacityDen ← field Nat step "capacity_den"
    let quantumInstructions ← field Nat step "quantum_instructions"
    let discStr ← field String step "discipline"
    let discipline ← parseRrDiscipline discStr
    return .configureCpuService
      { capacityNum, capacityDen, quantumInstructions, discipline }
  | "set_vcpu_state" =>
    let vcpu ← field Nat step "vcpu"
    let stStr ← field String step "state"
    let st ← parseRrVcpuState stStr
    return .setVcpuState vcpu st
  | "trigger_hang" =>
    let scope ← parseHangScope step
    let watchdog ← parseWatchdogPolicy step
    return .triggerHang scope watchdog
  | "recover_hang" =>
    return .recoverHang
  | "apply_lifecycle" =>
    let trStr ← field String step "transition"
    let tr ← parseRrLifecycle trStr
    let volStr := fieldOr String step "volatile_policy" "preserve"
    let devStr := fieldOr String step "device_policy" "preserve"
    let volPol ← parseRrStatePolicy volStr
    let devPol ← parseRrStatePolicy devStr
    return .applyLifecycle tr volPol devPol
  | other => .error s!"unknown rr-machine op '{other}'"

private def preemptionKindJson : Crucible.Vm.RrMachine.PreemptionKind → Json
  | .none => Json.mkObj [("kind", Json.str "none")]
  | .vcpuSwitch fromVcpu toVcpu =>
    Json.mkObj
      [("kind", Json.str "vcpu_switch"),
       ("from_vcpu", Json.num fromVcpu),
       ("to_vcpu", Json.num toVcpu)]
  | .interruptAt targetVcpu irq =>
    Json.mkObj
      [("kind", Json.str "interrupt_at"),
       ("target_vcpu", Json.num targetVcpu),
       ("irq", Json.num irq)]

private def mailboxJson (m : Crucible.Vm.RrMachine.PreemptionMailbox) : Json :=
  Json.mkObj
    [("at_tick", Json.num m.atTick),
     ("deadline_tick", Json.num m.deadlineTick),
     ("ceiling_tick", Json.num m.ceilingTick),
     ("published_seq", Json.num m.publishedSeq),
     ("consumed_seq", Json.num m.consumedSeq),
     ("kind", preemptionKindJson m.kind)]

private def serviceConfigJson (cfg : Crucible.Vm.RrMachine.CpuServiceConfig) : Json :=
  Json.mkObj
    [("capacity_num", Json.num cfg.capacityNum),
     ("capacity_den", Json.num cfg.capacityDen),
     ("quantum_instructions", Json.num cfg.quantumInstructions),
     ("discipline", Json.str (rrDisciplineName cfg.discipline))]

private def pendingIpiJson (ipi : Crucible.Vm.RrMachine.PendingIpi) : Json :=
  Json.mkObj
    [("from_vcpu", Json.num ipi.fromVcpu),
     ("to_vcpu", Json.num ipi.toVcpu),
     ("send_icount", Json.num ipi.sendIcount),
     ("delivery_icount", Json.num ipi.deliveryIcount),
     ("delivered", Json.bool ipi.delivered)]

/-- Renders `Crucible.Vm.RrMachine.State` as canonical JSON. -/
def rrStateJson (s : Crucible.Vm.RrMachine.State) : Json :=
  Json.mkObj
    [("vcpu_count", Json.num s.vcpuCount),
     ("vcpu_states", listJson (fun st => Json.str (rrVcpuStateName st)) s.vcpuStates),
     ("rr_current_vcpu", Json.num s.rrCurrentVcpu),
     ("rr_cursor_position", Json.num s.rrCursorPosition),
     ("rr_switch_quantum", Json.num s.rrSwitchQuantum),
     ("raw_retired", Json.num s.rawRetired),
     ("idle_bias", Json.num s.idleBias),
     ("logical_tick", Json.num (Crucible.Vm.RrMachine.logicalTick s)),
     ("mailbox", mailboxJson s.mailbox),
     ("service_config", optJson serviceConfigJson s.serviceConfig?),
     ("service_executed_in_window", Json.num s.serviceExecutedInWindow),
     ("service_window_budget", Json.num s.serviceWindowBudget),
     ("hang_active", Json.bool s.hangActive),
     ("watchdog_deadline_ticks", optJson Json.num s.watchdogDeadlineTicks?),
     ("lifecycle_state", Json.str (rrLifecycleName s.lifecycleState)),
     ("pending_ipis", listJson pendingIpiJson s.pendingIpis.reverse)]

private def rrVerdictJson : Option Crucible.Vm.RrMachine.Refusal → Json
  | none => Json.mkObj [("accepted", Json.bool true)]
  | some r => Json.mkObj [("accepted", Json.bool false), ("reason", Json.str (rrRefusalName r))]

/-- Vector command runner for `"rr-machine"`. -/
def runRrMachine (input : Json) : Except String Json := do
  let init := initRrState input
  let events ← (items input "steps").mapM parseRrEvent
  let (verdicts, finalState) := Crucible.Vm.RrMachine.machine.replay init events
  return Json.mkObj
    [("steps", listJson rrVerdictJson verdicts),
     ("state", rrStateJson finalState)]

/-- Vector command `"rr-machine"`. -/
def rrMachineCommand : Reference.Command :=
  ("rr-machine", runRrMachine)

/-! ## Section 2: `clock-model` vector command (`Crucible.Vm.ClockModel`) -/

private def clockSourceKindName : Crucible.Vm.ClockModel.ClockSourceKind → String
  | .x86Tsc => "x86_tsc"
  | .x86Rtc => "x86_rtc"
  | .x86Pit => "x86_pit"
  | .x86Hpet => "x86_hpet"
  | .x86ApicTimer => "x86_apic_timer"
  | .x86AcpiPmTimer => "x86_acpi_pm_timer"
  | .armCounter => "arm_counter"
  | .armRtc => "arm_rtc"
  | .device => "device"

private def parseClockSourceKind (s : String) :
    Except String Crucible.Vm.ClockModel.ClockSourceKind :=
  match s with
  | "x86_tsc" => .ok .x86Tsc
  | "x86_rtc" => .ok .x86Rtc
  | "x86_pit" => .ok .x86Pit
  | "x86_hpet" => .ok .x86Hpet
  | "x86_apic_timer" => .ok .x86ApicTimer
  | "x86_acpi_pm_timer" => .ok .x86AcpiPmTimer
  | "arm_counter" => .ok .armCounter
  | "arm_rtc" => .ok .armRtc
  | "device" => .ok .device
  | other => .error s!"unknown clock_source_kind '{other}'"

private def freezeReleaseName : Crucible.Vm.ClockModel.ClockFreezeRelease → String
  | .resumeFromFrozen => "resume_from_frozen"
  | .catchUpJump => "catch_up_jump"

private def parseFreezeRelease (s : String) :
    Except String Crucible.Vm.ClockModel.ClockFreezeRelease :=
  match s with
  | "resume_from_frozen" => .ok .resumeFromFrozen
  | "catch_up_jump" => .ok .catchUpJump
  | other => .error s!"unknown freeze release policy '{other}'"

private def monotonicityName : Crucible.Vm.ClockModel.ClockMonotonicityPolicy → String
  | .allowBackward => "allow_backward"
  | .clampMonotonic => "clamp_monotonic"
  | .faultOnBackward => "fault_on_backward"

private def parseMonotonicity (s : String) :
    Except String Crucible.Vm.ClockModel.ClockMonotonicityPolicy :=
  match s with
  | "allow_backward" => .ok .allowBackward
  | "clamp_monotonic" => .ok .clampMonotonic
  | "fault_on_backward" => .ok .faultOnBackward
  | other => .error s!"unknown clock monotonicity '{other}'"

private def overduePolicyName : Crucible.Vm.ClockModel.ClockOverdueTimerPolicy → String
  | .fireAtBoundary => "fire_at_boundary"
  | .drop => "drop"
  | .reschedulePeriodic => "reschedule_periodic"

private def parseOverduePolicy (s : String) :
    Except String Crucible.Vm.ClockModel.ClockOverdueTimerPolicy :=
  match s with
  | "fire_at_boundary" => .ok .fireAtBoundary
  | "drop" => .ok .drop
  | "reschedule_periodic" => .ok .reschedulePeriodic
  | other => .error s!"unknown clock overdue policy '{other}'"

private def failureBehaviorName : Crucible.Vm.ClockModel.ClockFailureBehavior → String
  | .stop => "stop"
  | .readError => "read_error"

private def parseFailureBehavior (s : String) :
    Except String Crucible.Vm.ClockModel.ClockFailureBehavior :=
  match s with
  | "stop" => .ok .stop
  | "read_error" => .ok .readError
  | other => .error s!"unknown clock failure behavior '{other}'"

private def clockRefusalName : Crucible.Vm.ClockModel.Refusal → String
  | .zeroTickAdvance => "zero_tick_advance"
  | .invalidMutation => "invalid_mutation"
  | .sourceReadError => "source_read_error"
  | .sourceFaultedOnBackward => "source_faulted_on_backward"
  | .invalidSyncPolicy => "invalid_sync_policy"
  | .emptyFallbackSource => "empty_fallback_source"
  | .noTimerArmed => "no_timer_armed"

private def parseClockMutation (step : Json) :
    Except String Crucible.Vm.ClockModel.ClockMutation := do
  match step.getObjVal? "mutation" with
  | .error _ => return .none
  | .ok .null => return .none
  | .ok (.str "none") => return .none
  | .ok (.str other) => throw s!"clock mutation '{other}' requires an object with parameters"
  | .ok obj@(.obj _) =>
    let kind ← field String obj "kind"
    match kind with
    | "none" => return .none
    | "offset" =>
      let offsetNanos ← field Int obj "offset_nanos"
      return .offset offsetNanos
    | "drift" =>
      let num ←
        match fieldOpt Nat obj "num" with
        | some n => pure n
        | none => field Nat obj "numerator"
      let den ←
        match fieldOpt Nat obj "den" with
        | some d => pure d
        | none => field Nat obj "denominator"
      return .drift num den
    | "jump" =>
      let deltaNanos ← field Int obj "delta_nanos"
      return .jump deltaNanos
    | "freeze" =>
      let valueNanos ← field Nat obj "value_nanos"
      let relStr := fieldOr String obj "release" "resume_from_frozen"
      let release ← parseFreezeRelease relStr
      return .freeze valueNanos release
    | "jitter" =>
      let maximumNanos ← field Nat obj "maximum_nanos"
      let distributionNanos ← field (List Int) obj "distribution_nanos"
      return .jitter maximumNanos distributionNanos
    | "wander" =>
      let procObj := (obj.getObjVal? "process").toOption.getD obj
      let stepNanos ← field Nat procObj "step_nanos"
      let maximumOffsetNanos ← field Nat procObj "maximum_offset_nanos"
      let maximumRatePpb ← field Nat procObj "maximum_rate_ppb"
      let incrementsPpb ← field (List Int) procObj "increments_ppb"
      return .wander { stepNanos, maximumOffsetNanos, maximumRatePpb, incrementsPpb }
    | other => throw s!"unknown clock mutation kind '{other}'"
  | .ok _ => throw "clock mutation must be string, object, or null"

private def parseSourceTransition (step : Json) :
    Except String Crucible.Vm.ClockModel.ClockSourceTransition := do
  match step.getObjVal? "transition" with
  | .error _ => return .healthy
  | .ok (.str "healthy") => return .healthy
  | .ok (.str "degraded") => return .degraded
  | .ok (.str "failed_stop") => return .failed .stop
  | .ok (.str "failed_read_error") => return .failed .readError
  | .ok (.str other) => throw s!"unknown source transition '{other}'"
  | .ok obj@(.obj _) =>
    let kind ← field String obj "kind"
    match kind with
    | "healthy" => return .healthy
    | "degraded" => return .degraded
    | "failed" =>
      let behStr := fieldOr String obj "behavior" "stop"
      let beh ← parseFailureBehavior behStr
      return .failed beh
    | "fallback" =>
      let src := fieldOr String obj "source" ""
      return .fallback src
    | other => throw s!"unknown source transition kind '{other}'"
  | .ok _ => throw "source transition must be string or object"

private def parseSyncPolicy (step : Json) :
    Except String Crucible.Vm.ClockModel.ClockSyncPolicy := do
  let raw :=
    match step.getObjVal? "sync_policy" with
    | .ok v => some v
    | .error _ => (step.getObjVal? "sync").toOption
  match raw with
  | none => return .step
  | some .null => return .step
  | some (.str "step") => return .step
  | some (.str other) => throw s!"unknown sync policy '{other}'"
  | some obj@(.obj _) =>
    let kind ← field String obj "kind"
    match kind with
    | "step" => return .step
    | "slew" =>
      let ratePpb :=
        fieldOr Nat obj "rate_ppb" (fieldOr Nat obj "rate_num" (fieldOr Nat obj "numerator" 0))
      let thresholdNanos := fieldOr Nat obj "threshold_nanos" 0
      return .slew ratePpb thresholdNanos
    | other => throw s!"unknown sync policy kind '{other}'"
  | some _ => throw "sync policy must be string or object"

private def parseClockRules (j : Json) : Crucible.Vm.ClockModel.Rules :=
  { skipMonotonicClamp := fieldOr Bool j "skip_monotonic_clamp" false }

private def initClockState (j : Json) : Except String Crucible.Vm.ClockModel.State := do
  let rules := parseClockRules j
  let kindStr := fieldOr String j "source_kind" "x86_tsc"
  let sourceKind ← parseClockSourceKind kindStr
  return Crucible.Vm.ClockModel.State.initWith rules sourceKind

/-- Parses one abstract `Crucible.Vm.ClockModel.Event` from JSON. -/
def parseClockEvent (step : Json) : Except String Crucible.Vm.ClockModel.Event := do
  let op ← field String step "op"
  match op with
  | "advance_base" =>
    let deltaTicks ← field Nat step "delta_ticks"
    return .advanceBase deltaTicks
  | "set_transform" =>
    let mutation ← parseClockMutation step
    let monoStr := fieldOr String step "monotonicity" "clamp_monotonic"
    let overdueStr :=
      fieldOr String step "overdue_policy" (fieldOr String step "overdue" "fire_at_boundary")
    let mono ← parseMonotonicity monoStr
    let overdue ← parseOverduePolicy overdueStr
    return .setTransform mutation mono overdue
  | "read_clock" =>
    return .readClock
  | "transition_source" =>
    let tr ← parseSourceTransition step
    let sync ← parseSyncPolicy step
    return .transitionSource tr sync
  | "arm_timer" =>
    let deadlineNanos ← field Nat step "deadline_nanos"
    let periodNanos := fieldOr Nat step "period_nanos" 0
    return .armTimer deadlineNanos periodNanos
  | "check_overdue_timer" =>
    return .checkOverdueTimer
  | other => .error s!"unknown clock-model op '{other}'"

private def clockMutationJson : Crucible.Vm.ClockModel.ClockMutation → Json
  | .none => Json.mkObj [("kind", Json.str "none")]
  | .offset offsetNanos =>
    Json.mkObj [("kind", Json.str "offset"), ("offset_nanos", toJson offsetNanos)]
  | .drift num den =>
    Json.mkObj [("kind", Json.str "drift"), ("num", Json.num num), ("den", Json.num den)]
  | .jump deltaNanos =>
    Json.mkObj [("kind", Json.str "jump"), ("delta_nanos", toJson deltaNanos)]
  | .freeze valueNanos release =>
    Json.mkObj
      [("kind", Json.str "freeze"),
       ("value_nanos", Json.num valueNanos),
       ("release", Json.str (freezeReleaseName release))]
  | .jitter maximumNanos distributionNanos =>
    Json.mkObj
      [("kind", Json.str "jitter"),
       ("maximum_nanos", Json.num maximumNanos),
       ("distribution_nanos", listJson toJson distributionNanos)]
  | .wander proc =>
    Json.mkObj
      [("kind", Json.str "wander"),
       ("step_nanos", Json.num proc.stepNanos),
       ("maximum_offset_nanos", Json.num proc.maximumOffsetNanos),
       ("maximum_rate_ppb", Json.num proc.maximumRatePpb),
       ("increments_ppb", listJson toJson proc.incrementsPpb)]

private def sourceTransitionJson : Crucible.Vm.ClockModel.ClockSourceTransition → Json
  | .healthy => Json.mkObj [("kind", Json.str "healthy")]
  | .degraded => Json.mkObj [("kind", Json.str "degraded")]
  | .failed beh =>
    Json.mkObj [("kind", Json.str "failed"), ("behavior", Json.str (failureBehaviorName beh))]
  | .fallback src =>
    Json.mkObj [("kind", Json.str "fallback"), ("source", Json.str src)]

private def syncPolicyJson : Crucible.Vm.ClockModel.ClockSyncPolicy → Json
  | .step => Json.mkObj [("kind", Json.str "step")]
  | .slew ratePpb thresholdNanos =>
    Json.mkObj
      [("kind", Json.str "slew"),
       ("rate_ppb", Json.num ratePpb),
       ("threshold_nanos", Json.num thresholdNanos)]

/-- Renders `Crucible.Vm.ClockModel.State` as canonical JSON. -/
def clockStateJson (s : Crucible.Vm.ClockModel.State) : Json :=
  Json.mkObj
    [("source_kind", Json.str (clockSourceKindName s.sourceKind)),
     ("source_kind_wire_code", Json.num s.sourceKind.wireCode),
     ("base_logical_ticks", Json.num s.baseLogicalTicks),
     ("base_nanos", Json.num (Crucible.Vm.ClockModel.logicalTicksToNanos s.baseLogicalTicks)),
     ("x86_virtual_tsc", Json.num (Crucible.Vm.ClockModel.x86VirtualTsc s.baseLogicalTicks)),
     ("arm_cntvct_62_5mhz",
       Json.num (Crucible.Vm.ClockModel.armGenericTimerCntvct s.baseLogicalTicks 62_500_000)),
     ("last_observed_nanos", Json.num s.lastObservedNanos),
     ("mutation", clockMutationJson s.mutation),
     ("monotonicity", Json.str (monotonicityName s.monotonicity)),
     ("overdue_policy", Json.str (overduePolicyName s.overduePolicy)),
     ("source_state", sourceTransitionJson s.sourceState),
     ("sync_policy", syncPolicyJson s.syncPolicy),
     ("wander_offset_nanos", toJson s.wanderOffsetNanos),
     ("wander_rate_ppb", toJson s.wanderRatePpb),
     ("sample_count", Json.num s.sampleCount),
     ("armed_timer_deadline_nanos", optJson Json.num s.armedTimerDeadlineNanos?),
     ("timer_period_nanos", Json.num s.timerPeriodNanos),
     ("timers_fired", Json.num s.timersFired),
     ("faulted_on_backward", Json.bool s.faultedOnBackward)]

private def clockVerdictJson : Option Crucible.Vm.ClockModel.Refusal → Json
  | none => Json.mkObj [("accepted", Json.bool true)]
  | some r => Json.mkObj [("accepted", Json.bool false), ("reason", Json.str (clockRefusalName r))]

/-- Vector command runner for `"clock-model"`. -/
def runClockModel (input : Json) : Except String Json := do
  let init ← initClockState input
  let events ← (items input "steps").mapM parseClockEvent
  let (verdicts, finalState) := Crucible.Vm.ClockModel.machine.replay init events
  return Json.mkObj
    [("steps", listJson clockVerdictJson verdicts),
     ("state", clockStateJson finalState)]

/-- Vector command `"clock-model"`. -/
def clockModelCommand : Reference.Command :=
  ("clock-model", runClockModel)

/-- All Stage 3 vector commands exported by `Reference.RrClock`. -/
def commands : List Reference.Command :=
  [rrMachineCommand, clockModelCommand]

/-! ## Section 3: Live stateful `"rr-clock"` `OracleModel` -/

private structure LiveRrClockState where
  rrRules : Crucible.Vm.RrMachine.Rules
  clockRules : Crucible.Vm.ClockModel.Rules
  rrNodes : List (String × Crucible.Vm.RrMachine.State)
  clockSources : List (String × Crucible.Vm.ClockModel.State)
  liveClockObserved : List (String × Nat)
  explicitClockTransforms : List String
  defaultRr : Crucible.Vm.RrMachine.State
  defaultClock : Crucible.Vm.ClockModel.State

private def LiveRrClockState.init (cfg : Json) : Except String LiveRrClockState := do
  let defaultClock ← initClockState cfg
  return {
    rrRules := parseRrRules cfg
    clockRules := parseClockRules cfg
    rrNodes := []
    clockSources := []
    liveClockObserved := []
    explicitClockTransforms := []
    defaultRr := initRrState cfg
    defaultClock
  }

private def setAssoc {α : Type} (key : String) (val : α) : List (String × α) → List (String × α)
  | [] => [(key, val)]
  | (k, v) :: rest => if k == key then (key, val) :: rest else (k, v) :: setAssoc key val rest

private def getRrNode (s : LiveRrClockState) (node : String) : Crucible.Vm.RrMachine.State :=
  (s.rrNodes.lookup node).getD (Crucible.Vm.RrMachine.State.initWith s.rrRules)

private def getClockSource (s : LiveRrClockState) (key : String) :
    Crucible.Vm.ClockModel.State :=
  (s.clockSources.lookup key).getD (Crucible.Vm.ClockModel.State.initWith s.clockRules .x86Tsc)

private def ensureVcpuCapacity (st : Crucible.Vm.RrMachine.State) (vcpu switchQuantum : Nat) :
    Crucible.Vm.RrMachine.State :=
  let needed := max st.vcpuCount (vcpu + 1)
  let padded :=
    if needed > st.vcpuStates.length then
      st.vcpuStates ++ List.replicate (needed - st.vcpuStates.length) .online
    else
      st.vcpuStates
  { st with
    vcpuCount := needed
    vcpuStates := padded
    rrSwitchQuantum := switchQuantum }

private def parseLiveClockSourceState (s : String) :
    Except String Crucible.Vm.ClockModel.ClockSourceTransition :=
  match s with
  | "healthy" => .ok .healthy
  | "degraded" => .ok .degraded
  | "failed_stop" => .ok (.failed .stop)
  | "failed_read_error" => .ok (.failed .readError)
  | "fallback" => .ok (.fallback "fallback")
  | other => .error s!"unknown clock source_state '{other}'"

private def parseLivePreemptionKind (ev : Json) (defaultFrom defaultTo : Nat) :
    Except String Crucible.Vm.RrMachine.PreemptionKind := do
  match ev.getObjVal? "preemption_kind" with
  | .error _ | .ok .null => return .vcpuSwitch defaultFrom defaultTo
  | .ok (.str "none") => return .none
  | .ok (.str "vcpu_switch") =>
    let fromVcpu := fieldOr Nat ev "from_vcpu" defaultFrom
    let toVcpu := fieldOr Nat ev "to_vcpu" defaultTo
    return .vcpuSwitch fromVcpu toVcpu
  | .ok (.str "interrupt_at") =>
    let targetVcpu := fieldOr Nat ev "target_vcpu" defaultTo
    let irq := fieldOr Nat ev "irq" 32
    return .interruptAt targetVcpu irq
  | .ok obj@(.obj _) => parsePreemptionKind (Json.mkObj [("kind", obj)])
  | .ok _ => throw "preemption_kind must be string, object, or null"

private def syncRrCounters (cur : Crucible.Vm.RrMachine.State) (rawRetired idleBias : Nat) :
    Except String Crucible.Vm.RrMachine.State := do
  let afterRetire ←
    if rawRetired > cur.rawRetired then
      match Crucible.Vm.RrMachine.machine.attempt cur (.retire (rawRetired - cur.rawRetired)) with
      | (none, next) => .ok next
      | (some r, _) => .error (rrRefusalName r)
    else
      .ok cur
  if idleBias > afterRetire.idleBias then
    match Crucible.Vm.RrMachine.machine.attempt afterRetire (.advanceIdle (idleBias - afterRetire.idleBias)) with
    | (none, next) => .ok next
    | (some r, _) => .error (rrRefusalName r)
  else
    .ok afterRetire

private def stepLiveRrTransition (s : LiveRrClockState) (ev : Json) :
    Except String (Bool × Option String × LiveRrClockState) := do
  let node ← field String ev "node"
  let op ← field String ev "op"
  let currentVcpu ← field Nat ev "current_vcpu"
  let cursorPosition ← field Nat ev "cursor_position"
  let switchQuantum ← field Nat ev "switch_quantum"
  let rawRetired ← field Nat ev "raw_retired"
  let idleBias ← field Nat ev "idle_bias"
  let seq? := fieldOpt Nat ev "sequence"
  if switchQuantum == 0 then
    return (false, some "invalid_switch_quantum", s)
  if cursorPosition > switchQuantum then
    return (false, some "invalid_cursor_position", s)
  let cur0 := getRrNode s node
  if rawRetired < cur0.rawRetired then
    return (false, some "raw_retired_regression", s)
  if idleBias < cur0.idleBias then
    return (false, some "idle_bias_regression", s)
  let cur := ensureVcpuCapacity cur0 currentVcpu switchQuantum
  let commit := fun (next : Crucible.Vm.RrMachine.State) =>
    (true, (none : Option String),
      { s with
        rrNodes := setAssoc node next s.rrNodes
        defaultRr := next })
  let stepWithSync := fun (evModel : Crucible.Vm.RrMachine.Event) =>
    match syncRrCounters cur rawRetired idleBias with
    | .error reason => (false, some reason, s)
    | .ok pre =>
      match Crucible.Vm.RrMachine.machine.attempt pre evModel with
      | (none, next) => commit next
      | (some r, _) => (false, some (rrRefusalName r), s)
  match op with
  | "retire" =>
    let delta := rawRetired - cur.rawRetired
    let pre ←
      if idleBias > cur.idleBias then
        match Crucible.Vm.RrMachine.machine.attempt cur (.advanceIdle (idleBias - cur.idleBias)) with
        | (none, next) => pure next
        | (some r, _) => return (false, some (rrRefusalName r), s)
      else
        pure cur
    match Crucible.Vm.RrMachine.machine.attempt pre (.retire delta) with
    | (none, next) => return commit next
    | (some r, _) => return (false, some (rrRefusalName r), s)
  | "rr_switch" | "switch_vcpu" =>
    let targetVcpu := fieldOr Nat ev "to_vcpu" currentVcpu
    let curCap := ensureVcpuCapacity cur targetVcpu switchQuantum
    match syncRrCounters curCap rawRetired idleBias with
    | .error reason => return (false, some reason, s)
    | .ok pre =>
      match Crucible.Vm.RrMachine.machine.attempt pre (.rrSwitch targetVcpu) with
      | (none, next) => return commit next
      | (some r, _) => return (false, some (rrRefusalName r), s)
  | "advance_idle" =>
    let delta := idleBias - cur.idleBias
    let pre ←
      if rawRetired > cur.rawRetired then
        match Crucible.Vm.RrMachine.machine.attempt cur (.retire (rawRetired - cur.rawRetired)) with
        | (none, next) => pure next
        | (some r, _) => return (false, some (rrRefusalName r), s)
      else
        pure cur
    match Crucible.Vm.RrMachine.machine.attempt pre (.advanceIdle delta) with
    | (none, next) => return commit next
    | (some r, _) => return (false, some (rrRefusalName r), s)
  | "publish_preemption" =>
    match syncRrCounters cur rawRetired idleBias with
    | .error reason => return (false, some reason, s)
    | .ok pre =>
      if let some seq := seq? then
        if seq != pre.mailbox.publishedSeq + 1 then
          return (false, some "preemption_sequence_mismatch", s)
      let pKind ←
        match parseLivePreemptionKind ev pre.rrCurrentVcpu currentVcpu with
        | .ok k => pure k
        | .error _ => return (false, some "invalid_preemption_kind", s)
      let defaultTick := Crucible.Vm.RrMachine.logicalTick pre
      let atTick := fieldOr Nat ev "at_tick" defaultTick
      let deadline :=
        match fieldOpt Nat ev "deadline_tick" with
        | some d => d
        | none => fieldOr Nat ev "deadline" defaultTick
      let ceiling :=
        match fieldOpt Nat ev "ceiling_tick" with
        | some c => c
        | none => fieldOr Nat ev "ceiling" defaultTick
      match Crucible.Vm.RrMachine.machine.attempt pre
          (.publishPreemption pKind atTick deadline ceiling) with
      | (none, next) => return commit next
      | (some r, _) => return (false, some (rrRefusalName r), s)
  | "consume_preemption" | "ack_preemption" =>
    let seq := seq?.getD cur.mailbox.publishedSeq
    return stepWithSync (.consumePreemption seq)
  | "send_ipi" =>
    let fromVcpu := fieldOr Nat ev "from_vcpu" cur.rrCurrentVcpu
    let toVcpu := fieldOr Nat ev "to_vcpu" currentVcpu
    let fixedLatency :=
      fieldOr Nat ev "fixed_latency" (fieldOr Nat ev "fixed_latency_icount" 0)
    let curCap := ensureVcpuCapacity (ensureVcpuCapacity cur fromVcpu switchQuantum) toVcpu switchQuantum
    match syncRrCounters curCap rawRetired idleBias with
    | .error reason => return (false, some reason, s)
    | .ok pre =>
      match Crucible.Vm.RrMachine.machine.attempt pre (.sendIpi fromVcpu toVcpu fixedLatency) with
      | (none, next) => return commit next
      | (some r, _) => return (false, some (rrRefusalName r), s)
  | "deliver_due_ipis" | "deliver_ipi" =>
    return stepWithSync .deliverDueIpis
  | "configure_cpu_service" =>
    let capacityNum ← field Nat ev "capacity_num"
    let capacityDen ← field Nat ev "capacity_den"
    let quantumInstructions := fieldOr Nat ev "quantum_instructions" switchQuantum
    let discStr := fieldOr String ev "discipline" "work_conserving"
    let discipline ←
      match parseRrDiscipline discStr with
      | .ok d => pure d
      | .error _ => return (false, some "invalid_service_config", s)
    return stepWithSync (.configureCpuService
      { capacityNum, capacityDen, quantumInstructions, discipline })
  | "set_vcpu_state" =>
    let vcpu := fieldOr Nat ev "vcpu" currentVcpu
    let stStr ← field String ev "state"
    let vcpuState ←
      match parseRrVcpuState stStr with
      | .ok st => pure st
      | .error _ => return (false, some "invalid_vcpu_state", s)
    return stepWithSync (.setVcpuState vcpu vcpuState)
  | "trigger_hang" =>
    let scope ←
      match parseHangScope ev with
      | .ok sc => pure sc
      | .error _ => return (false, some "invalid_hang_scope", s)
    let watchdog ←
      match parseWatchdogPolicy ev with
      | .ok wd => pure wd
      | .error _ => return (false, some "invalid_watchdog_policy", s)
    return stepWithSync (.triggerHang scope watchdog)
  | "recover_hang" =>
    return stepWithSync .recoverHang
  | "apply_lifecycle" =>
    let trStr ← field String ev "transition"
    let tr ←
      match parseRrLifecycle trStr with
      | .ok t => pure t
      | .error _ => return (false, some "invalid_lifecycle_transition", s)
    let volStr := fieldOr String ev "volatile_policy" "preserve"
    let devStr := fieldOr String ev "device_policy" "preserve"
    let volPol ←
      match parseRrStatePolicy volStr with
      | .ok p => pure p
      | .error _ => return (false, some "invalid_state_policy", s)
    let devPol ←
      match parseRrStatePolicy devStr with
      | .ok p => pure p
      | .error _ => return (false, some "invalid_state_policy", s)
    return stepWithSync (.applyLifecycle tr volPol devPol)
  | other => return (false, some s!"unknown_rr_op:{other}", s)

private def clockStepAttempt (st : Crucible.Vm.ClockModel.State)
    (ev : Crucible.Vm.ClockModel.Event) : Except String Crucible.Vm.ClockModel.State :=
  match Crucible.Vm.ClockModel.machine.attempt st ev with
  | (none, next) => .ok next
  | (some r, _) => .error (clockRefusalName r)

private def stepLiveClockTransition (s : LiveRrClockState) (ev : Json) :
    Except String (Bool × Option String × LiveRrClockState) := do
  let node ← field String ev "node"
  let source ← field String ev "source"
  let op ← field String ev "op"
  let baseTicks ← field Nat ev "base_ticks"
  let observedNanos ← field Nat ev "observed_nanos"
  let monoStr ← field String ev "monotonicity"
  let srcStateStr ← field String ev "source_state"
  let mono ←
    match parseMonotonicity monoStr with
    | .ok m => pure m
    | .error _ => return (false, some "invalid_monotonicity", s)
  let srcState ←
    match parseLiveClockSourceState srcStateStr with
    | .ok st => pure st
    | .error _ => return (false, some "invalid_source_state", s)
  let key := s!"{node}/{source}"
  let cur0 := getClockSource s key
  let prevObserved := (s.liveClockObserved.lookup key).getD cur0.lastObservedNanos
  if baseTicks < cur0.baseLogicalTicks then
    return (false, some "base_ticks_regression", s)
  let advanceBaseIfNeeded (st : Crucible.Vm.ClockModel.State) :
      Except String Crucible.Vm.ClockModel.State :=
    if baseTicks > st.baseLogicalTicks then
      clockStepAttempt st (.advanceBase (baseTicks - st.baseLogicalTicks))
    else
      .ok st
  let syncSourceIfNeeded (st : Crucible.Vm.ClockModel.State) :
      Except String Crucible.Vm.ClockModel.State :=
    if srcState != st.sourceState then
      clockStepAttempt st (.transitionSource srcState st.syncPolicy)
    else
      .ok st
  let syncMonoIfNeeded (st : Crucible.Vm.ClockModel.State) :
      Except String Crucible.Vm.ClockModel.State :=
    if mono != st.monotonicity then
      clockStepAttempt st (.setTransform st.mutation mono st.overduePolicy)
    else
      .ok st
  let checkObserved (st : Crucible.Vm.ClockModel.State) : Except String Unit := do
    if st.sourceState == .failed .stop && st.sampleCount > 0 && observedNanos != prevObserved then
      throw "failed_stop_clock_changed"
    match Crucible.Vm.ClockModel.effectiveMonotonicity st.rules mono with
    | .allowBackward => .ok ()
    | .clampMonotonic =>
      if observedNanos < prevObserved then
        .error "clock_monotonicity_regression"
      else
        .ok ()
    | .faultOnBackward =>
      match Crucible.Vm.ClockModel.applyMonotonicity prevObserved observedNanos .faultOnBackward with
      | .ok _ => .ok ()
      | .error _ => .error "source_faulted_on_backward"
  let commit (next : Crucible.Vm.ClockModel.State) (markExplicit : Bool := false) :=
    let nextExplicit :=
      if markExplicit && !s.explicitClockTransforms.contains key then
        key :: s.explicitClockTransforms
      else
        s.explicitClockTransforms
    (true, (none : Option String),
      { s with
        clockSources := setAssoc key next s.clockSources
        liveClockObserved := setAssoc key observedNanos s.liveClockObserved
        explicitClockTransforms := nextExplicit
        defaultClock := next })
  match op with
  | "advance_base" =>
    match syncSourceIfNeeded cur0 >>= syncMonoIfNeeded with
    | .error reason => return (false, some reason, s)
    | .ok pre =>
      let delta := baseTicks - pre.baseLogicalTicks
      match clockStepAttempt pre (.advanceBase delta) with
      | .error reason => return (false, some reason, s)
      | .ok next =>
        match checkObserved next with
        | .error reason => return (false, some reason, s)
        | .ok () => return commit next
  | "set_transform" | "transform" =>
    let hasMutation := (ev.getObjVal? "mutation").isOk
    let mutation ←
      if hasMutation then
        match parseClockMutation ev with
        | .ok m => pure m
        | .error _ => return (false, some "invalid_mutation", s)
      else
        pure cur0.mutation
    let overdue ←
      match fieldOpt String ev "overdue_policy" with
      | none => pure cur0.overduePolicy
      | some oStr =>
        match parseOverduePolicy oStr with
        | .ok o => pure o
        | .error _ => return (false, some "invalid_overdue_policy", s)
    match syncSourceIfNeeded cur0 >>= advanceBaseIfNeeded with
    | .error reason => return (false, some reason, s)
    | .ok pre =>
      match clockStepAttempt pre (.setTransform mutation mono overdue) with
      | .error reason => return (false, some reason, s)
      | .ok next =>
        match checkObserved next with
        | .error reason => return (false, some reason, s)
        | .ok () => return commit next hasMutation
  | "transition_source" | "source_state" =>
    let tr ←
      if (ev.getObjVal? "transition").isOk then
        match parseSourceTransition ev with
        | .ok t => pure t
        | .error _ => return (false, some "invalid_source_state", s)
      else
        pure srcState
    let sync ←
      match parseSyncPolicy ev with
      | .ok sp => pure sp
      | .error _ => return (false, some "invalid_sync_policy", s)
    match advanceBaseIfNeeded cur0 with
    | .error reason => return (false, some reason, s)
    | .ok pre =>
      match clockStepAttempt pre (.transitionSource tr sync) >>= syncMonoIfNeeded with
      | .error reason => return (false, some reason, s)
      | .ok next =>
        match checkObserved next with
        | .error reason => return (false, some reason, s)
        | .ok () => return commit next
  | "read_clock" | "read" =>
    match syncSourceIfNeeded cur0 >>= syncMonoIfNeeded >>= advanceBaseIfNeeded with
    | .error reason => return (false, some reason, s)
    | .ok pre =>
      match clockStepAttempt pre .readClock with
      | .error reason => return (false, some reason, s)
      | .ok next =>
        if next.faultedOnBackward then
          return (false, some "source_faulted_on_backward", s)
        if s.explicitClockTransforms.contains key && observedNanos != next.lastObservedNanos then
          return (false, some "observed_nanos_transform_mismatch", s)
        match checkObserved next with
        | .error reason => return (false, some reason, s)
        | .ok () => return commit next
  | "arm_timer" | "timer_rearm" =>
    let deadline := fieldOr Nat ev "deadline_nanos" observedNanos
    let period := fieldOr Nat ev "period_nanos" 0
    match syncSourceIfNeeded cur0 >>= syncMonoIfNeeded >>= advanceBaseIfNeeded with
    | .error reason => return (false, some reason, s)
    | .ok pre =>
      match clockStepAttempt pre (.armTimer deadline period) with
      | .error reason => return (false, some reason, s)
      | .ok next => return commit next
  | "check_overdue_timer" =>
    match syncSourceIfNeeded cur0 >>= syncMonoIfNeeded >>= advanceBaseIfNeeded with
    | .error reason => return (false, some reason, s)
    | .ok pre =>
      match clockStepAttempt pre .checkOverdueTimer with
      | .error reason => return (false, some reason, s)
      | .ok next => return commit next
  | other => return (false, some s!"unknown_clock_op:{other}", s)

private def stepLiveTraceEvent (s : LiveRrClockState) (ev : Json) :
    Except String (Bool × Option String × LiveRrClockState) := do
  let kind ← field String ev "kind"
  match kind with
  | "rr_machine_transition" => stepLiveRrTransition s ev
  | "clock_model_transition" => stepLiveClockTransition s ev
  | other =>
    if Reference.Protocol.faultSignalSiblingKinds.contains other ||
        Reference.Protocol.shmemRrSiblingKinds.contains other then
      return (true, none, s)
    else
      .error s!"unknown live rr-clock event kind '{other}'"

private def isRrOp : String → Bool
  | "retire" | "rr_switch" | "advance_idle" | "publish_preemption" | "consume_preemption"
  | "send_ipi" | "deliver_due_ipis" | "configure_cpu_service" | "set_vcpu_state"
  | "trigger_hang" | "recover_hang" | "apply_lifecycle" => true
  | _ => false

private def isClockOp : String → Bool
  | "advance_base" | "set_transform" | "read_clock" | "transition_source"
  | "arm_timer" | "check_overdue_timer" => true
  | _ => false

private def stepAbstractEvent (s : LiveRrClockState) (evJson : Json) :
    Except String (Bool × Option String × LiveRrClockState) := do
  let op ← field String evJson "op"
  if isRrOp op then
    let ev ← parseRrEvent evJson
    match Crucible.Vm.RrMachine.machine.attempt s.defaultRr ev with
    | (none, nextRr) => return (true, none, { s with defaultRr := nextRr })
    | (some r, sameRr) => return (false, some (rrRefusalName r), { s with defaultRr := sameRr })
  else if isClockOp op then
    let ev ← parseClockEvent evJson
    match Crucible.Vm.ClockModel.machine.attempt s.defaultClock ev with
    | (none, nextClock) => return (true, none, { s with defaultClock := nextClock })
    | (some r, sameClock) =>
      return (false, some (clockRefusalName r), { s with defaultClock := sameClock })
  else
    throw s!"unknown rr-clock op '{op}'"

private def LiveRrClockState.toJson (s : LiveRrClockState) : Json :=
  Json.mkObj
    [("tracked_rr_nodes", Json.num s.rrNodes.length),
     ("tracked_clock_sources", Json.num s.clockSources.length),
     ("rr_machine", rrStateJson s.defaultRr),
     ("clock_model", clockStateJson s.defaultClock)]

/-- Stateful oracle backend for `"rr-clock"`
(`required_channels: [shmem_rr, fault_signal]`). -/
def rrClockOracle : Reference.Protocol.OracleModel where
  name := "rr-clock"
  oracleId := "crucible-model/rr-clock"
  oracleDigest := "crucible-model:v1:rr-clock"
  requiredChannels :=
    [{ channel := .shmemRr, minPayloadCapBytes := 0 },
     { channel := .faultSignal, minPayloadCapBytes := 0 }]
  optionalChannels := []
  supportsGuidance := false
  create := fun cfg => do
    match LiveRrClockState.init cfg with
    | .error msg => return .error msg
    | .ok initSt =>
      let ref ← IO.mkRef (initSt, (0 : Nat))
      return .ok
        { stepCount := do
            let (_, c) ← ref.get
            return c
          reset := fun rcfg => do
            match LiveRrClockState.init rcfg with
            | .error msg => return .error msg
            | .ok nextSt =>
              ref.set (nextSt, 0)
              return .ok ()
          step := fun evJson => do
            let (st, count) ← ref.get
            let res :=
              if (fieldOpt String evJson "kind").isSome then
                stepLiveTraceEvent st evJson
              else
                stepAbstractEvent st evJson
            match res with
            | .error msg => return .error msg
            | .ok (accepted, refusal?, nextSt) =>
              ref.set (nextSt, if accepted then count + 1 else count)
              return .ok (accepted, refusal?)
          stateJson := do
            let (st, _) ← ref.get
            return st.toJson }

end Reference.RrClock
