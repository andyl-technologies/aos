import Hub.Machine

/-!
# Asymmetric Worker-vs-Native rolling-deploy compatibility

In a hybrid deployment, the edge Worker (`aos-hub-worker`) and the Native
control plane (`aos-hub`) are deployed independently. During a rolling upgrade
from release `n` to release `n + 1`, either component may upgrade first,
temporarily exposing an N/N-1 mismatch in `console_asset_version`.

Blocking Native startup until `console_asset_version` matches exactly creates a
deployment deadlock whenever Native rolls ahead of the Worker (or when the
Worker is momentarily unreachable during rollout). Instead:

1. **Native starts and reconciles capabilities asynchronously.** Console asset
   skew (`assetVersionSkew`) is logged and retried in the background without
   blocking startup or failing `/healthz`.
2. **Storage-work boundaries remain fail-closed.** Deployment identity and
   storage-work protocol compatibility are checked independently on every plan;
   rolling-deploy asset tolerance never relaxes deployment or protocol checks.
3. **Both rollout orders converge.** Whether the Worker upgrades first
   (`upgradeWorker` then `upgradeNative`) or Native upgrades first
   (`upgradeNative` then `upgradeWorker`), every intermediate state stays within
   N/N-1 tolerance and the completed rollout returns to `ready`.

## Theorems

* `converged_iff`: a capability probe reports `ready` exactly when deployment
  identity, storage protocol, and console asset version all agree.
* `storage_mismatch_always_refused`: deployment or storage-protocol mismatch
  always yields `storageMismatch` and refuses storage work execution.
* `worker_first_rollout_converges`: upgrading the Worker before Native stays
  tolerant during the N/N-1 window and converges to `ready` once Native updates.
* `native_first_rollout_converges`: upgrading Native before the Worker stays
  tolerant during the N/N-1 window and converges to `ready` once the Worker
  updates.
-/

namespace Hub.Runtime.RollingDeploy

/-- Result of probing the paired hybrid Worker's capabilities. -/
inductive ProbeOutcome where
  /-- Storage contract and console asset version both match. -/
  | ready
  /-- Storage contract matches, but console asset versions temporarily differ. -/
  | assetVersionSkew (expected : Nat) (actual : Option Nat)
  /-- Deployment identity or storage protocol mismatch (or unreachable). -/
  | storageMismatch
  deriving DecidableEq, Repr

/-- Snapshot of a hybrid deployment's Native and Worker versions. -/
structure DeployState where
  /-- Console asset version compiled into Native. -/
  nativeAsset : Nat
  /-- Console asset version advertised by the Worker, if reachable. -/
  workerAsset : Option Nat
  /-- Whether Native and Worker share the same `HUB_DEPLOYMENT_ID`. -/
  deploymentMatches : Bool
  /-- Whether Native and Worker share a compatible storage-work protocol. -/
  storageProtocolMatches : Bool
  deriving DecidableEq, Repr

/-- Evaluates a capability probe against `s`. -/
def probe (s : DeployState) : ProbeOutcome :=
  if !s.deploymentMatches || !s.storageProtocolMatches then
    .storageMismatch
  else if s.workerAsset = some s.nativeAsset then
    .ready
  else
    .assetVersionSkew s.nativeAsset s.workerAsset

/-- Whether actual storage-work plans may execute against this Worker. -/
def storageWorkAllowed (s : DeployState) : Bool :=
  s.deploymentMatches && s.storageProtocolMatches

/-- Whether Native may start and serve while reconciling capabilities in the
background: always true for asset skew or transient unavailability. -/
def nativeStartupAllowed (_s : DeployState) : Bool :=
  true

/-- Whether an observed console asset pair lies within the N/N-1 rolling-deploy
window. -/
def withinAdjacentWindow (nativeAsset : Nat) : Option Nat → Bool
  | none => false
  | some workerAsset =>
    decide (nativeAsset = workerAsset) ||
      decide (nativeAsset + 1 = workerAsset) ||
      decide (workerAsset + 1 = nativeAsset)

/-- Upgrades the Worker's console bundle to `next`. -/
def upgradeWorker (s : DeployState) (next : Nat) : DeployState :=
  { s with workerAsset := some next }

/-- Upgrades Native's console bundle to `next`. -/
def upgradeNative (s : DeployState) (next : Nat) : DeployState :=
  { s with nativeAsset := next }

/-- A probe reports `ready` exactly when deployment identity, storage protocol,
and console asset version all match. -/
theorem converged_iff (s : DeployState) :
    probe s = .ready ↔
      s.deploymentMatches = true ∧ s.storageProtocolMatches = true ∧
        s.workerAsset = some s.nativeAsset := by
  unfold probe
  cases hd : s.deploymentMatches <;> cases hp : s.storageProtocolMatches <;> simp

/-- Any deployment or storage-protocol mismatch fails closed on both the probe
and actual storage-work execution. -/
theorem storage_mismatch_always_refused {s : DeployState}
    (bad : s.deploymentMatches = false ∨ s.storageProtocolMatches = false) :
    probe s = .storageMismatch ∧ storageWorkAllowed s = false := by
  rcases bad with h | h <;> simp [probe, storageWorkAllowed, h]

/-- Upgrading the Worker first (`n -> n + 1`) enters an adjacent N/N-1 skew
state where storage work stays allowed and Native never deadlocks, then
converges back to `ready` once Native upgrades to `n + 1`. -/
theorem worker_first_rollout_converges (n : Nat) :
    let start : DeployState :=
      { nativeAsset := n, workerAsset := some n,
        deploymentMatches := true, storageProtocolMatches := true }
    let mid := upgradeWorker start (n + 1)
    let done := upgradeNative mid (n + 1)
    probe start = .ready ∧
      probe mid = .assetVersionSkew n (some (n + 1)) ∧
      withinAdjacentWindow mid.nativeAsset mid.workerAsset = true ∧
      storageWorkAllowed mid = true ∧
      nativeStartupAllowed mid = true ∧
      probe done = .ready := by
  simp [probe, upgradeWorker, upgradeNative, withinAdjacentWindow,
    storageWorkAllowed, nativeStartupAllowed]

/-- Upgrading Native first (`n -> n + 1`) enters an adjacent N/N-1 skew state
where storage work stays allowed and Native never deadlocks, then converges
back to `ready` once the Worker upgrades to `n + 1`. -/
theorem native_first_rollout_converges (n : Nat) :
    let start : DeployState :=
      { nativeAsset := n, workerAsset := some n,
        deploymentMatches := true, storageProtocolMatches := true }
    let mid := upgradeNative start (n + 1)
    let done := upgradeWorker mid (n + 1)
    probe start = .ready ∧
      probe mid = .assetVersionSkew (n + 1) (some n) ∧
      withinAdjacentWindow mid.nativeAsset mid.workerAsset = true ∧
      storageWorkAllowed mid = true ∧
      nativeStartupAllowed mid = true ∧
      probe done = .ready := by
  simp [probe, upgradeWorker, upgradeNative, withinAdjacentWindow,
    storageWorkAllowed, nativeStartupAllowed]

end Hub.Runtime.RollingDeploy
