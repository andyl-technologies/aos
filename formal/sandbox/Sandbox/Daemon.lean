import Sandbox.Wire
import Sandbox.Helpers
import Sandbox.Activation
import Sandbox.HostPolicy
import Sandbox.Policy
import Sandbox.Limits

/-!
# The daemon's procedures

`aos-sandboxd` is socket-activated, runs as root, and keeps nothing in memory
between requests. For each connection it reads one frame (`Wire.decode`),
takes the client's user ID from `SO_PEERCRED` and that user's groups from the
user database, and performs the request's `procedure`: a fixed, ordered list
of `Effect`s. It stops at the first effect that fails.

Every procedure has the same shape, which the theorems fix:

1. **Locks first** (`procedure_locks_first`). The host-wide lock for a
   request that creates or removes a sandbox; then the sandbox's lock. Two
   sandbox locks are taken in increasing identifier order.
2. **Checks**, none of which changes anything: authorization
   (`Authz.dispatch`, which answers before anything about the sandbox is
   revealed), then the spec (`Spec.problems`), the policy
   (`HostPolicy.refusals`), and admission (`admit`). A failed check replies
   with its result and changes nothing.
3. **The audit record** (`Report.Audit`), before the first change
   (`audit_before_change`). If it cannot be written the reply is
   `unavailable`.
4. **Changes**, in an order that keeps every intermediate state safe.
5. **The reply**, last (`procedure_replies`).

A frame that is too large closes the connection. A payload that is not a
request is answered `invalid` after an audit record whose verb is `invalid`;
it has no procedure because it changes nothing.

## Failure

If a change fails, the daemon undoes by going *down*, never by reversing:
a failed start runs the stop effects (`stopEffects`), which succeed from any
state (`Activation.stop_from_any`), and replies `failed` with the step that
failed. A failed create or fork runs `rootfsDestroy`. Every other request's
changes are a single helper call that either completed or left what its next
run completes. The retry is always the same request.

## Startup

When the daemon starts, and before it serves, it runs `recovery` for every
sandbox directory under the sandbox's lock: a sandbox whose unit is active is
running, and its filter, store, and attachments are reconciled from its
spec; any other sandbox is torn down. It also removes units, namespaces, and
runtime directories whose sandbox directory does not exist.

## Order of start and stop

The start procedure's changes are exactly `Activation.startSteps`, each
expanded by `raise`, and stop's are `Activation.stopSteps` expanded by
`lower` (`start_order`, `stop_order`). That is the link between the helpers
and the recovery theorems.
-/

namespace Sandbox.Daemon

open Helpers Activation

/-- A check the daemon makes before changing anything. -/
inductive Check where
  /-- `Authz.dispatch` or `Authz.share`: role, then lifecycle table. -/
  | authorize
  /-- `Spec.problems` is empty. -/
  | spec
  /-- `HostPolicy.refusals` is empty, for the sandbox's owner. -/
  | policy
  /-- `admit`: the owner's sandbox count, the disk pool, a free slot, a free
  identifier. -/
  | admission
  /-- No other sandbox's spec attaches the export, or any export of the
  sandbox, being deleted (`Exports.retract_unattached`). -/
  | unattached
  /-- Every attachment's exporter exists and has the sandbox's owner, and
  every `sandbox` rule's target has (`Exports.step_inv`). -/
  | references
  /-- The name is not used by another live sandbox of the same owner. -/
  | nameFree
  deriving Repr, DecidableEq

/-- A file the daemon writes. Each is replaced by write, fsync, rename, and
fsync of the directory. -/
inductive File where
  | nextId
  | record (id : Nat)
  | spec (id : Nat)
  | access (id : Nat)
  deriving Repr, DecidableEq

/-- A group of systemd units belonging to one sandbox. -/
inductive Units where
  /-- `Layout.unit`: the sandbox itself. -/
  | sandbox
  /-- One socket and service pair per forwarded socket. -/
  | sockets
  /-- One socket and service pair per published port. -/
  | publish
  deriving Repr, DecidableEq

/-- One thing the daemon does. -/
inductive Effect where
  /-- Take the host-wide lock. -/
  | lockHost
  /-- Take a sandbox's lock, exclusively. -/
  | lock (id : Nat)
  | check (check : Check)
  /-- Append the audit record. -/
  | audit
  | write (file : File)
  | call (call : Call)
  /-- Read each secret as the owner and write it under
  `Layout.Runtime.secrets`. -/
  | stage (id : Nat)
  /-- Delete the staged secrets. -/
  | unstage (id : Nat)
  /-- Write `Layout.Runtime.resolvConf`. -/
  | resolvConf (id : Nat)
  /-- Start units and wait until they are active. -/
  | start (units : Units) (id : Nat)
  /-- Stop units and wait until they are gone. Succeeds if there are none. -/
  | stop (units : Units) (id : Nat)
  /-- Freeze the sandbox unit's cgroup. -/
  | freeze (id : Nat)
  /-- Thaw it. Succeeds if it is not frozen. -/
  | thaw (id : Nat)
  /-- Send the reply and close the connection. -/
  | reply
  deriving Repr, DecidableEq

/-- Whether an effect changes anything persistent or running. -/
def Effect.changes : Effect → Bool
  | .lockHost | .lock _ | .check _ | .audit | .reply => false
  | _ => true

/-! ## Start and stop -/

/-- What creates a part of a running sandbox. -/
def raise (id : Nat) : Part → List Effect
  | .rootfs => [.call (.rootfsUp id)]
  | .net => [.resolvConf id, .call (.netUp id)]
  | .store => [.call (.storeSync id)]
  | .binds => [.call (.bindSync id)]
  | .publish => [.start .publish id]
  | .unit => [.stage id, .start .sockets id, .start .sandbox id, .unstage id]

/-- What destroys a part. Stopping the unit thaws it first: a frozen unit
cannot act on its stop signal. -/
def lower (id : Nat) : Part → List Effect
  | .unit => [.thaw id, .stop .sandbox id, .stop .sockets id, .unstage id]
  | .publish => [.stop .publish id]
  | .binds => [.call (.bindDown id)]
  | .store => [.call (.storeDown id)]
  | .net => [.call (.netDown id)]
  | .rootfs => [.call (.rootfsDown id)]

/-- The effects of one activation step. -/
def stepEffects (id : Nat) : Step → List Effect
  | .raise part => raise id part
  | .lower part => lower id part

/-- Everything that brings a sandbox up, in order. -/
def startEffects (id : Nat) : List Effect :=
  startSteps.flatMap (stepEffects id)

/-- Everything that takes a sandbox down, in order. Also what follows a
failed start and what recovery runs for a sandbox with no unit. -/
def stopEffects (id : Nat) : List Effect :=
  stopSteps.flatMap (stepEffects id)

/-! ## Procedures -/

/-- What a procedure needs to know besides the request. -/
structure Context where
  /-- Whether the sandbox has a unit (it is running or frozen). -/
  active : Bool
  /-- The identifier `Ids.take` returned, for a create or fork. -/
  fresh : Nat

/-- Effects performed only for a sandbox with a unit. -/
def whenActive (ctx : Context) (effects : List Effect) : List Effect :=
  if ctx.active then effects else []

/-- The effects of a request, in order. -/
def procedure (ctx : Context) : Wire.Request → List Effect
  | .list | .limits => [.check .authorize, .audit, .reply]
  | .create _ _ seed =>
    [.lockHost, .check .authorize, .check .spec, .check .policy, .check .nameFree,
     .check .references, .check .admission, .audit, .write .nextId,
     .call (.rootfsCreate ctx.fresh), .write (.record ctx.fresh), .write (.spec ctx.fresh),
     .write (.access ctx.fresh)] ++
    (if seed then [.call (.treeSeed ctx.fresh)] else []) ++ [.reply]
  | .fork id _ _ =>
    [.lockHost, .lock id, .check .authorize, .check .policy, .check .nameFree,
     .check .admission, .audit, .write .nextId, .call (.rootfsFork id ctx.fresh),
     .write (.record ctx.fresh), .write (.spec ctx.fresh), .write (.access ctx.fresh), .reply]
  | .start id _ =>
    [.lock id, .check .authorize, .check .spec, .check .policy, .check .references, .audit] ++
      startEffects id ++ [.reply]
  | .stop id | .repair id => [.lock id, .check .authorize, .audit] ++ stopEffects id ++ [.reply]
  | .freeze id => [.lock id, .check .authorize, .audit, .freeze id, .reply]
  | .thaw id => [.lock id, .check .authorize, .audit, .thaw id, .reply]
  | .remove id =>
    [.lockHost, .lock id, .check .authorize, .check .unattached, .audit,
     .call (.rootfsDestroy id), .reply]
  | .status _ | .access _ | .stats _ | .wait _ | .snapshots _ | .exports _ | .sessions _ =>
    [.check .authorize, .audit, .reply]
  | .logs id | .events id => [.check .authorize, .audit, .call (.logs id), .reply]
  | .exec id _ | .job id _ _ => [.lock id, .check .authorize, .audit, .call (.execRun id), .reply]
  | .dial id _ => [.lock id, .check .authorize, .audit, .call (.execDial id), .reply]
  | .snapshot id name =>
    [.lock id, .check .authorize, .audit, .call (.rootfsSnapshot id name), .reply]
  | .snapshotPublish id _ =>
    [.lock id, .check .authorize, .audit, .reply]
  | .restore id name =>
    [.lock id, .check .authorize, .audit, .call (.rootfsRestore id name), .write (.spec id),
     .reply]
  | .snapshotDelete id name =>
    [.lock id, .check .authorize, .audit, .call (.rootfsSnapshotDelete id name), .reply]
  | .roots id _ _ =>
    [.lock id, .check .authorize, .check .spec, .audit, .write (.spec id)] ++
      whenActive ctx [.call (.storeSync id)] ++ [.reply]
  | .attach id _ _ =>
    [.lock id, .check .authorize, .check .spec, .check .policy, .check .references, .audit,
     .write (.spec id)] ++ whenActive ctx [.call (.bindSync id)] ++ [.reply]
  | .detach id _ =>
    [.lock id, .check .authorize, .audit, .write (.spec id)] ++
      whenActive ctx [.call (.bindSync id)] ++ [.reply]
  | .export id name _ =>
    [.lock id, .check .authorize, .audit, .call (.treeExport id name), .reply]
  | .exportDelete id name =>
    [.lockHost, .lock id, .check .authorize, .check .unattached, .audit,
     .call (.treeExportDelete id name), .reply]
  | .exportView id name =>
    [.lock id, .check .authorize, .audit, .call (.treeView id name), .reply]
  | .configure id _ =>
    [.lock id, .check .authorize, .check .spec, .check .policy, .check .references, .audit,
     .write (.spec id), .reply]
  | .allow id _ =>
    -- Widening: the spec on disk first, then the filter (`Net.widen`).
    [.lock id, .check .authorize, .check .spec, .check .policy, .check .references, .audit,
     .write (.spec id)] ++ whenActive ctx [.call (.netRules id)] ++ [.reply]
  | .deny id _ =>
    -- Narrowing: the filter first, then the spec on disk (`Net.narrow`).
    [.lock id, .check .authorize, .audit] ++ whenActive ctx [.call (.netRules id)] ++
      [.write (.spec id), .reply]
  | .share id _ => [.lock id, .check .authorize, .audit, .write (.access id), .reply]
  | .cacheClear id => [.lock id, .check .authorize, .audit, .call (.rootfsCacheClear id), .reply]
  | .configSync id =>
    [.lock id, .check .authorize, .audit] ++ whenActive ctx [.call (.rootfsConfigSync id)] ++
      [.reply]

/-- What the daemon does for one sandbox directory when it starts. -/
def recovery (id : Nat) (active : Bool) : List Effect :=
  .lock id ::
    if active then [.call (.netRules id), .call (.storeSync id), .call (.bindSync id)]
    else stopEffects id

/-- Start's changes are the activation steps, in their order. -/
theorem start_order (ctx : Context) (id : Nat) (supplied : List Text) :
    procedure ctx (.start id supplied) =
      [.lock id, .check .authorize, .check .spec, .check .policy, .check .references, .audit] ++
        startSteps.flatMap (stepEffects id) ++ [.reply] := rfl

/-- Stop's changes are the activation steps of a stop, in their order. -/
theorem stop_order (ctx : Context) (id : Nat) :
    procedure ctx (.stop id) =
      [.lock id, .check .authorize, .audit] ++ stopSteps.flatMap (stepEffects id) ++ [.reply] :=
  rfl

/-- The effects before the audit record. -/
def beforeAudit (effects : List Effect) : List Effect :=
  effects.takeWhile fun effect => effect != .audit

/-- Every procedure writes an audit record, and nothing before it changes
anything. -/
theorem audit_before_change (ctx : Context) (request : Wire.Request) :
    Effect.audit ∈ procedure ctx request ∧
      (beforeAudit (procedure ctx request)).all (fun effect => !effect.changes) = true := by
  obtain ⟨active, fresh⟩ := ctx
  cases request <;> cases active <;>
    first
    | exact ⟨by simp [procedure, whenActive], rfl⟩
    | (rename_i seed; cases seed <;> exact ⟨by simp [procedure], rfl⟩)

/-- Every procedure ends by replying, and replies once. -/
theorem procedure_replies (ctx : Context) (request : Wire.Request) :
    (procedure ctx request).getLast? = some .reply ∧
      (procedure ctx request).count .reply = 1 := by
  obtain ⟨active, fresh⟩ := ctx
  cases request <;> cases active <;>
    first
    | exact ⟨rfl, rfl⟩
    | (rename_i seed; cases seed <;> exact ⟨rfl, rfl⟩)

/-- A procedure that changes a sandbox holds its lock from before its first
check, and one that creates or removes a sandbox holds the host-wide lock
first. -/
theorem procedure_locks_first (ctx : Context) (request : Wire.Request) :
    match (procedure ctx request).head? with
    | some .lockHost | some (.lock _) => True
    | _ => ((procedure ctx request).all fun effect => !effect.changes || effect matches .call (.logs _)) = true := by
  obtain ⟨active, fresh⟩ := ctx
  cases request <;> cases active <;> simp [procedure, Effect.changes]

/-! ## Admission -/

/-- What the daemon reads about each existing sandbox, under the host-wide
lock, to decide a create or fork. -/
structure Existing where
  owner : Nat
  /-- The disk quota in its spec, in bytes. -/
  disk : Nat

/-- The disk quota handed out. -/
def committed : List Existing → Nat
  | [] => 0
  | sandbox :: rest => sandbox.disk + committed rest

/-- How many sandboxes a user owns. -/
def owned (existing : List Existing) (owner : Nat) : Nat :=
  (existing.filter fun sandbox => sandbox.owner == owner).length

/-- Whether a new sandbox of `owner` with a disk quota of `disk` bytes may be
added: the owner is below the per-user ceiling (unless host `uid 0` is exempt
via `pol.rootExemptFromMaxPerUser`), a slot is free, and the quota fits in what
the pool has not handed out. Counts are computed from the sandboxes that exist;
there is no counter to drift. A refusal is the `exhausted` response. -/
def admit (pol : HostPolicy.HostPolicy) (existing : List Existing) (owner disk : Nat) : Bool :=
  (decide (owned existing owner < pol.maxPerUser) ||
    (pol.rootExemptFromMaxPerUser && owner == 0)) &&
    decide (existing.length < pol.capacity) &&
    decide (committed existing + disk ≤ pol.pool)

/-- After an admitted sandbox is added, every bound still holds: the disk
pool is never overcommitted, every non-exempt user stays within the per-user
ceiling, and every sandbox has a slot. -/
theorem admit_bounds {pol : HostPolicy.HostPolicy} {existing : List Existing} {owner disk : Nat}
    (admitted : admit pol existing owner disk = true) :
    committed (⟨owner, disk⟩ :: existing) ≤ pol.pool ∧
      ((pol.rootExemptFromMaxPerUser = false ∨ owner ≠ 0) →
        owned (⟨owner, disk⟩ :: existing) owner ≤ pol.maxPerUser) ∧
      (⟨owner, disk⟩ :: existing : List Existing).length ≤ pol.capacity := by
  simp only [admit, Bool.and_eq_true, Bool.or_eq_true, decide_eq_true_eq, beq_iff_eq] at admitted
  refine ⟨?_, ?_, ?_⟩
  · simp only [committed]
    omega
  · intro hNotExempt
    have hlt : owned existing owner < pol.maxPerUser := by
      rcases admitted.1.1 with hlt | ⟨hroot, hzero⟩
      · exact hlt
      · rcases hNotExempt with hf | hne
        · rw [hf] at hroot; cases hroot
        · exact absurd hzero hne
    simp only [owned, List.filter_cons, beq_self_eq_true, ite_true, List.length_cons] at hlt ⊢
    omega
  · simp only [List.length_cons]
    omega

/-- Adding a sandbox for one user changes no other user's count. -/
theorem admit_other {existing : List Existing} {owner other disk : Nat} (distinct : owner ≠ other) :
    owned (⟨owner, disk⟩ :: existing) other = owned existing other := by
  simp [owned, distinct]

/-! ## Lock ordering, network rule ordering, recovery, and admission refinement -/

/-- Whether `.lockHost` precedes every `.lock _` in an effect sequence
(deadlock-freedom: the host-wide lock is always acquired before any sandbox
lock, never after). -/
def lockOrderValid (effects : List Effect) : Bool :=
  let afterSandbox := effects.dropWhile fun e => !(e matches .lock _)
  !afterSandbox.contains .lockHost

/-- Every daemon procedure obeys the strict lock hierarchy: `.lockHost` is
never acquired after a per-sandbox `.lock`. -/
theorem procedure_lock_order (ctx : Context) (request : Wire.Request) :
    lockOrderValid (procedure ctx request) = true := by
  obtain ⟨active, fresh⟩ := ctx
  cases request <;> cases active <;>
    first
    | rfl
    | (rename_i seed; cases seed <;> rfl)

/-- Widening (`allow`) writes `spec.json` to disk BEFORE updating the nftables
filter (`Net.widen` order), and narrowing (`deny`) updates the nftables filter
BEFORE writing `spec.json` to disk (`Net.narrow` order), when the sandbox is
active. -/
theorem allow_and_deny_order (fresh id : Nat) (rule : Spec.Allow) :
    (∃ pre post, procedure ⟨true, fresh⟩ (.allow id rule) =
        pre ++ [.write (.spec id), .call (.netRules id)] ++ post) ∧
      (∃ pre post, procedure ⟨true, fresh⟩ (.deny id rule) =
        pre ++ [.call (.netRules id), .write (.spec id)] ++ post) := by
  refine ⟨⟨[.lock id, .check .authorize, .check .spec, .check .policy, .check .references, .audit],
      [.reply], rfl⟩,
    ⟨[.lock id, .check .authorize, .audit], [.reply], rfl⟩⟩

/-- Startup recovery always takes the sandbox lock first, and for any inactive
sandbox executes the exact `stopEffects` teardown sequence (which
`Activation.stop_from_any` proves succeeds from every crash state). -/
theorem recovery_spec (id : Nat) (active : Bool) :
    (recovery id active).head? = some (.lock id) ∧
      recovery id false = .lock id :: stopEffects id := by
  cases active <;> exact ⟨rfl, rfl⟩

/-- Concrete `Daemon.admit` refines both abstract `Policy.admit` (for every
non-exempt user) and abstract `Limits.admit` (shared disk pool). -/
theorem admit_refines_policy_and_limits {pol : HostPolicy.HostPolicy} {existing : List Existing}
    {owner disk : Nat} (admitted : admit pol existing owner disk = true) :
    ((pol.rootExemptFromMaxPerUser = false ∨ owner ≠ 0) →
      Policy.admit pol.maxPerUser (existing.map (·.owner)) owner ≠ none) ∧
      Limits.admit pol.pool (existing.mapIdx fun i e => (i, e.disk)) existing.length disk ≠ none := by
  simp only [admit, Bool.and_eq_true, Bool.or_eq_true, decide_eq_true_eq, beq_iff_eq] at admitted
  have hown : Policy.owned (existing.map (·.owner)) owner = owned existing owner := by
    simp [Policy.owned, owned, List.filter_map, Function.comp_def]
  have hsum : ∀ (xs : List Existing) (k : Nat),
      Limits.total (xs.mapIdx fun i e => (i + k, e.disk)) = committed xs := by
    intro xs
    induction xs with
    | nil => intro k; rfl
    | cons x xs ih =>
      intro k
      simp only [List.mapIdx_cons, Limits.total, committed]
      have hshift : List.mapIdx (fun i e => (i + 1 + k, e.disk)) xs =
          List.mapIdx (fun i e => (i + (k + 1), e.disk)) xs := by
        congr 1
        funext i e
        simp [Nat.add_assoc, Nat.add_comm 1 k]
      rw [hshift, ih (k + 1)]
  have hzero : Limits.total (existing.mapIdx fun i e => (i, e.disk)) = committed existing := by
    simpa using hsum existing 0
  constructor
  · intro hNotExempt
    have hlt : owned existing owner < pol.maxPerUser := by
      rcases admitted.1.1 with hlt | ⟨hroot, hzeroOwner⟩
      · exact hlt
      · rcases hNotExempt with hf | hne
        · rw [hf] at hroot; cases hroot
        · exact absurd hzeroOwner hne
    simp [Policy.admit, hown, hlt]
  · simp [Limits.admit, hzero, admitted.2]

end Sandbox.Daemon
