import Sandbox.Proxy

/-!
# The Nix proxy, concretely

`aos-sbx-nixproxy` runs as one service per sandbox (`Layout.proxyUnit`),
listens on `Layout.Runtime.nixSocket`, and connects each client to the host's
Nix daemon **as an unprivileged user that is not a trusted user of Nix**. It
speaks the Nix worker protocol in both directions and reads only as much of
each request as it needs to classify it.

`classify` is the proxy's whole policy: a closed table from worker-protocol
operation numbers to the four request classes of `Proxy`. An operation not in
the table is refused (`classify_closed`), so a new operation in a later Nix
is refused until someone decides what it is.

`SetOptions` is forwarded with its override list emptied (`sanitize`). The
host daemon would ignore trusted settings from this connection anyway; the
proxy does not rely on it.

After a `realize` operation succeeds, and before the proxy relays the reply,
it adds the realized paths to the spec's roots and runs `aos-sbx-store sync`
(`Proxy.handle`). If that fails, the client gets a failure.

The operation numbers were checked against `worker-protocol.hh` of Nix
2.24.12, the release AOS packages. An operation absent from the table,
including the header's remaining obsolete ones, is refused. A VM test builds through the proxy and
exercises one operation of each class.
-/

namespace Sandbox.NixProxy

/-- What the proxy does with an operation. -/
inductive Class where
  /-- Forward; it reads store state only. -/
  | query
  /-- Forward; on success, root and mount what it made valid. -/
  | realize
  /-- Forward `SetOptions` with every override removed. -/
  | settings
  /-- Refuse without forwarding. -/
  | refuse
  deriving Repr, DecidableEq

/-- The operations the proxy knows, by worker-protocol number. -/
def table : List (Nat × Class) :=
  [(1, .query),     -- IsValidPath
   (3, .query),     -- HasSubstitutes
   (5, .query),     -- QueryReferences (obsolete)
   (6, .query),     -- QueryReferrers
   (7, .realize),   -- AddToStore
   (8, .realize),   -- AddTextToStore (obsolete)
   (9, .realize),   -- BuildPaths
   (10, .realize),  -- EnsurePath
   (11, .query),    -- AddTempRoot
   (12, .refuse),   -- AddIndirectRoot
   (13, .query),    -- SyncWithGC (obsolete)
   (14, .refuse),   -- FindRoots
   (18, .query),    -- QueryDeriver (obsolete)
   (19, .settings), -- SetOptions
   (20, .refuse),   -- CollectGarbage
   (21, .query),    -- QuerySubstitutablePathInfo
   (22, .query),    -- QueryDerivationOutputs (obsolete)
   (23, .refuse),   -- QueryAllValidPaths (blocked: leaks host store inventory)
   (26, .query),    -- QueryPathInfo
   (29, .query),    -- QueryPathFromHashPart
   (30, .query),    -- QuerySubstitutablePathInfos
   (31, .query),    -- QueryValidPaths
   (32, .query),    -- QuerySubstitutablePaths
   (33, .query),    -- QueryValidDerivers
   (34, .refuse),   -- OptimiseStore
   (35, .refuse),   -- VerifyStore
   (36, .realize),  -- BuildDerivation
   (37, .refuse),   -- AddSignatures
   (38, .refuse),   -- NarFromPath (blocked: leaks arbitrary host store paths)
   (39, .realize),  -- AddToStoreNar
   (40, .query),    -- QueryMissing
   (41, .query),    -- QueryDerivationOutputMap
   (42, .refuse),   -- RegisterDrvOutput
   (43, .query),    -- QueryRealisation
   (44, .realize),  -- AddMultipleToStore
   (45, .refuse),   -- AddBuildLog
   (46, .realize),  -- BuildPathsWithResults
   (47, .refuse)]   -- AddPermRoot

/-- What the proxy does with an operation number. -/
def classify (op : Nat) : Class :=
  match table.find? fun entry => entry.1 == op with
  | some entry => entry.2
  | none => .refuse

/-- The override list the proxy forwards in place of the client's. -/
def sanitize {α : Type} (_overrides : List α) : List α := []

/-- An operation is forwarded only if the table lists it. -/
theorem classify_closed {op : Nat} (forwarded : classify op ≠ .refuse) :
    ∃ entry ∈ table, entry.1 = op := by
  unfold classify at forwarded
  split at forwarded
  · next entry found =>
    exact ⟨entry, List.mem_of_find?_eq_some found, by simpa using List.find?_some found⟩
  · exact absurd rfl forwarded

/-- No operation appears twice in the table. -/
theorem table_distinct : (table.map (·.1)).Nodup := by decide

/-- Everything that changes daemon-wide state, registers a root outside the
sandbox's control, or reveals the host's roots is refused. -/
theorem administrative_refused :
    ∀ op ∈ [12, 14, 20, 34, 35, 37, 42, 45, 47], classify op = .refuse := by decide

/-- No client override survives. -/
theorem sanitize_empty {α : Type} (overrides : List α) : sanitize overrides = [] := rfl

/-- The abstract request a forwarded operation is, for `Proxy.handle`. -/
def toRequest {α : Type} (op : Nat) (subject : α) (outputs : List α) : Proxy.Request α :=
  match classify op with
  | .query | .settings => .query subject
  | .realize => .realize outputs
  | .refuse => .administer

/-- The proxy forwards exactly what the table does not refuse. -/
theorem toRequest_forwards {α : Type} (op : Nat) (subject : α) (outputs : List α) :
    Proxy.forwards (toRequest op subject outputs) = (classify op != .refuse) := by
  unfold toRequest
  cases classify op <;> rfl

/-- Every realization operation (build/substitute/add) is classified as
`.realize`, so `Proxy.handle` always roots and mounts its outputs before
replying. -/
theorem realize_ops_classified :
    ∀ op ∈ [7, 8, 9, 10, 36, 39, 44, 46], classify op = .realize := by decide

/-- `SetOptions` (19) is classified as `.settings`, never forwarded raw with
client overrides. -/
theorem setOptions_sanitized : classify 19 = .settings := by decide

/-- Refused worker operations map to `Proxy.Request.administer` and leave the
proxy session unchanged with `.refused`. -/
theorem refused_op_inert {α : Type} [DecidableEq α] {g : Store.Graph α} {fuel : Nat}
    {s : Proxy.Session α} {op : Nat} (refused : classify op = .refuse)
    (subject : α) (outputs : List α) :
    Proxy.handle g fuel s (toRequest op subject outputs) = (.refused, s) := by
  simp [toRequest, refused, Proxy.handle]

end Sandbox.NixProxy
