import Hub.Base

/-!
# The OCI registry: catalog, roots, objects, and runs

One registry is one protocol. This module is its state: the rows the
database keeps for a registry, the objects its placements hold, and the
vocabulary the steps in `Hub.Oci.Gc` are written in.

## The state row

`oci_registry_state` is the one row every catalog-affecting transaction of a
registry writes. It carries three things, and all three live on the *same
row* so that a comparison of any of them is a comparison on a row the
transaction writes:

* `epoch` (`mutation_epoch`): a counter. Every catalog-affecting writer adds
  one in the transaction that makes its change.
* `lock` (`gc_run_id`): the garbage-collection run that owns the registry
  while it deletes, or nothing. A lock row in another table is allowed as a
  mirror for foreign keys; the guard every writer evaluates reads this column.
* `fence` (`purge_operation_id`): the registry-deletion operation that is
  collecting the final inventories, or nothing.

A writer's statement is `UPDATE oci_registry_state SET mutation_epoch =
mutation_epoch + 1 WHERE registry_id = ? AND gc_run_id IS NULL AND
purge_operation_id IS NULL`, expecting one row. A collector's apply sets
`gc_run_id` with `WHERE mutation_epoch = :captured AND gc_run_id IS NULL AND
purge_operation_id IS NULL`. Both write the row, so the database serializes
them and each sees the other's committed columns: of a writer and an apply
racing from one epoch, exactly one commits. A guard of the shape `NOT EXISTS
(SELECT 1 FROM oci_gc_registry_locks ...)` does not have that property on a
database with statement snapshots; `Hub.Oci.Counterexample` shows what goes
wrong.

## The catalog

* A **blob** row (`oci_blobs` joined with its surface object) is keyed by
  digest. A manifest is a blob with `children`: the digests its descriptor
  edges name. Rows and edges are identity-immutable: `children`, `placed`,
  and `size` never change after the row is inserted.
* `lifecycle` is `active`, `tombstoned`, or `deleting`. A garbage-collection
  apply moves candidates to `tombstoned`. A candidate moves on to `deleting`
  in the transaction that records the first delete request for it, *before*
  the request is sent. The distinction is what makes a failed run
  recoverable: a tombstoned row has had no provider call made against it and
  can be put back; a deleting row may already be gone.
* `since` (`unreferenced_since`) is when the row last became unrooted. It is
  written only by the transaction that removes the last root or inserts the
  row, and cleared only by the transaction that adds a root.
* A **root** names a digest that must be kept: a tag, a release root, a
  retained tag-history entry, a lease, an upload session in flight, or a
  publication in flight. The first three are owned by the catalog and are
  what a retiring run drops. The last three are owned by writers in flight
  and nothing but their owner removes them.
* A **claim** (`oci_blob_claims`) is the right to materialize one digest. Its
  holder writes the canonical object and is the only party that inserts the
  blob row. The claim remembers which placements the holder wrote and the
  upload version each write was given.

## Objects

`store p d` is the provider's upload version of the object at placement `p`
under the canonical key of digest `d`, if there is one. The key is
content-addressed and every writer verifies the digest of what it writes, so
the object at that key, when present, holds the bytes of `d`; what varies is
*which upload* it is. Every PUT receives a new upload version
(`Hub.Store.identical_upload_differs`), and a conditional delete names the
version it means to remove.

An **intent** is a delete request that has been recorded and may have been
sent. Nothing ever removes an intent: a request that was sent can arrive at
any later time, and the protocol is safe whenever it arrives.

## Runs

A garbage-collection **run** (`oci_gc_runs`) carries the epoch it was planned
at, its candidates, and one **action** per candidate and placement, with the
upload version the plan observed there. After finalization it also records
what happened to each candidate: `removed`, `restored`, or `leaked`.

## Theorems

* `rooted_iff`: a digest is rooted when some root names it.
* `State.unlocked_iff`: a registry is unlocked when neither the lock nor the
  fence is held.
* `ActionPhase.terminal_iff`: an action is terminal when it is confirmed or
  dead.
* `pending_set_lt`: recording an unfinished action dead leaves fewer
  unfinished actions.
* `pending_zero`, `pending_pos`: a run with no unfinished action has every
  action terminal, and a run with one can name it.
-/

namespace Hub.Oci

/-! ## Rows -/

/-- Where a blob row is in its life (`oci_blobs.lifecycle_state`). -/
inductive Lifecycle where
  /-- Catalogued and served. -/
  | active
  /-- A garbage-collection apply has marked the row, and no delete request
  has been recorded for it. Pulls and pushes refuse it. It can be restored. -/
  | tombstoned
  /-- A delete request for the row has been recorded and may have been sent.
  The object may be gone at any placement. It cannot be restored. -/
  | deleting
  deriving DecidableEq, Repr

/-- One blob or manifest row, keyed by its digest. -/
structure Blob where
  /-- The digests this manifest's descriptor edges name. Empty for a layer or
  a config. Immutable. -/
  children : List Nat
  /-- The placements the catalog records the object as present on
  (`object_placements`). Immutable. -/
  placed : List Nat
  /-- The size in bytes, which is also the quota charge. Immutable. -/
  size : Nat
  /-- Where the row is in its life. -/
  lifecycle : Lifecycle
  /-- When the row last became unrooted (`unreferenced_since`), on the clock
  of the writer that removed the last root. Absent while the row is rooted. -/
  since : Option Nat
  deriving DecidableEq, Repr

/-- What kind of thing keeps a digest. -/
inductive RootKind where
  /-- A tag (`oci_tags`). -/
  | tag
  /-- A signed release root (`oci_release_roots`). -/
  | release
  /-- A retained tag-history entry (`oci_tag_history`). -/
  | history
  /-- An unexpired lease (`oci_leases`, and image snapshot leases). -/
  | lease
  /-- An upload session in `active` or `completing` that names the digest. -/
  | upload
  /-- A publication session in `preparing` or `committing` that lists the
  digest. -/
  | publication
  deriving DecidableEq, Repr

/-- Whether a root belongs to the catalog. A retiring run drops catalog-owned
roots; it never drops a root that a writer in flight holds. -/
def RootKind.catalogOwned : RootKind → Bool
  | .tag | .release | .history => true
  | .lease | .upload | .publication => false

/-- One root: a reason to keep a digest. -/
structure Root where
  /-- The kind of root. -/
  kind : RootKind
  /-- The row that holds it: a tag, a session, a lease. -/
  source : Nat
  /-- The digest it keeps. -/
  digest : Nat
  deriving DecidableEq, Repr

/-- Where one placement action is (`oci_gc_placement_actions.state`, as the
run sees it; `Hub.Oci.Actions` gives the claim protocol underneath). -/
inductive ActionPhase where
  /-- No delete request has been recorded. -/
  | waiting
  /-- A delete request has been recorded and may have been sent. -/
  | sent
  /-- The provider confirmed the object deleted or absent. Terminal. -/
  | confirmed
  /-- The action ran out of attempts or was abandoned. Terminal. -/
  | dead
  deriving DecidableEq, Repr

/-- Whether an action is finished. -/
def ActionPhase.terminal : ActionPhase → Bool
  | .confirmed | .dead => true
  | .waiting | .sent => false

/-- An action is terminal when it is confirmed or dead. -/
theorem ActionPhase.terminal_iff (phase : ActionPhase) :
    phase.terminal = true ↔ phase = .confirmed ∨ phase = .dead := by
  cases phase <;> simp [ActionPhase.terminal]

/-- One action of a run: delete one digest's object on one placement. -/
structure Action where
  /-- The digest whose object is to be deleted. -/
  digest : Nat
  /-- The placement to delete it from. -/
  placement : Nat
  /-- The upload version the plan observed there, which the delete names. -/
  version : Nat
  /-- Where the action is. -/
  phase : ActionPhase
  deriving DecidableEq, Repr

/-- Where a run is (`oci_gc_runs.state`). -/
inductive RunPhase where
  /-- Waiting for review. -/
  | planned
  /-- Applied: it owns the registry lock and its candidates are tombstoned. -/
  | applying
  /-- Finalized. Terminal. -/
  | complete
  /-- Cancelled, or its review window ran out. Terminal. -/
  | aborted
  /-- Planned against a blocker; never applicable. Terminal. -/
  | failed
  deriving DecidableEq, Repr

/-- One garbage-collection run. -/
structure Run where
  /-- Where the run is. -/
  phase : RunPhase
  /-- The registry epoch the plan was computed at. -/
  captured : Nat
  /-- Whether the run retires the registry's catalog: it drops catalog-owned
  roots of its candidates and ignores grace. -/
  retire : Bool
  /-- When the review window closes, on the planner's clock. -/
  expires : Nat
  /-- The digests the run means to delete. -/
  candidates : List Nat
  /-- One action per candidate and placement. An action is named by its
  position in this list. -/
  actions : List Action
  /-- After finalization: the candidates whose rows were removed and whose
  quota was released. -/
  removed : List Nat
  /-- After finalization: the candidates whose rows were made active again
  because no delete request was ever recorded for them. -/
  restored : List Nat
  /-- After finalization: the digest and placement of every action that was
  not confirmed for a removed candidate. An object may remain there with no
  catalog row; `Hub.Oci.Repair` removes it. -/
  leaked : List (Nat × Nat)
  deriving DecidableEq, Repr

/-- A recorded delete request: remove the object of `digest` on `placement`
if its upload version is `version`. -/
structure Intent where
  /-- The placement the request addresses. -/
  placement : Nat
  /-- The digest whose canonical key it addresses. -/
  digest : Nat
  /-- The upload version it is conditional on. -/
  version : Nat
  deriving DecidableEq, Repr

/-! ## State -/

/-- One registry: its state row, catalog, objects, and runs. -/
structure State where
  /-- `oci_registry_state.mutation_epoch`. -/
  epoch : Nat
  /-- The run that holds the registry lock, kept on the state row. -/
  lock : Option Nat
  /-- The deletion operation that holds the purge fence, kept on the state
  row. -/
  fence : Option Nat
  /-- The untagged grace in seconds (`oci_retention_policies`). -/
  grace : Nat
  /-- Whether an enabled route serves the registry's OCI paths. -/
  routeEnabled : Bool
  /-- The blob rows by digest. -/
  blobs : Map Nat Blob
  /-- Every digest that was ever catalogued. Bookkeeping: it stands for the
  database's ability to scan the table for the manifests that name a digest. -/
  known : List Nat
  /-- The roots. -/
  roots : List Root
  /-- The materialization claims by digest, each with the placements its
  holder wrote and the upload version of each write. -/
  claims : Map Nat (List (Nat × Nat))
  /-- The upload version of the object at each placement and digest. -/
  store : Nat → Nat → Option Nat
  /-- The next upload version the provider will issue. -/
  nextVersion : Nat
  /-- The runs by identity. -/
  runs : Map Nat Run
  /-- Every delete request ever recorded. -/
  intents : List Intent

/-- A registry with nothing in it. -/
def State.initial : State :=
  { epoch := 0, lock := none, fence := none, grace := 0, routeEnabled := false,
    blobs := Map.empty, known := [], roots := [], claims := Map.empty,
    store := fun _ _ => none, nextVersion := 0, runs := Map.empty, intents := [] }

/-! ## Reading the state -/

/-- Whether some root names a digest. -/
def rooted (roots : List Root) (d : Nat) : Bool :=
  roots.any fun root => root.digest == d

/-- A digest is rooted when some root names it. -/
theorem rooted_iff {roots : List Root} {d : Nat} :
    rooted roots d = true ↔ ∃ root ∈ roots, root.digest = d := by
  simp [rooted]

/-- Whether neither the lock nor the fence is held. This is the predicate on
the state row that every catalog-affecting writer's statement carries. -/
def State.unlocked (s : State) : Bool :=
  s.lock.isNone && s.fence.isNone

/-- A registry is unlocked when neither the lock nor the fence is held. -/
theorem State.unlocked_iff {s : State} :
    s.unlocked = true ↔ s.lock = none ∧ s.fence = none := by
  simp [State.unlocked]

/-- The store after the object at one placement and digest is replaced or
removed. -/
def setObject (store : Nat → Nat → Option Nat) (p d : Nat) (object : Option Nat) :
    Nat → Nat → Option Nat :=
  fun p' d' => if p' = p ∧ d' = d then object else store p' d'

/-- Whether every catalogued manifest that names `d` satisfies a test. The
scan runs over `known`, which lists every catalogued digest. -/
def State.parentsAll (s : State) (d : Nat) (test : Nat → Blob → Bool) : Bool :=
  s.known.all fun m =>
    match s.blobs m with
    | some parent => !parent.children.contains d || test m parent
    | none => true

/-- A blob row made unreferenced at `now` unless it already carries a
stamp. -/
def Blob.stamp (row : Blob) (now : Nat) : Blob :=
  { row with since := some (row.since.getD now) }

/-! ## Counting unfinished actions -/

/-- How many actions of a list are not terminal. -/
def pending : List Action → Nat
  | [] => 0
  | a :: rest => (if a.phase.terminal then 0 else 1) + pending rest

/-- Recording an unfinished action dead leaves fewer unfinished actions. -/
theorem pending_set_lt :
    ∀ (actions : List Action) (i : Nat) (a : Action), actions[i]? = some a →
      a.phase.terminal = false →
      pending (actions.set i { a with phase := .dead }) < pending actions
  | [], _, _, found, _ => by simp at found
  | b :: rest, 0, a, found, live => by
    simp only [List.getElem?_cons_zero, Option.some.injEq] at found
    subst found
    simp only [List.set_cons_zero, pending, live]
    simp [ActionPhase.terminal]
  | b :: rest, i + 1, a, found, live => by
    simp only [List.getElem?_cons_succ] at found
    have := pending_set_lt rest i a found live
    simp only [List.set_cons_succ, pending]
    omega

/-- With no unfinished action, every action is terminal. -/
theorem pending_zero :
    ∀ (actions : List Action), pending actions = 0 →
      actions.all (fun a => a.phase.terminal) = true
  | [], _ => rfl
  | a :: rest, zero => by
    simp only [pending] at zero
    cases live : a.phase.terminal
    · simp [live] at zero
    · simp only [live, ite_true, Nat.zero_add] at zero
      simp [live, pending_zero rest zero]

/-- With an unfinished action, some position holds one. -/
theorem pending_pos :
    ∀ (actions : List Action), 0 < pending actions →
      ∃ (i : Nat) (a : Action), actions[i]? = some a ∧ a.phase.terminal = false
  | [], pos => by simp [pending] at pos
  | a :: rest, pos => by
    cases live : a.phase.terminal
    · exact ⟨0, a, rfl, live⟩
    · simp only [pending, live, ite_true, Nat.zero_add] at pos
      obtain ⟨i, b, found, open_⟩ := pending_pos rest pos
      exact ⟨i + 1, b, by rw [List.getElem?_cons_succ]; exact found, open_⟩

end Hub.Oci
