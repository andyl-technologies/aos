import Crucible.Codec.ContentEnvelope
import Crucible.Core.Digest
import Crucible.Crypto.Blake3

/-!
# Executable Content-Addressed `StoreGraph` Closure & GC Reachability Verifier

Bit-for-bit executable Lean 4 specification of Crucible's content-addressed
object store authentication, `CRUCOBJE` v1 child-bearing closure walking,
`ExactManifest` checkpoint completeness checking, and GC reachability safety:

* `crates/crucible/crucible-store/src/content_store.rs` (`ObjectKind`, 14 closed
  kinds, `ContentId::for_bytes` under `"crucible.content-object.v1"`).
* `crates/crucible/crucible-store/src/content_envelope.rs` (`CRUCOBJE` v1
  canonical envelope framing and `BTreeSet<ContentChild>` table).
* `crates/crucible/crucible-campaign/src/repository/closure/incremental.rs`
  (opaque leaf kinds `RamExtent`, `DiskExtent`, `DeviceState`, `Trace`;
  exact-checkpoint leaf role handling; fail-closed authentication before
  traversing children).

Fails closed on:
1. Any unknown `ObjectKind` outside the 14 canonical kinds.
2. Any corrupt blob hash (`ContentId.forBytes` mismatch).
3. Any corrupt `CRUCOBJE` v1 header, trailing bytes, unsorted/duplicate children,
   or schema version mismatch on child-bearing objects.
4. Any missing child reference (`danglingChild`) or missing root ref target
   (`danglingRootRef`).
5. Any cycle in the `CRUCOBJE` DAG closure (`cycleDetected`).
6. Any `ExactManifest` closure missing `RamExtent`, `DiskExtent`, or `DeviceState`.
7. Any GC sweep deleting a reachable object (`gcDeletedReachableObject`).

## Theorems

* `objectKind_closed_14`: exactly 14 distinct canonical `ObjectKind`s exist and
  round-trip through `objectKindParse?`.
* `verifyRawObjectHash_rejects_unknown_kind`: any kind outside the 14 canonical
  kinds fails closed with `.unknownObjectKind`.
* `verifyObjectHash_deterministic`: `verifyObjectHash` is strictly deterministic.
* `closure_rejects_hash_mismatch`: any blob whose bytes fail `ContentId.forBytes`
  causes `verifyObjectHash` and `verifyEnvelopeClosure` to fail closed.
* `closure_rejects_dangling_child`, `walkClosureList_rejects_dangling_child`:
  any child-bearing envelope referencing a missing child fails closed with
  `.danglingChild` (both directly from root and at arbitrary DFS depth).
* `closure_rejects_corrupt_envelope`: any child-bearing object with corrupt
  `CRUCOBJE` framing fails closed with `.corruptEnvelope`.
* `closure_rejects_cycle`, `walkClosureList_rejects_active_ancestor`: any
  self-referential child edge or arbitrary-depth active-ancestor back-edge fails
  closed with `.cycleDetected`.
* `verifyStoreGraph_exact_leaf_order_independent`: an opaque `Observation` v1
  exact-checkpoint leaf authenticates identically in `verifyStoreGraph` whether
  it appears before or after its parent `ExactManifest` v5 in `g.objects`.
* `manifest_requires_all_extents_present`: `verifyExactCheckpointManifest`
  succeeds only when authenticated `RamExtent`, `DiskExtent`, and `DeviceState`
  children are all present in the verified closure.
* `gc_sweep_preserves_all_reachable`: `verifyGcSweepSound` guarantees zero
  reachable objects are deleted.
-/

namespace Crucible.Store.Exec

open Crucible.Codec.ContentEnvelope
  (ContentChild ContentEnvelope ContentId EnvelopeError objectKindParse? objectKindToTag)
open Crucible.Core.Digest (ObjectKind)
open Crucible.Crypto.Blake3 (Blake3Digest)

/-! ## Errors & Core Store Structures -/

/-- Fail-closed error returned by `StoreGraph` object, closure, manifest, or GC
verification. -/
inductive StoreExecError where
  | unknownObjectKind (kindTag : String)
  | invalidDigestHex (hex : String)
  | duplicateObject (id : ContentId)
  | hashMismatch (expected actual : ContentId)
  | corruptEnvelope (id : ContentId) (err : EnvelopeError)
  | envelopeSchemaVersionMismatch (id : ContentId) (envelopeVersion : UInt32)
  | danglingRootRef (refName : String) (target : ContentId)
  | danglingChild (parent : ContentId) (role : String) (child : ContentId)
  | cycleDetected (parent child : ContentId)
  | notExactManifest (id : ContentId)
  | missingManifestExtent (manifestId : ContentId) (missingKind : ObjectKind)
  | gcDeletedReachableObject (id : ContentId)
  | fuelExhausted (id : ContentId)
  deriving DecidableEq, Repr, BEq

namespace StoreExecError

/-- Stable machine-readable error code for JSON verdicts. -/
def code : StoreExecError → String
  | .unknownObjectKind _ => "unknown_object_kind"
  | .invalidDigestHex _ => "invalid_digest_hex"
  | .duplicateObject _ => "duplicate_object"
  | .hashMismatch _ _ => "hash_mismatch"
  | .corruptEnvelope _ _ => "corrupt_envelope"
  | .envelopeSchemaVersionMismatch _ _ => "envelope_schema_version_mismatch"
  | .danglingRootRef _ _ => "dangling_root_ref"
  | .danglingChild _ _ _ => "dangling_child"
  | .cycleDetected _ _ => "cycle_detected"
  | .notExactManifest _ => "not_exact_manifest"
  | .missingManifestExtent _ _ => "missing_manifest_extent"
  | .gcDeletedReachableObject _ => "gc_deleted_reachable_object"
  | .fuelExhausted _ => "closure_fuel_exhausted"

/-- Human-readable error details. -/
def message : StoreExecError → String
  | .unknownObjectKind k => s!"unknown ObjectKind '{k}' outside the 14 canonical kinds"
  | .invalidDigestHex h => s!"invalid 64-char lowercase hex digest '{h}'"
  | .duplicateObject id => s!"duplicate store object '{id.encode}'"
  | .hashMismatch exp act =>
    s!"blob hash mismatch: expected '{exp.encode}', computed '{act.encode}'"
  | .corruptEnvelope id err =>
    s!"object '{id.encode}' has corrupt CRUCOBJE envelope: {repr err}"
  | .envelopeSchemaVersionMismatch id envVer =>
    s!"object '{id.encode}' schema version disagrees with envelope schema version {envVer.toNat}"
  | .danglingRootRef name target =>
    s!"root ref '{name}' points to missing object '{target.encode}'"
  | .danglingChild parent role child =>
    s!"object '{parent.encode}' references missing child '{child.encode}' (role '{role}')"
  | .cycleDetected parent child =>
    s!"DAG cycle detected: object '{parent.encode}' references active ancestor '{child.encode}'"
  | .notExactManifest id =>
    s!"object '{id.encode}' is not an exact-manifest object"
  | .missingManifestExtent id kind =>
    s!"exact checkpoint manifest '{id.encode}' is missing required '{kind.tag}' extent in its closure"
  | .gcDeletedReachableObject id =>
    s!"GC sweep attempted to delete reachable object '{id.encode}'"
  | .fuelExhausted id =>
    s!"closure traversal exhausted recursion fuel at '{id.encode}'"

end StoreExecError

/-- Unparsed store object descriptor allowing fail-closed validation of unknown
`ObjectKind` strings and malformed digest hex. -/
structure RawStoreObject where
  kindTag : String
  schemaVersion : UInt32
  claimedDigestHex : String
  bytes : ByteArray
  deriving BEq

/-- One authenticated-slot content-addressed object in a `StoreGraph`. -/
structure StoreObject where
  id : ContentId
  bytes : ByteArray
  deriving DecidableEq, BEq

/-- In-memory content-addressed store snapshot with immutable objects and named
mutable root refs. -/
structure StoreGraph where
  objects : List StoreObject := []
  refs : List (String × ContentId) := []
  deriving DecidableEq, BEq

namespace StoreGraph

/-- Looks up an object by its exact `ContentId`. -/
def find? (g : StoreGraph) (id : ContentId) : Option StoreObject :=
  g.objects.find? (fun o => decide (o.id = id))

/-- Returns whether `id` is present in `g.objects`. -/
def contains (g : StoreGraph) (id : ContentId) : Bool :=
  (g.find? id).isSome

end StoreGraph

/-- Closed list of all 14 canonical `ObjectKind` values from `crucible-store`. -/
def ALL_OBJECT_KINDS : List ObjectKind :=
  [.campaignFact, .campaignSnapshot, .merkleNode, .scenario, .configuration,
   .policy, .exactManifest, .ramExtent, .diskExtent, .deviceState,
   .observation, .finding, .projection, .trace]

/-- Opaque leaf kinds matching `crucible-campaign/src/repository.rs::is_opaque_campaign_leaf`:
raw extent / state / trace payloads that do not carry `CRUCOBJE` headers. -/
def isOpaqueLeafKind : ObjectKind → Bool
  | .ramExtent | .diskExtent | .deviceState | .trace => true
  | _ => false

/-- Returns whether a child of `parent` carries an exact-checkpoint opaque
`Observation` v1 leaf role (`checkpoint-choice-closure` or
`replay-oracle-evidence`), matching `repository/closure/incremental.rs`. -/
def isExactCheckpointLeafRole (parentKind : ObjectKind) (env : ContentEnvelope) (role : String) :
    Bool :=
  parentKind == .exactManifest
    && env.schemaName == "crucible.executor.exact-checkpoint-root"
    && env.schemaVersion == 5
    && (role == "checkpoint-choice-closure" || role == "replay-oracle-evidence")

/-! ## Object Hash & `CRUCOBJE` Envelope Authentication -/

/-- Decidable list membership helper using `DecidableEq ContentId`. -/
def memContentId (xs : List ContentId) (id : ContentId) : Bool :=
  xs.any (fun x => decide (x = id))

/-- Authenticates `obj.bytes` against `obj.id` using exact
`ContentId::for_bytes` (`"crucible.content-object.v1"`). -/
def verifyObjectHash (obj : StoreObject) : Except StoreExecError Unit :=
  let computed := ContentId.forBytes obj.id.kind obj.id.schemaVersion obj.bytes
  if computed = obj.id then
    .ok ()
  else
    .error (.hashMismatch obj.id computed)

/-- Parses a `RawStoreObject` (rejecting unknown `ObjectKind` strings outside
the 14 canonical kinds and malformed digests) and authenticates its BLAKE3
`ContentId`. -/
def verifyRawObjectHash (raw : RawStoreObject) : Except StoreExecError StoreObject := do
  let kind ← match objectKindParse? raw.kindTag with
    | some k => .ok k
    | none => .error (.unknownObjectKind raw.kindTag)
  let digest ← match Blake3Digest.ofHex? raw.claimedDigestHex with
    | some d => .ok d
    | none => .error (.invalidDigestHex raw.claimedDigestHex)
  let obj : StoreObject :=
    { id := { kind, schemaVersion := raw.schemaVersion, digest }
      bytes := raw.bytes }
  verifyObjectHash obj
  return obj

/-- Extracts direct child references from a single object after authenticating
its `ContentId` hash and (for child-bearing kinds) decoding its `CRUCOBJE` v1
envelope. -/
def authenticateAndExtractChildren
    (obj : StoreObject)
    (isExactLeaf : Bool := false) :
    Except StoreExecError (List (ContentChild × Bool)) :=
  match verifyObjectHash obj with
  | .error err => .error err
  | .ok () =>
    if isExactLeaf && obj.id.kind == .observation && obj.id.schemaVersion == 1 then
      .ok []
    else if isOpaqueLeafKind obj.id.kind then
      .ok []
    else
      match ContentEnvelope.decode obj.bytes with
      | .error err => .error (.corruptEnvelope obj.id err)
      | .ok env =>
        if env.schemaVersion != obj.id.schemaVersion then
          .error (.envelopeSchemaVersionMismatch obj.id env.schemaVersion)
        else
          .ok (env.children.map fun child =>
            (child, isExactCheckpointLeafRole obj.id.kind env child.role))

/-! ## Transitive `CRUCOBJE` Closure & Cycle Detection -/

/-- Mutual fuel-bounded DFS walking a `CRUCOBJE` child-bearing closure with
strict cycle detection (`active` stack) and hash/envelope verification. -/
def walkClosureList
    (g : StoreGraph)
    (fuel : Nat)
    (parentOpt : Option ContentId)
    (active : List ContentId)
    (visited : List ContentId)
    (pending : List (String × ContentId × Bool)) :
    Except StoreExecError (List ContentId) :=
  match fuel with
  | 0 =>
    match pending with
    | [] => .ok visited
    | (_, id, _) :: _ => .error (.fuelExhausted id)
  | f + 1 =>
    match pending with
    | [] => .ok visited
    | (role, id, isExactLeaf) :: rest =>
      if memContentId active id then
        let parent := parentOpt.getD id
        .error (.cycleDetected parent id)
      else if memContentId visited id then
        walkClosureList g f parentOpt active visited rest
      else
        match g.find? id with
        | none =>
          match parentOpt with
          | some parent => .error (.danglingChild parent role id)
          | none => .error (.danglingRootRef role id)
        | some obj =>
          match authenticateAndExtractChildren obj isExactLeaf with
          | .error err => .error err
          | .ok childEdges =>
            let childPending := childEdges.map fun (c, leaf) => (c.role, c.id, leaf)
            match walkClosureList g f (some id) (id :: active) visited childPending with
            | .error err => .error err
            | .ok visited' =>
              let visited'' := if memContentId visited' id then visited' else visited' ++ [id]
              walkClosureList g f parentOpt active visited'' rest

/-- Default conservative DFS fuel for a `StoreGraph`: guarantees termination
for every finite acyclic graph while detecting cycles immediately via `active`. -/
def defaultClosureFuel (g : StoreGraph) (extra : Nat := 0) : Nat :=
  (g.objects.length + extra + 1) * (g.objects.length + extra + 4) + 16

/-- Verifies the complete transitive `CRUCOBJE` closure rooted at `rootId`:
authenticates every visited blob's `ContentId` hash, decodes every
child-bearing `CRUCOBJE` envelope, rejects any dangling child, and rejects any
cycle in the DAG. Returns the deduplicated list of verified `ContentId`s. -/
def verifyEnvelopeClosure
    (g : StoreGraph)
    (rootId : ContentId)
    (rootLabel : String := "root") :
    Except StoreExecError (List ContentId) :=
  walkClosureList g (defaultClosureFuel g 1) none [] [] [(rootLabel, rootId, false)]

/-- Computes and authenticates the complete reachable closure from all root
`refs` in `g`. Fails closed on any dangling ref target, corrupt blob hash,
corrupt `CRUCOBJE` envelope, dangling child, or DAG cycle. -/
def computeReachableClosure (g : StoreGraph) : Except StoreExecError (List ContentId) :=
  let roots := g.refs.map fun (name, id) => (name, id, false)
  walkClosureList g (defaultClosureFuel g g.refs.length) none [] [] roots

/-- Summary of a verified `StoreGraph` audit. -/
structure StoreVerificationReport where
  objectsVerified : Nat
  reachableCount : Nat
  deriving DecidableEq, Repr, BEq

/-- Pre-collects all opaque `Observation` v1 exact-checkpoint leaf `ContentId`s
referenced by any authenticated `ExactManifest` in `g.objects`, making
`verifyStoreGraph` independent of object ordering in `g.objects`. -/
def collectExactCheckpointLeafIds (g : StoreGraph) : List ContentId :=
  g.objects.foldl (fun acc obj =>
    if obj.id.kind != .exactManifest then
      acc
    else
      match verifyObjectHash obj with
      | .error _ => acc
      | .ok () =>
        match ContentEnvelope.decode obj.bytes with
        | .error _ => acc
        | .ok env =>
          if env.schemaVersion != obj.id.schemaVersion then
            acc
          else
            env.children.foldl (fun acc' child =>
              if isExactCheckpointLeafRole obj.id.kind env child.role &&
                 child.id.kind == .observation &&
                 child.id.schemaVersion == 1 then
                if memContentId acc' child.id then acc' else child.id :: acc'
              else
                acc') acc) []

private def checkUniqueObjectIds (seen : List ContentId) :
    List StoreObject → Except StoreExecError Unit
  | [] => .ok ()
  | obj :: rest =>
    if memContentId seen obj.id then
      .error (.duplicateObject obj.id)
    else
      checkUniqueObjectIds (obj.id :: seen) rest

/-- Verifies EVERY object in `g` (unique IDs, valid `ContentId` hash, valid
`CRUCOBJE` envelope closure, zero dangling children, zero cycles) AND computes
the reachable closure from `g.refs` (or from all objects when `g.refs` is empty). -/
def verifyStoreGraph (g : StoreGraph) : Except StoreExecError StoreVerificationReport := do
  -- Reject duplicate object IDs in the store inventory.
  checkUniqueObjectIds [] g.objects
  -- Pre-collect exact-checkpoint opaque leaf IDs so verification is order-independent.
  let exactLeafIds := collectExactCheckpointLeafIds g
  -- Verify every object's hash, envelope, children, and acyclicity.
  let allRoots := g.objects.map fun obj => ("object", obj.id, memContentId exactLeafIds obj.id)
  let _ ← walkClosureList g (defaultClosureFuel g g.objects.length) none [] [] allRoots
  -- Compute reachable closure from named refs (or all objects if no refs exist).
  let reachable ←
    if g.refs.isEmpty then
      .ok (g.objects.map (·.id))
    else
      computeReachableClosure g
  return { objectsVerified := g.objects.length, reachableCount := reachable.length }

/-! ## `ExactManifest` Checkpoint Completeness Verification -/

/-- Verified extent breakdown for one `ExactManifest` checkpoint root. -/
structure ExactManifestReport where
  manifestId : ContentId
  totalObjects : Nat
  ramExtents : Nat
  diskExtents : Nat
  deviceStates : Nat
  deriving DecidableEq, Repr, BEq

/-- Verifies an `ExactManifest` checkpoint closure fail-closed:
1. `manifestId.kind == .exactManifest`,
2. the full transitive `CRUCOBJE` closure authenticates with zero dangling
   children and zero cycles, and
3. the verified closure contains at least one `.ramExtent`, at least one
   `.diskExtent`, and at least one `.deviceState`. -/
def verifyExactCheckpointManifest
    (g : StoreGraph)
    (manifestId : ContentId) :
    Except StoreExecError ExactManifestReport :=
  if manifestId.kind != .exactManifest then
    .error (.notExactManifest manifestId)
  else
    match verifyEnvelopeClosure g manifestId "exact-manifest" with
    | .error err => .error err
    | .ok closure =>
      let ramExtents := (closure.filter (fun id => id.kind == .ramExtent)).length
      let diskExtents := (closure.filter (fun id => id.kind == .diskExtent)).length
      let deviceStates := (closure.filter (fun id => id.kind == .deviceState)).length
      if ramExtents = 0 then
        .error (.missingManifestExtent manifestId .ramExtent)
      else if diskExtents = 0 then
        .error (.missingManifestExtent manifestId .diskExtent)
      else if deviceStates = 0 then
        .error (.missingManifestExtent manifestId .deviceState)
      else
        .ok
          { manifestId
            totalObjects := closure.length
            ramExtents
            diskExtents
            deviceStates }

/-! ## GC Reachability Sweep Soundness -/

/-- Checks that none of `deleted` belongs to `reachable`. -/
def checkDeletedDisjoint (reachable : List ContentId) :
    List ContentId → Except StoreExecError Unit
  | [] => .ok ()
  | id :: rest =>
    if memContentId reachable id then
      .error (.gcDeletedReachableObject id)
    else
      checkDeletedDisjoint reachable rest

/-- Verifies a GC deletion plan `deleted` against `g` fail-closed:
computes the authenticated reachable closure from `g.refs` and rejects the
sweep if ANY reachable object appears in `deleted`. Returns the authenticated
reachable closure on success. -/
def verifyGcSweepSound
    (g : StoreGraph)
    (deleted : List ContentId) :
    Except StoreExecError (List ContentId) :=
  match computeReachableClosure g with
  | .error err => .error err
  | .ok reachable =>
    match checkDeletedDisjoint reachable deleted with
    | .error err => .error err
    | .ok () => .ok reachable

/-- Plans a sound GC sweep deleting every object in `g.objects` not reachable
from `g.refs`. -/
def planSafeGcSweep (g : StoreGraph) : Except StoreExecError (List ContentId) := do
  let reachable ← computeReachableClosure g
  return (g.objects.map (·.id)).filter (fun id => !memContentId reachable id)

/-! ## Theorems -/

/-- There are exactly 14 distinct canonical `ObjectKind`s and every one
appears in `ALL_OBJECT_KINDS` and round-trips through `objectKindParse?`. -/
theorem objectKind_closed_14 :
    ALL_OBJECT_KINDS.length = 14 ∧
    ALL_OBJECT_KINDS.Nodup ∧
    (∀ k : ObjectKind, k ∈ ALL_OBJECT_KINDS ∧ objectKindParse? k.tag = some k) := by
  refine ⟨rfl, by decide, ?_⟩
  intro k
  cases k <;> simp [ALL_OBJECT_KINDS, ObjectKind.tag, objectKindParse?]

/-- Any raw store object whose `kindTag` is outside the 14 canonical
`ObjectKind`s fails closed with `.unknownObjectKind`. -/
theorem verifyRawObjectHash_rejects_unknown_kind
    (raw : RawStoreObject) (h : objectKindParse? raw.kindTag = none) :
    verifyRawObjectHash raw = .error (.unknownObjectKind raw.kindTag) := by
  simp [verifyRawObjectHash, h, bind, Except.bind]

/-- `verifyObjectHash` is strictly deterministic. -/
theorem verifyObjectHash_deterministic (o1 o2 : StoreObject) (h : o1 = o2) :
    verifyObjectHash o1 = verifyObjectHash o2 := by
  subst h; rfl

/-- Any blob whose `ContentId.forBytes` differs from its claimed `id` causes
both `verifyObjectHash` and `verifyEnvelopeClosure` to fail closed with
`.hashMismatch`. -/
theorem closure_rejects_hash_mismatch
    (g : StoreGraph) (obj : StoreObject)
    (hfind : g.find? obj.id = some obj)
    (hbad : ContentId.forBytes obj.id.kind obj.id.schemaVersion obj.bytes ≠ obj.id) :
    verifyObjectHash obj =
      .error (.hashMismatch obj.id (ContentId.forBytes obj.id.kind obj.id.schemaVersion obj.bytes)) ∧
    verifyEnvelopeClosure g obj.id =
      .error (.hashMismatch obj.id (ContentId.forBytes obj.id.kind obj.id.schemaVersion obj.bytes)) := by
  have hvh : verifyObjectHash obj =
      .error (.hashMismatch obj.id (ContentId.forBytes obj.id.kind obj.id.schemaVersion obj.bytes)) := by
    simp [verifyObjectHash, hbad]
  refine ⟨hvh, ?_⟩
  have hfuel : ∃ f, defaultClosureFuel g 1 = f + 1 :=
    ⟨(g.objects.length + 1 + 1) * (g.objects.length + 1 + 4) + 15, rfl⟩
  rcases hfuel with ⟨f, hf⟩
  unfold verifyEnvelopeClosure
  rw [hf]
  simp [walkClosureList, memContentId, hfind, authenticateAndExtractChildren, hvh]

/-- Any child-bearing object whose bytes fail `ContentEnvelope.decode` fails
closed with `.corruptEnvelope`. -/
theorem closure_rejects_corrupt_envelope
    (g : StoreGraph) (obj : StoreObject) (err : EnvelopeError)
    (hfind : g.find? obj.id = some obj)
    (hhash : verifyObjectHash obj = .ok ())
    (hnonleaf : isOpaqueLeafKind obj.id.kind = false)
    (hcorrupt : ContentEnvelope.decode obj.bytes = .error err) :
    verifyEnvelopeClosure g obj.id = .error (.corruptEnvelope obj.id err) := by
  have hfuel : ∃ f, defaultClosureFuel g 1 = f + 1 :=
    ⟨(g.objects.length + 1 + 1) * (g.objects.length + 1 + 4) + 15, rfl⟩
  rcases hfuel with ⟨f, hf⟩
  unfold verifyEnvelopeClosure
  rw [hf]
  simp [walkClosureList, memContentId, hfind, authenticateAndExtractChildren, hhash, hnonleaf,
    hcorrupt]

/-- Any authenticated child-bearing object whose first child is absent from `g`
(and distinct from the parent) fails closed with `.danglingChild`. -/
theorem closure_rejects_dangling_child
    (g : StoreGraph) (obj : StoreObject) (env : ContentEnvelope)
    (child : ContentChild) (rest : List ContentChild)
    (hfind : g.find? obj.id = some obj)
    (hhash : verifyObjectHash obj = .ok ())
    (hnonleaf : isOpaqueLeafKind obj.id.kind = false)
    (hdec : ContentEnvelope.decode obj.bytes = .ok env)
    (hver : env.schemaVersion = obj.id.schemaVersion)
    (hchildren : env.children = child :: rest)
    (hneq : child.id ≠ obj.id)
    (hmissing : g.find? child.id = none) :
    verifyEnvelopeClosure g obj.id = .error (.danglingChild obj.id child.role child.id) := by
  have hfuel : ∃ f, defaultClosureFuel g 1 = f + 2 :=
    ⟨(g.objects.length + 1 + 1) * (g.objects.length + 1 + 4) + 14, rfl⟩
  rcases hfuel with ⟨f, hf⟩
  have hneqSym : obj.id ≠ child.id := Ne.symm hneq
  unfold verifyEnvelopeClosure
  rw [hf]
  simp [walkClosureList, memContentId, hfind, authenticateAndExtractChildren, hhash, hnonleaf,
    hdec, hver, hchildren, hneqSym, hmissing]

/-- Any self-referential child-bearing object fails closed with `.cycleDetected`. -/
theorem closure_rejects_cycle
    (g : StoreGraph) (obj : StoreObject) (env : ContentEnvelope)
    (child : ContentChild) (rest : List ContentChild)
    (hfind : g.find? obj.id = some obj)
    (hhash : verifyObjectHash obj = .ok ())
    (hnonleaf : isOpaqueLeafKind obj.id.kind = false)
    (hdec : ContentEnvelope.decode obj.bytes = .ok env)
    (hver : env.schemaVersion = obj.id.schemaVersion)
    (hchildren : env.children = child :: rest)
    (hself : child.id = obj.id) :
    verifyEnvelopeClosure g obj.id = .error (.cycleDetected obj.id obj.id) := by
  have hfuel : ∃ f, defaultClosureFuel g 1 = f + 2 :=
    ⟨(g.objects.length + 1 + 1) * (g.objects.length + 1 + 4) + 14, rfl⟩
  rcases hfuel with ⟨f, hf⟩
  unfold verifyEnvelopeClosure
  rw [hf]
  simp [walkClosureList, memContentId, hfind, authenticateAndExtractChildren, hhash, hnonleaf,
    hdec, hver, hchildren, hself]

/-- Any missing child edge (not already active or visited) encountered at
arbitrary DFS depth by `walkClosureList` (with positive fuel) fails closed with
`.danglingChild`. -/
theorem walkClosureList_rejects_dangling_child
    (g : StoreGraph) (f : Nat) (parent : ContentId) (active visited : List ContentId)
    (role : String) (child : ContentId) (leaf : Bool)
    (rest : List (String × ContentId × Bool))
    (hnotAct : memContentId active child = false)
    (hnotVis : memContentId visited child = false)
    (hmissing : g.find? child = none) :
    walkClosureList g (f + 1) (some parent) active visited ((role, child, leaf) :: rest) =
      .error (.danglingChild parent role child) := by
  simp [walkClosureList, hnotAct, hnotVis, hmissing]

/-- Any active-ancestor back-edge encountered at arbitrary DFS depth by
`walkClosureList` (with positive fuel) fails closed immediately with
`.cycleDetected`. -/
theorem walkClosureList_rejects_active_ancestor
    (g : StoreGraph) (f : Nat) (parent : ContentId) (active visited : List ContentId)
    (role : String) (child : ContentId) (leaf : Bool)
    (rest : List (String × ContentId × Bool))
    (hact : child ∈ active) :
    walkClosureList g (f + 1) (some parent) active visited ((role, child, leaf) :: rest) =
      .error (.cycleDetected parent child) := by
  have hmem : memContentId active child = true := by
    induction active with
    | nil => cases hact
    | cons y ys ih =>
      unfold memContentId
      cases hact with
      | head => simp
      | tail _ htail =>
        have hsub := ih htail
        unfold memContentId at hsub
        simp [hsub]
  simp [walkClosureList, hmem]

/-- Order-independence theorem: an authenticated opaque `Observation` v1
exact-checkpoint leaf verifies identically under `verifyStoreGraph` whether it
appears BEFORE (`[leafObj, manifestObj]`) or AFTER (`[manifestObj, leafObj]`)
its parent authenticated `ExactManifest` v5 in `g.objects`. -/
theorem verifyStoreGraph_exact_leaf_order_independent
    (leafObj manifestObj : StoreObject) (manifestEnv : ContentEnvelope)
    (role : String)
    (hleafKind : leafObj.id.kind = .observation)
    (hleafVer : leafObj.id.schemaVersion = 1)
    (hleafHash : verifyObjectHash leafObj = .ok ())
    (hmanKind : manifestObj.id.kind = .exactManifest)
    (hmanVer : manifestObj.id.schemaVersion = 5)
    (hmanHash : verifyObjectHash manifestObj = .ok ())
    (hmanDec : ContentEnvelope.decode manifestObj.bytes = .ok manifestEnv)
    (hmanSchema : manifestEnv.schemaName = "crucible.executor.exact-checkpoint-root")
    (hmanEnvVer : manifestEnv.schemaVersion = 5)
    (hmanChildren : manifestEnv.children = [{ role := role, id := leafObj.id }])
    (hrole : role = "checkpoint-choice-closure" ∨ role = "replay-oracle-evidence") :
    verifyStoreGraph { objects := [leafObj, manifestObj] } =
      .ok { objectsVerified := 2, reachableCount := 2 } ∧
    verifyStoreGraph { objects := [manifestObj, leafObj] } =
      .ok { objectsVerified := 2, reachableCount := 2 } := by
  have hne : leafObj.id ≠ manifestObj.id := by
    intro h
    have hk : leafObj.id.kind = manifestObj.id.kind := congrArg ContentId.kind h
    rw [hleafKind, hmanKind] at hk
    cases hk
  have hneSym : manifestObj.id ≠ leafObj.id := Ne.symm hne
  have hroleOk : (role == "checkpoint-choice-closure" || role == "replay-oracle-evidence") = true := by
    rcases hrole with rfl | rfl <;> rfl
  have hmanEq : (ObjectKind.exactManifest == ObjectKind.exactManifest) = true := rfl
  have hleafRole : isExactCheckpointLeafRole manifestObj.id.kind manifestEnv role = true := by
    unfold isExactCheckpointLeafRole
    rw [hmanKind, hmanSchema, hmanEnvVer]
    simp [hmanEq, hroleOk]
  have hleafRole' : isExactCheckpointLeafRole ObjectKind.exactManifest manifestEnv role = true := by
    rw [← hmanKind]; exact hleafRole
  have hnotMan : (leafObj.id.kind != .exactManifest) = true := by
    rw [hleafKind]; rfl
  have hisMan : (manifestObj.id.kind != .exactManifest) = false := by
    rw [hmanKind]; rfl
  have hisObs : (leafObj.id.kind == .observation) = true := by
    rw [hleafKind]; rfl
  have hauthLeaf : authenticateAndExtractChildren leafObj true = .ok [] := by
    simp [authenticateAndExtractChildren, hleafHash, hisObs, hleafVer]
  have hauthMan : authenticateAndExtractChildren manifestObj false =
      .ok [({ role := role, id := leafObj.id }, true)] := by
    simp [authenticateAndExtractChildren, hmanHash, isOpaqueLeafKind, hmanKind, hmanDec,
      hmanVer, hmanEnvVer, hmanChildren, hleafRole']
  have hcollect1 :
      collectExactCheckpointLeafIds { objects := [leafObj, manifestObj] } = [leafObj.id] := by
    unfold collectExactCheckpointLeafIds
    simp only [List.foldl_cons, List.foldl_nil, hnotMan, ↓reduceIte, hisMan, Bool.false_eq_true,
      hmanHash, hmanDec, hmanVer, hmanEnvVer, bne_self_eq_false, hmanChildren, hleafRole,
      hisObs, hleafVer, beq_self_eq_true, Bool.and_self, memContentId, List.any_nil]
  have hcollect2 :
      collectExactCheckpointLeafIds { objects := [manifestObj, leafObj] } = [leafObj.id] := by
    unfold collectExactCheckpointLeafIds
    simp only [List.foldl_cons, List.foldl_nil, hnotMan, ↓reduceIte, hisMan, Bool.false_eq_true,
      hmanHash, hmanDec, hmanVer, hmanEnvVer, bne_self_eq_false, hmanChildren, hleafRole,
      hisObs, hleafVer, beq_self_eq_true, Bool.and_self, memContentId, List.any_nil]
  have hfind1L : ({ objects := [leafObj, manifestObj] } : StoreGraph).find? leafObj.id = some leafObj := by
    simp [StoreGraph.find?]
  have hfind1M : ({ objects := [leafObj, manifestObj] } : StoreGraph).find? manifestObj.id = some manifestObj := by
    simp [StoreGraph.find?, hne]
  have hfind2L : ({ objects := [manifestObj, leafObj] } : StoreGraph).find? leafObj.id = some leafObj := by
    simp [StoreGraph.find?, hneSym]
  have hfind2M : ({ objects := [manifestObj, leafObj] } : StoreGraph).find? manifestObj.id = some manifestObj := by
    simp [StoreGraph.find?]
  have huniq1 : checkUniqueObjectIds [] [leafObj, manifestObj] = .ok () := by
    simp [checkUniqueObjectIds, memContentId, hne]
  have huniq2 : checkUniqueObjectIds [] [manifestObj, leafObj] = .ok () := by
    simp [checkUniqueObjectIds, memContentId, hneSym]
  constructor
  · unfold verifyStoreGraph
    rw [hcollect1]
    have hfuel : defaultClosureFuel { objects := [leafObj, manifestObj] } 2 = 56 := rfl
    have hroots : ([leafObj, manifestObj].map fun obj =>
        ("object", obj.id, memContentId [leafObj.id] obj.id)) =
        [("object", leafObj.id, true), ("object", manifestObj.id, false)] := by
      simp [memContentId, hne]
    have hwalk :
        walkClosureList { objects := [leafObj, manifestObj] } 56 none [] []
          [("object", leafObj.id, true), ("object", manifestObj.id, false)] =
        .ok [leafObj.id, manifestObj.id] := by
      unfold walkClosureList
      simp only [memContentId, List.any_nil, Bool.false_eq_true, ↓reduceIte, hfind1L, hauthLeaf,
        List.map_nil]
      unfold walkClosureList
      simp only [List.nil_append]
      unfold walkClosureList
      simp only [memContentId, List.any_nil, List.any_cons, hne, hneSym, Bool.false_eq_true,
        ↓reduceIte, hfind1M, hauthMan, List.map_cons, List.map_nil]
      unfold walkClosureList
      simp only [List.any_cons, List.any_nil, decide_eq_true_eq, hne, ↓reduceIte, Bool.or_false]
      rfl
    simp only [huniq1, hroots, hfuel, hwalk, List.length_cons, List.length_nil,
      List.isEmpty_nil, ↓reduceIte, List.map_cons, List.map_nil,
      bind, Except.bind, pure, Except.pure]
  · unfold verifyStoreGraph
    rw [hcollect2]
    have hfuel : defaultClosureFuel { objects := [manifestObj, leafObj] } 2 = 56 := rfl
    have hroots : ([manifestObj, leafObj].map fun obj =>
        ("object", obj.id, memContentId [leafObj.id] obj.id)) =
        [("object", manifestObj.id, false), ("object", leafObj.id, true)] := by
      simp [memContentId, hne]
    have hwalk :
        walkClosureList { objects := [manifestObj, leafObj] } 56 none [] []
          [("object", manifestObj.id, false), ("object", leafObj.id, true)] =
        .ok [leafObj.id, manifestObj.id] := by
      unfold walkClosureList
      simp only [memContentId, List.any_nil, Bool.false_eq_true, ↓reduceIte, hfind2M, hauthMan,
        List.map_cons, List.map_nil]
      unfold walkClosureList
      simp only [memContentId, List.any_cons, List.any_nil, hneSym, Bool.false_eq_true,
        ↓reduceIte, hfind2L, hauthLeaf, List.map_nil]
      unfold walkClosureList
      simp only [List.nil_append]
      simp [hne]
    simp only [huniq2, hroots, hfuel, hwalk, List.length_cons, List.length_nil,
      List.isEmpty_nil, ↓reduceIte, List.map_cons, List.map_nil,
      bind, Except.bind, pure, Except.pure]

/-- `verifyExactCheckpointManifest` succeeds only when authenticated
`RamExtent`, `DiskExtent`, and `DeviceState` objects are all present in the
verified closure. -/
theorem manifest_requires_all_extents_present
    (g : StoreGraph) (manifestId : ContentId) (report : ExactManifestReport)
    (hok : verifyExactCheckpointManifest g manifestId = .ok report) :
    manifestId.kind = .exactManifest ∧
    report.ramExtents > 0 ∧
    report.diskExtents > 0 ∧
    report.deviceStates > 0 := by
  unfold verifyExactCheckpointManifest at hok
  by_cases hkind : manifestId.kind = .exactManifest
  · have hkb : (manifestId.kind != .exactManifest) = false := by
      rw [hkind]; rfl
    simp only [hkb, Bool.false_eq_true, ↓reduceIte] at hok
    cases hcl : verifyEnvelopeClosure g manifestId "exact-manifest" with
    | error e => simp [hcl] at hok
    | ok closure =>
      simp only [hcl] at hok
      by_cases hr : (closure.filter (fun id => id.kind == .ramExtent)).length = 0
      · simp [hr] at hok
      · by_cases hd : (closure.filter (fun id => id.kind == .diskExtent)).length = 0
        · simp [hr, hd] at hok
        · by_cases hs : (closure.filter (fun id => id.kind == .deviceState)).length = 0
          · simp [hr, hd, hs] at hok
          · simp only [hr, hd, hs, ↓reduceIte, Except.ok.injEq] at hok
            subst hok
            exact ⟨hkind, Nat.pos_of_ne_zero hr, Nat.pos_of_ne_zero hd, Nat.pos_of_ne_zero hs⟩
  · have hkb : (manifestId.kind != .exactManifest) = true := by
      cases hk : manifestId.kind <;> simp [hk] at hkind ⊢ <;> rfl
    simp [hkb] at hok

private theorem memContentId_of_mem {xs : List ContentId} {x : ContentId} (h : x ∈ xs) :
    memContentId xs x = true := by
  induction xs with
  | nil => cases h
  | cons y ys ih =>
    unfold memContentId
    cases h with
    | head => simp
    | tail _ htail =>
      have hsub := ih htail
      unfold memContentId at hsub
      simp [hsub]

private theorem checkDeletedDisjoint_ok_not_mem
    (reachable deleted : List ContentId)
    (hok : checkDeletedDisjoint reachable deleted = .ok ()) :
    ∀ cid, cid ∈ reachable → cid ∉ deleted := by
  induction deleted with
  | nil =>
    intro cid _ hmem
    cases hmem
  | cons x xs ih =>
    unfold checkDeletedDisjoint at hok
    by_cases hcont : memContentId reachable x = true
    · simp [hcont] at hok
    · simp only [hcont, Bool.false_eq_true, ↓reduceIte] at hok
      intro cid hreach hmem
      cases hmem with
      | head => exact hcont (memContentId_of_mem hreach)
      | tail _ htail => exact ih hok cid hreach htail

/-- Any GC sweep accepted by `verifyGcSweepSound` preserves every reachable
object (`∀ cid ∈ reachable, cid ∉ deleted`). -/
theorem gc_sweep_preserves_all_reachable
    (g : StoreGraph) (deleted reachable : List ContentId)
    (hok : verifyGcSweepSound g deleted = .ok reachable) :
    ∀ cid, cid ∈ reachable → cid ∉ deleted := by
  unfold verifyGcSweepSound at hok
  cases hcl : computeReachableClosure g with
  | error e => simp [hcl] at hok
  | ok r =>
    simp only [hcl] at hok
    cases hchk : checkDeletedDisjoint r deleted with
    | error e => simp [hchk] at hok
    | ok u =>
      simp only [hchk, Except.ok.injEq] at hok
      subst hok
      exact checkDeletedDisjoint_ok_not_mem r deleted hchk

end Crucible.Store.Exec
