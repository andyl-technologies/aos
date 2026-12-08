/-!
# The class of an API method and the protocol that makes it safe

The Hub's API has several hundred methods. Each one is safe to retry, to
race, and to crash in the middle of for a specific reason: it changes
nothing, or it is one half of a reviewed plan and apply, or it is fenced by a
controller lease, and so on. This module says what those reasons are, as a
closed list of *classes*, and what a method must carry in its request for the
reason to be real. `Hub.Control.MethodTable` then assigns a class to every
method of the API and checks every assignment against the rules here.

A method with no class is not served. A new method is therefore a decision
somebody has to make and the rules have to accept, not something that
appears in the API with whatever guard its author remembered.

## A row

A `Row` is one method: its service and name, whether it is public or only
for controllers, whether it changes durable state, whether it starts or
completes work outside the database transaction, its class, and the kinds of
field its request message has.

The request is described by the *kinds* of its fields, not their names. Each
field of the protobuf request message has one kind, by its name:

```text
planId       plan_id
hash         confirmation_hash
key          idempotency_key
version      expected_resource_version, expected_revision,
             expected_tag_resource_version, expected_tag_digest,
             reporter_resource_version, prior_generation
lease        controller_lease_id
generation   controller_generation
observation  expected_observation_version
session      publication_id, upload_id, operation_id, stage_id, run_id,
             workflow_id, lease_token, scan_id
secret       secret
job          job
digest       digest, sha256, document_sha256, and every name ending _digest
target       registry, registry_slug, org_slug, cache_id, action_id
payload      every other field
```

A row lists each kind its request has, once, in the order above. `payload`
is the conservative default: a field of that kind is treated as able to say
what the call should do. `target` is the short list of names that only say
which existing record a call is about. A request with no `payload` kind
therefore cannot describe a change; it can only name one.

## The classes and their protocols

* `read`: changes nothing. No protocol.
* `plan`: creates the reviewed plan of one mutation. Idempotent by its
  key and bound to the resource version it read. See `Hub.Control.Plan`.
* `apply`: executes a stored plan. Its request is the plan's identity, the
  confirmation hash the reviewer saw, and an idempotency key, and nothing
  else, so it cannot carry intent the reviewer did not see
  (`apply_carries_no_intent`). Two named applies also carry a resource
  version, which narrows when the plan may run and adds no intent. An apply
  with external effects must return an operation or a workflow, never
  pretend to be done.
* `dataPlane`: a write of the publication, cache, or upload paths, which are
  too frequent and too large to review. Each has an *admission kind*:
  `opens` (creates a session or issues upload tickets, admitted by
  authorization and quota), `within` (acts inside a session it names),
  `compare` (a compare-and-swap on a version it names), `content` (addressed
  by the digest of its content, so a repeat is the same write).
* `observation`: a controller reports what it saw. Internal only, and fenced
  by the controller's lease, its generation, and the observation version.
* `lifecycle`: cancels, retries, or resumes one existing operation, run,
  workflow, or scan. Operation, run, and workflow methods are idempotent by
  key with compare-and-swap on the record's version; `ScanService/CancelScan`
  acts on the named scan session and `ScanService/RetryScan` is idempotent by
  key on the named scan session. None carries a payload.
* `replay`: re-runs one frozen maintenance action (idempotent by key,
  compare-and-swap, no payload), or triggers one named scheduled job, which
  is idempotent by the job's name.
* `ceremony`: accepting an invitation. The presented secret is the
  precondition.
* `appendOnly`: an append-only collaboration event. The API has no service
  that could host one, so no row may claim this class
  (`classOk` refuses it); the class is kept so that a manifest that uses it
  can be read and reported.

`protocolOf` maps a class to its protocol and `Protocol.needs` lists the
field kinds the protocol requires. `bound` checks that a row's request has
them. `classOk` checks the rest of the class's rules. A row passes when both
hold (`rowOk`).

What the request fields cannot show is specification, not check: that an
`opens` call is admitted by authorization and quota, that a `content` write
is keyed by the digest of what it stores (the digest of a narinfo is inside
a repeated field), and that the server really compares the version it is
given. Those are obligations on the handler, proved for the protocols
themselves in the modules that model them.

## The whole table

`Hub.Control.MethodManifest` holds what is checked of a table as a whole: no
method twice, every pair identity with exactly one plan and one apply, the
count of each class, and the comparison with an implementation's manifest.

## Theorems

* `Service.ofName?_name`, `Service.name_injective`: a service is found by
  its name, and no two services share a name.
* `Service.mem_all`: the list of services is complete.
* `Service.isController_iff`: the controller services are exactly those
  whose name ends in `ControllerService`.
* `protocolOf_readOnly`: only the read class has no protocol.
* `bound_carries`: a bound row's request has every field kind its protocol
  needs.
* `classOk_durable`: a row that passes is durable exactly when it is not a
  read.
* `read_inert`: a read that passes is not durable and has no external
  effects.
* `apply_fields`, `apply_carries_no_intent`: an apply that passes has
  exactly the plan identity, hash, and key in its request, plus a version
  for the two named exceptions; it has no payload.
* `apply_external_tracked`: an apply with external effects returns an
  operation or a workflow.
* `plan_guarded`: a plan that passes carries a key and a version and has no
  external effects.
* `observation_fenced`: an observation that passes is internal and carries
  the lease, the generation, and the observation version.
* `quiet_names_only`: a lifecycle, frozen-action replay, or ceremony that
  passes has no payload.
-/

namespace Hub.Control.Method

/-! ## Services -/

/-- The services of the API, in the order the API lists them. -/
inductive Service where
  /-- `StorageAuthorityService`. -/
  | storageAuthority
  /-- `RegistryService`. -/
  | registry
  /-- `DeliveryService`. -/
  | delivery
  /-- `ImageService`. -/
  | image
  /-- `ContainerService`. -/
  | container
  /-- `OrganizationService`. -/
  | organization
  /-- `SigningKeyService`. -/
  | signingKey
  /-- `ProjectService`. -/
  | project
  /-- `BindingService`. -/
  | binding
  /-- `BindingControllerService`. -/
  | bindingController
  /-- `DomainService`. -/
  | domain
  /-- `NetworkPolicyService`. -/
  | networkPolicy
  /-- `NetworkPolicyControllerService`. -/
  | networkPolicyController
  /-- `DeliveryControllerService`. -/
  | deliveryController
  /-- `RouteService`. -/
  | route
  /-- `RouteControllerService`. -/
  | routeController
  /-- `TopologyService`. -/
  | topology
  /-- `TopologyControllerService`. -/
  | topologyController
  /-- `RegistryMirrorService`. -/
  | registryMirror
  /-- `AuditService`. -/
  | audit
  /-- `InstanceService`. -/
  | hubInstance
  /-- `RegistryConfigurationService`. -/
  | registryConfiguration
  /-- `PackageService`. -/
  | package
  /-- `AssessmentService`. -/
  | assessment
  /-- `ScanService`. -/
  | scan
  /-- `DocumentationService`. -/
  | documentation
  /-- `AbilityDeploymentService`. -/
  | abilityDeployment
  /-- `ChannelService`. -/
  | channel
  /-- `PublishService`. -/
  | publish
  /-- `GitService`. -/
  | git
  /-- `WebhookService`. -/
  | webhook
  /-- `BinaryCacheService`. -/
  | binaryCache
  /-- `BinaryCacheUploadControllerService`. -/
  | binaryCacheUploadController
  /-- `CacheIntegrationService`. -/
  | cacheIntegration
  /-- `OperationService`. -/
  | operation
  /-- `IdentityService`. -/
  | identity
  /-- `DirectUploadService`. -/
  | directUpload
  deriving DecidableEq, Repr

/-- The protobuf name of a service, without its package. -/
def Service.name : Service → String
  | .storageAuthority => "StorageAuthorityService"
  | .registry => "RegistryService"
  | .delivery => "DeliveryService"
  | .image => "ImageService"
  | .container => "ContainerService"
  | .organization => "OrganizationService"
  | .signingKey => "SigningKeyService"
  | .project => "ProjectService"
  | .binding => "BindingService"
  | .bindingController => "BindingControllerService"
  | .domain => "DomainService"
  | .networkPolicy => "NetworkPolicyService"
  | .networkPolicyController => "NetworkPolicyControllerService"
  | .deliveryController => "DeliveryControllerService"
  | .route => "RouteService"
  | .routeController => "RouteControllerService"
  | .topology => "TopologyService"
  | .topologyController => "TopologyControllerService"
  | .registryMirror => "RegistryMirrorService"
  | .audit => "AuditService"
  | .hubInstance => "InstanceService"
  | .registryConfiguration => "RegistryConfigurationService"
  | .package => "PackageService"
  | .assessment => "AssessmentService"
  | .scan => "ScanService"
  | .documentation => "DocumentationService"
  | .abilityDeployment => "AbilityDeploymentService"
  | .channel => "ChannelService"
  | .publish => "PublishService"
  | .git => "GitService"
  | .webhook => "WebhookService"
  | .binaryCache => "BinaryCacheService"
  | .binaryCacheUploadController => "BinaryCacheUploadControllerService"
  | .cacheIntegration => "CacheIntegrationService"
  | .operation => "OperationService"
  | .identity => "IdentityService"
  | .directUpload => "DirectUploadService"

/-- Every service. -/
def Service.all : List Service :=
  [.storageAuthority, .registry, .delivery, .image, .container, .organization, .signingKey,
   .project, .binding, .bindingController, .domain, .networkPolicy, .networkPolicyController,
   .deliveryController, .route, .routeController, .topology, .topologyController,
   .registryMirror, .audit, .hubInstance, .registryConfiguration, .package, .assessment, .scan,
   .documentation, .abilityDeployment, .channel, .publish, .git, .webhook, .binaryCache,
   .binaryCacheUploadController, .cacheIntegration, .operation, .identity, .directUpload]

/-- The service with a protobuf name, if there is one. -/
def Service.ofName? (name : String) : Option Service :=
  Service.all.find? fun service => service.name == name

/-- Whether a service is one only controllers call. -/
def Service.isController : Service → Bool
  | .bindingController => true
  | .networkPolicyController => true
  | .deliveryController => true
  | .routeController => true
  | .topologyController => true
  | .binaryCacheUploadController => true
  | _ => false

/-- A service is found by its own name. -/
theorem Service.ofName?_name (service : Service) : Service.ofName? service.name = some service := by
  cases service <;> decide +kernel

/-- No two services share a name. -/
theorem Service.name_injective {a b : Service} (same : a.name = b.name) : a = b := by
  have found := Service.ofName?_name a
  rw [same, Service.ofName?_name b] at found
  exact (Option.some.inj found).symm

/-- The list of services is complete. -/
theorem Service.mem_all (service : Service) : service ∈ Service.all := by
  cases service <;> simp [Service.all]

/-- The controller services are exactly those whose name ends in
`ControllerService`. -/
theorem Service.isController_iff (service : Service) :
    service.isController = service.name.endsWith "ControllerService" := by
  cases service <;> decide +kernel

/-! ## Rows -/

/-- Who may call a method. -/
inductive Exposure where
  /-- Web, command-line, and third-party clients. -/
  | publicApi
  /-- Only a controller holding an operation lease. -/
  | internalController
  deriving DecidableEq, Repr

/-- The kind of one request field. The order of the constructors is the
order a row lists its kinds in. -/
inductive Field where
  /-- The identity of a stored plan. -/
  | planId
  /-- The confirmation hash a reviewer was shown. -/
  | hash
  /-- An idempotency key. -/
  | key
  /-- The version the caller expects a record to have. -/
  | version
  /-- The identity of the controller's lease. -/
  | lease
  /-- The controller's generation. -/
  | generation
  /-- The observation version the controller expects. -/
  | observation
  /-- The identity of an existing session: a publication, an upload, an
  operation, a stage, a run, a workflow, or a session's lease token. -/
  | session
  /-- A secret presented as the precondition of the call. -/
  | secret
  /-- The name of a scheduled job. -/
  | job
  /-- A digest of content. -/
  | digest
  /-- The name of the existing record the call is about. -/
  | target
  /-- Anything else: a field that can say what the call should do. -/
  | payload
  deriving DecidableEq, Repr

/-- The position of a field kind in the order rows list them. -/
def Field.rank : Field → Nat
  | .planId => 0
  | .hash => 1
  | .key => 2
  | .version => 3
  | .lease => 4
  | .generation => 5
  | .observation => 6
  | .session => 7
  | .secret => 8
  | .job => 9
  | .digest => 10
  | .target => 11
  | .payload => 12

/-- Whether a list of field kinds is in order with no repeat. -/
def ascending : List Field → Bool
  | a :: b :: rest => decide (a.rank < b.rank) && ascending (b :: rest)
  | _ => true

/-- What an apply returns. -/
inductive Outcome where
  /-- Every effect committed in the apply's transaction. -/
  | immediate
  /-- Desired state committed and a durable operation scheduled. -/
  | operation
  /-- A durable workflow with linked operations. -/
  | workflow
  deriving DecidableEq, Repr

/-- The append-only collaboration events. -/
inductive EventKind where
  /-- A comment on a change request. -/
  | changeRequestComment
  /-- A review of one revision of a change request. -/
  | changeRequestReview
  deriving DecidableEq, Repr

/-- How a data-plane write is admitted. -/
inductive Admission where
  /-- Creates a session or issues upload tickets; admitted by authorization
  and quota. -/
  | opens
  /-- Acts inside a session, publication, upload, or operation it names. -/
  | within
  /-- A compare-and-swap on a version or prior generation it names. -/
  | compare
  /-- Addressed by the digest of its content, so a repeat is the same
  write. -/
  | content
  deriving DecidableEq, Repr

/-- What a maintenance replay replays. -/
inductive Replay where
  /-- One frozen action of a run, named exactly. -/
  | frozenAction
  /-- One scheduled job, named. -/
  | scheduledJob
  deriving DecidableEq, Repr

/-- The class of a method: why it is safe. -/
inductive Class where
  /-- Changes nothing. -/
  | read
  /-- Creates the reviewed plan of the mutation with this pair identity. -/
  | plan (pair : String)
  /-- Executes the stored plan of the mutation with this pair identity. -/
  | apply (pair : String) (outcome : Outcome)
  /-- An append-only collaboration event. -/
  | appendOnly (kind : EventKind)
  /-- An admitted write of the publication, cache, or upload paths. -/
  | dataPlane (admission : Admission)
  /-- A fenced report from a controller. -/
  | observation
  /-- Cancels, retries, or resumes one existing operation, run, or
  workflow. -/
  | lifecycle
  /-- Replays one frozen maintenance action or triggers one scheduled job. -/
  | replay (kind : Replay)
  /-- A ceremony whose precondition is a presented secret. -/
  | ceremony
  deriving DecidableEq, Repr

/-- A class without its details. -/
inductive Kind where
  /-- A read. -/
  | read
  /-- A plan. -/
  | plan
  /-- An apply. -/
  | apply
  /-- An append-only event. -/
  | appendOnly
  /-- A data-plane write. -/
  | dataPlane
  /-- A controller observation. -/
  | observation
  /-- An operation-lifecycle method. -/
  | lifecycle
  /-- A maintenance replay. -/
  | replay
  /-- An identity ceremony. -/
  | ceremony
  deriving DecidableEq, Repr

/-- Every kind of class. -/
def Kind.all : List Kind :=
  [.read, .plan, .apply, .appendOnly, .dataPlane, .observation, .lifecycle, .replay, .ceremony]

/-- The kind of a class. -/
def Class.kind : Class → Kind
  | .read => .read
  | .plan _ => .plan
  | .apply _ _ => .apply
  | .appendOnly _ => .appendOnly
  | .dataPlane _ => .dataPlane
  | .observation => .observation
  | .lifecycle => .lifecycle
  | .replay _ => .replay
  | .ceremony => .ceremony

/-- One method of the API. -/
structure Row where
  /-- The method's service. -/
  service : Service
  /-- The method's protobuf name. -/
  method : String
  /-- Who may call it. -/
  exposure : Exposure
  /-- Whether it changes durable state. -/
  durable : Bool
  /-- Whether it starts or completes work outside its transaction. -/
  externalEffects : Bool
  /-- Why it is safe. -/
  cls : Class
  /-- The kinds of field its request has, each once, in order. -/
  fields : List Field
  deriving DecidableEq, Repr

/-- Whether a row is the method with this service and name. The service is
compared first, so a mismatch costs no string comparison. -/
def Row.named (r : Row) (service : Service) (method : String) : Bool :=
  r.service == service && r.method == method

/-- The pair identity of a plan. -/
def Row.planPair (r : Row) : Option String :=
  match r.cls with
  | .plan pair => some pair
  | _ => none

/-- The pair identity of an apply. -/
def Row.applyPair (r : Row) : Option String :=
  match r.cls with
  | .apply pair _ => some pair
  | _ => none

/-- The service and name of a row: its identity. -/
def Row.path (r : Row) : Option (Service × String) :=
  some (r.service, r.method)

/-! ## Writing a table

A table is written one service at a time, one method per line. An `Entry` is
a row without its service; the constructors below fix what the class fixes,
so a line shows only what varies. -/

/-- A row without its service. -/
structure Entry where
  /-- The method's protobuf name. -/
  method : String
  /-- Who may call it. -/
  exposure : Exposure
  /-- Whether it changes durable state. -/
  durable : Bool
  /-- Whether it starts or completes work outside its transaction. -/
  externalEffects : Bool
  /-- Why it is safe. -/
  cls : Class
  /-- The kinds of field its request has. -/
  fields : List Field

/-- A public read. -/
def Entry.read (method : String) (fields : List Field) : Entry :=
  ⟨method, .publicApi, false, false, .read, fields⟩

/-- A public plan. -/
def Entry.plan (method pair : String) (fields : List Field) : Entry :=
  ⟨method, .publicApi, true, false, .plan pair, fields⟩

/-- A public apply. -/
def Entry.apply (method pair : String) (outcome : Outcome) (externalEffects : Bool)
    (fields : List Field) : Entry :=
  ⟨method, .publicApi, true, externalEffects, .apply pair outcome, fields⟩

/-- A public data-plane write. -/
def Entry.write (method : String) (admission : Admission) (externalEffects : Bool)
    (fields : List Field) : Entry :=
  ⟨method, .publicApi, true, externalEffects, .dataPlane admission, fields⟩

/-- An internal controller observation. -/
def Entry.observe (method : String) (fields : List Field) : Entry :=
  ⟨method, .internalController, true, false, .observation, fields⟩

/-- A public operation-lifecycle method. -/
def Entry.lifecycle (method : String) (externalEffects : Bool) (fields : List Field) : Entry :=
  ⟨method, .publicApi, true, externalEffects, .lifecycle, fields⟩

/-- A public maintenance replay. -/
def Entry.replay (method : String) (kind : Replay) (fields : List Field) : Entry :=
  ⟨method, .publicApi, true, false, .replay kind, fields⟩

/-- A public identity ceremony. -/
def Entry.ceremony (method : String) (fields : List Field) : Entry :=
  ⟨method, .publicApi, true, false, .ceremony, fields⟩

/-- The rows of one service. -/
def rows (service : Service) (entries : List Entry) : List Row :=
  entries.map fun e => ⟨service, e.method, e.exposure, e.durable, e.externalEffects, e.cls, e.fields⟩

/-! ## Protocols -/

/-- The protocol that makes a class of method safe. -/
inductive Protocol where
  /-- Nothing to protect: the method changes nothing. -/
  | readOnly
  /-- A plan request: idempotent by key and bound to the version it read. -/
  | reviewedPlan
  /-- An apply request: a stored plan, its confirmation hash, and a key. -/
  | planApply
  /-- Admission by authorization and quota, creating a session or tickets. -/
  | admission
  /-- A named session, publication, upload, or operation. -/
  | session
  /-- A compare-and-swap on a named version. -/
  | compareAndSwap
  /-- Content addressing: the write is keyed by the digest of what it
  stores. -/
  | contentAddress
  /-- A controller lease checked with its generation and the observation
  version. -/
  | fencedControllerLease
  /-- An idempotency key together with a compare-and-swap. -/
  | idempotentCompareAndSwap
  /-- An idempotency key together with a named session. -/
  | idempotentSession
  /-- The name of a scheduled job, which is the idempotency key. -/
  | namedJob
  /-- An append-only insert, idempotent by key. -/
  | appendOnly
  /-- A presented secret. -/
  | presentedSecret
  deriving DecidableEq, Repr

/-- The protocol of an admission kind. -/
def Admission.protocol : Admission → Protocol
  | .opens => .admission
  | .within => .session
  | .compare => .compareAndSwap
  | .content => .contentAddress

/-- The protocol that makes a class safe. -/
def protocolOf : Class → Protocol
  | .read => .readOnly
  | .plan _ => .reviewedPlan
  | .apply _ _ => .planApply
  | .appendOnly _ => .appendOnly
  | .dataPlane admission => admission.protocol
  | .observation => .fencedControllerLease
  | .lifecycle => .idempotentCompareAndSwap
  | .replay .frozenAction => .idempotentCompareAndSwap
  | .replay .scheduledJob => .namedJob
  | .ceremony => .presentedSecret

/-- The field kinds a request must have for a protocol to be real. Admission
and content addressing need nothing a field kind can show. -/
def Protocol.needs : Protocol → List Field
  | .readOnly => []
  | .reviewedPlan => [.key, .version]
  | .planApply => [.planId, .hash, .key]
  | .admission => []
  | .session => [.session]
  | .compareAndSwap => [.version]
  | .contentAddress => []
  | .fencedControllerLease => [.lease, .generation, .observation]
  | .idempotentCompareAndSwap => [.key, .version]
  | .idempotentSession => [.key, .session]
  | .namedJob => [.job]
  | .appendOnly => [.key]
  | .presentedSecret => [.secret]

/-- The protocol of a row. Most rows take their class's protocol; the two
scan-lifecycle methods do not carry an expected resource version, relying on
the scan session (`CancelScan`) or the scan session plus an idempotency key
(`RetryScan`). -/
def Row.protocol (r : Row) : Protocol :=
  match r.cls with
  | .lifecycle =>
    if r.named .scan "CancelScan" then .session
    else if r.named .scan "RetryScan" then .idempotentSession
    else protocolOf r.cls
  | _ => protocolOf r.cls

/-- Whether a row's request has every field kind its protocol needs. -/
def bound (r : Row) : Bool :=
  r.protocol.needs.all fun field => r.fields.contains field

/-- Only the read class has no protocol. -/
theorem protocolOf_readOnly (c : Class) : protocolOf c = .readOnly ↔ c = .read := by
  cases c with
  | dataPlane admission => cases admission <;> simp [protocolOf, Admission.protocol]
  | replay kind => cases kind <;> simp [protocolOf]
  | _ => simp [protocolOf]

/-- Only a read row has no protocol. -/
theorem Row.protocol_readOnly (r : Row) : r.protocol = .readOnly ↔ r.cls = .read := by
  unfold Row.protocol
  cases h : r.cls with
  | lifecycle =>
    by_cases h1 : r.named .scan "CancelScan" = true
    · simp [h1]
    · by_cases h2 : r.named .scan "RetryScan" = true <;> simp [h1, h2, protocolOf]
  | _ => simpa [h] using protocolOf_readOnly r.cls

/-- A bound row's request has every field kind its protocol needs. -/
theorem bound_carries {r : Row} (ok : bound r = true) {field : Field}
    (needed : field ∈ r.protocol.needs) : field ∈ r.fields := by
  simpa using List.all_eq_true.mp ok field needed

/-! ## The rules of each class -/

/-- The request of an apply: a plan, its hash, and a key. -/
def applyFields : List Field :=
  [.planId, .hash, .key]

/-- The request of the two applies that also name a version. -/
def applyCasFields : List Field :=
  [.planId, .hash, .key, .version]

/-- The two applies whose request also names the version of the resource:
the repair of an untracked container object and the registry purge fence.
The version narrows when the stored plan may run; it adds no intent. -/
def Row.reviewedCas (r : Row) : Bool :=
  r.named .container "RepairContainerUntrackedObject" ||
    r.named .container "ApplyContainerRegistryPurgeFence"

/-- Whether a request can only name records: it has no payload. -/
def namesOnly (fields : List Field) : Bool :=
  !fields.contains .payload

/-- Whether the rest of a pair identity is lower-case words of letters and
digits joined by underscores. The flag says a word is about to start. -/
def pairWords : Bool → List Char → Bool
  | starting, [] => !starting
  | true, c :: rest => c.isLower && pairWords false rest
  | false, c :: rest =>
    if c = '_' then pairWords true rest else (c.isLower || c.isDigit) && pairWords false rest

/-- Whether a pair identity is canonical: at most 96 characters, lower-case
words joined by single underscores, each starting with a letter. -/
def canonicalPair (pair : String) : Bool :=
  decide (pair.length ≤ 96) && pairWords true pair.toList

/-- The data-plane writes: the publication, release, staged-release, cache,
and direct-upload methods, and the package overlay report. No other method
may claim the class. -/
def dataPlaneAllowed : Service → String → Bool
  | .container, method =>
    ["BeginContainerPublication", "CommitContainerPublication",
     "AbortContainerPublication"].contains method
  | .publish, method =>
    ["BeginRegistryPublication", "BeginRegistryPublicationManifest",
     "AppendRegistryPublicationManifest", "SealRegistryPublicationManifest",
     "CommitRegistryPublication", "AbortRegistryPublication",
     "BeginRegistryPublicationMultipartUpload", "CompleteRegistryPublicationMultipartUpload",
     "AbortRegistryPublicationMultipartUpload", "UpsertStagedRelease", "FinalizeStagedRelease",
     "DiscardStagedRelease", "BeginReleasePublication", "CommitReleasePublication",
     "RecordReleaseQualification", "PromoteReleasePublication", "PublishReleaseTimestamp",
     "AdvanceReleaseChannel"].contains method
  | .binaryCache, method =>
    ["CreateCacheObjectUploads", "RegisterCacheNarinfos", "BeginCacheMultipartUpload",
     "CompleteCacheMultipartUpload", "AbortCacheMultipartUpload"].contains method
  | .directUpload, method =>
    ["BeginBatch", "GrantPartsBatch", "ReportPartsBatch", "CompleteBatch", "Abort"].contains method
  | .abilityDeployment, method => method == "ReportPackageOverlay"
  | _, _ => false

/-- The operation-lifecycle methods: cancel and retry of an operation or scan,
resumption of a reviewed delivery workflow, and cancellation of an unapplied
garbage-collection run. No other method may claim the class. -/
def lifecycleAllowed : Service → String → Bool
  | .operation, method => method == "CancelOperation" || method == "RetryOperation"
  | .scan, method => method == "CancelScan" || method == "RetryScan"
  | .delivery, method => method == "ResumeDeliveryDestination"
  | .container, method => method == "CancelContainerGcRun"
  | _, _ => false

/-- The rules of a row's class, apart from the fields its protocol needs. -/
def classOk (r : Row) : Bool :=
  ascending r.fields &&
  match r.cls with
  | .read => !r.durable && !r.externalEffects
  | .plan pair =>
    r.durable && !r.externalEffects && r.method.startsWith "Plan" && canonicalPair pair
  | .apply pair outcome =>
    r.durable && !r.method.startsWith "Plan" && canonicalPair pair &&
      (!r.externalEffects || outcome != .immediate) &&
      (outcome != .workflow || r.named .delivery "ApplyDeliveryDestination") &&
      (r.fields == applyFields || (r.reviewedCas && r.fields == applyCasFields))
  | .appendOnly _ => false
  | .dataPlane _ => r.durable && dataPlaneAllowed r.service r.method
  | .observation =>
    r.durable && !r.externalEffects && r.exposure == .internalController &&
      r.service.isController &&
      (r.method.startsWith "Report" || r.method.startsWith "Complete")
  | .lifecycle =>
    r.durable && lifecycleAllowed r.service r.method && r.fields.contains .session &&
      namesOnly r.fields
  | .replay .frozenAction =>
    r.durable && !r.externalEffects &&
      r.named .container "RequeueContainerGcPlacementAction" && namesOnly r.fields
  | .replay .scheduledJob =>
    r.durable && !r.externalEffects && r.named .hubInstance "TriggerInstanceMaintenance" &&
      r.fields == [.job]
  | .ceremony =>
    r.durable && !r.externalEffects && r.named .identity "AcceptInvitation" &&
      namesOnly r.fields

/-- Whether a row satisfies its class's rules and carries what its protocol
needs. -/
def rowOk (r : Row) : Bool :=
  classOk r && bound r

/-- A row that passes is durable exactly when it is not a read. -/
theorem classOk_durable {r : Row} (ok : classOk r = true) : r.durable = true ↔ r.cls ≠ .read := by
  unfold classOk at ok
  cases cls : r.cls with
  | replay kind => cases kind <;> simp_all
  | _ => simp_all

/-- A read that passes is not durable and has no external effects. -/
theorem read_inert {r : Row} (ok : classOk r = true) (isRead : r.cls = .read) :
    r.durable = false ∧ r.externalEffects = false := by
  unfold classOk at ok
  simp_all

/-- An apply that passes has exactly a plan identity, a hash, and a key in
its request, or those and a version if it is one of the two named
exceptions. -/
theorem apply_fields {r : Row} (ok : classOk r = true) {pair : String} {outcome : Outcome}
    (isApply : r.cls = .apply pair outcome) :
    r.fields = applyFields ∨ (r.reviewedCas = true ∧ r.fields = applyCasFields) := by
  unfold classOk at ok
  simp only [isApply, Bool.and_eq_true, Bool.or_eq_true, beq_iff_eq] at ok
  exact ok.2.2

/-- **Apply carries no intent.** Every field of the request of an apply that
passes is the plan's identity, its confirmation hash, the idempotency key,
or (for the two named exceptions only) a version. None is a payload. -/
theorem apply_carries_no_intent {r : Row} (ok : classOk r = true) {pair : String}
    {outcome : Outcome} (isApply : r.cls = .apply pair outcome) {field : Field}
    (carried : field ∈ r.fields) :
    field = .planId ∨ field = .hash ∨ field = .key ∨
      (field = .version ∧ r.reviewedCas = true) := by
  rcases apply_fields ok isApply with plain | ⟨exception, cas⟩
  · rw [plain] at carried
    simp only [applyFields, List.mem_cons, List.not_mem_nil, or_false] at carried
    rcases carried with h | h | h <;> simp [h]
  · rw [cas] at carried
    simp only [applyCasFields, List.mem_cons, List.not_mem_nil, or_false] at carried
    rcases carried with h | h | h | h <;> simp [h, exception]

/-- An apply that passes and has external effects returns an operation or a
workflow, so the unfinished work has a durable record. -/
theorem apply_external_tracked {r : Row} (ok : classOk r = true) {pair : String}
    {outcome : Outcome} (isApply : r.cls = .apply pair outcome)
    (external : r.externalEffects = true) : outcome ≠ .immediate := by
  unfold classOk at ok
  simp only [isApply, external, Bool.and_eq_true, Bool.or_eq_true] at ok
  simpa using ok.2.1.1.2

/-- A plan that passes carries an idempotency key and the version it read,
and has no external effects. -/
theorem plan_guarded {r : Row} (ok : rowOk r = true) {pair : String} (isPlan : r.cls = .plan pair) :
    Field.key ∈ r.fields ∧ Field.version ∈ r.fields ∧ r.externalEffects = false := by
  simp only [rowOk, Bool.and_eq_true] at ok
  have carries := fun field => bound_carries ok.2 (field := field)
  simp only [Row.protocol, isPlan, protocolOf, Protocol.needs] at carries
  have rules := ok.1
  unfold classOk at rules
  simp only [isPlan, Bool.and_eq_true, Bool.not_eq_true'] at rules
  exact ⟨carries .key (by simp), carries .version (by simp), rules.2.1.1.2⟩

/-- An observation that passes is internal and carries the controller's
lease, its generation, and the observation version. -/
theorem observation_fenced {r : Row} (ok : rowOk r = true) (isObservation : r.cls = .observation) :
    r.exposure = .internalController ∧ Field.lease ∈ r.fields ∧ Field.generation ∈ r.fields ∧
      Field.observation ∈ r.fields := by
  simp only [rowOk, Bool.and_eq_true] at ok
  have carries := fun field => bound_carries ok.2 (field := field)
  simp only [Row.protocol, isObservation, protocolOf, Protocol.needs] at carries
  have rules := ok.1
  unfold classOk at rules
  simp only [isObservation, Bool.and_eq_true, beq_iff_eq] at rules
  exact ⟨rules.2.1.1.2, carries .lease (by simp), carries .generation (by simp),
    carries .observation (by simp)⟩

/-- A lifecycle method, a replay of a frozen action, or a ceremony that
passes has no payload: it can name a record but cannot describe a change. -/
theorem quiet_names_only {r : Row} (ok : classOk r = true)
    (quiet : r.cls = .lifecycle ∨ r.cls = .replay .frozenAction ∨ r.cls = .ceremony) :
    Field.payload ∉ r.fields := by
  unfold classOk at ok
  rcases quiet with h | h | h <;>
    simp only [h, namesOnly, Bool.and_eq_true, Bool.not_eq_true', List.contains_eq_mem,
      decide_eq_false_iff_not] at ok <;>
    exact ok.2.2

end Hub.Control.Method
