# Failure triage

Triage groups duplicate exploration findings by a deterministic root-cause
signature, minimizes one representative per group while preserving that
signature, and emits content-addressed reports. Triage is an offline projection
over stored artifacts, event logs, and violation records (its only execution is
minimization's deterministic candidate replay); re-running with the same ledger
and policy produces byte-identical outputs.

```text
findings ledger -> FailureSignature -> SignaturePolicy -> FailureSignatureKey
  -> cluster_id = H(key) -> FailureClusteringResult
  -> signature-preserving minimization -> FailureClusterReport (json|jsonl|table|markdown)
  -> FailureTriageResult in DagStore (+ self-check, diff)
```

Authoritative sources: `crates/crucible/crucible-engine/src/model/failure/`
(`model.rs`, `signature.rs`, `signature_policy.rs`, `clustering.rs`,
`reporting.rs`, `triage.rs`, `material.rs`, `replay_evidence.rs`) and
`crates/crucible/crucible-cli/src/cli/triage_debug/` (`triage.rs`,
`ledger_format.rs`, `campaign_evidence.rs`). See [exploration.md](exploration.md)
for reproduction artifacts and the base minimizer.

## Inputs and evidence binding

Signatures never trust raw caller claims. `FailureRecordedEventLog` binds
event-log entries to a `FindingReproductionArtifact` by recomputing the causal
projection and coverage fingerprint and computing a tamper-evident
`evidence_binding` (`BLAKE3("crucible.failure-recorded-evidence.v1\0" ||
causal_hash || coverage_fp || framed_events)`), embedded in every signature's
report material.

## Failure signature

`FailureSignature` is derived solely from `(scenario, schedule, causal event log)`
— excluding discovery path, campaign metadata, finding fingerprint, wall clock,
and raw observational entries:

| Field | Meaning |
| --- | --- |
| `failure_kind` | `PropertyViolation`, `Divergence`, or `Timeout` |
| `property` | `FailurePropertyKey { id, quantifier }` for property violations |
| `first_failing_point` | `{ event_kind, faulting_node }` (symmetry-canonicalized node) |
| `coverage_class` | `top16` big-endian `u16` bucket from first 2 bytes of coverage fingerprint (`crucible.failure-signature.coverage-class.top16.v1`) |
| `causal_slice_hash` / `causal_cone` | Hash (`crucible.failure-signature.causal-slice.v1`) and full canonical cone material |
| `evidence_binding`, `at_icount_report_only` | Report-only evidence binding and absolute icount (excluded from `content_hash`) |

Constructors validate every record fail-closed (`ReplayTargetMismatch` /
`UnifiedOperationEvidenceMismatch`):

- **Property violation**: Reruns `OfflineAssertionChecker` over retained raw
  entries, verifies any `assertion_state_changed -> Violated` boundary and
  single `GuestMarker` witness, and appends them to cone material.
- **Divergence**: Verifies the `EventLogCausalDivergencePoint` exists in the
  checked causal projection at the same index, stamp, source, and kind.
- **Timeout**: Verifies `execution_budget_exhausted` (`execution-quanta` or
  `virtual-time`) exists in the causal projection; frontier exhaustion without
  terminal execution is campaign status, not a finding.

### Normalizations

Three normalizations keep signatures stable across minimization and prevent one
bug from fragmenting into many clusters:

1. **Absolute icount is report-only**: Excluded from `FailureSignature::content_hash`
   and every policy key except `Exact`.
2. **Symmetry-canonical `faulting_node`**: `FailureSymmetryCanonicalizer` maps
   interchangeable nodes (`SymmetryReductionClasses`) to
   `symmetry-class:<len>:<class-name>` so symmetric replicas share one cluster.
3. **Causal-cone slicing**: `failure_causal_cone_entries` retains only causal
   entries up to and including the first failing anchor that share a dependency
   key (canonical node, scenario event, or string/node/event attribute) and
   omits `VirtualTime` / `Icount` attributes from cone material.

## Signature policy, clustering, and minimization

`SignaturePolicy` (`SIGNATURE_POLICY_SCHEMA_VERSION = 1`) selects which fields
form `FailureSignatureKey` (hashed under `crucible.failure-signature.key.v1` to
yield `cluster_id`):

| Level | Key fields | Minimize-merge |
| --- | --- | --- |
| `Coarse` | `failure_kind`, `property.id` | yes |
| `Default` | coarse + `property.quantifier`, first failing kind, canonical `faulting_node`, `coverage_class` | yes |
| `Fine` | default + `causal_slice_hash` | yes |
| `Exact` | fine + absolute icount + full causal cone | no (forensic) |

- **Clustering (`FailureClusteringResult::from_findings`)**: Partitions findings
  into `BTreeMap` clusters keyed by `cluster_id` and members by artifact hash,
  rejecting conflicting signatures for the same artifact. Each cluster's
  representative is its content-address-least member.
- **Signature-preserving minimization (`minimize_representatives`)**: Reuses
  `FindingReproductionArtifact::minimize` with an accept oracle requiring
  `key(signature(candidate), policy) == target_key` (fails loudly if the minimal
  artifact changes key). Timeouts record `NotApplicableTimeout` (zero shrink
  candidates) and still verify the signature. Minimizing one representative per
  cluster scales with clusters rather than raw findings.

## Reports, ledgers, self-check, and CLI

- **Per-cluster reports (`FailureClusterReport`)**: Recomputes the minimized
  representative's full signature from checked evidence and binds `cluster_id`,
  `member_hashes`, original/minimal representative artifacts,
  `minimal_reproduction`, failure detail, `event_log_excerpt` (CLI length 8),
  `causal_chain`, and `replay_command` (`crucible replay blake3:<hex>`).
  Renders identically from one canonical material into `json`, `jsonl`, `table`,
  and `markdown`.
- **Findings ledgers**: Model `FailureFindingsLedger` deduplicates by artifact
  hash. On-disk CLI schema `crucible.failure-triage.findings-ledger.v4` supports
  `ledger_kind=reproduction` (replayed and signature-verified on parse; rejects
  divergence records) and `ledger_kind=campaign` (bounded to 1 GiB).
- **Self-check, storage, and diff**: `FailureTriageSignatureSelfCheck` verifies
  recomputed report material matches discovery-time material byte for byte (any
  drift fails with exit `1`). `FailureTriageResult::store` content-addresses
  results in `DagStore` keyed by `(findings_ledger, policy)` so re-triaging
  deduplicates; `compare_to` diffs per-cluster report hashes
  (`added`/`removed`/`changed`/`unchanged`).
- **CLI surface (`checks.crucible.phase6.triageCliSurface`)**:
  `crucible triage --campaign-socket <path> --principal <p> <NAME> --snapshot <S>
  [--policy coarse|default|fine|exact] [--minimize none|representative|all]
  [--report <dir>] [--recompute-signatures]` (max 65,536 findings; exit codes:
  `0` ok, `1` triage/self-check failure, `4` backend, `5` I/O/ledger, `64`
  usage). Campaign minimization verifies the campaign's retained original and
  minimized replays project to the active-policy key without re-executing.

Content-hash domains: `crucible.failure-signature.{v1,key.v1,causal-slice.v1,coverage-class.top16.v1}`
and `crucible.failure-triage.{findings-ledger,result-identity,signature-self-check,clustering-result,signature-preserving-minimization,cluster-report,cluster-report-set,result,result-diff}.v1`.
