//! Shared campaign GC test doubles, lock-order harnesses, and fixture builders.

use super::*;

#[derive(Default)]
pub(super) struct TestCampaignTransferRoots {
    pub(super) roots: Mutex<Vec<CampaignTransferRetentionRoot>>,
}

impl TestCampaignTransferRoots {
    pub(super) fn replace(&self, roots: Vec<CampaignTransferRetentionRoot>) {
        *self.roots.lock().expect("transfer roots") = roots;
    }
}

impl CampaignTransferRetentionAdmin for TestCampaignTransferRoots {
    fn acquire_campaign_transfer_retention_fence(
        &self,
    ) -> Result<Box<dyn CampaignTransferRetentionFence + '_>, CampaignTransferJournalError> {
        Ok(Box::new(TestCampaignTransferFence {
            roots: self.roots.lock().expect("transfer roots"),
        }))
    }
}

pub(super) struct TestCampaignTransferFence<'a> {
    pub(super) roots: MutexGuard<'a, Vec<CampaignTransferRetentionRoot>>,
}

impl CampaignTransferRetentionFence for TestCampaignTransferFence<'_> {
    fn visit_roots(
        &mut self,
        visitor: &mut dyn FnMut(CampaignTransferRetentionRoot) -> Result<(), StoreError>,
    ) -> Result<CampaignTransferRetentionSummary, CampaignTransferJournalError> {
        for root in self.roots.iter().copied() {
            visitor(root).map_err(CampaignTransferJournalError::Visitor)?;
        }
        Ok(CampaignTransferRetentionSummary::new(
            CampaignTransferRetentionGeneration::from_bytes([0x73; 32]),
            u64::from(!self.roots.is_empty()),
            self.roots.len() as u64,
        ))
    }
}

pub(super) fn hash(domain: &str, byte: u8) -> CampaignHash {
    CampaignHash::derive(domain, &[byte])
}

pub(super) fn pending_finding_request(
    lineage: CampaignLineageId,
    attempt: AttemptId,
) -> SubmitAttemptRequest {
    SubmitAttemptRequest::new(
        AssignmentId::from_bytes([0x54; 16]).expect("assignment"),
        DaemonEpoch::from_bytes([0x55; 16]).expect("daemon epoch"),
        lineage,
        attempt,
        AttemptResourceLimits::new(1, 4096, 8192, 64).expect("resources"),
        ExecutionRetentionIntent::RetainOnFailure,
        crucible_campaign::AttemptRetentionPolicyDisposition::Disabled,
    )
    .expect("pending finding request")
}

pub(super) struct LockOrderDirectoryRefs {
    pub(super) inner: DirectoryRefBackend,
    publication_requested: Mutex<Option<Sender<()>>>,
    pub(super) inventory_acquired: Mutex<Option<Sender<()>>>,
}

impl LockOrderDirectoryRefs {
    pub(super) fn new(root: impl Into<std::path::PathBuf>) -> Self {
        Self {
            inner: DirectoryRefBackend::new(root),
            publication_requested: Mutex::new(None),
            inventory_acquired: Mutex::new(None),
        }
    }

    pub(super) fn arm(&self, publication_requested: Sender<()>, inventory_acquired: Sender<()>) {
        *self
            .publication_requested
            .lock()
            .expect("publication signal mutex") = Some(publication_requested);
        *self
            .inventory_acquired
            .lock()
            .expect("inventory signal mutex") = Some(inventory_acquired);
    }
}

impl MutableRefBackend for LockOrderDirectoryRefs {
    fn capabilities(&self) -> RefBackendCapabilities {
        self.inner.capabilities()
    }

    fn acquire_publication_guard(&self) -> Result<Box<dyn RefPublicationGuard + '_>, StoreError> {
        if let Some(signal) = self
            .publication_requested
            .lock()
            .expect("publication signal mutex")
            .as_ref()
        {
            signal.send(()).expect("signal publication request");
        }
        self.inner.acquire_publication_guard()
    }

    fn read_ref(&self, name: &RefName) -> Result<Option<ContentId>, StoreError> {
        self.inner.read_ref(name)
    }

    fn scan_refs(
        &self,
        namespace: &RefName,
        after: Option<&RefName>,
        limit: usize,
    ) -> Result<RefScanPage, StoreError> {
        self.inner.scan_refs(namespace, after, limit)
    }

    fn compare_exchange(
        &self,
        name: &RefName,
        expected: Option<ContentId>,
        next: ContentId,
    ) -> Result<RefCasOutcome, StoreError> {
        self.inner.compare_exchange(name, expected, next)
    }
}

impl RefStoreAdmin for LockOrderDirectoryRefs {
    fn acquire_ref_inventory_fence(&self) -> Result<Box<dyn RefInventoryFence + '_>, StoreError> {
        let fence = self.inner.acquire_ref_inventory_fence()?;
        if let Some(signal) = self
            .inventory_acquired
            .lock()
            .expect("inventory signal mutex")
            .as_ref()
        {
            signal.send(()).expect("signal inventory acquisition");
        }
        Ok(fence)
    }
}

#[derive(Clone)]
pub(super) struct LockOrderDirectoryLedger {
    pub(super) inner: Arc<Mutex<DirectoryAssignmentLedger>>,
    pub(super) gate: Arc<Mutex<()>>,
    pub(super) acquisition_requested: Sender<()>,
}

pub(super) struct LockOrderDirectoryFence<'a> {
    pub(super) inner: Arc<Mutex<DirectoryAssignmentLedger>>,
    pub(super) _gate: MutexGuard<'a, ()>,
}

impl AssignmentRetentionAdmin for LockOrderDirectoryLedger {
    type Error = crate::AssignmentLedgerError;

    fn acquire_retention_fence(
        &mut self,
    ) -> Result<Box<dyn AssignmentRetentionFence<BackendError = Self::Error> + '_>, Self::Error>
    {
        self.acquisition_requested
            .send(())
            .expect("signal ledger acquisition request");
        let gate = self.gate.lock().expect("lock-order ledger gate");
        Ok(Box::new(LockOrderDirectoryFence {
            inner: self.inner.clone(),
            _gate: gate,
        }))
    }
}

impl AssignmentRetentionFence for LockOrderDirectoryFence<'_> {
    type BackendError = crate::AssignmentLedgerError;

    fn visit_roots(
        &mut self,
        visitor: &mut dyn FnMut(
            AssignmentRetentionRoot,
        ) -> Result<(), AssignmentRetentionVisitorError>,
    ) -> Result<AssignmentRetentionSummary, AssignmentRetentionInventoryError<Self::BackendError>>
    {
        let mut ledger = self.inner.lock().expect("lock directory ledger");
        let mut fence = ledger
            .acquire_retention_fence()
            .map_err(AssignmentRetentionInventoryError::Backend)?;
        fence.visit_roots(visitor)
    }

    fn load_attempt(
        &mut self,
        key: AttemptExecutionKey,
    ) -> Result<Option<AttemptRuntimeState>, Self::BackendError> {
        self.inner
            .lock()
            .expect("lock directory ledger")
            .load_attempt(key)
    }

    fn compare_exchange_attempt(
        &mut self,
        key: AttemptExecutionKey,
        expected: Option<AttemptRuntimeState>,
        next: Option<AttemptRuntimeState>,
    ) -> Result<AttemptStateCas, Self::BackendError> {
        self.inner
            .lock()
            .expect("lock directory ledger")
            .compare_exchange_attempt(key, expected, next)
    }
}

pub(super) fn publish_pending_finding_fixture(
    repository: &CampaignRepository,
) -> (
    CampaignLineageId,
    AttemptId,
    ObservationId,
    FindingCandidateBundleId,
) {
    publish_pending_finding_fixture_with_observation(repository, true)
}

pub(in crate::campaign_gc) fn publish_retained_finding_fixture(
    repository: &CampaignRepository,
) -> (
    CampaignName,
    CampaignSnapshotId,
    FindingId,
    FindingCandidateBundleId,
) {
    const CAMPAIGN: &str = "pending-finding-gc-fixture";

    let (_, _, _, bundle) = publish_pending_finding_fixture(repository);
    let expected = repository
        .head(CAMPAIGN)
        .expect("retained finding fixture head")
        .snapshot_id();
    let publication = repository
        .incorporate_finding_candidate_bundle(CAMPAIGN, expected, bundle)
        .expect("incorporate retained finding fixture");

    (
        CampaignName::new(CAMPAIGN).expect("retained finding fixture campaign"),
        publication.new_snapshot,
        publication.finding,
        bundle,
    )
}

pub(super) fn publish_pending_finding_fixture_with_observation(
    repository: &CampaignRepository,
    publish_observation: bool,
) -> (
    CampaignLineageId,
    AttemptId,
    ObservationId,
    FindingCandidateBundleId,
) {
    const CAMPAIGN: &str = "pending-finding-gc-fixture";

    let scenario = ScenarioDefId::from_hash(hash("crucible.test.pending-finding.scenario", 0x11));
    let genesis =
        ConfigurationId::from_hash(hash("crucible.test.pending-finding.configuration", 0x12));
    let scenario_artifact = repository
        .publish_scenario_artifact(scenario, 1, b"pending finding scenario".to_vec())
        .expect("publish pending finding scenario");
    let genesis_artifact = repository
        .publish_configuration_artifact(
            scenario,
            scenario_artifact,
            genesis,
            1,
            b"pending finding genesis".to_vec(),
        )
        .expect("publish pending finding genesis");
    let lineage = CampaignLineage::new(
        scenario,
        scenario_artifact,
        genesis,
        genesis_artifact,
        "crucible-pending-finding-test",
        "qemu-pending-finding-test",
        BTreeMap::from([(String::from("control"), 1)]),
        1,
        1,
    )
    .expect("pending finding lineage");
    let policy = CampaignPolicy::new(
        CampaignPolicy::identity(
            scenario,
            CampaignSeed::from_bytes([0x13; 32]),
            CampaignMode::Strict,
            ExplorerPolicy::Exhaustive {
                maximum_cardinality: 1,
            },
        ),
        CampaignPolicy::rules(
            BTreeMap::new(),
            BTreeMap::new(),
            BTreeMap::new(),
            BTreeSet::new(),
            FairnessPolicy::new(0, 0).expect("pending finding fairness"),
            RetentionPolicy::new(true, 1, true, true),
            true,
        ),
    )
    .expect("pending finding policy");
    let created = repository
        .create(CAMPAIGN, &lineage, &policy, &BTreeMap::new())
        .expect("create pending finding campaign");
    let resumed = repository
        .apply_control(
            CAMPAIGN,
            &ControlRequest {
                command: CampaignCommandId::from_hash(hash(
                    "crucible.test.pending-finding.command",
                    0x14,
                )),
                expected_snapshot: created.snapshot_id(),
                action: CampaignControlAction::Resume,
            },
        )
        .expect("resume pending finding campaign");
    let funded = repository
        .apply_control(
            CAMPAIGN,
            &ControlRequest {
                command: CampaignCommandId::from_hash(hash(
                    "crucible.test.pending-finding.command",
                    0x15,
                )),
                expected_snapshot: resumed.new_snapshot,
                action: CampaignControlAction::GrantBudget(
                    BudgetGrant::new(0, 1).expect("pending finding attempt budget"),
                ),
            },
        )
        .expect("fund pending finding campaign");
    assert_eq!(
        repository
            .head(CAMPAIGN)
            .expect("pending finding funded head")
            .snapshot_id(),
        funded.new_snapshot
    );

    let attempt = repository
        .admit_initial_discovery_if_ready(CAMPAIGN)
        .expect("admit pending finding discovery")
        .expect("pending finding discovery attempt");
    let attempt_record = repository
        .load_attempt(attempt)
        .expect("load pending finding attempt");
    let child =
        ConfigurationId::from_hash(hash("crucible.test.pending-finding.configuration", 0x16));
    let child_artifact = repository
        .publish_configuration_artifact(
            scenario,
            scenario_artifact,
            child,
            1,
            b"pending finding child".to_vec(),
        )
        .expect("publish pending finding child");
    let measurements = MeasurementSet::from_evaluation(
        crucible_campaign::CampaignHash::derive(
            "crucible.test.measurement-definitions.v1",
            b"campaign gc",
        ),
        1,
        crucible_campaign::CampaignHash::derive(
            "crucible.test.measurement-evaluation.v1",
            b"campaign gc",
        ),
        b"campaign gc".to_vec(),
        BTreeSet::new(),
    )
    .expect("measurements");
    let measurements = repository
        .publish_measurement_set(&measurements)
        .expect("publish pending finding measurements");
    let properties = repository
        .publish_property_verdict_set(
            &PropertyVerdictSet::new(BTreeMap::new()).expect("properties"),
        )
        .expect("publish pending finding properties");
    let coverage = repository
        .publish_coverage_projection(
            &CoverageProjection::new(BTreeSet::new(), BTreeSet::new()).expect("coverage"),
        )
        .expect("publish pending finding coverage");
    let observation_record = Observation::new(
        attempt,
        Observation::outcome(
            child,
            child_artifact,
            attempt_record.path(),
            StopOutcome::TerminalSuccess,
            measurements,
            properties,
            coverage,
        ),
        BTreeSet::new(),
    )
    .expect("pending finding observation");
    let observation = if publish_observation {
        repository
            .publish_observation(
                CAMPAIGN,
                repository
                    .head(CAMPAIGN)
                    .expect("pending finding admission head")
                    .snapshot_id(),
                &observation_record,
            )
            .expect("publish pending finding observation")
            .observation
    } else {
        let observation = observation_record
            .id()
            .expect("pending finding observation identity");
        let candidate = ObservationCandidate::new(
            repository
                .load_configuration_artifact(child_artifact)
                .expect("load pending finding child"),
            repository
                .load_measurement_set(measurements)
                .expect("load pending finding measurements"),
            repository
                .load_property_verdict_set(properties)
                .expect("load pending finding properties"),
            repository
                .load_coverage_projection(coverage)
                .expect("load pending finding coverage"),
            Vec::new(),
            observation_record,
        )
        .expect("build pending finding observation candidate");
        assert_eq!(
            repository
                .publish_observation_candidate(&candidate)
                .expect("store pending finding observation body"),
            observation
        );
        observation
    };

    let fingerprint = hash("crucible.test.pending-finding.fingerprint", 0x17);
    let original = repository
        .publish_reproduction_artifact(
            scenario,
            scenario_artifact,
            child,
            child_artifact,
            fingerprint,
            1,
            b"pending finding original reproduction".to_vec(),
        )
        .expect("publish pending finding reproduction");
    let replayed_state = hash("crucible.test.pending-finding.replayed-state", 0x18);
    let minimization = FindingMinimizationEvidence::new(
        original,
        3,
        b"pending finding deterministic minimizer".to_vec(),
        vec![FindingMinimizationAttempt::new(
            0,
            hash("crucible.test.pending-finding.candidate-artifact", 0x19),
            hash("crucible.test.pending-finding.candidate-schedule", 0x1a),
            replayed_state,
            Some(fingerprint),
            true,
        )],
        replayed_state,
    )
    .expect("pending finding minimization evidence");
    let minimized = repository
        .publish_minimized_reproduction_artifact(
            scenario,
            scenario_artifact,
            child,
            child_artifact,
            fingerprint,
            1,
            b"pending finding minimized reproduction".to_vec(),
            minimization.clone(),
        )
        .expect("publish pending finding minimized reproduction");
    let signature = FindingSignature::new(
        FindingKind::Divergence,
        fingerprint,
        None,
        String::from("qemu.pending-finding-divergence"),
        Some(FindingTarget::Configuration(child_artifact)),
        BTreeSet::new(),
    )
    .expect("pending finding signature");
    let replay_pass = vec![Some(signature.clone()), Some(signature.clone())];
    let signature_minimization = FindingSignatureMinimizationEvidence::new(
        &signature,
        &minimization,
        replay_pass.clone(),
        replay_pass,
    )
    .expect("pending finding signature minimization");
    let retention_basis = repository
        .attempt_retention_policy_basis_at(
            repository
                .head(CAMPAIGN)
                .expect("pending finding campaign head")
                .snapshot_id(),
            attempt,
        )
        .expect("pending finding retention basis");
    let exact_retention = FindingExactRetention::new(
        retention_basis.snapshot(),
        retention_basis.policy(),
        retention_basis.admission(),
        0,
        FindingExactRetentionDisposition::Incomplete(
            FindingExactRetentionIncomplete::MissingSafeBoundaryCapture,
        ),
    )
    .expect("pending incomplete finding retention");
    let bundle = FindingCandidateBundle::new_with_exact_retention(
        FindingCandidateCore::new(
            observation,
            signature,
            original,
            minimized,
            signature_minimization,
            FindingExactPins::default(),
        ),
        None,
        exact_retention,
    )
    .expect("pending finding candidate bundle");
    let candidate = repository
        .publish_finding_candidate_bundle(&bundle)
        .expect("publish pending finding candidate bundle");

    (
        lineage.id().expect("pending finding lineage identity"),
        attempt,
        observation,
        candidate,
    )
}

pub(super) fn basis(
    backend: &str,
    generation: u8,
    objects: u64,
    logical_bytes: u64,
) -> CampaignGcBlobInventoryBasis {
    CampaignGcBlobInventoryBasis::new(
        backend,
        PhysicalStorageIdentity::from_bytes([generation.wrapping_add(1); 32]),
        InventoryGeneration::from_bytes([generation; 32]),
        objects,
        logical_bytes,
    )
    .expect("valid physical basis")
}

pub(super) fn plan_with(
    ref_generation: u8,
    ledger_generation: u8,
    physical: Vec<CampaignGcBlobInventoryBasis>,
) -> CampaignGcPlan {
    CampaignGcPlan::new(
        hash("crucible.test.gc.store-graph.v1", 1),
        CampaignGcRootSetId::from_hash(hash("crucible.test.gc.root-set.v1", 2)),
        RefInventorySummary::from_parts(
            RefInventoryGeneration::from_bytes([ref_generation; 32]),
            3,
        ),
        AssignmentRetentionSummary::new(
            AssignmentRetentionGeneration::from_bytes([ledger_generation; 32]),
            4,
            2,
            1,
            0,
        ),
        CampaignGcCandidateSetSummary::new(
            CampaignGcCandidateSetId::from_hash(hash("crucible.test.gc.candidates.v1", 3)),
            3,
            30,
        ),
        physical,
    )
    .expect("valid GC plan")
}

pub(super) struct ApplyFixture {
    pub(super) blobs: Arc<MemoryBlobBackend>,
    pub(super) refs: Arc<MemoryRefBackend>,
    pub(super) repository: CampaignRepository,
    pub(super) ledger: MemoryAssignmentLedger,
    pub(super) prepared: CampaignGcPreparedPlan,
    pub(super) graph: CampaignHash,
}

pub(super) fn apply_fixture(orphan_count: u8) -> ApplyFixture {
    let blobs = Arc::new(MemoryBlobBackend::new("apply-primary", 1024 * 1024));
    let refs = Arc::new(MemoryRefBackend::new());
    let repository = CampaignRepository::new(blobs.clone(), refs.clone());
    for index in 0..orphan_count {
        let bytes = [index; 8];
        let id = ContentId::for_bytes(ObjectKind::Trace, 1, &bytes);
        blobs
            .put_if_absent(id, &BlobHandle::from_bytes(bytes))
            .expect("store apply orphan");
    }
    let mut ledger = MemoryAssignmentLedger::default();
    let graph = hash("crucible.test.gc.apply-store-graph.v1", 0x61);
    let physical = CampaignGcRawPhysicalStore::new("apply-primary", blobs.as_ref())
        .expect("apply fixture physical store");
    let prepared = plan_single_host_campaign_gc(
        &repository,
        refs.as_ref(),
        &mut ledger,
        None,
        None,
        graph,
        &[physical],
    )
    .expect("prepare apply fixture");
    ApplyFixture {
        blobs,
        refs,
        repository,
        ledger,
        prepared,
        graph,
    }
}

pub(super) fn journal_plan_fixture(graph_byte: u8) -> CampaignGcPreparedPlan {
    let blobs = Arc::new(MemoryBlobBackend::new("journal-primary", 1024 * 1024));
    let refs = Arc::new(MemoryRefBackend::new());
    let repository = CampaignRepository::new(blobs.clone(), refs.clone());
    let orphan_bytes = b"journal orphan";
    let orphan = ContentId::for_bytes(ObjectKind::Trace, 1, orphan_bytes);
    blobs
        .put_if_absent(orphan, &BlobHandle::from_bytes(orphan_bytes))
        .expect("store journal orphan");
    let mut ledger = MemoryAssignmentLedger::default();
    let physical = CampaignGcRawPhysicalStore::new("journal-primary", blobs.as_ref())
        .expect("journal physical store");
    plan_single_host_campaign_gc(
        &repository,
        refs.as_ref(),
        &mut ledger,
        None,
        None,
        hash("crucible.test.gc.journal-store-graph.v1", graph_byte),
        &[physical],
    )
    .expect("prepare journal plan")
}

pub(super) fn content_id_manifest_order(left: &ContentId, right: &ContentId) -> std::cmp::Ordering {
    left.kind()
        .as_str()
        .cmp(right.kind().as_str())
        .then_with(|| left.schema_version().cmp(&right.schema_version()))
        .then_with(|| left.digest().cmp(&right.digest()))
}
