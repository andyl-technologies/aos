//! Unit tests for crash-safe prepared-result journal persistence and recovery.

// crucible-lint: allow panic-shortcut -- journal tests use panic shortcuts for precise fixture failures.
#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::{MetadataExt, symlink};

use crucible_campaign::{
    AttemptExecutionScope, AttemptId, BranchPathId, CampaignFactId, CampaignHash,
    CampaignLineageId, ConfigurationArtifact, ConfigurationId, CoverageProjection, ExecutionId,
    MeasurementSet, Observation, ObservationCandidate, PropertyVerdictSet, ScenarioArtifactId,
    ScenarioDefId, StopOutcome,
};
use crucible_engine::VirtualTime;
use crucible_engine::model::{MeasurementDefinitions, MeasurementTerminalState};
use crucible_store::content_store::{ContentId, ObjectKind};
use tempfile::TempDir;

use crate::{
    MAX_CRUCIBLE_MEASUREMENT_REPLAY_EVIDENCE_BYTES, evaluate_crucible_measurement_publication,
};

use super::*;

const TEST_PAYLOAD_LIMIT: usize = 1024 * 1024;

#[test]
fn journal_create_reopen_authenticate_and_remove_are_exact() {
    let namespace = TempDir::new().expect("journal namespace");
    let runtime = PreparedResultJournalNamespace::open(namespace.path()).expect("runtime");
    let key = semantic_key(b"main");
    let execution = ExecutionId::from_bytes([0x51; 16]).expect("execution");
    let result = observation_result(0x61, key.attempt());

    let (journal, disposition) = DirectoryPreparedResultJournal::create(
        &runtime,
        key,
        execution,
        TEST_PAYLOAD_LIMIT,
        result.clone(),
    )
    .expect("create journal");
    assert_eq!(disposition, PreparedResultJournalCreateDisposition::Created);
    assert_eq!(journal.result(), &result);
    assert!(journal.root().is_dir());
    let namespace_lock = namespace_lock_path(namespace.path(), key);
    let lock_inode = fs::metadata(&namespace_lock)
        .expect("namespace lock metadata")
        .ino();
    assert!(matches!(
        DirectoryPreparedResultJournal::open(&runtime, key, execution, TEST_PAYLOAD_LIMIT,),
        Err(PreparedResultJournalError::Io {
            operation: "lock-file",
            ..
        })
    ));
    let root = journal.root().to_path_buf();
    let retained_owner_description = journal
        .namespace_lock
        .file()
        .try_clone()
        .expect("duplicate successful owner lock descriptor");
    drop(journal);

    let failed_open_lock =
        acquire_namespace_lock(&runtime, key).expect("acquire lock for failed authenticated open");
    let retained_failed_open_description = failed_open_lock
        .file()
        .try_clone()
        .expect("duplicate failed-open lock descriptor");
    assert!(matches!(
        DirectoryPreparedResultJournal::open_locked(
            runtime.clone(),
            root.clone(),
            key,
            Some(ExecutionId::from_bytes([0x52; 16]).expect("other execution")),
            TEST_PAYLOAD_LIMIT,
            failed_open_lock,
            false,
        ),
        Err(PreparedResultJournalError::InvalidState)
    ));
    let reopened_after_failure =
        DirectoryPreparedResultJournal::open(&runtime, key, execution, TEST_PAYLOAD_LIMIT)
            .expect("failed authenticated open releases retained lock description");
    drop(reopened_after_failure);
    drop(retained_failed_open_description);
    assert!(matches!(
        DirectoryPreparedResultJournal::open(&runtime, key, execution, TEST_PAYLOAD_LIMIT / 2,),
        Err(PreparedResultJournalError::InvalidState)
    ));

    let (journal, disposition) = DirectoryPreparedResultJournal::create(
        &runtime,
        key,
        execution,
        TEST_PAYLOAD_LIMIT,
        result.clone(),
    )
    .expect("reopen exact journal");
    assert_eq!(
        disposition,
        PreparedResultJournalCreateDisposition::Existing
    );
    drop(journal);
    assert!(matches!(
        DirectoryPreparedResultJournal::create(
            &runtime,
            key,
            execution,
            TEST_PAYLOAD_LIMIT,
            observation_result(0x62, key.attempt()),
        ),
        Err(PreparedResultJournalError::ResultMismatch)
    ));

    let journal =
        DirectoryPreparedResultJournal::open(&runtime, key, execution, TEST_PAYLOAD_LIMIT)
            .expect("open complete journal");
    journal.remove().expect("remove journal");
    journal.remove().expect("repeat durable removal");
    assert!(!root.exists());
    assert_eq!(
        fs::metadata(&namespace_lock)
            .expect("persistent namespace lock metadata")
            .ino(),
        lock_inode
    );
    drop(journal);
    let (recreated, disposition) = DirectoryPreparedResultJournal::create(
        &runtime,
        key,
        execution,
        TEST_PAYLOAD_LIMIT,
        result,
    )
    .expect("recreate journal after removal");
    assert_eq!(disposition, PreparedResultJournalCreateDisposition::Created);
    assert_eq!(
        fs::metadata(&namespace_lock)
            .expect("reused namespace lock metadata")
            .ino(),
        lock_inode
    );
    recreated.remove().expect("remove recreated journal");
    drop(retained_owner_description);
}

#[test]
fn journal_v2_owns_raw_measurement_leaf() {
    let namespace = TempDir::new().expect("journal namespace");
    let runtime = PreparedResultJournalNamespace::open(namespace.path()).expect("runtime");
    let key = semantic_key(b"measurement-evidence");
    let execution = ExecutionId::from_bytes([0x63; 16]).expect("execution");
    let result = measurement_result(0x64, key.attempt());
    let payload = result
        .canonical_bytes_with_limit(TEST_PAYLOAD_LIMIT)
        .expect("v2 prepared result");

    let (journal, disposition) = DirectoryPreparedResultJournal::create(
        &runtime,
        key,
        execution,
        TEST_PAYLOAD_LIMIT,
        result.clone(),
    )
    .expect("create v2 journal");
    assert_eq!(disposition, PreparedResultJournalCreateDisposition::Created);
    assert_eq!(journal.result(), &result);
    assert_eq!(journal.result().measurement_replay_evidence().len(), 1);
    assert_eq!(
        fs::read(journal.root().join(JOURNAL_RESULT_FILE)).expect("v2 payload"),
        payload
    );
    assert_eq!(
        blake3::hash(&payload).to_hex().as_str(),
        "cd69f331dd3299f67b9b4c293edd9c8dd1c3b9d3f4dc173afabcc741d3c19daa"
    );
    let state = fs::read(journal.root().join(JOURNAL_STATE_FILE)).expect("v2 state");
    assert_eq!(
        blake3::hash(&state).to_hex().as_str(),
        "ad3c60c271c1441a76a22096a1cb1ad21754571b9a45b58c630023906394f2ba"
    );
    journal.remove().expect("remove v2 journal");
}

#[test]
fn journal_rejects_corrupt_incomplete_and_nonsemantic_state() {
    let namespace = TempDir::new().expect("journal namespace");
    let runtime = PreparedResultJournalNamespace::open(namespace.path()).expect("runtime");
    let key = semantic_key(b"corrupt");
    let execution = ExecutionId::from_bytes([0x71; 16]).expect("execution");
    let (journal, _) = DirectoryPreparedResultJournal::create(
        &runtime,
        key,
        execution,
        TEST_PAYLOAD_LIMIT,
        observation_result(0x72, key.attempt()),
    )
    .expect("create journal");
    let root = journal.root().to_path_buf();
    drop(journal);

    let state_path = root.join(JOURNAL_STATE_FILE);
    let mut state = fs::read(&state_path).expect("read state");
    state[0] ^= 0xff;
    fs::write(&state_path, state).expect("corrupt state");
    assert!(matches!(
        DirectoryPreparedResultJournal::open(&runtime, key, execution, TEST_PAYLOAD_LIMIT,),
        Err(PreparedResultJournalError::InvalidState)
    ));

    let incomplete_namespace = TempDir::new().expect("incomplete namespace");
    fs::create_dir(journal_path(incomplete_namespace.path(), key))
        .expect("incomplete journal directory");
    assert!(matches!(
        PreparedResultJournalNamespace::open(incomplete_namespace.path()),
        Err(PreparedResultJournalError::Incomplete)
    ));

    let request = CampaignFactId::parse(&typed_content_text(
        "crucible.campaign.fact",
        ObjectKind::CampaignFact,
        15,
        b"savepoint-capture-request",
    ))
    .expect("capture request ID");
    let nonsemantic = AttemptExecutionKey::new_scoped(
        key.lineage(),
        key.attempt(),
        AttemptExecutionScope::SavepointCapture { request },
    );
    assert!(matches!(
        DirectoryPreparedResultJournal::create(
            &runtime,
            nonsemantic,
            execution,
            TEST_PAYLOAD_LIMIT,
            observation_result(0x73, key.attempt()),
        ),
        Err(PreparedResultJournalError::NonSemanticKey)
    ));
}

#[test]
fn journal_rejects_attempt_mismatch_before_creating_lock_or_staging() {
    let namespace = TempDir::new().expect("journal namespace");
    let runtime = PreparedResultJournalNamespace::open(namespace.path()).expect("runtime");
    let key = semantic_key(b"attempt-binding");
    let other = semantic_key(b"other-attempt").attempt();
    let execution = ExecutionId::from_bytes([0x81; 16]).expect("execution");

    assert!(matches!(
        DirectoryPreparedResultJournal::create(
            &runtime,
            key,
            execution,
            TEST_PAYLOAD_LIMIT,
            observation_result(0x82, other),
        ),
        Err(PreparedResultJournalError::AttemptMismatch)
    ));
    assert_eq!(
        fs::read_dir(namespace.path())
            .expect("read namespace")
            .count(),
        1
    );
}

#[test]
fn ledger_gated_cleanup_recovers_fixed_partial_staging_and_visible_removal() {
    let namespace = TempDir::new().expect("journal namespace");
    let key = semantic_key(b"orphan-recovery");
    let execution = ExecutionId::from_bytes([0x91; 16]).expect("execution");
    let result = observation_result(0x92, key.attempt());

    let staged = staged_path(namespace.path(), key);
    fs::create_dir(&staged).expect("partial staging directory");
    fs::write(staged.join(JOURNAL_RESULT_FILE), b"partial").expect("partial result");
    fs::write(staged.join(".state-v2.123.0"), b"partial").expect("partial atomic state temporary");
    let runtime = PreparedResultJournalNamespace::open(namespace.path()).expect("runtime");
    assert!(matches!(
        DirectoryPreparedResultJournal::create(
            &runtime,
            key,
            execution,
            TEST_PAYLOAD_LIMIT,
            result.clone(),
        ),
        Err(PreparedResultJournalError::RecoveryRequired)
    ));
    let cleaned = DirectoryPreparedResultJournal::cleanup_orphans_after_ledger_check(&runtime, key)
        .expect("clean partial staging");
    assert_eq!(
        cleaned,
        PreparedResultJournalCleanupDisposition {
            visible_removed: false,
            staged_removed: true,
        }
    );

    let (journal, _) = DirectoryPreparedResultJournal::create(
        &runtime,
        key,
        execution,
        TEST_PAYLOAD_LIMIT,
        result,
    )
    .expect("create after staged cleanup");
    let root = journal.root().to_path_buf();
    drop(journal);
    fs::remove_file(root.join(JOURNAL_RESULT_FILE)).expect("simulate partial visible cleanup");

    let cleaned = DirectoryPreparedResultJournal::cleanup_orphans_after_ledger_check(&runtime, key)
        .expect("finish partial visible removal");
    assert_eq!(
        cleaned,
        PreparedResultJournalCleanupDisposition {
            visible_removed: true,
            staged_removed: false,
        }
    );
    assert_eq!(
        DirectoryPreparedResultJournal::cleanup_orphans_after_ledger_check(&runtime, key,)
            .expect("idempotent orphan cleanup"),
        PreparedResultJournalCleanupDisposition::default()
    );
}

#[test]
fn hidden_journal_becomes_visible_only_after_commit() {
    let namespace = TempDir::new().expect("journal namespace");
    let runtime = PreparedResultJournalNamespace::open(namespace.path()).expect("runtime");
    let key = semantic_key(b"hidden-publication-root");
    let execution = ExecutionId::from_bytes([0x94; 16]).expect("execution");
    let visible = journal_path(&runtime.root(), key);
    let staged = staged_path(&runtime.root(), key);

    let (mut journal, disposition) = DirectoryPreparedResultJournal::prepare_staged(
        &runtime,
        key,
        execution,
        TEST_PAYLOAD_LIMIT,
        observation_result(0x95, key.attempt()),
    )
    .expect("prepare hidden journal");
    assert_eq!(disposition, PreparedResultJournalCreateDisposition::Created);
    assert!(staged.is_dir());
    assert!(!visible.exists());

    journal.commit_staged().expect("commit visible journal");
    assert!(!staged.exists());
    assert!(visible.is_dir());
    journal.commit_staged().expect("repeat journal commit");
}

#[test]
fn namespace_owner_and_replacement_fence_runtime_mutation() {
    let parent = TempDir::new().expect("journal parent");
    let path = parent.path().join("journals");
    fs::create_dir(&path).expect("journal namespace");
    let runtime = PreparedResultJournalNamespace::open(&path).expect("runtime");
    assert!(PreparedResultJournalNamespace::open(&path).is_err());

    let detached = parent.path().join("detached");
    fs::rename(&path, &detached).expect("detach namespace");
    fs::create_dir(&path).expect("replacement namespace");
    let key = semantic_key(b"replaced-namespace");
    assert!(
        DirectoryPreparedResultJournal::prepare_staged(
            &runtime,
            key,
            ExecutionId::from_bytes([0x96; 16]).expect("execution"),
            TEST_PAYLOAD_LIMIT,
            observation_result(0x97, key.attempt()),
        )
        .is_err()
    );
}

#[test]
fn key_lock_replacement_fences_hidden_commit() {
    let namespace = TempDir::new().expect("journal namespace");
    let runtime = PreparedResultJournalNamespace::open(namespace.path()).expect("runtime");
    let key = semantic_key(b"replaced-key-lock");
    let execution = ExecutionId::from_bytes([0x98; 16]).expect("execution");
    let (mut journal, _) = DirectoryPreparedResultJournal::prepare_staged(
        &runtime,
        key,
        execution,
        TEST_PAYLOAD_LIMIT,
        observation_result(0x99, key.attempt()),
    )
    .expect("prepare hidden journal");
    let lock = namespace_lock_path(namespace.path(), key);
    fs::rename(&lock, namespace.path().join("detached-key-lock")).expect("detach key lock");
    fs::write(&lock, []).expect("replacement key lock");

    assert!(journal.commit_staged().is_err());
    assert!(staged_path(&runtime.root(), key).is_dir());
    assert!(!journal_path(&runtime.root(), key).exists());
}

#[test]
fn journal_rejects_a_replaced_result_child_without_external_access() {
    let namespace = TempDir::new().expect("journal namespace");
    let outside = TempDir::new().expect("outside directory");
    let runtime = PreparedResultJournalNamespace::open(namespace.path()).expect("runtime");
    let key = semantic_key(b"replaced-result-child");
    let execution = ExecutionId::from_bytes([0x9a; 16]).expect("execution");
    let (journal, _) = DirectoryPreparedResultJournal::create(
        &runtime,
        key,
        execution,
        TEST_PAYLOAD_LIMIT,
        observation_result(0x9b, key.attempt()),
    )
    .expect("create journal");
    let result_path = journal.root().join(JOURNAL_RESULT_FILE);
    let exact_bytes = fs::read(&result_path).expect("exact result bytes");
    let outside_result = outside.path().join("outside-result");
    fs::write(&outside_result, &exact_bytes).expect("outside result");
    fs::remove_file(&result_path).expect("remove journal result");
    symlink(&outside_result, &result_path).expect("replace result with symlink");
    drop(journal);

    let open_error =
        DirectoryPreparedResultJournal::open(&runtime, key, execution, TEST_PAYLOAD_LIMIT)
            .expect_err("reject result symlink");
    let cleanup_error =
        DirectoryPreparedResultJournal::cleanup_orphans_after_ledger_check(&runtime, key)
            .expect_err("reject result symlink before cleanup");
    for error in [open_error, cleanup_error] {
        let PreparedResultJournalError::Io { source, .. } = error else {
            panic!("result symlink must fail during descriptor-relative resolution");
        };
        assert_eq!(
            source.raw_os_error(),
            Some(rustix::io::Errno::LOOP.raw_os_error())
        );
    }
    assert_eq!(
        fs::read(&outside_result).expect("outside result remains"),
        exact_bytes
    );
}

#[test]
fn runtime_namespace_rejects_unknown_entries() {
    for name in [
        "unexpected-visible-entry",
        ".unexpected-hidden-entry",
        ".collision-0000000000000000000000000000000000000000000000000000000000000000",
        "UnexpectedEntry",
    ] {
        let namespace = TempDir::new().expect("journal namespace");
        fs::write(namespace.path().join(name), []).expect("unknown entry");

        assert!(PreparedResultJournalNamespace::open(namespace.path()).is_err());
    }
}

fn semantic_key(marker: &[u8]) -> AttemptExecutionKey {
    let lineage = CampaignLineageId::parse(&typed_content_text(
        "crucible.campaign.lineage",
        ObjectKind::CampaignFact,
        1,
        marker,
    ))
    .expect("lineage ID");
    let attempt = AttemptId::parse(&typed_content_text(
        "crucible.campaign.attempt",
        ObjectKind::CampaignFact,
        9,
        marker,
    ))
    .expect("attempt ID");
    AttemptExecutionKey::new(lineage, attempt)
}

fn observation_result(marker: u8, attempt: AttemptId) -> PreparedSemanticAttemptResult {
    measurement_result(marker, attempt)
}

fn measurement_result(marker: u8, attempt: AttemptId) -> PreparedSemanticAttemptResult {
    let scenario = ScenarioDefId::from_hash(CampaignHash::derive("test", &[marker, 0]));
    let configuration = ConfigurationId::from_hash(CampaignHash::derive("test", &[marker, 2]));
    let publication = evaluate_crucible_measurement_publication(
        scenario,
        configuration,
        &MeasurementDefinitions::empty(),
        Vec::new(),
        MeasurementTerminalState {
            scenario_ready_at: None,
            at: VirtualTime { ticks: 0 },
            node_icounts: BTreeMap::new(),
            scheduler_quiescent: true,
        },
        MAX_CRUCIBLE_MEASUREMENT_REPLAY_EVIDENCE_BYTES,
    )
    .expect("measurement publication");
    let (evidence, _, measurements) = publication.into_parts();
    let candidate = observation_candidate(marker, attempt, measurements);

    assert!(matches!(
        PreparedSemanticAttemptResult::new(candidate.clone(), Vec::new(), None),
        Err(PreparedSemanticResultCodecError::Inconsistent {
            component: "missing measurement replay evidence"
        })
    ));
    assert!(matches!(
        PreparedSemanticAttemptResult::new(
            candidate.clone(),
            vec![evidence.clone(), evidence.clone()],
            None,
        ),
        Err(PreparedSemanticResultCodecError::Inconsistent {
            component: "duplicate measurement replay evidence"
        })
    ));

    let result = PreparedSemanticAttemptResult::new(candidate, vec![evidence], None)
        .expect("prepared measurement result");
    let encoded = result
        .canonical_bytes()
        .expect("encoded measurement result");
    assert_eq!(
        PreparedSemanticAttemptResult::from_canonical_bytes(&encoded)
            .expect("decoded measurement result"),
        result
    );
    result
}

fn observation_candidate(
    marker: u8,
    attempt: AttemptId,
    measurements: MeasurementSet,
) -> ObservationCandidate {
    let scenario = ScenarioDefId::from_hash(CampaignHash::derive("test", &[marker, 0]));
    let scenario_artifact = ScenarioArtifactId::parse(&typed_content_text(
        "crucible.campaign.scenario-artifact",
        ObjectKind::Scenario,
        1,
        &[marker, 1],
    ))
    .expect("scenario artifact ID");
    let configuration = ConfigurationId::from_hash(CampaignHash::derive("test", &[marker, 2]));
    let child =
        ConfigurationArtifact::new(scenario, scenario_artifact, configuration, 1, vec![marker])
            .expect("configuration artifact");
    let properties = PropertyVerdictSet::new(BTreeMap::new()).expect("properties");
    let coverage = CoverageProjection::new(BTreeSet::new(), BTreeSet::new()).expect("coverage");
    let path = BranchPathId::parse(&typed_content_text(
        "crucible.campaign.branch-path",
        ObjectKind::CampaignFact,
        2,
        &[marker, 4],
    ))
    .expect("branch path ID");
    let observation = Observation::new(
        attempt,
        Observation::outcome(
            configuration,
            child.id().expect("configuration artifact ID"),
            path,
            StopOutcome::TerminalSuccess,
            measurements.id().expect("measurement ID"),
            properties.id().expect("property ID"),
            coverage.id().expect("coverage ID"),
        ),
        BTreeSet::new(),
    )
    .expect("observation");
    ObservationCandidate::new(
        child,
        measurements,
        properties,
        coverage,
        Vec::new(),
        observation,
    )
    .expect("observation candidate")
}

fn typed_content_text(tag: &str, kind: ObjectKind, schema_version: u32, marker: &[u8]) -> String {
    let content = ContentId::for_bytes(kind, schema_version, marker);
    format!("{tag}@{}", content.encode())
}
