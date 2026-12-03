//! Unit tests for planner component messages and service validation.

// crucible-lint: allow panic-shortcut -- test fixtures use panic shortcuts for exact failure localization.
#![allow(clippy::expect_used)]

use std::convert::Infallible;

use crucible_store::content_store::{ContentId, ObjectKind};

use super::*;
use crate::{
    CampaignHash, CampaignMode, CampaignSeed, CandidateGeneratorAlgorithm, CandidateGeneratorSpec,
    ChoicePolicy, ExplorerPolicy, FairnessPolicy, GuidanceEvidence, PlanningBudget,
    PlanningScanPage, ProgressiveWideningPolicy, PuctPolicy, RetentionPolicy, ScenarioDefId,
};

#[test]
fn retained_request_profile_has_distinct_wire_and_child_bounds() {
    assert_eq!(MAX_RETAINED_PLANNER_REQUEST_BUNDLE_OBJECTS, 65_529);
    assert!(ensure_retained_planner_request_shape(65_529, 32 * 1024 * 1024).is_ok());
    assert!(matches!(
        ensure_retained_planner_request_shape(65_530, 1),
        Err(CampaignCodecError::LimitExceeded {
            limit: "retained-planner-request-bundle-object-count"
        })
    ));
    assert!(matches!(
        ensure_retained_planner_request_shape(0, 32 * 1024 * 1024 + 1),
        Err(CampaignCodecError::LimitExceeded {
            limit: "retained-planner-request-encoded-bytes"
        })
    ));
}

#[derive(Clone, Copy)]
struct FixedExecutionSupervisor(u64);

impl<E: PurePlannerEngine> PlannerExecutionSupervisor<E> for FixedExecutionSupervisor {
    type Error = Infallible;

    fn execute(
        &mut self,
        engine: &mut E,
        request: &PlannerRequest,
    ) -> Result<SupervisedPlannerExecution<E::Error>, Self::Error> {
        Ok(SupervisedPlannerExecution::new(
            engine.plan(request),
            self.0,
        ))
    }
}

#[test]
fn planner_request_is_strict_bounded_and_has_a_golden_vector() {
    let request = request(0x21);
    let bytes = request.canonical_bytes();
    assert_eq!(
        PlannerRequest::from_canonical_bytes(&bytes).expect("planner request"),
        request
    );
    assert_eq!(
        encode_hex(blake3::hash(&bytes).as_bytes()),
        "5d2a17f1d07b74f440d7568936504419c1f900ea7023ad50e89482a2fa8eeb72"
    );
    let retained = ObjectEnvelope::for_record(
        crate::CampaignRecordKind::RetainedPlannerRequest,
        crate::object::content_children(
            request
                .content_children()
                .expect("retained request children"),
        )
        .expect("canonical retained request children"),
        bytes.clone(),
    )
    .expect("retained request envelope");
    assert_eq!(
        request.id().expect("retained request id").content_id(),
        retained.content_id()
    );
    assert_eq!(
        ObjectEnvelope::from_canonical_bytes(&retained.canonical_bytes())
            .expect("retained request decode"),
        retained
    );

    let output = no_work_output(&request);
    let submission = PlannerSubmission::new(
        request.expected_snapshot(),
        output.proposal().clone(),
        measured_planning_usage(&request, output.proposal(), 1).expect("measured usage"),
    )
    .expect("submission");
    let response = PlannerResponse::new(&request, submission).expect("response");
    let response_bytes = response.canonical_bytes();
    assert_eq!(
        PlannerResponse::from_canonical_bytes(&response_bytes).expect("planner response"),
        response
    );
    assert!(response.validate_for(&request).is_ok());

    let mut wrong_version = bytes.clone();
    wrong_version[..4].copy_from_slice(&4_u32.to_be_bytes());
    assert_eq!(
        PlannerRequest::from_canonical_bytes(&wrong_version),
        Err(CampaignCodecError::InvalidValue {
            reason: "unsupported planner request schema version"
        })
    );
    let mut trailing = bytes;
    trailing.push(0);
    assert_eq!(
        PlannerRequest::from_canonical_bytes(&trailing),
        Err(CampaignCodecError::TrailingBytes)
    );
}

#[test]
fn checked_direct_planner_rejects_cross_request_replay() {
    #[derive(Clone)]
    struct FixedEngine {
        output: PlannerEngineOutput,
    }

    impl PurePlannerEngine for FixedEngine {
        type Error = Infallible;

        fn plan(&mut self, _request: &PlannerRequest) -> Result<PlannerEngineOutput, Self::Error> {
            Ok(self.output.clone())
        }
    }

    let first = request(0x31);
    let second = request(0x32);
    let service = AuthorizedPlannerService::new(
        FixedEngine {
            output: no_work_output(&first),
        },
        FixedExecutionSupervisor(1),
    );
    let mut client = PlannerClient::new(service);
    let response = client.plan(&first).expect("checked planner response");
    assert_eq!(
        response.submission().proposal(),
        no_work_output(&first).proposal()
    );

    assert!(matches!(
        client.plan(&second),
        Err(PlannerClientError::Service(
            AuthorizedPlannerServiceError::InvalidOutput(CampaignCodecError::InvalidValue {
                reason: "planner response invocation or next-state engine mismatch"
            })
        ))
    ));
}

#[test]
fn supervised_meter_not_engine_claim_owns_fuel_authority() {
    #[derive(Clone)]
    struct FixedEngine(PlannerEngineOutput);

    impl PurePlannerEngine for FixedEngine {
        type Error = Infallible;

        fn plan(&mut self, _request: &PlannerRequest) -> Result<PlannerEngineOutput, Self::Error> {
            Ok(self.0.clone())
        }
    }

    let request = request(0x33);
    let service = AuthorizedPlannerService::new(
        FixedEngine(no_work_output(&request)),
        FixedExecutionSupervisor(request.invocation().budget().fuel() + 1),
    );
    let mut client = PlannerClient::new(service);
    assert!(matches!(
        client.plan(&request),
        Err(PlannerClientError::Service(
            AuthorizedPlannerServiceError::InvalidOutput(CampaignCodecError::InvalidValue {
                reason: "planner measured usage disagrees with request or output"
            })
        ))
    ));
}

#[test]
fn planning_bundle_rejects_objects_unrelated_to_the_request_basis() {
    let request = request(0x51);
    let unrelated =
        PlannerEngine::new("unrelated", 1, 1, BTreeSet::new()).expect("unrelated engine");
    let envelope = ObjectEnvelope::for_record(
        crate::CampaignRecordKind::PlannerEngine,
        BTreeSet::new(),
        codec::encode(&unrelated),
    )
    .expect("unrelated envelope");
    let bundle = CampaignPlanningBundle::new(vec![envelope]).expect("structural bundle");
    assert_eq!(
        PlannerRequest::new(
            request.expected_snapshot(),
            request.invocation().clone(),
            request.engine().clone(),
            request.policy_artifact().clone(),
            request.policy().clone(),
            request.planner_state().clone(),
            *request.input_view(),
            bundle,
        ),
        Err(CampaignCodecError::InvalidValue {
            reason: "planner input bundle contains an unrelated object"
        })
    );
}

#[test]
fn planning_bundle_stops_retaining_at_the_aggregate_byte_bound() {
    let first = ObjectEnvelope::for_record(
        crate::CampaignRecordKind::PlannerEngine,
        BTreeSet::new(),
        vec![0x11],
    )
    .expect("first envelope");
    let second = ObjectEnvelope::for_record(
        crate::CampaignRecordKind::PlannerEngine,
        BTreeSet::new(),
        vec![0x22],
    )
    .expect("second envelope");
    let first_bytes = first.canonical_bytes().len();
    let byte_limit = first_bytes + second.canonical_bytes().len() - 1;
    let mut objects = BTreeMap::new();
    let mut retained_bytes = 0;

    insert_planning_bundle_object(&mut objects, &mut retained_bytes, first, byte_limit)
        .expect("first object");
    assert_eq!(
        insert_planning_bundle_object(&mut objects, &mut retained_bytes, second, byte_limit,),
        Err(CampaignCodecError::LimitExceeded {
            limit: "planner-input-bundle-encoded-bytes"
        })
    );
    assert_eq!(objects.len(), 1);
    assert_eq!(retained_bytes, first_bytes);
}

#[test]
fn planner_response_digest_binds_same_invocation_bundle_bytes() {
    let first = request(0x52);
    let generator = generator();
    let envelope = ObjectEnvelope::for_record(
        crate::CampaignRecordKind::CandidateGeneratorSpec,
        crate::object::content_children(generator.content_children()).expect("generator children"),
        generator.canonical_bytes(),
    )
    .expect("generator envelope");
    let second = PlannerRequest::new(
        first.expected_snapshot(),
        first.invocation().clone(),
        first.engine().clone(),
        first.policy_artifact().clone(),
        first.policy().clone(),
        first.planner_state().clone(),
        *first.input_view(),
        CampaignPlanningBundle::new(vec![envelope]).expect("generator bundle"),
    )
    .expect("same invocation with explicit dependency");
    assert_eq!(first.invocation_id(), second.invocation_id());
    assert_ne!(first.canonical_bytes(), second.canonical_bytes());

    let output = no_work_output(&first);
    let submission = PlannerSubmission::new(
        first.expected_snapshot(),
        output.proposal().clone(),
        measured_planning_usage(&first, output.proposal(), 1).expect("measured usage"),
    )
    .expect("submission");
    let cached = PlannerResponse::new(&first, submission).expect("first response");
    assert_eq!(
        cached.validate_for(&second),
        Err(CampaignCodecError::InvalidValue {
            reason: "planner response request digest mismatch"
        })
    );
}

fn request(byte: u8) -> PlannerRequest {
    let engine = PlannerEngine::new("closed-rust", 1, 1, BTreeSet::new()).expect("engine");
    let engine_id = engine.id().expect("engine id");
    let policy_artifact = PolicyArtifact::new(
        engine_id,
        1,
        content(ObjectKind::Trace, byte.wrapping_add(1)),
        BTreeSet::new(),
        BTreeMap::new(),
    )
    .expect("policy artifact");
    let policy = policy(byte);
    let state =
        PlannerState::new(engine_id, "closed-state", 1, vec![byte; 8]).expect("planner state");
    let view = CampaignPlanningView::new(
        content(ObjectKind::MerkleNode, byte.wrapping_add(2)),
        content(ObjectKind::MerkleNode, byte.wrapping_add(3)),
        content(ObjectKind::MerkleNode, byte.wrapping_add(4)),
        content(ObjectKind::MerkleNode, byte.wrapping_add(5)),
        content(ObjectKind::MerkleNode, byte.wrapping_add(6)),
        content(ObjectKind::MerkleNode, byte.wrapping_add(7)),
        content(ObjectKind::MerkleNode, byte.wrapping_add(8)),
    )
    .expect("planning view");
    let page = PlanningScanPage::new(None, 1, Vec::new(), true, 0).expect("empty EOF page");
    let invocation = PlannerInvocation::new(
        engine_id,
        policy_artifact.id().expect("artifact id"),
        policy.id().expect("policy id"),
        state.id().expect("state id"),
        view.id().expect("view id"),
        page,
        PlanningBudget::new(4, 4, 4, 4096, 1024).expect("budget"),
    )
    .expect("invocation");
    PlannerRequest::new(
        CampaignSnapshotId::from_content_id(content(
            ObjectKind::CampaignSnapshot,
            byte.wrapping_add(9),
        ))
        .expect("snapshot id"),
        invocation,
        engine,
        policy_artifact,
        policy,
        state,
        view,
        CampaignPlanningBundle::new(Vec::new()).expect("empty bundle"),
    )
    .expect("planner request")
}

fn no_work_output(request: &PlannerRequest) -> PlannerEngineOutput {
    let usage = PlanningUsage {
        branch_requests: 0,
        proposals: 0,
        input_objects: 0,
        input_bytes: 0,
        fuel: 1,
    };
    PlannerEngineOutput::new(
        PlannerStepProposal::new(
            request.invocation_id().expect("invocation id"),
            PlannerState::new(
                request.invocation().engine(),
                "closed-state",
                1,
                vec![0x77; 8],
            )
            .expect("next state"),
            usage,
            GuidanceEvidence::new(BTreeMap::new()).expect("evidence"),
            PlannerProposalDisposition::NoWork,
        )
        .expect("proposal"),
    )
}

fn policy(byte: u8) -> CampaignPolicy {
    let generator = generator();
    CampaignPolicy::new(
        CampaignPolicy::identity(
            ScenarioDefId::from_hash(CampaignHash::derive(
                "crucible.test.planner-scenario.v1",
                &[byte],
            )),
            CampaignSeed::from_bytes([byte; 32]),
            CampaignMode::Strict,
            ExplorerPolicy::TreeSearch {
                puct: PuctPolicy::new(1_000_000, 0, 0),
                widening: Some(
                    ProgressiveWideningPolicy::new(
                        crate::ExactRational::new(1, 1).expect("k"),
                        crate::ExactRational::new(1, 2).expect("alpha"),
                        1,
                        4,
                        1,
                    )
                    .expect("widening"),
                ),
            },
        ),
        CampaignPolicy::rules(
            BTreeMap::from([(
                String::from("test.choice"),
                ChoicePolicy::new("test.choice", generator.id().expect("generator id"), true)
                    .expect("choice policy"),
            )]),
            BTreeMap::new(),
            BTreeMap::new(),
            BTreeSet::new(),
            FairnessPolicy::new(1, 1).expect("fairness"),
            RetentionPolicy::new(false, 1, false, false),
            false,
        ),
    )
    .expect("policy")
}

fn generator() -> CandidateGeneratorSpec {
    CandidateGeneratorSpec::new(
        crate::STATIC_ALL_GENERATOR_IMPLEMENTATION_VERSION,
        CandidateGeneratorAlgorithm::All,
    )
    .expect("generator")
}

fn content(kind: ObjectKind, byte: u8) -> ContentId {
    let schema_version = if kind == ObjectKind::CampaignSnapshot {
        3
    } else {
        1
    };
    ContentId::for_bytes(kind, schema_version, &[byte; 32])
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        encoded.push(HEX[(byte >> 4) as usize] as char);
        encoded.push(HEX[(byte & 0x0f) as usize] as char);
    }
    encoded
}
