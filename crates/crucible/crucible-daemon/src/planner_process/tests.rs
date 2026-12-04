//! Canonical planner process protocol and configuration regressions.

// crucible-lint: allow panic-shortcut -- fixtures use panic shortcuts for failure localization.
#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::io::Cursor;

use crucible_campaign::{
    CampaignHash, CampaignMode, CampaignPlanningBundle, CampaignPlanningView, CampaignPolicy,
    CampaignSeed, CampaignSnapshotId, CanonicalPuctPlanner, ExplorerPolicy, FairnessPolicy,
    PlannerInvocation, PlannerProposalDisposition, PlanningBudget, PlanningScanPage,
    PolicyArtifact, ProgressiveWideningPolicy, PuctPolicy, RetentionPolicy, ScenarioDefId,
};
use crucible_store::content_store::{ContentId, ObjectKind};

use super::*;

#[test]
fn process_frame_header_is_exact_and_round_trips() {
    let mut frame = Vec::new();
    write_frame(&mut frame, REQUEST_KIND, b"request").expect("write frame");
    assert_eq!(
        &frame[..FRAME_HEADER_BYTES],
        &[
            b'C', b'R', b'U', b'C', b'P', b'P', b'0', b'1', 1, 0, 0, 0, 0, 0, 0, 7,
        ]
    );
    let (kind, body) = read_frame(Cursor::new(frame)).expect("read frame");
    assert_eq!(kind, REQUEST_KIND);
    assert_eq!(body, b"request");
}

#[test]
fn process_frame_rejects_reserved_version_and_size_drift() {
    let mut frame = Vec::new();
    write_frame(&mut frame, REQUEST_KIND, b"request").expect("write frame");
    frame[9] = 1;
    assert!(read_frame(Cursor::new(&frame)).is_err());

    frame[9] = 0;
    frame[..8].copy_from_slice(b"CRUCPP02");
    assert!(read_frame(Cursor::new(&frame)).is_err());

    frame[..8].copy_from_slice(FRAME_MAGIC);
    frame[12..16]
        .copy_from_slice(&((MAX_PLANNER_COMPONENT_MESSAGE_BYTES as u32) + 1).to_be_bytes());
    assert!(read_frame(Cursor::new(&frame)).is_err());
}

#[test]
fn process_configuration_bounds_path_and_timeout() {
    assert!(matches!(
        CanonicalPlannerProcessConfig::new("relative-worker", Duration::from_secs(1)),
        Err(CanonicalPlannerProcessError::InvalidConfiguration(_))
    ));
    assert!(matches!(
        CanonicalPlannerProcessConfig::new("/worker", Duration::ZERO),
        Err(CanonicalPlannerProcessError::InvalidConfiguration(_))
    ));
    assert!(matches!(
        CanonicalPlannerProcessConfig::new("/worker", Duration::from_secs(61)),
        Err(CanonicalPlannerProcessError::InvalidConfiguration(_))
    ));
    let config = CanonicalPlannerProcessConfig::new("/worker", Duration::from_secs(1))
        .expect("bounded config");
    assert_eq!(config.executable(), Path::new("/worker"));
    assert_eq!(config.execution_timeout(), Duration::from_secs(1));
}

#[test]
fn cancellation_is_sticky_before_process_launch() {
    let config = CanonicalPlannerProcessConfig::new("/does-not-exist", Duration::from_secs(1))
        .expect("bounded config");
    let (_supervisor, cancellation) = CanonicalPlannerProcessSupervisor::new(config);
    cancellation.cancel();
    assert!(cancellation.is_canceled());
}

#[test]
fn worker_peak_rss_report_is_strict_and_nonzero() {
    assert_eq!(
        parse_linux_peak_rss("Name:\tcrucible\nVmHWM:\t1234 kB\n").expect("Linux peak RSS"),
        1234
    );
    for status in ["VmHWM:\t0 kB\n", "VmHWM:\t1234 MB\n", "VmRSS:\t1234 kB\n"] {
        assert!(parse_linux_peak_rss(status).is_err(), "{status}");
    }

    let report = |bytes: &[u8], overflow| CapturedOutput {
        bytes: bytes.to_vec(),
        overflow,
    };
    assert_eq!(
        parse_worker_peak_rss(&report(b"campaign_planner_worker_vm_hwm_kib=1234\n", false))
            .expect("exact worker report"),
        1234
    );
    for bytes in [
        &b""[..],
        &b"campaign_planner_worker_vm_hwm_kib=0\n"[..],
        &b"campaign_planner_worker_vm_hwm_kib=1234\nextra\n"[..],
        &b"campaign_planner_worker_vm_hwm_kib=18446744073709551616\n"[..],
    ] {
        assert!(parse_worker_peak_rss(&report(bytes, false)).is_err());
    }
    assert!(
        parse_worker_peak_rss(&report(b"campaign_planner_worker_vm_hwm_kib=1234\n", true)).is_err()
    );
}

#[test]
fn canonical_worker_returns_only_one_untrusted_proposal_frame() {
    let request = canonical_request(0x51);
    let mut input = Vec::new();
    write_frame(&mut input, REQUEST_KIND, &request.canonical_bytes()).expect("request frame");
    let mut output = Vec::new();
    serve_canonical_planner_process_once(Cursor::new(input), &mut output)
        .expect("serve canonical planner");

    let (kind, body) = parse_frame(&output).expect("proposal frame");
    assert_eq!(kind, PROPOSAL_KIND);
    let proposal = PlannerStepProposal::from_canonical_bytes(body).expect("proposal");
    assert_eq!(
        proposal.invocation(),
        request.invocation_id().expect("invocation")
    );
    assert!(matches!(
        proposal.disposition(),
        PlannerProposalDisposition::NoWork
    ));
    assert_eq!(proposal.usage_claim().fuel, 1);
}

#[test]
fn canonical_worker_dispatches_the_puct_engine_version() {
    let request = canonical_request_for(0x61, true);
    let mut input = Vec::new();
    write_frame(&mut input, REQUEST_KIND, &request.canonical_bytes()).expect("request frame");
    let mut output = Vec::new();
    serve_canonical_planner_process_once(Cursor::new(input), &mut output)
        .expect("serve canonical PUCT planner");

    let (kind, body) = parse_frame(&output).expect("proposal frame");
    assert_eq!(kind, PROPOSAL_KIND);
    let proposal = PlannerStepProposal::from_canonical_bytes(body).expect("proposal");
    assert_eq!(
        proposal.invocation(),
        request.invocation_id().expect("invocation")
    );
    assert!(matches!(
        proposal.disposition(),
        PlannerProposalDisposition::NoWork
    ));
    assert_eq!(proposal.usage_claim().fuel, 1);
}

#[test]
fn persistent_worker_loop_serves_multiple_requests_until_clean_eof() {
    let first = canonical_request(0x71);
    let second = canonical_request_for(0x72, true);
    let mut input = Vec::new();
    write_frame(&mut input, REQUEST_KIND, &first.canonical_bytes()).expect("first request frame");
    write_frame(&mut input, REQUEST_KIND, &second.canonical_bytes()).expect("second request frame");

    let mut output = Vec::new();
    serve_canonical_planner_process_persistent(Cursor::new(input), &mut output, 10, false)
        .expect("serve persistent planner loop");

    let mut reader = Cursor::new(output);
    for expected in [&first, &second] {
        let (kind, body) = read_frame(&mut reader).expect("proposal frame");
        assert_eq!(kind, PROPOSAL_KIND);
        let proposal = PlannerStepProposal::from_canonical_bytes(&body).expect("proposal");
        assert_eq!(
            proposal.invocation(),
            expected.invocation_id().expect("invocation")
        );
        assert!(matches!(
            proposal.disposition(),
            PlannerProposalDisposition::NoWork
        ));
    }
    assert!(
        read_frame_or_eof(&mut reader)
            .expect("eof after proposals")
            .is_none()
    );
}

#[test]
fn persistent_worker_loop_stops_at_configured_request_limit() {
    let first = canonical_request(0x81);
    let second = canonical_request(0x82);
    let mut input = Vec::new();
    write_frame(&mut input, REQUEST_KIND, &first.canonical_bytes()).expect("first request frame");
    write_frame(&mut input, REQUEST_KIND, &second.canonical_bytes()).expect("second request frame");

    let mut output = Vec::new();
    serve_canonical_planner_process_persistent(Cursor::new(input), &mut output, 1, false)
        .expect("serve capped persistent planner loop");

    let (kind, body) = parse_frame(&output).expect("exactly one proposal frame");
    assert_eq!(kind, PROPOSAL_KIND);
    let proposal = PlannerStepProposal::from_canonical_bytes(body).expect("proposal");
    assert_eq!(
        proposal.invocation(),
        first.invocation_id().expect("invocation")
    );
}

#[test]
fn persistent_worker_loop_rejects_truncated_header() {
    let mut output = Vec::new();
    let error = serve_canonical_planner_process_persistent(
        Cursor::new(&b"CRUCPP"[..]),
        &mut output,
        4,
        false,
    )
    .expect_err("truncated header must fail");
    assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    assert!(output.is_empty());
}

fn canonical_request(byte: u8) -> PlannerRequest {
    canonical_request_for(byte, false)
}

fn canonical_request_for(byte: u8, use_puct: bool) -> PlannerRequest {
    let engine = if use_puct {
        CanonicalPuctPlanner::descriptor().expect("canonical PUCT engine")
    } else {
        CanonicalFrontierPlanner::descriptor().expect("canonical engine")
    };
    let engine_id = engine.id().expect("engine id");
    let policy_artifact = PolicyArtifact::new(
        engine_id,
        1,
        content(ObjectKind::Trace, byte.wrapping_add(1)),
        BTreeSet::new(),
        BTreeMap::new(),
    )
    .expect("policy artifact");
    let policy = CampaignPolicy::new(
        CampaignPolicy::identity(
            ScenarioDefId::from_hash(CampaignHash::derive(
                "crucible.test.planner-process-scenario.v1",
                &[byte],
            )),
            CampaignSeed::from_bytes([byte; 32]),
            CampaignMode::Strict,
            ExplorerPolicy::TreeSearch {
                puct: PuctPolicy::new(1_000_000, 0, 0),
                widening: Some(
                    ProgressiveWideningPolicy::new(
                        crucible_campaign::ExactRational::new(1, 1).expect("k"),
                        crucible_campaign::ExactRational::new(1, 2).expect("alpha"),
                        1,
                        4,
                        1,
                    )
                    .expect("widening"),
                ),
            },
        ),
        CampaignPolicy::rules(
            BTreeMap::new(),
            BTreeMap::new(),
            BTreeMap::new(),
            BTreeSet::new(),
            FairnessPolicy::new(1, 1).expect("fairness"),
            RetentionPolicy::new(false, 1, false, false),
            false,
        ),
    )
    .expect("policy");
    let state = if use_puct {
        CanonicalPuctPlanner::initial_state().expect("initial PUCT state")
    } else {
        CanonicalFrontierPlanner::initial_state().expect("initial state")
    };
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
    let invocation = PlannerInvocation::new(
        engine_id,
        policy_artifact.id().expect("artifact id"),
        policy.id().expect("policy id"),
        state.id().expect("state id"),
        view.id().expect("view id"),
        PlanningScanPage::new(None, 1, Vec::new(), true, 0).expect("empty EOF page"),
        PlanningBudget::new(4, 4, 4, 4096, 1024).expect("budget"),
    )
    .expect("invocation");
    PlannerRequest::new(
        CampaignSnapshotId::parse(&format!(
            "crucible.campaign.snapshot@{}",
            content(ObjectKind::CampaignSnapshot, byte.wrapping_add(9)).encode()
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

fn content(kind: ObjectKind, byte: u8) -> ContentId {
    let schema_version = if kind == ObjectKind::CampaignSnapshot {
        3
    } else {
        1
    };
    ContentId::for_bytes(kind, schema_version, &[byte; 32])
}
