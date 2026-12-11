//! Versioned reproduction artifact format.
//!
//! A reproduction artifact is the transport form of `(seed, ScenarioDef,
//! Schedule)` plus pinned producer identities and content-addressed component
//! references. The format is intentionally small: the schedule travels in the
//! artifact, while large scenario components are named by content hash and a
//! hermetic `cas:` URI. The encoding is a canonical tab-separated line format
//! with percent-escaped string fields.
//!
//! ```text
//! schema  crucible.reproduction-artifact.v4
//! seed    42
//! identity  0.1.0  engine-abi:v1  crucible.reproduction-artifact.v4  crucible-hash:...  crucible-hash:...  25  3  8.0.0  crucible-rpc-abi-v8  plugin-abi:v1
//! scenario  scenario_def  cluster.scn  crucible-hash:...  cas:crucible-hash:...  application/vnd.crucible.scenario+text  128
//! payload  crucible-hash:...  7363656e6172696f
//! schedule  crucible-hash:...  12
//! decision  0  1  node-a  deliver  crucible-hash:...
//! ```

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;

use crate::adversarial::{
    HostAdversaryProfile, ProducerConsumerPair, run_profiled_producer_consumer_tasks,
};
use crate::e2e::{
    E2eBuildIdentity, E2eDecision, E2eFaultKind, E2ePropertyKind, E2eReproductionArtifact,
    canonical_mock_build_identity, representative_mock_e2e_artifact, reproduce_mock_e2e_artifact,
};

mod codec;
mod error;
mod types;
mod verify;

use codec::*;
pub use error::ReproductionArtifactError;
pub use types::{
    CAMPAIGN_CROSS_PROVENANCE_REFUSAL_REASON, CAMPAIGN_FRESH_LINEAGE_BASELINE_EVENT_SCHEMA,
    CAMPAIGN_PROVENANCE_SCHEMA, CampaignCorpusReuseDecision, CampaignCorpusSeed,
    CampaignFreshLineageBaselineEvent, ComponentKind, ComponentPayload, ContentAddressedComponent,
    FingerprintSamplingConfig, FingerprintTailSample, MachineReproductionMismatchKind,
    MachineReproductionReport, MachineReproductionRun, PRODUCER_ARTIFACT_DIGEST_COMPONENT_NAME,
    PRODUCER_ARTIFACT_DIGEST_MEDIA_TYPE, PRODUCER_BACKEND_BUILD_ID_COMPONENT_NAME,
    PRODUCER_BACKEND_BUILD_ID_MEDIA_TYPE, PRODUCER_CANONICAL_LOG_COMPONENT_NAME,
    PRODUCER_CANONICAL_LOG_MEDIA_TYPE, PRODUCER_FINAL_FINGERPRINT_COMPONENT_NAME,
    PRODUCER_FINAL_FINGERPRINT_MEDIA_TYPE, PinnedBuildIdentity,
    RECORDED_DECISION_PAYLOAD_MEDIA_TYPE, REPRODUCTION_ARTIFACT_MEDIA_TYPE,
    REPRODUCTION_ARTIFACT_SCHEMA, RecordedDecision, ReproductionArtifact,
    ReproductionArtifactParts, ReproductionSchedule, campaign_provenance_key,
    evaluate_campaign_corpus_reuse,
};
use verify::*;
pub use verify::{
    content_address_bytes, mock_e2e_reproduction_artifact, mock_reproduction_build_identity,
    reproduce_mock_reproduction_artifact_on_profile, reproduction_artifact_from_mock_e2e,
    verify_mock_machine_independent_reproduction,
    verify_mock_machine_independent_reproduction_bytes,
};
