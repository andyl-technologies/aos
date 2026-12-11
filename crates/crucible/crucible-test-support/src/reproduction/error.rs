//! Validation, decoding, and verification error types for reproduction artifacts.

use super::*;

/// A reproduction-artifact format error.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReproductionArtifactError {
    /// No host profiles were supplied for reproduction verification.
    EmptyProfileMatrix,
    /// The artifact build identity did not match the local replay identity.
    BuildIdentityMismatch {
        /// Identity expected by the verifier.
        expected: Box<PinnedBuildIdentity>,
        /// Identity pinned in the artifact.
        actual: Box<PinnedBuildIdentity>,
    },
    /// No supplied profile represented a different machine from the baseline.
    MissingDifferentMachineProfile,
    /// The artifact did not carry required producer evidence.
    MissingProducerEvidence {
        /// Required producer evidence component name.
        component: String,
    },
    /// The recorded producer artifact digest did not match decoded contents.
    ProducerArtifactDigestMismatch {
        /// Digest recomputed from the decoded artifact contents.
        expected: Vec<u8>,
        /// Digest recorded in the artifact evidence.
        actual: Vec<u8>,
    },
    /// Reproduction output diverged across host profiles.
    MachineReproductionMismatch {
        /// Baseline host profile name.
        baseline_profile: String,
        /// Divergent host profile name.
        divergent_profile: String,
        /// Output field that differed.
        kind: MachineReproductionMismatchKind,
        /// Baseline bytes for the differing field.
        baseline: Vec<u8>,
        /// Divergent bytes for the differing field.
        reproduced: Vec<u8>,
    },
    /// The host-adversary fixture could not execute a profile.
    HostAdversary {
        /// Human-readable fixture failure.
        reason: String,
    },
    /// The artifact schema is not supported by this decoder.
    UnsupportedSchema {
        /// Schema identifier found in the artifact.
        schema_version: String,
    },
    /// A required string field was empty.
    EmptyField {
        /// Field path that was empty.
        field: &'static str,
    },
    /// A digest field was not a stable content address.
    InvalidDigest {
        /// Field path that held the digest.
        field: &'static str,
        /// Malformed digest value.
        digest: String,
    },
    /// A component store URI did not match the component digest.
    InvalidStoreUri {
        /// Field path that held the component.
        field: &'static str,
        /// Malformed store URI.
        store_uri: String,
        /// Expected component digest.
        digest: String,
    },
    /// The scenario reference was not a `scenario_def` component.
    ScenarioReferenceWrongKind {
        /// Component kind found on the scenario reference.
        kind: ComponentKind,
    },
    /// The scenario reference was absent from the component list.
    ScenarioComponentMissing {
        /// Scenario content address that was not present.
        digest: String,
    },
    /// An inline payload did not hash to the digest recorded beside it.
    PayloadDigestMismatch {
        /// Digest computed from the payload bytes.
        expected: String,
        /// Digest stored in the payload record.
        actual: String,
    },
    /// An inline payload did not match any component reference.
    PayloadComponentMissing {
        /// Payload content address that did not have a component reference.
        digest: String,
    },
    /// The schedule did not contain any decision.
    EmptySchedule,
    /// A decision sequence was not monotonically ordered from zero.
    DecisionOutOfOrder {
        /// Expected decision sequence.
        expected: u64,
        /// Actual decision sequence.
        actual: u64,
    },
    /// The stored schedule digest did not match the encoded decisions.
    ScheduleDigestMismatch {
        /// Expected digest computed from decisions.
        expected: String,
        /// Digest stored in the artifact.
        actual: String,
    },
    /// The sampling configuration did not name any region.
    EmptySamplingRegions,
    /// Decoding failed.
    Decode {
        /// Human-readable decoder failure.
        reason: String,
    },
    /// A mock e2e source artifact could not be reproduced.
    SourceReplay {
        /// Human-readable source replay failure.
        reason: String,
    },
}

impl fmt::Display for ReproductionArtifactError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyProfileMatrix => {
                write!(formatter, "machine reproduction profile matrix is empty")
            }
            Self::BuildIdentityMismatch { expected, actual } => write!(
                formatter,
                "reproduction build identity mismatch: expected engine `{}` ABI `{}` artifact ABI `{}` QEMU `{}` atomic-patch `{}` shmem `{}` guest-host `{}` RPC `{}+{}` plugin `{}`, got engine `{}` ABI `{}` artifact ABI `{}` QEMU `{}` atomic-patch `{}` shmem `{}` guest-host `{}` RPC `{}+{}` plugin `{}`",
                expected.engine_version,
                expected.engine_abi,
                expected.artifact_abi,
                expected.qemu_build_id,
                expected.qemu_atomic_patch_hash,
                expected.shmem_abi_version,
                expected.guest_host_protocol_version,
                expected.rpc_abi_version,
                expected.rpc_abi_build,
                expected.plugin_abi,
                actual.engine_version,
                actual.engine_abi,
                actual.artifact_abi,
                actual.qemu_build_id,
                actual.qemu_atomic_patch_hash,
                actual.shmem_abi_version,
                actual.guest_host_protocol_version,
                actual.rpc_abi_version,
                actual.rpc_abi_build,
                actual.plugin_abi
            ),
            Self::MissingDifferentMachineProfile => write!(
                formatter,
                "machine reproduction requires at least one profile that differs from the baseline"
            ),
            Self::MissingProducerEvidence { component } => write!(
                formatter,
                "reproduction artifact is missing producer evidence component `{component}`"
            ),
            Self::ProducerArtifactDigestMismatch { expected, actual } => write!(
                formatter,
                "producer artifact digest mismatch: expected {}, got {}",
                e2e_hex_bytes(expected),
                e2e_hex_bytes(actual)
            ),
            Self::MachineReproductionMismatch {
                baseline_profile,
                divergent_profile,
                kind,
                ..
            } => write!(
                formatter,
                "machine reproduction diverged for {kind:?}: baseline `{baseline_profile}`, reproduced `{divergent_profile}`"
            ),
            Self::HostAdversary { reason } => {
                write!(
                    formatter,
                    "host-adversary reproduction fixture failed: {reason}"
                )
            }
            Self::UnsupportedSchema { schema_version } => {
                write!(
                    formatter,
                    "unsupported reproduction artifact schema `{schema_version}`"
                )
            }
            Self::EmptyField { field } => write!(formatter, "required field `{field}` is empty"),
            Self::InvalidDigest { field, digest } => {
                write!(
                    formatter,
                    "field `{field}` is not a content address: `{digest}`"
                )
            }
            Self::InvalidStoreUri {
                field,
                store_uri,
                digest,
            } => write!(
                formatter,
                "component `{field}` store URI `{store_uri}` does not resolve digest `{digest}`"
            ),
            Self::ScenarioReferenceWrongKind { kind } => write!(
                formatter,
                "scenario reference must have kind scenario_def, got {kind:?}"
            ),
            Self::ScenarioComponentMissing { digest } => write!(
                formatter,
                "scenario component `{digest}` is missing from artifact component references"
            ),
            Self::PayloadDigestMismatch { expected, actual } => write!(
                formatter,
                "component payload digest mismatch: expected {expected}, got {actual}"
            ),
            Self::PayloadComponentMissing { digest } => write!(
                formatter,
                "component payload `{digest}` is missing from artifact component references"
            ),
            Self::EmptySchedule => write!(formatter, "reproduction schedule is empty"),
            Self::DecisionOutOfOrder { expected, actual } => write!(
                formatter,
                "schedule decision sequence out of order: expected {expected}, got {actual}"
            ),
            Self::ScheduleDigestMismatch { expected, actual } => write!(
                formatter,
                "schedule digest mismatch: expected {expected}, got {actual}"
            ),
            Self::EmptySamplingRegions => {
                write!(formatter, "fingerprint sampling regions must not be empty")
            }
            Self::Decode { reason } => write!(formatter, "artifact decoding failed: {reason}"),
            Self::SourceReplay { reason } => {
                write!(formatter, "source artifact replay failed: {reason}")
            }
        }
    }
}

impl Error for ReproductionArtifactError {}
