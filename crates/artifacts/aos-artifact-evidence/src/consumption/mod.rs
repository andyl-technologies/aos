//! Checked decoding and focused queries for realized artifact consumption.
//!
//! The version-1 reader keeps each consumption mechanism distinct and accepts
//! only evidence produced from realized files or an observed invocation.

#[cfg(test)]
mod tests;
mod validate;

use std::collections::BTreeSet;

use aos_core::Sha256Digest;
use serde::Serialize;
use thiserror::Error;

use crate::{
    ARTIFACT_CONSUMPTION_EVIDENCE_SCHEMA, ArtifactConsumptionContract,
    ArtifactConsumptionEvidenceDocument, ArtifactConsumptionMechanism,
    ArtifactConsumptionObservation, ArtifactFileEvidence, BUILD_TOOL_EXECUTION_FEATURE,
    ELF_STARTUP_LINKAGE_FEATURE, EVIDENCE_LIMITS_V1, HELPER_EXECUTION_FEATURE,
    IMMUTABLE_DATA_INPUT_FEATURE, RUNTIME_PLUGIN_LOAD_FEATURE, RequiredFeature, decode_canonical,
};

use validate::{
    artifact_file_path, validate_artifact_file, validate_contract_and_observation,
    validate_features, validate_platforms,
};

/// Maximum bytes accepted for one canonical artifact-consumption report.
pub const ARTIFACT_CONSUMPTION_EVIDENCE_MAX_BYTES: u64 = EVIDENCE_LIMITS_V1.max_document_bytes;

/// Selects one exact artifact-consumption relationship from checked evidence.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ArtifactConsumptionQuery {
    consumer: Option<String>,
    provider_content: Option<Sha256Digest>,
}

/// Carries a report that passed canonical decoding and semantic validation.
#[derive(Clone, Debug)]
pub struct CheckedArtifactConsumptionEvidence {
    document: ArtifactConsumptionEvidenceDocument,
}

/// Explains one checked consumer-to-provider relationship.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactConsumptionExplanation {
    /// Carries the schema of the checked source evidence.
    pub evidence_schema: String,
    /// Gives the stable local evidence identity.
    pub id: String,
    /// Identifies the mechanism established by the build gate.
    pub mechanism: ArtifactConsumptionMechanism,
    /// Identifies the build, host, and target platforms.
    pub platforms: crate::ArtifactConsumptionPlatforms,
    /// Pins the exact consuming executable or produced file.
    pub consumer: ArtifactFileEvidence,
    /// Pins the exact library, executable, or data provider.
    pub provider: ArtifactFileEvidence,
    /// Records the checked mechanism-specific contract.
    pub contract: ArtifactConsumptionContract,
    /// Confirms that the consumer's realized closure retains the provider.
    pub provider_retained_by_consumer: bool,
    /// Confirms compatible consumer and provider ELF identities when applicable.
    pub provider_elf_compatible: Option<bool>,
    /// Confirms a compatible program interpreter ELF identity.
    pub loader_elf_compatible: Option<bool>,
    /// Confirms the embedded search order selects this exact provider first.
    pub search_resolves_exact_provider: Option<bool>,
    /// Confirms a syscall observation of the exact mechanism-specific provider access.
    pub provider_access_observed: Option<bool>,
    /// Classifies the authority carried by this portable report.
    pub provenance: ArtifactConsumptionProvenance,
    /// States conclusions that this evidence mechanism cannot establish.
    pub limitations: Vec<ArtifactConsumptionLimitation>,
}

/// Classifies where a checked artifact-consumption claim originated.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ArtifactConsumptionProvenance {
    /// The report says a hermetic build gate inspected these realized outputs.
    ReportedRealizedBuildGate,
}

/// Names a conclusion deliberately excluded from artifact-consumption evidence.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ArtifactConsumptionLimitation {
    /// The report does not authenticate a signed publication envelope.
    NoPublicationAuthentication,
    /// The report does not observe a later live loader invocation.
    NoLiveLoaderEnforcement,
    /// The report does not authorize or establish runtime library rebinding.
    NoRuntimeRebinding,
    /// The report does not establish plugins or explicit runtime loads.
    NoPluginOrExplicitLoadEvidence,
    /// The report does not establish execution of a helper program.
    NoHelperExecutionEvidence,
    /// The report does not establish use of an artifact as a build tool.
    NoBuildToolExecutionEvidence,
    /// The report does not establish reads from an immutable data artifact.
    NoDataInputEvidence,
    /// The invocation does not establish continued state in a deployment after it exits.
    NoDeploymentRuntimeState,
}

/// Reports why artifact-consumption evidence or a query was rejected.
#[derive(Debug, Error)]
pub enum ArtifactConsumptionEvidenceError {
    /// Construction of the reader's fixed feature identity failed.
    #[error("artifact-consumption feature identity is invalid: {0}")]
    Feature(#[source] crate::identity::IdentityError),
    /// Canonical, bounded model decoding failed.
    #[error("artifact-consumption evidence decoding failed: {0}")]
    Decode(#[source] crate::document::DocumentError),
    /// The document did not declare exactly the version-1 mechanism feature.
    #[error("artifact-consumption evidence must require exactly its version-1 mechanism feature")]
    RequiredFeatures,
    /// The evidence mechanism does not agree with its feature declaration.
    #[error("artifact-consumption evidence mechanism and required feature disagree")]
    MechanismFeatureMismatch,
    /// The mechanism does not carry its required contract and observation shape.
    #[error("artifact-consumption evidence mechanism and payload shape disagree")]
    MechanismPayloadMismatch,
    /// An artifact store path is not an absolute Nix store output.
    #[error("artifact-consumption evidence has an invalid {role} store path")]
    StorePath {
        /// Identifies the consumer or provider endpoint.
        role: &'static str,
    },
    /// A file path escapes or does not identify a file beneath its artifact.
    #[error("artifact-consumption evidence has an invalid {role} artifact-relative path")]
    ArtifactPath {
        /// Identifies the consumer or provider endpoint.
        role: &'static str,
    },
    /// A string or collection exceeds a version-1 semantic bound.
    #[error("artifact-consumption evidence exceeds the {field} bound")]
    Bound {
        /// Names the bounded field.
        field: &'static str,
    },
    /// The expected dynamic dependencies are not canonical and complete.
    #[error("artifact-consumption evidence has an invalid canonical DT_NEEDED contract")]
    Needed,
    /// The expected loader is not an exact absolute store path.
    #[error("artifact-consumption evidence has an invalid program interpreter")]
    Loader,
    /// The expected search path cannot select the exact provider artifact.
    #[error(
        "artifact-consumption evidence search path does not name the provider directory exactly"
    )]
    SearchPath,
    /// The expected symbol-version list is invalid or noncanonical.
    #[error("artifact-consumption evidence has an invalid canonical symbol-version contract")]
    Symbols,
    /// Facts inspected from the output do not equal the authored contract.
    #[error("artifact-consumption observation does not satisfy its linkage contract")]
    ObservationMismatch,
    /// The observed ELF identity is absent or internally inconsistent.
    #[error("artifact-consumption evidence has invalid observed ELF identity facts")]
    MachineMismatch,
    /// The closure observation did not match the mechanism's retention rule.
    #[error("artifact-consumption evidence does not satisfy its provider-retention contract")]
    ProviderRetentionMismatch,
    /// A query named another consumer file.
    #[error("artifact-consumption query does not match the checked consumer")]
    ConsumerMismatch,
    /// A query named another provider artifact.
    #[error("artifact-consumption query does not match the checked provider")]
    ProviderMismatch,
}

impl ArtifactConsumptionQuery {
    /// Constructs a query for an optional exact consumer path and provider digest.
    #[must_use]
    pub fn new(consumer: Option<String>, provider_content: Option<Sha256Digest>) -> Self {
        Self {
            consumer,
            provider_content,
        }
    }
}

impl CheckedArtifactConsumptionEvidence {
    /// Decodes and checks one bounded canonical evidence document.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed, oversized, noncanonical, unsupported, or
    /// internally inconsistent evidence.
    pub fn decode(bytes: &[u8]) -> Result<Self, ArtifactConsumptionEvidenceError> {
        let supported_features = [
            ELF_STARTUP_LINKAGE_FEATURE,
            RUNTIME_PLUGIN_LOAD_FEATURE,
            HELPER_EXECUTION_FEATURE,
            BUILD_TOOL_EXECUTION_FEATURE,
            IMMUTABLE_DATA_INPUT_FEATURE,
        ]
        .into_iter()
        .map(RequiredFeature::new)
        .collect::<Result<BTreeSet<_>, _>>()
        .map_err(ArtifactConsumptionEvidenceError::Feature)?;
        let document = decode_canonical(bytes, EVIDENCE_LIMITS_V1, &supported_features)
            .map_err(ArtifactConsumptionEvidenceError::Decode)?;

        Self::check(document)
    }

    /// Checks a decoded evidence document's mechanism-specific semantics.
    ///
    /// # Errors
    ///
    /// Returns an error when identities, paths, platform roles, ELF facts, or
    /// closure retention are inconsistent.
    pub fn check(
        document: ArtifactConsumptionEvidenceDocument,
    ) -> Result<Self, ArtifactConsumptionEvidenceError> {
        validate_features(&document)?;
        validate_platforms(&document.platforms)?;
        validate_artifact_file("consumer", &document.consumer)?;
        validate_artifact_file("provider", &document.provider)?;
        validate_contract_and_observation(&document)?;

        Ok(Self { document })
    }

    /// Returns the exact canonical source document after semantic checks.
    #[must_use]
    pub const fn document(&self) -> &ArtifactConsumptionEvidenceDocument {
        &self.document
    }

    /// Answers an exact consumer/provider query with the checked linkage facts.
    ///
    /// # Errors
    ///
    /// Returns an error if either supplied selector identifies another edge.
    pub fn query(
        &self,
        query: &ArtifactConsumptionQuery,
    ) -> Result<ArtifactConsumptionExplanation, ArtifactConsumptionEvidenceError> {
        let consumer = artifact_file_path(&self.document.consumer);
        if query
            .consumer
            .as_deref()
            .is_some_and(|expected| expected != consumer)
        {
            return Err(ArtifactConsumptionEvidenceError::ConsumerMismatch);
        }
        if query
            .provider_content
            .is_some_and(|expected| expected != self.document.provider.artifact.content)
        {
            return Err(ArtifactConsumptionEvidenceError::ProviderMismatch);
        }

        let (
            retained,
            provider_elf_compatible,
            loader_elf_compatible,
            search_resolves_exact_provider,
            provider_access_observed,
        ) = match &self.document.observation {
            ArtifactConsumptionObservation::ElfStartupLinkage(observation) => (
                observation.provider_retained_by_consumer,
                Some(observation.provider_elf_compatible),
                Some(observation.loader_elf_compatible),
                Some(observation.search_resolves_exact_provider),
                None,
            ),
            ArtifactConsumptionObservation::ObservedPath(observation) => (
                observation.provider_retained_by_consumer,
                None,
                None,
                None,
                Some(observation.provider_access_observed),
            ),
        };

        Ok(ArtifactConsumptionExplanation {
            evidence_schema: ARTIFACT_CONSUMPTION_EVIDENCE_SCHEMA.to_string(),
            id: self.document.id.as_str().to_string(),
            mechanism: self.document.mechanism,
            platforms: self.document.platforms.clone(),
            consumer: self.document.consumer.clone(),
            provider: self.document.provider.clone(),
            contract: self.document.contract.clone(),
            provider_retained_by_consumer: retained,
            provider_elf_compatible,
            loader_elf_compatible,
            search_resolves_exact_provider,
            provider_access_observed,
            provenance: ArtifactConsumptionProvenance::ReportedRealizedBuildGate,
            limitations: limitations(self.document.mechanism),
        })
    }
}

fn limitations(mechanism: ArtifactConsumptionMechanism) -> Vec<ArtifactConsumptionLimitation> {
    use ArtifactConsumptionLimitation::{
        NoBuildToolExecutionEvidence, NoDataInputEvidence, NoDeploymentRuntimeState,
        NoHelperExecutionEvidence, NoLiveLoaderEnforcement, NoPluginOrExplicitLoadEvidence,
        NoPublicationAuthentication, NoRuntimeRebinding,
    };

    let mut limitations = vec![NoPublicationAuthentication, NoDeploymentRuntimeState];
    match mechanism {
        ArtifactConsumptionMechanism::ElfStartupLinkage => limitations.extend([
            NoLiveLoaderEnforcement,
            NoRuntimeRebinding,
            NoPluginOrExplicitLoadEvidence,
            NoHelperExecutionEvidence,
            NoBuildToolExecutionEvidence,
            NoDataInputEvidence,
        ]),
        ArtifactConsumptionMechanism::RuntimePluginLoad => limitations.extend([
            NoRuntimeRebinding,
            NoHelperExecutionEvidence,
            NoBuildToolExecutionEvidence,
            NoDataInputEvidence,
        ]),
        ArtifactConsumptionMechanism::HelperExecution => limitations.extend([
            NoLiveLoaderEnforcement,
            NoRuntimeRebinding,
            NoPluginOrExplicitLoadEvidence,
            NoBuildToolExecutionEvidence,
            NoDataInputEvidence,
        ]),
        ArtifactConsumptionMechanism::BuildToolExecution => limitations.extend([
            NoLiveLoaderEnforcement,
            NoRuntimeRebinding,
            NoPluginOrExplicitLoadEvidence,
            NoHelperExecutionEvidence,
            NoDataInputEvidence,
        ]),
        ArtifactConsumptionMechanism::ImmutableDataInput => limitations.extend([
            NoLiveLoaderEnforcement,
            NoRuntimeRebinding,
            NoPluginOrExplicitLoadEvidence,
            NoHelperExecutionEvidence,
            NoBuildToolExecutionEvidence,
        ]),
    }
    limitations
}
