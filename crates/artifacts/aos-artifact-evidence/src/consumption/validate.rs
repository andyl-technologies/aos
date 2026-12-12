//! Mechanism-specific semantic validation for artifact-consumption evidence.

use crate::{
    ArtifactConsumptionContract, ArtifactConsumptionEvidenceDocument, ArtifactConsumptionMechanism,
    ArtifactConsumptionObservation, ArtifactFileEvidence, ArtifactRetentionRequirement,
    BUILD_TOOL_EXECUTION_FEATURE, ELF_STARTUP_LINKAGE_FEATURE, EVIDENCE_LIMITS_V1,
    HELPER_EXECUTION_FEATURE, IMMUTABLE_DATA_INPUT_FEATURE, RUNTIME_PLUGIN_LOAD_FEATURE,
};

use super::ArtifactConsumptionEvidenceError;

pub(super) fn validate_features(
    document: &ArtifactConsumptionEvidenceDocument,
) -> Result<(), ArtifactConsumptionEvidenceError> {
    let expected = feature_for(document.mechanism);
    if document.required_features.len() != 1 || document.required_features[0].as_str() != expected {
        return Err(ArtifactConsumptionEvidenceError::RequiredFeatures);
    }
    Ok(())
}

const fn feature_for(mechanism: ArtifactConsumptionMechanism) -> &'static str {
    match mechanism {
        ArtifactConsumptionMechanism::ElfStartupLinkage => ELF_STARTUP_LINKAGE_FEATURE,
        ArtifactConsumptionMechanism::RuntimePluginLoad => RUNTIME_PLUGIN_LOAD_FEATURE,
        ArtifactConsumptionMechanism::HelperExecution => HELPER_EXECUTION_FEATURE,
        ArtifactConsumptionMechanism::BuildToolExecution => BUILD_TOOL_EXECUTION_FEATURE,
        ArtifactConsumptionMechanism::ImmutableDataInput => IMMUTABLE_DATA_INPUT_FEATURE,
    }
}

pub(super) fn validate_platforms(
    platforms: &crate::ArtifactConsumptionPlatforms,
) -> Result<(), ArtifactConsumptionEvidenceError> {
    let local_key_bound = EVIDENCE_LIMITS_V1.max_string_bytes as usize;
    for platform in [&platforms.build, &platforms.host, &platforms.target] {
        if platform.system.as_str().len() > local_key_bound
            || platform.architecture.as_str().len() > local_key_bound
        {
            return Err(ArtifactConsumptionEvidenceError::Bound { field: "platform" });
        }
    }
    Ok(())
}

pub(super) fn validate_artifact_file(
    role: &'static str,
    file: &ArtifactFileEvidence,
) -> Result<(), ArtifactConsumptionEvidenceError> {
    if !valid_store_path(&file.artifact.store_path) {
        return Err(ArtifactConsumptionEvidenceError::StorePath { role });
    }
    if !valid_artifact_path(&file.path) {
        return Err(ArtifactConsumptionEvidenceError::ArtifactPath { role });
    }
    let maximum = EVIDENCE_LIMITS_V1.max_string_bytes as usize;
    if file.artifact.store_path.len() > maximum
        || file.path.len() > maximum
        || artifact_file_path(file).len() > maximum
    {
        return Err(ArtifactConsumptionEvidenceError::Bound {
            field: "artifact path",
        });
    }
    Ok(())
}

pub(super) fn validate_contract_and_observation(
    document: &ArtifactConsumptionEvidenceDocument,
) -> Result<(), ArtifactConsumptionEvidenceError> {
    match (&document.contract, &document.observation) {
        (
            ArtifactConsumptionContract::ElfStartupLinkage(contract),
            ArtifactConsumptionObservation::ElfStartupLinkage(observation),
        ) if document.mechanism == ArtifactConsumptionMechanism::ElfStartupLinkage => {
            validate_elf_contract(document, contract)?;
            validate_elf_observation(contract, observation)
        }
        (
            ArtifactConsumptionContract::ObservedPath(contract),
            ArtifactConsumptionObservation::ObservedPath(observation),
        ) if document.mechanism != ArtifactConsumptionMechanism::ElfStartupLinkage => {
            validate_path_contract(contract)?;
            let required_retention = match document.mechanism {
                ArtifactConsumptionMechanism::BuildToolExecution => {
                    ArtifactRetentionRequirement::Forbidden
                }
                ArtifactConsumptionMechanism::RuntimePluginLoad
                | ArtifactConsumptionMechanism::HelperExecution
                | ArtifactConsumptionMechanism::ImmutableDataInput => {
                    ArtifactRetentionRequirement::Required
                }
                ArtifactConsumptionMechanism::ElfStartupLinkage => {
                    return Err(ArtifactConsumptionEvidenceError::MechanismPayloadMismatch);
                }
            };
            if contract.retention != required_retention {
                return Err(ArtifactConsumptionEvidenceError::ProviderRetentionMismatch);
            }
            if observation.arguments != contract.arguments
                || observation.exit_code != 0
                || observation.output_sha256 != contract.output_sha256
                || !observation.provider_access_observed
            {
                return Err(ArtifactConsumptionEvidenceError::ObservationMismatch);
            }
            let retention_matches = match contract.retention {
                ArtifactRetentionRequirement::Required => observation.provider_retained_by_consumer,
                ArtifactRetentionRequirement::Forbidden => {
                    !observation.provider_retained_by_consumer
                }
            };
            if !retention_matches {
                return Err(ArtifactConsumptionEvidenceError::ProviderRetentionMismatch);
            }
            Ok(())
        }
        _ => Err(ArtifactConsumptionEvidenceError::MechanismPayloadMismatch),
    }
}

fn validate_path_contract(
    contract: &crate::ObservedPathConsumptionContract,
) -> Result<(), ArtifactConsumptionEvidenceError> {
    if contract.arguments.len() as u64 > EVIDENCE_LIMITS_V1.max_collection_items {
        return Err(ArtifactConsumptionEvidenceError::Bound {
            field: "invocation arguments",
        });
    }
    for argument in &contract.arguments {
        validate_argument(argument)?;
    }
    Ok(())
}

fn validate_argument(argument: &str) -> Result<(), ArtifactConsumptionEvidenceError> {
    if argument.len() as u64 > EVIDENCE_LIMITS_V1.max_string_bytes || argument.contains('\0') {
        return Err(ArtifactConsumptionEvidenceError::Bound {
            field: "invocation argument",
        });
    }
    Ok(())
}

fn validate_elf_contract(
    document: &ArtifactConsumptionEvidenceDocument,
    contract: &crate::ElfStartupLinkageContract,
) -> Result<(), ArtifactConsumptionEvidenceError> {
    validate_string("ELF linkage", &contract.soname)?;
    if contract.soname.contains('/') || file_name(&document.provider.path) != contract.soname {
        return Err(ArtifactConsumptionEvidenceError::Needed);
    }
    if contract.needed.is_empty()
        || !is_sorted_unique(&contract.needed)
        || !contract
            .needed
            .iter()
            .any(|needed| needed == &contract.soname)
    {
        return Err(ArtifactConsumptionEvidenceError::Needed);
    }
    validate_string_list("DT_NEEDED", &contract.needed)?;

    validate_string("program interpreter", &contract.loader)?;
    if !valid_store_file_path(&contract.loader) {
        return Err(ArtifactConsumptionEvidenceError::Loader);
    }

    if contract.search_path.is_empty()
        || has_duplicate(&contract.search_path)
        || !contract
            .search_path
            .iter()
            .all(|path| valid_store_directory_path(path))
    {
        return Err(ArtifactConsumptionEvidenceError::SearchPath);
    }
    validate_string_list("ELF search path", &contract.search_path)?;
    let provider_directory = format!(
        "{}{}",
        document.provider.artifact.store_path,
        parent_path(&document.provider.path)
    );
    if !contract
        .search_path
        .iter()
        .any(|entry| entry == &provider_directory)
    {
        return Err(ArtifactConsumptionEvidenceError::SearchPath);
    }

    if contract.symbols.is_empty() || !is_sorted_unique(&contract.symbols) {
        return Err(ArtifactConsumptionEvidenceError::Symbols);
    }
    if contract.symbols.len() as u64 > EVIDENCE_LIMITS_V1.max_collection_items {
        return Err(ArtifactConsumptionEvidenceError::Bound {
            field: "ELF symbol-version collection",
        });
    }
    for symbol in &contract.symbols {
        if !valid_symbol_name(&symbol.name) || !valid_symbol_version(&symbol.version) {
            return Err(ArtifactConsumptionEvidenceError::Symbols);
        }
    }
    Ok(())
}

fn validate_elf_observation(
    contract: &crate::ElfStartupLinkageContract,
    observation: &crate::ElfStartupLinkageObservation,
) -> Result<(), ArtifactConsumptionEvidenceError> {
    if observation.soname != contract.soname
        || observation.needed != contract.needed
        || observation.search_path != contract.search_path
        || observation.search_path_kind != contract.search_path_kind
        || observation.loader != contract.loader
        || observation.symbols != contract.symbols
    {
        return Err(ArtifactConsumptionEvidenceError::ObservationMismatch);
    }
    validate_string("ELF machine", &observation.machine)?;
    validate_string("ELF class", &observation.elf_class)?;
    validate_string("ELF data encoding", &observation.data_encoding)?;
    if !observation.provider_elf_compatible || !observation.loader_elf_compatible {
        return Err(ArtifactConsumptionEvidenceError::MachineMismatch);
    }
    validate_string("ELF OS/ABI", &observation.os_abi)?;
    validate_string("ELF ABI version", &observation.abi_version)?;
    if !observation.provider_retained_by_consumer {
        return Err(ArtifactConsumptionEvidenceError::ProviderRetentionMismatch);
    }
    if !observation.search_resolves_exact_provider {
        return Err(ArtifactConsumptionEvidenceError::ObservationMismatch);
    }
    Ok(())
}

fn validate_string(
    field: &'static str,
    value: &str,
) -> Result<(), ArtifactConsumptionEvidenceError> {
    if value.is_empty()
        || value.len() as u64 > EVIDENCE_LIMITS_V1.max_string_bytes
        || value
            .chars()
            .any(|character| matches!(character, '\0' | '\n' | '\r'))
    {
        return Err(ArtifactConsumptionEvidenceError::Bound { field });
    }
    Ok(())
}

fn validate_string_list(
    field: &'static str,
    values: &[String],
) -> Result<(), ArtifactConsumptionEvidenceError> {
    if values.len() as u64 > EVIDENCE_LIMITS_V1.max_collection_items {
        return Err(ArtifactConsumptionEvidenceError::Bound { field });
    }
    for value in values {
        validate_string(field, value)?;
    }
    Ok(())
}

fn valid_store_path(path: &str) -> bool {
    aos_core::store_path::StorePathRef::parse_root(path).is_ok()
}

fn valid_store_file_path(path: &str) -> bool {
    aos_core::store_path::StorePathRef::parse_root_or_subpath(path)
        .is_ok_and(|parsed| parsed.subpath.is_some())
}

fn valid_store_directory_path(path: &str) -> bool {
    aos_core::store_path::StorePathRef::parse_root_or_subpath(path).is_ok()
}

fn valid_artifact_path(path: &str) -> bool {
    path.starts_with('/')
        && path.len() > 1
        && !path
            .chars()
            .any(|character| matches!(character, '\0' | '\n' | '\r'))
        && path
            .split('/')
            .skip(1)
            .all(|component| !component.is_empty() && component != "." && component != "..")
}

fn valid_symbol_name(value: &str) -> bool {
    let mut bytes = value.bytes();
    bytes
        .next()
        .is_some_and(|byte| byte == b'_' || byte.is_ascii_alphabetic())
        && bytes.all(|byte| byte == b'_' || byte.is_ascii_alphanumeric())
}

fn valid_symbol_version(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-'))
}

pub(super) fn artifact_file_path(file: &ArtifactFileEvidence) -> String {
    format!("{}{}", file.artifact.store_path, file.path)
}

fn file_name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or("")
}

fn parent_path(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(parent, _)| parent)
}

fn is_sorted_unique<T: Ord>(values: &[T]) -> bool {
    values.windows(2).all(|pair| pair[0] < pair[1])
}

fn has_duplicate<T: Ord + Clone>(values: &[T]) -> bool {
    let mut sorted = values.to_vec();
    sorted.sort();
    sorted.windows(2).any(|pair| pair[0] == pair[1])
}
