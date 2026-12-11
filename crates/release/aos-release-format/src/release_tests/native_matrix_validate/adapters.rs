//! Validation of native adapter declarations, handler paths, and effect identities.
//!
//! Verifies that every surface adapter names valid store-anchored process
//! handlers, sorted action and lifetime contracts, and cryptographically bound
//! effect identities.

use std::collections::BTreeSet;

use anyhow::{Result, bail};
use aos_module_format::graph::Lifetime;

use crate::digest::Sha256Digest;
use crate::validation::{
    require_lowercase_hex_bytes, require_strictly_sorted_unique, require_unique_by,
};

use super::super::native_matrix::{
    NATIVE_ADAPTER_MATRIX_MAX_ADAPTERS, NATIVE_ADAPTER_MATRIX_MAX_SCENARIOS,
    NATIVE_ADAPTER_MATRIX_SCHEMA, NATIVE_ADAPTER_SURFACE, NativeAdapterDispositionPolicy,
    NativeAdapterSurfaceAdapter, NativeAdapterSurfaceSpec, NativeOperationEffect,
    NativeOperationHandler, NativeOperationIdentity,
};
use super::{matrix_token, native_identity_part};

pub(super) fn valid_required_operations(operations: &[NativeOperationIdentity]) -> bool {
    !operations.is_empty()
        && operations.len() <= NATIVE_ADAPTER_MATRIX_MAX_ADAPTERS
        && require_strictly_sorted_unique(
            operations,
            |operation| (operation.ability.as_str(), operation.name.as_str()),
            "required operations",
        )
        .is_ok()
        && operations.iter().all(|operation| {
            [&operation.ability, &operation.name].iter().all(|value| {
                value.len() <= 96
                    && value
                        .as_bytes()
                        .first()
                        .is_some_and(u8::is_ascii_alphabetic)
                    && value
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
            })
        })
}

pub(super) fn validate_surface(surface: &NativeAdapterSurfaceSpec) -> Result<()> {
    if surface.schema != NATIVE_ADAPTER_SURFACE
        || surface.matrix_schema != NATIVE_ADAPTER_MATRIX_SCHEMA
        || surface.adapters.is_empty()
        || surface.adapters.len() > NATIVE_ADAPTER_MATRIX_MAX_ADAPTERS
        || surface.scenarios.is_empty()
        || surface.scenarios.len() > NATIVE_ADAPTER_MATRIX_MAX_SCENARIOS
        || require_strictly_sorted_unique(
            &surface.adapters,
            |adapter| adapter.adapter.as_str(),
            "adapters",
        )
        .is_err()
        || surface.families.is_empty()
        || require_unique_by(&surface.families, String::as_str, "families").is_err()
        || surface.families.iter().any(|family| !matrix_token(family))
        || surface.invalidation_dimensions.is_empty()
        || require_unique_by(
            &surface.invalidation_dimensions,
            String::as_str,
            "invalidation dimensions",
        )
        .is_err()
        || surface
            .invalidation_dimensions
            .iter()
            .any(|dimension| !matrix_token(dimension))
        || require_unique_by(
            &surface.scenarios,
            |scenario| (scenario.family.as_str(), scenario.id.as_str()),
            "scenarios",
        )
        .is_err()
    {
        bail!("native adapter matrix surface has inconsistent schemas or ordering");
    }

    for adapter in &surface.adapters {
        if !valid_native_adapter(adapter)
            || adapter
                .conformance_families
                .iter()
                .any(|family| !surface.families.contains(family))
        {
            bail!("native adapter matrix surface contains an invalid adapter");
        }
    }
    for scenario in &surface.scenarios {
        if !matrix_token(&scenario.id)
            || !matrix_token(&scenario.boundary)
            || !matrix_token(&scenario.failure)
            || !matrix_token(&scenario.family)
            || !surface.families.contains(&scenario.family)
            || !matrix_token(&scenario.predecessor)
            || !matrix_token(&scenario.candidate)
            || scenario.postconditions.is_empty()
            || require_unique_by(
                &scenario.postconditions,
                |postcondition| postcondition.name.as_str(),
                "postconditions",
            )
            .is_err()
            || scenario.postconditions.iter().any(|postcondition| {
                !matrix_token(&postcondition.name) || !matrix_token(&postcondition.evidence_kind)
            })
            || require_strictly_sorted_unique(
                &scenario.applicability.required_actions,
                |action| *action,
                "required actions",
            )
            .is_err()
            || require_strictly_sorted_unique(
                &scenario.applicability.required_resource_lifetimes,
                |lifetime| *lifetime,
                "required resource lifetimes",
            )
            .is_err()
            || match &scenario.disposition {
                NativeAdapterDispositionPolicy::Exact { value } => !matrix_token(value),
                NativeAdapterDispositionPolicy::CancellationRoute {
                    supported,
                    unsupported,
                } => {
                    !matrix_token(supported)
                        || !matrix_token(unsupported)
                        || supported == unsupported
                }
            }
        {
            bail!("native adapter matrix surface contains an invalid scenario");
        }
    }

    Ok(())
}

fn valid_native_adapter(adapter: &NativeAdapterSurfaceAdapter) -> bool {
    let NativeOperationHandler::Process {
        artifact,
        executable,
    } = &adapter.handler;
    let expected_lifetimes = adapter
        .effects
        .iter()
        .map(|effect| effect.lifetime)
        .collect::<BTreeSet<_>>();
    let declared_lifetimes = adapter
        .state_contract
        .resource_lifetimes
        .iter()
        .copied()
        .collect::<BTreeSet<_>>();

    matrix_token(&adapter.adapter)
        && native_identity_part(&adapter.operation.ability)
        && native_identity_part(&adapter.operation.name)
        && !adapter.conformance_families.is_empty()
        && require_unique_by(&adapter.conformance_families, String::as_str, "families").is_ok()
        && adapter.scope.iter().all(|part| native_identity_part(part))
        && artifact.starts_with("/nix/store/")
        && artifact.len() <= 4096
        && !artifact.contains(['\n', '\0'])
        && executable.starts_with(&format!("{artifact}/"))
        && executable.len() <= 4096
        && !executable.split('/').any(|part| matches!(part, "." | ".."))
        && !adapter.effects.is_empty()
        && require_strictly_sorted_unique(&adapter.effects, |effect| effect.id.as_str(), "effects")
            .is_ok()
        && adapter
            .effects
            .iter()
            .all(|effect| valid_native_effect(adapter, effect))
        && !adapter.actions.is_empty()
        && require_strictly_sorted_unique(&adapter.actions, |action| *action, "actions").is_ok()
        && adapter
            .state_contract
            .resource_lifetimes
            .windows(2)
            .all(|pair| native_lifetime_name(pair[0]) < native_lifetime_name(pair[1]))
        && expected_lifetimes == declared_lifetimes
}

fn valid_native_effect(
    adapter: &NativeAdapterSurfaceAdapter,
    effect: &NativeOperationEffect,
) -> bool {
    let expected_length = adapter.scope.len() + 4;
    if effect.identity.len() != expected_length
        || effect.identity[..adapter.scope.len()] != adapter.scope
        || effect.identity[expected_length - 3] != adapter.operation.ability
        || effect.identity[expected_length - 2] != adapter.operation.name
        || effect
            .identity
            .iter()
            .any(|part| !native_identity_part(part))
        || require_lowercase_hex_bytes(&effect.id, 32, "effect id").is_err()
        || require_lowercase_hex_bytes(&effect.revision, 32, "effect revision").is_err()
        || effect
            .dependencies
            .iter()
            .any(|id| require_lowercase_hex_bytes(id, 32, "effect dependency").is_err())
        || require_strictly_sorted_unique(&effect.dependencies, String::as_str, "dependencies")
            .is_err()
    {
        return false;
    }

    let Ok(identity_bytes) = crate::canonical::to_vec(&effect.identity) else {
        return false;
    };
    Sha256Digest::of_bytes(identity_bytes).to_string() == format!("sha256:{}", effect.id)
}

fn native_lifetime_name(lifetime: Lifetime) -> &'static str {
    match lifetime {
        Lifetime::Instance => "instance",
        Lifetime::Persistent => "persistent",
        Lifetime::Transaction => "transaction",
    }
}
