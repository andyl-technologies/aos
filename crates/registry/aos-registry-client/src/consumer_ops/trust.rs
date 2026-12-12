//! Consumer pinned trusted-key store operations (`trusted-keys.d`).

use anyhow::{Result, bail};
use aos_registry_format::consumer::validate_registry_name;

use crate::config::ApmConfig;
use crate::security::{KeySource, KeyStore, TrustedKey, key_fingerprint, parse_signing_key};

use super::{RegistryTrustEntry, TrustPinOutcome, TrustRemoveOutcome};

/// Parses a `<registry>:Ed25519:<base64>` public key line and validates that it
/// matches `registry`.
///
/// # Errors
///
/// Returns an error if the key string does not parse or names a different
/// registry.
pub fn trusted_key_from_line(registry: &str, key: &str) -> Result<TrustedKey> {
    let (parsed_registry, algorithm, public_key) = parse_signing_key(key)?;
    if parsed_registry != registry {
        bail!("signing key belongs to registry '{parsed_registry}', expected '{registry}'");
    }
    Ok(TrustedKey {
        registry: parsed_registry,
        algorithm,
        fingerprint: key_fingerprint(&public_key),
        public_key,
        source: KeySource::Tofu,
    })
}

/// Pins a trusted registry signing key in `trusted-keys.d`.
///
/// # Errors
///
/// Returns an error if `registry` or `key` is invalid or the key store cannot
/// be written.
pub fn trust_pin(
    config: &ApmConfig,
    registry: &str,
    key: &str,
    replace: bool,
) -> Result<TrustPinOutcome> {
    validate_registry_name(registry)?;
    let trusted = trusted_key_from_line(registry, key)?;

    if crate::dry_run::active() {
        return Ok(TrustPinOutcome {
            registry: registry.to_string(),
            trusted_key: trusted,
            replace,
            dry_run: true,
        });
    }

    let store = KeyStore::new(config.scope.trusted_keys_dirs());
    if replace {
        store.replace(&trusted)?;
    } else {
        store.store(&trusted)?;
    }

    Ok(TrustPinOutcome {
        registry: registry.to_string(),
        trusted_key: trusted,
        replace,
        dry_run: false,
    })
}

/// Lists pinned trusted keys for one registry or all configured registries.
///
/// # Errors
///
/// Returns an error if an explicit `registry` name is invalid.
pub fn trust_list(config: &ApmConfig, registry: Option<&str>) -> Result<Vec<RegistryTrustEntry>> {
    let store = KeyStore::new(config.scope.trusted_keys_dirs());
    let registries = match registry {
        Some(name) => {
            validate_registry_name(name)?;
            vec![name.to_string()]
        }
        None => config
            .registries
            .iter()
            .map(|(cfg, _)| cfg.name.clone())
            .collect(),
    };

    Ok(registries
        .into_iter()
        .map(|name| {
            let keys = store.lookup_all(&name);
            RegistryTrustEntry {
                registry: name,
                keys,
            }
        })
        .collect())
}

/// Removes pinned trusted keys for a registry (and masks any bootstrap key).
///
/// # Errors
///
/// Returns an error if `registry` is invalid or the key store cannot be updated.
pub fn trust_remove(config: &ApmConfig, registry: &str) -> Result<TrustRemoveOutcome> {
    validate_registry_name(registry)?;
    let store = KeyStore::new(config.scope.trusted_keys_dirs());
    let bootstrap_keys = config
        .find_registry(registry)
        .and_then(|(reg, _)| reg.signing.as_ref())
        .and_then(|signing| signing.public_key.clone())
        .into_iter()
        .collect::<Vec<_>>();

    if crate::dry_run::active() {
        let pinned = !store.lookup_all(registry).is_empty()
            || (!store.bootstrap_disabled(registry)? && !bootstrap_keys.is_empty());
        return Ok(TrustRemoveOutcome {
            registry: registry.to_string(),
            removed: pinned,
            dry_run: true,
        });
    }

    let removed = store.remove_with_bootstrap_keys(registry, &bootstrap_keys)?;
    Ok(TrustRemoveOutcome {
        registry: registry.to_string(),
        removed,
        dry_run: false,
    })
}
