//! Deterministic threshold signature-share aggregation for manifests and TUF roles.
//!
//! Verified co-signer shares are deduplicated by `key_id`, checked against the
//! request threshold, and sorted ascending by `key_id` so canonical envelopes
//! do not depend on share collection order.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Result, bail};

use crate::manifest::ManifestSignature;
use crate::signing::{TrustedEd25519Key, validate_trusted_ed25519_keys};
use crate::tuf::TufSignatureV1;

use super::{SignatureShareV1, SigningRequestV1, ThresholdArtifactKind, verify_share};

/// Verifies and aggregates threshold shares into deterministic [`ManifestSignature`]s.
///
/// Signatures are sorted ascending by `key_id` so the resulting canonical
/// manifest envelope is independent of share collection order.
///
/// # Errors
///
/// Returns an error when `request` is not a release-manifest request, any key
/// input is invalid, any share fails verification or names an unknown or
/// duplicate `key_id`, or fewer than `request.threshold` valid shares are
/// provided.
pub fn aggregate_manifest_signatures(
    request: &SigningRequestV1,
    shares: &[SignatureShareV1],
    trusted_keys: &[TrustedEd25519Key],
    identities: &BTreeMap<String, String>,
) -> Result<Vec<ManifestSignature>> {
    if request.artifact_kind != ThresholdArtifactKind::ReleaseManifest {
        bail!("expected a release-manifest signing request for manifest aggregation");
    }
    let verified = aggregate_verified_shares(request, shares, trusted_keys, identities)?;
    Ok(verified
        .into_iter()
        .map(|share| ManifestSignature {
            request: share.signer_request,
            response: share.signer_response,
        })
        .collect())
}

/// Verifies and aggregates threshold shares into deterministic [`TufSignatureV1`]s.
///
/// Signatures are sorted ascending by `key_id` so the resulting canonical TUF
/// envelope bytes (and therefore any downstream snapshot digest) are completely
/// independent of the order in which co-signer shares were collected.
///
/// # Errors
///
/// Returns an error when `request` is not a TUF signing request, any key input
/// is invalid, any share fails verification or names an unknown or duplicate
/// `key_id`, or fewer than `request.threshold` valid shares are provided.
pub fn aggregate_tuf_signatures(
    request: &SigningRequestV1,
    shares: &[SignatureShareV1],
    trusted_keys: &[TrustedEd25519Key],
    identities: &BTreeMap<String, String>,
) -> Result<Vec<TufSignatureV1>> {
    if request.artifact_kind == ThresholdArtifactKind::ReleaseManifest {
        bail!("expected a TUF signing request for TUF signature aggregation");
    }
    let verified = aggregate_verified_shares(request, shares, trusted_keys, identities)?;
    Ok(verified
        .into_iter()
        .map(|share| TufSignatureV1 {
            request: share.signer_request,
            response: share.signer_response,
        })
        .collect())
}

fn aggregate_verified_shares(
    request: &SigningRequestV1,
    shares: &[SignatureShareV1],
    trusted_keys: &[TrustedEd25519Key],
    identities: &BTreeMap<String, String>,
) -> Result<Vec<SignatureShareV1>> {
    request.validate()?;
    validate_trusted_ed25519_keys(trusted_keys)?;

    let key_map: BTreeMap<&str, &TrustedEd25519Key> = trusted_keys
        .iter()
        .map(|key| (key.key_id.as_str(), key))
        .collect();

    let mut seen = BTreeSet::new();
    let mut verified = Vec::with_capacity(shares.len());
    for share in shares {
        if !seen.insert(share.key_id.as_str()) {
            bail!(
                "duplicate signature share for key {} on {}",
                share.key_id,
                request.artifact_kind
            );
        }
        let trusted_key = key_map.get(share.key_id.as_str()).ok_or_else(|| {
            anyhow::anyhow!(
                "signature share key {} is absent from trusted keys for {}",
                share.key_id,
                request.artifact_kind
            )
        })?;
        let identity = identities.get(&share.key_id).ok_or_else(|| {
            anyhow::anyhow!(
                "signature share key {} lacks a pinned verification identity",
                share.key_id
            )
        })?;
        verify_share(request, share, trusted_key, identity)?;
        verified.push(share.clone());
    }

    if verified.len() < usize::from(request.threshold) {
        bail!(
            "{} requires at least {} verified signature share(s), found {}",
            request.artifact_kind,
            request.threshold,
            verified.len()
        );
    }

    verified.sort_by(|left, right| left.key_id.cmp(&right.key_id));
    Ok(verified)
}
