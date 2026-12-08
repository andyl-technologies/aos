//! Local external-signer execution for single-operator TUF metadata sets.
//!
//! Signs `targets`, delegated release-class metadata, and `snapshot` through
//! the configured external signer process using unique nonces, then verifies
//! the resulting immutable TUF set before persisting it atomically.

use std::collections::BTreeSet;
use std::time::Duration;

use anyhow::{Context as _, Result, bail};
use aos_release_coordinator::signer::ExternalSigner;
use aos_release_format::canonical;
use aos_release_format::digest::Sha256Digest;
use aos_release_format::plan::ReleasePlan;
use aos_release_format::signing::{
    SIGNING_REQUEST_DOMAIN, SignatureAlgorithm, SigningContext, SigningOperation, SigningRequest,
    TrustedEd25519Key,
};
use aos_release_format::tuf::{
    ImmutableTufSetV1, TufEnvelopeV1, TufReleaseExpectation, TufRole, TufRootTrust,
    TufSignatureV1, immutable_snapshot_metadata, metadata_signing_digest, verify_immutable_set,
};
use serde::Serialize;

use super::keys::role_keys;
use super::{LoadedTufContext, emit_tuf_result, persist_set};
use crate::options::ReleaseTufArgs;

struct LocalSigningContext<'a> {
    plan: &'a ReleasePlan,
    plan_digest: Sha256Digest,
    manifest_digest: Sha256Digest,
    external: &'a ExternalSigner,
}

pub(super) async fn run_local_signing(
    args: &ReleaseTufArgs,
    ctx: LoadedTufContext,
    printer: &aos_cli_ui::output::Printer,
) -> Result<()> {
    let targets_keys = role_keys(
        &ctx.root.signed,
        &ctx.plan,
        TufRole::Targets,
        &args.targets_keys,
    )?;
    let delegated_keys = role_keys(
        &ctx.root.signed,
        &ctx.plan,
        ctx.delegated_role,
        &args.delegated_keys,
    )?;
    let snapshot_keys = role_keys(
        &ctx.root.signed,
        &ctx.plan,
        TufRole::Snapshot,
        &args.snapshot_keys,
    )?;
    let external = ExternalSigner::resolve(
        args.signer_executable.as_deref(),
        args.signer_config.as_deref(),
        Duration::from_secs(args.signer_timeout_seconds),
    )?;
    let signing_ctx = LocalSigningContext {
        plan: &ctx.plan,
        plan_digest: ctx.plan_digest,
        manifest_digest: ctx.manifest_payload_digest,
        external: &external,
    };
    let mut nonces = BTreeSet::new();

    let targets = sign_metadata(
        ctx.targets_unsigned,
        TufRole::Targets,
        &targets_keys,
        &signing_ctx,
        &mut nonces,
    )
    .await?;
    let delegated = sign_metadata(
        ctx.delegated_unsigned,
        ctx.delegated_role,
        &delegated_keys,
        &signing_ctx,
        &mut nonces,
    )
    .await?;
    let snapshot_unsigned = immutable_snapshot_metadata(
        &ctx.plan.registry,
        args.snapshot_version,
        args.snapshot_expires.clone(),
        &ctx.root,
        &targets,
        &delegated,
    )?;
    let snapshot = sign_metadata(
        snapshot_unsigned,
        TufRole::Snapshot,
        &snapshot_keys,
        &signing_ctx,
        &mut nonces,
    )
    .await?;
    let set = ImmutableTufSetV1 {
        root: ctx.root,
        targets,
        delegated,
        snapshot,
    };
    let root_trust = TufRootTrust {
        keys: &ctx.trusted_root_keys,
        threshold: args.trusted_root_threshold,
    };
    verify_immutable_set(
        &set,
        &root_trust,
        ctx.previous_root.as_ref(),
        ctx.now,
        &TufReleaseExpectation {
            registry: &ctx.plan.registry,
            release_id: &ctx.plan.release_id,
            release_class: ctx.plan.release_class,
            manifest_digest: ctx.manifest_envelope_digest,
        },
    )?;

    persist_set(&args.output, &ctx.root_bytes, &set)?;
    emit_tuf_result(
        printer,
        &ctx.summary_release_id,
        &ctx.plan.release_id,
        ctx.delegated_role,
        ctx.manifest_envelope_digest,
        &set,
        &args.output,
    )
}

async fn sign_metadata<T: Serialize + Clone>(
    signed: T,
    role: TufRole,
    keys: &[(TrustedEd25519Key, String, String)],
    ctx: &LocalSigningContext<'_>,
    nonces: &mut BTreeSet<String>,
) -> Result<TufEnvelopeV1<T>> {
    let payload = canonical::to_vec(&signed)?;
    let payload_digest = metadata_signing_digest(role, &signed)?;
    let mut signatures = Vec::with_capacity(keys.len());
    for (key, identity, provider_revision) in keys {
        let nonce = fresh_nonce(nonces)?;
        let request = SigningRequest {
            schema_version: SIGNING_REQUEST_DOMAIN.to_string(),
            request_id: format!("tuf-{}-{}", role.as_str(), &nonce[..20]),
            nonce,
            registry: ctx.plan.registry.clone(),
            release_id: ctx.plan.release_id.clone(),
            plan_digest: ctx.plan_digest,
            manifest_digest: Some(ctx.manifest_digest),
            role: role.signer_role(),
            key_id: key.key_id.clone(),
            provider_revision: provider_revision.clone(),
            algorithm: SignatureAlgorithm::Ed25519,
            operation: SigningOperation::SignPayload,
            context: SigningContext::Tuf {
                metadata_role: role.as_str().to_string(),
                metadata_version: metadata_version(&signed)?,
            },
            payload_digest,
            approval_policy_digest: ctx.plan.restricted_operator_policy_digest,
        };
        let response = ctx
            .external
            .sign_ed25519(&request, &payload, key, identity)
            .await?;
        signatures.push(TufSignatureV1 { request, response });
    }
    Ok(TufEnvelopeV1 { signed, signatures })
}

pub(super) fn metadata_version<T: Serialize>(metadata: &T) -> Result<u64> {
    let value = serde_json::to_value(metadata)?;
    value
        .get("version")
        .and_then(serde_json::Value::as_u64)
        .context("TUF metadata has no integer version")
}

fn fresh_nonce(seen: &mut BTreeSet<String>) -> Result<String> {
    for _ in 0..8 {
        let nonce = hex::encode(rand::random::<[u8; 32]>());
        if seen.insert(nonce.clone()) {
            return Ok(nonce);
        }
    }
    bail!("could not allocate a unique TUF signer nonce")
}
