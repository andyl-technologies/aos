//! Emulated inline pointer publication through the broker's own guard turns.
//!
//! In production, Native's InlineAuthorize returns each pointer's admission
//! and individually signed permission, and InlineCommit records the guard
//! receipts in SQL. An emulated Worker has no Native SQL, so this action stands
//! in for exactly those two controls: it mints the admissions and permissions
//! Native would issue, with the `absent` destination condition of a fresh key,
//! and returns the receipts instead of committing them. Everything between is
//! the production path:
//!
//! ```text
//! accepted runtime (QualifiedConfig) -> isolated original -> admissions
//! fixture permissions (storage-work key, condition absent)   <- InlineAuthorize
//! batch byte checks -> plan::admit -> bounded guard turns -> conditional PUTs
//! guard receipts re-verified with the guard key               -> InlineCommit
//! ```
//!
//! Final keys stay in the run's isolated qualification namespace. The action
//! refuses outside `do-e2e` builds, because no hosted Worker may mint Native
//! permissions with the storage-work key.

use std::cell::Cell;

use anyhow::{ensure, Result};
use aos_hub_db::direct_upload::*;
use aos_hub_db::storage_work::StorageWorkKey;
use serde::Serialize;
use worker::Env;

use super::fixture::{self, Material};
use super::protocol::{Control, InlinePointer, Original, Provider};
use crate::direct_guard::inline::checks;
use crate::direct_upload::config::{self, QualifiedConfig};
use crate::direct_upload::inline::{self as broker_inline, plan};
use crate::direct_upload::{journal, provider_capacity};

/// One positively applied placement write.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Applied {
    object_id: String,
    placement_id: WireInteger,
    final_etag: String,
}

/// One pointer the broker refused, with its public item code.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Refused {
    object_id: String,
    code: DirectItemErrorCode,
}

/// Signed result of one inline control.
///
/// The provider observations bracket the guard turns in this isolate, so
/// `providerAfter.peakActive` is the highest provider occupancy any request
/// reached while this batch was publishing.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Published {
    kind: &'static str,
    applied: Vec<Applied>,
    refused: Vec<Refused>,
    publish_millis: WireInteger,
    provider_before: provider_capacity::Observation,
    provider_after: provider_capacity::Observation,
}

/// Publishes one bounded batch of fresh pointers and reports every outcome.
///
/// A refusal is logged with the phase it reached, never its error text.
///
/// # Errors
/// Returns an error outside the emulator, for a changed source or script, an
/// absent or mismatched acceptance, an unusable isolated original, a body
/// that differs from its declaration, or a receipt that fails verification.
pub(super) async fn execute(
    control: &Control,
    env: &Env,
    provider: &Provider,
    pointers: &[InlinePointer],
) -> Result<serde_json::Value> {
    let phase = Cell::new("runtime");
    match publish(control, env, provider, pointers, &phase).await {
        Ok(published) => Ok(serde_json::to_value(published)?),
        Err(error) => {
            worker::console_error!("direct_inline_qualification_refused phase={}", phase.get());
            Err(error)
        }
    }
}

async fn publish(
    control: &Control,
    env: &Env,
    provider: &Provider,
    pointers: &[InlinePointer],
    phase: &Cell<&'static str>,
) -> Result<Published> {
    ensure!(
        cfg!(feature = "do-e2e"),
        "isolated inline publication is emulator-only"
    );
    ensure!(
        control.source_digest == fixture::source()?
            && control.script_version == config::runtime_script_version(env)?,
        "qualification current source or script changed"
    );

    // The same signed acceptance every broker request and guard turn loads.
    phase.set("acceptance");
    let qualified = QualifiedConfig::load(env).await?;

    phase.set("original");
    let plans = pointers.iter().map(InlinePointer::plan).collect::<Vec<_>>();
    let original = fixture::original(env, control, provider, &plans).await?;
    let deployment = original.deployment_id.clone();
    let protected = protected_digest(&original, &qualified)?;
    let admissions = plans
        .iter()
        .map(|plan| admission(&original, plan, &deployment, &protected))
        .collect::<Result<Vec<_>>>()?;
    let context = context(env, control, &deployment, &qualified)?;

    phase.set("authorize");
    let native_key = StorageWorkKey::new(env.secret("HUB_STORAGE_WORK_KEY")?.to_string())?;
    let reply = authorize(&native_key, &deployment, admissions, context.expires_at)?;
    let batch = DirectInlineBatch {
        operation_id: control.nonce.clone(),
        items: reply
            .admissions
            .iter()
            .zip(pointers)
            .map(|(admission, pointer)| DirectInlineObject {
                intent: admission.intent.clone(),
                body: pointer.body.clone(),
            })
            .collect(),
    };
    // As in the broker, every body is hashed before any guard turn.
    batch.validate()?;
    let declared = batch
        .items
        .iter()
        .map(|item| &item.intent)
        .collect::<Vec<_>>();
    let mut response = plan::response(batch.operation_id.clone(), &reply.errors);
    let admitted = plan::admit(
        &declared,
        &reply,
        &native_key,
        &deployment,
        qualified.latest_now()?,
        &mut response,
    );

    phase.set("publish");
    let provider_before = provider_capacity::observation();
    let interval = provider_capacity::observe_interval()?;
    let started = worker::Date::now().as_millis();
    let receipts =
        broker_inline::publish(env, &qualified, &context, &batch, &admitted, &mut response).await;
    let publish_millis = worker::Date::now().as_millis().saturating_sub(started);
    let provider_after = interval.finish();

    // The guard transport already accepted each receipt; checking again here
    // keeps the evidence independent of that internal step.
    phase.set("receipts");
    let guard_key = StorageWorkKey::new(env.secret("HUB_DIRECT_UPLOAD_GUARD_KEY")?.to_string())?;
    let mut applied = Vec::new();
    for (committing, signed) in &receipts {
        let index = position(&reply.admissions, committing.session_id)?;
        for receipt in signed {
            let placement_id = receipt.receipt.placement_id;
            let permission = reply
                .permissions
                .iter()
                .find(|permission| {
                    permission.permission.session.session_id == committing.session_id
                        && permission.permission.placement_id == placement_id
                })
                .ok_or_else(|| anyhow::anyhow!("qualification inline permission absent"))?;
            checks::accept_receipt(
                receipt,
                &guard_key,
                &reply.admissions[index],
                permission,
                &deployment,
            )?;
            applied.push(Applied {
                object_id: pointers[index].object_id.clone(),
                placement_id,
                final_etag: receipt.receipt.final_etag.clone(),
            });
        }
    }

    let refused = response
        .errors
        .iter()
        .map(|error| {
            let index = reply
                .admissions
                .iter()
                .position(|admission| {
                    admission.intent.client_operation_id == error.item_id
                        || admission.session_id == error.item_id
                })
                .ok_or_else(|| anyhow::anyhow!("qualification inline refusal unattributed"))?;
            Ok(Refused {
                object_id: pointers[index].object_id.clone(),
                code: error.code,
            })
        })
        .collect::<Result<Vec<_>>>()?;

    Ok(Published {
        kind: "inline_published",
        applied,
        refused,
        publish_millis: WireInteger::new(publish_millis),
        provider_before,
        provider_after,
    })
}

/// Commits the accepted external profile exactly as Native pins placements.
fn protected_digest(original: &Original, qualified: &QualifiedConfig) -> Result<String> {
    let Material::External { profile } = &original.material else {
        anyhow::bail!("qualification inline material must be external");
    };
    DirectProtectedProfile::external(profile.as_ref().clone(), qualified.runtime.clone())?.digest()
}

/// Builds the isolated admission of one pointer under the accepted profile.
///
/// The staged fixture commits its own material digest; an inline guard turn
/// instead checks the placement against the accepted protected profile, as it
/// does for every admission Native issues.
fn admission(
    original: &Original,
    plan: &super::protocol::ObjectPlan,
    deployment: &str,
    protected: &str,
) -> Result<DirectUploadAdmission> {
    let mut admission = fixture::admission(original, plan, deployment)?;
    for placement in &mut admission.placements {
        placement.protected_profile_digest = protected.to_owned();
    }
    admission.logical_fingerprint = admission.fingerprint(deployment)?;
    admission.validate(deployment)?;
    Ok(admission)
}

/// Opens the public inline request context bounded by the control's window.
fn context(
    env: &Env,
    control: &Control,
    deployment: &str,
    qualified: &QualifiedConfig,
) -> Result<DirectRequestContext> {
    let issued = WireInteger::new(fixture::now()?);
    let origin = env.var("HUB_DIRECT_UPLOAD_PUBLIC_ORIGIN")?.to_string();
    let context = DirectRequestContext {
        deployment_id: deployment.to_owned(),
        public_authority: url::Url::parse(&origin)?.authority().to_owned(),
        executor_public_origin: origin.clone(),
        foreground: DirectForegroundBudget {
            invocation_id: control.nonce.clone(),
            issued_at: issued,
            expires_at: control.expires_at,
        },
        request_nonce: control.nonce.clone(),
        request_body_sha256: journal::digest(control)?,
        public_method: "POST".into(),
        public_path: DIRECT_INLINE_PUBLIC_PATH.into(),
        issued_at: issued,
        expires_at: control.expires_at,
    };
    context.validate(deployment, &origin, qualified.latest_now()?)?;
    Ok(context)
}

/// Mints the InlineAuthorize reply Native would return for fresh keys.
///
/// Each placement receives one permission signed with the storage-work key
/// under the permission domain, expiring with the request window.
fn authorize(
    key: &StorageWorkKey,
    deployment: &str,
    admissions: Vec<DirectUploadAdmission>,
    expires_at: WireInteger,
) -> Result<DirectInlineLogicalReply> {
    let mut permissions = Vec::new();
    for admission in &admissions {
        let admission_digest = direct_inline_admission_digest(admission)?;
        for placement in &admission.placements {
            let permission = DirectInlinePermission {
                deployment_id: deployment.to_owned(),
                session: DirectSessionRef {
                    session_id: admission.session_id.clone(),
                    logical_fingerprint: admission.logical_fingerprint.clone(),
                },
                client_operation_id: admission.intent.client_operation_id.clone(),
                admission_digest: admission_digest.clone(),
                placement_id: placement.placement_id,
                condition: DirectInlineCondition::Absent {},
                expires_at: WireInteger::new(expires_at.get().min(admission.expires_at.get())),
            };
            permissions.push(permission.sign(key)?);
        }
    }
    Ok(DirectInlineLogicalReply {
        admissions,
        permissions,
        sessions: Vec::new(),
        errors: Vec::new(),
    })
}

fn position(admissions: &[DirectUploadAdmission], session_id: &str) -> Result<usize> {
    admissions
        .iter()
        .position(|admission| admission.session_id == session_id)
        .ok_or_else(|| anyhow::anyhow!("qualification inline receipt names another session"))
}
