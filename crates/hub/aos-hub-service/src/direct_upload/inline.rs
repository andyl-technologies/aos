//! InlineAuthorize and InlineCommit over retained inline Visibility originals.
//!
//! An inline batch publishes small mutable pointers with two Native controls:
//!
//! ```text
//! InlineAuthorize { intents }  -> retained admissions + one signed permission per placement
//! InlineCommit { receipts }    -> committed statuses
//! ```
//!
//! Per-item reads, authority checks and receipt verification run concurrently
//! within [`MAX_AUTHORITY_ITEM_CONCURRENCY`]. Each phase then retains or
//! commits every eligible original of the request in one SQL transaction, so
//! a publication's pointer barrier and dependency locks run once per request.
//! Refusals are per item: Authorize names an item by its client operation and
//! Commit by its session.
//!
//! Every step replays exactly. An Authorize replay re-signs the condition
//! first retained for the original and never derives it again; a Commit
//! replay of a committed original confirms identical receipts and refuses
//! different ones.

use std::collections::{BTreeMap, BTreeSet};

use aos_hub_db::backend::CheckedStatement;
use aos_hub_db::db::{
    DirectInlineAuthorization, DirectInlineCommit, DirectInlineObjectRecord, DirectInlineState,
    DirectSqlOwner, direct_inline_receipts_match,
};
use aos_hub_db::storage_work::StorageWorkKey;
use aos_hub_model::domain::Permission;

use super::*;

/// Keys that authenticate inline permissions and guard receipts.
#[derive(Clone, Copy)]
pub struct DirectInlineKeys<'a> {
    /// Storage-work key that signs each Native permission.
    pub storage: &'a StorageWorkKey,
    /// Physical guard key that signed each submitted receipt.
    pub guard: &'a StorageWorkKey,
}

/// Marks a transient or deadline failure during inline dispatch where no
/// authentication refusal occurred and the caller may safely retry (`HTTP 503`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirectInlineUnavailable {
    /// The request's inline authority window expired before SQL outcomes were
    /// returned.
    DeadlineExceeded,
    /// A transient backend or clock lookup failed before authentication was
    /// refused.
    BackendUnavailable,
}

impl std::fmt::Display for DirectInlineUnavailable {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::DeadlineExceeded => {
                formatter.write_str("direct inline SQL outcome unavailable at authority deadline")
            }
            Self::BackendUnavailable => {
                formatter.write_str("direct inline authority backend unavailable")
            }
        }
    }
}

impl std::error::Error for DirectInlineUnavailable {}

/// One Authorize item after its per-item reads and authority checks.
enum InlineAuthorization {
    /// The original already committed; its status is returned unchanged.
    Committed(DirectInlineObjectRecord),
    /// The original is retained, or re-authorized, by the request transaction.
    Pending {
        record: DirectInlineObjectRecord,
        retained: bool,
        authority_statements: Vec<CheckedStatement>,
    },
}

/// One Commit original after receipt verification and authority checks.
enum InlineCommitment {
    /// The original already committed these exact receipts.
    Retained(DirectInlineObjectRecord),
    /// The original commits in the request transaction.
    Pending {
        record: DirectInlineObjectRecord,
        receipts: Vec<DirectInlineReceipt>,
        authority_statements: Vec<CheckedStatement>,
    },
}

/// Request-wide inputs every item of one inline phase shares.
struct InlineRequest<'a> {
    claims: &'a Claims,
    context: &'a DirectRequestContext,
    actor: &'a DirectActorSlot,
    principal: &'a str,
    authority: &'a dyn DirectUploadAuthority,
    keys: DirectInlineKeys<'a>,
    now: i64,
}

impl DirectUploadService {
    /// Dispatches one authenticated inline phase with per-item results.
    ///
    /// The transport verifies the inline signature, audience and private
    /// phase before calling this method. Current authentication is reloaded
    /// here, and every item is authorized against current IAM and topology.
    ///
    /// # Errors
    /// Returns an error for absent current authentication, an invalid
    /// envelope or time, duplicate items, or a request whose SQL outcome is
    /// unavailable at the request deadline.
    pub async fn dispatch_inline(
        &self,
        claims: &Claims,
        envelope: &DirectInlineRequestEnvelope,
        keys: DirectInlineKeys<'_>,
        now: i64,
    ) -> Result<DirectInlineLogicalReply> {
        Database::with_direct_dependency_plan_scope(
            self.dispatch_inline_inner(claims, envelope, keys, now),
        )
        .await
    }

    async fn dispatch_inline_inner(
        &self,
        claims: &Claims,
        envelope: &DirectInlineRequestEnvelope,
        keys: DirectInlineKeys<'_>,
        now: i64,
    ) -> Result<DirectInlineLogicalReply> {
        ensure!(now > 0, "direct inline current time invalid");
        let context = &envelope.context;
        context.validate(
            &context.deployment_id,
            &context.executor_public_origin,
            u64::try_from(now)?,
        )?;
        envelope.validate_transport(
            &context.public_method,
            &context.public_path,
            &context.public_authority,
            envelope.request.phase(),
        )?;
        let actor = self
            .db
            .current_authenticated_actor(claims)
            .await
            .map_err(|error| {
                tracing::warn!(error = ?error, "direct inline actor lookup failed");
                anyhow::Error::new(DirectInlineUnavailable::BackendUnavailable)
            })?
            .context("direct current authentication unavailable")?;
        let principal = actor.principal_id(&context.deployment_id)?;
        let authority = self.authority.invocation();
        let request = InlineRequest {
            claims,
            context,
            actor: &actor,
            principal: &principal,
            authority: authority.as_ref(),
            keys,
            now,
        };

        match &envelope.request {
            DirectInlineLogicalRequest::Authorize { intents } => {
                self.inline_authorize(&request, intents).await
            }
            DirectInlineLogicalRequest::Commit { receipts } => {
                self.inline_commit(&request, receipts).await
            }
        }
    }

    async fn inline_authorize(
        &self,
        request: &InlineRequest<'_>,
        intents: &[DirectUploadIntent],
    ) -> Result<DirectInlineLogicalReply> {
        let mut operations = BTreeSet::new();
        ensure!(
            intents
                .iter()
                .all(|intent| operations.insert(intent.client_operation_id.as_str())),
            "direct inline request repeats an item"
        );

        let work = intents
            .iter()
            .map(|intent| async move {
                (
                    intent,
                    self.prepare_inline_authorization(request, intent).await,
                )
            })
            .collect::<Vec<_>>();
        let prepared = stream::iter(work)
            .buffered(MAX_AUTHORITY_ITEM_CONCURRENCY)
            .collect::<Vec<_>>()
            .await;

        // Every pending original shares one shared-read transaction.
        let pending: Vec<_> = prepared
            .iter()
            .filter_map(|(_, result)| match result {
                Ok(InlineAuthorization::Pending {
                    record,
                    retained,
                    authority_statements,
                }) => Some(DirectInlineAuthorization {
                    record,
                    retained: *retained,
                    authority_statements: authority_statements.clone(),
                }),
                _ => None,
            })
            .collect();
        let outcomes = if pending.is_empty() {
            Vec::new()
        } else {
            let deployment = &request.context.deployment_id;
            let transaction =
                self.db
                    .authorize_direct_inline_objects(deployment, &pending, request.now);
            self.before_inline_deadline(request, transaction).await?
        };
        let now = self.refresh_inline_time(request)?;

        let mut outcomes = outcomes.into_iter();
        let mut reply = empty_reply();
        for (intent, result) in prepared {
            let result = match result {
                Ok(InlineAuthorization::Committed(record)) => record
                    .committed_status(&request.context.deployment_id)
                    .map(|status| reply.sessions.push(status)),
                Ok(InlineAuthorization::Pending { record, .. }) => match outcomes.next() {
                    Some(Ok(())) => {
                        inline_permissions(&record, request.context, request.keys.storage, now).map(
                            |permissions| {
                                reply.permissions.extend(permissions);
                                reply.admissions.push(record.admission);
                            },
                        )
                    }
                    Some(Err(error)) => Err(error),
                    None => Err(anyhow::anyhow!("direct inline SQL outcome absent")),
                },
                Err(error) => Err(error),
            };
            if let Err(error) = result {
                push_inline_error(&mut reply, &intent.client_operation_id, &error);
            }
        }
        Ok(reply)
    }

    /// Classifies one intent and prepares its retention or replay.
    async fn prepare_inline_authorization(
        &self,
        request: &InlineRequest<'_>,
        intent: &DirectUploadIntent,
    ) -> Result<InlineAuthorization> {
        inline_eligibility(intent)?;
        let deployment = &request.context.deployment_id;
        let session_id = deterministic_business_operation_id(
            deployment,
            request.principal,
            &intent.client_operation_id,
        )?;

        if let Some(record) = self
            .db
            .direct_inline_object(deployment, &session_id)
            .await?
        {
            return self
                .replay_inline_authorization(request, intent, record)
                .await;
        }
        // A staged original owns this operation; it must finish staged.
        ensure!(
            self.db
                .direct_upload_session(deployment, &session_id)
                .await?
                .is_none(),
            refusal(DirectItemErrorCode::Conflict)
        );

        let resolved = request
            .authority
            .resolve_admission(request.claims, request.context, intent, request.now)
            .await?;
        ensure!(
            !resolved.authority_statements.is_empty()
                && resolved.owner == DirectSqlOwner::Publication
                && resolved.admission.session_id == session_id
                && resolved.admission.intent == *intent
                && &resolved.admission.actor_slot == request.actor
                && resolved.admission.principal_id == request.principal,
            "direct inline resolved original mismatch"
        );
        // Managed and external destinations both take a conditional,
        // checksum-bound write. External targets advertise a one-byte
        // minimum object, so an empty pointer never publishes inline there.
        ensure!(
            resolved.admission.intent.byte_size.get() > 0
                || resolved
                    .admission
                    .placements
                    .iter()
                    .all(|placement| matches!(
                        placement.physical,
                        DirectPhysicalContext::DeploymentR2 { .. }
                    )),
            refusal(DirectItemErrorCode::StagedRequired)
        );
        let conditions = self
            .db
            .direct_inline_conditions(&resolved.admission)
            .await?
            .ok_or_else(|| anyhow::Error::new(refusal(DirectItemErrorCode::StagedRequired)))?;
        let now = self.refresh_time(request.claims, request.context, request.now)?;
        let record = DirectInlineObjectRecord::authorized(
            resolved.admission,
            resolved.owner_scope_key,
            conditions,
            now,
        )?;
        Ok(InlineAuthorization::Pending {
            record,
            retained: false,
            authority_statements: resolved.authority_statements,
        })
    }

    /// Re-authorizes a retained original without deriving its condition again.
    async fn replay_inline_authorization(
        &self,
        request: &InlineRequest<'_>,
        intent: &DirectUploadIntent,
        record: DirectInlineObjectRecord,
    ) -> Result<InlineAuthorization> {
        ensure!(
            record.admission.intent == *intent && &record.admission.actor_slot == request.actor,
            refusal(DirectItemErrorCode::Conflict)
        );
        let session = record.session_record();
        if record.state == DirectInlineState::Committed {
            request
                .authority
                .authorize_session(
                    request.claims,
                    request.context,
                    &session,
                    DirectLogicalAction::Status,
                    None,
                    request.now,
                )
                .await?;
            return Ok(InlineAuthorization::Committed(record));
        }

        // A permission cannot outlive its admission. An expired original is
        // published through the staged lifecycle, whose baseline observes
        // whatever an earlier inline write left at the destination.
        ensure!(
            u64::try_from(request.now)? < record.admission.expires_at.get(),
            refusal(DirectItemErrorCode::StagedRequired)
        );
        request
            .authority
            .authorize_session(
                request.claims,
                request.context,
                &session,
                DirectLogicalAction::Complete,
                None,
                request.now,
            )
            .await?;
        let now = self.refresh_time(request.claims, request.context, request.now)?;
        let authority_statements = self
            .db
            .direct_iam_statements(
                request.claims,
                &record.owner_scope_key,
                Permission::Publish,
                now,
            )
            .await?;
        Ok(InlineAuthorization::Pending {
            record,
            retained: true,
            authority_statements,
        })
    }

    async fn inline_commit(
        &self,
        request: &InlineRequest<'_>,
        receipts: &[DirectSignedInlineReceipt],
    ) -> Result<DirectInlineLogicalReply> {
        let originals = group_inline_receipts(receipts)?;
        let work = originals
            .iter()
            .map(|(session_id, signed)| async move {
                (
                    *session_id,
                    self.prepare_inline_commit(request, session_id, signed)
                        .await,
                )
            })
            .collect::<Vec<_>>();
        let prepared = stream::iter(work)
            .buffered(MAX_AUTHORITY_ITEM_CONCURRENCY)
            .collect::<Vec<_>>()
            .await;

        // Every pending original commits in one exclusive transaction.
        let pending: Vec<_> = prepared
            .iter()
            .filter_map(|(_, result)| match result {
                Ok(InlineCommitment::Pending {
                    record,
                    receipts,
                    authority_statements,
                }) => Some(DirectInlineCommit {
                    record,
                    receipts,
                    authority_statements: authority_statements.clone(),
                }),
                _ => None,
            })
            .collect();
        let outcomes = if pending.is_empty() {
            Vec::new()
        } else {
            let deployment = &request.context.deployment_id;
            let transaction =
                self.db
                    .commit_direct_inline_objects(deployment, &pending, request.now);
            self.before_inline_deadline(request, transaction).await?
        };
        // A SQL result never extends reply authority.
        let now = self.refresh_inline_time(request)?;

        let mut outcomes = outcomes.into_iter();
        let mut reply = empty_reply();
        for (session_id, result) in prepared {
            let committed = match result {
                Ok(InlineCommitment::Retained(record)) => Ok(record),
                Ok(InlineCommitment::Pending {
                    mut record,
                    receipts,
                    ..
                }) => match outcomes.next() {
                    Some(Ok(())) => {
                        record.state = DirectInlineState::Committed;
                        record.receipts = receipts;
                        record.committed_at = Some(now);
                        Ok(record)
                    }
                    Some(Err(error)) => Err(error),
                    None => Err(anyhow::anyhow!("direct inline SQL outcome absent")),
                },
                Err(error) => Err(error),
            };
            let status = committed
                .and_then(|record| record.committed_status(&request.context.deployment_id));
            match status {
                Ok(status) => reply.sessions.push(status),
                Err(error) => push_inline_error(&mut reply, session_id, &error),
            }
        }
        Ok(reply)
    }

    /// Verifies one original's receipts and prepares its commit or replay.
    async fn prepare_inline_commit(
        &self,
        request: &InlineRequest<'_>,
        session_id: &str,
        signed: &[&DirectSignedInlineReceipt],
    ) -> Result<InlineCommitment> {
        let deployment = &request.context.deployment_id;
        let record = self
            .db
            .direct_inline_object(deployment, session_id)
            .await?
            .context("direct inline original unavailable")?;
        ensure!(
            &record.admission.actor_slot == request.actor,
            refusal(DirectItemErrorCode::Denied)
        );
        let receipts =
            verified_inline_receipts(&record.admission, signed, request.keys.guard, deployment)?;

        if record.state == DirectInlineState::Committed {
            ensure!(
                direct_inline_receipts_match(&record.receipts, &receipts),
                refusal(DirectItemErrorCode::Conflict)
            );
            return Ok(InlineCommitment::Retained(record));
        }

        // The write already happened, so commit re-authorizes current IAM and
        // topology without charging a new provider effect.
        request
            .authority
            .authorize_session(
                request.claims,
                request.context,
                &record.session_record(),
                DirectLogicalAction::Complete,
                Some(DirectPositiveMetadataPhase::InlineCommit),
                request.now,
            )
            .await?;
        let now = self.refresh_time(request.claims, request.context, request.now)?;
        let authority_statements = self
            .db
            .direct_iam_statements(
                request.claims,
                &record.owner_scope_key,
                Permission::Publish,
                now,
            )
            .await?;
        Ok(InlineCommitment::Pending {
            record,
            receipts,
            authority_statements,
        })
    }

    /// Refreshes the qualified clock after entry validation, separating
    /// expired bearer claims (`401`) from elapsed request deadlines or clock
    /// faults (`503`).
    fn refresh_inline_time(&self, request: &InlineRequest<'_>) -> Result<i64> {
        let now = self.authority.current_time().map_err(|error| {
            tracing::warn!(error = ?error, "direct inline qualified clock unavailable");
            anyhow::Error::new(DirectInlineUnavailable::BackendUnavailable)
        })?;
        ensure!(
            now >= request.now,
            DirectInlineUnavailable::BackendUnavailable
        );
        ensure!(
            request.claims.iat <= now && now < request.claims.exp,
            DirectUploadRefusal {
                code: DirectItemErrorCode::Denied,
            }
        );
        request
            .context
            .validate(
                &request.context.deployment_id,
                &request.context.executor_public_origin,
                u64::try_from(now)?,
            )
            .map_err(|_| anyhow::Error::new(DirectInlineUnavailable::DeadlineExceeded))?;
        Ok(now)
    }

    /// Awaits one inline transaction within the request's authority window.
    ///
    /// The window ends at the earlier of the signed context and credential
    /// expiry. Cancellation asserts nothing about the SQL outcome; an exact
    /// replay resolves a transaction whose reply was lost.
    async fn before_inline_deadline<F>(
        &self,
        request: &InlineRequest<'_>,
        transaction: F,
    ) -> Result<Vec<Result<()>>>
    where
        F: std::future::Future<Output = Vec<Result<()>>>,
    {
        let now = self.refresh_inline_time(request)?;
        let expires_at = request
            .context
            .expires_at
            .get()
            .min(u64::try_from(request.claims.exp)?);
        let remaining = expires_at
            .checked_sub(u64::try_from(now)?)
            .filter(|seconds| *seconds > 0)
            .ok_or_else(|| anyhow::Error::new(DirectInlineUnavailable::DeadlineExceeded))?;
        let deadline = aos_hub_model::clock::sleep(std::time::Duration::from_secs(remaining));
        futures_util::pin_mut!(transaction, deadline);
        match futures_util::future::select(transaction, deadline).await {
            futures_util::future::Either::Left((outcomes, _)) => Ok(outcomes),
            futures_util::future::Either::Right(((), _)) => Err(anyhow::Error::new(
                DirectInlineUnavailable::DeadlineExceeded,
            )),
        }
    }
}

/// Refuses an intent the inline path cannot publish.
///
/// A malformed declaration is invalid. A well-formed declaration that is not
/// a bounded Visibility publication object takes the staged lifecycle.
fn inline_eligibility(intent: &DirectUploadIntent) -> Result<()> {
    ensure!(
        intent.validate().is_ok(),
        refusal(DirectItemErrorCode::Invalid)
    );
    ensure!(
        matches!(intent.target, DirectUploadTarget::PublicationObject { .. })
            && intent.dependency_phase == DirectDependencyPhase::Visibility
            && intent.byte_size.get() <= MAX_DIRECT_INLINE_OBJECT_BYTES,
        refusal(DirectItemErrorCode::StagedRequired)
    );
    Ok(())
}

/// Groups receipts by original, in first-appearance order.
///
/// # Errors
/// Returns an error when the request names more originals than one inline
/// batch may carry.
fn group_inline_receipts(
    receipts: &[DirectSignedInlineReceipt],
) -> Result<Vec<(&str, Vec<&DirectSignedInlineReceipt>)>> {
    let mut positions = BTreeMap::new();
    let mut originals: Vec<(&str, Vec<&DirectSignedInlineReceipt>)> = Vec::new();
    for signed in receipts {
        let session_id = signed.receipt.session.session_id.as_str();
        let position = *positions.entry(session_id).or_insert_with(|| {
            originals.push((session_id, Vec::new()));
            originals.len() - 1
        });
        originals[position].1.push(signed);
    }
    ensure!(
        originals.len() <= MAX_DIRECT_INLINE_ITEMS,
        "direct inline commit names too many originals"
    );
    Ok(originals)
}

/// Authenticates one original's receipts and orders them by placement.
///
/// Exactly one receipt must name each required placement, and every receipt
/// must be guard-signed and bound to this exact admission and declaration.
fn verified_inline_receipts(
    admission: &DirectUploadAdmission,
    signed: &[&DirectSignedInlineReceipt],
    guard: &StorageWorkKey,
    deployment: &str,
) -> Result<Vec<DirectInlineReceipt>> {
    let invalid = || anyhow::Error::new(refusal(DirectItemErrorCode::Invalid));
    let mut receipts = Vec::with_capacity(signed.len());
    for item in signed {
        let receipt = item.verify(guard).map_err(|_| invalid())?;
        receipt
            .validate_for(admission, deployment)
            .map_err(|_| invalid())?;
        receipts.push(receipt.clone());
    }

    let mut ordered = Vec::with_capacity(admission.placements.len());
    for placement in &admission.placements {
        let mut matching = receipts
            .iter()
            .filter(|receipt| receipt.placement_id == placement.placement_id);
        let (Some(receipt), None) = (matching.next(), matching.next()) else {
            return Err(invalid());
        };
        ordered.push(receipt.clone());
    }
    ensure!(ordered.len() == receipts.len(), invalid());
    Ok(ordered)
}

/// Signs one permission per required placement with the retained condition.
///
/// A permission expires with the request window and the admission horizon.
fn inline_permissions(
    record: &DirectInlineObjectRecord,
    context: &DirectRequestContext,
    storage: &StorageWorkKey,
    now: i64,
) -> Result<Vec<DirectSignedInlinePermission>> {
    let admission = &record.admission;
    let admission_digest = direct_inline_admission_digest(admission)?;
    let expires_at = WireInteger::new(context.expires_at.get().min(admission.expires_at.get()));
    let session = DirectSessionRef {
        session_id: admission.session_id.clone(),
        logical_fingerprint: admission.logical_fingerprint.clone(),
    };

    admission
        .placements
        .iter()
        .map(|placement| {
            let condition = record
                .condition(placement.placement_id)
                .context("direct inline retained condition absent")?
                .clone();
            let permission = DirectInlinePermission {
                deployment_id: context.deployment_id.clone(),
                session: session.clone(),
                client_operation_id: admission.intent.client_operation_id.clone(),
                admission_digest: admission_digest.clone(),
                placement_id: placement.placement_id,
                condition,
                expires_at,
            };
            permission.validate(&context.deployment_id, u64::try_from(now)?)?;
            permission.validate_for(admission)?;
            permission.sign(storage)
        })
        .collect()
}

fn refusal(code: DirectItemErrorCode) -> DirectUploadRefusal {
    DirectUploadRefusal { code }
}

fn empty_reply() -> DirectInlineLogicalReply {
    DirectInlineLogicalReply {
        admissions: Vec::new(),
        permissions: Vec::new(),
        sessions: Vec::new(),
        errors: Vec::new(),
    }
}

fn push_inline_error(reply: &mut DirectInlineLogicalReply, item_id: &str, error: &anyhow::Error) {
    let code = match error
        .chain()
        .find_map(|cause| cause.downcast_ref::<DirectUploadRefusal>())
    {
        Some(refusal) => refusal.code,
        None => {
            let code = DirectItemErrorCode::Unavailable;
            tracing::warn!(
                item_id,
                code = ?code,
                error = %format!("{error:#}"),
                "direct inline item failed with unexpected error"
            );
            code
        }
    };
    reply.errors.push(DirectItemError {
        item_id: item_id.to_owned(),
        code,
    });
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests;
