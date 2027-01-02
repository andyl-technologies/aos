//! Current Native target admission and independently authenticated storage receipts.
//!
//! Native accepts bounded metadata only. Reviewed runtime acceptance, live SQL
//! authority and fresh physical guard readback all precede logical visibility.

use aos_hub_service::direct_upload::DirectUploadService;
use std::{
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context as _, Result, ensure};
use aos_hub_db::backend::CheckedStatement;
use aos_hub_db::db::Database;
use aos_hub_db::db::DirectBaselineRetention;
use aos_hub_db::db::DirectSqlOwner;
use aos_hub_db::db::DirectUploadSessionRecord;
use aos_hub_db::db::SurfaceTarget;
use aos_hub_db::db::WriteObjectIdentity;
use aos_hub_db::direct_upload::*;
use aos_hub_db::storage_work::StorageWorkKey;
use aos_hub_model::auth::jwt::Claims;
use aos_hub_model::auth::jwt::JwtKeys;
use aos_hub_service::service::RpcService;
use async_trait::async_trait;

mod acceptance;
mod reply_budget;
mod targets;
mod transport;

use acceptance::DeclarativeManagedR2Trust;

/// Configured Native runtime pinned to a declarative secret-free managed R2 profile.
pub struct NativeDirectUploadRuntime {
    worker_origin: String,
    executor_origin: String,
    deployment: String,
    storage_key: StorageWorkKey,
    guard_key: StorageWorkKey,
    trust: Arc<DeclarativeManagedR2Trust>,
    clock_uncertainty_seconds: u64,
}

impl NativeDirectUploadRuntime {
    /// Constructs a runtime from a declarative secret-free managed R2 profile.
    ///
    /// Native never holds the Worker's R2 S3 credentials; it validates every
    /// secret-free coordinate, private-stage policy commitment, and runtime
    /// ceiling against the Worker's signed capability reply on each invocation.
    ///
    /// `worker_origin` is the HTTPS endpoint Native calls for internal Worker
    /// endpoints (`/_internal/storage/v1/*`, i.e. `HUB_HYBRID_WORKER_URL`).
    /// `public_origin` is the canonical public HTTPS origin embedded in
    /// `DirectRequestContext.executor_public_origin` (`HUB_EXTERNAL_URL` /
    /// `HUB_DIRECT_UPLOAD_PUBLIC_ORIGIN`). They may be equal or distinct when
    /// a dedicated probe hostname is used.
    ///
    /// # Errors
    /// Returns an error for invalid origins, invalid or mismatched deployment
    /// identity, malformed profile coordinates, or reused broker/guard keys.
    pub fn from_managed_profile(
        worker_origin: &str,
        public_origin: &str,
        deployment: &str,
        storage_key: &[u8],
        guard_key: &[u8],
        profile: crate::cloudflare::HybridDirectUploadDeployConfig,
    ) -> Result<Self> {
        let canonical_worker = canonical_https_origin(worker_origin)?;
        let canonical_public = canonical_https_origin(public_origin)?;
        ensure!(
            valid_direct_identity(deployment) && storage_key != guard_key,
            "invalid direct Native runtime configuration"
        );
        let trust = DeclarativeManagedR2Trust::new(profile, deployment)?;
        let uncertainty = trust.clock_uncertainty_seconds();
        Ok(Self {
            worker_origin: canonical_worker,
            executor_origin: canonical_public,
            deployment: deployment.to_owned(),
            storage_key: StorageWorkKey::new(storage_key)?,
            guard_key: StorageWorkKey::new(guard_key)?,
            trust: Arc::new(trust),
            clock_uncertainty_seconds: uncertainty,
        })
    }
}

impl super::DirectUploadTransportFactory for NativeDirectUploadRuntime {
    fn build(
        &self,
        db: Arc<Database>,
        rpc: Arc<RpcService>,
        jwt_keys: JwtKeys,
        deployment: &str,
    ) -> Result<Arc<super::DirectUploadTransport>> {
        ensure!(
            deployment == self.deployment,
            "direct Native deployment changed"
        );
        let http = aos_http::client::build_client(
            &aos_http::client::HttpClientConfig::default()
                .with_redirect_policy(aos_http::client::RedirectPolicy::None)
                .with_timeout(Some(Duration::from_secs(30))),
        )?;
        let authority = NativeDirectUploadAuthority {
            db: Arc::clone(&db),
            rpc,
            worker_origin: self.worker_origin.clone(),
            executor_origin: self.executor_origin.clone(),
            deployment: self.deployment.clone(),
            storage_key: self.storage_key.clone(),
            guard_key: self.guard_key.clone(),
            trust: self.trust.clone(),
            http,
            clock_uncertainty_seconds: self.clock_uncertainty_seconds,
            discovery: Arc::new(tokio::sync::OnceCell::new()),
            publication_preparations: None,
            lookup_slots: Arc::new(tokio::sync::Semaphore::new(
                aos_hub_service::direct_upload::MAX_AUTHORITY_ITEM_CONCURRENCY,
            )),
        };
        let transport = super::DirectUploadTransport::new(
            DirectUploadService::new(db, Arc::new(authority)),
            jwt_keys,
            self.storage_key.clone(),
            self.deployment.clone(),
            self.executor_origin.clone(),
            self.clock_uncertainty_seconds,
        )?;
        // Inline pointer receipts are authenticated by the same independent
        // guard key as staged final receipts.
        Ok(Arc::new(
            transport.with_inline_guard_key(self.guard_key.clone())?,
        ))
    }

    fn managed_upload_origin(&self) -> Option<String> {
        self.trust.managed_upload_origin(&self.deployment)
    }
}

#[derive(Clone)]
struct NativeDirectUploadAuthority {
    db: Arc<Database>,
    rpc: Arc<RpcService>,
    worker_origin: String,
    executor_origin: String,
    deployment: String,
    storage_key: StorageWorkKey,
    guard_key: StorageWorkKey,
    trust: Arc<DeclarativeManagedR2Trust>,
    http: reqwest::Client,
    discovery: Arc<tokio::sync::OnceCell<transport::VerifiedDiscovery>>,
    publication_preparations: Option<Arc<super::native_targets::InvocationPublicationPreparations>>,
    lookup_slots: Arc<tokio::sync::Semaphore>,
    clock_uncertainty_seconds: u64,
}

#[async_trait]
impl DirectUploadAuthority for NativeDirectUploadAuthority {
    fn invocation(&self) -> Arc<dyn DirectUploadAuthority> {
        let mut scoped = self.clone();
        scoped.discovery = Arc::new(tokio::sync::OnceCell::new());
        scoped.publication_preparations = Some(Arc::new(
            super::native_targets::InvocationPublicationPreparations::default(),
        ));
        scoped.lookup_slots = Arc::new(tokio::sync::Semaphore::new(
            aos_hub_service::direct_upload::MAX_AUTHORITY_ITEM_CONCURRENCY,
        ));
        Arc::new(scoped)
    }

    fn current_time(&self) -> Result<i64> {
        Ok(i64::try_from(self.latest_now()?)?)
    }

    async fn capabilities(
        &self,
        claims: &Claims,
        target: &DirectCapabilitiesTarget,
        now: i64,
    ) -> Result<DirectUploadCapabilities> {
        self.resolve_capabilities(claims, target, now).await
    }

    async fn resolve_admission(
        &self,
        claims: &Claims,
        context: &DirectRequestContext,
        intent: &DirectUploadIntent,
        now: i64,
    ) -> Result<ResolvedDirectAdmission> {
        intent.validate()?;
        let actor = self.current_actor(claims).await?;
        let principal = actor.principal_id(&self.deployment)?;
        let session_id = deterministic_business_operation_id(
            &self.deployment,
            &principal,
            &intent.client_operation_id,
        )?;
        if let Some(original) = self
            .db
            .direct_upload_session(&self.deployment, &session_id)
            .await?
        {
            ensure!(
                original.admission.intent == *intent && original.admission.actor_slot == actor,
                "direct original operation conflicts"
            );
            if original.state == DirectSessionState::BlockedUnknown {
                return Err(anyhow::Error::new(DirectUploadRefusal {
                    code: DirectItemErrorCode::BlockedUnknown,
                })
                .context("direct original session outcome unknown"));
            }
            if !matches!(
                original.state,
                DirectSessionState::Committed | DirectSessionState::Aborted
            ) {
                if u64::try_from(now)? >= original.effective_deadline() {
                    return Err(anyhow::Error::new(DirectUploadRefusal {
                        code: DirectItemErrorCode::Expired,
                    })
                    .context("direct original admission expired"));
                }
                self.current_profiles(context, self.current_time()?).await?;
                self.ensure_new_effect_accounting(intent).await?;
            }
            self.authorize_session(
                claims,
                context,
                &original,
                DirectLogicalAction::Status,
                None,
                now,
            )
            .await?;
            return Ok(ResolvedDirectAdmission {
                authority_statements: self
                    .db
                    .direct_iam_statements(
                        claims,
                        &original.owner_scope_key,
                        target_permission(&original),
                        self.current_time()?,
                    )
                    .await?,
                admission: original.admission,
                owner_scope_key: original.owner_scope_key,
                owner: original.owner,
            });
        }

        let is_nonempty_publication =
            matches!(intent.target, DirectUploadTarget::PublicationObject { .. })
                && intent.byte_size.get() > 0;
        let mut target = if is_nonempty_publication {
            // Non-empty publication objects cannot fail the external empty-put
            // refusal below, so prepare directly in a single `resolve_target`
            // pass (which also checks object accounting eligibility and shares
            // publication-wide phase/lease preparation once per invocation)
            // before making any Worker discovery call.
            self.resolve_target(claims, &actor, intent, true, now)
                .await?
        } else {
            self.ensure_new_effect_accounting(intent).await?;
            self.resolve_target(claims, &actor, intent, false, now)
                .await?
        };
        let profiles = self.current_profiles(context, now).await?;
        let mut placements = Vec::new();
        for row in &target.placements {
            placements.push(
                self.resolve_placement(row, &target.path, intent, &profiles)
                    .await?,
            );
        }
        ensure!(
            !placements.is_empty() && placements.len() <= MAX_DIRECT_PLACEMENTS,
            "direct target has no bounded required placements"
        );
        ensure!(
            intent.byte_size.get() > 0
                || placements.iter().all(|placement| matches!(
                    placement.physical,
                    DirectPhysicalContext::DeploymentR2 { .. }
                )),
            DirectUploadRefusal {
                code: DirectItemErrorCode::Unsupported
            }
        );
        // Empty publication objects run pointer preparation only after the
        // physical plan proves no external empty put is requested.
        if !is_nonempty_publication && matches!(target.owner, targets::TargetOwner::Publication) {
            self.current_profiles(context, self.current_time()?).await?;
            let original_plan = placements.clone();
            target = self
                .resolve_target(claims, &actor, intent, true, self.current_time()?)
                .await?;
            placements.clear();
            for row in &target.placements {
                placements.push(
                    self.resolve_placement(row, &target.path, intent, &profiles)
                        .await?,
                );
            }
            ensure!(
                placements == original_plan,
                DirectUploadRefusal {
                    code: DirectItemErrorCode::Conflict
                }
            );
        }
        placements.sort_by_key(|item| item.placement_id);
        ensure!(
            !placements.is_empty() && placements.len() <= MAX_DIRECT_PLACEMENTS,
            "direct target has no bounded required placements"
        );
        let now = self.current_time()?;
        self.current_profiles(context, now).await?;
        let expires_at = WireInteger::new(u64::try_from(
            target
                .expires_at
                .min(now.saturating_add(super::DIRECT_UPLOAD_SESSION_TTL_SECONDS)),
        )?);
        let mut admission = DirectUploadAdmission {
            session_id: session_id.clone(),
            principal_id: principal,
            actor_slot: actor,
            intent: intent.clone(),
            logical_fingerprint: String::new(),
            expires_at,
            placements,
        };
        admission.logical_fingerprint = admission.fingerprint(&self.deployment)?;
        let owner = match target.owner {
            targets::TargetOwner::Cache(cache) => {
                ensure!(
                    admission.placements.len() == 1,
                    "cache direct writer must be singular"
                );
                let placement = &admission.placements[0];
                let ticket = if let Some(ticket) = self.db.cache_write_ticket(&session_id).await? {
                    ensure!(
                        ticket.cache_id == cache.id
                            && ticket.object_key == target.path
                            && ticket.declared_size == i64::try_from(intent.byte_size.get())?
                            && ticket.placement_id == i64::try_from(placement.placement_id.get())?,
                        "direct original cache ticket conflicts"
                    );
                    ticket
                } else {
                    let write_revision = self
                        .db
                        .binding_write_revision(
                            i64::try_from(placement.binding_id.get())?,
                            i64::try_from(placement.binding_write_revision.get())?,
                        )
                        .await?
                        .context("direct SQL writer revision absent")?;
                    self.db
                        .begin_cache_write_ticket(
                            &session_id,
                            cache.id,
                            i64::try_from(placement.placement_id.get())?,
                            i64::try_from(placement.placement_resource_version.get())?,
                            i64::try_from(placement.binding_write_revision.get())?,
                            write_revision.write_credential_generation,
                            &target.path,
                            i64::try_from(intent.byte_size.get())?,
                            "single",
                            cache.org_id,
                            0,
                            0,
                            i64::try_from(expires_at.get())?,
                            now,
                            None,
                            None,
                            None,
                            &[],
                        )
                        .await?
                };
                admission.expires_at = WireInteger::new(u64::try_from(ticket.expires_at)?);
                admission.logical_fingerprint = admission.fingerprint(&self.deployment)?;
                DirectSqlOwner::Cache {
                    cache_id: cache.id,
                    ticket_id: session_id,
                }
            }
            targets::TargetOwner::Publication => DirectSqlOwner::Publication,
            targets::TargetOwner::Oci(upload) => {
                self.db.reserve_direct_oci_source(&upload, now).await?;
                DirectSqlOwner::Oci
            }
        };
        // Revalidate signed owner and IAM after reservation awaits; publication
        // targets perform no reservation await and immediately build live SQL
        // IAM fences below.
        if !matches!(owner, DirectSqlOwner::Publication) {
            self.resolve_target(claims, &admission.actor_slot, intent, false, now)
                .await?;
        }
        let permission = if matches!(owner, DirectSqlOwner::Cache { .. }) {
            aos_hub_model::domain::Permission::RegistryConfigure
        } else {
            aos_hub_model::domain::Permission::Publish
        };
        let authority_statements = self
            .db
            .direct_iam_statements(claims, &target.scope, permission, self.current_time()?)
            .await?;
        Ok(ResolvedDirectAdmission {
            admission,
            owner_scope_key: target.scope,
            owner,
            authority_statements,
        })
    }

    async fn authorize_session(
        &self,
        claims: &Claims,
        context: &DirectRequestContext,
        record: &DirectUploadSessionRecord,
        action: DirectLogicalAction,
        metadata_phase: Option<DirectPositiveMetadataPhase>,
        now: i64,
    ) -> Result<()> {
        if metadata_phase == Some(DirectPositiveMetadataPhase::InlineCommit) {
            // An inline Visibility pointer has no staged session; require its
            // exact projected shape before re-checking current IAM and topology.
            ensure!(
                action == DirectLogicalAction::Complete
                    && record.state == DirectSessionState::Creating
                    && record.owner == DirectSqlOwner::Publication
                    && record.resource_version == WireInteger::new(1)
                    && record.final_dependency_phase == Some(DirectDependencyPhase::Visibility)
                    && matches!(
                        record.admission.intent.target,
                        DirectUploadTarget::PublicationObject { .. }
                    )
                    && record.admission.intent.dependency_phase
                        == DirectDependencyPhase::Visibility
                    && record.admission.intent.byte_size.get() <= MAX_DIRECT_INLINE_OBJECT_BYTES
                    && record.complete_intent.is_none()
                    && record.abort_intent.is_none()
                    && record.stage_evidence.is_none()
                    && record.baselines.is_empty()
                    && record.completion_evidence.is_none()
                    && record.final_guards.is_empty()
                    && record.promotion_deadline.is_none(),
                "direct inline commit original absent"
            );
        } else if matches!(
            record.state,
            DirectSessionState::Committed | DirectSessionState::Aborted
        ) || action == DirectLogicalAction::Abort
        {
            return Ok(());
        }
        let post_permit = matches!(
            record.state,
            DirectSessionState::Promoting | DirectSessionState::StagedVerified
        ) && record.complete_intent.is_some()
            && record.baselines.len() == record.admission.placements.len();
        if metadata_phase == Some(DirectPositiveMetadataPhase::Commit)
            || (metadata_phase == Some(DirectPositiveMetadataPhase::Freeze) && post_permit)
        {
            ensure!(
                action == DirectLogicalAction::Complete && post_permit,
                "direct held-positive metadata original absent"
            );
            let stage = record
                .stage_evidence
                .as_ref()
                .context("direct held-positive stage absent")?;
            stage.validate_against(&record.admission, &self.deployment)?;
            let recovering_positive = u64::try_from(now)? >= record.admission.expires_at.get();
            if recovering_positive {
                self.lookup_stage(context, record, stage, now).await?;
            }
            return Ok(());
        }

        let target = self
            .resolve_target(
                claims,
                &record.admission.actor_slot,
                &record.admission.intent,
                false,
                now,
            )
            .await?;
        ensure!(
            target.scope == record.owner_scope_key,
            "direct original target scope changed"
        );
        if action == DirectLogicalAction::Status {
            return Ok(());
        }
        if record.state == DirectSessionState::BlockedUnknown {
            return Err(anyhow::Error::new(DirectUploadRefusal {
                code: DirectItemErrorCode::BlockedUnknown,
            })
            .context("direct original session outcome unknown"));
        }
        if metadata_phase.is_none() && action == DirectLogicalAction::Complete {
            self.ensure_new_effect_accounting(&record.admission.intent)
                .await?;
        }
        // Unclosed uploads and inline pointers remain strictly bounded by
        // `admission.expires_at`. Once a client validly freezes `CompleteBatch`
        // before `admission.expires_at`, subsequent server-side verification
        // and promotion receive the bounded settlement grace window.
        let effective_deadline = if action == DirectLogicalAction::Complete
            && metadata_phase != Some(DirectPositiveMetadataPhase::InlineCommit)
            && record.complete_intent.is_some()
        {
            direct_upload_settlement_deadline(record.admission.expires_at.get())
        } else {
            record.admission.expires_at.get()
        };
        if u64::try_from(now)? >= effective_deadline {
            return Err(anyhow::Error::new(DirectUploadRefusal {
                code: DirectItemErrorCode::Expired,
            })
            .context("direct original admission expired"));
        }
        let profiles = self.current_profiles(context, now).await?;
        ensure!(
            target.placements.len() == record.admission.placements.len(),
            "direct required placement set changed"
        );
        for (row, original) in target.placements.iter().zip(&record.admission.placements) {
            let current = self
                .resolve_placement(row, &target.path, &record.admission.intent, &profiles)
                .await?;
            ensure!(
                current == *original,
                "direct immutable placement or profile changed"
            );
        }
        Ok(())
    }

    async fn verify_stage(
        &self,
        context: &DirectRequestContext,
        record: &DirectUploadSessionRecord,
        evidence: &DirectVerifiedStageEvidence,
        now: i64,
    ) -> Result<DirectDependencyPhase> {
        evidence.validate_against(&record.admission, &self.deployment)?;
        self.lookup_stage(context, record, evidence, now).await?;
        self.classify_stage(record, evidence).await
    }

    async fn prepare_baselines(
        &self,
        claims: &Claims,
        context: &DirectRequestContext,
        record: &DirectUploadSessionRecord,
        evidence: &[DirectDestinationBaselineEvidence],
        witnesses: &[DirectDestinationBaselineWitness],
        settled: &[DirectSettledPlacement],
        now: i64,
    ) -> Result<DirectBaselinePreparation> {
        use futures_util::{StreamExt as _, TryStreamExt as _, stream};
        use std::collections::BTreeSet;

        let complete = record
            .complete_intent
            .as_ref()
            .context("direct Complete original absent")?;
        if u64::try_from(now)?
            >= direct_upload_settlement_deadline(record.admission.expires_at.get())
        {
            return Err(anyhow::Error::new(DirectUploadRefusal {
                code: DirectItemErrorCode::Expired,
            })
            .context("direct baseline original expired"));
        }
        self.ensure_new_effect_accounting(&record.admission.intent)
            .await?;
        self.current_profiles(context, now).await?;
        ensure!(
            evidence.len() == witnesses.len()
                && evidence.len() + settled.len() == record.admission.placements.len(),
            "direct baseline and settled partition differs"
        );
        ensure!(
            settled.is_empty() || record.baselines.len() == record.admission.placements.len(),
            "direct partial promotion has no complete original baseline set"
        );
        let originals = if record.baselines.is_empty() {
            evidence.to_vec()
        } else {
            record.baselines.clone()
        };
        let mut selected = BTreeSet::new();
        let mut permissions = Vec::new();
        for (baseline, witness) in evidence.iter().zip(witnesses) {
            let placement_id = baseline.binding.placement.placement_id;
            let original = record
                .admission
                .placements
                .iter()
                .find(|item| item.placement_id == placement_id)
                .context("direct baseline destination differs")?;
            ensure!(
                selected.insert(placement_id),
                "duplicate direct destination"
            );
            ensure!(
                originals.iter().any(|item| item == baseline),
                "direct retained baseline changed"
            );
            baseline.binding.validate_for(
                &record.admission,
                complete,
                &self.deployment,
                &original.protected_profile_digest,
            )?;
            witness.validate_for(baseline, context, self.latest_now()?)?;
            self.trust.ensure_deployment(&self.deployment)?;
            permissions.push(DirectDestinationBaselinePermission {
                binding: baseline.binding.clone(),
                baseline_digest: baseline.fingerprint()?,
                witness_digest: witness.fingerprint()?,
                request_nonce: context.request_nonce.clone(),
                expires_at: WireInteger::new(
                    context.expires_at.get().min(witness.expires_at.get()),
                ),
            });
        }
        for item in settled {
            item.guard.validate_placement_for(
                &record.admission,
                complete,
                &item.evidence,
                &self.deployment,
            )?;
            ensure!(
                selected.insert(item.evidence.placement_id),
                "duplicate direct settled destination"
            );
            ensure!(
                originals
                    .iter()
                    .any(|baseline| baseline.binding == item.guard.reservation),
                "direct settled original reservation changed"
            );
        }
        let baseline_lookups = evidence
            .iter()
            .zip(witnesses)
            .map(|(baseline, witness)| {
                self.lookup_baseline(context, record, baseline, witness, now)
            })
            .collect::<Vec<_>>();
        stream::iter(baseline_lookups)
            .buffer_unordered(8)
            .try_collect::<Vec<_>>()
            .await?;
        let settled_lookups = settled
            .iter()
            .map(|item| self.lookup_final(context, record, &item.guard, now))
            .collect::<Vec<_>>();
        stream::iter(settled_lookups)
            .buffer_unordered(8)
            .try_collect::<Vec<_>>()
            .await?;

        let fresh_now = self.current_time()?;
        context.validate(
            &self.deployment,
            &self.executor_origin,
            u64::try_from(fresh_now)?,
        )?;
        for (baseline, witness) in evidence.iter().zip(witnesses) {
            witness.validate_for(baseline, context, u64::try_from(fresh_now)?)?;
        }
        let activation = if record.baselines.is_empty() {
            self.cache_baseline_activation(record, &originals, fresh_now)
                .await?
        } else {
            Vec::new()
        };
        let mut authority = self
            .db
            .direct_iam_statements(
                claims,
                &record.owner_scope_key,
                target_permission(record),
                fresh_now,
            )
            .await?;
        authority.extend(self.dependency_statements(record).await?);
        let deadline = witnesses
            .iter()
            .map(|witness| witness.expires_at.get())
            .chain(std::iter::once(context.expires_at.get()))
            .chain(std::iter::once(u64::try_from(claims.exp)?))
            .min()
            .context("direct baseline authority deadline absent")?;
        Ok(DirectBaselinePreparation {
            permissions,
            originals,
            witnessed: evidence
                .iter()
                .cloned()
                .zip(witnesses.iter().cloned())
                .collect(),
            authority_statements: authority,
            activation_statements: activation,
            deadline,
        })
    }

    async fn retain_baselines(
        &self,
        context: &DirectRequestContext,
        items: &[(&DirectUploadSessionRecord, &DirectBaselinePreparation)],
    ) -> Vec<Result<()>> {
        let mutation_now = match self.current_time() {
            Ok(now) => now,
            Err(error) => {
                return items
                    .iter()
                    .map(|_| Err(anyhow::anyhow!("{error:#}")))
                    .collect();
            }
        };

        // Every original is re-checked at one mutation instant. One that can
        // no longer retain is refused alone; the rest share transactions
        // bounded by the earliest deadline among them.
        let mut results: Vec<Option<Result<()>>> = items.iter().map(|_| None).collect();
        let mut retained = Vec::new();
        let mut remaining = u64::MAX;
        for (index, (record, preparation)) in items.iter().enumerate() {
            match self.baseline_mutation_check(context, preparation, mutation_now) {
                Ok(seconds) => {
                    remaining = remaining.min(seconds);
                    retained.push((index, *record, *preparation));
                }
                Err(error) => results[index] = Some(Err(error)),
            }
        }

        if !retained.is_empty() {
            let retentions: Vec<_> = retained
                .iter()
                .map(|(_, record, preparation)| DirectBaselineRetention {
                    record,
                    evidence: &preparation.originals,
                    authority_statements: preparation.authority_statements.clone(),
                    activation_statements: preparation.activation_statements.clone(),
                })
                .collect();
            let outcomes = tokio::time::timeout(
                Duration::from_secs(remaining),
                self.db.retain_direct_baselines_grouped(
                    &self.deployment,
                    &retentions,
                    mutation_now,
                ),
            )
            .await;
            match outcomes {
                Ok(outcomes) => {
                    for ((index, ..), outcome) in retained.iter().zip(outcomes) {
                        results[*index] = Some(outcome);
                    }
                }
                Err(_) => {
                    for (index, ..) in &retained {
                        results[*index] = Some(Err(anyhow::anyhow!(
                            "direct baseline SQL outcome unavailable at authority deadline"
                        )));
                    }
                }
            }
        }

        results
            .into_iter()
            .map(|result| {
                result.unwrap_or_else(|| Err(anyhow::anyhow!("direct baseline outcome absent")))
            })
            .collect()
    }

    async fn verify_final(
        &self,
        _claims: &Claims,
        context: &DirectRequestContext,
        record: &DirectUploadSessionRecord,
        evidence: &DirectCompletionEvidence,
        guards: &[DirectFinalGuardRecord],
        now: i64,
    ) -> Result<Vec<CheckedStatement>> {
        let complete = record
            .complete_intent
            .as_ref()
            .context("direct Complete original absent")?;
        ensure!(
            guards.len() == record.admission.placements.len(),
            "direct final guard set differs"
        );
        for (guard, placement) in guards.iter().zip(&record.admission.placements) {
            guard.validate_for(&record.admission, complete, evidence, &self.deployment)?;
            ensure!(
                guard.reservation.placement.placement_id == placement.placement_id,
                "direct final guard order differs"
            );
        }
        use futures_util::{StreamExt as _, TryStreamExt as _, stream};
        let lookups = guards
            .iter()
            .map(|guard| self.lookup_final(context, record, guard, now))
            .collect::<Vec<_>>();
        stream::iter(lookups)
            .buffer_unordered(8)
            .try_collect::<Vec<_>>()
            .await?;
        let fresh_now = self.current_time()?;
        context.validate(
            &self.deployment,
            &self.executor_origin,
            u64::try_from(fresh_now)?,
        )?;
        self.final_statements(record, evidence, fresh_now).await
    }

    async fn verify_abort(
        &self,
        _claims: &Claims,
        context: &DirectRequestContext,
        record: &DirectUploadSessionRecord,
        evidence: &DirectAbortEvidence,
        now: i64,
    ) -> Result<Vec<CheckedStatement>> {
        if evidence.outcome != DirectAbortOutcome::Aborted {
            return Ok(Vec::new());
        }
        self.lookup_authority(
            context,
            DirectAuthorityLookupOperation::Abort {
                admission: record.admission.clone(),
                abort: record
                    .abort_intent
                    .clone()
                    .context("direct Abort original absent")?,
                evidence: evidence.clone(),
            },
            now,
        )
        .await?;
        let fresh_now = self.current_time()?;
        context.validate(
            &self.deployment,
            &self.executor_origin,
            u64::try_from(fresh_now)?,
        )?;
        let mut statements = Vec::new();
        match &record.owner {
            DirectSqlOwner::Cache { ticket_id, .. } => {
                let ticket = self
                    .db
                    .cache_write_ticket(ticket_id)
                    .await?
                    .context("direct cache abort ticket absent")?;
                statements.extend(Database::abort_cache_write_ticket_statements(
                    ticket_id,
                    ticket.resource_version,
                    "aborted",
                    fresh_now,
                )?);
            }
            DirectSqlOwner::Oci => {
                let DirectUploadTarget::OciBlob { upload_id } = &record.admission.intent.target
                else {
                    anyhow::bail!("direct OCI abort original target differs");
                };
                let upload = self
                    .db
                    .direct_oci_upload_for_actor_recovery(
                        &self.deployment,
                        &record.admission.actor_slot,
                        upload_id,
                    )
                    .await?;
                statements.extend(Database::abort_direct_oci_upload_statements(
                    &upload, fresh_now,
                )?);
            }
            DirectSqlOwner::Publication => {}
        }
        Ok(statements)
    }
}

impl NativeDirectUploadAuthority {
    async fn current_actor(&self, claims: &Claims) -> Result<DirectActorSlot> {
        self.db
            .current_authenticated_actor(claims)
            .await?
            .ok_or_else(|| {
                anyhow::Error::new(DirectUploadRefusal {
                    code: DirectItemErrorCode::Denied,
                })
            })
    }

    /// Re-validates one prepared baseline retention at the mutation instant.
    ///
    /// Returns the seconds left before the original's earliest witness,
    /// context or credential deadline.
    fn baseline_mutation_check(
        &self,
        context: &DirectRequestContext,
        preparation: &DirectBaselinePreparation,
        mutation_now: i64,
    ) -> Result<u64> {
        let now = u64::try_from(mutation_now)?;
        context.validate(&self.deployment, &self.executor_origin, now)?;
        self.trust.ensure_deployment(&self.deployment)?;
        for (baseline, witness) in &preparation.witnessed {
            witness.validate_for(baseline, context, now)?;
        }
        preparation
            .deadline
            .checked_sub(now)
            .filter(|seconds| *seconds > 0)
            .context("direct baseline SQL authority expired")
    }

    fn latest_now(&self) -> Result<u64> {
        current_time()?
            .checked_add(self.clock_uncertainty_seconds)
            .context("direct qualified clock overflow")
    }

    async fn cache_baseline_activation(
        &self,
        record: &DirectUploadSessionRecord,
        baselines: &[DirectDestinationBaselineEvidence],
        now: i64,
    ) -> Result<Vec<CheckedStatement>> {
        let DirectSqlOwner::Cache {
            cache_id,
            ticket_id,
        } = &record.owner
        else {
            return Ok(Vec::new());
        };
        let cache = self
            .db
            .binary_cache_by_id(*cache_id)
            .await?
            .context("direct cache disappeared")?;
        let ticket = self
            .db
            .cache_write_ticket(ticket_id)
            .await?
            .context("direct cache ticket disappeared")?;
        ensure!(
            baselines.len() == 1 && ticket.state == "observing",
            "direct cache baseline activation conflicts"
        );
        let prior = match &baselines[0].state {
            DirectDestinationBaselineState::Missing {} => None,
            DirectDestinationBaselineState::Present {
                byte_size,
                sha256,
                etag,
                ..
            } => Some(WriteObjectIdentity {
                size: i64::try_from(byte_size.get())?,
                sha256: sha256.clone(),
                strong_etag: Some(etag.clone()),
            }),
        };
        let delta_bytes = if cache.org_id.is_some() {
            i64::try_from(record.admission.intent.byte_size.get())?
                - prior.as_ref().map_or(0, |item| item.size)
        } else {
            0
        };
        let delta_objects = i64::from(cache.org_id.is_some() && prior.is_none());
        Database::activate_direct_cache_write_ticket_statements(
            ticket_id,
            ticket.resource_version,
            cache.org_id,
            delta_bytes,
            delta_objects,
            prior.as_ref(),
            Some(&record.admission.intent.expected_sha256),
            now,
        )
    }
}

fn canonical_https_origin(raw: &str) -> Result<String> {
    let url = url::Url::parse(raw)?;
    ensure!(
        url.scheme() == "https"
            && url.host_str().is_some()
            && url.path() == "/"
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none(),
        "invalid direct Native runtime configuration"
    );
    Ok(url.origin().ascii_serialization())
}

fn current_time() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

fn target_permission(record: &DirectUploadSessionRecord) -> aos_hub_model::domain::Permission {
    if matches!(record.owner, DirectSqlOwner::Cache { .. }) {
        aos_hub_model::domain::Permission::RegistryConfigure
    } else {
        aos_hub_model::domain::Permission::Publish
    }
}

#[cfg(test)]
mod tests;

/// Reuses the external protected profile fixture for Native tests.
#[cfg(test)]
pub(crate) fn external_profile_fixture(
    binding: &aos_hub_db::db::BindingRecord,
) -> DirectProtectedProfile {
    acceptance::tests::external_profile_fixture(binding)
}
