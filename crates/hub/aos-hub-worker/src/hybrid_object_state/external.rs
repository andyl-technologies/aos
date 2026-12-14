//! Prerequisite journal contract for mutations of approved external objects.
//!
//! This module has no provider dispatch or production route. External DELETE
//! remains disabled. Integration must supply an authenticated, persisted
//! authority admission and hold the object's DO gate across each call.
//! Credentials belong only to request-local effect closures, never this journal.
//! Neither unknown effects nor receipts expire automatically.

use anyhow::{Result, bail, ensure};
use aos_hub_db::storage_authority::control::StorageAuthorityObjectScope;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

/// Describes an exact provider address whose alias relationship was approved.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg(test)]
pub(crate) struct ExternalCoordinates {
    /// Canonical HTTPS origin, without credentials, path, query or fragment.
    pub origin: String,
    /// Provider bucket, independent of logical binding and credential revisions.
    pub bucket: String,
}

#[cfg(test)]
impl ExternalCoordinates {
    fn validate(&self) -> Result<()> {
        let parsed = url::Url::parse(&self.origin)?;
        ensure!(
            parsed.scheme() == "https"
                && parsed.host_str().is_some()
                && parsed.username().is_empty()
                && parsed.password().is_none()
                && parsed.path() == "/"
                && parsed.query().is_none()
                && parsed.fragment().is_none()
                && parsed.as_str() == self.origin,
            "external storage origin is not canonical HTTPS"
        );
        ensure!(
            !self.bucket.is_empty()
                && self.bucket.len() <= 255
                && self.bucket.bytes().all(|byte| {
                    byte.is_ascii_lowercase()
                        || byte.is_ascii_digit()
                        || matches!(byte, b'-' | b'.')
                }),
            "external storage bucket is malformed"
        );
        Ok(())
    }
}

/// Declares aliases independently verified to identify one physical bucket.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg(test)]
pub(crate) struct ApprovedExternalNamespace {
    /// Permanent authority ID retained while the physical storage can be reused.
    pub authority_id: String,
    /// Exact approved addresses; DNS similarity and matching credentials are insufficient.
    pub aliases: Vec<ExternalCoordinates>,
}

/// Resolves provider addresses using authenticated operator or SQL approvals.
#[cfg(test)]
pub(crate) struct ExternalAuthorityMap {
    entries: Vec<ApprovedExternalNamespace>,
}

#[cfg(test)]
impl ExternalAuthorityMap {
    /// Validates previously authenticated, persisted namespace approvals.
    ///
    /// Authentication and provider ownership/alias evidence are prerequisites;
    /// structural validation cannot establish either. This constructor must not
    /// receive an authority label or alias list from an ordinary work request.
    /// Approval changes must preserve historical mappings and drain admitted
    /// operations before revocation. Initial integration must reject unproven
    /// aliases rather than manufacture separate authorities for them.
    ///
    /// # Errors
    /// Returns an error for malformed, duplicate or conflicting approvals.
    pub(crate) fn from_verified_entries(entries: Vec<ApprovedExternalNamespace>) -> Result<Self> {
        let mut authority_ids = std::collections::BTreeSet::new();
        let mut coordinates = std::collections::BTreeSet::new();
        for entry in &entries {
            ensure!(
                valid_id(&entry.authority_id),
                "invalid external storage authority ID"
            );
            ensure!(
                authority_ids.insert(entry.authority_id.clone()),
                "duplicate authority ID"
            );
            ensure!(
                !entry.aliases.is_empty(),
                "external authority has no approved address"
            );
            for alias in &entry.aliases {
                alias.validate()?;
                ensure!(
                    coordinates.insert((alias.origin.clone(), alias.bucket.clone())),
                    "external address has duplicate or conflicting authority approvals"
                );
            }
        }
        Ok(Self { entries })
    }

    /// Resolves the approved bucket and joins all prefixes into one physical key.
    ///
    /// Binding IDs, credential generations and publication revisions are absent
    /// deliberately. Prefixes are part of the key, not separate guard authorities.
    ///
    /// # Errors
    /// Returns an error for unapproved coordinates or a noncanonical key.
    pub(crate) fn scope(
        &self,
        coordinates: &ExternalCoordinates,
        binding_prefix: &str,
        placement_prefix: &str,
        path: &str,
    ) -> Result<ExternalObjectScope> {
        coordinates.validate()?;
        ensure!(
            valid_path(binding_prefix, true),
            "invalid external binding prefix"
        );
        ensure!(
            valid_path(placement_prefix, true),
            "invalid external placement prefix"
        );
        ensure!(valid_path(path, false), "invalid external object path");
        let approved = self
            .entries
            .iter()
            .find(|entry| entry.aliases.contains(coordinates))
            .ok_or_else(|| anyhow::anyhow!("external storage address has no approved authority"))?;
        let key = [binding_prefix, placement_prefix, path]
            .into_iter()
            .filter(|part| !part.is_empty())
            .collect::<Vec<_>>()
            .join("/");
        ensure!(key.len() <= 2048, "external object key exceeds its limit");
        ExternalObjectScope::from_verified_scope(
            StorageAuthorityObjectScope {
                guard_namespace_id: "test-fixture/actual-namespace".into(),
                physical_authority_id:
                    aos_hub_db::storage_authority::PhysicalStorageAuthorityId::parse(
                        approved.authority_id.clone(),
                    )?,
                full_key: key,
            },
            "test-fixture/actual-namespace",
        )
    }
}

/// Pins one journal to the shared, approved permanent full-key scope.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub(crate) struct ExternalObjectScope(StorageAuthorityObjectScope);

impl ExternalObjectScope {
    /// Checks an independently admitted scope against actual runtime configuration.
    ///
    /// This is a structural adapter, not proof of root approval or fresh admission.
    /// The addressed object DO must establish both before provider dispatch.
    ///
    /// # Errors
    /// Returns an error for a changed namespace or noncanonical full key.
    pub(crate) fn from_verified_scope(
        scope: StorageAuthorityObjectScope,
        configured_namespace: &str,
    ) -> Result<Self> {
        ensure!(
            scope.guard_namespace_id == configured_namespace,
            "external object namespace differs from runtime configuration"
        );
        scope.guard_name()?;
        Ok(Self(scope))
    }

    /// Borrows the actual configured immutable namespace identity.
    pub(crate) fn namespace(&self) -> &str {
        &self.0.guard_namespace_id
    }

    /// Returns the permanent physical authority shared by approved aliases.
    pub(crate) fn authority_id(&self) -> &str {
        self.0.physical_authority_id.as_str()
    }

    /// Returns the exact provider key, including every physical prefix.
    pub(crate) fn key(&self) -> &str {
        &self.0.full_key
    }

    /// Computes the canonical shared addressed guard name.
    ///
    /// # Errors
    /// Returns an error for a malformed scope or failed canonical encoding.
    pub(crate) fn guard_name(&self) -> Result<String> {
        self.0.guard_name()
    }
}

/// Contains only nonsecret inputs that determine one visible provider effect.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum ExternalEffect {
    /// Binds metadata or probe PUT bytes without persisting the body.
    Put {
        /// SHA-256 computed from the exact dispatched body.
        sha256: String,
        /// Exact dispatched body length.
        size: u64,
    },
    /// Binds the exact provider upload and canonical completion payload digest.
    CompleteMultipart {
        /// Exact provider upload identifier.
        upload_id: String,
        /// SHA-256 of the validated ordered completion parts payload.
        parts_sha256: String,
    },
    /// Removes a service-owned probe under its separately validated path scope.
    DeleteProbe,
    /// Reserves the reviewed action contract; first dispatch remains disabled.
    ConditionalDelete {
        /// Existing nonsecret fingerprint of the frozen reviewed SQL action.
        action_fingerprint: String,
        /// Exact reviewed strong provider condition.
        etag: String,
    },
}

/// Freezes replay identity without request IDs, leases or secret material.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ExternalMutation {
    scope: ExternalObjectScope,
    operation_id: String,
    effect: ExternalEffect,
    fingerprint: String,
}

impl ExternalMutation {
    /// Returns the operation identity used for the journal's receipt key.
    pub(crate) fn operation_id(&self) -> &str {
        &self.operation_id
    }

    /// Returns the pinned physical scope used to address the journal.
    pub(crate) fn scope(&self) -> &ExternalObjectScope {
        &self.scope
    }

    /// Returns the nonsecret effect metadata checked by provider adapters.
    pub(crate) fn effect(&self) -> &ExternalEffect {
        &self.effect
    }

    /// Captures the stable effect identity before provider dispatch.
    ///
    /// Callers must obtain PUT digests from the exact dispatched bytes and
    /// completion digests from the validated upload/parts payload. A retained
    /// SQL action, never a transient claim token, supplies deletion identity.
    ///
    /// # Errors
    /// Returns an error for malformed effect metadata or operation identity.
    pub(crate) fn new(
        scope: ExternalObjectScope,
        operation_id: &str,
        effect: ExternalEffect,
    ) -> Result<Self> {
        scope.guard_name()?;
        ensure!(valid_id(operation_id), "invalid external operation ID");
        match &effect {
            ExternalEffect::Put { sha256, .. } => {
                ensure!(valid_digest(sha256), "invalid PUT digest")
            }
            ExternalEffect::CompleteMultipart {
                upload_id,
                parts_sha256,
            } => {
                ensure!(
                    !upload_id.is_empty()
                        && upload_id.len() <= 2048
                        && !upload_id.chars().any(char::is_control),
                    "invalid external upload identity"
                );
                ensure!(valid_digest(parts_sha256), "invalid completion digest");
            }
            ExternalEffect::ConditionalDelete {
                action_fingerprint,
                etag,
            } => {
                ensure!(
                    valid_digest(action_fingerprint),
                    "invalid reviewed action fingerprint"
                );
                ensure!(
                    etag.len() <= 1024
                        && aos_hub_model::delivery_http::strong_if_match_etag(etag).is_ok(),
                    "invalid reviewed delete condition"
                );
            }
            ExternalEffect::DeleteProbe => ensure!(
                scope
                    .key()
                    .split('/')
                    .collect::<Vec<_>>()
                    .windows(2)
                    .any(|parts| { parts == [".aos-internal", "conditional-delete-probes"] }),
                "external probe deletion is outside its reserved namespace"
            ),
        }
        let encoded = serde_json::to_vec(&(&scope, &effect))?;
        Ok(Self {
            scope,
            operation_id: operation_id.into(),
            effect,
            fingerprint: hex::encode(Sha256::digest(encoded)),
        })
    }
}

/// Records a settled provider response; transport errors are never outcomes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum ExternalOutcome {
    /// The provider acknowledged the exact PUT payload.
    PutAcknowledged,
    /// The provider acknowledged visible completion of the exact upload.
    MultipartCompleted {
        /// Strong ETag from the completion acknowledgement, not a later HEAD.
        etag: String,
    },
    /// The provider acknowledged removal of the service-owned probe key.
    ProbeDeleted,
    /// The provider acknowledged the exact atomic reviewed delete condition.
    ConditionalDeleteAcknowledged {
        /// Strong condition accepted by the provider.
        etag: String,
    },
    /// The provider conclusively reported absence for the exact deletion.
    NotFound,
    /// The provider rejected the reviewed condition without deleting an object.
    PreconditionFailed,
    /// Retains a provider-defined rejection that conclusively caused no effect.
    ///
    /// An adapter must have qualified the provider's negative acknowledgement
    /// semantics. A generic HTTP error, proxy response or timeout is insufficient.
    Rejected {
        /// Conclusive no-effect rejection category, excluding response details.
        class: ExternalRejection,
    },
    /// Settled conclusively as not performed (e.g., undispatched crash recovery
    /// or bounded read-back absence after `dispatch_lag`), freeing the key
    /// while preserving a durable receipt for the original `operation_id`.
    NotPerformed,
}

/// Bounds nonsecret classes of conclusive provider rejection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ExternalRejection {
    /// The actual provider refused the operation's authorization before effects.
    AuthorizationDenied,
    /// The actual provider rejected its request before any visible effect.
    InvalidRequest,
}

/// Retains exact effect identity and terminal response indefinitely.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ExternalReceipt {
    mutation: ExternalMutation,
    outcome: ExternalOutcome,
    /// Monotonic guard attempt number allocated for this mutation (`EFF-3`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    attempt: Option<u64>,
    /// Monotonic guard incarnation observed after committing this mutation (`EFF-6`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    incarnation: Option<u64>,
}

impl ExternalReceipt {
    /// Returns the frozen intent whose receipt may clear a matching fence.
    pub(crate) fn mutation(&self) -> &ExternalMutation {
        &self.mutation
    }

    /// Returns the exact terminal evidence retained for replay.
    pub(crate) fn outcome(&self) -> &ExternalOutcome {
        &self.outcome
    }

    /// Returns the monotonic guard attempt number recorded with this receipt, if any.
    pub(crate) fn attempt(&self) -> Option<u64> {
        self.attempt
    }

    /// Returns the monotonic guard incarnation recorded with this receipt, if any.
    pub(crate) fn incarnation(&self) -> Option<u64> {
        self.incarnation
    }
}

/// Supplies durable storage while the caller holds the physical object's DO gate.
///
/// Writes must acknowledge durability before returning. `clear_pending` must
/// delete only the matching intent, and any storage failure must propagate.
/// Receipts are keyed by operation ID inside the pinned scope. Neither secrets,
/// request bodies nor provider signed URLs may be persisted by an adapter.
pub(crate) trait ExternalJournal {
    /// Loads the scope permanently pinned to this addressed journal.
    ///
    /// # Errors
    /// Returns an error for unavailable storage or malformed persisted identity.
    async fn scope(&mut self) -> Result<Option<ExternalObjectScope>>;

    /// Durably pins the initially empty journal to its addressed scope.
    ///
    /// # Errors
    /// Returns an error for conflicting scope or failed durable persistence.
    async fn pin_scope(&mut self, scope: &ExternalObjectScope) -> Result<()>;

    /// Loads any provider effect whose settlement is still unknown.
    ///
    /// # Errors
    /// Returns an error for unavailable storage or malformed persisted intent.
    async fn pending(&mut self) -> Result<Option<ExternalMutation>>;

    /// Loads terminal evidence by operation ID within the pinned scope.
    ///
    /// # Errors
    /// Returns an error for unavailable storage or malformed persisted evidence.
    async fn receipt(&mut self, operation_id: &str) -> Result<Option<ExternalReceipt>>;

    /// Durably records the exact intent before any provider effect.
    ///
    /// # Errors
    /// Returns an error for an existing intent or failed durable persistence.
    async fn write_pending(&mut self, mutation: &ExternalMutation) -> Result<()>;

    /// Durably records the exact terminal acknowledgement before unlocking.
    ///
    /// # Errors
    /// Returns an error for conflicting evidence or failed durable persistence.
    async fn write_receipt(&mut self, receipt: &ExternalReceipt) -> Result<()>;

    /// Clears only the intent matching its already persisted terminal receipt.
    ///
    /// # Errors
    /// Returns an error for missing receipt, different intent or failed persistence.
    async fn clear_pending(&mut self, mutation: &ExternalMutation) -> Result<()>;

    /// Clears a pending intent that failed strictly BEFORE any provider request
    /// was dispatched.
    ///
    /// Implementations must refuse to clear any intent that has already been
    /// marked dispatched.
    ///
    /// # Errors
    /// Returns an error when the pending intent differs or storage fails.
    async fn clear_undispatched_pending(&mut self, mutation: &ExternalMutation) -> Result<()> {
        self.clear_pending(mutation).await
    }

    /// Returns the dispatch stage and optional Unix dispatch timestamp of the
    /// currently pending intent, defaulting fail-closed to dispatched without a
    /// timestamp for journals that do not persist dispatch metadata.
    ///
    /// # Errors
    /// Returns an error for unavailable storage.
    async fn pending_stage(&mut self) -> Result<Option<(super::DispatchStage, Option<i64>)>> {
        Ok(self
            .pending()
            .await?
            .map(|_| (super::DispatchStage::Dispatched, None)))
    }

    /// Allocates the next strictly monotonic attempt number for a newly
    /// admitted mutation (`EFF-3`). Journals that do not persist attempt
    /// counters return `Ok(None)`.
    ///
    /// # Errors
    /// Returns an error if durable counter persistence fails.
    async fn allocate_attempt(&mut self) -> Result<Option<u64>> {
        Ok(None)
    }

    /// Returns the monotonic attempt number associated with the currently
    /// pending intent, if recorded (`EFF-3`).
    ///
    /// # Errors
    /// Returns an error for unavailable storage.
    async fn pending_attempt(&mut self) -> Result<Option<u64>> {
        Ok(None)
    }

    /// Advances and returns the guard's monotonic incarnation counter after a
    /// committed visible provider mutation (`EFF-6`). Journals that do not
    /// persist incarnation counters return `Ok(None)`.
    ///
    /// # Errors
    /// Returns an error if durable counter persistence fails.
    async fn advance_incarnation(&mut self) -> Result<Option<u64>> {
        Ok(None)
    }
}

/// Maximum read-back probes performed during one bounded settlement attempt.
pub(crate) const MAX_READBACK_SETTLEMENT_ATTEMPTS: usize = 4;

/// Distinguishes a pre-dispatch refusal (safe to roll back without fencing)
/// from a post-dispatch or indeterminate provider failure (must stay fenced).
#[derive(Debug)]
pub(crate) enum ExternalDispatchFailure {
    /// Failed before any provider network request was initiated.
    PreDispatch(anyhow::Error),
    /// Failed after provider dispatch began; provider outcome is unknown.
    Unknown(anyhow::Error),
}

/// Verified read-back observation returned while settling an unknown intent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ExternalReadback {
    /// Full-object read-back verified exact PUT digest and size at the key.
    VerifiedPut {
        sha256: String,
        size: u64,
        /// Monotonic guard attempt stamp observed on `x-amz-meta-aos-guard-attempt`
        /// metadata (`EFF-3`).
        guard_attempt: Option<u64>,
    },
    /// Full-object read-back verified the completed multipart object and strong ETag.
    VerifiedMultipart {
        etag: String,
        matched_verified_content: bool,
        /// Monotonic guard attempt stamp observed on `x-amz-meta-aos-guard-attempt`
        /// metadata (`EFF-3`).
        guard_attempt: Option<u64>,
    },
    /// Provider conclusively reported a terminal outcome compatible with the effect.
    ConclusiveOutcome(ExternalOutcome),
    /// Provider HEAD observed absence at the key.
    ///
    /// Absence settles a pending write as [`ExternalOutcome::NotPerformed`]
    /// (or a pending probe delete as [`ExternalOutcome::ProbeDeleted`]) ONLY
    /// once the bounded `dispatch_lag` has elapsed since `dispatched_at`.
    Absent,
    /// Read-back could not prove whether the dispatched operation succeeded.
    Indeterminate,
}

/// Repairs a stale `pending` fence when a terminal receipt for `pending`
/// ALREADY exists in storage (recovering cleanly from a crash between
/// `write_receipt` and `clear_pending` without fencing unrelated operations).
async fn repair_pending<J: ExternalJournal>(journal: &mut J) -> Result<()> {
    if let Some(pending) = journal.pending().await?
        && let Some(receipt) = journal.receipt(pending.operation_id()).await?
    {
        ensure!(
            receipt.mutation == pending,
            "external pending intent disagrees with retained receipt"
        );
        validate_outcome(&pending.effect, &receipt.outcome)?;
        journal.clear_pending(&pending).await?;
    }
    Ok(())
}

/// Executes an external mutation with an explicit pre-dispatch boundary.
///
/// Unlike [`mutate`], if `effect` returns [`ExternalDispatchFailure::PreDispatch`]
/// (proving no provider I/O was started), the pending marker is cleared cleanly
/// so the key is not permanently bricked. Any [`ExternalDispatchFailure::Unknown`]
/// leaves the pending fence intact until settled.
///
/// # Errors
/// Returns an error for identity changes, unknown outcomes, disabled DELETE,
/// incompatible provider evidence, or journal/provider failure.
pub(crate) async fn mutate_with_dispatch_mark<J, F, Fut>(
    journal: &mut J,
    mutation: &ExternalMutation,
    effect: F,
) -> Result<ExternalOutcome>
where
    J: ExternalJournal,
    F: FnOnce() -> Fut,
    Fut:
        std::future::Future<Output = std::result::Result<ExternalOutcome, ExternalDispatchFailure>>,
{
    mutate_with_attempt(journal, mutation, |_| effect()).await
}

/// Executes an external mutation with an explicit pre-dispatch boundary and
/// supplies the allocated monotonic guard attempt number (`EFF-3`) to `effect`
/// so external S3 PUT and multipart-create calls stamp
/// `x-amz-meta-aos-guard-attempt`.
///
/// # Errors
/// Returns an error for identity changes, unknown outcomes, disabled DELETE,
/// incompatible provider evidence, or journal/provider failure.
pub(crate) async fn mutate_with_attempt<J, F, Fut>(
    journal: &mut J,
    mutation: &ExternalMutation,
    effect: F,
) -> Result<ExternalOutcome>
where
    J: ExternalJournal,
    F: FnOnce(Option<u64>) -> Fut,
    Fut:
        std::future::Future<Output = std::result::Result<ExternalOutcome, ExternalDispatchFailure>>,
{
    pin(journal, &mutation.scope).await?;
    repair_pending(journal).await?;
    if let Some(receipt) = journal.receipt(&mutation.operation_id).await? {
        ensure!(
            receipt.mutation == *mutation,
            "external operation changed scope or payload"
        );
        validate_outcome(&mutation.effect, &receipt.outcome)?;
        if journal.pending().await?.as_ref() == Some(mutation) {
            journal.clear_pending(mutation).await?;
        }
        return Ok(receipt.outcome);
    }
    ensure!(
        journal.pending().await?.is_none(),
        "external mutation outcome is unknown; provider settlement is required"
    );
    ensure!(
        !matches!(mutation.effect, ExternalEffect::ConditionalDelete { .. }),
        "external conditional DELETE dispatch is not qualified"
    );

    let attempt = journal.allocate_attempt().await?;
    journal.write_pending(mutation).await?;
    let outcome = match effect(attempt).await {
        Ok(outcome) => outcome,
        Err(ExternalDispatchFailure::PreDispatch(error)) => {
            journal.clear_undispatched_pending(mutation).await?;
            return Err(error);
        }
        Err(ExternalDispatchFailure::Unknown(error)) => return Err(error),
    };
    validate_outcome(&mutation.effect, &outcome)?;
    let incarnation = if outcome_mutates_provider(&outcome) {
        journal.advance_incarnation().await?
    } else {
        None
    };
    journal
        .write_receipt(&ExternalReceipt {
            mutation: mutation.clone(),
            outcome: outcome.clone(),
            attempt,
            incarnation,
        })
        .await?;
    journal.clear_pending(mutation).await?;
    Ok(outcome)
}

fn outcome_mutates_provider(outcome: &ExternalOutcome) -> bool {
    matches!(
        outcome,
        ExternalOutcome::PutAcknowledged
            | ExternalOutcome::MultipartCompleted { .. }
            | ExternalOutcome::ProbeDeleted
            | ExternalOutcome::ConditionalDeleteAcknowledged { .. }
    )
}

/// Attempts bounded read-back settlement of an unknown pending external intent
/// using the default [`DEFAULT_DISPATCH_LAG_SECS`](super::DEFAULT_DISPATCH_LAG_SECS)
/// wait.
///
/// # Errors
/// Returns an error for invalid attempt bounds, scope/pending mismatch,
/// invalid ETag/outcome evidence, or journal/probe failure.
pub(crate) async fn settle_unknown_by_readback<J, F, Fut>(
    journal: &mut J,
    mutation: &ExternalMutation,
    max_attempts: usize,
    readback: F,
) -> Result<Option<ExternalOutcome>>
where
    J: ExternalJournal,
    F: FnMut(usize) -> Fut,
    Fut: std::future::Future<Output = Result<ExternalReadback>>,
{
    settle_unknown_by_readback_at(
        journal,
        mutation,
        max_attempts,
        aos_hub_model::clock::now_unix_secs(),
        super::DEFAULT_DISPATCH_LAG_SECS,
        readback,
    )
    .await
}

/// Attempts bounded read-back settlement of an unknown pending external intent
/// at clock `now` enforcing `dispatch_lag_secs` before absence settlement.
///
/// Probes `readback` at most `max_attempts` times (bounded by
/// [`MAX_READBACK_SETTLEMENT_ATTEMPTS`]). An undispatched `Reserved` intent
/// settles immediately with a durable [`ExternalOutcome::NotPerformed`] receipt.
/// Only exact verified read-back proof, post-lag absence, or a conclusive
/// compatible provider outcome records a receipt and clears the fence.
///
/// # Errors
/// Returns an error for invalid attempt bounds, scope/pending mismatch,
/// invalid ETag/outcome evidence, or journal/probe failure.
pub(crate) async fn settle_unknown_by_readback_at<J, F, Fut>(
    journal: &mut J,
    mutation: &ExternalMutation,
    max_attempts: usize,
    now: i64,
    dispatch_lag_secs: i64,
    mut readback: F,
) -> Result<Option<ExternalOutcome>>
where
    J: ExternalJournal,
    F: FnMut(usize) -> Fut,
    Fut: std::future::Future<Output = Result<ExternalReadback>>,
{
    ensure!(
        (1..=MAX_READBACK_SETTLEMENT_ATTEMPTS).contains(&max_attempts),
        "external readback settlement attempt bound is invalid"
    );
    pin(journal, &mutation.scope).await?;
    repair_pending(journal).await?;
    if let Some(receipt) = journal.receipt(&mutation.operation_id).await? {
        ensure!(
            receipt.mutation == *mutation,
            "external operation changed scope or payload"
        );
        validate_outcome(&mutation.effect, &receipt.outcome)?;
        if journal.pending().await?.as_ref() == Some(mutation) {
            journal.clear_pending(mutation).await?;
        }
        return Ok(Some(receipt.outcome));
    }
    ensure!(
        journal.pending().await?.as_ref() == Some(mutation),
        "external unknown settlement requires a matching pending intent"
    );

    let stage_info = journal.pending_stage().await?;
    let pending_attempt = journal.pending_attempt().await?;
    if matches!(stage_info, Some((super::DispatchStage::Reserved, _))) {
        let outcome = ExternalOutcome::NotPerformed;
        journal
            .write_receipt(&ExternalReceipt {
                mutation: mutation.clone(),
                outcome: outcome.clone(),
                attempt: pending_attempt,
                incarnation: None,
            })
            .await?;
        journal.clear_pending(mutation).await?;
        return Ok(Some(outcome));
    }
    let lag_elapsed = matches!(
        stage_info,
        Some((super::DispatchStage::Dispatched, Some(ts)))
            if now.saturating_sub(ts) >= dispatch_lag_secs
    );

    for attempt in 0..max_attempts {
        let settled = match (readback(attempt).await?, &mutation.effect) {
            (
                ExternalReadback::VerifiedPut {
                    sha256,
                    size,
                    guard_attempt,
                },
                ExternalEffect::Put {
                    sha256: expected_sha256,
                    size: expected_size,
                },
            ) if sha256 == *expected_sha256
                && size == *expected_size
                && pending_attempt.is_none_or(|expected| guard_attempt == Some(expected)) =>
            {
                Some(ExternalOutcome::PutAcknowledged)
            }
            (
                ExternalReadback::VerifiedMultipart {
                    etag,
                    matched_verified_content: true,
                    guard_attempt,
                },
                ExternalEffect::CompleteMultipart { .. },
            ) if pending_attempt.is_none_or(|expected| guard_attempt == Some(expected)) => {
                let strong = aos_hub_model::delivery_http::strong_if_match_etag(&etag)?;
                Some(ExternalOutcome::MultipartCompleted { etag: strong })
            }
            (ExternalReadback::ConclusiveOutcome(outcome), effect) => {
                validate_outcome(effect, &outcome)?;
                Some(outcome)
            }
            (
                ExternalReadback::Absent,
                ExternalEffect::Put { .. } | ExternalEffect::CompleteMultipart { .. },
            ) if lag_elapsed => Some(ExternalOutcome::NotPerformed),
            (ExternalReadback::Absent, ExternalEffect::DeleteProbe) if lag_elapsed => {
                Some(ExternalOutcome::ProbeDeleted)
            }
            _ => None,
        };
        if let Some(outcome) = settled {
            let incarnation = if outcome_mutates_provider(&outcome) {
                journal.advance_incarnation().await?
            } else {
                None
            };
            journal
                .write_receipt(&ExternalReceipt {
                    mutation: mutation.clone(),
                    outcome: outcome.clone(),
                    attempt: pending_attempt,
                    incarnation,
                })
                .await?;
            journal.clear_pending(mutation).await?;
            return Ok(Some(outcome));
        }
    }
    Ok(None)
}

/// Executes an effect under a durable fence or replays its exact terminal result.
///
/// Delegates to [`mutate_with_dispatch_mark`], treating closure errors as
/// post-dispatch unknown outcomes that retain the pending fence until settled.
///
/// # Errors
/// Returns an error for identity changes, unknown outcomes, disabled DELETE,
/// incompatible provider evidence, or journal/provider failure.
pub(crate) async fn mutate<J, F, Fut>(
    journal: &mut J,
    mutation: &ExternalMutation,
    effect: F,
) -> Result<ExternalOutcome>
where
    J: ExternalJournal,
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<ExternalOutcome>>,
{
    mutate_with_dispatch_mark(journal, mutation, || async {
        effect().await.map_err(ExternalDispatchFailure::Unknown)
    })
    .await
}

/// Observes a provider only when the pinned journal contains no unknown effect.
///
/// # Errors
/// Returns an error before provider I/O for a scope conflict or pending effect,
/// or propagates journal/provider failures.
pub(crate) async fn observe<J, F, Fut, T>(
    journal: &mut J,
    scope: &ExternalObjectScope,
    effect: F,
) -> Result<T>
where
    J: ExternalJournal,
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<T>>,
{
    pin(journal, scope).await?;
    repair_pending(journal).await?;
    ensure!(
        journal.pending().await?.is_none(),
        "external mutation outcome is unknown; provider settlement is required"
    );
    effect().await
}

async fn pin<J: ExternalJournal>(journal: &mut J, scope: &ExternalObjectScope) -> Result<()> {
    scope.guard_name()?;
    match journal.scope().await? {
        Some(existing) => ensure!(existing == *scope, "external guard scope changed"),
        None => journal.pin_scope(scope).await?,
    }
    Ok(())
}

fn validate_outcome(effect: &ExternalEffect, outcome: &ExternalOutcome) -> Result<()> {
    match (effect, outcome) {
        (_, ExternalOutcome::Rejected { .. } | ExternalOutcome::NotPerformed) => Ok(()),
        (ExternalEffect::Put { .. }, ExternalOutcome::PutAcknowledged)
        | (ExternalEffect::DeleteProbe, ExternalOutcome::ProbeDeleted) => Ok(()),
        (
            ExternalEffect::CompleteMultipart { .. },
            ExternalOutcome::MultipartCompleted { etag },
        ) => {
            ensure!(
                etag.len() <= 1024
                    && aos_hub_model::delivery_http::strong_if_match_etag(etag).is_ok(),
                "invalid completed multipart ETag"
            );
            Ok(())
        }
        (
            ExternalEffect::ConditionalDelete { etag, .. },
            ExternalOutcome::ConditionalDeleteAcknowledged { etag: actual },
        ) if etag == actual => Ok(()),
        (
            ExternalEffect::ConditionalDelete { .. },
            ExternalOutcome::NotFound | ExternalOutcome::PreconditionFailed,
        ) => Ok(()),
        _ => bail!("external receipt has an incompatible provider outcome"),
    }
}

fn valid_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':'))
}

fn valid_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
}

fn valid_path(value: &str, empty: bool) -> bool {
    (empty && value.is_empty())
        || (!value.is_empty()
            && !value.chars().any(char::is_control)
            && !value.contains('\\')
            && value
                .split('/')
                .all(|part| !matches!(part, "" | "." | "..")))
}

#[cfg(test)]
#[path = "external/tests.rs"]
mod tests;
