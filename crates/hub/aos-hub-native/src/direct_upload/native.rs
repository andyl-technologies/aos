//! Public Native direct-upload coordinator using the shared client protocol.
//!
//! SQL owns multipart progress and publication. Clients send object parts to
//! storage; Native streams completed objects for verification. Completion work
//! runs independently of short HTTP control requests and is polled with Status.

pub(crate) mod completion;

use std::{
    collections::BTreeMap,
    sync::{Arc, Weak},
};

use anyhow::{Context as _, Result, ensure};
use aos_hub_db::backend::CheckedStatement;
use aos_hub_db::db::Database;
use aos_hub_db::db::NativeDirectUploadRecord;
use aos_hub_db::direct_upload::*;
use aos_hub_model::auth::jwt::Claims;
use aos_hub_model::auth::jwt::JwtKeys;
use aos_hub_model::secret_version::SecretVersionResolver;
use aos_hub_service::s3surface::S3Surface;
use aos_hub_service::storage_credential::DatabaseStorageCredentialResolver;
use aos_hub_service::storage_credential::StorageCredentialResolver;
use axum::{
    http::{StatusCode, header},
    response::{IntoResponse as _, Response},
};
use futures_util::{StreamExt as _, stream};
use tokio::sync::{Mutex, Semaphore};

use super::{
    native_provider::NativeS3Upload,
    native_state::{NativeDestination, NativePartState, NativeUploadState, digest},
    native_targets::{NativePlacementPin, NativeTargetOwner, NativeUploadTargets},
};

/// Terminal closure outcome recorded in standalone Native's per-key guard book (`UP-21`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum NativeGuardClosureOutcome {
    /// Upload session committed cleanly at the final key.
    Committed,
    /// Upload session aborted cleanly without publishing to the final key.
    Aborted,
    /// Orphaned session closed during post-restore reconciliation (`UP-17`).
    Orphaned,
}

/// Durable closure record persisted in `instance_config` for standalone Native
/// direct uploads so delayed or replayed requests for a closed session are
/// deterministically rejected as closed rather than treated as fresh (`UP-21`).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct NativeGuardClosureRecord {
    /// Closed upload session identifier.
    pub(crate) session_id: String,
    /// Storage binding identifier for the guarded final key.
    pub(crate) binding_id: i64,
    /// Surface placement identifier for the guarded final key.
    pub(crate) placement_id: i64,
    /// Final object path relative to the placement prefix.
    pub(crate) final_path: String,
    /// Terminal closure outcome.
    pub(crate) outcome: NativeGuardClosureOutcome,
    /// Observed final ETag when committed, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) final_etag: Option<String>,
    /// Verified final SHA-256 when committed, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) final_sha256: Option<String>,
    /// Unix timestamp (seconds) when the closure record was persisted.
    pub(crate) closed_at: i64,
}

/// Per-key serialization guard and durable monotonic attempt allocator for
/// standalone Native final-key object writes (`UP-13` / `UP-27` / `UP-21`).
///
/// Concurrent uploads targeting the same `(binding_id, placement_id, final_path)`
/// acquire the same key mutex so final-key reads, writes, and aborts cannot
/// interleave, and each final-key write receives a strictly increasing attempt
/// stamp persisted in `instance_config` so read-back settlement disambiguates
/// identical-byte writes across retries and restarts.
#[derive(Default)]
pub(crate) struct NativeFinalKeyGuards {
    locks: Mutex<BTreeMap<(i64, i64, String), Weak<Mutex<()>>>>,
}

impl NativeFinalKeyGuards {
    /// Acquires the exclusive serialization lock for `(binding_id, placement_id, final_path)`.
    pub(crate) async fn lock(
        &self,
        binding_id: i64,
        placement_id: i64,
        final_path: &str,
    ) -> tokio::sync::OwnedMutexGuard<()> {
        let key = (binding_id, placement_id, final_path.to_owned());
        let mutex = {
            let mut locks = self.locks.lock().await;
            locks.retain(|_, lock| lock.strong_count() > 0);
            if let Some(existing) = locks.get(&key).and_then(Weak::upgrade) {
                existing
            } else {
                let created = Arc::new(Mutex::new(()));
                locks.insert(key, Arc::downgrade(&created));
                created
            }
        };
        mutex.lock_owned().await
    }

    /// Allocates and durably persists the next strictly monotonic attempt
    /// counter (`>= 1`) for `(binding_id, placement_id, final_path)`.
    ///
    /// Callers must hold [`Self::lock`] for the same key so counter updates
    /// serialize strictly.
    pub(crate) async fn next_attempt(
        db: &Database,
        binding_id: i64,
        placement_id: i64,
        final_path: &str,
    ) -> Result<u64> {
        let config_key = Self::attempt_config_key(binding_id, placement_id, final_path);
        let current = match db.instance_config_get(&config_key).await? {
            Some(raw) => raw
                .trim()
                .parse::<u64>()
                .context("persisted native final-key attempt counter is malformed")?,
            None => 0,
        };
        let next = current
            .checked_add(1)
            .context("native final-key attempt counter overflowed")?;
        db.instance_config_set(&config_key, &next.to_string())
            .await?;
        Ok(next)
    }

    fn attempt_config_key(binding_id: i64, placement_id: i64, final_path: &str) -> String {
        use sha2::{Digest as _, Sha256};

        let mut hasher = Sha256::new();
        hasher.update(b"aos.native-direct-upload.final-key-attempt.v1\0");
        hasher.update(binding_id.to_be_bytes());
        hasher.update(placement_id.to_be_bytes());
        hasher.update(final_path.as_bytes());
        format!(
            "native_final_key_attempt:{}",
            hex::encode(hasher.finalize())
        )
    }

    fn closure_config_key(
        session_id: &str,
        binding_id: i64,
        placement_id: i64,
        final_path: &str,
    ) -> String {
        use sha2::{Digest as _, Sha256};

        let mut hasher = Sha256::new();
        hasher.update(b"aos.native-direct-upload.guard-closure.v1\0");
        hasher.update(session_id.as_bytes());
        hasher.update(b"\0");
        hasher.update(binding_id.to_be_bytes());
        hasher.update(placement_id.to_be_bytes());
        hasher.update(final_path.as_bytes());
        format!("native_guard_closure:{}", hex::encode(hasher.finalize()))
    }

    /// Reads the durable closure record for `(session_id, binding_id, placement_id, final_path)` (`UP-21`).
    ///
    /// # Errors
    ///
    /// Returns an error on database failure or malformed closure JSON.
    pub(crate) async fn read_closure(
        db: &Database,
        session_id: &str,
        binding_id: i64,
        placement_id: i64,
        final_path: &str,
    ) -> Result<Option<NativeGuardClosureRecord>> {
        let key = Self::closure_config_key(session_id, binding_id, placement_id, final_path);
        let Some(raw) = db.instance_config_get(&key).await? else {
            return Ok(None);
        };
        let record: NativeGuardClosureRecord = serde_json::from_str(&raw)
            .context("persisted native guard closure record is malformed")?;
        Ok(Some(record))
    }

    /// Persists an immutable closure record in `instance_config` (`UP-21`).
    ///
    /// Idempotent for the exact same outcome; fails closed if a conflicting
    /// outcome was previously recorded for the same session and key.
    ///
    /// # Errors
    ///
    /// Returns an error if a conflicting closure already exists or persistence fails.
    pub(crate) async fn record_closure(
        db: &Database,
        record: &NativeGuardClosureRecord,
    ) -> Result<()> {
        let key = Self::closure_config_key(
            &record.session_id,
            record.binding_id,
            record.placement_id,
            &record.final_path,
        );
        if let Some(existing) = Self::read_closure(
            db,
            &record.session_id,
            record.binding_id,
            record.placement_id,
            &record.final_path,
        )
        .await?
        {
            ensure!(
                existing.outcome == record.outcome,
                "native guard closure record conflicts with prior outcome"
            );
            return Ok(());
        }
        let encoded = serde_json::to_string(record)?;
        db.instance_config_set(&key, &encoded).await
    }

    /// Refuses delayed or replayed final-key work for a session whose guard
    /// book has already been closed (`UP-21`).
    ///
    /// # Errors
    ///
    /// Returns an error if a closure record exists for `(session_id, binding_id, placement_id, final_path)`.
    pub(crate) async fn ensure_not_closed(
        db: &Database,
        session_id: &str,
        binding_id: i64,
        placement_id: i64,
        final_path: &str,
    ) -> Result<()> {
        if let Some(closure) =
            Self::read_closure(db, session_id, binding_id, placement_id, final_path).await?
        {
            anyhow::bail!(
                "native guard session '{}' already closed ({:?})",
                closure.session_id,
                closure.outcome
            );
        }
        Ok(())
    }
}

/// Standalone public transport; no paired Worker or private logical signature.
pub(crate) struct NativeDirectUpload {
    db: Arc<Database>,
    targets: NativeUploadTargets,
    jwt: JwtKeys,
    deployment: String,
    process_id: String,
    enabled: bool,
    credentials: DatabaseStorageCredentialResolver,
    http: reqwest::Client,
    verification: Arc<Semaphore>,
    jobs: Mutex<BTreeMap<String, tokio::task::JoinHandle<()>>>,
    controls: Mutex<BTreeMap<String, Weak<Mutex<()>>>>,
    final_key_guards: NativeFinalKeyGuards,
}

impl NativeDirectUpload {
    /// Creates the standalone broker using the existing SQL and credential ports.
    ///
    /// # Errors
    /// Returns an error for an invalid deployment identity or concurrency limit.
    pub(crate) fn new(
        db: Arc<Database>,
        rpc: Arc<aos_hub_service::service::RpcService>,
        jwt: JwtKeys,
        deployment: Option<String>,
        secrets: Arc<dyn SecretVersionResolver>,
        http: reqwest::Client,
        maximum_parallel: usize,
    ) -> Result<Arc<Self>> {
        let enabled = deployment.is_some();
        let deployment = deployment.unwrap_or_else(|| "native-unconfigured".to_owned());
        ensure!(
            valid_direct_identity(&deployment) && (1..=16).contains(&maximum_parallel),
            "invalid Native upload runtime configuration"
        );
        Ok(Arc::new(Self {
            targets: NativeUploadTargets::new(Arc::clone(&db), rpc, deployment.clone()),
            credentials: DatabaseStorageCredentialResolver::new(Arc::clone(&db), secrets),
            db,
            jwt,
            deployment,
            process_id: uuid::Uuid::new_v4().to_string(),
            enabled,
            http,
            verification: Arc::new(Semaphore::new(maximum_parallel)),
            jobs: Mutex::new(BTreeMap::new()),
            controls: Mutex::new(BTreeMap::new()),
            final_key_guards: NativeFinalKeyGuards::default(),
        }))
    }

    /// Handles the shared public JSON API with current bearer authentication.
    pub(crate) async fn handle(self: &Arc<Self>, request: axum::extract::Request) -> Response {
        match self.handle_checked(request).await {
            Ok(body) => (
                [
                    (header::CONTENT_TYPE, "application/json"),
                    (header::CACHE_CONTROL, "no-store"),
                ],
                body,
            )
                .into_response(),
            Err(status) => status.into_response(),
        }
    }

    async fn handle_checked(
        self: &Arc<Self>,
        request: axum::extract::Request,
    ) -> Result<Vec<u8>, StatusCode> {
        if request.method() != axum::http::Method::POST || request.uri().query().is_some() {
            return Err(StatusCode::BAD_REQUEST);
        }
        let mut authorizations = request.headers().get_all(header::AUTHORIZATION).iter();
        let authorization = authorizations
            .next()
            .and_then(|header| header.to_str().ok())
            .and_then(aos_core::net::extract_bearer_token)
            .ok_or(StatusCode::UNAUTHORIZED)?;
        if authorizations.next().is_some() {
            return Err(StatusCode::UNAUTHORIZED);
        }
        let claims = self
            .jwt
            .verify(authorization)
            .map_err(|_| StatusCode::UNAUTHORIZED)?;
        self.targets
            .current_actor(&claims)
            .await
            .map_err(|_| StatusCode::UNAUTHORIZED)?;
        let method = request
            .uri()
            .path()
            .strip_prefix("/aos.hub.v1.DirectUploadService/")
            .ok_or(StatusCode::NOT_FOUND)?
            .to_owned();
        let body = axum::body::to_bytes(request.into_body(), MAX_DIRECT_CONTROL_BYTES)
            .await
            .map_err(|_| StatusCode::PAYLOAD_TOO_LARGE)?;
        if method == "GetCapabilities" {
            let query: DirectGetCapabilities =
                decode_direct_control(&body).map_err(|_| StatusCode::BAD_REQUEST)?;
            let capabilities = self
                .capabilities(&claims, query.target)
                .await
                .map_err(|_| StatusCode::CONFLICT)?;
            return encode_direct_control(&capabilities)
                .map_err(|_| StatusCode::SERVICE_UNAVAILABLE);
        }
        if !self.enabled {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        let public =
            decode_direct_public_request(&method, &body).map_err(|_| StatusCode::BAD_REQUEST)?;
        let reply = self.dispatch(&claims, public).await;
        reply
            .validate()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        encode_direct_control(&reply).map_err(|_| StatusCode::SERVICE_UNAVAILABLE)
    }

    async fn capabilities(
        &self,
        claims: &Claims,
        target: DirectCapabilitiesTarget,
    ) -> Result<DirectUploadCapabilities> {
        let now = aos_hub_model::clock::now_unix_secs();
        let actor = self.targets.current_actor(claims).await?;
        let resolved = self
            .targets
            .capability_target(claims, &actor, &target, now)
            .await?;
        let mut profiles = Vec::new();
        for pin in resolved.placements.iter().filter(|_| self.enabled) {
            let provider = self.provider(pin, "presign").await?;
            let placement = self.reference(pin, "capabilities")?;
            profiles.push(DirectProviderProfile {
                placement_id: placement.placement_id,
                placement_resource_version: placement.placement_resource_version,
                write_spec_version: placement.write_spec_version,
                binding_id: placement.binding_id,
                binding_resource_version: placement.binding_resource_version,
                binding_write_revision: placement.binding_write_revision,
                checksum_algorithm: placement.checksum_algorithm,
                provider_origin: provider.origin("probe")?,
                profile_fingerprint: placement.profile_fingerprint,
                private_policy_digest: placement.private_policy_digest,
            });
        }
        let requested_delivery_url = match &target {
            DirectCapabilitiesTarget::CacheDelivery { delivery_url } => Some(delivery_url.clone()),
            _ => None,
        };
        let capabilities = DirectUploadCapabilities {
            target: resolved.target,
            requested_delivery_url,
            deployment_id: if self.enabled {
                self.deployment.clone()
            } else {
                String::new()
            },
            principal_id: if self.enabled {
                actor.principal_id(&self.deployment)?
            } else {
                String::new()
            },
            version: 1,
            capability: DIRECT_UPLOAD_CAPABILITY.into(),
            transfer_mode: if profiles.is_empty() {
                DirectAdvertisedTransferMode::Legacy
            } else {
                DirectAdvertisedTransferMode::DirectRequired
            },
            config_generation: integer(resolved.config_generation)?,
            valid_until: WireInteger::new(u64::try_from(now)? + 120),
            maximum_control_bytes: MAX_DIRECT_CONTROL_BYTES as u32,
            maximum_batch_items: MAX_DIRECT_BATCH_ITEMS as u32,
            maximum_batch_parts: MAX_DIRECT_BATCH_PARTS as u32,
            maximum_inline_items: 0,
            maximum_inline_object_bytes: WireInteger::new(0),
            minimum_object_bytes: WireInteger::new(0),
            maximum_object_bytes: WireInteger::new(MAX_DIRECT_OBJECT_BYTES),
            minimum_part_bytes: WireInteger::new(MIN_DIRECT_PART_BYTES),
            maximum_part_bytes: WireInteger::new(MAX_DIRECT_PART_BYTES),
            profiles,
        };
        capabilities.validate_for(&target)?;
        Ok(capabilities)
    }

    fn reference(&self, pin: &NativePlacementPin, path: &str) -> Result<DirectPlacementRef> {
        let profile = digest(&("native-storage-config-v1", pin))?;
        let policy = digest(&(
            "native-private-staging-v1",
            &self.deployment,
            pin.binding_id,
        ))?;
        Ok(DirectPlacementRef {
            placement_id: integer(pin.placement_id)?,
            placement_resource_version: integer(pin.placement_resource_version)?,
            write_spec_version: integer(pin.write_spec_version)?,
            binding_id: integer(pin.binding_id)?,
            binding_resource_version: integer(pin.binding_resource_version)?,
            binding_write_revision: integer(pin.binding_write_revision)?,
            placement_fingerprint: digest(&(pin, path))?,
            profile_fingerprint: profile,
            private_policy_digest: policy,
            checksum_algorithm: DirectChecksumAlgorithm::Sha256,
        })
    }

    async fn provider(&self, pin: &NativePlacementPin, purpose: &str) -> Result<NativeS3Upload> {
        self.resolve_provider(pin, purpose, true).await
    }

    /// Resolves the provider for post-permit settlement, cleanup, or abort
    /// without re-asserting mutable placement/binding metadata version pins.
    async fn provider_for_settlement(
        &self,
        pin: &NativePlacementPin,
        purpose: &str,
    ) -> Result<NativeS3Upload> {
        self.resolve_provider(pin, purpose, false).await
    }

    async fn resolve_provider(
        &self,
        pin: &NativePlacementPin,
        purpose: &str,
        enforce_version_pins: bool,
    ) -> Result<NativeS3Upload> {
        let row = self
            .db
            .surface_placement(pin.placement_id)
            .await?
            .context("Native upload placement absent")?;
        ensure!(
            row.binding_id == pin.binding_id,
            "Native upload placement binding changed"
        );
        if enforce_version_pins {
            ensure!(
                row.resource_version == pin.placement_resource_version
                    && row.write_spec_version == pin.write_spec_version,
                "Native upload placement changed"
            );
        }
        let binding = self
            .db
            .binding(pin.binding_id)
            .await?
            .context("Native upload binding absent")?;
        if enforce_version_pins {
            ensure!(
                binding.resource_version == pin.binding_resource_version,
                "Native upload binding changed"
            );
        }
        let generation = match purpose {
            "write" => pin.write_credential_generation,
            "read" => pin.read_credential_generation,
            "presign" => pin.presign_credential_generation,
            _ => anyhow::bail!("invalid upload credential purpose"),
        };
        let material = self
            .credentials
            .resolve_exact(pin.binding_id, purpose, generation)
            .await?;
        let surface = S3Surface::from_binding(&binding, &row.prefix, Some(material.secret()?))?
            .context("Native upload backend cannot sign multipart requests")?;
        Ok(NativeS3Upload::new(surface, self.http.clone()))
    }

    async fn load(
        &self,
        claims: &Claims,
        session: &DirectSessionRef,
    ) -> Result<(NativeDirectUploadRecord, NativeUploadState)> {
        self.load_checked(claims, session, true).await
    }

    /// Loads an existing session for post-permit settlement, status polling, or
    /// abort without re-asserting mutable placement/binding/target-auth pins.
    async fn load_for_settlement(
        &self,
        claims: &Claims,
        session: &DirectSessionRef,
    ) -> Result<(NativeDirectUploadRecord, NativeUploadState)> {
        self.load_checked(claims, session, false).await
    }

    async fn load_checked(
        &self,
        claims: &Claims,
        session: &DirectSessionRef,
        check_authority: bool,
    ) -> Result<(NativeDirectUploadRecord, NativeUploadState)> {
        valid_claims(claims)?;
        let record = self
            .db
            .native_direct_upload(&self.deployment, &session.session_id)
            .await?
            .context("Native upload absent")?;
        let mut state: NativeUploadState = serde_json::from_str(&record.state_json)?;
        ensure!(
            state.session == *session
                && state.session.logical_fingerprint == digest(&state.original)?
                && state.original.session_id == record.session_id
                && state.original.intent.client_operation_id == record.client_operation_id
                && state.original.intent.expected_sha256 == record.source_sha256
                && i64::try_from(state.original.intent.byte_size.get())? == record.declared_size
                && state.verified_sha256 == record.verified_sha256
                && state.verified_size.map(i64::try_from).transpose()? == record.verified_size
                && phase(state.state) == record.state,
            "Native upload session changed"
        );
        ensure!(
            !state.integrity_failed,
            DirectUploadRefusal {
                code: DirectItemErrorCode::Invalid
            }
        );
        ensure!(
            state.destinations.len() == state.original.placements.len(),
            "Native upload destination count changed"
        );
        for (pin, destination) in state.original.placements.iter().zip(&state.destinations) {
            ensure!(
                destination.placement == self.reference(pin, &state.original.path)?
                    && destination.staging_path
                        == format!(
                            ".aos-direct-upload/native/{}/{}",
                            record.session_id, pin.placement_id
                        ),
                "Native upload destination changed"
            );
        }
        let caller = self.targets.current_actor(claims).await?;
        let allow_incarnation_bump = !check_authority
            && (promotion_latched(&state)
                || matches!(
                    state.state,
                    DirectSessionState::Committed
                        | DirectSessionState::Aborting
                        | DirectSessionState::Aborted
                        | DirectSessionState::BlockedUnknown
                ));
        let actor_matches = if allow_incarnation_bump {
            caller.kind == state.original.actor.kind
                && caller.numeric_id == state.original.actor.numeric_id
        } else {
            caller == state.original.actor
        };
        ensure!(
            actor_matches,
            DirectUploadRefusal {
                code: DirectItemErrorCode::Denied
            }
        );
        if check_authority {
            self.targets
                .authorize(
                    claims,
                    &state.original,
                    aos_hub_model::clock::now_unix_secs(),
                )
                .await?;
        }
        ensure!(
            state.original.actor.principal_id(&self.deployment)? == record.principal_id,
            "Native upload principal changed"
        );
        // A crash after dispatch cannot establish whether the provider wrote.
        // Keep the original marker and expose that uncertainty after restart.
        if state
            .pending
            .as_ref()
            .is_some_and(|pending| !pending.starts_with(&format!("{}:", self.process_id)))
        {
            state.state = DirectSessionState::BlockedUnknown;
        }
        Ok((record, state))
    }

    async fn save(
        &self,
        record: &mut NativeDirectUploadRecord,
        state: &NativeUploadState,
        target: Vec<CheckedStatement>,
    ) -> Result<()> {
        let expected = record.resource_version;
        let mut next = record.clone();
        next.resource_version = expected
            .checked_add(1)
            .context("Native journal version overflow")?;
        next.state_json = serde_json::to_string(state)?;
        next.state = phase(state.state).to_owned();
        next.verified_sha256 = state.verified_sha256.clone();
        next.verified_size = state.verified_size.map(i64::try_from).transpose()?;
        *record = self
            .db
            .replace_native_direct_upload(&next, expected, target)
            .await?;
        Ok(())
    }

    async fn dispatch(
        self: &Arc<Self>,
        claims: &Claims,
        request: DirectUploadRequest,
    ) -> DirectUploadResponse {
        let operation_id = match &request {
            DirectUploadRequest::BeginBatch(batch) => &batch.operation_id,
            DirectUploadRequest::StatusBatch(batch) => &batch.operation_id,
            DirectUploadRequest::GrantPartsBatch(batch) => &batch.operation_id,
            DirectUploadRequest::ReportPartsBatch(batch) => &batch.operation_id,
            DirectUploadRequest::CompleteBatch(batch) => &batch.operation_id,
            DirectUploadRequest::Abort(batch) => &batch.operation_id,
        }
        .clone();
        let mut reply = DirectUploadResponse {
            operation_id,
            sessions: Vec::new(),
            grants: Vec::new(),
            errors: Vec::new(),
        };
        match request {
            DirectUploadRequest::BeginBatch(batch) => {
                let results = bounded(batch.items.into_iter().map(|intent| async move {
                    (
                        intent.client_operation_id.clone(),
                        self.begin(claims, intent).await,
                    )
                }))
                .await;
                for (id, result) in results {
                    append(&mut reply, &id, result);
                }
            }
            DirectUploadRequest::StatusBatch(batch) => {
                let results = bounded(batch.items.into_iter().map(|query| async move {
                    let result = async {
                        let (_, state) = self.load_for_settlement(claims, &query.session).await?;
                        if !promotion_latched(&state)
                            && !matches!(
                                state.state,
                                DirectSessionState::Committed
                                    | DirectSessionState::Aborting
                                    | DirectSessionState::Aborted
                                    | DirectSessionState::BlockedUnknown
                            )
                        {
                            self.targets
                                .authorize(
                                    claims,
                                    &state.original,
                                    aos_hub_model::clock::now_unix_secs(),
                                )
                                .await?;
                        }
                        let needs_unknown_settlement = state.state
                            == DirectSessionState::BlockedUnknown
                            && state.pending.is_some();
                        let needs_completion_advance = state.complete.is_some()
                            && state.pending.is_none()
                            && (!terminal(state.state)
                                || (state.state == DirectSessionState::Committed
                                    && state
                                        .destinations
                                        .iter()
                                        .any(|destination| destination.staging_object.is_some())));
                        if needs_unknown_settlement || needs_completion_advance {
                            self.schedule(claims.clone(), &state.session.session_id)
                                .await?;
                        }
                        state.status(Some(&query))
                    }
                    .await;
                    (query.session.session_id, result)
                }))
                .await;
                for (id, result) in results {
                    append(&mut reply, &id, result);
                }
            }
            DirectUploadRequest::GrantPartsBatch(batch) => {
                let results = bounded(batch.items.into_iter().map(|item| async move {
                    (item.operation_id.clone(), self.grant(claims, &item).await)
                }))
                .await;
                for (id, result) in results {
                    match result {
                        Ok(grant) => reply.grants.push(grant),
                        Err(error) => refusal(&mut reply, &id, &error),
                    }
                }
            }
            DirectUploadRequest::ReportPartsBatch(batch) => {
                let results = bounded(batch.items.into_iter().map(|item| async move {
                    (item.operation_id.clone(), self.report(claims, &item).await)
                }))
                .await;
                for (id, result) in results {
                    append(&mut reply, &id, result);
                }
            }
            DirectUploadRequest::CompleteBatch(batch) => {
                for item in batch.items {
                    append(
                        &mut reply,
                        &item.session.session_id,
                        self.freeze(claims, &item).await,
                    );
                }
            }
            DirectUploadRequest::Abort(batch) => {
                for item in batch.items {
                    append(
                        &mut reply,
                        &item.session.session_id,
                        self.abort(claims, &item).await,
                    );
                }
            }
        }
        reply
    }

    async fn begin(
        &self,
        claims: &Claims,
        intent: DirectUploadIntent,
    ) -> Result<DirectSessionStatus> {
        let now = aos_hub_model::clock::now_unix_secs();
        let actor = self.targets.current_actor(claims).await?;
        let principal = actor.principal_id(&self.deployment)?;
        let session_id = deterministic_business_operation_id(
            &self.deployment,
            &principal,
            &intent.client_operation_id,
        )?;
        let _control = self.control(&session_id).await.lock_owned().await;
        if let Some(existing) = self
            .db
            .native_direct_upload_by_operation(
                &self.deployment,
                &principal,
                &intent.client_operation_id,
            )
            .await?
        {
            let state: NativeUploadState = serde_json::from_str(&existing.state_json)?;
            ensure!(
                state.original.intent == intent && state.original.actor == actor,
                conflict()
            );
            let (_, state) = self.load_for_settlement(claims, &state.session).await?;
            if matches!(
                state.state,
                DirectSessionState::Committed
                    | DirectSessionState::Aborted
                    | DirectSessionState::BlockedUnknown
            ) {
                return state.status(None);
            }
            let effective_deadline = if state.complete.is_some() {
                direct_upload_settlement_deadline_i64(state.original.expires_at)
            } else {
                state.original.expires_at
            };
            if !promotion_latched(&state) && now >= effective_deadline {
                return Err(anyhow::Error::new(DirectUploadRefusal {
                    code: DirectItemErrorCode::Expired,
                })
                .context("Native upload expired"));
            }
            let (mut record, mut state) = self.load(claims, &state.session).await?;
            if state.state == DirectSessionState::Creating && state.pending.is_none() {
                self.ensure_staging_uploads(&mut record, &mut state, now)
                    .await?;
            }
            return state.status(None);
        }
        let target = self
            .targets
            .resolve_target(claims, &actor, &intent, false, now)
            .await?;
        ensure!(
            !target.placements.is_empty() && target.placements.len() <= MAX_DIRECT_PLACEMENTS,
            "Native upload has no writable destination"
        );
        let mut pins = Vec::new();
        for row in &target.placements {
            pins.push(self.targets.placement_pin(row).await?);
        }
        for pin in &pins {
            for purpose in ["write", "read", "presign"] {
                self.provider(pin, purpose).await?;
            }
        }
        let original = self
            .targets
            .reserve(claims, &actor, &intent, &session_id, pins, now)
            .await?;
        let session = DirectSessionRef {
            session_id: session_id.clone(),
            logical_fingerprint: digest(&original)?,
        };
        let mut destinations = Vec::new();
        for pin in &original.placements {
            destinations.push(NativeDestination {
                placement: self.reference(pin, &original.path)?,
                staging_path: format!(
                    ".aos-direct-upload/native/{session_id}/{}",
                    pin.placement_id
                ),
                staging_upload: None,
                staging_object: None,
                verified: false,
                final_upload: None,
                copied_parts: Vec::new(),
                final_object: None,
                final_attempt: None,
                parts: BTreeMap::new(),
            });
        }
        let mut state = NativeUploadState {
            original,
            session,
            resource_version: WireInteger::new(1),
            state: DirectSessionState::Creating,
            destinations,
            complete: None,
            abort: None,
            pending: None,
            pending_dispatched_at: None,
            pending_attempt: None,
            projection: None,
            verified_sha256: None,
            verified_size: None,
            baseline_checked: false,
            baseline: None,
            integrity_failed: false,
            provider_refuses_late_parts: false,
        };
        let mut record = NativeDirectUploadRecord {
            session_id,
            deployment_id: self.deployment.clone(),
            principal_id: principal,
            client_operation_id: intent.client_operation_id.clone(),
            oci_upload_id: match &intent.target {
                DirectUploadTarget::OciBlob { upload_id } => Some(upload_id.clone()),
                _ => None,
            },
            state: "creating".into(),
            source_sha256: intent.expected_sha256.clone(),
            declared_size: i64::try_from(intent.byte_size.get())?,
            verified_sha256: None,
            verified_size: None,
            materialization_placement_id: state
                .original
                .placements
                .first()
                .map(|pin| pin.placement_id),
            materialization_binding_id: state.original.placements.first().map(|pin| pin.binding_id),
            state_json: serde_json::to_string(&state)?,
            resource_version: 1,
        };
        record = self.db.create_native_direct_upload(&record).await?;
        self.ensure_staging_uploads(&mut record, &mut state, now)
            .await?;
        state.status(None)
    }

    pub(super) async fn ensure_staging_uploads(
        &self,
        record: &mut NativeDirectUploadRecord,
        state: &mut NativeUploadState,
        now: i64,
    ) -> Result<()> {
        if state.original.intent.byte_size.get() > 0 {
            for index in 0..state.destinations.len() {
                if state.destinations[index].staging_upload.is_some() {
                    continue;
                }
                state.pending = Some(format!("{}:create-stage-{index}", self.process_id));
                state.pending_dispatched_at = Some(now);
                self.save(record, state, Vec::new()).await?;
                let result = self
                    .provider(&state.original.placements[index], "write")
                    .await?
                    .create(&state.destinations[index].staging_path, now)
                    .await;
                match result {
                    Ok(upload) => {
                        state.destinations[index].staging_upload = Some(upload);
                        state.pending = None;
                        state.pending_dispatched_at = None;
                    }
                    Err(error) => {
                        state.state = DirectSessionState::BlockedUnknown;
                        self.save(record, state, Vec::new()).await?;
                        return Err(error);
                    }
                }
                self.save(record, state, Vec::new()).await?;
            }
        }
        state.state = DirectSessionState::Active;
        self.save(record, state, Vec::new()).await
    }

    async fn grant(
        &self,
        claims: &Claims,
        item: &DirectGrantPartRequest,
    ) -> Result<DirectPartGrant> {
        let _control = self
            .control(&item.session.session_id)
            .await
            .lock_owned()
            .await;
        let (mut record, mut state) = self.load(claims, &item.session).await?;
        if state.state == DirectSessionState::BlockedUnknown {
            return Err(anyhow::Error::new(DirectUploadRefusal {
                code: DirectItemErrorCode::BlockedUnknown,
            }));
        }
        if state.state == DirectSessionState::Aborted {
            return Err(anyhow::Error::new(DirectUploadRefusal {
                code: DirectItemErrorCode::Expired,
            }));
        }
        ensure!(
            state.state == DirectSessionState::Active && state.complete.is_none(),
            conflict()
        );
        item.part.validate(&state.original.intent)?;
        let index = state
            .destinations
            .iter()
            .position(|destination| destination.placement == item.placement)
            .context("foreign Native destination")?;
        ensure!(
            item.part.checksum.algorithm == DirectChecksumAlgorithm::Sha256,
            "Native checksum differs"
        );
        let now = aos_hub_model::clock::now_unix_secs();
        let expires = (now + 300).min(state.original.expires_at);
        if expires <= now {
            return Err(anyhow::Error::new(DirectUploadRefusal {
                code: DirectItemErrorCode::Expired,
            })
            .context("Native upload expired"));
        }
        let destination = &mut state.destinations[index];
        let grant_id = digest(&(
            &state.session,
            &item.placement,
            &item.operation_id,
            &item.part,
        ))?;
        let part = destination
            .parts
            .entry(item.part.part_number)
            .or_insert_with(|| NativePartState {
                grant_id: grant_id.clone(),
                grant_revision: WireInteger::new(1),
                operation_id: item.operation_id.clone(),
                part: item.part.clone(),
                expires_at: WireInteger::new(expires as u64),
                observed: None,
            });
        ensure!(
            part.part == item.part && part.operation_id == item.operation_id,
            conflict()
        );
        if part.expires_at.get() <= now as u64 {
            part.grant_revision = WireInteger::new(part.grant_revision.get() + 1);
            part.expires_at = WireInteger::new(expires as u64);
        }
        let retained = part.clone();
        let upload_id = destination
            .staging_upload
            .clone()
            .context("Native staging upload absent")?;
        let path = destination.staging_path.clone();
        self.save(&mut record, &state, Vec::new()).await?;
        let provider = self
            .provider(&state.original.placements[index], "presign")
            .await?;
        let signed = provider.part(
            &path,
            &upload_id,
            &retained.part,
            now,
            u32::try_from(retained.expires_at.get() - now as u64)?,
        )?;
        Ok(DirectPartGrant {
            session_id: state.session.session_id,
            logical_fingerprint: state.session.logical_fingerprint,
            placement: item.placement.clone(),
            grant_id: retained.grant_id,
            grant_revision: retained.grant_revision,
            part: retained.part,
            method: "PUT".into(),
            url: signed.url,
            required_headers: signed.required_headers,
            expires_at: retained.expires_at,
        })
    }

    async fn report(
        &self,
        claims: &Claims,
        item: &DirectPartReport,
    ) -> Result<DirectSessionStatus> {
        let _control = self
            .control(&item.session.session_id)
            .await
            .lock_owned()
            .await;
        let (mut record, mut state) = self.load(claims, &item.session).await?;
        if state.state == DirectSessionState::BlockedUnknown {
            return Err(anyhow::Error::new(DirectUploadRefusal {
                code: DirectItemErrorCode::BlockedUnknown,
            }));
        }
        if state.state == DirectSessionState::Aborted {
            return Err(anyhow::Error::new(DirectUploadRefusal {
                code: DirectItemErrorCode::Expired,
            }));
        }
        let now = aos_hub_model::clock::now_unix_secs();
        if now >= state.original.expires_at {
            return Err(anyhow::Error::new(DirectUploadRefusal {
                code: DirectItemErrorCode::Expired,
            })
            .context("Native upload expired"));
        }
        ensure!(state.state == DirectSessionState::Active, conflict());
        let destination = state
            .destinations
            .iter_mut()
            .find(|destination| destination.placement == item.placement)
            .context("foreign Native destination")?;
        let part = destination
            .parts
            .get_mut(&item.observed.part.part_number)
            .context("Native part was not granted")?;
        ensure!(
            part.grant_id == item.grant_id
                && part.grant_revision == item.grant_revision
                && part.part == item.observed.part,
            conflict()
        );
        ensure!(
            part.observed
                .as_ref()
                .is_none_or(|previous| previous == &item.observed),
            conflict()
        );
        part.observed = Some(item.observed.clone());
        self.save(&mut record, &state, Vec::new()).await?;
        state.status(None)
    }

    async fn freeze(
        self: &Arc<Self>,
        claims: &Claims,
        item: &DirectCompleteRequest,
    ) -> Result<DirectSessionStatus> {
        let _control = self
            .control(&item.session.session_id)
            .await
            .lock_owned()
            .await;
        let (_, state) = self.load_for_settlement(claims, &item.session).await?;
        if matches!(
            state.state,
            DirectSessionState::Aborted | DirectSessionState::BlockedUnknown
        ) {
            return state.status(None);
        }
        if state.state == DirectSessionState::Committed {
            if let Some(original) = &state.complete {
                ensure!(original == item, conflict());
            }
            return state.status(None);
        }
        let (mut record, mut state) = self.load(claims, &item.session).await?;
        let now = aos_hub_model::clock::now_unix_secs();
        if let Some(original) = &state.complete {
            ensure!(
                original == item
                    && state.abort.is_none()
                    && !matches!(
                        state.state,
                        DirectSessionState::Aborting | DirectSessionState::Aborted
                    ),
                conflict()
            );
            if !promotion_latched(&state)
                && now >= direct_upload_settlement_deadline_i64(state.original.expires_at)
            {
                return Err(anyhow::Error::new(DirectUploadRefusal {
                    code: DirectItemErrorCode::Expired,
                })
                .context("Native upload expired"));
            }
        } else {
            if now >= state.original.expires_at {
                return Err(anyhow::Error::new(DirectUploadRefusal {
                    code: DirectItemErrorCode::Expired,
                })
                .context("Native upload expired"));
            }
            ensure!(
                state.abort.is_none()
                    && state.state == DirectSessionState::Active
                    && state.resource_version == item.expected_resource_version
                    && item.manifests.len() == state.destinations.len(),
                conflict()
            );
            state.complete = Some(item.clone());
            for index in 0..state.destinations.len() {
                state.manifest(index)?;
            }
            state.resource_version = WireInteger::new(state.resource_version.get() + 1);
            state.state = DirectSessionState::CompletingStaging;
            self.save(&mut record, &state, Vec::new()).await?;
        }
        if !terminal(state.state) && state.pending.is_none() {
            self.schedule(claims.clone(), &state.session.session_id)
                .await?;
        }
        state.status(None)
    }

    async fn control(&self, session: &str) -> Arc<Mutex<()>> {
        let mut controls = self.controls.lock().await;
        controls.retain(|_, mutex| mutex.strong_count() > 0);
        if let Some(mutex) = controls.get(session).and_then(Weak::upgrade) {
            return mutex;
        }
        let mutex = Arc::new(Mutex::new(()));
        controls.insert(session.to_owned(), Arc::downgrade(&mutex));
        mutex
    }
}

async fn bounded<F, T>(operations: impl IntoIterator<Item = F>) -> Vec<T>
where
    F: std::future::Future<Output = T>,
{
    stream::iter(operations).buffered(8).collect().await
}

fn integer(value: i64) -> Result<WireInteger> {
    Ok(WireInteger::new(u64::try_from(value)?))
}

fn terminal(state: DirectSessionState) -> bool {
    matches!(
        state,
        DirectSessionState::Committed
            | DirectSessionState::Aborted
            | DirectSessionState::BlockedUnknown
    )
}

fn promotion_latched(state: &NativeUploadState) -> bool {
    matches!(
        state.state,
        DirectSessionState::Promoting | DirectSessionState::Committed
    ) || state
        .destinations
        .iter()
        .any(|destination| destination.final_upload.is_some() || destination.final_object.is_some())
}

fn phase(state: DirectSessionState) -> &'static str {
    match state {
        DirectSessionState::Creating => "creating",
        DirectSessionState::Active => "uploading",
        DirectSessionState::Committed => "committed",
        DirectSessionState::Aborting => "aborting",
        DirectSessionState::Aborted => "aborted",
        DirectSessionState::BlockedUnknown => "blocked_unknown",
        DirectSessionState::StagedVerified | DirectSessionState::Promoting => "verified",
        _ => "completing",
    }
}

fn conflict() -> DirectUploadRefusal {
    DirectUploadRefusal {
        code: DirectItemErrorCode::Conflict,
    }
}

fn valid_claims(claims: &Claims) -> Result<()> {
    let now = aos_hub_model::clock::now_unix_secs();
    ensure!(
        claims.iat <= now && now < claims.exp,
        DirectUploadRefusal {
            code: DirectItemErrorCode::Denied
        }
    );
    Ok(())
}

fn append(reply: &mut DirectUploadResponse, id: &str, result: Result<DirectSessionStatus>) {
    match result {
        Ok(status) => {
            if let Some(prior) = reply
                .sessions
                .iter_mut()
                .find(|prior| prior.session == status.session)
            {
                *prior = status;
            } else {
                reply.sessions.push(status);
            }
        }
        Err(error) => refusal(reply, id, &error),
    }
}

fn refusal(reply: &mut DirectUploadResponse, id: &str, error: &anyhow::Error) {
    reply.errors.push(DirectItemError {
        item_id: id.into(),
        code: error
            .chain()
            .find_map(|cause| cause.downcast_ref::<DirectUploadRefusal>())
            .map_or(DirectItemErrorCode::Unavailable, |refusal| refusal.code),
    });
}
