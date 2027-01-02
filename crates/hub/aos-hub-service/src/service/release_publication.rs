//! Release-scoped Hub publication RPC implementation.
//!
//! Staging commits and production promotions issue deployment-signed
//! [`PublicationReceipt`]s naming the planned destination, this Hub as the
//! surface (`surface_kind = hub`, `surface_identity` = deployment id), and the
//! staging receipt a production publication follows. Channel advances issue
//! [`ChannelReceipt`]s for one destination ring. Channel advances and
//! anonymous receipt reads are bound to the deployment serving the request:
//! the production deployment advances channels from a completed promotion,
//! and a distinct staging deployment advances its own channels from its
//! committed staging receipt.

use aos_hub_api as pb;
use aos_release_format::canonical;
use aos_release_format::digest::Sha256Digest;
use aos_release_format::plan::{SurfaceKind, SurfaceRole};
use aos_release_format::receipt::{
    CHANNEL_RECEIPT, ChannelReceipt, PUBLICATION_RECEIPT, PublicationReceipt, SignedEnvelope,
    StagingTestApproval,
};
use aos_release_format::registry::{RegistryTier, builtin_registry_policy};

use aos_hub_db::db::NewReleaseBundle;
use aos_hub_db::db::NewReleaseBundlePublication;
use aos_hub_db::db::NewReleaseChannelOperation;
use aos_hub_db::db::NewReleasePromotion;
use aos_hub_db::db::NewReleaseQualification;
use aos_hub_db::db::NewReleaseTimestampPublication;
use aos_hub_db::db::is_release_channel_name;
use aos_hub_model::domain::Permission;

use super::{RpcError, RpcService};

impl RpcService {
    /// Admits a closed bundle against an exact ready registry base.
    ///
    /// # Errors
    ///
    /// Returns an authorization, validation, continuity, or persistence error.
    pub async fn begin_release_publication(
        &self,
        auth: Option<&str>,
        req: pb::BeginReleasePublicationRequest,
    ) -> Result<pb::ReleasePublicationState, RpcError> {
        let claims = self.require_claims(auth)?;
        let registry = self.registry_or_not_found(&req.registry).await?;
        let scope = self.registry_scope(&registry).await?;
        self.require_permission(&claims, Permission::Publish, &scope)
            .await?;
        let input = NewReleaseBundle {
            bundle_digest: req.bundle_digest.clone(),
            registry_id: registry.id,
            release_id: req.release_id.clone(),
            manifest_digest: req.manifest_digest.clone(),
            registry_base_commit: req.registry_base_commit,
            staging_deployment_id: req.staging_deployment_id,
            production_deployment_id: req.production_deployment_id,
        };
        self.db
            .admit_release_bundle(
                &input,
                &req.backing_publication_id,
                aos_hub_model::clock::now_unix_secs(),
            )
            .await
            .map_err(failed_precondition)?;
        Ok(pb::ReleasePublicationState {
            registry: registry.slug,
            bundle_digest: req.bundle_digest,
            release_id: req.release_id,
            manifest_digest: req.manifest_digest,
        })
    }

    /// Commits a staging publication or a direct single-surface `testing`-tier
    /// `production/edge` publication, returning its deployment-signed immutable
    /// receipt.
    ///
    /// Direct `production` commits fail closed unless `destination` is
    /// `production/edge`, `staging_receipt_digest` is empty, the registry is
    /// not a built-in `production`-tier registry (`andyl/main`), and the
    /// admitted bundle pins a single-surface deployment
    /// (`staging_deployment_id == production_deployment_id`). Every
    /// `production`-tier registry, every two-surface bundle, and every
    /// `candidate` or `stable` destination must still use
    /// [`RpcService::promote_release_publication`].
    ///
    /// # Errors
    ///
    /// Returns an authorization, deployment, signing, continuity, or storage error.
    pub async fn commit_release_publication(
        &self,
        auth: Option<&str>,
        req: pb::CommitReleasePublicationRequest,
    ) -> Result<pb::ReleaseReceipt, RpcError> {
        if !req.staging_receipt_digest.is_empty() {
            return Err(RpcError::invalid(
                "commit release publication accepts no staging receipt digest",
            ));
        }
        let surface_role = match req.environment.as_str() {
            "staging" => SurfaceRole::Staging,
            "production" => SurfaceRole::Production,
            _ => {
                return Err(RpcError::invalid(
                    "commit release publication environment must be staging or production",
                ));
            }
        };
        let (registry, bundle) = self
            .authorize_release(auth, &req.registry, &req.bundle_digest)
            .await?;
        let authority = self.release_authority(&req.expected_deployment_id)?;

        if surface_role == SurfaceRole::Production {
            if req.destination != "production/edge" {
                return Err(RpcError::invalid(
                    "direct production commit is restricted to production/edge; use promote_release_publication",
                ));
            }
            let builtin = builtin_registry_policy(&registry.slug).map_err(invalid)?;
            if builtin.is_some_and(|policy| policy.tier() == RegistryTier::Production) {
                return Err(RpcError::FailedPrecondition(
                    "production-tier registries require staging qualification and promote_release_publication".into(),
                ));
            }
            if bundle.staging_deployment_id != bundle.production_deployment_id {
                return Err(RpcError::FailedPrecondition(
                    "two-surface release bundles require staging qualification and promote_release_publication".into(),
                ));
            }
            if bundle.production_deployment_id != authority.deployment_id() {
                return Err(RpcError::FailedPrecondition(
                    "release deployment identity does not match the bundle's production deployment"
                        .into(),
                ));
            }
        }

        if let Some(existing) = self
            .db
            .release_bundle_publication(&req.bundle_digest, &req.environment)
            .await
            .map_err(RpcError::internal)?
        {
            if existing.registry_id != registry.id
                || existing.deployment_id != authority.deployment_id()
                || existing.staging_receipt_digest.is_some()
            {
                return Err(RpcError::FailedPrecondition(
                    "release commit retry conflicts with the committed publication".into(),
                ));
            }
            if surface_role == SurfaceRole::Production
                && existing.publication_id != req.publication_id
            {
                return Err(RpcError::FailedPrecondition(
                    "direct production release retry conflicts with the committed publication"
                        .into(),
                ));
            }
            return Ok(receipt_message(
                existing.receipt_digest,
                existing.receipt_json,
            ));
        }

        let now = aos_hub_model::clock::now_unix_secs();
        let receipt = PublicationReceipt {
            schema_version: PUBLICATION_RECEIPT.into(),
            destination: req.destination.clone(),
            surface_role,
            surface_kind: SurfaceKind::Hub,
            surface_identity: authority.deployment_id().into(),
            registry: registry.slug,
            release_id: bundle.release_id,
            manifest_digest: parse_digest(&bundle.manifest_digest)?,
            bundle_digest: parse_digest(&bundle.bundle_digest)?,
            operation_id: req.publication_id.clone(),
            predecessor_receipt_digest: None,
            committed_at: format_time(now)?,
        };
        receipt.validate().map_err(invalid)?;
        let signed = authority
            .issue_publication(&receipt)
            .await
            .map_err(RpcError::internal)?;
        let record = NewReleaseBundlePublication {
            bundle_digest: req.bundle_digest,
            registry_id: registry.id,
            environment: req.environment,
            publication_id: req.publication_id,
            deployment_id: authority.deployment_id().into(),
            receipt_digest: signed.digest.clone(),
            receipt_json: signed.envelope_json.clone(),
            staging_receipt_digest: None,
        };
        if surface_role == SurfaceRole::Production {
            self.db
                .record_release_direct_publication(&record, &req.destination, now)
                .await
                .map_err(failed_precondition)?;
        } else {
            self.db
                .record_release_bundle_publication(&record, now)
                .await
                .map_err(failed_precondition)?;
        }
        Ok(receipt_message(signed.digest, signed.envelope_json))
    }

    /// Verifies and records qualification of exact staged public bytes.
    ///
    /// # Errors
    ///
    /// Returns an authorization, signature, semantic, continuity, or storage error.
    pub async fn record_release_qualification(
        &self,
        auth: Option<&str>,
        req: pb::RecordReleaseQualificationRequest,
    ) -> Result<pb::ReleaseQualificationState, RpcError> {
        let (_, bundle) = self
            .authorize_release(auth, &req.registry, &req.bundle_digest)
            .await?;
        let receipt_bytes = req.qualification_receipt_json.as_bytes();
        let receipt: StagingTestApproval =
            canonical::from_slice(receipt_bytes, "qualification receipt").map_err(invalid)?;
        receipt.validate().map_err(invalid)?;
        if canonical::to_vec(&receipt).map_err(RpcError::internal)? != receipt_bytes
            || receipt.staging_receipt_digest.to_string() != req.staging_receipt_digest
            || receipt.manifest_digest.to_string() != bundle.manifest_digest
            || Sha256Digest::of_bytes(req.signed_qualification_json.as_bytes()).to_string()
                != req.qualification_digest
        {
            return Err(RpcError::invalid(
                "qualification evidence does not match the release",
            ));
        }
        let authority = self
            .release_evidence
            .as_ref()
            .ok_or_else(authority_unavailable)?;
        authority
            .verify_qualification(&receipt, &req.signed_qualification_json)
            .await
            .map_err(failed_precondition)?;
        let staging = self
            .db
            .release_bundle_publication(&req.bundle_digest, "staging")
            .await
            .map_err(RpcError::internal)?
            .ok_or_else(|| RpcError::not_found("staging release receipt"))?;
        self.db
            .record_release_qualification(
                &NewReleaseQualification {
                    bundle_digest: req.bundle_digest.clone(),
                    staging_receipt_digest: req.staging_receipt_digest.clone(),
                    staging_receipt_json: staging.receipt_json,
                    qualification_digest: req.qualification_digest.clone(),
                    receipt_json: req.signed_qualification_json,
                },
                aos_hub_model::clock::now_unix_secs(),
            )
            .await
            .map_err(failed_precondition)?;
        Ok(pb::ReleaseQualificationState {
            bundle_digest: req.bundle_digest,
            staging_receipt_digest: req.staging_receipt_digest,
            qualification_digest: req.qualification_digest,
        })
    }

    /// Promotes an exact qualified bundle and returns a production receipt.
    ///
    /// # Errors
    ///
    /// Returns an authorization, deployment, signing, continuity, or storage error.
    pub async fn promote_release_publication(
        &self,
        auth: Option<&str>,
        req: pb::PromoteReleasePublicationRequest,
    ) -> Result<pb::ReleaseReceipt, RpcError> {
        let (registry, bundle) = self
            .authorize_release(auth, &req.registry, &req.bundle_digest)
            .await?;
        let authority = self.release_authority(&req.expected_deployment_id)?;
        let staging_bytes = req.signed_staging_receipt_json.as_bytes();
        let staging: PublicationReceipt =
            canonical::from_slice(staging_bytes, "staging receipt envelope")
                .and_then(|envelope: SignedEnvelope| {
                    canonical::from_slice(
                        &canonical::to_vec(&envelope.payload)?,
                        "staging receipt payload",
                    )
                })
                .map_err(invalid)?;
        staging.validate().map_err(invalid)?;
        // A production Hub follows only a staging Hub publication it can
        // verify with a pinned deployment key.
        if staging.surface_role != SurfaceRole::Staging
            || staging.surface_kind != SurfaceKind::Hub
            || staging.surface_identity != bundle.staging_deployment_id
            || staging.registry != registry.slug
            || staging.release_id != bundle.release_id
            || staging.manifest_digest.to_string() != bundle.manifest_digest
            || staging.bundle_digest.to_string() != bundle.bundle_digest
            || staging.predecessor_receipt_digest.is_some()
            || Sha256Digest::of_bytes(staging_bytes).to_string() != req.staging_receipt_digest
        {
            return Err(RpcError::invalid(
                "signed staging receipt does not match the release",
            ));
        }
        authority
            .verify_publication(&staging, &req.signed_staging_receipt_json)
            .await
            .map_err(failed_precondition)?;

        let qualification_bytes = req.qualification_receipt_json.as_bytes();
        let qualification: StagingTestApproval =
            canonical::from_slice(qualification_bytes, "qualification receipt").map_err(invalid)?;
        qualification.validate().map_err(invalid)?;
        if canonical::to_vec(&qualification).map_err(RpcError::internal)? != qualification_bytes
            || qualification.staging_receipt_digest.to_string() != req.staging_receipt_digest
            || qualification.manifest_digest.to_string() != bundle.manifest_digest
            || Sha256Digest::of_bytes(req.signed_qualification_json.as_bytes()).to_string()
                != req.qualification_digest
        {
            return Err(RpcError::invalid(
                "qualification evidence does not match the release",
            ));
        }
        authority
            .verify_qualification(&qualification, &req.signed_qualification_json)
            .await
            .map_err(failed_precondition)?;
        self.db
            .import_release_qualification(
                &NewReleaseQualification {
                    bundle_digest: req.bundle_digest.clone(),
                    staging_receipt_digest: req.staging_receipt_digest.clone(),
                    staging_receipt_json: req.signed_staging_receipt_json.clone(),
                    qualification_digest: req.qualification_digest.clone(),
                    receipt_json: req.signed_qualification_json.clone(),
                },
                aos_hub_model::clock::now_unix_secs(),
            )
            .await
            .map_err(failed_precondition)?;
        if let Some(existing) = self
            .db
            .release_bundle_publication(&req.bundle_digest, "production")
            .await
            .map_err(RpcError::internal)?
        {
            // Allow idempotent promotion replay across a newly uploaded
            // publication id when bundle_digest, registry_id, deployment_id,
            // and staging_receipt_digest match the already-committed promotion.
            if existing.registry_id != registry.id
                || existing.deployment_id != authority.deployment_id()
                || existing.staging_receipt_digest.as_deref()
                    != Some(req.staging_receipt_digest.as_str())
            {
                return Err(RpcError::FailedPrecondition(
                    "production release retry conflicts with the committed publication".into(),
                ));
            }
            return Ok(receipt_message(
                existing.receipt_digest,
                existing.receipt_json,
            ));
        }
        let now = aos_hub_model::clock::now_unix_secs();
        let receipt = PublicationReceipt {
            schema_version: PUBLICATION_RECEIPT.into(),
            destination: req.destination.clone(),
            surface_role: SurfaceRole::Production,
            surface_kind: SurfaceKind::Hub,
            surface_identity: authority.deployment_id().into(),
            registry: registry.slug,
            release_id: bundle.release_id,
            manifest_digest: parse_digest(&bundle.manifest_digest)?,
            bundle_digest: parse_digest(&bundle.bundle_digest)?,
            operation_id: req.publication_id.clone(),
            predecessor_receipt_digest: Some(parse_digest(&req.staging_receipt_digest)?),
            committed_at: format_time(now)?,
        };
        receipt.validate().map_err(invalid)?;
        let signed = authority
            .issue_publication(&receipt)
            .await
            .map_err(RpcError::internal)?;
        self.db
            .promote_release_bundle(
                &NewReleaseBundlePublication {
                    bundle_digest: req.bundle_digest.clone(),
                    registry_id: registry.id,
                    environment: "production".into(),
                    publication_id: req.publication_id,
                    deployment_id: authority.deployment_id().into(),
                    receipt_digest: signed.digest.clone(),
                    receipt_json: signed.envelope_json.clone(),
                    staging_receipt_digest: Some(req.staging_receipt_digest.clone()),
                },
                &NewReleasePromotion {
                    bundle_digest: req.bundle_digest,
                    staging_receipt_digest: req.staging_receipt_digest,
                    qualification_digest: req.qualification_digest,
                    production_receipt_digest: signed.digest.clone(),
                },
                now,
            )
            .await
            .map_err(failed_precondition)?;
        Ok(receipt_message(signed.digest, signed.envelope_json))
    }

    /// Returns a public publication receipt without operator-private data.
    ///
    /// Production receipts are readable wherever they are stored. A staging
    /// receipt is readable only from the bundle's pinned staging deployment,
    /// which lets a client read back the receipt that authorizes staging
    /// channel advances.
    ///
    /// # Errors
    ///
    /// Returns an invalid-argument error for an unknown environment, a
    /// failed-precondition error when a staging read reaches a deployment
    /// other than the bundle's staging deployment (or no release authority is
    /// configured), a not-found error for an absent bundle or receipt, or a
    /// storage error.
    pub async fn get_release_receipt(
        &self,
        _auth: Option<&str>,
        req: pb::GetReleaseReceiptRequest,
    ) -> Result<pb::ReleaseReceipt, RpcError> {
        let staging_deployment = match req.environment.as_str() {
            "production" => None,
            "staging" => Some(self.require_staging_deployment(&req.bundle_digest).await?),
            _ => {
                return Err(RpcError::invalid(
                    "release receipt environment must be staging or production",
                ));
            }
        };
        let receipt = self
            .db
            .release_bundle_publication(&req.bundle_digest, &req.environment)
            .await
            .map_err(RpcError::internal)?
            .ok_or_else(|| RpcError::not_found("release receipt"))?;

        // The stored row must come from this deployment; anything else is
        // evidence this Hub did not issue and must not vouch for.
        if staging_deployment.is_some_and(|deployment| receipt.deployment_id != deployment) {
            return Err(RpcError::FailedPrecondition(
                "staging release receipt was issued by another deployment".into(),
            ));
        }
        Ok(receipt_message(
            receipt.receipt_digest,
            receipt.receipt_json,
        ))
    }

    /// Records a monotonic online timestamp publication.
    ///
    /// # Errors
    ///
    /// Returns an authorization, continuity, or storage error.
    pub async fn publish_release_timestamp(
        &self,
        auth: Option<&str>,
        req: pb::PublishReleaseTimestampRequest,
    ) -> Result<pb::ReleaseTimestampState, RpcError> {
        let claims = self.require_claims(auth)?;
        let registry = self.registry_or_not_found(&req.registry).await?;
        let scope = self.registry_scope(&registry).await?;
        self.require_permission(&claims, Permission::Publish, &scope)
            .await?;
        let publication_id = req.publication_id.clone();
        // Timestamp-only publications update TUF timestamp metadata without
        // advancing Git commits; skip inline Git indexing when `default_commit`
        // is unchanged from the parent publication or already freshly indexed.
        let refresh_index = self
            .publication_changes_default_commit(&publication_id)
            .await?;
        // PUB-R1: Commit the publication before recording the monotonic
        // timestamp version so a failed commit never burns a version number.
        self.commit_registry_publication_with_options(
            auth,
            pb::CommitRegistryPublicationRequest { publication_id },
            refresh_index,
        )
        .await?;
        self.db
            .record_release_timestamp_publication(
                &NewReleaseTimestampPublication {
                    registry_id: registry.id,
                    snapshot_digest: req.snapshot_digest.clone(),
                    snapshot_version: req.snapshot_version,
                    timestamp_version: req.timestamp_version,
                    timestamp_digest: req.timestamp_digest.clone(),
                    publication_id: req.publication_id,
                    timestamp_path: req.timestamp_path,
                    snapshot_path: req.snapshot_path,
                },
                aos_hub_model::clock::now_unix_secs(),
            )
            .await
            .map_err(failed_precondition)?;
        Ok(pb::ReleaseTimestampState {
            snapshot_digest: req.snapshot_digest,
            snapshot_version: req.snapshot_version,
            timestamp_version: req.timestamp_version,
            timestamp_digest: req.timestamp_digest,
        })
    }

    /// Signs and atomically compare-and-swaps one channel partition range.
    ///
    /// The request's `publication_receipt_digest` names this deployment's
    /// publication receipt for the release: the promoted production receipt
    /// on the production deployment, or the committed staging receipt on a
    /// distinct staging deployment. The signed channel receipt names the
    /// requested destination and ring; the database binds the advance to this
    /// deployment's own publication, and verifiers bind the destination's
    /// role to the planned surface identity.
    ///
    /// # Errors
    ///
    /// Returns an invalid-argument error for a malformed channel name, range,
    /// destination, or ring, or an authorization, signing, continuity
    /// (including missing authorizing evidence for this deployment), or
    /// storage error.
    pub async fn advance_release_channel(
        &self,
        auth: Option<&str>,
        req: pb::AdvanceReleaseChannelRequest,
    ) -> Result<pb::ReleaseReceipt, RpcError> {
        if !is_release_channel_name(&req.channel) {
            return Err(RpcError::invalid("release channel name is invalid"));
        }
        let claims = self.require_claims(auth)?;
        let registry = self.registry_or_not_found(&req.registry).await?;
        let scope = self.registry_scope(&registry).await?;
        self.require_permission(&claims, Permission::Publish, &scope)
            .await?;
        let authority = self
            .release_evidence
            .as_ref()
            .ok_or_else(authority_unavailable)?;
        let now = aos_hub_model::clock::now_unix_secs();
        let new_generation = req
            .prior_generation
            .checked_add(1)
            .ok_or_else(|| RpcError::invalid("channel generation overflowed"))?;
        if let Some(existing) = self
            .db
            .release_channel_operation(registry.id, &req.channel, new_generation)
            .await
            .map_err(RpcError::internal)?
        {
            let committed: ChannelReceipt =
                canonical::from_slice(existing.receipt_json.as_bytes(), "channel receipt envelope")
                    .and_then(|envelope: SignedEnvelope| {
                        canonical::from_slice(
                            &canonical::to_vec(&envelope.payload)?,
                            "channel receipt payload",
                        )
                    })
                    .map_err(RpcError::internal)?;
            if existing.prior_generation != req.prior_generation
                || existing.first_partition != req.first_partition
                || existing.last_partition != req.last_partition
                || existing.manifest_digest != req.manifest_digest
                || existing.publication_receipt_digest != req.publication_receipt_digest
                || committed.destination != req.destination
                || i64::from(committed.ring) != req.ring
            {
                return Err(RpcError::FailedPrecondition(
                    "release channel retry conflicts with the committed operation".into(),
                ));
            }
            self.db
                .advance_release_channel(
                    &NewReleaseChannelOperation {
                        registry_id: registry.id,
                        deployment_id: authority.deployment_id().into(),
                        channel: req.channel,
                        prior_generation: req.prior_generation,
                        first_partition: req.first_partition,
                        last_partition: req.last_partition,
                        manifest_digest: req.manifest_digest,
                        publication_receipt_digest: req.publication_receipt_digest,
                        operation_digest: existing.operation_digest.clone(),
                        receipt_json: existing.receipt_json.clone(),
                    },
                    aos_hub_model::clock::now_unix_secs(),
                )
                .await
                .map_err(failed_precondition)?;
            return Ok(receipt_message(
                existing.operation_digest,
                existing.receipt_json,
            ));
        }
        let receipt = ChannelReceipt {
            schema_version: CHANNEL_RECEIPT.into(),
            destination: req.destination.clone(),
            channel: req.channel.clone(),
            ring: u16::try_from(req.ring).map_err(invalid)?,
            first_partition: u16::try_from(req.first_partition).map_err(invalid)?,
            last_partition: u16::try_from(req.last_partition).map_err(invalid)?,
            prior_generation: u64::try_from(req.prior_generation).map_err(invalid)?,
            new_generation: u64::try_from(new_generation).map_err(invalid)?,
            manifest_digest: parse_digest(&req.manifest_digest)?,
            publication_receipt_digest: parse_digest(&req.publication_receipt_digest)?,
            surface_kind: SurfaceKind::Hub,
            surface_identity: authority.deployment_id().into(),
            committed_at: format_time(now)?,
        };
        receipt.validate().map_err(invalid)?;
        let signed = authority
            .issue_channel(&receipt)
            .await
            .map_err(RpcError::internal)?;
        self.db
            .advance_release_channel(
                &NewReleaseChannelOperation {
                    registry_id: registry.id,
                    deployment_id: authority.deployment_id().into(),
                    channel: req.channel,
                    prior_generation: req.prior_generation,
                    first_partition: req.first_partition,
                    last_partition: req.last_partition,
                    manifest_digest: req.manifest_digest,
                    publication_receipt_digest: req.publication_receipt_digest,
                    operation_digest: signed.digest.clone(),
                    receipt_json: signed.envelope_json.clone(),
                },
                now,
            )
            .await
            .map_err(failed_precondition)?;
        Ok(receipt_message(signed.digest, signed.envelope_json))
    }

    /// Reports whether `publication_id` introduces a new `default_commit` that
    /// requires refreshing the derived Git registry index.
    async fn publication_changes_default_commit(
        &self,
        publication_id: &str,
    ) -> Result<bool, RpcError> {
        let Some(publication) = self
            .db
            .registry_publication(publication_id)
            .await
            .map_err(RpcError::internal)?
        else {
            return Ok(true);
        };
        let Some(commit) = publication
            .default_commit
            .as_deref()
            .filter(|commit| !commit.is_empty())
        else {
            return Ok(false);
        };
        if let Some(parent_id) = publication.parent_publication_id.as_deref()
            && let Some(parent) = self
                .db
                .registry_publication(parent_id)
                .await
                .map_err(RpcError::internal)?
            && parent.default_commit.as_deref() == Some(commit)
        {
            return Ok(false);
        }
        if let Some(status) = self
            .db
            .index_status(publication.registry_id)
            .await
            .map_err(RpcError::internal)?
            && status.state == "fresh"
            && status.last_indexed_commit.as_deref() == Some(commit)
        {
            return Ok(false);
        }
        Ok(true)
    }

    async fn authorize_release(
        &self,
        auth: Option<&str>,
        registry_name: &str,
        bundle_digest: &str,
    ) -> Result<
        (
            aos_hub_db::db::RegistryRecord,
            aos_hub_db::db::ReleaseBundleRecord,
        ),
        RpcError,
    > {
        let claims = self.require_claims(auth)?;
        let registry = self.registry_or_not_found(registry_name).await?;
        let scope = self.registry_scope(&registry).await?;
        self.require_permission(&claims, Permission::Publish, &scope)
            .await?;
        let bundle = self
            .db
            .release_bundle(bundle_digest)
            .await
            .map_err(RpcError::internal)?
            .ok_or_else(|| RpcError::not_found("release bundle"))?;
        if bundle.registry_id != registry.id {
            return Err(RpcError::not_found("release bundle"));
        }
        Ok((registry, bundle))
    }

    /// Returns this deployment's identity when it is the bundle's pinned
    /// staging deployment.
    async fn require_staging_deployment(&self, bundle_digest: &str) -> Result<&str, RpcError> {
        let authority = self
            .release_evidence
            .as_deref()
            .ok_or_else(authority_unavailable)?;
        let bundle = self
            .db
            .release_bundle(bundle_digest)
            .await
            .map_err(RpcError::internal)?
            .ok_or_else(|| RpcError::not_found("release receipt"))?;
        if bundle.staging_deployment_id != authority.deployment_id() {
            return Err(RpcError::FailedPrecondition(
                "staging release receipts are served only by the staging deployment".into(),
            ));
        }
        Ok(authority.deployment_id())
    }

    fn release_authority(
        &self,
        expected_deployment_id: &str,
    ) -> Result<&dyn crate::release_receipt_signer::ReleaseEvidenceAuthority, RpcError> {
        let authority = self
            .release_evidence
            .as_deref()
            .ok_or_else(authority_unavailable)?;
        if authority.deployment_id() != expected_deployment_id {
            return Err(RpcError::FailedPrecondition(
                "release deployment identity does not match".into(),
            ));
        }
        Ok(authority)
    }
}

fn parse_digest(value: &str) -> Result<Sha256Digest, RpcError> {
    Sha256Digest::parse(value).map_err(invalid)
}

fn format_time(now: i64) -> Result<String, RpcError> {
    let seconds = u64::try_from(now).map_err(invalid)?;
    Ok(aos_core::time::format_iso8601_utc(seconds))
}

fn receipt_message(receipt_digest: String, signed_receipt_json: String) -> pb::ReleaseReceipt {
    pb::ReleaseReceipt {
        receipt_digest,
        signed_receipt_json,
    }
}

fn failed_precondition(error: impl std::fmt::Display) -> RpcError {
    RpcError::FailedPrecondition(format!("{error:#}"))
}

fn invalid(error: impl std::fmt::Display) -> RpcError {
    RpcError::invalid(error.to_string())
}

fn authority_unavailable() -> RpcError {
    RpcError::FailedPrecondition("release evidence authority is not configured".into())
}
