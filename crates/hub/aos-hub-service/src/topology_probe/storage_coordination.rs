//! Storage-credential probes, network-boundary coordination, and grant revocation execution.

use anyhow::{Context as _, Result};
use serde::Deserialize;
use sha2::{Digest as _, Sha256};

use aos_hub_db::db::{
    NetworkPolicyCoordinationRevisionSeal, NetworkPolicyDefaultCas, TopologyOperationRecord,
};
use aos_hub_model::clock;
use aos_hub_model::storage::StorageCredentialProbeResult;

use super::controller::DomainProbeController;

#[derive(Debug, Deserialize)]
struct BoundaryCoordinationDetail {
    boundary_id: String,
    target_revision: i64,
    target_content_digest: String,
    old_revisions: Vec<NetworkPolicyCoordinationRevisionSeal>,
    default_cas: Option<BoundaryCoordinationDefaultSeal>,
    actor_kind: String,
    actor_id: Option<i64>,
    actor_label: String,
}

#[derive(Debug, Deserialize)]
struct BoundaryCoordinationDefaultSeal {
    boundary_resource_version: i64,
    previous_revision: Option<i64>,
    previous_resource_version: Option<i64>,
}

#[derive(Debug, Deserialize)]
struct GrantRevocationDetail {
    resource_kind: String,
    resource_stable_id: String,
    resource_generation: i64,
    consumer_scope_key: String,
    expected_grant_resource_version: i64,
    resolutions: Vec<GrantRevocationResolution>,
    actor: String,
    request_id: String,
}

#[derive(Debug, Deserialize)]
struct GrantRevocationResolution {
    source: GrantRevocationPin,
    action_kind: String,
    replacement: Option<GrantRevocationTarget>,
    replacement_resource_version: Option<i64>,
}

#[derive(Debug, Deserialize)]
struct GrantRevocationPin {
    pin_id: String,
    target_kind: String,
    target_stable_id: String,
    target_generation_key: i64,
    target_configuration_digest: String,
    target_resource_version: i64,
}

#[derive(Debug, Deserialize)]
pub(super) struct GrantRevocationTarget {
    #[serde(alias = "resourceKind")]
    pub(super) resource_kind: String,
    #[serde(alias = "resourceStableId")]
    pub(super) resource_stable_id: String,
    #[serde(alias = "resourceGeneration")]
    pub(super) resource_generation: i64,
    #[serde(alias = "configurationDigest")]
    pub(super) configuration_digest: String,
    #[serde(alias = "expectedResourceVersion")]
    pub(super) expected_resource_version: String,
}

impl DomainProbeController {
    pub(super) async fn run_storage_credential_claimed(
        &self,
        operation: &TopologyOperationRecord,
    ) -> Result<()> {
        let detail: serde_json::Value = serde_json::from_str(&operation.detail_json)
            .context("storage credential operation has malformed detail")?;
        let purpose = detail
            .get("purpose")
            .and_then(serde_json::Value::as_str)
            .context("storage credential operation has no purpose")?
            .to_owned();
        let generation = detail
            .get("credentialGeneration")
            .and_then(serde_json::Value::as_i64)
            .context("storage credential operation has no generation")?;
        let expected_head_version = detail
            .get("credentialHeadResourceVersion")
            .and_then(serde_json::Value::as_i64)
            .context("storage credential operation has no head version")?;
        let probe_token = detail
            .get("probeToken")
            .and_then(serde_json::Value::as_str)
            .context("storage credential operation has no durable probe token")?;
        anyhow::ensure!(
            probe_token.len() == 64
                && probe_token
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f')),
            "storage credential operation has an invalid probe token"
        );
        let target = self
            .db
            .topology_operation_targets(&operation.operation_id)
            .await?
            .into_iter()
            .find(|target| target.role == "primary" && target.target_kind == "binding")
            .context("storage credential operation has no binding target")?;
        let binding = self
            .db
            .binding_by_stable_id(&target.stable_id)
            .await?
            .context("storage credential binding no longer exists")?;
        anyhow::ensure!(
            binding.resource_version == target.generation_key,
            "binding changed before credential probe"
        );
        let credential = self
            .db
            .binding_credential_revision(binding.id, &purpose, generation)
            .await?
            .context("storage credential generation no longer exists")?;
        let now = clock::now_unix_secs();
        let (evidence, checkpoint) = if credential.head_resource_version == expected_head_version {
            let evidence = self
                .storage_credential_probe
                .probe(&binding, &credential, &operation.operation_id, probe_token)
                .await?;
            anyhow::ensure!(
                evidence.valid == evidence.error.is_none(),
                "storage credential adapter returned inconsistent evidence"
            );
            let probe_error = evidence
                .error
                .as_deref()
                .map(crate::jobs::redacted_operation_failure);
            let checkpoint_detail = serde_json::json!({
                "bindingId": target.stable_id,
                "purpose": purpose,
                "credentialGeneration": generation,
                "credentialHeadResourceVersion": expected_head_version,
                "bindingWriteStateResourceVersion": detail.get("bindingWriteStateResourceVersion"),
                "bindingWriteRevision": detail.get("bindingWriteRevision"),
                "probeToken": probe_token,
                "probeResult": if evidence.valid { "valid" } else { "invalid" },
                "probeError": probe_error.as_deref(),
                "conditionalWritesSupported": evidence.conditional_writes_supported,
                "evidence": evidence.evidence,
            })
            .to_string();
            let checkpoint = self
                .db
                .update_topology_operation(
                    &operation.operation_id,
                    operation.resource_version,
                    "running",
                    0,
                    Some(1),
                    &checkpoint_detail,
                    None,
                    operation.started_at.or(Some(now)),
                    None,
                )
                .await?;
            let state = if evidence.valid { "valid" } else { "invalid" };
            self.db
                .validate_probed_binding_credential_revision(
                    &binding,
                    &credential,
                    &checkpoint,
                    state,
                    probe_error.as_deref(),
                )
                .await?;
            let committed = self
                .db
                .topology_operation(&checkpoint.operation_id)
                .await?
                .context("validated probe checkpoint disappeared")?;
            anyhow::ensure!(
                committed.resource_version == checkpoint.resource_version + 1
                    && committed.state == "running",
                "validated probe claim changed"
            );
            (evidence, committed)
        } else if credential.head_resource_version == expected_head_version + 1 {
            anyhow::ensure!(
                detail
                    .get("validationCommitted")
                    .and_then(serde_json::Value::as_bool)
                    == Some(true)
                    && detail
                        .get("validatedCredentialHeadResourceVersion")
                        .and_then(serde_json::Value::as_i64)
                        == Some(credential.head_resource_version)
                    && self
                        .db
                        .current_binding_credential(binding.id, &purpose)
                        .await?
                        .is_some_and(|head| head.generation == generation
                            && head.head_resource_version == credential.head_resource_version),
                "credential head advanced without this original committed validation"
            );
            let state = detail
                .get("probeResult")
                .and_then(serde_json::Value::as_str)
                .context("credential probe advanced without durable evidence")?;
            let valid = match state {
                "valid" => true,
                "invalid" => false,
                _ => anyhow::bail!("credential probe checkpoint has an invalid result"),
            };
            anyhow::ensure!(
                credential.validation_state == state,
                "credential validation does not match its durable evidence"
            );
            let error = detail
                .get("probeError")
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned);
            anyhow::ensure!(
                valid == error.is_none(),
                "credential probe checkpoint is inconsistent"
            );
            let conditional_writes_supported = detail
                .get("conditionalWritesSupported")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
            let evidence_value = detail
                .get("evidence")
                .cloned()
                .context("credential probe checkpoint has no evidence")?;
            (
                StorageCredentialProbeResult {
                    valid,
                    conditional_writes_supported,
                    error,
                    evidence: evidence_value,
                },
                operation.clone(),
            )
        } else {
            anyhow::bail!("storage credential head changed before its probe completed")
        };
        let state = if evidence.valid { "valid" } else { "invalid" };
        if purpose == "write" && evidence.valid {
            self.record_storage_write_evidence(
                &binding,
                &credential,
                &checkpoint,
                evidence.conditional_writes_supported,
            )
            .await?;
        }
        let completed_detail = serde_json::json!({
            "bindingId": target.stable_id,
            "purpose": purpose,
            "credentialGeneration": generation,
            "credentialHeadResourceVersion": expected_head_version,
            "bindingWriteStateResourceVersion": detail.get("bindingWriteStateResourceVersion"),
            "bindingWriteRevision": detail.get("bindingWriteRevision"),
            "validationCommitted": true,
            "validatedCredentialHeadResourceVersion": expected_head_version + 1,
            "probeToken": probe_token,
            "result": state,
            "conditionalWritesSupported": evidence.conditional_writes_supported,
            "evidence": evidence.evidence,
        })
        .to_string();
        self.db
            .update_topology_operation(
                &operation.operation_id,
                checkpoint.resource_version,
                "succeeded",
                1,
                Some(1),
                &completed_detail,
                None,
                checkpoint.started_at.or(Some(now)),
                Some(now),
            )
            .await?;
        Ok(())
    }

    async fn record_storage_write_evidence(
        &self,
        binding: &aos_hub_db::db::BindingRecord,
        credential: &aos_hub_db::db::BindingCredentialRevisionRecord,
        claim: &TopologyOperationRecord,
        conditional_writes_supported: bool,
    ) -> Result<()> {
        let capability_fingerprint = hex::encode(Sha256::digest(serde_json::to_vec(&(
            binding.kind.as_str(),
            true,
            conditional_writes_supported,
        ))?));
        let revision_fingerprint = hex::encode(Sha256::digest(serde_json::to_vec(&(
            credential.secret_version_ref.as_str(),
            credential.generation,
            capability_fingerprint.as_str(),
        ))?));
        let revision = self
            .db
            .create_binding_write_revision(&aos_hub_db::db::NewBindingWriteRevision {
                binding_id: binding.id,
                write_credential_generation: credential.generation,
                writes_supported: true,
                conditional_writes_supported,
                revision_fingerprint,
                capability_fingerprint,
            })
            .await?;
        let observation = self
            .db
            .binding_write_observation(binding.id, revision.revision)
            .await?;
        if !observation
            .as_ref()
            .is_some_and(|observation| observation.state == "valid")
        {
            self.db
                .observe_binding_write_revision(
                    binding.id,
                    revision.revision,
                    "valid",
                    None,
                    observation.map(|observation| observation.observation_version),
                )
                .await?;
        }
        let write_state = self
            .db
            .binding_write_state(binding.id)
            .await?
            .context("binding write state is missing")?;
        if write_state.current_write_revision != Some(revision.revision) {
            self.db
                .select_probed_binding_write_revision(binding, credential, claim, revision.revision)
                .await?;
        }
        Ok(())
    }

    pub(super) async fn run_boundary_coordination_claimed(
        &self,
        operation: &TopologyOperationRecord,
    ) -> Result<()> {
        let detail: BoundaryCoordinationDetail = serde_json::from_str(&operation.detail_json)
            .context("boundary coordination operation has malformed detail")?;
        self.db
            .reclaim_stale_topology_pin_resolution_jobs(
                &operation.operation_id,
                aos_hub_db::db::PIN_RESOLUTION_JOB_LEASE_TIMEOUT_SECS,
                aos_hub_model::clock::now_unix_secs(),
            )
            .await?;
        let jobs = self
            .db
            .topology_pin_resolution_jobs(&operation.operation_id)
            .await?;
        anyhow::ensure!(
            operation.progress_total == Some(i64::try_from(jobs.len())?),
            "boundary coordination child-job count changed"
        );
        for pending in jobs.iter().filter(|job| job.state != "succeeded") {
            let Some(job) = self
                .db
                .claim_topology_pin_resolution_job(
                    &pending.operation_id,
                    &pending.pin_id,
                    pending.resource_version,
                )
                .await?
            else {
                continue;
            };
            let result = async {
                match (job.source_target_kind.as_str(), job.action_kind.as_str()) {
                    ("endpoint", "move_endpoint") => {
                        self.db
                            .execute_endpoint_pin_move(
                                &job,
                                "system",
                                None,
                                "system:boundary-coordination",
                            )
                            .await?;
                    }
                    ("endpoint", "release") => {
                        if let Some(endpoint) =
                            self.db.endpoint(&job.source_target_stable_id).await?
                        {
                            anyhow::ensure!(
                                endpoint.resource_version == job.source_target_resource_version,
                                "source endpoint changed before release"
                            );
                            self.db
                                .delete_endpoint(
                                    &job.source_target_stable_id,
                                    job.source_target_resource_version,
                                    "system",
                                    None,
                                    "system:boundary-coordination",
                                )
                                .await?;
                        }
                    }
                    ("route", "replace_route" | "release") => {
                        let route = self
                            .db
                            .route(&job.source_target_stable_id)
                            .await?
                            .context("source route disappeared before disable")?;
                        if route.enabled {
                            anyhow::ensure!(
                                route.resource_version == job.source_target_resource_version
                                    && route.configuration_generation
                                        == Some(job.source_target_generation_key)
                                    && route.configuration_digest.as_deref()
                                        == Some(job.source_target_configuration_digest.as_str()),
                                "source route changed before disable"
                            );
                            let mut snapshot = self
                                .db
                                .route_snapshot(&job.source_target_stable_id)
                                .await?
                                .context("source route snapshot disappeared before disable")?;
                            snapshot.spec.enabled = false;
                            self.db
                                .update_route(
                                    &job.source_target_stable_id,
                                    &snapshot.spec,
                                    &snapshot.canonical_url,
                                    job.source_target_resource_version,
                                    "system:boundary-coordination",
                                )
                                .await?;
                        } else {
                            anyhow::ensure!(
                                route.resource_version == job.source_target_resource_version + 1,
                                "disabled source route does not match the sealed resolution"
                            );
                        }
                    }
                    _ => anyhow::bail!("unsupported boundary pin-resolution job"),
                }
                self.db.acknowledge_topology_pin_resolution_job(&job).await
            }
            .await;
            if let Err(error) = result {
                let message = crate::jobs::redacted_operation_failure(&format!("{error:#}"));
                self.db
                    .fail_topology_pin_resolution_job(&job, &message)
                    .await?;
                let now = clock::now_unix_secs();
                self.db
                    .update_topology_operation(
                        &operation.operation_id,
                        operation.resource_version,
                        "failed",
                        i64::try_from(
                            self.db
                                .topology_pin_resolution_jobs(&operation.operation_id)
                                .await?
                                .iter()
                                .filter(|job| job.state == "succeeded")
                                .count(),
                        )?,
                        operation.progress_total,
                        &operation.detail_json,
                        Some(&message),
                        operation.started_at.or(Some(now)),
                        Some(now),
                    )
                    .await?;
                return Ok(());
            }
        }
        let final_jobs = self
            .db
            .topology_pin_resolution_jobs(&operation.operation_id)
            .await?;
        anyhow::ensure!(
            final_jobs.iter().all(|job| job.state == "succeeded"),
            "boundary coordination left unacknowledged child jobs"
        );
        let default_cas = detail.default_cas.map(|seal| NetworkPolicyDefaultCas {
            boundary_resource_version: seal.boundary_resource_version,
            previous_revision: seal.previous_revision,
            previous_resource_version: seal.previous_resource_version,
        });
        self.db
            .finalize_network_policy_coordination(
                &operation.operation_id,
                operation.resource_version,
                &detail.boundary_id,
                detail.target_revision,
                &detail.target_content_digest,
                &detail.old_revisions,
                default_cas.as_ref(),
                &detail.actor_kind,
                detail.actor_id,
                &detail.actor_label,
            )
            .await
    }

    pub(super) async fn run_grant_revocation_claimed(
        &self,
        operation: &TopologyOperationRecord,
    ) -> Result<()> {
        let detail: GrantRevocationDetail = serde_json::from_str(&operation.detail_json)
            .context("grant revocation operation has malformed detail")?;
        anyhow::ensure!(
            operation.progress_total == Some(i64::try_from(detail.resolutions.len())? + 1),
            "grant revocation work count changed"
        );
        for resolution in &detail.resolutions {
            match (
                resolution.source.target_kind.as_str(),
                resolution.action_kind.as_str(),
            ) {
                ("route", "replace_route" | "release") => {
                    if let Some(target) = resolution.replacement.as_ref() {
                        let replacement = self
                            .db
                            .route(&target.resource_stable_id)
                            .await?
                            .context("replacement route disappeared")?;
                        anyhow::ensure!(
                            target.resource_kind == "route"
                                && replacement.enabled
                                && replacement.resource_version
                                    == resolution
                                        .replacement_resource_version
                                        .context("replacement route version is absent")?
                                && replacement.configuration_generation
                                    == Some(target.resource_generation)
                                && replacement.configuration_digest.as_deref()
                                    == Some(target.configuration_digest.as_str())
                                && target.expected_resource_version
                                    == replacement.resource_version.to_string(),
                            "replacement route changed before grant revocation"
                        );
                    }
                    let route = self
                        .db
                        .route(&resolution.source.target_stable_id)
                        .await?
                        .context("source route disappeared")?;
                    if route.enabled {
                        anyhow::ensure!(
                            route.resource_version == resolution.source.target_resource_version
                                && route.configuration_generation
                                    == Some(resolution.source.target_generation_key)
                                && route.configuration_digest.as_deref()
                                    == Some(resolution.source.target_configuration_digest.as_str()),
                            "source route changed before grant revocation"
                        );
                        let mut snapshot = self
                            .db
                            .route_snapshot(&resolution.source.target_stable_id)
                            .await?
                            .context("source route snapshot disappeared")?;
                        snapshot.spec.enabled = false;
                        self.db
                            .update_route(
                                &resolution.source.target_stable_id,
                                &snapshot.spec,
                                &snapshot.canonical_url,
                                resolution.source.target_resource_version,
                                "system:grant-revocation",
                            )
                            .await?;
                    } else {
                        anyhow::ensure!(
                            route.resource_version == resolution.source.target_resource_version + 1,
                            "disabled source route is not the sealed transition"
                        );
                    }
                }
                ("endpoint" | "listener", "move_endpoint") => {
                    let target = resolution
                        .replacement
                        .as_ref()
                        .context("endpoint move has no replacement")?;
                    let endpoint = self
                        .db
                        .endpoint(&resolution.source.target_stable_id)
                        .await?
                        .context("source endpoint disappeared")?;
                    if endpoint.desired_generation != Some(target.resource_generation) {
                        let revision = self
                            .db
                            .endpoint_revision(
                                &target.resource_stable_id,
                                target.resource_generation,
                            )
                            .await?
                            .context("replacement endpoint generation disappeared")?;
                        anyhow::ensure!(
                            target.resource_kind == "endpoint"
                                && target.resource_stable_id == resolution.source.target_stable_id
                                && revision.content_digest == target.configuration_digest
                                && resolution.replacement_resource_version
                                    == Some(endpoint.resource_version)
                                && target.expected_resource_version
                                    == endpoint.resource_version.to_string(),
                            "replacement endpoint changed or changes stable identity"
                        );
                        self.db
                            .activate_staged_endpoint_generation(
                                &target.resource_stable_id,
                                target.resource_generation,
                                resolution.source.target_resource_version,
                                false,
                                "system",
                                None,
                                "system:grant-revocation",
                            )
                            .await?;
                    } else {
                        anyhow::ensure!(
                            endpoint.resource_version
                                == resolution.source.target_resource_version + 1,
                            "selected endpoint is not the sealed transition"
                        );
                    }
                }
                ("endpoint" | "listener", "release") => {
                    if let Some(endpoint) = self
                        .db
                        .endpoint(&resolution.source.target_stable_id)
                        .await?
                    {
                        anyhow::ensure!(
                            endpoint.resource_version == resolution.source.target_resource_version
                                && endpoint.desired_generation
                                    == Some(resolution.source.target_generation_key),
                            "source endpoint changed before release"
                        );
                        self.db
                            .delete_endpoint(
                                &resolution.source.target_stable_id,
                                resolution.source.target_resource_version,
                                "system",
                                None,
                                "system:grant-revocation",
                            )
                            .await?;
                    }
                }
                ("placement", "release") => {
                    let placement_id = resolution
                        .source
                        .target_stable_id
                        .split(':')
                        .nth(1)
                        .and_then(|value| value.parse::<i64>().ok())
                        .context("placement pin has malformed stable identity")?;
                    if let Some(placement) = self.db.surface_placement(placement_id).await? {
                        let digest =
                            hex::encode(Sha256::digest(serde_json::to_vec(&serde_json::json!({
                                "binding_id": placement.binding_id,
                                "prefix": placement.prefix,
                                "kind": placement.kind,
                                "desired_state": placement.desired_state,
                                "desired_read_enabled": placement.desired_read_enabled,
                                "read_order": placement.read_order,
                            }))?));
                        anyhow::ensure!(
                            placement.resource_version == resolution.source.target_resource_version
                                && placement.write_spec_version
                                    == resolution.source.target_generation_key
                                && digest == resolution.source.target_configuration_digest
                                && placement.desired_state == "offline"
                                && !placement.effective_read_enabled
                                && !placement.effective_write_enabled,
                            "placement must be exact, offline, and drain-complete before release"
                        );
                        anyhow::ensure!(
                            self.db
                                .delete_surface_placement(
                                    placement.id,
                                    resolution.source.target_resource_version,
                                )
                                .await?,
                            "placement is not delete-eligible"
                        );
                    }
                }
                _ => anyhow::bail!(
                    "unsupported grant pin action '{}' for '{}' ({})",
                    resolution.action_kind,
                    resolution.source.target_kind,
                    resolution.source.pin_id
                ),
            }
        }
        let binding_id = if detail.resource_kind == "binding" {
            Some(
                self.db
                    .binding_by_stable_id(&detail.resource_stable_id)
                    .await?
                    .context("grant binding disappeared")?
                    .id,
            )
        } else {
            None
        };
        let resource = match detail.resource_kind.as_str() {
            "binding" => aos_hub_db::db::GrantResource::Binding {
                id: binding_id.context("grant binding id is absent")?,
                stable_id: &detail.resource_stable_id,
            },
            "network_policy" => aos_hub_db::db::GrantResource::NetworkPolicy {
                id: &detail.resource_stable_id,
            },
            "endpoint" => aos_hub_db::db::GrantResource::Endpoint {
                id: &detail.resource_stable_id,
                generation: detail.resource_generation,
            },
            "gateway" => aos_hub_db::db::GrantResource::Gateway {
                id: &detail.resource_stable_id,
                generation: detail.resource_generation,
            },
            _ => anyhow::bail!("unknown grant resource kind"),
        };
        match self
            .db
            .load_consumer_scope_grant(resource, &detail.consumer_scope_key)
            .await?
        {
            Some(grant) if grant.state == "active" => {
                self.db
                    .revoke_consumer_scope(
                        resource,
                        &detail.consumer_scope_key,
                        detail.expected_grant_resource_version,
                        &detail.actor,
                        &detail.request_id,
                    )
                    .await?;
            }
            Some(grant)
                if grant.state == "revoked"
                    && grant.resource_version == detail.expected_grant_resource_version + 1 => {}
            Some(_) => anyhow::bail!("grant changed before coordinated revocation"),
            None => anyhow::ensure!(
                detail.resource_kind == "endpoint"
                    && self
                        .db
                        .endpoint(&detail.resource_stable_id)
                        .await?
                        .is_none(),
                "grant disappeared without its terminal endpoint deletion"
            ),
        }
        let now = clock::now_unix_secs();
        self.db
            .update_topology_operation(
                &operation.operation_id,
                operation.resource_version,
                "succeeded",
                operation
                    .progress_total
                    .context("grant revocation total is absent")?,
                operation.progress_total,
                &operation.detail_json,
                None,
                operation.started_at.or(Some(now)),
                Some(now),
            )
            .await?;
        Ok(())
    }
}
