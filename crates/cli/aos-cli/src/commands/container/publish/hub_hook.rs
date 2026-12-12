//! Hub ConnectRPC adapter and verified publication commit/abort state machine.

use anyhow::{Context, Result, bail, ensure};
use aos_hub_client::{HubClient, hub_rpc, hub_types};
use aos_oci::{
    VerifiedPublicationCommit, VerifiedPublicationHook, VerifiedPublicationRequest,
    VerifiedPublicationResult, VerifiedPublicationSession,
};
use aos_oci_types::{Sha256Digest, to_canonical_json};
use tokio_util::sync::CancellationToken;

pub(in crate::commands::container) struct HubPublicationAdapter {
    pub(in crate::commands::container) client: HubClient,
}

impl VerifiedPublicationHook for HubPublicationAdapter {
    async fn begin(
        &self,
        request: &VerifiedPublicationRequest,
        cancellation: &CancellationToken,
    ) -> Result<VerifiedPublicationSession> {
        ensure_publication_active(cancellation)?;
        let container_release_json = to_canonical_json(&request.release)?;
        let response = self
            .client
            .call_topology(
                hub_rpc::BeginContainerPublication,
                &hub_types::BeginContainerPublicationRequest {
                    registry: request.registry.clone(),
                    repository: request.repository.to_string(),
                    container_release_json,
                    target_tag: request.target_tag.clone().unwrap_or_default(),
                    expected_tag_resource_version: request
                        .expected_tag_version
                        .clone()
                        .unwrap_or_default(),
                    expected_tag_digest: request
                        .expected_tag_digest
                        .map(|digest| digest.to_string())
                        .unwrap_or_default(),
                    idempotency_key: request.idempotency_key.clone(),
                    target_kind: request.target_kind.clone(),
                },
            )
            .await?;
        publication_session(response)
    }

    async fn get(
        &self,
        publication_id: &str,
        cancellation: &CancellationToken,
    ) -> Result<VerifiedPublicationSession> {
        ensure_publication_active(cancellation)?;
        let response = self
            .client
            .call_topology(
                hub_rpc::GetContainerPublication,
                &hub_types::GetContainerPublicationRequest {
                    publication_id: publication_id.to_string(),
                    registry: String::new(),
                },
            )
            .await?;
        publication_session(response)
    }

    async fn commit(
        &self,
        request: &VerifiedPublicationCommit,
        cancellation: &CancellationToken,
    ) -> Result<VerifiedPublicationResult> {
        ensure_publication_active(cancellation)?;
        let response = self
            .client
            .call_topology(
                hub_rpc::CommitContainerPublication,
                &hub_types::CommitContainerPublicationRequest {
                    publication_id: request.publication_id.clone(),
                    expected_resource_version: request.resource_version.clone(),
                    idempotency_key: request.idempotency_key.clone(),
                    confirmation_hash: request.confirmation_hash.to_string(),
                },
            )
            .await?;
        publication_result(response)
    }

    async fn abort(
        &self,
        publication_id: &str,
        resource_version: &str,
        idempotency_key: &str,
        cancellation: &CancellationToken,
    ) -> Result<()> {
        ensure_publication_active(cancellation)?;
        let response = self
            .client
            .call_topology(
                hub_rpc::AbortContainerPublication,
                &hub_types::AbortContainerPublicationRequest {
                    publication_id: publication_id.to_string(),
                    expected_resource_version: resource_version.to_string(),
                    idempotency_key: idempotency_key.to_string(),
                },
            )
            .await?;
        ensure!(
            response.publication_id == publication_id && response.state == "aborted",
            "Hub did not confirm the requested container publication abort"
        );
        Ok(())
    }
}

pub(in crate::commands::container) fn publication_session(
    publication: hub_types::ContainerPublication,
) -> Result<VerifiedPublicationSession> {
    ensure!(
        !publication.publication_id.is_empty(),
        "Hub returned a container publication without an id"
    );
    ensure!(
        !publication.resource_version.is_empty(),
        "Hub returned a container publication without a resource version"
    );
    ensure!(
        !publication.state.is_empty(),
        "Hub returned a container publication without a state"
    );
    let (topology_digest, required_placement_count, source_kind) =
        publication_topology(&publication)?;
    Ok(VerifiedPublicationSession {
        publication_id: publication.publication_id,
        resource_version: publication.resource_version,
        expires_at: publication.expires_at,
        state: publication.state,
        confirmation_hash: Sha256Digest::parse(&publication.confirmation_hash)
            .context("Hub returned an invalid publication confirmation hash")?,
        topology_digest,
        required_placement_count,
        source_kind,
    })
}

pub(in crate::commands::container) fn publication_result(
    publication: hub_types::ContainerPublication,
) -> Result<VerifiedPublicationResult> {
    ensure!(
        publication.state == "ready",
        "Hub commit returned container publication state '{}'",
        publication.state
    );
    ensure!(
        !publication.verified_release_root.is_empty(),
        "Hub ready publication omitted its verified release root"
    );
    let root_index_digest = Sha256Digest::parse(&publication.root_digest)
        .context("Hub returned an invalid root index digest")?;
    let verified_release_root = Sha256Digest::parse(&publication.verified_release_root)
        .context("Hub returned an invalid verified release root")?;
    ensure!(
        verified_release_root == root_index_digest,
        "Hub verified release root differs from its container index"
    );
    let (topology_digest, required_placement_count, source_kind) =
        publication_topology(&publication)?;
    Ok(VerifiedPublicationResult {
        publication_id: publication.publication_id,
        resource_version: publication.resource_version,
        verified_release_root,
        root_index_digest,
        target_tag: (!publication.target_tag.is_empty()).then_some(publication.target_tag),
        topology_digest,
        required_placement_count,
        source_kind,
    })
}

pub(in crate::commands::container) fn publication_topology(
    publication: &hub_types::ContainerPublication,
) -> Result<(Sha256Digest, u64, String)> {
    let topology_digest = Sha256Digest::parse(&publication.topology_digest)
        .context("Hub returned an invalid publication topology digest")?;
    let required_placement_count = u64::try_from(publication.required_placement_count)
        .context("Hub returned a negative required placement count")?;
    ensure!(
        required_placement_count > 0,
        "Hub returned a publication without required placements"
    );
    ensure!(
        matches!(publication.source_kind.as_str(), "release" | "channel"),
        "Hub returned invalid publication source kind '{}'",
        publication.source_kind
    );
    Ok((
        topology_digest,
        required_placement_count,
        publication.source_kind.clone(),
    ))
}

pub(in crate::commands::container) async fn publish_verified(
    hook: &impl VerifiedPublicationHook,
    request: &VerifiedPublicationRequest,
    cancellation: &CancellationToken,
) -> Result<VerifiedPublicationResult> {
    let begun = hook.begin(request, cancellation).await?;
    let current = hook
        .get(&begun.publication_id, cancellation)
        .await
        .context(
            "publication began, but its current state could not be recovered; retry with the same --idempotency-key",
        )?;
    ensure!(
        current.publication_id == begun.publication_id,
        "Hub recovered a different container publication"
    );
    ensure!(
        current.topology_digest == begun.topology_digest
            && current.required_placement_count == begun.required_placement_count
            && current.source_kind == begun.source_kind,
        "Hub changed the frozen container publication topology"
    );
    if current.confirmation_hash != begun.confirmation_hash {
        abort_confirmed_publication(hook, request, &current, cancellation).await?;
        bail!("Hub changed the frozen container publication confirmation hash");
    }
    ensure!(
        current.state != "aborted",
        "container publication is already aborted"
    );

    let commit = VerifiedPublicationCommit {
        publication_id: current.publication_id.clone(),
        resource_version: current.resource_version.clone(),
        idempotency_key: publication_retry_key(&request.idempotency_key, "commit"),
        confirmation_hash: current.confirmation_hash,
    };
    match hook.commit(&commit, cancellation).await {
        Ok(result) => validate_publication_result(request, &current, result),
        Err(commit_error) => {
            let recovered = hook
                .get(&current.publication_id, cancellation)
                .await
                .with_context(|| {
                    format!(
                        "container publication commit failed ({commit_error:#}); its outcome is ambiguous, so it was not aborted; retry with the same --idempotency-key"
                    )
                })?;
            ensure!(
                recovered.publication_id == current.publication_id,
                "Hub recovered a different container publication after commit failure"
            );
            ensure!(
                recovered.confirmation_hash == current.confirmation_hash,
                "Hub changed the frozen container publication after commit failure; the ambiguous publication was not aborted"
            );
            if recovered.state == "ready" {
                let retry = VerifiedPublicationCommit {
                    publication_id: recovered.publication_id.clone(),
                    resource_version: recovered.resource_version.clone(),
                    idempotency_key: commit.idempotency_key,
                    confirmation_hash: recovered.confirmation_hash,
                };
                return hook
                    .commit(&retry, cancellation)
                    .await
                    .and_then(|result| validate_publication_result(request, &recovered, result))
                    .with_context(|| {
                        format!(
                            "container publication committed, but result recovery failed after the initial error: {commit_error:#}"
                        )
                    });
            }
            if recovered.state != "aborted" {
                abort_confirmed_publication(hook, request, &recovered, cancellation)
                    .await
                    .with_context(|| {
                        format!(
                            "container publication commit failed ({commit_error:#}) and safe abort also failed"
                        )
                    })?;
            }
            Err(commit_error).context("container publication was not committed and is aborted")
        }
    }
}

async fn abort_confirmed_publication(
    hook: &impl VerifiedPublicationHook,
    request: &VerifiedPublicationRequest,
    session: &VerifiedPublicationSession,
    cancellation: &CancellationToken,
) -> Result<()> {
    ensure!(
        session.state != "ready",
        "refusing to abort an already committed container publication"
    );
    if session.state == "aborted" {
        return Ok(());
    }
    hook.abort(
        &session.publication_id,
        &session.resource_version,
        &publication_retry_key(&request.idempotency_key, "abort"),
        cancellation,
    )
    .await
}

fn publication_retry_key(base: &str, operation: &str) -> String {
    format!("{base}:{operation}")
}

pub(in crate::commands::container) fn validate_publication_result(
    request: &VerifiedPublicationRequest,
    session: &VerifiedPublicationSession,
    result: VerifiedPublicationResult,
) -> Result<VerifiedPublicationResult> {
    ensure!(
        result.verified_release_root == request.release.oci.index.digest
            && result.root_index_digest == request.release.oci.index.digest,
        "Hub committed a verified release root different from the signed sidecar"
    );
    ensure!(
        result.target_tag == request.target_tag,
        "Hub committed a different target tag than requested"
    );
    ensure!(
        result.topology_digest == session.topology_digest
            && result.required_placement_count == session.required_placement_count,
        "Hub committed a different placement topology than the frozen publication"
    );
    ensure!(
        result.source_kind == request.target_kind && result.source_kind == session.source_kind,
        "Hub committed a different tag source kind than requested"
    );
    Ok(result)
}

pub(super) fn ensure_publication_active(cancellation: &CancellationToken) -> Result<()> {
    ensure!(
        !cancellation.is_cancelled(),
        "container publication cancelled"
    );
    Ok(())
}
