//! Hub deployment surfaces reached through the Hub publication RPCs.
//!
//! The Hub owns its publication protocol: objects are uploaded into a staged
//! registry publication and committed, the release-scoped RPCs bind the
//! bundle to that publication and sign receipts with the deployment's receipt
//! key, and channel advances commit generation, frontier, and partitions in
//! one transaction. The Hub issues the same publication and channel receipt
//! shapes as static surfaces, signed by its deployment receipt keys, and the
//! coordinator retains them verbatim.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use anyhow::{Context as _, Result, bail};
use aos_cli_ui::output::Printer;
use aos_hub_client::hub::{HubClient, hub_rpc};
use aos_hub_client::hub_types::RegistryPublication;
use aos_release_format::digest::Sha256Digest;
use aos_release_format::plan::{PlannedSurface, SurfaceRole};
use aos_release_format::receipt::ChannelReceipt;
use async_trait::async_trait;
use url::Url;

use super::{
    ChannelAdvance, ChannelExpectation, ContainerGraphUpload, PublicationRequest, PublishedSurface,
    SignedReceipt, StagedSurface, SurfaceClient, SurfaceObject, TimestampPublication,
    TimestampReceipt,
};
use aos_hub_client::DirectUploadOptions;
use aos_registry_authoring::registry::hub_publication::{
    PublicationAccess, direct_upload_options, prepare_registry_publication_with_options,
    upload_registry_publication_with_options,
};
use aos_release_coordinator::readback::{self, ReadBackPolicy, ReadBackReport};

/// Path of the only mutable TUF pointer.
const TIMESTAMP_PATH: &str = "tuf/timestamp.json";

/// Page size used when scanning registry publications for non-failed entries.
const PUBLICATION_LIST_PAGE_SIZE: u32 = 200;

/// Upper bound on pages scanned when verifying no non-failed publications exist.
const MAX_PUBLICATION_LIST_PAGES: usize = 64;

/// Page size used when scanning registry channels for authoritative generation.
const CHANNEL_LIST_PAGE_SIZE: u32 = 200;

/// Upper bound on pages scanned when resolving a channel's authoritative generation.
const MAX_CHANNEL_LIST_PAGES: usize = 64;

/// Maximum time to wait for asynchronous post-commit registry indexing to
/// converge before proceeding to channel advance or returning from publication.
const REGISTRY_INDEX_CONVERGENCE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(600);

/// Scans registry publications across all states (`state = ""`, `page_size = 200`)
/// and returns the first publication whose `state != "failed"`, or `None` when
/// every publication is `failed` (or the registry has no publications).
///
/// Fails closed if the Hub returns an empty page with a non-empty continuation
/// token, repeats a continuation token, or exceeds [`MAX_PUBLICATION_LIST_PAGES`].
///
/// # Errors
///
/// Returns an error if any Hub RPC fails or pagination is malformed or unbounded.
pub(crate) async fn find_non_failed_hub_publication(
    hub: &HubClient,
    registry: &str,
) -> Result<Option<RegistryPublication>> {
    let mut page_token = String::new();
    let mut seen_tokens = BTreeSet::new();
    for _ in 0..MAX_PUBLICATION_LIST_PAGES {
        let page = hub
            .call_topology(
                hub_rpc::ListRegistryPublications,
                &aos_hub_api::ListRegistryPublicationsRequest {
                    registry: registry.to_owned(),
                    state: String::new(),
                    page_size: PUBLICATION_LIST_PAGE_SIZE,
                    page_token: page_token.clone(),
                },
            )
            .await?;
        if let Some(non_failed) = page
            .publications
            .iter()
            .find(|publication| publication.state != "failed")
        {
            return Ok(Some(non_failed.clone()));
        }
        if page.next_page_token.is_empty() {
            return Ok(None);
        }
        if page.publications.is_empty() {
            bail!(
                "Hub returned an empty registry-publication page with a continuation token for \
                 {registry}"
            );
        }
        if !seen_tokens.insert(page.next_page_token.clone()) {
            bail!(
                "Hub repeated registry-publication pagination token '{}' for {registry}",
                page.next_page_token
            );
        }
        page_token = page.next_page_token;
    }
    bail!(
        "Hub registry-publication listing for {registry} exceeded {MAX_PUBLICATION_LIST_PAGES} pages"
    )
}

/// Scans `ChannelService/ListChannels` for `registry` and returns the
/// authoritative compare-and-swap generation of `channel`, or `0` when the
/// registry exists and has no active row for `channel` yet (first release).
///
/// Querying `ListChannels` rather than `GetChannel` keeps a missing registry
/// fail-closed (`not_found` error) while cleanly distinguishing an uncreated
/// channel (`0`). Fails closed on any Hub RPC error, empty page with a
/// continuation token, repeated continuation token, or page limit overflow.
///
/// # Errors
///
/// Returns an error if any Hub RPC fails or pagination is malformed or unbounded.
async fn find_hub_channel_generation(
    hub: &HubClient,
    registry: &str,
    channel: &str,
) -> Result<u64> {
    let mut page_token = String::new();
    let mut seen_tokens = BTreeSet::new();
    for _ in 0..MAX_CHANNEL_LIST_PAGES {
        let page = hub
            .call_topology(
                hub_rpc::ListChannels,
                &aos_hub_api::ListChannelsRequest {
                    slug: registry.to_owned(),
                    page_size: CHANNEL_LIST_PAGE_SIZE,
                    page_token: page_token.clone(),
                },
            )
            .await?;
        if let Some(found) = page.channels.iter().find(|entry| entry.name == channel) {
            return Ok(found.generation);
        }
        if page.next_page_token.is_empty() {
            return Ok(0);
        }
        if page.channels.is_empty() {
            bail!("Hub returned an empty channel page with a continuation token for {registry}");
        }
        if !seen_tokens.insert(page.next_page_token.clone()) {
            bail!(
                "Hub repeated channel pagination token '{}' for {registry}",
                page.next_page_token
            );
        }
        page_token = page.next_page_token;
    }
    bail!("Hub channel listing for {registry} exceeded {MAX_CHANNEL_LIST_PAGES} pages")
}

/// One Hub deployment named by the plan.
pub(crate) struct HubSurface {
    planned: PlannedSurface,
    registry: String,
    token: Option<String>,
    direct_upload: DirectUploadOptions,
    public: reqwest::Client,
}

impl HubSurface {
    /// Creates a client for a Hub surface; mutations require `token`.
    pub(crate) fn new(
        planned: PlannedSurface,
        registry: &str,
        token: Option<String>,
        direct_upload: DirectUploadOptions,
    ) -> Result<Self> {
        Ok(Self {
            planned,
            registry: registry.to_owned(),
            token,
            direct_upload,
            public: readback::public_client()?,
        })
    }

    fn access(&self) -> PublicationAccess {
        PublicationAccess {
            hub: Some(self.planned.origin.clone()),
            token: self.token.clone(),
        }
    }

    /// Resolves caller direct-upload overrides while preserving renewable Hub
    /// authentication so long uploads never downgrade to a static token.
    fn effective_direct_upload_options(&self) -> DirectUploadOptions {
        direct_upload_options(&self.access(), self.direct_upload.clone())
    }

    /// Connects with the explicit token, or with the renewable Hub profile
    /// credentials for this deployment's origin when no token was given.
    async fn authenticated(&self) -> Result<HubClient> {
        crate::hub_client::release_hub_client(&self.planned.origin, self.token.as_deref())
            .await
            .with_context(|| format!("{} Hub operation requires credentials", self.planned.role))
    }

    /// Connects with explicit or renewable Hub profile credentials when
    /// available, or anonymously for public registries.
    async fn read_client(&self) -> Result<HubClient> {
        crate::hub_client::release_hub_read_client(&self.planned.origin, self.token.as_deref())
            .await
            .with_context(|| format!("connecting to {} Hub for read", self.planned.role))
    }

    /// Hub objects are namespaced below `<hub>/<registry>/`.
    fn read_back_base(&self) -> Result<Url> {
        readback::base_url(&format!("{}/{}", self.planned.origin, self.registry))
    }

    fn environment(&self) -> &'static str {
        self.planned.role.as_str()
    }

    /// Waits for asynchronous post-commit registry indexing to converge so
    /// `releases` and `oci_release_roots` are freshly indexed before any
    /// subsequent channel advance or consumer lookup.
    ///
    /// Acquires fresh Hub credentials so long uploads or finalizations never
    /// reuse an expired pre-upload bearer token.
    async fn wait_for_registry_index(
        &self,
        publication_id: Option<&str>,
        printer: Option<&Printer>,
    ) -> Result<()> {
        let hub = self.authenticated().await?;
        if let Some(printer) = printer {
            match publication_id {
                Some(id) => printer.info(&format!(
                    "Waiting for {} Hub registry '{}' index convergence for publication {id}...",
                    self.planned.role, self.registry
                )),
                None => printer.info(&format!(
                    "Waiting for {} Hub registry '{}' index convergence...",
                    self.planned.role, self.registry
                )),
            }
        }
        hub.wait_registry_index(
            &self.registry,
            publication_id,
            REGISTRY_INDEX_CONVERGENCE_TIMEOUT,
        )
        .await
        .with_context(|| match publication_id {
            Some(id) => format!(
                "waiting for {} Hub registry '{}' index convergence for publication {id}",
                self.planned.role, self.registry
            ),
            None => format!(
                "waiting for {} Hub registry '{}' index convergence",
                self.planned.role, self.registry
            ),
        })?;
        if let Some(printer) = printer {
            printer.info(&format!(
                "{} Hub registry '{}' index converged.",
                self.planned.role, self.registry
            ));
        }
        Ok(())
    }

    /// Uploads the complete signed OCI container graph to the registry's
    /// advertised OCI Distribution route before committing the registry surface.
    async fn upload_container_graph(
        &self,
        hub: &HubClient,
        root: &Path,
        container: &ContainerGraphUpload<'_>,
        printer: &Printer,
    ) -> Result<()> {
        let topology = hub
            .call_topology(
                hub_rpc::GetRegistry,
                &aos_hub_api::GetRegistryRequest {
                    slug: self.registry.clone(),
                },
            )
            .await
            .with_context(|| {
                format!(
                    "querying {} Hub registry '{}' OCI route before container upload",
                    self.planned.role, self.registry
                )
            })?;
        let registry = topology
            .registry
            .context("Hub registry topology is absent")?;
        let origin = registry.oci_distribution_origin;
        anyhow::ensure!(
            !origin.is_empty(),
            "registry '{}' has no acknowledged OCI Distribution route",
            self.registry
        );
        let namespace = Some(registry.oci_repository_namespace.as_str())
            .filter(|namespace| !namespace.is_empty());
        let wire_repository =
            aos_registry_authoring::registry::container_stage::namespaced_repository(
                namespace,
                &container.graph.repository,
            )?;
        let reference =
            aos_registry_authoring::registry::container_stage::container_graph_reference(
                container.graph,
                container.release_id,
                &origin,
                namespace,
            )?;
        let state_directory =
            aos_registry_authoring::registry::container_stage::container_upload_state_directory(
                &origin,
                &wire_repository,
            )?;
        let control_origin = self.planned.origin.clone();
        let explicit_token = self.token.clone();
        let oci_client = aos_oci::RegistryClient::with_credential_provider(
            &reference,
            Some(&origin),
            move || {
                let control_origin = control_origin.clone();
                let explicit_token = explicit_token.clone();
                async move {
                    crate::hub_client::release_hub_token(&control_origin, explicit_token.as_deref())
                        .await
                }
            },
        )?;
        #[cfg(unix)]
        let oci_client = oci_client
            .with_direct_upload_options(self.effective_direct_upload_options())
            .with_direct_control_origin(&self.planned.origin, None)?;

        let object_directory = root.join("oci/blobs/sha256");
        let options = aos_oci::PushOptions::native(object_directory.clone(), state_directory);
        printer.info(&format!(
            "Uploading signed OCI container graph ({} objects) for {} to {} before registry commit...",
            container.graph.descriptors.len(),
            wire_repository,
            origin
        ));
        aos_registry_authoring::registry::container_stage::upload_container_graph_with_client(
            container.graph,
            container.release_id,
            &object_directory,
            &origin,
            namespace,
            &oci_client,
            &options,
            &[],
        )
        .await
        .context("uploading signed OCI container graph before registry publication commit")?;
        Ok(())
    }
}

#[async_trait(?Send)]
impl SurfaceClient for HubSurface {
    fn surface(&self) -> &PlannedSurface {
        &self.planned
    }

    async fn verify_identity(&self) -> Result<()> {
        readback::verify_deployment(&self.public, &self.planned.origin, &self.planned.identity)
            .await
    }

    async fn publish_surface(
        &self,
        root: &Path,
        base_commit: &str,
        container: Option<ContainerGraphUpload<'_>>,
        printer: &Printer,
    ) -> Result<PublishedSurface> {
        // Verify before admission/upload that the Hub already serves a ready
        // compare-and-swap parent at the approved base commit, matching
        // StaticSurface::publish_surface so an unbootstrapped Hub can never
        // receive a parentless release upload.
        let hub = self.authenticated().await?;
        let ready = hub
            .call_topology(
                hub_rpc::ListRegistryPublications,
                &aos_hub_api::ListRegistryPublicationsRequest {
                    registry: self.registry.clone(),
                    state: "ready".to_owned(),
                    page_size: 1,
                    page_token: String::new(),
                },
            )
            .await
            .with_context(|| {
                format!(
                    "checking ready base publication on {} Hub before upload",
                    self.planned.role
                )
            })?;
        let current = ready.publications.first().with_context(|| {
            format!(
                "{} Hub has no ready registry base publication; run step bootstrap first",
                self.planned.role
            )
        })?;
        if current.state != "ready" {
            bail!(
                "{} Hub returned non-ready publication (state: {}) for ready-base check",
                self.planned.role,
                current.state
            );
        }
        if current.default_commit != base_commit {
            bail!(
                "{} Hub serves base commit {}, not the approved registry base {base_commit}",
                self.planned.role,
                current.default_commit
            );
        }

        if let Some(container) = container {
            self.upload_container_graph(&hub, root, &container, printer)
                .await?;
        }

        let publication = upload_registry_publication_with_options(
            &self.access(),
            &self.registry,
            None,
            root,
            printer,
            self.effective_direct_upload_options(),
        )
        .await?;
        if publication.state != "ready" || publication.completed_at <= 0 {
            bail!("Hub did not return a completed ready publication");
        }
        if publication.parent_publication_id.is_empty() {
            bail!("release publication has no compare-and-swap base publication");
        }
        if publication.default_commit != base_commit {
            bail!("release publication does not preserve the approved registry base");
        }
        self.wait_for_registry_index(Some(&publication.publication_id), Some(printer))
            .await?;
        published(&publication)
    }

    async fn stage_surface(
        &self,
        root: &Path,
        revision: &aos_registry_format::staging::StageRevision,
        printer: &Printer,
    ) -> Result<StagedSurface> {
        let access = aos_registry_authoring::registry::hub_publication::PublicationAccess {
            hub: Some(self.planned.origin.clone()),
            token: self.token.clone(),
        };
        let mut publication =
            aos_registry_authoring::registry::hub_publication::stage_registry_candidate(
                &access,
                revision,
                revision.revision.saturating_sub(1),
                root,
                printer,
            )
            .await?;
        publication
            .objects
            .retain(|object| object.kind != "mutable_pointer");
        Ok(StagedSurface {
            publication: published(&publication)?,
            record: aos_registry_format::staging::StageRecord {
                revision: revision.clone(),
                state: aos_registry_format::staging::StageState::Ready,
                released_version: None,
            },
        })
    }

    async fn finalize_stage(
        &self,
        _root: &Path,
        revision: &aos_registry_format::staging::StageRevision,
        base_commit: &str,
        printer: &Printer,
    ) -> Result<PublishedSurface> {
        revision.validate()?;
        let stage_client = aos_registry_authoring::registry::hub_stage::HubStageClient::connect(
            &self.planned.origin,
            &self.registry,
            self.token.as_deref(),
        )
        .await?;
        let stage = stage_client.show(&revision.id).await?;
        anyhow::ensure!(
            stage.record.revision == *revision,
            "Hub candidate revision changed before publication"
        );
        let released = stage_client.finalize(revision).await?;
        anyhow::ensure!(
            released.record.state == aos_registry_format::staging::StageState::Released,
            "Hub did not finalize the exact candidate"
        );
        // Re-authenticate after potentially long stage finalization so the
        // publication lookup and index convergence wait use a fresh token.
        let hub = self.authenticated().await?;
        let publication = hub
            .call_topology(
                hub_rpc::GetRegistryPublication,
                &aos_hub_api::GetRegistryPublicationRequest {
                    publication_id: released.publication_id,
                },
            )
            .await?;
        anyhow::ensure!(
            publication.default_commit == base_commit,
            "candidate publication differs from the approved registry base"
        );
        self.wait_for_registry_index(Some(&publication.publication_id), Some(printer))
            .await?;
        published(&publication)
    }

    async fn read_back(
        &self,
        objects: &[SurfaceObject],
        policy: ReadBackPolicy,
    ) -> Result<ReadBackReport> {
        readback::read_back_objects_with_policy(
            &self.public,
            &self.read_back_base()?,
            objects,
            true,
            policy,
        )
        .await
    }

    async fn receipt(&self, request: &PublicationRequest<'_>) -> Result<SignedReceipt> {
        let plan = request.plan;
        let requires_staging = plan.destination_requires_staging(request.destination)?;
        // Direct `production/edge` publications (where the contract `after`
        // list is empty) bind both deployment columns to this production Hub
        // so the Hub enforces single-surface direct admission distinctly from
        // two-surface staging-to-production promotions.
        let staging_deployment_id =
            if self.planned.role == SurfaceRole::Production && !requires_staging {
                self.planned.identity.clone()
            } else {
                plan.surface(SurfaceRole::Staging)?.identity.clone()
            };
        let hub = self.authenticated().await?;
        hub.call_topology(
            hub_rpc::BeginReleasePublication,
            &aos_hub_api::BeginReleasePublicationRequest {
                registry: plan.registry.clone(),
                bundle_digest: request.bundle_digest.to_string(),
                release_id: plan.release_id.clone(),
                manifest_digest: request.manifest_digest.to_string(),
                registry_base_commit: plan.registry_base_commit.clone(),
                staging_deployment_id,
                production_deployment_id: plan.surface(SurfaceRole::Production)?.identity.clone(),
                backing_publication_id: request.publication.operation_id.clone(),
            },
        )
        .await?;
        let signed = match (self.planned.role, requires_staging, &request.promotion) {
            (SurfaceRole::Staging, _, None) | (SurfaceRole::Production, false, None) => {
                hub.call_topology(
                    hub_rpc::CommitReleasePublication,
                    &aos_hub_api::CommitReleasePublicationRequest {
                        registry: plan.registry.clone(),
                        bundle_digest: request.bundle_digest.to_string(),
                        environment: self.environment().into(),
                        publication_id: request.publication.operation_id.clone(),
                        expected_deployment_id: self.planned.identity.clone(),
                        staging_receipt_digest: String::new(),
                        destination: request.destination.name.clone(),
                    },
                )
                .await?
            }
            (SurfaceRole::Production, true, Some(promotion)) => {
                hub.call_topology(
                    hub_rpc::PromoteReleasePublication,
                    &aos_hub_api::PromoteReleasePublicationRequest {
                        registry: plan.registry.clone(),
                        bundle_digest: request.bundle_digest.to_string(),
                        publication_id: request.publication.operation_id.clone(),
                        expected_deployment_id: self.planned.identity.clone(),
                        staging_receipt_digest: promotion.staging_receipt.digest.to_string(),
                        qualification_digest: Sha256Digest::of_bytes(
                            promotion.signed_qualification,
                        )
                        .to_string(),
                        signed_staging_receipt_json: utf8(
                            &promotion.staging_receipt.bytes,
                            "signed staging receipt",
                        )?,
                        qualification_receipt_json: utf8(
                            promotion.qualification_payload,
                            "qualification receipt",
                        )?,
                        signed_qualification_json: utf8(
                            promotion.signed_qualification,
                            "signed qualification receipt",
                        )?,
                        destination: request.destination.name.clone(),
                    },
                )
                .await?
            }
            (SurfaceRole::Staging, _, Some(_)) | (SurfaceRole::Production, false, Some(_)) => {
                bail!(
                    "{} publication cannot import production continuity evidence",
                    request.destination.name
                )
            }
            (SurfaceRole::Production, true, None) => {
                bail!("production Hub publication requires staging and qualification evidence")
            }
        };
        exact_receipt(signed.receipt_digest, signed.signed_receipt_json)
    }

    async fn published_receipt(&self, bundle_digest: Sha256Digest) -> Result<SignedReceipt> {
        let hub = HubClient::connect_anonymous(&self.planned.origin)?;
        let found = hub
            .call_topology(
                hub_rpc::GetReleaseReceipt,
                &aos_hub_api::GetReleaseReceiptRequest {
                    bundle_digest: bundle_digest.to_string(),
                    environment: self.environment().into(),
                },
            )
            .await?;
        exact_receipt(found.receipt_digest, found.signed_receipt_json)
    }

    async fn current_generation(&self, channel: &str, known: &[ChannelReceipt]) -> Result<u64> {
        let local_max = known
            .iter()
            .filter(|receipt| receipt.channel == channel)
            .map(|receipt| receipt.new_generation)
            .max()
            .unwrap_or(0);
        let hub = self.read_client().await?;
        let remote = find_hub_channel_generation(&hub, &self.registry, channel)
            .await
            .with_context(|| {
                format!(
                    "querying {} Hub registry '{}' channel '{channel}' generation",
                    self.planned.role, self.registry
                )
            })?;
        Ok(remote.max(local_max))
    }

    async fn advance_ring(&self, request: &ChannelAdvance<'_>) -> Result<SignedReceipt> {
        self.wait_for_registry_index(None, None).await?;
        let hub = self.authenticated().await?;
        let signed = hub
            .call_topology(
                hub_rpc::AdvanceReleaseChannel,
                &aos_hub_api::AdvanceReleaseChannelRequest {
                    registry: request.plan.registry.clone(),
                    channel: request.destination.channel.clone(),
                    prior_generation: i64::try_from(request.prior_generation)?,
                    first_partition: i64::from(request.first_partition),
                    last_partition: i64::from(request.last_partition),
                    manifest_digest: request.manifest_digest.to_string(),
                    publication_receipt_digest: request.publication_receipt.digest.to_string(),
                    destination: request.destination.name.clone(),
                    ring: i64::from(request.ring),
                },
            )
            .await?;
        exact_receipt(signed.receipt_digest, signed.signed_receipt_json)
    }

    async fn read_back_channel(&self, expected: &ChannelExpectation<'_>) -> Result<()> {
        let hub = HubClient::connect_anonymous(&self.planned.origin)?;
        let response = hub
            .call_topology(
                hub_rpc::GetChannel,
                &aos_hub_api::GetChannelRequest {
                    slug: self.registry.clone(),
                    name: expected.channel.into(),
                },
            )
            .await?;
        let found = response
            .channel
            .context("public channel response is empty")?;
        if found.name != expected.channel || found.frontier != expected.release_id {
            bail!("public channel frontier differs from the signed operation");
        }
        let partitions = found
            .partitions
            .into_iter()
            .map(|partition| (partition.bucket, partition.release))
            .collect::<BTreeMap<_, _>>();
        for bucket in expected.first_partition..=expected.last_partition {
            if partitions.get(&u32::from(bucket)).map(String::as_str) != Some(expected.release_id) {
                bail!("public channel partition {bucket} differs from the signed operation");
            }
        }
        Ok(())
    }

    async fn bootstrap(
        &self,
        root: &Path,
        base_commit: &str,
        printer: &Printer,
    ) -> Result<PublishedSurface> {
        let hub = self.authenticated().await?;
        // Failed bootstrap attempts do not block recovery; any publication
        // whose state is not `failed` fails closed.
        if let Some(existing) = find_non_failed_hub_publication(&hub, &self.registry).await? {
            bail!(
                "registry bootstrap destination already contains a publication (state: {})",
                existing.state
            );
        }
        let publication = upload_registry_publication_with_options(
            &self.access(),
            &self.registry,
            None,
            root,
            printer,
            self.effective_direct_upload_options(),
        )
        .await?;
        if publication.state != "ready"
            || publication.completed_at <= 0
            || !publication.parent_publication_id.is_empty()
            || publication.default_commit != base_commit
        {
            bail!("first Hub publication does not match the approved empty base");
        }
        published(&publication)
    }

    async fn publish_timestamp(
        &self,
        root: &Path,
        request: &TimestampPublication<'_>,
        printer: &Printer,
    ) -> Result<TimestampReceipt> {
        let timestamp_digest = Sha256Digest::of_bytes(request.timestamp_bytes);
        let snapshot_digest = Sha256Digest::of_bytes(request.snapshot_bytes);
        let snapshot_path = format!("tuf/{}.snapshot.json", request.snapshot_version);
        let prepared = prepare_registry_publication_with_options(
            &self.access(),
            &self.registry,
            None,
            root,
            printer,
            self.effective_direct_upload_options(),
        )
        .await?;
        if !matches!(prepared.state.as_str(), "preparing" | "writing_pointers") {
            bail!("Hub did not retain the timestamp publication for atomic commit");
        }
        require_publication_object(
            &prepared,
            TIMESTAMP_PATH,
            "mutable_pointer",
            timestamp_digest,
            request.timestamp_bytes.len(),
        )?;
        require_publication_object(
            &prepared,
            &snapshot_path,
            "immutable",
            snapshot_digest,
            request.snapshot_bytes.len(),
        )?;

        let hub = self.authenticated().await?;
        let state = hub
            .call_topology(
                hub_rpc::PublishReleaseTimestamp,
                &aos_hub_api::PublishReleaseTimestampRequest {
                    registry: request.plan.registry.clone(),
                    snapshot_digest: snapshot_digest.to_string(),
                    snapshot_version: i64::try_from(request.snapshot_version)?,
                    timestamp_version: i64::try_from(request.timestamp_version)?,
                    timestamp_digest: timestamp_digest.to_string(),
                    publication_id: prepared.publication_id.clone(),
                    timestamp_path: TIMESTAMP_PATH.into(),
                    snapshot_path: snapshot_path.clone(),
                },
            )
            .await?;
        if state.snapshot_digest != snapshot_digest.to_string()
            || state.snapshot_version != i64::try_from(request.snapshot_version)?
            || state.timestamp_version != i64::try_from(request.timestamp_version)?
            || state.timestamp_digest != timestamp_digest.to_string()
        {
            bail!("Hub timestamp state differs from the exact signed metadata");
        }
        let committed = hub
            .call_topology(
                hub_rpc::GetRegistryPublication,
                &aos_hub_api::GetRegistryPublicationRequest {
                    publication_id: prepared.publication_id.clone(),
                },
            )
            .await?;
        if committed.state != "ready" || committed.completed_at <= 0 {
            bail!("Hub did not atomically commit the timestamp publication");
        }
        let publication = published(&committed)?;
        let tuf_objects = select_timestamp_objects(&publication.objects, &snapshot_path)?;
        self.read_back(&tuf_objects, ReadBackPolicy::Exhaustive)
            .await?;
        Ok(TimestampReceipt {
            operation_id: publication.operation_id,
            objects: tuf_objects,
        })
    }
}

/// Converts a committed Hub publication into the surface-neutral view.
fn published(publication: &RegistryPublication) -> Result<PublishedSurface> {
    let objects = publication
        .objects
        .iter()
        .map(|object| {
            if !object.verified || object.byte_size < 0 {
                bail!("Hub publication contains an unverified object");
            }
            Ok(SurfaceObject {
                path: object.path.clone(),
                sha256: object.sha256.clone(),
                byte_size: u64::try_from(object.byte_size)?,
                mutable: object.kind == "mutable_pointer",
                media_type: object.media_type.clone(),
            })
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(PublishedSurface {
        operation_id: publication.publication_id.clone(),
        objects,
        default_commit: publication.default_commit.clone(),
        parent: (!publication.parent_publication_id.is_empty())
            .then(|| publication.parent_publication_id.clone()),
    })
}

/// Requires a Hub receipt digest to identify its exact signed bytes.
fn exact_receipt(digest: String, signed_json: String) -> Result<SignedReceipt> {
    let receipt = SignedReceipt::new(signed_json.into_bytes());
    if receipt.digest.to_string() != digest {
        bail!("Hub receipt digest does not match its signed bytes");
    }
    Ok(receipt)
}

fn utf8(bytes: &[u8], label: &str) -> Result<String> {
    String::from_utf8(bytes.to_vec()).with_context(|| format!("{label} is not UTF-8"))
}

/// Requires a prepared publication to declare one exact object.
fn require_publication_object(
    publication: &RegistryPublication,
    path: &str,
    kind: &str,
    digest: Sha256Digest,
    size: usize,
) -> Result<()> {
    let object = publication
        .objects
        .iter()
        .find(|object| object.path == path)
        .with_context(|| format!("Hub publication lacks {path}"))?;
    if !object.verified
        || object.kind != kind
        || object.sha256 != digest.hex()
        || object.byte_size != i64::try_from(size)?
    {
        bail!("Hub publication object {path} differs from signed metadata");
    }
    Ok(())
}

/// Filters committed publication objects to the `tuf/` metadata surface and
/// requires both the timestamp pointer and the expected snapshot object.
fn select_timestamp_objects(
    objects: &[SurfaceObject],
    snapshot_path: &str,
) -> Result<Vec<SurfaceObject>> {
    let tuf_objects: Vec<SurfaceObject> = objects
        .iter()
        .filter(|object| object.path.starts_with("tuf/"))
        .cloned()
        .collect();
    if !tuf_objects
        .iter()
        .any(|object| object.path == TIMESTAMP_PATH)
    {
        bail!("Hub timestamp publication lacks {TIMESTAMP_PATH}");
    }
    if !tuf_objects
        .iter()
        .any(|object| object.path == snapshot_path)
    {
        bail!("Hub timestamp publication lacks {snapshot_path}");
    }
    Ok(tuf_objects)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_surface_object(path: &str, mutable: bool) -> SurfaceObject {
        SurfaceObject {
            path: path.to_owned(),
            sha256: Sha256Digest::of_bytes(path.as_bytes()).hex(),
            byte_size: path.len() as u64,
            mutable,
            media_type: "application/json".to_owned(),
        }
    }

    #[test]
    fn select_timestamp_objects_filters_to_tuf_and_requires_expected_metadata() -> Result<()> {
        let snapshot_path = "tuf/2.snapshot.json";
        let objects = vec![
            test_surface_object("nar/abc.nar.zst", false),
            test_surface_object("objects/aa/bb", false),
            test_surface_object("tuf/1.root.json", false),
            test_surface_object(snapshot_path, false),
            test_surface_object(TIMESTAMP_PATH, true),
        ];

        let selected = select_timestamp_objects(&objects, snapshot_path)?;
        let selected_paths: Vec<&str> = selected.iter().map(|item| item.path.as_str()).collect();
        assert_eq!(
            selected_paths,
            vec!["tuf/1.root.json", snapshot_path, TIMESTAMP_PATH]
        );

        let missing_timestamp: Vec<SurfaceObject> = objects
            .iter()
            .filter(|item| item.path != TIMESTAMP_PATH)
            .cloned()
            .collect();
        assert!(select_timestamp_objects(&missing_timestamp, snapshot_path).is_err());

        let missing_snapshot: Vec<SurfaceObject> = objects
            .iter()
            .filter(|item| item.path != snapshot_path)
            .cloned()
            .collect();
        assert!(select_timestamp_objects(&missing_snapshot, snapshot_path).is_err());

        Ok(())
    }

    #[test]
    fn timestamp_publication_requires_exact_declared_object() -> Result<()> {
        let bytes = b"timestamp";
        let publication = RegistryPublication {
            objects: vec![aos_hub_client::hub_types::RegistryPublicationObject {
                path: TIMESTAMP_PATH.into(),
                sha256: Sha256Digest::of_bytes(bytes).hex(),
                byte_size: i64::try_from(bytes.len())?,
                kind: "mutable_pointer".into(),
                verified: true,
                ..Default::default()
            }],
            ..Default::default()
        };
        let digest = Sha256Digest::of_bytes(bytes);
        require_publication_object(&publication, TIMESTAMP_PATH, "mutable_pointer", digest, 9)?;
        assert!(
            require_publication_object(&publication, TIMESTAMP_PATH, "immutable", digest, 9)
                .is_err()
        );
        assert!(
            require_publication_object(&publication, "tuf/1.snapshot.json", "immutable", digest, 9)
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn hub_receipts_must_hash_to_their_declared_digest() {
        let bytes = "{\"signed\":true}".to_owned();
        let digest = Sha256Digest::of_bytes(bytes.as_bytes()).to_string();
        assert!(exact_receipt(digest, bytes.clone()).is_ok());
        assert!(exact_receipt(Sha256Digest::of_bytes("other").to_string(), bytes).is_err());
    }

    #[tokio::test]
    async fn hub_release_direct_upload_options_preserve_renewable_publication_authentication()
    -> Result<()> {
        let direct_args = crate::options::ReleaseDirectUploadArgs {
            direct_provider_policy: Some(std::path::PathBuf::from("/tmp/release-policy.toml")),
            direct_upload_journal: Some(std::path::PathBuf::from("/tmp/release-journal.sqlite")),
        };
        let raw_options = direct_args.options();
        assert!(
            raw_options.authentication.is_none(),
            "CLI direct-upload flags carry no auth provider until bound to a Hub surface"
        );

        let planned = PlannedSurface {
            role: SurfaceRole::Staging,
            kind: aos_release_format::plan::SurfaceKind::Hub,
            origin: "https://aos.staging.andyl.org".to_owned(),
            readback_origin: None,
            identity: "staging-hub-v1".to_owned(),
        };
        let surface = HubSurface::new(planned, "andyl/main", None, raw_options)?;

        let effective = surface.effective_direct_upload_options();
        assert_eq!(
            effective.provider_policy.as_deref(),
            Some(std::path::Path::new("/tmp/release-policy.toml"))
        );
        assert_eq!(
            effective.journal.as_deref(),
            Some(std::path::Path::new("/tmp/release-journal.sqlite"))
        );
        let auth = effective
            .authentication
            .as_ref()
            .context("Hub release publication must retain renewable PublicationAuthentication")?;
        assert_eq!(format!("{auth:?}"), "PublicationAuthentication([redacted])");

        // Verify the full HubSurface::publish_surface path with explicit
        // direct-upload options checks the ready base publication first, then
        // drives Direct discovery through the Hub surface.
        let base_commit = "a".repeat(64);
        let mut responses = vec![aos_http::test_server::TestResponse::json(
            200,
            &aos_hub_api::ListRegistryPublicationsResponse {
                publications: vec![RegistryPublication {
                    publication_id: "pub-base-1".into(),
                    ordinal: 1,
                    default_commit: base_commit.clone(),
                    state: "ready".into(),
                    ..Default::default()
                }],
                next_page_token: String::new(),
            },
        )?];
        for principal in ["aa".repeat(32), "bb".repeat(32)] {
            responses.push(aos_http::test_server::TestResponse::json(
                200,
                &aos_hub_client::hub_types::WhoAmIResponse {
                    deployment_id: "staging-hub-v1".into(),
                    principal_id: principal,
                    transfer_mode: "direct_required".into(),
                    ..Default::default()
                },
            )?);
        }
        let (server, captured) =
            aos_http::test_server::TestHttpServer::serve_sequence(responses).await?;
        let root = tempfile::tempdir()?;
        std::fs::create_dir_all(root.path().join("info"))?;
        std::fs::write(root.path().join("HEAD"), "ref: refs/heads/master\n")?;
        std::fs::write(
            root.path().join("info/refs"),
            format!("{base_commit}\trefs/heads/master\n"),
        )?;

        let live_surface = HubSurface::new(
            PlannedSurface {
                role: SurfaceRole::Staging,
                kind: aos_release_format::plan::SurfaceKind::Hub,
                origin: server.base_url(),
                readback_origin: None,
                identity: "staging-hub-v1".to_owned(),
            },
            "andyl/main",
            Some("fixture-token".to_owned()),
            direct_args.options(),
        )?;
        let result = live_surface
            .publish_surface(
                root.path(),
                &base_commit,
                None,
                &Printer::new(0, true, false),
            )
            .await;
        assert!(result.is_err());

        let requests = captured.await?;
        assert_eq!(requests.len(), 3);
        assert_eq!(
            requests[0].target,
            "/aos.hub.v1.PublishService/ListRegistryPublications"
        );
        let preflight_body: serde_json::Value = serde_json::from_slice(&requests[0].body)?;
        assert_eq!(preflight_body["registry"], "andyl/main");
        assert_eq!(preflight_body["state"], "ready");
        assert_eq!(preflight_body["pageSize"], 1);
        assert!(requests[1..].iter().all(|request| {
            request.method == "POST" && request.target == "/aos.hub.v1.IdentityService/WhoAmI"
        }));

        Ok(())
    }

    #[tokio::test]
    async fn hub_publish_surface_preflight_fails_closed_before_upload() -> Result<()> {
        use aos_http::test_server::{TestHttpServer, TestResponse};
        use aos_hub_api::ListRegistryPublicationsResponse;

        let planned = |origin: String| PlannedSurface {
            role: SurfaceRole::Production,
            kind: aos_release_format::plan::SurfaceKind::Hub,
            origin,
            readback_origin: None,
            identity: "prod-hub-v1".to_owned(),
        };
        let base_commit = "a".repeat(64);
        let other_commit = "b".repeat(64);
        let root = tempfile::tempdir()?;

        // Unbootstrapped Hub (no ready publication) fails closed before any upload call.
        let (server, captured) = TestHttpServer::serve_sequence(vec![TestResponse::json(
            200,
            &ListRegistryPublicationsResponse::default(),
        )?])
        .await?;
        let surface = HubSurface::new(
            planned(server.base_url()),
            "andyl/experimental",
            Some("fixture-token".to_owned()),
            DirectUploadOptions::default(),
        )?;
        let err = format!(
            "{:#}",
            surface
                .publish_surface(
                    root.path(),
                    &base_commit,
                    None,
                    &Printer::new(0, true, false)
                )
                .await
                .expect_err("unbootstrapped Hub must fail preflight before upload")
        );
        assert!(err.contains("no ready registry base publication"), "{err}");
        let requests = captured.await?;
        assert_eq!(requests.len(), 1);
        assert_eq!(
            requests[0].target,
            "/aos.hub.v1.PublishService/ListRegistryPublications"
        );

        // Ready publication serving a different commit fails closed before any upload call.
        let (server, captured) = TestHttpServer::serve_sequence(vec![TestResponse::json(
            200,
            &ListRegistryPublicationsResponse {
                publications: vec![RegistryPublication {
                    publication_id: "pub-1".into(),
                    ordinal: 1,
                    default_commit: other_commit.clone(),
                    state: "ready".into(),
                    ..Default::default()
                }],
                next_page_token: String::new(),
            },
        )?])
        .await?;
        let surface = HubSurface::new(
            planned(server.base_url()),
            "andyl/experimental",
            Some("fixture-token".to_owned()),
            DirectUploadOptions::default(),
        )?;
        let err = format!(
            "{:#}",
            surface
                .publish_surface(
                    root.path(),
                    &base_commit,
                    None,
                    &Printer::new(0, true, false)
                )
                .await
                .expect_err("mismatched base commit must fail preflight before upload")
        );
        assert!(err.contains(&other_commit), "{err}");
        assert!(err.contains(&base_commit), "{err}");
        assert_eq!(captured.await?.len(), 1);
        Ok(())
    }

    #[tokio::test]
    async fn hub_bootstrap_ignores_failed_publications_and_rejects_any_non_failed_state()
    -> Result<()> {
        use aos_http::test_server::{TestHttpServer, TestResponse};
        use aos_hub_api::ListRegistryPublicationsResponse;

        let page = |states: &[&str], next_page_token: &str| {
            TestResponse::json(
                200,
                &ListRegistryPublicationsResponse {
                    publications: states
                        .iter()
                        .enumerate()
                        .map(|(index, state)| RegistryPublication {
                            publication_id: format!("pub-{state}-{index}"),
                            ordinal: i64::try_from(index + 1).unwrap_or(1),
                            state: (*state).to_owned(),
                            ..Default::default()
                        })
                        .collect(),
                    next_page_token: next_page_token.to_owned(),
                },
            )
        };
        let planned = |origin: String| PlannedSurface {
            role: SurfaceRole::Staging,
            kind: aos_release_format::plan::SurfaceKind::Hub,
            origin,
            readback_origin: None,
            identity: "staging-hub-v1".to_owned(),
        };
        let root = tempfile::tempdir()?;

        // An unknown future non-failed state (e.g. `verifying`) on a later page fails closed.
        let (server, captured) = TestHttpServer::serve_sequence(vec![
            page(&["failed"], "tok-2")?,
            page(&["failed", "verifying"], "")?,
        ])
        .await?;
        let surface = HubSurface::new(
            planned(server.base_url()),
            "andyl/experimental",
            Some("fixture-token".to_owned()),
            DirectUploadOptions::default(),
        )?;
        let err = format!(
            "{:#}",
            surface
                .bootstrap(root.path(), &"a".repeat(64), &Printer::new(0, true, false))
                .await
                .expect_err("unknown non-failed state must block bootstrap")
        );
        assert!(
            err.contains("already contains a publication (state: verifying)"),
            "{err}"
        );
        let requests = captured.await?;
        assert_eq!(requests.len(), 2);
        let body0: serde_json::Value = serde_json::from_slice(&requests[0].body)?;
        let body1: serde_json::Value = serde_json::from_slice(&requests[1].body)?;
        assert_eq!(body0["pageSize"], PUBLICATION_LIST_PAGE_SIZE);
        assert_eq!(body1["pageToken"], "tok-2");

        // Multi-page failed-only inventory passes the preflight check.
        let (server, captured) = TestHttpServer::serve_sequence(vec![
            page(&["failed", "failed"], "tok-2")?,
            page(&["failed"], "")?,
        ])
        .await?;
        let surface = HubSurface::new(
            planned(server.base_url()),
            "andyl/experimental",
            Some("fixture-token".to_owned()),
            DirectUploadOptions::default(),
        )?;
        // Root lacks HEAD/info/refs so upload fails right after preflight passes.
        let err = format!(
            "{:#}",
            surface
                .bootstrap(root.path(), &"a".repeat(64), &Printer::new(0, true, false))
                .await
                .expect_err("empty root directory fails after preflight")
        );
        assert!(!err.contains("already contains a publication"), "{err}");
        assert_eq!(captured.await?.len(), 2);
        Ok(())
    }

    #[tokio::test]
    async fn advance_ring_waits_for_registry_index_convergence_before_advancing_channel()
    -> Result<()> {
        use aos_http::test_server::{TestHttpServer, TestResponse};
        use aos_hub_api::{GetRegistryIndexStatusResponse, RegistryIndexJob};
        use aos_release_format::plan::SurfaceKind;

        let receipt_json = "{\"signed\":true}".to_owned();
        let receipt_digest = Sha256Digest::of_bytes(receipt_json.as_bytes());
        let (server, captured) = TestHttpServer::serve_sequence(vec![
            TestResponse::json(
                200,
                &GetRegistryIndexStatusResponse {
                    registry: "andyl/main".into(),
                    index_state: "indexing".into(),
                    latest_job: Some(RegistryIndexJob {
                        id: "job-1".into(),
                        target_publication_id: "pub-1".into(),
                        state: "running".into(),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
            )?,
            TestResponse::json(
                200,
                &GetRegistryIndexStatusResponse {
                    registry: "andyl/main".into(),
                    index_state: "fresh".into(),
                    latest_job: Some(RegistryIndexJob {
                        id: "job-1".into(),
                        target_publication_id: "pub-1".into(),
                        state: "succeeded".into(),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
            )?,
            TestResponse::json(
                200,
                &serde_json::json!({
                    "receipt_digest": receipt_digest.to_string(),
                    "signed_receipt_json": receipt_json,
                }),
            )?,
        ])
        .await?;

        let mut plan = crate::workflow::testing::sample_plan("release-2026.12.0-dev.20261230.1")?;
        plan.registry = "andyl/main".into();
        let planned = PlannedSurface {
            role: SurfaceRole::Production,
            kind: SurfaceKind::Hub,
            origin: server.base_url(),
            readback_origin: None,
            identity: "prod-hub-v1".to_owned(),
        };
        plan.surfaces = vec![planned.clone()];
        let destination = plan
            .destinations
            .first()
            .context("sample plan must contain a destination")?
            .clone();
        let surface = HubSurface::new(
            planned.clone(),
            "andyl/main",
            Some("fixture-token".to_owned()),
            DirectUploadOptions::default(),
        )?;
        let publication_receipt = SignedReceipt::new(b"{\"pub\":true}".to_vec());
        let signed = surface
            .advance_ring(&ChannelAdvance {
                plan: &plan,
                destination: &destination,
                ring: 1,
                prior_generation: 0,
                first_partition: 0,
                last_partition: 255,
                manifest_digest: Sha256Digest::of_bytes(b"manifest"),
                publication_receipt: &publication_receipt,
                release_tag_object: None,
            })
            .await?;
        assert_eq!(signed.digest, receipt_digest);

        let requests = captured.await?;
        assert_eq!(requests.len(), 3);
        assert!(requests[0].target.ends_with("/GetRegistryIndexStatus"));
        assert!(requests[1].target.ends_with("/GetRegistryIndexStatus"));
        assert!(requests[2].target.ends_with("/AdvanceReleaseChannel"));

        // A failed index job must fail closed before AdvanceReleaseChannel is called.
        let (failed_server, failed_captured) =
            TestHttpServer::serve_sequence(vec![TestResponse::json(
                200,
                &GetRegistryIndexStatusResponse {
                    registry: "andyl/main".into(),
                    index_state: "failed".into(),
                    index_error: "corrupt pack".into(),
                    latest_job: Some(RegistryIndexJob {
                        id: "job-2".into(),
                        target_publication_id: "pub-2".into(),
                        state: "failed".into(),
                        error_message: "corrupt pack".into(),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
            )?])
            .await?;
        let failed_surface = HubSurface::new(
            PlannedSurface {
                origin: failed_server.base_url(),
                ..plan.surfaces[0].clone()
            },
            "andyl/main",
            Some("fixture-token".to_owned()),
            DirectUploadOptions::default(),
        )?;
        let err = failed_surface
            .advance_ring(&ChannelAdvance {
                plan: &plan,
                destination: &destination,
                ring: 1,
                prior_generation: 0,
                first_partition: 0,
                last_partition: 255,
                manifest_digest: Sha256Digest::of_bytes(b"manifest"),
                publication_receipt: &publication_receipt,
                release_tag_object: None,
            })
            .await
            .expect_err("failed index job must block AdvanceReleaseChannel");
        assert!(format!("{err:#}").contains("corrupt pack"), "{err:#}");
        let failed_requests = failed_captured.await?;
        assert_eq!(failed_requests.len(), 1);
        assert!(
            failed_requests[0]
                .target
                .ends_with("/GetRegistryIndexStatus")
        );
        Ok(())
    }

    #[tokio::test]
    async fn publish_surface_uploads_signed_oci_container_graph_before_registry_commit()
    -> Result<()> {
        use aos_http::test_server::{TestHttpServer, TestResponse};
        use aos_hub_api::{GetRegistryResponse, ListRegistryPublicationsResponse, Registry};
        use aos_oci_types::{
            Annotations, CONTAINER_RELEASE_SCHEMA_VERSION, ContainerNixProvenance,
            ContainerOciRelease, ContainerReferrers, ContainerRelease, ContainerReleaseIdentity,
            Descriptor, ImageConfig, ImageIndex, ImageManifest, MediaType, NixDefinitionIdentity,
            NixOutputIdentity, Platform, RepositoryName, RootFs, RootFsType,
            Sha256Digest as OciDigest, to_canonical_json,
        };

        let root = tempfile::tempdir()?;
        let blobs_dir = root.path().join("oci/blobs/sha256");
        std::fs::create_dir_all(&blobs_dir)?;
        std::fs::create_dir_all(root.path().join("info"))?;
        let base_commit = "a".repeat(64);
        std::fs::write(root.path().join("HEAD"), "ref: refs/heads/master\n")?;
        std::fs::write(
            root.path().join("info/refs"),
            format!("{base_commit}\trefs/heads/master\n"),
        )?;

        let write_blob = |media_type: MediaType,
                          bytes: &[u8],
                          platform: Option<Platform>,
                          artifact_type: Option<MediaType>|
         -> Result<Descriptor> {
            let digest = OciDigest::digest(bytes);
            std::fs::write(blobs_dir.join(digest.encoded()), bytes)?;
            Ok(Descriptor {
                media_type,
                digest,
                size: u64::try_from(bytes.len())?,
                urls: Vec::new(),
                annotations: Annotations::new(),
                data: None,
                artifact_type,
                platform,
            })
        };

        let layer_bytes = b"synthetic-layer-tar-bytes";
        let layer_desc = write_blob(MediaType::OciLayerTar, layer_bytes, None, None)?;
        let config = ImageConfig {
            architecture: "amd64".into(),
            os: "linux".into(),
            os_version: None,
            os_features: Vec::new(),
            variant: None,
            created: None,
            author: None,
            config: Default::default(),
            rootfs: RootFs {
                rootfs_type: RootFsType::Layers,
                diff_ids: vec![OciDigest::digest(layer_bytes)],
            },
            history: Vec::new(),
        };
        let config_bytes = to_canonical_json(&config)?;
        let config_desc = write_blob(MediaType::OciImageConfig, &config_bytes, None, None)?;
        let platform = Platform::linux_amd64();
        let manifest = ImageManifest {
            schema_version: 2,
            media_type: Some(MediaType::OciImageManifest),
            artifact_type: None,
            config: config_desc,
            layers: vec![layer_desc],
            subject: None,
            annotations: Annotations::new(),
        };
        let manifest_bytes = to_canonical_json(&manifest)?;
        let manifest_desc = write_blob(
            MediaType::OciImageManifest,
            &manifest_bytes,
            Some(platform),
            None,
        )?;
        let index = ImageIndex {
            schema_version: 2,
            media_type: Some(MediaType::OciImageIndex),
            artifact_type: None,
            manifests: vec![manifest_desc.clone()],
            subject: None,
            annotations: Annotations::new(),
        };
        let index_bytes = to_canonical_json(&index)?;
        let index_desc = write_blob(MediaType::OciImageIndex, &index_bytes, None, None)?;

        let make_evidence = |artifact_type: MediaType, payload: &[u8]| -> Result<Descriptor> {
            let empty_config = write_blob(MediaType::OciEmptyJson, b"{}", None, None)?;
            let payload_desc = write_blob(artifact_type, payload, None, None)?;
            let mut layers = vec![payload_desc];
            if artifact_type == MediaType::AosSourceClosure {
                layers.push(write_blob(
                    MediaType::AosSourceArchive,
                    b"source-archive-tar-gz",
                    None,
                    None,
                )?);
            }
            let doc = ImageManifest {
                schema_version: 2,
                media_type: Some(MediaType::OciImageManifest),
                artifact_type: Some(artifact_type),
                config: empty_config,
                layers,
                subject: Some(index_desc.clone()),
                annotations: Annotations::new(),
            };
            let bytes = to_canonical_json(&doc)?;
            write_blob(
                MediaType::OciImageManifest,
                &bytes,
                None,
                Some(artifact_type),
            )
        };

        let release = ContainerRelease {
            schema_version: CONTAINER_RELEASE_SCHEMA_VERSION,
            media_type: MediaType::AosContainerRelease,
            identity: ContainerReleaseIdentity {
                release: "1.0.0".into(),
                package: "aos".into(),
                package_version: "0.1.0".into(),
                image: "aos".into(),
            },
            oci: ContainerOciRelease {
                index: index_desc.clone(),
                platform_manifests: vec![manifest_desc],
            },
            nix: ContainerNixProvenance {
                definition: NixDefinitionIdentity {
                    attribute: "containerImages.aos".into(),
                    derivation_path:
                        "/nix/store/0123456789abcdfghijklmnpqrsvwxyz-aos-container.drv".into(),
                },
                output: NixOutputIdentity {
                    name: "out".into(),
                    store_path: "/nix/store/0123456789abcdfghijklmnpqrsvwxyz-aos-container".into(),
                },
                closure: make_evidence(MediaType::AosNixClosure, b"{\"closure\":true}")?,
            },
            evidence: ContainerReferrers {
                deployment: None,
                abilities: Some(make_evidence(
                    MediaType::AosContainerStaticAbilities,
                    b"{\"abilities\":true}",
                )?),
                sbom: make_evidence(MediaType::SpdxJson, b"{\"sbom\":true}")?,
                source: make_evidence(MediaType::AosSourceClosure, b"{\"source\":true}")?,
                license: make_evidence(MediaType::AosLicenseReport, b"{\"license\":true}")?,
                provenance: make_evidence(MediaType::InTotoJson, b"{\"provenance\":true}")?,
                signature: make_evidence(MediaType::DsseEnvelope, b"{\"signature\":true}")?,
            },
        };

        // Capture the full closed graph descriptors via prepare_container_stage
        // using a temporary OCI layout built from the same blobs.
        let layout_dir = tempfile::tempdir()?;
        std::fs::create_dir_all(layout_dir.path().join("blobs/sha256"))?;
        for entry in std::fs::read_dir(&blobs_dir)? {
            let entry = entry?;
            std::fs::copy(
                entry.path(),
                layout_dir
                    .path()
                    .join("blobs/sha256")
                    .join(entry.file_name()),
            )?;
        }
        std::fs::write(
            layout_dir.path().join("oci-layout"),
            br#"{"imageLayoutVersion":"1.0.0"}"#,
        )?;
        let root_index = ImageIndex {
            schema_version: 2,
            media_type: Some(MediaType::OciImageIndex),
            artifact_type: None,
            manifests: vec![index_desc.clone()],
            subject: None,
            annotations: Annotations::new(),
        };
        std::fs::write(
            layout_dir.path().join("index.json"),
            to_canonical_json(&root_index)?,
        )?;
        let graph = aos_registry_authoring::registry::container_stage::prepare_container_stage(
            layout_dir.path(),
            "aos",
            &release,
        )?;
        assert_eq!(graph.repository, RepositoryName::parse("aos")?);

        // Serve a combined mock Hub + OCI Distribution server that records exact
        // request order: preflight -> GetRegistry -> OCI blob/manifest uploads ->
        // WhoAmI (registry publication start, which fails deliberately so we
        // can assert OCI completed strictly before registry publication begins).
        let recorded = std::sync::Arc::new(std::sync::Mutex::new(Vec::<(String, String)>::new()));
        let recorded_server = std::sync::Arc::clone(&recorded);
        let base_commit_server = base_commit.clone();
        let blobs_dir_server = blobs_dir.clone();
        let server = TestHttpServer::serve_handler(move |request| {
            let method = request.method.clone();
            let target = request.target.clone();
            recorded_server
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push((method.clone(), target.clone()));
            if target == "/aos.hub.v1.PublishService/ListRegistryPublications" {
                return TestResponse::json(
                    200,
                    &ListRegistryPublicationsResponse {
                        publications: vec![RegistryPublication {
                            publication_id: "pub-base-1".into(),
                            ordinal: 1,
                            default_commit: base_commit_server.clone(),
                            state: "ready".into(),
                            ..Default::default()
                        }],
                        next_page_token: String::new(),
                    },
                )
                .unwrap_or_else(|_| TestResponse::status(500, "err", Vec::new()));
            }
            if target == "/aos.hub.v1.RegistryService/GetRegistry" {
                let host = request.header("host").unwrap_or("127.0.0.1");
                return TestResponse::json(
                    200,
                    &GetRegistryResponse {
                        registry: Some(Registry {
                            slug: "andyl/main".into(),
                            stable_id: "reg-stable-1".into(),
                            oci_distribution_origin: format!("http://{host}"),
                            oci_repository_namespace: "andyl/main".into(),
                            ..Default::default()
                        }),
                    },
                )
                .unwrap_or_else(|_| TestResponse::status(500, "err", Vec::new()));
            }
            if method == "HEAD" && target.starts_with("/v2/andyl/main/aos/blobs/sha256:") {
                let digest = target.rsplit('/').next().unwrap_or_default().to_owned();
                let hex = digest.strip_prefix("sha256:").unwrap_or_default();
                let size = std::fs::metadata(blobs_dir_server.join(hex))
                    .map(|m| m.len())
                    .unwrap_or(0);
                return TestResponse::status(200, "OK", Vec::new())
                    .with_header("Docker-Content-Digest", digest)
                    .with_header("Content-Length", size.to_string());
            }
            if method == "PUT" && target.starts_with("/v2/andyl/main/aos/manifests/sha256:") {
                let digest = target.rsplit('/').next().unwrap_or_default().to_owned();
                return TestResponse::status(201, "Created", Vec::new())
                    .with_header("Docker-Content-Digest", digest);
            }
            if method == "HEAD" && target.starts_with("/v2/andyl/main/aos/manifests/sha256:") {
                return TestResponse::status(404, "Not Found", Vec::new());
            }
            if target == "/aos.hub.v1.IdentityService/WhoAmI" {
                return TestResponse::status(503, "Stop After OCI", Vec::new());
            }
            TestResponse::status(404, "Unexpected", Vec::new())
        })
        .await?;

        let surface = HubSurface::new(
            PlannedSurface {
                role: SurfaceRole::Production,
                kind: aos_release_format::plan::SurfaceKind::Hub,
                origin: server.base_url(),
                readback_origin: None,
                identity: "prod-hub-v1".to_owned(),
            },
            "andyl/main",
            Some("fixture-token".to_owned()),
            DirectUploadOptions::default(),
        )?;
        let result = surface
            .publish_surface(
                root.path(),
                &base_commit,
                Some(ContainerGraphUpload {
                    graph: &graph,
                    release_id: "1.0.0",
                }),
                &Printer::new(0, true, false),
            )
            .await;
        assert!(
            result.is_err(),
            "test server stops cleanly at registry WhoAmI after OCI upload"
        );

        let seen = recorded.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let preflight_idx = seen
            .iter()
            .position(|(_, path)| path == "/aos.hub.v1.PublishService/ListRegistryPublications")
            .context("missing ListRegistryPublications preflight")?;
        let get_registry_idx = seen
            .iter()
            .position(|(_, path)| path == "/aos.hub.v1.RegistryService/GetRegistry")
            .context("missing GetRegistry call")?;
        let first_oci_idx = seen
            .iter()
            .position(|(_, path)| path.starts_with("/v2/andyl/main/aos/"))
            .context("missing OCI upload requests")?;
        let last_oci_put_idx = seen
            .iter()
            .rposition(|(method, path)| {
                method == "PUT" && path.starts_with("/v2/andyl/main/aos/manifests/sha256:")
            })
            .context("missing OCI manifest PUT requests")?;
        let whoami_idx = seen
            .iter()
            .position(|(_, path)| path == "/aos.hub.v1.IdentityService/WhoAmI")
            .context("missing registry publication WhoAmI after OCI upload")?;

        assert!(preflight_idx < get_registry_idx);
        assert!(get_registry_idx < first_oci_idx);
        assert!(first_oci_idx < last_oci_put_idx);
        assert!(
            last_oci_put_idx < whoami_idx,
            "all OCI graph uploads must finish before registry publication admission/commit: {seen:?}"
        );
        Ok(())
    }

    fn channel_receipt(channel: &str, ring: u16, prior: u64, new: u64) -> ChannelReceipt {
        ChannelReceipt {
            schema_version: aos_release_format::receipt::CHANNEL_RECEIPT.to_owned(),
            destination: format!("production/{channel}"),
            channel: channel.to_owned(),
            ring,
            first_partition: 0,
            last_partition: 3,
            prior_generation: prior,
            new_generation: new,
            manifest_digest: Sha256Digest::of_bytes(b"manifest"),
            publication_receipt_digest: Sha256Digest::of_bytes(b"publication"),
            surface_kind: aos_release_format::plan::SurfaceKind::Hub,
            surface_identity: "prod-hub-v1".to_owned(),
            committed_at: "2026-09-29T10:06:00Z".to_owned(),
        }
    }

    #[tokio::test]
    async fn current_generation_reads_authoritative_hub_generation_and_merges_local_receipts()
    -> Result<()> {
        use aos_http::test_server::{TestHttpServer, TestResponse};
        use aos_hub_api::{Channel, ListChannelsResponse};

        let make_surface = |origin: String| {
            HubSurface::new(
                PlannedSurface {
                    role: SurfaceRole::Production,
                    kind: aos_release_format::plan::SurfaceKind::Hub,
                    origin,
                    readback_origin: None,
                    identity: "prod-hub-v1".to_owned(),
                },
                "andyl/experimental",
                Some("fixture-token".to_owned()),
                DirectUploadOptions::default(),
            )
        };

        // 1. First release: Hub has no channels yet and `known` is empty -> 0.
        let (server, captured) = TestHttpServer::serve_sequence(vec![TestResponse::json(
            200,
            &ListChannelsResponse {
                channels: Vec::new(),
                next_page_token: String::new(),
            },
        )?])
        .await?;
        let surface = make_surface(server.base_url())?;
        assert_eq!(surface.current_generation("edge", &[]).await?, 0);
        let requests = captured.await?;
        assert_eq!(requests.len(), 1);
        assert_eq!(
            requests[0].target,
            "/aos.hub.v1.ChannelService/ListChannels"
        );
        let body: serde_json::Value = serde_json::from_slice(&requests[0].body)?;
        assert_eq!(body["slug"], "andyl/experimental");
        assert_eq!(body["pageSize"], CHANNEL_LIST_PAGE_SIZE);

        // 2. Delta release: Hub channel is at generation 1 and `known` is empty -> 1.
        let (server, captured) = TestHttpServer::serve_sequence(vec![TestResponse::json(
            200,
            &ListChannelsResponse {
                channels: vec![
                    Channel {
                        name: "candidate".into(),
                        frontier: "release-2026.12.0-rc.1".into(),
                        partitions: Vec::new(),
                        generation: 4,
                    },
                    Channel {
                        name: "edge".into(),
                        frontier: "release-2026.12.0-dev.20261230.1".into(),
                        partitions: Vec::new(),
                        generation: 1,
                    },
                ],
                next_page_token: String::new(),
            },
        )?])
        .await?;
        let surface = make_surface(server.base_url())?;
        assert_eq!(surface.current_generation("edge", &[]).await?, 1);
        assert_eq!(captured.await?.len(), 1);

        // 3. Multi-page listing finds the target channel on a later page.
        let (server, captured) = TestHttpServer::serve_sequence(vec![
            TestResponse::json(
                200,
                &ListChannelsResponse {
                    channels: vec![Channel {
                        name: "candidate".into(),
                        frontier: "release-2026.12.0-rc.1".into(),
                        partitions: Vec::new(),
                        generation: 4,
                    }],
                    next_page_token: "page-2".into(),
                },
            )?,
            TestResponse::json(
                200,
                &ListChannelsResponse {
                    channels: vec![Channel {
                        name: "edge".into(),
                        frontier: "release-2026.12.0-dev.20261231.1".into(),
                        partitions: Vec::new(),
                        generation: 3,
                    }],
                    next_page_token: String::new(),
                },
            )?,
        ])
        .await?;
        let surface = make_surface(server.base_url())?;
        assert_eq!(surface.current_generation("edge", &[]).await?, 3);
        let requests = captured.await?;
        assert_eq!(requests.len(), 2);
        let page2_body: serde_json::Value = serde_json::from_slice(&requests[1].body)?;
        assert_eq!(page2_body["pageToken"], "page-2");

        // 4. Multi-ring advance: remote is 1, local `known` has ring 1 at
        //    new_generation = 2 (plus an unrelated channel at 9) -> 2.
        let (server, captured) = TestHttpServer::serve_sequence(vec![TestResponse::json(
            200,
            &ListChannelsResponse {
                channels: vec![Channel {
                    name: "edge".into(),
                    frontier: "release-2026.12.0-dev.20261230.1".into(),
                    partitions: Vec::new(),
                    generation: 1,
                }],
                next_page_token: String::new(),
            },
        )?])
        .await?;
        let surface = make_surface(server.base_url())?;
        let known = vec![
            channel_receipt("edge", 1, 1, 2),
            channel_receipt("stable", 1, 8, 9),
        ];
        assert_eq!(surface.current_generation("edge", &known).await?, 2);
        assert_eq!(captured.await?.len(), 1);

        Ok(())
    }

    #[tokio::test]
    async fn current_generation_fails_closed_on_hub_rpc_and_pagination_errors() -> Result<()> {
        use aos_http::test_server::{TestHttpServer, TestResponse};
        use aos_hub_api::{Channel, ListChannelsResponse};

        let make_surface = |origin: String| {
            HubSurface::new(
                PlannedSurface {
                    role: SurfaceRole::Production,
                    kind: aos_release_format::plan::SurfaceKind::Hub,
                    origin,
                    readback_origin: None,
                    identity: "prod-hub-v1".to_owned(),
                },
                "andyl/experimental",
                Some("fixture-token".to_owned()),
                DirectUploadOptions::default(),
            )
        };

        // Server 500, auth 401, and missing registry 404 all fail closed instead of returning 0.
        for (status, code, message) in [
            (500, "internal", "database unavailable"),
            (401, "unauthenticated", "invalid token"),
            (404, "not_found", "registry not found"),
        ] {
            let (server, captured) = TestHttpServer::serve_sequence(vec![TestResponse::json(
                status,
                &serde_json::json!({ "code": code, "message": message }),
            )?])
            .await?;
            let surface = make_surface(server.base_url())?;
            let err = format!(
                "{:#}",
                surface
                    .current_generation("edge", &[])
                    .await
                    .expect_err("Hub RPC error must fail closed")
            );
            assert!(err.contains(message), "status={status}: {err}");
            assert_eq!(captured.await?.len(), 1);
        }

        // Empty page with a continuation token fails closed.
        let (server, captured) = TestHttpServer::serve_sequence(vec![TestResponse::json(
            200,
            &ListChannelsResponse {
                channels: Vec::new(),
                next_page_token: "loop".into(),
            },
        )?])
        .await?;
        let surface = make_surface(server.base_url())?;
        let err = format!(
            "{:#}",
            surface
                .current_generation("edge", &[])
                .await
                .expect_err("empty page with continuation token must fail closed")
        );
        assert!(err.contains("empty channel page"), "{err}");
        assert_eq!(captured.await?.len(), 1);

        // Repeated continuation token fails closed.
        let (server, captured) = TestHttpServer::serve_sequence(vec![
            TestResponse::json(
                200,
                &ListChannelsResponse {
                    channels: vec![Channel {
                        name: "candidate".into(),
                        frontier: String::new(),
                        partitions: Vec::new(),
                        generation: 1,
                    }],
                    next_page_token: "stuck".into(),
                },
            )?,
            TestResponse::json(
                200,
                &ListChannelsResponse {
                    channels: vec![Channel {
                        name: "stable".into(),
                        frontier: String::new(),
                        partitions: Vec::new(),
                        generation: 1,
                    }],
                    next_page_token: "stuck".into(),
                },
            )?,
        ])
        .await?;
        let surface = make_surface(server.base_url())?;
        let err = format!(
            "{:#}",
            surface
                .current_generation("edge", &[])
                .await
                .expect_err("repeated continuation token must fail closed")
        );
        assert!(err.contains("repeated channel pagination token"), "{err}");
        assert_eq!(captured.await?.len(), 2);

        Ok(())
    }
}
