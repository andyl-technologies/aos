//! [`SurfaceClient`] implementation for static-origin surfaces.

use std::path::Path;

use anyhow::{Context as _, Result, bail};
use aos_cli_ui::output::Printer;
use aos_hub_client::hub_types::RegistryPublicationObjectInput;
use aos_nix_cache::backend::{ConditionalOutcome, Expectation, MUTABLE_CACHE_CONTROL};
use aos_registry_authoring::registry::hub_publication::inventory::publication_from_root;
use aos_release_coordinator::readback::{self, ReadBackPolicy, ReadBackReport};
use aos_release_format::digest::Sha256Digest;
use aos_release_format::plan::{PlannedSurface, SurfaceKind, SurfaceRole};
use aos_release_format::receipt::{ChannelReceipt, PUBLICATION_RECEIPT, PublicationReceipt};
use async_trait::async_trait;

use super::super::{
    ChannelAdvance, ChannelExpectation, ContainerGraphUpload, PublicationRequest, PublishedSurface,
    SignedReceipt, StagedSurface, SurfaceClient, SurfaceObject, TimestampPublication,
    TimestampReceipt, receipt_payload,
};
use super::{
    MAX_POINTER_BYTES, MAX_REFS_BYTES, StaticSurface, TIMESTAMP_PATH, now_utc, published,
    receipt_path, temporary_file, timestamp_version,
};

#[async_trait(?Send)]
impl SurfaceClient for StaticSurface {
    fn surface(&self) -> &PlannedSurface {
        &self.planned
    }

    async fn verify_identity(&self) -> Result<()> {
        readback::verify_static_identity(&self.public, &self.readback, &self.planned.identity).await
    }

    async fn publish_surface(
        &self,
        root: &Path,
        base_commit: &str,
        container: Option<ContainerGraphUpload<'_>>,
        printer: &Printer,
    ) -> Result<PublishedSurface> {
        // Compare-and-swap on the registry base: another publication since
        // planning changes the served default commit and fails closed here.
        match self.served_default_commit().await? {
            Some(commit) if commit == base_commit => {}
            Some(commit) => bail!(
                "static surface default commit {commit} differs from the planned base {base_commit}"
            ),
            None => bail!("static surface has no registry base; run step bootstrap first"),
        }
        if let Some(container) = container {
            let objects_dir = root.join("oci/blobs/sha256");
            aos_registry_authoring::registry::container_stage::verify_container_stage_objects(
                container.graph,
                &objects_dir,
            )?;
            let uploads = aos_registry_authoring::registry::container_stage::graph_objects(
                container.graph,
            )
            .into_iter()
            .map(|object| {
                let sha256 = object
                    .sha256
                    .strip_prefix("sha256:")
                    .context("container graph object has no SHA-256")?
                    .to_owned();
                Ok(aos_registry_authoring::registry::transport::ImmutableUpload {
                    source: root.join(&object.path),
                    path: object.path,
                    sha256,
                    byte_size: object.byte_size,
                    phase: aos_registry_authoring::registry::transport::ImmutableUploadPhase::Catalog,
                })
            })
            .collect::<Result<Vec<_>>>()?;
            aos_registry_authoring::registry::transport::upload_immutable_inventory(
                &uploads,
                &[(&self.planned.origin, self.backend.as_ref())],
                printer,
            )
            .await?;
        }
        let pinned = publication_from_root(root, &self.registry)?;
        if pinned.request.default_commit != base_commit {
            bail!("release publication does not preserve the approved registry base");
        }
        let selected: Vec<_> = pinned.request.objects.iter().collect();
        self.upload(&pinned, &selected, printer).await?;
        published(&pinned, None)
    }

    async fn stage_surface(
        &self,
        root: &Path,
        revision: &aos_registry_format::staging::StageRevision,
        printer: &Printer,
    ) -> Result<StagedSurface> {
        revision.validate()?;
        if let Some(graph) = &revision.container {
            aos_registry_authoring::registry::container_stage::verify_container_stage_objects(
                graph,
                &root.join("oci/blobs/sha256"),
            )?;
        }
        let pinned = publication_from_root(root, &self.registry)?;
        let mut objects = Vec::new();
        // Static origins retain complete OCI graphs as immutable digest bytes.
        // The root is an owned verified projection; backends hash each source
        // again before admission, without retaining one open file per object.
        for declared in &revision.inventory {
            let object = RegistryPublicationObjectInput {
                path: declared.path.clone(),
                sha256: declared
                    .sha256
                    .strip_prefix("sha256:")
                    .context("stage object has no SHA-256")?
                    .into(),
                byte_size: i64::try_from(declared.byte_size)?,
                kind: "immutable".into(),
                media_type: declared.media_type.clone(),
            };
            objects.push(
                aos_registry_authoring::registry::transport::ImmutableUpload {
                    path: object.path.clone(),
                    source: root.join(&object.path),
                    sha256: object.sha256.clone(),
                    byte_size: u64::try_from(object.byte_size)?,
                    phase: if object.path.starts_with("images/")
                        && !object.path.ends_with("image-info.json")
                    {
                        aos_registry_authoring::registry::transport::ImmutableUploadPhase::ImageDisk
                    } else if object.path.starts_with("publication-receipts/") {
                        aos_registry_authoring::registry::transport::ImmutableUploadPhase::Receipt
                    } else {
                        aos_registry_authoring::registry::transport::ImmutableUploadPhase::Catalog
                    },
                },
            );
        }
        aos_registry_authoring::registry::transport::upload_immutable_inventory(
            &objects,
            &[(&self.planned.origin, self.backend.as_ref())],
            printer,
        )
        .await?;
        let mut publication = published(&pinned, None)?;
        publication.objects.retain(|object| !object.mutable);
        for object in revision
            .inventory
            .iter()
            .filter(|object| object.path.starts_with("oci/"))
        {
            publication.objects.push(SurfaceObject {
                path: object.path.clone(),
                sha256: object
                    .sha256
                    .strip_prefix("sha256:")
                    .context("stage object has no SHA-256")?
                    .into(),
                byte_size: object.byte_size,
                mutable: false,
                media_type: object.media_type.clone(),
            });
        }
        self.read_back(&publication.objects, ReadBackPolicy::Sampled)
            .await?;
        Ok(StagedSurface {
            publication,
            record: aos_registry_format::staging::StageRecord {
                revision: revision.clone(),
                state: aos_registry_format::staging::StageState::Ready,
                released_version: None,
            },
        })
    }

    async fn finalize_stage(
        &self,
        root: &Path,
        revision: &aos_registry_format::staging::StageRevision,
        base_commit: &str,
        _printer: &Printer,
    ) -> Result<PublishedSurface> {
        revision.validate()?;
        let pinned = publication_from_root(root, &self.registry)?;
        anyhow::ensure!(
            pinned.request.default_commit == base_commit,
            "candidate publication differs from the approved registry base"
        );
        let objects = revision
            .inventory
            .iter()
            .map(|object| {
                Ok(SurfaceObject {
                    path: object.path.clone(),
                    sha256: object
                        .sha256
                        .strip_prefix("sha256:")
                        .context("stage object has no SHA-256")?
                        .into(),
                    byte_size: object.byte_size,
                    mutable: false,
                    media_type: object.media_type.clone(),
                })
            })
            .collect::<Result<Vec<_>>>()?;
        self.read_back(&objects, ReadBackPolicy::Sampled).await?;
        // Validate every current pointer before exposing any prepared pointer.
        let mut pointers = Vec::new();
        for pointer in &revision.publication {
            let current = self
                .backend
                .get_static_object(&pointer.path, MAX_REFS_BYTES)
                .await?;
            let expected = match current {
                Some((bytes, _)) if bytes == pointer.bytes => continue,
                Some((bytes, version)) => {
                    anyhow::ensure!(
                        pointer.expected_sha256.as_deref()
                            == Some(
                                format!("sha256:{}", Sha256Digest::of_bytes(bytes).hex()).as_str()
                            ),
                        "candidate pointer changed before publication: {}",
                        pointer.path
                    );
                    Expectation::Version(version)
                }
                None => {
                    anyhow::ensure!(
                        pointer.expected_sha256.is_none(),
                        "candidate pointer disappeared before publication: {}",
                        pointer.path
                    );
                    Expectation::Absent
                }
            };
            pointers.push((pointer, expected));
        }
        pointers.sort_by_key(|(pointer, _)| {
            aos_registry_authoring::registry::transport::pointer_upload_rank(&pointer.path)
        });
        for (pointer, expectation) in pointers {
            let source = temporary_file(&pointer.bytes)?;
            match self
                .backend
                .put_static_file_conditional(
                    &pointer.path,
                    source.path(),
                    Some(aos_registry_client::registry::surface_keymap::content_type(
                        &pointer.path,
                    )),
                    Some(MUTABLE_CACHE_CONTROL),
                    expectation,
                )
                .await?
            {
                ConditionalOutcome::Written(_) => {}
                ConditionalOutcome::PreconditionFailed { .. } => bail!(
                    "candidate pointer changed during publication: {}",
                    pointer.path
                ),
            }
        }
        let publication = published(&pinned, None)?;
        self.read_back(&publication.objects, ReadBackPolicy::Sampled)
            .await?;
        Ok(publication)
    }

    async fn read_back(
        &self,
        objects: &[SurfaceObject],
        policy: ReadBackPolicy,
    ) -> Result<ReadBackReport> {
        readback::read_back_objects_with_policy(
            &self.public,
            &self.readback,
            objects,
            self.ranges(),
            policy,
        )
        .await
    }

    async fn receipt(&self, request: &PublicationRequest<'_>) -> Result<SignedReceipt> {
        let requires_staging = request
            .plan
            .destination_requires_staging(request.destination)?;
        let predecessor = match (self.planned.role, requires_staging, &request.promotion) {
            (SurfaceRole::Staging, _, None) | (SurfaceRole::Production, false, None) => None,
            (SurfaceRole::Production, true, Some(promotion)) => {
                Some(promotion.staging_receipt.digest)
            }
            (SurfaceRole::Staging, _, Some(_)) | (SurfaceRole::Production, false, Some(_)) => {
                bail!(
                    "{} publication cannot claim a predecessor publication",
                    request.destination.name
                )
            }
            (SurfaceRole::Production, true, None) => {
                bail!("production publication requires its staging receipt")
            }
        };
        let path = receipt_path(request.bundle_digest);
        let receipt = PublicationReceipt {
            schema_version: PUBLICATION_RECEIPT.to_owned(),
            destination: request.destination.name.clone(),
            surface_role: self.planned.role,
            surface_kind: SurfaceKind::Static,
            surface_identity: self.planned.identity.clone(),
            registry: request.plan.registry.clone(),
            release_id: request.plan.release_id.clone(),
            manifest_digest: request.manifest_digest,
            bundle_digest: request.bundle_digest,
            operation_id: request.publication.operation_id.clone(),
            predecessor_receipt_digest: predecessor,
            committed_at: now_utc(),
        };
        receipt.validate_for(request.plan)?;
        let signed = self
            .sign_receipt(
                request.plan,
                request.manifest_digest,
                "publication-receipt",
                &receipt,
            )
            .await?;

        // A retried publication finds the receipt its earlier attempt
        // committed; it keeps that receipt only if it binds the same
        // publication, so the surface serves exactly one receipt per bundle.
        let signed = match self.put_once(&path, &signed.bytes).await? {
            None => signed,
            Some(existing) => {
                let existing = SignedReceipt::new(existing);
                let parsed: PublicationReceipt = receipt_payload(&existing.bytes)?;
                if parsed.bundle_digest != receipt.bundle_digest
                    || parsed.operation_id != receipt.operation_id
                    || parsed.surface_identity != receipt.surface_identity
                    || parsed.predecessor_receipt_digest != receipt.predecessor_receipt_digest
                {
                    bail!("static surface already serves a different receipt for this bundle");
                }
                existing
            }
        };
        self.read_back_bytes(&path, &signed.bytes).await?;
        Ok(signed)
    }

    async fn published_receipt(&self, bundle_digest: Sha256Digest) -> Result<SignedReceipt> {
        readback::fetch_small(
            &self.public,
            &self.readback,
            &receipt_path(bundle_digest),
            MAX_POINTER_BYTES,
        )
        .await?
        .map(SignedReceipt::new)
        .context("static surface serves no publication receipt for this bundle")
    }

    async fn current_generation(&self, channel: &str, _known: &[ChannelReceipt]) -> Result<u64> {
        Ok(self
            .read_generation(channel)
            .await?
            .map_or(0, |(record, _)| record.generation))
    }

    async fn advance_ring(&self, request: &ChannelAdvance<'_>) -> Result<SignedReceipt> {
        self.advance(request).await
    }

    async fn read_back_channel(&self, expected: &ChannelExpectation<'_>) -> Result<()> {
        self.read_back_partitions(expected).await
    }

    async fn bootstrap(
        &self,
        root: &Path,
        base_commit: &str,
        printer: &Printer,
    ) -> Result<PublishedSurface> {
        if self.served_default_commit().await?.is_some() {
            bail!("registry bootstrap destination already contains a publication");
        }
        let pinned = publication_from_root(root, &self.registry)?;
        if pinned.request.default_commit != base_commit {
            bail!("bootstrap surface does not match the approved empty base");
        }
        let selected: Vec<_> = pinned.request.objects.iter().collect();
        self.upload(&pinned, &selected, printer).await?;
        published(&pinned, None)
    }

    async fn publish_timestamp(
        &self,
        root: &Path,
        request: &TimestampPublication<'_>,
        _printer: &Printer,
    ) -> Result<TimestampReceipt> {
        let tuf_dir = root.join("tuf");
        let mut tuf_entries: Vec<(String, Vec<u8>)> = Vec::new();
        for entry in std::fs::read_dir(&tuf_dir)
            .with_context(|| format!("reading composed TUF metadata {}", tuf_dir.display()))?
        {
            let entry = entry?;
            let name = entry
                .file_name()
                .into_string()
                .map_err(|_| anyhow::anyhow!("non-UTF-8 TUF metadata filename"))?;
            let relative = format!("tuf/{name}");
            let bytes = crate::capture::control_file(&entry.path(), "composed TUF metadata")?;
            tuf_entries.push((relative, bytes));
        }
        tuf_entries.sort_by(|left, right| left.0.cmp(&right.0));

        let (_, timestamp_bytes) = tuf_entries
            .iter()
            .find(|(path, _)| path == TIMESTAMP_PATH)
            .context("composed surface lacks tuf/timestamp.json")?;
        if Sha256Digest::of_bytes(timestamp_bytes)
            != Sha256Digest::of_bytes(request.timestamp_bytes)
        {
            bail!("composed timestamp differs from the signed timestamp");
        }

        // Replace the pointer only over the exact predecessor version.
        let expectation = match self
            .backend
            .get_static_object(TIMESTAMP_PATH, MAX_POINTER_BYTES)
            .await?
        {
            Some((bytes, version)) => {
                let current = timestamp_version(&bytes)?;
                if current.checked_add(1) != Some(request.timestamp_version) {
                    bail!(
                        "static surface timestamp is version {current}; expected {}",
                        request.timestamp_version.saturating_sub(1)
                    );
                }
                Expectation::Version(version)
            }
            None if request.timestamp_version == 1 => Expectation::Absent,
            None => bail!("static surface has no timestamp to renew"),
        };

        for (path, bytes) in &tuf_entries {
            if path == TIMESTAMP_PATH {
                continue;
            }
            let sha256 = Sha256Digest::of_bytes(bytes).hex();
            let input = RegistryPublicationObjectInput {
                path: path.clone(),
                sha256: sha256.clone(),
                byte_size: i64::try_from(bytes.len())?,
                kind: "immutable".into(),
                media_type: "application/json".into(),
            };
            if self.holds_identical(&input).await? {
                continue;
            }
            let file = temporary_file(bytes)?;
            aos_registry_authoring::registry::transport::RegistryStorage::new(
                self.backend.as_ref(),
            )
            .put_object(path, file.path(), &sha256)
            .await
            .with_context(|| format!("uploading static TUF object {path}"))?;
        }

        let source = temporary_file(timestamp_bytes)?;
        match self
            .backend
            .put_static_file_conditional(
                TIMESTAMP_PATH,
                source.path(),
                Some("application/json"),
                Some(MUTABLE_CACHE_CONTROL),
                expectation,
            )
            .await?
        {
            ConditionalOutcome::Written(_) => {}
            ConditionalOutcome::PreconditionFailed { .. } => {
                bail!("another writer replaced the static timestamp; nothing was published")
            }
        }
        let objects: Vec<SurfaceObject> = tuf_entries
            .iter()
            .map(|(path, bytes)| super::object_for(path, bytes, path == TIMESTAMP_PATH))
            .collect();
        self.read_back(&objects, ReadBackPolicy::Exhaustive).await?;
        Ok(TimestampReceipt {
            operation_id: format!("timestamp-{}", request.timestamp_version),
            objects,
        })
    }
}
