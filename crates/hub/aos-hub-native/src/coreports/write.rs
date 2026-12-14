//! Native [`SurfaceWriteProvider`](aos_hub_service::surface_write::SurfaceWriteProvider)
//! and local filesystem multipart/object writers.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use async_trait::async_trait;
use sha2::{Digest as _, Sha256};

use aos_hub_db::db::{Database, SurfacePlacementRecord};
use aos_hub_model::binding::BindingKind;
use aos_hub_model::secret_version::SecretVersionResolver;
use aos_hub_service::s3surface::S3Surface;
use aos_hub_service::storage_credential::{
    DatabaseStorageCredentialResolver, StorageCredentialResolver,
};
use aos_hub_service::surface_write as core_sw;

use super::S3Write;

/// The native [`SurfaceWriteProvider`](core_sw::SurfaceWriteProvider): resolves
/// a per-registry filesystem writer over the hub's bindings.
///
/// Resolves the registry's storage-binding root — the *same* root
/// [`HubSurfaceProvider`]/[`crate::fetch::LocalFsFetch`] read from — and returns
/// a [`LocalFsWrite`] rooted there. A registration-only registry has no writable
/// root, so [`writer`](core_sw::SurfaceWriteProvider::writer) errors clearly.
pub struct HubSurfaceWriteProvider {
    /// The hub database, used to resolve a registry's storage-binding root.
    db: Arc<Database>,
    /// Provider-backed resolver for an `s3`/`r2` binding's credentials.
    credentials: Option<Arc<dyn StorageCredentialResolver>>,
    /// Shared HTTP client for proxying writes to an external `s3`/`r2` origin.
    http: reqwest::Client,
}

impl HubSurfaceWriteProvider {
    /// Build a write provider over the hub database and hardened outbound client.
    #[must_use]
    pub fn new(db: Arc<Database>, http: reqwest::Client) -> HubSurfaceWriteProvider {
        HubSurfaceWriteProvider {
            db,
            credentials: None,
            http,
        }
    }

    /// Attach the provider-backed resolver used to sign private-origin writes.
    #[must_use]
    pub fn with_credentials(
        mut self,
        secrets: Arc<dyn SecretVersionResolver>,
    ) -> HubSurfaceWriteProvider {
        self.credentials = Some(Arc::new(DatabaseStorageCredentialResolver::new(
            Arc::clone(&self.db),
            secrets,
        )));
        self
    }
}

#[async_trait]
impl core_sw::SurfaceWriteProvider for HubSurfaceWriteProvider {
    async fn placement_writer(
        &self,
        placement: &SurfacePlacementRecord,
    ) -> Result<Box<dyn core_sw::SurfaceWrite>> {
        let revision = self
            .db
            .placement_publication_write_revision(placement.id)
            .await?
            .with_context(|| {
                format!(
                    "placement '{}' has no validated publication write capability",
                    placement.name
                )
            })?;
        self.placement_writer_at_revision(placement, &revision)
            .await
    }

    async fn placement_writer_at_revision(
        &self,
        placement: &SurfacePlacementRecord,
        revision: &aos_hub_db::db::BindingWriteRevisionRecord,
    ) -> Result<Box<dyn core_sw::SurfaceWrite>> {
        anyhow::ensure!(
            placement.binding_id == revision.binding_id,
            "placement '{}' does not match frozen binding revision",
            placement.name
        );
        let binding = self
            .db
            .binding(placement.binding_id)
            .await?
            .with_context(|| {
                format!(
                    "placement '{}' references missing binding {}",
                    placement.name, placement.binding_id
                )
            })?;
        match BindingKind::parse(&binding.kind) {
            Some(BindingKind::S3 | BindingKind::R2) => {
                let resolver = self
                    .credentials
                    .as_ref()
                    .context("object-store placement writes require a credential resolver")?;
                let credential = resolver
                    .resolve_exact(
                        binding.id,
                        &revision.write_credential_purpose,
                        revision.write_credential_generation,
                    )
                    .await?;
                let surface = S3Surface::from_binding(
                    &binding,
                    &placement.prefix,
                    Some(credential.secret()?),
                )?
                .context("placement object-store binding cannot be resolved")?;
                Ok(Box::new(S3Write::new(surface, self.http.clone())))
            }
            Some(BindingKind::LocalFs) => Ok(Box::new(LocalFsWrite::new(
                PathBuf::from(
                    binding
                        .local_root_path
                        .as_deref()
                        .context("local placement binding has no localRootPath")?,
                )
                .join(&placement.prefix),
            ))),
            Some(BindingKind::DeploymentR2) => bail!(
                "placement '{}' uses Worker-only deployment R2 storage",
                placement.name
            ),
            None => bail!(
                "placement '{}' uses unsupported binding kind '{}'",
                placement.name,
                binding.kind
            ),
        }
    }

    async fn placement_deleter(
        &self,
        placement: &SurfacePlacementRecord,
        expected_binding_resource_version: i64,
        delete_credential_generation: i64,
    ) -> Result<Box<dyn core_sw::SurfaceWrite>> {
        let binding = self
            .db
            .binding(placement.binding_id)
            .await?
            .with_context(|| {
                format!(
                    "placement '{}' references missing binding {}",
                    placement.name, placement.binding_id
                )
            })?;
        if binding.resource_version != expected_binding_resource_version {
            bail!(
                "placement '{}' binding changed after deletion was planned",
                placement.name
            );
        }
        match BindingKind::parse(&binding.kind) {
            Some(BindingKind::LocalFs) => Ok(Box::new(LocalFsWrite::new(
                PathBuf::from(
                    binding
                        .local_root_path
                        .as_deref()
                        .context("local deletion placement has no localRootPath")?,
                )
                .join(&placement.prefix),
            ))),
            Some(BindingKind::S3 | BindingKind::R2) => {
                let resolver = self
                    .credentials
                    .as_ref()
                    .context("object-store placement deletion requires a credential resolver")?;
                let credential = resolver
                    .resolve_exact(binding.id, "delete", delete_credential_generation)
                    .await?;
                let surface = S3Surface::from_binding(
                    &binding,
                    &placement.prefix,
                    Some(credential.secret()?),
                )?
                .context("placement object-store binding cannot be resolved")?;
                Ok(Box::new(S3Write::new(surface, self.http.clone())))
            }
            _ => bail!(
                "placement '{}' backend '{}' cannot enforce conditional deletion",
                placement.name,
                binding.kind
            ),
        }
    }

    async fn frozen_placement_deleter(
        &self,
        access: &aos_hub_model::storage::FrozenSurfaceAccess,
    ) -> Result<Box<dyn core_sw::SurfaceWrite>> {
        let binding = frozen_access_binding(&self.db, access).await?;
        match BindingKind::parse(&binding.kind) {
            Some(BindingKind::LocalFs) => {
                anyhow::ensure!(
                    access.delete_credential_purpose.is_none()
                        && access.delete_credential_generation.is_none(),
                    "local frozen placement deletion must not carry credentials"
                );
                Ok(Box::new(LocalFsWrite::new(
                    PathBuf::from(
                        binding
                            .local_root_path
                            .as_deref()
                            .context("local frozen placement has no localRootPath")?,
                    )
                    .join(&access.placement_prefix),
                )))
            }
            Some(BindingKind::S3 | BindingKind::R2) => {
                let credential = frozen_delete_credential(
                    self.credentials.as_deref(),
                    access,
                    "object-store frozen deletion",
                )
                .await?
                .context("object-store frozen deletion requires exact credentials")?;
                let surface = S3Surface::from_binding(
                    &binding,
                    &access.placement_prefix,
                    Some(credential.secret()?),
                )?
                .context("frozen deletion object-store binding cannot be resolved")?;
                Ok(Box::new(S3Write::new(surface, self.http.clone())))
            }
            Some(BindingKind::DeploymentR2) => {
                bail!("deployment R2 cannot enforce atomic conditional deletion")
            }
            None => bail!("frozen placement uses an unsupported binding kind"),
        }
    }
}

pub(super) async fn frozen_access_binding(
    db: &Database,
    access: &aos_hub_model::storage::FrozenSurfaceAccess,
) -> Result<aos_hub_db::db::BindingRecord> {
    access.validate()?;
    let binding = db
        .binding(access.binding_id)
        .await?
        .context("frozen placement references a missing binding")?;
    anyhow::ensure!(
        binding.resource_version == access.binding_resource_version,
        "frozen placement binding resource version changed"
    );
    db.binding_write_revision(access.binding_id, access.binding_write_revision)
        .await?
        .context("frozen placement binding revision disappeared")?;
    Ok(binding)
}

pub(super) async fn frozen_delete_credential(
    resolver: Option<&dyn StorageCredentialResolver>,
    access: &aos_hub_model::storage::FrozenSurfaceAccess,
    operation: &str,
) -> Result<Option<aos_hub_service::storage_credential::ResolvedStorageCredential>> {
    match (
        access.delete_credential_purpose.as_deref(),
        access.delete_credential_generation,
    ) {
        (Some(purpose), Some(generation)) => Ok(Some(
            resolver
                .with_context(|| format!("{operation} requires a credential resolver"))?
                .resolve_exact(access.binding_id, purpose, generation)
                .await?,
        )),
        (None, None) => Ok(None),
        _ => bail!("frozen placement carries an incomplete credential fence"),
    }
}

/// A filesystem-backed [`SurfaceWrite`](core_sw::SurfaceWrite) rooted at a
/// registry's binding.
///
/// Every logical surface path is resolved with the hub's
/// [`safe_join`](crate::fetch::safe_join) (rejecting `..` and absolute
/// components), then symlink-canonicalized and required to stay under the real
/// storage root — the same containment the read side
/// ([`LocalFsFetch`](crate::fetch::LocalFsFetch)) enforces, so a symlinked path
/// component cannot steer a write or delete outside the registry's root. Writes
/// go through an atomic temp-file + rename so a concurrent reader never sees a
/// half-written object.
pub(super) struct LocalFsWrite {
    /// The registry's storage-binding root the logical paths resolve under.
    root: PathBuf,
    #[cfg(test)]
    durability_failure: Option<&'static str>,
}

#[async_trait]
impl core_sw::SurfaceWrite for LocalFsWrite {
    fn multipart_protocol_version(&self) -> Option<u32> {
        Some(1)
    }

    async fn write(&self, path: &str, bytes: &[u8]) -> Result<()> {
        let target = crate::fetch::safe_join(&self.root, path)
            .with_context(|| format!("resolving surface path {path}"))?;
        // Containment: create the parent, then require its real (symlink-
        // resolved) location to live under the real root, so a symlinked
        // component cannot redirect the write outside the storage root. The
        // returned target is rebased onto the canonical parent.
        let contained = self.contained_target(&target).await?;
        let _guard = crate::local_fs_delete::lock_object(&contained).await;
        write_atomic(&contained, bytes).await?;
        crate::local_fs_delete::bump_incarnation(&contained);
        Ok(())
    }

    fn supports_conditional_write(&self) -> bool {
        true
    }

    async fn write_conditional(
        &self,
        path: &str,
        bytes: &[u8],
        precondition: &core_sw::ConditionalWritePrecondition,
    ) -> Result<core_sw::ConditionalWriteOutcome> {
        let target = crate::fetch::safe_join(&self.root, path)
            .with_context(|| format!("resolving surface path {path}"))?;
        let contained = self.contained_target(&target).await?;
        let _guard = crate::local_fs_delete::lock_object(&contained).await;
        match precondition {
            core_sw::ConditionalWritePrecondition::IfAbsent => {
                if tokio::fs::try_exists(&contained)
                    .await
                    .with_context(|| format!("probing {}", contained.display()))?
                {
                    return Ok(core_sw::ConditionalWriteOutcome::PreconditionFailed);
                }
            }
            core_sw::ConditionalWritePrecondition::IfMatch(expected_etag) => {
                let expected = core_sw::strong_if_match_etag(expected_etag)?;
                let metadata = match tokio::fs::metadata(&contained).await {
                    Ok(metadata) => metadata,
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                        return Ok(core_sw::ConditionalWriteOutcome::PreconditionFailed);
                    }
                    Err(err) => {
                        return Err(err).with_context(|| {
                            format!("reading identity for {}", contained.display())
                        });
                    }
                };
                let actual = core_sw::strong_if_match_etag(&crate::local_fs_delete::delete_etag(
                    path, &metadata,
                ))?;
                if actual != expected {
                    return Ok(core_sw::ConditionalWriteOutcome::PreconditionFailed);
                }
            }
        }
        write_atomic(&contained, bytes).await?;
        crate::local_fs_delete::bump_incarnation(&contained);
        Ok(core_sw::ConditionalWriteOutcome::Written)
    }

    async fn delete(&self, path: &str) -> Result<()> {
        let target = crate::fetch::safe_join(&self.root, path)
            .with_context(|| format!("resolving surface path {path}"))?;
        // A missing object is a successful (idempotent) delete; an existing one
        // must canonicalize under the root before removal.
        let canonical = match tokio::fs::canonicalize(&target).await {
            Ok(canonical) => canonical,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(err) => {
                return Err(err).with_context(|| format!("resolving {}", target.display()));
            }
        };
        let root = tokio::fs::canonicalize(&self.root)
            .await
            .with_context(|| format!("canonicalizing storage root {}", self.root.display()))?;
        if !canonical.starts_with(&root) {
            bail!("surface path '{path}' escapes the storage root via symlink");
        }
        let _guard = crate::local_fs_delete::lock_object(&canonical).await;
        match tokio::fs::remove_file(&canonical).await {
            Ok(()) => {
                sync_parent_directory(&canonical).await?;
                crate::local_fs_delete::bump_incarnation(&canonical);
                Ok(())
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(err).with_context(|| format!("deleting {}", canonical.display())),
        }
    }

    async fn delete_if_matches(
        &self,
        path: &str,
        expected: &core_sw::SurfaceDeletePrecondition,
    ) -> Result<core_sw::SurfaceDeleteOutcome> {
        crate::local_fs_delete::delete_if_matches(&self.root, path, expected).await
    }

    async fn create_multipart(&self, path: &str) -> Result<String> {
        // Validate the eventual target is a safe path before accepting any part,
        // so an unsafe upload fails fast. (The atomic write into place happens at
        // `complete_multipart`.) `path` is otherwise not needed until then — the
        // caller carries it back on every part/complete call.
        crate::fetch::safe_join(&self.root, path)
            .with_context(|| format!("resolving surface path {path}"))?;
        let upload_id = uuid::Uuid::new_v4().to_string();
        let dir = self.parts_dir(&upload_id);
        tokio::fs::create_dir_all(&dir)
            .await
            .with_context(|| format!("creating upload staging dir {}", dir.display()))?;
        sync_directory(&dir).await?;
        sync_parent_directory(&dir).await?;
        sync_parent_directory(&self.root.join(".uploads")).await?;
        sync_parent_directory(&self.root).await?;
        Ok(upload_id)
    }

    async fn upload_part(
        &self,
        _path: &str,
        upload_id: &str,
        part_number: u32,
        bytes: &[u8],
    ) -> Result<aos_hub_model::storage::PartTag> {
        let dir = self.parts_dir(&validate_upload_id(upload_id)?);
        if !tokio::fs::try_exists(&dir).await.unwrap_or(false) {
            bail!("unknown multipart upload id");
        }
        // Each part is its own staged file; peak memory is a single part.
        write_atomic(&dir.join(format!("part-{part_number:08}")), bytes).await?;
        Ok(aos_hub_model::storage::PartTag {
            part_number,
            etag: hex::encode(Sha256::digest(bytes)),
        })
    }

    async fn complete_multipart(
        &self,
        path: &str,
        upload_id: &str,
        parts: &[aos_hub_model::storage::PartTag],
    ) -> Result<String> {
        let upload_id = validate_upload_id(upload_id)?;
        let dir = self.parts_dir(&upload_id);
        if tokio::fs::try_exists(self.multipart_terminal_marker(&upload_id))
            .await
            .unwrap_or(false)
        {
            return self
                .strong_version(path)
                .await?
                .context("completed filesystem object has no strong identity");
        }
        let target = crate::fetch::safe_join(&self.root, path)
            .with_context(|| format!("resolving surface path {path}"))?;
        let contained = self.contained_target(&target).await?;
        // Concatenate the staged parts in `part_number` order into a temp file,
        // then atomic-rename into place: a reader never sees a partial object,
        // and memory stays bounded to the copy buffer (no part is held whole).
        let mut ordered: Vec<&aos_hub_model::storage::PartTag> = parts.iter().collect();
        ordered.sort_by_key(|part| part.part_number);
        let tmp = contained.with_extension(format!("tmp-{}", uuid::Uuid::new_v4()));
        {
            use tokio::io::AsyncWriteExt as _;
            let out = tokio::fs::File::create(&tmp)
                .await
                .with_context(|| format!("creating {}", tmp.display()))?;
            let mut writer = tokio::io::BufWriter::new(out);
            for part in ordered {
                let part_path = dir.join(format!("part-{:08}", part.part_number));
                let bytes = tokio::fs::read(&part_path)
                    .await
                    .with_context(|| format!("reading staged part {}", part_path.display()))?;
                if hex::encode(Sha256::digest(&bytes)) != part.etag {
                    bail!(
                        "staged multipart part {} changed after admission",
                        part.part_number
                    );
                }
                writer
                    .write_all(&bytes)
                    .await
                    .with_context(|| format!("appending part {}", part.part_number))?;
            }
            writer
                .flush()
                .await
                .with_context(|| "flushing assembled object")?;
            writer
                .get_ref()
                .sync_all()
                .await
                .with_context(|| format!("syncing assembled object {}", tmp.display()))?;
        }
        self.durability_checkpoint("assembled-synced")?;
        // Persist the ambiguous-completion fence before the externally visible
        // rename. If the process dies after this point, recovery must never
        // classify a missing staging directory as "never existed" and release
        // the write ticket: the final object may already have landed.
        let terminal = self.multipart_terminal_marker(&upload_id);
        write_atomic(&terminal, b"completing\n").await?;
        self.durability_checkpoint("completion-marker-synced")?;
        let _guard = crate::local_fs_delete::lock_object(&contained).await;
        tokio::fs::rename(&tmp, &contained)
            .await
            .with_context(|| format!("renaming into {}", contained.display()))?;
        sync_parent_directory(&contained).await?;
        self.durability_checkpoint("destination-synced")?;
        tokio::fs::remove_dir_all(&dir)
            .await
            .with_context(|| format!("removing completed upload staging dir {}", dir.display()))?;
        sync_parent_directory(&dir).await?;
        self.strong_version(path)
            .await?
            .context("completed filesystem object has no strong identity")
    }

    async fn abort_multipart(
        &self,
        _path: &str,
        upload_id: &str,
    ) -> Result<aos_hub_model::storage::MultipartAbortOutcome> {
        let upload_id = validate_upload_id(upload_id)?;
        if tokio::fs::try_exists(self.multipart_terminal_marker(&upload_id))
            .await
            .unwrap_or(false)
        {
            return Ok(aos_hub_model::storage::MultipartAbortOutcome::PossiblyCompleted);
        }
        let directory = self.parts_dir(&upload_id);
        match tokio::fs::remove_dir_all(&directory).await {
            Ok(()) => {
                sync_parent_directory(&directory).await?;
                Ok(aos_hub_model::storage::MultipartAbortOutcome::Aborted)
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                Ok(aos_hub_model::storage::MultipartAbortOutcome::Absent)
            }
            Err(error) => Err(error).context("aborting local multipart upload"),
        }
    }

    async fn settle_multipart(&self, _path: &str, upload_id: &str) -> Result<()> {
        let upload_id = validate_upload_id(upload_id)?;
        let marker = self.multipart_terminal_marker(&upload_id);
        match tokio::fs::remove_file(&marker).await {
            Ok(()) => {
                sync_parent_directory(&marker).await?;
                Ok(())
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error).context("removing settled multipart terminal marker"),
        }
    }
}

impl LocalFsWrite {
    async fn strong_version(&self, path: &str) -> Result<Option<String>> {
        if let Some(digest) = crate::fetch::LocalFsFetch::immutable_digest(path) {
            return Ok(Some(format!("\"snapshot-sha256-{digest}\"")));
        }
        crate::fetch::LocalFsFetch::new(&self.root)
            .strong_version(path)
            .await
    }

    pub(super) fn new(root: PathBuf) -> Self {
        Self {
            root,
            #[cfg(test)]
            durability_failure: None,
        }
    }

    #[cfg(test)]
    pub(super) fn with_durability_failure(mut self, checkpoint: &'static str) -> Self {
        self.durability_failure = Some(checkpoint);
        self
    }

    fn durability_checkpoint(&self, checkpoint: &'static str) -> Result<()> {
        #[cfg(test)]
        if self.durability_failure == Some(checkpoint) {
            bail!("injected durability failure at {checkpoint}");
        }
        let _ = checkpoint;
        Ok(())
    }

    /// Resolve `target`'s parent under the real storage root, returning the
    /// write target rebased onto the canonical parent.
    ///
    /// Creates the parent directory, then symlink-canonicalizes both the root
    /// and the parent and requires the parent to stay under the root, so a
    /// symlinked path component cannot redirect the subsequent write outside the
    /// registry's storage root. (`target` itself need not exist yet.)
    ///
    /// # Errors
    ///
    /// Returns an error if the parent cannot be created or canonicalized, if it
    /// escapes the root via a symlink, or if `target` has no file-name segment.
    async fn contained_target(&self, target: &Path) -> Result<PathBuf> {
        let parent = target.parent().unwrap_or(self.root.as_path());
        tokio::fs::create_dir_all(parent)
            .await
            .with_context(|| format!("creating {}", parent.display()))?;
        sync_directory(parent).await?;
        sync_parent_directory(parent).await?;
        let root = tokio::fs::canonicalize(&self.root)
            .await
            .with_context(|| format!("canonicalizing storage root {}", self.root.display()))?;
        let canonical_parent = tokio::fs::canonicalize(parent)
            .await
            .with_context(|| format!("canonicalizing {}", parent.display()))?;
        if !canonical_parent.starts_with(&root) {
            bail!("surface path escapes the storage root via symlink");
        }
        let file_name = target
            .file_name()
            .ok_or_else(|| anyhow::anyhow!("surface path has no file-name segment"))?;
        Ok(canonical_parent.join(file_name))
    }

    /// The staging directory holding an in-progress multipart upload's parts.
    ///
    /// `upload_id` is a validated UUID (see [`validate_upload_id`]), so it cannot
    /// contain path separators; the parts live under a reserved `.uploads/`
    /// prefix inside the storage root, away from the served surface.
    pub(super) fn parts_dir(&self, upload_id: &str) -> PathBuf {
        self.root.join(".uploads").join(upload_id)
    }

    /// Returns the durable ambiguity marker for a multipart completion.
    ///
    /// The marker lives outside the parts directory because completion removes
    /// that directory. It is retained only until the durable write ticket
    /// settles; the settlement callback then removes it.
    pub(super) fn multipart_terminal_marker(&self, upload_id: &str) -> PathBuf {
        self.root
            .join(".uploads")
            .join(format!("{upload_id}.terminal"))
    }
}

/// Validate a multipart upload id is a well-formed UUID, returning its canonical
/// string form.
///
/// Multipart ids reach the filesystem as a path segment, so this rejects any
/// value that is not a UUID — closing off `..`/separator injection through the
/// `upload_id` carried in the wire protocol.
///
/// # Errors
///
/// Returns an error when `upload_id` is not a valid UUID.
pub(super) fn validate_upload_id(upload_id: &str) -> Result<String> {
    Ok(uuid::Uuid::parse_str(upload_id)
        .context("invalid multipart upload id")?
        .to_string())
}

/// Write `bytes` to `target` atomically (temp file + rename), creating parents.
///
/// Mirrors the hub's original `gitwrite::write_atomic` so a concurrent reader
/// never observes a half-written object or ref.
async fn write_atomic(target: &Path, bytes: &[u8]) -> Result<()> {
    let target = target.to_path_buf();
    let payload = bytes.to_vec();
    tokio::task::spawn_blocking(move || -> Result<()> {
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("creating {}", parent.display()))?;
            aos_fs::sync_directory(parent)
                .with_context(|| format!("syncing directory {}", parent.display()))?;
            if let Some(grandparent) = parent.parent()
                && !grandparent.as_os_str().is_empty()
            {
                aos_fs::sync_directory(grandparent)
                    .with_context(|| format!("syncing directory {}", grandparent.display()))?;
            }
        }
        aos_fs::write_atomic(
            &target,
            &payload,
            aos_fs::AtomicWriteOptions::new().mode(0o644),
        )
        .with_context(|| format!("atomically writing {}", target.display()))
    })
    .await
    .context("joining atomic write task")?
}

/// Persists directory-entry changes in `path`.
async fn sync_directory(path: &Path) -> Result<()> {
    let dir = path.to_path_buf();
    tokio::task::spawn_blocking(move || {
        aos_fs::sync_directory(&dir).with_context(|| format!("syncing directory {}", dir.display()))
    })
    .await
    .context("joining directory sync task")?
}

/// Persists the directory entry that names `path`.
async fn sync_parent_directory(path: &Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        sync_directory(parent).await?;
    }
    Ok(())
}
