//! Native [`SurfaceFetch`](aos_hub_service::fetch::SurfaceFetch) and
//! [`SurfaceProvider`](aos_hub_service::fetch::SurfaceProvider) adapters.

use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use async_trait::async_trait;

use aos_hub_db::db::{Database, SurfacePlacementRecord};
use aos_hub_model::binding::BindingKind;
use aos_hub_model::secret_version::SecretVersionResolver;
use aos_hub_service::fetch as core_fetch;
use aos_hub_service::s3surface::S3Surface;
use aos_hub_service::storage_credential::{
    DatabaseStorageCredentialResolver, StorageCredentialResolver,
};

use super::write::{frozen_access_binding, frozen_delete_credential};
use super::{S3Fetch, native_placement_read_error};

/// The hub's filesystem fetcher, exposed as the core [`SurfaceFetch`] port.
#[async_trait]
impl core_fetch::SurfaceFetch for crate::fetch::LocalFsFetch {
    async fn fetch(&self, path: &str) -> Result<Option<Vec<u8>>> {
        crate::fetch::SurfaceFetch::fetch(self, path)
            .await
            .map_err(native_placement_read_error)
    }

    /// Streams the file from disk (`tokio` `ReaderStream`, Range-aware) instead
    /// of buffering — the native side of the shared `cache_serve` path, so a
    /// large NAR never lands in memory.
    async fn fetch_stream(
        &self,
        path: &str,
        range: Option<(u64, u64)>,
    ) -> Result<Option<core_fetch::StreamedRead>> {
        self.stream_read(path, range)
            .await
            .map_err(native_placement_read_error)
    }

    /// Forwards to the hub fetcher's efficient `metadata`-based size (avoids a
    /// full read, and probes a never-written binding cleanly as `None`).
    async fn size(&self, path: &str) -> Result<Option<u64>> {
        crate::fetch::SurfaceFetch::size(self, path)
            .await
            .map_err(native_placement_read_error)
    }

    async fn inventory_strong_etag(&self, path: &str) -> Result<Option<String>> {
        self.strong_version(path)
            .await
            .map_err(native_placement_read_error)
    }

    async fn list_page(
        &self,
        prefix: &str,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<core_fetch::SurfaceListPage> {
        anyhow::ensure!(
            limit > 0 && limit <= core_fetch::MAX_SURFACE_LIST_PAGE_OBJECTS,
            "invalid filesystem listing page limit"
        );
        anyhow::ensure!(
            cursor.is_none_or(|value| value.len() <= core_fetch::MAX_SURFACE_LIST_CURSOR_BYTES),
            "filesystem listing cursor is too large"
        );
        core_fetch::validate_surface_list_prefix(prefix)?;
        let root = self.root().to_path_buf();
        // Root the walk at the prefix's directory so sibling namespaces (the
        // binary cache beside the OCI blobs) are never read. The prefix may
        // end mid-component, so entries under that directory are still
        // matched against the full prefix below.
        let (prefix_directory, _) = prefix.rsplit_once('/').unwrap_or(("", prefix));
        let walk_root = if prefix_directory.is_empty() {
            root.clone()
        } else {
            root.join(prefix_directory)
        };
        crate::fetch::ensure_within_root(&root, &walk_root)
            .await
            .map_err(native_placement_read_error)?;
        let mut pending = vec![walk_root];
        let mut paths = std::collections::BTreeSet::new();
        let mut has_more = false;
        let mut budget = core_fetch::SurfaceListingBudget::default();
        while let Some(directory) = pending.pop() {
            let mut entries = match tokio::fs::read_dir(&directory).await {
                Ok(entries) => entries,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => {
                    return Err(native_placement_read_error(
                        crate::fetch::local_fs_io_error(
                            &format!("listing {}", directory.display()),
                            error,
                        ),
                    ));
                }
            };
            while let Some(entry) = entries.next_entry().await.map_err(|error| {
                native_placement_read_error(crate::fetch::local_fs_io_error(
                    &format!("listing {}", directory.display()),
                    error,
                ))
            })? {
                let entry_path = entry.path();
                let relative = entry_path
                    .strip_prefix(&root)
                    .context("listed path escaped its cache surface root")?
                    .components()
                    .map(|component| {
                        component
                            .as_os_str()
                            .to_str()
                            .context("cache surface contains a non-UTF-8 object key")
                    })
                    .collect::<Result<Vec<_>>>()?
                    .join("/");
                // Count every directory entry, not only regular files. A tree
                // containing unbounded empty directories or symlinks must fail
                // closed just like one containing too many object keys.
                budget.record(&relative)?;
                let file_type = entry.file_type().await.map_err(|error| {
                    native_placement_read_error(crate::fetch::local_fs_io_error(
                        &format!("inspecting {}", entry_path.display()),
                        error,
                    ))
                })?;
                if file_type.is_symlink() || !relative.starts_with(prefix) {
                    continue;
                }
                if file_type.is_dir() {
                    pending.push(entry.path());
                    continue;
                }
                if !file_type.is_file() {
                    continue;
                }
                if cursor.is_some_and(|after| relative.as_str() <= after) {
                    continue;
                }
                paths.insert(relative);
                if paths.len() > limit {
                    paths.pop_last();
                    has_more = true;
                }
            }
        }
        let paths = paths.into_iter().collect::<Vec<_>>();
        let next_cursor = has_more.then(|| paths.last().cloned()).flatten();
        Ok(core_fetch::SurfaceListPage {
            paths,
            evidence: Default::default(),
            next_cursor,
        })
    }

    fn describe(&self) -> String {
        crate::fetch::SurfaceFetch::describe(self)
    }
}

/// The hub's HTTP(S) fetcher, exposed as the core [`SurfaceFetch`] port.
#[async_trait]
impl core_fetch::SurfaceFetch for crate::fetch::HttpFetch {
    async fn fetch(&self, path: &str) -> Result<Option<Vec<u8>>> {
        crate::fetch::SurfaceFetch::fetch(self, path).await
    }

    async fn size(&self, path: &str) -> Result<Option<u64>> {
        crate::fetch::SurfaceFetch::size(self, path).await
    }

    async fn fetch_stream(
        &self,
        path: &str,
        range: Option<(u64, u64)>,
    ) -> Result<Option<core_fetch::StreamedRead>> {
        self.stream_read(path, range).await
    }

    async fn inventory_strong_etag(&self, path: &str) -> Result<Option<String>> {
        self.strong_version(path).await
    }

    fn describe(&self) -> String {
        crate::fetch::SurfaceFetch::describe(self)
    }
}

/// Adapts a boxed hub [`SurfaceFetch`](crate::fetch::SurfaceFetch) to the core
/// [`SurfaceFetch`](core_fetch::SurfaceFetch) port by delegation.
///
/// [`fetch_mirror_upstream`](crate::fetch::fetch_mirror_upstream) returns a
/// `Box<dyn crate::fetch::SurfaceFetch>` (the hub trait object) for a configured
/// mirror upstream. The relocated core indexer
/// ([`aos_hub_service::indexer`]) and the core service need a
/// `Box<dyn core_fetch::SurfaceFetch>`, and a trait object cannot be re-coerced
/// to a *different* trait, so this concrete wrapper holds the hub box and
/// forwards both methods. Callers that already hold a hub fetcher box bridge it
/// to the core port with [`into_core_fetch`].
pub struct CoreFetchAdapter(Box<dyn crate::fetch::SurfaceFetch>);

/// Bridge a hub [`SurfaceFetch`](crate::fetch::SurfaceFetch) box to a boxed core
/// [`SurfaceFetch`](core_fetch::SurfaceFetch) for the relocated core indexer.
///
/// The hub's surface resolvers return the hub trait object; the relocated
/// [`index_and_record`](aos_hub_service::indexer::index_and_record) reads the
/// core port. This wraps the former in [`CoreFetchAdapter`] so a hub-side caller
/// can drive the shared indexer over any hub-resolved surface fetcher.
#[must_use]
pub fn into_core_fetch(
    fetch: Box<dyn crate::fetch::SurfaceFetch>,
) -> Box<dyn core_fetch::SurfaceFetch> {
    Box::new(CoreFetchAdapter(fetch))
}

#[async_trait]
impl core_fetch::SurfaceFetch for CoreFetchAdapter {
    async fn fetch(&self, path: &str) -> Result<Option<Vec<u8>>> {
        self.0.fetch(path).await
    }

    async fn size(&self, path: &str) -> Result<Option<u64>> {
        self.0.size(path).await
    }

    async fn fetch_stream(
        &self,
        path: &str,
        range: Option<(u64, u64)>,
    ) -> Result<Option<core_fetch::StreamedRead>> {
        self.0.fetch_stream(path, range).await
    }

    async fn inventory_strong_etag(&self, path: &str) -> Result<Option<String>> {
        self.0.inventory_strong_etag(path).await
    }

    fn describe(&self) -> String {
        self.0.describe()
    }
}

/// The native [`SurfaceProvider`](core_fetch::SurfaceProvider) over Hub bindings.
///
/// Explicit placements resolve their own binding plus prefix.
pub struct HubSurfaceProvider {
    /// The hub database, used to resolve a registry's storage-binding root.
    db: Arc<Database>,
    /// The secret sealer, required to unseal an `s3`/`r2` binding's credentials.
    /// `None` on paths that never serve an object-store binding.
    credentials: Option<Arc<dyn StorageCredentialResolver>>,
    /// Shared HTTP client for proxying reads to an external `s3`/`r2` origin.
    http: reqwest::Client,
    image_snapshots: Option<Arc<crate::image_snapshot::ImageSnapshotStore>>,
    image_snapshot_indexing: bool,
}

/// A local mirror placement with a verified upstream fallback.
///
/// Delivery remains placement-planned in the shared core. The native adapter
/// adds pull-through semantics only after that planner selects the mirror's
/// local placement: local bytes win, and an upstream miss is verified and
/// persisted by the mirror implementation before it is returned.
struct PullThroughFetch {
    local: crate::fetch::LocalFsFetch,
    upstream: crate::fetch::HttpFetch,
    root: PathBuf,
    trust_keys: Vec<String>,
    verify: bool,
}

#[async_trait]
impl core_fetch::SurfaceFetch for PullThroughFetch {
    async fn fetch(&self, path: &str) -> Result<Option<Vec<u8>>> {
        if let Some(result) = crate::mirror::fetch_through(
            &self.local,
            &self.root,
            path,
            &self.trust_keys,
            self.verify,
        )
        .await
        .map_err(native_placement_read_error)?
        {
            return Ok(Some(result.bytes));
        }
        crate::mirror::fetch_through(
            &self.upstream,
            &self.root,
            path,
            &self.trust_keys,
            self.verify,
        )
        .await
        .map(|result| result.map(|result| result.bytes))
        .map_err(native_placement_read_error)
    }

    fn describe(&self) -> String {
        format!("pull-through mirror at {}", self.root.display())
    }
}

impl HubSurfaceProvider {
    /// Build a provider over the hub database and its hardened outbound client.
    ///
    /// The caller injects the single no-proxy, no-automatic-redirect,
    /// connect-time-validating client from [`crate::fetch::hardened_client`].
    /// This constructor deliberately has no reqwest-default fallback.
    #[must_use]
    pub fn new(
        db: Arc<Database>,
        http: reqwest::Client,
        image_snapshots: Option<Arc<crate::image_snapshot::ImageSnapshotStore>>,
    ) -> HubSurfaceProvider {
        HubSurfaceProvider {
            db,
            credentials: None,
            http,
            image_snapshots,
            image_snapshot_indexing: false,
        }
    }

    /// Attaches the Hub-private signed-image snapshot store.
    #[must_use]
    pub fn with_image_snapshots(
        mut self,
        snapshots: Arc<crate::image_snapshot::ImageSnapshotStore>,
    ) -> Self {
        self.image_snapshots = Some(snapshots);
        self
    }

    /// Configures local image reads for pre-commit index verification.
    #[must_use]
    pub fn for_image_indexing(mut self) -> Self {
        self.image_snapshot_indexing = true;
        self
    }

    /// Attach the provider-backed resolver used by private bindings.
    #[must_use]
    pub fn with_credentials(
        mut self,
        secrets: Arc<dyn SecretVersionResolver>,
    ) -> HubSurfaceProvider {
        self.credentials = Some(Arc::new(DatabaseStorageCredentialResolver::new(
            Arc::clone(&self.db),
            secrets,
        )));
        self
    }
}

#[async_trait]
impl core_fetch::SurfaceProvider for HubSurfaceProvider {
    async fn placement_fetcher(
        &self,
        placement: &SurfacePlacementRecord,
    ) -> Result<Box<dyn core_fetch::SurfaceFetch>> {
        let binding = self
            .db
            .binding(placement.binding_id)
            .await?
            .ok_or_else(|| {
                aos_hub_service::placement_read::terminal_read_error(format!(
                    "placement '{}' references a missing binding",
                    placement.name
                ))
            })?;
        match BindingKind::parse(&binding.kind) {
            Some(BindingKind::S3 | BindingKind::R2) => {
                let resolved =
                    if binding.access_mode.as_deref() == Some("private") {
                        let resolver = self.credentials.as_ref().ok_or_else(|| {
                            aos_hub_service::placement_read::terminal_read_error(format!(
                                "placement '{}' requires a configured credential resolver",
                                placement.name
                            ))
                        })?;
                        Some(resolver.resolve_current(binding.id, "read").await.map_err(
                            |error| {
                                aos_hub_service::placement_read::terminal_read_error(format!(
                                    "placement '{}' read credential: {error:#}",
                                    placement.name
                                ))
                            },
                        )?)
                    } else {
                        None
                    };
                let surface = S3Surface::from_binding(
                    &binding,
                    &placement.prefix,
                    resolved
                        .as_ref()
                        .map(|credential| credential.secret())
                        .transpose()?,
                )
                .map_err(|error| {
                    aos_hub_service::placement_read::terminal_read_error(format!(
                        "placement '{}' has invalid object-store configuration: {error:#}",
                        placement.name,
                    ))
                })?
                .ok_or_else(|| {
                    aos_hub_service::placement_read::terminal_read_error(format!(
                        "placement '{}' could not resolve its object-store binding",
                        placement.name
                    ))
                })?;
                Ok(Box::new(S3Fetch::new(surface, self.http.clone())))
            }
            Some(BindingKind::LocalFs) => {
                let root = binding
                    .local_root_path
                    .as_deref()
                    .context("local placement binding has no localRootPath")?;
                let root = PathBuf::from(root).join(&placement.prefix);
                let fetch = crate::fetch::LocalFsFetch::new(&root);
                let fetch = match &self.image_snapshots {
                    Some(store) => fetch
                        .with_image_snapshots(Arc::clone(store))
                        .with_image_snapshot_db(Arc::clone(&self.db)),
                    None => fetch,
                };
                let fetch = if self.image_snapshot_indexing {
                    fetch.with_image_snapshot_indexing()
                } else {
                    fetch
                };
                let mirror = match placement.registry_id {
                    Some(registry_id) => self.db.mirror_source(registry_id).await?,
                    None => None,
                };
                if let Some(mirror) = mirror.filter(|mirror| mirror.mode == "pullthrough") {
                    let registry = self
                        .db
                        .registry_by_id(
                            placement
                                .registry_id
                                .context("pull-through placement has no registry identity")?,
                        )
                        .await?
                        .context("pull-through placement references a missing registry")?;
                    return Ok(Box::new(PullThroughFetch {
                        local: fetch,
                        upstream: crate::fetch::HttpFetch::new(mirror.upstream_url).await,
                        root,
                        trust_keys: registry.trust_keys,
                        verify: mirror.verify,
                    }));
                }
                Ok(Box::new(fetch))
            }
            Some(BindingKind::DeploymentR2) => Err(
                aos_hub_service::placement_read::terminal_read_error(format!(
                    "placement '{}' uses Worker-only deployment R2 storage",
                    placement.name
                )),
            ),
            None => Err(aos_hub_service::placement_read::terminal_read_error(
                format!(
                    "placement '{}' uses unknown binding kind '{}'",
                    placement.name, binding.kind
                ),
            )),
        }
    }

    async fn frozen_placement_fetcher(
        &self,
        access: &aos_hub_model::storage::FrozenSurfaceAccess,
    ) -> Result<Box<dyn core_fetch::SurfaceFetch>> {
        let binding = frozen_access_binding(&self.db, access).await?;
        match BindingKind::parse(&binding.kind) {
            Some(BindingKind::LocalFs) => {
                anyhow::ensure!(
                    access.delete_credential_purpose.is_none()
                        && access.delete_credential_generation.is_none(),
                    "local frozen placement access must not carry credentials"
                );
                let root = binding
                    .local_root_path
                    .as_deref()
                    .context("local frozen placement has no localRootPath")?;
                // A deletion absence probe must inspect the placement itself,
                // not the separately retained ImageSnapshotStore hardlink.
                Ok(Box::new(crate::fetch::LocalFsFetch::new(
                    PathBuf::from(root).join(&access.placement_prefix),
                )))
            }
            Some(BindingKind::S3 | BindingKind::R2) => {
                let credential = frozen_delete_credential(
                    self.credentials.as_deref(),
                    access,
                    "object-store frozen read",
                )
                .await?;
                let surface = S3Surface::from_binding(
                    &binding,
                    &access.placement_prefix,
                    credential
                        .as_ref()
                        .map(|credential| credential.secret())
                        .transpose()?,
                )?
                .context("frozen placement object-store binding cannot be resolved")?;
                Ok(Box::new(S3Fetch::new(surface, self.http.clone())))
            }
            Some(BindingKind::DeploymentR2) => {
                bail!("deployment R2 cannot be addressed by the native runtime")
            }
            None => bail!("frozen placement uses an unsupported binding kind"),
        }
    }
}
