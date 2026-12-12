//! Captures exact candidate bytes and their real publication predecessors.

use std::collections::BTreeMap;

use aos_nix_cache::backend::{self, AuthOptions, CacheBackend};
use aos_registry_format::{keymap, refs};

use super::*;
use crate::registry::static_upload::{StaticOriginClass, collect_static_origin_files};
use aos_registry_client::registry::transport::RegistryTransport;

const MAX_POINTER_BYTES: u64 = 256 * 1024 * 1024;

enum DestinationReader {
    Static(Box<dyn CacheBackend>),
    Hub(RegistryTransport),
}

impl DestinationReader {
    async fn read(&self, path: &str) -> Result<Option<Vec<u8>>> {
        match self {
            Self::Static(backend) => Ok(backend
                .get_static_object(path, MAX_POINTER_BYTES as usize)
                .await?
                .map(|(bytes, _)| bytes)),
            Self::Hub(reader) => reader.read_optional(path, MAX_POINTER_BYTES).await,
        }
    }
}

/// Inputs required to capture an immutable stage candidate revision.
pub struct StageCaptureRequest<'a> {
    /// Stage candidate identifier within the local stage store.
    pub id: &'a str,
    /// Canonical registry name owning the candidate release.
    pub registry: &'a str,
    /// Semver release identifier for the candidate tag.
    pub release_id: &'a str,
    /// Authoring branch checked out in `workspace`.
    pub source_branch: &'a str,
    /// Clean git worktree containing the prepared candidate commit and signed tag.
    pub workspace: &'a Path,
    /// Expected prior revision for compare-and-swap updates, or `None` for revision 1.
    pub expected_revision: Option<u64>,
    /// Optional generated static Nix cache directory to capture alongside the origin.
    pub cache_dir: Option<&'a Path>,
    /// Required publication destination URLs whose current pointers are snapshotted.
    pub destinations: &'a [String],
    /// Authentication options for reading destination snapshots.
    pub auth: &'a AuthOptions,
    /// Optional container image publication graph attached to the release.
    pub container_graph: Option<&'a StageContainerGraph>,
    /// Additional content-addressed objects belonging to the container graph.
    pub graph_objects: &'a [StageObject],
}

struct PreparedCapture {
    _lock: aos_fs::FileLock,
    current: Option<StageRecord>,
    revision: u64,
    targets: Vec<String>,
    commit: String,
}

struct DestinationBaseline {
    head: Vec<u8>,
    advertisement: Vec<u8>,
}

struct CollectedInventory {
    inventory: Vec<StageObject>,
    pointers: BTreeMap<String, Vec<u8>>,
    store_roots: Vec<String>,
}

struct PrepareCaptureInput {
    id: String,
    release_id: String,
    source_branch: String,
    workspace: PathBuf,
    expected_revision: Option<u64>,
    destinations: Vec<String>,
    has_container_graph: bool,
}

struct CollectInventoryInput {
    workspace: PathBuf,
    cache_dir: Option<PathBuf>,
    release_id: String,
    commit: String,
    head: Vec<u8>,
    advertisement: Vec<u8>,
    graph_objects: Vec<StageObject>,
}

struct PersistCandidateInput {
    id: String,
    registry: String,
    release_id: String,
    source_branch: String,
    revision: u64,
    commit: String,
    targets: Vec<String>,
    previous_revision: Option<u64>,
    inventory: Vec<StageObject>,
    store_roots: Vec<String>,
    container: Option<StageContainerGraph>,
    publication: Vec<StagePointer>,
}

impl LocalStageStore {
    /// Captures a new immutable revision against its required destination snapshots.
    ///
    /// Only the candidate's version tag is added to the existing advertisement.
    /// The public default branch and channel partition files remain unchanged.
    ///
    /// # Errors
    ///
    /// Returns an error for stale revisions, dirty preparation, missing bootstrap
    /// metadata, divergent destinations, incomplete container bytes, or unsafe paths.
    pub async fn capture(&self, request: &StageCaptureRequest<'_>) -> Result<StageRecord> {
        aos_registry_client::dry_run::refuse_mutation("capture a candidate revision")?;
        validate_stage_id(request.id)?;
        semver::Version::parse(request.release_id)?;

        let prepared = self.prepare_capture_async(request).await?;

        let (readers, canonical_registry) =
            open_destination_readers(&prepared.targets, request.registry, request.auth).await?;
        let baseline = fetch_destination_baseline(&readers, request.source_branch).await?;

        let collected = self
            .collect_inventory_async(request, &prepared.commit, &baseline)
            .await?;

        let publication =
            resolve_publication_pointers(&readers, collected.pointers, &baseline).await?;

        let persist_input = PersistCandidateInput {
            id: request.id.to_owned(),
            registry: canonical_registry.unwrap_or_else(|| request.registry.to_owned()),
            release_id: request.release_id.to_owned(),
            source_branch: request.source_branch.to_owned(),
            revision: prepared.revision,
            commit: prepared.commit.clone(),
            targets: prepared.targets.clone(),
            previous_revision: prepared.current.as_ref().map(|prev| prev.revision.revision),
            inventory: collected.inventory,
            store_roots: collected.store_roots,
            container: request.container_graph.cloned(),
            publication,
        };
        let record = self.persist_candidate_async(persist_input).await?;

        drop(prepared);
        Ok(record)
    }

    async fn prepare_capture_async(
        &self,
        request: &StageCaptureRequest<'_>,
    ) -> Result<PreparedCapture> {
        let store = self.clone();
        let input = PrepareCaptureInput {
            id: request.id.to_owned(),
            release_id: request.release_id.to_owned(),
            source_branch: request.source_branch.to_owned(),
            workspace: request.workspace.to_path_buf(),
            expected_revision: request.expected_revision,
            destinations: request.destinations.to_vec(),
            has_container_graph: request.container_graph.is_some(),
        };
        tokio::task::spawn_blocking(move || store.prepare_capture_sync(&input))
            .await
            .context("stage capture preparation task panicked")?
    }

    fn prepare_capture_sync(&self, input: &PrepareCaptureInput) -> Result<PreparedCapture> {
        self.require_authoring_branch(&input.source_branch)?;
        let targets = normalized_targets(&input.destinations)?;
        let lock = self.lock()?;
        let current = self.optional_record(&input.id)?;
        match (&current, input.expected_revision) {
            (None, None) => {}
            (Some(record), Some(expected))
                if record.revision.revision == expected
                    && matches!(record.state, StageState::Draft | StageState::Ready) => {}
            _ => bail!("candidate revision or lifecycle changed; refusing stale preparation"),
        }
        let revision = current.as_ref().map_or(Ok(1), |record| {
            record
                .revision
                .revision
                .checked_add(1)
                .context("stage revision overflow")
        })?;
        let commit = verify_candidate_workspace(
            &input.workspace,
            &input.source_branch,
            &input.release_id,
            input.has_container_graph,
        )?;
        Ok(PreparedCapture {
            _lock: lock,
            current,
            revision,
            targets,
            commit,
        })
    }

    async fn collect_inventory_async(
        &self,
        request: &StageCaptureRequest<'_>,
        commit: &str,
        baseline: &DestinationBaseline,
    ) -> Result<CollectedInventory> {
        let store = self.clone();
        let input = CollectInventoryInput {
            workspace: request.workspace.to_path_buf(),
            cache_dir: request.cache_dir.map(Path::to_path_buf),
            release_id: request.release_id.to_owned(),
            commit: commit.to_owned(),
            head: baseline.head.clone(),
            advertisement: baseline.advertisement.clone(),
            graph_objects: request.graph_objects.to_vec(),
        };
        tokio::task::spawn_blocking(move || store.collect_inventory_sync(&input))
            .await
            .context("stage capture inventory task panicked")?
    }

    fn collect_inventory_sync(&self, input: &CollectInventoryInput) -> Result<CollectedInventory> {
        let git_dir = crate::registry::objectstore::repo_git_dir(&input.workspace)?;
        let prepared_refs = crate::fs_io::read_bounded_bytes(
            &git_dir.join("info/refs"),
            MAX_POINTER_BYTES as usize,
        )?;
        let merged_refs = merge_release_advertisement(
            &input.advertisement,
            &prepared_refs,
            &input.release_id,
            &input.commit,
        )?;

        let mut inventory = BTreeMap::new();
        let mut pointers = BTreeMap::new();
        for file in collect_static_origin_files(&input.workspace)? {
            let path = file.relative_path;
            if path.starts_with("channels/") {
                continue;
            }
            if !keymap::is_mutable_path(&path) {
                let kind = match file.class {
                    StaticOriginClass::ImageDisk => "image-disk",
                    StaticOriginClass::Receipt => "receipt",
                    _ => "catalog",
                };
                let object =
                    self.capture_object(&path, &file.source, kind, keymap::content_type(&path))?;
                inventory.insert(path, object);
            } else {
                let bytes = match path.as_str() {
                    "HEAD" => input.head.clone(),
                    "info/refs" => merged_refs.clone(),
                    _ => {
                        crate::fs_io::read_bounded_bytes(&file.source, MAX_POINTER_BYTES as usize)?
                    }
                };
                pointers.insert(path, bytes);
            }
        }
        // A collector may omit an optional local HEAD/listing; the destination
        // snapshot is nevertheless part of every frozen publication contract.
        pointers.insert("HEAD".into(), input.head.clone());
        pointers.insert("info/refs".into(), merged_refs);

        if let Some(cache) = input
            .cache_dir
            .as_deref()
            .filter(|directory| directory.exists())
        {
            for (path, source) in regular_files(cache)? {
                if keymap::is_mutable_path(&path) {
                    pointers.insert(
                        path,
                        crate::fs_io::read_bounded_bytes(&source, MAX_POINTER_BYTES as usize)?,
                    );
                } else {
                    let object =
                        self.capture_object(&path, &source, "cache", keymap::content_type(&path))?;
                    if !aos_registry_format::staging::is_immutable_stage_path(&path) {
                        bail!("candidate cache contains an unsupported object key: {path}");
                    }
                    inventory.insert(path, object);
                }
            }
        }

        for object in &input.graph_objects {
            if hash_file(&self.object_path(&object.sha256)?)?
                != (object.byte_size, object.sha256.clone())
            {
                bail!("container graph object bytes differ from the candidate descriptor");
            }
            if inventory
                .insert(object.path.clone(), object.clone())
                .is_some()
            {
                bail!("container graph repeats a staged object path");
            }
        }

        let store_roots = crate::registry::nixcache::collect_static_cache_roots(&input.workspace)?;
        Ok(CollectedInventory {
            inventory: inventory.into_values().collect(),
            pointers,
            store_roots,
        })
    }

    async fn persist_candidate_async(&self, input: PersistCandidateInput) -> Result<StageRecord> {
        let store = self.clone();
        tokio::task::spawn_blocking(move || {
            let id = input.id.clone();
            let revision = input.revision;
            let candidate = StageRevision {
                schema: STAGE_SCHEMA.into(),
                id: input.id,
                registry: input.registry,
                revision,
                release_id: input.release_id,
                source_branch: input.source_branch,
                commit: input.commit,
                inventory_digest: inventory_digest(&input.inventory)?,
                inventory: input.inventory,
                container: input.container,
                publication: input.publication,
                store_roots: input.store_roots,
            };
            candidate.validate()?;
            if let Some(graph) = &candidate.container {
                crate::registry::container_stage::verify_container_stage_objects(
                    graph,
                    &store.objects_path(),
                )?;
            }
            store.write_new(
                &store.targets_path(&id, revision),
                &serde_json::to_vec(&StageTargets {
                    destinations: input.targets,
                })?,
            )?;
            store.write_new(
                &store.revision_path(&id, revision),
                &serde_json::to_vec(&candidate)?,
            )?;
            if let Some(previous) = input.previous_revision {
                store.retire_revision_roots(&id, previous)?;
            }
            let record = StageRecord {
                revision: candidate,
                state: StageState::Draft,
                released_version: None,
            };
            store.write_record(&record)?;
            Ok(record)
        })
        .await
        .context("stage capture persistence task panicked")?
    }

    fn capture_object(
        &self,
        path: &str,
        source: &Path,
        kind: &str,
        media_type: &str,
    ) -> Result<StageObject> {
        if !source.symlink_metadata()?.is_file() {
            bail!("candidate object must be a regular file: {path}");
        }
        let (byte_size, sha256) = hash_file(source)?;
        let destination = self.object_path(&sha256)?;
        if !destination.exists() {
            let mut staged = aos_fs::StagedFile::new_in(
                &self.objects_path(),
                &destination,
                aos_fs::AtomicWriteOptions::new().mode(0o644),
            )?;
            std::io::copy(&mut File::open(source)?, staged.as_file_mut())?;
            staged.persist(
                aos_fs::OverwritePolicy::FailIfExists,
                aos_fs::Durability::Full,
            )?;
        }
        if hash_file(&destination)? != (byte_size, sha256.clone()) {
            bail!("candidate object changed during capture: {path}");
        }
        Ok(StageObject {
            path: path.into(),
            sha256,
            byte_size,
            kind: kind.into(),
            media_type: media_type.into(),
        })
    }
}

fn verify_candidate_workspace(
    workspace: &Path,
    source_branch: &str,
    release_id: &str,
    has_container_graph: bool,
) -> Result<String> {
    let repository = git2::Repository::open(workspace)?;
    let statuses = repository.statuses(Some(
        git2::StatusOptions::new()
            .include_untracked(true)
            .recurse_untracked_dirs(true),
    ))?;
    if !statuses.is_empty() {
        bail!("candidate workspace must be committed and clean before capture");
    }
    let source_head = repository.head()?;
    if source_head.name()? != format!("refs/heads/{source_branch}") {
        bail!("candidate workspace HEAD differs from its authoring branch");
    }
    let commit = source_head.peel_to_commit()?.id().to_string();
    let tag_ref = repository.find_reference(&format!("refs/tags/{release_id}"))?;
    let tag_oid = tag_ref
        .target()
        .context("candidate release tag must be a direct reference")?;
    let odb = repository.odb()?;
    let tag = odb.read(tag_oid)?;
    if tag.kind() != git2::ObjectType::Tag {
        bail!("candidate release must have an annotated signed tag");
    }
    let signed = aos_registry_format::tag::parse_signed_tag(tag.data())?;
    if signed.tag.name != release_id
        || signed.tag.object != commit
        || signed.tag.target_type != aos_registry_format::tagobject::TagTarget::Commit
    {
        bail!("signed candidate tag differs from its frozen release identity");
    }
    if workspace.join("containers/v1/index.json").exists() && !has_container_graph {
        bail!("container catalog requires its complete verified staged graph");
    }
    Ok(commit)
}

async fn open_destination_readers(
    targets: &[String],
    registry: &str,
    auth: &AuthOptions,
) -> Result<(Vec<DestinationReader>, Option<String>)> {
    let mut readers = Vec::new();
    let mut canonical_registry = None;
    for destination in targets {
        if let Some(target) = hub::target(destination, registry).await? {
            if canonical_registry
                .as_ref()
                .is_some_and(|name| name != &target.registry)
            {
                bail!("candidate destinations identify different Hub registry namespaces");
            }
            canonical_registry = Some(target.registry);
            readers.push(DestinationReader::Hub(
                authenticated_hub_reader(destination, &target.origin, auth).await?,
            ));
        } else {
            readers.push(DestinationReader::Static(
                backend::from_url(destination, auth).await?,
            ));
        }
    }
    Ok((readers, canonical_registry))
}

async fn fetch_destination_baseline(
    readers: &[DestinationReader],
    source_branch: &str,
) -> Result<DestinationBaseline> {
    let head = common_pointer(readers, "HEAD")
        .await?
        .context("stage destination has no public HEAD; bootstrap the registry before staging")?;
    let default = refs::parse_head(std::str::from_utf8(&head)?)
        .context("stage destination HEAD must identify its public default branch")?;
    aos_registry_format::consumer::validate_channel_name(&default)?;
    if default == source_branch {
        bail!("candidate authoring branch is the destination's public default branch");
    }
    let advertisement = common_pointer(readers, "info/refs").await?.context(
        "stage destination has no public ref advertisement; bootstrap it before staging",
    )?;
    Ok(DestinationBaseline {
        head,
        advertisement,
    })
}

async fn resolve_publication_pointers(
    readers: &[DestinationReader],
    pointers: BTreeMap<String, Vec<u8>>,
    baseline: &DestinationBaseline,
) -> Result<Vec<StagePointer>> {
    let mut publication = Vec::new();
    for (path, mut bytes) in pointers {
        let previous = common_pointer(readers, &path).await?;
        if (path == "HEAD" && previous.as_deref() != Some(baseline.head.as_slice()))
            || (path == "info/refs"
                && previous.as_deref() != Some(baseline.advertisement.as_slice()))
        {
            bail!("destination discovery pointers changed during candidate capture");
        }
        if matches!(
            path.as_str(),
            "objects/info/packs" | "objects/info/alternates"
        ) {
            let mut lines = BTreeSet::new();
            for content in [previous.as_deref().unwrap_or_default(), bytes.as_slice()] {
                lines.extend(std::str::from_utf8(content)?.lines().map(str::to_owned));
            }
            bytes = lines
                .into_iter()
                .map(|line| format!("{line}\n"))
                .collect::<String>()
                .into_bytes();
        }
        publication.push(StagePointer {
            path,
            bytes,
            expected_sha256: previous.map(|bytes| pointer_digest(&bytes)),
        });
    }
    Ok(publication)
}

async fn common_pointer(readers: &[DestinationReader], path: &str) -> Result<Option<Vec<u8>>> {
    let mut result = None;
    for (index, reader) in readers.iter().enumerate() {
        let bytes = reader.read(path).await?;
        if index != 0 && result != bytes {
            bail!("candidate destinations have different predecessors for {path}");
        }
        result = bytes;
    }
    Ok(result)
}

async fn authenticated_hub_reader(
    destination: &str,
    origin: &str,
    auth: &AuthOptions,
) -> Result<RegistryTransport> {
    aos_registry_client::hub_auth::authenticated_hub_client(origin, auth.token.as_deref()).await?;
    let (_, token) =
        aos_registry_client::hub_auth::resolve_access(Some(origin), auth.token.as_deref())?;
    let token = token.context("candidate destination requires authenticated Hub credentials")?;
    let mut headers = reqwest::header::HeaderMap::new();
    headers.insert(
        reqwest::header::AUTHORIZATION,
        format!("Bearer {token}").parse()?,
    );
    let http_config = aos_transfer::http_client::HttpClientConfig::default()
        .with_redirect_policy(aos_transfer::http_client::RedirectPolicy::None)
        .with_timeout(Some(std::time::Duration::from_secs(30)));
    let client = aos_transfer::http_client::client_builder(&http_config)
        .default_headers(headers)
        .build()?;
    let engine = std::sync::Arc::new(aos_transfer::TransferEngine::with_http_client(
        aos_transfer::TransferEngineConfig::default(),
        client,
    ));
    Ok(RegistryTransport::new(destination)?.with_engine(engine))
}

fn merge_release_advertisement(
    baseline: &[u8],
    prepared: &[u8],
    version: &str,
    commit: &str,
) -> Result<Vec<u8>> {
    let parse = |bytes: &[u8]| -> Result<BTreeMap<String, String>> {
        let text = std::str::from_utf8(bytes)?;
        refs::parse_info_refs(text)?;
        text.lines()
            .filter(|line| !line.is_empty())
            .map(|line| {
                let (oid, name) = line.split_once('\t').context("invalid ref advertisement")?;
                Ok((name.to_owned(), oid.to_owned()))
            })
            .collect()
    };
    let mut merged = parse(baseline)?;
    let prepared = parse(prepared)?;
    let tag = format!("refs/tags/{version}");
    let peeled = format!("{tag}^{{}}");
    if prepared.get(&peeled).map(String::as_str) != Some(commit) {
        bail!("candidate must advertise its annotated release tag and exact commit");
    }
    for name in [tag, peeled] {
        let oid = prepared
            .get(&name)
            .context("candidate release tag is missing")?;
        if merged.get(&name).is_some_and(|existing| existing != oid) {
            bail!("published release identity already exists with different bytes");
        }
        merged.insert(name, oid.clone());
    }
    Ok(merged
        .into_iter()
        .map(|(name, oid)| format!("{oid}\t{name}\n"))
        .collect::<String>()
        .into_bytes())
}

pub(super) fn pointer_digest(bytes: &[u8]) -> String {
    aos_core::Sha256Digest::of_bytes(bytes).to_string()
}

pub(super) fn regular_files(root: &Path) -> Result<Vec<(String, PathBuf)>> {
    fn visit(root: &Path, directory: &Path, files: &mut Vec<(String, PathBuf)>) -> Result<()> {
        for entry in fs::read_dir(directory)? {
            let entry = entry?;
            let path = entry.path();
            let kind = entry.file_type()?;
            if kind.is_dir() {
                visit(root, &path, files)?;
            } else if kind.is_file() {
                let relative = path
                    .strip_prefix(root)?
                    .to_str()
                    .context("non-UTF-8 candidate path")?
                    .to_owned();
                files.push((relative, path));
            } else {
                bail!("candidate inventory contains a symbolic link or special file");
            }
        }
        Ok(())
    }
    let mut files = Vec::new();
    visit(root, root, &mut files)?;
    files.sort();
    Ok(files)
}
