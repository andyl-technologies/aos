//! Destination baseline snapshotting, pointer predecessor agreement, and ref advertisement merging.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context as _, Result, bail};
use aos_nix_cache::backend::{self, AuthOptions, CacheBackend};
use aos_registry_client::registry::transport::RegistryTransport;
use aos_registry_format::refs;
use aos_registry_format::staging::StagePointer;

use super::super::hub;

pub(super) const MAX_POINTER_BYTES: u64 = 256 * 1024 * 1024;

pub(super) enum DestinationReader {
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

pub(super) struct DestinationBaseline {
    pub(super) head: Vec<u8>,
    pub(super) advertisement: Vec<u8>,
}

pub(super) async fn open_destination_readers(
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

pub(super) async fn fetch_destination_baseline(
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

pub(super) async fn resolve_publication_pointers(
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

pub(super) fn merge_release_advertisement(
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

pub(in crate::registry::staging) fn pointer_digest(bytes: &[u8]) -> String {
    aos_core::Sha256Digest::of_bytes(bytes).to_string()
}
