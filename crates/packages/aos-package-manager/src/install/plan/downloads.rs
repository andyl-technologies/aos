//! Secondary-artifact collection, NAR verification, and download-request planning.

use std::collections::{HashMap, HashSet};

use anyhow::{Context, Result};
use aos_registry_format::consumer::PackageMeta;

use crate::config::ApmConfig;
use crate::download::{DownloadRequest, resolve_mirror_chain, split_mirror_chain};
use crate::registry::{RegistrySet, store_path_hash};
use crate::resolve::ResolvedClosure;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SecondaryArtifactDownload {
    pub(crate) registry_name: String,
    pub(crate) store_path: String,
    pub(crate) nar_hash: String,
    pub(crate) trust_graph_root: bool,
    pub(crate) requires_empty_references: bool,
}

/// Collect authenticated secondary artifacts needed by the resolved closure.
pub(in crate::install) fn collect_secondary_artifacts(
    closures: &[ResolvedClosure],
) -> Result<Vec<SecondaryArtifactDownload>> {
    let mut artifacts = Vec::new();
    let mut seen = HashMap::<String, usize>::new();

    for closure in closures {
        for package in &closure.closure {
            for artifact in [&package.deployment, &package.module_documentation]
                .into_iter()
                .flatten()
            {
                artifact.validate()?;
                push_secondary_artifact(
                    &mut artifacts,
                    &mut seen,
                    &closure.registry_name,
                    &artifact.store_path,
                    &artifact.nar_hash,
                    true,
                    false,
                )?;
            }
        }
    }

    Ok(artifacts)
}

pub(crate) fn push_secondary_artifact(
    artifacts: &mut Vec<SecondaryArtifactDownload>,
    seen: &mut HashMap<String, usize>,
    registry_name: &str,
    store_path: &str,
    nar_hash: &str,
    trust_graph_root: bool,
    requires_empty_references: bool,
) -> Result<()> {
    if let Some(previous_index) = seen.get(store_path).copied() {
        let previous = &artifacts[previous_index];
        if previous.nar_hash != nar_hash {
            anyhow::bail!(
                "secondary artifact store path '{}' has conflicting signed NAR hashes",
                store_path
            );
        }
        if previous.trust_graph_root != trust_graph_root
            || previous.requires_empty_references != requires_empty_references
        {
            anyhow::bail!(
                "secondary artifact store path '{}' is declared with incompatible roles",
                store_path
            );
        }
        return Ok(());
    }
    seen.insert(store_path.to_string(), artifacts.len());
    artifacts.push(SecondaryArtifactDownload {
        registry_name: registry_name.to_string(),
        store_path: store_path.to_string(),
        nar_hash: nar_hash.to_string(),
        trust_graph_root,
        requires_empty_references,
    });
    Ok(())
}

pub(crate) fn verify_secondary_artifact_downloads(
    results: &[crate::download::DownloadResult],
    artifacts: &[SecondaryArtifactDownload],
) -> Result<()> {
    let expected = artifacts
        .iter()
        .map(|artifact| (artifact.store_path.as_str(), artifact))
        .collect::<HashMap<_, _>>();

    for result in results {
        let Some(artifact) = expected.get(result.store_path.as_str()) else {
            continue;
        };
        if artifact.requires_empty_references && !result.references.is_empty() {
            anyhow::bail!(
                "secondary artifact '{}' must have an empty reference set",
                result.store_path
            );
        }
        crate::verify::verify_nar_hash_with_compression(
            &result.local_path,
            &artifact.nar_hash,
            &result.compression,
        )
        .with_context(|| format!("verifying signed NAR for {}", result.store_path))?;
    }

    Ok(())
}

/// Build NAR download requests for missing secondary artifacts.
pub(crate) fn build_secondary_artifact_download_requests(
    registries: &RegistrySet,
    artifacts: &[SecondaryArtifactDownload],
    missing_store_paths: &[String],
    download_all: bool,
    config: &ApmConfig,
) -> Result<Vec<DownloadRequest>> {
    let missing = missing_store_paths
        .iter()
        .map(String::as_str)
        .collect::<HashSet<_>>();
    let mut requests = Vec::new();

    for artifact in artifacts {
        if !download_all && !missing.contains(artifact.store_path.as_str()) {
            continue;
        }
        let registry = registries
            .get_registry(&artifact.registry_name)
            .with_context(|| format!("registry '{}' not loaded", artifact.registry_name))?;
        let chain = resolve_mirror_chain(&config.scope.registries_path(), &registry.config);
        requests.push(DownloadRequest {
            store_path: artifact.store_path.clone(),
            mirror_url: chain.first().cloned().unwrap_or_default(),
            fallback_mirrors: chain.into_iter().skip(1).collect(),
        });
    }

    Ok(requests)
}

/// Deduplicate download requests by store path while preserving first-seen order.
pub(crate) fn dedupe_download_requests(requests: &mut Vec<DownloadRequest>) {
    let mut seen = HashSet::new();
    requests.retain(|request| seen.insert(request.store_path.clone()));
}

/// Build `DownloadRequest`s for the missing packages.
///
/// The mirror URL is determined from the registry config that provided
/// each package.
pub(in crate::install) fn build_download_requests(
    closures: &[ResolvedClosure],
    to_download: &[&PackageMeta],
    config: &ApmConfig,
) -> Result<Vec<DownloadRequest>> {
    let registries_base = config.scope.registries_path();
    let mirror_map: HashMap<String, Vec<String>> = closures
        .iter()
        .map(|c| {
            let reg_config = config
                .registries
                .iter()
                .find(|(cfg, _)| cfg.name == c.registry_name)
                .map(|(cfg, _)| cfg);
            let chain = if let Some(cfg) = reg_config {
                resolve_mirror_chain(&registries_base, cfg)
            } else {
                vec![format!("https://registry.aos.dev/{}", c.registry_name)]
            };
            (c.registry_name.clone(), chain)
        })
        .collect();

    let mut hash_to_registry: HashMap<String, String> = HashMap::new();
    for closure in closures {
        for meta in &closure.closure {
            let hash = store_path_hash(&meta.store_path).to_string();
            hash_to_registry
                .entry(hash)
                .or_insert_with(|| closure.registry_name.clone());
        }
    }

    let mut requests = Vec::with_capacity(to_download.len());
    for meta in to_download {
        let hash = store_path_hash(&meta.store_path).to_string();
        let registry_name = hash_to_registry
            .get(&hash)
            .context("internal error: missing registry for package")?;
        let chain = mirror_map
            .get(registry_name)
            .context("internal error: missing mirror for registry")?;
        let (mirror_url, fallback_mirrors) = split_mirror_chain(chain);

        requests.push(DownloadRequest {
            store_path: meta.store_path.clone(),
            mirror_url,
            fallback_mirrors,
        });
    }

    Ok(requests)
}
