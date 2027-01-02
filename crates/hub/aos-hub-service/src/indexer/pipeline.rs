//! Full registry index pass pipeline (`index_registry_inner`).

use std::collections::BTreeMap;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use aos_hub_db::db::{
    Database, IndexSnapshot, RegistryRecord, ReleaseArtifactSnapshot, ReleaseImageSnapshot,
    ReleaseRow,
};
use aos_registry_format::object::{ObjectKind, Oid};
use aos_registry_format::refs::{ParsedHead, parse_head_target, parse_info_refs};
use aos_registry_format::sshsig;
use aos_registry_format::tag::{parse_signed_tag, verify_signed_tag};
use aos_registry_format::tagobject::TagTarget;
use futures_util::future::try_join_all;
use sha2::{Digest, Sha256};
use tracing::Instrument as _;

use crate::fetch::SurfaceFetch;

use super::channels::{
    append_signing_usage_key, complete_channel_names, default_catalog_release, index_incremental,
    lenient_tag, probe_pack_presence_in_publication, resolve_cache_layout, resolve_channels,
    sshsig_signer, validate_ref_cardinality,
};
use super::container::{
    incremental_preconditions, reconcile_legacy_oci_admin_projections, release_requires_signature,
    validate_container_release,
};
use super::images::{
    current_verified_publication, has_canonical_release_image_metadata,
    merge_verified_system_image_catalogs, verify_canonical_release_system_images,
    verify_system_image_objects,
};
use super::load::{
    LoadedTree, ObjectReader, load_registry_tree_with_reader, load_release_tree_with_reader,
};
use super::native_documentation;
use super::release_catalog::fetch_and_verify_release_catalog;
use super::releases::{
    fetch_release_record, indexed_roster_matches, record_commit_provenance,
    release_snapshot_artifacts, reusable_release_snapshots, revalidate_reused_release_images,
    roster_lookup,
};
use super::tree_diff::load_registry_tree_incremental;
use super::{
    CURRENT_INDEX_SCHEMA_VERSION, IndexOptions, IndexOutcome, empty_outcome,
    is_transient_backend_error, pending_outcome,
};

/// Maximum release generations verified concurrently during a full index pass.
///
/// A release generation includes its tree, image-publication evidence, and pack
/// probe. Processing releases serially multiplies that object-store latency by
/// the retention depth; this bounded fanout covers a typical retention window
/// while keeping Worker memory and subrequests bounded.
const RELEASE_TREE_FETCH_CONCURRENCY: usize = 8;

/// Limits cold release rebuilds, which also retain canonical documentation and
/// construct browse projections. Revalidating an existing snapshot is smaller
/// and keeps the wider fetch window above.
const RELEASE_REBUILD_CONCURRENCY: usize = 2;

/// Prior verified commit state eligible as an incremental Git-tree diff base.
struct IncrementalDiffBase {
    commit_oid: Oid,
    packages: Vec<aos_registry_format::manifest::PackageToml>,
    docs: BTreeMap<(String, String, String), aos_hub_db::db::NativeDocumentationIndex>,
}

async fn resolve_incremental_diff_base(
    db: &Database,
    registry_id: i64,
    status: Option<&aos_hub_db::db::IndexStatus>,
    options: IndexOptions,
) -> Result<Option<IncrementalDiffBase>> {
    if options.force_full_reindex || options.scrub_storage {
        return Ok(None);
    }
    let Some(status) = status else {
        return Ok(None);
    };
    if status.state != "fresh" {
        return Ok(None);
    }
    if db.registry_index_schema_version(registry_id).await? != Some(CURRENT_INDEX_SCHEMA_VERSION) {
        return Ok(None);
    }

    // Prefer `last_indexed_commit`; fall back to the verified public catalog
    // head commit when `last_indexed_commit` had no direct release browse row.
    let mut candidates = Vec::new();
    if let Some(commit) = status.last_indexed_commit.as_deref() {
        candidates.push(commit.to_owned());
    }
    if let Some((Some(public_commit), _)) = db.public_catalog_head(registry_id).await?
        && !candidates.contains(&public_commit)
    {
        candidates.push(public_commit);
    }

    for candidate in candidates {
        let Ok(commit_oid) = Oid::from_hex(&candidate) else {
            continue;
        };
        if let Some(packages) = db
            .release_browse_catalog_by_commit(registry_id, &candidate)
            .await?
        {
            let docs = db
                .native_documentation_by_commit(registry_id, &candidate)
                .await?;
            return Ok(Some(IncrementalDiffBase {
                commit_oid,
                packages,
                docs,
            }));
        }
    }
    Ok(None)
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn index_registry_inner(
    db: &Database,
    fetch: &dyn SurfaceFetch,
    registry: &RegistryRecord,
    indexed_placement_id: Option<i64>,
    build_owner: Option<(&str, &str)>,
    options: IndexOptions,
    observed_commit: &mut Option<String>,
    snapshot_leases: &mut Vec<String>,
) -> Result<IndexOutcome> {
    let starting_generation = db
        .index_status(registry.id)
        .await?
        .map(|item| item.generation);
    let starting_publication_id = db
        .registry_publication_state(registry.id)
        .await?
        .and_then(|state| state.current_publication_id);
    let make_install_fence =
        |expected_generation: Option<i64>| aos_hub_db::db::RegistryIndexInstallFence {
            expected_generation: Some(expected_generation),
            expected_publication_id: Some(starting_publication_id.clone()),
            build_owner: build_owner.map(|(build_id, owner_token)| {
                aos_hub_db::db::RegistryIndexBuildOwnerFence {
                    build_id: build_id.to_owned(),
                    owner_token: owner_token.to_owned(),
                    now: aos_hub_model::clock::now_unix_secs(),
                }
            }),
        };
    let refs_bytes = match fetch.fetch("info/refs").await {
        Ok(Some(bytes)) => bytes,
        Ok(None) => {
            // No `info/refs` object: the registry has no published surface yet (a
            // freshly-created registry nobody has pushed to). Indexing an empty
            // registry is a *successful, complete* run — it's done, there's just
            // nothing in it — so record the terminal `empty` state (stamped with
            // `indexed_at`), NOT `pending`. `pending` is reserved below for a
            // transient backend error that genuinely warrants a retry. The home
            // page reads "nothing published yet" either way; the difference is
            // that `empty` no longer masquerades as in-progress work.
            let placement_id = indexed_placement_id
                .context("empty registry indexing requires an authoritative placement")?;
            let fence = make_install_fence(starting_generation);
            db.mark_index_empty_from_placement_fenced(registry.id, placement_id, &fence)
                .await?;
            return Ok(empty_outcome());
        }
        Err(err) if is_transient_backend_error(&err) => {
            // The surface backend is *transiently* unavailable — e.g. Cloudflare
            // R2 error 10001 ("We encountered an internal error. Please try
            // again."), which the platform explicitly asks callers to retry. This
            // is NOT a permanent index failure, so it must never be recorded as
            // `failed` (which would leave the registry stuck showing "index
            // failed: ... (10001)" until a manual re-index). Metadata-only
            // registries record the benign `pending` state so the next scheduled
            // pass retries, without regressing a terminal `fresh` or `empty`
            // index. Image-bearing registries are the exception: a failed byte
            // revalidation makes their index stale and hides direct downloads.
            // The empty guard matters because R2 throws this same 10001
            // for a *missing* key, so an empty registry's `info/refs` read flaps
            // between a clean "absent" (→ `empty`) and a 10001 (→ here): without
            // this guard it would oscillate empty↔pending pass to pass. Once
            // empty, it stays empty until a surface is actually read.
            // Direct image discovery is stricter than metadata-only package
            // browsing: an unsuccessful refresh cannot attest that both the
            // signed catalog and its exact disk bytes are still readable.
            // Hide the last-good image rows until a complete revalidation
            // succeeds. Package-only registries retain the historical benign
            // pending behavior below.
            let current_status = db.index_status(registry.id).await?;
            let already_fresh = current_status
                .as_ref()
                .is_some_and(|status| status.state == "fresh");
            if options.preserve_fresh_on_transient_error
                && !options.force_full_reindex
                && !options.scrub_storage
                && already_fresh
            {
                tracing::warn!(
                    registry_id = registry.id,
                    slug = %registry.slug,
                    error = %format!("{err:#}"),
                    "preserving fresh registry index after transient info/refs error"
                );
                return Ok(pending_outcome());
            }
            if db.has_system_image_catalog(registry.id).await? {
                db.mark_index_stale(registry.id, &format!("{err:#}"))
                    .await?;
                return Ok(pending_outcome());
            }
            let already_terminal = current_status
                .is_some_and(|status| status.state == "fresh" || status.state == "empty");
            if !already_terminal {
                db.mark_index_pending(registry.id).await?;
            }
            return Ok(pending_outcome());
        }
        Err(err) => return Err(err),
    };
    let refs = parse_info_refs(std::str::from_utf8(&refs_bytes).context("info/refs not UTF-8")?)?;
    let refs_digest = hex::encode(Sha256::digest(&refs_bytes));

    let head = match fetch.fetch("HEAD").await? {
        Some(bytes) => parse_head_target(&String::from_utf8_lossy(&bytes)),
        None => None,
    };
    validate_ref_cardinality(&refs)?;
    let (default_channel, head_commit) = match head {
        Some(ParsedHead::Symbolic(name)) => match refs.branches.get(&name).copied() {
            Some(oid) => (Some(name), Some(oid)),
            None => (None, None),
        },
        Some(ParsedHead::Detached(oid)) => (None, Some(oid)),
        None => (None, None),
    };
    let status = db.index_status(registry.id).await?;

    if !options.force_full_reindex
        && !options.scrub_storage
        && let Some(commit_oid) = head_commit
    {
        let advertised_commit = commit_oid.to_hex();
        *observed_commit = Some(advertised_commit.clone());
        let projection_complete = db.release_browse_projection_complete(registry.id).await?;
        let publication_pin_matches =
            db.registry_index_publication_id(registry.id).await? == starting_publication_id;
        // Upgrade a pre-v3 0-image index snapshot once when the current
        // committed publication declares canonical release-surface images.
        let missing_canonical_upgrade = match starting_publication_id.as_deref() {
            Some(publication_id) => {
                !db.has_system_image_catalog(registry.id).await?
                    && db
                        .registry_publication_has_canonical_release_images(publication_id)
                        .await?
            }
            None => false,
        };
        let pending_legacy_oci_admin = !db
            .pending_oci_admin_projection_roots(registry.id, 1)
            .await?
            .is_empty();
        if publication_pin_matches
            && !missing_canonical_upgrade
            && !pending_legacy_oci_admin
            && incremental_preconditions(
                status.as_ref().map(|status| status.state.as_str()),
                status
                    .as_ref()
                    .and_then(|status| status.last_indexed_commit.as_deref()),
                db.refs_digest(registry.id).await?.as_deref() == Some(refs_digest.as_str()),
                projection_complete,
                &advertised_commit,
            )
            && let Some(outcome) = index_incremental(
                db,
                fetch,
                registry,
                &refs,
                default_channel.as_deref(),
                indexed_placement_id,
                &make_install_fence(starting_generation),
            )
            .await?
        {
            return Ok(outcome);
        }
    }

    let diff_base =
        resolve_incremental_diff_base(db, registry.id, status.as_ref(), options).await?;
    let reader = ObjectReader::new(fetch);
    if diff_base.is_none() {
        reader.preload_bundles().await?;
    }
    let mut trusted: Vec<String> = registry.trust_keys.clone();
    let typed_publication = append_signing_usage_key(
        db,
        &mut trusted,
        &registry.stable_id,
        "registry_publication",
    )
    .await?;

    // HEAD names either the default channel's authenticated roster frontier
    // (symbolic ref) or an explicit detached commit OID. A draft branch is
    // never an implicit fallback when HEAD is absent or unresolved.
    let commit_oid = match head_commit {
        Some(oid) => oid,
        None => match refs
            .tags
            .iter()
            .find(|(name, _)| semver::Version::parse(name).is_ok())
        {
            Some((name, oid)) => {
                let payload = reader.read_kind(*oid, ObjectKind::Tag).await?;
                let tag = if registry.require_signatures || typed_publication {
                    verify_signed_tag(&payload, name, &trusted)?
                } else {
                    lenient_tag(&payload, name)?
                };
                anyhow::ensure!(
                    tag.tag.target_type == TagTarget::Commit,
                    "release tag '{name}' does not target a commit"
                );
                Oid::from_hex(&tag.tag.object)?
            }
            None => {
                let placement_id = indexed_placement_id
                    .context("unreleased registry indexing requires an authoritative placement")?;
                let fence = make_install_fence(starting_generation);
                db.mark_index_empty_from_placement_fenced(registry.id, placement_id, &fence)
                    .await?;
                return Ok(empty_outcome());
            }
        },
    };
    let advertised_commit = commit_oid.to_hex();
    *observed_commit = Some(advertised_commit.clone());

    // Signed partitions can change without info/refs changing. Every pass
    // rebuilds the default release projection together with those partitions;
    // refreshing only channel rows would leave the public catalog behind.
    let commit = reader.read_commit(commit_oid).await?;
    if registry.require_signatures || typed_publication {
        let signature = commit
            .signature
            .as_ref()
            .with_context(|| format!("commit {commit_oid} is unsigned"))?;
        sshsig::verify_armored(signature, &commit.signed_payload, &trusted)
            .with_context(|| format!("verifying commit {commit_oid}"))?;
    }

    let (head_tree_loaded, used_incremental_diff) = match diff_base.as_ref() {
        Some(base) if base.commit_oid != commit_oid => {
            match load_registry_tree_incremental(
                &reader,
                base.commit_oid,
                &base.packages,
                commit_oid,
                true,
            )
            .await
            {
                Ok((loaded, diff)) => {
                    tracing::info!(
                        phase = "head_tree_incremental",
                        base_commit = %base.commit_oid,
                        target_commit = %commit_oid,
                        changed_packages = diff.changed_package_files.len(),
                        removed_packages = diff.removed_package_files.len(),
                        unchanged_buckets = diff.unchanged_package_buckets.len(),
                        store_changed = diff.store_changed,
                        packages = loaded.packages.len(),
                        "incremental git tree diff succeeded"
                    );
                    (loaded, true)
                }
                Err(error) => {
                    tracing::warn!(
                        registry = %registry.slug,
                        base_commit = %base.commit_oid,
                        target_commit = %commit_oid,
                        error = %format!("{error:#}"),
                        "incremental git tree diff failed; falling back to full tree index"
                    );
                    reader.preload_bundles().await?;
                    (
                        load_registry_tree_with_reader(&reader, commit_oid).await?,
                        false,
                    )
                }
            }
        }
        Some(base) => {
            // Same commit OID but refs/tags changed (or forced re-walk of refs).
            match load_registry_tree_incremental(
                &reader,
                base.commit_oid,
                &base.packages,
                commit_oid,
                true,
            )
            .await
            {
                Ok((loaded, _)) => (loaded, true),
                Err(_) => {
                    reader.preload_bundles().await?;
                    (
                        load_registry_tree_with_reader(&reader, commit_oid).await?,
                        false,
                    )
                }
            }
        }
        None => (
            load_registry_tree_with_reader(&reader, commit_oid).await?,
            false,
        ),
    };
    let head_tree = Arc::new(head_tree_loaded);
    let (bundle_fetches, loose_fetches, cached_objects) = reader.stats()?;
    tracing::info!(
        phase = "head_tree",
        incremental_tree_diff = used_incremental_diff,
        bundle_fetches,
        loose_fetches,
        cached_objects,
        packages = head_tree.packages.len(),
        "registry index phase completed"
    );

    // In-band rotation: the roster committed by a verified commit extends
    // the trusted set for tag verification (apm pins these on sync).
    let mut roster_rows = Vec::new();
    let roster_version = head_tree.keys.as_ref().and_then(|keys| keys.version);
    if let Some(keys) = &head_tree.keys {
        for key in &keys.active {
            roster_rows.push((key.id.clone(), key.key.clone(), "active".to_string()));
            if !trusted.contains(&key.key) {
                trusted.push(key.key.clone());
            }
        }
        for revoked in &keys.revoked {
            roster_rows.push((revoked.id.clone(), String::new(), "revoked".to_string()));
        }
    }

    // Releases are retention and GC roots. Refuse an incomplete index instead
    // of silently publishing a prefix of the advertised tag set.
    validate_ref_cardinality(&refs)?;
    let current_publication = current_verified_publication(
        db,
        registry.id,
        indexed_placement_id,
        &advertised_commit,
        &refs_digest,
    )
    .await?;
    let reusable_releases = if !options.force_full_reindex
        && !options.scrub_storage
        && status
            .as_ref()
            .is_some_and(|status| status.state == "fresh")
        && indexed_roster_matches(db, registry.id, &roster_rows).await?
    {
        reusable_release_snapshots(db, registry.id, indexed_placement_id).await?
    } else {
        BTreeMap::new()
    };
    tracing::info!(
        phase = "release_reuse",
        reusable = reusable_releases.len(),
        advertised = refs.tags.len(),
        "registry index phase prepared"
    );
    let release_tags: Vec<_> = refs
        .tags
        .iter()
        .filter(|(name, _)| semver::Version::parse(name).is_ok())
        .collect();
    let release_concurrency = if reusable_releases.len() == release_tags.len() {
        RELEASE_TREE_FETCH_CONCURRENCY
    } else {
        RELEASE_REBUILD_CONCURRENCY
    };
    let mut releases = Vec::new();
    let mut release_artifact_snapshots = Vec::new();
    let mut release_images = Vec::new();
    let mut image_presence = Vec::new();
    let mut image_release_tag_oids = std::collections::BTreeSet::new();
    let mut loaded_release_trees: BTreeMap<String, Arc<LoadedTree>> = BTreeMap::new();
    let mut retained_catalog_commits = std::collections::BTreeSet::new();
    let empty_docs = BTreeMap::new();
    let reusable_docs = diff_base
        .as_ref()
        .map(|base| &base.docs)
        .unwrap_or(&empty_docs);
    let run_doc_cache = native_documentation::RunDocumentationCache::default();
    // Each tree projection expands into SQL parameters and a serialized remote
    // request. Keep only one such write in flight: overlapping eight complete
    // projection buffers can exceed the Worker's memory limit. Signed trees
    // and canonical documents may still be fetched and verified concurrently.
    let browse_projection_gate = futures_util::lock::Mutex::new(());
    for batch in release_tags.chunks(release_concurrency) {
        let verified = try_join_all(batch.iter().copied().map(|(tag_name, tag_oid)| {
            let reader = &reader;
            let reusable = reusable_releases.get(tag_name.as_str()).cloned();
            let publication = current_publication.as_ref();
            let trusted = trusted.as_slice();
            let advertised_commit = advertised_commit.as_str();
            let refs_digest = refs_digest.as_str();
            let browse_projection_gate = &browse_projection_gate;
            let head_tree = Arc::clone(&head_tree);
            let diff_base = diff_base.as_ref();
            let run_doc_cache = &run_doc_cache;
            let span = tracing::info_span!(
                "registry_release",
                release = %tag_name,
                tag_oid = %tag_oid,
            );
            async move {
                let reusable = match reusable.filter(|snapshot| {
                    snapshot.release.tag_oid == tag_oid.to_hex()
                        && (snapshot.image.is_none() || publication.is_some())
                }) {
                    Some(snapshot) => {
                        let missing_canonical_images = snapshot.image.is_none()
                            && has_canonical_release_image_metadata(db, publication, tag_name)
                                .await?;
                        if !missing_canonical_images {
                            Some(snapshot)
                        } else {
                            None
                        }
                    }
                    None => None,
                };
                if let Some(reusable) = reusable {
                    tracing::debug!(release = %tag_name, "revalidating reusable release snapshot");
                    let mut release_leases = Vec::new();
                    let (release_image, release_presence, image_tag_oid) = match reusable.image {
                        Some(image) => {
                            let presence = revalidate_reused_release_images(
                                db,
                                fetch,
                                publication,
                                &image,
                                &mut release_leases,
                                options.scrub_storage,
                            )
                            .await?;
                            let tag_oid = image.verified_tag_oid.clone();
                            (Some(image), presence, Some(tag_oid))
                        }
                        None => (None, Vec::new(), None),
                    };
                    let mut release = reusable.release;
                    release.pack_present = probe_pack_presence_in_publication(
                        db,
                        fetch,
                        publication,
                        tag_name,
                        options.scrub_storage,
                    )
                    .await?;
                    tracing::debug!(release = %tag_name, "reused verified release snapshot");
                    tracing::info!(reused = true, "registry release index phase completed");
                    return Ok::<_, anyhow::Error>((
                        release,
                        reusable.artifacts,
                        release_image,
                        release_presence,
                        release_leases,
                        image_tag_oid,
                        None,
                        true,
                    ));
                }

                tracing::debug!(release = %tag_name, "loading new or changed release snapshot");
                let payload = reader.read_kind(*tag_oid, ObjectKind::Tag).await?;
                let lenient = lenient_tag(&payload, tag_name)?;
                if lenient.tag.target_type != TagTarget::Commit {
                    bail!("release tag '{tag_name}' does not target a commit");
                }
                let source_commit = lenient.tag.object.clone();
                let source_commit_oid = aos_registry_format::object::Oid::from_hex(&source_commit)?;

                // Fast single-fetch path: prefer a signed `release-catalog.json`
                // when present on the release surface, avoiding Git tree walks
                // and remote `.nar` decompression entirely. Fall back to the
                // legacy Git-tree + `.nar` extraction path when absent.
                let catalog_trusted = if registry.require_signatures || typed_publication {
                    trusted
                } else {
                    registry.trust_keys.as_slice()
                };
                let verified_catalog = fetch_and_verify_release_catalog(
                    db,
                    fetch,
                    publication,
                    &head_tree.root,
                    &registry.slug,
                    tag_name,
                    &source_commit,
                    catalog_trusted,
                    options.scrub_storage,
                )
                .await?;
                let (release_tree, preextracted_docs, catalog_canonical_images) =
                    match verified_catalog {
                        Some(catalog) => (
                            Arc::new(catalog.tree),
                            Some(catalog.native_documentation),
                            catalog.canonical_images,
                        ),
                        None => {
                            let loaded = if source_commit == advertised_commit {
                                Arc::clone(&head_tree)
                            } else if let Some(base) = diff_base {
                                match load_registry_tree_incremental(
                                    reader,
                                    base.commit_oid,
                                    &base.packages,
                                    source_commit_oid,
                                    false,
                                )
                                .await
                                {
                                    Ok((loaded, _)) => Arc::new(loaded),
                                    Err(error) => {
                                        tracing::warn!(
                                            release = %tag_name,
                                            error = %format!("{error:#}"),
                                            "incremental release tree diff failed; falling back to full release tree load"
                                        );
                                        Arc::new(
                                            load_release_tree_with_reader(reader, source_commit_oid)
                                                .await
                                                .with_context(|| {
                                                    format!(
                                                        "loading release artifact snapshot for '{tag_name}'"
                                                    )
                                                })?,
                                        )
                                    }
                                }
                            } else {
                                Arc::new(
                                    load_release_tree_with_reader(reader, source_commit_oid)
                                        .await
                                        .with_context(|| {
                                            format!(
                                                "loading release artifact snapshot for '{tag_name}'"
                                            )
                                        })?,
                                )
                            };
                            (loaded, None, None)
                        }
                    };
                let has_legacy_image_catalog = release_tree.packages.iter().any(|package| {
                    package.package.sysroot
                        && package.versions.iter().any(|version| {
                            version.platforms.values().any(|platform| {
                                platform
                                    .images
                                    .iter()
                                    .any(|image| !image.delivery.is_store_only())
                            })
                        })
                });
                let has_canonical_image_catalog = catalog_canonical_images.is_some()
                    || has_canonical_release_image_metadata(db, publication, tag_name).await?;
                let has_image_catalog = has_legacy_image_catalog || has_canonical_image_catalog;
                let has_container_release = release_tree.container_release.is_some();
                let (signed, signer) = if release_requires_signature(
                    registry.require_signatures,
                    typed_publication,
                    has_image_catalog,
                    has_container_release,
                ) {
                    // An image catalog is always authenticated by its release tag,
                    // even for registries that otherwise permit unsigned package
                    // metadata. An unsigned HEAD roster cannot delegate image trust.
                    let image_trusted = if registry.require_signatures || typed_publication {
                        trusted
                    } else {
                        registry.trust_keys.as_slice()
                    };
                    let signed = verify_signed_tag(&payload, tag_name, image_trusted)
                        .with_context(|| format!("signed image release tag '{tag_name}'"))?;
                    let signer = parse_signed_tag(&payload)
                        .ok()
                        .and_then(|signed| sshsig_signer(&signed.signature));
                    (signed, signer)
                } else {
                    (lenient, None)
                };

                let container_release = match &release_tree.container_release {
                    Some(sidecar) => {
                        let placement_id = indexed_placement_id.context(
                            "signed container releases require an exact indexed placement",
                        )?;
                        Some(
                            validate_container_release(
                                db,
                                fetch,
                                registry.id,
                                placement_id,
                                tag_name,
                                signer.as_deref().context(
                                    "signed container release signer identity is unavailable",
                                )?,
                                &release_tree.packages,
                                &sidecar.document,
                                &sidecar.catalog_digest,
                            )
                            .await
                            .with_context(|| {
                                format!("validating signed container release '{tag_name}'")
                            })?,
                        )
                    }
                    None => None,
                };

                let mut release_leases = Vec::new();
                let mut release_image = None;
                let mut release_presence = Vec::new();
                let mut image_tag_oid = None;
                if has_image_catalog {
                    let legacy_catalog = if has_legacy_image_catalog {
                        Some(
                            verify_system_image_objects(
                                db,
                                fetch,
                                registry.id,
                                indexed_placement_id,
                                advertised_commit,
                                refs_digest,
                                &source_commit,
                                &release_tree.root.registry.name,
                                &release_tree.packages,
                                tag_name,
                                &mut release_leases,
                                options.scrub_storage,
                            )
                            .await
                            .with_context(|| {
                                format!("verifying signed image release '{tag_name}'")
                            })?,
                        )
                    } else {
                        None
                    };
                    let canonical_catalog = if let Some(catalog) = catalog_canonical_images {
                        Some(catalog)
                    } else if has_canonical_image_catalog {
                        let publication = publication.context(
                            "canonical release-surface images require an exact current publication",
                        )?;
                        verify_canonical_release_system_images(
                            db,
                            fetch,
                            publication,
                            &release_tree.root.registry.name,
                            tag_name,
                            options.scrub_storage,
                        )
                        .await
                        .with_context(|| {
                            format!("verifying canonical release-surface images for '{tag_name}'")
                        })?
                    } else {
                        None
                    };
                    if let Some(catalog) = merge_verified_system_image_catalogs(
                        &release_tree.root.registry.name,
                        legacy_catalog,
                        canonical_catalog,
                    )? {
                        let images = catalog
                            .images
                            .into_iter()
                            .filter(|image| image.release == tag_name.as_str())
                            .collect::<Vec<_>>();
                        if !images.is_empty() {
                            let selected_keys = images
                                .iter()
                                .filter(|image| !image.delivery.is_store_backed())
                                .flat_map(|image| {
                                    [
                                        image.delivery.object_key.clone(),
                                        image
                                            .delivery
                                            .artifact_contract
                                            .document
                                            .object_key
                                            .clone(),
                                    ]
                                })
                                .collect::<std::collections::BTreeSet<_>>();
                            image_tag_oid = Some(tag_oid.to_hex());
                            release_image = Some(ReleaseImageSnapshot {
                                release_tag: tag_name.clone(),
                                source_commit: source_commit.clone(),
                                verified_tag_oid: tag_oid.to_hex(),
                                catalog_digest: catalog.digest,
                                images,
                            });
                            release_presence.extend(
                                catalog.objects.into_iter().filter(|object| {
                                    selected_keys.contains(object.object_key.as_str())
                                }),
                            );
                        }
                    }
                }

                let artifacts = release_snapshot_artifacts(&release_tree.packages);
                let native_documents = match preextracted_docs {
                    Some(documents) => documents,
                    None => {
                        native_documentation::verify_native_documentation_incremental(
                            fetch,
                            &release_tree.packages,
                            diff_base.map(|base| base.packages.as_slice()),
                            reusable_docs,
                            run_doc_cache,
                        )
                        .await?
                    }
                };
                {
                    let _projection = browse_projection_gate.lock().await;
                    db.retain_release_browse_catalog(
                        registry.id,
                        &source_commit,
                        &release_tree.packages,
                        release_tree.root.registry.default_release.as_deref(),
                    )
                    .await?;
                    db.retain_native_documentation(registry.id, &source_commit, &native_documents)
                        .await?;
                }
                let signed_text = std::str::from_utf8(&signed.signed_payload)
                    .context("release tag message is not UTF-8")?;
                let notes = signed_text
                    .split_once("\n\n")
                    .map(|(_, message)| message.trim())
                    .unwrap_or_default();
                db.retain_release_notes(registry.id, &tag_oid.to_hex(), notes)
                    .await?;
                let record =
                    fetch_release_record(fetch, tag_name, &release_tree.root.registry.name).await?;
                db.retain_release_record(registry.id, &tag_oid.to_hex(), record.as_deref())
                    .await?;
                let manifest_digest = hex::encode(Sha256::digest(serde_json::to_vec(&artifacts)?));
                let artifact_snapshot = ReleaseArtifactSnapshot {
                    release_tag: tag_name.clone(),
                    source_commit: source_commit.clone(),
                    verified_tag_oid: tag_oid.to_hex(),
                    manifest_digest,
                    artifacts,
                    container_release,
                };
                let release = ReleaseRow {
                    semver: tag_name.clone(),
                    tag_oid: tag_oid.to_hex(),
                    commit_oid: source_commit.clone(),
                    signer,
                    tagged_at: signed.tag.tagger_when,
                    pack_present: probe_pack_presence_in_publication(
                        db,
                        fetch,
                        publication,
                        tag_name,
                        options.scrub_storage,
                    )
                    .await?,
                };
                tracing::info!(reused = false, "registry release index phase completed");
                Ok::<_, anyhow::Error>((
                    release,
                    artifact_snapshot,
                    release_image,
                    release_presence,
                    release_leases,
                    image_tag_oid,
                    Some((source_commit, release_tree)),
                    false,
                ))
            }
            .instrument(span)
        }))
        .await?;
        for (release, artifacts, image, presence, leases, image_tag_oid, loaded_tree, reused) in
            verified
        {
            if reused {
                retained_catalog_commits.insert(release.commit_oid.clone());
            }
            releases.push(release);
            release_artifact_snapshots.push(artifacts);
            release_images.extend(image);
            image_presence.extend(presence);
            snapshot_leases.extend(leases);
            image_release_tag_oids.extend(image_tag_oid);
            if let Some((commit_hex, release_tree)) = loaded_tree {
                retained_catalog_commits.insert(commit_hex.clone());
                if commit_hex != advertised_commit {
                    loaded_release_trees.insert(commit_hex, release_tree);
                }
            }
        }
    }
    let (bundle_fetches, loose_fetches, cached_objects) = reader.stats()?;
    tracing::info!(
        phase = "release_trees",
        bundle_fetches,
        loose_fetches,
        cached_objects,
        releases = releases.len(),
        images = release_images.len(),
        "registry index phase completed"
    );

    // Channel frontiers point at released commits. Draft branches never need
    // partition probes; explicit partition evidence still authenticates every
    // candidate before it becomes a channel.
    let branch_names = complete_channel_names(&refs, &releases)?;
    let tag_to_semver: BTreeMap<String, String> = releases
        .iter()
        .map(|release| (release.tag_oid.clone(), release.semver.clone()))
        .collect();
    let channels = resolve_channels(
        db,
        fetch,
        registry,
        &branch_names,
        &trusted,
        typed_publication,
        &tag_to_semver,
        &image_release_tag_oids,
    )
    .await?;
    tracing::info!(
        phase = "channels",
        channels = channels.len(),
        "registry index phase completed"
    );

    let selected_release =
        default_catalog_release(default_channel.as_deref(), &channels, &releases);
    let public_catalog_commit = selected_release.map(|release| release.commit_oid.clone());
    let public_catalog_release = selected_release.map(|release| release.semver.clone());
    let tree = if let Some(release) = selected_release {
        if release.commit_oid == advertised_commit {
            drop(loaded_release_trees);
            Arc::try_unwrap(head_tree).unwrap_or_else(|arc| (*arc).clone())
        } else if let Some(loaded) = loaded_release_trees.remove(&release.commit_oid) {
            drop(loaded_release_trees);
            drop(head_tree);
            Arc::try_unwrap(loaded).unwrap_or_else(|arc| (*arc).clone())
        } else {
            drop(loaded_release_trees);
            drop(head_tree);
            let release_oid = Oid::from_hex(&release.commit_oid)?;
            match diff_base.as_ref() {
                Some(base) => {
                    match load_registry_tree_incremental(
                        &reader,
                        base.commit_oid,
                        &base.packages,
                        release_oid,
                        false,
                    )
                    .await
                    {
                        Ok((loaded, _)) => loaded,
                        Err(_) => load_release_tree_with_reader(&reader, release_oid).await?,
                    }
                }
                None => load_release_tree_with_reader(&reader, release_oid).await?,
            }
        }
    } else {
        let mut tree = if let Some(release) = releases.first() {
            if release.commit_oid == advertised_commit {
                drop(loaded_release_trees);
                Arc::try_unwrap(head_tree).unwrap_or_else(|arc| (*arc).clone())
            } else if let Some(loaded) = loaded_release_trees.remove(&release.commit_oid) {
                drop(loaded_release_trees);
                drop(head_tree);
                Arc::try_unwrap(loaded).unwrap_or_else(|arc| (*arc).clone())
            } else {
                drop(loaded_release_trees);
                drop(head_tree);
                load_release_tree_with_reader(&reader, Oid::from_hex(&release.commit_oid)?).await?
            }
        } else {
            drop(loaded_release_trees);
            Arc::try_unwrap(head_tree).unwrap_or_else(|arc| (*arc).clone())
        };
        tree.packages.clear();
        tree
    };

    // The verified trees own their parsed data. Release the Git caches before
    // documentation and SQL projections expand the selected public catalog.
    drop(reader);

    // The committed [caches] cache stack is flattened into the
    // priority list stack-unaware clients and the display table resolve; when
    // it is in stack form its JSON is also stored for stack-aware validation.
    // A malformed stack flattens to an empty list (logged) rather than failing
    // the whole index.
    let (caches, cache_stack) = resolve_cache_layout(registry, &tree.root);

    image_presence.sort_by(|left, right| left.object_key.cmp(&right.object_key));
    let mut deduplicated_presence: Vec<aos_hub_db::db::VerifiedRegistryImageObject> =
        Vec::with_capacity(image_presence.len());
    for object in image_presence {
        if let Some(previous) = deduplicated_presence.last() {
            anyhow::ensure!(
                previous.object_key != object.object_key
                    || (previous.sha256 == object.sha256
                        && previous.byte_size == object.byte_size
                        && previous.strong_etag == object.strong_etag),
                "signed image object '{}' has conflicting release identities",
                object.object_key
            );
            if previous.object_key == object.object_key {
                continue;
            }
        }
        deduplicated_presence.push(object);
    }
    let image_presence = deduplicated_presence;

    if let Some(catalog_commit) = public_catalog_commit.as_deref()
        && !retained_catalog_commits.contains(catalog_commit)
    {
        let native_documents = native_documentation::verify_native_documentation_incremental(
            fetch,
            &tree.packages,
            diff_base.as_ref().map(|base| base.packages.as_slice()),
            reusable_docs,
            &run_doc_cache,
        )
        .await?;
        db.retain_release_browse_catalog(
            registry.id,
            catalog_commit,
            &tree.packages,
            tree.root.registry.default_release.as_deref(),
        )
        .await?;
        db.retain_native_documentation(registry.id, catalog_commit, &native_documents)
            .await?;
    }
    let snapshot = IndexSnapshot {
        commit: commit_oid.to_hex(),
        public_catalog_commit,
        public_catalog_release,
        name: tree.root.registry.name.clone(),
        description: tree.root.registry.description.clone(),
        readme: tree.root.registry.readme.clone(),
        support: tree
            .root
            .support
            .as_ref()
            .map(serde_json::to_string)
            .transpose()?,
        caches,
        cache_stack,
        roster: roster_rows,
        roster_version,
        packages: tree.packages,
        releases,
        release_artifact_snapshots,
        release_images,
        channels,
        refs_digest: Some(refs_digest),
    };
    let outcome = IndexOutcome {
        commit: snapshot.commit.clone(),
        packages: snapshot.packages.len(),
        releases: snapshot.releases.len(),
        channels: snapshot.channels.len(),
        incremental: false,
        pending: false,
    };
    let install_fence = make_install_fence(starting_generation);
    if let Some(placement_id) = indexed_placement_id {
        reconcile_legacy_oci_admin_projections(db, fetch, registry.id, placement_id).await?;
        tracing::info!(phase = "snapshot", "registry index phase started");
        db.apply_snapshot_with_image_presence_fenced(
            registry.id,
            &snapshot,
            placement_id,
            &image_presence,
            aos_hub_model::clock::now_unix_secs(),
            &install_fence,
        )
        .await?;
    } else if !image_presence.is_empty() {
        bail!("signed system images require an exact indexed placement");
    } else {
        tracing::info!(phase = "snapshot", "registry index phase started");
        db.apply_snapshot_from_placement_fenced(registry.id, &snapshot, None, &install_fence)
            .await?;
    }
    tracing::info!(phase = "snapshot", "registry index phase completed");

    // Cross-reference the verified HEAD commit with the change-set log: a
    // commit carrying an `AOS-Change-Id` trailer that names a known draft
    // change request marks it applied (a maintainer promoted the draft via `apr
    // change merge`); a verified commit *without* a known trailer is an
    // out-of-band publish, for which we synthesize one idempotent `external`
    // audit entry so the feed is complete over managed and direct changes
    // alike.
    record_commit_provenance(
        db,
        registry,
        &commit,
        &snapshot.commit,
        &roster_lookup(&snapshot.roster),
    )
    .await;

    Ok(outcome)
}
