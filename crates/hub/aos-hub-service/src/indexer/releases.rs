//! Release snapshot artifact extraction, provenance recording, and release reuse.

use std::collections::BTreeMap;

use anyhow::{Context, Result};
use aos_hub_db::db::{
    Database, RegistryRecord, ReleaseArtifactSnapshot, ReleaseImageSnapshot, ReleaseRow,
    ReleaseSnapshotArtifact,
};
use aos_registry_format::object::Commit;

use crate::fetch::SurfaceFetch;

use super::channels::{commit_message, sshsig_signer};
use super::images::{
    ExpectedImageObject, ImageObjectRole, insert_expected_image_artifact,
    verify_published_system_image_objects, verify_system_image_cache_objects,
};

pub(super) fn release_snapshot_artifacts(
    packages: &[aos_registry_format::manifest::PackageToml],
) -> Vec<ReleaseSnapshotArtifact> {
    let mut artifacts = Vec::new();
    for package in packages {
        for version in &package.versions {
            for (platform, entry) in &version.platforms {
                artifacts.push(ReleaseSnapshotArtifact {
                    package_name: package.package.name.clone(),
                    package_version: version.version.clone(),
                    platform: platform.clone(),
                    artifact_kind: "output".to_string(),
                    store_hash: store_hash_component(&entry.store_path),
                    store_path: entry.store_path.clone(),
                });
                for output in entry.named_outputs.values() {
                    let store_path = &output.store_path;
                    artifacts.push(ReleaseSnapshotArtifact {
                        package_name: package.package.name.clone(),
                        package_version: version.version.clone(),
                        platform: platform.clone(),
                        artifact_kind: "output".to_string(),
                        store_hash: store_hash_component(store_path),
                        store_path: store_path.clone(),
                    });
                    if let Some(deployment) = &output.deployment {
                        artifacts.push(ReleaseSnapshotArtifact {
                            package_name: package.package.name.clone(),
                            package_version: version.version.clone(),
                            platform: platform.clone(),
                            artifact_kind: "output".to_string(),
                            store_hash: store_hash_component(&deployment.store_path),
                            store_path: deployment.store_path.clone(),
                        });
                    }
                }
                if !entry.source_drv.is_empty() {
                    artifacts.push(ReleaseSnapshotArtifact {
                        package_name: package.package.name.clone(),
                        package_version: version.version.clone(),
                        platform: platform.clone(),
                        artifact_kind: "source_derivation".to_string(),
                        store_hash: store_hash_component(&entry.source_drv),
                        store_path: entry.source_drv.clone(),
                    });
                }
                // Native documents are retained derivation outputs. Their role and
                // exact JSON identity live in the authenticated package catalog.
                for artifact in [
                    &entry.deployment,
                    &entry.module_documentation,
                    &entry.qualification,
                ]
                .into_iter()
                .flatten()
                {
                    artifacts.push(ReleaseSnapshotArtifact {
                        package_name: package.package.name.clone(),
                        package_version: version.version.clone(),
                        platform: platform.clone(),
                        artifact_kind: "output".to_string(),
                        store_hash: store_hash_component(&artifact.store_path),
                        store_path: artifact.store_path.clone(),
                    });
                }
                for image in &entry.images {
                    artifacts.push(ReleaseSnapshotArtifact {
                        package_name: package.package.name.clone(),
                        package_version: version.version.clone(),
                        platform: platform.clone(),
                        artifact_kind: "image".to_string(),
                        store_hash: store_hash_component(&image.store_path),
                        store_path: image.store_path.clone(),
                    });
                    if image.delivery.is_store_backed() {
                        artifacts.push(ReleaseSnapshotArtifact {
                            package_name: package.package.name.clone(),
                            package_version: version.version.clone(),
                            platform: platform.clone(),
                            artifact_kind: "image".to_string(),
                            store_hash: store_hash_component(
                                &image.delivery.artifact_contract.document.store_path,
                            ),
                            store_path: image
                                .delivery
                                .artifact_contract
                                .document
                                .store_path
                                .clone(),
                        });
                        if let Some(payload) = &image.delivery.artifact_contract.artifacts {
                            artifacts.push(ReleaseSnapshotArtifact {
                                package_name: package.package.name.clone(),
                                package_version: version.version.clone(),
                                platform: platform.clone(),
                                artifact_kind: "image".to_string(),
                                store_hash: store_hash_component(&payload.store_path),
                                store_path: payload.store_path.clone(),
                            });
                        }
                    }
                }
            }
        }
    }
    artifacts.sort_by(|left, right| {
        (
            &left.package_name,
            &left.package_version,
            &left.platform,
            &left.artifact_kind,
            &left.store_path,
            &left.store_hash,
        )
            .cmp(&(
                &right.package_name,
                &right.package_version,
                &right.platform,
                &right.artifact_kind,
                &right.store_path,
                &right.store_hash,
            ))
    });
    artifacts.dedup();
    artifacts
}

fn store_hash_component(path: &str) -> String {
    aos_core::store_path::extract_store_hash_unvalidated(path).to_string()
}

/// A roster public-key → key-id map for resolving a commit signer to a roster
/// identity (the external audit entry resolves the signing-key fingerprint
/// to a roster id where possible).
///
/// `roster` is the `(key_id, trusted-key-line, status)` set the index built;
/// only active entries with key material contribute, keyed on the base64 blob
/// (what [`sshsig_signer`] returns from a signature).
pub(super) fn roster_lookup(roster: &[(String, String, String)]) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for (key_id, line, status) in roster {
        if status != "active" || line.is_empty() {
            continue;
        }
        if let Some(base64) = line.rsplit(':').next() {
            map.insert(base64.to_string(), key_id.clone());
        }
    }
    map
}

/// Match the verified HEAD commit to the change-set log and record provenance.
///
/// Failures here are logged, never propagated: provenance recording is an
/// audit-completeness nicety layered over a snapshot that already committed —
/// a database hiccup must not fail the index or roll back the snapshot.
pub(super) async fn record_commit_provenance(
    db: &Database,
    registry: &RegistryRecord,
    commit: &Commit,
    commit_oid_hex: &str,
    roster: &BTreeMap<String, String>,
) {
    let message = commit_message(&commit.signed_payload);
    if let Some(change_id) = crate::git::extract_change_id_trailer(&message) {
        // A trailer naming a known change request: mark it applied, linking
        // the promoting commit. An unknown id — *or* a change-set whose target
        // scope is not within this registry — is treated as a no-trailer
        // (external) commit below, so a commit on registry B cannot mark a
        // change request scoped to registry A as applied by carrying A's id.
        let registry_scope = db.registry_authorization_scope(registry.id).await;
        match (db.changeset(&change_id).await, registry_scope) {
            (Ok(Some(changeset)), Ok(registry_scope))
                if aos_hub_model::domain::Scope::try_parse(&changeset.scope).as_ref()
                    == aos_hub_model::domain::Scope::try_parse(&registry_scope).as_ref() =>
            {
                if let Err(err) = db
                    .mark_changeset_applied_commit(&change_id, commit_oid_hex)
                    .await
                {
                    tracing::warn!(
                        slug = %registry.slug,
                        %change_id,
                        error = %format!("{err:#}"),
                        "marking change request applied from trailer"
                    );
                }
                return;
            }
            (Ok(Some(changeset)), _) => {
                // The trailer references a real change-set scoped outside this
                // registry: do not apply it; fall through to the external-commit
                // audit so the foreign change request is untouched.
                tracing::warn!(
                    slug = %registry.slug,
                    %change_id,
                    changeset_scope = %changeset.scope,
                    "ignoring change-id trailer whose scope is not within this registry"
                );
            }
            (Ok(None), _) => {}
            (Err(err), _) => tracing::warn!(
                slug = %registry.slug,
                %change_id,
                error = %format!("{err:#}"),
                "looking up change request from trailer"
            ),
        }
    }

    // No known trailer: synthesize an idempotent `external` audit entry.
    synthesize_external_audit(db, registry, commit, commit_oid_hex, roster).await;
}

/// Synthesize one `index.external_commit` audit row for an out-of-band commit.
///
/// Idempotent: skipped when an audit row already records this commit, so
/// re-indexing the same surface never duplicates the entry.
async fn synthesize_external_audit(
    db: &Database,
    registry: &RegistryRecord,
    commit: &Commit,
    commit_oid_hex: &str,
    roster: &BTreeMap<String, String>,
) {
    const ACTION: &str = "index.external_commit";
    match db.audit_exists_for_commit(ACTION, commit_oid_hex).await {
        Ok(true) => return,
        Ok(false) => {}
        Err(err) => {
            tracing::warn!(
                slug = %registry.slug,
                error = %format!("{err:#}"),
                "checking for an existing external-commit audit row"
            );
            return;
        }
    }

    // Resolve the signer to a roster id where possible; otherwise label by the
    // signing-key fingerprint (its base64 blob), or `unsigned`.
    let signer_base64 = commit.signature.as_deref().and_then(sshsig_signer);
    let actor_label = match &signer_base64 {
        Some(base64) => match roster.get(base64) {
            Some(key_id) => format!("roster:{key_id}"),
            None => format!("key:{base64}"),
        },
        None => "unsigned".to_string(),
    };
    let detail = serde_json::json!({
        "observed": "surface",
        "note": "out-of-band commit (not authored via the hub)",
    })
    .to_string();
    let scope = match db.registry_authorization_scope(registry.id).await {
        Ok(scope) => scope,
        Err(err) => {
            tracing::warn!(
                slug = %registry.slug,
                error = %format!("{err:#}"),
                "resolving registry scope for external-commit audit"
            );
            return;
        }
    };
    if let Err(err) = db
        .record_audit(
            "key",
            None,
            &actor_label,
            ACTION,
            &scope,
            None,
            Some(commit_oid_hex),
            None,
            Some(&detail),
        )
        .await
    {
        tracing::warn!(
            slug = %registry.slug,
            error = %format!("{err:#}"),
            "synthesizing external-commit audit row"
        );
    }
}

#[derive(Clone)]
pub(super) struct ReusableReleaseSnapshot {
    pub(super) release: ReleaseRow,
    pub(super) artifacts: ReleaseArtifactSnapshot,
    pub(super) image: Option<ReleaseImageSnapshot>,
}

pub(super) async fn indexed_roster_matches(
    db: &Database,
    registry_id: i64,
    committed_roster: &[(String, String, String)],
) -> Result<bool> {
    let mut indexed = db.list_roster(registry_id).await?;
    let mut committed = committed_roster.to_vec();
    indexed.sort();
    committed.sort();
    Ok(indexed == committed)
}

pub(super) async fn reusable_release_snapshots(
    db: &Database,
    registry_id: i64,
    indexed_placement_id: Option<i64>,
) -> Result<BTreeMap<String, ReusableReleaseSnapshot>> {
    let releases = db
        .list_releases(registry_id)
        .await?
        .into_iter()
        .map(|release| (release.semver.clone(), release))
        .collect::<BTreeMap<_, _>>();
    let mut images = db
        .list_release_image_snapshots(registry_id)
        .await?
        .into_iter()
        .map(|image| (image.release_tag.clone(), image))
        .collect::<BTreeMap<_, _>>();
    if !db.release_browse_projection_complete(registry_id).await? {
        return Ok(BTreeMap::new());
    }
    let (container_tags, mut container_snapshots) = db
        .list_reusable_container_release_snapshots(registry_id, indexed_placement_id)
        .await?;
    let mut reusable = BTreeMap::new();
    for snapshot in db.list_retention_release_snapshots(registry_id).await? {
        let Some(release) = releases.get(&snapshot.tag) else {
            continue;
        };
        if release.tag_oid != snapshot.verified_tag_oid {
            continue;
        }
        let container_release = if container_tags.contains(&snapshot.tag) {
            // A container-bearing release can only be reused when its exact
            // placement-fenced OCI projection was reconstructed from SQL;
            // otherwise fall back to full signed validation.
            let Some(container) = container_snapshots.remove(&snapshot.tag) else {
                continue;
            };
            Some(container)
        } else {
            None
        };
        let image = images.remove(&snapshot.tag);
        if image.as_ref().is_some_and(|image| {
            image.source_commit != release.commit_oid || image.verified_tag_oid != release.tag_oid
        }) {
            continue;
        }

        reusable.insert(
            snapshot.tag.clone(),
            ReusableReleaseSnapshot {
                release: release.clone(),
                artifacts: ReleaseArtifactSnapshot {
                    release_tag: snapshot.tag,
                    source_commit: release.commit_oid.clone(),
                    verified_tag_oid: snapshot.verified_tag_oid,
                    manifest_digest: snapshot.manifest_digest,
                    artifacts: snapshot.artifacts,
                    container_release,
                },
                image,
            },
        );
    }
    Ok(reusable)
}

pub(super) async fn revalidate_reused_release_images(
    db: &Database,
    fetch: &dyn SurfaceFetch,
    publication: Option<&(String, i64)>,
    catalog: &ReleaseImageSnapshot,
    snapshot_leases: &mut Vec<String>,
    scrub_storage: bool,
) -> Result<Vec<aos_hub_db::db::VerifiedRegistryImageObject>> {
    let publication = publication
        .context("reusing a signed image catalog requires an exact current publication")?;

    // Always verify store-backed image cache `.narinfo` AND underlying `nar/...`
    // identities against the current committed publication (skipping canonical
    // schema v3 release-surface direct images, which have no store-backed NARs).
    // When `scrub_storage` is `false`, `verify_system_image_cache_objects`
    // verifies both `.narinfo` and `nar/...` `(sha256, byte_size)` strictly
    // against `registry_publication_objects` in SQL with zero remote ETag probes.
    verify_system_image_cache_objects(
        db,
        fetch,
        Some(publication),
        &catalog.images,
        snapshot_leases,
        scrub_storage,
    )
    .await?;

    let mut expected = BTreeMap::<String, ExpectedImageObject>::new();
    for image in &catalog.images {
        if image.delivery.is_store_backed() {
            continue;
        }
        for (key, hash, size, role) in [
            (
                image.delivery.object_key.as_str(),
                image.delivery.sha256.as_str(),
                image.delivery.byte_size,
                ImageObjectRole::Disk,
            ),
            (
                image
                    .delivery
                    .artifact_contract
                    .document
                    .object_key
                    .as_str(),
                image.delivery.artifact_contract.document.sha256.as_str(),
                image.delivery.artifact_contract.document.byte_size,
                ImageObjectRole::ImageInfo,
            ),
        ] {
            insert_expected_image_artifact(
                &mut expected,
                key,
                ExpectedImageObject {
                    sha256: hash.to_string(),
                    byte_size: i64::try_from(size)
                        .context("signed image object size exceeds database range")?,
                    role,
                },
            )?;
        }
    }

    let verified = verify_published_system_image_objects(
        db,
        fetch,
        &publication.0,
        publication.1,
        &expected,
        scrub_storage,
    )
    .await?;
    tracing::debug!(
        release = %catalog.release_tag,
        objects = verified.len(),
        scrub_storage,
        "revalidated reusable release image objects against publication evidence"
    );
    Ok(verified)
}

/// Fetches the served public release record for a verified release, if any.
///
/// The record lives beside the release manifest under the delegated TUF role
/// for its class; the class is not known here, so each role path is probed.
/// The document is checked for internal consistency and for naming this exact
/// release and registry, then retained as fetched. Its signed qualification
/// envelope is verified against the deployment's qualification keys when the
/// release page reads it, so a stored record never renders unverified.
pub(super) async fn fetch_release_record(
    fetch: &dyn SurfaceFetch,
    version: &str,
    registry_name: &str,
) -> Result<Option<String>> {
    for class in [
        aos_release_format::plan::ReleaseClass::Stable,
        aos_release_format::plan::ReleaseClass::Candidate,
        aos_release_format::plan::ReleaseClass::Edge,
    ] {
        let path = aos_release_format::record::record_path(class, version);
        let Some(bytes) = fetch.fetch(&path).await? else {
            continue;
        };
        let record: aos_release_format::record::ReleaseRecordV1 =
            match aos_release_format::canonical::from_slice(&bytes, "release record") {
                Ok(record) => record,
                Err(error) => {
                    tracing::warn!(%path, "ignoring malformed release record: {error:#}");
                    return Ok(None);
                }
            };
        if record.validate().is_err()
            || record.version != version
            || record.registry != registry_name
            || aos_release_format::tuf::TufRole::for_release(record.release_class)
                != aos_release_format::tuf::TufRole::for_release(class)
        {
            tracing::warn!(%path, "ignoring release record that does not describe this release");
            return Ok(None);
        }
        return Ok(Some(
            String::from_utf8(bytes).context("release record is not UTF-8")?,
        ));
    }
    Ok(None)
}
