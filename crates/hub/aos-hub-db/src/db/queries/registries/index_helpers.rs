//! Index helpers in the registries capability.

use super::*;

// Field declaration order is strictly alphabetical so streaming serialization
// via `json_sha256_hex` (`serde_json::to_writer`) emits bytes identical to
// `serde_json::json!({...})` without allocating a `serde_json::Value` map per
// catalog artifact.
#[derive(serde::Serialize)]
struct CatalogArtifactDigestInput<'a> {
    artifact_kind: &'a str,
    package_name: &'a str,
    package_version: &'a str,
    platform: &'a str,
    store_hash: &'a str,
    store_path: &'a str,
}

fn artifact_sort_key(artifact: &ReleaseSnapshotArtifact) -> (&str, &str, &str, &str, &str, &str) {
    (
        &artifact.package_name,
        &artifact.package_version,
        &artifact.platform,
        &artifact.artifact_kind,
        &artifact.store_path,
        &artifact.store_hash,
    )
}

impl Database {
    pub(in crate::db) async fn apply_snapshot_transaction(
        &self,
        registry_id: i64,
        snapshot: &IndexSnapshot,
        indexed_placement_id: Option<i64>,
        image_presence: Option<(&[VerifiedRegistryImageObject], i64)>,
    ) -> Result<()> {
        self.apply_snapshot_transaction_with_options(
            registry_id,
            snapshot,
            indexed_placement_id,
            image_presence,
            &RegistryIndexInstallFence::default(),
            None,
        )
        .await
    }

    pub(in crate::db) async fn apply_snapshot_transaction_with_options(
        &self,
        registry_id: i64,
        snapshot: &IndexSnapshot,
        indexed_placement_id: Option<i64>,
        image_presence: Option<(&[VerifiedRegistryImageObject], i64)>,
        install_fence: &RegistryIndexInstallFence,
        roster_version: Option<u64>,
    ) -> Result<()> {
        match (
            &snapshot.public_catalog_commit,
            &snapshot.public_catalog_release,
        ) {
            (None, None) => {}
            (Some(commit), Some(tag))
                if snapshot
                    .releases
                    .iter()
                    .any(|release| release.semver == *tag && release.commit_oid == *commit) => {}
            _ => bail!("public catalog selection is not a verified release in this snapshot"),
        }

        self.assert_registry_index_mutation_source(registry_id, indexed_placement_id)
            .await?;
        let existing_index_generation = match install_fence.expected_generation {
            Some(expected) => expected,
            None => self
                .index_status(registry_id)
                .await?
                .map(|status| status.generation),
        };
        let (install_pre_guards, install_post_pins) =
            Self::registry_index_install_fence_statements(
                registry_id,
                existing_index_generation,
                install_fence,
                snapshot.refs_digest.as_deref(),
                (!snapshot.commit.is_empty()).then_some(snapshot.commit.as_str()),
                true,
            )?;
        let effective_roster_version = roster_version.or(snapshot.roster_version);
        let roster_floor_stmts = self
            .key_roster_floor_guard_statements(
                registry_id,
                &snapshot.roster,
                effective_roster_version,
            )
            .await?;
        let registry = self
            .registry_by_id(registry_id)
            .await?
            .context("indexed registry does not exist")?;
        let existing_releases: std::collections::BTreeMap<String, (String, String)> = self
            .backend
            .query(
                "SELECT semver, tag_oid, commit_oid FROM releases WHERE registry_id = ?1",
                &vals![registry_id],
            )
            .await?
            .into_iter()
            .map(|row| {
                Ok((
                    row.get::<String>(0)?,
                    (row.get::<String>(1)?, row.get::<String>(2)?),
                ))
            })
            .collect::<Result<_>>()?;
        let prior_releases: std::collections::HashSet<&str> = if registry.org_id.is_some() {
            existing_releases.keys().map(String::as_str).collect()
        } else {
            std::collections::HashSet::new()
        };
        let indexed_at = unix_now();
        let index_digest = index_snapshot_digest(snapshot)?;
        let had_container_admin_projections = self
            .backend
            .query_opt(
                "SELECT 1 FROM oci_release_provenance
                 WHERE registry_id = ?1 LIMIT 1",
                &vals![registry_id],
            )
            .await?
            .is_some();
        let has_container_admin_projections = snapshot
            .release_artifact_snapshots
            .iter()
            .any(|release| release.container_release.is_some());
        // An unchanged rewrite keeps the OCI mutation epoch, so the periodic
        // re-index does not invalidate provider inventories and GC plans.
        let unchanged_projection_epoch =
            if had_container_admin_projections || has_container_admin_projections {
                self.unchanged_container_release_projection_epoch(registry_id, snapshot)
                    .await?
            } else {
                None
            };
        // Assign surrogate ids client-side so the whole snapshot is one
        // self-contained batch (HubDb has no mid-batch `last_insert_rowid`). The
        // bases are read once before the batch; the indexer runs sequentially
        // per registry (main.rs), so no concurrent writer collides on them, and
        // assigning ids in insertion order preserves the `MAX(package_versions
        // .id)` "latest version" ordering the read path relies on. Leaf tables
        // (version_platforms, releases) keep implicit autoincrement — nothing
        // reads their id back.
        let mut next_package = self.max_id("packages").await?;
        let mut next_version = self.max_id("package_versions").await?;
        let mut next_channel = self.max_id("channels").await?;
        let mut image_roots: std::collections::BTreeMap<(String, String, String), (String, i64)> =
            std::collections::BTreeMap::new();

        let mut stmts: Vec<Statement> = Vec::new();
        for table in [
            "package_documentation",
            "packages",
            "key_rosters",
            "registry_cache_stack_entries",
        ] {
            stmts.push(Statement::new(
                format!("DELETE FROM {table} WHERE registry_id = ?1"),
                vals![registry_id].to_vec(),
            ));
        }
        stmts.push(Statement::new(
            "DELETE FROM registry_image_roots WHERE registry_id = ?1",
            vals![registry_id].to_vec(),
        ));
        stmts.push(Statement::new(
            "DELETE FROM registry_system_images WHERE registry_id = ?1",
            vals![registry_id].to_vec(),
        ));
        stmts.push(Statement::new(
            "DELETE FROM oci_release_provenance WHERE registry_id = ?1",
            vals![registry_id].to_vec(),
        ));
        stmts.push(Statement::new(
            "DELETE FROM oci_release_roots WHERE registry_id = ?1",
            vals![registry_id].to_vec(),
        ));
        // Presence is placement-local evidence. Re-indexing one authoritative
        // placement invalidates only that placement's prior observations;
        // independently verified replicas remain usable.
        stmts.push(Statement::new(
            "DELETE FROM object_placements
             WHERE registry_id = ?1 AND surface_object_id IN (
               SELECT id FROM surface_objects
               WHERE registry_id = ?1 AND object_key LIKE 'images/sha256/%')
               AND (CAST(?2 AS BIGINT) IS NULL OR placement_id = ?2)",
            vals![registry_id, indexed_placement_id].to_vec(),
        ));
        stmts.push(Statement::new(
            "DELETE FROM registry_catalog_artifacts
             WHERE registry_id = ?1 AND source_revision = ?2",
            vals![registry_id, snapshot.commit].to_vec(),
        ));

        let mut package_rows = Vec::new();
        let mut version_rows = Vec::new();
        let mut platform_rows = Vec::new();
        let mut catalog_rows = Vec::new();
        for package in &snapshot.packages {
            next_package += 1;
            let package_id = next_package;
            package_rows.push(vals![
                package_id,
                registry_id,
                package.package.name,
                package.package.description,
                package.package.homepage,
                package.package.license,
                package.package.maintainer,
                package.package.sysroot,
            ]);
            for version in &package.versions {
                next_version += 1;
                let version_id = next_version;
                version_rows.push(vals![
                    version_id,
                    package_id,
                    version.version,
                    version.previous
                ]);
                for (platform, entry) in &version.platforms {
                    let images_json = if entry.images.is_empty() {
                        "[]".to_string()
                    } else {
                        let images = entry
                            .images
                            .iter()
                            .map(|i| {
                                serde_json::json!({
                                    "format": i.format,
                                    "store_path": i.store_path,
                                    "nar_hash": i.nar_hash,
                                    "nar_size": i.nar_size,
                                    "delivery": i.delivery,
                                })
                            })
                            .collect::<Vec<_>>();
                        serde_json::Value::Array(images).to_string()
                    };
                    platform_rows.push(vals![
                        version_id,
                        platform,
                        entry.store_path,
                        entry.nar_hash,
                        entry.nar_size,
                        entry.closure_size,
                        serde_json::to_string(&entry.references)?,
                        images_json,
                        entry.source_drv,
                    ]);
                    let mut catalog_artifacts = vec![("output", entry.store_path.as_str())];
                    catalog_artifacts.extend(entry.named_outputs.values().flat_map(|output| {
                        std::iter::once(("output", output.store_path.as_str())).chain(
                            output
                                .deployment
                                .iter()
                                .map(|deployment| ("output", deployment.store_path.as_str())),
                        )
                    }));
                    if !entry.source_drv.is_empty() {
                        catalog_artifacts.push(("source_derivation", entry.source_drv.as_str()));
                    }
                    for image in &entry.images {
                        catalog_artifacts.push(("image", image.store_path.as_str()));
                        if image.delivery.is_store_backed() {
                            catalog_artifacts.push((
                                "image",
                                image
                                    .delivery
                                    .artifact_contract
                                    .document
                                    .store_path
                                    .as_str(),
                            ));
                            if let Some(payload) = &image.delivery.artifact_contract.artifacts {
                                catalog_artifacts.push(("image", payload.store_path.as_str()));
                            }
                        }
                    }
                    for artifact in [
                        &entry.deployment,
                        &entry.module_documentation,
                        &entry.qualification,
                    ]
                    .into_iter()
                    .flatten()
                    {
                        catalog_artifacts.push(("output", artifact.store_path.as_str()));
                    }
                    let mut catalog_artifacts_by_identity =
                        std::collections::BTreeMap::<(String, String), String>::new();
                    for (artifact_kind, store_path) in catalog_artifacts {
                        let store_hash = store_hash_component(store_path);
                        let identity = (artifact_kind.to_string(), store_hash.clone());
                        if let Some(existing_store_path) =
                            catalog_artifacts_by_identity.get(&identity)
                        {
                            if existing_store_path != store_path {
                                bail!(
                                    "catalog artifact kind '{}' and store hash '{}' name both '{}' and '{}'",
                                    artifact_kind,
                                    store_hash,
                                    existing_store_path,
                                    store_path
                                );
                            }
                            continue;
                        }
                        catalog_artifacts_by_identity.insert(identity, store_path.to_string());
                    }
                    for ((artifact_kind, store_hash), store_path) in catalog_artifacts_by_identity {
                        let metadata_digest = json_sha256_hex(&CatalogArtifactDigestInput {
                            artifact_kind: &artifact_kind,
                            package_name: &package.package.name,
                            package_version: &version.version,
                            platform,
                            store_hash: &store_hash,
                            store_path: &store_path,
                        })?;
                        catalog_rows.push(vals![
                            registry_id,
                            snapshot.commit,
                            package.package.name,
                            version.version,
                            platform,
                            artifact_kind,
                            store_path,
                            store_hash,
                            metadata_digest
                        ]);
                    }
                }
            }
        }
        // The statements own each row's parameters. Move rows directly into
        // parameter vectors without cloning or retaining a second copy.
        extend_multirow_insert_owned(
            &mut stmts,
            "INSERT INTO packages
             (id, registry_id, name, description, homepage, license, maintainer, sysroot)",
            package_rows,
            "",
        )?;

        extend_multirow_insert_owned(
            &mut stmts,
            "INSERT INTO package_versions (id, package_id, version, previous)",
            version_rows,
            "",
        )?;
        extend_multirow_insert_owned(
            &mut stmts,
            "INSERT INTO version_platforms
             (version_id, platform, store_path, nar_hash, nar_size,
              closure_size, refs, images, source_drv)",
            platform_rows,
            "",
        )?;
        extend_multirow_insert_owned(
            &mut stmts,
            "INSERT INTO registry_catalog_artifacts
             (registry_id, source_revision, package_name, package_version,
              platform, artifact_kind, store_path, store_hash, metadata_digest)",
            catalog_rows,
            "",
        )?;

        let mut release_rows: Vec<Vec<Value>> = Vec::with_capacity(snapshot.releases.len());
        let mut release_row_index: std::collections::BTreeMap<&str, usize> =
            std::collections::BTreeMap::new();
        for release in &snapshot.releases {
            if let Some((existing_tag_oid, existing_commit_oid)) =
                existing_releases.get(&release.semver)
                && (existing_tag_oid != &release.tag_oid
                    || existing_commit_oid != &release.commit_oid)
            {
                bail!(
                    "release '{}' changed stable tag/commit identity",
                    release.semver
                );
            }
            let row = vals![
                registry_id,
                release.semver,
                release.tag_oid,
                release.commit_oid,
                release.signer,
                release.tagged_at,
                release.pack_present,
            ];
            // Deduplicate by semver within one multi-row upsert so PostgreSQL
            // `ON CONFLICT DO UPDATE` never targets the same row twice.
            if let Some(&index) = release_row_index.get(release.semver.as_str()) {
                release_rows[index] = row;
            } else {
                release_row_index.insert(release.semver.as_str(), release_rows.len());
                release_rows.push(row);
            }
        }
        extend_multirow_insert_owned(
            &mut stmts,
            "INSERT INTO releases
             (registry_id, semver, tag_oid, commit_oid, signer, tagged_at, pack_present)",
            release_rows,
            " ON CONFLICT(registry_id, semver) DO UPDATE SET
               signer = excluded.signer, tagged_at = excluded.tagged_at,
               pack_present = excluded.pack_present",
        )?;

        let image_object_keys: Vec<String> = snapshot
            .release_images
            .iter()
            .flat_map(|catalog| &catalog.images)
            .filter(|image| !image.delivery.is_store_backed())
            .flat_map(|image| {
                [
                    image.delivery.object_key.clone(),
                    image.delivery.artifact_contract.document.object_key.clone(),
                ]
            })
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect();
        let mut existing_image_objects: std::collections::BTreeMap<
            String,
            (String, Option<String>, Option<i64>),
        > = std::collections::BTreeMap::new();
        for chunk in image_object_keys.chunks(SNAPSHOT_MAX_BOUND_PARAMETERS - 1) {
            let placeholders = (0..chunk.len())
                .map(|index| format!("?{}", index + 2))
                .collect::<Vec<_>>()
                .join(", ");
            let mut params = vals![registry_id];
            for key in chunk {
                params.push(Value::Text(key.clone()));
            }
            let rows = self
                .backend
                .query(
                    &format!(
                        "SELECT object_key, object_kind, content_hash, size
                         FROM surface_objects
                         WHERE registry_id = ?1 AND object_key IN ({placeholders})"
                    ),
                    &params,
                )
                .await?;
            for row in rows {
                existing_image_objects.insert(row.get(0)?, (row.get(1)?, row.get(2)?, row.get(3)?));
            }
        }

        let mut image_catalog_rows = std::collections::BTreeSet::new();
        let mut seen_surface_objects: std::collections::BTreeMap<String, (String, i64)> =
            std::collections::BTreeMap::new();
        let mut surface_object_rows = Vec::new();
        let mut system_image_rows = Vec::new();
        for catalog in &snapshot.release_images {
            let release = snapshot
                .releases
                .iter()
                .find(|release| release.semver == catalog.release_tag)
                .with_context(|| {
                    format!(
                        "image catalog references unknown release '{}'",
                        catalog.release_tag
                    )
                })?;
            if release.commit_oid != catalog.source_commit
                || release.tag_oid != catalog.verified_tag_oid
            {
                bail!(
                    "image catalog for release '{}' is not bound to its exact verified tag identity",
                    catalog.release_tag
                );
            }
            if catalog.catalog_digest.len() != 64
                || !catalog
                    .catalog_digest
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            {
                bail!("image catalog digest is not lowercase SHA-256");
            }
            for image in &catalog.images {
                if image.release != catalog.release_tag {
                    bail!(
                        "image release '{}' does not match signed tag '{}'",
                        image.release,
                        catalog.release_tag
                    );
                }
                image
                    .delivery
                    .validate(&image.format, &image.release, &image.platform)?;
                let row_identity = (
                    catalog.release_tag.clone(),
                    image.package.clone(),
                    image.platform.clone(),
                    image.format.clone(),
                );
                if !image_catalog_rows.insert(row_identity) {
                    bail!(
                        "signed release '{}' repeats image {}/{}/{}",
                        catalog.release_tag,
                        image.package,
                        image.platform,
                        image.format
                    );
                }
                if !image.delivery.is_store_backed() {
                    for (role, key, hash, size) in [
                        (
                            "disk",
                            image.delivery.object_key.as_str(),
                            image.delivery.sha256.as_str(),
                            image.delivery.byte_size,
                        ),
                        (
                            "image_info",
                            image
                                .delivery
                                .artifact_contract
                                .document
                                .object_key
                                .as_str(),
                            image.delivery.artifact_contract.document.sha256.as_str(),
                            image.delivery.artifact_contract.document.byte_size,
                        ),
                    ] {
                        let size = i64::try_from(size)
                            .context("signed image object size exceeds database range")?;
                        if let Some((object_kind, content_hash, existing_size)) =
                            existing_image_objects.get(key)
                            && (object_kind != "immutable"
                                || content_hash.as_deref() != Some(hash)
                                || *existing_size != Some(size))
                        {
                            bail!(
                                "signed image object key '{}' conflicts with existing surface identity",
                                key
                            );
                        }
                        match seen_surface_objects.entry(key.to_string()) {
                            std::collections::btree_map::Entry::Vacant(entry) => {
                                entry.insert((hash.to_string(), size));
                                surface_object_rows.push(vals![
                                    registry_id,
                                    Value::Null,
                                    key,
                                    "immutable",
                                    sha2::Sha256::digest(key.as_bytes()).to_vec(),
                                    hash,
                                    size,
                                    Value::Null,
                                    indexed_at,
                                    indexed_at
                                ]);
                            }
                            std::collections::btree_map::Entry::Occupied(entry) => {
                                if entry.get() != &(hash.to_string(), size) {
                                    bail!(
                                        "signed image object key '{}' has conflicting identities within snapshot",
                                        key
                                    );
                                }
                            }
                        }
                        match image_roots.entry((
                            catalog.release_tag.clone(),
                            key.to_string(),
                            role.to_string(),
                        )) {
                            std::collections::btree_map::Entry::Vacant(entry) => {
                                entry.insert((hash.to_string(), size));
                            }
                            std::collections::btree_map::Entry::Occupied(entry) => {
                                if entry.get() != &(hash.to_string(), size) {
                                    bail!(
                                        "signed image root '{}' for release '{}' has conflicting identities",
                                        key,
                                        catalog.release_tag
                                    );
                                }
                            }
                        }
                    }
                }
                system_image_rows.push(vals![
                    registry_id,
                    catalog.release_tag,
                    catalog.source_commit,
                    catalog.verified_tag_oid,
                    catalog.catalog_digest,
                    image.package,
                    image.platform,
                    image.format,
                    encode_stored_system_image(image)?,
                ]);
            }
        }
        extend_multirow_insert_owned(
            &mut stmts,
            "INSERT INTO surface_objects
             (registry_id, cache_id, object_key, object_kind,
              partition_key, content_hash, size,
              mutable_publication_id, created_at, updated_at)",
            surface_object_rows,
            " ON CONFLICT(registry_id, object_key) DO NOTHING",
        )?;
        extend_multirow_insert_owned(
            &mut stmts,
            "INSERT INTO registry_system_images
             (registry_id, release, source_commit, verified_tag_oid,
              catalog_digest, package_name, platform, format, delivery)",
            system_image_rows,
            "",
        )?;

        for ((release, object_key, role), (expected_hash, expected_size)) in image_roots {
            stmts.push(Statement::new(
                "INSERT INTO registry_image_roots
                 (registry_id, release, surface_object_id, object_role,
                  expected_hash, expected_size)
                 SELECT ?1, ?2, object.id, ?6, ?4, ?5
                 FROM surface_objects object
                 JOIN releases rel ON rel.registry_id = object.registry_id
                   AND rel.semver = ?2
                 WHERE object.registry_id = ?1 AND object.object_key = ?3
                   AND object.object_kind = 'immutable'
                   AND object.lifecycle_state = 'active'
                   AND object.content_hash = ?4 AND object.size = ?5",
                vals![
                    registry_id,
                    release,
                    object_key,
                    expected_hash,
                    expected_size,
                    role
                ]
                .to_vec(),
            ));
        }

        let existing_complete_snapshots: std::collections::BTreeMap<
            String,
            (String, String, String, String, i64),
        > = if snapshot.release_artifact_snapshots.is_empty() {
            std::collections::BTreeMap::new()
        } else {
            self.backend
                .query(
                    "SELECT rel.semver, ras.source_commit, ras.verified_tag_oid,
                            ras.manifest_digest, ras.state, ras.actual_artifact_count
                     FROM releases rel
                     JOIN release_artifact_snapshot_heads head
                       ON head.release_id = rel.id AND head.registry_id = rel.registry_id
                     JOIN release_artifact_snapshots ras
                       ON ras.snapshot_id = head.complete_artifact_snapshot_id
                      AND ras.release_id = head.release_id
                      AND ras.registry_id = head.registry_id
                     WHERE rel.registry_id = ?1",
                    &vals![registry_id],
                )
                .await?
                .into_iter()
                .map(|row| {
                    Ok((
                        row.get::<String>(0)?,
                        (
                            row.get::<String>(1)?,
                            row.get::<String>(2)?,
                            row.get::<String>(3)?,
                            row.get::<String>(4)?,
                            row.get::<i64>(5)?,
                        ),
                    ))
                })
                .collect::<Result<_>>()?
        };

        for release_snapshot in &snapshot.release_artifact_snapshots {
            if !release_snapshot
                .artifacts
                .windows(2)
                .all(|pair| artifact_sort_key(&pair[0]) < artifact_sort_key(&pair[1]))
            {
                bail!("release artifact snapshot must be canonically sorted and deduplicated");
            }
            let computed_manifest_digest = json_sha256_hex(&release_snapshot.artifacts)?;
            if computed_manifest_digest != release_snapshot.manifest_digest {
                bail!("release artifact snapshot manifest digest does not match its artifacts");
            }
            let expected_count = i64::try_from(release_snapshot.artifacts.len())
                .context("release artifact snapshot is too large")?;
            // Snapshot rows own registry-local release membership, even when
            // two registries publish byte-identical signed releases.
            if let Some((
                existing_commit,
                existing_tag_oid,
                existing_manifest_digest,
                existing_state,
                existing_count,
            )) = existing_complete_snapshots.get(&release_snapshot.release_tag)
            {
                if existing_commit != &release_snapshot.source_commit
                    || existing_tag_oid != &release_snapshot.verified_tag_oid
                    || existing_manifest_digest != &release_snapshot.manifest_digest
                    || existing_state != "complete"
                    || *existing_count != expected_count
                {
                    bail!(
                        "release '{}' already owns a different terminal artifact snapshot",
                        release_snapshot.release_tag
                    );
                }
                // Complete artifact snapshots are immutable and already pinned
                // in `release_artifact_snapshot_heads`; skip redundant no-op
                // inserts and per-artifact hashing while retaining any legacy ID.
                continue;
            }
            let snapshot_id = hex::encode(sha2::Sha256::digest(
                format!(
                    "{registry_id}\0{}\0{}\0{}\0{}",
                    release_snapshot.release_tag,
                    release_snapshot.verified_tag_oid,
                    release_snapshot.source_commit,
                    release_snapshot.manifest_digest
                )
                .as_bytes(),
            ));
            let snapshot_started_at = unix_now();
            stmts.push(Statement::new(
                "INSERT INTO release_artifact_snapshots
                 (snapshot_id, release_id, registry_id, source_commit,
                  verified_tag_oid, verification_record_id, manifest_digest,
                  state, expected_artifact_count, actual_artifact_count,
                  started_at, completed_at)
                 SELECT ?1, rel.id, rel.registry_id, ?3, ?4, ?4, NULL,
                        'building', ?5, 0, ?7, NULL
                 FROM releases rel
                 WHERE rel.registry_id = ?2 AND rel.semver = ?6
                   AND rel.commit_oid = ?3 AND rel.tag_oid = ?4
                 ON CONFLICT DO NOTHING",
                vals![
                    snapshot_id,
                    registry_id,
                    release_snapshot.source_commit,
                    release_snapshot.verified_tag_oid,
                    expected_count,
                    release_snapshot.release_tag,
                    snapshot_started_at,
                ]
                .to_vec(),
            ));
            let mut artifact_rows = Vec::with_capacity(release_snapshot.artifacts.len());
            for artifact in &release_snapshot.artifacts {
                let metadata_digest = json_sha256_hex(artifact)?;
                artifact_rows.push(vals![
                    artifact.package_name,
                    artifact.package_version,
                    artifact.platform,
                    artifact.artifact_kind,
                    artifact.store_path,
                    artifact.store_hash,
                    metadata_digest,
                ]);
            }
            extend_release_artifact_inserts(&mut stmts, &snapshot_id, artifact_rows)?;
            stmts.push(Statement::new(
                "UPDATE release_artifact_snapshots
                 SET actual_artifact_count = (SELECT COUNT(*)
                       FROM release_artifacts artifact
                       WHERE artifact.snapshot_id = release_artifact_snapshots.snapshot_id),
                     manifest_digest = ?2, state = 'complete', complete_slot = 1,
                     completed_at = ?3
                 WHERE snapshot_id = ?1 AND state = 'building'
                   AND expected_artifact_count = (SELECT COUNT(*)
                       FROM release_artifacts artifact
                       WHERE artifact.snapshot_id = release_artifact_snapshots.snapshot_id)",
                vals![
                    snapshot_id,
                    release_snapshot.manifest_digest,
                    snapshot_started_at
                ]
                .to_vec(),
            ));
            stmts.push(Statement::new(
                "INSERT INTO release_artifact_snapshot_heads
                 (release_id, registry_id, complete_artifact_snapshot_id,
                  resource_version, updated_at)
                 SELECT release_id, registry_id, snapshot_id, 1, ?2
                 FROM release_artifact_snapshots
                 WHERE snapshot_id = ?1 AND state = 'complete'
                 ON CONFLICT(release_id) DO UPDATE SET
                   complete_artifact_snapshot_id = excluded.complete_artifact_snapshot_id,
                   resource_version = release_artifact_snapshot_heads.resource_version + 1,
                   updated_at = excluded.updated_at",
                vals![snapshot_id, snapshot_started_at].to_vec(),
            ));
        }

        // Preserve ledger-advanced channels recorded in
        // `release_channel_advances` or `release_direct_channel_advances`
        // so an indexer snapshot that omits them or carries a null frontier
        // cannot deactivate or rewind an authorized channel advance.
        stmts.push(Statement::new(
            "UPDATE channels SET active = 0
             WHERE registry_id = ?1
               AND NOT EXISTS (
                 SELECT 1 FROM release_channel_advances advance
                 WHERE advance.registry_id = channels.registry_id
                   AND advance.channel = channels.name
               )
               AND NOT EXISTS (
                 SELECT 1 FROM release_direct_channel_advances direct_advance
                 WHERE direct_advance.registry_id = channels.registry_id
                   AND direct_advance.channel = channels.name
               )",
            vals![registry_id].to_vec(),
        ));
        let existing_channels: std::collections::BTreeMap<String, i64> =
            if snapshot.channels.is_empty() {
                std::collections::BTreeMap::new()
            } else {
                self.backend
                    .query(
                        "SELECT name, id FROM channels WHERE registry_id = ?1",
                        &vals![registry_id],
                    )
                    .await?
                    .into_iter()
                    .map(|row| Ok((row.get::<String>(0)?, row.get::<i64>(1)?)))
                    .collect::<Result<_>>()?
            };
        let advanced_channels: std::collections::BTreeSet<String> =
            if snapshot.channels.iter().any(|c| c.frontier.is_none()) {
                self.backend
                    .query(
                        "SELECT DISTINCT channel FROM release_channel_advances
                         WHERE registry_id = ?1
                         UNION
                         SELECT DISTINCT channel FROM release_direct_channel_advances
                         WHERE registry_id = ?1",
                        &vals![registry_id],
                    )
                    .await?
                    .into_iter()
                    .map(|row| row.get::<String>(0))
                    .collect::<Result<_>>()?
            } else {
                std::collections::BTreeSet::new()
            };
        for channel in &snapshot.channels {
            if channel.frontier.is_none() && advanced_channels.contains(&channel.name) {
                continue;
            }
            let channel_id = if let Some(&id) = existing_channels.get(&channel.name) {
                id
            } else {
                next_channel += 1;
                next_channel
            };
            stmts.push(Statement::new(
                "INSERT INTO channels (id, registry_id, name, frontier, active)
                 VALUES (?1, ?2, ?3, ?4, 1)
                 ON CONFLICT(registry_id, name) DO UPDATE SET
                   frontier = excluded.frontier, active = 1",
                vals![channel_id, registry_id, channel.name, channel.frontier].to_vec(),
            ));
            stmts.push(Statement::new(
                "DELETE FROM channel_partitions WHERE channel_id = ?1",
                vals![channel_id].to_vec(),
            ));
            let partition_rows = channel
                .partitions
                .iter()
                .enumerate()
                .filter_map(|(bucket, release)| {
                    release
                        .as_ref()
                        .map(|release| vals![channel_id, bucket as i64, release])
                })
                .collect::<Vec<_>>();
            extend_multirow_insert_owned(
                &mut stmts,
                "INSERT INTO channel_partitions (channel_id, bucket, release)",
                partition_rows,
                "",
            )?;
        }

        let roster_rows = snapshot
            .roster
            .iter()
            .map(|(key_id, public_key, status)| vals![registry_id, key_id, public_key, status])
            .collect::<Vec<_>>();
        extend_multirow_insert_owned(
            &mut stmts,
            "INSERT INTO key_rosters (registry_id, key_id, public_key, status)",
            roster_rows,
            "",
        )?;
        let mut mirror_group_by_url = std::collections::BTreeMap::new();
        if let Some(stack_json) = snapshot.cache_stack.as_deref() {
            let stack = aos_registry_format::stack::StackNode::from_json(stack_json)?;
            for group in stack.mirror_groups() {
                let digest =
                    hex::encode(sha2::Sha256::digest(serde_json::to_vec(&group)?.as_slice()));
                for url in group {
                    mirror_group_by_url
                        .entry(url)
                        .or_insert_with(|| format!("mirror:{digest}"));
                }
            }
        }
        for (index, (url, priority)) in snapshot.caches.iter().enumerate() {
            let managed = self
                .backend
                .query_opt(
                    "SELECT i.cache_id, i.route_id,
                     i.route_configuration_generation, i.route_configuration_digest
                     FROM consumer_cache_publication_intents i
                     JOIN change_requests cs ON cs.change_id = i.change_id
                     WHERE i.registry_id = ?1 AND i.committed_url = ?2
                       AND cs.status = 'applied'
                     ORDER BY cs.applied_at DESC, i.change_id DESC LIMIT 1",
                    &vals![registry_id, url],
                )
                .await?;
            let (cache_id, route_id, generation, digest): (
                Option<i64>,
                Option<String>,
                Option<i64>,
                Option<String>,
            ) = match managed {
                Some(row) => (row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?),
                None => (None, None, None, None),
            };
            stmts.push(Statement::new(
                "INSERT INTO registry_cache_stack_entries
                 (registry_id, stack_path, committed_url, resolved_priority,
                  mirror_group_id, cache_id, route_id,
                  route_configuration_generation, route_configuration_digest,
                  indexed_commit)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                vals![
                    registry_id,
                    format!("entry:{index}"),
                    url,
                    i64::from(*priority),
                    mirror_group_by_url.get(url).cloned(),
                    cache_id,
                    route_id,
                    generation,
                    digest,
                    snapshot.commit,
                ]
                .to_vec(),
            ));
        }

        // CAS-update `registry_index` against the generation observed before
        // building this snapshot so a slow indexer cannot overwrite a newer
        // index commit.
        let index_cas_stmt = match existing_index_generation {
            Some(expected_generation) => Statement::new(
                "UPDATE registry_index
                 SET state = 'fresh', error = NULL,
                     last_indexed_commit = ?2,
                     name = ?3, description = ?4, readme = ?5,
                     indexed_at = ?6, refs_digest = ?7, cache_stack = ?8,
                     generation = generation + 1,
                     content_digest = ?9,
                     documentation_projection_generation = 1,
                     support_json = ?10
                 WHERE registry_id = ?1 AND generation = ?11",
                vals![
                    registry_id,
                    snapshot.commit,
                    snapshot.name,
                    snapshot.description,
                    snapshot.readme,
                    indexed_at,
                    snapshot.refs_digest,
                    snapshot.cache_stack,
                    index_digest,
                    snapshot.support,
                    expected_generation,
                ]
                .to_vec(),
            )
            .expecting(1),
            None => Statement::new(
                "INSERT INTO registry_index
                 (registry_id, state, error, last_indexed_commit, name, description, readme,
                  indexed_at, refs_digest, cache_stack, generation, content_digest,
                  documentation_projection_generation, support_json)
                 VALUES (?1, 'fresh', NULL, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 1, ?9, 1, ?10)",
                vals![
                    registry_id,
                    snapshot.commit,
                    snapshot.name,
                    snapshot.description,
                    snapshot.readme,
                    indexed_at,
                    snapshot.refs_digest,
                    snapshot.cache_stack,
                    index_digest,
                    snapshot.support,
                ]
                .to_vec(),
            )
            .expecting(1),
        };
        // Advance cache_gc_state.epoch for any binary cache linked to this
        // registry inside the same transaction so pre-advance GC plans cannot
        // apply and collect objects newly rooted by this index snapshot.
        let gc_epoch_owner = hex::encode(sha2::Sha256::digest(
            format!(
                "aos-hub/registry-index-advance/v1\0{registry_id}\0{}\0{index_digest}\0{indexed_at}",
                snapshot.commit
            )
            .as_bytes(),
        ));
        stmts.push(Statement::new(
            "UPDATE cache_gc_state
             SET epoch = epoch + 1,
                 root_generation = root_generation + 1,
                 epoch_owner_token = ?2,
                 resource_version = resource_version + 1
             WHERE EXISTS (
                 SELECT 1 FROM cache_retention_subscriptions subscription
                 WHERE subscription.cache_id = cache_gc_state.cache_id
                   AND subscription.registry_id = ?1
                   AND subscription.retired_at IS NULL
               )
               OR EXISTS (
                 SELECT 1 FROM registry_cache_stack_entries entry
                 WHERE entry.cache_id = cache_gc_state.cache_id
                   AND entry.registry_id = ?1
               )",
            vals![registry_id, gc_epoch_owner].to_vec(),
        ));
        stmts.push(Statement::new(
            "INSERT INTO registry_public_catalog_heads(registry_id, source_commit, release_tag)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(registry_id) DO UPDATE SET
               source_commit = excluded.source_commit, release_tag = excluded.release_tag",
            vals![
                registry_id,
                snapshot.public_catalog_commit,
                snapshot.public_catalog_release
            ]
            .to_vec(),
        ));
        if registry.org_id.is_some() {
            let event = aos_hub_model::webhook::WebhookEvent::IndexCompleted {
                registry: registry.slug.clone(),
                commit: snapshot.commit.clone(),
                packages: snapshot.packages.len(),
                releases: snapshot.releases.len(),
                channels: snapshot.channels.len(),
                incremental: false,
                at: indexed_at,
            };
            let dedupe_key = serde_json::to_string(&serde_json::json!([
                registry.slug.as_str(),
                snapshot.commit.as_str(),
                index_digest.as_str()
            ]))?;
            stmts.push(Self::operational_webhook_event_insert_statement(
                &registry,
                &event,
                Some(&dedupe_key),
                indexed_at,
            )?);
            for release in &snapshot.releases {
                if prior_releases.contains(release.semver.as_str()) {
                    continue;
                }
                let event = aos_hub_model::webhook::WebhookEvent::ReleasePublished {
                    registry: registry.slug.clone(),
                    semver: release.semver.clone(),
                    commit: release.commit_oid.clone(),
                    at: indexed_at,
                };
                stmts.push(Self::operational_webhook_event_insert_statement(
                    &registry, &event, None, indexed_at,
                )?);
            }
        }
        let mut checked_stmts = vec![Self::registry_index_mutation_guard(
            registry_id,
            indexed_placement_id,
        )];
        checked_stmts.extend(install_pre_guards);
        checked_stmts.push(index_cas_stmt);
        checked_stmts.extend(install_post_pins);
        checked_stmts.extend(roster_floor_stmts);
        if had_container_admin_projections || has_container_admin_projections {
            // Lock and advance oci_registry_state before deleting or inserting
            // any container-release projection rows so OCI GC apply and
            // purge-fence acquisition serialize on the same row.
            checked_stmts.extend([
                Statement::new(
                    "INSERT INTO oci_registry_state
                       (registry_id, mutation_epoch, charged_bytes,
                        charged_objects, updated_at)
                     SELECT ?1, 0, 0, 0, ?2
                     WHERE EXISTS (SELECT 1 FROM registries WHERE id = ?1)
                     ON CONFLICT(registry_id) DO NOTHING",
                    vals![registry_id, indexed_at],
                )
                .unchecked(),
                oci_release_projection::container_release_projection_epoch_statement(
                    registry_id,
                    indexed_at,
                    unchanged_projection_epoch,
                ),
            ]);
        }
        checked_stmts.extend(stmts.into_iter().map(Statement::unchecked));
        if has_container_admin_projections && self.oci_catalog_retired(registry_id).await? {
            bail!("registry OCI catalog is retired; container releases cannot be re-projected");
        }
        for release in &snapshot.release_artifact_snapshots {
            if let Some(root) = &release.container_release {
                let placement_id = indexed_placement_id
                    .context("signed container release requires an exact indexed placement")?;
                checked_stmts.extend(oci_release_root_statements(
                    registry_id,
                    release,
                    root,
                    placement_id,
                    indexed_at,
                )?);
            }
        }
        if let Some((objects, observed_at)) = image_presence {
            let placement_id = indexed_placement_id
                .context("signed image presence requires an exact indexed placement")?;
            checked_stmts.extend(Self::registry_image_presence_statements(
                registry_id,
                placement_id,
                objects,
                observed_at,
            )?);
        }
        checked_stmts.extend(
            self.channel_floor_guard_statements(registry_id, &snapshot.channels)
                .await?,
        );
        self.backend.checked_batch(&checked_stmts).await?;
        if !snapshot.releases.is_empty() {
            let committed_releases: std::collections::BTreeMap<String, (String, String)> = self
                .backend
                .query(
                    "SELECT semver, tag_oid, commit_oid FROM releases WHERE registry_id = ?1",
                    &vals![registry_id],
                )
                .await?
                .into_iter()
                .map(|row| {
                    Ok((
                        row.get::<String>(0)?,
                        (row.get::<String>(1)?, row.get::<String>(2)?),
                    ))
                })
                .collect::<Result<_>>()?;
            for release in &snapshot.releases {
                if committed_releases.get(&release.semver)
                    != Some(&(release.tag_oid.clone(), release.commit_oid.clone()))
                {
                    bail!(
                        "release '{}' stable identity changed during snapshot application",
                        release.semver
                    );
                }
            }
        }
        Ok(())
    }

    pub(in crate::db) async fn assert_registry_index_mutation_source(
        &self,
        registry_id: i64,
        indexed_placement_id: Option<i64>,
    ) -> Result<()> {
        if self
            .registry_has_writing_pointers_publication(registry_id)
            .await?
        {
            bail!("registry index mutation is blocked by a publication writing pointers");
        }
        let allowed = match indexed_placement_id {
            Some(placement_id) => {
                self.reconciled_surface_reader(SurfaceTarget::Registry(registry_id))
                    .await?
                    .id
                    == placement_id
            }
            None => {
                let row = self
                    .backend
                    .query_opt(
                        "SELECT COUNT(*) FROM surface_placements
                     WHERE registry_id = ?1 AND desired_state <> 'offline'",
                        &vals![registry_id],
                    )
                    .await?
                    .context("registry placement count disappeared")?;
                row.get::<i64>(0)? <= 1
            }
        };
        if !allowed {
            bail!("registry index mutation requires the authoritative placement");
        }
        Ok(())
    }

    /// Builds atomic build-owner and publication-head fencing statements for
    /// installing a registry index snapshot or empty-index marker (`PUB-I1`).
    ///
    /// Returns `(pre_guards, post_pin_statements)` where `pre_guards` must run
    /// under the `registries` row lock before mutating index tables and
    /// `post_pin_statements` run after `registry_index` has been inserted or
    /// updated.
    pub(in crate::db) fn registry_index_install_fence_statements(
        registry_id: i64,
        expected_generation: Option<i64>,
        fence: &RegistryIndexInstallFence,
        snapshot_refs_digest: Option<&str>,
        snapshot_commit: Option<&str>,
        allow_head_pin: bool,
    ) -> Result<(Vec<CheckedStatement>, Vec<CheckedStatement>)> {
        let mut pre_guards = Vec::new();
        let mut post_pins = Vec::new();

        // 1. Build-owner lease fence on `registry_index_build_heads`.
        if let Some(owner) = &fence.build_owner {
            crate::db::registry_index_build::validate_registry_index_build_hex(
                &owner.build_id,
                "registry index build id",
                &[32, 64],
            )?;
            crate::db::registry_index_build::validate_registry_index_build_hex(
                &owner.owner_token,
                "registry index build owner token",
                &[32],
            )?;
            if owner.now < 0 {
                bail!("registry index build owner timestamp cannot be negative");
            }
            if let Some(base_generation) = expected_generation {
                pre_guards.push(
                    Statement::new(
                        "UPDATE registry_index_build_heads
                            SET resource_version = resource_version
                          WHERE registry_id = ?1
                            AND build_id = ?2
                            AND owner_token = ?3
                            AND state = 'building'
                            AND lease_expires_at > ?4
                            AND base_generation = ?5",
                        vals![
                            registry_id,
                            owner.build_id.as_str(),
                            owner.owner_token.as_str(),
                            owner.now,
                            base_generation
                        ],
                    )
                    .expecting(1),
                );
            } else {
                pre_guards.push(
                    Statement::new(
                        "UPDATE registry_index_build_heads
                            SET resource_version = resource_version
                          WHERE registry_id = ?1
                            AND build_id = ?2
                            AND owner_token = ?3
                            AND state = 'building'
                            AND lease_expires_at > ?4",
                        vals![
                            registry_id,
                            owner.build_id.as_str(),
                            owner.owner_token.as_str(),
                            owner.now
                        ],
                    )
                    .expecting(1),
                );
            }
        } else {
            let now = unix_now();
            pre_guards.push(
                Statement::new(
                    "UPDATE registries
                        SET updated_at = updated_at
                      WHERE id = ?1
                        AND NOT EXISTS (
                          SELECT 1 FROM registry_index_build_heads build
                           WHERE build.registry_id = ?1
                             AND build.state = 'building'
                             AND build.lease_expires_at > ?2
                        )",
                    vals![registry_id, now],
                )
                .expecting(1),
            );
        }

        // 2. Publication-head pin against `registry_publication_state` and
        //    `registry_publications`.
        match &fence.expected_publication_id {
            Some(Some(publication_id)) => {
                validate_key_bytes(publication_id, "expected publication id", 64)?;
                if !allow_head_pin {
                    bail!(
                        "cannot mark registry index empty while a committed publication head exists"
                    );
                }
                let head_guard = match (snapshot_refs_digest, snapshot_commit) {
                    (Some(refs_digest), Some(commit)) => Statement::new(
                        "UPDATE registry_publication_state
                            SET updated_at = updated_at
                          WHERE registry_id = ?1
                            AND current_publication_id = ?2
                            AND EXISTS (
                              SELECT 1 FROM registry_publications pub
                               WHERE pub.publication_id = ?2
                                 AND pub.registry_id = ?1
                                 AND pub.state = 'ready'
                                 AND pub.refs_digest = ?3
                                 AND (pub.default_commit IS NULL OR pub.default_commit = ?4)
                            )",
                        vals![registry_id, publication_id.as_str(), refs_digest, commit],
                    )
                    .expecting(1),
                    (Some(refs_digest), None) => Statement::new(
                        "UPDATE registry_publication_state
                            SET updated_at = updated_at
                          WHERE registry_id = ?1
                            AND current_publication_id = ?2
                            AND EXISTS (
                              SELECT 1 FROM registry_publications pub
                               WHERE pub.publication_id = ?2
                                 AND pub.registry_id = ?1
                                 AND pub.state = 'ready'
                                 AND pub.refs_digest = ?3
                            )",
                        vals![registry_id, publication_id.as_str(), refs_digest],
                    )
                    .expecting(1),
                    (None, Some(commit)) => Statement::new(
                        "UPDATE registry_publication_state
                            SET updated_at = updated_at
                          WHERE registry_id = ?1
                            AND current_publication_id = ?2
                            AND EXISTS (
                              SELECT 1 FROM registry_publications pub
                               WHERE pub.publication_id = ?2
                                 AND pub.registry_id = ?1
                                 AND pub.state = 'ready'
                                 AND (pub.default_commit IS NULL OR pub.default_commit = ?3)
                            )",
                        vals![registry_id, publication_id.as_str(), commit],
                    )
                    .expecting(1),
                    (None, None) => Statement::new(
                        "UPDATE registry_publication_state
                            SET updated_at = updated_at
                          WHERE registry_id = ?1
                            AND current_publication_id = ?2
                            AND EXISTS (
                              SELECT 1 FROM registry_publications pub
                               WHERE pub.publication_id = ?2
                                 AND pub.registry_id = ?1
                                 AND pub.state = 'ready'
                            )",
                        vals![registry_id, publication_id.as_str()],
                    )
                    .expecting(1),
                };
                pre_guards.push(head_guard);
                post_pins.push(
                    Statement::new(
                        "INSERT INTO registry_index_publication_state
                           (registry_id, publication_id)
                         VALUES (?1, ?2)
                         ON CONFLICT(registry_id) DO UPDATE SET
                           publication_id = excluded.publication_id",
                        vals![registry_id, publication_id.as_str()],
                    )
                    .unchecked(),
                );
            }
            Some(None) => {
                pre_guards.push(
                    Statement::new(
                        "UPDATE registries
                            SET updated_at = updated_at
                          WHERE id = ?1
                            AND NOT EXISTS (
                              SELECT 1 FROM registry_publication_state ps
                               WHERE ps.registry_id = ?1
                                 AND ps.current_publication_id IS NOT NULL
                            )",
                        vals![registry_id],
                    )
                    .expecting(1),
                );
                if allow_head_pin {
                    post_pins.push(
                        Statement::new(
                            "DELETE FROM registry_index_publication_state
                              WHERE registry_id = ?1",
                            vals![registry_id],
                        )
                        .unchecked(),
                    );
                }
            }
            None => {}
        }

        Ok((pre_guards, post_pins))
    }

    /// Fences one index transaction against pointer-writing publication,
    /// post-restore quarantine, and source-topology changes. Abandoned
    /// `preparing` publications do not modify visible pointers and therefore
    /// do not freeze indexing.
    pub(in crate::db) fn registry_index_mutation_guard(
        registry_id: i64,
        indexed_placement_id: Option<i64>,
    ) -> CheckedStatement {
        let source_predicate = match indexed_placement_id {
            Some(placement_id) => Statement::new(
                "UPDATE registries SET updated_at = updated_at
                 WHERE id = ?1
                   AND NOT EXISTS (
                     SELECT 1 FROM instance_config
                      WHERE config_key = 'restore_reconciliation_pending'
                        AND value IN ('1', 'true', 'on')
                   )
                   AND NOT EXISTS (
                     SELECT 1 FROM registry_publications publication
                     WHERE publication.registry_id = registries.id
                       AND publication.state = 'writing_pointers')
                   AND EXISTS (
                     SELECT 1 FROM surface_placement_effective selected
                     WHERE selected.id = ?2 AND selected.registry_id = registries.id
                       AND selected.effective_read_enabled = 1
                       AND (selected.write_authority_id IS NULL
                         OR selected.effective_write_enabled = 1)
                       AND NOT EXISTS (
                         SELECT 1 FROM surface_placement_effective better
                         WHERE better.registry_id = registries.id
                           AND better.effective_read_enabled = 1
                           AND (better.write_authority_id IS NULL
                             OR better.effective_write_enabled = 1)
                           AND (better.read_order < selected.read_order
                             OR (better.read_order = selected.read_order
                               AND better.name < selected.name)
                             OR (better.read_order = selected.read_order
                               AND better.name = selected.name
                               AND better.id < selected.id))))",
                vals![registry_id, placement_id],
            ),
            None => Statement::new(
                "UPDATE registries SET updated_at = updated_at
                 WHERE id = ?1
                   AND NOT EXISTS (
                     SELECT 1 FROM instance_config
                      WHERE config_key = 'restore_reconciliation_pending'
                        AND value IN ('1', 'true', 'on')
                   )
                   AND NOT EXISTS (
                     SELECT 1 FROM registry_publications publication
                     WHERE publication.registry_id = registries.id
                       AND publication.state = 'writing_pointers')
                   AND (SELECT COUNT(*) FROM surface_placements placement
                        WHERE placement.registry_id = registries.id
                          AND placement.desired_state <> 'offline') <= 1",
                vals![registry_id],
            ),
        };
        source_predicate.expecting(1)
    }

    /// Fences one index transaction against an in-flight pointer-writing publication.
    pub(in crate::db) fn registry_index_publication_guard(registry_id: i64) -> CheckedStatement {
        Statement::new(
            "UPDATE registries SET updated_at = updated_at
             WHERE id = ?1 AND NOT EXISTS (
               SELECT 1 FROM registry_publications publication
               WHERE publication.registry_id = registries.id
                 AND publication.state = 'writing_pointers')",
            vals![registry_id],
        )
        .expecting(1)
    }

    /// Build the registry's store-hash → (package name, version) index.
    ///
    /// Loads every `version_platforms` row once and maps the store-path hash
    /// prefix (the basename text before the first `-`) to the owning package's
    /// name and version. When two artifacts share a hash prefix the first
    /// `ORDER BY` winner is kept; the platform triple is dropped because a
    /// dependency edge points at a store path, not a platform.
    ///
    /// This is the dialect-safe primitive the closure-browser reads:
    /// [`resolve_reference_names`](Self::resolve_reference_names) and
    /// [`reverse_dependencies`](Self::reverse_dependencies) both resolve in
    /// Rust against this map rather than relying on backend JSON functions.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure.
    pub(in crate::db) async fn store_hash_index(
        &self,
        registry_id: i64,
    ) -> Result<std::collections::HashMap<String, (String, String)>> {
        let rows = self
            .backend
            .query(
                "SELECT vp.store_path, p.name, pv.version
             FROM version_platforms vp
             JOIN package_versions pv ON pv.id = vp.version_id
             JOIN packages p ON p.id = pv.package_id
             WHERE p.registry_id = ?1
             ORDER BY p.name, pv.id DESC",
                &vals![registry_id],
            )
            .await?;
        let mut index = std::collections::HashMap::new();
        for row in &rows {
            let store_path: String = row.get(0)?;
            let name: String = row.get(1)?;
            let version: String = row.get(2)?;
            let basename = store_path.rsplit('/').next().unwrap_or(&store_path);
            if let Some((hash, _)) = basename.split_once('-') {
                index.entry(hash.to_string()).or_insert((name, version));
            }
        }
        Ok(index)
    }
}

#[cfg(test)]
mod digest_tests {
    use super::CatalogArtifactDigestInput;

    #[test]
    fn catalog_artifact_digest_input_matches_serde_json_value() {
        let typed = serde_json::to_vec(&CatalogArtifactDigestInput {
            artifact_kind: "output",
            package_name: "curl",
            package_version: "8.5.0",
            platform: "x86_64-linux",
            store_hash: "0123456789abcdef",
            store_path: "/nix/store/0123456789abcdef-curl-8.5.0",
        })
        .unwrap();
        let value = serde_json::to_vec(&serde_json::json!({
            "package_name": "curl",
            "package_version": "8.5.0",
            "platform": "x86_64-linux",
            "artifact_kind": "output",
            "store_path": "/nix/store/0123456789abcdef-curl-8.5.0",
            "store_hash": "0123456789abcdef",
        }))
        .unwrap();
        assert_eq!(typed, value);
    }
}
