//! Atomic server-side delta registry publication persistence.
//!
//! When publishing a new generation relative to a committed
//! `parent_publication_id`, unchanged verified objects from the parent are
//! cloned in bulk SQL inside one checked transaction instead of streaming tens
//! of thousands of object rows over Connect RPC. Only new/updated objects and
//! deleted paths cross the wire, and the server verifies exact parity with the
//! caller's canonical full-inventory SHA-256 digest before sealing.
//!
//! All SQL written here follows the portable sqlite-flavored common subset
//! translated by [`crate::dialect::Dialect`] for SQLite, Cloudflare Durable
//! Object SQLite, PostgreSQL, and MySQL. Large exclusion sets (`> 500`
//! replaced or removed paths) clone the parent inventory first and delete
//! excluded paths in 500-key chunks so bind-parameter limits are never
//! exceeded on any backend.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context as _, Result};
use sha2::{Digest as _, Sha256};

use crate::backend::{CheckedStatement, Statement};

use super::publication_manifest_batch::{
    RegistryPublicationManifestObject, format_manifest_session_lease_token,
    manifest_session_owner_tag, push_manifest_object_statements,
};
use super::{Database, RegistryPublicationUploadObjectRecord, validate_key_bytes};

/// Maximum bind parameters used for one `IN (...)` or `NOT IN (...)` path list
/// so SQLite, PostgreSQL, and MySQL bind-parameter limits are never exceeded.
const SQL_PATH_BIND_CHUNK_SIZE: usize = 500;

/// Input parameters for admitting a sealed delta publication relative to a
/// committed parent publication.
#[derive(Debug, Clone)]
pub struct NewDeltaRegistryPublication {
    /// New server-allocated publication ID (used when creating a fresh row).
    pub publication_id: String,
    /// Owning registry ID.
    pub registry_id: i64,
    /// Generation / idempotency key (`UNIQUE(registry_id, generation)`).
    pub generation: String,
    /// Refs digest of the new publication.
    pub refs_digest: String,
    /// Optional default commit OID.
    pub default_commit: Option<String>,
    /// Committed parent publication ID whose unchanged rows are cloned.
    pub parent_publication_id: String,
    /// Canonical SHA-256 digest of the complete resulting inventory.
    pub expected_inventory_digest: String,
    /// Server-derived caller scope token hashed into the sealed manifest
    /// session's epoch lease token.
    pub caller_scope_token: String,
    /// New or modified objects (immutable objects and updated mutable pointers).
    pub added_or_updated_objects: Vec<RegistryPublicationManifestObject>,
    /// Surface-relative paths present in `parent_publication_id` to omit.
    pub removed_paths: Vec<String>,
    /// Required writable placement IDs to freeze onto the publication.
    pub placement_ids: Vec<i64>,
    /// Observation timestamp in Unix seconds.
    pub now: i64,
}

/// Summary of an admitted or idempotently resumed delta publication.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeltaRegistryPublicationResult {
    /// The admitted or resumed publication ID.
    pub publication_id: String,
    /// Number of unchanged rows cloned from `parent_publication_id`.
    pub reused_object_count: usize,
    /// Exact total number of declared objects in the sealed publication.
    pub total_object_count: usize,
}

/// Typed failure modes for [`Database::begin_delta_registry_publication`].
#[derive(Debug, thiserror::Error)]
pub enum DeltaPublicationDbError {
    /// Malformed request identifiers, duplicate or overlapping paths, or
    /// invalid resulting manifest invariants.
    #[error("{0}")]
    InvalidInput(String),
    /// Parent publication is missing, belongs to another registry, is not
    /// committed (`ready`), or is no longer the registry's current head.
    #[error("{0}")]
    ParentMismatch(String),
    /// Resulting full inventory digest differs from
    /// `expected_inventory_digest`.
    #[error(
        "delta publication inventory digest mismatch: expected {expected}, computed {computed}"
    )]
    DigestMismatch {
        /// Digest declared by the caller.
        expected: String,
        /// Digest computed server-side from parent minus removed plus added.
        computed: String,
    },
    /// Conflicting generation, immutable identity collision, restore
    /// quarantine, or concurrent mutation precondition failure.
    #[error("{0}")]
    Conflict(String),
    /// Unexpected database failure.
    #[error(transparent)]
    Database(#[from] anyhow::Error),
}

#[derive(Debug, Clone)]
struct ParentObjectRow {
    object_key: String,
    expected_hash: String,
    expected_size: i64,
    object_kind: String,
}

fn is_valid_lower_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Computes the canonical sorted full-inventory SHA-256 digest and verifies
/// resulting manifest invariants (companion pack/idx pairs and at least one
/// mutable pointer).
pub(crate) fn canonical_inventory_digest(
    inventory: &BTreeMap<&str, (&str, i64, &str)>,
) -> std::result::Result<String, DeltaPublicationDbError> {
    if inventory.is_empty() || inventory.len() > aos_hub_api::limits::MAX_PUBLICATION_OBJECTS {
        return Err(DeltaPublicationDbError::InvalidInput(format!(
            "resulting publication inventory requires 1..={} objects",
            aos_hub_api::limits::MAX_PUBLICATION_OBJECTS
        )));
    }

    for &path in inventory.keys() {
        if aos_hub_model::keymap::is_git_pack_index_path(path) {
            let companion =
                aos_registry_format::pack_index::companion_pack_path(path).ok_or_else(|| {
                    DeltaPublicationDbError::InvalidInput("Git pack index path is invalid".into())
                })?;
            if !inventory.contains_key(companion.as_str()) {
                return Err(DeltaPublicationDbError::InvalidInput(format!(
                    "Git pack index has no companion pack: {path}"
                )));
            }
        }
        if aos_hub_model::keymap::is_git_pack_path(path) {
            let companion = format!("{}.idx", path.trim_end_matches(".pack"));
            if !inventory.contains_key(companion.as_str()) {
                return Err(DeltaPublicationDbError::InvalidInput(format!(
                    "Git pack has no companion index: {path}"
                )));
            }
        }
    }

    if !inventory
        .values()
        .any(|(_, _, kind)| *kind == "mutable_pointer")
    {
        return Err(DeltaPublicationDbError::InvalidInput(
            "publication requires mutable pointers".into(),
        ));
    }

    let mut canonical = Vec::with_capacity(inventory.len());
    for (&path, &(hash, size, kind)) in inventory {
        let media_type = aos_hub_model::keymap::content_type(path);
        canonical.push((path, hash, size, kind, media_type));
    }
    canonical.sort();
    let encoded =
        serde_json::to_vec(&canonical).context("encoding canonical delta publication inventory")?;
    Ok(hex::encode(Sha256::digest(&encoded)))
}

/// Computes the canonical sorted full-inventory SHA-256 digest from persisted
/// `registry_publication_objects` rows, failing closed on duplicate paths or
/// violated manifest invariants.
pub(crate) fn canonical_upload_objects_digest(
    objects: &[RegistryPublicationUploadObjectRecord],
) -> Result<String> {
    let mut inventory = BTreeMap::new();
    for object in objects {
        if inventory
            .insert(
                object.object_key.as_str(),
                (
                    object.expected_hash.as_str(),
                    object.expected_size,
                    object.object_kind.as_str(),
                ),
            )
            .is_some()
        {
            anyhow::bail!(
                "persisted publication inventory contains duplicate path '{}'",
                object.object_key
            );
        }
    }
    canonical_inventory_digest(&inventory).map_err(anyhow::Error::from)
}

fn validate_delta_input(
    input: &NewDeltaRegistryPublication,
) -> std::result::Result<(BTreeSet<&str>, BTreeSet<&str>, Vec<i64>), DeltaPublicationDbError> {
    validate_key_bytes(&input.publication_id, "publication id", 64)
        .map_err(|e| DeltaPublicationDbError::InvalidInput(format!("{e:#}")))?;
    validate_key_bytes(&input.generation, "publication generation", 128)
        .map_err(|e| DeltaPublicationDbError::InvalidInput(format!("{e:#}")))?;
    validate_key_bytes(&input.refs_digest, "publication refs digest", 128)
        .map_err(|e| DeltaPublicationDbError::InvalidInput(format!("{e:#}")))?;
    validate_key_bytes(&input.parent_publication_id, "parent publication id", 64)
        .map_err(|e| DeltaPublicationDbError::InvalidInput(format!("{e:#}")))?;
    validate_key_bytes(
        &input.expected_inventory_digest,
        "expected inventory digest",
        128,
    )
    .map_err(|e| DeltaPublicationDbError::InvalidInput(format!("{e:#}")))?;
    validate_key_bytes(
        &input.caller_scope_token,
        "publication manifest caller scope",
        64,
    )
    .map_err(|e| DeltaPublicationDbError::InvalidInput(format!("{e:#}")))?;
    if let Some(commit) = input.default_commit.as_deref() {
        validate_key_bytes(commit, "publication default commit", 128)
            .map_err(|e| DeltaPublicationDbError::InvalidInput(format!("{e:#}")))?;
    }
    if input.registry_id <= 0 || input.now < 0 {
        return Err(DeltaPublicationDbError::InvalidInput(
            "delta publication registry or timestamp is invalid".into(),
        ));
    }
    if !is_valid_lower_sha256(&input.expected_inventory_digest) {
        return Err(DeltaPublicationDbError::InvalidInput(
            "expected_inventory_digest must be a 64-character lowercase SHA-256".into(),
        ));
    }
    let delta_ops = input
        .added_or_updated_objects
        .len()
        .saturating_add(input.removed_paths.len());
    if delta_ops > aos_hub_api::limits::MAX_PUBLICATION_OBJECTS {
        return Err(DeltaPublicationDbError::InvalidInput(format!(
            "delta publication exceeds the {} object limit",
            aos_hub_api::limits::MAX_PUBLICATION_OBJECTS
        )));
    }

    let placement_ids = input
        .placement_ids
        .iter()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    if placement_ids.is_empty() || placement_ids.iter().any(|id| *id <= 0) {
        return Err(DeltaPublicationDbError::Conflict(
            "registry has no validated writable publication placement".into(),
        ));
    }

    let mut added_paths = BTreeSet::new();
    for object in &input.added_or_updated_objects {
        validate_key_bytes(&object.object_key, "surface object key", 512)
            .map_err(|e| DeltaPublicationDbError::InvalidInput(format!("{e:#}")))?;
        if !added_paths.insert(object.object_key.as_str()) {
            return Err(DeltaPublicationDbError::InvalidInput(format!(
                "duplicate path in added_or_updated_objects: {}",
                object.object_key
            )));
        }
        if !is_valid_lower_sha256(&object.expected_hash)
            || object.expected_size < 0
            || !matches!(object.object_kind.as_str(), "immutable" | "mutable_pointer")
        {
            return Err(DeltaPublicationDbError::InvalidInput(format!(
                "invalid object declaration for '{}'",
                object.object_key
            )));
        }
    }

    let mut removed_paths = BTreeSet::new();
    for path in &input.removed_paths {
        validate_key_bytes(path, "removed surface object key", 512)
            .map_err(|e| DeltaPublicationDbError::InvalidInput(format!("{e:#}")))?;
        if !removed_paths.insert(path.as_str()) {
            return Err(DeltaPublicationDbError::InvalidInput(format!(
                "duplicate path in removed_paths: {path}"
            )));
        }
        if added_paths.contains(path.as_str()) {
            return Err(DeltaPublicationDbError::InvalidInput(format!(
                "path appears in both added_or_updated_objects and removed_paths: {path}"
            )));
        }
    }

    Ok((added_paths, removed_paths, placement_ids))
}

fn build_placeholders(start_index: usize, count: usize) -> String {
    let mut placeholders = String::with_capacity(count.saturating_mul(5));
    for offset in 0..count {
        if offset > 0 {
            placeholders.push_str(", ");
        }
        placeholders.push('?');
        placeholders.push_str(&(start_index + offset).to_string());
    }
    placeholders
}

impl Database {
    /// Admits a sealed delta publication relative to a committed
    /// `parent_publication_id` inside one atomic checked transaction.
    ///
    /// Unchanged verified rows from `parent_publication_id` are cloned in bulk
    /// SQL, `added_or_updated_objects` are admitted into `surface_objects` and
    /// `registry_publication_objects`, required placements are frozen, the
    /// manifest session is written directly in `sealed` state, and reusable
    /// placement evidence is inherited.
    ///
    /// Retries with the exact same `(registry_id, generation,
    /// parent_publication_id, expected_inventory_digest, refs_digest,
    /// default_commit)` are idempotent and return the existing publication.
    ///
    /// # Errors
    ///
    /// Returns [`DeltaPublicationDbError::InvalidInput`] for malformed or
    /// overlapping paths, [`DeltaPublicationDbError::ParentMismatch`] when
    /// `parent_publication_id` is absent, uncommitted, belongs to another
    /// registry, or is no longer the registry head,
    /// [`DeltaPublicationDbError::DigestMismatch`] when the computed resulting
    /// full-inventory digest disagrees with `expected_inventory_digest`,
    /// [`DeltaPublicationDbError::Conflict`] for conflicting generation
    /// content, restore quarantine, or concurrent head movement, and
    /// [`DeltaPublicationDbError::Database`] on unexpected persistence failure.
    pub async fn begin_delta_registry_publication(
        &self,
        input: &NewDeltaRegistryPublication,
    ) -> std::result::Result<DeltaRegistryPublicationResult, DeltaPublicationDbError> {
        let (_added_paths, removed_paths, placement_ids) = validate_delta_input(input)?;
        self.require_not_restore_quarantined()
            .await
            .map_err(|e| DeltaPublicationDbError::Conflict(format!("{e:#}")))?;

        // Check for an existing `(registry_id, generation)` row before enforcing
        // current-head preconditions (so an exact retry after commit remains
        // idempotent), but NEVER return before validating the parent inventory,
        // full delta-to-digest parity, and sealed manifest session state.
        let existing = self
            .registry_publication_by_generation(input.registry_id, &input.generation)
            .await?;
        if let Some(existing) = existing.as_ref() {
            if existing.manifest_digest != input.expected_inventory_digest
                || existing.refs_digest != input.refs_digest
                || existing.default_commit != input.default_commit
                || existing.parent_publication_id.as_deref()
                    != Some(input.parent_publication_id.as_str())
            {
                return Err(DeltaPublicationDbError::Conflict(
                    "publication generation already exists with different content".into(),
                ));
            }
            if existing.state == "retired" || existing.state == "failed" {
                return Err(DeltaPublicationDbError::Conflict(format!(
                    "publication generation is {} and cannot be resumed",
                    existing.state
                )));
            }
        }

        // Validate parent belongs to the same registry. Fresh publications
        // require a committed (`ready`) parent that is the current head;
        // idempotent retries allow a parent that was later `retired` after the
        // child committed.
        let parent = self
            .registry_publication(&input.parent_publication_id)
            .await?
            .ok_or_else(|| {
                DeltaPublicationDbError::ParentMismatch("parent publication does not exist".into())
            })?;
        if parent.registry_id != input.registry_id {
            return Err(DeltaPublicationDbError::ParentMismatch(
                "parent publication does not belong to this registry".into(),
            ));
        }
        if existing.is_some() {
            if !matches!(parent.state.as_str(), "ready" | "retired") {
                return Err(DeltaPublicationDbError::ParentMismatch(format!(
                    "parent publication must be committed (ready or retired), found state '{}'",
                    parent.state
                )));
            }
        } else {
            if parent.state != "ready" {
                return Err(DeltaPublicationDbError::ParentMismatch(format!(
                    "parent publication must be committed (ready), found state '{}'",
                    parent.state
                )));
            }
            let head = self.registry_publication_state(input.registry_id).await?;
            if head
                .as_ref()
                .and_then(|state| state.current_publication_id.as_deref())
                != Some(input.parent_publication_id.as_str())
            {
                return Err(DeltaPublicationDbError::ParentMismatch(
                    "parent publication is no longer the current committed head of this registry"
                        .into(),
                ));
            }
        }

        // Load parent's immutable committed inventory to verify `removed_paths`,
        // detect immutable conflicts, and verify `expected_inventory_digest`
        // for BOTH fresh admissions and idempotent retries.
        let parent_rows = self
            .load_parent_publication_objects(&input.parent_publication_id, input.registry_id)
            .await?;
        let parent_by_key = parent_rows
            .iter()
            .map(|row| (row.object_key.as_str(), row))
            .collect::<BTreeMap<_, _>>();

        for &removed in &removed_paths {
            if !parent_by_key.contains_key(removed) {
                return Err(DeltaPublicationDbError::InvalidInput(format!(
                    "removed path '{removed}' does not exist in parent publication"
                )));
            }
        }

        let mut excluded_in_parent = Vec::new();
        for &removed in &removed_paths {
            excluded_in_parent.push(removed);
        }

        let mut resulting: BTreeMap<&str, (&str, i64, &str)> = parent_rows
            .iter()
            .filter(|row| !removed_paths.contains(row.object_key.as_str()))
            .map(|row| {
                (
                    row.object_key.as_str(),
                    (
                        row.expected_hash.as_str(),
                        row.expected_size,
                        row.object_kind.as_str(),
                    ),
                )
            })
            .collect();

        for object in &input.added_or_updated_objects {
            if let Some(prev) = parent_by_key.get(object.object_key.as_str()) {
                if object.object_kind == "immutable"
                    && (prev.object_kind != "immutable"
                        || prev.expected_hash != object.expected_hash
                        || prev.expected_size != object.expected_size)
                {
                    return Err(DeltaPublicationDbError::Conflict(format!(
                        "immutable object '{}' conflicts with parent publication identity",
                        object.object_key
                    )));
                }
                excluded_in_parent.push(object.object_key.as_str());
            }
            resulting.insert(
                object.object_key.as_str(),
                (
                    object.expected_hash.as_str(),
                    object.expected_size,
                    object.object_kind.as_str(),
                ),
            );
        }

        let computed_digest = canonical_inventory_digest(&resulting)?;
        if computed_digest != input.expected_inventory_digest {
            return Err(DeltaPublicationDbError::DigestMismatch {
                expected: input.expected_inventory_digest.clone(),
                computed: computed_digest,
            });
        }

        let parent_object_count = parent_rows.len();
        let reused_object_count = parent_object_count.saturating_sub(excluded_in_parent.len());
        let total_object_count = resulting.len();
        if reused_object_count.saturating_add(input.added_or_updated_objects.len())
            != total_object_count
        {
            return Err(DeltaPublicationDbError::InvalidInput(
                "delta publication object accounting mismatch".into(),
            ));
        }

        // Only after full delta-to-digest verification succeeds may an
        // existing `(registry_id, generation)` row be resumed, and only when
        // any `preparing` publication has an exact `sealed` manifest session.
        if let Some(existing) = existing {
            return self
                .verify_and_resume_existing_delta_publication(
                    &existing,
                    &input.parent_publication_id,
                    total_object_count,
                    input.now,
                )
                .await;
        }

        let owner_tag =
            manifest_session_owner_tag(&input.publication_id, &input.caller_scope_token);
        let sealed_lease_token = format_manifest_session_lease_token(1, &owner_tag)?;
        let pub_inc_key = crate::db::publication_restore::publication_incarnation_config_key(
            &input.publication_id,
        );

        // Single atomic transaction across SQLite, PostgreSQL, and MySQL:
        // lock registry, insert publication guarding committed parent head,
        // bulk-clone unchanged rows, admit delta objects, freeze placements,
        // write sealed manifest session verifying exact final count, and
        // inherit placement evidence.
        let mut statements =
            Vec::with_capacity(input.added_or_updated_objects.len() * 3 + placement_ids.len() + 12);
        statements.push(
            Statement::new(
                "UPDATE registries SET updated_at = updated_at
                  WHERE id = ?1
                    AND NOT EXISTS (
                      SELECT 1 FROM instance_config
                       WHERE config_key = 'restore_reconciliation_pending'
                         AND value IN ('1', 'true', 'on')
                    )",
                vals![input.registry_id],
            )
            .expecting(1),
        );
        statements.push(
            Statement::new(
                "INSERT INTO registry_publications
                   (publication_id, registry_id, ordinal, generation,
                    manifest_digest, refs_digest, default_commit,
                    parent_publication_id, state, created_at)
                 SELECT ?1, state.registry_id, state.next_ordinal, ?3, ?4,
                        ?5, ?6, ?7, 'preparing', ?8
                   FROM registry_publication_state state
                   JOIN registries registry ON registry.id = state.registry_id
                   JOIN registry_publications parent
                     ON parent.publication_id = state.current_publication_id
                    AND parent.registry_id = state.registry_id
                    AND parent.state = 'ready'
                   LEFT JOIN orgs org ON org.id = registry.org_id
                  WHERE state.registry_id = ?2
                    AND state.current_publication_id = ?7
                    AND (registry.org_id IS NULL OR org.deleted_at IS NULL)
                    AND NOT EXISTS (
                      SELECT 1 FROM surface_write_authorities auth
                       WHERE auth.registry_id = state.registry_id
                         AND auth.reconciliation_state <> 'ready'
                    )",
                vals![
                    input.publication_id.as_str(),
                    input.registry_id,
                    input.generation.as_str(),
                    input.expected_inventory_digest.as_str(),
                    input.refs_digest.as_str(),
                    input.default_commit.as_deref(),
                    input.parent_publication_id.as_str(),
                    input.now
                ],
            )
            .expecting(1),
        );
        statements.push(
            Statement::new(
                "UPDATE registry_publication_state
                    SET next_ordinal = next_ordinal + 1,
                        resource_version = resource_version + 1,
                        updated_at = ?3
                  WHERE registry_id = ?1 AND next_ordinal = (
                    SELECT ordinal FROM registry_publications
                     WHERE publication_id = ?2)",
                vals![input.registry_id, input.publication_id.as_str(), input.now],
            )
            .expecting(1),
        );
        statements.push(
            Statement::new(
                "INSERT INTO instance_config (config_key, value)
                 SELECT ?1,
                        COALESCE(
                          (SELECT value FROM instance_config
                            WHERE config_key = 'deployment_incarnation'),
                          '0'
                        )
                 ON CONFLICT(config_key) DO UPDATE SET value = excluded.value",
                vals![pub_inc_key],
            )
            .unchecked(),
        );

        push_bulk_clone_statements(
            &mut statements,
            &input.publication_id,
            &input.parent_publication_id,
            input.registry_id,
            &excluded_in_parent,
            parent_object_count,
            reused_object_count,
        )?;

        push_manifest_object_statements(
            &mut statements,
            input.registry_id,
            &input.publication_id,
            &input.added_or_updated_objects,
            input.now,
            false,
        );

        for placement_id in &placement_ids {
            statements.push(CheckedStatement::exact(
                "INSERT INTO registry_publication_placements
                   (publication_id, registry_id, placement_id, required,
                    state, observed_at)
                 SELECT publication.publication_id, publication.registry_id,
                        placement.id, 1, 'preparing', ?4
                   FROM registry_publications publication
                   JOIN surface_placements placement
                     ON placement.registry_id = publication.registry_id
                  WHERE publication.publication_id = ?1
                    AND publication.registry_id = ?2
                    AND publication.state = 'preparing'
                    AND placement.id = ?3
                 ON CONFLICT(publication_id, placement_id) DO NOTHING",
                vals![
                    input.publication_id.as_str(),
                    input.registry_id,
                    *placement_id,
                    input.now
                ],
                1,
            ));
        }

        let total_i64 = i64::try_from(total_object_count)
            .context("delta publication object count exceeds i64")?;
        statements.push(CheckedStatement::exact(
            "INSERT INTO registry_publication_manifest_sessions
               (publication_id, registry_id, lease_token, manifest_digest,
                expected_object_count, admitted_object_count, next_chunk_index,
                state, lease_expires_at, created_at, updated_at, resource_version)
             SELECT publication.publication_id, publication.registry_id, ?4,
                    publication.manifest_digest, ?5, ?5, 0, 'sealed', NULL,
                    ?6, ?6, 1
               FROM registry_publications publication
              WHERE publication.publication_id = ?1
                AND publication.registry_id = ?2
                AND publication.manifest_digest = ?3
                AND publication.state = 'preparing'
                AND (SELECT COUNT(*)
                       FROM registry_publication_objects object
                      WHERE object.publication_id = publication.publication_id) = ?5
             ON CONFLICT(publication_id) DO NOTHING",
            vals![
                input.publication_id.as_str(),
                input.registry_id,
                input.expected_inventory_digest.as_str(),
                sealed_lease_token.as_str(),
                total_i64,
                input.now
            ],
            1,
        ));

        statements.push(CheckedStatement::unchecked(
            "INSERT INTO registry_publication_object_evidence
               (publication_id, surface_object_id, placement_id,
                observed_hash, observed_size, strong_etag, observed_at)
             SELECT publication.publication_id, object.id, placement.id,
                    presence.observed_hash, presence.observed_size,
                    presence.etag, ?2
               FROM registry_publications publication
               JOIN registry_publication_objects declared
                 ON declared.publication_id = publication.publication_id
               JOIN surface_objects object
                 ON object.id = declared.surface_object_id
                AND object.registry_id = publication.registry_id
                AND object.lifecycle_state = 'active'
               JOIN registry_publication_placements required
                 ON required.publication_id = publication.publication_id
                AND required.required = 1
               JOIN surface_placements placement
                 ON placement.id = required.placement_id
                AND placement.registry_id = publication.registry_id
               JOIN object_placements presence
                 ON presence.surface_object_id = object.id
                AND presence.placement_id = placement.id
                AND presence.registry_id = publication.registry_id
                AND presence.cache_id IS NULL
                AND presence.state = 'present'
                AND presence.observed_hash = declared.expected_hash
                AND presence.observed_size = declared.expected_size
                AND presence.catalog_object_resource_version = object.resource_version
              WHERE publication.publication_id = ?1
                AND publication.state IN ('preparing', 'writing_pointers')
             ON CONFLICT(publication_id, surface_object_id, placement_id)
             DO NOTHING",
            vals![input.publication_id.as_str(), input.now],
        ));

        if let Err(error) = self.backend.checked_batch(&statements).await {
            // Re-check for a concurrent identical idempotent call on
            // `(registry_id, generation)` before surfacing a conflict error.
            // Delta-to-digest parity has already been verified above; verify
            // exact metadata and sealed manifest-session state before resuming.
            if let Ok(Some(existing)) = self
                .registry_publication_by_generation(input.registry_id, &input.generation)
                .await
                && existing.manifest_digest == input.expected_inventory_digest
                && existing.refs_digest == input.refs_digest
                && existing.default_commit == input.default_commit
                && existing.parent_publication_id.as_deref()
                    == Some(input.parent_publication_id.as_str())
                && !matches!(existing.state.as_str(), "retired" | "failed")
            {
                return self
                    .verify_and_resume_existing_delta_publication(
                        &existing,
                        &input.parent_publication_id,
                        total_object_count,
                        input.now,
                    )
                    .await;
            }
            return Err(DeltaPublicationDbError::Conflict(format!("{error:#}")));
        }

        Ok(DeltaRegistryPublicationResult {
            publication_id: input.publication_id.clone(),
            reused_object_count,
            total_object_count,
        })
    }

    async fn verify_and_resume_existing_delta_publication(
        &self,
        existing: &super::RegistryPublicationRecord,
        parent_publication_id: &str,
        expected_total_object_count: usize,
        now: i64,
    ) -> std::result::Result<DeltaRegistryPublicationResult, DeltaPublicationDbError> {
        let expected_total_i64 = i64::try_from(expected_total_object_count)
            .context("delta publication object count exceeds i64")?;
        if existing.state == "preparing" {
            let session = self
                .registry_publication_manifest_session(&existing.publication_id)
                .await?;
            match session {
                Some(session)
                    if session.state == "sealed"
                        && session.admitted_object_count == expected_total_i64
                        && session.expected_object_count == expected_total_i64
                        && session.manifest_digest == existing.manifest_digest => {}
                Some(session) => {
                    return Err(DeltaPublicationDbError::Conflict(format!(
                        "publication generation '{}' has an incompatible or unsealed manifest session (state='{}', admitted={}/{})",
                        existing.generation,
                        session.state,
                        session.admitted_object_count,
                        session.expected_object_count
                    )));
                }
                None => {
                    return Err(DeltaPublicationDbError::Conflict(format!(
                        "publication generation '{}' has no sealed manifest session",
                        existing.generation
                    )));
                }
            }
            self.inherit_registry_publication_object_evidence(&existing.publication_id, now)
                .await?;
        }
        let (reused_object_count, total_object_count) = self
            .delta_publication_object_counts(&existing.publication_id, parent_publication_id)
            .await?;
        if total_object_count != expected_total_object_count {
            return Err(DeltaPublicationDbError::Conflict(format!(
                "publication generation '{}' object count ({total_object_count}) does not match validated delta ({expected_total_object_count})",
                existing.generation
            )));
        }
        Ok(DeltaRegistryPublicationResult {
            publication_id: existing.publication_id.clone(),
            reused_object_count,
            total_object_count,
        })
    }

    /// Returns the O(changed-objects) upload inventory for a delta publication:
    /// every object still unverified on at least one required placement plus
    /// every object named in `added_or_updated_keys` (with its exact current
    /// `verified` flag).
    ///
    /// # Errors
    ///
    /// Returns an error for a malformed publication ID or database failure.
    pub async fn registry_publication_delta_upload_objects(
        &self,
        publication_id: &str,
        added_or_updated_keys: &[String],
    ) -> Result<Vec<RegistryPublicationUploadObjectRecord>> {
        validate_key_bytes(publication_id, "publication id", 64)?;
        let mut by_id = BTreeMap::<i64, RegistryPublicationUploadObjectRecord>::new();

        // 1. All objects not yet verified on every required placement.
        let unverified = self
            .backend
            .query(
                "SELECT po.publication_id, po.registry_id, po.surface_object_id,
                        object.object_key, po.object_kind, po.expected_hash,
                        po.expected_size
                   FROM registry_publication_objects po
                   JOIN surface_objects object ON object.id = po.surface_object_id
                  WHERE po.publication_id = ?1
                    AND (
                      NOT EXISTS (
                        SELECT 1 FROM registry_publication_placements required
                         WHERE required.publication_id = po.publication_id
                           AND required.required = 1
                      )
                      OR EXISTS (
                        SELECT 1 FROM registry_publication_placements required
                         WHERE required.publication_id = po.publication_id
                           AND required.required = 1
                           AND NOT EXISTS (
                             SELECT 1 FROM object_placements presence
                              WHERE presence.surface_object_id = po.surface_object_id
                                AND presence.placement_id = required.placement_id
                                AND presence.state = 'present'
                                AND presence.observed_hash = po.expected_hash
                                AND presence.observed_size = po.expected_size
                           )
                      )
                    )",
                &vals![publication_id],
            )
            .await?;
        for row in unverified {
            let record = RegistryPublicationUploadObjectRecord {
                publication_id: row.get(0)?,
                registry_id: row.get(1)?,
                surface_object_id: row.get(2)?,
                object_key: row.get(3)?,
                object_kind: row.get(4)?,
                expected_hash: row.get(5)?,
                expected_size: row.get(6)?,
                verified: false,
            };
            by_id.insert(record.surface_object_id, record);
        }

        // 2. Echo back any caller-supplied `added_or_updated_keys` (including
        // ones that were already verified through content deduplication) so the
        // client receives their exact `surface_object_id` and `verified` flag.
        for chunk in added_or_updated_keys.chunks(SQL_PATH_BIND_CHUNK_SIZE) {
            if chunk.is_empty() {
                continue;
            }
            let placeholders = build_placeholders(2, chunk.len());
            let sql = format!(
                "SELECT po.publication_id, po.registry_id, po.surface_object_id,
                        object.object_key, po.object_kind, po.expected_hash,
                        po.expected_size,
                        CASE WHEN EXISTS (
                          SELECT 1 FROM registry_publication_placements required
                           WHERE required.publication_id = po.publication_id
                             AND required.required = 1)
                        AND NOT EXISTS (
                          SELECT 1 FROM registry_publication_placements required
                           WHERE required.publication_id = po.publication_id
                             AND required.required = 1
                             AND NOT EXISTS (
                               SELECT 1 FROM object_placements presence
                                WHERE presence.surface_object_id = po.surface_object_id
                                  AND presence.placement_id = required.placement_id
                                  AND presence.state = 'present'
                                  AND presence.observed_hash = po.expected_hash
                                  AND presence.observed_size = po.expected_size))
                        THEN 1 ELSE 0 END
                   FROM registry_publication_objects po
                   JOIN surface_objects object ON object.id = po.surface_object_id
                  WHERE po.publication_id = ?1
                    AND object.object_key IN ({placeholders})"
            );
            let mut params = Vec::with_capacity(chunk.len() + 1);
            params.push(crate::value::Value::Text(publication_id.to_owned()));
            for key in chunk {
                params.push(crate::value::Value::Text(key.clone()));
            }
            let rows = self.backend.query(&sql, &params).await?;
            for row in rows {
                let record = RegistryPublicationUploadObjectRecord {
                    publication_id: row.get(0)?,
                    registry_id: row.get(1)?,
                    surface_object_id: row.get(2)?,
                    object_key: row.get(3)?,
                    object_kind: row.get(4)?,
                    expected_hash: row.get(5)?,
                    expected_size: row.get(6)?,
                    verified: row.get(7)?,
                };
                by_id.insert(record.surface_object_id, record);
            }
        }

        let mut records = by_id.into_values().collect::<Vec<_>>();
        records.sort_by(|left, right| {
            let left_pointer = left.object_kind == "mutable_pointer";
            let right_pointer = right.object_kind == "mutable_pointer";
            left_pointer
                .cmp(&right_pointer)
                .then_with(|| left.object_key.cmp(&right.object_key))
                .then_with(|| left.surface_object_id.cmp(&right.surface_object_id))
        });
        Ok(records)
    }

    async fn load_parent_publication_objects(
        &self,
        parent_publication_id: &str,
        registry_id: i64,
    ) -> Result<Vec<ParentObjectRow>> {
        let rows = self
            .backend
            .query(
                "SELECT object.object_key, po.expected_hash, po.expected_size, po.object_kind
                   FROM registry_publication_objects po
                   JOIN surface_objects object ON object.id = po.surface_object_id
                  WHERE po.publication_id = ?1
                    AND po.registry_id = ?2",
                &vals![parent_publication_id, registry_id],
            )
            .await?;
        rows.into_iter()
            .map(|row| {
                Ok(ParentObjectRow {
                    object_key: row.get(0)?,
                    expected_hash: row.get(1)?,
                    expected_size: row.get(2)?,
                    object_kind: row.get(3)?,
                })
            })
            .collect()
    }

    async fn delta_publication_object_counts(
        &self,
        publication_id: &str,
        parent_publication_id: &str,
    ) -> Result<(usize, usize)> {
        let row = self
            .backend
            .query_opt(
                "SELECT
                   (SELECT COUNT(*)
                      FROM registry_publication_objects cur
                      JOIN registry_publication_objects prev
                        ON prev.publication_id = ?2
                       AND prev.registry_id = cur.registry_id
                       AND prev.surface_object_id = cur.surface_object_id
                       AND prev.object_kind = cur.object_kind
                       AND prev.expected_hash = cur.expected_hash
                       AND prev.expected_size = cur.expected_size
                     WHERE cur.publication_id = ?1),
                   (SELECT COUNT(*)
                      FROM registry_publication_objects
                     WHERE publication_id = ?1)",
                &vals![publication_id, parent_publication_id],
            )
            .await?
            .context("delta publication object count query returned no row")?;
        let reused: i64 = row.get(0)?;
        let total: i64 = row.get(1)?;
        Ok((
            usize::try_from(reused).context("reused object count out of range")?,
            usize::try_from(total).context("total object count out of range")?,
        ))
    }
}

/// Appends portable bulk-clone SQL statements for copying unchanged rows from
/// `parent_publication_id` into `publication_id`.
///
/// For `<= 500` excluded paths, emits one `INSERT INTO ... SELECT ... WHERE
/// object_key NOT IN (...)`. For larger exclusion sets, clones the parent rows
/// in one `INSERT INTO ... SELECT` and deletes excluded paths in 500-key chunks
/// so bind-parameter limits on SQLite, PostgreSQL, and MySQL are respected.
fn push_bulk_clone_statements(
    statements: &mut Vec<CheckedStatement>,
    publication_id: &str,
    parent_publication_id: &str,
    registry_id: i64,
    excluded_in_parent: &[&str],
    parent_object_count: usize,
    reused_object_count: usize,
) -> Result<()> {
    if excluded_in_parent.is_empty() {
        statements.push(CheckedStatement::exact(
            "INSERT INTO registry_publication_objects
               (publication_id, registry_id, surface_object_id,
                object_kind, expected_hash, expected_size)
             SELECT ?1, prev.registry_id, prev.surface_object_id,
                    prev.object_kind, prev.expected_hash, prev.expected_size
               FROM registry_publication_objects prev
               JOIN surface_objects obj
                 ON obj.id = prev.surface_object_id
                AND obj.registry_id = prev.registry_id
                AND obj.lifecycle_state = 'active'
              WHERE prev.publication_id = ?2
                AND prev.registry_id = ?3",
            vals![publication_id, parent_publication_id, registry_id],
            u64::try_from(reused_object_count)?,
        ));
        return Ok(());
    }

    if excluded_in_parent.len() <= SQL_PATH_BIND_CHUNK_SIZE {
        let placeholders = build_placeholders(4, excluded_in_parent.len());
        let sql = format!(
            "INSERT INTO registry_publication_objects
               (publication_id, registry_id, surface_object_id,
                object_kind, expected_hash, expected_size)
             SELECT ?1, prev.registry_id, prev.surface_object_id,
                    prev.object_kind, prev.expected_hash, prev.expected_size
               FROM registry_publication_objects prev
               JOIN surface_objects obj
                 ON obj.id = prev.surface_object_id
                AND obj.registry_id = prev.registry_id
                AND obj.lifecycle_state = 'active'
              WHERE prev.publication_id = ?2
                AND prev.registry_id = ?3
                AND obj.object_key NOT IN ({placeholders})"
        );
        let mut params = Vec::with_capacity(excluded_in_parent.len() + 3);
        params.push(crate::value::Value::Text(publication_id.to_owned()));
        params.push(crate::value::Value::Text(parent_publication_id.to_owned()));
        params.push(crate::value::Value::Int(registry_id));
        for &path in excluded_in_parent {
            params.push(crate::value::Value::Text(path.to_owned()));
        }
        statements.push(CheckedStatement::exact(
            sql,
            params,
            u64::try_from(reused_object_count)?,
        ));
        return Ok(());
    }

    // Large exclusion set (> 500 paths): bulk-clone all parent rows first, then
    // remove excluded paths in bounded 500-parameter chunks inside the same
    // atomic transaction.
    statements.push(CheckedStatement::exact(
        "INSERT INTO registry_publication_objects
           (publication_id, registry_id, surface_object_id,
            object_kind, expected_hash, expected_size)
         SELECT ?1, prev.registry_id, prev.surface_object_id,
                prev.object_kind, prev.expected_hash, prev.expected_size
           FROM registry_publication_objects prev
           JOIN surface_objects obj
             ON obj.id = prev.surface_object_id
            AND obj.registry_id = prev.registry_id
            AND obj.lifecycle_state = 'active'
          WHERE prev.publication_id = ?2
            AND prev.registry_id = ?3",
        vals![publication_id, parent_publication_id, registry_id],
        u64::try_from(parent_object_count)?,
    ));

    for chunk in excluded_in_parent.chunks(SQL_PATH_BIND_CHUNK_SIZE) {
        let placeholders = build_placeholders(3, chunk.len());
        let sql = format!(
            "DELETE FROM registry_publication_objects
              WHERE publication_id = ?1
                AND registry_id = ?2
                AND surface_object_id IN (
                  SELECT id FROM surface_objects
                   WHERE registry_id = ?2
                     AND cache_id IS NULL
                     AND object_key IN ({placeholders})
                )"
        );
        let mut params = Vec::with_capacity(chunk.len() + 2);
        params.push(crate::value::Value::Text(publication_id.to_owned()));
        params.push(crate::value::Value::Int(registry_id));
        for &path in chunk {
            params.push(crate::value::Value::Text(path.to_owned()));
        }
        statements.push(CheckedStatement::exact(
            sql,
            params,
            u64::try_from(chunk.len())?,
        ));
    }
    Ok(())
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use crate::db::{
        NewRegistryPublication, NewSurfacePlacementSpec, SetRegistryPublicationPlacement,
        SurfaceTarget,
    };
    use crate::dialect::Dialect;

    fn hash_for(seed: &str) -> String {
        hex::encode(Sha256::digest(seed.as_bytes()))
    }

    fn compute_digest(objects: &[RegistryPublicationManifestObject]) -> String {
        let map = objects
            .iter()
            .map(|o| {
                (
                    o.object_key.as_str(),
                    (
                        o.expected_hash.as_str(),
                        o.expected_size,
                        o.object_kind.as_str(),
                    ),
                )
            })
            .collect::<BTreeMap<_, _>>();
        canonical_inventory_digest(&map).unwrap()
    }

    async fn seed_registry_and_committed_parent(
        db: &Database,
        slug: &str,
        parent_id: &str,
        objects: &[RegistryPublicationManifestObject],
    ) -> (i64, i64) {
        let registry_id = db.register_registry(slug, &[], false).await.unwrap();
        let binding = db
            .ensure_instance_default_binding(
                "deployment_r2",
                None,
                Some(aos_hub_model::binding::DEPLOYMENT_R2_ATTACHMENT),
            )
            .await
            .unwrap();
        let surface = SurfaceTarget::Registry(registry_id);
        let placement = db
            .create_surface_placement(&NewSurfacePlacementSpec {
                surface,
                name: "primary".into(),
                binding_id: binding.id,
                prefix: slug.into(),
                kind: "complete".into(),
                desired_state: "active".into(),
                hash_range: None,
                desired_read_enabled: true,
                read_order: 0,
                requires_conditional_writes: false,
            })
            .await
            .unwrap();
        let placement = db
            .observe_surface_placement(placement.id, "ready", "complete", 1)
            .await
            .unwrap();
        let revision = db
            .binding_write_state(binding.id)
            .await
            .unwrap()
            .unwrap()
            .current_write_revision
            .unwrap();
        db.bind_surface_placement_write_capability(placement.id, revision)
            .await
            .unwrap();
        db.create_surface_write_authority(
            surface,
            &format!("{slug}-writer"),
            placement.id,
            placement.resource_version,
            placement.write_spec_version,
            revision,
        )
        .await
        .unwrap();

        let digest = compute_digest(objects);
        db.create_registry_publication(&NewRegistryPublication {
            publication_id: parent_id.into(),
            registry_id,
            generation: format!("gen-parent-{slug}"),
            manifest_digest: digest,
            refs_digest: hash_for("parent-refs"),
            default_commit: Some(hash_for("parent-commit")),
            parent_publication_id: None,
        })
        .await
        .unwrap();

        for chunk in objects.chunks(crate::db::MAX_REGISTRY_MANIFEST_ADMISSION_BATCH) {
            db.admit_registry_publication_manifest_objects(registry_id, parent_id, chunk)
                .await
                .unwrap();
        }
        db.set_registry_publication_placement(&SetRegistryPublicationPlacement {
            publication_id: parent_id.into(),
            placement_id: placement.id,
            required: true,
            state: "preparing".into(),
            observed_at: 10,
        })
        .await
        .unwrap();

        // Mark every parent object present on the placement and promote to ready.
        let uploaded = db
            .registry_publication_upload_objects(parent_id)
            .await
            .unwrap();
        for obj in &uploaded {
            let etag = format!("etag-{}", obj.surface_object_id);
            db.record_registry_publication_object_presence(
                parent_id,
                obj.surface_object_id,
                placement.id,
                &obj.expected_hash,
                obj.expected_size,
                Some(etag.as_str()),
                11,
            )
            .await
            .unwrap();
        }

        // Advance parent publication directly to ready & current head.
        db.advance_registry_publication_fenced(
            parent_id,
            "preparing",
            "writing_pointers",
            12,
            None,
        )
        .await
        .unwrap();
        let placement_row = db.surface_placement(placement.id).await.unwrap().unwrap();
        let wm = placement_row.watermark_resource_version.unwrap();
        let placement_row = db
            .begin_registry_pointer_advance(
                parent_id,
                placement.id,
                placement_row.resource_version,
                wm,
                13,
            )
            .await
            .unwrap();
        db.promote_registry_publication_mutable_objects(parent_id)
            .await
            .unwrap();
        db.finalize_registry_pointer_advance(
            parent_id,
            placement.id,
            placement_row.resource_version,
            placement_row.watermark_resource_version.unwrap(),
            14,
        )
        .await
        .unwrap();
        db.advance_registry_publication_fenced(parent_id, "writing_pointers", "ready", 15, None)
            .await
            .unwrap();
        let head_version = db
            .registry_publication_state(registry_id)
            .await
            .unwrap()
            .map(|state| state.resource_version);
        db.set_current_registry_publication(registry_id, parent_id, head_version)
            .await
            .unwrap();

        (registry_id, placement.id)
    }

    #[tokio::test]
    async fn delta_publication_clones_unchanged_adds_updates_removes_and_matches_full_digest() {
        let db = Database::open_in_memory().await.unwrap();
        let keep_1 = RegistryPublicationManifestObject {
            object_key: "objects/aa/keep1".into(),
            expected_hash: hash_for("keep1"),
            expected_size: 100,
            object_kind: "immutable".into(),
        };
        let keep_2 = RegistryPublicationManifestObject {
            object_key: "objects/bb/keep2".into(),
            expected_hash: hash_for("keep2"),
            expected_size: 200,
            object_kind: "immutable".into(),
        };
        let remove_me = RegistryPublicationManifestObject {
            object_key: "objects/cc/remove".into(),
            expected_hash: hash_for("remove"),
            expected_size: 50,
            object_kind: "immutable".into(),
        };
        let head_v1 = RegistryPublicationManifestObject {
            object_key: "HEAD".into(),
            expected_hash: hash_for("head-v1"),
            expected_size: 23,
            object_kind: "mutable_pointer".into(),
        };
        let refs_v1 = RegistryPublicationManifestObject {
            object_key: "info/refs".into(),
            expected_hash: hash_for("refs-v1"),
            expected_size: 80,
            object_kind: "mutable_pointer".into(),
        };

        let (registry_id, placement_id) = seed_registry_and_committed_parent(
            &db,
            "delta-basic",
            "pubparent00000000000000000000001",
            &[
                keep_1.clone(),
                keep_2.clone(),
                remove_me.clone(),
                head_v1.clone(),
                refs_v1.clone(),
            ],
        )
        .await;

        // Delta: keep keep_1, keep_2, head_v1; remove remove_me; add new_obj; update info/refs.
        let new_obj = RegistryPublicationManifestObject {
            object_key: "objects/dd/new".into(),
            expected_hash: hash_for("new"),
            expected_size: 300,
            object_kind: "immutable".into(),
        };
        let refs_v2 = RegistryPublicationManifestObject {
            object_key: "info/refs".into(),
            expected_hash: hash_for("refs-v2"),
            expected_size: 84,
            object_kind: "mutable_pointer".into(),
        };
        let full_v2 = vec![
            keep_1.clone(),
            keep_2.clone(),
            head_v1.clone(),
            new_obj.clone(),
            refs_v2.clone(),
        ];
        let expected_digest = compute_digest(&full_v2);

        let delta_req = NewDeltaRegistryPublication {
            publication_id: "pubdelta000000000000000000000002".into(),
            registry_id,
            generation: "gen-delta-2".into(),
            refs_digest: hash_for("refs-v2"),
            default_commit: Some(hash_for("commit-v2")),
            parent_publication_id: "pubparent00000000000000000000001".into(),
            expected_inventory_digest: expected_digest.clone(),
            caller_scope_token: "caller-scope-1".into(),
            added_or_updated_objects: vec![new_obj.clone(), refs_v2.clone()],
            removed_paths: vec![remove_me.object_key.clone()],
            placement_ids: vec![placement_id],
            now: 20,
        };
        let result = db
            .begin_delta_registry_publication(&delta_req)
            .await
            .unwrap();
        assert_eq!(result.publication_id, "pubdelta000000000000000000000002");
        assert_eq!(result.reused_object_count, 3);
        assert_eq!(result.total_object_count, 5);

        // Sealed manifest session exists and matches exact object count.
        let session = db
            .registry_publication_manifest_session(&result.publication_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(session.state, "sealed");
        assert_eq!(session.expected_object_count, 5);
        assert_eq!(session.admitted_object_count, 5);
        assert!(session.lease_expires_at.is_none());

        // Delta upload objects return ONLY the 2 unverified delta objects!
        let upload_objects = db
            .registry_publication_delta_upload_objects(
                &result.publication_id,
                &[new_obj.object_key.clone(), refs_v2.object_key.clone()],
            )
            .await
            .unwrap();
        assert_eq!(upload_objects.len(), 2);
        assert_eq!(upload_objects[0].object_key, "objects/dd/new");
        assert!(!upload_objects[0].verified);
        assert_eq!(upload_objects[1].object_key, "info/refs");
        assert!(!upload_objects[1].verified);

        // Cloned objects in full view are already verified!
        let full_objects = db
            .registry_publication_upload_objects(&result.publication_id)
            .await
            .unwrap();
        assert_eq!(full_objects.len(), 5);
        assert_eq!(full_objects.iter().filter(|o| o.verified).count(), 3);
        assert_eq!(full_objects.iter().filter(|o| !o.verified).count(), 2);

        // Changed object count counts added (1) + updated (1) + removed (1) = 3!
        assert_eq!(
            db.registry_publication_changed_object_count(&result.publication_id)
                .await
                .unwrap(),
            3
        );

        // Idempotent retry returns the exact same publication cleanly!
        let retry_req = NewDeltaRegistryPublication {
            publication_id: "pubdelta-retry-different-id".into(),
            ..delta_req
        };
        let retry = db
            .begin_delta_registry_publication(&retry_req)
            .await
            .unwrap();
        assert_eq!(retry, result);
    }

    #[tokio::test]
    async fn delta_publication_fails_closed_on_tampered_digest_bad_parent_and_overlap() {
        let db = Database::open_in_memory().await.unwrap();
        let head = RegistryPublicationManifestObject {
            object_key: "HEAD".into(),
            expected_hash: hash_for("head"),
            expected_size: 20,
            object_kind: "mutable_pointer".into(),
        };
        let obj = RegistryPublicationManifestObject {
            object_key: "objects/aa/one".into(),
            expected_hash: hash_for("one"),
            expected_size: 10,
            object_kind: "immutable".into(),
        };
        let (registry_id, placement_id) = seed_registry_and_committed_parent(
            &db,
            "delta-fail-closed",
            "pubparent00000000000000000000010",
            &[head.clone(), obj.clone()],
        )
        .await;
        let other_registry_id = db.register_registry("other-reg", &[], false).await.unwrap();

        let new_obj = RegistryPublicationManifestObject {
            object_key: "objects/bb/two".into(),
            expected_hash: hash_for("two"),
            expected_size: 15,
            object_kind: "immutable".into(),
        };
        let valid_digest = compute_digest(&[head.clone(), obj.clone(), new_obj.clone()]);

        // 1. Tampered expected_inventory_digest fails closed with DigestMismatch and leaves no row.
        let tampered = NewDeltaRegistryPublication {
            publication_id: "pubtampered000000000000000000001".into(),
            registry_id,
            generation: "gen-tampered".into(),
            refs_digest: hash_for("refs"),
            default_commit: None,
            parent_publication_id: "pubparent00000000000000000000010".into(),
            expected_inventory_digest: "f".repeat(64),
            caller_scope_token: "caller".into(),
            added_or_updated_objects: vec![new_obj.clone()],
            removed_paths: vec![],
            placement_ids: vec![placement_id],
            now: 20,
        };
        assert!(matches!(
            db.begin_delta_registry_publication(&tampered).await,
            Err(DeltaPublicationDbError::DigestMismatch { .. })
        ));
        assert!(
            db.registry_publication("pubtampered000000000000000000001")
                .await
                .unwrap()
                .is_none()
        );

        // 2. Wrong registry fails closed with ParentMismatch.
        let wrong_reg = NewDeltaRegistryPublication {
            publication_id: "pubwrongreg000000000000000000001".into(),
            registry_id: other_registry_id,
            expected_inventory_digest: valid_digest.clone(),
            ..tampered.clone()
        };
        assert!(matches!(
            db.begin_delta_registry_publication(&wrong_reg).await,
            Err(DeltaPublicationDbError::ParentMismatch(_))
        ));

        // 3. Uncommitted parent fails closed with ParentMismatch.
        db.create_registry_publication(&NewRegistryPublication {
            publication_id: "pubuncommitted000000000000000001".into(),
            registry_id,
            generation: "gen-uncommitted".into(),
            manifest_digest: hash_for("uncommitted"),
            refs_digest: hash_for("refs"),
            default_commit: None,
            parent_publication_id: Some("pubparent00000000000000000000010".into()),
        })
        .await
        .unwrap();
        let uncommitted_parent = NewDeltaRegistryPublication {
            publication_id: "pubchildofuncommitted00000000001".into(),
            parent_publication_id: "pubuncommitted000000000000000001".into(),
            expected_inventory_digest: valid_digest.clone(),
            ..tampered.clone()
        };
        assert!(matches!(
            db.begin_delta_registry_publication(&uncommitted_parent)
                .await,
            Err(DeltaPublicationDbError::ParentMismatch(_))
        ));

        // 4. Overlapping added + removed path fails closed with InvalidInput.
        let overlap = NewDeltaRegistryPublication {
            publication_id: "puboverlap0000000000000000000001".into(),
            removed_paths: vec![new_obj.object_key.clone()],
            expected_inventory_digest: valid_digest.clone(),
            ..tampered.clone()
        };
        assert!(matches!(
            db.begin_delta_registry_publication(&overlap).await,
            Err(DeltaPublicationDbError::InvalidInput(_))
        ));

        // 5. Duplicate removed_paths fails closed with InvalidInput.
        let dup_removed = NewDeltaRegistryPublication {
            publication_id: "pubdupremove00000000000000000001".into(),
            added_or_updated_objects: vec![],
            removed_paths: vec![obj.object_key.clone(), obj.object_key.clone()],
            expected_inventory_digest: valid_digest,
            ..tampered
        };
        assert!(matches!(
            db.begin_delta_registry_publication(&dup_removed).await,
            Err(DeltaPublicationDbError::InvalidInput(_))
        ));
    }

    #[tokio::test]
    async fn delta_publication_handles_large_parent_and_chunked_exclusions_above_500() {
        let db = Database::open_in_memory().await.unwrap();
        let mut parent_objects = Vec::with_capacity(2_050);
        parent_objects.push(RegistryPublicationManifestObject {
            object_key: "HEAD".into(),
            expected_hash: hash_for("head-large"),
            expected_size: 20,
            object_kind: "mutable_pointer".into(),
        });
        for index in 0..2_049 {
            parent_objects.push(RegistryPublicationManifestObject {
                object_key: format!("objects/{:02x}/item-{index:04}", index % 256),
                expected_hash: hash_for(&format!("large-item-{index}")),
                expected_size: 64,
                object_kind: "immutable".into(),
            });
        }
        let (registry_id, placement_id) = seed_registry_and_committed_parent(
            &db,
            "delta-large-chunked",
            "publargeparent000000000000000001",
            &parent_objects,
        )
        .await;

        // Remove 600 objects (> SQL_PATH_BIND_CHUNK_SIZE=500!) and add 5 new objects + update HEAD.
        let removed_paths: Vec<String> = parent_objects[1..=600]
            .iter()
            .map(|o| o.object_key.clone())
            .collect();
        let mut added_or_updated = vec![RegistryPublicationManifestObject {
            object_key: "HEAD".into(),
            expected_hash: hash_for("head-large-v2"),
            expected_size: 24,
            object_kind: "mutable_pointer".into(),
        }];
        for idx in 0..5 {
            added_or_updated.push(RegistryPublicationManifestObject {
                object_key: format!("objects/ff/delta-{idx}"),
                expected_hash: hash_for(&format!("delta-new-{idx}")),
                expected_size: 128,
                object_kind: "immutable".into(),
            });
        }
        let mut full_v2 = parent_objects[601..].to_vec();
        full_v2.extend(added_or_updated.clone());
        let expected_digest = compute_digest(&full_v2);

        let result = db
            .begin_delta_registry_publication(&NewDeltaRegistryPublication {
                publication_id: "publargedelta0000000000000000002".into(),
                registry_id,
                generation: "gen-large-delta-2".into(),
                refs_digest: hash_for("large-refs-v2"),
                default_commit: Some(hash_for("large-commit-v2")),
                parent_publication_id: "publargeparent000000000000000001".into(),
                expected_inventory_digest: expected_digest,
                caller_scope_token: "caller-large".into(),
                added_or_updated_objects: added_or_updated.clone(),
                removed_paths: removed_paths.clone(),
                placement_ids: vec![placement_id],
                now: 30,
            })
            .await
            .unwrap();

        assert_eq!(result.reused_object_count, 1_449);
        assert_eq!(result.total_object_count, 1_455);
        // Changed count = 6 added/updated + 600 removed = 606!
        assert_eq!(
            db.registry_publication_changed_object_count(&result.publication_id)
                .await
                .unwrap(),
            606
        );
        let upload = db
            .registry_publication_delta_upload_objects(
                &result.publication_id,
                &added_or_updated
                    .iter()
                    .map(|o| o.object_key.clone())
                    .collect::<Vec<_>>(),
            )
            .await
            .unwrap();
        assert_eq!(upload.len(), 6);
    }

    #[test]
    fn bulk_clone_sql_translates_cleanly_for_sqlite_postgres_and_mysql() {
        let mut stmts = Vec::new();
        let small = vec!["HEAD", "info/refs"];
        push_bulk_clone_statements(&mut stmts, "pub2", "pub1", 7, &small, 100, 98).unwrap();
        let large: Vec<String> = (0..600).map(|i| format!("objects/aa/k-{i}")).collect();
        let large_refs: Vec<&str> = large.iter().map(String::as_str).collect();
        push_bulk_clone_statements(&mut stmts, "pub3", "pub1", 7, &large_refs, 1000, 400).unwrap();

        for dialect in [Dialect::Sqlite, Dialect::Postgres, Dialect::Mysql] {
            for stmt in &stmts {
                let translated = dialect.translate(&stmt.statement.sql).unwrap();
                assert!(!translated.sql.is_empty());
                assert!(translated.param_order.len() >= stmt.statement.params.len());
            }
        }
    }

    #[tokio::test]
    async fn delta_publication_retry_fails_closed_on_altered_delta_conflict_or_unsealed_session() {
        let db = Database::open_in_memory().await.unwrap();
        let head = RegistryPublicationManifestObject {
            object_key: "HEAD".into(),
            expected_hash: hash_for("head-retry"),
            expected_size: 20,
            object_kind: "mutable_pointer".into(),
        };
        let keep = RegistryPublicationManifestObject {
            object_key: "objects/aa/keep".into(),
            expected_hash: hash_for("keep-retry"),
            expected_size: 16,
            object_kind: "immutable".into(),
        };
        let removable = RegistryPublicationManifestObject {
            object_key: "objects/bb/removable".into(),
            expected_hash: hash_for("removable-retry"),
            expected_size: 18,
            object_kind: "immutable".into(),
        };
        let parent_id = "pubretrypar000000000000000000001";
        let (registry_id, placement_id) = seed_registry_and_committed_parent(
            &db,
            "delta-retry-hardening",
            parent_id,
            &[head.clone(), keep.clone(), removable.clone()],
        )
        .await;

        let new_obj = RegistryPublicationManifestObject {
            object_key: "objects/cc/new".into(),
            expected_hash: hash_for("new-retry"),
            expected_size: 24,
            object_kind: "immutable".into(),
        };
        let v2_digest = compute_digest(&[head.clone(), keep.clone(), new_obj.clone()]);
        let valid_req = NewDeltaRegistryPublication {
            publication_id: "pubretrydelta0000000000000000002".into(),
            registry_id,
            generation: "gen-retry-2".into(),
            refs_digest: hash_for("refs-retry-2"),
            default_commit: Some(hash_for("commit-retry-2")),
            parent_publication_id: parent_id.into(),
            expected_inventory_digest: v2_digest.clone(),
            caller_scope_token: "caller-retry".into(),
            added_or_updated_objects: vec![new_obj.clone()],
            removed_paths: vec![removable.object_key.clone()],
            placement_ids: vec![placement_id],
            now: 20,
        };
        let created = db
            .begin_delta_registry_publication(&valid_req)
            .await
            .unwrap();
        assert_eq!(created.publication_id, "pubretrydelta0000000000000000002");

        // 1a. Retry with SAME (generation, expected_inventory_digest, parent)
        // but altered `added_or_updated_objects` fails closed with DigestMismatch!
        let mut altered_added = valid_req.clone();
        altered_added.added_or_updated_objects = vec![RegistryPublicationManifestObject {
            object_key: "objects/cc/other".into(),
            expected_hash: hash_for("other-retry"),
            expected_size: 24,
            object_kind: "immutable".into(),
        }];
        assert!(matches!(
            db.begin_delta_registry_publication(&altered_added).await,
            Err(DeltaPublicationDbError::DigestMismatch { .. })
        ));

        // 1b. Retry with SAME (generation, expected_inventory_digest, parent)
        // but altered `removed_paths` (omitting removal) fails closed with DigestMismatch!
        let mut altered_removed = valid_req.clone();
        altered_removed.removed_paths = vec![];
        assert!(matches!(
            db.begin_delta_registry_publication(&altered_removed).await,
            Err(DeltaPublicationDbError::DigestMismatch { .. })
        ));

        // 1c. Retry with SAME (generation, expected_inventory_digest, parent)
        // but nonexistent `removed_paths` fails closed with InvalidInput!
        let mut missing_removed = valid_req.clone();
        missing_removed.removed_paths = vec!["objects/zz/nonexistent".into()];
        assert!(matches!(
            db.begin_delta_registry_publication(&missing_removed).await,
            Err(DeltaPublicationDbError::InvalidInput(_))
        ));

        // 2a. Retry with SAME generation but different expected_inventory_digest fails closed with Conflict!
        let mut diff_digest = valid_req.clone();
        diff_digest.expected_inventory_digest = "a".repeat(64);
        assert!(matches!(
            db.begin_delta_registry_publication(&diff_digest).await,
            Err(DeltaPublicationDbError::Conflict(_))
        ));

        // 2b. Retry with SAME generation but different parent_publication_id fails closed with Conflict!
        let mut diff_parent = valid_req.clone();
        diff_parent.parent_publication_id = "pubotherparent000000000000000099".into();
        assert!(matches!(
            db.begin_delta_registry_publication(&diff_parent).await,
            Err(DeltaPublicationDbError::Conflict(_))
        ));

        // 3. Existing `(registry_id, generation)` with an unsealed (`accepting`)
        // chunked manifest session MUST fail closed with Conflict!
        let chunked_obj = RegistryPublicationManifestObject {
            object_key: "objects/dd/chunked".into(),
            expected_hash: hash_for("chunked-retry"),
            expected_size: 32,
            object_kind: "immutable".into(),
        };
        let chunked_digest = compute_digest(&[
            head.clone(),
            keep.clone(),
            removable.clone(),
            chunked_obj.clone(),
        ]);
        let chunked_pub_id = "pubchunkedaccepting0000000000003";
        db.create_registry_publication(&NewRegistryPublication {
            publication_id: chunked_pub_id.into(),
            registry_id,
            generation: "gen-chunked-accepting".into(),
            manifest_digest: chunked_digest.clone(),
            refs_digest: hash_for("refs-chunked"),
            default_commit: Some(hash_for("commit-chunked")),
            parent_publication_id: Some(parent_id.into()),
        })
        .await
        .unwrap();
        db.begin_registry_publication_manifest_session(
            chunked_pub_id,
            registry_id,
            &chunked_digest,
            4,
            "chunked-caller",
            25,
        )
        .await
        .unwrap();

        let delta_against_accepting = NewDeltaRegistryPublication {
            publication_id: "pubdeltaonaccepting0000000000004".into(),
            registry_id,
            generation: "gen-chunked-accepting".into(),
            refs_digest: hash_for("refs-chunked"),
            default_commit: Some(hash_for("commit-chunked")),
            parent_publication_id: parent_id.into(),
            expected_inventory_digest: chunked_digest,
            caller_scope_token: "delta-caller".into(),
            added_or_updated_objects: vec![chunked_obj],
            removed_paths: vec![],
            placement_ids: vec![placement_id],
            now: 26,
        };
        assert!(matches!(
            db.begin_delta_registry_publication(&delta_against_accepting)
                .await,
            Err(DeltaPublicationDbError::Conflict(_))
        ));
    }
}
