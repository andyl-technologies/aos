//! Batched registry-publication manifest inserts.
//!
//! Publication manifests remain invisible while `preparing`. This module uses
//! that lifecycle boundary to admit a page of logical surface objects and its
//! exact publication declarations in one checked transaction, replacing the
//! historical query/create/query/attach loop for every object.

use std::collections::BTreeSet;

use anyhow::{Context as _, Result, bail};
use sha2::{Digest as _, Sha256};

use crate::backend::CheckedStatement;

use super::{Database, validate_key_bytes};

/// Maximum manifest objects admitted by one database transaction.
pub const MAX_REGISTRY_MANIFEST_ADMISSION_BATCH: usize = 256;

/// Prefix carried by every server-issued monotonic manifest session lease
/// token (`PUB-M1`).
const MANIFEST_EPOCH_TOKEN_PREFIX: &str = "ep:";

/// Parses a server-issued monotonic manifest session lease token
/// (`"ep:<epoch>:<32-hex-owner-tag>"`).
///
/// Returns `Some((epoch, owner_tag))` when `token` carries a canonical
/// positive decimal epoch (`>= 1`) and a 32-character lowercase hexadecimal
/// owner tag, or `None` for caller-forged or malformed tokens.
#[must_use]
pub fn parse_manifest_session_lease_token(token: &str) -> Option<(i64, &str)> {
    let rest = token.strip_prefix(MANIFEST_EPOCH_TOKEN_PREFIX)?;
    let (epoch_str, owner_tag) = rest.split_once(':')?;
    if epoch_str.is_empty()
        || (epoch_str.len() > 1 && epoch_str.starts_with('0'))
        || !epoch_str.bytes().all(|byte| byte.is_ascii_digit())
        || owner_tag.len() != 32
        || !owner_tag
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return None;
    }
    let epoch = epoch_str.parse::<i64>().ok()?;
    (epoch >= 1).then_some((epoch, owner_tag))
}

pub(super) fn manifest_session_owner_tag(publication_id: &str, caller_scope: &str) -> String {
    let digest = Sha256::digest(
        format!("aos-hub/manifest-session-owner/v1\0{publication_id}\0{caller_scope}").as_bytes(),
    );
    hex::encode(&digest[..16])
}

pub(super) fn format_manifest_session_lease_token(epoch: i64, owner_tag: &str) -> Result<String> {
    if epoch < 1
        || owner_tag.len() != 32
        || !owner_tag
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        bail!("publication manifest epoch token parameters are invalid");
    }
    let token = format!("{MANIFEST_EPOCH_TOKEN_PREFIX}{epoch}:{owner_tag}");
    validate_key_bytes(&token, "publication manifest lease token", 64)?;
    Ok(token)
}

/// One validated object identity in a registry publication manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistryPublicationManifestObject {
    /// Surface-relative object key.
    pub object_key: String,
    /// Lowercase hexadecimal SHA-256 of the declared bytes.
    pub expected_hash: String,
    /// Exact declared byte length.
    pub expected_size: i64,
    /// `immutable` or `mutable_pointer`.
    pub object_kind: String,
}

/// Durable progress for one resumable publication-manifest admission.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistryPublicationManifestSessionRecord {
    /// Publication whose invisible manifest is being assembled.
    pub publication_id: String,
    /// Registry that owns the publication.
    pub registry_id: i64,
    /// Opaque ownership token required by append and seal operations.
    pub lease_token: String,
    /// Digest of the complete canonical manifest declared at begin time.
    pub manifest_digest: String,
    /// Exact number of objects expected before sealing.
    pub expected_object_count: i64,
    /// Number of objects durably accepted so far.
    pub admitted_object_count: i64,
    /// Zero-based index of the next page the server will accept.
    pub next_chunk_index: i64,
    /// `accepting` or `sealed`.
    pub state: String,
    /// Lease deadline while accepting, or `None` after sealing.
    pub lease_expires_at: Option<i64>,
    /// Optimistic-concurrency version.
    pub resource_version: i64,
}

impl RegistryPublicationManifestSessionRecord {
    /// Returns the server-issued monotonic epoch carried by this session's
    /// `lease_token`, or `None` once masked on a sealed session.
    #[must_use]
    pub fn epoch(&self) -> Option<i64> {
        parse_manifest_session_lease_token(&self.lease_token).map(|(epoch, _)| epoch)
    }
}

const MANIFEST_SESSION_LEASE_SECONDS: i64 = 15 * 60;

impl Database {
    /// Creates or resumes a bounded manifest-admission session atomically with
    /// a server-issued monotonic epoch (`PUB-M1`).
    ///
    /// The `registry_publications` row is locked and its durable
    /// `mutation_version` counter is incremented inside a single checked batch
    /// whenever a session is created, restored, or taken over after expiry.
    /// Because the counter lives on the publication row, it survives session
    /// deletion and guarantees every new, restored, or reclaimed session fences
    /// every earlier token. Unsealed creation, same-caller resumption, expired
    /// takeover, and sealed-session restoration require the publication to
    /// remain in `preparing`. An unexpired exact session may be resumed only by
    /// the same caller scope (preserving idempotent retries after a lost
    /// `begin` reply without disclosing tokens to competing callers). Resuming
    /// an already-sealed manifest session with exact matching metadata is
    /// permitted while the publication is in `preparing`, `writing_pointers`,
    /// or `ready`, and returns its continuation cursor with `lease_token`
    /// cleared so persisted tokens are never disclosed after sealing. A
    /// committed `ready` publication with no session row is admitted read-only
    /// only after verifying exact persisted object count and canonical SHA-256
    /// `manifest_digest`.
    ///
    /// When no session row exists in `preparing` — for example after a failed
    /// sealed publication is retried back into `preparing` — the method inspects
    /// persisted declarations: an empty inventory opens a fresh `accepting`
    /// session, while a complete inventory that has frozen required placements
    /// and matches `expected_object_count` and the recomputed canonical SHA-256
    /// `manifest_digest` atomically advances `mutation_version` and restores
    /// the `sealed` session (returned with `lease_token` cleared). Partial,
    /// unplaced, or divergent inventories fail closed.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed identity or counts, incompatible session
    /// metadata, an active lease owned by another caller, an unsealed session
    /// outside `preparing`, a sealed session outside `preparing`,
    /// `writing_pointers`, or exact-matching `ready`, a partial/unplaced/
    /// divergent persisted inventory when restoring a dropped session or
    /// replaying a `ready` publication without a session row, post-restore
    /// quarantine, or persistence failure.
    pub async fn begin_registry_publication_manifest_session(
        &self,
        publication_id: &str,
        registry_id: i64,
        manifest_digest: &str,
        expected_object_count: i64,
        lease_token: &str,
        now: i64,
    ) -> Result<RegistryPublicationManifestSessionRecord> {
        validate_key_bytes(publication_id, "publication id", 64)?;
        validate_key_bytes(manifest_digest, "publication manifest digest", 128)?;
        validate_key_bytes(lease_token, "publication manifest caller scope", 64)?;
        if registry_id <= 0 || expected_object_count <= 0 {
            bail!("publication manifest session metadata is invalid");
        }
        self.require_not_restore_quarantined().await?;
        let lease_expires_at = now
            .checked_add(MANIFEST_SESSION_LEASE_SECONDS)
            .ok_or_else(|| anyhow::anyhow!("publication manifest lease overflowed"))?;
        let owner_tag = manifest_session_owner_tag(publication_id, lease_token);

        for attempt in 0..4 {
            let pub_row = self
                .backend
                .query_opt(
                    "SELECT state, mutation_version
                       FROM registry_publications
                      WHERE publication_id = ?1
                        AND registry_id = ?2
                        AND manifest_digest = ?3",
                    &vals![publication_id, registry_id, manifest_digest],
                )
                .await?
                .ok_or_else(|| {
                    anyhow::anyhow!("publication does not exist for manifest session")
                })?;
            let pub_state: String = pub_row.get(0)?;
            let mutation_version: i64 = pub_row.get(1)?;

            let existing = self
                .registry_publication_manifest_session(publication_id)
                .await?;
            let batch_result = match existing {
                Some(session) if session.state == "sealed" => {
                    if !matches!(
                        pub_state.as_str(),
                        "preparing" | "writing_pointers" | "ready"
                    ) {
                        bail!("publication is no longer preparing, writing pointers, or ready");
                    }
                    if session.registry_id != registry_id
                        || session.manifest_digest != manifest_digest
                        || session.expected_object_count != expected_object_count
                    {
                        bail!("sealed publication manifest session metadata does not match");
                    }
                    self.backend
                        .checked_batch(&[
                            CheckedStatement::row_lock(
                                "registry_publications",
                                "state",
                                "publication_id = ?1 AND registry_id = ?2 AND manifest_digest = ?3 AND state IN ('preparing', 'writing_pointers', 'ready')",
                                vals![publication_id, registry_id, manifest_digest],
                                1,
                            ),
                            CheckedStatement::exact(
                                "UPDATE registry_publication_manifest_sessions
                                    SET updated_at = updated_at
                                  WHERE publication_id = ?1 AND registry_id = ?2
                                    AND manifest_digest = ?3 AND expected_object_count = ?4
                                    AND state = 'sealed'",
                                vals![
                                    publication_id,
                                    registry_id,
                                    manifest_digest,
                                    expected_object_count
                                ],
                                1,
                            ),
                        ])
                        .await
                }
                None if pub_state == "ready" => {
                    let objects = self
                        .registry_publication_upload_objects(publication_id)
                        .await?;
                    if i64::try_from(objects.len())? != expected_object_count {
                        bail!(
                            "committed publication object count does not match declared manifest count"
                        );
                    }
                    let computed_digest =
                        super::publication_delta::canonical_upload_objects_digest(&objects)?;
                    if computed_digest != manifest_digest {
                        bail!(
                            "committed publication inventory digest does not match declared manifest digest"
                        );
                    }
                    return Ok(RegistryPublicationManifestSessionRecord {
                        publication_id: publication_id.to_owned(),
                        registry_id,
                        lease_token: String::new(),
                        manifest_digest: manifest_digest.to_owned(),
                        expected_object_count,
                        admitted_object_count: expected_object_count,
                        next_chunk_index: 0,
                        state: "sealed".into(),
                        lease_expires_at: None,
                        resource_version: 1,
                    });
                }
                other => {
                    if pub_state != "preparing" {
                        bail!("publication is no longer preparing");
                    }
                    let next_epoch = mutation_version
                        .checked_add(1)
                        .context("publication manifest session epoch overflowed")?;
                    let issued_token = format_manifest_session_lease_token(next_epoch, &owner_tag)?;

                    match other {
                        Some(session)
                            if session.state == "accepting"
                                && session.lease_expires_at.is_some_and(|at| at > now) =>
                        {
                            if session.registry_id != registry_id
                                || session.manifest_digest != manifest_digest
                                || session.expected_object_count != expected_object_count
                            {
                                bail!(
                                    "active publication manifest session metadata does not match"
                                );
                            }
                            let same_owner =
                                parse_manifest_session_lease_token(&session.lease_token)
                                    .is_some_and(|(_, existing_tag)| existing_tag == owner_tag);
                            if !same_owner {
                                bail!(
                                    "publication manifest session is held by another active caller"
                                );
                            }
                            self.backend
                                .checked_batch(&[
                                    CheckedStatement::row_lock(
                                        "registry_publications",
                                        "state",
                                        "publication_id = ?1 AND registry_id = ?2 AND manifest_digest = ?3 AND state = 'preparing'",
                                        vals![publication_id, registry_id, manifest_digest],
                                        1,
                                    ),
                                    CheckedStatement::exact(
                                        "UPDATE registry_publication_manifest_sessions
                                            SET updated_at = updated_at
                                          WHERE publication_id = ?1 AND registry_id = ?2
                                            AND manifest_digest = ?3 AND expected_object_count = ?4
                                            AND state = 'accepting'
                                            AND lease_token = ?5
                                            AND lease_expires_at > ?6",
                                        vals![
                                            publication_id,
                                            registry_id,
                                            manifest_digest,
                                            expected_object_count,
                                            session.lease_token.as_str(),
                                            now
                                        ],
                                        1,
                                    ),
                                ])
                                .await
                        }
                        Some(session) if session.state == "accepting" => {
                            if session.registry_id != registry_id
                                || session.manifest_digest != manifest_digest
                                || session.expected_object_count != expected_object_count
                            {
                                bail!(
                                    "expired publication manifest session metadata does not match"
                                );
                            }
                            // Takeover of an expired session atomically advances the
                            // publication-level epoch counter and issues a strictly
                            // higher epoch token so every earlier token is fenced.
                            self.backend
                                .checked_batch(&[
                                    CheckedStatement::exact(
                                        "UPDATE registry_publications
                                            SET mutation_version = ?4
                                          WHERE publication_id = ?1 AND registry_id = ?2
                                            AND manifest_digest = ?3 AND state = 'preparing'
                                            AND mutation_version = ?5",
                                        vals![
                                            publication_id,
                                            registry_id,
                                            manifest_digest,
                                            next_epoch,
                                            mutation_version
                                        ],
                                        1,
                                    ),
                                    CheckedStatement::exact(
                                        "UPDATE registry_publication_manifest_sessions
                                            SET lease_token = ?4, lease_expires_at = ?5,
                                                updated_at = ?6, resource_version = resource_version + 1
                                          WHERE publication_id = ?1 AND registry_id = ?2
                                            AND manifest_digest = ?3 AND expected_object_count = ?7
                                            AND state = 'accepting'
                                            AND lease_expires_at <= ?6
                                            AND resource_version = ?8",
                                        vals![
                                            publication_id,
                                            registry_id,
                                            manifest_digest,
                                            issued_token.as_str(),
                                            lease_expires_at,
                                            now,
                                            expected_object_count,
                                            session.resource_version
                                        ],
                                        1,
                                    ),
                                ])
                                .await
                        }
                        Some(_) => bail!("publication manifest session is in an unexpected state"),
                        None => {
                            let inventory_row = self
                                .backend
                                .query_opt(
                                    "SELECT (SELECT COUNT(*)
                                               FROM registry_publication_objects object
                                              WHERE object.publication_id = publication.publication_id),
                                            (SELECT COUNT(*)
                                               FROM registry_publication_placements pp
                                              WHERE pp.publication_id = publication.publication_id
                                                AND pp.required = 1)
                                       FROM registry_publications publication
                                      WHERE publication.publication_id = ?1
                                        AND publication.registry_id = ?2
                                        AND publication.manifest_digest = ?3",
                                    &vals![publication_id, registry_id, manifest_digest],
                                )
                                .await?
                                .ok_or_else(|| {
                                    anyhow::anyhow!(
                                        "publication does not exist for manifest session"
                                    )
                                })?;
                            let admitted_count: i64 = inventory_row.get(0)?;
                            let required_placement_count: i64 = inventory_row.get(1)?;
                            let has_required_placements = required_placement_count > 0;

                            if admitted_count == 0 {
                                // Fresh session creation (including after a dropped session)
                                // atomically advances the durable publication epoch counter
                                // so earlier dropped tokens can never replay.
                                self.backend
                                    .checked_batch(&[
                                        CheckedStatement::exact(
                                            "UPDATE registry_publications
                                                SET mutation_version = ?4
                                              WHERE publication_id = ?1 AND registry_id = ?2
                                                AND manifest_digest = ?3 AND state = 'preparing'
                                                AND mutation_version = ?5",
                                            vals![
                                                publication_id,
                                                registry_id,
                                                manifest_digest,
                                                next_epoch,
                                                mutation_version
                                            ],
                                            1,
                                        ),
                                        CheckedStatement::exact(
                                            "INSERT INTO registry_publication_manifest_sessions
                                               (publication_id, registry_id, lease_token, manifest_digest,
                                                expected_object_count, admitted_object_count,
                                                next_chunk_index, state, lease_expires_at, created_at,
                                                updated_at)
                                             SELECT publication_id, registry_id, ?4, manifest_digest, ?5,
                                                    0, 0, 'accepting', ?6, ?7, ?7
                                               FROM registry_publications publication
                                              WHERE publication_id = ?1 AND registry_id = ?2
                                                AND manifest_digest = ?3 AND state = 'preparing'
                                                AND NOT EXISTS (SELECT 1
                                                  FROM registry_publication_objects object
                                                 WHERE object.publication_id = publication.publication_id)
                                             ON CONFLICT(publication_id) DO NOTHING",
                                            vals![
                                                publication_id,
                                                registry_id,
                                                manifest_digest,
                                                issued_token.as_str(),
                                                expected_object_count,
                                                lease_expires_at,
                                                now
                                            ],
                                            1,
                                        ),
                                    ])
                                    .await
                            } else if admitted_count == expected_object_count
                                && has_required_placements
                            {
                                // Restoring a previously sealed publication after failure
                                // and retry requires verifying the exact persisted object
                                // count and canonical SHA-256 manifest digest before
                                // atomically advancing the epoch and recreating the sealed
                                // session row.
                                let objects = self
                                    .registry_publication_upload_objects(publication_id)
                                    .await?;
                                if i64::try_from(objects.len())? != expected_object_count {
                                    bail!(
                                        "persisted publication object count does not match declared manifest count"
                                    );
                                }
                                let computed_digest =
                                    super::publication_delta::canonical_upload_objects_digest(
                                        &objects,
                                    )?;
                                if computed_digest != manifest_digest {
                                    bail!(
                                        "persisted publication inventory digest does not match declared manifest digest"
                                    );
                                }

                                self.backend
                                    .checked_batch(&[
                                        CheckedStatement::exact(
                                            "UPDATE registry_publications
                                                SET mutation_version = ?4
                                              WHERE publication_id = ?1 AND registry_id = ?2
                                                AND manifest_digest = ?3 AND state = 'preparing'
                                                AND mutation_version = ?5",
                                            vals![
                                                publication_id,
                                                registry_id,
                                                manifest_digest,
                                                next_epoch,
                                                mutation_version
                                            ],
                                            1,
                                        ),
                                        CheckedStatement::exact(
                                            "INSERT INTO registry_publication_manifest_sessions
                                               (publication_id, registry_id, lease_token, manifest_digest,
                                                expected_object_count, admitted_object_count,
                                                next_chunk_index, state, lease_expires_at, created_at,
                                                updated_at)
                                             SELECT publication_id, registry_id, ?4, manifest_digest, ?5,
                                                    ?5, 0, 'sealed', NULL, ?6, ?6
                                               FROM registry_publications publication
                                              WHERE publication_id = ?1 AND registry_id = ?2
                                                AND manifest_digest = ?3 AND state = 'preparing'
                                                AND (SELECT COUNT(*)
                                                  FROM registry_publication_objects object
                                                 WHERE object.publication_id = publication.publication_id) = ?5
                                                AND EXISTS (SELECT 1
                                                  FROM registry_publication_placements pp
                                                 WHERE pp.publication_id = publication.publication_id
                                                   AND pp.required = 1)
                                             ON CONFLICT(publication_id) DO NOTHING",
                                            vals![
                                                publication_id,
                                                registry_id,
                                                manifest_digest,
                                                issued_token.as_str(),
                                                expected_object_count,
                                                now
                                            ],
                                            1,
                                        ),
                                    ])
                                    .await
                            } else if admitted_count != expected_object_count {
                                bail!(
                                    "publication already contains {admitted_count} admitted objects but manifest declares {expected_object_count}"
                                );
                            } else {
                                bail!(
                                    "publication has {admitted_count} admitted objects without frozen required placements"
                                );
                            }
                        }
                    }
                }
            };

            match batch_result {
                Ok(()) => {
                    let mut session = self
                        .registry_publication_manifest_session(publication_id)
                        .await?
                        .ok_or_else(|| {
                            anyhow::anyhow!("publication manifest session disappeared")
                        })?;
                    if session.state == "sealed" {
                        // Never return a persisted lease token once a session is sealed.
                        session.lease_token.clear();
                    }
                    return Ok(session);
                }
                Err(error) if attempt < 3 => {
                    let message = format!("{error:#}");
                    if !message.contains("checked batch expected")
                        && !message.contains("checked lock group expected")
                    {
                        return Err(error);
                    }
                }
                Err(error) => return Err(error),
            }
        }
        bail!("publication manifest session could not be established under contention")
    }

    /// Returns one durable publication-manifest session.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed identity, malformed persisted state, or
    /// persistence failure.
    pub async fn registry_publication_manifest_session(
        &self,
        publication_id: &str,
    ) -> Result<Option<RegistryPublicationManifestSessionRecord>> {
        validate_key_bytes(publication_id, "publication id", 64)?;
        self.backend
            .query_opt(
                "SELECT publication_id, registry_id, lease_token,
                        manifest_digest, expected_object_count,
                        admitted_object_count, next_chunk_index, state,
                        lease_expires_at, resource_version
                   FROM registry_publication_manifest_sessions
                  WHERE publication_id = ?1",
                &vals![publication_id],
            )
            .await?
            .map(|row| {
                Ok(RegistryPublicationManifestSessionRecord {
                    publication_id: row.get(0)?,
                    registry_id: row.get(1)?,
                    lease_token: row.get(2)?,
                    manifest_digest: row.get(3)?,
                    expected_object_count: row.get(4)?,
                    admitted_object_count: row.get(5)?,
                    next_chunk_index: row.get(6)?,
                    state: row.get(7)?,
                    lease_expires_at: row.get(8)?,
                    resource_version: row.get(9)?,
                })
            })
            .transpose()
    }

    /// Atomically admits the next manifest page and advances its durable receipt.
    ///
    /// Retrying an already accepted page succeeds only when its digest and
    /// object count exactly match the stored receipt. New pages must arrive in
    /// order and before the ownership lease expires.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed input, a stale lease, an out-of-order or
    /// conflicting retry, duplicate paths across pages, incompatible objects,
    /// an oversized page, or persistence failure.
    pub async fn append_registry_publication_manifest_chunk(
        &self,
        publication_id: &str,
        lease_token: &str,
        chunk_index: i64,
        chunk_digest: &str,
        objects: &[RegistryPublicationManifestObject],
        now: i64,
    ) -> Result<RegistryPublicationManifestSessionRecord> {
        validate_key_bytes(publication_id, "publication id", 64)?;
        validate_key_bytes(lease_token, "publication manifest lease token", 64)?;
        let (token_epoch, _) =
            parse_manifest_session_lease_token(lease_token).ok_or_else(|| {
                anyhow::anyhow!(
                    "publication manifest lease token is malformed or missing server epoch"
                )
            })?;
        validate_key_bytes(chunk_digest, "publication manifest chunk digest", 128)?;
        validate_manifest_objects(objects)?;
        if chunk_index < 0 {
            bail!("publication manifest chunk index is invalid");
        }
        let session = self
            .registry_publication_manifest_session(publication_id)
            .await?
            .ok_or_else(|| anyhow::anyhow!("publication manifest session does not exist"))?;
        if session.lease_token != lease_token {
            bail!("publication manifest lease token is stale");
        }
        if chunk_index < session.next_chunk_index {
            let receipt = self
                .backend
                .query_opt(
                    "SELECT chunk_digest, object_count
                       FROM registry_publication_manifest_chunks
                      WHERE publication_id = ?1 AND chunk_index = ?2",
                    &vals![publication_id, chunk_index],
                )
                .await?
                .ok_or_else(|| anyhow::anyhow!("publication manifest receipt disappeared"))?;
            let persisted_digest: String = receipt.get(0)?;
            let persisted_count: i64 = receipt.get(1)?;
            if persisted_digest != chunk_digest || persisted_count != i64::try_from(objects.len())?
            {
                bail!("publication manifest chunk retry does not match its receipt");
            }
            return Ok(session);
        }
        if session.state != "accepting"
            || chunk_index != session.next_chunk_index
            || session.lease_expires_at.is_none_or(|at| at <= now)
        {
            bail!("publication manifest chunk is out of order or its lease expired");
        }
        let object_count = i64::try_from(objects.len())?;
        let admitted_object_count = session
            .admitted_object_count
            .checked_add(object_count)
            .ok_or_else(|| anyhow::anyhow!("publication manifest object count overflowed"))?;
        if admitted_object_count > session.expected_object_count {
            bail!("publication manifest contains more objects than declared");
        }
        let lease_expires_at = now
            .checked_add(MANIFEST_SESSION_LEASE_SECONDS)
            .ok_or_else(|| anyhow::anyhow!("publication manifest lease overflowed"))?;

        let mut statements = Vec::with_capacity(objects.len() * 3 + 3);
        statements.push(CheckedStatement::exact(
            "UPDATE registry_publications
                SET mutation_version = mutation_version + 1
              WHERE publication_id = ?1 AND registry_id = ?2
                AND state = 'preparing'
                AND mutation_version >= ?3",
            vals![publication_id, session.registry_id, token_epoch],
            1,
        ));
        push_manifest_object_statements(
            &mut statements,
            session.registry_id,
            publication_id,
            objects,
            now,
            false,
        );
        statements.push(CheckedStatement::exact(
            "INSERT INTO registry_publication_manifest_chunks
               (publication_id, chunk_index, chunk_digest, object_count,
                accepted_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(publication_id, chunk_index) DO NOTHING",
            vals![publication_id, chunk_index, chunk_digest, object_count, now],
            1,
        ));
        statements.push(CheckedStatement::exact(
            "UPDATE registry_publication_manifest_sessions
                SET admitted_object_count = ?4, next_chunk_index = ?3 + 1,
                    lease_expires_at = ?5, updated_at = ?6,
                    resource_version = resource_version + 1
              WHERE publication_id = ?1 AND lease_token = ?2
                AND state = 'accepting' AND next_chunk_index = ?3
                AND admitted_object_count = ?7 AND lease_expires_at > ?6
                AND expected_object_count >= ?4 AND resource_version = ?8",
            vals![
                publication_id,
                lease_token,
                chunk_index,
                admitted_object_count,
                lease_expires_at,
                now,
                session.admitted_object_count,
                session.resource_version
            ],
            1,
        ));
        self.backend.checked_batch(&statements).await?;
        self.registry_publication_manifest_session(publication_id)
            .await?
            .ok_or_else(|| anyhow::anyhow!("publication manifest session disappeared"))
    }

    /// Seals a complete manifest session against its exact publication rows.
    ///
    /// # Errors
    ///
    /// Returns an error for a stale token, expired or incomplete session,
    /// divergent publication inventory, or persistence failure.
    pub async fn seal_registry_publication_manifest_session(
        &self,
        publication_id: &str,
        lease_token: &str,
        placement_ids: &[i64],
        now: i64,
    ) -> Result<RegistryPublicationManifestSessionRecord> {
        validate_key_bytes(publication_id, "publication id", 64)?;
        validate_key_bytes(lease_token, "publication manifest lease token", 64)?;
        let (token_epoch, _) =
            parse_manifest_session_lease_token(lease_token).ok_or_else(|| {
                anyhow::anyhow!(
                    "publication manifest lease token is malformed or missing server epoch"
                )
            })?;
        let session = self
            .registry_publication_manifest_session(publication_id)
            .await?
            .ok_or_else(|| anyhow::anyhow!("publication manifest session does not exist"))?;
        if session.lease_token != lease_token {
            bail!("publication manifest lease token is stale");
        }
        if session.state == "sealed" {
            return Ok(session);
        }
        let placement_ids = placement_ids.iter().copied().collect::<BTreeSet<_>>();
        if placement_ids.is_empty() || placement_ids.iter().any(|id| *id <= 0) {
            bail!("publication manifest has no valid required placement");
        }
        if session.lease_expires_at.is_none_or(|at| at <= now) {
            bail!("publication manifest lease expired");
        }
        let mut statements = Vec::with_capacity(placement_ids.len() + 1);
        for placement_id in placement_ids {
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
                vals![publication_id, session.registry_id, placement_id, now],
                1,
            ));
        }
        statements.push(CheckedStatement::exact(
                "UPDATE registry_publication_manifest_sessions
                    SET state = 'sealed', lease_expires_at = NULL,
                        updated_at = ?3, resource_version = resource_version + 1
                  WHERE publication_id = ?1 AND lease_token = ?2
                    AND state = 'accepting' AND lease_expires_at > ?3
                    AND admitted_object_count = expected_object_count
                    AND admitted_object_count = (SELECT COUNT(*)
                      FROM registry_publication_objects object
                     WHERE object.publication_id = ?1)
                    AND EXISTS (SELECT 1 FROM registry_publications publication
                      WHERE publication.publication_id = ?1
                        AND publication.registry_id = registry_publication_manifest_sessions.registry_id
                        AND publication.state = 'preparing'
                        AND publication.mutation_version >= ?5
                        AND publication.manifest_digest = registry_publication_manifest_sessions.manifest_digest)
                    AND resource_version = ?4",
                vals![publication_id, lease_token, now, session.resource_version, token_epoch],
                1,
            ));
        self.backend.checked_batch(&statements).await?;
        self.registry_publication_manifest_session(publication_id)
            .await?
            .ok_or_else(|| anyhow::anyhow!("publication manifest session disappeared"))
    }

    /// Admits one bounded manifest page atomically.
    ///
    /// Existing immutable identities must match exactly. A historically
    /// immutable path classified as a mutable pointer may be converted while
    /// retaining its current visible publication owner; all other conflicts
    /// fail the checked transaction.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed or duplicate input, an oversized page,
    /// a publication outside `preparing`, an incompatible existing object, or
    /// persistence failure.
    pub async fn admit_registry_publication_manifest_objects(
        &self,
        registry_id: i64,
        publication_id: &str,
        objects: &[RegistryPublicationManifestObject],
    ) -> Result<()> {
        validate_key_bytes(publication_id, "publication id", 64)?;
        if registry_id <= 0 {
            bail!("registry publication manifest page is invalid");
        }
        validate_manifest_objects(objects)?;

        let now = super::unix_now();
        let mut statements = Vec::with_capacity(objects.len() * 3 + 1);
        statements.push(CheckedStatement::exact(
            "UPDATE registry_publications
                SET mutation_version = mutation_version + 1
              WHERE publication_id = ?1 AND registry_id = ?2
                AND state = 'preparing'",
            vals![publication_id, registry_id],
            1,
        ));
        push_manifest_object_statements(
            &mut statements,
            registry_id,
            publication_id,
            objects,
            now,
            true,
        );
        self.backend.checked_batch(&statements).await
    }
}

fn validate_manifest_objects(objects: &[RegistryPublicationManifestObject]) -> Result<()> {
    if objects.is_empty() || objects.len() > MAX_REGISTRY_MANIFEST_ADMISSION_BATCH {
        bail!("registry publication manifest page is invalid");
    }
    let mut paths = BTreeSet::new();
    for object in objects {
        validate_key_bytes(&object.object_key, "surface object key", 512)?;
        if !paths.insert(object.object_key.as_str())
            || object.expected_hash.len() != 64
            || !object
                .expected_hash
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            || object.expected_size < 0
            || !matches!(object.object_kind.as_str(), "immutable" | "mutable_pointer")
        {
            bail!("registry publication manifest object is invalid");
        }
    }
    Ok(())
}

pub(super) fn push_manifest_object_statements(
    statements: &mut Vec<CheckedStatement>,
    registry_id: i64,
    publication_id: &str,
    objects: &[RegistryPublicationManifestObject],
    now: i64,
    idempotent: bool,
) {
    for object in objects {
        if object.object_kind == "mutable_pointer" {
            statements.push(CheckedStatement::unchecked(
                "UPDATE surface_objects
                        SET object_kind = 'mutable_pointer', partition_key = NULL,
                            mutable_publication_id = COALESCE(
                              (SELECT state.current_publication_id
                                 FROM registry_publication_state state
                                WHERE state.registry_id = ?1), ?2),
                            updated_at = ?6, resource_version = resource_version + 1
                      WHERE registry_id = ?1 AND cache_id IS NULL
                        AND object_key = ?3 AND lifecycle_state = 'active'
                        AND object_kind = 'immutable'
                        AND mutable_publication_id IS NULL
                        AND EXISTS (SELECT 1 FROM registry_publications publication
                          WHERE publication.publication_id = ?2
                            AND publication.registry_id = ?1
                            AND publication.state = 'preparing')",
                vals![
                    registry_id,
                    publication_id,
                    object.object_key.as_str(),
                    object.expected_hash.as_str(),
                    object.expected_size,
                    now
                ],
            ));
        }
        let partition_key = (object.object_kind == "immutable")
            .then(|| Sha256::digest(object.object_key.as_bytes()).to_vec());
        statements.push(CheckedStatement::unchecked(
            "INSERT INTO surface_objects
                   (registry_id, cache_id, object_key, object_kind,
                    partition_key, content_hash, size, mutable_publication_id,
                    created_at, updated_at, accounting_origin_version)
                 SELECT ?1, NULL, ?3, ?4, ?7, ?5, ?6,
                        CASE WHEN ?4 = 'mutable_pointer' THEN ?2 ELSE NULL END,
                        ?8, ?8, 7
                   FROM registries registry
                  WHERE registry.id = ?1
                    AND EXISTS (SELECT 1 FROM registry_publications publication
                      WHERE publication.publication_id = ?2
                        AND publication.registry_id = ?1
                        AND publication.state = 'preparing')
                 ON CONFLICT(registry_id, object_key) DO NOTHING",
            vals![
                registry_id,
                publication_id,
                object.object_key.as_str(),
                object.object_kind.as_str(),
                object.expected_hash.as_str(),
                object.expected_size,
                partition_key,
                now
            ],
        ));
        let conflict = if idempotent {
            "DO UPDATE SET object_kind = excluded.object_kind, expected_hash = excluded.expected_hash, expected_size = excluded.expected_size"
        } else {
            "DO NOTHING"
        };
        statements.push(CheckedStatement::exact(
            format!(
                "INSERT INTO registry_publication_objects
                   (publication_id, registry_id, surface_object_id,
                    object_kind, expected_hash, expected_size)
                 SELECT publication.publication_id, publication.registry_id,
                        object.id, ?4, ?5, ?6
                   FROM registry_publications publication
                   JOIN surface_objects object
                     ON object.registry_id = publication.registry_id
                    AND object.cache_id IS NULL AND object.object_key = ?3
                  WHERE publication.publication_id = ?2
                    AND publication.registry_id = ?1
                    AND publication.state = 'preparing'
                    AND object.lifecycle_state = 'active'
                    AND object.object_kind = ?4
                    AND (?4 = 'mutable_pointer'
                      OR (object.content_hash = ?5 AND object.size = ?6))
                 ON CONFLICT(publication_id, surface_object_id) {conflict}"
            ),
            vals![
                registry_id,
                publication_id,
                object.object_key.as_str(),
                object.object_kind.as_str(),
                object.expected_hash.as_str(),
                object.expected_size
            ],
            1,
        ));
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use crate::db::NewRegistryPublication;
    use crate::db::SurfaceTarget;

    #[cfg(feature = "query-timing")]
    use crate::backend::QueryTimings;
    #[cfg(feature = "query-timing")]
    use crate::backend::SqlxBackend;
    #[cfg(feature = "query-timing")]
    use crate::backend::TimingBackend;

    #[tokio::test]
    async fn manifest_pages_are_atomic_and_idempotent() {
        let db = Database::open_in_memory().await.unwrap();
        let registry_id = db
            .register_registry("manifest-page", &[], false)
            .await
            .unwrap();
        db.create_registry_publication(&NewRegistryPublication {
            publication_id: "publication-page-test".into(),
            registry_id,
            generation: "generation-page-test".into(),
            manifest_digest: "a".repeat(64),
            refs_digest: "b".repeat(64),
            default_commit: None,
            parent_publication_id: None,
        })
        .await
        .unwrap();
        let objects = vec![
            RegistryPublicationManifestObject {
                object_key: "objects/aa/one".into(),
                expected_hash: "c".repeat(64),
                expected_size: 10,
                object_kind: "immutable".into(),
            },
            RegistryPublicationManifestObject {
                object_key: "HEAD".into(),
                expected_hash: "d".repeat(64),
                expected_size: 20,
                object_kind: "mutable_pointer".into(),
            },
        ];

        db.admit_registry_publication_manifest_objects(
            registry_id,
            "publication-page-test",
            &objects,
        )
        .await
        .unwrap();
        db.admit_registry_publication_manifest_objects(
            registry_id,
            "publication-page-test",
            &objects,
        )
        .await
        .unwrap();
        assert_eq!(
            db.registry_publication_upload_objects("publication-page-test")
                .await
                .unwrap()
                .len(),
            2
        );
        assert_eq!(
            db.list_active_surface_objects(SurfaceTarget::Registry(registry_id))
                .await
                .unwrap()
                .len(),
            2
        );

        let conflicting = [RegistryPublicationManifestObject {
            object_key: "objects/aa/one".into(),
            expected_hash: "e".repeat(64),
            expected_size: 10,
            object_kind: "immutable".into(),
        }];
        assert!(
            db.admit_registry_publication_manifest_objects(
                registry_id,
                "publication-page-test",
                &conflicting,
            )
            .await
            .is_err()
        );
        let object = db
            .surface_object_named(SurfaceTarget::Registry(registry_id), "objects/aa/one")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(object.content_hash, Some("c".repeat(64)));
    }

    #[tokio::test]
    async fn manifest_session_resumes_exact_chunks_and_fences_ownership() {
        let db = Database::open_in_memory().await.unwrap();
        let registry_id = db
            .register_registry("manifest-session", &[], false)
            .await
            .unwrap();
        let publication_id = "publication-manifest-session";
        let manifest_digest = "a".repeat(64);
        db.create_registry_publication(&NewRegistryPublication {
            publication_id: publication_id.into(),
            registry_id,
            generation: "generation-manifest-session".into(),
            manifest_digest: manifest_digest.clone(),
            refs_digest: "b".repeat(64),
            default_commit: None,
            parent_publication_id: None,
        })
        .await
        .unwrap();

        let session = db
            .begin_registry_publication_manifest_session(
                publication_id,
                registry_id,
                &manifest_digest,
                2,
                "lease-one",
                100,
            )
            .await
            .unwrap();
        assert_eq!(session.next_chunk_index, 0);
        assert_eq!(session.admitted_object_count, 0);
        let first_epoch = session.epoch().expect("server must issue positive epoch");
        assert!(first_epoch >= 1);
        assert_ne!(
            session.lease_token, "lease-one",
            "PUB-M1: server must issue an epoch-fenced token rather than echoing caller input"
        );

        // PUB-M1: another caller hitting an unexpired accepting session must
        // get a conflict error rather than receiving the live lease token.
        assert!(
            db.begin_registry_publication_manifest_session(
                publication_id,
                registry_id,
                &manifest_digest,
                2,
                "competing-lease",
                101,
            )
            .await
            .is_err()
        );
        // Exact same caller resuming with its own scope still succeeds and
        // receives the same active server-issued epoch token.
        let resumed = db
            .begin_registry_publication_manifest_session(
                publication_id,
                registry_id,
                &manifest_digest,
                2,
                "lease-one",
                101,
            )
            .await
            .unwrap();
        assert_eq!(resumed.lease_token, session.lease_token);
        let first_token = resumed.lease_token.clone();

        let immutable = [RegistryPublicationManifestObject {
            object_key: "objects/aa/one".into(),
            expected_hash: "c".repeat(64),
            expected_size: 10,
            object_kind: "immutable".into(),
        }];
        // Raw caller string (not server-issued epoch token) is rejected.
        assert!(
            db.append_registry_publication_manifest_chunk(
                publication_id,
                "lease-one",
                0,
                &"d".repeat(64),
                &immutable,
                101,
            )
            .await
            .is_err()
        );
        let session = db
            .append_registry_publication_manifest_chunk(
                publication_id,
                &first_token,
                0,
                &"d".repeat(64),
                &immutable,
                101,
            )
            .await
            .unwrap();
        assert_eq!(session.next_chunk_index, 1);
        assert_eq!(session.admitted_object_count, 1);

        let replay = db
            .append_registry_publication_manifest_chunk(
                publication_id,
                &first_token,
                0,
                &"d".repeat(64),
                &immutable,
                102,
            )
            .await
            .unwrap();
        assert_eq!(replay, session);
        assert!(
            db.append_registry_publication_manifest_chunk(
                publication_id,
                &first_token,
                0,
                &"e".repeat(64),
                &immutable,
                102,
            )
            .await
            .is_err()
        );
        assert!(
            db.append_registry_publication_manifest_chunk(
                publication_id,
                &first_token,
                1,
                &"f".repeat(64),
                &immutable,
                103,
            )
            .await
            .is_err()
        );
        assert_eq!(
            db.registry_publication_manifest_session(publication_id)
                .await
                .unwrap()
                .unwrap()
                .next_chunk_index,
            1
        );

        let reclaimed = db
            .begin_registry_publication_manifest_session(
                publication_id,
                registry_id,
                &manifest_digest,
                2,
                "lease-two",
                2_000,
            )
            .await
            .unwrap();
        assert!(reclaimed.epoch().unwrap() > first_epoch);
        assert_ne!(reclaimed.lease_token, first_token);
        let second_token = reclaimed.lease_token.clone();
        assert!(
            db.append_registry_publication_manifest_chunk(
                publication_id,
                &first_token,
                1,
                &"f".repeat(64),
                &[RegistryPublicationManifestObject {
                    object_key: "HEAD".into(),
                    expected_hash: "e".repeat(64),
                    expected_size: 20,
                    object_kind: "mutable_pointer".into(),
                }],
                2_001,
            )
            .await
            .is_err()
        );
        let complete = db
            .append_registry_publication_manifest_chunk(
                publication_id,
                &second_token,
                1,
                &"f".repeat(64),
                &[RegistryPublicationManifestObject {
                    object_key: "HEAD".into(),
                    expected_hash: "e".repeat(64),
                    expected_size: 20,
                    object_kind: "mutable_pointer".into(),
                }],
                2_001,
            )
            .await
            .unwrap();
        assert_eq!(complete.admitted_object_count, 2);
        assert_eq!(
            db.registry_publication_upload_objects(publication_id)
                .await
                .unwrap()
                .len(),
            2
        );

        // PUB-M1 / NEW-PUB-6: sealing a manifest session must clear `lease_token`
        // when `begin_registry_publication_manifest_session` resumes a sealed session.
        let org_id = db
            .create_org("manifest-seal-org", "Manifest Seal")
            .await
            .unwrap();
        let org = db.org_by_id(org_id).await.unwrap().unwrap();
        let binding_id = db
            .create_topology_binding(
                Some(org_id),
                "manifest-seal-binding",
                &org.stable_id,
                "registry",
                "r2",
                None,
                Some("manifest-seal-bucket"),
                Some("registry"),
                Some("https"),
                Some("dns"),
                Some(b"storage.example.invalid"),
                Some(443),
                Some("auto"),
                Some("private"),
            )
            .await
            .unwrap();
        let reg2 = db
            .create_managed_registry(org_id, "", "seal-mask", "public", &[], false)
            .await
            .unwrap();
        let placement = db
            .create_surface_placement(&crate::db::NewSurfacePlacementSpec {
                surface: crate::db::SurfaceTarget::Registry(reg2),
                name: "primary".into(),
                binding_id,
                prefix: "p1".into(),
                kind: "complete".into(),
                desired_state: "active".into(),
                hash_range: None,
                desired_read_enabled: true,
                read_order: 0,
                requires_conditional_writes: false,
            })
            .await
            .unwrap();
        let pub2 = "publication-sealed-mask";
        db.create_registry_publication(&NewRegistryPublication {
            publication_id: pub2.into(),
            registry_id: reg2,
            generation: "gen-sealed-mask".into(),
            manifest_digest: manifest_digest.clone(),
            refs_digest: "b".repeat(64),
            default_commit: None,
            parent_publication_id: None,
        })
        .await
        .unwrap();
        let seal_session = db
            .begin_registry_publication_manifest_session(
                pub2,
                reg2,
                &manifest_digest,
                1,
                "seal-lease-secret",
                100,
            )
            .await
            .unwrap();
        db.append_registry_publication_manifest_chunk(
            pub2,
            &seal_session.lease_token,
            0,
            &"d".repeat(64),
            &immutable,
            101,
        )
        .await
        .unwrap();
        db.seal_registry_publication_manifest_session(
            pub2,
            &seal_session.lease_token,
            &[placement.id],
            102,
        )
        .await
        .unwrap();
        let sealed_resume = db
            .begin_registry_publication_manifest_session(
                pub2,
                reg2,
                &manifest_digest,
                1,
                "other-caller-token",
                103,
            )
            .await
            .unwrap();
        assert_eq!(sealed_resume.state, "sealed");
        assert!(
            sealed_resume.lease_token.is_empty(),
            "sealed manifest resume must never disclose persisted lease_token"
        );
    }

    #[tokio::test]
    async fn manifest_session_resumes_sealed_in_writing_pointers_and_rejects_invalid_states() {
        let db = Database::open_in_memory().await.unwrap();
        let org_id = db
            .create_org("manifest-wp-org", "Manifest Writing Pointers")
            .await
            .unwrap();
        let org = db.org_by_id(org_id).await.unwrap().unwrap();
        let binding_id = db
            .create_topology_binding(
                Some(org_id),
                "manifest-wp-binding",
                &org.stable_id,
                "registry",
                "r2",
                None,
                Some("manifest-wp-bucket"),
                Some("registry"),
                Some("https"),
                Some("dns"),
                Some(b"storage.example.invalid"),
                Some(443),
                Some("auto"),
                Some("private"),
            )
            .await
            .unwrap();
        let registry_id = db
            .create_managed_registry(org_id, "", "wp-resume", "public", &[], false)
            .await
            .unwrap();
        let other_registry_id = db
            .create_managed_registry(org_id, "", "wp-other", "public", &[], false)
            .await
            .unwrap();
        let placement = db
            .create_surface_placement(&crate::db::NewSurfacePlacementSpec {
                surface: crate::db::SurfaceTarget::Registry(registry_id),
                name: "primary".into(),
                binding_id,
                prefix: "p1".into(),
                kind: "complete".into(),
                desired_state: "active".into(),
                hash_range: None,
                desired_read_enabled: true,
                read_order: 0,
                requires_conditional_writes: false,
            })
            .await
            .unwrap();

        let manifest_digest = "a".repeat(64);
        let pub_sealed = "publication-wp-sealed";
        db.create_registry_publication(&NewRegistryPublication {
            publication_id: pub_sealed.into(),
            registry_id,
            generation: "gen-wp-sealed".into(),
            manifest_digest: manifest_digest.clone(),
            refs_digest: "b".repeat(64),
            default_commit: None,
            parent_publication_id: None,
        })
        .await
        .unwrap();

        let pointer = [RegistryPublicationManifestObject {
            object_key: "HEAD".into(),
            expected_hash: "c".repeat(64),
            expected_size: 16,
            object_kind: "mutable_pointer".into(),
        }];
        let session = db
            .begin_registry_publication_manifest_session(
                pub_sealed,
                registry_id,
                &manifest_digest,
                1,
                "caller-one",
                100,
            )
            .await
            .unwrap();
        db.append_registry_publication_manifest_chunk(
            pub_sealed,
            &session.lease_token,
            0,
            &"d".repeat(64),
            &pointer,
            101,
        )
        .await
        .unwrap();
        db.seal_registry_publication_manifest_session(
            pub_sealed,
            &session.lease_token,
            &[placement.id],
            102,
        )
        .await
        .unwrap();

        assert!(
            db.advance_registry_publication(pub_sealed, "preparing", "writing_pointers", 103)
                .await
                .unwrap()
        );

        // Resuming an already-sealed manifest while the publication is in
        // `writing_pointers` succeeds with masked lease metadata.
        let resumed = db
            .begin_registry_publication_manifest_session(
                pub_sealed,
                registry_id,
                &manifest_digest,
                1,
                "caller-two",
                104,
            )
            .await
            .unwrap();
        assert_eq!(resumed.publication_id, pub_sealed);
        assert_eq!(resumed.state, "sealed");
        assert!(resumed.lease_token.is_empty());
        assert_eq!(resumed.lease_expires_at, None);
        assert_eq!(resumed.expected_object_count, 1);
        assert_eq!(resumed.admitted_object_count, 1);

        // Mismatched metadata fails closed in `writing_pointers`.
        assert!(
            db.begin_registry_publication_manifest_session(
                pub_sealed,
                registry_id,
                &"f".repeat(64),
                1,
                "caller-two",
                105,
            )
            .await
            .is_err(),
            "mismatched manifest_digest must fail closed in writing_pointers"
        );
        assert!(
            db.begin_registry_publication_manifest_session(
                pub_sealed,
                registry_id,
                &manifest_digest,
                2,
                "caller-two",
                105,
            )
            .await
            .is_err(),
            "mismatched expected_object_count must fail closed in writing_pointers"
        );
        assert!(
            db.begin_registry_publication_manifest_session(
                pub_sealed,
                other_registry_id,
                &manifest_digest,
                1,
                "caller-two",
                105,
            )
            .await
            .is_err(),
            "mismatched registry_id must fail closed in writing_pointers"
        );

        // Terminal or failed states must fail closed even if a sealed session
        // row is still present.
        // Exact replay against an already-committed `ready` sealed publication
        // succeeds idempotently with lease_token masked, while mismatched
        // digest/count and `retired`/`failed` states fail closed.
        db.backend
            .execute(
                "UPDATE registry_publications
                    SET state = 'ready', completed_at = 200, retired_at = NULL
                  WHERE publication_id = ?1",
                &vals![pub_sealed],
            )
            .await
            .unwrap();
        let ready_replay = db
            .begin_registry_publication_manifest_session(
                pub_sealed,
                registry_id,
                &manifest_digest,
                1,
                "caller-two",
                106,
            )
            .await
            .unwrap();
        assert_eq!(ready_replay.state, "sealed");
        assert!(ready_replay.lease_token.is_empty());
        assert_eq!(ready_replay.admitted_object_count, 1);
        assert!(
            db.begin_registry_publication_manifest_session(
                pub_sealed,
                registry_id,
                &"f".repeat(64),
                1,
                "caller-two",
                106,
            )
            .await
            .is_err(),
            "mismatched manifest digest in ready state must fail closed"
        );
        assert!(
            db.begin_registry_publication_manifest_session(
                pub_sealed,
                registry_id,
                &manifest_digest,
                2,
                "caller-two",
                106,
            )
            .await
            .is_err(),
            "mismatched object count in ready state must fail closed"
        );

        for (forbidden_state, completed_at, retired_at) in [
            ("retired", Some(200_i64), Some(201_i64)),
            ("failed", Some(200_i64), None::<i64>),
        ] {
            db.backend
                .execute(
                    "UPDATE registry_publications
                        SET state = ?2, completed_at = ?3, retired_at = ?4
                      WHERE publication_id = ?1",
                    &vals![pub_sealed, forbidden_state, completed_at, retired_at],
                )
                .await
                .unwrap();
            assert!(
                db.begin_registry_publication_manifest_session(
                    pub_sealed,
                    registry_id,
                    &manifest_digest,
                    1,
                    "caller-two",
                    106,
                )
                .await
                .is_err(),
                "sealed manifest resume must fail closed in publication state '{forbidden_state}'"
            );
        }

        // Unsealed sessions (`None` and `accepting`, both active and expired)
        // must fail closed in `writing_pointers`.
        let pub_no_session = "publication-wp-no-session";
        let no_session_digest = "1".repeat(64);
        db.create_registry_publication(&NewRegistryPublication {
            publication_id: pub_no_session.into(),
            registry_id,
            generation: "gen-wp-no-session".into(),
            manifest_digest: no_session_digest.clone(),
            refs_digest: "b".repeat(64),
            default_commit: None,
            parent_publication_id: None,
        })
        .await
        .unwrap();
        db.backend
            .execute(
                "UPDATE registry_publications SET state = 'writing_pointers' WHERE publication_id = ?1",
                &vals![pub_no_session],
            )
            .await
            .unwrap();
        assert!(
            db.begin_registry_publication_manifest_session(
                pub_no_session,
                registry_id,
                &no_session_digest,
                1,
                "caller-one",
                107,
            )
            .await
            .is_err(),
            "creating a fresh session in writing_pointers must fail closed"
        );
        db.backend
            .execute(
                "UPDATE registry_publications SET state = 'preparing' WHERE publication_id = ?1",
                &vals![pub_no_session],
            )
            .await
            .unwrap();

        let pub_accepting = "publication-wp-accepting";
        let accepting_digest = "2".repeat(64);
        db.create_registry_publication(&NewRegistryPublication {
            publication_id: pub_accepting.into(),
            registry_id,
            generation: "gen-wp-accepting".into(),
            manifest_digest: accepting_digest.clone(),
            refs_digest: "b".repeat(64),
            default_commit: None,
            parent_publication_id: None,
        })
        .await
        .unwrap();
        db.begin_registry_publication_manifest_session(
            pub_accepting,
            registry_id,
            &accepting_digest,
            1,
            "caller-one",
            100,
        )
        .await
        .unwrap();
        db.backend
            .execute(
                "UPDATE registry_publications SET state = 'writing_pointers' WHERE publication_id = ?1",
                &vals![pub_accepting],
            )
            .await
            .unwrap();
        assert!(
            db.begin_registry_publication_manifest_session(
                pub_accepting,
                registry_id,
                &accepting_digest,
                1,
                "caller-one",
                101,
            )
            .await
            .is_err(),
            "resuming an active accepting session in writing_pointers must fail closed"
        );
        assert!(
            db.begin_registry_publication_manifest_session(
                pub_accepting,
                registry_id,
                &accepting_digest,
                1,
                "caller-two",
                2_000,
            )
            .await
            .is_err(),
            "taking over an expired accepting session in writing_pointers must fail closed"
        );
    }

    #[tokio::test]
    async fn manifest_session_epoch_survives_session_drop_and_fences_same_caller_replay() {
        let db = Database::open_in_memory().await.unwrap();
        let registry_id = db
            .register_registry("manifest-epoch-drop", &[], false)
            .await
            .unwrap();
        let publication_id = "publication-manifest-epoch-drop";
        let manifest_digest = "a".repeat(64);
        db.create_registry_publication(&NewRegistryPublication {
            publication_id: publication_id.into(),
            registry_id,
            generation: "gen-manifest-epoch-drop".into(),
            manifest_digest: manifest_digest.clone(),
            refs_digest: "b".repeat(64),
            default_commit: None,
            parent_publication_id: None,
        })
        .await
        .unwrap();

        let first = db
            .begin_registry_publication_manifest_session(
                publication_id,
                registry_id,
                &manifest_digest,
                1,
                "same-caller-scope",
                100,
            )
            .await
            .unwrap();
        let first_epoch = first.epoch().unwrap();

        // Simulate a session drop (e.g., after publication fail/abort or cleanup).
        db.backend
            .execute(
                "DELETE FROM registry_publication_manifest_sessions WHERE publication_id = ?1",
                &vals![publication_id],
            )
            .await
            .unwrap();

        // Recreating a session with the EXACT same caller scope must receive a
        // strictly higher server-issued epoch and refuse the dropped token.
        let recreated = db
            .begin_registry_publication_manifest_session(
                publication_id,
                registry_id,
                &manifest_digest,
                1,
                "same-caller-scope",
                105,
            )
            .await
            .unwrap();
        let second_epoch = recreated.epoch().unwrap();
        assert!(second_epoch > first_epoch);
        assert_ne!(recreated.lease_token, first.lease_token);

        let chunk = [RegistryPublicationManifestObject {
            object_key: "objects/aa/one".into(),
            expected_hash: "c".repeat(64),
            expected_size: 10,
            object_kind: "immutable".into(),
        }];
        assert!(
            db.append_registry_publication_manifest_chunk(
                publication_id,
                &first.lease_token,
                0,
                &"d".repeat(64),
                &chunk,
                106,
            )
            .await
            .is_err(),
            "dropped-session epoch token must be permanently rejected"
        );

        // Same caller reclaiming its own expired session also gets a strictly
        // higher epoch and fences the prior token.
        let reclaimed_same = db
            .begin_registry_publication_manifest_session(
                publication_id,
                registry_id,
                &manifest_digest,
                1,
                "same-caller-scope",
                2_000,
            )
            .await
            .unwrap();
        assert!(reclaimed_same.epoch().unwrap() > second_epoch);
        assert!(
            db.append_registry_publication_manifest_chunk(
                publication_id,
                &recreated.lease_token,
                0,
                &"d".repeat(64),
                &chunk,
                2_001,
            )
            .await
            .is_err()
        );
        db.append_registry_publication_manifest_chunk(
            publication_id,
            &reclaimed_same.lease_token,
            0,
            &"d".repeat(64),
            &chunk,
            2_001,
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn manifest_session_restores_sealed_on_retry_and_fails_closed() {
        let db = Database::open_in_memory().await.unwrap();
        let org_id = db
            .create_org("manifest-retry-org", "Manifest Retry")
            .await
            .unwrap();
        let org = db.org_by_id(org_id).await.unwrap().unwrap();
        let binding_id = db
            .create_topology_binding(
                Some(org_id),
                "manifest-retry-binding",
                &org.stable_id,
                "registry",
                "r2",
                None,
                Some("manifest-retry-bucket"),
                Some("registry"),
                Some("https"),
                Some("dns"),
                Some(b"storage.example.invalid"),
                Some(443),
                Some("auto"),
                Some("private"),
            )
            .await
            .unwrap();
        let registry_id = db
            .create_managed_registry(org_id, "", "retry-sealed", "public", &[], false)
            .await
            .unwrap();
        let placement = db
            .create_surface_placement(&crate::db::NewSurfacePlacementSpec {
                surface: crate::db::SurfaceTarget::Registry(registry_id),
                name: "primary".into(),
                binding_id,
                prefix: "p1".into(),
                kind: "complete".into(),
                desired_state: "active".into(),
                hash_range: None,
                desired_read_enabled: true,
                read_order: 0,
                requires_conditional_writes: false,
            })
            .await
            .unwrap();

        let objects = [
            RegistryPublicationManifestObject {
                object_key: "HEAD".into(),
                expected_hash: "a".repeat(64),
                expected_size: 16,
                object_kind: "mutable_pointer".into(),
            },
            RegistryPublicationManifestObject {
                object_key: "objects/aa/0123456789abcdef0123456789abcdef012345".into(),
                expected_hash: "c".repeat(64),
                expected_size: 32,
                object_kind: "immutable".into(),
            },
        ];
        let inventory = objects
            .iter()
            .map(|object| {
                (
                    object.object_key.as_str(),
                    (
                        object.expected_hash.as_str(),
                        object.expected_size,
                        object.object_kind.as_str(),
                    ),
                )
            })
            .collect::<std::collections::BTreeMap<_, _>>();
        let manifest_digest =
            crate::db::publication_delta::canonical_inventory_digest(&inventory).unwrap();

        let pub_id = "publication-retry-sealed";
        db.create_registry_publication(&NewRegistryPublication {
            publication_id: pub_id.into(),
            registry_id,
            generation: "gen-retry-sealed".into(),
            manifest_digest: manifest_digest.clone(),
            refs_digest: "b".repeat(64),
            default_commit: None,
            parent_publication_id: None,
        })
        .await
        .unwrap();

        let initial = db
            .begin_registry_publication_manifest_session(
                pub_id,
                registry_id,
                &manifest_digest,
                2,
                "caller-initial",
                100,
            )
            .await
            .unwrap();
        let initial_epoch = initial.epoch().unwrap();
        db.append_registry_publication_manifest_chunk(
            pub_id,
            &initial.lease_token,
            0,
            &"d".repeat(64),
            &objects,
            101,
        )
        .await
        .unwrap();
        db.seal_registry_publication_manifest_session(
            pub_id,
            &initial.lease_token,
            &[placement.id],
            102,
        )
        .await
        .unwrap();

        // Failing the publication drops the manifest session row while
        // retaining admitted objects and frozen placements.
        db.fail_registry_publication(pub_id, 200).await.unwrap();
        assert!(
            db.registry_publication_manifest_session(pub_id)
                .await
                .unwrap()
                .is_none(),
            "fail_registry_publication must drop the manifest session row"
        );

        db.retry_failed_registry_publication(pub_id, 201)
            .await
            .unwrap();
        let version_before_restore: i64 = db
            .backend
            .query_opt(
                "SELECT mutation_version FROM registry_publications WHERE publication_id = ?1",
                &vals![pub_id],
            )
            .await
            .unwrap()
            .unwrap()
            .get(0)
            .unwrap();

        let restored = db
            .begin_registry_publication_manifest_session(
                pub_id,
                registry_id,
                &manifest_digest,
                2,
                "caller-retry",
                202,
            )
            .await
            .unwrap();
        assert_eq!(restored.publication_id, pub_id);
        assert_eq!(restored.state, "sealed");
        assert!(restored.lease_token.is_empty());
        assert_eq!(restored.lease_expires_at, None);
        assert_eq!(restored.expected_object_count, 2);
        assert_eq!(restored.admitted_object_count, 2);
        assert_eq!(restored.next_chunk_index, 0);

        let version_after_restore: i64 = db
            .backend
            .query_opt(
                "SELECT mutation_version FROM registry_publications WHERE publication_id = ?1",
                &vals![pub_id],
            )
            .await
            .unwrap()
            .unwrap()
            .get(0)
            .unwrap();
        assert!(
            version_after_restore > version_before_restore,
            "restoring a sealed session must advance mutation_version"
        );

        let persisted = db
            .registry_publication_manifest_session(pub_id)
            .await
            .unwrap()
            .expect("restored sealed session must be persisted");
        assert_eq!(persisted.state, "sealed");
        assert_eq!(persisted.lease_expires_at, None);
        assert_eq!(persisted.admitted_object_count, 2);
        assert!(
            persisted.epoch().unwrap() > initial_epoch,
            "restored sealed session must fence prior lease epochs"
        );
        assert!(
            db.seal_registry_publication_manifest_session(
                pub_id,
                &initial.lease_token,
                &[placement.id],
                203,
            )
            .await
            .is_err(),
            "prior dropped lease token must remain rejected after restore"
        );

        // Fail-closed case 1: partial objects (admitted_count < expected_object_count).
        let partial_objects = [
            RegistryPublicationManifestObject {
                object_key: "HEAD".into(),
                expected_hash: "1".repeat(64),
                expected_size: 16,
                object_kind: "mutable_pointer".into(),
            },
            RegistryPublicationManifestObject {
                object_key: "objects/bb/0123456789abcdef0123456789abcdef012345".into(),
                expected_hash: "2".repeat(64),
                expected_size: 32,
                object_kind: "immutable".into(),
            },
        ];
        let partial_inventory = partial_objects
            .iter()
            .map(|object| {
                (
                    object.object_key.as_str(),
                    (
                        object.expected_hash.as_str(),
                        object.expected_size,
                        object.object_kind.as_str(),
                    ),
                )
            })
            .collect::<std::collections::BTreeMap<_, _>>();
        let partial_digest =
            crate::db::publication_delta::canonical_inventory_digest(&partial_inventory).unwrap();

        let pub_partial = "publication-retry-partial";
        db.create_registry_publication(&NewRegistryPublication {
            publication_id: pub_partial.into(),
            registry_id,
            generation: "gen-retry-partial".into(),
            manifest_digest: partial_digest.clone(),
            refs_digest: "b".repeat(64),
            default_commit: None,
            parent_publication_id: None,
        })
        .await
        .unwrap();
        let partial_session = db
            .begin_registry_publication_manifest_session(
                pub_partial,
                registry_id,
                &partial_digest,
                2,
                "caller-partial",
                300,
            )
            .await
            .unwrap();
        db.append_registry_publication_manifest_chunk(
            pub_partial,
            &partial_session.lease_token,
            0,
            &"e".repeat(64),
            &partial_objects[..1],
            301,
        )
        .await
        .unwrap();
        db.fail_registry_publication(pub_partial, 302)
            .await
            .unwrap();
        db.retry_failed_registry_publication(pub_partial, 303)
            .await
            .unwrap();
        assert!(
            db.begin_registry_publication_manifest_session(
                pub_partial,
                registry_id,
                &partial_digest,
                2,
                "caller-partial",
                304,
            )
            .await
            .is_err(),
            "partial object inventory must fail closed instead of restoring a sealed session"
        );
        assert!(
            db.registry_publication_manifest_session(pub_partial)
                .await
                .unwrap()
                .is_none()
        );

        // Fail-closed case 2: missing required placements even when objects match.
        db.backend
            .execute(
                "DELETE FROM registry_publication_manifest_sessions WHERE publication_id = ?1",
                &vals![pub_id],
            )
            .await
            .unwrap();
        db.backend
            .execute(
                "UPDATE registry_publication_placements SET required = 0 WHERE publication_id = ?1",
                &vals![pub_id],
            )
            .await
            .unwrap();
        assert!(
            db.begin_registry_publication_manifest_session(
                pub_id,
                registry_id,
                &manifest_digest,
                2,
                "caller-no-placements",
                400,
            )
            .await
            .is_err(),
            "inventory without required placements must fail closed"
        );
        assert!(
            db.registry_publication_manifest_session(pub_id)
                .await
                .unwrap()
                .is_none()
        );

        // Restore required placement flag, then fail-closed case 3: tampered object hash.
        db.backend
            .execute(
                "UPDATE registry_publication_placements SET required = 1 WHERE publication_id = ?1",
                &vals![pub_id],
            )
            .await
            .unwrap();
        db.backend
            .execute(
                "UPDATE registry_publication_objects
                    SET expected_hash = ?2
                  WHERE publication_id = ?1 AND object_kind = 'mutable_pointer'",
                &vals![pub_id, "f".repeat(64)],
            )
            .await
            .unwrap();
        assert!(
            db.begin_registry_publication_manifest_session(
                pub_id,
                registry_id,
                &manifest_digest,
                2,
                "caller-tampered",
                401,
            )
            .await
            .is_err(),
            "tampered persisted object hash must fail canonical digest verification"
        );
        assert!(
            db.registry_publication_manifest_session(pub_id)
                .await
                .unwrap()
                .is_none()
        );
    }

    #[cfg(feature = "query-timing")]
    #[tokio::test]
    async fn manifest_page_crosses_the_backend_in_one_atomic_batch() {
        let timings = QueryTimings::new();
        let backend = SqlxBackend::connect_sqlite(":memory:").await.unwrap();
        let db = Database::with_backend(Box::new(TimingBackend::new(backend, timings.clone())))
            .await
            .unwrap();
        let registry_id = db
            .register_registry("manifest-backend-batch", &[], false)
            .await
            .unwrap();
        let publication_id = "publication-manifest-backend-batch";
        let manifest_digest = "a".repeat(64);
        db.create_registry_publication(&NewRegistryPublication {
            publication_id: publication_id.into(),
            registry_id,
            generation: "generation-manifest-backend-batch".into(),
            manifest_digest: manifest_digest.clone(),
            refs_digest: "b".repeat(64),
            default_commit: None,
            parent_publication_id: None,
        })
        .await
        .unwrap();
        let object_count = 64_i64;
        let session = db
            .begin_registry_publication_manifest_session(
                publication_id,
                registry_id,
                &manifest_digest,
                object_count,
                "lease-batch",
                100,
            )
            .await
            .unwrap();
        let objects = (0..object_count)
            .map(|index| RegistryPublicationManifestObject {
                object_key: format!("objects/aa/{index:04}"),
                expected_hash: format!("{index:064x}"),
                expected_size: index + 1,
                object_kind: "immutable".into(),
            })
            .collect::<Vec<_>>();

        let before = timings.spans().len();
        db.append_registry_publication_manifest_chunk(
            publication_id,
            &session.lease_token,
            0,
            &"c".repeat(64),
            &objects,
            101,
        )
        .await
        .unwrap();
        let spans = timings.spans();
        let operations = spans[before..]
            .iter()
            .map(|span| span.op)
            .collect::<Vec<_>>();

        assert_eq!(operations, ["query", "checked_batch", "query"]);
    }
}
