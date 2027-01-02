//! Verified DirectUpload publication presence and exact source-link writes.

use anyhow::{Context as _, Result, ensure};

use super::super::{Database, DirectUploadSessionRecord};
use crate::backend::CheckedStatement;
use crate::direct_upload::DirectCompletionEvidence;
use crate::direct_upload::DirectObjectIncarnation;
use crate::direct_upload::DirectUploadTarget;
use crate::direct_upload::WireInteger;
use crate::value::Value;

/// Locks shared publication parents (`registries`, state, publication) by key.
///
/// Direct object commits never mutate these parent rows; sharing their
/// PostgreSQL locks lets concurrent authorizations and commits overlap while
/// still blocking registry/publication phase transitions, deletion, and index
/// mutations.
pub(super) fn shared_parent_locks(publication: &str, registry: i64) -> Vec<CheckedStatement> {
    let mut registries =
        CheckedStatement::point_lock("registries", "updated_at", "id = ?1", vals![registry]);
    registries.share_postgres_authority();
    let mut state = CheckedStatement::point_lock(
        "registry_publication_state",
        "resource_version",
        "registry_id = ?1",
        vals![registry],
    );
    state.share_postgres_authority();
    let mut pub_row = CheckedStatement::point_lock(
        "registry_publications",
        "mutation_version",
        "publication_id = ?1 AND registry_id = ?2",
        vals![publication, registry],
    );
    pub_row.share_postgres_authority();
    vec![registries, state, pub_row]
}

/// Locks one publication object's catalogue row by primary key.
pub(super) fn object_parent_lock(object: i64, registry: i64) -> CheckedStatement {
    CheckedStatement::point_lock(
        "surface_objects",
        "updated_at",
        "id = ?1 AND registry_id = ?2",
        vals![object, registry],
    )
}

/// Locks publication parents by complete unique keys before checking eligibility.
pub(super) fn parent_locks(publication: &str, object: i64, registry: i64) -> Vec<CheckedStatement> {
    let mut locks = shared_parent_locks(publication, registry);
    locks.push(object_parent_lock(object, registry));
    locks
}

impl Database {
    /// Builds billing and publication parent locks from pre-loaded owner rows.
    pub(crate) fn direct_publication_accounting_prefix_from_owner(
        publication_id: &str,
        object_id: i64,
        registry_id: i64,
        org_id: Option<i64>,
    ) -> Vec<CheckedStatement> {
        let mut statements = Self::verified_registry_accounting_owner_locks(org_id);
        statements.extend(parent_locks(publication_id, object_id, registry_id));
        statements
    }

    /// Builds billing and publication parent locks before the retained source session.
    ///
    /// Mirror publication uses the same order when consuming an immutable Direct
    /// source receipt. An unowned registry still holds its publication parents.
    ///
    /// # Errors
    /// Returns an error for a disappeared publication, invalid target ID or SQL failure.
    pub(crate) async fn direct_publication_accounting_prefix(
        &self,
        record: &DirectUploadSessionRecord,
    ) -> Result<Vec<CheckedStatement>> {
        let DirectUploadTarget::PublicationObject {
            publication_id,
            surface_object_id,
            ..
        } = &record.admission.intent.target
        else {
            return Ok(Vec::new());
        };
        let row = self.backend.query_opt(
            "SELECT registry.org_id, registry.id FROM registry_publications publication JOIN registries registry
               ON registry.id = publication.registry_id WHERE publication.publication_id = ?1",
            &vals![publication_id],
        ).await?.context("direct publication billing parent absent")?;
        let org = row.get::<Option<i64>>(0)?;
        let registry = row.get::<i64>(1)?;
        Ok(Self::direct_publication_accounting_prefix_from_owner(
            publication_id,
            i64::try_from(surface_object_id.get())?,
            registry,
            org,
        ))
    }

    /// Builds publication copy writes bound to the exact independently verified final source.
    ///
    /// The authority must authenticate fresh final guard readback before executing
    /// this plan. The session's terminal receipt commits in the same transaction;
    /// neither observations nor a configured profile can install this source link.
    ///
    /// # Errors
    /// Rejects a nonpublication target, changed source or unrepresentable SQL pins.
    pub async fn direct_publication_presence_statements(
        &self,
        record: &DirectUploadSessionRecord,
        evidence: &DirectCompletionEvidence,
        deployment: &str,
        now: i64,
    ) -> Result<Vec<CheckedStatement>> {
        evidence.validate_against(&record.admission, deployment)?;
        let DirectUploadTarget::PublicationObject {
            publication_id,
            surface_object_id,
            ..
        } = &record.admission.intent.target
        else {
            anyhow::bail!("direct final target is not a publication object");
        };
        let copies = evidence
            .placements
            .iter()
            .map(|placement| DirectPublicationCopy {
                placement_id: placement.placement_id,
                placement_resource_version: placement.placement_resource_version,
                write_spec_version: placement.write_spec_version,
                binding_resource_version: placement.binding_resource_version,
                final_etag: &placement.final_etag,
                provider_version: match &placement.final_incarnation {
                    DirectObjectIncarnation::ProviderVersion { version } => Some(version.as_str()),
                    DirectObjectIncarnation::GuardStamp { .. } => None,
                },
            })
            .collect::<Vec<_>>();
        self.direct_publication_copy_statements(
            publication_id,
            i64::try_from(surface_object_id.get())?,
            &evidence.sha256,
            evidence.byte_size.get(),
            &copies,
            Some(&record.admission.session_id),
            now,
        )
        .await
    }

    /// Builds presence, evidence and usage writes for verified final copies.
    ///
    /// Callers prepend [`Database::direct_publication_accounting_prefix`] so
    /// owner and publication parent locks are acquired once in canonical order.
    /// `session` names the staged original whose immutable source produced the
    /// copies. Inline pointers have no staged session and pass `None`, which
    /// also clears an earlier staged source link of the same copy.
    ///
    /// # Errors
    /// Rejects an inactive object, an oversized provider version or
    /// unrepresentable SQL pins.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn direct_publication_copy_statements(
        &self,
        publication_id: &str,
        object_id: i64,
        sha256: &str,
        byte_size: u64,
        copies: &[DirectPublicationCopy<'_>],
        session: Option<&str>,
        now: i64,
    ) -> Result<Vec<CheckedStatement>> {
        let row = self
            .backend
            .query_opt(
                "SELECT registry.org_id, object.cache_id, object.accounting_origin_version
                   FROM surface_objects object
                   JOIN registries registry ON registry.id = object.registry_id
                   JOIN registry_publications publication ON publication.registry_id = registry.id
                  WHERE object.id = ?1 AND publication.publication_id = ?2
                    AND object.lifecycle_state = 'active'",
                &vals![object_id, publication_id],
            )
            .await?
            .context("direct publication accounting owner absent")?;
        let org: Option<i64> = row.get(0)?;
        let cache_id: Option<i64> = row.get(1)?;
        let origin: Option<i64> = row.get(2)?;
        ensure!(
            cache_id.is_none(),
            "verified registry accounting object is absent"
        );
        let prior = self.surface_object_usage(object_id).await?;
        Self::direct_publication_copy_statements_from_context(
            publication_id,
            object_id,
            org,
            Some(origin),
            prior.as_ref(),
            sha256,
            byte_size,
            copies,
            session,
            now,
        )
    }

    /// Builds presence, evidence, and usage writes from pre-loaded accounting context.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn direct_publication_copy_statements_from_context(
        publication_id: &str,
        object_id: i64,
        org: Option<i64>,
        origin_if_existing: Option<Option<i64>>,
        prior: Option<&super::super::SurfaceObjectUsageRecord>,
        sha256: &str,
        byte_size: u64,
        copies: &[DirectPublicationCopy<'_>],
        session: Option<&str>,
        now: i64,
    ) -> Result<Vec<CheckedStatement>> {
        let byte_size = i64::try_from(byte_size)?;
        let mut statements = vec![CheckedStatement::row_lock(
            "surface_objects",
            "updated_at",
            "id = ?1 AND registry_id = (SELECT registry_id FROM registry_publications WHERE publication_id = ?2) AND lifecycle_state = 'active'",
            vals![object_id, publication_id],
            1,
        )];
        statements.extend(
            Self::verified_registry_object_usage_statements_from_context(
                object_id,
                org,
                origin_if_existing,
                prior,
                byte_size,
                now,
            )?,
        );

        for copy in copies {
            let placement_id = i64::try_from(copy.placement_id.get())?;
            statements.extend(Self::registry_publication_object_presence_statements(
                publication_id,
                object_id,
                placement_id,
                sha256,
                byte_size,
                Some(copy.final_etag),
                now,
                Some((
                    i64::try_from(copy.placement_resource_version.get())?,
                    i64::try_from(copy.binding_resource_version.get())?,
                )),
            )?);
            ensure!(
                copy.provider_version
                    .is_none_or(|version| version.len() <= 512),
                "direct provider version exceeds catalogue bound"
            );
            let provider = copy
                .provider_version
                .map_or(Value::Null, |version| Value::Text(version.to_owned()));
            statements.push(CheckedStatement::exact(
                "UPDATE object_placements SET observed_placement_resource_version = ?3,
                   observed_write_spec_version = ?4, observed_binding_resource_version = ?5,
                   provider_version = ?6, direct_upload_session_id = ?7
                 WHERE surface_object_id = ?1 AND placement_id = ?2 AND state = 'present'
                   AND observed_hash = ?8 AND observed_size = ?9 AND etag = ?10",
                vals![
                    object_id,
                    placement_id,
                    i64::try_from(copy.placement_resource_version.get())?,
                    i64::try_from(copy.write_spec_version.get())?,
                    i64::try_from(copy.binding_resource_version.get())?,
                    provider,
                    session,
                    sha256,
                    byte_size,
                    copy.final_etag
                ],
                1,
            ));
        }
        Ok(statements)
    }
}

/// One verified final copy of a publication object on one placement.
pub(crate) struct DirectPublicationCopy<'a> {
    /// Required destination holding the copy.
    pub(crate) placement_id: WireInteger,
    /// Placement revision the copy was written under.
    pub(crate) placement_resource_version: WireInteger,
    /// Placement write specification the copy was written under.
    pub(crate) write_spec_version: WireInteger,
    /// Binding revision the copy was written under.
    pub(crate) binding_resource_version: WireInteger,
    /// Strong provider ETag of the final object.
    pub(crate) final_etag: &'a str,
    /// Provider object version, when the provider reports one.
    pub(crate) provider_version: Option<&'a str>,
}
