//! Batched canonical source reads for exact immutable copy fences.

use std::collections::{BTreeMap, HashMap};

use anyhow::{Context as _, Result, ensure};

use super::{DirectPresenceProvenance, validate_direct_presence_provenance};
use crate::db::Database;
use crate::db::direct_upload::VerifiedDirectUploadSession;
use crate::value::{Row, Value};

/// Retains compact checked SQL pins after dropping the full canonical source.
pub(super) struct VerifiedCopy {
    /// Exact terminal source named by this catalogue copy.
    pub(super) session: String,
    /// Canonical source fingerprint, resource version and final evidence digest.
    pub(super) source_tuple: (String, i64, String),
    /// Bound parameters for this copy's exact transactional row lock.
    pub(super) values: Vec<Value>,
    /// Catalogue/placement pair for ordered keyset pagination.
    pub(super) cursor: (i64, i64),
}

/// Batch-loads distinct canonical sources for one page, preserving catalogue order.
///
/// Each distinct session on the page passes the complete canonical reader once,
/// and every copy passes `validate_direct_presence_provenance` in exact
/// catalogue order. Full canonical records are dropped when the page finishes;
/// batching neither caches permissions nor skips SQL fences.
///
/// # Errors
/// Refuses malformed copy rows, missing or inconsistent canonical sources, or
/// SQL failures.
pub(super) async fn copies(db: &Database, rows: Vec<Row>) -> Result<Vec<VerifiedCopy>> {
    if rows.is_empty() {
        return Ok(Vec::new());
    }

    let mut sessions_by_deployment: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for row in &rows {
        let session: String = row.get(2)?;
        let deployment: String = row.get(10)?;
        sessions_by_deployment
            .entry(deployment)
            .or_default()
            .push(session);
    }

    let mut records: HashMap<String, HashMap<String, VerifiedDirectUploadSession>> =
        HashMap::with_capacity(sessions_by_deployment.len());
    for (deployment, sessions) in &sessions_by_deployment {
        let refs: Vec<&str> = sessions.iter().map(String::as_str).collect();
        let loaded = db
            .direct_upload_sessions_batch_verified(deployment, &refs)
            .await?;
        records.insert(deployment.clone(), loaded);
    }

    let mut verified = Vec::with_capacity(rows.len());
    for row in &rows {
        let session: String = row.get(2)?;
        let deployment: String = row.get(10)?;
        let loaded = records
            .get(&deployment)
            .and_then(|deployment_records| deployment_records.get(&session))
            .context("direct copy source disappeared")?;
        verified.push(verify(loaded, row)?);
    }
    Ok(verified)
}

fn verify(loaded: &VerifiedDirectUploadSession, row: &Row) -> Result<VerifiedCopy> {
    let record = &loaded.record;
    let object: i64 = row.get(0)?;
    let placement: i64 = row.get(1)?;
    let session: String = row.get(2)?;
    let deployment: String = row.get(10)?;
    let hash: String = row.get(3)?;
    let size: i64 = row.get(4)?;
    let etag: String = row.get(5)?;
    let provider: Option<String> = row.get(6)?;
    let placement_version: i64 = row.get(7)?;
    let write_spec: i64 = row.get(8)?;
    let binding_version: i64 = row.get(9)?;
    validate_direct_presence_provenance(
        record,
        &DirectPresenceProvenance {
            deployment_id: &deployment,
            session_id: &session,
            surface_object_id: object,
            placement_id: placement,
            sha256: &hash,
            byte_size: size,
            etag: &etag,
            provider_version: provider.as_deref(),
            placement_resource_version: placement_version,
            write_spec_version: write_spec,
            binding_resource_version: binding_version,
        },
    )?;
    let evidence_digest = loaded
        .completion_evidence_digest
        .as_ref()
        .context("direct copy receipt absent")?
        .clone();
    let source_tuple = (
        record.admission.logical_fingerprint.clone(),
        i64::try_from(record.resource_version.get())?,
        evidence_digest,
    );
    ensure!(
        record.admission.session_id == session,
        "direct source group changed"
    );
    Ok(VerifiedCopy {
        session: session.clone(),
        source_tuple,
        values: vals![
            object,
            placement,
            session,
            hash,
            size,
            etag,
            provider,
            placement_version,
            write_spec,
            binding_version
        ],
        cursor: (object, placement),
    })
}
