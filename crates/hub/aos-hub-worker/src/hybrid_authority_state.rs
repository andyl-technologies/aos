//! Durable control-plane reservations and monotonic physical admission.
//!
//! This journal never reads a provider, object receipt, or pending mutation.
//! Blocking, retirement, credential changes and expiry cannot settle effects.
//! Its immutable reservations and control receipts have no automatic expiry.
//!
//! The durable adapter stores lossless versioned JSON strings:
//!
//! ```json
//! {"version":1,"value":{"generation":1}}
//! ```

use std::collections::BTreeMap;

use anyhow::{Context, Result, ensure};
use aos_hub_db::storage_authority::PhysicalStorageAuthorityId;
use aos_hub_db::storage_authority::StorageAuthorityAdmissionState;
use aos_hub_db::storage_authority::StorageAuthorityRemoteWatermark;
use aos_hub_db::storage_authority::control::StorageAuthorityControlReceipt;
use aos_hub_db::storage_authority::control::StorageAuthorityDeniedTransition;
use aos_hub_db::storage_authority::control::StorageAuthorityOperation;
use aos_hub_db::storage_authority::control::StorageAuthorityPublication;
use aos_hub_db::storage_authority::control::StorageAuthorityRequest;
use aos_hub_db::storage_authority::control::StorageAuthorityResponse;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest as _, Sha256};

/// Durable ledger I/O under one addressed DO gate for the entire operation.
pub(crate) trait AuthorityJournal {
    /// Loads a permanent reservation or exact current authority state.
    ///
    /// # Errors
    /// Returns an error for unavailable or corrupt durable storage.
    async fn get(&mut self, key: &str) -> Result<Option<Value>>;

    /// Atomically persists reservations, current state and its receipt together.
    ///
    /// # Errors
    /// Returns an error without acknowledging control when persistence fails.
    async fn put_atomic(&mut self, values: BTreeMap<String, Value>) -> Result<()>;
}

/// Partitions API calls while preserving one surrounding SQLite transaction.
pub(crate) fn write_batches(values: BTreeMap<String, Value>) -> Vec<BTreeMap<String, Value>> {
    let mut values = values.into_iter();
    let mut batches = Vec::new();
    loop {
        let batch = values.by_ref().take(128).collect::<BTreeMap<_, _>>();
        if batch.is_empty() {
            return batches;
        }
        batches.push(batch);
    }
}

/// Versioned lossless JSON entry, stored as a JavaScript string by DO KV.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct JournalValue {
    version: u8,
    value: Value,
}

/// Encodes an exact entry without converting its integer values to JS numbers.
///
/// # Errors
/// Returns an error when the entry cannot be serialized as JSON.
pub(crate) fn encode_journal_value(value: &Value) -> Result<String> {
    serde_json::to_string(&JournalValue {
        version: 1,
        value: value.clone(),
    })
    .context("encoding versioned authority entry")
}

/// Decodes only the supported journal encoding; legacy data never creates absence.
///
/// # Errors
/// Returns an error for malformed, legacy, or unsupported entry encodings.
pub(crate) fn decode_journal_value(encoded: &str) -> Result<Value> {
    let entry: JournalValue =
        serde_json::from_str(encoded).context("decoding versioned authority entry")?;
    ensure!(entry.version == 1, "unsupported authority entry encoding");
    Ok(entry.value)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ExecutorDomain {
    namespace: String,
    executor: String,
}

/// Immutable transport edge, separate from the unchanged SQL publication parent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DenialTransitionReceipt {
    transition: StorageAuthorityDeniedTransition,
    operation_digest: String,
    control_receipt: StorageAuthorityControlReceipt,
}

/// Processes an already authenticated bounded request under the ledger gate.
///
/// Old exact control returns its immutable receipt alongside the **latest**
/// durable watermark. SQL restore cannot obtain freshly signed stale admission
/// by replaying an old signed publication. Time limits stop new admission only.
///
/// # Errors
/// Returns an error for stale/conflicting control, changed immutable facts,
/// domain mismatch, exhausted membership limits, or failed durable I/O.
pub(crate) async fn handle<J: AuthorityJournal>(
    journal: &mut J,
    request: &StorageAuthorityRequest,
    deployment: &str,
    namespace: &str,
    executor: &str,
    now: i64,
) -> Result<StorageAuthorityResponse> {
    request.validate(deployment, namespace, now)?;
    let domain = ExecutorDomain {
        namespace: namespace.into(),
        executor: executor.into(),
    };
    if let Some(existing) = journal.get("domain").await? {
        ensure!(
            existing == serde_json::to_value(&domain)?,
            "executor's physical domain changed"
        );
    }

    // Fresh readiness reads the compact watermark, not the potentially large
    // root fact bundle. The three records are persisted in one transaction.
    if let StorageAuthorityOperation::Watermark(authority) = &request.operation {
        let watermark: Option<StorageAuthorityRemoteWatermark> = journal
            .get(&authority_key(authority, "watermark"))
            .await?
            .map(serde_json::from_value)
            .transpose()?;
        if let Some(watermark) = &watermark {
            ensure!(
                &watermark.authority_id == authority
                    && watermark.guard_namespace_id == namespace
                    && watermark.generation > 0
                    && watermark.generation
                        <= aos_hub_db::storage_authority::control::MAX_AUTHORITY_GENERATION
                    && watermark.digest.len() == 64
                    && watermark
                        .digest
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f')),
                "stored authority watermark is corrupt"
            );
        }
        return response(request, deployment, namespace, now, watermark, None);
    }

    let head_key = authority_key(request.authority_id(), "head");
    let current: Option<StorageAuthorityPublication> = journal
        .get(&head_key)
        .await?
        .map(serde_json::from_value)
        .transpose()?;
    if let Some(current) = &current {
        current.validate(namespace, executor)?;
    }
    let (latest, control_receipt) = match &request.operation {
        StorageAuthorityOperation::Watermark(_) => (current, None),
        StorageAuthorityOperation::Publish(publication)
        | StorageAuthorityOperation::DenyFromWatermark(StorageAuthorityDeniedTransition {
            publication,
            ..
        }) => {
            publication.validate(namespace, executor)?;
            let denial = match &request.operation {
                StorageAuthorityOperation::DenyFromWatermark(transition) => {
                    transition.validate(namespace, executor)?;
                    Some(transition)
                }
                _ => None,
            };
            let receipt_key = authority_key(
                request.authority_id(),
                &format!("receipt/{}", publication.generation),
            );
            let expected_receipt = StorageAuthorityControlReceipt {
                generation: publication.generation,
                digest: publication.digest.clone(),
                publication_digest: digest(publication)?,
            };

            let denial_key = authority_key(
                request.authority_id(),
                &format!("denial-transition/{}", publication.generation),
            );
            let denial_receipt = denial
                .map(|transition| -> Result<_> {
                    Ok(DenialTransitionReceipt {
                        transition: transition.clone(),
                        operation_digest: digest(transition)?,
                        control_receipt: expected_receipt.clone(),
                    })
                })
                .transpose()?;
            let stored_denial = journal.get(&denial_key).await?;
            if let Some(expected) = &denial_receipt {
                if let Some(stored) = stored_denial {
                    let stored: DenialTransitionReceipt = serde_json::from_value(stored)?;
                    ensure!(
                        stored == *expected,
                        "denial replay changed its immutable remote CAS or facts"
                    );
                    ensure!(
                        journal.get(&receipt_key).await?
                            == Some(serde_json::to_value(&expected_receipt)?),
                        "denial receipt differs from its publication receipt"
                    );
                } else {
                    ensure!(
                        journal.get(&receipt_key).await?.is_none(),
                        "publication already applied without this denial transition; refetch latest state"
                    );
                }
            }

            if let Some(stored) = journal.get(&receipt_key).await? {
                let stored: StorageAuthorityControlReceipt = serde_json::from_value(stored)?;
                ensure!(
                    stored == expected_receipt,
                    "control replay changed immutable facts"
                );
                let current = current.context("receipt exists without a durable authority head")?;
                ensure!(
                    current.generation >= stored.generation,
                    "authority head rolled back behind its receipt"
                );
                (Some(current), Some(stored))
            } else {
                if let Some(transition) = denial {
                    ensure!(
                        current.as_ref().map(watermark) == transition.expected_remote,
                        "denial remote CAS is stale; reconcile the fresh remote watermark"
                    );
                    ensure!(
                        publication.generation > current.as_ref().map_or(0, |head| head.generation),
                        "denial cannot overwrite or roll back the remote floor"
                    );
                    if let Some(current) = &current {
                        ensure!(
                            current.generation != publication.admission.expected_generation
                                || Some(&current.digest)
                                    == publication.admission.expected_digest.as_ref(),
                            "denial cannot cross a conflicting SQL predecessor digest"
                        );
                    }
                } else {
                    ensure!(
                        current.as_ref().map_or(0, |head| head.generation)
                            == publication.admission.expected_generation
                            && current.as_ref().map(|head| &head.digest)
                                == publication.admission.expected_digest.as_ref(),
                        "control predecessor is stale; reconcile the fresh remote watermark"
                    );
                }
                if let Some(current) = &current {
                    ensure!(
                        current.admission.state != StorageAuthorityAdmissionState::Retired,
                        "authority retirement is terminal"
                    );
                }
                publication.validate_admission_time(now)?;

                let mut writes = BTreeMap::new();
                reserve(journal, &mut writes, "domain".into(), &domain).await?;
                reserve(
                    journal,
                    &mut writes,
                    authority_key(request.authority_id(), "identity"),
                    &publication.authority,
                )
                .await?;
                reserve(
                    journal,
                    &mut writes,
                    authority_key(request.authority_id(), "managed-prefix"),
                    &publication.authority.qualified_managed_prefix,
                )
                .await?;
                reserve(
                    journal,
                    &mut writes,
                    format!(
                        "physical/{}",
                        publication.authority.physical_resource_evidence_digest
                    ),
                    request.authority_id(),
                )
                .await?;
                for alias in &publication.aliases {
                    reserve(
                        journal,
                        &mut writes,
                        fact_key("alias-id", &alias.alias_id),
                        alias,
                    )
                    .await?;
                    reserve(
                        journal,
                        &mut writes,
                        format!("alias-address/{}", alias.spec.digest()?),
                        alias,
                    )
                    .await?;
                }
                for association in &publication.associations {
                    reserve(
                        journal,
                        &mut writes,
                        fact_key("association", &association.association_id),
                        association,
                    )
                    .await?;
                    reserve(
                        journal,
                        &mut writes,
                        format!(
                            "binding-revision/{}",
                            digest(&(
                                association.binding_stable_id.as_str(),
                                association.binding_resource_version,
                                association.binding_write_revision
                            ))?
                        ),
                        association,
                    )
                    .await?;
                }
                if let Some(attestation) = &publication.attestation {
                    reserve(
                        journal,
                        &mut writes,
                        fact_key("attestation", &attestation.attestation_id),
                        attestation,
                    )
                    .await?;
                }
                writes.insert(receipt_key, serde_json::to_value(&expected_receipt)?);
                if let Some(receipt) = denial_receipt {
                    writes.insert(denial_key, serde_json::to_value(receipt)?);
                }
                writes.insert(head_key, serde_json::to_value(publication)?);
                writes.insert(
                    authority_key(request.authority_id(), "watermark"),
                    serde_json::to_value(watermark(publication))?,
                );
                journal.put_atomic(writes).await?;
                (Some(publication.clone()), Some(expected_receipt))
            }
        }
    };

    response(
        request,
        deployment,
        namespace,
        now,
        latest.as_ref().map(watermark),
        control_receipt,
    )
}

fn response(
    request: &StorageAuthorityRequest,
    deployment: &str,
    namespace: &str,
    now: i64,
    watermark: Option<StorageAuthorityRemoteWatermark>,
    control_receipt: Option<StorageAuthorityControlReceipt>,
) -> Result<StorageAuthorityResponse> {
    Ok(StorageAuthorityResponse {
        version: 1,
        request_digest: digest(request)?,
        nonce: request.nonce.clone(),
        deployment_id: deployment.into(),
        guard_namespace_id: namespace.into(),
        issued_at: now,
        expires_at: request.expires_at,
        watermark,
        control_receipt,
        watermark_nonce: matches!(request.operation, StorageAuthorityOperation::Watermark(_))
            .then(|| request.nonce.clone()),
        ledger_receipt: None,
    })
}

fn watermark(publication: &StorageAuthorityPublication) -> StorageAuthorityRemoteWatermark {
    StorageAuthorityRemoteWatermark {
        authority_id: publication.authority.authority_id.clone(),
        guard_namespace_id: publication.authority.guard_namespace_id.clone(),
        generation: publication.generation,
        digest: publication.digest.clone(),
    }
}

async fn reserve<J: AuthorityJournal>(
    journal: &mut J,
    writes: &mut BTreeMap<String, Value>,
    key: String,
    value: &impl Serialize,
) -> Result<()> {
    let proposed = serde_json::to_value(value)?;
    if let Some(existing) = writes.get(&key) {
        ensure!(
            existing == &proposed,
            "publication contains conflicting physical reservations"
        );
    }
    if let Some(existing) = journal.get(&key).await? {
        ensure!(
            existing == proposed,
            "permanent authority reservation differs"
        );
    }
    writes.insert(key, proposed);
    Ok(())
}

fn authority_key(authority: &PhysicalStorageAuthorityId, suffix: &str) -> String {
    format!("authority/{}/{suffix}", authority.as_str())
}

fn fact_key(kind: &str, identity: &str) -> String {
    format!(
        "{kind}/{}",
        hex::encode(Sha256::digest(identity.as_bytes()))
    )
}

fn digest(value: &impl Serialize) -> Result<String> {
    Ok(hex::encode(Sha256::digest(serde_json::to_vec(value)?)))
}

/// Reconciles an already-installed issuer's reservation against a ledger
/// revision that was already written directly through `/control`.
///
/// Callers must already have verified that the issuer installation pin is
/// permanently retained (`retained.is_some()`). When `receipt/{generation}`
/// already exists in the ledger with the exact matching canonical publication
/// commitment, this records the missing issuer control receipt idempotently
/// and returns `Ok(true)` so the issuer advances instead of stalling on a
/// missing reservation or mismatched denial-CAS predecessor.
///
/// Returns `Ok(false)` when the ledger does not yet have a receipt for
/// `publication.generation`, allowing the caller to proceed with normal
/// [`handle`].
///
/// # Errors
/// Returns an error if the publication/denial is malformed, if the existing
/// ledger receipt differs in immutable facts, if the ledger head rolled back,
/// or if an existing issuer control receipt differs in semantic input.
pub(crate) async fn reconcile_already_written_issuer_revision<J: AuthorityJournal>(
    journal: &mut J,
    publication: &StorageAuthorityPublication,
    denial: Option<&StorageAuthorityDeniedTransition>,
    namespace: &str,
    executor: &str,
    operation_key: &str,
    operation_receipt: &Value,
) -> Result<bool> {
    publication.validate(namespace, executor)?;
    if let Some(transition) = denial {
        transition.validate(namespace, executor)?;
        ensure!(
            transition.publication == *publication,
            "denial transition publication differs"
        );
    }
    let authority_id = &publication.authority.authority_id;
    let receipt_key = authority_key(authority_id, &format!("receipt/{}", publication.generation));
    let Some(stored) = journal.get(&receipt_key).await? else {
        return Ok(false);
    };
    let stored: StorageAuthorityControlReceipt = serde_json::from_value(stored)?;
    let expected_receipt = StorageAuthorityControlReceipt {
        generation: publication.generation,
        digest: publication.digest.clone(),
        publication_digest: digest(publication)?,
    };
    ensure!(
        stored == expected_receipt,
        "control replay changed immutable facts"
    );
    let head_key = authority_key(authority_id, "head");
    let current: StorageAuthorityPublication = journal
        .get(&head_key)
        .await?
        .map(serde_json::from_value)
        .transpose()?
        .context("receipt exists without a durable authority head")?;
    current.validate(namespace, executor)?;
    ensure!(
        current.generation >= stored.generation,
        "authority head rolled back behind its receipt"
    );
    if let Some(existing) = journal.get(operation_key).await? {
        ensure!(
            existing == *operation_receipt,
            "issuer control replay changed semantic input"
        );
    } else {
        journal
            .put_atomic(BTreeMap::from([(
                operation_key.to_owned(),
                operation_receipt.clone(),
            )]))
            .await?;
    }
    Ok(true)
}

/// Reconciles an initial generation-1 `Install` reservation when generation 1
/// was already written to the ledger via `/control` before the live issuer
/// installed itself.
///
/// Refuses any ledger that has already advanced past generation 1, whose
/// generation-1 head or receipt differs from `publication`, or that already
/// recorded a conflicting installation, domain, activation, or operation
/// receipt. When the existing ledger head and `receipt/1` match `publication`
/// exactly, atomically pins `installation_key`, `domain_key`, and
/// `operation_key` and returns `Ok(true)`.
///
/// Returns `Ok(false)` when the ledger does not yet have a generation-1
/// receipt so the caller proceeds with normal [`handle`].
///
/// # Errors
/// Returns an error for non-generation-1 publications, advanced ledger heads,
/// tampered receipts, or conflicting installation/domain/activation pins.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn reconcile_already_written_initial_install<J: AuthorityJournal>(
    journal: &mut J,
    publication: &StorageAuthorityPublication,
    namespace: &str,
    executor: &str,
    installation_key: &str,
    installation: &Value,
    domain_key: &str,
    domain: &Value,
    operation_key: &str,
    operation_receipt: &Value,
) -> Result<bool> {
    publication.validate(namespace, executor)?;
    ensure!(
        publication.generation == 1 && publication.admission.expected_generation == 0,
        "initial issuer reconciliation requires generation 1"
    );
    let authority_id = &publication.authority.authority_id;
    let receipt_key = authority_key(authority_id, "receipt/1");
    let Some(stored) = journal.get(&receipt_key).await? else {
        return Ok(false);
    };
    let stored: StorageAuthorityControlReceipt = serde_json::from_value(stored)?;
    let expected_receipt = StorageAuthorityControlReceipt {
        generation: 1,
        digest: publication.digest.clone(),
        publication_digest: digest(publication)?,
    };
    ensure!(
        stored == expected_receipt,
        "control replay changed immutable facts"
    );
    let head_key = authority_key(authority_id, "head");
    let current: StorageAuthorityPublication = journal
        .get(&head_key)
        .await?
        .map(serde_json::from_value)
        .transpose()?
        .context("receipt exists without a durable authority head")?;
    current.validate(namespace, executor)?;
    ensure!(
        current.generation == 1 && current == *publication,
        "used registry requires retained issuer attachment"
    );
    let activated_key = authority_key(authority_id, "issuer-activated-v1");
    ensure!(
        journal.get(&activated_key).await?.is_none(),
        "activated issuer cannot retroactively bind installation"
    );

    let mut writes = BTreeMap::new();
    for (key, value, message) in [
        (
            installation_key,
            installation,
            "issuer resource attachment changed",
        ),
        (domain_key, domain, "permanent issuer resource changed"),
        (
            operation_key,
            operation_receipt,
            "issuer control replay changed semantic input",
        ),
    ] {
        if let Some(existing) = journal.get(key).await? {
            ensure!(existing == *value, "{message}");
        } else {
            writes.insert(key.to_owned(), value.clone());
        }
    }
    if !writes.is_empty() {
        journal.put_atomic(writes).await?;
    }
    Ok(true)
}

#[cfg(test)]
#[path = "hybrid_authority_state/tests.rs"]
mod tests;
