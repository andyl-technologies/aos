//! Shared opaque keyset pagination cursor codec for registry-scoped queries.
//!
//! Both OCI administration listings ([`crate::db::oci_admin`]) and OCI garbage
//! collection projections ([`crate::db::oci_gc`]) encode keyset boundaries as
//! canonical unpadded base64url JSON envelopes pinned to a registry ID,
//! selector digest, and mutation epoch:
//!
//! ```text
//! base64url_nopad({
//!   "version": 1,
//!   "registryId": 42,
//!   "selectorDigest": "sha256:...",
//!   "mutationEpoch": 7,
//!   "afterPrimary": "...",
//!   "afterSecondary": "..."
//! })
//! ```
//!
//! Decoding fails closed on oversized tokens, non-canonical base64url padding
//! or trailing bits, unknown JSON fields, mismatched selector/registry/epoch,
//! or out-of-range keyset boundaries.

use anyhow::{Context, Result, bail};
use aos_oci_types::Sha256Digest;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};

use crate::db::Database;

/// Current wire version for keyset pagination cursor envelopes.
pub(crate) const CURSOR_VERSION: u8 = 1;

/// Maximum encoded byte length accepted for an opaque pagination cursor.
pub(crate) const CURSOR_MAX_BYTES: usize = 2_048;

/// Maximum byte length accepted for each keyset boundary component.
const MAX_KEY_PART_BYTES: usize = 512;

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CursorEnvelope {
    version: u8,
    registry_id: i64,
    selector_digest: String,
    mutation_epoch: i64,
    after_primary: String,
    after_secondary: String,
}

/// Validated keyset pagination bounds for one registry-scoped query.
pub(crate) struct PageContext {
    /// Registry whose mutation epoch and scope own this cursor.
    pub(crate) registry_id: i64,
    /// Snapshot mutation epoch captured for cursor consistency.
    pub(crate) mutation_epoch: i64,
    /// Canonical query selector hashed into emitted cursors.
    pub(crate) selector: String,
    /// Primary keyset lower/upper bound decoded from the incoming cursor.
    pub(crate) after_primary: Option<String>,
    /// Optional secondary tie-breaker keyset bound decoded from the cursor.
    pub(crate) after_secondary: Option<String>,
}

/// Validates a caller-supplied page limit and returns `limit + 1` for SQL
/// over-fetching (detecting whether another page exists).
///
/// # Errors
///
/// Returns an error if `limit` is zero or exceeds `max_page_size`.
pub(crate) fn validate_page_size(limit: u32, max_page_size: u32, label: &str) -> Result<i64> {
    if limit == 0 || limit > max_page_size {
        bail!("{label} page size must be between 1 and {max_page_size}");
    }
    Ok(i64::from(limit) + 1)
}

/// Loads the current OCI mutation epoch for `registry_id`.
///
/// # Errors
///
/// Returns an error if the registry does not exist or the database query fails.
pub(crate) async fn registry_mutation_epoch(database: &Database, registry_id: i64) -> Result<i64> {
    database
        .backend
        .query_opt(
            "SELECT COALESCE(state.mutation_epoch, 0)
             FROM registries registry LEFT JOIN oci_registry_state state
               ON state.registry_id = registry.id
             WHERE registry.id = ?1",
            &vals![registry_id],
        )
        .await?
        .context("OCI registry does not exist")?
        .get(0)
}

/// Decodes and validates an optional opaque keyset cursor against `registry_id`,
/// `mutation_epoch`, and `selector`.
///
/// # Errors
///
/// Returns an error if the cursor is empty, oversized, not canonical
/// base64url, malformed JSON, or stale/mismatched for the given scope.
pub(crate) fn decode_page_context(
    registry_id: i64,
    mutation_epoch: i64,
    selector: &str,
    cursor: Option<&str>,
    label: &str,
) -> Result<PageContext> {
    let Some(encoded) = cursor else {
        return Ok(PageContext {
            registry_id,
            mutation_epoch,
            selector: selector.to_string(),
            after_primary: None,
            after_secondary: None,
        });
    };
    if encoded.is_empty() || encoded.len() > CURSOR_MAX_BYTES {
        bail!("{label} cursor has an invalid size");
    }

    let bytes = URL_SAFE_NO_PAD
        .decode(encoded)
        .with_context(|| format!("{label} cursor is not canonical base64url"))?;
    if URL_SAFE_NO_PAD.encode(&bytes) != encoded {
        bail!("{label} cursor is not canonical base64url");
    }
    let envelope = serde_json::from_slice::<CursorEnvelope>(&bytes)
        .with_context(|| format!("{label} cursor is malformed"))?;
    if envelope.version != CURSOR_VERSION
        || envelope.registry_id != registry_id
        || envelope.mutation_epoch != mutation_epoch
        || envelope.selector_digest != selector_digest(selector)
        || envelope.after_primary.is_empty()
        || envelope.after_primary.len() > MAX_KEY_PART_BYTES
        || envelope.after_secondary.len() > MAX_KEY_PART_BYTES
    {
        bail!("{label} cursor is stale or belongs to another selector");
    }

    Ok(PageContext {
        registry_id,
        mutation_epoch,
        selector: selector.to_string(),
        after_primary: Some(envelope.after_primary),
        after_secondary: (!envelope.after_secondary.is_empty()).then_some(envelope.after_secondary),
    })
}

/// Truncates an over-fetched `items` vector to `limit` and encodes the opaque
/// continuation cursor when more rows exist.
///
/// # Errors
///
/// Returns an error if `items` had an over-fetch sentinel without a last item
/// or cursor serialization fails.
pub(crate) fn finish_page<T>(
    mut items: Vec<T>,
    limit: u32,
    context: &PageContext,
    label: &str,
    key: impl FnOnce(&T) -> (String, String),
) -> Result<(Vec<T>, Option<String>)> {
    let has_more = items.len() > limit as usize;
    if has_more {
        items.pop();
    }
    let next_cursor = if has_more {
        let last = items
            .last()
            .with_context(|| format!("{label} page lost its keyset boundary"))?;
        let (after_primary, after_secondary) = key(last);
        let envelope = CursorEnvelope {
            version: CURSOR_VERSION,
            registry_id: context.registry_id,
            selector_digest: selector_digest(&context.selector),
            mutation_epoch: context.mutation_epoch,
            after_primary,
            after_secondary,
        };
        let bytes =
            serde_json::to_vec(&envelope).with_context(|| format!("serializing {label} cursor"))?;
        Some(URL_SAFE_NO_PAD.encode(bytes))
    } else {
        None
    };

    Ok((items, next_cursor))
}

fn selector_digest(selector: &str) -> String {
    Sha256Digest::digest(selector.as_bytes()).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cursor_round_trips_and_rejects_stale_or_noncanonical_tokens() {
        let initial = decode_page_context(7, 3, "repo.list", None, "test").unwrap();
        assert!(initial.after_primary.is_none());
        assert!(initial.after_secondary.is_none());

        let (page, cursor) = finish_page(
            vec![("a", "1"), ("b", "2"), ("c", "3")],
            2,
            &initial,
            "test",
            |item| (item.0.to_string(), item.1.to_string()),
        )
        .unwrap();
        assert_eq!(page, vec![("a", "1"), ("b", "2")]);
        let cursor = cursor.expect("over-fetched page must emit next cursor");

        let resumed = decode_page_context(7, 3, "repo.list", Some(&cursor), "test").unwrap();
        assert_eq!(resumed.after_primary.as_deref(), Some("b"));
        assert_eq!(resumed.after_secondary.as_deref(), Some("2"));

        // Mismatched registry, epoch, selector, and empty/oversized/padded cursors fail closed.
        assert!(decode_page_context(8, 3, "repo.list", Some(&cursor), "test").is_err());
        assert!(decode_page_context(7, 4, "repo.list", Some(&cursor), "test").is_err());
        assert!(decode_page_context(7, 3, "tag.list", Some(&cursor), "test").is_err());
        assert!(decode_page_context(7, 3, "repo.list", Some(""), "test").is_err());
        assert!(
            decode_page_context(7, 3, "repo.list", Some(&format!("{cursor}=")), "test").is_err()
        );
        assert!(
            decode_page_context(
                7,
                3,
                "repo.list",
                Some(&"a".repeat(CURSOR_MAX_BYTES + 1)),
                "test"
            )
            .is_err()
        );
    }

    #[test]
    fn validate_page_size_enforces_inclusive_bounds() {
        assert!(validate_page_size(0, 100, "test").is_err());
        assert!(validate_page_size(101, 100, "test").is_err());
        assert_eq!(validate_page_size(1, 100, "test").unwrap(), 2);
        assert_eq!(validate_page_size(100, 100, "test").unwrap(), 101);
    }
}
