//! Native verification and historical version floors for registry catalog metadata.

mod envelope;
mod history;
mod verify;

#[cfg(test)]
mod tests;

/// Returns the current Unix time in seconds, or zero before the Unix epoch.
pub use aos_core::time::{format_iso8601_utc, parse_iso8601_utc_secs, unix_now_secs};

pub use envelope::{
    catalog_hash, ensure_not_expired, ensure_replaced_metadata_version_advances, envelope_bytes,
    parse_envelope, read_worktree_envelope, sha256_digest, signed_payload_bytes, versioned_meta,
    worktree_root_role_key_ids, worktree_root_role_keys,
};
pub use history::{
    collect_commit_catalog, published_metadata_history, semver_tag_versions, snapshot_worktree,
};
pub use verify::{
    CommitMetadataVerification, validate_root_policy, validate_root_policy_for_registry,
    verify_commit_metadata, verify_envelope, verify_worktree_metadata,
};

/// Contains the four signed catalog envelopes read from one registry commit.
pub struct CommitMetadataFiles {
    /// Root-authority envelope bytes.
    pub root: Vec<u8>,
    /// Catalog-target envelope bytes.
    pub targets: Vec<u8>,
    /// Metadata-snapshot envelope bytes.
    pub snapshot: Vec<u8>,
    /// Freshness-envelope bytes.
    pub timestamp: Vec<u8>,
}
