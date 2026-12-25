//! Shared Hub transfer, publication, framing, and inline-indexing limits.
//!
//! This module is the single source of truth for bounded limits shared across
//! `aos-hub-worker`, `aos-hub-service`, `aos-hub-native`, `aos-hub-client`,
//! `aos-hub-upload`, and `aos-registry-authoring`. Centralizing these
//! constants prevents silent drift between client admission, Worker edge
//! framing, and Native control-plane validation.

/// Maximum number of objects admitted in a single registry publication
/// manifest.
pub const MAX_PUBLICATION_OBJECTS: usize = 300_000;

/// Maximum serialized Connect RPC frame size accepted for large unary replies
/// such as publication inventory responses (64 MiB).
pub const MAX_CONNECT_RPC_FRAME_BYTES: usize = 64 * 1024 * 1024;

/// Maximum single-PUT object size for direct object-store uploads (5 GiB).
///
/// Larger objects use direct multipart staging up to
/// [`crate::direct_upload::MAX_DIRECT_OBJECT_BYTES`].
pub const MAX_SINGLE_DIRECT_OBJECT_BYTES: u64 = 5 * 1024 * 1024 * 1024;

/// Maximum single-object byte size permitted through legacy `worker_proxy`
/// uploads (64 MiB).
///
/// Objects strictly larger than this ceiling fail closed before streaming so
/// neither the client nor the Cloudflare Worker stalls into an edge 504
/// timeout. Uploading larger objects requires `HUB_HYBRID_UPLOAD_MODE=direct`.
pub const MAX_WORKER_PROXY_OBJECT_BYTES: u64 = 64 * 1024 * 1024;

/// Maximum number of changed objects in a publication eligible for bounded
/// synchronous indexing inside `CommitRegistryPublication`.
pub const INLINE_INDEX_MAX_OBJECTS: usize = 500;

/// Maximum wall-clock seconds spent awaiting inline post-publish indexing
/// inside `CommitRegistryPublication` before returning while the durable index
/// job continues asynchronously.
pub const INLINE_INDEX_BUDGET_SECS: u64 = 25;

/// Validates that an object of `byte_size` bytes is within the legacy
/// `worker_proxy` upload ceiling.
///
/// # Errors
///
/// Returns an actionable error string when `byte_size` exceeds
/// [`MAX_WORKER_PROXY_OBJECT_BYTES`], instructing the operator to switch to
/// `HUB_HYBRID_UPLOAD_MODE=direct`.
pub fn validate_worker_proxy_object_bytes(
    object_label: &str,
    byte_size: u64,
) -> Result<(), String> {
    if byte_size > MAX_WORKER_PROXY_OBJECT_BYTES {
        return Err(format!(
            "object '{object_label}' ({byte_size} bytes) exceeds the \
             {MAX_WORKER_PROXY_OBJECT_BYTES}-byte (64 MiB) worker_proxy upload ceiling; \
             objects larger than 64 MiB require HUB_HYBRID_UPLOAD_MODE=direct"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn worker_proxy_ceiling_allows_64_mib_and_rejects_64_mib_plus_one() {
        assert!(validate_worker_proxy_object_bytes("nar/exact.nar.zst", 0).is_ok());
        assert!(
            validate_worker_proxy_object_bytes("nar/exact.nar.zst", MAX_WORKER_PROXY_OBJECT_BYTES)
                .is_ok()
        );

        let err = validate_worker_proxy_object_bytes(
            "images/system.raw.zst",
            MAX_WORKER_PROXY_OBJECT_BYTES + 1,
        )
        .unwrap_err();
        assert!(err.contains("images/system.raw.zst"), "{err}");
        assert!(err.contains("64 MiB"), "{err}");
        assert!(err.contains("HUB_HYBRID_UPLOAD_MODE=direct"), "{err}");
    }

    #[test]
    fn limit_invariants_remain_coherent() {
        assert_eq!(MAX_PUBLICATION_OBJECTS, 300_000);
        assert_eq!(MAX_CONNECT_RPC_FRAME_BYTES, 64 * 1024 * 1024);
        assert_eq!(MAX_SINGLE_DIRECT_OBJECT_BYTES, 5 * 1024 * 1024 * 1024);
        assert_eq!(MAX_WORKER_PROXY_OBJECT_BYTES, 64 * 1024 * 1024);
        assert_eq!(INLINE_INDEX_MAX_OBJECTS, 500);
        assert_eq!(INLINE_INDEX_BUDGET_SECS, 25);
        assert!(MAX_SINGLE_DIRECT_OBJECT_BYTES <= crate::direct_upload::MAX_DIRECT_OBJECT_BYTES);
    }
}
