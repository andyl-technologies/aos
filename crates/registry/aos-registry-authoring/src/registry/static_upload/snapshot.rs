//! Descriptor-stable verified file snapshots for static origin uploads.

use anyhow::{Result, bail};
use sha2::{Digest as _, Sha256};

use crate::registry::publication_surface;

use super::StaticOriginFile;

pub(super) fn snapshot_pack_index(file: &StaticOriginFile) -> Result<tempfile::NamedTempFile> {
    let pack_path = file.source.with_extension("pack");
    let bytes = publication_surface::read_and_validate_pack_index_pair(
        &file.relative_path,
        &file.source,
        &pack_path,
    )?;
    publication_surface::snapshot_bytes_to_tempfile(
        &bytes,
        "descriptor-stable pack-index upload snapshot",
    )
}

pub(super) fn snapshot_git_pack(
    file: &StaticOriginFile,
    expected_size: u64,
    expected_sha256: &str,
) -> Result<tempfile::NamedTempFile> {
    let bytes = publication_surface::read_bounded_regular_nofollow(
        &file.source,
        aos_registry_format::pack_index::MAX_PUBLISHED_PACK_BYTES,
    )?;
    if bytes.len() as u64 != expected_size || hex::encode(Sha256::digest(&bytes)) != expected_sha256
    {
        bail!(
            "Git pack '{}' changed or does not match its path",
            file.relative_path
        );
    }
    publication_surface::snapshot_bytes_to_tempfile(
        &bytes,
        "descriptor-stable Git-pack upload snapshot",
    )
}

pub(super) fn snapshot_local_delivery_object(
    file: &StaticOriginFile,
    expected_size: u64,
    expected_sha256: &str,
) -> Result<tempfile::NamedTempFile> {
    publication_surface::snapshot_verified_file(
        &file.source,
        &file.relative_path,
        expected_size,
        expected_sha256,
    )
}
