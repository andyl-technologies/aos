//! Bounded local-file input shared by command families.

use std::path::Path;

use anyhow::Result;

/// Reads at most `limit` bytes from one command input file.
///
/// # Errors
///
/// Returns an error when the file cannot be opened or read, is not a regular
/// file, or exceeds the supplied limit.
pub(crate) fn read_bounded_file(path: &Path, limit: u64, label: &str) -> Result<Vec<u8>> {
    let max_bytes = usize::try_from(limit).unwrap_or(usize::MAX);
    aos_fs::read_regular(path, aos_fs::RegularReadOptions::follow(max_bytes)).map_err(|error| {
        match error {
            aos_fs::FsError::ExceedsLimit { .. } => anyhow::anyhow!(
                "{label} {} exceeds the {} byte limit",
                path.display(),
                limit
            ),
            other => anyhow::Error::new(other)
                .context(format!("reading {label} {}", path.display())),
        }
    })
}
