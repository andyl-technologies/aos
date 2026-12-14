//! Shared bounds and safe file-reading helpers for `@file` response-file expansion.

use std::{
    fs::{self, File},
    io::{self, Read},
    path::Path,
};

/// Maximum nesting depth permitted when recursively expanding `@file` response files.
pub const MAX_RESPONSE_FILE_DEPTH: usize = 64;

/// Maximum byte size permitted when reading a single `@file` response file (16 MiB).
pub const MAX_RESPONSE_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// Reads a UTF-8 response file up to `max_bytes`, failing if the file is larger
/// or is not a regular file.
///
/// Pre-checks [`fs::metadata`] before opening so named pipes (FIFOs) or
/// special devices fail immediately instead of blocking inside [`File::open`],
/// and uses [`Read::take`] with `max_bytes + 1` so an oversized file cannot
/// cause unbounded memory allocation.
///
/// # Errors
///
/// Returns an [`io::Error`] if statting, opening, or reading `path` fails, if
/// `path` is not a regular file, if its size exceeds `max_bytes`, or if its
/// contents are not valid UTF-8.
pub(crate) fn read_bounded_response_file(path: &Path, max_bytes: u64) -> io::Result<String> {
    if !fs::metadata(path)?.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "response file must be a regular file",
        ));
    }

    let file = File::open(path)?;
    let mut bytes = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)?;

    if bytes.len() as u64 > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "response file exceeds maximum size",
        ));
    }

    String::from_utf8(bytes).map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))
}
