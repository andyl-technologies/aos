//! Pure read-only path helpers for the git-native registry object layout.
//!
//! Producer/authoring mutations (bare repository initialization, loose-object
//! fanout, pack/index generation, and `info/refs` refresh) live in
//! `aos-registry-authoring::registry::objectstore`.

use std::path::PathBuf;

use anyhow::{Result, bail};

/// Maps a SemVer release to its per-release object directory.
///
/// `1.0.0-beta+exp.sha` maps to `1/0/0-beta+exp.sha/objects`.
#[must_use]
pub fn release_object_dir(version: &semver::Version) -> PathBuf {
    let mut third = version.patch.to_string();
    if !version.pre.is_empty() {
        third.push('-');
        third.push_str(&version.pre.to_string());
    }
    if !version.build.is_empty() {
        third.push('+');
        third.push_str(&version.build.to_string());
    }

    PathBuf::from(version.major.to_string())
        .join(version.minor.to_string())
        .join(third)
        .join("objects")
}

/// Converts a 64-hex SHA-256 object id to the loose-object `xx/rest` path.
///
/// # Errors
///
/// Returns an error when `oid` is not exactly 64 lowercase hexadecimal characters.
pub fn loose_object_path(oid: &str) -> Result<PathBuf> {
    if !aos_core::digest::is_lower_hex_len(oid, 64) {
        bail!("expected 64-character lowercase sha256 object id, got '{oid}'");
    }
    Ok(PathBuf::from(&oid[..2]).join(&oid[2..]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn release_object_dir_formats_plain_and_prerelease_versions() {
        let plain = semver::Version::parse("1.2.3").unwrap();
        assert_eq!(release_object_dir(&plain), PathBuf::from("1/2/3/objects"));

        let pre = semver::Version::parse("1.0.0-beta.1+exp.sha").unwrap();
        assert_eq!(
            release_object_dir(&pre),
            PathBuf::from("1/0/0-beta.1+exp.sha/objects")
        );
    }

    #[test]
    fn loose_object_path_validates_64_hex_chars() {
        let oid = "ab".repeat(32);
        assert_eq!(
            loose_object_path(&oid).unwrap(),
            PathBuf::from("ab").join(&oid[2..])
        );
        assert!(loose_object_path("short").is_err());
        assert!(loose_object_path(&"zz".repeat(32)).is_err());
    }
}
