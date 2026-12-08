//! Content-hash verification for downloads, NARs, and installed packages.
//!
//! apm verifies package integrity at several layers of the install pipeline,
//! each catching a different failure mode:
//!
//! - **Layer 4a** ([`verify_download_hash`]): SHA-256 of the compressed
//!   `.nar.zst` as downloaded — catches corrupted or tampered transfers.
//! - **Layer 4b** ([`verify_nar_hash`]): SHA-256 of the *decompressed* NAR
//!   stream — catches a valid-zstd-but-wrong-content substitution.
//! - **Image extraction** ([`aos_nar::verify::extract_regular_file_nar`]): accepts only one
//!   canonical, non-executable regular-file root and writes its bytes without
//!   importing the object into a Nix store.
//! - **Layer 4c** ([`verify_nar_blessed_with_compression`]): the decompressed NAR's SHA-256
//!   and size must match a *blessed* NAR in the signed `store/` realisation
//!   graph - unlike 4a/4b, whose expected values come from the
//!   unauthenticated narinfo, this roots the bytes at the registry
//!   signature. Decompression is capped at the largest blessed size so
//!   untrusted compressed input cannot expand unboundedly.
//! - **Layer 5** ([`verify_store_path`]): the path reported by
//!   `nix-store --import` must equal the path the registry promised.
//! - **Post-install** ([`verify_installed`]): re-dump an installed store
//!   path with `nix-store --dump` and compare its NAR hash against the
//!   registry — catches on-disk modification after install (`apm verify`).
//!
//! Hashes are canonically `sha256:<hex>`, but comparison helpers also accept
//! the Nix SRI form `sha256-<base64>` (see [`aos_nar::verify::sha256_digest_hex`]). All
//! hashing is streaming, so arbitrarily large NARs never reside in memory.

use std::fs::File;
use std::io::{BufReader, Read};
use std::path::Path;

use anyhow::{Context, Result, bail};
#[cfg(test)]
use base64::Engine as _;
use sha2::{Digest, Sha256};

use crate::error::PackageError;
use aos_cli_ui::output::Printer;

use crate::download::DownloadResult;
use aos_registry_client::registry::store::{NarBytes, TrustContext};
use aos_registry_client::registry::store_path_hash;

// SHA-256 computation

use aos_nar::verify::sha256_hashes_equal;

#[cfg(test)]
use aos_nar::verify::{extract_regular_file_nar, sha256_file, sha256_stream};

/// Verifies a transport payload against its expected download digest.
///
/// # Errors
/// Returns [`PackageError::HashMismatch`] for a different digest, or the shared
/// verifier's decoding and I/O error.
pub fn verify_download_hash(path: &Path, expected: &str) -> Result<()> {
    aos_nar::verify::verify_download_hash(path, expected).map_err(package_verification_error)
}

/// Verifies the decompressed SHA-256 of a zstd-encoded NAR.
///
/// # Errors
/// Returns a package hash mismatch or a decompression, digest, or I/O error.
pub fn verify_nar_hash(path: &Path, expected: &str) -> Result<()> {
    verify_nar_hash_with_compression(path, expected, "zstd")
}

/// Verifies a NAR hash using the transport encoding declared by narinfo.
///
/// # Errors
/// Returns a package hash mismatch or a decompression, digest, or I/O error.
pub fn verify_nar_hash_with_compression(
    path: &Path,
    expected: &str,
    compression: &str,
) -> Result<()> {
    let compression = aos_nar::cache::NarCompression::parse(compression)?;
    aos_nar::verify::verify_nar_hash_with_compression(path, expected, compression)
        .map_err(package_verification_error)
}

/// Verifies the signed digest and bounded byte length of a decompressed NAR.
///
/// # Errors
/// Returns a package hash mismatch or a decompression, size, digest, or I/O error.
pub fn verify_nar_identity_with_compression(
    path: &Path,
    expected_hash: &str,
    expected_size: u64,
    compression: &str,
) -> Result<()> {
    let compression = aos_nar::cache::NarCompression::parse(compression)?;
    aos_nar::verify::verify_nar_identity_with_compression(
        path,
        expected_hash,
        expected_size,
        compression,
    )
    .map_err(package_verification_error)
}

fn package_verification_error(error: anyhow::Error) -> anyhow::Error {
    match error.downcast::<aos_nar::verify::NarVerificationError>() {
        Ok(aos_nar::verify::NarVerificationError::HashMismatch { expected, actual }) => {
            PackageError::HashMismatch { expected, actual }.into()
        }
        Err(error) => error,
    }
}

const HASH_BUF_SIZE: usize = 64 * 1024;

// Layer 4c: blessed-content verification against the store/ graph

/// Format a blessed NAR set for diagnostics.
fn describe_blessed(blessed: &[NarBytes]) -> String {
    blessed
        .iter()
        .map(|n| format!("{}:{}", n.nar_hash(), n.size))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Verifies a downloaded NAR against signed blessed bytes using its narinfo
/// transport encoding.
///
/// # Errors
///
/// Returns an error when the blessed set is empty, the payload cannot be read
/// or decoded, the encoding is unsupported, or no blessed identity matches.
pub fn verify_nar_blessed_with_compression(
    path: &Path,
    blessed: &[NarBytes],
    compression: &str,
) -> Result<String> {
    let cap =
        blessed.iter().map(|n| n.size).max().ok_or_else(|| {
            anyhow::anyhow!("no blessed NAR to verify {} against", path.display())
        })?;

    let file = File::open(path)
        .with_context(|| format!("opening {} for blessed NAR verification", path.display()))?;
    let reader = BufReader::new(file);
    let mut decoder: Box<dyn Read> = match compression {
        "none" => Box::new(reader),
        "zstd" => Box::new(
            zstd::stream::read::Decoder::new(reader)
                .with_context(|| format!("creating zstd decoder for {}", path.display()))?,
        ),
        other => bail!("unsupported NAR compression '{other}'"),
    };

    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; HASH_BUF_SIZE];
    let mut total: u64 = 0;
    loop {
        let n = decoder
            .read(&mut buf)
            .with_context(|| format!("decompressing {}", path.display()))?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if total > cap {
            bail!(
                "decompressed NAR from {} exceeds the largest blessed size ({cap} bytes); \
                 refusing to continue decompressing untrusted input",
                path.display(),
            );
        }
        hasher.update(&buf[..n]);
    }

    let actual = format!("sha256:{}", hex::encode(hasher.finalize()));
    if blessed.iter().any(|nar| nar.matches(&actual, total)) {
        return Ok(actual);
    }

    Err(PackageError::HashMismatch {
        expected: describe_blessed(blessed),
        actual: format!("{actual} ({total} bytes)"),
    }
    .into())
}

/// Verify a batch of downloaded NARs before import (Layers 4a + 4c/4b).
///
/// Every result gets the compressed-file check (Layer 4a) against the
/// narinfo `FileHash` it was downloaded under - an integrity precheck, not
/// a trust decision. The trust decision is per path, judged against the
/// path's *own* source registry via `ctx`:
///
/// - The path's registry publishes a `store/` graph → Layer 4c, the signed
///   graph is authoritative ([`verify_nar_blessed_with_compression`]). A missing record is a
///   hard failure (also caught up front by [`TrustContext::enforce_totality`]).
/// - The path's registry has no graph (legacy) → Layer 4b against the
///   unauthenticated narinfo `NarHash`, with a one-time warning.
///
/// Callers should run [`TrustContext::enforce_totality`] over the full
/// closure *before* this, so a stripped graph fails even for members already
/// present locally (which never reach this download-only path).
///
/// # Errors
///
/// Returns an error on the first result that fails its applicable checks.
pub fn verify_downloads(
    results: &[DownloadResult],
    ctx: &TrustContext<'_>,
    printer: &Printer,
) -> Result<()> {
    let mut warned_legacy = false;
    for result in results {
        verify_download_hash(&result.local_path, &result.download_hash)
            .with_context(|| format!("verifying download for {}", result.store_path))?;

        let ia_hash = store_path_hash(&result.store_path);
        if ctx.enforced(ia_hash) {
            let blessed = ctx.blessed_nars(ia_hash);
            if blessed.is_empty() {
                bail!(
                    "no store/ record for {} in its source registry; refusing to \
                     install content the registry signature does not vouch for \
                     (the registry may be malformed or its realisation graph stripped)",
                    result.store_path,
                );
            }
            verify_nar_blessed_with_compression(&result.local_path, &blessed, &result.compression)
                .with_context(|| {
                    format!(
                        "verifying {} against the registry store/ graph",
                        result.store_path
                    )
                })?;
        } else {
            if !warned_legacy {
                printer.warning(
                    "registry publishes no store/ realisation graph; verifying NARs \
                     against unauthenticated cache narinfo hashes",
                );
                warned_legacy = true;
            }
            verify_nar_hash_with_compression(
                &result.local_path,
                &result.nar_hash,
                &result.compression,
            )
            .with_context(|| format!("verifying NAR hash for {}", result.store_path))?;
        }
    }
    Ok(())
}

// Layer 5: store path verification

/// Verify the store path after import (Layer 5).
///
/// Checks that the actual store path returned by `nix-store --import`
/// matches the expected store path from the package TOML. Both sides are
/// compared after trimming surrounding whitespace (the import output ends
/// with a newline).
///
/// # Errors
///
/// Returns [`PackageError::HashMismatch`] if the trimmed paths differ.
pub fn verify_store_path(actual: &str, expected: &str) -> Result<()> {
    let actual_trimmed = actual.trim();
    let expected_trimmed = expected.trim();
    if actual_trimmed != expected_trimmed {
        return Err(PackageError::HashMismatch {
            expected: expected_trimmed.to_string(),
            actual: actual_trimmed.to_string(),
        }
        .into());
    }
    Ok(())
}

// Post-install verification

/// Compute the NAR hash for a store path by streaming `nix-store --dump`.
///
/// # Errors
///
/// Returns an error if `nix-store` cannot be spawned or exits with a
/// non-zero status (e.g. the store path does not exist).
pub async fn store_path_nar_hash(store_path: &str) -> Result<String> {
    Ok(dump_store_path(store_path).await?.0)
}

/// Dump a store path as a NAR and return its SHA-256 hash and size.
async fn dump_store_path(store_path: &str) -> Result<(String, u64)> {
    let owned = store_path.to_owned();
    tokio::task::spawn_blocking(move || aos_nix::NarDumpPipeline::management(owned).dump_and_hash())
        .await
        .context("nix-store --dump hashing task panicked")?
        .map_err(|error| {
            PackageError::DownloadError {
                message: format!("{error:#}"),
            }
            .into()
        })
}

/// Verify an installed package against registry metadata.
///
/// Used by `apm verify <pkg>`:
/// 1. Run `nix-store --dump <store_path>` to get the current NAR.
/// 2. Compute SHA-256 of the NAR stream.
/// 3. Compare against `expected_nar_hash` from the registry.
///
/// On success, returns the freshly computed `sha256:<hex>` hash.
///
/// # Errors
///
/// Returns [`PackageError::HashMismatch`] if the on-disk contents no longer
/// match the registry hash, or an error if `nix-store --dump` fails or
/// `expected_nar_hash` is a malformed SRI hash.
pub async fn verify_installed(store_path: &str, expected_nar_hash: &str) -> Result<String> {
    let actual = store_path_nar_hash(store_path).await?;
    if !sha256_hashes_equal(&actual, expected_nar_hash)? {
        return Err(PackageError::HashMismatch {
            expected: expected_nar_hash.to_string(),
            actual,
        }
        .into());
    }
    Ok(actual)
}

/// Verify an installed store path against a path's blessed NAR set.
///
/// The multi-realisation analogue of [`verify_installed`]: re-dumps the
/// path and accepts iff *some* blessed NAR matches the freshly computed
/// digest and exact size - a path matching any blessed realisation is
/// intact, even when it is not the realisation a single-valued display
/// hash would name.
///
/// On success, returns the computed `sha256:<hex>` hash.
///
/// # Errors
///
/// Returns an error when `blessed` is empty, when `nix-store --dump` fails,
/// or - as [`PackageError::HashMismatch`] - when no blessed NAR matches.
pub async fn verify_installed_blessed(store_path: &str, blessed: &[NarBytes]) -> Result<String> {
    if blessed.is_empty() {
        bail!("no blessed NAR to verify {store_path} against");
    }
    let (actual, size) = dump_store_path(store_path).await?;
    if blessed.iter().any(|nar| nar.matches(&actual, size)) {
        return Ok(actual);
    }
    Err(PackageError::HashMismatch {
        expected: describe_blessed(blessed),
        actual: format!("{actual} ({size} bytes)"),
    }
    .into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn verify_store_path_match() {
        let result = verify_store_path(
            "/var/lib/store/abc123-curl-8.5.0",
            "/var/lib/store/abc123-curl-8.5.0",
        );
        assert!(result.is_ok());
    }

    #[test]
    fn verify_store_path_match_with_whitespace() {
        let result = verify_store_path(
            "/var/lib/store/abc123-curl-8.5.0\n",
            "/var/lib/store/abc123-curl-8.5.0",
        );
        assert!(result.is_ok());
    }

    #[test]
    fn verify_store_path_mismatch() {
        let result = verify_store_path(
            "/var/lib/store/abc123-curl-8.5.0",
            "/var/lib/store/def456-curl-8.5.0",
        );
        assert!(result.is_err());

        let err = result.unwrap_err();
        let aos_err = err.downcast_ref::<PackageError>().unwrap();
        match aos_err {
            PackageError::HashMismatch { expected, actual } => {
                assert_eq!(expected, "/var/lib/store/def456-curl-8.5.0");
                assert_eq!(actual, "/var/lib/store/abc123-curl-8.5.0");
            }
            _ => panic!("expected HashMismatch error"),
        }
    }

    /// Write zstd-compressed content to a temp file and return the file
    /// plus the content's `sha256:<hex>` hash.
    fn zstd_fixture(content: &[u8]) -> (tempfile::NamedTempFile, String) {
        let hash = sha256_stream(content).unwrap();
        let tmp = tempfile::NamedTempFile::new().unwrap();
        {
            let file = File::create(tmp.path()).unwrap();
            let mut encoder = zstd::stream::write::Encoder::new(file, 3).unwrap();
            encoder.write_all(content).unwrap();
            encoder.finish().unwrap();
        }
        (tmp, hash)
    }

    use aos_registry_client::registry::store::{self, NarBytes, Realisation};

    fn blessed_nar(hash: &str, size: u64) -> NarBytes {
        NarBytes::from_hash(hash, size).unwrap()
    }

    #[test]
    fn verify_nar_blessed_accepts_matching_entry() {
        let content = b"blessed NAR content";
        let (tmp, hash) = zstd_fixture(content);
        let blessed = vec![blessed_nar(&hash, content.len() as u64)];

        let verified = verify_nar_blessed_with_compression(tmp.path(), &blessed, "zstd").unwrap();
        assert_eq!(verified, hash);
    }

    #[test]
    fn verify_nar_blessed_accepts_any_of_multiple_entries() {
        let content = b"second blessed realisation";
        let (tmp, hash) = zstd_fixture(content);
        let other = sha256_stream(b"first realisation".as_slice()).unwrap();
        let blessed = vec![
            blessed_nar(&other, 17),
            blessed_nar(&hash, content.len() as u64),
        ];

        assert!(verify_nar_blessed_with_compression(tmp.path(), &blessed, "zstd").is_ok());
    }

    #[test]
    fn verify_nar_blessed_rejects_wrong_content() {
        let content = b"tampered NAR content";
        let (tmp, _) = zstd_fixture(content);
        let other = sha256_stream(b"the blessed bytes".as_slice()).unwrap();
        let blessed = vec![blessed_nar(&other, content.len() as u64)];

        let err = verify_nar_blessed_with_compression(tmp.path(), &blessed, "zstd").unwrap_err();
        assert!(matches!(
            err.downcast_ref::<PackageError>(),
            Some(PackageError::HashMismatch { .. })
        ));
    }

    #[test]
    fn uncompressed_nar_transport_preserves_blessed_identity() {
        let content = b"canonical uncompressed documentation NAR";
        let mut tmp = tempfile::NamedTempFile::new().unwrap();
        tmp.write_all(content).unwrap();
        tmp.flush().unwrap();
        let hash = sha256_stream(content.as_slice()).unwrap();
        let blessed = vec![blessed_nar(&hash, content.len() as u64)];

        assert_eq!(
            verify_nar_blessed_with_compression(tmp.path(), &blessed, "none").unwrap(),
            hash
        );
        verify_nar_hash_with_compression(tmp.path(), &hash, "none").unwrap();
    }

    #[test]
    fn verify_nar_blessed_rejects_size_mismatch_with_right_hash() {
        // Same digest but a wrong blessed size must not verify.
        let content = b"size matters";
        let (tmp, hash) = zstd_fixture(content);
        let blessed = vec![blessed_nar(&hash, content.len() as u64 + 1)];

        // The stream (12 bytes) stays under the cap (13) but the exact-size
        // match fails.
        let err = verify_nar_blessed_with_compression(tmp.path(), &blessed, "zstd").unwrap_err();
        assert!(matches!(
            err.downcast_ref::<PackageError>(),
            Some(PackageError::HashMismatch { .. })
        ));
    }

    #[test]
    fn verify_nar_blessed_aborts_past_size_cap() {
        // A stream larger than every blessed size aborts decompression.
        let content = vec![0x5au8; 4096];
        let (tmp, _) = zstd_fixture(&content);
        let other = sha256_stream(b"small".as_slice()).unwrap();
        let blessed = vec![blessed_nar(&other, 5)];

        let err = verify_nar_blessed_with_compression(tmp.path(), &blessed, "zstd").unwrap_err();
        assert!(format!("{err:#}").contains("largest blessed size"));
    }

    #[test]
    fn verify_nar_blessed_requires_a_blessed_nar() {
        let (tmp, _) = zstd_fixture(b"anything");
        let err = verify_nar_blessed_with_compression(tmp.path(), &[], "zstd").unwrap_err();
        assert!(format!("{err:#}").contains("no blessed NAR"));
    }

    /// Build a `DownloadResult` whose local file holds zstd-compressed
    /// `content`, with narinfo-style hashes filled in.
    fn download_result_fixture(
        store_path: &str,
        content: &[u8],
        narinfo_nar_hash: &str,
    ) -> (tempfile::NamedTempFile, DownloadResult) {
        let (tmp, _) = zstd_fixture(content);
        let download_hash = sha256_file(tmp.path()).unwrap();
        let result = DownloadResult {
            narinfo: aos_nar::info::NarInfo {
                store_path: store_path.to_string(),
                url: "nar/fixture.nar.zst".to_string(),
                compression: "zstd".to_string(),
                file_hash: Some(download_hash.clone()),
                file_size: Some(tmp.as_file().metadata().unwrap().len()),
                nar_hash: narinfo_nar_hash.to_string(),
                nar_size: content.len() as u64,
                references: Vec::new(),
                deriver: None,
                signatures: Vec::new(),
            },
            store_path: store_path.to_string(),
            local_path: tmp.path().to_path_buf(),
            download_hash,
            nar_hash: narinfo_nar_hash.to_string(),
            compression: "zstd".to_string(),
            references: Vec::new(),
            deriver: None,
        };
        (tmp, result)
    }

    /// Bless `ia` with one IA-only realisation of `nar_hash`/`size` in a
    /// fresh registry dir, returning its loaded `StoreMap`.
    fn store_with(ia: &str, nar_hash: &str, size: u64) -> (tempfile::TempDir, store::StoreMap) {
        let reg = tempfile::TempDir::new().unwrap();
        let path = store::entry_path(reg.path(), ia).unwrap();
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(
            &path,
            store::serialize_entry(&store::StoreEntry {
                realisations: vec![Realisation {
                    nar: NarBytes::from_hash(nar_hash, size).unwrap(),
                    ca: None,
                    deps: vec![],
                }],
            }),
        )
        .unwrap();
        let map = store::StoreMap::load(reg.path()).unwrap();
        (reg, map)
    }

    #[test]
    fn verify_downloads_uses_blessed_bytes_over_narinfo() {
        let content = b"trusted bytes";
        let ia = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let store_path = format!("/nix/store/{ia}-pkg-1.0");
        let nar_hash = sha256_stream(content.as_slice()).unwrap();
        // The narinfo lies; only the graph is right.
        let (_tmp, result) = download_result_fixture(&store_path, content, "sha256:bogus");

        let (_reg, map) = store_with(ia, &nar_hash, content.len() as u64);
        let mut ctx = TrustContext::new();
        ctx.insert(ia.to_string(), &map);
        let printer = Printer::new(0, true, false);

        verify_downloads(std::slice::from_ref(&result), &ctx, &printer).unwrap();
    }

    #[test]
    fn verify_downloads_enforcing_rejects_unmapped_path() {
        let content = b"unmapped bytes";
        let ia = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let store_path = format!("/nix/store/{ia}-pkg-1.0");
        let nar_hash = sha256_stream(content.as_slice()).unwrap();
        let (_tmp, result) = download_result_fixture(&store_path, content, &nar_hash);

        // The source registry publishes a graph but has no record for this
        // path: enforced, blessed-empty → hard fail.
        let (_reg, map) = store_with("cccccccccccccccccccccccccccccccc", &nar_hash, 9);
        let mut ctx = TrustContext::new();
        ctx.insert(ia.to_string(), &map);
        let printer = Printer::new(0, true, false);

        let err = verify_downloads(std::slice::from_ref(&result), &ctx, &printer).unwrap_err();
        assert!(format!("{err:#}").contains("no store/ record"));
    }

    #[test]
    fn verify_downloads_legacy_falls_back_to_narinfo_hash() {
        let content = b"legacy registry bytes";
        let ia = "dddddddddddddddddddddddddddddddd";
        let store_path = format!("/nix/store/{ia}-pkg-1.0");
        let nar_hash = sha256_stream(content.as_slice()).unwrap();
        let (_tmp, result) = download_result_fixture(&store_path, content, &nar_hash);

        // No store/ directory at all: legacy registry, narinfo hash decides.
        let reg = tempfile::TempDir::new().unwrap();
        let map = store::StoreMap::load(reg.path()).unwrap();
        let mut ctx = TrustContext::new();
        ctx.insert(ia.to_string(), &map);
        let printer = Printer::new(0, true, false);

        verify_downloads(std::slice::from_ref(&result), &ctx, &printer).unwrap();

        // And a lying narinfo still fails in legacy mode.
        let (_tmp2, bad) = download_result_fixture(&store_path, content, "sha256:bogus");
        assert!(verify_downloads(std::slice::from_ref(&bad), &ctx, &printer).is_err());
    }

    #[test]
    fn hash_format_is_canonical() {
        // All hashes must follow the "sha256:<hex>" format.
        let hash = sha256_stream(b"test".as_slice()).unwrap();
        assert!(hash.starts_with("sha256:"));
        let hex_part = &hash[7..];
        assert_eq!(hex_part.len(), 64);
        assert!(hex_part.chars().all(|c| c.is_ascii_hexdigit()));
    }
}
