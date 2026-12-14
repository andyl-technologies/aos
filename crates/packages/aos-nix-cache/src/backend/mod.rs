//! Cache storage backends and backend selection.
//!
//! A binary cache is a key-value layout of `<hash>.narinfo` metadata
//! files, `nar/<filename>` archives, and a `nix-cache-info` marker. The
//! [`CacheBackend`] trait abstracts that layout over four transports,
//! all built on `aos_transfer::TransferEngine`:
//!
//! - [`fs::FsBackend`] for `file://` URLs
//! - [`http::HttpBackend`] for `http://` / `https://` (generic caches
//!   and the AOS server API, which additionally supports pack uploads)
//! - [`s3::S3Backend`] for `s3://` buckets
//! - [`sftp::SftpBackend`] for `sftp://` / `ssh://` remotes
//!
//! [`from_url`] dispatches on the URL scheme and wires CLI-supplied
//! [`AuthOptions`] into the engine's per-host credential store.
//!
//! Beyond the cache layout, the `file`, `s3`, and `sftp` backends support
//! compare-and-swap writes of small mutable static objects;
//! [`conditional`] describes the per-backend semantics.

mod auth;
pub mod conditional;
pub mod fs;
mod fs_resume;
pub mod http;
pub mod s3;
pub mod sftp;
mod spool;
mod streaming;
mod traits;

use anyhow::Result;

pub use auth::{AuthOptions, TransferOptions, transfer_engine_config};
pub use conditional::{
    ConditionalOutcome, ConditionalWriteUnsupported, Expectation, ObjectVersion,
};
pub(crate) use spool::{
    create_named_spool_blocking, named_spool_identity_blocking, spool_bytes_blocking,
    spool_named_blocking,
};
pub use streaming::{IMMUTABLE_CACHE_CONTROL, MUTABLE_CACHE_CONTROL};
pub(crate) use streaming::{StreamingSha256Sink, add_static_metadata_headers};
pub use traits::{
    CacheBackend, HubUploadCache, ObjectUploadAdmission, StaticFileIdentity, UploadedNarinfo,
};

/// Re-exports the provider-confirmed absent-session transfer error.
pub use aos_transfer::MultipartSessionMissing as MultipartSessionExpired;

/// Creates a backend from a URL string and auth options using default transfer
/// options.
///
/// Dispatches on the URL scheme: `file` -> [`fs::FsBackend`],
/// `http`/`https` -> [`http::HttpBackend`], `s3` ->
/// [`s3::S3Backend`] (host is the bucket, path is the key prefix), and
/// `sftp`/`ssh` -> [`sftp::SftpBackend`].
///
/// # Errors
///
/// Returns an error if the URL does not parse, uses an unsupported
/// scheme, is a malformed `file` or `s3` URL, or — for AOS HTTP backends
/// — if exchanging the provisioning token for a JWT fails.
pub async fn from_url(url_str: &str, auth: &AuthOptions) -> Result<Box<dyn CacheBackend>> {
    from_url_with_options(url_str, auth, &TransferOptions::default()).await
}

/// Creates a backend from a URL string, auth options, and transport/streaming
/// tuning options.
///
/// # Errors
///
/// Returns an error under the same conditions as [`from_url`], or when
/// `transfer` contains an invalid zero chunk or buffer size.
pub async fn from_url_with_options(
    url_str: &str,
    auth: &AuthOptions,
    transfer: &TransferOptions,
) -> Result<Box<dyn CacheBackend>> {
    if transfer.chunk_size == Some(0) {
        anyhow::bail!("chunk size must be greater than zero");
    }
    if transfer.buffer_size == Some(0) {
        anyhow::bail!("buffer size must be greater than zero");
    }

    let parsed = url::Url::parse(url_str)
        .map_err(|e| anyhow::anyhow!("invalid cache URL '{url_str}': {e}"))?;

    let engine = auth::create_engine(url_str, auth, transfer);

    match parsed.scheme() {
        "file" => {
            let path = parsed
                .to_file_path()
                .map_err(|_| anyhow::anyhow!("invalid file URL: {url_str}"))?;
            Ok(Box::new(
                fs::FsBackend::new(path, engine).with_transfer_options(transfer.clone()),
            ))
        }
        "http" | "https" => Ok(Box::new(
            http::HttpBackend::new(url_str, auth, engine)
                .await?
                .with_transfer_options(transfer.clone()),
        )),
        "s3" => {
            let bucket = parsed
                .host_str()
                .ok_or_else(|| anyhow::anyhow!("S3 URL must have bucket name as host"))?;
            let prefix = parsed.path().trim_start_matches('/').to_string();
            Ok(Box::new(
                s3::S3Backend::new(bucket, &prefix, &engine)
                    .with_transfer_options(transfer.clone()),
            ))
        }
        "sftp" | "ssh" => {
            let path = parsed.path().to_string();
            Ok(Box::new(
                sftp::SftpBackend::new(url_str, &path, engine)
                    .with_transfer_options(transfer.clone()),
            ))
        }
        other => anyhow::bail!("unsupported cache URL scheme: {other}"),
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn transfer_options_apply_connect_timeout_and_min_speed() {
        let opts = TransferOptions {
            chunk_size: Some(8 * 1024 * 1024),
            buffer_size: Some(512 * 1024),
            connect_timeout: Some(Duration::from_secs(25)),
            min_speed: Some(4096),
        };
        let cfg = transfer_engine_config(&opts);
        assert_eq!(cfg.pool.connect_timeout, Duration::from_secs(25));
        assert_eq!(cfg.min_speed, Some(4096));

        let disabled_min_speed = TransferOptions {
            min_speed: Some(0),
            ..TransferOptions::default()
        };
        assert_eq!(transfer_engine_config(&disabled_min_speed).min_speed, None);
    }

    #[tokio::test]
    async fn from_url_with_options_rejects_zero_chunk_or_buffer_size() {
        let dir = tempfile::tempdir().expect("tempdir");
        let url = format!("file://{}", dir.path().display());

        let zero_chunk = TransferOptions {
            chunk_size: Some(0),
            ..TransferOptions::default()
        };
        assert!(
            from_url_with_options(&url, &AuthOptions::default(), &zero_chunk)
                .await
                .is_err()
        );

        let zero_buf = TransferOptions {
            buffer_size: Some(0),
            ..TransferOptions::default()
        };
        assert!(
            from_url_with_options(&url, &AuthOptions::default(), &zero_buf)
                .await
                .is_err()
        );

        let valid = TransferOptions {
            chunk_size: Some(4 * 1024 * 1024),
            buffer_size: Some(128 * 1024),
            connect_timeout: Some(Duration::from_secs(15)),
            min_speed: Some(2048),
        };
        let backend = from_url_with_options(&url, &AuthOptions::default(), &valid)
            .await
            .expect("valid file backend");
        assert_eq!(backend.transfer_options(), valid);
    }
}
