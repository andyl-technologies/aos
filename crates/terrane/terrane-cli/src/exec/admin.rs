//! Isolated privileged direct-store opening helpers for administrative CLI
//! commands (`init`, `restore`, `gc`, and `compact`).
//!
//! Normal user commands never call this module; they go strictly through
//! `terrane-sdk` (`exec/client.rs`).

use std::sync::Arc;

use terrane_store::backend::ObjectStore;
use terrane_store::fs::FsStore;
use terrane_store::gcs::{GcsJsonConfig, GcsJsonStore, StaticGcsTokenSource};
use terrane_store::s3::{S3Config, S3Store};

use super::CliError;
use crate::parser::{Failure, StoreUrl, parse_store_url};

fn non_empty_env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.trim().is_empty())
}

/// Validates that `raw_url` targets a direct object store (`file://`, `s3://`,
/// or `gs://`) rather than an HTTP(S) gateway, returning [`Failure::Refused`]
/// when a gateway URL is passed to an administrative command.
pub(super) fn ensure_direct_url(raw_url: &str, cmd_name: &str) -> Result<StoreUrl, CliError> {
    if raw_url.starts_with("http://") {
        return Err(CliError::new(
            Failure::Refused,
            format!(
                "command `{cmd_name}` requires a direct object store (file://, s3://, or gs://), not an HTTP gateway"
            ),
        ));
    }
    let parsed = parse_store_url(raw_url)
        .ok_or_else(|| CliError::new(Failure::Usage, format!("invalid store URL: {raw_url}")))?;
    if matches!(parsed, StoreUrl::Gateway(_)) {
        return Err(CliError::new(
            Failure::Refused,
            format!(
                "command `{cmd_name}` requires a direct object store (file://, s3://, or gs://), not an HTTP gateway"
            ),
        ));
    }
    Ok(parsed)
}

/// Opens a raw privileged [`ObjectStore`] directly for administrative commands
/// (`init`, `restore`, and `gc`).
pub(super) async fn open_direct_admin_store(
    raw_url: &str,
    cmd_name: &str,
) -> Result<Arc<dyn ObjectStore>, CliError> {
    match ensure_direct_url(raw_url, cmd_name)? {
        StoreUrl::File(path) => {
            let store = FsStore::open(path)
                .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?;
            Ok(Arc::new(store))
        }
        StoreUrl::S3 { bucket, prefix } => {
            let region = non_empty_env("AWS_REGION")
                .or_else(|| non_empty_env("AWS_DEFAULT_REGION"))
                .unwrap_or_else(|| "us-east-1".to_owned());
            let mut cfg = S3Config::for_s3(bucket, prefix, region);
            if let Some(ep) = non_empty_env("AWS_ENDPOINT_URL") {
                cfg.endpoint_url = Some(ep);
                cfg.force_path_style = true;
            }
            Ok(Arc::new(S3Store::from_config(cfg).await))
        }
        StoreUrl::Gs { bucket, prefix } => {
            if non_empty_env("GCS_ACCESS_KEY_ID").is_some()
                && non_empty_env("GCS_SECRET_ACCESS_KEY").is_some()
            {
                let custom_endpoint = non_empty_env("GCS_ENDPOINT_URL");
                let mut cfg = S3Config::for_gcs(bucket, prefix, custom_endpoint, None)
                    .map_err(|err| CliError::new(Failure::Usage, err.to_string()))?;
                if let Some(region) = non_empty_env("GCS_REGION") {
                    cfg.region = region;
                }
                if let Some(token) = non_empty_env("GCS_SESSION_TOKEN")
                    && let Some(creds) = cfg.credentials.as_mut()
                {
                    creds.session_token = Some(token);
                }
                return Ok(Arc::new(S3Store::from_config(cfg).await));
            }

            let mut cfg = GcsJsonConfig::new(bucket, prefix);
            if let Some(ep) = non_empty_env("GCS_ENDPOINT_URL") {
                cfg = cfg.with_endpoint(ep);
            }
            let store = if let Some(tok) = non_empty_env("GCS_OAUTH_TOKEN") {
                GcsJsonStore::new(cfg, Arc::new(StaticGcsTokenSource::new(tok)))
            } else {
                GcsJsonStore::with_default_auth(cfg)
            }
            .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?;
            Ok(Arc::new(store))
        }
        StoreUrl::Gateway(_) => Err(CliError::new(
            Failure::Refused,
            format!(
                "command `{cmd_name}` requires a direct object store (file://, s3://, or gs://), not an HTTP gateway"
            ),
        )),
    }
}
