//! S3 client construction, credential caching, and URL parsing.
//!
//! Resolves AWS SDK configuration for default or explicit [`Credential::AwsSigV4`]
//! credentials, caches clients keyed by `(region, profile, endpoint)`, and parses
//! `s3://bucket/key` URLs.

use anyhow::{Context, Result};

use super::S3Protocol;
use super::multipart::{configured_s3_endpoint, native_aws_configuration};
use crate::auth::Credential;

/// Resolved [`Credential::AwsSigV4`] configuration that distinguishes one
/// cached S3 client from another.
///
/// Used as `Option<S3ClientConfig>`: `None` is the SDK default credential
/// chain, `Some(_)` an explicit SigV4 configuration. Two requests with an
/// equal key share one [`aws_sdk_s3::Client`].
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct S3ClientConfig {
    /// AWS region used for signing.
    region: String,
    /// Optional named AWS profile to load credentials from.
    profile: Option<String>,
    /// Optional custom endpoint URL for S3-compatible services.
    endpoint: Option<String>,
}

/// Cached SDK client paired with whether it targets native AWS and its resolved endpoint.
pub(super) type CachedS3Client = (aws_sdk_s3::Client, bool, Option<String>);

impl S3Protocol {
    /// Returns an S3 client for the given credentials, building and
    /// caching one on first use for each distinct configuration.
    ///
    /// With a [`Credential::AwsSigV4`], the region (and optionally a
    /// named profile) configure the SDK loader, and a custom endpoint
    /// switches the client to path-style addressing for S3-compatible
    /// services. Without credentials, the SDK default chain is used.
    /// Subsequent calls with the same `(region, profile, endpoint)`
    /// reuse the cached client (a cheap `Arc` clone) instead of
    /// re-running the credential chain.
    pub(super) async fn build_client(
        &self,
        auth: Option<&Credential>,
    ) -> Result<(aws_sdk_s3::Client, bool, Option<String>)> {
        let key = match auth {
            Some(Credential::AwsSigV4 {
                region,
                profile,
                endpoint,
            }) => Some(S3ClientConfig {
                region: region.clone(),
                profile: profile.clone(),
                endpoint: endpoint.clone(),
            }),
            _ => None,
        };

        // A poisoned cache lock is harmless here (the map holds only
        // clonable clients), so recover the guard rather than panicking.
        if let Some(client) = self
            .clients
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(&key)
            .cloned()
        {
            return Ok(client);
        }

        // Build outside the lock: the credential chain resolution is
        // async and must not be held across the std Mutex. A benign
        // race may build the same client twice; the last insert wins.
        let client = self.build_client_uncached(auth).await?;
        self.clients
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(key, client.clone());
        Ok(client)
    }

    /// Builds a fresh S3 client, resolving the credential chain. Callers
    /// should prefer [`build_client`](Self::build_client), which caches.
    async fn build_client_uncached(
        &self,
        auth: Option<&Credential>,
    ) -> Result<(aws_sdk_s3::Client, bool, Option<String>)> {
        let mut config_loader = aws_config::defaults(aws_config::BehaviorVersion::latest());

        if let Some(Credential::AwsSigV4 {
            region,
            profile,
            endpoint,
        }) = auth
        {
            config_loader = config_loader.region(aws_config::Region::new(region.clone()));
            if let Some(p) = profile {
                config_loader = config_loader.profile_name(p);
            }
            let config = config_loader.load().await;
            let native_aws = endpoint.is_none() && native_aws_configuration(&config)?;
            let mut s3_config = aws_sdk_s3::config::Builder::from(&config);
            if let Some(ep) = endpoint {
                s3_config = s3_config.endpoint_url(ep).force_path_style(true);
            }
            Ok((
                aws_sdk_s3::Client::from_conf(s3_config.build()),
                native_aws,
                endpoint.clone().or(configured_s3_endpoint(&config)?),
            ))
        } else {
            let config = config_loader.load().await;
            let native_aws = native_aws_configuration(&config)?;
            Ok((
                aws_sdk_s3::Client::new(&config),
                native_aws,
                configured_s3_endpoint(&config)?,
            ))
        }
    }

    /// Parse an S3 URL into (bucket, key).
    ///
    /// Format: `s3://bucket/key/path`. Fails if the URL is malformed,
    /// has no bucket, or has an empty key.
    pub(super) fn parse_url(url: &str) -> Result<(String, String)> {
        let parsed = url::Url::parse(url).with_context(|| format!("invalid S3 URL: {url}"))?;

        let bucket = parsed
            .host_str()
            .ok_or_else(|| anyhow::anyhow!("S3 URL must have bucket as host: {url}"))?
            .to_string();

        let key = parsed.path().trim_start_matches('/').to_string();
        if key.is_empty() {
            anyhow::bail!("S3 URL must have a key path: {url}");
        }

        Ok((bucket, key))
    }
}
