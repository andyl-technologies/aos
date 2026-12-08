//! Shared HTTP and TLS client construction re-exported from [`aos_http`].
//!
//! Preserves backwards compatibility for `aos-transfer` callers while delegating
//! all TLS trust store setup and fail-closed [`reqwest::Client`] construction to
//! [`aos_http::client`].

#[cfg(feature = "tls")]
pub use aos_http::client::{default_root_cert_store, default_tls_client_config};
#[cfg(feature = "transfer")]
pub use aos_http::client::{
    DEFAULT_CONNECT_TIMEOUT, DEFAULT_READ_TIMEOUT, HttpClientConfig, RedirectPolicy, build_client,
    client_builder, default_client,
};

#[cfg(feature = "transfer")]
use crate::pool::PoolConfig;

/// Applies connection-pool sizing and connect timeout from a [`PoolConfig`] onto
/// an [`HttpClientConfig`].
#[cfg(feature = "transfer")]
#[must_use]
pub fn config_with_pool(config: HttpClientConfig, pool: &PoolConfig) -> HttpClientConfig {
    config
        .with_connect_timeout(pool.connect_timeout)
        .with_pool_max_idle_per_host(Some(pool.max_connections_per_host))
        .with_pool_idle_timeout(Some(pool.idle_timeout))
}
