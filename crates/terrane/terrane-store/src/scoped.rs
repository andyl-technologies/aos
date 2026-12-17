//! Prefix-routed storage (`Terrane.Store.ScopedStore` and `Terrane.Store.Route`).
//!
//! Routes each object-store key by longest prefix match to a `(cred, bucket, mode)`
//! entry, allowing multiple prefix-scoped credentials with different [`OpenMode`]s
//! (such as bucket-wide `ReadOnly` + writer `CreateOnly` on `<domain>/wal/<writer>/`
//! or compactor `CreateSwap` on `<domain>/`) to share one or more physical buckets.

use std::collections::{BTreeMap, BTreeSet};

use async_trait::async_trait;
use bytes::Bytes;
use terrane_core::base::valid_utf8_name;
use terrane_format::keys::probe_prefix_valid as format_probe_prefix_valid;

use crate::backend::ObjectStore;
use crate::error::StoreError;
use crate::model::{
    CreateOutcome, GetResult, HeadResult, ListEntry, OpenMode, StoreOp, SwapOutcome,
};
use crate::probe::{probe_create_only_key, probe_create_swap_key, probe_key_with_payloads};

/// One prefix route mapping a key prefix to a credential handle, a physical
/// bucket identifier, and an [`OpenMode`] (`Terrane.Store.Route`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Route<C, B> {
    /// Key prefix matched by this route (`""` for bucket root, or ending with `/`).
    pub prefix: String,
    /// Credential handle used to authenticate requests matching `prefix`.
    pub cred: C,
    /// Physical bucket identifier addressed by this route.
    pub bucket: B,
    /// Access mode permitted by this credential.
    pub mode: OpenMode,
}

impl<C, B> Route<C, B> {
    /// Returns whether this route's prefix respects clean `/` directory
    /// boundaries (`Terrane.Store.Route.boundaryValid`).
    #[must_use]
    pub fn boundary_valid(&self) -> bool {
        if self.prefix.is_empty() {
            return true;
        }
        let Some(trimmed) = self.prefix.strip_suffix('/') else {
            return false;
        };
        trimmed
            .split('/')
            .all(|part| valid_utf8_name(part.as_bytes()))
    }
}

/// Returns whether a routing table is well-formed (`Terrane.Store.RoutesWellFormed`):
/// every route satisfies [`Route::boundary_valid`] and no two routes share a prefix.
#[must_use]
pub fn routes_well_formed<C, B>(routes: &[Route<C, B>]) -> bool {
    let mut seen = BTreeSet::new();
    for route in routes {
        if !route.boundary_valid() || !seen.insert(route.prefix.as_str()) {
            return false;
        }
    }
    true
}

/// Longest-prefix route match for `key` (`Terrane.Store.matchRoute`).
///
/// Ties preserve the earlier route deterministically.
#[must_use]
pub fn match_route<'a, C, B>(routes: &'a [Route<C, B>], key: &str) -> Option<&'a Route<C, B>> {
    let mut best: Option<&'a Route<C, B>> = None;
    for route in routes {
        if key.starts_with(&route.prefix) {
            best = match best {
                None => Some(route),
                Some(current) => {
                    if current.prefix.len() < route.prefix.len() {
                        Some(route)
                    } else {
                        Some(current)
                    }
                }
            };
        }
    }
    best
}

/// Returns whether `prefix` is a permitted startup probe prefix
/// (`Terrane.Store.ScopedStore.probePrefixValid`).
#[must_use]
pub fn probe_prefix_valid(prefix: &[u8]) -> bool {
    format_probe_prefix_valid(prefix)
}

/// Returns whether `hex_nonce` is exactly 32 lowercase hexadecimal ASCII bytes
/// (`Terrane.Store.ScopedStore.hexNonceValid`).
#[must_use]
pub fn hex_nonce_valid(hex_nonce: &[u8]) -> bool {
    hex_nonce.len() == 32
        && hex_nonce
            .iter()
            .all(|&b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

/// Builds a prefix-scoped startup probe key `<prefix>PROBE/<hex_nonce>`
/// (`Terrane.Store.ScopedStore.prefixProbeKey`).
#[must_use]
pub fn prefix_probe_key(prefix: &str, hex_nonce: &str) -> String {
    format!("{prefix}PROBE/{hex_nonce}")
}

/// Prefix-routed object store mapping each key by longest prefix to a route's
/// credential, physical bucket, and [`OpenMode`] (`Terrane.Store.ScopedStore`).
#[derive(Debug, Clone)]
pub struct ScopedStore<C, B, S> {
    routes: Vec<Route<C, B>>,
    backends: BTreeMap<B, S>,
}

impl<C, B, S> ScopedStore<C, B, S>
where
    B: Ord,
{
    /// Constructs a [`ScopedStore`] from a routing table and physical bucket map.
    #[must_use]
    pub const fn new(routes: Vec<Route<C, B>>, backends: BTreeMap<B, S>) -> Self {
        Self { routes, backends }
    }

    /// Returns the configured prefix routes.
    #[must_use]
    pub fn routes(&self) -> &[Route<C, B>] {
        &self.routes
    }

    /// Returns whether the configured routing table satisfies [`routes_well_formed`].
    #[must_use]
    pub fn is_well_formed(&self) -> bool {
        routes_well_formed(&self.routes)
    }

    /// Returns the physical backend registered for `bucket`, if any.
    #[must_use]
    pub fn backend(&self, bucket: &B) -> Option<&S> {
        self.backends.get(bucket)
    }

    /// Resolves `key` using longest-prefix routing ([`match_route`]).
    #[must_use]
    pub fn match_route(&self, key: &str) -> Option<&Route<C, B>> {
        match_route(&self.routes, key)
    }

    fn resolve_for(&self, key: &str, op: StoreOp) -> Result<(&Route<C, B>, &S), StoreError> {
        let route = self.match_route(key).ok_or(StoreError::ReadOnly)?;
        if !route.mode.allows(op) {
            return Err(StoreError::ReadOnly);
        }
        let backend = self
            .backends
            .get(&route.bucket)
            .ok_or(StoreError::ReadOnly)?;
        Ok((route, backend))
    }
}

impl<C, B, S> ScopedStore<C, B, S>
where
    C: PartialEq + Send + Sync,
    B: Ord + PartialEq + Send + Sync,
    S: ObjectStore,
{
    /// Runs the prefix-scoped startup capability probe on `prefix` with
    /// `hex_nonce` and payloads `(a, b)` (`Terrane.Store.ScopedStore.probePrefix`).
    ///
    /// Refuses invalid prefixes (`!probe_prefix_valid`), invalid hex nonces
    /// (`!hex_nonce_valid`), and routing tables where `<prefix>PROBE/<hex_nonce>`
    /// does not resolve to the exact same route as `prefix` itself.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on underlying backend transport or I/O failures.
    pub async fn probe_prefix(
        &self,
        prefix: &str,
        hex_nonce: &str,
        a: Bytes,
        b: Bytes,
    ) -> Result<bool, StoreError> {
        if !probe_prefix_valid(prefix.as_bytes()) || !hex_nonce_valid(hex_nonce.as_bytes()) {
            return Ok(false);
        }

        let key = prefix_probe_key(prefix, hex_nonce);
        let key_route = self.match_route(&key);
        let prefix_route = self.match_route(prefix);
        if key_route != prefix_route {
            return Ok(false);
        }

        let Some(route) = key_route else {
            return Ok(false);
        };
        let Some(backend) = self.backends.get(&route.bucket) else {
            return Ok(false);
        };

        let passed = match route.mode {
            OpenMode::ReadWrite => {
                probe_key_with_payloads(backend, &key, a, b).await? == OpenMode::ReadWrite
            }
            OpenMode::CreateSwap => {
                probe_create_swap_key(backend, &key, a, b).await? == OpenMode::CreateSwap
            }
            OpenMode::CreateOnly => {
                probe_create_only_key(backend, &key, a, b).await? == OpenMode::CreateOnly
            }
            OpenMode::ReadOnly => false,
        };
        Ok(passed)
    }
}

#[async_trait]
impl<C, B, S> ObjectStore for ScopedStore<C, B, S>
where
    C: Send + Sync,
    B: Ord + Send + Sync,
    S: ObjectStore,
{
    async fn get(&self, key: &str) -> Result<Option<GetResult>, StoreError> {
        let (_, backend) = self.resolve_for(key, StoreOp::Get)?;
        backend.get(key).await
    }

    async fn get_stream(
        &self,
        key: &str,
    ) -> Result<Option<(HeadResult, crate::backend::ByteStream)>, StoreError> {
        let (_, backend) = self.resolve_for(key, StoreOp::Get)?;
        backend.get_stream(key).await
    }

    async fn get_range(
        &self,
        key: &str,
        offset: u64,
        len: u64,
    ) -> Result<Option<Bytes>, StoreError> {
        let (_, backend) = self.resolve_for(key, StoreOp::Get)?;
        backend.get_range(key, offset, len).await
    }

    async fn get_range_stream(
        &self,
        key: &str,
        offset: u64,
        len: u64,
    ) -> Result<Option<crate::backend::ByteStream>, StoreError> {
        let (_, backend) = self.resolve_for(key, StoreOp::Get)?;
        backend.get_range_stream(key, offset, len).await
    }

    async fn head(&self, key: &str) -> Result<Option<HeadResult>, StoreError> {
        let (_, backend) = self.resolve_for(key, StoreOp::Get)?;
        backend.head(key).await
    }

    async fn create_stream(
        &self,
        key: &str,
        content_len: u64,
        body: crate::backend::ByteStream,
    ) -> Result<CreateOutcome, StoreError> {
        let (_, backend) = self.resolve_for(key, StoreOp::Create)?;
        backend.create_stream(key, content_len, body).await
    }

    async fn create(&self, key: &str, value: Bytes) -> Result<CreateOutcome, StoreError> {
        let (_, backend) = self.resolve_for(key, StoreOp::Create)?;
        backend.create(key, value).await
    }

    async fn swap(
        &self,
        key: &str,
        expected_etag: &str,
        value: Bytes,
    ) -> Result<SwapOutcome, StoreError> {
        let (_, backend) = self.resolve_for(key, StoreOp::Swap)?;
        backend.swap(key, expected_etag, value).await
    }

    async fn delete(&self, key: &str) -> Result<u64, StoreError> {
        let (_, backend) = self.resolve_for(key, StoreOp::Delete)?;
        backend.delete(key).await
    }

    async fn list_prefix(&self, prefix: &str) -> Result<Vec<ListEntry>, StoreError> {
        let mut combined = BTreeMap::new();
        for (bucket_id, backend) in &self.backends {
            let overlaps = self.routes.iter().any(|route| {
                &route.bucket == bucket_id
                    && (route.prefix.starts_with(prefix) || prefix.starts_with(&route.prefix))
            });
            if !overlaps {
                continue;
            }
            let entries = backend.list_prefix(prefix).await?;
            for entry in entries {
                if let Some(route) = self.match_route(&entry.key)
                    && &route.bucket == bucket_id
                {
                    combined.insert(entry.key.clone(), entry);
                }
            }
        }
        Ok(combined.into_values().collect())
    }
}
