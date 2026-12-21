//! Storage origins a browser contacts while it uploads.
//!
//! A page may send file data only to origins named in its content security
//! policy. These helpers name exactly the origins that the upload routes of
//! one surface can hand out, so every other connection stays blocked.

use super::*;

use aos_hub_db::hybrid_upload::HybridUploadMode;

impl RpcService {
    /// Names the managed object store that direct uploads are sent to.
    ///
    /// Only a runtime that grants direct uploads to managed storage sets it.
    #[must_use]
    pub fn with_managed_upload_origin(mut self, origin: Option<String>) -> Self {
        self.managed_upload_origin = origin;
        self
    }

    /// Returns the storage origins that uploads to a cache may use.
    ///
    /// The list is empty when every byte passes through the Hub, which is the
    /// usual case. The caller must already have authorized the cache.
    ///
    /// # Errors
    ///
    /// Returns not-found for an unknown cache, and an internal error when its
    /// storage cannot be read.
    pub(crate) async fn cache_upload_origins(
        &self,
        stable_id: &str,
    ) -> Result<Vec<String>, RpcError> {
        let cache = self.cache_by_stable_id(stable_id).await?;
        self.browser_upload_origins(SurfaceTarget::BinaryCache(cache.id))
            .await
    }

    /// Returns the storage origins that publications of a registry may use.
    ///
    /// The caller must already have authorized the registry.
    ///
    /// # Errors
    ///
    /// Returns not-found for an unknown registry, and an internal error when
    /// its storage cannot be read.
    pub(crate) async fn registry_upload_origins(
        &self,
        slug: &str,
    ) -> Result<Vec<String>, RpcError> {
        let registry = self.registry_or_not_found(slug).await?;
        self.browser_upload_origins(SurfaceTarget::Registry(registry.id))
            .await
    }

    /// Returns the address clients use for a cache, once it has one.
    ///
    /// The caller must already have authorized the cache.
    ///
    /// # Errors
    ///
    /// Returns not-found for an unknown cache, or an internal error.
    pub(crate) async fn cache_public_address(
        &self,
        stable_id: &str,
    ) -> Result<Option<String>, RpcError> {
        let cache = self.cache_by_stable_id(stable_id).await?;
        self.db
            .ready_cache_canonical_url(cache.id)
            .await
            .map_err(RpcError::internal)
    }

    async fn cache_by_stable_id(
        &self,
        stable_id: &str,
    ) -> Result<aos_hub_db::db::BinaryCache, RpcError> {
        self.db
            .binary_cache_by_stable_id(stable_id)
            .await
            .map_err(RpcError::internal)?
            .ok_or_else(|| RpcError::not_found("binary cache"))
    }

    async fn browser_upload_origins(
        &self,
        surface: SurfaceTarget,
    ) -> Result<Vec<String>, RpcError> {
        let direct = self.hybrid_delivery && self.hybrid_upload_mode == HybridUploadMode::Direct;
        let placements = match surface {
            SurfaceTarget::Registry(registry) if direct => self
                .db
                .registry_publication_write_placements(registry)
                .await
                .map_err(RpcError::internal)?,
            // Without direct uploads, publications always pass through the Hub.
            SurfaceTarget::Registry(_) => Vec::new(),
            SurfaceTarget::BinaryCache(_) => self
                .db
                .list_surface_placements(surface)
                .await
                .map_err(RpcError::internal)?
                .into_iter()
                .filter(|placement| placement.effective_write_enabled)
                .collect(),
        };

        let mut origins = Vec::new();
        for placement in placements {
            let Some(binding) = self
                .db
                .binding(placement.binding_id)
                .await
                .map_err(RpcError::internal)?
            else {
                continue;
            };
            let origin = if direct && binding.kind == "deployment_r2" {
                self.managed_upload_origin.clone()
            } else if direct || self.presigns_uploads(&binding).await {
                binding_origin(&binding)
            } else {
                None
            };
            origins.extend(origin);
        }
        origins.sort();
        origins.dedup();
        Ok(origins)
    }

    /// Returns whether uploads to `binding` receive a presigned storage URL.
    ///
    /// Mirrors the conditions under which placement presigning falls back to
    /// sending the bytes through the Hub.
    async fn presigns_uploads(&self, binding: &aos_hub_db::db::BindingRecord) -> bool {
        let Some(secret_versions) = self.secret_versions.as_ref() else {
            return false;
        };
        if binding.access_mode.as_deref() != Some("private") {
            return false;
        }
        DatabaseStorageCredentialResolver::new(Arc::clone(&self.db), Arc::clone(secret_versions))
            .resolve_current(binding.id, "presign")
            .await
            .is_ok()
    }
}

/// Returns the web origin of a binding's typed storage endpoint.
///
/// The parsed URL's own serialization is used, so nothing but a scheme, host,
/// and port can reach a policy header.
fn binding_origin(binding: &aos_hub_db::db::BindingRecord) -> Option<String> {
    let scheme = binding.endpoint_scheme.as_deref()?;
    let bytes = binding.endpoint_host_bytes.as_deref()?;
    let host = match binding.endpoint_host_kind.as_deref()? {
        "dns" => std::str::from_utf8(bytes).ok()?.to_string(),
        "ipv4" => std::net::Ipv4Addr::from(<[u8; 4]>::try_from(bytes).ok()?).to_string(),
        "ipv6" => format!(
            "[{}]",
            std::net::Ipv6Addr::from(<[u8; 16]>::try_from(bytes).ok()?)
        ),
        _ => return None,
    };
    let endpoint = match binding.endpoint_port {
        Some(port) => format!("{scheme}://{host}:{port}"),
        None => format!("{scheme}://{host}"),
    };

    let origin = url::Url::parse(&endpoint).ok()?.origin();
    origin
        .is_tuple()
        .then(|| origin.ascii_serialization())
        .filter(|origin| !origin.contains([' ', ';', ',', '*']))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn binding(host: &str, port: Option<i64>) -> aos_hub_db::db::BindingRecord {
        aos_hub_db::db::BindingRecord {
            endpoint_scheme: Some("https".into()),
            endpoint_host_kind: Some("dns".into()),
            endpoint_host_bytes: Some(host.as_bytes().to_vec()),
            endpoint_port: port,
            ..Default::default()
        }
    }

    #[test]
    fn origins_carry_only_scheme_host_and_unusual_ports() {
        let origin = |host, port| binding_origin(&binding(host, port));

        assert_eq!(
            origin("s3.example.test", None).as_deref(),
            Some("https://s3.example.test")
        );
        assert_eq!(
            origin("s3.example.test", Some(443)).as_deref(),
            Some("https://s3.example.test")
        );
        assert_eq!(
            origin("s3.example.test", Some(9000)).as_deref(),
            Some("https://s3.example.test:9000")
        );
    }

    #[test]
    fn a_host_can_never_widen_the_policy() {
        for host in ["*", "a.test; script-src *", "a.test b.test", ""] {
            assert_eq!(binding_origin(&binding(host, None)), None, "{host}");
        }
    }
}
