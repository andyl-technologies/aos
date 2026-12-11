//! Portable Hub persistence and SQL backends.
//!
//! The `db` module owns migrations and capability queries; `backend` provides
//! atomic SQL operations, native SQLx drivers, and the Worker backend port.
//! Domain policies come from `aos-hub-model`; application services depend on
//! this crate, while persistence never depends on service orchestration.
//!
//! When the `database` feature is disabled (lean hybrid Cloudflare Worker
//! builds), only the pure wire-protocol and cryptographic helper modules are
//! compiled, omitting SQL migrations, query builders, and snapshot archives.

#[cfg(feature = "database")]
pub mod backend;
#[cfg(feature = "database")]
pub mod db;
#[cfg(not(feature = "database"))]
pub mod db {
    //! Minimal wire-protocol types shared with `database`-disabled hybrid
    //! Worker builds.

    use anyhow::{Context as _, Result, bail};
    use aos_hub_model::endpoint::{DeliveryHost, EndpointOrigin};
    use aos_oci_types::Sha256Digest;

    /// Current portable resumable SHA-256 state encoding.
    pub const OCI_SHA256_STATE_VERSION: u32 = 1;

    #[path = "oci_upload/sha256.rs"]
    mod sha256;

    pub use sha256::OciSha256State;

    /// Returns the canonical registry-surface key for an OCI content digest.
    #[must_use]
    pub fn oci_blob_object_key(digest: Sha256Digest) -> String {
        format!(
            "{}{}",
            aos_hub_model::keymap::OCI_BLOB_KEY_PREFIX,
            digest.encoded()
        )
    }

    /// Canonicalizes and validates a public delivery hostname.
    ///
    /// # Errors
    ///
    /// Returns an error for a port, trailing dot, IP literal, non-ASCII/IDNA
    /// input, empty label, or label outside DNS length and character
    /// constraints.
    pub fn canonical_delivery_hostname(hostname: &str) -> Result<String> {
        if hostname.contains(':') {
            bail!("delivery domain hostname must not include an explicit port");
        }
        let origin = EndpointOrigin::parse(&format!("https://{hostname}"))
            .context("normalizing delivery domain hostname")?;
        match origin.host() {
            DeliveryHost::Dns(name) => Ok(name.clone()),
            DeliveryHost::Ipv4(_) | DeliveryHost::Ipv6(_) => {
                bail!("delivery domain hostname must be DNS, not an IP literal")
            }
        }
    }
}
#[cfg(feature = "database")]
pub mod dialect;
#[cfg(feature = "database")]
pub mod value;

pub mod direct_upload;
pub mod hybrid_ingress;
pub mod hybrid_upload;
pub mod mirror_acceptance;
pub mod mirror_batch;
pub mod mirror_candidate;
pub mod mirror_guard;
pub mod mirror_inspection;
pub mod mirror_membership;
pub mod mirror_tree_inventory;
pub mod mirror_work;
pub mod oci_cleanup;
pub mod oci_projection;
pub mod oci_sdk_emulation;
#[cfg(feature = "database")]
pub mod snapshot;
pub mod storage_authority;
pub mod storage_work;
pub mod tree_projection;
