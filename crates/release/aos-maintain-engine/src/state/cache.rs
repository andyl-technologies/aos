//! Provider observation cache, source-identity pinning, and Repology rate budget.
//!
//! Persists host-wide first-observed timestamps, enforces immutability for
//! pinned upstream source identities, bounds Repology API requests to one per
//! second and 1,000 per day, and stores content-addressed provider responses.

use std::collections::BTreeMap;
use std::fs;

use anyhow::{Context as _, Result, bail};
use aos_core::Sha256Digest;
use serde::{Deserialize, Serialize};

use super::StateStore;
use super::io::{
    MAX_STATE_DOCUMENT_BYTES, atomic_write, atomic_write_bytes, cache_root, read_optional,
    secure_directory,
};

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct RepologyBudget {
    day: u64,
    requests: u64,
    last_request_unix: u64,
    retry_after_unix: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct SourceIdentityRecord {
    identity: String,
    hash: String,
}

impl StateStore {
    /// Records a provider response's identities with one atomic index update.
    pub(in crate) fn record_first_observed_batch(
        &self,
        identities: &[String],
        observed_at: u64,
    ) -> Result<BTreeMap<String, u64>> {
        for identity in identities {
            if identity.is_empty()
                || identity.len() > 4096
                || identity.bytes().any(|byte| byte.is_ascii_control())
            {
                bail!("provider first-observed identity is invalid");
            }
        }

        self.with_provider_lock(|| {
            let path = self.root.join("provider-first-observed.json");
            let mut values: BTreeMap<String, u64> =
                read_optional(&path, "provider first-observed index")?.unwrap_or_default();
            let mut observed = BTreeMap::new();
            let mut changed = false;
            for identity in identities {
                let value = match values.get(identity) {
                    Some(value) => *value,
                    None => {
                        values.insert(identity.clone(), observed_at);
                        changed = true;
                        observed_at
                    }
                };
                observed.insert(identity.clone(), value);
            }
            if changed {
                atomic_write(&self.root, "provider-first-observed.json", &values)?;
            }
            Ok(observed)
        })
    }

    /// Pins an upstream identity to its first resolved byte hash.
    ///
    /// Re-observing the same unit/component/slot/upstream identity with a
    /// different hash is a supply-chain conflict, never an ordinary update.
    pub(in crate) fn record_source_identity(&self, identity: &str, hash: &str) -> Result<()> {
        if identity.is_empty()
            || identity.len() > 4096
            || !hash.starts_with("sha256-")
            || hash.len() > 128
        {
            bail!("source identity observation is invalid");
        }
        self.with_repository_lock(|| {
            let path = self.repository.join("source-identities.json");
            let mut values: BTreeMap<String, SourceIdentityRecord> =
                read_optional(&path, "source identity index")?.unwrap_or_default();
            let key = Sha256Digest::separated("aos.maintain.source-identity/v1", identity).hex();
            match values.get(&key) {
                Some(existing) if existing.identity != identity => {
                    bail!("source identity index digest collision")
                }
                Some(existing) if existing.hash != hash => {
                    bail!("the same upstream source identity resolved to different bytes")
                }
                Some(_) => return Ok(()),
                None => {}
            }
            values.insert(
                key,
                SourceIdentityRecord {
                    identity: identity.to_string(),
                    hash: hash.to_string(),
                },
            );
            atomic_write(&self.repository, "source-identities.json", &values)
        })
    }

    /// Claims one Repology request under the host-wide spacing and daily budget.
    pub(in crate) fn claim_repology_request(&self, now_unix: u64) -> Result<()> {
        self.with_provider_lock(|| {
            let path = self.root.join("repology-budget.json");
            let mut budget: RepologyBudget =
                read_optional(&path, "Repology request budget")?.unwrap_or_default();
            let day = now_unix / 86_400;
            if budget.day != day {
                budget = RepologyBudget {
                    day,
                    ..RepologyBudget::default()
                };
            }
            if now_unix < budget.retry_after_unix {
                bail!("Repology retry deadline has not elapsed");
            }
            if budget.requests >= 1_000 {
                bail!("Repology daily request budget is exhausted");
            }
            if now_unix < budget.last_request_unix.saturating_add(1) {
                bail!("Repology one-request-per-second lease is unavailable");
            }
            budget.requests += 1;
            budget.last_request_unix = now_unix;
            atomic_write(&self.root, "repology-budget.json", &budget)
        })
    }

    /// Stores exact bounded public provider bytes by their content identity.
    pub(in crate) fn store_provider_response(&self, bytes: &[u8]) -> Result<Sha256Digest> {
        if bytes.len() as u64 > MAX_STATE_DOCUMENT_BYTES {
            bail!("provider response exceeds cache size limit");
        }
        let digest = Sha256Digest::separated("aos.maintain.provider-response/v1", bytes);
        let cache = cache_root()?.join("observations");
        secure_directory(&cache)?;
        let destination = cache.join(digest.hex());
        match destination.symlink_metadata() {
            Ok(metadata) => {
                if !metadata.is_file() || metadata.file_type().is_symlink() {
                    bail!("provider response cache entry is not a regular file");
                }
                if fs::read(&destination)? != bytes {
                    bail!("provider response cache digest collision");
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                atomic_write_bytes(&cache, &digest.hex(), bytes)?;
            }
            Err(error) => return Err(error).context("inspecting provider response cache"),
        }
        Ok(digest)
    }
}
