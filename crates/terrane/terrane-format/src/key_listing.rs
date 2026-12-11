//! Store key listing prefixes and delimiter filtering (`Terrane.Format.KeyListing`).
//!
//! Every listing prefix ends in `/` so component boundaries cannot collide
//! (for example `private/a/` never matches `private/ab/...`).

use terrane_core::base::Digest;
use terrane_core::ident::hex_encode;
use terrane_core::refs::RefName;

use crate::domain::Domain;
use crate::error::FormatError;
use crate::keys::render_writer_name;

/// Named prefix for listing keys in a Terrane store (`Terrane.Format.KeyListing`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ListPrefix {
    /// Everything one domain owns: `public/` or `private/<name>/`.
    Domain(Domain),
    /// Legacy ref prefix: `<domain>/refs/` (retired).
    #[deprecated(note = "legacy ref/log path; deleted during WAL/catalog stack migration")]
    Refs(Domain),
    /// Every pack and index of a domain: `<domain>/packs/`.
    Packs(Domain),
    /// Every main-store collector tombstone: `gc/trash/`.
    Trash,
    /// Every crashed-writer WAL delta-pack tombstone: `gc/trash-wal/`.
    WalTrash,
    /// Every catalog metadata tombstone: `gc/trash-meta/`.
    MetaTrash,
    /// Every WAL quarantine marker: `gc/quarantine-wal/`.
    WalQuarantine,
    /// One writer's WAL inbox: `<domain>/wal/<writer>/`.
    Wal {
        /// Owning disclosure domain.
        domain: Domain,
        /// Validated non-wildcard writer identifier.
        writer: Vec<u8>,
    },
    /// Every numbered L1 manifest and `_latest` hint of a domain: `<domain>/manifests/`.
    Manifests(Domain),
    /// Every bundled Hotcache of a domain: `<domain>/catalog/hotcache/`.
    Hotcache(Domain),
    /// Every external multimap shard of a domain: `<domain>/catalog/shards/`.
    Shards(Domain),
    /// Every consolidated pack-directory node of a domain: `<domain>/catalog/pack-dir/`.
    PackDir(Domain),
    /// Every signed Snapshot of a domain: `<domain>/provenance/snapshots/`.
    Snapshots(Domain),
    /// Every signed Endorsement targeting `target` in `domain`:
    /// `<domain>/provenance/endorsements/<target64>/`.
    Endorsements {
        /// Owning disclosure domain.
        domain: Domain,
        /// Endorsed target digest.
        target: Digest,
    },
    /// Every domain-scoped Recall of a domain: `<domain>/provenance/recalls/`.
    Recalls(Domain),
    /// Every store-wide GlobalRecall: `provenance/recalls/`.
    GlobalRecalls,
    /// Every per-domain maintenance lease of a domain: `<domain>/leases/`.
    Leases(Domain),
    /// Legacy ref log prefix: `<domain>/logs/<ref>/` (retired).
    #[deprecated(note = "legacy ref/log path; deleted during WAL/catalog stack migration")]
    Logs {
        /// Owning disclosure domain.
        domain: Domain,
        /// Validated ref name whose log entries are requested.
        name: RefName,
    },
}

impl ListPrefix {
    /// Renders the canonical trailing-slash prefix string.
    ///
    /// # Errors
    ///
    /// Returns [`FormatError::InvalidKey`] if the domain or writer name is invalid.
    #[allow(deprecated)]
    pub fn prefix(&self) -> Result<String, FormatError> {
        match self {
            Self::Domain(domain) => Ok(format!("{}/", domain.render()?)),
            Self::Refs(domain) => Ok(format!("{}/refs/", domain.render()?)),
            Self::Packs(domain) => Ok(format!("{}/packs/", domain.render()?)),
            Self::Trash => Ok("gc/trash/".to_owned()),
            Self::WalTrash => Ok("gc/trash-wal/".to_owned()),
            Self::MetaTrash => Ok("gc/trash-meta/".to_owned()),
            Self::WalQuarantine => Ok("gc/quarantine-wal/".to_owned()),
            Self::Wal { domain, writer } => {
                let dom = domain.render()?;
                let writer_str = render_writer_name(writer)?;
                Ok(format!("{dom}/wal/{writer_str}/"))
            }
            Self::Manifests(domain) => Ok(format!("{}/manifests/", domain.render()?)),
            Self::Hotcache(domain) => Ok(format!("{}/catalog/hotcache/", domain.render()?)),
            Self::Shards(domain) => Ok(format!("{}/catalog/shards/", domain.render()?)),
            Self::PackDir(domain) => Ok(format!("{}/catalog/pack-dir/", domain.render()?)),
            Self::Snapshots(domain) => Ok(format!("{}/provenance/snapshots/", domain.render()?)),
            Self::Endorsements { domain, target } => Ok(format!(
                "{}/provenance/endorsements/{}/",
                domain.render()?,
                hex_encode(target.as_bytes())
            )),
            Self::Recalls(domain) => Ok(format!("{}/provenance/recalls/", domain.render()?)),
            Self::GlobalRecalls => Ok("provenance/recalls/".to_owned()),
            Self::Leases(domain) => Ok(format!("{}/leases/", domain.render()?)),
            Self::Logs { domain, name } => Ok(format!("{}/logs/{name}/", domain.render()?)),
        }
    }

    /// Returns whether listing results must exclude keys whose remainder after
    /// [`Self::prefix`] contains `/` (`true` for legacy `Logs`, `false` otherwise).
    #[must_use]
    #[allow(deprecated)]
    pub const fn requires_delimiter_filter(&self) -> bool {
        matches!(self, Self::Logs { .. })
    }

    /// Returns whether `key_text` is matched by this listing prefix.
    ///
    /// # Errors
    ///
    /// Returns [`FormatError::InvalidKey`] if the prefix's domain or writer is invalid.
    pub fn matches(&self, key_text: &str) -> Result<bool, FormatError> {
        let prefix = self.prefix()?;
        let Some(tail) = key_text.strip_prefix(&prefix) else {
            return Ok(false);
        };
        if self.requires_delimiter_filter() && tail.contains('/') {
            return Ok(false);
        }
        Ok(true)
    }

    /// Filters a slice of key strings, preserving input order, returning those
    /// returned by a LIST with this prefix.
    ///
    /// # Errors
    ///
    /// Returns [`FormatError::InvalidKey`] if the prefix's domain or writer is invalid.
    pub fn filter<'a, S: AsRef<str>>(&self, keys: &'a [S]) -> Result<Vec<&'a str>, FormatError> {
        let prefix = self.prefix()?;
        let no_slash_tail = self.requires_delimiter_filter();
        let mut out = Vec::new();
        for key in keys {
            let text = key.as_ref();
            if let Some(tail) = text.strip_prefix(&prefix)
                && (!no_slash_tail || !tail.contains('/'))
            {
                out.push(text);
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefixes_render_with_trailing_slash_and_partition_domains() {
        assert_eq!(
            ListPrefix::WalTrash.prefix(),
            Ok("gc/trash-wal/".to_owned())
        );
        assert_eq!(
            ListPrefix::MetaTrash.prefix(),
            Ok("gc/trash-meta/".to_owned())
        );
        assert_eq!(
            ListPrefix::WalQuarantine.prefix(),
            Ok("gc/quarantine-wal/".to_owned())
        );
        assert_eq!(
            ListPrefix::GlobalRecalls.prefix(),
            Ok("provenance/recalls/".to_owned())
        );
        assert_eq!(
            ListPrefix::Manifests(Domain::Public).prefix(),
            Ok("public/manifests/".to_owned())
        );
        assert_eq!(
            ListPrefix::Leases(Domain::Private(b"a".to_vec())).prefix(),
            Ok("private/a/leases/".to_owned())
        );

        let domain_a = ListPrefix::Domain(Domain::Private(b"a".to_vec()));
        assert_eq!(domain_a.matches("private/a/manifests/_latest"), Ok(true));
        assert_eq!(domain_a.matches("private/ab/manifests/_latest"), Ok(false));
    }
}
