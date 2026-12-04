//! Store key listing prefixes and delimiter filtering (`Terrane.Format.KeyListing`).
//!
//! Every listing prefix ends in `/` so component boundaries cannot collide
//! (for example `private/a/` never matches `private/ab/...`). Because ref
//! names may nest (such as `heads/a` and `heads/a/b`), listing a ref's log
//! entries under `<domain>/logs/<ref>/` additionally excludes keys whose
//! remainder after the prefix contains `/` (matching S3 `delimiter = "/"`).

use terrane_core::refs::RefName;

use crate::domain::Domain;
use crate::error::FormatError;

/// Named prefix for listing keys in a Terrane store (`Terrane.Format.KeyListing`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ListPrefix {
    /// Everything one domain owns: `public/` or `private/<name>/`.
    Domain(Domain),
    /// Every ref of a domain: `<domain>/refs/`.
    Refs(Domain),
    /// Every pack and index of a domain: `<domain>/packs/`.
    Packs(Domain),
    /// Every collector tombstone: `gc/trash/`.
    Trash,
    /// Log entries of one ref: `<domain>/logs/<ref>/` (filtered by delimiter `/`).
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
    /// Returns [`FormatError::InvalidKey`] if the domain is invalid.
    pub fn prefix(&self) -> Result<String, FormatError> {
        match self {
            Self::Domain(domain) => Ok(format!("{}/", domain.render()?)),
            Self::Refs(domain) => Ok(format!("{}/refs/", domain.render()?)),
            Self::Packs(domain) => Ok(format!("{}/packs/", domain.render()?)),
            Self::Trash => Ok("gc/trash/".to_owned()),
            Self::Logs { domain, name } => Ok(format!("{}/logs/{name}/", domain.render()?)),
        }
    }

    /// Returns whether listing results must exclude keys whose remainder after
    /// [`Self::prefix`] contains `/` (`true` for [`Self::Logs`], `false` otherwise).
    #[must_use]
    pub const fn requires_delimiter_filter(&self) -> bool {
        matches!(self, Self::Logs { .. })
    }

    /// Returns whether `key_text` is matched by this listing prefix (including
    /// delimiter `/` filtering for [`Self::Logs`]).
    ///
    /// # Errors
    ///
    /// Returns [`FormatError::InvalidKey`] if the prefix's domain is invalid.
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
    /// returned by a LIST with this prefix (and delimiter `/` for [`Self::Logs`]).
    ///
    /// # Errors
    ///
    /// Returns [`FormatError::InvalidKey`] if the prefix's domain is invalid.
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
    fn logs_listing_filters_nested_ref_subpaths() {
        let Ok(name) = RefName::parse("heads/a") else {
            panic!("ref name");
        };
        let list = ListPrefix::Logs {
            domain: Domain::Public,
            name,
        };
        let keys = [
            "public/logs/heads/a/00000000000000000001",
            "public/logs/heads/a/b/00000000000000000001",
            "public/logs/heads/ab/00000000000000000001",
        ];
        assert_eq!(
            list.filter(&keys),
            Ok(vec!["public/logs/heads/a/00000000000000000001"])
        );
    }
}
