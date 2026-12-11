//! Disclosure domains (`Terrane.Domains.Domain` and `Terrane.Format.Keys`).
//!
//! A store is partitioned into the shared `public` domain and any number of
//! isolated `private/<name>` domains. A private domain name must satisfy
//! `Terrane.Domains.Domain.valid`: `1..=63` bytes of `[a-z0-9.-]`, distinct
//! from `"public"`, and passing [`terrane_core::base::valid_utf8_name`].

use terrane_core::base::valid_utf8_name;

use crate::error::FormatError;

/// Maximum byte length of a private disclosure domain name (`63`).
pub const MAX_PRIVATE_DOMAIN_LEN: usize = 63;

/// Returns whether `b` is permitted inside a private disclosure domain name
/// (`Terrane.Domains.domainByteOk`: `[a-z0-9.-]`).
#[must_use]
pub const fn domain_byte_ok(b: u8) -> bool {
    b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-'
}

/// A disclosure domain in a Terrane store (`Terrane.Domains.Domain`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Domain {
    /// The public domain visible to every caller permitted to read `public`.
    Public,
    /// A private domain identified by its raw name bytes.
    ///
    /// Storing raw bytes allows callers and conformance tests to represent
    /// invalid names and validate them explicitly via [`Self::is_valid`].
    Private(Vec<u8>),
}

impl Domain {
    /// Constructs a validated private domain from a UTF-8 string.
    ///
    /// # Errors
    ///
    /// Returns [`FormatError::InvalidKey`] if `name` fails [`Self::is_valid`].
    pub fn private_from_str(name: &str) -> Result<Self, FormatError> {
        let domain = Self::Private(name.as_bytes().to_vec());
        if domain.is_valid() {
            Ok(domain)
        } else {
            Err(FormatError::InvalidKey {
                reason: "private domain name must be 1..=63 bytes of [a-z0-9.-], != \"public\", and valid_utf8_name",
            })
        }
    }

    /// Returns whether this domain may appear in a store key (`Terrane.Domains.Domain.valid`).
    #[must_use]
    pub fn is_valid(&self) -> bool {
        match self {
            Self::Public => true,
            Self::Private(name) => {
                (1..=MAX_PRIVATE_DOMAIN_LEN).contains(&name.len())
                    && name != b"public"
                    && name.iter().all(|&b| domain_byte_ok(b))
                    && valid_utf8_name(name)
            }
        }
    }

    /// Returns the slash-free key path components for this domain
    /// (`Terrane.Format.Keys.domainParts`).
    ///
    /// Returns `["public"]` for [`Self::Public`] and `["private", name]` for
    /// [`Self::Private`].
    #[must_use]
    pub fn parts(&self) -> Vec<Vec<u8>> {
        match self {
            Self::Public => vec![b"public".to_vec()],
            Self::Private(name) => vec![b"private".to_vec(), name.clone()],
        }
    }

    /// Returns the canonical UTF-8 path prefix without a trailing slash
    /// (`"public"` or `"private/<name>"`).
    ///
    /// # Errors
    ///
    /// Returns [`FormatError::InvalidKey`] if [`Self::is_valid`] is `false`.
    pub fn render(&self) -> Result<String, FormatError> {
        match self {
            Self::Public => Ok("public".to_owned()),
            Self::Private(name) => {
                if !self.is_valid() {
                    return Err(FormatError::InvalidKey {
                        reason: "private domain name is invalid",
                    });
                }
                let text = std::str::from_utf8(name).map_err(|_| FormatError::InvalidUtf8 {
                    field: "domain.private",
                })?;
                Ok(format!("private/{text}"))
            }
        }
    }

    /// Returns whether a tree in `self` may reference an object held by `target`
    /// (`Terrane.Domains.mayReference`).
    ///
    /// A domain may reference only itself and [`Self::Public`].
    #[must_use]
    pub fn may_reference(&self, target: &Self) -> bool {
        matches!(target, Self::Public) || target == self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domain_validation_and_reference_rules() {
        assert!(Domain::Public.is_valid());
        assert_eq!(Domain::Public.parts(), vec![b"public".to_vec()]);

        let team = Domain::Private(b"team-a.1".to_vec());
        assert!(team.is_valid());
        assert_eq!(
            team.parts(),
            vec![b"private".to_vec(), b"team-a.1".to_vec()]
        );
        assert_eq!(team.render(), Ok("private/team-a.1".to_owned()));

        assert!(Domain::Private(vec![b'a'; 63]).is_valid());
        assert!(!Domain::Private(vec![b'a'; 64]).is_valid());
        assert!(!Domain::Private(b"public".to_vec()).is_valid());
        assert!(!Domain::Private(b"TeamA".to_vec()).is_valid());
        assert!(!Domain::Private(b"team_a".to_vec()).is_valid());
        assert!(!Domain::Private(b".".to_vec()).is_valid());
        assert!(!Domain::Private(b"..".to_vec()).is_valid());
        assert!(!Domain::Private(b"a/b".to_vec()).is_valid());
        assert!(!Domain::Private(b"".to_vec()).is_valid());
        assert!(!Domain::Private(vec![0xFF]).is_valid());

        let other = Domain::Private(b"team-b".to_vec());
        assert!(Domain::Public.may_reference(&Domain::Public));
        assert!(!Domain::Public.may_reference(&team));
        assert!(team.may_reference(&Domain::Public));
        assert!(team.may_reference(&team));
        assert!(!team.may_reference(&other));
    }
}
