//! Complete store key grammar and request key classes (`Terrane.Format.Keys`).
//!
//! # Key grammar
//!
//! ```text
//! STORE                                         the store record
//! PROBE/<nonce>                                 a per-invocation startup probe key
//! <domain>/packs/<aa>/<id>-<nonce>.pack         a pack
//! <domain>/packs/<aa>/<id>-<nonce>.idx          its index
//! <domain>/refs/<ref name>                      a ref record
//! <domain>/logs/<ref name>/<seq>                one ref log entry
//! gc/lease                                      the collector's lease
//! gc/trash/<domain>/<id>-<nonce>                a pack's tombstone
//!
//! <domain>    public | private/<name>           (<name> satisfies valid_utf8_name)
//! <id>        64 lowercase hexadecimal digits
//! <aa>        the first two of those digits
//! <nonce>     16 random bytes as 32 lowercase hexadecimal digits
//! <ref name>  heads/... | tags/... | jobs/...   (RefName)
//! <seq>       u64 rendered as exactly 20 zero-padded decimal digits
//! ```

use terrane_core::base::Digest;
use terrane_core::ident::{hex_decode, hex_encode};
use terrane_core::refs::RefName;

use crate::domain::Domain;
use crate::error::FormatError;

/// Byte length of a per-upload pack nonce or per-invocation probe nonce (16 bytes / 128 bits).
pub const NONCE_BYTES: usize = 16;

/// Fixed decimal width of a sequence number in a ref log key (`20` digits).
pub const SEQ_WIDTH: usize = 20;

/// Maximum sequence number representable in a ref log key (`u64::MAX`, matching `< 2^64`).
pub const SEQ_MAX: u64 = u64::MAX;

/// Byte length of the `<id>-<nonce>` stem (`64 + 1 + 32 = 97`).
pub const PACK_STEM_LEN: usize = 64 + 1 + 2 * NONCE_BYTES;

/// Storage request discipline assigned to every store key except `PROBE/<nonce>`
/// (`Terrane.Store.KeyClass`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KeyClass {
    /// Written once by create-if-absent; never overwritten in place.
    Immutable,
    /// Replaced only via whole-record compare-and-swap.
    Swap,
    /// Collector tombstone created once per pack and deleted only after collection or restore.
    Tombstone,
}

/// Complete set of keys that may exist in a Terrane object store (`Terrane.Format.Keys.Key`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StoreKey {
    /// `STORE`: the store identity and format record.
    Store,
    /// `PROBE/<nonce>`: per-invocation startup capability probe key.
    Probe([u8; NONCE_BYTES]),
    /// `<domain>/packs/<aa>/<id>-<nonce>.pack`: an immutable pack object.
    Pack {
        /// Owning disclosure domain.
        domain: Domain,
        /// Content-addressed pack identifier.
        id: Digest,
        /// Per-upload 128-bit random nonce.
        nonce: [u8; NONCE_BYTES],
    },
    /// `<domain>/packs/<aa>/<id>-<nonce>.idx`: sibling index of a pack object.
    Index {
        /// Owning disclosure domain.
        domain: Domain,
        /// Content-addressed pack identifier.
        id: Digest,
        /// Per-upload 128-bit random nonce shared with the pack.
        nonce: [u8; NONCE_BYTES],
    },
    /// `<domain>/refs/<ref name>`: mutable ref record.
    Ref {
        /// Owning disclosure domain.
        domain: Domain,
        /// Validated ref name (`heads/...`, `tags/...`, or `jobs/...`).
        name: RefName,
    },
    /// `<domain>/logs/<ref name>/<seq>`: immutable ref update log entry.
    Log {
        /// Owning disclosure domain.
        domain: Domain,
        /// Validated ref name.
        name: RefName,
        /// Monotonic ref sequence number (`0..=u64::MAX`).
        seq: u64,
    },
    /// `gc/lease`: the garbage collector lease record.
    Lease,
    /// `gc/trash/<domain>/<id>-<nonce>`: tombstone marking a pack for delayed deletion.
    Tombstone {
        /// Owning disclosure domain of the tombstoned pack.
        domain: Domain,
        /// Content-addressed pack identifier.
        id: Digest,
        /// Upload nonce of the tombstoned pack.
        nonce: [u8; NONCE_BYTES],
    },
}

impl StoreKey {
    /// Returns whether this key is valid and can be rendered (`Terrane.Format.Keys.Key.valid`).
    #[must_use]
    pub fn is_valid(&self) -> bool {
        match self {
            Self::Store | Self::Probe(_) | Self::Lease => true,
            Self::Pack { domain, .. }
            | Self::Index { domain, .. }
            | Self::Ref { domain, .. }
            | Self::Log { domain, .. }
            | Self::Tombstone { domain, .. } => domain.is_valid(),
        }
    }

    /// Returns the request discipline class of this key (`Terrane.Format.Keys.Key.keyClass`).
    ///
    /// Returns `None` for [`Self::Probe`] alone.
    #[must_use]
    pub const fn key_class(&self) -> Option<KeyClass> {
        match self {
            Self::Store | Self::Pack { .. } | Self::Index { .. } | Self::Log { .. } => {
                Some(KeyClass::Immutable)
            }
            Self::Ref { .. } | Self::Lease => Some(KeyClass::Swap),
            Self::Tombstone { .. } => Some(KeyClass::Tombstone),
            Self::Probe(_) => None,
        }
    }

    /// Returns the disclosure domain whose prefix this key lies under
    /// (`Terrane.Format.Keys.Key.domain?`).
    ///
    /// Returns `None` for `STORE`, `PROBE/<nonce>`, `gc/lease`, and `gc/trash/...` tombstones.
    #[must_use]
    pub const fn domain(&self) -> Option<&Domain> {
        match self {
            Self::Pack { domain, .. }
            | Self::Index { domain, .. }
            | Self::Ref { domain, .. }
            | Self::Log { domain, .. } => Some(domain),
            Self::Store | Self::Probe(_) | Self::Lease | Self::Tombstone { .. } => None,
        }
    }

    /// Renders this key to its canonical UTF-8 store key string (`Terrane.Format.Keys.render`).
    ///
    /// # Errors
    ///
    /// Returns [`FormatError::InvalidKey`] if [`Self::is_valid`] is `false`.
    pub fn render(&self) -> Result<String, FormatError> {
        match self {
            Self::Store => Ok("STORE".to_owned()),
            Self::Probe(nonce) => Ok(format!("PROBE/{}", hex_encode(nonce))),
            Self::Pack { domain, id, nonce } => {
                let dom = domain.render()?;
                let id_hex = hex_encode(id.as_bytes());
                let fan = &id_hex[..2];
                let nonce_hex = hex_encode(nonce);
                Ok(format!("{dom}/packs/{fan}/{id_hex}-{nonce_hex}.pack"))
            }
            Self::Index { domain, id, nonce } => {
                let dom = domain.render()?;
                let id_hex = hex_encode(id.as_bytes());
                let fan = &id_hex[..2];
                let nonce_hex = hex_encode(nonce);
                Ok(format!("{dom}/packs/{fan}/{id_hex}-{nonce_hex}.idx"))
            }
            Self::Ref { domain, name } => {
                let dom = domain.render()?;
                Ok(format!("{dom}/refs/{name}"))
            }
            Self::Log { domain, name, seq } => {
                let dom = domain.render()?;
                Ok(format!("{dom}/logs/{name}/{seq:020}"))
            }
            Self::Lease => Ok("gc/lease".to_owned()),
            Self::Tombstone { domain, id, nonce } => {
                let dom = domain.render()?;
                let id_hex = hex_encode(id.as_bytes());
                let nonce_hex = hex_encode(nonce);
                Ok(format!("gc/trash/{dom}/{id_hex}-{nonce_hex}"))
            }
        }
    }

    /// Parses a store key from canonical UTF-8 text (`Terrane.Format.Keys.parse`).
    ///
    /// Accepts exclusively texts that [`Self::render`] produces for a valid key,
    /// enforcing exact byte-for-byte round-trip equality.
    ///
    /// # Errors
    ///
    /// Returns [`FormatError::InvalidKey`] if `text` does not match any valid key.
    pub fn parse(text: &str) -> Result<Self, FormatError> {
        Self::parse_bytes(text.as_bytes())
    }

    /// Parses a store key from raw bytes (`Terrane.Format.Keys.parse`).
    ///
    /// # Errors
    ///
    /// Returns [`FormatError::InvalidKey`] if `bytes` are not valid UTF-8 or do
    /// not match any valid canonical key.
    pub fn parse_bytes(bytes: &[u8]) -> Result<Self, FormatError> {
        let text = std::str::from_utf8(bytes).map_err(|_| FormatError::InvalidKey {
            reason: "store key must be valid UTF-8",
        })?;
        let parts: Vec<&str> = text.split('/').collect();
        let key = parse_candidate(&parts).ok_or(FormatError::InvalidKey {
            reason: "unrecognized or malformed store key",
        })?;

        if !key.is_valid() {
            return Err(FormatError::InvalidKey {
                reason: "store key failed validation",
            });
        }
        let canonical = key.render()?;
        if canonical.as_bytes() != bytes {
            return Err(FormatError::InvalidKey {
                reason: "store key is not in canonical form",
            });
        }

        Ok(key)
    }
}

fn parse_nonce(hex_text: &str) -> Option<[u8; NONCE_BYTES]> {
    if hex_text.len() != 2 * NONCE_BYTES {
        return None;
    }
    let raw = hex_decode(hex_text).ok()?;
    raw.try_into().ok()
}

fn parse_pack_stem(stem: &str) -> Option<(Digest, [u8; NONCE_BYTES])> {
    if stem.len() != PACK_STEM_LEN || stem.as_bytes().get(64) != Some(&b'-') {
        return None;
    }
    let id_hex = stem.get(..64)?;
    let nonce_hex = stem.get(65..)?;
    let id_bytes = hex_decode(id_hex).ok()?;
    let id = Digest::try_from(id_bytes.as_slice()).ok()?;
    let nonce = parse_nonce(nonce_hex)?;
    Some((id, nonce))
}

fn parse_domain<'a>(parts: &'a [&'a str]) -> Option<(Domain, &'a [&'a str])> {
    let (&first, rest) = parts.split_first()?;
    if first == "public" {
        Some((Domain::Public, rest))
    } else if first == "private" {
        let (&name, tail) = rest.split_first()?;
        Some((Domain::Private(name.as_bytes().to_vec()), tail))
    } else {
        None
    }
}

fn parse_seq(text: &str) -> Option<u64> {
    if text.len() != SEQ_WIDTH {
        return None;
    }
    let mut acc = 0u64;
    for &byte in text.as_bytes() {
        if !byte.is_ascii_digit() {
            return None;
        }
        let digit = u64::from(byte - b'0');
        acc = acc.checked_mul(10)?.checked_add(digit)?;
    }
    Some(acc)
}

fn parse_within(domain: Domain, rest: &[&str]) -> Option<StoreKey> {
    let (&area, tail) = rest.split_first()?;
    match area {
        "packs" => {
            if tail.len() != 2 {
                return None;
            }
            let file = tail[1];
            if let Some(stem) = file.strip_suffix(".pack") {
                let (id, nonce) = parse_pack_stem(stem)?;
                Some(StoreKey::Pack { domain, id, nonce })
            } else if let Some(stem) = file.strip_suffix(".idx") {
                let (id, nonce) = parse_pack_stem(stem)?;
                Some(StoreKey::Index { domain, id, nonce })
            } else {
                None
            }
        }
        "refs" => {
            let joined = tail.join("/");
            let name = RefName::parse(&joined).ok()?;
            Some(StoreKey::Ref { domain, name })
        }
        "logs" => {
            let (&seq_str, name_parts) = tail.split_last()?;
            let joined = name_parts.join("/");
            let name = RefName::parse(&joined).ok()?;
            let seq = parse_seq(seq_str)?;
            Some(StoreKey::Log { domain, name, seq })
        }
        _ => None,
    }
}

fn parse_candidate(parts: &[&str]) -> Option<StoreKey> {
    let (&first, rest) = parts.split_first()?;
    match first {
        "STORE" if rest.is_empty() => Some(StoreKey::Store),
        "PROBE" => {
            if rest.len() != 1 {
                return None;
            }
            Some(StoreKey::Probe(parse_nonce(rest[0])?))
        }
        "gc" => {
            let (&second, tail) = rest.split_first()?;
            if second == "lease" && tail.is_empty() {
                Some(StoreKey::Lease)
            } else if second == "trash" {
                let (domain, after_dom) = parse_domain(tail)?;
                if after_dom.len() != 1 {
                    return None;
                }
                let (id, nonce) = parse_pack_stem(after_dom[0])?;
                Some(StoreKey::Tombstone { domain, id, nonce })
            } else {
                None
            }
        }
        _ => {
            let (domain, tail) = parse_domain(parts)?;
            parse_within(domain, tail)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_render_parse_round_trip_and_strict_rejections() {
        let id = Digest::new([0xAB; 32]);
        let nonce = [
            0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0, 1, 2, 3, 4, 5, 6, 7,
        ];
        let Ok(ref_name) = RefName::parse("heads/pr/42") else {
            panic!("ref name");
        };

        let keys = vec![
            StoreKey::Store,
            StoreKey::Probe(nonce),
            StoreKey::Lease,
            StoreKey::Pack {
                domain: Domain::Public,
                id,
                nonce,
            },
            StoreKey::Index {
                domain: Domain::Private(b"team-a".to_vec()),
                id,
                nonce,
            },
            StoreKey::Ref {
                domain: Domain::Public,
                name: ref_name.clone(),
            },
            StoreKey::Log {
                domain: Domain::Private(b"team-a".to_vec()),
                name: ref_name,
                seq: u64::MAX,
            },
            StoreKey::Tombstone {
                domain: Domain::Public,
                id,
                nonce,
            },
        ];

        for key in keys {
            let Ok(rendered) = key.render() else {
                panic!("render valid key");
            };
            assert_eq!(StoreKey::parse(&rendered), Ok(key));
        }

        // Probe has no key class; all others do.
        assert_eq!(StoreKey::Probe(nonce).key_class(), None);
        assert_eq!(StoreKey::Store.key_class(), Some(KeyClass::Immutable));
        assert_eq!(StoreKey::Lease.key_class(), Some(KeyClass::Swap));

        // Reject seq >= 2^64 (18446744073709551616).
        assert!(StoreKey::parse("public/logs/heads/main/18446744073709551616").is_err());
        // Reject short seq, uppercase hex, bad fan-out, trailing slash.
        assert!(StoreKey::parse("public/logs/heads/main/1").is_err());
        assert!(StoreKey::parse("STORE/").is_err());
        assert!(StoreKey::parse("PROBE/00112233445566778899AABBCCDDEEFF").is_err());
    }
}
