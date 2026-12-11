//! Writer-scoped WAL inbox key grammar (`Terrane.Wal.Keys`).
//!
//! # Key grammar
//!
//! ```text
//! <domain>/wal/<writer>/<seq20>.wal                       immutable WAL segment (seq >= 1)
//! <domain>/wal/<writer>/packs/<aa>/<id64>-<nonce32>.pack  writer-scoped delta pack
//! <domain>/wal/<writer>/packs/<aa>/<id64>-<nonce32>.idx   writer-scoped delta pack index
//! <domain>/wal/<writer>/PROBE/<nonce32>                   prefix-scoped startup probe
//! ```

use terrane_core::base::Digest;
use terrane_core::ident::hex_encode;

use crate::domain::Domain;
use crate::error::FormatError;
use crate::keys::{
    KeyClass, NONCE_BYTES, parse_domain, parse_nonce, parse_pack_stem, parse_seq,
    render_writer_name,
};

pub use crate::keys::{valid_catalog_namespace, valid_writer_name};

/// A key inside a writer's WAL inbox `<domain>/wal/<writer>/` (`Terrane.Wal.WalKey`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WalKey {
    /// `<domain>/wal/<writer>/<seq20>.wal` (anti-forking: at most one segment per `(writer, seq)`).
    Segment {
        /// Owning disclosure domain.
        domain: Domain,
        /// Validated non-wildcard writer identifier.
        writer: Vec<u8>,
        /// 1-indexed monotonic segment sequence number (`1..=u64::MAX`).
        seq: u64,
    },
    /// `<domain>/wal/<writer>/packs/<aa>/<id64>-<nonce32>.pack`.
    DeltaPack {
        /// Owning disclosure domain.
        domain: Domain,
        /// Validated non-wildcard writer identifier.
        writer: Vec<u8>,
        /// Content-addressed delta pack identifier.
        id: Digest,
        /// Per-upload 128-bit random nonce.
        nonce: [u8; NONCE_BYTES],
    },
    /// `<domain>/wal/<writer>/packs/<aa>/<id64>-<nonce32>.idx`.
    DeltaIndex {
        /// Owning disclosure domain.
        domain: Domain,
        /// Validated non-wildcard writer identifier.
        writer: Vec<u8>,
        /// Content-addressed delta pack identifier.
        id: Digest,
        /// Per-upload 128-bit random nonce shared with the delta pack.
        nonce: [u8; NONCE_BYTES],
    },
    /// `<domain>/wal/<writer>/PROBE/<nonce32>`.
    Probe {
        /// Owning disclosure domain.
        domain: Domain,
        /// Validated non-wildcard writer identifier.
        writer: Vec<u8>,
        /// Per-invocation 128-bit random probe nonce.
        nonce: [u8; NONCE_BYTES],
    },
}

impl WalKey {
    /// Returns the disclosure domain owning this WAL key (`Terrane.Wal.WalKey.domain`).
    #[must_use]
    pub const fn domain(&self) -> &Domain {
        match self {
            Self::Segment { domain, .. }
            | Self::DeltaPack { domain, .. }
            | Self::DeltaIndex { domain, .. }
            | Self::Probe { domain, .. } => domain,
        }
    }

    /// Returns the writer identifier owning this WAL key (`Terrane.Wal.WalKey.writer`).
    #[must_use]
    pub fn writer(&self) -> &[u8] {
        match self {
            Self::Segment { writer, .. }
            | Self::DeltaPack { writer, .. }
            | Self::DeltaIndex { writer, .. }
            | Self::Probe { writer, .. } => writer.as_slice(),
        }
    }

    /// Returns whether this WAL key is well-formed and writable (`Terrane.Wal.WalKey.valid`).
    #[must_use]
    pub fn is_valid(&self) -> bool {
        match self {
            Self::Segment {
                domain,
                writer,
                seq,
            } => domain.is_valid() && valid_writer_name(writer) && *seq > 0,
            Self::DeltaPack { domain, writer, .. }
            | Self::DeltaIndex { domain, writer, .. }
            | Self::Probe { domain, writer, .. } => domain.is_valid() && valid_writer_name(writer),
        }
    }

    /// Returns the storage request discipline class (`Terrane.Wal.WalKey.keyClass`).
    #[must_use]
    pub const fn key_class(&self) -> Option<KeyClass> {
        match self {
            Self::Segment { .. } | Self::DeltaPack { .. } | Self::DeltaIndex { .. } => {
                Some(KeyClass::Immutable)
            }
            Self::Probe { .. } => None,
        }
    }

    /// Renders this WAL key to its canonical UTF-8 object-store key string
    /// (`Terrane.Wal.WalKey.render`).
    ///
    /// # Errors
    ///
    /// Returns [`FormatError::InvalidKey`] if [`Self::is_valid`] is `false`.
    pub fn render(&self) -> Result<String, FormatError> {
        if !self.is_valid() {
            return Err(FormatError::InvalidKey {
                reason: "WAL key failed validation",
            });
        }

        let dom = self.domain().render()?;
        let writer = render_writer_name(self.writer())?;

        match self {
            Self::Segment { seq, .. } => Ok(format!("{dom}/wal/{writer}/{seq:020}.wal")),
            Self::DeltaPack { id, nonce, .. } => {
                let id_hex = hex_encode(id.as_bytes());
                let fan = &id_hex[..2];
                let nonce_hex = hex_encode(nonce);
                Ok(format!(
                    "{dom}/wal/{writer}/packs/{fan}/{id_hex}-{nonce_hex}.pack"
                ))
            }
            Self::DeltaIndex { id, nonce, .. } => {
                let id_hex = hex_encode(id.as_bytes());
                let fan = &id_hex[..2];
                let nonce_hex = hex_encode(nonce);
                Ok(format!(
                    "{dom}/wal/{writer}/packs/{fan}/{id_hex}-{nonce_hex}.idx"
                ))
            }
            Self::Probe { nonce, .. } => {
                Ok(format!("{dom}/wal/{writer}/PROBE/{}", hex_encode(nonce)))
            }
        }
    }

    /// Parses a WAL key from canonical UTF-8 text (`Terrane.Wal.parse`).
    ///
    /// # Errors
    ///
    /// Returns [`FormatError::InvalidKey`] if `text` is not a valid canonical WAL key.
    pub fn parse(text: &str) -> Result<Self, FormatError> {
        Self::parse_bytes(text.as_bytes())
    }

    /// Parses a WAL key from raw bytes (`Terrane.Wal.parse`).
    ///
    /// # Errors
    ///
    /// Returns [`FormatError::InvalidKey`] if `bytes` are not valid UTF-8 or do
    /// not match any valid canonical WAL key.
    pub fn parse_bytes(bytes: &[u8]) -> Result<Self, FormatError> {
        let text = std::str::from_utf8(bytes).map_err(|_| FormatError::InvalidKey {
            reason: "WAL key must be valid UTF-8",
        })?;
        let parts: Vec<&str> = text.split('/').collect();
        let key = parse_wal_candidate(&parts).ok_or(FormatError::InvalidKey {
            reason: "unrecognized or malformed WAL key",
        })?;

        if !key.is_valid() {
            return Err(FormatError::InvalidKey {
                reason: "WAL key failed validation",
            });
        }
        let canonical = key.render()?;
        if canonical.as_bytes() != bytes {
            return Err(FormatError::InvalidKey {
                reason: "WAL key is not in canonical form",
            });
        }

        Ok(key)
    }
}

fn parse_wal_candidate(parts: &[&str]) -> Option<WalKey> {
    let (domain, tail) = parse_domain(parts)?;
    let (&tag, after_tag) = tail.split_first()?;
    if tag != "wal" {
        return None;
    }
    let (&writer_str, rest) = after_tag.split_first()?;
    let writer = writer_str.as_bytes().to_vec();

    match rest {
        [file] => {
            let stem = file.strip_suffix(".wal")?;
            let seq = parse_seq(stem)?;
            Some(WalKey::Segment {
                domain,
                writer,
                seq,
            })
        }
        ["packs", _fan, file] => {
            if let Some(stem) = file.strip_suffix(".pack") {
                let (id, nonce) = parse_pack_stem(stem)?;
                Some(WalKey::DeltaPack {
                    domain,
                    writer,
                    id,
                    nonce,
                })
            } else if let Some(stem) = file.strip_suffix(".idx") {
                let (id, nonce) = parse_pack_stem(stem)?;
                Some(WalKey::DeltaIndex {
                    domain,
                    writer,
                    id,
                    nonce,
                })
            } else {
                None
            }
        }
        ["PROBE", nonce_hex] => {
            let nonce = parse_nonce(nonce_hex)?;
            Some(WalKey::Probe {
                domain,
                writer,
                nonce,
            })
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wal_key_round_trip_and_strict_rejections() {
        let id = Digest::new([0xCD; 32]);
        let nonce = [0x42; NONCE_BYTES];
        let domain = Domain::Private(b"team-a".to_vec());
        let writer = b"builder-1".to_vec();

        let keys = vec![
            WalKey::Segment {
                domain: Domain::Public,
                writer: writer.clone(),
                seq: 1,
            },
            WalKey::DeltaPack {
                domain: domain.clone(),
                writer: writer.clone(),
                id,
                nonce,
            },
            WalKey::DeltaIndex {
                domain: domain.clone(),
                writer: writer.clone(),
                id,
                nonce,
            },
            WalKey::Probe {
                domain,
                writer,
                nonce,
            },
        ];

        for key in keys {
            let Ok(rendered) = key.render() else {
                panic!("render valid WAL key");
            };
            assert_eq!(WalKey::parse(&rendered), Ok(key));
        }

        // Seq 0 is rejected.
        assert!(WalKey::parse("public/wal/w1/00000000000000000000.wal").is_err());
        // Wildcard writer is rejected.
        assert!(WalKey::parse("public/wal/*/00000000000000000001.wal").is_err());
        // Wrong fan-out directory is rejected.
        assert!(
            WalKey::parse(&format!(
                "public/wal/w1/packs/00/{}-{}.pack",
                hex_encode(id.as_bytes()),
                hex_encode(&nonce)
            ))
            .is_err()
        );
    }
}
