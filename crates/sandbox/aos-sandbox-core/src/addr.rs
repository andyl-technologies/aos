//! IPv4 addresses, CIDR ranges, and reserved-address classification.
//!
//! Mirrors `Sandbox.Addr`. Sandboxes are IPv4-only; `internet` means every
//! address outside [`RESERVED`].

use serde::{Deserialize, Serialize};

use crate::text::parse_number;

/// An IPv4 address range in prefix notation (`base/bits`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Cidr {
    /// Network base address in host byte order.
    pub base: u32,
    /// Prefix length in bits (`0..=32`).
    pub bits: u8,
}

/// Reserved IPv4 ranges excluded from the `internet` target keyword.
pub const RESERVED: [Cidr; 9] = [
    Cidr { base: 0, bits: 8 }, // 0.0.0.0/8
    Cidr {
        base: 167_772_160,
        bits: 8,
    }, // 10.0.0.0/8
    Cidr {
        base: 1_681_915_904,
        bits: 10,
    }, // 100.64.0.0/10
    Cidr {
        base: 2_130_706_432,
        bits: 8,
    }, // 127.0.0.0/8
    Cidr {
        base: 2_851_995_648,
        bits: 16,
    }, // 169.254.0.0/16
    Cidr {
        base: 2_886_729_728,
        bits: 12,
    }, // 172.16.0.0/12
    Cidr {
        base: 3_232_235_520,
        bits: 16,
    }, // 192.168.0.0/16
    Cidr {
        base: 3_758_096_384,
        bits: 4,
    }, // 224.0.0.0/4
    Cidr {
        base: 4_026_531_840,
        bits: 4,
    }, // 240.0.0.0/4
];

/// Loopback IPv4 range (`127.0.0.0/8`).
pub const LOOPBACK: Cidr = Cidr {
    base: 2_130_706_432,
    bits: 8,
};

/// Default loopback host address (`127.0.0.1`).
pub const LOCALHOST: u32 = 2_130_706_433;

/// Number of IPv4 addresses in a prefix block of `bits` (`2^(32 - bits)`).
#[must_use]
pub fn block_size(bits: u8) -> u64 {
    if bits > 32 {
        return 0;
    }
    1u64 << (32 - u32::from(bits))
}

impl Cidr {
    /// Returns whether the prefix length is `<= 32` and `base` is aligned to its block.
    #[must_use]
    pub fn valid(self) -> bool {
        if self.bits > 32 {
            return false;
        }
        let block = block_size(self.bits);
        u64::from(self.base).is_multiple_of(block)
    }

    /// Returns whether `address` lies inside this CIDR range.
    #[must_use]
    pub fn contains(self, address: u32) -> bool {
        if self.bits > 32 {
            return false;
        }
        let block = block_size(self.bits);
        u64::from(address) / block == u64::from(self.base) / block
    }

    /// Returns whether `self` lies completely inside `outer`.
    #[must_use]
    pub fn within(self, outer: Cidr) -> bool {
        outer.bits <= self.bits && self.bits <= 32 && outer.contains(self.base)
    }

    /// Formats the range in `a.b.c.d/bits` notation.
    #[must_use]
    pub fn format(self) -> String {
        format!("{}/{}", format_dotted(self.base), self.bits)
    }

    /// Parses a CIDR range or bare IPv4 address (`/32`).
    ///
    /// Rejects unaligned host bits rather than masking them off.
    #[must_use]
    pub fn parse(input: &str) -> Option<Self> {
        let parts: Vec<&str> = input.split('/').collect();
        let cidr = match parts.as_slice() {
            [addr] => Cidr {
                base: parse_dotted(addr)?,
                bits: 32,
            },
            [addr, bits_str] => {
                let base = parse_dotted(addr)?;
                let bits_u64 = parse_number(bits_str)?;
                let bits = u8::try_from(bits_u64).ok()?;
                Cidr { base, bits }
            }
            _ => return None,
        };

        if cidr.valid() { Some(cidr) } else { None }
    }
}

/// Returns whether `address` is outside all [`RESERVED`] ranges.
#[must_use]
pub fn is_internet(address: u32) -> bool {
    !RESERVED.iter().any(|range| range.contains(address))
}

/// Formats an IPv4 address in dotted-quad notation.
#[must_use]
pub fn format_dotted(address: u32) -> String {
    let [a, b, c, d] = address.to_be_bytes();
    format!("{a}.{b}.{c}.{d}")
}

/// Parses a dotted-quad IPv4 address (`a.b.c.d`, each `0..=255`).
#[must_use]
pub fn parse_dotted(input: &str) -> Option<u32> {
    let parts: Vec<&str> = input.split('.').collect();
    if parts.len() != 4 {
        return None;
    }

    let mut octets = [0u8; 4];
    for (slot, part) in octets.iter_mut().zip(parts) {
        let value = parse_number(part)?;
        if value > 255 {
            return None;
        }
        *slot = u8::try_from(value).ok()?;
    }

    Some(u32::from_be_bytes(octets))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_classifies_ipv4_ranges() {
        assert!(RESERVED.iter().all(|range| range.valid()));
        assert_eq!(format_dotted(167_772_162), "10.0.0.2");
        assert_eq!(
            Cidr::parse("198.51.100.0/24"),
            Some(Cidr {
                base: 3_325_256_704,
                bits: 24
            })
        );
        assert_eq!(Cidr::parse("198.51.100.7/24"), None);
        assert_eq!(
            Cidr::parse("10.0.0.2"),
            Some(Cidr {
                base: 167_772_162,
                bits: 32
            })
        );
        assert!(!is_internet(167_772_162));
        assert!(!is_internet(2_852_039_166)); // 169.254.169.254
        assert!(is_internet(134_744_072)); // 8.8.8.8
    }
}
