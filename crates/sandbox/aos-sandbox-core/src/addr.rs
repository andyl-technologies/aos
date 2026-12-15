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

/// Reserved IPv4 ranges excluded from the `internet` target keyword (RFC 6890).
pub const RESERVED: [Cidr; 15] = [
    Cidr { base: 0, bits: 8 }, // 0.0.0.0/8 (this network)
    Cidr {
        base: 167_772_160,
        bits: 8,
    }, // 10.0.0.0/8 (private-use)
    Cidr {
        base: 1_681_915_904,
        bits: 10,
    }, // 100.64.0.0/10 (shared address space / CGNAT)
    Cidr {
        base: 2_130_706_432,
        bits: 8,
    }, // 127.0.0.0/8 (loopback)
    Cidr {
        base: 2_851_995_648,
        bits: 16,
    }, // 169.254.0.0/16 (link-local / cloud IMDS)
    Cidr {
        base: 2_886_729_728,
        bits: 12,
    }, // 172.16.0.0/12 (private-use)
    Cidr {
        base: 3_221_225_472,
        bits: 24,
    }, // 192.0.0.0/24 (IETF protocol assignments)
    Cidr {
        base: 3_221_225_984,
        bits: 24,
    }, // 192.0.2.0/24 (TEST-NET-1)
    Cidr {
        base: 3_227_017_984,
        bits: 24,
    }, // 192.88.99.0/24 (6to4 relay anycast, deprecated)
    Cidr {
        base: 3_232_235_520,
        bits: 16,
    }, // 192.168.0.0/16 (private-use)
    Cidr {
        base: 3_323_068_416,
        bits: 15,
    }, // 198.18.0.0/15 (benchmarking)
    Cidr {
        base: 3_325_256_704,
        bits: 24,
    }, // 198.51.100.0/24 (TEST-NET-2)
    Cidr {
        base: 3_405_803_776,
        bits: 24,
    }, // 203.0.113.0/24 (TEST-NET-3)
    Cidr {
        base: 3_758_096_384,
        bits: 4,
    }, // 224.0.0.0/4 (multicast)
    Cidr {
        base: 4_026_531_840,
        bits: 4,
    }, // 240.0.0.0/4 (reserved / broadcast)
];

/// Unspecified / "this network" IPv4 range (`0.0.0.0/8`).
pub const UNSPECIFIED: Cidr = Cidr { base: 0, bits: 8 };

/// Loopback IPv4 range (`127.0.0.0/8`).
pub const LOOPBACK: Cidr = Cidr {
    base: 2_130_706_432,
    bits: 8,
};

/// Link-local / cloud metadata IPv4 range (`169.254.0.0/16`).
pub const LINK_LOCAL: Cidr = Cidr {
    base: 2_851_995_648,
    bits: 16,
};

/// Multicast IPv4 range (`224.0.0.0/4`).
pub const MULTICAST: Cidr = Cidr {
    base: 3_758_096_384,
    bits: 4,
};

/// Future-reserved and limited broadcast IPv4 range (`240.0.0.0/4`).
pub const FUTURE_RESERVED: Cidr = Cidr {
    base: 4_026_531_840,
    bits: 4,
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

    /// Returns whether `self` and `other` are both valid and share at least one IPv4 address.
    #[must_use]
    pub fn overlaps(self, other: Cidr) -> bool {
        self.valid() && other.valid() && (self.within(other) || other.within(self))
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
        assert!(is_internet(parse_dotted("93.184.216.34").unwrap()));

        // RFC 6890 non-global ranges must all be excluded from `internet`.
        for non_global in [
            "192.0.0.1",
            "192.0.2.1",
            "192.88.99.1",
            "198.18.0.1",
            "198.19.255.254",
            "198.51.100.1",
            "203.0.113.1",
        ] {
            let ip = parse_dotted(non_global).unwrap();
            assert!(!is_internet(ip), "expected {non_global} to be reserved");
        }

        // Adjacent global addresses outside the RFC 6890 blocks remain internet.
        for global in ["192.0.1.1", "198.17.255.254", "198.20.0.1", "203.0.114.1"] {
            let ip = parse_dotted(global).unwrap();
            assert!(is_internet(ip), "expected {global} to be internet");
        }

        let net_a = Cidr::parse("10.207.0.0/24").unwrap();
        let net_b = Cidr::parse("10.207.0.128/25").unwrap();
        let net_c = Cidr::parse("10.208.0.0/24").unwrap();
        assert!(net_a.overlaps(net_b));
        assert!(net_b.overlaps(net_a));
        assert!(!net_a.overlaps(net_c));
    }
}
