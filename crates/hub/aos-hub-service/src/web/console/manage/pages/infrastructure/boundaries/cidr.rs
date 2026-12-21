//! Reads lists of IP address ranges the way people type them.
//!
//! The service stores ranges in one exact spelling and order and refuses
//! anything else, naming no line. This module accepts single addresses,
//! ranges that aren't aligned, any order, and duplicates, and explains
//! mistakes line by line.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// One address range in canonical form, ordered the way the service stores it.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct Range {
    family: u8,
    network: Vec<u8>,
    prefix: u8,
    text: String,
}

/// Parses one range per line into canonical, sorted, unique ranges.
///
/// # Errors
///
/// Returns one message that lists each line that needs correcting.
pub(super) fn parse(text: &str) -> Result<Vec<String>, String> {
    let mut ranges = Vec::new();
    let mut problems = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        match parse_line(line) {
            Ok(range) => ranges.push(range),
            Err(problem) => problems.push(format!("Line {}: {problem}", index + 1)),
        }
    }
    if !problems.is_empty() {
        return Err(problems.join(" "));
    }

    ranges.sort();
    ranges.dedup();
    Ok(ranges.into_iter().map(|range| range.text).collect())
}

fn parse_line(line: &str) -> Result<Range, String> {
    let (address, prefix) = match line.split_once('/') {
        Some((address, prefix)) => (address.trim(), Some(prefix.trim())),
        None => (line, None),
    };
    let address: IpAddr = address
        .parse()
        .map_err(|_| format!("“{address}” isn't an IP address. Use a form like 203.0.113.0/24."))?;
    let widest = if address.is_ipv4() { 32 } else { 128 };
    let prefix = match prefix {
        // A bare address means exactly that one computer.
        None => widest,
        Some(prefix) => prefix
            .parse::<u8>()
            .ok()
            .filter(|prefix| *prefix <= widest)
            .ok_or_else(|| format!("the number after the slash must be from 0 to {widest}."))?,
    };

    Ok(match address {
        IpAddr::V4(address) => {
            let mask = u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0);
            let network = Ipv4Addr::from(u32::from(address) & mask);
            Range {
                family: 4,
                network: network.octets().to_vec(),
                prefix,
                text: format!("{network}/{prefix}"),
            }
        }
        IpAddr::V6(address) => {
            if let Some(plain) = address.to_ipv4_mapped() {
                return Err(format!("enter this address in its IPv4 form, {plain}."));
            }
            let mask = u128::MAX.checked_shl(128 - u32::from(prefix)).unwrap_or(0);
            let network = Ipv6Addr::from(u128::from(address) & mask);
            Range {
                family: 6,
                network: network.octets().to_vec(),
                prefix,
                text: format!("{network}/{prefix}"),
            }
        }
    })
}

/// Returns whether a canonical list admits every address of a family.
pub(super) fn admits_everyone(ranges: &[String]) -> bool {
    ranges.iter().any(|range| range.ends_with("/0"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranges_become_canonical_sorted_and_unique() {
        let parsed = parse(
            "2001:db8::5/32\r\n\r\n 203.0.113.77/24 \n10.1.2.3\n203.0.113.0/24\n10.0.0.0/8\n0.0.0.0/0",
        );
        assert_eq!(
            parsed.unwrap(),
            [
                "0.0.0.0/0",
                "10.0.0.0/8",
                "10.1.2.3/32",
                "203.0.113.0/24",
                "2001:db8::/32",
            ]
        );
        assert!(parse(" \n").unwrap().is_empty());
    }

    #[test]
    fn every_bad_line_is_named() {
        let problem =
            parse("10.0.0.0/8\noffice\n10.0.0.0/40\n::1/129\n::ffff:192.0.2.1/128").unwrap_err();
        assert!(!problem.contains("Line 1:"), "{problem}");
        for line in ["Line 2: “office”", "Line 3:", "Line 4:", "Line 5:"] {
            assert!(problem.contains(line), "{problem}");
        }
        assert!(problem.contains("0 to 32") && problem.contains("0 to 128"));
        assert!(problem.contains("192.0.2.1"));
    }

    #[test]
    fn an_open_range_is_noticed() {
        assert!(admits_everyone(&parse("0.0.0.0/0").unwrap()));
        assert!(!admits_everyone(&parse("10.0.0.0/8").unwrap()));
    }
}
