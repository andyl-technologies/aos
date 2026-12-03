//! Strict bounded JSON decoding, RFC 8785 (JCS) canonical serialization, and
//! domain-separated BLAKE3-256 content addressing.
//!
//! Domain-separated hashes use the exact framing:
//!
//! ```text
//! "CNP/1\0" || u32be(domain.len()) || domain || u64be(payload.len()) || payload
//! ```

use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::fmt;

use serde::Serialize;
use serde::de::{self, Deserialize, DeserializeOwned, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};

use crate::{
    BLAKE3_ALGORITHM, BLOB_HASH_DOMAIN, ContentRef, ContractError, HashRef, MAX_ARRAY_ELEMENTS,
    U64, Validate, invalid, validate_domain,
};

/// Default and maximum container nesting depth permitted by strict JSON parsing.
pub const DEFAULT_MAX_JSON_DEPTH: usize = 64;

/// Decodes strict UTF-8 JSON with a byte ceiling and the default depth bound
/// ([`DEFAULT_MAX_JSON_DEPTH`]).
///
/// Rejects oversized input, duplicate object keys, excessive container nesting,
/// oversized arrays, non-finite numbers, and trailing bytes.
///
/// # Errors
///
/// Returns [`ContractError`] when the input violates JSON syntax, UTF-8
/// validity, duplicate-key rules, or size/depth limits.
pub fn parse_json(bytes: &[u8], maximum_bytes: usize) -> Result<Value, ContractError> {
    parse_json_with_depth(bytes, maximum_bytes, DEFAULT_MAX_JSON_DEPTH)
}

/// Decodes strict UTF-8 JSON with explicit byte and nesting-depth ceilings.
///
/// # Errors
///
/// Rejects a zero depth limit, a depth limit above [`DEFAULT_MAX_JSON_DEPTH`],
/// oversized input, duplicate object keys, oversized arrays, or trailing data.
pub fn parse_json_with_depth(
    bytes: &[u8],
    maximum_bytes: usize,
    maximum_depth: usize,
) -> Result<Value, ContractError> {
    if maximum_depth == 0 || maximum_depth > DEFAULT_MAX_JSON_DEPTH {
        return Err(invalid(
            "maximum_depth",
            "expected nesting depth limit in 1..=64",
        ));
    }
    if bytes.len() > maximum_bytes {
        return Err(invalid("json", "input exceeds maximum byte limit"));
    }
    if std::str::from_utf8(bytes).is_err() {
        return Err(invalid("json", "input is not valid UTF-8"));
    }

    let mut deserializer = serde_json::Deserializer::from_slice(bytes);
    let seed = StrictValueSeed {
        depth: 0,
        max_depth: maximum_depth,
    };
    let value = serde::de::DeserializeSeed::deserialize(seed, &mut deserializer)?;
    deserializer.end()?;
    Ok(value)
}

/// Decodes strict JSON into a closed schema type and runs [`Validate::validate`].
///
/// # Errors
///
/// Returns [`ContractError`] when strict parsing, schema deserialization, or
/// local invariant validation fails.
pub fn decode<T: DeserializeOwned + Validate>(
    bytes: &[u8],
    maximum_bytes: usize,
) -> Result<T, ContractError> {
    let value = parse_json(bytes, maximum_bytes)?;
    let decoded = serde_json::from_value::<T>(value)?;
    decoded.validate()?;
    Ok(decoded)
}

/// Encodes any [`Serialize`] value into RFC 8785 (JCS) canonical JSON bytes.
///
/// Object keys are ordered by UTF-16 code units per RFC 8785 Section 3.2.3,
/// whitespace is omitted, and numbers are restricted to exact integers or
/// finite values.
///
/// # Errors
///
/// Returns [`ContractError`] when serialization fails, container depth exceeds
/// [`DEFAULT_MAX_JSON_DEPTH`], an array exceeds [`MAX_ARRAY_ELEMENTS`], or a
/// number cannot be represented canonically.
pub fn canonical_json(value: &impl Serialize) -> Result<Vec<u8>, ContractError> {
    let json = serde_json::to_value(value)?;
    canonical_json_value(&json)
}

/// Encodes an already-materialized [`serde_json::Value`] into RFC 8785 (JCS)
/// canonical JSON bytes.
///
/// # Errors
///
/// Returns [`ContractError`] on excessive nesting, oversized arrays, or
/// non-canonical numbers.
pub fn canonical_json_value(value: &Value) -> Result<Vec<u8>, ContractError> {
    let mut output = Vec::new();
    write_canonical(value, &mut output, 0)?;
    Ok(output)
}

/// Parses `bytes` under strict JSON rules and verifies that `bytes` is already
/// byte-for-byte identical to its RFC 8785 canonical encoding.
///
/// # Errors
///
/// Returns [`ContractError`] if parsing fails or the input is not canonical.
pub fn verify_canonical(bytes: &[u8], maximum_bytes: usize) -> Result<Value, ContractError> {
    let value = parse_json(bytes, maximum_bytes)?;
    let expected = canonical_json_value(&value)?;
    if expected != bytes {
        return Err(invalid("json", "payload is not RFC 8785 canonical JSON"));
    }
    Ok(value)
}

/// Builds the normative CNP/1 domain-separated framing buffer.
///
/// # Errors
///
/// Rejects invalid domains or overflowed lengths.
pub fn frame(domain: &str, payload: &[u8]) -> Result<Vec<u8>, ContractError> {
    validate_domain(domain)?;
    let domain_len = u32::try_from(domain.len()).map_err(|_| ContractError::Overflow)?;
    let payload_len = u64::try_from(payload.len()).map_err(|_| ContractError::Overflow)?;
    let total = 6usize
        .checked_add(4)
        .and_then(|n| n.checked_add(domain.len()))
        .and_then(|n| n.checked_add(8))
        .and_then(|n| n.checked_add(payload.len()))
        .ok_or(ContractError::Overflow)?;

    let mut framed = Vec::new();
    framed
        .try_reserve_exact(total)
        .map_err(|_| invalid("frame", "allocation refused"))?;
    framed.extend_from_slice(b"CNP/1\0");
    framed.extend_from_slice(&domain_len.to_be_bytes());
    framed.extend_from_slice(domain.as_bytes());
    framed.extend_from_slice(&payload_len.to_be_bytes());
    framed.extend_from_slice(payload);
    Ok(framed)
}

/// Computes an unkeyed, domain-separated BLAKE3-256 [`HashRef`].
///
/// # Errors
///
/// Rejects invalid domains or unrepresentable lengths.
pub fn hash(domain: &str, payload: &[u8]) -> Result<HashRef, ContractError> {
    validate_domain(domain)?;
    let domain_len = u32::try_from(domain.len()).map_err(|_| ContractError::Overflow)?;
    let payload_len = u64::try_from(payload.len()).map_err(|_| ContractError::Overflow)?;

    let mut hasher = blake3::Hasher::new();
    hasher.update(b"CNP/1\0");
    hasher.update(&domain_len.to_be_bytes());
    hasher.update(domain.as_bytes());
    hasher.update(&payload_len.to_be_bytes());
    hasher.update(payload);

    Ok(HashRef {
        algorithm: BLAKE3_ALGORITHM.to_owned(),
        domain: domain.to_owned(),
        digest: hasher.finalize().to_hex().to_string(),
    })
}

/// Computes a domain-separated BLAKE3-256 identity over the RFC 8785 canonical
/// JSON bytes of `value`.
///
/// # Errors
///
/// Rejects invalid domains, serialization errors, or canonicalization errors.
pub fn json_hash(domain: &str, value: &impl Serialize) -> Result<HashRef, ContractError> {
    let canonical = canonical_json(value)?;
    hash(domain, &canonical)
}

/// Builds a validated [`ContentRef`] describing an opaque byte blob.
///
/// # Errors
///
/// Rejects invalid media types or unrepresentable payload lengths.
pub fn content_ref(payload: &[u8], media_type: &str) -> Result<ContentRef, ContractError> {
    let length = u64::try_from(payload.len()).map_err(|_| ContractError::Overflow)?;
    let reference = ContentRef {
        hash: hash(BLOB_HASH_DOMAIN, payload)?,
        length: U64::new(length),
        media_type: media_type.to_owned(),
    };
    reference.validate()?;
    Ok(reference)
}

/// Compares two strings by UTF-16 code unit sequence as required by RFC 8785
/// Section 3.2.3.
#[must_use]
pub(crate) fn cmp_utf16_code_units(left: &str, right: &str) -> Ordering {
    left.encode_utf16().cmp(right.encode_utf16())
}

fn write_canonical(value: &Value, output: &mut Vec<u8>, depth: usize) -> Result<(), ContractError> {
    match value {
        Value::Null => output.extend_from_slice(b"null"),
        Value::Bool(true) => output.extend_from_slice(b"true"),
        Value::Bool(false) => output.extend_from_slice(b"false"),
        Value::String(text) => write_canonical_string(text, output),
        Value::Number(number) => write_canonical_number(number, output)?,
        Value::Array(items) => {
            if depth >= DEFAULT_MAX_JSON_DEPTH {
                return Err(invalid("json_depth", "nesting exceeds 64 containers"));
            }
            if items.len() > MAX_ARRAY_ELEMENTS {
                return Err(invalid("array", "exceeds 65536 elements"));
            }
            output.push(b'[');
            for (index, item) in items.iter().enumerate() {
                if index != 0 {
                    output.push(b',');
                }
                write_canonical(item, output, depth + 1)?;
            }
            output.push(b']');
        }
        Value::Object(entries) => {
            if depth >= DEFAULT_MAX_JSON_DEPTH {
                return Err(invalid("json_depth", "nesting exceeds 64 containers"));
            }
            if entries.len() > MAX_ARRAY_ELEMENTS {
                return Err(invalid("object", "exceeds 65536 properties"));
            }
            let mut sorted: Vec<(&String, &Value)> = entries.iter().collect();
            sorted.sort_by(|(left, _), (right, _)| cmp_utf16_code_units(left, right));

            output.push(b'{');
            for (index, (key, child)) in sorted.into_iter().enumerate() {
                if index != 0 {
                    output.push(b',');
                }
                write_canonical_string(key, output);
                output.push(b':');
                write_canonical(child, output, depth + 1)?;
            }
            output.push(b'}');
        }
    }
    Ok(())
}

/// Writes an RFC 8785 Section 3.2.2.2 canonical JSON string literal.
fn write_canonical_string(text: &str, output: &mut Vec<u8>) {
    output.push(b'"');
    for ch in text.chars() {
        match ch {
            '"' => output.extend_from_slice(br#"\""#),
            '\\' => output.extend_from_slice(br#"\\"#),
            '\u{08}' => output.extend_from_slice(br#"\b"#),
            '\u{09}' => output.extend_from_slice(br#"\t"#),
            '\u{0A}' => output.extend_from_slice(br#"\n"#),
            '\u{0C}' => output.extend_from_slice(br#"\f"#),
            '\u{0D}' => output.extend_from_slice(br#"\r"#),
            code if (code as u32) < 0x20 => {
                let escaped = format!("\\u{:04x}", code as u32);
                output.extend_from_slice(escaped.as_bytes());
            }
            other => {
                let mut buf = [0u8; 4];
                output.extend_from_slice(other.encode_utf8(&mut buf).as_bytes());
            }
        }
    }
    output.push(b'"');
}

/// Writes a canonical JSON number.
///
/// CNP/1 represents 64-bit counters as decimal strings ([`U64`] / [`crate::I64`]),
/// and uses JSON integers for bounded scalars (versions, phases, ratios).
/// Non-integer floating-point tokens are rejected to maintain exact
/// cross-platform integer determinism without IEEE-754 formatting ambiguity.
fn write_canonical_number(
    number: &serde_json::Number,
    output: &mut Vec<u8>,
) -> Result<(), ContractError> {
    if let Some(integer) = number.as_i64() {
        output.extend_from_slice(integer.to_string().as_bytes());
        Ok(())
    } else if let Some(integer) = number.as_u64() {
        output.extend_from_slice(integer.to_string().as_bytes());
        Ok(())
    } else {
        Err(invalid(
            "number",
            "CNP/1 canonical JSON requires exact integer tokens",
        ))
    }
}

/// Serde `DeserializeSeed` enforcing container depth, array bounds, integer-only
/// numbers, and duplicate-key rejection in a single streaming pass.
#[derive(Clone, Copy)]
struct StrictValueSeed {
    depth: usize,
    max_depth: usize,
}

impl<'de> de::DeserializeSeed<'de> for StrictValueSeed {
    type Value = Value;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for StrictValueSeed {
    type Value = Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("strict CNP/1 JSON value")
    }

    fn visit_bool<E>(self, value: bool) -> Result<Self::Value, E> {
        Ok(Value::Bool(value))
    }

    fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E> {
        Ok(Value::Number(value.into()))
    }

    fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E> {
        Ok(Value::Number(value.into()))
    }

    fn visit_f64<E: de::Error>(self, _value: f64) -> Result<Self::Value, E> {
        Err(E::custom(
            "floating-point numbers are forbidden in strict CNP/1 JSON",
        ))
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
        Ok(Value::String(value.to_owned()))
    }

    fn visit_string<E>(self, value: String) -> Result<Self::Value, E> {
        Ok(Value::String(value))
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(Value::Null)
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        if self.depth >= self.max_depth {
            return Err(de::Error::custom("JSON container nesting limit exceeded"));
        }
        let child_seed = StrictValueSeed {
            depth: self.depth + 1,
            max_depth: self.max_depth,
        };
        let mut items = Vec::new();
        while let Some(item) = seq.next_element_seed(child_seed)? {
            if items.len() >= MAX_ARRAY_ELEMENTS {
                return Err(de::Error::custom(
                    "JSON array exceeds maximum element count",
                ));
            }
            items.push(item);
        }
        Ok(Value::Array(items))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        if self.depth >= self.max_depth {
            return Err(de::Error::custom("JSON container nesting limit exceeded"));
        }
        let child_seed = StrictValueSeed {
            depth: self.depth + 1,
            max_depth: self.max_depth,
        };
        let mut seen = BTreeSet::new();
        let mut entries = Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if entries.len() >= MAX_ARRAY_ELEMENTS {
                return Err(de::Error::custom(
                    "JSON object exceeds maximum property count",
                ));
            }
            if !seen.insert(key.clone()) {
                return Err(de::Error::custom(format!("duplicate JSON key `{key}`")));
            }
            let value = map.next_value_seed(child_seed)?;
            entries.insert(key, value);
        }
        Ok(Value::Object(entries))
    }
}

/// Ensures a `u32` wire version field rejects non-positive values.
pub(crate) fn deserialize_nonzero_u32<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<u32, D::Error> {
    let value = u32::deserialize(deserializer)?;
    if value == 0 {
        return Err(de::Error::custom("expected positive non-zero integer"));
    }
    Ok(value)
}
