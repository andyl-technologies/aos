//! Strict JSON parsing and the AOS integer-only canonical JSON dialect.
//!
//! Signed AOS release documents reject duplicate object members, floating
//! point numbers, non-ASCII member names, and integers outside the exact
//! I-JSON range. Canonical objects are ordered by member-name bytes.

use std::collections::BTreeSet;

use anyhow::{Context as _, Result, bail};
use serde::Serialize;
use serde::de::{self, Deserialize, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::Value;

use crate::limits::JsonLimits;

/// Maximum exact non-negative integer representable in I-JSON / IEEE 754
/// binary64 (`2^53 - 1`, `9_007_199_254_740_991`).
pub const MAX_EXACT_INTEGER: u64 = 9_007_199_254_740_991;

/// Parses one strict JSON value without accepting duplicate members or floats.
///
/// # Errors
///
/// Returns an error when the input is invalid JSON, contains a duplicate
/// member, contains a floating-point value, or has trailing data.
pub fn parse_json(bytes: &[u8], label: &str) -> Result<Value> {
    let mut deserializer = serde_json::Deserializer::from_slice(bytes);
    let value = UniqueValue::deserialize(&mut deserializer)
        .with_context(|| format!("invalid {label} JSON"))?;
    deserializer
        .end()
        .with_context(|| format!("trailing data in {label} JSON"))?;
    Ok(value.0)
}

/// Parses one strict JSON document into a closed schema type.
///
/// # Errors
///
/// Returns an error under the conditions described by [`parse_json`], or when
/// the resulting value does not satisfy `T`'s schema.
pub fn from_slice<T>(bytes: &[u8], label: &str) -> Result<T>
where
    T: serde::de::DeserializeOwned,
{
    let value = parse_json(bytes, label)?;
    serde_json::from_value(value).with_context(|| format!("invalid {label} schema"))
}

/// Produces exact canonical bytes for an AOS signed JSON value.
///
/// # Errors
///
/// Returns an error for non-I-JSON integers, floating-point values, non-ASCII
/// member names, or a value that cannot be serialized as JSON.
pub fn to_vec<T>(value: &T) -> Result<Vec<u8>>
where
    T: Serialize,
{
    let value = serde_json::to_value(value).context("converting value to canonical JSON")?;
    canonical_json(&value)
}

/// Produces exact canonical bytes for an already parsed JSON value.
///
/// # Errors
///
/// Returns an error for non-I-JSON integers, floating-point values, or
/// non-ASCII object member names.
pub fn canonical_json(value: &Value) -> Result<Vec<u8>> {
    reject_non_i_json_numbers(value, "")?;
    let mut output = Vec::new();
    write_canonical(value, &mut output)?;
    Ok(output)
}

/// Verifies that bytes are the canonical encoding of one strict JSON value.
///
/// # Errors
///
/// Returns an error when parsing or canonicalization fails or when the bytes
/// do not exactly equal their canonical representation.
pub fn require_canonical(bytes: &[u8], label: &str) -> Result<Value> {
    let value = parse_json(bytes, label)?;
    if canonical_json(&value)? != bytes {
        bail!("{label} is not canonical JSON");
    }
    Ok(value)
}

fn write_canonical(value: &Value, output: &mut Vec<u8>) -> Result<()> {
    match value {
        Value::Null => output.extend_from_slice(b"null"),
        Value::Bool(true) => output.extend_from_slice(b"true"),
        Value::Bool(false) => output.extend_from_slice(b"false"),
        Value::Number(number) => {
            if let Some(integer) = number.as_i64() {
                output.extend_from_slice(integer.to_string().as_bytes());
            } else if let Some(integer) = number.as_u64() {
                output.extend_from_slice(integer.to_string().as_bytes());
            } else {
                bail!("AOS canonical JSON rejects non-integer numbers");
            }
        }
        Value::String(text) => output.extend_from_slice(serde_json::to_string(text)?.as_bytes()),
        Value::Array(values) => {
            output.push(b'[');
            for (index, child) in values.iter().enumerate() {
                if index != 0 {
                    output.push(b',');
                }
                write_canonical(child, output)?;
            }
            output.push(b']');
        }
        Value::Object(object) => {
            let mut members: Vec<_> = object.iter().collect();
            if members.iter().any(|(name, _)| !name.is_ascii()) {
                bail!("AOS canonical JSON requires ASCII object member names");
            }
            members.sort_unstable_by(|left, right| left.0.as_bytes().cmp(right.0.as_bytes()));
            output.push(b'{');
            for (index, (name, child)) in members.into_iter().enumerate() {
                if index != 0 {
                    output.push(b',');
                }
                output.extend_from_slice(serde_json::to_string(name)?.as_bytes());
                output.push(b':');
                write_canonical(child, output)?;
            }
            output.push(b'}');
        }
    }
    Ok(())
}

fn reject_non_i_json_numbers(value: &Value, path: &str) -> Result<()> {
    match value {
        Value::Number(number) => {
            let exact = number
                .as_i64()
                .map(|integer| integer.unsigned_abs() <= MAX_EXACT_INTEGER)
                .or_else(|| number.as_u64().map(|integer| integer <= MAX_EXACT_INTEGER))
                .unwrap_or(false);
            if !exact {
                bail!("non-I-JSON number at {path}");
            }
        }
        Value::Array(values) => {
            for (index, child) in values.iter().enumerate() {
                reject_non_i_json_numbers(child, &format!("{path}/{index}"))?;
            }
        }
        Value::Object(object) => {
            for (name, child) in object {
                reject_non_i_json_numbers(child, &format!("{path}/{name}"))?;
            }
        }
        Value::Null | Value::Bool(_) | Value::String(_) => {}
    }
    Ok(())
}

struct UniqueValue(Value);

impl<'de> Deserialize<'de> for UniqueValue {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_any(UniqueValueVisitor)
    }
}

struct UniqueValueVisitor;

impl<'de> Visitor<'de> for UniqueValueVisitor {
    type Value = UniqueValue;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("JSON without duplicate members or floating-point values")
    }

    fn visit_unit<E>(self) -> std::result::Result<Self::Value, E> {
        Ok(UniqueValue(Value::Null))
    }

    fn visit_none<E>(self) -> std::result::Result<Self::Value, E> {
        Ok(UniqueValue(Value::Null))
    }

    fn visit_bool<E>(self, value: bool) -> std::result::Result<Self::Value, E> {
        Ok(UniqueValue(Value::Bool(value)))
    }

    fn visit_i64<E>(self, value: i64) -> std::result::Result<Self::Value, E> {
        Ok(UniqueValue(Value::Number(value.into())))
    }

    fn visit_u64<E>(self, value: u64) -> std::result::Result<Self::Value, E> {
        Ok(UniqueValue(Value::Number(value.into())))
    }

    fn visit_f64<E>(self, _value: f64) -> std::result::Result<Self::Value, E>
    where
        E: de::Error,
    {
        Err(E::custom(
            "AOS canonical JSON rejects floating-point numbers",
        ))
    }

    fn visit_str<E>(self, value: &str) -> std::result::Result<Self::Value, E> {
        Ok(UniqueValue(Value::String(value.to_owned())))
    }

    fn visit_string<E>(self, value: String) -> std::result::Result<Self::Value, E> {
        Ok(UniqueValue(Value::String(value)))
    }

    fn visit_seq<A>(self, mut sequence: A) -> std::result::Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let mut values = Vec::new();
        while let Some(value) = sequence.next_element::<UniqueValue>()? {
            values.push(value.0);
        }
        Ok(UniqueValue(Value::Array(values)))
    }

    fn visit_map<A>(self, mut map: A) -> std::result::Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut object = serde_json::Map::new();
        while let Some((name, value)) = map.next_entry::<String, UniqueValue>()? {
            match object.entry(name) {
                serde_json::map::Entry::Vacant(slot) => {
                    slot.insert(value.0);
                }
                serde_json::map::Entry::Occupied(slot) => {
                    return Err(de::Error::custom(format!(
                        "duplicate JSON member: {}",
                        slot.key()
                    )));
                }
            }
        }
        Ok(UniqueValue(Value::Object(object)))
    }
}

/// Parses one strict JSON value while enforcing [`JsonLimits`] during
/// deserialization so oversized strings, item counts, or deep nesting fail
/// before materializing an unbounded `serde_json::Value` tree.
///
/// # Errors
///
/// Returns an error when `bytes` is invalid JSON, exceeds a structural limit
/// in `limits`, contains duplicate members or floating-point numbers, or has
/// trailing data.
pub fn parse_json_bounded(bytes: &[u8], limits: &JsonLimits, label: &str) -> Result<Value> {
    let mut deserializer = serde_json::Deserializer::from_slice(bytes);
    let mut items = 0_usize;
    let seed = BoundedValueSeed {
        limits,
        label,
        depth: 1,
        items: &mut items,
    };
    let value = seed
        .deserialize(&mut deserializer)
        .with_context(|| format!("invalid {label} JSON"))?;
    deserializer
        .end()
        .with_context(|| format!("trailing data in {label} JSON"))?;
    Ok(value)
}

struct BoundedValueSeed<'a> {
    limits: &'a JsonLimits,
    label: &'a str,
    depth: usize,
    items: &'a mut usize,
}

struct CountingValueSeed<'a> {
    limits: &'a JsonLimits,
    label: &'a str,
    depth: usize,
    items: &'a mut usize,
}

impl<'de> DeserializeSeed<'de> for CountingValueSeed<'_> {
    type Value = Value;

    fn deserialize<D>(self, deserializer: D) -> std::result::Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        increment_items(self.items, self.limits, self.label).map_err(de::Error::custom)?;
        BoundedValueSeed {
            limits: self.limits,
            label: self.label,
            depth: self.depth,
            items: self.items,
        }
        .deserialize(deserializer)
    }
}

impl<'de> DeserializeSeed<'de> for BoundedValueSeed<'_> {
    type Value = Value;

    fn deserialize<D>(self, deserializer: D) -> std::result::Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        if self.depth > self.limits.max_depth {
            return Err(de::Error::custom(format!(
                "{} exceeds the nesting depth limit of {}",
                self.label, self.limits.max_depth
            )));
        }
        deserializer.deserialize_any(BoundedValueVisitor {
            limits: self.limits,
            label: self.label,
            depth: self.depth,
            items: self.items,
        })
    }
}

struct BoundedKeySeed<'a> {
    limits: &'a JsonLimits,
    label: &'a str,
}

impl<'de> DeserializeSeed<'de> for BoundedKeySeed<'_> {
    type Value = String;

    fn deserialize<D>(self, deserializer: D) -> std::result::Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_string(BoundedStringVisitor {
            limits: self.limits,
            label: self.label,
        })
    }
}

struct BoundedStringVisitor<'a> {
    limits: &'a JsonLimits,
    label: &'a str,
}

impl Visitor<'_> for BoundedStringVisitor<'_> {
    type Value = String;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("a bounded JSON string")
    }

    fn visit_str<E>(self, value: &str) -> std::result::Result<Self::Value, E>
    where
        E: de::Error,
    {
        check_string_len(value, self.limits, self.label).map_err(E::custom)?;
        Ok(value.to_owned())
    }

    fn visit_string<E>(self, value: String) -> std::result::Result<Self::Value, E>
    where
        E: de::Error,
    {
        check_string_len(&value, self.limits, self.label).map_err(E::custom)?;
        Ok(value)
    }
}

struct BoundedValueVisitor<'a> {
    limits: &'a JsonLimits,
    label: &'a str,
    depth: usize,
    items: &'a mut usize,
}

impl<'de> Visitor<'de> for BoundedValueVisitor<'_> {
    type Value = Value;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("bounded JSON without duplicate members or floating-point values")
    }

    fn visit_unit<E>(self) -> std::result::Result<Self::Value, E> {
        Ok(Value::Null)
    }

    fn visit_none<E>(self) -> std::result::Result<Self::Value, E> {
        Ok(Value::Null)
    }

    fn visit_bool<E>(self, value: bool) -> std::result::Result<Self::Value, E> {
        Ok(Value::Bool(value))
    }

    fn visit_i64<E>(self, value: i64) -> std::result::Result<Self::Value, E> {
        Ok(Value::Number(value.into()))
    }

    fn visit_u64<E>(self, value: u64) -> std::result::Result<Self::Value, E> {
        Ok(Value::Number(value.into()))
    }

    fn visit_f64<E>(self, _value: f64) -> std::result::Result<Self::Value, E>
    where
        E: de::Error,
    {
        Err(E::custom(
            "AOS canonical JSON rejects floating-point numbers",
        ))
    }

    fn visit_str<E>(self, value: &str) -> std::result::Result<Self::Value, E>
    where
        E: de::Error,
    {
        check_string_len(value, self.limits, self.label).map_err(E::custom)?;
        Ok(Value::String(value.to_owned()))
    }

    fn visit_string<E>(self, value: String) -> std::result::Result<Self::Value, E>
    where
        E: de::Error,
    {
        check_string_len(&value, self.limits, self.label).map_err(E::custom)?;
        Ok(Value::String(value))
    }

    fn visit_seq<A>(self, mut sequence: A) -> std::result::Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let mut values = Vec::new();
        let next_depth = self.depth.saturating_add(1);
        while let Some(child) = sequence.next_element_seed(CountingValueSeed {
            limits: self.limits,
            label: self.label,
            depth: next_depth,
            items: self.items,
        })? {
            values.push(child);
        }
        Ok(Value::Array(values))
    }

    fn visit_map<A>(self, mut map: A) -> std::result::Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut object = serde_json::Map::new();
        let next_depth = self.depth.saturating_add(1);
        while let Some(name) = map.next_key_seed(BoundedKeySeed {
            limits: self.limits,
            label: self.label,
        })? {
            increment_items(self.items, self.limits, self.label).map_err(de::Error::custom)?;
            let value = map.next_value_seed(BoundedValueSeed {
                limits: self.limits,
                label: self.label,
                depth: next_depth,
                items: self.items,
            })?;
            match object.entry(name) {
                serde_json::map::Entry::Vacant(slot) => {
                    slot.insert(value);
                }
                serde_json::map::Entry::Occupied(slot) => {
                    return Err(de::Error::custom(format!(
                        "duplicate JSON member: {}",
                        slot.key()
                    )));
                }
            }
        }
        Ok(Value::Object(object))
    }
}

fn check_string_len(text: &str, limits: &JsonLimits, label: &str) -> std::result::Result<(), String> {
    if text.len() > limits.max_string_bytes {
        return Err(format!(
            "{label} contains a string exceeding the {} byte limit",
            limits.max_string_bytes
        ));
    }
    Ok(())
}

fn increment_items(items: &mut usize, limits: &JsonLimits, label: &str) -> std::result::Result<(), String> {
    *items = items
        .checked_add(1)
        .ok_or_else(|| format!("{label} item count overflow"))?;
    if *items > limits.max_items {
        return Err(format!(
            "{label} exceeds the item limit of {}",
            limits.max_items
        ));
    }
    Ok(())
}

/// Rejects obvious repeated-character placeholder hashes recursively.
///
/// # Errors
///
/// Returns an error when a 64-digit hexadecimal string uses no more than two
/// distinct characters.
pub fn reject_placeholder_hashes(value: &Value, path: &str) -> Result<()> {
    match value {
        Value::Object(object) => {
            for (name, child) in object {
                reject_placeholder_hashes(child, &format!("{path}/{name}"))?;
            }
        }
        Value::Array(values) => {
            for (index, child) in values.iter().enumerate() {
                reject_placeholder_hashes(child, &format!("{path}/{index}"))?;
            }
        }
        Value::String(text)
            if text.len() == 64 && text.bytes().all(|byte| byte.is_ascii_hexdigit()) =>
        {
            let unique: BTreeSet<_> = text.bytes().collect();
            if unique.len() <= 2 {
                bail!("placeholder-pattern hash rejected at {path}");
            }
        }
        _ => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use anyhow::Result;

    use super::*;

    #[test]
    fn member_order_is_stable() -> Result<()> {
        let left = serde_json::json!({"b": 2, "a": 1});
        let right = serde_json::json!({"a": 1, "b": 2});
        assert_eq!(canonical_json(&left)?, canonical_json(&right)?);
        Ok(())
    }

    #[test]
    fn parser_rejects_ambiguous_json() {
        assert!(parse_json(br#"{"a":1,"a":2}"#, "duplicate").is_err());
        assert!(parse_json(br#"{"value":1.5}"#, "float").is_err());
        assert!(parse_json(br#"{} trailing"#, "trailing").is_err());
    }

    #[test]
    fn canonical_encoding_is_required_exactly() {
        assert!(require_canonical(br#"{"a":1,"b":2}"#, "canonical").is_ok());
        assert!(require_canonical(br#"{ "a": 1, "b": 2 }"#, "spaced").is_err());
    }

    #[test]
    fn bounded_parser_enforces_depth_limit() {
        let limits = JsonLimits {
            max_bytes: 4096,
            max_depth: 3,
            max_items: 32,
            max_string_bytes: 64,
        };

        // Depth 1: root array, depth 2: inner array, depth 3: scalar.
        assert!(parse_json_bounded(b"[[1]]", &limits, "depth").is_ok());
        assert!(parse_json_bounded(br#"{"a":{"b":1}}"#, &limits, "depth").is_ok());

        // Depth 4 exceeds max_depth = 3.
        assert!(parse_json_bounded(b"[[[1]]]", &limits, "depth").is_err());
        assert!(parse_json_bounded(br#"{"a":{"b":{"c":1}}}"#, &limits, "depth").is_err());
    }

    #[test]
    fn bounded_parser_enforces_string_length_for_keys_and_values() {
        let limits = JsonLimits {
            max_bytes: 4096,
            max_depth: 8,
            max_items: 32,
            max_string_bytes: 4,
        };

        assert!(parse_json_bounded(br#"{"abcd":"1234"}"#, &limits, "str").is_ok());
        assert!(parse_json_bounded(br#"{"abcde":"ok"}"#, &limits, "key").is_err());
        assert!(parse_json_bounded(br#"{"ok":"12345"}"#, &limits, "val").is_err());
        assert!(parse_json_bounded(br#"{"ok":"a\nb"}"#, &limits, "escaped").is_ok());
        assert!(parse_json_bounded(br#"{"ok":"ab\ncd"}"#, &limits, "escaped").is_err());
    }

    #[test]
    fn bounded_parser_enforces_item_count_limit() {
        let limits = JsonLimits {
            max_bytes: 4096,
            max_depth: 8,
            max_items: 3,
            max_string_bytes: 64,
        };

        assert!(parse_json_bounded(b"[1,2,3]", &limits, "items").is_ok());
        assert!(parse_json_bounded(b"[1,2,3,4]", &limits, "items").is_err());
        assert!(parse_json_bounded(br#"{"a":1,"b":[2]}"#, &limits, "items").is_ok());
        assert!(parse_json_bounded(br#"{"a":1,"b":[2,3]}"#, &limits, "items").is_err());
    }

    #[test]
    fn bounded_parser_rejects_duplicates_floats_and_trailing_data() {
        let limits = JsonLimits {
            max_bytes: 4096,
            max_depth: 16,
            max_items: 64,
            max_string_bytes: 256,
        };

        assert!(parse_json_bounded(br#"{"a":1,"a":2}"#, &limits, "dup").is_err());
        assert!(parse_json_bounded(br#"{"nested":{"k":1,"k":2}}"#, &limits, "dup").is_err());
        assert!(parse_json_bounded(br#"{"x":1.5}"#, &limits, "float").is_err());
        assert!(parse_json_bounded(br#"{"x":1e0}"#, &limits, "exp").is_err());
        assert!(parse_json_bounded(br#"{} extra"#, &limits, "trailing").is_err());
    }

    #[test]
    fn integer_bounds_and_non_ascii_keys() -> Result<()> {
        let limits = JsonLimits {
            max_bytes: 4096,
            max_depth: 16,
            max_items: 64,
            max_string_bytes: 256,
        };
        let exact_max: i64 = 9_007_199_254_740_991;
        let exact_min: i64 = -9_007_199_254_740_991;

        // Bounded parser accepts full i64/u64 range; canonical_json enforces I-JSON exactness.
        let wide = format!(
            r#"{{"min":{},"max":{},"u64_max":{}}}"#,
            i64::MIN,
            i64::MAX,
            u64::MAX
        );
        let parsed = parse_json_bounded(wide.as_bytes(), &limits, "bounds")?;
        assert!(canonical_json(&parsed).is_err());

        let exact_ok = serde_json::json!({"min": exact_min, "max": exact_max});
        assert!(canonical_json(&exact_ok).is_ok());

        let above_max = serde_json::json!({"v": exact_max + 1});
        let below_min = serde_json::json!({"v": exact_min - 1});
        assert!(canonical_json(&above_max).is_err());
        assert!(canonical_json(&below_min).is_err());

        // Non-ASCII object member names are rejected by canonical_json; non-ASCII values are valid.
        let bad_key = serde_json::json!({"café": 1});
        assert!(canonical_json(&bad_key).is_err());
        let ok_value = serde_json::json!({"name": "café"});
        assert!(canonical_json(&ok_value).is_ok());
        Ok(())
    }

    #[test]
    fn placeholder_hashes_are_rejected_recursively() {
        let zeros = "0".repeat(64);
        let two_chars = "ab".repeat(32);
        let real_hash = "0123456789abcdef".repeat(4);

        assert!(reject_placeholder_hashes(&serde_json::json!(zeros), "").is_err());
        assert!(reject_placeholder_hashes(&serde_json::json!(two_chars), "").is_err());
        assert!(
            reject_placeholder_hashes(&serde_json::json!({"nested": [two_chars]}), "").is_err()
        );
        assert!(reject_placeholder_hashes(&serde_json::json!({"ok": real_hash}), "").is_ok());

        // Non-hex or non-64-char strings are not treated as placeholder SHA-256 digests.
        assert!(reject_placeholder_hashes(&serde_json::json!("z".repeat(64)), "").is_ok());
        assert!(reject_placeholder_hashes(&serde_json::json!("0".repeat(63)), "").is_ok());
        assert!(reject_placeholder_hashes(&serde_json::json!("0".repeat(65)), "").is_ok());
    }
}
