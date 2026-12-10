//! Bounded decoding for untrusted JSON contract documents.

use std::io::{self, Write};

use anyhow::{Result, bail};
use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::json;

/// Closed resource limits applied before a JSON contract is accepted.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct JsonLimits {
    /// Maximum encoded document size in bytes.
    pub max_bytes: usize,
    /// Maximum nesting depth, counting the root value as depth one.
    pub max_depth: usize,
    /// Maximum total number of array elements and object members.
    pub max_items: usize,
    /// Maximum UTF-8 byte length of a string value or object member name.
    pub max_string_bytes: usize,
}

/// Counts serialized bytes and fails before a configured limit is exceeded.
///
/// Serializers can inspect [`Self::exceeded`] to distinguish an intentional
/// size-limit failure from another encoding error. [`Self::written`] reports
/// only bytes accepted before that failure.
pub struct BoundedWriter {
    remaining: u64,
    message: &'static str,
    exceeded: bool,
    written: u64,
}

impl BoundedWriter {
    /// Creates an empty byte counter with the supplied overflow message.
    #[must_use]
    pub const fn new(limit: u64, message: &'static str) -> Self {
        Self {
            remaining: limit,
            message,
            exceeded: false,
            written: 0,
        }
    }

    /// Reports whether a write was rejected for exceeding the byte limit.
    #[must_use]
    pub const fn exceeded(&self) -> bool {
        self.exceeded
    }

    /// Reports the number of bytes accepted by this writer.
    #[must_use]
    pub const fn written(&self) -> u64 {
        self.written
    }
}

impl Write for BoundedWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let byte_count = bytes.len() as u64;
        if byte_count > self.remaining {
            self.exceeded = true;
            return Err(io::Error::other(self.message));
        }

        self.remaining -= byte_count;
        self.written += byte_count;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl JsonLimits {
    /// Checks an existing JSON value without cloning or serializing it.
    ///
    /// # Errors
    /// Returns an error when nesting, collection, or string limits are exceeded.
    /// The encoded byte limit is checked separately by decoding or a bounded writer.
    pub fn check_value(&self, value: &Value, label: &str) -> Result<()> {
        let mut items = 0;
        validate_value(value, self, 1, &mut items, label)
    }

    /// Validates encoded byte length and structural limits while parsing one
    /// strict JSON value.
    ///
    /// # Errors
    ///
    /// Returns an error when `bytes` exceeds [`Self::max_bytes`], any
    /// structural limit is exceeded, or the JSON is malformed, ambiguous, or
    /// contains floating-point numbers.
    pub fn parse_value(&self, bytes: &[u8], label: &str) -> Result<Value> {
        if bytes.len() > self.max_bytes {
            bail!("{label} exceeds the {} byte limit", self.max_bytes);
        }

        json::parse_json_bounded(bytes, self, label)
    }

    /// Validates and decodes one strict JSON document.
    ///
    /// # Errors
    ///
    /// Returns an error when an encoded or structural limit is exceeded, the
    /// JSON is ambiguous, or the value does not satisfy `T`'s schema.
    pub fn decode<T>(&self, bytes: &[u8], label: &str) -> Result<T>
    where
        T: DeserializeOwned,
    {
        let value = self.parse_value(bytes, label)?;
        serde_json::from_value(value)
            .map_err(|error| anyhow::anyhow!("invalid {label} schema: {error}"))
    }
}

fn validate_value(
    value: &Value,
    limits: &JsonLimits,
    depth: usize,
    items: &mut usize,
    label: &str,
) -> Result<()> {
    if depth > limits.max_depth {
        bail!(
            "{label} exceeds the nesting depth limit of {}",
            limits.max_depth
        );
    }

    match value {
        Value::String(text) => validate_string(text, limits, label),
        Value::Array(values) => {
            add_items(items, values.len(), limits, label)?;
            for child in values {
                validate_value(child, limits, depth + 1, items, label)?;
            }
            Ok(())
        }
        Value::Object(object) => {
            add_items(items, object.len(), limits, label)?;
            for (name, child) in object {
                validate_string(name, limits, label)?;
                validate_value(child, limits, depth + 1, items, label)?;
            }
            Ok(())
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => Ok(()),
    }
}

fn validate_string(text: &str, limits: &JsonLimits, label: &str) -> Result<()> {
    if text.len() > limits.max_string_bytes {
        bail!(
            "{label} contains a string exceeding the {} byte limit",
            limits.max_string_bytes
        );
    }
    Ok(())
}

fn add_items(items: &mut usize, additional: usize, limits: &JsonLimits, label: &str) -> Result<()> {
    *items = items
        .checked_add(additional)
        .ok_or_else(|| anyhow::anyhow!("{label} item count overflow"))?;
    if *items > limits.max_items {
        bail!("{label} exceeds the item limit of {}", limits.max_items);
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use serde::Deserialize;

    use super::*;

    const LIMITS: JsonLimits = JsonLimits {
        max_bytes: 64,
        max_depth: 3,
        max_items: 3,
        max_string_bytes: 8,
    };

    #[derive(Debug, Deserialize, PartialEq)]
    #[serde(deny_unknown_fields)]
    struct Fixture {
        value: String,
    }

    #[test]
    fn accepts_values_inside_every_limit() -> Result<()> {
        let decoded: Fixture = LIMITS.decode(br#"{"value":"current"}"#, "fixture")?;
        assert_eq!(
            decoded,
            Fixture {
                value: "current".to_string()
            }
        );
        Ok(())
    }

    #[test]
    fn rejects_each_resource_boundary() {
        assert!(LIMITS.decode::<Value>(&[b' '; 65], "fixture").is_err());
        assert!(LIMITS.decode::<Value>(br#"[[[[]]]]"#, "fixture").is_err());
        assert!(LIMITS.decode::<Value>(br#"[1,2,3,4]"#, "fixture").is_err());
        assert!(
            LIMITS
                .decode::<Value>(br#""123456789""#, "fixture")
                .is_err()
        );
    }

    #[test]
    fn retains_strict_and_closed_schema_behavior() {
        assert!(
            LIMITS
                .decode::<Value>(br#"{"a":1,"a":2}"#, "fixture")
                .is_err()
        );
        assert!(
            LIMITS
                .decode::<Fixture>(br#"{"value":"ok","extra":1}"#, "fixture")
                .is_err()
        );
    }

    #[test]
    fn bounded_writer_counts_only_accepted_bytes() {
        let mut writer = BoundedWriter::new(4, "test byte limit exceeded");

        assert_eq!(writer.write(b"test").unwrap(), 4);
        assert!(writer.write(b"!").is_err());
        assert!(writer.exceeded());
        assert_eq!(writer.written(), 4);
    }
}
