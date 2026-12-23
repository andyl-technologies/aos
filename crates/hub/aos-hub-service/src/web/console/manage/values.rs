//! Submitted form values and the units people type them in.
//!
//! [`Values`] is the one representation of a draft: it carries what the browser
//! submitted (or what a link prefilled) between editing, checking, review, and
//! apply. Durations and sizes travel as an amount plus a unit so nobody has to
//! convert days to seconds or gibibytes to bytes by hand:
//!
//! ```text
//! lifetime=90&lifetime__unit=86400     90 days
//! quota=500&quota__unit=1073741824     500 GiB
//! ```

use std::collections::BTreeMap;

/// Suffix of the hidden companion input that carries a quantity's unit.
pub(crate) const UNIT_SUFFIX: &str = "__unit";

/// Ordered multi-value form data.
#[derive(Clone, Debug, Default)]
pub(crate) struct Values {
    fields: BTreeMap<String, Vec<String>>,
    submitted: bool,
}

impl Values {
    /// Parses an `application/x-www-form-urlencoded` request body.
    pub(crate) fn from_body(body: &[u8]) -> Self {
        Self {
            submitted: true,
            ..Self::from_encoded(body)
        }
    }

    /// Parses a query string, whose entries prefill an unsubmitted form.
    pub(crate) fn from_query(query: &str) -> Self {
        Self::from_encoded(query.as_bytes())
    }

    fn from_encoded(encoded: &[u8]) -> Self {
        let mut fields = BTreeMap::<String, Vec<String>>::new();
        for (name, value) in url::form_urlencoded::parse(encoded) {
            fields
                .entry(name.into_owned())
                .or_default()
                .push(value.into_owned());
        }
        Self {
            fields,
            submitted: false,
        }
    }

    /// Returns whether a person submitted these values, rather than a link.
    ///
    /// An unchecked box is absent from a submission, so absence means "off"
    /// only when this is true.
    pub(crate) fn submitted(&self) -> bool {
        self.submitted
    }

    /// Returns whether the named field is present, even when it is blank.
    pub(crate) fn contains(&self, name: &str) -> bool {
        self.fields.contains_key(name)
    }

    /// Returns the first value exactly as typed, or an empty string.
    pub(crate) fn raw(&self, name: &str) -> &str {
        self.fields
            .get(name)
            .and_then(|values| values.first())
            .map_or("", String::as_str)
    }

    /// Returns the first value without surrounding whitespace.
    pub(crate) fn get(&self, name: &str) -> &str {
        self.raw(name).trim()
    }

    /// Returns the trimmed value, or `None` when it is blank.
    pub(crate) fn optional(&self, name: &str) -> Option<String> {
        let value = self.get(name);
        (!value.is_empty()).then(|| value.to_string())
    }

    /// Returns every non-blank value of a repeated field.
    pub(crate) fn list(&self, name: &str) -> Vec<String> {
        self.fields
            .get(name)
            .into_iter()
            .flatten()
            .map(|value| value.trim())
            .filter(|value| !value.is_empty())
            .map(str::to_string)
            .collect()
    }

    /// Splits a multi-line field into its non-blank, trimmed lines.
    pub(crate) fn lines(&self, name: &str) -> Vec<String> {
        self.raw(name)
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .map(str::to_string)
            .collect()
    }

    /// Returns whether a checkbox or switch is on.
    pub(crate) fn flag(&self, name: &str) -> bool {
        matches!(self.get(name), "on" | "true" | "1" | "yes")
    }

    /// Parses a whole number; `None` when blank or malformed.
    pub(crate) fn integer(&self, name: &str) -> Option<i64> {
        self.get(name).parse().ok()
    }

    /// Returns a quantity in its base unit (seconds or bytes).
    ///
    /// `None` means blank, malformed, negative, or too large to represent.
    pub(crate) fn quantity(&self, name: &str) -> Option<i64> {
        let amount = self.integer(name).filter(|amount| *amount >= 0)?;
        let unit = self
            .integer(&format!("{name}{UNIT_SUFFIX}"))
            .filter(|unit| *unit > 0)
            .unwrap_or(1);
        amount.checked_mul(unit)
    }

    /// Replaces a field with one value.
    pub(crate) fn set(&mut self, name: &str, value: impl Into<String>) {
        self.fields.insert(name.to_string(), vec![value.into()]);
    }

    /// Iterates over every submitted pair, for carrying a draft forward.
    pub(crate) fn pairs(&self) -> impl Iterator<Item = (&str, &str)> {
        self.fields.iter().flat_map(|(name, values)| {
            values
                .iter()
                .map(move |value| (name.as_str(), value.as_str()))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quantities_use_their_unit_and_reject_overflow() {
        let values =
            Values::from_body(b"ttl=90&ttl__unit=86400&big=9223372036854775807&big__unit=2&neg=-1");
        assert_eq!(values.quantity("ttl"), Some(7_776_000));
        assert_eq!(values.quantity("big"), None);
        assert_eq!(values.quantity("neg"), None);
        assert_eq!(values.quantity("missing"), None);
    }

    #[test]
    fn repeated_and_multiline_fields_drop_blanks() {
        let values = Values::from_body(b"p=read&p=&p=publish&keys=a%0D%0A%0D%0A+b+");
        assert_eq!(values.list("p"), ["read", "publish"]);
        assert_eq!(values.lines("keys"), ["a", "b"]);
    }

    #[test]
    fn only_a_body_counts_as_a_submission() {
        assert!(!Values::from_query("name=x").submitted());
        assert!(Values::from_body(b"").submitted());
    }
}
