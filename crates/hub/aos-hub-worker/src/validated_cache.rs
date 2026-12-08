//! Per-isolate reuse of results validated from byte-identical installed input.
//!
//! Each cache holds one entry: the last key that validated successfully and
//! its result. A key must cover every input of the validation, such as the
//! installed bytes and the trust pins they are checked against. Validation
//! that also depends on the clock caches only its time-independent result;
//! callers repeat the time window check on every use. Refusals are never
//! retained, so the next call validates the same input again.

use anyhow::Result;

/// The last result validated from exactly one key.
pub(crate) type ValidatedCache<K, T> = std::cell::RefCell<Option<(K, T)>>;

/// Reuses a result already validated from an identical key.
///
/// The isolate repeats `validate` only when the key differs from the last
/// one that succeeded. Use a cheaply cloned `T`, such as an `Rc`, for large
/// validated documents.
///
/// # Errors
/// Returns the unchanged validation error for a key that is not cached.
pub(crate) fn reuse_validated<K: PartialEq, T: Clone>(
    cache: &'static std::thread::LocalKey<ValidatedCache<K, T>>,
    key: K,
    validate: impl FnOnce(&K) -> Result<T>,
) -> Result<T> {
    let cached = cache.with(|cache| {
        cache
            .borrow()
            .as_ref()
            .filter(|(validated, _)| *validated == key)
            .map(|(_, value)| value.clone())
    });
    if let Some(value) = cached {
        return Ok(value);
    }

    let value = validate(&key)?;
    cache.with(|cache| *cache.borrow_mut() = Some((key, value.clone())));
    Ok(value)
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};

    use anyhow::ensure;

    use super::*;

    thread_local! {
        static CACHE: ValidatedCache<String, u32> = const { RefCell::new(None) };
    }

    #[test]
    fn identical_bytes_reuse_validation_and_changed_or_refused_bytes_do_not() {
        let parses = Cell::new(0);
        let parse = |raw: &String| {
            parses.set(parses.get() + 1);
            ensure!(raw != "refused", "refused configuration");
            Ok(u32::try_from(raw.len())?)
        };

        assert_eq!(reuse_validated(&CACHE, "first".into(), parse).unwrap(), 5);
        assert_eq!(reuse_validated(&CACHE, "first".into(), parse).unwrap(), 5);
        assert_eq!(parses.get(), 1);

        assert_eq!(reuse_validated(&CACHE, "second!".into(), parse).unwrap(), 7);
        assert_eq!(parses.get(), 2);

        // A refusal is never retained, so the same bytes are checked again.
        assert!(reuse_validated(&CACHE, "refused".into(), parse).is_err());
        assert!(reuse_validated(&CACHE, "refused".into(), parse).is_err());
        assert_eq!(parses.get(), 4);
        assert_eq!(reuse_validated(&CACHE, "second!".into(), parse).unwrap(), 7);
    }
}
