//! Startup conditional-write capability probes (`Terrane.Store.probe`,
//! `probeCreateOnly`, and `probeCreateSwap`).
//!
//! # Full 11-step `readWrite` probe (`probe_store`)
//!
//! Runs on a fresh per-invocation `PROBE/<nonce>` key with distinct payloads
//! `a != b`:
//!
//! 1. `create(key, a)` -> must return `Created(t)` (on `Taken`, fail immediately
//!    to `ReadOnly` and NEVER delete `key`).
//! 2. `create(key, b)` -> must return `Taken`.
//! 3. `get(key)` -> must return `Some(a, t)`.
//! 4. `swap(key, wrong_tag, b)` -> must return `Mismatch`.
//! 5. `swap(key, t, b)` -> must return `Swapped(u)` with `u != t`.
//! 6. `swap(key, t, a)` -> must return `Mismatch`.
//! 7. `get(key)` -> must return `Some(b, u)`.
//! 8. `delete(key)` -> must succeed (`deleted`).
//! 9. `get(key)` -> must return `None` (`absent`).
//! 10. `swap(key, deleted_tag, a)` -> must return `Mismatch` (catching stores
//!     that allow `If-Match` on an absent key or resurrect a deleted tag).
//! 11. `get(key)` -> must return `None` (`absent`).
//!
//! # 3-step `createOnly` probe (`probe_create_only`)
//!
//! Tests `create(key, a) -> Created(t)`, `create(key, b) -> Taken`, and
//! `get(key) -> Some(a, t)` without requiring `swap` or `delete`.
//!
//! # 9-step `createSwap` probe (`probe_create_swap`)
//!
//! Tests absent-key `swap(key, "1", b) -> Mismatch` and `get(key) -> None`,
//! followed by steps 1..=7 of the full probe, NEVER issuing `delete`.
//! Uses `"1"` (never `"0"`) as the absent-key swap tag so GCS
//! `x-goog-if-generation-match: 0` cannot create an object on swap.

use bytes::Bytes;
use terrane_format::keys::{NONCE_BYTES, StoreKey, probe_prefix_valid, scoped_probe_key};

use crate::backend::ObjectStore;
use crate::error::StoreError;
use crate::model::{CreateOutcome, OpenMode, SwapOutcome};

/// First default probe payload (distinct bytes and MD5 from [`PROBE_PAYLOAD_B`]).
pub const PROBE_PAYLOAD_A: &[u8] = b"terrane-probe-payload-alpha-v1";

/// Second default probe payload (distinct bytes and MD5 from [`PROBE_PAYLOAD_A`]).
pub const PROBE_PAYLOAD_B: &[u8] = b"terrane-probe-payload-bravo-v1";

/// Non-zero sentinel tag used when testing conditional `swap` against an absent
/// key in `probe_create_swap`.
///
/// Using `"1"` rather than `"0"` avoids GCS XML API's
/// `x-goog-if-generation-match: 0` create-if-absent semantic.
pub const ABSENT_SWAP_PROBE_TAG: &str = "1";

fn flip_one_hex_char(raw: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    let idx = bytes.iter().position(u8::is_ascii_hexdigit)?;
    let mut out = raw.as_bytes().to_vec();
    out[idx] = if out[idx] == b'0' { b'1' } else { b'0' };
    String::from_utf8(out).ok()
}

fn make_wrong_tag(tag: &str) -> String {
    if let Ok(num) = tag.parse::<u64>() {
        let next = num.wrapping_add(1);
        return if next == 0 {
            "1".to_owned()
        } else {
            next.to_string()
        };
    }

    if let Some(inner) = tag.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        if let Some(flipped) = flip_one_hex_char(inner) {
            return format!("\"{flipped}\"");
        }
        let fallback = "00000000000000000000000000000000";
        if inner == fallback {
            return "\"10000000000000000000000000000000\"".to_owned();
        }
        return format!("\"{fallback}\"");
    }

    if let Some(flipped) = flip_one_hex_char(tag)
        && flipped != "0"
    {
        return flipped;
    }

    if tag == "1" {
        "2".to_owned()
    } else {
        "1".to_owned()
    }
}

/// Runs the 11-step conditional-write probe against `backend` on
/// `StoreKey::Probe(nonce)` with the default distinct payloads.
///
/// Returns [`OpenMode::ReadWrite`] if every check passes, or
/// [`OpenMode::ReadOnly`] if any check fails (including if `PROBE/<nonce>`
/// already existed).
///
/// # Errors
///
/// Returns [`StoreError`] on underlying transport or I/O failures.
pub async fn probe_store<B: ObjectStore>(
    backend: &B,
    nonce: [u8; NONCE_BYTES],
) -> Result<OpenMode, StoreError> {
    probe_store_with_payloads(
        backend,
        nonce,
        Bytes::from_static(PROBE_PAYLOAD_A),
        Bytes::from_static(PROBE_PAYLOAD_B),
    )
    .await
}

/// Runs the 11-step conditional-write probe on `StoreKey::Probe(nonce)` with
/// explicit payloads `a` and `b`.
///
/// If `a == b`, returns [`OpenMode::ReadOnly`] immediately without touching
/// `backend` (`Terrane.Store.probe_requires_distinct`).
///
/// # Errors
///
/// Returns [`StoreError`] on underlying transport or I/O failures.
pub async fn probe_store_with_payloads<B: ObjectStore>(
    backend: &B,
    nonce: [u8; NONCE_BYTES],
    a: Bytes,
    b: Bytes,
) -> Result<OpenMode, StoreError> {
    if a == b {
        return Ok(OpenMode::ReadOnly);
    }

    let key = StoreKey::Probe(nonce).render()?;
    probe_key_with_payloads(backend, &key, a, b).await
}

/// Runs the 11-step conditional-write probe on an explicit probe `key`.
///
/// # Errors
///
/// Returns [`StoreError`] on underlying transport or I/O failures.
pub async fn probe_key_with_payloads<B: ObjectStore>(
    backend: &B,
    key: &str,
    a: Bytes,
    b: Bytes,
) -> Result<OpenMode, StoreError> {
    if a == b {
        return Ok(OpenMode::ReadOnly);
    }

    // Step 1: create(key, a) must return Created(t). If Taken, NEVER delete key!
    let t = match backend.create(key, a.clone()).await? {
        CreateOutcome::Created { etag, .. } => etag,
        CreateOutcome::Taken => return Ok(OpenMode::ReadOnly),
    };

    // Steps 2..=7: conditional create, get, wrong-tag swap, good swap, stale swap, get.
    let step_result = run_core_probe_steps(backend, key, &t, &a, &b).await;

    // Step 8: always attempt to clean up our own probe key.
    let delete_result = backend.delete(key).await;

    let (core_passed, deleted_tag) = match step_result {
        Ok(res) => res,
        Err(err) => {
            let _ = delete_result;
            return Err(err);
        }
    };

    // If delete failed with an error, fail closed to ReadOnly rather than opening RW.
    let delete_ok = delete_result.is_ok();
    if !delete_ok {
        return Ok(OpenMode::ReadOnly);
    }

    // Step 9: follow-up GET after DELETE must return None (absent).
    let r9 = backend.get(key).await?;
    // Step 10: swap on the now-absent key using the pre-delete tag must return Mismatch.
    let r10 = backend.swap(key, &deleted_tag, a).await?;
    // Step 11: final GET must still return None (absent).
    let r11 = backend.get(key).await?;

    let passed =
        core_passed && r9.is_none() && matches!(r10, SwapOutcome::Mismatch) && r11.is_none();

    Ok(if passed {
        OpenMode::ReadWrite
    } else {
        OpenMode::ReadOnly
    })
}

async fn run_core_probe_steps<B: ObjectStore>(
    backend: &B,
    key: &str,
    t: &str,
    a: &Bytes,
    b: &Bytes,
) -> Result<(bool, String), StoreError> {
    // Step 2: second create must be refused with Taken.
    let r2 = backend.create(key, b.clone()).await?;
    // Step 3: get must return (a, t).
    let r3 = backend.get(key).await?;
    // Step 4: swap with a wrong tag must be refused with Mismatch.
    let wrong = make_wrong_tag(t);
    let r4 = backend.swap(key, &wrong, b.clone()).await?;
    // Step 5: swap with the right tag t must succeed with u != t.
    let r5 = backend.swap(key, t, b.clone()).await?;
    // Step 6: swap again with the now-stale tag t must be refused with Mismatch.
    let r6 = backend.swap(key, t, a.clone()).await?;
    // Step 7: get must return (b, u).
    let r7 = backend.get(key).await?;

    let (passed, deleted_tag) = match r5 {
        SwapOutcome::Swapped { etag: u, .. } => {
            let ok = u != t
                && matches!(r2, CreateOutcome::Taken)
                && r3
                    .as_ref()
                    .is_some_and(|got| got.value == *a && got.etag == t)
                && matches!(r4, SwapOutcome::Mismatch)
                && matches!(r6, SwapOutcome::Mismatch)
                && r7
                    .as_ref()
                    .is_some_and(|got| got.value == *b && got.etag == u);
            (ok, u)
        }
        SwapOutcome::Mismatch => (false, t.to_owned()),
    };

    Ok((passed, deleted_tag))
}

/// Runs the 3-step `createOnly` probe (`Terrane.Store.ScopedStore.probeCreateOnly`)
/// against `backend` on `<prefix>PROBE/<nonce>` using the default payloads.
///
/// Returns [`OpenMode::CreateOnly`] if all 3 checks pass, or
/// [`OpenMode::ReadOnly`] if `prefix` is invalid or any check fails.
/// Never issues `swap` or `delete`.
///
/// # Errors
///
/// Returns [`StoreError`] on underlying transport or I/O failures.
pub async fn probe_create_only<B: ObjectStore>(
    backend: &B,
    prefix: &str,
    nonce: [u8; NONCE_BYTES],
) -> Result<OpenMode, StoreError> {
    probe_create_only_with_payloads(
        backend,
        prefix,
        nonce,
        Bytes::from_static(PROBE_PAYLOAD_A),
        Bytes::from_static(PROBE_PAYLOAD_B),
    )
    .await
}

/// Runs the 3-step `createOnly` probe on `<prefix>PROBE/<nonce>` with explicit
/// payloads `a` and `b`.
///
/// # Errors
///
/// Returns [`StoreError`] on underlying transport or I/O failures.
pub async fn probe_create_only_with_payloads<B: ObjectStore>(
    backend: &B,
    prefix: &str,
    nonce: [u8; NONCE_BYTES],
    a: Bytes,
    b: Bytes,
) -> Result<OpenMode, StoreError> {
    if !probe_prefix_valid(prefix.as_bytes()) {
        return Ok(OpenMode::ReadOnly);
    }
    let key = scoped_probe_key(prefix, &nonce);
    probe_create_only_key(backend, &key, a, b).await
}

/// Runs the 3-step `createOnly` probe on an explicit probe `key`.
///
/// # Errors
///
/// Returns [`StoreError`] on underlying transport or I/O failures.
pub async fn probe_create_only_key<B: ObjectStore>(
    backend: &B,
    key: &str,
    a: Bytes,
    b: Bytes,
) -> Result<OpenMode, StoreError> {
    if a == b {
        return Ok(OpenMode::ReadOnly);
    }

    // Step 1: create(key, a) -> Created(t).
    let t = match backend.create(key, a.clone()).await? {
        CreateOutcome::Created { etag, .. } => etag,
        CreateOutcome::Taken => return Ok(OpenMode::ReadOnly),
    };

    // Step 2: create(key, b) -> Taken.
    let r2 = backend.create(key, b).await?;
    // Step 3: get(key) -> Some(a, t).
    let r3 = backend.get(key).await?;

    let passed = matches!(r2, CreateOutcome::Taken)
        && r3
            .as_ref()
            .is_some_and(|got| got.value == a && got.etag == t);

    Ok(if passed {
        OpenMode::CreateOnly
    } else {
        OpenMode::ReadOnly
    })
}

/// Runs the 9-step `createSwap` probe (`Terrane.Store.ScopedStore.probeCreateSwap`)
/// against `backend` on `<prefix>PROBE/<nonce>` using the default payloads.
///
/// Returns [`OpenMode::CreateSwap`] if all 9 checks pass, or
/// [`OpenMode::ReadOnly`] if `prefix` is invalid or any check fails.
/// Never issues `delete`.
///
/// # Errors
///
/// Returns [`StoreError`] on underlying transport or I/O failures.
pub async fn probe_create_swap<B: ObjectStore>(
    backend: &B,
    prefix: &str,
    nonce: [u8; NONCE_BYTES],
) -> Result<OpenMode, StoreError> {
    probe_create_swap_with_payloads(
        backend,
        prefix,
        nonce,
        Bytes::from_static(PROBE_PAYLOAD_A),
        Bytes::from_static(PROBE_PAYLOAD_B),
    )
    .await
}

/// Runs the 9-step `createSwap` probe on `<prefix>PROBE/<nonce>` with explicit
/// payloads `a` and `b`.
///
/// # Errors
///
/// Returns [`StoreError`] on underlying transport or I/O failures.
pub async fn probe_create_swap_with_payloads<B: ObjectStore>(
    backend: &B,
    prefix: &str,
    nonce: [u8; NONCE_BYTES],
    a: Bytes,
    b: Bytes,
) -> Result<OpenMode, StoreError> {
    if !probe_prefix_valid(prefix.as_bytes()) {
        return Ok(OpenMode::ReadOnly);
    }
    let key = scoped_probe_key(prefix, &nonce);
    probe_create_swap_key(backend, &key, a, b).await
}

/// Runs the 9-step `createSwap` probe on an explicit probe `key`.
///
/// Never issues `DELETE`. Uses [`ABSENT_SWAP_PROBE_TAG`] (`"1"`, never `"0"`)
/// for the initial absent-key swap check so GCS `x-goog-if-generation-match: 0`
/// cannot create an object on swap.
///
/// # Errors
///
/// Returns [`StoreError`] on underlying transport or I/O failures.
pub async fn probe_create_swap_key<B: ObjectStore>(
    backend: &B,
    key: &str,
    a: Bytes,
    b: Bytes,
) -> Result<OpenMode, StoreError> {
    if a == b {
        return Ok(OpenMode::ReadOnly);
    }

    // Step 1: swap on absent key must return Mismatch (never create!).
    let r0 = backend.swap(key, ABSENT_SWAP_PROBE_TAG, b.clone()).await?;
    // Step 2: key must still be absent.
    let r0_get = backend.get(key).await?;
    // Step 3: create(key, a) -> Created(t).
    let t = match backend.create(key, a.clone()).await? {
        CreateOutcome::Created { etag, .. } => etag,
        CreateOutcome::Taken => return Ok(OpenMode::ReadOnly),
    };

    // Steps 4..=9: identical to core steps 2..=7, with NO delete.
    let (core_passed, _) = run_core_probe_steps(backend, key, &t, &a, &b).await?;
    let passed = matches!(r0, SwapOutcome::Mismatch) && r0_get.is_none() && core_passed;

    Ok(if passed {
        OpenMode::CreateSwap
    } else {
        OpenMode::ReadOnly
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn make_wrong_tag_preserves_valid_quoted_md5_etag_format_and_avoids_zero() {
        let md5_etag = "\"d41d8cd98f00b204e9800998ecf8427e\"";
        let wrong = make_wrong_tag(md5_etag);
        assert_ne!(wrong, md5_etag);
        assert!(wrong.starts_with('"') && wrong.ends_with('"'));
        let inner = &wrong[1..wrong.len() - 1];
        assert_eq!(inner.len(), 32);
        assert!(
            inner
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        );

        let zero_etag = "\"00000000000000000000000000000000\"";
        let wrong_zero = make_wrong_tag(zero_etag);
        assert_ne!(wrong_zero, zero_etag);
        assert_eq!(wrong_zero, "\"10000000000000000000000000000000\"");

        assert_eq!(make_wrong_tag("42"), "43");
        assert_eq!(make_wrong_tag(&u64::MAX.to_string()), "1");
        assert_ne!(make_wrong_tag("1"), "0");
        assert_ne!(make_wrong_tag("0"), "0");
        let blake3_gen = "abcdef0123456789-1";
        let wrong_b3 = make_wrong_tag(blake3_gen);
        assert_ne!(wrong_b3, blake3_gen);
    }
}
