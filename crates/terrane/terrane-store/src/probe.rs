//! Startup conditional-write capability probe (`Terrane.Store.probe` / `probeStore`).
//!
//! Before opening a store for writing, Terrane runs a 7-step probe on a fresh
//! per-invocation `PROBE/<nonce>` key with two distinct payloads `a != b`
//! (ensuring content-hashed ETags such as S3 MD5 differ across the swap):
//!
//! 1. `create(key, a)` -> must return `Created(t)` (on `Taken`, fail immediately
//!    to `ReadOnly` and NEVER delete `key`).
//! 2. `create(key, b)` -> must return `Taken`.
//! 3. `get(key)` -> must return `Some(a, t)`.
//! 4. `swap(key, wrong_tag, b)` -> must return `Mismatch`.
//! 5. `swap(key, t, b)` -> must return `Swapped(u)` with `u != t`.
//! 6. `swap(key, t, a)` -> must return `Mismatch`.
//! 7. `get(key)` -> must return `Some(b, u)`.
//!
//! Only when step 1 created `key` does the probe delete `key` before returning.

use bytes::Bytes;
use terrane_format::keys::{NONCE_BYTES, StoreKey};

use crate::backend::ObjectStore;
use crate::error::StoreError;
use crate::model::{CreateOutcome, OpenMode, SwapOutcome};

/// First default probe payload (distinct bytes and MD5 from [`PROBE_PAYLOAD_B`]).
pub const PROBE_PAYLOAD_A: &[u8] = b"terrane-probe-payload-alpha-v1";

/// Second default probe payload (distinct bytes and MD5 from [`PROBE_PAYLOAD_A`]).
pub const PROBE_PAYLOAD_B: &[u8] = b"terrane-probe-payload-bravo-v1";

fn flip_one_hex_char(raw: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    let idx = bytes.iter().position(u8::is_ascii_hexdigit)?;
    let mut out = raw.as_bytes().to_vec();
    out[idx] = if out[idx] == b'0' { b'1' } else { b'0' };
    String::from_utf8(out).ok()
}

fn make_wrong_tag(tag: &str) -> String {
    if let Ok(num) = tag.parse::<u64>() {
        return num.wrapping_add(1).to_string();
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

    if let Some(flipped) = flip_one_hex_char(tag) {
        return flipped;
    }

    if tag == "0" {
        "1".to_owned()
    } else {
        "0".to_owned()
    }
}

/// Runs the 7-step conditional-write probe against `backend` on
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

/// Runs the 7-step conditional-write probe with explicit payloads `a` and `b`.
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

    // Step 1: create(key, a) must return Created(t). If Taken, NEVER delete key!
    let t = match backend.create(&key, a.clone()).await? {
        CreateOutcome::Created { etag, .. } => etag,
        CreateOutcome::Taken => return Ok(OpenMode::ReadOnly),
    };

    // Steps 2..7: run all remaining checks and always clean up our own probe key.
    let step_result = run_probe_steps(backend, &key, &t, &a, &b).await;

    // Best-effort cleanup if steps errored, or propagate delete error if steps succeeded.
    let delete_result = backend.delete(&key).await;

    let passed = step_result?;
    let _ = delete_result?;

    Ok(if passed {
        OpenMode::ReadWrite
    } else {
        OpenMode::ReadOnly
    })
}

async fn run_probe_steps<B: ObjectStore>(
    backend: &B,
    key: &str,
    t: &str,
    a: &Bytes,
    b: &Bytes,
) -> Result<bool, StoreError> {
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

    let passed = match r5 {
        SwapOutcome::Swapped { etag: u, .. } => {
            u != t
                && matches!(r2, CreateOutcome::Taken)
                && r3
                    .as_ref()
                    .is_some_and(|got| got.value == *a && got.etag == t)
                && matches!(r4, SwapOutcome::Mismatch)
                && matches!(r6, SwapOutcome::Mismatch)
                && r7
                    .as_ref()
                    .is_some_and(|got| got.value == *b && got.etag == u)
        }
        SwapOutcome::Mismatch => false,
    };

    Ok(passed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn make_wrong_tag_preserves_valid_quoted_md5_etag_format() {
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
        let blake3_gen = "abcdef0123456789-1";
        let wrong_b3 = make_wrong_tag(blake3_gen);
        assert_ne!(wrong_b3, blake3_gen);
    }
}
