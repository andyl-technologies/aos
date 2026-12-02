//! Conditional single-request R2 writes of inline pointers and checksum reads.
//!
//! The binding's `onlyIf` option makes the write conditional on the
//! destination identity Native last committed, and its `sha256` option makes
//! R2 refuse a body whose digest differs. R2 returns `null`, rather than an
//! error, when the condition fails; nothing is written in that case.
//!
//! ```text
//! Absent       put(key, bytes, { onlyIf: { etagDoesNotMatch: "*" }, sha256 })
//! Match(etag)  put(key, bytes, { onlyIf: { etagMatches: "<unquoted>" }, sha256 })
//! ```
//!
//! `etagDoesNotMatch: "*"` is R2's `If-None-Match: *`: the binding parses `*`
//! as a wildcard that matches every present object, and a missing object
//! passes. R2Conditional takes the unquoted SDK ETag; receipts keep the quoted
//! strong HTTP form returned by [`super::identity`].

use aos_hub_db::direct_upload::*;
use js_sys::{Object, Reflect};
use wasm_bindgen::{JsCast as _, JsValue};

use super::{bucket, identity, invoke_await_checked_observed, refused, set, ObjectReceipt};
use crate::direct_upload::provider_capacity::{self, Class};
use crate::direct_upload::sdk_observation::Context;

/// Provider result of one conditional write.
pub(crate) enum ConditionalPut {
    /// R2 applied the write and acknowledged this object.
    Applied(ObjectReceipt),
    /// R2 definitively refused the condition; nothing was written.
    PreconditionFailed,
    /// The write was dispatched but no complete acknowledgement was observed.
    Unknown,
}

/// Destination identity and its retained provider SHA-256 checksum.
pub(crate) struct ChecksummedHead {
    /// Strong identity of the present object.
    pub(crate) object: ObjectReceipt,
    /// Lowercase hexadecimal SHA-256 R2 verified at upload, when one was supplied.
    pub(crate) sha256: Option<String>,
}

/// Reserves the one ordinary foreground provider slot of a conditional write.
///
/// The caller acquires it before journaling the write as pending, so a
/// capacity refusal leaves no pending record behind.
///
/// # Errors
/// Returns the `check` error or a capacity refusal.
pub(crate) async fn reserve<F: Fn() -> anyhow::Result<()>>(
    check: &F,
) -> anyhow::Result<provider_capacity::Permit> {
    provider_capacity::acquire_class_checked(1, Class::Foreground, check).await
}

/// Writes `bytes` to `key` only if the destination matches `condition`.
///
/// `capacity` is the slot from [`reserve`]; it stays owned until the
/// response is handled, so a dispatched request is always counted against
/// the configured pool. `before_dispatch` runs immediately before the request.
///
/// # Errors
/// Returns an error only when the write was refused before dispatch: a
/// cutoff refusal or a malformed option. Any failure after dispatch is
/// reported as [`ConditionalPut::Unknown`].
pub(crate) async fn put<F: Fn() -> anyhow::Result<()>>(
    env: &worker::Env,
    capacity: provider_capacity::Permit,
    key: &str,
    bytes: &[u8],
    condition: &DirectInlineCondition,
    sha256: &str,
    before_dispatch: F,
) -> anyhow::Result<ConditionalPut> {
    let only_if = Object::new();
    match condition {
        DirectInlineCondition::Absent {} => {
            set(&only_if, "etagDoesNotMatch", &JsValue::from_str("*"))?
        }
        DirectInlineCondition::Match { etag } => set(
            &only_if,
            "etagMatches",
            &JsValue::from_str(etag.trim_matches('"')),
        )?,
    }
    let options = Object::new();
    set(&options, "onlyIf", &only_if)?;
    set(&options, "sha256", &JsValue::from_str(sha256))?;
    let bucket = bucket(env)?;

    // The slot is held across the cutoff check and the whole request.
    let _capacity = capacity;
    before_dispatch()?;

    let acknowledged = super::invoke_await_unmetered_observed(
        &bucket,
        "put",
        &[
            JsValue::from_str(key),
            js_sys::Uint8Array::from(bytes).into(),
            options.into(),
        ],
        Context::configured(env, key, None),
    )
    .await;
    Ok(match acknowledged {
        Ok(object) if object.is_null() => ConditionalPut::PreconditionFailed,
        Ok(object) => match identity(&object) {
            Ok(receipt) if receipt.byte_size.get() == bytes.len() as u64 => {
                ConditionalPut::Applied(receipt)
            }
            _ => ConditionalPut::Unknown,
        },
        Err(_) => ConditionalPut::Unknown,
    })
}

/// Reads the destination identity and its provider SHA-256 checksum.
///
/// # Errors
/// Returns an error for a failed request or a malformed acknowledgement.
pub(crate) async fn head(env: &worker::Env, key: &str) -> anyhow::Result<Option<ChecksummedHead>> {
    let object = invoke_await_checked_observed(
        &bucket(env)?,
        "head",
        &[JsValue::from_str(key)],
        Context::configured(env, key, None),
        || Ok(()),
    )
    .await?;
    if object.is_null() || object.is_undefined() {
        return Ok(None);
    }

    let checksums =
        Reflect::get(&object, &JsValue::from_str("checksums")).map_err(|_| refused())?;
    let sha256 = if checksums.is_null() || checksums.is_undefined() {
        None
    } else {
        let value =
            Reflect::get(&checksums, &JsValue::from_str("sha256")).map_err(|_| refused())?;
        if value.is_undefined() || value.is_null() {
            None
        } else {
            let buffer = value
                .dyn_into::<js_sys::ArrayBuffer>()
                .map_err(|_| refused())?;
            Some(hex::encode(js_sys::Uint8Array::new(&buffer).to_vec()))
        }
    };

    Ok(Some(ChecksummedHead {
        object: identity(&object)?,
        sha256,
    }))
}
