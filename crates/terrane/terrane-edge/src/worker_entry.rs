//! Cloudflare Worker WASM entrypoint (`#[worker::event(fetch)]`) for
//! `terrane-edge`.
//!
//! Bridges incoming Workers `fetch` requests, the read-only R2 bucket binding
//! (`TERRANE_BUCKET`), and Wrangler configuration variables/secrets into the
//! runtime-neutral [`crate::runtime::EdgeRuntime`].
//!
//! # Wrangler bindings and variables
//!
//! ```text
//! R2 bucket binding: TERRANE_BUCKET
//! Var (required):    TERRANE_HOME_GATEWAY         (e.g. "https://terrane.example")
//! Var (required):    TERRANE_ISSUERS              (comma-separated 64-hex-char Ed25519 pubkeys)
//! Var (required):    TERRANE_S3_ENDPOINT          (e.g. "https://<acct>.r2.cloudflarestorage.com")
//! Var (required):    TERRANE_S3_BUCKET            (R2/S3 bucket name for SigV4 signing)
//! Var (optional):    TERRANE_CATALOG_ID           (32-hex-char 16-byte store UUID)
//! Var (optional):    TERRANE_SNAPSHOT_KEYS        (comma-separated 64-hex-char Ed25519 pubkeys)
//! Var (optional):    TERRANE_TS_KEYS              (comma-separated 64-hex-char Ed25519 pubkeys)
//! Var (optional):    TERRANE_MIN_FRESHNESS        (positive decimal seconds ceiling)
//! Var (optional):    TERRANE_DEFAULT_SELECTOR     (unpadded base64url canonical CBOR Selector)
//! Var (optional):    TERRANE_QUORUM_RULES         (semicolon-separated `key=val:threshold:hex64,...`)
//! Var (optional):    TERRANE_S3_REGION            (default "auto")
//! Var (optional):    TERRANE_S3_PATH_STYLE        ("true" / "false", default "true")
//! Secret/Var:        TERRANE_S3_ACCESS_KEY_ID     (R2/S3 access key ID)
//! Secret/Var:        TERRANE_S3_SECRET_ACCESS_KEY (R2/S3 secret access key)
//! Secret/Var (opt):  TERRANE_S3_SESSION_TOKEN     (optional STS session token)
//! ```

use std::cell::RefCell;
use std::sync::Once;

use js_sys::{Array, Date, Function, Object, Promise, Reflect, Uint8Array};
use terrane_authz::{KEY_SIZE, parse_selector_header_bytes};
use terrane_catalog::{QuorumPolicy, Selector};
use terrane_format::records::{STORE_UUID_LEN, StoreRecord};
use terrane_wire::edge::PRIVATE_CACHE_CONTROL;
use terrane_wire::errors::Outcome;
use terrane_wire::route::{ByteRange, Method, Route, cut_target};
use wasm_bindgen::closure::Closure;
use wasm_bindgen::{JsCast, JsValue};
use wasm_bindgen_futures::JsFuture;
use worker::{Context, Env, Headers, Request, Response, Result as WorkerResult, console_error};

use crate::error::EdgeError;
use crate::runtime::{
    EdgeBucketReader, EdgeHttpRequest, EdgeRuntime, EdgeRuntimeConfig, format_http_date,
};
use crate::sigv4::SigV4Config;

/// Maximum request body size read on `POST /v1/<domain>/presign` (`64 KiB`).
const MAX_EDGE_REQUEST_BODY_BYTES: usize = 64 * 1024;

/// Maximum single R2 metadata/index/shard object size buffered in the 128 MiB
/// Worker isolate (`16 MiB`).
const MAX_R2_OBJECT_BYTES: usize = 16 * 1024 * 1024;

/// Maximum paginated R2 `list()` pages consumed per `list_prefix` call.
const MAX_R2_LIST_PAGES: usize = 64;

/// Maximum cumulative keys accumulated per `list_prefix` call.
const MAX_R2_LIST_KEYS: usize = 32_768;

static PANIC_HOOK_INIT: Once = Once::new();

fn install_panic_hook() {
    PANIC_HOOK_INIT.call_once(|| {
        std::panic::set_hook(Box::new(|info| {
            console_error!("terrane-edge panic: {info}");
        }));
    });
}

struct CachedIsolateConfig {
    fingerprint: String,
    config: EdgeRuntimeConfig,
    store_catalog_id: Option<Vec<u8>>,
}

thread_local! {
    static ISOLATE_CONFIG_CACHE: RefCell<Option<CachedIsolateConfig>> = const { RefCell::new(None) };
}

fn env_fingerprint(env: &Env) -> String {
    const VARS: &[&str] = &[
        VAR_HOME_GATEWAY,
        VAR_ISSUERS,
        VAR_CATALOG_ID,
        VAR_SNAPSHOT_KEYS,
        VAR_TS_KEYS,
        VAR_MIN_FRESHNESS,
        VAR_DEFAULT_SELECTOR,
        VAR_QUORUM_RULES,
        VAR_S3_ENDPOINT,
        VAR_S3_BUCKET,
        VAR_S3_REGION,
        VAR_S3_PATH_STYLE,
    ];
    let mut fp = String::new();
    for name in VARS {
        fp.push_str(name);
        fp.push('=');
        if let Ok(v) = env.var(name) {
            fp.push_str(&v.to_string());
        }
        fp.push('\n');
    }
    for secret in [
        SECRET_S3_ACCESS_KEY_ID,
        SECRET_S3_SECRET_ACCESS_KEY,
        SECRET_S3_SESSION_TOKEN,
    ] {
        fp.push_str(secret);
        fp.push('=');
        if let Ok(v) = env.secret(secret).or_else(|_| env.var(secret)) {
            let s = v.to_string();
            // Include only non-secret length + BLAKE3/SHA-256 hash in the fingerprint.
            use sha2::Digest as _;
            let digest = hex::encode(sha2::Sha256::digest(s.as_bytes()));
            fp.push_str(&digest);
        }
        fp.push('\n');
    }
    fp
}

fn get_or_build_config(env: &Env) -> WorkerResult<(String, EdgeRuntimeConfig)> {
    let fp = env_fingerprint(env);
    let cached = ISOLATE_CONFIG_CACHE.with(|cell| {
        let borrow = cell.borrow();
        borrow.as_ref().and_then(|entry| {
            if entry.fingerprint == fp {
                let mut cfg = entry.config.clone();
                if cfg.catalog_id.is_empty()
                    && let Some(ref cid) = entry.store_catalog_id
                {
                    cfg.catalog_id = cid.clone();
                }
                Some(cfg)
            } else {
                None
            }
        })
    });
    if let Some(cfg) = cached {
        return Ok((fp, cfg));
    }

    let cfg = build_config(env)?;
    ISOLATE_CONFIG_CACHE.with(|cell| {
        *cell.borrow_mut() = Some(CachedIsolateConfig {
            fingerprint: fp.clone(),
            config: cfg.clone(),
            store_catalog_id: None,
        });
    });
    Ok((fp, cfg))
}

fn cache_store_catalog_id(fingerprint: &str, catalog_id: Vec<u8>) {
    if catalog_id.is_empty() {
        return;
    }
    ISOLATE_CONFIG_CACHE.with(|cell| {
        if let Some(ref mut entry) = *cell.borrow_mut()
            && entry.fingerprint == fingerprint
            && entry.store_catalog_id.is_none()
        {
            entry.store_catalog_id = Some(catalog_id);
        }
    });
}

const TERRANE_BUCKET_BINDING: &str = "TERRANE_BUCKET";
const VAR_HOME_GATEWAY: &str = "TERRANE_HOME_GATEWAY";
const VAR_ISSUERS: &str = "TERRANE_ISSUERS";
const VAR_CATALOG_ID: &str = "TERRANE_CATALOG_ID";
const VAR_SNAPSHOT_KEYS: &str = "TERRANE_SNAPSHOT_KEYS";
const VAR_TS_KEYS: &str = "TERRANE_TS_KEYS";
const VAR_MIN_FRESHNESS: &str = "TERRANE_MIN_FRESHNESS";
const VAR_DEFAULT_SELECTOR: &str = "TERRANE_DEFAULT_SELECTOR";
const VAR_QUORUM_RULES: &str = "TERRANE_QUORUM_RULES";
const VAR_S3_ENDPOINT: &str = "TERRANE_S3_ENDPOINT";
const VAR_S3_BUCKET: &str = "TERRANE_S3_BUCKET";
const VAR_S3_REGION: &str = "TERRANE_S3_REGION";
const VAR_S3_PATH_STYLE: &str = "TERRANE_S3_PATH_STYLE";
const SECRET_S3_ACCESS_KEY_ID: &str = "TERRANE_S3_ACCESS_KEY_ID";
const SECRET_S3_SECRET_ACCESS_KEY: &str = "TERRANE_S3_SECRET_ACCESS_KEY";
const SECRET_S3_SESSION_TOKEN: &str = "TERRANE_S3_SESSION_TOKEN";

/// Read-only R2 bucket adapter backed by the raw JavaScript `R2Bucket` handle.
struct WorkerR2Bucket {
    bucket: JsValue,
}

impl EdgeBucketReader for WorkerR2Bucket {
    async fn get_object(&self, key: &str) -> Result<Option<Vec<u8>>, EdgeError> {
        let get_fn: Function = Reflect::get(&self.bucket, &JsValue::from_str("get"))
            .map_err(|err| bucket_err(format!("R2 get {key}: lookup method: {err:?}")))?
            .dyn_into()
            .map_err(|err| bucket_err(format!("R2 get {key}: not a function: {err:?}")))?;
        let promise: Promise = get_fn
            .call1(&self.bucket, &JsValue::from_str(key))
            .map_err(|err| bucket_err(format!("R2 get {key}: call: {err:?}")))?
            .dyn_into()
            .map_err(|err| bucket_err(format!("R2 get {key}: not a promise: {err:?}")))?;
        let object = JsFuture::from(promise)
            .await
            .map_err(|err| bucket_err(format!("R2 get {key}: {err:?}")))?;
        if object.is_null() || object.is_undefined() {
            return Ok(None);
        }

        // Reject oversized objects before buffering them into the 128 MiB isolate.
        if let Ok(size_val) = Reflect::get(&object, &JsValue::from_str("size"))
            && let Some(size_f64) = size_val.as_f64()
            && (!size_f64.is_finite() || size_f64 > MAX_R2_OBJECT_BYTES as f64)
        {
            return Err(bucket_err(format!(
                "R2 get {key}: object size {size_f64} exceeds {MAX_R2_OBJECT_BYTES} byte isolate cap"
            )));
        }

        let array_buffer_fn: Function = Reflect::get(&object, &JsValue::from_str("arrayBuffer"))
            .map_err(|err| bucket_err(format!("R2 get {key}: arrayBuffer lookup: {err:?}")))?
            .dyn_into()
            .map_err(|err| bucket_err(format!("R2 get {key}: arrayBuffer not fn: {err:?}")))?;
        let buf_promise: Promise = array_buffer_fn
            .call0(&object)
            .map_err(|err| bucket_err(format!("R2 get {key}: arrayBuffer call: {err:?}")))?
            .dyn_into()
            .map_err(|err| bucket_err(format!("R2 get {key}: arrayBuffer not promise: {err:?}")))?;
        let buffer = JsFuture::from(buf_promise)
            .await
            .map_err(|err| bucket_err(format!("R2 get {key}: read body: {err:?}")))?;

        let arr = Uint8Array::new(&buffer);
        if (arr.byte_length() as usize) > MAX_R2_OBJECT_BYTES {
            return Err(bucket_err(format!(
                "R2 get {key}: buffer length {} exceeds {MAX_R2_OBJECT_BYTES} byte isolate cap",
                arr.byte_length()
            )));
        }
        Ok(Some(arr.to_vec()))
    }

    async fn list_prefix(&self, prefix: &str) -> Result<Vec<String>, EdgeError> {
        let list_fn: Function = Reflect::get(&self.bucket, &JsValue::from_str("list"))
            .map_err(|err| bucket_err(format!("R2 list {prefix}: lookup method: {err:?}")))?
            .dyn_into()
            .map_err(|err| bucket_err(format!("R2 list {prefix}: not a function: {err:?}")))?;

        let mut keys = Vec::new();
        let mut cursor: Option<String> = None;
        let mut pages = 0usize;

        loop {
            pages += 1;
            if pages > MAX_R2_LIST_PAGES {
                return Err(bucket_err(format!(
                    "R2 list {prefix}: exceeded {MAX_R2_LIST_PAGES} page cap"
                )));
            }

            let options = Object::new();
            Reflect::set(
                &options,
                &JsValue::from_str("prefix"),
                &JsValue::from_str(prefix),
            )
            .map_err(|err| bucket_err(format!("R2 list {prefix}: set prefix: {err:?}")))?;
            if let Some(ref token) = cursor {
                Reflect::set(
                    &options,
                    &JsValue::from_str("cursor"),
                    &JsValue::from_str(token),
                )
                .map_err(|err| bucket_err(format!("R2 list {prefix}: set cursor: {err:?}")))?;
            }

            let promise: Promise = list_fn
                .call1(&self.bucket, &options)
                .map_err(|err| bucket_err(format!("R2 list {prefix}: call: {err:?}")))?
                .dyn_into()
                .map_err(|err| bucket_err(format!("R2 list {prefix}: not a promise: {err:?}")))?;
            let result = JsFuture::from(promise)
                .await
                .map_err(|err| bucket_err(format!("R2 list {prefix}: {err:?}")))?;

            let objects: Array = Reflect::get(&result, &JsValue::from_str("objects"))
                .map_err(|err| bucket_err(format!("R2 list {prefix}: objects: {err:?}")))?
                .dyn_into()
                .map_err(|err| {
                    bucket_err(format!("R2 list {prefix}: objects not array: {err:?}"))
                })?;
            for entry in objects.iter() {
                if let Some(key) = Reflect::get(&entry, &JsValue::from_str("key"))
                    .ok()
                    .and_then(|val| val.as_string())
                {
                    if keys.len() >= MAX_R2_LIST_KEYS {
                        return Err(bucket_err(format!(
                            "R2 list {prefix}: exceeded {MAX_R2_LIST_KEYS} key cap"
                        )));
                    }
                    keys.push(key);
                }
            }

            let truncated = Reflect::get(&result, &JsValue::from_str("truncated"))
                .ok()
                .is_some_and(|val| val.is_truthy());
            if !truncated {
                break;
            }
            let next_cursor = Reflect::get(&result, &JsValue::from_str("cursor"))
                .ok()
                .and_then(|val| val.as_string());
            match next_cursor {
                Some(next) if !next.is_empty() => {
                    if cursor.as_deref() == Some(next.as_str()) {
                        return Err(bucket_err(format!(
                            "R2 list {prefix}: truncated response repeated cursor `{next}`"
                        )));
                    }
                    cursor = Some(next);
                }
                _ => {
                    return Err(bucket_err(format!(
                        "R2 list {prefix}: truncated response missing or empty cursor"
                    )));
                }
            }
        }

        Ok(keys)
    }
}

fn bucket_err(detail: String) -> EdgeError {
    EdgeError::Bucket { detail }
}

fn required_var(env: &Env, name: &str) -> WorkerResult<String> {
    env.var(name)
        .map(|val| val.to_string())
        .map_err(|_| worker::Error::RustError(format!("missing required Worker var `{name}`")))
}

fn required_secret_or_var(env: &Env, name: &str) -> WorkerResult<String> {
    env.secret(name)
        .or_else(|_| env.var(name))
        .map(|val| val.to_string())
        .map_err(|_| worker::Error::RustError(format!("missing required Worker secret `{name}`")))
}

fn parse_key_list(var_name: &str, raw: &str) -> WorkerResult<Vec<Vec<u8>>> {
    let mut keys = Vec::new();
    for entry in raw.split(',') {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            continue;
        }
        let decoded = hex::decode(trimmed).map_err(|err| {
            worker::Error::RustError(format!("invalid hex in `{var_name}`: {err}"))
        })?;
        if decoded.len() != KEY_SIZE {
            return Err(worker::Error::RustError(format!(
                "key in `{var_name}` must be {KEY_SIZE} bytes, got {}",
                decoded.len()
            )));
        }
        keys.push(decoded);
    }
    Ok(keys)
}

fn build_config(env: &Env) -> WorkerResult<EdgeRuntimeConfig> {
    let home_gateway = required_var(env, VAR_HOME_GATEWAY)?;
    let issuers_raw = required_var(env, VAR_ISSUERS)?;
    let issuers = parse_key_list(VAR_ISSUERS, &issuers_raw)?;
    let endpoint = required_var(env, VAR_S3_ENDPOINT)?;
    let bucket = required_var(env, VAR_S3_BUCKET)?;
    let region = env
        .var(VAR_S3_REGION)
        .map(|val| val.to_string())
        .unwrap_or_else(|_| "auto".to_owned());
    let path_style = env
        .var(VAR_S3_PATH_STYLE)
        .map(|val| {
            let text = val.to_string();
            !text.eq_ignore_ascii_case("false") && text != "0"
        })
        .unwrap_or(true);
    let access_key_id = required_secret_or_var(env, SECRET_S3_ACCESS_KEY_ID)?;
    let secret_access_key = required_secret_or_var(env, SECRET_S3_SECRET_ACCESS_KEY)?;
    let session_token = env
        .secret(SECRET_S3_SESSION_TOKEN)
        .or_else(|_| env.var(SECRET_S3_SESSION_TOKEN))
        .ok()
        .map(|val| val.to_string())
        .filter(|val| !val.is_empty());

    let mut config = EdgeRuntimeConfig::new(
        home_gateway,
        issuers,
        SigV4Config {
            endpoint,
            bucket,
            region,
            access_key_id,
            secret_access_key,
            session_token,
            path_style,
        },
    );

    if let Ok(raw_cat_id) = env.var(VAR_CATALOG_ID) {
        let s = raw_cat_id.to_string();
        let trimmed = s.trim();
        if !trimmed.is_empty() {
            let decoded = hex::decode(trimmed).map_err(|err| {
                worker::Error::RustError(format!("invalid hex in `{VAR_CATALOG_ID}`: {err}"))
            })?;
            if decoded.len() != STORE_UUID_LEN {
                return Err(worker::Error::RustError(format!(
                    "`{VAR_CATALOG_ID}` must be {STORE_UUID_LEN} bytes, got {}",
                    decoded.len()
                )));
            }
            config.catalog_id = decoded;
        }
    }
    if let Ok(raw_snaps) = env.var(VAR_SNAPSHOT_KEYS) {
        config.snapshot_keys = parse_key_list(VAR_SNAPSHOT_KEYS, &raw_snaps.to_string())?;
    }
    if let Ok(raw_ts) = env.var(VAR_TS_KEYS) {
        config.ts_keys = parse_key_list(VAR_TS_KEYS, &raw_ts.to_string())?;
    }
    if let Ok(raw_fresh) = env.var(VAR_MIN_FRESHNESS) {
        let s = raw_fresh.to_string();
        let trimmed = s.trim();
        if !trimmed.is_empty() {
            let secs = trimmed.parse::<u64>().map_err(|err| {
                worker::Error::RustError(format!("invalid `{VAR_MIN_FRESHNESS}`: {err}"))
            })?;
            if secs == 0 {
                return Err(worker::Error::RustError(format!(
                    "`{VAR_MIN_FRESHNESS}` must be positive"
                )));
            }
            config.min_freshness = Some(secs);
        }
    }

    if let Ok(raw_sel) = env.var(VAR_DEFAULT_SELECTOR) {
        let s = raw_sel.to_string();
        let trimmed = s.trim();
        if !trimmed.is_empty() {
            let cbor_bytes = parse_selector_header_bytes(trimmed.as_bytes()).map_err(|err| {
                worker::Error::RustError(format!("invalid `{VAR_DEFAULT_SELECTOR}`: {err}"))
            })?;
            let sel = Selector::decode(&cbor_bytes).map_err(|err| {
                worker::Error::RustError(format!("invalid `{VAR_DEFAULT_SELECTOR}` CBOR: {err}"))
            })?;
            config.default_selector = sel;
        }
    }
    if let Ok(raw_rules) = env.var(VAR_QUORUM_RULES) {
        let s = raw_rules.to_string();
        for rule_raw in s.split(';') {
            let trimmed = rule_raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            let parts: Vec<&str> = trimmed.splitn(3, ':').collect();
            if parts.len() != 3 {
                return Err(worker::Error::RustError(format!(
                    "invalid `{VAR_QUORUM_RULES}` entry `{trimmed}` (expected key=value:threshold:hex64,...)"
                )));
            }
            let Some((k, v)) = parts[0].split_once('=') else {
                return Err(worker::Error::RustError(format!(
                    "invalid `{VAR_QUORUM_RULES}` label `{}` (expected key=value)",
                    parts[0]
                )));
            };
            let threshold = parts[1].trim().parse::<usize>().map_err(|err| {
                worker::Error::RustError(format!("invalid `{VAR_QUORUM_RULES}` threshold: {err}"))
            })?;
            let endorsers = parse_key_list(VAR_QUORUM_RULES, parts[2])?;
            config.policies.push(QuorumPolicy {
                label_key: k.trim().as_bytes().to_vec(),
                label_value: v.trim().as_bytes().to_vec(),
                authorized_endorsers: endorsers,
                threshold,
            });
        }
    }

    Ok(config)
}

fn extract_raw_target(raw_url: &str) -> Vec<u8> {
    let after_scheme = match raw_url.find("://") {
        Some(idx) if !raw_url[..idx].contains(['/', '?', '#']) => &raw_url[idx + 3..],
        _ => raw_url,
    };
    let Some(delim) = after_scheme.find(['/', '?', '#']) else {
        return b"/".to_vec();
    };
    let tail = &after_scheme[delim..];
    let without_fragment = match tail.find('#') {
        Some(hash) => &tail[..hash],
        None => tail,
    };
    if without_fragment.is_empty() {
        b"/".to_vec()
    } else if without_fragment.starts_with('?') {
        let mut out = Vec::with_capacity(1 + without_fragment.len());
        out.push(b'/');
        out.extend_from_slice(without_fragment.as_bytes());
        out
    } else {
        without_fragment.as_bytes().to_vec()
    }
}

fn raw_target_is_private(raw_target: &[u8]) -> bool {
    let (raw_path, _) = cut_target(raw_target);
    raw_path == b"/v1/private" || raw_path.starts_with(b"/v1/private/")
}

fn parse_content_length(raw: &str) -> Option<usize> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    trimmed.parse::<usize>().ok()
}

fn cbor_error_response(outcome: Outcome, is_private: bool, now: u64) -> WorkerResult<Response> {
    let headers = Headers::new();
    headers.set("Content-Type", "application/cbor")?;
    headers.set("Date", &format_http_date(now))?;
    if is_private {
        headers.set("Cache-Control", PRIVATE_CACHE_CONTROL)?;
    }
    if let Outcome::Unavailable(secs) = outcome {
        headers.set("Retry-After", &secs.to_string())?;
    }
    let body = outcome.encode_body().ok().flatten().unwrap_or_default();
    Ok(Response::from_bytes(body)?
        .with_status(outcome.status())
        .with_headers(headers))
}

enum BodyReadError {
    TooLarge,
    ReadFailed,
}

thread_local! {
    static SWALLOW_REJECTION: Closure<dyn FnMut(JsValue)> = Closure::new(|_err: JsValue| {});
}

fn cancel_stream_reader(reader: &JsValue) {
    if let Ok(cancel_val) = Reflect::get(reader, &JsValue::from_str("cancel"))
        && let Ok(cancel_fn) = cancel_val.dyn_into::<Function>()
        && let Ok(result) = cancel_fn.call0(reader)
        && let Ok(promise) = result.dyn_into::<Promise>()
    {
        // Attach a `.catch()` handler so a rejected `reader.cancel()` Promise
        // never escapes as an unhandled rejection in the Workers runtime.
        SWALLOW_REJECTION.with(|handler| {
            let _ = promise.catch(handler);
        });
    }
}

async fn read_body_bounded(req: &Request, max_bytes: usize) -> Result<Vec<u8>, BodyReadError> {
    let body = Reflect::get(req.inner(), &JsValue::from_str("body"))
        .map_err(|_| BodyReadError::ReadFailed)?;
    if body.is_null() || body.is_undefined() {
        return Ok(Vec::new());
    }

    let get_reader_fn: Function = Reflect::get(&body, &JsValue::from_str("getReader"))
        .map_err(|_| BodyReadError::ReadFailed)?
        .dyn_into()
        .map_err(|_| BodyReadError::ReadFailed)?;
    let reader = get_reader_fn
        .call0(&body)
        .map_err(|_| BodyReadError::ReadFailed)?;
    let read_fn: Function = Reflect::get(&reader, &JsValue::from_str("read"))
        .map_err(|_| BodyReadError::ReadFailed)?
        .dyn_into()
        .map_err(|_| BodyReadError::ReadFailed)?;

    let mut out = Vec::new();
    loop {
        let promise: Promise = read_fn
            .call0(&reader)
            .map_err(|_| BodyReadError::ReadFailed)?
            .dyn_into()
            .map_err(|_| BodyReadError::ReadFailed)?;
        let step = JsFuture::from(promise)
            .await
            .map_err(|_| BodyReadError::ReadFailed)?;
        let done = Reflect::get(&step, &JsValue::from_str("done"))
            .map_err(|_| BodyReadError::ReadFailed)?
            .is_truthy();
        if done {
            return Ok(out);
        }

        let value = Reflect::get(&step, &JsValue::from_str("value"))
            .map_err(|_| BodyReadError::ReadFailed)?;
        if value.is_null() || value.is_undefined() {
            continue;
        }
        let chunk: Uint8Array = value.dyn_into().map_err(|_| BodyReadError::ReadFailed)?;
        let chunk_len = chunk.byte_length() as usize;
        let Some(next_len) = out.len().checked_add(chunk_len) else {
            cancel_stream_reader(&reader);
            return Err(BodyReadError::TooLarge);
        };
        if next_len > max_bytes {
            cancel_stream_reader(&reader);
            return Err(BodyReadError::TooLarge);
        }
        let old_len = out.len();
        out.resize(next_len, 0);
        chunk.copy_to(&mut out[old_len..next_len]);
    }
}

fn current_unix_secs() -> u64 {
    let millis = Date::now();
    if millis.is_finite() && millis >= 0.0 {
        (millis as u64) / 1_000
    } else {
        0
    }
}

/// Cloudflare Worker HTTP `fetch` entrypoint serving the six read-only Terrane
/// edge routes from R2.
#[worker::event(fetch)]
async fn fetch(req: Request, env: Env, _ctx: Context) -> WorkerResult<Response> {
    install_panic_hook();
    let now = current_unix_secs();
    let raw_target = extract_raw_target(&req.inner().url());
    let is_private = raw_target_is_private(&raw_target);

    let (env_fp, mut config) = match get_or_build_config(&env) {
        Ok(pair) => pair,
        Err(err) => {
            console_error!("terrane-edge config error: {err}");
            return cbor_error_response(Outcome::Unavailable(5), is_private, now);
        }
    };
    let bucket = match env.bucket(TERRANE_BUCKET_BINDING) {
        Ok(b) => b,
        Err(err) => {
            console_error!(
                "terrane-edge missing R2 bucket binding `{TERRANE_BUCKET_BINDING}`: {err}"
            );
            return cbor_error_response(Outcome::Unavailable(5), is_private, now);
        }
    };
    let adapter = WorkerR2Bucket {
        bucket: bucket.as_ref().clone(),
    };
    if config.catalog_id.is_empty()
        && let Ok(Some(store_bytes)) = adapter.get_object("STORE").await
        && let Ok(record) = StoreRecord::decode(&store_bytes)
    {
        let cid = record.catalog_id().to_vec();
        cache_store_catalog_id(&env_fp, cid.clone());
        config.catalog_id = cid;
    }
    let runtime = EdgeRuntime::new(config, adapter);

    let method = req.method().to_string().into_bytes();
    let req_headers = req.headers();
    let authorization = match req_headers
        .get("authorization")
        .map(|v| v.map(String::into_bytes))
    {
        Ok(v) => v,
        Err(err) => {
            console_error!("terrane-edge failed reading Authorization header: {err}");
            return cbor_error_response(Outcome::Unavailable(5), is_private, now);
        }
    };
    let terrane_proof = match req_headers
        .get("terrane-proof")
        .map(|v| v.map(String::into_bytes))
    {
        Ok(v) => v,
        Err(err) => {
            console_error!("terrane-edge failed reading Terrane-Proof header: {err}");
            return cbor_error_response(Outcome::Unavailable(5), is_private, now);
        }
    };
    let terrane_selector = match req_headers
        .get("terrane-selector")
        .map(|v| v.map(String::into_bytes))
    {
        Ok(v) => v,
        Err(err) => {
            console_error!("terrane-edge failed reading Terrane-Selector header: {err}");
            return cbor_error_response(Outcome::Unavailable(5), is_private, now);
        }
    };
    let raw_range = match req_headers.get("range") {
        Ok(v) => v,
        Err(err) => {
            console_error!("terrane-edge failed reading Range header: {err}");
            return cbor_error_response(Outcome::Unavailable(5), is_private, now);
        }
    };
    let (range, invalid_range) = match raw_range {
        None => (None, false),
        Some(val) => match ByteRange::parse_http_header(val.as_bytes()) {
            Some(r) => (Some(r), false),
            None => (None, true),
        },
    };

    let needs_body = matches!(
        Method::parse(&method).and_then(|m| Route::parse_target(m, &raw_target)),
        Some(Route::Presign(_))
    );
    let body = if needs_body {
        let content_length_hdr = match req_headers.get("content-length") {
            Ok(v) => v,
            Err(err) => {
                console_error!("terrane-edge failed reading Content-Length header: {err}");
                return cbor_error_response(Outcome::Unavailable(5), is_private, now);
            }
        };
        if let Some(raw_len) = content_length_hdr {
            match parse_content_length(&raw_len) {
                Some(len) if len <= MAX_EDGE_REQUEST_BODY_BYTES => {}
                Some(_) => {
                    return cbor_error_response(Outcome::TooLarge, is_private, now);
                }
                None => {
                    return cbor_error_response(Outcome::Invalid, is_private, now);
                }
            }
        }
        match read_body_bounded(&req, MAX_EDGE_REQUEST_BODY_BYTES).await {
            Ok(bytes) => bytes,
            Err(BodyReadError::TooLarge) => {
                return cbor_error_response(Outcome::TooLarge, is_private, now);
            }
            Err(BodyReadError::ReadFailed) => {
                return cbor_error_response(Outcome::Invalid, is_private, now);
            }
        }
    } else {
        Vec::new()
    };

    let edge_req = EdgeHttpRequest {
        method,
        raw_target,
        authorization,
        terrane_proof,
        terrane_selector,
        range,
        invalid_range,
        body,
    };

    let edge_resp = match runtime.handle(now, &edge_req).await {
        Ok(resp) => resp,
        Err(err) => {
            console_error!("terrane-edge request handling failed: {err}");
            return cbor_error_response(Outcome::Unavailable(5), is_private, now);
        }
    };

    let mut resp = Response::from_bytes(edge_resp.body)?.with_status(edge_resp.status);
    let headers = Headers::new();
    for (name, value) in &edge_resp.headers {
        headers.set(name, value)?;
    }
    resp = resp.with_headers(headers);
    Ok(resp)
}
