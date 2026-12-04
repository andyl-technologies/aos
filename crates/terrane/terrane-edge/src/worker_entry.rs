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
//! Var (optional):    TERRANE_S3_REGION            (default "auto")
//! Var (optional):    TERRANE_S3_PATH_STYLE        ("true" / "false", default "true")
//! Secret/Var:        TERRANE_S3_ACCESS_KEY_ID     (R2/S3 access key ID)
//! Secret/Var:        TERRANE_S3_SECRET_ACCESS_KEY (R2/S3 secret access key)
//! Secret/Var (opt):  TERRANE_S3_SESSION_TOKEN     (optional STS session token)
//! ```

use js_sys::{Array, Date, Function, Object, Promise, Reflect, Uint8Array};
use terrane_authz::KEY_SIZE;
use terrane_wire::route::ByteRange;
use wasm_bindgen::{JsCast, JsValue};
use wasm_bindgen_futures::JsFuture;
use worker::{Context, Env, Headers, Request, Response, Result as WorkerResult};

use crate::error::EdgeError;
use crate::runtime::{EdgeBucketReader, EdgeHttpRequest, EdgeRuntime, EdgeRuntimeConfig};
use crate::sigv4::SigV4Config;

const TERRANE_BUCKET_BINDING: &str = "TERRANE_BUCKET";
const VAR_HOME_GATEWAY: &str = "TERRANE_HOME_GATEWAY";
const VAR_ISSUERS: &str = "TERRANE_ISSUERS";
const VAR_S3_ENDPOINT: &str = "TERRANE_S3_ENDPOINT";
const VAR_S3_BUCKET: &str = "TERRANE_S3_BUCKET";
const VAR_S3_REGION: &str = "TERRANE_S3_REGION";
const VAR_S3_PATH_STYLE: &str = "TERRANE_S3_PATH_STYLE";
const SECRET_S3_ACCESS_KEY_ID: &str = "TERRANE_S3_ACCESS_KEY_ID";
const SECRET_S3_SECRET_ACCESS_KEY: &str = "TERRANE_S3_SECRET_ACCESS_KEY";
const SECRET_S3_SESSION_TOKEN: &str = "TERRANE_S3_SESSION_TOKEN";

/// Read-only R2 bucket adapter backed by the raw JavaScript `R2Bucket` handle.
///
/// Calls `bucket.get(key)` and `bucket.list(options)` directly via `js_sys` to
/// avoid `worker` 0.8's option-builder serialization of unset `undefined` keys
/// (which causes workerd/R2 to reject calls with internal error `10001`).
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

        Ok(Some(Uint8Array::new(&buffer).to_vec()))
    }

    async fn list_prefix(&self, prefix: &str) -> Result<Vec<String>, EdgeError> {
        let list_fn: Function = Reflect::get(&self.bucket, &JsValue::from_str("list"))
            .map_err(|err| bucket_err(format!("R2 list {prefix}: lookup method: {err:?}")))?
            .dyn_into()
            .map_err(|err| bucket_err(format!("R2 list {prefix}: not a function: {err:?}")))?;

        let mut keys = Vec::new();
        let mut cursor: Option<String> = None;

        loop {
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
                Some(next) if !next.is_empty() => cursor = Some(next),
                _ => break,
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

fn parse_issuers(raw: &str) -> WorkerResult<Vec<Vec<u8>>> {
    let mut issuers = Vec::new();
    for entry in raw.split(',') {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            continue;
        }
        let decoded = hex::decode(trimmed).map_err(|err| {
            worker::Error::RustError(format!("invalid hex in `{VAR_ISSUERS}`: {err}"))
        })?;
        if decoded.len() != KEY_SIZE {
            return Err(worker::Error::RustError(format!(
                "issuer key in `{VAR_ISSUERS}` must be {KEY_SIZE} bytes, got {}",
                decoded.len()
            )));
        }
        issuers.push(decoded);
    }
    Ok(issuers)
}

fn build_config(env: &Env) -> WorkerResult<EdgeRuntimeConfig> {
    let home_gateway = required_var(env, VAR_HOME_GATEWAY)?;
    let issuers_raw = required_var(env, VAR_ISSUERS)?;
    let issuers = parse_issuers(&issuers_raw)?;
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

    Ok(EdgeRuntimeConfig::new(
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
    ))
}

/// Extracts the exact raw path + optional `?query` bytes from a full HTTP URL
/// without performing WHATWG path normalization.
fn extract_raw_target(raw_url: &str) -> Vec<u8> {
    let after_scheme = raw_url
        .find("://")
        .map_or(raw_url, |idx| &raw_url[idx + 3..]);
    match after_scheme.find('/') {
        Some(slash) => after_scheme.as_bytes()[slash..].to_vec(),
        None => b"/".to_vec(),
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

/// Cloudflare Worker HTTP `fetch` entrypoint serving the five read-only
/// Terrane edge routes from R2.
#[worker::event(fetch, respond_with_errors)]
async fn fetch(mut req: Request, env: Env, _ctx: Context) -> WorkerResult<Response> {
    let config = build_config(&env)?;
    let bucket = env.bucket(TERRANE_BUCKET_BINDING)?;
    let adapter = WorkerR2Bucket {
        bucket: bucket.as_ref().clone(),
    };
    let runtime = EdgeRuntime::new(config, adapter);

    let raw_target = extract_raw_target(&req.inner().url());
    let method = req.method().to_string().into_bytes();
    let req_headers = req.headers();
    let authorization = req_headers.get("authorization")?.map(String::into_bytes);
    let terrane_proof = req_headers.get("terrane-proof")?.map(String::into_bytes);
    let if_none_match = req_headers.get("if-none-match")?.map(String::into_bytes);
    let range = req_headers
        .get("range")?
        .and_then(|val| ByteRange::parse_http_header(val.as_bytes()));
    let body = req.bytes().await?;

    let edge_req = EdgeHttpRequest {
        method,
        raw_target,
        authorization,
        terrane_proof,
        if_none_match,
        range,
        body,
    };

    let now = current_unix_secs();
    let edge_resp = runtime
        .handle(now, &edge_req)
        .await
        .map_err(|err| worker::Error::RustError(err.to_string()))?;

    let mut resp = Response::from_bytes(edge_resp.body)?.with_status(edge_resp.status);
    let headers = Headers::new();
    for (name, value) in &edge_resp.headers {
        headers.set(name, value)?;
    }
    resp = resp.with_headers(headers);
    Ok(resp)
}
