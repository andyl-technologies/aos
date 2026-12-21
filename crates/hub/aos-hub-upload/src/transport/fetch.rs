//! Browser requests with bounded replies and typed upload addresses.
//!
//! Control messages use Fetch. File bodies that pass through the Hub use
//! XMLHttpRequest, the only browser interface that reports bytes sent.

use std::cell::RefCell;
use std::rc::Rc;

use futures::channel::oneshot;
use wasm_bindgen::JsCast as _;
use wasm_bindgen::closure::Closure;

use super::TransportError;

const SESSION_TOKEN_PATH: &str = "/-/auth/session-token";

pub(super) fn current_browser_route() -> String {
    web_sys::window()
        .and_then(|window| window.location().pathname().ok())
        .unwrap_or_else(|| "/".to_string())
}

pub(super) fn browser_origin() -> Result<String, TransportError> {
    web_sys::window()
        .and_then(|window| window.location().origin().ok())
        .filter(|origin| !origin.is_empty())
        .ok_or(TransportError::SessionExpired)
}

async fn fetch_text(
    method: &str,
    url: &str,
    headers: &[(&str, &str)],
    body: Option<&wasm_bindgen::JsValue>,
) -> Result<(u16, String, Option<String>), TransportError> {
    use wasm_bindgen_futures::JsFuture;

    let init = web_sys::RequestInit::new();
    init.set_method(method);
    if let Some(body) = body {
        init.set_body(body);
    }
    let request = web_sys::Request::new_with_str_and_init(url, &init)
        .map_err(|error| TransportError::Request(format!("{error:?}")))?;
    for (name, value) in headers {
        request
            .headers()
            .set(name, value)
            .map_err(|error| TransportError::Request(format!("{error:?}")))?;
    }
    let window = web_sys::window()
        .ok_or_else(|| TransportError::Request("browser window unavailable".into()))?;
    let response = JsFuture::from(window.fetch_with_request(&request))
        .await
        .map_err(|_| TransportError::Unreachable)?
        .dyn_into::<web_sys::Response>()
        .map_err(|_| TransportError::Response("invalid fetch response".into()))?;
    let status = response.status();
    let retry_after = response.headers().get("retry-after").ok().flatten();
    let text_promise = response
        .text()
        .map_err(|error| TransportError::Response(format!("{error:?}")))?;
    let body = JsFuture::from(text_promise)
        .await
        .map_err(|error| TransportError::Response(format!("{error:?}")))?
        .as_string()
        .unwrap_or_default();
    Ok((status, body, retry_after))
}

pub(super) async fn exchange_browser_session(
    csrf: &str,
    route: &str,
) -> Result<aos_hub_api::BrowserSessionTokenResponse, TransportError> {
    let empty = wasm_bindgen::JsValue::from_str("");
    let (status, body, retry_after) = fetch_text(
        "POST",
        SESSION_TOKEN_PATH,
        &[
            ("x-aos-csrf", csrf),
            ("x-aos-console-route", route),
            ("accept", "application/json"),
        ],
        Some(&empty),
    )
    .await?;
    if !(200..300).contains(&status) {
        return Err(TransportError::Http {
            status,
            detail: crate::hub_reply::parse_connect_error_detail(&body, retry_after.as_deref()),
        });
    }
    let session: aos_hub_api::BrowserSessionTokenResponse =
        serde_json::from_str(&body).map_err(|error| TransportError::Json(error.to_string()))?;
    if session.access_token.is_empty()
        || session.token_type != "Bearer"
        || session.expires_in <= 0
        || session.principal.is_none()
    {
        return Err(TransportError::InvalidSession);
    }
    Ok(session)
}

pub(super) async fn send_connect(
    path: &str,
    bearer: &str,
    body: &str,
) -> Result<(u16, String, Option<String>), TransportError> {
    let auth = format!("Bearer {bearer}");
    let body_js = wasm_bindgen::JsValue::from_str(body);
    fetch_text(
        "POST",
        path,
        &[
            ("authorization", &auth),
            (
                aos_hub_api::CONNECT_PROTOCOL_VERSION_HEADER,
                aos_hub_api::CONNECT_PROTOCOL_VERSION,
            ),
            ("content-type", "application/json"),
            ("accept", "application/json"),
        ],
        Some(&body_js),
    )
    .await
}

pub(super) async fn send_direct_connect(
    path: &str,
    bearer: &str,
    body: &[u8],
) -> Result<(u16, Vec<u8>, Option<String>), TransportError> {
    send_bounded_connect(
        path,
        bearer,
        body,
        aos_hub_api::direct_upload::MAX_DIRECT_CONTROL_BYTES,
    )
    .await
}

pub(super) async fn send_bounded_connect(
    path: &str,
    bearer: &str,
    body: &[u8],
    maximum_response_bytes: usize,
) -> Result<(u16, Vec<u8>, Option<String>), TransportError> {
    use wasm_bindgen_futures::JsFuture;
    let init = web_sys::RequestInit::new();
    init.set_method("POST");
    init.set_credentials(web_sys::RequestCredentials::SameOrigin);
    init.set_redirect(web_sys::RequestRedirect::Error);
    init.set_mode(web_sys::RequestMode::SameOrigin);
    let bytes = js_sys::Uint8Array::from(body);
    init.set_body(bytes.as_ref());
    let request = web_sys::Request::new_with_str_and_init(path, &init).map_err(|_| {
        TransportError::DirectUpload("The browser could not construct the upload control")
    })?;
    for (name, value) in [
        ("authorization", format!("Bearer {bearer}")),
        ("content-type", "application/json".into()),
        ("accept", "application/json".into()),
        (
            aos_hub_api::CONNECT_PROTOCOL_VERSION_HEADER,
            aos_hub_api::CONNECT_PROTOCOL_VERSION.into(),
        ),
    ] {
        request.headers().set(name, &value).map_err(|_| {
            TransportError::DirectUpload("The browser could not construct the upload control")
        })?;
    }
    let response = JsFuture::from(
        web_sys::window()
            .ok_or(TransportError::DirectUpload(
                "The browser fetch runtime is unavailable",
            ))?
            .fetch_with_request(&request),
    )
    .await
    .map_err(|_| TransportError::ControlUnknown)?
    .dyn_into::<web_sys::Response>()
    .map_err(|_| TransportError::DirectUpload("The upload control response was invalid"))?;
    let status = response.status();
    let retry_after = response.headers().get("retry-after").ok().flatten();
    let stream = response.body().ok_or(TransportError::DirectUpload(
        "The upload control response omitted its bounded body",
    ))?;
    let reader = stream
        .get_reader()
        .dyn_into::<web_sys::ReadableStreamDefaultReader>()
        .map_err(|_| {
            TransportError::DirectUpload("The browser could not read the upload control")
        })?;
    let mut reader = DirectResponseReader {
        reader,
        complete: false,
    };
    let mut output = Vec::new();
    loop {
        let result = JsFuture::from(reader.reader.read()).await.map_err(|_| {
            TransportError::DirectUpload("The upload control response could not be read")
        })?;
        if js_sys::Reflect::get(&result, &"done".into())
            .ok()
            .and_then(|value| value.as_bool())
            == Some(true)
        {
            break;
        }
        let value = js_sys::Reflect::get(&result, &"value".into())
            .map_err(|_| TransportError::DirectUpload("The upload control response was invalid"))?;
        if !value.is_instance_of::<js_sys::Uint8Array>() {
            let _ = reader.reader.cancel();
            return Err(TransportError::DirectUpload(
                "The upload control response was invalid",
            ));
        }
        // Convert the existing view without copying an attacker-sized chunk
        // before its declared length has passed the aggregate byte bound.
        let chunk: js_sys::Uint8Array = value.unchecked_into();
        if output
            .len()
            .checked_add(chunk.length() as usize)
            .is_none_or(|size| size > maximum_response_bytes)
        {
            let _ = reader.reader.cancel();
            return Err(TransportError::DirectUpload(
                "The upload control response exceeds its byte limit",
            ));
        }
        output.extend(chunk.to_vec());
    }
    reader.complete = true;
    Ok((status, output, retry_after))
}

// Cancel the browser-owned Fetch before its enclosing transfer releases the
// aggregate permit. This requests local cancellation, not remote settlement.
pub(super) struct ProviderFetchAbort(pub(super) web_sys::AbortController);

impl ProviderFetchAbort {
    pub(super) fn new() -> Result<Self, TransportError> {
        web_sys::AbortController::new().map(Self).map_err(|_| {
            TransportError::DirectUpload("The browser could not retain upload cancellation")
        })
    }
}

impl Drop for ProviderFetchAbort {
    fn drop(&mut self) {
        self.0.abort();
    }
}

struct DirectResponseReader {
    reader: web_sys::ReadableStreamDefaultReader,
    complete: bool,
}

impl Drop for DirectResponseReader {
    fn drop(&mut self) {
        if !self.complete {
            let _ = self.reader.cancel();
        }
        self.reader.release_lock();
    }
}

/// Where a server-issued cache upload address points.
pub(super) struct CacheUploadRoute {
    /// The Hub receives the bytes itself, so the request carries the bearer.
    pub same_origin: bool,
    /// The reply is a receipt for one part.
    pub expects_part: bool,
}

pub(super) fn validate_cache_upload_url(
    upload_url: &str,
) -> Result<CacheUploadRoute, TransportError> {
    let origin = browser_origin().map_err(|_| TransportError::InvalidUploadUrl)?;
    crate::hub_reply::validate_cache_upload_url_against_origin(upload_url, &origin)
        .map(|(same_origin, expects_part)| CacheUploadRoute {
            same_origin,
            expects_part,
        })
        .map_err(|_| TransportError::InvalidUploadUrl)
}

pub(super) fn validate_publication_upload_url(upload_url: &str) -> Result<(), TransportError> {
    let parsed = web_sys::Url::new(upload_url).map_err(|_| TransportError::InvalidUploadUrl)?;
    let origin = web_sys::window()
        .and_then(|window| window.location().origin().ok())
        .ok_or(TransportError::InvalidUploadUrl)?;
    let prefix = "/aos.hub.v1.PublishService/UploadObject/";
    let path = parsed.pathname();
    let suffix = path.strip_prefix(prefix).unwrap_or_default();
    let mut segments = suffix.split('/');
    let publication_id = segments.next().unwrap_or_default();
    let object_id = segments.next().unwrap_or_default();
    if parsed.origin() != origin
        || publication_id.is_empty()
        || !publication_id.bytes().all(|byte| byte.is_ascii_hexdigit())
        || object_id
            .parse::<i64>()
            .ok()
            .filter(|value| *value > 0)
            .is_none()
        || segments.next().is_some()
        || !parsed.search().is_empty()
        || !parsed.hash().is_empty()
        || !parsed.username().is_empty()
        || !parsed.password().is_empty()
    {
        return Err(TransportError::InvalidUploadUrl);
    }
    Ok(())
}

pub(super) fn parsed_bytes_error_detail(
    bytes: &[u8],
    retry_after: Option<&str>,
    fallback: &'static str,
) -> String {
    let raw = String::from_utf8_lossy(bytes);
    if raw.trim().is_empty() {
        fallback.to_string()
    } else {
        crate::hub_reply::parse_connect_error_detail(&raw, retry_after)
    }
}

/// Returns a local capability preflight time without asserting server qualification.
///
/// # Errors
/// Returns an error if the browser clock is nonfinite or outside its integer bound.
pub(crate) fn direct_browser_now() -> Result<u64, String> {
    let seconds = (js_sys::Date::now() / 1000.0).floor();
    if !seconds.is_finite() || seconds < 0.0 || seconds > u64::MAX as f64 {
        return Err("The browser clock cannot validate an upload capability".into());
    }
    // This is a local client preflight, never a server clock qualification or
    // provider settlement assertion. The provider separately enforces expiry.
    Ok(seconds as u64)
}

/// One reply to a file upload: status, text and `Retry-After`.
type UploadReply = (u16, String, Option<String>);

/// Aborts the request when its transfer is paused, and drops the handlers.
struct FileRequest {
    request: web_sys::XmlHttpRequest,
    _finished: Closure<dyn FnMut()>,
    _progress: Closure<dyn FnMut(web_sys::ProgressEvent)>,
}

impl Drop for FileRequest {
    fn drop(&mut self) {
        self.request.set_onloadend(None);
        if let Ok(upload) = self.request.upload() {
            upload.set_onprogress(None);
        }
        // Harmless after completion, and stops the body when paused.
        let _ = self.request.abort();
    }
}

/// Sends file bytes with `PUT` and reports how many have left the browser.
///
/// The bearer is present only for the Hub's own typed upload routes.
pub(super) async fn send_file(
    url: &str,
    bearer: Option<&str>,
    body: &web_sys::Blob,
    sent: &Rc<dyn Fn(u64)>,
) -> Result<UploadReply, TransportError> {
    let invalid = |_| TransportError::Request("the browser could not start the upload".into());
    let request = web_sys::XmlHttpRequest::new().map_err(invalid)?;
    request.open("PUT", url).map_err(invalid)?;
    request
        .set_request_header("content-type", "application/octet-stream")
        .map_err(invalid)?;
    if let Some(bearer) = bearer {
        request
            .set_request_header("authorization", &format!("Bearer {bearer}"))
            .map_err(invalid)?;
    }

    let (sender, receiver) = oneshot::channel();
    let sender = RefCell::new(Some(sender));
    let finished = Closure::<dyn FnMut()>::new(move || {
        if let Some(sender) = sender.borrow_mut().take() {
            let _ = sender.send(());
        }
    });
    let reported = Rc::clone(sent);
    let progress =
        Closure::<dyn FnMut(web_sys::ProgressEvent)>::new(move |event: web_sys::ProgressEvent| {
            reported(event.loaded() as u64)
        });
    request.set_onloadend(Some(finished.as_ref().unchecked_ref()));
    request
        .upload()
        .map_err(invalid)?
        .set_onprogress(Some(progress.as_ref().unchecked_ref()));
    let request = FileRequest {
        request,
        _finished: finished,
        _progress: progress,
    };

    request
        .request
        .send_with_opt_blob(Some(body))
        .map_err(invalid)?;
    receiver.await.map_err(|_| TransportError::Unreachable)?;

    // A request that never received a reply reports status zero. A gateway
    // that found nobody behind it is the same situation: wait and send again.
    let status = request.request.status().unwrap_or(0);
    if matches!(status, 0 | 502..=504) {
        return Err(TransportError::Unreachable);
    }
    let text = request.request.response_text().ok().flatten();
    let retry_after = request
        .request
        .get_response_header("retry-after")
        .ok()
        .flatten();
    Ok((status, text.unwrap_or_default(), retry_after))
}
