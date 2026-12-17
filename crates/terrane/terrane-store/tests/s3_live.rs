//! Live loopback TCP integration tests exercising [`S3Store`] and
//! [`S3Config::for_gcs`] through [`TypedStore::open`] (the 7-step
//! conditional-write startup probe) and every [`ObjectStore`] primitive against
//! an in-process HTTP/1.1 S3-compatible server.

#![cfg(feature = "s3")]
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use bytes::Bytes;
use terrane_core::base::Digest;
use terrane_format::domain::Domain;
use terrane_format::keys::StoreKey;
use terrane_store::{
    CounterNonceSource, CreateOutcome, ObjectStore, OpenMode, S3Config, S3Credentials, S3Store,
    StoreError, SwapOutcome, TypedStore, format_http_date, parse_gs_url,
};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;
use tokio::task::JoinHandle;

/// Stored object entry inside the in-process S3-compatible mock server.
#[derive(Debug, Clone)]
struct StoredObject {
    body: Vec<u8>,
    etag: String,
    generation: u64,
    modified_secs: u64,
}

/// Shared state for the in-process S3-compatible HTTP server.
#[derive(Debug)]
struct MockS3State {
    bucket: String,
    enforce_conditions: bool,
    gcs_mode: bool,
    repeat_continuation_token: bool,
    omit_list_last_modified: bool,
    omit_object_last_modified: bool,
    /// When true, commit conditional PUTs on the server and return 503
    /// ServiceUnavailable to verify that `create`/`swap` do NOT automatically
    /// retry into a false 412 Taken/Mismatch.
    fail_put_503_after_commit: bool,
    /// When true, the first GET returns 503 WITH a `Date:` header and the
    /// second GET returns 200 WITHOUT a `Date:` header to verify that
    /// `ResponseCaptureInterceptor` resets `observed_date` between attempts.
    retry_get_drops_date_on_second: bool,
    put_requests: AtomicU64,
    get_requests: AtomicU64,
    max_list_page: usize,
    clock_secs: AtomicU64,
    next_version: AtomicU64,
    objects: Mutex<BTreeMap<String, StoredObject>>,
}

impl MockS3State {
    fn new(bucket: &str, enforce_conditions: bool, gcs_mode: bool, max_list_page: usize) -> Self {
        Self {
            bucket: bucket.to_owned(),
            enforce_conditions,
            gcs_mode,
            repeat_continuation_token: false,
            omit_list_last_modified: false,
            omit_object_last_modified: false,
            fail_put_503_after_commit: false,
            retry_get_drops_date_on_second: false,
            put_requests: AtomicU64::new(0),
            get_requests: AtomicU64::new(0),
            max_list_page,
            clock_secs: AtomicU64::new(1_750_000_000),
            next_version: AtomicU64::new(1),
            objects: Mutex::new(BTreeMap::new()),
        }
    }

    fn now_secs(&self) -> u64 {
        self.clock_secs.load(Ordering::SeqCst)
    }

    fn tick_secs(&self) -> u64 {
        self.clock_secs.fetch_add(1, Ordering::SeqCst) + 1
    }

    fn make_versioned_tags(&self, body: &[u8]) -> (String, u64) {
        let ver = self.next_version.fetch_add(1, Ordering::SeqCst);
        let mut hasher = blake3::Hasher::new();
        hasher.update(&ver.to_le_bytes());
        hasher.update(body);
        let hex = hasher.finalize().to_hex();
        let etag = format!("\"{}\"", &hex[..32]);
        let generation = 1_750_000_000_000_000u64 + ver;
        (etag, generation)
    }
}

/// Running local loopback S3-compatible HTTP/1.1 test server.
struct MockS3Server {
    endpoint: String,
    state: Arc<MockS3State>,
    handle: JoinHandle<()>,
}

impl MockS3Server {
    async fn start(bucket: &str, enforce_conditions: bool, max_list_page: usize) -> Self {
        Self::start_with_state(MockS3State::new(
            bucket,
            enforce_conditions,
            false,
            max_list_page,
        ))
        .await
    }

    async fn start_gcs(bucket: &str, enforce_conditions: bool, max_list_page: usize) -> Self {
        Self::start_with_state(MockS3State::new(
            bucket,
            enforce_conditions,
            true,
            max_list_page,
        ))
        .await
    }

    async fn start_with_state(initial: MockS3State) -> Self {
        let Ok(listener) = TcpListener::bind("127.0.0.1:0").await else {
            panic!("failed to bind loopback TCP listener for mock S3 server");
        };
        let Ok(addr) = listener.local_addr() else {
            panic!("failed to read local_addr for mock S3 server");
        };
        let state = Arc::new(initial);
        let server_state = Arc::clone(&state);
        let handle = tokio::spawn(async move {
            while let Ok((stream, _peer)) = listener.accept().await {
                let conn_state = Arc::clone(&server_state);
                tokio::spawn(async move {
                    let _ = handle_connection(stream, conn_state).await;
                });
            }
        });
        Self {
            endpoint: format!("http://{addr}"),
            state,
            handle,
        }
    }
}

impl Drop for MockS3Server {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

#[derive(Debug)]
struct HttpRequest {
    method: String,
    target: String,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

struct HttpResponse {
    status: u16,
    reason: &'static str,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    suppress_body: bool,
}

fn find_crlf_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn find_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(2).position(|w| w == b"\r\n")
}

async fn read_more(stream: &mut TcpStream, buf: &mut Vec<u8>) -> Result<usize, ()> {
    let mut chunk = [0u8; 4096];
    let n = stream.read(&mut chunk).await.map_err(|_| ())?;
    if n > 0 {
        buf.extend_from_slice(&chunk[..n]);
    }
    Ok(n)
}

async fn read_chunked_body(stream: &mut TcpStream, leftover: &mut Vec<u8>) -> Result<Vec<u8>, ()> {
    let mut out = Vec::new();
    loop {
        let line_end = loop {
            if let Some(pos) = find_crlf(leftover) {
                break pos;
            }
            if read_more(stream, leftover).await? == 0 {
                return Err(());
            }
        };
        let line = String::from_utf8_lossy(&leftover[..line_end]).to_string();
        leftover.drain(..line_end + 2);
        let size_hex = line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(size_hex, 16).map_err(|_| ())?;

        if chunk_len == 0 {
            // Drain any trailing headers up to the terminating CRLF.
            loop {
                if leftover.starts_with(b"\r\n") {
                    leftover.drain(..2);
                    break;
                }
                if let Some(pos) = find_crlf_crlf(leftover) {
                    leftover.drain(..pos + 4);
                    break;
                }
                if read_more(stream, leftover).await? == 0 {
                    break;
                }
            }
            return Ok(out);
        }

        while leftover.len() < chunk_len + 2 {
            if read_more(stream, leftover).await? == 0 {
                return Err(());
            }
        }
        out.extend_from_slice(&leftover[..chunk_len]);
        leftover.drain(..chunk_len + 2);
    }
}

fn decode_aws_chunked(raw: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut cursor = raw;
    loop {
        let line_end = find_crlf(cursor)?;
        let line = std::str::from_utf8(&cursor[..line_end]).ok()?;
        let size_hex = line.split(';').next()?.trim();
        let chunk_len = usize::from_str_radix(size_hex, 16).ok()?;
        cursor = &cursor[line_end + 2..];
        if chunk_len == 0 {
            return Some(out);
        }
        if cursor.len() < chunk_len + 2 {
            return None;
        }
        out.extend_from_slice(&cursor[..chunk_len]);
        cursor = &cursor[chunk_len + 2..];
    }
}

async fn read_http_request(
    stream: &mut TcpStream,
    leftover: &mut Vec<u8>,
) -> Result<Option<HttpRequest>, ()> {
    let header_end = loop {
        if let Some(pos) = find_crlf_crlf(leftover) {
            break pos;
        }
        let n = read_more(stream, leftover).await?;
        if n == 0 {
            if leftover.is_empty() {
                return Ok(None);
            }
            return Err(());
        }
    };

    let head = String::from_utf8_lossy(&leftover[..header_end]).to_string();
    leftover.drain(..header_end + 4);

    let mut lines = head.split("\r\n");
    let first = lines.next().ok_or(())?;
    let mut first_parts = first.split_whitespace();
    let method = first_parts.next().ok_or(())?.to_owned();
    let target = first_parts.next().ok_or(())?.to_owned();

    let mut headers = BTreeMap::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }

    if headers
        .get("expect")
        .is_some_and(|v| v.eq_ignore_ascii_case("100-continue"))
    {
        stream
            .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
            .await
            .map_err(|_| ())?;
    }

    let is_chunked = headers
        .get("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));
    let mut body = if is_chunked {
        read_chunked_body(stream, leftover).await?
    } else {
        let content_len = headers
            .get("content-length")
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(0);
        while leftover.len() < content_len {
            if read_more(stream, leftover).await? == 0 {
                return Err(());
            }
        }
        leftover.drain(..content_len).collect()
    };

    let is_aws_chunked = headers
        .get("content-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("aws-chunked"))
        || headers
            .get("x-amz-content-sha256")
            .is_some_and(|v| v.starts_with("STREAMING-"));
    if is_aws_chunked && let Some(decoded) = decode_aws_chunked(&body) {
        body = decoded;
    }

    Ok(Some(HttpRequest {
        method,
        target,
        headers,
        body,
    }))
}

async fn write_http_response(stream: &mut TcpStream, resp: &HttpResponse) -> Result<(), ()> {
    let mut head = format!("HTTP/1.1 {} {}\r\n", resp.status, resp.reason);
    let mut has_content_length = false;
    for (k, v) in &resp.headers {
        if k.eq_ignore_ascii_case("content-length") {
            has_content_length = true;
        }
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    if !has_content_length && resp.status != 204 {
        head.push_str(&format!("Content-Length: {}\r\n", resp.body.len()));
    }
    head.push_str("\r\n");

    stream.write_all(head.as_bytes()).await.map_err(|_| ())?;
    if !resp.suppress_body && !resp.body.is_empty() {
        stream.write_all(&resp.body).await.map_err(|_| ())?;
    }
    stream.flush().await.map_err(|_| ())?;
    Ok(())
}

fn percent_decode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut idx = 0;
    while idx < bytes.len() {
        if bytes[idx] == b'%'
            && idx + 2 < bytes.len()
            && let Ok(hex_str) = std::str::from_utf8(&bytes[idx + 1..idx + 3])
            && let Ok(val) = u8::from_str_radix(hex_str, 16)
        {
            out.push(val);
            idx += 3;
            continue;
        }
        if bytes[idx] == b'+' {
            out.push(b' ');
        } else {
            out.push(bytes[idx]);
        }
        idx += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn parse_query(query: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = match pair.split_once('=') {
            Some((k, v)) => (percent_decode(k), percent_decode(v)),
            None => (percent_decode(pair), String::new()),
        };
        map.insert(k, v);
    }
    map
}

fn xml_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            other => out.push(other),
        }
    }
    out
}

fn format_iso8601_utc(unix_secs: u64) -> String {
    let days = i64::try_from(unix_secs / 86_400).unwrap_or(0);
    let rem = unix_secs % 86_400;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = mp + if mp < 10 { 3 } else { -9 };
    let year = y + i64::from(month <= 2);

    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.000Z")
}

fn xml_error(
    status: u16,
    reason: &'static str,
    code: &str,
    message: &str,
    now: u64,
) -> HttpResponse {
    let body = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
         <Error><Code>{}</Code><Message>{}</Message></Error>",
        xml_escape(code),
        xml_escape(message)
    );
    HttpResponse {
        status,
        reason,
        headers: vec![
            ("Content-Type".to_owned(), "application/xml".to_owned()),
            ("Date".to_owned(), format_http_date(now)),
        ],
        body: body.into_bytes(),
        suppress_body: false,
    }
}

fn split_bucket_and_key(path: &str) -> (String, String) {
    let trimmed = path.trim_start_matches('/');
    match trimmed.split_once('/') {
        Some((bucket, key)) => (percent_decode(bucket), percent_decode(key)),
        None => (percent_decode(trimmed), String::new()),
    }
}

async fn route_request(req: HttpRequest, state: &MockS3State) -> HttpResponse {
    let (raw_path, raw_query) = match req.target.split_once('?') {
        Some((p, q)) => (p, q),
        None => (req.target.as_str(), ""),
    };
    let (bucket, key) = split_bucket_and_key(raw_path);
    let query = parse_query(raw_query);

    if bucket != state.bucket {
        let now = state.now_secs();
        let mut resp = xml_error(
            404,
            "Not Found",
            "NoSuchBucket",
            "The specified bucket does not exist.",
            now,
        );
        if req.method == "HEAD" {
            resp.suppress_body = true;
            resp.body.clear();
        }
        return resp;
    }

    if state.gcs_mode {
        let uses_aws_chunked = req
            .headers
            .get("content-encoding")
            .is_some_and(|v| v.to_ascii_lowercase().contains("aws-chunked"))
            || req
                .headers
                .get("x-amz-content-sha256")
                .is_some_and(|v| v.starts_with("STREAMING-"));
        if uses_aws_chunked {
            return xml_error(
                501,
                "Not Implemented",
                "NotImplemented",
                "GCS XML API rejects aws-chunked / STREAMING-* payloads",
                state.now_secs(),
            );
        }
    }

    // ListObjectsV2: GET /<bucket>?list-type=2&prefix=...
    if req.method == "GET"
        && key.is_empty()
        && query.get("list-type").map(String::as_str) == Some("2")
    {
        let prefix = query.get("prefix").cloned().unwrap_or_default();
        let continuation = query.get("continuation-token").cloned();
        let req_max = query
            .get("max-keys")
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(1000);
        let page_limit = req_max.min(state.max_list_page).max(1);

        let guard = state.objects.lock().await;
        let matched: Vec<(&String, &StoredObject)> = guard
            .iter()
            .filter(|(k, _)| k.starts_with(&prefix))
            .filter(|(k, _)| match &continuation {
                Some(tok) if !state.repeat_continuation_token => k.as_str() > tok.as_str(),
                _ => true,
            })
            .collect();

        let is_truncated = state.repeat_continuation_token || matched.len() > page_limit;
        let page: Vec<(&String, &StoredObject)> = matched.into_iter().take(page_limit).collect();
        let next_token = if state.repeat_continuation_token {
            Some("stuck-token".to_owned())
        } else if is_truncated {
            page.last().map(|(k, _)| (*k).clone())
        } else {
            None
        };

        let mut xml = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
             <ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
             <Name>{}</Name>\
             <Prefix>{}</Prefix>\
             <KeyCount>{}</KeyCount>\
             <MaxKeys>{}</MaxKeys>\
             <IsTruncated>{}</IsTruncated>",
            xml_escape(&state.bucket),
            xml_escape(&prefix),
            page.len(),
            page_limit,
            is_truncated
        );
        if let Some(tok) = next_token {
            xml.push_str(&format!(
                "<NextContinuationToken>{}</NextContinuationToken>",
                xml_escape(&tok)
            ));
        }
        for (obj_key, obj) in &page {
            let last_mod_xml = if state.omit_list_last_modified {
                String::new()
            } else {
                format!(
                    "<LastModified>{}</LastModified>",
                    format_iso8601_utc(obj.modified_secs)
                )
            };
            xml.push_str(&format!(
                "<Contents>\
                 <Key>{}</Key>\
                 {last_mod_xml}\
                 <ETag>{}</ETag>\
                 <Size>{}</Size>\
                 </Contents>",
                xml_escape(obj_key),
                xml_escape(&obj.etag),
                obj.body.len()
            ));
        }
        xml.push_str("</ListBucketResult>");

        return HttpResponse {
            status: 200,
            reason: "OK",
            headers: vec![
                ("Content-Type".to_owned(), "application/xml".to_owned()),
                ("Date".to_owned(), format_http_date(state.now_secs())),
            ],
            body: xml.into_bytes(),
            suppress_body: false,
        };
    }

    match req.method.as_str() {
        "PUT" => {
            state.put_requests.fetch_add(1, Ordering::SeqCst);
            let mut guard = state.objects.lock().await;
            let now = state.tick_secs();

            if state.enforce_conditions {
                if state.gcs_mode {
                    if req.headers.contains_key("if-none-match")
                        || req.headers.contains_key("if-match")
                    {
                        return xml_error(
                            400,
                            "Bad Request",
                            "InvalidArgument",
                            "strict GCS mode expects x-goog-if-generation-match instead of S3 If-None-Match/If-Match",
                            now,
                        );
                    }
                    if let Some(gen_hdr) = req.headers.get("x-goog-if-generation-match") {
                        let Ok(expected_gen) = gen_hdr.trim().parse::<u64>() else {
                            return xml_error(
                                400,
                                "Bad Request",
                                "InvalidArgument",
                                "x-goog-if-generation-match must be a u64 generation",
                                now,
                            );
                        };
                        if expected_gen == 0 {
                            if guard.contains_key(&key) {
                                return xml_error(
                                    412,
                                    "Precondition Failed",
                                    "PreconditionFailed",
                                    "At least one of the pre-conditions you specified did not hold",
                                    now,
                                );
                            }
                        } else {
                            let matches = guard
                                .get(&key)
                                .is_some_and(|existing| existing.generation == expected_gen);
                            if !matches {
                                return xml_error(
                                    412,
                                    "Precondition Failed",
                                    "PreconditionFailed",
                                    "At least one of the pre-conditions you specified did not hold",
                                    now,
                                );
                            }
                        }
                    }
                } else {
                    if let Some(inm) = req.headers.get("if-none-match")
                        && inm.trim() == "*"
                        && guard.contains_key(&key)
                    {
                        return xml_error(
                            412,
                            "Precondition Failed",
                            "PreconditionFailed",
                            "At least one of the pre-conditions you specified did not hold",
                            now,
                        );
                    }

                    if let Some(im) = req.headers.get("if-match") {
                        let expected = im.trim();
                        let matches = guard
                            .get(&key)
                            .is_some_and(|existing| existing.etag == expected);
                        if !matches {
                            return xml_error(
                                412,
                                "Precondition Failed",
                                "PreconditionFailed",
                                "At least one of the pre-conditions you specified did not hold",
                                now,
                            );
                        }
                    }
                }
            }

            let (etag, generation) = state.make_versioned_tags(&req.body);
            guard.insert(
                key,
                StoredObject {
                    body: req.body,
                    etag: etag.clone(),
                    generation,
                    modified_secs: now,
                },
            );

            if state.fail_put_503_after_commit {
                return xml_error(
                    503,
                    "Service Unavailable",
                    "ServiceUnavailable",
                    "simulated post-commit gateway 503",
                    now,
                );
            }

            let mut headers = vec![
                ("ETag".to_owned(), etag),
                ("Date".to_owned(), format_http_date(now)),
            ];
            if state.gcs_mode {
                headers.push(("x-goog-generation".to_owned(), generation.to_string()));
            }
            HttpResponse {
                status: 200,
                reason: "OK",
                headers,
                body: Vec::new(),
                suppress_body: false,
            }
        }
        "GET" => {
            let attempt = state.get_requests.fetch_add(1, Ordering::SeqCst) + 1;
            let guard = state.objects.lock().await;
            let now = state.now_secs();
            if state.retry_get_drops_date_on_second && attempt == 1 {
                return xml_error(
                    503,
                    "Service Unavailable",
                    "ServiceUnavailable",
                    "transient 503 with Date header",
                    now,
                );
            }
            let Some(obj) = guard.get(&key) else {
                return xml_error(
                    404,
                    "Not Found",
                    "NoSuchKey",
                    "The specified key does not exist.",
                    now,
                );
            };
            let mut headers = vec![
                ("ETag".to_owned(), obj.etag.clone()),
                (
                    "Content-Type".to_owned(),
                    "application/octet-stream".to_owned(),
                ),
            ];
            if !state.omit_object_last_modified {
                headers.push((
                    "Last-Modified".to_owned(),
                    format_http_date(obj.modified_secs),
                ));
            }
            if !(state.retry_get_drops_date_on_second && attempt >= 2) {
                headers.push(("Date".to_owned(), format_http_date(now)));
            }
            if state.gcs_mode {
                headers.push(("x-goog-generation".to_owned(), obj.generation.to_string()));
            }
            HttpResponse {
                status: 200,
                reason: "OK",
                headers,
                body: obj.body.clone(),
                suppress_body: false,
            }
        }
        "HEAD" => {
            let guard = state.objects.lock().await;
            let now = state.now_secs();
            let Some(obj) = guard.get(&key) else {
                return HttpResponse {
                    status: 404,
                    reason: "Not Found",
                    headers: vec![
                        ("Date".to_owned(), format_http_date(now)),
                        ("Content-Length".to_owned(), "0".to_owned()),
                    ],
                    body: Vec::new(),
                    suppress_body: true,
                };
            };
            let mut headers = vec![
                ("ETag".to_owned(), obj.etag.clone()),
                ("Date".to_owned(), format_http_date(now)),
                ("Content-Length".to_owned(), obj.body.len().to_string()),
            ];
            if !state.omit_object_last_modified {
                headers.push((
                    "Last-Modified".to_owned(),
                    format_http_date(obj.modified_secs),
                ));
            }
            if state.gcs_mode {
                headers.push(("x-goog-generation".to_owned(), obj.generation.to_string()));
            }
            HttpResponse {
                status: 200,
                reason: "OK",
                headers,
                body: Vec::new(),
                suppress_body: true,
            }
        }
        "DELETE" => {
            let mut guard = state.objects.lock().await;
            let now = state.tick_secs();
            guard.remove(&key);
            HttpResponse {
                status: 204,
                reason: "No Content",
                headers: vec![("Date".to_owned(), format_http_date(now))],
                body: Vec::new(),
                suppress_body: true,
            }
        }
        _ => xml_error(
            405,
            "Method Not Allowed",
            "MethodNotAllowed",
            "Unsupported HTTP method",
            state.now_secs(),
        ),
    }
}

async fn handle_connection(mut stream: TcpStream, state: Arc<MockS3State>) -> Result<(), ()> {
    let mut leftover = Vec::new();
    while let Some(req) = read_http_request(&mut stream, &mut leftover).await? {
        let close_after = req
            .headers
            .get("connection")
            .is_some_and(|v| v.eq_ignore_ascii_case("close"));
        let resp = route_request(req, &state).await;
        write_http_response(&mut stream, &resp).await?;
        if close_after {
            break;
        }
    }
    Ok(())
}

fn sample_pack_key(byte: u8) -> StoreKey {
    StoreKey::Pack {
        domain: Domain::Public,
        id: Digest::new([byte; 32]),
        nonce: [byte; 16],
    }
}

#[tokio::test]
async fn s3_store_live_tcp_probe_and_all_primitives() {
    let server = MockS3Server::start("terrane-bucket", true, 2).await;

    let backend = S3Store::from_config(S3Config {
        bucket: "terrane-bucket".to_owned(),
        prefix: "tenant-a".to_owned(),
        region: "us-east-1".to_owned(),
        endpoint_url: Some(server.endpoint.clone()),
        force_path_style: true,
        gcs_interop: false,
        credentials: Some(S3Credentials {
            access_key_id: "AKIA_TEST".to_owned(),
            secret_access_key: "SECRET_TEST".to_owned(),
            session_token: None,
        }),
    })
    .await;

    let nonces = CounterNonceSource::new([0x01; 8], 1);
    let store = match TypedStore::open(backend, &nonces).await {
        Ok(s) => s,
        Err(err) => {
            panic!("TypedStore::open should succeed against conditional mock S3 server: {err}")
        }
    };
    assert_eq!(store.mode(), OpenMode::ReadWrite);

    // 1. Create + duplicate create (Taken) on a Swap-class key (`gc/lease`)
    let lease_key = StoreKey::Lease;
    let v1 = Bytes::from_static(b"lease-record-v1");
    let v2 = Bytes::from_static(b"lease-record-v2-longer");
    let Ok(CreateOutcome::Created {
        etag: etag_v1,
        store_now: t1,
    }) = store.create(&lease_key, v1.clone()).await
    else {
        panic!("expected initial create to succeed");
    };
    assert!(t1 >= 1_750_000_000);

    let Ok(dup) = store.create(&lease_key, v2.clone()).await else {
        panic!("duplicate create should return Taken without transport error");
    };
    assert_eq!(dup, CreateOutcome::Taken);

    // 2. Get + Head
    let Ok(Some(got)) = store.get(&lease_key).await else {
        panic!("expected get to return created lease");
    };
    assert_eq!(got.value, v1);
    assert_eq!(got.etag, etag_v1);
    assert!(got.store_now >= t1);

    let Ok(Some(head)) = store.head(&lease_key).await else {
        panic!("expected head to return metadata");
    };
    assert_eq!(head.size, u64::try_from(v1.len()).unwrap_or(0));
    assert_eq!(head.etag, etag_v1);

    // 3. Swap: wrong ETag -> Mismatch (412), right ETag -> Swapped, stale ETag -> Mismatch (412)
    let Ok(wrong_swap) = store
        .swap(
            &lease_key,
            "\"00000000000000000000000000000000\"",
            v2.clone(),
        )
        .await
    else {
        panic!("wrong-etag swap should return Mismatch");
    };
    assert_eq!(wrong_swap, SwapOutcome::Mismatch);

    let Ok(SwapOutcome::Swapped {
        etag: etag_v2,
        store_now: t2,
    }) = store.swap(&lease_key, &etag_v1, v2.clone()).await
    else {
        panic!("matching-etag swap should succeed");
    };
    assert_ne!(etag_v2, etag_v1);
    assert!(t2 > t1);

    let Ok(stale_swap) = store.swap(&lease_key, &etag_v1, v1.clone()).await else {
        panic!("stale-etag swap should return Mismatch");
    };
    assert_eq!(stale_swap, SwapOutcome::Mismatch);

    let Ok(Some(got_v2)) = store.get(&lease_key).await else {
        panic!("expected get after swap");
    };
    assert_eq!(got_v2.value, v2);
    assert_eq!(got_v2.etag, etag_v2);

    // 4. Create additional keys and verify paginated list_prefix (page size = 2)
    let pack_a = sample_pack_key(0x01);
    let pack_b = sample_pack_key(0x02);
    let pack_c = sample_pack_key(0x03);
    assert!(matches!(
        store.create(&pack_a, Bytes::from_static(b"pa")).await,
        Ok(CreateOutcome::Created { .. })
    ));
    assert!(matches!(
        store.create(&pack_b, Bytes::from_static(b"pb")).await,
        Ok(CreateOutcome::Created { .. })
    ));
    assert!(matches!(
        store.create(&pack_c, Bytes::from_static(b"pc")).await,
        Ok(CreateOutcome::Created { .. })
    ));

    let Ok(entries) = store.list_prefix("public/packs/").await else {
        panic!("list_prefix should succeed across multiple XML pages");
    };
    let listed_keys: Vec<String> = entries.into_iter().map(|e| e.key).collect();
    let expected_keys: Vec<String> = [&pack_a, &pack_b, &pack_c]
        .iter()
        .map(|k| k.render().unwrap_or_default())
        .collect();
    assert_eq!(listed_keys, expected_keys);

    // 5. Create + Delete on an immutable pack key (verifying 204 + subsequent None)
    let pack_key = StoreKey::Pack {
        domain: Domain::Public,
        id: Digest::new([0x42; 32]),
        nonce: [0x01; 16],
    };
    assert!(matches!(
        store
            .create(&pack_key, Bytes::from_static(b"pack-bytes"))
            .await,
        Ok(CreateOutcome::Created { .. })
    ));
    let Ok(del_now) = store.delete(&pack_key).await else {
        panic!("delete on pack key should succeed");
    };
    assert!(del_now >= t2);
    assert!(matches!(store.get(&pack_key).await, Ok(None)));
    assert!(matches!(store.head(&pack_key).await, Ok(None)));

    // 6. Missing bucket must fail loudly (never treated as Ok(None))
    let wrong_bucket = S3Store::from_config(S3Config {
        bucket: "no-such-bucket".to_owned(),
        prefix: String::new(),
        region: "us-east-1".to_owned(),
        endpoint_url: Some(server.endpoint.clone()),
        force_path_style: true,
        gcs_interop: false,
        credentials: Some(S3Credentials {
            access_key_id: "AKIA_TEST".to_owned(),
            secret_access_key: "SECRET_TEST".to_owned(),
            session_token: None,
        }),
    })
    .await;
    assert!(matches!(
        wrong_bucket.get("public/refs/heads/main").await,
        Err(StoreError::S3 { .. })
    ));
}

#[tokio::test]
async fn gcs_for_gcs_live_tcp_probe_and_crud() {
    // Strict GCS mode rejects aws-chunked / STREAMING-* payloads, rejects S3
    // If-None-Match/If-Match on PUT, enforces x-goog-if-generation-match, and
    // emits x-goog-generation response headers.
    let server = MockS3Server::start_gcs("gcs-terrane-bucket", true, 16).await;

    let Some((bucket, prefix)) = parse_gs_url("gs://gcs-terrane-bucket/cluster/prod/") else {
        panic!("parse_gs_url should accept valid gs:// URL");
    };
    assert_eq!(bucket, "gcs-terrane-bucket");
    assert_eq!(prefix, "cluster/prod");

    let Ok(cfg) = S3Config::for_gcs(
        bucket,
        prefix,
        Some(server.endpoint.clone()),
        Some(("GOOG_HMAC_KEY".to_owned(), "GOOG_HMAC_SECRET".to_owned())),
    ) else {
        panic!("S3Config::for_gcs should succeed");
    };
    assert_eq!(cfg.region, "auto");
    assert!(cfg.force_path_style);
    assert!(cfg.gcs_interop);

    let backend = S3Store::from_config(cfg).await;
    let nonces = CounterNonceSource::new([0x02; 8], 100);
    let store = match TypedStore::open(backend, &nonces).await {
        Ok(s) => s,
        Err(err) => {
            panic!("TypedStore::open should pass startup probe via S3Config::for_gcs: {err}")
        }
    };
    assert_eq!(store.mode(), OpenMode::ReadWrite);

    let key = StoreKey::Lease;
    let Ok(CreateOutcome::Created { etag: tag1, .. }) =
        store.create(&key, Bytes::from_static(b"gcs-v1")).await
    else {
        panic!("expected GCS create to succeed");
    };
    assert!(
        tag1.parse::<u64>().is_ok(),
        "strict GCS mode should extract numeric x-goog-generation token, got {tag1}"
    );
    assert_eq!(
        store
            .create(&key, Bytes::from_static(b"gcs-dup"))
            .await
            .ok(),
        Some(CreateOutcome::Taken)
    );

    assert_eq!(
        store
            .swap(&key, "9999999999999999", Bytes::from_static(b"bad"))
            .await
            .ok(),
        Some(SwapOutcome::Mismatch)
    );
    let Ok(SwapOutcome::Swapped { etag: tag2, .. }) =
        store.swap(&key, &tag1, Bytes::from_static(b"gcs-v2")).await
    else {
        panic!("expected GCS swap to succeed");
    };
    assert_ne!(tag1, tag2);
    assert!(
        tag2.parse::<u64>().is_ok(),
        "strict GCS swap should return numeric x-goog-generation token, got {tag2}"
    );

    let Ok(Some(got)) = store.get(&key).await else {
        panic!("expected GCS get to return swapped bytes");
    };
    assert_eq!(got.value, Bytes::from_static(b"gcs-v2"));
    assert_eq!(got.etag, tag2);

    let Ok(Some(head)) = store.head(&key).await else {
        panic!("expected GCS head to return swapped metadata");
    };
    assert_eq!(head.size, 6);
    assert_eq!(head.etag, tag2);

    let Ok(listed) = store.list_prefix("gc/").await else {
        panic!("expected GCS list_prefix to strip configured prefix");
    };
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].key, "gc/lease");

    // Verify tombstone create + delete over GCS config
    let tomb = StoreKey::Tombstone {
        domain: Domain::Public,
        id: Digest::new([0x99; 32]),
        nonce: [0x02; 16],
    };
    assert!(matches!(
        store.create(&tomb, Bytes::from_static(b"tomb")).await,
        Ok(CreateOutcome::Created { .. })
    ));
    assert!(store.delete(&tomb).await.is_ok());
    assert!(matches!(store.get(&tomb).await, Ok(None)));
}

#[tokio::test]
async fn unconditional_s3_server_fails_closed_to_read_only() {
    let server = MockS3Server::start_gcs("unconditional-bucket", false, 16).await;

    let Ok(cfg) = S3Config::for_gcs(
        "unconditional-bucket".to_owned(),
        String::new(),
        Some(server.endpoint.clone()),
        Some(("KEY".to_owned(), "SECRET".to_owned())),
    ) else {
        panic!("S3Config::for_gcs should succeed");
    };
    let backend = S3Store::from_config(cfg).await;

    let nonces = CounterNonceSource::new([0x03; 8], 200);
    let store = match TypedStore::open(backend, &nonces).await {
        Ok(s) => s,
        Err(err) => {
            panic!("TypedStore::open should fail closed to ReadOnly rather than erroring: {err}")
        }
    };
    assert_eq!(store.mode(), OpenMode::ReadOnly);

    let key = StoreKey::Lease;
    assert!(matches!(
        store.create(&key, Bytes::from_static(b"blocked")).await,
        Err(StoreError::ReadOnly)
    ));
}

#[tokio::test]
async fn list_prefix_fails_closed_on_repeated_token_and_missing_last_modified() {
    let mut stuck_state = MockS3State::new("stuck-bucket", true, false, 1);
    stuck_state.repeat_continuation_token = true;
    let stuck_server = MockS3Server::start_with_state(stuck_state).await;
    let stuck_store = S3Store::from_config(S3Config {
        bucket: "stuck-bucket".to_owned(),
        prefix: String::new(),
        region: "us-east-1".to_owned(),
        endpoint_url: Some(stuck_server.endpoint.clone()),
        force_path_style: true,
        gcs_interop: false,
        credentials: Some(S3Credentials {
            access_key_id: "AKIA_TEST".to_owned(),
            secret_access_key: "SECRET_TEST".to_owned(),
            session_token: None,
        }),
    })
    .await;
    assert!(matches!(
        stuck_store.create("k1", Bytes::from_static(b"v1")).await,
        Ok(CreateOutcome::Created { .. })
    ));
    assert!(matches!(
        stuck_store.list_prefix("").await,
        Err(StoreError::InvalidResponse { .. })
    ));

    let mut no_mtime_state = MockS3State::new("nomtime-bucket", true, false, 16);
    no_mtime_state.omit_list_last_modified = true;
    let no_mtime_server = MockS3Server::start_with_state(no_mtime_state).await;
    let no_mtime_store = S3Store::from_config(S3Config {
        bucket: "nomtime-bucket".to_owned(),
        prefix: String::new(),
        region: "us-east-1".to_owned(),
        endpoint_url: Some(no_mtime_server.endpoint.clone()),
        force_path_style: true,
        gcs_interop: false,
        credentials: Some(S3Credentials {
            access_key_id: "AKIA_TEST".to_owned(),
            secret_access_key: "SECRET_TEST".to_owned(),
            session_token: None,
        }),
    })
    .await;
    assert!(matches!(
        no_mtime_store.create("k1", Bytes::from_static(b"v1")).await,
        Ok(CreateOutcome::Created { .. })
    ));
    assert!(matches!(
        no_mtime_store.list_prefix("").await,
        Err(StoreError::InvalidResponse { .. })
    ));
}

#[tokio::test]
async fn conditional_puts_disable_sdk_retries_to_prevent_false_taken_or_mismatch() {
    let mut state = MockS3State::new("noretry-bucket", true, false, 16);
    state.fail_put_503_after_commit = true;
    let server = MockS3Server::start_with_state(state).await;
    let store = S3Store::from_config(S3Config {
        bucket: "noretry-bucket".to_owned(),
        prefix: String::new(),
        region: "us-east-1".to_owned(),
        endpoint_url: Some(server.endpoint.clone()),
        force_path_style: true,
        gcs_interop: false,
        credentials: Some(S3Credentials {
            access_key_id: "AKIA_TEST".to_owned(),
            secret_access_key: "SECRET_TEST".to_owned(),
            session_token: None,
        }),
    })
    .await;

    // Post-commit 503 on `create` must surface `Err(StoreError::S3)` with
    // exactly 1 PUT attempt — never retrying into a false `CreateOutcome::Taken`.
    let res = store.create("lease", Bytes::from_static(b"v1")).await;
    assert!(matches!(res, Err(StoreError::S3 { .. })));
    assert_eq!(server.state.put_requests.load(Ordering::SeqCst), 1);

    // Retrieve the committed object's ETag, then verify `swap` also issues
    // exactly 1 PUT attempt and surfaces `Err(StoreError::S3)` rather than
    // retrying into a false `SwapOutcome::Mismatch`.
    let Ok(Some(got)) = store.get("lease").await else {
        panic!("expected committed object to be readable");
    };
    let swap_res = store
        .swap("lease", &got.etag, Bytes::from_static(b"v2"))
        .await;
    assert!(matches!(swap_res, Err(StoreError::S3 { .. })));
    assert_eq!(server.state.put_requests.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn response_capture_resets_date_across_retries_and_get_head_require_last_modified() {
    // 1. Retried GET where attempt 1 returned 503 WITH Date and attempt 2
    //    returned 200 WITHOUT Date must fail closed (never leaking attempt 1's Date).
    let mut date_state = MockS3State::new("date-reset-bucket", true, false, 16);
    date_state.retry_get_drops_date_on_second = true;
    let date_server = MockS3Server::start_with_state(date_state).await;
    let date_store = S3Store::from_config(S3Config {
        bucket: "date-reset-bucket".to_owned(),
        prefix: String::new(),
        region: "us-east-1".to_owned(),
        endpoint_url: Some(date_server.endpoint.clone()),
        force_path_style: true,
        gcs_interop: false,
        credentials: Some(S3Credentials {
            access_key_id: "AKIA_TEST".to_owned(),
            secret_access_key: "SECRET_TEST".to_owned(),
            session_token: None,
        }),
    })
    .await;
    assert!(matches!(
        date_store.create("k1", Bytes::from_static(b"v1")).await,
        Ok(CreateOutcome::Created { .. })
    ));
    let get_res = date_store.get("k1").await;
    assert!(matches!(get_res, Err(StoreError::InvalidResponse { .. })));
    assert!(date_server.state.get_requests.load(Ordering::SeqCst) >= 2);

    // 2. Missing Last-Modified on GET and HEAD must fail closed with InvalidResponse.
    let mut nomtime_state = MockS3State::new("nomtime-obj-bucket", true, false, 16);
    nomtime_state.omit_object_last_modified = true;
    let nomtime_server = MockS3Server::start_with_state(nomtime_state).await;
    let nomtime_store = S3Store::from_config(S3Config {
        bucket: "nomtime-obj-bucket".to_owned(),
        prefix: String::new(),
        region: "us-east-1".to_owned(),
        endpoint_url: Some(nomtime_server.endpoint.clone()),
        force_path_style: true,
        gcs_interop: false,
        credentials: Some(S3Credentials {
            access_key_id: "AKIA_TEST".to_owned(),
            secret_access_key: "SECRET_TEST".to_owned(),
            session_token: None,
        }),
    })
    .await;
    assert!(matches!(
        nomtime_store.create("k1", Bytes::from_static(b"v1")).await,
        Ok(CreateOutcome::Created { .. })
    ));
    assert!(matches!(
        nomtime_store.get("k1").await,
        Err(StoreError::InvalidResponse { .. })
    ));
    assert!(matches!(
        nomtime_store.head("k1").await,
        Err(StoreError::InvalidResponse { .. })
    ));
}
