//! Static file request handler and path-traversal guard for
//! [`crate::test_server::TestHttpServer::serve_static_dir`].

use std::path::{Path, PathBuf};

use super::{CapturedRequest, TestResponse};

#[derive(Debug, PartialEq, Eq)]
enum StaticPathError {
    BadEncoding,
    Forbidden,
}

pub(super) async fn handle_static_request(root: &Path, request: &CapturedRequest) -> TestResponse {
    if request.method != "GET" && request.method != "HEAD" {
        return TestResponse::status(405, "Method Not Allowed", Vec::new());
    }

    let path = match safe_static_path(root, &request.target) {
        Ok(path) => path,
        Err(StaticPathError::BadEncoding) => {
            return TestResponse::status(400, "Bad Request", Vec::new());
        }
        Err(StaticPathError::Forbidden) => {
            return TestResponse::status(403, "Forbidden", Vec::new());
        }
    };

    let Ok(metadata) = tokio::fs::metadata(&path).await else {
        return TestResponse::status(404, "Not Found", Vec::new());
    };
    if metadata.is_dir() {
        return TestResponse::status(403, "Forbidden", Vec::new());
    }

    if request.method == "HEAD" {
        let length = usize::try_from(metadata.len()).unwrap_or(usize::MAX);
        return TestResponse::head_status(200, "OK", length);
    }

    match tokio::fs::read(&path).await {
        Ok(bytes) => TestResponse::status(200, "OK", bytes),
        Err(_) => TestResponse::status(500, "Internal Server Error", Vec::new()),
    }
}

fn safe_static_path(root: &Path, target: &str) -> std::result::Result<PathBuf, StaticPathError> {
    let raw_path = target.split(['?', '#']).next().unwrap_or(target);
    let mut resolved = root.to_path_buf();

    for segment in raw_path.trim_start_matches('/').split('/') {
        if segment.is_empty() {
            continue;
        }
        let decoded = percent_decode_segment(segment).ok_or(StaticPathError::BadEncoding)?;
        if decoded.is_empty()
            || decoded == "."
            || decoded == ".."
            || decoded.contains('/')
            || decoded.contains('\\')
            || decoded.contains('\0')
        {
            return Err(StaticPathError::Forbidden);
        }
        resolved.push(decoded);
    }

    Ok(resolved)
}

fn percent_decode_segment(segment: &str) -> Option<String> {
    let bytes = segment.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;

    while index < bytes.len() {
        if bytes[index] == b'%' {
            if index + 2 >= bytes.len() {
                return None;
            }
            let high = hex_nibble(bytes[index + 1])?;
            let low = hex_nibble(bytes[index + 2])?;
            out.push((high << 4) | low);
            index += 3;
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }

    String::from_utf8(out).ok()
}

const fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(10 + (byte - b'a')),
        b'A'..=b'F' => Some(10 + (byte - b'A')),
        _ => None,
    }
}
