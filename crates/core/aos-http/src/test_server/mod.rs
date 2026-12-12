//! Reusable loopback HTTP/1.1 test server fixtures for workspace unit and
//! integration tests.
//!
//! Provides an async Tokio-backed loopback server ([`TestHttpServer`]) that
//! binds an ephemeral `127.0.0.1:0` port and aborts its background accept task
//! automatically when dropped.
//!
//! # Operating modes
//!
//! - [`TestHttpServer::serve_raw_once`]: Accepts a single request and replies
//!   with verbatim wire bytes (for malformed headers, truncated bodies, or
//!   raw chunked framing tests).
//! - [`TestHttpServer::serve_sequence`]: Serves a fixed ordered sequence of
//!   [`TestResponse`] values and delivers all [`CapturedRequest`] records over
//!   a oneshot channel once the sequence finishes.
//! - [`TestHttpServer::serve_handler`]: Dispatches arbitrary concurrent HTTP
//!   requests through a caller-supplied closure.
//! - [`TestHttpServer::serve_connections`]: Dispatches parsed requests along
//!   with the bound address and raw [`TcpStream`] for fault-injection tests
//!   that hold connections open or customize socket teardown.
//! - [`TestHttpServer::serve_scripted`]: Initializes a finite per-connection
//!   script from the bound [`SocketAddr`] and handles each accepted connection
//!   in order before closing the listener.
//! - [`TestHttpServer::serve_static_dir`]: Serves regular files beneath a local
//!   root directory for `GET` and `HEAD` requests with path-traversal
//!   protection and RFC 3986 percent-decoding.
//!
//! # Examples
//!
//! ```no_run
//! use aos_http::test_server::{TestHttpServer, TestResponse};
//!
//! # async fn example() -> anyhow::Result<()> {
//! let (server, requests) = TestHttpServer::serve_sequence([
//!     TestResponse::ok_text("hello"),
//! ])
//! .await?;
//!
//! let client = aos_http::build_client(&aos_http::HttpClientConfig::default().with_no_proxy(true))?;
//! let body = client.get(server.url("/greeting")).send().await?.text().await?;
//! assert_eq!(body, "hello");
//!
//! let captured = requests.await?;
//! assert_eq!(captured[0].method, "GET");
//! assert_eq!(captured[0].target, "/greeting");
//! # Ok(())
//! # }
//! ```

mod message;
mod static_files;
#[cfg(test)]
mod tests;
mod wire;

use std::future::Future;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context as _, Result};
use tokio::io::AsyncWriteExt as _;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

pub use message::{CapturedRequest, TestResponse};

use static_files::handle_static_request;
use wire::{
    MAX_REQUEST_HEADER_BYTES, RequestReadError, read_http_request,
    read_http_request_with_header_limit,
};

/// Loopback HTTP/1.1 test server that aborts its background task when dropped.
pub struct TestHttpServer {
    addr: SocketAddr,
    task: JoinHandle<()>,
}

impl TestHttpServer {
    /// Returns the bound loopback socket address (`127.0.0.1:<port>`).
    #[must_use]
    pub const fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Returns the server origin URL without a trailing slash
    /// (`http://127.0.0.1:<port>`).
    #[must_use]
    pub fn base_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    /// Joins `path` onto [`Self::base_url`] with a single `/` separator.
    ///
    /// Passing `"/"` returns `"http://127.0.0.1:<port>/"`.
    #[must_use]
    pub fn url(&self, path: &str) -> String {
        let normalized = path.trim_start_matches('/');
        format!("http://{}/{normalized}", self.addr)
    }

    /// Binds a loopback listener that accepts one HTTP request and responds
    /// with verbatim `raw_response` bytes.
    ///
    /// # Errors
    ///
    /// Returns an error if binding `127.0.0.1:0` or reading its local address
    /// fails.
    pub async fn serve_raw_once(raw_response: impl Into<Vec<u8>>) -> Result<Self> {
        let (listener, addr) = bind_loopback().await?;
        let raw_response = raw_response.into();

        let task = tokio::spawn(async move {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let _ = read_http_request(&mut stream).await;
            let _ = stream.write_all(&raw_response).await;
            let _ = stream.shutdown().await;
        });

        Ok(Self { addr, task })
    }

    /// Binds a loopback listener that serves `responses` sequentially (one per
    /// accepted connection) and sends all [`CapturedRequest`] records over the
    /// returned oneshot receiver once the sequence completes.
    ///
    /// # Errors
    ///
    /// Returns an error if binding `127.0.0.1:0` or reading its local address
    /// fails.
    pub async fn serve_sequence(
        responses: impl IntoIterator<Item = TestResponse>,
    ) -> Result<(Self, oneshot::Receiver<Vec<CapturedRequest>>)> {
        let (listener, addr) = bind_loopback().await?;
        let responses: Vec<TestResponse> = responses.into_iter().collect();
        let (tx, rx) = oneshot::channel();

        let task = tokio::spawn(async move {
            let mut captured = Vec::with_capacity(responses.len());

            for response in responses {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                if let Ok(Some(request)) = read_http_request(&mut stream).await {
                    captured.push(request);
                }
                let wire = response.into_bytes();
                let _ = stream.write_all(&wire).await;
                let _ = stream.shutdown().await;
            }

            let _ = tx.send(captured);
        });

        Ok((Self { addr, task }, rx))
    }

    /// Binds a loopback listener that dispatches every accepted connection
    /// concurrently to `handler`.
    ///
    /// # Errors
    ///
    /// Returns an error if binding `127.0.0.1:0` or reading its local address
    /// fails.
    pub async fn serve_handler<F>(handler: F) -> Result<Self>
    where
        F: Fn(CapturedRequest) -> TestResponse + Send + Sync + 'static,
    {
        let (listener, addr) = bind_loopback().await?;
        let handler = Arc::new(handler);

        let task = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let handler = Arc::clone(&handler);
                tokio::spawn(async move {
                    let Ok(Some(request)) = read_http_request(&mut stream).await else {
                        return;
                    };
                    let wire = handler(request).into_bytes();
                    let _ = stream.write_all(&wire).await;
                    let _ = stream.shutdown().await;
                });
            }
        });

        Ok(Self { addr, task })
    }

    /// Binds a loopback listener and dispatches each accepted connection to an
    /// async `handler` after parsing its HTTP/1.x request.
    ///
    /// Unlike [`Self::serve_handler`], `handler` receives the bound
    /// [`SocketAddr`] (for self-referential headers such as `WWW-Authenticate`
    /// realms) and the raw [`TcpStream`] so fault-injection tests can hold
    /// connections open or customize socket teardown.
    ///
    /// # Errors
    ///
    /// Returns an error if binding `127.0.0.1:0` or reading its local address
    /// fails.
    pub async fn serve_connections<F, Fut>(handler: F) -> Result<Self>
    where
        F: Fn(SocketAddr, CapturedRequest, TcpStream) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let (listener, addr) = bind_loopback().await?;
        let handler = Arc::new(handler);

        let task = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let handler = Arc::clone(&handler);
                tokio::spawn(async move {
                    let Ok(Some(request)) = read_http_request(&mut stream).await else {
                        return;
                    };
                    handler(addr, request, stream).await;
                });
            }
        });

        Ok(Self { addr, task })
    }

    /// Binds a loopback listener, constructs a finite per-connection script
    /// from the bound [`SocketAddr`], and handles each accepted connection in
    /// order before closing the listener.
    ///
    /// Closing the listener once the script is exhausted guarantees that any
    /// unexpected extra client retry receives connection refused instead of
    /// hanging or panicking.
    ///
    /// # Errors
    ///
    /// Returns an error if binding `127.0.0.1:0` or reading its local address
    /// fails.
    pub async fn serve_scripted<S, I, F, Fut>(init: S, handler: F) -> Result<Self>
    where
        S: FnOnce(SocketAddr) -> I,
        I: IntoIterator,
        I::Item: Send + 'static,
        I::IntoIter: Send + 'static,
        F: Fn(I::Item, CapturedRequest, TcpStream) -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let (listener, addr) = bind_loopback().await?;
        let script = init(addr).into_iter();

        let task = tokio::spawn(async move {
            for step in script {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let Ok(Some(request)) = read_http_request(&mut stream).await else {
                    continue;
                };
                handler(step, request, stream).await;
            }
        });

        Ok(Self { addr, task })
    }

    /// Binds a loopback listener serving regular files rooted at `root`.
    ///
    /// Supports `GET` and `HEAD` (responding `405 Method Not Allowed` to other
    /// methods), strips query strings, percent-decodes path segments, rejects
    /// path traversal (`..`, `.`, `\`, and NUL bytes) with `403 Forbidden`,
    /// rejects directories with `403 Forbidden`, returns `404 Not Found` for
    /// missing files, and responds `431 Request Header Fields Too Large` when
    /// request headers exceed the default 64 KiB limit.
    ///
    /// # Errors
    ///
    /// Returns an error if binding `127.0.0.1:0` or reading its local address
    /// fails.
    pub async fn serve_static_dir(root: PathBuf) -> Result<Self> {
        Self::serve_static_dir_with_max_header_bytes(root, MAX_REQUEST_HEADER_BYTES).await
    }

    /// Binds a loopback listener serving regular files rooted at `root` with a
    /// custom request header size ceiling of `max_header_bytes`.
    ///
    /// Requests whose header block reaches or exceeds `max_header_bytes` before
    /// `\r\n\r\n` arrives (or whose complete header block exceeds
    /// `max_header_bytes`) receive `431 Request Header Fields Too Large`.
    /// Malformed HTTP/1.x requests receive `400 Bad Request`.
    ///
    /// # Errors
    ///
    /// Returns an error if binding `127.0.0.1:0` or reading its local address
    /// fails.
    pub async fn serve_static_dir_with_max_header_bytes(
        root: PathBuf,
        max_header_bytes: usize,
    ) -> Result<Self> {
        let (listener, addr) = bind_loopback().await?;
        let root = Arc::new(root);

        let task = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let root = Arc::clone(&root);
                tokio::spawn(async move {
                    let response =
                        match read_http_request_with_header_limit(&mut stream, max_header_bytes)
                            .await
                        {
                            Ok(Some(request)) => handle_static_request(&root, &request).await,
                            Ok(None) => return,
                            Err(RequestReadError::HeadersTooLarge { .. }) => TestResponse::status(
                                431,
                                "Request Header Fields Too Large",
                                Vec::new(),
                            ),
                            Err(RequestReadError::Malformed(_)) => {
                                TestResponse::status(400, "Bad Request", Vec::new())
                            }
                        };
                    let wire = response.into_bytes();
                    let _ = stream.write_all(&wire).await;
                    let _ = stream.shutdown().await;
                });
            }
        });

        Ok(Self { addr, task })
    }
}

impl Drop for TestHttpServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn bind_loopback() -> Result<(TcpListener, SocketAddr)> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .context("binding loopback test HTTP listener")?;
    let addr = listener
        .local_addr()
        .context("reading loopback test HTTP listener address")?;
    Ok((listener, addr))
}
