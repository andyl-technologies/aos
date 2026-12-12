//! Loopback HTTP browser for installed native package documentation.

use std::time::Duration;

use anyhow::{Context, Result, ensure};
use aos_cli_ui::output::{OutputMode, Printer};
use serde_json::json;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

use super::{InstalledReference, installed_async};

const HTTP_IO_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_HTTP_REQUEST_BYTES: usize = 16 * 1024;

pub(super) async fn serve(system: bool, listen: &str, once: bool, printer: &Printer) -> Result<()> {
    let address: std::net::SocketAddr = listen.parse()?;
    ensure!(
        address.ip().is_loopback(),
        "apm docs serve accepts loopback listeners only"
    );
    let documents = installed_async(system).await?;
    let listener = tokio::net::TcpListener::bind(address).await?;
    let url = format!("http://{}/", listener.local_addr()?);
    if printer.mode() == OutputMode::Json {
        printer.json(&json!({ "url": url }));
    } else {
        println!("{url}");
    }

    loop {
        let (stream, _) = listener.accept().await?;
        let result = handle_connection(stream, &documents).await;
        if once {
            result?;
            break;
        }
        if let Err(error) = result {
            eprintln!("warning: documentation HTTP connection failed: {error:#}");
        }
    }
    Ok(())
}

async fn handle_connection(
    mut stream: tokio::net::TcpStream,
    documents: &[InstalledReference],
) -> Result<()> {
    let mut request = Vec::new();
    let mut buffer = [0_u8; 1024];
    tokio::time::timeout(HTTP_IO_TIMEOUT, async {
        while request.len() < MAX_HTTP_REQUEST_BYTES
            && !request.windows(4).any(|window| window == b"\r\n\r\n")
        {
            let count = stream.read(&mut buffer).await?;
            if count == 0 {
                break;
            }
            request.extend_from_slice(&buffer[..count]);
        }
        Ok::<(), std::io::Error>(())
    })
    .await
    .context("timed out reading HTTP request from documentation client")??;

    let response = http_response(documents, &request);
    tokio::time::timeout(HTTP_IO_TIMEOUT, async {
        stream.write_all(&response).await?;
        stream.shutdown().await?;
        Ok::<(), std::io::Error>(())
    })
    .await
    .context("timed out writing HTTP response to documentation client")??;

    Ok(())
}

pub(super) fn http_response(documents: &[InstalledReference], request: &[u8]) -> Vec<u8> {
    let first = std::str::from_utf8(request)
        .unwrap_or_default()
        .lines()
        .next()
        .unwrap_or_default();
    let mut fields = first.split_whitespace();
    if fields.next() != Some("GET") {
        return crate::documentation::http_response(
            "405 Method Not Allowed",
            "text/plain",
            b"GET required\n",
        );
    }
    let path = fields.next().unwrap_or_default();
    let body = if path == "/" {
        let mut body = String::from(
            "<!doctype html><meta charset=utf-8><h1>Installed native module documentation</h1><ul>",
        );
        for (index, document) in documents.iter().enumerate() {
            body.push_str(&format!(
                "<li><a href=\"/documents/{index}\">{} {}</a> ({})</li>",
                crate::documentation::html_escape(&document.name),
                crate::documentation::html_escape(&document.version),
                crate::documentation::html_escape(&document.registry)
            ));
        }
        body.push_str("</ul>");
        body
    } else if let Some(document) = path
        .strip_prefix("/documents/")
        .and_then(|index| index.parse::<usize>().ok())
        .and_then(|index| documents.get(index))
    {
        document.document.render_html()
    } else {
        return crate::documentation::http_response("404 Not Found", "text/plain", b"not found\n");
    };
    crate::documentation::http_response("200 OK", "text/html; charset=utf-8", body.as_bytes())
}
