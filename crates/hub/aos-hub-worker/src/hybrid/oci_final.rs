//! Bounded OCI final-body helpers after current Native authorization.

use std::time::Duration;

use anyhow::{ensure, Result};
use futures_util::future::{select, Either};
use worker::Request;

/// Confirms clean EOF without granting another chunk or retaining its body.
pub(super) async fn is_empty(original: &Request) -> Result<bool> {
    let Some(source) = original.inner().body() else {
        return Ok(true);
    };
    let reader = crate::direct_digest::Reader::new(source.into())?;
    let read = Box::pin(reader.read());
    let timeout = Box::pin(worker::Delay::from(Duration::from_secs(30)));
    let (first, done) = match select(read, timeout).await {
        Either::Left((result, _)) => result?,
        Either::Right(_) => anyhow::bail!("OCI completion replay initial read expired"),
    };
    ensure!(
        first.length() > 0 || done,
        "OCI completion replay returned an empty unfinished view"
    );
    Ok(first.length() == 0 && done)
}

/// Returns a chunk URL without the later final PUT's digest query.
pub(super) fn chunk_url(mut url: url::Url) -> url::Url {
    url.set_query(None);
    url
}
