//! Conditional writes of inline pointers to external S3-compatible placements.

use anyhow::Result;
use worker::{Env, Storage};

use super::checks::Authorized;
use super::{InlineReply, InlineTurn};
use crate::direct_upload::config::QualifiedConfig;

/// Refuses external inline writes because external direct storage is disabled.
///
/// # Errors
/// Always returns an error indicating external direct storage is unavailable.
pub(super) async fn publish(
    _env: &Env,
    _storage: &Storage,
    _turn: &InlineTurn,
    _authorized: &Authorized<'_>,
    _qualified: &QualifiedConfig,
    _deployment: &str,
) -> Result<InlineReply> {
    anyhow::bail!("external direct upload storage is unavailable")
}
