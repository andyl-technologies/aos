//! Build derivation validation, view garbage collection, and provisioning token
//! exchange operations.

use std::time::Duration;

use tokio::process::Command;

use aos_nix::aos_nix_env;

use crate::auth;
use crate::evict::{self, EvictionCandidate};
use crate::routes::AppState;

use super::OpsError;

/// Maximum wall-clock time permitted for a single `nix-store --gc` pass.
const NIX_GC_TIMEOUT: Duration = Duration::from_secs(3600);

/// Grace period between `SIGTERM` and `SIGKILL` when `nix-store --gc` times out.
const NIX_GC_KILL_GRACE: Duration = Duration::from_secs(10);

/// Maximum stdout retained from `nix-store --gc --print-freed` (16 MiB).
const MAX_GC_STDOUT_BYTES: usize = 16 * 1024 * 1024;

/// Maximum stderr retained from `nix-store --gc --print-freed` (256 KiB).
const MAX_GC_STDERR_BYTES: usize = 256 * 1024;

/// Pre-flight check for single-derivation and closure builds: rejects requests
/// while draining, rejects empty lists, and confirms every `.drv` is valid in
/// the local Nix store.
///
/// # Errors
///
/// Returns [`OpsError::Unavailable`] during drain, [`OpsError::InvalidArgument`]
/// when `drvs` is empty or any derivation is missing from the store, or
/// [`OpsError::Internal`] on store query failures.
pub fn validate_build_derivations(state: &AppState, drvs: &[String]) -> Result<(), OpsError> {
    if state.drain.is_draining() {
        return Err(OpsError::Unavailable("server is shutting down".to_string()));
    }

    if drvs.is_empty() {
        return Err(OpsError::InvalidArgument(
            "derivations list is empty".to_string(),
        ));
    }

    for drv_path in drvs {
        match state.store.is_valid_path(drv_path) {
            Ok(true) => {}
            Ok(false) => {
                return Err(OpsError::InvalidArgument(format!(
                    "derivation not found: {drv_path}"
                )));
            }
            Err(error) => {
                return Err(OpsError::Internal(format!("store query: {error}")));
            }
        }
    }

    Ok(())
}

/// Parameters controlling a view garbage-collection pass.
#[derive(Debug, Clone, Copy)]
pub struct GcOptions {
    /// Report what would be expired/evicted without modifying disk or running store GC.
    pub dry_run: bool,
    /// Invoke `nix-store --gc --print-freed` after root expiry/eviction (ignored on `dry_run`).
    pub collect: bool,
    /// Optional byte budget; evicts scored roots until under this size.
    pub max_size: Option<u64>,
}

/// Summary returned by [`run_view_gc`].
#[derive(Debug)]
pub struct GcSummary {
    /// Number of TTL roots expired (or eligible for expiry in dry-run mode).
    pub expired: usize,
    /// Scored eviction candidates selected to meet `max_size`.
    pub candidates: Vec<EvictionCandidate>,
    /// Echo of the request's `dry_run` flag.
    pub dry_run: bool,
    /// Bytes freed by `nix-store --gc`, when store collection ran.
    pub collected_bytes: Option<u64>,
}

/// Executes TTL root expiry, optional budget-based eviction, and optional
/// store-wide `nix-store --gc` for `view`.
///
/// # Errors
///
/// Returns [`OpsError::Internal`] if TTL expiry, eviction scoring, or
/// `nix-store --gc` fails.
pub async fn run_view_gc(
    state: &AppState,
    view: &str,
    opts: GcOptions,
) -> Result<GcSummary, OpsError> {
    let expired = if opts.dry_run {
        evict::find_expired_ttl_roots(&state.views, view)
    } else {
        evict::expire_ttl_roots(&state.views, view)
    }
    .map_err(|error| {
        tracing::error!(view = %view, %error, "TTL expiry failed");
        OpsError::Internal(format!("TTL expiry: {error}"))
    })?;

    if !expired.is_empty() {
        tracing::info!(view = %view, count = expired.len(), "TTL roots expired");
    }

    let candidates = if let Some(max_size) = opts.max_size {
        let selected =
            evict::evict_until_budget(&state.store, &state.views, view, max_size, opts.dry_run)
                .map_err(|error| {
                    tracing::error!(view = %view, %error, "eviction failed");
                    OpsError::Internal(format!("eviction: {error}"))
                })?;
        if !selected.is_empty() {
            tracing::info!(
                view = %view,
                count = selected.len(),
                max_size,
                "eviction candidates selected"
            );
        }
        selected
    } else {
        Vec::new()
    };

    let collected_bytes = if opts.collect && !opts.dry_run {
        let mut command = Command::new("nix-store");
        command.envs(aos_nix_env()).arg("--gc").arg("--print-freed");

        let limits = aos_proc::CommandLimits::new()
            .timeout(NIX_GC_TIMEOUT)
            .kill_grace(NIX_GC_KILL_GRACE)
            .max_stdout_bytes(MAX_GC_STDOUT_BYTES)
            .max_stderr_bytes(MAX_GC_STDERR_BYTES)
            .stdout_policy(aos_proc::CapturePolicy::Truncate)
            .stderr_policy(aos_proc::CapturePolicy::Truncate);

        let output = aos_proc::run_bounded_async(command, &limits)
            .await
            .map_err(|error| {
                tracing::error!(view = %view, %error, "running nix-store --gc failed");
                OpsError::Internal(format!("running nix-store --gc: {error}"))
            })?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            tracing::error!(view = %view, %stderr, "nix-store --gc failed");
            return Err(OpsError::Internal(format!(
                "nix-store --gc failed: {stderr}"
            )));
        }

        if output.stdout_truncated {
            tracing::warn!(
                view = %view,
                limit = MAX_GC_STDOUT_BYTES,
                "nix-store --gc stdout exceeded capture cap; freed byte count may be unavailable"
            );
        }

        let stdout = String::from_utf8_lossy(&output.stdout);
        // nix-store --gc --print-freed outputs freed bytes on the last line.
        let freed_bytes: u64 = stdout
            .lines()
            .last()
            .and_then(|line| line.trim().parse().ok())
            .unwrap_or(0);
        tracing::info!(view = %view, freed_bytes, "nix-store --gc completed");
        Some(freed_bytes)
    } else {
        None
    };

    tracing::info!(
        view = %view,
        expired = expired.len(),
        evicted = candidates.len(),
        "GC completed"
    );

    Ok(GcSummary {
        expired: expired.len(),
        candidates,
        dry_run: opts.dry_run,
        collected_bytes,
    })
}

/// Issued short-lived JWT access token metadata.
#[derive(Debug, Clone)]
pub struct IssuedToken {
    /// Signed HS256 JWT.
    pub access_token: String,
    /// Token type (`"Bearer"`).
    pub token_type: &'static str,
    /// Access token TTL in seconds.
    pub expires_in: u64,
    /// Space-joined permissions granted by the provisioning token.
    pub scope: String,
    /// Provisioning token identifier (for audit logging).
    pub token_id: String,
}

/// Validates a long-lived provisioning secret and mints a short-lived JWT access
/// token.
///
/// # Errors
///
/// Returns [`OpsError::Unauthenticated`] if the secret is unknown, revoked, or
/// expired, or [`OpsError::Internal`] on token-store or JWT-signing failures.
pub fn exchange_provisioning_token(
    state: &AppState,
    secret: &str,
) -> Result<IssuedToken, OpsError> {
    let token_record = state
        .tokens
        .validate_token(secret)
        .map_err(|error| {
            tracing::error!(%error, "token validation error");
            OpsError::Internal(format!("token validation error: {error}"))
        })?
        .ok_or_else(|| {
            tracing::warn!("token exchange failed: invalid provisioning secret");
            OpsError::Unauthenticated("invalid provisioning secret".to_string())
        })?;

    let ttl = state.config.oauth2.access_token_ttl;
    let access_token =
        auth::create_access_token(&state.jwt_secret, &token_record, ttl).map_err(|error| {
            tracing::error!(%error, token_id = %token_record.id, "token creation error");
            OpsError::Internal(format!("token creation error: {error}"))
        })?;

    tracing::info!(token_id = %token_record.id, ttl, "access token issued");

    Ok(IssuedToken {
        access_token,
        token_type: "Bearer",
        expires_in: ttl,
        scope: token_record.permissions.join(" "),
        token_id: token_record.id,
    })
}
