//! Outbound webhook delivery: the native HTTP worker that drains the queue.
//!
//! The event taxonomy ([`WebhookEvent`]), the HMAC-SHA256 body [`sign_body`],
//! the db-enqueue [`dispatch`], and the [`backoff_secs`] retry schedule moved
//! to [`aos_hub_service::webhook`] so the Cloudflare Worker shares them; they
//! are re-exported here so the hub's `webhook::…` paths are stable. What stays
//! native is the delivery side: [`deliver_one`] `POST`s a queued delivery with
//! a hardened reqwest client (re-validating the URL through the SSRF guard
//! first), and [`run_delivery_worker`] sweeps the due queue on a tokio
//! interval.
//!
//! # Delivery wire format
//!
//! Every delivery is a single `POST` of the event's JSON payload as the raw
//! request body, with three hub-specific headers:
//!
//! ```text
//! POST <webhook.url>
//! Content-Type:    application/json
//! X-AOS-Event:     <event_type>
//! X-AOS-Signature: sha256=<hex>
//! X-AOS-Delivery-ID: <stable_delivery_id>
//!
//! <payload JSON bytes>
//! ```
//!
//! A `2xx` response marks the delivery `delivered`; any other status (or a
//! transport error) increments the attempt count and schedules a retry, up to
//! [`MAX_ATTEMPTS`], after which the delivery is `failed`.
//!
//! The Cloudflare Worker drains the same durable rows from both Queue delivery
//! jobs and its Cron backstop, forwarding the closed signed-header set through
//! the authenticated hardened-egress gateway.

use std::sync::Arc;
use std::time::Duration;

use crate::db::{Database, DueDelivery};
use aos_hub_model::secret_version::SecretVersionResolver;
use aos_hub_model::secret_version::verify_secret_fingerprint;

pub use aos_hub_model::webhook::DEFAULT_SIGNATURE_TOLERANCE_SECS;
pub use aos_hub_model::webhook::DELIVERY_SIGNATURE_VERSION;
pub use aos_hub_model::webhook::MAX_ATTEMPTS;
pub use aos_hub_model::webhook::WebhookEvent;
pub use aos_hub_model::webhook::backoff_secs;
pub use aos_hub_model::webhook::sign_body;
pub use aos_hub_model::webhook::sign_body_bytes;
pub use aos_hub_model::webhook::sign_delivery;
pub use aos_hub_model::webhook::sign_delivery_bytes;
pub use aos_hub_model::webhook::verify_delivery;
pub use aos_hub_model::webhook::verify_delivery_bytes;
pub use aos_hub_service::webhook::dispatch;

/// Per-request timeout for a delivery `POST`.
pub const DELIVERY_TIMEOUT_SECS: u64 = 15;

/// Safety margin, in seconds, required between the worst-case end of a `POST`
/// and `claim_expires_at` (`Hub.Control.Webhook.Posting.standard.margin`).
pub const DELIVERY_CLAIM_MARGIN_SECS: u64 = 10;

/// Lease duration, in seconds, acquired when claiming a batch of due deliveries.
pub const DELIVERY_LEASE_TTL_SECS: i64 = 60;

/// Maximum deliveries claimed per sequential worker pass.
///
/// Strictly bounded so the worst-case sequential posting window plus safety
/// margin (`DELIVERY_BATCH_SIZE * DELIVERY_TIMEOUT_SECS + DELIVERY_CLAIM_MARGIN_SECS`
/// = 55s) fits within [`DELIVERY_LEASE_TTL_SECS`] (60s), preventing lease
/// expiry and concurrent duplicate delivery while earlier items in the batch
/// time out (`Hub.Control.Webhook.Posting.Valid`).
pub const DELIVERY_BATCH_SIZE: u32 = 3;

/// Reports whether a sequential webhook posting batch fits strictly inside its lease.
#[must_use]
pub const fn posting_window_is_admissible(
    batch_size: u32,
    post_timeout_secs: u64,
    lease_ttl_secs: i64,
) -> bool {
    if batch_size == 0 || post_timeout_secs == 0 || lease_ttl_secs <= 0 {
        return false;
    }
    let Some(worst_case_secs) = (batch_size as u64).checked_mul(post_timeout_secs) else {
        return false;
    };
    worst_case_secs < lease_ttl_secs as u64
}

/// Reports whether a worker may start a webhook `POST` at `now_secs` without
/// risking overlap past `claim_expires_at` (`Hub.Control.Webhook.mayPost`:
/// `now + post_timeout + margin <= claim_expires_at`).
#[must_use]
pub const fn may_start_delivery_post(
    now_secs: i64,
    post_timeout_secs: u64,
    margin_secs: u64,
    claim_expires_at: i64,
) -> bool {
    if now_secs < 0 || claim_expires_at <= 0 || post_timeout_secs == 0 {
        return false;
    }
    let Some(budget) = post_timeout_secs.checked_add(margin_secs) else {
        return false;
    };
    let Some(deadline) = (now_secs as u64).checked_add(budget) else {
        return false;
    };
    deadline <= claim_expires_at as u64
}

const _: () = assert!(
    posting_window_is_admissible(
        DELIVERY_BATCH_SIZE,
        DELIVERY_TIMEOUT_SECS,
        DELIVERY_LEASE_TTL_SECS,
    ),
    "webhook batch_size * post_timeout_secs must be strictly less than lease_ttl_secs"
);

const _: () = assert!(
    (DELIVERY_BATCH_SIZE as u64) * DELIVERY_TIMEOUT_SECS + DELIVERY_CLAIM_MARGIN_SECS
        <= DELIVERY_LEASE_TTL_SECS as u64,
    "webhook batch_size * post_timeout_secs + margin must fit within lease_ttl_secs"
);

/// Interval, in seconds, between delivery-worker sweeps of the due queue.
const WORKER_INTERVAL_SECS: u64 = 5;

/// Attempt to deliver one queued delivery, recording the outcome.
///
/// `POST`s the delivery's payload to its webhook URL with the `X-AOS-Event`
/// and `X-AOS-Signature` headers, then updates the row:
///
/// - a `2xx` response marks it `delivered`;
/// - any other status, or a transport error, increments `attempts` and either
///   schedules the next retry (`pending`, `next_attempt_at = now +
///   backoff_secs`) or, once [`MAX_ATTEMPTS`] is reached, marks it `failed`.
///
/// Before the `POST`, the delivery URL is re-validated against the SSRF guard
/// ([`crate::fetch::is_safe_remote_url`]) as defense in depth: a row written
/// before this guard existed, or one whose host now resolves internally, is
/// marked `failed` immediately (not retried — the target is structurally
/// rejected, so retries would never succeed) and never `POST`ed.
///
/// Returns `true` when the delivery succeeded.
///
/// # Errors
///
/// Returns an error only when recording the outcome to the database fails; a
/// failed `POST` or an SSRF-guard rejection is a normal (recorded) outcome, not
/// an error.
pub async fn deliver_one(
    http: &reqwest::Client,
    db: &Database,
    secrets: &dyn SecretVersionResolver,
    delivery: &DueDelivery,
) -> anyhow::Result<bool> {
    // Defense in depth against TOCTOU / pre-guard rows: never POST to a target
    // the SSRF guard rejects. Mark it failed rather than retried — the rejection
    // is structural, so no future attempt would pass.
    if crate::fetch::is_safe_remote_url(&delivery.url).is_err() {
        tracing::warn!(
            webhook_id = delivery.webhook_id,
            "rejecting webhook delivery: url fails SSRF guard"
        );
        db.mark_delivery(
            delivery.id,
            &delivery.claim_token,
            "failed",
            None,
            delivery.attempts + 1,
            None,
        )
        .await?;
        return Ok(false);
    }
    let secret = match secrets.resolve(&delivery.secret_version_ref).await {
        Ok(secret) => secret,
        Err(_) => {
            tracing::error!(
                webhook_id = delivery.webhook_id,
                "webhook signing credential could not be resolved"
            );
            schedule_retry(db, delivery, None, delivery.attempts + 1).await?;
            return Ok(false);
        }
    };
    if verify_secret_fingerprint(&secret, &delivery.credential_fingerprint).is_err() {
        tracing::error!(
            webhook_id = delivery.webhook_id,
            "webhook signing credential fingerprint mismatch"
        );
        drop(secret);
        db.mark_delivery(
            delivery.id,
            &delivery.claim_token,
            "failed",
            None,
            delivery.attempts + 1,
            None,
        )
        .await?;
        return Ok(false);
    }
    let timestamp = u64::try_from(now().max(0)).unwrap_or(0);
    let signature = sign_body_bytes(secret.expose_bytes(), delivery.payload.as_bytes());
    let signature_v1 = sign_delivery_bytes(
        secret.expose_bytes(),
        &delivery.delivery_id,
        timestamp,
        delivery.payload.as_bytes(),
    );
    drop(secret);
    let response = http
        .post(&delivery.url)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .header("X-AOS-Event", &delivery.event)
        .header("X-AOS-Signature", signature)
        .header("X-AOS-Signature-V1", signature_v1)
        .header("X-AOS-Timestamp", timestamp.to_string())
        .header("X-AOS-Delivery-ID", &delivery.delivery_id)
        .timeout(Duration::from_secs(DELIVERY_TIMEOUT_SECS))
        .body(delivery.payload.clone())
        .send()
        .await;

    let attempts = delivery.attempts + 1;
    match response {
        Ok(resp) if resp.status().is_success() => {
            let code = resp.status().as_u16() as i64;
            db.mark_delivery(
                delivery.id,
                &delivery.claim_token,
                "delivered",
                Some(code),
                attempts,
                None,
            )
            .await?;
            Ok(true)
        }
        Ok(resp) => {
            let code = resp.status().as_u16() as i64;
            schedule_retry(db, delivery, Some(code), attempts).await?;
            Ok(false)
        }
        Err(err) => {
            let err = err.without_url();
            tracing::warn!(
                webhook_id = delivery.webhook_id,
                error = %err,
                "webhook delivery POST failed"
            );
            schedule_retry(db, delivery, None, attempts).await?;
            Ok(false)
        }
    }
}

/// Record a failed attempt: schedule a backed-off retry, or mark `failed` once
/// the attempt cap is reached.
async fn schedule_retry(
    db: &Database,
    delivery: &DueDelivery,
    response_code: Option<i64>,
    attempts: i64,
) -> anyhow::Result<()> {
    if attempts >= MAX_ATTEMPTS {
        db.mark_delivery(
            delivery.id,
            &delivery.claim_token,
            "failed",
            response_code,
            attempts,
            None,
        )
        .await?;
    } else {
        let next = now() + backoff_secs(attempts);
        db.mark_delivery(
            delivery.id,
            &delivery.claim_token,
            "pending",
            response_code,
            attempts,
            Some(next),
        )
        .await?;
    }
    Ok(())
}

/// Runs one bounded sweep of due outbound webhook deliveries.
///
/// Called periodically by the task supervisor inside `aos-hub serve` and by
/// [`run_delivery_worker`].
pub async fn deliver_due_pass(
    db: &Database,
    http: &reqwest::Client,
    secrets: &dyn SecretVersionResolver,
) {
    let due = match db
        .claim_due_deliveries(now(), DELIVERY_BATCH_SIZE, DELIVERY_LEASE_TTL_SECS)
        .await
    {
        Ok(due) => due,
        Err(err) => {
            tracing::warn!(error = %format!("{err:#}"), "listing due webhook deliveries");
            return;
        }
    };
    for delivery in &due {
        // Re-check remaining claim budget before every POST (`CTL-15`,
        // `Hub.Control.Webhook.mayPost`) so a slow earlier attempt cannot push
        // a later item past `claim_expires_at` into concurrent duplicate
        // delivery after another worker reclaims it.
        if !may_start_delivery_post(
            now(),
            DELIVERY_TIMEOUT_SECS,
            DELIVERY_CLAIM_MARGIN_SECS,
            delivery.claim_expires_at,
        ) {
            tracing::warn!(
                delivery_id = delivery.id,
                claim_expires_at = delivery.claim_expires_at,
                "skipping webhook delivery POST: remaining claim lease is below timeout plus margin"
            );
            continue;
        }
        if let Err(err) = deliver_one(http, db, secrets, delivery).await {
            tracing::warn!(
                delivery_id = delivery.id,
                error = %format!("{err:#}"),
                "recording webhook delivery outcome"
            );
        }
    }
}

/// Run the webhook delivery worker until the process exits.
///
/// Every [`WORKER_INTERVAL_SECS`] seconds it sweeps the queue for due
/// deliveries ([`Database::claim_due_deliveries`]) and attempts each in order. A
/// single failing endpoint cannot stall the others: each delivery's outcome is
/// recorded independently, and a recording error is logged rather than
/// aborting the loop. Spawn this once from the server's `serve` entry point.
///
pub async fn run_delivery_worker(
    db: Arc<Database>,
    http: reqwest::Client,
    secrets: Arc<dyn SecretVersionResolver>,
) {
    let mut tick = tokio::time::interval(Duration::from_secs(WORKER_INTERVAL_SECS));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        deliver_due_pass(&db, &http, secrets.as_ref()).await;
    }
}

/// Current Unix time in seconds.
fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn webhook_posting_window_fits_strictly_within_lease_ttl() {
        assert!(posting_window_is_admissible(
            DELIVERY_BATCH_SIZE,
            DELIVERY_TIMEOUT_SECS,
            DELIVERY_LEASE_TTL_SECS,
        ));
        // Previous 100 * 15s >= 30s violated the lease window.
        assert!(!posting_window_is_admissible(100, 15, 30));
        // Boundary equality (4 * 15s == 60s) is rejected; strictly less is required.
        assert!(!posting_window_is_admissible(4, 15, 60));
        assert!(posting_window_is_admissible(3, 15, 60));
        assert!(posting_window_is_admissible(3, 10, 45));
        // Zero, negative, and overflowing inputs are rejected.
        assert!(!posting_window_is_admissible(0, 15, 60));
        assert!(!posting_window_is_admissible(1, 0, 60));
        assert!(!posting_window_is_admissible(1, 15, 0));
        assert!(!posting_window_is_admissible(1, 15, -10));
        assert!(!posting_window_is_admissible(u32::MAX, u64::MAX, i64::MAX));
    }

    #[test]
    fn may_start_delivery_post_enforces_post_timeout_plus_margin_before_claim_expiry() {
        // Standard rule: lease 30, timeout 15, margin 10 -> allowed up to now = 5, refused at 6.
        assert!(may_start_delivery_post(0, 15, 10, 30));
        assert!(may_start_delivery_post(5, 15, 10, 30));
        assert!(!may_start_delivery_post(6, 15, 10, 30));
        assert!(!may_start_delivery_post(30, 15, 10, 30));
        // Native constants: batch 3 under 60s lease with 15s timeout + 10s margin.
        assert!(may_start_delivery_post(
            35,
            DELIVERY_TIMEOUT_SECS,
            DELIVERY_CLAIM_MARGIN_SECS,
            60,
        ));
        assert!(!may_start_delivery_post(
            36,
            DELIVERY_TIMEOUT_SECS,
            DELIVERY_CLAIM_MARGIN_SECS,
            60,
        ));
        assert!(!may_start_delivery_post(100, 15, 10, 0));
    }
}
