//! The Durable Object implementation of the shared [`Coordinator`] port
//! (wasm32-only).
//!
//! RFC-0004 chapter 14 routes the hub's *atomic* state — fixed-window rate
//! limits, the publish lease, channel anti-rollback floors — through a
//! **Durable Object**, whose single global instance and serialized execution
//! give strict serializability without a per-request SQL round-trip (and without
//! a write on the read path). Workers KV cannot serve this (eventually
//! consistent, ~1 write/sec/key, no atomic increment).
//!
//! Two pieces live here:
//!
//! - [`CoordinatorObject`] — the Durable Object class. Its `fetch` decodes a
//!   [`Command`] and runs it against the DO's transactional storage
//!   (`state.storage()`), so all of a deployment's coordinator operations,
//!   routed to one instance ([`COORDINATOR_INSTANCE`]), are serialized.
//! - [`WorkerCoordinator`] — the client: an
//!   [`aos_hub_service::coordinator::Coordinator`] that forwards each operation to
//!   the DO over its stub. The native hub uses the in-process
//!   [`InMemoryCoordinator`](aos_hub_service::coordinator::InMemoryCoordinator)
//!   behind the same port.
//!
//! # Storage keys
//!
//! ```text
//! c:{class}:{key}:{window}  -> i64   fixed-window attempt count
//! l:{key}                   -> Lease holder + deadline (publish lease)
//! f:{key}                   -> i64   monotonic floor (channel anti-rollback)
//! ```
//!
//! The wire format between client and DO is a small JSON [`Command`] /
//! [`CmdReply`]; the DO is reached at a synthetic `https://coordinator/` URL
//! (the host/path are irrelevant — the stub routes by object id, not URL).

use std::time::Duration;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use wasm_bindgen::JsValue;
use worker::{
    durable_object, DurableObject, Env, ListOptions, Method, ObjectNamespace, Request, RequestInit,
    Response, State,
};

use crate::coordinator_protocol::{
    decode_reply, is_expired_counter_key, parse_counter_key_window, previous_counter_key, CmdReply,
    Command, COUNTER_KEY_PREFIX,
};
use aos_hub_service::coordinator::Coordinator;

/// The single DO instance every coordinator operation routes to.
///
/// One instance serializes all of a deployment's rate-limit/lease/floor
/// operations. (Per-tenant sharding — a DO per registry — is RFC-0004 ch.14
/// Phase E, where the tenant DO also owns the tenant's SQLite state.)
const COORDINATOR_INSTANCE: &str = "global";

/// Bounded page size when sweeping expired `c:*` counter keys in `alarm()`.
const COUNTER_PRUNE_PAGE_LIMIT: usize = 500;

/// Alarm cadence (seconds) for sweeping expired `c:*` rate-limit windows.
const COUNTER_PRUNE_ALARM_SECS: u64 = 300;

/// Fixed rate-limit window width in seconds (matches `aos_hub_service::ratelimit`).
const RATE_LIMIT_WINDOW_SECS: i64 = 60;

/// A stored lease: holder and the unix-second deadline.
#[derive(Debug, Serialize, Deserialize)]
struct Lease {
    holder: String,
    deadline: i64,
}

/// The coordinator Durable Object: serializes counters, leases, and floors.
#[durable_object]
pub struct CoordinatorObject {
    state: State,
}

impl DurableObject for CoordinatorObject {
    fn new(state: State, _env: Env) -> Self {
        CoordinatorObject { state }
    }

    async fn fetch(&self, mut req: Request) -> worker::Result<Response> {
        let cmd: Command = req.json().await?;
        let storage = self.state.storage();
        let reply = match cmd {
            Command::Admit {
                class,
                key,
                window,
                budget,
            } => {
                let skey = format!("{COUNTER_KEY_PREFIX}{class}:{key}:{window}");
                let current: i64 = storage.get(&skey).await?.unwrap_or(0);
                let admitted = current < budget;
                if admitted {
                    storage.put(&skey, current + 1).await?;
                    // Reclaim the immediately preceding bucket on hot keys and ensure
                    // the periodic alarm is armed to sweep idle/one-shot windows.
                    if let Some(prev) = previous_counter_key(&class, &key, window) {
                        let _ = storage.delete(&prev).await;
                    }
                    if window > 0 && storage.get_alarm().await?.is_none() {
                        let _ = storage
                            .set_alarm(Duration::from_secs(COUNTER_PRUNE_ALARM_SECS))
                            .await;
                    }
                }
                CmdReply::Admission { admitted }
            }
            Command::AcquireLease {
                key,
                holder,
                ttl,
                now,
            } => {
                let skey = format!("l:{key}");
                if ttl <= 0 {
                    return Err(worker::Error::RustError(
                        "coordinator lease TTL must be positive".into(),
                    ));
                }
                let deadline = now.checked_add(ttl).ok_or_else(|| {
                    worker::Error::RustError("coordinator lease deadline overflow".into())
                })?;
                let existing: Option<Lease> = storage.get(&skey).await?;
                match existing {
                    Some(lease) if lease.deadline > now && lease.holder != holder => {
                        CmdReply::Lease {
                            acquired: false,
                            conflict: Some(lease.holder),
                        }
                    }
                    _ => {
                        storage.put(&skey, Lease { holder, deadline }).await?;
                        CmdReply::Lease {
                            acquired: true,
                            conflict: None,
                        }
                    }
                }
            }
            Command::ReleaseLease { key, holder } => {
                let skey = format!("l:{key}");
                let existing: Option<Lease> = storage.get(&skey).await?;
                if existing.is_some_and(|lease| lease.holder == holder) {
                    storage.delete(&skey).await?;
                }
                CmdReply::Released
            }
            Command::AdvanceFloor { key, value } => {
                let skey = format!("f:{key}");
                let current: Option<i64> = storage.get(&skey).await?;
                let accepted = current.is_none_or(|c| value > c);
                if accepted {
                    storage.put(&skey, value).await?;
                }
                CmdReply::Floor { accepted }
            }
        };
        Response::from_json(&reply)
    }

    async fn alarm(&self) -> worker::Result<Response> {
        let storage = self.state.storage();
        // Keep a 2-window safety margin so in-flight requests around minute
        // boundaries are never disturbed.
        let cutoff_window = aos_hub_model::clock::now_unix_secs()
            .div_euclid(RATE_LIMIT_WINDOW_SECS)
            .saturating_sub(2);
        let page = storage
            .list_with_options(
                ListOptions::new()
                    .prefix(COUNTER_KEY_PREFIX)
                    .limit(COUNTER_PRUNE_PAGE_LIMIT),
            )
            .await?;
        let entries = js_sys::try_iter(&page.entries())
            .map_err(|_| worker::Error::RustError("coordinator counter page unavailable".into()))?
            .ok_or_else(|| {
                worker::Error::RustError("coordinator counter page not iterable".into())
            })?;

        let mut scanned = 0usize;
        let mut expired = Vec::new();
        let mut live_windowed = false;
        for entry in entries {
            let pair = js_sys::Array::from(&entry.map_err(|_| {
                worker::Error::RustError("coordinator counter entry unavailable".into())
            })?);
            let Some(key) = pair.get(0).as_string() else {
                continue;
            };
            scanned += 1;
            if is_expired_counter_key(&key, cutoff_window) {
                expired.push(key);
            } else if parse_counter_key_window(&key).is_some_and(|w| w > 0) {
                live_windowed = true;
            }
        }

        // Durable Object `delete_multiple` accepts up to 128 keys per batch.
        for chunk in expired.chunks(128) {
            storage.delete_multiple(chunk.to_vec()).await?;
        }

        if scanned >= COUNTER_PRUNE_PAGE_LIMIT && !expired.is_empty() {
            storage.set_alarm(Duration::from_secs(1)).await?;
        } else if live_windowed {
            storage
                .set_alarm(Duration::from_secs(COUNTER_PRUNE_ALARM_SECS))
                .await?;
        }

        Response::ok("ok")
    }
}

/// A [`Coordinator`] that forwards each operation to the [`CoordinatorObject`]
/// Durable Object over its stub.
///
/// Built per request from the bound DO namespace; every operation routes to the
/// single [`COORDINATOR_INSTANCE`] so they are globally serialized.
pub struct WorkerCoordinator {
    namespace: ObjectNamespace,
}

impl WorkerCoordinator {
    /// Builds the client from the Worker environment's DO binding.
    ///
    /// # Errors
    ///
    /// Returns an error if the `COORDINATOR` Durable Object binding is missing.
    pub fn from_env(env: &Env) -> worker::Result<WorkerCoordinator> {
        Ok(WorkerCoordinator {
            namespace: env.durable_object(crate::handlers::bindings::COORDINATOR)?,
        })
    }

    /// Sends one [`Command`] to the DO and decodes its [`CmdReply`].
    async fn call(&self, cmd: &Command) -> anyhow::Result<CmdReply> {
        let stub = self
            .namespace
            .id_from_name(COORDINATOR_INSTANCE)
            .and_then(|id| id.get_stub())
            .map_err(|err| anyhow::anyhow!("coordinator stub: {err}"))?;
        let body = serde_json::to_string(cmd)?;
        let mut init = RequestInit::new();
        init.with_method(Method::Post)
            .with_body(Some(JsValue::from_str(&body)));
        let req = Request::new_with_init("https://coordinator/", &init)
            .map_err(|err| anyhow::anyhow!("coordinator request: {err}"))?;
        let mut resp = stub
            .fetch_with_request(req)
            .await
            .map_err(|err| anyhow::anyhow!("coordinator fetch: {err}"))?;
        let status = resp.status_code();
        let body = resp
            .bytes()
            .await
            .map_err(|err| anyhow::anyhow!("coordinator response body: {err}"))?;
        anyhow::ensure!(
            (200..300).contains(&status),
            "coordinator returned HTTP {status}"
        );
        decode_reply(&body)
    }
}

#[async_trait(?Send)]
impl Coordinator for WorkerCoordinator {
    async fn admit(
        &self,
        class: &str,
        key: &str,
        window: i64,
        budget: i64,
    ) -> anyhow::Result<bool> {
        self.call(&Command::Admit {
            class: class.to_string(),
            key: key.to_string(),
            window,
            budget,
        })
        .await?
        .into_admission()
    }

    async fn acquire_lease(
        &self,
        key: &str,
        holder: &str,
        ttl_secs: i64,
        now: i64,
    ) -> anyhow::Result<Option<String>> {
        self.call(&Command::AcquireLease {
            key: key.to_string(),
            holder: holder.to_string(),
            ttl: ttl_secs,
            now,
        })
        .await?
        .into_lease()
    }

    async fn release_lease(&self, key: &str, holder: &str) -> anyhow::Result<()> {
        self.call(&Command::ReleaseLease {
            key: key.to_string(),
            holder: holder.to_string(),
        })
        .await?
        .into_release()
    }

    async fn advance_floor(&self, key: &str, value: i64) -> anyhow::Result<bool> {
        self.call(&Command::AdvanceFloor {
            key: key.to_string(),
            value,
        })
        .await?
        .into_floor()
    }
}
