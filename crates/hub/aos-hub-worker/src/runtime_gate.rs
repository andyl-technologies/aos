//! Wakes serialized Worker requests promptly while retaining runtime I/O.
//!
//! Workerd needs a runtime event while a request waits on isolate-local state.
//! A pending timer supplies that event; the mutex still wakes the request as
//! soon as its owner releases it. Timer ticks never grant a permit.

use std::{future::Future, sync::Arc};

use futures_util::{future::Either, lock::Mutex, lock::OwnedMutexGuard};

/// Maximum interval (seconds) between schema-identity drift re-checks inside a
/// long-lived Worker Durable Object activation (`LIFE-4`, matching native
/// `serve_cmd`).
pub(crate) const WORKER_SCHEMA_DRIFT_RECHECK_SECS: i64 = 30;

/// Action required by [`SchemaDriftRecheckTracker::check_at`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SchemaCheckAction {
    /// First activation (or after a prior failure): run full schema migration
    /// and window admission.
    Migrate,
    /// Schema was already verified within [`WORKER_SCHEMA_DRIFT_RECHECK_SECS`].
    Fresh,
    /// More than [`WORKER_SCHEMA_DRIFT_RECHECK_SECS`] elapsed (or the clock
    /// stepped backwards): re-verify schema identity and
    /// `minimum_serving_generation` before serving.
    RecheckDrift,
}

/// Replica-visible schema-drift status exposed to Worker `/healthz` and
/// `/-/health` probes (`LIFE-4`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SchemaDriftStatus {
    /// No schema drift has been observed on this activation.
    Healthy,
    /// Schema lineage or `minimum_serving_generation` drifted outside the
    /// Worker binary's serving window.
    Drifted {
        /// Human-readable drift diagnostic recorded at detection time.
        reason: String,
    },
}

/// Tracks initial migration and bounded periodic schema-drift re-verification
/// for a Worker `HubDb` Durable Object activation (`LIFE-4`).
#[derive(Debug, Default)]
pub(crate) struct SchemaDriftRecheckTracker {
    last_verified_at: Option<i64>,
    drift_reason: Option<String>,
}

impl SchemaDriftRecheckTracker {
    /// Decides whether the caller must migrate, re-check schema drift, or may
    /// serve immediately at Unix timestamp `now`.
    #[must_use]
    pub(crate) fn check_at(&self, now: i64) -> SchemaCheckAction {
        let Some(last) = self.last_verified_at else {
            return SchemaCheckAction::Migrate;
        };
        if now < last || now.saturating_sub(last) >= WORKER_SCHEMA_DRIFT_RECHECK_SECS {
            SchemaCheckAction::RecheckDrift
        } else {
            SchemaCheckAction::Fresh
        }
    }

    /// Always forces a live verification for `/healthz` and `/-/health` probes
    /// so a drifted replica fails readiness immediately without waiting for the
    /// 30-second periodic cadence (`LIFE-4`).
    #[must_use]
    pub(crate) fn check_for_health_probe(&self) -> SchemaCheckAction {
        if self.last_verified_at.is_some() {
            SchemaCheckAction::RecheckDrift
        } else {
            SchemaCheckAction::Migrate
        }
    }

    /// Records a successful migration or drift re-check at `now`.
    pub(crate) fn mark_verified(&mut self, now: i64) {
        self.last_verified_at = Some(now);
        self.drift_reason = None;
    }

    /// Clears the verified timestamp and records replica-visible drift status
    /// so subsequent requests and readiness probes stay failed-closed until
    /// schema admission succeeds again.
    pub(crate) fn invalidate(&mut self) {
        self.last_verified_at = None;
    }

    /// Records an observed schema-drift failure and invalidates the cached
    /// verification window (`LIFE-4`).
    pub(crate) fn record_drift(&mut self, reason: impl Into<String>) {
        self.last_verified_at = None;
        self.drift_reason = Some(reason.into());
    }

    /// Returns the replica-visible schema-drift status.
    #[must_use]
    pub(crate) fn status(&self) -> SchemaDriftStatus {
        match &self.drift_reason {
            Some(reason) => SchemaDriftStatus::Drifted {
                reason: reason.clone(),
            },
            None => SchemaDriftStatus::Healthy,
        }
    }
}

/// Evaluates the HTTP status code, `x-aos-schema-drift` header value, and body
/// returned by Worker `/healthz` and `/-/health` probes (`LIFE-4`).
#[must_use]
pub(crate) fn worker_health_probe_outcome(
    schema_check: std::result::Result<(), &str>,
) -> (u16, &'static str, &'static str) {
    match schema_check {
        Ok(()) => (200, "0", "ok\n"),
        Err(_) => (503, "1", "degraded (schema drift)\n"),
    }
}

/// Active binding wiring observed when a Worker isolate or Durable Object
/// initializes its request runtime (`RUN-12`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct WorkerMechanismWiring {
    /// `true` for Hybrid Worker front/executor; `false` for Worker-only mode.
    pub hybrid: bool,
    /// `true` when the `COORDINATOR` Durable Object publish-lease binding is wired.
    pub coordinator_publish_lease_wired: bool,
    /// `true` when record-first `worker_job_executions` SQL persistence is wired.
    pub worker_jobs_sql_wired: bool,
    /// `true` when `HUB_HYBRID_INGRESS_KEY` is wired for signed ingress envelopes.
    pub hybrid_ingress_key_wired: bool,
    /// `true` when `HYBRID_OBJECT_GUARD` and `HUB_STORAGE_WORK_KEY` are wired for
    /// conditional storage-work execution.
    pub storage_work_guard_wired: bool,
}

/// Builds the startup coordination mechanism evidence manifest for the active
/// Worker runtime wiring (`RUN-12`).
#[must_use]
pub(crate) fn build_worker_startup_mechanism_manifest(
    wiring: &WorkerMechanismWiring,
) -> Vec<aos_hub_db::coordination_manifest::CoordinationMechanismDeclaration> {
    use aos_hub_db::coordination_manifest::{
        CoordinationMechanismDeclaration, MechanismGuardEvidence, MechanismKind,
    };

    let mut mechanisms = vec![CoordinationMechanismDeclaration {
        name: "edge_rate_limiter",
        kind: MechanismKind::ProcessLocalOptimization,
        durable: false,
        guards: Vec::new(),
        token_carried_in_commit: false,
    }];

    if wiring.hybrid {
        mechanisms.push(CoordinationMechanismDeclaration {
            name: "hybrid_ingress_signing",
            kind: MechanismKind::Exclusion,
            durable: wiring.hybrid_ingress_key_wired,
            guards: if wiring.hybrid_ingress_key_wired {
                vec![
                    MechanismGuardEvidence {
                        name: "hybrid_ingress.signed_assertion",
                        observation_only: false,
                    },
                    MechanismGuardEvidence {
                        name: "hybrid_ingress.deployment_incarnation",
                        observation_only: false,
                    },
                    MechanismGuardEvidence {
                        name: "egress_request_nonces.nonce",
                        observation_only: false,
                    },
                ]
            } else {
                Vec::new()
            },
            token_carried_in_commit: wiring.hybrid_ingress_key_wired,
        });
        mechanisms.push(CoordinationMechanismDeclaration {
            name: "storage_work_object_guard",
            kind: MechanismKind::Exclusion,
            durable: wiring.storage_work_guard_wired,
            guards: if wiring.storage_work_guard_wired {
                vec![
                    MechanismGuardEvidence {
                        name: "object_guard_do.operation_id",
                        observation_only: false,
                    },
                    MechanismGuardEvidence {
                        name: "object_guard_do.expected_provider_version",
                        observation_only: false,
                    },
                ]
            } else {
                Vec::new()
            },
            token_carried_in_commit: wiring.storage_work_guard_wired,
        });
    } else {
        mechanisms.push(CoordinationMechanismDeclaration {
            name: "publish_lease",
            kind: MechanismKind::Exclusion,
            durable: wiring.coordinator_publish_lease_wired,
            guards: if wiring.coordinator_publish_lease_wired {
                vec![
                    MechanismGuardEvidence {
                        name: "coordinator_do.publish_lease_owner",
                        observation_only: false,
                    },
                    MechanismGuardEvidence {
                        name: "coordinator_do.publish_lease_expiry",
                        observation_only: false,
                    },
                    MechanismGuardEvidence {
                        name: "instance_config.restore_reconciliation_pending",
                        observation_only: false,
                    },
                ]
            } else {
                Vec::new()
            },
            token_carried_in_commit: wiring.coordinator_publish_lease_wired,
        });
        mechanisms.push(CoordinationMechanismDeclaration {
            name: "worker_job_executions",
            kind: MechanismKind::Exclusion,
            durable: wiring.worker_jobs_sql_wired,
            guards: if wiring.worker_jobs_sql_wired {
                vec![
                    MechanismGuardEvidence {
                        name: "worker_job_executions.claim_token",
                        observation_only: false,
                    },
                    MechanismGuardEvidence {
                        name: "worker_job_executions.lease_expires_at",
                        observation_only: false,
                    },
                    MechanismGuardEvidence {
                        name: "instance_config.deployment_incarnation",
                        observation_only: false,
                    },
                ]
            } else {
                Vec::new()
            },
            token_carried_in_commit: wiring.worker_jobs_sql_wired,
        });
        mechanisms.push(CoordinationMechanismDeclaration {
            name: "controller_leases",
            kind: MechanismKind::Exclusion,
            durable: true,
            guards: vec![
                MechanismGuardEvidence {
                    name: "controller_leases.lease_id",
                    observation_only: false,
                },
                MechanismGuardEvidence {
                    name: "controller_leases.generation",
                    observation_only: false,
                },
                MechanismGuardEvidence {
                    name: "controller_leases.expires_at",
                    observation_only: false,
                },
            ],
            token_carried_in_commit: true,
        });
        mechanisms.push(CoordinationMechanismDeclaration {
            name: "placement_scan_claims",
            kind: MechanismKind::Exclusion,
            durable: true,
            guards: vec![
                MechanismGuardEvidence {
                    name: "placement_scan_claims.claim_token",
                    observation_only: false,
                },
                MechanismGuardEvidence {
                    name: "placement_scan_claims.operation_resource_version",
                    observation_only: false,
                },
                MechanismGuardEvidence {
                    name: "instance_config.deployment_incarnation",
                    observation_only: false,
                },
            ],
            token_carried_in_commit: true,
        });
    }

    mechanisms
}

/// Evaluates the Worker's startup coordination mechanism manifest fail-closed
/// (`RUN-12`).
///
/// # Errors
///
/// Returns an error naming any unfenced exclusion mechanism for the active
/// Worker or Hybrid topology.
pub(crate) fn validate_worker_startup_mechanisms(
    wiring: &WorkerMechanismWiring,
) -> anyhow::Result<()> {
    let mode = if wiring.hybrid {
        aos_hub_db::coordination_manifest::DeploymentTopologyMode::Hybrid
    } else {
        aos_hub_db::coordination_manifest::DeploymentTopologyMode::WorkerOnly
    };
    let manifest = build_worker_startup_mechanism_manifest(wiring);
    aos_hub_db::coordination_manifest::validate_startup_mechanism_manifest(mode, &manifest)
}

/// Acquires one gate with runtime timers keeping a contended request alive.
#[cfg(target_arch = "wasm32")]
pub(crate) async fn acquire(
    gate: Arc<Mutex<()>>,
    interval: std::time::Duration,
) -> OwnedMutexGuard<()> {
    acquire_with_ticks(gate, || worker::Delay::from(interval)).await
}

async fn acquire_with_ticks<T: Future<Output = ()>>(
    gate: Arc<Mutex<()>>,
    mut tick: impl FnMut() -> T,
) -> OwnedMutexGuard<()> {
    if let Some(permit) = gate.try_lock_owned() {
        return permit;
    }

    // Retain the registered lock future across timer ticks. Polling only
    // try_lock after each timer would delay every contended binding lookup.
    let mut pending = Box::pin(gate.lock_owned());
    loop {
        match futures_util::future::select(pending, Box::pin(tick())).await {
            Either::Left((permit, _)) => return permit,
            Either::Right(((), next)) => pending = next,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        cell::Cell,
        sync::atomic::{AtomicUsize, Ordering},
        task::{Context, Poll},
    };

    use futures_util::{future, task::ArcWake};

    use super::*;

    #[derive(Default)]
    struct WakeCount(AtomicUsize);

    impl ArcWake for WakeCount {
        fn wake_by_ref(this: &Arc<Self>) {
            this.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[test]
    fn release_wakes_the_waiter_without_waiting_for_a_timer() {
        let gate = Arc::new(Mutex::new(()));
        let held = gate.try_lock_owned().unwrap();
        let wake = Arc::new(WakeCount::default());
        let waker = futures_util::task::waker(Arc::clone(&wake));
        let mut context = Context::from_waker(&waker);
        let mut waiting = Box::pin(acquire_with_ticks(Arc::clone(&gate), future::pending));

        assert!(waiting.as_mut().poll(&mut context).is_pending());
        assert_eq!(wake.0.load(Ordering::SeqCst), 0);

        drop(held);

        assert!(wake.0.load(Ordering::SeqCst) > 0);
        let Poll::Ready(permit) = waiting.as_mut().poll(&mut context) else {
            panic!("a released gate must not wait for its pending timer");
        };
        assert!(gate.try_lock_owned().is_none());
        drop(permit);
        assert!(gate.try_lock_owned().is_some());
    }

    #[test]
    fn timer_ticks_keep_waiting_for_the_original_gate() {
        let gate = Arc::new(Mutex::new(()));
        let held = gate.try_lock_owned().unwrap();
        let ticks = Cell::new(0);
        let mut waiting = Box::pin(acquire_with_ticks(Arc::clone(&gate), || {
            let index = ticks.get();
            ticks.set(index + 1);
            if index == 0 {
                Either::Left(future::ready(()))
            } else {
                Either::Right(future::pending())
            }
        }));
        let waker = futures_util::task::noop_waker();
        let mut context = Context::from_waker(&waker);

        assert!(waiting.as_mut().poll(&mut context).is_pending());
        assert_eq!(ticks.get(), 2);
        assert!(gate.try_lock_owned().is_none());

        drop(held);

        assert!(waiting.as_mut().poll(&mut context).is_ready());
        assert_eq!(ticks.get(), 2);
    }

    #[test]
    fn cancelling_a_waiter_does_not_retain_a_permit() {
        let gate = Arc::new(Mutex::new(()));
        let held = gate.try_lock_owned().unwrap();
        let mut waiting = Box::pin(acquire_with_ticks(Arc::clone(&gate), future::pending));
        let waker = futures_util::task::noop_waker();
        let mut context = Context::from_waker(&waker);
        assert!(waiting.as_mut().poll(&mut context).is_pending());

        drop(waiting);
        drop(held);

        assert!(gate.try_lock_owned().is_some());
    }

    #[test]
    fn an_uncontended_gate_needs_no_timer() {
        let gate = Arc::new(Mutex::new(()));
        let ticks = Cell::new(0);
        let mut waiting = Box::pin(acquire_with_ticks(Arc::clone(&gate), || {
            ticks.set(ticks.get() + 1);
            future::pending::<()>()
        }));
        let waker = futures_util::task::noop_waker();
        let mut context = Context::from_waker(&waker);

        let Poll::Ready(permit) = waiting.as_mut().poll(&mut context) else {
            panic!("an uncontended gate must be ready");
        };
        assert!(gate.try_lock_owned().is_none());
        assert_eq!(ticks.get(), 0);
        drop(permit);
        assert!(gate.try_lock_owned().is_some());
    }

    #[test]
    fn schema_drift_recheck_tracker_enforces_30s_bound_and_fails_closed_on_drift() {
        let mut tracker = SchemaDriftRecheckTracker::default();
        assert_eq!(tracker.check_at(1_000), SchemaCheckAction::Migrate);

        tracker.mark_verified(1_000);
        assert_eq!(tracker.check_at(1_000), SchemaCheckAction::Fresh);
        assert_eq!(tracker.check_at(1_029), SchemaCheckAction::Fresh);
        assert_eq!(tracker.check_at(1_030), SchemaCheckAction::RecheckDrift);
        // Clock stepping backwards forces conservative re-check.
        assert_eq!(tracker.check_at(999), SchemaCheckAction::RecheckDrift);

        // Drift detection invalidates cached state so future calls fail closed
        // until re-admitted.
        tracker.invalidate();
        assert_eq!(tracker.check_at(1_031), SchemaCheckAction::Migrate);
    }

    #[test]
    fn health_probe_forces_live_drift_recheck_and_exposes_503_on_drift() {
        let mut tracker = SchemaDriftRecheckTracker::default();
        assert_eq!(tracker.status(), SchemaDriftStatus::Healthy);
        assert_eq!(tracker.check_for_health_probe(), SchemaCheckAction::Migrate);

        tracker.mark_verified(1_000);
        // Normal requests stay fresh within 30s, while `/healthz` always forces
        // an immediate drift re-check.
        assert_eq!(tracker.check_at(1_005), SchemaCheckAction::Fresh);
        assert_eq!(
            tracker.check_for_health_probe(),
            SchemaCheckAction::RecheckDrift
        );
        assert_eq!(worker_health_probe_outcome(Ok(())), (200, "0", "ok\n"));

        tracker.record_drift("minimum_serving_generation 33 exceeds binary 32");
        assert_eq!(
            tracker.status(),
            SchemaDriftStatus::Drifted {
                reason: "minimum_serving_generation 33 exceeds binary 32".into()
            }
        );
        assert_eq!(
            worker_health_probe_outcome(Err("drifted")),
            (503, "1", "degraded (schema drift)\n")
        );
    }

    #[test]
    fn worker_startup_mechanism_manifest_validates_worker_only_and_hybrid_fail_closed() {
        let valid_worker_only = WorkerMechanismWiring {
            hybrid: false,
            coordinator_publish_lease_wired: true,
            worker_jobs_sql_wired: true,
            hybrid_ingress_key_wired: false,
            storage_work_guard_wired: false,
        };
        validate_worker_startup_mechanisms(&valid_worker_only).unwrap();

        let missing_lease = WorkerMechanismWiring {
            coordinator_publish_lease_wired: false,
            ..valid_worker_only
        };
        let err = validate_worker_startup_mechanisms(&missing_lease).unwrap_err();
        assert!(err.to_string().contains("publish_lease"));

        let missing_jobs = WorkerMechanismWiring {
            worker_jobs_sql_wired: false,
            ..valid_worker_only
        };
        let err = validate_worker_startup_mechanisms(&missing_jobs).unwrap_err();
        assert!(err.to_string().contains("worker_job_executions"));

        let valid_hybrid = WorkerMechanismWiring {
            hybrid: true,
            coordinator_publish_lease_wired: false,
            worker_jobs_sql_wired: false,
            hybrid_ingress_key_wired: true,
            storage_work_guard_wired: true,
        };
        validate_worker_startup_mechanisms(&valid_hybrid).unwrap();

        let missing_guard = WorkerMechanismWiring {
            storage_work_guard_wired: false,
            ..valid_hybrid
        };
        let err = validate_worker_startup_mechanisms(&missing_guard).unwrap_err();
        assert!(err.to_string().contains("storage_work_object_guard"));

        let missing_ingress = WorkerMechanismWiring {
            hybrid_ingress_key_wired: false,
            ..valid_hybrid
        };
        let err = validate_worker_startup_mechanisms(&missing_ingress).unwrap_err();
        assert!(err.to_string().contains("hybrid_ingress_signing"));
    }
}
