//! Fault-injected journal contracts; these fixtures do not qualify a provider.

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::rc::Rc;

use super::*;

#[derive(Clone, Default)]
struct DurableState {
    scope: Option<ExternalObjectScope>,
    pending: Option<ExternalMutation>,
    receipts: BTreeMap<String, ExternalReceipt>,
}

#[derive(Clone, Default)]
struct Journal {
    durable: Rc<RefCell<DurableState>>,
    events: Rc<RefCell<Vec<&'static str>>>,
    fail_pending: bool,
    fail_receipt: bool,
    fail_clear: bool,
}

impl ExternalJournal for Journal {
    async fn scope(&mut self) -> Result<Option<ExternalObjectScope>> {
        Ok(self.durable.borrow().scope.clone())
    }

    async fn pin_scope(&mut self, scope: &ExternalObjectScope) -> Result<()> {
        self.durable.borrow_mut().scope = Some(scope.clone());
        Ok(())
    }

    async fn pending(&mut self) -> Result<Option<ExternalMutation>> {
        Ok(self.durable.borrow().pending.clone())
    }

    async fn receipt(&mut self, operation_id: &str) -> Result<Option<ExternalReceipt>> {
        Ok(self.durable.borrow().receipts.get(operation_id).cloned())
    }

    async fn write_pending(&mut self, mutation: &ExternalMutation) -> Result<()> {
        if self.fail_pending {
            bail!("pending storage unavailable");
        }
        ensure!(
            self.durable.borrow().pending.is_none(),
            "pending already exists"
        );
        self.durable.borrow_mut().pending = Some(mutation.clone());
        self.events.borrow_mut().push("durable pending");
        Ok(())
    }

    async fn write_receipt(&mut self, receipt: &ExternalReceipt) -> Result<()> {
        if self.fail_receipt {
            bail!("receipt storage unavailable");
        }
        self.durable
            .borrow_mut()
            .receipts
            .insert(receipt.mutation.operation_id.clone(), receipt.clone());
        self.events.borrow_mut().push("durable receipt");
        Ok(())
    }

    async fn clear_pending(&mut self, mutation: &ExternalMutation) -> Result<()> {
        if self.fail_clear {
            bail!("pending clear unavailable");
        }
        ensure!(
            self.durable.borrow().pending.as_ref() == Some(mutation),
            "pending changed"
        );
        self.durable.borrow_mut().pending = None;
        self.events.borrow_mut().push("clear pending");
        Ok(())
    }
}

fn address(origin: &str) -> ExternalCoordinates {
    ExternalCoordinates {
        origin: origin.into(),
        bucket: "approved-bucket".into(),
    }
}

fn approvals() -> ExternalAuthorityMap {
    ExternalAuthorityMap::from_verified_entries(vec![ApprovedExternalNamespace {
        authority_id: "00000000-0000-4000-8000-000000000001".into(),
        aliases: vec![
            address("https://store.example.test/"),
            address("https://approved-alias.example.test/"),
        ],
    }])
    .unwrap()
}

fn scope() -> ExternalObjectScope {
    approvals()
        .scope(
            &address("https://store.example.test/"),
            "binding",
            "placement",
            "metadata/info",
        )
        .unwrap()
}

#[test]
fn shared_scope_requires_the_actual_configured_namespace() {
    let shared = aos_hub_db::storage_authority::control::StorageAuthorityObjectScope {
        guard_namespace_id: "actual-object-namespace".into(),
        physical_authority_id: aos_hub_db::storage_authority::PhysicalStorageAuthorityId::parse(
            "00000000-0000-4000-8000-000000000001",
        )
        .unwrap(),
        full_key: "binding/placement/object".into(),
    };
    assert!(ExternalObjectScope::from_verified_scope(shared.clone(), "another-namespace").is_err());
    let scope = ExternalObjectScope::from_verified_scope(shared.clone(), "actual-object-namespace")
        .unwrap();
    assert_eq!(scope.guard_name().unwrap(), shared.guard_name().unwrap());
    assert_eq!(scope.namespace(), "actual-object-namespace");
}

fn put(id: &str) -> ExternalMutation {
    ExternalMutation::new(
        scope(),
        id,
        ExternalEffect::Put {
            sha256: "a".repeat(64),
            size: 42,
        },
    )
    .unwrap()
}

fn completion(id: &str) -> ExternalMutation {
    ExternalMutation::new(
        scope(),
        id,
        ExternalEffect::CompleteMultipart {
            upload_id: "exact-provider-upload".into(),
            parts_sha256: "b".repeat(64),
        },
    )
    .unwrap()
}

#[test]
fn approved_aliases_converge_across_logical_prefix_partitions() {
    let map = approvals();
    let original = map
        .scope(
            &address("https://store.example.test/"),
            "binding",
            "placement",
            "metadata/info",
        )
        .unwrap();
    let alias = map
        .scope(
            &address("https://approved-alias.example.test/"),
            "",
            "binding/placement",
            "metadata/info",
        )
        .unwrap();

    assert_eq!(original, alias);
    assert_eq!(original.guard_name().unwrap(), alias.guard_name().unwrap());
    let different_key = map
        .scope(
            &address("https://store.example.test/"),
            "binding",
            "other",
            "metadata/info",
        )
        .unwrap();
    assert_ne!(
        original.guard_name().unwrap(),
        different_key.guard_name().unwrap()
    );
}

#[test]
fn unapproved_aliases_and_conflicting_authorities_fail_closed() {
    assert!(
        approvals()
            .scope(&address("https://similar.example.test/"), "", "", "key")
            .is_err()
    );
    let mut unapproved_bucket = address("https://store.example.test/");
    unapproved_bucket.bucket = "another-bucket".into();
    assert!(
        approvals()
            .scope(&unapproved_bucket, "", "", "key")
            .is_err()
    );
    assert!(
        ExternalAuthorityMap::from_verified_entries(vec![
            ApprovedExternalNamespace {
                authority_id: "one".into(),
                aliases: vec![address("https://store.example.test/")]
            },
            ApprovedExternalNamespace {
                authority_id: "two".into(),
                aliases: vec![address("https://store.example.test/")]
            },
        ])
        .is_err()
    );

    for origin in [
        "http://store.example.test/",
        "https://STORE.example.test/",
        "https://secret@store.example.test/",
        "https://store.example.test/path",
        "https://store.example.test/?secret=value",
    ] {
        assert!(
            ExternalAuthorityMap::from_verified_entries(vec![ApprovedExternalNamespace {
                authority_id: "one".into(),
                aliases: vec![address(origin)],
            }])
            .is_err(),
            "unexpected origin admission: {origin}"
        );
    }
    for path in ["../key", "/key", "a//key", "a/./key"] {
        assert!(
            approvals()
                .scope(&address("https://store.example.test/"), "", "", path)
                .is_err()
        );
    }
}

#[tokio::test]
async fn pending_precedes_provider_and_receipt_precedes_unlock() {
    let mut journal = Journal::default();
    let events = Rc::clone(&journal.events);
    let mutation = put("stable-put");

    let result = mutate(&mut journal, &mutation, || async {
        events.borrow_mut().push("provider effect");
        Ok(ExternalOutcome::PutAcknowledged)
    })
    .await
    .unwrap();

    assert_eq!(result, ExternalOutcome::PutAcknowledged);
    assert_eq!(
        *events.borrow(),
        [
            "durable pending",
            "provider effect",
            "durable receipt",
            "clear pending"
        ]
    );
    assert!(journal.durable.borrow().pending.is_none());
    let replay = mutate(&mut journal, &mutation, || async {
        panic!("receipt replay dispatched provider")
    })
    .await
    .unwrap();
    assert_eq!(result, replay);
}

#[tokio::test]
async fn pending_persistence_failure_prevents_dispatch() {
    let mut journal = Journal {
        fail_pending: true,
        ..Journal::default()
    };
    let called = Cell::new(false);
    assert!(
        mutate(&mut journal, &put("stable-put"), || async {
            called.set(true);
            Ok(ExternalOutcome::PutAcknowledged)
        })
        .await
        .is_err()
    );
    assert!(!called.get());
    assert!(journal.durable.borrow().receipts.is_empty());
}

#[tokio::test]
async fn lost_response_blocks_retry_head_and_other_visible_effects_after_restart() {
    let mut journal = Journal::default();
    let original = completion("complete:upload-one");
    assert!(
        mutate(&mut journal, &original, || async {
            bail!("provider response lost after dispatch")
        })
        .await
        .is_err()
    );

    let mut restarted = journal.clone();
    assert!(
        mutate(&mut restarted, &original, || async {
            panic!("unknown completion redispatched")
        })
        .await
        .is_err()
    );
    assert!(
        mutate(&mut restarted, &put("replacement-put"), || async {
            panic!("replacement bypassed fence")
        })
        .await
        .is_err()
    );
    assert!(
        observe(&mut restarted, &scope(), || async {
            panic!("HEAD absence bypassed fence");
            #[allow(unreachable_code)]
            Ok(())
        })
        .await
        .is_err()
    );
    let deletion = ExternalMutation::new(
        scope(),
        "reviewed-action",
        ExternalEffect::ConditionalDelete {
            action_fingerprint: "c".repeat(64),
            etag: "\"reviewed-etag\"".into(),
        },
    )
    .unwrap();
    assert!(
        mutate(&mut restarted, &deletion, || async {
            panic!("delete bypassed pending completion")
        })
        .await
        .is_err()
    );
    assert_eq!(restarted.durable.borrow().pending.as_ref(), Some(&original));
}

#[tokio::test]
async fn provider_success_without_receipt_keeps_fence() {
    let mut journal = Journal {
        fail_receipt: true,
        ..Journal::default()
    };
    let original = put("stable-put");
    assert!(
        mutate(&mut journal, &original, || async {
            Ok(ExternalOutcome::PutAcknowledged)
        })
        .await
        .is_err()
    );
    journal.fail_receipt = false;

    assert!(
        mutate(&mut journal, &original, || async {
            panic!("acknowledgement was not durably recorded")
        })
        .await
        .is_err()
    );
    assert!(
        observe(&mut journal, &scope(), || async { Ok(None::<u64>) })
            .await
            .is_err()
    );
    assert_eq!(journal.durable.borrow().pending.as_ref(), Some(&original));
}

#[tokio::test]
async fn durable_receipt_recovers_failure_to_clear_matching_fence() {
    let mut journal = Journal {
        fail_clear: true,
        ..Journal::default()
    };
    let original = completion("complete:upload-one");
    assert!(
        mutate(&mut journal, &original, || async {
            Ok(ExternalOutcome::MultipartCompleted {
                etag: "\"provider-etag\"".into(),
            })
        })
        .await
        .is_err()
    );
    journal.fail_clear = false;

    let result = mutate(&mut journal, &original, || async {
        panic!("settled completion redispatched")
    })
    .await
    .unwrap();
    assert_eq!(
        result,
        ExternalOutcome::MultipartCompleted {
            etag: "\"provider-etag\"".into()
        }
    );
    assert!(journal.durable.borrow().pending.is_none());
}

#[tokio::test]
async fn changed_payload_and_scope_never_replay_or_dispatch() {
    let mut journal = Journal::default();
    let original = put("stable-put");
    mutate(&mut journal, &original, || async {
        Ok(ExternalOutcome::PutAcknowledged)
    })
    .await
    .unwrap();
    let changed = ExternalMutation::new(
        scope(),
        "stable-put",
        ExternalEffect::Put {
            sha256: "d".repeat(64),
            size: 42,
        },
    )
    .unwrap();

    assert!(
        mutate(&mut journal, &changed, || async {
            panic!("changed payload dispatched")
        })
        .await
        .is_err()
    );
    let different_scope = approvals()
        .scope(
            &address("https://store.example.test/"),
            "binding",
            "placement",
            "other",
        )
        .unwrap();
    assert!(
        observe(&mut journal, &different_scope, || async {
            panic!("different key observed");
            #[allow(unreachable_code)]
            Ok(())
        })
        .await
        .is_err()
    );
}

#[tokio::test]
async fn incompatible_provider_outcome_never_unlocks() {
    let mut journal = Journal::default();
    assert!(
        mutate(&mut journal, &put("stable-put"), || async {
            Ok(ExternalOutcome::NotFound)
        })
        .await
        .is_err()
    );
    assert!(journal.durable.borrow().pending.is_some());
    assert!(journal.durable.borrow().receipts.is_empty());
}

#[tokio::test]
async fn conclusive_provider_rejection_is_retained_and_replayed_without_effects() {
    let mut journal = Journal::default();
    let mutation = put("denied-put");
    let denied = ExternalOutcome::Rejected {
        class: ExternalRejection::AuthorizationDenied,
    };

    assert_eq!(
        mutate(&mut journal, &mutation, || async { Ok(denied.clone()) })
            .await
            .unwrap(),
        denied
    );
    assert!(journal.durable.borrow().pending.is_none());
    assert_eq!(
        mutate(&mut journal, &mutation, || async {
            panic!("denied operation repeated")
        })
        .await
        .unwrap(),
        denied
    );
}

#[tokio::test]
async fn conditional_delete_is_disabled_but_terminal_replay_needs_no_new_dispatch() {
    let mut journal = Journal::default();
    let deletion = ExternalMutation::new(
        scope(),
        "reviewed-action",
        ExternalEffect::ConditionalDelete {
            action_fingerprint: "c".repeat(64),
            etag: "\"reviewed-etag\"".into(),
        },
    )
    .unwrap();
    assert!(
        mutate(&mut journal, &deletion, || async {
            panic!("unqualified DELETE dispatched")
        })
        .await
        .is_err()
    );
    assert!(journal.durable.borrow().pending.is_none());

    // Imported terminal evidence is a fixture for future migration/replay;
    // this module cannot create it through destructive provider execution.
    journal.durable.borrow_mut().receipts.insert(
        deletion.operation_id.clone(),
        ExternalReceipt {
            mutation: deletion.clone(),
            outcome: ExternalOutcome::NotFound,
            attempt: None,
            incarnation: None,
        },
    );
    assert_eq!(
        mutate(&mut journal, &deletion, || async {
            panic!("terminal DELETE repeated")
        })
        .await
        .unwrap(),
        ExternalOutcome::NotFound
    );
    let changed = ExternalMutation::new(
        scope(),
        "reviewed-action",
        ExternalEffect::ConditionalDelete {
            action_fingerprint: "e".repeat(64),
            etag: "\"reviewed-etag\"".into(),
        },
    )
    .unwrap();
    assert!(
        mutate(&mut journal, &changed, || async {
            panic!("changed action dispatched")
        })
        .await
        .is_err()
    );
}

#[test]
fn durable_metadata_contains_no_credentials_provider_urls_or_request_bodies() {
    let mutation = put("stable-put");
    let encoded = serde_json::to_value(ExternalReceipt {
        mutation,
        outcome: ExternalOutcome::PutAcknowledged,
        attempt: None,
        incarnation: None,
    })
    .unwrap();
    let fields = encoded["mutation"].as_object().unwrap();
    assert_eq!(
        fields.keys().map(String::as_str).collect::<Vec<_>>(),
        ["effect", "fingerprint", "operation_id", "scope"]
    );
    let scope_fields = fields["scope"].as_object().unwrap();
    assert_eq!(
        scope_fields.keys().map(String::as_str).collect::<Vec<_>>(),
        ["full_key", "guard_namespace_id", "physical_authority_id"]
    );
    assert_eq!(
        fields["effect"]
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        ["kind", "sha256", "size"]
    );
}

#[tokio::test]
async fn pre_dispatch_failure_clears_pending_while_unknown_dispatch_remains_fenced() {
    let mut journal = Journal::default();
    let first = put("pre-dispatch-op");

    // Pre-dispatch failure must clear the pending fence cleanly so the key is not bricked.
    let err = mutate_with_dispatch_mark(&mut journal, &first, || async {
        Err(ExternalDispatchFailure::PreDispatch(anyhow::anyhow!(
            "credential resolution failed before network I/O"
        )))
    })
    .await
    .unwrap_err();
    assert!(err.to_string().contains("before network I/O"));
    assert!(journal.durable.borrow().pending.is_none());
    assert!(journal.durable.borrow().receipts.is_empty());

    // Subsequent mutation on the same key succeeds after pre-dispatch rollback.
    assert_eq!(
        mutate_with_dispatch_mark(&mut journal, &first, || async {
            Ok(ExternalOutcome::PutAcknowledged)
        })
        .await
        .unwrap(),
        ExternalOutcome::PutAcknowledged
    );

    // Unknown post-dispatch failure leaves the pending fence intact.
    let second = put("unknown-dispatch-op");
    let err = mutate_with_dispatch_mark(&mut journal, &second, || async {
        Err(ExternalDispatchFailure::Unknown(anyhow::anyhow!(
            "connection reset after request sent"
        )))
    })
    .await
    .unwrap_err();
    assert!(err.to_string().contains("connection reset"));
    assert_eq!(journal.durable.borrow().pending.as_ref(), Some(&second));
}

#[tokio::test]
async fn bounded_readback_settles_verified_unknown_intent_and_fails_closed_on_indeterminate() {
    let mut journal = Journal::default();
    let unknown = put("readback-put-op");
    let _ = mutate_with_dispatch_mark(&mut journal, &unknown, || async {
        Err(ExternalDispatchFailure::Unknown(anyhow::anyhow!(
            "timeout waiting for PUT response"
        )))
    })
    .await;
    assert_eq!(journal.durable.borrow().pending.as_ref(), Some(&unknown));

    // Indeterminate read-back fails closed after the bounded attempt count.
    let probes = Cell::new(0);
    let unsettled = settle_unknown_by_readback(&mut journal, &unknown, 2, |_| {
        probes.set(probes.get() + 1);
        async { Ok(ExternalReadback::Indeterminate) }
    })
    .await
    .unwrap();
    assert_eq!(unsettled, None);
    assert_eq!(probes.get(), 2);
    assert_eq!(journal.durable.borrow().pending.as_ref(), Some(&unknown));

    // Mismatched content digest also fails closed.
    let wrong = settle_unknown_by_readback(&mut journal, &unknown, 1, |_| async {
        Ok(ExternalReadback::VerifiedPut {
            sha256: "f".repeat(64),
            size: 16,
            guard_attempt: None,
        })
    })
    .await
    .unwrap();
    assert_eq!(wrong, None);
    assert_eq!(journal.durable.borrow().pending.as_ref(), Some(&unknown));

    // Exact verified digest & size settles the unknown intent, writes the
    // terminal receipt, and unlocks the key.
    let settled = settle_unknown_by_readback(&mut journal, &unknown, 2, |attempt| async move {
        if attempt == 0 {
            Ok(ExternalReadback::Indeterminate)
        } else {
            Ok(ExternalReadback::VerifiedPut {
                sha256: "a".repeat(64),
                size: 42,
                guard_attempt: None,
            })
        }
    })
    .await
    .unwrap();
    assert_eq!(settled, Some(ExternalOutcome::PutAcknowledged));
    assert!(journal.durable.borrow().pending.is_none());
    assert_eq!(
        journal
            .durable
            .borrow()
            .receipts
            .get("readback-put-op")
            .map(ExternalReceipt::outcome),
        Some(&ExternalOutcome::PutAcknowledged)
    );

    // Zero or excessive attempt bounds are rejected.
    assert!(
        settle_unknown_by_readback(&mut journal, &unknown, 0, |_| async {
            Ok(ExternalReadback::Indeterminate)
        })
        .await
        .is_err()
    );
    assert!(
        settle_unknown_by_readback(
            &mut journal,
            &unknown,
            MAX_READBACK_SETTLEMENT_ATTEMPTS + 1,
            |_| async { Ok(ExternalReadback::Indeterminate) }
        )
        .await
        .is_err()
    );
}

#[tokio::test]
async fn stale_pending_with_existing_receipt_is_repaired_on_entry_to_other_operations() {
    let mut journal = Journal::default();
    let first = put("crash-after-receipt-op");
    let second = put("subsequent-op");

    // Simulate a crash between `write_receipt` and `clear_pending` for `first`.
    journal.pin_scope(first.scope()).await.unwrap();
    journal.write_pending(&first).await.unwrap();
    journal
        .write_receipt(&ExternalReceipt {
            mutation: first.clone(),
            outcome: ExternalOutcome::PutAcknowledged,
            attempt: None,
            incarnation: None,
        })
        .await
        .unwrap();
    assert_eq!(journal.durable.borrow().pending.as_ref(), Some(&first));

    // Entering `observe` repairs the stale fence automatically instead of failing closed.
    let observed = observe(&mut journal, first.scope(), || async { Ok("ok") })
        .await
        .unwrap();
    assert_eq!(observed, "ok");
    assert!(journal.durable.borrow().pending.is_none());

    // Re-seed the same crash state and verify an unrelated mutation (`second`)
    // also repairs `first`'s stale fence automatically.
    journal.durable.borrow_mut().pending = Some(first);
    let outcome = mutate(&mut journal, &second, || async {
        Ok(ExternalOutcome::PutAcknowledged)
    })
    .await
    .unwrap();
    assert_eq!(outcome, ExternalOutcome::PutAcknowledged);
    assert!(journal.durable.borrow().pending.is_none());
}

#[tokio::test]
async fn external_readback_settles_reserved_and_post_lag_absent_as_not_performed() {
    struct StagedJournal {
        inner: Journal,
        stage: Option<(crate::hybrid_object_state::DispatchStage, Option<i64>)>,
    }

    impl ExternalJournal for StagedJournal {
        async fn scope(&mut self) -> Result<Option<ExternalObjectScope>> {
            self.inner.scope().await
        }
        async fn pin_scope(&mut self, scope: &ExternalObjectScope) -> Result<()> {
            self.inner.pin_scope(scope).await
        }
        async fn pending(&mut self) -> Result<Option<ExternalMutation>> {
            self.inner.pending().await
        }
        async fn receipt(&mut self, operation_id: &str) -> Result<Option<ExternalReceipt>> {
            self.inner.receipt(operation_id).await
        }
        async fn write_pending(&mut self, mutation: &ExternalMutation) -> Result<()> {
            self.inner.write_pending(mutation).await
        }
        async fn write_receipt(&mut self, receipt: &ExternalReceipt) -> Result<()> {
            self.inner.write_receipt(receipt).await
        }
        async fn clear_pending(&mut self, mutation: &ExternalMutation) -> Result<()> {
            self.stage = None;
            self.inner.clear_pending(mutation).await
        }
        async fn pending_stage(
            &mut self,
        ) -> Result<Option<(crate::hybrid_object_state::DispatchStage, Option<i64>)>> {
            Ok(self.stage)
        }
    }

    // 1. Undispatched Reserved intent settles immediately as NotPerformed without calling readback.
    let mut journal = StagedJournal {
        inner: Journal::default(),
        stage: Some((crate::hybrid_object_state::DispatchStage::Reserved, None)),
    };
    let reserved_op = put("reserved-crash-op");
    journal.pin_scope(reserved_op.scope()).await.unwrap();
    journal.write_pending(&reserved_op).await.unwrap();
    let probes = Cell::new(0);
    let settled = settle_unknown_by_readback_at(&mut journal, &reserved_op, 1, 100, 15, |_| {
        probes.set(probes.get() + 1);
        async { Ok(ExternalReadback::Indeterminate) }
    })
    .await
    .unwrap();
    assert_eq!(settled, Some(ExternalOutcome::NotPerformed));
    assert_eq!(probes.get(), 0);
    assert!(journal.inner.durable.borrow().pending.is_none());

    // 2. Dispatched intent with Absent fails closed before dispatch_lag and settles NotPerformed after.
    let dispatched_op = put("dispatched-absent-op");
    journal.write_pending(&dispatched_op).await.unwrap();
    journal.stage = Some((
        crate::hybrid_object_state::DispatchStage::Dispatched,
        Some(1_000),
    ));
    assert_eq!(
        settle_unknown_by_readback_at(&mut journal, &dispatched_op, 1, 1_010, 15, |_| async {
            Ok(ExternalReadback::Absent)
        })
        .await
        .unwrap(),
        None
    );
    assert_eq!(
        settle_unknown_by_readback_at(&mut journal, &dispatched_op, 1, 1_015, 15, |_| async {
            Ok(ExternalReadback::Absent)
        })
        .await
        .unwrap(),
        Some(ExternalOutcome::NotPerformed)
    );
    assert!(journal.inner.durable.borrow().pending.is_none());
}

#[tokio::test]
async fn external_readback_disambiguates_identical_bytes_by_guard_attempt_stamp() {
    struct AttemptJournal {
        inner: Journal,
        next_attempt: u64,
        pending_attempt: Option<u64>,
    }
    impl ExternalJournal for AttemptJournal {
        async fn scope(&mut self) -> Result<Option<ExternalObjectScope>> {
            self.inner.scope().await
        }
        async fn pin_scope(&mut self, scope: &ExternalObjectScope) -> Result<()> {
            self.inner.pin_scope(scope).await
        }
        async fn pending(&mut self) -> Result<Option<ExternalMutation>> {
            self.inner.pending().await
        }
        async fn receipt(&mut self, operation_id: &str) -> Result<Option<ExternalReceipt>> {
            self.inner.receipt(operation_id).await
        }
        async fn write_pending(&mut self, mutation: &ExternalMutation) -> Result<()> {
            self.inner.write_pending(mutation).await
        }
        async fn write_receipt(&mut self, receipt: &ExternalReceipt) -> Result<()> {
            self.inner.write_receipt(receipt).await
        }
        async fn clear_pending(&mut self, mutation: &ExternalMutation) -> Result<()> {
            self.pending_attempt = None;
            self.inner.clear_pending(mutation).await
        }
        async fn allocate_attempt(&mut self) -> Result<Option<u64>> {
            self.next_attempt += 1;
            self.pending_attempt = Some(self.next_attempt);
            Ok(Some(self.next_attempt))
        }
        async fn pending_attempt(&mut self) -> Result<Option<u64>> {
            Ok(self.pending_attempt)
        }
    }

    let mut journal = AttemptJournal {
        inner: Journal::default(),
        next_attempt: 6,
        pending_attempt: None,
    };
    let op = put("external-attempt-op");
    let seen_attempt = Cell::new(None);
    let err = mutate_with_attempt(&mut journal, &op, |attempt| {
        seen_attempt.set(attempt);
        async { Err(ExternalDispatchFailure::Unknown(anyhow::anyhow!("timeout"))) }
    })
    .await
    .unwrap_err();
    assert!(err.to_string().contains("timeout"));
    assert_eq!(seen_attempt.get(), Some(7));

    // Identical bytes stamped with an older attempt (6) or missing stamp MUST fail closed.
    assert_eq!(
        settle_unknown_by_readback(&mut journal, &op, 1, |_| async {
            Ok(ExternalReadback::VerifiedPut {
                sha256: "a".repeat(64),
                size: 42,
                guard_attempt: Some(6),
            })
        })
        .await
        .unwrap(),
        None
    );
    assert_eq!(
        settle_unknown_by_readback(&mut journal, &op, 1, |_| async {
            Ok(ExternalReadback::VerifiedPut {
                sha256: "a".repeat(64),
                size: 42,
                guard_attempt: None,
            })
        })
        .await
        .unwrap(),
        None
    );

    // Matching guard_attempt (7) settles and records the receipt with attempt = Some(7).
    let settled = settle_unknown_by_readback(&mut journal, &op, 1, |_| async {
        Ok(ExternalReadback::VerifiedPut {
            sha256: "a".repeat(64),
            size: 42,
            guard_attempt: Some(7),
        })
    })
    .await
    .unwrap();
    assert_eq!(settled, Some(ExternalOutcome::PutAcknowledged));
    let receipt = journal
        .receipt("external-attempt-op")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(receipt.attempt(), Some(7));
}
