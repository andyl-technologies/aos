//! Unit tests for the pinned systemd D-Bus client.

use super::*;

#[test]
fn loaded_unit_revision_requires_one_exact_marker() {
    let revision = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let marker = unit_revision_receipt_uri("example.service", revision).unwrap();

    require_unit_revision("example.service", &[marker.clone()], revision).unwrap();
    assert!(matches!(
        require_unit_revision("example.service", &[], revision),
        Err(Error::UnitRevisionUnknown { .. })
    ));
    assert!(matches!(
        require_unit_revision(
            "example.service",
            &[marker.clone(), marker.clone(),],
            revision,
        ),
        Err(Error::UnitRevisionUnknown { .. })
    ));
    assert!(matches!(
        require_unit_revision(
            "example.service",
            &[
                marker,
                unit_revision_receipt_uri(
                    "example.service",
                    "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                )
                .unwrap(),
            ],
            revision,
        ),
        Err(Error::UnitRevisionUnknown { .. })
    ));
    assert!(matches!(
        require_unit_revision(
            "example.service",
            &[unit_revision_receipt_uri(
                "example.service",
                "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            )
            .unwrap()],
            revision,
        ),
        Err(Error::UnitRevisionChanged { .. })
    ));
}

#[test]
fn unrelated_early_completions_fail_closed_at_the_bound() {
    let jobs = Mutex::new(PinnedJobRegistry {
        active_submissions: 1,
        pending_calls: 1,
        ..PinnedJobRegistry::default()
    });

    for index in 0..PINNED_COMPLETION_LIMIT {
        route_pinned_completion(&jobs, format!("/unrelated/{index}"), JobResult::Done);
    }
    assert_eq!(
        lock_pinned_registry(&jobs).completed.len(),
        PINNED_COMPLETION_LIMIT
    );

    route_pinned_completion(&jobs, "/overflow".to_string(), JobResult::Done);
    let registry = lock_pinned_registry(&jobs);
    assert!(registry.overflowed);
    assert!(registry.completed.is_empty());
}

#[test]
fn idle_pinned_registry_discards_unrelated_completions() {
    let jobs = Mutex::new(PinnedJobRegistry::default());

    route_pinned_completion(&jobs, "/unrelated/1".to_string(), JobResult::Done);

    assert!(lock_pinned_registry(&jobs).completed.is_empty());
}

#[test]
fn never_completing_calls_are_bounded_across_registered_waiters() {
    let jobs = Arc::new(Mutex::new(PinnedJobRegistry::default()));
    let mut calls = Vec::with_capacity(PINNED_COMPLETION_LIMIT);

    for index in 0..PINNED_COMPLETION_LIMIT {
        let mut submission = PinnedSubmission::begin(&jobs).unwrap();
        let registration = submission.register(&format!("/job/{index}")).unwrap();
        assert!(matches!(registration, PinnedRegistration::Pending(_)));
        calls.push(submission);
    }

    let registry = lock_pinned_registry(&jobs);
    assert_eq!(registry.pending_calls, PINNED_COMPLETION_LIMIT);
    assert_eq!(
        registry.waiters.values().map(BTreeMap::len).sum::<usize>(),
        PINNED_COMPLETION_LIMIT
    );
    drop(registry);
    assert!(matches!(
        PinnedSubmission::begin(&jobs),
        Err(Error::JobCompletionOverflow)
    ));

    drop(calls);
    let registry = lock_pinned_registry(&jobs);
    assert_eq!(registry.pending_calls, 0);
    assert!(registry.waiters.is_empty());
}

#[test]
fn dropping_an_awaiting_call_removes_its_waiter() {
    let jobs = Arc::new(Mutex::new(PinnedJobRegistry::default()));
    let mut submission = PinnedSubmission::begin(&jobs).unwrap();
    let registration = submission.register("/job/cancelled").unwrap();
    assert!(matches!(registration, PinnedRegistration::Pending(_)));
    assert_eq!(lock_pinned_registry(&jobs).pending_calls, 1);

    drop(submission);

    let registry = lock_pinned_registry(&jobs);
    assert_eq!(registry.pending_calls, 0);
    assert!(registry.waiters.is_empty());
}

#[tokio::test]
async fn duplicate_job_path_completion_wakes_every_waiter() {
    let jobs = Arc::new(Mutex::new(PinnedJobRegistry::default()));
    let mut first = PinnedSubmission::begin(&jobs).unwrap();
    let mut second = PinnedSubmission::begin(&jobs).unwrap();
    let PinnedRegistration::Pending(first_receiver) = first.register("/job/merged").unwrap()
    else {
        panic!("first call unexpectedly completed before a signal");
    };
    let PinnedRegistration::Pending(second_receiver) = second.register("/job/merged").unwrap()
    else {
        panic!("second call unexpectedly completed before a signal");
    };

    route_pinned_completion(&jobs, "/job/merged".to_string(), JobResult::Done);

    assert_eq!(first_receiver.await.unwrap(), JobResult::Done);
    assert_eq!(second_receiver.await.unwrap(), JobResult::Done);
    first.finish();
    second.finish();
    let registry = lock_pinned_registry(&jobs);
    assert_eq!(registry.pending_calls, 0);
    assert!(registry.waiters.is_empty());
}

#[tokio::test]
async fn merged_early_completion_reaches_a_later_method_reply() {
    let jobs = Arc::new(Mutex::new(PinnedJobRegistry::default()));
    let mut first = PinnedSubmission::begin(&jobs).unwrap();
    let mut second = PinnedSubmission::begin(&jobs).unwrap();
    let PinnedRegistration::Pending(first_receiver) = first.register("/job/merged").unwrap()
    else {
        panic!("first call unexpectedly completed before a signal");
    };

    route_pinned_completion(&jobs, "/job/merged".to_string(), JobResult::Done);

    let PinnedRegistration::Completed(second_result) = second.register("/job/merged").unwrap()
    else {
        panic!("early completion was not retained for the pending method reply");
    };
    assert_eq!(first_receiver.await.unwrap(), JobResult::Done);
    assert_eq!(second_result, JobResult::Done);
    first.finish();
    let registry = lock_pinned_registry(&jobs);
    assert_eq!(registry.pending_calls, 0);
    assert!(registry.completed.is_empty());
    assert!(registry.waiters.is_empty());
}
