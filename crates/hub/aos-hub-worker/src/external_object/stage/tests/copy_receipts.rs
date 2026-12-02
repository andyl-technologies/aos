//! Copy-prefix evidence from actual staging transitions and durable receipt bytes.

use super::*;

#[tokio::test]
async fn copy_progress_requires_the_exact_positive_original_receipt() {
    let fixture = Fixture::new(2).await;
    let (head, proof) = fixture.destination();
    let intent = fixture.copy_intent(&proof, 1);
    let operation_id = intent.operation_id.clone();
    let (head, turn) = fixture
        .begin(&head, intent, Some(proof.clone()), None)
        .unwrap();
    let (head, receipt) = fixture.terminal(
        &head,
        turn,
        Outcome::Copied {
            part: fixture.part(1),
            etag: "\"provider-acknowledged-original\"".into(),
        },
    );
    let persisted = serde_json::to_vec(&receipt).unwrap();
    let retained: Receipt = serde_json::from_slice(&persisted).unwrap();
    let source = protocol::digest(&proof.verified).unwrap();

    let acknowledged = retained
        .copied_part_for(
            &fixture.context,
            &operation_id,
            &source,
            "destination-upload",
            1,
        )
        .unwrap();

    assert_eq!(acknowledged.part, fixture.part(1));
    assert_eq!(acknowledged.etag, "\"provider-acknowledged-original\"");
    assert_eq!(head.stage.as_ref().unwrap().frozen_parts, 1);
    for (operation, source, upload, number) in [
        (
            "another-operation",
            source.as_str(),
            "destination-upload",
            1,
        ),
        (
            operation_id.as_str(),
            "another-source",
            "destination-upload",
            1,
        ),
        (operation_id.as_str(), source.as_str(), "another-upload", 1),
        (
            operation_id.as_str(),
            source.as_str(),
            "destination-upload",
            2,
        ),
    ] {
        assert!(retained
            .copied_part_for(&fixture.context, operation, source, upload, number)
            .is_err());
    }

    let mut changed = retained.clone();
    let Outcome::Copied { part, .. } = &mut changed.outcome else {
        panic!("fixture must retain a copy acknowledgement");
    };
    part.offset = WireInteger::new(1);
    assert!(changed
        .copied_part_for(
            &fixture.context,
            &operation_id,
            &source,
            "destination-upload",
            1
        )
        .is_err());

    let mut other = fixture.context.clone();
    other.intent.expected_sha256 = "0".repeat(64);
    assert!(retained
        .copied_part_for(&other, &operation_id, &source, "destination-upload", 1)
        .is_err());
}

// Run 11: a promote copy was acknowledged by the provider, but its signed
// permission expired before the final freshness check. Dropping that receipt
// left the part pending, and every later Complete for the same original was
// refused at Reserve. Journaling the acknowledged outcome settles the key, and
// the next invocation replays the same deterministic copy instead.
#[tokio::test]
async fn copy_acknowledged_after_permission_expiry_settles_for_the_next_complete() {
    let fixture = Fixture::new(2).await;
    let (head, proof) = fixture.destination();
    assert!(head.direct_effects_settled());

    let intent = fixture.copy_intent(&proof, 1);
    let (pending, turn) = fixture
        .begin(&head, intent.clone(), Some(proof.clone()), None)
        .unwrap();
    assert!(
        !pending.direct_effects_settled(),
        "an unjournaled dispatched copy must block reservation"
    );

    // The Terminal transition has no time check: it records the provider's
    // positive acknowledgement for the exact pending turn after expiry.
    let (settled, receipt) = fixture.terminal(
        &pending,
        turn,
        Outcome::Copied {
            part: fixture.part(1),
            etag: "\"acknowledged-after-expiry\"".into(),
        },
    );
    assert!(settled.direct_effects_settled());
    assert_eq!(settled.stage.as_ref().unwrap().frozen_parts, 1);

    // A later Complete reissues the same operation; the retained receipt
    // replays without a new provider effect or a new pending turn.
    let replayed = state::replay(&settled, &fixture.config, &intent, &receipt).unwrap();
    assert!(replayed.direct_effects_settled());

    // The remaining part of the original can then be copied normally.
    let (next, _) = fixture
        .begin(&settled, fixture.copy_intent(&proof, 2), Some(proof), None)
        .unwrap();
    assert_eq!(next.stage.as_ref().unwrap().pending_parts.len(), 1);
}
