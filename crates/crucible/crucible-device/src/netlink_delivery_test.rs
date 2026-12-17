//! Network-link delivery, timing, and loss tests.

use super::test_support::*;
use super::*;
use crate::{DeviceError, PendingResponse, Response, ResponseStatus};

#[test]
fn link_snapshot_codec_round_trips_complete_state() {
    let mut faults = LinkFaults {
        partitioned: true,
        added_latency_ticks: 11,
        jitter_window_ticks: 12,
        reorder_window_ticks: 13,
        bandwidth_bits_per_sec: vec![1_000, 2_000],
        loss: Probability::new(1, 7),
        additional_loss: vec![Probability::new(2, 9)],
        duplicate: Probability::new(3, 11),
        duplicate_gap_ticks: 14,
        corrupt: Probability::new(4, 13),
        corruption_strategies: vec![
            LinkCorruptionStrategy::BitFlip { max_bits: 3 },
            LinkCorruptionStrategy::FieldMutation,
            LinkCorruptionStrategy::Truncation { max_bytes: 5 },
        ],
    };
    faults.partitioned = false;
    let mut snapshot = link(faults).snapshot();
    snapshot.current_icount = 20;
    snapshot.next_seq = 7;
    snapshot.lookahead_recompute_pending = true;
    snapshot.rng_position = 19;
    snapshot.tx_free_at = 42_000;
    snapshot.inflight.push(PendingResponse::from_parts(
        21,
        snapshot.src_node,
        6,
        Response::new(44, ResponseStatus::Ok, vec![1, 2, 3]),
    ));

    let bytes = ok(snapshot.canonical_bytes());
    let restored = ok(LinkSnapshot::from_canonical_bytes(&bytes));
    assert_eq!(restored, snapshot);
    assert_eq!(ok(restored.canonical_bytes()), bytes);

    let mut prior_version = bytes.clone();
    prior_version[.."crucible.link-snapshot.v4\0".len()]
        .copy_from_slice(b"crucible.link-snapshot.v4\0");
    assert_eq!(
        LinkSnapshot::from_canonical_bytes(&prior_version),
        Err(LinkSnapshotCodecError::Version)
    );

    let mut trailing = bytes;
    trailing.push(0);
    assert_eq!(
        LinkSnapshot::from_canonical_bytes(&trailing),
        Err(LinkSnapshotCodecError::Noncanonical)
    );
}

#[test]
fn link_snapshot_rejects_wrong_clock_scale() {
    let mut snapshot = link(LinkFaults::none()).snapshot();
    snapshot.ticks_per_ns = 1;

    assert!(matches!(
        snapshot.canonical_bytes(),
        Err(LinkSnapshotCodecError::Device(_))
    ));
    assert!(matches!(
        NetLink::restore(&snapshot),
        Err(DeviceError::ClockScaleMismatch { .. })
    ));
}

#[test]
fn link_snapshot_codec_enforces_authored_aggregate_limit() {
    let snapshot = link(LinkFaults::none()).snapshot();
    let bytes = ok(snapshot.canonical_bytes());
    let maximum = u64::try_from(bytes.len() - 1).unwrap_or(u64::MAX);

    assert!(matches!(
        snapshot.canonical_bytes_with_limit(maximum),
        Err(LinkSnapshotCodecError::ResourceLimit {
            field: "link snapshot bytes",
            current,
            requested,
            configured,
            hard: 1_073_741_824,
        }) if current.saturating_add(requested) > maximum && configured == maximum
    ));
    assert!(matches!(
        LinkSnapshot::from_canonical_bytes_with_limit(&bytes, maximum),
        Err(LinkSnapshotCodecError::ResourceLimit {
            field: "link snapshot bytes",
            current: 0,
            requested,
            configured,
            hard: 1_073_741_824,
        }) if requested == u64::try_from(bytes.len()).unwrap_or(u64::MAX)
            && configured == maximum
    ));

    assert_eq!(
        ok(snapshot.canonical_length_with_limit(u64::try_from(bytes.len()).unwrap_or(u64::MAX))),
        bytes.len()
    );
    assert_eq!(
        ok(snapshot.canonical_bytes_with_limit(u64::try_from(bytes.len()).unwrap_or(u64::MAX))),
        bytes
    );
}

// ---- construction: latency floor ----

#[test]
fn zero_floor_or_subfloor_base_is_rejected() {
    let src = 0;
    // Zero floor is rejected (floor must be strictly positive).
    assert!(matches!(
        NetLink::new(src, 1000, 0, LinkFaults::none()),
        Err(DeviceError::LinkLatencyBelowFloor { .. })
    ));
    // Base below the floor is rejected.
    assert!(matches!(
        NetLink::new(src, 500, 1000, LinkFaults::none()),
        Err(DeviceError::LinkLatencyBelowFloor { .. })
    ));
    // Base == floor is accepted.
    assert!(NetLink::new(src, 1000, 1000, LinkFaults::none()).is_ok());
}

// ---- fault-free delivery at base latency ----

#[test]
fn fault_free_delivers_at_base_latency() {
    let mut l = link(LinkFaults::none());
    let out = ok(l.emit(
        &frame(vec![1, 2, 3, 4]),
        &FrameDraws::default(),
        PastDeliveryPolicy::FailLoud,
    ));
    assert_eq!(out.deliveries.len(), 1);
    let delivery_tick = BASE_TICKS;
    assert_eq!(out.deliveries[0].delivery_icount(), delivery_tick);
    assert_eq!(l.next_exact_local_event(), Some(delivery_tick));
    assert!(ok(l.advance_to(delivery_tick - 1)).is_empty());
    let due = ok(l.advance_to(delivery_tick));
    assert_eq!(due.len(), 1);
    assert_eq!(due[0].payload, vec![1, 2, 3, 4]);
    assert_eq!(due[0].frame_id, 1);
}

#[test]
fn link_latency_preserves_emission_tick_phase() {
    let mut link = ok(NetLink::new(0, 1, 1, LinkFaults::none()));
    let emitted_at_seven = Frame::new(7, 1, vec![1]);
    let outcome = ok(link.emit(
        &emitted_at_seven,
        &FrameDraws::default(),
        PastDeliveryPolicy::FailLoud,
    ));

    assert_eq!(outcome.deliveries[0].delivery_icount(), 8);
    assert_eq!(link.next_exact_local_event(), Some(8));
}

#[test]
fn fractional_latency_and_jitter_preserve_three_tick_shift() {
    let faults = LinkFaults {
        jitter_window_ticks: 3,
        ..LinkFaults::none()
    };
    let mut link = ok(NetLink::new(0, 3, 1, faults));
    let frame = Frame::new(7, 1, vec![1]);
    let draws = FrameDraws {
        jitter: 3,
        ..FrameDraws::default()
    };

    let outcome = ok(link.emit(&frame, &draws, PastDeliveryPolicy::FailLoud));

    assert_eq!(outcome.deliveries[0].delivery_icount(), 13);
    assert_eq!(link.next_exact_local_event(), Some(13));
}

#[test]
fn resolved_signal_outcomes_apply_without_link_rng_interpretation() {
    let mut l = link(LinkFaults::none());
    let mut effects = ResolvedNetworkFrameEffects::default();
    ok(effects.add_latency_delta(-1_280));
    ok(effects.add_delay(256));
    ok(effects.constrain_rate(32_000_000));
    ok(effects.add_duplicate_gap(512));
    ok(effects.add_duplicate_gap(256));
    let resolved = frame(vec![1, 2, 3, 4]).with_resolved_effects(effects);
    let out = ok(l.emit(
        &resolved,
        &FrameDraws::default(),
        PastDeliveryPolicy::FailLoud,
    ));

    // The fractional link delay and nanosecond-derived serialization retain
    // their exact tick coordinates through both duplicate gaps.
    assert_eq!(
        out.deliveries
            .iter()
            .map(Delivery::delivery_icount)
            .collect::<Vec<_>>(),
        vec![1_001_536, 1_001_792, 1_002_048]
    );
}

#[test]
fn resolved_tick_delay_preserves_emission_phase() {
    let mut link = link(LinkFaults::none());
    let mut effects = ResolvedNetworkFrameEffects::default();
    ok(effects.add_latency_delta(3));
    ok(effects.add_delay(5));
    ok(effects.add_duplicate_gap(7));
    let emitted = Frame::new(3, 17, vec![1]).with_resolved_effects(effects);

    let outcome = ok(link.emit(
        &emitted,
        &FrameDraws::default(),
        PastDeliveryPolicy::FailLoud,
    ));
    let base = BASE_TICKS + 3 + 5 + 3;
    assert_eq!(outcome.deliveries[0].delivery_icount(), base);
    assert_eq!(outcome.deliveries[1].delivery_icount(), base + 7);
}

#[test]
fn resolved_signal_drop_and_latency_floor_are_exact() {
    let mut dropped = link(LinkFaults::none());
    let mut dropped_effects = ResolvedNetworkFrameEffects::default();
    ok(dropped_effects.add_latency_delta(i64::MIN));
    dropped_effects.mark_drop();
    let dropped_frame = frame(vec![0; 4]).with_resolved_effects(dropped_effects);
    let out = ok(dropped.emit(
        &dropped_frame,
        &FrameDraws::default(),
        PastDeliveryPolicy::FailLoud,
    ));
    assert!(out.deliveries.is_empty());

    let mut clamped = link(LinkFaults::none());
    let mut clamped_effects = ResolvedNetworkFrameEffects::default();
    ok(clamped_effects.add_latency_delta(-10_000 * crucible_qemu_shmem::TICKS_PER_NS as i64));
    let clamped_frame = frame(vec![0; 4]).with_resolved_effects(clamped_effects);
    let out = ok(clamped.emit(
        &clamped_frame,
        &FrameDraws::default(),
        PastDeliveryPolicy::FailLoud,
    ));
    assert_eq!(out.deliveries[0].delivery_icount(), FLOOR_TICKS);
}

#[test]
fn resolved_duplicate_failure_enqueues_nothing() {
    let mut l = link(LinkFaults::none());
    let mut effects = ResolvedNetworkFrameEffects::default();
    ok(effects.add_delay(u64::MAX - BASE_TICKS - 100));
    ok(effects.add_duplicate_gap(200));
    let overflowing = frame(vec![0; 4]).with_resolved_effects(effects);

    assert!(
        l.emit(
            &overflowing,
            &FrameDraws::default(),
            PastDeliveryPolicy::FailLoud,
        )
        .is_err()
    );
    assert_eq!(l.inflight_len(), 0);

    let out = ok(l.emit(
        &frame(vec![0; 4]),
        &FrameDraws::default(),
        PastDeliveryPolicy::FailLoud,
    ));
    assert_eq!(out.deliveries[0].key.seq, 0);
}

// ---- latency fault shifts delivery later ----

#[test]
fn added_latency_shifts_delivery_later() {
    let mut faults = LinkFaults::none();
    faults.added_latency_ticks = 2_560;
    let mut l = link(faults.clone());
    let out = ok(l.emit(
        &frame(vec![0; 4]),
        &FrameDraws::default(),
        PastDeliveryPolicy::FailLoud,
    ));
    assert_eq!(out.deliveries[0].delivery_icount(), 2 * BASE_TICKS);
}

// ---- sub-floor latency fault clamped to floor ----

#[test]
fn subfloor_latency_is_clamped_to_floor() {
    // A link at base == floor; the effective latency can never drop below the
    // floor regardless of the fault table (added_latency only raises).
    let l = link(LinkFaults::none());
    assert_eq!(l.effective_latency_ticks(), BASE_TICKS.max(FLOOR_TICKS));

    // Construct a link whose base equals the floor; effective latency stays
    // pinned at the floor -- never below.
    let at_floor = ok(NetLink::new(
        0,
        FLOOR_TICKS,
        FLOOR_TICKS,
        LinkFaults::none(),
    ));
    assert_eq!(at_floor.effective_latency_ticks(), FLOOR_TICKS);
    assert!(at_floor.effective_latency_ticks() >= at_floor.floor_ticks());
}

// ---- jitter shifts later, deterministic given draw ----

#[test]
fn jitter_shifts_later_and_is_deterministic() {
    let mut faults = LinkFaults::none();
    faults.jitter_window_ticks = 2_560;
    let mut a = link(faults.clone());
    let mut b = link(faults.clone());
    let draws = FrameDraws {
        jitter: 1_280,
        ..FrameDraws::default()
    };
    let oa = ok(a.emit(&frame(vec![0; 4]), &draws, PastDeliveryPolicy::FailLoud));
    let ob = ok(b.emit(&frame(vec![0; 4]), &draws, PastDeliveryPolicy::FailLoud));
    assert_eq!(oa.deliveries[0].delivery_icount(), BASE_TICKS + 1_280);
    assert_eq!(
        oa.deliveries[0].delivery_icount(),
        ob.deliveries[0].delivery_icount()
    );
    // A larger draw shifts strictly later (it never moves earlier).
    let mut c = link(faults);
    let bigger = FrameDraws {
        jitter: 2_560,
        ..FrameDraws::default()
    };
    let oc = ok(c.emit(&frame(vec![0; 4]), &bigger, PastDeliveryPolicy::FailLoud));
    assert!(oc.deliveries[0].delivery_icount() >= oa.deliveries[0].delivery_icount());
}

// ---- reorder shifts a frame past a sibling ----

#[test]
fn reorder_moves_a_frame_past_its_sibling() {
    let mut faults = LinkFaults::none();
    faults.reorder_window_ticks = 5_120;
    let mut l = link(faults.clone());
    // Frame 1 emitted first at icount 0; frame 2 emitted later at icount 1.
    // Without reorder frame 1 would deliver first. Give frame 1 a big reorder
    // shift and frame 2 none, so frame 2 overtakes frame 1.
    let f1 = Frame::new(0, 1, vec![0xA; 4]);
    let f2 = Frame::new(1, 2, vec![0xB; 4]);
    ok(l.emit(
        &f1,
        &FrameDraws {
            reorder: 5_120,
            ..FrameDraws::default()
        },
        PastDeliveryPolicy::FailLoud,
    ));
    ok(l.emit(
        &f2,
        &FrameDraws {
            reorder: 0,
            ..FrameDraws::default()
        },
        PastDeliveryPolicy::FailLoud,
    ));
    // Drain everything; frame 2 must come out first (it overtook frame 1).
    let due = ok(l.advance_to(100_000));
    let ids: Vec<u32> = due.iter().map(|d| d.frame_id).collect();
    assert_eq!(ids, vec![2, 1], "reorder did not move frame 1 past frame 2");
}

// ---- bandwidth adds serialization delay proportional to size ----

#[test]
fn bandwidth_adds_size_proportional_delay() {
    let mut faults = LinkFaults::none();
    // At 1e9 B/s, a 256-byte frame adds 256 ns, or 2,048 exact ticks.
    faults.bandwidth_bits_per_sec = vec![8_000_000_000];
    let mut l = link(faults.clone());
    let small = ok(l.emit(
        &Frame::new(0, 1, vec![0; 256]),
        &FrameDraws::default(),
        PastDeliveryPolicy::FailLoud,
    ));
    assert_eq!(
        small.deliveries[0].delivery_icount(),
        BASE_TICKS + 256 * crucible_qemu_shmem::TICKS_PER_NS
    );
    // A larger frame is delayed strictly more.
    let mut l2 = link(faults);
    let big = ok(l2.emit(
        &Frame::new(0, 2, vec![0; 2560]),
        &FrameDraws::default(),
        PastDeliveryPolicy::FailLoud,
    ));
    assert!(big.deliveries[0].delivery_icount() > small.deliveries[0].delivery_icount());
}

#[test]
fn small_frame_after_large_frame_never_overtakes_on_bandwidth_capped_link() {
    // 10 Mbps link with zero jitter and zero reorder, 1_000-tick base latency.
    let mut faults = LinkFaults::none();
    faults.bandwidth_bits_per_sec = vec![10_000_000];
    let mut l = ok(NetLink::new(0, 1_000, 1_000, faults));

    // Large 1500 B frame emitted at t = 0: serialization = 1_200_000_000 ticks.
    let large = ok(l.emit(
        &Frame::new(0, 1, vec![0xAA; 1500]),
        &FrameDraws::default(),
        PastDeliveryPolicy::FailLoud,
    ));
    // Small 64 B frame emitted immediately after at t = 1: serialization = 51_200_000 ticks.
    let small = ok(l.emit(
        &Frame::new(1, 2, vec![0xBB; 64]),
        &FrameDraws::default(),
        PastDeliveryPolicy::FailLoud,
    ));

    let d1 = large.deliveries[0].delivery_icount();
    let d2 = small.deliveries[0].delivery_icount();
    assert_eq!(d1, 1_200_001_000);
    assert_eq!(d2, 1_251_201_000);
    assert!(
        d1 <= d2,
        "small frame must never overtake large frame without jitter/reorder: d1={d1}, d2={d2}"
    );
    assert_eq!(l.tx_free_at(), 1_251_200_000);

    let drained = ok(l.advance_to(d2));
    let ids: Vec<u32> = drained.iter().map(|d| d.frame_id).collect();
    assert_eq!(ids, vec![1, 2]);
}

#[test]
fn back_to_back_burst_frames_serialize_sequentially_without_overlap() {
    // 8 Gbps link => 1 byte takes 1 ns = 1_000 ticks.
    let mut faults = LinkFaults::none();
    faults.bandwidth_bits_per_sec = vec![8_000_000_000];
    let mut l = ok(NetLink::new(0, 500, 500, faults));

    // Emit 4 back-to-back 100-byte frames at t = 0: each takes 100_000 ticks.
    let mut delivery_ticks = Vec::new();
    for frame_id in 1..=4_u32 {
        let out = ok(l.emit(
            &Frame::new(0, frame_id, vec![frame_id as u8; 100]),
            &FrameDraws::default(),
            PastDeliveryPolicy::FailLoud,
        ));
        delivery_ticks.push(out.deliveries[0].delivery_icount());
    }
    assert_eq!(
        delivery_ticks,
        vec![100_500, 200_500, 300_500, 400_500],
        "burst frames must serialize back-to-back rather than overlapping"
    );
    assert_eq!(l.tx_free_at(), 400_000);

    // After an idle gap until t = 1_000_000, tx_start advances to emit_icount.
    let after_idle = ok(l.emit(
        &Frame::new(1_000_000, 5, vec![5; 100]),
        &FrameDraws::default(),
        PastDeliveryPolicy::FailLoud,
    ));
    assert_eq!(after_idle.deliveries[0].delivery_icount(), 1_100_500);
    assert_eq!(l.tx_free_at(), 1_100_000);
}

#[test]
fn checkpoint_and_restore_preserves_tx_free_at_across_hot_fork() {
    let mut faults = LinkFaults::none();
    faults.bandwidth_bits_per_sec = vec![10_000_000];
    let mut original = ok(NetLink::new(0, 1_000, 1_000, faults));

    // Emit a large 1500 B frame at t = 0, leaving tx_free_at = 1_200_000_000.
    ok(original.emit(
        &Frame::new(0, 1, vec![0x11; 1500]),
        &FrameDraws::default(),
        PastDeliveryPolicy::FailLoud,
    ));
    assert_eq!(original.tx_free_at(), 1_200_000_000);

    // Round-trip through canonical checkpoint bytes (hot-fork / exact-restore path).
    let snap = original.snapshot();
    assert_eq!(snap.tx_free_at, 1_200_000_000);
    let encoded = ok(snap.canonical_bytes());
    let decoded = ok(LinkSnapshot::from_canonical_bytes(&encoded));
    assert_eq!(decoded.tx_free_at, 1_200_000_000);
    let mut restored = ok(NetLink::restore(&decoded));
    assert_eq!(restored.tx_free_at(), 1_200_000_000);

    // Emitting a small 64 B frame at t = 1 on both links must match identically.
    let next_frame = Frame::new(1, 2, vec![0x22; 64]);
    let orig_out = ok(original.emit(
        &next_frame,
        &FrameDraws::default(),
        PastDeliveryPolicy::FailLoud,
    ));
    let rest_out = ok(restored.emit(
        &next_frame,
        &FrameDraws::default(),
        PastDeliveryPolicy::FailLoud,
    ));
    assert_eq!(orig_out, rest_out);
    assert_eq!(rest_out.deliveries[0].delivery_icount(), 1_251_201_000);
    assert_eq!(original, restored);
}

#[test]
fn multiple_active_bandwidth_limits_bottleneck_on_minimum_rate() {
    let mut faults_a = LinkFaults::none();
    faults_a.bandwidth_bits_per_sec = vec![10_000_000, 30_000_000, 100_000_000];
    let mut faults_b = LinkFaults::none();
    faults_b.bandwidth_bits_per_sec = vec![100_000_000, 10_000_000, 30_000_000];
    let mut faults_single = LinkFaults::none();
    faults_single.bandwidth_bits_per_sec = vec![10_000_000];

    let mut link_a = ok(NetLink::new(0, 1_000, 1_000, faults_a));
    let mut link_b = ok(NetLink::new(0, 1_000, 1_000, faults_b));
    let mut link_single = ok(NetLink::new(0, 1_000, 1_000, faults_single));

    let f1 = Frame::new(0, 1, vec![0x55; 1500]);
    let f2 = Frame::new(1, 2, vec![0x66; 64]);

    let a1 = ok(link_a.emit(&f1, &FrameDraws::default(), PastDeliveryPolicy::FailLoud));
    let b1 = ok(link_b.emit(&f1, &FrameDraws::default(), PastDeliveryPolicy::FailLoud));
    let s1 = ok(link_single.emit(&f1, &FrameDraws::default(), PastDeliveryPolicy::FailLoud));
    assert_eq!(a1.deliveries[0].delivery_icount(), 1_200_001_000);
    assert_eq!(b1.deliveries[0].delivery_icount(), 1_200_001_000);
    assert_eq!(a1, s1);
    assert_eq!(b1, s1);

    let a2 = ok(link_a.emit(&f2, &FrameDraws::default(), PastDeliveryPolicy::FailLoud));
    let b2 = ok(link_b.emit(&f2, &FrameDraws::default(), PastDeliveryPolicy::FailLoud));
    let s2 = ok(link_single.emit(&f2, &FrameDraws::default(), PastDeliveryPolicy::FailLoud));
    assert_eq!(a2.deliveries[0].delivery_icount(), 1_251_201_000);
    assert_eq!(a2, s2);
    assert_eq!(b2, s2);
}

// ---- loss drops the frame ----

#[test]
fn loss_drops_the_frame() {
    let mut faults = LinkFaults::none();
    faults.loss = Probability::ALWAYS;
    let mut l = link(faults);
    let out = ok(l.emit(
        &frame(vec![0; 4]),
        &FrameDraws::default(),
        PastDeliveryPolicy::FailLoud,
    ));
    assert_eq!(out.deliveries.len(), 0, "loss must produce no delivery");
    assert_eq!(l.inflight_len(), 0);
    // A non-firing draw delivers normally.
    let mut faults2 = LinkFaults::none();
    faults2.loss = Probability::new(1, 100); // 1%
    let mut l2 = link(faults2);
    let out2 = ok(l2.emit(
        &frame(vec![0; 4]),
        &FrameDraws {
            loss: 50,
            ..FrameDraws::default()
        },
        PastDeliveryPolicy::FailLoud,
    ));
    assert_eq!(out2.deliveries.len(), 1);
}

#[test]
fn partition_drops_the_frame() {
    let mut faults = LinkFaults::none();
    faults.partitioned = true;
    let mut l = link(faults);
    let out = ok(l.emit(
        &frame(vec![1, 2, 3, 4]),
        &FrameDraws::default(),
        PastDeliveryPolicy::FailLoud,
    ));

    assert_eq!(
        out.deliveries.len(),
        0,
        "partition must produce no delivery"
    );
    assert_eq!(l.inflight_len(), 0);

    ok(l.advance_to(100));
    let late = ok(l.emit(
        &frame(vec![1, 2, 3, 4]),
        &FrameDraws::default(),
        PastDeliveryPolicy::FailLoud,
    ));
    assert_eq!(
        late.deliveries.len(),
        0,
        "partition drops before past-delivery guards can reject a frame"
    );
}

// ---- duplicate emits exactly two deliveries ----

#[test]
fn duplicate_emits_exactly_two_deliveries_at_distinct_icounts() {
    let mut faults = LinkFaults::none();
    faults.duplicate = Probability::ALWAYS;
    faults.duplicate_gap_ticks = 2_560;
    let mut l = link(faults);
    let out = ok(l.emit(
        &frame(vec![7; 4]),
        &FrameDraws::default(),
        PastDeliveryPolicy::FailLoud,
    ));
    assert_eq!(out.deliveries.len(), 2, "duplicate must emit exactly two");
    assert_eq!(out.deliveries[0].delivery_icount(), BASE_TICKS);
    assert_eq!(out.deliveries[1].delivery_icount(), 2 * BASE_TICKS);
    // Both carry the same id and payload but distinct delivery keys.
    assert_eq!(out.deliveries[0].frame_id, out.deliveries[1].frame_id);
    assert_eq!(out.deliveries[0].payload, out.deliveries[1].payload);
    assert_ne!(out.deliveries[0].key, out.deliveries[1].key);
    assert_eq!(l.inflight_len(), 2);
}

// ---- corrupt flips exactly the seeded bits ----
