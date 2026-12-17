//! Unit tests for the production host-I/O checkpoint boundary.

use std::fs;
use std::io::Write;
use std::os::fd::AsFd;
use std::sync::atomic::{AtomicU64, Ordering};

use crucible_qemu_shmem::{FrameEntry, RegionAllocation, RegionConfig};

use super::*;

static NEXT_TEMP_ID: AtomicU64 = AtomicU64::new(0);

fn transaction_fixture() -> (fs::File, QemuLive9pIoServicer) {
    let allocation = RegionAllocation::new_model(RegionConfig::new(1, 4))
        .unwrap_or_else(|error| panic!("allocate test region: {error}"));
    let layout = allocation.layout();
    let bytes = allocation
        .setup_region_bytes()
        .unwrap_or_else(|error| panic!("serialize test region: {error}"));
    let mut path = std::env::temp_dir();
    path.push(format!(
        "crucible-ninep-servicer-transaction-{}-{}",
        std::process::id(),
        NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed)
    ));
    let mut file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(&path)
        .unwrap_or_else(|error| panic!("create test region: {error}"));
    fs::remove_file(&path).unwrap_or_else(|error| panic!("unlink test region: {error}"));
    file.set_len(layout.region_size)
        .unwrap_or_else(|error| panic!("size test region: {error}"));
    file.write_all(&bytes)
        .unwrap_or_else(|error| panic!("write test region: {error}"));
    let servicer = QemuLive9pIoServicer::from_shmem_fd(file.as_fd(), layout.region_size, 0)
        .unwrap_or_else(|error| panic!("map test servicer: {error}"));
    (file, servicer)
}

#[test]
fn host_private_transaction_rollback_restores_exact_state() {
    let (_file, mut servicer) = transaction_fixture();
    let before = servicer
        .begin_transaction()
        .unwrap_or_else(|error| panic!("capture transaction: {error}"));
    servicer
        .commit_visibility_update(
            [7; 32],
            NinepObjectVersion {
                path: String::from("/created"),
                version: 1,
                mode: 0o100_644,
                data: b"created".to_vec(),
                deleted: false,
            },
            NinepVisibilityPolicy {
                scope: crucible_device::NinepVisibilityScope::Global,
                atomic_metadata_and_data: true,
                retain_deleted_objects: false,
            },
            NinepVisibilityRelease::AtNanos(10),
            0,
        )
        .unwrap_or_else(|error| panic!("mutate visibility: {error}"));
    assert_ne!(servicer.visibility_state().committed_frontier(), 0);
    servicer
        .rollback_transaction(before.clone())
        .unwrap_or_else(|error| panic!("rollback transaction: {error}"));
    let restored = servicer
        .begin_transaction()
        .unwrap_or_else(|error| panic!("capture restored transaction: {error}"));
    assert_eq!(restored, before);
}

#[test]
fn authorized_due_reply_remains_retryable_after_backpressure() {
    let (_file, mut servicer) = transaction_fixture();
    let mut frame = Vec::new();
    let version = b"9P2000.L";
    let size = 7 + 4 + 2 + version.len();
    frame.extend_from_slice(&(size as u32).to_le_bytes());
    frame.push(crucible_device::ninep::codec::TVERSION);
    frame.extend_from_slice(&9_u16.to_le_bytes());
    frame.extend_from_slice(&4096_u32.to_le_bytes());
    frame.extend_from_slice(&(version.len() as u16).to_le_bytes());
    frame.extend_from_slice(version);
    let opportunity = NinepRequestOpportunity::from_frame(5, 7, frame)
        .unwrap_or_else(|error| panic!("construct opportunity: {error}"));
    servicer
        .pending_fault_opportunities
        .insert((10, opportunity.identity), (opportunity.clone(), true));

    assert!(servicer.due_fault_opportunities(10).is_empty());
    assert!(servicer.has_authorized_due(10));
    assert!(!servicer.has_authorized_due(9));
}

#[test]
fn empty_poll_cannot_advance_past_later_request_completion() {
    let (_file, mut servicer) = transaction_fixture();
    let version = b"9P2000.L";
    let mut payload = Vec::new();
    let size = 7 + 4 + 2 + version.len();
    payload.extend_from_slice(&(size as u32).to_le_bytes());
    payload.push(crucible_device::ninep::codec::TVERSION);
    payload.extend_from_slice(&9_u16.to_le_bytes());
    payload.extend_from_slice(&4096_u32.to_le_bytes());
    payload.extend_from_slice(&(version.len() as u16).to_le_bytes());
    payload.extend_from_slice(version);
    let latency_nanos = NinepLatency::default().latency_for(&payload);
    assert_eq!(latency_nanos, 821);
    let guest_ceiling_ticks = 9_000 + latency_nanos * crucible_qemu_shmem::TICKS_PER_NS;

    let idle = servicer
        .service(guest_ceiling_ticks)
        .unwrap_or_else(|error| panic!("service empty request ring: {error}"));
    assert_eq!(idle.processed, 0);
    assert_eq!(idle.delivered, 0);
    assert_eq!(servicer.device.core().current_icount(), 0);

    let frame = FrameEntry::new(9_000, 0, 7, &payload)
        .unwrap_or_else(|error| panic!("construct request frame: {error}"));
    {
        let pair = servicer
            .ring_pair()
            .unwrap_or_else(|error| panic!("map request ring: {error}"));
        pair.first
            .header
            .enqueue(pair.first.entries, &frame)
            .unwrap_or_else(|error| panic!("publish request frame: {error}"));
    }

    let serviced = servicer
        .service(guest_ceiling_ticks)
        .unwrap_or_else(|error| panic!("service delayed request publication: {error}"));
    assert_eq!(serviced.processed, 1);
    assert_eq!(serviced.delivered, 1);
    assert_eq!(serviced.first_request_icount, Some(9_000));
    assert_eq!(
        serviced.computed_completion_icount,
        Some(guest_ceiling_ticks)
    );
    assert_eq!(servicer.device.core().current_icount(), guest_ceiling_ticks);
}

/// The fixed 9p tree is a pure constant: two independent constructions are
/// byte-for-byte equal. Device-level icount purity (a request's delivery
/// icount is a function of its request icount, never of host work) is proven
/// in `crucible-device`'s ninep `run_sequence(skew)` test; the servicer only
/// plumbs that already-deterministic device onto the shmem rings.
#[test]
fn deterministic_fs_tree_is_reproducible() {
    let (Ok(first), Ok(second)) = (deterministic_fs_tree(), deterministic_fs_tree()) else {
        panic!("fixed 9p tree is well-formed");
    };
    assert_eq!(first, second);
}

/// The diagnostics sink is a pure function of the observation sequence:
/// replaying identical `(icount, service step)` observations into two sinks
/// yields byte-identical snapshots, and the first-request horizon, max
/// icount, and cumulative counts accumulate as specified.
#[test]
fn diagnostics_accumulate_as_a_pure_function_of_observations() {
    let observations = [
        (10_u64, false, 0_u64, step(0, 0, None, None)),
        (10, true, 1, step(1, 0, Some(1512), Some(1512))),
        (900, true, 1512, step(0, 0, None, Some(1512))),
        (1512, true, 1512, step(0, 1, None, None)),
    ];

    let replay = || {
        let diag = NinepIoDiagnostics::default();
        for (icount, active, idle_wake, serviced) in &observations {
            diag.record(*icount, *active, *idle_wake, serviced);
        }
        diag.snapshot()
    };

    let a = replay();
    let b = replay();
    assert_eq!(a, b, "same observations must yield the same snapshot");

    assert_eq!(a.frames_processed, 1);
    assert_eq!(a.frames_delivered, 1);
    assert_eq!(a.service_calls, 4);
    assert_eq!(a.first_request_icount, Some(10));
    assert_eq!(a.first_completion_horizon, Some(1512));
    assert_eq!(a.max_current_icount, 1512);
    assert_eq!(a.last_current_icount, 1512);
    assert!(a.last_device_io_active);
}

fn step(
    processed: usize,
    delivered: usize,
    computed: Option<u64>,
    next: Option<u64>,
) -> QemuLive9pIoServiceStep {
    QemuLive9pIoServiceStep {
        processed,
        delivered,
        first_request_icount: (processed > 0).then_some(10),
        computed_completion_icount: computed,
        next_completion_icount: next,
    }
}

#[test]
fn guest_tape_recording_captures_ninep_ops_only_when_enabled() {
    let (_file, mut servicer) = transaction_fixture();

    let build_tversion = |tag: u16| {
        let version = b"9P2000.L";
        let size = 7 + 4 + 2 + version.len();
        let mut frame = Vec::with_capacity(size);
        frame.extend_from_slice(&(size as u32).to_le_bytes());
        frame.push(crucible_device::ninep::codec::TVERSION);
        frame.extend_from_slice(&tag.to_le_bytes());
        frame.extend_from_slice(&4096_u32.to_le_bytes());
        frame.extend_from_slice(&(version.len() as u16).to_le_bytes());
        frame.extend_from_slice(version);
        frame
    };
    let build_twalk = |tag: u16, fid: u32, newfid: u32, names: &[&str]| {
        let names_len: usize = names.iter().map(|name| 2 + name.len()).sum();
        let size = 7 + 4 + 4 + 2 + names_len;
        let mut frame = Vec::with_capacity(size);
        frame.extend_from_slice(&(size as u32).to_le_bytes());
        frame.push(crucible_device::ninep::codec::TWALK);
        frame.extend_from_slice(&tag.to_le_bytes());
        frame.extend_from_slice(&fid.to_le_bytes());
        frame.extend_from_slice(&newfid.to_le_bytes());
        frame.extend_from_slice(&(names.len() as u16).to_le_bytes());
        for name in names {
            frame.extend_from_slice(&(name.len() as u16).to_le_bytes());
            frame.extend_from_slice(name.as_bytes());
        }
        frame
    };

    let enqueue = |servicer: &mut QemuLive9pIoServicer, seq: u32, payload: &[u8]| {
        let frame = FrameEntry::new(u64::from(seq) * 1_000_000, 0, seq, payload)
            .unwrap_or_else(|error| panic!("build 9p frame: {error}"));
        let pair = servicer
            .ring_pair()
            .unwrap_or_else(|error| panic!("borrow 9p rings: {error}"));
        pair.first
            .header
            .enqueue(pair.first.entries, &frame)
            .unwrap_or_else(|error| panic!("enqueue 9p frame: {error}"));
    };

    // Recording disabled by default: serviced ops are not buffered.
    let v1 = build_tversion(1);
    enqueue(&mut servicer, 1, &v1);
    let step = servicer
        .service(1_900_000)
        .unwrap_or_else(|error| panic!("service disabled 9p op: {error}"));
    assert_eq!(step.processed, 1);
    assert!(servicer.drain_guest_tape_ninep_ops().is_empty());

    // Enable recording: capture exact Tversion and Twalk frames.
    servicer.set_guest_tape_recording(true);
    servicer.set_guest_tape_device_id(Some(String::from("fs0")));

    let v2 = build_tversion(2);
    let walk = build_twalk(3, 1, 2, &["dir", "hello"]);
    enqueue(&mut servicer, 2, &v2);
    enqueue(&mut servicer, 3, &walk);
    let step2 = servicer
        .service(4_000_000)
        .unwrap_or_else(|error| panic!("service recorded 9p ops: {error}"));
    assert_eq!(step2.processed, 2);

    let ops = servicer.drain_guest_tape_ninep_ops();
    assert_eq!(ops.len(), 2);
    assert_eq!(ops[0].op_kind, "version");
    assert_eq!(ops[0].device_id.as_deref(), Some("fs0"));
    assert_eq!(
        ops[0].hex.as_deref(),
        Some(crucible_engine::encode_lower_hex(&v2).as_str())
    );
    assert_eq!(ops[1].op_kind, "walk");
    assert_eq!(ops[1].device_id.as_deref(), Some("fs0"));
    assert_eq!(ops[1].path, "dir/hello");
    assert_eq!(
        ops[1].hex.as_deref(),
        Some(crucible_engine::encode_lower_hex(&walk).as_str())
    );
    assert!(servicer.drain_guest_tape_ninep_ops().is_empty());
}
