//! Tests extracted from the adjacent production module.

use std::fs;
use std::io::Write;
use std::os::fd::AsFd;
use std::sync::atomic::{AtomicU64, Ordering};

use crucible_qemu_shmem::{RegionAllocation, RegionConfig};

use super::*;

static NEXT_TEMP_ID: AtomicU64 = AtomicU64::new(0);

fn accelerator_fixture() -> (fs::File, MappedSetupRegion, QemuLiveAcceleratorServicer) {
    let allocation = RegionAllocation::new_model(RegionConfig::new(1, 4))
        .unwrap_or_else(|error| panic!("allocate test region: {error}"));
    let layout = allocation.layout();
    let bytes = allocation
        .setup_region_bytes()
        .unwrap_or_else(|error| panic!("serialize test region: {error}"));
    let mut path = std::env::temp_dir();
    path.push(format!(
        "crucible-accelerator-servicer-test-{}-{}",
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
    let plugin_region = mmap_setup_region(file.as_fd(), layout.region_size)
        .unwrap_or_else(|error| panic!("map plugin view: {error}"));
    let servicer = QemuLiveAcceleratorServicer::from_shmem_fd(file.as_fd(), layout.region_size, 0)
        .unwrap_or_else(|error| panic!("map test servicer: {error}"));
    (file, plugin_region, servicer)
}

#[test]
fn closed_job_schemas_are_integer_only_and_strict() {
    let mut gpu = 2_u32.to_le_bytes().to_vec();
    gpu.extend_from_slice(&1_i32.to_le_bytes());
    gpu.extend_from_slice(&2_i32.to_le_bytes());
    gpu.extend_from_slice(&3_i32.to_le_bytes());
    gpu.extend_from_slice(&4_i32.to_le_bytes());
    assert_eq!(
        execute_gpu_vector_add(&gpu, 8),
        (0, [4_i32.to_le_bytes(), 6_i32.to_le_bytes()].concat())
    );
    assert_eq!(
        execute_gpu_vector_add(&gpu[..gpu.len() - 1], 8).0,
        STATUS_MALFORMED_JOB
    );

    let mut fpga = (0_u8..=255).rev().collect::<Vec<_>>();
    fpga.extend_from_slice(&[0, 1, 255]);
    assert_eq!(execute_fpga_lut(&fpga, 3), (0, vec![255, 254, 0]));

    let mut tpu = vec![1, 0, 2, 0, 1, 0, 2, 3, 4, 5];
    assert_eq!(
        execute_tpu_i8_matmul(&tpu, 4),
        (0, 23_i32.to_le_bytes().to_vec())
    );
    tpu.push(0);
    assert_eq!(execute_tpu_i8_matmul(&tpu, 4).0, STATUS_MALFORMED_JOB);
}

#[test]
fn accelerator_checkpoint_codec_round_trips_pending_completion() {
    let completion = AcceleratorEntry::new(
        2,
        3,
        [4; 32],
        AcceleratorClass::Gpu,
        1,
        0,
        0,
        true,
        10,
        89,
        8,
        &[1, 2, 3, 4],
    )
    .unwrap_or_else(|error| panic!("valid completion: {error}"));
    let checkpoint = QemuLiveAcceleratorCheckpoint {
        vm_slot: 7,
        pending: BTreeMap::from([(
            (3, 2),
            PendingAcceleratorCompletion {
                due_icount: 99,
                completion,
            },
        )]),
    };
    let bytes = checkpoint
        .to_canonical_bytes()
        .unwrap_or_else(|error| panic!("encode checkpoint: {error}"));
    assert_eq!(
        QemuLiveAcceleratorCheckpoint::from_canonical_bytes(&bytes)
            .unwrap_or_else(|error| panic!("decode checkpoint: {error}")),
        checkpoint
    );
}

#[test]
fn accelerator_due_icount_is_invariant_to_host_poll_instant() {
    let submit_icount = 1_000_u64;
    let service_units = 200_u64;
    let mut gpu_input = 1_u32.to_le_bytes().to_vec();
    gpu_input.extend_from_slice(&7_i32.to_le_bytes());
    gpu_input.extend_from_slice(&5_i32.to_le_bytes());

    let job = AcceleratorEntry::new(
        1,
        1,
        [0x11; 32],
        AcceleratorClass::Gpu,
        1,
        0,
        0,
        false,
        service_units,
        submit_icount,
        4,
        &gpu_input,
    )
    .unwrap_or_else(|error| panic!("valid job request: {error}"));

    let (_early_file, mut early_plugin, mut early_servicer) = accelerator_fixture();
    let (_late_file, mut late_plugin, mut late_servicer) = accelerator_fixture();

    early_plugin
        .plugin_accelerator_rings_mut(0)
        .unwrap_or_else(|error| panic!("early plugin rings: {error}"))
        .requests
        .enqueue(job)
        .unwrap_or_else(|error| panic!("enqueue early job: {error}"));
    late_plugin
        .plugin_accelerator_rings_mut(0)
        .unwrap_or_else(|error| panic!("late plugin rings: {error}"))
        .requests
        .enqueue(job)
        .unwrap_or_else(|error| panic!("enqueue late job: {error}"));

    let early_step = early_servicer
        .service(submit_icount + 1)
        .unwrap_or_else(|error| panic!("early job service: {error}"));
    let late_step = late_servicer
        .service(submit_icount + 50)
        .unwrap_or_else(|error| panic!("late job service: {error}"));

    assert_eq!(
        early_step,
        QemuLiveAcceleratorServiceStep {
            processed: 1,
            delivered: 0,
        }
    );
    assert_eq!(late_step, early_step);
    assert_eq!(
        early_servicer.next_completion_icount(),
        Some(submit_icount + service_units)
    );
    assert_eq!(
        late_servicer.next_completion_icount(),
        Some(submit_icount + service_units)
    );
    assert_eq!(early_servicer.checkpoint(), late_servicer.checkpoint());

    // Cancellation submitted at `cancel_icount = submit_icount + 100` must
    // schedule its exact `due_icount == cancel_icount` regardless of whether
    // the host polls at `submit_icount + 1` or `submit_icount + 50`.
    let cancel_icount = submit_icount + 100;
    let cancellation = AcceleratorEntry::cancellation(
        1,
        1,
        [0x11; 32],
        AcceleratorClass::Gpu,
        1,
        0,
        service_units,
        cancel_icount,
        4,
    )
    .unwrap_or_else(|error| panic!("valid cancellation: {error}"));

    early_plugin
        .plugin_accelerator_rings_mut(0)
        .unwrap_or_else(|error| panic!("early plugin rings: {error}"))
        .requests
        .enqueue(cancellation)
        .unwrap_or_else(|error| panic!("enqueue early cancellation: {error}"));
    late_plugin
        .plugin_accelerator_rings_mut(0)
        .unwrap_or_else(|error| panic!("late plugin rings: {error}"))
        .requests
        .enqueue(cancellation)
        .unwrap_or_else(|error| panic!("enqueue late cancellation: {error}"));

    let early_cancel_step = early_servicer
        .service(submit_icount + 1)
        .unwrap_or_else(|error| panic!("early cancellation service: {error}"));
    let late_cancel_step = late_servicer
        .service(submit_icount + 50)
        .unwrap_or_else(|error| panic!("late cancellation service: {error}"));

    assert_eq!(
        early_cancel_step,
        QemuLiveAcceleratorServiceStep {
            processed: 1,
            delivered: 0,
        }
    );
    assert_eq!(late_cancel_step, early_cancel_step);
    assert_eq!(early_servicer.next_completion_icount(), Some(cancel_icount));
    assert_eq!(late_servicer.next_completion_icount(), Some(cancel_icount));
    assert_eq!(early_servicer.checkpoint(), late_servicer.checkpoint());

    // Delivery occurs only once `guest_icount` reaches `cancel_icount`.
    let delivered_early = early_servicer
        .service(cancel_icount)
        .unwrap_or_else(|error| panic!("deliver early cancellation: {error}"));
    let delivered_late = late_servicer
        .service(cancel_icount)
        .unwrap_or_else(|error| panic!("deliver late cancellation: {error}"));
    assert_eq!(delivered_early.delivered, 1);
    assert_eq!(delivered_late.delivered, 1);

    let early_ack = early_plugin
        .plugin_accelerator_rings_mut(0)
        .unwrap_or_else(|error| panic!("early plugin rings: {error}"))
        .completions
        .dequeue()
        .unwrap_or_else(|error| panic!("dequeue early ack: {error}"))
        .unwrap_or_else(|| panic!("early cancellation ack missing"));
    let late_ack = late_plugin
        .plugin_accelerator_rings_mut(0)
        .unwrap_or_else(|error| panic!("late plugin rings: {error}"))
        .completions
        .dequeue()
        .unwrap_or_else(|error| panic!("dequeue late ack: {error}"))
        .unwrap_or_else(|| panic!("late cancellation ack missing"));
    assert_eq!(early_ack, late_ack);
    assert_eq!(early_ack.status(), ACCELERATOR_STATUS_CANCELLED);
    assert_eq!(early_ack.submit_icount(), cancel_icount);

    // Overflow fallback uses `request.submit_icount()` rather than `guest_icount`.
    let overflow_submit = u64::MAX - 5;
    let overflow_job = AcceleratorEntry::new(
        2,
        1,
        [0x22; 32],
        AcceleratorClass::Gpu,
        1,
        0,
        0,
        false,
        10,
        overflow_submit,
        4,
        &gpu_input,
    )
    .unwrap_or_else(|error| panic!("valid overflow job: {error}"));

    early_plugin
        .plugin_accelerator_rings_mut(0)
        .unwrap_or_else(|error| panic!("early plugin rings: {error}"))
        .requests
        .enqueue(overflow_job)
        .unwrap_or_else(|error| panic!("enqueue early overflow job: {error}"));
    late_plugin
        .plugin_accelerator_rings_mut(0)
        .unwrap_or_else(|error| panic!("late plugin rings: {error}"))
        .requests
        .enqueue(overflow_job)
        .unwrap_or_else(|error| panic!("enqueue late overflow job: {error}"));

    early_servicer
        .service(submit_icount + 1)
        .unwrap_or_else(|error| panic!("early overflow service: {error}"));
    late_servicer
        .service(submit_icount + 50)
        .unwrap_or_else(|error| panic!("late overflow service: {error}"));

    assert_eq!(
        early_servicer.next_completion_icount(),
        Some(overflow_submit)
    );
    assert_eq!(
        late_servicer.next_completion_icount(),
        Some(overflow_submit)
    );
    assert_eq!(early_servicer.checkpoint(), late_servicer.checkpoint());
}
