//! Unit tests for `RamPolicy`, cgroup-v2 memory controls, and `MemoryBudget`.

#![allow(clippy::expect_used)]

use std::fs;
use std::sync::{Arc, Barrier};
use std::thread;

use tempfile::TempDir;

use super::*;

#[test]
fn ram_policy_validates_all_invariants() {
    let gib = 1024 * 1024 * 1024_u64;
    let mib = 1024 * 1024_u64;

    assert!(matches!(
        RamPolicy::new(0, 64 * mib, 128 * mib, SwapMode::Disabled, 64 * mib),
        Err(RamPolicyError::ZeroLimit {
            field: "host_ram_budget_bytes"
        })
    ));
    assert!(matches!(
        RamPolicy::new(gib, 0, 128 * mib, SwapMode::Disabled, 64 * mib),
        Err(RamPolicyError::ZeroLimit {
            field: "per_vm_soft_limit_bytes"
        })
    ));
    assert!(matches!(
        RamPolicy::new(gib, 64 * mib, 0, SwapMode::Disabled, 64 * mib),
        Err(RamPolicyError::ZeroLimit {
            field: "per_vm_hard_limit_bytes"
        })
    ));
    assert!(matches!(
        RamPolicy::new(gib, 64 * mib, 128 * mib, SwapMode::Disabled, 0),
        Err(RamPolicyError::ZeroLimit {
            field: "cold_page_eviction_threshold_bytes"
        })
    ));
    assert!(matches!(
        RamPolicy::new(
            gib,
            64 * mib,
            128 * mib,
            SwapMode::KernelSwapResidency { swap_max_bytes: 0 },
            64 * mib
        ),
        Err(RamPolicyError::ZeroLimit {
            field: "swap_max_bytes"
        })
    ));
    assert!(matches!(
        RamPolicy::new(gib, 256 * mib, 128 * mib, SwapMode::Disabled, 64 * mib),
        Err(RamPolicyError::SoftExceedsHard { .. })
    ));
    assert!(matches!(
        RamPolicy::new(128 * mib, 64 * mib, 256 * mib, SwapMode::Disabled, 64 * mib),
        Err(RamPolicyError::HardExceedsHostBudget { .. })
    ));
    assert!(matches!(
        RamPolicy::new(gib, 64 * mib, 128 * mib, SwapMode::Disabled, 256 * mib),
        Err(RamPolicyError::EvictionThresholdExceedsHard { .. })
    ));

    let policy = RamPolicy::new(
        4 * gib,
        256 * mib,
        512 * mib,
        SwapMode::KernelSwapResidency {
            swap_max_bytes: 128 * mib,
        },
        384 * mib,
    )
    .expect("valid RAM policy");

    assert_eq!(policy.host_ram_budget_bytes(), 4 * gib);
    assert_eq!(policy.per_vm_soft_limit_bytes(), 256 * mib);
    assert_eq!(policy.per_vm_hard_limit_bytes(), 512 * mib);
    assert_eq!(policy.swap_mode().swap_max_bytes(), 128 * mib);
    assert_eq!(policy.cold_page_eviction_threshold_bytes(), 384 * mib);
    assert!(!policy.should_evict_cold_pages(384 * mib - 1));
    assert!(policy.should_evict_cold_pages(384 * mib));
}

#[test]
fn ram_policy_formats_and_applies_cgroup_memory_controls() {
    let mib = 1024 * 1024_u64;
    let disabled = RamPolicy::new(
        1024 * mib,
        128 * mib,
        256 * mib,
        SwapMode::Disabled,
        192 * mib,
    )
    .expect("disabled-swap policy");
    let controls = disabled.cgroup_memory_controls();
    assert_eq!(controls.memory_max, format!("{}\n", 256 * mib));
    assert_eq!(controls.memory_high, format!("{}\n", 128 * mib));
    assert_eq!(controls.memory_swap_max, "0\n");

    let swap = RamPolicy::new(
        1024 * mib,
        128 * mib,
        256 * mib,
        SwapMode::KernelSwapResidency {
            swap_max_bytes: 64 * mib,
        },
        192 * mib,
    )
    .expect("swap-residency policy");
    let swap_controls = swap.cgroup_memory_controls();
    assert_eq!(swap_controls.memory_swap_max, format!("{}\n", 64 * mib));

    let temp = TempDir::new().expect("temp cgroup dir");
    swap_controls
        .apply_to_dir(temp.path())
        .expect("apply cgroup memory controls");
    assert_eq!(
        fs::read_to_string(temp.path().join("memory.max")).expect("read memory.max"),
        format!("{}\n", 256 * mib)
    );
    assert_eq!(
        fs::read_to_string(temp.path().join("memory.high")).expect("read memory.high"),
        format!("{}\n", 128 * mib)
    );
    assert_eq!(
        fs::read_to_string(temp.path().join("memory.swap.max")).expect("read memory.swap.max"),
        format!("{}\n", 64 * mib)
    );
}

#[cfg(target_os = "linux")]
#[test]
fn linux_cgroup_limits_derive_from_ram_policy() {
    let mib = 1024 * 1024_u64;
    let policy = RamPolicy::new(
        1024 * mib,
        128 * mib,
        256 * mib,
        SwapMode::KernelSwapResidency {
            swap_max_bytes: 32 * mib,
        },
        192 * mib,
    )
    .expect("valid RAM policy");

    let limits = crate::linux_cgroup::LinuxQemuCgroupLimits::from_ram_policy(2, 64, &policy)
        .expect("derive cgroup limits from RAM policy");
    assert_eq!(limits.memory_max_control(), format!("{}\n", 256 * mib));
    assert_eq!(
        limits.memory_high_control(),
        Some(format!("{}\n", 128 * mib))
    );
    assert_eq!(limits.memory_swap_max_control(), format!("{}\n", 32 * mib));
}

#[test]
fn memory_budget_permit_accounting_shrink_grow_and_drop_reclamation() {
    assert_eq!(
        MemoryBudget::new(0).err(),
        Some(MemoryBudgetError::ZeroCapacity)
    );

    let budget = MemoryBudget::new(1024).expect("1 KiB budget");
    assert_eq!(budget.capacity_bytes(), 1024);
    assert_eq!(budget.used_bytes(), 0);
    assert_eq!(budget.available_bytes(), 1024);

    let mut p1 = budget.try_acquire(600).expect("acquire 600 B");
    assert_eq!(p1.bytes(), 600);
    assert_eq!(budget.used_bytes(), 600);
    assert_eq!(budget.available_bytes(), 424);

    assert_eq!(
        budget.try_acquire(500).err(),
        Some(MemoryBudgetError::Exhausted {
            requested_bytes: 500,
            available_bytes: 424,
            capacity_bytes: 1024,
        })
    );

    assert_eq!(
        p1.shrink(700),
        Err(MemoryBudgetError::ShrinkExceedsPermit {
            release_bytes: 700,
            held_bytes: 600,
        })
    );
    p1.shrink(200).expect("shrink by 200 B");
    assert_eq!(p1.bytes(), 400);
    assert_eq!(budget.used_bytes(), 400);
    assert_eq!(budget.available_bytes(), 624);

    let p2 = budget.try_acquire(500).expect("acquire 500 B after shrink");
    assert_eq!(budget.used_bytes(), 900);

    assert!(matches!(
        p1.grow(200),
        Err(MemoryBudgetError::Exhausted { .. })
    ));
    p2.release();
    assert_eq!(budget.used_bytes(), 400);

    p1.grow(300).expect("grow after p2 release");
    assert_eq!(p1.bytes(), 700);
    assert_eq!(budget.used_bytes(), 700);

    drop(p1);
    assert_eq!(budget.used_bytes(), 0);
    assert_eq!(budget.available_bytes(), 1024);
}

#[test]
fn memory_budget_concurrent_acquisitions_never_exceed_capacity() {
    let budget = MemoryBudget::new(4096).expect("4 KiB budget");
    let workers = 8;
    let barrier = Arc::new(Barrier::new(workers));
    let mut handles = Vec::with_capacity(workers);

    for _ in 0..workers {
        let budget = budget.clone();
        let barrier = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            barrier.wait();
            for _ in 0..200 {
                if let Ok(mut permit) = budget.try_acquire(1024) {
                    assert!(budget.used_bytes() <= budget.capacity_bytes());
                    permit.shrink(512).expect("shrink half permit");
                    assert!(budget.used_bytes() <= budget.capacity_bytes());
                }
            }
        }));
    }

    for handle in handles {
        handle.join().expect("worker thread completed");
    }
    assert_eq!(budget.used_bytes(), 0);
    assert_eq!(budget.available_bytes(), 4096);
}
