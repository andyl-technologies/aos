//! Host RAM policy, swap residency configuration, and cgroup-v2 control helpers.

use std::fs;
use std::io;
use std::path::Path;

use thiserror::Error;

/// Swap residency policy enforced via cgroup-v2 `memory.swap.max`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SwapMode {
    /// Disables swap completely (`memory.swap.max = 0`).
    #[default]
    Disabled,
    /// Permits bounded kernel swap residency up to `swap_max_bytes`.
    KernelSwapResidency {
        /// Maximum swap bytes permitted in `memory.swap.max`.
        swap_max_bytes: u64,
    },
}

impl SwapMode {
    /// Returns the numeric `memory.swap.max` ceiling in bytes.
    #[must_use]
    pub const fn swap_max_bytes(self) -> u64 {
        match self {
            Self::Disabled => 0,
            Self::KernelSwapResidency { swap_max_bytes } => swap_max_bytes,
        }
    }

    /// Formats the canonical cgroup-v2 `memory.swap.max` control string.
    #[must_use]
    pub fn cgroup_swap_max_value(self) -> String {
        format!("{}\n", self.swap_max_bytes())
    }
}

/// Errors produced while validating or applying a [`RamPolicy`].
#[derive(Debug, Error)]
pub enum RamPolicyError {
    /// One of the required byte budgets or ceilings was zero.
    #[error("RAM policy {field} must be nonzero")]
    ZeroLimit {
        /// Name of the invalid policy field.
        field: &'static str,
    },
    /// The per-VM soft ceiling exceeded the per-VM hard ceiling.
    #[error("per-VM soft limit ({soft_bytes} B) exceeds per-VM hard limit ({hard_bytes} B)")]
    SoftExceedsHard {
        /// Requested per-VM soft limit.
        soft_bytes: u64,
        /// Requested per-VM hard limit.
        hard_bytes: u64,
    },
    /// The per-VM hard ceiling exceeded the aggregate host RAM budget.
    #[error(
        "per-VM hard limit ({hard_bytes} B) exceeds aggregate host RAM budget ({host_budget_bytes} B)"
    )]
    HardExceedsHostBudget {
        /// Requested per-VM hard limit.
        hard_bytes: u64,
        /// Configured aggregate host RAM budget.
        host_budget_bytes: u64,
    },
    /// The cold-page eviction threshold exceeded the per-VM hard ceiling.
    #[error(
        "cold-page eviction threshold ({threshold_bytes} B) exceeds per-VM hard limit ({hard_bytes} B)"
    )]
    EvictionThresholdExceedsHard {
        /// Requested cold-page eviction threshold.
        threshold_bytes: u64,
        /// Configured per-VM hard limit.
        hard_bytes: u64,
    },
    /// Writing a cgroup-v2 memory control file failed.
    #[error("failed to apply cgroup memory control `{control}`: {source}")]
    ApplyControl {
        /// Name of the cgroup-v2 control file.
        control: &'static str,
        /// Underlying filesystem I/O error.
        source: io::Error,
    },
}

/// Canonical cgroup-v2 memory control strings derived from a [`RamPolicy`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CgroupMemoryControls {
    /// Value for `memory.max` (hard resident ceiling).
    pub memory_max: String,
    /// Value for `memory.high` (soft reclaim target).
    pub memory_high: String,
    /// Value for `memory.swap.max` (swap residency ceiling).
    pub memory_swap_max: String,
}

impl CgroupMemoryControls {
    /// Writes `memory.max`, `memory.high`, and `memory.swap.max` into a
    /// cgroup-v2 directory path.
    ///
    /// # Errors
    ///
    /// Returns [`RamPolicyError::ApplyControl`] if any control file cannot be
    /// written cleanly.
    pub fn apply_to_dir(&self, cgroup_dir: &Path) -> Result<(), RamPolicyError> {
        write_control_file(cgroup_dir, "memory.max", self.memory_max.as_bytes())?;
        write_control_file(cgroup_dir, "memory.high", self.memory_high.as_bytes())?;
        write_control_file(
            cgroup_dir,
            "memory.swap.max",
            self.memory_swap_max.as_bytes(),
        )?;
        Ok(())
    }
}

fn write_control_file(
    cgroup_dir: &Path,
    control: &'static str,
    value: &[u8],
) -> Result<(), RamPolicyError> {
    fs::write(cgroup_dir.join(control), value)
        .map_err(|source| RamPolicyError::ApplyControl { control, source })
}

/// Validated host-level and per-VM resident memory policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RamPolicy {
    host_ram_budget_bytes: u64,
    per_vm_soft_limit_bytes: u64,
    per_vm_hard_limit_bytes: u64,
    swap_mode: SwapMode,
    cold_page_eviction_threshold_bytes: u64,
}

impl RamPolicy {
    /// Builds and validates an explicit host RAM policy.
    ///
    /// Invariants enforced at construction:
    /// - `host_ram_budget_bytes`, `per_vm_soft_limit_bytes`,
    ///   `per_vm_hard_limit_bytes`, and `cold_page_eviction_threshold_bytes`
    ///   must all be nonzero.
    /// - `per_vm_soft_limit_bytes <= per_vm_hard_limit_bytes <= host_ram_budget_bytes`.
    /// - `cold_page_eviction_threshold_bytes <= per_vm_hard_limit_bytes`.
    /// - [`SwapMode::KernelSwapResidency`] requires a nonzero `swap_max_bytes`.
    ///
    /// # Errors
    ///
    /// Returns [`RamPolicyError`] if any invariant is violated.
    pub fn new(
        host_ram_budget_bytes: u64,
        per_vm_soft_limit_bytes: u64,
        per_vm_hard_limit_bytes: u64,
        swap_mode: SwapMode,
        cold_page_eviction_threshold_bytes: u64,
    ) -> Result<Self, RamPolicyError> {
        if host_ram_budget_bytes == 0 {
            return Err(RamPolicyError::ZeroLimit {
                field: "host_ram_budget_bytes",
            });
        }
        if per_vm_soft_limit_bytes == 0 {
            return Err(RamPolicyError::ZeroLimit {
                field: "per_vm_soft_limit_bytes",
            });
        }
        if per_vm_hard_limit_bytes == 0 {
            return Err(RamPolicyError::ZeroLimit {
                field: "per_vm_hard_limit_bytes",
            });
        }
        if cold_page_eviction_threshold_bytes == 0 {
            return Err(RamPolicyError::ZeroLimit {
                field: "cold_page_eviction_threshold_bytes",
            });
        }
        if let SwapMode::KernelSwapResidency { swap_max_bytes: 0 } = swap_mode {
            return Err(RamPolicyError::ZeroLimit {
                field: "swap_max_bytes",
            });
        }
        if per_vm_soft_limit_bytes > per_vm_hard_limit_bytes {
            return Err(RamPolicyError::SoftExceedsHard {
                soft_bytes: per_vm_soft_limit_bytes,
                hard_bytes: per_vm_hard_limit_bytes,
            });
        }
        if per_vm_hard_limit_bytes > host_ram_budget_bytes {
            return Err(RamPolicyError::HardExceedsHostBudget {
                hard_bytes: per_vm_hard_limit_bytes,
                host_budget_bytes: host_ram_budget_bytes,
            });
        }
        if cold_page_eviction_threshold_bytes > per_vm_hard_limit_bytes {
            return Err(RamPolicyError::EvictionThresholdExceedsHard {
                threshold_bytes: cold_page_eviction_threshold_bytes,
                hard_bytes: per_vm_hard_limit_bytes,
            });
        }
        Ok(Self {
            host_ram_budget_bytes,
            per_vm_soft_limit_bytes,
            per_vm_hard_limit_bytes,
            swap_mode,
            cold_page_eviction_threshold_bytes,
        })
    }

    /// Returns the total aggregate host RAM budget in bytes.
    #[must_use]
    pub const fn host_ram_budget_bytes(self) -> u64 {
        self.host_ram_budget_bytes
    }

    /// Returns the per-VM soft resident ceiling (`memory.high`) in bytes.
    #[must_use]
    pub const fn per_vm_soft_limit_bytes(self) -> u64 {
        self.per_vm_soft_limit_bytes
    }

    /// Returns the per-VM hard resident ceiling (`memory.max`) in bytes.
    #[must_use]
    pub const fn per_vm_hard_limit_bytes(self) -> u64 {
        self.per_vm_hard_limit_bytes
    }

    /// Returns the configured swap residency mode.
    #[must_use]
    pub const fn swap_mode(self) -> SwapMode {
        self.swap_mode
    }

    /// Returns the resident-byte threshold above which paused cold pages
    /// should be evicted.
    #[must_use]
    pub const fn cold_page_eviction_threshold_bytes(self) -> u64 {
        self.cold_page_eviction_threshold_bytes
    }

    /// Reports whether `resident_bytes` meets or exceeds the eviction threshold.
    #[must_use]
    pub const fn should_evict_cold_pages(self, resident_bytes: u64) -> bool {
        resident_bytes >= self.cold_page_eviction_threshold_bytes
    }

    /// Formats the canonical cgroup-v2 `memory.max` value.
    #[must_use]
    pub fn cgroup_memory_max_value(self) -> String {
        format!("{}\n", self.per_vm_hard_limit_bytes)
    }

    /// Formats the canonical cgroup-v2 `memory.high` value.
    #[must_use]
    pub fn cgroup_memory_high_value(self) -> String {
        format!("{}\n", self.per_vm_soft_limit_bytes)
    }

    /// Formats the canonical cgroup-v2 `memory.swap.max` value.
    #[must_use]
    pub fn cgroup_memory_swap_max_value(self) -> String {
        self.swap_mode.cgroup_swap_max_value()
    }

    /// Renders all cgroup-v2 memory control values for this policy.
    #[must_use]
    pub fn cgroup_memory_controls(self) -> CgroupMemoryControls {
        CgroupMemoryControls {
            memory_max: self.cgroup_memory_max_value(),
            memory_high: self.cgroup_memory_high_value(),
            memory_swap_max: self.cgroup_memory_swap_max_value(),
        }
    }
}
