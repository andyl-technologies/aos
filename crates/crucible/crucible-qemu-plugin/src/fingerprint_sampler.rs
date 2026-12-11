//! Plugin-side single-VM fingerprint sampler.
//!
//! When single-VM fingerprint sampling is enabled at setup, the plugin reads
//! the guest's exact black-box state at a BQL-held control boundary and
//! publishes it into the shared-memory [`FingerprintSample`] slot for the host
//! to compare run-to-run. This module wraps patched QEMU's synchronous
//! zero-copy incremental digest export in safe Rust and assembles its RAM and
//! admitted read-only device/volatile projection digests with the per-vCPU
//! register digests and round-robin cursor gathered by
//! [`PluginNvcpuFingerprintInputs`].
//!
//! The capture is observation-only: it reads guest state without mutating
//! scheduling, virtual time, or the guest, and hashes dirty 4 KiB guest-RAM
//! pages incrementally in-place inside QEMU without allocating memfds.

use std::os::raw::c_int;

use crucible_qemu_shmem::{
    FINGERPRINT_DIGEST_BYTES, FINGERPRINT_SAMPLE_MAX_VCPUS, FingerprintSample,
    FingerprintSampleError, FingerprintSampleVcpu,
};
use thiserror::Error;

use crate::{
    PluginNvcpuFingerprintInputs, PluginVcpuIntrospector, PluginVcpuRegisterDigest,
    QemuCaptureFingerprintDigestsFn, QemuFingerprintDigests, VcpuIntrospectionError,
    resolve_qemu_capture_fingerprint_digests_symbol, resolve_qemu_read_vcpu_regs_symbol,
    resolve_qemu_rr_cursor_symbol,
};

/// The resolved capability set the plugin needs to sample fingerprints live.
///
/// It pairs the per-vCPU register/RR-cursor introspector with QEMU's
/// synchronous incremental digest capture export. Both are `dlsym`-resolved
/// from the loaded QEMU, so the value proves the running QEMU carries the
/// complete current observer.
#[derive(Clone, Copy, Debug)]
pub(crate) struct PluginFingerprintSampling {
    introspector: PluginVcpuIntrospector,
    capture: QemuCaptureFingerprintDigestsFn,
}

impl PluginFingerprintSampling {
    /// Binds deterministic exports for callback integration tests.
    #[cfg(test)]
    pub(crate) const fn from_test_exports(
        introspector: PluginVcpuIntrospector,
        capture: QemuCaptureFingerprintDigestsFn,
    ) -> Self {
        Self {
            introspector,
            capture,
        }
    }

    /// Resolves the complete fingerprint sampling capability from loaded QEMU.
    ///
    /// Returns `None` (fail closed) when any register, RR-cursor, or digest
    /// export is absent, so the plugin never publishes a partial fingerprint
    /// against a QEMU build missing the required fingerprint exports.
    #[must_use]
    pub(crate) fn resolve() -> Option<Self> {
        let introspector = PluginVcpuIntrospector::require(
            resolve_qemu_read_vcpu_regs_symbol(),
            resolve_qemu_rr_cursor_symbol(),
        )
        .ok()?;
        let capture = resolve_qemu_capture_fingerprint_digests_symbol()?;
        Some(Self {
            introspector,
            capture,
        })
    }

    /// Captures one complete exact-coordinate fingerprint sample synchronously.
    ///
    /// Register and RR-cursor introspection, incremental 4 KiB BLAKE3 guest-RAM
    /// hashing, and in-place BLAKE3 device/volatile projection hashing all run
    /// inside the quiesced BQL-held control boundary with zero memfd copies.
    ///
    /// # Errors
    ///
    /// Returns [`FingerprintSamplerError`] when introspection or capture fails,
    /// QEMU returns empty component evidence, the register set exceeds the
    /// fixed slot capacity, or the sample fails shared-memory validation.
    pub(crate) fn capture(
        &self,
        current_icount: u64,
        vcpu_count: u32,
    ) -> Result<FingerprintSample, FingerprintSamplerError> {
        let inputs = self
            .introspector
            .read_nvcpu_fingerprint_inputs(vcpu_count)
            .map_err(FingerprintSamplerError::Introspection)?;
        let mut digests = QemuFingerprintDigests::default();
        let status = (self.capture)(&mut digests);
        if status != 0 {
            return Err(FingerprintSamplerError::Capture { status });
        }
        validate_capture_evidence(&digests)?;

        let mut sample = sample_metadata(current_icount, &inputs, digests.device_schema_digest)?;
        sample.ram_bytes = digests.ram_bytes;
        sample.ram_digest = digests.ram_digest;
        sample.device_state_bytes = digests.device_bytes;
        sample.device_state_sections = digests.device_schema_sections;
        sample.device_state_digest = digests.device_digest;
        sample.validate().map_err(FingerprintSamplerError::Slot)?;
        Ok(sample)
    }
}

fn validate_capture_evidence(
    digests: &QemuFingerprintDigests,
) -> Result<(), FingerprintSamplerError> {
    if digests.ram_bytes == 0
        || digests.device_bytes == 0
        || digests.ram_digest.iter().all(|byte| *byte == 0)
        || digests.device_digest.iter().all(|byte| *byte == 0)
        || digests.device_schema_digest.iter().all(|byte| *byte == 0)
        || digests.device_schema_sections == 0
    {
        return Err(FingerprintSamplerError::InvalidCaptureEvidence);
    }

    Ok(())
}

fn sample_metadata(
    current_icount: u64,
    nvcpu_inputs: &PluginNvcpuFingerprintInputs,
    device_state_schema_digest: [u8; FINGERPRINT_DIGEST_BYTES],
) -> Result<FingerprintSample, FingerprintSamplerError> {
    let registers = nvcpu_inputs.vcpu_registers();
    if registers.len() > FINGERPRINT_SAMPLE_MAX_VCPUS {
        return Err(FingerprintSamplerError::TooManyVcpus {
            requested: registers.len(),
            capacity: FINGERPRINT_SAMPLE_MAX_VCPUS,
        });
    }
    let cursor = nvcpu_inputs.rr_cursor();
    let mut sample = FingerprintSample {
        sample_icount: current_icount,
        vcpu_count: registers.len() as u32,
        rr_current_vcpu: cursor.current_vcpu() as u32,
        rr_position_in_quantum: cursor.cursor_position(),
        rr_switch_quantum: cursor.rr_switch_quantum(),
        component_failures: 0,
        ram_bytes: 0,
        ram_digest: [0; FINGERPRINT_DIGEST_BYTES],
        device_state_bytes: 0,
        device_state_sections: 0,
        device_state_digest: [0; FINGERPRINT_DIGEST_BYTES],
        device_state_schema_digest,
        vcpus: [FingerprintSampleVcpu::default(); FINGERPRINT_SAMPLE_MAX_VCPUS],
    };
    for (slot, register) in sample.vcpus.iter_mut().zip(registers) {
        *slot = vcpu_from_register_digest(register);
    }
    Ok(sample)
}

fn vcpu_from_register_digest(register: &PluginVcpuRegisterDigest) -> FingerprintSampleVcpu {
    FingerprintSampleVcpu {
        register_digest: *register.register_digest(),
        register_file_bytes: register.register_file_bytes() as u64,
        retired_instruction_count: register.retired_instruction_count(),
    }
}

/// Error produced while assembling a plugin fingerprint sample.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub(crate) enum FingerprintSamplerError {
    /// More vCPU register digests were supplied than the slot can carry.
    #[error("fingerprint sampler saw {requested} vcpus but the slot holds {capacity}")]
    TooManyVcpus {
        /// vCPU count observed from the register inputs.
        requested: usize,
        /// Fixed fingerprint slot capacity.
        capacity: usize,
    },
    /// Reading the per-vCPU registers or round-robin cursor failed.
    #[error("fingerprint vCPU introspection failed: {0}")]
    Introspection(VcpuIntrospectionError),
    /// QEMU could not capture synchronous RAM and device-state digests.
    #[error("QEMU fingerprint digest capture failed with status {status}")]
    Capture {
        /// Negative errno-style status returned by the patched QEMU export.
        status: c_int,
    },
    /// QEMU reported an empty RAM, device, or schema observation.
    #[error("QEMU fingerprint capture returned empty component evidence")]
    InvalidCaptureEvidence,
    /// The assembled sample failed shared-memory slot validation.
    #[error("assembled fingerprint sample is invalid: {0}")]
    Slot(FingerprintSampleError),
}

#[cfg(test)]
#[path = "fingerprint_sampler/tests.rs"]
mod tests;
