//! Fingerprint sampler unit tests.

use std::os::raw::{c_int, c_uint};

use super::*;

use crate::PluginVcpuIntrospector;

fn digest_bytes(seed: u8) -> [u8; FINGERPRINT_DIGEST_BYTES] {
    let mut out = [0_u8; FINGERPRINT_DIGEST_BYTES];
    for (index, byte) in out.iter_mut().enumerate() {
        *byte = seed.wrapping_add(index as u8);
    }
    out
}

extern "C" fn test_read_vcpu_regs(
    vcpu_index: c_uint,
    out_buf: *mut u8,
    buf_cap: usize,
    out_len: *mut usize,
    out_retired: *mut u64,
) -> c_int {
    let bytes = [
        (vcpu_index + 1) as u8,
        (vcpu_index + 2) as u8,
        (vcpu_index + 3) as u8,
        (vcpu_index + 4) as u8,
    ];
    if buf_cap < bytes.len() {
        return -1;
    }
    // SAFETY: `PluginVcpuIntrospector` supplies valid writable pointers.
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), out_buf, bytes.len());
        *out_len = bytes.len();
        *out_retired = 100_000;
    }
    0
}

extern "C" fn test_read_rr_cursor(cursor: *mut crate::QemuRoundRobinCursor) -> c_int {
    // SAFETY: `PluginVcpuIntrospector` supplies a valid writable pointer.
    unsafe {
        cursor.write(crate::QemuRoundRobinCursor {
            current_vcpu: 1,
            cursor_position: 17,
            rr_switch_quantum: 4096,
        });
    }
    0
}

extern "C" fn test_capture_digests_ok(out: *mut QemuFingerprintDigests) -> c_int {
    // SAFETY: `PluginFingerprintSampling::capture` passes a valid writable pointer.
    unsafe {
        *out = QemuFingerprintDigests {
            ram_digest: digest_bytes(0xA0),
            ram_bytes: 64 * 1024 * 1024,
            ram_dirty_pages: 3,
            device_digest: digest_bytes(0xB0),
            device_bytes: 4096,
            device_schema_digest: digest_bytes(0xC0),
            device_schema_sections: 41,
        };
    }
    0
}

extern "C" fn test_capture_digests_fail(_out: *mut QemuFingerprintDigests) -> c_int {
    -libc::EPERM
}

#[test]
fn synchronous_capture_rejects_zero_component_evidence() {
    let base = QemuFingerprintDigests {
        ram_digest: digest_bytes(0xA0),
        ram_bytes: 1,
        ram_dirty_pages: 0,
        device_digest: digest_bytes(0xB0),
        device_bytes: 1,
        device_schema_digest: digest_bytes(0xC0),
        device_schema_sections: 1,
    };

    assert_eq!(validate_capture_evidence(&base), Ok(()));

    let mut invalid = base;
    invalid.ram_bytes = 0;
    assert_eq!(
        validate_capture_evidence(&invalid),
        Err(FingerprintSamplerError::InvalidCaptureEvidence)
    );

    let mut invalid = base;
    invalid.ram_digest = [0; FINGERPRINT_DIGEST_BYTES];
    assert_eq!(
        validate_capture_evidence(&invalid),
        Err(FingerprintSamplerError::InvalidCaptureEvidence)
    );

    let mut invalid = base;
    invalid.device_bytes = 0;
    assert_eq!(
        validate_capture_evidence(&invalid),
        Err(FingerprintSamplerError::InvalidCaptureEvidence)
    );

    let mut invalid = base;
    invalid.device_digest = [0; FINGERPRINT_DIGEST_BYTES];
    assert_eq!(
        validate_capture_evidence(&invalid),
        Err(FingerprintSamplerError::InvalidCaptureEvidence)
    );

    let mut invalid = base;
    invalid.device_schema_digest = [0; FINGERPRINT_DIGEST_BYTES];
    assert_eq!(
        validate_capture_evidence(&invalid),
        Err(FingerprintSamplerError::InvalidCaptureEvidence)
    );

    let mut invalid = base;
    invalid.device_schema_sections = 0;
    assert_eq!(
        validate_capture_evidence(&invalid),
        Err(FingerprintSamplerError::InvalidCaptureEvidence)
    );
}

#[test]
fn synchronous_capture_assembles_every_component_into_the_slot_sample() {
    let introspector =
        PluginVcpuIntrospector::require(Some(test_read_vcpu_regs), Some(test_read_rr_cursor))
            .unwrap_or_else(|error| panic!("test introspector should bind: {error}"));
    let sampling =
        PluginFingerprintSampling::from_test_exports(introspector, test_capture_digests_ok);

    let sample = sampling
        .capture(100_000, 2)
        .unwrap_or_else(|error| panic!("synchronous capture should succeed: {error}"));

    assert_eq!(sample.sample_icount, 100_000);
    assert_eq!(sample.vcpu_count, 2);
    assert_eq!(sample.rr_current_vcpu, 1);
    assert_eq!(sample.rr_position_in_quantum, 17);
    assert_eq!(sample.rr_switch_quantum, 4096);
    assert_eq!(sample.component_failures, 0);
    assert_eq!(sample.ram_bytes, 64 * 1024 * 1024);
    assert_eq!(sample.ram_digest, digest_bytes(0xA0));
    assert_eq!(sample.device_state_bytes, 4096);
    assert_eq!(sample.device_state_sections, 41);
    assert_eq!(sample.device_state_digest, digest_bytes(0xB0));
    assert_eq!(sample.device_state_schema_digest, digest_bytes(0xC0));
    assert_eq!(sample.vcpus[0].retired_instruction_count, 100_000);
    assert_eq!(sample.vcpus[1].retired_instruction_count, 100_000);
    assert_ne!(
        sample.vcpus[0].register_digest,
        sample.vcpus[1].register_digest
    );
}

#[test]
fn synchronous_capture_propagates_qemu_capture_error() {
    let introspector =
        PluginVcpuIntrospector::require(Some(test_read_vcpu_regs), Some(test_read_rr_cursor))
            .unwrap_or_else(|error| panic!("test introspector should bind: {error}"));
    let sampling =
        PluginFingerprintSampling::from_test_exports(introspector, test_capture_digests_fail);

    assert_eq!(
        sampling.capture(100_000, 2),
        Err(FingerprintSamplerError::Capture {
            status: -libc::EPERM
        })
    );
}

#[test]
fn resolve_fails_closed_without_the_patched_qemu() {
    // The synchronous digest capture export exists only inside patched QEMU, so
    // the complete sampling capability fails closed in a standalone test binary.
    assert!(PluginFingerprintSampling::resolve().is_none());
}
