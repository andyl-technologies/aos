//! Behavioral boundary ABI checks for `crucible-qemu-plugin` (`gate:abi-conformance`).
//!
//! Because `crucible-qemu-plugin` builds as a `cdylib`, plugin-internal wire
//! fuzzing and doorbell handler tests live in `--lib` (`io_wire_fuzz` and
//! `whitebox_doorbell`). This integration target verifies the shared protocol
//! and shmem ABI constants that the plugin compiles against.

#![forbid(unsafe_code)]

use crucible_qemu_protocol::{
    CONTROL_PROTOCOL_VERSION, WHITEBOX_DOORBELL_AARCH64_ABI,
    WHITEBOX_DOORBELL_AARCH64_RESERVED_HINT, WHITEBOX_DOORBELL_ABIS,
    WHITEBOX_DOORBELL_INSTRUCTION_ABI_VERSION, WHITEBOX_DOORBELL_X86_64_ABI,
    WHITEBOX_DOORBELL_X86_64_RESERVED_PORT,
};
use crucible_qemu_shmem::{ABI_VERSION, NODE_SLOT_SIZE, REGION_MAGIC};

#[test]
fn plugin_links_expected_protocol_and_shmem_abi_versions() {
    assert_eq!(CONTROL_PROTOCOL_VERSION, 3);
    assert_eq!(ABI_VERSION, 30);
    assert_eq!(NODE_SLOT_SIZE, 256);
    assert_eq!(&REGION_MAGIC.to_le_bytes(), b"CRUCSHM1");
}

#[test]
fn plugin_whitebox_doorbell_instruction_abis_are_frozen() {
    assert_eq!(WHITEBOX_DOORBELL_INSTRUCTION_ABI_VERSION, 4);
    assert_eq!(WHITEBOX_DOORBELL_X86_64_RESERVED_PORT, 0x00e7);
    assert_eq!(WHITEBOX_DOORBELL_AARCH64_RESERVED_HINT, 0x4c);
    assert_eq!(
        WHITEBOX_DOORBELL_ABIS,
        [WHITEBOX_DOORBELL_X86_64_ABI, WHITEBOX_DOORBELL_AARCH64_ABI]
    );
}
