//! White-box doorbell capability validation, registration planning, and guest-memory addressing.

use super::*;

/// QEMU capabilities needed by the optional white-box channel.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WhiteboxDoorbellCapabilities {
    /// Whether upstream plugin memory callbacks can observe the reserved trap.
    pub(super) register_doorbell_trap: bool,
    /// Whether upstream plugin memory reads can copy the payload at trap icount.
    pub(super) guest_memory_read: bool,
    /// Whether a host-to-guest reply write surface is available.
    pub(super) guest_memory_write: bool,
}

impl WhiteboxDoorbellCapabilities {
    /// Returns an empty capability set.
    #[must_use]
    pub const fn none() -> Self {
        Self {
            register_doorbell_trap: false,
            guest_memory_read: false,
            guest_memory_write: false,
        }
    }

    /// Returns capabilities sufficient for guest-to-host marker delivery.
    #[must_use]
    pub const fn guest_to_host() -> Self {
        Self {
            register_doorbell_trap: true,
            guest_memory_read: true,
            guest_memory_write: false,
        }
    }

    /// Returns capabilities sufficient for bidirectional white-box traffic.
    #[must_use]
    pub const fn bidirectional() -> Self {
        Self {
            register_doorbell_trap: true,
            guest_memory_read: true,
            guest_memory_write: true,
        }
    }

    /// Returns whether the reserved trap can be observed through memory callbacks.
    #[must_use]
    pub const fn register_doorbell_trap(self) -> bool {
        self.register_doorbell_trap
    }

    /// Returns whether guest memory can be read through the QEMU plugin API.
    #[must_use]
    pub const fn guest_memory_read(self) -> bool {
        self.guest_memory_read
    }

    /// Returns whether guest memory can be written for white-box replies.
    #[must_use]
    pub const fn guest_memory_write(self) -> bool {
        self.guest_memory_write
    }
}

/// Guest-owned trap resources observed during white-box setup.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WhiteboxDoorbellSetupResources<'a> {
    pub(super) x86_mapped_ports: &'a [u16],
    pub(super) aarch64_reserved_immediates_in_use: &'a [u8],
}

impl<'a> WhiteboxDoorbellSetupResources<'a> {
    /// Builds setup resources from the guest's observed device and instruction surface.
    #[must_use]
    pub const fn from_observed_resources(
        x86_mapped_ports: &'a [u16],
        aarch64_reserved_immediates_in_use: &'a [u8],
    ) -> Self {
        Self {
            x86_mapped_ports,
            aarch64_reserved_immediates_in_use,
        }
    }

    /// Returns observed x86_64 ports that are already mapped to real guest devices.
    #[must_use]
    pub const fn x86_mapped_ports(self) -> &'a [u16] {
        self.x86_mapped_ports
    }

    /// Returns observed aarch64 reserved immediates that are unavailable for Crucible.
    #[must_use]
    pub const fn aarch64_reserved_immediates_in_use(self) -> &'a [u8] {
        self.aarch64_reserved_immediates_in_use
    }
}

/// Setup-time non-collision validation for one reserved doorbell trap.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WhiteboxDoorbellSetupValidation {
    pub(super) trap: WhiteboxDoorbellTrap,
    pub(super) outcome: WhiteboxDoorbellSetupOutcome,
}

impl WhiteboxDoorbellSetupValidation {
    /// Builds an unchecked validation result for a configured trap.
    #[must_use]
    pub const fn unchecked(trap: WhiteboxDoorbellTrap) -> Self {
        Self {
            trap,
            outcome: WhiteboxDoorbellSetupOutcome::Unchecked,
        }
    }

    /// Validates a configured trap against setup-observed guest resources.
    #[must_use]
    pub fn validate(
        trap: WhiteboxDoorbellTrap,
        resources: WhiteboxDoorbellSetupResources<'_>,
    ) -> Self {
        let outcome = match trap {
            WhiteboxDoorbellTrap::X86PortIo { port } => {
                if resources.x86_mapped_ports().contains(&port) {
                    WhiteboxDoorbellSetupOutcome::Collision {
                        collision: WhiteboxDoorbellCollision::X86PortMapped { port },
                    }
                } else {
                    WhiteboxDoorbellSetupOutcome::CollisionFree
                }
            }
            WhiteboxDoorbellTrap::Aarch64Hint { immediate } => {
                if resources
                    .aarch64_reserved_immediates_in_use()
                    .contains(&immediate)
                {
                    WhiteboxDoorbellSetupOutcome::Collision {
                        collision: WhiteboxDoorbellCollision::Aarch64ReservedImmediateInUse {
                            immediate,
                        },
                    }
                } else {
                    WhiteboxDoorbellSetupOutcome::CollisionFree
                }
            }
        };
        Self { trap, outcome }
    }

    /// Returns the trap that was validated during setup.
    #[must_use]
    pub const fn trap(self) -> WhiteboxDoorbellTrap {
        self.trap
    }

    /// Returns the setup validation outcome.
    #[must_use]
    pub const fn outcome(self) -> WhiteboxDoorbellSetupOutcome {
        self.outcome
    }
}

/// Result of checking a reserved doorbell trap against guest-owned resources.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WhiteboxDoorbellSetupOutcome {
    /// No setup-time collision check has been performed.
    Unchecked,
    /// The trap was checked and no collision was found.
    CollisionFree,
    /// The trap collides with a guest-owned resource or instruction use.
    Collision {
        /// The detected collision.
        collision: WhiteboxDoorbellCollision,
    },
}

/// A guest-owned resource that collides with the reserved doorbell trap.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WhiteboxDoorbellCollision {
    /// The x86_64 port is mapped to a real guest device.
    X86PortMapped {
        /// Colliding port number.
        port: u16,
    },
    /// The aarch64 `hint #imm7` immediate is used by guest code or platform ABI.
    Aarch64ReservedImmediateInUse {
        /// Colliding immediate value.
        immediate: u8,
    },
}

/// A registration decision for the optional doorbell trap.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WhiteboxDoorbellRegistrationPlan {
    /// White-box mode is off and no doorbell trap is installed.
    Disabled,
    /// White-box mode is on and the reserved trap must be installed.
    Install {
        /// Reserved instruction or port-I/O trap to install.
        trap: WhiteboxDoorbellTrap,
        /// Plugin callback family used for the trap.
        callback_kind: PluginDeviceCallbackKind,
        /// Maximum payload bytes read at one trap.
        max_payload_len: usize,
    },
}

impl WhiteboxDoorbellRegistrationPlan {
    /// Returns whether this plan installs a QEMU doorbell trap.
    #[must_use]
    pub const fn installs_trap(self) -> bool {
        matches!(self, Self::Install { .. })
    }

    /// Returns whether black-box operation remains functional without a trap.
    #[must_use]
    pub const fn black_box_remains_functional(self) -> bool {
        matches!(self, Self::Disabled)
    }
}

/// The reserved trap surface used by the white-box doorbell.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WhiteboxDoorbellTrap {
    /// x86_64 reserved port-I/O write.
    X86PortIo {
        /// Reserved port number chosen by the scenario.
        port: u16,
    },
    /// aarch64 reserved inert `hint #imm7` instruction.
    Aarch64Hint {
        /// Reserved immediate encoded in the inert instruction.
        immediate: u8,
    },
}

impl WhiteboxDoorbellTrap {
    /// Converts the shared instruction ABI trap into the plugin registration trap.
    #[must_use]
    pub const fn from_abi(trap: WhiteboxDoorbellTrapAbi) -> Self {
        match trap {
            WhiteboxDoorbellTrapAbi::X86PortIo { port } => Self::X86PortIo { port },
            WhiteboxDoorbellTrapAbi::Aarch64Hint { immediate } => Self::Aarch64Hint { immediate },
        }
    }
}

/// The address space used for a guest-memory payload range.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GuestMemoryAddressSpace {
    /// Guest physical address or a pinned identity-mapped shared page.
    Physical,
    /// Guest virtual address translated by QEMU at the trap.
    Virtual,
}

/// Phase 0 check that validated guest virtual-memory payload reads.
pub const WHITEBOX_GUEST_MEMORY_VADDR_SPIKE_CHECK: &str = "checks.crucible.phase0.s5VirtualMemory";

/// Fail-closed payload-read addressing when virtual-memory read evidence has not
/// been supplied.
pub const WHITEBOX_GUEST_MEMORY_ADDRESSING_UNRESOLVED: WhiteboxGuestMemoryAddressingResolution =
    WhiteboxGuestMemoryAddressingResolution::unresolved(WHITEBOX_GUEST_MEMORY_VADDR_SPIKE_CHECK);

const fn static_str_eq(left: &str, right: &str) -> bool {
    let left = left.as_bytes();
    let right = right.as_bytes();
    if left.len() != right.len() {
        return false;
    }
    let mut index = 0;
    while index < left.len() {
        if left[index] != right[index] {
            return false;
        }
        index += 1;
    }
    true
}

/// Default addressing mode for a white-box payload range.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WhiteboxPayloadAddressingMode {
    /// Use the guest virtual pointer and length captured at the trap.
    VirtualPointerLength,
    /// Use the conservative physical or identity-mapped shared page fallback.
    PhysicalSharedPage,
}

/// Evidence that selects the default white-box payload address form.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WhiteboxGuestMemoryAddressingResolution {
    /// Gate whose result produced this resolution.
    pub check: &'static str,
    /// Whether QEMU exports the plugin virtual-memory read function.
    pub qemu_plugin_read_memory_vaddr_available: bool,
    /// Whether the virtual-address read check passed overall.
    pub virtual_address_read_result: bool,
    /// Whether resident static-storage payload reads passed.
    pub resident_read: bool,
    /// Whether page-spanning payload reads passed.
    pub page_spanning_read: bool,
    /// Whether normally paged anonymous-mmap payload reads passed.
    pub paged_mmap_read: bool,
    /// Whether marker icounts matched across repeated read-enabled runs.
    pub marker_icounts_reproducible: bool,
    /// Whether the plugin read the expected payload bytes.
    pub read_bytes_match_expected: bool,
    /// Whether payload hashes matched across repeated read-enabled runs.
    pub read_hashes_reproducible: bool,
    /// Whether read-enabled and read-disabled final fingerprints matched.
    pub side_effect_free_fingerprint_match: bool,
    /// Whether the conservative physical/pinned fallback was adopted.
    pub physical_pinned_fallback_adopted: bool,
}

impl WhiteboxGuestMemoryAddressingResolution {
    /// Builds an unresolved resolution that keeps the conservative physical fallback.
    #[must_use]
    pub const fn unresolved(check: &'static str) -> Self {
        Self {
            check,
            qemu_plugin_read_memory_vaddr_available: false,
            virtual_address_read_result: false,
            resident_read: false,
            page_spanning_read: false,
            paged_mmap_read: false,
            marker_icounts_reproducible: false,
            read_bytes_match_expected: false,
            read_hashes_reproducible: false,
            side_effect_free_fingerprint_match: false,
            physical_pinned_fallback_adopted: true,
        }
    }

    /// Returns whether the virtual pointer+length payload form is sound.
    #[must_use]
    pub const fn virtual_pointer_length_is_sound(self) -> bool {
        static_str_eq(self.check, WHITEBOX_GUEST_MEMORY_VADDR_SPIKE_CHECK)
            && self.qemu_plugin_read_memory_vaddr_available
            && self.virtual_address_read_result
            && self.resident_read
            && self.page_spanning_read
            && self.paged_mmap_read
            && self.marker_icounts_reproducible
            && self.read_bytes_match_expected
            && self.read_hashes_reproducible
            && self.side_effect_free_fingerprint_match
            && !self.physical_pinned_fallback_adopted
    }

    /// Returns the default payload addressing mode selected by the check result.
    #[must_use]
    pub const fn default_payload_addressing_mode(self) -> WhiteboxPayloadAddressingMode {
        if self.virtual_pointer_length_is_sound() {
            WhiteboxPayloadAddressingMode::VirtualPointerLength
        } else {
            WhiteboxPayloadAddressingMode::PhysicalSharedPage
        }
    }

    /// Builds the default payload source, retaining the physical fallback.
    #[must_use]
    pub const fn default_payload_source(
        self,
        virtual_guest_address: u64,
        physical_shared_page_address: u64,
        len: usize,
    ) -> WhiteboxDoorbellPayloadSource {
        match self.default_payload_addressing_mode() {
            WhiteboxPayloadAddressingMode::VirtualPointerLength => {
                WhiteboxDoorbellPayloadSource::RegisterPointerLength {
                    range: GuestMemoryRange::new(
                        GuestMemoryAddressSpace::Virtual,
                        virtual_guest_address,
                        len,
                    ),
                }
            }
            WhiteboxPayloadAddressingMode::PhysicalSharedPage => {
                WhiteboxDoorbellPayloadSource::SharedPage {
                    range: GuestMemoryRange::new(
                        GuestMemoryAddressSpace::Physical,
                        physical_shared_page_address,
                        len,
                    ),
                }
            }
        }
    }
}
