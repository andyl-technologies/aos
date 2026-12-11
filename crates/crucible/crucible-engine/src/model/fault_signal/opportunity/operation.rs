//! Closed production-adapter fault operations and canonical names.

use super::FaultAdapter;

/// A closed production-adapter operation that can expose fault opportunities.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(deny_unknown_fields)]
#[serde(rename_all = "snake_case")]
pub enum FaultOperation {
    /// A network transmission.
    NetworkTransmit,
    /// A network reception.
    NetworkReceive,
    /// Shared-medium contention.
    NetworkContend,
    /// Shared-medium resource allocation.
    NetworkAllocate,
    /// Queue admission.
    NetworkEnqueue,
    /// Queue service.
    NetworkServe,
    /// Queue removal.
    NetworkDequeue,
    /// Forwarding-table learning.
    NetworkLearn,
    /// Forwarding-table lookup.
    NetworkLookup,
    /// Route selection or transition.
    NetworkRoute,
    /// Address or protocol translation.
    NetworkTranslate,
    /// Network encapsulation.
    NetworkEncapsulate,
    /// Path, backend, beam, or gateway selection.
    NetworkSelect,
    /// Segment, medium, path, or contact traversal.
    NetworkTraverse,
    /// A versioned network topology or path change.
    NetworkChange,
    /// Network discovery.
    NetworkDiscover,
    /// Network authentication.
    NetworkAuthenticate,
    /// Network association.
    NetworkAssociate,
    /// Network handoff.
    NetworkHandoff,
    /// Contact acquisition.
    NetworkAcquire,
    /// Bundle custody transition.
    NetworkCustody,
    /// Contact teardown.
    NetworkTeardown,
    /// A block or 9p read request.
    StorageRead,
    /// A block or 9p write request.
    StorageWrite,
    /// A block or 9p flush request.
    StorageFlush,
    /// A block discard request.
    StorageDiscard,
    /// A block capacity request.
    StorageGetLength,
    /// A storage reset request.
    StorageReset,
    /// A flash erase operation.
    StorageErase,
    /// A media refresh operation.
    StorageRefresh,
    /// Storage-controller admission.
    StorageAdmit,
    /// Storage-controller submission.
    StorageSubmit,
    /// Storage-controller completion.
    StorageComplete,
    /// Storage-controller enumeration.
    StorageEnumerate,
    /// Array rebuild work.
    StorageRebuild,
    /// A node boot transition.
    NodeBoot,
    /// Node or vCPU execution.
    NodeRun,
    /// A node pause transition.
    NodePause,
    /// A node reset transition.
    NodeReset,
    /// A node stop transition.
    NodeStop,
    /// A node resume transition.
    NodeResume,
    /// An instruction execution.
    CpuInstruction,
    /// An architecture exception transition.
    CpuException,
    /// A vCPU halt transition.
    CpuHalt,
    /// A register access.
    RegisterAccess,
    /// An instruction fetch.
    MemoryFetch,
    /// A memory load.
    MemoryLoad,
    /// A memory store.
    MemoryStore,
    /// A DMA read.
    MemoryDmaRead,
    /// A DMA write.
    MemoryDmaWrite,
    /// A vCPU MMU page-table descriptor read.
    MemoryPageTableWalk,
    /// A modeled memory refresh.
    MemoryRefresh,
    /// An interrupt raise.
    InterruptRaise,
    /// An interrupt route.
    InterruptRoute,
    /// An interrupt acknowledgement.
    InterruptAcknowledge,
    /// An interrupt delivery.
    InterruptDeliver,
    /// An interrupt return.
    InterruptReturn,
    /// A guest clock read.
    ClockRead,
    /// A timer arm.
    ClockArm,
    /// A timer fire.
    ClockFire,
    /// A clock synchronization.
    ClockSynchronize,
    /// A guest clock source switch.
    ClockSourceSwitch,
    /// An accelerator job submission.
    AcceleratorSubmit,
    /// Accelerator execution.
    AcceleratorExecute,
    /// Accelerator completion.
    AcceleratorComplete,
    /// An accelerator memory access.
    AcceleratorMemoryAccess,
    /// An accelerator reset.
    AcceleratorReset,
}

impl FaultOperation {
    /// Returns every registered operation in canonical adapter order.
    #[must_use]
    pub const fn all() -> &'static [Self] {
        &[
            Self::NetworkTransmit,
            Self::NetworkReceive,
            Self::NetworkContend,
            Self::NetworkAllocate,
            Self::NetworkEnqueue,
            Self::NetworkServe,
            Self::NetworkDequeue,
            Self::NetworkLearn,
            Self::NetworkLookup,
            Self::NetworkRoute,
            Self::NetworkTranslate,
            Self::NetworkEncapsulate,
            Self::NetworkSelect,
            Self::NetworkTraverse,
            Self::NetworkChange,
            Self::NetworkDiscover,
            Self::NetworkAuthenticate,
            Self::NetworkAssociate,
            Self::NetworkHandoff,
            Self::NetworkAcquire,
            Self::NetworkCustody,
            Self::NetworkTeardown,
            Self::StorageRead,
            Self::StorageWrite,
            Self::StorageFlush,
            Self::StorageDiscard,
            Self::StorageGetLength,
            Self::StorageReset,
            Self::StorageErase,
            Self::StorageRefresh,
            Self::StorageAdmit,
            Self::StorageSubmit,
            Self::StorageComplete,
            Self::StorageEnumerate,
            Self::StorageRebuild,
            Self::NodeBoot,
            Self::NodeRun,
            Self::NodePause,
            Self::NodeReset,
            Self::NodeStop,
            Self::NodeResume,
            Self::CpuInstruction,
            Self::CpuException,
            Self::CpuHalt,
            Self::RegisterAccess,
            Self::MemoryFetch,
            Self::MemoryLoad,
            Self::MemoryStore,
            Self::MemoryDmaRead,
            Self::MemoryDmaWrite,
            Self::MemoryPageTableWalk,
            Self::MemoryRefresh,
            Self::InterruptRaise,
            Self::InterruptRoute,
            Self::InterruptAcknowledge,
            Self::InterruptDeliver,
            Self::InterruptReturn,
            Self::ClockRead,
            Self::ClockArm,
            Self::ClockFire,
            Self::ClockSynchronize,
            Self::ClockSourceSwitch,
            Self::AcceleratorSubmit,
            Self::AcceleratorExecute,
            Self::AcceleratorComplete,
            Self::AcceleratorMemoryAccess,
            Self::AcceleratorReset,
        ]
    }

    /// Returns the adapter that owns this operation.
    #[must_use]
    pub const fn adapter(self) -> FaultAdapter {
        match self {
            Self::NetworkTransmit
            | Self::NetworkReceive
            | Self::NetworkContend
            | Self::NetworkAllocate
            | Self::NetworkEnqueue
            | Self::NetworkServe
            | Self::NetworkDequeue
            | Self::NetworkLearn
            | Self::NetworkLookup
            | Self::NetworkRoute
            | Self::NetworkTranslate
            | Self::NetworkEncapsulate
            | Self::NetworkSelect
            | Self::NetworkTraverse
            | Self::NetworkChange
            | Self::NetworkDiscover
            | Self::NetworkAuthenticate
            | Self::NetworkAssociate
            | Self::NetworkHandoff
            | Self::NetworkAcquire
            | Self::NetworkCustody
            | Self::NetworkTeardown => FaultAdapter::Network,
            Self::StorageRead
            | Self::StorageWrite
            | Self::StorageFlush
            | Self::StorageDiscard
            | Self::StorageGetLength
            | Self::StorageReset
            | Self::StorageErase
            | Self::StorageRefresh
            | Self::StorageAdmit
            | Self::StorageSubmit
            | Self::StorageComplete
            | Self::StorageEnumerate
            | Self::StorageRebuild => FaultAdapter::Storage,
            Self::NodeBoot
            | Self::NodeRun
            | Self::NodePause
            | Self::NodeReset
            | Self::NodeStop
            | Self::NodeResume
            | Self::CpuInstruction
            | Self::CpuException
            | Self::CpuHalt
            | Self::RegisterAccess
            | Self::MemoryFetch
            | Self::MemoryLoad
            | Self::MemoryStore
            | Self::MemoryDmaRead
            | Self::MemoryDmaWrite
            | Self::MemoryPageTableWalk
            | Self::MemoryRefresh
            | Self::InterruptRaise
            | Self::InterruptRoute
            | Self::InterruptAcknowledge
            | Self::InterruptDeliver
            | Self::InterruptReturn
            | Self::ClockRead
            | Self::ClockArm
            | Self::ClockFire
            | Self::ClockSynchronize
            | Self::ClockSourceSwitch
            | Self::AcceleratorSubmit
            | Self::AcceleratorExecute
            | Self::AcceleratorComplete
            | Self::AcceleratorMemoryAccess
            | Self::AcceleratorReset => FaultAdapter::Node,
        }
    }

    /// Returns the canonical schema spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NetworkTransmit => "network_transmit",
            Self::NetworkReceive => "network_receive",
            Self::NetworkContend => "network_contend",
            Self::NetworkAllocate => "network_allocate",
            Self::NetworkEnqueue => "network_enqueue",
            Self::NetworkServe => "network_serve",
            Self::NetworkDequeue => "network_dequeue",
            Self::NetworkLearn => "network_learn",
            Self::NetworkLookup => "network_lookup",
            Self::NetworkRoute => "network_route",
            Self::NetworkTranslate => "network_translate",
            Self::NetworkEncapsulate => "network_encapsulate",
            Self::NetworkSelect => "network_select",
            Self::NetworkTraverse => "network_traverse",
            Self::NetworkChange => "network_change",
            Self::NetworkDiscover => "network_discover",
            Self::NetworkAuthenticate => "network_authenticate",
            Self::NetworkAssociate => "network_associate",
            Self::NetworkHandoff => "network_handoff",
            Self::NetworkAcquire => "network_acquire",
            Self::NetworkCustody => "network_custody",
            Self::NetworkTeardown => "network_teardown",
            Self::StorageRead => "storage_read",
            Self::StorageWrite => "storage_write",
            Self::StorageFlush => "storage_flush",
            Self::StorageDiscard => "storage_discard",
            Self::StorageGetLength => "storage_get_length",
            Self::StorageReset => "storage_reset",
            Self::StorageErase => "storage_erase",
            Self::StorageRefresh => "storage_refresh",
            Self::StorageAdmit => "storage_admit",
            Self::StorageSubmit => "storage_submit",
            Self::StorageComplete => "storage_complete",
            Self::StorageEnumerate => "storage_enumerate",
            Self::StorageRebuild => "storage_rebuild",
            Self::NodeBoot => "node_boot",
            Self::NodeRun => "node_run",
            Self::NodePause => "node_pause",
            Self::NodeReset => "node_reset",
            Self::NodeStop => "node_stop",
            Self::NodeResume => "node_resume",
            Self::CpuInstruction => "cpu_instruction",
            Self::CpuException => "cpu_exception",
            Self::CpuHalt => "cpu_halt",
            Self::RegisterAccess => "register_access",
            Self::MemoryFetch => "memory_fetch",
            Self::MemoryLoad => "memory_load",
            Self::MemoryStore => "memory_store",
            Self::MemoryDmaRead => "memory_dma_read",
            Self::MemoryDmaWrite => "memory_dma_write",
            Self::MemoryPageTableWalk => "memory_page_table_walk",
            Self::MemoryRefresh => "memory_refresh",
            Self::InterruptRaise => "interrupt_raise",
            Self::InterruptRoute => "interrupt_route",
            Self::InterruptAcknowledge => "interrupt_acknowledge",
            Self::InterruptDeliver => "interrupt_deliver",
            Self::InterruptReturn => "interrupt_return",
            Self::ClockRead => "clock_read",
            Self::ClockArm => "clock_arm",
            Self::ClockFire => "clock_fire",
            Self::ClockSynchronize => "clock_synchronize",
            Self::ClockSourceSwitch => "clock_source_switch",
            Self::AcceleratorSubmit => "accelerator_submit",
            Self::AcceleratorExecute => "accelerator_execute",
            Self::AcceleratorComplete => "accelerator_complete",
            Self::AcceleratorMemoryAccess => "accelerator_memory_access",
            Self::AcceleratorReset => "accelerator_reset",
        }
    }
}
