//! Host resource activation ordering and crash recovery (`Sandbox.Activation`).
//!
//! Six host resources are raised in strict order (`rootfs -> net -> store ->
//! binds -> publish -> unit`) and torn down in exact reverse.

/// One of the six host resources composing a running sandbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Part {
    /// Mounted overlay rootfs, workspace, and caches.
    Rootfs,
    /// Network namespace, veth pair, and nftables chain.
    Net,
    /// Store staging directory mounts.
    Store,
    /// Attachment staging directory mounts.
    Binds,
    /// Host listeners for published ports.
    Publish,
    /// Systemd unit running `systemd-nspawn` with staged secrets.
    Unit,
}

/// Boolean presence vector of a sandbox's six host resources.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RuntimeState {
    /// Root filesystem mounted.
    pub rootfs: bool,
    /// Network namespace and firewall installed.
    pub net: bool,
    /// Store closure mounted.
    pub store: bool,
    /// Attachments mounted.
    pub binds: bool,
    /// Published port listeners active.
    pub publish: bool,
    /// Systemd unit live.
    pub unit: bool,
}

impl RuntimeState {
    /// Stopped state (no resource exists).
    pub const DOWN: Self = Self {
        rootfs: false,
        net: false,
        store: false,
        binds: false,
        publish: false,
        unit: false,
    };

    /// Fully started state (all six resources exist).
    pub const UP: Self = Self {
        rootfs: true,
        net: true,
        store: true,
        binds: true,
        publish: true,
        unit: true,
    };
}

/// Single activation transition step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActivationStep {
    /// Create a host resource.
    Raise(Part),
    /// Destroy a host resource.
    Lower(Part),
}

/// Exact start sequence.
pub const START_STEPS: [ActivationStep; 6] = [
    ActivationStep::Raise(Part::Rootfs),
    ActivationStep::Raise(Part::Net),
    ActivationStep::Raise(Part::Store),
    ActivationStep::Raise(Part::Binds),
    ActivationStep::Raise(Part::Publish),
    ActivationStep::Raise(Part::Unit),
];

/// Exact stop / crash-teardown sequence.
pub const STOP_STEPS: [ActivationStep; 6] = [
    ActivationStep::Lower(Part::Unit),
    ActivationStep::Lower(Part::Publish),
    ActivationStep::Lower(Part::Binds),
    ActivationStep::Lower(Part::Store),
    ActivationStep::Lower(Part::Net),
    ActivationStep::Lower(Part::Rootfs),
];

impl ActivationStep {
    /// Returns whether `self` may execute in `state` without breaking ordering.
    #[must_use]
    pub const fn ready(self, state: RuntimeState) -> bool {
        match self {
            Self::Raise(Part::Rootfs) => true,
            Self::Raise(Part::Net) => state.rootfs,
            Self::Raise(Part::Store) => state.net,
            Self::Raise(Part::Binds) => state.store,
            Self::Raise(Part::Publish) => state.binds,
            Self::Raise(Part::Unit) => state.publish,
            Self::Lower(Part::Unit) => true,
            Self::Lower(Part::Publish) => !state.unit,
            Self::Lower(Part::Binds) => !state.publish,
            Self::Lower(Part::Store) => !state.binds,
            Self::Lower(Part::Net) => !state.store,
            Self::Lower(Part::Rootfs) => !state.net,
        }
    }

    /// Applies `self` to `state` (idempotently).
    #[must_use]
    pub const fn apply(self, mut state: RuntimeState) -> RuntimeState {
        match self {
            Self::Raise(Part::Rootfs) => state.rootfs = true,
            Self::Raise(Part::Net) => state.net = true,
            Self::Raise(Part::Store) => state.store = true,
            Self::Raise(Part::Binds) => state.binds = true,
            Self::Raise(Part::Publish) => state.publish = true,
            Self::Raise(Part::Unit) => state.unit = true,
            Self::Lower(Part::Rootfs) => state.rootfs = false,
            Self::Lower(Part::Net) => state.net = false,
            Self::Lower(Part::Store) => state.store = false,
            Self::Lower(Part::Binds) => state.binds = false,
            Self::Lower(Part::Publish) => state.publish = false,
            Self::Lower(Part::Unit) => state.unit = false,
        }
        state
    }
}

/// Runs a sequence of [`ActivationStep`]s, returning `None` on any precondition failure.
#[must_use]
pub fn run(start: RuntimeState, steps: &[ActivationStep]) -> Option<RuntimeState> {
    let mut state = start;
    for &step in steps {
        if !step.ready(state) {
            return None;
        }
        state = step.apply(state);
    }
    Some(state)
}

/// Crash-recovery decision: live unit stays up; anything without a unit tears down.
#[must_use]
pub const fn recover(state: RuntimeState) -> RuntimeState {
    if state.unit {
        state
    } else {
        RuntimeState::DOWN
    }
}
