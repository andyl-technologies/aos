//! Attachment mount-stack reconciliation (`Sandbox.Attach`).
//!
//! Replaces live mounts via `MOVE_MOUNT_BENEATH` followed by unmounting the old
//! top mount so a concurrent lookup inside the sandbox never sees an empty
//! directory.

/// Access level of a mounted attachment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Access {
    /// Read-only mount.
    Read,
    /// Read-write mount (never allowed for exports).
    Write,
}

impl Access {
    /// Canonical lowercase wire name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
        }
    }
}

/// Mounted attachment entry on a staging directory mount stack.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Mounted {
    /// Identifier of the opened filesystem object.
    pub object: u64,
    /// Effective read/write access.
    pub access: Access,
}

/// Single step mutating an attachment's mount stack.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttachStep {
    /// Mount on an empty directory.
    Mount(Mounted),
    /// Mount beneath the current top mount (`MOVE_MOUNT_BENEATH`).
    Beneath(Mounted),
    /// Unmount the top mount.
    Pop,
}

impl AttachStep {
    /// Applies one step to a top-first mount `stack`.
    #[must_use]
    pub fn apply(self, stack: &[Mounted]) -> Option<Vec<Mounted>> {
        match (stack, self) {
            ([], Self::Mount(mounted)) => Some(vec![mounted]),
            ([top, rest @ ..], Self::Beneath(mounted)) => {
                let mut next = Vec::with_capacity(stack.len() + 1);
                next.push(*top);
                next.push(mounted);
                next.extend_from_slice(rest);
                Some(next)
            }
            ([_, rest @ ..], Self::Pop) => Some(rest.to_vec()),
            _ => None,
        }
    }
}

/// Executes a sequence of [`AttachStep`]s against `stack`.
#[must_use]
pub fn run(stack: &[Mounted], steps: &[AttachStep]) -> Option<Vec<Mounted>> {
    let mut current = stack.to_vec();
    for &step in steps {
        current = step.apply(&current)?;
    }
    Some(current)
}

/// Computes the idempotent steps bringing `stack` (top-first) to `want`.
#[must_use]
pub fn reconcile(want: Option<Mounted>, stack: &[Mounted]) -> Vec<AttachStep> {
    match stack {
        [] => match want {
            None => Vec::new(),
            Some(mounted) => vec![AttachStep::Mount(mounted)],
        },
        [top] => match want {
            None => vec![AttachStep::Pop],
            Some(mounted) => {
                if *top == mounted {
                    Vec::new()
                } else {
                    vec![AttachStep::Beneath(mounted), AttachStep::Pop]
                }
            }
        },
        [_, rest @ ..] => {
            let mut steps = vec![AttachStep::Pop];
            steps.extend(reconcile(want, rest));
            steps
        }
    }
}

/// Returns the mount currently visible to a lookup (top of stack).
#[must_use]
pub fn visible(stack: &[Mounted]) -> Option<Mounted> {
    stack.first().copied()
}
