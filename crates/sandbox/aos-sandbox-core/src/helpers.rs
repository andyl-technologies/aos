//! Helper program invocations and structured command lines (`Sandbox.Helpers`).
//!
//! Every helper command line has the exact shape:
//! `PROGRAM VERB --id=ID [--name=NAME] [--other=ID]`.

/// Helper program invoked by `aos-sandboxd`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Program {
    /// `aos-sbx-rootfs`
    Rootfs,
    /// `aos-sbx-tree`
    Tree,
    /// `aos-sbx-net`
    Net,
    /// `aos-sbx-store`
    Store,
    /// `aos-sbx-bind`
    Bind,
    /// `aos-sbx-exec`
    Exec,
    /// `aos-sbx-logs`
    Logs,
}

impl Program {
    /// Executable filename on the daemon's fixed `PATH`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Rootfs => "aos-sbx-rootfs",
            Self::Tree => "aos-sbx-tree",
            Self::Net => "aos-sbx-net",
            Self::Store => "aos-sbx-store",
            Self::Bind => "aos-sbx-bind",
            Self::Exec => "aos-sbx-exec",
            Self::Logs => "aos-sbx-logs",
        }
    }
}

/// One typed helper invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HelperCall {
    /// Create sandbox directories and XFS project quota.
    RootfsCreate(u64),
    /// Delete sandbox directory and clear XFS project quota.
    RootfsDestroy(u64),
    /// Mount base directory + overlayfs + workspace + caches + staging dirs.
    RootfsUp(u64),
    /// Unmount and remove runtime directory.
    RootfsDown(u64),
    /// Reflink-copy upper + work and pin snapshot GC roots.
    RootfsSnapshot(u64, String),
    /// Restore upper + work from snapshot and clear caches.
    RootfsRestore(u64, String),
    /// Delete a named snapshot and its GC roots.
    RootfsSnapshotDelete(u64, String),
    /// Create child sandbox and reflink-copy parent's upper + work.
    RootfsFork {
        /// Parent sandbox ID.
        parent: u64,
        /// Child sandbox ID.
        child: u64,
    },
    /// Empty all private build cache layers.
    RootfsCacheClear(u64),
    /// Atomically hot-swap the read-only host config staging mount (`/run/aos-sandbox/<id>/config/modules`).
    RootfsConfigSync(u64),
    /// Unpack a Terrane workspace seed pack into `work/`.
    TreeSeed(u64),
    /// Copy `work/<subpath>` into an immutable sanitized export.
    TreeExport(u64, String),
    /// Delete an unattached export.
    TreeExportDelete(u64, String),
    /// Mount an owner-only read-only `noexec` host view of an export.
    TreeView(u64, String),
    /// Install nftables chains, create netns and veth pair, configure sysctls.
    NetUp(u64),
    /// Replace nftables chains and flush conntrack entries.
    NetRules(u64),
    /// Delete veth/netns, flush conntrack, remove nftables chains.
    NetDown(u64),
    /// Register GC roots and reconcile store bind mounts.
    StoreSync(u64),
    /// Unmount all store bind mounts (keeping GC roots).
    StoreDown(u64),
    /// Open attachments as owner and reconcile attachment mounts.
    BindSync(u64),
    /// Unmount all attachments from staging directory.
    BindDown(u64),
    /// Forward an exec or job request to PID 1.
    ExecRun(u64),
    /// Connect to `127.0.0.1:port` inside sandbox netns and pass FD back.
    ExecDial(u64),
    /// Stream console logs and/or audit events from journald.
    Logs(u64),
}

impl HelperCall {
    /// Target helper program.
    #[must_use]
    pub const fn program(&self) -> Program {
        match self {
            Self::RootfsCreate(_)
            | Self::RootfsDestroy(_)
            | Self::RootfsUp(_)
            | Self::RootfsDown(_)
            | Self::RootfsSnapshot(..)
            | Self::RootfsRestore(..)
            | Self::RootfsSnapshotDelete(..)
            | Self::RootfsFork { .. }
            | Self::RootfsCacheClear(_)
            | Self::RootfsConfigSync(_) => Program::Rootfs,
            Self::TreeSeed(_)
            | Self::TreeExport(..)
            | Self::TreeExportDelete(..)
            | Self::TreeView(..) => Program::Tree,
            Self::NetUp(_) | Self::NetRules(_) | Self::NetDown(_) => Program::Net,
            Self::StoreSync(_) | Self::StoreDown(_) => Program::Store,
            Self::BindSync(_) | Self::BindDown(_) => Program::Bind,
            Self::ExecRun(_) | Self::ExecDial(_) => Program::Exec,
            Self::Logs(_) => Program::Logs,
        }
    }

    /// Helper subcommand verb.
    #[must_use]
    pub const fn verb(&self) -> &'static str {
        match self {
            Self::RootfsCreate(_) => "create",
            Self::RootfsDestroy(_) => "destroy",
            Self::RootfsUp(_) | Self::NetUp(_) => "up",
            Self::RootfsDown(_) | Self::NetDown(_) | Self::StoreDown(_) | Self::BindDown(_) => {
                "down"
            }
            Self::RootfsSnapshot(..) => "snapshot",
            Self::RootfsRestore(..) => "restore",
            Self::RootfsSnapshotDelete(..) => "snapshot-delete",
            Self::RootfsFork { .. } => "fork",
            Self::RootfsCacheClear(_) => "cache-clear",
            Self::RootfsConfigSync(_) => "config-sync",
            Self::TreeSeed(_) => "seed",
            Self::TreeExport(..) => "export",
            Self::TreeExportDelete(..) => "export-delete",
            Self::TreeView(..) => "view",
            Self::NetRules(_) => "rules",
            Self::StoreSync(_) | Self::BindSync(_) => "sync",
            Self::ExecRun(_) => "run",
            Self::ExecDial(_) => "dial",
            Self::Logs(_) => "read",
        }
    }

    /// Primary sandbox ID targeted by this call.
    #[must_use]
    pub const fn id(&self) -> u64 {
        match *self {
            Self::RootfsCreate(id)
            | Self::RootfsDestroy(id)
            | Self::RootfsUp(id)
            | Self::RootfsDown(id)
            | Self::RootfsSnapshot(id, _)
            | Self::RootfsRestore(id, _)
            | Self::RootfsSnapshotDelete(id, _)
            | Self::RootfsFork { parent: id, .. }
            | Self::RootfsCacheClear(id)
            | Self::RootfsConfigSync(id)
            | Self::TreeSeed(id)
            | Self::TreeExport(id, _)
            | Self::TreeExportDelete(id, _)
            | Self::TreeView(id, _)
            | Self::NetUp(id)
            | Self::NetRules(id)
            | Self::NetDown(id)
            | Self::StoreSync(id)
            | Self::StoreDown(id)
            | Self::BindSync(id)
            | Self::BindDown(id)
            | Self::ExecRun(id)
            | Self::ExecDial(id)
            | Self::Logs(id) => id,
        }
    }

    /// Exact command-line argument vector (`[program, verb, --id=..., ...]`).
    #[must_use]
    pub fn argv(&self) -> Vec<String> {
        let mut args = vec![
            self.program().name().to_string(),
            self.verb().to_string(),
            format!("--id={}", self.id()),
        ];

        match self {
            Self::RootfsSnapshot(_, name)
            | Self::RootfsRestore(_, name)
            | Self::RootfsSnapshotDelete(_, name)
            | Self::TreeExport(_, name)
            | Self::TreeExportDelete(_, name)
            | Self::TreeView(_, name) => {
                args.push(format!("--name={name}"));
            }
            Self::RootfsFork { child, .. } => {
                args.push(format!("--other={child}"));
            }
            _ => {}
        }

        args
    }
}
