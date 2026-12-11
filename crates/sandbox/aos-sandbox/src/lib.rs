//! Runtime implementation for AOS local sandboxes.
//!
//! Houses the shared OS boundary modules and entry points for:
//! - `aos-sandbox`: unprivileged CLI client;
//! - `aos-sandboxd`: socket-activated root daemon;
//! - `aos-sandbox-ability-handler`: native activation provider for declarative host sandboxes;
//! - `aos-sbx-init`: confined container PID 1;
//! - `aos-sbx-rootfs`: overlayfs + ID-mapped mount and XFS quota helper;
//! - `aos-sbx-exec`: command and port-dial handoff helper;
//! - `aos-sbx-net`: network namespace, veth, nftables, and conntrack helper;
//! - `aos-sbx-store`: dependency-ordered Nix store closure and GC-root helper;
//! - `aos-sbx-tree`: workspace seed, immutable export, and noexec host view helper;
//! - `aos-sbx-bind`: owner-credential attachment and atomic `MOVE_MOUNT_BENEATH` helper;
//! - `aos-sbx-logs`: console log and trusted audit event streaming helper.

pub mod ability_handler;
pub mod audit;
pub mod bind_helper;
pub mod cli_app;
pub mod daemon_server;
pub mod exec_helper;
pub use aos_sbx_init::init_engine;
pub mod ipc;
pub mod logs_helper;
pub mod net_helper;
pub mod rootfs;
pub mod scoped_store;
pub mod snapshot_terrane;
pub mod state;
pub mod store_helper;
pub mod sys;
pub mod systemd;
pub mod terrane_bridge;
pub mod tree_helper;
pub mod xfs;
