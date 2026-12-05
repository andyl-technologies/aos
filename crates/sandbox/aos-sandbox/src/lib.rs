//! Runtime implementation for AOS local sandboxes.
//!
//! Houses the shared OS boundary modules and entry points for:
//! - `aos-sandbox`: unprivileged CLI client;
//! - `aos-sandboxd`: socket-activated root daemon;
//! - `aos-sbx-init`: confined container PID 1;
//! - `aos-sbx-rootfs`: EROFS + overlayfs + ID-mapped mount and XFS quota helper;
//! - `aos-sbx-exec`: command and port-dial handoff helper;
//! - `aos-sbx-net`: network namespace, veth, nftables, and conntrack helper;
//! - `aos-sbx-store`: dependency-ordered Nix store closure and GC-root helper;
//! - `aos-sbx-nixproxy`: unprivileged Nix 2.24.12 worker-protocol proxy;
//! - `aos-sbx-tree`: workspace seed, immutable export, and noexec host view helper;
//! - `aos-sbx-bind`: owner-credential attachment and atomic `MOVE_MOUNT_BENEATH` helper;
//! - `aos-sbx-logs`: console log and trusted audit event streaming helper.

pub mod audit;
pub mod bind_helper;
pub mod cli_app;
pub mod daemon_server;
pub mod exec_helper;
pub use aos_sbx_init::init_engine;
pub mod ipc;
pub mod logs_helper;
pub mod nar;
pub mod net_helper;
pub mod nix_proxy_server;
pub mod rootfs;
pub mod state;
pub mod store_helper;
pub mod sys;
pub mod systemd;
pub mod terrane_bridge;
pub mod tree_helper;
pub mod xfs;
