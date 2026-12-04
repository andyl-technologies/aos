//! Runtime implementation for AOS local sandboxes.
//!
//! Houses the shared OS boundary modules and entry points for:
//! - `aos-sandbox`: unprivileged CLI client;
//! - `aos-sandboxd`: socket-activated root daemon;
//! - `aos-sbx-init`: confined container PID 1;
//! - `aos-sbx-rootfs`: EROFS + overlayfs + ID-mapped mount and XFS quota helper;
//! - `aos-sbx-exec`: command and port-dial handoff helper;
//! - `aos-sbx-net`: network namespace, veth, nftables, and conntrack helper.

pub mod audit;
pub mod cli_app;
pub mod daemon_server;
pub mod exec_helper;
pub mod init_engine;
pub mod ipc;
pub mod nar;
pub mod net_helper;
pub mod rootfs;
pub mod state;
pub mod sys;
pub mod systemd;
pub mod xfs;
