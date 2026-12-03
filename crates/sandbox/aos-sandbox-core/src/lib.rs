//! Pure-Rust specification and decision logic for AOS local sandboxes.
//!
//! This crate implements the deterministic core specified by the Lean model in
//! `formal/sandbox/`:
//!
//! - [`text`] and [`addr`]: decimal numbers, safe names, canonical host paths,
//!   and IPv4 address/CIDR math.
//! - [`layout`] and [`alloc`]: persistent/runtime path layouts, systemd unit
//!   and interface naming, and slot-derived host identities.
//! - [`spec`] and [`host_policy`]: sandbox spec validation and host-policy
//!   refusals.
//! - [`lifecycle`] and [`authz`]: phase transitions, role-based authorization,
//!   slot-coupled request dispatch, and audit journal independence.
//! - [`confine`] and [`unit`]: fixed confinement profile, systemd unit
//!   properties, and `systemd-nspawn` argument rendering.
//! - [`firewall`]: nftables script generation, packet evaluation, and ordered
//!   chain/link/flow transitions.
//! - [`store_plan`], [`attach`], [`tree`], and [`nix_proxy`]: dependency-ordered
//!   store mount planning, attachment reconciliation, sanitized tree copying,
//!   and Nix worker-protocol classification.
//! - [`wire`], [`cli`], [`init_proto`], [`activation`], [`helpers`], [`daemon`],
//!   and [`report`]: length-prefixed JSON framing, command-line parsing, PID 1
//!   protocol, activation ordering, helper contracts, daemon procedures, and
//!   status/audit formatting.

pub mod activation;
pub mod addr;
pub mod alloc;
pub mod attach;
pub mod authz;
pub mod cli;
pub mod confine;
pub mod daemon;
pub mod firewall;
pub mod helpers;
pub mod host_policy;
pub mod init_proto;
pub mod layout;
pub mod lifecycle;
pub mod nix_proxy;
pub mod report;
pub mod spec;
pub mod store_plan;
pub mod text;
pub mod tree;
pub mod unit;
pub mod wire;
