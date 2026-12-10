//! Minimal confined PID 1 library (`aos-sbx-init`) for AOS local sandboxes.
//!
//! Kept isolated from `aos-sandbox` so the PID 1 executable stays statically
//! linked with zero external C libraries or `/nix/store` runtime references
//! (`allowedReferences = []`) even while the host daemon links full Terrane
//! storage, cache, and FUSE client stacks.

pub mod init_engine;
pub mod sys;
