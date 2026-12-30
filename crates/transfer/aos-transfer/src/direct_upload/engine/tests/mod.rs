//! Actual descriptor-stream scheduling and durable-custody protocol tests.
//!
//! The control/provider doubles prove client scheduling and replay. They do not
//! qualify SigV4, TLS, real provider settlement or the complete product adapters.

use std::sync::{
    Mutex,
    atomic::{AtomicUsize, Ordering},
};

use super::*;
use crate::direct_upload::provider::portable_part;
use fixture::*;

mod admission_expiry;
mod control_retry;
#[cfg(unix)]
mod expiry_recovery;
mod fixture;
mod recovery;
mod resume;
mod transfer;
