//! Authenticates and stages an immutable image without changing boot selection.
//!
//! The signed registry supplies exact NAR and delivery identities. The running
//! image selects the physical staging executable; its receipt is admitted into
//! the retained image index only after the candidate metadata agrees.
//!
//! Submodules:
//! - [`types`]: staging request, preflight, intent, receipt, and context records.
//! - [`preflight`]: input validation, candidate identity checks, and retirement.
//! - [`stage`]: artifact downloads, verification, lock acquisition, and execution.
//! - [`receipt`]: intent persistence, interrupted-stage recovery, and receipt admission.

mod preflight;
mod receipt;
mod stage;
mod types;

#[cfg(test)]
mod tests;

pub(super) use preflight::ensure_staging_available;
pub(crate) use stage::stage_candidate;

#[cfg(test)]
use std::path::Path;
#[cfg(test)]
use std::process::Command;

#[cfg(test)]
use aos_activation::adapter::{CancellationToken, FixedRuntimeControl};
#[cfg(test)]
use aos_package_manager::types::{BootProviderState, ImageGeneration, ModuleLibraryIdentity};
#[cfg(test)]
use sha2::{Digest, Sha256};

#[cfg(test)]
use crate::sysroot::{IMAGE_STATE_FILE, load_image_generation_state_pub};
#[cfg(test)]
use preflight::{candidate_identity, resolve_kernel_path, validate_refreshed_authority};
#[cfg(test)]
use receipt::{admit_receipt, recover_committed, reusable_candidate};
#[cfg(test)]
use stage::verify_file;
#[cfg(test)]
use types::{STAGE_TIMEOUT_MS, StageIntent, StageReceipt};
