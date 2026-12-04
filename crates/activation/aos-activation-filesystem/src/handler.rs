//! Native filesystem activation and durable ownership primitives.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use anyhow::{Context as _, Result, bail, ensure};
use aos_activation::provider::{LockMode, NativeProvider, StateDirLock, validate_purpose_action};
use aos_core::Sha256Digest;
use aos_module_format::{ABILITY_LIMITS_V1, MAX_SAFE_INTEGER};
use rustix::fs::{Mode, OFlags, fchmod, fchown, fstat, mkdirat, openat};
use rustix::process::{Gid, Uid};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest as _, Sha256};

use crate::{resolve_storage_view_path, validate_provider_owned_path, validate_storage_claim};

static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy)]
struct StorageOwnership {
    uid: Option<Uid>,
    gid: Option<Gid>,
}

struct RegularFileObservation {
    digest: Sha256Digest,
}

pub mod native;

mod filesystem;
use filesystem::*;
