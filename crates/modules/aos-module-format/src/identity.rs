//! Normalized artifact-relative paths and durable module transaction identities.

use serde::{Deserialize, Serialize};

pub use aos_core::identity::{IdentityError, LocalKey, RelativePath};

/// Identifies one durable controller allocation for a plan execution.
#[derive(Clone, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(transparent)]
pub struct TransactionId(pub LocalKey);
