//! Shared runtime SDK for native activation provider executables.
//!
//! Native providers run as short-lived child processes invoked with a single
//! purpose (`apply`, `remove`, or `observe`) and a canonical JSON invocation on
//! standard input. This module centralizes the three recurring host-boundary
//! concerns so providers do not duplicate fragile process or filesystem code:
//!
//! - [`stdio`] implements [`NativeProvider`] and [`run_stdio_provider`] with
//!   uniform bounded stdin/stdout framing and exit codes.
//! - [`deadline`] implements [`Deadline`] for bounded monotonic timeout budgets.
//! - [`lock`] implements [`StateDirLock`] using component-by-component
//!   `O_NOFOLLOW` traversal, private `0o700` directory permissions, and `flock`.
//! - [`process`] implements [`run_store_executable`] and
//!   [`run_command_bounded`] with immutable store containment, cleared
//!   environments, process-group timeout termination, and concurrent bounded
//!   output capture.

pub mod deadline;
pub mod lock;
pub mod marker;
pub mod process;
pub mod stdio;

use anyhow::{Result, ensure};
use serde::Deserialize;

use crate::activation::Action;

pub use crate::activation::Observation;
pub use deadline::Deadline;
pub use lock::{LockMode, StateDirLock};
pub use marker::{JsonMarkerEncoding, JsonMarkerStore};
pub use process::{
    CommandDeadlineExpired, run_command_bounded, run_store_executable, run_store_executable_in,
    validate_store_executable_path,
};
pub use stdio::{
    NativeProvider, ProviderLimits, execute_stdio_provider, read_bounded_document,
    run_stdio_provider, write_bounded_response,
};

/// Minimal effect-identity projection from a canonical [`crate::activation::Invocation`].
///
/// Providers that only inspect the effect's logical identity path can project
/// this struct from either a full canonical invocation or a minimal test fixture.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq)]
pub struct ProviderEffectIdentity {
    /// Logical effect identity segments emitted by the native module graph.
    #[serde(default)]
    pub identity: Vec<String>,
}

/// Canonical invocation envelope projected with a typed provider input payload.
///
/// Full runtime invocations produced by the activation controller deserialize
/// cleanly into this envelope, while keeping `action` typed as [`Action`] and
/// allowing minimal test fixtures that omit unused controller fields.
#[derive(Clone, Debug, Deserialize)]
pub struct ProviderInvocation<T> {
    /// Logical effect identifier.
    pub id: String,
    /// Effect revision digest or identifier.
    pub revision: String,
    /// Mutation direction (`apply` or `remove`); defaults to [`Action::Apply`].
    #[serde(default = "default_apply_action")]
    pub action: Action,
    /// Effect identity segments when inspected by the provider.
    #[serde(default)]
    pub effect: ProviderEffectIdentity,
    /// Typed provider-specific input payload.
    pub input: T,
}

const fn default_apply_action() -> Action {
    Action::Apply
}

/// Validates that a CLI purpose matches the supported contract and invocation action.
///
/// `observe` is valid for either [`Action::Apply`] or [`Action::Remove`].
/// `apply` and `remove` must agree with `action`.
///
/// # Errors
///
/// Returns an error when `purpose` is not one of `apply`, `remove`, or
/// `observe`, or when a mutating purpose disagrees with `action`.
pub fn validate_purpose_action(purpose: &str, action: Action) -> Result<()> {
    ensure!(
        matches!(purpose, "apply" | "remove" | "observe"),
        "unsupported native invocation purpose {purpose:?}"
    );
    ensure!(
        purpose == "observe"
            || matches!(
                (purpose, action),
                ("apply", Action::Apply) | ("remove", Action::Remove)
            ),
        "process action differs from invocation"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::Observation;

    #[test]
    fn observation_wire_json_matches_handler_protocol() {
        let outputs = json!({"path": "/etc/example"});
        let current = Observation::Current(outputs.clone());
        assert_eq!(
            current.to_wire_json(),
            json!({"status": "current", "outputs": outputs})
        );
        assert_eq!(
            current.into_wire_json(),
            json!({"status": "current", "outputs": {"path": "/etc/example"}})
        );
        assert_eq!(Observation::Absent.to_wire_json(), json!({"status": "absent"}));
        assert_eq!(
            Observation::RetrySafe.to_wire_json(),
            json!({"status": "retry-safe"})
        );
        assert_eq!(
            Observation::Indeterminate.to_wire_json(),
            json!({"status": "indeterminate"})
        );
    }
}
