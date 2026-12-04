//! Host restart request and observation for rollout transitions.

use anyhow::Result;
use serde::Serialize;

use super::{BootPlatformTools, run, value};

#[derive(Debug, Serialize)]
struct RestartObservation<'a> {
    schema: &'a str,
    state: &'static str,
}

pub(super) fn request_restart(
    observation_schema: &str,
    tools: &BootPlatformTools,
) -> Result<serde_json::Value> {
    run(
        &tools.systemctl,
        &["--no-block", "reboot"],
        "requesting a host restart",
    )?;
    value(&RestartObservation {
        schema: observation_schema,
        state: "accepted",
    })
}

pub(super) fn observe_restart(observation_schema: &str) -> Result<serde_json::Value> {
    value(&RestartObservation {
        schema: observation_schema,
        state: "unknown",
    })
}
