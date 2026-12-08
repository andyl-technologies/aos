//! Runs the native configuration image handler with bounded JSON invocation IO.

use std::path::PathBuf;

use anyhow::{Result, bail};
use aos_activation::activation::{Action, Invocation};
use aos_activation::provider::{ProviderLimits, run_stdio_provider, validate_purpose_action};
use aos_configuration_image::{lower, model::Input};
use serde_json::json;

const LIMITS: ProviderLimits = ProviderLimits::new(1024 * 1024, 1024 * 1024);

fn main() {
    let tools = lower::Tools {
        mkfs: PathBuf::from(env!("AOS_MKFS_EROFS")),
        fsck: PathBuf::from(env!("AOS_FSCK_EROFS")),
    };
    run_stdio_provider(
        "aos-configuration-lower",
        LIMITS,
        move |purpose: &str, bytes: &[u8]| handle(purpose, bytes, &tools),
    );
}

fn handle(purpose: &str, bytes: &[u8], tools: &lower::Tools) -> Result<Vec<u8>> {
    let invocation: Invocation = serde_json::from_slice(bytes)?;
    validate_purpose_action(purpose, invocation.action)?;
    let mut input: Input = serde_json::from_value(invocation.input)?;
    input.load_baseline_inventory()?;
    let desired = input.desired_paths()?;
    input.removed_paths.extend(
        input
            .baseline_paths
            .iter()
            .filter(|path| !desired.contains(*path))
            .cloned(),
    );
    input.removed_paths.sort();
    input.removed_paths.dedup();
    if let Some(previous) = &invocation.previous {
        let previous = serde_json::from_value(previous.outputs.clone())?;
        lower::inherit_removals(&mut input, &previous, tools)?;
    }
    let output = match purpose {
        "apply" => serde_json::to_value(lower::prepare(
            &input,
            &invocation.id,
            &invocation.revision,
            tools,
        )?)?,
        // Retained images are generation evidence. Removing an effect does not
        // invalidate a committed generation or a mounted recovery lower.
        "remove" => json!({}),
        "observe" if matches!(invocation.action, Action::Remove) => json!({"status":"absent"}),
        "observe" => match lower::observe(&input, &invocation.id, &invocation.revision, tools)? {
            Some(output) => json!({"status":"current", "outputs":output}),
            None => json!({"status":"retry-safe"}),
        },
        _ => bail!("expected apply, remove, or observe"),
    };
    Ok(serde_json::to_vec(&output)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_invocation(action: &str) -> Vec<u8> {
        serde_json::to_vec(&json!({
            "id": "a".repeat(64),
            "revision": "b".repeat(64),
            "action": action,
            "previous": null,
            "input": {
                "etcTrees": [],
                "files": {},
                "jobScripts": {},
                "removedPaths": [],
                "baselinePaths": [],
                "ownership": {"etcTrees": {}, "files": {}, "jobScripts": {}},
                "storePaths": [],
                "retainedRoot": "/var/lib/aos/configuration/lowers"
            },
            "effect": {
                "owner": "configuration",
                "identity": ["host", "configuration", "lower"],
                "input": {},
                "inputs": {},
                "input_type": {"kind": "submodule", "open": false, "fields": {}},
                "after": [],
                "results": {},
                "dependencies": [],
                "revision": "b".repeat(64),
                "lifetime": "transaction",
                "timeout_ms": 1000,
                "handler": {
                    "kind": "process",
                    "artifact": "/nix/store/00000000000000000000000000000000-handler",
                    "executable": "/nix/store/00000000000000000000000000000000-handler/bin/handler"
                }
            }
        }))
        .expect("serialize sample invocation")
    }

    #[test]
    fn rejects_mismatched_purpose_and_invocation_action() {
        let tools = lower::Tools {
            mkfs: PathBuf::from("/nonexistent/mkfs.erofs"),
            fsck: PathBuf::from("/nonexistent/fsck.erofs"),
        };

        let apply_with_remove = handle("apply", &sample_invocation("remove"), &tools)
            .expect_err("apply with remove action must fail");
        assert!(
            apply_with_remove
                .to_string()
                .contains("process action differs from invocation")
        );

        let remove_with_apply = handle("remove", &sample_invocation("apply"), &tools)
            .expect_err("remove with apply action must fail");
        assert!(
            remove_with_apply
                .to_string()
                .contains("process action differs from invocation")
        );

        let observe_remove = handle("observe", &sample_invocation("remove"), &tools)
            .expect("observe with remove action is permitted");
        let parsed: serde_json::Value = serde_json::from_slice(&observe_remove).unwrap();
        assert_eq!(parsed["status"], "absent");
    }
}
