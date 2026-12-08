//! Runs the native configuration overlay handler with checked lower results.

use std::path::{Path, PathBuf};

use anyhow::{Result, bail};
use aos_activation::activation::{Action, Invocation};
use aos_activation::provider::{ProviderLimits, run_stdio_provider, validate_purpose_action};
use aos_configuration_image::{lower::Tools, model::Lower, mount};
use serde_json::json;

fn main() {
    let tools = Tools {
        mkfs: PathBuf::from(env!("AOS_MKFS_EROFS")),
        fsck: PathBuf::from(env!("AOS_FSCK_EROFS")),
    };
    let mount_bin = PathBuf::from(env!("AOS_MOUNT"));
    let umount_bin = PathBuf::from(env!("AOS_UMOUNT"));
    run_stdio_provider(
        "aos-configuration-mount",
        ProviderLimits::COMPACT,
        move |purpose: &str, bytes: &[u8]| handle(purpose, bytes, &mount_bin, &umount_bin, &tools),
    );
}

fn handle(
    purpose: &str,
    bytes: &[u8],
    mount_bin: &Path,
    umount_bin: &Path,
    tools: &Tools,
) -> Result<Vec<u8>> {
    let invocation: Invocation = serde_json::from_slice(bytes)?;
    validate_purpose_action(purpose, invocation.action)?;
    let input: Lower = serde_json::from_value(invocation.input)?;
    let output = match purpose {
        "apply" => {
            mount::apply(&input, mount_bin, tools)?;
            json!({"path":"/etc"})
        }
        "remove" => {
            mount::remove(&input, umount_bin)?;
            json!({})
        }
        "observe" if matches!(invocation.action, Action::Remove) => {
            if mount::current(&input)? {
                json!({"status":"retry-safe"})
            } else {
                json!({"status":"absent"})
            }
        }
        "observe" if mount::current(&input)? => {
            json!({"status":"current", "outputs":{"path":"/etc"}})
        }
        "observe" => json!({"status":"retry-safe"}),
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
                "directory": "/var/lib/aos/configuration/generations/1",
                "image": "/var/lib/aos/configuration/generations/1/etc.erofs",
                "image_sha256": format!("sha256:{}", "c".repeat(64)),
                "receipt": "/var/lib/aos/configuration/generations/1/receipt.json",
                "receipt_sha256": format!("sha256:{}", "d".repeat(64)),
                "receipt_effect": "a".repeat(64)
            },
            "effect": {
                "owner": "configuration",
                "identity": ["host", "configuration", "mount"],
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
        let tools = Tools {
            mkfs: PathBuf::from("/nonexistent/mkfs.erofs"),
            fsck: PathBuf::from("/nonexistent/fsck.erofs"),
        };
        let mount_bin = Path::new("/nonexistent/mount");
        let umount_bin = Path::new("/nonexistent/umount");

        let apply_with_remove =
            handle("apply", &sample_invocation("remove"), mount_bin, umount_bin, &tools)
                .expect_err("apply with remove action must fail");
        assert!(
            apply_with_remove
                .to_string()
                .contains("process action differs from invocation")
        );

        let remove_with_apply =
            handle("remove", &sample_invocation("apply"), mount_bin, umount_bin, &tools)
                .expect_err("remove with apply action must fail");
        assert!(
            remove_with_apply
                .to_string()
                .contains("process action differs from invocation")
        );
    }
}
