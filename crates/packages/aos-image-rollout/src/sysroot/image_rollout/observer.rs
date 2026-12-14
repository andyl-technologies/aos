//! Read-only physical observations of one explicitly selected native image rollout.

use std::io::{self, Write as _};
use std::path::Path;

use anyhow::{Result, ensure};
use aos_core::Sha256Digest;
use aos_core::io::BoundedReadError;
use serde::{Deserialize, Serialize};

use super::ability::AbilityRolloutState;
use super::{ImageRolloutRequest, NativeImageRolloutBackend};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    effect: String,
    rollout: ImageRolloutRequest,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Observation {
    schema: &'static str,
    effect: String,
    provider_state: Option<AbilityRolloutState>,
    image_state_digest: Option<Sha256Digest>,
}

/// Reports physical retained state without invoking handlers or selecting boot.
///
/// # Errors
/// Returns an error for malformed bounded input, mismatched retained identity,
/// nonregular state files, or an unreadable physical image index.
pub fn run_from_process() -> Result<()> {
    let bytes =
        aos_core::io::read_bounded(io::stdin(), 1024 * 1024).map_err(|error| match error {
            BoundedReadError::ExceedsLimit { .. } => {
                anyhow::anyhow!("native rollout observation exceeds its bound")
            }
            BoundedReadError::Io(source) => source.into(),
        })?;
    let request: Request = serde_json::from_slice(&bytes)?;
    let image_profile = Path::new("/var/lib/profiles/image");
    let backend = NativeImageRolloutBackend::new(image_profile);
    let directory = backend.execution_directory(&request.rollout)?;
    let provider_state: Option<AbilityRolloutState> =
        read_optional_json(&directory.join("state.json"))?;
    if let Some(state) = &provider_state {
        ensure!(
            state.request == request.rollout,
            "physical rollout identity differs from requested observation"
        );
        backend.observe_operation(&request.rollout, "retain")?;
    }
    let observation = Observation {
        schema: "aos.native-image-rollout-observation/v1",
        effect: request.effect,
        provider_state,
        image_state_digest: read_optional_digest(&image_profile.join("state.json"))?,
    };
    io::stdout().write_all(&serde_json::to_vec(&observation)?)?;
    Ok(())
}

fn read_optional_bytes(path: &Path) -> Result<Option<Vec<u8>>> {
    aos_fs::read_regular_optional(path, aos_fs::RegularReadOptions::nofollow(1024 * 1024))
        .map_err(Into::into)
}

fn read_optional_digest(path: &Path) -> Result<Option<Sha256Digest>> {
    Ok(read_optional_bytes(path)?.map(|bytes| Sha256Digest::of_bytes(&bytes)))
}

fn read_optional_json<T: serde::de::DeserializeOwned>(path: &Path) -> Result<Option<T>> {
    read_optional_bytes(path)?
        .map(|bytes| serde_json::from_slice(&bytes).map_err(Into::into))
        .transpose()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::fs;
    use std::os::unix::fs::symlink;

    use super::*;

    #[test]
    fn read_optional_json_returns_none_when_missing_and_rejects_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("state.json");
        let absent: Option<serde_json::Value> = read_optional_json(&missing).unwrap();
        assert!(absent.is_none());

        let present = dir.path().join("present.json");
        fs::write(&present, br#"{"ok":true}"#).unwrap();
        let loaded: Option<serde_json::Value> = read_optional_json(&present).unwrap();
        assert_eq!(loaded, Some(serde_json::json!({ "ok": true })));

        let alias = dir.path().join("alias.json");
        symlink(&present, &alias).unwrap();
        assert!(read_optional_json::<serde_json::Value>(&alias).is_err());
    }
}
