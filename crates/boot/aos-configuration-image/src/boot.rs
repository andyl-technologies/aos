//! Mounts the checked configuration result of an explicitly bound generation.
//!
//! The package runtime resolves publication sequence/content through its native
//! journal. This reader interprets only this package's operation result and
//! verifies its immutable lower receipt before invoking the AOS mount tool.

use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};

use anyhow::{Context as _, Result, ensure};
use aos_core::io::read_bounded;
use aos_fs::{RegularReadOptions, read_regular_to_string};

use crate::lower::{Tools, validate_beneath};
use crate::model::Lower;

/// Parameters for mounting a verified generation's configuration lower at boot.
pub struct GenerationMountRequest<'a> {
    /// Verified sysroot path beneath which retained images live.
    pub root: &'a Path,
    /// Native system profile directory containing committed generation journals.
    pub profile: &'a Path,
    /// Selected generation number (`0` selects the uninitialized bootstrap base).
    pub generation: u32,
    /// Image-owned file binding the canonical configuration lower effect ID.
    pub binding: &'a Path,
    /// Destination directory where the EROFS lower is mounted.
    pub destination: &'a Path,
    /// Pinned package runtime executable used to read committed deployment results.
    pub runtime: &'a Path,
    /// Pinned `mount` executable used to mount the verified EROFS lower.
    pub mount: &'a Path,
    /// Pinned EROFS tools used to verify the retained image and receipt.
    pub tools: &'a Tools,
}

/// Mounts a native profile generation's verified lower into the boot namespace.
///
/// The binding is image-owned and contains the derived top-level effect ID.
/// An uninitialized native profile uses the image's existing configuration base;
/// an initialized profile with missing or inconsistent results fails closed.
///
/// # Errors
/// Returns an error for a malformed binding, uncommitted generation, mismatched
/// lower checksums, invalid image, or a failed mount operation.
pub fn mount_generation(request: &GenerationMountRequest<'_>) -> Result<()> {
    let GenerationMountRequest {
        root,
        profile,
        generation,
        binding,
        destination,
        runtime,
        mount,
        tools,
    } = *request;

    if generation == 0 {
        // Zero identifies the verified-image bootstrap before any publication.
        // An interrupted first activation may have journals, but it cannot have
        // a published generation that this reader silently skips.
        ensure!(
            fs::symlink_metadata(profile.join("current"))
                .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound),
            "bootstrap generation cannot replace a published native profile"
        );
        fs::create_dir_all(destination)?;
        return Ok(());
    }
    let effect = match read_regular_to_string(binding, RegularReadOptions::nofollow(128)) {
        Ok(effect) => effect,
        Err(error) if error.is_not_found() => {
            return Err(error).with_context(|| {
                format!("inspecting configuration binding {}", binding.display())
            });
        }
        Err(error) => {
            return Err(error).with_context(|| {
                format!(
                    "configuration binding {} is not a bounded immutable file",
                    binding.display()
                )
            });
        }
    };
    let effect = effect.trim_end_matches('\n');
    ensure!(
        aos_boot_media::digest::is_canonical(effect),
        "configuration binding is not a canonical effect identity"
    );

    let mut child = Command::new(runtime)
        .env_clear()
        .arg("deployment-result")
        .arg("--committed-during-recovery")
        .arg("--profile")
        .arg(profile)
        .arg("--generation")
        .arg(generation.to_string())
        .arg("--effect")
        .arg(effect)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .with_context(|| {
            format!(
                "reading committed configuration result for generation {generation}, effect {effect}, using {}",
                runtime.display()
            )
        })?;
    let stdout = child
        .stdout
        .take()
        .context("capturing committed lower result")?;
    let output = read_bounded(stdout, 16 * 1024);
    let status = child.wait()?;
    let output = output.context("native generation result inspection failed")?;
    ensure!(
        status.success(),
        "native generation result inspection failed"
    );
    let lower: Lower =
        serde_json::from_slice(&output).context("decoding checked configuration lower result")?;
    validate_beneath(&lower, &lower.receipt_effect, tools, root).with_context(|| {
        format!(
            "validating committed configuration lower {} beneath {}",
            lower.directory,
            root.display()
        )
    })?;

    fs::create_dir_all(destination)?;
    let image = root.join(Path::new(&lower.image).strip_prefix("/")?);
    let status = Command::new(mount)
        .env_clear()
        .args(["-t", "erofs", "-o", "ro,nodev,nosuid"])
        .arg(&image)
        .arg(destination)
        .status()
        .with_context(|| {
            format!(
                "mounting configuration image {} at {} using {}",
                image.display(),
                destination.display(),
                mount.display()
            )
        })?;
    ensure!(
        status.success(),
        "mounting the native configuration lower failed: {status}"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn nonzero_generation(root: &Path) -> anyhow::Error {
        let profile = root.join("var/lib/profiles/system");
        let binding = root.join("usr/lib/aos/configuration-lower-effect");
        let destination = root.join("run/etc/config-8/etc");
        let runtime = root.join("absent-runtime");
        let mount = root.join("absent-mount");
        let tools = Tools {
            mkfs: root.join("absent-mkfs"),
            fsck: root.join("absent-fsck"),
        };
        mount_generation(&GenerationMountRequest {
            root,
            profile: &profile,
            generation: 8,
            binding: &binding,
            destination: &destination,
            runtime: &runtime,
            mount: &mount,
            tools: &tools,
        })
        .unwrap_err()
    }

    #[test]
    fn nonzero_generation_requires_the_image_binding_before_any_mutation() {
        let root = tempfile::tempdir().unwrap();
        let binding = root.path().join("usr/lib/aos/configuration-lower-effect");

        let error = format!("{:#}", nonzero_generation(root.path()));

        assert!(error.contains(&format!(
            "inspecting configuration binding {}",
            binding.display()
        )));
        assert!(!root.path().join("run").exists());
        assert!(!root.path().join("var").exists());
    }

    #[test]
    fn regular_canonical_binding_is_consumed_for_the_selected_generation() {
        let root = tempfile::tempdir().unwrap();
        let binding = root.path().join("usr/lib/aos/configuration-lower-effect");
        fs::create_dir_all(binding.parent().unwrap()).unwrap();
        let effect = "a".repeat(64);
        fs::write(&binding, format!("{effect}\n")).unwrap();

        // An absent runtime stops at the process boundary without fabricating
        // a committed journal or lower result. The error binds the exact input.
        let error = format!("{:#}", nonzero_generation(root.path()));

        assert!(error.contains(&format!("generation 8, effect {effect}")));
        assert!(error.contains(&root.path().join("absent-runtime").display().to_string()));
        assert_eq!(fs::read_to_string(binding).unwrap(), format!("{effect}\n"));
        assert!(!root.path().join("run").exists());
    }

    #[test]
    fn malformed_and_symlink_bindings_are_refused_before_runtime_lookup() {
        let root = tempfile::tempdir().unwrap();
        let binding = root.path().join("usr/lib/aos/configuration-lower-effect");
        fs::create_dir_all(binding.parent().unwrap()).unwrap();
        fs::write(&binding, "A".repeat(64)).unwrap();

        let malformed = nonzero_generation(root.path()).to_string();
        assert!(malformed.contains("not a canonical effect identity"));

        fs::remove_file(&binding).unwrap();
        let target = root.path().join("foreign-binding");
        fs::write(&target, "a".repeat(64)).unwrap();
        symlink(&target, &binding).unwrap();

        let substituted = nonzero_generation(root.path()).to_string();
        assert!(substituted.contains("not a bounded immutable file"));
        assert_eq!(fs::read_to_string(target).unwrap(), "a".repeat(64));
        assert!(!root.path().join("run").exists());
    }

    #[test]
    fn bootstrap_generation_zero_creates_destination_when_uninitialized_and_rejects_published_profile()
     {
        let root = tempfile::tempdir().unwrap();
        let profile = root.path().join("var/lib/profiles/system");
        let binding = root.path().join("usr/lib/aos/configuration-lower-effect");
        let destination = root.path().join("run/etc/config-0/etc");
        let runtime = root.path().join("absent-runtime");
        let mount = root.path().join("absent-mount");
        let tools = Tools {
            mkfs: root.path().join("absent-mkfs"),
            fsck: root.path().join("absent-fsck"),
        };

        // Uninitialized profile (no `current` link) succeeds and creates destination.
        mount_generation(&GenerationMountRequest {
            root: root.path(),
            profile: &profile,
            generation: 0,
            binding: &binding,
            destination: &destination,
            runtime: &runtime,
            mount: &mount,
            tools: &tools,
        })
        .expect("bootstrap generation 0 must succeed before any published generation");
        assert!(destination.is_dir());

        // Once `profile/current` exists, generation 0 must fail closed.
        fs::create_dir_all(&profile).unwrap();
        symlink("gen-1", profile.join("current")).unwrap();
        let err = mount_generation(&GenerationMountRequest {
            root: root.path(),
            profile: &profile,
            generation: 0,
            binding: &binding,
            destination: &destination,
            runtime: &runtime,
            mount: &mount,
            tools: &tools,
        })
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("bootstrap generation cannot replace a published native profile")
        );
    }

    #[test]
    fn oversized_binding_file_is_rejected_before_runtime_lookup() {
        let root = tempfile::tempdir().unwrap();
        let binding = root.path().join("usr/lib/aos/configuration-lower-effect");
        fs::create_dir_all(binding.parent().unwrap()).unwrap();
        fs::write(&binding, "a".repeat(129)).unwrap();

        let err = nonzero_generation(root.path()).to_string();
        assert!(err.contains("not a bounded immutable file"));
        assert!(!root.path().join("run").exists());
    }
}
