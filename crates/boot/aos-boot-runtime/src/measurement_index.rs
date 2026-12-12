//! Provider-owned import of signed measurements for installed boot artifacts.

use std::fs;
use std::io::{Read as _, Write as _};
use std::path::{Component, Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, bail, ensure};
use aos_boot_identity::pe::read_uki_text;
use aos_boot_media::digest::is_canonical as is_canonical_sha256;
use aos_boot_media::mountinfo::{find_by_mount_point, read_current as read_mountinfo};
use serde::Deserialize;
use serde_json::Value;

use crate::image_profile::{BOOT_ROOT, IMAGE_PROFILE, PayloadSource};

const BOOT_STORAGE_METADATA: &str = "/run/current-system/meta/boot-storage.json";

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BootStorageMetadata {
    esp_devices: Vec<PathBuf>,
}

struct UkiMeasurement {
    uki_sha256: String,
    expected_pcr11: String,
}

/// Returns authenticated measurements of the physically selected running image.
///
/// # Errors
/// Returns an error for an unretained verifier/key, malformed signed metadata,
/// an ambiguous UKI, mismatched UKI bytes, or invalid signed root measurements.
pub(crate) fn run(arguments: &[String]) -> Result<()> {
    // `--objcopy PATH` is retained as an accepted compatibility flag for
    // callers that still pass it; PE section extraction runs in pure Rust.
    let (openssl, public_key) = match arguments {
        [openssl_flag, openssl, key_flag, public_key]
            if openssl_flag == "--openssl" && key_flag == "--pcr-public-key" =>
        {
            (openssl, public_key)
        }
        [
            openssl_flag,
            openssl,
            objcopy_flag,
            _objcopy,
            key_flag,
            public_key,
        ] if openssl_flag == "--openssl"
            && objcopy_flag == "--objcopy"
            && key_flag == "--pcr-public-key" =>
        {
            (openssl, public_key)
        }
        _ => bail!(
            "usage: aos-systemd-boot-measurements --openssl PATH [--objcopy PATH] --pcr-public-key PATH"
        ),
    };
    for path in [openssl, public_key] {
        let path = Path::new(path);
        ensure!(
            path.is_absolute()
                && path.starts_with("/nix/store")
                && path
                    .components()
                    .all(|part| matches!(part, Component::RootDir | Component::Normal(_)))
                && fs::canonicalize(path)? == path
                && fs::symlink_metadata(path)?.is_file(),
            "image verifier inputs must be canonical immutable files"
        );
    }
    let evidence = verified_evidence(Path::new(public_key), Path::new(openssl))?;
    std::io::stdout().write_all(&serde_json::to_vec(&evidence)?)?;
    Ok(())
}

fn verified_evidence(public_key: &Path, openssl: &Path) -> Result<Value> {
    validate_boot_mount()?;
    let images: Value = serde_json::from_slice(&read_bounded(
        &Path::new(IMAGE_PROFILE).join("state.json"),
        1024 * 1024,
    )?)?;
    let running_number = images
        .get("running")
        .and_then(Value::as_u64)
        .context("image state has no running generation number")?;
    let generations = images
        .get("generations")
        .and_then(Value::as_array)
        .context("image state has no generation list")?;
    let matching = generations
        .iter()
        .filter(|generation| {
            generation.get("number").and_then(Value::as_u64) == Some(running_number)
        })
        .collect::<Vec<_>>();
    let [running] = matching.as_slice() else {
        bail!("running image is absent or ambiguous");
    };
    let toplevel = running
        .get("toplevel")
        .and_then(Value::as_str)
        .context("running image omits immutable toplevel")?;
    ensure!(
        fs::read_link("/run/current-system")? == Path::new(toplevel),
        "running image differs from verified immutable boot identity"
    );
    let boot_contract = running
        .get("boot_artifact_contract")
        .and_then(Value::as_str)
        .context("running image omits boot contract")?;
    let provider = running
        .get("boot_provider_state")
        .and_then(|state| state.get("evidence"))
        .context("running image omits backend evidence")?;
    let recorded_uki =
        retained_uki_source(provider, Path::new(BOOT_ROOT), Path::new(IMAGE_PROFILE))?;
    let installed = safe_uki_path(
        provider
            .get("installed-entry")
            .and_then(Value::as_str)
            .context("running image has no installed entry")?,
    )?;
    let live_uki = resolve_unique_live_uki(Path::new(BOOT_ROOT), &installed)?;
    let measurement = PathBuf::from(format!("{}.measurement", recorded_uki.display()));
    let signature = PathBuf::from(format!("{}.sig", measurement.display()));
    read_bounded(&signature, 16 * 1024)?;
    let measurement_bytes = read_bounded(&measurement, 4096)?;
    // Verify the exact buffered document that is parsed below. Re-reading the
    // mutable payload path after verification would introduce a substitution race.
    let mut verifier = Command::new(openssl)
        .env_clear()
        .args(["dgst", "-sha256", "-verify"])
        .arg(public_key)
        .arg("-signature")
        .arg(&signature)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::inherit())
        .spawn()?;
    verifier
        .stdin
        .take()
        .context("signature verifier input is absent")?
        .write_all(&measurement_bytes)?;
    ensure!(
        verifier.wait()?.success(),
        "signed boot measurement verification failed"
    );
    let parsed = parse_measurement(std::str::from_utf8(&measurement_bytes)?)?;
    // Capture the UKI once before checking its signature-bound digest and
    // parsing sections. The ESP can be writable during image maintenance.
    fs::create_dir_all("/run/aos")?;
    let stage = tempfile::Builder::new()
        .prefix("boot-measurements-")
        .tempdir_in("/run/aos")?;
    let captured = stage.path().join("uki.efi");
    let source = aos_fs::open_regular_nofollow(&live_uki, false)
        .context("signed UKI is not a bounded regular file")?;
    ensure!(
        source.metadata()?.len() <= 512 * 1024 * 1024,
        "signed UKI is not a bounded regular file"
    );
    let mut captured_file = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&captured)?;
    let copied = std::io::copy(&mut source.take(512 * 1024 * 1024 + 1), &mut captured_file)?;
    ensure!(
        copied <= 512 * 1024 * 1024,
        "signed UKI grew beyond its bound"
    );
    captured_file.sync_all()?;
    ensure!(
        sha256_file(&captured)? == parsed.uki_sha256,
        "signed measurement belongs to a different boot artifact"
    );

    let cmdline =
        read_uki_text(&captured, "cmdline").context("extracting signed UKI command line failed")?;
    let root_hash = unique_parameter(&cmdline, "roothash")?;
    if let Some(root_hash) = &root_hash {
        ensure!(
            is_canonical_sha256(root_hash),
            "signed root hash is not canonical SHA-256"
        );
    }
    let root_uuid = unique_parameter(&cmdline, "aos.verity-uuid")?;
    if let Some(uuid) = &root_uuid {
        ensure!(
            uuid.len() == 36
                && uuid.bytes().enumerate().all(|(index, byte)| {
                    if [8, 13, 18, 23].contains(&index) {
                        byte == b'-'
                    } else {
                        byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)
                    }
                }),
            "signed verity UUID is not canonical"
        );
    }
    Ok(
        serde_json::json!({"toplevel":toplevel,"boot_artifact_contract":boot_contract,
        "expected_pcr11":parsed.expected_pcr11,"root_verity_roothash":root_hash,
        "root_verity_uuid":root_uuid}),
    )
}

fn unique_parameter(cmdline: &str, name: &str) -> Result<Option<String>> {
    let prefix = format!("{name}=");
    let matches = cmdline
        .split_ascii_whitespace()
        .filter_map(|word| word.strip_prefix(&prefix))
        .collect::<Vec<_>>();
    match matches.as_slice() {
        [] => Ok(None),
        [value] if !value.is_empty() => Ok(Some((*value).into())),
        _ => bail!("signed UKI command line has ambiguous or empty {name}"),
    }
}

fn read_bounded(path: &Path, limit: u64) -> Result<Vec<u8>> {
    let max_bytes = usize::try_from(limit).unwrap_or(usize::MAX);
    aos_fs::read_regular(path, aos_fs::RegularReadOptions::nofollow(max_bytes)).map_err(|error| {
        match error {
            aos_fs::FsError::NotRegularFile => {
                anyhow::anyhow!("boot evidence is not a bounded regular file")
            }
            aos_fs::FsError::ExceedsLimit { .. } => {
                anyhow::anyhow!("boot evidence grew beyond its bound")
            }
            other => anyhow::Error::new(other),
        }
    })
}

fn validate_boot_mount() -> Result<()> {
    let bytes = aos_fs::read_regular(
        Path::new(BOOT_STORAGE_METADATA),
        aos_fs::RegularReadOptions::follow(64 * 1024),
    )
    .with_context(|| format!("reading {BOOT_STORAGE_METADATA}"))?;
    let metadata: BootStorageMetadata = serde_json::from_slice(&bytes)?;
    ensure!(
        !metadata.esp_devices.is_empty(),
        "boot storage metadata has no ESP devices"
    );
    let mounts = read_mountinfo()?;
    let matches = find_by_mount_point(&mounts, BOOT_ROOT);
    let [entry] = matches.as_slice() else {
        bail!("boot storage mount is absent or ambiguous");
    };
    ensure!(
        entry.has_option("ro") || entry.has_option("rw"),
        "boot storage mount has no access mode"
    );
    let source = Path::new(&entry.source);
    ensure!(
        metadata
            .esp_devices
            .iter()
            .any(|device| same_device(device, source)),
        "boot storage mount source is outside the selected ESP set"
    );
    Ok(())
}

fn same_device(expected: &Path, actual: &Path) -> bool {
    expected == actual
        || expected
            .canonicalize()
            .ok()
            .zip(actual.canonicalize().ok())
            .is_some_and(|(expected, actual)| expected == actual)
}

fn safe_uki_path(recorded: &str) -> Result<PathBuf> {
    let path = Path::new(recorded);
    let components = path.components().collect::<Vec<_>>();
    let [
        Component::Normal(efi),
        Component::Normal(linux),
        Component::Normal(file),
    ] = components.as_slice()
    else {
        bail!("unsafe recorded boot artifact path {recorded:?}");
    };
    ensure!(
        *efi == "EFI" && *linux == "Linux",
        "boot artifact is outside EFI/Linux"
    );
    ensure!(
        file.to_str()
            .is_some_and(|name| name.len() > 4 && name.ends_with(".efi")),
        "invalid boot artifact filename"
    );
    Ok(path.to_path_buf())
}

fn retained_uki_source(evidence: &Value, boot_root: &Path, profile: &Path) -> Result<PathBuf> {
    let source = evidence
        .get("uki-source-path")
        .and_then(Value::as_str)
        .context("running image has no authenticated UKI source path")?;
    Ok(PayloadSource::parse(source)?.resolve(boot_root, profile))
}

fn resolve_unique_live_uki(boot_root: &Path, recorded: &Path) -> Result<PathBuf> {
    let exact = boot_root.join(recorded);
    if exact.is_file() {
        return Ok(exact);
    }
    let filename = recorded
        .file_name()
        .and_then(|name| name.to_str())
        .context("recorded boot artifact has no UTF-8 filename")?;
    let stable = stable_entry(filename)?;
    let stem = stable
        .strip_suffix(".efi")
        .context("stable boot entry has no suffix")?;
    let directory = boot_root.join("EFI/Linux");
    let mut matching = fs::read_dir(&directory)?
        .filter_map(|entry| entry.ok())
        .filter(|entry| entry.path().is_file())
        .filter(|entry| {
            entry.file_name().to_str().is_some_and(|name| {
                name == stable || (name.starts_with(&format!("{stem}+")) && name.ends_with(".efi"))
            })
        })
        .map(|entry| entry.path())
        .collect::<Vec<_>>();
    ensure!(
        matching.len() == 1,
        "live boot artifact is missing or ambiguous"
    );
    Ok(matching.remove(0))
}

fn stable_entry(entry: &str) -> Result<String> {
    let stem = entry
        .strip_suffix(".efi")
        .context("boot entry has no .efi suffix")?;
    let stable = match stem.rsplit_once('+') {
        Some((base, tries))
            if !base.is_empty()
                && !tries.is_empty()
                && tries.split('-').count() <= 2
                && tries.split('-').all(|part| {
                    !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit())
                }) =>
        {
            base
        }
        Some(_) => bail!("boot entry has an invalid terminal boot count"),
        None => stem,
    };
    Ok(format!("{stable}.efi"))
}

fn parse_measurement(document: &str) -> Result<UkiMeasurement> {
    let lines = document.lines().collect::<Vec<_>>();
    let [schema, uki, expected] = lines.as_slice() else {
        bail!("measurement metadata must contain exactly three lines");
    };
    ensure!(
        *schema == "aos.uki-measurement/v1",
        "unsupported measurement schema"
    );
    let uki_sha256 = uki
        .strip_prefix("uki_sha256=")
        .context("measurement metadata has no boot artifact digest")?;
    let expected_pcr11 = expected
        .strip_prefix("expected_pcr11=sha256:")
        .context("measurement metadata has no PCR 11 digest")?;
    ensure!(
        is_canonical_sha256(uki_sha256),
        "boot artifact digest is not canonical SHA-256"
    );
    ensure!(
        is_canonical_sha256(expected_pcr11),
        "PCR 11 digest is not canonical SHA-256"
    );
    Ok(UkiMeasurement {
        uki_sha256: uki_sha256.to_string(),
        expected_pcr11: format!("sha256:{expected_pcr11}"),
    })
}

fn sha256_file(path: &Path) -> Result<String> {
    Ok(aos_core::Sha256Digest::of_file(path)?.hex())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn measurement_metadata_is_strict_and_canonical() {
        let parsed = parse_measurement(&format!(
            "aos.uki-measurement/v1\nuki_sha256={}\nexpected_pcr11=sha256:{}\n",
            "a".repeat(64),
            "b".repeat(64)
        ))
        .unwrap();
        assert_eq!(parsed.uki_sha256, "a".repeat(64));
        assert_eq!(parsed.expected_pcr11, format!("sha256:{}", "b".repeat(64)));
        assert!(parse_measurement("aos.uki-measurement/v1\nuki_sha256=AA\n").is_err());
    }

    #[test]
    fn staged_measurements_use_profile_sources_independently_of_live_efi_entries() {
        let boot = Path::new("/example/esp");
        let profile = Path::new("/example/profile");
        let evidence = serde_json::json!({
            "uki-source-path": "candidates/2/candidate.efi",
            "installed-entry": "EFI/Linux/candidate-gen2+3.efi"
        });
        assert_eq!(
            retained_uki_source(&evidence, boot, profile).unwrap(),
            profile.join("candidates/2/candidate.efi")
        );

        let initial = serde_json::json!({"uki-source-path": "EFI/Linux/initial.efi"});
        assert_eq!(
            retained_uki_source(&initial, boot, profile).unwrap(),
            boot.join("EFI/Linux/initial.efi")
        );
        for source in [
            "../candidate.efi",
            "candidates/02/candidate.efi",
            "EFI/.aos-candidates/2/candidate.efi",
        ] {
            assert!(
                retained_uki_source(
                    &serde_json::json!({"uki-source-path":source}),
                    boot,
                    profile
                )
                .is_err()
            );
        }
    }
}
