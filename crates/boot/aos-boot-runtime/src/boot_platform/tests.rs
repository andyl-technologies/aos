//! Unit tests for systemd boot platform rollout effects.

use super::health::*;
use super::promotion::*;
use super::selection::*;
use super::storage::*;
use std::os::unix::fs::PermissionsExt as _;

use super::*;

#[test]
fn firmware_selection_parser_rejects_ambiguous_strings() {
    let mut bytes = vec![7, 0, 0, 0];
    bytes.extend(
        "candidate-gen12+2-1.efi"
            .encode_utf16()
            .chain([0])
            .flat_map(u16::to_le_bytes),
    );
    assert_eq!(parse_efi_entry(&bytes).unwrap(), "candidate-gen12.efi");
    bytes.extend([0, 0]);
    assert!(parse_efi_entry(&bytes).is_err());
    assert!(parse_efi_entry(&[7, 0, 0, 0, 1]).is_err());
}

#[test]
fn staged_source_is_confined_and_bound_to_exact_bytes() {
    assert!(PayloadSource::parse("candidates/12/candidate.efi").is_ok());
    for path in [
        "candidates/0/candidate.efi",
        "candidates/01/candidate.efi",
        "candidates/12/other.efi",
        "candidates/../candidate.efi",
        "/candidates/12/candidate.efi",
        "candidates/12/../candidate.efi",
        "EFI/.aos-candidates/12/candidate.efi",
    ] {
        assert!(PayloadSource::parse(path).is_err());
    }
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("candidate.efi");
    fs::write(&path, b"authenticated UKI").unwrap();
    let evidence = InstalledBootEntry {
        installed_entry: "EFI/Linux/candidate-gen12+3.efi".into(),
        uki_source_path: Some("candidates/12/candidate.efi".into()),
        uki_sha256: Some(Sha256Digest::of_bytes(b"authenticated UKI").to_string()),
        uki_byte_size: Some(17),
        retired: false,
        slot: Some("A".into()),
        recovery: None,
    };
    assert_eq!(
        checked_staged_bytes(&evidence, &path).unwrap(),
        b"authenticated UKI"
    );
    fs::write(&path, b"substituted bytes").unwrap();
    assert!(checked_staged_bytes(&evidence, &path).is_err());
}

#[test]
fn staged_and_installed_sources_resolve_in_separate_namespaces() {
    let boot = Path::new("/example/esp");
    let profile = Path::new("/example/profile");
    assert_eq!(
        PayloadSource::parse("candidates/12/candidate.efi")
            .unwrap()
            .resolve(boot, profile),
        profile.join("candidates/12/candidate.efi")
    );
    assert_eq!(
        PayloadSource::parse("EFI/Linux/gen12.efi")
            .unwrap()
            .resolve(boot, profile),
        boot.join("EFI/Linux/gen12.efi")
    );
}

fn recovery_pe(copy: &str) -> Vec<u8> {
    let cmdline =
        b"console=ttyS0,115200 rd.systemd.unit=aos-recovery.target aos.recovery=1 rd.luks=0";
    let osrel = format!("VERSION_ID=2.0\nAOS_RECOVERY_COPY={copy}\nAOS_RECOVERY_ABI=1\n");
    let mut bytes = vec![0; 512];
    bytes[..2].copy_from_slice(b"MZ");
    bytes[60..64].copy_from_slice(&64_u32.to_le_bytes());
    bytes[64..68].copy_from_slice(b"PE\0\0");
    bytes[68..70].copy_from_slice(&0x8664_u16.to_le_bytes());
    bytes[70..72].copy_from_slice(&2_u16.to_le_bytes());
    bytes[84..86].copy_from_slice(&240_u16.to_le_bytes());
    bytes[88..90].copy_from_slice(&0x20b_u16.to_le_bytes());
    for (index, name, payload) in [
        (0, ".cmdline", cmdline.as_slice()),
        (1, ".osrel", osrel.as_bytes()),
    ] {
        let header = 328 + index * 40;
        let offset = bytes.len() as u32;
        bytes[header..header + name.len()].copy_from_slice(name.as_bytes());
        bytes[header + 8..header + 12].copy_from_slice(&(payload.len() as u32).to_le_bytes());
        bytes[header + 16..header + 20].copy_from_slice(&(payload.len() as u32).to_le_bytes());
        bytes[header + 20..header + 24].copy_from_slice(&offset.to_le_bytes());
        bytes.extend_from_slice(payload);
    }
    bytes
}

fn paired_promotion_fixture(root: &Path) -> (PathBuf, PathBuf, InstalledBootEntry) {
    let boot = root.join("boot");
    let profile = root.join("profile");
    for directory in [
        boot.join("EFI/Linux"),
        boot.join("EFI/AOS"),
        boot.join("loader/entries"),
        profile.join("candidates/2"),
    ] {
        fs::create_dir_all(directory).unwrap();
    }
    let source = profile.join("candidates/2/candidate.efi");
    fs::write(&source, b"normal candidate").unwrap();
    for suffix in [".measurement", ".measurement.sig"] {
        fs::write(
            format!("{}{suffix}", source.display()),
            b"authenticated sidecar",
        )
        .unwrap();
    }
    let uki = recovery_pe("B");
    let recovery = RecoveryEntry {
        copy: "B".into(),
        uki_path: "EFI/AOS/recovery-b.efi".into(),
        entry_path: "loader/entries/recovery-b.conf".into(),
        source_path: "candidates/2/recovery-b.efi".into(),
        sha256: Sha256Digest::of_bytes(&uki).to_string(),
        byte_size: uki.len() as u64,
        release: "2.0".into(),
        recovery_abi: 1,
    };
    fs::write(profile.join(&recovery.source_path), uki).unwrap();
    fs::write(
        profile.join("candidates/2/recovery-b.conf"),
        recovery.entry_bytes().unwrap(),
    )
    .unwrap();
    let evidence = InstalledBootEntry {
        installed_entry: "EFI/Linux/candidate-gen2+3.efi".into(),
        uki_source_path: Some("candidates/2/candidate.efi".into()),
        uki_sha256: Some(Sha256Digest::of_bytes(b"normal candidate").to_string()),
        uki_byte_size: Some(16),
        retired: false,
        slot: Some("B".into()),
        recovery: Some(recovery),
    };
    (boot, profile, evidence)
}

#[test]
fn unmeasured_candidate_promotion_accepts_no_sidecars_but_refuses_partial_pairs() {
    let directory = tempfile::tempdir().unwrap();
    let (boot, profile, mut evidence) = paired_promotion_fixture(directory.path());
    let source = profile.join("candidates/2/candidate.efi");
    let uki = recovery_pe("B");
    fs::write(&source, &uki).unwrap();
    evidence.uki_sha256 = Some(Sha256Digest::of_bytes(&uki).to_string());
    evidence.uki_byte_size = Some(uki.len() as u64);
    let measurement = PathBuf::from(format!("{}.measurement", source.display()));
    let signature = PathBuf::from(format!("{}.measurement.sig", source.display()));
    fs::remove_file(&signature).unwrap();

    assert!(promote_staged_payload(&evidence, &boot, &profile, false).is_err());
    assert!(!boot.join(&evidence.installed_entry).exists());
    fs::remove_file(measurement).unwrap();

    promote_staged_payload(&evidence, &boot, &profile, false).unwrap();

    assert_eq!(fs::read(boot.join(&evidence.installed_entry)).unwrap(), uki);
    for suffix in [".measurement", ".measurement.sig"] {
        assert!(
            !boot
                .join(format!("{}{suffix}", evidence.installed_entry))
                .exists()
        );
    }
    assert!(
        boot.join(&evidence.recovery.as_ref().unwrap().uki_path)
            .exists()
    );
}

#[test]
fn missing_or_changed_recovery_never_exposes_a_normal_candidate() {
    let directory = tempfile::tempdir().unwrap();
    let (boot, profile, evidence) = paired_promotion_fixture(directory.path());
    let recovery = evidence.recovery.as_ref().unwrap();
    fs::remove_file(profile.join(&recovery.source_path)).unwrap();
    assert!(promote_staged_payload(&evidence, &boot, &profile, false).is_err());
    assert!(!boot.join(&evidence.installed_entry).exists());
    fs::write(profile.join(&recovery.source_path), b"changed recovery").unwrap();
    assert!(promote_staged_payload(&evidence, &boot, &profile, false).is_err());
    assert!(!boot.join(&evidence.installed_entry).exists());
    assert!(!boot.join(&recovery.uki_path).exists());
}

#[test]
fn normal_only_platform_can_promote_without_recovery_evidence() {
    let directory = tempfile::tempdir().unwrap();
    let (boot, profile, mut evidence) = paired_promotion_fixture(directory.path());
    evidence.recovery = None;
    evidence.slot = None;

    promote_staged_payload(&evidence, &boot, &profile, false).unwrap();

    assert_eq!(
        fs::read(boot.join(&evidence.installed_entry)).unwrap(),
        b"normal candidate"
    );
    assert_eq!(fs::read_dir(boot.join("EFI/AOS")).unwrap().count(), 0);
    assert_eq!(
        fs::read_dir(boot.join("loader/entries")).unwrap().count(),
        0
    );
}

#[test]
fn recovery_publication_finishes_before_normal_and_replay_preserves_consumed_tries() {
    let directory = tempfile::tempdir().unwrap();
    let (boot, profile, evidence) = paired_promotion_fixture(directory.path());
    let recovery = evidence.recovery.as_ref().unwrap();
    let predecessor = boot.join("EFI/Linux/predecessor.efi");
    let opposite = boot.join("EFI/AOS/recovery-a.efi");
    fs::write(&predecessor, b"predecessor normal").unwrap();
    fs::write(&opposite, b"predecessor recovery").unwrap();
    let entries_dir = boot.join("loader/entries");
    fs::set_permissions(&entries_dir, fs::Permissions::from_mode(0o500)).unwrap();

    assert!(promote_staged_payload(&evidence, &boot, &profile, false).is_err());
    assert!(!boot.join(&evidence.installed_entry).exists());
    assert_eq!(
        fs::read(boot.join(&recovery.uki_path)).unwrap(),
        recovery_pe("B")
    );
    fs::set_permissions(&entries_dir, fs::Permissions::from_mode(0o755)).unwrap();
    promote_staged_payload(&evidence, &boot, &profile, false).unwrap();
    assert_eq!(
        fs::read(boot.join(&recovery.entry_path)).unwrap(),
        recovery.entry_bytes().unwrap()
    );
    let consumed = boot.join("EFI/Linux/candidate-gen2+1-2.efi");
    fs::rename(boot.join(&evidence.installed_entry), &consumed).unwrap();
    fs::write(boot.join(&recovery.uki_path), b"drifted recovery").unwrap();

    promote_staged_payload(&evidence, &boot, &profile, false).unwrap();

    assert_eq!(fs::read(&consumed).unwrap(), b"normal candidate");
    assert!(!boot.join(&evidence.installed_entry).exists());
    assert_eq!(
        fs::read(boot.join(&recovery.uki_path)).unwrap(),
        recovery_pe("B")
    );
    assert_eq!(fs::read(&predecessor).unwrap(), b"predecessor normal");
    assert_eq!(fs::read(&opposite).unwrap(), b"predecessor recovery");
    assert_eq!(
        fs::read(profile.join(&recovery.source_path)).unwrap(),
        recovery_pe("B")
    );
}

#[test]
fn recovery_publication_rejects_aliased_destination_before_normal_selection() {
    let directory = tempfile::tempdir().unwrap();
    let (boot, profile, evidence) = paired_promotion_fixture(directory.path());
    let outside = directory.path().join("outside");
    fs::create_dir(&outside).unwrap();
    fs::remove_dir(boot.join("EFI/AOS")).unwrap();
    std::os::unix::fs::symlink(&outside, boot.join("EFI/AOS")).unwrap();

    assert!(promote_staged_payload(&evidence, &boot, &profile, false).is_err());

    assert!(!boot.join(&evidence.installed_entry).exists());
    assert_eq!(fs::read_dir(&outside).unwrap().count(), 0);
}

#[test]
fn staged_retirement_removes_the_pair_and_replays_without_touching_other_generations() {
    let directory = tempfile::tempdir().unwrap();
    let (boot, profile, evidence) = paired_promotion_fixture(directory.path());
    let other = profile.join("candidates/3");
    fs::create_dir(&other).unwrap();
    fs::write(other.join("candidate.efi"), b"other generation").unwrap();
    let installed_recovery = boot.join("EFI/AOS/recovery-b.efi");
    fs::write(&installed_recovery, b"independent installed recovery").unwrap();
    let generation: ImageGeneration = serde_json::from_value(serde_json::json!({
        "number":2, "toplevel":"/nix/store/image", "native_executor_ref":"/nix/store/executor",
        "state_version":"1", "boot_artifact_contract":"/nix/store/contract",
        "boot_provider_state":{"schema":"aos.systemd.boot-generation-state/v1", "evidence":{
            "installed-entry":evidence.installed_entry, "uki-source-path":evidence.uki_source_path,
            "slot":"B", "retired":true, "recovery":evidence.recovery
        }}
    })).unwrap();
    // An interrupted deletion with only recovery sources left is not complete.
    let normal = profile.join("candidates/2/candidate.efi");
    for suffix in ["", ".measurement", ".measurement.sig"] {
        fs::remove_file(format!("{}{suffix}", normal.display())).unwrap();
    }
    assert!(!retired_payload_is_absent(&boot, &profile, &generation).unwrap());

    remove_staged_payload(&evidence, &profile).unwrap();
    remove_staged_payload(&evidence, &profile).unwrap();

    assert!(!profile.join("candidates/2").exists());
    assert!(retired_payload_is_absent(&boot, &profile, &generation).unwrap());
    assert_eq!(
        fs::read(other.join("candidate.efi")).unwrap(),
        b"other generation"
    );
    assert_eq!(
        fs::read(installed_recovery).unwrap(),
        b"independent installed recovery"
    );
}

#[test]
fn foreign_recovery_retirement_identity_refuses_before_any_normal_deletion() {
    let directory = tempfile::tempdir().unwrap();
    let (_, profile, mut evidence) = paired_promotion_fixture(directory.path());
    evidence.recovery.as_mut().unwrap().source_path = "candidates/3/recovery-b.efi".into();

    assert!(remove_staged_payload(&evidence, &profile).is_err());

    assert_eq!(
        fs::read(profile.join("candidates/2/candidate.efi")).unwrap(),
        b"normal candidate"
    );
    assert_eq!(
        fs::read(profile.join("candidates/2/recovery-b.efi")).unwrap(),
        recovery_pe("B")
    );
}

#[test]
fn staged_retirement_rejects_parent_alias_before_deleting_sources() {
    let directory = tempfile::tempdir().unwrap();
    let (_, profile, evidence) = paired_promotion_fixture(directory.path());
    let original = profile.join("candidates/2");
    let foreign = directory.path().join("foreign-generation");
    fs::rename(&original, &foreign).unwrap();
    std::os::unix::fs::symlink(&foreign, &original).unwrap();

    assert!(remove_staged_payload(&evidence, &profile).is_err());

    assert_eq!(
        fs::read(foreign.join("candidate.efi")).unwrap(),
        b"normal candidate"
    );
    assert_eq!(
        fs::read(foreign.join("recovery-b.efi")).unwrap(),
        recovery_pe("B")
    );
}

#[test]
fn selection_replay_preserves_counts_and_new_selection_resets_only_owned_bytes() {
    let directory = tempfile::tempdir().unwrap();
    let consumed = directory.path().join("candidate+0-3.efi");
    fs::write(&consumed, b"signed candidate").unwrap();
    assert!(
        !prepare_counted_payload(
            directory.path(),
            "candidate+3.efi",
            b"signed candidate",
            false
        )
        .unwrap()
    );
    assert!(consumed.exists());
    assert!(
        prepare_counted_payload(
            directory.path(),
            "candidate+3.efi",
            b"other candidate",
            true
        )
        .is_err()
    );
    assert!(consumed.exists());
    assert!(
        prepare_counted_payload(
            directory.path(),
            "candidate+3.efi",
            b"signed candidate",
            true
        )
        .unwrap()
    );
    assert!(!consumed.exists());
}

#[test]
fn exhaustion_requires_zero_remaining_and_actual_completed_tries() {
    assert!(exhausted_entry("candidate+0-3.efi").unwrap());
    for name in [
        "candidate+3.efi",
        "candidate+1-2.efi",
        "candidate+0-0.efi",
        "candidate.efi",
        "candidate+0.efi",
    ] {
        assert!(!exhausted_entry(name).unwrap(), "{name}");
    }
    for name in [
        "candidate+0-3-1.efi",
        "candidate+0-.efi",
        "candidate+0-9999999999999.efi",
    ] {
        assert!(exhausted_entry(name).is_err(), "{name}");
    }
}

#[test]
fn counted_entry_names_preserve_systemd_retry_progress() {
    assert_eq!(
        stable_entry("candidate-gen12+2-1.efi").unwrap(),
        "candidate-gen12.efi"
    );
    for name in ["candidate+.efi", "candidate+2-.efi", "candidate+2-1-1.efi"] {
        assert!(stable_entry(name).is_err());
    }
}

#[test]
fn stable_entry_removes_only_a_terminal_boot_count() {
    assert_eq!(
        stable_entry("aos-generation+3.efi").unwrap(),
        "aos-generation.efi"
    );
    assert_eq!(
        stable_entry("aos-generation.efi").unwrap(),
        "aos-generation.efi"
    );
    assert!(stable_entry("aos-generation+bad.efi").is_err());
}

#[test]
fn entry_paths_are_confined_to_the_boot_payload_directory() {
    assert_eq!(
        safe_entry_path("EFI/Linux/aos.efi").unwrap(),
        PathBuf::from("EFI/Linux/aos.efi")
    );
    assert!(safe_entry_path("../EFI/Linux/aos.efi").is_err());
    assert!(safe_entry_path("loader/aos.conf").is_err());
}

#[test]
fn health_exit_codes_are_fail_closed() {
    assert!(health_from_exit_code(Some(0)).unwrap());
    assert!(!health_from_exit_code(Some(1)).unwrap());
    assert!(health_from_exit_code(Some(2)).is_err());
    assert!(health_from_exit_code(None).is_err());
}
#[test]
fn completed_release_requires_all_owned_payload_variants_and_sidecars_absent() {
    let directory = tempfile::tempdir().unwrap();
    let boot = directory.path().join("esp");
    let profile = directory.path().join("profile");
    let installed = boot.join("EFI/Linux");
    let hidden = profile.join("candidates/2");
    fs::create_dir_all(&installed).unwrap();
    fs::create_dir_all(&hidden).unwrap();
    let generation: ImageGeneration = serde_json::from_value(serde_json::json!({
        "number":2, "toplevel":"/nix/store/image", "native_executor_ref":"/nix/store/executor",
        "state_version":"1", "boot_artifact_contract":"/nix/store/contract",
        "boot_provider_state": {"schema":"aos.systemd.boot-generation-state/v1",
            "evidence":{"installed-entry":"EFI/Linux/gen2+3.efi", "uki-source-path":"candidates/2/candidate.efi", "retired":true}}
    })).unwrap();
    fs::write(installed.join("foreign.efi"), b"foreign payload").unwrap();
    assert!(retired_payload_is_absent(&boot, &profile, &generation).unwrap());

    let counted = installed.join("gen2+0-3.efi");
    fs::write(&counted, b"owned payload").unwrap();
    assert!(!retired_payload_is_absent(&boot, &profile, &generation).unwrap());
    fs::remove_file(&counted).unwrap();
    let sidecar = installed.join("gen2+0-3.efi.measurement.sig");
    fs::write(&sidecar, b"owned measurement").unwrap();
    assert!(!retired_payload_is_absent(&boot, &profile, &generation).unwrap());
    fs::remove_file(&sidecar).unwrap();
    let staged = hidden.join("candidate.efi");
    fs::write(&staged, b"retained authenticated source").unwrap();
    assert!(!retired_payload_is_absent(&boot, &profile, &generation).unwrap());
    fs::remove_file(&staged).unwrap();
    let hidden_sidecar = hidden.join("candidate.efi.measurement");
    fs::write(&hidden_sidecar, b"staged measurement").unwrap();
    assert!(!retired_payload_is_absent(&boot, &profile, &generation).unwrap());
    fs::remove_file(&hidden_sidecar).unwrap();

    assert!(retired_payload_is_absent(&boot, &profile, &generation).unwrap());
    assert_eq!(
        fs::read(installed.join("foreign.efi")).unwrap(),
        b"foreign payload"
    );
}

#[test]
fn write_atomic_removes_temporary_file_when_rename_fails() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let blocking_directory = dir.path().join("kernel.efi");
    fs::create_dir(&blocking_directory)?;

    assert!(write_atomic(&blocking_directory, b"payload").is_err());

    let mut leftovers = Vec::new();
    for entry in fs::read_dir(dir.path())? {
        let name = entry?.file_name();
        if name != "kernel.efi" {
            leftovers.push(name);
        }
    }
    assert!(
        leftovers.is_empty(),
        "failed write_atomic leaked temporary files: {leftovers:?}"
    );

    let target = dir.path().join("ok.efi");
    write_atomic(&target, b"good payload")?;
    assert_eq!(fs::read(&target)?, b"good payload");
    Ok(())
}
