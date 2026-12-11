//! Unit tests for image staging authority, artifact verification, and candidate publication.

use std::fs;

use aos_boot_identity::BootSlot;
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::image_profile::{candidate_path, private_directory};
use crate::recovery::RecoveryEntry;

use super::artifacts::{
    PreparedRecovery, artifact_path, prepare_recovery, read_candidate_boot_identity, verify_path,
};
use super::authority::{slot_occupied, validate_candidate_metadata};
use super::block_io::verify_range;
use super::commit::publish_candidate;

#[test]
fn repeated_candidate_identity_reads_preserve_the_complete_pe_artifact() {
    let temporary = tempfile::tempdir().unwrap();
    let path = temporary.path().join("candidate.efi");
    let root_hash = "0123456789abcdef".repeat(4);
    let cmdline = format!(
        "root=/dev/mapper/root ro systemd.verity=yes \
         systemd.verity_root_data=/dev/disk/by-partlabel/root-b \
         systemd.verity_root_hash=/dev/disk/by-partlabel/root-b-hash \
         roothash={root_hash} rd.luks=0"
    );

    // Preserve the PE optional header, padding and opaque certificate tail,
    // not just the section bytes needed to parse the boot identity.
    let mut original = vec![0_u8; 1024];
    original[..2].copy_from_slice(b"MZ");
    original[60..64].copy_from_slice(&128_u32.to_le_bytes());
    original[128..132].copy_from_slice(b"PE\0\0");
    original[132..134].copy_from_slice(&0x8664_u16.to_le_bytes());
    original[134..136].copy_from_slice(&1_u16.to_le_bytes());
    original[148..150].copy_from_slice(&240_u16.to_le_bytes());
    original[152..154].copy_from_slice(&0x20b_u16.to_le_bytes());
    original[260..264].copy_from_slice(&16_u32.to_le_bytes());
    original[296..300].copy_from_slice(&1024_u32.to_le_bytes());
    original[300..304].copy_from_slice(&4104_u32.to_le_bytes());
    original[392..400].copy_from_slice(b".cmdline");
    original[400..404].copy_from_slice(&(cmdline.len() as u32 + 1).to_le_bytes());
    original[408..412].copy_from_slice(&512_u32.to_le_bytes());
    original[412..416].copy_from_slice(&512_u32.to_le_bytes());
    original[512..512 + cmdline.len()].copy_from_slice(cmdline.as_bytes());
    original.extend_from_slice(&4104_u32.to_le_bytes());
    original.extend_from_slice(&0x0200_u16.to_le_bytes());
    original.extend_from_slice(&2_u16.to_le_bytes());
    original.extend((0..4096).map(|index| (index % 251) as u8));
    fs::write(&path, &original).unwrap();
    let digest = format!("sha256:{}", hex::encode(Sha256::digest(&original)));

    // Preflight and stage both inspect the same authenticated artifact.
    for _ in 0..2 {
        verify_path(&path, original.len() as u64, &digest).unwrap();
        let identity = read_candidate_boot_identity(&path).unwrap();
        assert_eq!(identity.slot, BootSlot::B);
        assert_eq!(identity.root_hash, root_hash);
        verify_path(&path, original.len() as u64, &digest).unwrap();
        assert_eq!(fs::read(&path).unwrap(), original);
    }

    // The provider still rejects a syntactically valid PE with a bad
    // native boot identity; shared reader tests cover PE/text bounds.
    original[512] = b'X';
    fs::write(&path, &original).unwrap();
    assert!(read_candidate_boot_identity(&path).is_err());
    assert_eq!(fs::read(&path).unwrap(), original);
}

#[test]
fn candidate_metadata_uses_the_immutable_store_before_overlay_mounting() {
    let image = tempfile::tempdir().unwrap();
    let toplevel = "/nix/store/00000000000000000000000000000000-aos-system-toplevel";
    let candidate = json!({
        "toplevel": toplevel,
        "package_name": "aos",
        "version": "2.0.0",
        "state_version": "1",
        "native_executor_ref": "/nix/store/00000000000000000000000000000000-runtime",
        "boot_artifact_contract": "/nix/store/00000000000000000000000000000000-boot",
        "evaluation_descriptor": "/nix/store/00000000000000000000000000000000-descriptor",
        "module_library": {"store_path": "/nix/store/00000000000000000000000000000000-modules"}
    });
    let metadata = image
        .path()
        .join("usr/lib/aos")
        .join(toplevel.trim_start_matches('/'))
        .join("meta");
    fs::create_dir_all(&metadata).unwrap();
    fs::create_dir(image.path().join("nix")).unwrap();
    std::os::unix::fs::symlink(toplevel, image.path().join("usr/lib/aos/toplevel")).unwrap();

    let fields = [
        ("package-name", "package_name"),
        ("version", "version"),
        ("state-version", "state_version"),
        ("native-executor-ref", "native_executor_ref"),
        ("boot-artifact-contract", "boot_artifact_contract"),
        ("evaluation-descriptor", "evaluation_descriptor"),
    ];
    for (file, field) in fields {
        fs::write(
            metadata.join(file),
            format!("{}\n", candidate[field].as_str().unwrap()),
        )
        .unwrap();
    }
    fs::write(
        metadata.join("module-library.json"),
        serde_json::to_vec(&candidate["module_library"]).unwrap(),
    )
    .unwrap();

    assert!(!image.path().join("nix/store").exists());
    validate_candidate_metadata(image.path(), &candidate).unwrap();

    // A mounted runtime view must not substitute for the candidate's lower.
    let runtime_metadata = image
        .path()
        .join(toplevel.trim_start_matches('/'))
        .join("meta");
    fs::create_dir_all(&runtime_metadata).unwrap();
    fs::write(runtime_metadata.join("version"), "another-image\n").unwrap();
    validate_candidate_metadata(image.path(), &candidate).unwrap();

    for (_, field) in fields {
        let mut changed = candidate.clone();
        changed[field] = json!("another-image");
        let error = validate_candidate_metadata(image.path(), &changed).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("candidate root metadata differs")
        );
    }
    let mut changed = candidate.clone();
    changed["module_library"] = json!({"store_path": "another-library"});
    assert!(validate_candidate_metadata(image.path(), &changed).is_err());

    fs::remove_file(metadata.join("version")).unwrap();
    let error = validate_candidate_metadata(image.path(), &candidate).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("reading candidate root metadata")
    );
}

#[test]
fn canonical_artifact_paths_select_exact_payloads_and_reject_escapes() {
    let temp = tempfile::tempdir().unwrap();
    fs::create_dir(temp.path().join("efi")).unwrap();
    let expected = temp.path().join("efi/uki-b.efi");
    fs::write(&expected, b"signed target slot UKI").unwrap();

    assert_eq!(
        artifact_path(temp.path(), &json!({"path":"efi/uki-b.efi"})).unwrap(),
        expected
    );
    for path in [
        "../outside",
        "/outside",
        "efi//uki-b.efi",
        "efi/./uki-b.efi",
        "efi/../uki-b.efi",
    ] {
        assert!(artifact_path(temp.path(), &json!({"path":path})).is_err());
    }
    assert!(artifact_path(temp.path(), &json!({})).is_err());

    let outside = tempfile::tempdir().unwrap();
    fs::write(outside.path().join("uki.efi"), b"foreign payload").unwrap();
    std::os::unix::fs::symlink(outside.path(), temp.path().join("alias")).unwrap();
    assert!(artifact_path(temp.path(), &json!({"path":"alias/uki.efi"})).is_err());
    std::os::unix::fs::symlink(&expected, temp.path().join("alias.efi")).unwrap();
    assert!(artifact_path(temp.path(), &json!({"path":"alias.efi"})).is_err());
}

#[test]
fn staging_rejects_retained_slot_before_writing() {
    let retained = [json!({"boot_provider_state":{"evidence":{"slot":"B"}}})];
    assert!(slot_occupied(&retained, "b").unwrap());
    assert!(!slot_occupied(&retained, "a").unwrap());
    assert!(slot_occupied(&[json!({})], "b").is_err());
    let retired = [json!({"boot_provider_state":{"evidence":{"slot":"B","retired":true}}})];
    assert!(!slot_occupied(&retired, "b").unwrap());
}

#[test]
fn third_stage_requires_explicit_retirement_of_the_original_slot() {
    let mut generations = vec![json!({"number":1,"boot_provider_state":{"evidence":{"slot":"A"}}})];
    assert!(!slot_occupied(&generations, "b").unwrap());
    generations.push(json!({"number":2,"boot_provider_state":{"evidence":{"slot":"B"}}}));
    assert!(slot_occupied(&generations, "a").unwrap());
    generations[0]["boot_provider_state"]["evidence"]["retired"] = json!(true);
    assert!(!slot_occupied(&generations, "a").unwrap());
    generations.push(json!({"number":3,"boot_provider_state":{"evidence":{"slot":"A"}}}));
    assert!(slot_occupied(&generations, "b").unwrap());
}

#[test]
fn authenticated_component_bounds_and_digest_are_enforced() {
    let temp = tempfile::tempdir().unwrap();
    let input = temp.path().join("raw");
    fs::write(&input, b"abcdefghijkl").unwrap();
    let expected_digest = hex::encode(Sha256::digest(b"defg"));

    verify_range(&input, 3, 4, 1, &expected_digest).unwrap();
    verify_range(&input, 3, 4, 1, &format!("sha256:{expected_digest}")).unwrap();
    assert!(verify_range(&input, 3, 3, 1, &expected_digest).is_err());
    assert!(verify_range(&input, 11, 4, 1, &expected_digest).is_err());
    assert!(verify_range(&input, 0, 4, 0, &expected_digest).is_err());

    let component = temp.path().join("component");
    fs::write(&component, b"defg").unwrap();
    let error = verify_path(&component, 3, &expected_digest)
        .unwrap_err()
        .to_string();
    assert!(error.contains(&component.display().to_string()));
    assert!(error.contains("expected 3 bytes"));
    assert!(error.contains("found 4"));
}

#[test]
fn publication_retains_private_sources_outside_the_esp() {
    let temp = tempfile::tempdir().unwrap();
    let source = temp.path().join("uki");
    fs::write(&source, b"pinned artifact").unwrap();
    let profile = temp.path().join("profile");
    fs::create_dir(&profile).unwrap();
    publish_candidate(&profile, 2, &source, Some((&source, &source)), None).unwrap();
    let hidden = profile.join(candidate_path(2).unwrap());
    assert_eq!(fs::read(&hidden).unwrap(), b"pinned artifact");
    assert!(!temp.path().join("EFI/Linux").exists());
}

#[test]
fn recovery_pair_is_optional_but_cannot_be_partial() {
    let temp = tempfile::tempdir().unwrap();
    let empty = json!({});
    assert!(
        prepare_recovery(&empty, temp.path(), "b", "1.0.0", 2)
            .unwrap()
            .is_none()
    );

    for partial in [json!({"recovery_a":{}}), json!({"recovery_b":{}})] {
        let error = prepare_recovery(&partial, temp.path(), "b", "1.0.0", 2)
            .err()
            .unwrap();
        assert!(error.to_string().contains("incomplete recovery pair"));
    }
}

#[test]
fn interrupted_private_recovery_pair_replays_without_esp_publication() {
    let temp = tempfile::tempdir().unwrap();
    let normal = temp.path().join("normal");
    let recovery_uki = temp.path().join("recovery-source");
    let recovery_entry = temp.path().join("recovery-entry");
    fs::write(&normal, b"signed normal").unwrap();
    fs::write(&recovery_uki, b"signed recovery").unwrap();
    let evidence = RecoveryEntry {
        copy: "B".to_string(),
        uki_path: "EFI/AOS/recovery-b.efi".to_string(),
        entry_path: "loader/entries/recovery-b.conf".to_string(),
        source_path: "candidates/2/recovery-b.efi".to_string(),
        sha256: hex::encode(Sha256::digest(b"signed recovery")),
        byte_size: 15,
        release: "1.0.0".to_string(),
        recovery_abi: 1,
    };
    let entry_bytes = evidence.entry_bytes().unwrap();
    fs::write(&recovery_entry, &entry_bytes).unwrap();
    let recovery = PreparedRecovery {
        evidence,
        uki: recovery_uki,
        entry: recovery_entry,
    };
    let candidates = private_directory(temp.path(), "candidates").unwrap();
    let generation = private_directory(&candidates, "2").unwrap();
    fs::write(generation.join(".recovery-b.efi.tmp"), b"partial").unwrap();
    fs::write(generation.join(".recovery-b.conf.tmp"), b"partial entry").unwrap();

    for _ in 0..2 {
        publish_candidate(
            temp.path(),
            2,
            &normal,
            Some((&normal, &normal)),
            Some(&recovery),
        )
        .unwrap();
    }

    assert_eq!(
        fs::read(generation.join("recovery-b.efi")).unwrap(),
        b"signed recovery"
    );
    assert_eq!(
        fs::read(generation.join("recovery-b.conf")).unwrap(),
        entry_bytes
    );
    assert_eq!(
        fs::read(generation.join("candidate.efi")).unwrap(),
        b"signed normal"
    );
    assert!(!generation.join(".recovery-b.efi.tmp").exists());
    assert!(!generation.join(".recovery-b.conf.tmp").exists());
    assert!(!temp.path().join("EFI").exists());
}

#[test]
fn interrupted_profile_publication_replays_identical_signed_artifacts() {
    let temp = tempfile::tempdir().unwrap();
    let source = temp.path().join("uki");
    fs::write(&source, b"signed candidate").unwrap();
    let candidates = private_directory(temp.path(), "candidates").unwrap();
    let generation = private_directory(&candidates, "2").unwrap();
    fs::write(generation.join(".candidate.efi.tmp"), b"partial").unwrap();

    publish_candidate(temp.path(), 2, &source, Some((&source, &source)), None).unwrap();
    publish_candidate(temp.path(), 2, &source, Some((&source, &source)), None).unwrap();

    for name in [
        "candidate.efi",
        "candidate.efi.measurement",
        "candidate.efi.measurement.sig",
    ] {
        assert_eq!(
            fs::read(generation.join(name)).unwrap(),
            b"signed candidate"
        );
    }
    assert!(!generation.join(".candidate.efi.tmp").exists());
    assert!(!temp.path().join("EFI").exists());
}
