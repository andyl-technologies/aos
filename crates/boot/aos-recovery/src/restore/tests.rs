//! Tests for offline recovery bundle verification, slot writes, and ESP publication.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use aos_boot_identity::BootSlot;

use super::bundle_verify::{extract_uki_section, parse_manifest_projection, project_manifest};
use super::esp_publish::{
    CleanupBoundary, PublicationBoundary, classify_uki_slot_from_pe,
    cleanup_disabled_slot_ukis_with, disarm_slot_ukis_with, publish_boot_artifacts_with,
};
use super::slot_write::{StorageBoundary, write_slot_storage_with};
use super::{BUNDLE_DIR, Component, RestoreError, slot_suffix};

const NATIVE_OS_RELEASE: &str = "ID=aos\nAOS_PLATFORM=x86_64-linux\nAOS_RECOVERY_ABI=1\n";

const BUNDLE_COMPONENTS: [(&str, &str); 10] = [
    ("root-image", "root.img"),
    ("root-verity", "root.verity"),
    ("root-hash", "root.roothash"),
    ("normal-uki-a", "uki-a.efi"),
    ("normal-uki-b", "uki-b.efi"),
    ("recovery-uki-a", "recovery-a.efi"),
    ("recovery-uki-b", "recovery-b.efi"),
    ("recovery-entry-a", "recovery-a.conf"),
    ("recovery-entry-b", "recovery-b.conf"),
    ("image-metadata", "image-info.json"),
];

fn native_projection(header: &str) -> String {
    let components = BUNDLE_COMPONENTS
        .map(|(id, path)| format!("{id}\t{path}\t1\t{}", "a".repeat(64)))
        .join("\n");
    format!("{header}\n{components}\n")
}

fn minimal_pe_uki(cmdline: &str, osrel: &str) -> Vec<u8> {
    let mut image = vec![0_u8; 2048];
    image[..2].copy_from_slice(b"MZ");
    image[60..64].copy_from_slice(&64_u32.to_le_bytes());
    image[64..68].copy_from_slice(b"PE\0\0");
    image[68..70].copy_from_slice(&0x8664_u16.to_le_bytes());
    image[70..72].copy_from_slice(&2_u16.to_le_bytes());
    // Two section headers starting at offset 88 (64 + 24, optional header = 0).
    let sections = [
        (b".cmdline", 512_u32, cmdline.as_bytes()),
        (b".osrel\0\0", 1024_u32, osrel.as_bytes()),
    ];
    for (index, (name, raw_offset, payload)) in sections.into_iter().enumerate() {
        let header = 88 + index * 40;
        image[header..header + 8].copy_from_slice(name);
        image[header + 8..header + 12].copy_from_slice(&(payload.len() as u32 + 1).to_le_bytes());
        image[header + 16..header + 20].copy_from_slice(&512_u32.to_le_bytes());
        image[header + 20..header + 24].copy_from_slice(&raw_offset.to_le_bytes());
        image[raw_offset as usize..raw_offset as usize + payload.len()].copy_from_slice(payload);
    }
    image
}

#[test]
fn pe_reader_extracts_uki_sections_and_classifies_slot_in_process() {
    let root = temporary_root("pe-reader");
    fs::create_dir_all(&root).unwrap();
    let uki = root.join("slot-b.efi");
    let root_hash = "0123456789abcdef".repeat(4);
    let cmdline = format!(
        "root=/dev/mapper/root ro systemd.verity=yes \
         systemd.verity_root_data=/dev/disk/by-partlabel/root-b \
         systemd.verity_root_hash=/dev/disk/by-partlabel/root-b-hash \
         roothash={root_hash} rd.luks=0"
    );
    let osrel = "AOS_RELEASE_ID=2026.01\n";
    fs::write(&uki, minimal_pe_uki(&cmdline, osrel)).unwrap();

    assert_eq!(
        extract_uki_section(&uki, "cmdline", "normal-uki-b").unwrap(),
        cmdline
    );
    assert_eq!(
        extract_uki_section(&uki, "osrel", "normal-uki-b").unwrap(),
        osrel
    );
    assert_eq!(classify_uki_slot_from_pe(&uki).unwrap(), BootSlot::B);
    fs::remove_dir_all(&root).unwrap();
}

#[test]
fn native_manifest_projection_matches_recovery_identity_without_module_abi() {
    let text = native_projection("release-1\tx86_64\tx86_64-linux\t1");
    let (release, components) =
        parse_manifest_projection(&text, NATIVE_OS_RELEASE, "x86_64").unwrap();

    assert_eq!(release, "release-1");
    assert_eq!(components.len(), 10);
    assert_eq!(
        components["root-image"].path,
        Path::new(BUNDLE_DIR).join("root.img")
    );
}

#[test]
fn native_manifest_projection_requires_exact_header_columns() {
    for header in [
        "release-1\tx86_64\tx86_64-linux",
        "release-1\tx86_64\tx86_64-linux\t7\t1",
    ] {
        assert!(
            parse_manifest_projection(&native_projection(header), NATIVE_OS_RELEASE, "x86_64")
                .is_err()
        );
    }
}

#[test]
fn native_manifest_projection_preserves_platform_architecture_and_recovery_abi() {
    for header in [
        "release-1\taarch64\tx86_64-linux\t1",
        "release-1\tx86_64\taarch64-linux\t1",
        "release-1\tx86_64\tx86_64-linux\t2",
    ] {
        assert!(
            parse_manifest_projection(&native_projection(header), NATIVE_OS_RELEASE, "x86_64")
                .is_err()
        );
    }
}

#[test]
#[ignore = "requires AOS_RECOVERY_TEST_JQ selecting the source-built jq executable"]
fn native_manifest_filter_accepts_current_producer_and_rejects_legacy_or_malformed_abi() {
    let jq = PathBuf::from(std::env::var_os("AOS_RECOVERY_TEST_JQ").expect("select AOS-built jq"));
    assert!(jq.is_absolute());
    let root = temporary_root("native-manifest");
    fs::create_dir_all(&root).unwrap();
    let manifest = root.join("recovery-bundle.json");
    let components = BUNDLE_COMPONENTS
        .map(|(id, path)| {
            format!(
                r#"{{"id":"{id}","path":"{path}","byte_size":1,"sha256":"{}"}}"#,
                "a".repeat(64)
            )
        })
        .join(",");
    let document = format!(
        r#"{{"schema":"aos.recovery-bundle/v1","release":"release-1","architecture":"x86_64","platform":"x86_64-linux","recovery_abi":1,"components":[{components}]}}"#
    );
    fs::write(&manifest, &document).unwrap();

    let projection = project_manifest(&jq, &manifest).unwrap();
    let (release, records) =
        parse_manifest_projection(&projection, NATIVE_OS_RELEASE, "x86_64").unwrap();
    assert_eq!(release, "release-1");
    assert_eq!(records.len(), 10);
    assert_eq!(
        projection.lines().next().unwrap(),
        "release-1\tx86_64\tx86_64-linux\t1"
    );

    let legacy = document.replacen("{", r#"{"module_abi":7,"#, 1);
    for rejected in [legacy, document.replace(r#""recovery_abi":1,"#, "")] {
        fs::write(&manifest, rejected).unwrap();
        assert!(project_manifest(&jq, &manifest).is_err());
    }
    for value in ["0", "-1", "1.5", r#""1""#, "null"] {
        fs::write(
            &manifest,
            document.replace(r#""recovery_abi":1"#, &format!(r#""recovery_abi":{value}"#)),
        )
        .unwrap();
        assert!(project_manifest(&jq, &manifest).is_err());
    }
    fs::remove_dir_all(root).unwrap();
}

fn temporary_root(label: &str) -> PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!(
        "aos-recovery-{label}-{}-{nonce}",
        std::process::id()
    ))
}

fn component(root: &Path, id: &str, bytes: &[u8]) -> Component {
    let path = root.join(id);
    fs::write(&path, bytes).unwrap();
    Component {
        path,
        byte_size: bytes.len() as u64,
        sha256: test_digest(bytes),
    }
}

fn test_digest(bytes: &[u8]) -> String {
    format!("{bytes:02x?}")
}

fn verify_test_artifact(component: &Component, destination: &Path) -> Result<(), RestoreError> {
    let bytes = fs::read(destination)?;
    if bytes.len() as u64 != component.byte_size || test_digest(&bytes) != component.sha256 {
        return Err(RestoreError::Destination(
            "test artifact failed read-back verification".into(),
        ));
    }
    Ok(())
}

#[test]
fn recovery_esp_transaction_replays_every_cut_in_both_directions() {
    let boundaries = [
        PublicationBoundary::Staged,
        PublicationBoundary::RecoveryPublished,
        PublicationBoundary::EntryPublished,
        PublicationBoundary::NormalPublished,
    ];
    for slot in [BootSlot::A, BootSlot::B] {
        for boundary in boundaries {
            let root = temporary_root(&format!("{:?}-{boundary:?}", slot));
            let source = root.join("source");
            let esp = root.join("esp");
            fs::create_dir_all(&source).unwrap();
            fs::create_dir_all(esp.join("EFI/Linux")).unwrap();
            fs::create_dir_all(esp.join("EFI/AOS")).unwrap();
            let suffix = slot_suffix(slot);
            let opposite = match slot {
                BootSlot::A => BootSlot::B,
                BootSlot::B => BootSlot::A,
            };
            let opposite_suffix = slot_suffix(opposite);
            let old_target = esp.join(format!("EFI/Linux/old-target-{suffix}.efi"));
            let old_opposite = esp.join(format!("EFI/Linux/old-opposite-{opposite_suffix}.efi"));
            let opposite_recovery = esp.join(format!("EFI/AOS/recovery-{opposite_suffix}.efi"));
            fs::write(&old_target, b"old target normal").unwrap();
            fs::write(&old_opposite, b"old opposite normal").unwrap();
            fs::write(&opposite_recovery, b"opposite recovery").unwrap();
            let mut components = BTreeMap::new();
            components.insert(
                format!("recovery-uki-{suffix}"),
                component(&source, "recovery.efi", b"recovery bytes"),
            );
            components.insert(
                format!("recovery-entry-{suffix}"),
                component(&source, "recovery.conf", b"entry bytes"),
            );
            components.insert(
                format!("normal-uki-{suffix}"),
                component(&source, "normal.efi", b"normal bytes"),
            );

            disarm_slot_ukis_with(slot, &esp, |candidate| {
                if candidate.file_name() == old_target.file_name() {
                    Ok(slot)
                } else {
                    Ok(opposite)
                }
            })
            .unwrap();
            assert!(!old_target.exists());
            assert_eq!(fs::read(&old_opposite).unwrap(), b"old opposite normal");

            let interrupted = publish_boot_artifacts_with(
                slot,
                "test-release",
                &components,
                &esp,
                verify_test_artifact,
                |found| {
                    if found == boundary {
                        Err(RestoreError::Destination("injected cut".into()))
                    } else {
                        Ok(())
                    }
                },
            );
            assert!(interrupted.is_err());
            publish_boot_artifacts_with(
                slot,
                "test-release",
                &components,
                &esp,
                verify_test_artifact,
                |_| Ok(()),
            )
            .unwrap();

            let cleanup_cut = cleanup_disabled_slot_ukis_with(slot, &esp, |found| {
                if found == CleanupBoundary::Removed(1) {
                    Err(RestoreError::Destination("injected cleanup cut".into()))
                } else {
                    Ok(())
                }
            });
            assert!(cleanup_cut.is_err());
            cleanup_disabled_slot_ukis_with(slot, &esp, |_| Ok(())).unwrap();

            assert_eq!(
                fs::read(esp.join(format!("EFI/AOS/recovery-{suffix}.efi"))).unwrap(),
                b"recovery bytes"
            );
            assert_eq!(
                fs::read(esp.join(format!("loader/entries/recovery-{suffix}.conf"))).unwrap(),
                b"entry bytes"
            );
            assert_eq!(
                fs::read(esp.join(format!(
                    "EFI/Linux/aos-restored-test-release-slot-{suffix}+3.efi"
                )))
                .unwrap(),
                b"normal bytes"
            );
            assert!(
                fs::read_dir(esp.join("EFI/.aos-staging"))
                    .unwrap()
                    .next()
                    .is_none()
            );
            assert_eq!(fs::read(&old_opposite).unwrap(), b"old opposite normal");
            assert_eq!(fs::read(&opposite_recovery).unwrap(), b"opposite recovery");
            fs::remove_dir_all(&root).unwrap();
        }
    }
}

#[test]
fn recovery_storage_transaction_replays_every_cut_in_both_directions() {
    for slot in [BootSlot::A, BootSlot::B] {
        for boundary in [StorageBoundary::RootWritten, StorageBoundary::VerityWritten] {
            let root = temporary_root(&format!("storage-{:?}-{boundary:?}", slot));
            let source = root.join("source");
            fs::create_dir_all(&source).unwrap();
            let root_destination = root.join("target-root");
            let hash_destination = root.join("target-hash");
            let opposite_root = root.join("opposite-root");
            fs::write(&root_destination, b"old root").unwrap();
            fs::write(&hash_destination, b"old hash").unwrap();
            fs::write(&opposite_root, b"opposite root").unwrap();
            let mut components = BTreeMap::new();
            components.insert(
                "root-image".into(),
                component(&source, "root.img", b"new root bytes"),
            );
            components.insert(
                "root-verity".into(),
                component(&source, "root.verity", b"new hash bytes"),
            );
            let writer = |component: &Component, destination: &Path| {
                fs::copy(&component.path, destination)?;
                verify_test_artifact(component, destination)
            };

            let interrupted = write_slot_storage_with(
                &components,
                &root_destination,
                &hash_destination,
                writer,
                |found| {
                    if found == boundary {
                        Err(RestoreError::Destination("injected storage cut".into()))
                    } else {
                        Ok(())
                    }
                },
            );
            assert!(interrupted.is_err());
            write_slot_storage_with(
                &components,
                &root_destination,
                &hash_destination,
                writer,
                |_| Ok(()),
            )
            .unwrap();
            assert_eq!(fs::read(&root_destination).unwrap(), b"new root bytes");
            assert_eq!(fs::read(&hash_destination).unwrap(), b"new hash bytes");
            assert_eq!(fs::read(&opposite_root).unwrap(), b"opposite root");
            fs::remove_dir_all(&root).unwrap();
        }
    }
}

#[test]
fn changed_media_is_rejected_before_esp_publication() {
    let root = temporary_root("changed-media");
    let source = root.join("source");
    let esp = root.join("esp");
    fs::create_dir_all(&source).unwrap();
    fs::create_dir_all(&esp).unwrap();
    let mut components = BTreeMap::new();
    components.insert(
        "recovery-uki-a".into(),
        component(&source, "recovery.efi", b"authenticated recovery"),
    );
    components.insert(
        "recovery-entry-a".into(),
        component(&source, "recovery.conf", b"authenticated entry"),
    );
    components.insert(
        "normal-uki-a".into(),
        component(&source, "normal.efi", b"authenticated normal"),
    );
    let recovery_source = components.get("recovery-uki-a").unwrap().path.clone();
    fs::write(recovery_source, b"changed after authorization").unwrap();

    let result = publish_boot_artifacts_with(
        BootSlot::A,
        "test-release",
        &components,
        &esp,
        verify_test_artifact,
        |_| Ok(()),
    );
    assert!(result.is_err());
    assert!(!esp.join("EFI/AOS/recovery-a.efi").exists());
    assert!(!esp.join("loader/entries/recovery-a.conf").exists());
    assert!(
        !esp.join("EFI/Linux/aos-restored-test-release-slot-a+3.efi")
            .exists()
    );
    fs::remove_dir_all(&root).unwrap();
}
