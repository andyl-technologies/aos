//! Unit tests for no-follow unsigned image assembly capture.

use std::fs;

use serde_json::json;

use super::*;

fn fixture(schema_version: &str) -> Result<tempfile::TempDir> {
    let temporary = tempfile::tempdir()?;
    for relative in [
        "inputs/systemd-boot.efi",
        "inputs/firmware-enrollment.tar",
        "inputs/initrd.img",
        "inputs/recovery-initrd-a.img",
        "inputs/recovery-initrd-b.img",
        "inputs/recovery-os-release-a",
        "inputs/recovery-os-release-b",
        "inputs/vmlinuz",
        "inputs/kernel.config",
        "trust/module-signing.crt",
        "inputs/os-release",
        "trust/pcr-public.pem",
        "inputs/root.img",
        "trust/secure-boot-db.crt",
        "inputs/uki-stub.efi",
        "inputs/root.roothash",
        "inputs/root.verity",
    ] {
        let path = temporary.path().join(relative);
        fs::create_dir_all(path.parent().context("fixture path has no parent")?)?;
        fs::write(path, relative.as_bytes())?;
    }
    let recipe = json!({
        "schema_version": schema_version,
        "release": "2026.9.0",
        "platform": "x86_64-linux",
        "system_variant": "production",
        "kernel_release": "6.18.33",
        "recovery_abi": 1,
        "sbat_generation": 1,
        "sbat":{"component":"aos","vendor":"Andyl Inc.","package":"aos","url":"https://aos.dev"},
        "command_lines": {"slot_a":"root=a","slot_b":"root=b","recovery":"recovery=1"},
        "signer_roles": {"secure_boot":"secure-boot-release","module":"module-release","pcr":"pcr-release"},
        "layout": {
          "sector_size":512,"alignment_sectors":2048,"esp_start_sector":2048,
          "esp_size_mib":384,"root_partition_mib":1024,"verity_partition_mib":16,
          "root_filesystem_type":"erofs","root_filesystem_uuid":"bdfb6fc9-0000-4000-8000-000000000001",
          "root_filesystem_label":"aos-root","erofs_compression_level":19,"esp_extra_free_mib":0,
          "verity_uuid":"00000000-0000-4000-8000-000000000007",
          "verity_salt":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
          "disk_guid":"00000000-0000-4000-8000-000000000001",
          "partition_type_guids":{"esp":"C12A7328-F81F-11D2-BA4B-00A0C93EC93B","root":"4F68BCE3-E8CD-4DB1-96E7-FBCAF984B709","verity":"2C7357ED-EBD2-46D9-AEC1-23D437EC2BF5"},
          "partition_guids":{"esp":"00000000-0000-0000-0000-000000000002","root_a":"00000000-0000-0000-0000-000000000003","root_a_hash":"00000000-0000-0000-0000-000000000004","root_b":"00000000-0000-0000-0000-000000000005","root_b_hash":"00000000-0000-0000-0000-000000000006"},
          "fat_volume_id":"ABCDEF01","efi_filenames":{"fallback":"BOOTX64.EFI","systemd_boot":"systemd-bootx64.efi","normal_uki":"aos-generation-0000000001+3.efi"}
        },
        "budgets":{"root_mib":512,"initrd_mib":128,"uki_mib":160,"download_mib":640},
        "tools": {"ukify":{"executable":"/nix/store/00000000000000000000000000000000-systemd/bin/ukify","environment":{}}}
    });
    fs::write(
        temporary.path().join("assembly-recipe.json"),
        canonical::to_vec(&recipe)?,
    )?;
    write_initrd_contract(&temporary, "initrd")?;
    write_native_deployment(&temporary, "initrd")?;
    write_native_deployment(&temporary, "host")?;
    Ok(temporary)
}

fn write_native_deployment(temporary: &tempfile::TempDir, stage: &str) -> Result<()> {
    let directory = temporary.path().join(format!("inputs/{stage}-deployment"));
    fs::create_dir_all(&directory)?;
    let scope = if stage == "host" {
        json!(["profile", "system"])
    } else {
        json!(["fixture", "initrd"])
    };
    let packages = json!({"system":"x86_64-linux","artifacts":[],"modules":[]});
    let library = "/nix/store/00000000000000000000000000000000-library/default.nix";
    let transaction = json!({"schema":"aos.package.transaction","scope":scope,"system":"x86_64-linux",
        "artifacts":[],"inputs":["/nix/store/00000000000000000000000000000000-library"],"packages":[],"retire":[],
        "graph":{"schema":"aos.activation.graph","nodes":{},"order":[]}});
    let mut evaluation = json!({"schema":"aos.package.evaluation-input","library":library,
        "libraryNarHash":format!("sha256:{}", "a".repeat(64)),"scope":scope,"packages":packages,
        "moduleEnvelopes":{},"packageEnvelopes":{},"configuration":[]});
    if stage == "host" {
        evaluation["osRelease"] = json!({"name":"fixture","version":"1.0.0"});
    }
    let admission = canonical::to_vec(
        &json!({"schema":"aos.package.admission","roots":[{"storePath":"/nix/store/00000000000000000000000000000000-library","narHash":format!("sha256:{}", "a".repeat(64)),"narSize":1,"references":[]}]}),
    )?;
    fs::write(
        directory.join("admission-sha256"),
        Sha256Digest::of_bytes(&admission).to_string(),
    )?;
    fs::write(directory.join("admission.json"), admission)?;
    for (name, value) in [
        ("transaction.json", transaction),
        ("packages.json", packages),
        ("evaluation.json", evaluation),
    ] {
        fs::write(directory.join(name), canonical::to_vec(&value)?)?;
    }
    if stage == "host" {
        fs::write(directory.join("installed.json"), b"[]")?;
    }
    Ok(())
}

fn write_initrd_contract(temporary: &tempfile::TempDir, available_stage: &str) -> Result<()> {
    let initrd = fs::read(temporary.path().join("inputs/initrd.img"))?;
    let contract = json!({
        "schema_version":"aos.boot.initrd-stage-contract/v1",
        "stage":"initrd",
        "platform":"x86_64-linux",
        "kernel_release":"6.18.33",
        "artifact":{
            "path":"initrd.img",
            "size_bytes":initrd.len(),
            "sha256":Sha256Digest::of_bytes(&initrd)
        },
        "dependency_roots":[
            {
                "kind":"kernel",
                "store_path":"/nix/store/00000000000000000000000000000000-kernel",
                "available_stage":"build"
            },
            {
                "kind":"runtime-package",
                "store_path":"/nix/store/11111111111111111111111111111111-runtime",
                "available_stage":available_stage
            },
            {
                "kind":"unit-configuration",
                "store_path":"/nix/store/22222222222222222222222222222222-units",
                "available_stage":"build"
            }
        ],
        "rendered_units":["aos-config-seed.service"],
        "rendered_networks":[],
        "load_modules":[],
        "masked_units":[],
        "handoff":{
            "to_stage":"host",
            "mechanism":"systemd-switch-root",
            "completion_target":"initrd-fs.target",
            "required_units":["aos-config-seed.service"],
            "preserved_mounts":[
                {"initrd_path":"/run","host_path":"/run"},
                {"initrd_path":"/sysroot/var","host_path":"/var"}
            ],
            "durable_state_roots":[{
                "initrd_path":"/sysroot/var/lib/profiles/system",
                "host_path":"/var/lib/profiles/system"
            }],
            "transferable_handles":false,
            "receiving_stage_reauthorizes":true,
            "receiving_stage_reacquires":true
        }
    });
    fs::write(
        temporary.path().join("inputs/initrd-stage-contract.json"),
        canonical::to_vec(&contract)?,
    )?;
    Ok(())
}

#[test]
fn captures_complete_public_only_assembly() -> Result<()> {
    let temporary = fixture(RECIPE_SCHEMA_V3)?;
    let assembly = capture_unsigned_assembly(temporary.path(), "release-2026.9.0", |_| {
        Ok(format!("sha256:{}", "a".repeat(64)))
    })?;
    assert_eq!(assembly.files.len(), 29);
    assert!(assembly.initrd_contract.is_some());
    assert_eq!(assembly.tools.len(), 1);
    Ok(())
}

#[test]
fn native_attachments_bind_the_current_archive_store_layout() -> Result<()> {
    use std::os::unix::fs::symlink;

    let temporary = fixture(RECIPE_SCHEMA_V3)?;
    let assembly = capture_unsigned_assembly(temporary.path(), "release-2026.9.0", |_| {
        Ok(format!("sha256:{}", "a".repeat(64)))
    })?;
    let initrd_tree = temporary.path().join("initrd-tree");
    let root_tree = temporary.path().join("root-tree");
    let host_store = root_tree.join("usr/lib/aos/nix/store");
    let host_bundle = "11111111111111111111111111111111-host-deployment";

    // Absolute runtime aliases must resolve against each archive's backing
    // store, without requiring a mounted /nix overlay or host store access.
    for (stage, tree, store, bundle, relative) in [
        (
            "initrd",
            &initrd_tree,
            "nix/store",
            "00000000000000000000000000000000-initrd-deployment",
            "lib/aos/initrd/deployment",
        ),
        (
            "host",
            &root_tree,
            "usr/lib/aos/nix/store",
            host_bundle,
            "usr/lib/aos/host/deployment",
        ),
    ] {
        let documents = tree.join(store).join(bundle);
        fs::create_dir_all(&documents)?;
        let alias = tree.join(relative);
        fs::create_dir_all(alias.parent().context("fixture bundle lacks parent")?)?;
        symlink(format!("/nix/store/{bundle}"), alias)?;
        for (_, filename) in crate::assembly::native_deployment_files(stage) {
            fs::copy(
                temporary
                    .path()
                    .join(format!("inputs/{stage}-deployment/{filename}")),
                documents.join(filename),
            )?;
        }
    }

    let verify = || -> Result<()> {
        let captured_inputs = tempfile::tempdir()?;
        crate::finalize::verify_native_deployment_attachments(
            temporary.path(),
            &assembly,
            captured_inputs.path(),
            &initrd_tree,
            &root_tree,
        )
    };
    verify()?;

    let evaluation = host_store.join(host_bundle).join("evaluation.json");
    let shared_evaluation = host_store.join("22222222222222222222222222222222-native-input");
    fs::hard_link(&evaluation, &shared_evaluation)?;
    verify()?;

    let original_evaluation = fs::read(&evaluation)?;
    fs::write(&shared_evaluation, b"changed embedded evaluation")?;
    assert!(
        verify().is_err(),
        "shared inodes must still bind exact bytes"
    );
    fs::write(&shared_evaluation, original_evaluation)?;

    let transaction = host_store.join(host_bundle).join("transaction.json");
    let original = fs::read(&transaction)?;
    fs::write(&transaction, b"changed embedded transaction")?;
    let error = verify().expect_err("changed host deployment must fail custody checks");
    assert!(
        error
            .to_string()
            .contains("differs from embedded deployment")
    );

    fs::write(&transaction, original)?;
    let relocated_store = root_tree.join("relocated-store");
    fs::rename(&host_store, &relocated_store)?;
    symlink(&relocated_store, &host_store)?;
    assert!(
        verify().is_err(),
        "linked backing-store parents must fail closed"
    );
    Ok(())
}

#[test]
fn captures_initrd_contract_and_exact_archive_binding() -> Result<()> {
    let temporary = fixture(RECIPE_SCHEMA_V3)?;
    let assembly = capture_unsigned_assembly(temporary.path(), "release-2026.9.0", |_| {
        Ok(format!("sha256:{}", "a".repeat(64)))
    })?;
    assert_eq!(assembly.schema_version, UNSIGNED_IMAGE_ASSEMBLY_V3);
    assert_eq!(assembly.files.len(), 29);
    assert!(assembly.initrd_contract.is_some());

    fs::write(
        temporary.path().join("inputs/initrd.img"),
        b"changed archive",
    )?;
    assert!(
        capture_unsigned_assembly(temporary.path(), "release-2026.9.0", |_| Ok(format!(
            "sha256:{}",
            "a".repeat(64)
        )))
        .is_err()
    );
    Ok(())
}

#[test]
fn rejects_cross_stage_native_transaction() -> Result<()> {
    let temporary = fixture(RECIPE_SCHEMA_V3)?;
    fs::copy(
        temporary
            .path()
            .join("inputs/host-deployment/transaction.json"),
        temporary
            .path()
            .join("inputs/initrd-deployment/transaction.json"),
    )?;
    let error = capture_unsigned_assembly(temporary.path(), "release-2026.9.0", |_| {
        Ok(format!("sha256:{}", "a".repeat(64)))
    })
    .expect_err("host transaction cannot replace initrd transaction");
    assert!(format!("{error:#}").contains("wrong stage scope"));
    Ok(())
}

#[test]
fn rejects_changed_native_admission_bytes() -> Result<()> {
    let temporary = fixture(RECIPE_SCHEMA_V3)?;
    fs::write(
        temporary
            .path()
            .join("inputs/host-deployment/admission.json"),
        b"{}",
    )?;
    capture_unsigned_assembly(temporary.path(), "release-2026.9.0", |_| {
        Ok(format!("sha256:{}", "a".repeat(64)))
    })
    .expect_err("admission bytes must match authenticated digest");
    Ok(())
}

#[test]
fn rejects_a_host_stage_initrd_dependency() -> Result<()> {
    let temporary = fixture(RECIPE_SCHEMA_V3)?;
    write_initrd_contract(&temporary, "host")?;
    assert!(
        capture_unsigned_assembly(temporary.path(), "release-2026.9.0", |_| Ok(format!(
            "sha256:{}",
            "a".repeat(64)
        )))
        .is_err()
    );
    Ok(())
}

#[test]
fn rejects_a_required_but_masked_handoff_unit() -> Result<()> {
    let temporary = fixture(RECIPE_SCHEMA_V3)?;
    let path = temporary.path().join("inputs/initrd-stage-contract.json");
    let mut contract: serde_json::Value =
        canonical::from_slice(&fs::read(&path)?, "initrd stage contract fixture")?;
    contract["masked_units"] = json!(["aos-config-seed.service"]);
    fs::write(path, canonical::to_vec(&contract)?)?;

    assert!(
        capture_unsigned_assembly(temporary.path(), "release-2026.9.0", |_| Ok(format!(
            "sha256:{}",
            "a".repeat(64)
        )))
        .is_err()
    );
    Ok(())
}

#[test]
fn rejects_a_contract_without_a_mandatory_producer_root() -> Result<()> {
    let temporary = fixture(RECIPE_SCHEMA_V3)?;
    let path = temporary.path().join("inputs/initrd-stage-contract.json");
    let mut contract: serde_json::Value =
        canonical::from_slice(&fs::read(&path)?, "initrd stage contract fixture")?;
    contract["dependency_roots"]
        .as_array_mut()
        .context("fixture dependency roots are an array")?
        .retain(|dependency| dependency["kind"] != "kernel");
    fs::write(path, canonical::to_vec(&contract)?)?;

    assert!(
        capture_unsigned_assembly(temporary.path(), "release-2026.9.0", |_| Ok(format!(
            "sha256:{}",
            "a".repeat(64)
        )))
        .is_err()
    );
    Ok(())
}

#[test]
fn rejects_a_link_substituted_for_an_input() -> Result<()> {
    use std::os::unix::fs::symlink;

    let temporary = fixture(RECIPE_SCHEMA_V3)?;
    let target = temporary.path().join("target");
    fs::write(&target, b"replacement")?;
    fs::remove_file(temporary.path().join("inputs/vmlinuz"))?;
    symlink(target, temporary.path().join("inputs/vmlinuz"))?;
    assert!(
        capture_unsigned_assembly(temporary.path(), "release-2026.9.0", |_| Ok(format!(
            "sha256:{}",
            "a".repeat(64)
        )))
        .is_err()
    );
    Ok(())
}

#[test]
fn validate_assembly_recipe_bytes_accepts_canonical_and_rejects_schema_drift() -> Result<()> {
    let temporary = fixture(RECIPE_SCHEMA_V3)?;
    let recipe_bytes = fs::read(temporary.path().join("assembly-recipe.json"))?;
    validate_assembly_recipe_bytes(&recipe_bytes)?;

    let mut string_sbat: serde_json::Value = serde_json::from_slice(&recipe_bytes)?;
    string_sbat["sbat_generation"] = json!("1");
    assert!(validate_assembly_recipe_bytes(&canonical::to_vec(&string_sbat)?).is_err());

    let mut unknown_field: serde_json::Value = serde_json::from_slice(&recipe_bytes)?;
    unknown_field["unexpected_field"] = json!(true);
    assert!(validate_assembly_recipe_bytes(&canonical::to_vec(&unknown_field)?).is_err());

    Ok(())
}
