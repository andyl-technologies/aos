//! Unit tests for native storage provisioning plan rendering, repart, and marker logic.

use super::marker::*;
use super::plan::*;
use super::repart::*;
use super::*;
use crate::process::CommandDeadlineExpired;
use aos_storage_layout::{OPERATOR_LABEL, PENDING_LABEL};

fn desired() -> Desired {
    Desired {
        request: ProvisioningRequest {
            name: "first-boot".into(),
            enabled: true,
            root_device: "/dev/disk/by-partlabel/root-a".into(),
            measured_boot: false,
            policy: ProvisioningPolicy {
                initialize: "if-unprovisioned".into(),
                committed_divergence: "require-factory-reset".into(),
            },
            prerequisites: Vec::new(),
        },
        plan: DesiredPlan {
            schema: "aos.storage.provisioning-plan/v1".into(),
            source: Source::Operator,
            marker_uuid: "01234567-89ab-cdef-8123-456789abcdef".into(),
            measured_boot: false,
            arrays: BTreeMap::new(),
            partitions: BTreeMap::from([(
                "var".into(),
                DesiredPartition {
                    target: PartitionTarget::RootDisk,
                    label: "var".into(),
                    partition_type: "linux-generic".into(),
                    size_min: "1G".into(),
                    size_max: None,
                    weight: 1,
                    format: None,
                    encryption: None,
                    uuid: None,
                    grow: true,
                    grow_fs: true,
                    priority: 1,
                },
            )]),
        },
    }
}

#[test]
fn new_transactions_render_pending_markers_and_inspection_preserves_committed_labels() {
    for source in [Source::Operator, Source::Fallback] {
        let scratch = tempfile::tempdir().expect("private rendered transaction");
        let mut desired = desired();
        desired.plan.source = source;

        let pending = render_pending(&desired, "first-boot", scratch.path())
            .expect("render pending transaction");
        let definitions = pending.directory.join(REPART_DIR).join("0000");
        let marker_path = definitions.join("0000-aos-provisioning-marker.conf");
        let partition_path = definitions.join("0010-var.conf");
        let pending_marker = fs::read_to_string(&marker_path).expect("pending marker");
        let partition = fs::read(&partition_path).expect("partition definition");
        let plan = fs::read(pending.directory.join(STORAGE_PLAN_FILE)).expect("topology plan");

        assert!(pending_marker.contains(&format!("Label={PENDING_LABEL}\n")));
        assert!(!pending_marker.contains(source.label()));
        assert!(pending_marker.contains(&format!("UUID={}\n", desired.plan.marker_uuid)));

        let committed = render(&desired, "first-boot", scratch.path(), source.label())
            .expect("render committed observation");

        assert_eq!(committed.directory, pending.directory);
        assert_eq!(
            fs::read_to_string(&marker_path).expect("committed marker"),
            pending_marker.replace(
                &format!("Label={PENDING_LABEL}\n"),
                &format!("Label={}\n", source.label()),
            ),
        );
        assert_eq!(
            fs::read(partition_path).expect("same partition definition"),
            partition
        );
        assert_eq!(
            fs::read(committed.directory.join(STORAGE_PLAN_FILE)).expect("same topology"),
            plan
        );
    }
}

#[test]
fn md_members_remain_raw_and_array_topology_is_rendered_before_commit() {
    let mut desired = desired();
    let mut mirror = desired.plan.partitions["var"].clone();
    mirror.label = "var-mirror".into();
    mirror.partition_type = "linux-raid".into();
    mirror.grow = false;
    desired
        .plan
        .partitions
        .get_mut("var")
        .unwrap()
        .partition_type = "linux-raid".into();
    desired.plan.partitions.insert("var-mirror".into(), mirror);
    desired.plan.arrays.insert(
        "var".into(),
        ArraySpec {
            level: "raid1".into(),
            members: vec!["var".into(), "var-mirror".into()],
            format: Some("ext4".into()),
            encryption: None,
        },
    );
    validate_desired(&desired).unwrap();
    let directory = tempfile::tempdir().unwrap();
    let mut plan = shared_plan(&desired.plan);
    let paths = render_provisioning_plan(
        directory.path(),
        &mut plan,
        false,
        PENDING_LABEL,
        &desired.plan.marker_uuid,
    )
    .unwrap();

    for path in paths
        .iter()
        .filter(|path| path.file_name().unwrap().to_string_lossy().contains("var"))
    {
        let definition = fs::read_to_string(path).unwrap();
        assert!(definition.contains("Type=linux-raid"));
        assert!(!definition.contains("Format="));
    }
    let arrays = fs::read_to_string(directory.path().join("storage-arrays")).unwrap();
    assert!(
        arrays.contains(
            "var\traid1\t2\t/dev/disk/by-partlabel/var,/dev/disk/by-partlabel/var-mirror"
        )
    );
    let volumes = fs::read_to_string(directory.path().join("storage-volumes")).unwrap();
    assert!(volumes.contains("var\tarray\t/dev/md/var\tvar\tnone\text4"));
}

#[test]
fn converts_the_wire_plan_into_the_single_shared_renderer_model() {
    let desired = desired();
    validate_desired(&desired).expect("valid desired provisioning request");

    let plan = shared_plan(&desired.plan);
    assert_eq!(plan.storage.partitions["var"].device, None);
    assert_eq!(plan.storage.partitions["var"].label, "var");
}

#[test]
fn runtime_plan_must_match_request_measured_boot_policy() {
    let mut desired = desired();
    validate_desired(&desired).unwrap();

    desired.request.measured_boot = !desired.plan.measured_boot;
    assert!(validate_desired(&desired).is_err());
}

#[test]
fn rejects_unstable_explicit_device_paths() {
    let mut desired = desired();
    desired.plan.partitions.get_mut("var").expect("var").target = PartitionTarget::Device {
        path: "/dev/sda".into(),
    };

    let error = validate_desired(&desired).expect_err("unstable device must fail");
    assert!(error.to_string().contains("/dev/disk/by-id"));
}

#[test]
fn rejects_repart_specific_types_and_formats() {
    let mut protected_type = desired();
    protected_type
        .plan
        .partitions
        .get_mut("var")
        .expect("var")
        .partition_type = "root-a".into();
    let error = validate_desired(&protected_type).expect_err("protected type must fail");
    assert!(error.to_string().contains("reserved or protected"));

    let mut unsupported_format = desired();
    unsupported_format
        .plan
        .partitions
        .get_mut("var")
        .expect("var")
        .format = Some("btrfs".into());
    let error = validate_desired(&unsupported_format).expect_err("unsupported format must fail");
    assert!(error.to_string().contains("unsupported by systemd-repart"));
}

#[test]
fn all_unchanged_requires_every_result_row() {
    assert!(!all_unchanged(&json!([])).expect("empty result"));
    assert!(all_unchanged(&json!([{"activity": "unchanged"}])).expect("valid result"));
    assert!(
        !all_unchanged(&json!([
            {"activity": "unchanged"},
            {"activity": "create"}
        ]))
        .expect("valid result")
    );
}

#[test]
fn marker_identity_refuses_foreign_disk_uuid_and_partition_type() {
    let expected = "01234567-89ab-cdef-8123-456789abcdef";
    let valid = format!("vda {expected} {SENTINEL_TYPE_GUID}");
    validate_marker_identity(&valid, "/dev/vda", expected).expect("owned marker");
    validate_marker_identity(
        &valid.to_ascii_uppercase().replacen("VDA", "vda", 1),
        "/dev/vda",
        expected,
    )
    .expect("GUID casing is immaterial");

    assert!(validate_marker_identity(&valid, "/dev/vdb", expected).is_err());
    assert!(validate_marker_identity(&valid, "/dev/vda", "another-uuid").is_err());
    assert!(
        validate_marker_identity(
            &format!("vda {expected} another-type"),
            "/dev/vda",
            expected
        )
        .is_err()
    );
    assert!(validate_marker_identity(&format!("vda {expected}"), "/dev/vda", expected).is_err());
}

#[test]
fn marker_publication_only_refreshes_its_partition_after_a_durable_write() {
    let context = test_context();
    let marker = CheckedMarker {
        device: "/dev/vda6".into(),
        partition: "6".into(),
    };
    let mut calls = Vec::new();

    publish_marker(
        &context,
        &marker,
        "/dev/vda",
        OPERATOR_LABEL,
        Deadline::from_timeout_ms(2_000).expect("deadline"),
        |executable, arguments, budget, _| {
            assert!(budget > 0 && budget <= 2_000);
            calls.push((
                executable.to_path_buf(),
                arguments
                    .iter()
                    .map(|value| value.to_string())
                    .collect::<Vec<_>>(),
            ));
            Ok(())
        },
    )
    .expect("marker publication");

    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0].0, context.sfdisk);
    assert!(calls[0].1.iter().any(|value| value == "--no-tell-kernel"));
    assert!(!calls[0].1.iter().any(|value| value == "--force"));
    assert_eq!(&calls[0].1[3..], ["/dev/vda", "6", OPERATOR_LABEL]);
    assert_eq!(calls[1].0, context.udevadm);
    assert!(
        calls[1]
            .1
            .iter()
            .any(|value| value == "--sysname-match=vda6")
    );
    assert_eq!(calls[1].1.last().map(String::as_str), Some("/dev/vda6"));
    assert!(!calls[1].1.iter().any(|value| value == "--include-parents"));
}

#[test]
fn marker_publication_propagates_write_and_refresh_failures() {
    let context = test_context();
    let marker = CheckedMarker {
        device: "/dev/vda6".into(),
        partition: "6".into(),
    };

    for failing_call in [1, 2] {
        let mut calls = 0;
        let result = publish_marker(
            &context,
            &marker,
            "/dev/vda",
            OPERATOR_LABEL,
            Deadline::from_timeout_ms(2_000).expect("deadline"),
            |_, _, _, _| {
                calls += 1;
                if calls == failing_call {
                    bail!("command failed");
                }
                Ok(())
            },
        );

        assert!(result.is_err());
        assert_eq!(calls, failing_call);
    }
}

#[test]
fn repart_timeout_uses_only_bounded_read_only_verification() {
    let mut calls = Vec::new();
    apply_repart(
        Deadline::from_timeout_ms(60_000).expect("deadline"),
        |dry_run, json, budget| {
            calls.push((dry_run, json, budget));
            if !dry_run {
                return Err(CommandDeadlineExpired.into());
            }
            Ok(json!([{"activity": "unchanged"}]))
        },
    )
    .expect("verified completed layout");

    assert_eq!(calls, [(false, false, 30_000), (true, true, 15_000)]);
}

#[test]
fn repart_tool_failure_cannot_enter_timeout_recovery() {
    let mut calls = 0;
    let error = apply_repart(
        Deadline::from_timeout_ms(60_000).expect("deadline"),
        |_, _, _| {
            calls += 1;
            bail!("formatter failed");
        },
    )
    .expect_err("ordinary failure");

    assert_eq!(calls, 1);
    assert_eq!(error.to_string(), "formatter failed");
}

#[test]
fn repart_timeout_cannot_accept_empty_partial_or_unreadable_layout() {
    for observed in [
        json!([]),
        json!([{"activity": "create"}]),
        json!([{}]),
        Value::Null,
    ] {
        let mut calls = 0;
        let result = apply_repart(
            Deadline::from_timeout_ms(10_000).expect("deadline"),
            |dry_run, _, budget| {
                assert!(budget > 0 && budget <= 10_000);
                calls += 1;
                if !dry_run {
                    return Err(CommandDeadlineExpired.into());
                }
                Ok(observed.clone())
            },
        );

        assert!(result.is_err());
        assert_eq!(calls, 2);
    }
}

fn test_context() -> Context {
    Context {
        systemd_repart: "/nix/store/repart".into(),
        blkid: "/nix/store/blkid".into(),
        lsblk: "/nix/store/lsblk".into(),
        sfdisk: "/nix/store/sfdisk".into(),
        udevadm: "/nix/store/udevadm".into(),
        mdadm: "/nix/store/mdadm".into(),
        mkfs_ext4: "/nix/store/mkfs-ext4".into(),
        mkfs_xfs: "/nix/store/mkfs-xfs".into(),
    }
}

fn process_output(exit_code: i32, stdout: &[u8], stderr: &[u8]) -> std::process::Output {
    use std::os::unix::process::ExitStatusExt as _;
    std::process::Output {
        status: std::process::ExitStatus::from_raw(exit_code << 8),
        stdout: stdout.to_vec(),
        stderr: stderr.to_vec(),
    }
}

#[test]
fn relocate_backup_gpt_runs_sfdisk_only_for_gpt_disks() {
    let context = test_context();
    let mut probes = Vec::new();
    let mut calls = Vec::new();

    relocate_backup_gpt_with(
        &context,
        "/dev/vda",
        Deadline::from_timeout_ms(10_000).expect("deadline"),
        |executable, arguments, budget| {
            assert!(budget > 0 && budget <= 5_000);
            probes.push((
                executable.to_path_buf(),
                arguments
                    .iter()
                    .map(|value| value.to_string())
                    .collect::<Vec<_>>(),
            ));
            Ok(process_output(0, b"gpt\n", b""))
        },
        |executable, arguments, budget, _| {
            assert!(budget > 0 && budget <= 5_000);
            calls.push((
                executable.to_path_buf(),
                arguments
                    .iter()
                    .map(|value| value.to_string())
                    .collect::<Vec<_>>(),
            ));
            Ok(())
        },
    )
    .expect("gpt relocation");

    assert_eq!(probes.len(), 1);
    assert_eq!(probes[0].0, context.blkid);
    assert_eq!(
        probes[0].1,
        ["-p", "-s", "PTTYPE", "-o", "value", "--", "/dev/vda"]
    );
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].0, context.sfdisk);
    assert_eq!(
        calls[0].1,
        [
            "--no-reread",
            "--no-tell-kernel",
            "--relocate",
            "gpt-bak-std",
            "--",
            "/dev/vda",
        ]
    );

    for (code, stdout) in [(2, b"".as_slice()), (0, b"dos\n".as_slice())] {
        let mut relocated = false;
        relocate_backup_gpt_with(
            &context,
            "/dev/vdb",
            Deadline::from_timeout_ms(10_000).expect("deadline"),
            |_, _, _| Ok(process_output(code, stdout, b"")),
            |_, _, _, _| {
                relocated = true;
                Ok(())
            },
        )
        .expect("non-gpt disk skips relocation");
        assert!(!relocated);
    }
}

#[test]
fn relocate_backup_gpt_propagates_probe_and_sfdisk_failures() {
    let context = test_context();

    let mut sfdisk_called = false;
    let probe_err = relocate_backup_gpt_with(
        &context,
        "/dev/vda",
        Deadline::from_timeout_ms(10_000).expect("deadline"),
        |_, _, _| bail!("blkid timed out"),
        |_, _, _, _| {
            sfdisk_called = true;
            Ok(())
        },
    )
    .expect_err("blkid transport failure must propagate");
    assert!(!sfdisk_called);
    assert!(probe_err.to_string().contains("blkid timed out"));

    let inspect_err = relocate_backup_gpt_with(
        &context,
        "/dev/vda",
        Deadline::from_timeout_ms(10_000).expect("deadline"),
        |_, _, _| Ok(process_output(1, b"", b"permission denied")),
        |_, _, _, _| {
            sfdisk_called = true;
            Ok(())
        },
    )
    .expect_err("unexpected blkid exit code must fail closed");
    assert!(!sfdisk_called);
    assert!(inspect_err.to_string().contains("permission denied"));

    let sfdisk_err = relocate_backup_gpt_with(
        &context,
        "/dev/vda",
        Deadline::from_timeout_ms(10_000).expect("deadline"),
        |_, _, _| Ok(process_output(0, b"gpt\n", b"")),
        |_, _, _, _| bail!("sfdisk write failed"),
    )
    .expect_err("sfdisk failure must propagate");
    assert!(sfdisk_err.to_string().contains("sfdisk write failed"));
}
