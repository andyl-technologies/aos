//! Unit tests for MD array and encrypted volume topology resolution and rendering.

use std::collections::BTreeMap;

use tempfile::tempdir;

use crate::{ArraySpec, PartitionSpec, ProvisioningPlan, StoragePlan, validate_provisioning_plan};

use super::{ARRAYS_FILE, Encryption, VOLUMES_FILE, render_topology, resolve_topology};

fn topology_plan(
    partitions: &[(&str, Option<&str>, Option<&str>, Option<&str>)],
    arrays: &[(&str, &str, &[&str], Option<&str>, Option<&str>)],
) -> ProvisioningPlan {
    let mut partition_map = BTreeMap::new();
    for (name, device, format, encryption) in partitions {
        partition_map.insert(
            (*name).to_owned(),
            PartitionSpec {
                device: device.map(str::to_owned),
                label: (*name).to_owned(),
                partition_type: "linux-generic".into(),
                size_min: "1G".into(),
                size_max: Some("1G".into()),
                weight: 1000,
                format: format.map(str::to_owned),
                encryption: encryption.map(str::to_owned),
                uuid: None,
                grow: false,
                grow_fs: true,
                priority: 1000,
            },
        );
    }
    let mut array_map = BTreeMap::new();
    for (name, level, members, format, encryption) in arrays {
        array_map.insert(
            (*name).to_owned(),
            ArraySpec {
                level: (*level).to_owned(),
                members: members.iter().map(|member| (*member).to_owned()).collect(),
                format: format.map(str::to_owned),
                encryption: encryption.map(str::to_owned),
            },
        );
    }
    ProvisioningPlan {
        schema: "aos.provisioning-plan/v1".into(),
        storage: StoragePlan {
            partitions: partition_map,
            arrays: array_map,
            swap: None,
        },
    }
}

#[test]
fn storage_topology_renders_arrays_and_volumes() {
    const DISK_B: &str = "/dev/disk/by-id/virtio-b";
    const DISK_C: &str = "/dev/disk/by-id/virtio-c";
    let plan = topology_plan(
        &[
            ("var", None, None, None),
            ("var-mirror", Some(DISK_B), None, None),
            ("data-a", Some(DISK_B), None, None),
            ("data-b", Some(DISK_C), None, None),
            ("scratch", Some(DISK_C), Some("ext4"), None),
        ],
        &[
            ("var", "raid1", &["var", "var-mirror"], Some("ext4"), None),
            ("data", "raid1", &["data-a", "data-b"], Some("ext4"), None),
        ],
    );
    let output = tempdir().unwrap();
    let topology = resolve_topology(&plan, false).unwrap();
    render_topology(output.path(), &topology).unwrap();

    let arrays = std::fs::read_to_string(output.path().join(ARRAYS_FILE)).unwrap();
    assert_eq!(
        arrays,
        "var\traid1\t2\t/dev/disk/by-partlabel/var,/dev/disk/by-partlabel/var-mirror\n\
         data\traid1\t2\t/dev/disk/by-partlabel/data-a,/dev/disk/by-partlabel/data-b\n"
    );
    let volumes = std::fs::read_to_string(output.path().join(VOLUMES_FILE)).unwrap();
    assert_eq!(
        volumes,
        "var\tarray\t/dev/md/var\tvar\tnone\text4\n\
         data\tarray\t/dev/md/data\tdata\tnone\text4\n\
         scratch\tpartition\t/dev/disk/by-partlabel/scratch\tscratch\tnone\text4\n"
    );

    // Atomic rendering replaces existing indexes without leaving temporary files behind.
    let mut entries = std::fs::read_dir(output.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect::<Vec<_>>();
    entries.sort();
    assert_eq!(entries, vec![ARRAYS_FILE, VOLUMES_FILE]);

    assert!(topology.members.contains("var"));
    assert!(topology.members.contains("data-a"));
    assert_eq!(
        topology.partition_encryption("scratch"),
        Some(Encryption::None)
    );
}

#[test]
fn storage_topology_rejects_invalid_arrays() {
    const DISK_B: &str = "/dev/disk/by-id/virtio-b";
    let invalid = [
        // Undeclared member.
        topology_plan(
            &[("var", None, None, None)],
            &[("data", "raid1", &["missing", "var"], Some("ext4"), None)],
        ),
        // Member declares its own filesystem.
        topology_plan(
            &[
                ("var", None, None, None),
                ("a", Some(DISK_B), Some("ext4"), None),
                ("b", Some(DISK_B), None, None),
            ],
            &[("data", "raid1", &["a", "b"], Some("ext4"), None)],
        ),
        // Too few members for the level.
        topology_plan(
            &[("var", None, None, None), ("a", Some(DISK_B), None, None)],
            &[("data", "raid1", &["a"], Some("ext4"), None)],
        ),
        // The var array omits the root-disk var partition.
        topology_plan(
            &[
                ("var", None, None, None),
                ("a", Some(DISK_B), None, None),
                ("b", Some(DISK_B), None, None),
            ],
            &[("var", "raid1", &["a", "b"], Some("ext4"), None)],
        ),
        // The var partition joins an unrelated array.
        topology_plan(
            &[("var", None, None, None), ("a", Some(DISK_B), None, None)],
            &[("data", "raid1", &["var", "a"], Some("ext4"), None)],
        ),
        // Array name collides with a partition label.
        topology_plan(
            &[
                ("var", None, None, None),
                ("a", Some(DISK_B), None, None),
                ("b", Some(DISK_B), None, None),
                ("data", Some(DISK_B), Some("ext4"), None),
            ],
            &[("data", "raid1", &["a", "b"], Some("ext4"), None)],
        ),
        // One partition in two arrays.
        topology_plan(
            &[
                ("var", None, None, None),
                ("a", Some(DISK_B), None, None),
                ("b", Some(DISK_B), None, None),
                ("c", Some(DISK_B), None, None),
            ],
            &[
                ("x", "raid1", &["a", "b"], Some("ext4"), None),
                ("y", "raid1", &["b", "c"], Some("ext4"), None),
            ],
        ),
        // Unsupported level.
        topology_plan(
            &[
                ("var", None, None, None),
                ("a", Some(DISK_B), None, None),
                ("b", Some(DISK_B), None, None),
            ],
            &[("data", "linear", &["a", "b"], Some("ext4"), None)],
        ),
    ];
    for plan in invalid {
        assert!(
            validate_provisioning_plan(&plan, false).is_err(),
            "{plan:?}"
        );
    }
}

#[test]
fn storage_encryption_follows_measured_boot_policy() {
    const DISK_B: &str = "/dev/disk/by-id/virtio-b";

    // Image policy: var is sealed on a measured image, plain otherwise.
    let plan = topology_plan(&[("var", None, None, None)], &[]);
    let measured = resolve_topology(&plan, true).unwrap();
    assert_eq!(measured.volumes[0].encryption.as_str(), "tpm2");
    let unmeasured = resolve_topology(&plan, false).unwrap();
    assert_eq!(unmeasured.volumes[0].encryption.as_str(), "none");

    // A sealed volume is rendered raw so the unlock unit can format it; a data
    // partition may opt in on a measured image.
    let plan = topology_plan(
        &[
            ("var", None, None, None),
            ("data", Some(DISK_B), Some("ext4"), Some("tpm2")),
        ],
        &[],
    );
    let output = tempdir().unwrap();
    let topology = resolve_topology(&plan, true).unwrap();
    render_topology(output.path(), &topology).unwrap();
    let volumes = std::fs::read_to_string(output.path().join(VOLUMES_FILE)).unwrap();
    assert_eq!(
        volumes,
        "var\tpartition\t/dev/disk/by-partlabel/var\tvar\ttpm2\text4\n\
         data\tpartition\t/dev/disk/by-partlabel/data\tdata\ttpm2\text4\n"
    );

    let invalid = [
        // Sealing needs measured boot.
        (
            topology_plan(
                &[
                    ("var", None, None, None),
                    ("data", Some(DISK_B), Some("ext4"), Some("tpm2")),
                ],
                &[],
            ),
            false,
        ),
        // A measured image never runs a plaintext system-state volume.
        (
            topology_plan(&[("var", None, None, Some("none"))], &[]),
            true,
        ),
        // Only ext4 volumes can be sealed.
        (
            topology_plan(
                &[
                    ("var", None, None, None),
                    ("esp2", Some(DISK_B), Some("vfat"), Some("tpm2")),
                ],
                &[],
            ),
            true,
        ),
        // Members are never encrypted individually.
        (
            topology_plan(
                &[
                    ("var", None, None, None),
                    ("a", Some(DISK_B), None, Some("tpm2")),
                    ("b", Some(DISK_B), None, None),
                ],
                &[("data", "raid1", &["a", "b"], Some("ext4"), None)],
            ),
            true,
        ),
    ];
    for (plan, measured_boot) in invalid {
        assert!(
            validate_provisioning_plan(&plan, measured_boot).is_err(),
            "{plan:?}"
        );
    }
}

#[test]
fn storage_topology_admits_xfs_data_volumes_only() {
    const DISK_B: &str = "/dev/disk/by-id/virtio-b";

    // xfs on a data array and a data partition, sealed or plain.
    let plan = topology_plan(
        &[
            ("var", None, None, None),
            ("a", Some(DISK_B), None, None),
            ("b", Some(DISK_B), None, None),
            ("scratch", Some(DISK_B), Some("xfs"), Some("tpm2")),
        ],
        &[("bulk", "raid1", &["a", "b"], Some("xfs"), None)],
    );
    let topology = resolve_topology(&plan, true).unwrap();
    assert!(
        topology
            .volumes
            .iter()
            .any(|volume| { volume.name == "bulk" && volume.filesystem.as_deref() == Some("xfs") })
    );
    assert!(
        topology
            .volumes
            .iter()
            .any(|volume| { volume.name == "scratch" && volume.encryption.as_str() == "tpm2" })
    );

    let invalid = [
        // The system-state array is ext4 only.
        topology_plan(
            &[("var", None, None, None), ("m", Some(DISK_B), None, None)],
            &[("var", "raid1", &["var", "m"], Some("xfs"), None)],
        ),
        // The root-disk var partition is ext4 only.
        topology_plan(&[("var", None, Some("xfs"), None)], &[]),
        // An xfs array name must fit the 12-byte xfs label.
        topology_plan(
            &[
                ("var", None, None, None),
                ("a", Some(DISK_B), None, None),
                ("b", Some(DISK_B), None, None),
            ],
            &[("thirteen-char", "raid1", &["a", "b"], Some("xfs"), None)],
        ),
        // An xfs partition label must fit as well.
        topology_plan(
            &[
                ("var", None, None, None),
                ("thirteen-char", Some(DISK_B), Some("xfs"), None),
            ],
            &[],
        ),
    ];
    for plan in invalid {
        assert!(
            validate_provisioning_plan(&plan, false).is_err(),
            "{plan:?}"
        );
    }

    // The same 13-byte name is fine for ext4.
    let ext4 = topology_plan(
        &[
            ("var", None, None, None),
            ("a", Some(DISK_B), None, None),
            ("b", Some(DISK_B), None, None),
        ],
        &[("thirteen-char", "raid1", &["a", "b"], Some("ext4"), None)],
    );
    validate_provisioning_plan(&ext4, false).unwrap();
}
