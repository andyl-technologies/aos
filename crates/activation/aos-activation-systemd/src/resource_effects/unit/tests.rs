//! Unit tests for systemd resource-group, swap, mount, and timer effects.

use super::*;

fn group_invocation(name: &str) -> Invocation {
    serde_json::from_value(json!({
        "id":"package-group", "revision":"a".repeat(64), "action":"apply", "previous":null,
        "input":{"name":name},
        "effect":{
            "identity":["nginx","serviceManagement","resourceGroup","workers"],
            "owner":"nginx", "revision":"a".repeat(64), "input":{"name":name},
            "inputs":{}, "input_type":{"kind":"submodule","open":false,"fields":{}},
            "results":{}, "after":[], "dependencies":[], "lifetime":"persistent", "timeout_ms":1000,
            "handler":{"kind":"process","artifact":"/nix/store/00000000000000000000000000000000-provider",
                "executable":"/nix/store/00000000000000000000000000000000-provider/bin/handler"}
        }
    })).unwrap()
}

#[test]
fn resource_group_uses_package_slice_definition_and_exact_named_outputs() {
    for name in ["aos-pkg-nginx", "aos-pkg-nginx-workers"] {
        let desired = definition(&group_invocation(name), "resourceGroup").unwrap();

        assert_eq!(desired.unit, format!("{name}.slice"));
        assert_eq!(desired.target, "slices.target");
        assert!(desired.enabled);
        assert!(
            desired
                .text
                .starts_with("[Unit]\nDescription=Package service resource group\n")
        );
        assert!(desired.text.ends_with("\n\n[Slice]\n"));
        assert!(desired.swap_source.is_none());
        assert!(desired.trigger.is_none());
        assert_eq!(
            resource_outputs(&desired, &aos_systemd_client::UnitActiveState::Active),
            json!({"resource":format!("{name}.slice"), "name":name})
        );
    }
}

#[test]
fn resource_group_rejects_foreign_names_and_owner_identity_mismatch() {
    for name in [
        "aos-pkg-envoy",
        "aos-pkg-nginxother",
        "system",
        "aos-pkg-nginx/worker",
        "aos-pkg-nginx.service",
        "aos-pkg-NGINX",
        "aos-pkg-",
        "aos-pkg-nginx\n[Service]",
    ] {
        assert!(
            definition(&group_invocation(name), "resourceGroup").is_err(),
            "accepted {name:?}"
        );
    }
    let mut invocation = group_invocation("aos-pkg-nginx");
    invocation.effect.owner = "envoy".into();
    assert!(definition(&invocation, "resourceGroup").is_err());
    invocation.effect.owner = "nginx".into();
    invocation.effect.identity.remove(0);
    assert!(definition(&invocation, "resourceGroup").is_err());
}

#[test]
fn resource_group_description_rejects_header_injection_and_escapes_specifiers() {
    let mut invocation = group_invocation("aos-pkg-nginx");
    invocation.input["description"] = json!("Workers\n[Slice]\nCPUWeight=100");
    assert!(definition(&invocation, "resourceGroup").is_err());
    invocation.input["description"] = json!("Package workers at 50%");
    let desired = definition(&invocation, "resourceGroup").unwrap();
    assert!(
        desired
            .text
            .contains("Description=Package workers at 50%%\n")
    );
    assert_eq!(desired.text.matches("[Slice]").count(), 1);
}

#[test]
fn resource_group_owned_state_requires_exact_owned_definition() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("aos-pkg-nginx.slice");
    let desired = definition(&group_invocation("aos-pkg-nginx"), "resourceGroup").unwrap();
    assert!(!owned_file_at(&path, &desired).unwrap());

    fs::write(&path, &desired.text).unwrap();
    assert!(owned_file_at(&path, &desired).unwrap());
    fs::write(&path, "[Slice]\nCPUWeight=100\n").unwrap();
    assert!(owned_file_at(&path, &desired).is_err());
}

#[test]
fn optional_mount_reports_absence_and_retries_when_source_appears() {
    let directory = tempfile::tempdir().unwrap();
    let source = directory.path().join("sealed-volume");
    let desired = definition_for(
        "optional-data",
        &"a".repeat(64),
        "mount",
        &json!({
            "name": "data", "source": source, "destination": "/srv/data",
            "filesystem": "ext4", "optional": true
        }),
    )
    .unwrap();
    let inactive = aos_systemd_client::UnitActiveState::Inactive;

    assert!(desired.text.contains("ConditionPathExists="));
    assert!(desired.text.contains("Options=nofail"));
    assert!(optional_mount_source_missing(&desired).unwrap());
    assert!(resource_converged(&desired, &inactive, true));
    assert_eq!(
        resource_outputs(&desired, &inactive)["state"],
        "unavailable"
    );

    fs::write(&source, b"available source").unwrap();

    assert!(!optional_mount_source_missing(&desired).unwrap());
    assert!(!resource_converged(&desired, &inactive, false));
    let active = aos_systemd_client::UnitActiveState::Active;
    assert!(resource_converged(&desired, &active, false));
    assert_eq!(resource_outputs(&desired, &active)["state"], "mounted");
}

#[test]
fn required_mount_never_converges_with_an_absent_source() {
    let desired = definition_for(
        "required-data",
        &"a".repeat(64),
        "mount",
        &json!({"name": "state", "source": "/dev/disk/by-label/var", "destination": "/var"}),
    )
    .unwrap();

    assert!(!desired.text.contains("ConditionPathExists="));
    assert!(!desired.text.contains("nofail"));
    assert!(!resource_converged(
        &desired,
        &aos_systemd_client::UnitActiveState::Inactive,
        true
    ));
    assert!(!resource_converged(
        &desired,
        &aos_systemd_client::UnitActiveState::Failed,
        true
    ));
    assert!(resource_converged(
        &desired,
        &aos_systemd_client::UnitActiveState::Active,
        false
    ));
}

#[test]
fn unit_owned_state_rejects_foreign_replacements_and_recognizes_missing_owned_files() {
    let temporary = tempfile::tempdir().unwrap();
    let path = temporary.path().join("owned.swap");
    let desired = definition_for(
        "swap",
        &"a".repeat(64),
        "swap",
        &json!({
            "name":"swap", "source":"/dev/mapper/cryptswap"
        }),
    )
    .unwrap();
    assert!(!owned_file_at(&path, &desired).unwrap());

    fs::write(&path, desired.text.as_bytes()).unwrap();
    assert!(owned_file_at(&path, &desired).unwrap());

    fs::write(&path, b"[Swap]\nWhat=/dev/foreign\n").unwrap();
    assert!(owned_file_at(&path, &desired).is_err());
    fs::remove_file(&path).unwrap();
    assert!(!owned_file_at(&path, &desired).unwrap());
}

#[test]
fn timer_policy_preserves_target_and_calendar_or_interval_settings() {
    let calendar = definition_for(
        "effect-one",
        &"a".repeat(64),
        "scheduledActivation",
        &json!({
            "name":"scrub", "target":"aos-zfs-scrub.service",
            "schedule":{"kind":"calendar","expression":"Sun *-*-* 02:00:00"},
            "persistent":true, "accuracy_millis":1000, "randomized_delay_millis":45000
        }),
    )
    .unwrap();
    assert!(calendar.text.contains("Unit=aos-zfs-scrub.service"));
    assert!(
        calendar
            .text
            .contains("Persistent=yes\nAccuracySec=1000ms\nRandomizedDelaySec=45000ms")
    );
    assert!(!calendar.text.contains("[Service]"));

    let interval = definition_for(
        "effect-one",
        &"a".repeat(64),
        "scheduledActivation",
        &json!({
            "name":"scrub", "target":"aos-zfs-scrub.service",
            "schedule":{"kind":"interval","initial_delay_millis":100,"interval_millis":5000}
        }),
    )
    .unwrap();
    assert_eq!(calendar.unit, interval.unit);
    assert!(
        interval
            .text
            .contains("OnBootSec=100ms\nOnUnitActiveSec=5000ms")
    );
    assert_ne!(calendar.text, interval.text);
}

#[test]
fn swap_mapping_and_bind_mount_keep_native_concrete_paths() {
    let swap = definition_for(
        "swap",
        &"b".repeat(64),
        "swap",
        &json!({
            "name":"cryptswap", "source":"/dev/mapper/cryptswap", "priority":20, "enabled":false
        }),
    )
    .unwrap();
    assert_eq!(swap.swap_source.as_deref(), Some("/dev/mapper/cryptswap"));
    assert!(
        swap.text
            .contains("What=/dev/mapper/cryptswap\nPriority=20")
    );
    assert!(!swap.enabled);

    let mount = definition_for("bridge", &"b".repeat(64), "mount", &json!({
        "name":"profile GC bridge", "source":"/var/lib/profiles",
        "destination":"/nix/var/nix/gcroots/aos-profiles", "options":["bind"], "timeout_millis":5000
    })).unwrap();
    assert_eq!(mount.unit, "nix-var-nix-gcroots-aos\\x2dprofiles.mount");
    assert!(mount.text.contains("Options=bind\nTimeoutSec=5000ms"));
}

#[test]
fn unsupported_schedule_fields_and_directive_injection_fail_closed() {
    assert!(
        definition_for(
            "timer",
            &"a".repeat(64),
            "scheduledActivation",
            &json!({
                "name":"timer", "target":"foreign.service\nUnit=other.service",
                "schedule":{"kind":"calendar","expression":"daily"}
            })
        )
        .is_err()
    );
    assert!(
        definition_for(
            "timer",
            &"a".repeat(64),
            "scheduledActivation",
            &json!({
                "name":"timer", "target":"target.service",
                "schedule":{"kind":"interval","initial_delay_millis":0,"interval_millis":0}
            })
        )
        .is_err()
    );
}

#[test]
fn path_names_distinguish_separators_from_literal_hyphens() {
    assert_eq!(
        path_unit("/dev/mapper/cryptswap", "swap").unwrap(),
        "dev-mapper-cryptswap.swap"
    );
    assert_eq!(path_unit("/dev/a-b", "swap").unwrap(), "dev-a\\x2db.swap");
    assert!(path_unit("/dev/../foreign", "swap").is_err());
    assert_eq!(
        path_unit("/.private/mount", "mount").unwrap(),
        "\\x2eprivate-mount.mount"
    );
}

#[test]
fn unit_values_cannot_inject_directives_or_specifiers() {
    assert!(scalar("x\nExecStart=foreign").is_err());
    assert!(scalar(" /leading-whitespace").is_err());
    assert!(scalar("/trailing-whitespace ").is_err());
    assert!(scalar("/continuation\\").is_err());
    assert_eq!(scalar("%n\"").unwrap(), "%%n\"");
    assert_eq!(
        revision_uri("dev-a\\x2db.swap", &format!("sha256:{}", "a".repeat(64))),
        format!(
            "file:/etc/aos/ability-revisions/dev-a%5Cx2db.swap/sha256/{}",
            "a".repeat(64)
        )
    );
}
