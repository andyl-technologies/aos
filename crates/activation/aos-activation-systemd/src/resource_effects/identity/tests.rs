//! Unit tests for systemd identity group, principal, and membership effects.

use super::*;
fn fixture() -> tempfile::TempDir {
    let root = tempfile::tempdir().unwrap();
    fs::write(root.path().join("group"), "staff:x:50:external\n").unwrap();
    fs::write(root.path().join("gshadow"), "staff:!::external\n").unwrap();
    fs::write(
        root.path().join("passwd"),
        "external:x:1000:50::/home/external:/shell\n",
    )
    .unwrap();
    fs::write(root.path().join("shadow"), "external:!:0:0:99999:7:::\n").unwrap();
    root
}
#[test]
fn existing_only_requires_account_and_exact_numeric_id() {
    let root = fixture();
    assert!(
        desired(
            root.path(),
            &json!({"name":"staff","allocation":"existing","requested_id":51}),
            "group",
            None,
            None
        )
        .is_err()
    );
    assert!(
        desired(
            root.path(),
            &json!({"name":"missing","allocation":"existing"}),
            "group",
            None,
            None
        )
        .is_err()
    );
    assert!(
        desired(
            root.path(),
            &json!({"name":"staff","allocation":"existing","requested_id":50}),
            "group",
            None,
            None
        )
        .unwrap()
        .rows
        .is_empty()
    );
}
#[test]
fn membership_delta_preserves_existing_members() {
    let root = fixture();
    let additions = BTreeSet::from([("staff".into(), "owned".into())]);
    reconcile_members(root.path(), &additions, &BTreeSet::new()).unwrap();
    assert_eq!(
        members(&database(root.path(), "group").unwrap()[0]),
        BTreeSet::from(["external".into(), "owned".into()])
    );
    reconcile_members(root.path(), &BTreeSet::new(), &additions).unwrap();
    assert_eq!(
        members(&database(root.path(), "group").unwrap()[0]),
        BTreeSet::from(["external".into()])
    );
}

#[test]
fn membership_delta_preserves_groups_without_shadow_rows() {
    let root = fixture();
    let shadow = "unrelated:!::foreign\n";
    fs::write(root.path().join("gshadow"), shadow).unwrap();
    let additions = BTreeSet::from([("staff".into(), "owned".into())]);

    assert!(!memberships_current(root.path(), &additions).unwrap());
    reconcile_members(root.path(), &additions, &BTreeSet::new()).unwrap();

    assert!(memberships_current(root.path(), &additions).unwrap());
    assert_eq!(
        fs::read_to_string(root.path().join("gshadow")).unwrap(),
        shadow
    );
    assert_eq!(
        members(&database(root.path(), "group").unwrap()[0]),
        BTreeSet::from(["external".into(), "owned".into()])
    );

    reconcile_members(root.path(), &BTreeSet::new(), &additions).unwrap();

    assert_eq!(
        fs::read_to_string(root.path().join("gshadow")).unwrap(),
        shadow
    );
    assert_eq!(
        members(&database(root.path(), "group").unwrap()[0]),
        BTreeSet::from(["external".into()])
    );
}

#[test]
fn optional_shadow_rows_do_not_allow_missing_groups() {
    let root = fixture();
    let additions = BTreeSet::from([("missing".into(), "owned".into())]);
    let original = fs::read(root.path().join("group")).unwrap();

    assert!(!memberships_current(root.path(), &additions).unwrap());
    assert!(reconcile_members(root.path(), &additions, &BTreeSet::new()).is_err());
    assert_eq!(fs::read(root.path().join("group")).unwrap(), original);
}

#[test]
fn managed_group_ownership_records_still_require_their_shadow_rows() {
    let root = fixture();
    let mut owned_state = desired(
        root.path(),
        &json!({"name":"owned","requested_id":51}),
        "group",
        None,
        None,
    )
    .unwrap();
    install_rows(root.path(), &owned_state).unwrap();
    owned_state.complete = true;
    assert!(managed_group_current(root.path(), "owned", &owned_state).unwrap());

    fs::write(root.path().join("gshadow"), "staff:!::external\n").unwrap();

    assert!(!managed_group_current(root.path(), "owned", &owned_state).unwrap());
}

fn replacement_owned_state(root: &Path, members: &[&str]) -> OwnedState {
    let input = json!({"group":"staff","members":members,"mode":"replace"});
    let mut owned_state = desired(root, &input, "membership", None, None).unwrap();
    let original = membership_snapshot(root, "staff").unwrap();
    owned_state.replacement = Some(MembershipReplacement {
        group: "staff".into(),
        original_members: original.clone(),
        previous_members: original,
        restoring: false,
    });
    owned_state
}

#[test]
fn replacement_mode_requires_a_managed_group_owned_state() {
    let root = fixture();
    let mut existing = desired(
        root.path(),
        &json!({"name":"staff","allocation":"existing"}),
        "group",
        None,
        None,
    )
    .unwrap();
    existing.complete = true;
    assert!(!managed_group_current(root.path(), "staff", &existing).unwrap());

    let mut managed = desired(
        root.path(),
        &json!({"name":"owned","requested_id":51}),
        "group",
        None,
        None,
    )
    .unwrap();
    install_rows(root.path(), &managed).unwrap();
    managed.complete = true;
    assert!(managed_group_current(root.path(), "owned", &managed).unwrap());
    managed.complete = false;
    assert!(!managed_group_current(root.path(), "owned", &managed).unwrap());
}

#[test]
fn replacement_shrinks_membership_without_deleting_reserved_principals() {
    let root = fixture();
    let before_accounts = fs::read(root.path().join("passwd")).unwrap();
    let mut owned_state = replacement_owned_state(root.path(), &[]);
    let replacement = owned_state.replacement.as_ref().unwrap();
    let empty = replacement
        .original_members
        .keys()
        .map(|file| (file.clone(), BTreeSet::new()))
        .collect();

    write_membership_snapshot(root.path(), "staff", &empty).unwrap();
    owned_state.complete = true;

    assert!(replacement_state_current(root.path(), &owned_state).unwrap());
    assert!(
        membership_snapshot(root.path(), "staff")
            .unwrap()
            .values()
            .all(BTreeSet::is_empty)
    );
    assert_eq!(
        fs::read(root.path().join("passwd")).unwrap(),
        before_accounts
    );
    write_membership_snapshot(
        root.path(),
        "staff",
        &owned_state.replacement.unwrap().original_members,
    )
    .unwrap();
    assert_eq!(
        members(&database(root.path(), "group").unwrap()[0]),
        BTreeSet::from(["external".into()])
    );
}

#[test]
fn replacement_observation_and_removal_reject_foreign_membership_drift() {
    let root = fixture();
    let mut owned_state = replacement_owned_state(root.path(), &["external"]);
    owned_state.complete = true;
    let foreign = BTreeSet::from([("staff".into(), "foreign".into())]);

    reconcile_members(root.path(), &foreign, &BTreeSet::new()).unwrap();

    assert!(!replacement_state_current(root.path(), &owned_state).unwrap());
    assert!(validate_replacement_state(root.path(), &owned_state).is_err());
    assert!(members(&database(root.path(), "group").unwrap()[0]).contains("foreign"));
}

#[test]
fn interrupted_replacement_recognizes_both_database_states() {
    let root = fixture();
    let owned_state = replacement_owned_state(root.path(), &[]);
    let mut group = database(root.path(), "group").unwrap();
    group[0][3].clear();
    write_database(root.path(), "group", &group).unwrap();

    assert!(validate_replacement_state(root.path(), &owned_state).is_ok());
    assert!(!replacement_state_current(root.path(), &owned_state).unwrap());
    let desired = owned_state
        .replacement
        .as_ref()
        .unwrap()
        .original_members
        .keys()
        .map(|file| (file.clone(), BTreeSet::new()))
        .collect();
    write_membership_snapshot(root.path(), "staff", &desired).unwrap();
    assert!(replacement_state_current(root.path(), &owned_state).unwrap());
}

#[test]
fn interrupted_restoration_recognizes_original_and_owned_members() {
    let root = fixture();
    let mut owned_state = replacement_owned_state(root.path(), &[]);
    owned_state.complete = true;
    owned_state.replacement.as_mut().unwrap().restoring = true;
    let mut group = database(root.path(), "group").unwrap();
    group[0][3].clear();
    write_database(root.path(), "group", &group).unwrap();

    assert!(validate_replacement_state(root.path(), &owned_state).is_ok());
    let replacement = owned_state.replacement.as_ref().unwrap();
    write_membership_snapshot(root.path(), "staff", &replacement.original_members).unwrap();
    assert!(validate_replacement_state(root.path(), &owned_state).is_ok());
}

#[test]
fn principal_has_disabled_login_and_locked_password() {
    let root = fixture();
    let input = json!({"name":"owned","primary_group":"staff","requested_id":27});
    let owned_state = desired(
        root.path(),
        &input,
        "principal",
        None,
        Some((
            "/nix/store/hash-bash/bin/bash",
            "/nix/store/hash-util/sbin/nologin",
        )),
    )
    .unwrap();
    install_rows(root.path(), &owned_state).unwrap();
    assert_eq!(
        lookup(&database(root.path(), "passwd").unwrap(), "owned").unwrap()[6],
        "/nix/store/hash-util/sbin/nologin"
    );
    assert_eq!(
        lookup(&database(root.path(), "shadow").unwrap(), "owned").unwrap()[1],
        "!"
    );
    remove_rows(root.path(), &owned_state).unwrap();
    assert_eq!(database(root.path(), "passwd").unwrap().len(), 1);
}

#[test]
fn principal_root_home_creation_and_update_preserve_identity_and_locked_login() {
    let root = fixture();
    let shells = Some((
        "/nix/store/hash-bash/bin/bash",
        "/nix/store/hash-util/sbin/nologin",
    ));
    let input = json!({
        "name": "owned",
        "primary_group": "staff",
        "requested_id": 27,
        "home_directory": "/"
    });
    let mut prior: Option<OwnedState> = None;

    for home in ["/", "/var/lib/owned", "/"] {
        let mut input = input.clone();
        input["home_directory"] = json!(home);
        let mut owned_state =
            desired(root.path(), &input, "principal", prior.as_ref(), shells).unwrap();
        if let Some(previous) = &prior {
            owned_state.previous_rows = previous.rows.clone();
        }
        install_rows(root.path(), &owned_state).unwrap();
        owned_state.complete = true;
        owned_state.previous_rows.clear();

        let rows = database(root.path(), "passwd").unwrap();
        let row = lookup(&rows, "owned").unwrap();
        assert_eq!(row[2], "27");
        assert_eq!(row[3], "50");
        assert_eq!(row[5], home);
        assert_eq!(row[6], "/nix/store/hash-util/sbin/nologin");
        assert_eq!(
            lookup(&database(root.path(), "shadow").unwrap(), "owned").unwrap()[1],
            "!"
        );
        assert!(check_rows(root.path(), &owned_state).unwrap());
        prior = Some(owned_state);
    }
}

#[test]
fn invalid_principal_homes_reject_creation_and_update_without_database_changes() {
    let root = fixture();
    let shells = Some((
        "/nix/store/hash-bash/bin/bash",
        "/nix/store/hash-util/sbin/nologin",
    ));
    let input = json!({"name": "owned", "primary_group": "staff", "requested_id": 27});
    let mut owned_state = desired(root.path(), &input, "principal", None, shells).unwrap();
    install_rows(root.path(), &owned_state).unwrap();
    owned_state.complete = true;
    let files = ["passwd", "shadow", "group", "gshadow"];
    let before = files.map(|file| fs::read(root.path().join(file)).unwrap());

    for home in [
        "relative",
        "/var/../etc",
        "/var/./lib",
        "//",
        "/var//lib",
        "/var/lib/",
    ] {
        for prior in [None, Some(&owned_state)] {
            let mut invalid = input.clone();
            invalid["home_directory"] = json!(home);
            if prior.is_none() {
                invalid["name"] = json!("new");
                invalid["requested_id"] = json!(28);
            }

            let error = desired(root.path(), &invalid, "principal", prior, shells)
                .err()
                .unwrap();
            assert!(error.to_string().contains("resource path"), "{error:#}");
            for (file, bytes) in files.iter().zip(&before) {
                assert_eq!(&fs::read(root.path().join(file)).unwrap(), bytes);
            }
        }
    }
}

#[test]
fn owned_principal_updates_retain_id_and_accept_interrupted_rows() {
    let root = fixture();
    let shells = Some((
        "/nix/store/hash-bash/bin/bash",
        "/nix/store/hash-util/sbin/nologin",
    ));
    let input = json!({"name":"owned","primary_group":"staff","requested_id":27});
    let mut old = desired(root.path(), &input, "principal", None, shells).unwrap();
    install_rows(root.path(), &old).unwrap();
    old.complete = true;
    let new_input = json!({"name":"owned","primary_group":"staff","requested_id":27,"description":"Updated purpose","home_directory":"/var/lib/owned"});
    let mut next = desired(root.path(), &new_input, "principal", Some(&old), shells).unwrap();
    next.previous_rows = old.rows.clone();
    assert!(check_rows(root.path(), &next).unwrap());
    install_rows(root.path(), &next).unwrap();
    assert!(check_rows(root.path(), &next).unwrap());
    let rows = database(root.path(), "passwd").unwrap();
    let row = lookup(&rows, "owned").unwrap();
    assert_eq!(row[2], "27");
    assert_eq!(row[4], "Updated purpose");
    assert_eq!(row[5], "/var/lib/owned");
}

#[test]
fn configured_shell_update_preserves_foreign_account_and_owned_id() {
    let root = fixture();
    let shells = Some((
        "/nix/store/hash-bash/bin/bash",
        "/nix/store/hash-util/sbin/nologin",
    ));
    let original = json!({"name":"owned","primary_group":"staff","requested_id":27});
    let mut old = desired(root.path(), &original, "principal", None, shells).unwrap();
    install_rows(root.path(), &old).unwrap();
    old.complete = true;
    let foreign = lookup(&database(root.path(), "passwd").unwrap(), "external")
        .unwrap()
        .clone();
    let custom = format!("/nix/store/{}-custom-shell/bin/shell", "0".repeat(32));
    let input = json!({"name":"owned","primary_group":"staff","requested_id":27,"login_access":"enabled","login_shell":custom});

    let mut next = desired(root.path(), &input, "principal", Some(&old), shells).unwrap();
    next.previous_rows = old.rows.clone();
    install_rows(root.path(), &next).unwrap();

    let rows = database(root.path(), "passwd").unwrap();
    assert_eq!(lookup(&rows, "owned").unwrap()[2], "27");
    assert_eq!(lookup(&rows, "owned").unwrap()[6], custom);
    assert_eq!(lookup(&rows, "external").unwrap(), &foreign);
    assert!(check_rows(root.path(), &next).unwrap());

    let mut disabled = input.clone();
    disabled["login_access"] = json!("disabled");
    assert!(
        principal_row(
            root.path(),
            &serde_json::from_value(disabled).unwrap(),
            27,
            shells
        )
        .unwrap()
        .ends_with("/sbin/nologin")
    );
    for invalid in [
        "/bin/sh",
        "/nix/store/not-an-identity/bin/sh",
        "/nix/store/00000000000000000000000000000000-shell/bin/../sh",
        "/nix/store/00000000000000000000000000000000-shell/bin/sh:injected",
    ] {
        let mut rejected = input.clone();
        rejected["login_shell"] = json!(invalid);
        assert!(desired(root.path(), &rejected, "principal", Some(&old), shells).is_err());
    }
}

#[test]
fn pending_account_replay_retains_reserved_id() {
    let root = fixture();
    let input = json!({"name":"owned"});
    let old = desired(root.path(), &input, "group", None, None).unwrap();
    let replay = desired(root.path(), &input, "group", Some(&old), None).unwrap();
    assert_eq!(old.rows, replay.rows);
    install_rows(root.path(), &replay).unwrap();
    assert!(check_rows(root.path(), &old).unwrap());
}

#[test]
fn external_membership_keeps_owned_principal_alive() {
    let root = fixture();
    let input = json!({"name":"owned","primary_group":"staff","requested_id":27});
    let owned_state = desired(
        root.path(),
        &input,
        "principal",
        None,
        Some((
            "/nix/store/hash-bash/bin/bash",
            "/nix/store/hash-util/sbin/nologin",
        )),
    )
    .unwrap();
    install_rows(root.path(), &owned_state).unwrap();
    reconcile_members(
        root.path(),
        &BTreeSet::from([("staff".into(), "owned".into())]),
        &BTreeSet::new(),
    )
    .unwrap();
    assert!(remove_rows(root.path(), &owned_state).is_err());
    assert!(lookup(&database(root.path(), "passwd").unwrap(), "owned").is_ok());
}

#[test]
fn foreign_account_row_blocks_removal() {
    let root = fixture();
    let mut owned_state = desired(
        root.path(),
        &json!({"name":"owned","requested_id":27}),
        "group",
        None,
        None,
    )
    .unwrap();
    install_rows(root.path(), &owned_state).unwrap();
    owned_state.rows.insert("group".into(), "owned:x:28".into());
    assert!(remove_rows(root.path(), &owned_state).is_err());
    assert_eq!(database(root.path(), "group").unwrap().len(), 2);
}
