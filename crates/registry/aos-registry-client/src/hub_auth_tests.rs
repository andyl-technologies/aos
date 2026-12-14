//! Unit tests for persistent Hub profiles and rotating OAuth credentials.

use super::*;

#[test]
fn origins_are_canonical_and_reject_non_origin_components() {
    assert_eq!(
        normalize_origin("https://hub.example/").unwrap(),
        "https://hub.example"
    );
    assert!(normalize_origin("ftp://hub.example").is_err());
    assert!(normalize_origin("https://user@hub.example").is_err());
    assert!(normalize_origin("https://hub.example/path").is_err());
}

#[test]
fn profile_schema_is_strict_and_versioned() {
    let encoded = serde_json::to_vec(&ProfileStore::default()).unwrap();
    let decoded: ProfileStore = serde_json::from_slice(&encoded).unwrap();
    assert_eq!(decoded.schema_version, PROFILE_SCHEMA);
    assert!(
        serde_json::from_str::<ProfileStore>(
            r#"{"schema_version":"other","active_origin":null,"profiles":{},"extra":true}"#
        )
        .is_err()
    );
}

#[cfg(unix)]
#[test]
fn profile_store_is_written_with_user_only_permissions() {
    use std::os::unix::fs::PermissionsExt as _;

    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("aos/hub-profiles.json");
    save_store(&path, &ProfileStore::default()).unwrap();
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        fs::metadata(path.parent().unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
}

fn seeded_two_profile_store() -> (tempfile::TempDir, PathBuf) {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("aos/hub-profiles.json");
    let far_future = now_secs().saturating_add(3600);
    let mut store = ProfileStore {
        schema_version: PROFILE_SCHEMA.into(),
        active_origin: Some("https://hub.staging.example".into()),
        profiles: BTreeMap::new(),
    };
    store.profiles.insert(
        "https://hub.staging.example".into(),
        StoredProfile {
            access_token: "staging-jwt".into(),
            access_expires_at: far_future,
            refresh_token: "aosr_staging".into(),
            refresh_expires_at: far_future + 86_400,
        },
    );
    store.profiles.insert(
        "https://hub.prod.example".into(),
        StoredProfile {
            access_token: "prod-jwt".into(),
            access_expires_at: far_future,
            refresh_token: "aosr_prod".into(),
            refresh_expires_at: far_future + 86_400,
        },
    );
    save_store(&path, &store).unwrap();
    (temp, path)
}

#[tokio::test]
async fn explicit_hub_resolves_matching_non_active_stored_profile() {
    let _guard = PROFILE_RESOLUTION.lock().await;
    let (_temp, path) = seeded_two_profile_store();

    // Staging is active, yet requesting production by explicit --hub must
    // resolve production's stored profile directly.
    prepare_registry_profile_at(&path, "https://hub.prod.example/")
        .await
        .unwrap();
    let (origin, token) = resolve_access(Some("https://hub.prod.example/"), None).unwrap();
    assert_eq!(origin, "https://hub.prod.example");
    assert_eq!(token.as_deref(), Some("prod-jwt"));

    // An unrelated public origin without a stored profile remains anonymous.
    prepare_registry_profile_at(&path, "https://public.oci.example")
        .await
        .unwrap();
    let (origin, token) = resolve_access(Some("https://public.oci.example"), None).unwrap();
    assert_eq!(origin, "https://public.oci.example");
    assert!(token.is_none());
}

#[tokio::test]
async fn profile_management_lists_shows_switches_and_removes_profiles() {
    let _guard = PROFILE_RESOLUTION.lock().await;
    let (_temp, path) = seeded_two_profile_store();

    let listed = list_profiles_at(&path).unwrap();
    assert_eq!(
        listed.active_origin.as_deref(),
        Some("https://hub.staging.example")
    );
    assert_eq!(listed.profiles.len(), 2);
    assert_eq!(listed.profiles[0].origin, "https://hub.prod.example");
    assert!(!listed.profiles[0].active);
    assert_eq!(listed.profiles[1].origin, "https://hub.staging.example");
    assert!(listed.profiles[1].active);

    let shown_active = show_profile_at(&path, None).unwrap();
    assert_eq!(shown_active.origin, "https://hub.staging.example");
    assert!(shown_active.active);

    let shown_prod = show_profile_at(&path, Some("https://hub.prod.example/")).unwrap();
    assert_eq!(shown_prod.origin, "https://hub.prod.example");
    assert!(!shown_prod.active);

    let switched = use_profile_at(&path, "https://hub.prod.example").unwrap();
    assert_eq!(switched.origin, "https://hub.prod.example");
    assert!(switched.active);
    let (origin, token) = resolve_access(None, None).unwrap();
    assert_eq!(origin, "https://hub.prod.example");
    assert_eq!(token.as_deref(), Some("prod-jwt"));

    let removed = remove_profile_at(&path, "https://hub.prod.example").unwrap();
    assert_eq!(removed.origin, "https://hub.prod.example");
    assert_eq!(
        removed.active_origin.as_deref(),
        Some("https://hub.staging.example")
    );
    assert!(show_profile_at(&path, Some("https://hub.prod.example")).is_err());
    assert!(remove_profile_at(&path, "https://hub.prod.example").is_err());
}

#[tokio::test]
async fn local_logout_removes_profile_without_remote_revocation() {
    let _guard = PROFILE_RESOLUTION.lock().await;
    let (_temp, path) = seeded_two_profile_store();

    let (logged_out, revoked) =
        logout_with_options_at(&path, Some("https://hub.staging.example"), true)
            .await
            .unwrap();
    assert_eq!(logged_out, "https://hub.staging.example");
    assert!(!revoked);

    let remaining = list_profiles_at(&path).unwrap();
    assert_eq!(
        remaining.active_origin.as_deref(),
        Some("https://hub.prod.example")
    );
    assert_eq!(remaining.profiles.len(), 1);
    assert_eq!(remaining.profiles[0].origin, "https://hub.prod.example");
    assert!(remaining.profiles[0].active);
}
