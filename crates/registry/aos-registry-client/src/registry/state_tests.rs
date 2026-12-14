//! Unit tests for registry state persistence, locking, and section updates.

use std::fs;
use std::sync::Arc;

use tempfile::TempDir;
use tokio::sync::{Barrier, oneshot};
use tokio::time::{Duration, timeout};

use super::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn registry_transactions_reload_state_after_waiting_for_the_lock() {
    let tmp = TempDir::new().unwrap();
    let path = Arc::new(tmp.path().join("aos-core.toml"));
    save_state(
        &path,
        &RegistryState {
            last_commit: Some("c0".into()),
            ..RegistryState::default()
        },
    )
    .unwrap();

    let first_holds_lock = Arc::new(Barrier::new(2));
    let release_first = Arc::new(Barrier::new(2));
    let first_path = Arc::clone(&path);
    let first_holds_lock_worker = Arc::clone(&first_holds_lock);
    let release_first_worker = Arc::clone(&release_first);
    let first = tokio::spawn(async move {
        let _transaction = RegistryStateLock::acquire(&first_path).await.unwrap();
        let observed = load_state(&first_path).unwrap().unwrap();
        assert_eq!(observed.last_commit.as_deref(), Some("c0"));
        first_holds_lock_worker.wait().await;
        release_first_worker.wait().await;

        save_state(
            &first_path,
            &RegistryState {
                last_commit: Some("c1".into()),
                ..observed
            },
        )
        .unwrap();
    });
    first_holds_lock.wait().await;

    let (second_started_tx, second_started_rx) = oneshot::channel();
    let (second_acquired_tx, mut second_acquired_rx) = oneshot::channel();
    let second_path = Arc::clone(&path);
    let second = tokio::spawn(async move {
        second_started_tx.send(()).unwrap();
        let _transaction = RegistryStateLock::acquire(&second_path).await.unwrap();
        second_acquired_tx.send(()).unwrap();
        let observed = load_state(&second_path).unwrap().unwrap();
        assert_eq!(observed.last_commit.as_deref(), Some("c1"));

        save_state(
            &second_path,
            &RegistryState {
                last_commit: Some("c2".into()),
                ..observed
            },
        )
        .unwrap();
    });
    second_started_rx.await.unwrap();
    assert!(
        timeout(Duration::from_millis(100), &mut second_acquired_rx)
            .await
            .is_err(),
        "the second registry transaction acquired a held lock"
    );

    release_first.wait().await;
    first.await.unwrap();
    second_acquired_rx.await.unwrap();
    second.await.unwrap();

    let final_state = load_state(&path).unwrap().unwrap();
    assert_eq!(final_state.last_commit.as_deref(), Some("c2"));

    let _replay = RegistryStateLock::acquire(&path).await.unwrap();
    let replay_base = load_state(&path).unwrap().unwrap();
    assert_ne!(
        replay_base.last_commit.as_deref(),
        Some("c0"),
        "a delayed c1 worker must observe c2 and reject its stale base"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn independent_registry_transactions_do_not_block_each_other() {
    let tmp = TempDir::new().unwrap();
    let first_path = tmp.path().join("first.toml");
    let second_path = tmp.path().join("second.toml");
    let _first = RegistryStateLock::acquire(&first_path).await.unwrap();

    timeout(
        Duration::from_secs(1),
        RegistryStateLock::acquire(&second_path),
    )
    .await
    .expect("independent registry lock timed out")
    .unwrap();
}

#[test]
fn interrupted_atomic_replacement_preserves_the_published_state() {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("aos-core.toml");
    fs::write(&path, "published state\n").unwrap();

    let pending = prepare_state_replacement(&path, b"pending state\n").unwrap();
    drop(pending);

    assert_eq!(fs::read_to_string(path).unwrap(), "published state\n");
}

#[test]
fn load_state_from_registry_file() {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("aos-core.toml");
    fs::write(
        &path,
        r#"
[registry]
name = "aos-core"
url = "https://registry.aos.dev/core"

[registry.signing]
required = true
public_key = "aos-core:Ed25519:base64keyhere"

[registry.state]
last_commit = "abc123def456"
floor = "1.4.2"
bucket = 183
retained = ["1.0.0", "1.4.0", "1.4.2"]
last_update = "2026-02-13T10:30:00Z"
"#,
    )
    .unwrap();

    let state = load_state(&path).unwrap().unwrap();
    assert_eq!(state.last_commit.unwrap(), "abc123def456");
    assert_eq!(state.floor.unwrap(), "1.4.2");
    assert_eq!(state.bucket.unwrap(), 183);
    assert_eq!(state.retained, vec!["1.0.0", "1.4.0", "1.4.2"]);
    assert_eq!(state.last_update.unwrap(), "2026-02-13T10:30:00Z");
}

#[test]
fn load_state_returns_none_when_no_state_section() {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("aos-core.toml");
    fs::write(
        &path,
        r#"
[registry]
name = "aos-core"
url = "https://registry.aos.dev/core"
"#,
    )
    .unwrap();

    let state = load_state(&path).unwrap();
    assert!(state.is_none());
}

#[test]
fn load_state_returns_none_when_file_missing() {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("nonexistent.toml");
    let state = load_state(&path).unwrap();
    assert!(state.is_none());
}

#[test]
fn save_state_updates_file_preserving_definition() {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("aos-core.toml");
    fs::write(
        &path,
        r#"[registry]
name = "aos-core"
url = "https://registry.aos.dev/core"
priority = 500

[registry.signing]
required = true
public_key = "aos-core:Ed25519:base64keyhere"
"#,
    )
    .unwrap();

    let state = RegistryState {
        last_commit: Some("deadbeef".into()),
        last_roster_commit: Some("feedface".into()),
        floor: Some("1.4.2".into()),
        bucket: Some(183),
        retained: vec!["1.0.0".into(), "1.4.0".into(), "1.4.2".into()],
        last_update: Some("2026-02-16T12:00:00Z".into()),
        ..RegistryState::default()
    };
    save_state(&path, &state).unwrap();

    // State round-trips through load_state.
    let loaded = load_state(&path).unwrap().unwrap();
    assert_eq!(loaded.last_commit.as_deref(), Some("deadbeef"));
    assert_eq!(loaded.last_roster_commit.as_deref(), Some("feedface"));
    assert_eq!(loaded.floor.as_deref(), Some("1.4.2"));
    assert_eq!(loaded.bucket, Some(183));
    assert_eq!(loaded.retained, vec!["1.0.0", "1.4.0", "1.4.2"]);

    // The existing definition (url, signing) is preserved.
    let content = fs::read_to_string(&path).unwrap();
    let rf: RegistryFile = toml::from_str(&content).unwrap();
    assert_eq!(
        rf.registry.url.as_deref(),
        Some("https://registry.aos.dev/core")
    );
    assert!(rf.registry.signing.is_some());
}

#[test]
fn save_state_replaces_existing_state() {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("aos-core.toml");
    fs::write(
        &path,
        r#"[registry]
name = "aos-core"
url = "https://registry.aos.dev/core"

[registry.state]
last_commit = "old_commit"
last_update = "2026-01-01T00:00:00Z"
"#,
    )
    .unwrap();

    let state = RegistryState {
        last_commit: Some("new_commit".into()),
        last_roster_commit: Some("new_roster_commit".into()),
        floor: Some("1.4.2".into()),
        bucket: Some(183),
        retained: vec!["1.4.2".into()],
        last_update: Some("2026-02-16T12:00:00Z".into()),
        ..RegistryState::default()
    };
    save_state(&path, &state).unwrap();

    let content = fs::read_to_string(&path).unwrap();
    assert!(!content.contains("old_commit"));

    let loaded = load_state(&path).unwrap().unwrap();
    assert_eq!(loaded.last_commit.as_deref(), Some("new_commit"));
    assert_eq!(
        loaded.last_roster_commit.as_deref(),
        Some("new_roster_commit")
    );
    assert_eq!(loaded.floor.as_deref(), Some("1.4.2"));
    assert_eq!(loaded.bucket, Some(183));
    assert_eq!(loaded.retained, vec!["1.4.2"]);

    // The definition is preserved across the rewrite.
    let rf: RegistryFile = toml::from_str(&content).unwrap();
    assert_eq!(
        rf.registry.url.as_deref(),
        Some("https://registry.aos.dev/core")
    );
}

#[test]
fn save_state_creates_minimal_overlay_when_absent() {
    let tmp = TempDir::new().unwrap();
    // A nested path that does not exist yet — parents are created and a
    // pure `[registry.state]` overlay (no url/name) is written, as for a
    // seeded registry's first sync.
    let path = tmp.path().join("config/registries.d/aos-core.toml");

    let state = RegistryState {
        last_commit: Some("deadbeef".into()),
        floor: Some("1.4.2".into()),
        ..RegistryState::default()
    };
    save_state(&path, &state).unwrap();

    let content = fs::read_to_string(&path).unwrap();
    let rf: RegistryFile = toml::from_str(&content).unwrap();
    assert!(rf.registry.url.is_none());
    assert!(rf.registry.name.is_none());
    let loaded = rf.registry.state.unwrap();
    assert_eq!(loaded.last_commit.as_deref(), Some("deadbeef"));
    assert_eq!(loaded.floor.as_deref(), Some("1.4.2"));
}

#[test]
fn upsert_signing_key_round_trips_path_and_command_sources() {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("aos-core.toml");
    fs::write(
        &path,
        r#"[registry]
name = "aos-core"
url = "https://registry.aos.dev/core"

[registry.signing_keys]
alice = "/run/secrets/alice"
"#,
    )
    .unwrap();

    // Add a command source alongside the existing path source.
    upsert_signing_key(
        &path,
        "bob",
        &SigningKeySource::Spec(crate::types::SigningKeySpec {
            path: None,
            command: Some("pass show apm/bob".to_string()),
        }),
    )
    .unwrap();

    let content = fs::read_to_string(&path).unwrap();
    assert!(content.contains("\"bob\" = { command = \"pass show apm/bob\" }"));
    // The user-edited [registry] header is preserved.
    assert!(content.contains("name = \"aos-core\""));

    // Both forms parse back through the untagged enum.
    let rf: crate::types::RegistryFile = toml::from_str(&content).unwrap();
    let keys = &rf.registry.signing_keys;
    assert_eq!(
        keys.get("alice").and_then(|s| s.path()),
        Some("/run/secrets/alice")
    );
    assert_eq!(keys.get("alice").and_then(|s| s.command()), None);
    assert_eq!(
        keys.get("bob").and_then(|s| s.command()),
        Some("pass show apm/bob")
    );
    assert_eq!(keys.get("bob").and_then(|s| s.path()), None);
}

#[test]
fn save_state_preserves_other_sections() {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("test.toml");
    fs::write(
        &path,
        r#"[registry]
name = "test"
url = "https://example.com"

[registry.state]
last_commit = "old"

[registry.signing]
required = false
public_key = "test:Ed25519:abc"
"#,
    )
    .unwrap();

    let state = RegistryState {
        last_commit: Some("new".into()),
        last_update: None,
        ..RegistryState::default()
    };
    save_state(&path, &state).unwrap();

    let content = fs::read_to_string(&path).unwrap();
    let rf: RegistryFile = toml::from_str(&content).unwrap();
    assert_eq!(
        rf.registry.state.unwrap().last_commit.as_deref(),
        Some("new")
    );
    // The signing section is preserved across the rewrite.
    let signing = rf.registry.signing.unwrap();
    assert!(!signing.required);
    assert_eq!(signing.public_key.as_deref(), Some("test:Ed25519:abc"));
}

#[test]
fn save_upload_auth_round_trips_and_preserves_other_sections() {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("aos-core.toml");
    fs::write(
        &path,
        r#"[registry]
name = "aos-core"
url = "https://registry.aos.dev/core"

[registry.signing_keys]
alice = "/run/secrets/alice"

[registry.state]
last_commit = "abc123"
"#,
    )
    .unwrap();

    let upload = RegistryUploadAuthConfig {
        upload_urls: vec!["s3://bucket/".to_string(), "file:///mirror".to_string()],
        s3_endpoint: Some("https://s3.example".to_string()),
        ssh_ask_pass: true,
        ..RegistryUploadAuthConfig::default()
    };
    save_upload_auth(&path, &upload).unwrap();

    let content = fs::read_to_string(&path).unwrap();
    // The section lands between the existing user-owned sections,
    // which are preserved byte for byte.
    assert!(content.contains("name = \"aos-core\""), "{content}");
    assert!(
        content.contains("alice = \"/run/secrets/alice\""),
        "{content}"
    );
    assert!(content.contains("last_commit = \"abc123\""), "{content}");

    let rf: RegistryFile = toml::from_str(&content).unwrap();
    assert_eq!(rf.registry.upload_auth.unwrap(), upload);
}

#[test]
fn save_upload_auth_replaces_existing_section_in_place() {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("aos-core.toml");
    fs::write(
        &path,
        r#"[registry]
name = "aos-core"
url = "https://registry.aos.dev/core"

[registry.upload_auth]
upload_urls = ["s3://old/"]
token = "old-token"

[registry.state]
last_commit = "abc123"
"#,
    )
    .unwrap();

    let upload = RegistryUploadAuthConfig {
        upload_urls: vec!["s3://new/".to_string()],
        ..RegistryUploadAuthConfig::default()
    };
    save_upload_auth(&path, &upload).unwrap();

    let content = fs::read_to_string(&path).unwrap();
    assert!(!content.contains("s3://old/"), "{content}");
    assert!(!content.contains("old-token"), "{content}");
    assert!(content.contains("last_commit = \"abc123\""), "{content}");
    let rf: RegistryFile = toml::from_str(&content).unwrap();
    assert_eq!(rf.registry.upload_auth.unwrap(), upload);
}

#[test]
fn save_upload_auth_removes_section_when_fully_default() {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("aos-core.toml");
    fs::write(
        &path,
        r#"[registry]
name = "aos-core"
url = "https://registry.aos.dev/core"

[registry.upload_auth]
upload_urls = ["s3://bucket/"]

[registry.state]
last_commit = "abc123"
"#,
    )
    .unwrap();

    save_upload_auth(&path, &RegistryUploadAuthConfig::default()).unwrap();

    let content = fs::read_to_string(&path).unwrap();
    assert!(!content.contains("[registry.upload_auth]"), "{content}");
    assert!(content.contains("last_commit = \"abc123\""), "{content}");
    let rf: RegistryFile = toml::from_str(&content).unwrap();
    assert!(rf.registry.upload_auth.is_none());
}
