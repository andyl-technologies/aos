//! Signed surface fixtures for default catalog selection and draft isolation.

use std::collections::BTreeMap;

use anyhow::Result;
use aos_registry_format::object::{self, ObjectKind, Oid, TreeEntry};
use aos_registry_format::sshsig;
use aos_registry_format::tag::render_tag_payload;
use ed25519_dalek::SigningKey;

use super::index_registry;
use crate::fetch::SurfaceFetch;
use aos_hub_db::db::Database;
use aos_hub_db::db::RegistryRecord;

#[derive(Default)]
struct CatalogSurface {
    objects: BTreeMap<String, Vec<u8>>,
}

impl CatalogSurface {
    fn object(&mut self, kind: ObjectKind, body: &[u8]) -> Oid {
        let oid = object::hash_object(kind, body);
        self.objects
            .insert(oid.loose_path(), object::encode_loose(kind, body).unwrap());
        oid
    }

    fn tree(&mut self, entries: &[(&str, &str, Oid)]) -> Oid {
        let entries = entries
            .iter()
            .map(|(mode, name, oid)| TreeEntry {
                mode: (*mode).into(),
                name: (*name).into(),
                oid: *oid,
            })
            .collect::<Vec<_>>();
        self.object(ObjectKind::Tree, &object::encode_tree(&entries))
    }

    fn commit(&mut self, description: &str, when: i64, key: &SigningKey) -> Oid {
        let registry = self.object(ObjectKind::Blob, b"[registry]\nname = \"Fixture\"\n");
        let package = format!(
            r#"[package]
name = "example"
description = "{description}"
license = "MIT"
maintainer = "fixture"

[[versions]]
version = "1.0.0"

[versions.platforms.x86_64-linux]
store_path = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-example"
closure_size = 1
source_drv = ""
source_nar_hash = ""
"#
        );
        let package = self.object(ObjectKind::Blob, package.as_bytes());
        let bucket = self.tree(&[("100644", "example.toml", package)]);
        let packages = self.tree(&[("40000", "00", bucket)]);
        let root = self.tree(&[
            ("40000", "packages", packages),
            ("100644", "registry.toml", registry),
        ]);
        let headers = format!(
            "tree {root}\nauthor Fixture <fixture@example.org> {when} +0000\ncommitter Fixture <fixture@example.org> {when} +0000\n"
        );
        let payload = format!("{headers}\nCatalog\n");
        let armor = sshsig::sign_armored(payload.as_bytes(), key);
        let signature = armor.trim_end().replace('\n', "\n ");
        let commit = format!("{headers}gpgsig-sha256 {signature}\n\nCatalog\n");
        self.object(ObjectKind::Commit, commit.as_bytes())
    }

    fn tag(&mut self, name: &str, target: Oid, target_type: &str, key: &SigningKey) -> Oid {
        let body = render_tag_payload(name, &target.to_hex(), target_type, "Fixture", 1).unwrap();
        let armor = sshsig::sign_armored(body.as_bytes(), key);
        self.object(ObjectKind::Tag, format!("{body}{armor}").as_bytes())
    }

    fn channel(&mut self, target: Oid, key: &SigningKey) {
        let body = render_tag_payload("stable", &target.to_hex(), "tag", "Fixture", 1).unwrap();
        let armor = sshsig::sign_armored(body.as_bytes(), key);
        for bucket in 0..=255 {
            self.objects.insert(
                format!("channels/stable/{bucket:02x}"),
                format!("{body}{armor}").into_bytes(),
            );
        }
    }

    fn refs(&mut self, frontier: Oid, draft: Oid, releases: &[(&str, Oid)]) {
        let mut refs =
            format!("{frontier}\trefs/heads/stable\n{draft}\trefs/heads/maintainer/candidate\n");
        for (name, oid) in releases {
            refs.push_str(&format!("{oid}\trefs/tags/{name}\n"));
        }
        self.objects.insert("info/refs".into(), refs.into_bytes());
        self.objects
            .insert("HEAD".into(), b"ref: refs/heads/stable\n".to_vec());
    }
}

#[async_trait::async_trait]
impl SurfaceFetch for CatalogSurface {
    async fn fetch(&self, path: &str) -> Result<Option<Vec<u8>>> {
        Ok(self.objects.get(path).cloned())
    }

    fn describe(&self) -> String {
        "signed-catalog-fixture".into()
    }
}

async fn registry(db: &Database, key: &SigningKey) -> RegistryRecord {
    let trusted = sshsig::trusted_key_line("fixture", &key.verifying_key());
    let id = db
        .register_registry("signed-catalog-fixture", &[trusted], true)
        .await
        .unwrap();
    db.registry_by_id(id).await.unwrap().unwrap()
}

#[tokio::test]
async fn signed_draft_updates_stay_private_until_release_and_channel_selection() {
    let db = Database::open_in_memory().await.unwrap();
    let key = SigningKey::from_bytes(&[7; 32]);
    let registry = registry(&db, &key).await;
    let mut surface = CatalogSurface::default();
    let released = surface.commit("Released catalog", 10, &key);
    let draft = surface.commit("Newer draft catalog", 100, &key);
    let release_tag = surface.tag("1.0.0", released, "commit", &key);
    surface.refs(released, draft, &[("1.0.0", release_tag)]);
    surface.channel(release_tag, &key);

    let first = index_registry(&db, &surface, &registry, None)
        .await
        .unwrap();
    assert_eq!(first.packages, 1);
    assert_eq!(first.channels, 1);
    assert_eq!(
        db.list_packages(registry.id).await.unwrap()[0].description,
        "Released catalog"
    );
    assert_eq!(
        db.default_browse_release(registry.id)
            .await
            .unwrap()
            .as_deref(),
        Some("1.0.0")
    );

    let unchanged = index_registry(&db, &surface, &registry, None)
        .await
        .unwrap();
    assert!(unchanged.incremental);

    let revised = surface.commit("Updated newer draft", 200, &key);
    surface.refs(released, revised, &[("1.0.0", release_tag)]);
    index_registry(&db, &surface, &registry, None)
        .await
        .unwrap();
    assert_eq!(
        db.list_packages(registry.id).await.unwrap()[0].description,
        "Released catalog"
    );

    let final_tag = surface.tag("2.0.0", revised, "commit", &key);
    surface.refs(
        released,
        revised,
        &[("1.0.0", release_tag), ("2.0.0", final_tag)],
    );
    index_registry(&db, &surface, &registry, None)
        .await
        .unwrap();
    assert_eq!(db.list_releases(registry.id).await.unwrap().len(), 2);
    assert_eq!(
        db.list_packages(registry.id).await.unwrap()[0].description,
        "Released catalog"
    );
    assert_eq!(
        db.release_browse_packages(registry.id, "2.0.0")
            .await
            .unwrap()
            .unwrap()[0]
            .package
            .description,
        "Updated newer draft"
    );

    // Mutable signed partitions advance while info/refs remains unchanged.
    surface.channel(final_tag, &key);
    let advanced = index_registry(&db, &surface, &registry, None)
        .await
        .unwrap();
    assert!(!advanced.incremental);
    assert_eq!(
        db.list_packages(registry.id).await.unwrap()[0].description,
        "Updated newer draft"
    );
    assert_eq!(
        db.default_browse_release(registry.id)
            .await
            .unwrap()
            .as_deref(),
        Some("2.0.0")
    );
    assert!(
        index_registry(&db, &surface, &registry, None)
            .await
            .unwrap()
            .incremental
    );
}

#[tokio::test]
async fn released_tag_without_default_channel_has_only_historical_catalog() {
    let db = Database::open_in_memory().await.unwrap();
    let key = SigningKey::from_bytes(&[8; 32]);
    let registry = registry(&db, &key).await;
    let mut surface = CatalogSurface::default();
    let released = surface.commit("Released catalog", 10, &key);
    let tag = surface.tag("1.0.0", released, "commit", &key);
    surface.objects.insert(
        "info/refs".into(),
        format!("{tag}\trefs/tags/1.0.0\n").into_bytes(),
    );

    let outcome = index_registry(&db, &surface, &registry, None)
        .await
        .unwrap();
    assert_eq!(outcome.packages, 0);
    assert_eq!(outcome.releases, 1);
    assert!(db.list_packages(registry.id).await.unwrap().is_empty());
    assert!(
        db.default_browse_release(registry.id)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        db.release_browse_packages(registry.id, "1.0.0")
            .await
            .unwrap()
            .unwrap()
            .len(),
        1
    );
}

#[tokio::test]
async fn candidate_admission_authenticates_exact_release_without_advancing_distribution() {
    use aos_registry_format::staging::{
        STAGE_SCHEMA, StageObject, StagePointer, StageRevision, inventory_digest,
    };
    use sha2::{Digest as _, Sha256};

    let db = Database::open_in_memory().await.unwrap();
    let key = SigningKey::from_bytes(&[9; 32]);
    let registry = registry(&db, &key).await;
    let mut surface = CatalogSurface::default();
    let released = surface.commit("Released catalog", 10, &key);
    let candidate = surface.commit("Candidate catalog", 100, &key);
    let release_tag = surface.tag("1.0.0", released, "commit", &key);
    let candidate_tag = surface.tag("2.0.0", candidate, "commit", &key);
    surface.refs(released, candidate, &[("1.0.0", release_tag)]);
    surface.channel(release_tag, &key);
    let current_refs = surface.objects.get("info/refs").unwrap();
    let mut proposed_refs = current_refs.clone();
    proposed_refs.extend_from_slice(format!("{candidate_tag}\trefs/tags/2.0.0\n").as_bytes());
    let pack_name = format!("pack-{}.pack", "d".repeat(64));
    let inventory = vec![StageObject {
        path: format!("releases/2/0/0/objects/pack/{pack_name}"),
        sha256: format!("sha256:{}", "d".repeat(64)),
        byte_size: 1,
        kind: "git-pack".into(),
        media_type: "application/octet-stream".into(),
    }];
    let revision = StageRevision {
        schema: STAGE_SCHEMA.into(),
        id: "candidate".into(),
        registry: registry.slug.clone(),
        revision: 1,
        release_id: "2.0.0".into(),
        source_branch: "maintainer/candidate".into(),
        commit: candidate.to_hex(),
        container: None,
        inventory_digest: inventory_digest(&inventory).unwrap(),
        inventory,
        publication: vec![
            StagePointer {
                path: "info/refs".into(),
                bytes: proposed_refs,
                expected_sha256: Some(format!(
                    "sha256:{}",
                    hex::encode(Sha256::digest(current_refs))
                )),
            },
            StagePointer {
                path: "releases/2/0/0/objects/info/packs".into(),
                bytes: format!("P {pack_name}\n").into_bytes(),
                expected_sha256: None,
            },
        ],
        store_roots: vec![],
    };

    super::staging::validate_candidate(&db, &surface, &registry, &revision)
        .await
        .unwrap();
    assert!(db.list_releases(registry.id).await.unwrap().is_empty());

    let mut wrong_commit = revision.clone();
    wrong_commit.commit = released.to_hex();
    assert!(
        super::staging::validate_candidate(&db, &surface, &registry, &wrong_commit)
            .await
            .is_err()
    );

    let mut moved_channel = revision.clone();
    moved_channel.publication[0].bytes =
        String::from_utf8(moved_channel.publication[0].bytes.clone())
            .unwrap()
            .replace(
                &format!("{released}\trefs/heads/stable"),
                &format!("{candidate}\trefs/heads/stable"),
            )
            .into_bytes();
    assert!(
        super::staging::validate_candidate(&db, &surface, &registry, &moved_channel)
            .await
            .is_err()
    );

    let mut replaced_release = revision.clone();
    replaced_release.publication[0].bytes =
        String::from_utf8(replaced_release.publication[0].bytes.clone())
            .unwrap()
            .replace(
                &format!("{release_tag}\trefs/tags/1.0.0"),
                &format!("{candidate_tag}\trefs/tags/1.0.0"),
            )
            .into_bytes();
    assert!(
        super::staging::validate_candidate(&db, &surface, &registry, &replaced_release)
            .await
            .is_err()
    );

    let mut default_workspace = revision.clone();
    default_workspace.source_branch = "stable".into();
    assert!(
        super::staging::validate_candidate(&db, &surface, &registry, &default_workspace)
            .await
            .is_err()
    );

    let mut unrelated_tag = revision.clone();
    unrelated_tag.publication[0]
        .bytes
        .extend_from_slice(format!("{candidate_tag}\trefs/tags/unrelated\n").as_bytes());
    assert!(
        super::staging::validate_candidate(&db, &surface, &registry, &unrelated_tag)
            .await
            .is_err()
    );

    let mut unrelated_pointer = revision.clone();
    unrelated_pointer.publication.push(StagePointer {
        path: "web/config.json".into(),
        bytes: b"unrelated pointer".to_vec(),
        expected_sha256: None,
    });
    assert!(
        super::staging::validate_candidate(&db, &surface, &registry, &unrelated_pointer)
            .await
            .is_err()
    );

    let mut stale_pointer = revision;
    stale_pointer.publication[0].expected_sha256 = None;
    assert!(
        super::staging::validate_candidate(&db, &surface, &registry, &stale_pointer)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn indexer_enforces_monotonic_key_roster_version_floor() {
    let key = SigningKey::from_bytes(&[17_u8; 32]);
    let trusted = sshsig::trusted_key_line("fixture", &key.verifying_key());
    let db = Database::open_in_memory().await.unwrap();
    let registry_id = db
        .register_registry("roster-floor-indexer", &[trusted.clone()], true)
        .await
        .unwrap();
    let registry = db.registry_by_id(registry_id).await.unwrap().unwrap();

    let commit_with_keys = |surface: &mut CatalogSurface, keys_toml: &str, when: i64| -> Oid {
        let reg_blob = surface.object(ObjectKind::Blob, b"[registry]\nname = \"RosterFloor\"\n");
        let keys_blob = surface.object(ObjectKind::Blob, keys_toml.as_bytes());
        let root = surface.tree(&[
            ("100644", "keys.toml", keys_blob),
            ("100644", "registry.toml", reg_blob),
        ]);
        let headers = format!(
            "tree {root}\nauthor Fixture <fixture@example.org> {when} +0000\ncommitter Fixture <fixture@example.org> {when} +0000\n"
        );
        let payload = format!("{headers}\nRoster\n");
        let armor = sshsig::sign_armored(payload.as_bytes(), &key);
        let signature = armor.trim_end().replace('\n', "\n ");
        let commit = format!("{headers}gpgsig-sha256 {signature}\n\nRoster\n");
        surface.object(ObjectKind::Commit, commit.as_bytes())
    };

    // PUB-I2: first index with `version = 2` in `keys.toml` persists floor = 2.
    let mut surface_v2 = CatalogSurface::default();
    let keys_v2 =
        format!("schema = 1\nversion = 2\n\n[[keys]]\nid = \"maint\"\nkey = \"{trusted}\"\n");
    let c2 = commit_with_keys(&mut surface_v2, &keys_v2, 100);
    surface_v2.refs(c2, c2, &[]);
    index_registry(&db, &surface_v2, &registry, None)
        .await
        .unwrap();
    assert_eq!(
        db.key_roster_version_floor(registry_id).await.unwrap(),
        Some(2),
        "production indexer path must persist keys.toml version floor"
    );

    // Lower roster version (`version = 1`) MUST be rejected by the indexer!
    let mut surface_v1 = CatalogSurface::default();
    let keys_v1 =
        format!("schema = 1\nversion = 1\n\n[[keys]]\nid = \"maint\"\nkey = \"{trusted}\"\n");
    let c1 = commit_with_keys(&mut surface_v1, &keys_v1, 101);
    surface_v1.refs(c1, c1, &[]);
    assert!(
        index_registry(&db, &surface_v1, &registry, None)
            .await
            .is_err(),
        "indexer must reject a snapshot whose keys.toml version regresses below the recorded floor"
    );
    assert_eq!(
        db.key_roster_version_floor(registry_id).await.unwrap(),
        Some(2)
    );

    // Monotonic advance (`version = 3`) succeeds and advances floor to 3.
    let mut surface_v3 = CatalogSurface::default();
    let keys_v3 =
        format!("schema = 1\nversion = 3\n\n[[keys]]\nid = \"maint\"\nkey = \"{trusted}\"\n");
    let c3 = commit_with_keys(&mut surface_v3, &keys_v3, 102);
    surface_v3.refs(c3, c3, &[]);
    index_registry(&db, &surface_v3, &registry, None)
        .await
        .unwrap();
    assert_eq!(
        db.key_roster_version_floor(registry_id).await.unwrap(),
        Some(3)
    );
}

#[tokio::test]
async fn concurrent_duplicate_index_runs_coalesce_without_cas_collision() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct CountingSlowSurface {
        inner: CatalogSurface,
        refs_fetches: Arc<AtomicUsize>,
        object_fetches: Arc<AtomicUsize>,
    }

    #[async_trait::async_trait]
    impl SurfaceFetch for CountingSlowSurface {
        async fn fetch(&self, path: &str) -> Result<Option<Vec<u8>>> {
            if path == "info/refs" {
                self.refs_fetches.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(std::time::Duration::from_millis(25)).await;
            } else if path.starts_with("objects/") {
                self.object_fetches.fetch_add(1, Ordering::SeqCst);
            }
            self.inner.fetch(path).await
        }

        fn describe(&self) -> String {
            "counting-slow-surface".into()
        }
    }

    let db = Database::open_in_memory().await.unwrap();
    let key = SigningKey::from_bytes(&[19; 32]);
    let reg = registry(&db, &key).await;
    let mut inner = CatalogSurface::default();
    let released = inner.commit("Coalesced catalog", 10, &key);
    let release_tag = inner.tag("1.0.0", released, "commit", &key);
    inner.refs(released, released, &[("1.0.0", release_tag)]);
    inner.channel(release_tag, &key);

    let refs_fetches = Arc::new(AtomicUsize::new(0));
    let object_fetches = Arc::new(AtomicUsize::new(0));
    let surface = CountingSlowSurface {
        inner,
        refs_fetches: Arc::clone(&refs_fetches),
        object_fetches: Arc::clone(&object_fetches),
    };

    let (first, second) = tokio::join!(
        super::index_and_record(&db, &surface, &reg),
        super::index_and_record(&db, &surface, &reg),
    );
    let first = first.unwrap();
    let second = second.unwrap();

    assert_eq!(first.commit, released.to_hex());
    assert_eq!(second.commit, released.to_hex());
    assert_eq!(first.packages, 1);
    assert_eq!(second.packages, 1);
    assert_eq!(
        db.index_status(reg.id).await.unwrap().unwrap().state,
        "fresh"
    );
}

#[tokio::test]
async fn follower_arriving_after_leader_fetch_does_not_drop_channel_partition_rollout() {
    use std::sync::Arc;
    use tokio::sync::{Notify, RwLock};

    struct MutableSurface {
        inner: Arc<RwLock<CatalogSurface>>,
        leader_read_channels: Arc<Notify>,
        release_leader: Arc<Notify>,
        channel_ff_calls: Arc<std::sync::atomic::AtomicUsize>,
    }

    #[async_trait::async_trait]
    impl SurfaceFetch for MutableSurface {
        async fn fetch(&self, path: &str) -> Result<Option<Vec<u8>>> {
            let bytes = {
                let guard = self.inner.read().await;
                guard.fetch(path).await?
            };
            if path == "channels/stable/ff"
                && self
                    .channel_ff_calls
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                    == 0
            {
                // Leader has already observed `info/refs` and every partition at 1.0.0.
                // Hold the leader here while channel partitions roll to 1.1.0 and a
                // follower enters the single-flight queue after `fetch_started_seq`.
                self.leader_read_channels.notify_one();
                self.release_leader.notified().await;
            }
            Ok(bytes)
        }

        fn describe(&self) -> String {
            "mutable-channel-surface".into()
        }
    }

    let db = Arc::new(Database::open_in_memory().await.unwrap());
    let key = SigningKey::from_bytes(&[23; 32]);
    let reg = registry(&db, &key).await;

    let mut inner = CatalogSurface::default();
    let c1 = inner.commit("Release 1.0.0", 10, &key);
    let t1 = inner.tag("1.0.0", c1, "commit", &key);
    let c2 = inner.commit("Release 1.1.0", 20, &key);
    let t2 = inner.tag("1.1.0", c2, "commit", &key);
    // Both releases are already in `info/refs`, while channel partitions still point at 1.0.0.
    inner.refs(c2, c2, &[("1.0.0", t1), ("1.1.0", t2)]);
    inner.channel(t1, &key);

    let shared = Arc::new(RwLock::new(inner));
    let leader_read_channels = Arc::new(Notify::new());
    let release_leader = Arc::new(Notify::new());
    let surface = Arc::new(MutableSurface {
        inner: Arc::clone(&shared),
        leader_read_channels: Arc::clone(&leader_read_channels),
        release_leader: Arc::clone(&release_leader),
        channel_ff_calls: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
    });

    // Leader starts, reads all 1.0.0 partitions, and pauses before committing.
    let db_a = Arc::clone(&db);
    let surf_a = Arc::clone(&surface);
    let reg_a = reg.clone();
    let leader =
        tokio::spawn(async move { super::index_and_record(&db_a, surf_a.as_ref(), &reg_a).await });
    leader_read_channels.notified().await;

    // Roll channel partitions forward to 1.1.0 WITHOUT changing `info/refs`,
    // then trigger the follower after the leader already began fetching.
    shared.write().await.channel(t2, &key);

    let db_b = Arc::clone(&db);
    let surf_b = Arc::clone(&surface);
    let reg_b = reg.clone();
    let follower =
        tokio::spawn(async move { super::index_and_record(&db_b, surf_b.as_ref(), &reg_b).await });
    tokio::task::yield_now().await;
    release_leader.notify_one();

    leader.await.unwrap().unwrap();
    follower.await.unwrap().unwrap();

    // Follower must NOT coalesce away the post-fetch channel rollout.
    assert_eq!(
        db.default_browse_release(reg.id).await.unwrap().as_deref(),
        Some("1.1.0"),
        "post-fetch channel partition rollout must be indexed by the waiting follower"
    );
    assert!(
        surface
            .channel_ff_calls
            .load(std::sync::atomic::Ordering::SeqCst)
            >= 2,
        "follower arriving after fetch_started_seq must execute its own pass"
    );
}

#[tokio::test]
async fn auto_claimed_build_lease_lifecycle_handles_success_failure_busy_and_expired_takeover() {
    struct FailingFetch;

    #[async_trait::async_trait]
    impl SurfaceFetch for FailingFetch {
        async fn fetch(&self, _path: &str) -> Result<Option<Vec<u8>>> {
            anyhow::bail!("simulated invalid surface failure")
        }

        fn describe(&self) -> String {
            "failing-surface".into()
        }
    }

    let db = Database::open_in_memory().await.unwrap();
    let key = SigningKey::from_bytes(&[29; 32]);
    let reg = registry(&db, &key).await;
    let mut surface = CatalogSurface::default();
    let c1 = surface.commit("Initial release", 10, &key);
    let t1 = surface.tag("1.0.0", c1, "commit", &key);
    surface.refs(c1, c1, &[("1.0.0", t1)]);
    surface.channel(t1, &key);

    // 1. Seed initial index, then verify a second run auto-claims and completes the lease
    //    (proving no leaked `building` lease remains because a fresh claim acquires immediately).
    super::index_and_record(&db, &surface, &reg).await.unwrap();
    let second = super::index_and_record(&db, &surface, &reg).await.unwrap();
    assert!(second.incremental);
    assert!(!second.pending);
    let now = aos_hub_model::clock::now_unix_secs();
    let probe_id = "1".repeat(32);
    let probe = db
        .claim_registry_index_build(reg.id, &probe_id, now, 60)
        .await
        .unwrap();
    let aos_hub_db::db::RegistryIndexBuildClaim::Acquired {
        owner_token: probe_token,
        ..
    } = probe
    else {
        panic!("auto-claimed lease remained active after successful completion: {probe:?}");
    };
    db.fail_registry_index_build(reg.id, &probe_id, &probe_token, "release probe", now)
        .await
        .unwrap();

    // 2. A failed index pass must release its auto-claimed lease as `failed`
    //    so another replica can immediately claim the registry.
    assert!(
        super::index_registry(&db, &FailingFetch, &reg, None)
            .await
            .is_err()
    );

    // 3. Another replica holding an active lease (`Busy`):
    //    - best-effort tick (`skip_if_lease_busy: true`) skips cleanly with `pending = true`
    //    - explicit caller (`skip_if_lease_busy: false`) surfaces `IndexBuildLeaseBusy`
    //      without regressing the healthy `fresh` index to `failed`.
    let active_build_id = "b".repeat(32);
    let claim = db
        .claim_registry_index_build(reg.id, &active_build_id, now, 300)
        .await
        .unwrap();
    let aos_hub_db::db::RegistryIndexBuildClaim::Acquired { owner_token, .. } = claim else {
        panic!("failed index pass leaked its auto-claimed build lease: {claim:?}");
    };

    let skipped = super::index_and_record_with_options(
        &db,
        &surface,
        &reg,
        None,
        None,
        super::IndexOptions {
            skip_if_lease_busy: true,
            ..super::IndexOptions::default()
        },
    )
    .await
    .unwrap();
    assert!(skipped.pending);

    let busy_err = super::index_and_record(&db, &surface, &reg)
        .await
        .unwrap_err();
    assert!(
        busy_err
            .downcast_ref::<super::IndexBuildLeaseBusy>()
            .is_some(),
        "expected IndexBuildLeaseBusy, got {busy_err:#}"
    );
    assert_eq!(
        db.index_status(reg.id).await.unwrap().unwrap().state,
        "fresh",
        "Busy contention must not mark a healthy fresh index as failed"
    );

    // 4. Takeover after an expired stale lease (`lease_expires_at <= now`).
    db.fail_registry_index_build(reg.id, &active_build_id, &owner_token, "abort", now)
        .await
        .unwrap();
    let stale_build_id = "e".repeat(32);
    let expired_claim = db
        .claim_registry_index_build(reg.id, &stale_build_id, now - 100, 10)
        .await
        .unwrap();
    assert!(matches!(
        expired_claim,
        aos_hub_db::db::RegistryIndexBuildClaim::Acquired { .. }
    ));

    let recovered = super::index_and_record(&db, &surface, &reg).await.unwrap();
    assert!(!recovered.pending);
    let final_probe = db
        .claim_registry_index_build(reg.id, &"f".repeat(32), now, 60)
        .await
        .unwrap();
    assert!(matches!(
        final_probe,
        aos_hub_db::db::RegistryIndexBuildClaim::Acquired { .. }
    ));
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn index_build_lease_heartbeat_renews_lease_and_aborts_on_drop() {
    let db = Database::open_in_memory().await.unwrap();
    let reg_id = db
        .register_registry("heartbeat-renew", &[], false)
        .await
        .unwrap();
    let build_id = "1".repeat(32);
    let now = aos_hub_model::clock::now_unix_secs();
    let initial_now = now - 200;
    let initial_expiry = initial_now + super::INDEX_BUILD_LEASE_SECONDS;

    let aos_hub_db::db::RegistryIndexBuildClaim::Acquired { owner_token, .. } = db
        .claim_registry_index_build(
            reg_id,
            &build_id,
            initial_now,
            super::INDEX_BUILD_LEASE_SECONDS,
        )
        .await
        .unwrap()
    else {
        panic!("expected initial build lease acquisition");
    };

    let read_expiry = || async {
        let row = db
            .fixture_backend()
            .query_opt(
                "SELECT lease_expires_at FROM registry_index_build_heads WHERE registry_id = ?1",
                &[aos_hub_db::value::Value::Int(reg_id)],
            )
            .await
            .unwrap()
            .expect("build head row must exist");
        row.get::<Option<i64>>(0).unwrap()
    };
    assert_eq!(read_expiry().await, Some(initial_expiry));

    let guard = super::IndexBuildLeaseHeartbeatGuard::spawn(
        &db,
        reg_id,
        build_id.clone(),
        owner_token.clone(),
        super::INDEX_BUILD_LEASE_SECONDS,
        std::time::Duration::from_millis(25),
    );

    // Wait for the scoped heartbeat to renew the live lease well past its
    // original deadline.
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
    let mut renewed_expiry = initial_expiry;
    while tokio::time::Instant::now() < deadline {
        if let Some(current) = read_expiry().await
            && current > initial_expiry
        {
            renewed_expiry = current;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(15)).await;
    }
    assert!(
        renewed_expiry >= now + super::INDEX_BUILD_LEASE_SECONDS - 2,
        "expected heartbeat to advance lease_expires_at past {initial_expiry}, got {renewed_expiry}"
    );
    assert!(
        !guard.is_finished(),
        "heartbeat task must stay alive while lease ownership holds"
    );

    // Competitor attempting to steal just past the original expiry is fenced.
    assert_eq!(
        db.claim_registry_index_build(reg_id, &"2".repeat(32), initial_expiry + 1, 60)
            .await
            .unwrap(),
        aos_hub_db::db::RegistryIndexBuildClaim::Busy
    );

    // Dropping the guard must abort the renewal task immediately with zero
    // further lease updates.
    drop(guard);
    tokio::task::yield_now().await;
    tokio::time::sleep(std::time::Duration::from_millis(30)).await;

    db.fixture_backend()
        .execute(
            "UPDATE registry_index_build_heads SET lease_expires_at = ?2 WHERE registry_id = ?1",
            &[
                aos_hub_db::value::Value::Int(reg_id),
                aos_hub_db::value::Value::Int(initial_expiry),
            ],
        )
        .await
        .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(120)).await;
    assert_eq!(
        read_expiry().await,
        Some(initial_expiry),
        "dropped heartbeat guard must not perform any further renewals"
    );
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn index_build_lease_heartbeat_stops_when_lease_is_lost_or_finished() {
    let db = Database::open_in_memory().await.unwrap();
    let reg_id = db
        .register_registry("heartbeat-stop", &[], false)
        .await
        .unwrap();
    let build_id = "3".repeat(32);
    let now = aos_hub_model::clock::now_unix_secs();

    let aos_hub_db::db::RegistryIndexBuildClaim::Acquired { owner_token, .. } = db
        .claim_registry_index_build(reg_id, &build_id, now, super::INDEX_BUILD_LEASE_SECONDS)
        .await
        .unwrap()
    else {
        panic!("expected initial build lease acquisition");
    };

    let guard = super::IndexBuildLeaseHeartbeatGuard::spawn(
        &db,
        reg_id,
        build_id.clone(),
        owner_token.clone(),
        super::INDEX_BUILD_LEASE_SECONDS,
        std::time::Duration::from_millis(25),
    );

    // Transition the build head out of `'building'` so the next heartbeat tick
    // observes `Ok(false)` and exits its loop cleanly.
    db.fail_registry_index_build(reg_id, &build_id, &owner_token, "aborted", now + 1)
        .await
        .unwrap();

    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
    while !guard.is_finished() && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(std::time::Duration::from_millis(15)).await;
    }
    assert!(
        guard.is_finished(),
        "heartbeat task must exit cleanly once the build lease is lost or finished"
    );
}

#[tokio::test]
async fn detached_head_oid_verifies_commit_signature_and_uses_incremental_fast_path() {
    let db = Database::open_in_memory().await.unwrap();
    let key = SigningKey::from_bytes(&[31; 32]);
    let reg = registry(&db, &key).await;

    let mut surface = CatalogSurface::default();
    let head_commit = surface.commit("Detached HEAD commit", 10, &key);
    let tagged_commit = surface.commit("Tagged release commit", 20, &key);
    assert_ne!(head_commit, tagged_commit);
    let tag = surface.tag("1.0.0", tagged_commit, "commit", &key);
    surface.objects.insert(
        "info/refs".into(),
        format!("{tag}\trefs/tags/1.0.0\n").into_bytes(),
    );
    surface
        .objects
        .insert("HEAD".into(), format!("{head_commit}\n").into_bytes());

    let first = index_registry(&db, &surface, &reg, None).await.unwrap();
    assert_eq!(first.commit, head_commit.to_hex());
    assert!(!first.incremental);
    assert_eq!(first.releases, 1);
    assert_eq!(first.packages, 0);
    assert_eq!(
        db.index_status(reg.id).await.unwrap().unwrap().state,
        "fresh"
    );
    assert_eq!(
        db.release_browse_packages(reg.id, "1.0.0")
            .await
            .unwrap()
            .unwrap()[0]
            .package
            .description,
        "Tagged release commit"
    );

    let second = index_registry(&db, &surface, &reg, None).await.unwrap();
    assert!(second.incremental);
    assert_eq!(second.commit, head_commit.to_hex());

    // An unsigned detached HEAD commit must still fail closed when signatures
    // are required.
    let reg_blob = surface.object(ObjectKind::Blob, b"[registry]\nname = \"Unsigned\"\n");
    let root = surface.tree(&[("100644", "registry.toml", reg_blob)]);
    let unsigned_commit = surface.object(
        ObjectKind::Commit,
        format!(
            "tree {root}\nauthor Fixture <fixture@example.org> 30 +0000\ncommitter Fixture <fixture@example.org> 30 +0000\n\nUnsigned\n"
        )
        .as_bytes(),
    );
    surface
        .objects
        .insert("HEAD".into(), format!("{unsigned_commit}\n").into_bytes());
    let err = index_registry(&db, &surface, &reg, None).await.unwrap_err();
    assert!(
        format!("{err:#}").contains("is unsigned"),
        "expected unsigned detached HEAD rejection, got: {err:#}"
    );
}
