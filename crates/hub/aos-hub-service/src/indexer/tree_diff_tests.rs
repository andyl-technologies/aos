//! Integration tests for incremental Git-tree diffing in the registry indexer.
//!
//! Proves:
//! 1. Delta reindex produces the exact same catalog state as a full reindex
//!    after adding, modifying, and deleting packages, images, docs, and
//!    abilities.
//! 2. Unchanged package blobs, unchanged bucket trees, unchanged store records,
//!    and unchanged native documentation archives are NOT re-read from object
//!    storage during a delta reindex.
//! 3. A missing prior commit falls back cleanly to a full index, and
//!    `force_full_reindex` forces a full walk.

use std::collections::BTreeMap;
use std::sync::Mutex;

use anyhow::Result;
use aos_hub_db::db::{Database, RegistryRecord};
use aos_registry_format::object::{self, ObjectKind, Oid, TreeEntry};
use aos_registry_format::sshsig;
use aos_registry_format::store;
use sha2::{Digest as _, Sha256};

use super::{IndexOptions, index_registry, index_registry_with_options};
use crate::fetch::SurfaceFetch;

/// In-memory surface that records every path fetched during an index pass.
struct RecordingSurface {
    objects: BTreeMap<String, Vec<u8>>,
    fetches: Mutex<Vec<String>>,
}

impl RecordingSurface {
    fn new() -> Self {
        Self {
            objects: BTreeMap::new(),
            fetches: Mutex::new(Vec::new()),
        }
    }

    fn put_loose(&mut self, kind: ObjectKind, payload: &[u8]) -> Oid {
        let oid = object::hash_object(kind, payload);
        let loose = object::encode_loose(kind, payload).unwrap();
        self.objects.insert(oid.loose_path(), loose);
        oid
    }

    fn put_raw(&mut self, path: impl Into<String>, bytes: Vec<u8>) {
        self.objects.insert(path.into(), bytes);
    }

    fn remove(&mut self, path: &str) {
        self.objects.remove(path);
    }

    fn clear_fetches(&self) {
        self.fetches.lock().unwrap().clear();
    }

    fn recorded_fetches(&self) -> Vec<String> {
        self.fetches.lock().unwrap().clone()
    }
}

#[async_trait::async_trait]
impl SurfaceFetch for RecordingSurface {
    async fn fetch(&self, path: &str) -> Result<Option<Vec<u8>>> {
        self.fetches.lock().unwrap().push(path.to_owned());
        Ok(self.objects.get(path).cloned())
    }

    async fn fetch_bounded(&self, path: &str, _max_bytes: usize) -> Result<Option<Vec<u8>>> {
        self.fetch(path).await
    }

    fn describe(&self) -> String {
        "recording-memory-surface".into()
    }
}

fn push_nar_str(nar: &mut Vec<u8>, bytes: &[u8]) {
    nar.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
    nar.extend_from_slice(bytes);
    while nar.len() % 8 != 0 {
        nar.push(0);
    }
}

fn encode_doc_nar(options_json: &[u8]) -> Vec<u8> {
    let mut nar = Vec::new();
    for token in [
        b"nix-archive-1".as_slice(),
        b"(",
        b"type",
        b"directory",
        b"entry",
        b"(",
        b"name",
        b"options.json",
        b"node",
        b"(",
        b"type",
        b"regular",
        b"contents",
        options_json,
        b")",
        b")",
        b")",
    ] {
        push_nar_str(&mut nar, token);
    }
    nar
}

struct DocArtifact {
    store_path: String,
    nar_path: String,
    narinfo_path: String,
    nar_hash_prefixed: String,
    nar_size: u64,
    doc_sha256: String,
    doc_size: u64,
}

fn install_doc_artifact(
    surface: &mut RecordingSurface,
    pkg_name: &str,
    version: &str,
    store_hash: &str,
    ability_name: &str,
) -> DocArtifact {
    let doc_json = serde_json::json!({
        "schema": "aos.module.documentation",
        "scope": ["package", pkg_name],
        "system": "x86_64-linux",
        "packages": [{"name": pkg_name, "version": version}],
        "options": [
            {
                "path": [pkg_name, ability_name],
                "owner": pkg_name,
                "description": format!("Ability {ability_name} provided by {pkg_name}"),
                "type": {"kind": "string"},
                "readOnly": false,
                "extensible": false,
                "visibility": "public"
            }
        ],
        "abilities": {}
    });
    let doc_bytes = serde_json::to_vec(&doc_json).unwrap();
    let doc_sha256 = hex::encode(Sha256::digest(&doc_bytes));
    let nar = encode_doc_nar(&doc_bytes);
    let nar_sha256 = hex::encode(Sha256::digest(&nar));
    let store_path = format!("/nix/store/{store_hash}-{pkg_name}-docs");
    let nar_path = format!("nar/{nar_sha256}.nar");
    let narinfo_path = format!("{store_hash}.narinfo");
    let narinfo = format!(
        "StorePath: {store_path}\n\
         URL: {nar_path}\n\
         Compression: none\n\
         FileHash: sha256:{nar_sha256}\n\
         FileSize: {}\n\
         NarHash: sha256:{nar_sha256}\n\
         NarSize: {}\n\
         References:\n",
        nar.len(),
        nar.len()
    );
    surface.put_raw(&nar_path, nar.clone());
    surface.put_raw(&narinfo_path, narinfo.into_bytes());
    DocArtifact {
        store_path,
        nar_path,
        narinfo_path,
        nar_hash_prefixed: format!("sha256:{nar_sha256}"),
        nar_size: nar.len() as u64,
        doc_sha256,
        doc_size: doc_bytes.len() as u64,
    }
}

struct PackageFixture {
    name: String,
    bucket: String,
    blob_oid: Oid,
    store_hash: String,
    store_oid: Oid,
    doc: DocArtifact,
}

fn build_package_fixture(
    surface: &mut RecordingSurface,
    name: &str,
    version: &str,
    description: &str,
    pkg_store_hash: &str,
    doc_store_hash: &str,
    ability_name: &str,
    sysroot: bool,
    image_hash: Option<&str>,
) -> PackageFixture {
    let doc = install_doc_artifact(surface, name, version, doc_store_hash, ability_name);
    let pkg_store_path = format!("/nix/store/{pkg_store_hash}-{name}-{version}");
    let pkg_nar_digest = Sha256::digest(format!("nar-{name}-{version}").as_bytes());
    let pkg_nar_nix32 = aos_core::nix_base32::encode_nix_base32(&pkg_nar_digest);
    let pkg_nar_sha = hex::encode(pkg_nar_digest);
    let store_record = format!("nar:sha256:{pkg_nar_nix32}:1024\n");
    let store_oid = surface.put_loose(ObjectKind::Blob, store_record.as_bytes());

    let image_section = match image_hash {
        Some(img_hash) => format!(
            "\n[[versions.platforms.x86_64-linux.images]]\n\
             format = \"raw\"\n\
             store_path = \"/nix/store/{img_hash}-{name}-image\"\n\
             nar_hash = \"sha256:{pkg_nar_sha}\"\n\
             nar_size = 4096\n"
        ),
        None => String::new(),
    };
    let pkg_toml = format!(
        "[package]\n\
         name = \"{name}\"\n\
         description = \"{description}\"\n\
         license = \"Apache-2.0\"\n\
         maintainer = \"test\"\n\
         sysroot = {sysroot}\n\
         \n\
         [[versions]]\n\
         version = \"{version}\"\n\
         \n\
         [versions.platforms.x86_64-linux]\n\
         store_path = \"{pkg_store_path}\"\n\
         closure_size = 2048\n\
         source_drv = \"\"\n\
         source_nar_hash = \"\"\n\
         requires-features = [\"native-package-modules-v1\"]\n\
         \n\
         [versions.platforms.x86_64-linux.references]\n\
         requires-features = [\"native-package-modules-v1\"]\n\
         hashes = []\n\
         \n\
         [versions.platforms.x86_64-linux.deployment]\n\
         store_path = \"{doc_store_path}\"\n\
         nar_hash = \"{doc_nar_hash}\"\n\
         nar_size = {doc_nar_size}\n\
         document_sha256 = \"sha256:{doc_sha256}\"\n\
         document_size = {doc_size}\n\
         references = []\n\
         \n\
         [versions.platforms.x86_64-linux.module_documentation]\n\
         store_path = \"{doc_store_path}\"\n\
         nar_hash = \"{doc_nar_hash}\"\n\
         nar_size = {doc_nar_size}\n\
         document_sha256 = \"sha256:{doc_sha256}\"\n\
         document_size = {doc_size}\n\
         references = []\n\
         {image_section}",
        doc_store_path = doc.store_path,
        doc_nar_hash = doc.nar_hash_prefixed,
        doc_nar_size = doc.nar_size,
        doc_sha256 = doc.doc_sha256,
        doc_size = doc.doc_size
    );
    let blob_oid = surface.put_loose(ObjectKind::Blob, pkg_toml.as_bytes());
    let bucket = aos_registry_format::manifest::package_name_bucket(name);
    PackageFixture {
        name: name.to_owned(),
        bucket,
        blob_oid,
        store_hash: pkg_store_hash.to_owned(),
        store_oid,
        doc,
    }
}

struct CommitSnapshot {
    commit_oid: Oid,
    tag_oid: Oid,
    bucket_tree_oids: BTreeMap<String, Oid>,
}

fn commit_release(
    surface: &mut RecordingSurface,
    semver: &str,
    packages: &[&PackageFixture],
    extra_images_json: &[(&str, &[u8])],
    parent_commit: Option<Oid>,
) -> CommitSnapshot {
    let registry_toml = surface.put_loose(
        ObjectKind::Blob,
        b"[registry]\nname = \"diff-test\"\ndescription = \"Incremental diff fixture\"\n",
    );

    // Group packages into buckets -> bucket trees -> packages tree.
    let mut by_bucket: BTreeMap<String, Vec<TreeEntry>> = BTreeMap::new();
    for pkg in packages {
        by_bucket
            .entry(pkg.bucket.clone())
            .or_default()
            .push(TreeEntry {
                mode: "100644".into(),
                name: format!("{}.toml", pkg.name),
                oid: pkg.blob_oid,
            });
    }
    let mut bucket_tree_oids = BTreeMap::new();
    let mut package_bucket_entries = Vec::new();
    for (bucket, mut entries) in by_bucket {
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        let oid = surface.put_loose(ObjectKind::Tree, &object::encode_tree(&entries));
        bucket_tree_oids.insert(bucket.clone(), oid);
        package_bucket_entries.push(TreeEntry {
            mode: "40000".into(),
            name: bucket,
            oid,
        });
    }
    package_bucket_entries.sort_by(|a, b| a.name.cmp(&b.name));
    let packages_tree = surface.put_loose(
        ObjectKind::Tree,
        &object::encode_tree(&package_bucket_entries),
    );

    // Group store records into store/<shard>/<hash>.
    let mut by_shard: BTreeMap<String, Vec<TreeEntry>> = BTreeMap::new();
    for pkg in packages {
        let shard = store::shard(&pkg.store_hash).unwrap().to_owned();
        by_shard.entry(shard).or_default().push(TreeEntry {
            mode: "100644".into(),
            name: pkg.store_hash.clone(),
            oid: pkg.store_oid,
        });
    }
    let mut shard_entries = Vec::new();
    for (shard, mut entries) in by_shard {
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        let oid = surface.put_loose(ObjectKind::Tree, &object::encode_tree(&entries));
        shard_entries.push(TreeEntry {
            mode: "40000".into(),
            name: shard,
            oid,
        });
    }
    shard_entries.sort_by(|a, b| a.name.cmp(&b.name));
    let store_tree = surface.put_loose(ObjectKind::Tree, &object::encode_tree(&shard_entries));

    let mut root_entries = vec![
        TreeEntry {
            mode: "40000".into(),
            name: "packages".into(),
            oid: packages_tree,
        },
        TreeEntry {
            mode: "100644".into(),
            name: "registry.toml".into(),
            oid: registry_toml,
        },
        TreeEntry {
            mode: "40000".into(),
            name: store::STORE_DIR.into(),
            oid: store_tree,
        },
    ];
    if !extra_images_json.is_empty() {
        let mut img_entries = Vec::new();
        for (filename, bytes) in extra_images_json {
            let oid = surface.put_loose(ObjectKind::Blob, bytes);
            img_entries.push(TreeEntry {
                mode: "100644".into(),
                name: (*filename).to_owned(),
                oid,
            });
        }
        img_entries.sort_by(|a, b| a.name.cmp(&b.name));
        let images_tree = surface.put_loose(ObjectKind::Tree, &object::encode_tree(&img_entries));
        root_entries.push(TreeEntry {
            mode: "40000".into(),
            name: "images".into(),
            oid: images_tree,
        });
    }
    root_entries.sort_by(|a, b| a.name.cmp(&b.name));
    let root_tree = surface.put_loose(ObjectKind::Tree, &object::encode_tree(&root_entries));

    let parent_line = match parent_commit {
        Some(parent) => format!("parent {parent}\n"),
        None => String::new(),
    };
    let commit_payload = format!(
        "tree {root_tree}\n\
         {parent_line}\
         author Test <test@andyl.com> 1700000000 +0000\n\
         committer Test <test@andyl.com> 1700000000 +0000\n\
         \n\
         Release {semver}\n"
    );
    let commit_oid = surface.put_loose(ObjectKind::Commit, commit_payload.as_bytes());

    let signing_key = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
    let tag_header = format!(
        "object {commit_oid}\n\
         type commit\n\
         tag {semver}\n\
         tagger Test <test@andyl.com> 1700000000 +0000\n\
         \n\
         Release {semver}\n"
    );
    let tag_sig = sshsig::sign_armored(tag_header.as_bytes(), &signing_key);
    let tag_payload = format!("{tag_header}{tag_sig}");
    let tag_oid = surface.put_loose(ObjectKind::Tag, tag_payload.as_bytes());

    CommitSnapshot {
        commit_oid,
        tag_oid,
        bucket_tree_oids,
    }
}

fn publish_channel_and_refs(
    surface: &mut RecordingSurface,
    default_commit: Oid,
    tags: &[(&str, Oid)],
    channel_target_tag: Oid,
) {
    surface.put_raw("HEAD", b"ref: refs/heads/stable\n".to_vec());
    let mut info_refs = format!("{default_commit}\trefs/heads/stable\n");
    for (name, oid) in tags {
        info_refs.push_str(&format!("{oid}\trefs/tags/{name}\n"));
    }
    surface.put_raw("info/refs", info_refs.into_bytes());

    let signing_key = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
    let partition_header = format!(
        "object {channel_target_tag}\n\
         type tag\n\
         tag stable\n\
         tagger Test <test@andyl.com> 1700000000 +0000\n\
         \n\
         stable frontier\n"
    );
    let partition_sig = sshsig::sign_armored(partition_header.as_bytes(), &signing_key);
    let partition_payload = format!("{partition_header}{partition_sig}");
    for bucket in 0u16..=255 {
        surface.put_raw(
            format!("channels/stable/{bucket:02x}"),
            partition_payload.as_bytes().to_vec(),
        );
    }
}

async fn create_test_registry(db: &Database, slug: &str) -> RegistryRecord {
    db.register_registry(slug, &[], false).await.unwrap();
    db.registry_by_slug(slug).await.unwrap().unwrap()
}

#[tokio::test]
async fn incremental_git_tree_diff_matches_full_index_and_skips_unchanged_blobs() {
    let mut surface = RecordingSurface::new();

    // v1.0.0: alpha (sysroot+image+ability), bravo (deleted in v1.0.1), charlie (unchanged!).
    let alpha_v1 = build_package_fixture(
        &mut surface,
        "alpha",
        "1.0.0",
        "Alpha v1",
        "00000000000000000000000000000001",
        "10000000000000000000000000000001",
        "alpha.v1",
        true,
        Some("20000000000000000000000000000001"),
    );
    let bravo_v1 = build_package_fixture(
        &mut surface,
        "bravo",
        "1.0.0",
        "Bravo to be removed",
        "00000000000000000000000000000002",
        "10000000000000000000000000000002",
        "bravo.v1",
        false,
        None,
    );
    let charlie = build_package_fixture(
        &mut surface,
        "charlie",
        "1.0.0",
        "Charlie unchanged",
        "00000000000000000000000000000003",
        "10000000000000000000000000000003",
        "charlie.stable",
        false,
        None,
    );

    let c1 = commit_release(
        &mut surface,
        "1.0.0",
        &[&alpha_v1, &bravo_v1, &charlie],
        &[("charlie.json", br#"{"image":"charlie"}"#)],
        None,
    );
    publish_channel_and_refs(
        &mut surface,
        c1.commit_oid,
        &[("1.0.0", c1.tag_oid)],
        c1.tag_oid,
    );

    // Index v1.0.0 into db_delta (initial full index).
    let db_delta = Database::open_in_memory().await.unwrap();
    let reg_delta = create_test_registry(&db_delta, "diff").await;
    let first_outcome = index_registry(&db_delta, &surface, &reg_delta, None)
        .await
        .unwrap();
    assert_eq!(first_outcome.packages, 3);
    assert_eq!(first_outcome.commit, c1.commit_oid.to_hex());

    // v1.0.1: modify alpha (new version, new image, new ability), delete bravo,
    // keep charlie 100% identical, add delta (new package + ability).
    let alpha_v2 = build_package_fixture(
        &mut surface,
        "alpha",
        "2.0.0",
        "Alpha v2 updated",
        "00000000000000000000000000000011",
        "10000000000000000000000000000011",
        "alpha.v2",
        true,
        Some("20000000000000000000000000000011"),
    );
    let delta_pkg = build_package_fixture(
        &mut surface,
        "delta",
        "1.0.0",
        "Delta newly added",
        "00000000000000000000000000000004",
        "10000000000000000000000000000004",
        "delta.v1",
        false,
        None,
    );
    let c2 = commit_release(
        &mut surface,
        "1.0.1",
        &[&alpha_v2, &charlie, &delta_pkg],
        &[
            ("charlie.json", br#"{"image":"charlie"}"#),
            ("delta.json", br#"{"image":"delta"}"#),
        ],
        Some(c1.commit_oid),
    );
    publish_channel_and_refs(
        &mut surface,
        c2.commit_oid,
        &[("1.0.0", c1.tag_oid), ("1.0.1", c2.tag_oid)],
        c2.tag_oid,
    );

    // Clear fetch log and run delta reindex on db_delta.
    surface.clear_fetches();
    let delta_outcome = index_registry(&db_delta, &surface, &reg_delta, None)
        .await
        .unwrap();
    let delta_fetches = surface.recorded_fetches();
    assert_eq!(delta_outcome.packages, 3);
    assert_eq!(delta_outcome.commit, c2.commit_oid.to_hex());

    // (ii) Prove unchanged charlie blobs, bucket tree, store record, and doc
    // NAR/narinfo were NEVER re-read during delta reindex!
    let charlie_bucket_tree = c1.bucket_tree_oids.get("c").unwrap();
    assert!(
        !delta_fetches.contains(&charlie.blob_oid.loose_path()),
        "unchanged package blob must not be re-read during delta reindex"
    );
    assert!(
        !delta_fetches.contains(&charlie_bucket_tree.loose_path()),
        "unchanged package bucket tree must not be re-read during delta reindex"
    );
    assert!(
        !delta_fetches.contains(&charlie.store_oid.loose_path()),
        "unchanged store record blob must not be re-read during delta reindex"
    );
    assert!(
        !delta_fetches.contains(&charlie.doc.narinfo_path),
        "unchanged doc narinfo must not be re-read during delta reindex"
    );
    assert!(
        !delta_fetches.contains(&charlie.doc.nar_path),
        "unchanged doc NAR must not be re-read during delta reindex"
    );
    // Changed/added blobs WERE read.
    assert!(delta_fetches.contains(&alpha_v2.blob_oid.loose_path()));
    assert!(delta_fetches.contains(&delta_pkg.blob_oid.loose_path()));

    // (i) Run a fresh full index on v1.0.1 into db_full and compare EVERY catalog table!
    let db_full = Database::open_in_memory().await.unwrap();
    let reg_full = create_test_registry(&db_full, "diff").await;
    let full_outcome = index_registry(&db_full, &surface, &reg_full, None)
        .await
        .unwrap();
    assert_eq!(full_outcome.packages, 3);

    let delta_pkgs: Vec<_> = db_delta
        .list_packages(reg_delta.id)
        .await
        .unwrap()
        .into_iter()
        .map(|p| (p.name, p.description, p.latest_version, p.platforms))
        .collect();
    let full_pkgs: Vec<_> = db_full
        .list_packages(reg_full.id)
        .await
        .unwrap()
        .into_iter()
        .map(|p| (p.name, p.description, p.latest_version, p.platforms))
        .collect();
    assert_eq!(delta_pkgs, full_pkgs);
    assert!(delta_pkgs.iter().all(|(name, ..)| name != "bravo"));
    assert!(delta_pkgs.iter().any(|(name, ..)| name == "delta"));

    // Compare full package details including images & store-enriched nar_hash/nar_size.
    for name in ["alpha", "charlie", "delta"] {
        let d = db_delta
            .package_detail(reg_delta.id, name)
            .await
            .unwrap()
            .unwrap();
        let f = db_full
            .package_detail(reg_full.id, name)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(d.description, f.description);
        assert_eq!(d.versions.len(), f.versions.len());
        assert_eq!(d.versions[0].version, f.versions[0].version);
        assert_eq!(
            d.versions[0].platforms[0].nar_hash,
            f.versions[0].platforms[0].nar_hash
        );
        assert_eq!(
            d.versions[0].platforms[0].images.len(),
            f.versions[0].platforms[0].images.len()
        );
    }
    assert!(
        db_delta
            .package_detail(reg_delta.id, "bravo")
            .await
            .unwrap()
            .is_none()
    );

    // Compare retained browse catalogs and native documentation (including abilities!).
    let delta_browse = db_delta
        .release_browse_packages(reg_delta.id, "1.0.1")
        .await
        .unwrap()
        .unwrap();
    let full_browse = db_full
        .release_browse_packages(reg_full.id, "1.0.1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        serde_json::to_value(&delta_browse).unwrap(),
        serde_json::to_value(&full_browse).unwrap()
    );

    let delta_docs = db_delta
        .native_documentation_at_release(reg_delta.id, "1.0.1")
        .await
        .unwrap();
    let full_docs = db_full
        .native_documentation_at_release(reg_full.id, "1.0.1")
        .await
        .unwrap();
    assert_eq!(
        serde_json::to_value(&delta_docs).unwrap(),
        serde_json::to_value(&full_docs).unwrap()
    );

    // Compare content_digest and last_indexed_commit.
    let delta_status = db_delta.index_status(reg_delta.id).await.unwrap().unwrap();
    let full_status = db_full.index_status(reg_full.id).await.unwrap().unwrap();
    assert_eq!(delta_status.state, "fresh");
    assert_eq!(
        delta_status.last_indexed_commit,
        full_status.last_indexed_commit
    );
    assert_eq!(delta_status.content_digest, full_status.content_digest);

    // Forced full reindex re-reads charlie's blob and keeps identical state.
    surface.clear_fetches();
    index_registry_with_options(
        &db_delta,
        &surface,
        &reg_delta,
        None,
        None,
        IndexOptions {
            force_full_reindex: true,
            ..IndexOptions::default()
        },
    )
    .await
    .unwrap();
    let forced_fetches = surface.recorded_fetches();
    assert!(
        forced_fetches.contains(&charlie.blob_oid.loose_path()),
        "force_full_reindex must walk and read all blobs"
    );
}

#[tokio::test]
async fn missing_prior_commit_falls_back_cleanly_to_full_index() {
    let mut surface = RecordingSurface::new();

    let alpha_v1 = build_package_fixture(
        &mut surface,
        "alpha",
        "1.0.0",
        "Alpha v1",
        "00000000000000000000000000000001",
        "10000000000000000000000000000001",
        "alpha.v1",
        false,
        None,
    );
    let charlie = build_package_fixture(
        &mut surface,
        "charlie",
        "1.0.0",
        "Charlie",
        "00000000000000000000000000000003",
        "10000000000000000000000000000003",
        "charlie.stable",
        false,
        None,
    );

    let c1 = commit_release(&mut surface, "1.0.0", &[&alpha_v1, &charlie], &[], None);
    publish_channel_and_refs(
        &mut surface,
        c1.commit_oid,
        &[("1.0.0", c1.tag_oid)],
        c1.tag_oid,
    );

    let db = Database::open_in_memory().await.unwrap();
    let reg = create_test_registry(&db, "fallback").await;
    index_registry(&db, &surface, &reg, None).await.unwrap();

    // Advance to v1.0.1 and remove the prior commit object (simulating force-push/GC).
    let alpha_v2 = build_package_fixture(
        &mut surface,
        "alpha",
        "2.0.0",
        "Alpha v2",
        "00000000000000000000000000000011",
        "10000000000000000000000000000011",
        "alpha.v2",
        false,
        None,
    );
    let c2 = commit_release(&mut surface, "1.0.1", &[&alpha_v2, &charlie], &[], None);
    // Drop c1 commit object and only advertise v1.0.1 (force-push / GC).
    surface.remove(&c1.commit_oid.loose_path());
    publish_channel_and_refs(
        &mut surface,
        c2.commit_oid,
        &[("1.0.1", c2.tag_oid)],
        c2.tag_oid,
    );

    surface.clear_fetches();
    let outcome = index_registry(&db, &surface, &reg, None).await.unwrap();
    assert_eq!(outcome.packages, 2);
    assert_eq!(outcome.commit, c2.commit_oid.to_hex());

    // Fallback read charlie's blob and persisted both alpha v2 and charlie.
    let fetches = surface.recorded_fetches();
    assert!(fetches.contains(&charlie.blob_oid.loose_path()));
    let names: Vec<_> = db
        .list_packages(reg.id)
        .await
        .unwrap()
        .into_iter()
        .map(|p| (p.name, p.latest_version))
        .collect();
    assert_eq!(
        names,
        vec![
            ("alpha".to_owned(), Some("2.0.0".to_owned())),
            ("charlie".to_owned(), Some("1.0.0".to_owned())),
        ]
    );
}

#[tokio::test]
async fn incremental_store_dep_ias_modification_updates_unchanged_package_references() {
    let mut surface = RecordingSurface::new();
    let alpha_store_hash = "00000000000000000000000000000001";
    let mut alpha = build_package_fixture(
        &mut surface,
        "alpha",
        "1.0.0",
        "Alpha with store deps",
        alpha_store_hash,
        "10000000000000000000000000000001",
        "alpha.core",
        false,
        None,
    );
    let pkg_nar_digest = Sha256::digest(b"nar-alpha-1.0.0");
    let pkg_nar_nix32 = aos_core::nix_base32::encode_nix_base32(&pkg_nar_digest);
    let old_dep = "20000000000000000000000000000001";
    let new_dep = "20000000000000000000000000000002";

    // v1.0.0: store record declares dep_ias = [old_dep].
    let store_v1 = format!("nar:sha256:{pkg_nar_nix32}:1024\n  ia:sha256:{old_dep}\n");
    alpha.store_oid = surface.put_loose(ObjectKind::Blob, store_v1.as_bytes());
    let c1 = commit_release(&mut surface, "1.0.0", &[&alpha], &[], None);
    publish_channel_and_refs(
        &mut surface,
        c1.commit_oid,
        &[("1.0.0", c1.tag_oid)],
        c1.tag_oid,
    );

    let db_delta = Database::open_in_memory().await.unwrap();
    let reg_delta = create_test_registry(&db_delta, "store-dep-delta").await;
    index_registry(&db_delta, &surface, &reg_delta, None)
        .await
        .unwrap();

    // v1.0.1: modify ONLY store/<shard>/<hash> dep_ias to [new_dep]; alpha.toml blob is UNCHANGED!
    let store_v2 = format!("nar:sha256:{pkg_nar_nix32}:1024\n  ia:sha256:{new_dep}\n");
    alpha.store_oid = surface.put_loose(ObjectKind::Blob, store_v2.as_bytes());
    let c2 = commit_release(&mut surface, "1.0.1", &[&alpha], &[], Some(c1.commit_oid));
    publish_channel_and_refs(
        &mut surface,
        c2.commit_oid,
        &[("1.0.0", c1.tag_oid), ("1.0.1", c2.tag_oid)],
        c2.tag_oid,
    );

    index_registry(&db_delta, &surface, &reg_delta, None)
        .await
        .unwrap();

    let db_full = Database::open_in_memory().await.unwrap();
    let reg_full = create_test_registry(&db_full, "store-dep-full").await;
    index_registry(&db_full, &surface, &reg_full, None)
        .await
        .unwrap();

    let delta_browse = db_delta
        .release_browse_packages(reg_delta.id, "1.0.1")
        .await
        .unwrap()
        .unwrap();
    let full_browse = db_full
        .release_browse_packages(reg_full.id, "1.0.1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        serde_json::to_value(&delta_browse).unwrap(),
        serde_json::to_value(&full_browse).unwrap()
    );
    let delta_refs = delta_browse[0].versions[0]
        .platforms
        .get("x86_64-linux")
        .unwrap()
        .references
        .hashes();
    assert_eq!(delta_refs, &[new_dep.to_owned()]);
}

#[tokio::test]
async fn incremental_store_directory_removal_falls_back_cleanly_without_stale_enrichment() {
    let mut surface = RecordingSurface::new();
    let alpha_store_hash = "00000000000000000000000000000001";
    let mut alpha = build_package_fixture(
        &mut surface,
        "alpha",
        "1.0.0",
        "Alpha with store",
        alpha_store_hash,
        "10000000000000000000000000000001",
        "alpha.core",
        false,
        None,
    );
    let pkg_nar_digest = Sha256::digest(b"nar-alpha-1.0.0");
    let pkg_nar_nix32 = aos_core::nix_base32::encode_nix_base32(&pkg_nar_digest);
    let old_dep = "20000000000000000000000000000009";
    let store_v1 = format!("nar:sha256:{pkg_nar_nix32}:1024\n  ia:sha256:{old_dep}\n");
    alpha.store_oid = surface.put_loose(ObjectKind::Blob, store_v1.as_bytes());
    let c1 = commit_release(&mut surface, "1.0.0", &[&alpha], &[], None);
    publish_channel_and_refs(
        &mut surface,
        c1.commit_oid,
        &[("1.0.0", c1.tag_oid)],
        c1.tag_oid,
    );

    let db_delta = Database::open_in_memory().await.unwrap();
    let reg_delta = create_test_registry(&db_delta, "store-rm-delta").await;
    index_registry(&db_delta, &surface, &reg_delta, None)
        .await
        .unwrap();

    // v1.0.1: commit the exact same alpha.toml blob WITHOUT a `store/` directory!
    let registry_toml = surface.put_loose(
        ObjectKind::Blob,
        b"[registry]\nname = \"diff-test\"\ndescription = \"Incremental diff fixture\"\n",
    );
    let bucket_tree = surface.put_loose(
        ObjectKind::Tree,
        &object::encode_tree(&[TreeEntry {
            mode: "100644".into(),
            name: "alpha.toml".into(),
            oid: alpha.blob_oid,
        }]),
    );
    let packages_tree = surface.put_loose(
        ObjectKind::Tree,
        &object::encode_tree(&[TreeEntry {
            mode: "40000".into(),
            name: alpha.bucket.clone(),
            oid: bucket_tree,
        }]),
    );
    let root_tree = surface.put_loose(
        ObjectKind::Tree,
        &object::encode_tree(&[
            TreeEntry {
                mode: "40000".into(),
                name: "packages".into(),
                oid: packages_tree,
            },
            TreeEntry {
                mode: "100644".into(),
                name: "registry.toml".into(),
                oid: registry_toml,
            },
        ]),
    );
    let commit_payload = format!(
        "tree {root_tree}\n\
         parent {}\n\
         author Test <test@andyl.com> 1700000100 +0000\n\
         committer Test <test@andyl.com> 1700000100 +0000\n\
         \n\
         Release 1.0.1 without store\n",
        c1.commit_oid
    );
    let c2_oid = surface.put_loose(ObjectKind::Commit, commit_payload.as_bytes());
    let signing_key = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
    let tag_header = format!(
        "object {c2_oid}\n\
         type commit\n\
         tag 1.0.1\n\
         tagger Test <test@andyl.com> 1700000100 +0000\n\
         \n\
         Release 1.0.1\n"
    );
    let tag_sig = sshsig::sign_armored(tag_header.as_bytes(), &signing_key);
    let tag_payload = format!("{tag_header}{tag_sig}");
    let tag2_oid = surface.put_loose(ObjectKind::Tag, tag_payload.as_bytes());
    publish_channel_and_refs(
        &mut surface,
        c2_oid,
        &[("1.0.0", c1.tag_oid), ("1.0.1", tag2_oid)],
        tag2_oid,
    );

    index_registry(&db_delta, &surface, &reg_delta, None)
        .await
        .unwrap();

    let db_full = Database::open_in_memory().await.unwrap();
    let reg_full = create_test_registry(&db_full, "store-rm-full").await;
    index_registry(&db_full, &surface, &reg_full, None)
        .await
        .unwrap();

    let delta_browse = db_delta
        .release_browse_packages(reg_delta.id, "1.0.1")
        .await
        .unwrap()
        .unwrap();
    let full_browse = db_full
        .release_browse_packages(reg_full.id, "1.0.1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        serde_json::to_value(&delta_browse).unwrap(),
        serde_json::to_value(&full_browse).unwrap()
    );
    let delta_platform = delta_browse[0].versions[0]
        .platforms
        .get("x86_64-linux")
        .unwrap();
    assert!(
        delta_platform.nar_hash.is_empty(),
        "stale store nar_hash must not survive store/ removal"
    );
    assert!(
        delta_platform.references.hashes().is_empty(),
        "stale store references must not survive store/ removal"
    );
}

#[tokio::test]
async fn incremental_native_documentation_never_reuses_altered_or_invalid_metadata() {
    let mut surface = RecordingSurface::new();
    let doc_hash = "10000000000000000000000000000005";
    let doc = install_doc_artifact(&mut surface, "alpha", "1.0.0", doc_hash, "alpha.ability");

    let valid_artifact = aos_registry_format::manifest::NativeArtifactMeta {
        store_path: doc.store_path.clone(),
        nar_hash: doc.nar_hash_prefixed.clone(),
        nar_size: doc.nar_size,
        references: vec![],
        document_sha256: format!("sha256:{}", doc.doc_sha256),
        document_size: doc.doc_size,
    };
    let base_toml = format!(
        "[package]\n\
         name = \"alpha\"\n\
         description = \"Alpha\"\n\
         license = \"Apache-2.0\"\n\
         maintainer = \"test\"\n\
         \n\
         [[versions]]\n\
         version = \"1.0.0\"\n\
         \n\
         [versions.platforms.x86_64-linux]\n\
         store_path = \"/nix/store/00000000000000000000000000000005-alpha-1.0.0\"\n\
         closure_size = 0\n\
         source_drv = \"\"\n\
         source_nar_hash = \"\"\n\
         requires-features = [\"native-package-modules-v1\"]\n\
         \n\
         [versions.platforms.x86_64-linux.references]\n\
         requires-features = [\"native-package-modules-v1\"]\n\
         hashes = []\n\
         \n\
         [versions.platforms.x86_64-linux.deployment]\n\
         store_path = \"{store_path}\"\n\
         nar_hash = \"{nar_hash}\"\n\
         nar_size = {nar_size}\n\
         document_sha256 = \"sha256:{doc_sha256}\"\n\
         document_size = {doc_size}\n\
         references = []\n\
         \n\
         [versions.platforms.x86_64-linux.module_documentation]\n\
         store_path = \"{store_path}\"\n\
         nar_hash = \"{nar_hash}\"\n\
         nar_size = {nar_size}\n\
         document_sha256 = \"sha256:{doc_sha256}\"\n\
         document_size = {doc_size}\n\
         references = []\n",
        store_path = doc.store_path,
        nar_hash = doc.nar_hash_prefixed,
        nar_size = doc.nar_size,
        doc_sha256 = doc.doc_sha256,
        doc_size = doc.doc_size,
    );
    let make_pkg = |meta: aos_registry_format::manifest::NativeArtifactMeta| {
        let mut pkg = aos_registry_format::manifest::parse_package_file(&base_toml).unwrap();
        pkg.versions[0]
            .platforms
            .get_mut("x86_64-linux")
            .unwrap()
            .module_documentation = Some(meta);
        pkg
    };

    let base_packages = vec![make_pkg(valid_artifact.clone())];
    let reusable = BTreeMap::from([(
        (
            "alpha".to_owned(),
            "1.0.0".to_owned(),
            "x86_64-linux".to_owned(),
        ),
        aos_hub_db::db::NativeDocumentationIndex {
            package: "alpha".into(),
            version: "1.0.0".into(),
            platform: "x86_64-linux".into(),
            document_sha256: valid_artifact.document_sha256.clone(),
            store_path: valid_artifact.store_path.clone(),
            search: vec![],
        },
    )]);

    // Case 1: Identical NativeArtifactMeta reuses cached entry without fetching.
    surface.clear_fetches();
    let run_cache = super::native_documentation::RunDocumentationCache::default();
    let reused = super::native_documentation::verify_native_documentation_incremental(
        &surface,
        &base_packages,
        Some(&base_packages),
        &reusable,
        &run_cache,
    )
    .await
    .unwrap();
    assert_eq!(reused.len(), 1);
    assert!(surface.recorded_fetches().is_empty());

    // Case 2: Invalid NativeArtifactMeta with identical (document_sha256, store_path)
    // must fail `artifact.validate()?` immediately, never reuse cached entry.
    let mut invalid_artifact = valid_artifact.clone();
    invalid_artifact.nar_size = 0;
    let invalid_pkgs = vec![make_pkg(invalid_artifact)];
    assert!(
        super::native_documentation::verify_native_documentation_incremental(
            &surface,
            &invalid_pkgs,
            Some(&base_packages),
            &reusable,
            &run_cache,
        )
        .await
        .is_err(),
        "invalid NativeArtifactMeta must be rejected even when (document_sha256, store_path) match"
    );

    // Case 3: Valid but altered NativeArtifactMeta (changed `references`) with identical
    // (document_sha256, store_path) must NOT reuse cached entry; it must re-fetch and fail closed.
    let mut altered_artifact = valid_artifact.clone();
    altered_artifact.references = vec!["3".repeat(32)];
    let altered_pkgs = vec![make_pkg(altered_artifact)];
    surface.clear_fetches();
    assert!(
        super::native_documentation::verify_native_documentation_incremental(
            &surface,
            &altered_pkgs,
            Some(&base_packages),
            &reusable,
            &run_cache,
        )
        .await
        .is_err(),
        "altered NativeArtifactMeta must trigger full re-verification and reject mismatched references"
    );
    assert!(
        surface.recorded_fetches().contains(&doc.narinfo_path),
        "altered NativeArtifactMeta must re-fetch narinfo rather than reusing cached row"
    );
}
