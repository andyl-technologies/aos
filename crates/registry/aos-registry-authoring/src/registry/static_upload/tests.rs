//! Unit tests for static git-origin inventory, phase ordering, and upload snapshots.

mod direct_barrier;

use std::path::Path;

use anyhow::{Result, bail};
use aos_cli_ui::output::Printer;
use aos_nix_cache::backend::{
    AuthOptions, CacheBackend, IMMUTABLE_CACHE_CONTROL, MUTABLE_CACHE_CONTROL,
};
use sha2::{Digest as _, Sha256};

use super::inventory::{content_type, total_bytes};
use super::phase_upload::{upload_phase_major, upload_phase_major_with_barriers};
use super::snapshot::snapshot_local_delivery_object;
use super::{
    StaticOriginClass, StaticOriginFile, VisibilityBarrier, collect_static_origin_files,
    refuse_unsupported_selected_hub, upload_static_origin_to_all,
};

#[test]
fn unsupported_selected_hub_refuses_before_fallback_but_leaves_other_origins_unchanged() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let auth = AuthOptions {
        hub_origin: Some(origin.clone()),
        hub_registry: Some("registry".into()),
        ..Default::default()
    };

    assert!(refuse_unsupported_selected_hub(&format!("{origin}/registry"), &auth).is_err());
    assert!(
        refuse_unsupported_selected_hub("https://unrelated.example.test/static", &auth).is_ok()
    );
    assert!(refuse_unsupported_selected_hub(&origin, &AuthOptions::default()).is_ok());
    let incomplete = AuthOptions {
        hub_origin: Some(origin.clone()),
        ..Default::default()
    };
    assert!(refuse_unsupported_selected_hub(&origin, &incomplete).is_err());
    assert!(
        matches!(listener.accept(), Err(error) if error.kind() == std::io::ErrorKind::WouldBlock)
    );
}

const TEST_LOOSE_OBJECT_PATH: &str =
    "objects/ab/cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

#[test]
fn image_upload_snapshot_rejects_same_size_corruption_and_pins_verified_bytes() {
    let tmp = tempfile::tempdir().unwrap();
    let source = tmp.path().join("aos-test.img.zst");
    let good = b"signed-image";
    let corrupt = b"evil--image-";
    assert_eq!(good.len(), corrupt.len());
    std::fs::write(&source, good).unwrap();
    let expected_sha256 = hex::encode(Sha256::digest(good));
    let file = StaticOriginFile {
        relative_path: format!("images/sha256/{expected_sha256}/aos-test.img.zst"),
        source: source.clone(),
        class: StaticOriginClass::ImageDisk,
        content_type: "application/vnd.aos.disk-image.raw+zstd",
        cache_control: IMMUTABLE_CACHE_CONTROL,
        content_disposition: Some("attachment; filename=\"aos-test.img.zst\"".into()),
        sha256: Some(expected_sha256.clone()),
        byte_size: Some(good.len() as u64),
    };

    let snapshot =
        snapshot_local_delivery_object(&file, good.len() as u64, &expected_sha256).unwrap();
    std::fs::write(&source, corrupt).unwrap();
    assert_eq!(std::fs::read(snapshot.path()).unwrap(), good);
    assert!(
        snapshot_local_delivery_object(&file, good.len() as u64, &expected_sha256).is_err(),
        "same-size source corruption must not satisfy the signed digest"
    );
}

#[test]
fn static_origin_files_are_ordered_immutable_before_mutable() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("origin.git");
    write_fixture_origin(&root);

    let files = collect_static_origin_files(&root).unwrap();
    let paths = files
        .iter()
        .map(|file| (file.relative_path.as_str(), file.class))
        .collect::<Vec<_>>();

    assert!(paths.contains(&("objects/aa/object", StaticOriginClass::Immutable)));
    assert!(paths.contains(&(TEST_LOOSE_OBJECT_PATH, StaticOriginClass::Mutable)));
    assert!(paths.contains(&(
        "releases/1/0/0/objects/pack/pack-demo.pack",
        StaticOriginClass::Immutable
    )));
    assert!(paths.contains(&(
        "releases/1/0/0/objects/info/packs",
        StaticOriginClass::Mutable
    )));
    let disk_path = files
        .iter()
        .find(|file| file.class == StaticOriginClass::ImageDisk)
        .unwrap()
        .relative_path
        .clone();
    assert!(paths.contains(&(disk_path.as_str(), StaticOriginClass::ImageDisk)));
    let receipt_path = files
        .iter()
        .find(|file| file.class == StaticOriginClass::Receipt)
        .unwrap()
        .relative_path
        .clone();
    assert!(paths.contains(&(receipt_path.as_str(), StaticOriginClass::Receipt)));
    assert!(paths.contains(&("HEAD", StaticOriginClass::Mutable)));
    assert!(paths.contains(&("info/refs", StaticOriginClass::Mutable)));
    assert!(paths.contains(&("objects/info/alternates", StaticOriginClass::Mutable)));
    assert!(paths.contains(&("channels/stable/00", StaticOriginClass::Mutable)));

    let pos = |needle: &str| {
        files
            .iter()
            .position(|file| file.relative_path == needle)
            .unwrap_or_else(|| panic!("missing {needle}"))
    };
    assert!(pos("objects/aa/object") < pos("HEAD"));
    assert!(pos(&disk_path) < pos("HEAD"));
    assert!(pos(&receipt_path) < pos("HEAD"));
    assert!(pos("releases/1/0/0/objects/pack/pack-demo.pack") < pos("objects/info/alternates"));
}

#[test]
fn static_origin_files_carry_cdn_cache_metadata() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("origin.git");
    write_fixture_origin(&root);

    let files = collect_static_origin_files(&root).unwrap();
    assert_static_metadata(&files, "HEAD", "text/plain", MUTABLE_CACHE_CONTROL);
    assert_static_metadata(&files, "info/refs", "text/plain", MUTABLE_CACHE_CONTROL);
    assert_static_metadata(
        &files,
        "objects/info/alternates",
        "text/plain",
        MUTABLE_CACHE_CONTROL,
    );
    assert_static_metadata(
        &files,
        "channels/stable/00",
        "application/octet-stream",
        MUTABLE_CACHE_CONTROL,
    );
    assert_static_metadata(
        &files,
        "objects/aa/object",
        "application/octet-stream",
        IMMUTABLE_CACHE_CONTROL,
    );
    assert_static_metadata(
        &files,
        TEST_LOOSE_OBJECT_PATH,
        "application/octet-stream",
        MUTABLE_CACHE_CONTROL,
    );
    let disk_path = files
        .iter()
        .find(|file| file.class == StaticOriginClass::ImageDisk)
        .unwrap()
        .relative_path
        .clone();
    let disk = files
        .iter()
        .find(|file| file.relative_path == disk_path)
        .unwrap();
    assert_eq!(disk.content_type, "application/vnd.aos.disk-image.qcow2");
    assert_eq!(disk.cache_control, IMMUTABLE_CACHE_CONTROL);
    assert_eq!(disk.sha256.as_deref().map(str::len), Some(64));
    assert_eq!(
        disk.content_disposition.as_deref(),
        Some("attachment; filename=\"aos-test.qcow2\"")
    );
    assert_static_metadata(
        &files,
        "releases/1/0/0/objects/pack/pack-demo.pack",
        "application/x-git-packed-objects",
        IMMUTABLE_CACHE_CONTROL,
    );
    assert_static_metadata(
        &files,
        "releases/1/0/0/objects/info/packs",
        "text/plain",
        MUTABLE_CACHE_CONTROL,
    );
    assert_static_metadata(
        &files,
        &files
            .iter()
            .find(|file| file.class == StaticOriginClass::Receipt)
            .unwrap()
            .relative_path,
        "application/vnd.aos.image-publication-receipt+json",
        IMMUTABLE_CACHE_CONTROL,
    );
    let receipt = files
        .iter()
        .find(|file| file.class == StaticOriginClass::Receipt)
        .unwrap();
    assert_eq!(receipt.sha256.as_deref().map(str::len), Some(64));
}

#[test]
fn staged_image_disks_require_a_publication_receipt() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("origin.git");
    write_fixture_origin(&root);
    std::fs::remove_dir_all(root.join("aos-static-origin/publication-receipts")).unwrap();

    let error = collect_static_origin_files(&root).unwrap_err();
    assert!(
        format!("{error:#}").contains("no durable receipt for current commit"),
        "{error:#}"
    );
}

#[test]
fn receipt_history_requires_a_receipt_for_current_commit() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("origin.git");
    write_fixture_origin(&root);
    advance_fixture_commit(&root, b"advanced without a receipt");
    let repository = git2::Repository::open_bare(&root).unwrap();
    let commit = repository.head().unwrap().peel_to_commit().unwrap().id();
    std::fs::remove_file(root.join(format!(
        "aos-static-origin/publication-receipts/{commit}.json"
    )))
    .unwrap();
    std::fs::remove_dir_all(root.join("aos-image-staging")).unwrap();

    let error = collect_static_origin_files(&root).unwrap_err();
    assert!(
        format!("{error:#}").contains("no durable receipt for current commit"),
        "{error:#}"
    );
}

#[tokio::test]
async fn static_origin_upload_writes_filesystem_destination() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("origin.git");
    write_fixture_origin(&root);
    let dest = tmp.path().join("dest");
    let upload_urls = vec![format!("file://{}", dest.display())];
    let printer = Printer::new(0, true, false);

    let report = upload_static_origin_to_all(
        &root,
        &upload_urls,
        &AuthOptions::default(),
        false,
        &printer,
    )
    .await
    .unwrap();

    assert!(report.files >= 6);
    assert_eq!(
        std::fs::read(dest.join("HEAD")).unwrap(),
        b"ref: refs/heads/stable\n"
    );
    assert_eq!(std::fs::read(dest.join("info/refs")).unwrap(), b"refs\n");
    assert_eq!(
        std::fs::read(dest.join("objects/aa/object")).unwrap(),
        b"object"
    );
    assert_eq!(
        std::fs::read(dest.join(TEST_LOOSE_OBJECT_PATH)).unwrap(),
        b"canonical-object"
    );
    assert_eq!(
        std::fs::read(dest.join("channels/stable/00")).unwrap(),
        b"channel"
    );
}

#[tokio::test]
async fn static_origin_upload_replaces_equivalent_loose_wire_encoding() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("origin.git");
    write_fixture_origin(&root);
    let dest = tmp.path().join("dest");
    std::fs::create_dir_all(dest.join("objects/ab")).unwrap();
    std::fs::write(dest.join(TEST_LOOSE_OBJECT_PATH), b"legacy-zlib-object").unwrap();

    upload_static_origin_to_all(
        &root,
        &[format!("file://{}", dest.display())],
        &AuthOptions::default(),
        false,
        &Printer::new(0, true, false),
    )
    .await
    .unwrap();

    assert_eq!(
        std::fs::read(dest.join(TEST_LOOSE_OBJECT_PATH)).unwrap(),
        b"canonical-object"
    );
}

#[tokio::test]
async fn later_commit_uses_exact_remote_images_without_local_staging() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("origin.git");
    write_fixture_origin(&root);
    let dest = tmp.path().join("dest");
    let upload_urls = vec![format!("file://{}", dest.display())];
    let printer = Printer::new(0, true, false);
    upload_static_origin_to_all(
        &root,
        &upload_urls,
        &AuthOptions::default(),
        false,
        &printer,
    )
    .await
    .unwrap();

    std::fs::remove_dir_all(root.join("aos-image-staging")).unwrap();
    advance_fixture_commit(&root, b"metadata-two");
    upload_static_origin_to_all(
        &root,
        &upload_urls,
        &AuthOptions::default(),
        false,
        &printer,
    )
    .await
    .unwrap();
    assert_eq!(
        std::fs::read(dest.join("channels/stable/00")).unwrap(),
        b"metadata-two"
    );

    let disk = collect_static_origin_files(&root)
        .unwrap()
        .into_iter()
        .find(|file| file.class == StaticOriginClass::ImageDisk)
        .unwrap();
    std::fs::write(dest.join(&disk.relative_path), b"wrong remote").unwrap();
    advance_fixture_commit(&root, b"metadata-three");
    let error = upload_static_origin_to_all(
        &root,
        &upload_urls,
        &AuthOptions::default(),
        false,
        &printer,
    )
    .await
    .unwrap_err();
    assert!(
        format!("{error:#}").contains("staged delivery object"),
        "{error:#}"
    );
    assert_eq!(
        std::fs::read(dest.join("channels/stable/00")).unwrap(),
        b"metadata-two",
        "mismatched remote identity must keep mutable pointers stale"
    );
}

#[tokio::test]
async fn static_origin_upload_to_all_reports_partial_failures() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("origin.git");
    write_fixture_origin(&root);
    let first = tempfile::tempdir().unwrap();
    let second = tempfile::tempdir().unwrap();
    let printer = Printer::new(0, true, false);

    let upload_urls = vec![
        format!("file://{}", first.path().display()),
        "not-a-url".to_string(),
        format!("file://{}", second.path().display()),
    ];
    let err = upload_static_origin_to_all(
        &root,
        &upload_urls,
        &AuthOptions::default(),
        false,
        &printer,
    )
    .await
    .unwrap_err();

    let message = format!("{err:#}");
    assert!(message.contains("static origin upload failed for 1/3 destination"));
    assert!(message.contains("not-a-url"));
    for dest in [first.path(), second.path()] {
        assert!(!dest.join("HEAD").exists());
        assert_eq!(
            std::fs::read(dest.join("objects/aa/object")).unwrap(),
            b"object"
        );
    }
}

#[tokio::test]
async fn static_origin_upload_is_phase_major_across_destinations() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("origin.git");
    write_fixture_origin(&root);
    let printer = Printer::new(0, true, false);

    let files = collect_static_origin_files(&root).unwrap();
    let log = UploadLog::default();
    let destinations: Vec<(&str, Box<dyn CacheBackend>)> = vec![
        ("dest-a", Box::new(RecordingBackend::new("dest-a", &log))),
        ("dest-b", Box::new(RecordingBackend::new("dest-b", &log))),
    ];

    let progress = printer.transfer("test upload", total_bytes(&files).unwrap() * 2);
    let (failures, _skipped) =
        upload_phase_major(&files, &destinations, false, true, &printer, &progress).await;
    progress.finish();
    assert!(failures.is_empty(), "{failures:?}");

    let class_of = |path: &str| {
        files
            .iter()
            .find(|file| file.relative_path == path)
            .unwrap_or_else(|| panic!("unknown uploaded path {path}"))
            .class
    };
    let events = log.lock().unwrap();
    let prerequisite_count = files
        .iter()
        .filter(|file| file.class != StaticOriginClass::Mutable)
        .count();
    assert_eq!(events.len(), files.len() * 2);

    // Every immutable upload — on both destinations — precedes the
    // first mutable upload anywhere.
    let first_mutable = events
        .iter()
        .position(|(_, path)| class_of(path) == StaticOriginClass::Mutable)
        .unwrap();
    assert_eq!(first_mutable, prerequisite_count * 2);
    let image_disk_count = files
        .iter()
        .filter(|file| file.class == StaticOriginClass::ImageDisk)
        .count();
    let first_catalog = events
        .iter()
        .position(|(_, path)| class_of(path) == StaticOriginClass::Immutable)
        .unwrap();
    assert_eq!(first_catalog, image_disk_count * 2);
    let catalog_count = files
        .iter()
        .filter(|file| file.class == StaticOriginClass::Immutable)
        .count();
    let first_receipt = events
        .iter()
        .position(|(_, path)| class_of(path) == StaticOriginClass::Receipt)
        .unwrap();
    assert_eq!(first_receipt, (image_disk_count + catalog_count) * 2);
    let receipt_count = files
        .iter()
        .filter(|file| file.class == StaticOriginClass::Receipt)
        .count();
    let first_pack_index = events
        .iter()
        .position(|(_, path)| class_of(path) == StaticOriginClass::PackIndex)
        .unwrap();
    assert_eq!(
        first_pack_index,
        (image_disk_count + catalog_count + receipt_count) * 2
    );
    for dest in ["dest-a", "dest-b"] {
        assert_eq!(
            events[..first_mutable]
                .iter()
                .filter(|(name, _)| name == dest)
                .count(),
            prerequisite_count,
            "{dest} prerequisite uploads must all precede the mutable phase"
        );
    }
}

#[tokio::test]
async fn destination_failing_immutable_phase_receives_no_mutable_files() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("origin.git");
    write_fixture_origin(&root);
    let printer = Printer::new(0, true, false);

    let files = collect_static_origin_files(&root).unwrap();
    let log = UploadLog::default();
    let destinations: Vec<(&str, Box<dyn CacheBackend>)> = vec![
        ("healthy", Box::new(RecordingBackend::new("healthy", &log))),
        (
            "broken",
            Box::new(RecordingBackend::new("broken", &log).failing_on("objects/aa/object")),
        ),
    ];

    let progress = printer.transfer("test upload", total_bytes(&files).unwrap() * 2);
    let (failures, _skipped) =
        upload_phase_major(&files, &destinations, false, true, &printer, &progress).await;
    progress.finish();
    assert_eq!(failures.len(), 1);
    assert!(failures[0].contains("broken"), "{failures:?}");
    assert!(failures[0].contains("objects/aa/object"), "{failures:?}");

    let events = log.lock().unwrap();
    let class_of = |path: &str| {
        files
            .iter()
            .find(|file| file.relative_path == path)
            .unwrap()
            .class
    };
    // A failure at any required destination keeps mutable pointers stale
    // everywhere, so no placement can discover a partially replicated
    // image release.
    assert!(
        events
            .iter()
            .all(|(_, path)| class_of(path) != StaticOriginClass::Mutable),
        "no destination may receive mutable files: {events:?}"
    );
    let immutable_count = files
        .iter()
        .filter(|file| file.class != StaticOriginClass::Mutable)
        .count();
    assert_eq!(
        events.iter().filter(|(name, _)| name == "healthy").count(),
        immutable_count
    );
}

#[tokio::test]
async fn destination_failing_receipt_phase_keeps_all_refs_stale() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("origin.git");
    write_fixture_origin(&root);
    let printer = Printer::new(0, true, false);
    let files = collect_static_origin_files(&root).unwrap();
    let receipt = files
        .iter()
        .find(|file| file.class == StaticOriginClass::Receipt)
        .unwrap()
        .relative_path
        .clone();
    let log = UploadLog::default();
    let destinations: Vec<(&str, Box<dyn CacheBackend>)> = vec![
        ("healthy", Box::new(RecordingBackend::new("healthy", &log))),
        (
            "broken",
            Box::new(RecordingBackend::new("broken", &log).failing_on(&receipt)),
        ),
    ];

    let progress = printer.transfer("test upload", total_bytes(&files).unwrap() * 2);
    let (failures, _skipped) =
        upload_phase_major(&files, &destinations, false, true, &printer, &progress).await;
    progress.finish();
    assert_eq!(failures.len(), 1);
    assert!(failures[0].contains(&receipt), "{failures:?}");
    let events = log.lock().unwrap();
    let class_of = |path: &str| {
        files
            .iter()
            .find(|file| file.relative_path == path)
            .unwrap()
            .class
    };
    assert!(
        events
            .iter()
            .all(|(_, path)| class_of(path) != StaticOriginClass::Mutable),
        "receipt failure must keep every destination's refs stale: {events:?}"
    );
}

#[test]
fn content_type_maps_web_surface_extensions() {
    assert_eq!(content_type("ui/app.wasm"), "application/wasm");
    assert_eq!(content_type("index.html"), "text/html; charset=utf-8");
    assert_eq!(content_type("ui/app.js"), "text/javascript");
    assert_eq!(content_type("ui/style.css"), "text/css");
    assert_eq!(content_type("ui/manifest.json"), "application/json");
    assert_eq!(
        content_type(
            "images/sha256/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/aos.img.zst"
        ),
        "application/vnd.aos.disk-image.raw+zstd"
    );
    assert_eq!(
        content_type(
            "images/sha256/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/aos.raw.xz"
        ),
        "application/vnd.aos.disk-image.raw+xz"
    );
    assert_eq!(
        content_type(
            "images/sha256/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/aos.qcow2.xz"
        ),
        "application/vnd.aos.disk-image.qcow2+xz"
    );
    assert_eq!(
        content_type(
            "images/sha256/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/aos.vmdk.xz"
        ),
        "application/vnd.aos.disk-image.vmdk+xz"
    );
    assert_eq!(
        content_type(
            "images/sha256/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/aos.vhd.xz"
        ),
        "application/vnd.aos.disk-image.vhd+xz"
    );
    assert_eq!(
        content_type("releases/edge/2026.9.0-dev.1/images/server/x86_64-linux/qcow2-xz"),
        "application/vnd.aos.disk-image.qcow2+xz"
    );
    assert_eq!(content_type("nar/sample.nar.xz"), "application/x-xz");
}

/// Shared upload event log: `(destination name, relative path)` in
/// global upload order across all destinations.
type UploadLog = std::sync::Arc<std::sync::Mutex<Vec<(String, String)>>>;

/// Fake [`CacheBackend`] that records `put_static_file` calls into a
/// shared log and optionally fails on one configured path.
struct RecordingBackend {
    name: &'static str,
    log: UploadLog,
    fail_on: Option<String>,
}

impl RecordingBackend {
    fn new(name: &'static str, log: &UploadLog) -> Self {
        Self {
            name,
            log: log.clone(),
            fail_on: None,
        }
    }

    fn failing_on(mut self, relative_path: &str) -> Self {
        self.fail_on = Some(relative_path.to_string());
        self
    }
}

#[async_trait::async_trait]
impl CacheBackend for RecordingBackend {
    async fn exists(&self, _relative_path: &str) -> Result<bool> {
        // The recording backend treats every object as absent, so the
        // skip-cached fast path never fires and the upload log records
        // every file (the ordering invariant under test).
        Ok(false)
    }

    async fn put_static_file(
        &self,
        relative_path: &str,
        _source: &std::path::Path,
        _content_type: Option<&str>,
        _cache_control: Option<&str>,
        _content_disposition: Option<&str>,
        _sha256: Option<&str>,
    ) -> Result<()> {
        if self.fail_on.as_deref() == Some(relative_path) {
            bail!("injected failure uploading {relative_path}");
        }
        self.log
            .lock()
            .unwrap()
            .push((self.name.to_string(), relative_path.to_string()));
        Ok(())
    }

    async fn has_narinfo(&self, _store_hash: &str) -> Result<bool> {
        unimplemented!("not used by static origin upload")
    }

    async fn get_narinfo(&self, _store_hash: &str) -> Result<String> {
        unimplemented!("not used by static origin upload")
    }

    async fn put_narinfo(&self, _store_hash: &str, _content: &str) -> Result<()> {
        unimplemented!("not used by static origin upload")
    }

    async fn get_nar(&self, _url: &str) -> Result<Vec<u8>> {
        unimplemented!("not used by static origin upload")
    }

    async fn put_nar(&self, _filename: &str, _data: &[u8]) -> Result<()> {
        unimplemented!("not used by static origin upload")
    }

    async fn query_missing(&self, _store_hashes: &[&str]) -> Result<Vec<String>> {
        unimplemented!("not used by static origin upload")
    }

    async fn ensure_cache_info(&self, _store_dir: &str) -> Result<()> {
        unimplemented!("not used by static origin upload")
    }

    async fn put_cache_info(&self, _content: &str) -> Result<()> {
        unimplemented!("not used by static origin upload")
    }
}

fn write_fixture_origin(root: &Path) {
    let repository = git2::Repository::init_bare(root).unwrap();
    let tree_oid = repository.treebuilder(None).unwrap().write().unwrap();
    let tree = repository.find_tree(tree_oid).unwrap();
    let signature = git2::Signature::now("AOS Test", "aos@example.invalid").unwrap();
    let commit = repository
        .commit(
            Some("refs/heads/stable"),
            &signature,
            &signature,
            "fixture",
            &tree,
            &[],
        )
        .unwrap();
    repository.set_head("refs/heads/stable").unwrap();
    std::fs::create_dir_all(root.join("info")).unwrap();
    std::fs::create_dir_all(root.join("objects/aa")).unwrap();
    std::fs::create_dir_all(root.join("objects/ab")).unwrap();
    std::fs::create_dir_all(root.join("objects/info")).unwrap();
    std::fs::create_dir_all(root.join("objects/pack")).unwrap();
    std::fs::create_dir_all(root.join("channels/stable")).unwrap();
    std::fs::create_dir_all(root.join("releases/1/0/0/objects/pack")).unwrap();
    std::fs::create_dir_all(root.join("releases/1/0/0/objects/info")).unwrap();
    std::fs::create_dir_all(root.join("aos-static-origin/publication-receipts")).unwrap();
    let disk_bytes = b"qcow2 bytes";
    let info_bytes = b"{}";
    let image_sha = hex::encode(Sha256::digest(disk_bytes));
    let info_sha = hex::encode(Sha256::digest(info_bytes));
    std::fs::write(root.join("info/refs"), b"refs\n").unwrap();
    std::fs::write(root.join("objects/aa/object"), b"object").unwrap();
    std::fs::write(root.join(TEST_LOOSE_OBJECT_PATH), b"canonical-object").unwrap();
    std::fs::write(
        root.join("objects/info/alternates"),
        b"../releases/1/0/0/objects/\n",
    )
    .unwrap();
    std::fs::write(root.join("channels/stable/00"), b"channel").unwrap();
    write_fixture_pack_pair(root);
    std::fs::write(
        root.join("releases/1/0/0/objects/pack/pack-demo.pack"),
        b"pack",
    )
    .unwrap();
    std::fs::write(
        root.join("releases/1/0/0/objects/info/packs"),
        b"P pack-demo.pack\n",
    )
    .unwrap();
    let disk_key =
        aos_registry_format::manifest::immutable_image_object_key(&image_sha, "aos-test.qcow2");
    let info_key = aos_registry_format::manifest::immutable_image_contract_object_key(
        &image_sha,
        &info_sha,
        "image-info.json",
    );
    for (key, bytes) in [
        (&disk_key, disk_bytes.as_slice()),
        (&info_key, info_bytes.as_slice()),
    ] {
        let path = root.join("aos-image-staging").join(key);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, bytes).unwrap();
    }
    let objects = serde_json::json!([
        {
            "key": disk_key.as_str(),
            "role": "disk",
            "byteSize": disk_bytes.len(),
            "sha256": image_sha.as_str(),
        },
        {
            "key": info_key.as_str(),
            "role": "image-info",
            "byteSize": info_bytes.len(),
            "sha256": info_sha.as_str(),
        }
    ]);
    let digest = aos_registry_format::manifest::image_catalog_digest(
        "fixture",
        [
            (
                disk_key.as_str(),
                "disk",
                disk_bytes.len() as u64,
                image_sha.as_str(),
            ),
            (
                info_key.as_str(),
                "image-info",
                info_bytes.len() as u64,
                info_sha.as_str(),
            ),
        ],
    );
    std::fs::write(
        root.join(format!(
            "aos-static-origin/publication-receipts/{}.json",
            commit
        )),
        serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 1,
            "commit": commit.to_string(),
            "registry": "fixture",
            "catalogDigest": digest,
            "objects": objects,
        }))
        .unwrap(),
    )
    .unwrap();
}

fn write_fixture_pack_pair(root: &Path) {
    use std::io::Write as _;

    let content = b"fixture";
    let oid = aos_registry_format::object::hash_object(
        aos_registry_format::object::ObjectKind::Blob,
        content,
    );
    let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(content).unwrap();
    let compressed = encoder.finish().unwrap();

    let mut pack = b"PACK".to_vec();
    pack.extend_from_slice(&2_u32.to_be_bytes());
    pack.extend_from_slice(&1_u32.to_be_bytes());
    let entry_offset = pack.len();
    pack.push(0x30 | content.len() as u8);
    pack.extend_from_slice(&compressed);
    let crc = crc32fast::hash(&pack[entry_offset..]);
    let pack_checksum: [u8; 32] = Sha256::digest(&pack).into();
    pack.extend_from_slice(&pack_checksum);

    let mut index = vec![0xff, b't', b'O', b'c'];
    index.extend_from_slice(&2_u32.to_be_bytes());
    for first in 0..256_u16 {
        index.extend_from_slice(&u32::from(u16::from(oid.as_bytes()[0]) <= first).to_be_bytes());
    }
    index.extend_from_slice(oid.as_bytes());
    index.extend_from_slice(&crc.to_be_bytes());
    index.extend_from_slice(&(entry_offset as u32).to_be_bytes());
    index.extend_from_slice(&pack_checksum);
    let index_checksum = Sha256::digest(&index);
    index.extend_from_slice(&index_checksum);

    let basename = format!("pack-{}", hex::encode(pack_checksum));
    std::fs::write(root.join(format!("objects/pack/{basename}.pack")), pack).unwrap();
    std::fs::write(root.join(format!("objects/pack/{basename}.idx")), index).unwrap();
}

fn advance_fixture_commit(root: &Path, channel: &[u8]) {
    let repository = git2::Repository::open_bare(root).unwrap();
    let parent = repository.head().unwrap().peel_to_commit().unwrap();
    let tree = parent.tree().unwrap();
    let signature = git2::Signature::now("AOS Test", "aos@example.invalid").unwrap();
    let commit = repository
        .commit(
            Some("refs/heads/stable"),
            &signature,
            &signature,
            "metadata-only fixture",
            &tree,
            &[&parent],
        )
        .unwrap();
    let receipts = root.join("aos-static-origin/publication-receipts");
    let prior_path = receipts.join(format!("{}.json", parent.id()));
    let mut receipt: serde_json::Value =
        serde_json::from_slice(&std::fs::read(prior_path).unwrap()).unwrap();
    receipt["commit"] = serde_json::json!(commit.to_string());
    std::fs::write(
        receipts.join(format!("{commit}.json")),
        serde_json::to_vec(&receipt).unwrap(),
    )
    .unwrap();
    std::fs::write(root.join("channels/stable/00"), channel).unwrap();
}

fn assert_static_metadata(
    files: &[StaticOriginFile],
    relative_path: &str,
    content_type: &str,
    cache_control: &str,
) {
    let file = files
        .iter()
        .find(|file| file.relative_path == relative_path)
        .unwrap_or_else(|| panic!("missing static origin file {relative_path}"));
    assert_eq!(file.content_type, content_type, "{relative_path}");
    assert_eq!(file.cache_control, cache_control, "{relative_path}");
}
