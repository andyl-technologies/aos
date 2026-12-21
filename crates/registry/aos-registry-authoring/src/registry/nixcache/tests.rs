//! Unit tests for static Nix binary-cache generation and GC.

#[cfg(target_os = "linux")]
use std::io;
#[cfg(target_os = "linux")]
use std::process::Command;
use std::time::{Duration, SystemTime};

use super::*;
use aos_nar::cache::{
    NarCompression, StaticNarInfoInput, nar_url, nix_cache_info, render_static_narinfo,
};
use aos_nar::info::{self as narinfo, store_hash};
use sha2::{Digest, Sha256};
use tempfile::TempDir;

#[cfg(target_os = "linux")]
#[test]
fn cache_write_failure_reaps_dump_process() {
    // Run the failure cases in a subprocess so a regression cannot leave
    // this test waiting indefinitely for a producer with a full pipe.
    let output = TempDir::new().unwrap();
    let receipt = output.path().join("verified");
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "registry::nixcache::tests::cache_write_failure_child",
            "--ignored",
            "--nocapture",
        ])
        .env("AOS_CACHE_WRITE_FAILURE_CHILD", &receipt)
        .spawn()
        .unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(20);

    loop {
        if let Some(status) = child.try_wait().unwrap() {
            assert!(status.success(), "cache write failure subprocess failed");
            break;
        }

        if std::time::Instant::now() >= deadline {
            child.kill().unwrap();
            child.wait().unwrap();
            panic!("cache write failure left the dump process blocked");
        }

        std::thread::sleep(Duration::from_millis(20));
    }

    assert_eq!(std::fs::read_to_string(receipt).unwrap(), "verified");
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "invoked by the bounded cache write failure subprocess test"]
fn cache_write_failure_child() {
    let Some(receipt) = std::env::var_os("AOS_CACHE_WRITE_FAILURE_CHILD") else {
        return;
    };

    let source = TempDir::new().unwrap();
    let output = TempDir::new().unwrap();
    let mut state = 0x1234_5678_u32;
    let payload: Vec<u8> = (0..8 * 1024 * 1024)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state as u8
        })
        .collect();
    std::fs::write(source.path().join("payload"), payload).unwrap();
    let source = source.path().to_str().unwrap();

    for compressed in [false, true] {
        let full = std::fs::OpenOptions::new()
            .write(true)
            .open("/dev/full")
            .unwrap();
        let result = if compressed {
            generate::compress_nar_to_writer(source, full, NAR_ZSTD_LEVEL, 1)
        } else {
            generate::dump_nar_to_writer(source, full)
        };

        let error = result.unwrap_err();
        assert!(
            error.chain().any(|cause| cause
                .downcast_ref::<io::Error>()
                .is_some_and(|error| error.raw_os_error() == Some(28))),
            "destination write error was lost: {error:#}"
        );

        // Also verify StagedFile cleans up its unique temporary file on publish failure.
        let blocked_dir = output
            .path()
            .join(if compressed { "dir-zstd" } else { "dir-plain" });
        std::fs::create_dir(&blocked_dir).unwrap();
        let publish_result = if compressed {
            compress_nar_to_file(source, &blocked_dir, NAR_ZSTD_LEVEL, 1)
        } else {
            dump_nar_to_file(source, &blocked_dir)
        };
        assert!(publish_result.is_err());
        let leftover_temps: Vec<_> = std::fs::read_dir(output.path())
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| entry.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(
            leftover_temps.is_empty(),
            "failed NAR temporary file was retained"
        );
    }

    std::fs::write(receipt, "verified").unwrap();
}

#[test]
fn local_reuse_requires_file_hash_addressed_nar_url() {
    let output = TempDir::new().unwrap();
    std::fs::create_dir_all(output.path().join("nar")).unwrap();
    let payload = b"payload";
    let compressed = zstd::stream::encode_all(payload.as_slice(), 3).unwrap();
    let info = CachePathInfo {
        path: "/nix/store/abc123-package".into(),
        nar_hash: format!("sha256:{}", hex::encode(Sha256::digest(payload))),
        nar_size: payload.len() as u64,
        references: Vec::new(),
        deriver: None,
    };
    let file_hash = format!("sha256:{}", hex::encode(Sha256::digest(&compressed)));
    let file_size = compressed.len();
    let expected = nar_url(&info.path, &file_hash, NarCompression::Zstd).unwrap();
    std::fs::write(output.path().join(&expected), &compressed).unwrap();
    std::fs::write(
        output.path().join("abc123.narinfo"),
        format!(
            "StorePath: {}\nURL: {expected}\nCompression: zstd\nFileHash: {file_hash}\nFileSize: {file_size}\nNarHash: {}\nNarSize: 7\n",
            info.path, info.nar_hash
        ),
    )
    .unwrap();

    assert_eq!(
        reusable_nar(output.path(), &info, NarCompression::Zstd)
            .unwrap()
            .map(|nar| nar.name),
        expected.strip_prefix("nar/").map(str::to_string),
    );

    std::fs::write(output.path().join(&expected), b"PAYLOAD").unwrap();
    assert!(
        reusable_nar(output.path(), &info, NarCompression::Zstd)
            .unwrap()
            .is_none()
    );
    std::fs::write(output.path().join(&expected), &compressed).unwrap();
    std::fs::write(
        output.path().join("abc123.narinfo"),
        format!(
            "StorePath: {}\nURL: {expected}\nCompression: xz\nFileHash: {file_hash}\nFileSize: {file_size}\nNarHash: {}\nNarSize: 7\n",
            info.path, info.nar_hash
        ),
    )
    .unwrap();
    assert!(
        reusable_nar(output.path(), &info, NarCompression::Zstd)
            .unwrap()
            .is_none()
    );

    let legacy = format!("nar/{}-legacy.nar.zst", store_hash(&info.path));
    std::fs::write(
        output.path().join("abc123.narinfo"),
        format!(
            "StorePath: {}\nURL: {legacy}\nCompression: zstd\nFileHash: {file_hash}\nFileSize: {file_size}\nNarHash: {}\nNarSize: 7\n",
            info.path, info.nar_hash
        ),
    )
    .unwrap();
    assert!(
        reusable_nar(output.path(), &info, NarCompression::Zstd)
            .unwrap()
            .is_none()
    );
}

#[test]
fn staged_nar_cleanup_rejects_another_store_paths_payload() {
    let output = TempDir::new().unwrap();
    std::fs::create_dir_all(output.path().join("nar")).unwrap();
    let info = CachePathInfo {
        path: "/nix/store/abc123-package".into(),
        nar_hash: format!("sha256:{}", "11".repeat(32)),
        nar_size: 7,
        references: Vec::new(),
        deriver: None,
    };
    let file_hash = format!("sha256:{}", "22".repeat(32));
    let other_url = nar_url(
        "/nix/store/other123-package",
        &file_hash,
        NarCompression::Zstd,
    )
    .unwrap();
    std::fs::write(output.path().join(&other_url), b"other payload").unwrap();
    std::fs::write(
        output.path().join("abc123.narinfo"),
        format!(
            "StorePath: {}\nURL: {other_url}\nCompression: zstd\nFileHash: {file_hash}\nFileSize: 13\nNarHash: {}\nNarSize: 7\n",
            info.path, info.nar_hash
        ),
    )
    .unwrap();

    assert_eq!(staged_nar_path(output.path(), &info), None);
    assert!(output.path().join(other_url).is_file());
}

#[test]
fn collect_store_paths_reads_all_package_outputs() {
    let mut inventory = CacheRootInventory::default();
    let value: TomlValue = toml::from_str(
        r#"
[package]
name = "kernel"

[[versions]]
version = "1.0.0"

[versions.platforms.x86_64-linux]
store_path = "/nix/store/root111-kernel"
nar_hash = "sha256:root"
nar_size = 1
source_drv = "/nix/store/src111-kernel-source"
source_nar_hash = "sha256:source"
references = []

[versions.platforms.x86_64-linux.named_outputs]
dev = {store_path = "/nix/store/dev111-kernel", deployment = {store_path = "/nix/store/dev-native111-kernel-envelope"}}
tools = {store_path = "/nix/store/tools111-kernel"}

[[versions.platforms.x86_64-linux.images]]
format = "qcow2"
store_path = "/nix/store/img111-system-image"
nar_hash = "sha256:image"
nar_size = 2

[versions.platforms.x86_64-linux.images.delivery.artifact_contract.document]
store_path = "/nix/store/info111-system-image-info"

[versions.platforms.x86_64-linux.images.delivery.artifact_contract.artifacts]
store_path = "/nix/store/payload111-system-update-payload"

[versions.platforms.x86_64-linux.module_documentation]
store_path = "/nix/store/docs111-kernel-module-docs"

[versions.platforms.x86_64-linux.deployment]
store_path = "/nix/store/native111-kernel-envelope"

[versions.platforms.x86_64-linux.qualification]
store_path = "/nix/store/qual111-kernel-qualification"
"#,
    )
    .unwrap();
    collect_store_paths_from_package(&value, &mut inventory);
    assert_eq!(
        inventory.roots.into_iter().collect::<Vec<_>>(),
        vec![
            "/nix/store/dev-native111-kernel-envelope".to_string(),
            "/nix/store/dev111-kernel".to_string(),
            "/nix/store/docs111-kernel-module-docs".to_string(),
            "/nix/store/img111-system-image".to_string(),
            "/nix/store/info111-system-image-info".to_string(),
            "/nix/store/native111-kernel-envelope".to_string(),
            "/nix/store/payload111-system-update-payload".to_string(),
            "/nix/store/qual111-kernel-qualification".to_string(),
            "/nix/store/root111-kernel".to_string(),
            "/nix/store/src111-kernel-source".to_string(),
            "/nix/store/tools111-kernel".to_string(),
        ]
    );
    assert_eq!(
        inventory.uncompressed,
        BTreeSet::from([
            "/nix/store/dev-native111-kernel-envelope".to_string(),
            "/nix/store/docs111-kernel-module-docs".to_string(),
            "/nix/store/native111-kernel-envelope".to_string(),
            "/nix/store/qual111-kernel-qualification".to_string(),
        ])
    );
}

#[test]
fn common_store_dir_accepts_alternate_store_paths() {
    let paths = vec![
        "/tmp/aos-root/store/aaa111-package-a".to_string(),
        "/tmp/aos-root/store/bbb222-package-b".to_string(),
    ];

    assert_eq!(common_store_dir(&paths).unwrap(), "/tmp/aos-root/store");
}

#[test]
fn common_store_dir_rejects_mixed_store_paths() {
    let paths = vec![
        "/tmp/aos-root/store/aaa111-package-a".to_string(),
        "/nix/store/bbb222-package-b".to_string(),
    ];

    let err = common_store_dir(&paths).unwrap_err().to_string();
    assert!(err.contains("mixed store directories"));
}

#[test]
fn re_root_store_path_uses_requested_store_dir() {
    assert_eq!(
        re_root_store_path("/nix/store/aaa111-package-a", "/tmp/aos-root/store").unwrap(),
        "/tmp/aos-root/store/aaa111-package-a",
    );
}

#[test]
fn path_info_from_json_preserves_requested_alternate_store_path() {
    let json = serde_json::json!({
        "path": "/nix/store/aaa111-package-a",
        "narHash": "sha256-test",
        "narSize": 123,
        "references": [
            "/nix/store/aaa111-package-a",
            "/nix/store/bbb222-library-b"
        ],
        "deriver": "/nix/store/ccc333-package-a.drv"
    });

    let info = path_info_from_json("/tmp/aos-root/store/aaa111-package-a", &json).unwrap();

    assert_eq!(info.path, "/tmp/aos-root/store/aaa111-package-a");
    assert_eq!(info.nar_hash, "sha256-test");
    assert_eq!(info.nar_size, 123);
    assert_eq!(
        info.references,
        vec!["/tmp/aos-root/store/bbb222-library-b"],
    );
    assert_eq!(
        info.deriver.as_deref(),
        Some("/tmp/aos-root/store/ccc333-package-a.drv"),
    );
}

#[test]
fn path_info_from_json_rejects_mismatched_reported_path() {
    let json = serde_json::json!({
        "path": "/nix/store/zzz999-package-a",
        "narHash": "sha256-test",
        "narSize": 123,
    });

    let err = path_info_from_json("/tmp/aos-root/store/aaa111-package-a", &json).unwrap_err();
    assert!(err.to_string().contains("nix path-info returned"));
}

#[test]
fn upsert_registry_cache_adds_and_updates_entry() {
    let tmp = TempDir::new().unwrap();
    std::fs::write(
        tmp.path().join("registry.toml"),
        r#"[registry]
name = "test"
"#,
    )
    .unwrap();

    assert!(upsert_registry_cache(tmp.path(), "https://cache.example", 100).unwrap());
    assert!(!upsert_registry_cache(tmp.path(), "https://cache.example", 100).unwrap());
    assert!(!upsert_registry_cache(tmp.path(), "https://cache.example", 200).unwrap());

    let content = std::fs::read_to_string(tmp.path().join("registry.toml")).unwrap();
    assert!(content.contains("[caches]"));
    assert!(content.contains("endpoint = \"https://cache.example\""));
}

#[test]
fn upsert_registry_cache_treats_trailing_slashes_as_equivalent() {
    let tmp = TempDir::new().unwrap();
    let original = r#"[caches]
kind = "try"

[[caches.members]]
endpoint = "https://cache.example/"

[registry]
name = "test"
"#;
    std::fs::write(tmp.path().join("registry.toml"), original).unwrap();

    assert!(!upsert_registry_cache(tmp.path(), "https://cache.example", 100).unwrap());
    assert_eq!(
        std::fs::read_to_string(tmp.path().join("registry.toml")).unwrap(),
        original,
    );
}

#[tokio::test]
async fn upload_static_cache_to_all_writes_each_filesystem_destination() {
    let source = TempDir::new().unwrap();
    let first = TempDir::new().unwrap();
    let second = TempDir::new().unwrap();
    let printer = Printer::new(0, true, false);
    let store_path = "/nix/store/abc123-pkg";
    let file_hash = format!("sha256:{}", hex::encode(Sha256::digest(b"nar-bytes")));
    let payload_url = nar_url(store_path, &file_hash, NarCompression::Zstd).unwrap();
    let narinfo_body = render_static_narinfo(
        &StaticNarInfoInput {
            store_path,
            nar_hash: "sha256:def456",
            nar_size: 5,
            references: &[],
            deriver: None,
            signatures: &[],
            file_hash: &file_hash,
            file_size: 9,
            compression: NarCompression::Zstd,
        },
        "/nix/store",
        None,
    )
    .unwrap();

    std::fs::create_dir_all(source.path().join("nar")).unwrap();
    std::fs::write(
        source.path().join("nix-cache-info"),
        nix_cache_info("/nix/store", 37),
    )
    .unwrap();
    std::fs::write(source.path().join("abc123.narinfo"), &narinfo_body).unwrap();
    std::fs::write(source.path().join(&payload_url), b"nar-bytes").unwrap();

    let upload_urls = vec![
        format!("file://{}", first.path().display()),
        format!("file://{}", second.path().display()),
    ];
    upload_static_cache_to_all(
        source.path(),
        &upload_urls,
        &AuthOptions::default(),
        &[],
        false,
        &printer,
    )
    .await
    .unwrap();

    for dest in [first.path(), second.path()] {
        assert!(dest.join("nix-cache-info").exists());
        assert_eq!(
            std::fs::read_to_string(dest.join("nix-cache-info")).unwrap(),
            nix_cache_info("/nix/store", 37),
        );
        assert_eq!(
            std::fs::read_to_string(dest.join("abc123.narinfo")).unwrap(),
            narinfo_body
        );
        assert_eq!(
            std::fs::read(dest.join(&payload_url)).unwrap(),
            b"nar-bytes"
        );
    }
}

#[tokio::test]
async fn static_cache_upload_preserves_narinfo_url_object_path() {
    let source = TempDir::new().unwrap();
    let dest = TempDir::new().unwrap();
    let printer = Printer::new(0, true, false);
    let store_path = "/nix/store/abc123-package";
    let nar_hash = "sha256:def456";
    let file_hash = format!("sha256:{}", hex::encode(Sha256::digest(b"nar-bytes")));
    let nar_url = nar_url(store_path, &file_hash, NarCompression::Zstd).unwrap();

    std::fs::create_dir_all(source.path().join("nar")).unwrap();
    std::fs::write(
        source.path().join("nix-cache-info"),
        nix_cache_info("/nix/store", 40),
    )
    .unwrap();
    std::fs::write(
        source.path().join("abc123.narinfo"),
        render_static_narinfo(
            &StaticNarInfoInput {
                store_path,
                nar_hash,
                nar_size: 5,
                references: &[],
                deriver: None,
                signatures: &[],
                file_hash: &file_hash,
                file_size: 9,
                compression: NarCompression::Zstd,
            },
            "/nix/store",
            None,
        )
        .unwrap(),
    )
    .unwrap();
    std::fs::write(source.path().join(&nar_url), b"nar-bytes").unwrap();
    std::fs::write(
        source.path().join("nar/obsolete-legacy-name.nar.zst"),
        b"obsolete",
    )
    .unwrap();

    upload_static_cache(
        source.path(),
        &format!("file://{}", dest.path().display()),
        &AuthOptions::default(),
        &[],
        false,
        &printer,
    )
    .await
    .unwrap();

    let uploaded_narinfo = std::fs::read_to_string(dest.path().join("abc123.narinfo")).unwrap();
    let parsed = narinfo::parse(&uploaded_narinfo).unwrap();
    assert_eq!(parsed.url, nar_url);
    assert_eq!(
        std::fs::read(dest.path().join(parsed.url)).unwrap(),
        b"nar-bytes",
    );
    assert!(
        !dest
            .path()
            .join("nar/obsolete-legacy-name.nar.zst")
            .exists()
    );
}

#[tokio::test]
async fn upload_static_cache_to_all_reports_partial_failures() {
    let source = TempDir::new().unwrap();
    let first = TempDir::new().unwrap();
    let second = TempDir::new().unwrap();
    let printer = Printer::new(0, true, false);
    let store_path = "/nix/store/abc123-pkg";
    let file_hash = format!("sha256:{}", hex::encode(Sha256::digest(b"nar-bytes")));
    let payload_url = nar_url(store_path, &file_hash, NarCompression::Zstd).unwrap();
    let narinfo_body = render_static_narinfo(
        &StaticNarInfoInput {
            store_path,
            nar_hash: "sha256:def456",
            nar_size: 5,
            references: &[],
            deriver: None,
            signatures: &[],
            file_hash: &file_hash,
            file_size: 9,
            compression: NarCompression::Zstd,
        },
        "/nix/store",
        None,
    )
    .unwrap();

    std::fs::create_dir_all(source.path().join("nar")).unwrap();
    std::fs::write(
        source.path().join("nix-cache-info"),
        nix_cache_info("/nix/store", 40),
    )
    .unwrap();
    std::fs::write(source.path().join("abc123.narinfo"), narinfo_body).unwrap();
    std::fs::write(source.path().join(payload_url), b"nar-bytes").unwrap();

    let upload_urls = vec![
        format!("file://{}", first.path().display()),
        "not-a-url".to_string(),
        format!("file://{}", second.path().display()),
    ];
    let err = upload_static_cache_to_all(
        source.path(),
        &upload_urls,
        &AuthOptions::default(),
        &[],
        false,
        &printer,
    )
    .await
    .unwrap_err();

    let message = format!("{err:#}");
    assert!(message.contains("static cache upload failed for 1/3 destination"));
    assert!(message.contains("not-a-url"));
    for dest in [first.path(), second.path()] {
        assert!(dest.join("nix-cache-info").exists());
        assert!(dest.join("abc123.narinfo").exists());
    }
}

#[test]
fn gc_static_cache_reports_and_deletes_old_pairs() {
    let source = TempDir::new().unwrap();
    let store_path = "/nix/store/abc123-package";
    let nar_hash = "sha256:def456";
    let file_hash = format!("sha256:{}", hex::encode(Sha256::digest(b"nar-bytes")));
    let nar_url = nar_url(store_path, &file_hash, NarCompression::Zstd).unwrap();
    std::fs::create_dir_all(source.path().join("nar")).unwrap();
    std::fs::write(
        source.path().join("abc123.narinfo"),
        render_static_narinfo(
            &StaticNarInfoInput {
                store_path,
                nar_hash,
                nar_size: 5,
                references: &[],
                deriver: None,
                signatures: &[],
                file_hash: &file_hash,
                file_size: 9,
                compression: NarCompression::Zstd,
            },
            "/nix/store",
            None,
        )
        .unwrap(),
    )
    .unwrap();
    std::fs::write(source.path().join(&nar_url), b"nar-bytes").unwrap();
    set_mtime_days_ago(&source.path().join("abc123.narinfo"), 2);
    set_mtime_days_ago(&source.path().join(&nar_url), 2);

    let dry_run = gc_static_cache(source.path(), 1, true).unwrap();
    assert_eq!(dry_run.candidates, 1);
    assert_eq!(dry_run.deleted_files, 0);
    assert!(source.path().join("abc123.narinfo").exists());
    assert!(source.path().join(&nar_url).exists());

    let deleted = gc_static_cache(source.path(), 1, false).unwrap();
    assert_eq!(deleted.candidates, 1);
    assert_eq!(deleted.deleted_files, 2);
    assert!(!source.path().join("abc123.narinfo").exists());
    assert!(!source.path().join(&nar_url).exists());
}

#[test]
fn gc_static_cache_keeps_recent_pairs() {
    let source = TempDir::new().unwrap();
    let store_path = "/nix/store/abc123-package";
    let nar_hash = "sha256:def456";
    let file_hash = format!("sha256:{}", hex::encode(Sha256::digest(b"nar-bytes")));
    let nar_url = nar_url(store_path, &file_hash, NarCompression::Zstd).unwrap();
    std::fs::create_dir_all(source.path().join("nar")).unwrap();
    std::fs::write(
        source.path().join("abc123.narinfo"),
        render_static_narinfo(
            &StaticNarInfoInput {
                store_path,
                nar_hash,
                nar_size: 5,
                references: &[],
                deriver: None,
                signatures: &[],
                file_hash: &file_hash,
                file_size: 9,
                compression: NarCompression::Zstd,
            },
            "/nix/store",
            None,
        )
        .unwrap(),
    )
    .unwrap();
    std::fs::write(source.path().join(&nar_url), b"nar-bytes").unwrap();

    let report = gc_static_cache(source.path(), 30, false).unwrap();
    assert_eq!(report.candidates, 0);
    assert!(source.path().join("abc123.narinfo").exists());
    assert!(source.path().join(&nar_url).exists());
}

fn old_shared_cache_pair(directory: &Path, hash: &str) -> String {
    let store_path = format!("/nix/store/{hash}-package");
    let file_hash = format!("sha256:{}", hex::encode(Sha256::digest(b"shared-nar")));
    let url = "nar/shared.nar.zst";
    let text = render_static_narinfo(
        &StaticNarInfoInput {
            store_path: &store_path,
            nar_hash: &file_hash,
            nar_size: 10,
            references: &[],
            deriver: None,
            signatures: &[],
            file_hash: &file_hash,
            file_size: 10,
            compression: NarCompression::Zstd,
        },
        "/nix/store",
        None,
    )
    .unwrap();
    let generated_url = nar_url(&store_path, &file_hash, NarCompression::Zstd).unwrap();
    std::fs::create_dir_all(directory.join("nar")).unwrap();
    let narinfo = directory.join(format!("{hash}.narinfo"));
    std::fs::write(&narinfo, text.replace(&generated_url, url)).unwrap();
    std::fs::write(directory.join(url), b"shared-nar").unwrap();
    let old = SystemTime::now() - Duration::from_secs(2 * 24 * 60 * 60);
    for path in [narinfo, directory.join(url)] {
        std::fs::File::options()
            .write(true)
            .open(path)
            .unwrap()
            .set_times(std::fs::FileTimes::new().set_modified(old))
            .unwrap();
    }
    url.into()
}

#[test]
fn gc_keeps_stage_inventory_pairs_and_shared_nars() {
    let source = TempDir::new().unwrap();
    let nar = old_shared_cache_pair(source.path(), "abc123");
    old_shared_cache_pair(source.path(), "def456");
    let retained = BTreeSet::from(["abc123.narinfo".to_string()]);

    let report = gc_static_cache_retaining_paths(source.path(), 1, false, &retained).unwrap();

    assert_eq!(report.hashes, vec!["def456"]);
    assert_eq!(report.deleted_files, 1);
    assert!(source.path().join("abc123.narinfo").exists());
    assert!(source.path().join(nar).exists());
}

#[test]
fn gc_deletes_shared_nar_once_after_all_old_references_are_removed() {
    let source = TempDir::new().unwrap();
    let nar = old_shared_cache_pair(source.path(), "abc123");
    old_shared_cache_pair(source.path(), "def456");

    let preview = gc_static_cache(source.path(), 1, true).unwrap();
    assert_eq!(preview.candidates, 2);
    assert_eq!(preview.deleted_files, 0);
    let removed = gc_static_cache(source.path(), 1, false).unwrap();

    assert_eq!(removed.deleted_files, 3);
    assert!(!source.path().join(nar).exists());
}

#[test]
fn gc_keeps_nars_referenced_by_recent_or_unreadable_metadata() {
    let source = TempDir::new().unwrap();
    let nar = old_shared_cache_pair(source.path(), "abc123");
    old_shared_cache_pair(source.path(), "def456");
    std::fs::File::options()
        .write(true)
        .open(source.path().join("def456.narinfo"))
        .unwrap()
        .set_times(std::fs::FileTimes::new().set_modified(SystemTime::now()))
        .unwrap();

    let report = gc_static_cache(source.path(), 1, false).unwrap();
    assert_eq!(report.deleted_files, 1);
    assert!(source.path().join(&nar).exists());
    old_shared_cache_pair(source.path(), "def456");
    std::fs::write(
        source.path().join("unreadable.narinfo"),
        b"invalid metadata",
    )
    .unwrap();
    let report = gc_static_cache(source.path(), 1, false).unwrap();
    assert_eq!(report.deleted_files, 1);
    assert!(source.path().join(nar).exists());
}

#[cfg(unix)]
fn set_mtime_days_ago(path: &Path, days: u64) {
    let seconds = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        .saturating_sub(days * 24 * 60 * 60);
    let ts = rustix::fs::Timespec {
        tv_sec: i64::try_from(seconds).unwrap(),
        tv_nsec: 0,
    };
    let timestamps = rustix::fs::Timestamps {
        last_access: ts,
        last_modification: ts,
    };
    rustix::fs::utimensat(
        rustix::fs::CWD,
        path,
        &timestamps,
        rustix::fs::AtFlags::empty(),
    )
    .unwrap_or_else(|err| panic!("utimensat failed for {}: {err}", path.display()));
}

#[cfg(not(unix))]
fn set_mtime_days_ago(_path: &Path, _days: u64) {}

#[test]
fn seed_cache_reuses_verified_static_nar_and_rejects_tampering_or_drift() {
    let seed_dir = TempDir::new().unwrap();
    let out_dir = TempDir::new().unwrap();
    std::fs::create_dir_all(seed_dir.path().join("nar")).unwrap();
    std::fs::create_dir_all(out_dir.path().join("nar")).unwrap();

    let payload = b"verified predecessor NAR bytes for incremental reuse";
    let compressed = zstd::stream::encode_all(payload.as_slice(), 3).unwrap();
    let nar_hash = format!("sha256:{}", hex::encode(Sha256::digest(payload)));
    let file_hash = format!("sha256:{}", hex::encode(Sha256::digest(&compressed)));
    let file_size = compressed.len() as u64;
    let store_path = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-example-1.0.0";
    let dep_path = "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-runtime-1.0.0";
    let url = nar_url(store_path, &file_hash, NarCompression::Zstd).unwrap();

    let seed_nar = seed_dir.path().join(&url);
    std::fs::write(&seed_nar, &compressed).unwrap();
    std::fs::write(
        seed_dir.path().join("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.narinfo"),
        format!(
            "StorePath: {store_path}\nURL: {url}\nCompression: zstd\nFileHash: {file_hash}\nFileSize: {file_size}\nNarHash: {nar_hash}\nNarSize: {}\nReferences: bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-runtime-1.0.0\n",
            payload.len()
        ),
    )
    .unwrap();

    let info = CachePathInfo {
        path: store_path.to_owned(),
        nar_hash: nar_hash.clone(),
        nar_size: payload.len() as u64,
        references: vec![dep_path.to_owned()],
        deriver: None,
    };

    let seed = SeedCache::open(seed_dir.path()).unwrap();
    assert!(seed.has_candidate(&info));

    // Writable seed NAR must be copied (single-link) rather than hard-linked.
    let entry = CacheEntry {
        info: info.clone(),
        reusable: None,
        compression: NarCompression::Zstd,
    };
    let reused =
        write_cache_entry(&entry, out_dir.path(), "/nix/store", None, Some(&seed), 1).unwrap();
    assert!(
        reused,
        "matching seed NAR should be reused without re-dumping"
    );
    let out_nar = out_dir.path().join(&url);
    assert_eq!(std::fs::read(&out_nar).unwrap(), compressed);
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        assert_eq!(std::fs::metadata(&out_nar).unwrap().nlink(), 1);
    }

    // Read-only seed NAR is hard-linked to avoid copying bytes.
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        let out_ro = TempDir::new().unwrap();
        std::fs::create_dir_all(out_ro.path().join("nar")).unwrap();
        std::fs::set_permissions(&seed_nar, std::fs::Permissions::from_mode(0o444)).unwrap();
        let staged = seed
            .try_stage_verified_nar(&info, NarCompression::Zstd, out_ro.path())
            .expect("read-only matching seed NAR should stage via hard-link");
        assert!(staged.hardlinked);
        assert_eq!(std::fs::metadata(&staged.nar_path).unwrap().nlink(), 2);
        std::fs::set_permissions(&seed_nar, std::fs::Permissions::from_mode(0o644)).unwrap();
    }

    // Changed NarHash or References must reject the seed.
    let mut different_nar = info.clone();
    different_nar.nar_hash = format!("sha256:{}", "00".repeat(32));
    assert!(
        seed.try_stage_verified_nar(&different_nar, NarCompression::Zstd, out_dir.path())
            .is_none()
    );

    let mut different_refs = info.clone();
    different_refs.references.clear();
    assert!(
        seed.try_stage_verified_nar(&different_refs, NarCompression::Zstd, out_dir.path())
            .is_none()
    );

    // Tampered compressed bytes (same length, different content -> wrong FileHash) must be rejected.
    let mut tampered = compressed.clone();
    tampered[0] ^= 0xff;
    std::fs::write(&seed_nar, &tampered).unwrap();
    let out_tampered = TempDir::new().unwrap();
    std::fs::create_dir_all(out_tampered.path().join("nar")).unwrap();
    assert!(
        seed.try_stage_verified_nar(&info, NarCompression::Zstd, out_tampered.path())
            .is_none()
    );
    assert!(
        std::fs::read_dir(out_tampered.path().join("nar"))
            .unwrap()
            .next()
            .is_none(),
        "rejected tampered seed must leave no partial files in output nar/"
    );

    // Symlinked seed NAR must be rejected (no-follow check).
    #[cfg(unix)]
    {
        let external = TempDir::new().unwrap();
        let target = external.path().join("real.nar.zst");
        std::fs::write(&target, &compressed).unwrap();
        std::fs::remove_file(&seed_nar).unwrap();
        std::os::unix::fs::symlink(&target, &seed_nar).unwrap();
        assert!(
            seed.try_stage_verified_nar(&info, NarCompression::Zstd, out_tampered.path())
                .is_none()
        );
    }
}

#[test]
fn seed_cache_reuses_verified_nar_from_finalized_release_bundle_layout() {
    let bundle_dir = TempDir::new().unwrap();
    let out_dir = TempDir::new().unwrap();
    std::fs::create_dir_all(bundle_dir.path().join("cache/narinfo")).unwrap();
    std::fs::create_dir_all(bundle_dir.path().join("closure")).unwrap();
    std::fs::create_dir_all(out_dir.path().join("nar")).unwrap();

    let payload = b"finalized release bundle closure NAR fixture";
    let compressed = zstd::stream::encode_all(payload.as_slice(), 3).unwrap();
    let nar_hash = format!("sha256:{}", hex::encode(Sha256::digest(payload)));
    let file_hash = format!("sha256:{}", hex::encode(Sha256::digest(&compressed)));
    let file_size = compressed.len() as u64;
    let hash = "cccccccccccccccccccccccccccccccc";
    let store_path = format!("/nix/store/{hash}-shared-lib-2.0.0");
    let url = nar_url(&store_path, &file_hash, NarCompression::Zstd).unwrap();

    let bundle_nar = bundle_dir.path().join(format!("closure/{hash}.nar.zst"));
    std::fs::write(&bundle_nar, &compressed).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&bundle_nar, std::fs::Permissions::from_mode(0o444)).unwrap();
    }
    std::fs::write(
        bundle_dir.path().join(format!("cache/narinfo/{hash}.narinfo")),
        format!(
            "StorePath: {store_path}\nURL: {url}\nCompression: zstd\nFileHash: {file_hash}\nFileSize: {file_size}\nNarHash: {nar_hash}\nNarSize: {}\n",
            payload.len()
        ),
    )
    .unwrap();
    std::fs::write(
        bundle_dir.path().join("release-manifest.json"),
        serde_json::to_vec(&serde_json::json!({
            "payload": {
                "artifacts": [
                    {
                        "path": format!("closure/{hash}.nar.zst"),
                        "relationships": [
                            {
                                "relation": "authenticated-by",
                                "target": format!("narinfo/{hash}"),
                            }
                        ]
                    }
                ]
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let info = CachePathInfo {
        path: store_path.clone(),
        nar_hash: nar_hash.clone(),
        nar_size: payload.len() as u64,
        references: Vec::new(),
        deriver: None,
    };
    let seed = SeedCache::open(bundle_dir.path()).unwrap();
    assert!(seed.has_candidate(&info));

    let entry = CacheEntry {
        info,
        reusable: None,
        compression: NarCompression::Zstd,
    };
    let reused =
        write_cache_entry(&entry, out_dir.path(), "/nix/store", None, Some(&seed), 1).unwrap();
    assert!(reused);

    let written_narinfo =
        std::fs::read_to_string(out_dir.path().join(format!("{hash}.narinfo"))).unwrap();
    let parsed = narinfo::parse(&written_narinfo).unwrap();
    assert_eq!(parsed.store_path, store_path);
    assert_eq!(parsed.url, url);
    assert_eq!(parsed.file_size, Some(file_size));
    assert!(
        parsed.signatures.is_empty(),
        "seed reuse must emit unsigned narinfo for fresh batch signing"
    );
    assert_eq!(
        std::fs::read(out_dir.path().join(&url)).unwrap(),
        compressed
    );
}
