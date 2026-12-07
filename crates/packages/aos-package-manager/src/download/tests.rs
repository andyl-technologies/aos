//! Unit tests for NAR download and narinfo closure traversal.

use super::*;
use super::closure::*;
use super::transfer::*;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

async fn fetch_raw_narinfo(
    body: &[u8],
    chunked: bool,
    maximum_bytes: u64,
    store_path: &str,
) -> Result<NarInfo> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let response_body = body.to_vec();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = [0u8; 2048];
        stream.read(&mut request).await.unwrap();

        if chunked {
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
                .await
                .unwrap();
            for chunk in response_body.chunks(7) {
                stream
                    .write_all(format!("{:x}\r\n", chunk.len()).as_bytes())
                    .await
                    .unwrap();
                stream.write_all(chunk).await.unwrap();
                stream.write_all(b"\r\n").await.unwrap();
            }
            stream.write_all(b"0\r\n\r\n").await.unwrap();
        } else {
            stream
                .write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
                        response_body.len()
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
            stream.write_all(&response_body).await.unwrap();
        }
    });
    let mut config = TransferEngineConfig::default();
    config.retry.max_attempts = 1;
    let engine = TransferEngine::new(config);
    let request = DownloadRequest {
        store_path: store_path.to_string(),
        mirror_url: format!("http://{address}"),
        fallback_mirrors: Vec::new(),
    };
    let mut limits = MetadataLimits::default();
    limits.document_bytes = maximum_bytes;
    limits.closure_metadata_bytes = maximum_bytes;
    let budget = MetadataBudget::new(limits);
    let result = fetch_one_narinfo_from(
        &engine,
        &format!("http://{address}/metadata.narinfo"),
        &request,
        &budget,
    )
    .await;
    server.await.unwrap();
    result
}

#[test]
fn join_basic() {
    assert_eq!(
        join_cache_url("https://cache.aos.dev", "nar/abc.nar.zst"),
        "https://cache.aos.dev/nar/abc.nar.zst",
    );
}

#[test]
fn join_trims_slashes() {
    assert_eq!(
        join_cache_url("https://cache.aos.dev/", "/nar/abc.nar.zst"),
        "https://cache.aos.dev/nar/abc.nar.zst",
    );
}

#[test]
fn join_view_prefix() {
    assert_eq!(
        join_cache_url("http://server:15000/default", "abc.narinfo"),
        "http://server:15000/default/abc.narinfo",
    );
}

#[test]
fn narinfo_url_builds_from_store_path() {
    let url = narinfo_url(
        "http://server:15000/default",
        "/var/lib/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-testpkg-1.0",
    );
    assert_eq!(
        url,
        "http://server:15000/default/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.narinfo",
    );
}

#[test]
fn resolve_mirror_strips_trailing_slash() {
    let reg = RegistryConfig {
        name: "test".into(),
        url: "https://registry.aos.dev/core/".into(),
        priority: 500,
        enabled: true,
        commit: None,
        branch: None,
        channel: None,
        tag: None,
        version: None,
        pin: None,
        max_staleness_seconds: None,
        caches: Vec::new(),
        cache: Default::default(),
        upload_auth: None,
        signing_keys: Default::default(),
        signing: None,
    };
    // No local clone exists at this base, so it falls back to the URL.
    assert_eq!(
        resolve_mirror_chain(Path::new("/nonexistent/registries"), &reg),
        vec!["https://registry.aos.dev/core"]
    );
}

#[test]
fn nar_cache_filename_canonicalizes_hex() {
    assert_eq!(
        nar_cache_filename(&format!("sha256:{}", "ab".repeat(32))).unwrap(),
        format!("sha256-{}.nar.zst", "ab".repeat(32)),
    );
}

#[test]
fn nar_cache_filename_canonicalizes_sri() {
    assert_eq!(
        nar_cache_filename("sha256-/zAxVUL1gFIy9KJWVLMtN8dFXaIq11tx+2AucyOskko=").unwrap(),
        "sha256-ff30315542f5805232f4a25654b32d37c7455da22ad75b71fb602e7323ac924a.nar.zst",
    );
}

#[test]
fn short_label_strips_store_hash() {
    let label = short_label("/var/lib/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-curl-8.5.0");
    assert_eq!(label, "curl-8.5.0");
}

#[test]
fn short_label_short_path() {
    assert_eq!(short_label("short"), "short");
}

#[test]
fn reference_store_path_uses_parent_store_dir() {
    assert_eq!(
        reference_store_path(
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-lib-1.0",
            "/aos/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-app-1.0",
        ),
        "/aos/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-lib-1.0",
    );
    assert_eq!(
        reference_store_path(
            "/nix/store/cccccccccccccccccccccccccccccccc-lib-2.0",
            "/aos/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-app-1.0",
        ),
        "/nix/store/cccccccccccccccccccccccccccccccc-lib-2.0",
    );
}

#[tokio::test]
async fn narinfo_http_body_limit_handles_content_length_and_chunked_responses() {
    let store_path = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-root-1.0";
    let body = narinfo::format(&resolved_download(store_path, &[]).narinfo).into_bytes();

    for chunked in [false, true] {
        let accepted = fetch_raw_narinfo(&body, chunked, body.len() as u64, store_path).await;
        assert!(accepted.is_ok(), "exact limit failed: {accepted:?}");

        let error = fetch_raw_narinfo(&body, chunked, body.len() as u64 - 1, store_path)
            .await
            .unwrap_err();
        assert!(format!("{error:#}").contains("byte limit"), "{error:#}");
    }
}

#[tokio::test]
async fn closure_limits_stop_expanding_and_deep_graphs_before_follow_up_fetches() {
    let cache = tempfile::tempdir().unwrap();
    let root = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-root-1.0";
    let first = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-first-1.0";
    let second = "cccccccccccccccccccccccccccccccc-second-1.0";
    std::fs::write(
        cache
            .path()
            .join(format!("{}.narinfo", narinfo::store_hash(root))),
        narinfo::format(&resolved_download(root, &[first, second]).narinfo),
    )
    .unwrap();
    let requests = [DownloadRequest {
        store_path: root.to_string(),
        mirror_url: format!("file://{}", cache.path().display()),
        fallback_mirrors: Vec::new(),
    }];
    let printer = Printer::new(0, true, false);

    let mut node_limits = MetadataLimits::default();
    node_limits.closure_nodes = 2;
    let node_error = fetch_narinfo_closure_with_policy(
        Arc::new(default_engine()),
        &requests,
        1,
        &printer,
        |requests| std::future::ready(Ok(requests)),
        node_limits,
        None,
    )
    .await
    .unwrap_err();
    assert!(
        node_error.to_string().contains("node limit"),
        "{node_error:#}"
    );

    let mut depth_limits = MetadataLimits::default();
    depth_limits.closure_depth = 0;
    let depth_error = fetch_narinfo_closure_with_policy(
        Arc::new(default_engine()),
        &requests,
        1,
        &printer,
        |requests| std::future::ready(Ok(requests)),
        depth_limits,
        None,
    )
    .await
    .unwrap_err();
    assert!(
        depth_error.to_string().contains("depth limit"),
        "{depth_error:#}"
    );
}

#[tokio::test]
async fn authenticated_closure_rejects_unexpected_member_before_fetch() {
    let cache = tempfile::tempdir().unwrap();
    let root = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-root-1.0";
    let unexpected = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-unexpected-1.0";
    std::fs::write(
        cache
            .path()
            .join(format!("{}.narinfo", narinfo::store_hash(root))),
        narinfo::format(&resolved_download(root, &[unexpected]).narinfo),
    )
    .unwrap();
    let requests = [DownloadRequest {
        store_path: root.to_string(),
        mirror_url: format!("file://{}", cache.path().display()),
        fallback_mirrors: Vec::new(),
    }];
    let expected = HashSet::from([narinfo::store_hash(root).to_string()]);

    let error = fetch_expected_narinfo_closure(
        Arc::new(default_engine()),
        &requests,
        1,
        &Printer::new(0, true, false),
        &expected,
    )
    .await
    .unwrap_err();

    assert!(
        error
            .to_string()
            .contains("outside the authenticated closure"),
        "{error:#}"
    );
}

#[tokio::test]
async fn authenticated_closure_accepts_expected_anonymous_member() {
    let cache = tempfile::tempdir().unwrap();
    let root = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-root-1.0";
    let anonymous = "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-anonymous-1.0";
    for item in [
        resolved_download(root, &[anonymous]),
        resolved_download(anonymous, &[]),
    ] {
        std::fs::write(
            cache.path().join(format!(
                "{}.narinfo",
                narinfo::store_hash(&item.narinfo.store_path)
            )),
            narinfo::format(&item.narinfo),
        )
        .unwrap();
    }
    let requests = [DownloadRequest {
        store_path: root.to_string(),
        mirror_url: format!("file://{}", cache.path().display()),
        fallback_mirrors: Vec::new(),
    }];
    let expected = HashSet::from([
        narinfo::store_hash(root).to_string(),
        narinfo::store_hash(anonymous).to_string(),
    ]);

    let closure = fetch_expected_narinfo_closure(
        Arc::new(default_engine()),
        &requests,
        1,
        &Printer::new(0, true, false),
        &expected,
    )
    .await
    .unwrap();

    assert_eq!(closure.len(), 2);
    assert_eq!(closure[0].narinfo.store_path, anonymous);
    assert_eq!(closure[1].narinfo.store_path, root);
}

#[test]
fn metadata_budget_enforces_reference_and_aggregate_byte_limits() {
    let mut limits = MetadataLimits::default();
    limits.document_references = 2;
    limits.closure_metadata_bytes = 5;
    let budget = MetadataBudget::new(limits);

    budget.charge_document(5, 2).unwrap();

    assert!(budget.charge_document(0, 3).is_err());
    assert!(budget.charge_document(1, 0).is_err());
}

#[tokio::test]
async fn complete_metadata_preserves_references_skipped_by_missing_downloads() {
    let cache = tempfile::tempdir().unwrap();
    let root = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-root-1.0";
    let dependency = "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-dependency-1.0";
    for item in [
        resolved_download(root, &[dependency]),
        resolved_download(dependency, &[]),
    ] {
        std::fs::write(
            cache.path().join(format!(
                "{}.narinfo",
                narinfo::store_hash(&item.narinfo.store_path)
            )),
            narinfo::format(&item.narinfo),
        )
        .unwrap();
    }
    let requests = [DownloadRequest {
        store_path: root.into(),
        mirror_url: format!("file://{}", cache.path().display()),
        fallback_mirrors: vec![],
    }];
    let printer = Printer::new(0, true, false);

    // The boundary models the default downloader's locally-valid check
    // without mutating process-global store configuration in parallel tests.
    let missing = fetch_narinfo_closure_with_policy(
        Arc::new(default_engine()),
        &requests,
        2,
        &printer,
        |candidates| {
            std::future::ready(Ok(candidates
                .into_iter()
                .filter(|request| request.store_path != dependency)
                .collect()))
        },
        MetadataLimits::default(),
        None,
    )
    .await
    .unwrap();
    let complete =
        fetch_complete_narinfo_closure(Arc::new(default_engine()), &requests, 2, &printer)
            .await
            .unwrap();

    assert_eq!(missing.len(), 1);
    assert_eq!(missing[0].narinfo.store_path, root);
    assert_eq!(complete.len(), 2);
    assert_eq!(complete[0].narinfo.store_path, dependency);
    assert_eq!(
        narinfo::format(&complete[1].narinfo),
        narinfo::format(&missing[0].narinfo)
    );
}

#[test]
fn order_narinfo_closure_places_references_before_referrers() {
    let root = resolved_download(
        "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-root-1.0",
        &["bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-mid-1.0"],
    );
    let mid = resolved_download(
        "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-mid-1.0",
        &["cccccccccccccccccccccccccccccccc-leaf-1.0"],
    );
    let leaf = resolved_download("/nix/store/cccccccccccccccccccccccccccccccc-leaf-1.0", &[]);

    let mut fetched = HashMap::new();
    fetched.insert("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(), root.clone());
    fetched.insert("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string(), mid);
    fetched.insert("cccccccccccccccccccccccccccccccc".to_string(), leaf);

    let ordered = order_narinfo_closure(&[root.req], &fetched).unwrap();
    let paths = ordered
        .iter()
        .map(|resolved| resolved.narinfo.store_path.as_str())
        .collect::<Vec<_>>();

    assert_eq!(
        paths,
        vec![
            "/nix/store/cccccccccccccccccccccccccccccccc-leaf-1.0",
            "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-mid-1.0",
            "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-root-1.0",
        ],
    );
}

#[tokio::test]
async fn download_nars_empty() {
    let printer = Printer::new(0, true, false);
    let tmp = tempfile::TempDir::new().unwrap();

    let results = download_nars(&[], tmp.path(), 4, &printer).await.unwrap();
    assert!(results.is_empty());
}

#[tokio::test]
async fn download_nars_uses_narinfo_supplied_colon_free_url() {
    let printer = Printer::new(0, true, false);
    let source = tempfile::TempDir::new().unwrap();
    let cache_dir = tempfile::TempDir::new().unwrap();
    let nar_bytes = b"nar-bytes";
    let file_hash = format!("sha256:{}", hex::encode(Sha256::digest(nar_bytes)));
    let nar_hash = format!("sha256:{}", "de".repeat(32));
    let nar_url = "nar/abc123-sha256-def456.nar.zst";

    std::fs::create_dir_all(source.path().join("nar")).unwrap();
    std::fs::write(source.path().join(nar_url), nar_bytes).unwrap();

    let resolved = ResolvedDownload {
        req: DownloadRequest {
            store_path: "/nix/store/abc123-package".to_string(),
            mirror_url: format!("file://{}", source.path().display()),
            fallback_mirrors: Vec::new(),
        },
        narinfo: NarInfo {
            store_path: "/nix/store/abc123-package".to_string(),
            url: nar_url.to_string(),
            compression: "zstd".to_string(),
            file_hash: Some(file_hash.clone()),
            file_size: Some(nar_bytes.len() as u64),
            nar_hash: nar_hash.clone(),
            nar_size: 5,
            references: Vec::new(),
            deriver: None,
            signatures: Vec::new(),
        },
    };

    let results = download_nars(&[resolved], cache_dir.path(), 1, &printer)
        .await
        .unwrap();

    assert_eq!(results.len(), 1);
    assert_eq!(results[0].download_hash, file_hash);
    assert_eq!(
        results[0].local_path,
        cache_dir
            .path()
            .join(format!("sha256-{}.nar.zst", "de".repeat(32))),
    );
    assert_eq!(std::fs::read(&results[0].local_path).unwrap(), nar_bytes);
}

#[tokio::test]
async fn download_nars_streams_large_file_mirror_to_atomic_cache_file() {
    let printer = Printer::new(0, true, false);
    let source = tempfile::TempDir::new().unwrap();
    let cache_dir = tempfile::TempDir::new().unwrap();
    let nar_bytes = vec![0x5a; 16 * 1024 * 1024 + 1];
    let file_hash = format!("sha256:{}", hex::encode(Sha256::digest(&nar_bytes)));
    let nar_hash = format!("sha256:{}", "ef".repeat(32));
    let nar_url = "nar/large.nar.zst";

    std::fs::create_dir_all(source.path().join("nar")).unwrap();
    std::fs::write(source.path().join(nar_url), &nar_bytes).unwrap();
    let resolved = ResolvedDownload {
        req: DownloadRequest {
            store_path: "/nix/store/abc123-large".to_string(),
            mirror_url: format!("file://{}", source.path().display()),
            fallback_mirrors: Vec::new(),
        },
        narinfo: NarInfo {
            store_path: "/nix/store/abc123-large".to_string(),
            url: nar_url.to_string(),
            compression: "zstd".to_string(),
            file_hash: Some(file_hash.clone()),
            file_size: Some(nar_bytes.len() as u64),
            nar_hash,
            nar_size: 5,
            references: Vec::new(),
            deriver: None,
            signatures: Vec::new(),
        },
    };

    let results = download_nars(&[resolved], cache_dir.path(), 1, &printer)
        .await
        .unwrap();

    assert_eq!(results[0].download_hash, file_hash);
    assert_eq!(std::fs::read(&results[0].local_path).unwrap(), nar_bytes);
    assert_eq!(std::fs::read_dir(cache_dir.path()).unwrap().count(), 1);
}

#[tokio::test]
async fn download_nars_rejects_payload_larger_than_declared_file_size() {
    let printer = Printer::new(0, true, false);
    let source = tempfile::TempDir::new().unwrap();
    let cache_dir = tempfile::TempDir::new().unwrap();
    let nar_bytes = b"oversized";
    let nar_url = "nar/oversized.nar.zst";

    std::fs::create_dir_all(source.path().join("nar")).unwrap();
    std::fs::write(source.path().join(nar_url), nar_bytes).unwrap();
    let resolved = ResolvedDownload {
        req: DownloadRequest {
            store_path: "/nix/store/abc123-oversized".to_string(),
            mirror_url: format!("file://{}", source.path().display()),
            fallback_mirrors: Vec::new(),
        },
        narinfo: NarInfo {
            store_path: "/nix/store/abc123-oversized".to_string(),
            url: nar_url.to_string(),
            compression: "zstd".to_string(),
            file_hash: Some(format!("sha256:{}", hex::encode(Sha256::digest(nar_bytes)))),
            file_size: Some(nar_bytes.len() as u64 - 1),
            nar_hash: format!("sha256:{}", "fa".repeat(32)),
            nar_size: 5,
            references: Vec::new(),
            deriver: None,
            signatures: Vec::new(),
        },
    };

    let err = download_nars(&[resolved], cache_dir.path(), 1, &printer)
        .await
        .unwrap_err();

    assert!(format!("{err:#}").contains("exceeds the 8 byte limit"));
    assert_eq!(std::fs::read_dir(cache_dir.path()).unwrap().count(), 0);
}

#[tokio::test]
async fn download_rejects_narinfo_for_another_store_path() {
    let cache = tempfile::TempDir::new().unwrap();
    let dest = cache.path().join("unused.nar");
    let resolved = ResolvedDownload {
        req: DownloadRequest {
            store_path: "/nix/store/expected-package".to_string(),
            mirror_url: "http://127.0.0.1:9".to_string(),
            fallback_mirrors: Vec::new(),
        },
        narinfo: narinfo::parse(
            "StorePath: /nix/store/other-package\nURL: nar/other.nar\nNarHash: sha256:other\nNarSize: 5\n",
        )
        .unwrap(),
    };

    let error = download_one(
        &default_engine(),
        &resolved,
        &dest,
        &Printer::new(0, true, false),
    )
    .await
    .unwrap_err();

    assert!(error.to_string().contains("does not match requested path"));
    assert!(!dest.exists());
}

#[tokio::test]
async fn download_nars_reuses_valid_cached_file_without_network() {
    let printer = Printer::new(0, true, false);
    let cache_dir = tempfile::TempDir::new().unwrap();
    let nar_bytes = b"cached-nar-bytes";
    let file_hash = format!("sha256:{}", hex::encode(Sha256::digest(nar_bytes)));
    let nar_hash = format!("sha256:{}", "ab".repeat(32));
    let local_path = cache_dir
        .path()
        .join(nar_cache_filename(&nar_hash).unwrap());
    std::fs::write(&local_path, nar_bytes).unwrap();

    let resolved = ResolvedDownload {
        req: DownloadRequest {
            store_path: "/nix/store/abc123-package".to_string(),
            mirror_url: "http://127.0.0.1:9".to_string(),
            fallback_mirrors: Vec::new(),
        },
        narinfo: NarInfo {
            store_path: "/nix/store/abc123-package".to_string(),
            url: "nar/unreachable.nar.zst".to_string(),
            compression: "zstd".to_string(),
            file_hash: Some(file_hash.clone()),
            file_size: Some(nar_bytes.len() as u64),
            nar_hash: nar_hash.to_string(),
            nar_size: 5,
            references: Vec::new(),
            deriver: None,
            signatures: vec!["cache.test:signed-metadata".to_string()],
        },
    };

    let results = download_nars(&[resolved], cache_dir.path(), 1, &printer)
        .await
        .unwrap();

    assert_eq!(results.len(), 1);
    assert_eq!(results[0].download_hash, file_hash);
    assert_eq!(results[0].local_path, local_path);
    assert_eq!(results[0].narinfo.nar_size, 5);
    assert_eq!(
        results[0].narinfo.signatures,
        ["cache.test:signed-metadata"],
    );
    assert_eq!(std::fs::read(&results[0].local_path).unwrap(), nar_bytes);
}

#[tokio::test]
async fn download_nars_replaces_stale_cached_file() {
    let printer = Printer::new(0, true, false);
    let source = tempfile::TempDir::new().unwrap();
    let cache_dir = tempfile::TempDir::new().unwrap();
    let nar_bytes = b"fresh-nar-bytes";
    let file_hash = format!("sha256:{}", hex::encode(Sha256::digest(nar_bytes)));
    let nar_hash = format!("sha256:{}", "cd".repeat(32));
    let nar_url = "nar/fresh.nar.zst";
    let local_path = cache_dir
        .path()
        .join(nar_cache_filename(&nar_hash).unwrap());

    std::fs::create_dir_all(source.path().join("nar")).unwrap();
    std::fs::write(source.path().join(nar_url), nar_bytes).unwrap();
    std::fs::write(&local_path, b"stale-cache").unwrap();

    let resolved = ResolvedDownload {
        req: DownloadRequest {
            store_path: "/nix/store/abc123-package".to_string(),
            mirror_url: format!("file://{}", source.path().display()),
            fallback_mirrors: Vec::new(),
        },
        narinfo: NarInfo {
            store_path: "/nix/store/abc123-package".to_string(),
            url: nar_url.to_string(),
            compression: "zstd".to_string(),
            file_hash: Some(file_hash.clone()),
            file_size: Some(nar_bytes.len() as u64),
            nar_hash: nar_hash.to_string(),
            nar_size: 5,
            references: Vec::new(),
            deriver: None,
            signatures: vec!["cache.test:fresh-signature".to_string()],
        },
    };

    let results = download_nars(&[resolved], cache_dir.path(), 1, &printer)
        .await
        .unwrap();

    assert_eq!(results.len(), 1);
    assert_eq!(results[0].download_hash, file_hash);
    assert_eq!(results[0].local_path, local_path);
    assert_eq!(results[0].narinfo.nar_size, 5);
    assert_eq!(
        results[0].narinfo.signatures,
        ["cache.test:fresh-signature"]
    );
    assert_eq!(std::fs::read(&results[0].local_path).unwrap(), nar_bytes);
}

#[test]
fn is_not_found_recognizes_404_and_file_miss() {
    let http = anyhow::Error::new(aos_transfer::protocol::http::HttpStatusError {
        status: 404,
        url: "http://c/a.narinfo".to_string(),
        body: "not found".to_string(),
    })
    .context("downloading x");
    assert!(is_not_found(&http));
    let io = anyhow::Error::new(std::io::Error::new(
        std::io::ErrorKind::NotFound,
        "no such file",
    ));
    assert!(is_not_found(&io));
    let other = anyhow::anyhow!("hash mismatch for http://c/a.nar");
    assert!(!is_not_found(&other));
    let untyped_404_text = anyhow::anyhow!("upstream message mentioned HTTP 404 in payload");
    assert!(!is_not_found(&untyped_404_text));
    let http_500 = anyhow::Error::new(aos_transfer::protocol::http::HttpStatusError {
        status: 500,
        url: "http://c/a.narinfo".to_string(),
        body: "internal error".to_string(),
    });
    assert!(!is_not_found(&http_500));
}

#[test]
fn split_mirror_chain_separates_primary_and_fallbacks() {
    let chain = vec!["https://a".to_string(), "https://b".to_string()];
    let (primary, fallbacks) = split_mirror_chain(&chain);
    assert_eq!(primary, "https://a");
    assert_eq!(fallbacks, vec!["https://b".to_string()]);
    assert_eq!(split_mirror_chain(&[]), (String::new(), Vec::new()));
}

/// Write a valid narinfo + NAR for `store_path` into a `file://` cache
/// directory, returning the directory's `file://` URL. The NAR bytes are
/// `b"narbytes"` and the narinfo's `URL:` points at it.
fn seed_cache(store_path: &str) -> (tempfile::TempDir, String) {
    let dir = tempfile::TempDir::new().unwrap();
    let hash = narinfo::store_hash(store_path);
    let nar_bytes = b"narbytes";
    let file_hash = format!("sha256:{}", hex::encode(Sha256::digest(nar_bytes)));
    std::fs::create_dir_all(dir.path().join("nar")).unwrap();
    std::fs::write(dir.path().join("nar/data.nar"), nar_bytes).unwrap();
    std::fs::write(
        dir.path().join(format!("{hash}.narinfo")),
        format!(
            "StorePath: {store_path}\nURL: nar/data.nar\nNarHash: sha256:def\n\
             NarSize: 8\nFileHash: {file_hash}\nFileSize: 8\nCompression: none\n\
             References: \n"
        ),
    )
    .unwrap();
    let url = format!("file://{}", dir.path().display());
    (dir, url)
}

#[tokio::test]
async fn narinfo_fetch_falls_through_to_second_cache_on_miss() {
    let printer = Printer::new(0, true, false);
    let engine = Arc::new(default_engine());
    let store_path = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-pkg-1.0";

    // First cache is empty (every narinfo 404s); the second holds it.
    let empty = tempfile::TempDir::new().unwrap();
    let empty_url = format!("file://{}", empty.path().display());
    let (_holder, holder_url) = seed_cache(store_path);

    let request = DownloadRequest {
        store_path: store_path.to_string(),
        mirror_url: empty_url,
        fallback_mirrors: vec![holder_url.clone()],
    };
    let resolved = fetch_narinfos(engine, std::slice::from_ref(&request), 1, &printer)
        .await
        .unwrap();

    assert_eq!(resolved.len(), 1);
    // The request was pinned to the cache that actually served it, so the
    // NAR fetch targets the holder.
    assert_eq!(resolved[0].req.mirror_url, holder_url);
    assert_eq!(resolved[0].narinfo.store_path, store_path);
}

#[tokio::test]
async fn narinfo_fetch_fails_when_all_caches_miss() {
    let printer = Printer::new(0, true, false);
    let engine = Arc::new(default_engine());
    let store_path = "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-pkg-1.0";

    let a = tempfile::TempDir::new().unwrap();
    let b = tempfile::TempDir::new().unwrap();
    let request = DownloadRequest {
        store_path: store_path.to_string(),
        mirror_url: format!("file://{}", a.path().display()),
        fallback_mirrors: vec![format!("file://{}", b.path().display())],
    };

    let err = fetch_narinfos(engine, std::slice::from_ref(&request), 1, &printer)
        .await
        .unwrap_err();
    // The surfaced error is the (last) not-found, not a generic failure.
    assert!(is_not_found(&err), "expected not-found, got: {err:#}");
}

#[tokio::test]
async fn fetch_narinfos_empty() {
    let printer = Printer::new(0, true, false);
    let engine = Arc::new(default_engine());
    let out = fetch_narinfos(engine, &[], 4, &printer).await.unwrap();
    assert!(out.is_empty());
}

fn resolved_download(store_path: &str, references: &[&str]) -> ResolvedDownload {
    ResolvedDownload {
        req: DownloadRequest {
            store_path: store_path.to_string(),
            mirror_url: "http://cache.example.invalid".to_string(),
            fallback_mirrors: Vec::new(),
        },
        narinfo: NarInfo {
            store_path: store_path.to_string(),
            url: "nar/demo.nar.zst".to_string(),
            compression: "zstd".to_string(),
            file_hash: Some("sha256:filehash".to_string()),
            file_size: Some(1),
            nar_hash: "sha256:narhash".to_string(),
            nar_size: 1,
            references: references
                .iter()
                .map(|reference| reference.to_string())
                .collect(),
            deriver: None,
            signatures: Vec::new(),
        },
    }
}
