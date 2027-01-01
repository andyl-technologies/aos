//! Documentation regression cases and contract checks.

use std::collections::HashMap;
use std::time::Duration;

use axum::http::HeaderMap;

use super::*;
use crate::web::browse::{self, BrowseQuery, Rendered};

struct DelayedDocSurfaceProvider {
    docs: Arc<HashMap<String, Vec<u8>>>,
    delay: Duration,
    fetches: Arc<AtomicUsize>,
    in_flight: Arc<AtomicUsize>,
    peak_in_flight: Arc<AtomicUsize>,
}

struct DelayedDocFetch {
    docs: Arc<HashMap<String, Vec<u8>>>,
    delay: Duration,
    fetches: Arc<AtomicUsize>,
    in_flight: Arc<AtomicUsize>,
    peak_in_flight: Arc<AtomicUsize>,
}

#[async_trait::async_trait]
impl SurfaceFetch for DelayedDocFetch {
    async fn fetch(&self, _path: &str) -> Result<Option<Vec<u8>>> {
        Ok(None)
    }

    fn storage_local_documentation_inspection(&self) -> bool {
        true
    }

    async fn package_documentation_content(
        &self,
        _package_name: &str,
        _package_version: &str,
        _platform: &str,
        artifact: &aos_registry_format::manifest::NativeArtifactMeta,
    ) -> Result<Vec<u8>> {
        self.fetches.fetch_add(1, Ordering::SeqCst);
        let active = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
        let mut prev = self.peak_in_flight.load(Ordering::SeqCst);
        while active > prev {
            match self.peak_in_flight.compare_exchange_weak(
                prev,
                active,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => break,
                Err(actual) => prev = actual,
            }
        }
        if !self.delay.is_zero() {
            tokio::time::sleep(self.delay).await;
        }
        self.in_flight.fetch_sub(1, Ordering::SeqCst);
        self.docs
            .get(&artifact.document_sha256)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("missing test documentation blob"))
    }

    fn describe(&self) -> String {
        "delayed-doc-test".into()
    }
}

#[async_trait::async_trait]
impl SurfaceProvider for DelayedDocSurfaceProvider {
    fn storage_local_documentation_inspection(&self) -> bool {
        true
    }

    async fn placement_fetcher(
        &self,
        _placement: &aos_hub_db::db::SurfacePlacementRecord,
    ) -> Result<Box<dyn SurfaceFetch>> {
        Ok(Box::new(DelayedDocFetch {
            docs: Arc::clone(&self.docs),
            delay: self.delay,
            fetches: Arc::clone(&self.fetches),
            in_flight: Arc::clone(&self.in_flight),
            peak_in_flight: Arc::clone(&self.peak_in_flight),
        }))
    }
}

struct SeededDocsFixture {
    service: RpcService,
    registry_id: i64,
    slug: String,
    fetches: Arc<AtomicUsize>,
    peak_in_flight: Arc<AtomicUsize>,
    first_op_digest: String,
}

async fn seed_documented_release(
    slug: &str,
    total_x86_packages: usize,
    op_indices: &[usize],
    delay: Duration,
) -> SeededDocsFixture {
    let db = Arc::new(Database::open_in_memory().await.unwrap());
    let org_id = db.create_org(slug, slug).await.unwrap();
    let org = db.org_by_id(org_id).await.unwrap().unwrap();
    let registry_id = db
        .create_managed_registry(org_id, "", "main", "public", &[], false)
        .await
        .unwrap();
    let full_slug = format!("{slug}/main");
    let binding_id = db
        .create_topology_binding(
            Some(org_id),
            &format!("binding-{slug}"),
            &org.stable_id,
            "registry",
            "r2",
            None,
            Some("bucket"),
            Some("registry"),
            Some("https"),
            Some("dns"),
            Some(b"storage.example.invalid"),
            Some(443),
            Some("auto"),
            Some("public"),
        )
        .await
        .unwrap();
    let placement = db
        .create_surface_placement(&NewSurfacePlacementSpec {
            surface: SurfaceTarget::Registry(registry_id),
            name: "primary".into(),
            binding_id,
            prefix: slug.into(),
            kind: "complete".into(),
            desired_state: "active".into(),
            hash_range: None,
            desired_read_enabled: true,
            read_order: 0,
            requires_conditional_writes: false,
        })
        .await
        .unwrap();
    db.observe_surface_placement(placement.id, "ready", "complete", 1)
        .await
        .unwrap();

    let mut packages = Vec::new();
    let mut index_docs = Vec::new();
    let mut artifacts = Vec::new();
    let mut blobs = HashMap::new();
    let mut first_op_digest = String::new();

    for index in 0..total_x86_packages {
        let name = format!("pkg-{index:02}");
        let has_op = op_indices.contains(&index);
        let doc_json = if has_op {
            serde_json::to_vec(&serde_json::json!({
                "schema": "aos.module.documentation",
                "scope": ["package", name],
                "system": "x86_64-linux",
                "packages": [{"name": name, "version": "1.0.0"}],
                "options": [],
                "abilities": {
                    name.clone(): {
                        "ensure": {
                            "input": {},
                            "result": {"ok": {"description": "Operation succeeded.", "type": {"kind": "bool"}}},
                            "inputType": {"kind": "record", "fields": {}, "optional_fields": []},
                            "resultType": {"kind": "record", "fields": {"ok": {"kind": "bool"}}, "optional_fields": []},
                            "handlerAvailable": true,
                            "configuredEffects": ["default"],
                            "sources": {
                                "input": [{"file": "/module.nix", "owner": name, "priority": 100, "provenance": "package"}],
                                "result": [],
                                "handler": [],
                                "effects": []
                            }
                        }
                    }
                }
            }))
            .unwrap()
        } else {
            serde_json::to_vec(&serde_json::json!({
                "schema": "aos.module.documentation",
                "scope": ["package", name],
                "system": "x86_64-linux",
                "packages": [{"name": name, "version": "1.0.0"}],
                "options": [],
                "abilities": {}
            }))
            .unwrap()
        };

        let parsed = aos_module_docs::runtime::RuntimeDocument::from_json(&doc_json).unwrap();
        let search = parsed.search_documents();
        let doc_sha256 = format!("sha256:{}", hex::encode(Sha256::digest(&doc_json)));
        if has_op && first_op_digest.is_empty() {
            first_op_digest = doc_sha256.clone();
        }
        let store_hash = format!("{:032}", index + 1);
        let store_path = format!("/nix/store/{store_hash}-{name}-doc");
        let nar_hash = format!("sha256:{:064x}", index + 10_000);

        let mut package: aos_registry_format::manifest::PackageToml = toml::from_str(&format!(
            r#"
[package]
name = "{name}"
description = "Package {index}"
license = "MIT"
maintainer = "maintainer"
[[versions]]
version = "1.0.0"
[versions.platforms.x86_64-linux]
store_path = "/nix/store/{store_hash}-{name}"
nar_hash = "sha256:aa"
nar_size = 10
closure_size = 10
source_drv = ""
source_nar_hash = ""
"#
        ))
        .unwrap();
        package.versions[0]
            .platforms
            .get_mut("x86_64-linux")
            .unwrap()
            .module_documentation = Some(aos_registry_format::manifest::NativeArtifactMeta {
            store_path: store_path.clone(),
            nar_hash,
            nar_size: 256,
            references: Vec::new(),
            document_sha256: doc_sha256.clone(),
            document_size: doc_json.len() as u64,
        });
        packages.push(package);
        index_docs.push(aos_hub_db::db::NativeDocumentationIndex {
            package: name.clone(),
            version: "1.0.0".into(),
            platform: "x86_64-linux".into(),
            document_sha256: doc_sha256.clone(),
            store_path: store_path.clone(),
            search,
        });
        artifacts.push(aos_hub_db::db::ReleaseSnapshotArtifact {
            package_name: name,
            package_version: "1.0.0".into(),
            platform: "x86_64-linux".into(),
            artifact_kind: "output".into(),
            store_path,
            store_hash,
        });
        blobs.insert(doc_sha256, doc_json);
    }

    // Add one zero-operation aarch64-linux package to verify multi-platform rendering.
    let arm_doc_json = serde_json::to_vec(&serde_json::json!({
        "schema": "aos.module.documentation",
        "scope": ["package", "arm-lib"],
        "system": "aarch64-linux",
        "packages": [{"name": "arm-lib", "version": "1.0.0"}],
        "options": [],
        "abilities": {}
    }))
    .unwrap();
    let arm_parsed = aos_module_docs::runtime::RuntimeDocument::from_json(&arm_doc_json).unwrap();
    let arm_sha256 = format!("sha256:{}", hex::encode(Sha256::digest(&arm_doc_json)));
    let arm_hash = "9".repeat(32);
    let arm_store_path = format!("/nix/store/{arm_hash}-arm-lib-doc");
    let mut arm_pkg: aos_registry_format::manifest::PackageToml = toml::from_str(&format!(
        r#"
[package]
name = "arm-lib"
description = "ARM library"
license = "MIT"
maintainer = "maintainer"
[[versions]]
version = "1.0.0"
[versions.platforms.aarch64-linux]
store_path = "/nix/store/{arm_hash}-arm-lib"
nar_hash = "sha256:aa"
nar_size = 10
closure_size = 10
source_drv = ""
source_nar_hash = ""
"#
    ))
    .unwrap();
    arm_pkg.versions[0]
        .platforms
        .get_mut("aarch64-linux")
        .unwrap()
        .module_documentation = Some(aos_registry_format::manifest::NativeArtifactMeta {
        store_path: arm_store_path.clone(),
        nar_hash: format!("sha256:{}", "e".repeat(64)),
        nar_size: 256,
        references: Vec::new(),
        document_sha256: arm_sha256.clone(),
        document_size: arm_doc_json.len() as u64,
    });
    packages.push(arm_pkg);
    index_docs.push(aos_hub_db::db::NativeDocumentationIndex {
        package: "arm-lib".into(),
        version: "1.0.0".into(),
        platform: "aarch64-linux".into(),
        document_sha256: arm_sha256.clone(),
        store_path: arm_store_path.clone(),
        search: arm_parsed.search_documents(),
    });
    artifacts.push(aos_hub_db::db::ReleaseSnapshotArtifact {
        package_name: "arm-lib".into(),
        package_version: "1.0.0".into(),
        platform: "aarch64-linux".into(),
        artifact_kind: "output".into(),
        store_path: arm_store_path,
        store_hash: arm_hash,
    });
    blobs.insert(arm_sha256, arm_doc_json);

    artifacts.sort_by(|left, right| {
        (
            &left.package_name,
            &left.package_version,
            &left.platform,
            &left.artifact_kind,
            &left.store_path,
            &left.store_hash,
        )
            .cmp(&(
                &right.package_name,
                &right.package_version,
                &right.platform,
                &right.artifact_kind,
                &right.store_path,
                &right.store_hash,
            ))
    });
    let commit = "1".repeat(40);
    let tag_oid = "2".repeat(40);
    db.retain_release_browse_catalog(registry_id, &commit, &packages, Some("1.0.0"))
        .await
        .unwrap();
    db.retain_native_documentation(registry_id, &commit, &index_docs)
        .await
        .unwrap();
    let publication_id = format!("docsperfpub000000000000000000000{:02}", registry_id);
    db.create_registry_publication(&NewRegistryPublication {
        publication_id: publication_id.clone(),
        registry_id,
        generation: "docs-perf-generation".into(),
        manifest_digest: "a".repeat(64),
        refs_digest: "b".repeat(64),
        default_commit: Some(commit.clone()),
        parent_publication_id: None,
    })
    .await
    .unwrap();
    db.set_registry_publication_placement(&SetRegistryPublicationPlacement {
        publication_id: publication_id.clone(),
        placement_id: placement.id,
        required: true,
        state: "preparing".into(),
        observed_at: 2,
    })
    .await
    .unwrap();
    let mut manifest_objects = Vec::with_capacity(artifacts.len());
    for artifact in &artifacts {
        manifest_objects.push(aos_hub_db::db::RegistryPublicationManifestObject {
            object_key: format!("{}.narinfo", artifact.store_hash),
            expected_hash: "c".repeat(64),
            expected_size: 64,
            object_kind: "mutable_pointer".into(),
        });
    }
    db.admit_registry_publication_manifest_objects(registry_id, &publication_id, &manifest_objects)
        .await
        .unwrap();
    for object in &manifest_objects {
        let surface_object = db
            .surface_object_named(SurfaceTarget::Registry(registry_id), &object.object_key)
            .await
            .unwrap()
            .unwrap();
        db.record_registry_publication_object_presence(
            &publication_id,
            surface_object.id,
            placement.id,
            &object.expected_hash,
            object.expected_size,
            Some("test-etag"),
            3,
        )
        .await
        .unwrap();
    }
    db.fixture_backend()
        .execute(
            "INSERT INTO registry_placement_publication_watermarks
               (placement_id, registry_id, mutable_publication_id, pending_publication_id, observed_at, resource_version)
             VALUES (?1, ?2, ?3, NULL, 4, 1)
             ON CONFLICT(placement_id) DO UPDATE SET
               mutable_publication_id = excluded.mutable_publication_id,
               pending_publication_id = NULL,
               observed_at = excluded.observed_at",
            &[
                aos_hub_db::value::Value::Int(placement.id),
                aos_hub_db::value::Value::Int(registry_id),
                aos_hub_db::value::Value::Text(publication_id.clone()),
            ],
        )
        .await
        .unwrap();
    db.fixture_backend()
        .execute(
            "UPDATE registry_publications SET state = 'ready', completed_at = 4 WHERE publication_id = ?1",
            &[aos_hub_db::value::Value::Text(publication_id.clone())],
        )
        .await
        .unwrap();
    db.fixture_backend()
        .execute(
            "UPDATE registry_publication_state SET current_publication_id = ?1 WHERE registry_id = ?2",
            &[
                aos_hub_db::value::Value::Text(publication_id),
                aos_hub_db::value::Value::Int(registry_id),
            ],
        )
        .await
        .unwrap();

    let manifest_digest = hex::encode(Sha256::digest(serde_json::to_vec(&artifacts).unwrap()));
    db.apply_snapshot(
        registry_id,
        &IndexSnapshot {
            commit: commit.clone(),
            public_catalog_commit: Some(commit.clone()),
            public_catalog_release: Some("1.0.0".into()),
            name: "Documented Registry".into(),
            releases: vec![ReleaseRow {
                semver: "1.0.0".into(),
                tag_oid: tag_oid.clone(),
                commit_oid: commit.clone(),
                signer: Some("maintainer".into()),
                tagged_at: Some(1),
                pack_present: true,
            }],
            release_artifact_snapshots: vec![aos_hub_db::db::ReleaseArtifactSnapshot {
                release_tag: "1.0.0".into(),
                source_commit: commit,
                verified_tag_oid: tag_oid,
                manifest_digest,
                artifacts,
                container_release: None,
            }],
            ..IndexSnapshot::default()
        },
    )
    .await
    .unwrap();

    let fetches = Arc::new(AtomicUsize::new(0));
    let in_flight = Arc::new(AtomicUsize::new(0));
    let peak_in_flight = Arc::new(AtomicUsize::new(0));
    let surface: Arc<dyn SurfaceProvider> = Arc::new(DelayedDocSurfaceProvider {
        docs: Arc::new(blobs),
        delay,
        fetches: Arc::clone(&fetches),
        in_flight,
        peak_in_flight: Arc::clone(&peak_in_flight),
    });
    let coordinator = Arc::new(InMemoryCoordinator::new());
    let ratelimit = Arc::new(CoordinatorRateLimiter::new(coordinator));
    let lease: Arc<dyn PublishLease> = Arc::new(InMemoryLease::new());
    let reindexer: Arc<dyn Reindexer> = Arc::new(InjectedReindexer { calls: None });
    let topology_probes = Arc::new(DatabaseTopologyProbeScheduler::new(Arc::clone(&db)));
    let service = RpcService::new(
        db,
        JwtKeys::from_secret(b"docs-perf-test-secret"),
        "https://hub.example.test".into(),
        ratelimit,
        surface,
        Arc::new(InjectedWriteProvider {
            behaviors: Mutex::new(VecDeque::new()),
        }),
        lease,
        reindexer,
        topology_probes,
        None,
    );
    SeededDocsFixture {
        service,
        registry_id,
        slug: full_slug,
        fetches,
        peak_in_flight,
        first_op_digest,
    }
}

#[tokio::test]
async fn package_ability_reference_authorizes_before_lookup() {
    let (service, db, _lease, underprivileged_auth) = injected_service(vec![], vec![]).await;
    let org_id = db.create_org("ability-auth", "Ability auth").await.unwrap();
    db.create_managed_registry(org_id, "", "packages", "private", &[], true)
        .await
        .unwrap();
    let request = pb::GetPackageAbilityReferenceRequest {
        registry: "ability-auth/packages".into(),
        package: "missing".into(),
        version: String::new(),
        platform: String::new(),
        release: String::new(),
    };

    assert!(matches!(
        service
            .get_package_ability_reference(None, request.clone())
            .await,
        Err(RpcError::Unauthenticated(_))
    ));
    assert!(matches!(
        service
            .get_package_ability_reference(Some(&underprivileged_auth), request)
            .await,
        Err(RpcError::PermissionDenied(_))
    ));
}

#[tokio::test]
async fn native_release_graph_skips_zero_op_packages_fetches_concurrently_and_caches() {
    let op_indices = [1, 4, 7, 10, 13, 16, 19, 22, 25, 28];
    let fixture =
        seed_documented_release("abilities-perf", 40, &op_indices, Duration::from_millis(25)).await;

    // 1. Cold miss fetches ONLY the 10 operation-declaring packages concurrently.
    let bundle = fixture
        .service
        .native_release_graph_bundle_for_registry(fixture.registry_id, "1.0.0", "x86_64-linux")
        .await
        .unwrap();
    assert_eq!(bundle.graph.references.len(), op_indices.len());
    assert_eq!(
        bundle.platforms,
        vec!["aarch64-linux".to_string(), "x86_64-linux".to_string()]
    );
    assert_eq!(
        fixture.fetches.load(Ordering::SeqCst),
        op_indices.len(),
        "zero-operation packages must never be fetched from storage"
    );
    assert!(
        fixture.peak_in_flight.load(Ordering::SeqCst) > 1,
        "cold release graph assembly must fetch documents concurrently, not serially"
    );

    // 2. Warm browse::abilities request serves completely from cache (0 storage fetches).
    let query = BrowseQuery {
        release: Some("1.0.0".into()),
        platform: Some("x86_64-linux".into()),
        ..BrowseQuery::default()
    };
    let Rendered::Html(html) =
        browse::abilities(&fixture.service, &HeaderMap::new(), &fixture.slug, &query).await
    else {
        panic!("expected HTML abilities page");
    };
    assert_eq!(
        fixture.fetches.load(Ordering::SeqCst),
        op_indices.len(),
        "warm abilities page must not re-fetch documents from storage"
    );
    assert!(html.contains("pkg-01"));
    assert!(html.contains("pkg-28"));
    assert!(!html.contains("pkg-00"));
    assert!(html.contains("aarch64-linux"));

    // 3. Valid platform with 0 operation-declaring packages renders empty state with 0 fetches.
    let arm_query = BrowseQuery {
        release: Some("1.0.0".into()),
        platform: Some("aarch64-linux".into()),
        ..BrowseQuery::default()
    };
    let Rendered::Html(arm_html) = browse::abilities(
        &fixture.service,
        &HeaderMap::new(),
        &fixture.slug,
        &arm_query,
    )
    .await
    else {
        panic!("expected HTML empty abilities page for zero-op platform");
    };
    assert_eq!(fixture.fetches.load(Ordering::SeqCst), op_indices.len());
    assert!(
        arm_html.contains("No native ability declarations have been published in this release.")
    );
    assert!(arm_html.contains("aria-current=\"true\""));
}

#[tokio::test]
async fn documentation_browser_caches_immutable_references_and_release_index() {
    let fixture = seed_documented_release("docs-perf", 12, &[1, 5], Duration::ZERO).await;
    let headers = HeaderMap::new();

    // 1. Unpinned reference redirects without touching storage.
    let unpinned = browse::documentation(
        &fixture.service,
        &headers,
        &fixture.slug,
        "pkg-01",
        "1.0.0",
        "x86_64-linux",
        &BrowseQuery::default(),
    )
    .await;
    assert!(matches!(unpinned, Rendered::TemporaryRedirect(_)));
    assert_eq!(fixture.fetches.load(Ordering::SeqCst), 0);

    // 2. First pinned reference fetch reads storage once; repeat hits immutable cache.
    let pinned_query = BrowseQuery {
        release: Some("1.0.0".into()),
        digest: Some(fixture.first_op_digest.clone()),
        ..BrowseQuery::default()
    };
    for attempt in 0..3 {
        let Rendered::Html(html) = browse::documentation(
            &fixture.service,
            &headers,
            &fixture.slug,
            "pkg-01",
            "1.0.0",
            "x86_64-linux",
            &pinned_query,
        )
        .await
        else {
            panic!("expected HTML package reference on attempt {attempt}");
        };
        assert!(html.contains("pkg-01 reference"));
    }
    assert_eq!(
        fixture.fetches.load(Ordering::SeqCst),
        1,
        "repeat pinned package_reference reads must hit the immutable content-addressed cache"
    );

    // 3. Release docs index renders cleanly on cold and warm requests.
    let index_query = BrowseQuery {
        release: Some("1.0.0".into()),
        kind: Some("operation".into()),
        ..BrowseQuery::default()
    };
    for _ in 0..2 {
        let Rendered::Html(html) =
            browse::documentation_search(&fixture.service, &headers, &fixture.slug, &index_query)
                .await
        else {
            panic!("expected HTML docs index");
        };
        assert_eq!(html.matches("data-ref-kind=\"operation\"").count(), 2);
        assert!(html.contains("pkg-01"));
        assert!(html.contains("pkg-05"));
    }
}

#[tokio::test]
async fn abilities_browse_paginates_filters_and_stays_compact_on_large_release() {
    let op_indices: Vec<usize> = (0..60).collect();
    let fixture =
        seed_documented_release("abilities-paginate", 60, &op_indices, Duration::ZERO).await;
    let headers = HeaderMap::new();

    // Page 1 (default `view=operations`) renders 25 compact operation rows strictly under 120 KiB.
    let p1_query = BrowseQuery {
        release: Some("1.0.0".into()),
        platform: Some("x86_64-linux".into()),
        ..BrowseQuery::default()
    };
    let Rendered::Html(p1) =
        browse::abilities(&fixture.service, &headers, &fixture.slug, &p1_query).await
    else {
        panic!("expected HTML abilities page 1");
    };
    assert!(p1.len() < 120 * 1024);
    assert!(p1.contains("Showing 1–25 of 60 operations."));
    assert!(p1.contains("page 1 of 3"));
    assert!(p1.contains("data-ref-package=\"pkg-00\""));
    assert!(p1.contains("data-ref-package=\"pkg-24\""));
    assert!(!p1.contains("data-ref-package=\"pkg-25\""));
    assert!(!p1.contains("Full text reference"));
    assert!(!p1.contains("Generated options"));
    assert!(p1.contains("release=1.0.0&amp;platform=x86_64-linux&amp;page=2"));

    // Page 3 renders the remaining 10 operations using the cached release graph.
    let p3_query = BrowseQuery {
        release: Some("1.0.0".into()),
        platform: Some("x86_64-linux".into()),
        page: Some(3),
        ..BrowseQuery::default()
    };
    let Rendered::Html(p3) =
        browse::abilities(&fixture.service, &headers, &fixture.slug, &p3_query).await
    else {
        panic!("expected HTML abilities page 3");
    };
    assert!(p3.contains("Showing 51–60 of 60 operations."));
    assert!(p3.contains("page 3 of 3"));
    assert!(p3.contains("data-ref-package=\"pkg-50\""));
    assert!(p3.contains("data-ref-package=\"pkg-59\""));
    assert!(!p3.contains("data-ref-package=\"pkg-49\""));

    // `?view=packages` switches to package-grouped pagination cleanly.
    let pkgs_query = BrowseQuery {
        release: Some("1.0.0".into()),
        platform: Some("x86_64-linux".into()),
        view: Some("packages".into()),
        ..BrowseQuery::default()
    };
    let Rendered::Html(pkgs) =
        browse::abilities(&fixture.service, &headers, &fixture.slug, &pkgs_query).await
    else {
        panic!("expected HTML abilities packages view");
    };
    assert!(pkgs.len() < 120 * 1024);
    assert!(pkgs.contains("Showing 1–25 of 60 packages."));
    assert!(pkgs.contains("view=packages&amp;page=2"));

    // `?q=` narrows to matching operations while preserving platform and release.
    let filtered_query = BrowseQuery {
        release: Some("1.0.0".into()),
        platform: Some("x86_64-linux".into()),
        q: Some("pkg-42".into()),
        ..BrowseQuery::default()
    };
    let Rendered::Html(filtered) =
        browse::abilities(&fixture.service, &headers, &fixture.slug, &filtered_query).await
    else {
        panic!("expected HTML filtered abilities page");
    };
    assert!(filtered.contains("Showing 1–1 of 1 matching operation (60 total)."));
    assert!(filtered.contains("data-ref-package=\"pkg-42\""));
    assert!(!filtered.contains("data-ref-package=\"pkg-00\""));
}

#[tokio::test]
async fn package_detail_loads_sibling_documented_platforms_and_unified_reference_sections() {
    let fixture = seed_documented_release("pkg-unified", 3, &[1], Duration::ZERO).await;
    let headers = HeaderMap::new();
    let query = BrowseQuery {
        release: Some("1.0.0".into()),
        ..BrowseQuery::default()
    };

    let Rendered::Html(html) =
        browse::package(&fixture.service, &headers, &fixture.slug, "pkg-01", &query).await
    else {
        panic!("expected HTML package detail page");
    };

    assert!(html.contains("class=\"ref-doc-card\""));
    assert!(html.contains("Verified reference"));
    assert!(html.contains("Open full interactive reference →"));
    assert!(html.contains("class=\"ref-platform-pill\""));
    assert!(html.contains("x86_64-linux"));
    assert!(html.contains("href=\"#abilities\">Abilities (1)</a>"));
    assert!(html.contains("href=\"#options\">Options (0)</a>"));
    assert_eq!(html.matches("data-ref-kind=\"operation\"").count(), 1);
    assert!(!html.contains("Imported configuration document; not live runtime state."));
    assert!(!html.contains("Full text reference"));
}
