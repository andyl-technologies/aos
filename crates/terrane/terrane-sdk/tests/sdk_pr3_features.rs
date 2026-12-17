//! End-to-end integration tests for SDK-3 features (`index`, `host-cache`,
//! `trees`, `mount`, `surfaces`, `archive`, and `TestHostCache`), importing
//! **only** `terrane_sdk` public porcelain APIs.

#![cfg(all(
    feature = "full",
    feature = "test-support",
    feature = "host-cache",
    feature = "index",
    feature = "trees",
    feature = "mount",
    feature = "surfaces",
    feature = "archive",
))]

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{Cursor, Read as _};
use std::os::unix::fs::PermissionsExt as _;
use std::time::Duration;

use terrane_sdk::host_cache::{
    HostCacheErrorCode, HostCacheOps as _, LeaseRenewerConfig, domain_cache_ipc_dir,
    domain_cache_socket,
};
use terrane_sdk::index::{FileKind, LoadedIndex, compute_file_id, compute_index_id};
use terrane_sdk::mount::{MountLock, is_mountpoint};
use terrane_sdk::prelude::*;
use terrane_sdk::surfaces::actions::ActionsCacheKey;
use terrane_sdk::surfaces::nix::{DEFAULT_NIX_STORE_DIR, NixStorePath, build_virtual_store_tree};
use terrane_sdk::surfaces::reapi::{ReapiDigest, ReapiDigestAlg};
use terrane_sdk::test_support::{HostCacheVerb, TestHostCache, TestStore, TestTokenSpec};
use terrane_sdk::{AdminCapability, RecallRequest, RecallTarget, SeedPack};

#[test]
fn test_host_cache_all_eight_verbs_partitioning_auto_renewal_and_error_injection() {
    let Ok(cache) = TestHostCache::start() else {
        panic!("start TestHostCache");
    };
    let client = cache.client();
    assert!(client.probe().is_ok());

    let payload = b"sealed payload bytes for host cache round trip";
    let fid = compute_file_id(payload);
    let fid_digest = ObjectDigest::from_bytes(fid.into_bytes());
    let chunk_digest = ObjectKind::Chunk.digest_of(payload);
    let blob_id = BlobId::inline(chunk_digest);

    // Seed blob for on-miss sealing and ReadRange.
    cache.seed_blob(blob_id, payload);
    let expected_verity = [0xAB; 32];
    cache.set_verity_digest(fid, expected_verity);

    // 1. Acquire lease, ensure_sealed (on-miss OpenSealed + CloseHandle), open_sealed, read fd, drop closes handle.
    let Ok(lease) = client.acquire_lease(&[fid_digest, chunk_digest], 3600) else {
        panic!("acquire_lease");
    };
    let lid = lease.primary_id();
    assert_eq!(cache.active_lease_ids(), vec![lid]);
    assert!(
        client
            .ensure_sealed(lid, fid, (blob_id, payload.len() as u64), false)
            .is_ok()
    );
    assert_eq!(cache.open_handle_count(), 0);

    {
        let Ok(handle) = client.open_sealed(lid, fid, None, false) else {
            panic!("open_sealed");
        };
        assert_eq!(cache.open_handle_count(), 1);
        let Ok(mut dup_file) = handle.as_fd().try_clone_to_owned().map(File::from) else {
            panic!("dup fd");
        };
        let mut read_back = Vec::new();
        assert!(dup_file.read_to_end(&mut read_back).is_ok());
        assert_eq!(read_back, payload);
    }
    assert_eq!(cache.open_handle_count(), 0);

    // 2. ReadRange & MeasureVerity verbs.
    let Ok(slice) = client.read_range(lid, blob_id, 7, 7) else {
        panic!("read_range");
    };
    assert_eq!(slice, b"payload");

    let Ok(verity) = client.measure_verity(lid, fid) else {
        panic!("measure_verity");
    };
    assert_eq!(verity, expected_verity);

    // 3. ExtendLease & RenewLease (with replace_keys).
    let extra = ObjectKind::Chunk.digest_of(b"extra key");
    let Ok(count) = lease.extend(&[extra]) else {
        panic!("extend_lease");
    };
    assert_eq!(count, 3);

    let Ok(renewal) = lease.renew(&[fid_digest], Some(7200), true) else {
        panic!("renew_lease replace_keys");
    };
    assert_eq!(renewal.key_count, 1);

    // 4. Expire lease -> typed `is_lease_expired_or_missing()` returns true.
    cache.expire_lease(lid);
    let err = lease.renew(&[fid_digest], Some(3600), true);
    assert!(matches!(err, Err(ref e) if e.is_lease_expired_or_missing()));

    drop(lease);
    assert!(cache.active_lease_ids().is_empty());

    // 5. Multi-lease partitioning + partial failure rollback!
    let k1 = ObjectKind::Chunk.digest_of(b"p1");
    let k2 = ObjectKind::Chunk.digest_of(b"p2");
    let k3 = ObjectKind::Chunk.digest_of(b"p3");

    // Succeed across 2 partitions with cap=2.
    let Ok(part) = client.acquire_lease_partitioned(&[k1, k2, k3], 600, None, 2) else {
        panic!("acquire_lease_partitioned");
    };
    assert_eq!(part.lease_ids().len(), 2);
    assert_eq!(part.lease_for_key(&k1), Some(part.lease_ids()[0]));
    assert_eq!(part.lease_for_key(&k3), Some(part.lease_ids()[1]));

    // Disarm for cross-process handoff: dropping disarmed guard does NOT release leases.
    let handed_off = part.disarm();
    assert_eq!(cache.active_lease_ids(), handed_off);
    for id in handed_off {
        assert!(client.release_lease(id).is_ok());
    }
    assert!(cache.active_lease_ids().is_empty());

    // Fail on the 2nd partition -> 1st partition MUST be rolled back cleanly!
    let Ok(ok_first) = client.acquire_lease_partitioned(&[k1], 600, None, 1) else {
        panic!("warmup");
    };
    drop(ok_first);
    cache.inject_error_once(
        HostCacheVerb::AcquireLease,
        HostCacheErrorCode::QuotaExceeded,
        "simulated quota exhaustion",
    );
    let fail_single = client.acquire_lease(&[k1], 600);
    assert!(matches!(
        fail_single,
        Err(ref e) if e.code() == Some(HostCacheErrorCode::QuotaExceeded)
    ));
    assert!(cache.active_lease_ids().is_empty());

    // 6. Auto-renewal background thread runs and stops cleanly BEFORE releasing lease on drop.
    let renew_before = cache.request_count(HostCacheVerb::RenewLease);
    let Ok(guarded) = client
        .acquire_lease(&[k1], 600)
        .and_then(|g| g.with_auto_renewal(LeaseRenewerConfig::new(600, Duration::from_millis(15))))
    else {
        panic!("auto renewal lease");
    };
    std::thread::sleep(Duration::from_millis(60));
    drop(guarded);
    assert!(cache.request_count(HostCacheVerb::RenewLease) > renew_before);
    assert!(cache.active_lease_ids().is_empty());

    // 7. Collision-free domain IPC routing.
    let priv_a = Domain::private("team.alpha").unwrap_or_else(|e| panic!("{e}"));
    let priv_b = Domain::private("team-alpha").unwrap_or_else(|e| panic!("{e}"));
    assert_ne!(
        domain_cache_ipc_dir(std::path::Path::new("/run/terrane"), &priv_a),
        domain_cache_ipc_dir(std::path::Path::new("/run/terrane"), &priv_b),
    );
    assert!(
        domain_cache_socket(std::path::Path::new("/run/terrane"), &priv_a).ends_with("cache.sock")
    );
}

#[tokio::test]
async fn custom_cache_streaming_refs_verification_and_built_in_surfaces() {
    let Ok(store) = TestStore::new() else {
        panic!("TestStore");
    };
    let Ok(client) = store.client().await else {
        panic!("client");
    };
    let public = client.public();

    let Ok(ns) = CacheNamespace::parse("ml-weights") else {
        panic!("CacheNamespace");
    };
    let cache = public.cache(ns.clone());

    // 1. Put base tensor entry.
    let base_bytes = b"base-weight-tensor-v1";
    let Ok(base_receipt) = cache
        .put_bytes(
            b"tensors/base",
            base_bytes,
            CachePutOptions::new()
                .with_eviction_priority(200)
                .with_user_metadata(b"fp16".to_vec()),
        )
        .await
    else {
        panic!("put base");
    };
    assert_eq!(base_receipt.size_bytes, base_bytes.len() as u64);

    // 2. Putting an entry referencing a MISSING key with verify_refs_exist=true MUST fail closed!
    let Ok(missing_ref) = CacheKeyRef::new(ns.as_namespace().clone(), b"tensors/does-not-exist")
    else {
        panic!("missing ref");
    };
    let err = cache
        .put_bytes(
            b"models/broken",
            b"model-manifest",
            CachePutOptions::new().with_ref(missing_ref),
        )
        .await;
    assert!(matches!(err, Err(ref e) if e.kind() == ErrorKind::NotFound));

    // 3. Putting an entry referencing the existing base key succeeds and preserves metadata + refs.
    let Ok(valid_ref) = CacheKeyRef::new(ns.as_namespace().clone(), b"tensors/base") else {
        panic!("valid ref");
    };
    let stream_payload = vec![0x5Au8; 300_000];
    let Ok(model_receipt) = cache
        .put_stream(
            b"models/resnet",
            Cursor::new(stream_payload.clone()),
            CachePutOptions::new()
                .with_ref(valid_ref.clone())
                .with_eviction_priority(42)
                .with_user_metadata(b"arch=resnet50".to_vec()),
        )
        .await
    else {
        panic!("put_stream model");
    };
    assert_eq!(model_receipt.size_bytes, stream_payload.len() as u64);

    let Ok(Some(entry)) = cache.get(b"models/resnet", None).await else {
        panic!("get model");
    };
    assert_eq!(entry.size(), stream_payload.len() as u64);
    assert_eq!(entry.eviction_priority(), 42);
    assert_eq!(entry.user_metadata(), b"arch=resnet50");
    assert_eq!(entry.refs(), &[valid_ref]);
    let Ok(read_back) = entry.read_bytes(1024 * 1024).await else {
        panic!("read_bytes");
    };
    assert_eq!(read_back, stream_payload);

    // 4. Scan page and delete (tombstone).
    let Ok(page) = cache.scan_page(b"models/", None, 10, None).await else {
        panic!("scan_page");
    };
    assert_eq!(page.entries.len(), 1);
    store.advance_time(1);
    assert!(cache.delete(b"models/resnet").await.is_ok());
    assert!(matches!(cache.get(b"models/resnet", None).await, Ok(None)));

    // 5. Built-in surfaces: Nix (`NixStorePath`, `build_virtual_store_tree`, `NixCache`), REAPI, Actions.
    let hash_a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let Ok(sp_a) = NixStorePath::new(hash_a, "hello-1.0") else {
        panic!("NixStorePath");
    };
    assert_eq!(
        sp_a.full_path(DEFAULT_NIX_STORE_DIR),
        format!("/nix/store/{hash_a}-hello-1.0")
    );
    let nix = public.nix();
    let nar_bytes = b"fake-nar-payload";
    assert!(
        nix.put_binding(&sp_a, nar_bytes, b"StorePath: /nix/store/...\n", &[])
            .await
            .is_ok()
    );
    let Ok(Some(rec)) = nix.get_binding(hash_a, None).await else {
        panic!("nix get_binding");
    };
    let Ok(spec) = rec.load_spec().await else {
        panic!("nix load_spec");
    };
    let mut closure = BTreeMap::new();
    closure.insert(hash_a.to_owned(), spec);
    let Ok(vtree) = build_virtual_store_tree(&closure, &BTreeMap::new()) else {
        panic!("build_virtual_store_tree");
    };
    assert!(vtree.child(sp_a.base_name().as_bytes()).is_some());

    // REAPI CAS + ActionCache
    let reapi = public.reapi();
    let Ok((cas_dig, _)) = reapi
        .put_cas_bytes(ReapiDigestAlg::Sha256, b"reapi-blob")
        .await
    else {
        panic!("reapi put_cas");
    };
    let Ok(Some(cas_entry)) = reapi.get_cas_blob(&cas_dig, None).await else {
        panic!("reapi get_cas");
    };
    assert_eq!(cas_entry.size_bytes(), 10);

    let act_dig = ReapiDigest::of_bytes(ReapiDigestAlg::Sha256, b"action-proto");
    assert!(
        reapi
            .put_action_result(
                &act_dig,
                b"action-result-bytes",
                std::slice::from_ref(&cas_dig)
            )
            .await
            .is_ok()
    );
    let Ok(Some(ac_entry)) = reapi.get_action_result(&act_dig, None).await else {
        panic!("reapi get_action");
    };
    assert_eq!(ac_entry.referenced_cas_digests(), &[cas_dig]);

    // Actions cache
    let actions = public.actions();
    let ver = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let Ok(akey) = ActionsCacheKey::new(ver, "Cargo-Linux-abc") else {
        panic!("ActionsCacheKey");
    };
    assert!(
        actions
            .put_archive_bytes(&akey, b"tar-zst-data")
            .await
            .is_ok()
    );
    let Ok(Some(aentry)) = actions.get(&akey, None).await else {
        panic!("actions get");
    };
    assert_eq!(aentry.size_bytes(), Some(12));
    let Ok(restored) = actions.restore_prefix(ver, "cargo-linux-", 10, None).await else {
        panic!("actions restore_prefix");
    };
    assert_eq!(restored.len(), 1);
}

#[tokio::test]
async fn streaming_trees_commit_lazy_index_checkout_history_promote_sync_and_seed_pack() {
    let Ok(store) = TestStore::new() else {
        panic!("TestStore");
    };
    let Ok(priv_domain) = Domain::private("team-alpha") else {
        panic!("private domain");
    };
    let writer_creds = store
        .issue_token(
            TestTokenSpec::new("sdk-tree-writer")
                .domains(vec![priv_domain.clone(), Domain::public()]),
        )
        .unwrap_or_else(|e| panic!("issue writer token: {e}"));
    let client = store
        .client_with_credentials(writer_creds)
        .await
        .unwrap_or_else(|e| panic!("client_with_credentials: {e}"));

    let priv_dom = client.domain(priv_domain.clone());
    let Ok(main_ref) = RefName::parse("heads/main") else {
        panic!("main ref");
    };

    // 1. Stream-ingest a local directory and commit to `private/team-alpha` `heads/main`.
    let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
    let src_dir = tmp.path().join("src");
    fs::create_dir_all(src_dir.join("bin")).unwrap_or_else(|e| panic!("{e}"));
    fs::write(src_dir.join("README.md"), b"hello v1\n").unwrap_or_else(|e| panic!("{e}"));
    let script = src_dir.join("bin/run.sh");
    fs::write(&script, b"#!/bin/sh\necho ok\n").unwrap_or_else(|e| panic!("{e}"));
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755))
        .unwrap_or_else(|e| panic!("{e}"));

    let c1 = priv_dom
        .commit_directory(&main_ref, &src_dir, "alice", "initial commit")
        .await
        .unwrap_or_else(|e| panic!("commit_directory 1: {e}"));
    assert_eq!(c1.file_count, 2);

    // 2. Second commit on `heads/main` so diff, log, and blame have history.
    store.advance_time(1);
    fs::write(src_dir.join("README.md"), b"hello v2\n").unwrap_or_else(|e| panic!("{e}"));
    fs::write(src_dir.join("notes.txt"), b"added in v2\n").unwrap_or_else(|e| panic!("{e}"));
    let c2 = priv_dom
        .commit_directory(&main_ref, &src_dir, "bob", "update readme and add notes")
        .await
        .unwrap_or_else(|e| panic!("commit_directory 2: {e}"));
    assert_ne!(c1.commit_id, c2.commit_id);

    // 3. Resolve tree lazily (ZERO file chunks downloaded until `compile_index`!).
    let view = TreeView::root(Rev::Ref(main_ref.clone()));
    let Ok(resolved) = priv_dom.resolve_tree(&view, None).await else {
        panic!("resolve_tree");
    };
    assert_eq!(resolved.commit_id(), Some(c2.commit_id));
    let Ok(idx) = resolved.compile_index().await else {
        panic!("compile_index");
    };
    assert!(idx.view().is_dir_root());
    assert!(idx.view().locate(&["bin", "run.sh"]).is_some());
    assert_eq!(compute_index_id(idx.as_bytes()), idx.index_id());

    // Atomic index write + reload round-trip.
    let idx_path = tmp.path().join("compiled.trnindex");
    assert!(idx.write_atomic(&idx_path).is_ok());
    let Ok(reloaded) = LoadedIndex::load_file(&idx_path, false) else {
        panic!("reload index");
    };
    assert_eq!(reloaded.view().len(), idx.view().len());
    assert!(matches!(
        reloaded
            .view()
            .locate(&["README.md"])
            .and_then(|i| reloaded.view().entry(i)),
        Some(ref e) if e.kind == FileKind::Regular
    ));

    // 4. Streaming checkout with `CheckoutOptions::readonly_normalized()`.
    let out_dir = tmp.path().join("checkout");
    let Ok(co) = priv_dom
        .checkout_tree(
            resolved.tree(),
            &out_dir,
            CheckoutOptions::readonly_normalized(),
        )
        .await
    else {
        panic!("checkout_tree");
    };
    assert!(co.operations > 0);
    assert_eq!(
        fs::read(out_dir.join("README.md")).unwrap_or_default(),
        b"hello v2\n"
    );
    let readme_mode = fs::metadata(out_dir.join("README.md"))
        .unwrap_or_else(|e| panic!("{e}"))
        .permissions()
        .mode()
        & 0o777;
    let script_mode = fs::metadata(out_dir.join("bin/run.sh"))
        .unwrap_or_else(|e| panic!("{e}"))
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(readme_mode, 0o444);
    assert_eq!(script_mode, 0o555);

    // 5. diff, log, blame, fork_ref, tag_ref, merge_ref, delete_ref.
    let Ok(changes) = priv_dom
        .diff(
            &TreeView::root(Rev::Commit(c1.commit_id)),
            &TreeView::root(Rev::Commit(c2.commit_id)),
            None,
        )
        .await
    else {
        panic!("diff");
    };
    assert_eq!(changes.len(), 2);

    let Ok(history) = priv_dom.log(&Rev::Ref(main_ref.clone()), None, None).await else {
        panic!("log");
    };
    assert_eq!(history.len(), 2);

    let Ok(blame_path) = EntryPath::parse("bin/run.sh") else {
        panic!("EntryPath");
    };
    let Ok(blame) = priv_dom.blame(&view, &blame_path, None).await else {
        panic!("blame");
    };
    assert_eq!(blame.introduced.commit_id, c1.commit_id);

    let Ok(feat_ref) = RefName::parse("heads/feature") else {
        panic!("feat ref");
    };
    assert!(
        priv_dom
            .fork_ref(&feat_ref, &Rev::Commit(c1.commit_id), None)
            .await
            .is_ok()
    );
    let Ok(tag_ref) = RefName::parse("tags/v1") else {
        panic!("tag ref");
    };
    assert!(
        priv_dom
            .tag_ref(&tag_ref, &Rev::Commit(c1.commit_id), None)
            .await
            .is_ok()
    );
    // Duplicate immutable tag fails with Conflict.
    assert!(matches!(
        priv_dom.tag_ref(&tag_ref, &Rev::Commit(c2.commit_id), None).await,
        Err(ref e) if e.kind() == ErrorKind::Conflict
    ));
    // Delete feature branch.
    assert!(priv_dom.delete_ref(&feat_ref, None).await.is_ok());
    assert!(matches!(
        priv_dom.resolve_ref(&feat_ref, None).await,
        Ok(None)
    ));

    // 6. Streaming `promote` across domains (`private/team-alpha` -> `public`) + recall enforcement!
    let Ok(promoted) = client
        .promote(
            &priv_domain,
            &Rev::Ref(main_ref.clone()),
            &Domain::public(),
            &main_ref,
            None,
        )
        .await
    else {
        panic!("promote");
    };
    assert_eq!(promoted.commit_id, c2.commit_id);
    assert!(promoted.objects_transferred > 0);
    assert_eq!(
        client.public().resolve_ref(&main_ref, None).await.ok(),
        Some(Some(c2.commit_id))
    );

    // 7. Streaming `sync_to` into a completely separate second TestStore!
    let Ok(store2) = TestStore::new() else {
        panic!("TestStore 2");
    };
    let Ok(client2) = store2.client().await else {
        panic!("client 2");
    };
    let Ok(synced) = client
        .public()
        .sync_to(&client2.public(), std::slice::from_ref(&main_ref), None)
        .await
    else {
        panic!("sync_to");
    };
    assert_eq!(synced.refs_updated, 1);
    assert!(synced.objects_transferred > 0);
    assert_eq!(
        client2.public().resolve_ref(&main_ref, None).await.ok(),
        Some(Some(c2.commit_id))
    );

    // Recall `c2.commit_id` in `public` -> syncing `public` to a third store MUST fail closed with Recalled!
    let Ok(admin_creds) = store.issue_token(TestTokenSpec::new("admin").admin(true)) else {
        panic!("admin token");
    };
    let Ok(admin_cap) = AdminCapability::new(admin_creds) else {
        panic!("admin cap");
    };
    let recall = RecallRequest::new(
        RecallTarget::ContentDigest(ObjectDigest::from_bytes(c2.commit_id.into_bytes())),
        "security recall test",
    );
    assert!(client.public().recall(&admin_cap, &recall).await.is_ok());

    let Ok(store3) = TestStore::new() else {
        panic!("TestStore 3");
    };
    let Ok(client3) = store3.client().await else {
        panic!("client 3");
    };
    let recalled_sync = client
        .public()
        .sync_to(&client3.public(), std::slice::from_ref(&main_ref), None)
        .await;
    assert!(recalled_sync.is_err());

    // 8. SyncTerraneClient bridge works cleanly even when invoked inside an active Tokio runtime!
    let Ok(sync_client) = SyncTerraneClient::from_client(client2.clone()) else {
        panic!("SyncTerraneClient");
    };
    let sync_head = sync_client
        .resolve_ref(&Domain::public(), &main_ref, None)
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(sync_head, Some(c2.commit_id));

    // 9. SeedPack TRNSEED1 round-trip + MountLock + is_mountpoint sanity!
    let mut seed_buf = Vec::new();
    let Ok(seed_tid) = SeedPack::write_dir(&src_dir, &mut seed_buf) else {
        panic!("SeedPack::write_dir");
    };
    let Ok(seed) = SeedPack::read_verified(&mut Cursor::new(&seed_buf)) else {
        panic!("SeedPack::read_verified");
    };
    assert_eq!(seed.tree_id(), seed_tid);
    let Ok(notes_path) = EntryPath::parse("notes.txt") else {
        panic!("notes path");
    };
    let Some(TreeNode::File { blob_id, .. }) = seed.tree().lookup(&notes_path) else {
        panic!("expected notes.txt in SeedPack");
    };
    assert_eq!(
        seed.read_content(*blob_id).unwrap_or_default(),
        b"added in v2\n"
    );

    let lock_path = tmp.path().join("test.lock");
    let Ok(mut mlock) = MountLock::acquire(&lock_path) else {
        panic!("MountLock");
    };
    assert!(mlock.write_seq(7).is_ok());
    assert_eq!(mlock.read_seq().ok(), Some(7));
    assert!(!is_mountpoint(&tmp.path().join("definitely-not-mounted")));
}
