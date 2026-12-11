//! Unit tests for dumb-HTTP git sync budgets, pack lists, and object verification.

use super::*;

#[test]
fn sync_budget_accepts_exact_limit_and_rejects_more() {
    let budget = SyncBudget::new(4);

    budget.charge(4).unwrap();

    assert!(budget.charge(1).is_err());
}

#[test]
fn inflated_objects_enforce_exact_output_limit() {
    use std::io::Write as _;

    let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::fast());
    encoder.write_all(b"abcd").unwrap();
    let compressed = encoder.finish().unwrap();

    assert_eq!(inflate(&compressed, 4).unwrap(), b"abcd");
    let error = inflate(&compressed, 3).unwrap_err();
    assert!(error.to_string().contains("3 byte limit"), "{error:#}");
}

#[test]
fn pack_listing_rejects_more_than_the_policy_limit() {
    let mut listing = String::new();
    for index in 0..=MAX_PACKS {
        listing.push_str(&format!("P pack-{index:064x}.pack\n"));
    }

    let error = parse_pack_list(listing.as_bytes()).unwrap_err();

    assert!(error.to_string().contains("more than"), "{error:#}");
    assert!(error.to_string().contains(&MAX_PACKS.to_string()));
}

#[test]
fn validate_oid_accepts_sha256() {
    assert!(validate_oid(&"a".repeat(64)).is_ok());
    assert!(validate_oid(&"0".repeat(40)).is_err()); // sha1 length
    assert!(validate_oid("xyz").is_err());
}

#[test]
fn resolve_refspec_expands_wildcard() {
    let mut advertised = HashMap::new();
    advertised.insert("refs/tags/v1".to_string(), "a".repeat(64));
    advertised.insert("refs/tags/v2".to_string(), "b".repeat(64));
    advertised.insert("refs/heads/main".to_string(), "c".repeat(64));
    let mut out = Vec::new();
    resolve_refspec("refs/tags/*:refs/tags/*", &advertised, None, &mut out).unwrap();
    out.sort();
    assert_eq!(out.len(), 2);
    assert!(out.contains(&("a".repeat(64), Some("refs/tags/v1".to_string()))));
    assert!(out.contains(&("b".repeat(64), Some("refs/tags/v2".to_string()))));
}

#[test]
fn resolve_refspec_head_and_commit() {
    let advertised = HashMap::new();
    let head = "d".repeat(64);
    let mut out = Vec::new();
    resolve_refspec(
        "HEAD:refs/remotes/origin/HEAD",
        &advertised,
        Some(&head),
        &mut out,
    )
    .unwrap();
    assert_eq!(
        out,
        vec![(head.clone(), Some("refs/remotes/origin/HEAD".to_string()))]
    );

    let mut out = Vec::new();
    let commit = "e".repeat(64);
    resolve_refspec(&commit, &advertised, None, &mut out).unwrap();
    assert_eq!(out, vec![(commit, None)]);
}

#[test]
fn is_safe_pack_name_rejects_traversal() {
    assert!(is_safe_pack_name("pack-abc123.pack"));
    assert!(!is_safe_pack_name("../evil.pack"));
    assert!(!is_safe_pack_name("pack-/etc/passwd"));
    assert!(!is_safe_pack_name("notapack.pack"));
}

/// A static dumb-HTTP test origin over a real SHA-256 repository.
struct TestOrigin {
    _tmp: tempfile::TempDir,
    url: String,
    head: String,
    /// Count of GETs whose path is under `objects/` (object + pack
    /// downloads), used to assert incremental syncs do no extra work.
    object_requests: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    reference_requests: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    head_requests: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

/// Build a SHA-256 repo (optionally repacked) with a nested subdirectory and
/// serve its bare `.git` as a static dumb-HTTP tree. Returns `None` when a
/// loopback socket cannot be bound (sandbox without local TCP).
fn serve_repo(repack: bool) -> Option<TestOrigin> {
    use std::io::{Read as _, Write as _};
    use std::net::TcpListener;
    use std::process::Command;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let tmp = tempfile::TempDir::new().unwrap();
    let work = tmp.path().join("work");
    std::fs::create_dir_all(work.join("sub")).unwrap();

    let git = |args: &[&str]| {
        let ok = Command::new("git")
            .args(args)
            .current_dir(&work)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .status()
            .unwrap()
            .success();
        assert!(ok, "git {args:?} failed");
    };
    Command::new("git")
        .args(["init", "--object-format=sha256", "-b", "main"])
        .arg(&work)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .status()
        .unwrap();
    git(&["config", "user.email", "a@example.com"]);
    git(&["config", "user.name", "probe"]);
    git(&["config", "commit.gpgsign", "false"]);
    std::fs::write(work.join("file.txt"), b"hello sha256").unwrap();
    std::fs::write(work.join("sub/nested.txt"), b"nested").unwrap();
    git(&["add", "."]);
    git(&["commit", "-m", "init"]);
    if repack {
        // Move every object into a single pack and drop the loose copies,
        // so the reader must use the pack path (objects/info/packs).
        git(&["repack", "-a", "-d"]);
    }
    git(&["update-server-info"]);

    let head = {
        let out = Command::new("git")
            .args(["rev-parse", "main"])
            .current_dir(&work)
            .output()
            .unwrap();
        String::from_utf8(out.stdout).unwrap().trim().to_string()
    };
    assert_eq!(head.len(), 64, "expected sha256 head, got {head:?}");

    let git_dir = work.join(".git");
    let listener = TcpListener::bind("127.0.0.1:0").ok()?;
    let addr = listener.local_addr().unwrap();
    let object_requests = Arc::new(AtomicUsize::new(0));
    let reference_requests = Arc::new(AtomicUsize::new(0));
    let head_requests = Arc::new(AtomicUsize::new(0));
    let references = reference_requests.clone();
    let heads = head_requests.clone();
    let counter = object_requests.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            let root = git_dir.clone();
            let counter = counter.clone();
            let references = references.clone();
            let heads = heads.clone();
            std::thread::spawn(move || {
                let mut buf = [0u8; 1024];
                let n = stream.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or("/")
                    .trim_start_matches('/');
                if path == "info/refs" {
                    references.fetch_add(1, Ordering::Relaxed);
                }
                if path == "HEAD" {
                    heads.fetch_add(1, Ordering::Relaxed);
                }
                if path.starts_with("objects/") {
                    counter.fetch_add(1, Ordering::Relaxed);
                }
                match std::fs::read(root.join(path)) {
                    Ok(body) => {
                        let header = format!(
                            "HTTP/1.0 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = stream.write_all(header.as_bytes());
                        let _ = stream.write_all(&body);
                    }
                    Err(_) => {
                        let _ = stream.write_all(
                            b"HTTP/1.0 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        );
                    }
                }
            });
        }
    });

    Some(TestOrigin {
        _tmp: tmp,
        url: format!("http://{addr}/"),
        head,
        object_requests,
        reference_requests,
        head_requests,
    })
}

const MAIN_REFSPEC: &str = "+refs/heads/main:refs/remotes/origin/main";

/// Fetch `origin` into a fresh bare client and assert the whole graph landed
/// (the nested blob reads back) and the ref was set.
async fn fetch_and_assert(origin: &TestOrigin) -> std::path::PathBuf {
    let client_dir = origin
        ._tmp
        .path()
        .join(format!("client-{}.git", origin.head));
    repo::init_bare_sha256(&client_dir).await.unwrap();
    fetch(&client_dir, &origin.url, &[MAIN_REFSPEC.to_string()])
        .await
        .expect("dumb-http fetch should succeed");
    let resolved = repo::rev_parse(&client_dir, "refs/remotes/origin/main")
        .await
        .unwrap();
    assert_eq!(resolved, origin.head);
    let nested = repo::read_blob_at(&client_dir, &origin.head, "sub/nested.txt")
        .await
        .unwrap();
    assert_eq!(nested.as_deref(), Some(&b"nested"[..]));
    client_dir
}

/// End-to-end over the loose-object path (no packs advertised).
#[tokio::test]
async fn fetch_reads_static_sha256_repo_loose() {
    let Some(origin) = serve_repo(false) else {
        return;
    };
    let client_dir = origin._tmp.path().join("client-progress.git");
    repo::init_bare_sha256(&client_dir).await.unwrap();
    let progress = aos_transfer::progress::NoopObserver.transfer("test registry fetch", 0);

    fetch_with_progress(
        &client_dir,
        &origin.url,
        &[MAIN_REFSPEC.to_string()],
        Some(&progress),
    )
    .await
    .expect("dumb-http fetch should succeed");

    assert!(
        progress.position() > 0,
        "fetch should report received bytes"
    );
}

/// Authoring clones are normal worktrees, so loose objects must land in
/// `.git/objects` rather than an unobserved sibling directory.
#[tokio::test]
async fn fetch_reads_static_sha256_repo_into_worktree() {
    let Some(origin) = serve_repo(false) else {
        return;
    };
    let client_dir = origin._tmp.path().join("client-worktree");
    let mut options = git2::RepositoryInitOptions::new();
    options.object_format(git2::ObjectFormat::Sha256);
    git2::Repository::init_opts(&client_dir, &options).unwrap();

    fetch(&client_dir, &origin.url, &[MAIN_REFSPEC.to_string()])
        .await
        .expect("dumb-http worktree fetch should succeed");

    let resolved = repo::rev_parse(&client_dir, "refs/remotes/origin/main")
        .await
        .unwrap();
    assert_eq!(resolved, origin.head);
    let nested = repo::read_blob_at(&client_dir, &origin.head, "sub/nested.txt")
        .await
        .unwrap();
    assert_eq!(nested.as_deref(), Some(&b"nested"[..]));
    assert!(!client_dir.join("objects").exists());
    assert!(client_dir.join(".git/objects").is_dir());
}

/// End-to-end over the pack path: a repacked repo serves `objects/info/packs`
/// and the reader downloads + indexes the pack instead of walking loose.
#[tokio::test]
async fn fetch_reads_static_sha256_repo_packed() {
    let Some(origin) = serve_repo(true) else {
        return;
    };
    fetch_and_assert(&origin).await;
}

/// A second sync of an unchanged origin must download zero objects/packs —
/// the local graph already satisfies the targets.
#[tokio::test]
async fn optional_roster_head_shares_one_reference_fetch() {
    use std::sync::atomic::Ordering;
    let Some(origin) = serve_repo(true) else {
        return;
    };
    let directory = origin._tmp.path().join("client.git");
    repo::init_bare_sha256(&directory).await.unwrap();
    let mut verified = repo::VerifiedObjectGraph::new(&directory);
    let client = reqwest::Client::new();

    assert!(
        fetch_with_optional_head(
            &directory,
            &origin.url,
            &[MAIN_REFSPEC.to_owned()],
            None,
            &mut verified,
            &client,
            true
        )
        .await
        .unwrap()
    );
    assert_eq!(origin.reference_requests.load(Ordering::Relaxed), 1);
    assert_eq!(origin.head_requests.load(Ordering::Relaxed), 1);
    assert_eq!(
        repo::rev_parse(&directory, "refs/remotes/origin/HEAD")
            .await
            .unwrap(),
        origin.head
    );

    std::fs::remove_file(origin._tmp.path().join("work/.git/HEAD")).unwrap();
    assert!(
        !fetch_with_optional_head(
            &directory,
            &origin.url,
            &[MAIN_REFSPEC.to_owned()],
            None,
            &mut verified,
            &client,
            true
        )
        .await
        .unwrap()
    );
    assert!(
        fetch_with_optional_head(
            &directory,
            &origin.url,
            &["+refs/heads/missing:refs/remotes/origin/missing".to_owned()],
            None,
            &mut verified,
            &client,
            true
        )
        .await
        .is_err()
    );
}

#[tokio::test]
async fn fetch_is_incremental() {
    use std::sync::atomic::Ordering;
    let Some(origin) = serve_repo(true) else {
        return;
    };
    let client_dir = origin._tmp.path().join("client.git");
    repo::init_bare_sha256(&client_dir).await.unwrap();

    fetch(&client_dir, &origin.url, &[MAIN_REFSPEC.to_string()])
        .await
        .unwrap();
    let after_first = origin.object_requests.load(Ordering::Relaxed);
    assert!(after_first > 0, "first sync should download objects/packs");

    fetch(&client_dir, &origin.url, &[MAIN_REFSPEC.to_string()])
        .await
        .unwrap();
    let after_second = origin.object_requests.load(Ordering::Relaxed);
    assert_eq!(
        after_second, after_first,
        "an unchanged re-sync must not download any objects or packs"
    );
    assert_eq!(
        repo::rev_parse(&client_dir, "refs/remotes/origin/main")
            .await
            .unwrap(),
        origin.head,
    );
}
