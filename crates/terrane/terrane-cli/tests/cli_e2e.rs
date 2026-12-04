//! End-to-end integration tests exercising the `terrane` CLI execution engine
//! against real `FsStore` directories.

#![forbid(unsafe_code)]

use std::fs;
use std::path::Path;

use ed25519_dalek::SigningKey;
use serde_json::Value;
use tempfile::TempDir;
use terrane_cli::{execute, parse, read_token_bundle};
use terrane_core::ident::hex_encode;

async fn run_cli(args: &[&str]) -> Result<String, String> {
    let owned: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
    let inv = parse(&owned).map_err(|e| format!("parse error for {args:?}: {e:?}"))?;
    execute(&inv)
        .await
        .map_err(|e| format!("exec error ({:?}) for {args:?}: {}", e.failure, e.message))
}

async fn run_cli_json(args: &[&str]) -> Result<Value, String> {
    let out = run_cli(args).await?;
    serde_json::from_str(&out).map_err(|e| format!("invalid json `{out}`: {e}"))
}

fn write_file(path: &Path, content: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    fs::write(path, content).map_err(|e| e.to_string())
}

#[tokio::test]
async fn full_lifecycle_against_real_fs_store() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = TempDir::new()?;
    let store_dir = tmp.path().join("store");
    let store_url = format!("file://{}", store_dir.display());

    // 1. init
    let init_json = run_cli_json(&["init", "--store", &store_url, "--json"]).await?;
    assert_eq!(init_json["initialized"], Value::Bool(true));

    // 2. token issue (with auto-generated holder) + token issue with 32-byte PUBLIC KEY holder!
    let issuer_seed = [0x11u8; 32];
    let issuer_path = tmp.path().join("issuer.key");
    fs::write(&issuer_path, issuer_seed)?;

    let holder_seed = [0x22u8; 32];
    let holder_sk = SigningKey::from_bytes(&holder_seed);
    let holder_pub_path = tmp.path().join("holder.pub");
    fs::write(
        &holder_pub_path,
        format!("pub:{}", hex_encode(holder_sk.verifying_key().as_bytes())),
    )?;

    let token_path = tmp.path().join("main.tok");
    let issue_json = run_cli_json(&[
        "token",
        "issue",
        "--subject",
        "alice",
        "--grant",
        "heads/*=read,commit,fork,admin",
        "--grant",
        "tags/*=read,commit,tag",
        "--grant",
        "jobs/*=read,commit",
        "--expires",
        "4000000000",
        "--key",
        &issuer_path.display().to_string(),
        "--output",
        &token_path.display().to_string(),
        "--json",
    ])
    .await?;
    assert!(issue_json["id"].as_str().is_some());

    // Verify public-key holder issuance works without needing holder private key.
    let pub_token_path = tmp.path().join("pub-holder.tok");
    let pub_issue = run_cli_json(&[
        "token",
        "issue",
        "--subject",
        "bob",
        "--grant",
        "heads/main=read",
        "--expires",
        "4000000000",
        "--key",
        &issuer_path.display().to_string(),
        "--holder",
        &holder_pub_path.display().to_string(),
        "--output",
        &pub_token_path.display().to_string(),
        "--json",
    ])
    .await?;
    assert!(pub_issue["id"].as_str().is_some());
    let pub_bundle = read_token_bundle(&pub_token_path)?;
    assert_eq!(
        pub_bundle.token.root.holder.as_slice(),
        holder_sk.verifying_key().as_bytes()
    );

    // 3. token attenuate (with public key holder + caveats) & token show (grants/holder/caveats)
    let atten_path = tmp.path().join("atten.tok");
    let _ = run_cli_json(&[
        "token",
        "attenuate",
        &token_path.display().to_string(),
        "--grant",
        "heads/main=read",
        "--before",
        "3999999999",
        "--within",
        "heads/*",
        "--epoch",
        "heads/main=1",
        "--holder",
        &holder_pub_path.display().to_string(),
        "--output",
        &atten_path.display().to_string(),
        "--json",
    ])
    .await?;

    let show_json =
        run_cli_json(&["token", "show", &atten_path.display().to_string(), "--json"]).await?;
    assert_eq!(show_json["subject"], Value::String("alice".to_owned()));
    assert_eq!(show_json["links"], Value::from(1));
    assert_eq!(
        show_json["holder"],
        Value::String(hex_encode(holder_sk.verifying_key().as_bytes()))
    );
    assert!(
        show_json["grants"]
            .as_array()
            .is_some_and(|arr| !arr.is_empty())
    );
    assert!(
        show_json["caveats"]
            .as_array()
            .is_some_and(|arr| arr.len() == 3)
    );
    let show_text = run_cli(&["token", "show", &atten_path.display().to_string()]).await?;
    assert!(show_text.contains("holder:"));
    assert!(show_text.contains("grants:"));
    assert!(show_text.contains("caveats:"));

    let tok_arg = token_path.display().to_string();

    // 4. commit v1 on heads/main
    let work_v1 = tmp.path().join("work-v1");
    write_file(&work_v1.join("README.md"), b"hello terrane v1\n")?;
    write_file(
        &work_v1.join("src/lib.rs"),
        b"pub fn version() -> u32 { 1 }\n",
    )?;

    let c1_json = run_cli_json(&[
        "commit",
        &work_v1.display().to_string(),
        "--message",
        "initial commit",
        "--store",
        &store_url,
        "--ref",
        "heads/main",
        "--token",
        &tok_arg,
        "--json",
    ])
    .await?;
    let c1_id = c1_json["commit"]
        .as_str()
        .ok_or("missing commit id")?
        .to_owned();

    // 5. status
    let status_json = run_cli_json(&[
        "status",
        "--store",
        &store_url,
        "--ref",
        "heads/main",
        "--json",
    ])
    .await?;
    assert_eq!(
        status_json["record"]["target"],
        Value::String(c1_id.clone())
    );

    // 6. fork heads/feat from heads/main
    let fork_json = run_cli_json(&[
        "fork",
        "heads/feat",
        "--from",
        "heads/main",
        "--store",
        &store_url,
        "--token",
        &tok_arg,
        "--json",
    ])
    .await?;
    assert_eq!(fork_json["commit"], Value::String(c1_id.clone()));

    // 7. commit v2 on heads/main (edits README.md) and commit feat on heads/feat (adds feat.txt)
    let work_v2 = tmp.path().join("work-v2");
    write_file(&work_v2.join("README.md"), b"hello terrane v2\n")?;
    write_file(
        &work_v2.join("src/lib.rs"),
        b"pub fn version() -> u32 { 1 }\n",
    )?;
    let c2_json = run_cli_json(&[
        "commit",
        &work_v2.display().to_string(),
        "--message",
        "update readme on main",
        "--store",
        &store_url,
        "--ref",
        "heads/main",
        "--token",
        &tok_arg,
        "--json",
    ])
    .await?;
    let c2_id = c2_json["commit"]
        .as_str()
        .ok_or("missing c2 id")?
        .to_owned();

    let work_feat = tmp.path().join("work-feat");
    write_file(&work_feat.join("README.md"), b"hello terrane v1\n")?;
    write_file(
        &work_feat.join("src/lib.rs"),
        b"pub fn version() -> u32 { 1 }\n",
    )?;
    write_file(&work_feat.join("feat.txt"), b"feature payload\n")?;
    let cf_json = run_cli_json(&[
        "commit",
        &work_feat.display().to_string(),
        "--message",
        "add feat.txt",
        "--store",
        &store_url,
        "--ref",
        "heads/feat",
        "--token",
        &tok_arg,
        "--json",
    ])
    .await?;
    let cf_id = cf_json["commit"]
        .as_str()
        .ok_or("missing cf id")?
        .to_owned();

    // 8. diff & diff --stat between heads/main and heads/feat
    let diff_json = run_cli_json(&[
        "diff",
        "heads/main",
        "heads/feat",
        "--store",
        &store_url,
        "--json",
    ])
    .await?;
    assert!(
        diff_json["changes"]
            .as_array()
            .is_some_and(|arr| arr.len() >= 2)
    );
    let diff_stat = run_cli_json(&[
        "diff",
        "heads/main",
        "heads/feat",
        "--stat",
        "--store",
        &store_url,
        "--json",
    ])
    .await?;
    assert!(diff_stat["added"].as_u64().unwrap_or(0) >= 1);

    // 9. merge heads/feat into heads/main
    let merge_json = run_cli_json(&[
        "merge",
        "heads/feat",
        "--store",
        &store_url,
        "--ref",
        "heads/main",
        "--token",
        &tok_arg,
        "--json",
    ])
    .await?;
    let cm_id = merge_json["commit"]
        .as_str()
        .ok_or("missing merge commit")?
        .to_owned();
    assert_ne!(cm_id, c2_id);

    // 10. fork heads/feat2 from heads/main, add file2.txt, and fold heads/feat2 --into heads/main
    let _ = run_cli_json(&[
        "fork",
        "heads/feat2",
        "--from",
        "heads/main",
        "--store",
        &store_url,
        "--token",
        &tok_arg,
        "--json",
    ])
    .await?;
    let work_feat2 = tmp.path().join("work-feat2");
    write_file(&work_feat2.join("README.md"), b"hello terrane v2\n")?;
    write_file(
        &work_feat2.join("src/lib.rs"),
        b"pub fn version() -> u32 { 1 }\n",
    )?;
    write_file(&work_feat2.join("feat.txt"), b"feature payload\n")?;
    write_file(&work_feat2.join("fold.txt"), b"folded payload\n")?;
    let _ = run_cli_json(&[
        "commit",
        &work_feat2.display().to_string(),
        "--message",
        "add fold.txt",
        "--store",
        &store_url,
        "--ref",
        "heads/feat2",
        "--token",
        &tok_arg,
        "--json",
    ])
    .await?;

    let fold_json = run_cli_json(&[
        "fold",
        "heads/feat2",
        "--into",
        "heads/main",
        "--store",
        &store_url,
        "--token",
        &tok_arg,
        "--json",
    ])
    .await?;
    assert!(fold_json["commit"].as_str().is_some());

    // 11. log
    let log_json = run_cli_json(&["log", "heads/main", "--store", &store_url, "--json"]).await?;
    assert!(
        log_json["commits"]
            .as_array()
            .is_some_and(|arr| arr.len() >= 4)
    );

    // 12. blame
    let blame_json = run_cli_json(&[
        "blame",
        "heads/main",
        "feat.txt",
        "--store",
        &store_url,
        "--json",
    ])
    .await?;
    assert_eq!(blame_json["introduced"], Value::String(cf_id));

    // 13. tag
    let tag_json = run_cli_json(&[
        "tag",
        "v1.0",
        "heads/main",
        "--store",
        &store_url,
        "--token",
        &tok_arg,
        "--json",
    ])
    .await?;
    assert_eq!(tag_json["tag"], Value::String("tags/v1.0".to_owned()));

    // 14. checkout & verify exact merged + folded files on disk
    let out_dir = tmp.path().join("checkout-out");
    let checkout_json = run_cli_json(&[
        "checkout",
        "tags/v1.0",
        &out_dir.display().to_string(),
        "--store",
        &store_url,
        "--json",
    ])
    .await?;
    assert!(checkout_json["operations"].as_u64().unwrap_or(0) >= 4);
    assert_eq!(fs::read(out_dir.join("README.md"))?, b"hello terrane v2\n");
    assert_eq!(fs::read(out_dir.join("feat.txt"))?, b"feature payload\n");
    assert_eq!(fs::read(out_dir.join("fold.txt"))?, b"folded payload\n");

    // 15. fence heads/feat -> epoch increments
    let fence_json = run_cli_json(&[
        "fence",
        "--store",
        &store_url,
        "--ref",
        "heads/feat",
        "--token",
        &tok_arg,
        "--json",
    ])
    .await?;
    assert!(fence_json["epoch"].as_u64().unwrap_or(0) >= 1);

    // 16. delete heads/feat
    let del_json = run_cli_json(&[
        "delete",
        "heads/feat",
        "--store",
        &store_url,
        "--token",
        &tok_arg,
        "--json",
    ])
    .await?;
    assert_eq!(del_json["deleted"], Value::String("heads/feat".to_owned()));

    // 17. gc --dry-run
    let gc_dry = run_cli_json(&[
        "gc",
        "--dry-run",
        "--store",
        &store_url,
        "--token",
        &tok_arg,
        "--json",
    ])
    .await?;
    assert_eq!(gc_dry["dryRun"], Value::Bool(true));

    // 18. restore (rotates STORE uuid and clears gc/lease + tombstones)
    let restore_json = run_cli_json(&[
        "restore",
        "--store",
        &store_url,
        "--ref",
        "heads/main",
        "--token",
        &tok_arg,
        "--json",
    ])
    .await?;
    assert_eq!(restore_json["restored"], Value::Bool(true));
    assert!(restore_json["newUuid"].as_str().is_some());

    // 19. real gc cycle after restore cleared the lease
    let gc_real =
        run_cli_json(&["gc", "--store", &store_url, "--token", &tok_arg, "--json"]).await?;
    assert_eq!(gc_real["dryRun"], Value::Bool(false));

    Ok(())
}

#[tokio::test]
async fn push_pull_retain_and_jobs_against_real_fs_stores() -> Result<(), Box<dyn std::error::Error>>
{
    let tmp = TempDir::new()?;
    let local_dir = tmp.path().join("local-store");
    let remote_dir = tmp.path().join("remote-store");
    let local_url = format!("file://{}", local_dir.display());
    let remote_url = format!("file://{}", remote_dir.display());

    let _ = run_cli_json(&["init", "--store", &local_url, "--json"]).await?;
    let _ = run_cli_json(&["init", "--store", &remote_url, "--json"]).await?;

    let issuer_path = tmp.path().join("issuer.key");
    fs::write(&issuer_path, [0x33u8; 32])?;
    let token_path = tmp.path().join("tok.cbor");
    let _ = run_cli_json(&[
        "token",
        "issue",
        "--subject",
        "ci",
        "--grant",
        "heads/*=read,commit",
        "--grant",
        "jobs/*=read,commit",
        "--expires",
        "4000000000",
        "--key",
        &issuer_path.display().to_string(),
        "--output",
        &token_path.display().to_string(),
        "--json",
    ])
    .await?;
    let tok_arg = token_path.display().to_string();

    // Commit a dataset into local store.
    let work = tmp.path().join("work");
    write_file(&work.join("a.txt"), b"alpha")?;
    write_file(&work.join("b.txt"), b"beta")?;
    let committed = run_cli_json(&[
        "commit",
        &work.display().to_string(),
        "--message",
        "dataset",
        "--store",
        &local_url,
        "--ref",
        "heads/main",
        "--token",
        &tok_arg,
        "--json",
    ])
    .await?;
    let cid = committed["commit"]
        .as_str()
        .ok_or("missing commit")?
        .to_owned();

    // Push heads/main from local -> remote.
    let push_json = run_cli_json(&[
        "push",
        &remote_url,
        "heads/main",
        "--store",
        &local_url,
        "--token",
        &tok_arg,
        "--json",
    ])
    .await?;
    assert_eq!(push_json["action"], Value::String("push".to_owned()));
    assert_eq!(push_json["refsUpdated"], Value::from(1));

    // Verify remote has heads/main pointing to cid.
    let remote_status = run_cli_json(&[
        "status",
        "--store",
        &remote_url,
        "--ref",
        "heads/main",
        "--json",
    ])
    .await?;
    assert_eq!(
        remote_status["record"]["target"],
        Value::String(cid.clone())
    );

    // Pull heads/main from remote -> a fresh third store.
    let mirror_dir = tmp.path().join("mirror-store");
    let mirror_url = format!("file://{}", mirror_dir.display());
    let _ = run_cli_json(&["init", "--store", &mirror_url, "--json"]).await?;
    let pull_json = run_cli_json(&[
        "pull",
        &remote_url,
        "heads/main",
        "--store",
        &mirror_url,
        "--token",
        &tok_arg,
        "--json",
    ])
    .await?;
    assert_eq!(pull_json["action"], Value::String("pull".to_owned()));
    assert_eq!(pull_json["refsUpdated"], Value::from(1));

    // Retain dry-run on actions & reapi caches.
    let retain_actions = run_cli_json(&[
        "retain",
        "actions",
        "--age",
        "86400",
        "--dry-run",
        "--store",
        &local_url,
        "--token",
        &tok_arg,
        "--json",
    ])
    .await?;
    assert_eq!(
        retain_actions["surface"],
        Value::String("actions".to_owned())
    );
    assert_eq!(retain_actions["dryRun"], Value::Bool(true));

    // Run a sharded job and check `job status`.
    let job_run = run_cli_json(&[
        "job",
        "run",
        "verify-batch",
        "heads/main",
        "--shards",
        "1",
        "--shard",
        "0",
        "--store",
        &local_url,
        "--token",
        &tok_arg,
        "--json",
        "--",
        "true",
    ])
    .await?;
    assert_eq!(job_run["cursor"], Value::from(2));
    assert_eq!(job_run["shardLen"], Value::from(2));
    assert_eq!(job_run["processed"], Value::from(2));

    let job_status = run_cli_json(&[
        "job",
        "status",
        "verify-batch",
        "--store",
        &local_url,
        "--json",
    ])
    .await?;
    assert_eq!(job_status["job"], Value::String("verify-batch".to_owned()));
    assert_eq!(job_status["shards"].as_array().map(Vec::len), Some(1));

    Ok(())
}
