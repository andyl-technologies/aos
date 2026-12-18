//! End-to-end integration tests exercising the `terrane` CLI execution engine
//! against real `FsStore` directories.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use ed25519_dalek::SigningKey;
use rustix::fs::{CWD, FileType, Mode, XattrFlags, mknodat, setxattr};
use serde_json::{Value, json};
use tempfile::TempDir;
use terrane_cli::exec::writable_mount_state_path;
use terrane_cli::{
    COMMANDS, ExecOptions, Failure, Invocation, execute, execute_with_options, parse,
    read_token_bundle,
};
use terrane_core::base::Digest;
use terrane_core::ident::hex_encode;
use terrane_sdk::PackId;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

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

fn write_key_file(path: &Path, content: &[u8]) -> Result<(), Box<dyn std::error::Error>> {
    use std::os::unix::fs::PermissionsExt as _;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, content)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(())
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
    write_key_file(&issuer_path, &issuer_seed)?;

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
        "--grant",
        "wal/alice=commit",
        "--claim",
        "env=ci",
        "--claim",
        "writer_id=alice",
        "--expires",
        "4000000000",
        "--key",
        &issuer_path.display().to_string(),
        "--output",
        &token_path.display().to_string(),
        "--json",
    ])
    .await?;
    let main_token_id = issue_json["id"]
        .as_str()
        .ok_or("missing issued token id")?
        .to_owned();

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
    let pub_token_id = pub_issue["id"]
        .as_str()
        .ok_or("missing bob token id")?
        .to_owned();
    assert_ne!(pub_token_id, main_token_id);
    let pub_bundle = read_token_bundle(&pub_token_path)?;
    assert_eq!(
        pub_bundle.token.root.holder.as_slice(),
        holder_sk.verifying_key().as_bytes()
    );

    // 3. token attenuate (with public key holder + provenance caveats) & token show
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
        "--provenance",
        "origin.env=ci",
        "--holder",
        &holder_pub_path.display().to_string(),
        "--output",
        &atten_path.display().to_string(),
        "--json",
    ])
    .await?;

    let show_json =
        run_cli_json(&["token", "show", &atten_path.display().to_string(), "--json"]).await?;
    assert_eq!(show_json["id"], Value::String(main_token_id));
    assert_eq!(show_json["subject"], Value::String("alice".to_owned()));
    assert_eq!(show_json["links"], Value::from(1));
    assert_eq!(
        show_json["holder"],
        Value::String(hex_encode(holder_sk.verifying_key().as_bytes()))
    );
    assert!(
        show_json["claims"]
            .as_array()
            .is_some_and(|arr| arr.len() == 2)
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
    assert!(show_text.contains("claims:"));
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
    assert_eq!(status_json["target"], Value::String(c1_id.clone()));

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

    // 15. endorse heads/main + recall content/payload/token + promote private -> public
    let endorser_key_path = tmp.path().join("endorser.key");
    write_key_file(&endorser_key_path, &[0x77u8; 32])?;
    let endorse_json = run_cli_json(&[
        "endorse",
        "heads/main",
        "--label",
        "qa=passed",
        "--key",
        &endorser_key_path.display().to_string(),
        "--expires",
        "4000000000",
        "--store",
        &store_url,
        "--json",
    ])
    .await?;
    assert!(endorse_json["id"].as_str().is_some());

    let recall_content = run_cli_json(&[
        "recall",
        "content",
        &c1_id,
        "--reason",
        "superseded-test",
        "--store",
        &store_url,
        "--json",
    ])
    .await?;
    assert_eq!(recall_content["kind"], Value::String("content".to_owned()));

    let recall_payload = run_cli_json(&[
        "recall",
        "payload",
        &c2_id,
        "--reason",
        "payload-test",
        "--global",
        "--store",
        &store_url,
        "--json",
    ])
    .await?;
    assert_eq!(recall_payload["global"], Value::Bool(true));

    let recall_tok = run_cli_json(&[
        "recall",
        "token",
        &pub_token_id,
        "--root-token",
        &pub_token_path.display().to_string(),
        "--reason",
        "audit-revoke-test",
        "--store",
        &store_url,
        "--json",
    ])
    .await?;
    assert_eq!(recall_tok["kind"], Value::String("token".to_owned()));

    // Commit in private domain `team-a` and promote into `public` under `heads/promoted`.
    let _ = run_cli_json(&[
        "commit",
        &work_v1.display().to_string(),
        "--message",
        "private build",
        "--store",
        &store_url,
        "--domain",
        "team-a",
        "--ref",
        "heads/stage",
        "--json",
    ])
    .await?;
    let promote_json = run_cli_json(&[
        "promote",
        "heads/stage",
        "--domain",
        "team-a",
        "--into",
        "public",
        "--target",
        "heads/promoted",
        "--store",
        &store_url,
        "--json",
    ])
    .await?;
    assert_eq!(promote_json["into"], Value::String("public".to_owned()));
    assert_eq!(
        promote_json["target"],
        Value::String("heads/promoted".to_owned())
    );

    // 16. delete heads/feat
    let del_json = run_cli_json(&["delete", "heads/feat", "--store", &store_url, "--json"]).await?;
    assert_eq!(del_json["deleted"], Value::String("heads/feat".to_owned()));

    // 16b. compact fails closed without authority signing/issuer keys, then
    // succeeds when explicit Snapshot, Timestamp, and Issuer keys are supplied!
    assert!(
        run_cli_json(&["compact", "--dry-run", "--store", &store_url, "--json"])
            .await
            .is_err(),
        "terrane compact must fail closed without TERRANE_SNAPSHOT_KEY_FILE / TERRANE_TS_KEY_FILE / TERRANE_ISSUER_KEYS"
    );
    let snap_key_path = tmp.path().join("snapshot.key");
    let ts_key_path = tmp.path().join("timestamp.key");
    write_key_file(&snap_key_path, &[0x71u8; 32])?;
    write_key_file(&ts_key_path, &[0x72u8; 32])?;
    let issuer_pub_hex = hex_encode(
        SigningKey::from_bytes(&issuer_seed)
            .verifying_key()
            .as_bytes(),
    );
    let terrane_bin = std::env::var("TERRANE_BIN")
        .or_else(|_| {
            option_env!("CARGO_BIN_EXE_terrane-cli")
                .map(str::to_owned)
                .ok_or(std::env::VarError::NotPresent)
        })
        .map_err(|_| "TERRANE_BIN or CARGO_BIN_EXE_terrane-cli must be set")?;
    let run_compact_bin = |args: &[&str]| -> Result<Value, Box<dyn std::error::Error>> {
        let out = std::process::Command::new(&terrane_bin)
            .args(args)
            .env("TERRANE_SNAPSHOT_KEY_FILE", &snap_key_path)
            .env("TERRANE_TS_KEY_FILE", &ts_key_path)
            .env("TERRANE_ISSUER_KEYS", &issuer_pub_hex)
            .output()?;
        if !out.status.success() {
            return Err(format!(
                "terrane compact failed ({:?}): {}",
                out.status,
                String::from_utf8_lossy(&out.stderr)
            )
            .into());
        }
        Ok(serde_json::from_slice(&out.stdout)?)
    };

    let compact_dry = run_compact_bin(&[
        "compact",
        "--dry-run",
        "--age",
        "86400",
        "--store",
        &store_url,
        "--json",
    ])?;
    assert_eq!(compact_dry["dryRun"], Value::Bool(true));

    let compact_real = run_compact_bin(&["compact", "--store", &store_url, "--json"])?;
    assert_eq!(compact_real["compacted"], Value::Bool(true));
    assert_eq!(compact_real["manifestSeq"], Value::from(1));

    // 17. gc --dry-run
    let gc_dry = run_cli_json(&["gc", "--dry-run", "--store", &store_url, "--json"]).await?;
    assert_eq!(gc_dry["dryRun"], Value::Bool(true));

    // 18. restore (rotates STORE uuid, preserves catalogId, clears gc/lease + tombstones + compact leases)
    let restore_json = run_cli_json(&[
        "restore",
        "--store",
        &store_url,
        "--ref",
        "heads/main",
        "--json",
    ])
    .await?;
    assert_eq!(restore_json["restored"], Value::Bool(true));
    assert!(restore_json["newUuid"].as_str().is_some());
    assert!(restore_json["catalogId"].as_str().is_some());

    // 19. real gc cycle after restore cleared the lease
    let gc_real = run_cli_json(&["gc", "--store", &store_url, "--json"]).await?;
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
    write_key_file(&issuer_path, &[0x33u8; 32])?;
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
    assert_eq!(remote_status["target"], Value::String(cid.clone()));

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

    // Compact dry-run with retention age on local store using explicit keys.
    let snap_key_path = tmp.path().join("snapshot.key");
    let ts_key_path = tmp.path().join("timestamp.key");
    write_key_file(&snap_key_path, &[0x81u8; 32])?;
    write_key_file(&ts_key_path, &[0x82u8; 32])?;
    let issuer_pub_hex = hex_encode(
        SigningKey::from_bytes(&[0x33u8; 32])
            .verifying_key()
            .as_bytes(),
    );
    let terrane_bin = std::env::var("TERRANE_BIN")
        .or_else(|_| {
            option_env!("CARGO_BIN_EXE_terrane-cli")
                .map(str::to_owned)
                .ok_or(std::env::VarError::NotPresent)
        })
        .map_err(|_| "TERRANE_BIN or CARGO_BIN_EXE_terrane-cli must be set")?;
    let compact_out = std::process::Command::new(&terrane_bin)
        .args([
            "compact",
            "--age",
            "86400",
            "--dry-run",
            "--store",
            &local_url,
            "--json",
        ])
        .env("TERRANE_SNAPSHOT_KEY_FILE", &snap_key_path)
        .env("TERRANE_TS_KEY_FILE", &ts_key_path)
        .env("TERRANE_ISSUER_KEYS", &issuer_pub_hex)
        .output()?;
    assert!(
        compact_out.status.success(),
        "compact dry-run failed: {}",
        String::from_utf8_lossy(&compact_out.stderr)
    );
    let compact_dry: Value = serde_json::from_slice(&compact_out.stdout)?;
    assert_eq!(compact_dry["dryRun"], Value::Bool(true));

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

#[tokio::test]
async fn writable_overlay_commit_merges_upper_and_refuses_special_nodes()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = TempDir::new()?;
    let store_dir = tmp.path().join("store");
    let store_url = format!("file://{}", store_dir.display());

    let _ = run_cli_json(&["init", "--store", &store_url, "--json"]).await?;

    let issuer_path = tmp.path().join("issuer.key");
    write_key_file(&issuer_path, &[0x44u8; 32])?;
    let token_path = tmp.path().join("tok.cbor");
    let _ = run_cli_json(&[
        "token",
        "issue",
        "--subject",
        "overlay-tester",
        "--grant",
        "heads/*=read,commit",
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

    // Seed base commit with files and a directory we will mutate via upper/.
    let base_dir = tmp.path().join("base");
    write_file(&base_dir.join("keep.txt"), b"unchanged\n")?;
    write_file(&base_dir.join("modify.txt"), b"old-content\n")?;
    write_file(&base_dir.join("delete-me.txt"), b"to-be-removed\n")?;
    write_file(&base_dir.join("replaced-dir/old-inner.txt"), b"stale\n")?;

    let base_res = run_cli_json(&[
        "commit",
        &base_dir.display().to_string(),
        "--message",
        "base tree",
        "--store",
        &store_url,
        "--ref",
        "heads/main",
        "--token",
        &tok_arg,
        "--json",
    ])
    .await?;
    let base_cid = base_res["commit"]
        .as_str()
        .ok_or("missing base commit")?
        .to_owned();

    // Set up writable overlay state layout alongside mountpoint <tmp>/mnt.
    let mnt_dir_raw = tmp.path().join("mnt");
    fs::create_dir_all(&mnt_dir_raw)?;
    let mnt_dir = fs::canonicalize(&mnt_dir_raw)?;
    let state_path = writable_mount_state_path(&mnt_dir);
    let state_dir = state_path
        .parent()
        .ok_or("missing state_dir parent")?
        .to_path_buf();
    let lower_dir = state_dir.join("lower");
    let upper_dir = state_dir.join("upper");
    let work_dir = state_dir.join("work");
    fs::create_dir_all(&lower_dir)?;
    fs::create_dir_all(&upper_dir)?;
    fs::create_dir_all(&work_dir)?;

    let state_json = json!({
        "store": store_url,
        "domain": "public",
        "ref": "heads/main",
        "baseCommit": base_cid,
        "lower": lower_dir.display().to_string(),
        "upper": upper_dir.display().to_string(),
        "work": work_dir.display().to_string(),
        "index": Value::Null,
        "writable": true,
    });
    fs::write(&state_path, serde_json::to_vec_pretty(&state_json)?)?;

    // Populate upper/ with an added file, a modified file, a Linux 6.7+ xwhiteout
    // deletion, and an opaque replacement directory.
    write_file(&upper_dir.join("added.txt"), b"new-file\n")?;
    write_file(&upper_dir.join("modify.txt"), b"updated-content\n")?;

    let whiteout_path = upper_dir.join("delete-me.txt");
    fs::write(&whiteout_path, b"")?;
    let xattr_whiteout_ok = setxattr(
        &whiteout_path,
        "user.overlay.whiteout",
        b"",
        XattrFlags::empty(),
    )
    .is_ok();
    if !xattr_whiteout_ok {
        // Filesystem does not support user.* xattrs; remove the empty file so
        // we still test added/modified/special-refusal cleanly.
        fs::remove_file(&whiteout_path)?;
    }

    let opaque_dir = upper_dir.join("replaced-dir");
    fs::create_dir_all(&opaque_dir)?;
    write_file(&opaque_dir.join("fresh.txt"), b"fresh-inner\n")?;
    let xattr_opaque_ok = setxattr(
        &opaque_dir,
        "user.overlay.opaque",
        b"y",
        XattrFlags::empty(),
    )
    .is_ok();

    let supports_user_xattr = !matches!(
        rustix::fs::getxattr(&upper_dir, "user.terrane.probe", &mut [0u8; 8]),
        Err(rustix::io::Errno::OPNOTSUPP)
    );
    if !supports_user_xattr {
        let args: Vec<String> = [
            "commit",
            &mnt_dir.display().to_string(),
            "--message",
            "overlay upper commit",
            "--store",
            &store_url,
            "--ref",
            "heads/main",
            "--token",
            &tok_arg,
            "--json",
        ]
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
        let inv = parse(&args).map_err(|e| format!("parse error: {e:?}"))?;
        let err = match execute(&inv).await {
            Ok(out) => {
                return Err(format!(
                    "expected fail-closed Refused when user.* xattrs unsupported, got Ok({out})"
                )
                .into());
            }
            Err(err) => err,
        };
        assert_eq!(err.failure, Failure::Refused);
        return Ok(());
    }

    let commit_res = run_cli_json(&[
        "commit",
        &mnt_dir.display().to_string(),
        "--message",
        "overlay upper commit",
        "--store",
        &store_url,
        "--ref",
        "heads/main",
        "--token",
        &tok_arg,
        "--json",
    ])
    .await?;
    let merged_cid = commit_res["commit"]
        .as_str()
        .ok_or("missing overlay commit id")?
        .to_owned();
    assert_ne!(merged_cid, base_cid);

    // Verify commit parent is baseCommit.
    let log_json = run_cli_json(&["log", "heads/main", "--store", &store_url, "--json"]).await?;
    let commits = log_json["commits"]
        .as_array()
        .ok_or("missing commits array")?;
    let head_entry = commits
        .iter()
        .find(|c| c["commit"].as_str() == Some(merged_cid.as_str()))
        .ok_or("merged commit missing from log")?;
    assert_eq!(head_entry["parents"], json!([base_cid]));

    // Checkout merged tree and verify exact overlay merge results.
    let out_dir = tmp.path().join("checkout-overlay");
    let _ = run_cli_json(&[
        "checkout",
        "heads/main",
        &out_dir.display().to_string(),
        "--store",
        &store_url,
        "--json",
    ])
    .await?;
    assert_eq!(fs::read(out_dir.join("keep.txt"))?, b"unchanged\n");
    assert_eq!(fs::read(out_dir.join("modify.txt"))?, b"updated-content\n");
    assert_eq!(fs::read(out_dir.join("added.txt"))?, b"new-file\n");
    assert_eq!(
        fs::read(out_dir.join("replaced-dir/fresh.txt"))?,
        b"fresh-inner\n"
    );
    if xattr_whiteout_ok {
        assert!(!out_dir.join("delete-me.txt").exists());
    }
    if xattr_opaque_ok {
        assert!(!out_dir.join("replaced-dir/old-inner.txt").exists());
    }

    // Verify state.json was updated with the new baseCommit so subsequent commits chain cleanly.
    let updated_state: Value = serde_json::from_str(&fs::read_to_string(&state_path)?)?;
    assert_eq!(
        updated_state["baseCommit"].as_str(),
        Some(merged_cid.as_str())
    );

    // Second sequential overlay commit adds another file and chains cleanly on merged_cid.
    write_file(&upper_dir.join("second.txt"), b"second-commit\n")?;
    let commit2_res = run_cli_json(&[
        "commit",
        &mnt_dir.display().to_string(),
        "--message",
        "second overlay commit",
        "--store",
        &store_url,
        "--ref",
        "heads/main",
        "--token",
        &tok_arg,
        "--json",
    ])
    .await?;
    let merged_cid_2 = commit2_res["commit"]
        .as_str()
        .ok_or("missing second overlay commit id")?
        .to_owned();
    assert_ne!(merged_cid_2, merged_cid);
    let log_json2 = run_cli_json(&["log", "heads/main", "--store", &store_url, "--json"]).await?;
    let commits2 = log_json2["commits"]
        .as_array()
        .ok_or("missing commits2 array")?;
    let head2 = commits2
        .iter()
        .find(|c| c["commit"].as_str() == Some(merged_cid_2.as_str()))
        .ok_or("second overlay commit missing from log")?;
    assert_eq!(head2["parents"], json!([merged_cid]));

    // Create a FIFO special file in upper/ and verify cmd_commit fails closed with Refused.
    let fifo_path = upper_dir.join("illegal.fifo");
    mknodat(CWD, &fifo_path, FileType::Fifo, Mode::RUSR | Mode::WUSR, 0)?;

    let args: Vec<String> = [
        "commit",
        &mnt_dir.display().to_string(),
        "--message",
        "must refuse fifo",
        "--store",
        &store_url,
        "--ref",
        "heads/main",
        "--token",
        &tok_arg,
        "--json",
    ]
    .iter()
    .map(|s| (*s).to_owned())
    .collect();
    let inv = parse(&args).map_err(|e| format!("parse error: {e:?}"))?;
    let err = match execute(&inv).await {
        Ok(out) => return Err(format!("expected Refused on FIFO, got Ok({out})").into()),
        Err(err) => err,
    };
    assert_eq!(err.failure, Failure::Refused);
    assert!(
        err.message.contains("illegal.fifo"),
        "expected FIFO path in refusal diagnostic, got: {}",
        err.message
    );
    fs::remove_file(&fifo_path)?;

    // Concurrent commit on heads/main causes writable overlay commit to refuse (never clobber!).
    let concurrent_dir = tmp.path().join("concurrent");
    write_file(
        &concurrent_dir.join("other.txt"),
        b"from concurrent writer\n",
    )?;
    let _ = run_cli_json(&[
        "commit",
        &concurrent_dir.display().to_string(),
        "--message",
        "concurrent write",
        "--store",
        &store_url,
        "--ref",
        "heads/main",
        "--token",
        &tok_arg,
        "--json",
    ])
    .await?;

    let diverged_args: Vec<String> = [
        "commit",
        &mnt_dir.display().to_string(),
        "--message",
        "must refuse diverged ref",
        "--store",
        &store_url,
        "--ref",
        "heads/main",
        "--token",
        &tok_arg,
        "--json",
    ]
    .iter()
    .map(|s| (*s).to_owned())
    .collect();
    let diverged_inv = parse(&diverged_args).map_err(|e| format!("parse error: {e:?}"))?;
    let diverged_err = match execute(&diverged_inv).await {
        Ok(out) => return Err(format!("expected Refused on diverged ref, got Ok({out})").into()),
        Err(err) => err,
    };
    assert_eq!(diverged_err.failure, Failure::Refused);
    assert!(
        diverged_err.message.contains("diverged"),
        "expected diverged ref diagnostic, got: {}",
        diverged_err.message
    );

    Ok(())
}

use terrane_catalog::wal::{GENESIS_HASH, WalSegment, segment_hash};
use terrane_format::records::StoreRecord;
use terrane_wire::body::{decode_has_request, encode_has_response, encode_wal_pack_put_response};
use terrane_wire::{CatalogVariantRow, encode_catalog_variants, encode_wal_head};

struct MockGatewayState {
    store_bytes: Vec<u8>,
    packs: Mutex<BTreeMap<String, Vec<u8>>>,
    wal_heads: Mutex<BTreeMap<String, (u64, Digest)>>,
    catalog_refs: Mutex<BTreeMap<String, Vec<CatalogVariantRow>>>,
    get_pack_count: AtomicUsize,
}

async fn spawn_mock_gateway() -> Result<(String, Arc<MockGatewayState>), Box<dyn std::error::Error>>
{
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let store_bytes = StoreRecord::new([0x77; 16]).encode()?;
    let state = Arc::new(MockGatewayState {
        store_bytes,
        packs: Mutex::new(BTreeMap::new()),
        wal_heads: Mutex::new(BTreeMap::new()),
        catalog_refs: Mutex::new(BTreeMap::new()),
        get_pack_count: AtomicUsize::new(0),
    });
    let server_state = Arc::clone(&state);

    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let st = Arc::clone(&server_state);
            tokio::spawn(async move {
                let mut raw = Vec::new();
                let mut tmp = [0u8; 4096];
                let header_end;
                loop {
                    let Ok(n) = stream.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    raw.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        header_end = pos + 4;
                        break;
                    }
                }

                let header_text = String::from_utf8_lossy(&raw[..header_end]).into_owned();
                let mut lines = header_text.lines();
                let Some(req_line) = lines.next() else {
                    return;
                };
                let mut parts = req_line.split_whitespace();
                let method = parts.next().unwrap_or("").to_owned();
                let target = parts.next().unwrap_or("").to_owned();

                let mut content_len = 0usize;
                for line in lines {
                    if let Some((k, v)) = line.split_once(':')
                        && k.eq_ignore_ascii_case("content-length")
                    {
                        content_len = v.trim().parse::<usize>().unwrap_or(0);
                    }
                }

                while raw.len() < header_end + content_len {
                    let Ok(n) = stream.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        break;
                    }
                    raw.extend_from_slice(&tmp[..n]);
                }
                let body = raw[header_end..raw.len().min(header_end + content_len)].to_vec();

                let date_hdr = "Date: Thu, 01 Jan 2026 00:00:00 GMT";
                if target == "/v1/store" && method == "GET" {
                    let head = format!(
                        "HTTP/1.1 200 OK\r\n{date_hdr}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        st.store_bytes.len()
                    );
                    let _ = stream.write_all(head.as_bytes()).await;
                    let _ = stream.write_all(&st.store_bytes).await;
                } else if target == "/v1/public/has" && method == "POST" {
                    let requested = decode_has_request(&body).unwrap_or_default();
                    let bits = vec![false; requested.len()];
                    let resp_body = encode_has_response(&bits).unwrap_or_default();
                    let head = format!(
                        "HTTP/1.1 200 OK\r\n{date_hdr}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        resp_body.len()
                    );
                    let _ = stream.write_all(head.as_bytes()).await;
                    let _ = stream.write_all(&resp_body).await;
                } else if let Some(pack_id) = target.strip_prefix("/v1/public/packs/") {
                    match method.as_str() {
                        "PUT" => {
                            if let Ok(mut map) = st.packs.lock() {
                                map.insert(pack_id.to_owned(), body);
                            }
                            let resp = format!(
                                "HTTP/1.1 201 Created\r\n{date_hdr}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            );
                            let _ = stream.write_all(resp.as_bytes()).await;
                        }
                        "GET" => {
                            if !pack_id.ends_with(".idx") {
                                st.get_pack_count.fetch_add(1, Ordering::Relaxed);
                            }
                            let found = st
                                .packs
                                .lock()
                                .ok()
                                .and_then(|map| map.get(pack_id).cloned());
                            if let Some(bytes) = found {
                                let head = format!(
                                    "HTTP/1.1 200 OK\r\n{date_hdr}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                    bytes.len()
                                );
                                let _ = stream.write_all(head.as_bytes()).await;
                                let _ = stream.write_all(&bytes).await;
                            } else {
                                let resp = format!(
                                    "HTTP/1.1 404 Not Found\r\n{date_hdr}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                );
                                let _ = stream.write_all(resp.as_bytes()).await;
                            }
                        }
                        _ => {}
                    }
                } else if let Some(wal_rest) = target.strip_prefix("/v1/public/wal/") {
                    if let Some((_writer, pack_id)) = wal_rest.split_once("/packs/")
                        && method == "PUT"
                    {
                        if let Ok(mut map) = st.packs.lock() {
                            map.insert(pack_id.to_owned(), body);
                        }
                        let resp_body =
                            encode_wal_pack_put_response([0x11u8; 16]).unwrap_or_default();
                        let head = format!(
                            "HTTP/1.1 201 Created\r\n{date_hdr}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            resp_body.len()
                        );
                        let _ = stream.write_all(head.as_bytes()).await;
                        let _ = stream.write_all(&resp_body).await;
                    } else {
                        let writer = wal_rest;
                        match method.as_str() {
                            "GET" => {
                                let (next_seq, prev_hash) = st
                                    .wal_heads
                                    .lock()
                                    .ok()
                                    .and_then(|map| map.get(writer).copied())
                                    .unwrap_or((1, GENESIS_HASH));
                                let payload =
                                    encode_wal_head(next_seq, prev_hash).unwrap_or_default();
                                let head = format!(
                                    "HTTP/1.1 200 OK\r\n{date_hdr}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                    payload.len()
                                );
                                let _ = stream.write_all(head.as_bytes()).await;
                                let _ = stream.write_all(&payload).await;
                            }
                            "POST" => {
                                if let Ok(seg) = WalSegment::decode(&body)
                                    && let Ok(sh) = segment_hash(&seg)
                                {
                                    if let Ok(mut wh) = st.wal_heads.lock() {
                                        wh.insert(writer.to_owned(), (seg.header.seq + 1, sh));
                                    }
                                    if let Ok(mut cat) = st.catalog_refs.lock() {
                                        for e in &seg.entries {
                                            let key_str =
                                                String::from_utf8_lossy(&e.key).into_owned();
                                            cat.entry(key_str).or_default().push(
                                                CatalogVariantRow {
                                                    variant_id: sh,
                                                    content_id: e.content_id,
                                                    kind: e.kind,
                                                    attested_at: e.attested_at,
                                                    metadata: e.metadata.clone(),
                                                    labels: Vec::new(),
                                                },
                                            );
                                        }
                                    }
                                }
                                let resp = format!(
                                    "HTTP/1.1 201 Created\r\n{date_hdr}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                );
                                let _ = stream.write_all(resp.as_bytes()).await;
                            }
                            _ => {}
                        }
                    }
                } else if let Some(rest) = target.strip_prefix("/v1/public/catalog/refs/") {
                    let key_encoded = rest.split('?').next().unwrap_or(rest);
                    let key_decoded = key_encoded.replace("%2F", "/").replace("%2f", "/");
                    let found = st
                        .catalog_refs
                        .lock()
                        .ok()
                        .and_then(|map| map.get(&key_decoded).cloned());
                    if let Some(rows) = found {
                        let bytes = encode_catalog_variants(&rows).unwrap_or_default();
                        let head = format!(
                            "HTTP/1.1 200 OK\r\n{date_hdr}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            bytes.len()
                        );
                        let _ = stream.write_all(head.as_bytes()).await;
                        let _ = stream.write_all(&bytes).await;
                    } else {
                        let resp = format!(
                            "HTTP/1.1 404 Not Found\r\n{date_hdr}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                    }
                } else {
                    let resp = format!(
                        "HTTP/1.1 404 Not Found\r\n{date_hdr}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                }
            });
        }
    });

    Ok((format!("http://{addr}"), state))
}

fn build_gateway_invocation(
    words: &[&str],
    args: &[&str],
    flags: &[(&str, Option<&str>)],
) -> Result<Invocation, Box<dyn std::error::Error>> {
    let command = COMMANDS
        .iter()
        .find(|cmd| cmd.words == words)
        .ok_or_else(|| format!("unknown command {words:?}"))?;
    Ok(Invocation {
        command,
        args: args.iter().map(|s| (*s).to_owned()).collect(),
        flags: flags
            .iter()
            .map(|(k, v)| ((*k).to_owned(), v.map(str::to_owned)))
            .collect(),
    })
}

#[tokio::test]
async fn gateway_pack_cache_roundtrip_serves_cached_and_fetches_missing_packs()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = TempDir::new()?;
    let (gw_url, gw_state) = spawn_mock_gateway().await?;

    let issuer_path = tmp.path().join("issuer.key");
    write_key_file(&issuer_path, &[0x55u8; 32])?;
    let token_path = tmp.path().join("gw.tok");
    let _ = run_cli_json(&[
        "token",
        "issue",
        "--subject",
        "gw-client",
        "--grant",
        "heads/*=read,commit",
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

    // Commit v1 and v2 over the HTTP gateway using cache_a.
    let cache_a_dir = tmp.path().join("cache-a");
    let opts_a = ExecOptions {
        gateway_pack_cache_dir: Some(cache_a_dir.clone()),
        gateway_known_pack_ids: Vec::new(),
    };

    let dir_v1 = tmp.path().join("gw-v1");
    write_file(&dir_v1.join("a.txt"), b"v1\n")?;
    write_file(&dir_v1.join("b.txt"), b"keep\n")?;
    let inv_c1 = build_gateway_invocation(
        &["commit"],
        &[&dir_v1.display().to_string()],
        &[
            ("store", Some(&gw_url)),
            ("ref", Some("heads/main")),
            ("token", Some(&tok_arg)),
            ("message", Some("gw v1")),
            ("json", None),
        ],
    )?;
    let c1_json: Value = serde_json::from_str(
        &execute_with_options(&inv_c1, &opts_a)
            .await
            .map_err(|e| e.message)?,
    )?;
    let c1_id = c1_json["commit"]
        .as_str()
        .ok_or("missing gw c1 id")?
        .to_owned();

    let dir_v2 = tmp.path().join("gw-v2");
    write_file(&dir_v2.join("a.txt"), b"v2\n")?;
    write_file(&dir_v2.join("b.txt"), b"keep\n")?;
    write_file(&dir_v2.join("c.txt"), b"added\n")?;
    let inv_c2 = build_gateway_invocation(
        &["commit"],
        &[&dir_v2.display().to_string()],
        &[
            ("store", Some(&gw_url)),
            ("ref", Some("heads/main")),
            ("token", Some(&tok_arg)),
            ("message", Some("gw v2")),
            ("json", None),
        ],
    )?;
    let c2_json: Value = serde_json::from_str(
        &execute_with_options(&inv_c2, &opts_a)
            .await
            .map_err(|e| e.message)?,
    )?;
    let c2_id = c2_json["commit"]
        .as_str()
        .ok_or("missing gw c2 id")?
        .to_owned();

    // Verify cache_a recorded every uploaded pack id for public domain.
    let index_text = fs::read_to_string(cache_a_dir.join("public/index.txt"))?;
    let known_ids: Vec<PackId> = index_text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(|line| {
            let spec = if line.starts_with("blake3:") {
                line.to_owned()
            } else {
                format!("blake3:{line}")
            };
            PackId::parse(&spec)
        })
        .collect::<Result<Vec<_>, _>>()?;
    assert!(
        known_ids.len() >= 4,
        "expected >=4 recorded packs, got {}",
        known_ids.len()
    );

    // Warm diff using cache_a (zero GET /packs round-trips needed!).
    let inv_diff = build_gateway_invocation(
        &["diff"],
        &[&c1_id, "heads/main"],
        &[
            ("store", Some(&gw_url)),
            ("token", Some(&tok_arg)),
            ("json", None),
        ],
    )?;
    let diff_json: Value = serde_json::from_str(
        &execute_with_options(&inv_diff, &opts_a)
            .await
            .map_err(|e| e.message)?,
    )?;
    assert_eq!(diff_json["changes"].as_array().map(Vec::len), Some(2));
    assert_eq!(gw_state.get_pack_count.load(Ordering::Relaxed), 0);

    // Cold cache_b knows only the pack digests (simulating TERRANE_GATEWAY_PACK_IDS):
    // checkout must fetch missing packs over GET /v1/public/packs/<id>, verify
    // digests, cache them locally, and materialize all files!
    let opts_b = ExecOptions {
        gateway_pack_cache_dir: Some(tmp.path().join("cache-b")),
        gateway_known_pack_ids: known_ids.clone(),
    };
    let checkout_dir = tmp.path().join("gw-checkout");
    let inv_checkout = build_gateway_invocation(
        &["checkout"],
        &["heads/main", &checkout_dir.display().to_string()],
        &[
            ("store", Some(&gw_url)),
            ("token", Some(&tok_arg)),
            ("json", None),
        ],
    )?;
    let _ = execute_with_options(&inv_checkout, &opts_b)
        .await
        .map_err(|e| e.message)?;
    assert_eq!(fs::read(checkout_dir.join("a.txt"))?, b"v2\n");
    assert_eq!(fs::read(checkout_dir.join("b.txt"))?, b"keep\n");
    assert_eq!(fs::read(checkout_dir.join("c.txt"))?, b"added\n");
    let fetches_after_cold = gw_state.get_pack_count.load(Ordering::Relaxed);
    // `checkout heads/main` needs c2's commit/tree pack plus the chunk packs for
    // `a.txt`, `b.txt`, and `c.txt` (at least 3 of the 4 packs; c1's commit pack
    // is skipped if its digest happens to sort last in `BTreeSet` order).
    assert!(
        (3..=known_ids.len()).contains(&fetches_after_cold),
        "expected 3..={} cold pack fetches, got {fetches_after_cold}",
        known_ids.len()
    );

    // `blame` walks c2 -> c1 (fetching c1's commit pack if checkout did not need
    // it), leaving all packs cached on disk so a repeat `blame` performs 0 fetches!
    let inv_blame = build_gateway_invocation(
        &["blame"],
        &["heads/main", "c.txt"],
        &[
            ("store", Some(&gw_url)),
            ("token", Some(&tok_arg)),
            ("json", None),
        ],
    )?;
    let blame_json: Value = serde_json::from_str(
        &execute_with_options(&inv_blame, &opts_b)
            .await
            .map_err(|e| e.message)?,
    )?;
    assert_eq!(blame_json["introduced"], Value::String(c2_id.clone()));
    let fetches_after_blame = gw_state.get_pack_count.load(Ordering::Relaxed);
    assert!(
        fetches_after_blame <= known_ids.len(),
        "expected <= {} total pack fetches after blame, got {fetches_after_blame}",
        known_ids.len()
    );

    let blame_json_cached: Value = serde_json::from_str(
        &execute_with_options(&inv_blame, &opts_b)
            .await
            .map_err(|e| e.message)?,
    )?;
    assert_eq!(blame_json_cached["introduced"], Value::String(c2_id));
    assert_eq!(
        gw_state.get_pack_count.load(Ordering::Relaxed),
        fetches_after_blame
    );

    Ok(())
}

fn find_terrane_bin() -> Result<String, Box<dyn std::error::Error>> {
    std::env::var("TERRANE_BIN")
        .or_else(|_| {
            option_env!("CARGO_BIN_EXE_terrane-cli")
                .map(str::to_owned)
                .ok_or(std::env::VarError::NotPresent)
        })
        .or_else(|_| {
            option_env!("CARGO_BIN_EXE_terrane")
                .map(str::to_owned)
                .ok_or(std::env::VarError::NotPresent)
        })
        .map_err(|_| "TERRANE_BIN or CARGO_BIN_EXE_terrane-cli must be set".into())
}

#[test]
fn cli_help_and_version_exit_zero() -> Result<(), Box<dyn std::error::Error>> {
    let bin = find_terrane_bin()?;

    for flag in ["--version", "-V"] {
        let out = std::process::Command::new(&bin).arg(flag).output()?;
        assert!(out.status.success(), "{flag} failed: {:?}", out.status);
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.starts_with("terrane "),
            "unexpected version: {stdout}"
        );
    }

    for flag in ["--help", "-h"] {
        let out = std::process::Command::new(&bin).arg(flag).output()?;
        assert!(out.status.success(), "{flag} failed: {:?}", out.status);
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.contains("Usage:"));
        assert!(stdout.contains("commit <DIR>"));
        assert!(stdout.contains("--store <URL>"));
    }

    let sub = std::process::Command::new(&bin)
        .args(["gc", "--help"])
        .output()?;
    assert!(sub.status.success());
    let sub_out = String::from_utf8_lossy(&sub.stdout);
    assert!(sub_out.contains("terrane gc"));
    assert!(sub_out.contains("--config <PATH>"));
    assert!(sub_out.contains("--grace <NUMBER>"));

    Ok(())
}

struct FullGatewayState {
    store_bytes: Vec<u8>,
    packs: Mutex<BTreeMap<String, Vec<u8>>>,
    pack_digests: Mutex<Vec<Digest>>,
    objects: Mutex<std::collections::BTreeSet<Digest>>,
    wal_heads: Mutex<BTreeMap<String, (u64, Digest)>>,
    catalog_refs: Mutex<BTreeMap<String, Vec<CatalogVariantRow>>>,
    list_packs_count: AtomicUsize,
    get_index_count: AtomicUsize,
    ranged_get_count: AtomicUsize,
    full_get_count: AtomicUsize,
    has_count: AtomicUsize,
    pending_polls_remaining: AtomicUsize,
    put_pack_count: AtomicUsize,
    wal_delta_pack_refs: AtomicUsize,
}

async fn spawn_full_gateway(
    initial_pending_polls: usize,
) -> Result<(String, Arc<FullGatewayState>), Box<dyn std::error::Error>> {
    use terrane_cbor::{CborValue, encode as cbor_encode};
    use terrane_core::ident::hex_decode;
    use terrane_pack::{encode_index, index_of};
    use terrane_wire::body::{decode_has_request, encode_has_response};

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let store_bytes = StoreRecord::new([0x88; 16]).encode()?;
    let state = Arc::new(FullGatewayState {
        store_bytes,
        packs: Mutex::new(BTreeMap::new()),
        pack_digests: Mutex::new(Vec::new()),
        objects: Mutex::new(std::collections::BTreeSet::new()),
        wal_heads: Mutex::new(BTreeMap::new()),
        catalog_refs: Mutex::new(BTreeMap::new()),
        list_packs_count: AtomicUsize::new(0),
        get_index_count: AtomicUsize::new(0),
        ranged_get_count: AtomicUsize::new(0),
        full_get_count: AtomicUsize::new(0),
        has_count: AtomicUsize::new(0),
        pending_polls_remaining: AtomicUsize::new(initial_pending_polls),
        put_pack_count: AtomicUsize::new(0),
        wal_delta_pack_refs: AtomicUsize::new(0),
    });
    let server_state = Arc::clone(&state);

    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let st = Arc::clone(&server_state);
            tokio::spawn(async move {
                let mut raw = Vec::new();
                let mut tmp = [0u8; 4096];
                let header_end;
                loop {
                    let Ok(n) = stream.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    raw.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        header_end = pos + 4;
                        break;
                    }
                }

                let header_text = String::from_utf8_lossy(&raw[..header_end]).into_owned();
                let mut lines = header_text.lines();
                let Some(req_line) = lines.next() else {
                    return;
                };
                let mut parts = req_line.split_whitespace();
                let method = parts.next().unwrap_or("").to_owned();
                let target = parts.next().unwrap_or("").to_owned();

                let mut content_len = 0usize;
                let mut range_hdr: Option<String> = None;
                for line in lines {
                    if let Some((k, v)) = line.split_once(':') {
                        if k.eq_ignore_ascii_case("content-length") {
                            content_len = v.trim().parse::<usize>().unwrap_or(0);
                        } else if k.eq_ignore_ascii_case("range") {
                            range_hdr = Some(v.trim().to_owned());
                        }
                    }
                }

                while raw.len() < header_end + content_len {
                    let Ok(n) = stream.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        break;
                    }
                    raw.extend_from_slice(&tmp[..n]);
                }
                let body = raw[header_end..raw.len().min(header_end + content_len)].to_vec();

                let date_hdr = "Date: Thu, 01 Jan 2026 00:00:00 GMT";
                if target == "/v1/store" && method == "GET" {
                    let head = format!(
                        "HTTP/1.1 200 OK\r\n{date_hdr}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        st.store_bytes.len()
                    );
                    let _ = stream.write_all(head.as_bytes()).await;
                    let _ = stream.write_all(&st.store_bytes).await;
                } else if target == "/v1/public/has" && method == "POST" {
                    st.has_count.fetch_add(1, Ordering::Relaxed);
                    let requested = decode_has_request(&body).unwrap_or_default();
                    let bits: Vec<bool> = {
                        let objs = st.objects.lock().ok();
                        requested
                            .iter()
                            .map(|raw_id| {
                                Digest::try_from(raw_id.as_slice()).ok().is_some_and(|d| {
                                    objs.as_ref().is_some_and(|set| set.contains(&d))
                                })
                            })
                            .collect()
                    };
                    let resp_body = encode_has_response(&bits).unwrap_or_default();
                    let head = format!(
                        "HTTP/1.1 200 OK\r\n{date_hdr}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        resp_body.len()
                    );
                    let _ = stream.write_all(head.as_bytes()).await;
                    let _ = stream.write_all(&resp_body).await;
                } else if target == "/v1/public/packs" && method == "GET" {
                    st.list_packs_count.fetch_add(1, Ordering::Relaxed);
                    let items: Vec<CborValue> = st
                        .pack_digests
                        .lock()
                        .ok()
                        .map(|list| {
                            list.iter()
                                .map(|d| CborValue::Bytes(d.as_bytes().to_vec()))
                                .collect()
                        })
                        .unwrap_or_default();
                    let payload = cbor_encode(&CborValue::Array(items)).unwrap_or_default();
                    let head = format!(
                        "HTTP/1.1 200 OK\r\n{date_hdr}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        payload.len()
                    );
                    let _ = stream.write_all(head.as_bytes()).await;
                    let _ = stream.write_all(&payload).await;
                } else if let Some(pack_id) = target.strip_prefix("/v1/public/packs/") {
                    match method.as_str() {
                        "PUT" => {
                            let idx = st.put_pack_count.fetch_add(1, Ordering::Relaxed);
                            if let Ok(parsed_idx) = index_of(&body)
                                && let Ok(mut objs) = st.objects.lock()
                            {
                                for row in &parsed_idx.rows {
                                    objs.insert(row.id);
                                }
                            }
                            if let Ok(mut map) = st.packs.lock() {
                                map.insert(pack_id.to_owned(), body);
                            }
                            let hex_part = pack_id.strip_prefix("blake3:").unwrap_or(pack_id);
                            if let Ok(raw_hex) = hex_decode(hex_part)
                                && let Ok(digest) = Digest::try_from(raw_hex.as_slice())
                                && let Ok(mut list) = st.pack_digests.lock()
                                && !list.contains(&digest)
                            {
                                list.push(digest);
                            }
                            // Return 202 Accepted (Pending) on the first pack upload.
                            let status = if idx == 0 && initial_pending_polls > 0 {
                                "202 Accepted"
                            } else {
                                "201 Created"
                            };
                            let resp = format!(
                                "HTTP/1.1 {status}\r\n{date_hdr}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            );
                            let _ = stream.write_all(resp.as_bytes()).await;
                        }
                        "GET" => {
                            if let Some(stem) = pack_id.strip_suffix(".idx") {
                                st.get_index_count.fetch_add(1, Ordering::Relaxed);
                                let found =
                                    st.packs.lock().ok().and_then(|map| map.get(stem).cloned());
                                if let Some(pack_bytes) = found
                                    && let Ok(idx) = index_of(&pack_bytes)
                                    && let Ok(idx_bytes) = encode_index(&idx)
                                {
                                    let head = format!(
                                        "HTTP/1.1 200 OK\r\n{date_hdr}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                        idx_bytes.len()
                                    );
                                    let _ = stream.write_all(head.as_bytes()).await;
                                    let _ = stream.write_all(&idx_bytes).await;
                                } else {
                                    let resp = format!(
                                        "HTTP/1.1 404 Not Found\r\n{date_hdr}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                    );
                                    let _ = stream.write_all(resp.as_bytes()).await;
                                }
                            } else {
                                let found = st
                                    .packs
                                    .lock()
                                    .ok()
                                    .and_then(|map| map.get(pack_id).cloned());
                                if let Some(bytes) = found {
                                    if let Some(rh) = range_hdr.as_deref()
                                        && let Some(spec) = rh.strip_prefix("bytes=")
                                        && let Some((s, e)) = spec.split_once('-')
                                        && let (Ok(start), Ok(end)) =
                                            (s.parse::<usize>(), e.parse::<usize>())
                                        && end < bytes.len()
                                        && start <= end
                                    {
                                        st.ranged_get_count.fetch_add(1, Ordering::Relaxed);
                                        let slice = &bytes[start..=end];
                                        let head = format!(
                                            "HTTP/1.1 206 Partial Content\r\n{date_hdr}\r\nContent-Range: bytes {start}-{end}/{}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                            bytes.len(),
                                            slice.len()
                                        );
                                        let _ = stream.write_all(head.as_bytes()).await;
                                        let _ = stream.write_all(slice).await;
                                    } else {
                                        st.full_get_count.fetch_add(1, Ordering::Relaxed);
                                        let head = format!(
                                            "HTTP/1.1 200 OK\r\n{date_hdr}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                            bytes.len()
                                        );
                                        let _ = stream.write_all(head.as_bytes()).await;
                                        let _ = stream.write_all(&bytes).await;
                                    }
                                } else {
                                    let resp = format!(
                                        "HTTP/1.1 404 Not Found\r\n{date_hdr}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                    );
                                    let _ = stream.write_all(resp.as_bytes()).await;
                                }
                            }
                        }
                        _ => {}
                    }
                } else if let Some(wal_rest) = target.strip_prefix("/v1/public/wal/") {
                    if let Some((_writer, pack_id)) = wal_rest.split_once("/packs/")
                        && method == "PUT"
                    {
                        let still_pending = st
                            .pending_polls_remaining
                            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |cur| {
                                if cur > 0 { Some(cur - 1) } else { None }
                            })
                            .is_ok();
                        if still_pending {
                            let resp = format!(
                                "HTTP/1.1 202 Accepted\r\n{date_hdr}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            );
                            let _ = stream.write_all(resp.as_bytes()).await;
                        } else {
                            let seq_nonce = st.put_pack_count.fetch_add(1, Ordering::Relaxed) + 1;
                            if let Ok(parsed_idx) = index_of(&body)
                                && let Ok(mut objs) = st.objects.lock()
                            {
                                for row in &parsed_idx.rows {
                                    objs.insert(row.id);
                                }
                            }
                            if let Ok(mut map) = st.packs.lock() {
                                map.insert(pack_id.to_owned(), body);
                            }
                            let hex_part = pack_id.strip_prefix("blake3:").unwrap_or(pack_id);
                            if let Ok(raw_hex) = hex_decode(hex_part)
                                && let Ok(digest) = Digest::try_from(raw_hex.as_slice())
                                && let Ok(mut list) = st.pack_digests.lock()
                                && !list.contains(&digest)
                            {
                                list.push(digest);
                            }
                            let mut nonce = [0u8; 16];
                            nonce[..8].copy_from_slice(&(seq_nonce as u64).to_le_bytes());
                            let resp_body = encode_wal_pack_put_response(nonce).unwrap_or_default();
                            let head = format!(
                                "HTTP/1.1 201 Created\r\n{date_hdr}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                resp_body.len()
                            );
                            let _ = stream.write_all(head.as_bytes()).await;
                            let _ = stream.write_all(&resp_body).await;
                        }
                    } else {
                        let writer = wal_rest;
                        match method.as_str() {
                            "GET" => {
                                let (next_seq, prev_hash) = st
                                    .wal_heads
                                    .lock()
                                    .ok()
                                    .and_then(|map| map.get(writer).copied())
                                    .unwrap_or((1, GENESIS_HASH));
                                let payload =
                                    encode_wal_head(next_seq, prev_hash).unwrap_or_default();
                                let head = format!(
                                    "HTTP/1.1 200 OK\r\n{date_hdr}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                    payload.len()
                                );
                                let _ = stream.write_all(head.as_bytes()).await;
                                let _ = stream.write_all(&payload).await;
                            }
                            "POST" => {
                                if let Ok(seg) = WalSegment::decode(&body)
                                    && let Ok(sh) = segment_hash(&seg)
                                {
                                    st.wal_delta_pack_refs
                                        .fetch_add(seg.header.delta_packs.len(), Ordering::Relaxed);
                                    if let Ok(mut wh) = st.wal_heads.lock() {
                                        wh.insert(writer.to_owned(), (seg.header.seq + 1, sh));
                                    }
                                    if let Ok(mut cat) = st.catalog_refs.lock() {
                                        for e in &seg.entries {
                                            let key_str =
                                                String::from_utf8_lossy(&e.key).into_owned();
                                            cat.entry(key_str).or_default().push(
                                                CatalogVariantRow {
                                                    variant_id: sh,
                                                    content_id: e.content_id,
                                                    kind: e.kind,
                                                    attested_at: e.attested_at,
                                                    metadata: e.metadata.clone(),
                                                    labels: Vec::new(),
                                                },
                                            );
                                        }
                                    }
                                }
                                let resp = format!(
                                    "HTTP/1.1 201 Created\r\n{date_hdr}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                );
                                let _ = stream.write_all(resp.as_bytes()).await;
                            }
                            _ => {}
                        }
                    }
                } else if let Some(rest) = target.strip_prefix("/v1/public/catalog/refs/") {
                    let key_encoded = rest.split('?').next().unwrap_or(rest);
                    let key_decoded = key_encoded.replace("%2F", "/").replace("%2f", "/");
                    let found = st
                        .catalog_refs
                        .lock()
                        .ok()
                        .and_then(|map| map.get(&key_decoded).cloned());
                    if let Some(rows) = found {
                        let bytes = encode_catalog_variants(&rows).unwrap_or_default();
                        let head = format!(
                            "HTTP/1.1 200 OK\r\n{date_hdr}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            bytes.len()
                        );
                        let _ = stream.write_all(head.as_bytes()).await;
                        let _ = stream.write_all(&bytes).await;
                    } else {
                        let resp = format!(
                            "HTTP/1.1 404 Not Found\r\n{date_hdr}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                    }
                } else {
                    let resp = format!(
                        "HTTP/1.1 404 Not Found\r\n{date_hdr}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                }
            });
        }
    });

    Ok((format!("http://{addr}"), state))
}

#[tokio::test]
async fn gateway_dynamic_discovery_ranged_reads_has_dedup_and_pending_poll()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = TempDir::new()?;
    // First pack upload returns 202 Pending and becomes resolvable after 1 poll.
    let (gw_url, gw_state) = spawn_full_gateway(1).await?;

    let issuer_path = tmp.path().join("issuer.key");
    write_key_file(&issuer_path, &[0x66u8; 32])?;
    let token_path = tmp.path().join("gw.tok");
    let _ = run_cli_json(&[
        "token",
        "issue",
        "--subject",
        "gw-ranged",
        "--grant",
        "heads/*=read,commit",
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

    let writer_opts = ExecOptions {
        gateway_pack_cache_dir: Some(tmp.path().join("writer-cache")),
        gateway_known_pack_ids: Vec::new(),
    };

    // Commit v1 with compressible payload (exercises Zstd + 202 Pending retry).
    let dir_v1 = tmp.path().join("v1");
    let repeated = b"terrane-compressible-line-0123456789\n".repeat(40);
    write_file(&dir_v1.join("big.txt"), &repeated)?;
    write_file(&dir_v1.join("shared.txt"), b"unchanged-content\n")?;
    let inv_c1 = build_gateway_invocation(
        &["commit"],
        &[&dir_v1.display().to_string()],
        &[
            ("store", Some(&gw_url)),
            ("ref", Some("heads/main")),
            ("token", Some(&tok_arg)),
            ("message", Some("v1")),
            ("json", None),
        ],
    )?;
    let _ = execute_with_options(&inv_c1, &writer_opts)
        .await
        .map_err(|e| e.message)?;

    // Commit v2 reusing the exact same files -> `Has` dedup skips all data chunks!
    let puts_after_v1 = gw_state.put_pack_count.load(Ordering::Relaxed);
    let inv_c2 = build_gateway_invocation(
        &["commit"],
        &[&dir_v1.display().to_string()],
        &[
            ("store", Some(&gw_url)),
            ("ref", Some("heads/main")),
            ("token", Some(&tok_arg)),
            ("message", Some("v2 same tree")),
            ("json", None),
        ],
    )?;
    let _ = execute_with_options(&inv_c2, &writer_opts)
        .await
        .map_err(|e| e.message)?;
    // Only 1 metadata pack (new commit object) was uploaded — zero redundant data packs!
    assert_eq!(
        gw_state.put_pack_count.load(Ordering::Relaxed) - puts_after_v1,
        1
    );
    assert!(gw_state.has_count.load(Ordering::Relaxed) >= 3);
    assert!(
        gw_state.wal_delta_pack_refs.load(Ordering::Relaxed) >= 3,
        "WAL segments must populate delta_packs with uploaded pack refs"
    );

    // Brand-new cold client with ZERO `TERRANE_GATEWAY_PACK_IDS` discovers
    // packs dynamically via `GET /v1/public/packs`, reads `.idx` + ranged 206
    // frames, and NEVER performs a full-pack GET!
    let cold_opts = ExecOptions {
        gateway_pack_cache_dir: Some(tmp.path().join("fresh-cold-cache")),
        gateway_known_pack_ids: Vec::new(),
    };
    let out_dir = tmp.path().join("cold-checkout");
    let inv_checkout = build_gateway_invocation(
        &["checkout"],
        &["heads/main", &out_dir.display().to_string()],
        &[
            ("store", Some(&gw_url)),
            ("token", Some(&tok_arg)),
            ("json", None),
        ],
    )?;
    let _ = execute_with_options(&inv_checkout, &cold_opts)
        .await
        .map_err(|e| e.message)?;
    assert_eq!(fs::read(out_dir.join("big.txt"))?, repeated);
    assert_eq!(
        fs::read(out_dir.join("shared.txt"))?,
        b"unchanged-content\n"
    );
    assert!(gw_state.list_packs_count.load(Ordering::Relaxed) >= 1);
    assert!(gw_state.get_index_count.load(Ordering::Relaxed) >= 1);
    assert!(gw_state.ranged_get_count.load(Ordering::Relaxed) >= 1);
    assert_eq!(
        gw_state.full_get_count.load(Ordering::Relaxed),
        0,
        "ranged gateway client must not fall back to full-pack GET when .idx + 206 Range work"
    );

    Ok(())
}

#[tokio::test]
async fn sync_and_promote_enforce_tag_immutability_fast_forward_recalls_and_closure()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = TempDir::new()?;
    let src_dir = tmp.path().join("src-store");
    let dst_dir = tmp.path().join("dst-store");
    let src_url = format!("file://{}", src_dir.display());
    let dst_url = format!("file://{}", dst_dir.display());

    let _ = run_cli_json(&["init", "--store", &src_url, "--json"]).await?;
    let _ = run_cli_json(&["init", "--store", &dst_url, "--json"]).await?;

    let issuer_path = tmp.path().join("issuer.key");
    write_key_file(&issuer_path, &[0x91u8; 32])?;
    let tok_a_path = tmp.path().join("tok-a.cbor");
    let tok_a_json = run_cli_json(&[
        "token",
        "issue",
        "--subject",
        "writer-a",
        "--grant",
        "heads/*=read,commit,fork,admin",
        "--grant",
        "tags/*=read,commit,tag",
        "--expires",
        "4000000000",
        "--key",
        &issuer_path.display().to_string(),
        "--output",
        &tok_a_path.display().to_string(),
        "--json",
    ])
    .await?;
    let tok_a_id = tok_a_json["id"]
        .as_str()
        .ok_or("missing tok_a id")?
        .to_owned();
    let tok_a = tok_a_path.display().to_string();

    // Commit v1 on heads/main and an unrelated secret commit on heads/secret in src.
    let w1 = tmp.path().join("w1");
    write_file(&w1.join("pub.txt"), b"public-v1\n")?;
    let c1 = run_cli_json(&[
        "commit",
        &w1.display().to_string(),
        "--store",
        &src_url,
        "--ref",
        "heads/main",
        "--token",
        &tok_a,
        "--json",
    ])
    .await?;
    let c1_id = c1["commit"].as_str().ok_or("missing c1")?.to_owned();

    let w_secret = tmp.path().join("w-secret");
    write_file(&w_secret.join("secret.txt"), b"top-secret-unrelated-blob\n")?;
    let c_secret = run_cli_json(&[
        "commit",
        &w_secret.display().to_string(),
        "--store",
        &src_url,
        "--ref",
        "heads/secret",
        "--token",
        &tok_a,
        "--json",
    ])
    .await?;
    let c_secret_id = c_secret["commit"]
        .as_str()
        .ok_or("missing secret")?
        .to_owned();

    // Push ONLY heads/main -> dst. Verify closure scoping: c_secret must NOT exist on dst!
    let _ = run_cli_json(&[
        "push",
        &dst_url,
        "heads/main",
        "--store",
        &src_url,
        "--token",
        &tok_a,
        "--json",
    ])
    .await?;
    let secret_on_dst = run_cli_json(&[
        "checkout",
        &c_secret_id,
        &tmp.path().join("no-secret").display().to_string(),
        "--store",
        &dst_url,
        "--json",
    ])
    .await;
    assert!(
        secret_on_dst.is_err(),
        "closure-scoped push of heads/main must not leak unrelated heads/secret commit"
    );

    // 1. Tag immutability on push: tag v1 -> c1 on dst, tag v1 -> c_secret on src, push tags/v1 -> Conflict!
    let _ = run_cli_json(&[
        "tag", "v1", &c1_id, "--store", &dst_url, "--token", &tok_a, "--json",
    ])
    .await?;
    let _ = run_cli_json(&[
        "tag",
        "v1",
        &c_secret_id,
        "--store",
        &src_url,
        "--token",
        &tok_a,
        "--json",
    ])
    .await?;
    let tag_push_inv = parse(&[
        "push".to_owned(),
        dst_url.clone(),
        "tags/v1".to_owned(),
        "--store".to_owned(),
        src_url.clone(),
        "--token".to_owned(),
        tok_a.clone(),
    ])
    .map_err(|e| format!("{e:?}"))?;
    let tag_err = execute(&tag_push_inv)
        .await
        .err()
        .ok_or("expected Conflict pushing conflicting tag")?;
    assert_eq!(tag_err.failure, Failure::Conflict);

    // 2. Non-fast-forward branch push -> Conflict!
    let w_div = tmp.path().join("w-div");
    write_file(&w_div.join("div.txt"), b"diverged-on-dst\n")?;
    let _ = run_cli_json(&[
        "commit",
        &w_div.display().to_string(),
        "--store",
        &dst_url,
        "--ref",
        "heads/main",
        "--token",
        &tok_a,
        "--json",
    ])
    .await?;
    let w_src2 = tmp.path().join("w-src2");
    write_file(&w_src2.join("src2.txt"), b"diverged-on-src\n")?;
    let _ = run_cli_json(&[
        "commit",
        &w_src2.display().to_string(),
        "--store",
        &src_url,
        "--ref",
        "heads/main",
        "--token",
        &tok_a,
        "--json",
    ])
    .await?;
    let ff_push_inv = parse(&[
        "push".to_owned(),
        dst_url.clone(),
        "heads/main".to_owned(),
        "--store".to_owned(),
        src_url.clone(),
        "--token".to_owned(),
        tok_a.clone(),
    ])
    .map_err(|e| format!("{e:?}"))?;
    let ff_err = execute(&ff_push_inv)
        .await
        .err()
        .ok_or("expected Conflict on non-fast-forward push")?;
    assert_eq!(ff_err.failure, Failure::Conflict);

    // 3. Promote parent ancestry check: promote unrelated private commit onto
    //    existing public heads/main -> Conflict!
    let _ = run_cli_json(&[
        "commit",
        &w_secret.display().to_string(),
        "--store",
        &src_url,
        "--domain",
        "team-z",
        "--ref",
        "heads/main",
        "--token",
        &tok_a,
        "--json",
    ])
    .await?;
    let promote_div_inv = parse(&[
        "promote".to_owned(),
        "heads/main".to_owned(),
        "--domain".to_owned(),
        "team-z".to_owned(),
        "--into".to_owned(),
        "public".to_owned(),
        "--target".to_owned(),
        "heads/main".to_owned(),
        "--store".to_owned(),
        src_url.clone(),
        "--token".to_owned(),
        tok_a.clone(),
    ])
    .map_err(|e| format!("{e:?}"))?;
    let promote_div_err = execute(&promote_div_inv)
        .await
        .err()
        .ok_or("expected Conflict on non-fast-forward promote")?;
    assert_eq!(promote_div_err.failure, Failure::Conflict);

    // 4. TokenId recall enforcement on BOTH push and promote -> Refused!
    // Create a second non-recalled writer token `tok_b` that builds a child
    // commit on top of `heads/secret` (authored by `tok_a`), then recall
    // `tok_a`: the ref binding itself is by `tok_b`, so closure-level TokenId
    // recall checking MUST reject both `push heads/secret` and `promote <cid>`!
    let tok_b_path = tmp.path().join("tok-b.cbor");
    let _ = run_cli_json(&[
        "token",
        "issue",
        "--subject",
        "writer-b",
        "--grant",
        "heads/*=read,commit,fork,admin",
        "--expires",
        "4000000000",
        "--key",
        &issuer_path.display().to_string(),
        "--output",
        &tok_b_path.display().to_string(),
        "--json",
    ])
    .await?;
    let tok_b = tok_b_path.display().to_string();

    let w_secret_child = tmp.path().join("w-secret-child");
    write_file(&w_secret_child.join("secret.txt"), b"child-of-tok-a\n")?;
    let c_secret_child = run_cli_json(&[
        "commit",
        &w_secret_child.display().to_string(),
        "--store",
        &src_url,
        "--ref",
        "heads/secret",
        "--token",
        &tok_b,
        "--json",
    ])
    .await?;
    let c_secret_child_id = c_secret_child["commit"]
        .as_str()
        .ok_or("missing child commit")?
        .to_owned();

    let _ = run_cli_json(&[
        "recall",
        "token",
        &tok_a_id,
        "--root-token",
        &tok_a,
        "--global",
        "--store",
        &src_url,
        "--json",
    ])
    .await?;
    let push_recalled_inv = parse(&[
        "push".to_owned(),
        dst_url.clone(),
        "heads/secret".to_owned(),
        "--store".to_owned(),
        src_url.clone(),
        "--token".to_owned(),
        tok_b.clone(),
    ])
    .map_err(|e| format!("{e:?}"))?;
    let push_recalled_err = execute(&push_recalled_inv)
        .await
        .err()
        .ok_or("expected Refused pushing commit closure containing recalled token")?;
    assert_eq!(push_recalled_err.failure, Failure::Refused);

    let promote_recalled_inv = parse(&[
        "promote".to_owned(),
        c_secret_child_id,
        "--domain".to_owned(),
        "public".to_owned(),
        "--into".to_owned(),
        "team-z".to_owned(),
        "--target".to_owned(),
        "heads/fresh-target".to_owned(),
        "--store".to_owned(),
        src_url.clone(),
        "--token".to_owned(),
        tok_b,
    ])
    .map_err(|e| format!("{e:?}"))?;
    let promote_recalled_err = execute(&promote_recalled_inv)
        .await
        .err()
        .ok_or("expected Refused promoting commit closure containing recalled token")?;
    assert_eq!(promote_recalled_err.failure, Failure::Refused);

    Ok(())
}

#[tokio::test]
async fn gc_accepts_config_file_and_timing_overrides() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = TempDir::new()?;
    let store_dir = tmp.path().join("store");
    let store_url = format!("file://{}", store_dir.display());
    let _ = run_cli_json(&["init", "--store", &store_url, "--json"]).await?;

    let cfg_path = tmp.path().join("config.toml");
    fs::write(
        &cfg_path,
        format!(
            r#"
issuers = ["79b5562e8fe654f94078b112e8a98ba7901f853ae695bed7e0e3910bad049664"]

[[tiers]]
kind = "directory"
location = "{store_url}"
home = true

[timing]
writerTtl = 120
readerTtl = 120
listLag = 60
grace = 600
variantTtl = 86400

[gc]
holder = "cli-gc-test"
leaseTerm = 180
leaseMargin = 20
sweepSeconds = 60
"#
        ),
    )?;

    // Run `gc` deriving --store, issuer keys, and timing from --config + CLI override.
    let gc_ok = run_cli_json(&[
        "gc",
        "--config",
        &cfg_path.display().to_string(),
        "--grace",
        "900",
        "--dry-run",
        "--json",
    ])
    .await?;
    assert_eq!(gc_ok["dryRun"], Value::Bool(true));

    // Invalid timing override (grace <= writer_ttl + 2 * list_lag) fails closed with Usage!
    let bad_inv = parse(&[
        "gc".to_owned(),
        "--store".to_owned(),
        store_url,
        "--writer-ttl".to_owned(),
        "5000".to_owned(),
        "--grace".to_owned(),
        "100".to_owned(),
        "--dry-run".to_owned(),
    ])
    .map_err(|e| format!("{e:?}"))?;
    let bad_err = execute(&bad_inv)
        .await
        .err()
        .ok_or("expected Usage error for invalid gc timing")?;
    assert_eq!(bad_err.failure, Failure::Usage);

    Ok(())
}

#[tokio::test]
async fn direct_mode_enforces_snapshot_signature_verification()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = TempDir::new()?;
    let store_dir = tmp.path().join("store");
    let store_url = format!("file://{}", store_dir.display());
    let _ = run_cli_json(&["init", "--store", &store_url, "--json"]).await?;

    let issuer_seed = [0xA1u8; 32];
    let issuer_path = tmp.path().join("issuer.key");
    write_key_file(&issuer_path, &issuer_seed)?;
    let token_path = tmp.path().join("tok.cbor");
    let _ = run_cli_json(&[
        "token",
        "issue",
        "--subject",
        "alice",
        "--grant",
        "heads/*=read,commit",
        "--grant",
        "wal/alice=commit",
        "--claim",
        "writer_id=alice",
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

    let work = tmp.path().join("work");
    write_file(&work.join("f.txt"), b"verified-content\n")?;
    let c1 = run_cli_json(&[
        "commit",
        &work.display().to_string(),
        "--store",
        &store_url,
        "--ref",
        "heads/main",
        "--token",
        &tok_arg,
        "--json",
    ])
    .await?;
    let c1_id = c1["commit"].as_str().ok_or("missing commit")?.to_owned();

    let snap_seed = [0xB1u8; 32];
    let ts_seed = [0xB2u8; 32];
    let snap_path = tmp.path().join("snap.key");
    let ts_path = tmp.path().join("ts.key");
    write_key_file(&snap_path, &snap_seed)?;
    write_key_file(&ts_path, &ts_seed)?;

    let issuer_pub = hex_encode(
        SigningKey::from_bytes(&issuer_seed)
            .verifying_key()
            .as_bytes(),
    );
    let snap_pub = hex_encode(
        SigningKey::from_bytes(&snap_seed)
            .verifying_key()
            .as_bytes(),
    );
    let ts_pub = hex_encode(SigningKey::from_bytes(&ts_seed).verifying_key().as_bytes());
    let wrong_snap_pub = hex_encode(
        SigningKey::from_bytes(&[0xEEu8; 32])
            .verifying_key()
            .as_bytes(),
    );

    let bin = find_terrane_bin()?;
    let compact_out = std::process::Command::new(&bin)
        .args(["compact", "--store", &store_url, "--json"])
        .env("TERRANE_SNAPSHOT_KEY_FILE", &snap_path)
        .env("TERRANE_TS_KEY_FILE", &ts_path)
        .env("TERRANE_ISSUER_KEYS", &issuer_pub)
        .output()?;
    assert!(
        compact_out.status.success(),
        "compact failed: {}",
        String::from_utf8_lossy(&compact_out.stderr)
    );

    // Status with matching Snapshot/Timestamp/Issuer keys succeeds and resolves c1.
    let ok_status = std::process::Command::new(&bin)
        .args([
            "status",
            "--store",
            &store_url,
            "--ref",
            "heads/main",
            "--json",
        ])
        .env("TERRANE_SNAPSHOT_KEYS", &snap_pub)
        .env("TERRANE_TS_KEYS", &ts_pub)
        .env("TERRANE_ISSUER_KEYS", &issuer_pub)
        .output()?;
    assert!(
        ok_status.status.success(),
        "verified status failed: {}",
        String::from_utf8_lossy(&ok_status.stderr)
    );
    let parsed: Value = serde_json::from_slice(&ok_status.stdout)?;
    assert_eq!(parsed["target"], Value::String(c1_id));

    // Status with an untrusted Snapshot key MUST fail closed (cannot accept unverified manifest).
    let bad_status = std::process::Command::new(&bin)
        .args([
            "status",
            "--store",
            &store_url,
            "--ref",
            "heads/main",
            "--json",
        ])
        .env("TERRANE_SNAPSHOT_KEYS", &wrong_snap_pub)
        .env("TERRANE_TS_KEYS", &ts_pub)
        .env("TERRANE_ISSUER_KEYS", &issuer_pub)
        .output()?;
    assert!(
        !bad_status.status.success(),
        "direct mode must fail closed when Snapshot signature fails verification against TERRANE_SNAPSHOT_KEYS"
    );

    Ok(())
}
