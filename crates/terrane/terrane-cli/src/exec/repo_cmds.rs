//! Repository initialization, status, checkout, ref mutation, promotion,
//! provenance endorsement/recall, and DR restore command implementations for
//! `terrane`: `init`, `status`, `commit`, `checkout`, `fork`, `merge`, `fold`,
//! `tag`, `delete`, `promote`, `endorse`, `recall *`, and `restore`.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use bytes::Bytes;
use ed25519_dalek::SigningKey;
use serde_json::json;
use terrane_catalog::provenance::{DigestTarget, Endorsement};
use terrane_catalog::recall::{RecallEntry, RecallTarget};
use terrane_checkout::{ingest_root, scan_directory};
use terrane_core::algebra::{MergePolicy, merge as merge_trees};
use terrane_core::base::Kind;
use terrane_core::history::MergeBaseResult;
use terrane_core::ident::{format_digest, hex_encode};
use terrane_core::refs::{REFS_NAMESPACE, RefName, RefOp, RefSpace};
use terrane_core::tree::Node;
use terrane_format::commit::{Ed25519StrictScheme, SignatureScheme};
use terrane_format::domain::Domain;
use terrane_format::keys::{CatalogKey, StoreKey};
use terrane_format::manifest::store_file;
use terrane_format::records::{
    RawRestoreRequest, RestoreTargets, StoreRecord, restore_raw_plan_from,
};
use terrane_jobs::pack_cache::GatewayPackCache;
use terrane_pack::{PackBody, PackCodec};
use terrane_store::clock::{Clock, NonceSource, OsNonceSource, SystemClock};
use terrane_store::model::{CreateOutcome, OpenMode, SwapOutcome};
use terrane_store::probe::probe_store;

use super::keys::read_key_seed;
use super::mount::{
    read_writable_mount_state, resolve_mountpoint_for_lookup, scan_writable_overlay_tree,
    writable_mount_state_dir, write_writable_mount_state,
};
use super::store::{
    AuthCreds, StoreHandle, build_signed_commit, check_closure_recalls, resolve_rev_commit,
    resolve_rev_commit_with_loader,
};
use super::{
    CliError, render_path_bytes, require_store_raw, selected_domain, selected_ref,
    selected_selector,
};
use crate::parser::{
    Failure, Invocation, Rev, parse_claim, parse_commit, parse_digest, parse_domain, parse_number,
    parse_policy, parse_ref, parse_rev, parse_store_url, parse_view,
};
use crate::token_bundle::read_token_bundle;

pub(super) async fn cmd_init(
    inv: &Invocation,
    pack_cache: &GatewayPackCache,
) -> Result<String, CliError> {
    let raw_url = require_store_raw(inv)?;
    let creds = AuthCreds::from_invocation(inv)?;
    let handle = StoreHandle::open(raw_url, &creds, pack_cache).await?;
    let store = handle.require_direct("init")?;

    let probe_nonce = OsNonceSource
        .next_nonce()
        .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?;
    let mode = probe_store(&store, probe_nonce)
        .await
        .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?;
    if mode != OpenMode::ReadWrite {
        return Err(CliError::new(
            Failure::Unavailable,
            "conditional-write startup probe failed",
        ));
    }

    let fresh = StoreRecord::new(
        OsNonceSource
            .next_nonce()
            .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?,
    );
    let encoded = fresh
        .encode()
        .map_err(|err| CliError::new(Failure::Corrupt, err.to_string()))?;
    let store_key = StoreKey::Store
        .render()
        .map_err(|err| CliError::new(Failure::Corrupt, err.to_string()))?;

    match store
        .create(&store_key, Bytes::from(encoded))
        .await
        .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?
    {
        CreateOutcome::Created { .. } => {
            if inv.has_flag("json") {
                Ok(json!({
                    "initialized": true,
                    "store": raw_url,
                    "uuid": hex_encode(&fresh.uuid),
                    "catalogId": hex_encode(&fresh.catalog_id()),
                })
                .to_string())
            } else {
                Ok(format!(
                    "initialized store {raw_url} (uuid={})",
                    hex_encode(&fresh.uuid)
                ))
            }
        }
        CreateOutcome::Taken => Err(CliError::new(
            Failure::Refused,
            "store already initialized (STORE exists)",
        )),
    }
}

pub(super) async fn cmd_status(
    inv: &Invocation,
    pack_cache: &GatewayPackCache,
) -> Result<String, CliError> {
    let raw_url = require_store_raw(inv)?;
    let domain = selected_domain(inv)?;
    let ref_name = selected_ref(inv)?;
    let selector = selected_selector(inv)?;
    let domain_text = domain
        .render()
        .map_err(|err| CliError::new(Failure::Usage, err.to_string()))?;
    let creds = AuthCreds::from_invocation(inv)?;
    let store = StoreHandle::open(raw_url, &creds, pack_cache).await?;

    let heads = store
        .resolve_ref_heads(&domain, &ref_name, selector.as_ref())
        .await?;
    let manifest_opt = store
        .get_catalog_manifest(&domain, selector.as_ref())
        .await?;

    if inv.has_flag("json") {
        let heads_json: Vec<String> = heads.iter().map(format_digest).collect();
        let target = heads.first().map(format_digest);
        let manifest_json = manifest_opt.as_ref().map(|m| {
            json!({
                "epoch": m.epoch,
                "seq": m.seq,
                "hotcacheDigest": format_digest(&m.hotcache_digest),
                "snapshotSeq": m.snapshot_seq,
                "timestampNow": m.timestamp_now,
            })
        });
        Ok(json!({
            "store": raw_url,
            "domain": domain_text,
            "ref": ref_name.render(),
            "target": target,
            "heads": heads_json,
            "manifest": manifest_json,
        })
        .to_string())
    } else {
        let mut out = format!(
            "store: {raw_url}\ndomain: {domain_text}\nref: {}\n",
            ref_name.render()
        );
        if heads.is_empty() {
            out.push_str("heads: absent\n");
        } else {
            let rendered: Vec<String> = heads.iter().map(format_digest).collect();
            out.push_str(&format!("heads: {}\n", rendered.join(", ")));
        }
        if let Some(m) = manifest_opt {
            out.push_str(&format!(
                "manifest: epoch={} seq={} snapshot_seq={}",
                m.epoch, m.seq, m.snapshot_seq
            ));
        } else {
            out.push_str("manifest: absent");
        }
        Ok(out)
    }
}

pub(super) async fn cmd_commit(
    inv: &Invocation,
    pack_cache: &GatewayPackCache,
) -> Result<String, CliError> {
    let dir_arg = inv
        .args
        .first()
        .ok_or_else(|| CliError::new(Failure::Usage, "missing directory argument"))?;
    let dir_path = Path::new(dir_arg);
    let canonical_dir = resolve_mountpoint_for_lookup(dir_path);
    let state_dir = writable_mount_state_dir(&canonical_dir);
    let state_path = state_dir.join("state.json");
    let overlay_state = if fs::symlink_metadata(&state_path).is_ok() {
        let parsed = read_writable_mount_state(&state_path, &state_dir)?;
        parsed.writable.then_some(parsed)
    } else {
        None
    };

    let raw_url = match inv.flag_value("store") {
        Some(_) => require_store_raw(inv)?.to_owned(),
        None => match &overlay_state {
            Some(st) => {
                if parse_store_url(&st.store).is_none() && !st.store.starts_with("http://") {
                    return Err(CliError::new(
                        Failure::Usage,
                        format!("invalid store URL in mount state: {}", st.store),
                    ));
                }
                st.store.clone()
            }
            None => {
                return Err(CliError::new(
                    Failure::Usage,
                    "missing required flag --store",
                ));
            }
        },
    };
    let domain = match inv.flag_value("domain") {
        Some(_) => selected_domain(inv)?,
        None => match &overlay_state {
            Some(st) => parse_domain(&st.domain).ok_or_else(|| {
                CliError::new(
                    Failure::Corrupt,
                    format!("invalid domain in mount state: {}", st.domain),
                )
            })?,
            None => Domain::Public,
        },
    };
    let ref_name = match inv.flag_value("ref") {
        Some(_) => selected_ref(inv)?,
        None => match overlay_state.as_ref().and_then(|st| st.ref_name.as_deref()) {
            Some(r) => parse_ref(r).ok_or_else(|| {
                CliError::new(Failure::Corrupt, format!("invalid ref in mount state: {r}"))
            })?,
            None => selected_ref(inv)?,
        },
    };
    if ref_name.space() == RefSpace::Tags {
        return Err(CliError::new(
            Failure::Refused,
            format!("cannot commit directly to tag {}", ref_name.render()),
        ));
    }

    let selector = selected_selector(inv)?;
    let message = inv.flag_value("message").unwrap_or("commit").to_owned();
    let creds = AuthCreds::from_invocation(inv)?;
    let store = StoreHandle::open(&raw_url, &creds, pack_cache).await?;

    let mut upload_session = store.begin_pack_upload(&domain, &creds);
    let (tree, overlay_parent, existing_heads) = if let Some(state) = &overlay_state {
        let base_commit = parse_commit(&state.base_commit).ok_or_else(|| {
            CliError::new(
                Failure::Corrupt,
                format!("invalid baseCommit in mount state: {}", state.base_commit),
            )
        })?;
        let mut loader = store.open_loader(&domain).await?;
        let base_commit_obj = loader.load_commit(&base_commit).await?;
        let base_tree = loader.load_tree(&base_commit_obj.tree).await?;
        let mut overlay_bodies = Vec::new();
        let merged_tree =
            scan_writable_overlay_tree(&state.upper, &base_tree, &mut overlay_bodies)?;
        let raw_batch: Vec<(Kind, terrane_core::base::Digest, Vec<u8>)> = overlay_bodies
            .into_iter()
            .map(|b| (b.kind, b.id, b.stored))
            .collect();
        upload_session.push_batch(raw_batch).await?;
        let heads = store
            .resolve_ref_heads_with_loader(&domain, &ref_name, &mut loader, selector.as_ref())
            .await?;
        (merged_tree, Some(base_commit), heads)
    } else {
        // Stream directory scanning on a blocking thread in small batches so
        // `Has` deduplication, Zstd compression, and `SEAL_AT` (32 MiB) pack
        // uploads run concurrently with bounded O(SEAL_AT) peak RAM.
        type ObjBatch = Vec<(Kind, terrane_core::base::Digest, Vec<u8>)>;
        const BATCH_MAX_ITEMS: usize = 64;
        const BATCH_MAX_BYTES: usize = 2 * 1024 * 1024;

        let (batch_tx, mut batch_rx) = tokio::sync::mpsc::channel::<ObjBatch>(4);
        let dir_owned = dir_path.to_path_buf();
        let scan_join = tokio::task::spawn_blocking(move || {
            let mut pending: ObjBatch = Vec::new();
            let mut pending_bytes: usize = 0;
            let found = scan_directory(&dir_owned, |bytes| {
                let (cref, objs) = store_file(bytes)
                    .map_err(|err| terrane_checkout::CheckoutError::Content(err.to_string()))?;
                for obj in objs {
                    pending_bytes = pending_bytes.saturating_add(obj.body.len());
                    pending.push((obj.kind, obj.id, obj.body));
                    if pending.len() >= BATCH_MAX_ITEMS || pending_bytes >= BATCH_MAX_BYTES {
                        let send_batch = std::mem::take(&mut pending);
                        pending_bytes = 0;
                        batch_tx.blocking_send(send_batch).map_err(|_| {
                            terrane_checkout::CheckoutError::Content(
                                "object upload channel closed during ingest".to_owned(),
                            )
                        })?;
                    }
                }
                Ok(cref)
            })?;
            if !pending.is_empty() {
                batch_tx.blocking_send(pending).map_err(|_| {
                    terrane_checkout::CheckoutError::Content(
                        "object upload channel closed during ingest".to_owned(),
                    )
                })?;
            }
            Ok::<_, terrane_checkout::CheckoutError>(found)
        });

        let mut upload_err: Option<CliError> = None;
        while let Some(batch) = batch_rx.recv().await {
            if upload_err.is_none()
                && let Err(err) = upload_session.push_batch(batch).await
            {
                upload_err = Some(err);
            }
        }
        let found = scan_join
            .await
            .map_err(|err| {
                CliError::new(
                    Failure::Unavailable,
                    format!("ingest scan task failed: {err}"),
                )
            })?
            .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?;
        if let Some(err) = upload_err {
            return Err(err);
        }

        let tree = ingest_root(&found).map_err(|bad_path| {
            CliError::new(
                Failure::Refused,
                format!(
                    "cannot ingest directory entry `{}`",
                    render_path_bytes(&bad_path)
                ),
            )
        })?;
        let heads = store
            .resolve_ref_heads(&domain, &ref_name, selector.as_ref())
            .await?;

        (tree, None, heads)
    };

    let parents = match (overlay_parent, existing_heads.as_slice()) {
        (Some(base_cid), []) => vec![base_cid],
        (Some(base_cid), heads) => {
            if heads != [base_cid] {
                return Err(CliError::new(
                    Failure::Refused,
                    format!(
                        "ref {} diverged from writable mount base commit {}; rebase or remount before committing",
                        ref_name.render(),
                        format_digest(&base_cid),
                    ),
                ));
            }
            vec![base_cid]
        }
        (None, heads) => heads.to_vec(),
    };

    let now = SystemClock.realtime_secs();
    let (commit_id, meta_bodies) = build_signed_commit(
        &tree,
        parents.clone(),
        "terrane-cli",
        &message,
        &creds,
        now,
        Vec::new(),
    )?;
    let meta_batch: Vec<(Kind, terrane_core::base::Digest, Vec<u8>)> = meta_bodies
        .into_iter()
        .map(|b| (b.kind, b.id, b.stored))
        .collect();
    upload_session.push_batch(meta_batch).await?;
    let (delta_packs, _uploaded) = upload_session.finish().await?;

    let wal_seq = store
        .append_ref_wal_with_packs(
            &domain,
            &creds,
            &ref_name,
            RefOp::Advance { commit_id, parents },
            now,
            &delta_packs,
        )
        .await?;

    if let Some(mut st) = overlay_state {
        st.base_commit = format_digest(&commit_id);
        write_writable_mount_state(&state_path, &st)?;
    }

    if inv.has_flag("json") {
        Ok(json!({
            "ref": ref_name.render(),
            "commit": format_digest(&commit_id),
            "seq": wal_seq,
        })
        .to_string())
    } else {
        Ok(format!(
            "committed {} on {} (wal_seq={wal_seq})",
            format_digest(&commit_id),
            ref_name.render()
        ))
    }
}

pub(super) async fn cmd_checkout(
    inv: &Invocation,
    pack_cache: &GatewayPackCache,
) -> Result<String, CliError> {
    let raw_url = require_store_raw(inv)?;
    let domain = selected_domain(inv)?;
    let selector = selected_selector(inv)?;
    let view_raw = inv
        .args
        .first()
        .ok_or_else(|| CliError::new(Failure::Usage, "missing view argument"))?;
    let dir_raw = inv
        .args
        .get(1)
        .ok_or_else(|| CliError::new(Failure::Usage, "missing target directory argument"))?;
    let view = parse_view(view_raw)
        .ok_or_else(|| CliError::new(Failure::Usage, format!("invalid view: {view_raw}")))?;

    let creds = AuthCreds::from_invocation(inv)?;
    let store = StoreHandle::open(raw_url, &creds, pack_cache).await?;
    let mut loader = store.open_loader(&domain).await?;
    let (cid, tree) = loader
        .resolve_view_tree(&store, &domain, &view, selector.as_ref())
        .await?;
    let ops = loader
        .checkout_tree_streaming(Path::new(dir_raw), &tree)
        .await?;

    if inv.has_flag("json") {
        Ok(json!({
            "commit": format_digest(&cid),
            "dir": dir_raw,
            "operations": ops.len(),
        })
        .to_string())
    } else {
        Ok(format!(
            "checked out {} to {dir_raw} ({} operations)",
            format_digest(&cid),
            ops.len()
        ))
    }
}

pub(super) async fn cmd_fork(
    inv: &Invocation,
    pack_cache: &GatewayPackCache,
) -> Result<String, CliError> {
    let raw_url = require_store_raw(inv)?;
    let domain = selected_domain(inv)?;
    let selector = selected_selector(inv)?;
    let new_raw = inv
        .args
        .first()
        .ok_or_else(|| CliError::new(Failure::Usage, "missing new ref argument"))?;
    let new_ref = parse_ref(new_raw)
        .ok_or_else(|| CliError::new(Failure::Usage, format!("invalid ref: {new_raw}")))?;
    if new_ref.space() != RefSpace::Heads {
        return Err(CliError::new(
            Failure::Refused,
            format!("fork target {} must be in heads/", new_ref.render()),
        ));
    }
    let from_ref = match inv.flag_value("from") {
        Some(raw) => parse_ref(raw)
            .ok_or_else(|| CliError::new(Failure::Usage, format!("invalid --from ref: {raw}")))?,
        None => selected_ref(inv)?,
    };

    let creds = AuthCreds::from_invocation(inv)?;
    let store = StoreHandle::open(raw_url, &creds, pack_cache).await?;
    if store
        .resolve_ref(&domain, &new_ref, selector.as_ref())
        .await?
        .is_some()
    {
        return Err(CliError::new(
            Failure::Refused,
            format!("ref {} already exists", new_ref.render()),
        ));
    }
    let cid = resolve_rev_commit(
        &store,
        &domain,
        &Rev::Ref(from_ref.clone()),
        selector.as_ref(),
    )
    .await?;
    let now = SystemClock.realtime_secs();
    let wal_seq = store
        .append_ref_wal(
            &domain,
            &creds,
            &new_ref,
            RefOp::Advance {
                commit_id: cid,
                parents: Vec::new(),
            },
            now,
        )
        .await?;

    if inv.has_flag("json") {
        Ok(json!({
            "fork": new_ref.render(),
            "from": from_ref.render(),
            "commit": format_digest(&cid),
            "seq": wal_seq,
        })
        .to_string())
    } else {
        Ok(format!(
            "forked {} from {} at {}",
            new_ref.render(),
            from_ref.render(),
            format_digest(&cid)
        ))
    }
}

async fn perform_three_way_merge(
    inv: &Invocation,
    target_ref: &RefName,
    other_rev: &Rev,
    default_msg: &str,
    pack_cache: &GatewayPackCache,
) -> Result<String, CliError> {
    let raw_url = require_store_raw(inv)?;
    let domain = selected_domain(inv)?;
    let selector = selected_selector(inv)?;
    let policy = match inv.flag_value("policy") {
        Some(p) => parse_policy(p)
            .ok_or_else(|| CliError::new(Failure::Usage, format!("invalid --policy: {p}")))?,
        None => MergePolicy::Fail,
    };
    let message = inv.flag_value("message").unwrap_or(default_msg).to_owned();
    let creds = AuthCreds::from_invocation(inv)?;
    let store = StoreHandle::open(raw_url, &creds, pack_cache).await?;
    let mut loader = store.open_loader(&domain).await?;

    let ours_heads = store
        .resolve_ref_heads_with_loader(&domain, target_ref, &mut loader, selector.as_ref())
        .await?;
    let Some(&ours_cid) = ours_heads.first() else {
        return Err(CliError::new(
            Failure::NotFound,
            format!("target ref {} not found", target_ref.render()),
        ));
    };
    let theirs_cid =
        resolve_rev_commit_with_loader(&store, &domain, other_rev, &mut loader, selector.as_ref())
            .await?;

    let ours_commit = loader.load_commit(&ours_cid).await?;
    let theirs_commit = loader.load_commit(&theirs_cid).await?;
    let ours_tree = loader.load_tree(&ours_commit.tree).await?;
    let theirs_tree = loader.load_tree(&theirs_commit.tree).await?;

    let history = loader
        .build_commit_history_digests_from(&[ours_cid, theirs_cid])
        .await?;
    let base_tree = match history.merge_base(&ours_cid, &theirs_cid) {
        MergeBaseResult::Unique(base_cid) => {
            let base_commit = loader.load_commit(&base_cid).await?;
            loader.load_tree(&base_commit.tree).await?
        }
        MergeBaseResult::None => Node::empty_dir(),
        MergeBaseResult::Ambiguous(bases) => {
            return Err(CliError::new(
                Failure::Conflict,
                format!("ambiguous merge base ({} candidates)", bases.len()),
            ));
        }
    };

    let merged_tree =
        merge_trees(policy, &base_tree, &ours_tree, &theirs_tree).map_err(|paths| {
            let rendered: Vec<String> = paths.iter().map(|p| render_path_bytes(p)).collect();
            CliError::new(
                Failure::Conflict,
                format!("merge conflicts at: {}", rendered.join(", ")),
            )
        })?;

    let now = SystemClock.realtime_secs();
    let mut parents = ours_heads;
    if !parents.contains(&theirs_cid) {
        parents.push(theirs_cid);
    }
    let (commit_id, bodies) = build_signed_commit(
        &merged_tree,
        parents.clone(),
        "terrane-cli",
        &message,
        &creds,
        now,
        Vec::new(),
    )?;
    let (delta_packs, _) = store.write_delta_packs(&domain, &creds, bodies).await?;

    let wal_seq = store
        .append_ref_wal_with_packs(
            &domain,
            &creds,
            target_ref,
            RefOp::Advance { commit_id, parents },
            now,
            &delta_packs,
        )
        .await?;

    if inv.has_flag("json") {
        Ok(json!({
            "ref": target_ref.render(),
            "commit": format_digest(&commit_id),
            "seq": wal_seq,
        })
        .to_string())
    } else {
        Ok(format!(
            "merged {} into {} (wal_seq={wal_seq})",
            format_digest(&commit_id),
            target_ref.render()
        ))
    }
}

pub(super) async fn cmd_merge(
    inv: &Invocation,
    pack_cache: &GatewayPackCache,
) -> Result<String, CliError> {
    let target_ref = selected_ref(inv)?;
    let rev_raw = inv
        .args
        .first()
        .ok_or_else(|| CliError::new(Failure::Usage, "missing rev argument"))?;
    let rev = parse_rev(rev_raw)
        .ok_or_else(|| CliError::new(Failure::Usage, format!("invalid rev: {rev_raw}")))?;
    perform_three_way_merge(inv, &target_ref, &rev, "merge", pack_cache).await
}

pub(super) async fn cmd_fold(
    inv: &Invocation,
    pack_cache: &GatewayPackCache,
) -> Result<String, CliError> {
    let fork_raw = inv
        .args
        .first()
        .ok_or_else(|| CliError::new(Failure::Usage, "missing fork ref argument"))?;
    let fork_ref = parse_ref(fork_raw)
        .ok_or_else(|| CliError::new(Failure::Usage, format!("invalid fork ref: {fork_raw}")))?;
    let target_ref = match inv.flag_value("into") {
        Some(raw) => parse_ref(raw)
            .ok_or_else(|| CliError::new(Failure::Usage, format!("invalid --into ref: {raw}")))?,
        None => selected_ref(inv)?,
    };
    perform_three_way_merge(inv, &target_ref, &Rev::Ref(fork_ref), "fold", pack_cache).await
}

pub(super) async fn cmd_tag(
    inv: &Invocation,
    pack_cache: &GatewayPackCache,
) -> Result<String, CliError> {
    let raw_url = require_store_raw(inv)?;
    let domain = selected_domain(inv)?;
    let selector = selected_selector(inv)?;
    let name_raw = inv
        .args
        .first()
        .ok_or_else(|| CliError::new(Failure::Usage, "missing tag name argument"))?;
    let tag_ref = RefName::parse(&format!("tags/{name_raw}"))
        .map_err(|err| CliError::new(Failure::Usage, format!("invalid tag name: {err}")))?;
    let target_rev = match inv.args.get(1) {
        Some(raw) => parse_rev(raw)
            .ok_or_else(|| CliError::new(Failure::Usage, format!("invalid rev: {raw}")))?,
        None => Rev::Ref(selected_ref(inv)?),
    };

    let creds = AuthCreds::from_invocation(inv)?;
    let store = StoreHandle::open(raw_url, &creds, pack_cache).await?;
    if store
        .resolve_ref(&domain, &tag_ref, selector.as_ref())
        .await?
        .is_some()
    {
        return Err(CliError::new(
            Failure::Refused,
            format!("tag {} already exists", tag_ref.render()),
        ));
    }
    let cid = resolve_rev_commit(&store, &domain, &target_rev, selector.as_ref()).await?;
    let now = SystemClock.realtime_secs();
    let wal_seq = store
        .append_ref_wal(
            &domain,
            &creds,
            &tag_ref,
            RefOp::Advance {
                commit_id: cid,
                parents: Vec::new(),
            },
            now,
        )
        .await?;

    if inv.has_flag("json") {
        Ok(json!({
            "tag": tag_ref.render(),
            "commit": format_digest(&cid),
            "seq": wal_seq,
        })
        .to_string())
    } else {
        Ok(format!(
            "tagged {} -> {}",
            tag_ref.render(),
            format_digest(&cid)
        ))
    }
}

pub(super) async fn cmd_delete(
    inv: &Invocation,
    pack_cache: &GatewayPackCache,
) -> Result<String, CliError> {
    let raw_url = require_store_raw(inv)?;
    let domain = selected_domain(inv)?;
    let selector = selected_selector(inv)?;
    let name_raw = inv
        .args
        .first()
        .ok_or_else(|| CliError::new(Failure::Usage, "missing ref name argument"))?;
    let ref_name = parse_ref(name_raw)
        .ok_or_else(|| CliError::new(Failure::Usage, format!("invalid ref: {name_raw}")))?;
    if ref_name.space() == RefSpace::Tags {
        return Err(CliError::new(
            Failure::Refused,
            format!("cannot delete fixed tag {}", ref_name.render()),
        ));
    }

    let creds = AuthCreds::from_invocation(inv)?;
    let store = StoreHandle::open(raw_url, &creds, pack_cache).await?;
    let heads = store
        .resolve_ref_heads(&domain, &ref_name, selector.as_ref())
        .await?;
    if heads.is_empty() {
        return Err(CliError::new(
            Failure::NotFound,
            format!("ref {} not found", ref_name.render()),
        ));
    }

    let now = SystemClock.realtime_secs();
    let wal_seq = store
        .append_ref_wal(
            &domain,
            &creds,
            &ref_name,
            RefOp::Delete { supersedes: heads },
            now,
        )
        .await?;

    if inv.has_flag("json") {
        Ok(json!({
            "deleted": ref_name.render(),
            "seq": wal_seq,
        })
        .to_string())
    } else {
        Ok(format!("deleted {} (wal_seq={wal_seq})", ref_name.render()))
    }
}

pub(super) async fn cmd_promote(
    inv: &Invocation,
    pack_cache: &GatewayPackCache,
) -> Result<String, CliError> {
    let raw_url = require_store_raw(inv)?;
    let from_domain = selected_domain(inv)?;
    let selector = selected_selector(inv)?;
    let rev_raw = inv
        .args
        .first()
        .ok_or_else(|| CliError::new(Failure::Usage, "missing rev argument"))?;
    let rev = parse_rev(rev_raw)
        .ok_or_else(|| CliError::new(Failure::Usage, format!("invalid rev: {rev_raw}")))?;
    let into_raw = inv
        .flag_value("into")
        .ok_or_else(|| CliError::new(Failure::Usage, "missing required flag --into"))?;
    let into_domain = parse_domain(into_raw).ok_or_else(|| {
        CliError::new(Failure::Usage, format!("invalid --into domain: {into_raw}"))
    })?;
    if from_domain == into_domain {
        return Err(CliError::new(
            Failure::Refused,
            "source and target disclosure domains must be distinct",
        ));
    }

    let target_ref = match inv.flag_value("target") {
        Some(raw) => parse_ref(raw)
            .ok_or_else(|| CliError::new(Failure::Usage, format!("invalid --target ref: {raw}")))?,
        None => match &rev {
            Rev::Ref(r) => r.clone(),
            Rev::Commit(_) => selected_ref(inv)?,
        },
    };

    let creds = AuthCreds::from_invocation(inv)?;
    let store = StoreHandle::open(raw_url, &creds, pack_cache).await?;
    let mut src_loader = store.open_loader(&from_domain).await?;
    let commit_id = resolve_rev_commit_with_loader(
        &store,
        &from_domain,
        &rev,
        &mut src_loader,
        selector.as_ref(),
    )
    .await?;

    // Resolve target ref heads before copying objects to enforce tag
    // immutability and parent commit ancestry on the target domain.
    let dst_heads = store
        .resolve_ref_heads(&into_domain, &target_ref, None)
        .await?;
    if target_ref.space() == RefSpace::Tags
        && let Some(&existing) = dst_heads.first()
        && existing != commit_id
    {
        return Err(CliError::new(
            Failure::Conflict,
            format!(
                "tag {} already exists in destination domain pointing to {}",
                target_ref.render(),
                format_digest(&existing)
            ),
        ));
    }

    // Walk ONLY the transitive object closure reachable from `commit_id` so
    // unrelated objects from `from_domain` are NEVER downloaded or disclosed.
    let closure = src_loader.collect_commit_closure(commit_id).await?;

    // For non-tag refs that already exist in `into_domain`, require every
    // current destination head to be an ancestor of `commit_id` (fast-forward).
    if target_ref.space() != RefSpace::Tags {
        for dst_head in &dst_heads {
            let is_ancestor = closure
                .get(dst_head)
                .is_some_and(|(kind, _)| *kind == Kind::Commit);
            if !is_ancestor {
                return Err(CliError::new(
                    Failure::Conflict,
                    format!(
                        "cannot promote {} onto {}: destination head {} is not an ancestor",
                        format_digest(&commit_id),
                        target_ref.render(),
                        format_digest(dst_head)
                    ),
                ));
            }
        }
    }

    // Reject promotion if `commit_id`, any object in its closure, or any
    // commit authoring token (`TokenId`) is recalled in either domain.
    let from_recalls = store.load_recalls(&from_domain).await?;
    let into_recalls = store.load_recalls(&into_domain).await?;
    check_closure_recalls(
        "promote",
        &commit_id,
        &closure,
        &[&from_recalls, &into_recalls],
    )?;

    // Deduplicate against `into_domain` via `Has`, Zstd-compress, and upload
    // ONLY missing closure objects (data packs before metadata packs).
    let closure_bodies: Vec<PackBody> = closure
        .into_iter()
        .map(|(id, (kind, raw))| PackBody {
            kind,
            id,
            codec: PackCodec::Raw,
            stored: raw,
        })
        .collect();
    let (delta_packs, packs_copied) = store
        .write_delta_packs(&into_domain, &creds, closure_bodies)
        .await?;

    let parents = if target_ref.space() == RefSpace::Tags {
        Vec::new()
    } else {
        dst_heads
    };
    let now = SystemClock.realtime_secs();
    let wal_seq = store
        .append_ref_wal_with_packs(
            &into_domain,
            &creds,
            &target_ref,
            RefOp::Advance { commit_id, parents },
            now,
            &delta_packs,
        )
        .await?;

    let from_str = from_domain
        .render()
        .map_err(|err| CliError::new(Failure::Corrupt, err.to_string()))?;
    let into_str = into_domain
        .render()
        .map_err(|err| CliError::new(Failure::Corrupt, err.to_string()))?;

    if inv.has_flag("json") {
        Ok(json!({
            "promoted": format_digest(&commit_id),
            "from": from_str,
            "into": into_str,
            "target": target_ref.render(),
            "packsCopied": packs_copied,
            "seq": wal_seq,
        })
        .to_string())
    } else {
        Ok(format!(
            "promoted {} from {from_str} into {into_str} ({}, packs_copied={packs_copied})",
            format_digest(&commit_id),
            target_ref.render()
        ))
    }
}

pub(super) async fn cmd_endorse(
    inv: &Invocation,
    pack_cache: &GatewayPackCache,
) -> Result<String, CliError> {
    let raw_url = require_store_raw(inv)?;
    let domain = selected_domain(inv)?;
    let selector = selected_selector(inv)?;

    let label_raw = inv
        .flag_value("label")
        .ok_or_else(|| CliError::new(Failure::Usage, "missing required flag --label"))?;
    let (label_key, label_value) = parse_claim(label_raw)
        .ok_or_else(|| CliError::new(Failure::Usage, format!("invalid --label: {label_raw}")))?;
    let key_path = inv
        .flag_value("key")
        .ok_or_else(|| CliError::new(Failure::Usage, "missing required flag --key"))?;
    let expires_raw = inv
        .flag_value("expires")
        .ok_or_else(|| CliError::new(Failure::Usage, "missing required flag --expires"))?;
    let expires = parse_number(expires_raw).ok_or_else(|| {
        CliError::new(Failure::Usage, format!("invalid --expires: {expires_raw}"))
    })?;
    let closure_digest = match inv.flag_value("closure") {
        Some(raw) => Some(parse_digest(raw).ok_or_else(|| {
            CliError::new(Failure::Usage, format!("invalid --closure digest: {raw}"))
        })?),
        None => None,
    };

    let endorser_seed = read_key_seed(key_path)?;
    let endorser_sk = SigningKey::from_bytes(&endorser_seed);
    let endorser_pub = endorser_sk.verifying_key().to_bytes().to_vec();

    let creds = AuthCreds::from_invocation(inv)?;
    let store = StoreHandle::open(raw_url, &creds, pack_cache).await?;
    let (store_rec, _) = store.load_store_record().await?;

    let (ns, catalog_key, content_id) = if let Some(target_digest_raw) = inv.flag_value("target") {
        let cid = parse_digest(target_digest_raw).ok_or_else(|| {
            CliError::new(
                Failure::Usage,
                format!("invalid --target digest: {target_digest_raw}"),
            )
        })?;
        let ns = inv
            .flag_value("ns")
            .map(|s| s.as_bytes().to_vec())
            .unwrap_or_else(|| REFS_NAMESPACE.to_vec());
        let key = inv
            .flag_value("catalog-key")
            .map(|s| s.as_bytes().to_vec())
            .unwrap_or_else(|| format_digest(&cid).into_bytes());
        (ns, key, cid)
    } else {
        let rev = match inv.args.first() {
            Some(raw) => parse_rev(raw)
                .ok_or_else(|| CliError::new(Failure::Usage, format!("invalid target: {raw}")))?,
            None => Rev::Ref(selected_ref(inv)?),
        };
        let cid = resolve_rev_commit(&store, &domain, &rev, selector.as_ref()).await?;
        let ns = inv
            .flag_value("ns")
            .map(|s| s.as_bytes().to_vec())
            .unwrap_or_else(|| REFS_NAMESPACE.to_vec());
        let key = match inv.flag_value("catalog-key") {
            Some(s) => s.as_bytes().to_vec(),
            None => match &rev {
                Rev::Ref(r) => r.render().into_bytes(),
                Rev::Commit(d) => format_digest(d).into_bytes(),
            },
        };
        (ns, key, cid)
    };

    let mut endorsement = Endorsement {
        target: DigestTarget {
            catalog_id: store_rec.catalog_id().to_vec(),
            domain: domain.clone(),
            ns: ns.clone(),
            key: catalog_key.clone(),
            content_id,
            closure_digest,
        },
        label_key: label_key.clone(),
        label_value: label_value.clone(),
        expires_at: Some(expires),
        endorser: endorser_pub,
        signature: Vec::new(),
    };
    let pre = endorsement
        .preimage()
        .map_err(|err| CliError::new(Failure::Corrupt, err.to_string()))?;
    endorsement.signature = Ed25519StrictScheme
        .sign(&endorser_seed, &pre)
        .map_err(|err| CliError::new(Failure::Corrupt, err.to_string()))?;

    let endorsement_id = store.put_endorsement(&domain, &endorsement).await?;

    if inv.has_flag("json") {
        Ok(json!({
            "id": format_digest(&endorsement_id),
            "ns": String::from_utf8_lossy(&ns),
            "key": String::from_utf8_lossy(&catalog_key),
            "target": format_digest(&content_id),
            "label": format!(
                "{}={}",
                String::from_utf8_lossy(&label_key),
                String::from_utf8_lossy(&label_value)
            ),
            "expires": expires,
        })
        .to_string())
    } else {
        Ok(format!(
            "endorsed {} with {}={} (id={})",
            format_digest(&content_id),
            String::from_utf8_lossy(&label_key),
            String::from_utf8_lossy(&label_value),
            format_digest(&endorsement_id)
        ))
    }
}

pub(super) async fn cmd_recall_content(
    inv: &Invocation,
    pack_cache: &GatewayPackCache,
) -> Result<String, CliError> {
    cmd_recall_digest(inv, pack_cache, false).await
}

pub(super) async fn cmd_recall_payload(
    inv: &Invocation,
    pack_cache: &GatewayPackCache,
) -> Result<String, CliError> {
    cmd_recall_digest(inv, pack_cache, true).await
}

async fn cmd_recall_digest(
    inv: &Invocation,
    pack_cache: &GatewayPackCache,
    unsigned_payload: bool,
) -> Result<String, CliError> {
    let raw_url = require_store_raw(inv)?;
    let domain = selected_domain(inv)?;
    let digest_raw = inv
        .args
        .first()
        .ok_or_else(|| CliError::new(Failure::Usage, "missing digest argument"))?;
    let digest = parse_digest(digest_raw)
        .ok_or_else(|| CliError::new(Failure::Usage, format!("invalid digest: {digest_raw}")))?;
    let reason = inv
        .flag_value("reason")
        .unwrap_or("recalled")
        .as_bytes()
        .to_vec();
    let global = inv.has_flag("global");
    let now = SystemClock.realtime_secs();

    let entry = RecallEntry {
        target: if unsigned_payload {
            RecallTarget::UnsignedPayload(digest)
        } else {
            RecallTarget::ContentDigest(digest)
        },
        reason,
        recalled_at: now,
    };

    let creds = AuthCreds::from_invocation(inv)?;
    let store = StoreHandle::open(raw_url, &creds, pack_cache).await?;
    let recall_id = store.put_recall(&domain, &entry, None, global).await?;
    let kind_label = if unsigned_payload {
        "payload"
    } else {
        "content"
    };

    if inv.has_flag("json") {
        Ok(json!({
            "id": format_digest(&recall_id),
            "kind": kind_label,
            "target": format_digest(&digest),
            "global": global,
            "recalledAt": now,
        })
        .to_string())
    } else {
        Ok(format!(
            "recalled {kind_label} {} (id={}, global={global})",
            format_digest(&digest),
            format_digest(&recall_id)
        ))
    }
}

pub(super) async fn cmd_recall_token(
    inv: &Invocation,
    pack_cache: &GatewayPackCache,
) -> Result<String, CliError> {
    let raw_url = require_store_raw(inv)?;
    let domain = selected_domain(inv)?;
    let token_id_raw = inv
        .args
        .first()
        .ok_or_else(|| CliError::new(Failure::Usage, "missing tokenId argument"))?;
    let token_id = parse_digest(token_id_raw)
        .ok_or_else(|| CliError::new(Failure::Usage, format!("invalid tokenId: {token_id_raw}")))?;
    let root_path = inv
        .flag_value("root-token")
        .ok_or_else(|| CliError::new(Failure::Usage, "missing required flag --root-token"))?;
    let root_bundle = read_token_bundle(Path::new(root_path))
        .map_err(|err| CliError::new(Failure::Refused, err.to_string()))?;
    let computed_id = root_bundle
        .token
        .id()
        .map_err(|err| CliError::new(Failure::Corrupt, err.to_string()))?;
    if computed_id != token_id {
        return Err(CliError::new(
            Failure::Refused,
            format!(
                "root token file id {} does not match tokenId {}",
                format_digest(&computed_id),
                format_digest(&token_id)
            ),
        ));
    }

    let token_expiry = match inv.flag_value("expires") {
        Some(raw) => {
            let parsed = parse_number(raw).ok_or_else(|| {
                CliError::new(Failure::Usage, format!("invalid --expires: {raw}"))
            })?;
            if parsed != root_bundle.token.root.expiry {
                return Err(CliError::new(
                    Failure::Refused,
                    format!(
                        "--expires ({parsed}) must match root token expiry ({})",
                        root_bundle.token.root.expiry
                    ),
                ));
            }
            parsed
        }
        None => root_bundle.token.root.expiry,
    };
    let reason = inv
        .flag_value("reason")
        .unwrap_or("revoked")
        .as_bytes()
        .to_vec();
    let global = inv.has_flag("global");
    let now = SystemClock.realtime_secs();

    let entry = RecallEntry {
        target: RecallTarget::TokenId {
            id: token_id,
            token_expiry,
        },
        reason,
        recalled_at: now,
    };

    let creds = AuthCreds::from_invocation(inv)?;
    let store = StoreHandle::open(raw_url, &creds, pack_cache).await?;
    let recall_id = store
        .put_recall(&domain, &entry, Some(&root_bundle.token.root), global)
        .await?;

    if inv.has_flag("json") {
        Ok(json!({
            "id": format_digest(&recall_id),
            "kind": "token",
            "tokenId": format_digest(&token_id),
            "tokenExpiry": token_expiry,
            "global": global,
            "recalledAt": now,
        })
        .to_string())
    } else {
        Ok(format!(
            "recalled token {} (id={}, global={global})",
            format_digest(&token_id),
            format_digest(&recall_id)
        ))
    }
}

pub(super) async fn cmd_restore(
    inv: &Invocation,
    pack_cache: &GatewayPackCache,
) -> Result<String, CliError> {
    let raw_url = require_store_raw(inv)?;
    let creds = AuthCreds::from_invocation(inv)?;
    let handle = StoreHandle::open(raw_url, &creds, pack_cache).await?;
    let store = handle.require_direct("restore")?;

    let store_key = StoreKey::Store
        .render()
        .map_err(|err| CliError::new(Failure::Corrupt, err.to_string()))?;
    let current_store = store
        .get(&store_key)
        .await
        .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?
        .ok_or_else(|| CliError::new(Failure::NotFound, "STORE record not found"))?;
    let store_etag = current_store.etag;
    let old_record = StoreRecord::decode(&current_store.value)
        .map_err(|err| CliError::new(Failure::Corrupt, err.to_string()))?;

    let mut targets = RestoreTargets::default();

    for entry in store
        .list_prefix("gc/trash/")
        .await
        .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?
    {
        if let Ok(StoreKey::Tombstone { domain, id, nonce }) = StoreKey::parse(&entry.key) {
            targets.tombstones.push((domain, id, nonce));
        }
    }
    for entry in store
        .list_prefix("gc/trash-wal/")
        .await
        .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?
    {
        if let Ok(StoreKey::WalTombstone {
            domain,
            writer,
            id,
            nonce,
        }) = StoreKey::parse(&entry.key)
        {
            targets.wal_tombstones.push((domain, writer, id, nonce));
        }
    }
    for entry in store
        .list_prefix("gc/trash-meta/")
        .await
        .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?
    {
        if let Ok(StoreKey::MetaTombstone { domain, id }) = StoreKey::parse(&entry.key) {
            targets.meta_tombstones.push((domain, id));
        }
    }
    for entry in store
        .list_prefix("gc/quarantine-wal/")
        .await
        .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?
    {
        if let Ok(StoreKey::WalQuarantine {
            domain,
            writer,
            seq,
        }) = StoreKey::parse(&entry.key)
        {
            targets.wal_quarantines.push((domain, writer, seq));
        }
    }
    let mut compact_domains = BTreeSet::new();
    for entry in store
        .list_prefix("")
        .await
        .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?
    {
        if let Ok(CatalogKey::CompactLease { domain }) = CatalogKey::parse(&entry.key) {
            compact_domains.insert(domain);
        }
    }
    targets.compact_lease_domains = compact_domains.into_iter().collect();

    let fresh_uuid = OsNonceSource
        .next_nonce()
        .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?;
    let fresh = old_record.for_restore(fresh_uuid);
    let plan = restore_raw_plan_from(&old_record, fresh_uuid, 0, &targets)
        .map_err(|err| CliError::new(Failure::Corrupt, err.to_string()))?;

    let mut deleted_count = 0usize;
    for req in plan {
        match req {
            RawRestoreRequest::Swap { key, value, .. } => {
                match store
                    .swap(&key, &store_etag, Bytes::from(value))
                    .await
                    .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?
                {
                    SwapOutcome::Swapped { .. } => {}
                    SwapOutcome::Mismatch => {
                        return Err(CliError::new(
                            Failure::Conflict,
                            "STORE record modified concurrently during restore",
                        ));
                    }
                }
            }
            RawRestoreRequest::Delete { key } => {
                let _ = store
                    .delete(&key)
                    .await
                    .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?;
                deleted_count += 1;
            }
        }
    }

    if inv.has_flag("json") {
        Ok(json!({
            "restored": true,
            "newUuid": hex_encode(&fresh.uuid),
            "catalogId": hex_encode(&fresh.catalog_id()),
            "keysDeleted": deleted_count,
        })
        .to_string())
    } else {
        Ok(format!(
            "restored store: new uuid={}, catalog_id={}, deleted {} gc/lease/tombstone keys",
            hex_encode(&fresh.uuid),
            hex_encode(&fresh.catalog_id()),
            deleted_count
        ))
    }
}
