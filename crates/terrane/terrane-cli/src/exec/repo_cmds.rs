//! Repository initialization, status, checkout, and mutation command
//! implementations for `terrane`: `init`, `status`, `commit`, `checkout`,
//! `fork`, `merge`, `fold`, `tag`, `delete`, `fence`, and `restore`.

use std::fs;
use std::path::Path;
use std::sync::Arc;

use bytes::Bytes;
use serde_json::json;
use terrane_checkout::{execute_checkout, ingest_root, scan_directory};
use terrane_core::algebra::{MergePolicy, merge as merge_trees};
use terrane_core::base::{ContentRef, Digest};
use terrane_core::history::MergeBaseResult;
use terrane_core::ident::{format_digest, hex_encode};
use terrane_core::refs::{RefName, RefRecord, RefTarget};
use terrane_core::tree::Node;
use terrane_format::domain::Domain;
use terrane_format::keys::{NONCE_BYTES, StoreKey};
use terrane_format::manifest::{read_file, store_file};
use terrane_format::records::{RestoreRequest, StoreRecord, restore_plan};
use terrane_jobs::pack_cache::GatewayPackCache;
use terrane_pack::{PackBody, PackCodec};
use terrane_store::clock::{Clock, NonceSource, OsNonceSource, SystemClock};
use terrane_store::model::{CreateOutcome, OpenMode, SwapOutcome};
use terrane_store::probe::probe_store;

use super::mount::{
    read_writable_mount_state, resolve_mountpoint_for_lookup, scan_writable_overlay_tree,
    writable_mount_state_dir, write_writable_mount_state,
};
use super::store::{
    AuthCreds, DynObjectStore, StoreHandle, build_commit_history_digests, build_signed_commit,
    load_commit_obj, load_tree_for_commit, next_ref_record, resolve_rev_commit, resolve_view_tree,
};
use super::{CliError, render_path_bytes, require_store_raw, selected_domain, selected_ref};
use crate::parser::{
    Failure, Invocation, Rev, parse_commit, parse_domain, parse_policy, parse_ref, parse_rev,
    parse_store_url, parse_view,
};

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
    let mode = probe_store(&DynObjectStore(Arc::clone(&store)), probe_nonce)
        .await
        .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?;
    if mode != OpenMode::ReadWrite {
        return Err(CliError::new(
            Failure::Unavailable,
            "conditional-write startup probe failed",
        ));
    }

    let fresh = StoreRecord {
        uuid: OsNonceSource
            .next_nonce()
            .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?,
    };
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
    let domain_text = domain
        .render()
        .map_err(|err| CliError::new(Failure::Usage, err.to_string()))?;
    let creds = AuthCreds::from_invocation(inv)?;
    let store = StoreHandle::open(raw_url, &creds, pack_cache).await?;

    let record_opt = store.get_ref(&domain, &ref_name).await?.map(|(rec, _)| rec);

    if inv.has_flag("json") {
        let rec_json = record_opt.as_ref().map(|r| {
            let target = match r.target {
                RefTarget::Commit(d) => Some(format_digest(&d)),
                RefTarget::Deleted => None,
            };
            json!({
                "target": target,
                "seq": r.seq,
                "epoch": r.epoch,
                "retired": r.retired.len(),
            })
        });
        Ok(json!({
            "domain": domain_text,
            "ref": ref_name.render(),
            "record": rec_json,
        })
        .to_string())
    } else {
        let mut out = format!("domain: {domain_text}\nref: {}\n", ref_name.render());
        if let Some(rec) = record_opt {
            let target_s = match rec.target {
                RefTarget::Commit(d) => format_digest(&d),
                RefTarget::Deleted => "deleted".to_owned(),
            };
            out.push_str(&format!(
                "target: {target_s}\nseq: {} epoch: {}",
                rec.seq, rec.epoch
            ));
        } else {
            out.push_str("record: absent");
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

    let message = inv.flag_value("message").unwrap_or("commit").to_owned();
    let creds = AuthCreds::from_invocation(inv)?;
    let store = StoreHandle::open(&raw_url, &creds, pack_cache).await?;

    let mut content_bodies: Vec<PackBody> = Vec::new();
    let (tree, overlay_parent) = if let Some(state) = &overlay_state {
        let base_commit = parse_commit(&state.base_commit).ok_or_else(|| {
            CliError::new(
                Failure::Corrupt,
                format!("invalid baseCommit in mount state: {}", state.base_commit),
            )
        })?;
        let objects = store.load_all_objects(&domain).await?;
        let base_commit_obj = load_commit_obj(&objects, &base_commit)?;
        let base_tree = load_tree_for_commit(&objects, &base_commit_obj)?;
        let merged_tree =
            scan_writable_overlay_tree(&state.upper, &base_tree, &mut content_bodies)?;
        (merged_tree, Some(base_commit))
    } else {
        let found = scan_directory(dir_path, |bytes| {
            let (cref, objs) = store_file(bytes)
                .map_err(|err| terrane_checkout::CheckoutError::Content(err.to_string()))?;
            for obj in objs {
                content_bodies.push(PackBody {
                    kind: obj.kind,
                    id: obj.id,
                    codec: PackCodec::Raw,
                    stored: obj.body,
                });
            }
            Ok(cref)
        })
        .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?;

        let tree = ingest_root(&found).map_err(|bad_path| {
            CliError::new(
                Failure::Refused,
                format!(
                    "cannot ingest directory entry `{}`",
                    render_path_bytes(&bad_path)
                ),
            )
        })?;

        (tree, None)
    };

    let existing = store.get_ref(&domain, &ref_name).await?;
    let (parents, next_seq, next_epoch) = match (overlay_parent, &existing) {
        (Some(base_cid), Some((rec, _))) => {
            if rec.target != RefTarget::Commit(base_cid) {
                return Err(CliError::new(
                    Failure::Refused,
                    format!(
                        "ref {} diverged from writable mount base commit {}; rebase or remount before committing",
                        ref_name.render(),
                        format_digest(&base_cid),
                    ),
                ));
            }
            (vec![base_cid], rec.seq.saturating_add(1), rec.epoch)
        }
        (Some(base_cid), None) => (vec![base_cid], 1, 0),
        (None, Some((rec, _))) => {
            let parents = match rec.target {
                RefTarget::Commit(cid) => vec![cid],
                RefTarget::Deleted => Vec::new(),
            };
            (parents, rec.seq.saturating_add(1), rec.epoch)
        }
        (None, None) => (Vec::new(), 1, 0),
    };

    let now = SystemClock.realtime_secs();
    let (commit_id, all_bodies) = build_signed_commit(
        &tree,
        parents,
        "terrane-cli",
        &message,
        &creds,
        now,
        content_bodies,
    )?;

    store.write_bodies(&domain, all_bodies).await?;
    let new_rec = next_ref_record(
        &ref_name,
        existing.as_ref().map(|(rec, _)| rec),
        RefTarget::Commit(commit_id),
        next_seq,
        next_epoch,
        true,
        now,
    );
    let saved = store
        .cas_ref(
            &domain,
            &ref_name,
            existing,
            new_rec,
            Some((creds.token_id, now)),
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
            "seq": saved.seq,
        })
        .to_string())
    } else {
        Ok(format!(
            "committed {} on {} (seq={})",
            format_digest(&commit_id),
            ref_name.render(),
            saved.seq
        ))
    }
}

pub(super) async fn cmd_checkout(
    inv: &Invocation,
    pack_cache: &GatewayPackCache,
) -> Result<String, CliError> {
    let raw_url = require_store_raw(inv)?;
    let domain = selected_domain(inv)?;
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
    let objects = store.load_all_objects(&domain).await?;
    let (cid, tree) = resolve_view_tree(&store, &domain, &objects, &view).await?;

    let ops = execute_checkout(Path::new(dir_raw), &tree, |cref: &ContentRef| {
        read_file(|id| objects.get(id).map(|(_, b)| b.clone()), cref)
            .map_err(|err| terrane_checkout::CheckoutError::Content(err.to_string()))
    })
    .map_err(|err| CliError::new(Failure::Refused, err.to_string()))?;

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
    let new_raw = inv
        .args
        .first()
        .ok_or_else(|| CliError::new(Failure::Usage, "missing new ref argument"))?;
    let new_ref = parse_ref(new_raw)
        .ok_or_else(|| CliError::new(Failure::Usage, format!("invalid ref: {new_raw}")))?;
    let from_ref = match inv.flag_value("from") {
        Some(raw) => parse_ref(raw)
            .ok_or_else(|| CliError::new(Failure::Usage, format!("invalid --from ref: {raw}")))?,
        None => selected_ref(inv)?,
    };

    let creds = AuthCreds::from_invocation(inv)?;
    let store = StoreHandle::open(raw_url, &creds, pack_cache).await?;
    let cid = resolve_rev_commit(&store, &domain, &Rev::Ref(from_ref.clone())).await?;
    let now = SystemClock.realtime_secs();
    let rec = RefRecord {
        target: RefTarget::Commit(cid),
        seq: 1,
        epoch: 0,
        retired: Vec::new(),
    };
    let saved = store
        .cas_ref(&domain, &new_ref, None, rec, Some((creds.token_id, now)))
        .await?;

    if inv.has_flag("json") {
        Ok(json!({
            "fork": new_ref.render(),
            "from": from_ref.render(),
            "commit": format_digest(&cid),
            "seq": saved.seq,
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
    let policy = match inv.flag_value("policy") {
        Some(p) => parse_policy(p)
            .ok_or_else(|| CliError::new(Failure::Usage, format!("invalid --policy: {p}")))?,
        None => MergePolicy::Fail,
    };
    let message = inv.flag_value("message").unwrap_or(default_msg).to_owned();
    let creds = AuthCreds::from_invocation(inv)?;
    let store = StoreHandle::open(raw_url, &creds, pack_cache).await?;
    let objects = store.load_all_objects(&domain).await?;

    let existing = store.get_ref(&domain, target_ref).await?.ok_or_else(|| {
        CliError::new(
            Failure::NotFound,
            format!("target ref {} not found", target_ref.render()),
        )
    })?;
    let RefTarget::Commit(ours_cid) = existing.0.target else {
        return Err(CliError::new(
            Failure::NotFound,
            format!("target ref {} is deleted", target_ref.render()),
        ));
    };
    let theirs_cid = resolve_rev_commit(&store, &domain, other_rev).await?;

    let ours_commit = load_commit_obj(&objects, &ours_cid)?;
    let theirs_commit = load_commit_obj(&objects, &theirs_cid)?;
    let ours_tree = load_tree_for_commit(&objects, &ours_commit)?;
    let theirs_tree = load_tree_for_commit(&objects, &theirs_commit)?;

    let history = build_commit_history_digests(&objects);
    let base_tree = match history.merge_base(&ours_cid, &theirs_cid) {
        MergeBaseResult::Unique(base_cid) => {
            let base_commit = load_commit_obj(&objects, &base_cid)?;
            load_tree_for_commit(&objects, &base_commit)?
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
    let parents = if ours_cid == theirs_cid {
        vec![ours_cid]
    } else {
        vec![ours_cid, theirs_cid]
    };
    let (commit_id, bodies) = build_signed_commit(
        &merged_tree,
        parents,
        "terrane-cli",
        &message,
        &creds,
        now,
        Vec::new(),
    )?;
    store.write_bodies(&domain, bodies).await?;

    let next_rec = next_ref_record(
        target_ref,
        Some(&existing.0),
        RefTarget::Commit(commit_id),
        existing.0.seq.saturating_add(1),
        existing.0.epoch,
        true,
        now,
    );
    let saved = store
        .cas_ref(
            &domain,
            target_ref,
            Some(existing),
            next_rec,
            Some((creds.token_id, now)),
        )
        .await?;

    if inv.has_flag("json") {
        Ok(json!({
            "ref": target_ref.render(),
            "commit": format_digest(&commit_id),
            "seq": saved.seq,
        })
        .to_string())
    } else {
        Ok(format!(
            "merged {} into {} (seq={})",
            format_digest(&commit_id),
            target_ref.render(),
            saved.seq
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
    let cid = resolve_rev_commit(&store, &domain, &target_rev).await?;
    let now = SystemClock.realtime_secs();
    let rec = RefRecord {
        target: RefTarget::Commit(cid),
        seq: 1,
        epoch: 0,
        retired: Vec::new(),
    };
    let saved = store
        .cas_ref(&domain, &tag_ref, None, rec, Some((creds.token_id, now)))
        .await?;

    if inv.has_flag("json") {
        Ok(json!({
            "tag": tag_ref.render(),
            "commit": format_digest(&cid),
            "seq": saved.seq,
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
    let name_raw = inv
        .args
        .first()
        .ok_or_else(|| CliError::new(Failure::Usage, "missing ref name argument"))?;
    let ref_name = parse_ref(name_raw)
        .ok_or_else(|| CliError::new(Failure::Usage, format!("invalid ref: {name_raw}")))?;

    let creds = AuthCreds::from_invocation(inv)?;
    let store = StoreHandle::open(raw_url, &creds, pack_cache).await?;
    let existing = store.get_ref(&domain, &ref_name).await?.ok_or_else(|| {
        CliError::new(
            Failure::NotFound,
            format!("ref {} not found", ref_name.render()),
        )
    })?;
    if existing.0.target == RefTarget::Deleted {
        return Err(CliError::new(
            Failure::NotFound,
            format!("ref {} is already deleted", ref_name.render()),
        ));
    }

    let now = SystemClock.realtime_secs();
    let deleted_rec = next_ref_record(
        &ref_name,
        Some(&existing.0),
        RefTarget::Deleted,
        existing.0.seq.saturating_add(1),
        existing.0.epoch,
        false,
        now,
    );
    let saved = store
        .cas_ref(&domain, &ref_name, Some(existing), deleted_rec, None)
        .await?;

    if inv.has_flag("json") {
        Ok(json!({
            "deleted": ref_name.render(),
            "seq": saved.seq,
        })
        .to_string())
    } else {
        Ok(format!("deleted {} (seq={})", ref_name.render(), saved.seq))
    }
}

pub(super) async fn cmd_fence(
    inv: &Invocation,
    pack_cache: &GatewayPackCache,
) -> Result<String, CliError> {
    let raw_url = require_store_raw(inv)?;
    let domain = selected_domain(inv)?;
    let ref_name = selected_ref(inv)?;
    let creds = AuthCreds::from_invocation(inv)?;
    let store = StoreHandle::open(raw_url, &creds, pack_cache).await?;

    let existing = store.get_ref(&domain, &ref_name).await?.ok_or_else(|| {
        CliError::new(
            Failure::NotFound,
            format!("ref {} not found", ref_name.render()),
        )
    })?;
    let now = SystemClock.realtime_secs();
    let stamp = match existing.0.target {
        RefTarget::Commit(_) => Some((creds.token_id, now)),
        RefTarget::Deleted => None,
    };
    let fenced_rec = RefRecord {
        target: existing.0.target.clone(),
        seq: existing.0.seq.saturating_add(1),
        epoch: existing.0.epoch.saturating_add(1),
        retired: existing.0.retired.clone(),
    };
    let saved = store
        .cas_ref(&domain, &ref_name, Some(existing), fenced_rec, stamp)
        .await?;

    if inv.has_flag("json") {
        Ok(json!({
            "ref": ref_name.render(),
            "seq": saved.seq,
            "epoch": saved.epoch,
        })
        .to_string())
    } else {
        Ok(format!(
            "fenced {} to epoch {} (seq={})",
            ref_name.render(),
            saved.epoch,
            saved.seq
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

    let trash_entries = store
        .list_prefix("gc/trash/")
        .await
        .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?;
    let mut tombstones: Vec<(Domain, Digest, [u8; NONCE_BYTES])> = Vec::new();
    for entry in trash_entries {
        if let Ok(StoreKey::Tombstone { domain, id, nonce }) = StoreKey::parse(&entry.key) {
            tombstones.push((domain, id, nonce));
        }
    }

    let fresh = StoreRecord {
        uuid: OsNonceSource
            .next_nonce()
            .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?,
    };
    let plan = restore_plan(&fresh, 0, &tombstones)
        .map_err(|err| CliError::new(Failure::Corrupt, err.to_string()))?;

    let mut tombstones_deleted = 0usize;
    for req in plan {
        match req {
            RestoreRequest::Swap { key, value, .. } => {
                let rendered = key
                    .render()
                    .map_err(|err| CliError::new(Failure::Corrupt, err.to_string()))?;
                match store
                    .swap(&rendered, &store_etag, Bytes::from(value))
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
            RestoreRequest::Delete { key } => {
                let is_tombstone = matches!(key, StoreKey::Tombstone { .. });
                let rendered = key
                    .render()
                    .map_err(|err| CliError::new(Failure::Corrupt, err.to_string()))?;
                let _ = store
                    .delete(&rendered)
                    .await
                    .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?;
                if is_tombstone {
                    tombstones_deleted += 1;
                }
            }
        }
    }

    if inv.has_flag("json") {
        Ok(json!({
            "restored": true,
            "newUuid": hex_encode(&fresh.uuid),
            "tombstonesDeleted": tombstones_deleted,
        })
        .to_string())
    } else {
        Ok(format!(
            "restored store (new uuid={}, deleted {tombstones_deleted} tombstones)",
            hex_encode(&fresh.uuid)
        ))
    }
}
