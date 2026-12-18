//! Repository initialization, status, checkout, ref mutation, promotion,
//! provenance endorsement/recall, and DR restore command implementations for
//! `terrane`: `init`, `status`, `commit`, `checkout`, `fork`, `merge`, `fold`,
//! `tag`, `delete`, `promote`, `endorse`, `recall *`, and `restore`.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use bytes::Bytes;
use serde_json::json;
use terrane_authz::encode_token;
use terrane_core::ident::hex_encode;
use terrane_format::keys::{CatalogKey, StoreKey};
use terrane_format::records::{
    RawRestoreRequest, RestoreTargets, StoreRecord, restore_raw_plan_from,
};
use terrane_sdk::{
    AdminCapability, CheckoutOptions, CommitId, CommitMetadata, Domain, EndorsementTarget,
    MergePolicy, Namespace, ObjectDigest, RecallRequest, RecallTarget, RefName, Rev,
    SignedEndorsement, WalEntrySpec,
};
use terrane_store::clock::{Clock, NonceSource, OsNonceSource, SystemClock};
use terrane_store::model::{CreateOutcome, OpenMode, SwapOutcome};
use terrane_store::probe::probe_store;

use super::admin::open_direct_admin_store;
use super::client::{
    CliAuth, ExecOptions, convert_merge_policy, convert_rev, convert_view, map_sdk_error,
    open_read_only_client, open_read_write_client,
};
use super::keys::read_signing_key;
use super::mount::{
    read_writable_mount_state, resolve_mountpoint_for_lookup, scan_writable_overlay_tree,
    writable_mount_state_dir, write_writable_mount_state,
};
use super::{
    CliError, parse_cli_domain, require_store_raw, selected_domain, selected_ref, selected_selector,
};
use crate::parser::{
    Failure, Invocation, parse_claim, parse_commit, parse_digest, parse_number, parse_policy,
    parse_rev, parse_store_url, parse_view,
};
use crate::token_bundle::read_token_bundle;

pub(super) async fn cmd_init(inv: &Invocation) -> Result<String, CliError> {
    let raw_url = require_store_raw(inv)?;
    let store = open_direct_admin_store(raw_url, "init").await?;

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
    options: &ExecOptions,
) -> Result<String, CliError> {
    let raw_url = require_store_raw(inv)?;
    let domain = selected_domain(inv)?;
    let ref_name = selected_ref(inv)?;
    let selector = selected_selector(inv)?;
    let domain_text = domain.to_string();

    let auth = CliAuth::from_invocation(inv)?;
    let client = open_read_only_client(raw_url, &auth, selector.clone(), options).await?;
    let dom = client.domain(domain);

    let heads = dom
        .resolve_ref_heads(&ref_name, selector.as_ref())
        .await
        .map_err(map_sdk_error)?;
    let manifest_opt = dom
        .manifest_summary(selector.as_ref())
        .await
        .map_err(map_sdk_error)?;

    if inv.has_flag("json") {
        let heads_json: Vec<String> = heads.iter().map(ToString::to_string).collect();
        let target = heads.first().map(ToString::to_string);
        let manifest_json = manifest_opt.as_ref().map(|m| {
            json!({
                "epoch": m.epoch,
                "seq": m.seq,
                "hotcacheDigest": m.hotcache_digest.to_string(),
                "snapshotSeq": m.snapshot_seq,
                "timestampNow": m.timestamp_now,
            })
        });
        Ok(json!({
            "store": raw_url,
            "domain": domain_text,
            "ref": ref_name.as_str(),
            "target": target,
            "heads": heads_json,
            "manifest": manifest_json,
        })
        .to_string())
    } else {
        let mut out = format!(
            "store: {raw_url}\ndomain: {domain_text}\nref: {}\n",
            ref_name.as_str()
        );
        if heads.is_empty() {
            out.push_str("heads: absent\n");
        } else {
            let rendered: Vec<String> = heads.iter().map(ToString::to_string).collect();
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
    options: &ExecOptions,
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
            Some(st) => parse_cli_domain(&st.domain).map_err(|_| {
                CliError::new(
                    Failure::Corrupt,
                    format!("invalid domain in mount state: {}", st.domain),
                )
            })?,
            None => Domain::public(),
        },
    };
    let ref_name = match inv.flag_value("ref") {
        Some(_) => selected_ref(inv)?,
        None => match overlay_state.as_ref().and_then(|st| st.ref_name.as_deref()) {
            Some(r) => RefName::parse(r).map_err(|_| {
                CliError::new(Failure::Corrupt, format!("invalid ref in mount state: {r}"))
            })?,
            None => selected_ref(inv)?,
        },
    };
    if ref_name.is_tag() {
        return Err(CliError::new(
            Failure::Refused,
            format!("cannot commit directly to tag {ref_name}"),
        ));
    }

    let selector = selected_selector(inv)?;
    let message = inv.flag_value("message").unwrap_or("commit").to_owned();
    let auth = CliAuth::from_invocation(inv)?;
    let (client, _) = open_read_write_client(
        &raw_url,
        &auth,
        &domain,
        std::slice::from_ref(&domain),
        selector.clone(),
        options,
    )
    .await?;
    let dom = client.domain(domain);

    let (commit_id, wal_seq) = if let Some(mut state) = overlay_state {
        let base_raw = parse_commit(&state.base_commit).ok_or_else(|| {
            CliError::new(
                Failure::Corrupt,
                format!("invalid baseCommit in mount state: {}", state.base_commit),
            )
        })?;
        let base_commit = CommitId::from_bytes(*base_raw.as_bytes());
        let base_tree = dom
            .load_commit_tree(base_commit)
            .await
            .map_err(map_sdk_error)?;

        let session = dom.begin_write().map_err(map_sdk_error)?;
        let (merged_tree, mut session) =
            scan_writable_overlay_tree(&state.upper, &base_tree, session).await?;

        let existing_heads = dom
            .resolve_ref_heads(&ref_name, selector.as_ref())
            .await
            .map_err(map_sdk_error)?;
        let parents = match existing_heads.as_slice() {
            [] => vec![base_commit],
            heads if heads == [base_commit] => vec![base_commit],
            _ => {
                return Err(CliError::new(
                    Failure::Refused,
                    format!(
                        "ref {ref_name} diverged from writable mount base commit {base_commit}; rebase or remount before committing"
                    ),
                ));
            }
        };

        let tree_id = session
            .stage_tree(&merged_tree)
            .await
            .map_err(map_sdk_error)?;
        let meta = CommitMetadata::new("terrane-cli", &message).with_parents(parents.clone());
        let commit_id = session
            .stage_signed_commit(tree_id, &meta)
            .await
            .map_err(map_sdk_error)?;
        let delta = session.finish().await.map_err(map_sdk_error)?;
        let entry =
            WalEntrySpec::ref_advance(&ref_name, commit_id, &parents).map_err(map_sdk_error)?;
        let wal = dom
            .publish_wal(&delta, &[entry])
            .await
            .map_err(map_sdk_error)?;

        state.base_commit = commit_id.to_string();
        write_writable_mount_state(&state_path, &state)?;
        (commit_id, wal.seq)
    } else {
        let receipt = dom
            .commit_directory(&ref_name, dir_path, "terrane-cli", &message)
            .await
            .map_err(map_sdk_error)?;
        (receipt.commit_id, receipt.wal_seq)
    };

    if inv.has_flag("json") {
        Ok(json!({
            "ref": ref_name.as_str(),
            "commit": commit_id.to_string(),
            "seq": wal_seq,
        })
        .to_string())
    } else {
        Ok(format!(
            "committed {commit_id} on {ref_name} (wal_seq={wal_seq})"
        ))
    }
}

pub(super) async fn cmd_checkout(
    inv: &Invocation,
    options: &ExecOptions,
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
    let view = convert_view(
        &parse_view(view_raw)
            .ok_or_else(|| CliError::new(Failure::Usage, format!("invalid view: {view_raw}")))?,
    )?;

    let auth = CliAuth::from_invocation(inv)?;
    let client = open_read_only_client(raw_url, &auth, selector.clone(), options).await?;
    let dom = client.domain(domain);
    let (cid, tree) = dom
        .resolve_view(&view, selector.as_ref())
        .await
        .map_err(map_sdk_error)?;
    let receipt = dom
        .checkout_tree(&tree, Path::new(dir_raw), CheckoutOptions::default())
        .await
        .map_err(map_sdk_error)?;

    if inv.has_flag("json") {
        Ok(json!({
            "commit": cid.to_string(),
            "dir": dir_raw,
            "operations": receipt.operations,
        })
        .to_string())
    } else {
        Ok(format!(
            "checked out {cid} to {dir_raw} ({} operations)",
            receipt.operations
        ))
    }
}

pub(super) async fn cmd_fork(inv: &Invocation, options: &ExecOptions) -> Result<String, CliError> {
    let raw_url = require_store_raw(inv)?;
    let domain = selected_domain(inv)?;
    let selector = selected_selector(inv)?;
    let new_raw = inv
        .args
        .first()
        .ok_or_else(|| CliError::new(Failure::Usage, "missing new ref argument"))?;
    let new_ref = RefName::parse(new_raw)
        .map_err(|_| CliError::new(Failure::Usage, format!("invalid ref: {new_raw}")))?;
    if !new_ref.is_head() {
        return Err(CliError::new(
            Failure::Refused,
            format!("fork target {new_ref} must be in heads/"),
        ));
    }
    let from_ref = match inv.flag_value("from") {
        Some(raw) => RefName::parse(raw)
            .map_err(|_| CliError::new(Failure::Usage, format!("invalid --from ref: {raw}")))?,
        None => selected_ref(inv)?,
    };

    let auth = CliAuth::from_invocation(inv)?;
    let (client, _) = open_read_write_client(
        raw_url,
        &auth,
        &domain,
        std::slice::from_ref(&domain),
        selector.clone(),
        options,
    )
    .await?;
    let dom = client.domain(domain);
    if dom
        .resolve_ref(&new_ref, selector.as_ref())
        .await
        .map_err(map_sdk_error)?
        .is_some()
    {
        return Err(CliError::new(
            Failure::Refused,
            format!("ref {new_ref} already exists"),
        ));
    }
    let (cid, wal) = dom
        .fork_ref_receipt(&new_ref, &Rev::Ref(from_ref.clone()), selector.as_ref())
        .await
        .map_err(map_sdk_error)?;

    if inv.has_flag("json") {
        Ok(json!({
            "fork": new_ref.as_str(),
            "from": from_ref.as_str(),
            "commit": cid.to_string(),
            "seq": wal.seq,
        })
        .to_string())
    } else {
        Ok(format!("forked {new_ref} from {from_ref} at {cid}"))
    }
}

async fn perform_three_way_merge(
    inv: &Invocation,
    target_ref: &RefName,
    other_rev: &Rev,
    default_msg: &str,
    options: &ExecOptions,
) -> Result<String, CliError> {
    let raw_url = require_store_raw(inv)?;
    let domain = selected_domain(inv)?;
    let selector = selected_selector(inv)?;
    let policy = match inv.flag_value("policy") {
        Some(p) => convert_merge_policy(
            parse_policy(p)
                .ok_or_else(|| CliError::new(Failure::Usage, format!("invalid --policy: {p}")))?,
        ),
        None => MergePolicy::Fail,
    };
    let message = inv.flag_value("message").unwrap_or(default_msg).to_owned();

    let auth = CliAuth::from_invocation(inv)?;
    let (client, _) = open_read_write_client(
        raw_url,
        &auth,
        &domain,
        std::slice::from_ref(&domain),
        selector.clone(),
        options,
    )
    .await?;
    let receipt = client
        .domain(domain)
        .merge_ref(
            target_ref,
            other_rev,
            policy,
            "terrane-cli",
            &message,
            selector.as_ref(),
        )
        .await
        .map_err(map_sdk_error)?;

    if inv.has_flag("json") {
        Ok(json!({
            "ref": target_ref.as_str(),
            "commit": receipt.commit_id.to_string(),
            "seq": receipt.wal_seq,
        })
        .to_string())
    } else {
        Ok(format!(
            "merged {} into {target_ref} (wal_seq={})",
            receipt.commit_id, receipt.wal_seq
        ))
    }
}

pub(super) async fn cmd_merge(inv: &Invocation, options: &ExecOptions) -> Result<String, CliError> {
    let target_ref = selected_ref(inv)?;
    let rev_raw = inv
        .args
        .first()
        .ok_or_else(|| CliError::new(Failure::Usage, "missing rev argument"))?;
    let rev = convert_rev(
        &parse_rev(rev_raw)
            .ok_or_else(|| CliError::new(Failure::Usage, format!("invalid rev: {rev_raw}")))?,
    )?;
    perform_three_way_merge(inv, &target_ref, &rev, "merge", options).await
}

pub(super) async fn cmd_fold(inv: &Invocation, options: &ExecOptions) -> Result<String, CliError> {
    let fork_raw = inv
        .args
        .first()
        .ok_or_else(|| CliError::new(Failure::Usage, "missing fork ref argument"))?;
    let fork_ref = RefName::parse(fork_raw)
        .map_err(|_| CliError::new(Failure::Usage, format!("invalid fork ref: {fork_raw}")))?;
    let target_ref = match inv.flag_value("into") {
        Some(raw) => RefName::parse(raw)
            .map_err(|_| CliError::new(Failure::Usage, format!("invalid --into ref: {raw}")))?,
        None => selected_ref(inv)?,
    };
    perform_three_way_merge(inv, &target_ref, &Rev::Ref(fork_ref), "fold", options).await
}

pub(super) async fn cmd_tag(inv: &Invocation, options: &ExecOptions) -> Result<String, CliError> {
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
        Some(raw) => convert_rev(
            &parse_rev(raw)
                .ok_or_else(|| CliError::new(Failure::Usage, format!("invalid rev: {raw}")))?,
        )?,
        None => Rev::Ref(selected_ref(inv)?),
    };

    let auth = CliAuth::from_invocation(inv)?;
    let (client, _) = open_read_write_client(
        raw_url,
        &auth,
        &domain,
        std::slice::from_ref(&domain),
        selector.clone(),
        options,
    )
    .await?;
    let dom = client.domain(domain);
    if dom
        .resolve_ref(&tag_ref, selector.as_ref())
        .await
        .map_err(map_sdk_error)?
        .is_some()
    {
        return Err(CliError::new(
            Failure::Refused,
            format!("tag {tag_ref} already exists"),
        ));
    }
    let (cid, wal) = dom
        .tag_ref_receipt(&tag_ref, &target_rev, selector.as_ref())
        .await
        .map_err(map_sdk_error)?;

    if inv.has_flag("json") {
        Ok(json!({
            "tag": tag_ref.as_str(),
            "commit": cid.to_string(),
            "seq": wal.seq,
        })
        .to_string())
    } else {
        Ok(format!("tagged {tag_ref} -> {cid}"))
    }
}

pub(super) async fn cmd_delete(
    inv: &Invocation,
    options: &ExecOptions,
) -> Result<String, CliError> {
    let raw_url = require_store_raw(inv)?;
    let domain = selected_domain(inv)?;
    let selector = selected_selector(inv)?;
    let name_raw = inv
        .args
        .first()
        .ok_or_else(|| CliError::new(Failure::Usage, "missing ref name argument"))?;
    let ref_name = RefName::parse(name_raw)
        .map_err(|_| CliError::new(Failure::Usage, format!("invalid ref: {name_raw}")))?;
    if ref_name.is_tag() {
        return Err(CliError::new(
            Failure::Refused,
            format!("cannot delete fixed tag {ref_name}"),
        ));
    }

    let auth = CliAuth::from_invocation(inv)?;
    let (client, _) = open_read_write_client(
        raw_url,
        &auth,
        &domain,
        std::slice::from_ref(&domain),
        selector.clone(),
        options,
    )
    .await?;
    let wal = client
        .domain(domain)
        .delete_ref(&ref_name, selector.as_ref())
        .await
        .map_err(map_sdk_error)?;

    if inv.has_flag("json") {
        Ok(json!({
            "deleted": ref_name.as_str(),
            "seq": wal.seq,
        })
        .to_string())
    } else {
        Ok(format!("deleted {ref_name} (wal_seq={})", wal.seq))
    }
}

pub(super) async fn cmd_promote(
    inv: &Invocation,
    options: &ExecOptions,
) -> Result<String, CliError> {
    let raw_url = require_store_raw(inv)?;
    let from_domain = selected_domain(inv)?;
    let selector = selected_selector(inv)?;
    let rev_raw = inv
        .args
        .first()
        .ok_or_else(|| CliError::new(Failure::Usage, "missing rev argument"))?;
    let rev = convert_rev(
        &parse_rev(rev_raw)
            .ok_or_else(|| CliError::new(Failure::Usage, format!("invalid rev: {rev_raw}")))?,
    )?;
    let into_raw = inv
        .flag_value("into")
        .ok_or_else(|| CliError::new(Failure::Usage, "missing required flag --into"))?;
    let into_domain = parse_cli_domain(into_raw)?;
    if from_domain == into_domain {
        return Err(CliError::new(
            Failure::Refused,
            "source and target disclosure domains must be distinct",
        ));
    }

    let target_ref = match inv.flag_value("target") {
        Some(raw) => RefName::parse(raw)
            .map_err(|_| CliError::new(Failure::Usage, format!("invalid --target ref: {raw}")))?,
        None => match &rev {
            Rev::Ref(r) => r.clone(),
            Rev::Commit(_) => selected_ref(inv)?,
            _ => selected_ref(inv)?,
        },
    };

    let auth = CliAuth::from_invocation(inv)?;
    let (client, _) = open_read_write_client(
        raw_url,
        &auth,
        &into_domain,
        std::slice::from_ref(&into_domain),
        selector.clone(),
        options,
    )
    .await?;
    let receipt = client
        .promote(
            &from_domain,
            &rev,
            &into_domain,
            &target_ref,
            selector.as_ref(),
        )
        .await
        .map_err(map_sdk_error)?;

    if inv.has_flag("json") {
        Ok(json!({
            "promoted": receipt.commit_id.to_string(),
            "from": from_domain.to_string(),
            "into": into_domain.to_string(),
            "target": target_ref.as_str(),
            "packsCopied": receipt.packs_uploaded,
            "seq": receipt.wal_seq,
        })
        .to_string())
    } else {
        Ok(format!(
            "promoted {} from {from_domain} into {into_domain} ({target_ref}, packs_copied={})",
            receipt.commit_id, receipt.packs_uploaded
        ))
    }
}

pub(super) async fn cmd_endorse(
    inv: &Invocation,
    options: &ExecOptions,
) -> Result<String, CliError> {
    let raw_url = require_store_raw(inv)?;
    let domain = selected_domain(inv)?;
    let selector = selected_selector(inv)?;

    let label_raw = inv
        .flag_value("label")
        .ok_or_else(|| CliError::new(Failure::Usage, "missing required flag --label"))?;
    let (label_key_bytes, label_val_bytes) = parse_claim(label_raw)
        .ok_or_else(|| CliError::new(Failure::Usage, format!("invalid --label: {label_raw}")))?;
    let label_key = String::from_utf8(label_key_bytes)
        .map_err(|_| CliError::new(Failure::Usage, "label key must be valid UTF-8"))?;
    let label_value = String::from_utf8(label_val_bytes)
        .map_err(|_| CliError::new(Failure::Usage, "label value must be valid UTF-8"))?;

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
        Some(raw) => {
            let d = parse_digest(raw).ok_or_else(|| {
                CliError::new(Failure::Usage, format!("invalid --closure digest: {raw}"))
            })?;
            Some(ObjectDigest::from_bytes(*d.as_bytes()))
        }
        None => None,
    };

    let endorser_key = read_signing_key(key_path)?;
    let auth = CliAuth::from_invocation(inv)?;
    let (client, _) = open_read_write_client(
        raw_url,
        &auth,
        &domain,
        std::slice::from_ref(&domain),
        selector.clone(),
        options,
    )
    .await?;
    let dom = client.domain(domain.clone());
    let store_info = dom.store_info().await.map_err(map_sdk_error)?;

    let ns_raw = inv.flag_value("ns").unwrap_or("refs");
    let namespace = Namespace::parse(ns_raw)
        .map_err(|_| CliError::new(Failure::Usage, format!("invalid --ns: {ns_raw}")))?;

    let (catalog_key, content_id) = if let Some(target_digest_raw) = inv.flag_value("target") {
        let d = parse_digest(target_digest_raw).ok_or_else(|| {
            CliError::new(
                Failure::Usage,
                format!("invalid --target digest: {target_digest_raw}"),
            )
        })?;
        let cid = ObjectDigest::from_bytes(*d.as_bytes());
        let key = inv
            .flag_value("catalog-key")
            .map(|s| s.as_bytes().to_vec())
            .unwrap_or_else(|| cid.to_string().into_bytes());
        (key, cid)
    } else {
        let rev =
            match inv.args.first() {
                Some(raw) => convert_rev(&parse_rev(raw).ok_or_else(|| {
                    CliError::new(Failure::Usage, format!("invalid target: {raw}"))
                })?)?,
                None => Rev::Ref(selected_ref(inv)?),
            };
        let commit_id = dom
            .resolve_rev(&rev, selector.as_ref())
            .await
            .map_err(map_sdk_error)?;
        let cid = ObjectDigest::from_bytes(commit_id.into_bytes());
        let key = match inv.flag_value("catalog-key") {
            Some(s) => s.as_bytes().to_vec(),
            None => match &rev {
                Rev::Ref(r) => r.as_str().as_bytes().to_vec(),
                Rev::Commit(c) => c.to_string().into_bytes(),
                _ => cid.to_string().into_bytes(),
            },
        };
        (key, cid)
    };

    let mut target = EndorsementTarget::new(
        store_info.catalog_id,
        domain,
        namespace.clone(),
        catalog_key.clone(),
        content_id,
    );
    if let Some(cd) = closure_digest {
        target = target.with_closure_digest(cd);
    }

    let endorsement = SignedEndorsement::sign(
        target,
        label_key.clone(),
        label_value.clone(),
        Some(expires),
        &endorser_key,
    )
    .map_err(map_sdk_error)?;
    let endorsement_id = endorsement.id().map_err(map_sdk_error)?;
    let _ = dom.endorse(&endorsement).await.map_err(map_sdk_error)?;

    if inv.has_flag("json") {
        Ok(json!({
            "id": endorsement_id.to_string(),
            "ns": namespace.as_str(),
            "key": String::from_utf8_lossy(&catalog_key),
            "target": content_id.to_string(),
            "label": format!("{label_key}={label_value}"),
            "expires": expires,
        })
        .to_string())
    } else {
        Ok(format!(
            "endorsed {content_id} with {label_key}={label_value} (id={endorsement_id})"
        ))
    }
}

pub(super) async fn cmd_recall_content(
    inv: &Invocation,
    options: &ExecOptions,
) -> Result<String, CliError> {
    cmd_recall_digest(inv, options, false).await
}

pub(super) async fn cmd_recall_payload(
    inv: &Invocation,
    options: &ExecOptions,
) -> Result<String, CliError> {
    cmd_recall_digest(inv, options, true).await
}

async fn cmd_recall_digest(
    inv: &Invocation,
    options: &ExecOptions,
    unsigned_payload: bool,
) -> Result<String, CliError> {
    let raw_url = require_store_raw(inv)?;
    let domain = selected_domain(inv)?;
    let digest_raw = inv
        .args
        .first()
        .ok_or_else(|| CliError::new(Failure::Usage, "missing digest argument"))?;
    let d = parse_digest(digest_raw)
        .ok_or_else(|| CliError::new(Failure::Usage, format!("invalid digest: {digest_raw}")))?;
    let digest = ObjectDigest::from_bytes(*d.as_bytes());
    let reason = inv.flag_value("reason").unwrap_or("recalled").to_owned();
    let global = inv.has_flag("global");
    let now = SystemClock.realtime_secs();

    let target = if unsigned_payload {
        RecallTarget::UnsignedPayload(digest)
    } else {
        RecallTarget::ContentDigest(digest)
    };
    let req = RecallRequest::new(target, reason).recalled_at(now);
    let recall_id = req.id(now).map_err(map_sdk_error)?;

    let auth = CliAuth::from_invocation(inv)?;
    let (client, creds) = open_read_write_client(
        raw_url,
        &auth,
        &domain,
        std::slice::from_ref(&domain),
        None,
        options,
    )
    .await?;
    let admin = AdminCapability::new(creds).map_err(map_sdk_error)?;
    let dom = client.domain(domain);
    if global {
        let _ = dom
            .recall_global(&admin, &req)
            .await
            .map_err(map_sdk_error)?;
    } else {
        let _ = dom.recall(&admin, &req).await.map_err(map_sdk_error)?;
    }

    let kind_label = if unsigned_payload {
        "payload"
    } else {
        "content"
    };

    if inv.has_flag("json") {
        Ok(json!({
            "id": recall_id.to_string(),
            "kind": kind_label,
            "target": digest.to_string(),
            "global": global,
            "recalledAt": now,
        })
        .to_string())
    } else {
        Ok(format!(
            "recalled {kind_label} {digest} (id={recall_id}, global={global})"
        ))
    }
}

pub(super) async fn cmd_recall_token(
    inv: &Invocation,
    options: &ExecOptions,
) -> Result<String, CliError> {
    let raw_url = require_store_raw(inv)?;
    let domain = selected_domain(inv)?;
    let token_id_raw = inv
        .args
        .first()
        .ok_or_else(|| CliError::new(Failure::Usage, "missing tokenId argument"))?;
    let raw_tid = parse_digest(token_id_raw)
        .ok_or_else(|| CliError::new(Failure::Usage, format!("invalid tokenId: {token_id_raw}")))?;
    let token_id = ObjectDigest::from_bytes(*raw_tid.as_bytes());
    let root_path = inv
        .flag_value("root-token")
        .ok_or_else(|| CliError::new(Failure::Usage, "missing required flag --root-token"))?;
    let root_bundle = read_token_bundle(Path::new(root_path))
        .map_err(|err| CliError::new(Failure::Refused, err.to_string()))?;
    let computed_raw = root_bundle
        .token
        .id()
        .map_err(|err| CliError::new(Failure::Corrupt, err.to_string()))?;
    let computed_id = ObjectDigest::from_bytes(*computed_raw.as_bytes());
    if computed_id != token_id {
        return Err(CliError::new(
            Failure::Refused,
            format!("root token file id {computed_id} does not match tokenId {token_id}"),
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
    let reason = inv.flag_value("reason").unwrap_or("revoked").to_owned();
    let global = inv.has_flag("global");
    let now = SystemClock.realtime_secs();

    let root_token_cbor = encode_token(&root_bundle.token)
        .map_err(|err| CliError::new(Failure::Corrupt, format!("encode root token: {err}")))?;
    let req = RecallRequest::new(
        RecallTarget::TokenId {
            id: token_id,
            token_expiry,
        },
        reason,
    )
    .recalled_at(now)
    .with_root_token_cbor(&root_token_cbor)
    .map_err(map_sdk_error)?;
    let recall_id = req.id(now).map_err(map_sdk_error)?;

    let auth = CliAuth::from_invocation(inv)?;
    let (client, creds) = open_read_write_client(
        raw_url,
        &auth,
        &domain,
        std::slice::from_ref(&domain),
        None,
        options,
    )
    .await?;
    let admin = AdminCapability::new(creds).map_err(map_sdk_error)?;
    let dom = client.domain(domain);
    if global {
        let _ = dom
            .recall_global(&admin, &req)
            .await
            .map_err(map_sdk_error)?;
    } else {
        let _ = dom.recall(&admin, &req).await.map_err(map_sdk_error)?;
    }

    if inv.has_flag("json") {
        Ok(json!({
            "id": recall_id.to_string(),
            "kind": "token",
            "tokenId": token_id.to_string(),
            "tokenExpiry": token_expiry,
            "global": global,
            "recalledAt": now,
        })
        .to_string())
    } else {
        Ok(format!(
            "recalled token {token_id} (id={recall_id}, global={global})"
        ))
    }
}

pub(super) async fn cmd_restore(inv: &Invocation) -> Result<String, CliError> {
    let raw_url = require_store_raw(inv)?;
    let store = open_direct_admin_store(raw_url, "restore").await?;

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
