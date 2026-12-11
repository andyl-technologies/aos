//! Replication, token lifecycle, garbage collection, cache retention, and
//! sharded job command implementations for `terrane`: `push`, `pull`,
//! `token issue`, `token attenuate`, `token show`, `gc`, `retain`, `job run`,
//! and `job status`.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::Path;
use std::sync::Arc;

use ed25519_dalek::SigningKey;
use serde_json::{Value, json};
use terrane_authz::{
    Block, Caveat, Grant, Pattern, RootBlock, Verb, attenuate_token_ed25519, issue_token_ed25519,
};
use terrane_cache_core::layout::StoredContents;
use terrane_core::base::{Digest, Kind};
use terrane_core::ident::{format_digest, hex_encode, object_id};
use terrane_core::refs::{RefName, RefRecord, RefTarget};
use terrane_format::commit::decode_commit;
use terrane_gc::runner::{Collector, GcConfig};
use terrane_jobs::pack_cache::GatewayPackCache;
use terrane_jobs::runner::{RunnerError, ShardRunRequest, inspect_job_status, run_shard};
use terrane_pack::{
    HardenedZstdCodec, PackBody, PackCodec, PackScanner, ZstdCodec, index_of, max_decompressed,
};
use terrane_store::backend::TypedStore;
use terrane_store::clock::{Clock, NonceSource, OsNonceSource, SystemClock};
use terrane_surfaces::{actions, oci, reapi};

use super::keys::{HolderKeyInput, read_holder_key, read_key_seed};
use super::store::{
    AuthCreds, DynObjectStore, StoreHandle, build_signed_commit, load_commit_obj,
    load_tree_for_commit, next_ref_record, resolve_rev_commit,
};
use super::{CliError, DEFAULT_RETAIN_AGE, require_store_raw, selected_domain, selected_ref};
use crate::parser::{Failure, Invocation, parse_grant, parse_number, parse_ref, parse_rev};
use crate::token_bundle::{TokenBundle, read_token_bundle, write_token_bundle};

fn commit_descends_in_map(
    parents: &BTreeMap<Digest, Vec<Digest>>,
    new_cid: &Digest,
    old_cid: &Digest,
) -> bool {
    if new_cid == old_cid {
        return true;
    }
    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();
    visited.insert(*new_cid);
    queue.push_back(*new_cid);
    while let Some(cur) = queue.pop_front() {
        if let Some(ps) = parents.get(&cur) {
            for &p in ps {
                if p == *old_cid {
                    return true;
                }
                if visited.insert(p) {
                    queue.push_back(p);
                }
            }
        }
    }
    false
}

async fn sync_stores(
    inv: &Invocation,
    src_url: &str,
    dst_url: &str,
    ref_args: &[String],
    verb: &str,
    pack_cache: &GatewayPackCache,
) -> Result<String, CliError> {
    let domain = selected_domain(inv)?;
    let creds = AuthCreds::from_invocation(inv)?;
    let src = StoreHandle::open(src_url, &creds, pack_cache).await?;
    let dst = StoreHandle::open(dst_url, &creds, pack_cache).await?;

    let src_packs = src.list_packs(&domain).await?;
    let mut commit_parents: BTreeMap<Digest, Vec<Digest>> = BTreeMap::new();
    let codec = HardenedZstdCodec::default();
    for (_id, pack_bytes) in &src_packs {
        if let Ok(frames) = PackScanner::scan(pack_bytes) {
            for frame in frames {
                if frame.kind != Kind::Commit {
                    continue;
                }
                let raw = match frame.codec {
                    PackCodec::Raw => frame.stored,
                    PackCodec::Zstd => {
                        let Ok(b) =
                            codec.decompress_bounded(&frame.stored, max_decompressed(Kind::Commit))
                        else {
                            continue;
                        };
                        b
                    }
                };
                if let Ok(c) = decode_commit(&raw) {
                    let cid = object_id(Kind::Commit, &raw);
                    commit_parents.insert(cid, c.parents);
                }
            }
        }
    }

    let dst_existing_packs: BTreeSet<Digest> = dst
        .list_packs(&domain)
        .await?
        .into_iter()
        .map(|(id, _)| id)
        .collect();

    // Transfer data packs before metadata packs to preserve closure order.
    let mut packs_transferred = 0usize;
    let mut data_packs = Vec::new();
    let mut meta_packs = Vec::new();
    for (id, bytes) in src_packs {
        if dst_existing_packs.contains(&id) {
            continue;
        }
        let is_data = index_of(&bytes)
            .ok()
            .and_then(|idx| {
                idx.rows
                    .first()
                    .map(|r| matches!(r.kind, Kind::Chunk | Kind::Manifest))
            })
            .unwrap_or(false);
        if is_data {
            data_packs.push(bytes);
        } else {
            meta_packs.push(bytes);
        }
    }
    for pack in data_packs.into_iter().chain(meta_packs) {
        let _ = dst.put_raw_pack(&domain, pack).await?;
        packs_transferred += 1;
    }

    let refs_to_sync: Vec<(RefName, RefRecord)> = if ref_args.is_empty() {
        src.list_refs(&domain).await?
    } else {
        let mut selected = Vec::with_capacity(ref_args.len());
        for raw in ref_args {
            let name = parse_ref(raw)
                .ok_or_else(|| CliError::new(Failure::Usage, format!("invalid ref: {raw}")))?;
            let (rec, _) = src.get_ref(&domain, &name).await?.ok_or_else(|| {
                CliError::new(
                    Failure::NotFound,
                    format!("ref {} not found on source", name.render()),
                )
            })?;
            selected.push((name, rec));
        }
        selected
    };

    let now = SystemClock.realtime_secs();
    let mut refs_updated = 0usize;
    for (name, src_rec) in refs_to_sync {
        let dst_existing = dst.get_ref(&domain, &name).await?;
        if let Some((cur, _)) = &dst_existing
            && cur.target == src_rec.target
        {
            continue;
        }
        let next_seq = dst_existing
            .as_ref()
            .map_or(1, |(cur, _)| cur.seq.saturating_add(1));
        let next_epoch = dst_existing
            .as_ref()
            .map_or(src_rec.epoch, |(cur, _)| cur.epoch);
        let descends = match (
            dst_existing.as_ref().map(|(c, _)| &c.target),
            &src_rec.target,
        ) {
            (Some(RefTarget::Commit(old_cid)), RefTarget::Commit(new_cid)) => {
                commit_descends_in_map(&commit_parents, new_cid, old_cid)
            }
            (Some(RefTarget::Deleted) | None, RefTarget::Commit(_)) => true,
            (_, RefTarget::Deleted) => false,
        };
        let new_rec = next_ref_record(
            &name,
            dst_existing.as_ref().map(|(old_rec, _)| old_rec),
            src_rec.target,
            next_seq,
            next_epoch,
            descends,
            now,
        );
        let stamp = match new_rec.target {
            RefTarget::Commit(_) => Some((creds.token_id, now)),
            RefTarget::Deleted => None,
        };
        let _ = dst
            .cas_ref(&domain, &name, dst_existing, new_rec, stamp)
            .await?;
        refs_updated += 1;
    }

    if inv.has_flag("json") {
        Ok(json!({
            "action": verb,
            "packsTransferred": packs_transferred,
            "refsUpdated": refs_updated,
        })
        .to_string())
    } else {
        Ok(format!(
            "{verb} complete: {packs_transferred} packs transferred, {refs_updated} refs updated"
        ))
    }
}

pub(super) async fn cmd_push(
    inv: &Invocation,
    pack_cache: &GatewayPackCache,
) -> Result<String, CliError> {
    let local_url = require_store_raw(inv)?;
    let remote_url = inv
        .args
        .first()
        .ok_or_else(|| CliError::new(Failure::Usage, "missing remote store URL"))?;
    sync_stores(
        inv,
        local_url,
        remote_url,
        &inv.args[1..],
        "push",
        pack_cache,
    )
    .await
}

pub(super) async fn cmd_pull(
    inv: &Invocation,
    pack_cache: &GatewayPackCache,
) -> Result<String, CliError> {
    let local_url = require_store_raw(inv)?;
    let remote_url = inv
        .args
        .first()
        .ok_or_else(|| CliError::new(Failure::Usage, "missing remote store URL"))?;
    sync_stores(
        inv,
        remote_url,
        local_url,
        &inv.args[1..],
        "pull",
        pack_cache,
    )
    .await
}

pub(super) fn cmd_token_issue(inv: &Invocation) -> Result<String, CliError> {
    let domain = selected_domain(inv)?;
    let subject = inv
        .flag_value("subject")
        .ok_or_else(|| CliError::new(Failure::Usage, "missing required flag --subject"))?;
    let expires_str = inv
        .flag_value("expires")
        .ok_or_else(|| CliError::new(Failure::Usage, "missing required flag --expires"))?;
    let expires = parse_number(expires_str)
        .ok_or_else(|| CliError::new(Failure::Usage, "invalid --expires"))?;
    let key_path = inv
        .flag_value("key")
        .ok_or_else(|| CliError::new(Failure::Usage, "missing required flag --key"))?;
    let output_path = inv
        .flag_value("output")
        .ok_or_else(|| CliError::new(Failure::Usage, "missing required flag --output"))?;

    let issuer_seed = read_key_seed(key_path)?;
    let issuer_key = SigningKey::from_bytes(&issuer_seed);

    let holder_input = match inv.flag_value("holder") {
        Some(path) => read_holder_key(path)?,
        None => {
            let first = OsNonceSource
                .next_nonce()
                .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?;
            let second = OsNonceSource
                .next_nonce()
                .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?;
            let mut seed = [0u8; 32];
            seed[..16].copy_from_slice(&first);
            seed[16..].copy_from_slice(&second);
            HolderKeyInput::PrivateSeed(seed)
        }
    };

    let mut grants = Vec::new();
    for raw_grant in inv.flag_values("grant") {
        let Some((pattern, verbs)) = parse_grant(raw_grant) else {
            return Err(CliError::new(
                Failure::Usage,
                format!("invalid grant: {raw_grant}"),
            ));
        };
        grants.push(Grant {
            domain: domain.clone(),
            pattern,
            verbs,
        });
    }

    let root = RootBlock {
        subject: subject.as_bytes().to_vec(),
        grants,
        expiry: expires,
        holder: holder_input.public_bytes(),
        claims: Vec::new(),
    };
    let token = issue_token_ed25519(&issuer_key, root)
        .map_err(|err| CliError::new(Failure::Corrupt, err.to_string()))?;
    let token_id = token
        .id()
        .map_err(|err| CliError::new(Failure::Corrupt, err.to_string()))?;
    let bundle = TokenBundle {
        token,
        holder_privkey: holder_input.seed_or_zero(),
    };
    write_token_bundle(Path::new(output_path), &bundle)
        .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?;

    if inv.has_flag("json") {
        Ok(json!({
            "id": format_digest(&token_id),
            "output": output_path,
            "issuer": hex_encode(&issuer_key.verifying_key().to_bytes()),
            "holder": hex_encode(&holder_input.public_bytes()),
        })
        .to_string())
    } else {
        Ok(format!(
            "wrote token {} to {output_path}",
            format_digest(&token_id)
        ))
    }
}

pub(super) fn cmd_token_attenuate(inv: &Invocation) -> Result<String, CliError> {
    let domain = selected_domain(inv)?;
    let input_path = inv
        .args
        .first()
        .ok_or_else(|| CliError::new(Failure::Usage, "missing token file argument"))?;
    let output_path = inv
        .flag_value("output")
        .ok_or_else(|| CliError::new(Failure::Usage, "missing required flag --output"))?;

    let existing = read_token_bundle(Path::new(input_path))
        .map_err(|err| CliError::new(Failure::Refused, err.to_string()))?;
    let current_holder = SigningKey::from_bytes(&existing.holder_privkey);

    let next_holder = match inv.flag_value("holder") {
        Some(path) => read_holder_key(path)?,
        None => HolderKeyInput::PrivateSeed(existing.holder_privkey),
    };

    let mut grants = Vec::new();
    for raw_grant in inv.flag_values("grant") {
        let Some((pattern, verbs)) = parse_grant(raw_grant) else {
            return Err(CliError::new(
                Failure::Usage,
                format!("invalid grant: {raw_grant}"),
            ));
        };
        grants.push(Grant {
            domain: domain.clone(),
            pattern,
            verbs,
        });
    }

    let mut caveats = Vec::new();
    if let Some(before_str) = inv.flag_value("before")
        && let Some(ts) = parse_number(before_str)
    {
        caveats.push(Caveat::Before(ts));
    }
    if let Some(within_str) = inv.flag_value("within")
        && let Some(pattern) = Pattern::parse(within_str.as_bytes())
    {
        caveats.push(Caveat::Ref(pattern));
    }
    if inv.flag_value("epoch").is_some() {
        return Err(CliError::new(
            Failure::Usage,
            "epoch caveats are retired; revoke tokens via provenance recalls instead",
        ));
    }

    let block = Block {
        grants,
        holder: next_holder.public_bytes(),
        caveats,
    };
    let attenuated = attenuate_token_ed25519(&existing.token, &current_holder, block)
        .map_err(|err| CliError::new(Failure::Corrupt, err.to_string()))?;
    let token_id = attenuated
        .id()
        .map_err(|err| CliError::new(Failure::Corrupt, err.to_string()))?;
    let out_bundle = TokenBundle {
        token: attenuated,
        holder_privkey: next_holder.seed_or_zero(),
    };
    write_token_bundle(Path::new(output_path), &out_bundle)
        .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?;

    if inv.has_flag("json") {
        Ok(json!({
            "id": format_digest(&token_id),
            "output": output_path,
            "holder": hex_encode(&next_holder.public_bytes()),
        })
        .to_string())
    } else {
        Ok(format!(
            "wrote attenuated token {} to {output_path}",
            format_digest(&token_id)
        ))
    }
}

fn render_verb(v: Verb) -> &'static str {
    match v {
        Verb::Read => "read",
        Verb::Fork => "fork",
        Verb::Commit => "commit",
        Verb::Tag => "tag",
        Verb::Admin => "admin",
    }
}

fn render_grant_json(g: &Grant) -> Value {
    json!({
        "domain": g.domain.render().unwrap_or_default(),
        "pattern": String::from_utf8_lossy(&g.pattern.render()),
        "verbs": g.verbs.iter().copied().map(render_verb).collect::<Vec<_>>(),
    })
}

fn render_caveat_json(c: &Caveat) -> Value {
    match c {
        Caveat::Before(ts) => json!({ "kind": "before", "timestamp": ts }),
        Caveat::Ref(pat) => json!({
            "kind": "within",
            "pattern": String::from_utf8_lossy(&pat.render()),
        }),
        Caveat::Provenance(labels) => json!({
            "kind": "provenance",
            "labels": labels
                .iter()
                .map(|(k, v)| json!([String::from_utf8_lossy(k), String::from_utf8_lossy(v)]))
                .collect::<Vec<_>>(),
        }),
    }
}

pub(super) fn cmd_token_show(inv: &Invocation) -> Result<String, CliError> {
    let file_path = inv
        .args
        .first()
        .ok_or_else(|| CliError::new(Failure::Usage, "missing token file argument"))?;
    let bundle = read_token_bundle(Path::new(file_path))
        .map_err(|err| CliError::new(Failure::Refused, err.to_string()))?;
    let token_id = bundle
        .token
        .id()
        .map_err(|err| CliError::new(Failure::Corrupt, err.to_string()))?;
    let subject = String::from_utf8_lossy(&bundle.token.root.subject).into_owned();
    let expires = bundle.token.root.expiry;
    let holder_hex = hex_encode(bundle.token.holder());
    let links = bundle.token.links.len();

    let mut all_grants: Vec<Value> = bundle
        .token
        .root
        .grants
        .iter()
        .map(render_grant_json)
        .collect();
    let mut all_caveats: Vec<Value> = Vec::new();
    for link in &bundle.token.links {
        all_grants.extend(link.block.grants.iter().map(render_grant_json));
        all_caveats.extend(link.block.caveats.iter().map(render_caveat_json));
    }

    if inv.has_flag("json") {
        Ok(json!({
            "id": format_digest(&token_id),
            "subject": subject,
            "expires": expires,
            "holder": holder_hex,
            "links": links,
            "grants": all_grants,
            "caveats": all_caveats,
        })
        .to_string())
    } else {
        let lines = [
            format!("id: {}", format_digest(&token_id)),
            format!("subject: {subject}"),
            format!("expires: {expires}"),
            format!("holder: {holder_hex}"),
            format!("links: {links}"),
            format!(
                "grants: {}",
                serde_json::to_string(&all_grants).unwrap_or_default()
            ),
            format!(
                "caveats: {}",
                serde_json::to_string(&all_caveats).unwrap_or_default()
            ),
        ];
        Ok(lines.join("\n"))
    }
}

pub(super) async fn cmd_gc(
    inv: &Invocation,
    pack_cache: &GatewayPackCache,
) -> Result<String, CliError> {
    let raw_url = require_store_raw(inv)?;
    let creds = AuthCreds::from_invocation(inv)?;
    let handle = StoreHandle::open(raw_url, &creds, pack_cache).await?;
    let raw_store = handle.require_direct("gc")?;
    let nonces = Arc::new(OsNonceSource);
    let typed = TypedStore::open(DynObjectStore(raw_store), nonces.as_ref())
        .await
        .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?;

    let dry_run = inv.has_flag("dry-run");
    let config = GcConfig {
        dry_run,
        ..GcConfig::default()
    };
    let collector = Collector::new(typed, Arc::new(SystemClock), nonces, config);
    let report = collector
        .run_cycle()
        .await
        .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?;

    if inv.has_flag("json") {
        Ok(json!({
            "dryRun": dry_run,
            "leaseEpoch": report.lease_epoch,
            "domainsScanned": report.domains_scanned,
            "manifestsScanned": report.manifests_scanned,
            "walsScanned": report.wals_scanned,
            "liveObjects": report.live_objects,
            "packsTombstoned": report.packs_tombstoned,
            "packsRestored": report.packs_restored,
            "packsDeleted": report.packs_deleted,
            "metaTombstoned": report.meta_tombstoned,
            "metaRestored": report.meta_restored,
            "metaDeleted": report.meta_deleted,
            "walsDeleted": report.wals_deleted,
            "walsQuarantined": report.wals_quarantined,
            "quarantinedWalsDeleted": report.quarantined_wals_deleted,
            "manifestsDeleted": report.manifests_deleted,
            "recallsPruned": report.recalls_pruned,
            "probesDeleted": report.probes_deleted,
            "orphanTombstonesSwept": report.orphan_tombstones_swept,
            "orphanFilesReclaimed": report.orphan_files_reclaimed,
        })
        .to_string())
    } else {
        Ok(format!(
            "gc{} complete: domains={} manifests={} wals={} live_objects={} tombstoned={} deleted={}",
            if dry_run { " (dry-run)" } else { "" },
            report.domains_scanned,
            report.manifests_scanned,
            report.wals_scanned,
            report.live_objects,
            report.packs_tombstoned,
            report.packs_deleted
        ))
    }
}

pub(super) async fn cmd_retain(
    inv: &Invocation,
    pack_cache: &GatewayPackCache,
) -> Result<String, CliError> {
    let raw_url = require_store_raw(inv)?;
    let domain = selected_domain(inv)?;
    let ref_name = selected_ref(inv)?;
    let cache_kind = inv
        .args
        .first()
        .map(String::as_str)
        .ok_or_else(|| CliError::new(Failure::Usage, "missing cache surface kind"))?;
    let age = match inv.flag_value("age") {
        Some(raw) => parse_number(raw)
            .ok_or_else(|| CliError::new(Failure::Usage, format!("invalid --age: {raw}")))?,
        None => DEFAULT_RETAIN_AGE,
    };
    let dry_run = inv.has_flag("dry-run");

    let creds = AuthCreds::from_invocation(inv)?;
    let store = StoreHandle::open(raw_url, &creds, pack_cache).await?;
    let objects = store.load_all_objects(&domain).await?;
    let existing = store.get_ref(&domain, &ref_name).await?.ok_or_else(|| {
        CliError::new(
            Failure::NotFound,
            format!("ref {} not found", ref_name.render()),
        )
    })?;
    let RefTarget::Commit(head_cid) = existing.0.target else {
        return Err(CliError::new(
            Failure::NotFound,
            format!("ref {} is deleted", ref_name.render()),
        ));
    };
    let head_commit = load_commit_obj(&objects, &head_cid)?;
    let tree = load_tree_for_commit(&objects, &head_commit)?;

    let mut contents = StoredContents::new();
    for (&id, (kind, raw)) in &objects {
        if matches!(kind, Kind::Chunk | Kind::Manifest) {
            contents.insert_object(id, raw.clone());
        }
    }

    let now = SystemClock.realtime_secs();
    let head_time = head_commit.time;
    let added_fn = |_path: &[Vec<u8>]| Some(head_time);

    let (removed_count, next_tree) = match cache_kind {
        "reapi" => {
            let (removed, published) =
                reapi::reapi_commit(&mut contents, age, now, &added_fn, &tree)
                    .ok_or_else(|| CliError::new(Failure::Corrupt, "corrupt .terrane/used"))?;
            (removed.len(), published)
        }
        "oci" => {
            let (removed, published) =
                oci::oci_commit(&mut contents, age, now, &added_fn, &tree)
                    .ok_or_else(|| CliError::new(Failure::Corrupt, "corrupt .terrane/used"))?;
            (removed.len(), published)
        }
        "actions" => {
            let (removed, published) =
                actions::actions_commit(&mut contents, age, now, &added_fn, &tree)
                    .ok_or_else(|| CliError::new(Failure::Corrupt, "corrupt .terrane/used"))?;
            (removed.len(), published)
        }
        other => {
            return Err(CliError::new(
                Failure::Usage,
                format!("unsupported cache surface: {other}"),
            ));
        }
    };

    let mut published_commit = None;
    if !dry_run {
        let mut extra_bodies = Vec::new();
        for (&id, body) in contents.objects() {
            if !objects.contains_key(&id) {
                let kind = if object_id(Kind::Chunk, body) == id {
                    Kind::Chunk
                } else {
                    Kind::Manifest
                };
                extra_bodies.push(PackBody {
                    kind,
                    id,
                    codec: PackCodec::Raw,
                    stored: body.clone(),
                });
            }
        }
        let (cid, bodies) = build_signed_commit(
            &next_tree,
            Vec::new(),
            "terrane-retain",
            &format!("retain {cache_kind} age={age} removed={removed_count}"),
            &creds,
            now,
            extra_bodies,
        )?;
        store.write_bodies(&domain, bodies).await?;

        let new_rec = next_ref_record(
            &ref_name,
            Some(&existing.0),
            RefTarget::Commit(cid),
            existing.0.seq.saturating_add(1),
            existing.0.epoch,
            false,
            now,
        );
        let _ = store
            .cas_ref(
                &domain,
                &ref_name,
                Some(existing),
                new_rec,
                Some((creds.token_id, now)),
            )
            .await?;
        published_commit = Some(cid);
    }

    if inv.has_flag("json") {
        Ok(json!({
            "surface": cache_kind,
            "age": age,
            "dryRun": dry_run,
            "removed": removed_count,
            "commit": published_commit.as_ref().map(format_digest),
        })
        .to_string())
    } else {
        Ok(format!(
            "retain {cache_kind}{} removed={removed_count}",
            if dry_run { " (dry-run)" } else { "" }
        ))
    }
}

fn map_job_error(err: RunnerError) -> CliError {
    let failure = match err {
        RunnerError::Usage(_) => Failure::Usage,
        RunnerError::Unavailable(_) => Failure::Unavailable,
        RunnerError::NotFound(_) => Failure::NotFound,
        RunnerError::Conflict(_) => Failure::Conflict,
        RunnerError::Corrupt(_) => Failure::Corrupt,
        RunnerError::WorkerFailed { .. } => Failure::Refused,
    };
    CliError::new(failure, err.to_string())
}

pub(super) async fn cmd_job_run(
    inv: &Invocation,
    pack_cache: &GatewayPackCache,
) -> Result<String, CliError> {
    let raw_url = require_store_raw(inv)?;
    let domain = selected_domain(inv)?;
    let job_name = inv
        .args
        .first()
        .ok_or_else(|| CliError::new(Failure::Usage, "missing job name argument"))?;
    let target_raw = inv
        .args
        .get(1)
        .ok_or_else(|| CliError::new(Failure::Usage, "missing target rev argument"))?;
    let target_rev = parse_rev(target_raw).ok_or_else(|| {
        CliError::new(Failure::Usage, format!("invalid target rev: {target_raw}"))
    })?;
    let total_shards = match inv.flag_value("shards") {
        Some(raw) => parse_number(raw)
            .and_then(|v| usize::try_from(v).ok())
            .filter(|&v| v > 0)
            .ok_or_else(|| CliError::new(Failure::Usage, format!("invalid --shards: {raw}")))?,
        None => 1,
    };
    let shard = match inv.flag_value("shard") {
        Some(raw) => parse_number(raw)
            .and_then(|v| usize::try_from(v).ok())
            .ok_or_else(|| CliError::new(Failure::Usage, format!("invalid --shard: {raw}")))?,
        None => 0,
    };

    let creds = AuthCreds::from_invocation(inv)?;
    let store = StoreHandle::open(raw_url, &creds, pack_cache).await?;
    let base_commit = resolve_rev_commit(&store, &domain, &target_rev).await?;

    let outcome = run_shard(
        ShardRunRequest {
            store_url: Some(raw_url.to_owned()),
            domain,
            job: job_name.clone(),
            base_commit,
            total_shards,
            shard,
            resume_cursor: None,
            keys: Vec::new(),
            command: inv.args[2..].to_vec(),
        },
        &creds.as_job_credentials(),
    )
    .await
    .map_err(map_job_error)?;

    if inv.has_flag("json") {
        Ok(json!({
            "job": outcome.job,
            "baseCommit": format_digest(&outcome.base_commit),
            "shard": outcome.shard,
            "totalShards": outcome.total_shards,
            "cursor": outcome.cursor,
            "shardLen": outcome.shard_len,
            "processed": outcome.processed,
            "commit": outcome.commit_id.as_ref().map(format_digest),
        })
        .to_string())
    } else {
        Ok(format!(
            "job={} shard={}/{} cursor={}/{}",
            outcome.job, outcome.shard, outcome.total_shards, outcome.cursor, outcome.shard_len
        ))
    }
}

pub(super) async fn cmd_job_status(inv: &Invocation) -> Result<String, CliError> {
    let raw_url = require_store_raw(inv)?;
    let domain = selected_domain(inv)?;
    let job_name = inv
        .args
        .first()
        .ok_or_else(|| CliError::new(Failure::Usage, "missing job name argument"))?;
    let creds = AuthCreds::from_invocation(inv)?;

    let rows = inspect_job_status(raw_url, &domain, job_name, &creds.as_job_credentials())
        .await
        .map_err(map_job_error)?;

    if inv.has_flag("json") {
        let items: Vec<Value> = rows
            .iter()
            .map(|(ref_str, cursor, rec)| {
                json!({
                    "ref": ref_str,
                    "seq": rec.seq,
                    "cursor": cursor.as_ref().map(|c| c.cursor),
                    "totalShards": cursor.as_ref().map(|c| c.total_shards),
                    "baseCommit": cursor.as_ref().map(|c| format_digest(&c.base_commit)),
                })
            })
            .collect();
        Ok(json!({ "job": job_name, "shards": items }).to_string())
    } else if rows.is_empty() {
        Ok(format!("job {job_name}: no shards recorded"))
    } else {
        let lines: Vec<String> = rows
            .iter()
            .map(|(ref_str, cursor, rec)| match cursor {
                Some(c) => format!(
                    "{ref_str}: shard={}/{} cursor={} seq={}",
                    c.shard, c.total_shards, c.cursor, rec.seq
                ),
                None => format!("{ref_str}: seq={}", rec.seq),
            })
            .collect();
        Ok(lines.join("\n"))
    }
}
