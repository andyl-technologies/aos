//! Replication, token lifecycle, L0->L1 compaction, unified catalog garbage
//! collection, and sharded job command implementations for `terrane`: `push`,
//! `pull`, `token issue`, `token attenuate`, `token show`, `compact`, `gc`,
//! `job run`, and `job status`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;

use ed25519_dalek::SigningKey;
use serde_json::{Value, json};
use terrane_authz::{
    Block, Caveat, Grant, RootBlock, Verb, attenuate_token_ed25519, issue_token_ed25519,
};
use terrane_catalog::retention::NsRetention;
use terrane_compact::{Compactor, CompactorConfig, CompactorKeys};
use terrane_core::base::{Digest, Kind};
use terrane_core::ident::{format_digest, hex_encode};
use terrane_core::refs::{RefName, RefOp};
use terrane_gc::runner::{Collector, GcConfig};
use terrane_jobs::pack_cache::GatewayPackCache;
use terrane_jobs::runner::{RunnerError, ShardRunRequest, inspect_job_status, run_shard};
use terrane_pack::index_of;
use terrane_store::backend::TypedStore;
use terrane_store::clock::{Clock, NonceSource, OsNonceSource, SystemClock};

use super::keys::{HolderKeyInput, read_holder_key, read_key_seed};
use super::store::{AuthCreds, DynObjectStore, StoreHandle, resolve_rev_commit};
use super::{CliError, require_store_raw, selected_domain, selected_selector};
use crate::parser::{
    Failure, Invocation, parse_claim, parse_grant, parse_number, parse_pattern, parse_provenance,
    parse_ref, parse_rev,
};
use crate::token_bundle::{TokenBundle, read_token_bundle, write_token_bundle};

async fn sync_stores(
    inv: &Invocation,
    src_url: &str,
    dst_url: &str,
    ref_args: &[String],
    verb: &str,
    pack_cache: &GatewayPackCache,
) -> Result<String, CliError> {
    let domain = selected_domain(inv)?;
    let selector = selected_selector(inv)?;
    let creds = AuthCreds::from_invocation(inv)?;
    let src = StoreHandle::open(src_url, &creds, pack_cache).await?;
    let dst = StoreHandle::open(dst_url, &creds, pack_cache).await?;

    let src_packs = src.list_packs(&domain).await?;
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

    let refs_to_sync: Vec<(RefName, Digest)> = if ref_args.is_empty() {
        src.list_refs(&domain, selector.as_ref()).await?
    } else {
        let mut selected = Vec::with_capacity(ref_args.len());
        for raw in ref_args {
            let name = parse_ref(raw)
                .ok_or_else(|| CliError::new(Failure::Usage, format!("invalid ref: {raw}")))?;
            let cid = src
                .resolve_ref(&domain, &name, None, selector.as_ref())
                .await?
                .ok_or_else(|| {
                    CliError::new(
                        Failure::NotFound,
                        format!("ref {} not found on source", name.render()),
                    )
                })?;
            selected.push((name, cid));
        }
        selected
    };

    let now = SystemClock.realtime_secs();
    let mut refs_updated = 0usize;
    for (name, src_cid) in refs_to_sync {
        let dst_heads = dst
            .resolve_ref_heads(&domain, &name, None, selector.as_ref())
            .await?;
        if dst_heads.contains(&src_cid) {
            continue;
        }
        let _ = dst
            .append_ref_wal(
                &domain,
                &creds,
                &name,
                RefOp::Advance {
                    commit_id: src_cid,
                    parents: dst_heads,
                },
                now,
            )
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

    let mut claims_map: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
    for raw_claim in inv.flag_values("claim") {
        let Some((k, v)) = parse_claim(raw_claim) else {
            return Err(CliError::new(
                Failure::Usage,
                format!("invalid claim: {raw_claim}"),
            ));
        };
        claims_map.insert(k, v);
    }
    let claims: Vec<(Vec<u8>, Vec<u8>)> = claims_map.into_iter().collect();

    let root = RootBlock {
        subject: subject.as_bytes().to_vec(),
        grants,
        expiry: expires,
        holder: holder_input.public_bytes(),
        claims,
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
    if current_holder.verifying_key().to_bytes().as_slice() != existing.token.holder() {
        return Err(CliError::new(
            Failure::Refused,
            "bundle holder private key does not match token's current holder public key",
        ));
    }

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
        && let Some(pattern) = parse_pattern(within_str)
    {
        caveats.push(Caveat::Ref(pattern));
    }
    let raw_prov = inv.flag_values("provenance");
    if !raw_prov.is_empty() {
        let mut labels: BTreeSet<(Vec<u8>, Vec<u8>)> = BTreeSet::new();
        for raw in raw_prov {
            let Some(kv) = parse_provenance(raw) else {
                return Err(CliError::new(
                    Failure::Usage,
                    format!("invalid provenance caveat: {raw}"),
                ));
            };
            labels.insert(kv);
        }
        caveats.push(Caveat::Provenance(labels.into_iter().collect()));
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

    let claims: Vec<Value> = bundle
        .token
        .root
        .claims
        .iter()
        .map(|(k, v)| json!([String::from_utf8_lossy(k), String::from_utf8_lossy(v)]))
        .collect();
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
            "claims": claims,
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
                "claims: {}",
                serde_json::to_string(&claims).unwrap_or_default()
            ),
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

fn load_compactor_keys() -> Result<CompactorKeys, CliError> {
    let snap_path = std::env::var_os("TERRANE_SNAPSHOT_KEY_FILE").ok_or_else(|| {
        CliError::new(
            Failure::Usage,
            "TERRANE_SNAPSHOT_KEY_FILE must be set for `terrane compact`",
        )
    })?;
    let ts_path = std::env::var_os("TERRANE_TS_KEY_FILE").ok_or_else(|| {
        CliError::new(
            Failure::Usage,
            "TERRANE_TS_KEY_FILE must be set for `terrane compact`",
        )
    })?;
    CompactorKeys::from_files(Path::new(&snap_path), Path::new(&ts_path))
        .map_err(|err| CliError::new(Failure::Usage, err.to_string()))
}

fn load_compactor_issuer_keys() -> Result<Vec<Vec<u8>>, CliError> {
    let raw = std::env::var("TERRANE_ISSUER_KEYS").map_err(|_| {
        CliError::new(
            Failure::Usage,
            "TERRANE_ISSUER_KEYS (comma-separated 64-hex Ed25519 issuer public keys) must be set for `terrane compact`",
        )
    })?;
    let mut keys = Vec::new();
    for part in raw.split(',') {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        let decoded = terrane_core::ident::hex_decode(trimmed).map_err(|err| {
            CliError::new(
                Failure::Usage,
                format!("invalid hex in TERRANE_ISSUER_KEYS: {err}"),
            )
        })?;
        if decoded.len() != 32 {
            return Err(CliError::new(
                Failure::Usage,
                format!("TERRANE_ISSUER_KEYS entry `{trimmed}` must be 32 bytes (64 hex chars)"),
            ));
        }
        keys.push(decoded);
    }
    if keys.is_empty() {
        return Err(CliError::new(
            Failure::Usage,
            "TERRANE_ISSUER_KEYS must contain at least one 64-hex Ed25519 public key",
        ));
    }
    Ok(keys)
}

pub(super) async fn cmd_compact(
    inv: &Invocation,
    pack_cache: &GatewayPackCache,
) -> Result<String, CliError> {
    let raw_url = require_store_raw(inv)?;
    let domain = selected_domain(inv)?;
    let creds = AuthCreds::from_invocation(inv)?;
    let handle = StoreHandle::open(raw_url, &creds, pack_cache).await?;
    let raw_store = handle.require_direct("compact")?;

    let keys = load_compactor_keys()?;
    let issuer_keys = load_compactor_issuer_keys()?;
    let mut cfg = CompactorConfig::with_defaults("terrane-cli-compact", domain.clone(), keys);
    cfg.issuer_keys = issuer_keys;
    cfg.dry_run = inv.has_flag("dry-run");
    if let Some(age_raw) = inv.flag_value("age") {
        let age = parse_number(age_raw)
            .ok_or_else(|| CliError::new(Failure::Usage, format!("invalid --age: {age_raw}")))?;
        for ns in [
            b"nix".as_slice(),
            b"reapi-ac".as_slice(),
            b"reapi-cas".as_slice(),
            b"oci".as_slice(),
            b"actions".as_slice(),
        ] {
            cfg.retention_by_ns.insert(
                ns.to_vec(),
                NsRetention {
                    idle_ttl: Some(age),
                    quota_bytes: None,
                },
            );
        }
    }

    let dom_str = domain
        .render()
        .map_err(|err| CliError::new(Failure::Corrupt, err.to_string()))?;
    let probe_prefix = format!("{dom_str}/");
    let nonces = OsNonceSource;
    let compactor = Compactor::open(
        DynObjectStore(raw_store),
        &probe_prefix,
        &nonces,
        Arc::new(SystemClock),
        cfg,
    )
    .await
    .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?;

    let report = compactor
        .run_once()
        .await
        .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?;

    let dry_run = inv.has_flag("dry-run");
    if inv.has_flag("json") {
        Ok(json!({
            "dryRun": dry_run,
            "domain": dom_str,
            "leaseEpoch": report.lease_epoch,
            "manifestSeq": report.manifest_seq,
            "compacted": report.compacted,
            "timestampRefreshed": report.timestamp_refreshed,
            "walSegmentsFolded": report.wal_segments_folded,
            "quarantinedWriters": report.quarantined_writers,
            "recordsRetained": report.records_retained,
            "variantsEvicted": report.variants_evicted,
            "shardsUploaded": report.shards_uploaded,
            "packDirShardsUploaded": report.pack_dir_shards_uploaded,
            "activeRecalls": report.active_recalls,
        })
        .to_string())
    } else {
        Ok(format!(
            "compact{} complete ({dom_str}): manifest_seq={} wal_folded={} records={} evicted={}",
            if dry_run { " (dry-run)" } else { "" },
            report.manifest_seq,
            report.wal_segments_folded,
            report.records_retained,
            report.variants_evicted
        ))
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
    let selector = selected_selector(inv)?;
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
    let base_commit =
        resolve_rev_commit(&store, &domain, &target_rev, None, selector.as_ref()).await?;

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
            .map(|row| {
                json!({
                    "key": row.key,
                    "seq": row.seq,
                    "commit": format_digest(&row.commit_id),
                    "shard": row.cursor.shard,
                    "cursor": row.cursor.cursor,
                    "totalShards": row.cursor.total_shards,
                    "baseCommit": format_digest(&row.cursor.base_commit),
                })
            })
            .collect();
        Ok(json!({ "job": job_name, "shards": items }).to_string())
    } else if rows.is_empty() {
        Ok(format!("job {job_name}: no shards recorded"))
    } else {
        let lines: Vec<String> = rows
            .iter()
            .map(|row| {
                format!(
                    "{}: shard={}/{} cursor={} seq={}",
                    row.key, row.cursor.shard, row.cursor.total_shards, row.cursor.cursor, row.seq
                )
            })
            .collect();
        Ok(lines.join("\n"))
    }
}
