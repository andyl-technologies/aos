//! Replication, token lifecycle, L0->L1 compaction, unified catalog garbage
//! collection, and sharded job command implementations for `terrane`: `push`,
//! `pull`, `token issue`, `token attenuate`, `token show`, `compact`, `gc`,
//! `job run`, and `job status`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use ed25519_dalek::SigningKey;
use serde_json::{Value, json};
use terrane_authz::{
    Block, Caveat, Grant, RootBlock, Verb, attenuate_token_ed25519, issue_token_ed25519,
};
use terrane_config::parse_config_toml;
use terrane_core::base::{Digest, Kind};
use terrane_core::ident::{format_digest, hex_decode, hex_encode};
use terrane_core::refs::{RefName, RefOp, RefSpace};
use terrane_gc::runner::{Collector, GcConfig};
use terrane_jobs::runner::{RunnerError, ShardRunRequest, inspect_job_status, run_shard};
use terrane_jobs::{CommitId as JobCommitId, Domain as JobDomain};
use terrane_pack::{PackBody, PackCodec};
use terrane_store::backend::TypedStore;
use terrane_store::clock::{Clock, NonceSource, OsNonceSource, SystemClock};
use tokio::process::Command as TokioCommand;

use super::keys::{HolderKeyInput, read_holder_key, read_key_seed};
use super::pack_cache::GatewayPackCache;
use super::store::{
    AuthCreds, StoreHandle, check_closure_recalls, make_ref_wal_entry, resolve_rev_commit,
};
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

    let mut src_loader = src.open_loader(&domain).await?;
    let refs_to_sync: Vec<(RefName, Digest)> = if ref_args.is_empty() {
        src.list_refs(&domain, selector.as_ref()).await?
    } else {
        let mut selected = Vec::with_capacity(ref_args.len());
        for raw in ref_args {
            let name = parse_ref(raw)
                .ok_or_else(|| CliError::new(Failure::Usage, format!("invalid ref: {raw}")))?;
            let cid = src
                .resolve_ref_with_loader(&domain, &name, &mut src_loader, selector.as_ref())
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

    let src_recalls = src.load_recalls(&domain).await?;
    let dst_recalls = dst.load_recalls(&domain).await?;
    let mut dst_loader = dst.open_loader(&domain).await?;

    let mut transfer_objects: BTreeMap<Digest, (Kind, Vec<u8>)> = BTreeMap::new();
    let mut pending_updates: Vec<(RefName, Digest, Vec<Digest>)> = Vec::new();

    for (name, src_cid) in refs_to_sync {
        let dst_heads = dst
            .resolve_ref_heads_with_loader(&domain, &name, &mut dst_loader, selector.as_ref())
            .await?;
        if dst_heads.contains(&src_cid) {
            continue;
        }

        // Enforce tag immutability before copying any objects.
        if name.space() == RefSpace::Tags && !dst_heads.is_empty() {
            return Err(CliError::new(
                Failure::Conflict,
                format!(
                    "cannot {verb} immutable tag {}: destination points to {}",
                    name.render(),
                    format_digest(&dst_heads[0])
                ),
            ));
        }

        // Scope transfer strictly to the transitive object closure reachable
        // from `src_cid`.
        let closure = src_loader.collect_commit_closure(src_cid).await?;

        // Enforce fast-forward ancestry for non-tag refs that already exist on
        // the destination store.
        if name.space() != RefSpace::Tags {
            for dst_head in &dst_heads {
                let is_ancestor = closure
                    .get(dst_head)
                    .is_some_and(|(kind, _)| *kind == Kind::Commit);
                if !is_ancestor {
                    return Err(CliError::new(
                        Failure::Conflict,
                        format!(
                            "non-fast-forward {verb} on {}: destination head {} is not an ancestor of {}",
                            name.render(),
                            format_digest(dst_head),
                            format_digest(&src_cid)
                        ),
                    ));
                }
            }
        }

        // Enforce active recall filtering (ContentDigest, UnsignedPayload, and
        // commit TokenId) across both source and destination domains.
        check_closure_recalls(verb, &src_cid, &closure, &[&src_recalls, &dst_recalls])?;

        for (id, entry) in closure {
            transfer_objects.entry(id).or_insert(entry);
        }
        let parents = if name.space() == RefSpace::Tags {
            Vec::new()
        } else {
            dst_heads
        };
        pending_updates.push((name, src_cid, parents));
    }

    let bodies: Vec<PackBody> = transfer_objects
        .into_iter()
        .map(|(id, (kind, raw))| PackBody {
            kind,
            id,
            codec: PackCodec::Raw,
            stored: raw,
        })
        .collect();
    let (delta_packs, packs_transferred) = dst.write_delta_packs(&domain, &creds, bodies).await?;

    let now = SystemClock.realtime_secs();
    let refs_updated = pending_updates.len();
    if !pending_updates.is_empty() {
        let mut wal_entries = Vec::with_capacity(pending_updates.len());
        for (name, src_cid, parents) in pending_updates {
            wal_entries.push(make_ref_wal_entry(
                &name,
                RefOp::Advance {
                    commit_id: src_cid,
                    parents,
                },
                now,
            )?);
        }
        let _ = dst
            .append_catalog_wal_with_packs(&domain, &creds, wal_entries, &delta_packs)
            .await?;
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

fn find_terrane_compact_bin() -> PathBuf {
    if let Some(explicit) = std::env::var_os("TERRANE_COMPACT_BIN")
        && !explicit.is_empty()
    {
        return PathBuf::from(explicit);
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let sibling = dir.join("terrane-compact");
        if sibling.is_file() {
            return sibling;
        }
        // When running from `target/<profile>/deps/<test-bin>`, check the
        // parent `target/<profile>/` directory as well.
        if let Some(parent) = dir.parent() {
            let parent_sibling = parent.join("terrane-compact");
            if parent_sibling.is_file() {
                return parent_sibling;
            }
        }
    }
    PathBuf::from("terrane-compact")
}

fn parse_env_issuer_key_hexes(required: bool) -> Result<Vec<String>, CliError> {
    let raw = match std::env::var("TERRANE_ISSUER_KEYS") {
        Ok(val) => val,
        Err(_) if !required => return Ok(Vec::new()),
        Err(_) => {
            return Err(CliError::new(
                Failure::Usage,
                "TERRANE_ISSUER_KEYS (comma-separated 64-hex Ed25519 issuer public keys) or --config must be set for `terrane compact`",
            ));
        }
    };
    let mut keys = Vec::new();
    for part in raw.split(',') {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        let decoded = hex_decode(trimmed).map_err(|err| {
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
        keys.push(trimmed.to_owned());
    }
    if required && keys.is_empty() {
        return Err(CliError::new(
            Failure::Usage,
            "TERRANE_ISSUER_KEYS must contain at least one 64-hex Ed25519 public key",
        ));
    }
    Ok(keys)
}

/// Delegates L0->L1 compaction to the dedicated `terrane-compact` authority
/// binary so the normal `terrane` client executable never loads Snapshot or
/// Timestamp signing keys (`one_compactor_signing_keys` boundary).
pub(super) async fn cmd_compact(
    inv: &Invocation,
    pack_cache: &GatewayPackCache,
) -> Result<String, CliError> {
    let config_path = inv.flag_value("config").map(str::to_owned).or_else(|| {
        std::env::var("TERRANE_CONFIG")
            .ok()
            .filter(|v| !v.is_empty())
    });

    let raw_url = match inv.flag_value("store") {
        Some(_) => {
            let url = require_store_raw(inv)?;
            let creds = AuthCreds::from_invocation(inv)?;
            let handle = StoreHandle::open(url, &creds, pack_cache).await?;
            let _ = handle.require_direct("compact")?;
            Some(url.to_owned())
        }
        None if config_path.is_some() => None,
        None => {
            return Err(CliError::new(
                Failure::Usage,
                "missing required flag --store (or --config)",
            ));
        }
    };

    let domain = selected_domain(inv)?;
    let dom_str = domain
        .render()
        .map_err(|err| CliError::new(Failure::Corrupt, err.to_string()))?;

    let mut cmd = TokioCommand::new(find_terrane_compact_bin());
    cmd.arg("--once");

    if let Some(cfg) = &config_path {
        cmd.arg("--config").arg(cfg);
    }
    if let Some(url) = &raw_url {
        cmd.arg("--store").arg(url);
    }
    if inv.flag_value("domain").is_some() || config_path.is_none() {
        cmd.arg("--domain").arg(&dom_str);
    }

    let require_env_keys = config_path.is_none();
    match std::env::var_os("TERRANE_SNAPSHOT_KEY_FILE") {
        Some(path) if !path.is_empty() => {
            cmd.arg("--snapshot-key-file").arg(path);
        }
        _ if require_env_keys => {
            return Err(CliError::new(
                Failure::Usage,
                "TERRANE_SNAPSHOT_KEY_FILE (or --config) must be set for `terrane compact`",
            ));
        }
        _ => {}
    }
    match std::env::var_os("TERRANE_TS_KEY_FILE") {
        Some(path) if !path.is_empty() => {
            cmd.arg("--ts-key-file").arg(path);
        }
        _ if require_env_keys => {
            return Err(CliError::new(
                Failure::Usage,
                "TERRANE_TS_KEY_FILE (or --config) must be set for `terrane compact`",
            ));
        }
        _ => {}
    }
    for issuer_hex in parse_env_issuer_key_hexes(require_env_keys)? {
        cmd.arg("--issuer-key").arg(issuer_hex);
    }

    if let Some(age_raw) = inv.flag_value("age") {
        let age = parse_number(age_raw)
            .ok_or_else(|| CliError::new(Failure::Usage, format!("invalid --age: {age_raw}")))?;
        cmd.arg("--age").arg(age.to_string());
    }
    if inv.has_flag("dry-run") {
        cmd.arg("--dry-run");
    }
    if inv.has_flag("json") {
        cmd.arg("--json");
    }

    let output = cmd.output().await.map_err(|err| {
        CliError::new(
            Failure::Unavailable,
            format!("failed to invoke terrane-compact authority binary: {err}"),
        )
    })?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        let detail = if stderr.is_empty() {
            format!("terrane-compact exited with status {}", output.status)
        } else {
            stderr
        };
        return Err(CliError::new(Failure::Unavailable, detail));
    }

    Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
}

fn parse_u64_override(inv: &Invocation, flag: &str) -> Result<Option<u64>, CliError> {
    let Some(raw) = inv.flag_value(flag) else {
        return Ok(None);
    };
    let val = parse_number(raw)
        .ok_or_else(|| CliError::new(Failure::Usage, format!("invalid --{flag}: {raw}")))?;
    Ok(Some(val))
}

pub(super) async fn cmd_gc(
    inv: &Invocation,
    pack_cache: &GatewayPackCache,
) -> Result<String, CliError> {
    let config_path = inv.flag_value("config").map(str::to_owned).or_else(|| {
        std::env::var("TERRANE_CONFIG")
            .ok()
            .filter(|v| !v.is_empty())
    });
    let loaded_cfg = match &config_path {
        Some(path) => {
            let text = fs::read_to_string(path).map_err(|err| {
                CliError::new(Failure::Usage, format!("read config `{path}`: {err}"))
            })?;
            let parsed = parse_config_toml(&text).map_err(|err| {
                CliError::new(Failure::Usage, format!("parse config `{path}`: {err}"))
            })?;
            Some(parsed)
        }
        None => None,
    };

    let raw_url = match inv.flag_value("store") {
        Some(_) => require_store_raw(inv)?.to_owned(),
        None => loaded_cfg
            .as_ref()
            .and_then(|c| c.tiers.iter().find(|t| t.home))
            .map(|t| t.location.clone())
            .ok_or_else(|| {
                CliError::new(
                    Failure::Usage,
                    "missing required flag --store (or home tier in --config)",
                )
            })?,
    };

    let creds = AuthCreds::from_invocation(inv)?;
    let handle = StoreHandle::open(&raw_url, &creds, pack_cache).await?;
    let raw_store = handle.require_direct("gc")?;
    let nonces = Arc::new(OsNonceSource);
    let typed = TypedStore::open(raw_store, nonces.as_ref())
        .await
        .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?;

    let dry_run = inv.has_flag("dry-run");
    let mut config = GcConfig {
        dry_run,
        ..GcConfig::default()
    };
    if let Some(cfg) = &loaded_cfg {
        config.timing = cfg.timing;
        config.issuer_keys = cfg.issuers.clone();
        if let Some(cat) = &cfg.catalog {
            config.snapshot_keys = cat.snapshot_keys.clone();
        }
        if let Some(gc) = &cfg.gc {
            config.holder = gc.holder.clone();
            config.lease_term_secs = gc.lease_term;
            config.safety_margin_secs = gc.lease_margin;
        }
    }

    if let Some(holder) = inv.flag_value("holder") {
        config.holder = holder.to_owned();
    }
    if let Some(v) = parse_u64_override(inv, "writer-ttl")? {
        config.timing.writer_ttl = v;
    }
    if let Some(v) = parse_u64_override(inv, "reader-ttl")? {
        config.timing.reader_ttl = v;
    }
    if let Some(v) = parse_u64_override(inv, "list-lag")? {
        config.timing.list_lag = v;
    }
    if let Some(v) = parse_u64_override(inv, "grace")? {
        config.timing.grace = v;
    }
    if let Some(v) = parse_u64_override(inv, "variant-ttl")? {
        config.timing.variant_ttl = v;
    }
    if let Some(v) = parse_u64_override(inv, "lease-term")? {
        config.lease_term_secs = v;
    }
    if let Some(v) = parse_u64_override(inv, "lease-margin")? {
        config.safety_margin_secs = v;
    }
    config
        .validate()
        .map_err(|err| CliError::new(Failure::Usage, format!("invalid gc config: {err}")))?;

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
    let base_commit = resolve_rev_commit(&store, &domain, &target_rev, selector.as_ref()).await?;
    let job_domain = JobDomain::parse(
        &domain
            .render()
            .map_err(|err| CliError::new(Failure::Usage, err.to_string()))?,
    )
    .map_err(|err| CliError::new(Failure::Usage, err.to_string()))?;
    let job_creds = creds.as_job_credentials()?;

    let outcome = run_shard(
        ShardRunRequest {
            store_url: Some(raw_url.to_owned()),
            domain: job_domain,
            job: job_name.clone(),
            base_commit: JobCommitId::from_bytes(*base_commit.as_bytes()),
            total_shards,
            shard,
            resume_cursor: None,
            keys: Vec::new(),
            command: inv.args[2..].to_vec(),
            allow_insecure_http: false,
        },
        &job_creds,
    )
    .await
    .map_err(map_job_error)?;

    if inv.has_flag("json") {
        Ok(json!({
            "job": outcome.job,
            "baseCommit": outcome.base_commit.to_string(),
            "shard": outcome.shard,
            "totalShards": outcome.total_shards,
            "cursor": outcome.cursor,
            "shardLen": outcome.shard_len,
            "processed": outcome.processed,
            "commit": outcome.commit_id.map(|c| c.to_string()),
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
    let job_domain = JobDomain::parse(
        &domain
            .render()
            .map_err(|err| CliError::new(Failure::Usage, err.to_string()))?,
    )
    .map_err(|err| CliError::new(Failure::Usage, err.to_string()))?;
    let job_creds = creds.as_job_credentials()?;

    let rows = inspect_job_status(raw_url, &job_domain, job_name, &job_creds)
        .await
        .map_err(map_job_error)?;

    if inv.has_flag("json") {
        let items: Vec<Value> = rows
            .iter()
            .map(|row| {
                json!({
                    "key": row.key,
                    "seq": row.seq,
                    "commit": row.commit_id.to_string(),
                    "shard": row.cursor.shard,
                    "cursor": row.cursor.cursor,
                    "totalShards": row.cursor.total_shards,
                    "baseCommit": row.cursor.base_commit.to_string(),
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
