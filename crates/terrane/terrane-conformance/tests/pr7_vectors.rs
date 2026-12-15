//! Conformance replay of all 5 PR 7 formal vector suites under `formal/terrane/vectors/`.
//!
//! Covers: `seal`, `cache`, `evict`, `reclaim`, and `recover`
//! (`Reference/Host.lean`).

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Value, json};
use terrane_cbor::{CborValue, encode as cbor_encode};
use terrane_conformance::{
    ConformanceError, VectorPair, assert_json_eq, discover_vectors, vectors_root,
};
use terrane_core::base::Digest;
use terrane_core::ident::{blake3_xof, file_id, sha256_hash};
use terrane_format::domain::Domain;
use terrane_host_ipc::{
    CacheIpcRequest, CacheIpcResponse, SealerIpcRequest, SealerIpcResponse, cache_socket_path,
    decode_lease_table, decode_verity_table, encode_lease_table, encode_verity_table,
    sealer_socket_path,
};
use terrane_host_model::cache::{
    CacheOp, CacheState, Entry, Lease, Ledger, Place, Quarantined, apply_cache,
};
use terrane_host_model::evict::{
    QueueItem, Queues, items_bytes, plan, plan_preferring, reserve_evicting,
};
use terrane_host_model::recover::{
    Reason, full_audit_fs, full_audit_fs_with_verity, full_audit_verdict,
    full_audit_verdict_with_verity, missing, recover, recover_fs, recover_fs_with_verity, removals,
    sealed_verdict, sealed_verdict_with_verity, valid_sealed_hex,
};
use terrane_host_model::seal::{
    Claim, File as SealFile, SEALED_MODE, STAGING_MODE, SealFs, SealOp, fanout, run_seal_with,
    seal_procedure_with_fan, sealed_id_hex,
};

const PR7_SUITES: &[&str] = &["seal", "cache", "evict", "reclaim", "recover"];

fn err_msg(context: &str, message: impl Into<String>) -> ConformanceError {
    ConformanceError::Json {
        context: context.to_owned(),
        message: message.into(),
    }
}

fn run_suite<F>(suite: &str, mut evaluator: F) -> usize
where
    F: FnMut(&VectorPair) -> Result<Value, ConformanceError>,
{
    let root = vectors_root();
    let pairs = match discover_vectors(&root, suite) {
        Ok(pairs) => pairs,
        Err(err) => panic!("failed to discover vectors for `{suite}`: {err}"),
    };

    for pair in &pairs {
        let actual = match evaluator(pair) {
            Ok(val) => val,
            Err(err) => panic!("failed to evaluate `{suite}/{}`: {err}", pair.name),
        };
        if let Err(err) = assert_json_eq(suite, &pair.name, &actual, &pair.expected) {
            panic!("{err}");
        }
    }

    pairs.len()
}

fn req_str<'a>(value: &'a Value, key: &str) -> Result<&'a str, ConformanceError> {
    value
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| err_msg(key, format!("missing string `{key}`")))
}

fn req_u64(value: &Value, key: &str) -> Result<u64, ConformanceError> {
    value
        .get(key)
        .and_then(Value::as_u64)
        .ok_or_else(|| err_msg(key, format!("missing u64 `{key}`")))
}

fn req_bool(value: &Value, key: &str) -> Result<bool, ConformanceError> {
    value
        .get(key)
        .and_then(Value::as_bool)
        .ok_or_else(|| err_msg(key, format!("missing bool `{key}`")))
}

fn req_array<'a>(value: &'a Value, key: &str) -> Result<&'a [Value], ConformanceError> {
    value
        .get(key)
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .ok_or_else(|| err_msg(key, format!("missing array `{key}`")))
}

fn opt_array<'a>(value: &'a Value, key: &str) -> &'a [Value] {
    value
        .get(key)
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

fn string_list(value: &Value, key: &str) -> Result<Vec<String>, ConformanceError> {
    let arr = req_array(value, key)?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let s = item
            .as_str()
            .ok_or_else(|| err_msg(key, "expected string element"))?;
        out.push(s.to_owned());
    }
    Ok(out)
}

fn opt_string_list(value: &Value, key: &str) -> Result<Vec<String>, ConformanceError> {
    let Some(arr) = value.get(key).and_then(Value::as_array) else {
        return Ok(Vec::new());
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let s = item
            .as_str()
            .ok_or_else(|| err_msg(key, "expected string element"))?;
        out.push(s.to_owned());
    }
    Ok(out)
}

fn opt_u64_list(value: &Value, key: &str) -> Result<Vec<u64>, ConformanceError> {
    let Some(arr) = value.get(key).and_then(Value::as_array) else {
        return Ok(Vec::new());
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let n = item
            .as_u64()
            .ok_or_else(|| err_msg(key, "expected u64 element"))?;
        out.push(n);
    }
    Ok(out)
}

fn measure_text(bytes: &[u8]) -> String {
    String::from_utf8(bytes.to_vec()).unwrap_or_default()
}

fn parse_octal_mode(digits: &str) -> Result<u32, ConformanceError> {
    let mut mode = 0u32;
    for ch in digits.chars() {
        if !('0'..='7').contains(&ch) {
            return Err(err_msg("mode", format!("not an octal mode: {digits}")));
        }
        mode = mode * 8 + (ch as u32 - '0' as u32);
    }
    Ok(mode)
}

fn format_octal_mode(mode: u32) -> String {
    format!("{mode:o}")
}

fn erase_dups<T: Eq>(items: Vec<T>) -> Vec<T> {
    let mut out = Vec::new();
    for item in items {
        if !out.contains(&item) {
            out.push(item);
        }
    }
    out
}

// ---------------------------------------------------------------------------
// 1. seal (`Reference.Host.SealCommand`)
// ---------------------------------------------------------------------------

fn parse_seal_step(j: &Value) -> Result<Vec<SealOp<String>>, ConformanceError> {
    let name = j.get("name").and_then(Value::as_u64).unwrap_or(0);
    match req_str(j, "do")? {
        "create" => Ok(vec![SealOp::Create {
            name,
            inode: req_u64(j, "inode")?,
        }]),
        "write" => Ok(vec![SealOp::Write {
            name,
            bytes: req_str(j, "bytes")?.as_bytes().to_vec(),
        }]),
        "close" => Ok(vec![SealOp::Close { name }]),
        "verity" => Ok(vec![SealOp::EnableVerity { name }]),
        "chmod" => Ok(vec![SealOp::Chmod { name }]),
        "fsync" => Ok(vec![SealOp::Fsync { name }]),
        "link" => Ok(vec![SealOp::Link {
            name,
            claim: Claim {
                id: req_str(j, "id")?.to_owned(),
                length: usize::try_from(req_u64(j, "length")?)
                    .map_err(|_| err_msg("length", "length overflow"))?,
            },
        }]),
        "fsyncDir" => {
            let fan = if let Some(fanout_str) = j.get("fanout").and_then(Value::as_str) {
                fanout_str.to_owned()
            } else if let Some(id_str) = j.get("id").and_then(Value::as_str) {
                fanout(id_str).to_owned()
            } else {
                String::new()
            };
            Ok(vec![SealOp::FsyncDir { fan }])
        }
        "unlink" => Ok(vec![SealOp::Unlink { name }]),
        "crash" => {
            let keep: BTreeSet<String> = string_list(j, "keep")?.into_iter().collect();
            Ok(vec![SealOp::Crash {
                keep,
                garbled: BTreeMap::new(),
            }])
        }
        "seal" => {
            let inode = req_u64(j, "inode")?;
            let source = req_str(j, "source")?.as_bytes();
            let id = req_str(j, "id")?.to_owned();
            let length = usize::try_from(req_u64(j, "length")?)
                .map_err(|_| err_msg("length", "length overflow"))?;
            let fan = fanout(&id).to_owned();
            Ok(seal_procedure_with_fan(
                name,
                inode,
                source,
                Claim { id, length },
                fan,
            ))
        }
        other => Err(err_msg("do", format!("unknown seal step `{other}`"))),
    }
}

#[test]
fn vectors_seal() {
    let count = run_suite("seal", |pair| {
        let mut ops = Vec::new();
        for step in req_array(&pair.input, "steps")? {
            ops.extend(parse_seal_step(step)?);
        }

        let ids_mode = pair
            .input
            .get("ids")
            .and_then(Value::as_str)
            .unwrap_or("text");
        let uses_fanout = ops
            .iter()
            .any(|op| matches!(op, SealOp::FsyncDir { fan } if !fan.is_empty()));
        let fanout_of = |id: &String| -> String {
            if uses_fanout {
                fanout(id).to_owned()
            } else {
                String::new()
            }
        };
        let (final_fs, results) = match ids_mode {
            "text" => run_seal_with(
                &measure_text,
                &fanout_of,
                &|b: &[u8]| file_id(b),
                SealFs::empty(),
                &ops,
            ),
            "blake3" => run_seal_with(
                &sealed_id_hex,
                &fanout_of,
                &|b: &[u8]| file_id(b),
                SealFs::empty(),
                &ops,
            ),
            other => return Err(err_msg("ids", format!("unknown ids mode `{other}`"))),
        };

        let mut mentioned_ids = Vec::new();
        let mut mentioned_names = Vec::new();
        for op in &ops {
            match op {
                SealOp::Link { name, claim } => {
                    mentioned_ids.push(claim.id.clone());
                    mentioned_names.push(*name);
                }
                SealOp::Create { name, .. } => {
                    mentioned_names.push(*name);
                }
                _ => {}
            }
        }
        let ids = erase_dups(mentioned_ids);
        let names = erase_dups(mentioned_names);

        let result_json: Vec<Value> = results
            .into_iter()
            .map(|ok| json!(if ok { "accepted" } else { "refused" }))
            .collect();

        let sealed_json: Vec<Value> = ids
            .into_iter()
            .filter_map(|id| {
                let &inode = final_fs.sealed.get(&id)?;
                let file = final_fs.inode.get(&inode)?;
                Some(json!({
                    "id": id,
                    "inode": inode,
                    "durable": final_fs.is_durable(&id),
                    "content": measure_text(&file.content),
                    "verity": file.verity,
                    "mode": format_octal_mode(file.mode),
                }))
            })
            .collect();

        let staging_json: Vec<Value> = names
            .into_iter()
            .filter_map(|name| {
                let &inode = final_fs.staging.get(&name)?;
                Some(json!({
                    "name": name,
                    "inode": inode,
                }))
            })
            .collect();

        Ok(json!({
            "results": result_json,
            "sealed": sealed_json,
            "staging": staging_json,
        }))
    });
    assert!(
        count >= 11,
        "expected at least 11 seal vectors, got {count}"
    );
}

// ---------------------------------------------------------------------------
// 2. cache (`Reference.Host.CacheCommand`)
// ---------------------------------------------------------------------------

fn parse_cache_op(j: &Value) -> Result<CacheOp<String>, ConformanceError> {
    match req_str(j, "do")? {
        "reserve" => Ok(CacheOp::Reserve {
            id: req_u64(j, "id")?,
            amount: req_u64(j, "amount")?,
        }),
        "cancel" => Ok(CacheOp::Cancel {
            id: req_u64(j, "id")?,
        }),
        "admit" => Ok(CacheOp::Admit {
            id: req_u64(j, "id")?,
            key: req_str(j, "key")?.to_owned(),
            body: req_str(j, "body")?.as_bytes().to_vec(),
        }),
        "lease" => Ok(CacheOp::Lease {
            id: req_u64(j, "id")?,
            keys: string_list(j, "keys")?,
            expiry: req_u64(j, "expiry")?,
        }),
        "renewLease" => Ok(CacheOp::RenewLease {
            lease: req_u64(j, "lease")?,
            expiry: req_u64(j, "expiry")?,
        }),
        "release" => Ok(CacheOp::Release {
            id: req_u64(j, "id")?,
        }),
        "reap" => Ok(CacheOp::Reap),
        "tick" => Ok(CacheOp::Tick {
            now: req_u64(j, "now")?,
        }),
        "read" => Ok(CacheOp::Read {
            lease: req_u64(j, "lease")?,
            key: req_str(j, "key")?.to_owned(),
        }),
        "retire" => Ok(CacheOp::Retire {
            key: req_str(j, "key")?.to_owned(),
        }),
        "restore" => Ok(CacheOp::Restore {
            key: req_str(j, "key")?.to_owned(),
        }),
        "unlink" => Ok(CacheOp::Unlink {
            key: req_str(j, "key")?.to_owned(),
        }),
        "purge" => Ok(CacheOp::Purge {
            id: req_u64(j, "id")?,
        }),
        "rot" => Ok(CacheOp::Rot {
            key: req_str(j, "key")?.to_owned(),
            body: req_str(j, "body")?.as_bytes().to_vec(),
        }),
        other => Err(err_msg("do", format!("unknown cache op `{other}`"))),
    }
}

fn parse_place(s: &str) -> Result<Place, ConformanceError> {
    match s {
        "resident" => Ok(Place::Resident),
        "pending" => Ok(Place::Pending),
        other => Err(err_msg("place", format!("unknown place `{other}`"))),
    }
}

fn place_name(p: Place) -> &'static str {
    match p {
        Place::Resident => "resident",
        Place::Pending => "pending",
    }
}

fn ledger_json(l: Ledger) -> Value {
    json!({
        "resident": l.resident,
        "reserved": l.reserved,
        "pending": l.pending,
    })
}

fn entry_json(e: &Entry<String>) -> Value {
    json!({
        "key": e.key,
        "size": e.size(),
        "place": place_name(e.place),
    })
}

fn quarantined_json(q: &Quarantined<String>) -> Value {
    json!({
        "id": q.id,
        "key": q.key,
        "size": q.size,
    })
}

fn lease_json(l: &Lease<String>) -> Value {
    json!({
        "id": l.id,
        "keys": l.keys,
        "expiry": l.expiry,
        "released": l.released,
    })
}

fn step_cache(
    state: CacheState<String>,
    op: &CacheOp<String>,
) -> (CacheState<String>, &'static str) {
    match apply_cache(&measure_text, &state, op) {
        None => (state, "refused"),
        Some(next) => match op {
            CacheOp::Read { lease, key } => {
                if state.serves(&measure_text, *lease, key) {
                    (next, "served")
                } else {
                    (next, "quarantined")
                }
            }
            _ => (next, "accepted"),
        },
    }
}

#[test]
fn vectors_cache() {
    let count = run_suite("cache", |pair| {
        let mut state = CacheState::<String>::empty(
            req_u64(&pair.input, "limit")?,
            req_u64(&pair.input, "grace")?,
        );
        let mut results = Vec::new();
        for raw_op in req_array(&pair.input, "ops")? {
            let op = parse_cache_op(raw_op)?;
            let (next, label) = step_cache(state, &op);
            state = next;
            results.push(json!(label));
        }

        let reservations: Vec<Value> = state
            .reservations
            .iter()
            .map(|(id, amount)| json!({ "id": id, "amount": amount }))
            .collect();

        Ok(json!({
            "results": results,
            "ledger": ledger_json(state.ledger),
            "entries": state.entries.iter().map(entry_json).collect::<Vec<_>>(),
            "quarantined": state.quarantined.iter().map(quarantined_json).collect::<Vec<_>>(),
            "leases": state.leases.iter().map(lease_json).collect::<Vec<_>>(),
            "now": state.now,
            "reservations": reservations,
        }))
    });
    assert!(count >= 9, "expected at least 9 cache vectors, got {count}");
}

// ---------------------------------------------------------------------------
// 3. evict (`Reference.Host.EvictCommand`)
// ---------------------------------------------------------------------------

fn parse_queue_item(j: &Value) -> Result<QueueItem<String>, ConformanceError> {
    Ok(QueueItem {
        key: req_str(j, "key")?.to_owned(),
        size: req_u64(j, "size")?,
        accessed: j.get("accessed").and_then(Value::as_bool).unwrap_or(false),
    })
}

fn queue_item_json(item: &QueueItem<String>) -> Value {
    json!({
        "key": item.key,
        "size": item.size,
        "accessed": item.accessed,
    })
}

#[test]
fn vectors_evict() {
    let count = run_suite("evict", |pair| {
        let mut probation = Vec::new();
        for raw in opt_array(&pair.input, "probation") {
            probation.push(parse_queue_item(raw)?);
        }
        let mut main = Vec::new();
        for raw in opt_array(&pair.input, "main") {
            main.push(parse_queue_item(raw)?);
        }
        let mut queues = Queues {
            capacity: req_u64(&pair.input, "capacity")?,
            probation,
            main,
        };

        for ev in opt_array(&pair.input, "events") {
            match req_str(ev, "do")? {
                "insert" => {
                    queues = queues.insert(req_str(ev, "key")?.to_owned(), req_u64(ev, "size")?);
                }
                "access" => {
                    let key = req_str(ev, "key")?.to_owned();
                    queues = queues.access(&key);
                }
                "forget" => {
                    let key = req_str(ev, "key")?.to_owned();
                    queues = queues.forget(&key);
                }
                other => return Err(err_msg("do", format!("unknown evict event `{other}`"))),
            }
        }

        let pinned = string_list(&pair.input, "pinned")?;
        let limit = usize::try_from(req_u64(&pair.input, "limit")?)
            .map_err(|_| err_msg("limit", "limit overflow"))?;
        let need = req_u64(&pair.input, "need")?;

        let result = if pair.input.get("covered").is_some() {
            let covered = string_list(&pair.input, "covered")?;
            plan_preferring(
                |k| pinned.contains(k),
                |k| covered.contains(k),
                limit,
                queues,
                need,
            )
        } else {
            plan(|k| pinned.contains(k), limit, queues, need)
        };

        let victims_json: Vec<Value> = result
            .victims
            .iter()
            .map(|v| json!({ "key": v.key, "size": v.size }))
            .collect();

        Ok(json!({
            "victims": victims_json,
            "freed": items_bytes(&result.victims),
            "examined": result.examined,
            "satisfied": result.satisfied,
            "probation": result.queues.probation.iter().map(queue_item_json).collect::<Vec<_>>(),
            "main": result.queues.main.iter().map(queue_item_json).collect::<Vec<_>>(),
        }))
    });
    assert!(
        count >= 12,
        "expected at least 12 evict vectors, got {count}"
    );
}

// ---------------------------------------------------------------------------
// 4. reclaim (`Reference.Host.ReclaimCommand`)
// ---------------------------------------------------------------------------

#[test]
fn vectors_reclaim() {
    let count = run_suite("reclaim", |pair| {
        let mut state = CacheState::<String>::empty(
            req_u64(&pair.input, "limit")?,
            req_u64(&pair.input, "grace")?,
        );
        for raw_op in req_array(&pair.input, "ops")? {
            let op = parse_cache_op(raw_op)?;
            state = step_cache(state, &op).0;
        }

        let mut probation = Vec::new();
        for raw in opt_array(&pair.input, "probation") {
            probation.push(parse_queue_item(raw)?);
        }
        let mut main = Vec::new();
        for raw in opt_array(&pair.input, "main") {
            main.push(parse_queue_item(raw)?);
        }
        let queues = Queues {
            capacity: req_u64(&pair.input, "capacity")?,
            probation,
            main,
        };

        let scan = usize::try_from(req_u64(&pair.input, "scan")?)
            .map_err(|_| err_msg("scan", "scan overflow"))?;
        let reserve = pair
            .input
            .get("reserve")
            .ok_or_else(|| err_msg("reserve", "missing reserve object"))?;
        let id = req_u64(reserve, "id")?;
        let amount = req_u64(reserve, "amount")?;

        let (outcome, final_state, final_queues) =
            match reserve_evicting(&measure_text, scan, &state, &queues, id, amount) {
                Some((s, q)) => ("reserved", s, q),
                None => ("refused", state, queues),
            };

        Ok(json!({
            "outcome": outcome,
            "ledger": ledger_json(final_state.ledger),
            "entries": final_state.entries.iter().map(entry_json).collect::<Vec<_>>(),
            "quarantined": final_state.quarantined.iter().map(quarantined_json).collect::<Vec<_>>(),
            "leases": final_state.leases.iter().map(lease_json).collect::<Vec<_>>(),
            "now": final_state.now,
            "probation": final_queues.probation.iter().map(queue_item_json).collect::<Vec<_>>(),
            "main": final_queues.main.iter().map(queue_item_json).collect::<Vec<_>>(),
        }))
    });
    assert!(
        count >= 5,
        "expected at least 5 reclaim vectors, got {count}"
    );
}

// ---------------------------------------------------------------------------
// 5. recover (`Reference.Host.RecoverCommand`)
// ---------------------------------------------------------------------------

fn removed_json(source: &str, name: Value, reason: Reason) -> Value {
    json!({
        "from": source,
        "name": name,
        "reason": reason.as_str(),
    })
}

fn symbolic_verity_digest(label: &str) -> Digest {
    Digest::new(sha256_hash(label.as_bytes()))
}

fn eval_ipc_and_state_layouts(j: &Value) -> Result<Value, ConformanceError> {
    let ipc_dir = j
        .get("ipcDir")
        .and_then(Value::as_str)
        .unwrap_or("/run/terrane");
    let private_domain = j
        .get("privateDomain")
        .and_then(Value::as_str)
        .unwrap_or("corp");
    let seal_sock = String::from_utf8(sealer_socket_path(ipc_dir.as_bytes()))
        .map_err(|err| err_msg("ipcAndStateLayouts.sealSock", err.to_string()))?;
    let pub_sock = String::from_utf8(cache_socket_path(ipc_dir.as_bytes(), &Domain::Public))
        .map_err(|err| err_msg("ipcAndStateLayouts.pubSock", err.to_string()))?;
    let priv_sock = String::from_utf8(cache_socket_path(
        ipc_dir.as_bytes(),
        &Domain::Private(private_domain.as_bytes().to_vec()),
    ))
    .map_err(|err| err_msg("ipcAndStateLayouts.privSock", err.to_string()))?;

    let fid1 = file_id(b"sealed-file-1");
    let fid2 = file_id(b"sealed-file-2");
    let verity_raw = blake3_xof(b"fs-verity-sha256", 32);
    let verity_dig = Digest::try_from(verity_raw.as_slice())
        .map_err(|_| err_msg("ipcAndStateLayouts", "digest len mismatch"))?;

    let sealer_reqs = [
        SealerIpcRequest::Seal {
            file_id: fid1,
            length: 4096,
        },
        SealerIpcRequest::RenameToPending { file_id: fid1 },
        SealerIpcRequest::UnlinkPending { file_id: fid1 },
        SealerIpcRequest::SyncRecover { full_audit: false },
        SealerIpcRequest::SyncRecover { full_audit: true },
    ];
    let sealer_reqs_ok = sealer_reqs.iter().all(|r| {
        r.encode()
            .ok()
            .and_then(|bytes| SealerIpcRequest::decode(&bytes).ok())
            .as_ref()
            == Some(r)
    });
    let sealer_fd_flags: Vec<bool> = sealer_reqs
        .iter()
        .map(SealerIpcRequest::passes_fd)
        .collect();

    let sealer_resps = [
        SealerIpcResponse::Ok,
        SealerIpcResponse::Sealed {
            size: 4096,
            verity_digest: verity_dig,
        },
        SealerIpcResponse::Recovered {
            sealed_ids: vec![fid1, fid2],
        },
        SealerIpcResponse::Err { errno: 13 },
    ];
    let sealer_resps_ok = sealer_resps.iter().all(|r| {
        r.encode()
            .ok()
            .and_then(|bytes| SealerIpcResponse::decode(&bytes).ok())
            .as_ref()
            == Some(r)
    });

    let cache_reqs = [
        CacheIpcRequest::AcquireLease {
            expiry: 1_700_000_300,
            keys: vec![fid1, fid2],
        },
        CacheIpcRequest::RenewLease {
            lease_id: 7,
            new_expiry: 1_700_000_600,
        },
        CacheIpcRequest::ReleaseLease { lease_id: 7 },
        CacheIpcRequest::OpenSealed {
            lease_id: 7,
            file_id: fid1,
        },
        CacheIpcRequest::CloseHandle { handle_id: 3 },
        CacheIpcRequest::ReadRange {
            lease_id: 7,
            object_id: fid2,
            offset: 64,
            length: 128,
        },
        CacheIpcRequest::MeasureVerity {
            lease_id: 7,
            file_id: fid1,
        },
    ];
    let cache_reqs_ok = cache_reqs.iter().all(|r| {
        r.encode()
            .ok()
            .and_then(|bytes| CacheIpcRequest::decode(&bytes).ok())
            .as_ref()
            == Some(r)
    });

    let cache_resps = [
        CacheIpcResponse::Ok,
        CacheIpcResponse::Lease { lease_id: 7 },
        CacheIpcResponse::Opened { handle_id: 3 },
        CacheIpcResponse::Data {
            bytes: b"hello-range".to_vec(),
        },
        CacheIpcResponse::Verity { digest: verity_dig },
        CacheIpcResponse::Err { errno: 2 },
    ];
    let cache_resps_ok = cache_resps.iter().all(|r| {
        r.encode()
            .ok()
            .and_then(|bytes| CacheIpcResponse::decode(&bytes).ok())
            .as_ref()
            == Some(r)
    });
    let cache_resp_fd_flags: Vec<bool> = cache_resps
        .iter()
        .map(CacheIpcResponse::passes_fd)
        .collect();

    let lease_rows = vec![
        Lease {
            id: 7,
            keys: vec![fid1, fid2],
            expiry: 1_700_000_300,
            released: false,
        },
        Lease {
            id: 8,
            keys: vec![fid2],
            expiry: 1_700_000_900,
            released: true,
        },
    ];
    let lease_bytes = encode_lease_table(&lease_rows)
        .map_err(|err| err_msg("ipcAndStateLayouts.lease", err.to_string()))?;
    let lease_ok = decode_lease_table(&lease_bytes).ok().as_ref() == Some(&lease_rows);

    let dup_lease_rows = vec![
        Lease {
            id: 7,
            keys: vec![fid1],
            expiry: 1_700_000_300,
            released: false,
        },
        Lease {
            id: 7,
            keys: vec![fid2],
            expiry: 1_700_000_400,
            released: true,
        },
    ];
    let dup_lease_rejected = match encode_lease_table(&dup_lease_rows) {
        Ok(bytes) => decode_lease_table(&bytes).is_err(),
        Err(_) => {
            // Manually craft duplicate-id CBOR table to verify decode rejects duplicates.
            let raw = cbor_encode(&CborValue::Array(vec![
                CborValue::Array(vec![
                    CborValue::Uint(7),
                    CborValue::Array(vec![CborValue::Bytes(fid1.as_bytes().to_vec())]),
                    CborValue::Uint(1_700_000_300),
                    CborValue::Uint(0),
                ]),
                CborValue::Array(vec![
                    CborValue::Uint(7),
                    CborValue::Array(vec![CborValue::Bytes(fid2.as_bytes().to_vec())]),
                    CborValue::Uint(1_700_000_400),
                    CborValue::Uint(1),
                ]),
            ]))
            .map_err(|err| err_msg("ipcAndStateLayouts.dupLease", err.to_string()))?;
            decode_lease_table(&raw).is_err()
        }
    };

    let verity_rows = vec![(fid1, verity_dig), (fid2, verity_dig)];
    let verity_bytes = encode_verity_table(&verity_rows)
        .map_err(|err| err_msg("ipcAndStateLayouts.verity", err.to_string()))?;
    let verity_ok = decode_verity_table(&verity_bytes).ok().as_ref() == Some(&verity_rows);

    let dup_verity_rows = vec![(fid1, verity_dig), (fid1, fid2)];
    let dup_verity_rejected = match encode_verity_table(&dup_verity_rows) {
        Ok(bytes) => decode_verity_table(&bytes).is_err(),
        Err(_) => {
            let raw = cbor_encode(&CborValue::Array(vec![
                CborValue::Array(vec![
                    CborValue::Bytes(fid1.as_bytes().to_vec()),
                    CborValue::Bytes(verity_dig.as_bytes().to_vec()),
                ]),
                CborValue::Array(vec![
                    CborValue::Bytes(fid1.as_bytes().to_vec()),
                    CborValue::Bytes(fid2.as_bytes().to_vec()),
                ]),
            ]))
            .map_err(|err| err_msg("ipcAndStateLayouts.dupVerity", err.to_string()))?;
            decode_verity_table(&raw).is_err()
        }
    };

    let bad_digest_bytes = cbor_encode(&CborValue::Array(vec![
        CborValue::Uint(1),
        CborValue::Bytes(vec![0x01, 0x02]),
    ]))
    .map_err(|err| err_msg("ipcAndStateLayouts.badDigest", err.to_string()))?;
    let ipc_bad_digest_rejected = SealerIpcRequest::decode(&bad_digest_bytes).is_err();

    let bad_tag_bytes = cbor_encode(&CborValue::Array(vec![CborValue::Uint(99)]))
        .map_err(|err| err_msg("ipcAndStateLayouts.badTag", err.to_string()))?;
    let ipc_bad_tag_rejected = CacheIpcRequest::decode(&bad_tag_bytes).is_err();

    let bad_bool_bytes = cbor_encode(&CborValue::Array(vec![
        CborValue::Uint(3),
        CborValue::Uint(2),
    ]))
    .map_err(|err| err_msg("ipcAndStateLayouts.badBool", err.to_string()))?;
    let ipc_bad_bool_rejected = SealerIpcRequest::decode(&bad_bool_bytes).is_err();

    Ok(json!({
        "sealerSocketPath": seal_sock,
        "publicCacheSocketPath": pub_sock,
        "privateCacheSocketPath": priv_sock,
        "socketsDistinct": seal_sock != pub_sock && seal_sock != priv_sock && pub_sock != priv_sock,
        "sealerRequestsRoundTrip": sealer_reqs_ok,
        "sealerRequestPassesFd": sealer_fd_flags,
        "sealerResponsesRoundTrip": sealer_resps_ok,
        "cacheRequestsRoundTrip": cache_reqs_ok,
        "cacheResponsesRoundTrip": cache_resps_ok,
        "cacheResponsePassesFd": cache_resp_fd_flags,
        "leaseTableRoundTrip": lease_ok,
        "leaseTableCborLen": lease_bytes.len(),
        "leaseDuplicateIdRejected": dup_lease_rejected,
        "verityTableRoundTrip": verity_ok,
        "verityTableCborLen": verity_bytes.len(),
        "verityDuplicateKeyRejected": dup_verity_rejected,
        "ipcBadDigestRejected": ipc_bad_digest_rejected,
        "ipcBadTagRejected": ipc_bad_tag_rejected,
        "ipcBadBoolRejected": ipc_bad_bool_rejected,
    }))
}

#[test]
fn vectors_recover() {
    let count = run_suite("recover", |pair| {
        if pair.input.get("op").and_then(Value::as_str) == Some("ipcAndStateLayouts") {
            return eval_ipc_and_state_layouts(&pair.input);
        }

        let mut sealed_inputs = Vec::new();
        for raw in opt_array(&pair.input, "sealed") {
            let id = req_str(raw, "id")?.to_owned();
            let verity_digest = match raw.get("verityDigest") {
                Some(Value::String(s)) => Some(symbolic_verity_digest(s)),
                Some(Value::Null) | None => None,
                Some(_) => {
                    return Err(err_msg(
                        "verityDigest",
                        "verityDigest must be a string or null",
                    ));
                }
            };
            let file = SealFile {
                content: req_str(raw, "content")?.as_bytes().to_vec(),
                writers: raw.get("writers").and_then(Value::as_u64).unwrap_or(0),
                verity: req_bool(raw, "verity")?,
                mode: parse_octal_mode(req_str(raw, "mode")?)?,
                synced: false,
                cache_group: raw
                    .get("cacheGroup")
                    .and_then(Value::as_bool)
                    .unwrap_or(true),
                verity_digest,
            };
            sealed_inputs.push((id, file));
        }

        let expected_verity: Option<BTreeMap<String, Digest>> =
            match pair.input.get("expectedVerity") {
                None | Some(Value::Null) => None,
                Some(Value::Object(map)) => {
                    let mut parsed = BTreeMap::new();
                    for (k, v) in map {
                        let s = v.as_str().ok_or_else(|| {
                            err_msg(
                                "expectedVerity",
                                format!("expectedVerity[{k}] must be a string"),
                            )
                        })?;
                        parsed.insert(k.clone(), symbolic_verity_digest(s));
                    }
                    Some(parsed)
                }
                Some(_) => return Err(err_msg("expectedVerity", "must be a JSON object")),
            };

        let staging = opt_u64_list(&pair.input, "staging")?;
        let pending = opt_string_list(&pair.input, "pending")?;

        let ids_mode = pair
            .input
            .get("ids")
            .and_then(Value::as_str)
            .unwrap_or("text");
        let use_blake3 = match ids_mode {
            "text" => false,
            "blake3" => true,
            other => return Err(err_msg("ids", format!("unknown ids `{other}`"))),
        };

        let verify_mode = pair
            .input
            .get("verify")
            .and_then(Value::as_str)
            .unwrap_or("fast");
        let full_verify = match verify_mode {
            "fast" => false,
            "full" => true,
            other => return Err(err_msg("verify", format!("unknown verify `{other}`"))),
        };

        // Construct SealFs matching `RecoverCommand.toFs` in Reference/Host.lean.
        let mut fs = SealFs::<String>::empty();
        for (idx, (id, file)) in sealed_inputs.iter().enumerate() {
            let ino = idx as u64;
            fs.inode.insert(ino, file.clone());
            // First occurrence wins (`idxOf?`), matching Lean.
            fs.sealed.entry(id.clone()).or_insert(ino);
        }
        for (idx, &name) in staging.iter().enumerate() {
            let ino = (sealed_inputs.len() + idx) as u64;
            fs.inode.insert(
                ino,
                SealFile {
                    content: Vec::new(),
                    writers: 0,
                    verity: false,
                    mode: STAGING_MODE,
                    synced: false,
                    cache_group: true,
                    verity_digest: None,
                },
            );
            fs.staging.entry(name).or_insert(ino);
        }
        for (idx, id) in pending.iter().enumerate() {
            let ino = (sealed_inputs.len() + staging.len() + idx) as u64;
            fs.inode.insert(
                ino,
                SealFile {
                    content: Vec::new(),
                    writers: 0,
                    verity: true,
                    mode: SEALED_MODE,
                    synced: true,
                    cache_group: true,
                    verity_digest: None,
                },
            );
            fs.pending.entry(id.clone()).or_insert(ino);
        }

        let valid_name = |name: &String| -> bool {
            if use_blake3 {
                valid_sealed_hex(name)
            } else {
                true
            }
        };
        let measure_sealed = |bytes: &[u8]| -> String {
            if use_blake3 {
                sealed_id_hex(bytes)
            } else {
                measure_text(bytes)
            }
        };

        let fs_after = match (&expected_verity, full_verify) {
            (Some(ev), true) => {
                let lookup = |id: &String| ev.get(id).copied();
                full_audit_fs_with_verity(&valid_name, &measure_sealed, &fs, Some(&lookup))
            }
            (Some(ev), false) => {
                let lookup = |id: &String| ev.get(id).copied();
                recover_fs_with_verity(&valid_name, &fs, Some(&lookup))
            }
            (None, true) => full_audit_fs(&valid_name, &measure_sealed, &fs),
            (None, false) => recover_fs(&valid_name, &fs),
        };

        let ids = erase_dups(sealed_inputs.iter().map(|(id, _)| id.clone()).collect());
        let pending_ids = erase_dups(pending);

        let mut quarantined = Vec::new();
        for raw in opt_array(&pair.input, "quarantined") {
            quarantined.push(Quarantined {
                id: req_u64(raw, "id")?,
                key: req_str(raw, "key")?.to_owned(),
                size: req_u64(raw, "size")?,
            });
        }
        let next_quarantine = quarantined
            .iter()
            .fold(0u64, |acc, q| acc.max(q.id.saturating_add(1)));

        let mut entries = Vec::new();
        for raw in opt_array(&pair.input, "entries") {
            entries.push(Entry {
                key: req_str(raw, "key")?.to_owned(),
                body: req_str(raw, "body")?.as_bytes().to_vec(),
                place: parse_place(req_str(raw, "place")?)?,
            });
        }

        let mut leases = Vec::new();
        for raw in opt_array(&pair.input, "leases") {
            leases.push(Lease {
                id: req_u64(raw, "id")?,
                keys: string_list(raw, "keys")?,
                expiry: req_u64(raw, "expiry")?,
                released: raw
                    .get("released")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
            });
        }

        let state = CacheState {
            limit: req_u64(&pair.input, "limit")?,
            grace: req_u64(&pair.input, "grace")?,
            now: req_u64(&pair.input, "now")?,
            entries,
            quarantined,
            next_quarantine,
            reservations: Vec::new(),
            leases,
            ledger: Ledger::default(),
        };
        let state_after = recover(&measure_text, &state);

        let mut removed = Vec::new();
        for &name in &staging {
            if !fs_after.staging.contains_key(&name) {
                removed.push(removed_json("staging", json!(name), Reason::StagingResidue));
            }
        }
        for name in &pending_ids {
            if !fs_after.pending.contains_key(name) {
                removed.push(removed_json("pending", json!(name), Reason::PendingResidue));
            }
        }
        for id in &ids {
            if let Some(&ino) = fs.sealed.get(id) {
                let reason = match (&expected_verity, full_verify) {
                    (Some(ev), true) => {
                        let lookup = |k: &String| ev.get(k).copied();
                        full_audit_verdict_with_verity(
                            &valid_name,
                            &measure_sealed,
                            &fs,
                            id,
                            ino,
                            Some(&lookup),
                        )
                    }
                    (Some(ev), false) => {
                        let lookup = |k: &String| ev.get(k).copied();
                        sealed_verdict_with_verity(&valid_name, &fs, id, ino, Some(&lookup))
                    }
                    (None, true) => full_audit_verdict(&valid_name, &measure_sealed, &fs, id, ino),
                    (None, false) => sealed_verdict(&valid_name, &fs, id, ino),
                };
                if let Some(reason) = reason {
                    removed.push(removed_json("sealed", json!(id), reason));
                }
            }
        }
        for (key, reason) in removals(&measure_text, &state) {
            removed.push(removed_json("cache", json!(key), reason));
        }

        let surviving_sealed: Vec<&String> = ids
            .iter()
            .filter(|id| fs_after.sealed.contains_key(*id))
            .collect();
        let surviving_staging: Vec<u64> = staging
            .iter()
            .copied()
            .filter(|name| fs_after.staging.contains_key(name))
            .collect();
        let surviving_pending: Vec<&String> = pending_ids
            .iter()
            .filter(|id| fs_after.pending.contains_key(*id))
            .collect();

        Ok(json!({
            "sealed": surviving_sealed,
            "staging": surviving_staging,
            "pending": surviving_pending,
            "ledger": ledger_json(state_after.ledger),
            "entries": state_after.entries.iter().map(entry_json).collect::<Vec<_>>(),
            "quarantined": state_after.quarantined.iter().map(quarantined_json).collect::<Vec<_>>(),
            "leases": state_after.leases.iter().map(lease_json).collect::<Vec<_>>(),
            "now": state_after.now,
            "removed": removed,
            "missing": erase_dups(missing(&measure_text, &state)),
        }))
    });
    assert!(
        count >= 10,
        "expected at least 10 recover vectors, got {count}"
    );
}

#[test]
fn pr7_suite_inventory_is_non_empty() {
    let root = vectors_root();
    let mut total = 0usize;
    for suite in PR7_SUITES {
        let pairs = discover_vectors(&root, suite)
            .unwrap_or_else(|err| panic!("discover `{suite}` failed: {err}"));
        assert!(!pairs.is_empty(), "suite `{suite}` has no vectors");
        total += pairs.len();
    }
    assert_eq!(
        total, 49,
        "expected all 49 PR 7 host vectors across 5 suites"
    );
}
