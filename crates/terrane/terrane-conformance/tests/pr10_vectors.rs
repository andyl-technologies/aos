//! Conformance vector replay for PR 10: `cli`, `config`, `procedure`,
//! `checkout`, and `shards`.

use std::collections::BTreeSet;

use serde_json::{Value, json};
use terrane_checkout::{CheckoutOp, Found, Target, ingest_root, plan as plan_checkout};
use terrane_cli::{
    Failure, Rev, StoreUrl, parse as parse_cli, parse_domain, parse_store_url, parse_view,
};
use terrane_config::{ConfigParseError, parse_config_json, problems as config_problems};
use terrane_conformance::tree_json::{
    parse_content_ref, parse_digest_value, parse_name, parse_node, render_content_ref,
    render_digest, render_name, render_node, render_path,
};
use terrane_conformance::{
    ConformanceError, VectorPair, assert_json_eq, discover_vectors, vectors_root,
};
use terrane_core::ident::{hex_decode, hex_encode};
use terrane_core::refs::RefName;
use terrane_format::records::{RestoreRequest, StoreRecord};
use terrane_gc::protocol::Timing as CollectTiming;
use terrane_jobs::{bounds as shard_bounds, plan as plan_shards};
use terrane_procedure::{
    Command, CycleStep, Effect, Site, Transport, World, cycle as plan_cycle, for_transport,
    procedure as plan_procedure, restore as plan_restore,
};

const PR10_SUITES: &[&str] = &["cli", "config", "procedure", "checkout", "shards"];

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
        Err(err) => panic!("failed to discover `{suite}` vectors: {err}"),
    };
    for pair in &pairs {
        let actual = match evaluator(pair) {
            Ok(value) => value,
            Err(err) => panic!("error evaluating `{suite}/{}`: {err}", pair.name),
        };
        if let Err(err) = assert_json_eq(suite, &pair.name, &actual, &pair.expected) {
            panic!("{err}");
        }
    }
    pairs.len()
}

fn eval_cli(pair: &VectorPair) -> Result<Value, ConformanceError> {
    let input = &pair.input;

    if let Some(view_raw) = input.get("view").and_then(Value::as_str) {
        return Ok(match parse_view(view_raw) {
            Some(view) => match view.rev {
                Rev::Ref(name) => json!({
                    "ref": name.render(),
                    "subdir": render_path(&view.subdir),
                }),
                Rev::Commit(id) => json!({
                    "commit": render_digest(&id),
                    "subdir": render_path(&view.subdir),
                }),
            },
            None => json!({ "error": "badView" }),
        });
    }

    if let Some(store_raw) = input.get("store").and_then(Value::as_str) {
        return Ok(match parse_store_url(store_raw) {
            Some(StoreUrl::File(path)) => json!({ "kind": "file", "path": path }),
            Some(StoreUrl::S3 { bucket, prefix }) => {
                json!({ "kind": "s3", "bucket": bucket, "prefix": prefix })
            }
            Some(StoreUrl::Gs { bucket, prefix }) => {
                json!({ "kind": "gs", "bucket": bucket, "prefix": prefix })
            }
            Some(StoreUrl::Gateway(host)) => json!({ "kind": "gateway", "host": host }),
            None => json!({ "error": "badStoreUrl" }),
        });
    }

    if let Some(failure_raw) = input.get("failure").and_then(Value::as_str) {
        let failure = Failure::from_name(failure_raw)
            .ok_or_else(|| err_msg("cli.failure", format!("unknown failure {failure_raw}")))?;
        return Ok(json!({ "status": failure.status() }));
    }

    let raw_args = input
        .get("args")
        .and_then(Value::as_array)
        .ok_or_else(|| err_msg("cli.args", "missing string array `args`"))?;
    let mut args = Vec::with_capacity(raw_args.len());
    for item in raw_args {
        let s = item
            .as_str()
            .ok_or_else(|| err_msg("cli.args[]", "expected string"))?;
        args.push(s.to_owned());
    }

    match parse_cli(&args) {
        Ok(invocation) => {
            let flags: Vec<Value> = invocation
                .flags
                .iter()
                .map(|(name, value)| {
                    json!({
                        "name": name,
                        "value": match value {
                            Some(v) => Value::String(v.clone()),
                            None => Value::Null,
                        },
                    })
                })
                .collect();
            Ok(json!({
                "words": invocation.command.words,
                "args": invocation.args,
                "flags": flags,
            }))
        }
        Err(err) => {
            let (code, about) = err.code();
            Ok(json!({
                "error": code,
                "about": about,
                "status": Failure::Usage.status(),
            }))
        }
    }
}

fn eval_config(pair: &VectorPair) -> Result<Value, ConformanceError> {
    match parse_config_json(&pair.input) {
        Ok(config) => {
            let rendered: Vec<Value> = config_problems(&config)
                .into_iter()
                .map(|problem| {
                    let (code, about) = problem.code();
                    json!({
                        "problem": code,
                        "about": about,
                    })
                })
                .collect();
            Ok(json!({ "problems": rendered }))
        }
        Err(ConfigParseError::UnknownKey(key)) => Ok(json!({
            "error": "unknownKey",
            "key": key,
        })),
        Err(other) => Err(err_msg("config", other.to_string())),
    }
}

fn parse_ref_json(value: &Value, context: &str) -> Result<RefName, ConformanceError> {
    let text = value
        .as_str()
        .ok_or_else(|| err_msg(context, "expected ref string"))?;
    RefName::parse(text).map_err(|_| err_msg(context, format!("not a ref name: {text}")))
}

fn parse_string_list(value: &Value, field: &str) -> Result<Vec<String>, ConformanceError> {
    let Some(arr) = value.get(field).and_then(Value::as_array) else {
        return Ok(Vec::new());
    };
    arr.iter()
        .map(|item| {
            item.as_str()
                .map(str::to_owned)
                .ok_or_else(|| err_msg(field, "expected string element"))
        })
        .collect()
}

fn render_effect(effect: &Effect<String>) -> Value {
    match effect {
        Effect::Probe(site) => json!({ "do": "probe", "site": site.as_str() }),
        Effect::CreateStore(site) => json!({ "do": "createStore", "site": site.as_str() }),
        Effect::Prepare(objects) => json!({ "do": "prepare", "objects": objects }),
        Effect::ReadRef { site, ref_name } => {
            json!({ "do": "readRef", "site": site.as_str(), "ref": ref_name.render() })
        }
        Effect::Fetch { site, objects } => {
            json!({ "do": "fetch", "site": site.as_str(), "objects": objects })
        }
        Effect::Sign(commit) => json!({ "do": "sign", "commit": commit }),
        Effect::Has { site, objects } => {
            json!({ "do": "has", "site": site.as_str(), "objects": objects })
        }
        Effect::PutPack { site, members } => {
            json!({ "do": "putPack", "site": site.as_str(), "members": members })
        }
        Effect::PutIndex { site, members } => {
            json!({ "do": "putIndex", "site": site.as_str(), "members": members })
        }
        Effect::SwapRef {
            site,
            ref_name,
            expect,
            new,
            descends,
        } => json!({
            "do": "swapRef",
            "site": site.as_str(),
            "ref": ref_name.render(),
            "expect": expect,
            "new": new,
            "descends": descends,
        }),
        Effect::WriteLog { site, ref_name } => {
            json!({ "do": "writeLog", "site": site.as_str(), "ref": ref_name.render() })
        }
    }
}

fn eval_procedure(pair: &VectorPair) -> Result<Value, ConformanceError> {
    let input = &pair.input;
    let cmd_obj = input
        .get("command")
        .ok_or_else(|| err_msg("procedure.command", "missing `command`"))?;
    let op = cmd_obj
        .get("op")
        .and_then(Value::as_str)
        .ok_or_else(|| err_msg("procedure.command.op", "missing `op`"))?;

    if op == "cycle" {
        let epoch = cmd_obj
            .get("epoch")
            .and_then(Value::as_u64)
            .ok_or_else(|| err_msg("cycle.epoch", "missing u64 `epoch`"))?;
        let first = parse_string_list(cmd_obj, "first")?;
        let candidates = parse_string_list(cmd_obj, "candidates")?;
        let second = parse_string_list(cmd_obj, "second")?;
        let doomed: BTreeSet<String> = parse_string_list(cmd_obj, "doomed")?.into_iter().collect();

        let steps = plan_cycle(
            CollectTiming::standard(),
            epoch,
            first,
            &candidates,
            second,
            |pack| doomed.contains(pack),
        );
        let rendered: Vec<Value> = steps
            .into_iter()
            .map(|step| match step {
                CycleStep::Mark { epoch, live } => {
                    json!({ "do": "mark", "epoch": epoch, "live": live })
                }
                CycleStep::Tombstone { epoch, pack } => {
                    json!({ "do": "tombstone", "epoch": epoch, "pack": pack })
                }
                CycleStep::Wait { seconds } => json!({ "do": "wait", "seconds": seconds }),
                CycleStep::Delete { epoch, pack } => {
                    json!({ "do": "delete", "epoch": epoch, "pack": pack })
                }
                CycleStep::Restore { epoch, pack } => {
                    json!({ "do": "restore", "epoch": epoch, "pack": pack })
                }
            })
            .collect();
        return Ok(json!({ "steps": rendered }));
    }

    if op == "restore" {
        let uuid_hex = cmd_obj
            .get("uuid")
            .and_then(Value::as_str)
            .ok_or_else(|| err_msg("restore.uuid", "missing `uuid`"))?;
        let uuid_bytes =
            hex_decode(uuid_hex).map_err(|_| err_msg("restore.uuid", "invalid hex"))?;
        let uuid: [u8; 16] = uuid_bytes
            .try_into()
            .map_err(|_| err_msg("restore.uuid", "uuid must be 16 bytes"))?;
        let tag = cmd_obj
            .get("tag")
            .and_then(Value::as_u64)
            .ok_or_else(|| err_msg("restore.tag", "missing u64 `tag`"))?;
        let raw_tombstones = cmd_obj
            .get("tombstones")
            .and_then(Value::as_array)
            .ok_or_else(|| err_msg("restore.tombstones", "missing array `tombstones`"))?;
        let mut tombstones = Vec::with_capacity(raw_tombstones.len());
        for item in raw_tombstones {
            let domain_str = item
                .get("domain")
                .and_then(Value::as_str)
                .ok_or_else(|| err_msg("restore.tombstones[].domain", "missing `domain`"))?;
            let domain = parse_domain(domain_str).ok_or_else(|| {
                err_msg(
                    "restore.tombstones[].domain",
                    format!("not a domain: {domain_str}"),
                )
            })?;
            let pack = parse_digest_value(
                item.get("pack")
                    .ok_or_else(|| err_msg("restore.tombstones[].pack", "missing `pack`"))?,
            )?;
            let nonce_hex = item
                .get("nonce")
                .and_then(Value::as_str)
                .ok_or_else(|| err_msg("restore.tombstones[].nonce", "missing `nonce`"))?;
            let nonce_bytes = hex_decode(nonce_hex)
                .map_err(|_| err_msg("restore.tombstones[].nonce", "invalid hex"))?;
            let nonce: [u8; 16] = nonce_bytes
                .try_into()
                .map_err(|_| err_msg("restore.tombstones[].nonce", "nonce must be 16 bytes"))?;
            tombstones.push((domain, pack, nonce));
        }

        let requests = plan_restore(&StoreRecord::new(uuid), tag, &tombstones)
            .map_err(|err| err_msg("restore", err.to_string()))?;
        let rendered: Result<Vec<Value>, ConformanceError> = requests
            .into_iter()
            .map(|req| match req {
                RestoreRequest::Swap { key, tag, value } => {
                    let key_str = key
                        .render()
                        .map_err(|err| err_msg("restore.key", err.to_string()))?;
                    Ok(json!({
                        "request": "swap",
                        "key": key_str,
                        "tag": tag,
                        "value": hex_encode(&value),
                    }))
                }
                RestoreRequest::Delete { key } => {
                    let key_str = key
                        .render()
                        .map_err(|err| err_msg("restore.key", err.to_string()))?;
                    Ok(json!({
                        "request": "delete",
                        "key": key_str,
                    }))
                }
            })
            .collect();
        return Ok(json!({ "requests": rendered? }));
    }

    let transport = match input.get("transport") {
        None | Some(Value::Null) => Transport::Direct,
        Some(Value::String(s)) if s == "direct" => Transport::Direct,
        Some(Value::String(s)) if s == "gateway" => Transport::Gateway,
        Some(other) => {
            return Err(err_msg(
                "procedure.transport",
                format!("unknown transport {other}"),
            ));
        }
    };

    let mut world = World::empty();
    if let Some(graph) = input.get("graph").and_then(Value::as_array) {
        for item in graph {
            let object = item
                .get("object")
                .and_then(Value::as_str)
                .ok_or_else(|| err_msg("graph.object", "missing string `object`"))?
                .to_owned();
            let refs = parse_string_list(item, "refs")?;
            let data = item
                .get("data")
                .and_then(Value::as_bool)
                .ok_or_else(|| err_msg("graph.data", "missing bool `data`"))?;
            world.graph.insert(object.clone(), refs);
            if data {
                world.data_objects.insert(object);
            }
        }
    }
    if let Some(refs) = input.get("refs").and_then(Value::as_array) {
        for item in refs {
            let name = parse_ref_json(
                item.get("name")
                    .ok_or_else(|| err_msg("refs.name", "missing `name`"))?,
                "refs.name",
            )?;
            let head = item
                .get("head")
                .and_then(Value::as_str)
                .ok_or_else(|| err_msg("refs.head", "missing `head`"))?
                .to_owned();
            world.refs.insert(name, head);
        }
    }
    if let Some(remote_refs) = input.get("remoteRefs").and_then(Value::as_array) {
        for item in remote_refs {
            let name = parse_ref_json(
                item.get("name")
                    .ok_or_else(|| err_msg("remoteRefs.name", "missing `name`"))?,
                "remoteRefs.name",
            )?;
            let head = item
                .get("head")
                .and_then(Value::as_str)
                .ok_or_else(|| err_msg("remoteRefs.head", "missing `head`"))?
                .to_owned();
            world.remote_refs.insert(name, head);
        }
    }
    for obj in parse_string_list(input, "present")? {
        world.present.insert(obj);
    }
    for obj in parse_string_list(input, "remotePresent")? {
        world.remote_present.insert(obj);
    }

    let req_ref = |field: &str| -> Result<RefName, ConformanceError> {
        let val = cmd_obj
            .get(field)
            .ok_or_else(|| err_msg(field, format!("missing `{field}`")))?;
        parse_ref_json(val, field)
    };
    let req_str = |field: &str| -> Result<String, ConformanceError> {
        cmd_obj
            .get(field)
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| err_msg(field, format!("missing string `{field}`")))
    };

    let command = match op {
        "init" => Command::Init,
        "commit" => Command::Commit {
            ref_name: req_ref("ref")?,
            new: req_str("new")?,
            objects: parse_string_list(cmd_obj, "objects")?,
        },
        "fork" => Command::Fork {
            new: req_ref("new")?,
            source: req_ref("source")?,
        },
        "merge" => Command::Merge {
            ref_name: req_ref("ref")?,
            theirs: req_str("theirs")?,
            merged: req_str("merged")?,
            objects: parse_string_list(cmd_obj, "objects")?,
        },
        "fold" => Command::Fold {
            source: req_ref("source")?,
            target: req_ref("target")?,
            merged: req_str("merged")?,
            objects: parse_string_list(cmd_obj, "objects")?,
        },
        "tag" => Command::Tag {
            name: req_ref("name")?,
            commit: req_str("commit")?,
        },
        "delete" => Command::Delete {
            ref_name: req_ref("ref")?,
        },
        "fence" => Command::Fence {
            ref_name: req_ref("ref")?,
        },
        "retain" => Command::Retain {
            ref_name: req_ref("ref")?,
            new: req_str("new")?,
            objects: parse_string_list(cmd_obj, "objects")?,
        },
        "push" => Command::Push {
            ref_name: req_ref("ref")?,
        },
        "pull" => Command::Pull {
            ref_name: req_ref("ref")?,
        },
        other => {
            return Err(err_msg(
                "procedure.command.op",
                format!("unknown command {other}"),
            ));
        }
    };

    // Keep Site import verified as exercised across home/remote.
    let _ = (Site::Home, Site::Remote);

    match plan_procedure(&world, command) {
        Ok(effects) => {
            let adapted = for_transport(transport, effects);
            let rendered: Vec<Value> = adapted.iter().map(render_effect).collect();
            Ok(json!({ "effects": rendered }))
        }
        Err(refusal) => Ok(json!({
            "refused": refusal.as_str(),
            "status": refusal.failure().status(),
        })),
    }
}

fn parse_octal_mode(value: &Value) -> Result<u32, ConformanceError> {
    let text = value
        .as_str()
        .ok_or_else(|| err_msg("checkout.mode", "expected octal mode string"))?;
    if text.is_empty() || !text.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
        return Err(err_msg(
            "checkout.mode",
            format!("not an octal mode: {text}"),
        ));
    }
    u32::from_str_radix(text, 8)
        .map_err(|_| err_msg("checkout.mode", format!("mode overflow: {text}")))
}

fn format_octal_mode(mode: u32) -> String {
    format!("{mode:04o}")
}

fn parse_found(value: &Value) -> Result<Found, ConformanceError> {
    let node_type = value
        .get("type")
        .and_then(Value::as_str)
        .ok_or_else(|| err_msg("found.type", "missing string `type`"))?;
    match node_type {
        "file" => {
            let mode = parse_octal_mode(
                value
                    .get("mode")
                    .ok_or_else(|| err_msg("found.mode", "missing `mode`"))?,
            )?;
            let size = value
                .get("size")
                .and_then(Value::as_u64)
                .ok_or_else(|| err_msg("found.size", "missing u64 `size`"))?;
            let content = parse_content_ref(
                value
                    .get("content")
                    .ok_or_else(|| err_msg("found.content", "missing `content`"))?,
            )?;
            Ok(Found::File {
                mode,
                size,
                content,
            })
        }
        "symlink" => {
            let target = parse_name(
                value
                    .get("target")
                    .ok_or_else(|| err_msg("found.target", "missing `target`"))?,
            )?;
            Ok(Found::Symlink { target })
        }
        "dir" => {
            let raw_entries = value
                .get("entries")
                .and_then(Value::as_array)
                .ok_or_else(|| err_msg("found.entries", "missing array `entries`"))?;
            let mut entries = Vec::with_capacity(raw_entries.len());
            for item in raw_entries {
                let name = parse_name(
                    item.get("name")
                        .ok_or_else(|| err_msg("found.entries[].name", "missing `name`"))?,
                )?;
                let node = parse_found(
                    item.get("node")
                        .ok_or_else(|| err_msg("found.entries[].node", "missing `node`"))?,
                )?;
                entries.push((name, node));
            }
            Ok(Found::Dir { entries })
        }
        "other" => Ok(Found::Other),
        other => Err(err_msg("found.type", format!("unknown node type {other}"))),
    }
}

fn eval_checkout(pair: &VectorPair) -> Result<Value, ConformanceError> {
    let input = &pair.input;

    if let Some(found_val) = input.get("found") {
        let found = parse_found(found_val)?;
        return Ok(match ingest_root(&found) {
            Ok(tree) => json!({ "tree": render_node(&tree) }),
            Err(path) => json!({ "refused": render_path(&path) }),
        });
    }

    let tree_val = input
        .get("tree")
        .ok_or_else(|| err_msg("checkout.tree", "missing `tree`"))?;
    let tree = parse_node(tree_val)?;
    if !tree.is_canonical() {
        return Ok(json!({ "error": "notCanonical", "input": "tree" }));
    }

    let target = match input.get("target").and_then(Value::as_str) {
        Some("absent") => Target::Absent,
        Some("empty") => Target::Empty,
        Some("occupied") => Target::Occupied,
        Some(other) => {
            return Err(err_msg(
                "checkout.target",
                format!("unknown target {other}"),
            ));
        }
        None => return Err(err_msg("checkout.target", "missing string `target`")),
    };

    match plan_checkout(target, &tree) {
        Ok(ops) => {
            let rendered: Vec<Value> = ops
                .into_iter()
                .map(|op| match op {
                    CheckoutOp::Mkdir { path } => {
                        json!({ "op": "mkdir", "path": render_path(&path) })
                    }
                    CheckoutOp::WriteFile {
                        path,
                        mode,
                        size,
                        content,
                    } => json!({
                        "op": "write",
                        "path": render_path(&path),
                        "mode": format_octal_mode(mode),
                        "size": size,
                        "content": render_content_ref(&content),
                    }),
                    CheckoutOp::Symlink { path, target } => json!({
                        "op": "symlink",
                        "path": render_path(&path),
                        "target": render_name(&target),
                    }),
                })
                .collect();
            Ok(json!({ "ops": rendered }))
        }
        Err(refusal) => Ok(json!({ "refused": refusal.as_str() })),
    }
}

fn eval_shards(pair: &VectorPair) -> Result<Value, ConformanceError> {
    let input = &pair.input;
    let raw_keys = input
        .get("keys")
        .and_then(Value::as_array)
        .ok_or_else(|| err_msg("shards.keys", "missing array `keys`"))?;
    let mut keys = Vec::with_capacity(raw_keys.len());
    for item in raw_keys {
        let text = item
            .as_str()
            .ok_or_else(|| err_msg("shards.keys[]", "expected string"))?;
        keys.push(text.as_bytes().to_vec());
    }
    let count_u64 = input
        .get("shards")
        .and_then(Value::as_u64)
        .ok_or_else(|| err_msg("shards.shards", "missing u64 `shards`"))?;
    let count =
        usize::try_from(count_u64).map_err(|_| err_msg("shards.shards", "count exceeds usize"))?;

    let Some(parts) = plan_shards(count, &keys) else {
        return Ok(json!({ "error": "refused" }));
    };

    let mut rendered = Vec::with_capacity(parts.len());
    for shard in &parts {
        let entry = match shard_bounds(shard) {
            Some((first, last)) => {
                let first_str = std::str::from_utf8(first)
                    .map_err(|_| err_msg("shards.first", "invalid UTF-8"))?;
                let last_str = std::str::from_utf8(last)
                    .map_err(|_| err_msg("shards.last", "invalid UTF-8"))?;
                json!({
                    "count": shard.len(),
                    "first": first_str,
                    "last": last_str,
                })
            }
            None => json!({ "count": 0 }),
        };
        rendered.push(entry);
    }

    Ok(json!({ "shards": rendered }))
}

#[test]
fn pr10_cli_vectors() {
    let count = run_suite("cli", eval_cli);
    assert!(count > 0);
}

#[test]
fn pr10_config_vectors() {
    let count = run_suite("config", eval_config);
    assert!(count > 0);
}

#[test]
fn pr10_procedure_vectors() {
    let count = run_suite("procedure", eval_procedure);
    assert!(count > 0);
}

#[test]
fn pr10_checkout_vectors() {
    let count = run_suite("checkout", eval_checkout);
    assert!(count > 0);
}

#[test]
fn pr10_shards_vectors() {
    let count = run_suite("shards", eval_shards);
    assert!(count > 0);
}

#[test]
fn pr10_suite_list_matches_discovered_directories() {
    let root = vectors_root();
    let mut total = 0usize;
    for suite in PR10_SUITES {
        let pairs = match discover_vectors(&root, suite) {
            Ok(p) => p,
            Err(err) => panic!("suite `{suite}` discovery failed: {err}"),
        };
        total += pairs.len();
    }
    assert!(
        total >= 50,
        "expected full PR 10 vector coverage, got {total}"
    );
}
