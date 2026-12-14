//! Bit-exact `ninep_exec` conformance replayer against Rust [`FsTree`],
//! [`NinepServer`], [`NinepDevice`], [`NinepVisibilityState`], and 9P2000.L
//! wire codec.

use std::collections::BTreeMap;
use std::error::Error;

use crucible_device::ninep::{
    codec::{
        self, HEADER_LEN, PROTOCOL_VERSION, TATTACH, TCLUNK, TFSYNC, TGETATTR, TLOPEN, TREAD,
        TREADDIR, TREADLINK, TSTATFS, TVERSION, TWALK, TWRITE,
    },
    server::MAX_MSIZE,
    tree::qid_path,
};
use crucible_device::{
    DeviceError, FsTree, IoCore, NinepDevice, NinepLatency, NinepObjectVersion,
    NinepResultDirective, NinepVisibilityLookup, NinepVisibilityPolicy, NinepVisibilityRelease,
    NinepVisibilityScope, NinepVisibilityState, Node, ResolvedNinepRequestDirective,
};
use serde_json::{Value, json};

use super::support::{
    TestResult, array_field, bool_field, encode_hex, opt_obj, pad_bytes_32, parse_bytes_opt,
    parse_hex_bytes, u16_field, u32_field, u64_field,
};

const S_IFREG: u32 = 0o100_000;

fn parse_fs_node(obj: &Value) -> Result<Node, Box<dyn Error>> {
    let kind = obj
        .get("kind")
        .and_then(Value::as_str)
        .ok_or("missing fs node kind")?;
    match kind {
        "file" => Ok(Node::File {
            content: parse_bytes_opt(obj, "data_hex", "data_text")?,
        }),
        "symlink" => {
            let target = obj
                .get("target")
                .and_then(Value::as_str)
                .ok_or("missing symlink target")?
                .to_owned();
            Ok(Node::Symlink { target })
        }
        "directory" => {
            let mut children = BTreeMap::new();
            for entry in array_field(obj, "entries") {
                let name = entry
                    .get("name")
                    .and_then(Value::as_str)
                    .ok_or("missing directory entry name")?
                    .to_owned();
                let node = parse_fs_node(entry)?;
                children.insert(name, node);
            }
            Ok(Node::Directory { children })
        }
        other => Err(format!("unknown fs node kind `{other}`").into()),
    }
}

fn parse_fs_tree(input: &Value) -> Result<FsTree, Box<dyn Error>> {
    let root = match opt_obj(input, "tree") {
        Some(tj) => parse_fs_node(tj)?,
        None => Node::Directory {
            children: BTreeMap::new(),
        },
    };
    Ok(FsTree::try_new(root)?)
}

fn parse_object_version(obj: &Value) -> Result<NinepObjectVersion, Box<dyn Error>> {
    let path = obj
        .get("path")
        .and_then(Value::as_str)
        .ok_or("missing object path")?
        .to_owned();
    let data = parse_bytes_opt(obj, "data_hex", "data_text")?;
    let deleted = bool_field(obj, "deleted", false);
    let default_mode = if deleted { 0 } else { S_IFREG | 0o444 };
    Ok(NinepObjectVersion {
        path,
        version: u32_field(obj, "version", 0)?,
        mode: u32_field(obj, "mode", default_mode)?,
        data,
        deleted,
    })
}

fn parse_ninep_result_directive(obj: &Value) -> Result<NinepResultDirective, Box<dyn Error>> {
    let kind = obj
        .get("kind")
        .and_then(Value::as_str)
        .ok_or("missing ninep directive kind")?;
    match kind {
        "normal" => Ok(NinepResultDirective::Normal),
        "errno" => Ok(NinepResultDirective::Errno(u32_field(obj, "code", 5)?)),
        "stale" => Ok(NinepResultDirective::Stale(parse_object_version(obj)?)),
        "misdirected" => Ok(NinepResultDirective::Misdirected(parse_object_version(
            obj,
        )?)),
        other => Err(format!("unknown ninep directive kind `{other}`").into()),
    }
}

fn parse_visibility_scope(raw: &str) -> Result<NinepVisibilityScope, Box<dyn Error>> {
    match raw {
        "global" => Ok(NinepVisibilityScope::Global),
        "per_session" => Ok(NinepVisibilityScope::PerSession),
        "writer_immediate" => Ok(NinepVisibilityScope::WriterImmediate),
        other => Err(format!("unknown visibility scope `{other}`").into()),
    }
}

fn parse_visibility_release(step: &Value) -> Result<NinepVisibilityRelease, Box<dyn Error>> {
    let kind = step
        .get("release_kind")
        .and_then(Value::as_str)
        .unwrap_or("at_ticks");
    match kind {
        "at_nanos" => Ok(NinepVisibilityRelease::AtNanos(u64_field(
            step,
            "release_nanos",
            0,
        ))),
        "at_ticks" => Ok(NinepVisibilityRelease::AtTicks(u64_field(
            step,
            "release_ticks",
            0,
        ))),
        "on_event" => {
            let raw = parse_hex_bytes(step, "release_event_hex")?;
            Ok(NinepVisibilityRelease::OnEvent(pad_bytes_32(
                &raw,
                "release_event_hex",
            )?))
        }
        other => Err(format!("unknown visibility release_kind `{other}`").into()),
    }
}

fn frame_9p(msg_type: u8, tag: u16, body: &[u8]) -> Result<Vec<u8>, Box<dyn Error>> {
    let total = u32::try_from(HEADER_LEN + body.len())?;
    let mut out = Vec::with_capacity(HEADER_LEN + body.len());
    out.extend_from_slice(&total.to_le_bytes());
    out.push(msg_type);
    out.extend_from_slice(&tag.to_le_bytes());
    out.extend_from_slice(body);
    Ok(out)
}

fn push_9p_string(buf: &mut Vec<u8>, text: &str) -> Result<(), Box<dyn Error>> {
    let len = u16::try_from(text.len())?;
    buf.extend_from_slice(&len.to_le_bytes());
    buf.extend_from_slice(text.as_bytes());
    Ok(())
}

fn encode_step_request(step: &Value, op: &str) -> Result<Vec<u8>, Box<dyn Error>> {
    let tag = u16_field(step, "tag", 0)?;
    match op {
        "raw_frame" => parse_hex_bytes(step, "frame_hex"),
        "version" => {
            let msize = u32_field(step, "msize", MAX_MSIZE)?;
            let version = step
                .get("version")
                .and_then(Value::as_str)
                .unwrap_or(PROTOCOL_VERSION);
            let mut body = msize.to_le_bytes().to_vec();
            push_9p_string(&mut body, version)?;
            frame_9p(TVERSION, tag, &body)
        }
        "attach" => {
            let fid = u32_field(step, "fid", 0)?;
            let afid = u32_field(step, "afid", u32::MAX)?;
            let uname = step.get("uname").and_then(Value::as_str).unwrap_or("root");
            let aname = step.get("aname").and_then(Value::as_str).unwrap_or("");
            let n_uname = u32_field(step, "n_uname", 0)?;
            let mut body = Vec::new();
            body.extend_from_slice(&fid.to_le_bytes());
            body.extend_from_slice(&afid.to_le_bytes());
            push_9p_string(&mut body, uname)?;
            push_9p_string(&mut body, aname)?;
            body.extend_from_slice(&n_uname.to_le_bytes());
            frame_9p(TATTACH, tag, &body)
        }
        "walk" => {
            let fid = u32_field(step, "fid", 0)?;
            let newfid = u32_field(step, "newfid", 1)?;
            let wnames = array_field(step, "wnames");
            let mut body = Vec::new();
            body.extend_from_slice(&fid.to_le_bytes());
            body.extend_from_slice(&newfid.to_le_bytes());
            body.extend_from_slice(&u16::try_from(wnames.len())?.to_le_bytes());
            for name in wnames {
                let s = name.as_str().ok_or("wname must be string")?;
                push_9p_string(&mut body, s)?;
            }
            frame_9p(TWALK, tag, &body)
        }
        "lopen" => {
            let fid = u32_field(step, "fid", 0)?;
            let flags = u32_field(step, "flags", 0)?;
            let mut body = Vec::new();
            body.extend_from_slice(&fid.to_le_bytes());
            body.extend_from_slice(&flags.to_le_bytes());
            frame_9p(TLOPEN, tag, &body)
        }
        "read" => {
            let fid = u32_field(step, "fid", 0)?;
            let offset = u64_field(step, "offset", 0);
            let count = u32_field(step, "count", 64)?;
            let mut body = Vec::new();
            body.extend_from_slice(&fid.to_le_bytes());
            body.extend_from_slice(&offset.to_le_bytes());
            body.extend_from_slice(&count.to_le_bytes());
            frame_9p(TREAD, tag, &body)
        }
        "readdir" => {
            let fid = u32_field(step, "fid", 0)?;
            let offset = u64_field(step, "offset", 0);
            let count = u32_field(step, "count", 512)?;
            let mut body = Vec::new();
            body.extend_from_slice(&fid.to_le_bytes());
            body.extend_from_slice(&offset.to_le_bytes());
            body.extend_from_slice(&count.to_le_bytes());
            frame_9p(TREADDIR, tag, &body)
        }
        "getattr" => {
            let fid = u32_field(step, "fid", 0)?;
            let mask = u64_field(step, "request_mask", 0x7FF);
            let mut body = Vec::new();
            body.extend_from_slice(&fid.to_le_bytes());
            body.extend_from_slice(&mask.to_le_bytes());
            frame_9p(TGETATTR, tag, &body)
        }
        "readlink" => {
            let fid = u32_field(step, "fid", 0)?;
            frame_9p(TREADLINK, tag, &fid.to_le_bytes())
        }
        "statfs" => {
            let fid = u32_field(step, "fid", 0)?;
            frame_9p(TSTATFS, tag, &fid.to_le_bytes())
        }
        "write" => {
            let fid = u32_field(step, "fid", 0)?;
            let offset = u64_field(step, "offset", 0);
            let data = parse_bytes_opt(step, "data_hex", "data_text")?;
            let mut body = Vec::new();
            body.extend_from_slice(&fid.to_le_bytes());
            body.extend_from_slice(&offset.to_le_bytes());
            body.extend_from_slice(&u32::try_from(data.len())?.to_le_bytes());
            body.extend_from_slice(&data);
            frame_9p(TWRITE, tag, &body)
        }
        "clunk" => {
            let fid = u32_field(step, "fid", 0)?;
            frame_9p(TCLUNK, tag, &fid.to_le_bytes())
        }
        "fsync" => {
            let fid = u32_field(step, "fid", 0)?;
            frame_9p(TFSYNC, tag, &fid.to_le_bytes())
        }
        other => Err(format!("unknown ninep request op `{other}`").into()),
    }
}

fn reply_json(reply: &[u8]) -> Value {
    let header = if reply.len() >= HEADER_LEN {
        let size = u32::from_le_bytes([reply[0], reply[1], reply[2], reply[3]]);
        if usize::try_from(size).ok() == Some(reply.len()) {
            let msg_type = reply[4];
            let tag = u16::from_le_bytes([reply[5], reply[6]]);
            json!({
                "size": size,
                "msg_type": msg_type,
                "tag": tag,
            })
        } else {
            Value::Null
        }
    } else {
        Value::Null
    };
    json!({
        "reply_hex": encode_hex(reply),
        "header": header,
    })
}

fn lookup_json(lookup: &NinepVisibilityLookup) -> Value {
    match lookup {
        NinepVisibilityLookup::Base => json!({"kind": "base"}),
        NinepVisibilityLookup::Deleted => json!({"kind": "deleted"}),
        NinepVisibilityLookup::Object(obj) => json!({
            "kind": "object",
            "path": obj.path,
            "version": obj.version,
            "mode": obj.mode,
            "data_hex": encode_hex(&obj.data),
            "deleted": obj.deleted,
        }),
    }
}

fn ninep_error_to_string(err: &DeviceError) -> String {
    match err {
        DeviceError::InvalidNinepFaultDirective { reason } => {
            format!("invalid_directive({reason})")
        }
        DeviceError::NinepCodec(codec_err) => format!("codec({codec_err:?})"),
        other => format!("device_error({other})"),
    }
}

/// Replays one `ninep_exec` case against Rust [`FsTree`], [`NinepDevice`],
/// [`NinepServer`], and [`NinepVisibilityState`] and asserts exact bit-for-bit
/// equality against `expected`.
pub fn replay_ninep_exec(name: &str, input: &Value, expected: &Value) -> TestResult {
    let tree = parse_fs_tree(input)?;
    let tree_hash_hex = encode_hex(&tree.content_hash());
    let mut dev = NinepDevice::new(IoCore::new(1, 32, 32)?, tree, NinepLatency::new(0, 0, 0));

    let mut tick = 0_u64;
    let mut pre_compact_visibility: Option<NinepVisibilityState> = None;
    let steps = array_field(input, "steps");
    let mut step_results = Vec::with_capacity(steps.len());

    for step in steps {
        let op = step
            .get("op")
            .and_then(Value::as_str)
            .ok_or("missing ninep step op")?;
        let step_json = match op {
            "raw_frame" | "version" | "attach" | "walk" | "lopen" | "read" | "readdir"
            | "getattr" | "readlink" | "statfs" | "write" | "clunk" | "fsync" => {
                let req_bytes = encode_step_request(step, op)?;
                // Verify codec decoding does not panic on any request frame.
                let _ = codec::Message::decode(&req_bytes);
                let tag = req_bytes
                    .get(5..7)
                    .map(|b| u32::from(u16::from_le_bytes([b[0], b[1]])))
                    .unwrap_or(0);
                let mut staged = dev.clone();
                let exec_res: Result<Vec<u8>, DeviceError> = (|| {
                    if let Some(dj) = opt_obj(step, "directive") {
                        let result = parse_ninep_result_directive(dj).map_err(|_| {
                            DeviceError::InvalidNinepFaultDirective {
                                reason: "malformed ninep directive in test vector",
                            }
                        })?;
                        let mut directive =
                            ResolvedNinepRequestDirective::fault_free(tick, tag, &req_bytes)?;
                        directive.result = result;
                        staged.install_fault_directive(tick, tag, &req_bytes, directive)?;
                    }
                    staged.submit(tick, &req_bytes)?;
                    let next_tick = tick + 1;
                    let _ = staged.advance_to(next_tick)?;
                    staged
                        .next_response()?
                        .ok_or(DeviceError::InvalidComputedResponse)
                })();
                match exec_res {
                    Ok(reply) => {
                        dev = staged;
                        tick += 1;
                        json!({
                            "op": op,
                            "ok": true,
                            "request_hex": encode_hex(&req_bytes),
                            "reply": reply_json(&reply),
                        })
                    }
                    Err(err) => json!({
                        "op": op,
                        "ok": false,
                        "error": ninep_error_to_string(&err),
                    }),
                }
            }
            "set_session_epoch" => {
                let ep = u64_field(step, "session_epoch", 0);
                let mut snap = dev.snapshot();
                snap.session_epoch = ep;
                dev.restore_snapshot(&snap)?;
                json!({
                    "op": "set_session_epoch",
                    "ok": true,
                    "session_epoch": ep,
                })
            }
            "commit_visibility" => {
                let update_id_raw = parse_bytes_opt(step, "update_id_hex", "update_id_text")?;
                let update_id = pad_bytes_32(&update_id_raw, "commit_visibility.update_id")?;
                let obj = parse_object_version(step)?;
                let scope = parse_visibility_scope(
                    step.get("scope")
                        .and_then(Value::as_str)
                        .unwrap_or("global"),
                )?;
                let data_lag_nanos = u64_field(step, "data_lag_nanos", 0);
                let policy = NinepVisibilityPolicy {
                    scope,
                    atomic_metadata_and_data: bool_field(
                        step,
                        "atomic_metadata_and_data",
                        data_lag_nanos == 0,
                    ),
                    retain_deleted_objects: bool_field(step, "retain_deleted_objects", true),
                };
                let release = parse_visibility_release(step)?;
                let writer_session = u64_field(step, "writer_session", dev.session_epoch());

                let mut snap = dev.snapshot();
                let seq = snap.visibility.commit(
                    update_id,
                    obj,
                    policy,
                    release,
                    writer_session,
                    data_lag_nanos,
                )?;
                dev.restore_snapshot(&snap)?;
                json!({
                    "op": "commit_visibility",
                    "ok": true,
                    "sequence": seq,
                    "compaction_floor": dev.visibility_state().compaction_floor(),
                    "live_updates": dev.visibility_state().object_version_count(),
                })
            }
            "advance_visibility" => {
                let session = u64_field(step, "session", dev.session_epoch());
                let now_tick = u64_field(step, "now_tick", 0);
                let mut observed = BTreeMap::new();
                for ej in array_field(step, "observed_events") {
                    let ev_raw = parse_hex_bytes(ej, "event_id_hex")?;
                    let ev_id = pad_bytes_32(&ev_raw, "observed_events.event_id_hex")?;
                    observed.insert(ev_id, u64_field(ej, "tick", 0));
                }
                let mut snap = dev.snapshot();
                let (meta_f, data_f) = snap
                    .visibility
                    .advance_visibility(session, now_tick, &observed)?;
                dev.restore_snapshot(&snap)?;
                json!({
                    "op": "advance_visibility",
                    "ok": true,
                    "metadata_frontier": meta_f,
                    "data_frontier": data_f,
                    "compaction_floor": dev.visibility_state().compaction_floor(),
                    "live_updates": dev.visibility_state().object_version_count(),
                })
            }
            "compact_visibility" => {
                pre_compact_visibility = Some(dev.visibility_state().clone());
                let mut snap = dev.snapshot();
                let compacted = snap.visibility.compact();
                snap.visibility.validate()?;
                dev.restore_snapshot(&snap)?;
                json!({
                    "op": "compact_visibility",
                    "ok": true,
                    "compacted": compacted,
                    "compaction_floor": dev.visibility_state().compaction_floor(),
                    "live_updates": dev.visibility_state().object_version_count(),
                })
            }
            "lookup_visibility" => {
                let session = u64_field(step, "session", dev.session_epoch());
                let path = step
                    .get("path")
                    .and_then(Value::as_str)
                    .ok_or("missing lookup_visibility path")?;
                let res = dev.visibility_state().lookup_object(session, path);
                if let Some(ref pre) = pre_compact_visibility {
                    let pre_res = pre.lookup_object(session, path);
                    assert_eq!(
                        res, pre_res,
                        "ninep_exec `{name}` compact bisimulation violated for ({session}, {path})"
                    );
                }
                json!({
                    "op": "lookup_visibility",
                    "ok": true,
                    "result": lookup_json(&res),
                })
            }
            "qid_path" => {
                let components: Vec<String> = array_field(step, "components")
                    .iter()
                    .map(|v| {
                        v.as_str()
                            .map(str::to_owned)
                            .ok_or("qid_path component must be string")
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                json!({
                    "op": "qid_path",
                    "ok": true,
                    "qid_path": qid_path(&components),
                })
            }
            other => return Err(format!("unknown ninep_exec step op `{other}`").into()),
        };
        step_results.push(step_json);
    }

    let snap = dev.snapshot();
    let actual = json!({
        "ok": true,
        "tree_hash_hex": tree_hash_hex,
        "steps": step_results,
        "state": {
            "msize": dev.server().msize(),
            "session_epoch": dev.session_epoch(),
            "fid_count": dev.server().fids().len(),
            "virtual_fid_count": snap.virtual_fids.len(),
            "visibility_next_sequence": dev.visibility_state().committed_frontier(),
            "visibility_compaction_floor": dev.visibility_state().compaction_floor(),
            "visibility_live_updates": dev.visibility_state().object_version_count(),
        },
    });

    assert_eq!(actual, *expected, "ninep_exec `{name}` mismatch");
    Ok(())
}
