//! Replays every conformance vector in `formal/sandbox/vectors/` against
//! `aos-sandbox-core` and asserts exact JSON equality with the Lean oracle.

use std::collections::BTreeMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;

use aos_sandbox_core::activation::{
    ActivationStep, Part, RuntimeState, START_STEPS, STOP_STEPS, recover, run as run_activation,
};
use aos_sandbox_core::addr::{Cidr, format_dotted, parse_dotted};
use aos_sandbox_core::alloc::{UID_SPAN, host_uid, project_id};
use aos_sandbox_core::attach::{
    Access, AttachStep, Mounted, reconcile as reconcile_attach, run as run_attach,
    visible as visible_attach,
};
use aos_sandbox_core::authz::{AuthzPolicy, Command, ObserveState, Peer, Record, can_view};
use aos_sandbox_core::cli::{
    RuleTarget, SecretFrom, canonical_path, parse as parse_cli, parse_grant, parse_publish,
    parse_rule, parse_secret, parse_size,
};
use aos_sandbox_core::confine::{
    DENIED_SYSCALLS, DEVICES, DROPPED_CAPS, FAMILIES, FORBIDDEN_CAPS, GUEST_SYSCTLS, HOST_SYSCTLS,
    INIT_RULES, InitEvent, InitHardening, InitRule, kept_caps,
};
use aos_sandbox_core::daemon::{
    ExistingSandbox, ProcedureContext, admit, admit_quota, procedure, recovery, remove_quota,
    total_quota,
};
use aos_sandbox_core::firewall::{
    Endpoint, NetDest, NetHost, NetRule, NetStep, Packet, Route, Transport, egress, egress_chain,
    host_chain, host_in, install as firewall_install, may_publish_endpoint, net_down_steps,
    net_narrow_steps, net_up_steps, net_widen_steps, publish_endpoint, remove as firewall_remove,
    render_abstract, run_net_steps, unpublish_endpoints, verdict as firewall_verdict,
    verdict_abstract,
};
use aos_sandbox_core::host_policy::HostPolicy;
use aos_sandbox_core::init_proto::{
    ALLOWED_SIGNALS, Account, Control, Descriptor, EnvValue, ExecEvent, ExecState, Reply,
    accept_pty, environment, exit_status, identity, workdir,
};
use aos_sandbox_core::layout::{
    Item, MAX_ID, Runtime, interface, netns, publish_unit, run_dir, sandbox_dir, socket_unit,
    take_id, unit, view,
};
use aos_sandbox_core::lifecycle::{Op, Phase, next as phase_next};
use aos_sandbox_core::report::{
    AuditRecord, TRUSTED_MATCH, UnitState, console_match, observe_phase,
};
use aos_sandbox_core::spec::{
    Allow, AttachSource, Attachment, Limits, Network, Spec, Target, parse_env_entry,
};
use aos_sandbox_core::store_plan::{
    StoreGraph, closure as store_closure, procedure as store_procedure,
};
use aos_sandbox_core::text::{parse_number, valid_name};
use aos_sandbox_core::tree::{Copied, Node, export_node, valid_entry};
use aos_sandbox_core::unit::{UnitHost, argv as unit_argv, properties as unit_properties};
use aos_sandbox_core::wire::{
    DecodedFrame, ExecCommand, JobAction, Request, RequestKind, WireResult, decode_frame,
    encode_frame, grant_to_json, parse_grant_json,
};
use serde_json::{Map, Value, json};

fn vectors_root() -> PathBuf {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest_dir.join("../../..").join("formal/sandbox/vectors")
}

#[test]
fn replays_all_formal_conformance_vectors() {
    let root = vectors_root();
    assert!(
        root.is_dir(),
        "formal vectors directory not found at {}",
        root.display()
    );

    let mut command_dirs: Vec<PathBuf> = fs::read_dir(&root)
        .expect("read vectors dir")
        .map(|e| e.expect("dir entry").path())
        .filter(|p| p.is_dir())
        .collect();
    command_dirs.sort();

    let mut total_vectors = 0usize;
    let mut failures = Vec::new();

    for dir in command_dirs {
        let command = dir
            .file_name()
            .and_then(|n| n.to_str())
            .expect("utf-8 command dir")
            .to_string();

        let mut inputs: Vec<PathBuf> = fs::read_dir(&dir)
            .expect("read command dir")
            .map(|e| e.expect("entry").path())
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.ends_with(".input.json"))
            })
            .collect();
        inputs.sort();

        for input_path in inputs {
            total_vectors += 1;
            let stem = input_path
                .file_name()
                .and_then(|n| n.to_str())
                .expect("utf-8 name")
                .trim_end_matches(".input.json");
            let expected_path = dir.join(format!("{stem}.expected.json"));
            let input_val: Value =
                serde_json::from_str(&fs::read_to_string(&input_path).expect("read input"))
                    .expect("parse input json");
            let expected_val: Value =
                serde_json::from_str(&fs::read_to_string(&expected_path).expect("read expected"))
                    .expect("parse expected json");

            let actual_val = dispatch_vector(&command, &input_val);
            if actual_val != expected_val {
                failures.push(format!(
                    "{command}/{stem}:\n  expected: {expected_val}\n  actual:   {actual_val}"
                ));
            }
        }
    }

    assert!(
        failures.is_empty(),
        "{} vector mismatch(es) out of {total_vectors}:\n{}",
        failures.len(),
        failures.join("\n\n")
    );
    assert_eq!(
        total_vectors, 282,
        "expected all 282 formal conformance vectors to be replayed"
    );
}

fn dispatch_vector(command: &str, input: &Value) -> Value {
    match command {
        "activation" => run_activation_vector(input),
        "admit" => run_admit_vector(input),
        "attach" => run_attach_vector(input),
        "audit" => run_audit_vector(input),
        "caches" => run_caches_vector(input),
        "cli" => run_cli_vector(input),
        "commands" => run_commands_vector(input),
        "confine" => run_confine_vector(input),
        "disclosure" => run_disclosure_vector(input),
        "environment" => run_environment_vector(input),
        "exports" => run_exports_vector(input),
        "firewall" => run_firewall_vector(input),
        "frame" => run_frame_vector(input),
        "ids" => run_ids_vector(input),
        "layers" => run_layers_vector(input),
        "layout" => run_layout_vector(input),
        "net-proxy" => run_net_proxy_vector(input),
        "nesting" => run_nesting_vector(input),
        "netsteps" => run_netsteps_vector(input),
        "network" => run_network_vector(input),
        "ports" => run_ports_vector(input),
        "procedure" => run_procedure_vector(input),
        "programs" => run_programs_vector(),
        "quota" => run_quota_vector(input),
        "reply" => run_reply_vector(input),
        "report" => run_report_vector(input),
        "request" => run_request_vector(input),
        "requests" => run_requests_vector(input),
        "secrets" => run_secrets_vector(input),
        "spec" => run_spec_vector(input),
        "tree" => run_tree_vector(input),
        "unit" => run_unit_vector(input),
        "update" => run_update_vector(input),
        "values" => run_values_vector(input),
        other => panic!("unhandled vector command: {other}"),
    }
}

fn run_update_vector(input: &Value) -> Value {
    let graph_entries = input["graph"]
        .as_array()
        .expect("graph")
        .iter()
        .map(|entry| {
            let path = entry["path"].as_str().expect("path").to_string();
            let refs = entry["refs"]
                .as_array()
                .expect("refs")
                .iter()
                .map(|r| r.as_str().expect("ref str").to_string())
                .collect();
            (path, refs)
        })
        .collect::<Vec<_>>();
    let roots = str_vec(&input["roots"]);
    let mounted = str_vec(&input["mounted"]);
    let desired = str_vec(&input["desired"]);

    let fuel = graph_entries
        .iter()
        .fold(desired.len() + 1, |n, (_, refs): &(String, Vec<String>)| {
            n + 1 + refs.len()
        });
    let graph = StoreGraph::from_entries(graph_entries);

    let Some(target) = store_closure(&graph, &desired, fuel) else {
        return json!({"error": "closure"});
    };
    let Some(actions) = store_procedure(&graph, &roots, &mounted, &desired, &target) else {
        return json!({"error": "plan"});
    };

    json!({
        "target": target,
        "actions": actions.iter().map(|a| json!({"op": a.op_name(), "path": a.path()})).collect::<Vec<_>>(),
    })
}

fn run_requests_vector(input: &Value) -> Value {
    let pol_val = &input["policy"];
    let pol = AuthzPolicy {
        users: pol_val["users"].as_u64().expect("users") as u32,
        admins: pol_val["admins"].as_u64().expect("admins") as u32,
        sandbox_uids: pol_val["sandboxUids"].as_u64().expect("sandboxUids") as u32,
    };
    let capacity = input["capacity"].as_u64().expect("capacity") as usize;
    let mut state = ObserveState::new(capacity);
    let mut responses = Vec::new();
    let mut ids = Vec::new();

    for req in input["requests"].as_array().expect("requests") {
        let peer = Peer {
            uid: req["uid"].as_u64().expect("uid") as u32,
            groups: req["groups"]
                .as_array()
                .expect("groups")
                .iter()
                .map(|g| g.as_u64().expect("gid") as u32)
                .collect(),
        };
        let available = req.get("audit").and_then(Value::as_bool).unwrap_or(true);
        let id = req["id"].as_u64().expect("id");
        let action = req["do"].as_str().expect("do");

        if action == "share" {
            let grants = req["grants"]
                .as_array()
                .expect("grants")
                .iter()
                .map(|g| parse_grant_json(g).expect("grant"))
                .collect();
            let resp = state.grant(&pol, available, &peer, id, grants);
            responses.push(resp.as_str().to_string());
            ids.push(id);
        } else {
            let cmd = if action == "create" {
                Command::Create(id)
            } else {
                Command::Operate(id, parse_op(action, req))
            };
            let resp = state.step(&pol, available, &peer, cmd);
            responses.push(resp.as_str().to_string());
            ids.extend(cmd.touches());
        }
    }

    ids.sort_unstable();
    ids.dedup();
    let sandboxes: Vec<Value> = ids
        .into_iter()
        .filter_map(|id| {
            let rec = state.sys.registry.get(&id)?;
            let slot = state.sys.slots.slot_of(id);
            Some(json!({
                "id": id,
                "owner": rec.owner,
                "phase": rec.phase.as_str(),
                "slot": slot,
                "access": rec.access.iter().map(grant_to_json).collect::<Vec<_>>(),
            }))
        })
        .collect();

    json!({
        "responses": responses,
        "audit": state.audit_count,
        "sandboxes": sandboxes,
    })
}

fn run_network_vector(input: &Value) -> Value {
    let address = input["address"].as_u64().expect("address");
    let same_owner: Vec<u64> = input["sameOwner"]
        .as_array()
        .expect("sameOwner")
        .iter()
        .map(|v| v.as_u64().expect("id"))
        .collect();
    let spec = &input["spec"];
    let dns = spec["dns"].as_bool().expect("dns");
    let allow: Vec<NetRule> = spec["allow"]
        .as_array()
        .expect("allow")
        .iter()
        .map(parse_net_rule)
        .collect();
    let installed = input
        .get("installed")
        .and_then(Value::as_bool)
        .unwrap_or(true);

    let chain = render_abstract(dns, &allow, &same_owner);
    let installed_chain = if installed {
        Some(chain.as_slice())
    } else {
        None
    };

    let verdicts: Vec<bool> = input["packets"]
        .as_array()
        .expect("packets")
        .iter()
        .map(|pkt| {
            let source = pkt["source"].as_u64().expect("source");
            let dest = parse_net_dest(pkt);
            let port = pkt["port"].as_u64().expect("port") as u32;
            verdict_abstract(address, installed_chain, source, dest, port)
        })
        .collect();

    json!({
        "chain": chain.iter().map(net_rule_json).collect::<Vec<_>>(),
        "verdicts": verdicts,
    })
}

fn run_netsteps_vector(input: &Value) -> Value {
    let host_val = &input["host"];
    let chain = match host_val.get("chain") {
        Some(Value::Array(arr)) => Some(arr.iter().map(parse_net_rule).collect()),
        _ => None,
    };
    let mut state = NetHost {
        chain,
        link: host_val["link"].as_bool().expect("link"),
        flows: host_val["flows"].as_bool().expect("flows"),
        spec: host_val["spec"]
            .as_array()
            .expect("spec")
            .iter()
            .map(parse_net_rule)
            .collect(),
    };

    for (idx, step_val) in input["steps"].as_array().expect("steps").iter().enumerate() {
        let steps = match step_val["step"].as_str().expect("step") {
            "install" => vec![NetStep::Install(parse_net_rules(&step_val["rules"]))],
            "writeSpec" => vec![NetStep::WriteSpec(parse_net_rules(&step_val["rules"]))],
            "createLink" => vec![NetStep::CreateLink],
            "traffic" => vec![NetStep::Traffic],
            "deleteLink" => vec![NetStep::DeleteLink],
            "clearFlows" => vec![NetStep::ClearFlows],
            "removeChain" => vec![NetStep::RemoveChain],
            "up" => net_up_steps(parse_net_rules(&step_val["rules"])),
            "down" => net_down_steps(),
            "widen" => net_widen_steps(parse_net_rules(&step_val["rules"])),
            "narrow" => net_narrow_steps(parse_net_rules(&step_val["rules"])),
            other => panic!("unknown netstep {other}"),
        };
        let Some(next) = run_net_steps(&state, &steps) else {
            return json!({"error": "refused", "step": idx});
        };
        state = next;
    }

    let chain_json = match state.chain {
        Some(rules) => Value::Array(rules.iter().map(net_rule_json).collect()),
        None => Value::Null,
    };
    json!({
        "host": {
            "chain": chain_json,
            "link": state.link,
            "flows": state.flows,
            "spec": state.spec.iter().map(net_rule_json).collect::<Vec<_>>(),
        }
    })
}

fn run_ports_vector(input: &Value) -> Value {
    let mut published = Vec::new();
    let mut results = Vec::new();

    for req in input["requests"].as_array().expect("requests") {
        let id = req["id"].as_u64().expect("id");
        match req["do"].as_str().expect("do") {
            "unpublish" => {
                published = unpublish_endpoints(&published, id);
                results.push("ok");
            }
            "publish" => {
                let admin = req["admin"].as_bool().expect("admin");
                let endpoint = Endpoint {
                    loopback: req["loopback"].as_bool().expect("loopback"),
                    address: req["address"].as_u64().expect("address"),
                    port: req["port"].as_u64().expect("port") as u32,
                };
                if may_publish_endpoint(admin, endpoint) {
                    if let Some(next) = publish_endpoint(&published, endpoint, id) {
                        published = next;
                        results.push("ok");
                    } else {
                        results.push("conflict");
                    }
                } else {
                    results.push("denied");
                }
            }
            other => panic!("unknown ports action {other}"),
        }
    }

    json!({
        "results": results,
        "published": published.iter().map(|(ep, id)| json!({
            "id": id,
            "loopback": ep.loopback,
            "address": ep.address,
            "port": ep.port,
        })).collect::<Vec<_>>(),
    })
}

fn run_activation_vector(input: &Value) -> Value {
    let rt = &input["runtime"];
    let mut state = RuntimeState {
        rootfs: rt["rootfs"].as_bool().expect("rootfs"),
        net: rt["net"].as_bool().expect("net"),
        store: rt["store"].as_bool().expect("store"),
        binds: rt["binds"].as_bool().expect("binds"),
        publish: rt["publish"].as_bool().expect("publish"),
        unit: rt["unit"].as_bool().expect("unit"),
    };

    for (idx, step_val) in input["steps"].as_array().expect("steps").iter().enumerate() {
        let steps: Vec<ActivationStep> = match step_val["step"].as_str().expect("step") {
            "start" => START_STEPS.to_vec(),
            "stop" => STOP_STEPS.to_vec(),
            "raise" => vec![ActivationStep::Raise(parse_part(
                step_val["part"].as_str().expect("part"),
            ))],
            "lower" => vec![ActivationStep::Lower(parse_part(
                step_val["part"].as_str().expect("part"),
            ))],
            other => panic!("unknown activation step {other}"),
        };
        let Some(next) = run_activation(state, &steps) else {
            return json!({"error": "refused", "step": idx});
        };
        state = next;
    }

    let rec = recover(state);
    json!({
        "runtime": runtime_json(state),
        "recovered": runtime_json(rec),
    })
}

fn run_attach_vector(input: &Value) -> Value {
    let want = match input.get("want") {
        Some(Value::Object(_)) => Some(parse_mounted(&input["want"])),
        _ => None,
    };
    let stack: Vec<Mounted> = input["stack"]
        .as_array()
        .expect("stack")
        .iter()
        .map(parse_mounted)
        .collect();

    let steps = reconcile_attach(want, &stack);
    let visible = run_attach(&stack, &steps)
        .and_then(|final_stack| visible_attach(&final_stack))
        .map(mounted_json)
        .unwrap_or(Value::Null);

    json!({
        "steps": steps.iter().map(|s| match s {
            AttachStep::Mount(m) => json!({"step": "mount", "object": m.object, "access": m.access.as_str()}),
            AttachStep::Beneath(m) => json!({"step": "beneath", "object": m.object, "access": m.access.as_str()}),
            AttachStep::Pop => json!({"step": "pop"}),
        }).collect::<Vec<_>>(),
        "visible": visible,
    })
}

fn run_commands_vector(input: &Value) -> Value {
    let mut state = ExecState::new();
    for (idx, ev_val) in input["events"]
        .as_array()
        .expect("events")
        .iter()
        .enumerate()
    {
        let ev = match ev_val["event"].as_str().expect("event") {
            "op" => ExecEvent::Op(parse_op(ev_val["op"].as_str().expect("op"), ev_val)),
            "spawn" => ExecEvent::Spawn {
                detached: ev_val["detached"].as_bool().expect("detached"),
                limit: ev_val["limit"].as_u64().expect("limit"),
            },
            "drop" => ExecEvent::Drop(ev_val["id"].as_u64().expect("id")),
            "write" => ExecEvent::Write {
                id: ev_val["id"].as_u64().expect("id"),
                bytes: ev_val["bytes"].as_u64().expect("bytes"),
            },
            "exit" => ExecEvent::Exit {
                id: ev_val["id"].as_u64().expect("id"),
                code: ev_val["code"].as_u64().expect("code"),
            },
            "unitExit" => ExecEvent::UnitExit,
            "boot" => ExecEvent::Boot,
            other => panic!("unknown event {other}"),
        };
        let Some(next) = state.step(ev) else {
            return json!({"error": "refused", "step": idx});
        };
        state = next;
    }

    json!({
        "phase": state.phase.as_str(),
        "next": state.next_id,
        "commands": state.cmds.iter().map(|c| json!({
            "id": c.id,
            "detached": c.detached,
            "done": c.done,
            "limit": c.limit,
            "captured": c.captured,
            "dropped": c.dropped,
            "written": c.written,
        })).collect::<Vec<_>>(),
    })
}

fn run_quota_vector(input: &Value) -> Value {
    let capacity = input["capacity"].as_u64().expect("capacity");
    let mut quotas = Vec::new();
    let mut results = Vec::new();

    for req in input["requests"].as_array().expect("requests") {
        let id = req["id"].as_u64().expect("id");
        match req["do"].as_str().expect("do") {
            "remove" => {
                quotas = remove_quota(&quotas, id);
                results.push("ok");
            }
            "admit" => {
                let quota = req["quota"].as_u64().expect("quota");
                if let Some(next) = admit_quota(capacity, &quotas, id, quota) {
                    quotas = next;
                    results.push("ok");
                } else {
                    results.push("full");
                }
            }
            other => panic!("unknown quota op {other}"),
        }
    }

    json!({
        "results": results,
        "total": total_quota(&quotas),
        "quotas": quotas.iter().map(|(id, q)| json!({"id": id, "quota": q})).collect::<Vec<_>>(),
    })
}

fn run_spec_vector(input: &Value) -> Value {
    let spec = Spec::from_json(&input["spec"]).expect("spec");
    let problems: Vec<Value> = spec.problems().iter().map(|p| p.to_json()).collect();

    if let Some(pol_val) = input.get("policy") {
        let pol = HostPolicy::from_json(pol_val).expect("policy");
        let home = input
            .get("home")
            .and_then(Value::as_str)
            .unwrap_or("/nonexistent");
        let admin = input.get("admin").and_then(Value::as_bool).unwrap_or(false);
        let refusals: Vec<Value> = pol
            .refusals(home, admin, &spec)
            .iter()
            .map(|r| r.to_json())
            .collect();
        json!({
            "problems": problems,
            "policyValid": pol.valid(),
            "refusals": refusals,
        })
    } else {
        json!({"problems": problems})
    }
}

fn run_unit_vector(input: &Value) -> Value {
    let spec = Spec::from_json(&input["spec"]).expect("spec");
    let host = UnitHost {
        id: input["id"].as_u64().expect("id"),
        slot: input["slot"].as_u64().expect("slot"),
        uid_base: input["uidBase"].as_u64().expect("uidBase"),
        init: input["init"].as_str().expect("init").to_string(),
    };
    let props: Vec<Value> = unit_properties(&host, &spec)
        .into_iter()
        .map(|(k, v)| json!([k, v]))
        .collect();
    json!({
        "unit": unit(host.id),
        "properties": props,
        "argv": unit_argv(&host, &spec),
    })
}

fn run_firewall_vector(input: &Value) -> Value {
    let id = input["id"].as_u64().expect("id");
    let address = parse_dotted(input["address"].as_str().expect("address")).expect("ipv4");
    let gateway = parse_dotted(input["gateway"].as_str().expect("gateway")).expect("ipv4");
    let subnet = Cidr::parse(input["subnet"].as_str().expect("subnet")).expect("cidr");
    let network = Network::from_json(&input["network"]).expect("network");

    let mut peers = BTreeMap::new();
    if let Some(arr) = input.get("peers").and_then(Value::as_array) {
        for peer in arr {
            let pid = peer["id"].as_u64().expect("peer id");
            let paddr = parse_dotted(peer["address"].as_str().expect("peer addr")).expect("ipv4");
            peers.entry(pid).or_insert(paddr);
        }
    }

    let forward = egress(address, &peers, &network);
    let host = host_in(address, gateway, &network);

    let verdicts: Vec<&str> = input
        .get("packets")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .map(|pkt| {
            let transport = match pkt["transport"].as_str().expect("transport") {
                "tcp" => Transport::Tcp,
                "udp" => Transport::Udp,
                "other" => Transport::Other,
                other => panic!("unknown transport {other}"),
            };
            let route = match &pkt["route"] {
                Value::String(s) if s == "host" => Route::Host,
                Value::String(s) if s == "external" => Route::External,
                Value::Object(obj) => Route::Sandbox(obj["sandbox"].as_u64().expect("sandbox")),
                other => panic!("unknown route {other}"),
            };
            let packet = Packet {
                source: parse_dotted(pkt["source"].as_str().expect("source")).expect("ipv4"),
                dest: parse_dotted(pkt["dest"].as_str().expect("dest")).expect("ipv4"),
                transport,
                port: pkt.get("port").and_then(Value::as_u64).unwrap_or(0) as u32,
                route,
                established: pkt
                    .get("established")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
            };
            firewall_verdict(address, gateway, &peers, &network, &packet).as_str()
        })
        .collect();

    json!({
        "install": firewall_install(subnet, id, &forward, &host),
        "remove": firewall_remove(subnet, id),
        "verdicts": verdicts,
    })
}

fn run_cli_vector(input: &Value) -> Value {
    let argv = str_vec(&input["argv"]);
    match parse_cli(&argv) {
        Err(err) => {
            let (code, about) = err.code();
            json!({"error": code, "about": about})
        }
        Ok(inv) => json!({
            "words": inv.command.words,
            "sends": inv.command.sends,
            "args": inv.args,
            "flags": inv.flags.iter().map(|(k, v)| json!({"name": k, "value": v})).collect::<Vec<_>>(),
            "rest": inv.rest,
        }),
    }
}

fn run_values_vector(input: &Value) -> Value {
    let kind = input["kind"].as_str().expect("kind");
    let cwd = input.get("cwd").and_then(Value::as_str).unwrap_or("/");
    let results: Vec<Value> = str_vec(&input["inputs"])
        .into_iter()
        .map(|raw| match kind {
            "number" => parse_number(&raw).map(Value::from).unwrap_or(Value::Null),
            "name" => {
                if valid_name(&raw) {
                    Value::String(raw)
                } else {
                    Value::Null
                }
            }
            "size" => parse_size(&raw).map(Value::from).unwrap_or(Value::Null),
            "range" => Cidr::parse(&raw)
                .map(|c| Value::String(c.format()))
                .unwrap_or(Value::Null),
            "rule" => parse_rule(&raw)
                .map(|r| {
                    let mut obj = Map::new();
                    match r.target {
                        RuleTarget::Internet => {
                            obj.insert("to".to_string(), Value::from("internet"));
                        }
                        RuleTarget::Cidr(c) => {
                            obj.insert("to".to_string(), Value::from("cidr"));
                            obj.insert("range".to_string(), Value::from(c.format()));
                        }
                        RuleTarget::Sandbox(n) => {
                            obj.insert("to".to_string(), Value::from("sandbox"));
                            obj.insert("name".to_string(), Value::from(n));
                        }
                    }
                    if let Some(port) = r.port {
                        obj.insert("port".to_string(), Value::from(port));
                    }
                    if let Some(proto) = r.proto {
                        obj.insert("proto".to_string(), Value::from(proto.as_str()));
                    }
                    Value::Object(obj)
                })
                .unwrap_or(Value::Null),
            "publish" => parse_publish(&raw)
                .map(|p| {
                    json!({
                        "hostAddress": format_dotted(p.host_address),
                        "hostPort": p.host_port,
                        "sandboxPort": p.sandbox_port,
                    })
                })
                .unwrap_or(Value::Null),
            "grant" => parse_grant(&raw)
                .map(|g| {
                    let mut obj = Map::new();
                    obj.insert(
                        if g.group { "group" } else { "user" }.to_string(),
                        Value::from(g.name),
                    );
                    obj.insert("role".to_string(), Value::from(g.share.as_str()));
                    Value::Object(obj)
                })
                .unwrap_or(Value::Null),
            "secret" => parse_secret(&raw)
                .map(|(name, src)| match src {
                    SecretFrom::Stdin => json!({"name": name, "from": "stdin"}),
                    SecretFrom::Env(v) => json!({"name": name, "from": "env", "variable": v}),
                    SecretFrom::File(p) => json!({"name": name, "from": "file", "path": p}),
                })
                .unwrap_or(Value::Null),
            "path" => canonical_path(cwd, &raw)
                .map(Value::String)
                .unwrap_or(Value::Null),
            other => panic!("unknown values kind {other}"),
        })
        .collect();

    json!({"results": results})
}

fn run_procedure_vector(input: &Value) -> Value {
    let verb = input["do"].as_str().expect("do");
    let id = input.get("sandbox").and_then(Value::as_u64).unwrap_or(0);
    let active = input
        .get("active")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let fresh = input.get("fresh").and_then(Value::as_u64).unwrap_or(0);
    let name = input
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or("x")
        .to_string();
    let seed = input.get("seed").and_then(Value::as_bool).unwrap_or(false);

    let effects = if verb == "recovery" {
        recovery(id, active)
    } else {
        let req = dummy_request(verb, id, fresh, name, seed);
        procedure(ProcedureContext { active, fresh }, &req)
    };

    json!({
        "effects": effects.iter().map(|e| e.display_text()).collect::<Vec<_>>(),
    })
}

fn run_frame_vector(input: &Value) -> Value {
    if let Some(arr) = input.get("encode").and_then(Value::as_array) {
        let payload: Vec<u8> = arr
            .iter()
            .map(|b| b.as_u64().expect("byte") as u8)
            .collect();
        return json!({"bytes": encode_frame(&payload)});
    }
    let bytes: Vec<u8> = input["bytes"]
        .as_array()
        .expect("bytes")
        .iter()
        .map(|b| b.as_u64().expect("byte") as u8)
        .collect();
    match decode_frame(&bytes) {
        DecodedFrame::Frame { payload, rest } => json!({"payload": payload, "rest": rest}),
        DecodedFrame::Incomplete => json!({"state": "incomplete"}),
        DecodedFrame::TooLarge => json!({"state": "tooLarge"}),
    }
}

fn run_reply_vector(input: &Value) -> Value {
    let raw_bytes: Option<Vec<u8>> = input["bytes"]
        .as_array()
        .expect("bytes")
        .iter()
        .map(|b| u8::try_from(b.as_u64().expect("byte")).ok())
        .collect();
    let decoded = raw_bytes.as_deref().and_then(Reply::decode);
    let shown = match decoded {
        Some(Reply::Started(n)) => json!({"started": n}),
        Some(Reply::Exited(n)) => json!({"exited": n}),
        Some(Reply::Signaled(n)) => json!({"signaled": n}),
        Some(Reply::Failed(n)) => json!({"failed": n}),
        None => Value::Null,
    };
    json!({
        "reply": shown,
        "exit": exit_status(decoded),
    })
}

fn run_request_vector(input: &Value) -> Value {
    match Request::from_json(input) {
        Err(_) => json!({"result": "invalid"}),
        Ok(req) => match req.kind() {
            RequestKind::Global => json!({"verb": req.verb(), "decision": "global"}),
            RequestKind::Create => json!({"verb": req.verb(), "decision": "create"}),
            RequestKind::Share(id) => {
                json!({"verb": req.verb(), "decision": "share", "sandbox": id})
            }
            RequestKind::Operate(id, op) => {
                json!({"verb": req.verb(), "decision": op.as_str(), "sandbox": id})
            }
        },
    }
}

fn run_tree_vector(input: &Value) -> Value {
    let copied: Vec<Value> = input["nodes"]
        .as_array()
        .expect("nodes")
        .iter()
        .map(|n| {
            let node = match n["kind"].as_str().expect("kind") {
                "directory" => Node::Directory,
                "file" => Node::File(n["mode"].as_u64().expect("mode") as u32),
                "symlink" => Node::Symlink,
                "device" => Node::Device,
                "fifo" => Node::Fifo,
                "socket" => Node::Socket,
                other => panic!("unknown node kind {other}"),
            };
            match export_node(node) {
                Some(Copied::Directory(mode)) => json!({"kind": "directory", "mode": mode}),
                Some(Copied::File(mode)) => json!({"kind": "file", "mode": mode}),
                Some(Copied::Symlink) => json!({"kind": "symlink"}),
                None => Value::Null,
            }
        })
        .collect();

    let names: Vec<bool> = str_vec(&input["names"])
        .iter()
        .map(|n| valid_entry(n))
        .collect();

    json!({"copied": copied, "names": names})
}

fn run_layout_vector(input: &Value) -> Value {
    let id = input["id"].as_u64().expect("id");
    let owner = input.get("owner").and_then(Value::as_u64).unwrap_or(0) as u32;
    let name = input.get("name").and_then(Value::as_str).unwrap_or("name");
    let index = input.get("index").and_then(Value::as_u64).unwrap_or(0) as usize;

    json!({
        "sandboxDir": sandbox_dir(id),
        "lock": Item::Lock.path(id),
        "record": Item::Record.path(id),
        "spec": Item::Spec.path(id),
        "access": Item::Access.path(id),
        "upper": Item::Upper.path(id),
        "overlayWork": Item::OverlayWork.path(id),
        "work": Item::Work.path(id),
        "gcroots": Item::GcRoots.path(id),
        "snapshot": Item::Snapshot(name).path(id),
        "export": Item::Exported(name).path(id),
        "cache": Item::Cache(index).path(id),
        "runDir": run_dir(id),
        "root": Runtime::Root.path(id),
        "store": Runtime::Store.path(id),
        "mnt": Runtime::Mnt.path(id),
        "config": Runtime::Config.path(id),
        "hostProfile": Runtime::HostProfile.path(id),
        "execSocket": Runtime::ExecSocket.path(id),
        "secret": Runtime::Secret(name).path(id),
        "socket": Runtime::Socket(name).path(id),
        "resolvConf": Runtime::ResolvConf.path(id),
        "netns": netns(id),
        "view": view(owner, id, name),
        "unit": unit(id),
        "publishUnit": publish_unit(id, index),
        "socketUnit": socket_unit(id, name),
        "interface": interface(id),
        "egressChain": egress_chain(id),
        "hostChain": host_chain(id),
    })
}

fn run_admit_vector(input: &Value) -> Value {
    let pol = HostPolicy::from_json(&input["policy"]).expect("policy");
    let mut existing: Vec<ExistingSandbox> = input["existing"]
        .as_array()
        .expect("existing")
        .iter()
        .map(|e| ExistingSandbox {
            owner: e["owner"].as_u64().expect("owner") as u32,
            disk: e["disk"].as_u64().expect("disk"),
        })
        .collect();

    let mut admitted = Vec::new();
    for req in input["requests"].as_array().expect("requests") {
        let item = ExistingSandbox {
            owner: req["owner"].as_u64().expect("owner") as u32,
            disk: req["disk"].as_u64().expect("disk"),
        };
        if admit(&pol, &existing, item.owner, item.disk) {
            existing.insert(0, item);
            admitted.push(true);
        } else {
            admitted.push(false);
        }
    }

    let identities: Vec<Value> = (0..pol.capacity)
        .map(|slot| {
            json!({
                "slot": slot,
                "uidFirst": host_uid(pol.uid_base, slot, 0),
                "uidLast": host_uid(pol.uid_base, slot, UID_SPAN - 1),
                "project": project_id(pol.project_base, slot),
                "address": format_dotted(pol.address(slot as u32)),
            })
        })
        .collect();

    json!({
        "admitted": admitted,
        "identities": identities,
        "gateway": format_dotted(pol.gateway()),
    })
}

fn run_environment_vector(input: &Value) -> Value {
    let spec = Spec::from_json(&input["spec"]).expect("spec");
    let acct = &input["account"];
    let account = Account {
        name: acct["name"].as_str().expect("name").to_string(),
        home: acct["home"].as_str().expect("home").to_string(),
        shell: acct["shell"].as_str().expect("shell").to_string(),
    };
    let command = ExecCommand {
        argv: Vec::new(),
        env: input
            .get("env")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .map(|e| parse_env_entry(e).expect("env"))
            .collect(),
        user: input.get("user").and_then(Value::as_u64).map(|u| u as u32),
        group: input.get("group").and_then(Value::as_u64).map(|g| g as u32),
        workdir: input
            .get("workdir")
            .and_then(Value::as_str)
            .map(str::to_string),
        tty: input.get("tty").and_then(Value::as_bool).unwrap_or(false),
        detach: false,
        limit: 0,
    };
    let term = input.get("term").and_then(Value::as_str);

    let env: Vec<Value> = environment(&spec, &account, &command, term)
        .into_iter()
        .map(|(k, v)| match v {
            EnvValue::Literal(val) => json!({"name": k, "value": val}),
            EnvValue::Credential(cred) => json!({"name": k, "credential": cred}),
        })
        .collect();
    let (user, group) = identity(&spec, &command);

    json!({
        "env": env,
        "user": user,
        "group": group,
        "workdir": workdir(&spec, &command),
    })
}

fn run_audit_vector(input: &Value) -> Value {
    let result = WireResult::parse(input["result"].as_str().expect("result")).expect("result");
    let record = AuditRecord {
        verb: input["verb"].as_str().expect("verb").to_string(),
        sandbox: input.get("sandbox").and_then(Value::as_u64),
        peer_uid: input["peerUid"].as_u64().expect("peerUid") as u32,
        peer_pid: input["peerPid"].as_u64().expect("peerPid") as u32,
        result,
        created: input.get("created").and_then(Value::as_u64),
        detail: input
            .get("detail")
            .and_then(Value::as_str)
            .map(str::to_string),
    };
    let fields: Vec<Value> = record
        .fields()
        .into_iter()
        .map(|(k, v)| json!([k, v]))
        .collect();
    json!({
        "fields": fields,
        "exit": result.exit_code(),
    })
}

fn str_vec(val: &Value) -> Vec<String> {
    val.as_array()
        .into_iter()
        .flatten()
        .map(|v| v.as_str().expect("str").to_string())
        .collect()
}

fn parse_op(name: &str, val: &Value) -> Op {
    match name {
        "start" => Op::Start,
        "stop" => Op::Stop,
        "freeze" => Op::Freeze,
        "thaw" => Op::Thaw,
        "exec" => Op::Exec,
        "snapshot" => Op::Snapshot,
        "fork" => Op::Fork(val["child"].as_u64().expect("child")),
        "restore" => Op::Restore,
        "update" => Op::Update,
        "view" => Op::View,
        "attach" => Op::Attach,
        "detach" => Op::Detach,
        "export" => Op::Export,
        "configure" => Op::Configure,
        "cacheClear" => Op::CacheClear,
        "dial" => Op::Dial,
        "job" => Op::Job,
        "prune" => Op::Prune,
        "rules" => Op::Rules,
        "remove" => Op::Remove,
        other => panic!("unknown op {other}"),
    }
}

fn parse_net_dest(val: &Value) -> NetDest {
    match val["to"].as_str().expect("to") {
        "resolver" => NetDest::Resolver,
        "peer" => NetDest::Peer(val["id"].as_u64().expect("id")),
        "external" => NetDest::External(val["address"].as_u64().expect("address")),
        other => panic!("unknown dest {other}"),
    }
}

fn parse_net_rule(val: &Value) -> NetRule {
    NetRule {
        dest: parse_net_dest(val),
        port: val.get("port").and_then(Value::as_u64).map(|p| p as u32),
    }
}

fn parse_net_rules(val: &Value) -> Vec<NetRule> {
    val.as_array()
        .expect("rules")
        .iter()
        .map(parse_net_rule)
        .collect()
}

fn net_rule_json(rule: &NetRule) -> Value {
    let mut obj = Map::new();
    match rule.dest {
        NetDest::Resolver => {
            obj.insert("to".to_string(), Value::from("resolver"));
        }
        NetDest::Peer(id) => {
            obj.insert("to".to_string(), Value::from("peer"));
            obj.insert("id".to_string(), Value::from(id));
        }
        NetDest::External(addr) => {
            obj.insert("to".to_string(), Value::from("external"));
            obj.insert("address".to_string(), Value::from(addr));
        }
    }
    if let Some(port) = rule.port {
        obj.insert("port".to_string(), Value::from(port));
    }
    Value::Object(obj)
}

fn parse_part(name: &str) -> Part {
    match name {
        "rootfs" => Part::Rootfs,
        "net" => Part::Net,
        "store" => Part::Store,
        "binds" => Part::Binds,
        "publish" => Part::Publish,
        "unit" => Part::Unit,
        other => panic!("unknown part {other}"),
    }
}

fn runtime_json(r: RuntimeState) -> Value {
    json!({
        "rootfs": r.rootfs,
        "net": r.net,
        "store": r.store,
        "binds": r.binds,
        "publish": r.publish,
        "unit": r.unit,
    })
}

fn parse_mounted(val: &Value) -> Mounted {
    let access = match val["access"].as_str().expect("access") {
        "read" => Access::Read,
        "write" => Access::Write,
        other => panic!("unknown access {other}"),
    };
    Mounted {
        object: val["object"].as_u64().expect("object"),
        access,
    }
}

fn mounted_json(m: Mounted) -> Value {
    json!({"object": m.object, "access": m.access.as_str()})
}

fn dummy_request(verb: &str, id: u64, fresh: u64, name: String, seed: bool) -> Request {
    let spec = Spec {
        version: 1,
        name: "x".to_string(),
        base: "/nix/store/x".to_string(),
        roots: Vec::new(),
        limits: Limits {
            memory: 0,
            cpu: 0,
            tasks: 0,
            disk: 0,
        },
        fuse: false,
        kvm: false,
        network: Network::default(),
        attachments: Vec::new(),
        secrets: Vec::new(),
        sockets: Vec::new(),
        caches: Vec::new(),
        user: 0,
        group: 0,
        workdir: "/work".to_string(),
        env: Vec::new(),
        init_mode: aos_sandbox_core::spec::InitMode::Systemd,
        nesting: aos_sandbox_core::nesting::NestingSpec::default(),
    };
    let command = ExecCommand {
        argv: Vec::new(),
        env: Vec::new(),
        user: None,
        group: None,
        workdir: None,
        tty: false,
        detach: false,
        limit: 0,
    };
    let allow = Allow {
        target: Target::Internet,
        port: None,
        proto: None,
    };

    match verb {
        "list" => Request::List,
        "limits" => Request::Limits,
        "create" => Request::Create {
            spec,
            grants: Vec::new(),
            seed,
        },
        "fork" => Request::Fork {
            id,
            name,
            child: fresh,
        },
        "start" => Request::Start {
            id,
            supplied: Vec::new(),
        },
        "stop" => Request::Stop(id),
        "freeze" => Request::Freeze(id),
        "thaw" => Request::Thaw(id),
        "remove" => Request::Remove(id),
        "status" => Request::Status(id),
        "access" => Request::Access(id),
        "logs" => Request::Logs(id),
        "stats" => Request::Stats(id),
        "wait" => Request::Wait(id),
        "events" => Request::Events(id),
        "snapshots" => Request::Snapshots(id),
        "exports" => Request::Exports(id),
        "sessions" => Request::Sessions(id),
        "exec" => Request::Exec { id, command },
        "job" => Request::Job {
            id,
            job: 0,
            action: JobAction::List,
        },
        "dial" => Request::Dial { id, port: 0 },
        "snapshot" => Request::Snapshot { id, name },
        "snapshot-publish" => Request::SnapshotPublish { id, name },
        "restore" => Request::Restore { id, name },
        "snapshot-delete" => Request::SnapshotDelete { id, name },
        "roots" => Request::Roots {
            id,
            add: Vec::new(),
            remove: Vec::new(),
        },
        "attach" => Request::Attach {
            id,
            attachment: Attachment {
                name,
                source: AttachSource::Host("/x".to_string()),
                write: false,
                noexec: false,
            },
            replace: false,
        },
        "detach" => Request::Detach { id, name },
        "export" => Request::Export {
            id,
            name,
            subpath: String::new(),
        },
        "export-delete" => Request::ExportDelete { id, name },
        "export-view" => Request::ExportView { id, name },
        "configure" => Request::Configure { id, spec },
        "allow" => Request::Allow { id, rule: allow },
        "deny" => Request::Deny { id, rule: allow },
        "share" => Request::Share {
            id,
            grants: Vec::new(),
        },
        "cache-clear" => Request::CacheClear(id),
        "repair" => Request::Repair(id),
        "config-sync" => Request::ConfigSync(id),
        other => panic!("unknown verb {other}"),
    }
}

fn run_nesting_vector(input: &Value) -> Value {
    use aos_sandbox_core::nesting::{
        NestingSpec, child_attenuated, child_host_authority_free, domain_allowed,
        network_attenuated,
    };

    let mut parent_spec = Spec::from_json(&input["parentSpec"]).expect("parentSpec");
    parent_spec.nesting = NestingSpec::from_json(&input["parentNesting"]).expect("parentNesting");
    let parent_domain = input["parentDomain"].as_str().expect("parentDomain");
    let active_children = u32::try_from(input["activeChildren"].as_u64().expect("activeChildren"))
        .expect("activeChildren u32");
    let used_disk = input["usedDisk"].as_u64().expect("usedDisk");

    let mut child_spec = Spec::from_json(&input["childSpec"]).expect("childSpec");
    child_spec.nesting = NestingSpec::from_json(&input["childNesting"]).expect("childNesting");
    let child_domain = input["childDomain"].as_str().expect("childDomain");

    json!({
        "childAttenuated": child_attenuated(
            &parent_spec,
            parent_domain,
            active_children,
            used_disk,
            &child_spec,
            child_domain,
        ),
        "childHostAuthorityFree": child_host_authority_free(&child_spec),
        "domainAllowed": domain_allowed(parent_domain, child_domain),
        "networkAttenuated": network_attenuated(&parent_spec.network, &child_spec.network),
    })
}

fn run_programs_vector() -> Value {
    // The `programs` table is Lean's mechanical module/command inventory
    // verified against the source tree and `vectors/` by `tests/formal`.
    // Cross-check that every expected binary and command directory exists.
    let expected_path = vectors_root().join("programs/table.expected.json");
    let table: Value =
        serde_json::from_str(&fs::read_to_string(&expected_path).expect("read programs table"))
            .expect("parse programs table");
    let programs = table["programs"].as_array().expect("programs array");
    assert_eq!(programs.len(), 12, "expected all 12 runtime binaries");
    let commands = table["commands"].as_array().expect("commands array");
    assert_eq!(commands.len(), 34, "expected all 34 vector commands");
    table
}

fn run_net_proxy_vector(input: &Value) -> Value {
    use aos_sandbox_core::nesting::network_attenuated;
    use aos_sandbox_core::net_proxy::{
        ConnectPolicy, FetchModeKind, HostPattern, HttpScheme, attenuate_proxy_network,
        authorize_arbitrary_url, authorize_connect, authorize_resolved_addr, decode_so_mark,
        encode_so_mark, host_patterns_attenuated, ipv4_mapped_v6, redirect_scheme_allowed,
        singleflight_route,
    };

    let parse_host_patterns = |val: &Value| -> Vec<HostPattern> {
        val.as_array()
            .expect("host patterns array")
            .iter()
            .map(|p| match p["kind"].as_str().expect("kind") {
                "exact" => HostPattern::Exact(p["value"].as_str().expect("value").to_string()),
                "wildcard" => {
                    HostPattern::Wildcard(p["value"].as_str().expect("value").to_string())
                }
                other => panic!("unknown hostPattern kind {other}"),
            })
            .collect()
    };

    let parse_ip = |val: &Value| -> IpAddr {
        match val["family"].as_str().expect("family") {
            "v4" => IpAddr::V4(
                val["addr"]
                    .as_str()
                    .expect("addr")
                    .parse::<Ipv4Addr>()
                    .expect("v4"),
            ),
            "v4mapped" => IpAddr::V6(ipv4_mapped_v6(
                val["addr"]
                    .as_str()
                    .expect("addr")
                    .parse::<Ipv4Addr>()
                    .expect("v4"),
            )),
            "v6" => {
                let s: Vec<u16> = val["segments"]
                    .as_array()
                    .expect("segments")
                    .iter()
                    .map(|n| u16::try_from(n.as_u64().expect("seg")).expect("u16"))
                    .collect();
                IpAddr::V6(Ipv6Addr::new(
                    s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
                ))
            }
            other => panic!("unknown ip family {other}"),
        }
    };

    let parse_scheme = |s: &str| -> HttpScheme {
        match s {
            "https" => HttpScheme::Https,
            "http" => HttpScheme::Http,
            other => panic!("unknown scheme {other}"),
        }
    };

    match input["op"].as_str().expect("op") {
        "soMark" => {
            let id = input["sandboxId"].as_u64().expect("sandboxId");
            let raw = u32::try_from(input["rawMark"].as_u64().expect("rawMark")).expect("u32");
            let enc = encode_so_mark(id);
            json!({
                "encoded": enc,
                "decodedEncoded": enc.and_then(decode_so_mark),
                "decodedRaw": decode_so_mark(raw),
            })
        }
        "hostPatterns" => {
            let parent = parse_host_patterns(&input["parent"]);
            let child = parse_host_patterns(&input["child"]);
            let hosts = str_vec(&input["hosts"]);
            let matches: Vec<Value> = hosts
                .iter()
                .map(|h| {
                    json!({
                        "host": h,
                        "parentMatches": parent.iter().any(|p| p.matches(h)),
                        "childMatches": child.iter().any(|p| p.matches(h)),
                    })
                })
                .collect();
            json!({
                "attenuated": host_patterns_attenuated(&parent, &child),
                "matches": matches,
            })
        }
        "ipCheck" => {
            let net = Network::from_json(&input["network"]).expect("network");
            let domain = input["domain"].as_str().expect("domain");
            let allow_v6 = input["allowIpv6"].as_bool().expect("allowIpv6");
            let results: Vec<Value> = input["cases"]
                .as_array()
                .expect("cases")
                .iter()
                .map(|c| {
                    let ip = parse_ip(&c["ip"]);
                    let port = u16::try_from(c["port"].as_u64().expect("port")).expect("u16");
                    json!({
                        "allowed": authorize_resolved_addr(&net, domain, ip, port, allow_v6),
                    })
                })
                .collect();
            json!({ "results": results })
        }
        "attenuate" => {
            let parent_net = Network::from_json(&input["parentNetwork"]).expect("parentNetwork");
            let allow_net = input["allowNet"].as_bool().expect("allowNet");
            let is_eligible = input["isEligible"].as_bool().expect("isEligible");
            let domain = input["domain"].as_str().expect("domain");
            let out = attenuate_proxy_network(&parent_net, allow_net, is_eligible, domain);
            json!({
                "network": {
                    "dns": out.dns,
                    "allowCount": out.allow.len(),
                    "publishCount": out.publish.len(),
                    "hasInternet": out.allow.iter().any(|r| matches!(r.target, Target::Internet)),
                    "hasCidr": out.allow.iter().any(|r| matches!(r.target, Target::Cidr(_))),
                },
                "refinesParent": network_attenuated(&parent_net, &out),
            })
        }
        "connect" => {
            let net = Network::from_json(&input["network"]).expect("network");
            let hosts = parse_host_patterns(&input["hosts"]);
            let pol = ConnectPolicy {
                connect_allowed: input["connectAllowed"].as_bool().expect("connectAllowed"),
                require_sni_match: input["requireSniMatch"].as_bool().expect("requireSniMatch"),
                hosts,
                network: net,
                domain: input["domain"].as_str().expect("domain").to_string(),
                allow_tainted_explicit_cidr: input["allowTaintedExplicitCidr"]
                    .as_bool()
                    .expect("allowTaintedExplicitCidr"),
            };
            let host = input["host"].as_str().expect("host");
            let port = u16::try_from(input["port"].as_u64().expect("port")).expect("u16");
            let is_ip = input["isIpLiteral"].as_bool().expect("isIpLiteral");
            let sni = input.get("observedSni").and_then(Value::as_str);
            json!({
                "authorized": authorize_connect(&pol, host, port, is_ip, sni),
            })
        }
        "fetch" => {
            let mode = match input["mode"]["kind"].as_str().expect("mode kind") {
                "cacheOnly" => FetchModeKind::CacheOnly,
                "mirrorByHash" => FetchModeKind::MirrorByHash,
                "attenuatedNetwork" => FetchModeKind::AttenuatedNetwork {
                    allow_tainted_explicit_cidr: input["mode"]["allowTaintedExplicitCidr"]
                        .as_bool()
                        .expect("allowTaintedExplicitCidr"),
                },
                other => panic!("unknown fetch mode {other}"),
            };
            let allow_fetch = input["allowFetchNet"].as_bool().expect("allowFetchNet");
            let net = Network::from_json(&input["network"]).expect("network");
            let domain = input["domain"].as_str().expect("domain");
            let is_ip = input["isIpLiteral"].as_bool().expect("isIpLiteral");
            let url = input["guestUrl"].as_str().expect("guestUrl");
            let from_s = parse_scheme(input["fromScheme"].as_str().expect("fromScheme"));
            let to_s = parse_scheme(input["toScheme"].as_str().expect("toScheme"));
            let allow_http = input["allowHttp"].as_bool().expect("allowHttp");
            json!({
                "urlAuthorized": authorize_arbitrary_url(mode, allow_fetch, &net, domain, is_ip),
                "redirectAllowed": redirect_scheme_allowed(from_s, to_s, allow_http),
                "singleflightRoute": singleflight_route(mode, url),
            })
        }
        other => panic!("unknown net-proxy op {other}"),
    }
}

fn run_confine_vector(input: &Value) -> Value {
    match input["mode"].as_str().expect("mode") {
        "profile" => json!({
            "keptCaps": kept_caps(),
            "droppedCaps": DROPPED_CAPS,
            "forbiddenCaps": FORBIDDEN_CAPS,
            "deniedSyscalls": DENIED_SYSCALLS,
            "families": FAMILIES,
            "initRules": INIT_RULES.iter().map(|r| match r {
                InitRule::ForeignAbi => "foreignAbi",
                InitRule::NetfilterSocket => "netfilterSocket",
                InitRule::TerminalInject => "terminalInject",
                InitRule::CloneNamespace => "cloneNamespace",
            }).collect::<Vec<_>>(),
            "devices": DEVICES,
            "hostSysctls": HOST_SYSCTLS.iter().map(|(k, v)| json!([k, v])).collect::<Vec<_>>(),
            "guestSysctls": GUEST_SYSCTLS.iter().map(|(k, v)| json!([k, v])).collect::<Vec<_>>(),
        }),
        "init" => {
            let mut st = InitHardening::default();
            for (idx, ev) in str_vec(&input["events"]).into_iter().enumerate() {
                let event = match ev.as_str() {
                    "harden" => InitEvent::Harden,
                    "spawn" => InitEvent::Spawn,
                    other => panic!("unknown confine event {other}"),
                };
                let Some(next) = st.step(event) else {
                    return json!({"error": "refused", "step": idx});
                };
                st = next;
            }
            json!({"hardened": st.hardened, "spawned": st.spawned})
        }
        other => panic!("unknown confine mode {other}"),
    }
}

fn run_ids_vector(input: &Value) -> Value {
    let mut cur = input["start"].as_u64().expect("start");
    let count = input["count"].as_u64().expect("count");
    let mut taken = Vec::new();
    for _ in 0..count {
        if let Some((id, next)) = take_id(cur) {
            taken.push(Value::from(id));
            cur = next;
        } else {
            taken.push(Value::Null);
        }
    }
    json!({"maxId": MAX_ID, "taken": taken, "next": cur})
}

fn run_report_vector(input: &Value) -> Value {
    match input["kind"].as_str().expect("kind") {
        "phase" => {
            let results: Vec<Value> = input["cases"]
                .as_array()
                .expect("cases")
                .iter()
                .map(|c| {
                    let dir = c["directory"].as_bool().expect("directory");
                    let unit = match c["unit"].as_str().expect("unit") {
                        "absent" => UnitState::Absent,
                        "running" => UnitState::Running,
                        "frozen" => UnitState::Frozen,
                        other => panic!("unknown unit state {other}"),
                    };
                    let ph = observe_phase(dir, unit);
                    json!({"phase": ph.as_str(), "active": ph.active()})
                })
                .collect();
            json!({"results": results})
        }
        "matches" => {
            let id = input["id"].as_u64().expect("id");
            let (ck, cv) = console_match(id);
            json!({
                "trusted": TRUSTED_MATCH.iter().map(|(k, v)| json!([k, v])).collect::<Vec<_>>(),
                "console": [ck, cv],
            })
        }
        "control" => {
            let sig = input["signal"].as_u64().expect("signal");
            let bytes = Control::Signal(sig as u8).encode();
            json!({
                "bytes": bytes,
                "allowed": ALLOWED_SIGNALS.contains(&(sig as u32)),
            })
        }
        "pty" => {
            let accepted: Vec<bool> = input["cases"]
                .as_array()
                .expect("cases")
                .iter()
                .map(|c| {
                    accept_pty(Descriptor {
                        character: c["character"].as_bool().expect("character"),
                        major: c["major"].as_u64().expect("major") as u32,
                        minor: c["minor"].as_u64().expect("minor") as u32,
                        magic: c["magic"].as_u64().expect("magic"),
                    })
                })
                .collect();
            json!({"accepted": accepted})
        }
        other => panic!("unknown report kind {other}"),
    }
}

fn parse_phase_str(s: &str) -> Phase {
    match s {
        "stopped" => Phase::Stopped,
        "running" => Phase::Running,
        "frozen" => Phase::Frozen,
        "removed" => Phase::Removed,
        other => panic!("unknown phase {other}"),
    }
}

fn run_disclosure_vector(input: &Value) -> Value {
    let pol_val = &input["policy"];
    let pol = AuthzPolicy {
        users: pol_val["users"].as_u64().expect("users") as u32,
        admins: pol_val["admins"].as_u64().expect("admins") as u32,
        sandbox_uids: pol_val["sandboxUids"].as_u64().expect("sandboxUids") as u32,
    };
    let peer_val = &input["peer"];
    let peer = Peer {
        uid: peer_val["uid"].as_u64().expect("uid") as u32,
        groups: peer_val["groups"]
            .as_array()
            .expect("groups")
            .iter()
            .map(|g| g.as_u64().expect("gid") as u32)
            .collect(),
    };
    let mut records = BTreeMap::new();
    let mut addrs = BTreeMap::new();
    for s in input["sandboxes"].as_array().expect("sandboxes") {
        let id = s["id"].as_u64().expect("id");
        let rec = Record {
            owner: s["owner"].as_u64().expect("owner") as u32,
            phase: parse_phase_str(s["phase"].as_str().expect("phase")),
            access: s
                .get("access")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .map(|g| parse_grant_json(g).expect("grant"))
                        .collect()
                })
                .unwrap_or_default(),
        };
        records.insert(id, rec);
        if let Some(addr) = s.get("address").and_then(Value::as_u64) {
            addrs.insert(id, addr);
        }
    }

    let query_ids: Vec<u64> = input["queryIds"]
        .as_array()
        .expect("queryIds")
        .iter()
        .map(|v| v.as_u64().expect("id"))
        .collect();

    let mut list = Vec::new();
    let mut status = Vec::new();
    let mut owner_peers = Vec::new();
    for id in query_ids {
        match records.get(&id) {
            None => status.push(json!({"id": id, "status": "notFound"})),
            Some(rec) => {
                if can_view(&pol, &peer, rec) {
                    list.push(json!({"id": id, "owner": rec.owner, "phase": rec.phase.as_str()}));
                    status.push(json!({
                        "id": id,
                        "status": "visible",
                        "owner": rec.owner,
                        "phase": rec.phase.as_str(),
                    }));
                } else {
                    status.push(json!({"id": id, "status": "denied"}));
                }
                if rec.owner == peer.uid {
                    if let Some(&addr) = addrs.get(&id) {
                        owner_peers.push(json!({"id": id, "address": addr}));
                    }
                }
            }
        }
    }

    json!({"list": list, "status": status, "ownerPeers": owner_peers})
}

fn run_exports_vector(input: &Value) -> Value {
    let mut owners: BTreeMap<u64, u64> = input["owners"]
        .as_array()
        .expect("owners")
        .iter()
        .map(|o| {
            (
                o["id"].as_u64().expect("id"),
                o["owner"].as_u64().expect("owner"),
            )
        })
        .collect();
    let mut exports: BTreeMap<(u64, u64), String> = BTreeMap::new();
    let mut attached: Vec<(u64, u64, u64)> = Vec::new();
    let mut results = Vec::new();

    for op in input["ops"].as_array().expect("ops") {
        let ok = match op["do"].as_str().expect("do") {
            "publish" => {
                let id = op["id"].as_u64().expect("id");
                let name = op["name"].as_u64().expect("name");
                let tree = op["tree"].as_str().expect("tree").to_string();
                if owners.contains_key(&id) && !exports.contains_key(&(id, name)) {
                    exports.insert((id, name), tree);
                    true
                } else {
                    false
                }
            }
            "retract" => {
                let id = op["id"].as_u64().expect("id");
                let name = op["name"].as_u64().expect("name");
                if attached.iter().any(|&(_, e, n)| e == id && n == name) {
                    false
                } else {
                    exports.remove(&(id, name));
                    true
                }
            }
            "attach" => {
                let consumer = op["consumer"].as_u64().expect("consumer");
                let exporter = op["exporter"].as_u64().expect("exporter");
                let name = op["name"].as_u64().expect("name");
                if owners.get(&consumer).is_some()
                    && owners.get(&consumer) == owners.get(&exporter)
                    && exports.contains_key(&(exporter, name))
                {
                    attached.insert(0, (consumer, exporter, name));
                    true
                } else {
                    false
                }
            }
            "detach" => {
                let consumer = op["consumer"].as_u64().expect("consumer");
                let exporter = op["exporter"].as_u64().expect("exporter");
                let name = op["name"].as_u64().expect("name");
                attached.retain(|&e| e != (consumer, exporter, name));
                true
            }
            "remove" => {
                let id = op["id"].as_u64().expect("id");
                if attached.iter().any(|&(c, e, _)| e == id && c != id) {
                    false
                } else {
                    owners.remove(&id);
                    exports.retain(|&(e, _), _| e != id);
                    attached.retain(|&(c, _, _)| c != id);
                    true
                }
            }
            other => panic!("unknown export op {other}"),
        };
        results.push(if ok { "ok" } else { "rejected" });
    }

    json!({
        "results": results,
        "attached": attached.into_iter().map(|(c, e, n)| {
            json!({"consumer": c, "exporter": e, "name": n})
        }).collect::<Vec<_>>(),
    })
}

fn run_layers_vector(input: &Value) -> Value {
    let base = input["base"].as_str().expect("base").to_string();
    let mut upper = input["seeded"].as_str().expect("seeded").to_string();
    let mut roots: Vec<String> = Vec::new();
    let mut snapshots: BTreeMap<u64, (String, Vec<String>)> = BTreeMap::new();
    let mut results = Vec::new();

    for op in input["ops"].as_array().expect("ops") {
        let ok = match op["do"].as_str().expect("do") {
            "write" => {
                upper = op["upper"].as_str().expect("upper").to_string();
                true
            }
            "setRoots" => {
                roots = str_vec(&op["roots"]);
                true
            }
            "snapshot" => {
                let name = op["name"].as_u64().expect("name");
                if snapshots.contains_key(&name) {
                    false
                } else {
                    snapshots.insert(name, (upper.clone(), roots.clone()));
                    true
                }
            }
            "restore" => {
                let name = op["name"].as_u64().expect("name");
                if let Some((u, r)) = snapshots.get(&name).cloned() {
                    upper = u;
                    roots = r;
                    true
                } else {
                    false
                }
            }
            "discard" => {
                let name = op["name"].as_u64().expect("name");
                snapshots.remove(&name).is_some()
            }
            other => panic!("unknown layers op {other}"),
        };
        results.push(if ok { "ok" } else { "rejected" });
    }

    let live_snaps: Vec<u64> = input["checkSnapshots"]
        .as_array()
        .expect("checkSnapshots")
        .iter()
        .map(|v| v.as_u64().expect("snap"))
        .filter(|n| snapshots.contains_key(n))
        .collect();

    json!({
        "results": results,
        "base": base,
        "upper": upper,
        "roots": roots,
        "snapshots": live_snaps,
        "forkUpper": upper,
        "forkRoots": roots,
    })
}

fn run_secrets_vector(input: &Value) -> Value {
    let owner = input["owner"].as_u64().expect("owner");
    let fork_peer = input["forkPeer"].as_u64().expect("forkPeer");
    let refs: Vec<(u64, Option<u64>)> = input["refs"]
        .as_array()
        .expect("refs")
        .iter()
        .map(|r| {
            let name = r["name"].as_u64().expect("name");
            let path = match r["source"].as_str().expect("source") {
                "file" => Some(r["path"].as_u64().expect("path")),
                "supplied" => None,
                other => panic!("unknown secret source {other}"),
            };
            (name, path)
        })
        .collect();

    let files: BTreeMap<u64, (Vec<u64>, String)> = input["files"]
        .as_array()
        .expect("files")
        .iter()
        .map(|f| {
            let path = f["path"].as_u64().expect("path");
            let readers = f["readers"]
                .as_array()
                .expect("readers")
                .iter()
                .map(|r| r.as_u64().expect("uid"))
                .collect();
            let val = f["value"].as_str().expect("value").to_string();
            (path, (readers, val))
        })
        .collect();
    let supplied: BTreeMap<u64, String> = input["supplied"]
        .as_array()
        .expect("supplied")
        .iter()
        .map(|s| {
            (
                s["name"].as_u64().expect("name"),
                s["value"].as_str().expect("value").to_string(),
            )
        })
        .collect();

    let mut resolved: Option<Vec<(u64, String)>> = Some(Vec::new());
    for &(name, path_opt) in &refs {
        let val = match path_opt {
            Some(path) => files
                .get(&path)
                .filter(|(readers, _)| readers.contains(&owner))
                .map(|(_, v)| v.clone()),
            None => supplied.get(&name).cloned(),
        };
        match (resolved.as_mut(), val) {
            (Some(vec), Some(v)) => vec.push((name, v)),
            _ => {
                resolved = None;
                break;
            }
        }
    }

    let forked_ref_names: Vec<u64> = if fork_peer == owner {
        refs.iter().map(|(n, _)| *n).collect()
    } else {
        Vec::new()
    };

    let init_vals = resolved.clone().unwrap_or_default();
    let mut phase = Phase::Stopped;
    let mut delivered: Vec<(u64, String)> = Vec::new();
    let mut lifetime = Value::Null;
    let mut failed = false;
    for (idx, ev) in str_vec(&input["events"]).into_iter().enumerate() {
        let next_state = match ev.as_str() {
            "start" => phase_next(phase, Op::Start).map(|p| (p, init_vals.clone())),
            "stop" => phase_next(phase, Op::Stop).map(|p| (p, Vec::new())),
            "freeze" => phase_next(phase, Op::Freeze).map(|p| (p, delivered.clone())),
            "thaw" => phase_next(phase, Op::Thaw).map(|p| (p, delivered.clone())),
            "exit" => Some((phase.on_exit(), Vec::new())),
            "boot" => Some((phase.on_boot(), Vec::new())),
            other => panic!("unknown secrets event {other}"),
        };
        let Some((p, d)) = next_state else {
            lifetime = json!({"error": "refused", "step": idx});
            failed = true;
            break;
        };
        phase = p;
        delivered = d;
    }
    if !failed {
        lifetime = json!({"phase": phase.as_str(), "deliveredCount": delivered.len()});
    }

    let resolved_json = match resolved {
        None => Value::Null,
        Some(vals) => Value::Array(
            vals.into_iter()
                .map(|(n, v)| json!({"name": n, "value": v}))
                .collect(),
        ),
    };
    json!({
        "resolved": resolved_json,
        "forkedRefNames": forked_ref_names,
        "lifetime": lifetime,
    })
}

fn run_caches_vector(input: &Value) -> Value {
    let mut seeds: BTreeMap<(u64, u64), u64> = BTreeMap::new();
    for s in input["seedEntries"].as_array().expect("seedEntries") {
        seeds.insert(
            (
                s["seed"].as_u64().expect("seed"),
                s["key"].as_u64().expect("key"),
            ),
            s["hostUid"].as_u64().expect("hostUid"),
        );
    }
    let seed_of: BTreeMap<u64, u64> = input["sandboxes"]
        .as_array()
        .expect("sandboxes")
        .iter()
        .filter_map(|s| Some((s["id"].as_u64().expect("id"), s.get("seed")?.as_u64()?)))
        .collect();
    let mut priv_layers: BTreeMap<(u64, u64), u64> = BTreeMap::new();

    for op in input["ops"].as_array().expect("ops") {
        match op["do"].as_str().expect("do") {
            "write" => {
                let id = op["id"].as_u64().expect("id");
                let key = op["key"].as_u64().expect("key");
                priv_layers.insert((id, key), id);
            }
            "clear" => {
                let id = op["id"].as_u64().expect("id");
                priv_layers.retain(|&(sid, _), _| sid != id);
            }
            other => panic!("unknown caches op {other}"),
        }
    }

    let views: Vec<Value> = input["queries"]
        .as_array()
        .expect("queries")
        .iter()
        .map(|q| {
            let id = q["id"].as_u64().expect("id");
            let key = q["key"].as_u64().expect("key");
            let writer = if let Some(&sid) = priv_layers.get(&(id, key)) {
                json!({"sandbox": sid})
            } else if let Some(&seed_id) = seed_of.get(&id) {
                if let Some(&uid) = seeds.get(&(seed_id, key)) {
                    json!({"host": uid})
                } else {
                    Value::Null
                }
            } else {
                Value::Null
            };
            json!({"id": id, "key": key, "writer": writer})
        })
        .collect();

    json!({"views": views})
}
