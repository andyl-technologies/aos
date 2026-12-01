//! Process tests for native declarations and desired transaction inspection.

use aos_core::Sha256Digest;
use serde_json::{Value, json};
use std::path::Path;
use std::process::{Command, Output};

fn reference(description: &str) -> Value {
    json!({"schema":"aos.module.documentation","scope":["package","sample"],"system":"x86_64-linux",
        "packages":[{"name":"sample","version":"1"}],"options":[{"path":["aos","sample","enable"],"owner":"sample","description":description,
            "type":{"kind":"bool"},"visibility":"public","readOnly":false,"extensible":false}],"abilities":{}})
}

fn run(directory: &Path, arguments: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_aos"))
        .args(arguments)
        .current_dir(directory)
        .env_clear()
        .env("HOME", directory)
        .output()
        .unwrap()
}

#[test]
fn source_replay_requires_an_explicit_store_tool_and_emits_no_partial_json() {
    let directory = tempfile::tempdir().unwrap();
    let output = run(
        directory.path(),
        &["--json", "ability", "evaluate", "evaluation-input.json"],
    );

    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains("native source replay requires --nix-store or AOS_NIX_STORE")
    );
}

#[test]
fn native_json_mode_and_html_use_the_shared_reference_reader() {
    let directory = tempfile::tempdir().unwrap();
    let document = reference("Enable <sample>.");
    std::fs::write(
        directory.path().join("options.json"),
        serde_json::to_vec(&document).unwrap(),
    )
    .unwrap();

    let output = run(
        directory.path(),
        &["--json", "ability", "inspect", "options.json"],
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&output.stdout).unwrap(),
        document
    );
    let html = run(
        directory.path(),
        &["ability", "inspect", "options.json", "--format", "html"],
    );
    assert!(html.status.success());
    assert!(
        String::from_utf8(html.stdout)
            .unwrap()
            .contains("&lt;sample&gt;")
    );
}

#[test]
fn exact_digest_check_precedes_native_rendering() {
    let directory = tempfile::tempdir().unwrap();
    std::fs::write(
        directory.path().join("options.json"),
        serde_json::to_vec(&reference("sample")).unwrap(),
    )
    .unwrap();
    let digest = Sha256Digest::of_bytes("different bytes").to_string();

    let output = run(
        directory.path(),
        &[
            "ability",
            "inspect",
            "options.json",
            "--expected-digest",
            &digest,
        ],
    );
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(
        String::from_utf8(output.stderr)
            .unwrap()
            .contains("independent digest")
    );
}

#[test]
fn native_comparison_excludes_prose_and_preserves_literal_path_segments() {
    let directory = tempfile::tempdir().unwrap();
    std::fs::write(
        directory.path().join("before.json"),
        serde_json::to_vec(&reference("before")).unwrap(),
    )
    .unwrap();
    std::fs::write(
        directory.path().join("prose.json"),
        serde_json::to_vec(&reference("after")).unwrap(),
    )
    .unwrap();
    let prose = run(
        directory.path(),
        &["--json", "ability", "compare", "before.json", "prose.json"],
    );
    assert!(prose.status.success());
    let prose_comparison: Value = serde_json::from_slice(&prose.stdout).unwrap();
    assert_eq!(prose_comparison["options"]["added"], json!([]));
    assert_eq!(prose_comparison["options"]["removed"], json!([]));
    assert_eq!(prose_comparison["options"]["changed"], json!([]));

    let prose_text = run(
        directory.path(),
        &["ability", "compare", "before.json", "prose.json"],
    );
    assert!(prose_text.status.success());
    let prose_rendered = String::from_utf8(prose_text.stdout).unwrap();
    assert!(prose_rendered.contains("Reference comparison: sample 1 -> 1"));
    assert!(prose_rendered.contains("semantic changes: none"));

    let mut after = reference("after");
    after["packages"][0]["version"] = json!("2");
    after["options"][0]["path"] = json!(["aos", "sample.enable"]);
    std::fs::write(
        directory.path().join("after.json"),
        serde_json::to_vec(&after).unwrap(),
    )
    .unwrap();

    let output = run(
        directory.path(),
        &["--json", "ability", "compare", "before.json", "after.json"],
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let comparison: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        comparison["options"]["added"],
        json!([["aos", "sample.enable"]])
    );
    assert_eq!(
        comparison["options"]["removed"],
        json!([["aos", "sample", "enable"]])
    );

    let text_output = run(
        directory.path(),
        &["ability", "compare", "before.json", "after.json"],
    );
    assert!(text_output.status.success());
    let text_rendered = String::from_utf8(text_output.stdout).unwrap();
    assert!(text_rendered.contains("semantic changes: yes"));
    assert!(text_rendered.contains("\"aos\".\"sample.enable\""));
    assert!(text_rendered.contains("\"aos\".\"sample\".\"enable\""));
}

#[test]
fn diagnostic_requires_a_committed_native_profile() {
    let directory = tempfile::tempdir().unwrap();
    let output = run(directory.path(), &["ability", "diagnostic", ".", "1"]);
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(
        String::from_utf8(output.stderr)
            .unwrap()
            .contains("committed profile deployment journals are absent or incomplete")
    );
}

#[test]
fn retired_provider_plan_input_is_rejected() {
    let directory = tempfile::tempdir().unwrap();
    std::fs::write(
        directory.path().join("old.json"),
        br#"{"schema":"aos.ability-inspection-bundle/v1"}"#,
    )
    .unwrap();
    let output = run(directory.path(), &["ability", "inspect", "old.json"]);
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
}

#[test]
fn journal_inspection_is_checked_and_read_only() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("activation.journal");
    let activation = aos_activation::activation::Activation::open(
        &path,
        aos_activation::journal::JournalLimits::default(),
    )
    .unwrap();
    drop(activation);
    let before = std::fs::read(&path).unwrap();

    let output = run(
        directory.path(),
        &[
            "ability",
            "journal",
            "activation.journal",
            "--format",
            "json",
        ],
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let inspection: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(inspection["schema"], "aos.activation.inspection");
    assert_eq!(inspection["records"], json!([]));
    assert_eq!(std::fs::read(&path).unwrap(), before);
}

#[test]
fn journal_inspection_accepts_large_native_frames_and_rejects_corruption() {
    use aos_activation::activation::{Activation, ActivationAdapter, Invocation, Observation};
    use aos_activation::adapter::CancellationToken;
    use aos_module_format::graph::{CheckedModuleGraph, Effect, identity_key};

    struct InterruptedHandler;

    impl ActivationAdapter for InterruptedHandler {
        fn retain(&mut self, _: &Effect) -> anyhow::Result<()> {
            Ok(())
        }

        fn observe(
            &mut self,
            _: &Invocation,
            _: &CancellationToken,
        ) -> anyhow::Result<Observation> {
            Ok(Observation::Absent)
        }

        fn invoke(&mut self, _: &Invocation, _: &CancellationToken) -> anyhow::Result<Value> {
            anyhow::bail!("fixture stops after durable dispatch intent")
        }

        fn release(&mut self, _: &Effect) -> anyhow::Result<()> {
            Ok(())
        }
    }

    let identity = vec!["profile", "system", "sample", "configure", "main"];
    let id = identity_key(
        &identity
            .iter()
            .map(|part| (*part).to_owned())
            .collect::<Vec<_>>(),
    )
    .unwrap();
    let mut node = json!({
        "identity": identity,
        "owner": "@environment",
        "input": {"chunks": vec!["x".repeat(192 * 1024); 8]},
        "inputs": {},
        "input_type": {"kind": "submodule", "open": false, "fields": {
            "chunks": {"kind": "list", "element": {"kind": "string"}}
        }},
        "after": [],
        "results": {},
        "handler": {
            "kind": "process",
            "artifact": "/nix/store/00000000000000000000000000000000-handler",
            "executable": "/nix/store/00000000000000000000000000000000-handler/bin/handler"
        },
        "lifetime": "instance",
        "timeout_ms": 1000
    });
    let mut semantic = node.clone();
    semantic.as_object_mut().unwrap().remove("inputs");
    node["revision"] = Sha256Digest::of_bytes(serde_json::to_vec(&semantic).unwrap())
        .hex()
        .into();
    node["dependencies"] = json!([]);
    let nodes = std::collections::BTreeMap::from([(id.clone(), node)]);
    let graph = CheckedModuleGraph::decode(
        &serde_json::to_vec(&json!({
            "schema": "aos.activation.graph", "nodes": nodes, "order": [&id]
        }))
        .unwrap(),
    )
    .unwrap();

    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("activation.journal");
    let mut activation =
        Activation::open(&path, aos_deployment::transaction::journal_limits()).unwrap();
    let failure = activation
        .activate_once(
            "large-native-transaction",
            &graph,
            &Default::default(),
            &mut InterruptedHandler,
            &CancellationToken::default(),
        )
        .unwrap_err();
    assert!(failure.to_string().contains("fixture stops"));

    let before = std::fs::read(&path).unwrap();
    assert!(before.len() > aos_activation::journal::JournalLimits::default().max_body_bytes);
    assert!(
        aos_activation::activation::inspect(
            &path,
            aos_activation::journal::JournalLimits::default(),
        )
        .is_err()
    );
    assert!(
        aos_activation::activation::inspect(&path, aos_deployment::transaction::journal_limits(),)
            .is_err()
    );
    assert!(Activation::open(&path, aos_deployment::transaction::journal_limits(),).is_err());
    let arguments = [
        "ability",
        "journal",
        "activation.journal",
        "--format",
        "json",
    ];
    let output = run(directory.path(), &arguments);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let inspection: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(inspection["transaction"], "large-native-transaction");
    assert_eq!(inspection["pending"]["effect"], id);
    assert_eq!(inspection["pending"]["action"], "apply");
    assert_eq!(
        inspection["desired"]["nodes"][&id]["identity"],
        json!(identity)
    );
    assert_eq!(std::fs::read(&path).unwrap(), before);
    drop(activation);

    // A complete frame remains subject to its checksum even with the writer's larger budget.
    let mut corrupt = before;
    *corrupt.last_mut().unwrap() ^= 1;
    std::fs::write(&path, &corrupt).unwrap();
    let rejected = run(directory.path(), &arguments);
    assert!(!rejected.status.success());
    assert!(rejected.stdout.is_empty());
    assert!(String::from_utf8_lossy(&rejected.stderr).contains("digest"));
    assert_eq!(std::fs::read(&path).unwrap(), corrupt);
}

#[test]
fn native_package_and_os_requirements_render_without_a_solver() {
    let directory = tempfile::tempdir().unwrap();
    let mut document = reference("Versioned interface consumer");
    document["osRelease"] = json!({"name":"aos","version":"1.0.0"});
    document["osRequirements"] = json!([{"owner":"sample","osVersion":"^1"}]);
    document["moduleRequirements"] = json!([{"owner":"sample","package":"interfaces",
        "packageVersion":"<8.0"}]);
    std::fs::write(
        directory.path().join("options.json"),
        serde_json::to_vec(&document).unwrap(),
    )
    .unwrap();

    let text = run(directory.path(), &["ability", "inspect", "options.json"]);
    assert!(
        text.status.success(),
        "{}",
        String::from_utf8_lossy(&text.stderr)
    );
    let text = String::from_utf8(text.stdout).unwrap();
    assert!(text.contains("OS release: aos 1.0.0"));
    assert!(text.contains("sample requires interfaces"));
    assert!(text.contains("Package version requirement: <8.0"));
    assert!(text.contains("sample requires OS version: ^1"));

    let html = run(
        directory.path(),
        &["docs", "runtime", "options.json", "--format", "html"],
    );
    assert!(
        html.status.success(),
        "{}",
        String::from_utf8_lossy(&html.stderr)
    );
    let html = String::from_utf8(html.stdout).unwrap();
    assert!(html.contains("OS release: aos <code>1.0.0</code>"));
    assert!(html.contains("&lt;8.0"));
    assert!(html.contains("not a dependency resolution result"));

    let json = run(
        directory.path(),
        &["--json", "ability", "inspect", "options.json"],
    );
    assert!(json.status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&json.stdout).unwrap(),
        document
    );
    let mut changed = document.clone();
    changed["osRequirements"][0]["osVersion"] = json!("^2");
    changed["moduleRequirements"][0]["packageVersion"] = json!("^8");
    std::fs::write(
        directory.path().join("changed.json"),
        serde_json::to_vec(&changed).unwrap(),
    )
    .unwrap();
    let comparison = run(
        directory.path(),
        &[
            "--json",
            "ability",
            "compare",
            "options.json",
            "changed.json",
        ],
    );
    assert!(comparison.status.success());
    let comparison: Value = serde_json::from_slice(&comparison.stdout).unwrap();
    assert_eq!(comparison["semanticChanged"], true);
    assert_eq!(comparison["osRequirements"]["changed"], json!([["sample"]]));
    assert_eq!(
        comparison["moduleRequirements"]["changed"],
        json!([["sample", "interfaces"]])
    );
}

#[test]
fn journal_operator_compare_and_removal_preview_render_text_and_snake_case_json() {
    use aos_module_format::graph::identity_key;

    let directory = tempfile::tempdir().unwrap();

    // Journal: text by default, JSON under --json or --format json.
    let journal_path = directory.path().join("activation.journal");
    let activation = aos_activation::activation::Activation::open(
        &journal_path,
        aos_activation::journal::JournalLimits::default(),
    )
    .unwrap();
    drop(activation);

    let journal_text = run(
        directory.path(),
        &["ability", "journal", "activation.journal"],
    );
    assert!(
        journal_text.status.success(),
        "{}",
        String::from_utf8_lossy(&journal_text.stderr)
    );
    let rendered = String::from_utf8(journal_text.stdout).unwrap();
    assert!(rendered.contains("Activation journal observation"));
    assert!(rendered.contains("records: 0"));

    // Operator without --serve: text by default, canonical JSON under --json.
    let doc = reference("Operator sample");
    std::fs::write(
        directory.path().join("doc.json"),
        serde_json::to_vec(&doc).unwrap(),
    )
    .unwrap();
    let op_text = run(directory.path(), &["ability", "operator", "doc.json"]);
    assert!(op_text.status.success());
    let op_rendered = String::from_utf8(op_text.stdout).unwrap();
    assert!(op_rendered.contains("sample"));
    assert!(serde_json::from_str::<Value>(&op_rendered).is_err());

    let op_json = run(
        directory.path(),
        &["--json", "ability", "operator", "doc.json"],
    );
    assert!(op_json.status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&op_json.stdout).unwrap(),
        doc
    );

    // Transaction compare + removal-preview: snake_case CLI wrapper keys under --json,
    // human-readable text without --json.
    let make_node = |name: &str,
                     value: &str,
                     dep_identity: Option<Vec<String>>|
     -> (String, Vec<String>, Value) {
        let identity = vec![
            "profile".to_string(),
            "system".to_string(),
            "sample".to_string(),
            "configure".to_string(),
            name.to_string(),
        ];
        let id = identity_key(&identity).unwrap();
        let (after, deps) = match dep_identity {
            Some(dep) => {
                let dep_id = identity_key(&dep).unwrap();
                (
                    json!([{
                        "_type": "aos-effect-output",
                        "identity": dep,
                        "output": "value",
                        "schema": {"kind": "string"}
                    }]),
                    vec![dep_id],
                )
            }
            None => (json!([]), vec![]),
        };
        let mut node = json!({
            "identity": identity,
            "owner": "@environment",
            "input": {"value": value},
            "inputs": {},
            "input_type": {"kind": "submodule", "open": false, "fields": {
                "value": {"kind": "string"}
            }},
            "after": after,
            "results": {"value": {"kind": "string"}},
            "handler": {
                "kind": "process",
                "artifact": "/nix/store/00000000000000000000000000000000-handler",
                "executable": "/nix/store/00000000000000000000000000000000-handler/bin/handler"
            },
            "lifetime": "instance",
            "timeout_ms": 1000
        });
        let mut semantic = node.clone();
        semantic.as_object_mut().unwrap().remove("inputs");
        node["revision"] = Sha256Digest::of_bytes(serde_json::to_vec(&semantic).unwrap())
            .hex()
            .into();
        node["dependencies"] = json!(deps);
        (id, identity, node)
    };

    let (id_a, ident_a, node_a1) = make_node("first", "v1", None);
    let (_, _, node_a2) = make_node("first", "v2", None);
    let (id_b, _, node_b) = make_node("second", "v1", Some(ident_a));

    let tx_before = json!({
        "schema": "aos.package.transaction",
        "scope": ["profile", "system"],
        "system": "x86_64-linux",
        "retire": [],
        "graph": {
            "schema": "aos.activation.graph",
            "nodes": std::collections::BTreeMap::from([(id_a.clone(), node_a1)]),
            "order": [&id_a]
        }
    });
    let tx_after = json!({
        "schema": "aos.package.transaction",
        "scope": ["profile", "system"],
        "system": "x86_64-linux",
        "retire": [],
        "graph": {
            "schema": "aos.activation.graph",
            "nodes": std::collections::BTreeMap::from([(id_a.clone(), node_a2), (id_b.clone(), node_b)]),
            "order": [&id_a, &id_b]
        }
    });
    std::fs::write(
        directory.path().join("tx-before.json"),
        serde_json::to_vec(&tx_before).unwrap(),
    )
    .unwrap();
    std::fs::write(
        directory.path().join("tx-after.json"),
        serde_json::to_vec(&tx_after).unwrap(),
    )
    .unwrap();

    let tx_compare_json = run(
        directory.path(),
        &[
            "--json",
            "ability",
            "compare",
            "tx-before.json",
            "tx-after.json",
        ],
    );
    assert!(
        tx_compare_json.status.success(),
        "stderr: {}\nstdout: {}",
        String::from_utf8_lossy(&tx_compare_json.stderr),
        String::from_utf8_lossy(&tx_compare_json.stdout)
    );
    let cmp: Value = serde_json::from_slice(&tx_compare_json.stdout).unwrap();
    assert_eq!(cmp["schema"], "aos.package.transaction.comparison");
    assert_eq!(cmp["desired_only"], true);
    assert_eq!(cmp["order_changed"], true);
    assert!(cmp.get("retirement_before").is_some());
    assert!(cmp.get("retirement_after").is_some());
    assert!(cmp.get("desiredOnly").is_none());
    assert!(cmp.get("orderChanged").is_none());

    let tx_compare_text = run(
        directory.path(),
        &["ability", "compare", "tx-before.json", "tx-after.json"],
    );
    assert!(tx_compare_text.status.success());
    let cmp_text = String::from_utf8(tx_compare_text.stdout).unwrap();
    assert!(cmp_text.contains("Transaction comparison (desired only)"));
    assert!(cmp_text.contains("order changed: yes"));

    let preview_json = run(
        directory.path(),
        &[
            "--json",
            "ability",
            "removal-preview",
            "tx-after.json",
            "--effect",
            &id_a,
        ],
    );
    assert!(
        preview_json.status.success(),
        "{}",
        String::from_utf8_lossy(&preview_json.stderr)
    );
    let preview: Value = serde_json::from_slice(&preview_json.stdout).unwrap();
    assert_eq!(preview["schema"], "aos.package.transaction.removal-preview");
    assert_eq!(preview["desired_only"], true);
    assert!(preview.get("desiredOnly").is_none());
    assert_eq!(preview["affected"].as_array().unwrap().len(), 2);

    let preview_text = run(
        directory.path(),
        &[
            "ability",
            "removal-preview",
            "tx-after.json",
            "--effect",
            &id_a,
        ],
    );
    assert!(preview_text.status.success());
    let preview_rendered = String::from_utf8(preview_text.stdout).unwrap();
    assert!(preview_rendered.contains("Removal preview (desired only)"));
    assert!(preview_rendered.contains("affected: 2"));
}
