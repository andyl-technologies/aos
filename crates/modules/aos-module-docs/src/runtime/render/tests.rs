//! Unit tests for plain-text and HTML native documentation rendering.

use super::*;
use crate::runtime::RuntimeDocument;
use serde_json::json;

fn document(value: serde_json::Value) -> RuntimeDocument {
    RuntimeDocument::from_json(&serde_json::to_vec(&value).unwrap()).unwrap()
}

fn reference(package: &str) -> RuntimeDocument {
    let source = |owner: &str| json!({"owner":owner,"file":"module.nix","priority":100,"provenance":"module"});
    let nested = json!({"kind":"submodule","fields":{
        "addresses":{"kind":"list","element":{"kind":"string"},"max_items":8}
    },"open":false});
    let option = |path: &str, visibility: &str| {
        json!({"path":["aos",path],"owner":"@base","description":"A <declaration>",
            "type":nested,"visibility":visibility,"readOnly":true,"extensible":false})
    };
    let field = json!({"description":"Nested settings","type":nested});
    document(json!({
        "schema":"aos.module.documentation","scope":["package",package],
        "system":"x86_64-linux","packages":[{"name":package,"version":"1"}],
        "options":[option("settings","public"),option("secret-plumbing","hidden")],
        "abilities":{"network":{"configure":{
            "input":{"settings":field},"result":{},
            "inputType":{"kind":"submodule","fields":{"settings":nested},"open":false},
            "resultType":{"kind":"submodule","fields":{},"open":false},
            "handlerAvailable":true,"configuredEffects":["main"],
            "sources":{"input":[source("@base")],"result":[source("@base")],
                "handler":[source("implementation")],"effects":[source(package)]}
        }}}
    }))
}

fn attribute_values<'a>(html: &'a str, attribute: &str) -> Vec<&'a str> {
    html.split(attribute)
        .skip(1)
        .map(|rest| rest.split('"').next().unwrap())
        .collect()
}

fn require_fragment_links_resolve(html: &str) {
    let ids = attribute_values(html, "id=\"");
    let unique: BTreeSet<_> = ids.iter().copied().collect();
    assert_eq!(ids.len(), unique.len(), "embedded documents repeat an ID");
    for link in attribute_values(html, "href=\"#") {
        assert!(unique.contains(link), "missing fragment target {link}");
    }
}

#[test]
fn recursive_reference_shows_options_contracts_and_inverse_owner_roles() {
    let document = reference("consumer");
    let html = document.render_html();
    for label in [
        "Generated options",
        "Read-only",
        "Extensible",
        "Complete input contract",
        "Complete result contract",
        "Exposes input",
        "Exposes result",
        "Consumes",
        "Handles",
        "Base module declarations.",
        "aos.settings",
        "addresses",
        "max_items",
    ] {
        assert!(html.contains(label), "missing {label}");
    }
    assert!(html.contains("A &lt;declaration&gt;"));
    assert!(!html.contains("A <declaration>"));
    assert!(!html.contains("secret-plumbing"));
    let plain = document.render_plain();
    assert!(plain.contains("read-only: true, extensible: false"));
    assert!(plain.contains("Complete input contract:"));
    assert!(plain.contains("Handler execution phases may depend on invocation inputs"));
    assert!(html.contains("checked transactions show the selected phase"));
    assert!(plain.contains("max_items"));
    assert!(!plain.contains("secret-plumbing"));
    require_fragment_links_resolve(&html);
}

#[test]
fn shared_base_and_operation_links_stay_inside_each_package_reference() {
    let first = reference("first").render_html();
    let second = reference("second").render_html();
    require_fragment_links_resolve(&format!("{first}{second}"));
    let first_ids: BTreeSet<_> = attribute_values(&first, "id=\"").into_iter().collect();
    let second_ids: BTreeSet<_> = attribute_values(&second, "id=\"").into_iter().collect();
    assert!(first_ids.is_disjoint(&second_ids));
    require_fragment_links_resolve(&first);
    require_fragment_links_resolve(&second);
}

#[test]
fn package_and_os_requirements_link_the_same_reference() {
    let mut value = reference("web-server").value().clone();
    value["packages"] = json!([{"name":"interface-package","version":"7.4.0"}]);
    value["moduleRequirements"] =
        json!([{"owner":"web-server","package":"interface-package","packageVersion":"<8"}]);
    value["osRequirements"] = json!([{"owner":"web-server","osVersion":"^1"}]);
    value["osRelease"] = json!({"name":"aos","version":"1.0.0"});
    let document = document(value);
    let plain = document.render_plain();
    for text in [
        "web-server requires interface-package",
        "Package version requirement: <8",
        "web-server requires OS version: ^1",
        "OS release: aos 1.0.0",
    ] {
        assert!(plain.contains(text), "missing {text}");
    }
    let html = document.render_html();
    for text in [
        "Package version: 7.4.0",
        "Declared constraints; not a dependency resolution result",
        "Required by",
        "&lt;8",
        "OS requirements",
        "OS release: aos",
    ] {
        assert!(html.contains(text), "missing {text}");
    }
    require_fragment_links_resolve(&html);
    assert_eq!(
        document.reference().unwrap().module_requirements[0].owner,
        "web-server"
    );
}

#[test]
fn legacy_transaction_shows_default_installation_phase() {
    // The selected graph uses the authoritative phase default, not a
    // handler declaration or the availability of configured instances.
    let identity = vec!["host", "main", "consumer", "test", "echo", "one"];
    let id = aos_module_format::graph::identity_key(
        &identity
            .iter()
            .map(|segment| (*segment).into())
            .collect::<Vec<_>>(),
    )
    .unwrap();
    let mut node = json!({
        "identity":identity,"owner":"consumer","input":{},
        "inputs":{},"input_type":{"kind":"submodule","fields":{},"open":false},
        "after":[],"results":{},
        "handler":{"kind":"process","artifact":"/nix/store/00000000000000000000000000000000-handler",
            "executable":"/nix/store/00000000000000000000000000000000-handler/bin/run"},
        "dependencies":[],"lifetime":"instance","timeout_ms":1000
    });
    let mut semantic = node.as_object().unwrap().clone();
    for key in ["inputs", "dependencies"] {
        semantic.remove(key);
    }
    node["revision"] = aos_core::Sha256Digest::of_bytes(serde_json::to_vec(&semantic).unwrap())
        .hex()
        .into();
    let value = json!({
        "schema":"aos.package.transaction","scope":["host","main"],"system":"x86_64-linux",
        "retire":[],"graph":{"schema":"aos.activation.graph","order":[id],"nodes":{(id):node}}
    });
    let document = document(value);

    assert!(
        document
            .render_plain()
            .contains("Execution phase: installation")
    );
    assert!(
        document
            .render_html()
            .contains("Execution phase: installation")
    );
}

#[test]
fn checked_selection_shows_actual_inputs_revisions_and_composed_result_links() {
    let mut child = json!({
        "identity":["host","main","test","echo","child"],"owner":"@environment",
        "input":{"message":"<chosen>"},
        "inputs":{"message":{"description":"Selected text","type":{"kind":"string"}}},
        "input_type":{"kind":"submodule","fields":{"message":{"kind":"string"}}},
        "after":[],"results":{"value":{"kind":"string"}},
        "handler":{"kind":"process","artifact":"/nix/store/00000000000000000000000000000000-handler",
            "executable":"/nix/store/00000000000000000000000000000000-handler/bin/run"},
        "dependencies":[],"phase":"startup","lifetime":"instance","timeout_ms":1000
    });
    let child_identity: Vec<String> = serde_json::from_value(child["identity"].clone()).unwrap();
    let child_id = aos_module_format::graph::identity_key(&child_identity).unwrap();
    let mut parent = child.clone();
    parent["identity"][4] = "parent".into();
    parent["handler"] = json!({"kind":"composition","children":[child_id],
        "exports":{"value":{"_type":"aos-effect-output","identity":child_identity,
            "output":"value","schema":{"kind":"string"}}}});
    parent["dependencies"] = json!([child_id]);
    let parent_id = aos_module_format::graph::identity_key(
        &serde_json::from_value::<Vec<String>>(parent["identity"].clone()).unwrap(),
    )
    .unwrap();
    for node in [&mut child, &mut parent] {
        let mut semantic = node.as_object().unwrap().clone();
        for key in ["inputs", "dependencies"] {
            semantic.remove(key);
        }
        node["revision"] = aos_core::Sha256Digest::of_bytes(serde_json::to_vec(&semantic).unwrap())
            .hex()
            .into();
    }
    let document = document(json!({
        "schema":"aos.package.transaction","scope":["host","main"],"system":"x86_64-linux",
        "retire":["previous-instance"],"graph":{"schema":"aos.activation.graph",
            "order":[child_id,parent_id],"nodes":{(child_id.clone()):child,(parent_id.clone()):parent}}
    }));
    let html = document.render_html();
    for label in [
        "Selected input",
        "&lt;chosen&gt;",
        "Logical ID",
        "Desired revision",
        "Attempt timeout: 1000 ms",
        "Execution phase: startup",
        "Composes:",
        "Result value from",
        "previous-instance",
    ] {
        assert!(html.contains(label), "missing {label}");
    }
    assert!(!html.contains("<chosen>"));
    assert!(
        document
            .render_plain()
            .contains("Input: {\"message\":\"<chosen>\"}")
    );
    assert!(document.render_plain().contains("Execution phase: startup"));
    require_fragment_links_resolve(&html);
    // Rendering never substitutes a reference catalog for the selected graph.
    assert_eq!(
        document.value()["graph"]["order"],
        json!([child_id, parent_id])
    );
}
