//! Unit tests for activation journal validation, replay, and dependency resolution.

use aos_module_format::graph::{InputOption, identity_key};
use serde_json::json;

use super::*;

#[test]
fn replay_compares_full_contracts_and_previous_state() {
    let graph = super::super::tests::graph(Some("expected"), "instance");
    let document = graph.document().clone();
    let id = &graph.graph().order[0];
    let mut state = State::default();
    state
        .apply(&Event::Begin {
            transaction: "original".into(),
            document: document.clone(),
            retire: vec![],
        })
        .unwrap();
    let original = state.application(id).unwrap();
    state
        .apply(&Event::Started {
            invocation: Box::new(original.clone()),
        })
        .unwrap();
    state
        .apply(&Event::Finished {
            outputs: original.input.clone(),
        })
        .unwrap();

    // Documentation does not affect a desired revision, but it still
    // belongs to the exact contract retained for replay and restoration.
    let mut changed_contract = original.clone();
    changed_contract.effect.inputs.insert(
        "value".into(),
        InputOption {
            description: "substituted contract".into(),
            value_type: original.effect.results["value"].clone(),
        },
    );
    assert!(
        state
            .check(&Event::RestorationStarted {
                invocation: Box::new(changed_contract),
            })
            .is_err()
    );
    state
        .check(&Event::RestorationStarted {
            invocation: Box::new(original),
        })
        .unwrap();

    state.apply(&Event::Commit).unwrap();
    state
        .apply(&Event::Begin {
            transaction: "next".into(),
            document,
            retire: vec![],
        })
        .unwrap();
    let expected = state.application(id).unwrap();
    let decoded: Invocation =
        json::from_slice(&json::to_vec(&expected).unwrap(), "invocation").unwrap();
    state
        .check(&Event::Started {
            invocation: Box::new(decoded),
        })
        .unwrap();

    let mut changed_previous_contract = expected.clone();
    changed_previous_contract
        .previous
        .as_mut()
        .unwrap()
        .effect
        .owner = "another-owner".into();
    let mut changed_previous_input = expected.clone();
    changed_previous_input.previous.as_mut().unwrap().input = json!({"value":"forged"});
    let mut changed_previous_output = expected;
    changed_previous_output.previous.as_mut().unwrap().outputs = json!({"value":"forged"});

    for invocation in [
        changed_previous_contract,
        changed_previous_input,
        changed_previous_output,
    ] {
        assert!(
            state
                .check(&Event::Started {
                    invocation: Box::new(invocation),
                })
                .is_err()
        );
    }
}

fn referenced_graph() -> (CheckedModuleGraph, String, String, String) {
    let template = super::super::tests::graph(Some("template"), "persistent");
    let template = serde_json::to_value(template.graph().nodes.values().next().unwrap()).unwrap();
    let identities: Vec<_> = ["first", "second", "consumer"]
        .into_iter()
        .map(|instance| vec!["test".to_owned(), "echo".to_owned(), instance.to_owned()])
        .collect();
    let keys: Vec<_> = identities
        .iter()
        .map(|identity| identity_key(identity).unwrap())
        .collect();
    let mut nodes = serde_json::Map::new();
    for (index, identity) in identities.iter().enumerate() {
        let mut node = template.clone();
        node["identity"] = json!(identity);
        node["input"] = if index == 2 {
            json!({
                "first": {"_type":"aos-effect-output", "identity":identities[0], "output":"value", "schema":{"kind":"string"}},
                "second": {"_type":"aos-effect-output", "identity":identities[1], "output":"value", "schema":{"kind":"string"}}
            })
        } else {
            json!({"value":format!("producer-{index}")})
        };
        if index == 2 {
            node["input_type"] = json!({"kind":"submodule","open":false,"fields":{
                "first":{"kind":"string"},"second":{"kind":"string"}
            }});
            node["results"] = json!({"first":{"kind":"string"},"second":{"kind":"string"}});
            node["dependencies"] = json!([keys[0], keys[1]]);
        }
        let mut semantic = node.as_object().unwrap().clone();
        semantic.remove("revision");
        semantic.remove("dependencies");
        semantic.remove("inputs");
        node["revision"] =
            json!(aos_core::Sha256Digest::of_bytes(serde_json::to_vec(&semantic).unwrap()).hex());
        nodes.insert(keys[index].clone(), node);
    }
    let graph = CheckedModuleGraph::decode(
        &serde_json::to_vec(&json!({
            "schema":"aos.activation.graph","nodes":nodes,"order":keys
        }))
        .unwrap(),
    )
    .unwrap();
    (graph, keys[0].clone(), keys[1].clone(), keys[2].clone())
}

#[test]
fn begin_validation_rejects_invalid_records_before_mutating_state() {
    let graph = super::super::tests::graph(Some("desired"), "persistent");
    let document = serde_json::to_value(graph.graph()).unwrap();
    let configured = graph.graph().nodes.keys().next().unwrap().clone();
    let mut state = State {
        sequence: 7,
        retired: BTreeSet::from(["already-retired".to_owned()]),
        ..State::default()
    };
    let invalid_records = [
        Event::Begin {
            transaction: String::new(),
            document: document.clone(),
            retire: vec![],
        },
        Event::Begin {
            transaction: "invalid-graph".into(),
            document: json!({}),
            retire: vec![],
        },
        Event::Begin {
            transaction: "duplicate-retirement".into(),
            document: document.clone(),
            retire: vec!["already-retired".into(), "already-retired".into()],
        },
        Event::Begin {
            transaction: "unknown-retirement".into(),
            document: document.clone(),
            retire: vec!["unknown".into()],
        },
        Event::Begin {
            transaction: "configured-retirement".into(),
            document: document.clone(),
            retire: vec![configured],
        },
    ];

    for event in invalid_records {
        assert!(state.check(&event).is_err());
        assert!(state.apply(&event).is_err());
        assert_eq!(state.sequence, 7);
        assert!(state.active.is_none());
        assert!(state.transaction.is_none());
        assert!(state.retire.is_empty());
        assert!(state.transaction_results.is_empty());
    }

    let valid = Event::Begin {
        transaction: "checked-begin".into(),
        document,
        retire: vec!["already-retired".into()],
    };
    state.check(&valid).unwrap();
    state.apply(&valid).unwrap();

    assert_eq!(state.sequence, 8);
    assert_eq!(state.transaction.as_deref(), Some("checked-begin"));
    assert_eq!(state.retire, vec!["already-retired"]);
    assert_eq!(
        state.active.as_ref().unwrap().canonical_bytes().unwrap(),
        graph.canonical_bytes().unwrap()
    );
    assert!(state.apply(&valid).is_err());
    assert_eq!(state.sequence, 8);
    assert_eq!(state.transaction.as_deref(), Some("checked-begin"));
}

#[test]
fn application_resolves_retained_and_fresh_dependencies_without_unrelated_outputs() {
    let (graph, first, second, consumer) = referenced_graph();
    let mut state = State {
        active: Some(graph),
        ..State::default()
    };
    for (id, value) in [(&first, "retained-first"), (&second, "retained-second")] {
        let invocation = state.application(id).unwrap();
        state.retained.insert(
            id.clone(),
            Retained {
                invocation,
                outputs: json!({"value":value}),
            },
        );
    }
    let old = state.application(&consumer).unwrap();
    state.retained.insert(
        consumer.clone(),
        Retained {
            invocation: old.clone(),
            outputs: json!({"first":"old","second":"old"}),
        },
    );
    let mut unrelated = old.clone();
    unrelated.id = "unrelated-persistent-orphan".into();
    state.retained.insert(
        unrelated.id.clone(),
        Retained {
            invocation: unrelated,
            outputs: json!({"large": "x".repeat(1_048_576)}),
        },
    );
    state
        .transaction_results
        .insert(first.clone(), json!({"value":"fresh-first"}));
    state.transaction_results.insert(
        "unrelated-completed".into(),
        json!({"large":"y".repeat(1_048_576)}),
    );

    let resolved = state.application(&consumer).unwrap();

    assert_eq!(
        old.input,
        json!({"first":"retained-first","second":"retained-second"})
    );
    assert_eq!(
        resolved.input,
        json!({"first":"fresh-first","second":"retained-second"})
    );
    assert_eq!(resolved.previous.as_ref().unwrap().revision, old.revision);
    assert_eq!(resolved.previous.as_ref().unwrap().input, old.input);
    state.retained.remove("unrelated-persistent-orphan");
    state.transaction_results.remove("unrelated-completed");
    let without_unrelated = state.application(&consumer).unwrap();
    assert_eq!(resolved.input, without_unrelated.input);
    assert_eq!(resolved.revision, without_unrelated.revision);

    state
        .transaction_results
        .insert(second, json!({"value":"retained-second"}));
    state
        .check(&Event::Started {
            invocation: Box::new(resolved.clone()),
        })
        .unwrap();
    let mut forged = resolved;
    forged.input["first"] = json!("retained-first");
    assert!(
        state
            .check(&Event::Started {
                invocation: Box::new(forged)
            })
            .is_err()
    );
}
