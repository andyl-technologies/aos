//! Unit tests for the Kubernetes activation provider.

use super::*;
use crate::reconcile::{contains_desired, delete_options};

fn object() -> KubernetesObject {
    KubernetesObject {
        key: "gateway".into(),
        api_version: "v1".into(),
        kind: "ConfigMap".into(),
        namespace: Some("default".into()),
        name: "gateway".into(),
        content: r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"gateway","namespace":"default"},"spec":{}}"#.into(),
    }
}

#[test]
fn object_identity_and_canonical_content_are_checked_together() {
    let desired = AggregateRequest {
        kubeconfig: "/etc/rancher/k3s/k3s.yaml".into(),
        object_sets: BTreeMap::from([(
            "gateway".into(),
            ObjectSetRequest {
                objects: vec![object()],
            },
        )]),
    };

    assert!(validate_desired(&desired).is_ok());

    let mut reserved = desired.clone();
    let reserved_gateway = reserved.object_sets.get_mut("gateway").unwrap();
    reserved_gateway.objects[0].content = r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"annotations":{"aos.andyl.com/object-set-owner":"forged"},"name":"gateway","namespace":"default"},"spec":{}}"#.into();
    assert!(validate_desired(&reserved).is_err());

    let mut changed = desired;
    let changed_gateway = changed.object_sets.get_mut("gateway").unwrap();
    changed_gateway.objects[0].name = "other".into();
    assert!(validate_desired(&changed).is_err());
}

#[test]
fn desired_document_adds_only_provider_annotations() {
    let document = desired_document(&object(), "owner").expect("object renders");
    let parsed: Value = serde_json::from_slice(&document).expect("object parses");

    assert_eq!(parsed["metadata"]["annotations"][OWNER_ANNOTATION], "owner");
    assert_eq!(
        parsed["metadata"]["annotations"][REVISION_ANNOTATION],
        desired_revision(&object()).to_string()
    );
}

#[test]
fn delete_options_bind_uid_and_resource_version() {
    let live = LiveObject {
        document: Value::Null,
        api_version: "v1".into(),
        kind: "ConfigMap".into(),
        metadata: LiveMetadata {
            name: "gateway".into(),
            namespace: Some("default".into()),
            uid: "uid-123".into(),
            resource_version: "456".into(),
            annotations: BTreeMap::new(),
        },
    };

    let options = delete_options(&live).expect("delete options render");
    let options: Value = serde_json::from_slice(&options).expect("delete options parse");

    assert_eq!(options["preconditions"]["uid"], "uid-123");
    assert_eq!(options["preconditions"]["resourceVersion"], "456");
    assert_eq!(options["propagationPolicy"], "Foreground");
}

#[test]
fn retained_identity_distinguishes_removed_objects_from_updated_content() {
    let object = object();
    let retained = ObjectReceipt {
        api_version: object.api_version.clone(),
        kind: object.kind.clone(),
        namespace: object.namespace.clone(),
        name: object.name.clone(),
        uid: "uid-123".into(),
        resource_version: "456".into(),
        revision: desired_revision(&object).to_string(),
    };

    assert!(retained.matches(&object));

    let mut updated_content = object.clone();
    updated_content.content = r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"gateway","namespace":"default"},"spec":{"updated":true}}"#.into();
    assert!(retained.matches(&updated_content));

    let mut replacement = object;
    replacement.name = "replacement".into();
    assert!(!retained.matches(&replacement));
}

#[test]
fn observation_checks_owned_fields_while_allowing_server_defaults() {
    let desired = serde_json::json!({"spec":{"replicas":2}});
    let observed = serde_json::json!({"spec":{"replicas":2,"defaulted":true},"status":{}});
    assert!(contains_desired(&observed, &desired));

    let drifted = serde_json::json!({"spec":{"replicas":3,"defaulted":true}});
    assert!(!contains_desired(&drifted, &desired));
}
