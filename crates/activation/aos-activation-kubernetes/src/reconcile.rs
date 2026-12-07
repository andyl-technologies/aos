//! Kubernetes object observation, server-side apply, pruning, and release.

use super::*;

pub(super) fn observe<'a>(
    observation_schema: &'a str,
    capability: &Capability,
    desired: &'a AggregateRequest,
    owner: &str,
) -> Result<Observation<'a>, KubernetesProviderError> {
    let mut objects = BTreeMap::new();
    let mut all_absent = true;
    let mut all_current = true;
    for object in all_objects(desired) {
        let live = get_object(capability, object)?;
        let observation = match live {
            None => {
                all_current = false;
                ObjectObservation {
                    state: "absent",
                    revision: None,
                    uid: None,
                    resource_version: None,
                }
            }
            Some(live) => {
                all_absent = false;
                let owned = live
                    .metadata
                    .annotations
                    .get(OWNER_ANNOTATION)
                    .map(String::as_str)
                    == Some(owner);
                let revision = live
                    .metadata
                    .annotations
                    .get(REVISION_ANNOTATION)
                    .and_then(|value| Sha256Digest::parse(value).ok());
                let expected: Value = serde_json::from_str(&object.content)?;
                let current = owned
                    && revision == Some(desired_revision(object))
                    && contains_desired(&live.document, &expected);
                all_current &= current;
                ObjectObservation {
                    state: if !owned {
                        "foreign"
                    } else if current {
                        "current"
                    } else {
                        "drifted"
                    },
                    revision,
                    uid: Some(live.metadata.uid),
                    resource_version: Some(live.metadata.resource_version),
                }
            }
        };
        objects.insert(object.key.clone(), observation);
    }
    let state = if all_current {
        "current"
    } else if all_absent {
        "absent"
    } else {
        "drifted"
    };
    Ok(Observation {
        schema: observation_schema,
        expected: desired,
        cluster: ClusterObservation {
            available: true,
            incarnation: Some(capability.cluster_incarnation.clone()),
            kubeconfig_digest: Some(capability.kubeconfig_digest),
        },
        objects,
        state,
    })
}

// Server defaulting may add fields; every explicitly desired field must still match.
pub(super) fn contains_desired(observed: &Value, desired: &Value) -> bool {
    match (observed, desired) {
        (Value::Object(observed), Value::Object(desired)) => desired.iter().all(|(name, value)| {
            observed
                .get(name)
                .is_some_and(|observed| contains_desired(observed, value))
        }),
        _ => observed == desired,
    }
}

pub(super) fn get_object(
    capability: &Capability,
    object: &KubernetesObject,
) -> Result<Option<LiveObject>, KubernetesProviderError> {
    let mut arguments = vec![
        "get",
        object.kind.as_str(),
        object.name.as_str(),
        "--ignore-not-found",
        "--output=json",
    ];
    if let Some(namespace) = &object.namespace {
        arguments.extend(["--namespace", namespace.as_str()]);
    }
    let bytes = capability.run(&arguments, None)?;
    if bytes.iter().all(u8::is_ascii_whitespace) {
        return Ok(None);
    }

    let mut live: LiveObject = serde_json::from_slice(&bytes)?;
    live.document = serde_json::from_slice(&bytes)?;
    if live.api_version != object.api_version
        || live.kind != object.kind
        || live.metadata.name != object.name
        || live.metadata.namespace != object.namespace
    {
        return Err(invalid("Kubernetes API returned another object identity"));
    }
    Ok(Some(live))
}

pub(super) fn apply(
    observation_schema: &str,
    capability: &Capability,
    desired: &AggregateRequest,
    owner: &str,
    prior_receipt: Option<&Receipt>,
) -> Result<(), KubernetesProviderError> {
    for object in all_objects(desired) {
        if let Some(live) = get_object(capability, object)?
            && live
                .metadata
                .annotations
                .get(OWNER_ANNOTATION)
                .map(String::as_str)
                != Some(owner)
        {
            return Err(invalid("refusing to replace a foreign Kubernetes object"));
        }
    }
    for object in all_objects(desired) {
        let document = desired_document(object, owner)?;
        capability.run(
            &[
                "apply",
                "--server-side",
                "--field-manager=aos",
                "--filename=-",
                "--output=json",
            ],
            Some(&document),
        )?;
    }
    if let Some(receipt) = prior_receipt {
        prune_retired_objects(capability, desired, owner, receipt)?;
    }
    if observe(observation_schema, capability, desired, owner)?.state != "current" {
        return Err(invalid(
            "Kubernetes object set did not converge after apply",
        ));
    }
    Ok(())
}

pub(super) fn prune_retired_objects(
    capability: &Capability,
    desired: &AggregateRequest,
    owner: &str,
    receipt: &Receipt,
) -> Result<(), KubernetesProviderError> {
    let mut retired = Vec::new();
    for (key, retained) in &receipt.objects {
        if all_objects(desired).any(|object| retained.matches(object)) {
            continue;
        }
        let object = retained.as_object(key);
        let Some(live) = get_object(capability, &object)? else {
            continue;
        };
        if live
            .metadata
            .annotations
            .get(OWNER_ANNOTATION)
            .map(String::as_str)
            != Some(owner)
            || live
                .metadata
                .annotations
                .get(REVISION_ANNOTATION)
                .map(String::as_str)
                != Some(retained.revision.as_str())
        {
            return Err(invalid(
                "refusing to prune a retired Kubernetes object with changed ownership",
            ));
        }
        if retained.uid != live.metadata.uid {
            return Err(invalid("refusing to prune a replacement Kubernetes object"));
        }
        retired.push((object, live));
    }
    for (object, live) in retired {
        delete_with_preconditions(capability, &object, &live)?;
    }
    Ok(())
}

pub(super) fn release(
    observation_schema: &str,
    capability: &Capability,
    desired: &AggregateRequest,
    owner: &str,
    receipt: &Receipt,
) -> Result<(), KubernetesProviderError> {
    let mut retained_objects = Vec::new();
    for object in all_objects(desired) {
        let Some(live) = get_object(capability, object)? else {
            continue;
        };
        if live
            .metadata
            .annotations
            .get(OWNER_ANNOTATION)
            .map(String::as_str)
            != Some(owner)
        {
            return Err(invalid("refusing to delete a foreign Kubernetes object"));
        }
        if live
            .metadata
            .annotations
            .get(REVISION_ANNOTATION)
            .map(String::as_str)
            != Some(desired_revision(object).to_string().as_str())
        {
            return Err(invalid(
                "refusing to delete a Kubernetes object at another revision",
            ));
        }
        let retained = receipt
            .objects
            .get(&object.key)
            .ok_or_else(|| invalid("Kubernetes receipt omitted a desired object"))?;
        if retained.uid != live.metadata.uid {
            return Err(invalid(
                "refusing to delete a replacement Kubernetes object",
            ));
        }
        retained_objects.push((object, live));
    }
    for (object, live) in retained_objects {
        delete_with_preconditions(capability, object, &live)?;
    }
    if observe(observation_schema, capability, desired, owner)?.state != "absent" {
        return Err(invalid(
            "Kubernetes object set remained present after release",
        ));
    }
    Ok(())
}

pub(super) fn delete_with_preconditions(
    capability: &Capability,
    object: &KubernetesObject,
    live: &LiveObject,
) -> Result<(), KubernetesProviderError> {
    if live.metadata.uid.is_empty() || live.metadata.resource_version.is_empty() {
        return Err(invalid(
            "Kubernetes delete requires UID and resource-version preconditions",
        ));
    }
    let resource_url = discover_resource_url(capability, object)?;
    let options = delete_options(live)?;
    capability.run(
        &["delete", "--raw", &resource_url, "-f", "-"],
        Some(&options),
    )?;
    Ok(())
}

pub(super) fn delete_options(live: &LiveObject) -> Result<Vec<u8>, KubernetesProviderError> {
    aos_core::json::to_vec(&serde_json::json!({
        "apiVersion": "v1",
        "kind": "DeleteOptions",
        "preconditions": {
            "resourceVersion": live.metadata.resource_version,
            "uid": live.metadata.uid,
        },
        "propagationPolicy": "Foreground",
    }))
    .map_err(|error| invalid(error.to_string()))
}

pub(super) fn discover_resource_url(
    capability: &Capability,
    object: &KubernetesObject,
) -> Result<String, KubernetesProviderError> {
    let (prefix, expected_group_version) =
        if let Some((group, version)) = object.api_version.split_once('/') {
            (
                format!("/apis/{group}/{version}"),
                object.api_version.as_str(),
            )
        } else {
            (
                format!("/api/{}", object.api_version),
                object.api_version.as_str(),
            )
        };
    let output = capability.run(&["get", "--raw", &prefix], None)?;
    let discovery: Value = serde_json::from_slice(&output)?;
    if discovery.get("groupVersion").and_then(Value::as_str) != Some(expected_group_version) {
        return Err(invalid(
            "Kubernetes discovery returned another API group version",
        ));
    }
    let resources = discovery
        .get("resources")
        .and_then(Value::as_array)
        .ok_or_else(|| invalid("Kubernetes discovery has no resource list"))?;
    let namespaced = object.namespace.is_some();
    let matches = resources
        .iter()
        .filter(|candidate| {
            candidate.get("kind").and_then(Value::as_str) == Some(object.kind.as_str())
                && candidate.get("namespaced").and_then(Value::as_bool) == Some(namespaced)
                && candidate
                    .get("name")
                    .and_then(Value::as_str)
                    .is_some_and(|name| !name.contains('/'))
        })
        .collect::<Vec<_>>();
    let [mapping] = matches.as_slice() else {
        return Err(invalid(
            "Kubernetes kind does not resolve to one exact API resource",
        ));
    };
    let plural = mapping
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| invalid("Kubernetes API resource has no name"))?;
    Ok(match &object.namespace {
        Some(namespace) => format!("{prefix}/namespaces/{namespace}/{plural}/{}", object.name),
        None => format!("{prefix}/{plural}/{}", object.name),
    })
}

