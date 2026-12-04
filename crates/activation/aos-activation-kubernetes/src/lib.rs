//! Native module handlers for K3s configuration and Kubernetes object sets.
//!
//! The module runtime supplies fully resolved inputs and retained previous state.
//! Kubernetes mutations retain exact cluster identity and object UID receipts;
//! teardown uses ownership annotations and API preconditions to reject replacements.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use aos_activation::activation::{Action, Invocation};
use aos_core::Sha256Digest;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;

mod configuration;

const MAX_DOCUMENT_BYTES: u64 = 256 * 1024;
const RECEIPT_SCHEMA: &str = "aos.kubernetes.object-set-receipt/v1";
const OWNER_ANNOTATION: &str = "aos.andyl.com/object-set-owner";
const REVISION_ANNOTATION: &str = "aos.andyl.com/object-revision";
const STATE_ROOT: &str = "/var/lib/aos/ability-runtime/kubernetes-object-set";
const MAX_KUBECONFIG_BYTES: u64 = 1024 * 1024;

/// Reports invalid contracts, unavailable Kubernetes operations, and state I/O failures.
#[derive(Debug, Error)]
pub enum KubernetesProviderError {
    /// The checked request differs from the package-owned contract.
    #[error("invalid Kubernetes object-set request: {0}")]
    Invalid(String),
    /// A filesystem or child-process operation failed.
    #[error("Kubernetes object-set operation failed: {0}")]
    Io(#[from] io::Error),
    /// A protocol or Kubernetes document could not be decoded.
    #[error("Kubernetes object-set document error: {0}")]
    Json(#[from] serde_json::Error),
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct AggregateRequest {
    kubeconfig: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    object_sets: BTreeMap<String, ObjectSetRequest>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct ObjectSetRequest {
    objects: Vec<KubernetesObject>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct KubernetesObject {
    key: String,
    api_version: String,
    kind: String,
    namespace: Option<String>,
    name: String,
    content: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    schema: String,
    revision: String,
    cluster_incarnation: String,
    kubeconfig_digest: Sha256Digest,
    objects: BTreeMap<String, ObjectReceipt>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct ObjectReceipt {
    api_version: String,
    kind: String,
    namespace: Option<String>,
    name: String,
    uid: String,
    resource_version: String,
    revision: String,
}

#[derive(Clone, Debug, Deserialize)]
struct LiveObject {
    #[serde(skip)]
    document: Value,
    #[serde(rename = "apiVersion")]
    api_version: String,
    kind: String,
    metadata: LiveMetadata,
}

#[derive(Clone, Debug, Deserialize)]
struct LiveMetadata {
    name: String,
    namespace: Option<String>,
    uid: String,
    #[serde(rename = "resourceVersion")]
    resource_version: String,
    #[serde(default)]
    annotations: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Serialize)]
struct Observation<'a> {
    schema: &'a str,
    expected: &'a AggregateRequest,
    cluster: ClusterObservation,
    objects: BTreeMap<String, ObjectObservation>,
    state: &'static str,
}

#[derive(Clone, Debug, Serialize)]
struct ClusterObservation {
    available: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    incarnation: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    kubeconfig_digest: Option<Sha256Digest>,
}

#[derive(Clone, Debug, Serialize)]
struct ObjectObservation {
    state: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    revision: Option<Sha256Digest>,
    #[serde(skip_serializing_if = "Option::is_none")]
    uid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    resource_version: Option<String>,
}

/// Executes one native `apply`, `remove`, or `observe` invocation.
///
/// # Errors
/// Returns an error for invalid input, ownership conflicts, unavailable cluster
/// operations, or failed durable receipt writes.
pub fn run_from_process() -> Result<(), KubernetesProviderError> {
    let arguments = std::env::args().skip(1).collect::<Vec<_>>();
    let [operation] = arguments.as_slice() else {
        return Err(invalid("expected one apply, remove, or observe argument"));
    };
    if !matches!(operation.as_str(), "apply" | "remove" | "observe") {
        return Err(invalid("unsupported module handler operation"));
    }

    let mut input = Vec::new();
    io::stdin()
        .take(MAX_DOCUMENT_BYTES + 1)
        .read_to_end(&mut input)?;
    if input.len() as u64 > MAX_DOCUMENT_BYTES {
        return Err(invalid("module invocation exceeds its byte bound"));
    }
    let invocation: Invocation = serde_json::from_slice(&input)?;
    let output = match invocation
        .effect
        .identity
        .iter()
        .rev()
        .nth(2)
        .map(String::as_str)
        .unwrap_or("")
    {
        "kubernetes" => invoke(&invocation, operation)?,
        "k3sConfiguration" => configuration::invoke(&invocation, operation)?,
        _ => return Err(invalid("unknown Kubernetes operation ability")),
    };
    io::stdout().write_all(&serde_json::to_vec(&output)?)?;
    Ok(())
}

fn invoke(invocation: &Invocation, operation: &str) -> Result<Value, KubernetesProviderError> {
    let desired: AggregateRequest = serde_json::from_value(invocation.input.clone())?;
    validate_desired(&desired)?;
    if !Path::new(&desired.kubeconfig).is_absolute() {
        return Err(invalid("kubeconfig must have an absolute path"));
    }
    let capability = Capability::acquire(&desired.kubeconfig, invocation.effect.timeout_ms)?;
    let owner = Sha256Digest::of_bytes(invocation.id.as_bytes()).to_string();
    validate_intent(invocation, &capability)?;
    let receipt = read_retained_receipt(invocation, &capability)?;
    let observation = observe("aos.kubernetes.objects/v1", &capability, &desired, &owner)?;

    if operation == "observe" {
        let status = if observation
            .objects
            .values()
            .any(|object| object.state == "foreign")
        {
            "indeterminate"
        } else if invocation.action == Action::Remove
            && (observation.state == "absent" || observation.objects.is_empty())
        {
            "absent"
        } else if invocation.action == Action::Apply
            && observation.state == "current"
            && receipt
                .as_ref()
                .is_some_and(|receipt| receipt.revision == invocation.revision)
        {
            return Ok(serde_json::json!({"status":"current", "outputs": outputs(&capability)}));
        } else {
            "retry-safe"
        };
        return Ok(serde_json::json!({"status":status}));
    }

    if operation == "apply" {
        // Establish writable durable state before changing the remote cluster.
        let intent_path = receipt_path(invocation)?.with_extension("intent.json");
        atomic_write(
            &intent_path,
            &aos_core::json::to_vec(&serde_json::json!({
                "revision":invocation.revision,
                "cluster":capability.cluster_incarnation,
                "kubeconfig_digest":capability.kubeconfig_digest,
            }))
            .map_err(|error| invalid(error.to_string()))?,
        )?;
        apply(
            "aos.kubernetes.objects/v1",
            &capability,
            &desired,
            &owner,
            receipt.as_ref(),
        )?;
        write_receipt(
            "aos.kubernetes.objects/v1",
            invocation,
            &capability,
            &desired,
            &owner,
        )?;
        return Ok(outputs(&capability));
    }
    if observation.state != "absent" && !observation.objects.is_empty() {
        let receipt = read_receipt(invocation, &capability, &desired)?;
        release(
            "aos.kubernetes.objects/v1",
            &capability,
            &desired,
            &owner,
            &receipt,
        )?;
    }
    remove_receipt(invocation)?;
    let intent_path = receipt_path(invocation)?.with_extension("intent.json");
    match fs::remove_file(intent_path) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    Ok(serde_json::json!({}))
}

fn validate_intent(
    invocation: &Invocation,
    capability: &Capability,
) -> Result<(), KubernetesProviderError> {
    let path = receipt_path(invocation)?.with_extension("intent.json");
    let bytes = match read_bounded(&path, MAX_DOCUMENT_BYTES) {
        Ok(bytes) => bytes,
        Err(KubernetesProviderError::Io(error)) if error.kind() == io::ErrorKind::NotFound => {
            return Ok(());
        }
        Err(error) => return Err(error),
    };
    let intent: Value = serde_json::from_slice(&bytes)?;
    if intent.get("cluster").and_then(Value::as_str)
        != Some(capability.cluster_incarnation.as_str())
        || intent.get("kubeconfig_digest")
            != Some(&Value::String(capability.kubeconfig_digest.to_string()))
    {
        return Err(invalid(
            "interrupted Kubernetes mutation belongs to another cluster capability",
        ));
    }
    Ok(())
}

fn outputs(capability: &Capability) -> Value {
    serde_json::json!({"cluster": capability.cluster_incarnation})
}

struct Capability {
    executable: PathBuf,
    kubeconfig: PathBuf,
    kubeconfig_digest: Sha256Digest,
    cluster_incarnation: String,
    timeout_millis: u64,
}

impl Capability {
    fn acquire(
        kubeconfig_path: &str,
        timeout_millis: u64,
    ) -> Result<Self, KubernetesProviderError> {
        let executable = sibling_executable()?;
        let kubeconfig = PathBuf::from(kubeconfig_path);
        let metadata = fs::symlink_metadata(&kubeconfig)?;
        if !metadata.file_type().is_file() {
            return Err(invalid("kubeconfig is not a regular file"));
        }
        let bytes = read_bounded(&kubeconfig, MAX_KUBECONFIG_BYTES)?;
        let kubeconfig_digest = Sha256Digest::of_bytes(bytes);
        let mut capability = Self {
            executable,
            kubeconfig,
            kubeconfig_digest,
            cluster_incarnation: String::new(),
            timeout_millis,
        };
        let namespace =
            capability.run(&["get", "namespace", "kube-system", "--output=json"], None)?;
        let value: Value = serde_json::from_slice(&namespace)?;
        capability.cluster_incarnation = required_string(&value, &["metadata", "uid"])?;
        Ok(capability)
    }

    fn run(
        &self,
        arguments: &[&str],
        input: Option<&[u8]>,
    ) -> Result<Vec<u8>, KubernetesProviderError> {
        let timeout = self.timeout_millis.clamp(1, 30_000);
        let mut command = Command::new(&self.executable);
        command
            .env_clear()
            .arg("kubectl")
            .arg("--kubeconfig")
            .arg(&self.kubeconfig)
            .arg(format!("--request-timeout={timeout}ms"))
            .args(arguments)
            .stdin(if input.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = command.spawn()?;
        if let Some(input) = input {
            child
                .stdin
                .take()
                .ok_or_else(|| invalid("kubectl stdin was not created"))?
                .write_all(input)?;
        }
        let output = child.wait_with_output()?;
        if !output.status.success() {
            return Err(invalid(format!(
                "k3s kubectl failed: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            )));
        }
        if output.stdout.len() as u64 > MAX_DOCUMENT_BYTES {
            return Err(invalid(
                "kubectl response exceeds the canonical document bound",
            ));
        }
        Ok(output.stdout)
    }
}

fn sibling_executable() -> Result<PathBuf, KubernetesProviderError> {
    let executable = std::env::current_exe()?;
    let sibling = executable
        .parent()
        .ok_or_else(|| invalid("handler executable has no parent"))?
        .join("k3s");
    if !fs::symlink_metadata(&sibling)?.file_type().is_symlink() {
        return Err(invalid(
            "package-owned k3s executable is not an authenticated sibling link",
        ));
    }
    Ok(sibling)
}

fn validate_desired(desired: &AggregateRequest) -> Result<(), KubernetesProviderError> {
    let mut keys = BTreeSet::new();
    let mut identities = BTreeSet::new();
    for object_set in desired.object_sets.values() {
        for object in &object_set.objects {
            if !keys.insert(object.key.clone()) {
                return Err(invalid("Kubernetes object keys are not globally unique"));
            }
            let identity = (
                &object.api_version,
                &object.kind,
                &object.namespace,
                &object.name,
            );
            if !identities.insert(identity) {
                return Err(invalid("Kubernetes API object identities are not unique"));
            }
            let value: Value = serde_json::from_str(&object.content)?;
            if aos_core::json::to_vec(&value).map_err(|error| invalid(error.to_string()))?
                != object.content.as_bytes()
            {
                return Err(invalid("Kubernetes object content is not canonical JSON"));
            }
            validate_object_identity(object, &value)?;
        }
    }
    Ok(())
}

fn validate_object_identity(
    object: &KubernetesObject,
    value: &Value,
) -> Result<(), KubernetesProviderError> {
    let metadata = value
        .get("metadata")
        .and_then(Value::as_object)
        .ok_or_else(|| invalid("Kubernetes object has no metadata object"))?;
    let namespace = metadata
        .get("namespace")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let reserved_annotation = metadata
        .get("annotations")
        .and_then(Value::as_object)
        .is_some_and(|annotations| {
            annotations.contains_key(OWNER_ANNOTATION)
                || annotations.contains_key(REVISION_ANNOTATION)
        });
    if value.get("apiVersion").and_then(Value::as_str) != Some(&object.api_version)
        || value.get("kind").and_then(Value::as_str) != Some(&object.kind)
        || metadata.get("name").and_then(Value::as_str) != Some(&object.name)
        || namespace != object.namespace
        || metadata.contains_key("uid")
        || metadata.contains_key("resourceVersion")
        || reserved_annotation
    {
        return Err(invalid(
            "Kubernetes object content differs from its declared identity",
        ));
    }
    Ok(())
}

fn all_objects(desired: &AggregateRequest) -> impl Iterator<Item = &KubernetesObject> {
    desired
        .object_sets
        .values()
        .flat_map(|object_set| object_set.objects.iter())
}

fn desired_revision(object: &KubernetesObject) -> Sha256Digest {
    Sha256Digest::separated("aos.kubernetes.object/v1", object.content.as_bytes())
}

fn desired_document(
    object: &KubernetesObject,
    owner: &str,
) -> Result<Vec<u8>, KubernetesProviderError> {
    let mut document: Value = serde_json::from_str(&object.content)?;
    let metadata = document
        .get_mut("metadata")
        .and_then(Value::as_object_mut)
        .ok_or_else(|| invalid("Kubernetes object has no mutable metadata"))?;
    let annotations = metadata
        .entry("annotations")
        .or_insert_with(|| Value::Object(Map::new()))
        .as_object_mut()
        .ok_or_else(|| invalid("Kubernetes metadata annotations is not an object"))?;
    annotations.insert(OWNER_ANNOTATION.into(), Value::String(owner.into()));
    annotations.insert(
        REVISION_ANNOTATION.into(),
        Value::String(desired_revision(object).to_string()),
    );
    aos_core::json::to_vec(&document).map_err(|error| invalid(error.to_string()))
}


mod receipt;
mod reconcile;
#[cfg(test)]
mod tests;

pub(crate) use receipt::{atomic_write, invalid, read_bounded};
use receipt::{read_receipt, read_retained_receipt, receipt_path, remove_receipt, required_string, write_receipt};
use reconcile::{apply, observe, release};
