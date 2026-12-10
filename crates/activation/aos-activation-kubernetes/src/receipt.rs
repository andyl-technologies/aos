//! Durable Kubernetes activation receipt persistence and bounded file I/O.

use super::*;

pub(super) fn receipt_path(invocation: &Invocation) -> Result<PathBuf, KubernetesProviderError> {
    let digest =
        Sha256Digest::of_canonical("aos.kubernetes.object-set-receipt-path/v1", &invocation.id)
            .map_err(|error| invalid(error.to_string()))?;
    Ok(Path::new(STATE_ROOT).join(format!("{}.json", digest.hex())))
}

pub(super) fn write_receipt(
    observation_schema: &str,
    invocation: &Invocation,
    capability: &Capability,
    desired: &AggregateRequest,
    owner: &str,
) -> Result<(), KubernetesProviderError> {
    let observation = observe(observation_schema, capability, desired, owner)?;
    if observation.state != "current" {
        return Err(invalid(
            "cannot publish a receipt for a noncurrent object set",
        ));
    }
    let mut objects = BTreeMap::new();
    for (key, observed) in observation.objects {
        let object = all_objects(desired)
            .find(|object| object.key == key)
            .ok_or_else(|| invalid("current observation has an unknown object key"))?;
        objects.insert(
            key,
            ObjectReceipt {
                api_version: object.api_version.clone(),
                kind: object.kind.clone(),
                namespace: object.namespace.clone(),
                name: object.name.clone(),
                uid: observed
                    .uid
                    .ok_or_else(|| invalid("current object has no UID"))?,
                resource_version: observed
                    .resource_version
                    .ok_or_else(|| invalid("current object has no resource version"))?,
                revision: observed
                    .revision
                    .ok_or_else(|| invalid("current object has no revision"))?
                    .to_string(),
            },
        );
    }
    let receipt = Receipt {
        schema: RECEIPT_SCHEMA.into(),
        revision: invocation.revision.clone(),
        cluster_incarnation: capability.cluster_incarnation.clone(),
        kubeconfig_digest: capability.kubeconfig_digest,
        objects,
    };
    atomic_write(
        &receipt_path(invocation)?,
        &aos_core::json::to_vec(&receipt).map_err(|error| invalid(error.to_string()))?,
    )
}

pub(super) fn read_receipt(
    invocation: &Invocation,
    capability: &Capability,
    desired: &AggregateRequest,
) -> Result<Receipt, KubernetesProviderError> {
    let receipt = read_retained_receipt(invocation, capability)?
        .ok_or_else(|| invalid("Kubernetes object-set receipt is absent"))?;
    let expected_revision = invocation.revision.clone();
    let desired_keys = all_objects(desired)
        .map(|object| object.key.as_str())
        .collect::<BTreeSet<_>>();
    let retained_keys = receipt
        .objects
        .keys()
        .map(String::as_str)
        .collect::<BTreeSet<_>>();
    if receipt.revision != expected_revision || retained_keys != desired_keys {
        return Err(invalid(
            "Kubernetes receipt differs from the exact retained object set",
        ));
    }
    for object in all_objects(desired) {
        let retained = receipt
            .objects
            .get(&object.key)
            .ok_or_else(|| invalid("Kubernetes receipt omitted a desired object"))?;
        if !retained.matches(object)
            || retained.revision != desired_revision(object).to_string()
            || retained.uid.is_empty()
            || retained.resource_version.is_empty()
        {
            return Err(invalid(
                "Kubernetes receipt object identity or revision is invalid",
            ));
        }
    }
    Ok(receipt)
}

pub(super) fn read_retained_receipt(
    invocation: &Invocation,
    capability: &Capability,
) -> Result<Option<Receipt>, KubernetesProviderError> {
    let bytes = match read_bounded(&receipt_path(invocation)?, MAX_DOCUMENT_BYTES) {
        Ok(bytes) => bytes,
        Err(KubernetesProviderError::Io(error)) if error.kind() == io::ErrorKind::NotFound => {
            return Ok(None);
        }
        Err(error) => return Err(error),
    };
    let receipt: Receipt = serde_json::from_slice(&bytes)?;
    let identities = receipt
        .objects
        .values()
        .map(ObjectReceipt::identity)
        .collect::<BTreeSet<_>>();
    let valid_objects = receipt.objects.values().all(|object| {
        !object.api_version.is_empty()
            && !object.kind.is_empty()
            && !object.name.is_empty()
            && !object.uid.is_empty()
            && !object.resource_version.is_empty()
            && Sha256Digest::parse(&object.revision).is_ok()
    });
    if receipt.schema != RECEIPT_SCHEMA
        || receipt.cluster_incarnation != capability.cluster_incarnation
        || receipt.kubeconfig_digest != capability.kubeconfig_digest
        || identities.len() != receipt.objects.len()
        || !valid_objects
    {
        return Err(invalid(
            "Kubernetes receipt differs from the retained provider context",
        ));
    }
    Ok(Some(receipt))
}

impl ObjectReceipt {
    fn identity(&self) -> (&str, &str, Option<&str>, &str) {
        (
            self.api_version.as_str(),
            self.kind.as_str(),
            self.namespace.as_deref(),
            self.name.as_str(),
        )
    }

    pub(super) fn matches(&self, object: &KubernetesObject) -> bool {
        self.identity()
            == (
                object.api_version.as_str(),
                object.kind.as_str(),
                object.namespace.as_deref(),
                object.name.as_str(),
            )
    }

    pub(super) fn as_object(&self, key: &str) -> KubernetesObject {
        KubernetesObject {
            key: key.to_owned(),
            api_version: self.api_version.clone(),
            kind: self.kind.clone(),
            namespace: self.namespace.clone(),
            name: self.name.clone(),
            content: String::new(),
        }
    }
}

pub(super) fn remove_receipt(invocation: &Invocation) -> Result<(), KubernetesProviderError> {
    match fs::remove_file(receipt_path(invocation)?) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

pub(crate) fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), KubernetesProviderError> {
    let parent = path
        .parent()
        .ok_or_else(|| invalid("receipt path has no parent"))?;
    fs::create_dir_all(parent)?;
    aos_fs::write_atomic(path, bytes, aos_fs::AtomicWriteOptions::new().mode(0o600)).map_err(
        |error| match error {
            aos_fs::FsError::Io { source, .. } => KubernetesProviderError::Io(source),
            other => invalid(other.to_string()),
        },
    )
}

pub(crate) fn read_bounded(path: &Path, maximum: u64) -> Result<Vec<u8>, KubernetesProviderError> {
    let max_bytes = usize::try_from(maximum).unwrap_or(usize::MAX);
    aos_fs::read_regular(path, aos_fs::RegularReadOptions::follow(max_bytes)).map_err(|error| {
        match error {
            aos_fs::FsError::ExceedsLimit { .. } => invalid("file exceeds its declared byte bound"),
            aos_fs::FsError::Io { source, .. } => KubernetesProviderError::Io(source),
            other => invalid(other.to_string()),
        }
    })
}

pub(super) fn required_string(value: &Value, path: &[&str]) -> Result<String, KubernetesProviderError> {
    let mut current = value;
    for component in path {
        current = current
            .get(*component)
            .ok_or_else(|| invalid("Kubernetes response omitted a required field"))?;
    }
    current
        .as_str()
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| invalid("Kubernetes response field is not a nonempty string"))
}

pub(crate) fn invalid(message: impl Into<String>) -> KubernetesProviderError {
    KubernetesProviderError::Invalid(message.into())
}

