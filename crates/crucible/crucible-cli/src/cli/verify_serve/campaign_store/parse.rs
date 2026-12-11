//! Deployment-file parsers and secure filesystem checks for campaign stores.

use super::*;

pub(super) fn resolve_ref_backend(
    ref_directory: Option<PathBuf>,
    s3_ref: Option<AuthoredS3RefBackend>,
) -> Result<ResolvedRefBackend, CliError> {
    match (ref_directory, s3_ref) {
        (Some(path), None) => Ok(ResolvedRefBackend::Directory(path)),
        (None, Some(refs)) => Ok(ResolvedRefBackend::S3(refs.resolve()?)),
        _ => Err(campaign_store_error(
            "version-two deployment requires exactly one of ref_directory or s3_ref",
        )),
    }
}

impl AuthoredStoreNodeSpec {
    pub(super) fn into_store(self, user_id: u32, group_id: u32) -> Result<StoreNodeSpec, CliError> {
        match self {
            Self::Directory { root } => {
                validate_secure_directory(&root, user_id, group_id, "directory leaf")?;
                Ok(StoreNodeSpec::Directory { root })
            }
            Self::Sqlite { root } => {
                validate_secure_directory(&root, user_id, group_id, "SQLite leaf")?;
                Ok(StoreNodeSpec::Sqlite { root })
            }
            Self::CompressedDirectory {
                root,
                maximum_logical_object_bytes,
            } => {
                validate_secure_directory(&root, user_id, group_id, "compressed directory leaf")?;
                Ok(StoreNodeSpec::CompressedDirectory {
                    root,
                    maximum_logical_object_bytes,
                })
            }
            Self::EncryptedDirectory {
                root,
                maximum_logical_object_bytes,
                key_id,
            } => {
                validate_secure_directory(&root, user_id, group_id, "encrypted directory leaf")?;
                Ok(StoreNodeSpec::EncryptedDirectory {
                    root,
                    maximum_logical_object_bytes,
                    key_id: StoreEncryptionKeyId::new(key_id).map_err(|error| {
                        campaign_store_error(format!("invalid encrypted leaf key ID: {error}"))
                    })?,
                })
            }
            Self::CompressedEncryptedDirectory {
                root,
                maximum_logical_object_bytes,
                key_id,
            } => {
                validate_secure_directory(
                    &root,
                    user_id,
                    group_id,
                    "compressed encrypted directory leaf",
                )?;
                Ok(StoreNodeSpec::CompressedEncryptedDirectory {
                    root,
                    maximum_logical_object_bytes,
                    key_id: StoreEncryptionKeyId::new(key_id).map_err(|error| {
                        campaign_store_error(format!("invalid encrypted leaf key ID: {error}"))
                    })?,
                })
            }
            Self::Packed {
                root,
                target_pack_bytes,
            } => {
                validate_secure_directory(&root, user_id, group_id, "packed leaf")?;
                Ok(StoreNodeSpec::Packed {
                    root,
                    target_pack_bytes,
                })
            }
            Self::S3 {
                endpoint,
                bucket,
                prefix,
                maximum_logical_object_bytes,
                multipart_part_bytes,
            } => {
                validate_s3_storage_configuration(
                    &bucket,
                    &prefix,
                    maximum_logical_object_bytes,
                    multipart_part_bytes,
                )?;
                Ok(StoreNodeSpec::S3 {
                    endpoint: StoreS3EndpointId::new(endpoint).map_err(|error| {
                        campaign_store_error(format!("invalid S3 endpoint ID: {error}"))
                    })?,
                    bucket,
                    prefix,
                    maximum_logical_object_bytes,
                    multipart_part_bytes,
                })
            }
            Self::Verified { child } => Ok(StoreNodeSpec::Verified {
                child: parse_node_id(child, "verified child")?,
            }),
            Self::Routed { routes } => Ok(StoreNodeSpec::Routed {
                routes: parse_routes(routes)?,
            }),
            Self::Tiered { tiers } => Ok(StoreNodeSpec::Tiered {
                tiers: tiers
                    .into_iter()
                    .map(|tier| {
                        Ok(StoreTierPolicy {
                            child: parse_node_id(tier.child, "tier child")?,
                            readable: tier.readable,
                            writable: tier.writable,
                            promote_reads: tier.promote_reads,
                        })
                    })
                    .collect::<Result<Vec<_>, CliError>>()?,
            }),
            Self::ReadThrough { cache, source } => Ok(StoreNodeSpec::ReadThrough {
                cache: parse_node_id(cache, "read-through cache")?,
                source: parse_node_id(source, "read-through source")?,
            }),
            Self::WriteThrough { children } => Ok(StoreNodeSpec::WriteThrough {
                children: parse_node_ids(children, "write-through child")?,
            }),
            Self::WriteBack {
                staging,
                destination,
                journal_root,
                maximum_pending_objects,
                maximum_pending_bytes,
            } => {
                validate_secure_directory(&journal_root, user_id, group_id, "write-back journal")?;
                Ok(StoreNodeSpec::WriteBack {
                    staging: parse_node_id(staging, "write-back staging child")?,
                    destination: parse_node_id(destination, "write-back destination child")?,
                    journal_root,
                    maximum_pending_objects,
                    maximum_pending_bytes,
                })
            }
            Self::DurabilityPolicy {
                child,
                requirements,
            } => Ok(StoreNodeSpec::DurabilityPolicy {
                child: parse_node_id(child, "durability-policy child")?,
                requirements: parse_durability_requirements(requirements)?,
            }),
            Self::Metrics { child } => Ok(StoreNodeSpec::Metrics {
                child: parse_node_id(child, "metrics child")?,
            }),
            Self::LogicalQuota {
                child,
                state_root,
                maximum_objects,
                maximum_logical_bytes,
            } => {
                validate_secure_directory(&state_root, user_id, group_id, "logical-quota state")?;
                Ok(StoreNodeSpec::LogicalQuota {
                    child: parse_node_id(child, "logical-quota child")?,
                    state_root,
                    maximum_objects,
                    maximum_logical_bytes,
                })
            }
            Self::PhysicalQuota {
                child,
                policy,
                project_id,
                maximum_physical_bytes,
                maximum_inodes,
            } => Ok(StoreNodeSpec::PhysicalQuota {
                child: parse_node_id(child, "physical-quota child")?,
                policy: StorePhysicalQuotaPolicyId::new(policy).map_err(|error| {
                    campaign_store_error(format!("invalid physical-quota policy ID: {error}"))
                })?,
                project_id,
                maximum_physical_bytes,
                maximum_inodes,
            }),
            Self::Namespaced { child, namespace } => Ok(StoreNodeSpec::Namespaced {
                child: parse_node_id(child, "namespaced child")?,
                namespace: StoreNamespaceId::new(namespace).map_err(|error| {
                    campaign_store_error(format!("invalid namespace policy ID: {error}"))
                })?,
            }),
            Self::ProfileValidated { child, policy } => Ok(StoreNodeSpec::ProfileValidated {
                child: parse_node_id(child, "profile-validated child")?,
                policy: StoreObjectProfilePolicyId::new(policy).map_err(|error| {
                    campaign_store_error(format!("invalid object-profile policy ID: {error}"))
                })?,
            }),
        }
    }
}

pub(super) fn parse_node_id(value: String, role: &str) -> Result<StoreNodeId, CliError> {
    StoreNodeId::new(value)
        .map_err(|error| campaign_store_error(format!("invalid {role} node ID: {error}")))
}

pub(super) fn parse_node_ids(
    values: Vec<String>,
    role: &str,
) -> Result<Vec<StoreNodeId>, CliError> {
    values
        .into_iter()
        .map(|value| parse_node_id(value, role))
        .collect()
}

pub(super) fn parse_routes(
    routes: BTreeMap<String, String>,
) -> Result<BTreeMap<ObjectKind, StoreNodeId>, CliError> {
    let mut parsed = BTreeMap::new();
    for (kind, child) in routes {
        let kind = parse_object_kind(&kind)?;
        if parsed
            .insert(kind, parse_node_id(child, "route child")?)
            .is_some()
        {
            return Err(campaign_store_error("duplicate routed object kind"));
        }
    }
    Ok(parsed)
}

pub(super) fn parse_durability_requirements(
    requirements: BTreeMap<String, AuthoredDurabilityRequirement>,
) -> Result<BTreeMap<ObjectKind, DurabilityRequirement>, CliError> {
    let mut parsed = BTreeMap::new();
    for (kind, requirement) in requirements {
        let kind = parse_object_kind(&kind)?;
        let requirement = DurabilityRequirement::new(
            requirement.minimum_durable_placements,
            requirement.allow_deferred_write,
        )
        .map_err(|error| {
            campaign_store_error(format!("invalid durability requirement: {error}"))
        })?;
        if parsed.insert(kind, requirement).is_some() {
            return Err(campaign_store_error(
                "duplicate durability-requirement object kind",
            ));
        }
    }
    Ok(parsed)
}

pub(super) fn parse_object_kind_set(
    values: &[String],
    role: &str,
) -> Result<BTreeSet<ObjectKind>, CliError> {
    let mut parsed = BTreeSet::new();
    for value in values {
        let kind = parse_object_kind(value)?;
        if !parsed.insert(kind) {
            return Err(campaign_store_error(format!("duplicate {role}: {value}")));
        }
    }
    Ok(parsed)
}

pub(super) fn parse_object_kind(value: &str) -> Result<ObjectKind, CliError> {
    let kind = match value {
        "campaign-fact" => ObjectKind::CampaignFact,
        "campaign-snapshot" => ObjectKind::CampaignSnapshot,
        "merkle-node" => ObjectKind::MerkleNode,
        "scenario" => ObjectKind::Scenario,
        "configuration" => ObjectKind::Configuration,
        "policy" => ObjectKind::Policy,
        "exact-manifest" => ObjectKind::ExactManifest,
        "ram-extent" => ObjectKind::RamExtent,
        "disk-extent" => ObjectKind::DiskExtent,
        "device-state" => ObjectKind::DeviceState,
        "observation" => ObjectKind::Observation,
        "finding" => ObjectKind::Finding,
        "projection" => ObjectKind::Projection,
        "trace" => ObjectKind::Trace,
        _ => {
            return Err(campaign_store_error(format!(
                "unknown object kind: {value}"
            )));
        }
    };
    Ok(kind)
}

pub(super) fn validate_secure_directory(
    path: &Path,
    user_id: u32,
    group_id: u32,
    role: &str,
) -> Result<(), CliError> {
    validate_absolute_normal_path(path, role)?;
    let metadata = fs::symlink_metadata(path).map_err(|error| {
        campaign_store_error(format!("cannot inspect {role} {}: {error}", path.display()))
    })?;
    if !metadata.file_type().is_dir()
        || metadata.uid() != user_id
        || metadata.gid() != group_id
        || metadata.mode() & 0o022 != 0
    {
        return Err(campaign_store_error(format!(
            "{role} {} is not an exact-owner non-group/other-writable directory",
            path.display()
        )));
    }
    Ok(())
}

pub(super) fn validate_absolute_normal_path(path: &Path, role: &str) -> Result<(), CliError> {
    let valid = path.is_absolute()
        && path
            .components()
            .all(|component| matches!(component, Component::RootDir | Component::Normal(_)));
    if !valid {
        return Err(campaign_store_error(format!(
            "{role} path must be absolute and lexically normalized"
        )));
    }
    Ok(())
}

pub(super) fn read_secure_file(
    path: &Path,
    maximum_bytes: usize,
    role: &str,
) -> Result<Vec<u8>, CliError> {
    validate_absolute_normal_path(path, role)?;
    let before = fs::symlink_metadata(path).map_err(|error| {
        campaign_store_error(format!("cannot inspect {role} {}: {error}", path.display()))
    })?;
    let user_id = rustix::process::geteuid().as_raw();
    let group_id = rustix::process::getegid().as_raw();
    if !before.file_type().is_file()
        || before.uid() != user_id
        || before.gid() != group_id
        || before.mode() & 0o777 != 0o600
        || before.len() > maximum_bytes as u64
    {
        return Err(campaign_store_error(format!(
            "{role} {} is not an exact-owner mode-0600 bounded file",
            path.display()
        )));
    }
    let opened = rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    )
    .map_err(|error| {
        campaign_store_error(format!("cannot open {role} {}: {error}", path.display()))
    })?;
    let mut opened = File::from(opened);
    let after = opened.metadata().map_err(|error| {
        campaign_store_error(format!(
            "cannot authenticate {role} {}: {error}",
            path.display()
        ))
    })?;
    if after.dev() != before.dev()
        || after.ino() != before.ino()
        || after.uid() != user_id
        || after.gid() != group_id
        || after.mode() & 0o777 != 0o600
        || after.len() != before.len()
    {
        return Err(campaign_store_error(format!(
            "{role} {} changed while it was opened",
            path.display()
        )));
    }
    let maximum = u64::try_from(maximum_bytes)
        .map_err(|_| campaign_store_error(format!("{role} byte limit is invalid")))?;
    let mut bytes = Vec::with_capacity(
        usize::try_from(after.len())
            .map_err(|_| campaign_store_error(format!("{role} length is invalid")))?,
    );
    let mut bounded: Take<&mut File> = Read::by_ref(&mut opened).take(maximum.saturating_add(1));
    bounded.read_to_end(&mut bytes).map_err(|error| {
        campaign_store_error(format!("cannot read {role} {}: {error}", path.display()))
    })?;
    if bytes.len() > maximum_bytes || bytes.len() as u64 != after.len() {
        return Err(campaign_store_error(format!(
            "{role} {} changed while it was read",
            path.display()
        )));
    }
    Ok(bytes)
}

pub(super) fn campaign_store_error(detail: impl std::fmt::Display) -> CliError {
    serve_error(format!(
        "campaign repository-store deployment error: {detail}"
    ))
}
