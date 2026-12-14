//! Structural, path, quota-ownership, retention, and demand validation for store graphs.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use super::admin::StoreGraphPhysicalRetention;
use super::config::{
    MAX_ADMINISTRATIVE_PATH_BYTES, MAX_GRAPH_DEPTH, MAX_GRAPH_NODES, StoreGraphConfig, StoreNodeId,
    StoreNodeSpec, invalid_graph,
};
use crate::content_store::encrypted_directory::MAXIMUM_ENCRYPTED_LOGICAL_OBJECT_BYTES;
use crate::content_store::quota::MAXIMUM_LOGICAL_QUOTA_OBJECTS;
use crate::content_store::s3::validate_configuration as validate_s3_configuration;
use crate::content_store::{GraphViolation, ObjectKind, StoreError};

pub(super) fn validate_structure(config: &StoreGraphConfig) -> Result<(), StoreError> {
    if config.nodes.is_empty() {
        return Err(invalid_graph("<graph>", GraphViolation::Empty));
    }
    if config.nodes.len() > MAX_GRAPH_NODES {
        return Err(invalid_graph("<graph>", GraphViolation::TooManyNodes));
    }
    if config.admitted_kinds.is_empty() {
        return Err(invalid_graph("<graph>", GraphViolation::NoAdmittedKinds));
    }
    if !config.nodes.contains_key(&config.root) {
        return Err(invalid_graph(
            config.root.as_str(),
            GraphViolation::MissingNode,
        ));
    }
    let namespace_nodes = config
        .nodes
        .values()
        .filter(|node| matches!(node, StoreNodeSpec::Namespaced { .. }))
        .count();
    let profile_nodes = config
        .nodes
        .values()
        .filter(|node| matches!(node, StoreNodeSpec::ProfileValidated { .. }))
        .count();
    let mut boundary = &config.root;
    let mut boundary_namespaces = 0_usize;
    let mut boundary_profiles = 0_usize;
    while let Some(node) = config.nodes.get(boundary) {
        boundary = match node {
            StoreNodeSpec::Namespaced { child, .. } => {
                boundary_namespaces += 1;
                child
            }
            StoreNodeSpec::ProfileValidated { child, .. } => {
                boundary_profiles += 1;
                child
            }
            _ => break,
        };
    }
    if namespace_nodes > 1 || boundary_namespaces != namespace_nodes {
        return Err(invalid_graph(
            config.root.as_str(),
            GraphViolation::InvalidNamespaceBoundary,
        ));
    }
    if profile_nodes > 1 || boundary_profiles != profile_nodes {
        return Err(invalid_graph(
            config.root.as_str(),
            GraphViolation::InvalidProfileBoundary,
        ));
    }
    validate_administrative_paths(config)?;
    validate_quota_ownership(config)?;

    let mut visiting = BTreeSet::new();
    let mut visited = BTreeSet::new();
    visit(&config.root, &config.nodes, 0, &mut visiting, &mut visited)?;
    if visited.len() != config.nodes.len() {
        let unreachable = config
            .nodes
            .keys()
            .find(|id| !visited.contains(*id))
            .map_or("<graph>", StoreNodeId::as_str);
        return Err(invalid_graph(unreachable, GraphViolation::UnreachableNode));
    }
    Ok(())
}

fn validate_administrative_paths(config: &StoreGraphConfig) -> Result<(), StoreError> {
    let persistent = config
        .nodes
        .iter()
        .filter_map(|(id, node)| match node {
            StoreNodeSpec::Directory { root } => Some((id, root, false)),
            StoreNodeSpec::Sqlite { root } => Some((id, root, true)),
            StoreNodeSpec::CompressedDirectory { root, .. } => Some((id, root, true)),
            StoreNodeSpec::EncryptedDirectory { root, .. } => Some((id, root, true)),
            StoreNodeSpec::CompressedEncryptedDirectory { root, .. } => Some((id, root, true)),
            StoreNodeSpec::Packed { root, .. } => Some((id, root, true)),
            StoreNodeSpec::WriteBack { journal_root, .. } => Some((id, journal_root, true)),
            StoreNodeSpec::LogicalQuota { state_root, .. } => Some((id, state_root, true)),
            _ => None,
        })
        .collect::<Vec<_>>();
    for left in 0..persistent.len() {
        let (node, path, _) = persistent[left];
        if path.as_os_str().as_bytes().len() > MAX_ADMINISTRATIVE_PATH_BYTES {
            return Err(invalid_graph(
                node.as_str(),
                GraphViolation::AdministrativePathTooLong,
            ));
        }
        if !path.is_absolute() {
            return Err(invalid_graph(
                node.as_str(),
                GraphViolation::RelativeAdministrativePath,
            ));
        }
        for right in left + 1..persistent.len() {
            let (left_id, left_path, left_journal) = persistent[left];
            let (right_id, right_path, right_journal) = persistent[right];
            if (left_journal || right_journal)
                && (left_path.starts_with(right_path) || right_path.starts_with(left_path))
            {
                let node = if left_journal { left_id } else { right_id };
                return Err(invalid_graph(
                    node.as_str(),
                    GraphViolation::OverlappingAdministrativePath,
                ));
            }
        }
    }
    Ok(())
}

fn validate_quota_ownership(config: &StoreGraphConfig) -> Result<(), StoreError> {
    let mut inbound = BTreeMap::<StoreNodeId, u32>::new();
    for node in config.nodes.values() {
        for child in node.child_ids() {
            let count = inbound.entry(child.clone()).or_default();
            *count = count.checked_add(1).ok_or_else(|| {
                invalid_graph("<graph>", GraphViolation::InvalidLogicalQuotaChild)
            })?;
        }
    }
    for (id, node) in &config.nodes {
        let StoreNodeSpec::LogicalQuota { child, .. } = node else {
            continue;
        };
        let owned_leaf = matches!(
            config.nodes.get(child),
            Some(
                StoreNodeSpec::Directory { .. }
                    | StoreNodeSpec::Sqlite { .. }
                    | StoreNodeSpec::CompressedDirectory { .. }
                    | StoreNodeSpec::EncryptedDirectory { .. }
                    | StoreNodeSpec::CompressedEncryptedDirectory { .. }
                    | StoreNodeSpec::Packed { .. }
                    | StoreNodeSpec::PhysicalQuota { .. }
            )
        );
        if !owned_leaf || inbound.get(child).copied() != Some(1) {
            return Err(invalid_graph(
                id.as_str(),
                GraphViolation::InvalidLogicalQuotaChild,
            ));
        }
    }
    for (id, node) in &config.nodes {
        let StoreNodeSpec::PhysicalQuota { child, .. } = node else {
            continue;
        };
        if physical_leaf_root(&config.nodes, child).is_none()
            || inbound.get(child).copied() != Some(1)
        {
            return Err(invalid_graph(
                id.as_str(),
                GraphViolation::InvalidPhysicalQuotaChild,
            ));
        }
    }
    Ok(())
}

pub(super) fn physical_leaf_root<'a>(
    nodes: &'a BTreeMap<StoreNodeId, StoreNodeSpec>,
    id: &StoreNodeId,
) -> Option<&'a Path> {
    match nodes.get(id)? {
        StoreNodeSpec::Directory { root }
        | StoreNodeSpec::Sqlite { root }
        | StoreNodeSpec::CompressedDirectory { root, .. }
        | StoreNodeSpec::EncryptedDirectory { root, .. }
        | StoreNodeSpec::CompressedEncryptedDirectory { root, .. }
        | StoreNodeSpec::Packed { root, .. } => Some(root),
        _ => None,
    }
}

fn visit(
    id: &StoreNodeId,
    nodes: &BTreeMap<StoreNodeId, StoreNodeSpec>,
    depth: usize,
    visiting: &mut BTreeSet<StoreNodeId>,
    visited: &mut BTreeSet<StoreNodeId>,
) -> Result<(), StoreError> {
    if depth > MAX_GRAPH_DEPTH {
        return Err(invalid_graph(id.as_str(), GraphViolation::TooDeep));
    }
    if visited.contains(id) {
        return Ok(());
    }
    if !visiting.insert(id.clone()) {
        return Err(invalid_graph(id.as_str(), GraphViolation::Cycle));
    }
    let node = nodes
        .get(id)
        .ok_or_else(|| invalid_graph(id.as_str(), GraphViolation::MissingNode))?;
    validate_local_shape(id, node)?;
    for child in node.child_ids() {
        visit(child, nodes, depth + 1, visiting, visited)?;
    }
    visiting.remove(id);
    visited.insert(id.clone());
    Ok(())
}

fn validate_local_shape(id: &StoreNodeId, node: &StoreNodeSpec) -> Result<(), StoreError> {
    match node {
        StoreNodeSpec::Routed { routes } if routes.is_empty() => {
            Err(invalid_graph(id.as_str(), GraphViolation::EmptyChildren))
        }
        StoreNodeSpec::Tiered { tiers } if tiers.is_empty() => {
            Err(invalid_graph(id.as_str(), GraphViolation::EmptyChildren))
        }
        StoreNodeSpec::Tiered { tiers }
            if tiers
                .iter()
                .any(|tier| !tier.readable && (!tier.writable || tier.promote_reads))
                || !tiers.iter().any(|tier| tier.readable)
                || !tiers.iter().any(|tier| tier.writable) =>
        {
            Err(invalid_graph(
                id.as_str(),
                GraphViolation::InvalidTierPolicy,
            ))
        }
        StoreNodeSpec::WriteThrough { children } if children.is_empty() => {
            Err(invalid_graph(id.as_str(), GraphViolation::EmptyChildren))
        }
        StoreNodeSpec::WriteBack {
            maximum_pending_objects,
            maximum_pending_bytes,
            ..
        } if *maximum_pending_objects == 0 || *maximum_pending_bytes == 0 => Err(invalid_graph(
            id.as_str(),
            GraphViolation::InvalidWriteBackBounds,
        )),
        StoreNodeSpec::CompressedDirectory {
            maximum_logical_object_bytes,
            ..
        } if *maximum_logical_object_bytes == 0 => Err(invalid_graph(
            id.as_str(),
            GraphViolation::InvalidCompressedObjectLimit,
        )),
        StoreNodeSpec::EncryptedDirectory {
            maximum_logical_object_bytes,
            ..
        } if *maximum_logical_object_bytes == 0
            || *maximum_logical_object_bytes > MAXIMUM_ENCRYPTED_LOGICAL_OBJECT_BYTES =>
        {
            Err(invalid_graph(
                id.as_str(),
                GraphViolation::InvalidEncryptedObjectLimit,
            ))
        }
        StoreNodeSpec::CompressedEncryptedDirectory {
            maximum_logical_object_bytes,
            ..
        } if *maximum_logical_object_bytes == 0
            || *maximum_logical_object_bytes > MAXIMUM_ENCRYPTED_LOGICAL_OBJECT_BYTES =>
        {
            Err(invalid_graph(
                id.as_str(),
                GraphViolation::InvalidEncryptedObjectLimit,
            ))
        }
        StoreNodeSpec::LogicalQuota {
            maximum_objects,
            maximum_logical_bytes,
            ..
        } if *maximum_objects == 0
            || *maximum_objects > MAXIMUM_LOGICAL_QUOTA_OBJECTS
            || *maximum_logical_bytes == 0 =>
        {
            Err(invalid_graph(
                id.as_str(),
                GraphViolation::InvalidLogicalQuotaBounds,
            ))
        }
        StoreNodeSpec::PhysicalQuota {
            project_id,
            maximum_physical_bytes,
            maximum_inodes,
            ..
        } if *project_id == 0 || *maximum_physical_bytes == 0 || *maximum_inodes == 0 => Err(
            invalid_graph(id.as_str(), GraphViolation::InvalidPhysicalQuotaBounds),
        ),
        StoreNodeSpec::S3 {
            endpoint,
            bucket,
            prefix,
            maximum_logical_object_bytes,
            multipart_part_bytes,
        } => validate_s3_configuration(
            endpoint,
            bucket,
            prefix,
            *maximum_logical_object_bytes,
            *multipart_part_bytes,
        )
        .map_err(|_| invalid_graph(id.as_str(), GraphViolation::InvalidS3Configuration)),
        _ => Ok(()),
    }
}

pub(super) fn derive_physical_retention(
    config: &StoreGraphConfig,
) -> Result<BTreeMap<StoreNodeId, BTreeMap<ObjectKind, StoreGraphPhysicalRetention>>, StoreError> {
    let mut roles = BTreeMap::<(StoreNodeId, ObjectKind), StoreGraphPhysicalRetention>::new();
    let mut queue = VecDeque::new();
    for kind in &config.admitted_kinds {
        queue.push_back((
            config.root.clone(),
            *kind,
            StoreGraphPhysicalRetention::Required,
        ));
    }

    while let Some((id, kind, role)) = queue.pop_front() {
        let key = (id.clone(), kind);
        if roles.get(&key).is_some_and(|existing| *existing >= role) {
            continue;
        }
        roles.insert(key, role);

        let node = config
            .nodes
            .get(&id)
            .ok_or_else(|| invalid_graph(id.as_str(), GraphViolation::MissingNode))?;
        let mut push = |child: &StoreNodeId, child_role| {
            queue.push_back((child.clone(), kind, child_role));
        };
        match node {
            StoreNodeSpec::Memory { .. }
            | StoreNodeSpec::Directory { .. }
            | StoreNodeSpec::Sqlite { .. }
            | StoreNodeSpec::CompressedDirectory { .. }
            | StoreNodeSpec::EncryptedDirectory { .. }
            | StoreNodeSpec::CompressedEncryptedDirectory { .. }
            | StoreNodeSpec::Packed { .. }
            | StoreNodeSpec::S3 { .. } => {}
            StoreNodeSpec::Verified { child }
            | StoreNodeSpec::DurabilityPolicy { child, .. }
            | StoreNodeSpec::LogicalQuota { child, .. }
            | StoreNodeSpec::PhysicalQuota { child, .. }
            | StoreNodeSpec::Metrics { child }
            | StoreNodeSpec::Namespaced { child, .. }
            | StoreNodeSpec::ProfileValidated { child, .. } => push(child, role),
            StoreNodeSpec::Routed { routes } => {
                let child = routes
                    .get(&kind)
                    .ok_or_else(|| invalid_graph(id.as_str(), GraphViolation::RouteCoverage))?;
                push(child, role);
            }
            StoreNodeSpec::Tiered { tiers } => {
                for tier in tiers {
                    let tier_role = if tier.writable {
                        role
                    } else {
                        StoreGraphPhysicalRetention::Cache
                    };
                    push(&tier.child, tier_role);
                }
            }
            StoreNodeSpec::ReadThrough { cache, source } => {
                push(cache, StoreGraphPhysicalRetention::Cache);
                push(source, role);
            }
            StoreNodeSpec::WriteThrough { children } => {
                for child in children {
                    push(child, role);
                }
            }
            StoreNodeSpec::WriteBack {
                staging,
                destination,
                ..
            } => {
                push(staging, StoreGraphPhysicalRetention::Cache);
                push(destination, role);
            }
        }
    }

    let mut by_node =
        BTreeMap::<StoreNodeId, BTreeMap<ObjectKind, StoreGraphPhysicalRetention>>::new();
    for ((node, kind), role) in roles {
        by_node.entry(node).or_default().insert(kind, role);
    }
    Ok(by_node)
}

pub(super) fn validate_demands(config: &StoreGraphConfig) -> Result<(), StoreError> {
    let mut demands = BTreeMap::<StoreNodeId, BTreeSet<ObjectKind>>::new();
    demands.insert(config.root.clone(), config.admitted_kinds.clone());
    let mut queue = VecDeque::from([config.root.clone()]);
    while let Some(id) = queue.pop_front() {
        let kinds = demands
            .get(&id)
            .cloned()
            .ok_or_else(|| invalid_graph(id.as_str(), GraphViolation::MissingNode))?;
        let node = config
            .nodes
            .get(&id)
            .ok_or_else(|| invalid_graph(id.as_str(), GraphViolation::MissingNode))?;
        match node {
            StoreNodeSpec::Memory { .. }
            | StoreNodeSpec::Directory { .. }
            | StoreNodeSpec::Sqlite { .. }
            | StoreNodeSpec::CompressedDirectory { .. }
            | StoreNodeSpec::EncryptedDirectory { .. }
            | StoreNodeSpec::CompressedEncryptedDirectory { .. }
            | StoreNodeSpec::Packed { .. }
            | StoreNodeSpec::S3 { .. } => {}
            StoreNodeSpec::Verified { child } => {
                extend_demand(child, &kinds, &mut demands, &mut queue);
            }
            StoreNodeSpec::Routed { routes } => {
                for kind in &kinds {
                    let child = routes
                        .get(kind)
                        .ok_or_else(|| invalid_graph(id.as_str(), GraphViolation::RouteCoverage))?;
                    extend_demand(child, &BTreeSet::from([*kind]), &mut demands, &mut queue);
                }
            }
            StoreNodeSpec::Tiered { tiers } => {
                for tier in tiers {
                    extend_demand(&tier.child, &kinds, &mut demands, &mut queue);
                }
            }
            StoreNodeSpec::ReadThrough { cache, source } => {
                extend_demand(cache, &kinds, &mut demands, &mut queue);
                extend_demand(source, &kinds, &mut demands, &mut queue);
            }
            StoreNodeSpec::WriteThrough { children } => {
                for child in children {
                    extend_demand(child, &kinds, &mut demands, &mut queue);
                }
            }
            StoreNodeSpec::WriteBack {
                staging,
                destination,
                ..
            } => {
                extend_demand(staging, &kinds, &mut demands, &mut queue);
                extend_demand(destination, &kinds, &mut demands, &mut queue);
            }
            StoreNodeSpec::DurabilityPolicy { child, .. } => {
                extend_demand(child, &kinds, &mut demands, &mut queue);
            }
            StoreNodeSpec::LogicalQuota { child, .. } => {
                extend_demand(child, &kinds, &mut demands, &mut queue);
            }
            StoreNodeSpec::PhysicalQuota { child, .. } => {
                extend_demand(child, &kinds, &mut demands, &mut queue);
            }
            StoreNodeSpec::Metrics { child } => {
                extend_demand(child, &kinds, &mut demands, &mut queue);
            }
            StoreNodeSpec::Namespaced { child, .. } => {
                extend_demand(child, &kinds, &mut demands, &mut queue);
            }
            StoreNodeSpec::ProfileValidated { child, .. } => {
                extend_demand(child, &kinds, &mut demands, &mut queue);
            }
        }
    }
    for (id, node) in &config.nodes {
        if let StoreNodeSpec::Routed { routes } = node {
            let required = demands.get(id).cloned().unwrap_or_default();
            if routes.keys().copied().collect::<BTreeSet<_>>() != required {
                return Err(invalid_graph(id.as_str(), GraphViolation::RouteCoverage));
            }
        }
        if let StoreNodeSpec::DurabilityPolicy { requirements, .. } = node {
            let required = demands.get(id).cloned().unwrap_or_default();
            if requirements.keys().copied().collect::<BTreeSet<_>>() != required {
                return Err(invalid_graph(
                    id.as_str(),
                    GraphViolation::DurabilityCoverage,
                ));
            }
        }
    }
    Ok(())
}

fn extend_demand(
    child: &StoreNodeId,
    kinds: &BTreeSet<ObjectKind>,
    demands: &mut BTreeMap<StoreNodeId, BTreeSet<ObjectKind>>,
    queue: &mut VecDeque<StoreNodeId>,
) {
    let demand = demands.entry(child.clone()).or_default();
    let prior = demand.len();
    demand.extend(kinds);
    if demand.len() != prior {
        queue.push_back(child.clone());
    }
}
