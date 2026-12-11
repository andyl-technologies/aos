//! Hierarchical sandbox nesting policy, monotonic attenuation, subtree
//! visibility, and cascade teardown ordering (`Sandbox.Nesting`).
//!
//! Logical nesting with flat kernel execution: `aos-sandboxd` runs on the host
//! and exposes an opt-in per-sandbox attenuated socket (`/run/host/sandbox.sock`)
//! whenever `parent.spec.nesting.max_depth > 0`. Global `/run/aos-sandbox/daemon.sock`
//! remains strictly host-only (`Sandbox.Authz.sandbox_peer_refused`).

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::addr::{Cidr, RESERVED};
use crate::spec::{Allow, AttachSource, Network, SchemaError, SecretSource, Spec, Target};

/// Hierarchical nesting parameters attached to a sandbox [`Spec`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct NestingSpec {
    /// Maximum remaining nesting depth this sandbox may spawn (`0` = leaf, no child socket).
    pub max_depth: u32,
    /// Maximum number of active direct and transitive children this sandbox may hold.
    pub max_children: u32,
    /// Host-assigned parent sandbox identifier (`None` for top-level host sandboxes).
    pub parent: Option<u64>,
    /// XFS disk quota pool (bytes) available to deduct child sandbox disk limits from.
    pub disk_pool: u64,
    /// When `true`, mounts `/nix/store` strictly read-only and exposes the host
    /// `aos-build-broker` socket at `/run/host/build.sock` (zero guest `nix-daemon`).
    #[serde(default)]
    pub build_broker: bool,
}

impl NestingSpec {
    /// Returns `true` when all fields have their default leaf-sandbox values.
    #[must_use]
    pub const fn is_default(&self) -> bool {
        self.max_depth == 0
            && self.max_children == 0
            && self.parent.is_none()
            && self.disk_pool == 0
            && !self.build_broker
    }

    /// Parses an optional `nesting` JSON object.
    ///
    /// # Errors
    /// Returns [`SchemaError`] if any field has an invalid type.
    pub fn from_json(value: &Value) -> Result<Self, SchemaError> {
        let Some(obj) = value.as_object() else {
            return Err(SchemaError::Field {
                field: "nesting".to_string(),
                message: "expected object".to_string(),
            });
        };
        let max_depth = match obj.get("maxDepth") {
            None | Some(Value::Null) => 0,
            Some(v) => v
                .as_u64()
                .and_then(|n| u32::try_from(n).ok())
                .ok_or_else(|| SchemaError::Field {
                    field: "nesting.maxDepth".to_string(),
                    message: "expected u32".to_string(),
                })?,
        };
        let max_children = match obj.get("maxChildren") {
            None | Some(Value::Null) => 0,
            Some(v) => v
                .as_u64()
                .and_then(|n| u32::try_from(n).ok())
                .ok_or_else(|| SchemaError::Field {
                    field: "nesting.maxChildren".to_string(),
                    message: "expected u32".to_string(),
                })?,
        };
        let parent = match obj.get("parent") {
            None | Some(Value::Null) => None,
            Some(v) => Some(v.as_u64().ok_or_else(|| SchemaError::Field {
                field: "nesting.parent".to_string(),
                message: "expected u64".to_string(),
            })?),
        };
        let disk_pool = match obj.get("diskPool") {
            None | Some(Value::Null) => 0,
            Some(v) => v.as_u64().ok_or_else(|| SchemaError::Field {
                field: "nesting.diskPool".to_string(),
                message: "expected u64".to_string(),
            })?,
        };
        let build_broker = match obj.get("buildBroker") {
            None | Some(Value::Null) => false,
            Some(v) => v.as_bool().ok_or_else(|| SchemaError::Field {
                field: "nesting.buildBroker".to_string(),
                message: "expected bool".to_string(),
            })?,
        };
        Ok(Self {
            max_depth,
            max_children,
            parent,
            disk_pool,
            build_broker,
        })
    }

    /// Serializes this nesting section to JSON.
    #[must_use]
    pub fn to_json(&self) -> Value {
        let mut obj = Map::new();
        obj.insert("maxDepth".to_string(), Value::from(self.max_depth));
        obj.insert("maxChildren".to_string(), Value::from(self.max_children));
        if let Some(parent) = self.parent {
            obj.insert("parent".to_string(), Value::from(parent));
        }
        obj.insert("diskPool".to_string(), Value::from(self.disk_pool));
        if self.build_broker {
            obj.insert("buildBroker".to_string(), Value::from(true));
        }
        Value::Object(obj)
    }
}

/// Refusal reason emitted when a child sandbox request violates monotonic
/// attenuation (`Sandbox.Nesting.childAttenuated`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NestingRefusal {
    /// Parent has `max_depth == 0` or child requested `max_depth >= parent.max_depth`.
    DepthExhausted,
    /// Parent has reached `max_children` active descendants.
    ChildLimitReached,
    /// Child disk request exceeds parent's remaining `disk_pool` budget.
    DiskPoolExhausted,
    /// Child requested more memory than its parent's limit.
    MemoryExceeded,
    /// Child requested more CPU quota than its parent's limit.
    CpuExceeded,
    /// Child requested more tasks than its parent's limit.
    TasksExceeded,
    /// Child requested host-authority resources (`AttachSource::Host`,
    /// `SecretSource::File`, host `sockets`, or `network.publish`).
    HostAuthorityForbidden,
    /// Child requested DNS or egress rules outside its parent's network envelope.
    NetworkEscalation,
    /// Child requested a disclosure domain outside its parent's domain.
    DomainEscalation,
}

impl NestingRefusal {
    /// Canonical lowercase error code string.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::DepthExhausted => "depth-exhausted",
            Self::ChildLimitReached => "child-limit-reached",
            Self::DiskPoolExhausted => "disk-pool-exhausted",
            Self::MemoryExceeded => "memory-exceeded",
            Self::CpuExceeded => "cpu-exceeded",
            Self::TasksExceeded => "tasks-exceeded",
            Self::HostAuthorityForbidden => "host-authority-forbidden",
            Self::NetworkEscalation => "network-escalation",
            Self::DomainEscalation => "domain-escalation",
        }
    }
}

/// Returns whether a parent in `parent_domain` may spawn a child operating in
/// `child_domain`.
///
/// - `"public"` permits only `"public"`.
/// - `"private/<name>"` (or `"private:<name>"`) permits the exact same private
///   domain or `"public"` (never a distinct private domain).
#[must_use]
pub fn domain_allowed(parent_domain: &str, child_domain: &str) -> bool {
    if child_domain == "public" {
        return parent_domain == "public" || is_valid_private_domain(parent_domain);
    }
    is_valid_private_domain(parent_domain)
        && is_valid_private_domain(child_domain)
        && normalize_private_domain(parent_domain) == normalize_private_domain(child_domain)
}

fn is_valid_private_domain(domain: &str) -> bool {
    let Some(rest) = domain
        .strip_prefix("private/")
        .or_else(|| domain.strip_prefix("private:"))
    else {
        return false;
    };
    !rest.is_empty() && rest != "public" && !rest.contains('/') && !rest.contains("..")
}

fn normalize_private_domain(domain: &str) -> &str {
    domain
        .strip_prefix("private/")
        .or_else(|| domain.strip_prefix("private:"))
        .unwrap_or(domain)
}

/// Returns `true` when `child` CIDR lies completely within `parent` CIDR.
#[must_use]
pub fn cidr_within(parent: Cidr, child: Cidr) -> bool {
    parent.valid() && child.valid() && child.within(parent)
}

/// Returns `true` when egress allow rule `child` is completely subsumed by
/// `parent`, matching `Sandbox.Nesting.withinAllow`.
#[must_use]
pub fn within_allow(parent: &Allow, child: &Allow) -> bool {
    let target_ok = match (parent.target, child.target) {
        (Target::Internet, Target::Internet) => true,
        (Target::Internet, Target::Cidr(c)) => {
            c.valid() && RESERVED.iter().all(|r| !c.within(*r) && !r.within(c))
        }
        (Target::Cidr(p), Target::Cidr(c)) => cidr_within(p, c),
        (Target::Sandbox(a), Target::Sandbox(b)) => a == b,
        _ => false,
    };
    let port_ok = parent.port.is_none() || parent.port == child.port;
    let proto_ok = parent.proto.is_none() || parent.proto == child.proto;
    target_ok && port_ok && proto_ok
}

/// Returns `true` when `child` network rules are monotonically attenuated
/// relative to `parent` (`child.dns => parent.dns`, no `publish`, and every
/// child allow rule lies within some parent allow rule).
#[must_use]
pub fn network_attenuated(parent: &Network, child: &Network) -> bool {
    if child.dns && !parent.dns {
        return false;
    }
    if !child.publish.is_empty() {
        return false;
    }
    child
        .allow
        .iter()
        .all(|c| parent.allow.iter().any(|p| within_allow(p, c)))
}

/// Returns `true` when `spec` uses zero host-authority surfaces (no
/// `AttachSource::Host`, no `SecretSource::File`, no host `sockets`, and no
/// `network.publish`).
#[must_use]
pub fn child_host_authority_free(spec: &Spec) -> bool {
    let no_host_attach = spec
        .attachments
        .iter()
        .all(|a| !matches!(a.source, AttachSource::Host(_)));
    let no_file_secrets = spec
        .secrets
        .iter()
        .all(|s| !matches!(s.source, SecretSource::File(_)));
    no_host_attach && no_file_secrets && spec.sockets.is_empty() && spec.network.publish.is_empty()
}

/// Evaluates all monotonic attenuation rules for spawning `child_spec` under
/// `parent_spec` and returns every violated constraint (empty = admitted).
#[must_use]
pub fn check_child_attenuated(
    parent_spec: &Spec,
    parent_domain: &str,
    active_children: u32,
    used_disk: u64,
    child_spec: &Spec,
    child_domain: &str,
) -> Vec<NestingRefusal> {
    let mut refusals = Vec::new();
    let pn = parent_spec.nesting;
    let cn = child_spec.nesting;

    if pn.max_depth == 0 || cn.max_depth >= pn.max_depth {
        refusals.push(NestingRefusal::DepthExhausted);
    }
    if active_children >= pn.max_children {
        refusals.push(NestingRefusal::ChildLimitReached);
    }
    if used_disk.saturating_add(child_spec.limits.disk) > pn.disk_pool {
        refusals.push(NestingRefusal::DiskPoolExhausted);
    }
    if child_spec.limits.memory > parent_spec.limits.memory {
        refusals.push(NestingRefusal::MemoryExceeded);
    }
    if child_spec.limits.cpu > parent_spec.limits.cpu {
        refusals.push(NestingRefusal::CpuExceeded);
    }
    if child_spec.limits.tasks > parent_spec.limits.tasks {
        refusals.push(NestingRefusal::TasksExceeded);
    }
    if !child_host_authority_free(child_spec) {
        refusals.push(NestingRefusal::HostAuthorityForbidden);
    }
    if !network_attenuated(&parent_spec.network, &child_spec.network) {
        refusals.push(NestingRefusal::NetworkEscalation);
    }
    if !domain_allowed(parent_domain, child_domain) {
        refusals.push(NestingRefusal::DomainEscalation);
    }
    refusals
}

/// Boolean decision mirroring `Sandbox.Nesting.childAttenuated`.
#[must_use]
pub fn child_attenuated(
    parent_spec: &Spec,
    parent_domain: &str,
    active_children: u32,
    used_disk: u64,
    child_spec: &Spec,
    child_domain: &str,
) -> bool {
    check_child_attenuated(
        parent_spec,
        parent_domain,
        active_children,
        used_disk,
        child_spec,
        child_domain,
    )
    .is_empty()
}

/// Returns `true` if `ancestor` is a strict ancestor of `node` in `parents`
/// (bounded against accidental cycles).
#[must_use]
pub fn is_strict_ancestor(parents: &BTreeMap<u64, Option<u64>>, ancestor: u64, node: u64) -> bool {
    let mut current = node;
    let mut visited = BTreeSet::new();
    while visited.insert(current) {
        let Some(Some(p)) = parents.get(&current).copied() else {
            return false;
        };
        if p == ancestor {
            return true;
        }
        current = p;
    }
    false
}

/// Returns all sandbox IDs in the strict subtree beneath `parent_id`
/// (excluding `parent_id` itself), sorted ascending.
#[must_use]
pub fn subtree_descendants(parents: &BTreeMap<u64, Option<u64>>, parent_id: u64) -> Vec<u64> {
    parents
        .keys()
        .copied()
        .filter(|&id| id != parent_id && is_strict_ancestor(parents, parent_id, id))
        .collect()
}

/// Returns the deterministic bottom-up cascade teardown order for stopping or
/// removing `root_id`: deepest descendants first, ending with `root_id`.
#[must_use]
pub fn cascade_teardown_order(parents: &BTreeMap<u64, Option<u64>>, root_id: u64) -> Vec<u64> {
    let mut children_by_parent: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
    for (&id, &parent) in parents {
        if let Some(p) = parent {
            children_by_parent.entry(p).or_default().push(id);
        }
    }
    let mut out = Vec::new();
    let mut visited = BTreeSet::new();
    post_order_visit(root_id, &children_by_parent, &mut visited, &mut out);
    out
}

fn post_order_visit(
    id: u64,
    children: &BTreeMap<u64, Vec<u64>>,
    visited: &mut BTreeSet<u64>,
    out: &mut Vec<u64>,
) {
    if !visited.insert(id) {
        return;
    }
    if let Some(kids) = children.get(&id) {
        for &kid in kids {
            post_order_visit(kid, children, visited, out);
        }
    }
    out.push(id);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::spec::{Attachment, InitMode, Limits, Proto, Publish, Secret, Socket};

    fn sample_spec(
        memory: u64,
        disk: u64,
        max_depth: u32,
        max_children: u32,
        disk_pool: u64,
    ) -> Spec {
        Spec {
            version: 1,
            name: "s".to_string(),
            base: "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-base".to_string(),
            roots: Vec::new(),
            limits: Limits {
                memory,
                cpu: 200,
                tasks: 256,
                disk,
            },
            fuse: false,
            network: Network {
                dns: true,
                allow: vec![Allow {
                    target: Target::Cidr(Cidr {
                        base: 0x0a00_0000,
                        bits: 8,
                    }),
                    port: None,
                    proto: None,
                }],
                publish: Vec::new(),
            },
            attachments: Vec::new(),
            secrets: Vec::new(),
            sockets: Vec::new(),
            caches: Vec::new(),
            user: 0,
            group: 0,
            workdir: "/work".to_string(),
            env: Vec::new(),
            init_mode: InitMode::Systemd,
            nesting: NestingSpec {
                max_depth,
                max_children,
                parent: None,
                disk_pool,
                build_broker: false,
            },
        }
    }

    #[test]
    fn child_attenuated_enforces_depth_domain_network_host_authority_and_budget() {
        let parent = sample_spec(1024 * 1024 * 1024, 1024, 2, 4, 4096);
        let mut child = sample_spec(512 * 1024 * 1024, 1024, 1, 2, 1024);
        child.network.allow = vec![Allow {
            target: Target::Cidr(Cidr {
                base: 0x0a01_0000,
                bits: 16,
            }),
            port: Some(443),
            proto: Some(Proto::Tcp),
        }];
        assert!(child_attenuated(
            &parent,
            "private/team-a",
            0,
            0,
            &child,
            "private/team-a"
        ));
        assert!(child_attenuated(
            &parent,
            "private/team-a",
            0,
            0,
            &child,
            "public"
        ));
        assert!(!child_attenuated(
            &parent,
            "public",
            0,
            0,
            &child,
            "private/team-a"
        ));
        assert!(!child_attenuated(
            &parent,
            "private/team-a",
            0,
            0,
            &child,
            "private/team-b"
        ));

        // Host authority surfaces must be refused.
        let mut host_attach = child.clone();
        host_attach.attachments.push(Attachment {
            name: "src".to_string(),
            source: AttachSource::Host("/etc".to_string()),
            write: false,
            noexec: true,
        });
        assert!(
            check_child_attenuated(&parent, "public", 0, 0, &host_attach, "public")
                .contains(&NestingRefusal::HostAuthorityForbidden)
        );

        let mut file_secret = child.clone();
        file_secret.secrets.push(Secret {
            name: "k".to_string(),
            source: SecretSource::File("/etc/shadow".to_string()),
            env: None,
        });
        assert!(
            check_child_attenuated(&parent, "public", 0, 0, &file_secret, "public")
                .contains(&NestingRefusal::HostAuthorityForbidden)
        );

        let mut sock_child = child.clone();
        sock_child.sockets.push(Socket {
            name: "s".to_string(),
            path: "/run/host.sock".to_string(),
            env: None,
        });
        assert!(
            check_child_attenuated(&parent, "public", 0, 0, &sock_child, "public")
                .contains(&NestingRefusal::HostAuthorityForbidden)
        );

        let mut pub_child = child.clone();
        pub_child.network.publish.push(Publish {
            host_address: 0x7f00_0001,
            host_port: 8080,
            sandbox_port: 80,
        });
        let pub_refusals = check_child_attenuated(&parent, "public", 0, 0, &pub_child, "public");
        assert!(pub_refusals.contains(&NestingRefusal::HostAuthorityForbidden));
        assert!(pub_refusals.contains(&NestingRefusal::NetworkEscalation));
    }

    #[test]
    fn subtree_and_cascade_teardown_are_bottom_up() {
        let mut parents = BTreeMap::new();
        parents.insert(1, None);
        parents.insert(2, Some(1));
        parents.insert(3, Some(1));
        parents.insert(4, Some(2));
        parents.insert(9, None);

        assert_eq!(subtree_descendants(&parents, 1), vec![2, 3, 4]);
        assert_eq!(subtree_descendants(&parents, 2), vec![4]);
        assert_eq!(subtree_descendants(&parents, 9), Vec::<u64>::new());
        assert_eq!(cascade_teardown_order(&parents, 1), vec![4, 2, 3, 1]);
    }
}
