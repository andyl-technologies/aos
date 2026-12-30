//! Hierarchical sandbox nesting policy, monotonic attenuation, subtree
//! visibility, and cascade teardown ordering (`Sandbox.Nesting`).
//!
//! Logical nesting with flat kernel execution: `aos-sandboxd` runs on the host
//! and exposes an opt-in per-sandbox attenuated socket (`/run/host/sandbox.sock`)
//! whenever `parent.spec.nesting.max_depth > 0`. Global `/run/aos-sandbox/daemon.sock`
//! remains strictly host-only (`Sandbox.Authz.sandbox_peer_refused`).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::addr::{Cidr, RESERVED};
use crate::spec::{
    Allow, AttachSource, Network, SchemaError, SecretSource, Spec, Target, parse_terrane_base,
};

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
    /// Parent has reached `max_children` active descendants or child requested
    /// `max_children > parent.max_children`.
    ChildLimitReached,
    /// Child disk request (plus its own `disk_pool`) exceeds parent's remaining `disk_pool` budget.
    DiskPoolExhausted,
    /// Child requested more memory than its parent's limit.
    MemoryExceeded,
    /// Child requested more CPU quota than its parent's limit.
    CpuExceeded,
    /// Child requested more tasks than its parent's limit.
    TasksExceeded,
    /// Child requested host-authority resources (`AttachSource::Host`,
    /// `SecretSource::File`, `Cache.seed`, host `sockets`, or `network.publish`).
    HostAuthorityForbidden,
    /// Child requested DNS or egress rules outside its parent's network envelope.
    NetworkEscalation,
    /// Child base or Terrane attachment requested a disclosure domain outside its parent's domain.
    DomainEscalation,
    /// Child requested `build_broker = true` while parent has `build_broker = false`.
    BuildBrokerEscalation,
    /// Child requested `fuse = true` while parent has `fuse = false`.
    FuseEscalation,
    /// Child requested `kvm = true` while parent has `kvm = false`.
    KvmEscalation,
    /// Child requested a Nix store root outside its parent's allowed root closure.
    RootEscalation,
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
            Self::BuildBrokerEscalation => "build-broker-escalation",
            Self::FuseEscalation => "fuse-escalation",
            Self::KvmEscalation => "kvm-escalation",
            Self::RootEscalation => "root-escalation",
        }
    }
}

impl fmt::Display for NestingRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for NestingRefusal {}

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

fn canonicalize_domain(domain: &str) -> Result<String, String> {
    if domain == "public" {
        Ok("public".to_string())
    } else if is_valid_private_domain(domain) {
        Ok(format!("private/{}", normalize_private_domain(domain)))
    } else {
        Err(format!("invalid disclosure domain `{domain}`"))
    }
}

/// Computes the lattice join of two disclosure domains (`public <= private/X`;
/// disjoint `private/A` and `private/B` fail closed).
///
/// # Errors
/// Returns an error if either domain is malformed or if the two domains are
/// distinct `private/*` domains with no common upper bound.
pub fn join_disclosure_domains(a: &str, b: &str) -> Result<String, String> {
    let ca = canonicalize_domain(a)?;
    let cb = canonicalize_domain(b)?;
    if ca == "public" {
        Ok(cb)
    } else if cb == "public" || ca == cb {
        Ok(ca)
    } else {
        Err(format!("disjoint disclosure domains: `{ca}` and `{cb}`"))
    }
}

/// Computes the effective disclosure domain for a sandbox by taking the
/// disclosure-lattice join over:
/// - `spec.base` (if it is a `terrane:` reference),
/// - every `AttachSource::Terrane { domain, .. }` entry in `spec.attachments`, and
/// - `persisted_taint` (if a sticky private domain taint was previously recorded).
///
/// Defaults to `"public"` when no private domain is present.
///
/// # Errors
/// Fails closed with an error string if `spec.base` is a malformed `terrane:`
/// reference, any domain is invalid, or two sources introduce disjoint private
/// domains (`private/A` and `private/B`).
pub fn effective_disclosure_domain(
    spec: &Spec,
    persisted_taint: Option<&str>,
) -> Result<String, String> {
    let mut effective = "public".to_string();

    if let Some((base_domain, _)) = parse_terrane_base(&spec.base) {
        effective = join_disclosure_domains(&effective, &base_domain)?;
    } else if spec.base.starts_with("terrane:") {
        return Err(format!("invalid Terrane base specifier `{}`", spec.base));
    }

    for att in &spec.attachments {
        if let AttachSource::Terrane { domain, .. } = &att.source {
            effective = join_disclosure_domains(&effective, domain)?;
        }
    }

    if let Some(taint) = persisted_taint {
        effective = join_disclosure_domains(&effective, taint)?;
    }

    Ok(effective)
}

/// Checks that every store root requested by a nested child lies within its
/// parent's allowed root set (`parent_allowed_roots`).
///
/// # Errors
/// Returns [`NestingRefusal::RootEscalation`] if any entry in `child_roots` is
/// absent from `parent_allowed_roots`.
pub fn check_child_roots_attenuated(
    parent_allowed_roots: &BTreeSet<String>,
    child_roots: &[String],
) -> Result<(), NestingRefusal> {
    if child_roots
        .iter()
        .all(|root| parent_allowed_roots.contains(root))
    {
        Ok(())
    } else {
        Err(NestingRefusal::RootEscalation)
    }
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

/// Returns `true` when hostname allowlist pattern `parent` subsumes `child`.
#[must_use]
pub fn host_pattern_covers(parent: &str, child: &str) -> bool {
    let has_dot_suffix = |host: &str, suffix: &str| -> bool {
        let h = host.to_ascii_lowercase();
        let s = format!(".{}", suffix.to_ascii_lowercase());
        h.len() > s.len() && h.ends_with(&s)
    };
    match (parent.strip_prefix("*."), child.strip_prefix("*.")) {
        (Some(ps), Some(cs)) => ps.eq_ignore_ascii_case(cs) || has_dot_suffix(cs, ps),
        (Some(ps), None) => has_dot_suffix(child, ps),
        (None, Some(_)) => false,
        (None, None) => parent.eq_ignore_ascii_case(child),
    }
}

/// Returns `true` when `child` network rules are monotonically attenuated
/// relative to `parent` (`child.dns => parent.dns`, no `publish`, every
/// child allow rule lies within some parent allow rule, any parent hostname
/// allowlist is preserved or narrowed, and a `proxy_only` parent cannot spawn
/// a direct-egress child with non-empty allow rules).
#[must_use]
pub fn network_attenuated(parent: &Network, child: &Network) -> bool {
    if child.dns && !parent.dns {
        return false;
    }
    if !child.publish.is_empty() {
        return false;
    }
    if parent.proxy_only && !child.proxy_only && !child.allow.is_empty() {
        return false;
    }
    let allow_ok = child
        .allow
        .iter()
        .all(|c| parent.allow.iter().any(|p| within_allow(p, c)));
    let hosts_ok = parent.host_allowlist.is_empty()
        || child.allow.is_empty()
        || (!child.host_allowlist.is_empty()
            && child.host_allowlist.iter().all(|c| {
                parent
                    .host_allowlist
                    .iter()
                    .any(|p| host_pattern_covers(p, c))
            }));
    allow_ok && hosts_ok
}

/// Returns `true` when `spec` uses zero host-authority surfaces (no
/// `AttachSource::Host`, no `SecretSource::File`, no `Cache.seed`, no host
/// `sockets`, and no `network.publish`).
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
    let no_cache_seeds = spec.caches.iter().all(|c| c.seed.is_none());
    no_host_attach
        && no_file_secrets
        && no_cache_seeds
        && spec.sockets.is_empty()
        && spec.network.publish.is_empty()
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
    if active_children >= pn.max_children || cn.max_children > pn.max_children {
        refusals.push(NestingRefusal::ChildLimitReached);
    }
    let disk_exceeded = used_disk
        .checked_add(child_spec.limits.disk)
        .and_then(|total| total.checked_add(cn.disk_pool))
        .is_none_or(|total| total > pn.disk_pool);
    if disk_exceeded {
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
    if cn.build_broker && !pn.build_broker {
        refusals.push(NestingRefusal::BuildBrokerEscalation);
    }
    if child_spec.fuse && !parent_spec.fuse {
        refusals.push(NestingRefusal::FuseEscalation);
    }
    if child_spec.kvm && !parent_spec.kvm {
        refusals.push(NestingRefusal::KvmEscalation);
    }
    if !child_host_authority_free(child_spec) {
        refusals.push(NestingRefusal::HostAuthorityForbidden);
    }
    if !network_attenuated(&parent_spec.network, &child_spec.network) {
        refusals.push(NestingRefusal::NetworkEscalation);
    }
    let terrane_attachments_ok = child_spec.attachments.iter().all(|att| match &att.source {
        AttachSource::Terrane { domain, .. } => domain_allowed(parent_domain, domain),
        AttachSource::Host(_) | AttachSource::Export { .. } => true,
    });
    if !domain_allowed(parent_domain, child_domain) || !terrane_attachments_ok {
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
            kvm: false,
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
                host_allowlist: Vec::new(),
                proxy_only: false,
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

    #[test]
    fn h2_hardening_rejects_cache_seed_domain_pool_fanout_broker_fuse_and_roots() {
        use crate::spec::Cache;

        let parent = sample_spec(1024 * 1024 * 1024, 1024, 2, 4, 4096);
        let child = sample_spec(512 * 1024 * 1024, 1024, 1, 2, 1024);

        // Cache seed is host authority and must be refused for children.
        let mut seeded_child = child.clone();
        seeded_child.caches.push(Cache {
            path: "/var/cache/bazel".to_string(),
            seed: Some("/srv/cache/bazel".to_string()),
        });
        assert!(!child_host_authority_free(&seeded_child));
        assert!(
            check_child_attenuated(&parent, "public", 0, 0, &seeded_child, "public")
                .contains(&NestingRefusal::HostAuthorityForbidden)
        );

        // Unseeded private cache remains permitted.
        let mut unseeded_child = child.clone();
        unseeded_child.caches.push(Cache {
            path: "/var/cache/go".to_string(),
            seed: None,
        });
        assert!(child_host_authority_free(&unseeded_child));
        assert!(child_attenuated(
            &parent,
            "public",
            0,
            0,
            &unseeded_child,
            "public"
        ));

        // Terrane attachment domain escalation must be refused even when child_domain is public.
        let mut bad_terrane_att = child.clone();
        bad_terrane_att.attachments.push(Attachment {
            name: "secret-tree".to_string(),
            source: AttachSource::Terrane {
                reference: "heads/main".to_string(),
                domain: "private/team-b".to_string(),
                subpath: String::new(),
                follow: false,
            },
            write: false,
            noexec: true,
        });
        assert!(
            check_child_attenuated(&parent, "public", 0, 0, &bad_terrane_att, "public")
                .contains(&NestingRefusal::DomainEscalation)
        );
        assert!(
            check_child_attenuated(&parent, "private/team-a", 0, 0, &bad_terrane_att, "public")
                .contains(&NestingRefusal::DomainEscalation)
        );
        assert!(child_attenuated(
            &parent,
            "private/team-b",
            0,
            0,
            &bad_terrane_att,
            "public"
        ));

        // Child max_children > parent max_children must be refused.
        let mut fanout_child = child.clone();
        fanout_child.nesting.max_children = 5;
        assert!(
            check_child_attenuated(&parent, "public", 0, 0, &fanout_child, "public")
                .contains(&NestingRefusal::ChildLimitReached)
        );

        // Child sub-pool (disk_pool) must be accounted against parent's disk_pool.
        let mut pool_child = child.clone();
        pool_child.limits.disk = 2048;
        pool_child.nesting.disk_pool = 2049;
        assert!(
            check_child_attenuated(&parent, "public", 0, 0, &pool_child, "public")
                .contains(&NestingRefusal::DiskPoolExhausted)
        );
        // Exact fit: used(1024) + disk(1024) + sub_pool(2048) == 4096.
        pool_child.limits.disk = 1024;
        pool_child.nesting.disk_pool = 2048;
        assert!(child_attenuated(
            &parent,
            "public",
            0,
            1024,
            &pool_child,
            "public"
        ));

        // Overflow on disk arithmetic must fail closed.
        let mut overflow_child = child.clone();
        overflow_child.nesting.disk_pool = u64::MAX;
        assert!(
            check_child_attenuated(&parent, "public", 0, 1, &overflow_child, "public")
                .contains(&NestingRefusal::DiskPoolExhausted)
        );

        // build_broker escalation must be refused unless parent has build_broker.
        let mut broker_child = child.clone();
        broker_child.nesting.build_broker = true;
        assert!(
            check_child_attenuated(&parent, "public", 0, 0, &broker_child, "public")
                .contains(&NestingRefusal::BuildBrokerEscalation)
        );
        let mut broker_parent = parent.clone();
        broker_parent.nesting.build_broker = true;
        assert!(child_attenuated(
            &broker_parent,
            "public",
            0,
            0,
            &broker_child,
            "public"
        ));

        // fuse escalation must be refused unless parent has fuse.
        let mut fuse_child = child.clone();
        fuse_child.fuse = true;
        assert!(
            check_child_attenuated(&parent, "public", 0, 0, &fuse_child, "public")
                .contains(&NestingRefusal::FuseEscalation)
        );
        let mut fuse_parent = parent.clone();
        fuse_parent.fuse = true;
        assert!(child_attenuated(
            &fuse_parent,
            "public",
            0,
            0,
            &fuse_child,
            "public"
        ));

        // check_child_roots_attenuated enforces subset of parent's allowed roots.
        let allowed_roots: BTreeSet<String> = [
            "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-a".to_string(),
            "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-b".to_string(),
        ]
        .into_iter()
        .collect();
        assert_eq!(
            check_child_roots_attenuated(
                &allowed_roots,
                &["/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-a".to_string()]
            ),
            Ok(())
        );
        assert_eq!(
            check_child_roots_attenuated(
                &allowed_roots,
                &["/nix/store/cccccccccccccccccccccccccccccccc-c".to_string()]
            ),
            Err(NestingRefusal::RootEscalation)
        );
    }

    #[test]
    fn effective_disclosure_domain_joins_base_attachments_and_persisted_taint() {
        let mut spec = sample_spec(1024 * 1024 * 1024, 1024, 0, 0, 0);
        assert_eq!(
            effective_disclosure_domain(&spec, None).as_deref(),
            Ok("public")
        );
        assert_eq!(
            effective_disclosure_domain(&spec, Some("private/team-a")).as_deref(),
            Ok("private/team-a")
        );

        spec.base = "terrane:private/team-a:heads/main".to_string();
        assert_eq!(
            effective_disclosure_domain(&spec, None).as_deref(),
            Ok("private/team-a")
        );
        assert_eq!(
            effective_disclosure_domain(&spec, Some("public")).as_deref(),
            Ok("private/team-a")
        );
        assert_eq!(
            effective_disclosure_domain(&spec, Some("private/team-a")).as_deref(),
            Ok("private/team-a")
        );
        // Disjoint persisted taint must fail closed.
        assert!(effective_disclosure_domain(&spec, Some("private/team-b")).is_err());

        // Public base + private attachment -> private domain.
        spec.base = "terrane:heads/base".to_string();
        spec.attachments.push(Attachment {
            name: "repo".to_string(),
            source: AttachSource::Terrane {
                reference: "heads/main".to_string(),
                domain: "private/alpha".to_string(),
                subpath: String::new(),
                follow: false,
            },
            write: false,
            noexec: true,
        });
        assert_eq!(
            effective_disclosure_domain(&spec, None).as_deref(),
            Ok("private/alpha")
        );

        // Two attachments from disjoint private domains must fail closed.
        spec.attachments.push(Attachment {
            name: "other".to_string(),
            source: AttachSource::Terrane {
                reference: "heads/main".to_string(),
                domain: "private/beta".to_string(),
                subpath: String::new(),
                follow: false,
            },
            write: false,
            noexec: true,
        });
        assert!(effective_disclosure_domain(&spec, None).is_err());

        // Malformed terrane base fails closed.
        let mut bad_base = sample_spec(1024 * 1024 * 1024, 1024, 0, 0, 0);
        bad_base.base = "terrane:bad-domain:heads/main".to_string();
        assert!(effective_disclosure_domain(&bad_base, None).is_err());
    }

    #[test]
    fn proxy_only_is_monotonically_attenuated_for_nested_children() {
        let mut parent = sample_spec(1024 * 1024 * 1024, 1024, 2, 4, 4096);
        parent.network.proxy_only = true;

        let mut direct_child = sample_spec(512 * 1024 * 1024, 1024, 1, 2, 1024);
        direct_child.network.proxy_only = false;
        assert!(
            check_child_attenuated(&parent, "public", 0, 0, &direct_child, "public")
                .contains(&NestingRefusal::NetworkEscalation)
        );

        let mut proxy_child = direct_child.clone();
        proxy_child.network.proxy_only = true;
        assert!(child_attenuated(
            &parent,
            "public",
            0,
            0,
            &proxy_child,
            "public"
        ));

        let mut offline_child = direct_child;
        offline_child.network.allow.clear();
        assert!(child_attenuated(
            &parent,
            "public",
            0,
            0,
            &offline_child,
            "public"
        ));

        // A direct-egress parent may attenuate a child to proxy_only = true.
        parent.network.proxy_only = false;
        assert!(child_attenuated(
            &parent,
            "public",
            0,
            0,
            &proxy_child,
            "public"
        ));
    }
}
