//! Administrator host policy file (`/etc/aos/sandbox/policy.json`) and spec refusals.
//!
//! Mirrors `Sandbox.HostPolicy` and `Reference.Schema.parsePolicy`.

use serde_json::{Map, Value};

use crate::addr::{Cidr, LINK_LOCAL, LOOPBACK, RESERVED, UNSPECIFIED, block_size};
use crate::alloc::{UID_SPAN, address as alloc_address, gateway as alloc_gateway};
use crate::authz::AuthzPolicy;
use crate::spec::{
    AttachSource, Publish, SchemaError, SecretSource, Spec, Target, as_object, field_err,
    get_bool_or, get_str, get_str_list, get_u32, get_u64, parse_terrane_base, valid_store_path,
};
use crate::text::beneath;

/// Minimum allowed `uidBase`, keeping sandbox user namespaces above ordinary host UIDs.
pub const MIN_UID_BASE: u64 = 1_048_576;

/// Allowed host directory root for attachments, secrets, or sockets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Root {
    /// Fixed host directory.
    Path(String),
    /// The sandbox owner's home directory (`"~"` in JSON).
    Home,
}

impl Root {
    /// Resolves this root for an owner whose home directory is `home`.
    #[must_use]
    pub fn resolve<'a>(&'a self, home: &'a str) -> &'a str {
        match self {
            Self::Path(dir) => dir.as_str(),
            Self::Home => home,
        }
    }
}

/// Host Terrane integration settings rendered into `/etc/aos/sandbox/policy.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TerranePolicy {
    /// Whether Terrane integration is enabled on this host.
    pub enabled: bool,
    /// Terrane store URL (e.g. `file:///var/lib/terrane/store` or gateway URL).
    pub store: String,
    /// Host Terrane IPC socket directory (default `/run/terrane`).
    pub ipc_dir: String,
    /// Allowed Terrane disclosure domains (empty allows any valid domain when enabled).
    pub domains: Vec<String>,
    /// Trusted 64-hex Ed25519 issuer public keys for commit verification.
    pub issuers: Vec<String>,
}

impl Default for TerranePolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            store: String::new(),
            ipc_dir: "/run/terrane".to_string(),
            domains: Vec::new(),
            issuers: Vec::new(),
        }
    }
}

/// Host-wide policy ceilings and allowlists (`/etc/aos/sandbox/policy.json`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostPolicy {
    /// GID whose members may create sandboxes.
    pub users: u32,
    /// GID whose members hold admin/owner rights on all sandboxes.
    pub admins: u32,
    /// First host UID for slot 0.
    pub uid_base: u64,
    /// First XFS project ID for slot 0.
    pub project_base: u64,
    /// Reserved IPv4 subnet for gateway and sandbox addresses.
    pub subnet: Cidr,
    /// Maximum simultaneous live sandboxes (slot count).
    pub capacity: u64,
    /// Total disk quota pool in bytes.
    pub pool: u64,
    /// Maximum live sandboxes owned by one user.
    pub max_per_user: u64,
    /// Maximum per-sandbox disk quota in bytes.
    pub max_disk: u64,
    /// Maximum per-sandbox memory limit in bytes.
    pub max_memory: u64,
    /// Maximum per-sandbox CPU quota percent.
    pub max_cpu: u64,
    /// Maximum per-sandbox tasks limit.
    pub max_tasks: u64,
    /// Allowed read-only base root tree store paths or Terrane references.
    pub bases: Vec<String>,
    /// Allowed host roots for attachments and cache seeds.
    pub attach_roots: Vec<Root>,
    /// Allowed host roots for secret files.
    pub secret_roots: Vec<Root>,
    /// Allowed host roots for forwarded Unix sockets.
    pub socket_roots: Vec<Root>,
    /// Allowed external CIDR destination ranges.
    pub destinations: Vec<Cidr>,
    /// Whether specs may use the `internet` target keyword.
    pub internet: bool,
    /// Lowest loopback host port a non-admin may publish.
    pub publish_low: u32,
    /// Highest loopback host port a non-admin may publish.
    pub publish_high: u32,
    /// Store path of `aos-sbx-init`.
    pub init: String,
    /// Optional Terrane content-addressed tree store integration policy.
    pub terrane: TerranePolicy,
    /// Optional host directory containing an offline APM package registry
    /// bind-mounted read-only at `/run/host/registry`.
    pub host_registry: Option<String>,
    /// Whether opt-in `/dev/kvm` passthrough may be granted to sandboxes.
    pub allow_kvm: bool,
    /// Whether host `uid 0` (root / system service owner) is exempt from `max_per_user`.
    pub root_exempt_from_max_per_user: bool,
}

/// Policy refusal reason produced by [`HostPolicy::refusals`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// Base root tree is not in `policy.bases`.
    Base,
    /// Disk quota exceeds `policy.max_disk`.
    Disk,
    /// Memory limit exceeds `policy.max_memory`.
    Memory,
    /// CPU limit exceeds `policy.max_cpu`.
    Cpu,
    /// Tasks limit exceeds `policy.max_tasks`.
    Tasks,
    /// Host attachment lies outside `policy.attach_roots`.
    Attachment(String),
    /// Secret file lies outside `policy.secret_roots`.
    Secret(String),
    /// Forwarded socket lies outside `policy.socket_roots`.
    Socket(String),
    /// Cache seed lies outside `policy.attach_roots`.
    CacheSeed(String),
    /// Allow rule CIDR at `index` is not within any `policy.destinations`.
    Destination(usize),
    /// Spec requested `internet` while `policy.internet` is false.
    Internet,
    /// Publish rule at `index` is outside the owner's publish authority.
    Publish(usize),
    /// Spec requested `/dev/kvm` while `policy.allow_kvm` is false.
    Kvm,
}

impl Refusal {
    /// Wire code name and optional subject matching `Sandbox.HostPolicy.Refusal.code`.
    #[must_use]
    pub fn code(&self) -> (&'static str, Option<String>) {
        match self {
            Self::Base => ("base", None),
            Self::Disk => ("disk", None),
            Self::Memory => ("memory", None),
            Self::Cpu => ("cpu", None),
            Self::Tasks => ("tasks", None),
            Self::Attachment(s) => ("attachment", Some(s.clone())),
            Self::Secret(s) => ("secret", Some(s.clone())),
            Self::Socket(s) => ("socket", Some(s.clone())),
            Self::CacheSeed(s) => ("cacheSeed", Some(s.clone())),
            Self::Destination(i) => ("destination", Some(i.to_string())),
            Self::Internet => ("internet", None),
            Self::Publish(i) => ("publish", Some(i.to_string())),
            Self::Kvm => ("kvm", None),
        }
    }

    /// Serializes this refusal as `{"refusal": NAME}` or `{"refusal": NAME, "subject": TEXT}`.
    #[must_use]
    pub fn to_json(&self) -> Value {
        let (code, subject) = self.code();
        let mut obj = Map::new();
        obj.insert("refusal".to_string(), Value::String(code.to_string()));
        if let Some(sub) = subject {
            obj.insert("subject".to_string(), Value::String(sub));
        }
        Value::Object(obj)
    }
}

/// Returns whether `path` lies beneath any root in `roots` for an owner with `home`.
#[must_use]
pub fn under(home: &str, roots: &[Root], path: &str) -> bool {
    roots.iter().any(|root| beneath(root.resolve(home), path))
}

impl HostPolicy {
    /// Gateway / DNS stub address derived from `subnet`.
    #[must_use]
    pub fn gateway(&self) -> u32 {
        alloc_gateway(self.subnet.base)
    }

    /// Sandbox IPv4 address for `slot`.
    #[must_use]
    pub fn address(&self, slot: u32) -> u32 {
        alloc_address(self.subnet.base, slot)
    }

    /// Extracts the [`AuthzPolicy`] projection used for client authorization.
    #[must_use]
    pub fn authz_policy(&self) -> AuthzPolicy {
        AuthzPolicy {
            users: self.users,
            admins: self.admins,
            sandbox_uids: u32::try_from(self.uid_base).unwrap_or(u32::MAX),
        }
    }

    /// Validates that the policy itself is usable (`Sandbox.HostPolicy.HostPolicy.valid`).
    #[must_use]
    pub fn valid(&self) -> bool {
        let uid_space: u64 = 4_294_967_296;
        let Some(uid_end) = self
            .capacity
            .checked_mul(UID_SPAN)
            .and_then(|span| self.uid_base.checked_add(span))
        else {
            return false;
        };

        let forbidden_dests = [self.subnet, UNSPECIFIED, LOOPBACK, LINK_LOCAL];

        self.uid_base >= MIN_UID_BASE
            && uid_end < uid_space - 1
            && self.capacity >= 1
            && self.subnet.valid()
            && self.capacity.saturating_add(2) <= block_size(self.subnet.bits)
            && RESERVED.iter().any(|range| self.subnet.within(*range))
            && valid_store_path(&self.init)
            && self.destinations.iter().all(|range| {
                range.valid()
                    && !forbidden_dests
                        .iter()
                        .any(|forbidden| range.overlaps(*forbidden))
            })
    }

    /// Returns whether an owner (with administrator flag `admin`) may publish `publish`.
    #[must_use]
    pub fn may_publish(&self, admin: bool, publish: &Publish) -> bool {
        admin
            || (LOOPBACK.contains(publish.host_address)
                && publish.host_port >= 1024
                && publish.host_port >= self.publish_low
                && publish.host_port <= self.publish_high)
    }

    /// Returns whether `base` is permitted by this host policy (`Sandbox.HostPolicy.allowsBase`).
    #[must_use]
    pub fn allows_base(&self, base: &str) -> bool {
        if !self.bases.iter().any(|allowed| allowed == base) {
            return false;
        }
        if let Some((domain, _)) = parse_terrane_base(base) {
            self.terrane.enabled
                && (self.terrane.domains.is_empty()
                    || self.terrane.domains.iter().any(|d| d == &domain))
        } else if base.starts_with("terrane:") {
            self.terrane.enabled
        } else {
            true
        }
    }

    /// Evaluates every policy check against `spec` for an owner with `home` and `admin`.
    #[must_use]
    pub fn refusals(&self, home: &str, admin: bool, spec: &Spec) -> Vec<Refusal> {
        let mut out = Vec::new();

        if !self.allows_base(&spec.base) {
            out.push(Refusal::Base);
        }
        if spec.limits.disk > self.max_disk {
            out.push(Refusal::Disk);
        }
        if spec.limits.memory > self.max_memory {
            out.push(Refusal::Memory);
        }
        if spec.limits.cpu > self.max_cpu {
            out.push(Refusal::Cpu);
        }
        if spec.limits.tasks > self.max_tasks {
            out.push(Refusal::Tasks);
        }

        for att in &spec.attachments {
            match &att.source {
                AttachSource::Host(path) => {
                    if !under(home, &self.attach_roots, path) {
                        out.push(Refusal::Attachment(att.name.clone()));
                    }
                }
                AttachSource::Export { .. } => {}
                AttachSource::Terrane { domain, .. } => {
                    let allowed = self.terrane.enabled
                        && (self.terrane.domains.is_empty()
                            || self.terrane.domains.iter().any(|d| d == domain));
                    if !allowed {
                        out.push(Refusal::Attachment(att.name.clone()));
                    }
                }
            }
        }
        for secret in &spec.secrets {
            if let SecretSource::File(path) = &secret.source
                && !under(home, &self.secret_roots, path)
            {
                out.push(Refusal::Secret(secret.name.clone()));
            }
        }
        for socket in &spec.sockets {
            if !under(home, &self.socket_roots, &socket.path) {
                out.push(Refusal::Socket(socket.name.clone()));
            }
        }
        for cache in &spec.caches {
            if let Some(seed) = &cache.seed
                && !under(home, &self.attach_roots, seed)
            {
                out.push(Refusal::CacheSeed(cache.path.clone()));
            }
        }

        for (index, allow) in spec.network.allow.iter().enumerate() {
            match allow.target {
                Target::Cidr(range) => {
                    if !self
                        .destinations
                        .iter()
                        .any(|allowed| range.within(*allowed))
                    {
                        out.push(Refusal::Destination(index));
                    }
                }
                Target::Internet => {
                    if !self.internet {
                        out.push(Refusal::Internet);
                    }
                }
                Target::Sandbox(_) => {}
            }
        }

        for (index, publish) in spec.network.publish.iter().enumerate() {
            if !self.may_publish(admin, publish) {
                out.push(Refusal::Publish(index));
            }
        }
        if spec.kvm && !self.allow_kvm {
            out.push(Refusal::Kvm);
        }

        out
    }

    /// Parses a [`HostPolicy`] from JSON following `Reference.Schema.parsePolicy`.
    ///
    /// # Errors
    /// Returns [`SchemaError`] if any required field is missing or malformed.
    pub fn from_json(value: &Value) -> Result<Self, SchemaError> {
        let obj = as_object(value, "policy")?;
        let subnet_raw = get_str(obj, "subnet")?;
        let subnet = Cidr::parse(subnet_raw)
            .ok_or_else(|| field_err("subnet", &format!("not an address range: {subnet_raw}")))?;

        let destinations = get_str_list(obj, "destinations")?
            .into_iter()
            .map(|raw| {
                Cidr::parse(&raw).ok_or_else(|| {
                    field_err("destinations", &format!("not an address range: {raw}"))
                })
            })
            .collect::<Result<Vec<_>, _>>()?;

        let internet = obj
            .get("internet")
            .and_then(Value::as_bool)
            .ok_or_else(|| field_err("internet", "expected boolean"))?;

        let terrane = match obj.get("terrane") {
            Some(Value::Object(tobj)) => {
                let enabled = tobj
                    .get("enabled")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let store = tobj
                    .get("store")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let ipc_dir = tobj
                    .get("ipcDir")
                    .and_then(Value::as_str)
                    .unwrap_or("/run/terrane")
                    .to_string();
                let domains = tobj
                    .get("domains")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(Value::as_str)
                            .map(str::to_string)
                            .collect()
                    })
                    .unwrap_or_default();
                TerranePolicy {
                    enabled,
                    store,
                    ipc_dir,
                    domains,
                    issuers: get_str_list(tobj, "issuers")?,
                }
            }
            _ => TerranePolicy::default(),
        };

        let host_registry = match obj.get("hostRegistry") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) if s.is_empty() => None,
            Some(Value::String(s)) => Some(s.clone()),
            Some(_) => return Err(field_err("hostRegistry", "expected string or null")),
        };

        Ok(Self {
            users: get_u32(obj, "users")?,
            admins: get_u32(obj, "admins")?,
            uid_base: get_u64(obj, "uidBase")?,
            project_base: get_u64(obj, "projectBase")?,
            subnet,
            capacity: get_u64(obj, "capacity")?,
            pool: get_u64(obj, "pool")?,
            max_per_user: get_u64(obj, "maxPerUser")?,
            max_disk: get_u64(obj, "maxDisk")?,
            max_memory: get_u64(obj, "maxMemory")?,
            max_cpu: get_u64(obj, "maxCpu")?,
            max_tasks: get_u64(obj, "maxTasks")?,
            bases: get_str_list(obj, "bases")?,
            attach_roots: parse_roots(obj, "attachRoots")?,
            secret_roots: parse_roots(obj, "secretRoots")?,
            socket_roots: parse_roots(obj, "socketRoots")?,
            destinations,
            internet,
            publish_low: get_u32(obj, "publishLow")?,
            publish_high: get_u32(obj, "publishHigh")?,
            init: get_str(obj, "init")?.to_string(),
            terrane,
            host_registry,
            allow_kvm: get_bool_or(obj, "allowKvm", false)?,
            root_exempt_from_max_per_user: get_bool_or(obj, "rootExemptFromMaxPerUser", false)?,
        })
    }

    /// Serializes this policy's ceilings for the `limits` daemon reply.
    #[must_use]
    pub fn to_json(&self) -> Value {
        let format_roots = |roots: &[Root]| -> Vec<String> {
            roots
                .iter()
                .map(|r| match r {
                    Root::Home => "~".to_string(),
                    Root::Path(p) => p.clone(),
                })
                .collect()
        };

        serde_json::json!({
            "users": self.users,
            "admins": self.admins,
            "uidBase": self.uid_base,
            "projectBase": self.project_base,
            "subnet": self.subnet.format(),
            "capacity": self.capacity,
            "pool": self.pool,
            "maxPerUser": self.max_per_user,
            "maxDisk": self.max_disk,
            "maxMemory": self.max_memory,
            "maxCpu": self.max_cpu,
            "maxTasks": self.max_tasks,
            "bases": self.bases,
            "attachRoots": format_roots(&self.attach_roots),
            "secretRoots": format_roots(&self.secret_roots),
            "socketRoots": format_roots(&self.socket_roots),
            "destinations": self.destinations.iter().map(|c| c.format()).collect::<Vec<_>>(),
            "internet": self.internet,
            "publishLow": self.publish_low,
            "publishHigh": self.publish_high,
            "init": self.init,
            "hostRegistry": self.host_registry,
            "allowKvm": self.allow_kvm,
            "rootExemptFromMaxPerUser": self.root_exempt_from_max_per_user,
            "terrane": {
                "enabled": self.terrane.enabled,
                "store": self.terrane.store,
                "ipcDir": self.terrane.ipc_dir,
                "domains": self.terrane.domains,
                "issuers": self.terrane.issuers,
            },
        })
    }
}

fn parse_roots(obj: &Map<String, Value>, key: &str) -> Result<Vec<Root>, SchemaError> {
    Ok(get_str_list(obj, key)?
        .into_iter()
        .map(|entry| {
            if entry == "~" {
                Root::Home
            } else {
                Root::Path(entry)
            }
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_policy(destinations: Vec<Cidr>) -> HostPolicy {
        HostPolicy {
            users: 100,
            admins: 10,
            uid_base: 1_073_741_824,
            project_base: 5_000,
            subnet: Cidr::parse("10.207.0.0/24").unwrap(),
            capacity: 4,
            pool: 42_949_672_960,
            max_per_user: 2,
            max_disk: 21_474_836_480,
            max_memory: 8_589_934_592,
            max_cpu: 400,
            max_tasks: 8_192,
            bases: vec!["/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-base".to_string()],
            attach_roots: vec![Root::Home],
            secret_roots: Vec::new(),
            socket_roots: Vec::new(),
            destinations,
            internet: true,
            publish_low: 8000,
            publish_high: 8999,
            init: "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-aos-sbx-init".to_string(),
            terrane: TerranePolicy::default(),
            host_registry: None,
            allow_kvm: false,
            root_exempt_from_max_per_user: false,
        }
    }

    #[test]
    fn host_policy_valid_rejects_forbidden_destination_cidrs() {
        let valid_pol = sample_policy(vec![
            Cidr::parse("10.50.0.0/16").unwrap(),
            Cidr::parse("192.0.2.0/24").unwrap(),
        ]);
        assert!(valid_pol.valid());

        for bad_dest in [
            "10.207.0.0/24",   // Exact subnet overlap
            "10.207.0.128/25", // Sub-range of subnet
            "10.0.0.0/8",      // Super-range containing subnet
            "0.0.0.0/0",       // Super-range covering everything
            "0.0.0.0/8",       // Unspecified
            "0.1.0.0/16",      // Inside unspecified
            "127.0.0.0/8",     // Loopback
            "127.0.0.1/32",    // Localhost
            "169.254.0.0/16",  // Link-local / IMDS
            "169.254.169.254", // Cloud IMDS host
        ] {
            let pol = sample_policy(vec![Cidr::parse(bad_dest).unwrap()]);
            assert!(
                !pol.valid(),
                "expected destination {bad_dest} to invalidate HostPolicy"
            );
        }
    }

    #[test]
    fn kvm_passthrough_is_policy_gated_and_root_exemption_honors_capacity_and_pool() {
        use crate::daemon::{ExistingSandbox, admit};
        use crate::nesting::NestingSpec;
        use crate::spec::{InitMode, Limits, Network};

        let mut pol = sample_policy(Vec::new());
        let mut spec = Spec {
            version: 1,
            name: "vm".to_string(),
            base: "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-base".to_string(),
            roots: Vec::new(),
            limits: Limits {
                memory: 536_870_912,
                cpu: 200,
                tasks: 256,
                disk: 1_073_741_824,
            },
            fuse: false,
            kvm: true,
            network: Network::default(),
            attachments: Vec::new(),
            secrets: Vec::new(),
            sockets: Vec::new(),
            caches: Vec::new(),
            user: 0,
            group: 0,
            workdir: "/work".to_string(),
            env: Vec::new(),
            init_mode: InitMode::Systemd,
            nesting: NestingSpec::default(),
        };

        assert_eq!(pol.refusals("/home/u", false, &spec), vec![Refusal::Kvm]);
        pol.allow_kvm = true;
        assert!(pol.refusals("/home/u", false, &spec).is_empty());

        spec.kvm = false;
        pol.allow_kvm = false;
        assert!(pol.refusals("/home/u", false, &spec).is_empty());

        // Root exemption from max_per_user allows uid 0 up to capacity/pool,
        // while non-root remains capped at max_per_user.
        let existing = vec![
            ExistingSandbox {
                owner: 0,
                disk: 1_073_741_824,
            },
            ExistingSandbox {
                owner: 0,
                disk: 1_073_741_824,
            },
        ];
        assert!(!admit(&pol, &existing, 0, 1_073_741_824));
        pol.root_exempt_from_max_per_user = true;
        assert!(admit(&pol, &existing, 0, 1_073_741_824));

        let non_root = vec![
            ExistingSandbox {
                owner: 1000,
                disk: 1_073_741_824,
            },
            ExistingSandbox {
                owner: 1000,
                disk: 1_073_741_824,
            },
        ];
        assert!(!admit(&pol, &non_root, 1000, 1_073_741_824));

        // Capacity still bounds root.
        let at_capacity = vec![
            ExistingSandbox {
                owner: 0,
                disk: 1_073_741_824,
            };
            4
        ];
        assert!(!admit(&pol, &at_capacity, 0, 1_073_741_824));
    }
}
