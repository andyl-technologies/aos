//! Sandbox spec schema, fixed bounds, validation, and JSON parsing.
//!
//! Mirrors `Sandbox.Spec` and `Reference.Schema.parseSpec`.
//!
//! ```text
//! {
//!   "version": 1,
//!   "name": "dev",
//!   "base": "/nix/store/...",
//!   "store": "closure" | "open",
//!   "roots": ["/nix/store/..."],
//!   "limits": {"memory": 268435456, "cpu": 200, "tasks": 256, "disk": 1073741824},
//!   "fuse": false,
//!   "network": {"dns": false, "allow": [], "publish": []},
//!   "attachments": [],
//!   "secrets": [],
//!   "sockets": [],
//!   "caches": [],
//!   "user": 0,
//!   "group": 0,
//!   "workdir": "/work",
//!   "env": []
//! }
//! ```

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;

use crate::addr::{Cidr, format_dotted, parse_dotted};
use crate::nesting::NestingSpec;
use crate::text::{beneath, valid_name, valid_path};

/// Maximum number of Nix store roots in one spec.
pub const MAX_ROOTS: usize = 4096;
/// Maximum number of network allow rules in one spec.
pub const MAX_ALLOW: usize = 64;
/// Maximum number of published ports in one spec.
pub const MAX_PUBLISH: usize = 16;
/// Maximum number of hostname allowlist patterns in one spec.
pub const MAX_HOST_ALLOWLIST: usize = 64;
/// Maximum number of attachments in one spec.
pub const MAX_ATTACHMENTS: usize = 32;
/// Maximum number of secrets in one spec.
pub const MAX_SECRETS: usize = 16;
/// Maximum number of forwarded Unix sockets in one spec.
pub const MAX_SOCKETS: usize = 8;
/// Maximum number of private build caches in one spec.
pub const MAX_CACHES: usize = 16;
/// Maximum number of spec environment variables.
pub const MAX_ENV: usize = 512;
/// Maximum size in bytes of a single secret value.
pub const MAX_SECRET_BYTES: usize = 65_536;
/// Minimum memory limit in bytes (`64 MiB`).
pub const MIN_MEMORY: u64 = 67_108_864;

/// In-sandbox directories reserved by the runtime that caches may not cover.
pub const RESERVED_DIRS: [&str; 7] = ["/nix", "/mnt", "/work", "/run", "/proc", "/sys", "/dev"];

/// Error returned when decoding a spec or policy JSON object fails structurally.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum SchemaError {
    /// Required JSON field missing or wrong type.
    #[error("invalid field `{field}`: {message}")]
    Field {
        /// Field name.
        field: String,
        /// Human-readable reason.
        message: String,
    },
}

/// Transport protocol matched by a network allow rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Proto {
    /// TCP traffic.
    Tcp,
    /// UDP traffic.
    Udp,
}

impl Proto {
    /// Canonical lowercase name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }
}

/// Destination matched by a network allow rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Target {
    /// Specific IPv4 CIDR block.
    Cidr(Cidr),
    /// Any non-reserved IPv4 address.
    Internet,
    /// Another sandbox by numeric identifier.
    Sandbox(u64),
}

/// One network allow rule in a spec.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Allow {
    /// Allowed destination.
    pub target: Target,
    /// Optional destination port (`1..=65535`).
    pub port: Option<u32>,
    /// Optional transport protocol (`None` matches TCP and UDP).
    pub proto: Option<Proto>,
}

/// One published port mapping a host endpoint to the sandbox's loopback.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Publish {
    /// Host IPv4 address (stored as `u64` during validation so out-of-range
    /// values are caught cleanly when constructed programmatically).
    pub host_address: u32,
    /// Host TCP port.
    pub host_port: u32,
    /// Sandbox loopback TCP port.
    pub sandbox_port: u32,
}

/// PID 1 initialization mode inside a sandbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum InitMode {
    /// Full guest `systemd` PID 1 (`aos-sbx-init` forks the exec agent and
    /// `execve`s `/lib/systemd/systemd`). Default for OS/agent sandboxes.
    #[default]
    Systemd,
    /// Ephemeral direct-PID-1 build/action mode (`aos-sbx-init --ephemeral`
    /// installs the identical `Sandbox.Confine` seccomp profile, signals
    /// `READY=1` immediately, and runs the exec/job loop directly as PID 1).
    Ephemeral,
}

impl InitMode {
    /// Canonical lowercase name (`"systemd"` or `"ephemeral"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Systemd => "systemd",
            Self::Ephemeral => "ephemeral",
        }
    }
}

/// Network section of a sandbox spec.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Network {
    /// Whether DNS queries to the host stub resolver are permitted.
    pub dns: bool,
    /// Egress allow rules.
    pub allow: Vec<Allow>,
    /// Published host ports.
    pub publish: Vec<Publish>,
    /// Optional hostname allowlist patterns (`github.com` or `*.crates.io`)
    /// enforced by `aos-net-proxy`.
    pub host_allowlist: Vec<String>,
    /// When `true`, external egress (`internet` and `cidr` rules) is authorized
    /// exclusively through `aos-net-proxy` (`CONNECT` / fetch proxy) and direct
    /// forwarding rules are omitted from `e_<ID>`.
    pub proxy_only: bool,
}

impl Network {
    /// Returns `true` when the sandbox has no DNS, no egress allow rules, and
    /// no published ports, allowing a fast loopback-only empty netns without
    /// consuming a `/24` IPv4 slot or veth/nftables pair.
    #[must_use]
    pub fn is_offline(&self) -> bool {
        !self.dns && self.allow.is_empty() && self.publish.is_empty()
    }
}

/// Source of an attachment mounted at `/mnt/<name>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttachSource {
    /// Host directory path.
    Host(String),
    /// Immutable export from another sandbox of the same owner.
    Export {
        /// Exporting sandbox identifier.
        exporter: u64,
        /// Export name.
        name: String,
    },
    /// Content-addressed Terrane tree exposure (pinned commit or following ref).
    Terrane {
        /// Terrane ref name (e.g. `heads/main`) or 64-hex commit digest.
        reference: String,
        /// Terrane disclosure domain (`public`, `tenant:<name>`, `group:<name>`, `private:<name>`).
        domain: String,
        /// Optional relative subpath inside the Terrane tree.
        subpath: String,
        /// Whether live ref updates may be refreshed atomically via `MOVE_MOUNT_BENEATH`.
        follow: bool,
    },
}

/// One attachment declaration in a spec.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attachment {
    /// Mount point name under `/mnt/`.
    pub name: String,
    /// Host directory or export source.
    pub source: AttachSource,
    /// Whether the sandbox may write to the mount (must be `false` for exports).
    pub write: bool,
    /// Whether execution from the mount is disabled (`MS_NOEXEC`).
    pub noexec: bool,
}

/// Source of a secret delivered at start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecretSource {
    /// Host file read with the owner's credentials on every start.
    File(String),
    /// Value supplied in the `start` request frame.
    Supplied,
}

/// One secret declaration in a spec.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Secret {
    /// Credential filename under `/run/host/credentials/`.
    pub name: String,
    /// File or start-supplied source.
    pub source: SecretSource,
    /// Optional environment variable populated from the credential.
    pub env: Option<String>,
}

/// One forwarded host Unix domain socket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Socket {
    /// Listener name under `/run/host/sockets/`.
    pub name: String,
    /// Target host socket path opened as the owner.
    pub path: String,
    /// Optional environment variable pointing at the in-sandbox socket path.
    pub env: Option<String>,
}

/// One private writable build cache layer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cache {
    /// Mount path inside the sandbox.
    pub path: String,
    /// Optional read-only host seed directory.
    pub seed: Option<String>,
}

/// Per-sandbox resource limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Limits {
    /// Memory limit in bytes (`MemoryMax=`).
    pub memory: u64,
    /// CPU quota in percent of one core (`CPUQuota=`).
    pub cpu: u64,
    /// Maximum tasks/processes (`TasksMax=`).
    pub tasks: u64,
    /// Disk quota in bytes (XFS project hard limit).
    pub disk: u64,
}

/// Persistent sandbox specification (`spec.json`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Spec {
    /// Schema version (must be `1`).
    pub version: u64,
    /// Owner-unique sandbox label.
    pub name: String,
    /// Store path or Terrane reference of the read-only base root tree.
    pub base: String,
    /// Requested Nix store roots.
    pub roots: Vec<String>,
    /// Resource limits.
    pub limits: Limits,
    /// Whether `/dev/fuse` is granted.
    pub fuse: bool,
    /// Whether opt-in, host-policy-gated `/dev/kvm` passthrough is requested.
    pub kvm: bool,
    /// Network rules and published ports.
    pub network: Network,
    /// Host directory and export attachments.
    pub attachments: Vec<Attachment>,
    /// Secret references.
    pub secrets: Vec<Secret>,
    /// Forwarded Unix sockets.
    pub sockets: Vec<Socket>,
    /// Private build caches.
    pub caches: Vec<Cache>,
    /// Default command UID inside the sandbox (`0..65536`).
    pub user: u32,
    /// Default command GID inside the sandbox (`0..65536`).
    pub group: u32,
    /// Default command working directory.
    pub workdir: String,
    /// Default command environment variables.
    pub env: Vec<(String, String)>,
    /// PID 1 initialization mode (`Systemd` default or `Ephemeral` direct-PID-1).
    pub init_mode: InitMode,
    /// Hierarchical nesting policy (`max_depth`, `max_children`, `parent`, `disk_pool`).
    pub nesting: NestingSpec,
}

/// Validation problem returned by [`Spec::problems`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Problem {
    /// Unsupported schema version.
    Version,
    /// Invalid sandbox name.
    Name,
    /// Invalid base store path.
    Base,
    /// Invalid store path in `roots`.
    Root(String),
    /// Too many `roots` entries.
    TooManyRoots,
    /// Memory below [`MIN_MEMORY`].
    Memory,
    /// CPU quota is zero.
    Cpu,
    /// Tasks limit is zero.
    Tasks,
    /// Default `user` or `group` >= 65536.
    User,
    /// Invalid `workdir` path.
    Workdir,
    /// Invalid environment variable name or value.
    Env(String),
    /// Too many environment entries.
    TooManyEnv,
    /// Invalid CIDR range at allow rule `index`.
    AllowRange(usize),
    /// Invalid port at allow rule `index`.
    AllowPort(usize),
    /// Too many allow rules.
    TooManyAllow,
    /// Invalid host/sandbox port at publish entry `index`.
    PublishPort(usize),
    /// Duplicate `(hostAddress, hostPort)` in `publish`.
    DuplicatePublish,
    /// Too many publish entries.
    TooManyPublish,
    /// Invalid hostname allowlist pattern at `index`.
    HostAllowlist(usize),
    /// Too many hostname allowlist patterns.
    TooManyHostAllowlist,
    /// Invalid attachment name.
    AttachmentName(String),
    /// Invalid host path for attachment.
    AttachmentPath(String),
    /// Invalid export name for attachment.
    AttachmentExport(String),
    /// Export attachment requested writable access.
    ExportWritable(String),
    /// Terrane attachment has an invalid ref, domain, or subpath.
    AttachmentTerrane(String),
    /// Terrane attachment requested writable access.
    TerraneWritable(String),
    /// Duplicate attachment names.
    DuplicateAttachment,
    /// Too many attachments.
    TooManyAttachments,
    /// Invalid secret name.
    SecretName(String),
    /// Invalid secret file path.
    SecretPath(String),
    /// Invalid secret env variable name.
    SecretEnv(String),
    /// Duplicate secret names.
    DuplicateSecret,
    /// Too many secrets.
    TooManySecrets,
    /// Invalid socket name.
    SocketName(String),
    /// Invalid socket host path.
    SocketPath(String),
    /// Invalid socket env variable name.
    SocketEnv(String),
    /// Duplicate socket names.
    DuplicateSocket,
    /// Too many sockets.
    TooManySockets,
    /// Invalid or reserved cache mount path.
    CachePath(String),
    /// Invalid cache seed path.
    CacheSeed(String),
    /// Duplicate cache mount paths.
    DuplicateCache,
    /// Too many caches.
    TooManyCaches,
}

impl Problem {
    /// Wire code name and optional subject string matching `Sandbox.Spec.Problem.code`.
    #[must_use]
    pub fn code(&self) -> (&'static str, Option<String>) {
        match self {
            Self::Version => ("version", None),
            Self::Name => ("name", None),
            Self::Base => ("base", None),
            Self::Root(s) => ("root", Some(s.clone())),
            Self::TooManyRoots => ("tooManyRoots", None),
            Self::Memory => ("memory", None),
            Self::Cpu => ("cpu", None),
            Self::Tasks => ("tasks", None),
            Self::User => ("user", None),
            Self::Workdir => ("workdir", None),
            Self::Env(s) => ("env", Some(s.clone())),
            Self::TooManyEnv => ("tooManyEnv", None),
            Self::AllowRange(i) => ("allowRange", Some(i.to_string())),
            Self::AllowPort(i) => ("allowPort", Some(i.to_string())),
            Self::TooManyAllow => ("tooManyAllow", None),
            Self::PublishPort(i) => ("publishPort", Some(i.to_string())),
            Self::DuplicatePublish => ("duplicatePublish", None),
            Self::TooManyPublish => ("tooManyPublish", None),
            Self::HostAllowlist(i) => ("hostAllowlist", Some(i.to_string())),
            Self::TooManyHostAllowlist => ("tooManyHostAllowlist", None),
            Self::AttachmentName(s) => ("attachmentName", Some(s.clone())),
            Self::AttachmentPath(s) => ("attachmentPath", Some(s.clone())),
            Self::AttachmentExport(s) => ("attachmentExport", Some(s.clone())),
            Self::ExportWritable(s) => ("exportWritable", Some(s.clone())),
            Self::AttachmentTerrane(s) => ("attachmentTerrane", Some(s.clone())),
            Self::TerraneWritable(s) => ("terraneWritable", Some(s.clone())),
            Self::DuplicateAttachment => ("duplicateAttachment", None),
            Self::TooManyAttachments => ("tooManyAttachments", None),
            Self::SecretName(s) => ("secretName", Some(s.clone())),
            Self::SecretPath(s) => ("secretPath", Some(s.clone())),
            Self::SecretEnv(s) => ("secretEnv", Some(s.clone())),
            Self::DuplicateSecret => ("duplicateSecret", None),
            Self::TooManySecrets => ("tooManySecrets", None),
            Self::SocketName(s) => ("socketName", Some(s.clone())),
            Self::SocketPath(s) => ("socketPath", Some(s.clone())),
            Self::SocketEnv(s) => ("socketEnv", Some(s.clone())),
            Self::DuplicateSocket => ("duplicateSocket", None),
            Self::TooManySockets => ("tooManySockets", None),
            Self::CachePath(s) => ("cachePath", Some(s.clone())),
            Self::CacheSeed(s) => ("cacheSeed", Some(s.clone())),
            Self::DuplicateCache => ("duplicateCache", None),
            Self::TooManyCaches => ("tooManyCaches", None),
        }
    }

    /// Serializes this problem as `{"problem": NAME}` or `{"problem": NAME, "subject": TEXT}`.
    #[must_use]
    pub fn to_json(&self) -> Value {
        let (code, subject) = self.code();
        let mut obj = Map::new();
        obj.insert("problem".to_string(), Value::String(code.to_string()));
        if let Some(sub) = subject {
            obj.insert("subject".to_string(), Value::String(sub));
        }
        Value::Object(obj)
    }
}

/// Returns whether `port` is a valid TCP/UDP port (`1..=65535`).
#[must_use]
pub const fn valid_port(port: u32) -> bool {
    port >= 1 && port <= 65_535
}

/// Returns whether `ch` may appear in a Nix store path name.
#[must_use]
pub fn is_store_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || matches!(ch, '+' | '-' | '.' | '_' | '?' | '=')
}

/// Validates a Terrane disclosure domain (`public` or `private/<name>`,
/// matching `Terrane.Format.Keys`).
#[must_use]
pub fn valid_terrane_domain(domain: &str) -> bool {
    if domain == "public" {
        return true;
    }
    if let Some(rest) = domain.strip_prefix("private/") {
        return valid_name(rest);
    }
    false
}

/// Validates a Terrane ref name or commit digest (`Sandbox.Spec.validTerraneRef`).
#[must_use]
pub fn valid_terrane_ref(reference: &str) -> bool {
    !reference.is_empty()
        && reference
            .chars()
            .all(|ch| (33..=126).contains(&(ch as u32)))
        && valid_path(&format!("/{reference}"))
}

/// Validates an optional clean relative subpath (`Sandbox.Spec.validSubpath`).
#[must_use]
pub fn valid_subpath(subpath: &str) -> bool {
    subpath.is_empty() || valid_terrane_ref(subpath)
}

fn valid_base_ref_fragment(reference: &str) -> bool {
    if !valid_terrane_ref(reference) {
        return false;
    }
    match reference.split_once(':') {
        None => true,
        Some((scheme, rest)) => scheme == "blake3" && !rest.is_empty() && !rest.contains(':'),
    }
}

/// Parses a Terrane base specifier (`terrane:<ref>` or `terrane:<domain>:<ref>`)
/// into `(domain, ref)` (`Sandbox.Spec.parseTerraneBase`).
///
/// Without an explicit domain, defaults to `"public"`. Validates that both
/// domain and ref are non-empty and free of whitespace, NUL, or `..` traversal.
#[must_use]
pub fn parse_terrane_base(raw: &str) -> Option<(String, String)> {
    let rest = raw.strip_prefix("terrane:")?;
    if rest.is_empty() {
        return None;
    }
    let (domain, reference) = match rest.split_once(':') {
        None => ("public", rest),
        Some(("blake3", _)) => ("public", rest),
        Some((dom, ref_part)) => (dom, ref_part),
    };
    if valid_terrane_domain(domain) && valid_base_ref_fragment(reference) {
        Some((domain.to_string(), reference.to_string()))
    } else {
        None
    }
}

/// Returns whether `raw` is a valid `terrane:[<domain>:]<ref>` base specifier
/// (`Sandbox.Spec.validTerraneBase`).
#[must_use]
pub fn valid_terrane_base(raw: &str) -> bool {
    parse_terrane_base(raw).is_some()
}

/// Validates a sandbox base: either a top-level `/nix/store/<name>` path
/// or a `terrane:[<domain>:]<ref>` reference (`Sandbox.Spec.validBase`).
#[must_use]
pub fn valid_base(input: &str) -> bool {
    valid_store_path(input) || valid_terrane_base(input)
}

/// Validates a top-level `/nix/store/<name>` store path.
#[must_use]
pub fn valid_store_path(input: &str) -> bool {
    let parts: Vec<&str> = input.split('/').collect();
    match parts.as_slice() {
        ["", "nix", "store", name] => {
            !name.is_empty()
                && name.chars().all(is_store_char)
                && !name.starts_with('.')
                && name.chars().count() <= 211
        }
        _ => false,
    }
}

/// Validates an environment variable name (`[A-Z_][A-Z0-9_]*`, length `<= 128`).
#[must_use]
pub fn valid_env_name(input: &str) -> bool {
    let mut chars = input.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_uppercase() || first == '_')
        && chars.all(|ch| ch.is_ascii_uppercase() || ch.is_ascii_digit() || ch == '_')
        && input.chars().count() <= 128
}

/// Validates an environment variable value (no NUL, length `<= 4096`).
#[must_use]
pub fn valid_env_value(input: &str) -> bool {
    !input.contains('\0') && input.chars().count() <= 4096
}

/// Validates an exact (`github.com`) or suffix-wildcard (`*.crates.io`)
/// hostname allowlist pattern (`Sandbox.Spec.validHostPattern`).
#[must_use]
pub fn valid_host_pattern(pattern: &str) -> bool {
    let check_host = |s: &str| -> bool {
        !s.is_empty()
            && s.chars().count() <= 253
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.'))
            && !s.starts_with('.')
            && !s.ends_with('.')
            && !s.split('.').any(str::is_empty)
    };
    if let Some(rest) = pattern.strip_prefix("*.") {
        check_host(rest) && rest.contains('.')
    } else {
        check_host(pattern)
    }
}

/// Validates an in-sandbox cache mount path (canonical path outside [`RESERVED_DIRS`]).
#[must_use]
pub fn valid_cache_path(path: &str) -> bool {
    valid_path(path) && !RESERVED_DIRS.iter().any(|dir| beneath(dir, path))
}

fn optional_env(env: Option<&str>) -> bool {
    env.is_none_or(valid_env_name)
}

fn all_distinct<T: Ord>(iter: impl IntoIterator<Item = T>) -> bool {
    let mut seen = BTreeSet::new();
    iter.into_iter().all(|item| seen.insert(item))
}

impl Spec {
    /// Runs every fixed validation check in specification order and returns all problems found.
    #[must_use]
    pub fn problems(&self) -> Vec<Problem> {
        let mut out = Vec::new();

        if self.version != 1 {
            out.push(Problem::Version);
        }
        if !valid_name(&self.name) {
            out.push(Problem::Name);
        }
        if !valid_base(&self.base) {
            out.push(Problem::Base);
        }
        for root in &self.roots {
            if !valid_store_path(root) {
                out.push(Problem::Root(root.clone()));
            }
        }
        if self.roots.len() > MAX_ROOTS {
            out.push(Problem::TooManyRoots);
        }

        if self.limits.memory < MIN_MEMORY {
            out.push(Problem::Memory);
        }
        if self.limits.cpu < 1 {
            out.push(Problem::Cpu);
        }
        if self.limits.tasks < 1 {
            out.push(Problem::Tasks);
        }
        if self.user >= 65_536 || self.group >= 65_536 {
            out.push(Problem::User);
        }
        if !valid_path(&self.workdir) {
            out.push(Problem::Workdir);
        }

        for (name, value) in &self.env {
            if !(valid_env_name(name) && valid_env_value(value)) {
                out.push(Problem::Env(name.clone()));
            }
        }
        if self.env.len() > MAX_ENV {
            out.push(Problem::TooManyEnv);
        }

        for (index, allow) in self.network.allow.iter().enumerate() {
            if let Target::Cidr(range) = allow.target
                && !range.valid()
            {
                out.push(Problem::AllowRange(index));
            }
            if let Some(port) = allow.port
                && !valid_port(port)
            {
                out.push(Problem::AllowPort(index));
            }
        }
        if self.network.allow.len() > MAX_ALLOW {
            out.push(Problem::TooManyAllow);
        }

        for (index, publish) in self.network.publish.iter().enumerate() {
            if !(valid_port(publish.host_port) && valid_port(publish.sandbox_port)) {
                out.push(Problem::PublishPort(index));
            }
        }
        if !all_distinct(
            self.network
                .publish
                .iter()
                .map(|p| (p.host_address, p.host_port)),
        ) {
            out.push(Problem::DuplicatePublish);
        }
        if self.network.publish.len() > MAX_PUBLISH {
            out.push(Problem::TooManyPublish);
        }

        for (index, pattern) in self.network.host_allowlist.iter().enumerate() {
            if !valid_host_pattern(pattern) {
                out.push(Problem::HostAllowlist(index));
            }
        }
        if self.network.host_allowlist.len() > MAX_HOST_ALLOWLIST {
            out.push(Problem::TooManyHostAllowlist);
        }

        for att in &self.attachments {
            if !valid_name(&att.name) {
                out.push(Problem::AttachmentName(att.name.clone()));
            }
            match &att.source {
                AttachSource::Host(path) => {
                    if !valid_path(path) {
                        out.push(Problem::AttachmentPath(att.name.clone()));
                    }
                }
                AttachSource::Export { name, .. } => {
                    if !valid_name(name) {
                        out.push(Problem::AttachmentExport(att.name.clone()));
                    }
                    if att.write {
                        out.push(Problem::ExportWritable(att.name.clone()));
                    }
                }
                AttachSource::Terrane {
                    reference,
                    domain,
                    subpath,
                    ..
                } => {
                    if !valid_terrane_ref(reference)
                        || !valid_terrane_domain(domain)
                        || !valid_subpath(subpath)
                    {
                        out.push(Problem::AttachmentTerrane(att.name.clone()));
                    }
                    if att.write {
                        out.push(Problem::TerraneWritable(att.name.clone()));
                    }
                }
            }
        }
        if !all_distinct(self.attachments.iter().map(|a| a.name.as_str())) {
            out.push(Problem::DuplicateAttachment);
        }
        if self.attachments.len() > MAX_ATTACHMENTS {
            out.push(Problem::TooManyAttachments);
        }

        for secret in &self.secrets {
            if !valid_name(&secret.name) {
                out.push(Problem::SecretName(secret.name.clone()));
            }
            if let SecretSource::File(path) = &secret.source
                && !valid_path(path)
            {
                out.push(Problem::SecretPath(secret.name.clone()));
            }
            if !optional_env(secret.env.as_deref()) {
                out.push(Problem::SecretEnv(secret.name.clone()));
            }
        }
        if !all_distinct(self.secrets.iter().map(|s| s.name.as_str())) {
            out.push(Problem::DuplicateSecret);
        }
        if self.secrets.len() > MAX_SECRETS {
            out.push(Problem::TooManySecrets);
        }

        for socket in &self.sockets {
            if !valid_name(&socket.name) {
                out.push(Problem::SocketName(socket.name.clone()));
            }
            if !valid_path(&socket.path) {
                out.push(Problem::SocketPath(socket.name.clone()));
            }
            if !optional_env(socket.env.as_deref()) {
                out.push(Problem::SocketEnv(socket.name.clone()));
            }
        }
        if !all_distinct(self.sockets.iter().map(|s| s.name.as_str())) {
            out.push(Problem::DuplicateSocket);
        }
        if self.sockets.len() > MAX_SOCKETS {
            out.push(Problem::TooManySockets);
        }

        for cache in &self.caches {
            if !valid_cache_path(&cache.path) {
                out.push(Problem::CachePath(cache.path.clone()));
            }
            if let Some(seed) = &cache.seed
                && !valid_path(seed)
            {
                out.push(Problem::CacheSeed(cache.path.clone()));
            }
        }
        if !all_distinct(self.caches.iter().map(|c| c.path.as_str())) {
            out.push(Problem::DuplicateCache);
        }
        if self.caches.len() > MAX_CACHES {
            out.push(Problem::TooManyCaches);
        }

        out
    }

    /// Parses a [`Spec`] from JSON following `Reference.Schema.parseSpec`.
    ///
    /// # Errors
    /// Returns [`SchemaError`] if a required field is missing or malformed.
    pub fn from_json(value: &Value) -> Result<Self, SchemaError> {
        let obj = as_object(value, "spec")?;
        let limits_val = obj
            .get("limits")
            .ok_or_else(|| field_err("limits", "missing"))?;
        let limits_obj = as_object(limits_val, "limits")?;

        let network = match obj.get("network") {
            Some(net_val) if !net_val.is_null() => Network::from_json(net_val)?,
            _ => Network::default(),
        };

        Ok(Self {
            version: get_u64(obj, "version")?,
            name: get_str(obj, "name")?.to_string(),
            base: get_str(obj, "base")?.to_string(),
            roots: get_str_list(obj, "roots")?,
            limits: Limits {
                memory: get_u64(limits_obj, "memory")?,
                cpu: get_u64(limits_obj, "cpu")?,
                tasks: get_u64(limits_obj, "tasks")?,
                disk: get_u64(limits_obj, "disk")?,
            },
            fuse: get_bool_or(obj, "fuse", false)?,
            kvm: get_bool_or(obj, "kvm", false)?,
            network,
            attachments: get_array_items(obj, "attachments")?
                .into_iter()
                .map(Attachment::from_json)
                .collect::<Result<Vec<_>, _>>()?,
            secrets: get_array_items(obj, "secrets")?
                .into_iter()
                .map(Secret::from_json)
                .collect::<Result<Vec<_>, _>>()?,
            sockets: get_array_items(obj, "sockets")?
                .into_iter()
                .map(Socket::from_json)
                .collect::<Result<Vec<_>, _>>()?,
            caches: get_array_items(obj, "caches")?
                .into_iter()
                .map(Cache::from_json)
                .collect::<Result<Vec<_>, _>>()?,
            user: get_u32_or(obj, "user", 0)?,
            group: get_u32_or(obj, "group", 0)?,
            workdir: get_opt_str(obj, "workdir")?.unwrap_or("/work").to_string(),
            env: get_array_items(obj, "env")?
                .into_iter()
                .map(parse_env_entry)
                .collect::<Result<Vec<_>, _>>()?,
            init_mode: match get_opt_str(obj, "initMode")? {
                None | Some("systemd") => InitMode::Systemd,
                Some("ephemeral") => InitMode::Ephemeral,
                Some(other) => {
                    return Err(field_err(
                        "initMode",
                        &format!("unknown initMode `{other}` (expected `systemd` or `ephemeral`)"),
                    ));
                }
            },
            nesting: match obj.get("nesting") {
                None | Some(Value::Null) => NestingSpec::default(),
                Some(val) => NestingSpec::from_json(val)?,
            },
        })
    }

    /// Serializes this [`Spec`] to the canonical JSON schema.
    #[must_use]
    pub fn to_json(&self) -> Value {
        let mut obj = Map::new();
        obj.insert("version".to_string(), Value::from(self.version));
        obj.insert("name".to_string(), Value::from(self.name.clone()));
        obj.insert("base".to_string(), Value::from(self.base.clone()));
        obj.insert("roots".to_string(), Value::from(self.roots.clone()));
        obj.insert(
            "limits".to_string(),
            serde_json::json!({
                "memory": self.limits.memory,
                "cpu": self.limits.cpu,
                "tasks": self.limits.tasks,
                "disk": self.limits.disk,
            }),
        );
        obj.insert("fuse".to_string(), Value::from(self.fuse));
        if self.kvm {
            obj.insert("kvm".to_string(), Value::from(true));
        }
        obj.insert("network".to_string(), self.network.to_json());
        obj.insert(
            "attachments".to_string(),
            Value::Array(self.attachments.iter().map(Attachment::to_json).collect()),
        );
        obj.insert(
            "secrets".to_string(),
            Value::Array(self.secrets.iter().map(Secret::to_json).collect()),
        );
        obj.insert(
            "sockets".to_string(),
            Value::Array(self.sockets.iter().map(Socket::to_json).collect()),
        );
        obj.insert(
            "caches".to_string(),
            Value::Array(self.caches.iter().map(Cache::to_json).collect()),
        );
        obj.insert("user".to_string(), Value::from(self.user));
        obj.insert("group".to_string(), Value::from(self.group));
        obj.insert("workdir".to_string(), Value::from(self.workdir.clone()));
        obj.insert(
            "env".to_string(),
            Value::Array(
                self.env
                    .iter()
                    .map(|(k, v)| serde_json::json!({"name": k, "value": v}))
                    .collect(),
            ),
        );
        if self.init_mode != InitMode::Systemd {
            obj.insert("initMode".to_string(), Value::from(self.init_mode.as_str()));
        }
        if !self.nesting.is_default() {
            obj.insert("nesting".to_string(), self.nesting.to_json());
        }
        Value::Object(obj)
    }
}

impl Allow {
    /// Parses a network allow rule from JSON.
    ///
    /// # Errors
    /// Returns [`SchemaError`] if target, range, or protocol is invalid.
    pub fn from_json(value: &Value) -> Result<Self, SchemaError> {
        let obj = as_object(value, "allow")?;
        let target = match get_str(obj, "to")? {
            "internet" => Target::Internet,
            "cidr" => {
                let raw = get_str(obj, "range")?;
                let range = Cidr::parse(raw)
                    .ok_or_else(|| field_err("range", &format!("not an address range: {raw}")))?;
                Target::Cidr(range)
            }
            "sandbox" => Target::Sandbox(get_u64(obj, "sandbox")?),
            other => return Err(field_err("to", &format!("unknown target {other}"))),
        };

        let proto = match get_opt_str(obj, "proto")? {
            None => None,
            Some("tcp") => Some(Proto::Tcp),
            Some("udp") => Some(Proto::Udp),
            Some(other) => return Err(field_err("proto", &format!("unknown protocol {other}"))),
        };

        Ok(Self {
            target,
            port: get_opt_u32(obj, "port")?,
            proto,
        })
    }

    /// Serializes this allow rule to JSON.
    #[must_use]
    pub fn to_json(&self) -> Value {
        let mut obj = Map::new();
        match self.target {
            Target::Internet => {
                obj.insert("to".to_string(), Value::from("internet"));
            }
            Target::Cidr(range) => {
                obj.insert("to".to_string(), Value::from("cidr"));
                obj.insert("range".to_string(), Value::from(range.format()));
            }
            Target::Sandbox(id) => {
                obj.insert("to".to_string(), Value::from("sandbox"));
                obj.insert("sandbox".to_string(), Value::from(id));
            }
        }
        if let Some(port) = self.port {
            obj.insert("port".to_string(), Value::from(port));
        }
        if let Some(proto) = self.proto {
            obj.insert("proto".to_string(), Value::from(proto.as_str()));
        }
        Value::Object(obj)
    }
}

impl Publish {
    /// Parses a published port entry from JSON.
    ///
    /// # Errors
    /// Returns [`SchemaError`] if `hostAddress`, `hostPort`, or `sandboxPort` is malformed.
    pub fn from_json(value: &Value) -> Result<Self, SchemaError> {
        let obj = as_object(value, "publish")?;
        let raw_addr = get_str(obj, "hostAddress")?;
        let host_address = parse_dotted(raw_addr)
            .ok_or_else(|| field_err("hostAddress", &format!("not an address: {raw_addr}")))?;
        Ok(Self {
            host_address,
            host_port: get_u32(obj, "hostPort")?,
            sandbox_port: get_u32(obj, "sandboxPort")?,
        })
    }

    /// Serializes this publish entry to JSON.
    #[must_use]
    pub fn to_json(&self) -> Value {
        serde_json::json!({
            "hostAddress": format_dotted(self.host_address),
            "hostPort": self.host_port,
            "sandboxPort": self.sandbox_port,
        })
    }
}

impl Network {
    /// Parses a `network` JSON section.
    ///
    /// # Errors
    /// Returns [`SchemaError`] if any rule or publish entry is malformed.
    pub fn from_json(value: &Value) -> Result<Self, SchemaError> {
        let obj = as_object(value, "network")?;
        Ok(Self {
            dns: get_bool_or(obj, "dns", false)?,
            allow: get_array_items(obj, "allow")?
                .into_iter()
                .map(Allow::from_json)
                .collect::<Result<Vec<_>, _>>()?,
            publish: get_array_items(obj, "publish")?
                .into_iter()
                .map(Publish::from_json)
                .collect::<Result<Vec<_>, _>>()?,
            host_allowlist: get_str_list(obj, "hostAllowlist")?,
            proxy_only: get_bool_or(obj, "proxyOnly", false)?,
        })
    }

    /// Serializes this network section to JSON.
    #[must_use]
    pub fn to_json(&self) -> Value {
        let mut obj = Map::new();
        obj.insert("dns".to_string(), Value::from(self.dns));
        obj.insert(
            "allow".to_string(),
            Value::Array(self.allow.iter().map(Allow::to_json).collect()),
        );
        obj.insert(
            "publish".to_string(),
            Value::Array(self.publish.iter().map(Publish::to_json).collect()),
        );
        if !self.host_allowlist.is_empty() {
            obj.insert(
                "hostAllowlist".to_string(),
                Value::from(self.host_allowlist.clone()),
            );
        }
        if self.proxy_only {
            obj.insert("proxyOnly".to_string(), Value::from(true));
        }
        Value::Object(obj)
    }
}

impl Attachment {
    /// Parses an attachment declaration from JSON.
    ///
    /// # Errors
    /// Returns [`SchemaError`] if required attachment fields are missing or invalid.
    pub fn from_json(value: &Value) -> Result<Self, SchemaError> {
        let obj = as_object(value, "attachment")?;
        let name = get_str(obj, "name")?.to_string();
        let write = get_bool_or(obj, "write", false)?;
        let noexec = get_bool_or(obj, "noexec", false)?;
        let source = if let Some(exp_val) = obj.get("export") {
            let exp_obj = as_object(exp_val, "export")?;
            AttachSource::Export {
                exporter: get_u64(exp_obj, "sandbox")?,
                name: get_str(exp_obj, "name")?.to_string(),
            }
        } else if let Some(terrane_val) = obj.get("terrane") {
            let reference = terrane_val
                .as_str()
                .ok_or_else(|| field_err("terrane", "expected string"))?
                .to_string();
            let domain = get_opt_str(obj, "domain")?.unwrap_or("public").to_string();
            let subpath = get_opt_str(obj, "subpath")?.unwrap_or("").to_string();
            let follow = get_bool_or(obj, "follow", false)?;
            AttachSource::Terrane {
                reference,
                domain,
                subpath,
                follow,
            }
        } else {
            AttachSource::Host(get_str(obj, "host")?.to_string())
        };
        Ok(Self {
            name,
            source,
            write,
            noexec,
        })
    }

    /// Serializes this attachment to JSON.
    #[must_use]
    pub fn to_json(&self) -> Value {
        let mut obj = Map::new();
        obj.insert("name".to_string(), Value::from(self.name.clone()));
        match &self.source {
            AttachSource::Host(path) => {
                obj.insert("host".to_string(), Value::from(path.clone()));
            }
            AttachSource::Export { exporter, name } => {
                obj.insert(
                    "export".to_string(),
                    serde_json::json!({"sandbox": exporter, "name": name}),
                );
            }
            AttachSource::Terrane {
                reference,
                domain,
                subpath,
                follow,
            } => {
                obj.insert("terrane".to_string(), Value::from(reference.clone()));
                obj.insert("domain".to_string(), Value::from(domain.clone()));
                if !subpath.is_empty() {
                    obj.insert("subpath".to_string(), Value::from(subpath.clone()));
                }
                if *follow {
                    obj.insert("follow".to_string(), Value::from(true));
                }
            }
        }
        obj.insert("write".to_string(), Value::from(self.write));
        if self.noexec {
            obj.insert("noexec".to_string(), Value::from(true));
        }
        Value::Object(obj)
    }
}

impl Secret {
    /// Parses a secret declaration from JSON.
    ///
    /// # Errors
    /// Returns [`SchemaError`] if `name` is missing or typed incorrectly.
    pub fn from_json(value: &Value) -> Result<Self, SchemaError> {
        let obj = as_object(value, "secret")?;
        let source = match get_opt_str(obj, "file")? {
            Some(path) => SecretSource::File(path.to_string()),
            None => SecretSource::Supplied,
        };
        Ok(Self {
            name: get_str(obj, "name")?.to_string(),
            source,
            env: get_opt_str(obj, "env")?.map(str::to_string),
        })
    }

    /// Serializes this secret reference to JSON.
    #[must_use]
    pub fn to_json(&self) -> Value {
        let mut obj = Map::new();
        obj.insert("name".to_string(), Value::from(self.name.clone()));
        if let SecretSource::File(path) = &self.source {
            obj.insert("file".to_string(), Value::from(path.clone()));
        }
        if let Some(env) = &self.env {
            obj.insert("env".to_string(), Value::from(env.clone()));
        }
        Value::Object(obj)
    }
}

impl Socket {
    /// Parses a forwarded socket declaration from JSON.
    ///
    /// # Errors
    /// Returns [`SchemaError`] if `name` or `path` is missing or wrong type.
    pub fn from_json(value: &Value) -> Result<Self, SchemaError> {
        let obj = as_object(value, "socket")?;
        Ok(Self {
            name: get_str(obj, "name")?.to_string(),
            path: get_str(obj, "path")?.to_string(),
            env: get_opt_str(obj, "env")?.map(str::to_string),
        })
    }

    /// Serializes this socket declaration to JSON.
    #[must_use]
    pub fn to_json(&self) -> Value {
        let mut obj = Map::new();
        obj.insert("name".to_string(), Value::from(self.name.clone()));
        obj.insert("path".to_string(), Value::from(self.path.clone()));
        if let Some(env) = &self.env {
            obj.insert("env".to_string(), Value::from(env.clone()));
        }
        Value::Object(obj)
    }
}

impl Cache {
    /// Parses a cache declaration from JSON.
    ///
    /// # Errors
    /// Returns [`SchemaError`] if `path` is missing or wrong type.
    pub fn from_json(value: &Value) -> Result<Self, SchemaError> {
        let obj = as_object(value, "cache")?;
        Ok(Self {
            path: get_str(obj, "path")?.to_string(),
            seed: get_opt_str(obj, "seed")?.map(str::to_string),
        })
    }

    /// Serializes this cache declaration to JSON.
    #[must_use]
    pub fn to_json(&self) -> Value {
        let mut obj = Map::new();
        obj.insert("path".to_string(), Value::from(self.path.clone()));
        if let Some(seed) = &self.seed {
            obj.insert("seed".to_string(), Value::from(seed.clone()));
        }
        Value::Object(obj)
    }
}

/// Parses an `{"name": VAR, "value": TEXT}` environment entry.
///
/// # Errors
/// Returns [`SchemaError`] if `name` or `value` is missing or not a string.
pub fn parse_env_entry(value: &Value) -> Result<(String, String), SchemaError> {
    let obj = as_object(value, "env")?;
    Ok((
        get_str(obj, "name")?.to_string(),
        get_str(obj, "value")?.to_string(),
    ))
}

pub(crate) fn field_err(field: &str, message: &str) -> SchemaError {
    SchemaError::Field {
        field: field.to_string(),
        message: message.to_string(),
    }
}

pub(crate) fn as_object<'a>(
    value: &'a Value,
    field: &str,
) -> Result<&'a Map<String, Value>, SchemaError> {
    value
        .as_object()
        .ok_or_else(|| field_err(field, "expected JSON object"))
}

pub(crate) fn get_str<'a>(obj: &'a Map<String, Value>, key: &str) -> Result<&'a str, SchemaError> {
    obj.get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| field_err(key, "expected string"))
}

pub(crate) fn get_opt_str<'a>(
    obj: &'a Map<String, Value>,
    key: &str,
) -> Result<Option<&'a str>, SchemaError> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.as_str())),
        Some(_) => Err(field_err(key, "expected string")),
    }
}

pub(crate) fn get_u64(obj: &Map<String, Value>, key: &str) -> Result<u64, SchemaError> {
    obj.get(key)
        .and_then(Value::as_u64)
        .ok_or_else(|| field_err(key, "expected non-negative integer"))
}

pub(crate) fn get_u32(obj: &Map<String, Value>, key: &str) -> Result<u32, SchemaError> {
    let raw = get_u64(obj, key)?;
    u32::try_from(raw).map_err(|_| field_err(key, "integer out of u32 range"))
}

pub(crate) fn get_opt_u32(obj: &Map<String, Value>, key: &str) -> Result<Option<u32>, SchemaError> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(val) => {
            let raw = val
                .as_u64()
                .ok_or_else(|| field_err(key, "expected non-negative integer"))?;
            u32::try_from(raw)
                .map(Some)
                .map_err(|_| field_err(key, "integer out of u32 range"))
        }
    }
}

pub(crate) fn get_u32_or(
    obj: &Map<String, Value>,
    key: &str,
    default: u32,
) -> Result<u32, SchemaError> {
    Ok(get_opt_u32(obj, key)?.unwrap_or(default))
}

pub(crate) fn get_bool_or(
    obj: &Map<String, Value>,
    key: &str,
    default: bool,
) -> Result<bool, SchemaError> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(field_err(key, "expected boolean")),
    }
}

pub(crate) fn get_str_list(
    obj: &Map<String, Value>,
    key: &str,
) -> Result<Vec<String>, SchemaError> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(items)) => items
            .iter()
            .map(|v| {
                v.as_str()
                    .map(str::to_string)
                    .ok_or_else(|| field_err(key, "expected string array"))
            })
            .collect(),
        Some(_) => Err(field_err(key, "expected array")),
    }
}

pub(crate) fn get_array_items<'a>(
    obj: &'a Map<String, Value>,
    key: &str,
) -> Result<Vec<&'a Value>, SchemaError> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(items)) => Ok(items.iter().collect()),
        Some(_) => Err(field_err(key, "expected array")),
    }
}

/// Maximum number of host-layered Nix configuration modules accepted for one sandbox.
pub const MAX_CONFIG_MODULES: usize = 32;

/// Maximum UTF-8 byte length of a single host-layered Nix configuration module (1 MiB).
pub const MAX_CONFIG_MODULE_BYTES: usize = 1_048_576;

/// Returns whether `name` is a valid host-layered Nix config module filename.
///
/// Host-layered modules use the `00-host-` prefix and `.nix` suffix with only
/// ASCII alphanumerics, `.`, `_`, or `-`, and no `..` path traversal sequences.
#[must_use]
pub fn valid_config_module_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 96
        && name.starts_with("00-host-")
        && name.ends_with(".nix")
        && !name.contains("..")
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_validates_terrane_bases() {
        assert_eq!(
            parse_terrane_base("terrane:heads/aos-base"),
            Some(("public".to_string(), "heads/aos-base".to_string()))
        );
        assert_eq!(
            parse_terrane_base("terrane:public:tags/v1.0"),
            Some(("public".to_string(), "tags/v1.0".to_string()))
        );
        assert_eq!(
            parse_terrane_base("terrane:private/team:heads/dev"),
            Some(("private/team".to_string(), "heads/dev".to_string()))
        );
        let digest = format!("blake3:{}", "a".repeat(64));
        assert_eq!(
            parse_terrane_base(&format!("terrane:{digest}")),
            Some(("public".to_string(), digest.clone()))
        );
        assert_eq!(
            parse_terrane_base(&format!("terrane:private/team:{digest}")),
            Some(("private/team".to_string(), digest))
        );

        assert!(valid_base(
            "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-base"
        ));
        assert!(valid_base("terrane:heads/aos-base"));

        for bad in [
            "",
            "terrane:",
            "terrane: ",
            "terrane:heads/../escape",
            "terrane:heads/with space",
            "terrane:heads/with\0nul",
            "terrane:bad-domain:heads/main",
            "terrane:public:",
            "terrane::heads/main",
            "docker:alpine",
        ] {
            assert!(!valid_terrane_base(bad), "expected `{bad}` to be rejected");
            assert!(!valid_base(bad), "expected valid_base(`{bad}`) to be false");
        }
    }

    #[test]
    fn network_proxy_only_defaults_false_and_roundtrips() {
        let default_net = Network::from_json(&serde_json::json!({
            "dns": true,
            "allow": [{"to": "internet", "port": 443, "proto": "tcp"}],
            "publish": [],
        }))
        .unwrap();
        assert!(!default_net.proxy_only);
        assert!(default_net.to_json().get("proxyOnly").is_none());

        let proxy_only_net = Network::from_json(&serde_json::json!({
            "dns": true,
            "allow": [{"to": "internet", "port": 443, "proto": "tcp"}],
            "publish": [],
            "hostAllowlist": ["github.com"],
            "proxyOnly": true,
        }))
        .unwrap();
        assert!(proxy_only_net.proxy_only);
        assert!(!proxy_only_net.is_offline());
        let encoded = proxy_only_net.to_json();
        assert_eq!(encoded.get("proxyOnly"), Some(&Value::Bool(true)));
        assert_eq!(Network::from_json(&encoded).unwrap(), proxy_only_net);
    }
}
