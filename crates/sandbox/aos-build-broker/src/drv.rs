//! Pure-Rust Nix ATerm `.drv` parser and flat ephemeral direct-PID-1 child
//! sandbox [`Spec`] planner.
//!
//! # ATerm `.drv` grammar
//!
//! ```text
//! Derive(
//!   [(outName, outPath, hashAlgo, hash), ...],
//!   [(inputDrvPath, [outName, ...]), ...],
//!   [inputSrcPath, ...],
//!   "platform",
//!   "builder",
//!   [arg, ...],
//!   [(envKey, envVal), ...]
//! )
//! ```
//!
//! Every planned build worker uses [`InitMode::Ephemeral`] (`aos-sbx-init
//! --ephemeral`), `nesting.max_depth = 0`, zero host-authority surfaces
//! (`attachments = []`, `secrets = []`, `sockets = []`), and a completely
//! offline network namespace unless the derivation is a fixed-output
//! derivation (FOD) and the broker scope explicitly permits FOD networking.

use std::collections::{BTreeMap, BTreeSet};

use aos_sandbox_core::nesting::NestingSpec;
use aos_sandbox_core::net_proxy::{attenuate_proxy_network, offline_network};
use aos_sandbox_core::spec::{
    InitMode, Limits, MAX_ENV, MAX_ROOTS, Network, Spec, valid_env_name, valid_env_value,
    valid_store_path,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Default memory limit for an ephemeral build child sandbox (`512 MiB`).
pub const DEFAULT_BUILD_MEMORY_BYTES: u64 = 512 * 1024 * 1024;

/// Default CPU quota percent for an ephemeral build child sandbox (`200%`).
pub const DEFAULT_BUILD_CPU_PERCENT: u64 = 200;

/// Default tasks limit for an ephemeral build child sandbox.
pub const DEFAULT_BUILD_TASKS: u64 = 256;

/// Default disk quota for an ephemeral build child sandbox (`1 GiB`).
pub const DEFAULT_BUILD_DISK_BYTES: u64 = 1024 * 1024 * 1024;

/// Configurable resource limits applied to ephemeral build worker sandboxes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkerLimits {
    /// Memory ceiling in bytes (`MemoryMax=`).
    pub memory_bytes: u64,
    /// Disk quota in bytes (XFS project hard limit).
    pub disk_bytes: u64,
    /// CPU quota percent (`CPUQuota=`, where `100` = 1 core).
    pub cpu_percent: u64,
    /// Tasks/process limit (`TasksMax=`).
    pub tasks: u64,
}

impl Default for WorkerLimits {
    fn default() -> Self {
        Self {
            memory_bytes: DEFAULT_BUILD_MEMORY_BYTES,
            disk_bytes: DEFAULT_BUILD_DISK_BYTES,
            cpu_percent: DEFAULT_BUILD_CPU_PERCENT,
            tasks: DEFAULT_BUILD_TASKS,
        }
    }
}

impl WorkerLimits {
    /// Converts these worker limits into an [`aos_sandbox_core::spec::Limits`]
    /// struct.
    #[must_use]
    pub const fn to_spec_limits(self) -> Limits {
        Limits {
            memory: self.memory_bytes,
            cpu: self.cpu_percent,
            tasks: self.tasks,
            disk: self.disk_bytes,
        }
    }
}

/// Errors returned while parsing an ATerm `.drv` expression.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum DrvError {
    /// Input ended before the `.drv` term was complete.
    #[error("unexpected end of ATerm derivation input at byte {offset}")]
    UnexpectedEof {
        /// Byte offset where input terminated.
        offset: usize,
    },

    /// Encountered a character or token that does not match the ATerm grammar.
    #[error("expected {expected} at byte {offset}")]
    Expected {
        /// Human-readable expected token description.
        expected: &'static str,
        /// Byte offset of the mismatch.
        offset: usize,
    },

    /// Invalid escape sequence inside a quoted ATerm string.
    #[error("invalid string escape sequence at byte {offset}")]
    InvalidEscape {
        /// Byte offset of the invalid escape.
        offset: usize,
    },

    /// Duplicate output, input derivation, or environment variable key.
    #[error("duplicate {kind} key `{key}` in derivation")]
    DuplicateKey {
        /// Section name (`"output"`, `"inputDrv"`, or `"env"`).
        kind: &'static str,
        /// Duplicated key.
        key: String,
    },

    /// Trailing non-whitespace characters remained after `Derive(...)`.
    #[error("trailing bytes after Derive(...) at byte {offset}")]
    TrailingBytes {
        /// Byte offset where trailing bytes began.
        offset: usize,
    },

    /// Derivation declared an unsafe or malformed output name.
    #[error("invalid derivation output name `{name}`")]
    InvalidOutputName {
        /// Offending output name.
        name: String,
    },

    /// Derivation ATerm exceeded parser size or list-element bounds.
    #[error("derivation ATerm exceeded parser limit: {reason}")]
    LimitExceeded {
        /// Human-readable limit description.
        reason: String,
    },
}

/// Maximum permitted length of a Nix derivation output name.
pub const MAX_OUTPUT_NAME_LEN: usize = 128;

/// Maximum ATerm `.drv` size accepted by [`Derivation::parse`] and session
/// `.drv` uploads (`4 MiB`).
pub const MAX_DRV_ATERM_BYTES: usize = 4 * 1024 * 1024;

/// Maximum elements permitted in any single ATerm list (`outputs`,
/// `inputDrvs`, `inputSrcs`, `args`, `env`, or output-name lists).
pub const MAX_DRV_LIST_ELEMENTS: usize = 16_384;

/// Returns `true` when `name` is a safe Nix derivation output name:
/// non-empty, length `<= 128`, not `"."` or `".."`, no leading `'-'`,
/// and strictly ASCII `[A-Za-z0-9_.-]+` (excluding `/` and NUL).
#[must_use]
pub fn valid_output_name(name: &str) -> bool {
    if name.is_empty()
        || name.len() > MAX_OUTPUT_NAME_LEN
        || name == "."
        || name == ".."
        || name.starts_with('-')
    {
        return false;
    }
    name.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

/// Extracts the root `/nix/store/<32-nixbase32>-<name>` prefix from a store
/// path or subpath (for example `/nix/store/<hash>-bash/bin/bash`), returning
/// `None` if `path` does not begin with a valid Nix store path.
#[must_use]
pub fn extract_store_path_root(path: &str) -> Option<String> {
    let rest = path.strip_prefix("/nix/store/")?;
    let first = rest.split('/').next()?;
    let candidate = format!("/nix/store/{first}");
    valid_store_path(&candidate).then_some(candidate)
}

/// One declared derivation output (`(name, path, hashAlgo, hash)`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DrvOutput {
    /// Expected output store path (empty for floating content-addressed outputs).
    pub path: String,
    /// Fixed-output hash algorithm (e.g. `"sha256"` or `"r:sha256"`), or empty
    /// for input-addressed derivations.
    pub hash_algo: String,
    /// Expected fixed-output digest, or empty for input-addressed derivations.
    pub hash: String,
}

impl DrvOutput {
    /// Returns `true` when this output carries a fixed-output hash declaration.
    #[must_use]
    pub fn is_fixed_output(&self) -> bool {
        !self.hash_algo.is_empty() && !self.hash.is_empty()
    }
}

/// Parsed Nix ATerm derivation (`Derive([...],[...],[...],"...","...",[...],[...])`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Derivation {
    /// Output definitions keyed by output name (e.g. `"out"`, `"dev"`).
    pub outputs: BTreeMap<String, DrvOutput>,
    /// Input derivations mapped to the list of required output names.
    pub input_drvs: BTreeMap<String, Vec<String>>,
    /// Direct input source store paths.
    pub input_srcs: Vec<String>,
    /// Target system tuple (e.g. `"x86_64-linux"`).
    pub platform: String,
    /// Builder executable path inside the store.
    pub builder: String,
    /// Command-line arguments passed to `builder`.
    pub args: Vec<String>,
    /// Environment variables passed to the builder.
    pub env: BTreeMap<String, String>,
}

impl Derivation {
    /// Parses a complete Nix ATerm `.drv` string into a [`Derivation`].
    ///
    /// # Errors
    ///
    /// Returns [`DrvError`] if the input violates the `Derive(...)` grammar,
    /// contains malformed escapes or duplicate keys, or has trailing bytes.
    pub fn parse(input: &str) -> Result<Self, DrvError> {
        if input.len() > MAX_DRV_ATERM_BYTES {
            return Err(DrvError::LimitExceeded {
                reason: format!(
                    "ATerm size {} exceeds maximum of {MAX_DRV_ATERM_BYTES} bytes",
                    input.len()
                ),
            });
        }
        let mut parser = Parser::new(input);
        let drv = parser.parse_derivation()?;
        parser.expect_eof()?;
        Ok(drv)
    }

    /// Returns `true` when this derivation is a fixed-output derivation (FOD):
    /// exactly one `"out"` output declaring a non-empty `hash_algo` and `hash`.
    #[must_use]
    pub fn is_fod(&self) -> bool {
        self.outputs.len() == 1
            && self
                .outputs
                .get("out")
                .is_some_and(DrvOutput::is_fixed_output)
    }

    /// Returns the fixed-output [`DrvOutput`] when [`Self::is_fod`] is `true`.
    #[must_use]
    pub fn fod_output(&self) -> Option<&DrvOutput> {
        if self.is_fod() {
            self.outputs.get("out")
        } else {
            None
        }
    }

    /// Returns the sorted, deduplicated set of direct input store paths
    /// (`input_srcs` and `input_drvs` keys).
    #[must_use]
    pub fn direct_input_paths(&self) -> Vec<String> {
        let mut paths = BTreeSet::new();
        for src in &self.input_srcs {
            paths.insert(src.clone());
        }
        for drv in self.input_drvs.keys() {
            paths.insert(drv.clone());
        }
        paths.into_iter().collect()
    }

    /// Serializes this [`Derivation`] back into canonical Nix ATerm `.drv` form.
    #[must_use]
    pub fn to_aterm(&self) -> String {
        let mut out = String::from("Derive([");
        for (idx, (name, o)) in self.outputs.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            out.push('(');
            push_aterm_str(&mut out, name);
            out.push(',');
            push_aterm_str(&mut out, &o.path);
            out.push(',');
            push_aterm_str(&mut out, &o.hash_algo);
            out.push(',');
            push_aterm_str(&mut out, &o.hash);
            out.push(')');
        }
        out.push_str("],[");
        for (idx, (path, outs)) in self.input_drvs.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            out.push('(');
            push_aterm_str(&mut out, path);
            out.push_str(",[");
            for (oi, out_name) in outs.iter().enumerate() {
                if oi > 0 {
                    out.push(',');
                }
                push_aterm_str(&mut out, out_name);
            }
            out.push_str("])");
        }
        out.push_str("],[");
        for (idx, src) in self.input_srcs.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            push_aterm_str(&mut out, src);
        }
        out.push_str("],");
        push_aterm_str(&mut out, &self.platform);
        out.push(',');
        push_aterm_str(&mut out, &self.builder);
        out.push_str(",[");
        for (idx, arg) in self.args.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            push_aterm_str(&mut out, arg);
        }
        out.push_str("],[");
        for (idx, (k, v)) in self.env.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            out.push('(');
            push_aterm_str(&mut out, k);
            out.push(',');
            push_aterm_str(&mut out, v);
            out.push(')');
        }
        out.push_str("])");
        out
    }
}

fn push_aterm_str(out: &mut String, text: &str) {
    out.push('"');
    for ch in text.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other => out.push(other),
        }
    }
    out.push('"');
}

struct Parser<'a> {
    input: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    const fn new(input: &'a str) -> Self {
        Self {
            input,
            bytes: input.as_bytes(),
            pos: 0,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn expect_literal(&mut self, lit: &'static str) -> Result<(), DrvError> {
        let rest = self.input.get(self.pos..).unwrap_or("");
        if rest.starts_with(lit) {
            self.pos += lit.len();
            Ok(())
        } else {
            Err(DrvError::Expected {
                expected: lit,
                offset: self.pos,
            })
        }
    }

    fn expect_byte(&mut self, byte: u8, expected: &'static str) -> Result<(), DrvError> {
        match self.peek() {
            Some(b) if b == byte => {
                self.pos += 1;
                Ok(())
            }
            None => Err(DrvError::UnexpectedEof { offset: self.pos }),
            Some(_) => Err(DrvError::Expected {
                expected,
                offset: self.pos,
            }),
        }
    }

    fn expect_eof(&self) -> Result<(), DrvError> {
        if self.pos == self.bytes.len() {
            Ok(())
        } else {
            Err(DrvError::TrailingBytes { offset: self.pos })
        }
    }

    fn parse_string(&mut self) -> Result<String, DrvError> {
        self.expect_byte(b'"', "\"")?;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                self.pos += 1;
                let esc = *self
                    .bytes
                    .get(self.pos)
                    .ok_or(DrvError::UnexpectedEof { offset: self.pos })?;
                self.pos += 1;
                match esc {
                    b'\\' => out.push('\\'),
                    b'"' => out.push('"'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    _ => {
                        return Err(DrvError::InvalidEscape {
                            offset: self.pos - 1,
                        });
                    }
                }
            } else {
                let slice = self
                    .input
                    .get(self.pos..)
                    .ok_or(DrvError::UnexpectedEof { offset: self.pos })?;
                let ch = slice
                    .chars()
                    .next()
                    .ok_or(DrvError::UnexpectedEof { offset: self.pos })?;
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err(DrvError::UnexpectedEof { offset: self.pos })
    }

    fn parse_list<T, F>(&mut self, mut parse_elem: F) -> Result<Vec<T>, DrvError>
    where
        F: FnMut(&mut Self) -> Result<T, DrvError>,
    {
        self.expect_byte(b'[', "[")?;
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(items);
        }
        loop {
            if items.len() >= MAX_DRV_LIST_ELEMENTS {
                return Err(DrvError::LimitExceeded {
                    reason: format!(
                        "ATerm list exceeded maximum of {MAX_DRV_LIST_ELEMENTS} elements"
                    ),
                });
            }
            items.push(parse_elem(self)?);
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(items);
                }
                None => return Err(DrvError::UnexpectedEof { offset: self.pos }),
                Some(_) => {
                    return Err(DrvError::Expected {
                        expected: "`,` or `]`",
                        offset: self.pos,
                    });
                }
            }
        }
    }

    fn parse_derivation(&mut self) -> Result<Derivation, DrvError> {
        self.expect_literal("Derive(")?;

        let output_tuples = self.parse_list(|p| {
            p.expect_byte(b'(', "(")?;
            let name = p.parse_string()?;
            p.expect_byte(b',', ",")?;
            let path = p.parse_string()?;
            p.expect_byte(b',', ",")?;
            let hash_algo = p.parse_string()?;
            p.expect_byte(b',', ",")?;
            let hash = p.parse_string()?;
            p.expect_byte(b')', ")")?;
            Ok((
                name,
                DrvOutput {
                    path,
                    hash_algo,
                    hash,
                },
            ))
        })?;
        let mut outputs = BTreeMap::new();
        for (name, output) in output_tuples {
            if !valid_output_name(&name) {
                return Err(DrvError::InvalidOutputName { name });
            }
            if outputs.insert(name.clone(), output).is_some() {
                return Err(DrvError::DuplicateKey {
                    kind: "output",
                    key: name,
                });
            }
        }

        self.expect_byte(b',', ",")?;

        let input_drv_tuples = self.parse_list(|p| {
            p.expect_byte(b'(', "(")?;
            let drv_path = p.parse_string()?;
            p.expect_byte(b',', ",")?;
            let outs = p.parse_list(Self::parse_string)?;
            p.expect_byte(b')', ")")?;
            Ok((drv_path, outs))
        })?;
        let mut input_drvs = BTreeMap::new();
        for (drv_path, outs) in input_drv_tuples {
            for out_name in &outs {
                if !valid_output_name(out_name) {
                    return Err(DrvError::InvalidOutputName {
                        name: out_name.clone(),
                    });
                }
            }
            if input_drvs.insert(drv_path.clone(), outs).is_some() {
                return Err(DrvError::DuplicateKey {
                    kind: "inputDrv",
                    key: drv_path,
                });
            }
        }

        self.expect_byte(b',', ",")?;
        let input_srcs = self.parse_list(Self::parse_string)?;

        self.expect_byte(b',', ",")?;
        let platform = self.parse_string()?;

        self.expect_byte(b',', ",")?;
        let builder = self.parse_string()?;

        self.expect_byte(b',', ",")?;
        let args = self.parse_list(Self::parse_string)?;

        self.expect_byte(b',', ",")?;
        let env_tuples = self.parse_list(|p| {
            p.expect_byte(b'(', "(")?;
            let key = p.parse_string()?;
            p.expect_byte(b',', ",")?;
            let val = p.parse_string()?;
            p.expect_byte(b')', ")")?;
            Ok((key, val))
        })?;
        let mut env = BTreeMap::new();
        for (key, val) in env_tuples {
            if env.insert(key.clone(), val).is_some() {
                return Err(DrvError::DuplicateKey { kind: "env", key });
            }
        }

        self.expect_byte(b')', ")")?;

        Ok(Derivation {
            outputs,
            input_drvs,
            input_srcs,
            platform,
            builder,
            args,
            env,
        })
    }
}

/// Sanitizes an arbitrary derivation name into a valid AOS sandbox name
/// (`[a-z0-9][a-z0-9._-]*`, length `1..=63`).
#[must_use]
pub fn sanitize_sandbox_name(raw: &str, prefix: &str) -> String {
    let mut name = String::with_capacity(63);
    for ch in prefix.chars() {
        let lower = ch.to_ascii_lowercase();
        if lower.is_ascii_lowercase() || lower.is_ascii_digit() || matches!(lower, '-' | '.' | '_')
        {
            name.push(lower);
        }
    }
    if !name
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
    {
        name = "bld".to_string();
    }
    if !raw.is_empty() && name.len() < 62 {
        name.push('-');
        for ch in raw.chars() {
            if name.len() >= 63 {
                break;
            }
            let lower = ch.to_ascii_lowercase();
            if lower.is_ascii_lowercase()
                || lower.is_ascii_digit()
                || matches!(lower, '-' | '.' | '_')
            {
                name.push(lower);
            } else {
                name.push('-');
            }
        }
    }
    name.truncate(63);
    name
}

/// Returns `true` when `drv` requests the `"kvm"` system feature via either
/// traditional `requiredSystemFeatures` or `__structuredAttrs` JSON.
///
/// The resulting `Spec.kvm = true` remains strictly gated by `HostPolicy.allow_kvm`
/// on `aos-sandboxd`.
#[must_use]
pub fn drv_requires_kvm(drv: &Derivation) -> bool {
    if drv
        .env
        .get("requiredSystemFeatures")
        .is_some_and(|raw| raw.split_whitespace().any(|feat| feat == "kvm"))
    {
        return true;
    }
    if let Some(raw_json) = drv.env.get("__json")
        && let Ok(val) = serde_json::from_str::<serde_json::Value>(raw_json)
        && let Some(arr) = val
            .get("requiredSystemFeatures")
            .and_then(serde_json::Value::as_array)
    {
        return arr.iter().any(|item| item.as_str() == Some("kvm"));
    }
    false
}

/// Plans a flat ephemeral direct-PID-1 child sandbox [`Spec`] for building
/// `drv`, strictly attenuating any FOD worker network through the Lean-verified
/// [`attenuate_proxy_network`] function against `parent_network` and failing
/// closed with [`DrvError::LimitExceeded`] rather than silently truncating if
/// `closure_roots` exceeds [`MAX_ROOTS`] or the environment exceeds [`MAX_ENV`].
///
/// # Errors
/// Returns [`DrvError::LimitExceeded`] if `closure_roots.len() > MAX_ROOTS` or
/// valid environment entries exceed [`MAX_ENV`].
#[allow(clippy::too_many_arguments)]
pub fn try_plan_ephemeral_build_spec_attenuated(
    parent_id: Option<u64>,
    drv: &Derivation,
    closure_roots: Vec<String>,
    base: &str,
    domain: &str,
    allow_fod_net: bool,
    parent_network: &Network,
    allow_tainted_explicit_cidr: bool,
    worker_limits: WorkerLimits,
) -> Result<Spec, DrvError> {
    if closure_roots.len() > MAX_ROOTS {
        return Err(DrvError::LimitExceeded {
            reason: format!(
                "derivation closure roots ({}) exceed MAX_ROOTS ({MAX_ROOTS})",
                closure_roots.len()
            ),
        });
    }

    let raw_name = drv.env.get("name").map_or("drv", String::as_str);
    let name = sanitize_sandbox_name(raw_name, "drv");

    let network = if !allow_tainted_explicit_cidr && domain != "public" {
        offline_network()
    } else {
        attenuate_proxy_network(parent_network, drv.is_fod(), allow_fod_net, domain)
    };

    let mut env = Vec::new();
    if valid_env_value(domain) {
        env.push(("TERRANE_DOMAIN".to_string(), domain.to_string()));
    }
    env.push(("NIX_BUILD_TOP".to_string(), "/build".to_string()));

    for (key, val) in &drv.env {
        if key == "TERRANE_DOMAIN" || key == "NIX_BUILD_TOP" {
            continue;
        }
        if valid_env_name(key) && valid_env_value(val) {
            if env.len() >= MAX_ENV {
                return Err(DrvError::LimitExceeded {
                    reason: format!("derivation environment entries exceed MAX_ENV ({MAX_ENV})"),
                });
            }
            env.push((key.clone(), val.clone()));
        }
    }

    Ok(Spec {
        version: 1,
        name,
        base: base.to_string(),
        roots: closure_roots,
        limits: worker_limits.to_spec_limits(),
        fuse: false,
        kvm: drv_requires_kvm(drv),
        network,
        attachments: Vec::new(),
        secrets: Vec::new(),
        sockets: Vec::new(),
        caches: Vec::new(),
        user: 1000,
        group: 1000,
        workdir: "/build".to_string(),
        env,
        init_mode: InitMode::Ephemeral,
        nesting: NestingSpec {
            max_depth: 0,
            max_children: 0,
            parent: parent_id,
            disk_pool: 0,
            build_broker: false,
        },
    })
}

/// Plans a flat ephemeral direct-PID-1 child sandbox [`Spec`] for building
/// `drv`, strictly attenuating any FOD worker network through the Lean-verified
/// [`attenuate_proxy_network`] function against `parent_network`.
///
/// Prefer [`try_plan_ephemeral_build_spec_attenuated`] in production callers
/// so exceeding [`MAX_ROOTS`] or [`MAX_ENV`] fails explicitly instead of
/// truncating.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn plan_ephemeral_build_spec_attenuated(
    parent_id: Option<u64>,
    drv: &Derivation,
    closure_roots: Vec<String>,
    base: &str,
    domain: &str,
    allow_fod_net: bool,
    parent_network: &Network,
    allow_tainted_explicit_cidr: bool,
) -> Spec {
    let raw_name = drv.env.get("name").map_or("drv", String::as_str);
    let name = sanitize_sandbox_name(raw_name, "drv");

    let network = if !allow_tainted_explicit_cidr && domain != "public" {
        offline_network()
    } else {
        attenuate_proxy_network(parent_network, drv.is_fod(), allow_fod_net, domain)
    };

    let mut env = Vec::new();
    if valid_env_value(domain) {
        env.push(("TERRANE_DOMAIN".to_string(), domain.to_string()));
    }
    env.push(("NIX_BUILD_TOP".to_string(), "/build".to_string()));

    for (key, val) in &drv.env {
        if env.len() >= MAX_ENV {
            break;
        }
        if key == "TERRANE_DOMAIN" || key == "NIX_BUILD_TOP" {
            continue;
        }
        if valid_env_name(key) && valid_env_value(val) {
            env.push((key.clone(), val.clone()));
        }
    }

    let roots = if closure_roots.len() > MAX_ROOTS {
        closure_roots.into_iter().take(MAX_ROOTS).collect()
    } else {
        closure_roots
    };

    Spec {
        version: 1,
        name,
        base: base.to_string(),
        roots,
        limits: WorkerLimits::default().to_spec_limits(),
        fuse: false,
        kvm: drv_requires_kvm(drv),
        network,
        attachments: Vec::new(),
        secrets: Vec::new(),
        sockets: Vec::new(),
        caches: Vec::new(),
        user: 1000,
        group: 1000,
        workdir: "/build".to_string(),
        env,
        init_mode: InitMode::Ephemeral,
        nesting: NestingSpec {
            max_depth: 0,
            max_children: 0,
            parent: parent_id,
            disk_pool: 0,
            build_broker: false,
        },
    }
}

/// Convenience wrapper over [`plan_ephemeral_build_spec_attenuated`] with an
/// offline parent network (fail-closed default for callers without a parent
/// sandbox network policy).
#[must_use]
pub fn plan_ephemeral_build_spec(
    parent_id: Option<u64>,
    drv: &Derivation,
    closure_roots: Vec<String>,
    base: &str,
    domain: &str,
    allow_fod_net: bool,
) -> Spec {
    let offline = offline_network();
    plan_ephemeral_build_spec_attenuated(
        parent_id,
        drv,
        closure_roots,
        base,
        domain,
        allow_fod_net,
        &offline,
        false,
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use aos_sandbox_core::nesting::child_host_authority_free;

    use super::*;

    const SAMPLE_DRV: &str = concat!(
        "Derive(",
        "[(\"out\",\"/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-hello-1.0\",\"\",\"\")],",
        "[(\"/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-gcc.drv\",[\"out\"])],",
        "[\"/nix/store/cccccccccccccccccccccccccccccccc-src.tar\"],",
        "\"x86_64-linux\",",
        "\"/nix/store/dddddddddddddddddddddddddddddddd-bash/bin/bash\",",
        "[\"-e\",\"/nix/store/cccccccccccccccccccccccccccccccc-builder.sh\"],",
        "[(\"NAME\",\"hello-1.0\"),(\"builder\",\"/bin/sh\"),(\"name\",\"hello-1.0\"),(\"note\",\"line1\\nline2\\\"q\\\"\")]",
        ")"
    );

    const SAMPLE_FOD: &str = concat!(
        "Derive(",
        "[(\"out\",\"/nix/store/eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee-src.tar.gz\",\"sha256\",\"0000000000000000000000000000000000000000000000000000000000000001\")],",
        "[],",
        "[],",
        "\"x86_64-linux\",",
        "\"builtin:fetchurl\",",
        "[],",
        "[(\"name\",\"src.tar.gz\"),(\"url\",\"https://example.invalid/src.tar.gz\")]",
        ")"
    );

    #[test]
    fn parse_and_round_trip_aterm_derivation() {
        let drv = Derivation::parse(SAMPLE_DRV).unwrap();
        assert!(!drv.is_fod());
        assert_eq!(drv.platform, "x86_64-linux");
        assert_eq!(drv.args.len(), 2);
        assert_eq!(drv.env.get("note").unwrap(), "line1\nline2\"q\"");
        assert_eq!(drv.direct_input_paths().len(), 2);

        let reencoded = drv.to_aterm();
        let reparsed = Derivation::parse(&reencoded).unwrap();
        assert_eq!(drv, reparsed);
    }

    #[test]
    fn reject_malformed_and_trailing_aterm() {
        assert!(Derivation::parse("NotDerive()").is_err());
        assert!(Derivation::parse(&format!("{SAMPLE_DRV} extra")).is_err());
        assert!(Derivation::parse("Derive([(\"out\",\"/nix/store/a\",\"\",\"\")").is_err());
    }

    #[test]
    fn plan_ephemeral_spec_enforces_offline_and_host_authority_free() {
        let drv = Derivation::parse(SAMPLE_DRV).unwrap();
        let roots = vec!["/nix/store/cccccccccccccccccccccccccccccccc-src.tar".to_string()];
        let spec = plan_ephemeral_build_spec(
            Some(42),
            &drv,
            roots.clone(),
            crate::DEFAULT_EPHEMERAL_BASE,
            "private/team-a",
            true,
        );

        assert_eq!(spec.init_mode, InitMode::Ephemeral);
        assert_eq!(spec.nesting.parent, Some(42));
        assert_eq!(spec.nesting.max_depth, 0);
        assert_eq!(spec.roots, roots);
        assert!(spec.network.is_offline());
        assert!(child_host_authority_free(&spec));
        assert_eq!(spec.problems(), Vec::new());
        assert!(
            spec.env
                .contains(&("TERRANE_DOMAIN".to_string(), "private/team-a".to_string()))
        );
    }

    #[test]
    fn fod_network_only_enabled_when_explicitly_permitted() {
        use aos_sandbox_core::spec::{Allow, Proto, Target};

        let fod = Derivation::parse(SAMPLE_FOD).unwrap();
        assert!(fod.is_fod());

        let parent_internet = Network {
            dns: true,
            allow: vec![Allow {
                target: Target::Internet,
                port: Some(443),
                proto: Some(Proto::Tcp),
            }],
            publish: Vec::new(),
            host_allowlist: Vec::new(),
            proxy_only: false,
        };

        // Fail-closed when allow_fod_net is false.
        let offline = plan_ephemeral_build_spec_attenuated(
            Some(9),
            &fod,
            Vec::new(),
            crate::DEFAULT_EPHEMERAL_BASE,
            "public",
            false,
            &parent_internet,
            false,
        );
        assert!(offline.network.is_offline());
        assert_eq!(offline.problems(), Vec::new());

        // Tainted private/* FOD strips Internet even when parent has Internet.
        let tainted = plan_ephemeral_build_spec_attenuated(
            Some(9),
            &fod,
            Vec::new(),
            crate::DEFAULT_EPHEMERAL_BASE,
            "private/acme",
            true,
            &parent_internet,
            false,
        );
        assert!(tainted.network.is_offline());

        // Public FOD with permitted parent network inherits attenuated rules only.
        let online = plan_ephemeral_build_spec_attenuated(
            Some(9),
            &fod,
            Vec::new(),
            crate::DEFAULT_EPHEMERAL_BASE,
            "public",
            true,
            &parent_internet,
            false,
        );
        assert!(!online.network.is_offline());
        assert!(online.network.dns);
        assert!(online.network.publish.is_empty());
        assert!(child_host_authority_free(&online));
        assert_eq!(online.problems(), Vec::new());
    }

    #[test]
    fn valid_output_name_and_parser_reject_traversal_and_unsafe_names() {
        assert!(valid_output_name("out"));
        assert!(valid_output_name("dev_1.2-rc"));
        assert!(valid_output_name(&"a".repeat(MAX_OUTPUT_NAME_LEN)));

        for bad in [
            "",
            ".",
            "..",
            "-out",
            "../etc/passwd",
            "/etc/shadow",
            "out/sub",
            "out name",
            "out\0bad",
            &"a".repeat(MAX_OUTPUT_NAME_LEN + 1),
        ] {
            assert!(!valid_output_name(bad), "expected `{bad}` to be rejected");
            let aterm = format!(
                "Derive([(\"{}\",\"/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-x\",\"\",\"\")],[],[],\"x86_64-linux\",\"/bin/sh\",[],[])",
                bad.replace('\\', "\\\\").replace('"', "\\\"")
            );
            assert!(
                matches!(
                    Derivation::parse(&aterm),
                    Err(DrvError::InvalidOutputName { .. })
                ),
                "expected Derivation::parse to reject out_name `{bad}`"
            );
        }
    }

    #[test]
    fn parser_enforces_aterm_size_and_list_element_caps() {
        let oversized = "a".repeat(MAX_DRV_ATERM_BYTES + 1);
        assert!(matches!(
            Derivation::parse(&oversized),
            Err(DrvError::LimitExceeded { .. })
        ));

        let mut huge_args = String::from(
            "Derive([(\"out\",\"/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-x\",\"\",\"\")],[],[],\"x86_64-linux\",\"/bin/sh\",[",
        );
        for i in 0..=MAX_DRV_LIST_ELEMENTS {
            if i > 0 {
                huge_args.push(',');
            }
            huge_args.push_str("\"a\"");
        }
        huge_args.push_str("],[])");
        assert!(matches!(
            Derivation::parse(&huge_args),
            Err(DrvError::LimitExceeded { .. })
        ));
    }

    #[test]
    fn try_plan_ephemeral_build_spec_rejects_limit_overflow_and_applies_worker_limits() {
        let drv = Derivation::parse(SAMPLE_DRV).unwrap();
        let offline = offline_network();
        let custom_limits = WorkerLimits {
            memory_bytes: 2 * 1024 * 1024 * 1024,
            disk_bytes: 8 * 1024 * 1024 * 1024,
            cpu_percent: 400,
            tasks: 1024,
        };

        let spec = try_plan_ephemeral_build_spec_attenuated(
            Some(7),
            &drv,
            vec!["/nix/store/cccccccccccccccccccccccccccccccc-src.tar".to_string()],
            "/nix/store/eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee-base",
            "public",
            false,
            &offline,
            false,
            custom_limits,
        )
        .unwrap();
        assert_eq!(spec.limits.memory, custom_limits.memory_bytes);
        assert_eq!(spec.limits.disk, custom_limits.disk_bytes);
        assert_eq!(spec.limits.cpu, custom_limits.cpu_percent);
        assert_eq!(spec.limits.tasks, custom_limits.tasks);
        assert_eq!(spec.workdir, "/build");

        // Exceeding MAX_ROOTS must return an explicit LimitExceeded error (never silently truncate).
        let too_many_roots: Vec<String> = (0..=MAX_ROOTS)
            .map(|i| format!("/nix/store/{i:032x}-root"))
            .collect();
        let err = try_plan_ephemeral_build_spec_attenuated(
            Some(7),
            &drv,
            too_many_roots,
            "/nix/store/eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee-base",
            "public",
            false,
            &offline,
            false,
            custom_limits,
        )
        .unwrap_err();
        assert!(matches!(err, DrvError::LimitExceeded { .. }));

        // Exceeding MAX_ENV must return an explicit LimitExceeded error (never silently truncate).
        let mut huge_env_drv = drv.clone();
        for i in 0..=MAX_ENV {
            huge_env_drv.env.insert(format!("VAR_{i}"), "v".to_string());
        }
        let env_err = try_plan_ephemeral_build_spec_attenuated(
            Some(7),
            &huge_env_drv,
            Vec::new(),
            "/nix/store/eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee-base",
            "public",
            false,
            &offline,
            false,
            custom_limits,
        )
        .unwrap_err();
        assert!(matches!(env_err, DrvError::LimitExceeded { .. }));
    }

    #[test]
    fn required_system_features_wires_kvm_flag_in_both_planners() {
        let offline = offline_network();
        let base_drv = Derivation::parse(SAMPLE_DRV).unwrap();

        // Without requiredSystemFeatures -> kvm = false.
        let s_default = try_plan_ephemeral_build_spec_attenuated(
            Some(7),
            &base_drv,
            Vec::new(),
            "/nix/store/eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee-base",
            "public",
            false,
            &offline,
            false,
            WorkerLimits::default(),
        )
        .unwrap();
        assert!(!s_default.kvm);

        // Non-kvm feature or substring must NOT set kvm.
        let mut non_kvm = base_drv.clone();
        non_kvm.env.insert(
            "requiredSystemFeatures".to_string(),
            "big-parallel notkvm".to_string(),
        );
        assert!(
            !plan_ephemeral_build_spec_attenuated(
                Some(7),
                &non_kvm,
                Vec::new(),
                "/nix/store/eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee-base",
                "public",
                false,
                &offline,
                false,
            )
            .kvm
        );

        // Traditional space-separated requiredSystemFeatures containing `kvm` sets kvm = true.
        let mut with_kvm = base_drv.clone();
        with_kvm.env.insert(
            "requiredSystemFeatures".to_string(),
            "big-parallel kvm".to_string(),
        );
        let s_try = try_plan_ephemeral_build_spec_attenuated(
            Some(7),
            &with_kvm,
            Vec::new(),
            "/nix/store/eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee-base",
            "public",
            false,
            &offline,
            false,
            WorkerLimits::default(),
        )
        .unwrap();
        assert!(s_try.kvm);
        let s_plan = plan_ephemeral_build_spec_attenuated(
            Some(7),
            &with_kvm,
            Vec::new(),
            "/nix/store/eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee-base",
            "public",
            false,
            &offline,
            false,
        );
        assert!(s_plan.kvm);

        // Structured attrs `__json` with `requiredSystemFeatures: ["kvm"]` sets kvm = true.
        let mut structured = base_drv;
        structured.env.insert(
            "__json".to_string(),
            r#"{"requiredSystemFeatures":["benchmark","kvm"]}"#.to_string(),
        );
        assert!(
            try_plan_ephemeral_build_spec_attenuated(
                Some(7),
                &structured,
                Vec::new(),
                "/nix/store/eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee-base",
                "public",
                false,
                &offline,
                false,
                WorkerLimits::default(),
            )
            .unwrap()
            .kvm
        );
    }
}
