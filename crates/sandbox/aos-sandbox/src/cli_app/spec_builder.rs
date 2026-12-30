//! Sandbox [`Spec`] construction, profile/spec overlays, and CLI argument resolvers.
//!
//! Converts parsed [`Invocation`] flags into complete sandbox specifications
//! for `create` and `configure`, loads `--config` Nix modules under the
//! caller's unprivileged credentials, resolves network rules and access grants,
//! and collects supplied secrets for `start`.

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use aos_sandbox_core::cli::{
    GrantArg, Invocation, RuleArg, RuleTarget, SecretFrom, canonical_path, parse_publish,
    parse_rule, parse_secret, parse_size,
};
use aos_sandbox_core::nesting::NestingSpec;
use aos_sandbox_core::spec::{
    Allow, AttachSource, Attachment, Cache, InitMode, Limits, MAX_CONFIG_MODULE_BYTES,
    MAX_CONFIG_MODULES, Network, Secret, SecretSource, Socket, Spec, Target,
};
use base64::Engine;
use serde_json::{Value, json};

use super::rpc::{CliClient, flag_value, flag_values, has_flag};
use crate::sys::{lookup_gid_by_name, lookup_uid_by_name};

/// Builds a new [`Spec`] for `create` starting from daemon defaults, optional
/// `--spec` and `--profile` overlays, and explicit CLI flag overrides.
pub(super) fn build_create_spec(
    client: &CliClient<'_>,
    inv: &Invocation,
    limits_reply: &Value,
) -> Result<Spec, (i32, String)> {
    let cwd = current_dir_string()?;
    let default_base = limits_reply
        .get("bases")
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
        .and_then(Value::as_str)
        .unwrap_or("");

    let mut spec = default_spec(inv.args[0].clone(), default_base.to_string());
    if let Some(spec_path) = flag_value(inv, "spec") {
        let raw = fs::read_to_string(spec_path)
            .map_err(|e| (2, format!("read --spec `{spec_path}`: {e}")))?;
        let val: Value = serde_json::from_str(&raw)
            .map_err(|e| (2, format!("parse --spec `{spec_path}`: {e}")))?;
        apply_spec_overlay(&mut spec, &val)?;
    }
    if let Some(profile_name) = flag_value(inv, "profile") {
        let profile_val = load_project_profile(Path::new(&cwd), profile_name)?;
        apply_spec_overlay(&mut spec, &profile_val)?;
    }
    spec.name = inv.args[0].clone();

    apply_flag_overrides(client, inv, &cwd, &mut spec)?;
    Ok(spec)
}

/// Builds a patched [`Spec`] for `configure` starting from the existing spec
/// returned by `status`, so unspecified flags preserve existing settings.
pub(super) fn build_configure_patch(
    client: &CliClient<'_>,
    inv: &Invocation,
    existing_status: &Value,
) -> Result<Spec, (i32, String)> {
    let cwd = current_dir_string()?;
    let mut spec = if let Some(spec_val) = existing_status.get("spec") {
        Spec::from_json(spec_val)
            .map_err(|e| (1, format!("parse existing spec from status: {e}")))?
    } else {
        let name = existing_status["name"]
            .as_str()
            .unwrap_or("sandbox")
            .to_string();
        default_spec(name, String::new())
    };

    apply_flag_overrides(client, inv, &cwd, &mut spec)?;
    Ok(spec)
}

/// Parses the positional arguments and flags of `attach` into an [`Attachment`].
pub(super) fn parse_attachment_from_flags(
    client: &CliClient<'_>,
    inv: &Invocation,
) -> Result<Attachment, (i32, String)> {
    let name = inv.args[1].clone();
    let source_raw = &inv.args[2];
    let write = has_flag(inv, "write");
    let noexec = has_flag(inv, "noexec");

    let mut is_export = has_flag(inv, "export");
    let mut is_terrane = has_flag(inv, "terrane");
    let mut source_str = source_raw.as_str();
    if !is_export && !is_terrane {
        if let Some(rest) = source_str.strip_prefix("terrane:") {
            is_terrane = true;
            source_str = rest;
        } else if let Some(rest) = source_str.strip_prefix("export:") {
            is_export = true;
            source_str = rest;
        }
    }
    if is_export && is_terrane {
        return Err((2, "cannot specify both --export and --terrane".to_string()));
    }

    let source = if is_export {
        let (exp_sbx_raw, exp_name) = source_str
            .split_once('/')
            .ok_or_else(|| (2, format!("invalid export ref `{source_str}`")))?;
        let exp_id = client.resolve_sandbox_id(exp_sbx_raw)?;
        AttachSource::Export {
            exporter: exp_id,
            name: exp_name.to_string(),
        }
    } else if is_terrane {
        let domain = flag_value(inv, "domain").unwrap_or("public").to_string();
        let subpath = flag_value(inv, "subpath").unwrap_or("").to_string();
        let follow = has_flag(inv, "follow");
        AttachSource::Terrane {
            reference: source_str.to_string(),
            domain,
            subpath,
            follow,
        }
    } else {
        let cwd = current_dir_string()?;
        let abs = canonical_path(&cwd, source_str)
            .ok_or_else(|| (2, format!("invalid host path `{source_str}`")))?;
        AttachSource::Host(abs)
    };

    Ok(Attachment {
        name,
        source,
        write,
        noexec,
    })
}

/// Collects `--secret NAME=from:...` values for `start` and base64-encodes them.
pub(super) fn collect_supplied_secrets(
    inv: &Invocation,
) -> Result<BTreeMap<String, String>, (i32, String)> {
    let mut out = BTreeMap::new();
    for raw in flag_values(inv, "secret") {
        let (name, src) =
            parse_secret(raw).ok_or_else(|| (2, format!("invalid --secret `{raw}`")))?;
        let bytes = match src {
            SecretFrom::Stdin => {
                let mut buf = Vec::new();
                io::stdin()
                    .read_to_end(&mut buf)
                    .map_err(|e| (1, format!("read secret stdin: {e}")))?;
                buf
            }
            SecretFrom::Env(var) => std::env::var(&var)
                .map_err(|_| (2, format!("environment variable `{var}` not set")))?
                .into_bytes(),
            SecretFrom::File(path) => {
                fs::read(&path).map_err(|e| (1, format!("read secret file `{path}`: {e}")))?
            }
        };
        out.insert(
            name,
            base64::engine::general_purpose::STANDARD.encode(bytes),
        );
    }
    Ok(out)
}

/// Resolves a parsed CLI network rule argument, translating sandbox names to IDs.
pub(super) fn resolve_rule_arg(
    client: &CliClient<'_>,
    arg: RuleArg,
) -> Result<Allow, (i32, String)> {
    let target = match arg.target {
        RuleTarget::Internet => Target::Internet,
        RuleTarget::Cidr(c) => Target::Cidr(c),
        RuleTarget::Sandbox(name) => Target::Sandbox(client.resolve_sandbox_id(&name)?),
    };
    Ok(Allow {
        target,
        port: arg.port,
        proto: arg.proto,
    })
}

/// Resolves a parsed CLI `--share` / `share` grant argument into UID/GID form.
pub(super) fn resolve_grant_arg(
    arg: &GrantArg,
) -> Result<aos_sandbox_core::authz::Grant, (i32, String)> {
    let subject = if arg.group {
        aos_sandbox_core::authz::Subject::Group(
            lookup_gid_by_name(&arg.name).map_err(|e| (2, e.to_string()))?,
        )
    } else {
        aos_sandbox_core::authz::Subject::User(
            lookup_uid_by_name(&arg.name).map_err(|e| (2, e.to_string()))?,
        )
    };
    Ok(aos_sandbox_core::authz::Grant {
        subject,
        share: arg.share,
    })
}

/// Reads `--config <path.nix>` modules using the caller's unprivileged
/// credentials and normalizes each filename to a deterministic `00-host-NN-*`
/// entrypoint name accepted by `apm config add`.
pub(super) fn load_config_modules_from_flags(
    inv: &Invocation,
) -> Result<Option<Vec<Value>>, (i32, String)> {
    let paths = flag_values(inv, "config");
    if paths.is_empty() {
        return Ok(None);
    }
    if paths.len() > MAX_CONFIG_MODULES {
        return Err((
            2,
            format!(
                "too many --config modules (got {}, max {MAX_CONFIG_MODULES})",
                paths.len()
            ),
        ));
    }

    let mut modules = Vec::with_capacity(paths.len());
    for (idx, raw_path) in paths.into_iter().enumerate() {
        let path = Path::new(raw_path);
        let meta = fs::metadata(path)
            .map_err(|e| (1, format!("read --config `{raw_path}` metadata: {e}")))?;
        if !meta.is_file() {
            return Err((2, format!("--config `{raw_path}` is not a regular file")));
        }
        if !usize::try_from(meta.len()).is_ok_and(|len| len <= MAX_CONFIG_MODULE_BYTES) {
            return Err((
                2,
                format!(
                    "--config `{raw_path}` exceeds maximum size of {MAX_CONFIG_MODULE_BYTES} bytes"
                ),
            ));
        }

        let content = fs::read_to_string(path)
            .map_err(|e| (1, format!("read --config `{raw_path}` as UTF-8: {e}")))?;
        if content.contains('\0') {
            return Err((2, format!("--config `{raw_path}` contains NUL bytes")));
        }

        let name = normalize_config_module_name(path, idx);
        modules.push(json!({
            "name": name,
            "content": content,
        }));
    }

    Ok(Some(modules))
}

fn current_dir_string() -> Result<String, (i32, String)> {
    Ok(std::env::current_dir()
        .map_err(|e| (1, format!("cwd: {e}")))?
        .to_string_lossy()
        .into_owned())
}

fn default_spec(name: String, base: String) -> Spec {
    Spec {
        version: 1,
        name,
        base,
        roots: Vec::new(),
        limits: Limits {
            memory: 512 * 1024 * 1024,
            cpu: 200,
            tasks: 256,
            disk: 256 * 1024 * 1024,
        },
        fuse: false,
        kvm: false,
        network: Network {
            dns: false,
            allow: Vec::new(),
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
        init_mode: aos_sandbox_core::spec::InitMode::Systemd,
        nesting: aos_sandbox_core::nesting::NestingSpec::default(),
    }
}

fn apply_flag_overrides(
    client: &CliClient<'_>,
    inv: &Invocation,
    cwd: &str,
    spec: &mut Spec,
) -> Result<(), (i32, String)> {
    if let Some(base) = flag_value(inv, "base") {
        spec.base = base.to_string();
    }
    let root_vals = flag_values(inv, "root");
    if !root_vals.is_empty() {
        spec.roots = root_vals.into_iter().map(str::to_string).collect();
    }
    if let Some(mem) = flag_value(inv, "memory").and_then(parse_size) {
        spec.limits.memory = mem;
    }
    if let Some(cpu) = flag_value(inv, "cpu").and_then(|s| s.parse::<u64>().ok()) {
        spec.limits.cpu = cpu;
    }
    if let Some(tasks) = flag_value(inv, "tasks").and_then(|s| s.parse::<u64>().ok()) {
        spec.limits.tasks = tasks;
    }
    if let Some(disk) = flag_value(inv, "disk").and_then(parse_size) {
        spec.limits.disk = disk;
    }
    if let Some(fuse_raw) = flag_value(inv, "fuse") {
        spec.fuse = fuse_raw == "on";
    }
    if let Some(dns_raw) = flag_value(inv, "dns") {
        spec.network.dns = dns_raw == "on";
    }

    let allow_vals = flag_values(inv, "allow");
    if !allow_vals.is_empty() {
        let mut allow = Vec::with_capacity(allow_vals.len());
        for raw in allow_vals {
            let arg = parse_rule(raw).ok_or_else(|| (2, format!("invalid allow rule `{raw}`")))?;
            allow.push(resolve_rule_arg(client, arg)?);
        }
        spec.network.allow = allow;
    }

    let publish_vals = flag_values(inv, "publish");
    if !publish_vals.is_empty() {
        let mut publish = Vec::with_capacity(publish_vals.len());
        for raw in publish_vals {
            let p = parse_publish(raw).ok_or_else(|| (2, format!("invalid publish `{raw}`")))?;
            publish.push(p);
        }
        spec.network.publish = publish;
    }

    if let Some(secrets) = parse_secret_flags(inv, cwd)? {
        spec.secrets = secrets;
    }
    if let Some(sockets) = parse_socket_flags(inv, cwd)? {
        spec.sockets = sockets;
    }
    if let Some(caches) = parse_cache_flags(inv, cwd)? {
        spec.caches = caches;
    }

    if let Some(u) = flag_value(inv, "user").and_then(|s| s.parse::<u32>().ok()) {
        spec.user = u;
    }
    if let Some(g) = flag_value(inv, "group").and_then(|s| s.parse::<u32>().ok()) {
        spec.group = g;
    }
    if let Some(wd) = flag_value(inv, "workdir") {
        spec.workdir = wd.to_string();
    }
    let env_vals = flag_values(inv, "env");
    if !env_vals.is_empty() {
        spec.env = env_vals
            .into_iter()
            .filter_map(|raw| raw.split_once('='))
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
    }

    Ok(())
}

fn parse_secret_flags(inv: &Invocation, cwd: &str) -> Result<Option<Vec<Secret>>, (i32, String)> {
    let secret_file_vals = flag_values(inv, "secret-file");
    let secret_sup_vals = flag_values(inv, "secret-supplied");
    if secret_file_vals.is_empty() && secret_sup_vals.is_empty() {
        return Ok(None);
    }

    let mut secrets = Vec::with_capacity(secret_file_vals.len() + secret_sup_vals.len());
    for raw in secret_file_vals {
        let (env_name, spath) = raw
            .split_once('=')
            .ok_or_else(|| (2, format!("invalid secret-file `{raw}`")))?;
        let abs = canonical_path(cwd, spath)
            .ok_or_else(|| (2, format!("invalid secret path `{spath}`")))?;
        secrets.push(Secret {
            name: derive_env_item_name(env_name, "secret"),
            source: SecretSource::File(abs),
            env: Some(env_name.to_string()),
        });
    }
    for sname in secret_sup_vals {
        secrets.push(Secret {
            name: sname.to_string(),
            source: SecretSource::Supplied,
            env: None,
        });
    }
    Ok(Some(secrets))
}

fn parse_socket_flags(inv: &Invocation, cwd: &str) -> Result<Option<Vec<Socket>>, (i32, String)> {
    let socket_vals = flag_values(inv, "socket");
    if socket_vals.is_empty() {
        return Ok(None);
    }

    let mut sockets = Vec::with_capacity(socket_vals.len());
    for raw in socket_vals {
        let (env_name, spath) = raw
            .split_once('=')
            .ok_or_else(|| (2, format!("invalid socket `{raw}`")))?;
        let abs = canonical_path(cwd, spath)
            .ok_or_else(|| (2, format!("invalid socket path `{spath}`")))?;
        sockets.push(Socket {
            name: derive_env_item_name(env_name, "socket"),
            path: abs,
            env: Some(env_name.to_string()),
        });
    }
    Ok(Some(sockets))
}

fn parse_cache_flags(inv: &Invocation, cwd: &str) -> Result<Option<Vec<Cache>>, (i32, String)> {
    let cache_vals = flag_values(inv, "cache");
    if cache_vals.is_empty() {
        return Ok(None);
    }

    let mut caches = Vec::with_capacity(cache_vals.len());
    for raw in cache_vals {
        let (path, seed) = match raw.split_once(':') {
            Some((p, s)) => (
                p.to_string(),
                Some(
                    canonical_path(cwd, s)
                        .ok_or_else(|| (2, format!("invalid cache seed `{s}`")))?,
                ),
            ),
            None => (raw.to_string(), None),
        };
        caches.push(Cache { path, seed });
    }
    Ok(Some(caches))
}

fn derive_env_item_name(env_name: &str, fallback: &str) -> String {
    let lower = env_name.to_ascii_lowercase();
    let trimmed = lower.trim_start_matches('_');
    if trimmed.is_empty() {
        fallback.to_string()
    } else {
        trimmed.to_string()
    }
}

fn normalize_config_module_name(path: &Path, idx: usize) -> String {
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("module");
    let raw_stem = file_name.strip_suffix(".nix").unwrap_or(file_name);
    let sanitized: String = raw_stem
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '-'
            }
        })
        .take(48)
        .collect();
    let trimmed = sanitized.trim_matches(|c| c == '.' || c == '-');
    let stem = if trimmed.is_empty() {
        "module"
    } else {
        trimmed
    };
    format!("00-host-{idx:02}-{stem}.nix")
}

fn load_project_profile(start_dir: &Path, profile_name: &str) -> Result<Value, (i32, String)> {
    let mut candidates = Vec::new();
    let mut cur = Some(start_dir);
    while let Some(dir) = cur {
        candidates.push(dir.join(".aos-sandbox.json"));
        cur = dir.parent();
    }
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
        candidates.push(PathBuf::from(xdg).join("aos-sandbox/profiles.json"));
    } else if let Ok(home) = std::env::var("HOME") {
        candidates.push(PathBuf::from(home).join(".config/aos-sandbox/profiles.json"));
    }

    for path in candidates {
        let Ok(raw) = fs::read_to_string(&path) else {
            continue;
        };
        let doc: Value = serde_json::from_str(&raw)
            .map_err(|e| (2, format!("parse profile file {}: {e}", path.display())))?;
        if let Some(profile) = doc
            .get("profiles")
            .and_then(Value::as_object)
            .and_then(|m| m.get(profile_name))
        {
            return Ok(profile.clone());
        }
    }
    Err((
        2,
        format!("profile `{profile_name}` not found in .aos-sandbox.json or user profiles.json"),
    ))
}

fn apply_spec_overlay(spec: &mut Spec, overlay: &Value) -> Result<(), (i32, String)> {
    let Some(obj) = overlay.as_object() else {
        return Err((2, "spec/profile must be a JSON object".to_string()));
    };
    if let Some(base) = obj.get("base").and_then(Value::as_str) {
        spec.base = base.to_string();
    }
    if let Some(roots) = obj.get("roots").and_then(Value::as_array) {
        spec.roots = roots
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect();
    }
    if let Some(limits) = obj.get("limits").and_then(Value::as_object) {
        if let Some(m) = limits.get("memory").and_then(Value::as_u64) {
            spec.limits.memory = m;
        }
        if let Some(c) = limits.get("cpu").and_then(Value::as_u64) {
            spec.limits.cpu = c;
        }
        if let Some(t) = limits.get("tasks").and_then(Value::as_u64) {
            spec.limits.tasks = t;
        }
        if let Some(d) = limits.get("disk").and_then(Value::as_u64) {
            spec.limits.disk = d;
        }
    }
    if let Some(fuse) = obj.get("fuse").and_then(Value::as_bool) {
        spec.fuse = fuse;
    }
    if let Some(kvm) = obj.get("kvm").and_then(Value::as_bool) {
        spec.kvm = kvm;
    }
    if let Some(net) = obj.get("network")
        && let Ok(parsed_net) = Network::from_json(net)
    {
        spec.network = parsed_net;
    }
    if let Some(caches) = obj.get("caches").and_then(Value::as_array) {
        spec.caches = caches
            .iter()
            .filter_map(|v| Cache::from_json(v).ok())
            .collect();
    }
    if let Some(u) = obj.get("user").and_then(Value::as_u64) {
        spec.user = u as u32;
    }
    if let Some(g) = obj.get("group").and_then(Value::as_u64) {
        spec.group = g as u32;
    }
    if let Some(wd) = obj.get("workdir").and_then(Value::as_str) {
        spec.workdir = wd.to_string();
    }
    if let Some(env_arr) = obj.get("env").and_then(Value::as_array) {
        spec.env = env_arr
            .iter()
            .filter_map(|v| {
                Some((
                    v.get("name")?.as_str()?.to_string(),
                    v.get("value")?.as_str()?.to_string(),
                ))
            })
            .collect();
    }
    if let Some(mode_raw) = obj.get("initMode").and_then(Value::as_str) {
        spec.init_mode = match mode_raw {
            "systemd" => InitMode::Systemd,
            "ephemeral" => InitMode::Ephemeral,
            other => {
                return Err((2, format!("invalid initMode `{other}` in spec/profile")));
            }
        };
    }
    if let Some(nesting_val) = obj.get("nesting") {
        spec.nesting = NestingSpec::from_json(nesting_val)
            .map_err(|e| (2, format!("invalid nesting in spec/profile: {e}")))?;
    }
    Ok(())
}
