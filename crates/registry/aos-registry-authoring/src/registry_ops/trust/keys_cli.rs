//! Maintainer signing-key generation and external key registration handlers (`apr keys generate/register`).

use anyhow::{Context, Result, bail};
use aos_cli_ui::output::{OutputMode, Printer};
use aos_registry_client::config::ApmConfig;
use aos_registry_client::security::{key_fingerprint, parse_signing_key};
use aos_registry_format::consumer::{SigningKeySource, SigningKeySpec};

use crate::registry::state;
use crate::registry_ops::config::resolve_registry_name;
use crate::registry_ops::signing::resolve_signing_key_source;
use crate::sshkey;

use super::roster::{
    add_roster_key, derive_trust_key, load_committed_roster, persist_committed_roster,
    resolve_roster_commit_key, validate_roster_key_id,
};

/// `apr keys generate <id>`
///
/// Generates an OpenSSH Ed25519 maintainer keypair: the private key is
/// written under the per-scope config directory (mode `0600`, never
/// overwriting an existing file), its path is recorded in
/// `[registry.signing_keys]` so `--key-id <id>` resolves, and the public
/// half is printed in `registry:Ed25519:<base64>` form. With `--add` the
/// public key is also appended to the committed `keys.toml` roster via a
/// signed commit.
pub(super) struct GenerateRosterKeyRequest<'a> {
    pub id: &'a str,
    pub add: bool,
    pub no_commit: bool,
    pub signing_key: Option<&'a str>,
    pub signing_key_id: Option<&'a str>,
    pub registry: Option<&'a str>,
}

pub(super) fn generate_roster_key(
    config: &ApmConfig,
    request: &GenerateRosterKeyRequest<'_>,
    printer: &Printer,
) -> Result<()> {
    validate_roster_key_id(request.id)?;
    let registry_name = resolve_registry_name(config, request.registry)?;
    let keys_dir = config.scope.config_dir().join("keys");
    let key_path = keys_dir.join(format!("{registry_name}-{}.key", request.id));

    if aos_registry_client::dry_run::active() {
        return preview_generate_roster_key(&registry_name, &key_path, request, printer);
    }

    let keypair = mint_and_write_private_key(&keys_dir, &key_path, &registry_name, request.id)?;
    let trust_key = keypair.trust_key_line(&registry_name);
    let key_path_str = key_path.display().to_string();
    let fingerprint = key_fingerprint(&keypair.public_key_base64());

    let (config_path, configured) =
        record_generated_key_in_config(config, &registry_name, request.id, &key_path_str, printer)?;

    printer.kv("Key id", request.id);
    printer.kv("Private key", &key_path_str);
    printer.kv("Public key", &trust_key);
    printer.kv("Fingerprint", &fingerprint);

    let committed = if request.add {
        add_generated_key_to_roster(
            config,
            &registry_name,
            request,
            &trust_key,
            &key_path_str,
            printer,
        )?
    } else {
        false
    };

    if printer.mode() == OutputMode::Json {
        printer.json(&serde_json::json!({
            "action": "keys_generate",
            "status": "generated",
            "registry": registry_name,
            "id": request.id,
            "private_key": key_path_str,
            "public_key": trust_key,
            "fingerprint": fingerprint,
            "configured": configured,
            "config": configured.then(|| config_path.to_string_lossy().to_string()),
            "added": request.add,
            "committed": committed,
        }));
    }

    Ok(())
}

fn preview_generate_roster_key(
    registry_name: &str,
    key_path: &std::path::Path,
    request: &GenerateRosterKeyRequest<'_>,
    printer: &Printer,
) -> Result<()> {
    if key_path.exists() {
        bail!(
            "private key file {} already exists (refusing to overwrite an existing key)",
            key_path.display()
        );
    }
    printer.info(&format!(
        "Would mint an Ed25519 keypair '{}' for registry '{registry_name}'",
        request.id
    ));
    printer.kv("Would write private key", &key_path.display().to_string());
    if request.add {
        printer.info(if request.no_commit {
            "  --add --no-commit: the key would be appended to keys.toml, uncommitted."
        } else {
            "  --add: the key would be appended to keys.toml in a signed commit."
        });
    }
    // The public half is not printed: it does not exist yet, and a real run
    // mints different key material than any preview could show.
    printer.info("Dry run: no key was generated and nothing was written.");
    Ok(())
}

fn mint_and_write_private_key(
    keys_dir: &std::path::Path,
    key_path: &std::path::Path,
    registry_name: &str,
    id: &str,
) -> Result<sshkey::Ed25519Keypair> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        builder.mode(0o700);
    }
    builder
        .create(keys_dir)
        .with_context(|| format!("creating key directory {}", keys_dir.display()))?;

    let keypair = sshkey::Ed25519Keypair::generate();
    let pem = keypair.to_openssh_private_key(&format!("{registry_name}-{id}"));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options.open(key_path).with_context(|| {
        format!(
            "creating private key file {} (refusing to overwrite an existing key)",
            key_path.display(),
        )
    })?;
    std::io::Write::write_all(&mut file, pem.as_bytes())
        .with_context(|| format!("writing {}", key_path.display()))?;
    Ok(keypair)
}

fn record_generated_key_in_config(
    config: &ApmConfig,
    registry_name: &str,
    id: &str,
    key_path_str: &str,
    printer: &Printer,
) -> Result<(std::path::PathBuf, bool)> {
    // Record the private key path so `--key-id <id>` resolves.
    let config_path = config.registry_config_path_for_update(registry_name);
    let configured = config_path.exists();
    if configured {
        state::upsert_signing_key(
            &config_path,
            id,
            &SigningKeySource::Path(key_path_str.to_string()),
        )?;
        printer.kv("Config", &config_path.display().to_string());
    } else {
        printer.warning(&format!(
            "registry '{registry_name}' has no config at {}; to use --key-id {id}, add:\n\
             [registry.signing_keys]\n\"{id}\" = \"{key_path_str}\"",
            config_path.display(),
        ));
    }
    Ok((config_path, configured))
}

fn add_generated_key_to_roster(
    config: &ApmConfig,
    registry_name: &str,
    request: &GenerateRosterKeyRequest<'_>,
    trust_key: &str,
    key_path_str: &str,
    printer: &Printer,
) -> Result<bool> {
    let dir = config.scope.registries_path().join(registry_name);
    let mut roster = load_committed_roster(&dir)?;
    if roster.active.is_empty() {
        bail!(
            "registry '{registry_name}' has an empty trust roster; seed the first key with \
             `apr create {registry_name} --trust-key {trust_key} --key {key_path_str}` instead \
             of --add"
        );
    }
    let commit_key = if request.no_commit {
        None
    } else {
        resolve_roster_commit_key(
            config,
            &dir,
            registry_name,
            &roster,
            request.signing_key,
            request.signing_key_id,
        )?
    };
    add_roster_key(&mut roster, registry_name, request.id, trust_key)?;
    persist_committed_roster(
        &dir,
        &roster,
        request.no_commit,
        &format!("registry: add signing key {}", request.id),
        commit_key.as_ref().map(|k| k.path()),
    )?;
    printer.success(&format!(
        "Added active signing key '{}' to registry '{registry_name}'.",
        request.id
    ));
    Ok(!request.no_commit)
}

/// `apr keys register <id>`
///
/// Adopt an externally-held maintainer key without generating or persisting
/// key material. The private key is obtained from a path (`--key`) or a
/// command (`--key-command`); its public half is derived via `ssh-key`; the
/// source is recorded under `[registry.signing_keys]` so `--key-id <id>`
/// resolves it; and the `registry:Ed25519:<base64>` trust line is printed for
/// an existing maintainer to add with `apr keys add`.
pub(super) fn register_roster_key(
    config: &ApmConfig,
    id: &str,
    key: Option<&str>,
    key_command: Option<&str>,
    registry: Option<&str>,
    printer: &Printer,
) -> Result<()> {
    validate_roster_key_id(id)?;
    let registry_name = resolve_registry_name(config, registry)?;

    let config_path = config.registry_config_path_for_update(&registry_name);
    if !config_path.exists() {
        bail!(
            "registry '{registry_name}' has no config at {}; register the registry first with \
             `{} add <url>`, then re-run this command",
            config_path.display(),
            aos_cli_ui::invocation::package_registry_command(),
        );
    }

    let source = match (key, key_command) {
        (Some(_), Some(_)) => bail!("use only one of --key or --key-command"),
        (Some(path), None) => SigningKeySource::Path(path.to_string()),
        (None, Some(command)) => SigningKeySource::Spec(SigningKeySpec {
            path: None,
            command: Some(command.to_string()),
        }),
        (None, None) => bail!("provide the key with --key <path> or --key-command <command>"),
    };

    let resolved = resolve_signing_key_source(id, &source)?;
    let trust_key = derive_trust_key(&registry_name, resolved.path())?;
    let (_registry, _algorithm, public_key) = parse_signing_key(&trust_key)?;

    if aos_registry_client::dry_run::active() {
        // Registration only records where an already-held key lives, so the
        // preview can show the real derived identity a real run would record.
        printer.info(&format!(
            "Would register key '{id}' for registry '{registry_name}' in {}",
            config_path.display()
        ));
        printer.kv("Public key", &trust_key);
        printer.kv("Fingerprint", &key_fingerprint(&public_key));
        printer.info("Dry run: the configuration is unchanged.");
        return Ok(());
    }

    state::upsert_signing_key(&config_path, id, &source)?;
    printer.kv("Config", &config_path.display().to_string());

    printer.kv("Key id", id);
    match (source.path(), source.command()) {
        (Some(path), _) => printer.kv("Key path", path),
        (_, Some(command)) => printer.kv("Key command", command),
        _ => {}
    }
    printer.kv("Public key", &trust_key);
    printer.kv("Fingerprint", &key_fingerprint(&public_key));
    if printer.mode() == OutputMode::Json {
        printer.json(&serde_json::json!({
            "action": "keys_register",
            "status": "registered",
            "registry": registry_name,
            "id": id,
            "source": if source.path().is_some() { "path" } else { "command" },
            "configured": true,
            "config": config_path.to_string_lossy().to_string(),
            "public_key": trust_key,
            "fingerprint": key_fingerprint(&public_key),
        }));
        return Ok(());
    }
    printer.info(&format!(
        "Hand the public key to an active maintainer to add it:\n  {} keys add {id} {trust_key} --registry {registry_name}",
        aos_cli_ui::invocation::package_registry_command(),
    ));
    Ok(())
}
