//! Static dumb-HTTP git origin upload, index-bundle preparation, and upload
//! defaults configuration.

use crate::registry::{nixcache, objectstore, state, static_upload};
use crate::registry_ops::config::{
    format_size, registry_upload_auth_config, resolve_registry_name, resolve_upload_urls,
};
use crate::registry_ops::git::refresh_registry_object_store;
use crate::registry_ops::publish::RegistryPublishLock;
use crate::{OriginCommand, UploadConfigField};
use anyhow::{Context, Result, bail};
use aos_cli_ui::output::{OutputMode, Printer};
use aos_registry_client::config::ApmConfig;
use aos_registry_format::consumer::{RegistryFile, RegistryUploadAuthConfig};
use clap::ValueEnum as _;
use std::path::Path;

const MAX_CONFIG_FILE_BYTES: usize = 4 * 1024 * 1024;
const MAX_SECRET_FILE_BYTES: usize = 64 * 1024;

/// `apr origin` subcommands for the static dumb-HTTP git origin.
///
/// `prepare-index-bundles` backfills the bounded index transport in an already
/// materialized surface. `upload` refreshes the static object store indexes and uploads the
/// registry's git origin files (objects, packs, refs, channel payloads)
/// to each destination — the `--upload-url` flags, or the persisted
/// `upload_urls` defaults when no flag is given — so consumers can sync
/// from a plain file server. `config` shows or persists those producer
/// upload defaults (destinations and backend auth) in the registry's
/// `[registry.upload_auth]` section.
///
/// # Errors
///
/// Fails when a bundle surface is incomplete, when `upload` has no destination (neither `--upload-url` flags
/// nor persisted defaults), when the object-store refresh or any upload
/// fails, when `config` both sets and unsets the same field, or when
/// `config` cannot read, parse, or rewrite the registry config file.
pub async fn run_origin(
    config: &ApmConfig,
    command: &OriginCommand,
    printer: &Printer,
) -> Result<()> {
    match command {
        OriginCommand::PrepareIndexBundles { surface_dir } => {
            origin_prepare_index_bundles(surface_dir, printer)
        }
        OriginCommand::Upload {
            upload_urls,
            cache_dir,
            auth,
            registry,
        } => {
            origin_upload(
                config,
                upload_urls,
                cache_dir.as_deref(),
                auth,
                registry.as_deref(),
                printer,
            )
            .await
        }
        OriginCommand::Config {
            upload_urls,
            token,
            token_file,
            view,
            http_user,
            http_password,
            header,
            s3_region,
            s3_profile,
            s3_endpoint,
            ssh_key,
            ssh_password,
            ssh_ask_pass,
            unset,
            registry,
        } => {
            let token_from_file = token_file.as_deref().map(read_secret_file).transpose()?;
            let effective_token = token.as_deref().or(token_from_file.as_deref());
            let updates = UploadConfigUpdates {
                upload_urls,
                token: effective_token,
                token_from_cli: token.is_some(),
                token_file: token_file.as_deref(),
                view: view.as_deref(),
                http_user: http_user.as_deref(),
                http_password: http_password.as_deref(),
                headers: header,
                s3_region: s3_region.as_deref(),
                s3_profile: s3_profile.as_deref(),
                s3_endpoint: s3_endpoint.as_deref(),
                ssh_key: ssh_key.as_deref(),
                ssh_password: ssh_password.as_deref(),
                ssh_ask_pass: *ssh_ask_pass,
            };
            origin_config(config, &updates, unset, registry.as_deref(), printer)
        }
    }
}

fn origin_prepare_index_bundles(surface_dir: &Path, printer: &Printer) -> Result<()> {
    if aos_registry_client::dry_run::active() {
        printer.info(&format!(
            "Would prepare 256 bounded index bundles in {}",
            surface_dir.display()
        ));
        printer.info("Dry run: nothing was written.");
        return Ok(());
    }
    objectstore::write_index_bundles_for_surface(surface_dir)?;
    printer.success(&format!(
        "Prepared 256 bounded index bundles in {}.",
        surface_dir.display()
    ));
    if printer.mode() == OutputMode::Json {
        printer.json(&serde_json::json!({
            "action": "origin_prepare_index_bundles",
            "surface_dir": surface_dir.to_string_lossy(),
            "bundles": 256,
        }));
    }
    Ok(())
}

async fn origin_upload(
    config: &ApmConfig,
    upload_urls: &[String],
    cache_dir: Option<&Path>,
    auth: &crate::CacheUploadAuthArgs,
    registry: Option<&str>,
    printer: &Printer,
) -> Result<()> {
    let registry_name = resolve_registry_name(config, registry)?;
    let upload_urls = resolve_upload_urls(config, &registry_name, upload_urls);
    if upload_urls.is_empty() {
        bail!(
            "no upload destination: pass --upload-url <url> or persist defaults with \
             `{} origin config --upload-url <url>`",
            aos_cli_ui::invocation::package_registry_command(),
        );
    }
    let dir = config.scope.registries_path().join(&registry_name);

    if aos_registry_client::dry_run::active() {
        printer.info(&format!(
            "Would upload the static origin of registry '{registry_name}'"
        ));
        printer.kv("Destinations", &upload_urls.join(", "));
        if let Some(cache_dir) = cache_dir {
            printer.kv("Cache bytes from", &cache_dir.display().to_string());
        }
        printer.info("Dry run: nothing was uploaded.");
        return Ok(());
    }

    // Ref metadata and loose-object canonicalization form one publication
    // snapshot. Keep registry writers out until every destination has consumed
    // that snapshot.
    let _publish_lock = RegistryPublishLock::acquire(&dir)?;
    refresh_registry_object_store(&dir).context("refreshing static git origin before upload")?;
    let auth = auth.auth_options_with_config(registry_upload_auth_config(config, &registry_name));
    // When a cache dir is given, upload its bytes before the git origin
    // (NARs/narinfos before the refs that point at them), reusing the ordering
    // `upload_static_cache_to_all` already owns. This command derives no roots,
    // so every narinfo is a member (root-last collapses to narinfos-after-NARs,
    // still producer-safe). `files` and `bytes` below report the git-origin
    // surface; the cache upload prints its own per-destination success line.
    if let Some(cache_dir) = cache_dir {
        nixcache::upload_static_cache_to_all(cache_dir, &upload_urls, &auth, &[], false, printer)
            .await?;
    }
    let report =
        static_upload::upload_static_origin_to_all(&dir, &upload_urls, &auth, false, printer)
            .await?;

    printer.success(&format!(
        "Uploaded {} static origin file(s) ({}).",
        report.files,
        format_size(report.bytes),
    ));
    if printer.mode() == OutputMode::Json {
        printer.json(&serde_json::json!({
            "action": "origin_upload",
            "registry": registry_name,
            "upload_urls": upload_urls,
            "cache_dir": cache_dir.map(|path| path.to_string_lossy().to_string()),
            "files": report.files,
            "bytes": report.bytes,
            "bytes_human": format_size(report.bytes),
        }));
    }
    Ok(())
}

/// The `apr origin config` setter flags, grouped so [`origin_config`] can
/// treat "no flag given" uniformly across scalar, list, and boolean fields.
struct UploadConfigUpdates<'a> {
    /// Replacement default destinations; empty means "not given".
    upload_urls: &'a [String],
    token: Option<&'a str>,
    token_from_cli: bool,
    token_file: Option<&'a Path>,
    view: Option<&'a str>,
    http_user: Option<&'a str>,
    http_password: Option<&'a str>,
    /// Replacement extra HTTP headers; empty means "not given".
    headers: &'a [String],
    s3_region: Option<&'a str>,
    s3_profile: Option<&'a str>,
    s3_endpoint: Option<&'a str>,
    ssh_key: Option<&'a str>,
    ssh_password: Option<&'a str>,
    /// `--ssh-ask-pass` was passed; `false` means "leave unchanged".
    ssh_ask_pass: bool,
}

impl UploadConfigUpdates<'_> {
    /// Returns the CLI flags that supplied plaintext secrets directly in argv.
    fn plaintext_cli_secret_flags(&self) -> Vec<&'static str> {
        let mut flags = Vec::new();
        if self.token_from_cli {
            flags.push("--token");
        }
        if self.http_password.is_some() {
            flags.push("--http-password");
        }
        if self.ssh_password.is_some() {
            flags.push("--ssh-password");
        }
        flags
    }
    /// Whether any setter flag was given at all.
    fn is_empty(&self) -> bool {
        self.upload_urls.is_empty()
            && self.token.is_none()
            && self.view.is_none()
            && self.http_user.is_none()
            && self.http_password.is_none()
            && self.headers.is_empty()
            && self.s3_region.is_none()
            && self.s3_profile.is_none()
            && self.s3_endpoint.is_none()
            && self.ssh_key.is_none()
            && self.ssh_password.is_none()
            && !self.ssh_ask_pass
    }

    /// Whether the setter for `field` was given (used to refuse a
    /// simultaneous `--unset` of the same field).
    fn sets(&self, field: UploadConfigField) -> bool {
        match field {
            UploadConfigField::UploadUrls => !self.upload_urls.is_empty(),
            UploadConfigField::Token => self.token.is_some(),
            UploadConfigField::View => self.view.is_some(),
            UploadConfigField::HttpUser => self.http_user.is_some(),
            UploadConfigField::HttpPassword => self.http_password.is_some(),
            UploadConfigField::Headers => !self.headers.is_empty(),
            UploadConfigField::S3Region => self.s3_region.is_some(),
            UploadConfigField::S3Profile => self.s3_profile.is_some(),
            UploadConfigField::S3Endpoint => self.s3_endpoint.is_some(),
            UploadConfigField::SshKey => self.ssh_key.is_some(),
            UploadConfigField::SshPassword => self.ssh_password.is_some(),
            UploadConfigField::SshAskPass => self.ssh_ask_pass,
        }
    }

    /// Apply every given setter onto `upload`.
    fn apply(&self, upload: &mut RegistryUploadAuthConfig) {
        if !self.upload_urls.is_empty() {
            upload.upload_urls = self.upload_urls.to_vec();
        }
        if let Some(token) = self.token {
            upload.token = Some(token.to_string());
        }
        if let Some(view) = self.view {
            upload.view = Some(view.to_string());
        }
        if let Some(http_user) = self.http_user {
            upload.http_user = Some(http_user.to_string());
        }
        if let Some(http_password) = self.http_password {
            upload.http_password = Some(http_password.to_string());
        }
        if !self.headers.is_empty() {
            upload.headers = self.headers.to_vec();
        }
        if let Some(s3_region) = self.s3_region {
            upload.s3_region = Some(s3_region.to_string());
        }
        if let Some(s3_profile) = self.s3_profile {
            upload.s3_profile = Some(s3_profile.to_string());
        }
        if let Some(s3_endpoint) = self.s3_endpoint {
            upload.s3_endpoint = Some(s3_endpoint.to_string());
        }
        if let Some(ssh_key) = self.ssh_key {
            upload.ssh_key = Some(ssh_key.to_string());
        }
        if let Some(ssh_password) = self.ssh_password {
            upload.ssh_password = Some(ssh_password.to_string());
        }
        if self.ssh_ask_pass {
            upload.ssh_ask_pass = true;
        }
    }
}

/// Clear `field` on `upload` (the `--unset` half of `apr origin config`).
fn unset_upload_config_field(upload: &mut RegistryUploadAuthConfig, field: UploadConfigField) {
    match field {
        UploadConfigField::UploadUrls => upload.upload_urls.clear(),
        UploadConfigField::Token => upload.token = None,
        UploadConfigField::View => upload.view = None,
        UploadConfigField::HttpUser => upload.http_user = None,
        UploadConfigField::HttpPassword => upload.http_password = None,
        UploadConfigField::Headers => upload.headers.clear(),
        UploadConfigField::S3Region => upload.s3_region = None,
        UploadConfigField::S3Profile => upload.s3_profile = None,
        UploadConfigField::S3Endpoint => upload.s3_endpoint = None,
        UploadConfigField::SshKey => upload.ssh_key = None,
        UploadConfigField::SshPassword => upload.ssh_password = None,
        UploadConfigField::SshAskPass => upload.ssh_ask_pass = false,
    }
}

/// `apr origin config` — shows or persists the producer upload defaults in
/// the registry's `[registry.upload_auth]` section.
///
/// With no setter or `--unset` flag, prints the currently persisted
/// defaults. Otherwise each given setter replaces the stored value (lists
/// — `--upload-url`, `--header` — are replaced wholesale, not appended),
/// each `--unset FIELD` clears the stored value, and the section is
/// rewritten in place, preserving every other field of the config file.
/// Unsetting the last stored field removes the whole section.
///
/// Unlike the flags on `origin upload`/`cache generate`/`release`, the
/// setters here read nothing from the environment: only values given
/// explicitly on the command line are persisted.
///
/// # Errors
///
/// Fails when the same field is both set and `--unset` in one invocation;
/// when the registry has no `registries.d` config to record into (created
/// by `apr add`); or when the config file cannot be read, parsed, or
/// rewritten.
fn origin_config(
    config: &ApmConfig,
    updates: &UploadConfigUpdates<'_>,
    unset: &[UploadConfigField],
    registry: Option<&str>,
    printer: &Printer,
) -> Result<()> {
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

    let content = aos_fs::read_regular_to_string(
        &config_path,
        aos_fs::RegularReadOptions::follow(MAX_CONFIG_FILE_BYTES),
    )
    .with_context(|| format!("reading {}", config_path.display()))?;
    let rf: RegistryFile =
        toml::from_str(&content).with_context(|| format!("parsing {}", config_path.display()))?;
    let mut upload = rf.registry.upload_auth.unwrap_or_default();

    if updates.is_empty() && unset.is_empty() {
        print_upload_config(&registry_name, &config_path, &upload, printer);
        return Ok(());
    }

    for field in unset {
        if updates.sets(*field) {
            bail!(
                "cannot both set and --unset '{}' in the same invocation",
                field.to_possible_value().map_or_else(
                    || format!("{field:?}"),
                    |value| value.get_name().to_string(),
                ),
            );
        }
        unset_upload_config_field(&mut upload, *field);
    }
    updates.apply(&mut upload);

    if aos_registry_client::dry_run::active() {
        printer.info(&format!(
            "Would update upload defaults for registry '{registry_name}' in {}",
            config_path.display()
        ));
        // Shows the merged result the real run would persist. This prints the
        // same fields the non-dry-run path already prints, secrets included,
        // so a preview reveals nothing a real run would not.
        print_upload_config(&registry_name, &config_path, &upload, printer);
        printer.info("Dry run: the configuration is unchanged.");
        return Ok(());
    }

    state::save_upload_auth(&config_path, &upload)?;
    warn_plaintext_secret_persistence(updates, &config_path, printer);
    printer.success(&format!(
        "Updated upload defaults for registry '{registry_name}'.",
    ));
    print_upload_config(&registry_name, &config_path, &upload, printer);
    Ok(())
}

/// Reads a secret from a regular file, trimming trailing line endings.
fn read_secret_file(path: &Path) -> Result<String> {
    let raw = aos_fs::read_regular_to_string(
        path,
        aos_fs::RegularReadOptions::follow(MAX_SECRET_FILE_BYTES),
    )
    .with_context(|| format!("reading secret file {}", path.display()))?;
    let trimmed = raw.trim_end_matches(['\r', '\n']);
    if trimmed.is_empty() {
        bail!("secret file {} is empty", path.display());
    }
    Ok(trimmed.to_string())
}

/// Warns on stderr whenever plaintext credentials are persisted to `registries.d`.
fn warn_plaintext_secret_persistence(
    updates: &UploadConfigUpdates<'_>,
    config_path: &Path,
    printer: &Printer,
) {
    let cli_flags = updates.plaintext_cli_secret_flags();
    if !cli_flags.is_empty() {
        printer.warning(&format!(
            "persisting plaintext secret(s) passed via {} into {} (mode 0600); avoid passing secrets on the command line (prefer --token-file or AOS_CACHE_TOKEN / AOS_HTTP_PASSWORD / AOS_SSH_PASSWORD)",
            cli_flags.join(", "),
            config_path.display()
        ));
    }
    if let Some(token_file) = updates.token_file {
        printer.warning(&format!(
            "persisting token loaded from {} in plaintext into {} (mode 0600); prefer AOS_CACHE_TOKEN at upload time to avoid storing credentials on disk",
            token_file.display(),
            config_path.display()
        ));
    }
}

/// Print the persisted upload defaults, as key/value lines or JSON.
fn print_upload_config(
    registry_name: &str,
    config_path: &Path,
    upload: &RegistryUploadAuthConfig,
    printer: &Printer,
) {
    if printer.mode() == OutputMode::Json {
        printer.json(&serde_json::json!({
            "action": "origin_config",
            "registry": registry_name,
            "config": config_path.display().to_string(),
            "upload_auth": upload,
        }));
        return;
    }

    printer.kv("Config", &config_path.display().to_string());
    if *upload == RegistryUploadAuthConfig::default() {
        printer.info("No upload defaults configured.");
        return;
    }
    if !upload.upload_urls.is_empty() {
        printer.kv("Upload URLs", &upload.upload_urls.join(", "));
    }
    let scalar_fields = [
        ("Token", &upload.token),
        ("View", &upload.view),
        ("HTTP user", &upload.http_user),
        ("HTTP password", &upload.http_password),
    ];
    for (label, value) in scalar_fields {
        if let Some(value) = value {
            printer.kv(label, value);
        }
    }
    if !upload.headers.is_empty() {
        printer.kv("Headers", &upload.headers.join(", "));
    }
    let scalar_fields = [
        ("S3 region", &upload.s3_region),
        ("S3 profile", &upload.s3_profile),
        ("S3 endpoint", &upload.s3_endpoint),
        ("SSH key", &upload.ssh_key),
        ("SSH password", &upload.ssh_password),
    ];
    for (label, value) in scalar_fields {
        if let Some(value) = value {
            printer.kv(label, value);
        }
    }
    if upload.ssh_ask_pass {
        printer.kv("SSH ask pass", "true");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;
    use tempfile::TempDir;

    #[test]
    fn read_secret_file_trims_trailing_newlines_and_rejects_empty_files() {
        let dir = TempDir::new().unwrap();
        let token_path = dir.path().join("token.txt");
        std::fs::write(&token_path, "prov-secret-value\r\n").unwrap();
        assert_eq!(read_secret_file(&token_path).unwrap(), "prov-secret-value");

        let empty_path = dir.path().join("empty.txt");
        std::fs::write(&empty_path, "\n").unwrap();
        assert!(read_secret_file(&empty_path).is_err());
    }

    #[test]
    fn plaintext_cli_secret_flags_reports_every_secret_passed_on_argv() {
        let updates = UploadConfigUpdates {
            upload_urls: &[],
            token: Some("tok"),
            token_from_cli: true,
            token_file: None,
            view: None,
            http_user: None,
            http_password: Some("http-pw"),
            headers: &[],
            s3_region: None,
            s3_profile: None,
            s3_endpoint: None,
            ssh_key: None,
            ssh_password: Some("ssh-pw"),
            ssh_ask_pass: false,
        };
        assert_eq!(
            updates.plaintext_cli_secret_flags(),
            vec!["--token", "--http-password", "--ssh-password"]
        );

        let from_file = UploadConfigUpdates {
            upload_urls: &[],
            token: Some("tok"),
            token_from_cli: false,
            token_file: Some(Path::new("/run/secrets/token")),
            view: None,
            http_user: None,
            http_password: None,
            headers: &[],
            s3_region: None,
            s3_profile: None,
            s3_endpoint: None,
            ssh_key: None,
            ssh_password: None,
            ssh_ask_pass: false,
        };
        assert!(from_file.plaintext_cli_secret_flags().is_empty());
    }

    #[test]
    fn origin_config_cli_accepts_token_file_and_conflicts_with_inline_token() {
        #[derive(Parser)]
        struct TestOriginCli {
            #[command(subcommand)]
            command: OriginCommand,
        }

        let parsed = TestOriginCli::try_parse_from([
            "origin",
            "config",
            "--token-file",
            "/tmp/secret.token",
        ])
        .expect("--token-file parses");
        assert!(matches!(
            parsed.command,
            OriginCommand::Config {
                token: None,
                token_file: Some(ref path),
                ..
            } if path == Path::new("/tmp/secret.token")
        ));

        let conflict = TestOriginCli::try_parse_from([
            "origin",
            "config",
            "--token",
            "inline",
            "--token-file",
            "/tmp/secret.token",
        ]);
        assert!(conflict.is_err());
    }
}
