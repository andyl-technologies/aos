//! Signed system-image discovery and resumable disk-byte downloads.

mod discovery;
mod download;
mod registry;
mod verify;

use std::ffi::OsStr;
use std::path::Path;

use anyhow::Result;
use aos_cli_ui::output::Printer;
use aos_core::fmt::format_bytes_iec;
use aos_hub_client::hub_types::SystemImage;

use crate::cli::{ImageCommand, ImageSelectionArgs};
use crate::error::CliError;

use self::discovery::{DEFAULT_DISCOVERY_RETRIES, hub_token, request_images, resolve_image};
use self::download::download;
use self::verify::reject_insecure_bearer;

/// Runs an `aos image` command.
///
/// # Errors
///
/// Returns an error when selection, authentication, API decoding, local file
/// I/O, resume validation, or checksum verification fails.
pub async fn run(command: &ImageCommand, printer: &Printer) -> Result<()> {
    match command {
        ImageCommand::List(args) => {
            validate_selection(&args.selection)?;
            let source_label = args
                .selection
                .hub
                .as_deref()
                .or(args.selection.token.as_ref().map(|_| "active Hub profile"))
                .unwrap_or(&args.selection.registry);
            let activity = printer.activity(&format!("Resolving images from {source_label}"));
            let images = request_images(
                &args.selection,
                false,
                DEFAULT_DISCOVERY_RETRIES,
                &activity,
                printer,
            )
            .await?;
            activity.finish();
            if printer.json_if_active(&serde_json::to_value(&images)?) {
                return Ok(());
            }
            print_image_table(&images, printer);
            Ok(())
        }
        ImageCommand::Show(args) => {
            validate_selection(&args.selection)?;
            let source_label = args
                .selection
                .hub
                .as_deref()
                .or(args.selection.token.as_ref().map(|_| "active Hub profile"))
                .unwrap_or(&args.selection.registry);
            let activity = printer.activity(&format!("Resolving image from {source_label}"));
            let image = resolve_image(
                &args.selection,
                DEFAULT_DISCOVERY_RETRIES,
                &activity,
                printer,
            )
            .await?;
            activity.finish();
            if !printer.json_if_active(&serde_json::to_value(&image)?) {
                print_image_details(&image, printer);
            }
            Ok(())
        }
        ImageCommand::Download(args) => {
            validate_selection(&args.selection)?;
            if let Some(output) = args.output.as_deref() {
                validate_output_path(output)?;
            }
            download(args, printer).await
        }
    }
}

/// Validates user-supplied image selection arguments before network or registry access.
pub(super) fn validate_selection(selection: &ImageSelectionArgs) -> Result<()> {
    if selection.registry.trim().is_empty() {
        return Err(CliError::invalid_argument("--registry must not be empty"));
    }
    if let Some(hub) = selection.hub.as_deref() {
        let token = hub_token(selection);
        reject_insecure_bearer(hub, token.as_deref())?;
    }
    for (flag, value) in [
        ("--package", selection.package.as_deref()),
        ("--release", selection.release.as_deref()),
        ("--channel", selection.channel.as_deref()),
        ("--architecture", selection.architecture.as_deref()),
        ("--format", selection.format.as_deref()),
    ] {
        if let Some(value) = value
            && value.trim().is_empty()
        {
            return Err(CliError::invalid_argument(format!(
                "{flag} must not be empty"
            )));
        }
    }
    if let Some(target) = selection.target.as_deref() {
        serde_json::from_value::<aos_registry_format::consumer::ImageTarget>(
            serde_json::Value::String(target.to_string()),
        )
        .map_err(|_| {
            CliError::invalid_argument(format!(
                "unsupported image --target '{target}' (expected one of: bare-metal, qemu-kvm, openstack, vmware, hyper-v)"
            ))
        })?;
    }
    Ok(())
}

/// Ensures an explicit `--output` path names a destination file.
pub(super) fn validate_output_path(output: &Path) -> Result<()> {
    let has_file_name = output
        .file_name()
        .is_some_and(|name| name != OsStr::new(".") && name != OsStr::new(".."));
    if !has_file_name {
        return Err(CliError::invalid_argument(
            "image --output must name a file",
        ));
    }
    Ok(())
}

fn print_image_table(images: &[SystemImage], printer: &Printer) {
    printer.header(&format!(
        "{:<20} {:<8} {:<9} {:<24} {:>10}  {:<12} {:<10}",
        "RELEASE", "ARCH", "FORMAT", "TARGETS", "SIZE", "VERIFICATION", "BOOT"
    ));
    for image in images {
        printer.plain(&format!(
            "{:<20} {:<8} {:<9} {:<24} {:>10}  {:<12} {:<10}",
            image.release,
            image.architecture,
            image.format,
            image.compatible_targets.join(","),
            format_bytes_iec(image.byte_size),
            image.release_verification,
            image.boot_verification,
        ));
    }
}

fn print_image_details(image: &SystemImage, printer: &Printer) {
    printer.header(&format!("{} {}", image.package, image.release));
    printer.kv("Architecture", &image.architecture);
    printer.kv("Format", &image.format);
    printer.kv("Targets", &image.compatible_targets.join(", "));
    printer.kv("Download size", &format_bytes_iec(image.byte_size));
    printer.kv("Release signature", &image.release_verification);
    printer.kv("Boot payload", &image.boot_verification);
    printer.kv("SHA-256", &image.sha256);
    if !image.store_path.is_empty() {
        printer.kv("Store path", &image.store_path);
        printer.kv("NAR hash", &image.nar_hash);
        printer.kv("NAR size", &format_bytes_iec(image.nar_size));
        if let Some(cache) = image.cache_urls.first() {
            printer.kv("Cache", cache);
        }
    }
    printer.kv("Filename", &image.filename);
}

#[cfg(test)]
mod tests {
    use super::discovery::{ImagePagination, resolve_hub_token};
    use super::download::{
        PartialDownloadIdentity, partial_identity_path, partial_path, prepare_partial_identity,
        read_partial_identity,
    };
    use super::verify::{
        SecureDestination, reject_insecure_bearer, same_origin, validate_download_url,
        validate_filename,
    };
    use super::*;
    use sha2::{Digest as _, Sha256};
    use std::fs;
    #[cfg(unix)]
    use std::os::unix::fs::MetadataExt as _;

    #[test]
    fn image_pagination_collects_every_page() {
        let mut pagination = ImagePagination::default();
        let mut first = SystemImage::default();
        first.filename = "first.raw".into();
        let mut second = SystemImage::default();
        second.filename = "second.qcow2".into();

        assert_eq!(
            pagination.accept(vec![first], "page-2".into()).unwrap(),
            Some("page-2".into())
        );
        assert_eq!(
            pagination.accept(vec![second], String::new()).unwrap(),
            None
        );
        assert_eq!(
            pagination
                .images
                .iter()
                .map(|image| image.filename.as_str())
                .collect::<Vec<_>>(),
            ["first.raw", "second.qcow2"]
        );
    }

    #[test]
    fn image_pagination_rejects_repeated_tokens_and_empty_middle_pages() {
        let mut repeated = ImagePagination::default();
        assert_eq!(
            repeated
                .accept(vec![SystemImage::default()], "again".into())
                .unwrap(),
            Some("again".into())
        );
        assert!(
            repeated
                .accept(vec![SystemImage::default()], "again".into())
                .is_err()
        );

        let mut empty = ImagePagination::default();
        assert!(empty.accept(Vec::new(), "next".into()).is_err());
    }

    #[test]
    fn filename_policy_is_portable_and_header_safe() {
        for filename in [
            "aos-server.qcow2",
            "aos.raw.zst",
            "aos.img.zst",
            "aos.raw.xz",
            "aos.img.xz",
            "aos.qcow2",
            "aos.qcow2.xz",
            "aos.vmdk",
            "aos.vmdk.xz",
            "aos.vhd",
            "aos.vhd.xz",
            "image-info.json",
        ] {
            assert!(validate_filename(filename).is_ok(), "{filename}");
        }
        for filename in [
            "../server.img",
            "server/image.img",
            "server\".img",
            "a..img",
        ] {
            assert!(validate_filename(filename).is_err());
        }
    }

    #[test]
    fn bearer_auth_is_scoped_to_the_hub_origin() {
        let hub = reqwest::Url::parse("https://hub.example/base/").unwrap();
        let proxied = reqwest::Url::parse("https://hub.example/images/object").unwrap();
        let storage = reqwest::Url::parse("https://storage.example/images/object").unwrap();
        assert!(same_origin(&hub, &proxied));
        assert!(!same_origin(&hub, &storage));
        assert!(reject_insecure_bearer("http://hub.example", Some("secret")).is_err());
        assert!(reject_insecure_bearer("http://localhost:8420", Some("secret")).is_err());
        assert!(reject_insecure_bearer("http://127.0.0.1:8420", Some("secret")).is_ok());
        assert!(reject_insecure_bearer("http://[::1]:8420", Some("secret")).is_ok());
        assert!(reject_insecure_bearer("https://hub.example", Some("secret")).is_ok());
    }

    #[test]
    fn download_url_rejects_embedded_credentials_and_fragments() {
        assert!(validate_download_url("https://images.example/object?signature=ok").is_ok());
        assert!(validate_download_url("https://token@images.example/object").is_err());
        assert!(validate_download_url("https://images.example/object#fragment").is_err());
    }

    #[test]
    fn partial_identity_prevents_cross_release_resume() {
        let temp = tempfile::tempdir().unwrap();
        let output = temp.path().join("disk.img");
        let printer = Printer::new(0, true, false);
        let mut first = SystemImage {
            package: "aos".into(),
            release: "1.0.0".into(),
            architecture: "x86_64".into(),
            format: "qcow2".into(),
            byte_size: 1024,
            sha256: "a".repeat(64),
            ..SystemImage::default()
        };
        prepare_partial_identity(&output, &first, false, &printer).unwrap();
        fs::write(partial_path(&output).unwrap(), b"partial").unwrap();

        first.release = "1.0.1".into();
        first.sha256 = "b".repeat(64);
        let error = prepare_partial_identity(&output, &first, false, &printer).unwrap_err();
        assert!(error.to_string().contains("belongs to aos 1.0.0"));

        prepare_partial_identity(&output, &first, true, &printer).unwrap();
        assert_eq!(
            read_partial_identity(&partial_identity_path(&output).unwrap())
                .unwrap()
                .unwrap(),
            PartialDownloadIdentity::from(&first),
        );
    }

    #[test]
    fn partial_identity_rejects_symlinks() {
        let temp = tempfile::tempdir().unwrap();
        let output = temp.path().join("disk.img");
        let identity = partial_identity_path(&output).unwrap();
        let target = temp.path().join("target");
        fs::write(&target, b"{}").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&target, &identity).unwrap();
        #[cfg(windows)]
        std::os::windows::fs::symlink_file(&target, &identity).unwrap();

        assert!(read_partial_identity(&identity).is_err());
    }

    #[cfg(any(target_os = "linux", target_vendor = "apple"))]
    #[test]
    fn atomic_finalize_installs_one_verified_inode_without_overwrite() {
        use std::io::Write as _;

        let temp = tempfile::tempdir().unwrap();
        let output = temp.path().join("disk.img");
        let mut destination = SecureDestination::open(&output, true, None).unwrap();
        destination
            .file
            .as_mut()
            .unwrap()
            .write_all(b"disk")
            .unwrap();
        destination.commit().unwrap();
        assert_eq!(std::fs::read(&output).unwrap(), b"disk");
        assert!(!temp.path().join(".disk.img.aos-part").exists());
        assert_eq!(std::fs::metadata(&output).unwrap().nlink(), 1);
    }

    #[test]
    fn secure_destination_restart_clears_bytes_and_hash_state() {
        use std::io::Write as _;

        let temp = tempfile::tempdir().unwrap();
        let output = temp.path().join("disk.img");
        let mut destination = SecureDestination::open(&output, true, None).unwrap();
        destination
            .file
            .as_mut()
            .unwrap()
            .write_all(b"corrupt prefix")
            .unwrap();
        destination
            .hasher
            .as_mut()
            .unwrap()
            .update(b"corrupt prefix");

        destination.restart().unwrap();

        assert_eq!(destination.existing_len(), 0);
        assert_eq!(destination.current_len().unwrap(), 0);
        assert_eq!(
            destination.final_sha256().unwrap(),
            format!("{:x}", Sha256::digest([]))
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn atomic_finalize_rejects_early_name_replacement() {
        let temp = tempfile::tempdir().unwrap();
        let output = temp.path().join("disk.img");
        let destination = SecureDestination::open(&output, true, None).unwrap();
        let partial = temp.path().join(".disk.img.aos-part");
        let displaced = temp.path().join("displaced");
        std::fs::rename(&partial, &displaced).unwrap();
        std::fs::write(&partial, b"replacement").unwrap();
        assert!(destination.commit().is_err());
        assert!(!output.exists());
        assert_eq!(std::fs::read(&partial).unwrap(), b"replacement");
    }

    #[cfg(any(target_os = "linux", target_vendor = "apple"))]
    #[test]
    fn atomic_finalize_rejects_replacement_after_verified_link() {
        let temp = tempfile::tempdir().unwrap();
        let output = temp.path().join("disk.img");
        let destination = SecureDestination::open(&output, true, None).unwrap();
        let partial = temp.path().join(".disk.img.aos-part");
        let displaced = temp.path().join("displaced");
        assert!(
            destination
                .commit_with_hook(|| {
                    std::fs::rename(&partial, &displaced).unwrap();
                    std::fs::write(&partial, b"replacement").unwrap();
                })
                .is_err()
        );
        assert!(!output.exists());
        assert_eq!(std::fs::read(&partial).unwrap(), b"replacement");
    }

    #[cfg(unix)]
    #[test]
    fn atomic_finalize_rejects_hardlinked_partial() {
        let temp = tempfile::tempdir().unwrap();
        let output = temp.path().join("disk.img");
        let destination = SecureDestination::open(&output, true, None).unwrap();
        std::fs::hard_link(
            temp.path().join(".disk.img.aos-part"),
            temp.path().join("alias"),
        )
        .unwrap();
        assert!(destination.commit().is_err());
        assert!(!output.exists());
    }

    #[test]
    fn resolve_hub_token_prefers_non_empty_explicit_then_hub_then_legacy() {
        assert_eq!(
            resolve_hub_token(Some("cli-tok"), Some("hub-tok"), Some("legacy-tok")),
            Some("cli-tok".to_string())
        );
        assert_eq!(
            resolve_hub_token(Some(""), Some("hub-tok"), Some("legacy-tok")),
            Some("hub-tok".to_string())
        );
        assert_eq!(
            resolve_hub_token(None, Some(""), Some("legacy-tok")),
            Some("legacy-tok".to_string())
        );
        assert_eq!(resolve_hub_token(Some(""), Some(""), Some("")), None);
    }

    #[test]
    fn image_cli_accepts_token_without_hub_and_documents_env_precedence() {
        use clap::{CommandFactory as _, Parser as _};

        let parsed = crate::cli::Cli::try_parse_from([
            "aos",
            "image",
            "list",
            "--registry",
            "core",
            "--token",
            "explicit-tok",
        ])
        .expect("--token must not require --hub");
        let crate::cli::Commands::Image { command } = parsed.command else {
            panic!("expected image command");
        };
        let ImageCommand::List(list) = *command else {
            panic!("expected image list command");
        };
        assert_eq!(list.selection.hub, None);
        assert_eq!(list.selection.token.as_deref(), Some("explicit-tok"));

        let mut cmd = crate::cli::Cli::command();
        let image_cmd = cmd
            .find_subcommand_mut("image")
            .expect("image subcommand exists");
        let list_cmd = image_cmd
            .find_subcommand_mut("list")
            .expect("image list subcommand exists");
        let help = list_cmd.render_long_help().to_string();
        assert!(
            help.contains("AOS_HUB_TOKEN"),
            "help missing AOS_HUB_TOKEN: {help}"
        );
        assert!(help.contains("AOS_TOKEN"), "help missing AOS_TOKEN: {help}");
    }

    #[tokio::test]
    async fn resolve_hub_access_handles_local_active_profile_and_insecure_http_safely() {
        use std::ffi::OsString;

        static PROFILE_ENV_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

        struct EnvGuard {
            key: &'static str,
            prev: Option<OsString>,
        }
        impl EnvGuard {
            fn set(key: &'static str, value: &OsStr) -> Self {
                let prev = std::env::var_os(key);
                // SAFETY: serialized via `PROFILE_ENV_LOCK` for tests touching `AOS_CONFIG_HOME`.
                unsafe { std::env::set_var(key, value) };
                Self { key, prev }
            }
            fn remove(key: &'static str) -> Self {
                let prev = std::env::var_os(key);
                // SAFETY: serialized via `PROFILE_ENV_LOCK` for tests touching auth env vars.
                unsafe { std::env::remove_var(key) };
                Self { key, prev }
            }
        }
        impl Drop for EnvGuard {
            fn drop(&mut self) {
                // SAFETY: paired with `EnvGuard::{set, remove}` under `PROFILE_ENV_LOCK`.
                unsafe {
                    match self.prev.take() {
                        Some(v) => std::env::set_var(self.key, v),
                        None => std::env::remove_var(self.key),
                    }
                }
            }
        }

        let _lock = PROFILE_ENV_LOCK.lock().await;
        let config_dir = tempfile::tempdir().unwrap();
        let _cfg_guard = EnvGuard::set("AOS_CONFIG_HOME", config_dir.path().as_os_str());
        let _hub_tok_guard = EnvGuard::remove("AOS_HUB_TOKEN");
        let _tok_guard = EnvGuard::remove("AOS_TOKEN");

        let base_selection = ImageSelectionArgs {
            hub: None,
            token: None,
            registry: "acme/main".into(),
            system: false,
            package: None,
            release: None,
            channel: None,
            architecture: None,
            format: None,
            target: None,
        };

        // Both --hub and --token omitted => local APM registry mode (Ok(None)).
        assert_eq!(
            discovery::resolve_hub_access(&base_selection)
                .await
                .unwrap(),
            None
        );

        // Seed a stored profile store with:
        // 1. An active HTTPS profile
        // 2. An expired non-loopback HTTP profile (which MUST NOT trigger a plaintext refresh!)
        let profiles_json = serde_json::json!({
            "schema_version": "aos.hub.profiles/v1",
            "active_origin": "https://active.hub.example",
            "profiles": {
                "https://active.hub.example": {
                    "access_token": "stored-https-access",
                    "access_expires_at": i64::MAX / 2,
                    "refresh_token": "stored-https-refresh",
                    "refresh_expires_at": i64::MAX / 2
                },
                "http://insecure.hub.example": {
                    "access_token": "expired-insecure-access",
                    "access_expires_at": 1,
                    "refresh_token": "must-never-refresh-over-http",
                    "refresh_expires_at": i64::MAX / 2
                }
            }
        });
        let profiles_path = config_dir.path().join("hub-profiles.json");
        fs::write(&profiles_path, serde_json::to_vec(&profiles_json).unwrap()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&profiles_path, fs::Permissions::from_mode(0o600)).unwrap();
        }

        // --token without --hub resolves against the active stored Hub profile origin.
        let token_only = ImageSelectionArgs {
            hub: None,
            token: Some("explicit-bearer".into()),
            ..base_selection.clone()
        };
        assert_eq!(
            discovery::resolve_hub_access(&token_only).await.unwrap(),
            Some(discovery::ResolvedHubAccess {
                origin: "https://active.hub.example".into(),
                token: Some("explicit-bearer".into()),
            })
        );

        // --hub matching a stored HTTPS profile uses the stored profile token.
        let https_profile = ImageSelectionArgs {
            hub: Some("https://active.hub.example".into()),
            token: None,
            ..base_selection.clone()
        };
        assert_eq!(
            discovery::resolve_hub_access(&https_profile).await.unwrap(),
            Some(discovery::ResolvedHubAccess {
                origin: "https://active.hub.example".into(),
                token: Some("stored-https-access".into()),
            })
        );

        // Non-loopback http:// Hub URL with no explicit token does NOT refresh or
        // send the stored profile's refresh_token over plaintext HTTP; it stays anonymous.
        let insecure_http = ImageSelectionArgs {
            hub: Some("http://insecure.hub.example".into()),
            token: None,
            ..base_selection.clone()
        };
        assert_eq!(
            discovery::resolve_hub_access(&insecure_http).await.unwrap(),
            Some(discovery::ResolvedHubAccess {
                origin: "http://insecure.hub.example".into(),
                token: None,
            })
        );

        // Non-loopback http:// Hub URL with an explicit token fails closed.
        let insecure_with_token = ImageSelectionArgs {
            hub: Some("http://insecure.hub.example".into()),
            token: Some("explicit-bearer".into()),
            ..base_selection
        };
        assert!(
            discovery::resolve_hub_access(&insecure_with_token)
                .await
                .is_err()
        );
    }
}
