//! The `aos-hub` binary: local-first registry hub server.
//!
//! Local-first operation is a hard requirement: this binary, a
//! SQLite database, and local bindings form a complete hub. Ordinary
//! organization, registry, cache, binding, and delivery administration uses
//! the typed `aos hub` API; this process binary owns serving, indexing,
//! deployment and recovery only. A one-machine serving loop is:
//!
//! ```text
//! # Configure the organization, registry, bindings, and placements with `aos hub`.
//! aos-hub --root ~/hub serve --listen 127.0.0.1:8420
//! # apr release …                                 (publish)
//! # apm: url = "http://127.0.0.1:8420/demo/packages/" (consume)
//! ```
//!
//! `serve --dev` boots zero-config with a root under the current
//! directory and a periodic background re-index.

use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::Parser;

use aos_hub_native::db::Database;

mod database_input;
mod indexing;
mod logging;
mod mirror_live_install;
mod password_input;
mod serve_helpers;
mod signing_input;
mod snapshot_input;

use password_input::read_password;
mod cli_args;
mod serve_cmd;
mod worker_cmd;

use cli_args::{Cli, Command, HybridConfigArgs, SchemaCommand, WorkerCommand};
use serve_cmd::{index_all, inventory_collector_identities};

#[tokio::main]
async fn main() -> Result<()> {
    logging::init();
    let mut cli = Cli::parse();
    if let Command::Snapshot(snapshot) = &cli.command {
        snapshot_input::validate_runtime_inputs(
            cli.root.as_deref(),
            cli.database_url.as_deref(),
            cli.database_url_file.as_deref(),
            &cli.target,
        )?;
        return snapshot_input::run(snapshot).await;
    }
    if let Some(path) = cli.database_url_file.as_ref() {
        anyhow::ensure!(
            cli.database_url.is_none(),
            "configure either HUB_DATABASE_URL or HUB_DATABASE_URL_FILE"
        );
        cli.database_url = Some(database_input::read_database_url_file(path)?);
    }

    match cli.command {
        Command::Snapshot(_) => anyhow::bail!("snapshot dispatch failed"),
        Command::AuthorityControlSync {
            authority_id,
            guard_namespace_id,
            executor_identity,
            worker_url,
            deployment_id,
            storage_work_key_file,
            issuer_url,
            issuer_installation_file,
            issuer_publisher_key_file,
            issuer_key_id,
            issuer_public_key_file,
            issuer_clock_uncertainty_secs,
        } => {
            let authority =
                aos_hub_db::storage_authority::PhysicalStorageAuthorityId::parse(&authority_id)?;
            let db = open_db(&cli.root, &cli.target, cli.database_url.as_deref()).await?;
            let key = aos_hub_native::auth::seal::read_secret_file(&storage_work_key_file)?;
            let client = aos_hub_native::storage_work::RemoteStorageWorkClient::new(
                &worker_url,
                deployment_id,
                &key,
            )?;
            let result = if let Some(endpoint) = issuer_url {
                let installation_file = issuer_installation_file
                    .context("issuer installation file is required when --issuer-url is set")?;
                let publisher_key_file = issuer_publisher_key_file
                    .context("issuer publisher key file is required when --issuer-url is set")?;
                let key_id =
                    issuer_key_id.context("issuer key ID is required when --issuer-url is set")?;
                let public_key_file = issuer_public_key_file
                    .context("issuer public key file is required when --issuer-url is set")?;
                let issuer =
                    aos_hub_native::storage_work::StorageAuthorityIssuerTarget::from_files(
                        endpoint,
                        &installation_file,
                        &publisher_key_file,
                        key_id,
                        &public_key_file,
                        issuer_clock_uncertainty_secs,
                    )?;
                client
                    .synchronize_storage_authority_with_issuer(
                        &db,
                        &authority,
                        &guard_namespace_id,
                        &executor_identity,
                        &issuer,
                    )
                    .await?
            } else {
                client
                    .synchronize_storage_authority(
                        &db,
                        &authority,
                        &guard_namespace_id,
                        &executor_identity,
                    )
                    .await?
            };
            println!("{}", serde_json::to_string(&result)?);
        }
        Command::Serve(args) => {
            serve_cmd::run_serve(cli.root, cli.database_url, *args).await?;
        }
        Command::ReSeal {
            old_key_file,
            new_key_file,
            force,
        } => {
            let db = open_db(&cli.root, &cli.target, cli.database_url.as_deref()).await?;
            let encrypt_sealer = match new_key_file {
                Some(path) => aos_hub_native::auth::seal::sealer_from_file(&path)?,
                None => {
                    let root = match &cli.root {
                        Some(root) => root.clone(),
                        None if std::env::var_os("AOS_HUB_SECRET_KEY_FILE").is_some() => {
                            PathBuf::from(".")
                        }
                        None => anyhow::bail!(
                            "re-seal requires --new-key-file, AOS_HUB_SECRET_KEY_FILE, or --root"
                        ),
                    };
                    aos_hub_native::auth::seal::instance_sealer(&root)?
                }
            };
            let decrypt_sealer = match old_key_file {
                Some(path) => Some(aos_hub_native::auth::seal::sealer_from_file(&path)?),
                None => None,
            };
            let report = aos_hub_native::auth::seal::reseal_database_secrets(
                &db,
                decrypt_sealer.as_deref().unwrap_or(encrypt_sealer.as_ref()),
                encrypt_sealer.as_ref(),
                force,
            )
            .await?;
            println!(
                "re-seal complete: rotated={}, already_current={}, skipped_concurrent={}",
                report.rotated, report.already_current, report.skipped_concurrent
            );
        }
        Command::Index(arguments) => {
            indexing::run(
                arguments,
                &cli.root,
                &cli.target,
                cli.database_url.as_deref(),
            )
            .await?;
        }
        Command::Init {
            root_email,
            root_password,
            root_password_stdin,
            root_password_file,
        } => {
            validate_init_database_target(
                cli.root.as_deref(),
                cli.database_url.as_deref(),
                std::env::var("HUB_TOPOLOGY").ok().as_deref(),
            )?;
            // `open_db` opens and migrates the local database. Worker HubDb
            // bootstrap is handled by the Worker command family.
            let db = open_db(&cli.root, &cli.target, cli.database_url.as_deref()).await?;
            let database = if cli.database_url.is_some() {
                "configured native database"
            } else {
                "local SQLite database"
            };
            println!("schema migrated ({database})");
            if let Some(email) = root_email {
                let plaintext = read_password(
                    root_password,
                    root_password_stdin,
                    root_password_file.as_deref(),
                )?;
                let (email, id) = ensure_root(&db, &email, &plaintext).await?;
                println!("root admin '{email}' ready (user id {id})");
            }
        }
        Command::ResetRoot {
            email,
            password,
            password_stdin,
            password_file,
        } => {
            let db = open_db(&cli.root, &cli.target, cli.database_url.as_deref()).await?;
            let plaintext = read_password(password, password_stdin, password_file.as_deref())?;
            let (email, id) = ensure_root(&db, &email, &plaintext).await?;
            println!("reset root password for '{email}' (user id {id})");
        }
        Command::Schema { command } => match command {
            SchemaCommand::Dump => {
                let stmts = aos_hub_native::db::migration_statements();
                println!("{}", serde_json::to_string_pretty(&stmts)?);
            }
        },
        Command::Worker { command } => {
            worker_cmd::run_worker_command(&cli.root, command).await?;
        }
    }
    Ok(())
}

/// Creates-or-updates the root admin's password, running the exact `Database`
/// user/password path the native `user set-password` uses (so it works
/// identically over any `--target` backend).
///
/// Returns the normalised email and the user id.
///
/// # Errors
///
/// Returns an error if the password is empty, or any database step fails.
async fn ensure_root(db: &Database, email: &str, plaintext: &str) -> Result<(String, i64)> {
    let email = email.trim().to_lowercase();
    if plaintext.is_empty() {
        anyhow::bail!("password must not be empty");
    }
    let user_id = db.find_or_create_user(&email).await?;
    let hash = aos_hub_native::auth::password::hash_password(plaintext)?;
    db.set_user_password(user_id, &hash).await?;
    // Grant the root admin `Owner` at the canonical instance scope so it is a
    // true instance administrator: `Role::Owner` carries `Permission::IamAdmin`
    // at root, which authorizes creating organizations and administering the
    // whole instance. Without this the bootstrapped account can log in but, under
    // the default invite-only signup policy, cannot create an org or do anything.
    db.grant_membership(
        "user",
        user_id,
        aos_hub_native::domain::Scope::root().as_str(),
        aos_hub_native::domain::Role::Owner.as_str(),
    )
    .await?;
    Ok((email, user_id))
}

fn validate_init_database_target(
    root: Option<&std::path::Path>,
    database_url: Option<&str>,
    topology_env: Option<&str>,
) -> Result<()> {
    if database_url.is_some() {
        return Ok(());
    }
    if topology_env.is_some_and(|value| value.trim().eq_ignore_ascii_case("hybrid")) {
        anyhow::bail!(
            "aos-hub init requires HUB_DATABASE_URL or HUB_DATABASE_URL_FILE when HUB_TOPOLOGY=hybrid; refusing to initialize a local SQLite database"
        );
    }
    let Some(root) = root else {
        anyhow::bail!(
            "aos-hub init requires HUB_DATABASE_URL / HUB_DATABASE_URL_FILE, or an explicit --root / HUB_ROOT for local SQLite"
        );
    };
    if root == std::path::Path::new("/tmp/aos-hub") {
        anyhow::bail!(
            "refusing to initialize an ephemeral SQLite database under /tmp/aos-hub; configure HUB_DATABASE_URL / HUB_DATABASE_URL_FILE or specify a persistent --root"
        );
    }
    Ok(())
}

fn now_secs() -> i64 {
    aos_hub_model::clock::now_unix_secs()
}

/// Generates a unique per-instance `(collector_id, idempotency_prefix)` pair

fn resolve_root(root: Option<PathBuf>, dev: bool) -> Result<PathBuf> {
    let root = match root {
        Some(root) => root,
        None if dev => PathBuf::from(".aos-hub"),
        None => anyhow::bail!("--root is required (or use `serve --dev`)"),
    };
    std::fs::create_dir_all(&root)
        .with_context(|| format!("creating hub root {}", root.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

        let metadata = std::fs::symlink_metadata(&root)
            .with_context(|| format!("inspecting hub root {}", root.display()))?;
        anyhow::ensure!(
            metadata.file_type().is_dir() && !metadata.file_type().is_symlink(),
            "hub root must be a directory, not a link"
        );
        anyhow::ensure!(
            metadata.uid() == rustix::process::geteuid().as_raw(),
            "hub root must be owned by the effective user"
        );
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700))
            .with_context(|| format!("securing hub root {}", root.display()))?;
    }
    Ok(root)
}

/// Opens the configured native database for the closed `local` target.
///
/// # Errors
///
/// Returns an error for an unknown target, unsupported database URL, or failed
/// connection or migration.
async fn open_db(
    root: &Option<PathBuf>,
    target: &str,
    database_url: Option<&str>,
) -> Result<Database> {
    if target == "local" {
        if let Some(database_url) = database_url {
            return Database::connect(database_url).await;
        }
        let root = resolve_root(root.clone(), false)?;
        return Database::open(&root.join("hub.db")).await;
    }
    // The Cloudflare hub's system of record is HubDb Durable Object SQLite,
    // administered through Worker endpoints rather than opened by this CLI.
    // `open_db` therefore serves only the local native-hub database.
    anyhow::bail!(
        "unknown --target '{target}' (expected: local). Use `aos-hub worker …` \
         (bootstrap-root / deploy) or the Worker API for a Cloudflare deployment."
    )
}

#[cfg(test)]
mod production_vm_coverage {
    use std::fs;
    use std::path::Path;

    use clap::{Command as ClapCommand, CommandFactory as _, Parser as _};

    use super::{Cli, Command, WorkerCommand};

    fn mirror_activation_arguments() -> Vec<&'static str> {
        vec![
            "aos-hub",
            "worker",
            "activate-hybrid-mirror",
            "--name",
            "storage-executor",
            "--bucket",
            "registry-private",
            "--deployment-id",
            "deployment-1",
            "--external-url",
            "https://hub.example.test",
            "--native-origin-url",
            "https://native.example.test",
            "--direct-upload-guard-key-file",
            "guard.key",
            "--mirror-acceptance-file",
            "reviewed-mirror.json",
            "--mirror-qualification-public-key-file",
            "reviewer.pub",
            "--mirror-acceptance-namespace-id",
            "mirror-review-registry",
        ]
    }

    #[test]
    fn mirror_activation_selects_reviewed_files_and_optional_pack_purpose() {
        let mut arguments = mirror_activation_arguments();
        arguments.extend(["--mirror-pack-acceptance-file", "reviewed-pack.json"]);

        let parsed = Cli::try_parse_from(arguments).unwrap();
        let Command::Worker {
            command: WorkerCommand::ActivateHybridMirror(args),
        } = parsed.command
        else {
            panic!("expected explicit mirror activation");
        };
        assert_eq!(
            args.mirror_acceptance_file,
            Path::new("reviewed-mirror.json")
        );
        assert_eq!(
            args.mirror_pack_acceptance_file.as_deref(),
            Some(Path::new("reviewed-pack.json"))
        );
        assert_eq!(args.direct_upload_guard_key_file, Path::new("guard.key"));
    }

    #[test]
    fn mirror_trust_selection_requires_both_public_key_and_namespace() {
        let mut arguments = mirror_activation_arguments();
        arguments.truncate(arguments.len() - 2);
        assert!(Cli::try_parse_from(arguments).is_err());
    }

    fn parsed_container_capabilities(arguments: &[&str]) -> [bool; 5] {
        match Cli::try_parse_from(arguments).unwrap().command {
            Command::Serve(serve) => [
                serve.oci_pull_enabled,
                serve.oci_push_enabled,
                serve.oci_verified_publication_enabled,
                serve.oci_administration_enabled,
                serve.oci_gc_enabled,
            ],
            Command::Worker {
                command: WorkerCommand::Install(arguments) | WorkerCommand::Deploy(arguments),
            } => [
                arguments.oci_pull_enabled,
                arguments.oci_push_enabled,
                arguments.oci_verified_publication_enabled,
                arguments.oci_administration_enabled,
                arguments.oci_gc_enabled,
            ],
            _ => panic!("expected a native or Worker deployment command"),
        }
    }

    #[test]
    fn hybrid_upload_mode_requires_an_explicit_supported_selection() {
        use aos_hub_db::hybrid_upload::HybridUploadMode;

        for (arguments, expected) in [
            (vec!["aos-hub", "serve"], None),
            (
                vec!["aos-hub", "serve", "--hybrid-upload-mode", "worker_proxy"],
                Some(HybridUploadMode::WorkerProxy),
            ),
            (
                vec!["aos-hub", "serve", "--hybrid-upload-mode", "direct"],
                Some(HybridUploadMode::Direct),
            ),
        ] {
            let Command::Serve(serve) = Cli::try_parse_from(arguments).unwrap().command else {
                panic!("expected serve command");
            };
            assert_eq!(serve.hybrid_upload_mode, expected);
        }

        assert!(
            Cli::try_parse_from(["aos-hub", "serve", "--hybrid-upload-mode", "fallback"]).is_err()
        );
    }

    #[test]
    fn native_and_worker_oci_defaults_support_independent_explicit_opt_outs() {
        for prefix in [
            vec!["aos-hub", "serve"],
            vec!["aos-hub", "worker", "install"],
            vec!["aos-hub", "worker", "deploy"],
        ] {
            assert_eq!(parsed_container_capabilities(&prefix), [true; 5]);

            let mut explicit_enable = prefix.clone();
            explicit_enable.push("--oci-pull-enabled");
            assert_eq!(parsed_container_capabilities(&explicit_enable), [true; 5]);

            for (index, flag) in [
                "--oci-pull-enabled=false",
                "--oci-push-enabled=false",
                "--oci-verified-publication-enabled=false",
                "--oci-administration-enabled=false",
                "--oci-gc-enabled=false",
            ]
            .into_iter()
            .enumerate()
            {
                let mut arguments = prefix.clone();
                arguments.push(flag);
                let mut expected = [true; 5];
                expected[index] = false;

                assert_eq!(parsed_container_capabilities(&arguments), expected);
            }
        }
    }

    #[test]
    fn parses_closed_worker_recovery_commands() {
        let backup = Cli::try_parse_from([
            "aos-hub",
            "worker",
            "backup-bookmark",
            "--url",
            "https://aos.andyl.org",
            "--timestamp-ms",
            "1788541200000",
        ])
        .expect("backup command must parse");
        let Command::Worker {
            command: WorkerCommand::BackupBookmark(backup),
        } = backup.command
        else {
            panic!("expected backup-bookmark command");
        };
        assert_eq!(backup.timestamp_ms, Some(1_788_541_200_000));

        let restore = Cli::try_parse_from([
            "aos-hub",
            "worker",
            "restore-bookmark",
            "--url",
            "https://aos.andyl.org",
            "--bookmark",
            "0000007b-0000b26e",
            "--confirm-database-instance",
            "hub-v2",
            "--confirm-deployment-id",
            "deployment-1",
        ])
        .expect("restore command must parse");
        let Command::Worker {
            command: WorkerCommand::RestoreBookmark(restore),
        } = restore.command
        else {
            panic!("expected restore-bookmark command");
        };
        assert_eq!(restore.confirm_database_instance, "hub-v2");
        assert_eq!(restore.confirm_deployment_id, "deployment-1");

        assert!(Cli::try_parse_from([
            "aos-hub",
            "worker",
            "restore-bookmark",
            "--url",
            "https://aos.andyl.org",
            "--bookmark",
            "0000007b-0000b26e",
        ])
        .is_err());
    }

    fn collect_native_leaves(
        command: &ClapCommand,
        prefix: &mut Vec<String>,
        leaves: &mut Vec<String>,
    ) {
        let visible = command
            .get_subcommands()
            .filter(|subcommand| {
                !subcommand.is_hide_set()
                    && !(prefix.is_empty() && subcommand.get_name() == "worker")
            })
            .collect::<Vec<_>>();
        if visible.is_empty() {
            leaves.push(prefix.join(" "));
            return;
        }

        for subcommand in visible {
            prefix.push(subcommand.get_name().to_string());
            collect_native_leaves(subcommand, prefix, leaves);
            prefix.pop();
        }
    }

    enum NativeCommandQualification {
        NativeOperationsVm,
        OfflineSnapshotCustody {
            dispatch_arm: &'static str,
            operation: &'static str,
            fixture: &'static str,
        },
        OfflineSealRotation {
            dispatch_arm: &'static str,
            operation: &'static str,
            fixture: &'static str,
        },
    }

    fn command_qualification(leaf: &str) -> NativeCommandQualification {
        match leaf {
            "re-seal" => NativeCommandQualification::OfflineSealRotation {
                dispatch_arm: "Command::ReSeal",
                operation: "reseal_database_secrets",
                fixture: "async fn reseal_rotates_legacy_and_old_key_rows_without_touching_current()",
            },
            "snapshot capture-sqlite" => NativeCommandQualification::OfflineSnapshotCustody {
                dispatch_arm: "SnapshotCommand::CaptureSqlite",
                operation: "workflow::capture",
                fixture: "async fn actual_capture_publishes_private_files_and_verifies_without_source_mutation()",
            },
            "snapshot capture-postgres" => NativeCommandQualification::OfflineSnapshotCustody {
                dispatch_arm: "SnapshotCommand::CapturePostgres",
                operation: "workflow::capture_postgres",
                fixture: "async fn actual_postgres_capture_and_private_sqlite_readback_preserve_originals()",
            },
            "snapshot derive-object-requirements" => {
                NativeCommandQualification::OfflineSnapshotCustody {
                    dispatch_arm: "SnapshotCommand::DeriveObjectRequirements",
                    operation: "inventory::derive_object_requirements",
                    fixture: "async fn actual_sqlite_capture_projects_private_requirements_and_refuses_mismatch()",
                }
            }
            "snapshot verify-object-requirements" => {
                NativeCommandQualification::OfflineSnapshotCustody {
                    dispatch_arm: "SnapshotCommand::VerifyObjectRequirements",
                    operation: "inventory::verify_object_requirements",
                    fixture: "async fn actual_sqlite_capture_projects_private_requirements_and_refuses_mismatch()",
                }
            }
            "snapshot verify-capture" => NativeCommandQualification::OfflineSnapshotCustody {
                dispatch_arm: "SnapshotCommand::VerifyCapture",
                operation: "workflow::verify",
                fixture: "async fn actual_capture_publishes_private_files_and_verifies_without_source_mutation()",
            },
            "snapshot restore-sqlite" => NativeCommandQualification::OfflineSnapshotCustody {
                dispatch_arm: "SnapshotCommand::RestoreSqlite",
                operation: "restore_sqlite",
                fixture: "async fn capture_verify_and_restore_sqlite_roundtrip_preserves_data_and_refuses_overwrite()",
            },
            "snapshot restore-postgres" => NativeCommandQualification::OfflineSnapshotCustody {
                dispatch_arm: "SnapshotCommand::RestorePostgres",
                operation: "restore_postgres",
                fixture: "async fn capture_verify_and_restore_sqlite_roundtrip_preserves_data_and_refuses_overwrite()",
            },
            "snapshot backup-sqlite" => NativeCommandQualification::OfflineSnapshotCustody {
                dispatch_arm: "SnapshotCommand::BackupSqlite",
                operation: "backup_sqlite_online",
                fixture: "async fn online_vacuum_into_produces_snapshot_readable_backup_and_refuses_overwrite()",
            },
            _ => NativeCommandQualification::NativeOperationsVm,
        }
    }

    #[test]
    fn every_native_command_leaf_has_executable_qualification_ownership() {
        let mut leaves = Vec::new();
        collect_native_leaves(&Cli::command(), &mut Vec::new(), &mut leaves);
        leaves.sort();

        let repository = Path::new(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .find(|candidate| candidate.join("crates/Cargo.toml").is_file())
            .expect("native operation coverage requires the AOS source workspace");
        let source = fs::read_to_string(repository.join("tests/vm/_hub-native-operations.sh"))
            .expect("native Hub operation test script must be readable")
            .lines()
            .filter(|line| !line.trim_start().starts_with('#'))
            .collect::<Vec<_>>()
            .join(" ")
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        let snapshot_dispatch =
            fs::read_to_string(repository.join("crates/hub/aos-hub-native/src/snapshot_input.rs"))
                .expect("offline snapshot command dispatch must be readable");
        let snapshot_qualification =
            fs::read_to_string(repository.join("crates/hub/aos-hub-native/src/snapshot/tests.rs"))
                .expect("offline snapshot custody qualification must be readable");
        let snapshot_qualification = format!(
            "{}\n{}\n{}\n{}",
            snapshot_qualification,
            fs::read_to_string(
                repository.join("crates/hub/aos-hub-native/src/snapshot/inventory/tests.rs")
            )
            .expect("object requirements qualification must be readable"),
            fs::read_to_string(
                repository.join("crates/hub/aos-hub-native/src/snapshot/restore.rs")
            )
            .expect("snapshot restore qualification must be readable"),
            fs::read_to_string(
                repository.join("crates/hub/aos-hub-db/src/backend/sqlite_snapshot.rs")
            )
            .expect("sqlite backup qualification must be readable")
        );
        let main_source =
            fs::read_to_string(repository.join("crates/hub/aos-hub-native/src/main.rs"))
                .expect("main.rs must be readable");
        let seal_source =
            fs::read_to_string(repository.join("crates/hub/aos-hub-native/src/auth/seal.rs"))
                .expect("seal.rs must be readable");
        let missing = leaves
            .into_iter()
            .filter(|leaf| match command_qualification(leaf) {
                NativeCommandQualification::NativeOperationsVm => !source.contains(leaf),
                NativeCommandQualification::OfflineSnapshotCustody {
                    dispatch_arm,
                    operation,
                    fixture,
                } => {
                    // These commands run before Hub initialization. Their real
                    // encrypted capture/readback and custody qualification has
                    // its own executable fixture rather than a running server.
                    !snapshot_dispatch.contains(dispatch_arm)
                        || !snapshot_dispatch.contains(operation)
                        || !snapshot_qualification.contains(fixture)
                        || !snapshot_qualification.contains(operation)
                }
                NativeCommandQualification::OfflineSealRotation {
                    dispatch_arm,
                    operation,
                    fixture,
                } => {
                    !main_source.contains(dispatch_arm)
                        || !main_source.contains(operation)
                        || !seal_source.contains(fixture)
                        || !seal_source.contains(operation)
                }
            })
            .collect::<Vec<_>>();

        assert!(
            missing.is_empty(),
            "native aos-hub commands without executable qualification ownership:\n{}",
            missing.join("\n")
        );
    }

    #[test]
    fn inventory_collector_identities_are_unique_per_instance() {
        let (native_a, seed_a) = super::inventory_collector_identities(false);
        let (native_b, seed_b) = super::inventory_collector_identities(false);
        assert!(native_a.starts_with("native-oci-inventory-"));
        assert!(seed_a.starts_with("native-inventory-"));
        assert_ne!(native_a, native_b);
        assert_ne!(seed_a, seed_b);

        let (hybrid_a, hybrid_seed_a) = super::inventory_collector_identities(true);
        let (hybrid_b, hybrid_seed_b) = super::inventory_collector_identities(true);
        assert!(hybrid_a.starts_with("hybrid-oci-inventory-"));
        assert!(hybrid_seed_a.starts_with("hybrid-inventory-"));
        assert_ne!(hybrid_a, hybrid_b);
        assert_ne!(hybrid_seed_a, hybrid_seed_b);
    }

    #[test]
    fn init_guards_against_silent_ephemeral_sqlite_fallback() {
        // Explicit database URL is always allowed.
        assert!(
            super::validate_init_database_target(
                None,
                Some("postgres://hub@db.internal/aos"),
                Some("hybrid"),
            )
            .is_ok()
        );
        // Hybrid mode without database URL must fail closed even with --root.
        assert!(
            super::validate_init_database_target(
                Some(Path::new("/state")),
                None,
                Some("hybrid"),
            )
            .is_err()
        );
        // Ephemeral /tmp/aos-hub without database URL must fail closed.
        assert!(
            super::validate_init_database_target(
                Some(Path::new("/tmp/aos-hub")),
                None,
                None,
            )
            .is_err()
        );
        // Missing both database URL and --root fails closed.
        assert!(super::validate_init_database_target(None, None, None).is_err());
        // Persistent native --root is allowed for local SQLite init.
        assert!(
            super::validate_init_database_target(Some(Path::new("/var/lib/aos-hub")), None, None)
                .is_ok()
        );
    }
}
