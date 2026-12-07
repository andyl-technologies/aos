//! Multicall command dispatcher for storage activation providers and helpers.
//!
//! All nine storage activation entry points share a single statically linked
//! binary (`aos-storage-activation`). Each installed command path invokes this
//! binary with its own `argv[0]` basename (either via a direct binary name or
//! a symlink), or explicitly via `aos-storage-activation <command> ...` /
//! `aos-storage-activation --subcommand <command> ...`. Unknown invocation
//! names fail closed without executing any provider handler.

#![forbid(unsafe_code)]

use std::ffi::OsString;
use std::io::{self, Read, Write};
use std::path::Path;

use anyhow::{Context as _, Result, bail};
use aos_activation::provider::{ProviderLimits, execute_stdio_provider};
use aos_module_format::ABILITY_LIMITS_V1;

use crate::{
    boot_transaction_storage, native_cryptsetup, native_provisioning_marker,
    native_storage_format, native_storage_provisioning, native_zfs_dataset, native_zfs_pool,
    zfs_maintenance, zfs_memory,
};

/// Canonical basename of the consolidated storage activation binary.
pub const MULTICALL_BINARY_NAME: &str = "aos-storage-activation";

const MAX_MARKER_RESULT_BYTES: usize = 1024 * 1024;

/// Supported entry points bundled into the storage activation multicall binary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StorageCommand {
    /// Checked ESP-backed boot stage transaction-storage provider.
    BootTransactionStorageProvider,
    /// Encrypted block-device mapping provider.
    CryptsetupProvider,
    /// Explicit swap formatting provider.
    StorageFormatProvider,
    /// Durable GPT provisioning marker observer.
    StorageProvisioningMarkerObserver,
    /// One-time disk provisioning provider.
    StorageProvisioningProvider,
    /// OpenZFS storage-dataset resource provider.
    ZfsDatasetProvider,
    /// Package-owned OpenZFS maintenance runner.
    ZfsMaintenance,
    /// Package-owned OpenZFS memory policy runner.
    ZfsMemoryPolicy,
    /// OpenZFS storage-pool resource provider.
    ZfsPoolProvider,
}

impl StorageCommand {
    /// All nine command names supported by the multicall binary.
    pub const ALL: [Self; 9] = [
        Self::BootTransactionStorageProvider,
        Self::CryptsetupProvider,
        Self::StorageFormatProvider,
        Self::StorageProvisioningMarkerObserver,
        Self::StorageProvisioningProvider,
        Self::ZfsDatasetProvider,
        Self::ZfsMaintenance,
        Self::ZfsMemoryPolicy,
        Self::ZfsPoolProvider,
    ];

    /// Returns the canonical executable name for this command.
    #[must_use]
    pub const fn command_name(self) -> &'static str {
        match self {
            Self::BootTransactionStorageProvider => "aos-boot-transaction-storage-provider",
            Self::CryptsetupProvider => "aos-cryptsetup-provider",
            Self::StorageFormatProvider => "aos-storage-format-provider",
            Self::StorageProvisioningMarkerObserver => "aos-storage-provisioning-marker-observer",
            Self::StorageProvisioningProvider => "aos-storage-provisioning-provider",
            Self::ZfsDatasetProvider => "aos-zfs-dataset-provider",
            Self::ZfsMaintenance => "aos-zfs-maintenance",
            Self::ZfsMemoryPolicy => "aos-zfs-memory-policy",
            Self::ZfsPoolProvider => "aos-zfs-pool-provider",
        }
    }

    /// Parses a command basename into a [`StorageCommand`], returning `None`
    /// for unrecognized names.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "aos-boot-transaction-storage-provider" => Some(Self::BootTransactionStorageProvider),
            "aos-cryptsetup-provider" => Some(Self::CryptsetupProvider),
            "aos-storage-format-provider" => Some(Self::StorageFormatProvider),
            "aos-storage-provisioning-marker-observer" => {
                Some(Self::StorageProvisioningMarkerObserver)
            }
            "aos-storage-provisioning-provider" => Some(Self::StorageProvisioningProvider),
            "aos-zfs-dataset-provider" => Some(Self::ZfsDatasetProvider),
            "aos-zfs-maintenance" => Some(Self::ZfsMaintenance),
            "aos-zfs-memory-policy" => Some(Self::ZfsMemoryPolicy),
            "aos-zfs-pool-provider" => Some(Self::ZfsPoolProvider),
            _ => None,
        }
    }
}

/// Resolves the target [`StorageCommand`] and remaining CLI arguments from a
/// full `argv` slice (including `argv[0]`).
///
/// Direct invocation via any of the nine command basenames (bare or full path)
/// forwards `&argv[1..]`. Direct invocation as `aos-storage-activation` accepts
/// either `<command> ...`, `--subcommand <command> ...`, or
/// `--subcommand=<command> ...`.
///
/// # Errors
///
/// Returns an error if `argv` is empty, `argv[0]` lacks a valid UTF-8
/// basename, `argv[0]` is unrecognized, or explicit multicall dispatch names a
/// missing or unrecognized subcommand.
pub fn resolve_invocation(argv: &[OsString]) -> Result<(StorageCommand, &[OsString])> {
    let program = argv
        .first()
        .context("missing argv[0] for storage activation multicall dispatch")?;
    let basename = Path::new(program)
        .file_name()
        .and_then(|name| name.to_str())
        .context("argv[0] does not have a valid UTF-8 executable basename")?;

    if let Some(command) = StorageCommand::from_name(basename) {
        return Ok((command, &argv[1..]));
    }

    if basename == MULTICALL_BINARY_NAME {
        return resolve_explicit_subcommand(&argv[1..]);
    }

    bail!(
        "unknown storage activation command '{basename}'; expected one of: {}",
        supported_command_list()
    );
}

fn resolve_explicit_subcommand(args: &[OsString]) -> Result<(StorageCommand, &[OsString])> {
    let first = args.first().and_then(|arg| arg.to_str()).with_context(|| {
        format!(
            "usage: {MULTICALL_BINARY_NAME} [--subcommand] <command> [args...]; supported commands: {}",
            supported_command_list()
        )
    })?;

    if let Some(name) = first.strip_prefix("--subcommand=") {
        let command = parse_subcommand_name(name)?;
        return Ok((command, &args[1..]));
    }

    if first == "--subcommand" {
        let name = args
            .get(1)
            .and_then(|arg| arg.to_str())
            .context("missing command name after --subcommand")?;
        let command = parse_subcommand_name(name)?;
        return Ok((command, &args[2..]));
    }

    let command = parse_subcommand_name(first)?;
    Ok((command, &args[1..]))
}

fn parse_subcommand_name(name: &str) -> Result<StorageCommand> {
    StorageCommand::from_name(name).with_context(|| {
        format!(
            "unknown storage activation subcommand '{name}'; expected one of: {}",
            supported_command_list()
        )
    })
}

fn supported_command_list() -> String {
    StorageCommand::ALL
        .iter()
        .map(|command| command.command_name())
        .collect::<Vec<_>>()
        .join(", ")
}

/// Executes a resolved [`StorageCommand`] against injected arguments and stdio
/// streams.
///
/// # Errors
///
/// Propagates CLI validation, UTF-8 decoding, bounded stdio I/O, or underlying
/// handler errors.
pub fn dispatch(
    command: StorageCommand,
    args: &[OsString],
    stdin: impl Read,
    stdout: impl Write,
    zfs_version: &str,
) -> Result<()> {
    let name = command.command_name();
    match command {
        StorageCommand::BootTransactionStorageProvider => execute_stdio_provider(
            name,
            args,
            stdin,
            stdout,
            ProviderLimits::COMPACT,
            &boot_transaction_storage::handle,
        ),
        StorageCommand::CryptsetupProvider => execute_stdio_provider(
            name,
            args,
            stdin,
            stdout,
            ProviderLimits::CANONICAL,
            &native_cryptsetup::handle,
        ),
        StorageCommand::StorageFormatProvider => execute_stdio_provider(
            name,
            args,
            stdin,
            stdout,
            ProviderLimits::CANONICAL,
            &native_storage_format::handle,
        ),
        StorageCommand::StorageProvisioningMarkerObserver => {
            run_provisioning_marker_observer(args, stdin, stdout)
        }
        StorageCommand::StorageProvisioningProvider => execute_stdio_provider(
            name,
            args,
            stdin,
            stdout,
            ProviderLimits::CANONICAL,
            &native_storage_provisioning::handle,
        ),
        StorageCommand::ZfsDatasetProvider => execute_stdio_provider(
            name,
            args,
            stdin,
            stdout,
            ProviderLimits::CANONICAL,
            &native_zfs_dataset::handle,
        ),
        StorageCommand::ZfsMaintenance => {
            let arguments = utf8_args(args)?;
            zfs_maintenance::run(&arguments)
        }
        StorageCommand::ZfsMemoryPolicy => {
            let arguments = utf8_args(args)?;
            zfs_memory::run(&arguments, zfs_version)
        }
        StorageCommand::ZfsPoolProvider => execute_stdio_provider(
            name,
            args,
            stdin,
            stdout,
            ProviderLimits::CANONICAL,
            &native_zfs_pool::handle,
        ),
    }
}

fn utf8_args(args: &[OsString]) -> Result<Vec<String>> {
    args.iter()
        .map(|arg| {
            arg.to_str()
                .map(str::to_owned)
                .context("command argument is not valid UTF-8")
        })
        .collect()
}

fn run_provisioning_marker_observer(
    args: &[OsString],
    stdin: impl Read,
    mut stdout: impl Write,
) -> Result<()> {
    let arguments = utf8_args(args)?;
    if arguments.len() != 1 {
        bail!("expected one native invocation action");
    }

    let mut input = Vec::new();
    stdin
        .take(ABILITY_LIMITS_V1.max_document_bytes + 1)
        .read_to_end(&mut input)
        .context("reading bounded invocation")?;
    if u64::try_from(input.len()).unwrap_or(u64::MAX) > ABILITY_LIMITS_V1.max_document_bytes {
        bail!("invocation exceeds the canonical document bound");
    }

    let output = native_provisioning_marker::handle(&arguments[0], &input)?;
    if output.len() > MAX_MARKER_RESULT_BYTES {
        bail!("response exceeds the handler result bound");
    }

    stdout.write_all(&output).context("writing response")
}

/// Process entry point for the consolidated `aos-storage-activation` binary.
///
/// Resolves the command from `std::env::args_os()`, executes it against process
/// stdio, and exits with status `1` on error.
pub fn main_with_zfs_version(zfs_version: &str) {
    let argv: Vec<OsString> = std::env::args_os().collect();
    let (command, args) = match resolve_invocation(&argv) {
        Ok(resolved) => resolved,
        Err(error) => {
            eprintln!("{MULTICALL_BINARY_NAME}: {error:#}");
            std::process::exit(1);
        }
    };

    if let Err(error) = dispatch(
        command,
        args,
        io::stdin().lock(),
        io::stdout().lock(),
        zfs_version,
    ) {
        eprintln!("{}: {error:#}", command.command_name());
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os_vec(items: &[&str]) -> Vec<OsString> {
        items.iter().map(OsString::from).collect()
    }

    #[test]
    fn argv0_dispatches_all_nine_commands_bare_and_with_store_path() {
        assert_eq!(StorageCommand::ALL.len(), 9);

        for expected in StorageCommand::ALL {
            let name = expected.command_name();

            let bare = os_vec(&[name, "observe"]);
            let (command, rest) = resolve_invocation(&bare).expect("bare argv[0] resolves");
            assert_eq!(command, expected);
            assert_eq!(rest, os_vec(&["observe"]).as_slice());

            let full_path = format!("/nix/store/00000000000000000000000000000000-pkg/bin/{name}");
            let prefixed = os_vec(&[&full_path, "apply", "--extra"]);
            let (command, rest) = resolve_invocation(&prefixed).expect("full path argv[0] resolves");
            assert_eq!(command, expected);
            assert_eq!(rest, os_vec(&["apply", "--extra"]).as_slice());
        }
    }

    #[test]
    fn multicall_binary_dispatches_explicit_subcommand_forms() {
        for expected in StorageCommand::ALL {
            let name = expected.command_name();

            let positional = os_vec(&[MULTICALL_BINARY_NAME, name, "observe"]);
            let (command, rest) =
                resolve_invocation(&positional).expect("positional subcommand resolves");
            assert_eq!(command, expected);
            assert_eq!(rest, os_vec(&["observe"]).as_slice());

            let flagged = os_vec(&[
                "/nix/store/hash-pkg/bin/aos-storage-activation",
                "--subcommand",
                name,
                "apply",
            ]);
            let (command, rest) = resolve_invocation(&flagged).expect("--subcommand resolves");
            assert_eq!(command, expected);
            assert_eq!(rest, os_vec(&["apply"]).as_slice());

            let equals_flag = format!("--subcommand={name}");
            let inline = os_vec(&[MULTICALL_BINARY_NAME, &equals_flag, "remove"]);
            let (command, rest) = resolve_invocation(&inline).expect("--subcommand= resolves");
            assert_eq!(command, expected);
            assert_eq!(rest, os_vec(&["remove"]).as_slice());
        }
    }

    #[test]
    fn unknown_and_missing_invocations_fail_closed() {
        assert!(resolve_invocation(&[]).is_err());

        let unknown = os_vec(&["/bin/aos-unknown-storage-provider", "observe"]);
        let error = resolve_invocation(&unknown).expect_err("unknown argv[0] must fail closed");
        assert!(error.to_string().contains("unknown storage activation command"));

        let bare_multicall = os_vec(&[MULTICALL_BINARY_NAME]);
        assert!(resolve_invocation(&bare_multicall).is_err());

        let missing_flag_value = os_vec(&[MULTICALL_BINARY_NAME, "--subcommand"]);
        assert!(resolve_invocation(&missing_flag_value).is_err());

        let unknown_subcommand = os_vec(&[MULTICALL_BINARY_NAME, "aos-nonexistent"]);
        let error = resolve_invocation(&unknown_subcommand)
            .expect_err("unknown subcommand must fail closed");
        assert!(error.to_string().contains("unknown storage activation subcommand"));

        let unknown_inline = os_vec(&[MULTICALL_BINARY_NAME, "--subcommand=aos-nonexistent"]);
        assert!(resolve_invocation(&unknown_inline).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn non_utf8_argv0_fails_closed() {
        use std::os::unix::ffi::OsStringExt as _;

        let invalid = OsString::from_vec(vec![0xff, 0xfe]);
        assert!(resolve_invocation(&[invalid]).is_err());
    }

    #[test]
    fn dispatch_rejects_invalid_args_for_stdio_and_marker_commands() {
        let stdio_commands = [
            StorageCommand::BootTransactionStorageProvider,
            StorageCommand::CryptsetupProvider,
            StorageCommand::StorageFormatProvider,
            StorageCommand::StorageProvisioningProvider,
            StorageCommand::ZfsDatasetProvider,
            StorageCommand::ZfsPoolProvider,
        ];
        for command in stdio_commands {
            let mut out = Vec::new();
            let error = dispatch(command, &[], b"".as_slice(), &mut out, "2.3.0")
                .expect_err("missing action should fail");
            assert!(
                error.to_string().contains(command.command_name()),
                "error should include command name: {error:#}"
            );
        }

        let mut out = Vec::new();
        let error = dispatch(
            StorageCommand::StorageProvisioningMarkerObserver,
            &[],
            b"".as_slice(),
            &mut out,
            "2.3.0",
        )
        .expect_err("missing marker action should fail");
        assert!(
            error
                .to_string()
                .contains("expected one native invocation action")
        );
    }
}
