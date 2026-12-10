//! Signer executable selection, validation, and isolated command construction.

use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, bail};
use tokio::process::Command;

use crate::tooling::ToolingEnvironment;

/// Environment variable through which the spawned signer receives its
/// configuration path; `aos-release-signer` reads the same name.
pub(super) const SIGNER_CONFIG_ENVIRONMENT: &str = "AOS_RELEASE_SIGNER_CONFIG";

/// Single-item operation the coordinator asks a signer executable to perform.
pub(super) const SIGNER_EXCHANGE_OPERATION: &str = "sign-exchange-v1";

/// Batch detached Ed25519 operation used for signing many narinfos in one call.
pub(super) const SIGNER_BATCH_OPERATION: &str = "sign-ed25519-batch";

/// The signer executable the coordinator spawns and the configuration it
/// hands to that executable.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignerProgram {
    pub(super) executable: PathBuf,
    config: Option<PathBuf>,
}

impl SignerProgram {
    /// Selects an explicit executable, else the tooling closure's bundled
    /// signer.
    ///
    /// An explicit executable keeps the external-provider contract: the
    /// signer configuration is optional and passed through only when given.
    /// Without one, the bundled `aos-release-signer` is used and `config` is
    /// required, because that signer cannot run without its key map.
    ///
    /// # Errors
    /// Returns an error for a relative executable or configuration path, an
    /// executable that fails immutable-store validation, a missing
    /// configuration for the bundled signer, or a process that does not run
    /// from release tooling that bundles a signer.
    pub fn resolve(executable: Option<&Path>, config: Option<&Path>) -> Result<Self> {
        Self::resolve_with(executable, config, ToolingEnvironment::require)
    }

    /// Implements [`Self::resolve`] against an explicit tooling lookup, which
    /// runs only when the bundled signer is selected.
    pub(super) fn resolve_with(
        executable: Option<&Path>,
        config: Option<&Path>,
        tooling: impl FnOnce() -> Result<ToolingEnvironment>,
    ) -> Result<Self> {
        if config.is_some_and(|config| !config.is_absolute()) {
            bail!("signer configuration path must be absolute");
        }

        let executable = match executable {
            Some(executable) => {
                if !executable.is_absolute() {
                    bail!("external signer executable path must be absolute");
                }
                validate_signer_executable(executable)?;
                executable.to_path_buf()
            }
            None if config.is_none() => bail!(
                "the bundled release signer needs its configuration file \
                 ([signer] config, --signer-config, or --authority-config); \
                 otherwise name an external signer executable"
            ),
            None => {
                let tooling = tooling().context("locating the bundled release signer")?;
                tooling.signer()?.to_path_buf()
            }
        };

        Ok(Self {
            executable,
            config: config.map(Path::to_path_buf),
        })
    }

    /// Builds the `sign-exchange-v1` child command.
    ///
    /// The configuration travels in the environment rather than as a
    /// `--config` argument: external providers share only the fixed
    /// operation argument with the coordinator, while an environment
    /// variable they do not read is harmless. A configured path replaces any
    /// value the coordinator itself inherited.
    pub(super) fn command(&self) -> Command {
        self.command_for_operation(SIGNER_EXCHANGE_OPERATION)
    }

    /// Builds a child command for an explicit signer protocol operation.
    ///
    /// Clears the inherited environment so unrelated host variables cannot
    /// influence signer behavior, passing only `AOS_RELEASE_SIGNER_CONFIG`
    /// (when configured) and `TMPDIR` (when set) for signer scratch files.
    pub(super) fn command_for_operation(&self, operation: &str) -> Command {
        let mut command = Command::new(&self.executable);
        command.env_clear();
        if let Some(tmpdir) = std::env::var_os("TMPDIR") {
            command.env("TMPDIR", tmpdir);
        }
        if let Some(config) = &self.config {
            command.env(SIGNER_CONFIG_ENVIRONMENT, config);
        }
        command.arg(operation);
        command
    }
}

/// Rejects an executable that is absent, non-regular, aliased by another
/// hard link, or group/world writable.
///
/// A program with one link has exactly one name: the path the operator
/// configured and reviewed. A second link publishes the same inode under a
/// name outside that review, so a program normally needs exactly one link.
/// Nix store files are the exception: store optimisation
/// (`auto-optimise-store` or `nix-store --optimise`) hard-links identical
/// files through `/nix/store/.links`, so the bundled signer and executors of
/// an optimised tooling closure have several links. Those links cannot alter
/// the program: a store file is read-only once its path is valid, and the
/// tooling closure's path is already the `tooling` fitness binding. A file
/// that resolves into the store and carries no write permission bit at all
/// is therefore accepted with any link count.
///
/// # Errors
/// Returns an error when `path` cannot be inspected or fails a check above.
pub fn validate_signer_executable(path: &Path) -> Result<()> {
    aos_proc::validate_executable_with_policy(path, &aos_proc::ExecutablePolicy::external_signer())
        .with_context(|| format!("validating external signer {}", path.display()))?;
    Ok(())
}

/// Reports whether `path` is a read-only file inside the Nix store, whose
/// extra hard links come from store optimisation rather than aliasing.
#[cfg(test)]
pub(super) fn immutable_store_file(path: &Path, mode: u32) -> bool {
    mode & 0o222 == 0 && crate::tooling::resolves_into_store(path)
}
