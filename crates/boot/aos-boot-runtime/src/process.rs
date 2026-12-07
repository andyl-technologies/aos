//! Bounded execution of an authenticated preparation artifact.

use std::process::Command;

use anyhow::{Context as _, Result, ensure};
use aos_activation::provider::run_command_bounded;

use crate::preparation::Executable;

const MAX_OUTPUT_BYTES: u64 = 256 * 1024;

pub(super) trait CommandRunner: Send + Sync {
    fn run(&self, executable: &Executable, remaining_millis: u64) -> Result<()>;
}

pub(super) struct ProcessCommandRunner;

impl CommandRunner for ProcessCommandRunner {
    fn run(&self, executable: &Executable, remaining_millis: u64) -> Result<()> {
        ensure!(remaining_millis > 0, "boot preparation deadline expired");
        let mut command = Command::new(executable.path());
        command.args(&executable.arguments);
        let output = run_command_bounded(
            command,
            None,
            remaining_millis,
            MAX_OUTPUT_BYTES,
            MAX_OUTPUT_BYTES,
        )
        .context("running exact boot preparation executable")?;
        ensure!(
            output.status.success(),
            "boot preparation failed with {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
        Ok(())
    }
}
