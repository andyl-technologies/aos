//! Bounded subprocess execution for the selected `nix-store` artifact.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context as _, Result, ensure};
use aos_activation::provider::{Deadline, run_command_bounded};

use crate::artifact::ArtifactStoreCommands;
use crate::handler::{Executable, RegistrationRecord, StoreCommands, parse_registration};

const MAX_COMMAND_OUTPUT_BYTES: u64 = 64 * 1024 * 1024;
const MAX_ARGUMENT_BYTES: usize = 96 * 1024;
const MAX_ARGUMENTS_PER_COMMAND: usize = 512;

pub(super) struct ProcessStoreCommands;

impl StoreCommands for ProcessStoreCommands {
    fn probe(&self, executable: &Executable, remaining_millis: u64) -> Result<()> {
        run_command(
            executable,
            &["--check-validity", "--print-invalid"],
            &[],
            remaining_millis,
        )?;
        Ok(())
    }

    fn records_match(
        &self,
        executable: &Executable,
        expected: &BTreeMap<String, RegistrationRecord>,
        remaining_millis: u64,
    ) -> Result<bool> {
        let deadline = Deadline::from_timeout_ms(remaining_millis)?;
        for paths in argument_batches(expected.keys().map(String::as_str)) {
            let mut validity_arguments = vec!["--check-validity", "--print-invalid"];
            validity_arguments.extend(paths.iter().copied());
            let invalid = run_command(
                executable,
                &validity_arguments,
                &[],
                deadline.remaining_ms()?,
            )?;
            if !invalid.is_empty() {
                return Ok(false);
            }

            let mut dump_arguments = vec!["--dump-db"];
            dump_arguments.extend(paths.iter().copied());
            let current = run_command(
                executable,
                &dump_arguments,
                &[],
                deadline.remaining_ms()?,
            )?;
            let current = parse_registration(&current)?;
            for path in paths {
                if current.get(path) != expected.get(path) {
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }

    fn initialize(&self, executable: &Executable, remaining_millis: u64) -> Result<()> {
        run_command(executable, &["--init"], &[], remaining_millis)?;
        Ok(())
    }

    fn load(
        &self,
        executable: &Executable,
        registration: &[u8],
        remaining_millis: u64,
    ) -> Result<()> {
        run_command(executable, &["--load-db"], registration, remaining_millis)?;
        Ok(())
    }
}

impl ArtifactStoreCommands for ProcessStoreCommands {
    fn add_fixed(
        &self,
        executable: &Path,
        source: &Path,
        remaining_millis: u64,
    ) -> Result<PathBuf> {
        let source = source
            .to_str()
            .context("transaction blob input path is not UTF-8")?;
        let output = run_path_command(
            executable,
            &["--add-fixed", "sha256", source],
            &[],
            remaining_millis,
        )?;
        parse_one_path(&output, "added fixed-output store path")
    }

    fn dump(&self, executable: &Path, store_path: &Path, remaining_millis: u64) -> Result<Vec<u8>> {
        let store_path = store_path
            .to_str()
            .context("content-addressed store path is not UTF-8")?;
        run_path_command(executable, &["--dump", store_path], &[], remaining_millis)
    }

    fn references(
        &self,
        executable: &Path,
        store_path: &Path,
        remaining_millis: u64,
    ) -> Result<Vec<PathBuf>> {
        let store_path = store_path
            .to_str()
            .context("content-addressed store path is not UTF-8")?;
        let output = run_path_command(
            executable,
            &["--query", "--references", store_path],
            &[],
            remaining_millis,
        )?;
        let text = std::str::from_utf8(&output).context("Nix reference output is not UTF-8")?;
        ensure!(
            text.is_empty() || text.ends_with('\n'),
            "Nix reference output has a truncated final line"
        );
        Ok(text.lines().map(PathBuf::from).collect())
    }

    fn is_valid(
        &self,
        executable: &Path,
        store_path: &Path,
        remaining_millis: u64,
    ) -> Result<bool> {
        let store_path = store_path
            .to_str()
            .context("content-addressed store path is not UTF-8")?;
        let invalid = run_path_command(
            executable,
            &["--check-validity", "--print-invalid", store_path],
            &[],
            remaining_millis,
        )?;
        Ok(invalid.is_empty())
    }
}

fn run_command(
    executable: &Executable,
    arguments: &[&str],
    input: &[u8],
    remaining_millis: u64,
) -> Result<Vec<u8>> {
    run_path_command(&executable.path(), arguments, input, remaining_millis)
}

fn run_path_command(
    executable: &Path,
    arguments: &[&str],
    input: &[u8],
    remaining_millis: u64,
) -> Result<Vec<u8>> {
    ensure!(remaining_millis > 0, "Nix store command deadline expired");
    let mut command = Command::new(executable);
    command.args(arguments);
    let stdin = if input.is_empty() { None } else { Some(input) };
    let output = run_command_bounded(
        command,
        stdin,
        remaining_millis,
        MAX_COMMAND_OUTPUT_BYTES,
        MAX_COMMAND_OUTPUT_BYTES,
    )
    .context("running bundled Nix store executable")?;
    ensure!(
        output.status.success(),
        "Nix store command failed with {}: {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(output.stdout)
}

fn parse_one_path(output: &[u8], label: &str) -> Result<PathBuf> {
    let text = std::str::from_utf8(output).with_context(|| format!("{label} is not UTF-8"))?;
    let mut lines = text.lines();
    let path = lines.next().with_context(|| format!("{label} is empty"))?;
    ensure!(lines.next().is_none(), "{label} contains multiple paths");
    Ok(PathBuf::from(path))
}

pub(super) fn argument_batches<'a>(paths: impl IntoIterator<Item = &'a str>) -> Vec<Vec<&'a str>> {
    let mut batches = Vec::new();
    let mut current = Vec::new();
    let mut bytes: usize = 0;
    for path in paths {
        if !current.is_empty()
            && (current.len() >= MAX_ARGUMENTS_PER_COMMAND
                || bytes.saturating_add(path.len() + 1) > MAX_ARGUMENT_BYTES)
        {
            batches.push(std::mem::take(&mut current));
            bytes = 0;
        }
        current.push(path);
        bytes = bytes.saturating_add(path.len() + 1);
    }
    if !current.is_empty() {
        batches.push(current);
    }
    batches
}
