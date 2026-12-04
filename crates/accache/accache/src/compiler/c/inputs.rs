//! Plugin, prefix, profile, and environment-search input discovery for GCC and Clang.

use super::super::Invocation;
use crate::model::{self, Manifest};
use accache_frontend::compiler::c::ParsedArguments;
use anyhow::{Result, ensure};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};

#[allow(clippy::too_many_arguments)]
pub(super) fn discover_compiler_inputs(
    invocation: &mut Invocation,
    compiler: &str,
    common: &[String],
    preprocessing: &[String],
    expanded: &[String],
    parsed: &ParsedArguments,
    environment: &BTreeMap<String, String>,
    manifest: &Manifest,
    is_clang: bool,
) -> Result<()> {
    if common
        .iter()
        .any(|arg| arg.contains("plugin") || arg == "-load")
    {
        invocation.extension_reads(manifest)?;
    }

    // -B can name a directory or a filename prefix for compiler subprograms.
    // Their contents matter even when the compiler path is fixed.
    for arg in common {
        if let Some(prefix) = arg
            .strip_prefix("-B")
            .filter(|prefix| !prefix.is_empty())
            .or_else(|| arg.strip_prefix("--prefix="))
        {
            compiler_prefix_inputs(invocation, prefix)?;
        }
        for prefix in [
            "-specs=",
            "--specs=",
            "-fauto-profile=",
            "-fprofile-list=",
            "-fprofile-remapping-file=",
            "-fprofile-sample-use=",
            "-multi-lib-config=",
        ] {
            if let Some(path) = arg.strip_prefix(prefix) {
                invocation.extra_inputs.insert(path.into());
                if matches!(prefix, "-specs=" | "--specs=") {
                    // GCC specs can include other specs files, including files
                    // that affect only assembly and leave -E output unchanged.
                    invocation.extension_reads(manifest)?;
                    let parent = Path::new(path)
                        .parent()
                        .filter(|parent| !parent.as_os_str().is_empty())
                        .unwrap_or(Path::new("."));
                    invocation.recursive_dirs.insert(parent.into());
                }
            }
        }
        if arg == "-fauto-profile" {
            // GCC reads this default path even though it is absent from -MD.
            invocation.extra_inputs.insert("fbdata.afdo".into());
        }
    }

    if !is_clang {
        discover_gcc_profile_and_env_dirs(invocation, compiler, expanded, parsed, environment)?;
    }

    for pair in preprocessing.windows(2) {
        if matches!(
            pair[0].as_str(),
            "-include-pch" | "-ivfsoverlay" | "-vfsoverlay" | "--vfsoverlay"
        ) {
            invocation.extra_inputs.insert(pair[1].clone().into());
        }
    }
    Ok(())
}

fn discover_gcc_profile_and_env_dirs(
    invocation: &mut Invocation,
    compiler: &str,
    expanded: &[String],
    parsed: &ParsedArguments,
    environment: &BTreeMap<String, String>,
) -> Result<()> {
    if expanded.iter().any(|arg| arg == "-fbranch-probabilities") {
        // GCC omits gcda feedback files from its preprocessor depfile. The
        // object directory is the default profile search location.
        let profile_directory = expanded
            .iter()
            .filter_map(|arg| arg.strip_prefix("-fprofile-dir="))
            .next_back();
        if let Some(path) = profile_directory {
            ensure!(
                !path.is_empty() && !path.contains('%'),
                "GCC profile path is empty or contains runtime substitutions"
            );
        }
        let directory = profile_directory
            .map(PathBuf::from)
            .or_else(|| {
                parsed
                    .outputs
                    .get("obj")
                    .and_then(|output| output.path.parent())
                    .filter(|parent| !parent.as_os_str().is_empty())
                    .map(Path::to_path_buf)
            })
            .unwrap_or_else(|| PathBuf::from("."));
        if directory.is_dir() {
            invocation.read_dirs.insert(directory);
        }
    }

    if let Some(path) = environment.get("COMPILER_PATH") {
        // GCC may select as, cc1, or another subprogram from these directories.
        // The environment value alone does not identify a replaced executable.
        for directory in path.split(':') {
            // GCC treats an empty search segment as the working directory.
            let directory = if directory.is_empty() { "." } else { directory };
            if Path::new(directory).is_dir() {
                invocation.read_dirs.insert(directory.into());
            }
        }
    }

    if let Some(prefix) = environment.get("GCC_EXEC_PREFIX") {
        // GCC derives both libexec and target-specific bin directories from
        // this prefix. Ask its driver for the actual subprogram search list.
        compiler_prefix_inputs(invocation, prefix)?;
        gcc_program_search_dirs(invocation, compiler, environment)?;
    }
    Ok(())
}

fn compiler_prefix_inputs(invocation: &mut Invocation, prefix: &str) -> Result<()> {
    let path = Path::new(prefix);
    if path.is_dir() {
        invocation.recursive_dirs.insert(path.into());
        return Ok(());
    }

    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let name = path
        .file_name()
        .ok_or_else(|| anyhow::anyhow!("compiler prefix has no basename"))?;
    let name = name.to_string_lossy();
    if !parent.is_dir() {
        return Ok(());
    }
    for entry in fs::read_dir(parent)? {
        let entry = entry?;
        if !entry.file_name().to_string_lossy().starts_with(name.as_ref()) {
            continue;
        }
        let candidate = entry.path();
        if candidate.is_dir() {
            invocation.recursive_dirs.insert(candidate);
        } else if candidate.is_file() {
            invocation.extra_inputs.insert(candidate);
        }
    }
    Ok(())
}

fn gcc_program_search_dirs(
    invocation: &mut Invocation,
    compiler: &str,
    environment: &BTreeMap<String, String>,
) -> Result<()> {
    let args = ["-print-search-dirs".to_owned()];
    let output = model::command(compiler, &args, environment).output()?;
    ensure!(output.status.success(), "GCC subprogram search probe failed");

    let listing = String::from_utf8(output.stdout)?;
    let directories = listing
        .lines()
        .find_map(|line| line.strip_prefix("programs:"))
        .ok_or_else(|| anyhow::anyhow!("GCC did not report program search directories"))?;
    for directory in directories.trim().split(':') {
        // GCC marks sysroot-relative search entries with a leading '='.
        let directory = directory.strip_prefix('=').unwrap_or(directory);
        if Path::new(directory).is_dir() {
            invocation
                .read_dirs
                .insert(Path::new(directory).canonicalize()?);
        }
    }
    Ok(())
}
