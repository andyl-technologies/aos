//! Response-file input tracking and safe expansion for GNU and Rust compilers.

use super::strings;
use anyhow::{Result, ensure};
use std::{collections::BTreeSet, fs, path::PathBuf};

#[derive(Default)]
pub(super) struct RustArgfileFlags {
    shell_argfiles: bool,
    next_is_unstable_option: bool,
}

impl RustArgfileFlags {
    fn observe(&mut self, argument: &str) {
        if self.next_is_unstable_option {
            self.shell_argfiles |= argument == "shell-argfiles";
            self.next_is_unstable_option = false;
        } else if argument == "-Z" {
            self.next_is_unstable_option = true;
        } else {
            self.shell_argfiles |= argument == "-Zshell-argfiles";
        }
    }
}

pub(super) fn response_inputs(
    args: &[String],
    rust: bool,
    inputs: &mut BTreeSet<PathBuf>,
    active: &mut BTreeSet<PathBuf>,
    rust_flags: &mut RustArgfileFlags,
    depth: usize,
) -> Result<(Vec<String>, bool)> {
    ensure!(depth < 64, "response-file nesting limit exceeded");
    let mut expanded = Vec::new();
    let mut nested_response = false;
    for arg in args {
        if rust
            && rust_flags.shell_argfiles
            && let Some(path) = arg.strip_prefix("@shell:")
        {
            // rustc treats tokens from any argfile as literal. Restrict the
            // shell form to the top level so sccache's recursive expansion
            // of ordinary @files cannot change that execution contract.
            ensure!(
                depth == 0,
                "nested Rust shell argfile needs direct compilation"
            );
            let path = PathBuf::from(path);
            inputs.insert(path.clone());
            let data = fs::read_to_string(&path)?;
            let arguments =
                accache_frontend::compiler::rust::split_rust_shell_response_file_args(&data)
                    .ok_or_else(|| anyhow::anyhow!("invalid Rust shell argfile quoting"))?;
            let arguments = strings(arguments)?;
            ensure!(
                !arguments.iter().any(|argument| argument.starts_with('@')),
                "literal @ argument in Rust shell argfile needs direct compilation"
            );
            for argument in arguments {
                rust_flags.observe(&argument);
                expanded.push(argument);
            }
            continue;
        }
        if let Some(path) = arg.strip_prefix('@') {
            let path = PathBuf::from(path);
            let canonical = path.canonicalize()?;
            ensure!(active.insert(canonical.clone()), "recursive response file");
            inputs.insert(path.clone());
            let data = fs::read_to_string(&path)?;
            // The sccache Rust frontend expands nested @files even though
            // direct rustc leaves an inner @file as a literal argument.
            let nested = if rust {
                accache_frontend::compiler::rust::split_rust_response_file_args(&data)
            } else {
                accache_frontend::compiler::gcc::split_gnu_response_file_args(&data)
            };
            let (contents, nested_in_contents) = response_inputs(
                &strings(nested)?,
                rust,
                inputs,
                active,
                rust_flags,
                depth + 1,
            )?;
            expanded.extend(contents);
            nested_response |= depth > 0 || nested_in_contents;
            active.remove(&canonical);
        } else {
            if rust {
                rust_flags.observe(arg);
            }
            expanded.push(arg.clone());
        }
    }
    Ok((expanded, nested_response))
}
