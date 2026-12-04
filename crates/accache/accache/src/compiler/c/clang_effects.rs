//! Clang-specific `-mllvm`, cc1 `-dependency-file`, and optimization-record handling.

use super::super::{Invocation, llvm};
use crate::model::Manifest;
use accache_frontend::compiler::c::ParsedArguments;
use anyhow::{Result, ensure};
use std::path::PathBuf;

pub(super) fn apply_llvm_file_effects(
    expanded: &[String],
    invocation: &mut Invocation,
    manifest: &Manifest,
) -> Result<()> {
    let mut llvm_arguments = Vec::new();
    let mut index = 0;
    while index < expanded.len() {
        let argument = &expanded[index];
        if let Some(("-mllvm", forwarded)) = clang_forwarded_arg(expanded, index) {
            // The driver forwards both cc1 arguments separately. Reading
            // the intervening -Xclang as an LLVM value would bypass a
            // cacheable action and miss any file the real option reads.
            let (value, payload) = clang_forwarded_arg(expanded, index + forwarded)
                .ok_or_else(|| anyhow::anyhow!("Clang forwarded -mllvm has no value"))?;
            llvm_arguments.push(value);
            index += forwarded + payload;
        } else if argument == "-mllvm" {
            let value = expanded
                .get(index + 1)
                .ok_or_else(|| anyhow::anyhow!("Clang -mllvm has no value"))?;
            llvm_arguments.push(value.as_str());
            index += 2;
        } else {
            if let Some(value) = argument.strip_prefix("-mllvm=") {
                llvm_arguments.push(value);
            }
            index += 1;
        }
    }

    // LLVM values can follow a second -mllvm rather than an equals sign.
    let llvm_effects = llvm::file_effects(&llvm_arguments, "Clang", manifest)?;
    invocation.extra_inputs.extend(llvm_effects.inputs);
    for path in llvm_effects.outputs {
        invocation.output(&path, false)?;
    }
    Ok(())
}

pub(super) fn parse_cc1_depfile(expanded: &[String]) -> Result<Option<PathBuf>> {
    let mut cc1_depfile = None;
    for (index, arg) in expanded.iter().enumerate() {
        if arg != "-dependency-file" {
            continue;
        }
        if index == 0 || expanded[index - 1] != "-Xclang" {
            // The driver accepts this spelling but does not forward it to
            // cc1, leaving the pinned frontend with a nonexistent output.
            ensure!(false, "Clang driver ignores -dependency-file");
        }
        ensure!(
            expanded.get(index + 1).is_some_and(|next| next == "-Xclang"),
            "Clang cc1 -dependency-file has no forwarded path"
        );
        let path = expanded
            .get(index + 2)
            .ok_or_else(|| anyhow::anyhow!("Clang cc1 -dependency-file has no path"))?;
        ensure!(!path.is_empty(), "Clang cc1 -dependency-file path is empty");
        // cc1 writes this path instead of the driver's -MF destination.
        // The latter can be absent even when the compilation succeeds.
        cc1_depfile = Some(PathBuf::from(path));
    }
    Ok(cc1_depfile)
}

pub(super) fn register_optimization_record(
    expanded: &[String],
    parsed: &ParsedArguments,
    invocation: &mut Invocation,
) -> Result<()> {
    if expanded.iter().any(|arg| {
        arg.starts_with("-foptimization-record-passes=") || arg == "-fsave-optimization-record"
    }) {
        // Clang writes this file beside the object even when the selected
        // pass emits no remarks. -fno-save-optimization-record may suppress
        // it, so absence is valid for the same output contract.
        let object = parsed
            .outputs
            .get("obj")
            .ok_or_else(|| anyhow::anyhow!("Clang optimization record has no object output"))?;
        let mut record = object.path.clone();
        record.set_extension("opt.yaml");
        invocation.output(&record, true)?;
    }
    Ok(())
}

fn clang_forwarded_arg(arguments: &[String], index: usize) -> Option<(&str, usize)> {
    let argument = arguments.get(index)?;
    if argument == "-Xclang" {
        arguments.get(index + 1).map(|value| (value.as_str(), 2))
    } else {
        argument.strip_prefix("-Xclang=").map(|value| (value, 1))
    }
}
