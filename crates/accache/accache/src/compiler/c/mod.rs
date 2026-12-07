//! GCC and Clang discovery using the complete pinned argument tables.
//!
//! `configure` decomposes compiler invocation analysis into five phases:
//! 1. Response-file expansion, argument parsing, and action-key normalization.
//! 2. Clang-specific `-mllvm`, cc1 depfile, and optimization-record effects
//!    ([`clang_effects`]).
//! 3. Declared output registration and GCC side-report discovery
//!    ([`gcc_reports`]).
//! 4. Plugin, prefix, profile, and environment-search input discovery
//!    ([`inputs`]).
//! 5. Private dependency-probe argument construction ([`probe`]).

mod clang_effects;
mod gcc_reports;
mod inputs;
mod probe;

use super::{Invocation, parsed, strings};
use crate::model::Manifest;
use accache_frontend::compiler::{
    args::{ArgDisposition, ArgParseError, ArgsIter, Argument},
    c::CCompilerKind,
    clang, gcc,
};
use anyhow::{Result, ensure};
use std::{
    collections::BTreeMap,
    ffi::OsString,
    path::{Path, PathBuf},
};

pub(super) fn configure(
    invocation: &mut Invocation,
    kind: &str,
    compiler: &str,
    args: &[String],
    environment: &BTreeMap<String, String>,
    manifest: &Manifest,
) -> Result<()> {
    let is_clang = kind == "clang"
        || Path::new(compiler)
            .file_name()
            .is_some_and(|name| name.to_string_lossy().contains("clang"));
    let plusplus = compiler.ends_with("++");
    let arguments: Vec<_> = args.iter().map(OsString::from).collect();
    let cwd = std::env::current_dir()?;
    let expanded = strings(gcc::ExpandIncludeFile::new(&cwd, &arguments))?;

    reject_unsupported_flags(&expanded, is_clang)?;

    let parsed = parse_compiler_args(&arguments, &cwd, plusplus, is_clang)?;
    let key_arguments = compute_key_arguments(&expanded, is_clang)?;
    if key_arguments.len() != expanded.len() {
        invocation.key_arguments = Some(key_arguments);
    }

    let cc1_depfile = if is_clang {
        clang_effects::apply_llvm_file_effects(&expanded, invocation, manifest)?;
        clang_effects::parse_cc1_depfile(&expanded)?
    } else {
        None
    };

    let gcc_depfile = register_primary_outputs(
        invocation,
        &parsed,
        &expanded,
        is_clang,
        cc1_depfile.as_deref(),
    )?;

    if is_clang {
        clang_effects::register_optimization_record(&expanded, &parsed, invocation)?;
    } else {
        gcc_reports::discover_gcc_reports(&expanded, &parsed, &cwd, invocation)?;
    }

    register_diagnostic_and_aux_outputs(&expanded, is_clang, invocation)?;

    let common = strings(parsed.common_args.clone())?;
    let preprocessing = strings(parsed.preprocessor_args.clone())?;
    inputs::discover_compiler_inputs(
        invocation,
        compiler,
        &common,
        &preprocessing,
        &expanded,
        &parsed,
        environment,
        manifest,
        is_clang,
    )?;

    probe::configure_dependency_probe(
        invocation,
        &parsed,
        &expanded,
        &common,
        &preprocessing,
        cc1_depfile.as_deref(),
        gcc_depfile.as_deref(),
        manifest,
        is_clang,
    )
}

fn reject_unsupported_flags(expanded: &[String], is_clang: bool) -> Result<()> {
    if is_clang && expanded.iter().any(|arg| arg.starts_with("-parallel-jobs=")) {
        // This flag is unhashed by the pinned ROCm frontend, but AOS Clang
        // rejects it. A hit on a plain action would hide that compiler error.
        anyhow::bail!("AOS Clang does not support -parallel-jobs");
    }
    if !is_clang && expanded.iter().any(|arg| arg == "-wrapper") {
        // This program can change compiler and assembler behavior without
        // changing their inputs, and may have undeclared file effects.
        anyhow::bail!("GCC -wrapper runs an external subprogram wrapper");
    }
    ensure!(
        !expanded
            .iter()
            .any(|arg| arg == "-ftime-report" || arg.starts_with("-ftime-report=")),
        "compiler timing output is not a replayable artifact"
    );
    Ok(())
}

fn parse_compiler_args(
    arguments: &[OsString],
    cwd: &Path,
    plusplus: bool,
    is_clang: bool,
) -> Result<accache_frontend::compiler::c::ParsedArguments> {
    parsed(if is_clang {
        gcc::parse_arguments(
            arguments,
            cwd,
            (&gcc::ARGS[..], &clang::ARGS[..]),
            plusplus,
            CCompilerKind::Clang,
        )
    } else {
        gcc::parse_arguments(
            arguments,
            cwd,
            &gcc::ARGS[..],
            plusplus,
            CCompilerKind::Gcc,
        )
    })
}

fn compute_key_arguments(expanded: &[String], is_clang: bool) -> Result<Vec<String>> {
    if is_clang {
        c_key_arguments(
            expanded,
            ArgsIter::new(
                expanded.iter().map(|arg| OsString::from(arg.as_str())),
                (&gcc::ARGS[..], &clang::ARGS[..]),
            )
            .with_double_dashes(),
        )
    } else {
        c_key_arguments(
            expanded,
            ArgsIter::new(
                expanded.iter().map(|arg| OsString::from(arg.as_str())),
                &gcc::ARGS[..],
            ),
        )
    }
}

fn register_primary_outputs(
    invocation: &mut Invocation,
    parsed: &accache_frontend::compiler::c::ParsedArguments,
    expanded: &[String],
    is_clang: bool,
    cc1_depfile: Option<&Path>,
) -> Result<Option<PathBuf>> {
    let profile_note = (!is_clang)
        .then(|| {
            expanded
                .iter()
                .rev()
                .find_map(|arg| arg.strip_prefix("-fprofile-note="))
        })
        .flatten();
    let gcc_depfile = (!is_clang
        && parsed.language.needs_c_preprocessing()
        && expanded
            .iter()
            .any(|arg| matches!(arg.as_str(), "-MD" | "-MMD")))
    .then(|| gcc_driver_depfile(expanded))
    .flatten();

    for (name, output) in &parsed.outputs {
        if (*name != "gcno" || profile_note.is_none())
            && (*name != "d" || (cc1_depfile.is_none() && gcc_depfile.is_none()))
        {
            invocation.output(&output.path, output.optional)?;
        }
    }
    if let Some(path) = cc1_depfile {
        invocation.output(path, false)?;
    }
    if let Some(path) = &gcc_depfile {
        invocation.output(path, false)?;
    }
    if parsed.outputs.contains_key("gcno")
        && let Some(path) = profile_note
    {
        ensure!(!path.is_empty(), "GCC profile note path is empty");
        invocation.output(Path::new(path), false)?;
    }

    invocation.source_input = Some(parsed.input.clone());
    invocation.extra_inputs.insert(parsed.input.clone());
    invocation
        .extra_inputs
        .extend(parsed.extra_hash_files.iter().cloned());

    Ok(gcc_depfile)
}

fn register_diagnostic_and_aux_outputs(
    expanded: &[String],
    is_clang: bool,
    invocation: &mut Invocation,
) -> Result<()> {
    for (index, arg) in expanded.iter().enumerate() {
        // sccache's Clang table classifies serialized diagnostics as pass-through;
        // accache must still restore the resulting side file on a hit.
        if matches!(
            arg.as_str(),
            "--serialize-diagnostics" | "-serialize-diagnostics" | "-aux-info"
        ) && let Some(output) = expanded.get(index + 1)
        {
            invocation.output(Path::new(output), false)?;
        }
        if !is_clang
            && let Some(output) = arg.strip_prefix("-aux-info=")
        {
            // GCC also accepts the joined spelling, which the pinned
            // frontend treats as an otherwise ordinary compiler flag.
            ensure!(!output.is_empty(), "GCC auxiliary output path is empty");
            invocation.output(Path::new(output), false)?;
        }
    }
    Ok(())
}

fn c_key_arguments(
    expanded: &[String],
    parsed: impl Iterator<Item = std::result::Result<Argument<gcc::ArgData>, ArgParseError>>,
) -> Result<Vec<String>> {
    let mut key_arguments = Vec::with_capacity(expanded.len());
    let mut index = 0;
    for argument in parsed {
        let argument = argument?;
        let consumed = match argument {
            Argument::WithValue(_, _, ArgDisposition::Separated)
            | Argument::WithValue(_, _, ArgDisposition::CanBeConcatenated(_)) => 2,
            _ => 1,
        };
        let end = index + consumed;
        ensure!(
            end <= expanded.len(),
            "C/C++ argument parser advanced past argv"
        );

        // The parser, not a string filter, identifies -pipe. AOS Clang rejects
        // its other unhashed option, -parallel-jobs=N; omitting that option
        // could turn a compiler error into a hit on a successful plain action.
        // A token spelled "-pipe" can also be a value or filename after "--".
        if !matches!(argument.get_data(), Some(gcc::ArgData::UnhashedFlag)) {
            key_arguments.extend_from_slice(&expanded[index..end]);
        }
        index = end;
    }
    ensure!(
        index == expanded.len(),
        "C/C++ argument parser missed argv"
    );
    Ok(key_arguments)
}

pub(super) fn gcc_driver_depfile(args: &[String]) -> Option<PathBuf> {
    // GCC uses the last -MF, including a joined spelling the pinned parser
    // leaves among otherwise ordinary compiler arguments.
    let mut selected = None;
    let mut index = 0;
    while index < args.len() {
        let argument = &args[index];
        if argument == "-MF" {
            index += 1;
            selected = args.get(index).map(PathBuf::from);
        } else if let Some(path) = argument.strip_prefix("-MF")
            && !path.is_empty()
        {
            selected = Some(PathBuf::from(path));
        }
        index += 1;
    }
    selected
}
