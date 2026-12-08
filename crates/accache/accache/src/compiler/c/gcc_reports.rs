//! GCC report, dump, diagnostic sink, and Ada spec side-output discovery.

use super::super::Invocation;
use crate::model::DynamicOutputs;
use accache_frontend::compiler::c::ParsedArguments;
use anyhow::{Result, ensure};
use std::{
    collections::BTreeSet,
    ffi::OsString,
    path::{Path, PathBuf},
};

/// Discovers GCC side-report files omitted by sccache's generic argument parser.
pub(super) fn discover_gcc_reports(
    expanded: &[String],
    parsed: &ParsedArguments,
    cwd: &Path,
    invocation: &mut Invocation,
) -> Result<()> {
    let mut default_reports = BTreeSet::new();
    if expanded
        .iter()
        .any(|arg| arg == "-fdiagnostics-format=sarif-file")
    {
        default_reports.insert(".sarif");
    }

    let mut explicit_reports = Vec::new();
    let mut implicit_dump = false;
    let mut ada_specs = false;
    let mut optimization_record = false;

    for arg in expanded {
        ensure!(
            arg != "-time" && !arg.starts_with("-time="),
            "GCC timing output is not a replayable compiler artifact"
        );
        ensure!(
            arg != "-fdump-analyzer-stderr",
            "GCC analyzer stderr contains invocation-specific addresses"
        );
        if arg == "-fsave-optimization-record" {
            optimization_record = true;
        } else if arg == "-fno-save-optimization-record" {
            optimization_record = false;
        }
        if is_gcc_debug_dump_arg(arg) {
            implicit_dump = true;
        }
        if arg.starts_with("-fdiagnostics-add-output")
            || arg.starts_with("-fdiagnostics-set-output")
        {
            let specification = arg
                .split_once('=')
                .map(|(_, specification)| specification)
                .ok_or_else(|| anyhow::anyhow!("GCC diagnostic output has no specification"))?;
            match diagnostic_sink(specification)? {
                DiagnosticSink::Text => {}
                DiagnosticSink::DefaultFile(suffix) => {
                    default_reports.insert(suffix);
                }
                DiagnosticSink::File(path) => explicit_reports.push(path),
            }
        }
        if arg.starts_with("-fopt-info") || arg.starts_with("-fdump-") {
            classify_dump_or_opt_info(
                arg,
                invocation,
                &mut default_reports,
                &mut implicit_dump,
                &mut ada_specs,
            )?;
        }
    }

    if optimization_record {
        default_reports.insert(".opt-record.json.gz");
    }
    ensure!(
        !ada_specs || !implicit_dump,
        "GCC Ada specs and object-adjacent dumps need separate output scopes"
    );

    if !default_reports.is_empty() || implicit_dump {
        // Custom dump naming has separate precedence rules. Pass those
        // invocations through until their destinations can be derived.
        ensure!(
            !uses_custom_dump_naming(expanded),
            "GCC side output uses custom dump naming"
        );
        let object = parsed
            .outputs
            .get("obj")
            .ok_or_else(|| anyhow::anyhow!("GCC side output has no object output"))?;
        let dump_base = default_dump_base(&parsed.input, &object.path)?;
        for suffix in default_reports {
            let mut filename = dump_base.clone();
            filename.push(suffix);
            invocation.output(&object.path.with_file_name(filename), false)?;
        }
        if implicit_dump {
            // Pass numbers vary by GCC version and optimization pipeline.
            // Restrict dynamic discovery to the selected object's directory
            // and dump base so replay includes only this action's reports.
            let directory = object
                .path
                .parent()
                .filter(|parent| !parent.as_os_str().is_empty())
                .unwrap_or(Path::new("."))
                .canonicalize()?;
            let prefix = dump_base
                .to_str()
                .ok_or_else(|| anyhow::anyhow!("non-UTF-8 GCC dump base"))?;
            invocation.dynamic_outputs = Some(DynamicOutputs {
                directory: directory.to_string_lossy().into_owned(),
                prefix: format!("{prefix}."),
                suffix: String::new(),
                nested_prefixes: Vec::new(),
            });
        }
    }

    for path in explicit_reports {
        invocation.output(&path, false)?;
    }
    if ada_specs {
        // GCC emits Ada specs in the working directory even when the
        // object is placed elsewhere. The scope lock excludes other
        // wrapped writers while we attribute changed .ads files.
        invocation.dynamic_outputs = Some(DynamicOutputs {
            directory: cwd.to_string_lossy().into_owned(),
            prefix: String::new(),
            suffix: ".ads".into(),
            nested_prefixes: Vec::new(),
        });
    }
    Ok(())
}

fn classify_dump_or_opt_info(
    arg: &str,
    invocation: &mut Invocation,
    default_reports: &mut BTreeSet<&'static str>,
    implicit_dump: &mut bool,
    ada_specs: &mut bool,
) -> Result<()> {
    if let Some((_, destination)) = arg.split_once('=') {
        if arg.starts_with("-fdump-final-insns=") && destination == "." {
            default_reports.insert(".gkd");
        } else if !matches!(destination, "stdout" | "stderr" | "-") {
            invocation.output(Path::new(destination), false)?;
        }
        return Ok(());
    }

    if !arg.starts_with("-fdump-") {
        return Ok(());
    }
    if matches!(
        arg,
        "-fdump-noaddr"
            | "-fdump-unnumbered"
            | "-fdump-unnumbered-links"
            | "-fdump-internal-locations"
            | "-fdump-passes"
    ) {
        // These change dump formatting or write only stderr;
        // they do not create another compiler output file.
        return Ok(());
    }
    if arg == "-fdump-final-insns" {
        default_reports.insert(".gkd");
        return Ok(());
    }
    if matches!(arg, "-fdump-ada-spec" | "-fdump-ada-spec-slim") {
        // The binding generator names specs after every input
        // header, including transitive headers, in the cwd.
        *ada_specs = true;
        return Ok(());
    }

    // GCC's analyzer dumps use the same object-adjacent dump
    // base for textual, graph, and compressed JSON outputs.
    ensure!(
        arg.starts_with("-fdump-tree-")
            || arg.starts_with("-fdump-rtl-")
            || arg.starts_with("-fdump-ipa-")
            || arg.starts_with("-fdump-lang-")
            || arg.starts_with("-fdump-analyzer")
            || arg.starts_with("-fdump-statistics")
            || matches!(arg, "-fdump-debug" | "-fdump-earlydebug"),
        "GCC dump option has an untracked side output"
    );
    *implicit_dump = true;
    Ok(())
}

fn default_dump_base(input: &Path, object: &Path) -> Result<OsString> {
    let mut base = object
        .file_stem()
        .ok_or_else(|| anyhow::anyhow!("GCC side output has no object stem"))?
        .to_os_string();
    if let Some(suffix) = input.extension() {
        base.push(".");
        base.push(suffix);
    }
    Ok(base)
}

enum DiagnosticSink {
    Text,
    DefaultFile(&'static str),
    File(PathBuf),
}

fn diagnostic_sink(specification: &str) -> Result<DiagnosticSink> {
    let (scheme, parameters) = specification.split_once(':').unwrap_or((specification, ""));
    let suffix = match scheme {
        "text" => None,
        "sarif" => Some(".sarif"),
        "experimental-html" => Some(".html"),
        _ => anyhow::bail!("unknown GCC diagnostic output sink"),
    };
    let mut file = None;
    if !parameters.is_empty() {
        for parameter in parameters.split(',') {
            let (key, value) = parameter
                .split_once('=')
                .ok_or_else(|| anyhow::anyhow!("invalid GCC diagnostic output parameter"))?;
            if key == "file" && suffix.is_some() {
                ensure!(!value.is_empty(), "GCC diagnostic output filename is empty");
                file = Some(PathBuf::from(value));
                continue;
            }
            let supported = match scheme {
                "text" => matches!(
                    key,
                    "color" | "show-nesting" | "show-nesting-locations" | "show-nesting-levels"
                ),
                "sarif" => matches!(key, "serialization" | "version" | "state-graphs"),
                // Diagram SVG is embedded in the HTML file. PATH selects dot
                // and is already part of the action identity.
                "experimental-html" => matches!(
                    key,
                    "css"
                        | "javascript"
                        | "show-state-diagrams"
                        | "show-graph-dot-src"
                        | "show-graph-sarif"
                ),
                _ => false,
            } || key == "cfgs";
            ensure!(supported, "unknown GCC diagnostic output parameter");
        }
    }
    Ok(match (suffix, file) {
        (_, Some(path)) => DiagnosticSink::File(path),
        (Some(suffix), None) => DiagnosticSink::DefaultFile(suffix),
        (None, None) => DiagnosticSink::Text,
    })
}

fn uses_custom_dump_naming(args: &[String]) -> bool {
    args.iter().any(|arg| {
        matches!(
            arg.as_str(),
            "-dumpbase" | "--dumpbase" | "-dumpdir" | "--dumpdir"
        ) || arg.starts_with("--dumpbase=")
            || arg.starts_with("--dumpdir=")
    })
}

pub(super) fn is_gcc_debug_dump_arg(arg: &str) -> bool {
    // GCC treats -dumpbase=foo as joined -d debug letters. Only the separate
    // -dumpbase foo form changes the dump basename.
    arg.starts_with("-d") && arg.len() > 2 && !matches!(arg, "-dumpbase" | "-dumpdir")
}

#[cfg(test)]
mod tests {
    use super::*;
    use accache_frontend::compiler::{c::CCompilerKind, gcc};

    fn parse_gcc_args(args: &[&str]) -> ParsedArguments {
        let raw: Vec<OsString> = args.iter().map(OsString::from).collect();
        match gcc::parse_arguments(&raw, Path::new("."), gcc::ARGS, false, CCompilerKind::Gcc) {
            accache_frontend::compiler::CompilerArguments::Ok(parsed) => parsed,
            other => panic!("expected cacheable GCC compile, got {other:?}"),
        }
    }

    fn strings_vec(items: &[&str]) -> Vec<String> {
        items.iter().map(|item| (*item).to_owned()).collect()
    }

    #[test]
    fn discover_gcc_reports_registers_sarif_opt_records_and_explicit_dumps() {
        let dir = tempfile::tempdir().expect("tempdir");
        let parsed = parse_gcc_args(&["-c", "src/foo.c", "-o", "foo.o"]);

        let mut invocation = Invocation::empty_for_test();
        discover_gcc_reports(
            &strings_vec(&[
                "-c",
                "src/foo.c",
                "-o",
                "foo.o",
                "-fdiagnostics-format=sarif-file",
                "-fsave-optimization-record",
                "-fdiagnostics-add-output=sarif:file=explicit.sarif",
                "-fopt-info-vec=vec.txt",
                "-fopt-info-missed=stderr",
            ]),
            &parsed,
            dir.path(),
            &mut invocation,
        )
        .expect("discover reports");

        assert!(invocation.outputs.contains(&"foo.c.sarif".to_owned()));
        assert!(
            invocation
                .outputs
                .contains(&"foo.c.opt-record.json.gz".to_owned())
        );
        assert!(invocation.outputs.contains(&"explicit.sarif".to_owned()));
        assert!(invocation.outputs.contains(&"vec.txt".to_owned()));
        assert!(!invocation.outputs.iter().any(|out| out == "stderr"));

        // `-fno-save-optimization-record` cancels an earlier `-fsave-optimization-record`.
        let mut cancelled = Invocation::empty_for_test();
        discover_gcc_reports(
            &strings_vec(&[
                "-c",
                "src/foo.c",
                "-o",
                "foo.o",
                "-fsave-optimization-record",
                "-fno-save-optimization-record",
            ]),
            &parsed,
            dir.path(),
            &mut cancelled,
        )
        .expect("cancelled opt record");
        assert!(cancelled.outputs.is_empty());
    }

    #[test]
    fn discover_gcc_reports_tracks_ada_specs_and_rejects_unreplayable_or_conflicting_flags() {
        let dir = tempfile::tempdir().expect("tempdir");
        let parsed = parse_gcc_args(&["-c", "foo.c", "-o", "foo.o"]);

        let mut ada_inv = Invocation::empty_for_test();
        discover_gcc_reports(
            &strings_vec(&["-c", "foo.c", "-o", "foo.o", "-fdump-ada-spec"]),
            &parsed,
            dir.path(),
            &mut ada_inv,
        )
        .expect("ada spec dynamic outputs");
        let dynamic = ada_inv
            .dynamic_outputs
            .as_ref()
            .expect("dynamic outputs for Ada specs");
        assert_eq!(dynamic.suffix, ".ads");

        // Combining Ada specs with implicit object-adjacent dumps fails closed.
        assert!(
            discover_gcc_reports(
                &strings_vec(&["-c", "foo.c", "-o", "foo.o", "-fdump-ada-spec", "-fdump-tree-all"]),
                &parsed,
                dir.path(),
                &mut Invocation::empty_for_test(),
            )
            .is_err()
        );

        // Timing, analyzer stderr, and custom dump naming with reports are rejected.
        assert!(
            discover_gcc_reports(
                &strings_vec(&["-c", "foo.c", "-o", "foo.o", "-time"]),
                &parsed,
                dir.path(),
                &mut Invocation::empty_for_test(),
            )
            .is_err()
        );
        assert!(
            discover_gcc_reports(
                &strings_vec(&["-c", "foo.c", "-o", "foo.o", "-fdump-analyzer-stderr"]),
                &parsed,
                dir.path(),
                &mut Invocation::empty_for_test(),
            )
            .is_err()
        );
        assert!(
            discover_gcc_reports(
                &strings_vec(&[
                    "-c",
                    "foo.c",
                    "-o",
                    "foo.o",
                    "-dumpbase",
                    "custom",
                    "-fdiagnostics-format=sarif-file"
                ]),
                &parsed,
                dir.path(),
                &mut Invocation::empty_for_test(),
            )
            .is_err()
        );
    }
}
