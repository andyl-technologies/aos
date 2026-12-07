//! Private dependency-probe argument construction and assembler side-output tracking.

use super::{gcc_driver_depfile, gcc_reports::is_gcc_debug_dump_arg};
use crate::{
    compiler::{Invocation, output_name, strings},
    model::Manifest,
};
use accache_frontend::compiler::{
    Language,
    c::ParsedArguments,
    args::{ArgDisposition, ArgsIter, Argument},
    clang, gcc,
};
use anyhow::{Result, ensure};
use std::{
    ffi::OsString,
    path::{Path, PathBuf},
};

#[allow(clippy::too_many_arguments)]
pub(super) fn configure_dependency_probe(
    invocation: &mut Invocation,
    parsed: &ParsedArguments,
    expanded: &[String],
    common: &[String],
    preprocessing: &[String],
    cc1_depfile: Option<&Path>,
    gcc_depfile: Option<&Path>,
    manifest: &Manifest,
    is_clang: bool,
) -> Result<()> {
    let parsed_depfile = parsed.outputs.get("d").map(|output| output.path.as_path());
    let (preprocessing, forwarded_depfile, mixed_clang_depfile) =
        probe_preprocessor_args(preprocessing, invocation, is_clang, parsed_depfile)?;

    reconcile_forwarded_depfiles(
        invocation,
        parsed,
        expanded,
        parsed_depfile,
        forwarded_depfile.as_deref(),
        gcc_depfile,
        mixed_clang_depfile,
    )?;

    let mut scan = Vec::new();
    if let Some(language) = if is_clang {
        parsed.language.to_clang_arg()
    } else {
        parsed.language.to_gcc_arg()
    } {
        scan.extend(["-x".into(), language.into()]);
    }

    filter_common_scan_args(common, expanded, parsed, invocation, is_clang, &mut scan)?;
    scan.extend(preprocessing);
    scan.extend(strings(parsed.arch_args.clone())?);

    if !configure_language_probe(invocation, parsed, manifest, is_clang, &mut scan)? {
        return Ok(());
    }

    if parsed.double_dash_input {
        scan.push("--".into());
    }
    scan.push(parsed.input.to_string_lossy().into_owned());
    invocation.scan_args = Some(scan);

    // A missing -MF still produces the conventional object-adjacent depfile.
    if expanded
        .iter()
        .any(|arg| matches!(arg.as_str(), "-MD" | "-MMD"))
        && parsed.language.needs_c_preprocessing()
        && forwarded_depfile.is_none()
        && !parsed.outputs.contains_key("d")
        && cc1_depfile.is_none()
        && gcc_depfile.is_none()
        && let Some(object) = parsed.outputs.get("obj")
    {
        invocation.output(&object.path.with_extension("d"), false)?;
    }
    Ok(())
}

fn reconcile_forwarded_depfiles(
    invocation: &mut Invocation,
    parsed: &ParsedArguments,
    expanded: &[String],
    parsed_depfile: Option<&Path>,
    forwarded_depfile: Option<&Path>,
    gcc_depfile: Option<&Path>,
    mixed_clang_depfile: bool,
) -> Result<()> {
    if mixed_clang_depfile {
        // Clang uses the object-adjacent or driver -MF destination when a
        // forwarded dependency request also carries CPP flags. The named
        // -Wp destination is ignored in that form.
        let object = parsed
            .outputs
            .get("obj")
            .ok_or_else(|| anyhow::anyhow!("Clang mixed -Wp has no object output"))?;
        let actual =
            gcc_driver_depfile(expanded).unwrap_or_else(|| object.path.with_extension("d"));
        let actual_name = output_name(&actual)?;
        if let Some(path) = parsed_depfile {
            let parsed_name = output_name(path)?;
            if parsed_name != actual_name {
                invocation.outputs.retain(|name| name != &parsed_name);
                invocation.optional_outputs.remove(&parsed_name);
            }
        }
        if !invocation.outputs.contains(&actual_name) {
            invocation.output(&actual, false)?;
        }
    }

    if let (Some(forwarded), Some(path)) = (forwarded_depfile, gcc_depfile) {
        // A CPP-level dependency request takes precedence over the driver's
        // -MF even when the joined -MF appears later on the command line.
        let output = output_name(path)?;
        if output != output_name(forwarded)? {
            invocation.outputs.retain(|name| name != &output);
            invocation.optional_outputs.remove(&output);
        }
    }
    Ok(())
}

fn filter_common_scan_args(
    common: &[String],
    expanded: &[String],
    parsed: &ParsedArguments,
    invocation: &mut Invocation,
    is_clang: bool,
    scan: &mut Vec<String>,
) -> Result<()> {
    // Diagnostics and auxiliary outputs from the probe belong to its private
    // temporary directory, never to the caller's final output destinations.
    let clang_z_spellings = collect_clang_z_spellings(expanded, is_clang)?;
    let mut clang_z_index = 0;
    let mut assembler_depfile = false;
    let mut assembler_listing_file = false;
    let mut index = 0;

    while index < common.len() {
        let arg = &common[index];
        if is_clang
            && let Some(value) = arg.strip_prefix("-z")
            && !value.is_empty()
        {
            // The pinned parser normalizes every two-letter option to a
            // joined spelling. Clang accepts `-z now` but rejects `-znow`,
            // so replay the original shape in the private dependency probe.
            let separated = clang_z_spellings
                .get(clang_z_index)
                .ok_or_else(|| anyhow::anyhow!("Clang -z spelling was not preserved"))?;
            clang_z_index += 1;
            if *separated {
                scan.extend(["-z".into(), value.into()]);
            } else {
                scan.push(arg.clone());
            }
            index += 1;
            continue;
        }
        if is_clang
            && arg == "-fplugin"
            && let Some(path) = common.get(index + 1)
        {
            // The pinned frontend normalizes this joined Clang option into
            // two argv entries. Clang rejects that form, so reconstruct the
            // original spelling for the private dependency probe.
            scan.push(format!("-fplugin={path}"));
            index += 2;
            continue;
        }
        if arg == "-Xassembler" && common.get(index + 1).is_some_and(|next| next == "--MD") {
            ensure!(
                parsed.uses_external_assembler && !assembler_depfile,
                "assembler dependency output cannot be tracked"
            );
            ensure!(
                common
                    .get(index + 2)
                    .is_some_and(|next| next == "-Xassembler"),
                "assembler dependency output has no filename"
            );
            let path = common
                .get(index + 3)
                .ok_or_else(|| anyhow::anyhow!("assembler dependency output has no filename"))?;
            invocation.output(Path::new(path), false)?;
            assembler_depfile = true;
            index += 4;
            continue;
        }
        if arg == "-Xassembler"
            && let Some(option) = common.get(index + 1)
            && let Some(listing) = assembler_listing_option(option)
        {
            ensure!(
                parsed.uses_external_assembler,
                "assembler listing requires an external assembler"
            );
            ensure!(
                !listing.timestamped,
                "assembler general listing contains a timestamp"
            );
            if let Some(path) = listing.output {
                ensure!(
                    !assembler_listing_file && !path.is_empty(),
                    "assembler listing output cannot be tracked"
                );
                invocation.output(Path::new(path), false)?;
                assembler_listing_file = true;
            }
            index += 2;
            continue;
        }
        if let Some(payload) = arg.strip_prefix("-Wa,")
            && handle_wa_payload(
                payload,
                parsed,
                invocation,
                &mut assembler_depfile,
                &mut assembler_listing_file,
                scan,
            )?
        {
            index += 1;
            continue;
        }
        if matches!(
            arg.as_str(),
            "--serialize-diagnostics" | "-serialize-diagnostics" | "-aux-info"
        ) {
            index += 2;
            continue;
        }
        if should_drop_probe_arg(arg, is_clang) {
            index += 1;
            continue;
        }
        scan.push(arg.clone());
        index += 1;
    }

    ensure!(
        clang_z_index == clang_z_spellings.len(),
        "Clang -z spelling was not preserved"
    );
    Ok(())
}

fn collect_clang_z_spellings(expanded: &[String], is_clang: bool) -> Result<Vec<bool>> {
    if !is_clang {
        return Ok(Vec::new());
    }
    let mut spellings = Vec::new();
    for argument in ArgsIter::new(
        expanded.iter().map(|arg| OsString::from(arg.as_str())),
        (&gcc::ARGS[..], &clang::ARGS[..]),
    )
    .with_double_dashes()
    {
        if let Argument::WithValue("-z", _, disposition) = argument? {
            spellings.push(matches!(disposition, ArgDisposition::CanBeConcatenated(_)));
        }
    }
    Ok(spellings)
}

fn handle_wa_payload(
    payload: &str,
    parsed: &ParsedArguments,
    invocation: &mut Invocation,
    assembler_depfile: &mut bool,
    assembler_listing_file: &mut bool,
    scan: &mut Vec<String>,
) -> Result<bool> {
    let mut fields = payload.split(',');
    let mut preserved = Vec::new();
    let mut output = None;
    let mut listing_file = None;
    let mut has_listing = false;

    while let Some(field) = fields.next() {
        if field == "--MD" {
            ensure!(output.is_none(), "multiple assembler dependency outputs");
            output = Some(
                fields
                    .next()
                    .ok_or_else(|| anyhow::anyhow!("assembler dependency output has no filename"))?,
            );
        } else if let Some(listing) = assembler_listing_option(field) {
            ensure!(
                !listing.timestamped,
                "assembler general listing contains a timestamp"
            );
            has_listing = true;
            if let Some(path) = listing.output {
                ensure!(listing_file.is_none(), "multiple assembler listing outputs");
                listing_file = Some(path);
            }
        } else {
            preserved.push(field);
        }
    }

    if output.is_none() && !has_listing {
        return Ok(false);
    }

    ensure!(
        parsed.uses_external_assembler,
        "assembler side output requires an external assembler"
    );
    if let Some(path) = output {
        ensure!(
            !*assembler_depfile && !path.is_empty(),
            "assembler dependency output cannot be tracked"
        );
        invocation.output(Path::new(path), false)?;
        *assembler_depfile = true;
    }
    if let Some(path) = listing_file {
        ensure!(
            !*assembler_listing_file && !path.is_empty(),
            "assembler listing output cannot be tracked"
        );
        invocation.output(Path::new(path), false)?;
        *assembler_listing_file = true;
    }
    if !preserved.is_empty() {
        scan.push(format!("-Wa,{}", preserved.join(",")));
    }
    Ok(true)
}

fn should_drop_probe_arg(arg: &str, is_clang: bool) -> bool {
    if is_clang {
        return arg.starts_with("-foptimization-record-passes=")
            || arg == "-fsave-optimization-record";
    }
    arg.starts_with("-aux-info=")
        || (arg.starts_with("-MF") && arg.len() > 3)
        || arg.starts_with("-fdump-")
        || arg.starts_with("-fopt-info")
        || arg == "-fsave-optimization-record"
        || is_gcc_debug_dump_arg(arg)
        || arg == "-fdiagnostics-format=sarif-file"
        || arg.starts_with("-fdiagnostics-add-output")
        || arg.starts_with("-fdiagnostics-set-output")
}

/// Appends language-specific scan flags; returns `false` when no scan command
/// should be scheduled (Clang raw assembler or already-preprocessed C/C++).
fn configure_language_probe(
    invocation: &mut Invocation,
    parsed: &ParsedArguments,
    manifest: &Manifest,
    is_clang: bool,
    scan: &mut Vec<String>,
) -> Result<bool> {
    if parsed.language == Language::Assembler {
        // Native assembler includes are invisible to the C preprocessor. Run
        // the assembler in the probe directory and request its dependency file.
        scan.push("-c".into());
        scan.extend([
            "-o".into(),
            invocation
                ._temporary
                .path()
                .join("probe.o")
                .to_string_lossy()
                .into_owned(),
        ]);
        if is_clang {
            // Clang's integrated assembler has no dependency-file interface.
            // Its declared read trees account for .include/.incbin inputs.
            invocation.extension_reads(manifest)?;
            return Ok(false);
        }
        scan.push(format!("-Wa,--MD,{}", invocation.dependencies.display()));
        return Ok(true);
    }

    if parsed.language.needs_c_preprocessing() {
        if is_clang {
            if parsed.language == Language::AssemblerToPreprocess {
                // Clang's integrated assembler cannot emit .include deps.
                invocation.extension_reads(manifest)?;
            } else {
                invocation.assembly_read_roots_if_directive =
                    Some(manifest.read_roots.iter().map(PathBuf::from).collect());
            }
        } else {
            configure_assembly_scan(invocation, scan, &parsed.input, parsed.double_dash_input);
            invocation.assembly_probe_if_directive =
                parsed.language != Language::AssemblerToPreprocess;
        }
        scan.extend([
            "-E".into(),
            "-fpch-preprocess".into(),
            "-MD".into(),
            "-MF".into(),
            invocation.dependencies.to_string_lossy().into_owned(),
        ]);
        invocation.scan_stdout = true;
        return Ok(true);
    }

    // Already preprocessed inputs have no header discovery step. Their
    // contents and all explicit extra files remain action-key inputs.
    ensure!(
        matches!(
            parsed.language,
            Language::CPreprocessed | Language::CxxPreprocessed
        ),
        "unsupported GCC/Clang language driver"
    );
    invocation.assembly_directive_input = Some(parsed.input.clone());
    if is_clang {
        invocation.assembly_read_roots_if_directive =
            Some(manifest.read_roots.iter().map(PathBuf::from).collect());
    } else {
        configure_assembly_scan(invocation, scan, &parsed.input, parsed.double_dash_input);
        invocation.assembly_probe_if_directive = true;
    }
    Ok(false)
}

struct AssemblerListing<'a> {
    output: Option<&'a str>,
    timestamped: bool,
}

fn assembler_listing_option(option: &str) -> Option<AssemblerListing<'_>> {
    let suffix = option.strip_prefix("-a")?;
    let (letters, destination) = match suffix.split_once('=') {
        Some((letters, destination)) => (letters, Some(destination)),
        None => (suffix, None),
    };
    letters
        .chars()
        .all(|letter| "cdghilmns".contains(letter))
        .then_some(AssemblerListing {
            output: destination,
            timestamped: letters.contains('g'),
        })
}

fn probe_preprocessor_args(
    arguments: &[String],
    invocation: &mut Invocation,
    is_clang: bool,
    parsed_depfile: Option<&Path>,
) -> Result<(Vec<String>, Option<PathBuf>, bool)> {
    let mut probe = Vec::new();
    let mut forwarded_depfile = None;
    let mut mixed_clang_depfile = false;
    let mut index = 0;

    while index < arguments.len() {
        let argument = &arguments[index];
        if let Some(payload) = argument.strip_prefix("-Wp,") {
            let mut fields = payload.split(',');
            let mut preserved = Vec::new();
            let mut requested_depfile = None;
            while let Some(field) = fields.next() {
                match field {
                    "-MD" | "-MMD" => {
                        let filename = fields.next().ok_or_else(|| {
                            anyhow::anyhow!("-Wp dependency output has no filename")
                        })?;
                        ensure!(!filename.is_empty(), "-Wp dependency output has no filename");
                        requested_depfile = Some(filename);
                    }
                    "-M" | "-MM" | "-MF" | "-MG" => {
                        anyhow::bail!("untracked -Wp dependency output option")
                    }
                    _ => preserved.push(field),
                }
            }
            if let Some(filename) = requested_depfile {
                ensure!(
                    forwarded_depfile.is_none() && !mixed_clang_depfile,
                    "multiple forwarded dependency outputs cannot be tracked"
                );
                if is_clang && !preserved.is_empty() {
                    mixed_clang_depfile = true;
                } else {
                    forwarded_depfile = Some(filename);
                }
            }
            if !preserved.is_empty() {
                // Other forwarded CPP options still affect dependency
                // discovery. Remove only the caller-visible depfile request.
                probe.push(format!("-Wp,{}", preserved.join(",")));
            }
            index += 1;
            continue;
        }
        if argument == "-Xpreprocessor" {
            match arguments.get(index + 1).map(String::as_str) {
                Some("-MD" | "-MMD") => {
                    ensure!(
                        !is_clang,
                        "Clang direct preprocessor depfile option is unsupported"
                    );
                    ensure!(
                        arguments
                            .get(index + 2)
                            .is_some_and(|next| next == "-Xpreprocessor"),
                        "direct preprocessor dependency output has no filename"
                    );
                    let filename = arguments.get(index + 3).ok_or_else(|| {
                        anyhow::anyhow!("direct preprocessor dependency output has no filename")
                    })?;
                    forwarded_depfile = Some(filename);
                    index += 4;
                    continue;
                }
                Some("-M" | "-MM" | "-MF" | "-MG") => {
                    anyhow::bail!("untracked direct preprocessor dependency output option")
                }
                _ => {}
            }
        }
        probe.push(argument.clone());
        index += 1;
    }

    let forwarded_depfile = forwarded_depfile.map(PathBuf::from);
    if let Some(filename) = &forwarded_depfile {
        // The frontend can infer source.d from a forwarded -MD, but GCC
        // writes only the destination consumed by CPP. Replace that inferred
        // output so publication never expects a file the compiler did not make.
        if let Some(path) = parsed_depfile {
            let path = output_name(path)?;
            invocation.outputs.retain(|output| output != &path);
            invocation.optional_outputs.remove(&path);
        }
        invocation.output(filename, false)?;
    }

    Ok((probe, forwarded_depfile, mixed_clang_depfile))
}

fn configure_assembly_scan(
    invocation: &mut Invocation,
    base: &[String],
    input: &Path,
    double_dash_input: bool,
) {
    let mut scan = base.to_vec();
    scan.extend([
        "-c".into(),
        "-save-temps=obj".into(),
        "-o".into(),
        invocation
            ._temporary
            .path()
            .join("probe.o")
            .to_string_lossy()
            .into_owned(),
        format!("-Wa,--MD,{}", invocation.assembly_dependencies.display()),
    ]);
    if double_dash_input {
        scan.push("--".into());
    }
    scan.push(input.to_string_lossy().into_owned());
    invocation.assembly_scan_args = Some(scan);
}
