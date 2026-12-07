//! Rust output discovery, native dependencies, and extension read contracts.

use super::{Invocation, llvm, parsed, strings};
use crate::model::{DynamicOutputs, Manifest, command};
use accache_frontend::compiler::rust;
use anyhow::{Result, ensure};
use std::{
    collections::BTreeMap,
    ffi::OsString,
    path::{Path, PathBuf},
};

pub(super) fn configure(
    invocation: &mut Invocation,
    compiler: &str,
    args: &[String],
    environment: &BTreeMap<String, String>,
    manifest: &Manifest,
) -> Result<()> {
    let arguments: Vec<_> = args.iter().map(OsString::from).collect();
    let parsed = parsed(rust::parse_arguments(&arguments, &std::env::current_dir()?))?;
    let expanded = strings(rust::ExpandResponseFile::new(
        &std::env::current_dir()?,
        &arguments,
    ))?;
    if let Some(option) = invocation_specific_unstable_option(&expanded) {
        // These diagnostic switches produce unlisted files or report live
        // timings. Replaying an object alone would silently lose the report.
        anyhow::bail!("Rust -Z{option} has invocation-specific output");
    }
    if let Some(option) = nonstandard_compilation_option(&expanded) {
        anyhow::bail!("Rust -Z{option} changes the compilation or output contract");
    }
    if let Some(backend) = unstable_options(&expanded)
        .filter_map(|option| option.strip_prefix("codegen-backend="))
        .last()
    {
        ensure!(!backend.is_empty(), "Rust codegen backend is empty");
        if backend != "llvm" {
            let path = Path::new(backend);
            // A runtime codegen library can read files absent from rustc's
            // dep-info. Only the pinned built-in LLVM backend is covered by
            // the compiler closure without an extension read contract.
            invocation.extra_inputs.insert(path.into());
            invocation.extension_reads(manifest)?;
        }
    }
    let saves_temps = saves_temporary_outputs(&expanded);
    let output_directory = parsed.output_dir.canonicalize()?;
    invocation.rust_output_directory = Some(output_directory.to_string_lossy().into_owned());
    invocation.rust_save_temps = saves_temps;
    let mut print_args = invocation
        .execution_args
        .as_deref()
        .unwrap_or(args)
        .to_vec();
    print_args.push("--print=file-names".into());
    let names = command(compiler, &print_args, environment).output()?;
    ensure!(names.status.success(), "rustc output discovery failed");
    let printed_names = String::from_utf8(names.stdout)?;
    for name in printed_names.lines() {
        let name = Path::new(name);
        ensure!(
            name.components().count() == 1,
            "unexpected rustc output name"
        );
        if parsed.emit.contains("link") {
            invocation.output(&parsed.output_dir.join(name), false)?;
        }
        if parsed.emit.contains("metadata") {
            invocation.output(&parsed.output_dir.join(name.with_extension("rmeta")), false)?;
        }
    }
    if saves_temps || (parsed.emit.contains("link") && unpacked_split_debug(&expanded)) {
        // rustc does not list saved bitcode, object, metadata, or .dwo files
        // in --print=file-names. Their leading stem follows the library name;
        // random metadata directories are captured separately under the
        // exclusive Rust output-directory lock.
        let library = printed_names
            .lines()
            .find(|name| name.ends_with(".rlib") || name.ends_with(".a"))
            .ok_or_else(|| anyhow::anyhow!("Rust side files have no library output name"))?;
        let stem = Path::new(library)
            .file_stem()
            .and_then(|stem| stem.to_str())
            .and_then(|stem| stem.strip_prefix("lib"))
            .ok_or_else(|| anyhow::anyhow!("unexpected Rust library output name"))?;
        invocation.dynamic_outputs = Some(DynamicOutputs {
            directory: output_directory.to_string_lossy().into_owned(),
            prefix: format!("{stem}."),
            suffix: if saves_temps { "" } else { ".dwo" }.into(),
            nested_prefixes: if saves_temps {
                vec!["rmeta".into(), "rustc".into()]
            } else {
                Vec::new()
            },
        });
    }
    for extra in [parsed.dep_info.as_ref(), parsed.gcno.as_ref()]
        .into_iter()
        .flatten()
    {
        invocation.output(&parsed.output_dir.join(extra), false)?;
    }
    invocation
        .extra_inputs
        .extend(parsed.externs.iter().cloned());
    invocation
        .extra_inputs
        .extend(parsed.staticlibs.iter().cloned());
    invocation
        .extra_inputs
        .extend(parsed.target_json.iter().cloned());
    invocation
        .extra_inputs
        .extend(parsed.profile.iter().cloned());
    let proc_macro_consumer = parsed.externs.iter().any(|path| {
        matches!(
            path.extension().and_then(|suffix| suffix.to_str()),
            Some("so" | "dylib" | "dll")
        )
    });

    if proc_macro_consumer {
        // A proc macro can inspect RUSTC_BOOTSTRAP and emit a different file
        // read or crate reference during the -Z probe. Use rustc's unmodified
        // environment for discovery and inventory its crate search paths.
        // Separate these actions from older keys that used the altered probe.
        invocation.kind = "rust-sccache-8396f020-v3".into();
        invocation
            .read_dirs
            .extend(parsed.crate_link_paths.iter().cloned());
    }

    // These unstable inputs are not necessarily listed in rustc's depfile.
    for option in unstable_options(&expanded) {
        if let Some(path) = option.strip_prefix("profile-sample-use=") {
            ensure!(!path.is_empty(), "Rust sample profile path is empty");
            invocation.extra_inputs.insert(path.into());
        }
        if let Some(paths) = option.strip_prefix("sanitizer-dataflow-abilist=") {
            for path in paths.split(',') {
                ensure!(!path.is_empty(), "Rust sanitizer ABI list path is empty");
                invocation.extra_inputs.insert(path.into());
            }
        }
        if let Some(paths) = option.strip_prefix("llvm-plugins=") {
            // rustc splits this option on whitespace and loads each library
            // during codegen. Neither the libraries nor their own file reads
            // appear in the generated dep-info.
            ensure!(!paths.trim().is_empty(), "Rust LLVM plugin list is empty");
            for path in paths.split_whitespace() {
                invocation.extra_inputs.insert(path.into());
            }
            invocation.extension_reads(manifest)?;
        }
    }
    for option in codegen_options(&expanded) {
        let Some(llvm_args) = option.strip_prefix("llvm-args=") else {
            continue;
        };
        let llvm_effects = llvm::file_effects(
            &llvm_args.split_whitespace().collect::<Vec<_>>(),
            "Rust",
            manifest,
        )?;
        invocation.extra_inputs.extend(llvm_effects.inputs);
        for path in llvm_effects.outputs {
            invocation.output(&path, false)?;
        }
    }

    // The dep-info probe below names the crate artifacts rustc actually read,
    // including transitive rlibs and sysroot metadata. Scanning every -L
    // dependency directory would include unrelated crates that Cargo builds
    // concurrently, making almost every application action unpublishable.
    let mut index = 0;
    while index < expanded.len() {
        let arg = &expanded[index];
        let search = if arg == "-L" {
            index += 1;
            expanded.get(index).map(String::as_str)
        } else {
            arg.strip_prefix("-L")
        };
        if let Some(search) = search {
            let (kind, path) = search.split_once('=').unwrap_or(("all", search));
            if matches!(kind, "native" | "all") {
                // Native search directories may affect staticlib outputs even
                // when a native archive is absent from rustc's dep-info.
                invocation.read_dirs.insert(path.into());
            }
        }
        index += 1;
    }
    // Macro executables can read files beyond rustc's dep-info. The Nix caller
    // must declare those read roots; their full contents are fingerprinted.
    if proc_macro_consumer {
        invocation.extension_reads(manifest)?;
        for variable in ["OUT_DIR", "CARGO_MANIFEST_DIR"] {
            if let Some(path) = environment.get(variable) {
                invocation.recursive_dirs.insert(path.into());
            }
        }
    }
    let mut scan = strings(parsed.command_args(true))?;
    scan.push(format!(
        "--emit=dep-info={}",
        invocation.dependencies.display()
    ));
    if !proc_macro_consumer {
        scan.push("-Zbinary-dep-depinfo=yes".into());
    }
    invocation.scan_args = Some(scan);
    Ok(())
}

/// Finds the target-directory lock for a Rust invocation that the frontend
/// cannot cache, including incremental compilations and final links.
///
/// # Errors
/// Returns an error when a response file or the selected output directory
/// cannot be read or represented by the cache.
pub(crate) fn bypass_output_directory(args: &[String]) -> Result<(String, bool)> {
    let cwd = std::env::current_dir()?;
    let arguments: Vec<_> = args.iter().map(OsString::from).collect();
    let expanded = strings(rust::ExpandResponseFile::new(&cwd, &arguments))?;
    let mut output_directory = cwd;

    let mut index = 0;
    while index < expanded.len() {
        let argument = &expanded[index];
        if argument == "--out-dir" {
            index += 1;
            if let Some(value) = expanded.get(index) {
                output_directory = PathBuf::from(value);
            }
        } else if let Some(value) = argument.strip_prefix("--out-dir=") {
            output_directory = PathBuf::from(value);
        }
        index += 1;
    }

    Ok((
        output_directory
            .canonicalize()?
            .to_string_lossy()
            .into_owned(),
        saves_temporary_outputs(&expanded),
    ))
}

fn saves_temporary_outputs(args: &[String]) -> bool {
    let mut enabled = false;
    for (index, arg) in args.iter().enumerate() {
        let value = if matches!(arg.as_str(), "-C" | "--codegen") {
            args.get(index + 1).map(String::as_str)
        } else {
            arg.strip_prefix("-C")
                .or_else(|| arg.strip_prefix("--codegen="))
        };
        if let Some(value) = value {
            if value == "save-temps" {
                enabled = true;
            } else if let Some(setting) = value.strip_prefix("save-temps=") {
                // rustc uses the last codegen setting when it is repeated.
                enabled = !matches!(setting, "no" | "false");
            }
        }
    }
    enabled
}

fn invocation_specific_unstable_option(args: &[String]) -> Option<&str> {
    for option in unstable_options(args) {
        let name = option.split_once('=').map_or(option, |(name, _)| name);
        if matches!(
            name,
            "self-profile"
                | "time-passes"
                | "time-llvm-passes"
                | "llvm-time-trace"
                | "dump-dep-graph"
                | "dump-mir"
                | "dump-mir-dataflow"
                | "dump-mir-graphviz"
                | "metrics-dir"
                | "nll-facts"
                | "dump-mono-stats"
                | "profile-closures"
                | "print-codegen-stats-json"
                | "remark-dir"
                | "split-dwarf-out-dir"
                | "temps-dir"
                | "write-long-types-to-disk"
        ) {
            return Some(name);
        }
    }
    None
}

fn nonstandard_compilation_option(args: &[String]) -> Option<&str> {
    unstable_options(args)
        .map(|option| option.split_once('=').map_or(option, |(name, _)| name))
        .find(|name| {
            matches!(
                *name,
                "no-analysis"
                    | "no-link"
                    | "link-only"
                    | "parse-crate-root-only"
                    | "unpretty"
            )
        })
}

fn unstable_options(args: &[String]) -> impl Iterator<Item = &str> {
    args.iter().enumerate().filter_map(|(index, arg)| {
        if arg == "-Z" {
            args.get(index + 1).map(String::as_str)
        } else {
            arg.strip_prefix("-Z")
        }
    })
}

fn codegen_options(args: &[String]) -> impl Iterator<Item = &str> {
    args.iter().enumerate().filter_map(|(index, arg)| {
        if matches!(arg.as_str(), "-C" | "--codegen") {
            args.get(index + 1).map(String::as_str)
        } else {
            arg.strip_prefix("-C")
                .or_else(|| arg.strip_prefix("--codegen="))
        }
    })
}

fn unpacked_split_debug(args: &[String]) -> bool {
    let mut unpacked = false;
    for (index, arg) in args.iter().enumerate() {
        let value = if matches!(arg.as_str(), "-C" | "--codegen") {
            args.get(index + 1).map(String::as_str)
        } else {
            arg.strip_prefix("-C")
                .or_else(|| arg.strip_prefix("--codegen="))
        };
        if let Some(setting) = value.and_then(|value| value.strip_prefix("split-debuginfo=")) {
            // rustc uses the last setting when a codegen option repeats.
            unpacked = setting == "unpacked";
        }
    }
    unpacked
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compiler::test_manifest;

    fn strings_vec(items: &[&str]) -> Vec<String> {
        items.iter().map(|item| (*item).to_owned()).collect()
    }

    #[test]
    fn rust_frontend_parses_emit_and_preserves_remap_path_prefix_for_probe() {
        let args: Vec<OsString> = [
            "--crate-name",
            "demo",
            "--crate-type",
            "rlib",
            "--emit=dep-info,metadata,link",
            "--remap-path-prefix=/build/src=/src",
            "--out-dir",
            "/tmp/out",
            "src/lib.rs",
        ]
        .into_iter()
        .map(OsString::from)
        .collect();

        let accache_frontend::compiler::CompilerArguments::Ok(parsed) =
            rust::parse_arguments(&args, Path::new("."))
        else {
            panic!("expected cacheable rustc invocation");
        };

        assert!(parsed.emit.contains("dep-info"));
        assert!(parsed.emit.contains("metadata"));
        assert!(parsed.emit.contains("link"));
        assert_eq!(parsed.dep_info, Some(PathBuf::from("demo.d")));

        let probe_args = strings(parsed.command_args(true)).expect("probe args");
        assert!(
            probe_args
                .windows(2)
                .any(|pair| pair == ["--remap-path-prefix", "/build/src=/src"]),
            "probe args must preserve --remap-path-prefix: {probe_args:?}"
        );
    }

    #[test]
    fn rust_configure_rejects_uncacheable_and_invocation_specific_options() {
        let manifest = test_manifest(Vec::new());
        let env = BTreeMap::new();

        for (label, args) in [
            (
                "self-profile",
                vec![
                    "--crate-name",
                    "demo",
                    "--crate-type=rlib",
                    "--emit=link",
                    "--out-dir=.",
                    "-Z",
                    "self-profile",
                    "lib.rs",
                ],
            ),
            (
                "no-link",
                vec![
                    "--crate-name",
                    "demo",
                    "--crate-type=rlib",
                    "--emit=link",
                    "--out-dir=.",
                    "-Zno-link",
                    "lib.rs",
                ],
            ),
            (
                "incremental",
                vec![
                    "--crate-name",
                    "demo",
                    "--crate-type=rlib",
                    "--emit=link",
                    "--out-dir=.",
                    "-C",
                    "incremental=/tmp/inc",
                    "lib.rs",
                ],
            ),
            (
                "binary crate-type",
                vec![
                    "--crate-name",
                    "demo",
                    "--crate-type=bin",
                    "--emit=link",
                    "--out-dir=.",
                    "main.rs",
                ],
            ),
            (
                "non-cacheable emit",
                vec![
                    "--crate-name",
                    "demo",
                    "--crate-type=rlib",
                    "--emit=llvm-ir",
                    "--out-dir=.",
                    "lib.rs",
                ],
            ),
        ] {
            let mut invocation = Invocation::empty_for_test();
            assert!(
                configure(&mut invocation, "rustc", &strings_vec(&args), &env, &manifest).is_err(),
                "expected rust::configure to reject {label}"
            );
        }
    }

    #[test]
    fn rust_codegen_helpers_follow_last_flag_precedence() {
        assert!(saves_temporary_outputs(&strings_vec(&["-C", "save-temps"])));
        assert!(!saves_temporary_outputs(&strings_vec(&[
            "-Csave-temps=yes",
            "--codegen=save-temps=no"
        ])));
        assert!(unpacked_split_debug(&strings_vec(&[
            "-Csplit-debuginfo=packed",
            "-C",
            "split-debuginfo=unpacked"
        ])));
        assert!(!unpacked_split_debug(&strings_vec(&[
            "-Csplit-debuginfo=unpacked",
            "--codegen=split-debuginfo=off"
        ])));
    }
}
