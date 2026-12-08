//! Plugin, prefix, profile, and environment-search input discovery for GCC and Clang.

use super::CCompileContext;
use super::super::Invocation;
use crate::model;
use anyhow::{Result, ensure};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};

pub(super) fn discover_compiler_inputs(
    invocation: &mut Invocation,
    context: &CCompileContext<'_>,
) -> Result<()> {
    if context
        .common
        .iter()
        .any(|arg| arg.contains("plugin") || arg == "-load")
    {
        invocation.extension_reads(context.manifest)?;
    }

    // -B can name a directory or a filename prefix for compiler subprograms.
    // Their contents matter even when the compiler path is fixed.
    for arg in context.common {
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
                    invocation.extension_reads(context.manifest)?;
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

    if !context.is_clang {
        discover_gcc_profile_and_env_dirs(invocation, context)?;
    }

    for pair in context.preprocessing.windows(2) {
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
    context: &CCompileContext<'_>,
) -> Result<()> {
    if context
        .expanded
        .iter()
        .any(|arg| arg == "-fbranch-probabilities")
    {
        // GCC omits gcda feedback files from its preprocessor depfile. The
        // object directory is the default profile search location.
        let profile_directory = context
            .expanded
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
                context
                    .parsed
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

    if let Some(path) = context.environment.get("COMPILER_PATH") {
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

    if let Some(prefix) = context.environment.get("GCC_EXEC_PREFIX") {
        // GCC derives both libexec and target-specific bin directories from
        // this prefix. Ask its driver for the actual subprogram search list.
        compiler_prefix_inputs(invocation, prefix)?;
        gcc_program_search_dirs(invocation, context.compiler, context.environment)?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compiler::test_manifest;
    use accache_frontend::compiler::{c::CCompilerKind, gcc};
    use std::ffi::OsString;

    fn parse_gcc_args(args: &[&str]) -> accache_frontend::compiler::c::ParsedArguments {
        let raw: Vec<OsString> = args.iter().map(OsString::from).collect();
        match gcc::parse_arguments(&raw, Path::new("."), gcc::ARGS, false, CCompilerKind::Gcc) {
            accache_frontend::compiler::CompilerArguments::Ok(parsed) => parsed,
            other => panic!("expected cacheable GCC compile, got {other:?}"),
        }
    }

    #[test]
    fn discover_compiler_inputs_tracks_profiles_pch_overlays_specs_and_compiler_path() {
        let dir = tempfile::tempdir().expect("tempdir");
        let tools_dir = dir.path().join("tools");
        let specs_dir = dir.path().join("specs");
        fs::create_dir(&tools_dir).expect("create tools dir");
        fs::create_dir(&specs_dir).expect("create specs dir");
        let specs_file = specs_dir.join("custom.specs");
        fs::write(&specs_file, "").expect("write specs");

        let parsed = parse_gcc_args(&["-c", "foo.c", "-o", "foo.o"]);
        let common = vec![
            "-fauto-profile".to_owned(),
            "-fprofile-sample-use=sample.prof".to_owned(),
            format!("-specs={}", specs_file.display()),
        ];
        let preprocessing = vec![
            "-include-pch".to_owned(),
            "precompiled.pch".to_owned(),
            "-ivfsoverlay".to_owned(),
            "vfs.yaml".to_owned(),
        ];
        let expanded = vec!["-c".into(), "foo.c".into(), "-o".into(), "foo.o".into()];
        let mut environment = BTreeMap::new();
        environment.insert(
            "COMPILER_PATH".to_owned(),
            tools_dir.to_string_lossy().into_owned(),
        );

        // `-specs=` requires declared `manifest.read_roots`.
        let empty_manifest = test_manifest(Vec::new());
        let empty_context = CCompileContext {
            compiler: "gcc",
            parsed: &parsed,
            expanded: &expanded,
            common: &common,
            preprocessing: &preprocessing,
            environment: &environment,
            manifest: &empty_manifest,
            is_clang: false,
        };
        assert!(
            discover_compiler_inputs(&mut Invocation::empty_for_test(), &empty_context).is_err()
        );

        // With `read_roots` declared, all implicit inputs and search dirs are tracked.
        let manifest = test_manifest(vec![dir.path().to_string_lossy().into_owned()]);
        let context = CCompileContext {
            compiler: "gcc",
            parsed: &parsed,
            expanded: &expanded,
            common: &common,
            preprocessing: &preprocessing,
            environment: &environment,
            manifest: &manifest,
            is_clang: false,
        };
        let mut invocation = Invocation::empty_for_test();
        discover_compiler_inputs(&mut invocation, &context).expect("discover compiler inputs");

        assert!(invocation.extra_inputs.contains(Path::new("fbdata.afdo")));
        assert!(invocation.extra_inputs.contains(Path::new("sample.prof")));
        assert!(invocation.extra_inputs.contains(&specs_file));
        assert!(invocation.extra_inputs.contains(Path::new("precompiled.pch")));
        assert!(invocation.extra_inputs.contains(Path::new("vfs.yaml")));
        assert!(invocation.recursive_dirs.contains(&specs_dir));
        assert!(invocation.read_dirs.contains(&tools_dir));
    }
}
