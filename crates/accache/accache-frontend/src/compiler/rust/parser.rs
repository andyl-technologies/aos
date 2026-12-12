//! `rustc` command-line argument classification and artifact resolution.

// Copyright 2016 Mozilla Foundation
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Adapted from sccache 8396f0209d74d496b7cb27cdf323cd3ff8d4a291.

use super::{
    ALLOWED_EMIT, ARGS,
    ArgData::{self, *},
    CrateTypes, ExpandResponseFile, ParsedArguments,
    arg_types::{
        ArgCodegen, ArgCrateTypes, ArgExtern, ArgLinkLibrary, ArgLinkPath, ArgTarget, ArgUnstable,
    },
};
use crate::compiler::{
    ColorMode, CompilerArguments, ParseStop,
    args::{ArgsIter, Argument, NormalizedDisposition},
};
use std::{
    collections::BTreeSet,
    ffi::{OsStr, OsString},
    fmt,
    path::{Path, PathBuf},
};

struct RustParseState {
    args: Vec<Argument<ArgData>>,
    emit: Option<BTreeSet<String>>,
    input: Option<OsString>,
    output_dir: Option<PathBuf>,
    crate_name: Option<String>,
    crate_types: CrateTypes,
    extra_filename: Option<String>,
    externs: Vec<PathBuf>,
    crate_link_paths: Vec<PathBuf>,
    static_lib_names: Vec<String>,
    static_link_paths: Vec<PathBuf>,
    color_mode: ColorMode,
    has_json: bool,
    profile: Option<String>,
    gcno: bool,
    target_json: Option<PathBuf>,
}

/// Parses a `rustc` command line and classifies whether the invocation is cacheable.
pub fn parse_arguments(arguments: &[OsString], cwd: &Path) -> CompilerArguments<ParsedArguments> {
    CompilerArguments::from_parse_result(parse_arguments_inner(arguments, cwd))
}

fn parse_arguments_inner(arguments: &[OsString], cwd: &Path) -> Result<ParsedArguments, ParseStop> {
    let mut state = RustParseState::new();
    state.parse_all(arguments, cwd)?;
    state.finish()
}

impl RustParseState {
    fn new() -> Self {
        Self {
            args: Vec::new(),
            emit: None,
            input: None,
            output_dir: None,
            crate_name: None,
            crate_types: CrateTypes {
                rlib: false,
                staticlib: false,
            },
            extra_filename: None,
            externs: Vec::new(),
            crate_link_paths: Vec::new(),
            static_lib_names: Vec::new(),
            static_link_paths: Vec::new(),
            color_mode: ColorMode::Auto,
            has_json: false,
            profile: None,
            gcno: false,
            target_json: None,
        }
    }

    fn parse_all(&mut self, arguments: &[OsString], cwd: &Path) -> Result<(), ParseStop> {
        // Expand `@` response files before parsing flags.
        let it = ExpandResponseFile::new(cwd, arguments);

        for (idx, arg) in ArgsIter::new(it, ARGS).enumerate() {
            let arg =
                arg.map_err(|err| ParseStop::cannot_cache_with("argument parse", err.to_string()))?;
            self.process_arg(idx, arg, cwd)?;
        }

        Ok(())
    }

    fn process_arg(
        &mut self,
        idx: usize,
        arg: Argument<ArgData>,
        cwd: &Path,
    ) -> Result<(), ParseStop> {
        match arg.get_data() {
            Some(TooHardFlag) | Some(TooHardPath(_)) => {
                return Err(ParseStop::cannot_cache(
                    arg.flag_str().unwrap_or("unknown flag"),
                ));
            }
            Some(NotCompilationFlag) | Some(NotCompilation(_)) => {
                return Err(ParseStop::NotCompilation);
            }
            Some(LinkLibrary(ArgLinkLibrary { kind, name })) => {
                if kind == "static" {
                    self.static_lib_names.push(name.to_owned());
                }
            }
            Some(LinkPath(ArgLinkPath { kind, path })) => {
                // "crate" is not typically necessary as cargo normally emits
                // explicit `--extern` arguments.
                if kind == "crate" || kind == "dependency" || kind == "all" {
                    self.crate_link_paths.push(cwd.join(path));
                }
                if kind == "native" || kind == "all" {
                    self.static_link_paths.push(cwd.join(path));
                }
            }
            Some(Emit(value)) => self.apply_emit(value)?,
            Some(CrateType(crate_types)) => self.apply_crate_types(crate_types)?,
            Some(CrateName(value)) => self.crate_name = Some(value.clone()),
            Some(OutDir(value)) => self.output_dir = Some(value.clone()),
            Some(Extern(ArgExtern { path, .. })) => self.externs.push(path.clone()),
            Some(CodeGen(codegen)) => self.apply_codegen(codegen)?,
            Some(Unstable(ArgUnstable { opt, value })) => match value.as_deref() {
                Some("y") | Some("yes") | Some("on") | None if opt == "profile" => {
                    self.gcno = true;
                }
                _ => (),
            },
            Some(Color(value)) => {
                // Assume the last specified value wins.
                self.color_mode = parse_color_mode(value);
            }
            Some(Json(_)) => {
                self.has_json = true;
            }
            Some(PassThrough(_)) => (),
            Some(Target(target)) => match target {
                ArgTarget::Path(json_path) => self.target_json = Some(json_path.to_owned()),
                ArgTarget::Unsure(_) => return Err(ParseStop::cannot_cache("target unsure")),
                ArgTarget::Name(_) => (),
            },
            None => match arg {
                Argument::Raw(ref val) => {
                    if !self.apply_raw_input(idx, &arg, val)? {
                        return Ok(());
                    }
                }
                Argument::UnknownFlag(_) | Argument::Flag(_, _) | Argument::WithValue(_, _, _) => {}
            },
        }

        // Drop `--color` arguments; callers re-add `--color=always` and strip
        // ANSI escapes as needed.
        if !matches!(arg.get_data(), Some(Color(_))) {
            self.args
                .push(arg.normalize(NormalizedDisposition::Separated));
        }

        Ok(())
    }

    fn apply_emit(&mut self, value: &str) -> Result<(), ParseStop> {
        if self.emit.is_some() {
            // Passing `--emit` more than once is not supported.
            return Err(ParseStop::cannot_cache("more than one --emit"));
        }
        self.emit = Some(value.split(',').map(str::to_owned).collect());
        Ok(())
    }

    fn apply_crate_types(&mut self, crate_types: &ArgCrateTypes) -> Result<(), ParseStop> {
        // Non-rlib/staticlib crates invoke the system linker whose inputs we do
        // not track.
        if !crate_types.others.is_empty() {
            let others: Vec<&str> = crate_types.others.iter().map(String::as_str).collect();
            return Err(ParseStop::cannot_cache_with("crate-type", others.join(",")));
        }
        self.crate_types.rlib |= crate_types.rlib;
        self.crate_types.staticlib |= crate_types.staticlib;
        Ok(())
    }

    fn apply_codegen(&mut self, codegen: &ArgCodegen) -> Result<(), ParseStop> {
        match (codegen.opt.as_ref(), &codegen.value) {
            ("extra-filename", Some(value)) => self.extra_filename = Some(value.to_owned()),
            ("extra-filename", None) => return Err(ParseStop::cannot_cache("extra-filename")),
            ("profile-use", Some(v)) => self.profile = Some(v.clone()),
            // Incremental compilation produces extra uncached artifacts and is
            // handled faster directly by rustc.
            ("incremental", _) => return Err(ParseStop::cannot_cache("incremental")),
            (_, _) => (),
        }
        Ok(())
    }

    /// Records a raw positional input argument.
    ///
    /// Returns `Ok(false)` when a leading `"rustc"` argument (as passed via
    /// `clippy-driver`) should be discarded from both input tracking and `args`.
    fn apply_raw_input(
        &mut self,
        idx: usize,
        arg: &Argument<ArgData>,
        val: &OsStr,
    ) -> Result<bool, ParseStop> {
        if idx == 0 && val.to_str() == Some("rustc") {
            return Ok(false);
        }
        if let Some(prev) = &self.input {
            return Err(ParseStop::cannot_cache_with(
                "multiple input files",
                format!("prev = {prev:?}, next = {arg:?}"),
            ));
        }
        self.input = Some(val.to_owned());
        Ok(true)
    }

    fn finish(mut self) -> Result<ParsedArguments, ParseStop> {
        // We don't retain the input path, but a crate root must be present.
        let _input = self
            .input
            .take()
            .ok_or_else(|| ParseStop::cannot_cache("missing input"))?;
        let output_dir = self
            .output_dir
            .take()
            .ok_or_else(|| ParseStop::cannot_cache("missing output_dir"))?;
        let emit = self
            .emit
            .take()
            .ok_or_else(|| ParseStop::cannot_cache("missing emit"))?;
        let crate_name = self
            .crate_name
            .take()
            .ok_or_else(|| ParseStop::cannot_cache("missing crate_name"))?;

        validate_emit_and_crate_types(&emit, &self.crate_types)?;

        let dep_info = if emit.contains("dep-info") {
            Some(crate_artifact_name(
                &crate_name,
                self.extra_filename.as_deref(),
                ".d",
            ))
        } else {
            None
        };

        // Ignore profile if `link` is not in emit (for example `cargo check`).
        let profile = if emit.contains("link") {
            self.profile.take()
        } else {
            None
        };

        let gcno = if self.gcno && emit.contains("link") {
            Some(crate_artifact_name(
                &crate_name,
                self.extra_filename.as_deref(),
                ".gcno",
            ))
        } else {
            None
        };

        let staticlibs = locate_static_libs(self.static_lib_names, &self.static_link_paths);

        // Cargo doesn't deterministically order `--extern` flags, so sort them
        // to keep cache hash inputs deterministic.
        self.externs.sort();

        Ok(ParsedArguments {
            arguments: self.args,
            output_dir,
            crate_types: self.crate_types,
            externs: self.externs,
            crate_link_paths: self.crate_link_paths,
            staticlibs,
            crate_name,
            dep_info: dep_info.map(PathBuf::from),
            profile: profile.map(PathBuf::from),
            gcno: gcno.map(PathBuf::from),
            emit,
            color_mode: self.color_mode,
            has_json: self.has_json,
            target_json: self.target_json,
        })
    }
}

fn parse_color_mode(value: &str) -> ColorMode {
    match value {
        "always" => ColorMode::On,
        "never" => ColorMode::Off,
        _ => ColorMode::Auto,
    }
}

fn validate_emit_and_crate_types(
    emit: &BTreeSet<String>,
    crate_types: &CrateTypes,
) -> Result<(), ParseStop> {
    // Skip caching invocations that produce neither linker output nor metadata.
    if !emit.is_empty() && !emit.contains("link") && !emit.contains("metadata") {
        return Err(ParseStop::NotCompilation);
    }
    // Without an explicit rlib/staticlib crate-type, rustc defaults to binary
    // or inspects `#![crate_type]`, neither of which we cache.
    if let CrateTypes {
        rlib: false,
        staticlib: false,
    } = crate_types
    {
        return Err(ParseStop::cannot_cache_with(
            "crate-type",
            "No crate-type passed".to_owned(),
        ));
    }
    if emit.iter().any(|e| !ALLOWED_EMIT.contains(e.as_str())) {
        return Err(ParseStop::cannot_cache("unsupported --emit"));
    }
    Ok(())
}

fn crate_artifact_name(crate_name: &str, extra_filename: Option<&str>, extension: &str) -> String {
    let mut name = crate_name.to_owned();
    if let Some(extra) = extra_filename {
        name.push_str(extra);
    }
    name.push_str(extension);
    name
}

fn locate_static_libs(
    static_lib_names: Vec<String>,
    static_link_paths: &[PathBuf],
) -> Vec<PathBuf> {
    static_lib_names
        .into_iter()
        .filter_map(|name| {
            for path in static_link_paths {
                for candidate in [
                    format_args!("lib{name}.a"),
                    format_args!("{name}.lib"),
                    format_args!("{name}.a"),
                ] {
                    let lib_path = path.join(fmt::format(candidate));
                    if lib_path.exists() {
                        return Some(lib_path);
                    }
                }
            }
            // rustc errors on missing static libraries, so omit unresolved names.
            None
        })
        .collect()
}
