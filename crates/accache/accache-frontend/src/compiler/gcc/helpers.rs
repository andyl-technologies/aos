//! Pure helper functions for GCC and Clang argument normalization and output resolution.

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

use super::ArgData;
use crate::compiler::{
    ColorMode, Language, ParseStop,
    args::{ArgDisposition, Argument, IntoArg, NormalizedDisposition},
    c::ArtifactDescriptor,
};
use crate::util::OsStrExt;
use std::{
    ffi::{OsStr, OsString},
    path::{Path, PathBuf},
};

/// Reject option values beginning with `@`, which represent unexpanded or
/// concatenated response-file directives (for example `-o @foo` or `-include@foo`).
pub(super) fn reject_unexpanded_at_value(arg: &Argument<ArgData>) -> Result<(), ParseStop> {
    match arg {
        Argument::WithValue(_, v, ArgDisposition::Separated)
        | Argument::WithValue(_, v, ArgDisposition::CanBeConcatenated(_))
        | Argument::WithValue(_, v, ArgDisposition::CanBeSeparated(_)) => {
            if v.clone().into_arg_os_string().starts_with("@") {
                return Err(ParseStop::cannot_cache("@"));
            }
        }
        // Empirically, concatenated arguments appear not to interpret '@' as
        // an include directive.
        Argument::WithValue(_, _, ArgDisposition::Concatenated(_))
        | Argument::Raw(_)
        | Argument::UnknownFlag(_)
        | Argument::Flag(_, _) => {}
    }
    Ok(())
}

pub(super) fn parse_diagnostics_color(value: &OsStr) -> ColorMode {
    match value.to_str().unwrap_or("auto") {
        "" | "always" => ColorMode::On,
        "never" => ColorMode::Off,
        _ => ColorMode::Auto,
    }
}

pub(super) fn parse_clang_module_output(value: &OsStr) -> Result<Option<PathBuf>, ParseStop> {
    if let Some(path) = value.split_prefix("=") {
        Ok(Some(PathBuf::from(path)))
    } else if value.is_empty() {
        Ok(None)
    } else {
        Err(ParseStop::cannot_cache_with(
            "unknown module output format",
            value.to_string_lossy().into_owned(),
        ))
    }
}

pub(super) fn parse_explicit_language(lang: &OsStr) -> Result<Language, ParseStop> {
    // From https://gcc.gnu.org/onlinedocs/gcc/Overall-Options.html
    // and https://github.com/llvm/llvm-project/blob/main/clang/include/clang/Driver/Types.def
    match lang.to_string_lossy().as_ref() {
        "assembler" => Ok(Language::Assembler),
        "assembler-with-cpp" => Ok(Language::AssemblerToPreprocess),
        "c" => Ok(Language::C),
        "c-header" => Ok(Language::CHeader),
        "c++" => Ok(Language::Cxx),
        "c++-header" => Ok(Language::CxxHeader),
        "c++-module" => Ok(Language::CxxModule),
        "rs" => Ok(Language::Rust),
        _ => Err(ParseStop::cannot_cache("-x")),
    }
}

/// Extracts the module PCM path from Clang's `-fmodule-file` value (`path` or `name=path`).
pub(super) fn extract_clang_module_file_path(val: &OsStr) -> PathBuf {
    let val_str = val.to_string_lossy();
    if let Some(idx) = val_str.find('=') {
        PathBuf::from(&val_str[idx + 1..])
    } else {
        PathBuf::from(val)
    }
}

/// Normalize short 2-byte flags (`-I foo`, `-D FOO`) to concatenated form and
/// longer flags (`-includefoo`, `-idirafterbar`) to separated form.
pub(super) fn normalized_disposition(arg: &Argument<ArgData>) -> NormalizedDisposition {
    match arg.flag_str() {
        Some(s) if s.len() == 2 => NormalizedDisposition::Concatenated,
        _ => NormalizedDisposition::Separated,
    }
}

pub(super) fn resolve_language(
    explicit: Option<Language>,
    input: &Path,
    plusplus: bool,
) -> Result<Language, ParseStop> {
    let language = match explicit {
        None => {
            let mut lang = Language::from_file_name(input);
            if let (Some(Language::C), true) = (lang, plusplus) {
                lang = Some(Language::Cxx);
            }
            lang
        }
        some => some,
    };
    language.ok_or_else(|| ParseStop::cannot_cache("unknown source language"))
}

pub(super) fn resolve_output_path(
    output_arg: Option<PathBuf>,
    input: &Path,
) -> Result<PathBuf, ParseStop> {
    match output_arg {
        None => {
            let default_output = input.with_extension("o");
            let file_name = default_output
                .file_name()
                .ok_or_else(|| ParseStop::cannot_cache("input has no file name"))?;
            Ok(PathBuf::from(file_name))
        }
        Some(path) => Ok(path),
    }
}

pub(super) fn module_artifact_descriptor(
    input: &Path,
    output: &Path,
    module_output_path: Option<&Path>,
) -> ArtifactDescriptor {
    let empty_os_string = OsString::new();

    let path = module_output_path
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| {
            let input_file_name = input.file_name().unwrap_or(&empty_os_string);
            let mut path = output.with_file_name(input_file_name);
            let mut ext = path
                .extension()
                .map(|e| e.to_os_string())
                .unwrap_or_default();
            ext.push(".pcm");
            path.set_extension(ext);
            path
        });

    ArtifactDescriptor {
        path,
        optional: false,
    }
}
