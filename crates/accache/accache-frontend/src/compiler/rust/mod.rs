//! `rustc` command-line flag parsing, response-file expansion, and cacheability checks.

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

mod arg_types;
mod parser;
mod response_file;
#[cfg(test)]
mod tests;

pub use parser::parse_arguments;
pub use response_file::{
    ExpandResponseFile, MAX_RESPONSE_FILE_BYTES, MAX_RESPONSE_FILE_DEPTH,
    split_rust_response_file_args, split_rust_shell_response_file_args,
};

use self::arg_types::{
    ArgCodegen, ArgCrateTypes, ArgExtern, ArgLinkLibrary, ArgLinkPath, ArgTarget, ArgUnstable,
};
use super::ColorMode;
use super::args::*;
use std::{collections::BTreeSet, ffi::OsString, path::PathBuf, sync::LazyLock};

/// Parsed cacheable `rustc` invocation arguments and extracted metadata.
#[derive(Debug, PartialEq)]
pub struct ParsedArguments {
    /// The full commandline, with all parsed arguments.
    arguments: Vec<Argument<ArgData>>,
    /// The location of compiler outputs.
    pub output_dir: PathBuf,
    /// Paths to extern crates used in the compile.
    pub externs: Vec<PathBuf>,
    /// The directories searched for rlibs.
    pub crate_link_paths: Vec<PathBuf>,
    /// Static libraries linked to in the compile.
    pub staticlibs: Vec<PathBuf>,
    /// The crate name passed to `--crate-name`.
    pub crate_name: String,
    /// The crate types that will be generated.
    pub crate_types: CrateTypes,
    /// If dependency info is being emitted, the name of the dep info file.
    pub dep_info: Option<PathBuf>,
    /// If profile info is being emitted, the path of the profile.
    ///
    /// This could be filled while `-Cprofile-use` is enabled.
    ///
    /// We need to add the profile into our outputs to enable distributed compilation.
    /// We don't need to track `profile-generate` since it's users' work to make sure
    /// the `profdata` has been generated from profraw files.
    ///
    /// For more information, see <https://doc.rust-lang.org/rustc/profile-guided-optimization.html>.
    pub profile: Option<PathBuf>,
    /// If `-Z profile` has been enabled, we will use a GCC-compatible, gcov-based
    /// coverage implementation.
    ///
    /// This is not supported in latest stable rust anymore, but we still keep it here
    /// for the old nightly rustc.
    ///
    /// We need to add the profile into our outputs to enable distributed compilation.
    ///
    /// For more information, see <https://doc.rust-lang.org/rustc/instrument-coverage.html>.
    pub gcno: Option<PathBuf>,
    /// rustc says that emits `.rlib` for `--emit=metadata`:
    /// <https://github.com/rust-lang/rust/issues/54852>.
    pub emit: BTreeSet<String>,
    /// The value of any `--color` option passed on the commandline.
    pub color_mode: ColorMode,
    /// Whether `--json` was passed to this invocation.
    pub has_json: bool,
    /// A `--target` parameter that specifies a path to a JSON file.
    pub target_json: Option<PathBuf>,
}

/// Selection of cacheable crate types requested by a `rustc` invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrateTypes {
    /// Whether an `rlib` output was requested.
    pub rlib: bool,
    /// Whether a `staticlib` output was requested.
    pub staticlib: bool,
}

/// Emit types that we will cache.
static ALLOWED_EMIT: LazyLock<BTreeSet<&'static str>> =
    LazyLock::new(|| ["link", "metadata", "dep-info"].iter().copied().collect());

ArgData! {
    TooHardFlag,
    TooHardPath(PathBuf),
    NotCompilationFlag,
    NotCompilation(OsString),
    LinkLibrary(ArgLinkLibrary),
    LinkPath(ArgLinkPath),
    Emit(String),
    Extern(ArgExtern),
    Color(String),
    Json(String),
    CrateName(String),
    CrateType(ArgCrateTypes),
    OutDir(PathBuf),
    CodeGen(ArgCodegen),
    PassThrough(OsString),
    Target(ArgTarget),
    Unstable(ArgUnstable),
}

use self::ArgData::*;

// These are taken from https://github.com/rust-lang/rust/blob/b671c32ddc8c36d50866428d83b7716233356721/src/librustc/session/config.rs#L1186
static ARGS: &[ArgInfo<ArgData>] = &[
    flag!("-", TooHardFlag),
    take_arg!("--allow", OsString, CanBeSeparated(b'='), PassThrough),
    take_arg!("--cap-lints", OsString, CanBeSeparated(b'='), PassThrough),
    take_arg!("--cfg", OsString, CanBeSeparated(b'='), PassThrough),
    take_arg!("--check-cfg", OsString, CanBeSeparated(b'='), PassThrough),
    take_arg!("--codegen", ArgCodegen, CanBeSeparated(b'='), CodeGen),
    take_arg!("--color", String, CanBeSeparated(b'='), Color),
    take_arg!("--crate-name", String, CanBeSeparated(b'='), CrateName),
    take_arg!(
        "--crate-type",
        ArgCrateTypes,
        CanBeSeparated(b'='),
        CrateType
    ),
    take_arg!("--deny", OsString, CanBeSeparated(b'='), PassThrough),
    take_arg!(
        "--diagnostic-width",
        OsString,
        CanBeSeparated(b'='),
        PassThrough
    ),
    take_arg!("--emit", String, CanBeSeparated(b'='), Emit),
    take_arg!(
        "--error-format",
        OsString,
        CanBeSeparated(b'='),
        PassThrough
    ),
    take_arg!("--explain", OsString, CanBeSeparated(b'='), NotCompilation),
    take_arg!("--extern", ArgExtern, CanBeSeparated(b'='), Extern),
    take_arg!("--forbid", OsString, CanBeSeparated(b'='), PassThrough),
    flag!("--help", NotCompilationFlag),
    take_arg!("--json", String, CanBeSeparated(b'='), Json),
    take_arg!("--out-dir", PathBuf, CanBeSeparated(b'='), OutDir),
    take_arg!("--pretty", OsString, CanBeSeparated(b'='), NotCompilation),
    take_arg!("--print", OsString, CanBeSeparated(b'='), NotCompilation),
    take_arg!(
        "--remap-path-prefix",
        OsString,
        CanBeSeparated(b'='),
        PassThrough
    ),
    take_arg!("--sysroot", PathBuf, CanBeSeparated(b'='), TooHardPath),
    take_arg!("--target", ArgTarget, CanBeSeparated(b'='), Target),
    take_arg!("--unpretty", OsString, CanBeSeparated(b'='), NotCompilation),
    flag!("--version", NotCompilationFlag),
    take_arg!("--warn", OsString, CanBeSeparated(b'='), PassThrough),
    take_arg!("-A", OsString, CanBeSeparated, PassThrough),
    take_arg!("-C", ArgCodegen, CanBeSeparated, CodeGen),
    take_arg!("-D", OsString, CanBeSeparated, PassThrough),
    take_arg!("-F", OsString, CanBeSeparated, PassThrough),
    take_arg!("-L", ArgLinkPath, CanBeSeparated, LinkPath),
    flag!("-V", NotCompilationFlag),
    take_arg!("-W", OsString, CanBeSeparated, PassThrough),
    take_arg!("-Z", ArgUnstable, CanBeSeparated, Unstable),
    take_arg!("-l", ArgLinkLibrary, CanBeSeparated, LinkLibrary),
    take_arg!("-o", PathBuf, CanBeSeparated, TooHardPath),
    take_arg!("@", PathBuf, Concatenated, TooHardPath),
];

impl ParsedArguments {
    /// Returns expanded compiler arguments, preserving option values.
    pub fn command_args(&self, discovery: bool) -> Vec<OsString> {
        self.arguments
            .iter()
            .filter(|arg| {
                !discovery
                    || !matches!(
                        arg.get_data(),
                        Some(ArgData::Emit(_)) | Some(ArgData::OutDir(_))
                    )
            })
            .flat_map(|arg| arg.iter_os_strings())
            .collect()
    }
}
