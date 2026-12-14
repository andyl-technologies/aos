//! GCC command-line flag tables, `@file` response expansion, and argument parsing.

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

mod helpers;
mod parser;
mod response_file;
#[cfg(test)]
mod tests;

pub use parser::parse_arguments;
pub use response_file::{
    ExpandIncludeFile, MAX_RESPONSE_FILE_BYTES, MAX_RESPONSE_FILE_DEPTH,
    split_gnu_response_file_args,
};

use super::args::*;
use std::{ffi::OsString, path::PathBuf};

ArgData! { pub
    /// Flag whose semantics prevent caching (for example `-E` or `-save-temps`).
    TooHardFlag,
    /// Value-bearing flag whose semantics prevent caching.
    TooHard(OsString),
    /// Diagnostic color setting taking a value (`-fdiagnostics-color=...`).
    DiagnosticsColor(OsString),
    /// Flag enabling colored diagnostics.
    DiagnosticsColorFlag,
    /// Flag disabling colored diagnostics.
    NoDiagnosticsColorFlag,
    /// Flag passed through to both preprocessing and compilation.
    ///
    /// Primarily needed for `-Xclang` flags, since unknown flags not hidden behind
    /// `-Xclang` are assumed not to affect cacheability.
    PassThroughFlag,
    /// Value-bearing option passed through to both preprocessing and compilation.
    PassThrough(OsString),
    /// Path-valued option passed through to both preprocessing and compilation.
    PassThroughPath(PathBuf),
    /// Flag forwarded only to the preprocessor.
    PreprocessorArgumentFlag,
    /// Value-bearing option forwarded only to the preprocessor.
    PreprocessorArgument(OsString),
    /// Path-valued option forwarded only to the preprocessor.
    PreprocessorArgumentPath(PathBuf),
    /// Flag preserved on the command line without affecting the cache key.
    UnhashedFlag,
    /// Value-bearing option preserved on the command line without affecting the cache key.
    Unhashed(OsString),
    /// Compilation mode switch (`-c`).
    DoCompilation,
    /// Output object path (`-o`).
    Output(PathBuf),
    /// Dependency-generation flag requiring an explicit target (`-MD`, `-MMD`, `-MP`).
    NeedDepTarget,
    /// Makefile target string written verbatim to the dependency file (`-MT`, `-MQ`).
    DepTarget(OsString),
    /// Dependency output file path (`-MF`).
    DepArgumentPath(PathBuf),
    /// Explicit source language override (`-x`).
    Language(OsString),
    /// Split DWARF debug output flag (`-gsplit-dwarf`).
    SplitDwarf,
    /// Flag enabling profile or coverage instrumentation generation.
    ProfileGenerate,
    /// Clang profile-use data path (`-fprofile-use`, `-fprofile-instr-use`).
    ClangProfileUse(PathBuf),
    /// Flag generating `.gcno` coverage notes (`-ftest-coverage`).
    TestCoverage,
    /// Combined coverage instrumentation flag (`--coverage`).
    Coverage,
    /// Clang module-only precompilation flag (`--precompile`).
    ModuleOnlyFlag,
    /// Auxiliary input file whose contents must be hashed into the cache key.
    ExtraHashFile(PathBuf),
    /// Clang `-fmodule-file` path or `name=path` specification to hash.
    ExtraHashFileClangModuleFile(OsString),
    /// Clang `-fmodule-output` option value.
    ClangModuleOutput(OsString),
    /// Argument forwarded to Clang's `-cc1` frontend via `-Xclang`.
    XClang(OsString),
    /// Target architecture flag (`-arch`).
    Arch(OsString),
    /// Pedantic warning flag (`-pedantic`, `-Wpedantic`, `-Werror=pedantic`).
    PedanticFlag,
    /// Language standard flag (`-std=...`).
    Standard(OsString),
    /// Serialized diagnostics output file (`--serialize-diagnostics`).
    SerializeDiagnostics(PathBuf),
    /// Clang flag enabling the integrated assembler (`-fintegrated-as`).
    IntegratedAs,
    /// Clang flag disabling the integrated assembler (`-fno-integrated-as`).
    NoIntegratedAs,
}

use self::ArgData::*;

const ARCH_FLAG: &str = "-arch";

// Mostly taken from https://github.com/ccache/ccache/blob/master/src/ccache/compopt.cpp#L52-L183
/// Sorted GCC command-line option table used by [`ArgsIter`].
pub static ARGS: &[ArgInfo<ArgData>] = &[
    flag!("-", TooHardFlag),
    flag!("--coverage", Coverage),
    take_arg!("--param", OsString, Separated, PassThrough),
    flag!("--save-temps", TooHardFlag),
    flag!("--save-temps=cwd", TooHardFlag),
    flag!("--save-temps=obj", TooHardFlag),
    take_arg!(
        "--serialize-diagnostics",
        PathBuf,
        Separated,
        SerializeDiagnostics
    ),
    take_arg!("--sysroot", PathBuf, Separated, PassThroughPath),
    take_arg!("-A", OsString, Separated, PassThrough),
    take_arg!("-B", PathBuf, CanBeSeparated, PassThroughPath),
    take_arg!("-D", OsString, CanBeSeparated, PassThrough),
    flag!("-E", TooHardFlag),
    take_arg!("-F", PathBuf, CanBeSeparated, PreprocessorArgumentPath),
    take_arg!("-G", OsString, Separated, PassThrough),
    take_arg!("-I", PathBuf, CanBeSeparated, PreprocessorArgumentPath),
    take_arg!("-L", OsString, Separated, PassThrough),
    flag!("-M", TooHardFlag),
    flag!("-MD", NeedDepTarget),
    take_arg!("-MF", PathBuf, Separated, DepArgumentPath),
    flag!("-MM", TooHardFlag),
    flag!("-MMD", NeedDepTarget),
    flag!("-MP", NeedDepTarget),
    take_arg!("-MQ", OsString, Separated, DepTarget),
    take_arg!("-MT", OsString, Separated, DepTarget),
    flag!("-P", TooHardFlag),
    take_arg!("-U", OsString, CanBeSeparated, PassThrough),
    take_arg!("-V", OsString, Separated, PassThrough),
    flag!("-Werror=pedantic", PedanticFlag),
    take_arg!("-Wp", OsString, Concatenated(b','), PreprocessorArgument),
    flag!("-Wpedantic", PedanticFlag),
    take_arg!("-Xassembler", OsString, Separated, PassThrough),
    take_arg!("-Xlinker", OsString, Separated, PassThrough),
    take_arg!("-Xpreprocessor", OsString, Separated, PreprocessorArgument),
    take_arg!(ARCH_FLAG, OsString, Separated, Arch),
    take_arg!("-aux-info", OsString, Separated, PassThrough),
    take_arg!("-b", OsString, Separated, PassThrough),
    flag!("-c", DoCompilation),
    take_arg!("-fcallgraph-info", OsString, Concatenated(b'='), TooHard),
    take_arg!(
        "-fdiagnostics-color",
        OsString,
        Concatenated(b'='),
        DiagnosticsColor
    ),
    // Old: gcc/clang header module flag.
    flag!("-fmodules", TooHardFlag),
    // New: C++20 gcc modules flag.
    // TODO: Add support for GCC modules
    // See https://github.com/mozilla/sccache/issues/2630
    flag!("-fmodules-ts", TooHardFlag),
    flag!("-fno-diagnostics-color", NoDiagnosticsColorFlag),
    flag!("-fno-profile-generate", TooHardFlag),
    flag!("-fno-profile-use", TooHardFlag),
    flag!("-fno-working-directory", PreprocessorArgumentFlag),
    take_arg!("-fplugin", OsString, Concatenated(b'='), TooHard),
    flag!("-fprofile-arcs", ProfileGenerate),
    flag!("-fprofile-generate", ProfileGenerate),
    take_arg!("-fprofile-use", OsString, Concatenated, TooHard),
    flag!("-frepo", TooHardFlag),
    flag!("-fstack-usage", TooHardFlag),
    flag!("-fsyntax-only", TooHardFlag),
    flag!("-ftest-coverage", TestCoverage),
    flag!("-fworking-directory", PreprocessorArgumentFlag),
    flag!("-gsplit-dwarf", SplitDwarf),
    take_arg!(
        "-idirafter",
        PathBuf,
        CanBeSeparated,
        PreprocessorArgumentPath
    ),
    take_arg!(
        "-iframework",
        PathBuf,
        CanBeSeparated,
        PreprocessorArgumentPath
    ),
    take_arg!(
        "-imacros",
        PathBuf,
        CanBeSeparated,
        PreprocessorArgumentPath
    ),
    take_arg!(
        "-imultilib",
        PathBuf,
        CanBeSeparated,
        PreprocessorArgumentPath
    ),
    take_arg!(
        "-include",
        PathBuf,
        CanBeSeparated,
        PreprocessorArgumentPath
    ),
    take_arg!("-index-store-path", OsString, Separated, TooHard),
    take_arg!("-install_name", OsString, Separated, PassThrough),
    take_arg!(
        "-iprefix",
        PathBuf,
        CanBeSeparated,
        PreprocessorArgumentPath
    ),
    take_arg!("-iquote", PathBuf, CanBeSeparated, PreprocessorArgumentPath),
    take_arg!(
        "-isysroot",
        PathBuf,
        CanBeSeparated,
        PreprocessorArgumentPath
    ),
    take_arg!(
        "-isystem",
        PathBuf,
        CanBeSeparated,
        PreprocessorArgumentPath
    ),
    take_arg!("-ivfsstatcache", PathBuf, CanBeSeparated, PassThroughPath),
    take_arg!(
        "-iwithprefix",
        PathBuf,
        CanBeSeparated,
        PreprocessorArgumentPath
    ),
    take_arg!(
        "-iwithprefixbefore",
        PathBuf,
        CanBeSeparated,
        PreprocessorArgumentPath
    ),
    flag!("-nostdinc", PreprocessorArgumentFlag),
    flag!("-nostdinc++", PreprocessorArgumentFlag),
    take_arg!("-o", PathBuf, CanBeSeparated, Output),
    flag!("-pedantic", PedanticFlag),
    flag!("-pedantic-errors", PedanticFlag),
    flag!("-pipe", UnhashedFlag),
    flag!("-remap", PreprocessorArgumentFlag),
    flag!("-save-temps", TooHardFlag),
    flag!("-save-temps=cwd", TooHardFlag),
    flag!("-save-temps=obj", TooHardFlag),
    take_arg!("-std", OsString, Concatenated(b'='), Standard),
    take_arg!(
        "-stdlib",
        OsString,
        Concatenated(b'='),
        PreprocessorArgument
    ),
    flag!("-trigraphs", PreprocessorArgumentFlag),
    take_arg!("-u", OsString, CanBeSeparated, PassThrough),
    take_arg!("-x", OsString, CanBeSeparated, Language),
    take_arg!("-z", OsString, CanBeSeparated, PassThrough),
    take_arg!("@", OsString, Concatenated, TooHard),
];
