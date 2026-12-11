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

mod response_file;
#[cfg(test)]
mod tests;

pub use response_file::{ExpandIncludeFile, split_gnu_response_file_args};

use super::args::*;
use super::c::{ArtifactDescriptor, CCompilerKind, ParsedArguments};
use super::{ColorMode, CompilerArguments, Language, clang};
use crate::util::OsStrExt;
use std::{
    collections::BTreeMap,
    ffi::OsString,
    path::{Path, PathBuf},
};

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

/// Parse `arguments`, determining whether it is supported.
///
/// If any of the entries in `arguments` result in a compilation that
/// cannot be cached, return `CompilerArguments::CannotCache`.
/// If the commandline described by `arguments` is not compilation,
/// return `CompilerArguments::NotCompilation`.
/// Otherwise, return `CompilerArguments::Ok(ParsedArguments)`, with
/// the `ParsedArguments` struct containing information parsed from
/// `arguments`.
pub fn parse_arguments<S>(
    arguments: &[OsString],
    cwd: &Path,
    arg_info: S,
    plusplus: bool,
    kind: CCompilerKind,
) -> CompilerArguments<ParsedArguments>
where
    S: SearchableArgInfo<ArgData>,
{
    let mut output_arg = None;
    let mut module_output_path = None;
    let mut module_only_flag = false;
    let mut input_arg = None;
    let mut double_dash_input = false;
    let mut dep_target = None;
    let mut dep_flag = OsString::from("-MT");
    let mut common_args = vec![];
    let mut arch_args = vec![];
    let mut unhashed_args = vec![];
    let mut preprocessor_args = vec![];
    let mut dependency_args = vec![];
    let mut extra_hash_files = vec![];
    let mut compilation = false;
    let mut multiple_input = false;
    let mut multiple_input_files = Vec::new();
    let mut split_dwarf = false;
    let mut need_explicit_dep_target = false;
    let mut dep_path = None;
    enum DepArgumentRequirePath {
        NotNeeded,
        Missing,
        Provided,
    }
    let mut need_explicit_dep_argument_path = DepArgumentRequirePath::NotNeeded;
    let mut language = None;
    // Clang assembles in-process unless told otherwise; the other compilers
    // parsed here always hand off to a separate assembler.
    let mut integrated_assembler = kind == CCompilerKind::Clang;
    let mut compilation_flag = OsString::new();
    let mut profile_generate = false;
    let mut outputs_gcno = false;
    let mut xclangs: Vec<OsString> = vec![];
    let mut color_mode = ColorMode::Auto;
    let mut seen_arch = None;
    let mut serialize_diagnostics = None;

    // Custom iterator to expand `@` arguments which stand for reading a file
    // and interpreting it as a list of more arguments.
    let it = ExpandIncludeFile::new(cwd, arguments);

    let mut args_iter = ArgsIter::new(it, arg_info);
    if kind == CCompilerKind::Clang {
        args_iter = args_iter.with_double_dashes();
    }
    for arg in args_iter {
        let arg = try_or_cannot_cache!(arg, "argument parse");
        // Check if the value part of this argument begins with '@'. If so, we either
        // failed to expand it, or it was a concatenated argument - either way, bail.
        // We refuse to cache concatenated arguments (like "-include@foo") because they're a
        // mess. See https://github.com/mozilla/sccache/issues/150#issuecomment-318586953
        match arg {
            Argument::WithValue(_, ref v, ArgDisposition::Separated)
            | Argument::WithValue(_, ref v, ArgDisposition::CanBeConcatenated(_))
            | Argument::WithValue(_, ref v, ArgDisposition::CanBeSeparated(_)) => {
                if v.clone().into_arg_os_string().starts_with("@") {
                    cannot_cache!("@");
                }
            }
            // Empirically, concatenated arguments appear not to interpret '@' as
            // an include directive, so just continue.
            Argument::WithValue(_, _, ArgDisposition::Concatenated(_))
            | Argument::Raw(_)
            | Argument::UnknownFlag(_)
            | Argument::Flag(_, _) => {}
        }

        match arg.get_data() {
            Some(TooHardFlag) | Some(TooHard(_)) => {
                cannot_cache!(arg.flag_str().unwrap_or("unknown flag"))
            }
            Some(ModuleOnlyFlag) => module_only_flag = true,
            Some(PedanticFlag) | Some(Standard(_)) => {}
            Some(SplitDwarf) => split_dwarf = true,
            Some(DoCompilation) => {
                compilation = true;
                let Some(flag) = arg.flag_str() else {
                    cannot_cache!("missing compilation flag");
                };
                compilation_flag = OsString::from(flag);
            }
            Some(ProfileGenerate) => profile_generate = true,
            Some(ClangProfileUse(path)) => {
                extra_hash_files.push(clang::resolve_profile_use_path(path, cwd));
            }
            Some(TestCoverage) => outputs_gcno = true,
            Some(Coverage) => {
                outputs_gcno = true;
                profile_generate = true;
            }
            Some(IntegratedAs) => integrated_assembler = true,
            Some(NoIntegratedAs) => integrated_assembler = false,
            Some(DiagnosticsColorFlag) => color_mode = ColorMode::On,
            Some(NoDiagnosticsColorFlag) => color_mode = ColorMode::Off,
            Some(DiagnosticsColor(value)) => {
                color_mode = match value.to_str().unwrap_or("auto") {
                    "" | "always" => ColorMode::On,
                    "never" => ColorMode::Off,
                    _ => ColorMode::Auto,
                };
            }
            Some(Output(p)) => output_arg = Some(p.clone()),
            Some(ClangModuleOutput(p)) => {
                if let Some(p) = p.split_prefix("=") {
                    module_output_path = Some(Some(PathBuf::from(p)));
                } else if p.is_empty() {
                    module_output_path = Some(None);
                } else {
                    cannot_cache!(
                        "unknown module output format",
                        p.to_string_lossy().into_owned()
                    );
                }
            }
            Some(NeedDepTarget) => {
                need_explicit_dep_target = true;
                if let DepArgumentRequirePath::NotNeeded = need_explicit_dep_argument_path {
                    need_explicit_dep_argument_path = DepArgumentRequirePath::Missing;
                }
            }
            Some(DepTarget(s)) => {
                let Some(flag) = arg.flag_str() else {
                    cannot_cache!("missing dep target flag");
                };
                dep_flag = OsString::from(flag);
                dep_target = Some(s.clone());
            }
            Some(DepArgumentPath(path)) => {
                need_explicit_dep_argument_path = DepArgumentRequirePath::Provided;
                dep_path = Some(path.clone());
            }
            Some(SerializeDiagnostics(path)) => {
                serialize_diagnostics = Some(path.clone());
            }
            Some(ExtraHashFile(_))
            | Some(ExtraHashFileClangModuleFile(_))
            | Some(PassThroughFlag)
            | Some(PreprocessorArgumentFlag)
            | Some(PreprocessorArgument(_))
            | Some(PreprocessorArgumentPath(_))
            | Some(PassThrough(_))
            | Some(PassThroughPath(_))
            | Some(UnhashedFlag)
            | Some(Unhashed(_)) => {}
            Some(Language(lang)) => {
                language = match lang.to_string_lossy().as_ref() {
                    // From https://gcc.gnu.org/onlinedocs/gcc/Overall-Options.html
                    // and https://github.com/llvm/llvm-project/blob/main/clang/include/clang/Driver/Types.def
                    "assembler" => Some(Language::Assembler),
                    "assembler-with-cpp" => Some(Language::AssemblerToPreprocess),
                    "c" => Some(Language::C),
                    "c-header" => Some(Language::CHeader),
                    "c++" => Some(Language::Cxx),
                    "c++-header" => Some(Language::CxxHeader),
                    "c++-module" => Some(Language::CxxModule),
                    "rs" => Some(Language::Rust),
                    _ => cannot_cache!("-x"),
                };
            }
            Some(Arch(arch)) => {
                if seen_arch.as_ref().is_some_and(|seen| seen != arch) {
                    cannot_cache!("multiple different -arch");
                }
                seen_arch = Some(arch.clone());
            }
            Some(XClang(s)) => xclangs.push(s.clone()),
            None => match arg {
                Argument::Raw(ref val) if val == "--" => {
                    if input_arg.is_none() {
                        double_dash_input = true;
                    }
                }
                Argument::Raw(ref val) => {
                    if input_arg.is_some() {
                        multiple_input = true;
                        multiple_input_files.push(val.clone());
                    }
                    input_arg = Some(val.clone());
                }
                Argument::UnknownFlag(_) => {}
                _ => unreachable!(),
            },
        }
        let args = match arg.get_data() {
            Some(SplitDwarf)
            | Some(ModuleOnlyFlag)
            | Some(PedanticFlag)
            | Some(Standard(_))
            | Some(ProfileGenerate)
            | Some(ClangProfileUse(_))
            | Some(TestCoverage)
            | Some(Coverage)
            | Some(DiagnosticsColor(_))
            | Some(DiagnosticsColorFlag)
            | Some(NoDiagnosticsColorFlag)
            | Some(PassThroughFlag)
            | Some(PassThrough(_))
            | Some(ClangModuleOutput(_))
            | Some(IntegratedAs)
            | Some(NoIntegratedAs)
            | Some(PassThroughPath(_)) => &mut common_args,
            Some(UnhashedFlag) | Some(Unhashed(_)) => &mut unhashed_args,
            Some(Arch(_)) => &mut arch_args,
            Some(ExtraHashFile(path)) => {
                extra_hash_files.push(cwd.join(path));
                &mut common_args
            }
            Some(ExtraHashFileClangModuleFile(val)) => {
                // -fmodule-file can be either "path" or "name=path"
                let val_str = val.to_string_lossy();
                let path = if let Some(idx) = val_str.find('=') {
                    PathBuf::from(&val_str[idx + 1..])
                } else {
                    PathBuf::from(val)
                };
                extra_hash_files.push(cwd.join(path));
                &mut common_args
            }
            Some(PreprocessorArgument(_))
            | Some(PreprocessorArgumentFlag)
            | Some(PreprocessorArgumentPath(_)) => &mut preprocessor_args,
            Some(DepArgumentPath(_)) | Some(NeedDepTarget) => &mut dependency_args,
            Some(DoCompilation)
            | Some(Language(_))
            | Some(Output(_))
            | Some(XClang(_))
            | Some(DepTarget(_))
            | Some(SerializeDiagnostics(_)) => continue,
            Some(TooHardFlag) | Some(TooHard(_)) => unreachable!(),
            None => match arg {
                Argument::Raw(_) => continue,
                Argument::UnknownFlag(_) => &mut common_args,
                _ => unreachable!(),
            },
        };

        // Normalize attributes such as "-I foo", "-D FOO=bar", as
        // "-Ifoo", "-DFOO=bar", etc. and "-includefoo", "idirafterbar" as
        // "-include foo", "-idirafter bar", etc.
        let norm = match arg.flag_str() {
            Some(s) if s.len() == 2 => NormalizedDisposition::Concatenated,
            _ => NormalizedDisposition::Separated,
        };

        match arg.get_data() {
            Some(DiagnosticsColor(_)) | Some(DiagnosticsColorFlag) => {}
            _ => args.extend(arg.normalize(norm).iter_os_strings()),
        }
    }

    let xclang_it = ExpandIncludeFile::new(cwd, &xclangs);
    let mut follows_plugin_arg = false;
    for arg in ArgsIter::new(xclang_it, (ARGS, clang::ARGS)) {
        let arg = try_or_cannot_cache!(arg, "argument parse");
        let args = match arg.get_data() {
            Some(SplitDwarf)
            | Some(ModuleOnlyFlag)
            | Some(PedanticFlag)
            | Some(Standard(_))
            | Some(ProfileGenerate)
            | Some(ClangProfileUse(_))
            | Some(TestCoverage)
            | Some(Coverage)
            | Some(DoCompilation)
            | Some(Language(_))
            | Some(Output(_))
            | Some(ClangModuleOutput(_))
            | Some(TooHardFlag)
            | Some(XClang(_))
            | Some(IntegratedAs)
            | Some(NoIntegratedAs)
            | Some(TooHard(_)) => cannot_cache!(
                arg.flag_str()
                    .unwrap_or("Can't handle complex arguments through clang",)
            ),
            None => match arg {
                Argument::Raw(_) if follows_plugin_arg => &mut common_args,
                Argument::Raw(flag) => cannot_cache!(
                    "Can't handle Raw arguments with -Xclang",
                    flag.to_str().unwrap_or("").to_string()
                ),
                Argument::UnknownFlag(flag) => {
                    cannot_cache!(
                        "Can't handle UnknownFlag arguments with -Xclang",
                        flag.to_str().unwrap_or("").to_string()
                    )
                }
                _ => unreachable!(),
            },
            Some(DiagnosticsColor(_))
            | Some(DiagnosticsColorFlag)
            | Some(NoDiagnosticsColorFlag)
            | Some(Arch(_))
            | Some(PassThrough(_))
            | Some(PassThroughFlag)
            | Some(PassThroughPath(_))
            | Some(SerializeDiagnostics(_)) => &mut common_args,
            Some(UnhashedFlag) | Some(Unhashed(_)) => &mut unhashed_args,
            Some(ExtraHashFile(path)) => {
                extra_hash_files.push(cwd.join(path));
                &mut common_args
            }
            Some(ExtraHashFileClangModuleFile(val)) => {
                // -fmodule-file can be either "path" or "name=path"
                let val_str = val.to_string_lossy();
                let path = if let Some(idx) = val_str.find('=') {
                    PathBuf::from(&val_str[idx + 1..])
                } else {
                    PathBuf::from(val)
                };
                extra_hash_files.push(cwd.join(path));
                &mut common_args
            }
            Some(PreprocessorArgumentFlag)
            | Some(PreprocessorArgument(_))
            | Some(PreprocessorArgumentPath(_)) => &mut preprocessor_args,
            Some(DepTarget(_)) | Some(DepArgumentPath(_)) | Some(NeedDepTarget) => {
                &mut dependency_args
            }
        };
        follows_plugin_arg = match arg.flag_str() {
            Some(s) => s == "-plugin-arg",
            _ => false,
        };

        // Normalize attributes such as "-I foo", "-D FOO=bar", as
        // "-Ifoo", "-DFOO=bar", etc. and "-includefoo", "idirafterbar" as
        // "-include foo", "-idirafter bar", etc.
        let norm = match arg.flag_str() {
            Some(s) if s.len() == 2 => NormalizedDisposition::Concatenated,
            _ => NormalizedDisposition::Separated,
        };
        for arg in arg.normalize(norm).iter_os_strings() {
            args.push("-Xclang".into());
            args.push(arg);
        }
    }

    // We only support compilation.
    if !compilation {
        return CompilerArguments::NotCompilation;
    }
    // Can't cache compilations with multiple inputs.
    if multiple_input {
        cannot_cache!(
            "multiple input files",
            format!("{:?}", multiple_input_files)
        );
    }
    let input = match input_arg {
        Some(i) => i,
        // We can't cache compilation without an input.
        None => cannot_cache!("no input file"),
    };
    let language = match language {
        None => {
            let mut lang = Language::from_file_name(Path::new(&input));
            if let (Some(Language::C), true) = (lang, plusplus) {
                lang = Some(Language::Cxx);
            }
            lang
        }
        l => l,
    };
    let language = match language {
        Some(l) => l,
        None => cannot_cache!("unknown source language"),
    };
    let mut outputs = BTreeMap::new();
    let output = match output_arg {
        // We can't cache compilation that doesn't go to a file
        None => {
            let default_output = Path::new(&input).with_extension("o");
            let Some(file_name) = default_output.file_name() else {
                cannot_cache!("input has no file name");
            };
            PathBuf::from(file_name)
        }
        Some(o) => o,
    };
    if split_dwarf {
        let dwo = output.with_extension("dwo");
        let Some(dwo_str) = dwo.to_str() else {
            cannot_cache!("non-UTF-8 split dwarf path");
        };
        common_args.push(OsString::from("-D_gsplit_dwarf_path=".to_owned() + dwo_str));
        // -gsplit-dwarf doesn't guarantee .dwo file if no -g is specified
        outputs.insert(
            "dwo",
            ArtifactDescriptor {
                path: dwo,
                optional: true,
            },
        );
    }
    if outputs_gcno {
        let gcno = output.with_extension("gcno");
        outputs.insert(
            "gcno",
            ArtifactDescriptor {
                path: gcno,
                optional: false,
            },
        );
        profile_generate = true;
    }

    // If the language doesn't need preprocessing, it doesn't generate a dependency file. See issue #2664
    if language.needs_c_preprocessing() {
        if need_explicit_dep_target {
            dependency_args.push(dep_flag);
            dependency_args.push(dep_target.unwrap_or_else(|| output.clone().into_os_string()));
        }
        if let DepArgumentRequirePath::Missing = need_explicit_dep_argument_path {
            dependency_args.push(OsString::from("-MF"));
            dependency_args.push(Path::new(&output).with_extension("d").into_os_string());
        }

        if let Some(path) = dep_path {
            outputs.insert(
                "d",
                ArtifactDescriptor {
                    path: path.clone(),
                    optional: false,
                },
            );
        }
    }

    if let Some(path) = serialize_diagnostics {
        outputs.insert(
            "dia",
            ArtifactDescriptor {
                path: path.clone(),
                optional: false,
            },
        );
    }

    if !module_only_flag {
        outputs.extend(module_output_path.into_iter().map(|p| {
            (
                "module",
                module_artifact_descriptor(Path::new(&input), &output, p.as_deref()),
            )
        }));
    }

    // Sometimes if this is precompiled this will be a module file,
    // however we call it an object because there MUST be an object file output.
    outputs.insert(
        "obj",
        ArtifactDescriptor {
            path: output,
            optional: false,
        },
    );

    CompilerArguments::Ok(ParsedArguments {
        input: input.into(),
        double_dash_input,
        language,
        compilation_flag,
        depfile: None,
        outputs,
        dependency_args,
        preprocessor_args,
        common_args,
        arch_args,
        unhashed_args,
        extra_hash_files,
        uses_external_assembler: !integrated_assembler,
        profile_generate,
        color_mode,
    })
}

fn module_artifact_descriptor(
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
