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

//! GCC command-line flag tables, `@file` response expansion, and argument parsing.

use super::args::*;
use super::c::{ArtifactDescriptor, CCompilerKind, ParsedArguments};
use super::{ColorMode, CompilerArguments, Language, clang};
use crate::util::OsStrExt;
use std::{collections::HashMap, env, ffi::OsString, fs::{self, File}, io::Read, path::{Path,PathBuf}};

ArgData! { pub
    TooHardFlag,
    TooHard(OsString),
    DiagnosticsColor(OsString),
    DiagnosticsColorFlag,
    NoDiagnosticsColorFlag,
    // Should only be necessary for -Xclang flags - unknown flags not hidden behind
    // that are assumed to not affect compilation
    PassThroughFlag,
    PassThrough(OsString),
    PassThroughPath(PathBuf),
    PreprocessorArgumentFlag,
    PreprocessorArgument(OsString),
    PreprocessorArgumentPath(PathBuf),
    // Used for arguments that shouldn't affect the computed hash
    UnhashedFlag,
    Unhashed(OsString),
    DoCompilation,
    Output(PathBuf),
    NeedDepTarget,
    // Though you might think this should be a path as it's a Makefile target,
    // it's not treated as a path by the compiler - it's just written wholesale
    // (including any funny make syntax) into the dep file.
    DepTarget(OsString),
    DepArgumentPath(PathBuf),
    Language(OsString),
    SplitDwarf,
    ProfileGenerate,
    ClangProfileUse(PathBuf),
    TestCoverage,
    Coverage,
    ModuleOnlyFlag,
    ExtraHashFile(PathBuf),
    // Only valid for clang, but this needs to be here since clang shares gcc's arg parsing.
    // For -fmodule-file which can be either "path" or "name=path"
    ExtraHashFileClangModuleFile(OsString),
    // For -fmodule-output
    ClangModuleOutput(OsString),
    XClang(OsString),
    Arch(OsString),
    PedanticFlag,
    Standard(OsString),
    SerializeDiagnostics(PathBuf),
    // Only valid for clang, but this needs to be here since clang shares gcc's
    // arg parsing.
    IntegratedAs,
    NoIntegratedAs,
}

use self::ArgData::*;

const ARCH_FLAG: &str = "-arch";

// Mostly taken from https://github.com/ccache/ccache/blob/master/src/ccache/compopt.cpp#L52-L183
counted_array!(pub static ARGS: [ArgInfo<ArgData>; _] = [
    flag!("-", TooHardFlag),
    flag!("--coverage", Coverage),
    take_arg!("--param", OsString, Separated, PassThrough),
    flag!("--save-temps", TooHardFlag),
    flag!("--save-temps=cwd", TooHardFlag),
    flag!("--save-temps=obj", TooHardFlag),
    take_arg!("--serialize-diagnostics", PathBuf, Separated, SerializeDiagnostics),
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
    take_arg!("-fdiagnostics-color", OsString, Concatenated(b'='), DiagnosticsColor),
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
    take_arg!("-idirafter", PathBuf, CanBeSeparated, PreprocessorArgumentPath),
    take_arg!("-iframework", PathBuf, CanBeSeparated, PreprocessorArgumentPath),
    take_arg!("-imacros", PathBuf, CanBeSeparated, PreprocessorArgumentPath),
    take_arg!("-imultilib", PathBuf, CanBeSeparated, PreprocessorArgumentPath),
    take_arg!("-include", PathBuf, CanBeSeparated, PreprocessorArgumentPath),
    take_arg!("-index-store-path", OsString, Separated, TooHard),
    take_arg!("-install_name", OsString, Separated, PassThrough),
    take_arg!("-iprefix", PathBuf, CanBeSeparated, PreprocessorArgumentPath),
    take_arg!("-iquote", PathBuf, CanBeSeparated, PreprocessorArgumentPath),
    take_arg!("-isysroot", PathBuf, CanBeSeparated, PreprocessorArgumentPath),
    take_arg!("-isystem", PathBuf, CanBeSeparated, PreprocessorArgumentPath),
    take_arg!("-ivfsstatcache", PathBuf, CanBeSeparated, PassThroughPath),
    take_arg!("-iwithprefix", PathBuf, CanBeSeparated, PreprocessorArgumentPath),
    take_arg!("-iwithprefixbefore", PathBuf, CanBeSeparated, PreprocessorArgumentPath),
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
    take_arg!("-stdlib", OsString, Concatenated(b'='), PreprocessorArgument),
    flag!("-trigraphs", PreprocessorArgumentFlag),
    take_arg!("-u", OsString, CanBeSeparated, PassThrough),
    take_arg!("-x", OsString, CanBeSeparated, Language),
    take_arg!("-z", OsString, CanBeSeparated, PassThrough),
    take_arg!("@", OsString, Concatenated, TooHard),
]);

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
    let dont_cache_multiarch = env::var("SCCACHE_CACHE_MULTIARCH").is_err();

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
                cannot_cache!(arg.flag_str().expect("Can't be Argument::Raw/UnknownFlag",))
            }
            Some(ModuleOnlyFlag) => module_only_flag = true,
            Some(PedanticFlag) | Some(Standard(_)) => {}
            Some(SplitDwarf) => split_dwarf = true,
            Some(DoCompilation) => {
                compilation = true;
                compilation_flag =
                    OsString::from(arg.flag_str().expect("Compilation flag expected"));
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
                dep_flag = OsString::from(arg.flag_str().expect("Dep target flag expected"));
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
                match seen_arch {
                    Some(s) if &s != arch && dont_cache_multiarch => {
                        cannot_cache!(
                            "multiple different -arch, and SCCACHE_CACHE_MULTIARCH not set"
                        )
                    }
                    _ => {}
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
    for arg in ArgsIter::new(xclang_it, (&ARGS[..], &clang::ARGS[..])) {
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
    let mut outputs = HashMap::new();
    let output = match output_arg {
        // We can't cache compilation that doesn't go to a file
        None => PathBuf::from(Path::new(&input).with_extension("o").file_name().unwrap()),
        Some(o) => o,
    };
    if split_dwarf {
        let dwo = output.with_extension("dwo");
        common_args.push(OsString::from(
            "-D_gsplit_dwarf_path=".to_owned() + dwo.to_str().unwrap(),
        ));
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

/// Iterator expanding GCC/Clang `@file` response-file arguments recursively.
pub struct ExpandIncludeFile<'a> {
    cwd: &'a Path,
    stack: Vec<OsString>,
}

impl<'a> ExpandIncludeFile<'a> {
    /// Creates an iterator expanding `@file` entries in `args` relative to `cwd`.
    pub fn new(cwd: &'a Path, args: &[OsString]) -> Self {
        ExpandIncludeFile {
            stack: args.iter().rev().map(|a| a.to_owned()).collect(),
            cwd,
        }
    }
}

impl Iterator for ExpandIncludeFile<'_> {
    type Item = OsString;

    fn next(&mut self) -> Option<OsString> {
        loop {
            let arg = self.stack.pop()?;
            let Some(suffix) = arg.split_prefix("@") else {
                return Some(arg);
            };
            let file = self.cwd.join(suffix);

            // According to gcc [1], @file means:
            //
            //     Read command-line options from file. The options read are
            //     inserted in place of the original @file option. If file does
            //     not exist, or cannot be read, then the option will be
            //     treated literally, and not removed.
            //
            //     Options in file are separated by whitespace. A
            //     whitespace character may be included in an option by
            //     surrounding the entire option in either single or double
            //     quotes. Any character (including a backslash) may be
            //     included by prefixing the character to be included with
            //     a backslash. The file may itself contain additional
            //     @file options; any such options will be processed
            //     recursively.
            //
            // So here we interpret any I/O errors as "just return this
            // argument". On a successful read the contents are tokenized using
            // the same rules GCC and Clang apply (quotes group an argument and
            // a backslash escapes the next character) and spliced into the
            // argument stream in place of the original `@file`. Because the
            // local and distributed commands are later reconstructed from the
            // parsed (expanded) arguments, the response file never needs to
            // exist on a remote machine, so such compilations can be both
            // cached and distributed.
            //
            // If the read fails we return the original `@file` argument, which
            // the parser treats as `TooHard` and refuses to cache, so we fall
            // back to invoking the compiler directly.
            //
            // [1]: https://gcc.gnu.org/onlinedocs/gcc/Overall-Options.html#Overall-Options
            let mut contents = String::new();
            let res = File::open(&file).and_then(|mut f| f.read_to_string(&mut contents));
            if let Err(e) = res {
                debug!("failed to read @-file `{}`: {}", file.display(), e);
                return Some(arg);
            }
            let new_args = split_gnu_response_file_args(&contents);
            self.stack.extend(new_args.into_iter().rev());
        }
    }
}

/// Split the contents of a GCC/Clang `@response` file into arguments.
///
/// This mirrors `llvm::cl::TokenizeGNUCommandLine`, the routine Clang (and,
/// equivalently, GCC) uses to parse response files:
///
///  - Arguments are separated by whitespace.
///  - A single- or double-quoted string is part of a single argument; the
///    surrounding quotes are removed and may abut unquoted text (`a"b"c` is one
///    argument `abc`).
///  - A backslash escapes the following character, which is taken literally.
///    Backslashes are literal inside single quotes, but still escape inside
///    double quotes.
///  - Empty quoted strings (`""`) produce no argument. This matches Clang;
///    GCC's `buildargv` would instead emit an empty argument, but a bare `""`
///    argument is meaningless to a compiler so the difference is immaterial.
///
/// Whitespace is restricted to ASCII, matching the compilers' own tokenizers
/// (a non-ASCII Unicode space inside a filename must not split an argument).
pub fn split_gnu_response_file_args(contents: &str) -> Vec<OsString> {
    let mut args = Vec::new();
    let mut token = String::new();
    let mut chars = contents.chars();

    while let Some(c) = chars.next() {
        match c {
            c if c.is_ascii_whitespace() => {
                if !token.is_empty() {
                    args.push(OsString::from(std::mem::take(&mut token)));
                }
            }
            '\\' => {
                // A backslash escapes the next character, if any.
                if let Some(next) = chars.next() {
                    token.push(next);
                }
            }
            '\'' | '"' => {
                let quote = c;
                while let Some(qc) = chars.next() {
                    if qc == quote {
                        break;
                    }
                    // Backslash escapes inside double-quoted strings only.
                    if quote == '"' && qc == '\\' {
                        if let Some(next) = chars.next() {
                            token.push(next);
                        }
                    } else {
                        token.push(qc);
                    }
                }
            }
            c => token.push(c),
        }
    }

    if !token.is_empty() {
        args.push(OsString::from(token));
    }

    args
}


#[cfg(test)]
mod test {
    use super::*;
    use itertools::assert_equal;
    use std::io::Write;
    use temp_env::{with_var, with_var_unset};

    fn parse_with(
        args: &[&str],
        plusplus: bool,
        kind: CCompilerKind,
    ) -> CompilerArguments<ParsedArguments> {
        let os_args: Vec<OsString> = args.iter().map(OsString::from).collect();
        parse_arguments(&os_args, ".".as_ref(), &ARGS[..], plusplus, kind)
    }

    fn parse_gcc(args: &[&str]) -> CompilerArguments<ParsedArguments> {
        parse_with(args, false, CCompilerKind::Gcc)
    }

    fn parse_ok(args: &[&str]) -> ParsedArguments {
        match parse_gcc(args) {
            CompilerArguments::Ok(parsed) => parsed,
            other => panic!("unexpected parse result for {args:?}: {other:?}"),
        }
    }

    fn parse_ok_with(args: &[&str], plusplus: bool, kind: CCompilerKind) -> ParsedArguments {
        match parse_with(args, plusplus, kind) {
            CompilerArguments::Ok(parsed) => parsed,
            other => panic!("unexpected parse result for {args:?}: {other:?}"),
        }
    }

    fn req(path: &str) -> ArtifactDescriptor {
        ArtifactDescriptor {
            path: path.into(),
            optional: false,
        }
    }

    fn opt(path: &str) -> ArtifactDescriptor {
        ArtifactDescriptor {
            path: path.into(),
            optional: true,
        }
    }

    #[test]
    fn test_parse_arguments_basic_and_defaults() {
        let a = parse_ok(&["-c", "foo.c", "-o", "foo.o"]);
        assert_eq!(Some("foo.c"), a.input.to_str());
        assert_eq!(Language::C, a.language);
        assert_eq!(Some("-c"), a.compilation_flag.to_str());
        assert!(a.uses_external_assembler);
        assert_map_contains!(a.outputs, ("obj", req("foo.o")));
        assert!(a.preprocessor_args.is_empty());
        assert!(a.common_args.is_empty());

        let def_name = parse_ok(&["-c", "foo.c"]);
        assert_eq!(Some("foo.c"), def_name.input.to_str());
        assert_eq!(Language::C, def_name.language);
        assert_map_contains!(def_name.outputs, ("obj", req("foo.o")));

        let def_dir = parse_ok(&["-c", "/tmp/foo.c"]);
        assert_map_contains!(def_dir.outputs, ("obj", req("foo.o")));

        let plus = parse_ok_with(&["-c", "foo.c", "-o", "foo.o"], true, CCompilerKind::Gcc);
        assert_eq!(Language::Cxx, plus.language);
        assert_eq!(Some("-c"), plus.compilation_flag.to_str());
        assert_map_contains!(plus.outputs, ("obj", req("foo.o")));
    }

    #[test]
    fn test_parse_arguments_split_dwarf_and_linker_options() {
        let dwarf = parse_ok(&["-gsplit-dwarf", "-c", "foo.cpp", "-o", "foo.o"]);
        assert_eq!(Some("foo.cpp"), dwarf.input.to_str());
        assert_eq!(Language::Cxx, dwarf.language);
        assert_map_contains!(dwarf.outputs, ("obj", req("foo.o")), ("dwo", opt("foo.dwo")));
        assert!(dwarf.preprocessor_args.is_empty());
        assert!(
            dwarf.common_args.contains(&"-gsplit-dwarf".into())
                && dwarf.common_args.contains(&"-D_gsplit_dwarf_path=foo.dwo".into())
        );

        let linker = parse_ok(&[
            "-Wl,--unresolved-symbols=report-all",
            "-z",
            "call-nop=suffix-nop",
            "-z",
            "deps",
            "-c",
            "foo.c",
            "-o",
            "foo.o",
        ]);
        assert_eq!(Language::C, linker.language);
        assert_map_contains!(linker.outputs, ("obj", req("foo.o")));
        assert!(linker.preprocessor_args.is_empty());
        assert_eq!(3, linker.common_args.len());
    }

    #[test]
    fn test_parse_arguments_coverage_and_profile_generate() {
        for (flag, expects_gcno) in [
            ("--coverage", true),
            ("-ftest-coverage", true),
            ("-fprofile-generate", false),
        ] {
            let a = parse_ok(&[flag, "-c", "foo.cpp", "-o", "foo.o"]);
            assert_eq!(Some("foo.cpp"), a.input.to_str());
            assert_eq!(Language::Cxx, a.language);
            if expects_gcno {
                assert_map_contains!(a.outputs, ("obj", req("foo.o")), ("gcno", req("foo.gcno")));
            } else {
                assert_map_contains!(a.outputs, ("obj", req("foo.o")));
            }
            assert!(a.preprocessor_args.is_empty());
            assert_eq!(ovec![flag], a.common_args);
            assert!(a.profile_generate);
        }
    }

    #[test]
    fn test_parse_arguments_depfile_skipped_for_non_preprocessed_inputs() {
        let asm = parse_ok(&["-c", "foo.s", "-o", "foo.o", "-MD", "-MF", "foo.d"]);
        assert_eq!(Some("foo.s"), asm.input.to_str());
        assert_eq!(Language::Assembler, asm.language);
        assert_equal(asm.outputs, vec![("obj", req("foo.o"))]);
        assert!(asm.preprocessor_args.is_empty());

        let pre = parse_ok_with(
            &["-c", "foo.i", "-o", "foo.o", "-MD", "-MF", "foo.d"],
            false,
            CCompilerKind::Clang,
        );
        assert_eq!(Some("foo.i"), pre.input.to_str());
        assert_eq!(Language::CPreprocessed, pre.language);
        assert_equal(pre.outputs, vec![("obj", req("foo.o"))]);
        assert!(pre.preprocessor_args.is_empty());
    }

    #[test]
    fn test_parse_arguments_extra_values_and_unhashed() {
        let extra = parse_ok(&["-c", "foo.cc", "-fabc", "-o", "foo.o", "-mxyz"]);
        assert_eq!(Language::Cxx, extra.language);
        assert_map_contains!(extra.outputs, ("obj", req("foo.o")));
        assert!(extra.preprocessor_args.is_empty());
        assert_eq!(ovec!["-fabc", "-mxyz"], extra.common_args);

        let values = parse_ok(&[
            "-c", "foo.cxx", "-fabc", "-I", "include", "-o", "foo.o", "-include", "file",
        ]);
        assert_eq!(Language::Cxx, values.language);
        assert_eq!(ovec!["-Iinclude", "-include", "file"], values.preprocessor_args);
        assert_eq!(ovec!["-fabc"], values.common_args);

        let pipe = parse_ok(&["-c", "foo.c", "-o", "foo.o", "-pipe"]);
        assert_eq!(Language::C, pipe.language);
        assert!(pipe.preprocessor_args.is_empty());
        assert!(pipe.common_args.is_empty());
        assert_eq!(ovec!["-pipe"], pipe.unhashed_args);
    }

    #[test]
    fn test_parse_arguments_dependency_flags() {
        let preproc = parse_ok(&[
            "-c", "foo.c", "-fabc", "-MF", "foo.o.d", "-o", "foo.o", "-MQ", "abc", "-nostdinc",
        ]);
        assert_map_contains!(preproc.outputs, ("obj", req("foo.o")), ("d", req("foo.o.d")));
        assert_eq!(ovec!["-MF", "foo.o.d"], preproc.dependency_args);
        assert_eq!(ovec!["-nostdinc"], preproc.preprocessor_args);
        assert_eq!(ovec!["-fabc"], preproc.common_args);

        let cases: &[(&[&str], &[&str], bool)] = &[
            (
                &["-c", "foo.c", "-MT", "depfile", "-fabc", "-MF", "foo.o.d", "-o", "foo.o"],
                &["-MF", "foo.o.d"],
                true,
            ),
            (
                &["-c", "foo.c", "-MT", "depfile", "-fabc", "-MF", "foo.o.d", "-o", "foo.o", "-MD"],
                &["-MF", "foo.o.d", "-MD", "-MT", "depfile"],
                true,
            ),
            (
                &["-c", "foo.c", "-MQ", "depfile", "-fabc", "-MF", "foo.o.d", "-o", "foo.o", "-MD"],
                &["-MF", "foo.o.d", "-MD", "-MQ", "depfile"],
                true,
            ),
            (
                &["-c", "foo.c", "-fabc", "-MF", "foo.o.d", "-o", "foo.o", "-MD"],
                &["-MF", "foo.o.d", "-MD", "-MT", "foo.o"],
                true,
            ),
            (
                &["-c", "foo/bar.c", "-fabc", "-o", "foo/bar.o", "-MMD"],
                &["-MMD", "-MT", "foo/bar.o", "-MF", "foo/bar.d"],
                false,
            ),
        ];
        for (args, expected_dep, expect_d_output) in cases {
            let parsed = parse_ok(args);
            let expected: Vec<OsString> = expected_dep.iter().map(OsString::from).collect();
            assert_eq!(expected, parsed.dependency_args, "{args:?}");
            assert_eq!(ovec!["-fabc"], parsed.common_args, "{args:?}");
            if *expect_d_output {
                assert_map_contains!(parsed.outputs, ("obj", req("foo.o")), ("d", req("foo.o.d")));
            } else {
                assert_map_contains!(parsed.outputs, ("obj", req("foo/bar.o")));
            }
        }
    }

    #[test]
    fn test_parse_arguments_double_dash() {
        let gcc = parse_ok(&["-c", "-o", "foo.o", "--", "foo.c"]);
        assert_eq!(Some("foo.c"), gcc.input.to_str());
        assert!(!gcc.double_dash_input);
        assert_eq!(ovec!["--"], gcc.common_args);

        let clang = parse_ok_with(
            &["-c", "-o", "foo.o", "--", "foo.c"],
            false,
            CCompilerKind::Clang,
        );
        assert_eq!(Some("foo.c"), clang.input.to_str());
        assert!(clang.double_dash_input);
        assert!(clang.common_args.is_empty());

        let trailing = parse_ok_with(
            &["-c", "-o", "foo.o", "foo.c", "--"],
            false,
            CCompilerKind::Clang,
        );
        assert!(!trailing.double_dash_input);
        assert!(trailing.common_args.is_empty());

        assert_eq!(
            CompilerArguments::CannotCache("multiple input files", Some("[\"bar.c\"]".to_string())),
            parse_with(&["-c", "-o", "foo.o", "foo.c", "--", "bar.c"], false, CCompilerKind::Clang)
        );
        assert_eq!(
            CompilerArguments::CannotCache("multiple input files", Some("[\"-fPIC\"]".to_string())),
            parse_with(&["-c", "-o", "foo.o", "foo.c", "--", "-fPIC"], false, CCompilerKind::Clang)
        );
    }

    #[test]
    fn test_parse_arguments_diagnostics_color() {
        for (flag, expected) in [
            ("-fdiagnostics-color=always", ColorMode::On),
            ("-fdiagnostics-color=never", ColorMode::Off),
            ("-fdiagnostics-color=auto", ColorMode::Auto),
            ("-fno-diagnostics-color", ColorMode::Off),
            ("-fdiagnostics-color", ColorMode::On),
        ] {
            assert_eq!(parse_ok(&["-c", "foo.c", flag]).color_mode, expected, "{flag}");
        }
    }

    #[test]
    fn test_parse_arguments_not_compilation_and_cannot_cache() {
        for args in [
            &[][..],
            &["-o", "foo"],
            &["-shared", "foo.o", "-o", "foo.so", "bar.o"],
        ] {
            assert_eq!(CompilerArguments::NotCompilation, parse_gcc(args), "{args:?}");
        }

        for (args, reason, detail) in [
            (
                &["-c", "foo.c", "-o", "foo.o", "bar.c"][..],
                "multiple input files",
                Some("[\"bar.c\"]"),
            ),
            (
                &["-c", "foo.c", "-o", "foo.o", "bar.c", "baz.c"],
                "multiple input files",
                Some("[\"bar.c\", \"baz.c\"]"),
            ),
            (&["-c", "foo.c", "-fstack-usage", "-o", "foo.o"], "-fstack-usage", None),
            (&["-c", "foo.c", "-fcallgraph-info", "-o", "foo.o"], "-fcallgraph-info", None),
            (
                &["-c", "foo.c", "-fcallgraph-info=su,da", "-o", "foo.o"],
                "-fcallgraph-info",
                None,
            ),
            (&["-c", "foo.c", "-save-temps", "-o", "foo.o"], "-save-temps", None),
            (&["-c", "foo.c", "-save-temps=cwd", "-o", "foo.o"], "-save-temps=cwd", None),
            (&["-c", "foo.c", "-save-temps=obj", "-o", "foo.o"], "-save-temps=obj", None),
            (&["-c", "foo.c", "--save-temps", "-o", "foo.o"], "--save-temps", None),
            (&["-c", "foo.c", "--save-temps=cwd", "-o", "foo.o"], "--save-temps=cwd", None),
            (&["-c", "foo.c", "--save-temps=obj", "-o", "foo.o"], "--save-temps=obj", None),
            (&["-c", "foo.c", "-fplugin=plugin.so", "-o", "foo.o"], "-fplugin", None),
            (&["-c", "foo.c", "-fplugin=libcc1plugin", "-o", "foo.o"], "-fplugin", None),
            (&["-c", "foo.c", "-fprofile-use", "-o", "foo.o"], "-fprofile-use", None),
            (&["-c", "foo.c", "-fprofile-use=file", "-o", "foo.o"], "-fprofile-use", None),
            (&["-c", "foo.cpp", "-fmodules-ts", "-o", "foo.o"], "-fmodules-ts", None),
            (&["-c", "foo.cpp", "-fmodules", "-o", "foo.o"], "-fmodules", None),
            (&["-c", "foo.c", "@foo", "-o", "foo.o"], "@", None),
            (&["-c", "foo.c", "-o", "@foo"], "@", None),
            (
                &["-c", "foo.c", "-index-store-path", "index.store", "-o", "foo.o"],
                "-index-store-path",
                None,
            ),
        ] {
            assert_eq!(
                CompilerArguments::CannotCache(reason, detail.map(str::to_string)),
                parse_gcc(args),
                "{args:?}"
            );
        }
    }

    #[test]
    fn test_parse_arguments_multiarch() {
        with_var_unset("SCCACHE_CACHE_MULTIARCH", || {
            assert_eq!(
                CompilerArguments::CannotCache(
                    "multiple different -arch, and SCCACHE_CACHE_MULTIARCH not set",
                    None
                ),
                parse_gcc(&["-fPIC", "-arch", "arm64", "-arch", "i386", "-o", "foo.o", "-c", "foo.cpp"])
            );
        });

        parse_ok(&["-arch", "arm64", "-o", "foo.o", "-c", "foo.cpp"]);

        with_var("SCCACHE_CACHE_MULTIARCH", Some("1"), || {
            parse_ok(&["-arch", "arm64", "-arch", "arm64", "-o", "foo.o", "-c", "foo.cpp"]);
            let a = parse_ok(&[
                "-fPIC", "-arch", "arm64", "-arch", "i386", "-o", "foo.o", "-c", "foo.cpp",
            ]);
            assert_eq!(Some("foo.cpp"), a.input.to_str());
            assert_eq!(Language::Cxx, a.language);
            assert_map_contains!(a.outputs, ("obj", req("foo.o")));
            assert!(a.preprocessor_args.is_empty());
            assert_eq!(ovec!["-fPIC"], a.common_args);
            assert_eq!(ovec!["-arch", "arm64", "-arch", "i386"], a.arch_args);
        });
    }

    #[test]
    fn test_response_files_and_splitting() {
        assert_eq!(
            ovec!["-c", "foo.c", "-o", "foo.o"],
            split_gnu_response_file_args("-c foo.c\n\t-o  foo.o\n")
        );
        assert_eq!(
            ovec!["-I", "/a path/with spaces", "-DFOO=bar baz"],
            split_gnu_response_file_args("-I \"/a path/with spaces\" '-DFOO=bar baz'")
        );
        assert_eq!(ovec!["-DA=a b c"], split_gnu_response_file_args("-DA=\"a b c\""));
        assert_eq!(ovec!["a b", "c\\d"], split_gnu_response_file_args("a\\ b c\\\\d"));
        assert_eq!(
            ovec!["a\"b", "c\\d"],
            split_gnu_response_file_args("\"a\\\"b\" 'c\\d'")
        );
        assert_eq!(ovec!["-c", "foo.c"], split_gnu_response_file_args("-c \"\" foo.c"));
        assert!(split_gnu_response_file_args("").is_empty());
        assert!(split_gnu_response_file_args("   \n\t").is_empty());
        assert_eq!(ovec!["foo"], split_gnu_response_file_args("foo\\"));
        assert_eq!(ovec!["x"], split_gnu_response_file_args("\"x\\"));
        assert_eq!(ovec!["abc"], split_gnu_response_file_args("\"abc"));
        assert_eq!(ovec!["a b"], split_gnu_response_file_args("'a b"));

        let td = tempfile::Builder::new().prefix("sccache").tempdir().unwrap();
        let plain = td.path().join("foo");
        File::create(&plain).unwrap().write_all(b"  -c foo.c -o foo.o  ").unwrap();
        let a = parse_ok(&[&format!("@{}", plain.display())]);
        assert_eq!(Some("foo.c"), a.input.to_str());
        assert_eq!(Language::C, a.language);
        assert_map_contains!(a.outputs, ("obj", req("foo.o")));
        assert!(a.preprocessor_args.is_empty());
        assert!(a.common_args.is_empty());

        let quoted = td.path().join("args");
        File::create(&quoted)
            .unwrap()
            .write_all(b"-c foo.c -o foo.o \"-DGREETING=hello world\"\n")
            .unwrap();
        let q = parse_ok(&[&format!("@{}", quoted.display())]);
        assert_eq!(Some("foo.c"), q.input.to_str());
        assert_map_contains!(q.outputs, ("obj", req("foo.o")));
        assert_eq!(ovec!["-DGREETING=hello world"], q.common_args);
    }
}
