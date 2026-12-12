//! GCC and Clang command-line argument classification and output derivation.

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
    ARGS,
    ArgData::{self, *},
    ExpandIncludeFile,
};
use crate::compiler::{
    ColorMode, CompilerArguments, Language, ParseStop,
    args::{ArgDisposition, ArgsIter, Argument, IntoArg, NormalizedDisposition, SearchableArgInfo},
    c::{ArtifactDescriptor, CCompilerKind, ParsedArguments},
    clang,
};
use crate::util::OsStrExt;
use std::{
    collections::BTreeMap,
    ffi::{OsStr, OsString},
    path::{Path, PathBuf},
};

enum DepArgumentRequirePath {
    NotNeeded,
    Missing,
    Provided,
}

struct GccParseState {
    output_arg: Option<PathBuf>,
    module_output_path: Option<Option<PathBuf>>,
    module_only_flag: bool,
    input_arg: Option<OsString>,
    double_dash_input: bool,
    dep_target: Option<OsString>,
    dep_flag: OsString,
    common_args: Vec<OsString>,
    arch_args: Vec<OsString>,
    unhashed_args: Vec<OsString>,
    preprocessor_args: Vec<OsString>,
    dependency_args: Vec<OsString>,
    extra_hash_files: Vec<PathBuf>,
    compilation: bool,
    multiple_input: bool,
    multiple_input_files: Vec<OsString>,
    split_dwarf: bool,
    need_explicit_dep_target: bool,
    dep_path: Option<PathBuf>,
    need_explicit_dep_argument_path: DepArgumentRequirePath,
    language: Option<Language>,
    integrated_assembler: bool,
    compilation_flag: OsString,
    profile_generate: bool,
    outputs_gcno: bool,
    xclangs: Vec<OsString>,
    color_mode: ColorMode,
    seen_arch: Option<OsString>,
    serialize_diagnostics: Option<PathBuf>,
}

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
    CompilerArguments::from_parse_result(parse_arguments_inner(
        arguments, cwd, arg_info, plusplus, kind,
    ))
}

fn parse_arguments_inner<S>(
    arguments: &[OsString],
    cwd: &Path,
    arg_info: S,
    plusplus: bool,
    kind: CCompilerKind,
) -> Result<ParsedArguments, ParseStop>
where
    S: SearchableArgInfo<ArgData>,
{
    let mut state = GccParseState::new(&kind);
    state.parse_primary_args(arguments, cwd, arg_info, &kind)?;
    state.parse_xclang_args(cwd)?;
    state.finish(plusplus)
}

impl GccParseState {
    fn new(kind: &CCompilerKind) -> Self {
        Self {
            output_arg: None,
            module_output_path: None,
            module_only_flag: false,
            input_arg: None,
            double_dash_input: false,
            dep_target: None,
            dep_flag: OsString::from("-MT"),
            common_args: Vec::new(),
            arch_args: Vec::new(),
            unhashed_args: Vec::new(),
            preprocessor_args: Vec::new(),
            dependency_args: Vec::new(),
            extra_hash_files: Vec::new(),
            compilation: false,
            multiple_input: false,
            multiple_input_files: Vec::new(),
            split_dwarf: false,
            need_explicit_dep_target: false,
            dep_path: None,
            need_explicit_dep_argument_path: DepArgumentRequirePath::NotNeeded,
            language: None,
            // Clang assembles in-process unless told otherwise; the other compilers
            // parsed here always hand off to a separate assembler.
            integrated_assembler: *kind == CCompilerKind::Clang,
            compilation_flag: OsString::new(),
            profile_generate: false,
            outputs_gcno: false,
            xclangs: Vec::new(),
            color_mode: ColorMode::Auto,
            seen_arch: None,
            serialize_diagnostics: None,
        }
    }

    fn parse_primary_args<S>(
        &mut self,
        arguments: &[OsString],
        cwd: &Path,
        arg_info: S,
        kind: &CCompilerKind,
    ) -> Result<(), ParseStop>
    where
        S: SearchableArgInfo<ArgData>,
    {
        // Expand `@` response files into the stream of arguments before parsing.
        let it = ExpandIncludeFile::new(cwd, arguments);
        let mut args_iter = ArgsIter::new(it, arg_info);
        if *kind == CCompilerKind::Clang {
            args_iter = args_iter.with_double_dashes();
        }

        for arg in args_iter {
            let arg =
                arg.map_err(|err| ParseStop::cannot_cache_with("argument parse", err.to_string()))?;
            reject_unexpanded_at_value(&arg)?;
            self.record_primary_arg(&arg, cwd)?;
            self.route_primary_arg(arg, cwd);
        }

        Ok(())
    }

    fn record_primary_arg(&mut self, arg: &Argument<ArgData>, cwd: &Path) -> Result<(), ParseStop> {
        match arg.get_data() {
            Some(TooHardFlag) | Some(TooHard(_)) => {
                return Err(ParseStop::cannot_cache(
                    arg.flag_str().unwrap_or("unknown flag"),
                ));
            }
            Some(ModuleOnlyFlag) => self.module_only_flag = true,
            Some(PedanticFlag) | Some(Standard(_)) => {}
            Some(SplitDwarf) => self.split_dwarf = true,
            Some(DoCompilation) => {
                self.compilation = true;
                let flag = arg
                    .flag_str()
                    .ok_or_else(|| ParseStop::cannot_cache("missing compilation flag"))?;
                self.compilation_flag = OsString::from(flag);
            }
            Some(ProfileGenerate) => self.profile_generate = true,
            Some(ClangProfileUse(path)) => {
                self.extra_hash_files
                    .push(clang::resolve_profile_use_path(path, cwd));
            }
            Some(TestCoverage) => self.outputs_gcno = true,
            Some(Coverage) => {
                self.outputs_gcno = true;
                self.profile_generate = true;
            }
            Some(IntegratedAs) => self.integrated_assembler = true,
            Some(NoIntegratedAs) => self.integrated_assembler = false,
            Some(DiagnosticsColorFlag) => self.color_mode = ColorMode::On,
            Some(NoDiagnosticsColorFlag) => self.color_mode = ColorMode::Off,
            Some(DiagnosticsColor(value)) => {
                self.color_mode = parse_diagnostics_color(value);
            }
            Some(Output(path)) => self.output_arg = Some(path.clone()),
            Some(ClangModuleOutput(value)) => {
                self.module_output_path = Some(parse_clang_module_output(value)?);
            }
            Some(NeedDepTarget) => {
                self.need_explicit_dep_target = true;
                if let DepArgumentRequirePath::NotNeeded = self.need_explicit_dep_argument_path {
                    self.need_explicit_dep_argument_path = DepArgumentRequirePath::Missing;
                }
            }
            Some(DepTarget(target)) => {
                let flag = arg
                    .flag_str()
                    .ok_or_else(|| ParseStop::cannot_cache("missing dep target flag"))?;
                self.dep_flag = OsString::from(flag);
                self.dep_target = Some(target.clone());
            }
            Some(DepArgumentPath(path)) => {
                self.need_explicit_dep_argument_path = DepArgumentRequirePath::Provided;
                self.dep_path = Some(path.clone());
            }
            Some(SerializeDiagnostics(path)) => {
                self.serialize_diagnostics = Some(path.clone());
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
                self.language = Some(parse_explicit_language(lang)?);
            }
            Some(Arch(arch)) => {
                if self.seen_arch.as_ref().is_some_and(|seen| seen != arch) {
                    return Err(ParseStop::cannot_cache("multiple different -arch"));
                }
                self.seen_arch = Some(arch.clone());
            }
            Some(XClang(value)) => self.xclangs.push(value.clone()),
            None => self.record_raw_or_unknown_arg(arg),
        }

        Ok(())
    }

    fn record_raw_or_unknown_arg(&mut self, arg: &Argument<ArgData>) {
        match arg {
            Argument::Raw(val) if val == "--" => {
                if self.input_arg.is_none() {
                    self.double_dash_input = true;
                }
            }
            Argument::Raw(val) => {
                if self.input_arg.is_some() {
                    self.multiple_input = true;
                    self.multiple_input_files.push(val.clone());
                }
                self.input_arg = Some(val.clone());
            }
            Argument::UnknownFlag(_) | Argument::Flag(_, _) | Argument::WithValue(_, _, _) => {}
        }
    }

    fn route_primary_arg(&mut self, arg: Argument<ArgData>, cwd: &Path) {
        let norm = normalized_disposition(&arg);
        let skip_emit = matches!(
            arg.get_data(),
            Some(DiagnosticsColor(_)) | Some(DiagnosticsColorFlag)
        );

        let target = match arg.get_data() {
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
            | Some(PassThroughPath(_)) => &mut self.common_args,
            Some(UnhashedFlag) | Some(Unhashed(_)) => &mut self.unhashed_args,
            Some(Arch(_)) => &mut self.arch_args,
            Some(ExtraHashFile(path)) => {
                self.extra_hash_files.push(cwd.join(path));
                &mut self.common_args
            }
            Some(ExtraHashFileClangModuleFile(val)) => {
                self.extra_hash_files
                    .push(cwd.join(extract_clang_module_file_path(val)));
                &mut self.common_args
            }
            Some(PreprocessorArgument(_))
            | Some(PreprocessorArgumentFlag)
            | Some(PreprocessorArgumentPath(_)) => &mut self.preprocessor_args,
            Some(DepArgumentPath(_)) | Some(NeedDepTarget) => &mut self.dependency_args,
            Some(DoCompilation)
            | Some(Language(_))
            | Some(Output(_))
            | Some(XClang(_))
            | Some(DepTarget(_))
            | Some(SerializeDiagnostics(_))
            | Some(TooHardFlag)
            | Some(TooHard(_)) => return,
            None => match arg {
                Argument::UnknownFlag(_) => &mut self.common_args,
                Argument::Raw(_) | Argument::Flag(_, _) | Argument::WithValue(_, _, _) => return,
            },
        };

        if !skip_emit {
            target.extend(arg.normalize(norm).iter_os_strings());
        }
    }

    fn parse_xclang_args(&mut self, cwd: &Path) -> Result<(), ParseStop> {
        let xclangs = std::mem::take(&mut self.xclangs);
        let xclang_it = ExpandIncludeFile::new(cwd, &xclangs);
        let mut follows_plugin_arg = false;

        for arg in ArgsIter::new(xclang_it, (ARGS, clang::ARGS)) {
            let arg =
                arg.map_err(|err| ParseStop::cannot_cache_with("argument parse", err.to_string()))?;
            let next_follows_plugin_arg = arg.flag_str() == Some("-plugin-arg");
            let norm = normalized_disposition(&arg);
            let target = self.select_xclang_bucket(&arg, cwd, follows_plugin_arg)?;
            follows_plugin_arg = next_follows_plugin_arg;

            for item in arg.normalize(norm).iter_os_strings() {
                target.push("-Xclang".into());
                target.push(item);
            }
        }

        Ok(())
    }

    fn select_xclang_bucket(
        &mut self,
        arg: &Argument<ArgData>,
        cwd: &Path,
        follows_plugin_arg: bool,
    ) -> Result<&mut Vec<OsString>, ParseStop> {
        match arg.get_data() {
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
            | Some(TooHard(_)) => Err(ParseStop::cannot_cache(
                arg.flag_str()
                    .unwrap_or("Can't handle complex arguments through clang"),
            )),
            None => match arg {
                Argument::Raw(_) if follows_plugin_arg => Ok(&mut self.common_args),
                Argument::Raw(flag) => Err(ParseStop::cannot_cache_with(
                    "Can't handle Raw arguments with -Xclang",
                    flag.to_str().unwrap_or("").to_string(),
                )),
                Argument::UnknownFlag(flag) => Err(ParseStop::cannot_cache_with(
                    "Can't handle UnknownFlag arguments with -Xclang",
                    flag.to_str().unwrap_or("").to_string(),
                )),
                Argument::Flag(_, _) | Argument::WithValue(_, _, _) => Err(
                    ParseStop::cannot_cache("Can't handle complex arguments through clang"),
                ),
            },
            Some(DiagnosticsColor(_))
            | Some(DiagnosticsColorFlag)
            | Some(NoDiagnosticsColorFlag)
            | Some(Arch(_))
            | Some(PassThrough(_))
            | Some(PassThroughFlag)
            | Some(PassThroughPath(_))
            | Some(SerializeDiagnostics(_)) => Ok(&mut self.common_args),
            Some(UnhashedFlag) | Some(Unhashed(_)) => Ok(&mut self.unhashed_args),
            Some(ExtraHashFile(path)) => {
                self.extra_hash_files.push(cwd.join(path));
                Ok(&mut self.common_args)
            }
            Some(ExtraHashFileClangModuleFile(val)) => {
                self.extra_hash_files
                    .push(cwd.join(extract_clang_module_file_path(val)));
                Ok(&mut self.common_args)
            }
            Some(PreprocessorArgumentFlag)
            | Some(PreprocessorArgument(_))
            | Some(PreprocessorArgumentPath(_)) => Ok(&mut self.preprocessor_args),
            Some(DepTarget(_)) | Some(DepArgumentPath(_)) | Some(NeedDepTarget) => {
                Ok(&mut self.dependency_args)
            }
        }
    }

    fn finish(mut self, plusplus: bool) -> Result<ParsedArguments, ParseStop> {
        // We only support compilation.
        if !self.compilation {
            return Err(ParseStop::NotCompilation);
        }
        // Can't cache compilations with multiple inputs.
        if self.multiple_input {
            return Err(ParseStop::cannot_cache_with(
                "multiple input files",
                format!("{:?}", self.multiple_input_files),
            ));
        }
        let input = self
            .input_arg
            .take()
            .ok_or_else(|| ParseStop::cannot_cache("no input file"))?;
        let language = resolve_language(self.language, Path::new(&input), plusplus)?;
        let output = resolve_output_path(self.output_arg.take(), Path::new(&input))?;

        let mut outputs = BTreeMap::new();
        self.configure_split_dwarf_output(&output, &mut outputs)?;
        self.configure_coverage_output(&output, &mut outputs);
        self.configure_dependency_outputs(language, &output, &mut outputs);

        if let Some(path) = self.serialize_diagnostics.take() {
            outputs.insert(
                "dia",
                ArtifactDescriptor {
                    path,
                    optional: false,
                },
            );
        }

        if !self.module_only_flag {
            outputs.extend(self.module_output_path.take().into_iter().map(|p| {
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

        Ok(ParsedArguments {
            input: input.into(),
            double_dash_input: self.double_dash_input,
            language,
            compilation_flag: self.compilation_flag,
            depfile: None,
            outputs,
            dependency_args: self.dependency_args,
            preprocessor_args: self.preprocessor_args,
            common_args: self.common_args,
            arch_args: self.arch_args,
            unhashed_args: self.unhashed_args,
            extra_hash_files: self.extra_hash_files,
            uses_external_assembler: !self.integrated_assembler,
            profile_generate: self.profile_generate,
            color_mode: self.color_mode,
        })
    }

    fn configure_split_dwarf_output(
        &mut self,
        output: &Path,
        outputs: &mut BTreeMap<&'static str, ArtifactDescriptor>,
    ) -> Result<(), ParseStop> {
        if !self.split_dwarf {
            return Ok(());
        }
        let dwo = output.with_extension("dwo");
        let dwo_str = dwo
            .to_str()
            .ok_or_else(|| ParseStop::cannot_cache("non-UTF-8 split dwarf path"))?;
        self.common_args
            .push(OsString::from("-D_gsplit_dwarf_path=".to_owned() + dwo_str));
        // -gsplit-dwarf doesn't guarantee .dwo file if no -g is specified.
        outputs.insert(
            "dwo",
            ArtifactDescriptor {
                path: dwo,
                optional: true,
            },
        );
        Ok(())
    }

    fn configure_coverage_output(
        &mut self,
        output: &Path,
        outputs: &mut BTreeMap<&'static str, ArtifactDescriptor>,
    ) {
        if !self.outputs_gcno {
            return;
        }
        outputs.insert(
            "gcno",
            ArtifactDescriptor {
                path: output.with_extension("gcno"),
                optional: false,
            },
        );
        self.profile_generate = true;
    }

    fn configure_dependency_outputs(
        &mut self,
        language: Language,
        output: &Path,
        outputs: &mut BTreeMap<&'static str, ArtifactDescriptor>,
    ) {
        // If the language doesn't need preprocessing, it doesn't generate a dependency file.
        if !language.needs_c_preprocessing() {
            return;
        }
        if self.need_explicit_dep_target {
            self.dependency_args
                .push(std::mem::take(&mut self.dep_flag));
            self.dependency_args.push(
                self.dep_target
                    .take()
                    .unwrap_or_else(|| output.to_path_buf().into_os_string()),
            );
        }
        if let DepArgumentRequirePath::Missing = self.need_explicit_dep_argument_path {
            self.dependency_args.push(OsString::from("-MF"));
            self.dependency_args
                .push(output.with_extension("d").into_os_string());
        }
        if let Some(path) = self.dep_path.take() {
            outputs.insert(
                "d",
                ArtifactDescriptor {
                    path,
                    optional: false,
                },
            );
        }
    }
}

/// Reject option values beginning with `@`, which represent unexpanded or
/// concatenated response-file directives (for example `-o @foo` or `-include@foo`).
fn reject_unexpanded_at_value(arg: &Argument<ArgData>) -> Result<(), ParseStop> {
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

fn parse_diagnostics_color(value: &OsStr) -> ColorMode {
    match value.to_str().unwrap_or("auto") {
        "" | "always" => ColorMode::On,
        "never" => ColorMode::Off,
        _ => ColorMode::Auto,
    }
}

fn parse_clang_module_output(value: &OsStr) -> Result<Option<PathBuf>, ParseStop> {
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

fn parse_explicit_language(lang: &OsStr) -> Result<Language, ParseStop> {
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
fn extract_clang_module_file_path(val: &OsStr) -> PathBuf {
    let val_str = val.to_string_lossy();
    if let Some(idx) = val_str.find('=') {
        PathBuf::from(&val_str[idx + 1..])
    } else {
        PathBuf::from(val)
    }
}

/// Normalize short 2-byte flags (`-I foo`, `-D FOO`) to concatenated form and
/// longer flags (`-includefoo`, `-idirafterbar`) to separated form.
fn normalized_disposition(arg: &Argument<ArgData>) -> NormalizedDisposition {
    match arg.flag_str() {
        Some(s) if s.len() == 2 => NormalizedDisposition::Concatenated,
        _ => NormalizedDisposition::Separated,
    }
}

fn resolve_language(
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

fn resolve_output_path(output_arg: Option<PathBuf>, input: &Path) -> Result<PathBuf, ParseStop> {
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
