//! Clang-specific compiler flags and argument parsing extensions over GCC.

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

use super::args::*;
use super::gcc::{self, ArgData::*};
use std::{
    ffi::OsString,
    path::{Path, PathBuf},
};

/// Sorted Clang-specific compiler option table overriding [`gcc::ARGS`].
pub static ARGS: &[ArgInfo<gcc::ArgData>] = &[
    flag!("--analyze", TooHardFlag),
    take_arg!("--analyzer-output", OsString, Separated, TooHard),
    // Config files can include other files; refuse rather than hashing one layer.
    take_arg!("--config", OsString, CanBeSeparated(b'='), TooHard),
    take_arg!("--dependent-lib", OsString, Concatenated(b'='), PassThrough),
    take_arg!("--embed-dir", OsString, Concatenated(b'='), TooHard),
    take_arg!(
        "--extract-api-ignores",
        PathBuf,
        Concatenated(b'='),
        ExtraHashFile
    ),
    flag!("--precompile", ModuleOnlyFlag),
    flag!("--precompile-reduced-bmi", ModuleOnlyFlag),
    take_arg!("--save-stats", OsString, Concatenated(b'='), TooHard),
    take_arg!("--serialize-diagnostics", OsString, Separated, PassThrough),
    take_arg!("--symbol-graph-dir", OsString, Concatenated(b'='), TooHard),
    take_arg!("--target", OsString, Separated, PassThrough),
    take_arg!(
        "--vfsoverlay",
        PathBuf,
        CanBeSeparated,
        PreprocessorArgumentPath
    ), // same as -ivfsoverlay
    take_arg!(
        "--warning-suppression-mappings",
        PathBuf,
        Concatenated(b'='),
        ExtraHashFile
    ),
    // Note: for clang we must override the dep options from gcc.rs with `CanBeSeparated`.
    take_arg!("-MF", PathBuf, CanBeSeparated, DepArgumentPath),
    take_arg!("-MJ", OsString, CanBeSeparated, TooHard),
    take_arg!("-MQ", OsString, CanBeSeparated, DepTarget),
    take_arg!("-MT", OsString, CanBeSeparated, DepTarget),
    flag!("-Wno-unused-parameter", PassThroughFlag),
    take_arg!("-Xclang", OsString, Separated, XClang),
    take_arg!("-add-plugin", OsString, Separated, PassThrough),
    take_arg!(
        "-debug-info-kind",
        OsString,
        Concatenated(b'='),
        PassThrough
    ),
    take_arg!("-dependency-dot", OsString, Separated, TooHard),
    take_arg!("-dependency-file", PathBuf, Separated, DepArgumentPath),
    take_arg!("-dsym-dir", OsString, CanBeSeparated, TooHard),
    take_arg!("-dumpdir", OsString, CanBeSeparated, TooHard),
    flag!("-emit-pch", PassThroughFlag),
    flag!("-fbuiltin-module-map", TooHardFlag),
    take_arg!(
        "-fcodegen-data-generate",
        OsString,
        Concatenated(b'='),
        TooHard
    ),
    flag!("-fcolor-diagnostics", DiagnosticsColorFlag),
    flag!("-fcxx-modules", TooHardFlag),
    take_arg!("-fdebug-compilation-dir", OsString, Separated, PassThrough),
    take_arg!(
        "-fembed-offload-object",
        PathBuf,
        Concatenated(b'='),
        ExtraHashFile
    ),
    take_arg!(
        "-fexperimental-assignment-tracking",
        OsString,
        Concatenated(b'='),
        PassThrough
    ),
    flag!("-fimplicit-modules", TooHardFlag),
    flag!("-fintegrated-as", IntegratedAs),
    flag!("-fmemory-profile", TooHardFlag),
    take_arg!(
        "-fmemory-profile-use",
        PathBuf,
        Concatenated(b'='),
        ExtraHashFile
    ),
    take_arg!("-fmemory-profile=", OsString, Concatenated, TooHard),
    take_arg!(
        "-fmodule-file",
        OsString,
        Concatenated(b'='),
        ExtraHashFileClangModuleFile
    ),
    take_arg!("-fmodule-header", OsString, Concatenated(b'='), TooHard),
    take_arg!(
        "-fmodule-map-file",
        PathBuf,
        Concatenated(b'='),
        ExtraHashFile
    ),
    take_arg!("-fmodule-output", OsString, Concatenated, ClangModuleOutput),
    take_arg!(
        "-fmodules-cache-path",
        OsString,
        Concatenated(b'='),
        TooHard
    ),
    flag!("-fmodules-reduced-bmi", PassThroughFlag),
    take_arg!("-fmodules-user-build-path", OsString, Separated, TooHard),
    take_arg!(
        "-fms-secure-hotpatch-functions-file",
        PathBuf,
        Concatenated(b'='),
        ExtraHashFile
    ),
    flag!("-fno-color-diagnostics", NoDiagnosticsColorFlag),
    flag!("-fno-integrated-as", NoIntegratedAs),
    flag!("-fno-pch-timestamp", PassThroughFlag),
    flag!("-fno-profile-instr-generate", TooHardFlag),
    flag!("-fno-profile-instr-use", TooHardFlag),
    take_arg!(
        "-foptimization-record-file",
        OsString,
        Concatenated(b'='),
        TooHard
    ),
    take_arg!(
        "-foptimization-record-passes",
        OsString,
        Concatenated(b'='),
        PassThrough
    ),
    take_arg!("-fpass-plugin", PathBuf, Concatenated(b'='), ExtraHashFile),
    take_arg!("-fplugin", PathBuf, CanBeConcatenated(b'='), ExtraHashFile),
    flag!("-fprebuilt-implicit-modules", TooHardFlag),
    take_arg!("-fprebuilt-module-path", OsString, Concatenated, TooHard),
    flag!("-fprofile-instr-generate", ProfileGenerate),
    // Note: the PathBuf argument is optional
    take_arg!(
        "-fprofile-instr-use",
        PathBuf,
        Concatenated(b'='),
        ClangProfileUse
    ),
    take_arg!(
        "-fprofile-remapping-file",
        PathBuf,
        Concatenated(b'='),
        ExtraHashFile
    ),
    // Note: this overrides the -fprofile-use option in gcc.rs.
    take_arg!(
        "-fprofile-use",
        PathBuf,
        Concatenated(b'='),
        ClangProfileUse
    ),
    take_arg!(
        "-frandomize-layout-seed-file",
        PathBuf,
        Concatenated(b'='),
        ExtraHashFile
    ),
    take_arg!(
        "-fsanitize-blacklist",
        PathBuf,
        Concatenated(b'='),
        ExtraHashFile
    ),
    take_arg!(
        "-fsanitize-ignorelist",
        PathBuf,
        Concatenated(b'='),
        ExtraHashFile
    ),
    take_arg!(
        "-fsanitize-system-ignorelist",
        PathBuf,
        Concatenated(b'='),
        ExtraHashFile
    ),
    take_arg!(
        "-fsave-optimization-record",
        OsString,
        Concatenated(b'='),
        TooHard
    ),
    take_arg!("-fthin-link-bitcode", OsString, Concatenated(b'='), TooHard),
    take_arg!("-ftime-trace", OsString, Concatenated(b'='), TooHard),
    flag!("-fuse-ctor-homing", PassThroughFlag),
    take_arg!(
        "-fxray-always-instrument",
        PathBuf,
        Concatenated(b'='),
        ExtraHashFile
    ),
    take_arg!(
        "-fxray-attr-list",
        PathBuf,
        Concatenated(b'='),
        ExtraHashFile
    ),
    take_arg!(
        "-fxray-never-instrument",
        PathBuf,
        Concatenated(b'='),
        ExtraHashFile
    ),
    take_arg!("-gcc-toolchain", OsString, Separated, PassThrough),
    flag!("-gcodeview", PassThroughFlag),
    take_arg!(
        "-include-pch",
        PathBuf,
        CanBeSeparated,
        PreprocessorArgumentPath
    ),
    flag!("-integrated-as", IntegratedAs),
    take_arg!(
        "-ivfsoverlay",
        PathBuf,
        CanBeSeparated,
        PreprocessorArgumentPath
    ),
    take_arg!("-load", PathBuf, Separated, ExtraHashFile),
    flag!("-mconstructor-aliases", PassThroughFlag),
    take_arg!("-mllvm", OsString, Separated, PassThrough),
    take_arg!("-mmlir", OsString, Separated, PassThrough),
    take_arg!("-module-dependency-dir", OsString, Separated, TooHard),
    flag!("-mrelax-all", PassThroughFlag),
    flag!("-no-integrated-as", NoIntegratedAs),
    flag!("-no-opaque-pointers", PreprocessorArgumentFlag),
    take_arg!("-plugin-arg", OsString, Concatenated(b'-'), PassThrough),
    take_arg!("-save-stats", OsString, Concatenated(b'='), TooHard),
    take_arg!("-target", OsString, Separated, PassThrough),
    flag!("-verify", PreprocessorArgumentFlag),
    flag!("-verify-pch", PassThroughFlag),
    take_arg!(
        "-vfsoverlay",
        PathBuf,
        CanBeSeparated,
        PreprocessorArgumentPath
    ), // same as -ivfsoverlay
    take_arg!(
        "-working-directory",
        OsString,
        CanBeSeparated(b'='),
        TooHard
    ),
];

// Maps the `-fprofile-use` argument to the actual path of the
// .profdata file Clang will try to use.
pub(crate) fn resolve_profile_use_path(arg: &Path, cwd: &Path) -> PathBuf {
    // Note that `arg` might be empty (if no argument was given to
    // -fprofile-use), in which case `path` will be `cwd` after
    // the next statement and "./default.profdata" at the end of the
    // block. This matches Clang's behavior for when no argument is
    // given.
    let mut path = cwd.join(arg);

    assert!(!arg.as_os_str().is_empty() || path == cwd);

    // Clang allows specifying a directory here, in which case it
    // will look for the file `default.profdata` in that directory.
    if path.is_dir() {
        path.push("default.profdata");
    }

    path
}

#[cfg(test)]
mod test {
    use super::super::c::{ArtifactDescriptor, CCompilerKind, ParsedArguments};
    use super::super::{ColorMode, CompilerArguments, Language};
    use super::*;
    use std::path::PathBuf;

    fn parse_clang(args: &[&str]) -> CompilerArguments<ParsedArguments> {
        let os_args: Vec<OsString> = args.iter().map(OsString::from).collect();
        let cwd = std::env::current_dir().unwrap_or_else(|e| panic!("current_dir failed: {e}"));
        gcc::parse_arguments(
            &os_args,
            &cwd,
            (gcc::ARGS, ARGS),
            false,
            CCompilerKind::Clang,
        )
    }

    fn parse_ok(args: &[&str]) -> ParsedArguments {
        match parse_clang(args) {
            CompilerArguments::Ok(parsed) => parsed,
            other => panic!("unexpected parse result for {args:?}: {other:?}"),
        }
    }

    fn parse_c(extra: &[&str]) -> ParsedArguments {
        let mut args = vec!["-c", "foo.c", "-o", "foo.o"];
        args.extend_from_slice(extra);
        parse_ok(&args)
    }

    fn assert_cannot_cache(extra: &[&str], reason: &'static str, detail: Option<&str>) {
        let mut args = vec!["-c", "foo.c", "-o", "foo.o"];
        args.extend_from_slice(extra);
        assert_eq!(
            CompilerArguments::CannotCache(reason, detail.map(str::to_string)),
            parse_clang(&args),
            "{extra:?}"
        );
    }

    fn req(path: &str) -> ArtifactDescriptor {
        ArtifactDescriptor {
            path: PathBuf::from(path),
            optional: false,
        }
    }

    fn cwd_paths(rel: &[&str]) -> Vec<PathBuf> {
        let cwd = std::env::current_dir().unwrap_or_else(|e| panic!("current_dir failed: {e}"));
        rel.iter().map(|p| cwd.join(p)).collect()
    }

    #[test]
    fn test_parse_arguments_simple_and_values() {
        let a = parse_ok(&["-c", "foo.c", "-o", "foo.o"]);
        assert_eq!(Some("foo.c"), a.input.to_str());
        assert_eq!(Language::C, a.language);
        assert_map_contains!(a.outputs, ("obj", req("foo.o")));
        assert!(a.preprocessor_args.is_empty());
        assert!(a.common_args.is_empty());

        let v = parse_ok(&[
            "-c", "foo.cxx", "-arch", "xyz", "-fabc", "-I", "include", "-o", "foo.o", "-include",
            "file",
        ]);
        assert_eq!(Some("foo.cxx"), v.input.to_str());
        assert_eq!(Language::Cxx, v.language);
        assert_map_contains!(v.outputs, ("obj", req("foo.o")));
        assert_eq!(ovec!["-Iinclude", "-include", "file"], v.preprocessor_args);
        assert_eq!(ovec!["-fabc"], v.common_args);
        assert_eq!(ovec!["-arch", "xyz"], v.arch_args);

        for extra in [
            &["-B", "somewhere"][..],
            &["-target", "x86_64-unknown-linux-gnu"],
            &["-gcc-toolchain", "somewhere"],
        ] {
            parse_c(extra);
        }
    }

    #[test]
    fn test_parse_clang_short_dependency_arguments_can_be_separated() {
        let formats = [
            "foo.c.d",
            "\"foo.c.d\"",
            "=foo.c.d",
            "./foo.c.d",
            "/somewhere/foo.c.d",
        ];
        for arg in ["-MF", "-MT", "-MQ"] {
            for format in formats {
                let joined = format!("{arg}{format}");
                let separated = parse_ok(&["-c", "foo.c", "-MD", arg, format]);
                let combined = parse_ok(&["-c", "foo.c", "-MD", &joined]);
                assert_eq!(combined.dependency_args, separated.dependency_args);
            }
        }
    }

    #[test]
    fn test_parse_arguments_integrated_as() {
        assert!(!parse_c(&[]).uses_external_assembler);
        for flag in ["-fno-integrated-as", "-no-integrated-as"] {
            let a = parse_c(&[flag]);
            assert!(a.uses_external_assembler);
            assert_eq!(ovec![flag], a.common_args);
        }
        for flag in ["-fintegrated-as", "-integrated-as"] {
            let a = parse_c(&["-fno-integrated-as", flag]);
            assert!(!a.uses_external_assembler);
            assert_eq!(ovec!["-fno-integrated-as", flag], a.common_args);
        }
        assert_cannot_cache(&["-Xclang", "-no-integrated-as"], "-no-integrated-as", None);
    }

    #[test]
    fn test_parse_xclang_flags() {
        assert_cannot_cache(
            &["-Xclang", "broken"],
            "Can't handle Raw arguments with -Xclang",
            Some("broken"),
        );
        assert_cannot_cache(
            &["-Xclang", "-broken"],
            "Can't handle UnknownFlag arguments with -Xclang",
            Some("-broken"),
        );
        assert_cannot_cache(
            &["-Xclang", "-load"],
            "argument parse",
            Some("Unexpected end of args"),
        );

        let load = parse_c(&["-Xclang", "-load", "-Xclang", "plugin.so"]);
        assert_eq!(
            ovec!["-Xclang", "-load", "-Xclang", "plugin.so"],
            load.common_args
        );
        assert_eq!(cwd_paths(&["plugin.so"]), load.extra_hash_files);

        for common in [
            &["-Xclang", "-add-plugin", "-Xclang", "foo"][..],
            &[
                "-Xclang",
                "-mllvm",
                "-Xclang",
                "-instcombine-lower-dbg-declare=0",
                "-Xclang",
                "-debug-info-kind=constructor",
            ],
            &["-Xclang", "-fexperimental-assignment-tracking=disabled"],
            &["-fexperimental-assignment-tracking=disabled"],
            &[
                "-Xclang",
                "-add-plugin",
                "-Xclang",
                "blink-gc-plugin",
                "-Xclang",
                "-plugin-arg-blink-gc-plugin",
                "-Xclang",
                "no-members-in-stack-allocated",
            ],
            &[
                "-Xclang",
                "-add-plugin",
                "-Xclang",
                "find-bad-constructs",
                "-Xclang",
                "-plugin-arg-find-bad-constructs",
                "-Xclang",
                "check-ipc",
            ],
            &["-Xclang", "-fno-pch-timestamp"],
            &["-Xclang", "-fuse-ctor-homing"],
            &["-Xclang", "-mconstructor-aliases"],
            &["-Xclang", "-mrelax-all"],
        ] {
            let parsed = parse_c(common);
            let expected: Vec<OsString> = common.iter().map(OsString::from).collect();
            assert_eq!(expected, parsed.common_args, "{common:?}");
        }

        for preproc in [
            &["-Xclang", "-verify"][..],
            &["-Xclang", "-no-opaque-pointers"],
            &[
                "-vfsoverlay",
                "overlay.yaml",
                "--vfsoverlay",
                "overlay2.yaml",
            ],
        ] {
            let parsed = parse_c(preproc);
            let expected: Vec<OsString> = preproc.iter().map(OsString::from).collect();
            assert_eq!(expected, parsed.preprocessor_args, "{preproc:?}");
        }
    }

    #[test]
    fn test_parse_plugins_sanitizers_and_profiles() {
        let cases: &[(&[&str], &[&str], &[&str])] = &[
            (
                &["-fplugin", "plugin.so"],
                &["-fplugin", "plugin.so"],
                &["plugin.so"],
            ),
            (
                &["-fplugin=plugin.so"],
                &["-fplugin", "plugin.so"],
                &["plugin.so"],
            ),
            (
                &["-fsanitize-blacklist=list.txt"],
                &["-fsanitize-blacklist=list.txt"],
                &["list.txt"],
            ),
            (
                &["-fsanitize-ignorelist=list.txt"],
                &["-fsanitize-ignorelist=list.txt"],
                &["list.txt"],
            ),
            (
                &["-fprofile-instr-use=foo.profdata"],
                &["-fprofile-instr-use=foo.profdata"],
                &["foo.profdata"],
            ),
            (
                &["-fprofile-use=xyz.profdata"],
                &["-fprofile-use=xyz.profdata"],
                &["xyz.profdata"],
            ),
            (
                &["-fprofile-use=."],
                &["-fprofile-use=."],
                &["default.profdata"],
            ),
            (
                &["-fprofile-use"],
                &["-fprofile-use"],
                &["default.profdata"],
            ),
        ];
        for (extra, expected_common, expected_files) in cases {
            let parsed = parse_c(extra);
            let common: Vec<OsString> = expected_common.iter().map(OsString::from).collect();
            assert_eq!(common, parsed.common_args, "{extra:?}");
            assert_eq!(
                cwd_paths(expected_files),
                parsed.extra_hash_files,
                "{extra:?}"
            );
        }
    }

    #[test]
    fn test_parse_color_diags() {
        assert_eq!(parse_c(&["-fcolor-diagnostics"]).color_mode, ColorMode::On);
        assert_eq!(
            parse_c(&["-fno-color-diagnostics"]).color_mode,
            ColorMode::Off
        );
        assert_eq!(parse_c(&[]).color_mode, ColorMode::Auto);
    }

    #[test]
    fn test_parse_arguments_too_hard_and_unsupported() {
        for (extra, reason) in [
            (&["-fcxx-modules"][..], "-fcxx-modules"),
            (&["-fmodules"], "-fmodules"),
            (&["-fprofile-use", "-fno-profile-use"], "-fno-profile-use"),
            (
                &["-fprofile-instr-use", "-fno-profile-instr-use"],
                "-fno-profile-instr-use",
            ),
            (
                &["-fprofile-generate", "-fno-profile-generate"],
                "-fno-profile-generate",
            ),
            (
                &["-fprofile-instr-generate", "-fno-profile-instr-generate"],
                "-fno-profile-instr-generate",
            ),
            (
                &["-fprebuilt-implicit-modules"],
                "-fprebuilt-implicit-modules",
            ),
            (
                &["-fprebuilt-module-path=/path/to/modules"],
                "-fprebuilt-module-path",
            ),
            (&["--analyze"], "--analyze"),
            (&["--analyzer-output", "html"], "--analyzer-output"),
            (&["--config", "clang.cfg"], "--config"),
            (&["--config=clang.cfg"], "--config"),
            (&["--embed-dir=/tmp/embed"], "--embed-dir"),
            (&["--save-stats"], "--save-stats"),
            (&["--save-stats=obj"], "--save-stats"),
            (&["--symbol-graph-dir=/tmp/sg"], "--symbol-graph-dir"),
            (&["-MJ", "compile_commands.json"], "-MJ"),
            (&["-dependency-dot", "deps.dot"], "-dependency-dot"),
            (&["-dsym-dir", "/tmp/dsym"], "-dsym-dir"),
            (&["-dumpdir", "/tmp/dumps"], "-dumpdir"),
            (&["-fbuiltin-module-map"], "-fbuiltin-module-map"),
            (&["-fcodegen-data-generate"], "-fcodegen-data-generate"),
            (
                &["-fcodegen-data-generate=/tmp/cg"],
                "-fcodegen-data-generate",
            ),
            (&["-fimplicit-modules"], "-fimplicit-modules"),
            (&["-fmemory-profile"], "-fmemory-profile"),
            (&["-fmemory-profile=/tmp/memprof"], "-fmemory-profile="),
            (&["-fmodule-header"], "-fmodule-header"),
            (&["-fmodule-header=user"], "-fmodule-header"),
            (
                &["-fmodules-cache-path=/tmp/modules"],
                "-fmodules-cache-path",
            ),
            (
                &["-fmodules-user-build-path", "/tmp/mods"],
                "-fmodules-user-build-path",
            ),
            (
                &["-foptimization-record-file=opt.yaml"],
                "-foptimization-record-file",
            ),
            (
                &["-fsave-optimization-record"],
                "-fsave-optimization-record",
            ),
            (
                &["-fsave-optimization-record=yaml"],
                "-fsave-optimization-record",
            ),
            (&["-fthin-link-bitcode"], "-fthin-link-bitcode"),
            (&["-fthin-link-bitcode=foo.bc"], "-fthin-link-bitcode"),
            (&["-ftime-trace"], "-ftime-trace"),
            (&["-ftime-trace=trace.json"], "-ftime-trace"),
            (
                &["-module-dependency-dir", "/tmp/moddeps"],
                "-module-dependency-dir",
            ),
            (&["-save-stats"], "-save-stats"),
            (&["-save-stats=cwd"], "-save-stats"),
            (&["-working-directory", "/tmp"], "-working-directory"),
            (&["-working-directory=/tmp"], "-working-directory"),
        ] {
            assert_cannot_cache(extra, reason, None);
        }
    }

    #[test]
    fn test_parse_arguments_extra_hash_files_and_passthrough() {
        let extra_flags = [
            "--extract-api-ignores=ignores.txt",
            "--warning-suppression-mappings=map.txt",
            "-fmemory-profile-use=memprof.prof",
            "-fmodule-map-file=module.modulemap",
            "-fms-secure-hotpatch-functions-file=hotpatch.txt",
            "-fpass-plugin=plugin.so",
            "-fprofile-remapping-file=remap.txt",
            "-frandomize-layout-seed-file=seed.txt",
            "-fsanitize-system-ignorelist=list.txt",
            "-fxray-always-instrument=always.txt",
            "-fxray-attr-list=xray.txt",
            "-fxray-never-instrument=never.txt",
        ];
        let a = parse_c(&extra_flags);
        let expected_common: Vec<OsString> = extra_flags.iter().map(OsString::from).collect();
        assert_eq!(expected_common, a.common_args);
        assert_eq!(
            cwd_paths(&[
                "ignores.txt",
                "map.txt",
                "memprof.prof",
                "module.modulemap",
                "hotpatch.txt",
                "plugin.so",
                "remap.txt",
                "seed.txt",
                "list.txt",
                "always.txt",
                "xray.txt",
                "never.txt",
            ]),
            a.extra_hash_files
        );

        let passthrough = [
            "-foptimization-record-passes=inline",
            "-mmlir",
            "-allow-unregistered-dialect",
            "-verify-pch",
        ];
        let p = parse_c(&passthrough);
        let expected_pass: Vec<OsString> = passthrough.iter().map(OsString::from).collect();
        assert_eq!(expected_pass, p.common_args);
    }

    #[test]
    fn test_parse_arguments_cxx20_modules() {
        let reduced = parse_ok(&[
            "-c",
            "module.cppm",
            "-o",
            "module.pcm",
            "--precompile-reduced-bmi",
            "-x",
            "c++-module",
        ]);
        assert_eq!(Some("module.cppm"), reduced.input.to_str());
        assert_eq!(Language::CxxModule, reduced.language);
        assert_eq!(ovec!["--precompile-reduced-bmi"], reduced.common_args);

        let precompile = parse_ok(&[
            "-c",
            "module.cppm",
            "-o",
            "module.pcm",
            "--precompile",
            "-x",
            "c++-module",
        ]);
        assert_eq!(Language::CxxModule, precompile.language);
        assert_map_contains!(precompile.outputs, ("obj", req("module.pcm")));

        let unnamed = parse_ok(&["-c", "foo.cpp", "-o", "foo.o", "-fmodule-file=mymodule.pcm"]);
        assert_eq!(ovec!["-fmodule-file=mymodule.pcm"], unnamed.common_args);
        assert_eq!(cwd_paths(&["mymodule.pcm"]), unnamed.extra_hash_files);

        let named = parse_ok(&[
            "-c",
            "foo.cpp",
            "-o",
            "foo.o",
            "-fmodule-file=mymodule=path/to/mymodule.pcm",
        ]);
        assert_eq!(
            ovec!["-fmodule-file=mymodule=path/to/mymodule.pcm"],
            named.common_args
        );
        assert_eq!(cwd_paths(&["path/to/mymodule.pcm"]), named.extra_hash_files);

        let explicit_out = parse_ok(&[
            "-c",
            "module.cppm",
            "-o",
            "module.o",
            "-fmodule-output=module.pcm",
        ]);
        assert_map_contains!(
            explicit_out.outputs,
            ("obj", req("module.o")),
            ("module", req("module.pcm"))
        );
        assert_eq!(
            ovec!["-fmodule-output=module.pcm"],
            explicit_out.common_args
        );

        let implicit_out =
            parse_ok(&["-c", "mymodule.cppm", "-o", "mymodule.o", "-fmodule-output"]);
        assert_map_contains!(
            implicit_out.outputs,
            ("obj", req("mymodule.o")),
            ("module", req("mymodule.cppm.pcm"))
        );

        let reduced_bmi = parse_ok(&[
            "-c",
            "module.cppm",
            "-o",
            "module.o",
            "-fmodule-output=module.pcm",
            "-fmodules-reduced-bmi",
        ]);
        assert_eq!(
            ovec!["-fmodule-output=module.pcm", "-fmodules-reduced-bmi"],
            reduced_bmi.common_args
        );

        let combined = parse_ok(&[
            "-c",
            "consumer.cpp",
            "-o",
            "consumer.o",
            "-fmodule-file=mymodule=mymodule.pcm",
            "-fmodule-file=othermodule=other.pcm",
        ]);
        assert_eq!(
            ovec![
                "-fmodule-file=mymodule=mymodule.pcm",
                "-fmodule-file=othermodule=other.pcm"
            ],
            combined.common_args
        );
        assert_eq!(
            cwd_paths(&["mymodule.pcm", "other.pcm"]),
            combined.extra_hash_files
        );
    }
}
