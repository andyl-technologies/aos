//! Unit tests for GCC/Clang argument parsing and GNU response-file splitting.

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

use super::*;
use crate::compiler::{
    ColorMode, CompilerArguments, Language,
    c::{ArtifactDescriptor, CCompilerKind, ParsedArguments},
};
use itertools::assert_equal;
use std::fs::File;
use std::io::Write;

fn parse_with(
    args: &[&str],
    plusplus: bool,
    kind: CCompilerKind,
) -> CompilerArguments<ParsedArguments> {
    let os_args: Vec<OsString> = args.iter().map(OsString::from).collect();
    parse_arguments(&os_args, ".".as_ref(), ARGS, plusplus, kind)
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
    assert_map_contains!(
        dwarf.outputs,
        ("obj", req("foo.o")),
        ("dwo", opt("foo.dwo"))
    );
    assert!(dwarf.preprocessor_args.is_empty());
    assert!(
        dwarf.common_args.contains(&"-gsplit-dwarf".into())
            && dwarf
                .common_args
                .contains(&"-D_gsplit_dwarf_path=foo.dwo".into())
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
    assert_eq!(
        ovec!["-Iinclude", "-include", "file"],
        values.preprocessor_args
    );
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
        "-c",
        "foo.c",
        "-fabc",
        "-MF",
        "foo.o.d",
        "-o",
        "foo.o",
        "-MQ",
        "abc",
        "-nostdinc",
    ]);
    assert_map_contains!(
        preproc.outputs,
        ("obj", req("foo.o")),
        ("d", req("foo.o.d"))
    );
    assert_eq!(ovec!["-MF", "foo.o.d"], preproc.dependency_args);
    assert_eq!(ovec!["-nostdinc"], preproc.preprocessor_args);
    assert_eq!(ovec!["-fabc"], preproc.common_args);

    let cases: &[(&[&str], &[&str], bool)] = &[
        (
            &[
                "-c", "foo.c", "-MT", "depfile", "-fabc", "-MF", "foo.o.d", "-o", "foo.o",
            ],
            &["-MF", "foo.o.d"],
            true,
        ),
        (
            &[
                "-c", "foo.c", "-MT", "depfile", "-fabc", "-MF", "foo.o.d", "-o", "foo.o", "-MD",
            ],
            &["-MF", "foo.o.d", "-MD", "-MT", "depfile"],
            true,
        ),
        (
            &[
                "-c", "foo.c", "-MQ", "depfile", "-fabc", "-MF", "foo.o.d", "-o", "foo.o", "-MD",
            ],
            &["-MF", "foo.o.d", "-MD", "-MQ", "depfile"],
            true,
        ),
        (
            &[
                "-c", "foo.c", "-fabc", "-MF", "foo.o.d", "-o", "foo.o", "-MD",
            ],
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
        parse_with(
            &["-c", "-o", "foo.o", "foo.c", "--", "bar.c"],
            false,
            CCompilerKind::Clang
        )
    );
    assert_eq!(
        CompilerArguments::CannotCache("multiple input files", Some("[\"-fPIC\"]".to_string())),
        parse_with(
            &["-c", "-o", "foo.o", "foo.c", "--", "-fPIC"],
            false,
            CCompilerKind::Clang
        )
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
        assert_eq!(
            parse_ok(&["-c", "foo.c", flag]).color_mode,
            expected,
            "{flag}"
        );
    }
}

#[test]
fn test_parse_arguments_not_compilation_and_cannot_cache() {
    for args in [
        &[][..],
        &["-o", "foo"],
        &["-shared", "foo.o", "-o", "foo.so", "bar.o"],
    ] {
        assert_eq!(
            CompilerArguments::NotCompilation,
            parse_gcc(args),
            "{args:?}"
        );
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
        (
            &["-c", "foo.c", "-fstack-usage", "-o", "foo.o"],
            "-fstack-usage",
            None,
        ),
        (
            &["-c", "foo.c", "-fcallgraph-info", "-o", "foo.o"],
            "-fcallgraph-info",
            None,
        ),
        (
            &["-c", "foo.c", "-fcallgraph-info=su,da", "-o", "foo.o"],
            "-fcallgraph-info",
            None,
        ),
        (
            &["-c", "foo.c", "-save-temps", "-o", "foo.o"],
            "-save-temps",
            None,
        ),
        (
            &["-c", "foo.c", "-save-temps=cwd", "-o", "foo.o"],
            "-save-temps=cwd",
            None,
        ),
        (
            &["-c", "foo.c", "-save-temps=obj", "-o", "foo.o"],
            "-save-temps=obj",
            None,
        ),
        (
            &["-c", "foo.c", "--save-temps", "-o", "foo.o"],
            "--save-temps",
            None,
        ),
        (
            &["-c", "foo.c", "--save-temps=cwd", "-o", "foo.o"],
            "--save-temps=cwd",
            None,
        ),
        (
            &["-c", "foo.c", "--save-temps=obj", "-o", "foo.o"],
            "--save-temps=obj",
            None,
        ),
        (
            &["-c", "foo.c", "-fplugin=plugin.so", "-o", "foo.o"],
            "-fplugin",
            None,
        ),
        (
            &["-c", "foo.c", "-fplugin=libcc1plugin", "-o", "foo.o"],
            "-fplugin",
            None,
        ),
        (
            &["-c", "foo.c", "-fprofile-use", "-o", "foo.o"],
            "-fprofile-use",
            None,
        ),
        (
            &["-c", "foo.c", "-fprofile-use=file", "-o", "foo.o"],
            "-fprofile-use",
            None,
        ),
        (
            &["-c", "foo.cpp", "-fmodules-ts", "-o", "foo.o"],
            "-fmodules-ts",
            None,
        ),
        (
            &["-c", "foo.cpp", "-fmodules", "-o", "foo.o"],
            "-fmodules",
            None,
        ),
        (&["-c", "foo.c", "@foo", "-o", "foo.o"], "@", None),
        (&["-c", "foo.c", "-o", "@foo"], "@", None),
        (
            &[
                "-c",
                "foo.c",
                "-index-store-path",
                "index.store",
                "-o",
                "foo.o",
            ],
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
    assert_eq!(
        CompilerArguments::CannotCache("multiple different -arch", None),
        parse_gcc(&[
            "-fPIC", "-arch", "arm64", "-arch", "i386", "-o", "foo.o", "-c", "foo.cpp"
        ])
    );

    let single = parse_ok(&["-arch", "arm64", "-o", "foo.o", "-c", "foo.cpp"]);
    assert_eq!(ovec!["-arch", "arm64"], single.arch_args);

    let repeated = parse_ok(&[
        "-arch", "arm64", "-arch", "arm64", "-o", "foo.o", "-c", "foo.cpp",
    ]);
    assert_eq!(
        ovec!["-arch", "arm64", "-arch", "arm64"],
        repeated.arch_args
    );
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
    assert_eq!(
        ovec!["-DA=a b c"],
        split_gnu_response_file_args("-DA=\"a b c\"")
    );
    assert_eq!(
        ovec!["a b", "c\\d"],
        split_gnu_response_file_args("a\\ b c\\\\d")
    );
    assert_eq!(
        ovec!["a\"b", "c\\d"],
        split_gnu_response_file_args("\"a\\\"b\" 'c\\d'")
    );
    assert_eq!(
        ovec!["-c", "foo.c"],
        split_gnu_response_file_args("-c \"\" foo.c")
    );
    assert!(split_gnu_response_file_args("").is_empty());
    assert!(split_gnu_response_file_args("   \n\t").is_empty());
    assert_eq!(ovec!["foo"], split_gnu_response_file_args("foo\\"));
    assert_eq!(ovec!["x"], split_gnu_response_file_args("\"x\\"));
    assert_eq!(ovec!["abc"], split_gnu_response_file_args("\"abc"));
    assert_eq!(ovec!["a b"], split_gnu_response_file_args("'a b"));

    let td = tempfile::Builder::new()
        .prefix("sccache")
        .tempdir()
        .unwrap();
    let plain = td.path().join("foo");
    File::create(&plain)
        .unwrap()
        .write_all(b"  -c foo.c -o foo.o  ")
        .unwrap();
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

#[test]
fn test_response_file_direct_and_indirect_cycles_are_rejected() {
    let td = tempfile::tempdir().unwrap();

    // Direct self-cycle: @self -> @self
    let self_file = td.path().join("self.rsp");
    let self_arg = format!("@{}", self_file.display());
    File::create(&self_file)
        .unwrap()
        .write_all(format!("-c foo.c {self_arg} -o foo.o").as_bytes())
        .unwrap();
    let expanded: Vec<_> =
        ExpandIncludeFile::new(td.path(), &[OsString::from(&self_arg)]).collect();
    assert_eq!(expanded, ovec!["-c", "foo.c", &self_arg, "-o", "foo.o"]);
    assert_eq!(
        parse_gcc(&[&self_arg]),
        CompilerArguments::CannotCache("@", None)
    );

    // Indirect cycle: @a -> @b -> @a
    let a_file = td.path().join("a.rsp");
    let b_file = td.path().join("b.rsp");
    let a_arg = format!("@{}", a_file.display());
    let b_arg = format!("@{}", b_file.display());
    File::create(&a_file)
        .unwrap()
        .write_all(format!("-c {b_arg}").as_bytes())
        .unwrap();
    File::create(&b_file)
        .unwrap()
        .write_all(format!("foo.c {a_arg} -o foo.o").as_bytes())
        .unwrap();
    let expanded: Vec<_> = ExpandIncludeFile::new(td.path(), &[OsString::from(&a_arg)]).collect();
    assert_eq!(expanded, ovec!["-c", "foo.c", &a_arg, "-o", "foo.o"]);
    assert_eq!(
        parse_gcc(&[&a_arg]),
        CompilerArguments::CannotCache("@", None)
    );

    // Symlink cycle: @link -> a_sym -> @link
    #[cfg(unix)]
    {
        let target = td.path().join("target.rsp");
        let link = td.path().join("link.rsp");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let link_arg = format!("@{}", link.display());
        File::create(&target)
            .unwrap()
            .write_all(format!("-c foo.c {link_arg} -o foo.o").as_bytes())
            .unwrap();
        assert_eq!(
            parse_gcc(&[&link_arg]),
            CompilerArguments::CannotCache("@", None)
        );
    }
}

#[test]
fn test_response_file_nesting_depth_cap() {
    let td = tempfile::tempdir().unwrap();

    // Build a chain of MAX_RESPONSE_FILE_DEPTH + 1 files: f0 -> f1 -> ... -> fN.
    let deepest = td.path().join(format!("f{MAX_RESPONSE_FILE_DEPTH}.rsp"));
    File::create(&deepest)
        .unwrap()
        .write_all(b"-c foo.c -o foo.o")
        .unwrap();
    for depth in (0..MAX_RESPONSE_FILE_DEPTH).rev() {
        let current = td.path().join(format!("f{depth}.rsp"));
        let next = td.path().join(format!("f{}.rsp", depth + 1));
        File::create(&current)
            .unwrap()
            .write_all(format!("@{}", next.display()).as_bytes())
            .unwrap();
    }

    // Starting at f1 has exactly MAX_RESPONSE_FILE_DEPTH files in the chain and succeeds.
    let valid_start = format!("@{}", td.path().join("f1.rsp").display());
    let parsed = parse_ok(&[&valid_start]);
    assert_eq!(Some("foo.c"), parsed.input.to_str());
    assert_map_contains!(parsed.outputs, ("obj", req("foo.o")));

    // Starting at f0 exceeds MAX_RESPONSE_FILE_DEPTH and falls back to CannotCache.
    let too_deep_start = format!("@{}", td.path().join("f0.rsp").display());
    assert_eq!(
        parse_gcc(&[&too_deep_start]),
        CompilerArguments::CannotCache("@", None)
    );
}

#[test]
fn test_response_file_oversized_is_rejected() {
    let td = tempfile::tempdir().unwrap();

    // Real production size limit (sparse file of MAX_RESPONSE_FILE_BYTES + 1 bytes).
    let oversized = td.path().join("huge.rsp");
    let file = File::create(&oversized).unwrap();
    file.set_len(MAX_RESPONSE_FILE_BYTES + 1).unwrap();
    let oversized_arg = format!("@{}", oversized.display());
    let expanded: Vec<_> =
        ExpandIncludeFile::new(td.path(), &[OsString::from(&oversized_arg)]).collect();
    assert_eq!(expanded, ovec![&oversized_arg]);
    assert_eq!(
        parse_gcc(&[&oversized_arg]),
        CompilerArguments::CannotCache("@", None)
    );

    // Exact boundary check with small test limit: max_bytes succeeds, max_bytes + 1 fails.
    let exact = td.path().join("exact.rsp");
    File::create(&exact).unwrap().write_all(b"-DFOO=1").unwrap();
    let exact_arg = format!("@{}", exact.display());
    let ok_expanded: Vec<_> =
        ExpandIncludeFile::with_test_limits(td.path(), &[OsString::from(&exact_arg)], 8, 7)
            .collect();
    assert_eq!(ok_expanded, ovec!["-DFOO=1"]);

    let rejected_expanded: Vec<_> =
        ExpandIncludeFile::with_test_limits(td.path(), &[OsString::from(&exact_arg)], 8, 6)
            .collect();
    assert_eq!(rejected_expanded, ovec![&exact_arg]);
}

#[test]
fn test_response_file_diamond_and_repeated_inclusion_succeeds() {
    let td = tempfile::tempdir().unwrap();

    // Repeated top-level reference to the same response file.
    let flags = td.path().join("flags.rsp");
    File::create(&flags).unwrap().write_all(b"-DFOO=1").unwrap();
    let flags_arg = format!("@{}", flags.display());
    let repeated = parse_ok(&["-c", "foo.c", "-o", "foo.o", &flags_arg, &flags_arg]);
    assert_eq!(repeated.common_args, ovec!["-DFOO=1", "-DFOO=1"]);

    // Nested diamond: @root -> (@left, @right), both include @shared.
    let shared = td.path().join("shared.rsp");
    let left = td.path().join("left.rsp");
    let right = td.path().join("right.rsp");
    let root = td.path().join("root.rsp");
    File::create(&shared).unwrap().write_all(b"-DBAR").unwrap();
    File::create(&left)
        .unwrap()
        .write_all(format!("-DLEFT @{}", shared.display()).as_bytes())
        .unwrap();
    File::create(&right)
        .unwrap()
        .write_all(format!("-DRIGHT @{}", shared.display()).as_bytes())
        .unwrap();
    File::create(&root)
        .unwrap()
        .write_all(format!("-c foo.c -o foo.o @{} @{}", left.display(), right.display()).as_bytes())
        .unwrap();

    let diamond = parse_ok(&[&format!("@{}", root.display())]);
    assert_eq!(Some("foo.c"), diamond.input.to_str());
    assert_eq!(
        diamond.common_args,
        ovec!["-DLEFT", "-DBAR", "-DRIGHT", "-DBAR"]
    );
}
