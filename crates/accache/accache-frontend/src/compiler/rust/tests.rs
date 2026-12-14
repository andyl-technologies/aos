//! Unit tests for `rustc` argument parsing and response-file expansion.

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
use crate::compiler::CompilerArguments;
use std::fs::File;
use std::io::Write;
use std::path::Path;

fn _parse_arguments(arguments: &[String]) -> CompilerArguments<ParsedArguments> {
    let arguments = arguments.iter().map(OsString::from).collect::<Vec<_>>();
    parse_arguments(&arguments, ".".as_ref())
}

macro_rules! parses {
    ( $( $s:expr ),* ) => {
        match _parse_arguments(&[ $( $s.to_string(), )* ]) {
            CompilerArguments::Ok(a) => a,
            o => panic!("Got unexpected parse result: {:?}", o),
        }
    }
}

macro_rules! fails {
    ( $( $s:expr ),* ) => {
        match _parse_arguments(&[ $( $s.to_string(), )* ]) {
            CompilerArguments::Ok(_) => panic!("Should not have parsed ok: `{}`", stringify!($( $s, )*)),

            o => o,
        }
    }
}

#[test]
fn test_parse_arguments_simple() {
    let h = parses!(
        "--emit",
        "link",
        "foo.rs",
        "--out-dir",
        "out",
        "--crate-name",
        "foo",
        "--crate-type",
        "lib"
    );
    assert_eq!(h.output_dir.to_str(), Some("out"));
    assert!(h.dep_info.is_none());
    assert!(h.externs.is_empty());
    let h = parses!(
        "--emit=link",
        "foo.rs",
        "--out-dir",
        "out",
        "--crate-name=foo",
        "--crate-type=lib"
    );
    assert_eq!(h.output_dir.to_str(), Some("out"));
    assert!(h.dep_info.is_none());
    let h = parses!(
        "--emit",
        "link",
        "foo.rs",
        "--out-dir=out",
        "--crate-name=foo",
        "--crate-type=lib"
    );
    assert_eq!(h.output_dir.to_str(), Some("out"));
    assert_eq!(
        parses!(
            "--emit",
            "link",
            "-C",
            "opt-level=1",
            "foo.rs",
            "--out-dir",
            "out",
            "--crate-name",
            "foo",
            "--crate-type",
            "lib"
        ),
        parses!(
            "--emit=link",
            "-Copt-level=1",
            "foo.rs",
            "--out-dir=out",
            "--crate-name=foo",
            "--crate-type=lib"
        )
    );
    let h = parses!(
        "--emit",
        "link,dep-info",
        "foo.rs",
        "--out-dir",
        "out",
        "--crate-name",
        "my_crate",
        "--crate-type",
        "lib",
        "-C",
        "extra-filename=-abcxyz"
    );
    assert_eq!(h.output_dir.to_str(), Some("out"));
    assert_eq!(h.dep_info.unwrap().to_str().unwrap(), "my_crate-abcxyz.d");
    fails!(
        "--emit",
        "link",
        "--out-dir",
        "out",
        "--crate-name=foo",
        "--crate-type=lib"
    );
    fails!(
        "--emit",
        "link",
        "foo.rs",
        "--crate-name=foo",
        "--crate-type=lib"
    );
    fails!(
        "--emit",
        "asm",
        "foo.rs",
        "--out-dir",
        "out",
        "--crate-name=foo",
        "--crate-type=lib"
    );
    fails!(
        "--emit",
        "asm,link",
        "foo.rs",
        "--out-dir",
        "out",
        "--crate-name=foo",
        "--crate-type=lib"
    );
    fails!(
        "--emit",
        "asm,link,dep-info",
        "foo.rs",
        "--out-dir",
        "out",
        "--crate-name=foo",
        "--crate-type=lib"
    );
    fails!(
        "--emit",
        "link",
        "foo.rs",
        "--out-dir",
        "out",
        "--crate-name=foo"
    );
    fails!(
        "--emit",
        "link",
        "foo.rs",
        "--out-dir",
        "out",
        "--crate-type=lib"
    );
    // From an actual cargo compilation, with some args shortened:
    let h = parses!(
        "--crate-name",
        "foo",
        "src/lib.rs",
        "--crate-type",
        "lib",
        "--emit=dep-info,link",
        "-C",
        "debuginfo=2",
        "-C",
        "metadata=d6ae26f5bcfb7733",
        "-C",
        "extra-filename=-d6ae26f5bcfb7733",
        "--out-dir",
        "/foo/target/debug/deps",
        "-L",
        "dependency=/foo/target/debug/deps",
        "--extern",
        "libc=/foo/target/debug/deps/liblibc-89a24418d48d484a.rlib",
        "--extern",
        "log=/foo/target/debug/deps/liblog-2f7366be74992849.rlib"
    );
    assert_eq!(h.output_dir.to_str(), Some("/foo/target/debug/deps"));
    assert_eq!(h.crate_name, "foo");
    assert_eq!(
        h.dep_info.unwrap().to_str().unwrap(),
        "foo-d6ae26f5bcfb7733.d"
    );
    assert_eq!(
        h.externs,
        ovec![
            "/foo/target/debug/deps/liblibc-89a24418d48d484a.rlib",
            "/foo/target/debug/deps/liblog-2f7366be74992849.rlib"
        ]
    );
}

#[test]
fn test_parse_arguments_incremental() {
    parses!(
        "--emit",
        "link",
        "foo.rs",
        "--out-dir",
        "out",
        "--crate-name",
        "foo",
        "--crate-type",
        "lib"
    );
    let r = fails!(
        "--emit",
        "link",
        "foo.rs",
        "--out-dir",
        "out",
        "--crate-name",
        "foo",
        "--crate-type",
        "lib",
        "-C",
        "incremental=/foo"
    );
    assert_eq!(r, CompilerArguments::CannotCache("incremental", None));
}

#[test]
fn test_parse_arguments_dep_info_no_extra_filename() {
    let h = parses!(
        "--crate-name",
        "foo",
        "--crate-type",
        "lib",
        "src/lib.rs",
        "--emit=dep-info,link",
        "--out-dir",
        "/out"
    );
    assert_eq!(h.dep_info, Some("foo.d".into()));
}

#[test]
fn test_parse_arguments_native_libs() {
    parses!(
        "--crate-name",
        "foo",
        "--crate-type",
        "lib,staticlib",
        "--emit",
        "link",
        "-l",
        "bar",
        "foo.rs",
        "--out-dir",
        "out"
    );
    parses!(
        "--crate-name",
        "foo",
        "--crate-type",
        "lib,staticlib",
        "--emit",
        "link",
        "-l",
        "static=bar",
        "foo.rs",
        "--out-dir",
        "out"
    );
    parses!(
        "--crate-name",
        "foo",
        "--crate-type",
        "lib,staticlib",
        "--emit",
        "link",
        "-l",
        "dylib=bar",
        "foo.rs",
        "--out-dir",
        "out"
    );
}

#[test]
fn test_parse_arguments_non_rlib_crate() {
    parses!(
        "--crate-type",
        "rlib",
        "--emit",
        "link",
        "foo.rs",
        "--out-dir",
        "out",
        "--crate-name",
        "foo"
    );
    parses!(
        "--crate-type",
        "lib",
        "--emit",
        "link",
        "foo.rs",
        "--out-dir",
        "out",
        "--crate-name",
        "foo"
    );
    parses!(
        "--crate-type",
        "staticlib",
        "--emit",
        "link",
        "foo.rs",
        "--out-dir",
        "out",
        "--crate-name",
        "foo"
    );
    parses!(
        "--crate-type",
        "rlib,staticlib",
        "--emit",
        "link",
        "foo.rs",
        "--out-dir",
        "out",
        "--crate-name",
        "foo"
    );
    fails!(
        "--crate-type",
        "bin",
        "--emit",
        "link",
        "foo.rs",
        "--out-dir",
        "out",
        "--crate-name",
        "foo"
    );
    fails!(
        "--crate-type",
        "rlib,dylib",
        "--emit",
        "link",
        "foo.rs",
        "--out-dir",
        "out",
        "--crate-name",
        "foo"
    );
}

#[test]
fn test_parse_arguments_color() {
    let h = parses!(
        "--emit",
        "link",
        "foo.rs",
        "--out-dir",
        "out",
        "--crate-name",
        "foo",
        "--crate-type",
        "lib"
    );
    assert_eq!(h.color_mode, ColorMode::Auto);
    let h = parses!(
        "--emit",
        "link",
        "foo.rs",
        "--out-dir",
        "out",
        "--crate-name",
        "foo",
        "--crate-type",
        "lib",
        "--color=always"
    );
    assert_eq!(h.color_mode, ColorMode::On);
    let h = parses!(
        "--emit",
        "link",
        "foo.rs",
        "--out-dir",
        "out",
        "--crate-name",
        "foo",
        "--crate-type",
        "lib",
        "--color=never"
    );
    assert_eq!(h.color_mode, ColorMode::Off);
    let h = parses!(
        "--emit",
        "link",
        "foo.rs",
        "--out-dir",
        "out",
        "--crate-name",
        "foo",
        "--crate-type",
        "lib",
        "--color=auto"
    );
    assert_eq!(h.color_mode, ColorMode::Auto);
}

#[test]
fn test_parse_arguments_multiple_inputs() {
    fails!(
        "huh.rs",
        "--emit",
        "link",
        "foo.rs",
        "--out-dir",
        "out",
        "--crate-name",
        "foo",
        "--crate-type",
        "lib"
    );

    // Having `rustc` as the first argument is indicative of clippy
    parses!(
        "rustc",
        "--emit",
        "link",
        "foo.rs",
        "--out-dir",
        "out",
        "--crate-name",
        "foo",
        "--crate-type",
        "lib"
    );
}

#[test]
fn test_split_rust_response_file_args() {
    // Simple one arg per line.
    assert_eq!(
        ovec!["--emit", "link", "foo.rs"],
        split_rust_response_file_args("--emit\nlink\nfoo.rs\n")
    );
    // Lines are trimmed.
    assert_eq!(
        ovec!["--emit", "link", "foo.rs"],
        split_rust_response_file_args("  --emit  \n\tlink\n  foo.rs\n")
    );
    // Empty lines are skipped.
    assert_eq!(
        ovec!["--emit", "foo.rs"],
        split_rust_response_file_args("--emit\n\n\nfoo.rs\n")
    );
    // Empty input.
    assert!(split_rust_response_file_args("").is_empty());
    assert!(split_rust_response_file_args("\n\n  \n\t\n").is_empty());
    // Carriage returns are trimmed.
    assert_eq!(
        ovec!["--emit", "foo.rs"],
        split_rust_response_file_args("--emit\r\nfoo.rs\r\n")
    );
}

#[test]
fn test_parse_arguments_response_file() {
    let td = tempfile::Builder::new()
        .prefix("sccache")
        .tempdir()
        .unwrap();
    File::create(td.path().join("args"))
        .unwrap()
        .write_all(
            b"--emit\nlink,dep-info\nfoo.rs\n--out-dir\nout\n--crate-name\nfoo\n--crate-type\nlib\n",
        )
        .unwrap();
    let arg = format!("@{}", td.path().join("args").display());
    let args: Vec<OsString> = vec![OsString::from(arg)];
    let result = parse_arguments(&args, td.path());
    let parsed = match result {
        CompilerArguments::Ok(args) => args,
        o => panic!("Got unexpected parse result: {:?}", o),
    };
    assert_eq!(parsed.output_dir.to_str(), Some("out"));
    assert!(parsed.dep_info.is_some());
    assert!(parsed.externs.is_empty());
}

#[test]
fn test_parse_shell_argfile_with_quoted_path() {
    let td = tempfile::tempdir().unwrap();
    File::create(td.path().join("args"))
        .unwrap()
        .write_all(
            b"--emit link,dep-info --crate-name example --crate-type lib --out-dir 'target files' foo.rs\n",
        )
        .unwrap();
    let shell_file = OsString::from(format!("@shell:{}", td.path().join("args").display()));

    for flags in [ovec!["-Zshell-argfiles"], ovec!["-Z", "shell-argfiles"]] {
        let mut arguments = flags;
        arguments.push(shell_file.clone());
        let expanded: Vec<_> = ExpandResponseFile::new(td.path(), &arguments).collect();
        assert!(expanded.contains(&OsString::from("target files")));

        let result = parse_arguments(&arguments, td.path());
        let parsed = match result {
            CompilerArguments::Ok(args) => args,
            other => panic!("Got unexpected parse result: {other:?}"),
        };
        assert_eq!(parsed.output_dir, PathBuf::from("target files"));
        assert!(parsed.dep_info.is_some());
    }
}

#[test]
fn test_parse_arguments_response_file_missing() {
    // When the @file cannot be read, the raw @-arg passes through and is
    // rejected as uncacheable.
    let cwd = Path::new("/nonexistent");
    let args: Vec<OsString> = vec![OsString::from("@missing_file")];
    let result = parse_arguments(&args, cwd);
    assert_eq!(result, CompilerArguments::CannotCache("@", None));
}

#[test]
fn test_rust_response_file_direct_and_indirect_cycles_are_rejected() {
    let td = tempfile::tempdir().unwrap();

    // Direct self-cycle: @self -> @self
    let self_file = td.path().join("self.rsp");
    let self_arg = format!("@{}", self_file.display());
    File::create(&self_file)
        .unwrap()
        .write_all(
            format!(
                "--emit\nlink\nfoo.rs\n--out-dir\nout\n--crate-name\nfoo\n--crate-type\nlib\n{self_arg}\n"
            )
            .as_bytes(),
        )
        .unwrap();
    let expanded: Vec<_> =
        ExpandResponseFile::new(td.path(), &[OsString::from(&self_arg)]).collect();
    assert!(expanded.contains(&OsString::from(&self_arg)));
    assert_eq!(
        parse_arguments(&[OsString::from(&self_arg)], td.path()),
        CompilerArguments::CannotCache("@", None)
    );

    // Indirect cycle: @a -> @b -> @a
    let a_file = td.path().join("a.rsp");
    let b_file = td.path().join("b.rsp");
    let a_arg = format!("@{}", a_file.display());
    let b_arg = format!("@{}", b_file.display());
    File::create(&a_file)
        .unwrap()
        .write_all(format!("--emit\nlink\n{b_arg}\n").as_bytes())
        .unwrap();
    File::create(&b_file)
        .unwrap()
        .write_all(
            format!("foo.rs\n--out-dir\nout\n--crate-name\nfoo\n--crate-type\nlib\n{a_arg}\n")
                .as_bytes(),
        )
        .unwrap();
    let expanded: Vec<_> = ExpandResponseFile::new(td.path(), &[OsString::from(&a_arg)]).collect();
    assert!(expanded.contains(&OsString::from(&a_arg)));
    assert_eq!(
        parse_arguments(&[OsString::from(&a_arg)], td.path()),
        CompilerArguments::CannotCache("@", None)
    );
}

#[test]
fn test_rust_response_file_nesting_depth_cap() {
    let td = tempfile::tempdir().unwrap();

    let deepest = td.path().join(format!("f{MAX_RESPONSE_FILE_DEPTH}.rsp"));
    File::create(&deepest)
        .unwrap()
        .write_all(b"--emit\nlink\nfoo.rs\n--out-dir\nout\n--crate-name\nfoo\n--crate-type\nlib\n")
        .unwrap();
    for depth in (0..MAX_RESPONSE_FILE_DEPTH).rev() {
        let current = td.path().join(format!("f{depth}.rsp"));
        let next = td.path().join(format!("f{}.rsp", depth + 1));
        File::create(&current)
            .unwrap()
            .write_all(format!("@{}\n", next.display()).as_bytes())
            .unwrap();
    }

    // Starting at f1 nests exactly MAX_RESPONSE_FILE_DEPTH levels and succeeds.
    let valid_start = OsString::from(format!("@{}", td.path().join("f1.rsp").display()));
    let parsed = match parse_arguments(&[valid_start], td.path()) {
        CompilerArguments::Ok(parsed) => parsed,
        other => panic!("unexpected parse result: {other:?}"),
    };
    assert_eq!(parsed.crate_name, "foo");
    assert_eq!(parsed.output_dir, PathBuf::from("out"));

    // Starting at f0 exceeds MAX_RESPONSE_FILE_DEPTH and is rejected.
    let too_deep = OsString::from(format!("@{}", td.path().join("f0.rsp").display()));
    assert_eq!(
        parse_arguments(&[too_deep], td.path()),
        CompilerArguments::CannotCache("@", None)
    );
}

#[test]
fn test_rust_response_file_oversized_is_rejected() {
    let td = tempfile::tempdir().unwrap();

    // Oversized ordinary @file.
    let oversized = td.path().join("huge.rsp");
    let file = File::create(&oversized).unwrap();
    file.set_len(MAX_RESPONSE_FILE_BYTES + 1).unwrap();
    let oversized_arg = format!("@{}", oversized.display());
    let expanded: Vec<_> =
        ExpandResponseFile::new(td.path(), &[OsString::from(&oversized_arg)]).collect();
    assert_eq!(expanded, ovec![&oversized_arg]);
    let oversized_cli = ovec![
        "--emit",
        "link",
        "--out-dir",
        "out",
        "--crate-name",
        "foo",
        "--crate-type",
        "lib",
        &oversized_arg,
    ];
    assert_eq!(
        parse_arguments(&oversized_cli, td.path()),
        CompilerArguments::CannotCache("@", None)
    );

    // Oversized @shell:file.
    let shell_arg = format!("@shell:{}", oversized.display());
    let shell_args = ovec![
        "-Zshell-argfiles",
        "--emit",
        "link",
        "--out-dir",
        "out",
        "--crate-name",
        "foo",
        "--crate-type",
        "lib",
        &shell_arg,
    ];
    let expanded: Vec<_> = ExpandResponseFile::new(td.path(), &shell_args).collect();
    assert!(expanded.contains(&OsString::from(&shell_arg)));
    assert_eq!(
        parse_arguments(&shell_args, td.path()),
        CompilerArguments::CannotCache("@", None)
    );

    // Exact boundary check with small test limit.
    let exact = td.path().join("exact.rsp");
    File::create(&exact)
        .unwrap()
        .write_all(b"--cfg\na")
        .unwrap();
    let exact_arg = format!("@{}", exact.display());
    let ok_expanded: Vec<_> =
        ExpandResponseFile::with_test_limits(td.path(), &[OsString::from(&exact_arg)], 8, 7)
            .collect();
    assert_eq!(ok_expanded, ovec!["--cfg", "a"]);

    let rejected_expanded: Vec<_> =
        ExpandResponseFile::with_test_limits(td.path(), &[OsString::from(&exact_arg)], 8, 6)
            .collect();
    assert_eq!(rejected_expanded, ovec![&exact_arg]);
}

#[test]
fn test_rust_response_file_diamond_and_repeated_inclusion_succeeds() {
    let td = tempfile::tempdir().unwrap();

    // Repeated top-level reference to the same response file.
    let cfg = td.path().join("cfg.rsp");
    File::create(&cfg)
        .unwrap()
        .write_all(b"--cfg\nfoo\n")
        .unwrap();
    let cfg_arg = format!("@{}", cfg.display());
    let repeated_args = ovec![
        "--emit",
        "link",
        "foo.rs",
        "--out-dir",
        "out",
        "--crate-name",
        "foo",
        "--crate-type",
        "lib",
        &cfg_arg,
        &cfg_arg,
    ];
    let expanded: Vec<_> = ExpandResponseFile::new(td.path(), &repeated_args).collect();
    assert_eq!(
        expanded
            .iter()
            .filter(|arg| arg.as_os_str() == "--cfg")
            .count(),
        2
    );
    assert!(matches!(
        parse_arguments(&repeated_args, td.path()),
        CompilerArguments::Ok(_)
    ));

    // Nested diamond: @root -> (@left, @right), both include @shared.
    let shared = td.path().join("shared.rsp");
    let left = td.path().join("left.rsp");
    let right = td.path().join("right.rsp");
    let root = td.path().join("root.rsp");
    File::create(&shared)
        .unwrap()
        .write_all(b"--cfg\nshared\n")
        .unwrap();
    File::create(&left)
        .unwrap()
        .write_all(format!("--cfg\nleft\n@{}\n", shared.display()).as_bytes())
        .unwrap();
    File::create(&right)
        .unwrap()
        .write_all(format!("--cfg\nright\n@{}\n", shared.display()).as_bytes())
        .unwrap();
    File::create(&root)
        .unwrap()
        .write_all(
            format!(
                "--emit\nlink\nfoo.rs\n--out-dir\nout\n--crate-name\nfoo\n--crate-type\nlib\n@{}\n@{}\n",
                left.display(),
                right.display()
            )
            .as_bytes(),
        )
        .unwrap();

    let root_arg = OsString::from(format!("@{}", root.display()));
    let expanded: Vec<_> =
        ExpandResponseFile::new(td.path(), std::slice::from_ref(&root_arg)).collect();
    assert_eq!(
        expanded
            .iter()
            .filter(|arg| arg.as_os_str() == "shared")
            .count(),
        2
    );
    assert!(matches!(
        parse_arguments(&[root_arg], td.path()),
        CompilerArguments::Ok(_)
    ));
}
