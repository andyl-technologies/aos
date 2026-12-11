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
use std::fs::File;
use std::io::Write;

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
    // When the @file cannot be read, the raw @-arg passes through.
    // Without other required flags it becomes the input file, leading
    // to missing --out-dir / --emit etc.
    let cwd = Path::new("/nonexistent");
    let args: Vec<OsString> = vec![OsString::from("@missing_file")];
    let result = parse_arguments(&args, cwd);
    assert!(matches!(result, CompilerArguments::CannotCache(..)));
}
