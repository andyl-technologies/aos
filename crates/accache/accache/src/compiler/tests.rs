//! Unit tests for response-file expansion and assembler directive detection.

use super::*;

#[test]
fn response_inputs_expands_nested_gnu_and_rust_argfiles_and_rejects_cycles() {
    let dir = tempfile::tempdir().expect("tempdir");
    let inner = dir.path().join("inner.rsp");
    let outer = dir.path().join("outer.rsp");
    fs::write(&inner, "-O2\n-DFOO=1\n").expect("write inner");
    fs::write(&outer, format!("-c\n@{}\nfoo.c\n", inner.display())).expect("write outer");

    let mut inputs = BTreeSet::new();
    let (expanded, nested) = response_inputs(
        &[format!("@{}", outer.display()), "-o".into(), "foo.o".into()],
        false,
        &mut inputs,
        &mut BTreeSet::new(),
        &mut RustArgfileFlags::default(),
        0,
    )
    .expect("expand nested GNU response files");
    assert!(nested);
    assert_eq!(
        expanded,
        vec!["-c", "-O2", "-DFOO=1", "foo.c", "-o", "foo.o"]
    );
    assert!(inputs.contains(&outer));
    assert!(inputs.contains(&inner));

    // Direct cycle between two response files must fail closed.
    let cycle_a = dir.path().join("cycle_a.rsp");
    let cycle_b = dir.path().join("cycle_b.rsp");
    fs::write(&cycle_a, format!("@{}\n", cycle_b.display())).expect("write cycle_a");
    fs::write(&cycle_b, format!("@{}\n", cycle_a.display())).expect("write cycle_b");

    let err = response_inputs(
        &[format!("@{}", cycle_a.display())],
        true,
        &mut BTreeSet::new(),
        &mut BTreeSet::new(),
        &mut RustArgfileFlags::default(),
        0,
    )
    .expect_err("cyclic response files must fail");
    assert!(err.to_string().contains("recursive response file"));
}

#[test]
fn response_inputs_handles_rust_shell_argfiles_and_rejects_nested_or_at_tokens() {
    let dir = tempfile::tempdir().expect("tempdir");
    let shell_rsp = dir.path().join("shell.rsp");
    fs::write(
        &shell_rsp,
        "--crate-name demo '--remap-path-prefix=/a=/b'\n",
    )
    .expect("write shell rsp");

    let mut inputs = BTreeSet::new();
    let (expanded, nested) = response_inputs(
        &[
            "-Z".into(),
            "shell-argfiles".into(),
            format!("@shell:{}", shell_rsp.display()),
        ],
        true,
        &mut inputs,
        &mut BTreeSet::new(),
        &mut RustArgfileFlags::default(),
        0,
    )
    .expect("expand top-level @shell argfile");
    assert!(!nested);
    assert_eq!(
        expanded,
        vec![
            "-Z",
            "shell-argfiles",
            "--crate-name",
            "demo",
            "--remap-path-prefix=/a=/b"
        ]
    );
    assert!(inputs.contains(&shell_rsp));

    // Literal `@` inside a shell argfile must force direct compilation.
    let literal_at = dir.path().join("literal_at.rsp");
    fs::write(&literal_at, "@literal_token\n").expect("write literal_at");
    let err = response_inputs(
        &[
            "-Zshell-argfiles".into(),
            format!("@shell:{}", literal_at.display()),
        ],
        true,
        &mut BTreeSet::new(),
        &mut BTreeSet::new(),
        &mut RustArgfileFlags::default(),
        0,
    )
    .expect_err("literal @ inside @shell argfile must fail");
    assert!(err.to_string().contains("literal @ argument"));
}

#[test]
fn has_assembler_file_directive_respects_word_boundaries() {
    assert!(has_assembler_file_directive(b".include \"foo.s\"\n"));
    assert!(has_assembler_file_directive(b"\t.incbin \"blob.bin\"\n"));
    assert!(has_assembler_file_directive(
        br#"__asm__("\n.include \"x.inc\"");"#
    ));
    assert!(!has_assembler_file_directive(
        b"secinfo[index].include = 1;"
    ));
    assert!(!has_assembler_file_directive(b".included_symbol:"));
}
