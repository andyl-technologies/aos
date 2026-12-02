//! Regression checks for secret hygiene, command consolidation, and CLI UX fixes.

use std::process::{Command, Output};

use anyhow::{Context, Result};
use tempfile::tempdir;

fn run_with_secrets(binary: &str, args: &[&str], secret: &str) -> Result<Output> {
    Command::new(binary)
        .args(args)
        .env("AOS_TOKEN", secret)
        .env("AOS_CACHE_TOKEN", secret)
        .env("AOS_OCI_TOKEN", secret)
        .env("AOS_BUILD_TOKEN", secret)
        .env("AOS_HTTP_PASSWORD", secret)
        .env("AOS_SSH_PASSWORD", secret)
        .env("AOS_REGISTRY_TOKEN", secret)
        .output()
        .with_context(|| format!("running {binary} {}", args.join(" ")))
}

#[test]
fn help_output_never_echoes_secret_environment_values() -> Result<()> {
    let sentinel = "super-secret-live-token-9f8e7d6c";
    let cases: &[(&str, &[&str])] = &[
        (env!("CARGO_BIN_EXE_aos"), &["build", "--help"]),
        (env!("CARGO_BIN_EXE_aos"), &["gc", "remote", "--help"]),
        (env!("CARGO_BIN_EXE_aos"), &["cache", "push", "--help"]),
        (env!("CARGO_BIN_EXE_aos"), &["cache", "pull", "--help"]),
        (env!("CARGO_BIN_EXE_aos"), &["container", "build", "--help"]),
        (
            env!("CARGO_BIN_EXE_aos"),
            &["container", "inspect", "--help"],
        ),
        (env!("CARGO_BIN_EXE_aos"), &["container", "pull", "--help"]),
        (env!("CARGO_BIN_EXE_aos"), &["container", "push", "--help"]),
        (
            env!("CARGO_BIN_EXE_aos"),
            &["container", "publish", "--help"],
        ),
        (env!("CARGO_BIN_EXE_aos"), &["doc", "hub", "--help"]),
        (env!("CARGO_BIN_EXE_apm"), &["schema", "--help"]),
        (env!("CARGO_BIN_EXE_apm"), &["docs", "search", "--help"]),
        (env!("CARGO_BIN_EXE_apm"), &["docs", "show", "--help"]),
        (env!("CARGO_BIN_EXE_apm"), &["docs", "schema", "--help"]),
        (env!("CARGO_BIN_EXE_apm"), &["options", "search", "--help"]),
        (env!("CARGO_BIN_EXE_apm"), &["options", "show", "--help"]),
        (env!("CARGO_BIN_EXE_apm"), &["options", "compare", "--help"]),
        (env!("CARGO_BIN_EXE_apr"), &["cache", "generate", "--help"]),
        (env!("CARGO_BIN_EXE_apr"), &["origin", "upload", "--help"]),
        (env!("CARGO_BIN_EXE_apr"), &["release", "--help"]),
    ];

    for (binary, args) in cases {
        let output = run_with_secrets(binary, args, sentinel)?;
        assert!(
            output.status.success(),
            "{args:?} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            !stdout.contains(sentinel) && !stderr.contains(sentinel),
            "help output for {args:?} leaked secret env value!"
        );
    }

    Ok(())
}

#[test]
fn apm_completions_works_and_excludes_hidden_runtime_commands() -> Result<()> {
    let output = Command::new(env!("CARGO_BIN_EXE_apm"))
        .args(["completions", "bash"])
        .output()
        .context("running apm completions bash")?;
    assert!(
        output.status.success(),
        "apm completions failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let script = String::from_utf8(output.stdout)?;
    assert!(script.contains("_apm()"));
    assert!(script.contains("install"));
    assert!(!script.contains("apply-deployment"));
    assert!(!script.contains("container-startup"));

    let rejected = Command::new(env!("CARGO_BIN_EXE_aos-package-runtime"))
        .args(["completions", "bash"])
        .output()
        .context("running runtime completions")?;
    assert!(!rejected.status.success());
    Ok(())
}

#[test]
fn consolidated_command_surfaces_and_cross_references() -> Result<()> {
    // Obsolete `aos system` is removed.
    let system = Command::new(env!("CARGO_BIN_EXE_aos"))
        .args(["system", "--help"])
        .output()?;
    assert!(!system.status.success());

    // `aos describe` is an alias for `aos show`.
    let show = Command::new(env!("CARGO_BIN_EXE_aos"))
        .args(["show", "--help"])
        .output()?;
    let describe = Command::new(env!("CARGO_BIN_EXE_aos"))
        .args(["describe", "--help"])
        .output()?;
    assert!(show.status.success());
    assert!(describe.status.success());

    // `aos gc` exposes crisp subcommands and rejects `--all` on `remote`.
    let gc_help = Command::new(env!("CARGO_BIN_EXE_aos"))
        .args(["gc", "--help"])
        .output()?;
    assert!(gc_help.status.success());
    let gc_help_text = String::from_utf8_lossy(&gc_help.stdout);
    for sub in ["host", "generations", "view", "remote"] {
        assert!(
            gc_help_text.contains(sub),
            "missing gc subcommand {sub}: {gc_help_text}"
        );
    }
    let bad_remote_all = Command::new(env!("CARGO_BIN_EXE_aos"))
        .args(["gc", "remote", "--remote", "http://127.0.0.1:5000", "--all"])
        .output()?;
    assert!(!bad_remote_all.status.success());

    // `aos token`, `aos cache`, and `apr cache` include concise cross-references.
    let token_help = String::from_utf8(
        Command::new(env!("CARGO_BIN_EXE_aos"))
            .args(["token", "--help"])
            .output()?
            .stdout,
    )?;
    assert!(token_help.contains("--socket"));
    assert!(token_help.contains("--config"));
    assert!(token_help.contains("aos hub access-token"));

    let cache_help = String::from_utf8(
        Command::new(env!("CARGO_BIN_EXE_aos"))
            .args(["cache", "--help"])
            .output()?
            .stdout,
    )?;
    assert!(cache_help.contains("apr cache"));
    assert!(cache_help.contains("aos hub cache"));

    let apr_cache_help = String::from_utf8(
        Command::new(env!("CARGO_BIN_EXE_apr"))
            .args(["cache", "--help"])
            .output()?
            .stdout,
    )?;
    assert!(apr_cache_help.contains("aos cache"));
    assert!(apr_cache_help.contains("aos hub cache"));

    // `aos vm` exposes list, stop, rm alongside run.
    let vm_help = String::from_utf8(
        Command::new(env!("CARGO_BIN_EXE_aos"))
            .args(["vm", "--help"])
            .output()?
            .stdout,
    )?;
    for sub in ["run", "list", "stop", "rm"] {
        assert!(
            vm_help.contains(sub),
            "missing vm subcommand {sub}: {vm_help}"
        );
    }

    // `aos image list` exposes --system.
    let image_help = String::from_utf8(
        Command::new(env!("CARGO_BIN_EXE_aos"))
            .args(["image", "list", "--help"])
            .output()?
            .stdout,
    )?;
    assert!(image_help.contains("--system"));

    Ok(())
}

#[test]
fn aos_fmt_runs_without_nix_build_on_path() -> Result<()> {
    let dir = tempdir()?;
    let nix_file = dir.path().join("example.nix");
    std::fs::write(&nix_file, "{  a=1; }\n")?;

    let fmt_help = String::from_utf8(
        Command::new(env!("CARGO_BIN_EXE_aos"))
            .args(["fmt", "--help"])
            .output()?
            .stdout,
    )?;
    assert!(fmt_help.contains("alejandra"));
    assert!(!fmt_help.contains("nixfmt"));
    assert!(fmt_help.contains("--nix"));
    assert!(fmt_help.contains("--rust"));
    assert!(fmt_help.contains("--all"));

    let output = Command::new(env!("CARGO_BIN_EXE_aos"))
        .arg("fmt")
        .arg(&nix_file)
        .env_clear()
        .env("PATH", "")
        .output()
        .context("running aos fmt without PATH")?;
    assert!(
        output.status.success(),
        "aos fmt should run without nix-build on PATH: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(std::fs::read_to_string(&nix_file)?, "{a = 1;}\n");
    Ok(())
}

#[test]
fn apm_target_root_env_is_honored_before_aos_root() -> Result<()> {
    let dir = tempdir()?;
    let bad_target = dir.path().join("unidentified-target");
    let valid_legacy = dir.path().join("valid-legacy");
    std::fs::create_dir_all(&bad_target)?;
    std::fs::create_dir_all(valid_legacy.join("etc"))?;
    std::fs::write(
        valid_legacy.join("etc/os-release"),
        "ID=aos\nAOS_PACKAGE_MODULE_LIBRARY=/nix/store/00000000000000000000000000000000-module-library\n",
    )?;

    let output = Command::new(env!("CARGO_BIN_EXE_apm"))
        .args(["list", "--system"])
        .env("AOS_TARGET_ROOT", &bad_target)
        .env("AOS_ROOT", &valid_legacy)
        .output()?;
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains(&bad_target.display().to_string()),
        "expected AOS_TARGET_ROOT to take precedence over AOS_ROOT: {stderr}"
    );
    Ok(())
}

#[test]
fn invalid_user_arguments_consistently_exit_with_status_2() -> Result<()> {
    let dir = tempdir()?;
    let missing_config = dir.path().join("missing-serve.toml");
    let missing_config_str = missing_config.to_string_lossy().into_owned();

    let cases: &[(&[&str], &str)] = &[
        // aos doc
        (&["doc", "package"], "requires a package name"),
        (&["doc", "package", "--search", "   "], "nonempty query"),
        (&["doc", "hub", "query"], "requires --hub"),
        (
            &[
                "doc",
                "hub",
                "query",
                "--hub",
                "https://example.test/extra",
                "--registry",
                "org/main",
            ],
            "HTTP(S) origin",
        ),
        (
            &[
                "doc",
                "hub",
                "query",
                "--hub",
                "https://example.test",
                "--registry",
                "../bad",
            ],
            "organization/registry",
        ),
        // aos vm
        (
            &["vm", "run", "disk.qcow2", "--disk-size-gib", "4"],
            "--disk-size-gib",
        ),
        (
            &["vm", "run", "disk.qcow2", "--memory-mib", "128"],
            "--memory-mib",
        ),
        (&["vm", "run", "disk.qcow2", "--cpus", "0"], "--cpus"),
        (
            &["vm", "run", "disk.qcow2", "--name", "../escape"],
            "VM name",
        ),
        (&["--json", "vm", "run", "disk.qcow2"], "--dry-run"),
        (&["vm", "stop", "../escape"], "VM name"),
        (&["vm", "rm", "../escape"], "VM name"),
        // aos gc
        (
            &["gc", "remote", "--remote", "http://127.0.0.1:5000"],
            "--token",
        ),
        (
            &[
                "gc",
                "remote",
                "--remote",
                "http://127.0.0.1:5000",
                "--token",
                "tok",
                "--max-size",
                "not-a-size",
            ],
            "--max-size",
        ),
        // aos container
        (&["container", "show", "bad/name"], "one component"),
        (
            &["container", "build", "aos", "--platform", "bogus"],
            "--platform",
        ),
        (
            &[
                "container",
                "build",
                "aos",
                "--remote",
                "http://127.0.0.1:5000",
                "--output",
                "out.oci",
            ],
            "--output is unavailable for remote builds",
        ),
        (
            &["container", "pull", "not-a-ref"],
            "invalid container reference",
        ),
        (
            &["container", "push", "aos", "not-a-ref"],
            "invalid container reference",
        ),
        // aos image
        (
            &["image", "list", "--registry", ""],
            "--registry must not be empty",
        ),
        (
            &[
                "image",
                "list",
                "--registry",
                "core",
                "--target",
                "bogus-target",
            ],
            "unsupported image --target",
        ),
        (
            &["image", "list", "--registry", "core", "--hub", "not-a-url"],
            "invalid Hub URL",
        ),
        (
            &["image", "download", "--registry", "core", "--output", "."],
            "--output must name a file",
        ),
        // aos cache
        (
            &["cache", "push", "--to", "ftp://example.test/cache", "bash"],
            "unsupported cache URL scheme",
        ),
        (
            &[
                "cache",
                "push",
                "--to",
                "file:///tmp/cache",
                "--jobs",
                "0",
                "bash",
            ],
            "--jobs must be greater than zero",
        ),
        (
            &[
                "cache",
                "push",
                "--to",
                "file:///tmp/cache",
                "--chunk-size",
                "0",
                "bash",
            ],
            "--chunk-size must be greater than zero",
        ),
        (
            &[
                "cache",
                "push",
                "--to",
                "file:///tmp/cache",
                "--compression",
                "lz4",
                "bash",
            ],
            "unsupported --compression",
        ),
        // aos prefetch
        (
            &["prefetch", "--jobs", "0"],
            "--jobs must be greater than zero",
        ),
        (&["prefetch", "-p", ""], "--package name must not be empty"),
        (&["prefetch", "-p", "bash", "--all"], "cannot be used with"),
        // aos token
        (
            &["token", "create", "-V", "default", "--permissions", "bogus"],
            "invalid permission",
        ),
        (
            &[
                "token",
                "create",
                "-V",
                "default",
                "--expires",
                "notaduration",
            ],
            "invalid duration for --expires",
        ),
        (
            &["token", "create", "-V", "default", "--expires", "0s"],
            "at least 1s",
        ),
        (
            &["token", "revoke", "--token-id", ""],
            "--token-id must not be empty",
        ),
        (
            &["token", "rotate", "--token-id", "  "],
            "--token-id must not be empty",
        ),
        // aos ability
        (
            &["ability", "evaluate", "input.json"],
            "--nix-store or AOS_NIX_STORE",
        ),
        (
            &[
                "ability",
                "removal-preview",
                "tx.json",
                "--effect",
                "abc",
                "--max-nodes",
                "0",
            ],
            "invalid removal traversal bounds",
        ),
        (
            &[
                "ability",
                "inspect",
                "doc.json",
                "--expected-digest",
                "not-a-digest",
            ],
            "invalid expected digest",
        ),
        (
            &[
                "ability",
                "artifact-consumption",
                "evidence.json",
                "--provider-content",
                "not-a-digest",
            ],
            "invalid --provider-content digest",
        ),
    ];

    for (args, expected_msg) in cases {
        let output = Command::new(env!("CARGO_BIN_EXE_aos"))
            .args(*args)
            .current_dir(dir.path())
            .env_clear()
            .env("HOME", dir.path())
            .output()
            .with_context(|| format!("running aos {}", args.join(" ")))?;

        assert_eq!(
            output.status.code(),
            Some(2),
            "expected exit code 2 for `aos {}`, got {:?}\nstderr: {}\nstdout: {}",
            args.join(" "),
            output.status.code(),
            String::from_utf8_lossy(&output.stderr),
            String::from_utf8_lossy(&output.stdout),
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let diagnostic = if args.contains(&"--json") {
            stdout.as_ref()
        } else {
            stderr.as_ref()
        };
        assert!(
            diagnostic.contains(expected_msg),
            "expected error output for `aos {}` to contain {expected_msg:?}, got stderr={stderr:?} stdout={stdout:?}",
            args.join(" "),
        );
    }

    // Explicit missing --config for `aos token` also exits 2.
    let missing_cfg_out = Command::new(env!("CARGO_BIN_EXE_aos"))
        .args(["token", "--config", &missing_config_str, "list"])
        .current_dir(dir.path())
        .env_clear()
        .env("HOME", dir.path())
        .output()?;
    assert_eq!(missing_cfg_out.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&missing_cfg_out.stderr).contains("server config file not found")
    );

    Ok(())
}

#[test]
fn json_stdout_stays_pure_json_even_with_verbose_tracing() -> Result<()> {
    let dir = tempdir()?;

    for verbosity in ["-v", "-vv", "-vvv"] {
        let output = Command::new(env!("CARGO_BIN_EXE_aos"))
            .args([
                "--json",
                verbosity,
                "--color",
                "never",
                "vm",
                "list",
                "--state-root",
                dir.path().to_str().context("tempdir path")?,
            ])
            .current_dir(dir.path())
            .env_clear()
            .env("HOME", dir.path())
            .output()
            .with_context(|| format!("running aos --json {verbosity} vm list"))?;

        assert!(
            output.status.success(),
            "aos --json {verbosity} vm list failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let parsed: serde_json::Value =
            serde_json::from_slice(&output.stdout).with_context(|| {
                format!(
                    "stdout was not pure JSON with {verbosity}: {}",
                    String::from_utf8_lossy(&output.stdout)
                )
            })?;
        assert_eq!(parsed, serde_json::json!([]));
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            !stderr.contains('\x1b'),
            "--color never must suppress ANSI escapes on stderr: {stderr:?}"
        );
    }

    // Also verify `aos --json -vv doc package --search missing` keeps stdout pure JSON.
    let doc_out = Command::new(env!("CARGO_BIN_EXE_aos"))
        .args([
            "--json", "-vv", "--color", "never", "doc", "package", "--search", "missing",
        ])
        .current_dir(dir.path())
        .env_clear()
        .env("HOME", dir.path())
        .env("RUST_LOG", "trace")
        .output()?;
    assert!(
        doc_out.status.success(),
        "aos --json -vv doc package failed: {}",
        String::from_utf8_lossy(&doc_out.stderr)
    );
    let parsed: serde_json::Value = serde_json::from_slice(&doc_out.stdout).with_context(|| {
        format!(
            "stdout was not pure JSON with RUST_LOG=trace: {}",
            String::from_utf8_lossy(&doc_out.stdout)
        )
    })?;
    assert!(parsed.is_object() || parsed.is_array());
    assert!(!String::from_utf8_lossy(&doc_out.stderr).contains('\x1b'));

    Ok(())
}
