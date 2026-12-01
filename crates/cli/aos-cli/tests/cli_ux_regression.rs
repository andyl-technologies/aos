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
