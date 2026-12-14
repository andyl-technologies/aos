//! Static cache generation and dry-run CLI tests for `apr cache generate`.

use std::fs;
use std::process::Command;

use anyhow::{Context, Result, bail};

use crate::cli_harness::{nix_tool_path, nix_toolchain_available};
use crate::registry_fixture::registry_dir;
use crate::store_cache_fixture::{
    only_file_in, only_narinfo, package_toml, tiny_store_path_fixture,
};

#[test]
fn apr_cache_generate_cli_uploads_static_cache() -> Result<()> {
    if !nix_toolchain_available("apr cache CLI e2e") {
        return Ok(());
    }
    let Some(store_path) = tiny_store_path_fixture()? else {
        eprintln!("skipping apr cache CLI e2e: nix-store could not add the fixture");
        return Ok(());
    };

    let tmp = tempfile::TempDir::new()?;
    let home = tmp.path().join("home");
    let registry_name = "cli-cache";
    let registry_dir = home
        .join(".local")
        .join("share")
        .join("apm")
        .join("registries")
        .join(registry_name);
    let config_dir = home.join(".config").join("apm").join("registries.d");
    let output_dir = tmp.path().join("cache-output");
    let upload_dir = tmp.path().join("cache-upload");

    fs::create_dir_all(registry_dir.join("packages/f"))?;
    fs::create_dir_all(&config_dir)?;
    fs::write(
        config_dir.join(format!("{registry_name}.toml")),
        format!(
            r#"[registry]
name = "{registry_name}"
url = "file://{}"
"#,
            registry_dir.display(),
        ),
    )?;
    fs::write(
        registry_dir.join("registry.toml"),
        format!(
            r#"[registry]
name = "{registry_name}"
"#,
        ),
    )?;
    fs::write(
        registry_dir.join("packages/f/fixture.toml"),
        package_toml(&store_path),
    )?;

    let nix_tools = nix_tool_path()?;
    let output = Command::new(env!("CARGO_BIN_EXE_apr"))
        .env("HOME", &home)
        .env("PATH", &nix_tools.path)
        .args(["cache", "generate", "--registry", registry_name])
        .arg("--output")
        .arg(&output_dir)
        .arg("--upload-url")
        .arg(format!("file://{}", upload_dir.display()))
        .args(["--priority", "37"])
        .args([
            "--token",
            "token",
            "--view",
            "ops",
            "--http-user",
            "cache-user",
            "--http-password",
            "cache-pass",
            "--header",
            "X-Test: yes",
            "--s3-region",
            "us-west-2",
            "--s3-profile",
            "prod",
            "--s3-endpoint",
            "https://minio.example",
            "--ssh-key",
            "/tmp/aos-test-key",
            "--ssh-password",
            "ssh-pass",
            "--ssh-ask-pass",
        ])
        .output()
        .context("running apr cache generate")?;
    if !output.status.success() {
        bail!(
            "apr cache generate failed:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
    }

    let cache_info = "StoreDir: /nix/store\nWantMassQuery: 1\nPriority: 37\n";
    assert_eq!(
        fs::read_to_string(output_dir.join("nix-cache-info"))?,
        cache_info,
    );
    assert_eq!(
        fs::read_to_string(upload_dir.join("nix-cache-info"))?,
        cache_info,
    );

    let narinfo_path = only_narinfo(&output_dir)?;
    let uploaded_narinfo_path = upload_dir.join(narinfo_path.file_name().unwrap());
    assert_eq!(
        fs::read_to_string(&uploaded_narinfo_path)?,
        fs::read_to_string(&narinfo_path)?,
    );

    let nar_path = only_file_in(&output_dir.join("nar"))?;
    let uploaded_nar_path = upload_dir.join("nar").join(nar_path.file_name().unwrap());
    assert_eq!(fs::read(&uploaded_nar_path)?, fs::read(&nar_path)?);

    Ok(())
}

#[test]
fn apr_cache_generate_dry_run_does_not_write() -> Result<()> {
    let tmp = tempfile::TempDir::new()?;
    let home = tmp.path().join("home");
    let registry_name = "cli-cache-dry-run";
    let registry_dir = registry_dir(&home, registry_name);
    let config_dir = home.join(".config/apm/registries.d");
    let output_dir = tmp.path().join("cache-output");
    let registry_toml = format!(
        r#"[registry]
name = "{registry_name}"

[caches]
endpoint = "https://cache.example/"
"#,
    );

    fs::create_dir_all(&registry_dir)?;
    fs::create_dir_all(&config_dir)?;
    fs::write(registry_dir.join("registry.toml"), &registry_toml)?;
    fs::write(
        config_dir.join(format!("{registry_name}.toml")),
        format!(
            r#"[registry]
name = "{registry_name}"
url = "file://{}"
"#,
            registry_dir.display(),
        ),
    )?;

    let output = Command::new(env!("CARGO_BIN_EXE_apr"))
        .env("HOME", &home)
        .args([
            "--dry-run",
            "cache",
            "generate",
            "--registry",
            registry_name,
        ])
        .arg("--output")
        .arg(&output_dir)
        .args(["--cache-url", "https://cache.example"])
        .output()
        .context("running apr cache generate --dry-run")?;
    if !output.status.success() {
        bail!(
            "apr cache generate --dry-run failed:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
    }

    assert!(!output_dir.exists());
    assert_eq!(
        fs::read_to_string(registry_dir.join("registry.toml"))?,
        registry_toml,
    );
    Ok(())
}
