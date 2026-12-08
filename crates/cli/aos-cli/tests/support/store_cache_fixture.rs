//! Shared Nix-store and static-cache fixture helpers for `aos-cli` integration tests.

#![allow(dead_code, clippy::expect_used, clippy::unwrap_used)]

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{Context, Result, bail};
use aos_nar::export::ExportTrailer;
use serde_json::Value;

use crate::cli_harness::{
    current_platform, find_shell, make_executable, nix_command_env, nix_store_command,
    nix_tool_path, output_text,
};
use crate::registry_fixture::fixture_platform_toml;

/// Store paths for an executable two-member closure (`fixture-tool` -> `fixture-helper`).
pub struct ExecutableFixture {
    pub tool_store_path: String,
    pub helper_store_path: String,
}

/// Returns the single `.narinfo` file under `dir`, failing if zero or more than one exist.
pub fn only_narinfo(dir: &Path) -> Result<PathBuf> {
    let narinfos = fs::read_dir(dir)?
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .filter(|path| path.extension().and_then(|ext| ext.to_str()) == Some("narinfo"))
        .collect::<Vec<_>>();
    if narinfos.len() != 1 {
        bail!(
            "expected one narinfo in {}, found {}",
            dir.display(),
            narinfos.len()
        );
    }
    Ok(narinfos[0].clone())
}

/// Returns the single regular file under `dir`, failing if zero or more than one exist.
pub fn only_file_in(dir: &Path) -> Result<PathBuf> {
    let files = fs::read_dir(dir)?
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .filter(|path| path.is_file())
        .collect::<Vec<_>>();
    if files.len() != 1 {
        bail!(
            "expected one file in {}, found {}",
            dir.display(),
            files.len()
        );
    }
    Ok(files[0].clone())
}

/// Asserts that `cache_dir` contains exactly `expected` `.narinfo` files and NAR files.
pub fn assert_cache_entry_count(cache_dir: &Path, expected: usize) -> Result<()> {
    let narinfos = fs::read_dir(cache_dir)?
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .filter(|path| path.extension().and_then(|ext| ext.to_str()) == Some("narinfo"))
        .count();
    let nars = fs::read_dir(cache_dir.join("nar"))?
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .filter(|path| path.is_file())
        .count();
    assert_eq!(
        narinfos,
        expected,
        "expected {expected} narinfo(s) in {}",
        cache_dir.display(),
    );
    assert_eq!(
        nars,
        expected,
        "expected {expected} NAR(s) in {}",
        cache_dir.join("nar").display(),
    );
    Ok(())
}

/// Adds a tiny fixed-output file to the local Nix store, returning `None` if unavailable.
pub fn tiny_store_path_fixture() -> Result<Option<String>> {
    let tmp = tempfile::Builder::new()
        .prefix("aos-cache-cli-fixture-")
        .tempfile()?;
    fs::write(tmp.path(), b"aos apr cache cli fixture\n")?;
    let output = nix_store_command()?
        .env_remove("LD_LIBRARY_PATH")
        .args(["--add-fixed", "sha256"])
        .arg(tmp.path())
        .output()
        .context("running nix-store --add-fixed")?;
    if !output.status.success() {
        eprintln!(
            "skipping apr cache CLI e2e: nix-store --add-fixed failed: {}",
            String::from_utf8_lossy(&output.stderr).trim(),
        );
        return Ok(None);
    }
    Ok(Some(
        String::from_utf8_lossy(&output.stdout).trim().to_string(),
    ))
}

/// Builds a package TOML for `fixture@1.0.0` pointing at `store_path`.
pub fn package_toml(store_path: &str) -> String {
    package_toml_with_name("fixture", "1.0.0", store_path)
}

/// Builds a single-version package TOML for `name@version` pointing at `store_path`.
pub fn package_toml_with_name(name: &str, version: &str, store_path: &str) -> String {
    package_toml_with_versions(name, &[(version, store_path)])
}

/// Builds a multi-version package TOML targeting `x86_64-linux` and the host platform.
pub fn package_toml_with_versions(name: &str, versions: &[(&str, &str)]) -> String {
    let platform = current_platform();
    let mut toml = format!(
        r#"[package]
name = "{name}"
description = "Static cache fixture"
license = "MIT"
maintainer = "registry@example.com"
"#,
    );
    for (version, store_path) in versions {
        toml.push_str(&format!(
            r#"
[[versions]]
version = "{version}"

{}
"#,
            fixture_platform_toml("x86_64-linux", store_path),
        ));
        if platform != "x86_64-linux" {
            toml.push('\n');
            toml.push_str(&fixture_platform_toml(&platform, store_path));
        }
    }
    toml
}

/// Creates a two-path executable Nix store closure (`fixture-tool` -> `fixture-helper`).
pub fn executable_store_path_fixture(
    root: &Path,
    aos_root: &Path,
    version: &str,
) -> Result<Option<ExecutableFixture>> {
    let shell = find_shell()?;

    let helper = root.join(format!("fixture-helper-{version}"));
    fs::create_dir_all(helper.join("bin"))?;
    fs::create_dir_all(helper.join("share/fixture-helper"))?;
    let payload = helper.join("share/fixture-helper/payload.bin");
    fs::write(&payload, deterministic_payload(1024 * 1024))?;
    let helper_script = helper.join("bin/fixture-helper");
    fs::write(
        &helper_script,
        format!(
            "#!{}\nif [ ! -s \"{}\" ]; then\n  printf '%s\\n' 'missing helper payload' >&2\n  exit 66\nfi\nprintf 'fixture-helper {version}\\n'\n",
            shell.display(),
            payload.display(),
        ),
    )?;
    make_executable(&helper_script)?;
    let Some(helper_store_path) = add_path_to_store(aos_root, &helper, "helper")? else {
        return Ok(None);
    };

    let source = root.join(format!("fixture-tool-{version}"));
    fs::create_dir_all(source.join("bin"))?;
    let script = source.join("bin/fixture-tool");
    fs::write(
        &script,
        format!(
            "#!{}\n\"{helper_store_path}/bin/fixture-helper\"\nprintf 'fixture-tool {version}\\n'\n",
            shell.display(),
        ),
    )?;
    make_executable(&script)?;

    let Some(tool_store_path) = add_path_to_store(aos_root, &source, "tool")? else {
        return Ok(None);
    };
    register_store_references(
        aos_root,
        &tool_store_path,
        std::slice::from_ref(&helper_store_path),
    )?;
    Ok(Some(ExecutableFixture {
        tool_store_path,
        helper_store_path,
    }))
}

/// Extracts the leading 32-character hash component from a Nix store path.
pub fn store_path_hash(store_path: &str) -> Result<String> {
    let basename = Path::new(store_path)
        .file_name()
        .and_then(|name| name.to_str())
        .with_context(|| format!("store path should have a valid basename: {store_path}"))?;
    let (hash, _) = basename
        .split_once('-')
        .with_context(|| format!("store path basename should include a hash prefix: {basename}"))?;
    Ok(hash.to_string())
}

fn deterministic_payload(len: usize) -> Vec<u8> {
    (0..len).map(|idx| b'a' + (idx % 26) as u8).collect()
}

/// Adds `source` into the store rooted at `aos_root`.
pub fn add_path_to_store(aos_root: &Path, source: &Path, label: &str) -> Result<Option<String>> {
    let output = nix_store_command()?
        .env_remove("LD_LIBRARY_PATH")
        .envs(nix_command_env(aos_root))
        .args(["--add"])
        .arg(source)
        .output()
        .with_context(|| format!("running nix-store --add for fixture {label}"))?;
    if !output.status.success() {
        eprintln!(
            "skipping apm install static-cache e2e: nix-store --add for fixture {label} failed: {}",
            String::from_utf8_lossy(&output.stderr).trim(),
        );
        return Ok(None);
    }
    Ok(Some(
        String::from_utf8_lossy(&output.stdout).trim().to_string(),
    ))
}

/// Re-imports `store_path` into `aos_root` with explicit `references` registered.
pub fn register_store_references(
    aos_root: &Path,
    store_path: &str,
    references: &[String],
) -> Result<()> {
    let dump = nix_store_command()?
        .env_remove("LD_LIBRARY_PATH")
        .envs(nix_command_env(aos_root))
        .args(["--dump", store_path])
        .output()
        .with_context(|| format!("running nix-store --dump {store_path}"))?;
    if !dump.status.success() {
        bail!(
            "nix-store --dump failed for {store_path}: {}",
            String::from_utf8_lossy(&dump.stderr).trim(),
        );
    }

    let deleted = nix_store_command()?
        .env_remove("LD_LIBRARY_PATH")
        .envs(nix_command_env(aos_root))
        .args(["--delete", store_path])
        .output()
        .with_context(|| format!("running nix-store --delete {store_path}"))?;
    if !deleted.status.success() {
        bail!(
            "nix-store --delete failed for {store_path}: {}",
            String::from_utf8_lossy(&deleted.stderr).trim(),
        );
    }

    let trailer = ExportTrailer::new(store_path, references.to_vec(), None);
    let mut child = nix_store_command()?
        .env_remove("LD_LIBRARY_PATH")
        .envs(nix_command_env(aos_root))
        .arg("--import")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("spawning nix-store --import")?;
    {
        let stdin = child.stdin.as_mut().context("nix-store --import stdin")?;
        trailer
            .write_import_stream(stdin, &dump.stdout)
            .context("writing referenced import stream")?;
        stdin.flush().context("flushing referenced import stream")?;
    }
    let imported = child
        .wait_with_output()
        .context("waiting for nix-store --import")?;
    if !imported.status.success() {
        bail!(
            "nix-store --import failed for {store_path}: {}",
            String::from_utf8_lossy(&imported.stderr).trim(),
        );
    }

    let refs = nix_store_command()?
        .env_remove("LD_LIBRARY_PATH")
        .envs(nix_command_env(aos_root))
        .args(["-q", "--references", store_path])
        .output()
        .with_context(|| format!("running nix-store -q --references {store_path}"))?;
    if !refs.status.success() {
        bail!(
            "nix-store -q --references failed for {store_path}: {}",
            String::from_utf8_lossy(&refs.stderr).trim(),
        );
    }
    let refs_stdout = String::from_utf8_lossy(&refs.stdout);
    for reference in references {
        assert!(
            refs_stdout.lines().any(|line| line.trim() == reference),
            "registered references for {store_path} should contain {reference}:\n{refs_stdout}",
        );
    }
    Ok(())
}

/// Runs an installed profile executable under `profile_root` and returns stdout.
pub fn run_profile_tool(profile_root: &Path, command: &str) -> Result<String> {
    let profile_bin = profile_bin_path(profile_root, command);
    assert!(
        profile_bin.exists(),
        "installed profile executable is missing at {}",
        profile_bin.display(),
    );
    let output = Command::new(&profile_bin)
        .output()
        .with_context(|| format!("executing {}", profile_bin.display()))?;
    if !output.status.success() {
        bail!(
            "installed fixture failed:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
    }
    Ok(String::from_utf8_lossy(&output.stdout).to_string())
}

/// Returns the user profile binary path for `command` under `profile_root`.
pub fn profile_bin_path(profile_root: &Path, command: &str) -> PathBuf {
    profile_root
        .join("per-user")
        .join(std::env::var("USER").unwrap_or_else(|_| String::from("unknown")))
        .join("current/bin")
        .join(command)
}

/// Executes `apr` with an isolated `HOME` and Nix store rooted at `aos_root`.
pub fn run_apr_with_aos_root(home: &Path, aos_root: &Path, args: &[&str]) -> Result<String> {
    let nix_tools = nix_tool_path()?;
    let mut command = Command::new(env!("CARGO_BIN_EXE_apr"));
    command
        .env("HOME", home)
        .envs(nix_command_env(aos_root))
        .env("USER", "registry-test")
        .env("LOGNAME", "registry-test")
        .env("GIT_AUTHOR_NAME", "Registry Test")
        .env("GIT_AUTHOR_EMAIL", "registry@example.com")
        .env("GIT_COMMITTER_NAME", "Registry Test")
        .env("GIT_COMMITTER_EMAIL", "registry@example.com")
        .env("PATH", &nix_tools.path)
        .args(args);
    let output = command
        .output()
        .with_context(|| format!("running apr {}", args.join(" ")))?;
    if !output.status.success() {
        bail!(
            "apr {} failed:\nstdout:\n{}\nstderr:\n{}",
            args.join(" "),
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
    }
    Ok(output_text(&output))
}

/// Executes `apm` with isolated `HOME`, `aos_root`, and `profile_root`, parsing JSON stdout.
pub fn run_aos_package_json_with_env(
    home: &Path,
    aos_root: &Path,
    profile_root: &Path,
    args: &[&str],
    action: &str,
) -> Result<Value> {
    let nix_tools = nix_tool_path()?;
    let output = Command::new(env!("CARGO_BIN_EXE_apm"))
        .env("HOME", home)
        .envs(nix_command_env(aos_root))
        .env("AOS_PROFILE_ROOT", profile_root)
        .env("PATH", &nix_tools.path)
        .args(args)
        .output()
        .with_context(|| format!("running apm {action}"))?;
    if !output.status.success() {
        bail!(
            "apm {action} failed:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
    }
    assert!(
        String::from_utf8_lossy(&output.stderr).is_empty(),
        "JSON apm {action} should keep stderr clean:\n{}",
        String::from_utf8_lossy(&output.stderr),
    );
    serde_json::from_slice(&output.stdout)
        .with_context(|| format!("parsing apm {action} JSON from stdout"))
}
