//! End-to-end coverage for `apr keys generate`.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use aos_registry_client::registry::keys;
use aos_registry_client::security::parse_signing_key;

#[path = "support/cli_harness.rs"]
mod cli_harness;
#[path = "support/git_ssh.rs"]
mod git_ssh;
#[path = "support/registry_fixture.rs"]
mod registry_fixture;

use cli_harness::{output_text, run_apr, run_apr_err};
use registry_fixture::{
    extract_public_key, init_sha256_registry, write_ed25519_keypair as write_keypair,
    write_registry_config,
};

#[test]
fn apr_keys_generate_creates_key_material_and_config() -> Result<()> {
    let tmp = tempfile::TempDir::new()?;
    let home = tmp.path().join("home");
    fs::create_dir_all(&home)?;

    // Generation works without a registry clone or config; it only warns
    // about the missing registries.d entry.
    let output = run_apr(&home, &["keys", "generate", "alice", "--registry", "core"])?;
    let trust_key = extract_public_key(&output)?;
    let (registry, algorithm, _pubkey) = parse_signing_key(&trust_key)?;
    assert_eq!(registry, "core");
    assert_eq!(algorithm, "Ed25519");
    assert!(output.contains("[registry.signing_keys]"), "{output}");

    let key_path = home.join(".config/apm/keys/core-alice.key");
    let pem = fs::read_to_string(&key_path)?;
    assert!(pem.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----"));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let file_mode = fs::metadata(&key_path)?.permissions().mode() & 0o777;
        assert_eq!(file_mode, 0o600, "private key file mode");
        let dir_mode = fs::metadata(key_path.parent().context("key dir")?)?
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700, "key directory mode");
    }

    // Refuses to overwrite the existing private key file.
    let overwrite = run_apr_err(&home, &["keys", "generate", "alice", "--registry", "core"])?;
    assert!(output_text(&overwrite).contains("refusing to overwrite"));

    // With a registries.d config present, the key path is recorded in
    // [registry.signing_keys] so --key-id resolves.
    write_registry_config(&home, "core")?;
    run_apr(&home, &["keys", "generate", "bob", "--registry", "core"])?;
    let config = fs::read_to_string(home.join(".config/apm/registries.d/core.toml"))?;
    assert!(config.contains("[registry.signing_keys]"), "{config}");
    assert!(config.contains("\"bob\""), "{config}");
    assert!(config.contains("core-bob.key"), "{config}");
    // User-edited fields survive the rewrite.
    assert!(config.contains("url = \"file:///dev/null\""), "{config}");

    // The generated key actually signs: create a registry anchored on it.
    let generated_path = home.join(".config/apm/keys/core2-carol.key");
    let gen_out = run_apr(&home, &["keys", "generate", "carol", "--registry", "core2"])?;
    let carol_key = extract_public_key(&gen_out)?;
    run_apr(
        &home,
        &[
            "create",
            "core2",
            "--trust-key",
            &carol_key,
            "--key",
            generated_path.to_str().context("key path utf-8")?,
        ],
    )?;
    let registry_dir = home.join(".local/share/apm/registries/core2");
    assert!(git_ssh::verify_commit_signature(
        &registry_dir,
        "HEAD",
        &[carol_key],
    )?);

    Ok(())
}

#[test]
fn apr_keys_generate_add_appends_to_roster_with_signed_commit() -> Result<()> {
    let tmp = tempfile::TempDir::new()?;
    let home = tmp.path().join("home");
    let initial = write_keypair(&home, "core", [41_u8; 32], "initial")?;
    let Some(registry_dir) = init_registry(&home, "core", Some(&initial))? else {
        eprintln!("skipping apr keys generate e2e: git cannot initialize a sha256 repository");
        return Ok(());
    };

    run_apr(
        &home,
        &[
            "keys",
            "generate",
            "second",
            "--add",
            "--key",
            initial.1.to_str().context("key path utf-8")?,
            "--registry",
            "core",
        ],
    )?;
    let roster = keys::load_keys_toml(&registry_dir)?.context("keys.toml exists")?;
    assert_eq!(
        roster
            .active
            .iter()
            .map(|entry| entry.id.as_str())
            .collect::<Vec<_>>(),
        vec!["initial", "second"],
    );
    // The enrolling commit is signed by the existing maintainer key.
    assert!(git_ssh::verify_commit_signature(
        &registry_dir,
        "HEAD",
        &[initial.0.clone()],
    )?);

    Ok(())
}

#[test]
fn apr_keys_generate_add_on_empty_roster_directs_to_create() -> Result<()> {
    let tmp = tempfile::TempDir::new()?;
    let home = tmp.path().join("home");
    let Some(_registry_dir) = init_registry(&home, "empty", None)? else {
        eprintln!("skipping apr keys generate e2e: git cannot initialize a sha256 repository");
        return Ok(());
    };

    let err = run_apr_err(
        &home,
        &["keys", "generate", "first", "--add", "--registry", "empty"],
    )?;
    let text = output_text(&err);
    assert!(text.contains("empty trust roster"), "{text}");
    assert!(text.contains("--trust-key"), "{text}");
    // The keypair itself was still generated before the roster error.
    assert!(home.join(".config/apm/keys/empty-first.key").exists());

    Ok(())
}

fn init_registry(
    home: &Path,
    name: &str,
    initial: Option<&(String, PathBuf)>,
) -> Result<Option<PathBuf>> {
    init_sha256_registry(
        home,
        name,
        initial.map(|(trust_key, _)| trust_key.as_str()),
        git_ssh::apply_git_ssh_program_env,
    )
}
