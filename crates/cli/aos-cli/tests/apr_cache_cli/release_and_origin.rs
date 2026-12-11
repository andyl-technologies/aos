//! End-to-end `apr release` store-path publication, atomicity, remote-skip, and `apr origin upload` tests.

use std::fs;

use anyhow::{Context, Result};
use aos_nar::cache::{NarCompression, StaticNarInfoInput, nar_url, render_static_narinfo};
use sha2::{Digest as _, Sha256};

use crate::cli_harness::{
    StaticHttpServer, configure_fixture_git_identity, git_stdout, nix_toolchain_available,
    prepare_aos_root,
};
use crate::registry_fixture::{extract_public_key, registry_dir};
use crate::store_cache_fixture::{
    assert_cache_entry_count, executable_store_path_fixture, package_toml_with_name,
    package_toml_with_versions, run_aos_package_json_with_env, run_apr_with_aos_root,
    run_profile_tool, store_path_hash,
};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn apr_release_store_path_publishes_signed_cache_channel_and_installs() -> Result<()> {
    if !nix_toolchain_available("apr release --store-path signed cache/channel e2e") {
        return Ok(());
    }

    let tmp = tempfile::TempDir::new()?;
    let producer_aos_root = tmp.path().join("producer-aos-root");
    let consumer_aos_root = tmp.path().join("consumer-aos-root");
    prepare_aos_root(&producer_aos_root)?;
    prepare_aos_root(&consumer_aos_root)?;
    let Some(fixture) = executable_store_path_fixture(tmp.path(), &producer_aos_root, "1.0.0")?
    else {
        eprintln!("skipping apr release --store-path e2e: nix-store could not add release fixture");
        return Ok(());
    };

    let maintainer_home = tmp.path().join("maintainer-home");
    let consumer_home = tmp.path().join("consumer-home");
    let profile_root = tmp.path().join("profiles");
    let registry_name = "release-store-path-cache";

    let key_output = run_apr_with_aos_root(
        &maintainer_home,
        &producer_aos_root,
        &["keys", "generate", "release", "--registry", registry_name],
    )?;
    let trust_key = extract_public_key(&key_output)?;
    let key_path = maintainer_home.join(format!(".config/apm/keys/{registry_name}-release.key"));
    run_apr_with_aos_root(
        &maintainer_home,
        &producer_aos_root,
        &[
            "create",
            registry_name,
            "--trust-key",
            &trust_key,
            "--key",
            key_path.to_str().context("release key path utf-8")?,
        ],
    )?;
    let registry_dir = registry_dir(&maintainer_home, registry_name);
    let config_dir = maintainer_home.join(".config/apm/registries.d");
    fs::create_dir_all(&config_dir)?;
    fs::write(
        config_dir.join(format!("{registry_name}.toml")),
        format!(
            "[registry]\nname = \"{registry_name}\"\nurl = \"file://{}\"\n\n[registry.signing_keys]\ninitial = \"{}\"\n",
            registry_dir.display(),
            key_path.display(),
        ),
    )?;

    let upload_dir = tmp.path().join("release-origin-upload");
    let cache_server = StaticHttpServer::spawn(upload_dir.clone()).await?;
    let upload_url = format!("file://{}", upload_dir.display());
    let release = run_apr_with_aos_root(
        &maintainer_home,
        &producer_aos_root,
        &[
            "release",
            "1.0.0",
            "--registry",
            registry_name,
            "--store-path",
            &fixture.tool_store_path,
            "--name",
            "fixture-tool",
            "--description",
            "Release store-path fixture",
            "--license",
            "MIT",
            "--maintainer",
            "registry@example.com",
            "--key-id",
            "initial",
            "--cache-url",
            &cache_server.base_url(),
            "--cache-priority",
            "41",
            "--channel",
            "stable",
            "--init-channel",
            "--upload-url",
            &upload_url,
        ],
    )?;
    assert!(
        release.contains("Committed: publish fixture-tool 1.0.0"),
        "{release}",
    );
    assert!(
        release.contains("Updated registry.toml [caches]"),
        "{release}",
    );
    assert!(
        release.contains("Generated static cache: 3 narinfos, 3 NARs"),
        "{release}",
    );
    assert!(
        release.contains("Initialized channel 'stable'"),
        "{release}",
    );
    assert!(
        release.contains("Released release-store-path-cache 1.0.0"),
        "{release}",
    );
    assert_cache_entry_count(&upload_dir, 3)?;

    let package_toml = fs::read_to_string(registry_dir.join("packages/f/fixture-tool.toml"))?;
    assert!(
        package_toml.contains(&format!("store_path = \"{}\"", fixture.tool_store_path)),
        "{package_toml}",
    );
    // Dependency edges live in the `store/` realisation graph, not
    // the package TOML (which now records only store_path/closure_size). The
    // published tool record must list the helper as a runtime dependency, and
    // the helper must have its own realisation record.
    let tool_hash = store_path_hash(&fixture.tool_store_path)?;
    let helper_hash = store_path_hash(&fixture.helper_store_path)?;
    let store_dir = registry_dir.join("store");
    let tool_record = fs::read_to_string(store_dir.join(&tool_hash[..2]).join(&tool_hash))
        .with_context(|| format!("reading published store/ record for tool {tool_hash}"))?;
    assert!(
        tool_record.contains(&format!("ia:sha256:{helper_hash}")),
        "published store/ record for the tool should record helper reference {helper_hash}:\n{tool_record}",
    );
    assert!(
        store_dir
            .join(&helper_hash[..2])
            .join(&helper_hash)
            .exists(),
        "published store/ graph should include a realisation record for the helper {helper_hash}",
    );
    assert!(
        fs::read_to_string(registry_dir.join("registry.toml"))?
            .contains(&format!("endpoint = \"{}\"", cache_server.base_url())),
        "release should commit the static cache pointer",
    );
    assert!(
        upload_dir.join("channels/stable/00").exists(),
        "uploaded signed channel is missing a partition in {}",
        upload_dir.display(),
    );

    let origin_server = StaticHttpServer::spawn(upload_dir.clone()).await?;
    let added = run_aos_package_json_with_env(
        &consumer_home,
        &consumer_aos_root,
        &profile_root,
        &[
            "--json",
            "registry",
            "add",
            &origin_server.base_url(),
            "--trust-key",
            &trust_key,
            "--name",
            registry_name,
            "--channel",
            "stable",
        ],
        "verified release-store-path registry add",
    )?;
    assert_eq!(added["action"], "registry_add");
    assert_eq!(added["registry"], registry_name);
    assert_eq!(added["synced"], true, "{added}");
    assert_eq!(added["packages"], 1, "{added}");
    assert_eq!(added["signing_required"], true, "{added}");
    assert_eq!(added["trusted_key_pinned"], true, "{added}");

    let installed = run_aos_package_json_with_env(
        &consumer_home,
        &consumer_aos_root,
        &profile_root,
        &[
            "--json",
            "--yes",
            "install",
            "fixture-tool",
            "--registry",
            registry_name,
        ],
        "install release-store-path fixture",
    )?;
    assert_eq!(installed["action"], "install");
    assert_eq!(installed["status"], "installed", "{installed}");
    assert_eq!(installed["downloads"]["downloaded"], 3, "{installed}");
    assert_eq!(installed["downloads"]["imported"], 3, "{installed}");
    assert_eq!(
        run_profile_tool(&profile_root, "fixture-tool")?,
        "fixture-helper 1.0.0\nfixture-tool 1.0.0\n"
    );

    let verified = run_aos_package_json_with_env(
        &consumer_home,
        &consumer_aos_root,
        &profile_root,
        &["--json", "verify", "fixture-tool"],
        "verify release-store-path fixture",
    )?;
    assert_eq!(verified["package"], "fixture-tool");
    assert_eq!(verified["registry"], registry_name);
    assert_eq!(verified["version"], "1.0.0");
    assert_eq!(verified["verified"], true, "{verified}");

    Ok(())
}

/// All-or-nothing: a release whose cache upload fails must leave neither an
/// advertised cache-stack change nor a release tag behind.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn apr_release_aborts_without_pointer_or_tag_when_upload_fails() -> Result<()> {
    if !nix_toolchain_available("apr release all-or-nothing e2e") {
        return Ok(());
    }

    let tmp = tempfile::TempDir::new()?;
    let producer_aos_root = tmp.path().join("producer-aos-root");
    prepare_aos_root(&producer_aos_root)?;
    let Some(fixture) = executable_store_path_fixture(tmp.path(), &producer_aos_root, "1.0.0")?
    else {
        eprintln!("skipping apr release all-or-nothing e2e: nix-store could not add fixture");
        return Ok(());
    };

    let maintainer_home = tmp.path().join("maintainer-home");
    let registry_name = "release-all-or-nothing";
    let key_output = run_apr_with_aos_root(
        &maintainer_home,
        &producer_aos_root,
        &["keys", "generate", "release", "--registry", registry_name],
    )?;
    let trust_key = extract_public_key(&key_output)?;
    let key_path = maintainer_home.join(format!(".config/apm/keys/{registry_name}-release.key"));
    run_apr_with_aos_root(
        &maintainer_home,
        &producer_aos_root,
        &[
            "create",
            registry_name,
            "--trust-key",
            &trust_key,
            "--key",
            key_path.to_str().context("release key path utf-8")?,
        ],
    )?;

    // Poison the destination: a regular file where the backend expects a
    // directory, so the cache-bytes upload fails after generation succeeds.
    let poisoned = tmp.path().join("poisoned-origin");
    fs::write(&poisoned, b"not a directory")?;
    let upload_url = format!("file://{}", poisoned.display());

    let release = run_apr_with_aos_root(
        &maintainer_home,
        &producer_aos_root,
        &[
            "release",
            "1.0.0",
            "--registry",
            registry_name,
            "--store-path",
            &fixture.tool_store_path,
            "--name",
            "fixture-tool",
            "--key",
            key_path.to_str().context("release key path utf-8")?,
            "--cache-url",
            "http://127.0.0.1:9/cache",
            "--upload-url",
            &upload_url,
        ],
    );
    let message = format!(
        "{:#}",
        release.expect_err("release must fail when the cache upload fails")
    );
    assert!(
        message.contains("poisoned-origin"),
        "release failure should surface the failing destination:\n{message}",
    );

    let registry_dir = registry_dir(&maintainer_home, registry_name);
    let registry_toml = fs::read_to_string(registry_dir.join("registry.toml"))?;
    assert!(
        !registry_toml.contains("[caches]"),
        "a failed release must not advertise a cache pointer:\n{registry_toml}",
    );
    let tags = git_stdout(&registry_dir, &["tag", "--list"], "listing release tags")?;
    assert!(
        !tags.lines().any(|tag| tag.trim() == "1.0.0"),
        "a failed release must not leave a 1.0.0 tag behind, found:\n{tags}",
    );

    Ok(())
}

/// A second release whose closure is already present on the destination skips
/// it entirely — no narinfo or NAR is regenerated (§7.4 root early-out).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn apr_release_skips_already_published_closure() -> Result<()> {
    if !nix_toolchain_available("apr release remote-skip e2e") {
        return Ok(());
    }

    let tmp = tempfile::TempDir::new()?;
    let producer_aos_root = tmp.path().join("producer-aos-root");
    prepare_aos_root(&producer_aos_root)?;
    let Some(fixture) = executable_store_path_fixture(tmp.path(), &producer_aos_root, "1.0.0")?
    else {
        eprintln!("skipping apr release remote-skip e2e: nix-store could not add fixture");
        return Ok(());
    };

    let maintainer_home = tmp.path().join("maintainer-home");
    let registry_name = "release-remote-skip";
    let key_output = run_apr_with_aos_root(
        &maintainer_home,
        &producer_aos_root,
        &["keys", "generate", "release", "--registry", registry_name],
    )?;
    let trust_key = extract_public_key(&key_output)?;
    let key_path = maintainer_home.join(format!(".config/apm/keys/{registry_name}-release.key"));
    run_apr_with_aos_root(
        &maintainer_home,
        &producer_aos_root,
        &[
            "create",
            registry_name,
            "--trust-key",
            &trust_key,
            "--key",
            key_path.to_str().context("release key path utf-8")?,
        ],
    )?;
    let registry_dir = registry_dir(&maintainer_home, registry_name);
    configure_fixture_git_identity(&registry_dir)?;
    fs::create_dir_all(registry_dir.join("packages/f"))?;
    fs::write(
        registry_dir.join("packages/f/fixture-tool.toml"),
        package_toml_with_name("fixture-tool", "1.0.0", &fixture.tool_store_path),
    )?;
    git_stdout(
        &registry_dir,
        &["add", "packages/f/fixture-tool.toml"],
        "staging fixture package",
    )?;
    git_stdout(
        &registry_dir,
        &["commit", "-m", "publish fixture package"],
        "committing fixture package",
    )?;

    let upload_dir = tmp.path().join("origin-upload");
    let release_args = |version: &str| -> Vec<String> {
        vec![
            "release".to_string(),
            version.to_string(),
            "--registry".to_string(),
            registry_name.to_string(),
            "--key".to_string(),
            key_path.to_string_lossy().into_owned(),
            "--cache-url".to_string(),
            "http://127.0.0.1:9/cache".to_string(),
            "--upload-url".to_string(),
            format!("file://{}", upload_dir.display()),
        ]
    };

    // First release publishes the whole closure (tool + helper).
    let first = run_apr_with_aos_root(
        &maintainer_home,
        &producer_aos_root,
        &release_args("1.0.0")
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>(),
    )?;
    assert!(
        first.contains("Generated static cache: 2 narinfos, 2 NARs"),
        "first release should generate the full closure:\n{first}",
    );
    assert_cache_entry_count(&upload_dir, 2)?;

    // Re-point a new version at the same store path, then release it: the root
    // narinfo is already present, so the whole subtree is skipped.
    fs::write(
        registry_dir.join("packages/f/fixture-tool.toml"),
        package_toml_with_versions(
            "fixture-tool",
            &[
                ("1.0.0", fixture.tool_store_path.as_str()),
                ("2.0.0", fixture.tool_store_path.as_str()),
            ],
        ),
    )?;
    git_stdout(
        &registry_dir,
        &["add", "packages/f/fixture-tool.toml"],
        "staging second version",
    )?;
    git_stdout(
        &registry_dir,
        &["commit", "-m", "publish second version"],
        "committing second version",
    )?;
    let second = run_apr_with_aos_root(
        &maintainer_home,
        &producer_aos_root,
        &release_args("2.0.0")
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>(),
    )?;
    assert!(
        second.contains("Generated static cache: 0 narinfos, 0 NARs"),
        "second release of an already-published closure should regenerate nothing:\n{second}",
    );
    assert!(
        second.contains("remote-skipped"),
        "second release should report a remote skip:\n{second}",
    );

    Ok(())
}

/// `apr origin upload --cache-dir` uploads BOTH the static cache bytes and the
/// git origin surface to the destination. This locks in the dedup that routes
/// the cache through `upload_static_cache_to_all` (no longer bundled through
/// the origin uploader). Pure file I/O — no Nix toolchain is exercised.
#[test]
fn apr_origin_upload_uploads_cache_and_git_origin() -> Result<()> {
    if !nix_toolchain_available("apr origin upload --cache-dir e2e") {
        return Ok(());
    }

    let tmp = tempfile::TempDir::new()?;
    let producer_aos_root = tmp.path().join("producer-aos-root");
    prepare_aos_root(&producer_aos_root)?;
    let maintainer_home = tmp.path().join("maintainer-home");
    let registry_name = "origin-upload-dedup";
    run_apr_with_aos_root(
        &maintainer_home,
        &producer_aos_root,
        &["create", registry_name],
    )?;

    // Fabricate one valid content-addressed cache entry. Origin upload parses
    // staged narinfos so it cannot publish dangling or non-canonical NAR URLs.
    let cache_dir = tmp.path().join("cache");
    fs::create_dir_all(cache_dir.join("nar"))?;
    fs::write(
        cache_dir.join("nix-cache-info"),
        "StoreDir: /nix/store\nWantMassQuery: 1\nPriority: 40\n",
    )?;
    let nar = b"zstd-nar-bytes";
    let store_path = "/nix/store/abc123-x";
    let file_hash = format!("sha256:{:x}", Sha256::digest(nar));
    let payload_url = nar_url(store_path, &file_hash, NarCompression::Zstd)?;
    let narinfo = render_static_narinfo(
        &StaticNarInfoInput {
            store_path,
            nar_hash: "sha256:def456",
            nar_size: nar.len() as u64,
            references: &[],
            deriver: None,
            signatures: &[],
            file_hash: &file_hash,
            file_size: nar.len() as u64,
            compression: NarCompression::Zstd,
        },
        "/nix/store",
        None,
    )?;
    fs::write(cache_dir.join("abc123.narinfo"), narinfo)?;
    fs::write(cache_dir.join(&payload_url), nar)?;

    let dest = tmp.path().join("origin-dest");
    run_apr_with_aos_root(
        &maintainer_home,
        &producer_aos_root,
        &[
            "origin",
            "upload",
            "--registry",
            registry_name,
            "--cache-dir",
            cache_dir.to_str().context("cache dir utf-8")?,
            "--upload-url",
            &format!("file://{}", dest.display()),
        ],
    )?;

    // Cache surface landed.
    assert!(
        dest.join("nix-cache-info").is_file(),
        "missing nix-cache-info"
    );
    assert!(dest.join("abc123.narinfo").is_file(), "missing narinfo");
    assert!(dest.join(&payload_url).is_file(), "missing NAR under nar/",);
    // Git origin surface landed in the same upload.
    assert!(dest.join("HEAD").is_file(), "missing git HEAD");
    assert!(dest.join("info/refs").is_file(), "missing git info/refs");
    assert!(dest.join("objects").is_dir(), "missing git objects/");

    Ok(())
}
