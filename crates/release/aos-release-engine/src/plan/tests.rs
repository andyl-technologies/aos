//! Unit tests for release planning source identity, branch policy, and output safety.

use std::fs;
use std::path::Path;
use std::process::Output;

use anyhow::Result;
use aos_release_format::digest::Sha256Digest;
use aos_release_format::plan::PlanningSource;

use super::git::{
    derive_source_identity, git_with_global, require_lower_hex_oid,
    resolve_branch_prefix_with_global, validate_source_branch,
};
use super::require_planned_source;
use crate::write_new_file;

#[test]
fn oid_parser_requires_native_lowercase_git_oid() {
    assert!(require_lower_hex_oid(&"a".repeat(40), "sha1", "test").is_ok());
    assert!(require_lower_hex_oid(&"a".repeat(64), "sha256", "test").is_ok());
    assert!(require_lower_hex_oid(&"A".repeat(40), "sha1", "test").is_err());
    assert!(require_lower_hex_oid(&"a".repeat(64), "sha1", "test").is_err());
}

#[test]
fn branch_policy_keys_hotfix_heads_on_an_override() {
    assert!(matches!(
        validate_source_branch(false, "master", "origin/master", None),
        Ok(false)
    ));
    assert!(matches!(
        validate_source_branch(
            true,
            "alice/hotfix-2026-9-1",
            "origin/master",
            Some("alice")
        ),
        Ok(true)
    ));
    assert!(matches!(
        validate_source_branch(
            true,
            "alice/hotfix-2026-9-1",
            "origin/master",
            Some("alice/")
        ),
        Ok(true)
    ));
    assert!(
        validate_source_branch(
            false,
            "alice/hotfix-2026-9-1",
            "origin/master",
            Some("alice/")
        )
        .is_err()
    );
    // Non-matching prefix, non-hotfix topic, bare hotfix-, missing prefix, and invalid prefix fail closed.
    assert!(
        validate_source_branch(true, "bob/hotfix-2026-9-1", "origin/master", Some("alice/"))
            .is_err()
    );
    assert!(validate_source_branch(true, "alice/topic", "origin/master", Some("alice/")).is_err());
    assert!(
        validate_source_branch(true, "alice/hotfix-", "origin/master", Some("alice/")).is_err()
    );
    assert!(validate_source_branch(true, "alice/hotfix-1", "origin/master", None).is_err());
    assert!(validate_source_branch(true, "alice/hotfix-1", "origin/master", Some("/bad")).is_err());
    assert!(validate_source_branch(false, "master", "main", Some("alice/")).is_err());
}

fn git_isolated(root: &Path, arguments: &[&str]) -> Result<Output> {
    git_with_global(root, arguments, Some(Path::new("/dev/null")))
}

#[test]
fn branch_prefix_resolves_explicit_config_then_git_config_fallbacks() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let root = directory.path();
    let no_global = Some(Path::new("/dev/null"));
    assert!(
        git_isolated(
            root,
            &["init", "--initial-branch=master", "--object-format=sha1"]
        )?
        .status
        .success()
    );

    // No explicit setting and no git config resolves to None.
    assert_eq!(
        resolve_branch_prefix_with_global(root, None, None, None, no_global)?,
        None
    );

    // Explicit precedence: CLI > env > config.
    assert_eq!(
        resolve_branch_prefix_with_global(root, Some("cli"), Some("env"), Some("cfg"), no_global)?,
        Some("cli/".to_owned())
    );
    assert_eq!(
        resolve_branch_prefix_with_global(root, None, Some("env/"), Some("cfg"), no_global)?,
        Some("env/".to_owned())
    );
    assert_eq!(
        resolve_branch_prefix_with_global(root, None, None, Some("cfg"), no_global)?,
        Some("cfg/".to_owned())
    );
    // Invalid explicit prefix fails closed rather than falling through.
    assert!(
        resolve_branch_prefix_with_global(root, Some("/invalid"), None, Some("cfg"), no_global)
            .is_err()
    );

    // Git config fallbacks in order: aos.branchPrefix > spice.branchCreate.prefix > github.user.
    assert!(
        git_isolated(root, &["config", "--local", "github.user", "ghuser"])?
            .status
            .success()
    );
    assert_eq!(
        resolve_branch_prefix_with_global(root, None, None, None, no_global)?,
        Some("ghuser/".to_owned())
    );

    assert!(
        git_isolated(
            root,
            &["config", "--local", "spice.branchCreate.prefix", "spice/"]
        )?
        .status
        .success()
    );
    assert_eq!(
        resolve_branch_prefix_with_global(root, None, None, None, no_global)?,
        Some("spice/".to_owned())
    );

    assert!(
        git_isolated(root, &["config", "--local", "aos.branchPrefix", "aosuser"])?
            .status
            .success()
    );
    assert_eq!(
        resolve_branch_prefix_with_global(root, None, None, None, no_global)?,
        Some("aosuser/".to_owned())
    );
    Ok(())
}

#[test]
fn source_identity_accepts_sha1_git_and_rejects_dirty_state() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let initialized = git_isolated(
        directory.path(),
        &["init", "--initial-branch=master", "--object-format=sha1"],
    )?;
    assert!(initialized.status.success());
    fs::write(directory.path().join("source.txt"), b"source-v1")?;
    assert!(
        git_isolated(directory.path(), &["add", "source.txt"])?
            .status
            .success()
    );
    assert!(
        git_isolated(
            directory.path(),
            &[
                "-c",
                "user.name=AOS Test",
                "-c",
                "user.email=aos-test@example.invalid",
                "commit",
                "-m",
                "fixture",
            ],
        )?
        .status
        .success()
    );

    let authorization_digest = Sha256Digest::of_bytes("authorization");
    let source = PlanningSource {
        protected_branch: "master".to_owned(),
        source_tag: "release/test-v1".to_owned(),
        contributor_authorization_digest: authorization_digest,
    };
    let identity =
        derive_source_identity(directory.path(), false, &source, authorization_digest, None)?;
    assert_eq!(identity.commit.len(), 40);
    require_planned_source(directory.path(), &identity)?;

    let mut wrong_commit = identity.clone();
    wrong_commit.commit = "0".repeat(40);
    assert!(require_planned_source(directory.path(), &wrong_commit).is_err());

    let mut wrong_tree = identity.clone();
    wrong_tree.tree_digest = Sha256Digest::of_bytes("different source");
    assert!(require_planned_source(directory.path(), &wrong_tree).is_err());

    fs::write(directory.path().join("source.txt"), b"source-v2")?;
    assert!(require_planned_source(directory.path(), &identity).is_err());
    assert!(
        derive_source_identity(directory.path(), false, &source, authorization_digest, None)
            .is_err()
    );
    Ok(())
}

#[test]
fn source_tag_may_already_name_the_planned_commit_but_no_other() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let root = directory.path();
    assert!(
        git_isolated(
            root,
            &["init", "--initial-branch=master", "--object-format=sha1"]
        )?
        .status
        .success()
    );
    let commit = |message: &str| -> Result<()> {
        fs::write(root.join("source.txt"), message.as_bytes())?;
        assert!(git_isolated(root, &["add", "source.txt"])?.status.success());
        assert!(
            git_isolated(
                root,
                &[
                    "-c",
                    "user.name=AOS Test",
                    "-c",
                    "user.email=aos-test@example.invalid",
                    "commit",
                    "-m",
                    message,
                ],
            )?
            .status
            .success()
        );
        Ok(())
    };

    commit("first")?;
    let authorization_digest = Sha256Digest::of_bytes("authorization");
    let source = PlanningSource {
        protected_branch: "master".to_owned(),
        source_tag: "release/2026.10.0-dev.20261001.1".to_owned(),
        contributor_authorization_digest: authorization_digest,
    };

    // Planning the same version twice from the same commit, as a main and
    // a testing edge release do, sees the first plan's tag and accepts it.
    let first = derive_source_identity(root, false, &source, authorization_digest, None)?;
    // A lightweight tag is enough here; the operator's signing config must
    // not reach into the fixture repository.
    let tagged = git_isolated(
        root,
        &[
            "-c",
            "tag.gpgSign=false",
            "tag",
            &source.source_tag,
            &first.commit,
        ],
    )?;
    assert!(
        tagged.status.success(),
        "{}",
        String::from_utf8_lossy(&tagged.stderr)
    );
    let second = derive_source_identity(root, false, &source, authorization_digest, None)?;
    assert_eq!(second.commit, first.commit);

    // Once the protected branch moves, the tag names a different commit
    // and the version can no longer be planned.
    commit("second")?;
    let error = derive_source_identity(root, false, &source, authorization_digest, None)
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("already names a different commit"),
        "{error}"
    );
    Ok(())
}

#[test]
fn plan_output_never_replaces_an_existing_file() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let output = directory.path().join("plan.json");
    write_new_file(&output, b"first")?;
    assert!(write_new_file(&output, b"second").is_err());
    assert_eq!(std::fs::read(output)?, b"first");
    Ok(())
}

#[test]
fn parallel_platform_derivation_eval_preserves_canonical_order_and_runs_concurrently() -> Result<()>
{
    use std::sync::Barrier;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use aos_release_format::inventory::{DERIVATION_INVENTORY_V1, DerivationInventoryV1};
    use aos_release_format::platform::Platform;

    let barrier = Barrier::new(Platform::ALL.len());
    let active = AtomicUsize::new(0);
    let peak = AtomicUsize::new(0);

    let evaluated = super::evaluate_platform_derivations(&Platform::ALL, 4, |platform| {
        let now_active = active.fetch_add(1, Ordering::SeqCst) + 1;
        peak.fetch_max(now_active, Ordering::SeqCst);
        barrier.wait();

        // Delay earlier platforms so later platforms complete first, proving
        // the output order stays pinned to Platform::ALL regardless of timing.
        let delay_ms = match platform {
            Platform::X86_64Linux => 30,
            Platform::Aarch64Linux => 20,
            Platform::X86_64Darwin => 10,
            Platform::Aarch64Darwin => 0,
        };
        if delay_ms > 0 {
            std::thread::sleep(Duration::from_millis(delay_ms));
        }

        active.fetch_sub(1, Ordering::SeqCst);
        Ok(DerivationInventoryV1 {
            schema_version: DERIVATION_INVENTORY_V1.to_owned(),
            platform,
            packages: Vec::new(),
        })
    })?;

    assert_eq!(peak.load(Ordering::SeqCst), Platform::ALL.len());
    let observed_platforms: Vec<Platform> = evaluated.iter().map(|inv| inv.platform).collect();
    assert_eq!(observed_platforms, Platform::ALL.to_vec());
    Ok(())
}

#[test]
fn parallel_platform_derivation_eval_fails_closed_on_wrong_target_or_error() {
    use aos_release_format::inventory::{DERIVATION_INVENTORY_V1, DerivationInventoryV1};
    use aos_release_format::platform::Platform;

    // Wrong target platform must fail closed.
    let mismatch = super::evaluate_platform_derivations(&Platform::ALL, 4, |_platform| {
        Ok(DerivationInventoryV1 {
            schema_version: DERIVATION_INVENTORY_V1.to_owned(),
            platform: Platform::X86_64Linux,
            packages: Vec::new(),
        })
    });
    assert!(
        mismatch
            .expect_err("wrong target platform must fail")
            .to_string()
            .contains("wrong target")
    );

    // Deterministic earliest-index error propagation when multiple platforms fail.
    let failed = super::evaluate_platform_derivations(&Platform::ALL, 4, |platform| {
        if platform == Platform::Aarch64Linux {
            std::thread::sleep(std::time::Duration::from_millis(20));
            anyhow::bail!("aarch64-linux eval failed");
        }
        if platform == Platform::Aarch64Darwin {
            anyhow::bail!("aarch64-darwin eval failed");
        }
        Ok(DerivationInventoryV1 {
            schema_version: DERIVATION_INVENTORY_V1.to_owned(),
            platform,
            packages: Vec::new(),
        })
    });
    assert!(
        failed
            .expect_err("failing platform must fail closed")
            .to_string()
            .contains("aarch64-linux eval failed")
    );
}
