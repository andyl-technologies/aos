//! Unit tests for atomic registry release transactions.

use std::fs;

use anyhow::{Context as _, anyhow};
use aos_oci_types::CONTAINER_RELEASE_SIDECAR_PATH;
use aos_registry_format::release::RegistryReleaseEntry;
use async_trait::async_trait;
use git2::{IndexAddOption, Repository, Signature};

use super::*;

struct FailsAfterFirstEntry {
    calls: usize,
}

struct WritesPackageEntry;

#[derive(Default)]
struct MockRegistrySigner {
    requests: Vec<RegistryGitSigningRequest>,
}

#[async_trait]
impl RegistryEntryAuthor for FailsAfterFirstEntry {
    async fn author_entry(
        &mut self,
        isolated_registry: &Path,
        _entry: &RegistryReleaseEntry,
    ) -> Result<()> {
        self.calls += 1;
        fs::write(isolated_registry.join("partial"), b"not publishable")?;
        if self.calls == 2 {
            return Err(anyhow!("injected author failure"));
        }
        Ok(())
    }
}

#[async_trait]
impl RegistryEntryAuthor for WritesPackageEntry {
    async fn author_entry(
        &mut self,
        isolated_registry: &Path,
        entry: &RegistryReleaseEntry,
    ) -> Result<()> {
        let directory = isolated_registry.join("packages").join(&entry.name[..1]);
        fs::create_dir_all(&directory)?;
        let path = directory.join(format!("{}.toml", entry.name));
        if entry.output != "out" {
            let existing = fs::read_to_string(&path)?;
            let content = crate::registry_ops::record_named_output(
                &existing,
                &entry.name,
                &entry.version,
                &entry.platform,
                &entry.output,
                &entry.store_path,
            )?;
            fs::write(path, content)?;
            return Ok(());
        }
        let content = format!(
            "[package]\nname = \"{}\"\ndescription = \"test package\"\nlicense = \"MIT\"\nmaintainer = \"AOS test\"\n\n[[versions]]\nversion = \"{}\"\n\n[versions.platforms.{}]\nstore_path = \"{}\"\nclosure_size = 1\nsource_drv = \"\"\nsource_nar_hash = \"\"\n",
            entry.name, entry.version, entry.platform, entry.store_path
        );
        fs::write(path, content)?;
        Ok(())
    }
}

#[async_trait]
impl RegistryObjectSigner for MockRegistrySigner {
    async fn sign_git_object(
        &mut self,
        request: RegistryGitSigningRequest,
    ) -> Result<RegistryGitSignature> {
        let response = RegistryGitSignature {
            kind: request.kind,
            payload_digest: request.payload_digest.clone(),
            key_id: "registry-test-key".to_string(),
            provider_operation_id: format!("mock-operation-{}", self.requests.len() + 1),
            armored_signature:
                "-----BEGIN SSH SIGNATURE-----\ndGVzdA==\n-----END SSH SIGNATURE-----\n"
                    .to_string(),
        };
        self.requests.push(request);
        Ok(response)
    }
}

fn transaction(base_commit: String) -> RegistryReleaseTransaction {
    let entry = |id: &str, name: &str| RegistryReleaseEntry {
        id: id.to_string(),
        name: name.to_string(),
        version: "1.0.0".to_string(),
        platform: "x86_64-linux".to_string(),
        output: "out".to_string(),
        store_path: format!("/nix/store/00000000000000000000000000000000-{name}-1.0.0"),
    };
    let empty_digest = format!("sha256:{}", "0".repeat(64));
    RegistryReleaseTransaction {
        schema: TRANSACTION_SCHEMA.to_string(),
        registry: "andyl/main".to_string(),
        base_commit,
        release: "2026.1.0".to_string(),
        plan_digest: empty_digest.clone(),
        entries: vec![
            entry("alpha@x86_64-linux", "alpha"),
            entry("beta@x86_64-linux", "beta"),
        ],
        expected: RegistrySurfaceDigests {
            catalog: empty_digest.clone(),
            store_graph: empty_digest.clone(),
            policy: empty_digest,
        },
        support: None,
        container: None,
        predecessor_commit: None,
    }
}

fn named_output_transaction(base_commit: String) -> RegistryReleaseTransaction {
    let empty_digest = format!("sha256:{}", "0".repeat(64));
    RegistryReleaseTransaction {
        schema: TRANSACTION_SCHEMA.to_string(),
        registry: "andyl/main".to_string(),
        base_commit,
        release: "2026.1.0".to_string(),
        plan_digest: empty_digest.clone(),
        entries: vec![
            RegistryReleaseEntry {
                id: "alpha-0-out@x86_64-linux".to_string(),
                name: "alpha".to_string(),
                version: "1.0.0".to_string(),
                platform: "x86_64-linux".to_string(),
                output: "out".to_string(),
                store_path: "/nix/store/00000000000000000000000000000000-alpha-1.0.0"
                    .to_string(),
            },
            RegistryReleaseEntry {
                id: "alpha-1-debug@x86_64-linux".to_string(),
                name: "alpha".to_string(),
                version: "1.0.0".to_string(),
                platform: "x86_64-linux".to_string(),
                output: "debug".to_string(),
                store_path: "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-alpha-debug"
                    .to_string(),
            },
        ],
        expected: RegistrySurfaceDigests {
            catalog: empty_digest.clone(),
            store_graph: empty_digest.clone(),
            policy: empty_digest,
        },
        support: None,
        container: None,
        predecessor_commit: None,
    }
}

fn initialize_registry(path: &Path) -> Result<String> {
    let mut options = git2::RepositoryInitOptions::new();
    options
        .object_format(git2::ObjectFormat::Sha256)
        .initial_head("master");
    let repository = Repository::init_opts(path, &options)?;

    // The committed manifest carries the local authoring name; only the
    // release transaction uses the canonical `SCOPE/NAME` identity.
    fs::write(path.join("registry.toml"), b"[registry]\nname = \"main\"\n")?;
    assert_eq!(crate::registry_ops::local_registry_name(path)?, "main");

    let mut index = repository.index()?;
    index.add_all(["registry.toml"], IndexAddOption::DEFAULT, None)?;
    index.write()?;
    let tree_id = index.write_tree()?;
    let tree = repository.find_tree(tree_id)?;
    let signature = Signature::now("AOS test", "test@example.invalid")?;
    let commit = repository.commit(
        Some("HEAD"),
        &signature,
        &signature,
        "initial registry",
        &tree,
        &[],
    )?;
    Ok(commit.to_string())
}

#[tokio::test]
async fn partial_failure_never_touches_source_or_exposes_output() -> Result<()> {
    let temporary = tempfile::tempdir()?;
    let source = temporary.path().join("source");
    fs::create_dir(&source)?;
    let base = initialize_registry(&source)?;
    let output = temporary.path().join("prepared");
    let mut author = FailsAfterFirstEntry { calls: 0 };

    let error = transaction(base.clone())
        .prepare(&source, &output, &mut author)
        .await
        .expect_err("second entry must fail");

    assert!(format!("{error:#}").contains("injected author failure"));
    assert_eq!(author.calls, 2);
    assert!(!source.join("partial").exists());
    assert!(!output.exists());
    require_head(&source, &base)?;
    require_clean(&Repository::open(&source)?)?;
    Ok(())
}

#[tokio::test]
async fn support_tables_are_applied_before_the_policy_surface_is_digested() -> Result<()> {
    let temporary = tempfile::tempdir()?;
    let source = temporary.path().join("source");
    fs::create_dir(&source)?;
    let base = initialize_registry(&source)?;
    let mut transaction = transaction(base.clone());
    let support = super::super::support::SupportSectionWrite {
        train: "2026.1".to_string(),
        entry: aos_registry_format::support::SupportTrain {
            kind: aos_registry_format::support::SupportKind::Lts,
            supported_until: Some("2028-01-31".to_string()),
        },
        default: Some(aos_registry_format::support::SupportDefault::default()),
    };
    transaction.support = Some(support.clone());

    // An operator computes the expected digests over the intended result,
    // which includes the support tables the release owns.
    let expected_clone = temporary.path().join("expected");
    Repository::clone(
        source.to_str().context("test path encoding")?,
        &expected_clone,
    )?;
    let mut expected_author = WritesPackageEntry;
    for entry in &transaction.entries {
        expected_author.author_entry(&expected_clone, entry).await?;
    }
    super::super::support::apply_support_section(&expected_clone, &support)?;
    transaction.expected = registry_surface_digests(&expected_clone)?;
    fs::remove_dir_all(&expected_clone)?;

    let output = temporary.path().join("prepared");
    transaction
        .prepare(&source, &output, &mut WritesPackageEntry)
        .await?;
    let config: aos_registry_format::manifest::RegistryRootConfig =
        toml::from_str(&fs::read_to_string(output.join("registry.toml"))?)?;
    let policy = config
        .support
        .context("prepared tree carries the support policy")?;
    assert_eq!(
        policy.kind((2026, 1)),
        aos_registry_format::support::SupportKind::Lts
    );

    // A transaction whose digests omit the tables fails closed.
    let stale = temporary.path().join("stale");
    let mut without = transaction.clone();
    without.support = None;
    let error = without
        .prepare(&source, &stale, &mut WritesPackageEntry)
        .await
        .expect_err("policy digest must include the support tables");
    assert!(format!("{error:#}").contains("surface digests do not match"));
    Ok(())
}

#[tokio::test]
async fn complete_transaction_exposes_one_valid_isolated_tree() -> Result<()> {
    let temporary = tempfile::tempdir()?;
    let source = temporary.path().join("source");
    fs::create_dir(&source)?;
    let base = initialize_registry(&source)?;
    let mut transaction = transaction(base.clone());

    let expected_clone = temporary.path().join("expected");
    Repository::clone(
        source.to_str().context("test path encoding")?,
        &expected_clone,
    )?;
    let mut expected_author = WritesPackageEntry;
    for entry in &transaction.entries {
        expected_author.author_entry(&expected_clone, entry).await?;
    }
    transaction.expected = registry_surface_digests(&expected_clone)?;
    fs::remove_dir_all(&expected_clone)?;

    let output = temporary.path().join("prepared");
    let report = transaction
        .prepare(&source, &output, &mut WritesPackageEntry)
        .await?;

    assert_eq!(report.entry_count, 2);
    assert_eq!(report.directory, output);
    assert_eq!(report.surfaces, transaction.expected);
    require_head(&report.directory, &base)?;
    require_worktree_changes(&report.directory)?;
    validate_materialized_entries(&report.directory, &transaction.entries)?;
    require_clean(&Repository::open(&source)?)?;
    Ok(())
}

#[tokio::test]
async fn complete_release_preparation_retains_named_outputs() -> Result<()> {
    let temporary = tempfile::tempdir()?;
    let source = temporary.path().join("source");
    fs::create_dir(&source)?;
    let base = initialize_registry(&source)?;
    let mut transaction = named_output_transaction(base.clone());

    let expected_clone = temporary.path().join("expected");
    Repository::clone(
        source.to_str().context("test path encoding")?,
        &expected_clone,
    )?;
    let mut expected_author = WritesPackageEntry;
    for entry in &transaction.entries {
        expected_author.author_entry(&expected_clone, entry).await?;
    }
    transaction.expected = registry_surface_digests(&expected_clone)?;
    fs::remove_dir_all(&expected_clone)?;

    let output = temporary.path().join("prepared");
    let report = transaction
        .prepare(&source, &output, &mut WritesPackageEntry)
        .await?;

    assert_eq!(report.entry_count, 2);
    assert_eq!(report.directory, output);
    assert_eq!(report.surfaces, transaction.expected);
    require_head(&report.directory, &base)?;
    require_worktree_changes(&report.directory)?;
    validate_materialized_entries(&report.directory, &transaction.entries)?;
    require_clean(&Repository::open(&source)?)?;
    Ok(())
}

#[tokio::test]
async fn intent_emits_transaction_for_the_exact_retained_tree() -> Result<()> {
    let temporary = tempfile::tempdir()?;
    let source = temporary.path().join("source");
    fs::create_dir(&source)?;
    let base = initialize_registry(&source)?;
    let intent = transaction(base.clone()).intent();
    let output = temporary.path().join("prepared");

    let (review, prepared) = intent
        .prepare(&source, &output, &mut WritesPackageEntry)
        .await?;

    assert_eq!(review.expected, prepared.surfaces);
    assert_eq!(review.entries, intent.entries);
    assert_eq!(review.base_commit, base);
    assert_eq!(review.verify_prepared(&output)?, prepared);

    fs::write(output.join("packages/tampered"), b"changed after review")?;
    let error = review
        .verify_prepared(&output)
        .expect_err("post-review bytes must be rejected");
    assert!(format!("{error:#}").contains("differ from the reviewed transaction"));
    Ok(())
}

#[tokio::test]
async fn container_sidecar_is_bound_into_the_reviewed_catalog_surface() -> Result<()> {
    let temporary = tempfile::tempdir()?;
    let source = temporary.path().join("source");
    fs::create_dir(&source)?;
    let base = initialize_registry(&source)?;
    let mut transaction = transaction(base);
    let sidecar = br#"{"schemaVersion":1}"#;

    let expected_clone = temporary.path().join("expected");
    Repository::clone(
        source.to_str().context("test path encoding")?,
        &expected_clone,
    )?;
    let mut expected_author = WritesPackageEntry;
    for entry in &transaction.entries {
        expected_author.author_entry(&expected_clone, entry).await?;
    }
    let without_sidecar = registry_surface_digests(&expected_clone)?.catalog;
    set_container_release(&expected_clone, Some(sidecar))?;
    transaction.expected = registry_surface_digests(&expected_clone)?;
    assert_ne!(transaction.expected.catalog, without_sidecar);
    fs::remove_dir_all(&expected_clone)?;

    let output = temporary.path().join("prepared");
    transaction
        .prepare_with_container_release(
            &source,
            &output,
            &mut WritesPackageEntry,
            Some(sidecar),
        )
        .await?;

    assert_eq!(
        fs::read(output.join(CONTAINER_RELEASE_SIDECAR_PATH))?,
        sidecar
    );
    Ok(())
}

#[test]
fn release_without_container_removes_the_fixed_prior_sidecar() -> Result<()> {
    let temporary = tempfile::tempdir()?;
    let path = temporary.path().join(CONTAINER_RELEASE_SIDECAR_PATH);
    fs::create_dir_all(path.parent().context("sidecar parent")?)?;
    fs::write(&path, b"prior release")?;

    set_container_release(temporary.path(), None)?;

    assert!(!path.exists());
    Ok(())
}

#[cfg(unix)]
#[test]
fn release_without_container_refuses_a_symlinked_parent() -> Result<()> {
    let temporary = tempfile::tempdir()?;
    let outside = tempfile::tempdir()?;
    let outside_sidecar = outside.path().join("v1/index.json");
    fs::create_dir_all(outside_sidecar.parent().context("outside parent")?)?;
    fs::write(&outside_sidecar, b"outside release")?;
    std::os::unix::fs::symlink(outside.path(), temporary.path().join("containers"))?;

    assert!(set_container_release(temporary.path(), None).is_err());
    assert_eq!(fs::read(outside_sidecar)?, b"outside release");
    Ok(())
}

#[tokio::test]
async fn finalization_creates_one_commit_and_one_tag_without_upload_or_channel() -> Result<()> {
    let temporary = tempfile::tempdir()?;
    let source = temporary.path().join("source");
    fs::create_dir(&source)?;
    let base = initialize_registry(&source)?;
    let mut transaction = transaction(base.clone());

    let expected_clone = temporary.path().join("expected");
    Repository::clone(
        source.to_str().context("test path encoding")?,
        &expected_clone,
    )?;
    let mut expected_author = WritesPackageEntry;
    for entry in &transaction.entries {
        expected_author.author_entry(&expected_clone, entry).await?;
    }
    transaction.expected = registry_surface_digests(&expected_clone)?;
    fs::remove_dir_all(&expected_clone)?;

    let output = temporary.path().join("prepared");
    let prepared = transaction
        .prepare(&source, &output, &mut WritesPackageEntry)
        .await?;
    let identity = RegistryCommitIdentity {
        name: "AOS release test".to_string(),
        email: "release@example.invalid".to_string(),
        unix_seconds: 1_700_000_000,
        offset_minutes: 0,
    };
    let mut signer = MockRegistrySigner::default();

    let finalized = prepared.finalize(&identity, &mut signer).await?;

    assert_eq!(signer.requests.len(), 2);
    assert_eq!(signer.requests[0].kind, RegistryGitObjectKind::Commit);
    assert_eq!(signer.requests[1].kind, RegistryGitObjectKind::Tag);
    let repository = Repository::open(&output)?;
    let head = repository.head()?.peel_to_commit()?;
    assert_eq!(head.id().to_string(), finalized.commit);
    assert_eq!(head.parent_count(), 1);
    assert_eq!(head.parent_id(0)?.to_string(), base);
    let tag = repository
        .find_reference("refs/tags/2026.1.0")?
        .peel(git2::ObjectType::Tag)?;
    assert_eq!(tag.id().to_string(), finalized.tag_object);
    let pack_name = finalized
        .full_pack
        .as_deref()
        .context("shared finalizer omitted the minor release anchor pack")?;
    let pack_root = repository
        .path()
        .join("releases")
        .join(super::super::objectstore::release_object_dir(
            &semver::Version::parse(&finalized.release)?,
        ))
        .join("pack");
    assert!(pack_root.join(pack_name).is_file());
    assert!(pack_root.join(pack_name).with_extension("idx").is_file());
    assert!(
        finalized
            .static_surface
            .iter()
            .any(|file| file.path.starts_with("releases/") && file.path.ends_with(pack_name))
    );
    assert!(repository.find_reference("refs/heads/stable").is_err());
    Ok(())
}

#[test]
fn duplicate_coordinates_fail_before_authoring() {
    let mut transaction = transaction("0".repeat(64));
    transaction.entries[1].name = transaction.entries[0].name.clone();
    transaction.entries[1].id = "different-id".to_string();

    let error = transaction.validate().expect_err("duplicate coordinate");
    assert!(format!("{error:#}").contains("duplicate registry release output"));
}

#[test]
fn supplemental_outputs_require_one_primary_output() {
    let mut transaction = transaction("0".repeat(64));
    transaction.entries[0].output = "dev".to_string();

    let error = transaction.validate().expect_err("missing out output");
    assert!(format!("{error:#}").contains("has no out output"));
}

#[test]
fn archived_entries_without_output_name_mean_out() {
    let entry: RegistryReleaseEntry = serde_json::from_value(serde_json::json!({
        "id": "package/example/x86_64-linux/out",
        "name": "example",
        "version": "1.0.0",
        "platform": "x86_64-linux",
        "store_path": "/nix/store/00000000000000000000000000000000-example-1.0.0"
    }))
    .expect("decode archived release entry");

    assert_eq!(entry.output, "out");
}

#[tokio::test]
async fn materialized_named_outputs_are_bound_to_the_exact_path() -> Result<()> {
    let temporary = tempfile::tempdir()?;
    let source = temporary.path().join("source");
    fs::create_dir(&source)?;
    let base = initialize_registry(&source)?;
    let mut transaction = transaction(base.clone());
    transaction.entries = vec![
        RegistryReleaseEntry {
            id: "package/alpha/x86_64-linux/dev".to_string(),
            name: "alpha".to_string(),
            version: "1.0.0".to_string(),
            platform: "x86_64-linux".to_string(),
            output: "dev".to_string(),
            store_path: "/nix/store/11111111111111111111111111111111-alpha-1.0.0-dev"
                .to_string(),
        },
        RegistryReleaseEntry {
            id: "package/alpha/x86_64-linux/out".to_string(),
            name: "alpha".to_string(),
            version: "1.0.0".to_string(),
            platform: "x86_64-linux".to_string(),
            output: "out".to_string(),
            store_path: "/nix/store/00000000000000000000000000000000-alpha-1.0.0".to_string(),
        },
    ];

    let expected_clone = temporary.path().join("expected");
    Repository::clone(
        source.to_str().context("test path encoding")?,
        &expected_clone,
    )?;
    let mut expected_author = WritesPackageEntry;
    let mut authoring_order = transaction.entries.clone();
    authoring_order.sort_by(|left, right| {
        (left.output != "out", left.output.as_str())
            .cmp(&(right.output != "out", right.output.as_str()))
    });
    for entry in &authoring_order {
        expected_author.author_entry(&expected_clone, entry).await?;
    }
    transaction.expected = registry_surface_digests(&expected_clone)?;
    fs::remove_dir_all(&expected_clone)?;

    let output = temporary.path().join("prepared");
    transaction
        .prepare(&source, &output, &mut WritesPackageEntry)
        .await?;
    verify_release_entries(&output, &transaction.entries)?;

    let package_path = output.join("packages/a/alpha.toml");
    let content = fs::read_to_string(&package_path)?.replace(
        &transaction.entries[0].store_path,
        "/nix/store/22222222222222222222222222222222-alpha-1.0.0-dev",
    );
    fs::write(package_path, content)?;
    let error = verify_release_entries(&output, &transaction.entries)
        .expect_err("mismatched named output path");
    assert!(format!("{error:#}").contains("missing exact entry"));
    Ok(())
}
