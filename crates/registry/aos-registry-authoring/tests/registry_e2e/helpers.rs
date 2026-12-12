//! Shared fixtures, release/pack publishing helpers, and Git assertions for registry E2E tests.

use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result};
use aos_oci_types::{
    Annotations, CONTAINER_RELEASE_SCHEMA_VERSION, ContainerNixProvenance, ContainerOciRelease,
    ContainerReferrers, ContainerRelease, ContainerReleaseIdentity, Descriptor, MediaType,
    NixDefinitionIdentity, NixOutputIdentity, Platform, Sha256Digest, to_canonical_json,
};
use aos_registry_authoring::registry::objectstore;
use aos_registry_authoring::registry_ops::ContainerReleaseAttachment;

use crate::common::RegistryFixture;

const MIN_STOCK_GIT_VERSION: (u32, u32, u32) = (2, 42, 0);

pub(crate) fn container_release_attachment(version: &str) -> Result<ContainerReleaseAttachment> {
    fn descriptor(media_type: MediaType, label: &str) -> Descriptor {
        Descriptor {
            media_type,
            digest: Sha256Digest::digest(label.as_bytes()),
            size: u64::try_from(label.len()).expect("fixture size"),
            urls: Vec::new(),
            annotations: Annotations::new(),
            data: None,
            artifact_type: None,
            platform: None,
        }
    }

    fn evidence_descriptor(artifact_type: MediaType, label: &str) -> Descriptor {
        Descriptor {
            artifact_type: Some(artifact_type),
            ..descriptor(MediaType::OciImageManifest, label)
        }
    }

    let mut manifest = descriptor(MediaType::OciImageManifest, "manifest");
    manifest.platform = Some(Platform::linux_amd64());
    let release = ContainerRelease {
        schema_version: CONTAINER_RELEASE_SCHEMA_VERSION,
        media_type: MediaType::AosContainerRelease,
        identity: ContainerReleaseIdentity {
            release: version.to_string(),
            package: "aos".to_string(),
            package_version: "0.1.0".to_string(),
            image: "aos".to_string(),
        },
        oci: ContainerOciRelease {
            index: descriptor(MediaType::OciImageIndex, "index"),
            platform_manifests: vec![manifest],
        },
        nix: ContainerNixProvenance {
            definition: NixDefinitionIdentity {
                attribute: "containerImages.aos".to_string(),
                derivation_path: "/nix/store/0123456789abcdfghijklmnpqrsvwxyz-aos-container.drv"
                    .to_string(),
            },
            output: NixOutputIdentity {
                name: "out".to_string(),
                store_path: "/nix/store/0123456789abcdfghijklmnpqrsvwxyz-aos-container".to_string(),
            },
            closure: evidence_descriptor(MediaType::AosNixClosure, "closure"),
        },
        evidence: ContainerReferrers {
            deployment: None,
            abilities: Some(evidence_descriptor(
                MediaType::AosContainerStaticAbilities,
                "abilities",
            )),
            sbom: evidence_descriptor(MediaType::SpdxJson, "sbom"),
            source: evidence_descriptor(MediaType::AosSourceClosure, "source"),
            license: evidence_descriptor(MediaType::AosLicenseReport, "license"),
            provenance: evidence_descriptor(MediaType::InTotoJson, "provenance"),
            signature: evidence_descriptor(MediaType::DsseEnvelope, "signature"),
        },
    };
    let canonical_bytes = to_canonical_json(&release)?;
    Ok(ContainerReleaseAttachment {
        release,
        canonical_bytes,
    })
}

pub(crate) fn publish_release(
    fixture: &RegistryFixture,
    version: &str,
    channel: &str,
) -> Result<(String, String, Vec<u8>)> {
    let store_path = fixture.write_package("hello", version)?;
    fixture.write_closure(&store_path)?;
    fixture.commit_all(&format!("release {version}"))?;
    let commit = commit_tuf_release_metadata(fixture, version)?;
    fixture.signed_tag(version, "HEAD")?;
    let channel_tag = fixture.signed_channel_tag_bytes(channel, version)?;
    fixture.set_branch(channel, "HEAD")?;
    fixture.publish_bare_origin()?;
    Ok((store_path, commit, channel_tag))
}

pub(crate) fn commit_tuf_release_metadata(
    fixture: &RegistryFixture,
    version: &str,
) -> Result<String> {
    let changed = aos_registry_authoring::registry::tuf::write_release_metadata_worktree(
        fixture.source_path(),
        fixture.name(),
        &v(version),
        &[aos_registry_authoring::registry::tuf::MetadataSigningKey {
            key_id: "initial".into(),
            key_path: fixture.private_key_path().to_path_buf(),
            key: fixture.trusted_key().to_string(),
            role_key: true,
        }],
    )?;
    assert!(changed, "TUF metadata should change for release {version}");
    fixture.commit_all(&format!("TUF metadata {version}"))
}

pub(crate) async fn publish_full_pack(fixture: &RegistryFixture, version: &str) -> Result<String> {
    let version_semver = semver::Version::parse(version)?;
    let tmp = tempfile::TempDir::new()?;
    let pack_path = aos_registry_authoring::registry::pack::full_pack(
        fixture.source_path(),
        version,
        tmp.path(),
    )
    .await?;
    let pack_name = pack_path
        .file_name()
        .and_then(|name| name.to_str())
        .expect("pack filename is UTF-8")
        .to_string();
    let objects_dir = fixture
        .origin_path()
        .join("releases")
        .join(objectstore::release_object_dir(&version_semver));
    let pack_dir = objects_dir.join("pack");
    let info_dir = objects_dir.join("info");
    fs::create_dir_all(&pack_dir)?;
    fs::create_dir_all(&info_dir)?;
    fs::copy(&pack_path, pack_dir.join(&pack_name))?;
    let idx_path = pack_path.with_extension("idx");
    if idx_path.exists() {
        fs::copy(
            &idx_path,
            pack_dir.join(pack_name.trim_end_matches(".pack").to_string() + ".idx"),
        )?;
    }
    fs::write(info_dir.join("packs"), format!("P {pack_name}\n"))?;
    Ok(pack_name)
}

pub(crate) async fn publish_delta_pack(
    fixture: &RegistryFixture,
    target: &str,
    base: &str,
    from_commit: &str,
    to_commit: &str,
    compressed: bool,
) -> Result<String> {
    let target_semver = semver::Version::parse(target)?;
    let base_semver = semver::Version::parse(base)?;
    let tmp = tempfile::TempDir::new()?;
    let delta = aos_registry_authoring::registry::pack::thin_delta(
        fixture.source_path(),
        from_commit,
        to_commit,
        &base_semver,
        tmp.path(),
    )
    .await?;
    let artifact = if compressed {
        aos_registry_authoring::registry::pack::zstd_compress(&delta, None).await?
    } else {
        delta
    };
    let artifact_name = artifact
        .file_name()
        .and_then(|name| name.to_str())
        .expect("pack filename is UTF-8")
        .to_string();
    let pack_dir = fixture
        .origin_path()
        .join("releases")
        .join(objectstore::release_object_dir(&target_semver))
        .join("pack");
    fs::create_dir_all(&pack_dir)?;
    fs::copy(&artifact, pack_dir.join(&artifact_name))?;
    Ok(artifact_name)
}

pub(crate) fn init_consumer_repo(root: &Path) -> Result<PathBuf> {
    let repo = root.join("consumer.git");
    objectstore::init_bare_sha256(&repo, "stable")?;
    Ok(repo)
}

pub(crate) fn assert_git_object_exists(repo: &Path, rev: &str) {
    let output = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(["cat-file", "-e", &format!("{rev}^{{commit}}")])
        .output()
        .expect("running git cat-file");
    assert!(
        output.status.success(),
        "expected git object {rev} to exist\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
}

pub(crate) fn git_stdout(repo: &Path, args: &[&str]) -> Result<String> {
    let output = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .output()
        .with_context(|| format!("running git {} in {}", args.join(" "), repo.display()))?;
    if !output.status.success() {
        anyhow::bail!(
            "git {} failed\nstdout:\n{}\nstderr:\n{}",
            args.join(" "),
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

pub(crate) fn git_success(repo: &Path, args: &[&str]) -> Result<()> {
    git_stdout(repo, args).map(|_| ())
}

pub(crate) fn git_version_for(git: impl AsRef<OsStr>) -> Result<(String, (u32, u32, u32))> {
    let output = Command::new(git).arg("--version").output()?;
    if !output.status.success() {
        anyhow::bail!(
            "git --version failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    let text = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let token = text
        .strip_prefix("git version ")
        .and_then(|rest| rest.split_whitespace().next())
        .ok_or_else(|| anyhow::anyhow!("could not parse {text}"))?;
    let mut parts = token.split('.');
    let version = (
        parse_optional_leading_u32(parts.next())?,
        parse_optional_leading_u32(parts.next())?,
        parse_optional_leading_u32(parts.next())?,
    );
    Ok((text, version))
}

pub(crate) fn current_git_version() -> Result<(String, (u32, u32, u32))> {
    git_version_for("git")
}

pub(crate) fn ensure_supported_stock_git(
    version_text: &str,
    version: (u32, u32, u32),
) -> Result<()> {
    if version < MIN_STOCK_GIT_VERSION {
        anyhow::bail!(
            "expected stock Git 2.42.0 or newer for sha256 dumb-HTTP compatibility, found {version_text}",
        );
    }
    Ok(())
}

fn parse_optional_leading_u32(part: Option<&str>) -> Result<u32> {
    let Some(part) = part else {
        return Ok(0);
    };
    let digits = part
        .chars()
        .take_while(|ch| ch.is_ascii_digit())
        .collect::<String>();
    digits
        .parse()
        .with_context(|| format!("parsing git version component {part}"))
}

pub(crate) fn v(input: &str) -> semver::Version {
    semver::Version::parse(input).unwrap()
}
