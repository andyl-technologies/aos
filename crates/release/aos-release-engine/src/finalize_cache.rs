//! Static Nix cache generation with externally backed narinfo signatures.

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context as _, Result, bail};
use aos_fs::AtomicWriteOptions;
use aos_nar::cache::NarInfoSigner;
use aos_nar::info;
use aos_registry_authoring::registry::nixcache::{
    StaticCacheOptions, generate_static_cache_with_roots,
};
use aos_registry_authoring::registry::release::verify_release_entries;
use aos_release_format::build::BuildReportV1;
use aos_release_format::canonical;
use aos_release_format::digest::Sha256Digest;
use aos_release_format::plan::{PackagePlan, ReleasePlan};
use aos_release_format::signing::{
    SIGNING_REQUEST_DOMAIN, SignatureAlgorithm, SignerRole, SigningContext, SigningOperation,
    SigningRequest, TrustedEd25519Key,
};
use base64::Engine as _;

use crate::options::ReleaseFinalizeCacheArgs;
use crate::read_canonical;

use super::capture;
use aos_release_coordinator::signer::ExternalSigner;

/// Generates every closure NAR and signs every narinfo through the cache role.
pub(super) async fn run(
    args: &ReleaseFinalizeCacheArgs,
    printer: &aos_cli_ui::output::Printer,
) -> Result<()> {
    if args.output.exists() {
        bail!(
            "static cache output already exists: {}",
            args.output.display()
        );
    }
    let plan_bytes = read_canonical(&args.plan, "release plan")?;
    let plan: ReleasePlan = canonical::from_slice(&plan_bytes, "release plan")?;
    plan.validate()?;
    let plan_digest = Sha256Digest::of_bytes(&plan_bytes);
    let report_bytes = read_canonical(&args.build_report, "build report")?;
    let report: BuildReportV1 = canonical::from_slice(&report_bytes, "build report")?;
    report.validate(&plan, plan_digest)?;
    verify_build_entries(&args.registry, &plan.packages, &report)?;

    let cache_spec = aos_crypto::key_spec::parse_key_spec(&args.cache_key)
        .context("cache key must use nonempty KEY_ID=PATH")?;
    let (key_id, key_path) = (cache_spec.key_id, Path::new(cache_spec.path));
    let requirement = plan
        .signers
        .iter()
        .find(|requirement| requirement.role == SignerRole::Cache)
        .context("release plan lacks cache signer policy")?;
    if requirement.threshold != 1 || requirement.key_ids.as_slice() != [key_id] {
        bail!("Nix narinfo format requires the plan's one exact cache signer key");
    }
    let trusted_key = load_cache_public_key(key_id, key_path)?;
    let external = ExternalSigner::resolve(
        args.signer_executable.as_deref(),
        args.signer_config.as_deref(),
        Duration::from_secs(args.signer_timeout_seconds),
    )?;

    let parent = args
        .output
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();
    tokio::fs::create_dir_all(&parent).await?;
    let parent_for_temp = parent.clone();
    let temporary = tokio::task::spawn_blocking(move || {
        tempfile::Builder::new()
            .prefix(".aos-release-cache-")
            .tempdir_in(&parent_for_temp)
    })
    .await
    .context("joining cache staging tempdir worker")??;
    let cache = temporary.path().join("cache");
    let source_roots = report
        .sources
        .iter()
        .map(|source| source.store_path.clone())
        .collect::<Vec<_>>();
    let report = generate_static_cache_with_roots(
        &args.registry,
        &cache,
        &StaticCacheOptions {
            key_path: None,
            priority: args.priority,
            jobs: args.jobs,
            membership: None,
            no_skip: true,
            seed_cache: args.predecessor_cache.as_deref(),
        },
        &source_roots,
        printer,
    )
    .await?;
    let operation_ids = sign_narinfos(
        &cache,
        &plan,
        plan_digest,
        &trusted_key,
        &args.verification_identity,
        &requirement.provider_revision,
        &external,
    )
    .await?;
    if operation_ids.len() != report.narinfos {
        bail!("cache signer count differs from generated narinfo count");
    }
    let output_path = args.output.clone();
    tokio::task::spawn_blocking(move || -> Result<()> {
        File::open(&cache)?.sync_all()?;
        rustix::fs::renameat_with(
            rustix::fs::CWD,
            &cache,
            rustix::fs::CWD,
            &output_path,
            rustix::fs::RenameFlags::NOREPLACE,
        )?;
        File::open(&parent)?.sync_all()?;
        Ok(())
    })
    .await
    .context("joining cache publish worker")??;

    if printer.json_if_active(&serde_json::json!({
        "schema_version": "aos.release.cache-finalization-result/v1",
        "release_id": plan.release_id,
        "paths": report.paths,
        "narinfos": report.narinfos,
        "nars": report.nars,
        "reused_nars": report.local_reused,
        "signing_operations": operation_ids,
        "output": args.output,
    })) {
        return Ok(());
    }
    printer.success(&format!(
        "Generated and externally signed {} narinfos ({} fresh NARs, {} reused) at {}",
        report.narinfos,
        report.nars,
        report.local_reused,
        args.output.display()
    ));
    Ok(())
}

async fn sign_narinfos(
    cache: &Path,
    plan: &ReleasePlan,
    plan_digest: Sha256Digest,
    key: &TrustedEd25519Key,
    verification_identity: &str,
    provider_revision: &str,
    external: &ExternalSigner,
) -> Result<Vec<String>> {
    let cache_dir = cache.to_path_buf();
    let unsigned_narinfos =
        tokio::task::spawn_blocking(move || -> Result<Vec<(PathBuf, Vec<u8>)>> {
            let mut paths = fs::read_dir(&cache_dir)?
                .map(|entry| entry.map(|entry| entry.path()))
                .collect::<std::io::Result<Vec<_>>>()?;
            paths.retain(|path| {
                path.extension().and_then(|value| value.to_str()) == Some("narinfo")
            });
            paths.sort();

            let mut loaded = Vec::with_capacity(paths.len());
            for path in paths {
                let body = capture::control_file(&path, "unsigned narinfo")?;
                loaded.push((path, body));
            }
            Ok(loaded)
        })
        .await
        .context("joining narinfo discovery worker")??;

    struct PendingNarInfo {
        path: PathBuf,
        body: Vec<u8>,
        fingerprint: String,
        request: SigningRequest,
    }

    let mut nonces = BTreeSet::new();
    let mut pending = Vec::with_capacity(unsigned_narinfos.len());
    for (path, body) in unsigned_narinfos {
        let text = std::str::from_utf8(&body).context("narinfo is not UTF-8")?;
        let parsed = info::parse(text)?;
        if !parsed.signatures.is_empty() {
            bail!("generated narinfo unexpectedly contains a signature");
        }
        let store_dir = Path::new(&parsed.store_path)
            .parent()
            .and_then(Path::to_str)
            .context("narinfo StorePath has no UTF-8 store directory")?;
        let references = parsed
            .references
            .iter()
            .map(|reference| format!("{store_dir}/{}", info::basename(reference)))
            .collect::<Vec<_>>();
        let fingerprint = NarInfoSigner::fingerprint(
            &parsed.store_path,
            &parsed.nar_hash,
            i64::try_from(parsed.nar_size)?,
            &references,
        );
        let nonce = fresh_nonce(&mut nonces)?;
        let request = SigningRequest {
            schema_version: SIGNING_REQUEST_DOMAIN.to_string(),
            request_id: format!("narinfo-{}", &nonce[..24]),
            nonce,
            registry: plan.registry.clone(),
            release_id: plan.release_id.clone(),
            plan_digest,
            manifest_digest: None,
            role: SignerRole::Cache,
            key_id: key.key_id.clone(),
            provider_revision: provider_revision.to_string(),
            algorithm: SignatureAlgorithm::Ed25519Payload,
            operation: SigningOperation::SignPayload,
            context: SigningContext::Payload {
                artifact_kind: "narinfo-fingerprint".to_string(),
            },
            payload_digest: Sha256Digest::of_bytes(fingerprint.as_bytes()),
            approval_policy_digest: plan.restricted_operator_policy_digest,
        };
        pending.push(PendingNarInfo {
            path,
            body,
            fingerprint,
            request,
        });
    }

    let batch_items: Vec<(&SigningRequest, &[u8])> = pending
        .iter()
        .map(|item| (&item.request, item.fingerprint.as_bytes()))
        .collect();
    let responses = external
        .sign_ed25519_payload_batch(&batch_items, key, verification_identity)
        .await?;
    if responses.len() != pending.len() {
        bail!("cache signer batch response count differs from narinfo count");
    }

    let mut signed_writes = Vec::with_capacity(pending.len());
    let mut operations = Vec::with_capacity(pending.len());
    for (item, response) in pending.into_iter().zip(responses) {
        let signature = aos_core::encoding::decode_base64_canonical(&response.signature_base64)?;
        if signature.len() != 64 {
            bail!("cache provider returned a non-Ed25519 signature length");
        }
        let mut signed = item.body;
        if !signed.ends_with(b"\n") {
            signed.push(b'\n');
        }
        signed.extend_from_slice(
            format!("Sig: {}:{}\n", key.key_id, response.signature_base64).as_bytes(),
        );
        signed_writes.push((item.path, signed));
        operations.push(response.provider_operation_id);
    }

    tokio::task::spawn_blocking(move || -> Result<()> {
        for (path, signed) in signed_writes {
            aos_fs::write_atomic(&path, &signed, AtomicWriteOptions::new())
                .with_context(|| format!("atomically writing signed narinfo {}", path.display()))?;
        }
        Ok(())
    })
    .await
    .context("joining signed narinfo writer worker")??;

    Ok(operations)
}

pub(super) fn load_cache_public_key(key_id: &str, path: &Path) -> Result<TrustedEd25519Key> {
    let bytes = capture::control_file(path, "cache public key")?;
    let text = std::str::from_utf8(&bytes)
        .context("cache public key is neither a Nix key line nor supported raw encoding")?
        .trim();
    if let Some((name, encoded)) = text.split_once(':') {
        if name != key_id || encoded.contains(':') {
            bail!("Nix cache public key name must exactly equal its plan key id");
        }
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .context("decoding Nix cache public key")?;
        return TrustedEd25519Key::from_encoded(key_id, &decoded);
    }
    TrustedEd25519Key::from_encoded(key_id, &bytes)
}

pub(crate) fn verify_build_entries(
    registry: &Path,
    packages: &[PackagePlan],
    report: &BuildReportV1,
) -> Result<()> {
    let entries = super::registry_entries::from_build(packages, &report.outputs, &report.sources)?;
    verify_release_entries(registry, &entries)
}

fn fresh_nonce(seen: &mut BTreeSet<String>) -> Result<String> {
    aos_crypto::nonce::try_unique_random_hex::<32>(seen)
        .context("could not allocate a unique narinfo signer nonce")
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use aos_release_format::build::{
        BUILD_REPORT_V1, BuildOutputEvidence, BuildSourceEvidence, ReproducibilityResult,
    };
    use aos_release_format::inventory::PackagePublicationMetadata;
    use aos_release_format::plan::{PlannedArtifact, PlannedArtifactSet, PlatformCell};
    use aos_release_format::platform::{MatrixCell, Platform};

    use super::*;

    #[test]
    fn cache_public_key_name_is_bound_to_plan_key_id() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let public = ed25519_dalek::SigningKey::from_bytes(&[9_u8; 32])
            .verifying_key()
            .to_bytes();
        let encoded = base64::engine::general_purpose::STANDARD.encode(public);
        let path = temporary.path().join("cache.pub");
        fs::write(&path, format!("cache-1:{encoded}\n"))?;

        assert_eq!(load_cache_public_key("cache-1", &path)?.public_key, public);
        assert!(load_cache_public_key("cache-2", &path).is_err());
        Ok(())
    }

    #[test]
    fn verify_build_entries_matches_native_companion_logical_outputs() -> Result<()> {
        let registry = tempfile::tempdir()?;
        let source_path = "/nix/store/11111111111111111111111111111111-example-source";
        let out_path = "/nix/store/22222222222222222222222222222222-example-1.0.0";
        let deploy_path = "/nix/store/33333333333333333333333333333333-example-deployment";
        let docs_path = "/nix/store/44444444444444444444444444444444-example-docs";
        let qual_path = "/nix/store/55555555555555555555555555555555-example-qualification";
        let internal_path = "/nix/store/66666666666666666666666666666666-internal-1.0.0";

        fs::write(
            registry.path().join("registry.toml"),
            r#"name = "aos-test"
format_version = 1

[[caches]]
url = "https://cache.example"
priority = 40
"#,
        )?;
        let package_dir = registry.path().join("packages/e");
        fs::create_dir_all(&package_dir)?;
        let package_toml = package_dir.join("example.toml");
        let write_package_toml = |deployment_store_path: &str| -> Result<()> {
            fs::write(
                &package_toml,
                format!(
                    r#"[package]
name = "example"
description = "Example native package"
license = "Apache-2.0"
maintainer = "AOS test"

[[versions]]
version = "1.0.0"

[versions.platforms.x86_64-linux]
store_path = "{out_path}"
nar_hash = "sha256:0000000000000000000000000000000000000000000000000000"
nar_size = 1
closure_size = 1
source_drv = "{source_path}"
source_nar_hash = "sha256:0000000000000000000000000000000000000000000000000000"
references = []

[versions.platforms.x86_64-linux.named_outputs]
deploymentArtifact = {{ store_path = "{deployment_store_path}" }}
documentationArtifact = {{ store_path = "{docs_path}" }}
qualificationArtifact = {{ store_path = "{qual_path}" }}
"#
                ),
            )?;
            Ok(())
        };
        write_package_toml(deploy_path)?;

        let make_artifact = |pkg: &str, logical_output: &str, store_path: &str| {
            let id = format!("package/{pkg}/x86_64-linux/{logical_output}");
            let drv = format!("{store_path}.drv");
            (
                PlannedArtifact {
                    id: id.clone(),
                    derivation: Some(drv.clone()),
                    output: Some("out".into()),
                    store_path: Some(store_path.into()),
                    source_store_paths: vec![source_path.into()],
                },
                BuildOutputEvidence {
                    id,
                    package: pkg.into(),
                    version: "1.0.0".into(),
                    license_expression: "Apache-2.0".into(),
                    source_store_paths: vec![source_path.into()],
                    platform: Platform::X86_64Linux,
                    derivation: drv,
                    output: "out".into(),
                    store_path: store_path.into(),
                    nar_hash: format!("sha256:{}", "0".repeat(52)),
                    nar_size: 1,
                    closure_size: 1,
                    references: Vec::new(),
                    reproducibility: ReproducibilityResult::Reproduced,
                },
            )
        };

        let (p_out, b_out) = make_artifact("example", "out", out_path);
        let (p_deploy, b_deploy) = make_artifact("example", "deploymentArtifact", deploy_path);
        let (p_docs, b_docs) = make_artifact("example", "documentationArtifact", docs_path);
        let (p_qual, b_qual) = make_artifact("example", "qualificationArtifact", qual_path);
        let (p_internal, b_internal) = make_artifact("internal-only", "out", internal_path);

        let packages = vec![
            PackagePlan {
                name: "example".into(),
                publication: Some(PackagePublicationMetadata {
                    output_packages: Default::default(),
                    version: "1.0.0".into(),
                    description: "Example native package".into(),
                    homepage: None,
                    license_expression: "Apache-2.0".into(),
                    maintainers: vec!["AOS test".into()],
                }),
                platform_versions: BTreeMap::from([(Platform::X86_64Linux, "1.0.0".into())]),
                platforms: vec![PlatformCell {
                    platform: Platform::X86_64Linux,
                    decision: MatrixCell::Artifact {
                        artifact: PlannedArtifactSet {
                            artifacts: vec![p_deploy, p_docs, p_out, p_qual],
                        },
                    },
                }],
            },
            PackagePlan {
                name: "internal-only".into(),
                publication: None,
                platform_versions: BTreeMap::from([(Platform::X86_64Linux, "1.0.0".into())]),
                platforms: vec![PlatformCell {
                    platform: Platform::X86_64Linux,
                    decision: MatrixCell::Artifact {
                        artifact: PlannedArtifactSet {
                            artifacts: vec![p_internal],
                        },
                    },
                }],
            },
        ];
        let report = BuildReportV1 {
            schema_version: BUILD_REPORT_V1.into(),
            plan_digest: Sha256Digest::of_bytes(b"plan"),
            source_commit: "0123456789abcdef0123456789abcdef01234567".into(),
            outputs: vec![b_deploy, b_docs, b_out, b_qual, b_internal],
            sources: vec![BuildSourceEvidence {
                store_path: source_path.into(),
                nar_hash: format!("sha256:{}", "0".repeat(52)),
                nar_size: 1,
            }],
            completed_at: "2026-12-20T00:00:00Z".into(),
        };

        verify_build_entries(registry.path(), &packages, &report)?;

        write_package_toml("/nix/store/99999999999999999999999999999999-wrong-deployment")?;
        let error = verify_build_entries(registry.path(), &packages, &report).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("package/example/x86_64-linux/deploymentArtifact"),
            "{error:#}"
        );
        Ok(())
    }
}
